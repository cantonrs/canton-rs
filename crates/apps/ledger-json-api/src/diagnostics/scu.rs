//! `POST /_diagnose/scu` — strictly read-only SCU package resolution & downgrade risk diagnostics (`S-DIAG-002`).
//!
//! [CANTON-NOTE: INVARIANT] This endpoint is read-only (`INV-2`): it never advances `ledger_end`,
//! never increments `submission_seq` or counters, never appends to `updates`/`completions`/`dedup`/
//! request-log stores, and never mutates `prepared_cache` or topology state. All outputs use
//! `BTreeMap`/`BTreeSet` for byte-for-byte deterministic JSON serialization.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::auth::{caller_read_scope, CallerReadScope};
use crate::http::{HttpRequest, HttpResponse};
use crate::models::ledger_api::TemplateId;
use crate::service::{
    find_downgrade_defined_optionals, ExecutionService, GenericContract, PackageResolutionReason,
};
use crate::v2_commands::{parse_package_selection_preference, value_json};

/// Maximum number of commands accepted in a single `POST /_diagnose/scu` batch (`RT-027`).
pub const MAX_SCU_COMMANDS: usize = 128;

/// Handles `POST /_diagnose/scu` after admin JWT admission (`S-DIAG-002`).
pub fn handle_http(service: &ExecutionService, req: &HttpRequest) -> HttpResponse {
    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => return HttpResponse::error_json(400, "Invalid UTF-8 body"),
    };
    let parsed: Value = match serde_json::from_str(body_str) {
        Ok(v) => v,
        Err(err) => return HttpResponse::error_json(400, format!("Malformed JSON: {err}")),
    };
    let cmds_obj = match parsed.get("commands") {
        Some(inner) if inner.is_object() => inner,
        _ => &parsed,
    };
    let Some(commands) = cmds_obj.get("commands").and_then(Value::as_array) else {
        return HttpResponse::error_json(400, "commands must be a non-empty array");
    };
    if commands.is_empty() {
        return HttpResponse::error_json(400, "commands must be a non-empty array");
    }
    if commands.len() > MAX_SCU_COMMANDS {
        return HttpResponse::error_json(
            400,
            format!(
                "commands batch size {} exceeds maximum allowed ({MAX_SCU_COMMANDS})",
                commands.len()
            ),
        );
    }
    let read_scope = caller_read_scope(service, req);
    let body = diagnose_service_scu_scoped(service, cmds_obj, &read_scope);
    HttpResponse::json(200, &body)
}

/// Evaluates SCU package resolution and downgrade collision risks without mutating ledger state.
pub fn diagnose_service_scu(service: &ExecutionService, cmds_obj: &Value) -> Value {
    diagnose_service_scu_scoped(service, cmds_obj, &CallerReadScope::All)
}

fn diagnose_service_scu_scoped(
    service: &ExecutionService,
    cmds_obj: &Value,
    read_scope: &CallerReadScope,
) -> Value {
    let prefs = parse_package_selection_preference(cmds_obj);
    let commands = cmds_obj
        .get("commands")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut resolutions: Vec<Value> = Vec::with_capacity(commands.len());
    let mut silent_warnings: BTreeMap<(String, String), Value> = BTreeMap::new();
    let mut downgrade_warnings: BTreeMap<(String, String, String, String), Value> = BTreeMap::new();
    // [CANTON-NOTE: INVARIANT] RT-027: Snapshot visible active contracts at most ONCE per request
    // instead of cloning the full ACS on every command (`O(|ACS|)` instead of `O(M * |ACS|)`).
    let mut visible_acs_cache: Option<Vec<GenericContract>> = None;

    for (command_index, command) in commands.iter().enumerate() {
        let Some((kind, inner)) = extract_command(command) else {
            continue;
        };
        let requested_ref = inner
            .get("templateId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let (raw_pkg, module_name, entity_name) = split_template_ref(requested_ref);

        let (resolved_pkg_id, package_name, resolved_version, reason, coexisting_versions) =
            if let Some(pkg_name) = raw_pkg.strip_prefix('#') {
                match service.v2_resolve_package_for_name(pkg_name, &prefs) {
                    Some((id, ver, reason, coexisting)) => {
                        if prefs.is_empty()
                            && reason == PackageResolutionReason::HighestVettedVersionAuto
                            && coexisting.len() > 1
                        {
                            let others: Vec<&str> = coexisting
                                .iter()
                                .map(String::as_str)
                                .filter(|v| *v != ver.as_str())
                                .collect();
                            let others_label = others.join(", ");
                            silent_warnings
                                .entry((pkg_name.to_string(), ver.clone()))
                                .or_insert_with(|| {
                                    json!({
                                        "code": "SILENT_HIGHEST_VERSION_SELECTION",
                                        "severity": "MEDIUM",
                                        "packageName": pkg_name,
                                        "resolvedVersion": ver,
                                        "message": format!(
                                            "packageIdSelectionPreference is empty; #{pkg_name} resolved automatically to highest vetted version {ver} while {others_label} is also vetted."
                                        )
                                    })
                                });
                        }
                        (id, pkg_name.to_string(), ver, reason, coexisting)
                    }
                    None => (
                        String::new(),
                        pkg_name.to_string(),
                        String::new(),
                        PackageResolutionReason::HighestVettedVersionAuto,
                        Vec::new(),
                    ),
                }
            } else {
                let (pkg_name, ver) = service
                    .package_name_and_version(raw_pkg)
                    .unwrap_or_default();
                let coexisting = if pkg_name.is_empty() {
                    Vec::new()
                } else {
                    unique_versions(&service.v2_vetted_packages_for_name(&pkg_name))
                };
                (
                    raw_pkg.to_string(),
                    pkg_name,
                    ver,
                    PackageResolutionReason::ExplicitPackageId,
                    coexisting,
                )
            };

        resolutions.push(json!({
            "commandIndex": command_index,
            "requestedRef": requested_ref,
            "resolvedPackageId": resolved_pkg_id,
            "packageName": package_name,
            "resolvedVersion": resolved_version,
            "resolutionReason": reason.as_str(),
            "coexistingVettedVersions": coexisting_versions,
        }));

        if resolved_pkg_id.is_empty()
            || package_name.is_empty()
            || module_name.is_empty()
            || entity_name.is_empty()
        {
            continue;
        }
        let Some(target_pkg) = service.v2_lf_package(&resolved_pkg_id) else {
            continue;
        };
        let local_tpl = format!("{module_name}:{entity_name}");
        let types = lf_eval::typed_json::Types::new(&target_pkg.world);
        let query = CandidateQuery {
            kind,
            inner,
            resolved_pkg_id: &resolved_pkg_id,
            package_name: &package_name,
            module_name,
            entity_name,
            read_scope,
        };
        let candidates = candidate_contracts_for_command(service, &query, &mut visible_acs_cache);
        for contract in candidates {
            if contract.package_id == resolved_pkg_id {
                continue;
            }
            if contract.template_id.module_name != module_name
                || contract.template_id.entity_name != entity_name
            {
                continue;
            }
            if service.v2_package_name(&contract.package_id).as_deref()
                != Some(package_name.as_str())
            {
                continue;
            }
            let source_version = service
                .package_name_and_version(&contract.package_id)
                .map(|(_, v)| v)
                .unwrap_or_default();
            let defined_fields = find_downgrade_defined_optionals(
                &types,
                &resolved_pkg_id,
                &local_tpl,
                &contract.payload_value,
            );
            if !defined_fields.is_empty() {
                downgrade_warnings
                    .entry((
                        contract.contract_id.clone(),
                        local_tpl.clone(),
                        source_version.clone(),
                        resolved_version.clone(),
                    ))
                    .or_insert_with(|| {
                        json!({
                            "code": "DOWNGRADE_DROP_DEFINED_OPTIONAL",
                            "severity": "HIGH",
                            "contractId": contract.contract_id,
                            "template": local_tpl,
                            "sourceVersion": source_version,
                            "targetVersion": resolved_version,
                            "definedOptionalFields": defined_fields,
                            "predictedErrorCode": "INTERPRETATION_UPGRADE_ERROR_TRANSLATION_FAILED"
                        })
                    });
            }
        }
    }

    let warnings: Vec<Value> = silent_warnings
        .into_values()
        .chain(downgrade_warnings.into_values())
        .collect();

    json!({
        "scu": {
            "packageIdSelectionPreference": prefs,
            "resolutions": resolutions,
            "warnings": warnings,
        }
    })
}

fn extract_command(command: &Value) -> Option<(&'static str, &Value)> {
    for kind in [
        "CreateCommand",
        "ExerciseCommand",
        "ExerciseByKeyCommand",
        "CreateAndExerciseCommand",
    ] {
        if let Some(inner) = command.get(kind) {
            return Some((kind, inner));
        }
    }
    None
}

fn split_template_ref(requested_ref: &str) -> (&str, &str, &str) {
    let mut parts = requested_ref.splitn(3, ':');
    (
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
    )
}

fn unique_versions(vetted: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::with_capacity(vetted.len());
    for (_, ver) in vetted {
        if !out.contains(ver) {
            out.push(ver.clone());
        }
    }
    out
}

struct CandidateQuery<'a> {
    kind: &'a str,
    inner: &'a Value,
    resolved_pkg_id: &'a str,
    package_name: &'a str,
    module_name: &'a str,
    entity_name: &'a str,
    read_scope: &'a CallerReadScope,
}

fn candidate_contracts_for_command(
    service: &ExecutionService,
    q: &CandidateQuery<'_>,
    visible_acs_cache: &mut Option<Vec<GenericContract>>,
) -> Vec<GenericContract> {
    if q.kind == "ExerciseCommand" {
        if let Some(cid) = q
            .inner
            .get("contractId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            return service
                .v2_contract(cid)
                .into_iter()
                .filter(|c| q.read_scope.can_read_contract(&c.signatories, &c.observers))
                .collect();
        }
    }
    if q.kind == "ExerciseByKeyCommand" {
        if let Some(wanted_key) = q.inner.get("contractKey") {
            let tpl = TemplateId::new(q.resolved_pkg_id, q.module_name, q.entity_name);
            let mut matched: BTreeMap<String, GenericContract> = BTreeMap::new();
            for c in service.contracts_with_key(&tpl) {
                if c.active
                    && q.read_scope.can_read_contract(&c.signatories, &c.observers)
                    && c.key_value.as_ref().map(value_json).as_ref() == Some(wanted_key)
                {
                    matched.insert(c.contract_id.clone(), c);
                }
            }
            if !matched.is_empty() {
                return matched.into_values().collect();
            }
        }
    }
    let visible_acs = visible_acs_cache.get_or_insert_with(|| {
        service
            .v2_active_contracts()
            .into_iter()
            .filter(|c| q.read_scope.can_read_contract(&c.signatories, &c.observers))
            .collect()
    });
    let mut by_id: BTreeMap<String, GenericContract> = BTreeMap::new();
    for c in visible_acs.iter() {
        if c.template_id.module_name == q.module_name
            && c.template_id.entity_name == q.entity_name
            && service.v2_package_name(&c.package_id).as_deref() == Some(q.package_name)
        {
            by_id.insert(c.contract_id.clone(), c.clone());
        }
    }
    by_id.into_values().collect()
}
