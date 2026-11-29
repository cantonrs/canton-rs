//! Stage 3 (Upload & Vet DAR), Stage 4 (Reconcile Parties, Users & Rights), and Stage 5 (Init
//! Script Execution) executor for `canton-rs deploy` (`S-ECO-002`).
//!
//! [CANTON-NOTE: INVARIANT] This module is NEVER invoked during `--dry-run` or `deploy status`.
//! Any Bearer token auto-minted for script execution is strictly redacted from error strings and
//! never persisted into `.canton-deploy/<profile>.lock.json` (`Axiom E4`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value as Json};

use crate::commands::exit_code::{exit_with_message, EXIT_PREFLIGHT};
use crate::commands::json_http;
use crate::commands::script_remote::JsonApiLedger;
use crate::commands::supervisor::creds::resolve_dev_auth_token;

use super::builder::ValidatedDar;
use super::manifest::{
    save_deploy_lock, DeployLock, ExecutedScriptRecord, LockedRemoteDar, ResolvedParticipant,
};
use super::planner::{
    match_existing_party, participant_has_vetted_package_with_token, percent_encode_segment,
    CanonicalRight, DeployPlan, PlannedDeployment,
};
use super::sanitize_secrets;

/// Executes Stages 3–5 for a [`PlannedDeployment`], persisting `.canton-deploy/<profile>.lock.json`.
pub fn execute_deployment_plan(
    planned: &PlannedDeployment,
    participants: &BTreeMap<String, ResolvedParticipant>,
    dars: &[ValidatedDar],
    remote_dars: &BTreeMap<String, LockedRemoteDar>,
    lock_path: &Path,
    lock: &mut DeployLock,
) -> Result<DeployPlan, String> {
    let mut resolved_parties = planned.resolved_parties.clone();
    let mut lock_dirty = false;

    // Stage 3: Upload & Vet DARs (skipping already-vetted packages).
    for op in &planned.dar_ops {
        let dar = &dars[op.dar_index];
        let participant = participant_or_err(participants, &op.participant)?;
        if op.should_upload {
            upload_and_vet_dar(participant, dar)?;
        }
        let pkg_entry = lock.packages.entry(op.participant.clone()).or_default();
        let pkg_id = dar.main_package_id().to_string();
        if pkg_entry.get(&pkg_id).map(String::as_str) != Some(dar.sha256.as_str()) {
            pkg_entry.insert(pkg_id, dar.sha256.clone());
            lock_dirty = true;
        }
    }

    // [CANTON-NOTE: INVARIANT] Persist resolved remote DAR pins atomically alongside packages/parties
    // on real apply (never on `--dry-run` or `deploy status`; ZERO secrets per `R6`, `NC-DAR3-2`).
    for (source_key, entry) in remote_dars {
        if lock.remote_dars.get(source_key) != Some(entry) {
            lock.remote_dars.insert(source_key.clone(), entry.clone());
            lock_dirty = true;
        }
    }

    // Stage 4a: Allocate missing parties and record resolved `hint -> fullPartyId` in lock file.
    for op in &planned.party_ops {
        let full_party_id = match &op.existing_party_id {
            Some(existing) => existing.clone(),
            None => {
                let participant = participant_or_err(participants, &op.participant)?;
                allocate_party(participant, &op.hint, &op.annotations)?
            }
        };
        resolved_parties
            .entry(op.participant.clone())
            .or_default()
            .insert(op.hint.clone(), full_party_id.clone());
        let lock_entry = lock.parties.entry(op.participant.clone()).or_default();
        if lock_entry.get(&op.hint).map(String::as_str) != Some(full_party_id.as_str()) {
            lock_entry.insert(op.hint.clone(), full_party_id);
            lock_dirty = true;
        }
    }

    // Stage 4b: Create missing users and grant only missing rights.
    for op in &planned.user_ops {
        let participant = participant_or_err(participants, &op.participant)?;
        let p_resolved = resolved_parties.get(&op.participant);
        let p_locked = lock.parties.get(&op.participant);
        let empty_remote = BTreeSet::new();
        let p_remote = planned
            .remote_parties
            .get(&op.participant)
            .unwrap_or(&empty_remote);

        let resolve_ref = |r: &str, field: &str| -> Result<String, String> {
            resolve_party_reference_for_apply(
                &op.participant,
                r,
                p_resolved,
                p_locked,
                p_remote,
                &format!("user '{}'.{field}", op.user_id),
            )
        };

        let mut desired_rights = BTreeSet::new();
        for r in &op.act_as_refs {
            desired_rights.insert(CanonicalRight::CanActAs(resolve_ref(r, "act_as")?));
        }
        for r in &op.read_as_refs {
            desired_rights.insert(CanonicalRight::CanReadAs(resolve_ref(r, "read_as")?));
        }
        if op.participant_admin {
            desired_rights.insert(CanonicalRight::ParticipantAdmin);
        }

        if op.create_user {
            let primary = match &op.primary_party_ref {
                Some(r) => resolve_ref(r, "primary_party")?,
                None => String::new(),
            };
            create_user(participant, &op.user_id, &primary, &desired_rights)?;
        } else if op.needs_rights_update {
            let missing: BTreeSet<CanonicalRight> = desired_rights
                .difference(&op.existing_rights)
                .cloned()
                .collect();
            if !missing.is_empty() {
                grant_user_rights(participant, &op.user_id, &missing)?;
            }
        }
    }

    // Persist lock state after Stage 4 so resolved party IDs survive any later Stage 5 failure.
    if lock_dirty || !lock_path.is_file() {
        save_deploy_lock(lock_path, lock)?;
    }

    // Stage 5: Execute pending Daml init scripts via `script_remote::JsonApiLedger`.
    for op in &planned.script_ops {
        if !op.should_execute {
            continue;
        }
        let participant = participant_or_err(participants, &op.participant)?;
        execute_remote_script(participant, &op.dar_path, &op.script_name, &op.user_id)?;

        if let Some(ref key) = op.run_once_key {
            lock.executed_scripts.insert(
                key.clone(),
                ExecutedScriptRecord {
                    script_name: op.script_name.clone(),
                    participant: op.participant.clone(),
                    dar_sha256: op.dar_sha256.clone(),
                    executed_at_unix_secs: now_unix_secs(),
                },
            );
            save_deploy_lock(lock_path, lock)?;
        }
    }

    let mut final_plan = planned.plan.clone();
    final_plan.resolved_parties = resolved_parties;
    Ok(final_plan)
}

fn participant_or_err<'a>(
    participants: &'a BTreeMap<String, ResolvedParticipant>,
    name: &str,
) -> Result<&'a ResolvedParticipant, String> {
    participants
        .get(name)
        .ok_or_else(|| format!("internal error: missing resolved participant '{name}'"))
}

fn upload_and_vet_dar(participant: &ResolvedParticipant, dar: &ValidatedDar) -> Result<(), String> {
    let ep = &participant.endpoint;
    let tok = participant.token.as_deref();
    let (status, body) = json_http::call_with_token(
        &ep.host,
        ep.port,
        "POST",
        "/v2/packages",
        Some((&dar.bytes, "application/octet-stream")),
        tok,
    )?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "participant '{}' rejected DAR upload '{}' with HTTP {status}: {}",
            participant.name,
            dar.path.display(),
            json_http::error_cause(&body)
        ));
    }
    if !participant_has_vetted_package_with_token(participant, dar.main_package_id())? {
        return Err(format!(
            "participant '{}' did not report package '{}' as vetted after DAR upload",
            participant.name,
            dar.main_package_id()
        ));
    }
    Ok(())
}

fn allocate_party(
    participant: &ResolvedParticipant,
    hint: &str,
    annotations: &BTreeMap<String, String>,
) -> Result<String, String> {
    let ep = &participant.endpoint;
    let tok = participant.token.as_deref();
    let req_body = if annotations.is_empty() {
        json!({
            "partyIdHint": hint,
            "identityProviderId": ""
        })
    } else {
        json!({
            "partyIdHint": hint,
            "identityProviderId": "",
            "localMetadata": { "annotations": annotations }
        })
    };
    let (status, body) = json_http::call_json_with_token(
        &ep.host,
        ep.port,
        "POST",
        "/v2/parties",
        Some(&req_body),
        tok,
    )?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "participant '{}' POST /v2/parties for hint '{hint}' returned HTTP {status}: {}",
            participant.name,
            json_http::error_cause(&body)
        ));
    }
    body.pointer("/partyDetails/party")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            format!(
                "participant '{}' POST /v2/parties for hint '{hint}' returned no partyDetails.party",
                participant.name
            )
        })
}

fn create_user(
    participant: &ResolvedParticipant,
    user_id: &str,
    primary_party: &str,
    rights: &BTreeSet<CanonicalRight>,
) -> Result<(), String> {
    let ep = &participant.endpoint;
    let tok = participant.token.as_deref();
    let wire_rights: Vec<Json> = rights.iter().map(CanonicalRight::to_wire_json).collect();
    let body = json!({
        "user": {
            "id": user_id,
            "primaryParty": primary_party,
        },
        "rights": wire_rights,
    });
    let (status, resp) =
        json_http::call_json_with_token(&ep.host, ep.port, "POST", "/v2/users", Some(&body), tok)?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "participant '{}' POST /v2/users for '{user_id}' returned HTTP {status}: {}",
            participant.name,
            json_http::error_cause(&resp)
        ));
    }
    Ok(())
}

fn grant_user_rights(
    participant: &ResolvedParticipant,
    user_id: &str,
    rights: &BTreeSet<CanonicalRight>,
) -> Result<(), String> {
    let ep = &participant.endpoint;
    let tok = participant.token.as_deref();
    let wire_rights: Vec<Json> = rights.iter().map(CanonicalRight::to_wire_json).collect();
    let body = json!({
        "userId": user_id,
        "rights": wire_rights,
    });
    let path = format!("/v2/users/{}/rights", percent_encode_segment(user_id));
    let (status, resp) =
        json_http::call_json_with_token(&ep.host, ep.port, "POST", &path, Some(&body), tok)?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "participant '{}' POST {path} returned HTTP {status}: {}",
            participant.name,
            json_http::error_cause(&resp)
        ));
    }
    Ok(())
}

fn resolve_party_reference_for_apply(
    participant: &str,
    reference: &str,
    resolved: Option<&BTreeMap<String, String>>,
    locked: Option<&BTreeMap<String, String>>,
    remote_parties: &BTreeSet<String>,
    context: &str,
) -> Result<String, String> {
    if let Some(id) = resolved.and_then(|m| m.get(reference)) {
        return Ok(id.clone());
    }
    if reference.contains("::") {
        return Ok(reference.to_string());
    }
    let locked_id = locked.and_then(|m| m.get(reference)).map(String::as_str);
    match match_existing_party(participant, reference, None, locked_id, remote_parties)? {
        Some(id) => Ok(id),
        None => Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "{context} could not resolve party '{reference}' on participant '{participant}'"
            ),
        )),
    }
}

fn execute_remote_script(
    participant: &ResolvedParticipant,
    dar_path: &Path,
    script_name: &str,
    user_id: &str,
) -> Result<(), String> {
    let world = lf_eval::World::open(dar_path).map_err(|e| {
        format!(
            "failed to load DAR '{}' for script '{script_name}': {e}",
            dar_path.display()
        )
    })?;
    let (module, func) = script_name.rsplit_once(':').ok_or_else(|| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("script_name must be Module:Function, got '{script_name}'"),
        )
    })?;

    // [CANTON-NOTE: SEMANTICS] Under loopback `--dev-auth` without an explicit token, mint a
    // short-lived dev JWT whose `sub` matches `script.user_id` so the participant authorizes
    // commands using that exact user's rights.
    let mut minted_secrets: Vec<String> = Vec::new();
    let script_token: Option<String> = if participant.is_dev_auto_signed {
        let maybe_tokens = resolve_dev_auth_token(
            participant.daemon_instance.as_deref(),
            participant.daemon_state_dir.as_deref(),
            Some(&participant.name),
            user_id,
            Some(&participant.endpoint.base_url),
        )
        .map_err(|e| exit_with_message(EXIT_PREFLIGHT, e))?;
        match maybe_tokens {
            Some(tokens) => {
                minted_secrets.push(tokens.user_token.clone());
                minted_secrets.push(tokens.admin_token);
                Some(tokens.user_token)
            }
            None => participant.token.clone(),
        }
    } else {
        participant.token.clone()
    };

    let run_result = (|| -> Result<(), String> {
        let ledger = JsonApiLedger::new_with_token(
            &participant.endpoint.host,
            participant.endpoint.port,
            user_id,
            &world,
            script_token.as_deref(),
        )?;
        match lf_eval::script::ScriptHost::remote(&world, Box::new(ledger)).run(module, func) {
            Ok(_) => Ok(()),
            // Official `daml script` error formatting: propagate eval exception directly.
            Err(lf_eval::script::ScriptError::Eval(message)) => Err(message),
            Err(other) => Err(other.to_string()),
        }
    })();

    run_result.map_err(|err| sanitize_secrets(&err, &minted_secrets))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
