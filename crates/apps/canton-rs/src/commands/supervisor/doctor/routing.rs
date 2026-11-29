//! Multi-party `actAs` routing diagnostics for `canton-rs daemon doctor --check-routing` (`S-DIAG-004`).
//!
//! [CANTON-NOTE: INVARIANT] This module is strictly read-only (`POST /_diagnose/routing`) and
//! never mutates local state or ledger offsets. Bearer tokens resolved via `--token-env`,
//! `--token-file`, or loopback `--dev-auth` are forwarded only in the `Authorization` header and
//! are never printed to stdout, stderr, or error messages (`DG4-05c`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};

use super::super::cli::{DoctorArgs, DoctorFormatArg};
use super::super::creds::ExplicitTokenArgs;
use super::super::query::{resolve_query_auth, resolve_query_endpoint};
use crate::commands::exit_code::{
    decode_exit, exit_with_message, silent_exit, EXIT_MISMATCH, EXIT_PREFLIGHT,
};
use crate::commands::json_http;

/// Canonical JSON envelope returned by `POST /_diagnose/routing` and emitted by
/// `canton-rs daemon doctor --check-routing --format json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingDiagnosisEnvelope {
    pub routing: RoutingDiagnosisPayload,
}

/// Structured multi-party routing diagnosis payload matching `S-DIAG-004` (`DG4-01..DG4-05`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingDiagnosisPayload {
    pub routable: bool,
    #[serde(default)]
    pub official_error_code: Option<String>,
    #[serde(default)]
    pub official_grpc_code: Option<i32>,
    #[serde(default)]
    pub official_error_category: Option<i32>,
    #[serde(default)]
    pub local_participant_id: String,
    #[serde(default)]
    pub connected_synchronizers: Vec<String>,
    #[serde(default)]
    pub common_admissible_synchronizers: Vec<String>,
    #[serde(default)]
    pub valid_submitters: Vec<String>,
    #[serde(default)]
    pub failing_submitters: Vec<FailingSubmitterEntry>,
    #[serde(default)]
    pub remediation_hints: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Per-party failure record inside `routing.failingSubmitters`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FailingSubmitterEntry {
    pub party: String,
    pub reason: String,
    #[serde(default)]
    pub local_permission: Option<String>,
    #[serde(default)]
    pub threshold: Option<u32>,
    #[serde(default)]
    pub hosted_by: Vec<HostedParticipantEntry>,
    #[serde(default)]
    pub synchronizer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_serial: Option<u64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// One participant hosting entry inside `failingSubmitters[].hostedBy`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostedParticipantEntry {
    pub participant_id: String,
    pub permission: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Trims, drops empty items, and deduplicates party lists while preserving first-seen order.
pub fn parse_party_list(raw: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in raw {
        for part in item.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

/// Builds the JSON request body for `POST /_diagnose/routing`.
pub fn build_routing_request_body(
    act_as: &[String],
    read_as: &[String],
    informees: &[String],
    synchronizer: Option<&str>,
) -> Json {
    let prescribed = synchronizer
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Json::String(s.to_string()))
        .unwrap_or(Json::Null);
    json!({
        "actAs": act_as,
        "readAs": read_as,
        "informees": informees,
        "prescribedSynchronizerId": prescribed,
    })
}

fn canonicalize_json(value: Json) -> Json {
    match value {
        Json::Object(map) => {
            let sorted: BTreeMap<String, Json> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_json(v)))
                .collect();
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Json::Object(out)
        }
        Json::Array(items) => Json::Array(items.into_iter().map(canonicalize_json).collect()),
        other => other,
    }
}

/// Normalizes collections and nested extension fields for byte-deterministic output (`DG4-05`).
pub fn canonicalize_envelope(envelope: &mut RoutingDiagnosisEnvelope) {
    let r = &mut envelope.routing;
    r.connected_synchronizers.sort();
    r.connected_synchronizers.dedup();
    r.common_admissible_synchronizers.sort();
    r.common_admissible_synchronizers.dedup();
    r.valid_submitters.sort();
    r.valid_submitters.dedup();
    for failing in &mut r.failing_submitters {
        failing.hosted_by.sort_by(|a, b| {
            a.participant_id
                .cmp(&b.participant_id)
                .then_with(|| a.permission.cmp(&b.permission))
        });
        for val in failing.extra.values_mut() {
            let taken = std::mem::replace(val, Json::Null);
            *val = canonicalize_json(taken);
        }
        for host in &mut failing.hosted_by {
            for val in host.extra.values_mut() {
                let taken = std::mem::replace(val, Json::Null);
                *val = canonicalize_json(taken);
            }
        }
    }
    r.failing_submitters.sort_by(|a, b| {
        a.party
            .cmp(&b.party)
            .then_with(|| a.synchronizer_id.cmp(&b.synchronizer_id))
            .then_with(|| a.reason.cmp(&b.reason))
    });
    for val in r.extra.values_mut() {
        let taken = std::mem::replace(val, Json::Null);
        *val = canonicalize_json(taken);
    }
}

/// Renders deterministic pretty JSON matching the `/_diagnose/routing` schema (`DG4-05`).
pub fn render_routing_json(envelope: &RoutingDiagnosisEnvelope) -> Result<String, String> {
    serde_json::to_string_pretty(envelope).map_err(|e| e.to_string())
}

/// Renders a human-readable per-party routing matrix for `daemon doctor --check-routing --format text`.
pub fn render_routing_text(envelope: &RoutingDiagnosisEnvelope) -> String {
    let r = &envelope.routing;
    let mut out = String::new();
    out.push_str(&format!(
        "canton-rs daemon doctor --check-routing (routable={})\n",
        r.routable
    ));
    let local_pid = if r.local_participant_id.is_empty() {
        "-"
    } else {
        r.local_participant_id.as_str()
    };
    out.push_str(&format!("Local Participant : {local_pid}\n"));
    let connected = if r.connected_synchronizers.is_empty() {
        "(none)".to_string()
    } else {
        r.connected_synchronizers.join(", ")
    };
    out.push_str(&format!("Connected Syncs   : {connected}\n"));
    let admissible = if r.common_admissible_synchronizers.is_empty() {
        "(none)".to_string()
    } else {
        r.common_admissible_synchronizers.join(", ")
    };
    out.push_str(&format!("Admissible Syncs  : {admissible}\n"));
    if let Some(code) = r.official_error_code.as_deref() {
        let grpc = r
            .official_grpc_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "-".to_string());
        let cat = r
            .official_error_category
            .map(|c| c.to_string())
            .unwrap_or_else(|| "-".to_string());
        out.push_str(&format!(
            "Official Error    : {code} (grpc={grpc}, category={cat})\n"
        ));
    }

    out.push_str(&format!(
        "\nValid Submitters ({}):\n",
        r.valid_submitters.len()
    ));
    if r.valid_submitters.is_empty() {
        out.push_str("  (none)\n");
    } else {
        for party in &r.valid_submitters {
            out.push_str(&format!("  [OK  ] {party}\n"));
        }
    }

    out.push_str(&format!(
        "\nFailing Submitters ({}):\n",
        r.failing_submitters.len()
    ));
    if r.failing_submitters.is_empty() {
        out.push_str("  (none)\n");
    } else {
        for entry in &r.failing_submitters {
            out.push_str(&format!("  [FAIL] {}\n", entry.party));
            out.push_str(&format!("         reason     : {}\n", entry.reason));
            let perm = entry.local_permission.as_deref().unwrap_or("none");
            out.push_str(&format!("         local_perm : {perm}\n"));
            let threshold = entry
                .threshold
                .map(|t| t.to_string())
                .unwrap_or_else(|| "-".to_string());
            out.push_str(&format!("         threshold  : {threshold}\n"));
            if let Some(sync) = entry.synchronizer_id.as_deref() {
                out.push_str(&format!("         sync       : {sync}\n"));
            }
            if let Some(serial) = entry.pending_serial {
                out.push_str(&format!("         pending    : serial={serial}\n"));
            }
            let hosted = if entry.hosted_by.is_empty() {
                "(none)".to_string()
            } else {
                entry
                    .hosted_by
                    .iter()
                    .map(|h| format!("{} ({})", h.participant_id, h.permission))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            out.push_str(&format!("         hosted_by  : {hosted}\n"));
        }
    }

    if !r.remediation_hints.is_empty() {
        out.push_str("\nRemediation Hints:\n");
        for hint in &r.remediation_hints {
            out.push_str(&format!("  - {hint}\n"));
        }
    }
    out
}

fn scrub_token(msg: &str, token: Option<&str>) -> String {
    match token.filter(|t| !t.is_empty()) {
        Some(secret) => msg.replace(secret, "****"),
        None => msg.to_string(),
    }
}

fn ensure_preflight_exit(err: String, token: Option<&str>) -> String {
    let (_code, decoded) = decode_exit(&err);
    let clean = scrub_token(decoded.unwrap_or(&err), token);
    exit_with_message(EXIT_PREFLIGHT, clean)
}

/// Executes `canton-rs daemon doctor --check-routing` against a live Participant Ledger JSON API.
pub fn cmd_check_routing(args: &DoctorArgs) -> Result<(), String> {
    let act_as = parse_party_list(&args.act_as);
    if act_as.is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "--check-routing requires at least one party via --act-as <p1,p2,...>",
        ));
    }
    if args.name.is_some() && args.state_dir.is_some() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "cannot combine --name with --state-dir",
        ));
    }

    let read_as = parse_party_list(&args.read_as);
    let informees = parse_party_list(&args.informees);

    let resolved = resolve_query_endpoint(
        args.url.as_deref(),
        args.name.as_deref(),
        args.state_dir.as_deref(),
        args.participant.as_deref(),
    )
    .map_err(|e| ensure_preflight_exit(e, None))?;

    let auth = resolve_query_auth(
        &resolved,
        args.url.as_deref(),
        args.name.as_deref(),
        args.state_dir.as_deref(),
        ExplicitTokenArgs {
            token_env: args.token_env.as_deref(),
            token_file: args.token_file.as_deref(),
        },
    )
    .map_err(|e| ensure_preflight_exit(e, None))?;

    let token = auth.as_ref().map(|a| a.token.as_str());
    let ep = &resolved.target;
    let req_body =
        build_routing_request_body(&act_as, &read_as, &informees, args.synchronizer.as_deref());

    let (status, resp_json) = json_http::call_json_with_token(
        &ep.host,
        ep.port,
        "POST",
        "/_diagnose/routing",
        Some(&req_body),
        token,
    )
    .map_err(|e| {
        ensure_preflight_exit(
            format!("POST {}/_diagnose/routing failed: {e}", ep.base_url),
            token,
        )
    })?;

    if status != 200 {
        let cause = json_http::error_cause(&resp_json);
        return Err(ensure_preflight_exit(
            format!(
                "POST {}/_diagnose/routing returned HTTP {status}: {cause}",
                ep.base_url
            ),
            token,
        ));
    }

    let mut envelope: RoutingDiagnosisEnvelope =
        serde_json::from_value(resp_json).map_err(|e| {
            ensure_preflight_exit(
                format!(
                    "invalid response schema from POST {}/_diagnose/routing: {e}",
                    ep.base_url
                ),
                token,
            )
        })?;
    canonicalize_envelope(&mut envelope);

    match args.format {
        DoctorFormatArg::Json => {
            let rendered =
                render_routing_json(&envelope).map_err(|e| ensure_preflight_exit(e, token))?;
            println!("{rendered}");
        }
        DoctorFormatArg::Text => {
            print!("{}", render_routing_text(&envelope));
        }
    }

    if envelope.routing.routable {
        Ok(())
    } else {
        // [CANTON-NOTE: INVARIANT] Return a silent exit code 3 (`EXIT_MISMATCH`) so `--format json`
        // stdout remains strictly valid JSON with zero trailing stderr noise (`DG4-05`).
        Err(silent_exit(EXIT_MISMATCH))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        build_routing_request_body, canonicalize_envelope, parse_party_list, render_routing_json,
        render_routing_text, scrub_token, RoutingDiagnosisEnvelope,
    };

    #[test]
    fn parse_party_list_trims_splits_and_deduplicates() {
        let raw = vec![
            " bank::1220 , beneficiary::1220 ".to_string(),
            "".to_string(),
            "beneficiary::1220".to_string(),
            "depositor::1220,".to_string(),
        ];
        assert_eq!(
            parse_party_list(&raw),
            vec!["bank::1220", "beneficiary::1220", "depositor::1220"]
        );
        assert!(parse_party_list(&[" , ".to_string(), "".to_string()]).is_empty());
    }

    #[test]
    fn build_request_body_handles_optional_synchronizer() {
        let body = build_routing_request_body(
            &["alice::1220".to_string()],
            &[],
            &["bob::1220".to_string()],
            None,
        );
        assert_eq!(body["actAs"], json!(["alice::1220"]));
        assert_eq!(body["readAs"], json!([]));
        assert_eq!(body["informees"], json!(["bob::1220"]));
        assert!(body["prescribedSynchronizerId"].is_null());

        let with_sync = build_routing_request_body(
            &["alice::1220".to_string()],
            &["auditor::1220".to_string()],
            &[],
            Some(" syncA::1220::37-0 "),
        );
        assert_eq!(with_sync["prescribedSynchronizerId"], "syncA::1220::37-0");
        assert_eq!(with_sync["readAs"], json!(["auditor::1220"]));
    }

    #[test]
    fn canonicalize_and_render_json_is_deterministic() {
        let raw = json!({
            "routing": {
                "routable": false,
                "officialErrorCode": "NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT",
                "officialGrpcCode": 5,
                "officialErrorCategory": 11,
                "localParticipantId": "PAR::p1::1220",
                "connectedSynchronizers": ["syncB::1220::37-0", "syncA::1220::37-0"],
                "commonAdmissibleSynchronizers": [],
                "validSubmitters": ["z::1220", "bank::1220"],
                "failingSubmitters": [
                    {
                        "party": "depositor::1220",
                        "reason": "INSUFFICIENT_PERMISSION",
                        "localPermission": "CONFIRMATION",
                        "threshold": 1,
                        "hostedBy": [
                            { "participantId": "PAR::p3::1220", "permission": "SUBMISSION" },
                            { "participantId": "PAR::p1::1220", "permission": "CONFIRMATION" }
                        ],
                        "synchronizerId": "syncA::1220::37-0"
                    },
                    {
                        "party": "beneficiary::1220",
                        "reason": "HOSTED_ON_OTHER_PARTICIPANT",
                        "localPermission": null,
                        "threshold": 1,
                        "hostedBy": [
                            { "participantId": "PAR::p2::1220", "permission": "SUBMISSION" }
                        ],
                        "synchronizerId": "syncA::1220::37-0",
                        "pendingSerial": 4
                    }
                ],
                "remediationHints": ["Submit from a participant with SUBMISSION permission."]
            }
        });
        let mut env: RoutingDiagnosisEnvelope =
            serde_json::from_value(raw).expect("parse routing envelope");
        canonicalize_envelope(&mut env);

        let j1 = render_routing_json(&env).expect("render json 1");
        let j2 = render_routing_json(&env).expect("render json 2");
        assert_eq!(j1, j2);
        assert_eq!(env.routing.valid_submitters, vec!["bank::1220", "z::1220"]);
        assert_eq!(
            env.routing.connected_synchronizers,
            vec!["syncA::1220::37-0", "syncB::1220::37-0"]
        );
        assert_eq!(env.routing.failing_submitters[0].party, "beneficiary::1220");
        assert_eq!(env.routing.failing_submitters[1].party, "depositor::1220");
        assert_eq!(
            env.routing.failing_submitters[1].hosted_by[0].participant_id,
            "PAR::p1::1220"
        );

        let text = render_routing_text(&env);
        assert!(text.contains("routable=false"), "{text}");
        assert!(text.contains("[OK  ] bank::1220"), "{text}");
        assert!(text.contains("[FAIL] beneficiary::1220"), "{text}");
        assert!(text.contains("HOSTED_ON_OTHER_PARTICIPANT"), "{text}");
        assert!(text.contains("serial=4"), "{text}");
        assert!(text.contains("INSUFFICIENT_PERMISSION"), "{text}");
        assert!(text.contains("PAR::p3::1220 (SUBMISSION)"), "{text}");
        assert!(
            text.contains("Submit from a participant with SUBMISSION permission."),
            "{text}"
        );
    }

    #[test]
    fn scrub_token_removes_secret_from_error_messages() {
        let leaked = "HTTP 403 for token super-secret-jwt-999 denied";
        let scrubbed = scrub_token(leaked, Some("super-secret-jwt-999"));
        assert!(!scrubbed.contains("super-secret-jwt-999"));
        assert!(scrubbed.contains("****"));
    }
}
