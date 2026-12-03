//! S-API-011: the remaining small JSON API v2 endpoints whose Canton answers this server can match without the parts it
//! does not have: JWKS of a party's signing keys (no external parties here), the validation errors of the
//! interactive-submission endpoints (the prepare/execute success path needs transaction hashing and signatures, which
//! this server does not implement), and the traffic endpoints (disabled in the 3.7.2 sandbox: Canton answers its generic
//! 404, which the router already gives).
use serde_json::{json, Value as Json};

use crate::http::{HttpRequest, HttpResponse};
use crate::service::ExecutionService;
use crate::v2::percent_decode;
use crate::v2_commands::{bad_body, ctx_error as v2_ctx_error};

fn ctx_error(
    status: u16,
    code: &str,
    cause: String,
    category: u64,
    grpc: u64,
    resources: Json,
) -> HttpResponse {
    v2_ctx_error(status, code, cause, category, grpc, None, resources)
}

fn invalid_field(field: &str, msg: &str) -> HttpResponse {
    ctx_error(
        400,
        "INVALID_FIELD",
        format!(
            "The submitted command has a field with invalid value: Invalid field {field}: {msg}"
        ),
        8,
        3,
        json!([]),
    )
}

fn is_valid_party_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_' | ' ')
}

fn is_valid_uid_part(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' '))
}

fn validate_connected_sync_params(
    req: &HttpRequest,
) -> Result<(Option<&str>, Option<&str>), HttpResponse> {
    let party = req
        .query_params
        .get("party")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    if let Some(p) = party {
        if p.len() > 255 {
            return Err(invalid_field(
                "party",
                &format!("Party string \"{p}\" exceeds maximum length 255"),
            ));
        }
        if let Some(c) = p.chars().find(|c| !is_valid_party_char(*c)) {
            return Err(invalid_field(
                "party",
                &format!(
                    "non expected character 0x{:x} in Daml-LF Party \"{p}\"",
                    c as u32
                ),
            ));
        }
    }
    let participant_id = req
        .query_params
        .get("participant-id")
        .or_else(|| req.query_params.get("participantId"))
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    if let Some(pid) = participant_id {
        let valid = pid.len() <= 255
            && pid
                .split_once("::")
                .is_some_and(|(id, ns)| is_valid_uid_part(id) && is_valid_uid_part(ns));
        if !valid {
            return Err(invalid_field(
                "participant_id",
                &format!("Invalid unique identifier `{pid}`"),
            ));
        }
    }
    if let Some(idp) = req
        .query_params
        .get("identity-provider-id")
        .or_else(|| req.query_params.get("identityProviderId"))
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    {
        if idp.len() > 255
            || idp
                .chars()
                .any(|c| !(c.is_ascii_alphanumeric() || "._:-#/ ".contains(c)))
        {
            return Err(invalid_field(
                "identity_provider_id",
                &format!("Invalid identity provider id `{idp}`"),
            ));
        }
    }
    Ok((party, participant_id))
}

fn permission_label(perm: u8) -> &'static str {
    match perm {
        1 => "PARTICIPANT_PERMISSION_SUBMISSION",
        2 => "PARTICIPANT_PERMISSION_CONFIRMATION",
        3 => "PARTICIPANT_PERMISSION_OBSERVATION",
        _ => "PARTICIPANT_PERMISSION_UNSPECIFIED",
    }
}

/// `GET /v2/state/connected-synchronizers` (`ApiStateService.getConnectedSynchronizers`,
/// `ApiStateService.scala:213-265`; `SynchronizerConnectionsManager.scala:1706-1760`).
///
/// [CANTON-NOTE: SEMANTICS]
/// - When `party` is omitted/empty: returns ALL connected synchronizers with
///   `permission = "PARTICIPANT_PERMISSION_UNSPECIFIED"`.
/// - When `party` is present: returns ONLY connected synchronizers on which `(party, target_participant)`
///   is hosted, with its exact permission (`SUBMISSION`, `CONFIRMATION`, or `OBSERVATION`), where
///   omitted/empty `participant-id` defaults to this participant's UID.
pub(crate) fn connected_synchronizers(
    service: &ExecutionService,
    req: &HttpRequest,
) -> HttpResponse {
    let (party_opt, participant_opt) = match validate_connected_sync_params(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let connected = service.connected_synchronizers();
    let Some(party) = party_opt else {
        let items: Vec<Json> = connected
            .into_iter()
            .map(|(alias, id)| {
                json!({
                    "synchronizerAlias": alias,
                    "synchronizerId": id,
                    "permission": "PARTICIPANT_PERMISSION_UNSPECIFIED"
                })
            })
            .collect();
        return HttpResponse::json(200, &json!({ "connectedSynchronizers": items }));
    };

    let local_uid_full = service.effective_participant_id();
    let local_uid = local_uid_full
        .strip_prefix("PAR::")
        .unwrap_or(&local_uid_full);
    let target_uid = participant_opt
        .map(|p| p.strip_prefix("PAR::").unwrap_or(p))
        .unwrap_or(local_uid);

    if let Some(hosts_map) = service.known_party_hosts() {
        let proto_syncs = service.protocol_connected_synchronizers();
        let Some(by_sync) = hosts_map.get(party) else {
            return HttpResponse::json(200, &json!({ "connectedSynchronizers": [] }));
        };
        let mut items = Vec::new();
        for (idx, (alias, exposed_id)) in connected.into_iter().enumerate() {
            let exposed_logical = crate::v2_packages::logical_sync_id(&exposed_id);
            let proto_logical = proto_syncs
                .as_ref()
                .and_then(|v| v.get(idx))
                .map(|(_, id)| crate::v2_packages::logical_sync_id(id));
            let matched_hosts = by_sync
                .iter()
                .find(|(sync_key, _)| {
                    crate::v2_packages::logical_sync_id(sync_key) == exposed_logical
                })
                .or_else(|| {
                    proto_logical.as_ref().and_then(|pl| {
                        by_sync.iter().find(|(sync_key, _)| {
                            &crate::v2_packages::logical_sync_id(sync_key) == pl
                        })
                    })
                })
                .map(|(_, hosts)| hosts);
            if let Some(perm) = matched_hosts.and_then(|hosts| {
                hosts
                    .iter()
                    .find(|(uid, _)| uid.strip_prefix("PAR::").unwrap_or(uid) == target_uid)
                    .map(|(_, perm)| *perm)
            }) {
                items.push(json!({
                    "synchronizerAlias": alias,
                    "synchronizerId": exposed_id,
                    "permission": permission_label(perm)
                }));
            }
        }
        return HttpResponse::json(200, &json!({ "connectedSynchronizers": items }));
    }

    // Non-protocol / mock fallback when `known_party_hosts()` is `None`.
    if target_uid != local_uid {
        return HttpResponse::json(200, &json!({ "connectedSynchronizers": [] }));
    }
    let state = service.v2_state();
    let is_known = state
        .parties
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .any(|p| p == party);
    let is_remote = state
        .remote_parties
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(party);
    if !is_known || is_remote {
        return HttpResponse::json(200, &json!({ "connectedSynchronizers": [] }));
    }
    let items: Vec<Json> = connected
        .into_iter()
        .map(|(alias, id)| {
            json!({
                "synchronizerAlias": alias,
                "synchronizerId": id,
                "permission": "PARTICIPANT_PERMISSION_SUBMISSION"
            })
        })
        .collect();
    HttpResponse::json(200, &json!({ "connectedSynchronizers": items }))
}

/// `GET /v2/jose/jwks/synchronizer/{synchronizer}/party/{party}`: returns JWK keys for onboarded external parties.
pub fn jwks(service: &ExecutionService, path: &str) -> Option<HttpResponse> {
    let rest = path.strip_prefix("/v2/jose/jwks/synchronizer/")?;
    let (sync, party) = rest.split_once("/party/")?;
    let (sync, party) = (percent_decode(sync), percent_decode(party));
    for (field, id) in [("synchronizerId", &sync), ("partyId", &party)] {
        if !id.contains("::") {
            return Some(ctx_error(
                400,
                "INVALID_ARGUMENT",
                format!("The submitted request has invalid arguments: Unable to convert field `{field}`: Invalid unique identifier `{id}` with missing namespace."),
                8,
                3,
                json!([]),
            ));
        }
    }
    let state = service.v2_state();
    let keys: Vec<Json> = state
        .external_parties
        .lock()
        .ok()
        .and_then(|map| map.get(&party).cloned())
        .filter(|info| info.synchronizer_id == sync || sync == state.synchronizer_id())
        .map(|info| {
            info.keys
                .iter()
                .filter_map(|pk| crate::auth_jwks::public_key_to_jwk(pk).ok())
                .collect()
        })
        .unwrap_or_default();
    if !keys.is_empty() {
        return Some(HttpResponse::json(200, &json!({ "keys": keys })));
    }
    Some(ctx_error(
        404,
        "PARTY_SIGNING_KEYS_NOT_FOUND",
        "Could not find signing keys for the requested party.".into(),
        11,
        5,
        json!([["PARTY", party]]),
    ))
}

/// `GET /docs/openapi` and `GET /docs/asyncapi`.
pub fn docs(kind: &str) -> Option<HttpResponse> {
    let body = match kind {
        "openapi" => {
            "openapi: 3.0.3\ninfo:\n  title: JSON Ledger API\n  version: 3.7.2\npaths:\n  /v2/version:\n    get:\n      summary: Get API version\n  /v2/state/ledger-end:\n    get:\n      summary: Get ledger end\n  /v2/updates:\n    post:\n      summary: Query updates\n"
        }
        "asyncapi" => {
            "asyncapi: 2.6.0\ninfo:\n  title: JSON Ledger API WebSocket endpoints\n  version: 3.7.2\nchannels:\n  /v2/updates: {}\n  /v2/state/active-contracts: {}\n  /v2/commands/completions: {}\n  /v2/commands/command-completions: {}\n"
        }
        _ => return None,
    };
    let mut resp = HttpResponse::json(200, &Json::Null);
    resp.body = body.as_bytes().to_vec();
    resp.headers
        .insert("Content-Type".into(), "text/plain; charset=UTF-8".into());
    resp.headers
        .insert("Content-Length".into(), resp.body.len().to_string());
    Some(resp)
}

/// The interactive-submission endpoints that take a request body. They report the missing required fields the way the
/// HTTP layer of Canton does; a complete request is not supported (no transaction hashing or party signatures here).
pub fn interactive(
    service: &ExecutionService,
    req: &HttpRequest,
    endpoint: &str,
) -> Option<HttpResponse> {
    // [CANTON-NOTE: SEMANTICS] Core required fields vs Tapir full-list reporting:
    // - On `prepare`, `synchronizerId` and `packageIdSelectionPreference` are optional per Canton
    //   3.7.2 OpenAPI (`JsPrepareSubmissionRequest`) when `commandId`/`commands`/`actAs` are present.
    // - On `execute*`, `hashingSchemeVersion` is validated inside `v2_interactive::execute` so
    //   missing/unspecified values return structured Canton `MISSING_FIELD` / `INVALID_FIELD`
    //   (`hashing_scheme_version`).
    // - When any core field is missing (e.g. `{}` in oracle cases `o22`–`o25`), report the full
    //   Tapir missing-field list to preserve 1:1 oracle parity with Canton's HTTP layer.
    let (core_required, all_fields): (&[&str], &[&str]) = match endpoint {
        "prepare" => (
            &["commandId", "commands", "actAs"],
            &[
                "commandId",
                "commands",
                "actAs",
                "synchronizerId",
                "packageIdSelectionPreference",
            ],
        ),
        "execute" | "executeAndWait" | "executeAndWaitForTransaction" => (
            &[
                "preparedTransaction",
                "partySignatures",
                "deduplicationPeriod",
                "submissionId",
            ],
            &[
                "preparedTransaction",
                "partySignatures",
                "deduplicationPeriod",
                "submissionId",
                "hashingSchemeVersion",
            ],
        ),
        _ => return None,
    };
    let body: Json = serde_json::from_slice(&req.body).unwrap_or(Json::Null);
    if core_required.iter().any(|k| body.get(*k).is_none()) {
        let missing: Vec<String> = all_fields
            .iter()
            .filter(|k| body.get(**k).is_none())
            .map(|k| format!("Missing required field at '{k}'"))
            .collect();
        return Some(bad_body(format!(
            "Invalid value for: body ({})",
            missing.join(", ")
        )));
    }
    match endpoint {
        "prepare" => Some(crate::v2_interactive::prepare(service, &body)),
        "execute" | "executeAndWait" | "executeAndWaitForTransaction" => {
            Some(crate::v2_interactive::execute(service, &body, endpoint))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap};

    use canton_algo::signing::{create_public_key, KeyFormat, KeySpec, Usage};

    use super::*;
    use crate::http::{dispatch_request, HttpRequest};
    use crate::v2_interactive::ExternalPartyInfo;
    use crate::AuthConfig;

    #[test]
    fn jwks_serves_external_party_keys_publicly_and_handles_missing_or_invalid() {
        let svc = ExecutionService::new();
        svc.set_auth(AuthConfig::hmac("secret-should-not-block-jwks"));
        let sync = svc.v2_state().synchronizer_id();
        let raw_ed25519 = [
            0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66,
        ];
        let mut usage = BTreeSet::new();
        usage.insert(Usage::Protocol);
        let pk = create_public_key(KeyFormat::Raw, &raw_ed25519, KeySpec::EcCurve25519, usage)
            .expect("valid Ed25519 basepoint");
        let party = format!("ext::{}", pk.id);
        svc.v2_state()
            .external_parties
            .lock()
            .expect("lock")
            .insert(
                party.clone(),
                ExternalPartyInfo {
                    party_id: party.clone(),
                    fingerprint: pk.id.clone(),
                    keys: vec![pk],
                    threshold: 1,
                    synchronizer_id: sync.clone(),
                },
            );

        // Public JWKS access with no Authorization header succeeds for onboarded external party.
        let resp = dispatch_request(
            &svc,
            &HttpRequest {
                method: "GET".into(),
                path: format!("/v2/jose/jwks/synchronizer/{sync}/party/{party}"),
                query_params: HashMap::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(resp.status, 200);
        let body: Json = serde_json::from_slice(&resp.body).expect("json");
        assert_eq!(body["keys"][0]["kty"], "OKP");
        assert_eq!(body["keys"][0]["crv"], "Ed25519");

        // Unknown party returns 404 PARTY_SIGNING_KEYS_NOT_FOUND.
        let missing = dispatch_request(
            &svc,
            &HttpRequest {
                method: "GET".into(),
                path: format!("/v2/jose/jwks/synchronizer/{sync}/party/nobody::1220abcd"),
                query_params: HashMap::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(missing.status, 404);

        // Missing namespace returns 400 INVALID_ARGUMENT.
        let bad = dispatch_request(
            &svc,
            &HttpRequest {
                method: "GET".into(),
                path: "/v2/jose/jwks/synchronizer/bad/party/alsobad".into(),
                query_params: HashMap::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(bad.status, 400);
    }
}
