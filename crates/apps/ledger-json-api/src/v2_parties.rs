//! S-API-008 / U-75: `/v2/parties` endpoints (`ListKnownParties`, `GetParties`, `AllocateParty`,
//! `UpdatePartyDetails`, `UpdatePartyIdentityProviderId`), checked against Canton 3.7.2.
//!
//! [CANTON-NOTE: SEMANTICS] Reads merge `V2State.parties` with `ExecutionService::known_party_hosts()`
//! (from `canton-participant` topology trackers, including remote parties, implicit/onboarding hosts,
//! and participant admin parties) without polluting `V2State.parties`.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;

use serde_json::{json, Value as Json};

use crate::http::{HttpRequest, HttpResponse};
use crate::service::ExecutionService;
use crate::v2::{decode_page_token, namespace, page_token, V2State};
use crate::v2_commands::{bad_body, canton_error, Kind};

type KnownPartyHosts = BTreeMap<String, BTreeMap<String, Vec<(String, u8)>>>;

struct ErrCtx {
    definite: bool,
    field: Option<&'static str>,
    retry: Option<&'static str>,
}

fn err(
    ctx: ErrCtx,
    status: u16,
    code: &str,
    cause: String,
    category: u64,
    grpc: u64,
    resources: Json,
) -> HttpResponse {
    canton_error(
        Kind::Ctx {
            submission: false,
            definite: ctx.definite,
            field: ctx.field,
            retry: ctx.retry,
        },
        status,
        code,
        cause,
        category,
        grpc,
        resources,
    )
}

fn internal_error(msg: &str) -> HttpResponse {
    err(
        ErrCtx {
            definite: false,
            field: None,
            retry: None,
        },
        500,
        "INTERNAL_ERROR",
        msg.to_string(),
        4,
        13,
        json!([]),
    )
}

fn invalid_argument_cause(why: &str) -> HttpResponse {
    err(
        ErrCtx {
            definite: true,
            field: None,
            retry: None,
        },
        400,
        "INVALID_ARGUMENT",
        format!("The submitted request has invalid arguments: {why}"),
        8,
        3,
        json!([]),
    )
}

fn invalid_field_cause(field: &str, why: &str) -> HttpResponse {
    err(
        ErrCtx {
            definite: true,
            field: None,
            retry: None,
        },
        400,
        "INVALID_FIELD",
        format!(
            "The submitted command has a field with invalid value: Invalid field {field}: {why}"
        ),
        8,
        3,
        json!([]),
    )
}

/// [CANTON-NOTE: SEMANTICS] Canton 3.7.2 `Authorizer.authorizationErrorAsGrpc` (`Authorizer.scala:123-128`)
/// validates `identity_provider_id` in the authorization layer before `ApiPartyManagementService`,
/// returning `INVALID_TOKEN` (`AuthorizationChecksErrors.InvalidToken.InvalidField`).
fn invalid_token_field_cause(field: &str, why: &str) -> HttpResponse {
    err(
        ErrCtx {
            definite: true,
            field: None,
            retry: None,
        },
        400,
        "INVALID_TOKEN",
        format!("The submitted token has a field with invalid value: Invalid field {field}: {why}"),
        8,
        3,
        json!([]),
    )
}

fn error_body(code: &str, cause: &str, grpc: u64, context: Json) -> Json {
    json!({
        "code": code,
        "cause": cause,
        "correlationId": null,
        "traceId": "0000000000000000",
        "context": context,
        "resources": [],
        "errorCategory": 8,
        "grpcCodeValue": grpc,
        "retryInfo": null,
        "definiteAnswer": null
    })
}

/// The characters Daml-LF allows in a party identifier (letters, digits, `:`, `-`, `_` and space).
fn invalid_party_char(hint: &str) -> Option<char> {
    hint.chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_' | ' ')))
}

fn validate_party_str(party: &str) -> Result<(), HttpResponse> {
    if party.is_empty() {
        return Err(invalid_argument_cause("Party string must not be empty"));
    }
    if party.len() > 255 {
        return Err(invalid_argument_cause(&format!(
            "Party string \"{party}\" exceeds maximum length 255"
        )));
    }
    if let Some(c) = invalid_party_char(party) {
        return Err(invalid_argument_cause(&format!(
            "non expected character 0x{:x} in Daml-LF Party \"{party}\"",
            c as u32
        )));
    }
    Ok(())
}

fn validate_optional_idp(idp: &str) -> Result<(), HttpResponse> {
    if idp.is_empty() {
        return Ok(());
    }
    if idp.len() > 255 {
        return Err(invalid_token_field_cause(
            "identity_provider_id",
            "String length exceeds maximum length 255",
        ));
    }
    if let Some(c) = idp
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || "._:-#/ ".contains(*c)))
    {
        return Err(invalid_token_field_cause(
            "identity_provider_id",
            &format!(
                "non expected character 0x{:x} in Daml-LF Ledger String \"{idp}\"",
                c as u32
            ),
        ));
    }
    Ok(())
}

/// Validates `filter-party` per `ApiPartyManagementService.parsePartyFilter` (`ApiPartyManagementService.scala:183-195`):
/// empty is `None`, non-empty must satisfy `Ref.Party` + `String185` (`<= 185` chars).
fn parse_filter_party(raw: Option<&str>) -> Result<Option<String>, HttpResponse> {
    let Some(s) = raw.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if let Some(c) = invalid_party_char(s) {
        return Err(invalid_field_cause(
            "filterString",
            &format!(
                "non expected character 0x{:x} in Daml-LF Party \"{s}\"",
                c as u32
            ),
        ));
    }
    if s.len() > 185 {
        return Err(invalid_field_cause(
            "filterString",
            &format!("String length {} exceeds maximum length 185", s.len()),
        ));
    }
    Ok(Some(s.to_string()))
}

/// Decodes and validates a `ListKnownParties` page token (`ApiPartyManagementService.scala:1214-1245`).
fn decode_party_page_token(token: &str) -> Result<Option<String>, HttpResponse> {
    if token.is_empty() {
        return Ok(None);
    }
    let Some(party) = decode_page_token(token) else {
        return Err(invalid_argument_cause("Invalid page token"));
    };
    if party.is_empty() || party.len() > 255 || invalid_party_char(&party).is_some() {
        return Err(invalid_argument_cause("Invalid page token"));
    }
    Ok(Some(party))
}

/// Deterministic lexicographical union `V2State.parties ∪ known_party_hosts.keys()`.
///
/// [CANTON-NOTE: SEMANTICS] Mirrors Canton 3.7.2 `PartyStorageBackendTemplate.scala:81-90`:
/// `ORDER BY page.party` over all known parties without mutating `V2State.parties` (which remains
/// local-assigned for wildcard filters and metrics).
fn merged_parties(
    state: &V2State,
    hosts: Option<&KnownPartyHosts>,
) -> Result<BTreeSet<String>, HttpResponse> {
    let parties = state
        .parties
        .lock()
        .map_err(|_| internal_error("parties lock poisoned"))?;
    let mut all: BTreeSet<String> = parties.iter().cloned().collect();
    if let Some(h) = hosts {
        all.extend(h.keys().cloned());
    }
    Ok(all)
}

/// Computes `isLocal` per Canton 3.7.2 `PartyStorageBackendTemplate.scala:60-80`:
/// when `hosts` knows `party`, `true` iff `local_uid` appears on any connected synchronizer
/// (any non-revoked permission including `Observation` and `Onboarding`); otherwise falls back
/// to `!V2State.remote_parties.contains(party)`.
fn is_party_local(
    state: &V2State,
    local_uid: &str,
    hosts: Option<&KnownPartyHosts>,
    party: &str,
) -> Result<bool, HttpResponse> {
    if let Some(by_sync) = hosts.and_then(|h| h.get(party)) {
        return Ok(by_sync
            .values()
            .any(|ps| ps.iter().any(|(uid, _)| uid == local_uid)));
    }
    let remote = state
        .remote_parties
        .lock()
        .map_err(|_| internal_error("remote_parties lock poisoned"))?;
    Ok(!remote.contains(party))
}

/// Renders `PartyDetails` JSON applying Canton 3.7.2 `ApiPartyManagementService.blindAndConvertToProto`
/// (`ApiPartyManagementService.scala:1149-1180`):
/// 1. Record exists and its `identityProviderId == requested_idp`: return `isLocal`, `localMetadata`, `identityProviderId`.
/// 2. `requested_idp` is default (`""`): preserve `isLocal`, blank `localMetadata` (`resourceVersion: ""`, `annotations: {}`) and `identityProviderId: ""`.
/// 3. Non-default `requested_idp` differing from record (or no record): mask `isLocal: false`, blank `localMetadata` and `identityProviderId: ""`.
pub(crate) fn party_json_with_idp(
    state: &V2State,
    party: &str,
    is_local: bool,
    requested_idp: &str,
) -> Result<Json, HttpResponse> {
    let meta_entry = state
        .party_meta
        .lock()
        .map_err(|_| internal_error("party_meta lock poisoned"))?
        .get(party)
        .cloned();
    let idp_entry = state
        .party_idp
        .lock()
        .map_err(|_| internal_error("party_idp lock poisoned"))?
        .get(party)
        .cloned();
    let has_record = meta_entry.is_some() || idp_entry.is_some();
    let record_idp = idp_entry.as_deref().unwrap_or("");
    let (masked_local, version, annotations, shown_idp) =
        if has_record && record_idp == requested_idp {
            let (version, annotations) = meta_entry
                .map(|(v, a)| (v.to_string(), a))
                .unwrap_or_default();
            (is_local, version, annotations, record_idp.to_string())
        } else if requested_idp.is_empty() {
            (is_local, String::new(), BTreeMap::new(), String::new())
        } else {
            (false, String::new(), BTreeMap::new(), String::new())
        };
    Ok(json!({
        "party": party,
        "isLocal": masked_local,
        "localMetadata": { "resourceVersion": version, "annotations": annotations },
        "identityProviderId": shown_idp
    }))
}

/// `GET /v2/parties` (`ApiPartyManagementService.listKnownParties`, `ApiPartyManagementService.scala:197-251`).
pub(crate) fn list(service: &ExecutionService, req: &HttpRequest) -> HttpResponse {
    let after = match req.query_params.get("pageToken").map(String::as_str) {
        Some(t) => match decode_party_page_token(t) {
            Ok(p) => p,
            Err(resp) => return resp,
        },
        None => None,
    };
    let page_size: usize = match req.query_params.get("pageSize").map(String::as_str) {
        None => 10_000,
        Some(raw) => match raw.parse::<i64>() {
            Err(_) => {
                return bad_body(format!(
                    "Invalid value for: query parameter pageSize (Cannot parse {raw:?} as integer)"
                ));
            }
            Ok(n) if n < 0 => return invalid_argument_cause("Page size must be non-negative"),
            Ok(n) if n > 10_000 => {
                return invalid_argument_cause(
                    "Page size must not exceed the server's maximum of 10000",
                );
            }
            Ok(0) => 10_000,
            Ok(n) => usize::try_from(n).unwrap_or(10_000),
        },
    };
    let requested_idp = req
        .query_params
        .get("identity-provider-id")
        .map(String::as_str)
        .unwrap_or("");
    if let Err(resp) = validate_optional_idp(requested_idp) {
        return resp;
    }
    let filter_party =
        match parse_filter_party(req.query_params.get("filter-party").map(String::as_str)) {
            Ok(f) => f,
            Err(resp) => return resp,
        };

    let state = service.v2_state();
    let hosts = service.known_party_hosts();
    let local_uid = service.effective_participant_id();
    let all = match merged_parties(state, hosts.as_ref()) {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let page: Vec<String> = all
        .into_iter()
        .filter(|p| after.as_ref().is_none_or(|a| p.as_str() > a.as_str()))
        .filter(|p| filter_party.as_deref().is_none_or(|f| p.starts_with(f)))
        .take(page_size)
        .collect();
    // [CANTON-NOTE: SEMANTICS] `ApiPartyManagementService.scala:245-248`: emit nextPageToken
    // whenever `page.len() == page_size`, even if zero entries remain after `page`.
    let next = if page.len() < page_size {
        String::new()
    } else {
        page.last().map(|last| page_token(last)).unwrap_or_default()
    };
    let mut details = Vec::with_capacity(page.len());
    for party in &page {
        let is_local = match is_party_local(state, &local_uid, hosts.as_ref(), party) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        match party_json_with_idp(state, party, is_local, requested_idp) {
            Ok(item) => details.push(item),
            Err(resp) => return resp,
        }
    }
    HttpResponse::json(
        200,
        &json!({
            "partyDetails": details,
            "nextPageToken": next
        }),
    )
}

/// `GET /v2/parties/{party}` (`JsPartyManagementService.getParty`, `JsPartyManagementService.scala:88-105, 218-224`).
pub(crate) fn get(service: &ExecutionService, req: &HttpRequest, path_party: &str) -> HttpResponse {
    let requested_idp = req
        .query_params
        .get("identity-provider-id")
        .map(String::as_str)
        .unwrap_or("");
    if let Err(resp) = validate_optional_idp(requested_idp) {
        return resp;
    }
    let mut requested = BTreeSet::new();
    if let Err(resp) = validate_party_str(path_party) {
        return resp;
    }
    requested.insert(path_party.to_string());
    if let Some(extra) = req.query_params.get("parties") {
        for p in extra
            .split(['\x1f', ','])
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Err(resp) = validate_party_str(p) {
                return resp;
            }
            requested.insert(p.to_string());
        }
    }
    let state = service.v2_state();
    let hosts = service.known_party_hosts();
    let local_uid = service.effective_participant_id();
    let all = match merged_parties(state, hosts.as_ref()) {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let mut found = Vec::new();
    for party in requested {
        if !all.contains(&party) {
            continue;
        }
        let is_local = match is_party_local(state, &local_uid, hosts.as_ref(), &party) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        match party_json_with_idp(state, &party, is_local, requested_idp) {
            Ok(item) => found.push(item),
            Err(resp) => return resp,
        }
    }
    HttpResponse::json(200, &json!({ "partyDetails": found }))
}

/// `POST /v2/parties` (`ApiPartyManagementService.allocateParty`).
pub(crate) fn allocate(service: &ExecutionService, req: &HttpRequest) -> HttpResponse {
    let Ok(body) = serde_json::from_slice::<Json>(&req.body) else {
        return bad_body("Invalid value for: body".to_string());
    };
    let state = service.v2_state();
    let raw_hint = body["partyIdHint"].as_str().unwrap_or("");
    // [CANTON-NOTE: SEMANTICS] Canton PartyId requires a non-empty hint prefix before
    // `::<fingerprint>`. When `partyIdHint` is omitted or empty, generate a deterministic
    // unique non-empty prefix so `POST /v2/parties` never allocates malformed `::<fp>`.
    let generated_hint;
    let hint = if raw_hint.is_empty() {
        generated_hint = format!(
            "party-{}",
            state.submission_seq.fetch_add(1, Ordering::SeqCst)
        );
        generated_hint.as_str()
    } else {
        raw_hint
    };
    if let Some(c) = invalid_party_char(hint) {
        return HttpResponse::json(
            400,
            &error_body(
                "INVALID_ARGUMENT",
                &format!(
                    "The submitted request has invalid arguments: non expected character 0x{:x} in Daml-LF Party \"{hint}\"",
                    c as u32
                ),
                3,
                json!({
                    "participant": format!("'{}'", state.participant_id().split("::").next().unwrap_or("")),
                    "parties": format!("['{hint}']"),
                    "category": "8",
                    "tid": "0000000000000000",
                    "definite_answer": "false"
                }),
            ),
        );
    }
    let idp = body["identityProviderId"].as_str().unwrap_or("");
    if let Err(resp) = validate_optional_idp(idp) {
        return resp;
    }
    if !idp.is_empty() && !crate::v2_idps::exists(service, idp) {
        return invalid_argument_cause(&format!(
            "Provided identity_provider_id Id({idp}) has not been found."
        ));
    }
    let id = match service.protocol_party(hint) {
        Some(Ok(id)) => id,
        Some(Err(e)) => {
            return HttpResponse::json(500, &error_body("INTERNAL", &e.to_string(), 13, json!({})))
        }
        None => format!("{hint}::{}", namespace()),
    };
    let emits_runtime = service.emits_runtime_topology_events();
    if emits_runtime {
        let local_uid = service.effective_participant_id();
        if let Err(msg) = crate::v2_topology_events::wait_for_party_authorization(
            service,
            &id,
            &local_uid,
            std::time::Duration::from_secs(120),
        ) {
            return internal_error(&msg);
        }
    }
    let inserted_party = if let Ok(mut parties) = state.parties.lock() {
        if !parties.contains(&id) {
            parties.push(id.clone());
            true
        } else {
            false
        }
    } else {
        false
    };
    if inserted_party && !emits_runtime {
        crate::v2_topology_events::record_party_authorization(
            service,
            None,
            vec![crate::v2_topology_events::StoredTopologyEvent {
                party_id: id.clone(),
                participant_id: state.participant_id(),
                kind: crate::v2_topology_events::TopologyAuthorizationKind::Added(1),
            }],
            3,
        );
    }
    if let Ok(mut api) = state.api_parties.lock() {
        api.insert(id.clone());
    }
    if !idp.is_empty() {
        if let Ok(mut idp_map) = state.party_idp.lock() {
            idp_map.insert(id.clone(), idp.to_string());
        }
    }
    // [CANTON-NOTE: SEMANTICS] The party record the official participant creates with the party carries the annotations of the request
    // (`localMetadata.annotations`) at resource version 0.
    let annotations: BTreeMap<String, String> = body
        .pointer("/localMetadata/annotations")
        .and_then(Json::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
        .collect();
    if let Ok(mut meta) = state.party_meta.lock() {
        meta.entry(id.clone()).or_insert((0, annotations));
    }
    match party_json_with_idp(state, &id, true, idp) {
        Ok(details) => HttpResponse::json(200, &json!({ "partyDetails": details })),
        Err(resp) => resp,
    }
}

/// `PATCH /v2/parties/{party}`.
pub fn update(service: &ExecutionService, req: &HttpRequest, party: &str) -> HttpResponse {
    let Ok(body) = serde_json::from_slice::<Json>(&req.body) else {
        return bad_body("Invalid value for: body".to_string());
    };
    let details = body.get("partyDetails").filter(|d| d.is_object());
    let body_party = details.and_then(|d| d.get("party")).and_then(Json::as_str);
    if body_party != Some(party) {
        // Canton renders the body as a Scala `Option[PartyDetails(party, isLocal, Option[meta], identityProviderId)]`;
        // only a body without local metadata was measured
        let shown = details.map_or("None".to_string(), |d| {
            format!(
                "Some(PartyDetails({},{},None,{}))",
                body_party.unwrap_or(""),
                d.get("isLocal").and_then(Json::as_bool).unwrap_or(false),
                d.get("identityProviderId")
                    .and_then(Json::as_str)
                    .unwrap_or("")
            )
        });
        return canton_error(
            Kind::Preprocessing,
            400,
            "INVALID_ARGUMENT",
            format!(
                "The submitted request has invalid arguments: {party} does not match party in body {shown}"
            ),
            8,
            3,
            json!([]),
        );
    }
    let details = details.cloned().unwrap_or(Json::Null);
    let Some(mask) = body.get("updateMask").filter(|m| m.is_object()) else {
        return err(
            ErrCtx {
                definite: true,
                field: Some("update_mask"),
                retry: None,
            },
            400,
            "MISSING_FIELD",
            "The submitted command is missing a mandatory field: update_mask".into(),
            8,
            3,
            json!([]),
        );
    };
    let paths: Vec<&str> = mask
        .get("paths")
        .and_then(Json::as_array)
        .map(|a| a.iter().filter_map(Json::as_str).collect())
        .unwrap_or_default();
    let invalid = |why: &str| {
        err(
            ErrCtx {
                definite: false,
                field: None,
                retry: None,
            },
            400,
            "INVALID_PARTY_DETAILS_UPDATE_REQUEST",
            format!("Update operation for party '{party}' failed due to: {why}"),
            8,
            3,
            json!([["PARTY", party]]),
        )
    };
    if paths.is_empty() {
        return invalid("The update mask contains no entries");
    }
    const KNOWN: [&str; 5] = [
        "local_metadata.annotations",
        "local_metadata",
        "is_local",
        "party",
        "identity_provider_id",
    ];
    if let Some(bad) = paths.iter().find(|p| !KNOWN.contains(p)) {
        return invalid(&format!(
            "The update path: '{bad}' points to an unknown field."
        ));
    }
    let state = service.v2_state();
    let hosts = service.known_party_hosts();
    let local_uid = service.effective_participant_id();
    let all = match merged_parties(state, hosts.as_ref()) {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let party_not_found = || {
        err(
            ErrCtx {
                definite: true,
                field: None,
                retry: None,
            },
            404,
            "PARTY_NOT_FOUND",
            format!("Party: '{party}' was not found when updating a party record"),
            11,
            5,
            json!([["PARTY", party]]),
        )
    };
    if !all.contains(party) {
        return party_not_found();
    }
    let is_local = match is_party_local(state, &local_uid, hosts.as_ref(), party) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Ok(idp_map) = state.party_idp.lock() else {
        return internal_error("party_idp lock poisoned");
    };
    let current_idp = idp_map.get(party).map(String::as_str).unwrap_or("");
    // [CANTON-NOTE: SEMANTICS] `ApiPartyManagementService.scala:556-573`: `is_local` is immutable
    // and `identity_provider_id` must be changed via `UpdatePartyIdentityProviderId`.
    if paths.contains(&"is_local")
        && details
            .get("isLocal")
            .and_then(Json::as_bool)
            .unwrap_or(false)
            != is_local
    {
        return invalid("Update request attempted to modify not-modifiable 'is_local' attribute");
    }
    let body_idp = details
        .get("identityProviderId")
        .and_then(Json::as_str)
        .unwrap_or("");
    if body_idp != current_idp {
        return invalid("Use UpdatePartyIdentityProviderId to change identity provider IDs");
    }
    let current_idp_owned = current_idp.to_string();
    let has_idp_record = idp_map.contains_key(party);
    drop(idp_map);

    let Ok(mut metas) = state.party_meta.lock() else {
        return internal_error("party_meta lock poisoned");
    };
    let has_record = metas.contains_key(party) || has_idp_record;
    // [CANTON-NOTE: SEMANTICS] `PersistentPartyRecordStore.updatePartyRecord`
    // (`PersistentPartyRecordStore.scala:96-116`): creating a missing party record is permitted ONLY
    // when the party is `isLocal` under the unified G1+G1b definition; remote parties without an
    // existing record fail with `PARTY_NOT_FOUND`.
    if !has_record && !is_local {
        return party_not_found();
    }
    let own = party == local_uid;
    let sent = details
        .pointer("/localMetadata/resourceVersion")
        .and_then(Json::as_str)
        .unwrap_or("");
    let current = metas
        .get(party)
        .map(|(v, _)| {
            if own && *v == 0 {
                String::new()
            } else {
                v.to_string()
            }
        })
        .unwrap_or_default();
    if !sent.is_empty() && sent != current {
        return err(
            ErrCtx {
                definite: false,
                field: None,
                retry: Some("1 second"),
            },
            409,
            "CONCURRENT_PARTY_DETAILS_UPDATE_DETECTED",
            format!("Update operation for party '{party}' failed due to a concurrent update to the same party"),
            2,
            10,
            json!([["PARTY", party]]),
        );
    }
    let update_annotations = paths
        .iter()
        .any(|p| *p == "local_metadata.annotations" || *p == "local_metadata");
    if let Some((version, annotations)) = metas.get_mut(party) {
        if update_annotations {
            // annotations merge: a key with an empty value is removed, the others are set; the rest stay
            for (k, v) in details
                .pointer("/localMetadata/annotations")
                .and_then(Json::as_object)
                .into_iter()
                .flatten()
            {
                match v.as_str() {
                    Some("") | None => {
                        annotations.remove(k);
                    }
                    Some(s) => {
                        annotations.insert(k.clone(), s.to_string());
                    }
                }
            }
        }
        *version += 1;
    } else {
        let mut annotations = BTreeMap::new();
        if update_annotations {
            for (k, v) in details
                .pointer("/localMetadata/annotations")
                .and_then(Json::as_object)
                .into_iter()
                .flatten()
            {
                if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
                    annotations.insert(k.clone(), s.to_string());
                }
            }
        }
        metas.insert(party.to_string(), (0, annotations));
    }
    drop(metas);
    if let Ok(mut api) = state.api_parties.lock() {
        api.insert(party.to_string());
    }
    match party_json_with_idp(state, party, is_local, &current_idp_owned) {
        Ok(details) => HttpResponse::json(200, &json!({ "partyDetails": details })),
        Err(resp) => resp,
    }
}

/// `POST` / `PATCH /v2/parties/{party}/identity-provider-id`: reassigns a party from one IDP to another.
///
/// [CANTON-NOTE: SEMANTICS] Mirrors Canton 3.7.2 `ApiPartyManagementService.updatePartyIdentityProviderId`
/// (`ApiPartyManagementService.scala:605-655`) and `PersistentPartyRecordStore.updatePartyRecordIdp`
/// (`PersistentPartyRecordStore.scala:124-169`): validates `party`, verifies `sourceIdentityProviderId`
/// exists and matches the party's current IDP, verifies `targetIdentityProviderId` exists and is active,
/// creates a missing party record ONLY when `isLocal`, updates `party_idp`, bumps `resource_version`, and returns `{}`.
pub fn update_identity_provider_id(
    service: &ExecutionService,
    req: &HttpRequest,
    party: &str,
) -> HttpResponse {
    let Ok(body) = serde_json::from_slice::<Json>(&req.body) else {
        return bad_body("Invalid value for: body".to_string());
    };
    if party.is_empty() {
        return err(
            ErrCtx {
                definite: true,
                field: Some("party"),
                retry: None,
            },
            400,
            "MISSING_FIELD",
            "The submitted command is missing a mandatory field: party".into(),
            8,
            3,
            json!([]),
        );
    }
    if let Some(body_party) = body
        .get("party")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
    {
        if body_party != party {
            return invalid_argument_cause(&format!(
                "{party} does not match party in body {body_party}"
            ));
        }
    }
    if let Some(c) = invalid_party_char(party) {
        return err(
            ErrCtx {
                definite: false,
                field: Some("party"),
                retry: None,
            },
            400,
            "INVALID_ARGUMENT",
            format!(
                "The submitted request has invalid arguments: non expected character 0x{:x} in Daml-LF Party \"{party}\"",
                c as u32
            ),
            8,
            3,
            json!([]),
        );
    }
    let field = |camel: &str, snake: &str| {
        body.get(camel)
            .or_else(|| body.get(snake))
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string()
    };
    let source = field("sourceIdentityProviderId", "source_identity_provider_id");
    let target = field("targetIdentityProviderId", "target_identity_provider_id");
    if crate::v2_idps::status(service, &source).is_none() {
        return invalid_argument_cause(&format!(
            "Provided identity_provider_id Id({source}) has not been found."
        ));
    }
    match crate::v2_idps::status(service, &target) {
        None => {
            return invalid_argument_cause(&format!(
                "Provided identity_provider_id Id({target}) has not been found."
            ));
        }
        Some(false) => {
            return invalid_argument_cause(&format!(
                "Identity provider Id({target}) is deactivated."
            ));
        }
        Some(true) => {}
    }
    let state = service.v2_state();
    let hosts = service.known_party_hosts();
    let local_uid = service.effective_participant_id();
    let all = match merged_parties(state, hosts.as_ref()) {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let not_found = || {
        err(
            ErrCtx {
                definite: true,
                field: None,
                retry: None,
            },
            404,
            "PARTY_NOT_FOUND",
            format!("Party: '{party}' was not found when updating party's identity provider"),
            11,
            5,
            json!([["PARTY", party]]),
        )
    };
    if !all.contains(party) {
        return not_found();
    }
    let is_local = match is_party_local(state, &local_uid, hosts.as_ref(), party) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Ok(mut idp_map) = state.party_idp.lock() else {
        return internal_error("party_idp lock poisoned");
    };
    let Ok(mut metas) = state.party_meta.lock() else {
        return internal_error("party_meta lock poisoned");
    };
    let has_record = metas.contains_key(party) || idp_map.contains_key(party);
    if !has_record && !is_local {
        return not_found();
    }
    let current_idp = idp_map.get(party).map(String::as_str).unwrap_or("");
    if current_idp != source {
        return not_found();
    }
    if target.is_empty() {
        idp_map.remove(party);
    } else {
        idp_map.insert(party.to_string(), target);
    }
    if let Some((version, _)) = metas.get_mut(party) {
        *version += 1;
    } else {
        metas.insert(party.to_string(), (0, BTreeMap::new()));
    }
    drop(metas);
    drop(idp_map);
    if let Ok(mut api) = state.api_parties.lock() {
        api.insert(party.to_string());
    }
    HttpResponse::json(200, &json!({}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(method: &str, path: &str, body: Json) -> HttpRequest {
        HttpRequest {
            method: method.into(),
            path: path.into(),
            query_params: Default::default(),
            headers: Default::default(),
            body: serde_json::to_vec(&body).expect("serialize body"),
        }
    }

    #[test]
    fn update_party_identity_provider_id_validates_and_persists() {
        let svc = ExecutionService::new();
        let alloc = crate::v2::route(
            &svc,
            &req("POST", "/v2/parties", json!({ "partyIdHint": "alice" })),
        )
        .expect("allocate");
        assert_eq!(alloc.status, 200);
        let alloc_body: Json = serde_json::from_slice(&alloc.body).expect("json");
        let party = alloc_body["partyDetails"]["party"]
            .as_str()
            .expect("party")
            .to_string();

        // Create active IDP and deactivated IDP.
        let active_idp = crate::v2::route(
            &svc,
            &req(
                "POST",
                "/v2/idps",
                json!({
                    "identityProviderConfig": {
                        "identityProviderId": "idp-active",
                        "issuer": "https://active.example",
                        "jwksUrl": "https://active.example/jwks",
                        "isDeactivated": false
                    }
                }),
            ),
        )
        .expect("create active idp");
        assert_eq!(active_idp.status, 200);

        let inactive_idp = crate::v2::route(
            &svc,
            &req(
                "POST",
                "/v2/idps",
                json!({
                    "identityProviderConfig": {
                        "identityProviderId": "idp-off",
                        "issuer": "https://off.example",
                        "jwksUrl": "https://off.example/jwks",
                        "isDeactivated": true
                    }
                }),
            ),
        )
        .expect("create inactive idp");
        assert_eq!(inactive_idp.status, 200);

        let path = format!("/v2/parties/{party}/identity-provider-id");

        // Negative: unknown target IDP.
        let r = crate::v2::route(
            &svc,
            &req(
                "POST",
                &path,
                json!({ "sourceIdentityProviderId": "", "targetIdentityProviderId": "nope" }),
            ),
        )
        .expect("route");
        assert_eq!(r.status, 400);

        // Negative: deactivated target IDP.
        let r = crate::v2::route(
            &svc,
            &req(
                "POST",
                &path,
                json!({ "sourceIdentityProviderId": "", "targetIdentityProviderId": "idp-off" }),
            ),
        )
        .expect("route");
        assert_eq!(r.status, 400);

        // Negative: mismatched source IDP.
        let r = crate::v2::route(
            &svc,
            &req(
                "POST",
                &path,
                json!({ "sourceIdentityProviderId": "idp-active", "targetIdentityProviderId": "" }),
            ),
        )
        .expect("route");
        assert_eq!(r.status, 404);

        // Negative: unknown party.
        let r = crate::v2::route(
            &svc,
            &req(
                "POST",
                "/v2/parties/ghost::1220deadbeef/identity-provider-id",
                json!({ "sourceIdentityProviderId": "", "targetIdentityProviderId": "idp-active" }),
            ),
        )
        .expect("route");
        assert_eq!(r.status, 404);

        // Positive: move default -> idp-active.
        let r = crate::v2::route(
            &svc,
            &req(
                "POST",
                &path,
                json!({
                    "party": party,
                    "sourceIdentityProviderId": "",
                    "targetIdentityProviderId": "idp-active"
                }),
            ),
        )
        .expect("route");
        assert_eq!(r.status, 200);
        assert_eq!(
            serde_json::from_slice::<Json>(&r.body).expect("json"),
            json!({})
        );

        // Default IDP query masks metadata/IDP while keeping isLocal = true (`ApiPartyManagementService.scala:1158`).
        let get_default = crate::v2::route(
            &svc,
            &HttpRequest {
                method: "GET".into(),
                path: format!("/v2/parties/{party}"),
                query_params: Default::default(),
                headers: Default::default(),
                body: Vec::new(),
            },
        )
        .expect("get party default idp");
        let get_default_body: Json = serde_json::from_slice(&get_default.body).expect("json");
        assert_eq!(get_default_body["partyDetails"][0]["isLocal"], true);
        assert_eq!(
            get_default_body["partyDetails"][0]["identityProviderId"],
            ""
        );
        assert_eq!(
            get_default_body["partyDetails"][0]["localMetadata"]["resourceVersion"],
            ""
        );

        // Matching IDP query exposes metadata and identityProviderId.
        let mut idp_qp = std::collections::HashMap::new();
        idp_qp.insert("identity-provider-id".into(), "idp-active".into());
        let get_resp = crate::v2::route(
            &svc,
            &HttpRequest {
                method: "GET".into(),
                path: format!("/v2/parties/{party}"),
                query_params: idp_qp,
                headers: Default::default(),
                body: Vec::new(),
            },
        )
        .expect("get party");
        let get_body: Json = serde_json::from_slice(&get_resp.body).expect("json");
        assert_eq!(get_body["partyDetails"][0]["isLocal"], true);
        assert_eq!(
            get_body["partyDetails"][0]["identityProviderId"],
            "idp-active"
        );
        assert_eq!(
            get_body["partyDetails"][0]["localMetadata"]["resourceVersion"],
            "1"
        );

        // Mismatched non-default IDP query masks isLocal = false and clears metadata/IDP.
        let mut other_qp = std::collections::HashMap::new();
        other_qp.insert("identity-provider-id".into(), "idp-off".into());
        let get_other = crate::v2::route(
            &svc,
            &HttpRequest {
                method: "GET".into(),
                path: format!("/v2/parties/{party}"),
                query_params: other_qp,
                headers: Default::default(),
                body: Vec::new(),
            },
        )
        .expect("get party other idp");
        let get_other_body: Json = serde_json::from_slice(&get_other.body).expect("json");
        assert_eq!(get_other_body["partyDetails"][0]["isLocal"], false);
        assert_eq!(get_other_body["partyDetails"][0]["identityProviderId"], "");
        assert_eq!(
            get_other_body["partyDetails"][0]["localMetadata"]["resourceVersion"],
            ""
        );

        // Positive: move idp-active -> default via PATCH.
        let r = crate::v2::route(
            &svc,
            &req(
                "PATCH",
                &path,
                json!({
                    "sourceIdentityProviderId": "idp-active",
                    "targetIdentityProviderId": ""
                }),
            ),
        )
        .expect("route");
        assert_eq!(r.status, 200);
        let get_resp2 = crate::v2::route(
            &svc,
            &HttpRequest {
                method: "GET".into(),
                path: format!("/v2/parties/{party}"),
                query_params: Default::default(),
                headers: Default::default(),
                body: Vec::new(),
            },
        )
        .expect("get party");
        let get_body2: Json = serde_json::from_slice(&get_resp2.body).expect("json");
        assert_eq!(get_body2["partyDetails"][0]["identityProviderId"], "");
        assert_eq!(
            get_body2["partyDetails"][0]["localMetadata"]["resourceVersion"],
            "2"
        );
    }
}
