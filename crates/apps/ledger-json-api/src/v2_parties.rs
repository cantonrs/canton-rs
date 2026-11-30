//! S-API-008: `PATCH /v2/parties/{party}` (update of a party's local metadata), checked against the Canton 3.7.2 sandbox
//! by `scripts/verify-json-api.sh`.
//!
//! [CANTON-NOTE: SEMANTICS] The only mutable part of a party is its local metadata (annotations). The update mask names
//! the parts to change; every successful update raises the resource version, also when the named path changes nothing
//! (`is_local`, `party`, `identity_provider_id` are accepted and only bump the version, measured).
use serde_json::{json, Value as Json};

use crate::http::{HttpRequest, HttpResponse};
use crate::service::ExecutionService;
use crate::v2::party_json;
use crate::v2_commands::{bad_body, canton_error, Kind};

#[allow(
    clippy::too_many_arguments,
    reason = "wire builders and state handlers pass explicit field arguments directly"
)]
fn err(
    definite: bool,
    field: Option<&'static str>,
    status: u16,
    code: &str,
    cause: String,
    category: u64,
    grpc: u64,
    resources: Json,
    retry: Option<&'static str>,
) -> HttpResponse {
    canton_error(
        Kind::Ctx {
            submission: false,
            definite,
            field,
            retry,
        },
        status,
        code,
        cause,
        category,
        grpc,
        resources,
    )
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
            true,
            Some("update_mask"),
            400,
            "MISSING_FIELD",
            "The submitted command is missing a mandatory field: update_mask".into(),
            8,
            3,
            json!([]),
            None,
        );
    };
    let paths: Vec<&str> = mask
        .get("paths")
        .and_then(Json::as_array)
        .map(|a| a.iter().filter_map(Json::as_str).collect())
        .unwrap_or_default();
    let invalid = |why: &str| {
        err(
            false,
            None,
            400,
            "INVALID_PARTY_DETAILS_UPDATE_REQUEST",
            format!("Update operation for party '{party}' failed due to: {why}"),
            8,
            3,
            json!([["PARTY", party]]),
            None,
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
    let known = state
        .parties
        .lock()
        .map(|p| p.iter().any(|x| x == party))
        .unwrap_or(false);
    if !known {
        return err(
            true,
            None,
            404,
            "PARTY_NOT_FOUND",
            format!("Party: '{party}' was not found when updating a party record"),
            11,
            5,
            json!([["PARTY", party]]),
            None,
        );
    }
    let mut metas = state.party_meta.lock().expect("party meta lock");
    let own = party == state.participant_id();
    let (version, annotations) = metas
        .entry(party.to_string())
        .or_insert_with(|| (0, Default::default()));
    let sent = details
        .pointer("/localMetadata/resourceVersion")
        .and_then(Json::as_str)
        .unwrap_or("");
    let current = if own && *version == 0 {
        String::new()
    } else {
        version.to_string()
    };
    if !sent.is_empty() && sent != current {
        return err(
            false,
            None,
            409,
            "CONCURRENT_PARTY_DETAILS_UPDATE_DETECTED",
            format!("Update operation for party '{party}' failed due to a concurrent update to the same party"),
            2,
            10,
            json!([["PARTY", party]]),
            Some("1 second"),
        );
    }
    if paths
        .iter()
        .any(|p| *p == "local_metadata.annotations" || *p == "local_metadata")
    {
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
    drop(metas);
    HttpResponse::json(
        200,
        &json!({ "partyDetails": party_json(state, party, own) }),
    )
}

/// `POST` / `PATCH /v2/parties/{party}/identity-provider-id`: reassigns a party from one IDP to another.
///
/// [CANTON-NOTE: SEMANTICS] Mirrors Canton 3.7.2 `ApiPartyManagementService.updatePartyIdentityProviderId`
/// (`ApiPartyManagementService.scala:605-655`) and `InMemoryPartyRecordStore.updatePartyRecordIdp`
/// (`InMemoryPartyRecordStore.scala:123-159`): validates `party`, verifies `sourceIdentityProviderId`
/// exists and matches the party's current IDP, verifies `targetIdentityProviderId` exists and is active,
/// updates `party_idp`, bumps `local_metadata.resource_version`, and returns `{}`.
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
            true,
            Some("party"),
            400,
            "MISSING_FIELD",
            "The submitted command is missing a mandatory field: party".into(),
            8,
            3,
            json!([]),
            None,
        );
    }
    if let Some(body_party) = body
        .get("party")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
    {
        if body_party != party {
            return err(
                false,
                None,
                400,
                "INVALID_ARGUMENT",
                format!(
                    "The submitted request has invalid arguments: {party} does not match party in body {body_party}"
                ),
                8,
                3,
                json!([]),
                None,
            );
        }
    }
    if let Some(c) = party
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_' | ' ')))
    {
        return err(
            false,
            Some("party"),
            400,
            "INVALID_ARGUMENT",
            format!(
                "The submitted request has invalid arguments: non expected character 0x{:x} in Daml-LF Party \"{party}\"",
                c as u32
            ),
            8,
            3,
            json!([]),
            None,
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
        return err(
            false,
            None,
            400,
            "INVALID_ARGUMENT",
            format!("Provided identity_provider_id Id({source}) has not been found."),
            8,
            3,
            json!([]),
            None,
        );
    }
    match crate::v2_idps::status(service, &target) {
        None => {
            return err(
                false,
                None,
                400,
                "INVALID_ARGUMENT",
                format!("Provided identity_provider_id Id({target}) has not been found."),
                8,
                3,
                json!([]),
                None,
            );
        }
        Some(false) => {
            return err(
                false,
                None,
                400,
                "INVALID_ARGUMENT",
                format!("Identity provider Id({target}) is deactivated."),
                8,
                3,
                json!([]),
                None,
            );
        }
        Some(true) => {}
    }
    let state = service.v2_state();
    let not_found = || {
        err(
            true,
            None,
            404,
            "PARTY_NOT_FOUND",
            format!("Party: '{party}' was not found when updating party's identity provider"),
            11,
            5,
            json!([["PARTY", party]]),
            None,
        )
    };
    let Ok(parties) = state.parties.lock() else {
        return err(
            false,
            None,
            500,
            "INTERNAL_ERROR",
            "parties lock poisoned".into(),
            4,
            13,
            json!([]),
            None,
        );
    };
    let known = parties.iter().any(|x| x == party);
    drop(parties);
    let is_remote = state
        .remote_parties
        .lock()
        .map(|r| r.contains(party))
        .unwrap_or(false);
    if !known || is_remote {
        return not_found();
    }
    let Ok(mut idp_map) = state.party_idp.lock() else {
        return err(
            false,
            None,
            500,
            "INTERNAL_ERROR",
            "party_idp lock poisoned".into(),
            4,
            13,
            json!([]),
            None,
        );
    };
    let current_idp = idp_map.get(party).map(String::as_str).unwrap_or("");
    if current_idp != source {
        return not_found();
    }
    let Ok(mut metas) = state.party_meta.lock() else {
        return err(
            false,
            None,
            500,
            "INTERNAL_ERROR",
            "party_meta lock poisoned".into(),
            4,
            13,
            json!([]),
            None,
        );
    };
    if target.is_empty() {
        idp_map.remove(party);
    } else {
        idp_map.insert(party.to_string(), target);
    }
    let (version, _) = metas
        .entry(party.to_string())
        .or_insert_with(|| (0, Default::default()));
    *version += 1;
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

        let get_resp = crate::v2::route(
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
        let get_body: Json = serde_json::from_slice(&get_resp.body).expect("json");
        assert_eq!(
            get_body["partyDetails"][0]["identityProviderId"],
            "idp-active"
        );
        assert_eq!(
            get_body["partyDetails"][0]["localMetadata"]["resourceVersion"],
            "1"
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
