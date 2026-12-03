//! Party management gRPC adapters backed by the shared JSON API dispatcher.

use std::collections::{BTreeSet, HashMap};

use ledger_json_api::{dispatch_request, ExecutionService, HttpRequest};
use prost_reflect::{DynamicMessage, MethodDescriptor};
use serde_json::Value as Json;
use tonic::Status;

use crate::convert::canton_to_proto;
use crate::server::{from_json, status_of};
use crate::table;

/// Handles `admin.PartyManagementService/GetParties` by forwarding each distinct requested party
/// to `GET /v2/parties/{party}` with optional `identity-provider-id`.
///
/// [CANTON-NOTE: SEMANTICS] Canton 3.7.2 `ApiPartyManagementService.getParties`
/// (`ApiPartyManagementService.scala:150-180`) and `PartyStorageBackendTemplate.parties`
/// (`PartyStorageBackendTemplate.scala:101-110`) deduplicate requested parties, apply
/// `identity_provider_id` blinding (`ApiPartyManagementService.scala:1149-1168`), and
/// silently omit unknown parties while rejecting invalid party identifiers with `INVALID_ARGUMENT`.
/// `JsPartyManagementService.getPartyEndpoint` (`JsPartyManagementService.scala:218-224`)
/// forwards `identity-provider-id` as a query parameter on `/v2/parties/{party}`.
pub(crate) fn get_parties(
    ledger: &ExecutionService,
    method: &MethodDescriptor,
    req: &Json,
    authorization: Option<&str>,
    traceparent: Option<&str>,
    otel_parent: Option<&str>,
) -> Result<Vec<DynamicMessage>, Status> {
    let mut query_params = HashMap::new();
    if let Some(idp) = req
        .get("identityProviderId")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
    {
        query_params.insert("identity-provider-id".to_string(), idp.to_string());
    }

    let mut headers = HashMap::with_capacity(4);
    headers.insert(
        ledger_json_api::observability::VIA_GRPC_HEADER.to_string(),
        "1".to_string(),
    );
    if let Some(auth) = authorization {
        headers.insert("authorization".to_string(), auth.to_string());
    }
    if let Some(t) = traceparent.and_then(ledger_json_api::trace_context::parse_traceparent) {
        headers.insert("traceparent".to_string(), t.canonical());
    }
    if let Some(parent) = otel_parent {
        headers.insert(
            ledger_json_api::trace_context::OTEL_PARENT_HEADER.to_string(),
            parent.to_string(),
        );
    }

    let mut details: Vec<Json> = Vec::new();
    let mut seen = BTreeSet::new();
    for p in req
        .get("parties")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
    {
        let party = p.as_str().unwrap_or("");
        if !seen.insert(party) {
            continue;
        }
        let http = HttpRequest {
            method: "GET".into(),
            path: format!("/v2/parties/{}", table::encode(party)),
            query_params: query_params.clone(),
            headers: headers.clone(),
            body: Vec::new(),
        };
        let resp = dispatch_request(ledger, &http);
        if resp.status >= 400 {
            return Err(status_of(resp.status, &resp.body));
        }
        let parsed: Json = serde_json::from_slice(&resp.body).unwrap_or(Json::Null);
        details.extend(
            parsed["partyDetails"]
                .as_array()
                .cloned()
                .unwrap_or_default(),
        );
    }
    let out = serde_json::json!({ "partyDetails": details });
    Ok(vec![from_json(
        &method.output(),
        canton_to_proto(&method.output(), &out),
    )?])
}
