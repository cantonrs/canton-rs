#![allow(clippy::unwrap_used, reason = "integration test")]

//! U-75 (`M-021`) Slice A tests for `admin.PartyManagementService` gRPC parameter forwarding,
//! `GetParties` fan-out / unknown-party omission / `identityProviderId` forwarding, and
//! HTTP `400`/`404` -> `tonic::Status` error mapping.

use std::collections::BTreeMap;
use std::sync::Arc;

use ledger_grpc_api::convert::{canton_to_proto, proto_to_canton};
use ledger_grpc_api::dynamic::DynCodec;
use ledger_grpc_api::server::{serve_listener, status_of};
use ledger_grpc_api::table::{self, Body};
use ledger_json_api::auth::sign_token;
use ledger_json_api::{AuthConfig, ExecutionService};
use prost::Message as _;
use prost_reflect::{DescriptorPool, DeserializeOptions, DynamicMessage, SerializeOptions};
use serde_json::{json, Value as Json};
use tonic::client::Grpc;
use tonic::transport::Channel;
use tonic::{Code, Request, Status};

const PACKAGE: &str = "com.daml.ledger.api.v2.";

async fn start_grpc(service: Arc<ExecutionService>) -> (Channel, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = serve_listener(service, listener).await;
    });
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    (channel, handle)
}

async fn call_unary(
    channel: &Channel,
    pool: &DescriptorPool,
    rpc: &str,
    body: Json,
    bearer_token: Option<&str>,
) -> Result<Json, Status> {
    let (svc, name) = rpc.split_once('/').unwrap();
    let method = pool
        .get_service_by_name(&format!("{PACKAGE}{svc}"))
        .and_then(|s| s.methods().find(|m| m.name() == name))
        .unwrap_or_else(|| panic!("unknown method {rpc}"));
    let opts_in = DeserializeOptions::new().deny_unknown_fields(false);
    let req_msg = DynamicMessage::deserialize_with_options(method.input(), body, &opts_in)
        .unwrap_or_else(|e| panic!("deserialize {rpc}: {e}"));
    let mut grpc = Grpc::new(channel.clone());
    grpc.ready().await.unwrap();
    let path = http::uri::PathAndQuery::try_from(format!("/{PACKAGE}{svc}/{name}")).unwrap();
    let mut req = Request::new(req_msg);
    if let Some(tok) = bearer_token {
        req.metadata_mut()
            .insert("authorization", format!("Bearer {tok}").parse().unwrap());
    }
    let resp = grpc
        .unary(req, path, DynCodec::new(method.output()))
        .await?;
    let opts_out = SerializeOptions::new()
        .skip_default_fields(false)
        .stringify_64_bit_integers(false);
    let raw = resp
        .into_inner()
        .serialize_with_options(serde_json::value::Serializer, &opts_out)
        .unwrap();
    Ok(proto_to_canton(&method.output(), &raw))
}

#[test]
fn table_plan_list_known_parties_preserves_page_size_bounds_token_idp_and_filter() {
    let omitted = table::plan(
        "admin.PartyManagementService/ListKnownParties",
        &json!({}),
        &json!({}),
    )
    .expect("ListKnownParties plan");
    assert_eq!(omitted.method, "GET");
    assert_eq!(omitted.path, "/v2/parties");
    assert!(matches!(omitted.body, Body::None));
    assert!(
        omitted.query.is_empty(),
        "expected no query params: {:?}",
        omitted.query
    );

    let explicit_zero = table::plan(
        "admin.PartyManagementService/ListKnownParties",
        &json!({ "pageSize": 0 }),
        &json!({ "pageSize": 0 }),
    )
    .expect("ListKnownParties zero pageSize");
    assert_eq!(
        explicit_zero.query,
        vec![("pageSize".to_string(), "0".to_string())]
    );

    let negative = table::plan(
        "admin.PartyManagementService/ListKnownParties",
        &json!({ "pageSize": -1 }),
        &json!({ "pageSize": -1 }),
    )
    .expect("ListKnownParties negative pageSize");
    assert_eq!(
        negative.query,
        vec![("pageSize".to_string(), "-1".to_string())]
    );

    let over_limit = table::plan(
        "admin.PartyManagementService/ListKnownParties",
        &json!({ "pageSize": 10001 }),
        &json!({ "pageSize": 10001 }),
    )
    .expect("ListKnownParties over-limit pageSize");
    assert_eq!(
        over_limit.query,
        vec![("pageSize".to_string(), "10001".to_string())]
    );

    let full = table::plan(
        "admin.PartyManagementService/ListKnownParties",
        &json!({
            "pageSize": 25,
            "pageToken": "CgphbGljZTo6MTIz",
            "identityProviderId": "idp-a",
            "filterParty": "alice"
        }),
        &json!({}),
    )
    .expect("ListKnownParties full params");
    let map: BTreeMap<String, String> = full.query.into_iter().collect();
    assert_eq!(map.get("pageSize").map(String::as_str), Some("25"));
    assert_eq!(
        map.get("pageToken").map(String::as_str),
        Some("CgphbGljZTo6MTIz")
    );
    assert_eq!(
        map.get("identity-provider-id").map(String::as_str),
        Some("idp-a")
    );
    assert_eq!(map.get("filter-party").map(String::as_str), Some("alice"));
}

#[test]
fn dynamic_message_list_known_parties_roundtrip_preserves_negative_and_filter_fields() {
    let pool = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap();
    let method = pool
        .get_service_by_name("com.daml.ledger.api.v2.admin.PartyManagementService")
        .and_then(|s| s.methods().find(|m| m.name() == "ListKnownParties"))
        .expect("ListKnownParties descriptor");
    let opts_in = DeserializeOptions::new().deny_unknown_fields(false);
    let msg = DynamicMessage::deserialize_with_options(
        method.input(),
        json!({
            "pageSize": -5,
            "pageToken": "bad-token",
            "identityProviderId": "idp-custom",
            "filterParty": "bob"
        }),
        &opts_in,
    )
    .unwrap();
    let opts_ser = SerializeOptions::new()
        .skip_default_fields(true)
        .stringify_64_bit_integers(false);
    let proto_json = msg
        .serialize_with_options(serde_json::value::Serializer, &opts_ser)
        .unwrap();
    let canton_req = proto_to_canton(&method.input(), &proto_json);
    let plan = table::plan(
        "admin.PartyManagementService/ListKnownParties",
        &canton_req,
        &proto_json,
    )
    .expect("plan");
    let map: BTreeMap<String, String> = plan.query.into_iter().collect();
    assert_eq!(map.get("pageSize").map(String::as_str), Some("-5"));
    assert_eq!(map.get("pageToken").map(String::as_str), Some("bad-token"));
    assert_eq!(
        map.get("identity-provider-id").map(String::as_str),
        Some("idp-custom")
    );
    assert_eq!(map.get("filter-party").map(String::as_str), Some("bob"));
    let _ = canton_to_proto(
        &method.output(),
        &json!({ "partyDetails": [], "nextPageToken": "" }),
    );
}

#[test]
fn status_of_maps_canton_400_and_404_errors_and_preserves_details() {
    for cause in [
        "Page size must be non-negative",
        "Page size must not exceed the server's maximum of 10000",
        "Invalid page token",
    ] {
        let body = json!({
            "code": "INVALID_ARGUMENT",
            "cause": cause,
            "correlationId": null,
            "traceId": "0000000000000000",
            "context": { "category": "8", "tid": "0000000000000000" },
            "resources": [],
            "errorCategory": 8,
            "grpcCodeValue": 3
        });
        let status = status_of(400, body.to_string().as_bytes());
        assert_eq!(status.code(), Code::InvalidArgument, "cause: {cause}");
        assert!(
            status.message().contains(cause),
            "status message `{}` missing `{cause}`",
            status.message()
        );
        let rpc_status = canton_proto::google::rpc::Status::decode(status.details())
            .expect("rpc status details");
        assert_eq!(rpc_status.code, 3);
        assert!(rpc_status.message.contains(cause));
        assert!(!rpc_status.details.is_empty());
    }

    // Fallback when HTTP 400 omits `grpcCodeValue` or uses non-Canton JSON/text
    let no_grpc_code = json!({ "code": "INVALID_ARGUMENT", "cause": "Invalid page token" });
    let s1 = status_of(400, no_grpc_code.to_string().as_bytes());
    assert_eq!(s1.code(), Code::InvalidArgument);
    assert!(s1.message().contains("Invalid page token"));

    let plain_400 = json!("Page size must be non-negative");
    let s2 = status_of(400, plain_400.to_string().as_bytes());
    assert_eq!(s2.code(), Code::InvalidArgument);
    assert!(s2.message().contains("Page size must be non-negative"));

    // HTTP 404 fallback maps to NotFound
    let body_404 = json!({
        "code": "PARTY_NOT_FOUND",
        "cause": "Party: 'ghost' was not found",
        "errorCategory": 11,
        "grpcCodeValue": 5
    });
    assert_eq!(
        status_of(404, body_404.to_string().as_bytes()).code(),
        Code::NotFound
    );
    assert_eq!(status_of(404, b"not found").code(), Code::NotFound);
    assert_eq!(
        status_of(404, json!({ "error": "missing" }).to_string().as_bytes()).code(),
        Code::NotFound
    );
}

#[tokio::test]
async fn grpc_get_parties_handles_known_unknown_empty_duplicate_and_idp() {
    let service = Arc::new(ExecutionService::new());
    let (channel, handle) = start_grpc(Arc::clone(&service)).await;
    let pool = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap();

    call_unary(
        &channel,
        &pool,
        "admin.IdentityProviderConfigService/CreateIdentityProviderConfig",
        json!({
            "identityProviderConfig": {
                "identityProviderId": "idp-a",
                "issuer": "https://idp-a.example",
                "jwksUrl": "https://idp-a.example/jwks",
                "isDeactivated": false
            }
        }),
        None,
    )
    .await
    .unwrap();

    let alloc_alice = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/AllocateParty",
        json!({ "partyIdHint": "u75-alice" }),
        None,
    )
    .await
    .unwrap();
    let alice = alloc_alice["partyDetails"]["party"]
        .as_str()
        .unwrap()
        .to_string();

    call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/UpdatePartyIdentityProviderId",
        json!({
            "party": alice,
            "sourceIdentityProviderId": "",
            "targetIdentityProviderId": "idp-a"
        }),
        None,
    )
    .await
    .unwrap();

    // Known + unknown + duplicate parties: unknown silently omitted, duplicates collapsed
    let got_mixed = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/GetParties",
        json!({
            "parties": [alice, "unknown::1220deadbeef", alice],
            "identityProviderId": "idp-a"
        }),
        None,
    )
    .await
    .unwrap();
    let details = got_mixed["partyDetails"].as_array().unwrap();
    assert_eq!(details.len(), 1);
    assert_eq!(details[0]["party"], alice);
    assert_eq!(details[0]["isLocal"], true);
    assert_eq!(details[0]["identityProviderId"], "idp-a");

    // Empty parties returns empty list without error
    let got_empty = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/GetParties",
        json!({ "parties": [] }),
        None,
    )
    .await
    .unwrap();
    assert_eq!(got_empty["partyDetails"].as_array().unwrap().len(), 0);

    // Unknown-only returns empty list without error
    let got_unknown = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/GetParties",
        json!({ "parties": ["nobody::1220deadbeef"] }),
        None,
    )
    .await
    .unwrap();
    assert_eq!(got_unknown["partyDetails"].as_array().unwrap().len(), 0);

    handle.abort();
}

#[tokio::test]
async fn grpc_party_management_rejects_unauthorized_tokens_negative_control() {
    let service = Arc::new(ExecutionService::new());
    service.set_auth(AuthConfig::hmac("u75-secret"));
    let (channel, handle) = start_grpc(Arc::clone(&service)).await;
    let pool = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap();

    // No token -> Unauthenticated
    let err_unauth = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/ListKnownParties",
        json!({}),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err_unauth.code(), Code::Unauthenticated);

    // Non-admin user token -> PermissionDenied
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let non_admin_tok = sign_token(
        "u75-secret",
        &json!({
            "sub": "ordinary-user",
            "scope": "daml_ledger_api",
            "exp": now + 120
        }),
    );
    let err_list_denied = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/ListKnownParties",
        json!({}),
        Some(&non_admin_tok),
    )
    .await
    .unwrap_err();
    assert_eq!(err_list_denied.code(), Code::PermissionDenied);

    let err_get_denied = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/GetParties",
        json!({ "parties": ["alice::1220deadbeef"] }),
        Some(&non_admin_tok),
    )
    .await
    .unwrap_err();
    assert_eq!(err_get_denied.code(), Code::PermissionDenied);

    handle.abort();
}

#[tokio::test]
async fn grpc_list_known_parties_paginates_and_roundtrips_response() {
    let service = Arc::new(ExecutionService::new());
    let (channel, handle) = start_grpc(Arc::clone(&service)).await;
    let pool = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap();

    for hint in ["u75-p1", "u75-p2", "u75-p3"] {
        call_unary(
            &channel,
            &pool,
            "admin.PartyManagementService/AllocateParty",
            json!({ "partyIdHint": hint }),
            None,
        )
        .await
        .unwrap();
    }

    let mut seen = Vec::new();
    let mut token = String::new();
    loop {
        let resp = call_unary(
            &channel,
            &pool,
            "admin.PartyManagementService/ListKnownParties",
            json!({
                "pageSize": 2,
                "pageToken": token,
            }),
            None,
        )
        .await
        .unwrap();
        let page = resp["partyDetails"].as_array().unwrap();
        assert!(page.len() <= 2);
        for d in page {
            seen.push(d["party"].as_str().unwrap().to_string());
        }
        let next = resp["nextPageToken"].as_str().unwrap_or("").to_string();
        if next.is_empty() {
            break;
        }
        token = next;
    }
    assert!(seen.iter().any(|p| p.starts_with("u75-p1::")));
    assert!(seen.iter().any(|p| p.starts_with("u75-p2::")));
    assert!(seen.iter().any(|p| p.starts_with("u75-p3::")));

    handle.abort();
}

#[tokio::test]
async fn grpc_list_known_parties_live_validation_filter_and_idp_masking() {
    let service = Arc::new(ExecutionService::new());
    let (channel, handle) = start_grpc(Arc::clone(&service)).await;
    let pool = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap();

    call_unary(
        &channel,
        &pool,
        "admin.IdentityProviderConfigService/CreateIdentityProviderConfig",
        json!({
            "identityProviderConfig": {
                "identityProviderId": "idp-live",
                "issuer": "https://idp-live.example",
                "jwksUrl": "https://idp-live.example/jwks",
                "isDeactivated": false
            }
        }),
        None,
    )
    .await
    .unwrap();

    let alpha_resp = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/AllocateParty",
        json!({ "partyIdHint": "u75-live-alpha", "identityProviderId": "idp-live" }),
        None,
    )
    .await
    .unwrap();
    let alpha = alpha_resp["partyDetails"]["party"]
        .as_str()
        .unwrap()
        .to_string();

    let beta_resp = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/AllocateParty",
        json!({ "partyIdHint": "u75-live-beta" }),
        None,
    )
    .await
    .unwrap();
    let beta = beta_resp["partyDetails"]["party"]
        .as_str()
        .unwrap()
        .to_string();

    call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/UpdatePartyDetails",
        json!({
            "partyDetails": {
                "party": alpha,
                "isLocal": true,
                "identityProviderId": "idp-live",
                "localMetadata": { "resourceVersion": "0", "annotations": { "team": "core" } }
            },
            "updateMask": "localMetadata.annotations"
        }),
        None,
    )
    .await
    .unwrap();

    // Live gRPC -> JSON validation 400 -> Status::invalid_argument
    let err_neg = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/ListKnownParties",
        json!({ "pageSize": -1 }),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err_neg.code(), Code::InvalidArgument);
    assert!(
        err_neg.message().contains("Page size must be non-negative"),
        "unexpected message: {}",
        err_neg.message()
    );

    let err_over = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/ListKnownParties",
        json!({ "pageSize": 10001 }),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err_over.code(), Code::InvalidArgument);
    assert!(
        err_over
            .message()
            .contains("Page size must not exceed the server's maximum of 10000"),
        "unexpected message: {}",
        err_over.message()
    );

    let err_tok = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/ListKnownParties",
        json!({ "pageToken": "not-base64!" }),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err_tok.code(), Code::InvalidArgument);
    assert!(
        err_tok.message().contains("Invalid page token"),
        "unexpected message: {}",
        err_tok.message()
    );

    let err_bad_party = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/GetParties",
        json!({ "parties": ["bad!party"] }),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err_bad_party.code(), Code::InvalidArgument);

    let err_bad_idp = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/ListKnownParties",
        json!({ "identityProviderId": "bad!idp" }),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err_bad_idp.code(), Code::InvalidArgument);
    assert!(
        err_bad_idp.message().contains("INVALID_TOKEN")
            && err_bad_idp.message().contains("identity_provider_id"),
        "unexpected message: {}",
        err_bad_idp.message()
    );

    // Live filterParty forwarding
    let filtered = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/ListKnownParties",
        json!({ "filterParty": "u75-live-b" }),
        None,
    )
    .await
    .unwrap();
    let filtered_list = filtered["partyDetails"].as_array().unwrap();
    assert_eq!(filtered_list.len(), 1, "expected only beta: {filtered:?}");
    assert_eq!(filtered_list[0]["party"], beta);

    // Live identityProviderId masking: alpha is visible, beta (default IDP) is masked
    let idp_listed = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/ListKnownParties",
        json!({ "filterParty": "u75-live-", "identityProviderId": "idp-live" }),
        None,
    )
    .await
    .unwrap();
    let idp_details = idp_listed["partyDetails"].as_array().unwrap();
    assert_eq!(idp_details.len(), 2);
    let alpha_view = idp_details.iter().find(|d| d["party"] == alpha).unwrap();
    let beta_view = idp_details.iter().find(|d| d["party"] == beta).unwrap();
    assert_eq!(alpha_view["isLocal"], true);
    assert_eq!(alpha_view["identityProviderId"], "idp-live");
    assert_eq!(alpha_view["localMetadata"]["annotations"]["team"], "core");
    assert_eq!(beta_view["isLocal"], false);
    assert_eq!(beta_view["identityProviderId"], "");

    handle.abort();
}
