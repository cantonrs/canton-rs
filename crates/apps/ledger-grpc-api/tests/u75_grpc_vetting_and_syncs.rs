#![allow(clippy::unwrap_used, reason = "integration test")]

//! U-75 (`M-021`) Slice B tests for `G3 · G4 · G5` gRPC wiring:
//! - `StateService/GetConnectedSynchronizers` query param forwarding (`party`, `participant-id`,
//!   `identity-provider-id`) and `ParticipantPermission` enum round-trip
//! - `PackageService/ListVettedPackages`, `InteractiveSubmissionService/GetPreferredPackages`, and
//!   `InteractiveSubmissionService/GetPreferredPackageVersion` `DynamicMessage` <-> JSON plan/convert
//!   round-trips (including `topologyStateFilter`, `packageMetadataFilter`, `vettingValidAt`,
//!   `validFromInclusive`/`validUntilExclusive`)
//! - Live gRPC error mapping (`INVALID_ARGUMENT`, `NOT_FOUND`, `FAILED_PRECONDITION`) and
//!   unauthorized-token negative controls (`UNAUTHENTICATED`, `PERMISSION_DENIED`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use ledger_grpc_api::convert::{canton_to_proto, proto_to_canton};
use ledger_grpc_api::dynamic::DynCodec;
use ledger_grpc_api::server::{build_descriptor_pool, serve_listener, status_of};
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

fn b64_encode(data: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn sample_dar_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/target/sample-contract.dar")
}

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

fn roundtrip_request_to_plan(pool: &DescriptorPool, rpc: &str, req_json: Json) -> table::Plan {
    let (svc, name) = rpc.split_once('/').unwrap();
    let method = pool
        .get_service_by_name(&format!("{PACKAGE}{svc}"))
        .and_then(|s| s.methods().find(|m| m.name() == name))
        .unwrap_or_else(|| panic!("unknown method {rpc}"));
    let opts_in = DeserializeOptions::new().deny_unknown_fields(false);
    let msg = DynamicMessage::deserialize_with_options(method.input(), req_json, &opts_in)
        .unwrap_or_else(|e| panic!("deserialize {rpc}: {e}"));
    let opts_ser = SerializeOptions::new()
        .skip_default_fields(true)
        .stringify_64_bit_integers(false);
    let proto_json = msg
        .serialize_with_options(serde_json::value::Serializer, &opts_ser)
        .unwrap();
    let canton_req = proto_to_canton(&method.input(), &proto_json);
    table::plan(rpc, &canton_req, &proto_json).unwrap_or_else(|| panic!("missing plan for {rpc}"))
}

#[test]
fn table_plan_get_connected_synchronizers_forwards_and_omits_query_params() {
    let pool = build_descriptor_pool();

    let empty =
        roundtrip_request_to_plan(&pool, "StateService/GetConnectedSynchronizers", json!({}));
    assert_eq!(empty.method, "GET");
    assert_eq!(empty.path, "/v2/state/connected-synchronizers");
    assert!(matches!(empty.body, Body::None));
    assert!(
        empty.query.is_empty(),
        "expected empty query when fields omitted, got: {:?}",
        empty.query
    );

    let full = roundtrip_request_to_plan(
        &pool,
        "StateService/GetConnectedSynchronizers",
        json!({
            "party": "alice::1220abcd",
            "participantId": "PAR::remote::1220ef01",
            "identityProviderId": "idp-x"
        }),
    );
    assert_eq!(full.method, "GET");
    assert_eq!(full.path, "/v2/state/connected-synchronizers");
    let query: BTreeMap<String, String> = full.query.into_iter().collect();
    assert_eq!(
        query.get("party").map(String::as_str),
        Some("alice::1220abcd")
    );
    assert_eq!(
        query.get("participant-id").map(String::as_str),
        Some("PAR::remote::1220ef01")
    );
    assert_eq!(
        query.get("identity-provider-id").map(String::as_str),
        Some("idp-x")
    );
}

#[test]
fn participant_permission_enum_roundtrips_through_canton_to_proto() {
    let pool = build_descriptor_pool();
    let method = pool
        .get_service_by_name("com.daml.ledger.api.v2.StateService")
        .and_then(|s| {
            s.methods()
                .find(|m| m.name() == "GetConnectedSynchronizers")
        })
        .expect("GetConnectedSynchronizers descriptor");

    let permissions = [
        ("PARTICIPANT_PERMISSION_UNSPECIFIED", 0),
        ("PARTICIPANT_PERMISSION_SUBMISSION", 1),
        ("PARTICIPANT_PERMISSION_CONFIRMATION", 2),
        ("PARTICIPANT_PERMISSION_OBSERVATION", 3),
    ];

    let canton_resp = json!({
        "connectedSynchronizers": permissions.iter().enumerate().map(|(i, (perm, _))| json!({
            "synchronizerAlias": format!("sync-{i}"),
            "synchronizerId": format!("sync-{i}::1220{:04x}", i + 1),
            "permission": perm
        })).collect::<Vec<_>>()
    });
    let proto_json = canton_to_proto(&method.output(), &canton_resp);
    let opts_in = DeserializeOptions::new().deny_unknown_fields(false);
    let msg = DynamicMessage::deserialize_with_options(method.output(), proto_json, &opts_in)
        .expect("deserialize GetConnectedSynchronizersResponse");

    // Re-encode and decode protobuf wire bytes to verify enum numbers on the wire.
    let wire = msg.encode_to_vec();
    let decoded = DynamicMessage::decode(method.output(), wire.as_slice()).unwrap();
    let opts_out = SerializeOptions::new()
        .skip_default_fields(false)
        .stringify_64_bit_integers(false);
    let serialized = decoded
        .serialize_with_options(serde_json::value::Serializer, &opts_out)
        .unwrap();
    let items = serialized["connectedSynchronizers"].as_array().unwrap();
    assert_eq!(items.len(), permissions.len());
    for (idx, (expected_name, expected_num)) in permissions.iter().enumerate() {
        assert_eq!(items[idx]["permission"], json!(expected_name));
        let entry = decoded
            .get_field_by_name("connected_synchronizers")
            .unwrap();
        let val = entry.as_list().unwrap()[idx].as_message().unwrap();
        assert_eq!(
            val.get_field_by_name("permission")
                .unwrap()
                .as_enum_number(),
            Some(*expected_num)
        );
    }
}

#[test]
fn vetting_and_preferred_packages_dynamic_message_and_plan_roundtrip() {
    let pool = build_descriptor_pool();

    // 1. PackageService/ListVettedPackages request & response
    let list_plan = roundtrip_request_to_plan(
        &pool,
        "PackageService/ListVettedPackages",
        json!({
            "packageMetadataFilter": {
                "packageIds": ["pkg-1", "pkg-2"],
                "packageNamePrefixes": ["sample-"]
            },
            "topologyStateFilter": {
                "participantIds": ["PAR::alpha::1220aa", "PAR::beta::1220bb"],
                "synchronizerIds": ["sync::1220cc"]
            },
            "pageToken": "tok-1",
            "pageSize": 50
        }),
    );
    assert_eq!(list_plan.method, "POST");
    assert_eq!(list_plan.path, "/v2/package-vetting/list");
    let Body::Json(list_body) = list_plan.body else {
        panic!("ListVettedPackages must produce JSON body");
    };
    assert_eq!(
        list_body["packageMetadataFilter"]["packageIds"],
        json!(["pkg-1", "pkg-2"])
    );
    assert_eq!(
        list_body["packageMetadataFilter"]["packageNamePrefixes"],
        json!(["sample-"])
    );
    assert_eq!(
        list_body["topologyStateFilter"]["participantIds"],
        json!(["PAR::alpha::1220aa", "PAR::beta::1220bb"])
    );
    assert_eq!(
        list_body["topologyStateFilter"]["synchronizerIds"],
        json!(["sync::1220cc"])
    );
    assert_eq!(list_body["pageToken"], json!("tok-1"));
    assert_eq!(list_body["pageSize"], json!(50));

    let list_method = pool
        .get_service_by_name("com.daml.ledger.api.v2.PackageService")
        .and_then(|s| s.methods().find(|m| m.name() == "ListVettedPackages"))
        .unwrap();
    let list_resp_proto = canton_to_proto(
        &list_method.output(),
        &json!({
            "vettedPackages": [{
                "packages": [
                    {
                        "packageId": "pkg-1",
                        "validFromInclusive": "2026-01-01T00:00:00Z",
                        "validUntilExclusive": "2027-01-01T00:00:00Z",
                        "packageName": "sample-contract",
                        "packageVersion": "1.0.0"
                    },
                    {
                        "packageId": "pkg-2",
                        "validFromInclusive": null,
                        "validUntilExclusive": null,
                        "packageName": "sample-contract",
                        "packageVersion": "2.0.0"
                    }
                ],
                "participantId": "PAR::beta::1220bb",
                "synchronizerId": "sync::1220cc",
                "topologySerial": 7
            }],
            "nextPageToken": "next-2"
        }),
    );
    let opts_in = DeserializeOptions::new().deny_unknown_fields(false);
    let list_resp_msg =
        DynamicMessage::deserialize_with_options(list_method.output(), list_resp_proto, &opts_in)
            .expect("ListVettedPackagesResponse roundtrip");
    let opts_out = SerializeOptions::new()
        .skip_default_fields(false)
        .stringify_64_bit_integers(false);
    let list_resp_back = list_resp_msg
        .serialize_with_options(serde_json::value::Serializer, &opts_out)
        .unwrap();
    assert_eq!(
        list_resp_back["vettedPackages"][0]["packages"][0]["validFromInclusive"],
        json!("2026-01-01T00:00:00Z")
    );
    assert_eq!(
        list_resp_back["vettedPackages"][0]["packages"][0]["validUntilExclusive"],
        json!("2027-01-01T00:00:00Z")
    );
    assert_eq!(
        list_resp_back["vettedPackages"][0]["participantId"],
        json!("PAR::beta::1220bb")
    );
    assert_eq!(
        list_resp_back["vettedPackages"][0]["topologySerial"],
        json!(7)
    );
    assert_eq!(list_resp_back["nextPageToken"], json!("next-2"));

    // 2. GetPreferredPackages request & response
    let pref_plan = roundtrip_request_to_plan(
        &pool,
        "interactive.InteractiveSubmissionService/GetPreferredPackages",
        json!({
            "packageVettingRequirements": [{
                "parties": ["alice::1220aa", "bob::1220bb"],
                "packageName": "sample-contract"
            }],
            "synchronizerId": "sync::1220cc",
            "vettingValidAt": "2026-12-03T12:00:00Z"
        }),
    );
    assert_eq!(pref_plan.method, "POST");
    assert_eq!(
        pref_plan.path,
        "/v2/interactive-submission/preferred-packages"
    );
    let Body::Json(pref_body) = pref_plan.body else {
        panic!("GetPreferredPackages must produce JSON body");
    };
    assert_eq!(
        pref_body["packageVettingRequirements"][0]["parties"],
        json!(["alice::1220aa", "bob::1220bb"])
    );
    assert_eq!(
        pref_body["packageVettingRequirements"][0]["packageName"],
        json!("sample-contract")
    );
    assert_eq!(pref_body["synchronizerId"], json!("sync::1220cc"));
    assert_eq!(pref_body["vettingValidAt"], json!("2026-12-03T12:00:00Z"));

    // 3. GetPreferredPackageVersion request (empty vs populated) & response
    let ver_empty = roundtrip_request_to_plan(
        &pool,
        "interactive.InteractiveSubmissionService/GetPreferredPackageVersion",
        json!({}),
    );
    assert_eq!(ver_empty.method, "GET");
    assert_eq!(
        ver_empty.path,
        "/v2/interactive-submission/preferred-package-version"
    );
    assert!(ver_empty.query.is_empty());

    let ver_full = roundtrip_request_to_plan(
        &pool,
        "interactive.InteractiveSubmissionService/GetPreferredPackageVersion",
        json!({
            "parties": ["alice::1220aa", "bob::1220bb"],
            "packageName": "sample-contract",
            "synchronizerId": "sync::1220cc",
            "vettingValidAt": "2026-12-03T12:34:56Z"
        }),
    );
    let ver_q: BTreeMap<String, String> = ver_full.query.into_iter().collect();
    assert_eq!(
        ver_q.get("package-name").map(String::as_str),
        Some("sample-contract")
    );
    assert_eq!(
        ver_q.get("parties").map(String::as_str),
        Some("alice::1220aa,bob::1220bb")
    );
    assert_eq!(
        ver_q.get("synchronizer-id").map(String::as_str),
        Some("sync::1220cc")
    );
    assert_eq!(
        ver_q.get("vetting-valid-at").map(String::as_str),
        Some("2026-12-03T12:34:56Z")
    );
}

#[test]
fn status_of_maps_vetting_and_sync_errors_to_expected_grpc_codes() {
    let cases = [
        (
            404,
            json!({
                "code": "UNKNOWN_INFORMEES",
                "cause": "The participant is not connected to any synchronizer where the given informees are known.",
                "errorCategory": 11,
                "grpcCodeValue": 5
            }),
            Code::NotFound,
        ),
        (
            404,
            json!({
                "code": "PACKAGE_NAMES_NOT_FOUND",
                "cause": "The following package names do not match upgradable packages uploaded on this participant: [missing].",
                "errorCategory": 11,
                "grpcCodeValue": 5
            }),
            Code::NotFound,
        ),
        (
            400,
            json!({
                "code": "INVALID_ARGUMENT",
                "cause": "Invalid party field",
                "errorCategory": 8,
                "grpcCodeValue": 3
            }),
            Code::InvalidArgument,
        ),
        (
            400,
            json!({
                "code": "NO_PREFERRED_PACKAGES_FOUND",
                "cause": "Failed to compute package preferences.",
                "errorCategory": 9,
                "grpcCodeValue": 9
            }),
            Code::FailedPrecondition,
        ),
        (
            400,
            json!({
                "code": "INVALID_PRESCRIBED_SYNCHRONIZER_ID",
                "cause": "Cannot submit transaction to prescribed synchronizer",
                "errorCategory": 9,
                "grpcCodeValue": 9
            }),
            Code::FailedPrecondition,
        ),
    ];

    for (http_status, body, expected_code) in cases {
        let status = status_of(http_status, body.to_string().as_bytes());
        assert_eq!(status.code(), expected_code, "body: {body}");
        let rpc_status =
            canton_proto::google::rpc::Status::decode(status.details()).expect("rpc details");
        assert_eq!(rpc_status.code, i32::from(expected_code));
        assert!(status.message().contains(body["cause"].as_str().unwrap()));
    }

    assert_eq!(status_of(401, b"{}").code(), Code::Unauthenticated);
    assert_eq!(status_of(403, b"{}").code(), Code::PermissionDenied);
}

#[tokio::test]
async fn live_grpc_vetting_preferred_packages_and_connected_synchronizers() {
    let service = Arc::new(ExecutionService::new());
    let (channel, handle) = start_grpc(Arc::clone(&service)).await;
    let pool = build_descriptor_pool();

    let dar_bytes = std::fs::read(sample_dar_path()).unwrap();
    call_unary(
        &channel,
        &pool,
        "admin.PackageManagementService/UploadDarFile",
        json!({ "darFile": b64_encode(&dar_bytes) }),
        None,
    )
    .await
    .unwrap();

    let alloc = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/AllocateParty",
        json!({ "partyIdHint": "u75-sb-alice" }),
        None,
    )
    .await
    .unwrap();
    let alice = alloc["partyDetails"]["party"].as_str().unwrap().to_string();

    // GetConnectedSynchronizers with omitted party vs hosted party
    let syncs_all = call_unary(
        &channel,
        &pool,
        "StateService/GetConnectedSynchronizers",
        json!({}),
        None,
    )
    .await
    .unwrap();
    let all_list = syncs_all["connectedSynchronizers"].as_array().unwrap();
    assert!(!all_list.is_empty());

    let syncs_alice = call_unary(
        &channel,
        &pool,
        "StateService/GetConnectedSynchronizers",
        json!({ "party": alice }),
        None,
    )
    .await
    .unwrap();
    assert!(!syncs_alice["connectedSynchronizers"]
        .as_array()
        .unwrap()
        .is_empty());

    // ListVettedPackages filtered by packageNamePrefixes
    let vetted = call_unary(
        &channel,
        &pool,
        "PackageService/ListVettedPackages",
        json!({
            "packageMetadataFilter": {
                "packageNamePrefixes": ["sample-contract"]
            }
        }),
        None,
    )
    .await
    .unwrap();
    let groups = vetted["vettedPackages"].as_array().unwrap();
    assert!(!groups.is_empty());
    let pkgs = groups[0]["packages"].as_array().unwrap();
    assert!(pkgs
        .iter()
        .any(|p| p["packageName"].as_str() == Some("sample-contract")));

    // GetPreferredPackages & GetPreferredPackageVersion positive + error controls
    let pref = call_unary(
        &channel,
        &pool,
        "interactive.InteractiveSubmissionService/GetPreferredPackages",
        json!({
            "packageVettingRequirements": [{
                "parties": [alice],
                "packageName": "sample-contract"
            }]
        }),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        pref["packageReferences"][0]["packageName"],
        "sample-contract"
    );

    let pref_ver = call_unary(
        &channel,
        &pool,
        "interactive.InteractiveSubmissionService/GetPreferredPackageVersion",
        json!({
            "parties": [alice],
            "packageName": "sample-contract"
        }),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        pref_ver["packagePreference"]["packageReference"]["packageName"],
        "sample-contract"
    );

    // GetPreferredPackageVersion: unknown package name -> empty packagePreference
    let pref_ver_none = call_unary(
        &channel,
        &pool,
        "interactive.InteractiveSubmissionService/GetPreferredPackageVersion",
        json!({
            "parties": [alice],
            "packageName": "no-such-package"
        }),
        None,
    )
    .await
    .unwrap();
    assert!(pref_ver_none.get("packagePreference").is_none());

    // Error controls: INVALID_ARGUMENT, NOT_FOUND, FAILED_PRECONDITION
    let err_missing_pkg_name = call_unary(
        &channel,
        &pool,
        "interactive.InteractiveSubmissionService/GetPreferredPackageVersion",
        json!({ "parties": [alice] }),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err_missing_pkg_name.code(), Code::InvalidArgument);

    let err_unknown_party = call_unary(
        &channel,
        &pool,
        "interactive.InteractiveSubmissionService/GetPreferredPackageVersion",
        json!({
            "parties": ["nobody::1220deadbeef"],
            "packageName": "sample-contract"
        }),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err_unknown_party.code(), Code::NotFound);

    let err_unknown_sync = call_unary(
        &channel,
        &pool,
        "interactive.InteractiveSubmissionService/GetPreferredPackageVersion",
        json!({
            "parties": [alice],
            "packageName": "sample-contract",
            "synchronizerId": "disconnected-sync::1220deadbeef"
        }),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err_unknown_sync.code(), Code::FailedPrecondition);

    let err_pref_empty = call_unary(
        &channel,
        &pool,
        "interactive.InteractiveSubmissionService/GetPreferredPackages",
        json!({ "packageVettingRequirements": [] }),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err_pref_empty.code(), Code::InvalidArgument);

    handle.abort();
}

#[tokio::test]
async fn live_grpc_vetting_and_syncs_reject_unauthorized_tokens_negative_control() {
    let service = Arc::new(ExecutionService::new());
    service.set_auth(AuthConfig::hmac("u75-sb-secret"));
    let (channel, handle) = start_grpc(Arc::clone(&service)).await;
    let pool = build_descriptor_pool();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let unknown_user_tok = sign_token(
        "u75-sb-secret",
        &json!({
            "sub": "unregistered-user",
            "scope": "daml_ledger_api",
            "exp": now + 120
        }),
    );
    let bad_sig_tok = sign_token(
        "wrong-secret",
        &json!({
            "sub": "participant_admin",
            "scope": "daml_ledger_api",
            "exp": now + 120
        }),
    );

    let rpcs = [
        ("StateService/GetConnectedSynchronizers", json!({})),
        ("PackageService/ListVettedPackages", json!({})),
        (
            "interactive.InteractiveSubmissionService/GetPreferredPackages",
            json!({ "packageVettingRequirements": [] }),
        ),
        (
            "interactive.InteractiveSubmissionService/GetPreferredPackageVersion",
            json!({ "packageName": "sample-contract" }),
        ),
    ];

    for (rpc, req) in &rpcs {
        let missing_tok = call_unary(&channel, &pool, rpc, req.clone(), None)
            .await
            .unwrap_err();
        assert_eq!(
            missing_tok.code(),
            Code::Unauthenticated,
            "{rpc} missing token"
        );

        let forged_tok = call_unary(&channel, &pool, rpc, req.clone(), Some(&bad_sig_tok))
            .await
            .unwrap_err();
        assert_eq!(
            forged_tok.code(),
            Code::Unauthenticated,
            "{rpc} forged token"
        );

        let denied_tok = call_unary(&channel, &pool, rpc, req.clone(), Some(&unknown_user_tok))
            .await
            .unwrap_err();
        assert_eq!(
            denied_tok.code(),
            Code::PermissionDenied,
            "{rpc} unknown user token"
        );
    }

    // Registered non-admin user token: allowed on read-only Ledger API RPCs, denied on Admin UpdateVettedPackages
    let admin_tok = sign_token(
        "u75-sb-secret",
        &json!({
            "sub": "participant_admin",
            "scope": "daml_ledger_api",
            "exp": now + 120
        }),
    );
    call_unary(
        &channel,
        &pool,
        "admin.UserManagementService/CreateUser",
        json!({
            "user": { "id": "u75-reader", "primaryParty": "", "isDeactivated": false },
            "rights": [{ "kind": { "CanReadAsAnyParty": {} } }]
        }),
        Some(&admin_tok),
    )
    .await
    .unwrap();

    let reader_tok = sign_token(
        "u75-sb-secret",
        &json!({
            "sub": "u75-reader",
            "scope": "daml_ledger_api",
            "exp": now + 120
        }),
    );
    let ok_syncs = call_unary(
        &channel,
        &pool,
        "StateService/GetConnectedSynchronizers",
        json!({}),
        Some(&reader_tok),
    )
    .await;
    assert!(
        ok_syncs.is_ok(),
        "registered reader should query connected synchronizers: {ok_syncs:?}"
    );

    let err_update_vetting = call_unary(
        &channel,
        &pool,
        "admin.PackageManagementService/UpdateVettedPackages",
        json!({ "changes": [] }),
        Some(&reader_tok),
    )
    .await
    .unwrap_err();
    assert_eq!(err_update_vetting.code(), Code::PermissionDenied);

    handle.abort();
}
