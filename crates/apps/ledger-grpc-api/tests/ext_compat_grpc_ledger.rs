#![allow(clippy::unwrap_used, reason = "integration test")]

//! Regression tests for External Ecosystem Compatibility Bugs:
//! #1 (ApiInfoService/GetApiInfo), #2 (Identifier proto->JSON), #3 (Value.timestamp/date),
//! #4 (Value.text_map), #5 (CreatedEvent.contract_key), #8 (GetPreferredPackageVersion),
//! #9 (SubmitAndWaitForTransaction default transaction_format), #11 (GetActiveContracts offset 0/-1 + token),
//! #13 (GetLedgerEnd synchronizer_id & synchronizer_times), #17 (COMMAND_PREPROCESSING_FAILED &
//! ExecuteSubmission hashing_scheme_version status details), #20 (Health/Check NOT_FOUND,
//! Health/Watch, gRPC Server Reflection v1/v1alpha).

use std::sync::Arc;
use std::time::Duration;

use canton_proto::google::rpc::Status as RpcStatus;
use ledger_grpc_api::convert::{canton_to_proto, proto_to_canton};
use ledger_grpc_api::dynamic::DynCodec;
use ledger_grpc_api::reflection::{
    server_reflection_request::MessageRequest, server_reflection_response::MessageResponse,
    ServerReflectionRequest, ServerReflectionResponse, V1ALPHA_PATH, V1ALPHA_SERVICE, V1_PATH,
    V1_SERVICE,
};
use ledger_grpc_api::server::{
    compat_preferred_package_version_method, health_descriptor, serve_admin_listener_with,
    serve_listener,
};
use ledger_grpc_api::table::{self, Body};
use ledger_json_api::admin_api_auth::AdminApiAuth;
use ledger_json_api::ExecutionService;
use prost::Message;
use prost_reflect::{DescriptorPool, DeserializeOptions, DynamicMessage, SerializeOptions};
use serde_json::{json, Value as Json};
use tokio_stream::StreamExt;
use tonic::client::Grpc;
use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
use tonic::{Code, Request, Status};

#[derive(Clone, Default)]
struct ReflectionClientCodec;
struct ReflectionClientEncoder;
struct ReflectionClientDecoder;

impl Encoder for ReflectionClientEncoder {
    type Item = ServerReflectionRequest;
    type Error = Status;

    fn encode(&mut self, item: Self::Item, dst: &mut EncodeBuf<'_>) -> Result<(), Self::Error> {
        item.encode(dst)
            .map_err(|e| Status::internal(format!("encode: {e}")))
    }
}

impl Decoder for ReflectionClientDecoder {
    type Item = ServerReflectionResponse;
    type Error = Status;

    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Self::Error> {
        use bytes::Buf;
        let bytes = src.copy_to_bytes(src.remaining());
        ServerReflectionResponse::decode(bytes)
            .map(Some)
            .map_err(|e| Status::invalid_argument(format!("decode: {e}")))
    }
}

impl Codec for ReflectionClientCodec {
    type Encode = ServerReflectionRequest;
    type Decode = ServerReflectionResponse;
    type Encoder = ReflectionClientEncoder;
    type Decoder = ReflectionClientDecoder;

    fn encoder(&mut self) -> Self::Encoder {
        ReflectionClientEncoder
    }

    fn decoder(&mut self) -> Self::Decoder {
        ReflectionClientDecoder
    }
}

fn full_pool() -> DescriptorPool {
    let mut pool = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap();
    pool.add_file_descriptor_proto(health_descriptor()).unwrap();
    pool
}

async fn start_ledger_server(
    service: Arc<ExecutionService>,
) -> (tonic::transport::Channel, tokio::task::JoinHandle<()>) {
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
    channel: &tonic::transport::Channel,
    pool: &DescriptorPool,
    svc: &str,
    method_name: &str,
    req_json: Json,
) -> Result<Json, tonic::Status> {
    let method = pool
        .get_service_by_name(svc)
        .and_then(|s| s.methods().find(|m| m.name() == method_name))
        .unwrap_or_else(|| panic!("missing method {svc}/{method_name}"));
    let opts = DeserializeOptions::new().deny_unknown_fields(false);
    let req_msg =
        DynamicMessage::deserialize_with_options(method.input(), req_json, &opts).unwrap();
    let mut grpc = Grpc::new(channel.clone());
    grpc.ready().await.unwrap();
    let path = http::uri::PathAndQuery::try_from(format!("/{svc}/{method_name}")).unwrap();
    let resp = grpc
        .unary(Request::new(req_msg), path, DynCodec::new(method.output()))
        .await?;
    let ser_opts = SerializeOptions::new()
        .skip_default_fields(false)
        .stringify_64_bit_integers(false);
    Ok(resp
        .into_inner()
        .serialize_with_options(serde_json::value::Serializer, &ser_opts)
        .unwrap())
}

// =========================================================================
// Bug #1: ApiInfoService/GetApiInfo on Ledger API & Admin API (unauth preflight)
// =========================================================================

#[tokio::test]
async fn bug1_api_info_service_returns_ledger_and_admin_names_without_auth() {
    let pool = full_pool();
    let service = Arc::new(ExecutionService::new());

    // Ledger API listener -> "ledger-api"
    let (ledger_ch, ledger_task) = start_ledger_server(Arc::clone(&service)).await;
    let resp = call_unary(
        &ledger_ch,
        &pool,
        "com.digitalasset.canton.connection.v30.ApiInfoService",
        "GetApiInfo",
        json!({}),
    )
    .await
    .expect("GetApiInfo on Ledger API should succeed");
    assert_eq!(resp["name"], "ledger-api");
    ledger_task.abort();

    // Admin API listener with static token auth -> still accessible unauthenticated for Canton Console preflight
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let auth = Some(AdminApiAuth {
        services: Vec::new(),
        fixed_admin_token: Some("super-secret-admin-key".into()),
        admin_claim: true,
    });
    let admin_task = tokio::spawn(async move {
        let _ = serve_admin_listener_with(service, listener, auth).await;
    });
    let admin_ch = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let resp = call_unary(
        &admin_ch,
        &pool,
        "com.digitalasset.canton.connection.v30.ApiInfoService",
        "GetApiInfo",
        json!({}),
    )
    .await
    .expect("GetApiInfo preflight on authenticated Admin API should succeed");
    assert_eq!(resp["name"], "admin-api");

    // Negative control: actual admin RPC without token is still rejected
    let err = call_unary(
        &admin_ch,
        &pool,
        "com.digitalasset.canton.topology.admin.v30.TopologyManagerReadService",
        "ListAllV2",
        json!({}),
    )
    .await
    .expect_err("unauthenticated admin RPC must still be rejected");
    assert_eq!(err.code(), Code::Unauthenticated);
    admin_task.abort();
}

// =========================================================================
// Bug #2: Bidirectional Identifier conversion (TemplateFilter / InterfaceFilter)
// =========================================================================

#[test]
fn bug2_identifier_converts_both_directions_for_template_and_interface_filters() {
    let pool = full_pool();
    let acs_req_desc = pool
        .get_message_by_name("com.daml.ledger.api.v2.GetActiveContractsRequest")
        .unwrap();

    let proto_json = json!({
        "activeAtOffset": 5,
        "eventFormat": {
            "filtersByParty": {
                "Alice::1220abc": {
                    "cumulative": [
                        {
                            "templateFilter": {
                                "templateId": {
                                    "packageId": "#sample-contract",
                                    "moduleName": "AssetHolding",
                                    "entityName": "AssetHolding"
                                },
                                "includeCreatedEventBlob": false
                            }
                        },
                        {
                            "interfaceFilter": {
                                "interfaceId": {
                                    "packageId": "#splice-api-token-v1",
                                    "moduleName": "Splice.Api.Token",
                                    "entityName": "Holding"
                                },
                                "includeInterfaceView": true
                            }
                        }
                    ]
                }
            }
        }
    });

    let canton = proto_to_canton(&acs_req_desc, &proto_json);
    assert_eq!(
        canton.pointer(
            "/eventFormat/filtersByParty/Alice::1220abc/cumulative/0/identifierFilter/TemplateFilter/value/templateId"
        ),
        Some(&json!("#sample-contract:AssetHolding:AssetHolding"))
    );
    assert_eq!(
        canton.pointer(
            "/eventFormat/filtersByParty/Alice::1220abc/cumulative/1/identifierFilter/InterfaceFilter/value/interfaceId"
        ),
        Some(&json!("#splice-api-token-v1:Splice.Api.Token:Holding"))
    );

    // Reverse direction (TO_PROTO = true) on CreatedEvent.templateId
    let created_desc = pool
        .get_message_by_name("com.daml.ledger.api.v2.CreatedEvent")
        .unwrap();
    let proto_out = canton_to_proto(
        &created_desc,
        &json!({ "templateId": "pkg123:Mod.Sub:Ent" }),
    );
    assert_eq!(
        proto_out["templateId"],
        json!({ "packageId": "pkg123", "moduleName": "Mod.Sub", "entityName": "Ent" })
    );
}

// =========================================================================
// Bug #3, #4, #5: Value.timestamp/date, Value.text_map, CreatedEvent.contract_key
// =========================================================================

#[test]
fn bug3_timestamp_and_date_inputs_convert_to_iso_strings_and_roundtrip_proto() {
    // Input conversion: sfixed64 micros -> RFC-3339 string
    assert_eq!(
        table::value_to_json(&json!({ "timestamp": 1_764_474_300_000_000_i64 })),
        json!("2025-11-30T03:45:00.000000Z")
    );
    assert_eq!(
        table::value_to_json(&json!({ "timestamp": "1764474300123456" })),
        json!("2025-11-30T03:45:00.123456Z")
    );
    // Pre-epoch negative timestamp
    assert_eq!(
        table::value_to_json(&json!({ "timestamp": -500_000_i64 })),
        json!("1969-12-31T23:59:59.500000Z")
    );
    // Date: days since 1970-01-01
    assert_eq!(
        table::value_to_json(&json!({ "date": 0 })),
        json!("1970-01-01")
    );
    assert_eq!(
        table::value_to_json(&json!({ "date": 20_422 })),
        json!("2025-11-30")
    );

    // Output conversion: proto JSON timestamp -> DynamicMessage Value.timestamp (sfixed64)
    let pool = full_pool();
    let value_desc = pool
        .get_message_by_name("com.daml.ledger.api.v2.Value")
        .unwrap();
    let proto_json = canton_to_proto(&value_desc, &json!({ "timestamp": "1796096700000000" }));
    let opts = DeserializeOptions::new().deny_unknown_fields(false);
    let msg = DynamicMessage::deserialize_with_options(value_desc, proto_json, &opts).unwrap();
    assert_eq!(
        msg.get_field_by_name("timestamp").and_then(|v| v.as_i64()),
        Some(1_796_096_700_000_000_i64)
    );
}

#[test]
fn bug4_text_map_and_gen_map_roundtrip_proto_value() {
    let pool = full_pool();
    let value_desc = pool
        .get_message_by_name("com.daml.ledger.api.v2.Value")
        .unwrap();

    // Input conversion
    let tm_in = json!({
        "textMap": {
            "entries": [{ "key": "k1", "value": { "text": "v1" } }]
        }
    });
    assert_eq!(table::value_to_json(&tm_in), json!({ "k1": "v1" }));

    let gm_in = json!({
        "genMap": {
            "entries": [{ "key": { "int64": "7" }, "value": { "bool": true } }]
        }
    });
    assert_eq!(table::value_to_json(&gm_in), json!([["7", true]]));

    // Output conversion into DynamicMessage
    let proto_out = canton_to_proto(&value_desc, &tm_in);
    let opts = DeserializeOptions::new().deny_unknown_fields(false);
    let msg = DynamicMessage::deserialize_with_options(value_desc, proto_out, &opts).unwrap();
    assert!(msg.has_field_by_name("text_map"));
    assert!(!msg.has_field_by_name("text"));
}

#[test]
fn bug5_created_event_contract_key_never_collapses_to_empty_value() {
    let pool = full_pool();
    let created_desc = pool
        .get_message_by_name("com.daml.ledger.api.v2.CreatedEvent")
        .unwrap();
    let opts = DeserializeOptions::new().deny_unknown_fields(false);

    // Case A: Canton-JSON Tuple2 contractKey (defensive fallback)
    let ev_canton = json!({
        "contractId": "00abc",
        "contractKey": { "_1": "Issuer::1220abc", "_2": "GOLD" }
    });
    let proto_a = canton_to_proto(&created_desc, &ev_canton);
    let msg_a =
        DynamicMessage::deserialize_with_options(created_desc.clone(), proto_a, &opts).unwrap();
    let key_a = msg_a
        .get_field_by_name("contract_key")
        .unwrap()
        .as_message()
        .unwrap()
        .clone();
    assert!(
        key_a.has_field_by_name("record"),
        "Canton-JSON Tuple2 key should convert to Value.record, got {key_a:?}"
    );

    // Case B: Already proto-JSON Value contractKey (from updated ledger-json-api)
    let ev_proto = json!({
        "contractId": "00def",
        "contractKey": {
            "record": {
                "fields": [
                    { "label": "_1", "value": { "party": "Issuer::1220abc" } },
                    { "label": "_2", "value": { "text": "GOLD" } }
                ]
            }
        }
    });
    let proto_b = canton_to_proto(&created_desc, &ev_proto);
    let msg_b = DynamicMessage::deserialize_with_options(created_desc, proto_b, &opts).unwrap();
    let key_b = msg_b
        .get_field_by_name("contract_key")
        .unwrap()
        .as_message()
        .unwrap()
        .clone();
    assert!(key_b.has_field_by_name("record"));
}

// =========================================================================
// Bug #8: InteractiveSubmissionService/GetPreferredPackageVersion
// =========================================================================

#[tokio::test]
async fn bug8_get_preferred_package_version_is_routed_over_grpc() {
    let pool = full_pool();
    let service = Arc::new(ExecutionService::new());
    let (ch, handle) = start_ledger_server(service).await;

    let method = compat_preferred_package_version_method(&pool).unwrap();
    let opts = DeserializeOptions::new().deny_unknown_fields(false);
    let req_msg = DynamicMessage::deserialize_with_options(
        method.input(),
        json!({ "packageName": "nonexistent-pkg" }),
        &opts,
    )
    .unwrap();
    let mut grpc = Grpc::new(ch);
    grpc.ready().await.unwrap();
    let path = http::uri::PathAndQuery::try_from(
        "/com.daml.ledger.api.v2.interactive.InteractiveSubmissionService/GetPreferredPackageVersion",
    )
    .unwrap();
    let res = grpc
        .unary(Request::new(req_msg), path, DynCodec::new(method.output()))
        .await;
    match res {
        Ok(resp) => {
            assert!(
                !resp.into_inner().has_field_by_name("package_preference"),
                "unknown package should yield empty package_preference"
            );
        }
        Err(status) => {
            assert_ne!(status.code(), Code::Unimplemented);
        }
    }
    handle.abort();
}

// =========================================================================
// Bug #9: SubmitAndWaitForTransaction defaults transaction_format when omitted
// =========================================================================

#[test]
fn bug9_submit_and_wait_for_transaction_defaults_transaction_format() {
    let plan = table::plan(
        "CommandService/SubmitAndWaitForTransaction",
        &json!({}),
        &json!({
            "commands": {
                "commandId": "cmd-1",
                "actAs": ["Alice::1220a"],
                "readAs": ["Bob::1220b"],
                "commands": []
            }
        }),
    )
    .expect("plan exists");
    let Body::Json(body) = plan.body else {
        panic!("expected JSON body");
    };
    assert_eq!(
        body.pointer("/transactionFormat/transactionShape"),
        Some(&json!("TRANSACTION_SHAPE_ACS_DELTA"))
    );
    assert_eq!(
        body.pointer("/transactionFormat/eventFormat/verbose"),
        Some(&json!(true))
    );
    assert!(body
        .pointer("/transactionFormat/eventFormat/filtersByParty/Alice::1220a")
        .is_some());
    assert!(body
        .pointer("/transactionFormat/eventFormat/filtersByParty/Bob::1220b")
        .is_some());
}

// =========================================================================
// Bug #11: StateService/GetActiveContracts preserves offset 0, -1, and continuation token
// =========================================================================

#[test]
fn bug11_get_active_contracts_preserves_zero_negative_offsets_and_token() {
    // Omitted activeAtOffset (proto3 default 0 stripped by skip_default_fields) -> explicitly 0
    let p_zero = table::plan(
        "StateService/GetActiveContracts",
        &json!({ "streamContinuationToken": "Mg==" }),
        &json!({}),
    )
    .unwrap();
    let Body::Json(body_zero) = p_zero.body else {
        panic!("expected JSON body");
    };
    assert_eq!(body_zero["activeAtOffset"], json!(0));
    assert_eq!(body_zero["streamContinuationToken"], json!("Mg=="));

    // Negative offset preserved as -1
    let p_neg = table::plan(
        "StateService/GetActiveContracts",
        &json!({ "activeAtOffset": -1 }),
        &json!({}),
    )
    .unwrap();
    let Body::Json(body_neg) = p_neg.body else {
        panic!("expected JSON body");
    };
    assert_eq!(body_neg["activeAtOffset"], json!(-1));
}

// =========================================================================
// Bug #13: StateService/GetLedgerEnd synchronizer_id & synchronizer_times
// =========================================================================

#[tokio::test]
async fn bug13_get_ledger_end_supports_synchronizer_id_and_times() {
    let pool = full_pool();
    // Verify proto descriptor has both fields
    let req_desc = pool
        .get_message_by_name("com.daml.ledger.api.v2.GetLedgerEndRequest")
        .unwrap();
    assert!(req_desc.get_field_by_name("synchronizer_id").is_some());
    let resp_desc = pool
        .get_message_by_name("com.daml.ledger.api.v2.GetLedgerEndResponse")
        .unwrap();
    assert!(resp_desc.get_field_by_name("synchronizer_times").is_some());

    // Verify table::plan forwards synchronizer-id query param
    let plan = table::plan(
        "StateService/GetLedgerEnd",
        &json!({ "synchronizerId": ["sync::1220a", "sync::1220b"] }),
        &json!({}),
    )
    .unwrap();
    assert_eq!(
        plan.query,
        vec![(
            "synchronizer-id".to_string(),
            "sync::1220a,sync::1220b".to_string()
        )]
    );

    // Live gRPC round-trip
    let service = Arc::new(ExecutionService::new());
    let (ch, handle) = start_ledger_server(service).await;
    let resp = call_unary(
        &ch,
        &pool,
        "com.daml.ledger.api.v2.StateService",
        "GetLedgerEnd",
        json!({ "synchronizerId": ["local::1220abc"] }),
    )
    .await
    .expect("GetLedgerEnd with synchronizer_id should succeed");
    assert!(resp.get("offset").is_some());
    assert!(resp.get("synchronizerTimes").is_some());
    handle.abort();
}

// =========================================================================
// Bug #17: grpc-status-details-bin on COMMAND_PREPROCESSING_FAILED & ExecuteSubmission
// =========================================================================

#[tokio::test]
async fn bug17_error_details_on_command_preprocessing_and_unspecified_hashing_scheme() {
    let pool = full_pool();
    let service = Arc::new(ExecutionService::new());
    let (ch, handle) = start_ledger_server(service).await;

    // 1. Unknown template -> COMMAND_PREPROCESSING_FAILED with grpc-status-details-bin
    let err = call_unary(
        &ch,
        &pool,
        "com.daml.ledger.api.v2.CommandService",
        "SubmitAndWait",
        json!({
            "commands": {
                "commandId": "cmd-bad-tpl",
                "submissionId": "sub-bad-tpl",
                "actAs": ["Alice::1220abc"],
                "commands": [{
                    "create": {
                        "templateId": {
                            "packageId": "#no-such-pkg",
                            "moduleName": "Mod",
                            "entityName": "Ent"
                        },
                        "createArguments": { "fields": [] }
                    }
                }]
            }
        }),
    )
    .await
    .expect_err("unknown template must fail");
    assert_eq!(err.code(), Code::InvalidArgument);
    assert!(
        err.message().contains("COMMAND_PREPROCESSING_FAILED"),
        "unexpected msg: {}",
        err.message()
    );
    assert!(
        !err.details().is_empty(),
        "COMMAND_PREPROCESSING_FAILED must attach grpc-status-details-bin"
    );
    let rpc_status = RpcStatus::decode(err.details()).unwrap();
    assert!(
        rpc_status
            .details
            .iter()
            .any(|d| d.type_url == "type.googleapis.com/google.rpc.ErrorInfo"),
        "expected ErrorInfo in status details"
    );
    assert!(
        rpc_status
            .details
            .iter()
            .any(|d| d.type_url == "type.googleapis.com/google.rpc.RequestInfo"),
        "expected RequestInfo in status details"
    );

    // 2. ExecuteSubmission* missing hashing_scheme_version -> INVALID_FIELD with ErrorInfo (NOT Tapir body error)
    for rpc_name in [
        "ExecuteSubmission",
        "ExecuteSubmissionAndWait",
        "ExecuteSubmissionAndWaitForTransaction",
    ] {
        let err = call_unary(
            &ch,
            &pool,
            "com.daml.ledger.api.v2.interactive.InteractiveSubmissionService",
            rpc_name,
            json!({
                "submissionId": "sub-missing-hsv"
            }),
        )
        .await
        .expect_err("missing hashing_scheme_version must fail");
        assert_eq!(err.code(), Code::InvalidArgument);
        assert!(
            !err.message().contains("Invalid value for: body"),
            "must not leak raw Tapir error on {rpc_name}: {}",
            err.message()
        );
        assert!(
            err.message().contains("hashing_scheme_version"),
            "must name proto field hashing_scheme_version on {rpc_name}: {}",
            err.message()
        );
        let rpc_status = RpcStatus::decode(err.details()).unwrap();
        assert!(rpc_status
            .details
            .iter()
            .any(|d| d.type_url == "type.googleapis.com/google.rpc.ErrorInfo"));
    }

    handle.abort();
}

// =========================================================================
// Bug #20: Health/Check NOT_FOUND, Health/Watch, and gRPC Server Reflection
// =========================================================================

#[tokio::test]
async fn bug20_health_check_watch_and_server_reflection_v1_v1alpha() {
    let pool = full_pool();
    let service = Arc::new(ExecutionService::new());
    let (ch, handle) = start_ledger_server(service).await;

    // 1. Health/Check: "" and known service -> SERVING; unknown -> NOT_FOUND
    let ok_empty = call_unary(&ch, &pool, "grpc.health.v1.Health", "Check", json!({}))
        .await
        .unwrap();
    assert_eq!(ok_empty["status"], "SERVING");

    let ok_known = call_unary(
        &ch,
        &pool,
        "grpc.health.v1.Health",
        "Check",
        json!({ "service": "com.daml.ledger.api.v2.StateService" }),
    )
    .await
    .unwrap();
    assert_eq!(ok_known["status"], "SERVING");

    let err_unknown = call_unary(
        &ch,
        &pool,
        "grpc.health.v1.Health",
        "Check",
        json!({ "service": "nonexistent.Service" }),
    )
    .await
    .expect_err("unknown health service must return NOT_FOUND");
    assert_eq!(err_unknown.code(), Code::NotFound);

    // 2. Health/Watch: known -> SERVING, unknown -> SERVICE_UNKNOWN
    let watch_method = pool
        .get_service_by_name("grpc.health.v1.Health")
        .unwrap()
        .methods()
        .find(|m| m.name() == "Watch")
        .unwrap();
    for (svc_name, expected_status) in [("", 1_i32), ("nonexistent.Service", 3_i32)] {
        let mut req_msg = DynamicMessage::new(watch_method.input());
        if !svc_name.is_empty() {
            req_msg.set_field_by_name("service", prost_reflect::Value::String(svc_name.into()));
        }
        let mut grpc = Grpc::new(ch.clone());
        grpc.ready().await.unwrap();
        let path = http::uri::PathAndQuery::try_from("/grpc.health.v1.Health/Watch").unwrap();
        let mut stream = grpc
            .server_streaming(
                Request::new(req_msg),
                path,
                DynCodec::new(watch_method.output()),
            )
            .await
            .unwrap()
            .into_inner();
        let first = tokio::time::timeout(Duration::from_secs(2), stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            first
                .get_field_by_name("status")
                .and_then(|v| v.as_enum_number()),
            Some(expected_status)
        );
    }

    // 3. Server Reflection v1 and v1alpha
    for refl_path in [V1_PATH, V1ALPHA_PATH] {
        let mut grpc = Grpc::new(ch.clone());
        grpc.ready().await.unwrap();
        let path = http::uri::PathAndQuery::try_from(refl_path).unwrap();
        let requests = tokio_stream::iter(vec![
            ServerReflectionRequest {
                host: String::new(),
                message_request: Some(MessageRequest::ListServices(String::new())),
            },
            ServerReflectionRequest {
                host: String::new(),
                message_request: Some(MessageRequest::FileContainingSymbol(
                    "com.daml.ledger.api.v2.StateService".into(),
                )),
            },
            ServerReflectionRequest {
                host: String::new(),
                message_request: Some(MessageRequest::FileContainingSymbol(
                    "com.daml.ledger.api.v2.interactive.InteractiveSubmissionService.GetPreferredPackageVersion"
                        .into(),
                )),
            },
            ServerReflectionRequest {
                host: String::new(),
                message_request: Some(MessageRequest::FileContainingSymbol(
                    "does.not.Exist".into(),
                )),
            },
        ]);
        let mut resp_stream = grpc
            .streaming(Request::new(requests), path, ReflectionClientCodec)
            .await
            .unwrap()
            .into_inner();

        let list_resp: ServerReflectionResponse = resp_stream.next().await.unwrap().unwrap();
        let MessageResponse::ListServicesResponse(list) = list_resp.message_response.unwrap()
        else {
            panic!("expected ListServicesResponse on {refl_path}");
        };
        let names: Vec<&str> = list.service.iter().map(|s| s.name.as_str()).collect();
        assert!(names.contains(&"com.daml.ledger.api.v2.StateService"));
        assert!(names.contains(&"com.digitalasset.canton.connection.v30.ApiInfoService"));
        assert!(names.contains(&"grpc.health.v1.Health"));
        assert!(names.contains(&V1_SERVICE));
        assert!(names.contains(&V1ALPHA_SERVICE));

        let sym_resp: ServerReflectionResponse = resp_stream.next().await.unwrap().unwrap();
        let MessageResponse::FileDescriptorResponse(fd_resp) = sym_resp.message_response.unwrap()
        else {
            panic!("expected FileDescriptorResponse on {refl_path}");
        };
        assert!(!fd_resp.file_descriptor_proto.is_empty());

        let pref_resp: ServerReflectionResponse = resp_stream.next().await.unwrap().unwrap();
        let MessageResponse::FileDescriptorResponse(pref_fd) = pref_resp.message_response.unwrap()
        else {
            panic!("expected FileDescriptorResponse for GetPreferredPackageVersion on {refl_path}");
        };
        let decoded_fds: Vec<prost_reflect::prost_types::FileDescriptorProto> = pref_fd
            .file_descriptor_proto
            .iter()
            .map(|b| prost_reflect::prost_types::FileDescriptorProto::decode(b.as_slice()).unwrap())
            .collect();
        assert!(
            decoded_fds.iter().any(|f| f.service.iter().any(|s| {
                s.name.as_deref() == Some("InteractiveSubmissionService")
                    && s.method
                        .iter()
                        .any(|m| m.name.as_deref() == Some("GetPreferredPackageVersion"))
            })),
            "reflection FileDescriptorProto must expose InteractiveSubmissionService/GetPreferredPackageVersion"
        );

        let err_resp: ServerReflectionResponse = resp_stream.next().await.unwrap().unwrap();
        let MessageResponse::ErrorResponse(err) = err_resp.message_response.unwrap() else {
            panic!("expected ErrorResponse for missing symbol on {refl_path}");
        };
        assert_eq!(err.error_code, i32::from(Code::NotFound));
    }

    handle.abort();
}
