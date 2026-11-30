//! CAMP-012 Phase 3 adversarial tests for `ADV-09`, `ADV-10`, `ADV-15`, and `ADV-16`.
//!
//! Covers failure-first negative controls and clean-state invariants on the Ledger & Admin gRPC
//! surfaces without silent skips or panics.
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::HashMap;
use std::sync::Arc;

use ledger_grpc_api::{
    admin_api::BUILTIN_PING_DAR,
    dynamic::DynCodec,
    server::{serve_admin_listener, serve_admin_listener_with, serve_listener},
};
use ledger_json_api::{
    admin_api_auth::{AdminApiAuth, AdminAuthService},
    auth::sign_token,
    dispatch_request,
    v2_packages::ADMIN_PING_PACKAGE_ID,
    AuthConfig, ExecutionService, HttpRequest,
};
use prost_reflect::{DescriptorPool, DynamicMessage, MethodDescriptor};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio_stream::StreamExt;
use tonic::{client::Grpc, transport::Channel, Code, Request};

const SECRET: &str = "camp012-adv-secret";
const WRONG_SECRET: &str = "camp012-wrong-secret";

const COMMAND_SERVICE: &str = "com.daml.ledger.api.v2.CommandService";
const STATE_SERVICE: &str = "com.daml.ledger.api.v2.StateService";
const UPDATE_SERVICE: &str = "com.daml.ledger.api.v2.UpdateService";
const PKG_MGMT_SERVICE: &str = "com.daml.ledger.api.v2.admin.PackageManagementService";
const ADMIN_PKG_SERVICE: &str = "com.digitalasset.canton.admin.participant.v30.PackageService";
const ADMIN_VAULT_SERVICE: &str = "com.digitalasset.canton.crypto.admin.v30.VaultService";
const TOPO_READ_SERVICE: &str =
    "com.digitalasset.canton.topology.admin.v30.TopologyManagerReadService";

fn pool() -> DescriptorPool {
    DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap()
}

fn method_desc(pool: &DescriptorPool, service: &str, name: &str) -> MethodDescriptor {
    pool.get_service_by_name(service)
        .and_then(|s| s.methods().find(|m| m.name() == name))
        .unwrap_or_else(|| panic!("unknown method {service}/{name}"))
}

fn dyn_from_json(desc: prost_reflect::MessageDescriptor, body: &Value) -> DynamicMessage {
    let bytes = serde_json::to_vec(body).unwrap();
    let mut de = serde_json::Deserializer::from_slice(&bytes);
    let msg = DynamicMessage::deserialize(desc, &mut de).unwrap();
    de.end().unwrap();
    msg
}

fn dyn_to_json(msg: &DynamicMessage) -> Value {
    serde_json::to_value(msg).unwrap()
}

fn b64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn make_token(secret: &str, claims: Value) -> String {
    sign_token(secret, &claims)
}

fn with_bearer<T>(msg: T, token: Option<&str>) -> Request<T> {
    let mut req = Request::new(msg);
    if let Some(t) = token {
        req.metadata_mut()
            .insert("authorization", format!("Bearer {t}").parse().unwrap());
    }
    req
}

async fn unary_call(
    channel: &Channel,
    pool: &DescriptorPool,
    service: &str,
    name: &str,
    body: &Value,
    token: Option<&str>,
) -> Result<Value, tonic::Status> {
    let desc = method_desc(pool, service, name);
    let msg = dyn_from_json(desc.input(), body);
    let mut grpc = Grpc::new(channel.clone());
    grpc.ready().await.unwrap();
    let path: http::uri::PathAndQuery = format!("/{service}/{name}").parse().unwrap();
    let resp = grpc
        .unary(with_bearer(msg, token), path, DynCodec::new(desc.output()))
        .await?;
    Ok(dyn_to_json(resp.get_ref()))
}

async fn server_stream_call(
    channel: &Channel,
    pool: &DescriptorPool,
    service: &str,
    name: &str,
    body: &Value,
    token: Option<&str>,
) -> Result<Vec<Value>, tonic::Status> {
    let desc = method_desc(pool, service, name);
    let msg = dyn_from_json(desc.input(), body);
    let mut grpc = Grpc::new(channel.clone());
    grpc.ready().await.unwrap();
    let path: http::uri::PathAndQuery = format!("/{service}/{name}").parse().unwrap();
    let mut stream = grpc
        .server_streaming(with_bearer(msg, token), path, DynCodec::new(desc.output()))
        .await?
        .into_inner();
    let mut out = Vec::new();
    while let Some(item) = stream.next().await {
        out.push(dyn_to_json(&item?));
    }
    Ok(out)
}

fn allocate_party(service: &ExecutionService, hint: &str, admin_token: Option<&str>) -> String {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    if let Some(tok) = admin_token {
        headers.insert("authorization".to_string(), format!("Bearer {tok}"));
    }
    let resp = dispatch_request(
        service,
        &HttpRequest {
            method: "POST".into(),
            path: "/v2/parties".into(),
            query_params: HashMap::new(),
            headers,
            body: serde_json::to_vec(&json!({
                "partyIdHint": hint,
                "identityProviderId": ""
            }))
            .unwrap(),
        },
    );
    assert_eq!(
        resp.status,
        200,
        "allocate party {hint}: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v: Value = serde_json::from_slice(&resp.body).unwrap();
    v["partyDetails"]["party"].as_str().unwrap().to_string()
}

fn upload_builtin_ping(service: &ExecutionService, admin_token: Option<&str>) {
    let mut headers = HashMap::new();
    headers.insert(
        "content-type".to_string(),
        "application/octet-stream".to_string(),
    );
    if let Some(tok) = admin_token {
        headers.insert("authorization".to_string(), format!("Bearer {tok}"));
    }
    let resp = dispatch_request(
        service,
        &HttpRequest {
            method: "POST".into(),
            path: "/v2/dars".into(),
            query_params: HashMap::new(),
            headers,
            body: BUILTIN_PING_DAR.to_vec(),
        },
    );
    assert_eq!(
        resp.status,
        200,
        "upload builtin ping dar: {}",
        String::from_utf8_lossy(&resp.body)
    );
}

fn create_ping_grpc_body(party: &str, user_id: &str, cmd_id: &str) -> Value {
    json!({
        "commands": {
            "userId": user_id,
            "commandId": cmd_id,
            "actAs": [party],
            "commands": [{
                "create": {
                    "templateId": {
                        "packageId": ADMIN_PING_PACKAGE_ID,
                        "moduleName": "Canton.Internal.Ping",
                        "entityName": "Ping"
                    },
                    "createArguments": {
                        "fields": [
                            { "label": "id", "value": { "text": cmd_id } },
                            { "label": "initiator", "value": { "party": party } },
                            { "label": "responder", "value": { "party": party } }
                        ]
                    }
                }
            }]
        }
    })
}

#[tokio::test]
async fn adv09_unauthorized_act_as_rejected_with_zero_acs_mutation() {
    let service = Arc::new(ExecutionService::new());
    service.set_auth(AuthConfig::hmac(SECRET));
    let admin_tok = make_token(
        SECRET,
        json!({ "sub": "participant_admin", "scope": "daml_ledger_api", "exp": now_secs() + 120 }),
    );
    upload_builtin_ping(&service, Some(&admin_tok));
    let alice = allocate_party(&service, "alice_adv09", Some(&admin_tok));
    let bob = allocate_party(&service, "bob_adv09", Some(&admin_tok));

    // Create user `alice_user` authorized ONLY to actAs `alice`, NOT `bob`.
    let create_user = dispatch_request(
        &service,
        &HttpRequest {
            method: "POST".into(),
            path: "/v2/users".into(),
            query_params: HashMap::new(),
            headers: [
                ("content-type".into(), "application/json".into()),
                ("authorization".into(), format!("Bearer {admin_tok}")),
            ]
            .into(),
            body: serde_json::to_vec(&json!({
                "user": { "id": "alice_user", "primaryParty": alice },
                "rights": [{ "kind": { "CanActAs": { "value": { "party": alice } } } }]
            }))
            .unwrap(),
        },
    );
    assert_eq!(create_user.status, 200);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = Arc::clone(&service);
    tokio::spawn(async move {
        let _ = serve_listener(srv, listener).await;
    });
    let channel = Channel::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let p = pool();

    let alice_tok = make_token(
        SECRET,
        json!({ "sub": "alice_user", "scope": "daml_ledger_api", "exp": now_secs() + 120 }),
    );
    let end_before = unary_call(
        &channel,
        &p,
        STATE_SERVICE,
        "GetLedgerEnd",
        &json!({}),
        Some(&admin_tok),
    )
    .await
    .unwrap();

    // Negative control 1: `alice_user` tries to actAs `bob` -> PERMISSION_DENIED.
    let err_bob = unary_call(
        &channel,
        &p,
        COMMAND_SERVICE,
        "SubmitAndWait",
        &create_ping_grpc_body(&bob, "alice_user", "adv09-unauth-bob"),
        Some(&alice_tok),
    )
    .await
    .expect_err("alice_user acting as bob must be rejected");
    assert_eq!(
        err_bob.code(),
        Code::PermissionDenied,
        "expected PERMISSION_DENIED for unauthorized actAs bob, got: {err_bob:?}"
    );

    // Negative control 2: `alice_user` tries to actAs an unhosted/unknown party -> PERMISSION_DENIED.
    let err_ghost = unary_call(
        &channel,
        &p,
        COMMAND_SERVICE,
        "SubmitAndWait",
        &create_ping_grpc_body(
            "ghost::1220deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            "alice_user",
            "adv09-unhosted",
        ),
        Some(&alice_tok),
    )
    .await
    .expect_err("unhosted party actAs must be rejected");
    assert!(
        matches!(
            err_ghost.code(),
            Code::PermissionDenied | Code::InvalidArgument
        ),
        "expected PERMISSION_DENIED or INVALID_ARGUMENT for unhosted party, got: {err_ghost:?}"
    );

    // Verify 0 ACS / ledger-end mutation after both rejections.
    let end_after = unary_call(
        &channel,
        &p,
        STATE_SERVICE,
        "GetLedgerEnd",
        &json!({}),
        Some(&admin_tok),
    )
    .await
    .unwrap();
    assert_eq!(
        end_before, end_after,
        "ledger end must not advance on rejected actAs"
    );

    // Positive control: `alice_user` acting as `alice` succeeds.
    unary_call(
        &channel,
        &p,
        COMMAND_SERVICE,
        "SubmitAndWait",
        &create_ping_grpc_body(&alice, "alice_user", "adv09-valid-alice"),
        Some(&alice_tok),
    )
    .await
    .expect("authorized actAs alice must succeed");
}

#[tokio::test]
async fn adv10_missing_forged_expired_wrong_aud_sub_jwt_rejected_on_ledger_and_admin() {
    let service = Arc::new(ExecutionService::new());
    service.set_auth(AuthConfig::hmac(SECRET).with_audience("canton-devnet-aud"));

    // Ledger listener (authenticated via ExecutionService AuthConfig).
    let ledger_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ledger_addr = ledger_listener.local_addr().unwrap();
    let srv_l = Arc::clone(&service);
    tokio::spawn(async move {
        let _ = serve_listener(srv_l, ledger_listener).await;
    });

    // Separate Admin API listener with explicit AdminApiAuth (privileged admin service + non-privileged user service).
    let admin_auth = AdminApiAuth {
        services: vec![
            AdminAuthService {
                verifier: AuthConfig::hmac(SECRET).with_audience("canton-admin-aud"),
                privileged: true,
            },
            AdminAuthService {
                verifier: AuthConfig::hmac("camp012-user-secret").with_audience("canton-admin-aud"),
                privileged: false,
            },
        ],
        fixed_admin_token: None,
        admin_claim: true,
    };
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    let srv_a = Arc::clone(&service);
    tokio::spawn(async move {
        let _ = serve_admin_listener_with(srv_a, admin_listener, Some(admin_auth)).await;
    });

    let ledger_ch = Channel::from_shared(format!("http://{ledger_addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let admin_ch = Channel::from_shared(format!("http://{admin_addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let p = pool();
    let now = now_secs();

    let forged_tok = make_token(
        WRONG_SECRET,
        json!({ "sub": "participant_admin", "aud": "canton-devnet-aud", "exp": now + 120 }),
    );
    let expired_tok = make_token(
        SECRET,
        json!({ "sub": "participant_admin", "aud": "canton-devnet-aud", "exp": now - 300 }),
    );
    let wrong_aud_tok = make_token(
        SECRET,
        json!({ "sub": "participant_admin", "aud": "wrong-aud", "exp": now + 120 }),
    );
    let unknown_sub_tok = make_token(
        SECRET,
        json!({ "sub": "nonexistent_user", "aud": "canton-devnet-aud", "exp": now + 120 }),
    );
    let valid_ledger_tok = make_token(
        SECRET,
        json!({ "sub": "participant_admin", "aud": "canton-devnet-aud", "exp": now + 120 }),
    );

    // Ledger API negative controls.
    for (label, tok) in [
        ("missing", None),
        ("forged", Some(forged_tok.as_str())),
        ("expired", Some(expired_tok.as_str())),
        ("wrong_aud", Some(wrong_aud_tok.as_str())),
        ("unknown_sub", Some(unknown_sub_tok.as_str())),
    ] {
        let status = unary_call(
            &ledger_ch,
            &p,
            STATE_SERVICE,
            "GetLedgerEnd",
            &json!({}),
            tok,
        )
        .await
        .expect_err(&format!("ledger GetLedgerEnd must reject {label} token"));
        assert!(
            matches!(
                status.code(),
                Code::Unauthenticated | Code::PermissionDenied
            ),
            "ledger {label}: expected UNAUTHENTICATED/PERMISSION_DENIED, got {status:?}"
        );
    }

    // Ledger API positive control.
    unary_call(
        &ledger_ch,
        &p,
        STATE_SERVICE,
        "GetLedgerEnd",
        &json!({}),
        Some(&valid_ledger_tok),
    )
    .await
    .expect("valid ledger token must succeed");

    // Admin API negative controls (missing, forged, expired, wrong_aud, non-admin claim).
    let admin_forged = make_token(
        WRONG_SECRET,
        json!({ "sub": "participant_admin", "aud": "canton-admin-aud", "admin": true, "exp": now + 120 }),
    );
    let admin_expired = make_token(
        SECRET,
        json!({ "sub": "participant_admin", "aud": "canton-admin-aud", "admin": true, "exp": now - 300 }),
    );
    let admin_wrong_aud = make_token(
        SECRET,
        json!({ "sub": "participant_admin", "aud": "canton-devnet-aud", "admin": true, "exp": now + 120 }),
    );
    let admin_no_claim = make_token(
        "camp012-user-secret",
        json!({ "sub": "ordinary_user", "aud": "canton-admin-aud", "exp": now + 120 }),
    );
    let admin_valid = make_token(
        SECRET,
        json!({ "sub": "participant_admin", "aud": "canton-admin-aud", "admin": true, "exp": now + 120 }),
    );

    for (label, tok) in [
        ("missing", None),
        ("forged", Some(admin_forged.as_str())),
        ("expired", Some(admin_expired.as_str())),
        ("wrong_aud", Some(admin_wrong_aud.as_str())),
        ("no_admin_claim", Some(admin_no_claim.as_str())),
    ] {
        let status = unary_call(
            &admin_ch,
            &p,
            ADMIN_VAULT_SERVICE,
            "ListMyKeys",
            &json!({}),
            tok,
        )
        .await
        .expect_err(&format!("admin ListMyKeys must reject {label} token"));
        assert!(
            matches!(
                status.code(),
                Code::Unauthenticated | Code::PermissionDenied
            ),
            "admin {label}: expected UNAUTHENTICATED/PERMISSION_DENIED, got {status:?}"
        );
    }

    // Admin API positive control.
    unary_call(
        &admin_ch,
        &p,
        ADMIN_VAULT_SERVICE,
        "ListMyKeys",
        &json!({}),
        Some(&admin_valid),
    )
    .await
    .expect("valid admin token must succeed");
}

#[tokio::test]
async fn adv15_strict_proto_filter_isolation_and_invalid_offset_rejection() {
    let service = Arc::new(ExecutionService::new());
    upload_builtin_ping(&service, None);
    let alice = allocate_party(&service, "alice_adv15", None);
    let bob = allocate_party(&service, "bob_adv15", None);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = Arc::clone(&service);
    tokio::spawn(async move {
        let _ = serve_listener(srv, listener).await;
    });
    let ch = Channel::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let p = pool();

    // Commit 2 contracts for Alice and 1 contract for Bob.
    unary_call(
        &ch,
        &p,
        COMMAND_SERVICE,
        "SubmitAndWait",
        &create_ping_grpc_body(&alice, "participant_admin", "adv15-a1"),
        None,
    )
    .await
    .unwrap();
    unary_call(
        &ch,
        &p,
        COMMAND_SERVICE,
        "SubmitAndWait",
        &create_ping_grpc_body(&bob, "participant_admin", "adv15-b1"),
        None,
    )
    .await
    .unwrap();
    unary_call(
        &ch,
        &p,
        COMMAND_SERVICE,
        "SubmitAndWait",
        &create_ping_grpc_body(&alice, "participant_admin", "adv15-a2"),
        None,
    )
    .await
    .unwrap();

    let end_json = unary_call(&ch, &p, STATE_SERVICE, "GetLedgerEnd", &json!({}), None)
        .await
        .unwrap();
    let ledger_end = end_json["offset"]
        .as_i64()
        .or_else(|| end_json["offset"].as_str().and_then(|s| s.parse().ok()))
        .unwrap();
    assert!(
        ledger_end >= 3,
        "expected ledger_end >= 3, got {ledger_end}"
    );

    // 1. Strict party filter isolation on UpdateService/GetUpdates: Alice sees ONLY her 2 txs in deterministic order.
    let alice_updates = server_stream_call(
        &ch,
        &p,
        UPDATE_SERVICE,
        "GetUpdates",
        &json!({
            "beginExclusive": 0,
            "endInclusive": ledger_end,
            "updateFormat": {
                "includeTransactions": {
                    "eventFormat": {
                        "filtersByParty": {
                            alice.clone(): { "cumulative": [{ "wildcardFilter": {} }] }
                        }
                    },
                    "transactionShape": "TRANSACTION_SHAPE_ACS_DELTA"
                }
            }
        }),
        None,
    )
    .await
    .unwrap();
    let alice_tx_offsets: Vec<i64> = alice_updates
        .iter()
        .filter_map(|u| {
            u.get("transaction")
                .and_then(|t| t.get("offset"))
                .and_then(|o| {
                    o.as_i64()
                        .or_else(|| o.as_str().and_then(|s| s.parse().ok()))
                })
        })
        .collect();
    assert_eq!(
        alice_tx_offsets.len(),
        2,
        "Alice filter must return exactly 2 transactions, got: {alice_updates:?}"
    );
    assert!(
        alice_tx_offsets[0] < alice_tx_offsets[1],
        "UpdateService offsets must be strictly increasing"
    );

    // 2. Strict party filter isolation on StateService/GetActiveContracts: Bob sees ONLY his 1 active contract.
    let bob_acs = server_stream_call(
        &ch,
        &p,
        STATE_SERVICE,
        "GetActiveContracts",
        &json!({
            "activeAtOffset": ledger_end,
            "eventFormat": {
                "filtersByParty": {
                    bob.clone(): { "cumulative": [{ "wildcardFilter": {} }] }
                }
            }
        }),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        bob_acs.len(),
        1,
        "Bob ACS filter must return exactly 1 contract, got: {bob_acs:?}"
    );

    // 3. Negative control: begin_exclusive > end_inclusive -> FAILED_PRECONDITION (Canton OFFSET_OUT_OF_RANGE) or INVALID_ARGUMENT.
    let bad_range = server_stream_call(
        &ch,
        &p,
        UPDATE_SERVICE,
        "GetUpdates",
        &json!({
            "beginExclusive": ledger_end,
            "endInclusive": 1,
            "updateFormat": {
                "includeTransactions": {
                    "eventFormat": {
                        "filtersByParty": {
                            alice.clone(): { "cumulative": [{ "wildcardFilter": {} }] }
                        }
                    },
                    "transactionShape": "TRANSACTION_SHAPE_ACS_DELTA"
                }
            }
        }),
        None,
    )
    .await
    .expect_err("begin_exclusive > end_inclusive must fail");
    assert!(
        matches!(
            bad_range.code(),
            Code::FailedPrecondition | Code::InvalidArgument
        ),
        "expected FAILED_PRECONDITION/INVALID_ARGUMENT for begin > end, got: {bad_range:?}"
    );
    assert!(
        bad_range.message().contains("OFFSET_OUT_OF_RANGE"),
        "expected OFFSET_OUT_OF_RANGE error tag, got: {}",
        bad_range.message()
    );

    // 3b. Negative control: negative begin_exclusive (-1) -> INVALID_ARGUMENT (NEGATIVE_OFFSET).
    let neg_begin = server_stream_call(
        &ch,
        &p,
        UPDATE_SERVICE,
        "GetUpdates",
        &json!({
            "beginExclusive": -1,
            "endInclusive": ledger_end,
            "updateFormat": {
                "includeTransactions": {
                    "eventFormat": {
                        "filtersByParty": {
                            alice.clone(): { "cumulative": [{ "wildcardFilter": {} }] }
                        }
                    },
                    "transactionShape": "TRANSACTION_SHAPE_ACS_DELTA"
                }
            }
        }),
        None,
    )
    .await
    .expect_err("negative begin_exclusive must fail");
    assert_eq!(
        neg_begin.code(),
        Code::InvalidArgument,
        "expected INVALID_ARGUMENT for negative begin_exclusive, got: {neg_begin:?}"
    );
    assert!(
        neg_begin.message().contains("NEGATIVE_OFFSET"),
        "expected NEGATIVE_OFFSET error tag, got: {}",
        neg_begin.message()
    );

    // 4. Negative control: begin_exclusive > ledger_end (future offset) -> FAILED_PRECONDITION (OFFSET_OUT_OF_RANGE) / INVALID_ARGUMENT.
    let future_begin = server_stream_call(
        &ch,
        &p,
        UPDATE_SERVICE,
        "GetUpdates",
        &json!({
            "beginExclusive": ledger_end + 500,
            "endInclusive": ledger_end + 600,
            "updateFormat": {
                "includeTransactions": {
                    "eventFormat": {
                        "filtersByParty": {
                            alice.clone(): { "cumulative": [{ "wildcardFilter": {} }] }
                        }
                    },
                    "transactionShape": "TRANSACTION_SHAPE_ACS_DELTA"
                }
            }
        }),
        None,
    )
    .await
    .expect_err("future begin_exclusive > ledger_end must fail");
    assert!(
        matches!(
            future_begin.code(),
            Code::OutOfRange | Code::InvalidArgument | Code::FailedPrecondition
        ),
        "expected OUT_OF_RANGE/INVALID_ARGUMENT/FAILED_PRECONDITION for future begin_exclusive, got: {future_begin:?}"
    );
    assert!(
        future_begin.message().contains("OFFSET_AFTER_LEDGER_END"),
        "expected OFFSET_AFTER_LEDGER_END error tag, got: {}",
        future_begin.message()
    );

    // 5. Negative control: GetActiveContracts at future offset > ledger_end -> FAILED_PRECONDITION / INVALID_ARGUMENT.
    let future_acs = server_stream_call(
        &ch,
        &p,
        STATE_SERVICE,
        "GetActiveContracts",
        &json!({
            "activeAtOffset": ledger_end + 9999,
            "eventFormat": {
                "filtersByParty": {
                    alice.clone(): { "cumulative": [{ "wildcardFilter": {} }] }
                }
            }
        }),
        None,
    )
    .await
    .expect_err("GetActiveContracts at future offset must fail");
    assert!(
        matches!(
            future_acs.code(),
            Code::OutOfRange | Code::FailedPrecondition | Code::InvalidArgument
        ),
        "expected OUT_OF_RANGE/FAILED_PRECONDITION/INVALID_ARGUMENT for future activeAtOffset, got: {future_acs:?}"
    );

    // 6. TopologyManagerReadService/ListNamespaceDelegation on Admin API: filter isolation & unknown namespace filter returns 0 results cleanly.
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    let srv_admin = Arc::clone(&service);
    tokio::spawn(async move {
        let _ = serve_admin_listener(srv_admin, admin_listener).await;
    });
    let admin_ch = Channel::from_shared(format!("http://{admin_addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let all_nsd = unary_call(
        &admin_ch,
        &p,
        TOPO_READ_SERVICE,
        "ListNamespaceDelegation",
        &json!({}),
        None,
    )
    .await
    .unwrap();
    assert!(
        !all_nsd["results"].as_array().unwrap().is_empty(),
        "expected at least 1 namespace delegation"
    );
    let filtered_nsd = unary_call(
        &admin_ch,
        &p,
        TOPO_READ_SERVICE,
        "ListNamespaceDelegation",
        &json!({
            "filterNamespace": "1220ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        }),
        None,
    )
    .await
    .unwrap();
    let filtered_count = filtered_nsd["results"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(0);
    assert_eq!(
        filtered_count, 0,
        "non-matching namespace filter must return 0 delegations, got: {filtered_nsd:?}"
    );
}

#[tokio::test]
async fn adv16_corrupted_and_invalid_dar_uploads_rejected_without_store_pollution() {
    let service = Arc::new(ExecutionService::new());
    upload_builtin_ping(&service, None);
    let alice = allocate_party(&service, "alice_adv16", None);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = Arc::clone(&service);
    tokio::spawn(async move {
        let _ = serve_listener(srv, listener).await;
    });
    let ch = Channel::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let p = pool();

    let pkgs_before = unary_call(&ch, &p, ADMIN_PKG_SERVICE, "ListPackages", &json!({}), None)
        .await
        .unwrap();

    // Corrupt DAR cases: empty, non-ZIP garbage, truncated ZIP header.
    let cases: [(&str, Vec<u8>); 3] = [
        ("empty_dar", Vec::new()),
        (
            "corrupt_non_zip",
            b"NOT_A_VALID_ZIP_DAR_PAYLOAD_0123456789".to_vec(),
        ),
        (
            "truncated_zip",
            vec![0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00],
        ),
    ];

    for (label, bytes) in &cases {
        let b64 = b64_encode(bytes);
        // Admin PackageService/UploadDar
        let admin_err = unary_call(
            &ch,
            &p,
            ADMIN_PKG_SERVICE,
            "UploadDar",
            &json!({
                "dars": [{ "bytes": b64, "description": label }],
                "vetAllPackages": true
            }),
            None,
        )
        .await
        .expect_err(&format!("Admin UploadDar must reject {label}"));
        assert_eq!(
            admin_err.code(),
            Code::InvalidArgument,
            "Admin UploadDar {label}: expected INVALID_ARGUMENT, got {admin_err:?}"
        );

        // Ledger PackageManagementService/UploadDarFile
        let ledger_err = unary_call(
            &ch,
            &p,
            PKG_MGMT_SERVICE,
            "UploadDarFile",
            &json!({ "darFile": b64 }),
            None,
        )
        .await
        .expect_err(&format!("Ledger UploadDarFile must reject {label}"));
        assert_eq!(
            ledger_err.code(),
            Code::InvalidArgument,
            "Ledger UploadDarFile {label}: expected INVALID_ARGUMENT, got {ledger_err:?}"
        );
    }

    // Verify package store is completely unpolluted and follow-up command succeeds.
    let pkgs_after = unary_call(&ch, &p, ADMIN_PKG_SERVICE, "ListPackages", &json!({}), None)
        .await
        .unwrap();
    assert_eq!(
        pkgs_before, pkgs_after,
        "package store must remain unchanged after rejected DAR uploads"
    );

    unary_call(
        &ch,
        &p,
        COMMAND_SERVICE,
        "SubmitAndWait",
        &create_ping_grpc_body(&alice, "participant_admin", "adv16-post-reject-ok"),
        None,
    )
    .await
    .expect("follow-up command must succeed after rejected DAR uploads");
}
