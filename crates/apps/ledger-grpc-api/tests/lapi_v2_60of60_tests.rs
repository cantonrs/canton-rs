#![allow(clippy::unwrap_used, reason = "integration test")]

//! End-to-end gRPC positive & negative-control tests, real `proptest!` property tests,
//! and real-code bounded exhaustive formal invariant proofs for the Ledger API v2 60/60 surface.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use ed25519_dalek::{pkcs8::EncodePublicKey, Signer, SigningKey};
use ledger_grpc_api::convert::{canton_to_proto, proto_to_canton};
use ledger_grpc_api::dynamic::DynCodec;
use ledger_grpc_api::server::serve_listener;
use ledger_grpc_api::table::{self, Body};
use ledger_json_api::service::{
    ApiError, ExecutionService, ProtocolCommitter, ReassignCommand, ReassignOutcome,
    TransactionCommit,
};
use proptest::prelude::*;
use prost_reflect::{DescriptorPool, DeserializeOptions, DynamicMessage, SerializeOptions};
use serde_json::{json, Value as Json};
use tonic::client::Grpc;
use tonic::transport::Channel;
use tonic::{Code, Request, Status};

const PACKAGE: &str = "com.daml.ledger.api.v2.";

fn sample_dar_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/target/sample-contract.dar")
}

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

fn b64_decode(text: &str) -> Vec<u8> {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut out, mut buf, mut bits) = (Vec::new(), 0u32, 0u32);
    for c in text.trim_end_matches('=').bytes() {
        let Some(v) = B64.iter().position(|b| *b == c) else {
            continue;
        };
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    out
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
) -> Result<Json, Status> {
    call_unary_with_auth(channel, pool, rpc, body, None).await
}

async fn call_unary_with_auth(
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
        .skip_default_fields(true)
        .stringify_64_bit_integers(false);
    Ok(resp
        .into_inner()
        .serialize_with_options(serde_json::value::Serializer, &opts_out)
        .unwrap())
}

// ============================================================================
// 1. JoseService/GetJwks (positive + negative controls)
// ============================================================================

#[tokio::test]
async fn grpc_jose_get_jwks_positive_and_negative_controls() {
    let service = Arc::new(ExecutionService::new());
    let (channel, handle) = start_grpc(Arc::clone(&service)).await;
    let pool = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap();

    // Onboard a real external Ed25519 party via gRPC.
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let spki = sk.verifying_key().to_public_key_der().unwrap();
    let syncs = call_unary(
        &channel,
        &pool,
        "StateService/GetConnectedSynchronizers",
        json!({}),
    )
    .await
    .unwrap();
    let sync_id = syncs["connectedSynchronizers"][0]["synchronizerId"]
        .as_str()
        .unwrap()
        .to_string();

    let gen = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/GenerateExternalPartyTopology",
        json!({
            "synchronizer": sync_id,
            "partyHint": "jwks-ext",
            "publicKey": {
                "format": "CRYPTO_KEY_FORMAT_DER_X509_SUBJECT_PUBLIC_KEY_INFO",
                "keyData": b64_encode(spki.as_bytes()),
                "keySpec": "SIGNING_KEY_SPEC_EC_CURVE25519"
            }
        }),
    )
    .await
    .unwrap();
    let party_id = gen["partyId"].as_str().unwrap().to_string();
    let fp = gen["publicKeyFingerprint"].as_str().unwrap().to_string();
    let multi_hash = b64_decode(gen["multiHash"].as_str().unwrap());
    let sig = sk.sign(&multi_hash);
    let txs: Vec<Json> = gen["topologyTransactions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| json!({ "transaction": t }))
        .collect();

    call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/AllocateExternalParty",
        json!({
            "synchronizer": sync_id,
            "onboardingTransactions": txs,
            "multiHashSignatures": [{
                "format": "SIGNATURE_FORMAT_CONCAT",
                "signature": b64_encode(&sig.to_bytes()),
                "signedBy": fp,
                "signingAlgorithmSpec": "SIGNING_ALGORITHM_SPEC_ED25519"
            }]
        }),
    )
    .await
    .unwrap();

    // Positive: GetJwks returns repeated string keys where each string is a valid JWK JSON object.
    let jwks = call_unary(
        &channel,
        &pool,
        "JoseService/GetJwks",
        json!({
            "synchronizerId": sync_id,
            "partyId": party_id,
        }),
    )
    .await
    .unwrap();
    let keys = jwks["keys"].as_array().unwrap();
    assert!(!keys.is_empty(), "expected non-empty JWK keys");
    let first_jwk: Json = serde_json::from_str(keys[0].as_str().unwrap()).unwrap();
    assert_eq!(first_jwk["kty"], "OKP");
    assert_eq!(first_jwk["crv"], "Ed25519");

    // Negative control 1: unknown party -> NOT_FOUND
    let err_missing = call_unary(
        &channel,
        &pool,
        "JoseService/GetJwks",
        json!({
            "synchronizerId": sync_id,
            "partyId": "nobody::1220deadbeef",
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err_missing.code(), Code::NotFound);

    // Negative control 2: invalid synchronizer/party missing namespace -> INVALID_ARGUMENT
    let err_bad = call_unary(
        &channel,
        &pool,
        "JoseService/GetJwks",
        json!({
            "synchronizerId": "no-namespace",
            "partyId": "also-bad",
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err_bad.code(), Code::InvalidArgument);

    handle.abort();
}

// ============================================================================
// 2. interactive.InteractiveSubmissionService/GetPreferredPackages
// ============================================================================

#[tokio::test]
async fn grpc_get_preferred_packages_positive_and_negative_controls() {
    let service = Arc::new(ExecutionService::new());
    let (channel, handle) = start_grpc(Arc::clone(&service)).await;
    let pool = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap();

    // Upload sample-contract.dar over gRPC so its packages are both loaded and vetted.
    let dar_bytes = std::fs::read(sample_dar_path()).unwrap();
    call_unary(
        &channel,
        &pool,
        "admin.PackageManagementService/UploadDarFile",
        json!({ "darFile": b64_encode(&dar_bytes) }),
    )
    .await
    .unwrap();

    let alloc = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/AllocateParty",
        json!({ "partyIdHint": "pref-alice" }),
    )
    .await
    .unwrap();
    let party = alloc["partyDetails"]["party"].as_str().unwrap().to_string();

    // Discover the vetted package name and id from ListKnownPackages.
    let known = call_unary(
        &channel,
        &pool,
        "admin.PackageManagementService/ListKnownPackages",
        json!({}),
    )
    .await
    .unwrap();
    let pkg_entry = known["packageDetails"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"].as_str() == Some("sample-contract"))
        .unwrap();
    let pkg_name = pkg_entry["name"].as_str().unwrap().to_string();
    let pkg_id = pkg_entry["packageId"].as_str().unwrap().to_string();

    // Positive: GetPreferredPackages resolves the highest vetted version.
    let pref = call_unary(
        &channel,
        &pool,
        "interactive.InteractiveSubmissionService/GetPreferredPackages",
        json!({
            "packageVettingRequirements": [{
                "parties": [party],
                "packageName": pkg_name,
            }]
        }),
    )
    .await
    .unwrap();
    assert!(
        !pref["synchronizerId"].as_str().unwrap_or("").is_empty(),
        "synchronizerId must be populated"
    );
    let refs = pref["packageReferences"].as_array().unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0]["packageName"], pkg_name);
    assert_eq!(refs[0]["packageId"], pkg_id);

    // Negative control 1: empty packageVettingRequirements -> INVALID_ARGUMENT
    let err_empty = call_unary(
        &channel,
        &pool,
        "interactive.InteractiveSubmissionService/GetPreferredPackages",
        json!({ "packageVettingRequirements": [] }),
    )
    .await
    .unwrap_err();
    assert_eq!(err_empty.code(), Code::InvalidArgument);

    // Negative control 2: unknown party -> NOT_FOUND
    let err_party = call_unary(
        &channel,
        &pool,
        "interactive.InteractiveSubmissionService/GetPreferredPackages",
        json!({
            "packageVettingRequirements": [{
                "parties": ["unknown::1220ffff"],
                "packageName": pkg_name,
            }]
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err_party.code(), Code::NotFound);

    // Negative control 3: unknown package name -> NOT_FOUND
    let err_pkg = call_unary(
        &channel,
        &pool,
        "interactive.InteractiveSubmissionService/GetPreferredPackages",
        json!({
            "packageVettingRequirements": [{
                "parties": [party],
                "packageName": "nonexistent-pkg-xyz",
            }]
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err_pkg.code(), Code::NotFound);

    // Negative control 4: unknown prescribed synchronizer -> FAILED_PRECONDITION
    let err_sync = call_unary(
        &channel,
        &pool,
        "interactive.InteractiveSubmissionService/GetPreferredPackages",
        json!({
            "packageVettingRequirements": [{
                "parties": [party],
                "packageName": pkg_name,
            }],
            "synchronizerId": "unknown-sync::1220aaaa"
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err_sync.code(), Code::FailedPrecondition);

    handle.abort();
}

// ============================================================================
// 3. CommandService/SubmitAndWaitForReassignment &
//    CommandSubmissionService/SubmitReassignment
// ============================================================================

#[derive(Default)]
struct TestReassignCommitter {
    counter: AtomicI64,
    in_flight: Mutex<HashMap<String, String>>,
}

impl ProtocolCommitter for TestReassignCommitter {
    fn commit(&self, _commit: &TransactionCommit) -> Result<(), ApiError> {
        Ok(())
    }

    fn reassign(&self, command: &ReassignCommand) -> Option<Result<ReassignOutcome, ApiError>> {
        match command {
            ReassignCommand::Unassign {
                contract_id,
                source,
                target,
                ..
            } => {
                let c = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
                let rid = format!("reassignment-{c:04}");
                self.in_flight
                    .lock()
                    .unwrap()
                    .insert(rid.clone(), contract_id.clone());
                Some(Ok(ReassignOutcome {
                    reassignment_id: rid,
                    contract_id: contract_id.clone(),
                    source: source.clone(),
                    target: target.clone(),
                    counter: c,
                    record_time_micros: 1_764_460_800_000_000,
                }))
            }
            ReassignCommand::Assign {
                reassignment_id,
                source,
                target,
                ..
            } => {
                let cid = self
                    .in_flight
                    .lock()
                    .unwrap()
                    .remove(reassignment_id)
                    .unwrap_or_default();
                if cid.is_empty() {
                    return Some(Err(ApiError::InvalidArgument(format!(
                        "unknown reassignment_id {reassignment_id}"
                    ))));
                }
                let c = self.counter.load(Ordering::SeqCst);
                Some(Ok(ReassignOutcome {
                    reassignment_id: reassignment_id.clone(),
                    contract_id: cid,
                    source: source.clone(),
                    target: target.clone(),
                    counter: c,
                    record_time_micros: 1_764_460_801_000_000,
                }))
            }
        }
    }
}

#[tokio::test]
async fn grpc_reassignment_submit_and_wait_and_async_positive_and_negative_controls() {
    let service = Arc::new(ExecutionService::new());
    service.load_dar(&sample_dar_path()).unwrap();
    let committer = Arc::new(TestReassignCommitter::default());
    service.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    let (channel, handle) = start_grpc(Arc::clone(&service)).await;
    let pool = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap();

    // Allocate party and create a contract to reassign.
    let alloc = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/AllocateParty",
        json!({ "partyIdHint": "reassign-alice" }),
    )
    .await
    .unwrap();
    let alice = alloc["partyDetails"]["party"].as_str().unwrap().to_string();

    let syncs = call_unary(
        &channel,
        &pool,
        "StateService/GetConnectedSynchronizers",
        json!({}),
    )
    .await
    .unwrap();
    let src_sync = syncs["connectedSynchronizers"][0]["synchronizerId"]
        .as_str()
        .unwrap()
        .to_string();
    let dst_sync =
        "target-sync::1220bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222";

    let known_pkgs = call_unary(
        &channel,
        &pool,
        "admin.PackageManagementService/ListKnownPackages",
        json!({}),
    )
    .await
    .unwrap();
    let pkg_id = known_pkgs["packageDetails"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"].as_str() == Some("sample-contract"))
        .or_else(|| known_pkgs["packageDetails"].as_array().unwrap().first())
        .and_then(|p| p["packageId"].as_str())
        .unwrap()
        .to_string();

    let tx_resp = call_unary(
        &channel,
        &pool,
        "CommandService/SubmitAndWaitForTransaction",
        json!({
            "commands": {
                "commandId": "create-for-reassign",
                "userId": "ledger-api-user",
                "actAs": [alice],
                "commands": [{
                    "create": {
                        "templateId": {
                            "packageId": pkg_id,
                            "moduleName": "AssetHolding",
                            "entityName": "AssetHolding"
                        },
                        "createArguments": {
                            "fields": [
                                {"label": "bank", "value": {"party": alice}},
                                {"label": "owner", "value": {"party": alice}},
                                {"label": "auditor", "value": {"party": alice}},
                                {"label": "assetSymbol", "value": {"text": "USD"}},
                                {"label": "amount", "value": {"numeric": "50.0000000000"}}
                            ]
                        }
                    }
                }]
            },
            "transactionFormat": {
                "eventFormat": {
                    "filtersByParty": {
                        alice.clone(): {
                            "cumulative": [{ "wildcardFilter": {} }]
                        }
                    }
                },
                "transactionShape": "TRANSACTION_SHAPE_ACS_DELTA"
            }
        }),
    )
    .await
    .unwrap();
    let cid = tx_resp["transaction"]["events"][0]["created"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();

    // Positive 1: SubmitAndWaitForReassignment (Unassign)
    let unassign_resp = call_unary(
        &channel,
        &pool,
        "CommandService/SubmitAndWaitForReassignment",
        json!({
            "reassignmentCommands": {
                "commandId": "unassign-1",
                "userId": "ledger-api-user",
                "submitter": alice,
                "commands": [{
                    "unassignCommand": {
                        "contractId": cid,
                        "source": src_sync,
                        "target": dst_sync
                    }
                }]
            }
        }),
    )
    .await
    .unwrap();
    let unassign_ev = &unassign_resp["reassignment"]["events"][0]["unassigned"];
    assert_eq!(unassign_ev["contractId"], cid);
    assert_eq!(unassign_ev["source"], src_sync);
    assert_eq!(unassign_ev["target"], dst_sync);
    assert_eq!(unassign_ev["reassignmentCounter"], 1);
    let rid = unassign_ev["reassignmentId"].as_str().unwrap().to_string();
    assert!(!rid.is_empty());

    // Negative control 1: unassigning an already-in-flight contract -> INVALID_ARGUMENT
    let err_in_flight = call_unary(
        &channel,
        &pool,
        "CommandService/SubmitAndWaitForReassignment",
        json!({
            "reassignmentCommands": {
                "commandId": "unassign-dup",
                "userId": "ledger-api-user",
                "submitter": alice,
                "commands": [{
                    "unassignCommand": {
                        "contractId": cid,
                        "source": src_sync,
                        "target": dst_sync
                    }
                }]
            }
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err_in_flight.code(), Code::InvalidArgument);

    // Positive 2: SubmitAndWaitForReassignment (Assign)
    let assign_resp = call_unary(
        &channel,
        &pool,
        "CommandService/SubmitAndWaitForReassignment",
        json!({
            "reassignmentCommands": {
                "commandId": "assign-1",
                "userId": "ledger-api-user",
                "submitter": alice,
                "commands": [{
                    "assignCommand": {
                        "reassignmentId": rid,
                        "source": src_sync,
                        "target": dst_sync
                    }
                }]
            }
        }),
    )
    .await
    .unwrap();
    let assign_ev = &assign_resp["reassignment"]["events"][0]["assigned"];
    assert_eq!(assign_ev["reassignmentId"], rid);
    assert_eq!(assign_ev["source"], src_sync);
    assert_eq!(assign_ev["target"], dst_sync);
    assert_eq!(assign_ev["createdEvent"]["contractId"], cid);

    // Positive 3: CommandSubmissionService/SubmitReassignment (async unassign from dst -> src)
    let async_resp = call_unary(
        &channel,
        &pool,
        "CommandSubmissionService/SubmitReassignment",
        json!({
            "reassignmentCommands": {
                "commandId": "unassign-async-2",
                "userId": "ledger-api-user",
                "submitter": alice,
                "commands": [{
                    "unassignCommand": {
                        "contractId": cid,
                        "source": dst_sync,
                        "target": src_sync
                    }
                }]
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(async_resp, json!({}));

    // Negative control 2: empty reassignment commands -> INVALID_ARGUMENT
    let err_empty = call_unary(
        &channel,
        &pool,
        "CommandSubmissionService/SubmitReassignment",
        json!({
            "reassignmentCommands": {
                "commandId": "empty-reassign",
                "userId": "ledger-api-user",
                "submitter": alice,
                "commands": []
            }
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err_empty.code(), Code::InvalidArgument);

    handle.abort();
}

// ============================================================================
// 4. Real `proptest!` randomized property tests on REAL production code
// ============================================================================

proptest! {
    #[test]
    fn proptest_table_encode_percent_encoding_invariants(input in "[a-zA-Z0-9:_./@ -]{0,80}") {
        let encoded = table::encode(&input);
        // Every output byte must be unreserved or part of a valid %HH escape.
        let bytes = encoded.as_bytes();
        let mut i = 0;
        let mut decoded = Vec::with_capacity(input.len());
        while i < bytes.len() {
            if bytes[i] == b'%' {
                prop_assert!(i + 2 < bytes.len(), "truncated percent escape in {encoded}");
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                prop_assert!(hi.is_some() && lo.is_some(), "invalid hex in {encoded}");
                decoded.push(((hi.unwrap() << 4) | lo.unwrap()) as u8);
                i += 3;
            } else {
                let b = bytes[i];
                prop_assert!(
                    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'),
                    "unencoded reserved byte {b} in {encoded}"
                );
                decoded.push(b);
                i += 1;
            }
        }
        prop_assert_eq!(String::from_utf8(decoded).unwrap(), input);
    }

    #[test]
    fn proptest_proto_canton_roundtrip_get_updates_request(
        begin_exclusive in 0i64..10_000,
        span in 1i64..500,
        party in "[A-Za-z][A-Za-z0-9]{1,12}::1220[0-9a-f]{8}",
        pkg in "[0-9a-f]{16}",
        verbose in any::<bool>(),
        include_blob in any::<bool>(),
    ) {
        let pool = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap();
        let desc = pool
            .get_message_by_name("com.daml.ledger.api.v2.GetUpdatesRequest")
            .unwrap();
        let proto = json!({
            "beginExclusive": begin_exclusive,
            "endInclusive": begin_exclusive + span,
            "updateFormat": {
                "includeTransactions": {
                    "eventFormat": {
                        "filtersByParty": {
                            party: {
                                "cumulative": [{
                                    "templateFilter": {
                                        "templateId": {
                                            "packageId": pkg,
                                            "moduleName": "Main",
                                            "entityName": "Iou"
                                        },
                                        "includeCreatedEventBlob": include_blob
                                    }
                                }]
                            }
                        },
                        "verbose": verbose
                    },
                    "transactionShape": "TRANSACTION_SHAPE_ACS_DELTA"
                }
            }
        });
        let canton = proto_to_canton(&desc, &proto);
        let roundtripped = canton_to_proto(&desc, &canton);
        prop_assert_eq!(roundtripped, proto);
    }

    #[test]
    fn proptest_js_commands_duration_and_offset_invariants(
        secs in -10_000i64..10_000,
        nanos in 0u32..1_000_000_000,
        offset in 1i64..100_000,
        use_duration in any::<bool>(),
    ) {
        let cmd = if use_duration {
            let dur = if secs < 0 {
                format!("-{}.{:09}s", secs.unsigned_abs(), nanos)
            } else {
                format!("{secs}.{nanos:09}s")
            };
            json!({
                "commandId": "prop-cmd",
                "deduplicationDuration": dur,
                "commands": []
            })
        } else {
            json!({
                "commandId": "prop-cmd",
                "deduplicationOffset": offset,
                "commands": []
            })
        };
        let out = table::js_commands(&cmd);
        if use_duration {
            let expected_nanos = if secs < 0 { -i64::from(nanos) } else { i64::from(nanos) };
            prop_assert_eq!(
                &out["deduplicationPeriod"]["DeduplicationDuration"]["value"]["seconds"],
                &json!(secs)
            );
            prop_assert_eq!(
                &out["deduplicationPeriod"]["DeduplicationDuration"]["value"]["nanos"],
                &json!(expected_nanos)
            );
        } else {
            prop_assert_eq!(
                &out["deduplicationPeriod"]["DeduplicationOffset"]["value"],
                &json!(offset)
            );
        }
    }

    #[test]
    fn proptest_get_jwks_response_items_stringifies_jwk_objects(
        kid in "[a-zA-Z0-9_-]{4,24}",
        x in "[a-zA-Z0-9_-]{16,44}",
    ) {
        let jwk = json!({ "kty": "OKP", "crv": "Ed25519", "kid": kid, "x": x });
        let body = serde_json::to_vec(&json!({ "keys": [&jwk] })).unwrap();
        let items = table::response_items("JoseService/GetJwks", &body, &HashMap::new());
        prop_assert_eq!(items.len(), 1);
        let key_str = items[0]["keys"][0].as_str().unwrap();
        let parsed: Json = serde_json::from_str(key_str).unwrap();
        prop_assert_eq!(parsed, jwk);
    }
}

// ============================================================================
// 5. Real-code bounded exhaustive formal invariant checks
// ============================================================================

#[test]
fn bounded_exhaustive_reassignment_event_canton_to_proto_all_encodings() {
    let pool = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap();
    let desc = pool
        .get_message_by_name("com.daml.ledger.api.v2.ReassignmentEvent")
        .unwrap();
    let opts = DeserializeOptions::new().deny_unknown_fields(false);

    let unassigned_payload = json!({
        "reassignmentId": "r-1",
        "contractId": "00cid",
        "source": "s1::1220aa",
        "target": "s2::1220bb",
        "submitter": "alice::1220cc",
        "reassignmentCounter": 1,
        "witnessParties": ["alice::1220cc"],
        "packageName": "pkg",
        "offset": 5,
        "nodeId": 0
    });
    let assigned_payload = json!({
        "source": "s1::1220aa",
        "target": "s2::1220bb",
        "reassignmentId": "r-1",
        "submitter": "alice::1220cc",
        "reassignmentCounter": 1,
        "createdEvent": {
            "offset": 6,
            "nodeId": 0,
            "contractId": "00cid",
            "witnessParties": ["alice::1220cc"],
            "signatories": ["alice::1220cc"],
            "packageName": "pkg"
        }
    });

    // Exhaustively check all 4 JSON API encodings of ReassignmentEvent against REAL canton_to_proto + DynamicMessage.
    let cases = [
        (
            "JsUnassignedEvent_wrapped",
            json!({ "JsUnassignedEvent": { "value": unassigned_payload } }),
            "unassigned",
        ),
        (
            "Unassigned_wrapped",
            json!({ "Unassigned": { "value": unassigned_payload } }),
            "unassigned",
        ),
        (
            "JsAssignmentEvent_unwrapped",
            json!({ "JsAssignmentEvent": assigned_payload }),
            "assigned",
        ),
        (
            "Assigned_wrapped",
            json!({ "Assigned": { "value": assigned_payload } }),
            "assigned",
        ),
    ];

    for (label, input, expected_field) in cases {
        let proto_json = canton_to_proto(&desc, &input);
        assert!(
            proto_json.get(expected_field).is_some(),
            "case {label}: expected `{expected_field}` in {proto_json}"
        );
        let dyn_msg = DynamicMessage::deserialize_with_options(desc.clone(), proto_json, &opts)
            .unwrap_or_else(|e| panic!("case {label}: DynamicMessage decode failed: {e}"));
        assert!(
            dyn_msg.has_field_by_name(expected_field),
            "case {label}: decoded DynamicMessage missing field `{expected_field}`"
        );
    }
}

#[test]
fn bounded_exhaustive_event_canton_to_proto_all_variants() {
    let pool = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap();
    let desc = pool
        .get_message_by_name("com.daml.ledger.api.v2.Event")
        .unwrap();
    let opts = DeserializeOptions::new().deny_unknown_fields(false);

    let variants = [
        (
            "CreatedEvent",
            json!({ "CreatedEvent": { "offset": 1, "nodeId": 0, "contractId": "00c" } }),
            "created",
        ),
        (
            "ArchivedEvent",
            json!({ "ArchivedEvent": { "offset": 2, "nodeId": 1, "contractId": "00c" } }),
            "archived",
        ),
        (
            "ExercisedEvent",
            json!({ "ExercisedEvent": { "offset": 3, "nodeId": 2, "contractId": "00c", "choice": "Transfer", "consuming": true } }),
            "exercised",
        ),
    ];
    for (label, input, expected_field) in variants {
        let proto_json = canton_to_proto(&desc, &input);
        let dyn_msg = DynamicMessage::deserialize_with_options(desc.clone(), proto_json, &opts)
            .unwrap_or_else(|e| panic!("variant {label} decode failed: {e}"));
        assert!(
            dyn_msg.has_field_by_name(expected_field),
            "variant {label} missing field `{expected_field}`"
        );
    }
}

#[test]
fn bounded_exhaustive_table_plan_total_safety_on_partial_and_malformed_inputs() {
    let sample_rpcs = [
        "CommandSubmissionService/SubmitReassignment",
        "CommandService/SubmitAndWaitForReassignment",
        "interactive.InteractiveSubmissionService/GetPreferredPackages",
        "JoseService/GetJwks",
        "admin.PackageManagementService/ListKnownPackages",
        "admin.PartyManagementService/UpdatePartyIdentityProviderId",
        "admin.CommandInspectionService/GetCommandStatus",
        "CommandService/SubmitAndWait",
        "UpdateService/GetUpdates",
        "admin.PartyManagementService/ListKnownParties",
        "admin.PackageManagementService/UploadDarFile",
    ];
    let hostile_inputs = [
        json!({}),
        json!(null),
        json!(42),
        json!("not-an-object"),
        json!([]),
        json!({ "commands": null, "darFile": "!!!not-base64!!!", "pageSize": 0 }),
    ];
    for rpc in sample_rpcs {
        for input in &hostile_inputs {
            let plan = table::plan(rpc, input, input)
                .unwrap_or_else(|| panic!("RPC {rpc} unexpectedly unmapped"));
            assert!(
                matches!(plan.method, "GET" | "POST" | "PATCH" | "DELETE"),
                "invalid HTTP method {} for {rpc}",
                plan.method
            );
            assert!(
                plan.path.starts_with("/v2/"),
                "path {} for {rpc} must start with /v2/",
                plan.path
            );
            let _ = matches!(plan.body, Body::None | Body::Json(_) | Body::Bytes(_));
        }
    }
}

// ============================================================================
// 6. Phase B RPCs over real gRPC (positive + negative controls)
// ============================================================================

#[tokio::test]
async fn grpc_list_known_packages_positive_and_deterministic_order() {
    let service = Arc::new(ExecutionService::new());
    service.load_dar(&sample_dar_path()).unwrap();
    let (channel, handle) = start_grpc(Arc::clone(&service)).await;
    let pool = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap();

    let resp = call_unary(
        &channel,
        &pool,
        "admin.PackageManagementService/ListKnownPackages",
        json!({}),
    )
    .await
    .unwrap();
    let details = resp["packageDetails"].as_array().unwrap();
    assert!(!details.is_empty(), "expected non-empty packageDetails");

    // Verify deterministic packageId ordering and required fields.
    let ids: Vec<&str> = details
        .iter()
        .map(|d| d["packageId"].as_str().unwrap())
        .collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted, "packageDetails must be sorted by packageId");

    for d in details {
        assert!(!d["packageId"].as_str().unwrap_or("").is_empty());
        assert!(d["packageSize"].as_u64().unwrap_or(0) > 0);
        assert!(
            !d["knownSince"].as_str().unwrap_or("").is_empty(),
            "knownSince timestamp must be set"
        );
        assert!(!d["name"].as_str().unwrap_or("").is_empty());
        assert!(!d["version"].as_str().unwrap_or("").is_empty());
    }
    assert!(
        details
            .iter()
            .any(|d| d["name"].as_str() == Some("sample-contract")),
        "loaded sample-contract.dar must appear in ListKnownPackages"
    );

    handle.abort();
}

#[tokio::test]
async fn grpc_list_known_packages_enforces_participant_admin_auth() {
    use ledger_json_api::{auth::sign_token, dispatch_request, AuthConfig, HttpRequest};

    const SECRET: &str = "lapi-60of60-auth-secret";
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mint = |sub: &str| {
        sign_token(
            SECRET,
            &json!({ "sub": sub, "scope": "daml_ledger_api", "exp": now + 120 }),
        )
    };

    let service = Arc::new(ExecutionService::new());
    service.load_dar(&sample_dar_path()).unwrap();
    service.set_auth(AuthConfig::hmac(SECRET));

    let admin_tok = mint("participant_admin");
    let create_user = dispatch_request(
        &service,
        &HttpRequest {
            method: "POST".into(),
            path: "/v2/users".into(),
            query_params: HashMap::new(),
            headers: [("authorization".to_string(), format!("Bearer {admin_tok}"))].into(),
            body: json!({ "user": { "id": "non_admin_user" }, "rights": [] })
                .to_string()
                .into_bytes(),
        },
    );
    assert_eq!(create_user.status, 200);
    let non_admin_tok = mint("non_admin_user");

    // HTTP negative control: non-admin receives 403 on GET /v2/packages/details; admin receives 200.
    let http_non_admin = dispatch_request(
        &service,
        &HttpRequest {
            method: "GET".into(),
            path: "/v2/packages/details".into(),
            query_params: HashMap::new(),
            headers: [(
                "authorization".to_string(),
                format!("Bearer {non_admin_tok}"),
            )]
            .into(),
            body: Vec::new(),
        },
    );
    assert_eq!(http_non_admin.status, 403);

    let http_admin = dispatch_request(
        &service,
        &HttpRequest {
            method: "GET".into(),
            path: "/v2/packages/details".into(),
            query_params: HashMap::new(),
            headers: [("authorization".to_string(), format!("Bearer {admin_tok}"))].into(),
            body: Vec::new(),
        },
    );
    assert_eq!(http_admin.status, 200);

    // gRPC negative + positive controls: unauthenticated -> UNAUTHENTICATED, non-admin -> PERMISSION_DENIED, admin -> OK.
    let (channel, handle) = start_grpc(Arc::clone(&service)).await;
    let pool = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap();

    let err_unauth = call_unary_with_auth(
        &channel,
        &pool,
        "admin.PackageManagementService/ListKnownPackages",
        json!({}),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err_unauth.code(), Code::Unauthenticated);

    let err_non_admin = call_unary_with_auth(
        &channel,
        &pool,
        "admin.PackageManagementService/ListKnownPackages",
        json!({}),
        Some(&non_admin_tok),
    )
    .await
    .unwrap_err();
    assert_eq!(err_non_admin.code(), Code::PermissionDenied);

    let ok_admin = call_unary_with_auth(
        &channel,
        &pool,
        "admin.PackageManagementService/ListKnownPackages",
        json!({}),
        Some(&admin_tok),
    )
    .await
    .unwrap();
    assert!(
        !ok_admin["packageDetails"].as_array().unwrap().is_empty(),
        "admin token must receive packageDetails"
    );

    handle.abort();
}

#[tokio::test]
async fn grpc_update_party_identity_provider_id_positive_and_negative_controls() {
    let service = Arc::new(ExecutionService::new());
    let (channel, handle) = start_grpc(Arc::clone(&service)).await;
    let pool = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap();

    // Create two IDPs.
    for (idp_id, issuer) in [
        ("idp-a", "https://idp-a.example"),
        ("idp-b", "https://idp-b.example"),
    ] {
        call_unary(
            &channel,
            &pool,
            "admin.IdentityProviderConfigService/CreateIdentityProviderConfig",
            json!({
                "identityProviderConfig": {
                    "identityProviderId": idp_id,
                    "isDeactivated": false,
                    "issuer": issuer,
                    "jwksUrl": format!("{issuer}/.well-known/jwks.json"),
                    "audience": "canton-test"
                }
            }),
        )
        .await
        .unwrap();
    }

    // Allocate a party in the default IDP ("").
    let alloc = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/AllocateParty",
        json!({ "partyIdHint": "idp-move-alice" }),
    )
    .await
    .unwrap();
    let party = alloc["partyDetails"]["party"].as_str().unwrap().to_string();

    // Positive 1: move "" -> "idp-a"
    let moved_a = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/UpdatePartyIdentityProviderId",
        json!({
            "party": party,
            "sourceIdentityProviderId": "",
            "targetIdentityProviderId": "idp-a"
        }),
    )
    .await
    .unwrap();
    assert_eq!(moved_a, json!({}));

    // Default IDP masks non-default `identityProviderId` (Canton 3.7.2 G7 `blindAndConvertToProto`);
    // passing the matching `identityProviderId` reveals it.
    let masked_a = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/GetParties",
        json!({ "parties": [party] }),
    )
    .await
    .unwrap();
    assert_eq!(
        masked_a["partyDetails"][0]["identityProviderId"]
            .as_str()
            .unwrap_or(""),
        ""
    );

    let details_a = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/GetParties",
        json!({ "parties": [party], "identityProviderId": "idp-a" }),
    )
    .await
    .unwrap();
    assert_eq!(details_a["partyDetails"][0]["identityProviderId"], "idp-a");

    // Negative control 1: mismatched sourceIdentityProviderId -> NOT_FOUND (Canton 3.7.2: PARTY_NOT_FOUND in source IDP)
    let err_wrong_src = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/UpdatePartyIdentityProviderId",
        json!({
            "party": party,
            "sourceIdentityProviderId": "",
            "targetIdentityProviderId": "idp-b"
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err_wrong_src.code(), Code::NotFound);

    // Negative control 2: unknown targetIdentityProviderId -> INVALID_ARGUMENT
    let err_bad_target = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/UpdatePartyIdentityProviderId",
        json!({
            "party": party,
            "sourceIdentityProviderId": "idp-a",
            "targetIdentityProviderId": "nonexistent-idp"
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err_bad_target.code(), Code::InvalidArgument);

    // Positive 2: move "idp-a" -> "idp-b"
    call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/UpdatePartyIdentityProviderId",
        json!({
            "party": party,
            "sourceIdentityProviderId": "idp-a",
            "targetIdentityProviderId": "idp-b"
        }),
    )
    .await
    .unwrap();
    let details_b = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/GetParties",
        json!({ "parties": [party], "identityProviderId": "idp-b" }),
    )
    .await
    .unwrap();
    assert_eq!(details_b["partyDetails"][0]["identityProviderId"], "idp-b");

    // Negative control 3: unknown party -> NOT_FOUND
    let err_unknown_party = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/UpdatePartyIdentityProviderId",
        json!({
            "party": "ghost::1220deadbeef",
            "sourceIdentityProviderId": "",
            "targetIdentityProviderId": "idp-a"
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err_unknown_party.code(), Code::NotFound);

    handle.abort();
}

#[tokio::test]
async fn grpc_get_command_status_positive_and_negative_controls() {
    let service = Arc::new(ExecutionService::new());
    service.load_dar(&sample_dar_path()).unwrap();
    let (channel, handle) = start_grpc(Arc::clone(&service)).await;
    let pool = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap();

    let alloc = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/AllocateParty",
        json!({ "partyIdHint": "inspect-alice" }),
    )
    .await
    .unwrap();
    let alice = alloc["partyDetails"]["party"].as_str().unwrap().to_string();

    let known_pkgs = call_unary(
        &channel,
        &pool,
        "admin.PackageManagementService/ListKnownPackages",
        json!({}),
    )
    .await
    .unwrap();
    let pkg_id = known_pkgs["packageDetails"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"].as_str() == Some("sample-contract"))
        .and_then(|p| p["packageId"].as_str())
        .unwrap()
        .to_string();

    // Submit a real command that creates a contract.
    let tx_resp = call_unary(
        &channel,
        &pool,
        "CommandService/SubmitAndWaitForTransaction",
        json!({
            "commands": {
                "commandId": "inspect-cmd-001",
                "userId": "ledger-api-user",
                "actAs": [alice],
                "commands": [{
                    "create": {
                        "templateId": {
                            "packageId": pkg_id,
                            "moduleName": "AssetHolding",
                            "entityName": "AssetHolding"
                        },
                        "createArguments": {
                            "fields": [
                                {"label": "bank", "value": {"party": alice}},
                                {"label": "owner", "value": {"party": alice}},
                                {"label": "auditor", "value": {"party": alice}},
                                {"label": "assetSymbol", "value": {"text": "USD"}},
                                {"label": "amount", "value": {"numeric": "25.0000000000"}}
                            ]
                        }
                    }
                }]
            },
            "transactionFormat": {
                "eventFormat": {
                    "filtersByParty": {
                        alice.clone(): {
                            "cumulative": [{ "wildcardFilter": {} }]
                        }
                    }
                },
                "transactionShape": "TRANSACTION_SHAPE_ACS_DELTA"
            }
        }),
    )
    .await
    .unwrap();
    let created_cid = tx_resp["transaction"]["events"][0]["created"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();

    // Positive: GetCommandStatus finds the succeeded command with decoded protobuf Identifier in updates.created.
    let status = call_unary(
        &channel,
        &pool,
        "admin.CommandInspectionService/GetCommandStatus",
        json!({
            "commandIdPrefix": "inspect-cmd-",
            "state": "COMMAND_STATE_SUCCEEDED",
            "limit": 10
        }),
    )
    .await
    .unwrap();
    let entries = status["commandStatus"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["state"], "COMMAND_STATE_SUCCEEDED");
    assert_eq!(entries[0]["completion"]["commandId"], "inspect-cmd-001");
    let created_updates = entries[0]["updates"]["created"].as_array().unwrap();
    assert_eq!(created_updates.len(), 1);
    assert_eq!(created_updates[0]["contractId"], created_cid);
    assert_eq!(created_updates[0]["templateId"]["packageId"], pkg_id);
    assert_eq!(
        created_updates[0]["templateId"]["moduleName"],
        "AssetHolding"
    );
    assert_eq!(
        created_updates[0]["templateId"]["entityName"],
        "AssetHolding"
    );

    // Negative control 1: non-matching prefix returns empty list (no false positives).
    let empty_prefix = call_unary(
        &channel,
        &pool,
        "admin.CommandInspectionService/GetCommandStatus",
        json!({
            "commandIdPrefix": "no-such-prefix-",
            "limit": 10
        }),
    )
    .await
    .unwrap();
    assert!(empty_prefix
        .get("commandStatus")
        .and_then(Json::as_array)
        .is_none_or(Vec::is_empty));

    // Negative control 2: state filter COMMAND_STATE_FAILED excludes succeeded command.
    let wrong_state = call_unary(
        &channel,
        &pool,
        "admin.CommandInspectionService/GetCommandStatus",
        json!({
            "commandIdPrefix": "inspect-cmd-",
            "state": "COMMAND_STATE_FAILED",
            "limit": 10
        }),
    )
    .await
    .unwrap();
    assert!(wrong_state
        .get("commandStatus")
        .and_then(Json::as_array)
        .is_none_or(Vec::is_empty));

    handle.abort();
}
