#![allow(clippy::unwrap_used, reason = "integration test")]
//! U-75 (`M-021`) Slice C Part 2 gRPC tests:
//! - `UpdateService/GetUpdates` (`UpdateFormat.includeTopologyEvents`) streaming both local and
//!   remote `TopologyTransaction` events (`Added`, `Changed`, `Revoked`, `Onboarding`),
//!   with empty `parties` (all parties) and specific `parties` filtering, plus `AuthConfig` `PERMISSION_DENIED`.
//! - Under `--features official`: live two-participant protocol test verifying `PartyManagementService/AllocateParty`
//!   (`G9`) and `GetUpdates` streaming local, remote, and implicit `PAR::` `TopologyTransaction` events.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use canton_proto::com::digitalasset::canton::crypto::v30::{
    Signature, SignatureFormat, SigningAlgorithmSpec,
};
use canton_proto::com::digitalasset::canton::protocol::v30 as proto30;
use canton_proto::com::digitalasset::canton::protocol::v31 as proto31;
use ledger_grpc_api::convert::proto_to_canton;
use ledger_grpc_api::dynamic::DynCodec;
use ledger_grpc_api::server::serve_listener;
use ledger_json_api::admin_state::add_topology_txs_in_store;
use ledger_json_api::auth::sign_token;
use ledger_json_api::{AuthConfig, ExecutionService};
use prost::Message as _;
use prost_reflect::prost_types::FileDescriptorSet;
use prost_reflect::{DescriptorPool, DynamicMessage, ReflectMessage, SerializeOptions};
use serde_json::{json, Value as Json};
use tokio::net::TcpListener;
use tonic::client::Grpc;
use tonic::transport::Channel;
use tonic::{Code, Request, Status};

const PACKAGE: &str = "com.daml.ledger.api.v2.";

fn descriptor_pool() -> DescriptorPool {
    let fds = FileDescriptorSet::decode(canton_proto::FILE_DESCRIPTOR_SET)
        .expect("decode vendored descriptor set");
    DescriptorPool::from_file_descriptor_set(fds).expect("build descriptor pool")
}

fn dyn_from_json(pool: &DescriptorPool, full_name: &str, json: &Json) -> DynamicMessage {
    let desc = pool.get_message_by_name(full_name).unwrap();
    let encoded = json.to_string();
    let mut de = serde_json::Deserializer::from_str(&encoded);
    DynamicMessage::deserialize(desc, &mut de).unwrap()
}

fn dyn_to_canton(msg: &DynamicMessage) -> Json {
    let opts = SerializeOptions::new()
        .skip_default_fields(false)
        .stringify_64_bit_integers(false);
    let raw = msg
        .serialize_with_options(serde_json::value::Serializer, &opts)
        .unwrap();
    proto_to_canton(&msg.descriptor(), &raw)
}

async fn start_grpc(service: Arc<ExecutionService>) -> Channel {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_listener(service, listener).await;
    });
    Channel::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap()
}

async fn call_unary(
    channel: &Channel,
    pool: &DescriptorPool,
    rpc: &str,
    body: Json,
    bearer: Option<&str>,
) -> Result<Json, Status> {
    let (svc, name) = rpc.split_once('/').unwrap();
    let method = pool
        .get_service_by_name(&format!("{PACKAGE}{svc}"))
        .and_then(|s| s.methods().find(|m| m.name() == name))
        .unwrap();
    let msg = dyn_from_json(pool, method.input().full_name(), &body);
    let mut grpc = Grpc::new(channel.clone());
    grpc.ready().await.unwrap();
    let path = http::uri::PathAndQuery::try_from(format!("/{PACKAGE}{svc}/{name}")).unwrap();
    let mut req = Request::new(msg);
    if let Some(tok) = bearer {
        req.metadata_mut()
            .insert("authorization", format!("Bearer {tok}").parse().unwrap());
    }
    let resp = grpc
        .unary(req, path, DynCodec::new(method.output()))
        .await?;
    Ok(dyn_to_canton(&resp.into_inner()))
}

async fn open_get_updates(
    channel: &Channel,
    pool: &DescriptorPool,
    begin_exclusive: i64,
    end_inclusive: Option<i64>,
    parties: Vec<&str>,
    bearer: Option<&str>,
) -> Result<tonic::Streaming<DynamicMessage>, Status> {
    let method = pool
        .get_service_by_name("com.daml.ledger.api.v2.UpdateService")
        .and_then(|s| s.methods().find(|m| m.name() == "GetUpdates"))
        .unwrap();
    let mut body = json!({
        "beginExclusive": begin_exclusive,
        "updateFormat": {
            "includeTopologyEvents": {
                "includeParticipantAuthorizationEvents": {
                    "parties": parties,
                }
            }
        }
    });
    if let Some(end) = end_inclusive {
        body["endInclusive"] = json!(end);
    }
    let msg = dyn_from_json(pool, method.input().full_name(), &body);
    let mut grpc = Grpc::new(channel.clone());
    grpc.ready().await.unwrap();
    let path: http::uri::PathAndQuery = "/com.daml.ledger.api.v2.UpdateService/GetUpdates"
        .parse()
        .unwrap();
    let mut req = Request::new(msg);
    if let Some(tok) = bearer {
        req.metadata_mut()
            .insert("authorization", format!("Bearer {tok}").parse().unwrap());
    }
    let resp = grpc
        .server_streaming(req, path, DynCodec::new(method.output()))
        .await?;
    Ok(resp.into_inner())
}

fn signed_v31_bytes(op: i32, serial: u32, party: &str, hosts: &[(&str, i32, i32)]) -> Vec<u8> {
    let tx = proto31::TopologyTransaction {
        operation: op,
        serial,
        mapping: Some(proto31::TopologyMapping {
            mapping: Some(proto31::topology_mapping::Mapping::PartyToParticipant(
                proto31::PartyToParticipant {
                    party: party.to_string(),
                    threshold: 1,
                    participants: hosts
                        .iter()
                        .map(|(uid, permission, state)| {
                            proto31::party_to_participant::HostingParticipant {
                                participant_uid: (*uid).to_string(),
                                permission: *permission,
                                state: *state,
                            }
                        })
                        .collect(),
                    party_signing_keys: None,
                },
            )),
        }),
    };
    let signed = proto30::SignedTopologyTransaction {
        transaction: tx.encode_to_vec(),
        signatures: vec![Signature {
            format: SignatureFormat::Raw as i32,
            signature: vec![1; 64],
            signed_by: "test".into(),
            signing_algorithm_spec: SigningAlgorithmSpec::Ed25519 as i32,
            signature_delegation: None,
        }],
        proposal: false,
        multi_transaction_signatures: Vec::new(),
    };
    signed.encode_to_vec()
}

#[tokio::test]
async fn grpc_get_updates_streams_local_and_remote_topology_transactions() {
    let pool = descriptor_pool();
    let svc = Arc::new(ExecutionService::new());
    let channel = start_grpc(Arc::clone(&svc)).await;

    // 1. Allocate a local party via gRPC AllocateParty.
    let alloc = call_unary(
        &channel,
        &pool,
        "admin.PartyManagementService/AllocateParty",
        json!({ "partyIdHint": "local-alice" }),
        None,
    )
    .await
    .unwrap();
    let local_alice = alloc["partyDetails"]["party"].as_str().unwrap().to_string();

    // 2. Add remote party transitions (Onboarding -> Added -> Changed -> Revoked) via topology store.
    let remote_uid =
        "remote-p::1220bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let remote_bob =
        "remote-bob::1220bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let sync = "sync::1220aa";
    add_topology_txs_in_store(
        &svc,
        sync,
        true,
        vec![
            signed_v31_bytes(1, 1, remote_bob, &[(remote_uid, 1, 3)]), // Onboarding
            signed_v31_bytes(1, 2, remote_bob, &[(remote_uid, 1, 4)]), // Added
            signed_v31_bytes(1, 3, remote_bob, &[(remote_uid, 2, 4)]), // Changed
        ],
    )
    .unwrap();

    // 3. Open live-tail GetUpdates with empty `parties` (all local + remote parties).
    let mut stream = open_get_updates(&channel, &pool, 0, None, vec![], None)
        .await
        .unwrap();

    // Emit Revoked while stream is live!
    add_topology_txs_in_store(
        &svc,
        sync,
        true,
        vec![signed_v31_bytes(2, 4, remote_bob, &[(remote_uid, 2, 4)])],
    )
    .unwrap();

    let mut seen_events: Vec<(String, String)> = Vec::new();
    let mut seen_offsets: Vec<i64> = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && seen_events.len() < 5 {
        match tokio::time::timeout(Duration::from_secs(2), stream.message()).await {
            Ok(Ok(Some(msg))) => {
                let canton = dyn_to_canton(&msg);
                if let Some(topo) = canton.pointer("/update/TopologyTransaction/value") {
                    seen_offsets.push(topo["offset"].as_i64().unwrap());
                    for ev in topo["events"].as_array().unwrap() {
                        let map = ev["event"].as_object().unwrap();
                        let (kind, wrapper) = map.iter().next().unwrap();
                        let party = wrapper["value"]["partyId"].as_str().unwrap().to_string();
                        seen_events.push((party, kind.clone()));
                    }
                }
            }
            _ => break,
        }
    }

    assert!(
        seen_events.contains(&(local_alice.clone(), "ParticipantAuthorizationAdded".into())),
        "missing local party Added event: {seen_events:?}"
    );
    assert!(
        seen_events.contains(&(
            remote_bob.to_string(),
            "ParticipantAuthorizationOnboarding".into()
        )),
        "missing remote party Onboarding event: {seen_events:?}"
    );
    assert!(
        seen_events.contains(&(
            remote_bob.to_string(),
            "ParticipantAuthorizationAdded".into()
        )),
        "missing remote party Added event: {seen_events:?}"
    );
    assert!(
        seen_events.contains(&(
            remote_bob.to_string(),
            "ParticipantAuthorizationChanged".into()
        )),
        "missing remote party Changed event: {seen_events:?}"
    );
    assert!(
        seen_events.contains(&(
            remote_bob.to_string(),
            "ParticipantAuthorizationRevoked".into()
        )),
        "missing live-tailed remote party Revoked event: {seen_events:?}"
    );

    // 4. Filtered GetUpdates for remote_bob only must omit local_alice and return only remote_bob.
    let end = i64::try_from(svc.v2_ledger_end()).unwrap();
    let mut filtered_stream =
        open_get_updates(&channel, &pool, 0, Some(end), vec![remote_bob], None)
            .await
            .unwrap();
    let mut filtered_parties = Vec::new();
    while let Some(msg) = filtered_stream.message().await.unwrap() {
        let canton = dyn_to_canton(&msg);
        if let Some(topo) = canton.pointer("/update/TopologyTransaction/value") {
            for ev in topo["events"].as_array().unwrap() {
                let (_, wrapper) = ev["event"].as_object().unwrap().iter().next().unwrap();
                filtered_parties.push(wrapper["value"]["partyId"].as_str().unwrap().to_string());
            }
        }
    }
    assert!(!filtered_parties.is_empty());
    assert!(filtered_parties.iter().all(|p| p == remote_bob));

    // 5. Pointwise GetUpdateByOffset returns the TopologyTransaction.
    let by_off = call_unary(
        &channel,
        &pool,
        "UpdateService/GetUpdateByOffset",
        json!({
            "offset": seen_offsets[0],
            "updateFormat": {
                "includeTopologyEvents": {
                    "includeParticipantAuthorizationEvents": { "parties": [] }
                }
            }
        }),
        None,
    )
    .await
    .unwrap();
    assert!(by_off
        .pointer("/update/TopologyTransaction/value")
        .is_some());

    // 6. Auth negative control: unauthorized token gets PERMISSION_DENIED on includeTopologyEvents.
    let auth_svc = Arc::new(ExecutionService::new());
    let secret = "grpc-topo-secret";
    auth_svc.set_auth(AuthConfig::hmac(secret));
    let auth_chan = start_grpc(Arc::clone(&auth_svc)).await;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let admin = sign_token(
        secret,
        &json!({ "sub": "participant_admin", "scope": "daml_ledger_api", "exp": now + 120 }),
    );
    let user_resp = call_unary(
        &auth_chan,
        &pool,
        "admin.UserManagementService/CreateUser",
        json!({ "user": { "id": "alice_reader" }, "rights": [] }),
        Some(&admin),
    )
    .await
    .unwrap();
    assert_eq!(user_resp["user"]["id"], "alice_reader");
    let unauth_tok = sign_token(
        secret,
        &json!({ "sub": "alice_reader", "scope": "daml_ledger_api", "exp": now + 120 }),
    );
    let err = open_get_updates(&auth_chan, &pool, 0, Some(0), vec![], Some(&unauth_tok))
        .await
        .expect_err("unauthorized token must be rejected on includeTopologyEvents");
    assert_eq!(err.code(), Code::PermissionDenied);
}

#[cfg(feature = "official")]
#[tokio::test]
async fn l1_grpc_get_updates_streams_runtime_local_and_remote_topology_transactions() {
    use std::path::{Path, PathBuf};

    use canton_participant::node::Node;
    use ledger_json_api::protocol::NodeCommitter;

    let dar =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/target/sample-contract.dar");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let config = canton_sequencer_server::new_synchronizer_with_groups("testsync", "ts1", 1);
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(canton_sequencer_server::serve(addr, config))
            .unwrap();
    });
    for _ in 0..50 {
        if std::net::TcpStream::connect(addr).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let url = format!("http://{addr}");

    let start_participant = |name: &'static str, dar: PathBuf, url: String| async move {
        tokio::task::spawn_blocking(move || {
            let node = Node::connect(&url, name, &dar).unwrap();
            let svc = Arc::new(ExecutionService::new());
            svc.load_dar(&dar).unwrap();
            let committer = Arc::new(NodeCommitter::new(
                node,
                "sample-contract",
                Duration::from_secs(30),
            ));
            committer
                .show_remote_transactions_in(Arc::clone(&svc))
                .unwrap();
            svc.set_committer(committer);
            svc
        })
        .await
        .unwrap()
    };

    let alpha = start_participant("alpha-grpc", dar.clone(), url.clone()).await;
    let beta = start_participant("beta-grpc", dar, url).await;
    let alpha_chan = start_grpc(Arc::clone(&alpha)).await;
    let beta_chan = start_grpc(Arc::clone(&beta)).await;
    let pool = descriptor_pool();

    // Start live-tail gRPC GetUpdates stream on alpha before beta allocates bob-grpc.
    let mut alpha_stream = open_get_updates(&alpha_chan, &pool, 0, None, vec![], None)
        .await
        .unwrap();

    let alloc = call_unary(
        &beta_chan,
        &pool,
        "admin.PartyManagementService/AllocateParty",
        json!({ "partyIdHint": "bob-grpc" }),
        None,
    )
    .await
    .unwrap();
    let bob = alloc["partyDetails"]["party"].as_str().unwrap().to_string();

    // G9: beta's bounded GetUpdates immediately sees bob's single TopologyTransaction.
    let beta_end = i64::try_from(beta.v2_ledger_end()).unwrap();
    let mut beta_stream = open_get_updates(&beta_chan, &pool, 0, Some(beta_end), vec![&bob], None)
        .await
        .unwrap();
    let mut beta_bob_events = Vec::new();
    while let Some(msg) = beta_stream.message().await.unwrap() {
        let canton = dyn_to_canton(&msg);
        if let Some(topo) = canton.pointer("/update/TopologyTransaction/value") {
            beta_bob_events.push(topo.clone());
        }
    }
    assert_eq!(beta_bob_events.len(), 1);
    let beta_record_time = beta_bob_events[0]["recordTime"]
        .as_str()
        .unwrap()
        .to_string();

    // alpha's live-tail gRPC GetUpdates stream receives remote bob-grpc with matching recordTime!
    let mut alpha_bob_record_time = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(3), alpha_stream.message()).await {
            Ok(Ok(Some(msg))) => {
                let canton = dyn_to_canton(&msg);
                if let Some(topo) = canton.pointer("/update/TopologyTransaction/value") {
                    for ev in topo["events"].as_array().unwrap() {
                        if ev
                            .pointer("/event/ParticipantAuthorizationAdded/value/partyId")
                            .and_then(Json::as_str)
                            == Some(bob.as_str())
                        {
                            alpha_bob_record_time =
                                Some(topo["recordTime"].as_str().unwrap().to_string());
                            break;
                        }
                    }
                }
                if alpha_bob_record_time.is_some() {
                    break;
                }
            }
            _ => break,
        }
    }
    assert_eq!(
        alpha_bob_record_time.as_deref(),
        Some(beta_record_time.as_str()),
        "alpha gRPC GetUpdates must stream remote bob-grpc with matching synchronizer recordTime"
    );
}
