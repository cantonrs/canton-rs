//! CAMP-012 Phase 2 negative-control regression tests for Admin gRPC, VaultService,
//! TrafficControlService, TopologyManagerWriteService, and transport limits (`RT-052`..`RT-056`).
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::sync::{Arc, Barrier};

use canton_proto::com::digitalasset::canton::admin::participant::v30 as p30;
use canton_proto::com::digitalasset::canton::crypto::admin::v30 as va30;
use canton_proto::com::digitalasset::canton::crypto::v30 as c30;
use canton_proto::com::digitalasset::canton::topology::admin::v30 as t30;
use ed25519_dalek::{pkcs8::EncodePublicKey as _, SigningKey};
use ledger_grpc_api::{
    admin_api::{handle_vault_method, VaultState},
    dynamic::DynCodec,
    limits::{GrpcLimits, DEFAULT_ADMIN_MAX_CONCURRENT_CALLS, DEFAULT_ADMIN_MAX_IN_FLIGHT_CALLS},
    server::{
        serve_admin_listener_with_limits, serve_admin_listener_with_traffic_control,
        TrafficControlState,
    },
};
use ledger_json_api::ExecutionService;
use prost::Message as _;
use prost_reflect::{DescriptorPool, DynamicMessage, MethodDescriptor};
use tonic::{client::Grpc, Code, Request, Status};

const VAULT_SVC: &str = "com.digitalasset.canton.crypto.admin.v30.VaultService";
const TRAFFIC_SVC: &str = "com.digitalasset.canton.admin.participant.v30.TrafficControlService";
const CONN_SVC: &str =
    "com.digitalasset.canton.admin.participant.v30.SynchronizerConnectivityService";
const TOPO_WRITE_SVC: &str =
    "com.digitalasset.canton.topology.admin.v30.TopologyManagerWriteService";

fn pool() -> DescriptorPool {
    DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).expect("descriptor set")
}

fn find_method(service_name: &str, method_name: &str) -> MethodDescriptor {
    let pool = pool();
    let svc = pool
        .get_service_by_name(service_name)
        .unwrap_or_else(|| panic!("missing service {service_name}"));
    let method = svc
        .methods()
        .find(|m| m.name() == method_name)
        .unwrap_or_else(|| panic!("missing method {service_name}/{method_name}"));
    method
}

async fn boot_admin_with(
    service: Arc<ExecutionService>,
    limits: GrpcLimits,
    traffic_control: Arc<TrafficControlState>,
) -> tonic::transport::Channel {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_admin_listener_with_traffic_control(
        service,
        listener,
        None,
        limits,
        traffic_control,
    ));
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    tonic::transport::Channel::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap()
}

async fn call_typed<Req, Resp>(
    channel: &tonic::transport::Channel,
    service_name: &str,
    method_name: &str,
    req: &Req,
) -> Result<Resp, Status>
where
    Req: prost::Message,
    Resp: prost::Message + Default,
{
    let method = find_method(service_name, method_name);
    let dyn_req = DynamicMessage::decode(method.input(), req.encode_to_vec().as_slice()).unwrap();
    let mut client = Grpc::new(channel.clone());
    client.ready().await.unwrap();
    let path: http::uri::PathAndQuery = format!("/{service_name}/{method_name}").parse().unwrap();
    let resp = client
        .unary(Request::new(dyn_req), path, DynCodec::new(method.output()))
        .await?;
    Ok(Resp::decode(resp.into_inner().encode_to_vec().as_slice()).unwrap())
}

async fn call_client_streaming<Req, Resp>(
    channel: &tonic::transport::Channel,
    service_name: &str,
    method_name: &str,
    reqs: Vec<Req>,
) -> Result<Resp, Status>
where
    Req: prost::Message,
    Resp: prost::Message + Default,
{
    let method = find_method(service_name, method_name);
    let dyn_reqs: Vec<DynamicMessage> = reqs
        .into_iter()
        .map(|r| DynamicMessage::decode(method.input(), r.encode_to_vec().as_slice()).unwrap())
        .collect();
    let mut client = Grpc::new(channel.clone());
    client.ready().await.unwrap();
    let path: http::uri::PathAndQuery = format!("/{service_name}/{method_name}").parse().unwrap();
    let resp = client
        .client_streaming(
            Request::new(tokio_stream::iter(dyn_reqs)),
            path,
            DynCodec::new(method.output()),
        )
        .await?;
    Ok(Resp::decode(resp.into_inner().encode_to_vec().as_slice()).unwrap())
}

/// Builds `levels` nested unknown protobuf groups (wire type 3/4) for field 999.
fn nested_unknown_groups(levels: usize) -> Vec<u8> {
    let start = (999u64 << 3) | 3;
    let end = (999u64 << 3) | 4;
    let mut out = Vec::with_capacity(levels * 6);
    for _ in 0..levels {
        prost::encoding::encode_varint(start, &mut out);
    }
    for _ in 0..levels {
        prost::encoding::encode_varint(end, &mut out);
    }
    out
}

#[allow(
    deprecated,
    reason = "populates legacy scheme field in test fixture protobuf"
)]
fn make_ed25519_public_key(seed: [u8; 32], format: i32, usage: Vec<i32>) -> c30::PublicKey {
    let sk = SigningKey::from_bytes(&seed);
    let spki = sk.verifying_key().to_public_key_der().unwrap().into_vec();
    c30::PublicKey {
        key: Some(c30::public_key::Key::SigningPublicKey(
            c30::SigningPublicKey {
                format,
                public_key: spki,
                scheme: c30::SigningKeyScheme::Ed25519 as i32,
                usage,
                key_spec: c30::SigningKeySpec::EcCurve25519 as i32,
            },
        )),
    }
}

#[tokio::test]
async fn rt052_import_public_key_rejects_deeply_nested_unknown_groups() {
    let service = Arc::new(ExecutionService::new());
    let ch = boot_admin_with(
        service,
        GrpcLimits::ADMIN_API,
        Arc::new(TrafficControlState::new()),
    )
    .await;

    let deep_payload = nested_unknown_groups(150);
    let err = call_typed::<_, va30::ImportPublicKeyResponse>(
        &ch,
        VAULT_SVC,
        "ImportPublicKey",
        &va30::ImportPublicKeyRequest {
            public_key: deep_payload,
            name: "deep-group-attack".to_string(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    assert!(
        err.message().contains("recursion limit"),
        "expected recursion limit error, got: {}",
        err.message()
    );
}

#[tokio::test]
async fn rt052_import_topology_snapshot_rejects_deeply_nested_unknown_groups() {
    let service = Arc::new(ExecutionService::new());
    let ch = boot_admin_with(
        service,
        GrpcLimits::ADMIN_API,
        Arc::new(TrafficControlState::new()),
    )
    .await;

    let deep_payload = nested_unknown_groups(150);
    let err = call_client_streaming::<_, t30::ImportTopologySnapshotV2Response>(
        &ch,
        TOPO_WRITE_SVC,
        "ImportTopologySnapshotV2",
        vec![t30::ImportTopologySnapshotV2Request {
            topology_snapshot: deep_payload,
            store: None,
            wait_to_become_effective: None,
        }],
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    assert!(
        err.message().contains("recursion limit"),
        "expected recursion limit error, got: {}",
        err.message()
    );
}

#[tokio::test]
async fn rt053_admin_limits_and_client_streaming_byte_and_frame_caps() {
    assert_eq!(
        GrpcLimits::ADMIN_API.max_concurrent_calls_per_connection,
        DEFAULT_ADMIN_MAX_CONCURRENT_CALLS
    );
    const {
        assert!(GrpcLimits::ADMIN_API.max_concurrent_calls_per_connection <= 1024);
    }
    assert_eq!(
        GrpcLimits::ADMIN_API.max_admin_in_flight_calls,
        DEFAULT_ADMIN_MAX_IN_FLIGHT_CALLS
    );

    let service = Arc::new(ExecutionService::new());
    let tight_limits = GrpcLimits::ADMIN_API
        .with_max_client_stream_bytes(4 * 1024)
        .with_max_client_stream_frames(3);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_admin_listener_with_limits(
        service,
        listener,
        None,
        tight_limits,
    ));
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let ch = tonic::transport::Channel::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();

    // 1. Exceeding frame-count cap (4 frames > 3) returns RESOURCE_EXHAUSTED.
    let too_many_frames: Vec<_> = (0..4)
        .map(|_| t30::ImportTopologySnapshotV2Request {
            topology_snapshot: vec![0u8; 16],
            store: None,
            wait_to_become_effective: None,
        })
        .collect();
    let err = call_client_streaming::<_, t30::ImportTopologySnapshotV2Response>(
        &ch,
        TOPO_WRITE_SVC,
        "ImportTopologySnapshotV2",
        too_many_frames,
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);
    assert!(
        err.message().contains("frame count"),
        "expected frame count error, got: {}",
        err.message()
    );

    // 2. Exceeding cumulative byte cap (3 * 2 KiB = 6 KiB > 4 KiB) returns RESOURCE_EXHAUSTED.
    let too_many_bytes: Vec<_> = (0..3)
        .map(|_| t30::ImportTopologySnapshotV2Request {
            topology_snapshot: vec![1u8; 2048],
            store: None,
            wait_to_become_effective: None,
        })
        .collect();
    let err = call_client_streaming::<_, t30::ImportTopologySnapshotV2Response>(
        &ch,
        TOPO_WRITE_SVC,
        "ImportTopologySnapshotV2",
        too_many_bytes,
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);
    assert!(
        err.message().contains("maximum total size"),
        "expected total size error, got: {}",
        err.message()
    );
}

#[tokio::test]
async fn rt053_admin_in_flight_concurrency_cap_rejects_excess_calls() {
    let service = Arc::new(ExecutionService::new());
    let traffic_control = Arc::new(TrafficControlState::new());
    let limits = GrpcLimits::ADMIN_API.with_max_admin_in_flight_calls(1);
    let ch = boot_admin_with(service, limits, Arc::clone(&traffic_control)).await;

    let connected: p30::ListConnectedSynchronizersResponse = call_typed(
        &ch,
        CONN_SVC,
        "ListConnectedSynchronizers",
        &p30::ListConnectedSynchronizersRequest {},
    )
    .await
    .unwrap();
    let sync_id = connected.connected_synchronizers[0].synchronizer_id.clone();

    // Block the first Admin call inside the TrafficState provider while firing a second Admin call.
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let entered_cb = Arc::clone(&entered);
    let release_cb = Arc::clone(&release);
    traffic_control
        .set_provider(Arc::new(move |_| {
            entered_cb.wait();
            release_cb.wait();
            Ok(Some(p30::TrafficState {
                extra_traffic_purchased: 100,
                extra_traffic_consumed: 0,
                base_traffic_remainder: 100,
                last_consumed_cost: 0,
                timestamp: 1,
                serial: Some(1),
            }))
        }))
        .unwrap();

    let ch1 = ch.clone();
    let sync_id1 = sync_id.clone();
    let first = tokio::spawn(async move {
        call_typed::<_, p30::TrafficControlStateResponse>(
            &ch1,
            TRAFFIC_SVC,
            "TrafficControlState",
            &p30::TrafficControlStateRequest {
                synchronizer_id: sync_id1,
            },
        )
        .await
    });

    // Wait until the first call holds the single Admin concurrency permit.
    tokio::task::spawn_blocking(move || entered.wait())
        .await
        .unwrap();

    // Second concurrent Admin call must be immediately rejected with RESOURCE_EXHAUSTED.
    let second = call_typed::<_, va30::ListMyKeysResponse>(
        &ch,
        VAULT_SVC,
        "ListMyKeys",
        &va30::ListMyKeysRequest::default(),
    )
    .await
    .unwrap_err();
    assert_eq!(second.code(), Code::ResourceExhausted);

    // Release the first call and confirm it succeeds cleanly.
    tokio::task::spawn_blocking(move || release.wait())
        .await
        .unwrap();
    let first_res = first.await.unwrap().unwrap();
    assert_eq!(first_res.traffic_state.unwrap().serial, Some(1));
}

#[tokio::test]
async fn rt054_vault_rejects_oversized_names_and_enforces_store_capacity() {
    let service = Arc::new(ExecutionService::new());
    let ch = boot_admin_with(
        service,
        GrpcLimits::ADMIN_API,
        Arc::new(TrafficControlState::new()),
    )
    .await;

    let long_name = "a".repeat(257);

    // 1. Oversized key name rejected across GenerateSigningKey, GenerateEncryptionKey, ImportPublicKey, ListMyKeys.
    let err = call_typed::<_, va30::GenerateSigningKeyResponse>(
        &ch,
        VAULT_SVC,
        "GenerateSigningKey",
        &va30::GenerateSigningKeyRequest {
            key_spec: c30::SigningKeySpec::EcCurve25519 as i32,
            name: long_name.clone(),
            usage_v30: vec![c30::SigningKeyUsage::Protocol as i32],
            base_request: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    let err = call_typed::<_, va30::GenerateEncryptionKeyResponse>(
        &ch,
        VAULT_SVC,
        "GenerateEncryptionKey",
        &va30::GenerateEncryptionKeyRequest {
            key_spec: c30::EncryptionKeySpec::EcP256 as i32,
            name: long_name.clone(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    let pk = make_ed25519_public_key(
        [42u8; 32],
        c30::CryptoKeyFormat::DerX509SubjectPublicKeyInfo as i32,
        vec![c30::SigningKeyUsage::Protocol as i32],
    );
    let err = call_typed::<_, va30::ImportPublicKeyResponse>(
        &ch,
        VAULT_SVC,
        "ImportPublicKey",
        &va30::ImportPublicKeyRequest {
            public_key: pk.encode_to_vec(),
            name: long_name.clone(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    let err = call_typed::<_, va30::ListMyKeysResponse>(
        &ch,
        VAULT_SVC,
        "ListMyKeys",
        &va30::ListMyKeysRequest {
            filters: Some(va30::ListKeysFilters {
                name: long_name,
                ..Default::default()
            }),
            base_request: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    // 2. Store entry cap on my_keys and public_keys returns RESOURCE_EXHAUSTED.
    let vault = VaultState::for_participant_with_capacity("p::1220abc", 4);
    let gen_sign_m = find_method(VAULT_SVC, "GenerateSigningKey");
    let gen_enc_m = find_method(VAULT_SVC, "GenerateEncryptionKey");
    let import_m = find_method(VAULT_SVC, "ImportPublicKey");

    let sign_req = DynamicMessage::decode(
        gen_sign_m.input(),
        va30::GenerateSigningKeyRequest {
            key_spec: c30::SigningKeySpec::EcCurve25519 as i32,
            name: "extra-1".to_string(),
            usage_v30: vec![c30::SigningKeyUsage::Protocol as i32],
            base_request: None,
        }
        .encode_to_vec()
        .as_slice(),
    )
    .unwrap();
    // 3 seeded + 1 generated = 4 (at cap): succeeds.
    assert!(handle_vault_method(&vault, &gen_sign_m, &sign_req)
        .unwrap()
        .is_ok());
    // 5th local key exceeds cap: RESOURCE_EXHAUSTED.
    let err = handle_vault_method(&vault, &gen_sign_m, &sign_req)
        .unwrap()
        .unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);

    let enc_req = DynamicMessage::decode(
        gen_enc_m.input(),
        va30::GenerateEncryptionKeyRequest {
            key_spec: c30::EncryptionKeySpec::EcP256 as i32,
            name: "extra-enc".to_string(),
        }
        .encode_to_vec()
        .as_slice(),
    )
    .unwrap();
    let err = handle_vault_method(&vault, &gen_enc_m, &enc_req)
        .unwrap()
        .unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);

    // Import 4 distinct public keys (reaches cap 4), 5th fails with RESOURCE_EXHAUSTED.
    for i in 1u8..=4 {
        let pk_i = make_ed25519_public_key(
            [i; 32],
            c30::CryptoKeyFormat::DerX509SubjectPublicKeyInfo as i32,
            vec![c30::SigningKeyUsage::Protocol as i32],
        );
        let req_i = DynamicMessage::decode(
            import_m.input(),
            va30::ImportPublicKeyRequest {
                public_key: pk_i.encode_to_vec(),
                name: format!("peer-{i}"),
            }
            .encode_to_vec()
            .as_slice(),
        )
        .unwrap();
        assert!(handle_vault_method(&vault, &import_m, &req_i)
            .unwrap()
            .is_ok());
    }
    let pk_5 = make_ed25519_public_key(
        [5u8; 32],
        c30::CryptoKeyFormat::DerX509SubjectPublicKeyInfo as i32,
        vec![c30::SigningKeyUsage::Protocol as i32],
    );
    let req_5 = DynamicMessage::decode(
        import_m.input(),
        va30::ImportPublicKeyRequest {
            public_key: pk_5.encode_to_vec(),
            name: "peer-5".to_string(),
        }
        .encode_to_vec()
        .as_slice(),
    )
    .unwrap();
    let err = handle_vault_method(&vault, &import_m, &req_5)
        .unwrap()
        .unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);
}

#[tokio::test]
async fn rt055_traffic_control_fails_closed_and_propagates_provider_errors() {
    let service = Arc::new(ExecutionService::new());
    let traffic_control = Arc::new(TrafficControlState::new());
    let ch = boot_admin_with(service, GrpcLimits::ADMIN_API, Arc::clone(&traffic_control)).await;

    let connected: p30::ListConnectedSynchronizersResponse = call_typed(
        &ch,
        CONN_SVC,
        "ListConnectedSynchronizers",
        &p30::ListConnectedSynchronizersRequest {},
    )
    .await
    .unwrap();
    let sync_id = connected.connected_synchronizers[0].synchronizer_id.clone();

    // No live sequencer traffic state -> fails closed with FAILED_PRECONDITION.
    let err = call_typed::<_, p30::TrafficControlStateResponse>(
        &ch,
        TRAFFIC_SVC,
        "TrafficControlState",
        &p30::TrafficControlStateRequest {
            synchronizer_id: sync_id.clone(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);

    // Live provider reporting UNAVAILABLE propagates cleanly.
    traffic_control
        .set_provider(Arc::new(|_| {
            Err(Status::unavailable("sequencer unreachable"))
        }))
        .unwrap();
    let err = call_typed::<_, p30::TrafficControlStateResponse>(
        &ch,
        TRAFFIC_SVC,
        "TrafficControlState",
        &p30::TrafficControlStateRequest {
            synchronizer_id: sync_id.clone(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::Unavailable);

    // Clearing provider and cache returns to fail-closed FAILED_PRECONDITION.
    traffic_control.clear_provider().unwrap();
    traffic_control.clear_cached(&sync_id).unwrap();
    let err = call_typed::<_, p30::TrafficControlStateResponse>(
        &ch,
        TRAFFIC_SVC,
        "TrafficControlState",
        &p30::TrafficControlStateRequest {
            synchronizer_id: sync_id,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
}

#[tokio::test]
async fn rt056_vault_protects_seeded_keys_and_uses_csprng_not_participant_id() {
    let service = Arc::new(ExecutionService::new());
    let ch = boot_admin_with(
        service,
        GrpcLimits::ADMIN_API,
        Arc::new(TrafficControlState::new()),
    )
    .await;

    // 1. All 3 seeded active participant keys reject DeleteKeyPair with FAILED_PRECONDITION.
    let all: va30::ListMyKeysResponse = call_typed(
        &ch,
        VAULT_SVC,
        "ListMyKeys",
        &va30::ListMyKeysRequest::default(),
    )
    .await
    .unwrap();
    assert_eq!(all.private_keys_metadata.len(), 3);

    for meta in &all.private_keys_metadata {
        let Some(va30::private_key_metadata::PublicKeyWithName::V30(pk_named)) =
            meta.public_key_with_name.as_ref()
        else {
            panic!("expected V30 public_key_with_name");
        };
        let pk = pk_named.public_key.as_ref().unwrap();
        let fp = match pk.key.as_ref().unwrap() {
            c30::public_key::Key::SigningPublicKey(spk) => {
                canton_algo::crypto_matrix::compute_public_key_fingerprint(
                    canton_algo::crypto_matrix::CryptoAlgorithm::Ed25519,
                    &spk.public_key,
                )
                .unwrap()
            }
            c30::public_key::Key::EncryptionPublicKey(epk) => {
                canton_algo::crypto_matrix::compute_public_key_fingerprint(
                    canton_algo::crypto_matrix::CryptoAlgorithm::EcDsaSecp256r1,
                    &epk.public_key,
                )
                .unwrap()
            }
        };
        let err = call_typed::<_, va30::DeleteKeyPairResponse>(
            &ch,
            VAULT_SVC,
            "DeleteKeyPair",
            &va30::DeleteKeyPairRequest { fingerprint: fp },
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), Code::FailedPrecondition);
    }

    // All 3 seeded keys are still intact.
    let after: va30::ListMyKeysResponse = call_typed(
        &ch,
        VAULT_SVC,
        "ListMyKeys",
        &va30::ListMyKeysRequest::default(),
    )
    .await
    .unwrap();
    assert_eq!(after.private_keys_metadata.len(), 3);

    // 2. Two VaultState instances for the same participant_id produce distinct CSPRNG keys.
    let list_m = find_method(VAULT_SVC, "ListMyKeys");
    let list_req = DynamicMessage::decode(
        list_m.input(),
        va30::ListMyKeysRequest::default()
            .encode_to_vec()
            .as_slice(),
    )
    .unwrap();
    let v1 = VaultState::for_participant("participant-1::1220deadbeef");
    let v2 = VaultState::for_participant("participant-1::1220deadbeef");
    let r1 = va30::ListMyKeysResponse::decode(
        handle_vault_method(&v1, &list_m, &list_req)
            .unwrap()
            .unwrap()[0]
            .encode_to_vec()
            .as_slice(),
    )
    .unwrap();
    let r2 = va30::ListMyKeysResponse::decode(
        handle_vault_method(&v2, &list_m, &list_req)
            .unwrap()
            .unwrap()[0]
            .encode_to_vec()
            .as_slice(),
    )
    .unwrap();
    assert_eq!(r1.private_keys_metadata.len(), 3);
    assert_eq!(r2.private_keys_metadata.len(), 3);
    assert_ne!(
        r1.private_keys_metadata, r2.private_keys_metadata,
        "ephemeral vault keys must be CSPRNG-generated, never derived from participant_id"
    );
}

#[tokio::test]
async fn rt056_low_import_public_key_validates_format_and_usage() {
    let service = Arc::new(ExecutionService::new());
    let ch = boot_admin_with(
        service,
        GrpcLimits::ADMIN_API,
        Arc::new(TrafficControlState::new()),
    )
    .await;

    // 1. Unspecified format rejected on signing key.
    let bad_format_sign = make_ed25519_public_key(
        [9u8; 32],
        c30::CryptoKeyFormat::Unspecified as i32,
        vec![c30::SigningKeyUsage::Protocol as i32],
    );
    let err = call_typed::<_, va30::ImportPublicKeyResponse>(
        &ch,
        VAULT_SVC,
        "ImportPublicKey",
        &va30::ImportPublicKeyRequest {
            public_key: bad_format_sign.encode_to_vec(),
            name: "bad-format-sign".to_string(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    // 2. Empty usage rejected on signing key.
    let empty_usage_sign = make_ed25519_public_key(
        [10u8; 32],
        c30::CryptoKeyFormat::DerX509SubjectPublicKeyInfo as i32,
        Vec::new(),
    );
    let err = call_typed::<_, va30::ImportPublicKeyResponse>(
        &ch,
        VAULT_SVC,
        "ImportPublicKey",
        &va30::ImportPublicKeyRequest {
            public_key: empty_usage_sign.encode_to_vec(),
            name: "empty-usage".to_string(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    // 3. Unknown usage enum integer rejected on signing key.
    let bad_usage_sign = make_ed25519_public_key(
        [11u8; 32],
        c30::CryptoKeyFormat::DerX509SubjectPublicKeyInfo as i32,
        vec![999],
    );
    let err = call_typed::<_, va30::ImportPublicKeyResponse>(
        &ch,
        VAULT_SVC,
        "ImportPublicKey",
        &va30::ImportPublicKeyRequest {
            public_key: bad_usage_sign.encode_to_vec(),
            name: "bad-usage".to_string(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    // 4. Unspecified format rejected on encryption key.
    #[allow(
        deprecated,
        reason = "populates legacy scheme field in test fixture protobuf"
    )]
    let bad_format_enc = c30::PublicKey {
        key: Some(c30::public_key::Key::EncryptionPublicKey(
            c30::EncryptionPublicKey {
                format: c30::CryptoKeyFormat::Unspecified as i32,
                public_key: vec![0x30, 0x59],
                scheme: c30::EncryptionKeyScheme::EciesP256HmacSha256aEs128cbc as i32,
                key_spec: c30::EncryptionKeySpec::EcP256 as i32,
            },
        )),
    };
    let err = call_typed::<_, va30::ImportPublicKeyResponse>(
        &ch,
        VAULT_SVC,
        "ImportPublicKey",
        &va30::ImportPublicKeyRequest {
            public_key: bad_format_enc.encode_to_vec(),
            name: "bad-format-enc".to_string(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
}
