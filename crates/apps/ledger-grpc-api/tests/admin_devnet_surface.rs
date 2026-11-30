//! Integration tests for `S-DEVNET-004` Participant Admin gRPC surface:
//! - `com.digitalasset.canton.crypto.admin.v30.VaultService`
//! - `com.digitalasset.canton.admin.participant.v30.TrafficControlService`
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::sync::Arc;

use canton_algo::crypto_matrix::{compute_public_key_fingerprint, CryptoAlgorithm};
use canton_proto::com::digitalasset::canton::admin::participant::v30 as p30;
use canton_proto::com::digitalasset::canton::crypto::admin::v30 as va30;
use canton_proto::com::digitalasset::canton::crypto::v30 as c30;
use ed25519_dalek::{pkcs8::EncodePublicKey as _, SigningKey};
use ledger_grpc_api::{
    dynamic::DynCodec,
    limits::GrpcLimits,
    server::{
        serve_admin_listener, serve_admin_listener_with_traffic_control, TrafficControlState,
    },
};
use ledger_json_api::ExecutionService;
use prost::Message as _;
use prost_reflect::{DescriptorPool, DynamicMessage};
use tonic::{client::Grpc, Code, Request, Status};

fn pool() -> DescriptorPool {
    DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).expect("descriptor set")
}

async fn boot_admin_server(service: Arc<ExecutionService>) -> tonic::transport::Channel {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_admin_listener(service, listener));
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
    let pool = pool();
    let svc = pool
        .get_service_by_name(service_name)
        .unwrap_or_else(|| panic!("missing service {service_name}"));
    let method = svc
        .methods()
        .find(|m| m.name() == method_name)
        .unwrap_or_else(|| panic!("missing method {service_name}/{method_name}"));
    let dyn_req = DynamicMessage::decode(method.input(), req.encode_to_vec().as_slice()).unwrap();
    let mut client = Grpc::new(channel.clone());
    client.ready().await.unwrap();
    let path: http::uri::PathAndQuery = format!("/{service_name}/{method_name}").parse().unwrap();
    let resp = client
        .unary(Request::new(dyn_req), path, DynCodec::new(method.output()))
        .await?;
    Ok(Resp::decode(resp.into_inner().encode_to_vec().as_slice()).unwrap())
}

const VAULT_SVC: &str = "com.digitalasset.canton.crypto.admin.v30.VaultService";
const TRAFFIC_SVC: &str = "com.digitalasset.canton.admin.participant.v30.TrafficControlService";
const CONN_SVC: &str =
    "com.digitalasset.canton.admin.participant.v30.SynchronizerConnectivityService";

fn fingerprint_of_public_key(pk: &c30::PublicKey) -> String {
    match pk.key.as_ref().expect("public key oneof") {
        c30::public_key::Key::SigningPublicKey(spk) => {
            let algo = match c30::SigningKeySpec::try_from(spk.key_spec).unwrap() {
                c30::SigningKeySpec::EcCurve25519 => CryptoAlgorithm::Ed25519,
                c30::SigningKeySpec::EcP256 => CryptoAlgorithm::EcDsaSecp256r1,
                c30::SigningKeySpec::EcP384 => CryptoAlgorithm::EcDsaSecp384r1,
                c30::SigningKeySpec::EcSecp256k1 => CryptoAlgorithm::EcDsaSecp256k1,
                other => panic!("unexpected signing spec {other:?}"),
            };
            compute_public_key_fingerprint(algo, &spk.public_key).unwrap()
        }
        c30::public_key::Key::EncryptionPublicKey(epk) => {
            compute_public_key_fingerprint(CryptoAlgorithm::EcDsaSecp256r1, &epk.public_key)
                .unwrap()
        }
    }
}

#[tokio::test]
async fn vault_list_my_keys_filters_and_negative_controls() {
    let service = Arc::new(ExecutionService::new());
    let ch = boot_admin_server(service).await;

    // 1. Happy path: unfiltered ListMyKeys returns the 3 seeded participant keys.
    let all: va30::ListMyKeysResponse = call_typed(
        &ch,
        VAULT_SVC,
        "ListMyKeys",
        &va30::ListMyKeysRequest::default(),
    )
    .await
    .unwrap();
    assert_eq!(all.private_keys_metadata.len(), 3);

    // Every seeded key must have a valid Canton 1220... SHA-256 multihash fingerprint.
    let mut seeded_fps = Vec::new();
    for meta in &all.private_keys_metadata {
        let Some(va30::private_key_metadata::PublicKeyWithName::V30(pk_named)) =
            meta.public_key_with_name.as_ref()
        else {
            panic!("expected V30 public_key_with_name");
        };
        let fp = fingerprint_of_public_key(pk_named.public_key.as_ref().unwrap());
        assert!(fp.starts_with("1220"), "unexpected fingerprint {fp}");
        seeded_fps.push((fp, pk_named.name.clone()));
    }

    // Deterministic ordering by fingerprint.
    let mut sorted_fps: Vec<String> = seeded_fps.iter().map(|(fp, _)| fp.clone()).collect();
    sorted_fps.sort();
    assert_eq!(
        seeded_fps
            .iter()
            .map(|(fp, _)| fp.clone())
            .collect::<Vec<_>>(),
        sorted_fps
    );

    // 2. Filter by fingerprint substring.
    let target_fp = &seeded_fps[0].0;
    let by_fp: va30::ListMyKeysResponse = call_typed(
        &ch,
        VAULT_SVC,
        "ListMyKeys",
        &va30::ListMyKeysRequest {
            filters: Some(va30::ListKeysFilters {
                fingerprint: target_fp[..16].to_string(),
                ..Default::default()
            }),
            base_request: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(by_fp.private_keys_metadata.len(), 1);

    // 3. Filter by name substring.
    let by_name: va30::ListMyKeysResponse = call_typed(
        &ch,
        VAULT_SVC,
        "ListMyKeys",
        &va30::ListMyKeysRequest {
            filters: Some(va30::ListKeysFilters {
                name: "namespace".to_string(),
                ..Default::default()
            }),
            base_request: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(by_name.private_keys_metadata.len(), 1);

    // 4. Filter by purpose: Signing (2 keys) vs Encryption (1 key).
    let signing_only: va30::ListMyKeysResponse = call_typed(
        &ch,
        VAULT_SVC,
        "ListMyKeys",
        &va30::ListMyKeysRequest {
            filters: Some(va30::ListKeysFilters {
                purpose: vec![c30::KeyPurpose::Signing as i32],
                ..Default::default()
            }),
            base_request: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(signing_only.private_keys_metadata.len(), 2);

    let enc_only: va30::ListMyKeysResponse = call_typed(
        &ch,
        VAULT_SVC,
        "ListMyKeys",
        &va30::ListMyKeysRequest {
            filters: Some(va30::ListKeysFilters {
                purpose: vec![c30::KeyPurpose::Encryption as i32],
                ..Default::default()
            }),
            base_request: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(enc_only.private_keys_metadata.len(), 1);

    // 5. Negative control: non-matching filter returns empty cleanly.
    let empty: va30::ListMyKeysResponse = call_typed(
        &ch,
        VAULT_SVC,
        "ListMyKeys",
        &va30::ListMyKeysRequest {
            filters: Some(va30::ListKeysFilters {
                fingerprint: "1220ffffffffffffffffffffffffffffffff".to_string(),
                ..Default::default()
            }),
            base_request: None,
        },
    )
    .await
    .unwrap();
    assert!(empty.private_keys_metadata.is_empty());

    // 6. Negative control: specifying usage with Encryption purpose fails with INVALID_ARGUMENT.
    let err = call_typed::<_, va30::ListMyKeysResponse>(
        &ch,
        VAULT_SVC,
        "ListMyKeys",
        &va30::ListMyKeysRequest {
            filters: Some(va30::ListKeysFilters {
                purpose: vec![c30::KeyPurpose::Encryption as i32],
                usage_v30: vec![c30::SigningKeyUsage::Protocol as i32],
                ..Default::default()
            }),
            base_request: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    // 7. Negative control: unspecified KeyPurpose fails with INVALID_ARGUMENT.
    let err = call_typed::<_, va30::ListMyKeysResponse>(
        &ch,
        VAULT_SVC,
        "ListMyKeys",
        &va30::ListMyKeysRequest {
            filters: Some(va30::ListKeysFilters {
                purpose: vec![c30::KeyPurpose::Unspecified as i32],
                ..Default::default()
            }),
            base_request: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
}

#[tokio::test]
async fn vault_generate_signing_and_encryption_keys_lifecycle() {
    let service = Arc::new(ExecutionService::new());
    let ch = boot_admin_server(service).await;

    // 1. Generate Ed25519 signing key (default spec = Unspecified -> EcCurve25519).
    let gen_ed: va30::GenerateSigningKeyResponse = call_typed(
        &ch,
        VAULT_SVC,
        "GenerateSigningKey",
        &va30::GenerateSigningKeyRequest {
            key_spec: c30::SigningKeySpec::Unspecified as i32,
            name: "validator-ed25519".to_string(),
            usage_v30: vec![c30::SigningKeyUsage::Protocol as i32],
            base_request: None,
        },
    )
    .await
    .unwrap();
    let Some(va30::generate_signing_key_response::PublicKey::V30(ed_spk)) = gen_ed.public_key
    else {
        panic!("expected V30 signing public key");
    };
    assert_eq!(ed_spk.key_spec, c30::SigningKeySpec::EcCurve25519 as i32);
    assert_eq!(
        ed_spk.format,
        c30::CryptoKeyFormat::DerX509SubjectPublicKeyInfo as i32
    );
    let ed_fp =
        compute_public_key_fingerprint(CryptoAlgorithm::Ed25519, &ed_spk.public_key).unwrap();
    assert!(ed_fp.starts_with("1220"));

    // 2. Generate P-256 signing key explicitly.
    let gen_p256: va30::GenerateSigningKeyResponse = call_typed(
        &ch,
        VAULT_SVC,
        "GenerateSigningKey",
        &va30::GenerateSigningKeyRequest {
            key_spec: c30::SigningKeySpec::EcP256 as i32,
            name: "validator-p256-sign".to_string(),
            usage_v30: vec![c30::SigningKeyUsage::SequencerAuthentication as i32],
            base_request: None,
        },
    )
    .await
    .unwrap();
    let Some(va30::generate_signing_key_response::PublicKey::V30(p256_spk)) = gen_p256.public_key
    else {
        panic!("expected V30 P-256 signing key");
    };
    assert_eq!(p256_spk.key_spec, c30::SigningKeySpec::EcP256 as i32);

    // 3. Generate P-256 encryption key.
    let gen_enc: va30::GenerateEncryptionKeyResponse = call_typed(
        &ch,
        VAULT_SVC,
        "GenerateEncryptionKey",
        &va30::GenerateEncryptionKeyRequest {
            key_spec: c30::EncryptionKeySpec::EcP256 as i32,
            name: "validator-p256-enc".to_string(),
        },
    )
    .await
    .unwrap();
    let enc_pk = gen_enc.public_key.expect("encryption public key");
    assert_eq!(enc_pk.key_spec, c30::EncryptionKeySpec::EcP256 as i32);
    let enc_fp =
        compute_public_key_fingerprint(CryptoAlgorithm::EcDsaSecp256r1, &enc_pk.public_key)
            .unwrap();
    assert!(enc_fp.starts_with("1220"));

    // 4. Verify all generated keys are immediately visible in ListMyKeys.
    let by_name: va30::ListMyKeysResponse = call_typed(
        &ch,
        VAULT_SVC,
        "ListMyKeys",
        &va30::ListMyKeysRequest {
            filters: Some(va30::ListKeysFilters {
                name: "validator-".to_string(),
                ..Default::default()
            }),
            base_request: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(by_name.private_keys_metadata.len(), 3);

    // 5. DeleteKeyPair removes the generated Ed25519 key; second delete returns NOT_FOUND.
    let _: va30::DeleteKeyPairResponse = call_typed(
        &ch,
        VAULT_SVC,
        "DeleteKeyPair",
        &va30::DeleteKeyPairRequest {
            fingerprint: ed_fp.clone(),
        },
    )
    .await
    .unwrap();

    let err = call_typed::<_, va30::DeleteKeyPairResponse>(
        &ch,
        VAULT_SVC,
        "DeleteKeyPair",
        &va30::DeleteKeyPairRequest {
            fingerprint: ed_fp.clone(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);

    // 6. Negative controls: unsupported/invalid key specs and missing signing usage.
    let missing_usage = call_typed::<_, va30::GenerateSigningKeyResponse>(
        &ch,
        VAULT_SVC,
        "GenerateSigningKey",
        &va30::GenerateSigningKeyRequest {
            key_spec: c30::SigningKeySpec::EcCurve25519 as i32,
            name: "bad-no-usage".to_string(),
            usage_v30: Vec::new(),
            base_request: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(missing_usage.code(), Code::InvalidArgument);

    let unsupported_sign = call_typed::<_, va30::GenerateSigningKeyResponse>(
        &ch,
        VAULT_SVC,
        "GenerateSigningKey",
        &va30::GenerateSigningKeyRequest {
            key_spec: c30::SigningKeySpec::MlDsa65 as i32,
            name: "bad-pqc".to_string(),
            usage_v30: vec![c30::SigningKeyUsage::Protocol as i32],
            base_request: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(unsupported_sign.code(), Code::InvalidArgument);

    let unsupported_enc = call_typed::<_, va30::GenerateEncryptionKeyResponse>(
        &ch,
        VAULT_SVC,
        "GenerateEncryptionKey",
        &va30::GenerateEncryptionKeyRequest {
            key_spec: c30::EncryptionKeySpec::Rsa2048 as i32,
            name: "bad-rsa".to_string(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(unsupported_enc.code(), Code::InvalidArgument);
}

#[tokio::test]
async fn vault_import_public_key_visible_in_public_keys_not_my_keys() {
    let service = Arc::new(ExecutionService::new());
    let ch = boot_admin_server(service).await;

    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let spki = sk.verifying_key().to_public_key_der().unwrap().into_vec();
    let expected_fp = compute_public_key_fingerprint(CryptoAlgorithm::Ed25519, &spki).unwrap();
    #[allow(
        deprecated,
        reason = "populates legacy scheme field in test fixture protobuf"
    )]
    let foreign_pk = c30::PublicKey {
        key: Some(c30::public_key::Key::SigningPublicKey(
            c30::SigningPublicKey {
                format: c30::CryptoKeyFormat::DerX509SubjectPublicKeyInfo as i32,
                public_key: spki,
                scheme: c30::SigningKeyScheme::Ed25519 as i32,
                usage: vec![c30::SigningKeyUsage::Protocol as i32],
                key_spec: c30::SigningKeySpec::EcCurve25519 as i32,
            },
        )),
    };

    let imported: va30::ImportPublicKeyResponse = call_typed(
        &ch,
        VAULT_SVC,
        "ImportPublicKey",
        &va30::ImportPublicKeyRequest {
            public_key: foreign_pk.encode_to_vec(),
            name: "foreign-peer".to_string(),
        },
    )
    .await
    .unwrap();
    assert_eq!(imported.fingerprint, expected_fp);

    // Visible in ListPublicKeys...
    let pub_list: va30::ListPublicKeysResponse = call_typed(
        &ch,
        VAULT_SVC,
        "ListPublicKeys",
        &va30::ListPublicKeysRequest {
            filters: Some(va30::ListKeysFilters {
                fingerprint: expected_fp.clone(),
                ..Default::default()
            }),
            base_request: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(pub_list.public_keys_v30.len(), 1);
    assert_eq!(pub_list.public_keys_v30[0].name, "foreign-peer");

    // ...but NOT in ListMyKeys (no private key held).
    let my_list: va30::ListMyKeysResponse = call_typed(
        &ch,
        VAULT_SVC,
        "ListMyKeys",
        &va30::ListMyKeysRequest {
            filters: Some(va30::ListKeysFilters {
                fingerprint: expected_fp,
                ..Default::default()
            }),
            base_request: None,
        },
    )
    .await
    .unwrap();
    assert!(my_list.private_keys_metadata.is_empty());

    // Negative control: empty bytes rejected with INVALID_ARGUMENT.
    let err = call_typed::<_, va30::ImportPublicKeyResponse>(
        &ch,
        VAULT_SVC,
        "ImportPublicKey",
        &va30::ImportPublicKeyRequest {
            public_key: Vec::new(),
            name: "empty".to_string(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
}

#[tokio::test]
async fn traffic_control_state_happy_path_and_negative_controls() {
    let service = Arc::new(ExecutionService::new());
    let traffic_control = Arc::new(TrafficControlState::new());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_admin_listener_with_traffic_control(
        service,
        listener,
        None,
        GrpcLimits::ADMIN_API,
        Arc::clone(&traffic_control),
    ));
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let ch = tonic::transport::Channel::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();

    // Discover the connected synchronizer ID from SynchronizerConnectivityService.
    let connected: p30::ListConnectedSynchronizersResponse = call_typed(
        &ch,
        CONN_SVC,
        "ListConnectedSynchronizers",
        &p30::ListConnectedSynchronizersRequest {},
    )
    .await
    .unwrap();
    assert!(
        !connected.connected_synchronizers.is_empty(),
        "expected at least one connected synchronizer"
    );
    let sync_id = connected.connected_synchronizers[0].synchronizer_id.clone();

    // 1. Fail-closed control: without live sequencer traffic state, returns FAILED_PRECONDITION
    // instead of fabricating static 200_000/0/None balances.
    let no_live = call_typed::<_, p30::TrafficControlStateResponse>(
        &ch,
        TRAFFIC_SVC,
        "TrafficControlState",
        &p30::TrafficControlStateRequest {
            synchronizer_id: sync_id.clone(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(no_live.code(), Code::FailedPrecondition);

    // 2. Happy path (cached live state): returns exact sequencer-reported TrafficState.
    traffic_control
        .update_cached(
            sync_id.clone(),
            p30::TrafficState {
                extra_traffic_purchased: 5_000_000,
                extra_traffic_consumed: 1_250_000,
                base_traffic_remainder: 180_000,
                last_consumed_cost: 42_000,
                timestamp: 1_760_000_000_000_000,
                serial: Some(7),
            },
        )
        .unwrap();
    let resp: p30::TrafficControlStateResponse = call_typed(
        &ch,
        TRAFFIC_SVC,
        "TrafficControlState",
        &p30::TrafficControlStateRequest {
            synchronizer_id: sync_id.clone(),
        },
    )
    .await
    .unwrap();
    let state = resp.traffic_state.expect("traffic_state must be populated");
    assert_eq!(state.extra_traffic_purchased, 5_000_000);
    assert_eq!(state.extra_traffic_consumed, 1_250_000);
    assert_eq!(state.base_traffic_remainder, 180_000);
    assert_eq!(state.last_consumed_cost, 42_000);
    assert_eq!(state.timestamp, 1_760_000_000_000_000);
    assert_eq!(state.serial, Some(7));

    // 3. Happy path (pluggable live provider): provider overrides stale cache with fresh data.
    let expected_sync = sync_id.clone();
    traffic_control
        .set_provider(Arc::new(move |requested_sync| {
            if requested_sync == expected_sync {
                Ok(Some(p30::TrafficState {
                    extra_traffic_purchased: 9_000_000,
                    extra_traffic_consumed: 2_000_000,
                    base_traffic_remainder: 150_000,
                    last_consumed_cost: 12_345,
                    timestamp: 1_760_000_001_000_000,
                    serial: Some(8),
                }))
            } else {
                Ok(None)
            }
        }))
        .unwrap();
    let live_resp: p30::TrafficControlStateResponse = call_typed(
        &ch,
        TRAFFIC_SVC,
        "TrafficControlState",
        &p30::TrafficControlStateRequest {
            synchronizer_id: sync_id,
        },
    )
    .await
    .unwrap();
    let live_state = live_resp
        .traffic_state
        .expect("live provider traffic_state must be populated");
    assert_eq!(live_state.extra_traffic_purchased, 9_000_000);
    assert_eq!(live_state.serial, Some(8));

    // 4. Negative control: unknown/unconnected synchronizer ID -> NOT_FOUND.
    let not_found = call_typed::<_, p30::TrafficControlStateResponse>(
        &ch,
        TRAFFIC_SVC,
        "TrafficControlState",
        &p30::TrafficControlStateRequest {
            synchronizer_id: "unknown-sync::1220deadbeef".to_string(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(not_found.code(), Code::NotFound);

    // 5. Negative control: empty synchronizer_id -> INVALID_ARGUMENT.
    let empty_err = call_typed::<_, p30::TrafficControlStateResponse>(
        &ch,
        TRAFFIC_SVC,
        "TrafficControlState",
        &p30::TrafficControlStateRequest {
            synchronizer_id: String::new(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(empty_err.code(), Code::InvalidArgument);

    // 6. Negative control: malformed synchronizer_id (missing `::`) -> INVALID_ARGUMENT.
    let malformed_err = call_typed::<_, p30::TrafficControlStateResponse>(
        &ch,
        TRAFFIC_SVC,
        "TrafficControlState",
        &p30::TrafficControlStateRequest {
            synchronizer_id: "not-a-valid-sync-id".to_string(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(malformed_err.code(), Code::InvalidArgument);
}
