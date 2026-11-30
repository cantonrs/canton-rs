//! CAMP-012 Red-Team Security Regression Suite for BFT Sequencer Pool, Wire Decoding,
//! Resilient Reconnect Cancellation, and TLS/Debug Hygiene (`RT-047`..`RT-051`).
#![cfg(feature = "sequencer-grpc")]
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use canton_participant::bft_sequencer_pool::{
    canonical_event_digest, AggregatorLimits, BftPoolError, BftSequencerPool,
    BftSequencerPoolConfig, BftSubscribeRequest, EventSlot, SequencerPeerSpec,
    ThresholdEventAggregator,
};
use canton_participant::sequencer_connect::{
    ReconnectPolicy, ResilientSubscribeRequest, SequencerConnect, SequencerTlsConfig,
    SequencerTransportConfig, Token,
};
use canton_participant::sequencing_wire::{
    decode_delivered, event_hash, peek_delivered_timestamp, signed_sequenced_event,
    SEQUENCED_EVENT_VERSION, SIGNED_CONTENT_VERSION,
};
use canton_participant::topology_wire::{unversioned, versioned, Ed25519Key};
use canton_proto::com::digitalasset::canton::protocol::v30::SignedContent;
use canton_proto::com::digitalasset::canton::protocol::v32::SequencedEvent;
use canton_proto::com::digitalasset::canton::sequencer::api::v30::{
    sequencer_service_server::{SequencerService, SequencerServiceServer},
    AcknowledgeSignedRequest, AcknowledgeSignedResponse, DownloadTopologyStateForInitHashRequest,
    DownloadTopologyStateForInitHashResponse, DownloadTopologyStateForInitRequest,
    DownloadTopologyStateForInitResponse, GetTimeRequest, GetTimeResponse,
    GetTrafficStateForMemberRequest, GetTrafficStateForMemberResponse, SendAsyncRequest,
    SendAsyncResponse, SubscriptionRequest, SubscriptionResponse,
};
use ed25519_dalek::Signature as Ed25519Signature;
use prost::Message;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tokio_stream::Stream;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

fn make_event(ts: i64, msg_id: &str) -> SequencedEvent {
    SequencedEvent {
        timestamp: ts,
        physical_synchronizer_id: "devnet::1220rt012::37-0".to_string(),
        message_id: Some(msg_id.to_string()),
        ..Default::default()
    }
}

fn make_signed(ts: i64, msg_id: &str, key: &Ed25519Key) -> Vec<u8> {
    signed_sequenced_event(&make_event(ts, msg_id), key)
}

fn make_unsigned_signed_content(ts: i64, msg_id: &str) -> Vec<u8> {
    let event_bytes = versioned(
        make_event(ts, msg_id).encode_to_vec(),
        SEQUENCED_EVENT_VERSION,
    );
    versioned(
        SignedContent {
            content: Some(event_bytes),
            signatures: Vec::new(),
            timestamp_of_signing_key: None,
        }
        .encode_to_vec(),
        SIGNED_CONTENT_VERSION,
    )
}

fn make_nested_start_group_bomb(depth: usize) -> Vec<u8> {
    // Field 1, wire type 3 (StartGroup = 0x0b), closed by wire type 4 (EndGroup = 0x0c).
    let mut bytes = Vec::with_capacity(depth * 2);
    bytes.resize(depth, 0x0b);
    bytes.extend(std::iter::repeat_n(0x0c, depth));
    bytes
}

#[test]
fn rt047_forged_and_unsigned_votes_cannot_poison_sample_signed_bytes_or_quorum() {
    let key_sv1 = Ed25519Key::from_seed([11u8; 32]);
    let key_sv2 = Ed25519Key::from_seed([22u8; 32]);
    let key_sv3 = Ed25519Key::from_seed([33u8; 32]);
    let key_attacker = Ed25519Key::from_seed([99u8; 32]);

    let mut keys = BTreeMap::new();
    keys.insert("sv1".to_string(), vec![key_sv1.verifying_key()]);
    keys.insert("sv2".to_string(), vec![key_sv2.verifying_key()]);
    keys.insert("sv3".to_string(), vec![key_sv3.verifying_key()]);

    let mut agg = ThresholdEventAggregator::new(2)
        .unwrap()
        .with_peer_verifying_keys(keys);

    // Attack 1: Byzantine sv3 races FIRST with genuine content signed by an unauthorized key.
    let forged_byz = make_signed(1_000, "honest-1", &key_attacker);
    assert!(agg.observe_raw("sv3", 0, forged_byz).is_none());
    assert_eq!(agg.rejected_signatures().get("sv3"), Some(&1));
    assert_eq!(agg.pending_len(), 0);

    // Honest sv1 alone must NOT reach threshold=2 (forged vote was never counted).
    let ev_sv1 = make_signed(1_000, "honest-1", &key_sv1);
    assert!(agg.observe_raw("sv1", 0, ev_sv1).is_none());

    // Honest sv2 reaches threshold=2; emitted signed_event_bytes must verify against sv1 or sv2.
    let ev_sv2 = make_signed(1_000, "honest-1", &key_sv2);
    let agreed = agg
        .observe_raw("sv2", 0, ev_sv2)
        .expect("honest quorum reaches threshold");
    assert_eq!(agreed.timestamp_micros, Some(1_000));
    let delivered = decode_delivered(&agreed.signed_event_bytes).expect("valid SignedContent");
    let sig_bytes: [u8; 64] = delivered
        .signatures
        .last()
        .expect("signature present")
        .signature
        .as_slice()
        .try_into()
        .expect("64-byte Ed25519 signature");
    let ed_sig = Ed25519Signature::from_bytes(&sig_bytes);
    let hash = event_hash(&delivered.event_bytes);
    assert!(
        key_sv1
            .verifying_key()
            .verify_strict(&hash, &ed_sig)
            .is_ok()
            || key_sv2
                .verifying_key()
                .verify_strict(&hash, &ed_sig)
                .is_ok(),
        "emitted sample_signed_bytes must carry a verified honest peer signature"
    );

    // Attack 2: Even without per-peer keys configured, an unsigned SignedContent is rejected.
    let mut unkeyed = ThresholdEventAggregator::new(2).unwrap();
    let unsigned_byz = make_unsigned_signed_content(2_000, "honest-2");
    assert!(unkeyed.observe_raw("sv3", 0, unsigned_byz).is_none());
    assert_eq!(unkeyed.rejected_signatures().get("sv3"), Some(&1));
    assert_eq!(unkeyed.pending_len(), 0);
    assert!(unkeyed
        .observe_raw("sv1", 0, make_signed(2_000, "honest-2", &key_sv1))
        .is_none());
    let agreed2 = unkeyed
        .observe_raw("sv2", 0, make_signed(2_000, "honest-2", &key_sv2))
        .expect("honest peers still agree");
    assert!(
        decode_delivered(&agreed2.signed_event_bytes).is_some(),
        "emitted event must not be poisoned by unsigned Byzantine SignedContent"
    );
}

#[test]
fn rt048_aggregator_enforces_pending_caps_sliding_window_and_divergent_dedup() {
    let key1 = Ed25519Key::from_seed([1u8; 32]);
    let key2 = Ed25519Key::from_seed([2u8; 32]);
    let key_byz = Ed25519Key::from_seed([3u8; 32]);

    let limits = AggregatorLimits {
        max_pending_slots_per_peer: 8,
        max_pending_bytes: 16 * 1024,
        decided_window: 6,
        max_divergent_per_peer: 4,
    };
    let mut agg = ThresholdEventAggregator::new(2)
        .unwrap()
        .with_limits(limits);

    // 1. Byzantine peer floods 200 unique fabricated timestamps; pending stays strictly capped.
    for i in 0..200_i64 {
        let fabricated = make_signed(900_000 + i, "spam", &key_byz);
        assert!(agg.observe_raw("sv_byz", i as u64, fabricated).is_none());
    }
    assert!(
        agg.pending_len() <= limits.max_pending_slots_per_peer,
        "pending slots must be capped per peer (got {})",
        agg.pending_len()
    );
    assert!(
        agg.pending_bytes() <= limits.max_pending_bytes,
        "pending bytes must stay within budget (got {})",
        agg.pending_bytes()
    );

    // 2. Honest peers still reach quorum across 20 slots; sliding window bounds retained `decided`.
    for i in 1..=20_i64 {
        let ts = i * 100;
        let msg = format!("honest-{i}");
        assert!(agg
            .observe_raw("sv1", i as u64, make_signed(ts, &msg, &key1))
            .is_none());
        let agreed = agg
            .observe_raw("sv2", i as u64, make_signed(ts, &msg, &key2))
            .expect("honest quorum succeeds despite Byzantine flood");
        assert_eq!(agreed.timestamp_micros, Some(ts));
    }
    assert_eq!(agg.decided_count(), 20);
    assert!(
        agg.retained_decided_len() <= limits.decided_window,
        "decided sliding window must stay <= {} (got {})",
        limits.decided_window,
        agg.retained_decided_len()
    );

    // 3. Byzantine peer spams 50 conflicting digests on the SAME decided slot (ts=2000):
    //    must deduplicate to 1 observation per (peer, slot).
    for j in 0..50_u32 {
        let bad = make_signed(2_000, &format!("tampered-{j}"), &key_byz);
        assert!(agg.observe_raw("sv_byz", u64::from(j), bad).is_none());
    }
    assert_eq!(agg.divergent_peers().get("sv_byz").map(Vec::len), Some(1));

    // 4. Byzantine peer sends conflicting digests across 10 distinct decided slots:
    //    must cap at `max_divergent_per_peer` (4).
    for i in 15..=20_i64 {
        let bad = make_signed(i * 100, "tampered-multi", &key_byz);
        assert!(agg.observe_raw("sv_byz", i as u64, bad).is_none());
    }
    assert!(
        agg.divergent_peers().get("sv_byz").map_or(0, Vec::len) <= limits.max_divergent_per_peer
    );
}

#[test]
fn rt049_deeply_nested_protobuf_groups_rejected_without_stack_overflow() {
    let bomb = make_nested_start_group_bomb(500);
    assert!(
        unversioned(&bomb).is_none(),
        "unversioned must reject deeply nested groups"
    );

    let wrapped_signed = versioned(bomb.clone(), SIGNED_CONTENT_VERSION);
    assert!(
        peek_delivered_timestamp(&wrapped_signed).is_none(),
        "peek_delivered_timestamp must reject deeply nested SignedContent"
    );
    assert_eq!(
        canonical_event_digest(&wrapped_signed).0,
        None,
        "canonical_event_digest must reject deeply nested SignedContent"
    );

    let wrapped_event = versioned(
        SignedContent {
            content: Some(versioned(bomb, SEQUENCED_EVENT_VERSION)),
            signatures: vec![Ed25519Key::from_seed([5u8; 32]).sign_bytes(b"dummy")],
            timestamp_of_signing_key: None,
        }
        .encode_to_vec(),
        SIGNED_CONTENT_VERSION,
    );
    assert!(peek_delivered_timestamp(&wrapped_event).is_none());
    assert_eq!(canonical_event_digest(&wrapped_event).0, None);

    let mut agg = ThresholdEventAggregator::new(1).unwrap();
    assert!(agg.observe_raw("sv_byz", 0, wrapped_signed).is_none());
    assert!(agg.observe_raw("sv_byz", 1, wrapped_event).is_none());
    assert_eq!(agg.rejected_signatures().get("sv_byz"), Some(&2));
}

#[test]
fn rt050_config_validate_rejects_trimmed_duplicate_aliases_and_normalized_endpoints() {
    let peer = |alias: &str, endpoint: &str| SequencerPeerSpec {
        alias: alias.to_string(),
        endpoint: endpoint.to_string(),
        transport: SequencerTransportConfig::default(),
    };

    // Whitespace-padded duplicate alias must be rejected.
    let dup_alias = BftSequencerPoolConfig {
        peers: vec![
            peer("sv1", "http://127.0.0.1:5001"),
            peer(" sv1 ", "http://127.0.0.1:5002"),
        ],
        sequencer_trust_threshold: 2,
        reconnect_policy: None,
    };
    assert_eq!(
        dup_alias.validate(),
        Err(BftPoolError::DuplicatePeerAlias {
            alias: "sv1".to_string()
        })
    );

    // Duplicate endpoint with different casing and implicit default port must be rejected.
    let dup_http = BftSequencerPoolConfig {
        peers: vec![
            peer("sv1", "http://LocalHost:80"),
            peer("sv2", "http://localhost"),
        ],
        sequencer_trust_threshold: 2,
        reconnect_policy: None,
    };
    assert!(matches!(
        dup_http.validate(),
        Err(BftPoolError::DuplicatePeerEndpoint {
            ref endpoint,
            ref first_alias,
            ref duplicate_alias,
        }) if endpoint == "http://localhost:80" && first_alias == "sv1" && duplicate_alias == "sv2"
    ));

    let dup_https = BftSequencerPoolConfig {
        peers: vec![
            peer("sv1", "https://SV1.DevNet.Example:443"),
            peer("sv2", "https://sv1.devnet.example"),
        ],
        sequencer_trust_threshold: 2,
        reconnect_policy: None,
    };
    assert!(matches!(
        dup_https.validate(),
        Err(BftPoolError::DuplicatePeerEndpoint {
            ref endpoint,
            ref first_alias,
            ref duplicate_alias,
        }) if endpoint == "https://sv1.devnet.example:443"
            && first_alias == "sv1"
            && duplicate_alias == "sv2"
    ));
}

#[test]
fn rt051_subscribe_resilient_cancels_promptly_during_tarpit_reconnect() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // First accept one quick gRPC connection that drops immediately with Unavailable,
    // then switch the listener into a TCP tarpit that accepts sockets and never speaks HTTP/2.
    let (addr, tarpit_stop) = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        tokio::spawn(async move {
            let mut held = Vec::new();
            while !stop_bg.load(Ordering::Acquire) {
                match tokio::time::timeout(Duration::from_millis(50), listener.accept()).await {
                    Ok(Ok((sock, _))) => {
                        // Hold the accepted TCP socket open without writing HTTP/2 preface (tarpit).
                        held.push(sock);
                    }
                    Ok(Err(_)) => break,
                    Err(_) => {}
                }
            }
        });
        (addr, stop)
    });

    // Establish an initial mock gRPC server on a separate port, connect, then shut it down?
    // Even simpler: connect to a real gRPC mock that immediately returns `Unavailable`, then stops
    // and is replaced by a tarpit, OR use `wait` / `cancel` on `subscribe_resilient` against the tarpit!
    // Note: `connect_with_config` with HTTP/2 `Channel::connect()` waits for TCP connect (which
    // succeeds immediately on the tarpit!) and completes without waiting for HTTP/2 SETTINGS!
    // Then `subscribe` fails or hangs, and on `cancel` / `wait` it must exit promptly.
    let endpoint = format!("http://{addr}");
    let transport = SequencerTransportConfig {
        connect_timeout: Duration::from_secs(10),
        unary_timeout: Duration::from_secs(10),
        ..SequencerTransportConfig::default()
    };
    let mut conn = SequencerConnect::connect_with_config(&endpoint, transport).unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(120));
        cancel_trigger.store(true, Ordering::Release);
    });

    let token = Token {
        token: b"rt051-token".to_vec(),
        expires_at_seconds: i64::MAX,
    };
    let started = Instant::now();
    let outcome = conn
        .subscribe_resilient(
            ResilientSubscribeRequest {
                member: "PAR::rt051::1220test",
                synchronizer_id: "devnet::1220rt012::37-0",
                token: &token,
                after_micros: Some(0),
                max_events: Some(1),
                wait: Some(Duration::from_secs(5)),
                policy: ReconnectPolicy {
                    max_retries: 5,
                    initial_backoff: Duration::from_millis(10),
                    max_backoff: Duration::from_millis(50),
                    jitter_percent: 0,
                },
                cancel: Some(cancel),
            },
            |_| true,
        )
        .expect("cancelled resilient subscribe returns Ok(cancelled=true)");

    let elapsed = started.elapsed();
    tarpit_stop.store(true, Ordering::Release);
    assert!(outcome.cancelled, "outcome must report cancelled=true");
    assert!(
        elapsed < Duration::from_secs(2),
        "tarpit cancel must not stall for connect_timeout (10s), took {elapsed:?}"
    );
}

#[test]
fn low_polish_debug_redaction_pem_validation_and_monotonic_cursor() {
    // RECON-02: Token & SequencerTlsConfig Debug must redact secret values.
    let token = Token {
        token: b"super-secret-auth-token-bytes".to_vec(),
        expires_at_seconds: 1_700_000_000,
    };
    let token_dbg = format!("{token:?}");
    assert!(token_dbg.contains("<redacted>"));
    assert!(!token_dbg.contains("super-secret"));

    let tls = SequencerTlsConfig::CustomCa {
        ca_pem: "-----BEGIN CERTIFICATE-----\nQUJDRA==\n-----END CERTIFICATE-----\n".into(),
        domain: "seq.example".into(),
        client_identity: Some((
            "-----BEGIN CERTIFICATE-----\nQUJDRA==\n-----END CERTIFICATE-----\n".into(),
            concat!(
                "-----BEGIN ",
                "PRIVATE KEY-----\nU0VDUkVUS0VZ\n-----END ",
                "PRIVATE KEY-----\n"
            )
            .into(),
        )),
    };
    let tls_dbg = format!("{tls:?}");
    assert!(tls_dbg.contains("<redacted>"));
    assert!(!tls_dbg.contains("U0VDUkVUS0VZ"));

    // TLS-02: Valid PEM passes upfront validation; malformed PEM fails upfront.
    let valid_cfg = SequencerTransportConfig {
        tls,
        ..SequencerTransportConfig::default()
    };
    assert!(valid_cfg.validate().is_ok());

    let bad_pem_cases = [
        "not a pem at all",
        "-----BEGIN CERTIFICATE-----\nQUJDRA==\n",
        concat!(
            "-----BEGIN ",
            "PRIVATE KEY-----\nQUJDRA==\n-----END ",
            "PRIVATE KEY-----\n"
        ),
        "-----BEGIN CERTIFICATE-----\n!!!invalid-base64!!!\n-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
    ];
    for bad_pem in bad_pem_cases {
        let cfg = SequencerTransportConfig {
            tls: SequencerTlsConfig::CustomCa {
                ca_pem: bad_pem.into(),
                domain: "seq.example".into(),
                client_identity: None,
            },
            ..SequencerTransportConfig::default()
        };
        assert!(
            cfg.validate().is_err(),
            "malformed CA PEM must fail upfront validation: {bad_pem:?}"
        );
    }

    // BFT-05: Out-of-order agreed events must keep `next_cursor` monotonically non-decreasing.
    struct OutOfOrderMock {
        events: Vec<(Duration, Vec<u8>)>,
    }

    #[tonic::async_trait]
    impl SequencerService for OutOfOrderMock {
        type SubscribeStream = BoxStream<SubscriptionResponse>;
        type DownloadTopologyStateForInitStream = BoxStream<DownloadTopologyStateForInitResponse>;

        async fn send_async(
            &self,
            _: Request<SendAsyncRequest>,
        ) -> Result<Response<SendAsyncResponse>, Status> {
            Ok(Response::new(SendAsyncResponse {}))
        }

        async fn subscribe(
            &self,
            _: Request<SubscriptionRequest>,
        ) -> Result<Response<Self::SubscribeStream>, Status> {
            let events = self.events.clone();
            let (tx, rx) = tokio::sync::mpsc::channel(8);
            tokio::spawn(async move {
                for (delay, bytes) in events {
                    tokio::time::sleep(delay).await;
                    if tx
                        .send(Ok(SubscriptionResponse {
                            signed_sequenced_event: bytes,
                            trace_context: None,
                        }))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
            Ok(Response::new(Box::pin(
                tokio_stream::wrappers::ReceiverStream::new(rx),
            )))
        }

        async fn acknowledge_signed(
            &self,
            _: Request<AcknowledgeSignedRequest>,
        ) -> Result<Response<AcknowledgeSignedResponse>, Status> {
            Ok(Response::new(AcknowledgeSignedResponse {}))
        }

        async fn download_topology_state_for_init(
            &self,
            _: Request<DownloadTopologyStateForInitRequest>,
        ) -> Result<Response<Self::DownloadTopologyStateForInitStream>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn download_topology_state_for_init_hash(
            &self,
            _: Request<DownloadTopologyStateForInitHashRequest>,
        ) -> Result<Response<DownloadTopologyStateForInitHashResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn get_traffic_state_for_member(
            &self,
            _: Request<GetTrafficStateForMemberRequest>,
        ) -> Result<Response<GetTrafficStateForMemberResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn get_time(
            &self,
            _: Request<GetTimeRequest>,
        ) -> Result<Response<GetTimeResponse>, Status> {
            Ok(Response::new(GetTimeResponse {
                sequencing_timestamp: None,
            }))
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let k1 = Ed25519Key::from_seed([41u8; 32]);
    let k2 = Ed25519Key::from_seed([42u8; 32]);
    let k3 = Ed25519Key::from_seed([43u8; 32]);

    // sv1 & sv2 agree on ts=2000 first, then sv1 & sv3 agree on earlier ts=1000.
    // Note: subscribe_resilient on a single peer deduplicates ts <= last_yielded_ts, so
    // sv1 sends 1000 then 2000; sv2 sends 2000 fast; sv3 sends 1000 later!
    let spawn = |events: Vec<(Duration, Vec<u8>)>| {
        rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let incoming = TcpListenerStream::new(listener);
            let svc = OutOfOrderMock { events };
            tokio::spawn(async move {
                let _ = Server::builder()
                    .add_service(SequencerServiceServer::new(svc))
                    .serve_with_incoming(incoming)
                    .await;
            });
            format!("http://{addr}")
        })
    };

    let ep1 = spawn(vec![
        (Duration::from_millis(5), make_signed(1_000, "e1", &k1)),
        (Duration::from_millis(5), make_signed(2_000, "e2", &k1)),
    ]);
    let ep2 = spawn(vec![(
        Duration::from_millis(10),
        make_signed(2_000, "e2", &k2),
    )]);
    let ep3 = spawn(vec![(
        Duration::from_millis(80),
        make_signed(1_000, "e1", &k3),
    )]);

    let peer = |alias: &str, endpoint: String| SequencerPeerSpec {
        alias: alias.to_string(),
        endpoint,
        transport: SequencerTransportConfig::default(),
    };
    let mut pool = BftSequencerPool::connect(BftSequencerPoolConfig {
        peers: vec![peer("sv1", ep1), peer("sv2", ep2), peer("sv3", ep3)],
        sequencer_trust_threshold: 2,
        reconnect_policy: None,
    })
    .unwrap();
    pool.add_peer_verifying_key("sv1", k1.verifying_key());
    pool.add_peer_verifying_key("sv2", k2.verifying_key());
    pool.add_peer_verifying_key("sv3", k3.verifying_key());

    let mut seen_slots = Vec::new();
    let outcome = pool
        .subscribe_bft(
            BftSubscribeRequest {
                member: "PAR::bft05::1220test",
                synchronizer_id: "devnet::1220rt012::37-0",
                token: &token,
                after_micros: Some(0),
                max_events: Some(2),
                wait: Some(Duration::from_secs(3)),
                cancel: None,
            },
            |ev| {
                seen_slots.push(ev.slot);
                true
            },
        )
        .unwrap();

    assert_eq!(
        seen_slots,
        vec![EventSlot::Timestamp(2_000), EventSlot::Timestamp(1_000)],
        "ts=2000 reaches quorum before ts=1000"
    );
    assert_eq!(
        outcome.next_cursor,
        Some(2_001),
        "next_cursor must remain monotonically clamped at 2001 even when ts=1000 arrives later"
    );
}
