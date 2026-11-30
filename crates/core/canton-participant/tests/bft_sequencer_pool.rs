//! Offline gRPC integration tests for `S-DEVNET-004` Part B:
//! Multi-SV BFT Sequencer Pool & Threshold Event Aggregation.
//!
//! Spins up 3 real local tonic gRPC mock sequencer servers and verifies:
//! 1. 3 honest sequencers (distinct SV signing keys), `threshold = 2` → ordered, deduplicated delivery.
//! 2. Fault tolerance: 1 of 3 sequencers killed mid-stream (`alive = 2 >= threshold = 2`) → 0 event loss.
//! 3. Byzantine / Equivocation negative control: faster Byzantine sequencer sends tampered payload
//!    while 2 honest sequencers agree → honest payload delivered and Byzantine peer recorded as divergent.
//! 4. Quorum loss negative control: 2 of 3 sequencers killed (`alive = 1 < threshold = 2`) → explicit
//!    `BftPoolError::QuorumLost` and unverified minority event is NEVER delivered.
//! 5. Upfront validation negative controls (`threshold = 0`, `threshold > N`, duplicate alias, empty
//!    peers, insufficient initial peers) + cooperative `cancel` shutdown.
#![cfg(feature = "sequencer-grpc")]
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::BTreeSet;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use canton_participant::bft_sequencer_pool::{
    canonical_event_digest, BftPoolError, BftSequencerPool, BftSequencerPoolConfig,
    BftSubscribeRequest, SequencerPeerSpec,
};
use canton_participant::sequencer_connect::{SequencerTransportConfig, Token};
use canton_participant::sequencing_wire::{decode_delivered, signed_sequenced_event};
use canton_participant::topology_wire::Ed25519Key;
use canton_proto::com::digitalasset::canton::protocol::v32::SequencedEvent;
use canton_proto::com::digitalasset::canton::sequencer::api::v30::{
    sequencer_service_server::{SequencerService, SequencerServiceServer},
    AcknowledgeSignedRequest, AcknowledgeSignedResponse, DownloadTopologyStateForInitHashRequest,
    DownloadTopologyStateForInitHashResponse, DownloadTopologyStateForInitRequest,
    DownloadTopologyStateForInitResponse, GetTimeRequest, GetTimeResponse,
    GetTrafficStateForMemberRequest, GetTrafficStateForMemberResponse, SendAsyncRequest,
    SendAsyncResponse, SubscriptionRequest, SubscriptionResponse,
};
use tokio::sync::Notify;
use tokio_stream::wrappers::TcpListenerStream;
use tokio_stream::Stream;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

#[derive(Clone)]
enum MockStep {
    /// Wait `delay` then emit a signed `SequencedEvent`.
    Event { delay: Duration, bytes: Vec<u8> },
    /// Wait `delay` then fail the stream with a gRPC status error (simulating server kill/crash).
    Fail { delay: Duration, message: String },
    /// Hold the stream open until `shutdown` is notified (simulating an idle live sequencer).
    HoldOpen,
}

#[derive(Clone)]
struct MockBftSequencer {
    steps: Vec<MockStep>,
    shutdown: Arc<Notify>,
}

#[tonic::async_trait]
impl SequencerService for MockBftSequencer {
    async fn get_time(
        &self,
        _request: Request<GetTimeRequest>,
    ) -> Result<Response<GetTimeResponse>, Status> {
        Ok(Response::new(GetTimeResponse {
            sequencing_timestamp: Some(1_700_000_000_000_000),
        }))
    }

    async fn get_traffic_state_for_member(
        &self,
        _request: Request<GetTrafficStateForMemberRequest>,
    ) -> Result<Response<GetTrafficStateForMemberResponse>, Status> {
        Err(Status::unimplemented("unused in BFT pool test"))
    }

    async fn send_async(
        &self,
        _request: Request<SendAsyncRequest>,
    ) -> Result<Response<SendAsyncResponse>, Status> {
        Ok(Response::new(SendAsyncResponse {}))
    }

    async fn acknowledge_signed(
        &self,
        _request: Request<AcknowledgeSignedRequest>,
    ) -> Result<Response<AcknowledgeSignedResponse>, Status> {
        Ok(Response::new(AcknowledgeSignedResponse {}))
    }

    type SubscribeStream = BoxStream<SubscriptionResponse>;

    async fn subscribe(
        &self,
        _request: Request<SubscriptionRequest>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        let steps = self.steps.clone();
        let shutdown = Arc::clone(&self.shutdown);
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        tokio::spawn(async move {
            for step in steps {
                match step {
                    MockStep::Event { delay, bytes } => {
                        if !delay.is_zero() {
                            tokio::select! {
                                () = tokio::time::sleep(delay) => {}
                                () = shutdown.notified() => return,
                            }
                        }
                        if tx
                            .send(Ok(SubscriptionResponse {
                                signed_sequenced_event: bytes,
                                trace_context: None,
                            }))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    MockStep::Fail { delay, message } => {
                        if !delay.is_zero() {
                            tokio::select! {
                                () = tokio::time::sleep(delay) => {}
                                () = shutdown.notified() => return,
                            }
                        }
                        let _ = tx.send(Err(Status::unavailable(message))).await;
                        return;
                    }
                    MockStep::HoldOpen => {
                        shutdown.notified().await;
                        return;
                    }
                }
            }
        });
        let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
        Ok(Response::new(Box::pin(stream)))
    }

    type DownloadTopologyStateForInitStream = BoxStream<DownloadTopologyStateForInitResponse>;

    async fn download_topology_state_for_init(
        &self,
        _request: Request<DownloadTopologyStateForInitRequest>,
    ) -> Result<Response<Self::DownloadTopologyStateForInitStream>, Status> {
        Err(Status::unimplemented("unused in BFT pool test"))
    }

    async fn download_topology_state_for_init_hash(
        &self,
        _request: Request<DownloadTopologyStateForInitHashRequest>,
    ) -> Result<Response<DownloadTopologyStateForInitHashResponse>, Status> {
        Err(Status::unimplemented("unused in BFT pool test"))
    }
}

struct MockServerHandle {
    endpoint: String,
    shutdown: Arc<Notify>,
    join: tokio::task::JoinHandle<()>,
}

impl MockServerHandle {
    fn stop(self, rt: &tokio::runtime::Runtime) {
        self.shutdown.notify_waiters();
        let _ = rt.block_on(self.join);
    }
}

fn spawn_mock_sequencer(rt: &tokio::runtime::Runtime, steps: Vec<MockStep>) -> MockServerHandle {
    let shutdown = Arc::new(Notify::new());
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .expect("bind local mock sequencer");
    let addr = listener.local_addr().expect("local addr");
    let svc = MockBftSequencer {
        steps,
        shutdown: Arc::clone(&shutdown),
    };
    let shutdown_srv = Arc::clone(&shutdown);
    let join = rt.spawn(async move {
        let incoming = TcpListenerStream::new(listener);
        let _ = Server::builder()
            .add_service(SequencerServiceServer::new(svc))
            .serve_with_incoming_shutdown(incoming, async move {
                shutdown_srv.notified().await;
            })
            .await;
    });
    MockServerHandle {
        endpoint: format!("http://{addr}"),
        shutdown,
        join,
    }
}

fn make_signed_event(ts: i64, message_id: &str, sv_key_seed: u8) -> Vec<u8> {
    let key = Ed25519Key::from_seed([sv_key_seed; 32]);
    let event = SequencedEvent {
        timestamp: ts,
        physical_synchronizer_id: "devnet::1220bft::37-0".to_string(),
        message_id: Some(message_id.to_string()),
        ..Default::default()
    };
    signed_sequenced_event(&event, &key)
}

fn peer_spec(alias: &str, endpoint: &str) -> SequencerPeerSpec {
    SequencerPeerSpec {
        alias: alias.to_string(),
        endpoint: endpoint.to_string(),
        transport: SequencerTransportConfig {
            connect_timeout: Duration::from_secs(2),
            unary_timeout: Duration::from_secs(2),
            ..SequencerTransportConfig::default()
        },
    }
}

fn dummy_token() -> Token {
    Token {
        token: b"bft-test-token".to_vec(),
        expires_at_seconds: i64::MAX,
    }
}

fn test_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime")
}

#[test]
fn bft_pool_3_honest_sequencers_threshold_2_delivers_ordered_deduplicated_events() {
    let rt = test_runtime();
    let timestamps = [1_000_i64, 2_000, 3_000];
    let msg_ids = ["msg-1", "msg-2", "msg-3"];

    let mk_steps = |seed: u8, base_delay_ms: u64| {
        let mut steps: Vec<MockStep> = timestamps
            .iter()
            .zip(msg_ids.iter())
            .map(|(&ts, &mid)| MockStep::Event {
                delay: Duration::from_millis(base_delay_ms),
                bytes: make_signed_event(ts, mid, seed),
            })
            .collect();
        steps.push(MockStep::HoldOpen);
        steps
    };

    let s1 = spawn_mock_sequencer(&rt, mk_steps(1, 5));
    let s2 = spawn_mock_sequencer(&rt, mk_steps(2, 10));
    let s3 = spawn_mock_sequencer(&rt, mk_steps(3, 15));

    let cfg = BftSequencerPoolConfig {
        peers: vec![
            peer_spec("sv1", &s1.endpoint),
            peer_spec("sv2", &s2.endpoint),
            peer_spec("sv3", &s3.endpoint),
        ],
        sequencer_trust_threshold: 2,
        reconnect_policy: None,
    };

    let mut pool = BftSequencerPool::connect(cfg).expect("pool connect");
    let token = dummy_token();
    let mut delivered = Vec::new();

    let outcome = pool
        .subscribe_bft(
            BftSubscribeRequest {
                member: "PAR::alice::1220test",
                synchronizer_id: "devnet::1220bft::37-0",
                token: &token,
                after_micros: Some(0),
                max_events: Some(3),
                wait: Some(Duration::from_secs(5)),
                cancel: None,
            },
            |ev| {
                delivered.push(ev);
                true
            },
        )
        .expect("honest BFT subscribe");

    assert_eq!(outcome.events_delivered, 3);
    assert_eq!(outcome.next_cursor, Some(3_001));
    assert!(!outcome.cancelled);
    assert!(outcome.health.failed_peers.is_empty());
    assert!(outcome.health.divergent_peers.is_empty());
    assert_eq!(outcome.health.connected_peers.len(), 3);

    let got_ts: Vec<Option<i64>> = delivered.iter().map(|e| e.timestamp_micros).collect();
    assert_eq!(got_ts, vec![Some(1_000), Some(2_000), Some(3_000)]);
    for (ev, expected_mid) in delivered.iter().zip(msg_ids.iter()) {
        assert!(ev.agreeing_peers.len() >= 2);
        let decoded = decode_delivered(&ev.signed_event_bytes).expect("decode delivered");
        assert_eq!(decoded.message_id.as_deref(), Some(*expected_mid));
    }

    s1.stop(&rt);
    s2.stop(&rt);
    s3.stop(&rt);
}

#[test]
fn bft_pool_survives_1_of_3_sequencer_killed_mid_stream_with_zero_loss() {
    let rt = test_runtime();

    let honest_steps = |seed: u8| {
        vec![
            MockStep::Event {
                delay: Duration::from_millis(10),
                bytes: make_signed_event(1_000, "ev-1", seed),
            },
            MockStep::Event {
                delay: Duration::from_millis(80),
                bytes: make_signed_event(2_000, "ev-2", seed),
            },
            MockStep::Event {
                delay: Duration::from_millis(40),
                bytes: make_signed_event(3_000, "ev-3", seed),
            },
            MockStep::HoldOpen,
        ]
    };

    // sv3 delivers event 1, then crashes mid-stream before events 2 and 3.
    let doomed_steps = vec![
        MockStep::Event {
            delay: Duration::from_millis(10),
            bytes: make_signed_event(1_000, "ev-1", 3),
        },
        MockStep::Fail {
            delay: Duration::from_millis(20),
            message: "sv3 killed mid-stream".to_string(),
        },
    ];

    let s1 = spawn_mock_sequencer(&rt, honest_steps(1));
    let s2 = spawn_mock_sequencer(&rt, honest_steps(2));
    let s3 = spawn_mock_sequencer(&rt, doomed_steps);

    let cfg = BftSequencerPoolConfig {
        peers: vec![
            peer_spec("sv1", &s1.endpoint),
            peer_spec("sv2", &s2.endpoint),
            peer_spec("sv3", &s3.endpoint),
        ],
        sequencer_trust_threshold: 2,
        reconnect_policy: None,
    };

    let mut pool = BftSequencerPool::connect(cfg).expect("pool connect");
    let token = dummy_token();
    let mut delivered_ts = Vec::new();

    let outcome = pool
        .subscribe_bft(
            BftSubscribeRequest {
                member: "PAR::alice::1220test",
                synchronizer_id: "devnet::1220bft::37-0",
                token: &token,
                after_micros: Some(0),
                max_events: Some(3),
                wait: Some(Duration::from_secs(5)),
                cancel: None,
            },
            |ev| {
                delivered_ts.push(ev.timestamp_micros.expect("timestamp"));
                true
            },
        )
        .expect("pool must survive 1 of 3 peer failure");

    assert_eq!(outcome.events_delivered, 3);
    assert_eq!(delivered_ts, vec![1_000, 2_000, 3_000]);
    assert_eq!(
        outcome.health.connected_peers,
        BTreeSet::from(["sv1".to_string(), "sv2".to_string()])
    );
    assert!(
        outcome.health.failed_peers.contains_key("sv3"),
        "sv3 must be recorded in failed_peers: {:?}",
        outcome.health.failed_peers
    );

    s1.stop(&rt);
    s2.stop(&rt);
    s3.stop(&rt);
}

#[test]
fn bft_pool_byzantine_tampered_payload_is_rejected_and_peer_flagged_divergent() {
    let rt = test_runtime();

    // Honest peers sv1 & sv2 are slightly slower than Byzantine sv3 so sv3's tampered event
    // arrives FIRST — proving early Byzantine arrival cannot corrupt threshold agreement.
    let honest_steps = |seed: u8| {
        vec![
            MockStep::Event {
                delay: Duration::from_millis(30),
                bytes: make_signed_event(1_000, "honest-1", seed),
            },
            MockStep::Event {
                delay: Duration::from_millis(40),
                bytes: make_signed_event(2_000, "honest-2", seed),
            },
            MockStep::Event {
                delay: Duration::from_millis(30),
                bytes: make_signed_event(3_000, "honest-3", seed),
            },
            MockStep::HoldOpen,
        ]
    };

    let tampered_ev2 = make_signed_event(2_000, "TAMPERED-BYZANTINE-2", 3);
    let honest_ev2 = make_signed_event(2_000, "honest-2", 1);
    let (_, expected_digest_2) = canonical_event_digest(&honest_ev2);
    let (_, tampered_digest_2) = canonical_event_digest(&tampered_ev2);
    assert_ne!(expected_digest_2, tampered_digest_2);

    let byzantine_steps = vec![
        MockStep::Event {
            delay: Duration::from_millis(5),
            bytes: make_signed_event(1_000, "honest-1", 3),
        },
        MockStep::Event {
            delay: Duration::from_millis(5),
            bytes: tampered_ev2,
        },
        MockStep::Event {
            delay: Duration::from_millis(5),
            bytes: make_signed_event(3_000, "honest-3", 3),
        },
        MockStep::HoldOpen,
    ];

    let s1 = spawn_mock_sequencer(&rt, honest_steps(1));
    let s2 = spawn_mock_sequencer(&rt, honest_steps(2));
    let s3 = spawn_mock_sequencer(&rt, byzantine_steps);

    let cfg = BftSequencerPoolConfig {
        peers: vec![
            peer_spec("sv1", &s1.endpoint),
            peer_spec("sv2", &s2.endpoint),
            peer_spec("sv3", &s3.endpoint),
        ],
        sequencer_trust_threshold: 2,
        reconnect_policy: None,
    };

    let mut pool = BftSequencerPool::connect(cfg).expect("pool connect");
    let token = dummy_token();
    let mut delivered = Vec::new();

    let outcome = pool
        .subscribe_bft(
            BftSubscribeRequest {
                member: "PAR::alice::1220test",
                synchronizer_id: "devnet::1220bft::37-0",
                token: &token,
                after_micros: Some(0),
                max_events: Some(3),
                wait: Some(Duration::from_secs(5)),
                cancel: None,
            },
            |ev| {
                delivered.push(ev);
                true
            },
        )
        .expect("honest quorum delivers despite Byzantine peer");

    assert_eq!(outcome.events_delivered, 3);
    let mids: Vec<String> = delivered
        .iter()
        .map(|ev| {
            decode_delivered(&ev.signed_event_bytes)
                .expect("decode")
                .message_id
                .expect("message_id")
        })
        .collect();
    assert_eq!(mids, vec!["honest-1", "honest-2", "honest-3"]);

    let sv3_div = outcome
        .health
        .divergent_peers
        .get("sv3")
        .expect("sv3 must be flagged as divergent");
    assert_eq!(sv3_div.len(), 1);
    assert_eq!(sv3_div[0].expected_digest, expected_digest_2);
    assert_eq!(sv3_div[0].observed_digest, tampered_digest_2);

    s1.stop(&rt);
    s2.stop(&rt);
    s3.stop(&rt);
}

#[test]
fn bft_pool_quorum_loss_when_2_of_3_killed_fails_loudly_without_delivering_minority_event() {
    let rt = test_runtime();

    // sv1 stays alive and sends an unverified event 2 after sv2 & sv3 die.
    let s1 = spawn_mock_sequencer(
        &rt,
        vec![
            MockStep::Event {
                delay: Duration::from_millis(10),
                bytes: make_signed_event(1_000, "ev-1", 1),
            },
            MockStep::Event {
                delay: Duration::from_millis(150),
                bytes: make_signed_event(2_000, "minority-unverified-ev-2", 1),
            },
            MockStep::HoldOpen,
        ],
    );

    let fail_after_first = |seed: u8, name: &str| {
        vec![
            MockStep::Event {
                delay: Duration::from_millis(10),
                bytes: make_signed_event(1_000, "ev-1", seed),
            },
            MockStep::Fail {
                delay: Duration::from_millis(30),
                message: format!("{name} killed"),
            },
        ]
    };

    let s2 = spawn_mock_sequencer(&rt, fail_after_first(2, "sv2"));
    let s3 = spawn_mock_sequencer(&rt, fail_after_first(3, "sv3"));

    let cfg = BftSequencerPoolConfig {
        peers: vec![
            peer_spec("sv1", &s1.endpoint),
            peer_spec("sv2", &s2.endpoint),
            peer_spec("sv3", &s3.endpoint),
        ],
        sequencer_trust_threshold: 2,
        reconnect_policy: None,
    };

    let mut pool = BftSequencerPool::connect(cfg).expect("pool connect");
    let token = dummy_token();
    let mut delivered_ts = Vec::new();

    let err = pool
        .subscribe_bft(
            BftSubscribeRequest {
                member: "PAR::alice::1220test",
                synchronizer_id: "devnet::1220bft::37-0",
                token: &token,
                after_micros: Some(0),
                max_events: Some(2),
                wait: Some(Duration::from_secs(5)),
                cancel: None,
            },
            |ev| {
                delivered_ts.push(ev.timestamp_micros.expect("timestamp"));
                true
            },
        )
        .expect_err("2 of 3 killed must return QuorumLost");

    assert_eq!(
        delivered_ts,
        vec![1_000],
        "unverified minority event 2_000 must NEVER be delivered"
    );
    match err {
        BftPoolError::QuorumLost {
            alive,
            threshold,
            failed,
        } => {
            assert_eq!(alive, 1);
            assert_eq!(threshold, 2);
            assert!(failed.contains_key("sv2"));
            assert!(failed.contains_key("sv3"));
        }
        other => panic!("expected QuorumLost, got {other:?}"),
    }

    s1.stop(&rt);
    s2.stop(&rt);
    s3.stop(&rt);
}

#[test]
fn bft_pool_validation_and_initial_quorum_negative_controls() {
    let rt = test_runtime();

    // 1. Empty peers
    let err = BftSequencerPool::connect(BftSequencerPoolConfig {
        peers: Vec::new(),
        sequencer_trust_threshold: 1,
        reconnect_policy: None,
    })
    .err()
    .expect("empty peers must fail");
    assert_eq!(err, BftPoolError::EmptyPeers);

    // 2. Zero threshold
    let err = BftSequencerPool::connect(BftSequencerPoolConfig {
        peers: vec![peer_spec("sv1", "http://127.0.0.1:1")],
        sequencer_trust_threshold: 0,
        reconnect_policy: None,
    })
    .err()
    .expect("zero threshold must fail");
    assert_eq!(err, BftPoolError::ZeroThreshold);

    // 3. Threshold > N
    let err = BftSequencerPool::connect(BftSequencerPoolConfig {
        peers: vec![
            peer_spec("sv1", "http://127.0.0.1:1"),
            peer_spec("sv2", "http://127.0.0.1:2"),
        ],
        sequencer_trust_threshold: 3,
        reconnect_policy: None,
    })
    .err()
    .expect("threshold > N must fail");
    assert_eq!(
        err,
        BftPoolError::ThresholdExceedsPeers {
            threshold: 3,
            peer_count: 2
        }
    );

    // 4. Duplicate alias
    let err = BftSequencerPool::connect(BftSequencerPoolConfig {
        peers: vec![
            peer_spec("sv1", "http://127.0.0.1:1"),
            peer_spec("sv1", "http://127.0.0.1:2"),
        ],
        sequencer_trust_threshold: 2,
        reconnect_policy: None,
    })
    .err()
    .expect("duplicate alias must fail");
    assert_eq!(
        err,
        BftPoolError::DuplicatePeerAlias {
            alias: "sv1".to_string()
        }
    );

    // 5. Insufficient initial reachable peers (1 alive, 2 closed ports, threshold = 2)
    let live = spawn_mock_sequencer(&rt, vec![MockStep::HoldOpen]);
    let dead_port_1 = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let dead_port_2 = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let err = BftSequencerPool::connect(BftSequencerPoolConfig {
        peers: vec![
            peer_spec("sv1", &live.endpoint),
            peer_spec("sv2", &format!("http://127.0.0.1:{dead_port_1}")),
            peer_spec("sv3", &format!("http://127.0.0.1:{dead_port_2}")),
        ],
        sequencer_trust_threshold: 2,
        reconnect_policy: None,
    })
    .err()
    .expect("insufficient initial peers must fail loudly");
    match err {
        BftPoolError::InsufficientInitialPeers {
            connected,
            threshold,
            failed,
        } => {
            assert_eq!(connected, 1);
            assert_eq!(threshold, 2);
            assert!(failed.contains_key("sv2"));
            assert!(failed.contains_key("sv3"));
        }
        other => panic!("expected InsufficientInitialPeers, got {other:?}"),
    }

    live.stop(&rt);
}

#[test]
fn bft_pool_cooperative_cancel_shuts_down_cleanly_without_hanging() {
    let rt = test_runtime();
    let s1 = spawn_mock_sequencer(&rt, vec![MockStep::HoldOpen]);
    let s2 = spawn_mock_sequencer(&rt, vec![MockStep::HoldOpen]);
    let s3 = spawn_mock_sequencer(&rt, vec![MockStep::HoldOpen]);

    let cfg = BftSequencerPoolConfig {
        peers: vec![
            peer_spec("sv1", &s1.endpoint),
            peer_spec("sv2", &s2.endpoint),
            peer_spec("sv3", &s3.endpoint),
        ],
        sequencer_trust_threshold: 2,
        reconnect_policy: None,
    };

    let mut pool = BftSequencerPool::connect(cfg).expect("pool connect");
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel);
    let trigger_thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(80));
        cancel_trigger.store(true, Ordering::Release);
    });

    let start = Instant::now();
    let token = dummy_token();
    let outcome = pool
        .subscribe_bft(
            BftSubscribeRequest {
                member: "PAR::alice::1220test",
                synchronizer_id: "devnet::1220bft::37-0",
                token: &token,
                after_micros: Some(0),
                max_events: None,
                wait: Some(Duration::from_secs(10)),
                cancel: Some(cancel),
            },
            |_ev| true,
        )
        .expect("cancel must return cleanly");

    trigger_thread.join().expect("trigger thread");
    assert!(outcome.cancelled);
    assert_eq!(outcome.events_delivered, 0);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "cancel took too long: {:?}",
        start.elapsed()
    );

    s1.stop(&rt);
    s2.stop(&rt);
    s3.stop(&rt);
}
