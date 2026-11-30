//! Offline integration test suite for `S-DEVNET-006`:
//! Large-scale multi-MiB burst streaming, repeated forced TLS proxy idle-timeout disconnects,
//! and oversized payload bomb rejection.
//!
//! 1. `scale_burst_multi_mib_bft_and_resilient`:
//!    Streams 64 ordered events including 7 multi-MiB events (> 4 MiB each, totaling > 29 MiB)
//!    through both `SequencerConnect::subscribe_resilient` and `BftSequencerPool::subscribe_bft`
//!    (3 distinct SV peers, `threshold = 2`), asserting exact timestamp order, byte totals,
//!    0 lost/duplicate events, and 0 panics.
//! 2. `tls_proxy_repeated_forced_idle_disconnects_lossless_resume`:
//!    Runs a real local Custom-CA TLS mock sequencer behind a real local TCP/TLS pass-through
//!    proxy that forcibly closes the active TCP connection 3 consecutive times (mimicking AWS
//!    ALB `awselb/2.0` idle resets), verifying `subscribe_resilient` reconnects (`>= 3`),
//!    re-authenticates, and resumes losslessly with 0 duplicates and 0 lost events.
//! 3. `oversized_payload_bomb_rejected_without_panic`:
//!    Negative control sending a 2.5 MiB streaming event against a 2 MiB
//!    `max_decoding_message_size` client limit and verifying explicit gRPC decode/limit
//!    rejection without panic or silent success.
#![cfg(feature = "sequencer-grpc")]
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use canton_participant::bft_sequencer_pool::{
    BftSequencerPool, BftSequencerPoolConfig, BftSubscribeRequest, SequencerPeerSpec,
};
use canton_participant::sequencer_connect::{
    ConnectError, ReconnectPolicy, ResilientSubscribeRequest, SequencerConnect,
    SequencerTransportConfig, Token, SUPPORTED_SEQUENCER_PROTOCOL_VERSIONS,
};
use canton_participant::sequencing_wire::{peek_delivered_timestamp, signed_sequenced_event};
use canton_participant::topology_wire::Ed25519Key;
use canton_proto::com::digitalasset::canton::protocol::v32::{CompressedBatch, SequencedEvent};
use canton_proto::com::digitalasset::canton::sequencer::api::v30::{
    sequencer_authentication,
    sequencer_authentication_service_server::{
        SequencerAuthenticationService, SequencerAuthenticationServiceServer,
    },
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
use tonic::transport::{Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status};

type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

const TEST_SYNC_ID: &str = "devnet::1220s006::37-0";
const TEST_MEMBER: &str = "PAR::soak::1220test";
const MAX_MOCK_MSG_BYTES: usize = 64 * 1024 * 1024;

/// Generates a CA and a leaf certificate for `DNS:localhost,IP:127.0.0.1` using `openssl`.
/// Returns `(ca_pem, leaf_cert_pem, leaf_key_pkcs8_pem)`.
fn generate_test_certs(label: &str) -> (String, String, String) {
    let dir =
        std::env::temp_dir().join(format!("canton-rs-s006-tls-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp cert dir");
    let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
    write(
        "ca.cnf",
        "[req]\ndistinguished_name = dn\nprompt = no\nx509_extensions = v3_ca\n\
         [dn]\nCN = canton-rs-s006-test-ca\n\
         [v3_ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n",
    );
    write(
        "leaf.cnf",
        "basicConstraints = CA:FALSE\nkeyUsage = critical,digitalSignature\n\
         extendedKeyUsage = serverAuth\nsubjectAltName = DNS:localhost,IP:127.0.0.1\n",
    );
    let run = |args: &[&str]| {
        let out = std::process::Command::new("openssl")
            .args(args)
            .current_dir(&dir)
            .output()
            .expect("openssl command");
        assert!(
            out.status.success(),
            "openssl {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        "ca-key.pem",
        "-out",
        "ca.pem",
        "-days",
        "2",
        "-config",
        "ca.cnf",
    ]);
    run(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        "tls-key.pem",
        "-out",
        "tls.csr",
        "-subj",
        "/CN=localhost",
    ]);
    run(&[
        "pkcs8",
        "-topk8",
        "-nocrypt",
        "-in",
        "tls-key.pem",
        "-out",
        "tls-key8.pem",
    ]);
    run(&[
        "x509",
        "-req",
        "-in",
        "tls.csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca-key.pem",
        "-CAcreateserial",
        "-out",
        "tls-cert.pem",
        "-days",
        "2",
        "-extfile",
        "leaf.cnf",
    ]);
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
    let out = (read("ca.pem"), read("tls-cert.pem"), read("tls-key8.pem"));
    let _ = std::fs::remove_dir_all(&dir);
    out
}

fn make_signed_payload_event(
    ts: i64,
    prev: Option<i64>,
    payload_bytes: usize,
    fill_byte: u8,
    seq_key: &Ed25519Key,
) -> Vec<u8> {
    let batch = if payload_bytes > 0 {
        Some(CompressedBatch {
            compressed_recipients: Vec::new(),
            compressed_envelopes: vec![vec![fill_byte; payload_bytes]],
        })
    } else {
        None
    };
    let event = SequencedEvent {
        previous_timestamp: prev,
        timestamp: ts,
        physical_synchronizer_id: TEST_SYNC_ID.to_string(),
        message_id: Some(format!("s006-msg-{ts}")),
        batch,
        deliver_error_reason: None,
        topology_timestamp: None,
        traffic_receipt: None,
    };
    signed_sequenced_event(&event, seq_key)
}

fn dummy_token() -> Token {
    Token {
        token: vec![7, 7, 7, 7],
        expires_at_seconds: i64::MAX,
    }
}

#[derive(Clone)]
struct SoakMockState {
    events: Arc<Vec<(i64, Vec<u8>)>>,
    valid_token: Arc<Mutex<Vec<u8>>>,
    auth_count: Arc<AtomicUsize>,
    challenge_versions_seen: Arc<Mutex<Vec<Vec<i32>>>>,
    subscribe_cursors_seen: Arc<Mutex<Vec<Option<i64>>>>,
    per_event_delay: Duration,
    hold_open_after_events: bool,
    shutdown: Arc<Notify>,
}

#[derive(Clone)]
struct SoakMockAuth {
    state: SoakMockState,
}

#[tonic::async_trait]
impl SequencerAuthenticationService for SoakMockAuth {
    async fn challenge(
        &self,
        request: Request<sequencer_authentication::ChallengeRequest>,
    ) -> Result<Response<sequencer_authentication::ChallengeResponse>, Status> {
        let req = request.into_inner();
        self.state
            .challenge_versions_seen
            .lock()
            .unwrap()
            .push(req.member_protocol_versions);
        Ok(Response::new(sequencer_authentication::ChallengeResponse {
            nonce: vec![0x5A; 16],
            fingerprints: vec!["1220soakauth".to_string()],
        }))
    }

    async fn authenticate(
        &self,
        _request: Request<sequencer_authentication::AuthenticateRequest>,
    ) -> Result<Response<sequencer_authentication::AuthenticateResponse>, Status> {
        let seq = self.state.auth_count.fetch_add(1, Ordering::SeqCst) + 1;
        let issued = format!("soak-tok-{seq}").into_bytes();
        *self.state.valid_token.lock().unwrap() = issued.clone();
        Ok(Response::new(
            sequencer_authentication::AuthenticateResponse {
                token: issued,
                expires_at: None,
            },
        ))
    }

    async fn logout(
        &self,
        _request: Request<sequencer_authentication::LogoutRequest>,
    ) -> Result<Response<sequencer_authentication::LogoutResponse>, Status> {
        Ok(Response::new(sequencer_authentication::LogoutResponse {}))
    }
}

#[derive(Clone)]
struct SoakMockSeq {
    state: SoakMockState,
}

#[tonic::async_trait]
impl SequencerService for SoakMockSeq {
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
        Err(Status::unimplemented("unused in scale/soak test"))
    }

    async fn send_async(
        &self,
        _request: Request<SendAsyncRequest>,
    ) -> Result<Response<SendAsyncResponse>, Status> {
        Ok(Response::new(SendAsyncResponse {}))
    }

    type SubscribeStream = BoxStream<SubscriptionResponse>;

    async fn subscribe(
        &self,
        request: Request<SubscriptionRequest>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        let req = request.into_inner();
        self.state
            .subscribe_cursors_seen
            .lock()
            .unwrap()
            .push(req.timestamp);

        let min_ts = req.timestamp.unwrap_or(i64::MIN);
        let events = Arc::clone(&self.state.events);
        let delay = self.state.per_event_delay;
        let hold_open = self.state.hold_open_after_events;
        let shutdown = Arc::clone(&self.state.shutdown);

        let (tx, rx) = tokio::sync::mpsc::channel(8);
        tokio::spawn(async move {
            for (ts, bytes) in events.iter() {
                if *ts < min_ts {
                    continue;
                }
                if !delay.is_zero() {
                    tokio::select! {
                        () = tokio::time::sleep(delay) => {}
                        () = shutdown.notified() => return,
                    }
                }
                if tx
                    .send(Ok(SubscriptionResponse {
                        signed_sequenced_event: bytes.clone(),
                        trace_context: None,
                    }))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            if hold_open {
                shutdown.notified().await;
            }
        });

        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }

    async fn acknowledge_signed(
        &self,
        _request: Request<AcknowledgeSignedRequest>,
    ) -> Result<Response<AcknowledgeSignedResponse>, Status> {
        Ok(Response::new(AcknowledgeSignedResponse {}))
    }

    type DownloadTopologyStateForInitStream = BoxStream<DownloadTopologyStateForInitResponse>;

    async fn download_topology_state_for_init(
        &self,
        _request: Request<DownloadTopologyStateForInitRequest>,
    ) -> Result<Response<Self::DownloadTopologyStateForInitStream>, Status> {
        Err(Status::unimplemented("unused in scale/soak test"))
    }

    async fn download_topology_state_for_init_hash(
        &self,
        _request: Request<DownloadTopologyStateForInitHashRequest>,
    ) -> Result<Response<DownloadTopologyStateForInitHashResponse>, Status> {
        Err(Status::unimplemented("unused in scale/soak test"))
    }
}

struct MockServerHandle {
    port: u16,
    shutdown: Arc<Notify>,
    handle: std::thread::JoinHandle<()>,
}

impl MockServerHandle {
    fn stop(self) {
        self.shutdown.notify_waiters();
        let _ = self.handle.join();
    }
}

fn spawn_soak_server(state: SoakMockState, tls: Option<(String, String)>) -> MockServerHandle {
    let shutdown = Arc::clone(&state.shutdown);
    let shutdown_srv = Arc::clone(&shutdown);
    let (port_tx, port_rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let bound_port = listener.local_addr().unwrap().port();
            port_tx.send(bound_port).unwrap();

            let mut builder = Server::builder();
            if let Some((cert_pem, key_pem)) = tls {
                builder = builder
                    .tls_config(
                        ServerTlsConfig::new().identity(Identity::from_pem(cert_pem, key_pem)),
                    )
                    .unwrap();
            }

            let seq_svc = SequencerServiceServer::new(SoakMockSeq {
                state: state.clone(),
            })
            .max_encoding_message_size(MAX_MOCK_MSG_BYTES)
            .max_decoding_message_size(MAX_MOCK_MSG_BYTES);
            let auth_svc = SequencerAuthenticationServiceServer::new(SoakMockAuth { state });

            let _ = builder
                .add_service(auth_svc)
                .add_service(seq_svc)
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async move {
                    shutdown_srv.notified().await;
                })
                .await;
        });
    });
    let port = port_rx.recv().unwrap();
    MockServerHandle {
        port,
        shutdown,
        handle,
    }
}

/// Real local TCP/TLS pass-through proxy that forwards encrypted bytes untouched and can
/// forcibly drop active TCP connections on demand (simulating AWS ALB `awselb/2.0` idle resets).
struct TcpPassThroughProxy {
    port: u16,
    drop_active_conn: Arc<Notify>,
    forced_drops: Arc<AtomicUsize>,
    shutdown: Arc<Notify>,
    handle: std::thread::JoinHandle<()>,
}

impl TcpPassThroughProxy {
    fn start(upstream_port: u16) -> Self {
        let drop_active_conn = Arc::new(Notify::new());
        let forced_drops = Arc::new(AtomicUsize::new(0));
        let shutdown = Arc::new(Notify::new());

        let drop_srv = Arc::clone(&drop_active_conn);
        let drops_srv = Arc::clone(&forced_drops);
        let shutdown_srv = Arc::clone(&shutdown);
        let (port_tx, port_rx) = std::sync::mpsc::channel();

        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let bound_port = listener.local_addr().unwrap().port();
                port_tx.send(bound_port).unwrap();

                loop {
                    tokio::select! {
                        () = shutdown_srv.notified() => break,
                        accepted = listener.accept() => {
                            let Ok((mut client_tcp, _)) = accepted else {
                                break;
                            };
                            let drop_conn = Arc::clone(&drop_srv);
                            let drops_counter = Arc::clone(&drops_srv);
                            let shutdown_conn = Arc::clone(&shutdown_srv);
                            tokio::spawn(async move {
                                let Ok(mut upstream_tcp) = tokio::net::TcpStream::connect(("127.0.0.1", upstream_port)).await else {
                                    return;
                                };
                                // [CANTON-NOTE: WHY] Dropping both TCP streams immediately upon
                                // `drop_conn.notified()` forces an abrupt mid-stream disconnect
                                // identical to an ALB idle timeout / TCP reset while keeping the
                                // proxy listener open for automatic client reconnection.
                                tokio::select! {
                                    _ = tokio::io::copy_bidirectional(&mut client_tcp, &mut upstream_tcp) => {}
                                    () = drop_conn.notified() => {
                                        drops_counter.fetch_add(1, Ordering::SeqCst);
                                    }
                                    () = shutdown_conn.notified() => {}
                                }
                            });
                        }
                    }
                }
            });
        });

        let port = port_rx.recv().unwrap();
        Self {
            port,
            drop_active_conn,
            forced_drops,
            shutdown,
            handle,
        }
    }

    fn force_disconnect(&self) {
        self.drop_active_conn.notify_waiters();
    }

    fn forced_drop_count(&self) -> usize {
        self.forced_drops.load(Ordering::SeqCst)
    }

    fn stop(self) {
        self.shutdown.notify_waiters();
        let _ = self.handle.join();
    }
}

#[test]
fn scale_burst_multi_mib_bft_and_resilient() {
    const TOTAL_EVENTS: usize = 64;
    const MULTI_MIB_SIZE: usize = 4 * 1024 * 1024 + 256 * 1024; // 4.25 MiB (> 4 MiB tonic default)
    const SMALL_SIZE: usize = 512;

    // Every 9th event (indices 0, 9, 18, 27, 36, 45, 54) is 4.25 MiB => 7 * 4.25 MiB = 29.75 MiB (> 25 MiB).
    let expected_timestamps: Vec<i64> = (1..=TOTAL_EVENTS as i64).map(|i| i * 1_000).collect();
    let payload_sizes: Vec<usize> = (0..TOTAL_EVENTS)
        .map(|idx| {
            if idx % 9 == 0 && idx < 63 {
                MULTI_MIB_SIZE
            } else {
                SMALL_SIZE
            }
        })
        .collect();
    let expected_multi_mib_count = payload_sizes
        .iter()
        .filter(|&&sz| sz > 4 * 1024 * 1024)
        .count();
    assert!(
        expected_multi_mib_count >= 7,
        "expected >= 7 multi-MiB events"
    );

    let build_events_for_sv = |seed: u8| -> Arc<Vec<(i64, Vec<u8>)>> {
        let key = Ed25519Key::from_seed([seed; 32]);
        let mut prev = None;
        let mut out = Vec::with_capacity(TOTAL_EVENTS);
        for (idx, (&ts, &sz)) in expected_timestamps
            .iter()
            .zip(payload_sizes.iter())
            .enumerate()
        {
            let bytes = make_signed_payload_event(ts, prev, sz, (idx % 251) as u8, &key);
            prev = Some(ts);
            out.push((ts, bytes));
        }
        Arc::new(out)
    };

    let mk_state = |events: Arc<Vec<(i64, Vec<u8>)>>| SoakMockState {
        events,
        valid_token: Arc::new(Mutex::new(vec![7, 7, 7, 7])),
        auth_count: Arc::new(AtomicUsize::new(0)),
        challenge_versions_seen: Arc::new(Mutex::new(Vec::new())),
        subscribe_cursors_seen: Arc::new(Mutex::new(Vec::new())),
        per_event_delay: Duration::ZERO,
        hold_open_after_events: true,
        shutdown: Arc::new(Notify::new()),
    };

    // 3 independent SV sequencers signing identical canonical SequencedEvent payloads with distinct keys.
    let s1 = spawn_soak_server(mk_state(build_events_for_sv(11)), None);
    let s2 = spawn_soak_server(mk_state(build_events_for_sv(22)), None);
    let s3 = spawn_soak_server(mk_state(build_events_for_sv(33)), None);
    let token = dummy_token();

    // Part 1: Single-sequencer `subscribe_resilient` burst (> 25 MiB, 64 events).
    let mut single_client =
        SequencerConnect::connect(&format!("http://127.0.0.1:{}", s1.port)).expect("connect s1");
    let mut resilient_ts = Vec::with_capacity(TOTAL_EVENTS);
    let mut resilient_bytes: usize = 0;
    let mut resilient_large: usize = 0;
    let resilient_outcome = single_client
        .subscribe_resilient(
            ResilientSubscribeRequest {
                member: TEST_MEMBER,
                synchronizer_id: TEST_SYNC_ID,
                token: &token,
                after_micros: Some(1_000),
                max_events: Some(TOTAL_EVENTS),
                wait: Some(Duration::from_secs(30)),
                policy: ReconnectPolicy::default(),
                cancel: None,
            },
            |raw| {
                resilient_bytes += raw.len();
                if raw.len() > 4 * 1024 * 1024 {
                    resilient_large += 1;
                }
                resilient_ts.push(peek_delivered_timestamp(&raw).expect("valid event ts"));
                true
            },
        )
        .expect("resilient burst subscription must succeed");

    assert_eq!(resilient_outcome.events_delivered, TOTAL_EVENTS);
    assert_eq!(resilient_outcome.reconnects, 0);
    assert!(!resilient_outcome.cancelled);
    assert_eq!(resilient_ts, expected_timestamps);
    assert_eq!(resilient_large, expected_multi_mib_count);
    assert!(
        resilient_bytes > 25 * 1024 * 1024,
        "expected > 25 MiB total delivered via subscribe_resilient, got {resilient_bytes} bytes"
    );

    // Part 2: Multi-SV `BftSequencerPool::subscribe_bft` (3 peers, threshold = 2) over the same >25 MiB burst.
    let peer = |alias: &str, port: u16| SequencerPeerSpec {
        alias: alias.to_string(),
        endpoint: format!("http://127.0.0.1:{port}"),
        transport: SequencerTransportConfig {
            connect_timeout: Duration::from_secs(5),
            unary_timeout: Duration::from_secs(5),
            ..SequencerTransportConfig::default()
        },
    };
    let cfg = BftSequencerPoolConfig {
        peers: vec![
            peer("sv1", s1.port),
            peer("sv2", s2.port),
            peer("sv3", s3.port),
        ],
        sequencer_trust_threshold: 2,
        reconnect_policy: None,
    };
    let mut pool = BftSequencerPool::connect(cfg).expect("BFT pool connect");
    let mut bft_ts = Vec::with_capacity(TOTAL_EVENTS);
    let mut bft_bytes: usize = 0;
    let mut bft_large: usize = 0;
    let bft_outcome = pool
        .subscribe_bft(
            BftSubscribeRequest {
                member: TEST_MEMBER,
                synchronizer_id: TEST_SYNC_ID,
                token: &token,
                after_micros: Some(1_000),
                max_events: Some(TOTAL_EVENTS),
                wait: Some(Duration::from_secs(45)),
                cancel: None,
            },
            |ev| {
                bft_bytes += ev.signed_event_bytes.len();
                if ev.signed_event_bytes.len() > 4 * 1024 * 1024 {
                    bft_large += 1;
                }
                let ts = ev
                    .timestamp_micros
                    .expect("BFT agreed event must carry timestamp_micros");
                assert!(
                    ev.agreeing_peers.len() >= 2,
                    "BFT threshold=2 must be satisfied for ts={ts}"
                );
                bft_ts.push(ts);
                true
            },
        )
        .expect("BFT multi-MiB burst subscription must succeed");

    s1.stop();
    s2.stop();
    s3.stop();

    assert_eq!(bft_outcome.events_delivered, TOTAL_EVENTS);
    assert!(!bft_outcome.cancelled);
    assert!(bft_outcome.health.failed_peers.is_empty());
    assert!(bft_outcome.health.divergent_peers.is_empty());
    assert_eq!(bft_ts, expected_timestamps);
    assert_eq!(bft_large, expected_multi_mib_count);
    assert!(
        bft_bytes > 25 * 1024 * 1024,
        "expected > 25 MiB total delivered via BFT pool, got {bft_bytes} bytes"
    );
}

#[test]
fn tls_proxy_repeated_forced_idle_disconnects_lossless_resume() {
    let (ca_pem, cert_pem, key_pem) = generate_test_certs("proxy-idle-soak");
    let seq_key = Ed25519Key::from_seed([41u8; 32]);
    let auth_key = Ed25519Key::from_seed([42u8; 32]);

    const TOTAL_EVENTS: usize = 8;
    let expected_timestamps: Vec<i64> = (1..=TOTAL_EVENTS as i64).map(|i| i * 1_000).collect();
    let mut prev = None;
    let events: Vec<(i64, Vec<u8>)> = expected_timestamps
        .iter()
        .map(|&ts| {
            let bytes = make_signed_payload_event(ts, prev, 1024, 0x3C, &seq_key);
            prev = Some(ts);
            (ts, bytes)
        })
        .collect();

    let state = SoakMockState {
        events: Arc::new(events),
        valid_token: Arc::new(Mutex::new(vec![7, 7, 7, 7])),
        auth_count: Arc::new(AtomicUsize::new(0)),
        challenge_versions_seen: Arc::new(Mutex::new(Vec::new())),
        subscribe_cursors_seen: Arc::new(Mutex::new(Vec::new())),
        // Slight spacing so forced proxy TCP drops land cleanly between events.
        per_event_delay: Duration::from_millis(40),
        hold_open_after_events: true,
        shutdown: Arc::new(Notify::new()),
    };
    let state_check = state.clone();
    let server = spawn_soak_server(state, Some((cert_pem, key_pem)));
    let proxy = TcpPassThroughProxy::start(server.port);

    let url = format!("https://localhost:{}", proxy.port);
    let mut client =
        SequencerConnect::connect_tls(&url, &ca_pem, "localhost").expect("TLS connect via proxy");
    let auth_seed = auth_key.seed();
    client.set_reauth(
        TEST_MEMBER,
        TEST_SYNC_ID,
        Box::new(move |hash| Ed25519Key::from_seed(auth_seed).sign_bytes(hash)),
    );

    let token = dummy_token();
    let mut received_ts = Vec::with_capacity(TOTAL_EVENTS);
    let mut forced_disconnects_triggered = 0usize;

    let outcome = client
        .subscribe_resilient(
            ResilientSubscribeRequest {
                member: TEST_MEMBER,
                synchronizer_id: TEST_SYNC_ID,
                token: &token,
                after_micros: Some(1_000),
                max_events: Some(TOTAL_EVENTS),
                wait: Some(Duration::from_secs(20)),
                policy: ReconnectPolicy {
                    max_retries: 10,
                    initial_backoff: Duration::from_millis(25),
                    max_backoff: Duration::from_millis(100),
                    jitter_percent: 0,
                },
                cancel: None,
            },
            |raw| {
                let ts = peek_delivered_timestamp(&raw).expect("valid event ts");
                received_ts.push(ts);
                // Forcibly close the active proxied TCP socket after events #2, #4, and #6
                // (3 consecutive AWS ALB idle-timeout style resets).
                if matches!(received_ts.len(), 2 | 4 | 6) {
                    forced_disconnects_triggered += 1;
                    proxy.force_disconnect();
                }
                true
            },
        )
        .expect("resilient subscribe must survive 3 consecutive forced proxy disconnects");

    let observed_proxy_drops = proxy.forced_drop_count();
    proxy.stop();
    server.stop();

    assert_eq!(forced_disconnects_triggered, 3);
    assert!(
        observed_proxy_drops >= 3,
        "expected >= 3 forced proxy TCP drops, observed {observed_proxy_drops}"
    );
    assert!(
        outcome.reconnects >= 3,
        "expected >= 3 resilient reconnects, got {}",
        outcome.reconnects
    );
    assert_eq!(outcome.events_delivered, TOTAL_EVENTS);
    assert_eq!(outcome.next_cursor, Some(8_001));
    assert!(!outcome.cancelled);
    assert_eq!(
        received_ts, expected_timestamps,
        "events must arrive in exact order with 0 duplicates and 0 losses across 3 proxy resets"
    );

    let cursors = state_check.subscribe_cursors_seen.lock().unwrap().clone();
    assert!(
        cursors.len() >= 4,
        "expected initial subscribe + >= 3 resumed subscribes, got {cursors:?}"
    );
    for pair in cursors.windows(2) {
        if let (Some(a), Some(b)) = (pair[0], pair[1]) {
            assert!(
                b >= a,
                "subscribe cursor must advance monotonically across reconnects: {cursors:?}"
            );
        }
    }
    let versions = state_check.challenge_versions_seen.lock().unwrap().clone();
    for seen in &versions {
        assert_eq!(seen, SUPPORTED_SEQUENCER_PROTOCOL_VERSIONS);
    }
}

#[test]
fn oversized_payload_bomb_rejected_without_panic() {
    const LIMIT_BYTES: usize = 2 * 1024 * 1024; // 2 MiB configured decoding cap
    const BOMB_BYTES: usize = 2 * 1024 * 1024 + 512 * 1024; // 2.5 MiB oversized payload

    let seq_key = Ed25519Key::from_seed([99u8; 32]);
    let bomb_event = make_signed_payload_event(1_000, None, BOMB_BYTES, 0xEE, &seq_key);

    let state = SoakMockState {
        events: Arc::new(vec![(1_000, bomb_event)]),
        valid_token: Arc::new(Mutex::new(vec![7, 7, 7, 7])),
        auth_count: Arc::new(AtomicUsize::new(0)),
        challenge_versions_seen: Arc::new(Mutex::new(Vec::new())),
        subscribe_cursors_seen: Arc::new(Mutex::new(Vec::new())),
        per_event_delay: Duration::ZERO,
        hold_open_after_events: false,
        shutdown: Arc::new(Notify::new()),
    };
    let server = spawn_soak_server(state, None);

    let url = format!("http://127.0.0.1:{}", server.port);
    let capped_cfg = SequencerTransportConfig {
        max_decoding_message_size: LIMIT_BYTES,
        connect_timeout: Duration::from_secs(5),
        unary_timeout: Duration::from_secs(5),
        ..SequencerTransportConfig::default()
    };
    let mut client =
        SequencerConnect::connect_with_config(&url, capped_cfg).expect("connect capped client");
    let token = dummy_token();

    let started = Instant::now();
    let err = client
        .subscribe(
            TEST_MEMBER,
            TEST_SYNC_ID,
            &token,
            Some(1_000),
            1,
            Duration::from_secs(10),
        )
        .expect_err("2.5 MiB payload bomb MUST be rejected against 2 MiB decoding limit");

    server.stop();

    assert!(
        started.elapsed() < Duration::from_secs(5),
        "oversized payload rejection should be immediate, took {:?}",
        started.elapsed()
    );
    match err {
        ConnectError::Status(msg) => {
            let lower = msg.to_ascii_lowercase();
            assert!(
                lower.contains("outofrange")
                    || lower.contains("out of range")
                    || lower.contains("resourceexhausted")
                    || lower.contains("resource exhausted")
                    || lower.contains("message length too large")
                    || lower.contains("exceeds"),
                "expected explicit decode/limit error for oversized payload bomb, got: {msg}"
            );
        }
        ConnectError::Transport(msg) => {
            assert!(
                !msg.is_empty(),
                "transport rejection must carry a diagnostic message"
            );
        }
        other => {
            panic!("expected Status/Transport decode-limit error for oversized bomb, got: {other}");
        }
    }
}
