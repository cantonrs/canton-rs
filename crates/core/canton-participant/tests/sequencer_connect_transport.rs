//! Offline integration tests for `S-DEVNET-001` external sequencer transport readiness:
//! - Custom-CA TLS handshake + negative controls (untrusted CA, wrong SNI domain)
//! - Public-CA (`tls-webpki-roots`) config + negative control rejecting a self-signed local server
//! - Large protobuf message (> 4 MiB tonic default) decoding with raised limit + small-limit negative control
//! - Stream vs unary timeout separation (long-lived stream survives past short unary timeout; slow unary times out)
#![cfg(feature = "sequencer-grpc")]
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use canton_participant::sequencer_connect::{
    ConnectError, ReconnectPolicy, ResilientSubscribeRequest, SequencerConnect, SequencerTlsConfig,
    SequencerTransportConfig, Token, SUPPORTED_SEQUENCER_PROTOCOL_VERSIONS,
};
use canton_participant::sequencing_wire::{peek_delivered_timestamp, signed_sequenced_event};
use canton_participant::topology_wire::Ed25519Key;
use canton_proto::com::digitalasset::canton::connection::v30::{
    api_info_service_server::{ApiInfoService, ApiInfoServiceServer},
    GetApiInfoRequest, GetApiInfoResponse,
};
use canton_proto::com::digitalasset::canton::protocol::v32::SequencedEvent;
use canton_proto::com::digitalasset::canton::sequencer::api::v30::{
    sequencer_authentication,
    sequencer_authentication_service_server::{
        SequencerAuthenticationService, SequencerAuthenticationServiceServer,
    },
    sequencer_connect,
    sequencer_connect_service_server::{SequencerConnectService, SequencerConnectServiceServer},
    sequencer_service_server::{SequencerService, SequencerServiceServer},
    AcknowledgeSignedRequest, AcknowledgeSignedResponse, DownloadTopologyStateForInitHashRequest,
    DownloadTopologyStateForInitHashResponse, DownloadTopologyStateForInitRequest,
    DownloadTopologyStateForInitResponse, GetTimeRequest, GetTimeResponse,
    GetTrafficStateForMemberRequest, GetTrafficStateForMemberResponse, SendAsyncRequest,
    SendAsyncResponse, SubscriptionRequest, SubscriptionResponse,
};
use canton_proto::com::digitalasset::canton::topology::admin::v30::{
    topology_transactions, TopologyTransactions,
};
use tokio::sync::Notify;
use tokio_stream::wrappers::TcpListenerStream;
use tokio_stream::Stream;
use tonic::transport::{Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status};

/// Generates a CA and a leaf certificate for `DNS:localhost,IP:127.0.0.1` using `openssl`.
/// Returns `(ca_pem, leaf_cert_pem, leaf_key_pkcs8_pem)`.
fn generate_test_certs(label: &str) -> (String, String, String) {
    let dir = std::env::temp_dir().join(format!(
        "canton-rs-devnet-tls-{}-{label}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp cert dir");
    let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
    write(
        "ca.cnf",
        "[req]\ndistinguished_name = dn\nprompt = no\nx509_extensions = v3_ca\n\
         [dn]\nCN = canton-rs-devnet-test-ca\n\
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

#[derive(Clone, Default)]
struct MockBehavior {
    unary_delay: Duration,
    stream_delay: Duration,
    large_payload_bytes: usize,
}

#[derive(Clone)]
struct MockApiInfo;

#[tonic::async_trait]
impl ApiInfoService for MockApiInfo {
    async fn get_api_info(
        &self,
        _request: Request<GetApiInfoRequest>,
    ) -> Result<Response<GetApiInfoResponse>, Status> {
        Ok(Response::new(GetApiInfoResponse {
            name: "sequencer-public-api".to_string(),
        }))
    }
}

#[derive(Clone)]
struct MockConnect;

#[tonic::async_trait]
impl SequencerConnectService for MockConnect {
    async fn handshake(
        &self,
        _request: Request<sequencer_connect::HandshakeRequest>,
    ) -> Result<Response<sequencer_connect::HandshakeResponse>, Status> {
        Ok(Response::new(sequencer_connect::HandshakeResponse {
            server_protocol_version: 37,
            value: Some(sequencer_connect::handshake_response::Value::Success(
                sequencer_connect::handshake_response::Success {},
            )),
        }))
    }

    async fn get_synchronizer_id(
        &self,
        _request: Request<sequencer_connect::GetSynchronizerIdRequest>,
    ) -> Result<Response<sequencer_connect::GetSynchronizerIdResponse>, Status> {
        Ok(Response::new(
            sequencer_connect::GetSynchronizerIdResponse {
                physical_synchronizer_id: "devnet::1220test::37-0".to_string(),
                sequencer_uid: "SEQ::s1::1220test".to_string(),
            },
        ))
    }

    async fn get_synchronizer_parameters(
        &self,
        _request: Request<sequencer_connect::GetSynchronizerParametersRequest>,
    ) -> Result<Response<sequencer_connect::GetSynchronizerParametersResponse>, Status> {
        Err(Status::unimplemented("unused in transport test"))
    }

    async fn verify_active(
        &self,
        _request: Request<sequencer_connect::VerifyActiveRequest>,
    ) -> Result<Response<sequencer_connect::VerifyActiveResponse>, Status> {
        Ok(Response::new(sequencer_connect::VerifyActiveResponse {
            value: Some(sequencer_connect::verify_active_response::Value::Success(
                sequencer_connect::verify_active_response::Success { is_active: true },
            )),
        }))
    }

    async fn register_onboarding_topology_transactions(
        &self,
        _request: Request<sequencer_connect::RegisterOnboardingTopologyTransactionsRequest>,
    ) -> Result<Response<sequencer_connect::RegisterOnboardingTopologyTransactionsResponse>, Status>
    {
        Ok(Response::new(
            sequencer_connect::RegisterOnboardingTopologyTransactionsResponse {},
        ))
    }
}

#[derive(Clone)]
struct MockSequencer {
    behavior: MockBehavior,
}

type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

#[tonic::async_trait]
impl SequencerService for MockSequencer {
    async fn get_time(
        &self,
        _request: Request<GetTimeRequest>,
    ) -> Result<Response<GetTimeResponse>, Status> {
        if !self.behavior.unary_delay.is_zero() {
            tokio::time::sleep(self.behavior.unary_delay).await;
        }
        Ok(Response::new(GetTimeResponse {
            sequencing_timestamp: Some(1_700_000_000_000_000),
        }))
    }

    async fn get_traffic_state_for_member(
        &self,
        _request: Request<GetTrafficStateForMemberRequest>,
    ) -> Result<Response<GetTrafficStateForMemberResponse>, Status> {
        Err(Status::unimplemented("unused in transport test"))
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
        _request: Request<SubscriptionRequest>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        let delay = self.behavior.stream_delay;
        let payload_len = self.behavior.large_payload_bytes.max(16);
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        tokio::spawn(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let _ = tx
                .send(Ok(SubscriptionResponse {
                    signed_sequenced_event: vec![0xAB; payload_len],
                    trace_context: None,
                }))
                .await;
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
        let delay = self.behavior.stream_delay;
        let payload_len = self.behavior.large_payload_bytes.max(16);
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        tokio::spawn(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let _ = tx
                .send(Ok(DownloadTopologyStateForInitResponse {
                    topology_transactions: Some(TopologyTransactions {
                        items: vec![topology_transactions::Item {
                            transaction: vec![0xCD; payload_len],
                            ..Default::default()
                        }],
                    }),
                }))
                .await;
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }

    async fn download_topology_state_for_init_hash(
        &self,
        _request: Request<DownloadTopologyStateForInitHashRequest>,
    ) -> Result<Response<DownloadTopologyStateForInitHashResponse>, Status> {
        let payload_len = self.behavior.large_payload_bytes.max(32);
        Ok(Response::new(DownloadTopologyStateForInitHashResponse {
            topology_state_hash: vec![0x5A; payload_len],
        }))
    }
}

struct RunningServer {
    port: u16,
    shutdown: Arc<Notify>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.shutdown.notify_one();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn spawn_mock_server(behavior: MockBehavior, tls: Option<(String, String)>) -> RunningServer {
    let shutdown = Arc::new(Notify::new());
    let shutdown_task = Arc::clone(&shutdown);
    let (port_tx, port_rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            port_tx.send(port).unwrap();

            let mut builder = Server::builder();
            if let Some((cert_pem, key_pem)) = tls {
                builder = builder
                    .tls_config(
                        ServerTlsConfig::new().identity(Identity::from_pem(cert_pem, key_pem)),
                    )
                    .unwrap();
            }
            let max_msg = 64 * 1024 * 1024;
            let _ = builder
                .add_service(
                    ApiInfoServiceServer::new(MockApiInfo).max_encoding_message_size(max_msg),
                )
                .add_service(
                    SequencerConnectServiceServer::new(MockConnect)
                        .max_encoding_message_size(max_msg),
                )
                .add_service(
                    SequencerServiceServer::new(MockSequencer { behavior })
                        .max_encoding_message_size(max_msg),
                )
                .serve_with_incoming_shutdown(
                    TcpListenerStream::new(listener),
                    shutdown_task.notified(),
                )
                .await;
        });
    });
    let port = port_rx.recv().unwrap();
    RunningServer {
        port,
        shutdown,
        handle: Some(handle),
    }
}

fn dummy_token() -> Token {
    Token {
        token: vec![1, 2, 3, 4],
        expires_at_seconds: i64::MAX,
    }
}

#[test]
fn custom_ca_tls_succeeds_and_untrusted_ca_or_wrong_domain_fails() {
    let (ca_pem, cert_pem, key_pem) = generate_test_certs("custom-ca");
    let (other_ca_pem, _, _) = generate_test_certs("other-ca");
    let server = spawn_mock_server(MockBehavior::default(), Some((cert_pem, key_pem)));
    let url = format!("https://localhost:{}", server.port);

    // Positive control: trusted custom CA + matching SNI domain succeeds end-to-end.
    let mut client =
        SequencerConnect::connect_tls(&url, &ca_pem, "localhost").expect("custom-CA TLS connect");
    assert_eq!(
        client.api_name().expect("GetApiInfo"),
        "sequencer-public-api"
    );
    let sync = client.synchronizer_id().expect("GetSynchronizerId");
    assert_eq!(sync.physical_synchronizer_id, "devnet::1220test::37-0");

    // Negative control 1: untrusted CA must be rejected.
    let untrusted = SequencerConnect::connect_tls(&url, &other_ca_pem, "localhost");
    assert!(
        untrusted.is_err() || untrusted.unwrap().api_name().is_err(),
        "untrusted CA must fail TLS verification"
    );

    // Negative control 2: wrong SNI domain name must be rejected.
    let wrong_domain = SequencerConnect::connect_tls(&url, &ca_pem, "wrong.devnet.example");
    assert!(
        wrong_domain.is_err() || wrong_domain.unwrap().api_name().is_err(),
        "wrong SNI domain must fail TLS verification"
    );
}

#[test]
fn public_ca_tls_rejects_self_signed_local_server_without_bypass() {
    let (_ca_pem, cert_pem, key_pem) = generate_test_certs("public-ca-neg");
    let server = spawn_mock_server(MockBehavior::default(), Some((cert_pem, key_pem)));
    let url = format!("https://localhost:{}", server.port);

    // Explicit public-CA TLS rejects a self-signed certificate (proving real WebPKI verification).
    let public_res = SequencerConnect::connect_tls_public(&url);
    assert!(
        public_res.is_err() || public_res.unwrap().api_name().is_err(),
        "connect_tls_public must reject self-signed local cert"
    );

    // Auto-TLS via `connect("https://...")` also verifies against public roots and rejects self-signed cert.
    let auto_res = SequencerConnect::connect(&url);
    assert!(
        auto_res.is_err() || auto_res.unwrap().api_name().is_err(),
        "connect(https://...) auto-TLS must reject self-signed local cert"
    );
}

#[test]
fn large_protobuf_message_decodes_with_raised_limit_and_fails_when_small_limit_configured() {
    let payload_size = 5 * 1024 * 1024 + 512 * 1024; // 5.5 MiB (> 4 MiB tonic default)
    let server = spawn_mock_server(
        MockBehavior {
            large_payload_bytes: payload_size,
            ..MockBehavior::default()
        },
        None,
    );
    let url = format!("http://127.0.0.1:{}", server.port);
    let token = dummy_token();

    // Positive control: default 64 MiB limit decodes both >4 MiB unary and >4 MiB streaming payloads cleanly.
    let mut default_client = SequencerConnect::connect(&url).expect("connect default");
    let hash = default_client
        .download_topology_state_hash("PAR::p::1220", "devnet::1220test::37-0", &token)
        .expect("5.5 MiB unary response must decode under 64 MiB default");
    assert_eq!(hash.len(), payload_size);

    let events = default_client
        .subscribe(
            "PAR::p::1220",
            "devnet::1220test::37-0",
            &token,
            None,
            1,
            Duration::from_secs(5),
        )
        .expect("5.5 MiB stream event must decode under 64 MiB default");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].len(), payload_size);

    // Negative control: configuring a 1 MiB limit rejects the 5.5 MiB message cleanly.
    let small_cfg = SequencerTransportConfig {
        max_decoding_message_size: 1024 * 1024,
        ..SequencerTransportConfig::default()
    };
    let mut small_client =
        SequencerConnect::connect_with_config(&url, small_cfg).expect("connect small limit");
    let err = small_client
        .download_topology_state_hash("PAR::p::1220", "devnet::1220test::37-0", &token)
        .expect_err("5.5 MiB response must fail under 1 MiB limit");
    match err {
        ConnectError::Status(msg) => {
            assert!(
                msg.contains("OutOfRange")
                    || msg.contains("out of range")
                    || msg.contains("message length too large")
                    || msg.contains("exceeds"),
                "unexpected error message for oversized response: {msg}"
            );
        }
        other => panic!("expected gRPC Status error for oversized response, got: {other}"),
    }
}

#[test]
fn streaming_rpcs_survive_past_short_unary_timeout_while_slow_unary_times_out() {
    let server = spawn_mock_server(
        MockBehavior {
            unary_delay: Duration::from_millis(650),
            stream_delay: Duration::from_millis(650),
            large_payload_bytes: 64,
        },
        None,
    );
    let url = format!("http://127.0.0.1:{}", server.port);
    let token = dummy_token();

    let cfg = SequencerTransportConfig {
        unary_timeout: Duration::from_millis(250),
        http2_keep_alive_interval: Some(Duration::from_secs(5)),
        http2_keep_alive_timeout: Duration::from_secs(2),
        keep_alive_while_idle: true,
        tls: SequencerTlsConfig::Auto,
        ..SequencerTransportConfig::default()
    };
    let mut client =
        SequencerConnect::connect_with_config(&url, cfg).expect("connect with short unary timeout");

    // 1. Slow unary RPC (650 ms) must time out cleanly around the 250 ms unary_timeout.
    let unary_started = Instant::now();
    let unary_err = client
        .sequencer_time("PAR::p::1220", "devnet::1220test::37-0", Some(&token))
        .expect_err("slow unary RPC must time out");
    let unary_elapsed = unary_started.elapsed();
    assert!(
        unary_elapsed < Duration::from_millis(600),
        "unary RPC should time out near 250 ms, took {unary_elapsed:?}"
    );
    match unary_err {
        ConnectError::Status(msg) => {
            let lower = msg.to_ascii_lowercase();
            assert!(
                lower.contains("deadline")
                    || lower.contains("timeout")
                    || lower.contains("timed out"),
                "expected timeout/deadline status, got: {msg}"
            );
        }
        other => panic!("expected Status timeout/deadline error, got: {other}"),
    }

    // 2. Server-streaming `Subscribe` (yields after 650 ms > 250 ms unary timeout) must succeed!
    let events = client
        .subscribe(
            "PAR::p::1220",
            "devnet::1220test::37-0",
            &token,
            None,
            1,
            Duration::from_secs(3),
        )
        .expect("Subscribe stream must survive past unary_timeout");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].len(), 64);

    // 3. Server-streaming `DownloadTopologyStateForInit` (yields after 650 ms > 250 ms) must also succeed!
    let txs = client
        .download_topology_state("PAR::p::1220", "devnet::1220test::37-0", &token)
        .expect("DownloadTopologyStateForInit stream must survive past unary_timeout");
    assert_eq!(txs.len(), 1);
    assert_eq!(txs[0].1.len(), 64);
}

fn make_signed_event(ts: i64, prev: Option<i64>, seq_key: &Ed25519Key) -> Vec<u8> {
    let event = SequencedEvent {
        previous_timestamp: prev,
        timestamp: ts,
        physical_synchronizer_id: "devnet::1220test::37-0".to_string(),
        message_id: None,
        batch: None,
        deliver_error_reason: None,
        topology_timestamp: None,
        traffic_receipt: None,
    };
    signed_sequenced_event(&event, seq_key)
}

#[derive(Clone)]
struct ResilientMockState {
    events: Vec<(i64, Vec<u8>)>,
    valid_token: Arc<Mutex<Vec<u8>>>,
    next_token_on_auth: Arc<Mutex<Vec<u8>>>,
    challenge_versions_seen: Arc<Mutex<Vec<Vec<i32>>>>,
    subscribe_cursors_seen: Arc<Mutex<Vec<Option<i64>>>>,
    auth_count: Arc<AtomicUsize>,
    /// If set, the N-th subscribe call (0-indexed) delivers at most `limit` events and then yields `status`.
    fail_first_after: Option<(usize, Status)>,
    /// Optional shutdown trigger fired after injecting the first stream failure (simulates hard server kill).
    shutdown_after_fail: Option<Arc<Notify>>,
    /// If true, Subscribe hangs open without sending events (for cooperative cancel testing).
    hang_forever: bool,
    subscribe_calls: Arc<AtomicUsize>,
}

#[derive(Clone)]
struct ResilientMockAuth {
    state: ResilientMockState,
}

#[tonic::async_trait]
impl SequencerAuthenticationService for ResilientMockAuth {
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
            nonce: vec![0x42; 16],
            fingerprints: vec!["1220testauth".to_string()],
        }))
    }

    async fn authenticate(
        &self,
        _request: Request<sequencer_authentication::AuthenticateRequest>,
    ) -> Result<Response<sequencer_authentication::AuthenticateResponse>, Status> {
        self.state.auth_count.fetch_add(1, Ordering::SeqCst);
        let issued = self.state.next_token_on_auth.lock().unwrap().clone();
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
struct ResilientMockSeq {
    state: ResilientMockState,
}

#[tonic::async_trait]
impl SequencerService for ResilientMockSeq {
    async fn get_time(
        &self,
        _request: Request<GetTimeRequest>,
    ) -> Result<Response<GetTimeResponse>, Status> {
        Ok(Response::new(GetTimeResponse {
            sequencing_timestamp: Some(4000),
        }))
    }

    async fn get_traffic_state_for_member(
        &self,
        _request: Request<GetTrafficStateForMemberRequest>,
    ) -> Result<Response<GetTrafficStateForMemberResponse>, Status> {
        Err(Status::unimplemented("unused"))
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
        let provided_token = request
            .metadata()
            .get_bin("authtoken-bin")
            .and_then(|v| v.to_bytes().ok())
            .map(|b| b.to_vec())
            .unwrap_or_default();
        let expected_token = self.state.valid_token.lock().unwrap().clone();
        if provided_token != expected_token {
            return Err(Status::unauthenticated(
                "The request does not have valid authentication credentials",
            ));
        }

        let from = request.into_inner().timestamp;
        self.state.subscribe_cursors_seen.lock().unwrap().push(from);
        let call_idx = self.state.subscribe_calls.fetch_add(1, Ordering::SeqCst);

        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let state = self.state.clone();
        tokio::spawn(async move {
            if state.hang_forever {
                std::future::pending::<()>().await;
                return;
            }
            let matching: Vec<(i64, Vec<u8>)> = state
                .events
                .iter()
                .filter(|(ts, _)| from.is_none_or(|f| *ts >= f))
                .cloned()
                .collect();

            if call_idx == 0 {
                if let Some((limit, status)) = &state.fail_first_after {
                    for (_, bytes) in matching.into_iter().take(*limit) {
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
                    let _ = tx.send(Err(status.clone())).await;
                    if let Some(notify) = &state.shutdown_after_fail {
                        notify.notify_one();
                    }
                    return;
                }
            }

            for (_, bytes) in matching {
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
        Err(Status::unimplemented("unused"))
    }

    async fn download_topology_state_for_init_hash(
        &self,
        _request: Request<DownloadTopologyStateForInitHashRequest>,
    ) -> Result<Response<DownloadTopologyStateForInitHashResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
}

fn spawn_resilient_server_on_port(
    port: u16,
    state: ResilientMockState,
    tls: Option<(String, String)>,
    shutdown: Arc<Notify>,
) -> (u16, std::thread::JoinHandle<()>) {
    let (port_tx, port_rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
                .await
                .unwrap();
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
            let _ = builder
                .add_service(SequencerAuthenticationServiceServer::new(
                    ResilientMockAuth {
                        state: state.clone(),
                    },
                ))
                .add_service(SequencerServiceServer::new(ResilientMockSeq { state }))
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), shutdown.notified())
                .await;
        });
    });
    let bound = port_rx.recv().unwrap();
    (bound, handle)
}

#[test]
fn resilient_subscribe_recovers_from_mid_stream_server_restart_without_loss_or_duplicates() {
    let (ca_pem, cert_pem, key_pem) = generate_test_certs("resilient-restart");
    let seq_key = Ed25519Key::from_seed([11u8; 32]);
    let auth_key = Ed25519Key::from_seed([22u8; 32]);
    let events = vec![
        (1000, make_signed_event(1000, None, &seq_key)),
        (2000, make_signed_event(2000, Some(1000), &seq_key)),
        (3000, make_signed_event(3000, Some(2000), &seq_key)),
        (4000, make_signed_event(4000, Some(3000), &seq_key)),
    ];

    let shutdown_1 = Arc::new(Notify::new());
    let state_1 = ResilientMockState {
        events: events.clone(),
        valid_token: Arc::new(Mutex::new(vec![1, 1, 1])),
        next_token_on_auth: Arc::new(Mutex::new(vec![2, 2, 2])),
        challenge_versions_seen: Arc::new(Mutex::new(Vec::new())),
        subscribe_cursors_seen: Arc::new(Mutex::new(Vec::new())),
        auth_count: Arc::new(AtomicUsize::new(0)),
        fail_first_after: Some((2, Status::unknown("h2 protocol error: stream reset"))),
        shutdown_after_fail: Some(Arc::clone(&shutdown_1)),
        hang_forever: false,
        subscribe_calls: Arc::new(AtomicUsize::new(0)),
    };

    let (port, handle_1) = spawn_resilient_server_on_port(
        0,
        state_1,
        Some((cert_pem.clone(), key_pem.clone())),
        Arc::clone(&shutdown_1),
    );

    // Server 2 restarts on the exact same port after Server 1 exits, requiring a fresh token.
    let shutdown_2 = Arc::new(Notify::new());
    let shutdown_2_cleanup = Arc::clone(&shutdown_2);
    let state_2 = ResilientMockState {
        events,
        valid_token: Arc::new(Mutex::new(vec![9, 9, 9])), // rejects old token [1,1,1]
        next_token_on_auth: Arc::new(Mutex::new(vec![2, 2, 2])),
        challenge_versions_seen: Arc::new(Mutex::new(Vec::new())),
        subscribe_cursors_seen: Arc::new(Mutex::new(Vec::new())),
        auth_count: Arc::new(AtomicUsize::new(0)),
        fail_first_after: None,
        shutdown_after_fail: None,
        hang_forever: false,
        subscribe_calls: Arc::new(AtomicUsize::new(0)),
    };
    let state_2_check = state_2.clone();
    let restart_thread = std::thread::spawn(move || {
        handle_1.join().unwrap();
        // Brief outage window to prove backoff retries across TCP connection refused.
        std::thread::sleep(Duration::from_millis(80));
        let (_p, handle_2) =
            spawn_resilient_server_on_port(port, state_2, Some((cert_pem, key_pem)), shutdown_2);
        handle_2
    });

    let url = format!("https://localhost:{port}");
    let mut client =
        SequencerConnect::connect_tls(&url, &ca_pem, "localhost").expect("custom-CA TLS connect");
    let auth_seed = auth_key.seed();
    client.set_reauth(
        "PAR::p::1220",
        "devnet::1220test::37-0",
        Box::new(move |hash| Ed25519Key::from_seed(auth_seed).sign_bytes(hash)),
    );

    let initial_token = Token {
        token: vec![1, 1, 1],
        expires_at_seconds: i64::MAX,
    };
    let mut received_ts = Vec::new();
    let outcome = client
        .subscribe_resilient(
            ResilientSubscribeRequest {
                member: "PAR::p::1220",
                synchronizer_id: "devnet::1220test::37-0",
                token: &initial_token,
                after_micros: Some(1000),
                max_events: Some(4),
                wait: Some(Duration::from_secs(10)),
                policy: ReconnectPolicy {
                    max_retries: 6,
                    initial_backoff: Duration::from_millis(30),
                    max_backoff: Duration::from_millis(120),
                    jitter_percent: 0,
                },
                cancel: None,
            },
            |raw| {
                received_ts.push(peek_delivered_timestamp(&raw).expect("valid event ts"));
                true
            },
        )
        .expect("resilient subscribe must survive mid-stream server kill/restart");

    shutdown_2_cleanup.notify_one();
    let handle_2 = restart_thread.join().unwrap();
    handle_2.join().unwrap();

    assert_eq!(received_ts, vec![1000, 2000, 3000, 4000]);
    assert_eq!(outcome.events_delivered, 4);
    assert!(outcome.reconnects >= 1);
    assert_eq!(outcome.next_cursor, Some(4001));
    assert!(!outcome.cancelled);

    // Server 2 saw re-auth advertising PV [36, 37] and resumed strictly from cursor 2001.
    assert!(state_2_check.auth_count.load(Ordering::SeqCst) >= 1);
    assert_eq!(
        *state_2_check.challenge_versions_seen.lock().unwrap(),
        vec![SUPPORTED_SEQUENCER_PROTOCOL_VERSIONS.to_vec()]
    );
    assert_eq!(
        *state_2_check.subscribe_cursors_seen.lock().unwrap(),
        vec![Some(2001)]
    );
}

#[test]
fn resilient_subscribe_reauthenticates_on_mid_stream_token_expiry_and_resumes() {
    let seq_key = Ed25519Key::from_seed([33u8; 32]);
    let auth_key = Ed25519Key::from_seed([44u8; 32]);
    let events = vec![
        (1000, make_signed_event(1000, None, &seq_key)),
        (2000, make_signed_event(2000, Some(1000), &seq_key)),
        (3000, make_signed_event(3000, Some(2000), &seq_key)),
    ];

    let shutdown = Arc::new(Notify::new());
    let state = ResilientMockState {
        events,
        valid_token: Arc::new(Mutex::new(vec![10, 10])),
        next_token_on_auth: Arc::new(Mutex::new(vec![20, 20])),
        challenge_versions_seen: Arc::new(Mutex::new(Vec::new())),
        subscribe_cursors_seen: Arc::new(Mutex::new(Vec::new())),
        auth_count: Arc::new(AtomicUsize::new(0)),
        fail_first_after: Some((
            1,
            Status::unauthenticated("The request does not have valid authentication credentials"),
        )),
        shutdown_after_fail: None,
        hang_forever: false,
        subscribe_calls: Arc::new(AtomicUsize::new(0)),
    };
    let state_check = state.clone();
    let (port, handle) = spawn_resilient_server_on_port(0, state, None, Arc::clone(&shutdown));

    let url = format!("http://127.0.0.1:{port}");
    let mut client = SequencerConnect::connect(&url).expect("connect plaintext");
    let auth_seed = auth_key.seed();
    client.set_reauth(
        "PAR::p::1220",
        "devnet::1220test::37-0",
        Box::new(move |hash| Ed25519Key::from_seed(auth_seed).sign_bytes(hash)),
    );

    let expired_token = Token {
        token: vec![10, 10],
        expires_at_seconds: 1,
    };
    let mut received_ts = Vec::new();
    let outcome = client
        .subscribe_resilient(
            ResilientSubscribeRequest {
                member: "PAR::p::1220",
                synchronizer_id: "devnet::1220test::37-0",
                token: &expired_token,
                after_micros: Some(1000),
                max_events: Some(3),
                wait: Some(Duration::from_secs(5)),
                policy: ReconnectPolicy {
                    max_retries: 3,
                    initial_backoff: Duration::from_millis(15),
                    max_backoff: Duration::from_millis(60),
                    jitter_percent: 0,
                },
                cancel: None,
            },
            |raw| {
                received_ts.push(peek_delivered_timestamp(&raw).expect("valid event ts"));
                true
            },
        )
        .expect("resilient subscribe must re-auth and resume after mid-stream Unauthenticated");

    shutdown.notify_one();
    handle.join().unwrap();

    assert_eq!(received_ts, vec![1000, 2000, 3000]);
    assert_eq!(outcome.events_delivered, 3);
    assert_eq!(outcome.reconnects, 1);
    assert_eq!(outcome.next_cursor, Some(3001));
    assert_eq!(state_check.auth_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        *state_check.challenge_versions_seen.lock().unwrap(),
        vec![SUPPORTED_SEQUENCER_PROTOCOL_VERSIONS.to_vec()]
    );
    assert_eq!(
        *state_check.subscribe_cursors_seen.lock().unwrap(),
        vec![Some(1000), Some(1001)]
    );
}

#[test]
fn resilient_subscribe_fails_cleanly_when_permanent_outage_exhausts_max_retries() {
    let seq_key = Ed25519Key::from_seed([55u8; 32]);
    let events = vec![
        (1000, make_signed_event(1000, None, &seq_key)),
        (2000, make_signed_event(2000, Some(1000), &seq_key)),
    ];

    let shutdown = Arc::new(Notify::new());
    let state = ResilientMockState {
        events,
        valid_token: Arc::new(Mutex::new(vec![1, 2, 3, 4])),
        next_token_on_auth: Arc::new(Mutex::new(vec![1, 2, 3, 4])),
        challenge_versions_seen: Arc::new(Mutex::new(Vec::new())),
        subscribe_cursors_seen: Arc::new(Mutex::new(Vec::new())),
        auth_count: Arc::new(AtomicUsize::new(0)),
        fail_first_after: Some((1, Status::unavailable("sequencer permanently down"))),
        shutdown_after_fail: Some(Arc::clone(&shutdown)),
        hang_forever: false,
        subscribe_calls: Arc::new(AtomicUsize::new(0)),
    };
    let (port, handle) = spawn_resilient_server_on_port(0, state, None, Arc::clone(&shutdown));

    let url = format!("http://127.0.0.1:{port}");
    let mut client = SequencerConnect::connect(&url).expect("connect plaintext");
    let token = dummy_token();

    let mut received_ts = Vec::new();
    let started = Instant::now();
    let err = client
        .subscribe_resilient(
            ResilientSubscribeRequest {
                member: "PAR::p::1220",
                synchronizer_id: "devnet::1220test::37-0",
                token: &token,
                after_micros: Some(1000),
                max_events: Some(2),
                wait: Some(Duration::from_secs(10)),
                policy: ReconnectPolicy {
                    max_retries: 2,
                    initial_backoff: Duration::from_millis(20),
                    max_backoff: Duration::from_millis(50),
                    jitter_percent: 0,
                },
                cancel: None,
            },
            |raw| {
                received_ts.push(peek_delivered_timestamp(&raw).expect("valid event ts"));
                true
            },
        )
        .expect_err("permanent outage must fail after exhausting max_retries");

    handle.join().unwrap();
    assert_eq!(received_ts, vec![1000]);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "must fail promptly after max_retries without infinite loop, took {:?}",
        started.elapsed()
    );
    assert!(err.is_reconnectable(), "unexpected error class: {err}");
}

#[test]
fn resilient_subscribe_stops_cleanly_on_cancel_signal() {
    let shutdown = Arc::new(Notify::new());
    let state = ResilientMockState {
        events: Vec::new(),
        valid_token: Arc::new(Mutex::new(vec![1, 2, 3, 4])),
        next_token_on_auth: Arc::new(Mutex::new(vec![1, 2, 3, 4])),
        challenge_versions_seen: Arc::new(Mutex::new(Vec::new())),
        subscribe_cursors_seen: Arc::new(Mutex::new(Vec::new())),
        auth_count: Arc::new(AtomicUsize::new(0)),
        fail_first_after: None,
        shutdown_after_fail: None,
        hang_forever: true,
        subscribe_calls: Arc::new(AtomicUsize::new(0)),
    };
    let (port, handle) = spawn_resilient_server_on_port(0, state, None, Arc::clone(&shutdown));

    let url = format!("http://127.0.0.1:{port}");
    let mut client = SequencerConnect::connect(&url).expect("connect plaintext");
    let token = dummy_token();

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(80));
        cancel_trigger.store(true, Ordering::Release);
    });

    let started = Instant::now();
    let outcome = client
        .subscribe_resilient(
            ResilientSubscribeRequest {
                member: "PAR::p::1220",
                synchronizer_id: "devnet::1220test::37-0",
                token: &token,
                after_micros: None,
                max_events: None,
                wait: None,
                policy: ReconnectPolicy::default(),
                cancel: Some(cancel),
            },
            |_| true,
        )
        .expect("cancelled resilient subscribe must return Ok");

    shutdown.notify_one();
    handle.join().unwrap();

    assert!(outcome.cancelled);
    assert_eq!(outcome.events_delivered, 0);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "cancellation should exit promptly, took {:?}",
        started.elapsed()
    );
}
