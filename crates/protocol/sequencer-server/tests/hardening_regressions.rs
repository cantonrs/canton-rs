//! Regression and negative-control tests for M-007, RT-001, RT-002, and RT-004.
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use canton_participant::sequencing_wire as sw;
use canton_participant::topology_wire::Ed25519Key;
use canton_sequencer_server::onboarding::{Registered, Registry};
use canton_sequencer_server::sequencing::{
    wall_micros, Sequencer, DEFAULT_MAX_UNACKED_EVENTS_PER_MEMBER, MAX_SUBSCRIPTIONS_PER_MEMBER,
    MAX_SUB_BATCH,
};
use canton_sequencer_server::status_http::spawn_status_http_with_quiesce_token;
use canton_sequencer_server::synchronizer_state::TopologyStore;
use canton_sequencer_server::SynchronizerConfig;
use tokio_stream::StreamExt as _;

fn make_member(name: &str, seed: u8) -> (String, Ed25519Key, Registered) {
    let key = Ed25519Key::from_seed([seed; 32]);
    let id = format!("PAR::{name}::{}", key.fingerprint);
    let raw = canton_algo::member_signature::own_ed25519_key(&key.spki_der).unwrap();
    let registered = Registered {
        member: id.clone(),
        signing_keys: vec![raw.clone()],
        authentication_keys: vec![raw],
        encryption_keys: Vec::new(),
    };
    (id, key, registered)
}

fn memory_sequencer(members: Vec<Registered>) -> (SynchronizerConfig, Arc<Registry>, Sequencer) {
    let config = canton_sequencer_server::new_synchronizer("hardening", "hs1");
    let store = Arc::new(TopologyStore::initial(
        &config.name,
        &config.sequencer_name,
        "rm1",
        &config.keys,
    ));
    let registry = Arc::new(Registry::default());
    for reg in members {
        registry.insert(reg);
    }
    let sequencer = Sequencer::new(
        config.physical_synchronizer_id(),
        Arc::clone(&config.keys),
        Arc::clone(&registry),
        store,
    );
    (config, registry, sequencer)
}

fn time_proof(member: &str, key: &Ed25519Key, id: &str, max_seq: i64) -> Vec<u8> {
    let req = sw::submission_request_to_groups(member, id, &[], max_seq);
    sw::signed_submission_request(req, key)
}

fn send_http(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut out = String::new();
    stream.read_to_string(&mut out).unwrap();
    out
}

/// M-007: Default journal-less sequencer keeps in-memory events bounded <= 16 after 2,000 events + acks,
/// while preserving all unacknowledged events for an honest unacked member (negative control).
#[test]
fn m007_bounded_in_memory_events_with_ack_and_unacked_negative_control() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let (active_id, active_key, active_reg) = make_member("active", 31);
        let (unacked_id, unacked_key, unacked_reg) = make_member("unacked", 32);
        let (_config, _registry, sequencer) = memory_sequencer(vec![active_reg, unacked_reg]);
        let max_seq = wall_micros() + 300_000_000;

        // Honest unacked member sends 25 events and never acknowledges them yet.
        for i in 0..25 {
            let signed = time_proof(&unacked_id, &unacked_key, &format!("u-{i}"), max_seq);
            sequencer.submit(&unacked_id, &signed).unwrap();
        }
        assert_eq!(sequencer.member_event_count(&unacked_id), 25);

        // Active member produces 2,000 events and acknowledges periodically (no compact_every / no journal).
        for i in 0..2_000 {
            let signed = time_proof(&active_id, &active_key, &format!("a-{i}"), max_seq);
            sequencer.submit(&active_id, &signed).unwrap();
            if (i + 1) % 32 == 0 || i == 1_999 {
                let ts = sequencer.current_time().unwrap();
                let ack = sw::signed_acknowledge_request(&active_id, ts, &active_key);
                sequencer.acknowledge(&active_id, &ack).unwrap();
            }
        }
        assert!(
            sequencer.member_event_count(&active_id) <= 16,
            "active member log must stay bounded <= 16, got {}",
            sequencer.member_event_count(&active_id)
        );
        assert!(
            sequencer.member_event_capacity(&active_id) <= 64,
            "active member log capacity must stay bounded <= 64, got {}",
            sequencer.member_event_capacity(&active_id)
        );

        // Negative control: unacked member's 25 events were NEVER dropped and all 25 deliver on reconnect.
        assert_eq!(sequencer.member_event_count(&unacked_id), 25);
        let mut stream = sequencer.subscribe(unacked_id.clone(), Some(0));
        let mut received = Vec::with_capacity(25);
        for _ in 0..25 {
            let resp = tokio::time::timeout(Duration::from_secs(2), stream.next())
                .await
                .expect("unacked event must arrive")
                .unwrap()
                .unwrap();
            let delivered = sw::decode_delivered(&resp.signed_sequenced_event).unwrap();
            received.push(delivered.message_id.unwrap());
        }
        let expected: Vec<String> = (0..25).map(|i| format!("u-{i}")).collect();
        assert_eq!(received, expected);
    });
}

/// RT-001 part 1: Journal-less `compact_running()` forgets acknowledged events and shrinks Vec capacity.
#[test]
fn rt001_journal_less_compact_running_forgets_events_and_shrinks_capacity() {
    let (id, key, reg) = make_member("memonly", 41);
    let (_config, _registry, sequencer) = memory_sequencer(vec![reg]);
    let max_seq = wall_micros() + 300_000_000;

    for i in 0..2_000 {
        let signed = time_proof(&id, &key, &format!("j-{i}"), max_seq);
        sequencer.submit(&id, &signed).unwrap();
    }
    assert_eq!(sequencer.member_event_count(&id), 2_000);
    assert!(
        sequencer.member_event_capacity(&id) >= 2_000,
        "capacity grew during burst"
    );

    // Acknowledge the latest timestamp, then call compact_running() in journal-less mode.
    let ts = sequencer.current_time().unwrap();
    let ack = sw::signed_acknowledge_request(&id, ts, &key);
    sequencer.acknowledge(&id, &ack).unwrap();

    // Even if acknowledge() already triggered eager compaction, compact_running() in journal-less
    // mode must return Some((_, 0, 0)) rather than None, and keep count <= 16 & cap <= 64.
    let result = sequencer.compact_running();
    assert!(
        result.is_some(),
        "journal-less compact_running() must return Some, not None"
    );
    assert!(sequencer.member_event_count(&id) <= 16);
    assert!(
        sequencer.member_event_capacity(&id) <= 64,
        "Vec capacity must shrink after compaction, got {}",
        sequencer.member_event_capacity(&id)
    );

    // Also test explicit `compact_running()` forgetting uncompacted small batches (<= 16) in journal-less mode.
    for i in 0..10 {
        let signed = time_proof(&id, &key, &format!("small-{i}"), max_seq);
        sequencer.submit(&id, &signed).unwrap();
    }
    let ts2 = sequencer.current_time().unwrap();
    sequencer
        .acknowledge(&id, &sw::signed_acknowledge_request(&id, ts2, &key))
        .unwrap();
    let (forgotten, before, after) = sequencer
        .compact_running()
        .expect("journal-less compact_running returns Some");
    assert_eq!((before, after), (0, 0));
    assert!(
        forgotten >= 9,
        "journal-less compact_running must forget acknowledged events, got {forgotten}"
    );
    assert_eq!(sequencer.member_event_count(&id), 1);
}

/// RT-001 part 2: Stalled member flooding 10,000 time proofs without `AcknowledgeSigned` hits
/// `ABORTED` / `SEQUENCER_OVERLOADED` backpressure and never exceeds the in-memory ceiling.
#[test]
fn rt001_stalled_ack_flood_hits_overloaded_backpressure_and_recovers_after_ack() {
    let (stalled_id, stalled_key, stalled_reg) = make_member("stalled", 51);
    let (_config, _registry, sequencer) = memory_sequencer(vec![stalled_reg]);
    let max_seq = wall_micros() + 300_000_000;

    let mut accepted = 0usize;
    let mut overloaded = 0usize;
    for i in 0..10_000 {
        let signed = time_proof(&stalled_id, &stalled_key, &format!("flood-{i}"), max_seq);
        match sequencer.submit(&stalled_id, &signed) {
            Ok(()) => accepted += 1,
            Err(status) => {
                assert_eq!(status.code(), tonic::Code::Aborted, "{status}");
                assert!(
                    status.message().contains("SEQUENCER_OVERLOADED"),
                    "{status}"
                );
                overloaded += 1;
            }
        }
    }
    assert_eq!(accepted, DEFAULT_MAX_UNACKED_EVENTS_PER_MEMBER);
    assert_eq!(overloaded, 10_000 - DEFAULT_MAX_UNACKED_EVENTS_PER_MEMBER);
    assert_eq!(
        sequencer.member_event_count(&stalled_id),
        DEFAULT_MAX_UNACKED_EVENTS_PER_MEMBER
    );

    // Negative control / recovery: once the member acknowledges, compaction reclaims memory and submissions resume.
    let ts = sequencer.current_time().unwrap();
    sequencer
        .acknowledge(
            &stalled_id,
            &sw::signed_acknowledge_request(&stalled_id, ts, &stalled_key),
        )
        .unwrap();
    assert!(sequencer.member_event_count(&stalled_id) <= 16);
    let recovery = time_proof(&stalled_id, &stalled_key, "after-ack", max_seq);
    sequencer
        .submit(&stalled_id, &recovery)
        .expect("submissions must resume once backlog is acknowledged");
}

/// RT-002: Dropping 500 `Subscribe` streams cleans up all Tokio tasks without any new events;
/// concurrent subscriptions per member are capped at `MAX_SUBSCRIPTIONS_PER_MEMBER`;
/// chunked delivery drains > `MAX_SUB_BATCH` events without stalling.
#[test]
fn rt002_dropped_subscriptions_cleanup_tasks_and_enforce_concurrency_cap() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let (m1, m1_key, m1_reg) = make_member("sub1", 61);
        let (m2, _m2_key, m2_reg) = make_member("sub2", 62);
        let (_config, _registry, sequencer) = memory_sequencer(vec![m1_reg, m2_reg]);

        // 1. Create and immediately drop 500 subscriptions with NO new events: tasks must exit immediately.
        for _ in 0..500 {
            let stream = sequencer.subscribe(m1.clone(), Some(0));
            drop(stream);
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while sequencer.active_subscription_tasks() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            sequencer.active_subscription_tasks(),
            0,
            "dropped subscription streams must not leak Tokio tasks"
        );
        assert_eq!(sequencer.active_subscription_count(&m1), 0);

        // 2. Concurrent live subscription cap per member.
        let mut live = Vec::with_capacity(MAX_SUBSCRIPTIONS_PER_MEMBER);
        for _ in 0..MAX_SUBSCRIPTIONS_PER_MEMBER {
            live.push(
                sequencer
                    .try_subscribe_until(m1.clone(), Some(0), None)
                    .expect("within per-member concurrency limit"),
            );
        }
        let err = sequencer
            .try_subscribe_until(m1.clone(), Some(0), None)
            .expect_err("exceeding per-member subscription cap must fail");
        assert_eq!(err.code(), tonic::Code::ResourceExhausted);
        assert_eq!(
            sequencer.active_subscription_tasks(),
            MAX_SUBSCRIPTIONS_PER_MEMBER
        );

        // Negative control: another member is unaffected by m1 hitting its cap.
        let m2_stream = sequencer
            .try_subscribe_until(m2.clone(), Some(0), None)
            .expect("other member must not be blocked");
        drop(m2_stream);

        // Dropping one live stream frees a slot for m1.
        live.pop();
        let replacement = sequencer
            .try_subscribe_until(m1.clone(), Some(0), None)
            .expect("slot freed after drop");
        drop(replacement);
        drop(live);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while sequencer.active_subscription_tasks() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(sequencer.active_subscription_tasks(), 0);

        // 3. Chunked delivery drains > MAX_SUB_BATCH events completely without stalling.
        let total = MAX_SUB_BATCH * 2 + 22;
        let max_seq = wall_micros() + 300_000_000;
        for i in 0..total {
            let signed = time_proof(&m1, &m1_key, &format!("chunk-{i}"), max_seq);
            sequencer.submit(&m1, &signed).unwrap();
        }
        let mut stream = sequencer.subscribe(m1.clone(), Some(0));
        for i in 0..total {
            let resp = tokio::time::timeout(Duration::from_secs(3), stream.next())
                .await
                .expect("chunked delivery must not stall across batches")
                .unwrap()
                .unwrap();
            let delivered = sw::decode_delivered(&resp.signed_sequenced_event).unwrap();
            assert_eq!(
                delivered.message_id.as_deref(),
                Some(format!("chunk-{i}").as_str())
            );
        }
        drop(stream);
    });
}

/// RT-004: End-to-end TCP check of `GET /_quiesce/pause` -> `405` (unquiesced) and bearer token
/// enforcement (`401`/`403`/`200`) plus loopback supervisor `POST` compatibility.
#[test]
fn rt004_status_http_enforces_post_and_bearer_token_over_tcp() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let (config, _registry, sequencer) = memory_sequencer(vec![]);
        let stop = Arc::new(tokio::sync::Notify::new());
        let addr = spawn_status_http_with_quiesce_token(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            config,
            sequencer.clone(),
            None,
            0,
            Some(Arc::clone(&stop)),
            Some("test-quiesce-secret".to_string()),
        )
        .unwrap();

        // GET /_quiesce/pause -> 405 Method Not Allowed and sequencer stays unquiesced.
        let resp = send_http(addr, "GET /_quiesce/pause HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(resp.starts_with("HTTP/1.1 405 Method Not Allowed"), "{resp}");
        assert!(resp.contains("Allow: POST"), "{resp}");
        assert!(!sequencer.is_quiesced());

        // POST without token -> 401 Unauthorized and sequencer stays unquiesced.
        let resp = send_http(addr, "POST /_quiesce/pause HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(resp.starts_with("HTTP/1.1 401 Unauthorized"), "{resp}");
        assert!(!sequencer.is_quiesced());

        // POST with wrong token -> 403 Forbidden and sequencer stays unquiesced.
        let resp = send_http(
            addr,
            "POST /_quiesce/pause HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer wrong\r\n\r\n",
        );
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "{resp}");
        assert!(!sequencer.is_quiesced());

        // POST with valid token -> 200 OK and sequencer is quiesced.
        let resp = send_http(
            addr,
            "POST /_quiesce/pause HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer test-quiesce-secret\r\n\r\n",
        );
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(sequencer.is_quiesced());

        // POST /_quiesce/resume with valid token -> 200 OK and sequencer resumes.
        let resp = send_http(
            addr,
            "POST /_quiesce/resume HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer test-quiesce-secret\r\n\r\n",
        );
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(!sequencer.is_quiesced());

        // Read-only endpoints remain accessible via GET without token.
        let resp = send_http(addr, "GET /_quiesce HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        let resp = send_http(addr, "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");

        stop.notify_waiters();
    });
}

/// RT-035: A failing sequencer journal must NOT panic; it latches fail-closed, rejects subsequent
/// `SendAsync` submissions with `UNAVAILABLE`, and flips `/readyz` to `503 Service Unavailable`.
#[test]
fn rt035_faulted_journal_fails_closed_on_submit_and_readyz_without_panicking() {
    struct ToggleFailStore(std::sync::atomic::AtomicBool);
    impl canton_participant::state_store::StateStore for ToggleFailStore {
        fn read(&self, _key: &str) -> Result<Option<String>, String> {
            Ok(None)
        }
        fn write(&self, _key: &str, _text: &str) -> Result<(), String> {
            if self.0.load(std::sync::atomic::Ordering::SeqCst) {
                Err("injected I/O error".into())
            } else {
                Ok(())
            }
        }
        fn append(&self, _key: &str, _line: &str) -> Result<(), String> {
            if self.0.load(std::sync::atomic::Ordering::SeqCst) {
                Err("injected I/O error".into())
            } else {
                Ok(())
            }
        }
        fn create_new(&self, _key: &str, _text: &str) -> Result<bool, String> {
            Ok(true)
        }
        fn describe(&self) -> String {
            "toggle-fail".into()
        }
    }
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let (id, key, reg) = make_member("jfail", 71);
        let (config, _registry, sequencer) = memory_sequencer(vec![reg]);
        let store = Arc::new(ToggleFailStore(std::sync::atomic::AtomicBool::new(false)));
        let (journal, _) = canton_sequencer_server::persistence::Journal::open_in(
            Arc::clone(&store) as Arc<_>,
            None,
        )
        .unwrap();
        sequencer.attach(journal);

        let stop = Arc::new(tokio::sync::Notify::new());
        let addr = spawn_status_http_with_quiesce_token(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            config,
            sequencer.clone(),
            None,
            0,
            Some(Arc::clone(&stop)),
            None,
        )
        .unwrap();

        let max_seq = wall_micros() + 300_000_000;
        // Healthy write & readyz = 200 OK.
        sequencer
            .submit(&id, &time_proof(&id, &key, "ok-1", max_seq))
            .unwrap();
        let ready = send_http(addr, "GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(ready.starts_with("HTTP/1.1 200 OK"), "{ready}");

        // Inject storage fault: submit must NOT panic; journal latches fail-closed.
        store.0.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = sequencer.submit(&id, &time_proof(&id, &key, "trip", max_seq));
        assert!(sequencer.journal_fault().is_some());

        // Subsequent submissions fail closed with UNAVAILABLE, /readyz returns 503, /livez stays 200.
        let err = sequencer
            .submit(&id, &time_proof(&id, &key, "blocked", max_seq))
            .expect_err("faulted journal must reject new submissions");
        assert_eq!(err.code(), tonic::Code::Unavailable);
        let ready = send_http(addr, "GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(
            ready.starts_with("HTTP/1.1 503 Service Unavailable"),
            "{ready}"
        );
        let live = send_http(addr, "GET /livez HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(live.starts_with("HTTP/1.1 200 OK"), "{live}");

        stop.notify_waiters();
    });
}
