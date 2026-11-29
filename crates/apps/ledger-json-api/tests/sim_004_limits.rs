//! S-SIM-004: Synchronizer limit pre-check engine (`sim_limits`) and dynamic `max_request_size`
//! send/receive enforcement tests (`L-01..L-05`, `L-A1..L-A4`, adversarial edge cases).
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::BTreeMap;
use std::time::Duration;

use canton_participant::sequencer_connect::{AuthKey, ConnectError, SequencerConnect, Token};
use canton_participant::sequencing_wire::{self as sw, SubmissionSizeError};
use canton_participant::topology_wire::{self as tw, ParticipantIdentity, ALL_MEMBERS};
use canton_proto::com::digitalasset::canton::protocol::v30::{
    DynamicSynchronizerParameters, TrafficControlParameters,
};
use ledger_json_api::http::HttpRequest;
use ledger_json_api::service::ExecutionService;
use ledger_json_api::sim_limits::{
    batch_envelopes_observed_bytes, compute_base_at_integer, envelope_decompressed_len,
    evaluate_limits, first_warning_line, has_exceeded_limit, LimitEvaluationInput, LimitVerdict,
    TrafficBalanceSnapshot, DEFAULT_MAX_REQUEST_SIZE,
};
use ledger_json_api::v2_traffic;
use sha2::{Digest, Sha256};

fn start_sequencer() -> (String, canton_sequencer_server::SynchronizerConfig) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let config = canton_sequencer_server::new_synchronizer_with_groups("sim4sync", "s4", 1);
    let served = config.clone();
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(canton_sequencer_server::serve(address, served))
            .unwrap();
    });
    for _ in 0..50 {
        if std::net::TcpStream::connect(address).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    (format!("http://{address}"), config)
}

fn join_member(
    url: &str,
    config: &canton_sequencer_server::SynchronizerConfig,
    name: &str,
) -> (ParticipantIdentity, SequencerConnect, Token) {
    let physical = config.physical_synchronizer_id();
    let identity = ParticipantIdentity::generate(name);
    let mut client = SequencerConnect::connect(url).unwrap();
    client
        .register_onboarding(
            &identity.member(),
            &physical,
            identity.onboarding_transactions(&format!(
                "{}::{}",
                config.name, config.namespace_fingerprint
            )),
        )
        .unwrap();
    let challenge = client.challenge(&identity.member(), &[37]).unwrap();
    let signature = identity
        .sequencer_auth_key
        .sign_bytes(&AuthKey::challenge_hash(&challenge.nonce, &physical).unwrap());
    let token = client
        .authenticate(&identity.member(), &challenge.nonce, signature)
        .unwrap();
    // Let onboarding settle past the topology change delay.
    std::thread::sleep(Duration::from_millis(650));
    (identity, client, token)
}

fn far_future_micros() -> i64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    (secs + 3_600) * 1_000_000
}

fn parameters_broadcast(
    config: &canton_sequencer_server::SynchronizerConfig,
    serial: u32,
    edit: impl FnOnce(&mut DynamicSynchronizerParameters),
) -> Vec<u8> {
    use canton_proto::com::digitalasset::canton::protocol::v30::SignedTopologyTransaction;
    use canton_proto::com::digitalasset::canton::protocol::v31::TopologyTransaction;
    use prost::Message;

    let mut params = tw::default_dynamic_parameters();
    edit(&mut params);
    let sync_uid = format!("{}::{}", config.name, config.namespace_fingerprint);
    let first = tw::synchronizer_parameters_state(&sync_uid, params);
    let (data, version) = tw::unversioned(&first).unwrap();
    let mut tx = TopologyTransaction::decode(data.as_slice()).unwrap();
    tx.serial = serial;
    let bytes = tw::versioned(tx.encode_to_vec(), version);
    let signatures = vec![
        config.keys.namespace.sign_transaction(&bytes),
        config.keys.mediator_namespace.sign_transaction(&bytes),
    ];
    let signed = SignedTopologyTransaction {
        transaction: bytes,
        signatures,
        proposal: false,
        multi_transaction_signatures: Vec::new(),
    };
    tw::topology_broadcast(&config.physical_synchronizer_id(), &[signed])
}

fn high_entropy_bytes(seed: &str, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter = 0u32;
    while out.len() < len {
        out.extend(Sha256::digest(format!("{seed}/{counter}").as_bytes()));
        counter += 1;
    }
    out.truncate(len);
    out
}

fn send_signed(
    identity: &ParticipantIdentity,
    client: &mut SequencerConnect,
    physical: &str,
    token: &Token,
    signed: Vec<u8>,
) -> Result<(), String> {
    match client.send_async(&identity.member(), physical, token, signed) {
        Ok(()) => Ok(()),
        Err(ConnectError::Status(s)) => Err(s),
        Err(other) => panic!("unexpected transport error: {other}"),
    }
}

/// L-01: Default limit (10 MiB), small request => L1 == "ok" and real submission succeeds.
#[test]
fn l01_default_limit_small_request_ok_and_real_submission_succeeds() {
    let (url, config) = start_sequencer();
    let physical = config.physical_synchronizer_id();
    let (identity, mut client, token) = join_member(&url, &config, "sim4-l01");
    let me = identity.member();

    let envelopes = vec![(vec![me.clone()], b"small-create-payload".to_vec())];
    let observed = sw::envelopes_decompressed_bytes(&envelopes);
    assert_eq!(
        observed,
        batch_envelopes_observed_bytes(&[b"small-create-payload".len()])
    );

    let entries = evaluate_limits(&LimitEvaluationInput {
        max_request_size: None,
        observed_request_bytes: observed,
        enforce_rate_limiting: false,
        cost_total: 0,
        traffic_balance: TrafficBalanceSnapshot::default(),
    });
    assert_eq!(entries[0].id, "L1");
    assert_eq!(entries[0].limit, DEFAULT_MAX_REQUEST_SIZE);
    assert_eq!(entries[0].observed, observed);
    assert_eq!(entries[0].verdict, LimitVerdict::Ok);
    assert!(!has_exceeded_limit(&entries));
    assert_eq!(first_warning_line(&entries), None);

    let signed = sw::signed_submission_request(
        sw::submission_request_to_groups(&me, "l01-small", &envelopes, far_future_micros()),
        &identity.signing_key,
    );
    assert_eq!(
        sw::check_submission_request_size(&signed, DEFAULT_MAX_REQUEST_SIZE as usize),
        Ok(observed)
    );
    send_signed(&identity, &mut client, &physical, &token, signed)
        .expect("L-01 real submission under default limit must succeed");
}

/// L-02 / L-A1: Lowered dynamic `max_request_size` + large text / high-entropy payloads =>
/// L1 == "exceeds" AND both participant send-side check and real sequencer reject with
/// Canton 3.7.2 `SEQUENCER_SUBMISSION_REQUEST_MALFORMED`, falsifying hardcoded 10 MiB and compressed-size cheats.
#[test]
fn l02_lowered_dynamic_max_request_size_rejects_compressible_and_high_entropy_payloads() {
    let (url, config) = start_sequencer();
    let physical = config.physical_synchronizer_id();
    let (identity, mut client, token) = join_member(&url, &config, "sim4-l02");
    let me = identity.member();

    // Lower dynamic max_request_size to 1000 bytes via topology broadcast (serial 2).
    let lowered: u32 = 1_000;
    let broadcast = parameters_broadcast(&config, 2, |p| p.max_request_size = lowered);
    let topo_req = sw::signed_submission_request(
        sw::submission_request_to_groups(
            &me,
            "l02-lower-limit",
            &[(vec![ALL_MEMBERS.to_string()], broadcast)],
            far_future_micros(),
        ),
        &identity.signing_key,
    );
    send_signed(&identity, &mut client, &physical, &token, topo_req)
        .expect("parameters broadcast succeeds");
    std::thread::sleep(Duration::from_millis(650));

    // Test BOTH highly compressible repetitive text ("A".repeat(4000) compresses to ~30 wire bytes!)
    // AND high-entropy bytes (4000 bytes). Both are << 10 MiB so a hardcoded 10 MiB limit would miss them.
    let cases: [(&str, Vec<u8>); 2] = [
        ("compressible", vec![b'A'; 4_000]),
        ("high-entropy", high_entropy_bytes("l02-entropy", 4_000)),
    ];
    for (label, payload) in cases {
        let envelopes = vec![(vec![me.clone()], payload)];
        let observed = sw::envelopes_decompressed_bytes(&envelopes);
        assert!(observed > u64::from(lowered));
        assert!(observed < DEFAULT_MAX_REQUEST_SIZE);

        let entries = evaluate_limits(&LimitEvaluationInput {
            max_request_size: Some(u64::from(lowered)),
            observed_request_bytes: observed,
            enforce_rate_limiting: false,
            cost_total: 0,
            traffic_balance: TrafficBalanceSnapshot::default(),
        });
        assert_eq!(entries[0].verdict, LimitVerdict::Exceeds, "{label}");
        assert!(has_exceeded_limit(&entries), "{label}");
        let warn = first_warning_line(&entries).expect("warning banner present");
        assert!(warn.contains("L1") && warn.contains("1000"), "{warn}");

        let msg_id = format!("l02-{label}");
        let signed = sw::signed_submission_request(
            sw::submission_request_to_groups(&me, &msg_id, &envelopes, far_future_micros()),
            &identity.signing_key,
        );
        // Compressible payload is tiny on the wire (< 1000 bytes), proving decompression size is checked.
        if label == "compressible" {
            assert!(
                signed.len() < lowered as usize,
                "expected compressed wire request < 1000 bytes, got {}",
                signed.len()
            );
        }

        // Participant send-side enforcement rejects with matching Canton malformed text.
        let send_err = sw::check_submission_request_size(&signed, lowered as usize)
            .expect_err("participant send-side must reject oversized request");
        assert_eq!(
            send_err,
            SubmissionSizeError::EnvelopesTooLarge {
                id: msg_id.clone(),
                sender: me.clone(),
                limit: lowered as usize,
            }
        );
        let expected_reason = format!(
            "Batch contains envelope with max bytes exceeded. The limit is {lowered} bytes."
        );
        assert!(
            send_err
                .format_canton_malformed()
                .contains("SEQUENCER_SUBMISSION_REQUEST_MALFORMED(5,0)")
                && send_err
                    .format_canton_malformed()
                    .contains(&expected_reason),
            "{}",
            send_err.format_canton_malformed()
        );

        // Real sequencer rejects with the exact same Canton 3.7.2 status code & message.
        let seq_err = send_signed(&identity, &mut client, &physical, &token, signed)
            .expect_err("sequencer must reject oversized request");
        assert!(
            seq_err.contains("SEQUENCER_SUBMISSION_REQUEST_MALFORMED(5,0)")
                && seq_err.contains(&expected_reason),
            "{label}: unexpected sequencer error: {seq_err}"
        );
    }
}

/// L-03 / L-A2: Exact boundary `observed == limit` => "ok" & accepted,
/// `observed == limit + 1` => "exceeds" & rejected — for BOTH single-envelope and multi-envelope cumulative batches,
/// across evaluator, participant send/receive wire checks, and real sequencer.
#[test]
fn l03_exact_boundary_single_and_multi_envelope_n_ok_and_n_plus_1_exceeds() {
    let (url, config) = start_sequencer();
    let physical = config.physical_synchronizer_id();
    let (identity, mut client, token) = join_member(&url, &config, "sim4-l03");
    let me = identity.member();

    let limit: u32 = 1_000;
    let broadcast = parameters_broadcast(&config, 2, |p| p.max_request_size = limit);
    let topo_req = sw::signed_submission_request(
        sw::submission_request_to_groups(
            &me,
            "l03-set-1000",
            &[(vec![ALL_MEMBERS.to_string()], broadcast)],
            far_future_micros(),
        ),
        &identity.signing_key,
    );
    send_signed(&identity, &mut client, &physical, &token, topo_req).unwrap();
    std::thread::sleep(Duration::from_millis(650));

    // Single envelope: 997 bytes of content -> 1 (tag) + 2 (varint for 997) + 997 = 1000 exact bytes.
    assert_eq!(envelope_decompressed_len(997), 1_000);
    assert_eq!(envelope_decompressed_len(998), 1_001);

    // Multi-envelope cumulative: two envelopes of 497 bytes content -> 500 + 500 = 1000 exact bytes;
    // 497 + 498 -> 500 + 501 = 1001 bytes.
    assert_eq!(batch_envelopes_observed_bytes(&[497, 497]), 1_000);
    assert_eq!(batch_envelopes_observed_bytes(&[497, 498]), 1_001);

    let scenarios = [
        (
            "single-exact-1000",
            vec![(vec![me.clone()], vec![b'X'; 997])],
            true,
        ),
        (
            "single-over-1001",
            vec![(vec![me.clone()], vec![b'X'; 998])],
            false,
        ),
        (
            "multi-exact-1000",
            vec![
                (vec![me.clone()], vec![b'Y'; 497]),
                (vec![me.clone()], vec![b'Z'; 497]),
            ],
            true,
        ),
        (
            "multi-over-1001",
            vec![
                (vec![me.clone()], vec![b'Y'; 497]),
                (vec![me.clone()], vec![b'Z'; 498]),
            ],
            false,
        ),
    ];

    for (label, envelopes, expect_ok) in scenarios {
        let observed = sw::envelopes_decompressed_bytes(&envelopes);
        let expected_observed = if expect_ok { 1_000 } else { 1_001 };
        assert_eq!(observed, expected_observed, "{label}");

        // 1) sim_limits evaluator
        let entries = evaluate_limits(&LimitEvaluationInput {
            max_request_size: Some(u64::from(limit)),
            observed_request_bytes: observed,
            enforce_rate_limiting: false,
            cost_total: 0,
            traffic_balance: TrafficBalanceSnapshot::default(),
        });
        assert_eq!(
            entries[0].verdict,
            if expect_ok {
                LimitVerdict::Ok
            } else {
                LimitVerdict::Exceeds
            },
            "evaluator mismatch for {label}"
        );

        // 2) participant send-side check
        let signed = sw::signed_submission_request(
            sw::submission_request_to_groups(&me, label, &envelopes, far_future_micros()),
            &identity.signing_key,
        );
        let send_check = sw::check_submission_request_size(&signed, limit as usize);
        if expect_ok {
            assert_eq!(send_check, Ok(1_000), "send check should pass for {label}");
        } else {
            assert!(
                matches!(
                    send_check,
                    Err(SubmissionSizeError::EnvelopesTooLarge { limit: 1_000, .. })
                ),
                "send check should fail for {label}: {send_check:?}"
            );
        }

        // 3) participant receive-side decode_delivered_within
        let delivered = canton_proto::com::digitalasset::canton::protocol::v32::SequencedEvent {
            timestamp: 123,
            physical_synchronizer_id: physical.clone(),
            batch: Some(sw::compressed_batch_to_groups(&envelopes)),
            ..Default::default()
        };
        let raw_event = sw::signed_sequenced_event(&delivered, &identity.signing_key);
        assert_eq!(
            sw::decode_delivered_within(&raw_event, limit as usize).is_some(),
            expect_ok,
            "receive check mismatch for {label}"
        );

        // 4) real sequencer send_async
        let seq_res = send_signed(&identity, &mut client, &physical, &token, signed);
        if expect_ok {
            seq_res.unwrap_or_else(|e| panic!("sequencer should accept {label}, got: {e}"));
        } else {
            let err = seq_res.expect_err("sequencer must reject N+1");
            assert!(
                err.contains("SEQUENCER_SUBMISSION_REQUEST_MALFORMED(5,0)")
                    && err.contains("The limit is 1000 bytes."),
                "{label}: {err}"
            );
        }
    }
}

/// L-04 / L-A3: `enforce_rate_limiting == true`, purchased == 0, base traffic insufficient =>
/// L2 == "exceeds" AND real sequencer rejects with `SEQUENCER_NOT_ENOUGH_TRAFFIC_CREDIT`.
#[test]
fn l04_enforce_rate_limiting_true_insufficient_traffic_exceeds_and_sequencer_rejects() {
    let (url, config) = start_sequencer();
    let physical = config.physical_synchronizer_id();
    let (identity, mut client, token) = join_member(&url, &config, "sim4-l04");
    let me = identity.member();

    // Turn on traffic control with 1000 bytes base over 10 minutes, scaling 200, base_event_cost 7, enforce = true.
    let broadcast = parameters_broadcast(&config, 2, |p| {
        let mut accum = p.confirmation_response_timeout.unwrap();
        accum.seconds = 600;
        accum.nanos = 0;
        let mut window = accum;
        window.seconds = 120;
        p.traffic_control = Some(TrafficControlParameters {
            max_base_traffic_amount: 1_000,
            max_base_traffic_accumulation_duration: Some(accum),
            read_vs_write_scaling_factor: 200,
            set_balance_request_submission_window_size: Some(window),
            enforce_rate_limiting: true,
            base_event_cost: Some(7),
            free_confirmation_responses: false,
        });
    });
    let topo_req = sw::signed_submission_request(
        sw::submission_request_to_groups(
            &me,
            "l04-traffic-on",
            &[(vec![ALL_MEMBERS.to_string()], broadcast)],
            far_future_micros(),
        ),
        &identity.signing_key,
    );
    send_signed(&identity, &mut client, &physical, &token, topo_req).unwrap();
    std::thread::sleep(Duration::from_millis(650));

    // Spend most of base traffic with a 900-byte envelope: cost = 900 + (900 * 1 * 200 / 10000) + 7 = 925.
    let first_cost = canton_algo::traffic_cost::event_cost(200, 7, &[(900, 1)]);
    assert_eq!(first_cost, 925);
    let drain_req = sw::signed_submission_request(
        sw::submission_request_costed(
            &me,
            "l04-drain",
            &[(me.clone(), vec![b'd'; 900])],
            far_future_micros(),
            Some(first_cost as i64),
        ),
        &identity.signing_key,
    );
    send_signed(&identity, &mut client, &physical, &token, drain_req)
        .expect("initial drain within 1000 base succeeds");

    // Query real participant traffic state from sequencer.
    let now_micros = client
        .sequencer_time(&me, &physical, Some(&token))
        .unwrap()
        .unwrap_or(0);
    let (extra_purchased, extra_consumed, base_remainder, _last_cost, state_ts, _serial) = client
        .traffic_state(&me, &physical, &token, &me, now_micros)
        .unwrap();
    assert_eq!(extra_purchased, 0);
    assert_eq!(extra_consumed, 0);
    assert!(
        base_remainder < 200,
        "expected depleted base remainder, got {base_remainder}"
    );

    let snapshot = TrafficBalanceSnapshot::from_traffic_state_at(
        base_remainder,
        extra_purchased,
        extra_consumed,
        state_ts,
        now_micros,
        1_000,
        600_000_000,
    );
    let available = snapshot.available();

    // Next submission: 500 bytes => cost = 500 + 10 + 7 = 517 > available (~75).
    let next_cost = canton_algo::traffic_cost::event_cost(200, 7, &[(500, 1)]);
    assert_eq!(next_cost, 517);
    assert!(next_cost > available);

    let entries = evaluate_limits(&LimitEvaluationInput {
        max_request_size: None,
        observed_request_bytes: envelope_decompressed_len(500),
        enforce_rate_limiting: true,
        cost_total: next_cost,
        traffic_balance: snapshot,
    });
    assert_eq!(entries[0].verdict, LimitVerdict::Ok);
    assert_eq!(entries[1].id, "L2");
    assert_eq!(entries[1].limit, available);
    assert_eq!(entries[1].observed, next_cost);
    assert_eq!(entries[1].verdict, LimitVerdict::Exceeds);
    assert!(has_exceeded_limit(&entries));
    let warn = first_warning_line(&entries).expect("L2 warning present");
    assert!(warn.contains("L2"), "{warn}");

    // Real sequencer rejects the same submission with SEQUENCER_NOT_ENOUGH_TRAFFIC_CREDIT.
    let over_req = sw::signed_submission_request(
        sw::submission_request_costed(
            &me,
            "l04-over-traffic",
            &[(me.clone(), vec![b'o'; 500])],
            far_future_micros(),
            Some(next_cost as i64),
        ),
        &identity.signing_key,
    );
    let err = send_signed(&identity, &mut client, &physical, &token, over_req)
        .expect_err("sequencer must reject insufficient traffic");
    assert!(
        err.contains("SEQUENCER_NOT_ENOUGH_TRAFFIC_CREDIT(9,0)")
            && err.contains("AboveTrafficLimit"),
        "unexpected sequencer traffic error: {err}"
    );
}

/// L-05: `enforce_rate_limiting == false` => L2 is strictly `"not-enforced"` (never `"ok"` or `"exceeds"`),
/// even when `cost > available` or `available == 0`, AND real sequencer accepts the submission.
#[test]
fn l05_enforce_rate_limiting_false_is_strictly_not_enforced_and_sequencer_accepts() {
    let (url, config) = start_sequencer();
    let physical = config.physical_synchronizer_id();
    let (identity, mut client, token) = join_member(&url, &config, "sim4-l05");
    let me = identity.member();

    // Configure traffic control with tiny max_base (10 bytes) but enforce_rate_limiting = false.
    let broadcast = parameters_broadcast(&config, 2, |p| {
        let mut accum = p.confirmation_response_timeout.unwrap();
        accum.seconds = 600;
        accum.nanos = 0;
        let mut window = accum;
        window.seconds = 120;
        p.traffic_control = Some(TrafficControlParameters {
            max_base_traffic_amount: 10,
            max_base_traffic_accumulation_duration: Some(accum),
            read_vs_write_scaling_factor: 200,
            set_balance_request_submission_window_size: Some(window),
            enforce_rate_limiting: false,
            base_event_cost: Some(7),
            free_confirmation_responses: false,
        });
    });
    let topo_req = sw::signed_submission_request(
        sw::submission_request_to_groups(
            &me,
            "l05-enforce-off",
            &[(vec![ALL_MEMBERS.to_string()], broadcast)],
            far_future_micros(),
        ),
        &identity.signing_key,
    );
    send_signed(&identity, &mut client, &physical, &token, topo_req).unwrap();
    std::thread::sleep(Duration::from_millis(650));

    // Evaluate across (available == 0, cost > 0), (available == 10, cost == u64::MAX), and (available == 100, cost == 0):
    // every single case MUST return LimitVerdict::NotEnforced and never flip has_exceeded_limit.
    for (avail, cost) in [(0u64, 5_000u64), (10, u64::MAX), (100, 0)] {
        let entries = evaluate_limits(&LimitEvaluationInput {
            max_request_size: None,
            observed_request_bytes: 500,
            enforce_rate_limiting: false,
            cost_total: cost,
            traffic_balance: TrafficBalanceSnapshot {
                base_available: avail,
                extra_purchased: 0,
                extra_consumed: 0,
            },
        });
        assert_eq!(entries[1].id, "L2");
        assert_eq!(entries[1].verdict, LimitVerdict::NotEnforced);
        assert_eq!(entries[1].verdict.as_str(), "not-enforced");
        assert!(!has_exceeded_limit(&entries));
        assert_eq!(first_warning_line(&entries), None);
    }

    // Real sequencer accepts a 2000-byte submission even though max_base is 10 because enforce_rate_limiting == false.
    let big_req = sw::signed_submission_request(
        sw::submission_request_to_groups(
            &me,
            "l05-unenforced-submit",
            &[(vec![me.clone()], vec![b'u'; 2_000])],
            far_future_micros(),
        ),
        &identity.signing_key,
    );
    send_signed(&identity, &mut client, &physical, &token, big_req)
        .expect("sequencer must accept submission when enforce_rate_limiting is false");
}

/// Adversarial edge cases: `limit == 0`, `observed == 0`, `observed == u64::MAX`,
/// extra traffic underflow (`spent > purchased`), `base + purchased` overflow (`u64::MAX`),
/// integer refill boundaries, JSON deterministic key ordering, and `v2_traffic` read-only helper.
#[test]
fn adversarial_edge_cases_and_v2_traffic_helper() {
    // 1) limit == 0, observed == 0 => ok; limit == 0, observed == 1 => exceeds
    let zero_ok = evaluate_limits(&LimitEvaluationInput {
        max_request_size: Some(0),
        observed_request_bytes: 0,
        enforce_rate_limiting: true,
        cost_total: 0,
        traffic_balance: TrafficBalanceSnapshot {
            base_available: 0,
            extra_purchased: 0,
            extra_consumed: 0,
        },
    });
    assert_eq!(zero_ok[0].verdict, LimitVerdict::Ok);
    assert_eq!(zero_ok[1].verdict, LimitVerdict::Ok);

    let zero_over = evaluate_limits(&LimitEvaluationInput {
        max_request_size: Some(0),
        observed_request_bytes: 1,
        enforce_rate_limiting: true,
        cost_total: 1,
        traffic_balance: TrafficBalanceSnapshot {
            base_available: 0,
            extra_purchased: 50,
            extra_consumed: 100, // underflow saturates to 0
        },
    });
    assert_eq!(zero_over[0].verdict, LimitVerdict::Exceeds);
    assert_eq!(zero_over[1].limit, 0);
    assert_eq!(zero_over[1].verdict, LimitVerdict::Exceeds);

    // 2) Underflow in extra does NOT eat into base_available
    let underflow_preserves_base = TrafficBalanceSnapshot {
        base_available: 420,
        extra_purchased: 10,
        extra_consumed: u64::MAX,
    };
    assert_eq!(underflow_preserves_base.available(), 420);

    // 3) Overflow in base + purchased saturates to u64::MAX without panic
    let saturated = TrafficBalanceSnapshot {
        base_available: u64::MAX - 5,
        extra_purchased: 100,
        extra_consumed: 0,
    };
    assert_eq!(saturated.available(), u64::MAX);

    // 4) observed == u64::MAX against finite limit => exceeds without overflow
    let max_obs = evaluate_limits(&LimitEvaluationInput {
        max_request_size: Some(u64::MAX - 1),
        observed_request_bytes: u64::MAX,
        enforce_rate_limiting: true,
        cost_total: u64::MAX,
        traffic_balance: TrafficBalanceSnapshot {
            base_available: u64::MAX - 1,
            extra_purchased: 0,
            extra_consumed: 0,
        },
    });
    assert_eq!(max_obs[0].verdict, LimitVerdict::Exceeds);
    assert_eq!(max_obs[1].verdict, LimitVerdict::Exceeds);

    // 5) Integer base refill handles huge elapsed times without overflow/float
    assert_eq!(
        compute_base_at_integer(0, i64::MIN, i64::MAX, 50_000, 1_000_000),
        50_000
    );

    // 6) Deterministic JSON key ordering matches canonical BTreeMap order across runs
    let json_a = serde_json::to_string(&max_obs).unwrap();
    let json_b = serde_json::to_string(&max_obs).unwrap();
    assert_eq!(json_a, json_b);
    let canonical_maps: Vec<BTreeMap<&'static str, serde_json::Value>> =
        max_obs.iter().map(|e| e.to_json_map()).collect();
    assert_eq!(json_a, serde_json::to_string(&canonical_maps).unwrap());

    // 7) v2_traffic read-only helper: missing -> 0, positive -> exact, negative -> clamped to 0
    let service = ExecutionService::new();
    assert_eq!(v2_traffic::account_balance(&service, "acc-1"), None);
    assert_eq!(v2_traffic::available_account_traffic(&service, "acc-1"), 0);
    let credit = HttpRequest {
        method: "POST".into(),
        path: "/v2/traffic/accounts".into(),
        headers: std::collections::HashMap::new(),
        query_params: std::collections::HashMap::new(),
        body: br#"{"accountId":"acc-1","deduplicationId":"d1","balanceDelta":2500}"#.to_vec(),
    };
    assert_eq!(v2_traffic::update_account(&service, &credit).status, 200);
    assert_eq!(v2_traffic::account_balance(&service, "acc-1"), Some(2_500));
    assert_eq!(
        v2_traffic::available_account_traffic(&service, "acc-1"),
        2_500
    );
    let debit = HttpRequest {
        method: "POST".into(),
        path: "/v2/traffic/accounts".into(),
        headers: std::collections::HashMap::new(),
        query_params: std::collections::HashMap::new(),
        body: br#"{"accountId":"acc-1","deduplicationId":"d2","balanceDelta":-4000}"#.to_vec(),
    };
    assert_eq!(v2_traffic::update_account(&service, &debit).status, 200);
    assert_eq!(v2_traffic::account_balance(&service, "acc-1"), Some(-1_500));
    assert_eq!(v2_traffic::available_account_traffic(&service, "acc-1"), 0);
}

/// Protocol-mode end-to-end verification (with `--features protocol`): real `Node` + `NodeCommitter` +
/// `ExecutionService` succeeds under default limit (L-01) and rejects with Canton 3.7.2
/// `SEQUENCER_SUBMISSION_REQUEST_MALFORMED` when `max_request_size` is lowered below the create request (L-02).
#[cfg(feature = "protocol")]
#[test]
fn l01_and_l02_protocol_node_create_respects_dynamic_max_request_size() {
    use canton_participant::node::Node;
    use ledger_json_api::models::json_api::CreateRequest;
    use ledger_json_api::models::ledger_api::TemplateId;
    use ledger_json_api::protocol::NodeCommitter;
    use serde_json::json;
    use std::path::Path;
    use std::sync::Arc;

    let dar =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/target/sample-contract.dar");
    let (url, config) = start_sequencer();
    let physical = config.physical_synchronizer_id();
    let (identity, mut client, token) = join_member(&url, &config, "sim4-proto");
    let setup = client
        .subscribe(
            &identity.member(),
            &physical,
            &token,
            Some(0),
            8,
            Duration::from_secs(5),
        )
        .unwrap();
    let cursor = sw::decode_delivered(setup.last().unwrap())
        .unwrap()
        .timestamp_micros;

    // Open a second admin-capable client on the same sequencer to broadcast the lowered max_request_size.
    let (admin_id, mut admin_client, admin_token) = join_member(&url, &config, "sim4-admin");

    let node = Node::open(identity, client, token, &physical, &dar, cursor).expect("open node");
    let service = ExecutionService::new();
    service.load_dar(&dar).expect("load sample dar");
    service.set_committer(Arc::new(NodeCommitter::new(
        node,
        "sample-contract",
        Duration::from_secs(20),
    )));
    let bank = service
        .protocol_party("bank")
        .expect("protocol committer")
        .expect("host bank");

    let submit_http = |cmd_id: &str, symbol: String| -> (u16, serde_json::Value) {
        let body = json!({
            "commands": [{
                "CreateCommand": {
                    "templateId": "#sample-contract:AssetHolding:AssetHolding",
                    "createArguments": {
                        "bank": bank,
                        "owner": bank,
                        "auditor": bank,
                        "assetSymbol": symbol,
                        "amount": "100.0"
                    }
                }
            }],
            "userId": "sim4-user",
            "commandId": cmd_id,
            "actAs": [bank]
        });
        let req = HttpRequest {
            method: "POST".into(),
            path: "/v2/commands/submit-and-wait".into(),
            headers: std::collections::HashMap::new(),
            query_params: std::collections::HashMap::new(),
            body: body.to_string().into_bytes(),
        };
        let resp = ledger_json_api::dispatch_request(&service, &req);
        let parsed: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or_default();
        (resp.status, parsed)
    };

    // L-01: Default 10 MiB limit accepts normal AssetHolding create over HTTP JSON API.
    let (status, ok_json) = submit_http("l01-small-http", "USD".into());
    assert_eq!(
        status, 200,
        "expected 200 OK under default limit: {ok_json}"
    );

    // L-02 (Part A — local participant send-side enforcement):
    // Lower max_request_size to 4096 bytes (serial 2), then execute a small create so `Node` polls
    // and applies the dynamic parameter update into its live topology tracker before the oversized submit.
    let mid_limit: u32 = 4_096;
    let broadcast_mid = parameters_broadcast(&config, 2, |p| p.max_request_size = mid_limit);
    let topo_mid = sw::signed_submission_request(
        sw::submission_request_to_groups(
            &admin_id.member(),
            "l02-proto-4096",
            &[(vec![ALL_MEMBERS.to_string()], broadcast_mid)],
            far_future_micros(),
        ),
        &admin_id.signing_key,
    );
    send_signed(
        &admin_id,
        &mut admin_client,
        &physical,
        &admin_token,
        topo_mid,
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(700));

    // Small create succeeds AND advances `node.runtime` past the serial-2 broadcast so
    // `node.runtime.max_request_size()` is now 4096 bytes.
    let (status_sync, sync_json) = submit_http("l02-sync-4096", "EUR".into());
    assert_eq!(
        status_sync, 200,
        "small create under 4096 limit must succeed and sync topology: {sync_json}"
    );

    // High-entropy symbol (~12 KB) exceeds 4096 even after view-tree Zstd compression, exercising
    // `Node::send_tagged`'s local dynamic limit check end-to-end over HTTP JSON API.
    let big_symbol = hex::encode(high_entropy_bytes("l02-local-4096", 6_000));
    let (status_local, err_local) = submit_http("l02-local-oversize", big_symbol.clone());
    assert_eq!(status_local, 400, "expected HTTP 400: {err_local}");
    assert_eq!(
        err_local["code"], "SEQUENCER_SUBMISSION_REQUEST_MALFORMED",
        "{err_local}"
    );
    assert_eq!(err_local["errorCategory"], 5, "{err_local}");
    assert_eq!(err_local["grpcCodeValue"], 3, "{err_local}");
    assert!(
        err_local["cause"]
            .as_str()
            .unwrap_or("")
            .contains("Batch contains envelope with max bytes exceeded. The limit is 4096 bytes."),
        "{err_local}"
    );

    // Structured ApiError::SynchronizerRejected verification via ExecutionService::json_create.
    let err_struct = service
        .json_create(
            std::slice::from_ref(&bank),
            CreateRequest {
                template_id: TemplateId::asset_holding(),
                payload: json!({
                    "bank": bank,
                    "owner": bank,
                    "auditor": bank,
                    "assetSymbol": big_symbol,
                    "amount": "100.0"
                }),
                meta: None,
            },
        )
        .expect_err("structured json_create over lowered limit must fail");
    match err_struct {
        ledger_json_api::service::ApiError::SynchronizerRejected {
            code,
            cause,
            grpc_code,
            http_status,
            category,
            ..
        } => {
            assert_eq!(code, "SEQUENCER_SUBMISSION_REQUEST_MALFORMED");
            assert_eq!((grpc_code, http_status, category), (3, 400, 5));
            assert!(cause.contains("The limit is 4096 bytes."), "{cause}");
        }
        other => panic!("expected SynchronizerRejected, got {other:?}"),
    }

    // L-02 (Part B — sequencer-side enforcement before participant observes serial-3 lowering to 512):
    let low_limit: u32 = 512;
    let broadcast_low = parameters_broadcast(&config, 3, |p| p.max_request_size = low_limit);
    let topo_low = sw::signed_submission_request(
        sw::submission_request_to_groups(
            &admin_id.member(),
            "l02-proto-512",
            &[(vec![ALL_MEMBERS.to_string()], broadcast_low)],
            far_future_micros(),
        ),
        &admin_id.signing_key,
    );
    send_signed(
        &admin_id,
        &mut admin_client,
        &physical,
        &admin_token,
        topo_low,
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(700));

    let (status_seq, err_seq) = submit_http("l02-seq-oversize", "GBP".into());
    assert_eq!(status_seq, 400, "expected HTTP 400: {err_seq}");
    assert_eq!(
        err_seq["code"], "SEQUENCER_SUBMISSION_REQUEST_MALFORMED",
        "{err_seq}"
    );
    assert_eq!(err_seq["errorCategory"], 5, "{err_seq}");
    assert_eq!(err_seq["grpcCodeValue"], 3, "{err_seq}");
    assert!(
        err_seq["cause"]
            .as_str()
            .unwrap_or("")
            .contains("Batch contains envelope with max bytes exceeded. The limit is 512 bytes."),
        "{err_seq}"
    );
}

/// Protocol-mode HTTP JSON API parity for `L-04` (`L-A3`): insufficient traffic on a rate-limited
/// synchronizer returns HTTP `400` with official Canton 3.7.2 JSON `"code": "SEQUENCER_NOT_ENOUGH_TRAFFIC_CREDIT"`,
/// `"errorCategory": 9`, `"grpcCodeValue": 9`.
#[cfg(feature = "protocol")]
#[test]
fn l04_protocol_http_submit_insufficient_traffic_returns_official_error_code() {
    use canton_participant::node::Node;
    use ledger_json_api::dispatch_request;
    use ledger_json_api::protocol::NodeCommitter;
    use serde_json::json;
    use std::path::Path;
    use std::sync::Arc;

    let dar =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/target/sample-contract.dar");
    let (url, config) = start_sequencer();
    let physical = config.physical_synchronizer_id();

    // Enable traffic enforcement (10_000 bytes base over 10 min, scaling 200, base_event_cost 7)
    // BEFORE opening the participant so `Node::open` downloads active traffic control parameters immediately.
    let (admin_id, mut admin_client, admin_token) = join_member(&url, &config, "sim4-l04-admin");
    let broadcast = parameters_broadcast(&config, 2, |p| {
        let mut accum = p.confirmation_response_timeout.unwrap();
        accum.seconds = 600;
        accum.nanos = 0;
        let mut window = accum;
        window.seconds = 120;
        p.traffic_control = Some(TrafficControlParameters {
            max_base_traffic_amount: 10_000,
            max_base_traffic_accumulation_duration: Some(accum),
            read_vs_write_scaling_factor: 200,
            set_balance_request_submission_window_size: Some(window),
            enforce_rate_limiting: true,
            base_event_cost: Some(7),
            free_confirmation_responses: false,
        });
    });
    let topo = sw::signed_submission_request(
        sw::submission_request_to_groups(
            &admin_id.member(),
            "l04-proto-traffic-on",
            &[(vec![ALL_MEMBERS.to_string()], broadcast)],
            far_future_micros(),
        ),
        &admin_id.signing_key,
    );
    send_signed(&admin_id, &mut admin_client, &physical, &admin_token, topo).unwrap();
    std::thread::sleep(Duration::from_millis(700));

    let (identity, mut client, token) = join_member(&url, &config, "sim4-l04-proto");
    let setup = client
        .subscribe(
            &identity.member(),
            &physical,
            &token,
            Some(0),
            16,
            Duration::from_secs(5),
        )
        .unwrap();
    let cursor = sw::decode_delivered(setup.last().unwrap())
        .unwrap()
        .timestamp_micros;

    let node = Node::open(identity, client, token, &physical, &dar, cursor).expect("open node");
    let service = ExecutionService::new();
    service.load_dar(&dar).expect("load sample dar");
    service.set_committer(Arc::new(NodeCommitter::new(
        node,
        "sample-contract",
        Duration::from_secs(20),
    )));
    let bank = service
        .protocol_party("bank")
        .expect("protocol committer")
        .expect("host bank");

    // High-entropy payload (~24 KB hex) ensures encrypted view cost exceeds remaining <10_000 base traffic.
    let expensive_symbol = hex::encode(high_entropy_bytes("l04-traffic-exceed", 12_000));
    let body = json!({
        "commands": [{
            "CreateCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "createArguments": {
                    "bank": bank,
                    "owner": bank,
                    "auditor": bank,
                    "assetSymbol": expensive_symbol,
                    "amount": "100.0"
                }
            }
        }],
        "userId": "sim4-l04-user",
        "commandId": "l04-http-over-traffic",
        "actAs": [bank]
    });
    let req = HttpRequest {
        method: "POST".into(),
        path: "/v2/commands/submit-and-wait".into(),
        headers: std::collections::HashMap::new(),
        query_params: std::collections::HashMap::new(),
        body: body.to_string().into_bytes(),
    };
    let resp = dispatch_request(&service, &req);
    let err_json: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or_default();
    assert_eq!(resp.status, 400, "expected HTTP 400: {err_json}");
    assert_eq!(
        err_json["code"], "SEQUENCER_NOT_ENOUGH_TRAFFIC_CREDIT",
        "{err_json}"
    );
    assert_eq!(err_json["errorCategory"], 9, "{err_json}");
    assert_eq!(err_json["grpcCodeValue"], 9, "{err_json}");
    assert!(
        err_json["cause"]
            .as_str()
            .unwrap_or("")
            .contains("AboveTrafficLimit"),
        "{err_json}"
    );
}
