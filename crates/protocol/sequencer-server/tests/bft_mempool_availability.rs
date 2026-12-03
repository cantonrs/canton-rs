//! Integration tests for BFT L10 Mempool parity and L6 Availability dissemination/fetch (U-74 S4).
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use canton_bft_orderer::availability::{batch_id, sign_ack, BatchId, Request as BatchRequest};
use canton_bft_orderer::blacklist::{PolicyState, Status as BlacklistStatus};
use canton_bft_orderer::consensus::commit_message;
use canton_bft_orderer::consensus::pre_prepare_message;
use canton_bft_orderer::node::MAX_PENDING_PROOFS;
use canton_participant::sequencing_wire as sw;
use canton_participant::topology_wire::Ed25519Key;
use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
    availability_message, bft_ordering_message_body::Message, AvailabilityAck, AvailabilityMessage,
    Batch, BatchResponse, BftOrderingMessage, CanonicalCommitSet, CommitCertificate,
    OrderingBlock, OrderingRequest, ProofOfAvailability, SignedMessage, StoreRequest,
    StoreResponse,
};
use canton_sequencer_server::bft_p2p::{
    handle_availability_signed_message, Consensus, OrderRequestRejection, OrderRequestSpec,
    OutputRequest, MAX_MEMPOOL_QUEUE_SIZE, MAX_REQUEST_PAYLOAD_BYTES,
};
use canton_sequencer_server::onboarding::{Registered, Registry};
use prost::Message as _;

struct TestNode {
    member: String,
    seed: [u8; 32],
    key: Ed25519Key,
}

fn mk_node(name: &str, seed_byte: u8) -> TestNode {
    let seed = [seed_byte; 32];
    let key = Ed25519Key::from_seed(seed);
    let member = format!("SEQ::{name}::{}", key.fingerprint);
    TestNode { member, seed, key }
}

fn build_registry(nodes: &[TestNode]) -> Arc<Registry> {
    let reg = Arc::new(Registry::default());
    for n in nodes {
        let raw = canton_algo::member_signature::own_ed25519_key(&n.key.spki_der).unwrap();
        reg.insert(Registered {
            member: n.member.clone(),
            signing_keys: vec![raw.clone()],
            authentication_keys: vec![raw],
            encryption_keys: Vec::new(),
        });
    }
    reg
}

fn drain_availability_messages(
    rx: &mut tokio::sync::mpsc::Receiver<BftOrderingMessage>,
) -> Vec<availability_message::Message> {
    let mut out = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        let Some(Message::AvailabilityMessage(signed)) = msg.body.and_then(|b| b.message) else {
            continue;
        };
        let inner = canton_bft_orderer::wire::unwrap_versioned(&signed.message, 30).unwrap();
        let avail = AvailabilityMessage::decode(inner.as_slice()).unwrap();
        if let Some(inner_msg) = avail.message {
            out.push(inner_msg);
        }
    }
    out
}

fn sign_avail_envelope(
    from: &str,
    seed: [u8; 32],
    fingerprint: &str,
    msg: availability_message::Message,
) -> SignedMessage {
    let body = AvailabilityMessage { message: Some(msg) };
    let evidence = canton_bft_orderer::wire::wrap_versioned(30, &body.encode_to_vec());
    let sig = canton_bft_orderer::wire::sign_message(
        canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedAvailabilityMessage,
        from,
        &evidence,
        &ed25519_dalek::SigningKey::from_bytes(&seed),
        fingerprint,
    )
    .unwrap();
    SignedMessage {
        message: evidence,
        from: from.to_string(),
        signature: Some(sig),
    }
}

fn sample_batch(epoch: i64, marker: &[u8]) -> (Vec<u8>, Batch) {
    let reqs = vec![OrderingRequest {
        trace_context: String::new(),
        tag: "send".into(),
        message_id: format!("msg-{}", marker[0]),
        payload: marker.to_vec(),
        ordering_start_instant: None,
    }];
    let for_hash = vec![BatchRequest {
        tag: "send".into(),
        payload: marker.to_vec(),
    }];
    let id = batch_id(
        &for_hash,
        epoch,
        canton_sequencer_server::PROTOCOL_VERSION as u32,
    )
    .unwrap()
    .0;
    let batch = Batch {
        ordering_requests: reqs,
        epoch_number: epoch,
    };
    (id, batch)
}

/// L10: batch creation triggers at `MIN_REQUESTS_FOR_BATCH (3)` or after `MAX_BATCH_CREATION_WAIT (300ms)`,
/// and `disseminate_now()` flushes immediately.
#[test]
fn mempool_batch_creation_wait_and_count_thresholds() {
    let nodes: Vec<TestNode> = ["a", "b", "c", "d"]
        .iter()
        .enumerate()
        .map(|(i, n)| mk_node(n, (i + 1) as u8))
        .collect();
    let reg = build_registry(&nodes);
    let a = &nodes[0];
    let c = Consensus::new(
        a.member.clone(),
        a.seed,
        a.key.fingerprint.clone(),
        Some(10),
        reg,
    );
    c.set_nodes(nodes.iter().map(|n| n.member.clone()).collect());
    c.start_genesis_or_resume().unwrap();
    c.set_mempool_batch_wait(true);

    let (tx_b, mut rx_b) = tokio::sync::mpsc::channel(32);
    c.register_peer(&nodes[1].member, tx_b);

    let t0 = Instant::now();
    // 1 request queued: held until 300ms elapses.
    c.submit_order_request_with_spec(OrderRequestSpec {
        tag: "send",
        message_id: "m1",
        payload: b"p1".to_vec(),
        max_sequencing_time_micros: None,
        now: t0,
    })
    .unwrap();
    c.disseminate_at(t0).unwrap();
    c.disseminate_at(t0 + Duration::from_millis(299)).unwrap();
    assert!(
        drain_availability_messages(&mut rx_b).is_empty(),
        "< 3 requests must wait before 300ms"
    );

    // At 300ms, batch is created and StoreRequest is sent.
    c.disseminate_at(t0 + Duration::from_millis(300)).unwrap();
    let sent = drain_availability_messages(&mut rx_b);
    assert_eq!(sent.len(), 1, "batch created at 300ms");
    let availability_message::Message::StoreRequest(sr) = &sent[0] else {
        panic!("expected StoreRequest");
    };
    assert_eq!(sr.batch.as_ref().unwrap().ordering_requests.len(), 1);

    // Count threshold (>= 3): 2 requests wait, 3rd triggers immediately at t1 + 10ms.
    let t1 = t0 + Duration::from_millis(400);
    for id in ["m2", "m3"] {
        c.submit_order_request_with_spec(OrderRequestSpec {
            tag: "send",
            message_id: id,
            payload: id.as_bytes().to_vec(),
            max_sequencing_time_micros: None,
            now: t1,
        })
        .unwrap();
    }
    c.disseminate_at(t1 + Duration::from_millis(10)).unwrap();
    assert!(drain_availability_messages(&mut rx_b).is_empty());
    c.submit_order_request_with_spec(OrderRequestSpec {
        tag: "send",
        message_id: "m4",
        payload: b"m4".to_vec(),
        max_sequencing_time_micros: None,
        now: t1 + Duration::from_millis(10),
    })
    .unwrap();
    c.disseminate_at(t1 + Duration::from_millis(10)).unwrap();
    let sent2 = drain_availability_messages(&mut rx_b);
    assert_eq!(sent2.len(), 1, ">= 3 requests create batch immediately");
    let availability_message::Message::StoreRequest(sr2) = &sent2[0] else {
        panic!("expected StoreRequest");
    };
    assert_eq!(sr2.batch.as_ref().unwrap().ordering_requests.len(), 3);

    // Explicit flush (`disseminate_now`) bypasses 300ms wait.
    c.submit_order_request("send", "m5", b"m5".to_vec())
        .unwrap();
    c.disseminate_now().unwrap();
    assert_eq!(drain_availability_messages(&mut rx_b).len(), 1);
}

/// L10: Availability pull backpressure caps in-flight batches at `max_batches_per_proposal * 2 (32)`.
#[test]
fn mempool_pull_backpressure_caps_in_flight_batches_at_32() {
    let nodes: Vec<TestNode> = ["a", "b", "c", "d"]
        .iter()
        .enumerate()
        .map(|(i, n)| mk_node(n, (i + 10) as u8))
        .collect();
    let reg = build_registry(&nodes);
    let a = &nodes[0];
    let c = Consensus::new(
        a.member.clone(),
        a.seed,
        a.key.fingerprint.clone(),
        Some(10),
        reg,
    );
    c.set_nodes(nodes.iter().map(|n| n.member.clone()).collect());
    c.start_genesis_or_resume().unwrap();
    c.set_mempool_batch_wait(false);

    let (tx_b, mut rx_b) = tokio::sync::mpsc::channel(128);
    c.register_peer(&nodes[1].member, tx_b);

    // Create 32 in-flight batches one at a time (each without ack stays in `disseminating`).
    for i in 0..32 {
        c.submit_order_request("send", &format!("b{i}"), vec![i as u8; 4])
            .unwrap();
        c.disseminate_now().unwrap();
    }
    assert_eq!(c.availability_in_flight_limit(), (32, 32));
    assert_eq!(drain_availability_messages(&mut rx_b).len(), 32);

    // 33rd request must stay queued while 32 batches are already in flight.
    c.submit_order_request("send", "b32", b"wait".to_vec())
        .unwrap();
    c.disseminate_now().unwrap();
    assert!(
        drain_availability_messages(&mut rx_b).is_empty(),
        "must not pull 33rd batch while 32 are in flight"
    );
}

/// L10: Output BFT time monotonically prunes expired mempool requests (`max_sequencing_time <= latest_bft_time`).
#[test]
fn mempool_expiry_pruning_uses_monotonic_output_bft_time() {
    let nodes: Vec<TestNode> = ["a", "b", "c", "d"]
        .iter()
        .enumerate()
        .map(|(i, n)| mk_node(n, (i + 20) as u8))
        .collect();
    let reg = build_registry(&nodes);
    let a = &nodes[0];
    let c = Consensus::new(
        a.member.clone(),
        a.seed,
        a.key.fingerprint.clone(),
        Some(10),
        reg,
    );
    c.set_nodes(nodes.iter().map(|n| n.member.clone()).collect());
    c.start_genesis_or_resume().unwrap();

    let (tx_b, mut rx_b) = tokio::sync::mpsc::channel(32);
    c.register_peer(&nodes[1].member, tx_b);

    // Build a real signed SubmissionRequest payload with max_sequencing_time = 1_200.
    let par_key = Ed25519Key::from_seed([77u8; 32]);
    let plain = sw::submission_request(
        "PAR::alice::1",
        "sub-expired",
        &[("PAR::bob::2".to_string(), b"hi".to_vec())],
        1_200,
    );
    let signed_payload = sw::signed_submission_request(plain, &par_key);

    c.submit_order_request("send", "sub-expired", signed_payload)
        .unwrap();
    c.submit_order_request_with_spec(OrderRequestSpec {
        tag: "send",
        message_id: "at-boundary",
        payload: b"boundary".to_vec(),
        max_sequencing_time_micros: Some(1_500),
        now: Instant::now(),
    })
    .unwrap();
    c.submit_order_request_with_spec(OrderRequestSpec {
        tag: "send",
        message_id: "live",
        payload: b"live".to_vec(),
        max_sequencing_time_micros: Some(2_000),
        now: Instant::now(),
    })
    .unwrap();

    // Advance cutoff to 1_500, and verify out-of-order lower update 1_000 does not move it backward.
    c.update_latest_sequencing_time(1_500);
    c.update_latest_sequencing_time(1_000);
    assert_eq!(c.latest_sequencing_time_micros(), Some(1_500));

    c.disseminate_now().unwrap();
    let msgs = drain_availability_messages(&mut rx_b);
    assert_eq!(msgs.len(), 1);
    let availability_message::Message::StoreRequest(sr) = &msgs[0] else {
        panic!("expected StoreRequest");
    };
    let batch = sr.batch.as_ref().unwrap();
    assert_eq!(batch.ordering_requests.len(), 1);
    assert_eq!(batch.ordering_requests[0].message_id, "live");
}

/// L10: `submit_order_request` enforces Canton's 5 explicit rejections in exact order.
#[test]
fn mempool_explicit_rejections_cover_all_canton_reasons() {
    let nodes: Vec<TestNode> = ["a", "b", "c", "d"]
        .iter()
        .enumerate()
        .map(|(i, n)| mk_node(n, (i + 30) as u8))
        .collect();
    let reg = build_registry(&nodes);
    let a = &nodes[0];
    let c = Consensus::new(
        a.member.clone(),
        a.seed,
        a.key.fingerprint.clone(),
        Some(10),
        Arc::clone(&reg),
    );
    c.set_nodes(nodes.iter().map(|n| n.member.clone()).collect());

    // 1. P2PNotReady (1 authenticated including self < weak quorum 2).
    assert_eq!(c.is_mempool_write_ready(), (false, 1, 2));
    assert_eq!(
        c.submit_order_request("send", "m1", b"ok".to_vec()),
        Err(OrderRequestRejection::P2PNotReady {
            authenticated: 1,
            dissemination_quorum: 2,
        })
    );

    // Connect 1 peer -> ready!
    let (tx_b, _rx_b) = tokio::sync::mpsc::channel(4);
    c.register_peer(&nodes[1].member, tx_b);
    assert_eq!(c.is_mempool_write_ready(), (true, 2, 2));

    // 2. InvalidTag vs valid tags ("send", "acknowledge").
    assert_eq!(
        c.submit_order_request("bogus", "m-bad-tag", b"ok".to_vec()),
        Err(OrderRequestRejection::InvalidTag {
            tag: "bogus".into()
        })
    );
    c.submit_order_request("acknowledge", "m-ack", b"ack".to_vec())
        .unwrap();

    // 3. MaxRequestSizeExceeded.
    assert_eq!(
        c.submit_order_request("send", "m-big", vec![0u8; MAX_REQUEST_PAYLOAD_BYTES + 1]),
        Err(OrderRequestRejection::MaxRequestSizeExceeded {
            size: MAX_REQUEST_PAYLOAD_BYTES + 1,
            max_size: MAX_REQUEST_PAYLOAD_BYTES,
        })
    );

    // 4. QueueFull at MAX_MEMPOOL_QUEUE_SIZE (10_240).
    for i in 1..MAX_MEMPOOL_QUEUE_SIZE {
        c.submit_order_request("send", &format!("q{i}"), vec![1])
            .unwrap();
    }
    assert_eq!(
        c.submit_order_request("send", "q-full", vec![1]),
        Err(OrderRequestRejection::QueueFull {
            max_queue_size: MAX_MEMPOOL_QUEUE_SIZE,
        })
    );

    // 5. Blacklisted node rejection via persisted leader selection policy.
    let dir = std::env::temp_dir().join(format!(
        "bft-mempool-blacklist-{}-{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let state_path = dir.join("bft.state");
    let mut policy = PolicyState::first(
        &nodes.iter().map(|n| n.member.clone()).collect::<Vec<_>>(),
        40,
    );
    policy.blacklist.insert(
        a.member.clone(),
        BlacklistStatus::Blacklisted {
            failed_attempts_before: 1,
            epochs_left_until_new_trial: 2,
        },
    );
    std::fs::write(state_path.with_extension("policy"), policy.to_text()).unwrap();
    let blacklisted_c = Consensus::new(
        a.member.clone(),
        a.seed,
        a.key.fingerprint.clone(),
        Some(10),
        reg,
    );
    blacklisted_c.set_nodes(nodes.iter().map(|n| n.member.clone()).collect());
    blacklisted_c.persist_to(&state_path).unwrap();
    let (tx_b2, _rx_b2) = tokio::sync::mpsc::channel(4);
    blacklisted_c.register_peer(&nodes[1].member, tx_b2);
    assert_eq!(
        blacklisted_c.submit_order_request("send", "m-blacklisted", b"x".to_vec()),
        Err(OrderRequestRejection::Blacklisted)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// L6: Late-connected peers receive `StoreRequest` redissemination for pending batches without per-tick spam.
#[test]
fn availability_redisseminates_to_late_connected_peer_with_cooldown() {
    // 7 nodes -> f=2, weak quorum = 3 (self + 2 acks needed).
    let nodes: Vec<TestNode> = ["a", "b", "c", "d", "e", "f", "g"]
        .iter()
        .enumerate()
        .map(|(i, n)| mk_node(n, (i + 40) as u8))
        .collect();
    let reg = build_registry(&nodes);
    let a = &nodes[0];
    let consensus = Consensus::new(
        a.member.clone(),
        a.seed,
        a.key.fingerprint.clone(),
        Some(10),
        reg,
    );
    consensus.set_nodes(nodes.iter().map(|n| n.member.clone()).collect());
    consensus.start_genesis_or_resume().unwrap();

    // Initially only `b` is connected, then a batch is created.
    let (tx_b, mut rx_b) = tokio::sync::mpsc::channel(16);
    consensus.register_peer(&nodes[1].member, tx_b);
    assert!(consensus.order_request("send", "m1", b"late-peer".to_vec()));
    let t0 = Instant::now();
    consensus.disseminate_at(t0).unwrap();
    let b_msgs = drain_availability_messages(&mut rx_b);
    assert_eq!(b_msgs.len(), 1);
    let availability_message::Message::StoreRequest(sr) = &b_msgs[0] else {
        panic!("expected StoreRequest");
    };
    let batch_id_bytes = sr.batch_id.clone();

    // `c` connects late -> immediately receives StoreRequest for the in-flight batch.
    let (tx_c, mut rx_c) = tokio::sync::mpsc::channel(16);
    consensus.register_peer(&nodes[2].member, tx_c);
    let c_msgs = drain_availability_messages(&mut rx_c);
    assert_eq!(
        c_msgs.len(),
        1,
        "late peer c receives StoreRequest on register_peer"
    );

    // Repeated ticks within 1s cooldown do not spam `c` or `b`.
    consensus
        .disseminate_at(t0 + Duration::from_millis(200))
        .unwrap();
    assert!(drain_availability_messages(&mut rx_c).is_empty());
    assert!(drain_availability_messages(&mut rx_b).is_empty());

    // After 1s cooldown, un-acked peers receive redissemination.
    consensus
        .disseminate_at(t0 + Duration::from_secs(2))
        .unwrap();
    assert_eq!(drain_availability_messages(&mut rx_c).len(), 1);
    assert_eq!(drain_availability_messages(&mut rx_b).len(), 1);

    // Once `b` and `c` ack (reaching weak=3), dissemination completes and no further StoreRequests go out.
    for peer in [&nodes[1], &nodes[2]] {
        let ack = sign_ack(
            &BatchId(batch_id_bytes.clone()),
            0,
            &peer.member,
            &ed25519_dalek::SigningKey::from_bytes(&peer.seed),
            &peer.key.fingerprint,
        )
        .unwrap();
        consensus
            .on_store_response(
                &peer.member,
                StoreResponse {
                    batch_id: batch_id_bytes.clone(),
                    signature: Some(ack),
                },
            )
            .unwrap();
    }
    consensus
        .disseminate_at(t0 + Duration::from_secs(4))
        .unwrap();
    assert!(drain_availability_messages(&mut rx_c).is_empty());
    assert!(drain_availability_messages(&mut rx_b).is_empty());
}

/// L6: Output batch fetch picks up to 2 random ackers, rotates after 200ms+jitter timeout,
/// falls back to all connected peers once ackers are exhausted, and also falls back during state transfer.
#[test]
fn availability_output_fetch_picks_two_random_ackers_rotates_and_falls_back() {
    let nodes: Vec<TestNode> = ["a", "b", "c", "d", "e", "f"]
        .iter()
        .enumerate()
        .map(|(i, n)| mk_node(n, (i + 50) as u8))
        .collect();
    let reg = build_registry(&nodes);
    let a = &nodes[0];
    let consensus = Consensus::new(
        a.member.clone(),
        a.seed,
        a.key.fingerprint.clone(),
        Some(10),
        reg,
    );
    consensus.set_nodes(nodes.iter().map(|n| n.member.clone()).collect());

    let mut rxs = Vec::new();
    for p in &nodes[1..] {
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        consensus.register_peer(&p.member, tx);
        rxs.push((p.member.clone(), rx));
    }

    let (missing_id, missing_batch) = sample_batch(0, b"missing-output-batch");
    let ackers: Vec<String> = nodes[1..5].iter().map(|n| n.member.clone()).collect(); // b, c, d, e (4 ackers; f is non-acker)
                                                                                      // Drive a real single-block CommitCertificate with proof for `missing_id`.
    consensus.start_genesis_or_resume().unwrap();
    let four_acks: Vec<AvailabilityAck> = nodes[1..5]
        .iter()
        .map(|n| AvailabilityAck {
            from: n.member.clone(),
            signature: Some(
                sign_ack(
                    &BatchId(missing_id.clone()),
                    0,
                    &n.member,
                    &ed25519_dalek::SigningKey::from_bytes(&n.seed),
                    &n.key.fingerprint,
                )
                .unwrap(),
            ),
        })
        .collect();
    let pp_body = pre_prepare_message(
        0,
        0,
        0,
        &a.member,
        OrderingBlock {
            proofs: vec![ProofOfAvailability {
                batch_id: missing_id.clone(),
                acks: four_acks,
                epoch_number: 0,
            }],
        },
        CanonicalCommitSet {
            canonical_commits: Vec::new(),
        },
    );
    let pp_ev = canton_bft_orderer::wire::wrap_versioned(30, &pp_body.encode_to_vec());
    let pp_sig = canton_bft_orderer::wire::sign_message(
        canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedConsensusMessage,
        &a.member,
        &pp_ev,
        &ed25519_dalek::SigningKey::from_bytes(&a.seed),
        &a.key.fingerprint,
    )
    .unwrap();
    let pre_prepare = SignedMessage {
        message: pp_ev,
        from: a.member.clone(),
        signature: Some(pp_sig),
    };
    let hash = canton_bft_orderer::consensus::block_hash_of_evidence(&pre_prepare.message).unwrap();
    // 6 nodes -> strong quorum = 4 commits (a, b, c, d).
    let commits: Vec<SignedMessage> = nodes[0..4]
        .iter()
        .map(|n| {
            let cm = commit_message(0, 0, 0, &n.member, hash.clone(), 1_000);
            let ev = canton_bft_orderer::wire::wrap_versioned(30, &cm.encode_to_vec());
            let sig = canton_bft_orderer::wire::sign_message(
                canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedConsensusMessage,
                &n.member,
                &ev,
                &ed25519_dalek::SigningKey::from_bytes(&n.seed),
                &n.key.fingerprint,
            )
            .unwrap();
            SignedMessage {
                message: ev,
                from: n.member.clone(),
                signature: Some(sig),
            }
        })
        .collect();
    let cert = canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::CommitCertificate {
        pre_prepare: Some(pre_prepare),
        commits,
    };

    // `on_commit_certificate` emits BlockOutput and triggers initial fetch (2 random ackers from b,c,d,e).
    consensus.on_commit_certificate(cert).unwrap();
    let mut round1_asked = BTreeSet::new();
    for (peer, rx) in &mut rxs {
        let msgs = drain_availability_messages(rx);
        if !msgs.is_empty() {
            assert_eq!(msgs.len(), 1);
            assert!(ackers.contains(peer), "round 1 must only ask ackers");
            round1_asked.insert(peer.clone());
        }
    }
    assert_eq!(round1_asked.len(), 2, "must pick 2 random ackers initially");

    // Advance by 100ms (< 150ms min timeout): no retries sent.
    let t0 = Instant::now();
    consensus
        .release_output_at(t0 + Duration::from_millis(100))
        .unwrap();
    for (_, rx) in &mut rxs {
        assert!(drain_availability_messages(rx).is_empty());
    }

    // Advance past 250ms max jittered timeout: asks the remaining 2 ackers.
    consensus
        .release_output_at(t0 + Duration::from_millis(300))
        .unwrap();
    let mut round2_asked = BTreeSet::new();
    for (peer, rx) in &mut rxs {
        let msgs = drain_availability_messages(rx);
        if !msgs.is_empty() {
            assert!(ackers.contains(peer));
            assert!(
                !round1_asked.contains(peer),
                "round 2 must not repeat timed-out acker {peer}"
            );
            round2_asked.insert(peer.clone());
        }
    }
    assert_eq!(round2_asked.len(), 2, "must pick the other 2 ackers");

    // Advance past another 300ms: ackers exhausted -> falls back to ALL connected peers (including non-acker `f`).
    consensus
        .release_output_at(t0 + Duration::from_millis(600))
        .unwrap();
    let mut round3_asked = BTreeSet::new();
    for (peer, rx) in &mut rxs {
        if !drain_availability_messages(rx).is_empty() {
            round3_asked.insert(peer.clone());
        }
    }
    assert_eq!(
        round3_asked.len(),
        5,
        "fallback after exhausted ackers must ask all 5 connected peers including non-acker f"
    );
    assert!(round3_asked.contains(&nodes[5].member));

    // Deliver the missing batch -> block is released to sink.
    let delivered = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let d_clone = Arc::clone(&delivered);
    consensus.set_sink(Arc::new(move |req: OutputRequest| {
        d_clone.lock().unwrap().push(req.body);
    }));
    consensus
        .on_batch_response(BatchResponse {
            batch_id: missing_id,
            batch: Some(missing_batch),
        })
        .unwrap();
    assert_eq!(
        delivered.lock().unwrap().as_slice(),
        &[b"missing-output-batch"]
    );
    let _ = MAX_PENDING_PROOFS;
}

/// L6: `BatchResponse` signed with a rotated unknown key from a topology member is accepted
/// when its content hash matches, while rotated-key `StoreRequest` and non-member `BatchResponse`
/// or mismatched-hash `BatchResponse` are rejected.
#[test]
fn availability_batch_response_allows_key_rotation_for_topology_members_only() {
    let nodes: Vec<TestNode> = ["a", "b", "c", "d"]
        .iter()
        .enumerate()
        .map(|(i, n)| mk_node(n, (i + 60) as u8))
        .collect();
    let outsider = mk_node("outsider", 99);
    let reg = build_registry(&nodes); // Registry holds OLD keys for a,b,c,d (and NO outsider).
    let a = &nodes[0];
    let b = &nodes[1];

    let consensus = Consensus::new(
        a.member.clone(),
        a.seed,
        a.key.fingerprint.clone(),
        Some(10),
        Arc::clone(&reg),
    );
    consensus.set_nodes(nodes.iter().map(|n| n.member.clone()).collect());
    consensus.start_genesis_or_resume().unwrap();

    let delivered = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let d_clone = Arc::clone(&delivered);
    consensus.set_sink(Arc::new(move |req: OutputRequest| {
        d_clone.lock().unwrap().push(req.body);
    }));

    let (batch_id_bytes, batch) = sample_batch(0, b"rotated-batch-payload");
    let acks: Vec<AvailabilityAck> = nodes[1..3]
        .iter()
        .map(|n| AvailabilityAck {
            from: n.member.clone(),
            signature: Some(
                sign_ack(
                    &BatchId(batch_id_bytes.clone()),
                    0,
                    &n.member,
                    &ed25519_dalek::SigningKey::from_bytes(&n.seed),
                    &n.key.fingerprint,
                )
                .unwrap(),
            ),
        })
        .collect();
    let pp_body = pre_prepare_message(
        0,
        0,
        0,
        &a.member,
        OrderingBlock {
            proofs: vec![ProofOfAvailability {
                batch_id: batch_id_bytes.clone(),
                acks,
                epoch_number: 0,
            }],
        },
        CanonicalCommitSet {
            canonical_commits: Vec::new(),
        },
    );
    let pp_ev = canton_bft_orderer::wire::wrap_versioned(30, &pp_body.encode_to_vec());
    let pp_sig = canton_bft_orderer::wire::sign_message(
        canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedConsensusMessage,
        &a.member,
        &pp_ev,
        &ed25519_dalek::SigningKey::from_bytes(&a.seed),
        &a.key.fingerprint,
    )
    .unwrap();
    let pre_prepare = SignedMessage {
        message: pp_ev,
        from: a.member.clone(),
        signature: Some(pp_sig),
    };
    let hash = canton_bft_orderer::consensus::block_hash_of_evidence(&pre_prepare.message).unwrap();
    let commits: Vec<SignedMessage> = nodes[0..3]
        .iter()
        .map(|n| {
            let cm = commit_message(0, 0, 0, &n.member, hash.clone(), 1_000);
            let ev = canton_bft_orderer::wire::wrap_versioned(30, &cm.encode_to_vec());
            let sig = canton_bft_orderer::wire::sign_message(
                canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedConsensusMessage,
                &n.member,
                &ev,
                &ed25519_dalek::SigningKey::from_bytes(&n.seed),
                &n.key.fingerprint,
            )
            .unwrap();
            SignedMessage {
                message: ev,
                from: n.member.clone(),
                signature: Some(sig),
            }
        })
        .collect();
    let cert = canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::CommitCertificate {
        pre_prepare: Some(pre_prepare),
        commits,
    };
    consensus.on_commit_certificate(cert).unwrap();
    assert!(
        delivered.lock().unwrap().is_empty(),
        "waiting on missing batch"
    );

    // Rotated key for topology member `b` (not yet in `reg`).
    let rotated_seed = [200u8; 32];
    let rotated_key = Ed25519Key::from_seed(rotated_seed);

    // Negative control 1: StoreRequest signed with unknown rotated key MUST be rejected.
    let (other_id, other_batch) = sample_batch(0, b"untrusted-store");
    let rotated_store = sign_avail_envelope(
        &b.member,
        rotated_seed,
        &rotated_key.fingerprint,
        availability_message::Message::StoreRequest(StoreRequest {
            batch_id: other_id,
            batch: Some(other_batch),
        }),
    );
    assert!(
        !handle_availability_signed_message(&reg, &consensus, &b.member, rotated_store).unwrap(),
        "StoreRequest with unknown rotated key must be rejected"
    );

    // Negative control 2: BatchResponse from non-topology outsider MUST be rejected.
    let outsider_resp = sign_avail_envelope(
        &outsider.member,
        outsider.seed,
        &outsider.key.fingerprint,
        availability_message::Message::BatchResponse(BatchResponse {
            batch_id: batch_id_bytes.clone(),
            batch: Some(batch.clone()),
        }),
    );
    assert!(
        !handle_availability_signed_message(&reg, &consensus, &outsider.member, outsider_resp)
            .unwrap(),
        "BatchResponse from outsider not in topology must be rejected"
    );

    // Negative control 3: BatchResponse from topology member `b` with mismatched batch_id hash is ignored.
    let (_, wrong_batch) = sample_batch(0, b"tampered-content");
    let bad_hash_resp = sign_avail_envelope(
        &b.member,
        rotated_seed,
        &rotated_key.fingerprint,
        availability_message::Message::BatchResponse(BatchResponse {
            batch_id: batch_id_bytes.clone(),
            batch: Some(wrong_batch),
        }),
    );
    assert!(
        handle_availability_signed_message(&reg, &consensus, &b.member, bad_hash_resp).unwrap()
    );
    assert!(
        delivered.lock().unwrap().is_empty(),
        "tampered BatchResponse must not release block"
    );

    // Positive control: BatchResponse from topology member `b` signed with unknown rotated key
    // and valid content hash IS accepted and releases the block!
    let valid_rotated_resp = sign_avail_envelope(
        &b.member,
        rotated_seed,
        &rotated_key.fingerprint,
        availability_message::Message::BatchResponse(BatchResponse {
            batch_id: batch_id_bytes,
            batch: Some(batch),
        }),
    );
    assert!(
        handle_availability_signed_message(&reg, &consensus, &b.member, valid_rotated_resp)
            .unwrap()
    );
    assert_eq!(
        delivered.lock().unwrap().as_slice(),
        &[b"rotated-batch-payload"]
    );
}

/// L6: During active state transfer (`catchup.is_some()`), output batch fetch immediately falls
/// back to asking ALL active connected peers rather than restricting to PoA ackers.
#[test]
fn availability_output_fetch_during_state_transfer_asks_all_connected_peers() {
    let nodes: Vec<TestNode> = ["a", "b", "c", "d", "e"]
        .iter()
        .enumerate()
        .map(|(i, n)| mk_node(n, (i + 70) as u8))
        .collect();
    let reg = build_registry(&nodes);
    let a = &nodes[0];
    let b = &nodes[1];

    let fresh = Consensus::new(
        a.member.clone(),
        a.seed,
        a.key.fingerprint.clone(),
        Some(4),
        reg,
    );
    fresh.set_nodes(nodes.iter().map(|n| n.member.clone()).collect());

    let mut rxs = Vec::new();
    for p in &nodes[1..] {
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        fresh.register_peer(&p.member, tx);
        rxs.push((p.member.clone(), rx));
    }

    // Start `fresh` at genesis, output empty block 0 so `latest_output = Some((0, 0, 1_000))`,
    // then have weak quorum (b, c) advance to epoch 3 so `fresh` falls into state transfer
    // for epochs 0..=2 (`catchup.is_some()` with `output_after = Some((0, 1_000))`).
    fresh.start_genesis_or_resume().unwrap();
    let b0_pp_body = pre_prepare_message(
        0,
        0,
        0,
        &a.member,
        OrderingBlock { proofs: vec![] },
        CanonicalCommitSet {
            canonical_commits: Vec::new(),
        },
    );
    let b0_pp_ev = canton_bft_orderer::wire::wrap_versioned(30, &b0_pp_body.encode_to_vec());
    let b0_pp_sig = canton_bft_orderer::wire::sign_message(
        canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedConsensusMessage,
        &a.member,
        &b0_pp_ev,
        &ed25519_dalek::SigningKey::from_bytes(&a.seed),
        &a.key.fingerprint,
    )
    .unwrap();
    let b0_pp = SignedMessage {
        message: b0_pp_ev,
        from: a.member.clone(),
        signature: Some(b0_pp_sig),
    };
    let b0_hash = canton_bft_orderer::consensus::block_hash_of_evidence(&b0_pp.message).unwrap();
    let b0_commits: Vec<SignedMessage> = nodes[0..4]
        .iter()
        .map(|n| {
            let cm = commit_message(0, 0, 0, &n.member, b0_hash.clone(), 1_000);
            let ev = canton_bft_orderer::wire::wrap_versioned(30, &cm.encode_to_vec());
            let sig = canton_bft_orderer::wire::sign_message(
                canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedConsensusMessage,
                &n.member,
                &ev,
                &ed25519_dalek::SigningKey::from_bytes(&n.seed),
                &n.key.fingerprint,
            )
            .unwrap();
            SignedMessage {
                message: ev,
                from: n.member.clone(),
                signature: Some(sig),
            }
        })
        .collect();
    fresh
        .on_commit_certificate(CommitCertificate {
            pre_prepare: Some(b0_pp),
            commits: b0_commits,
        })
        .unwrap();

    fresh.observe_peer_epoch(&nodes[1].member, 3).unwrap();
    fresh.observe_peer_epoch(&nodes[2].member, 3).unwrap();
    assert!(!fresh.is_started(), "catchup detector stopped consensus");

    // Epoch length = 4 * 5 = 20 blocks/epoch. Receive epoch 2 (block 40) with canonical commit of epoch 1 (block 39)
    // so `fresh` enters state transfer for epochs 0..=1 (`catchup.is_some()`).
    let prev_commit_body = commit_message(1, 39, 0, &b.member, vec![0; 34], 1_000);
    let prev_commit_ev =
        canton_bft_orderer::wire::wrap_versioned(30, &prev_commit_body.encode_to_vec());
    let prev_commit_sig = canton_bft_orderer::wire::sign_message(
        canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedConsensusMessage,
        &b.member,
        &prev_commit_ev,
        &ed25519_dalek::SigningKey::from_bytes(&b.seed),
        &b.key.fingerprint,
    )
    .unwrap();
    let pp2_body = pre_prepare_message(
        2,
        40,
        0,
        &b.member,
        OrderingBlock { proofs: vec![] },
        CanonicalCommitSet {
            canonical_commits: vec![SignedMessage {
                message: prev_commit_ev,
                from: b.member.clone(),
                signature: Some(prev_commit_sig),
            }],
        },
    );
    let pp2_ev = canton_bft_orderer::wire::wrap_versioned(30, &pp2_body.encode_to_vec());
    let pp2_sig = canton_bft_orderer::wire::sign_message(
        canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedConsensusMessage,
        &b.member,
        &pp2_ev,
        &ed25519_dalek::SigningKey::from_bytes(&b.seed),
        &b.key.fingerprint,
    )
    .unwrap();
    fresh
        .on_message(SignedMessage {
            message: pp2_ev,
            from: b.member.clone(),
            signature: Some(pp2_sig),
        })
        .unwrap();
    assert!(!fresh.is_started(), "state transfer must be active");

    // Transfer epoch 0 (blocks 0..20) where block 1 carries a missing batch acked ONLY by [b, c].
    let (missing_id, _) = sample_batch(0, b"state-transfer-missing-batch");
    let acks_bc: Vec<AvailabilityAck> = nodes[1..3]
        .iter()
        .map(|n| AvailabilityAck {
            from: n.member.clone(),
            signature: Some(
                sign_ack(
                    &BatchId(missing_id.clone()),
                    0,
                    &n.member,
                    &ed25519_dalek::SigningKey::from_bytes(&n.seed),
                    &n.key.fingerprint,
                )
                .unwrap(),
            ),
        })
        .collect();
    let certs: Vec<CommitCertificate> = (0..20)
        .map(|block| {
            let proofs = if block == 1 {
                vec![ProofOfAvailability {
                    batch_id: missing_id.clone(),
                    acks: acks_bc.clone(),
                    epoch_number: 0,
                }]
            } else {
                Vec::new()
            };
            let pp_b = pre_prepare_message(
                0,
                block,
                0,
                &b.member,
                OrderingBlock { proofs },
                CanonicalCommitSet {
                    canonical_commits: Vec::new(),
                },
            );
            let pp_ev = canton_bft_orderer::wire::wrap_versioned(30, &pp_b.encode_to_vec());
            let pp_sig = canton_bft_orderer::wire::sign_message(
                canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedConsensusMessage,
                &b.member,
                &pp_ev,
                &ed25519_dalek::SigningKey::from_bytes(&b.seed),
                &b.key.fingerprint,
            )
            .unwrap();
            let pp = SignedMessage {
                message: pp_ev,
                from: b.member.clone(),
                signature: Some(pp_sig),
            };
            let hash = canton_bft_orderer::consensus::block_hash_of_evidence(&pp.message).unwrap();
            let commits: Vec<SignedMessage> = nodes[0..4]
                .iter()
                .map(|n| {
                    let cm = commit_message(0, block, 0, &n.member, hash.clone(), 1_000 + block);
                    let ev = canton_bft_orderer::wire::wrap_versioned(30, &cm.encode_to_vec());
                    let sig = canton_bft_orderer::wire::sign_message(
                        canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedConsensusMessage,
                        &n.member,
                        &ev,
                        &ed25519_dalek::SigningKey::from_bytes(&n.seed),
                        &n.key.fingerprint,
                    )
                    .unwrap();
                    SignedMessage {
                        message: ev,
                        from: n.member.clone(),
                        signature: Some(sig),
                    }
                })
                .collect();
            CommitCertificate {
                pre_prepare: Some(pp),
                commits,
            }
        })
        .collect();

    fresh.on_block_transfer_response(&b.member, certs).unwrap();
    // Catchup advances to epoch 1 (still active!), and release_output asks ALL 4 connected peers
    // (including non-ackers d, e) for `missing_id`.
    let mut asked_peers = BTreeSet::new();
    for (peer, rx) in &mut rxs {
        for msg in drain_availability_messages(rx) {
            if let availability_message::Message::BatchRequest(req) = msg {
                if req.batch_id == missing_id {
                    asked_peers.insert(peer.clone());
                }
            }
        }
    }
    assert_eq!(
        asked_peers.len(),
        4,
        "state-transfer fallback must query all 4 connected peers (got {asked_peers:?})"
    );
}

#[tokio::test]
async fn incoming_receive_stream_delivers_availability_and_broadcast_without_outgoing_connection() {
    use canton_participant::sequencer_connect::AuthKey;
    use canton_proto::com::digitalasset::canton::sequencer::api::v30::{
        sequencer_authentication::{AuthenticateRequest, ChallengeRequest},
        sequencer_authentication_service_client::SequencerAuthenticationServiceClient,
    };
    use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::bft_ordering_service_client::BftOrderingServiceClient;
    use canton_sequencer_server::bft_p2p::{serve_with_options, BftPeerConfig, BftServeOptions};
    use canton_sequencer_server::sequencer_identity::SequencerIdentity;

    let id_a = SequencerIdentity::generate("a");
    let id_b = SequencerIdentity::generate("b");
    let reg = Arc::new(Registry::default());
    for id in [&id_a, &id_b] {
        let sign =
            canton_algo::member_signature::own_ed25519_key(&id.signing_key.spki_der).unwrap();
        let auth = canton_algo::member_signature::own_ed25519_key(&id.authentication_key.spki_der)
            .unwrap();
        reg.insert(canton_sequencer_server::onboarding::Registered {
            member: id.member(),
            signing_keys: vec![sign],
            authentication_keys: vec![auth],
            encryption_keys: Vec::new(),
        });
    }

    let physical = "bfttest::12201111111111111111111111111111111111111111111111111111111111111111";
    let consensus_a = Arc::new(Consensus::new(
        id_a.member(),
        id_a.signing_key.seed(),
        id_a.signing_key.fingerprint.clone(),
        Some(10),
        Arc::clone(&reg),
    ));
    consensus_a.set_nodes(vec![id_a.member(), id_b.member()]);
    consensus_a.set_mempool_batch_wait(false);

    let free_addr = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let addr_a = free_addr();
    let addr_b = free_addr();
    let shutdown = Arc::new(tokio::sync::Notify::new());

    let id_a_text = id_a.to_text();
    let reg_a = Arc::clone(&reg);
    let cons_a = Arc::clone(&consensus_a);
    let shut_a = Arc::clone(&shutdown);
    let phys_a = physical.to_string();
    let srv_a = tokio::spawn(async move {
        let id = SequencerIdentity::from_text(&id_a_text).unwrap();
        serve_with_options(
            addr_a,
            phys_a,
            reg_a,
            &id,
            ("127.0.0.1".into(), u32::from(addr_a.port()), None),
            Some(cons_a),
            String::new(),
            BftServeOptions {
                peers: Vec::new(),
                shutdown: Some(shut_a),
                ..Default::default()
            },
        )
        .await
    });
    let id_b_text = id_b.to_text();
    let reg_b = Arc::clone(&reg);
    let shut_b = Arc::clone(&shutdown);
    let phys_b = physical.to_string();
    let srv_b = tokio::spawn(async move {
        let id = SequencerIdentity::from_text(&id_b_text).unwrap();
        serve_with_options(
            addr_b,
            phys_b,
            reg_b,
            &id,
            ("127.0.0.1".into(), u32::from(addr_b.port()), None),
            None,
            String::new(),
            BftServeOptions {
                peers: Vec::new(),
                shutdown: Some(shut_b),
                ..Default::default()
            },
        )
        .await
    });

    let channel_a = loop {
        match tonic::transport::Endpoint::from_shared(format!("http://{addr_a}"))
            .unwrap()
            .connect()
            .await
        {
            Ok(ch) => break ch,
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    };
    // Ensure server B's auth service is ready before A validates B's advertised endpoint.
    loop {
        if tonic::transport::Endpoint::from_shared(format!("http://{addr_b}"))
            .unwrap()
            .connect()
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let mut auth_cli = SequencerAuthenticationServiceClient::new(channel_a.clone());
    let challenge = auth_cli
        .challenge(ChallengeRequest {
            member: id_b.member(),
            member_protocol_versions: vec![canton_sequencer_server::PROTOCOL_VERSION],
            client_version: "u74-s4-incoming-test".into(),
        })
        .await
        .unwrap()
        .into_inner();
    let sig = id_b
        .authentication_key
        .sign_bytes(&AuthKey::challenge_hash(&challenge.nonce, physical).unwrap());
    let token = auth_cli
        .authenticate(AuthenticateRequest {
            member: id_b.member(),
            signature: Some(sig),
            nonce: challenge.nonce,
        })
        .await
        .unwrap()
        .into_inner()
        .token;

    let (req_tx, req_rx) = tokio::sync::mpsc::channel::<BftOrderingMessage>(16);
    let mut req = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(req_rx));
    let md = req.metadata_mut();
    md.insert("synchronizerid", physical.parse().unwrap());
    md.insert("memberid", id_b.member().parse().unwrap());
    md.insert_bin(
        "authtoken-bin",
        tonic::metadata::MetadataValue::from_bytes(&token),
    );
    let adv_ep = BftPeerConfig {
        address: "127.0.0.1".into(),
        port: u32::from(addr_b.port()),
        tls: None,
    }
    .to_proto(None);
    md.insert_bin(
        "cantonbft-p2p-endpoint-bin",
        tonic::metadata::MetadataValue::from_bytes(&adv_ep.encode_to_vec()),
    );

    let mut bft_cli = BftOrderingServiceClient::new(channel_a);
    let mut resp_stream = bft_cli.receive(req).await.unwrap().into_inner();

    // Send ConnectionOpened and a signed StoreRequest over the incoming stream; A has NO
    // outgoing connection to B and must answer with StoreResponse over `resp_stream`.
    req_tx
        .send(BftOrderingMessage {
            trace_context: String::new(),
            body: Some(canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::BftOrderingMessageBody {
                message: Some(Message::ConnectionOpened(
                    canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::ConnectionOpened {},
                )),
            }),
            sent_by: id_b.member(),
            sent_at: None,
        })
        .await
        .unwrap();
    let (batch_id_bytes, batch) = sample_batch(0, b"incoming-stream-batch");
    let store_req = availability_message::Message::StoreRequest(StoreRequest {
        batch_id: batch_id_bytes.clone(),
        batch: Some(batch),
    });
    let signed_store_req = sign_avail_envelope(
        &id_b.member(),
        id_b.signing_key.seed(),
        &id_b.signing_key.fingerprint,
        store_req,
    );
    req_tx
        .send(BftOrderingMessage {
            trace_context: String::new(),
            body: Some(canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::BftOrderingMessageBody {
                message: Some(Message::AvailabilityMessage(signed_store_req)),
            }),
            sent_by: id_b.member(),
            sent_at: None,
        })
        .await
        .unwrap();

    let mut got_store_resp = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !got_store_resp {
        let msg = tokio::time::timeout(Duration::from_secs(2), resp_stream.message())
            .await
            .expect("timed out waiting for StoreResponse on incoming stream")
            .unwrap()
            .expect("Receive stream closed unexpectedly");
        if let Some(Message::AvailabilityMessage(signed)) = msg.body.and_then(|b| b.message) {
            if let Ok(inner) = canton_bft_orderer::wire::unwrap_versioned(&signed.message, 30) {
                if let Ok(avail) = canton_proto::depth::decode::<AvailabilityMessage>(&inner) {
                    if let Some(availability_message::Message::StoreResponse(sr)) = avail.message {
                        if sr.batch_id == batch_id_bytes {
                            got_store_resp = true;
                        }
                    }
                }
            }
        }
    }
    assert!(
        got_store_resp,
        "server must deliver StoreResponse over incoming Receive response stream"
    );

    // Also verify Consensus::broadcast delivers consensus messages over the incoming stream.
    consensus_a.start_genesis_or_resume().unwrap();
    let mut got_consensus = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !got_consensus {
        let msg = tokio::time::timeout(Duration::from_secs(2), resp_stream.message())
            .await
            .expect("timed out waiting for ConsensusMessage on incoming stream")
            .unwrap()
            .expect("Receive stream closed unexpectedly");
        if matches!(
            msg.body.and_then(|b| b.message),
            Some(Message::ConsensusMessage(_))
        ) {
            got_consensus = true;
        }
    }
    assert!(
        got_consensus,
        "server must deliver Consensus::broadcast messages over incoming Receive response stream"
    );

    drop(req_tx);
    shutdown.notify_waiters();
    let _ = tokio::join!(srv_a, srv_b);
}

#[test]
fn prune_closed_senders_promotes_live_incoming_stream_when_outgoing_closes() {
    let nodes = [mk_node("a", 1), mk_node("b", 2)];
    let reg = build_registry(&nodes);
    let [a, b] = nodes;
    let c = Consensus::new(
        a.member.clone(),
        a.seed,
        a.key.fingerprint.clone(),
        Some(10),
        reg,
    );
    c.set_nodes(vec![a.member, b.member.clone()]);
    c.set_mempool_batch_wait(false);

    let (inc_tx, mut inc_rx) = tokio::sync::mpsc::channel(16);
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel(16);
    c.register_incoming_stream(&b.member, inc_tx);
    c.register_peer(&b.member, out_tx.clone());
    c.add_sender(out_tx);

    // While outgoing is alive, StoreResponse prefers the outgoing stream (not duplicate on incoming).
    let (id1, batch1) = sample_batch(0, b"prefer-outgoing");
    c.on_store_request(
        &b.member,
        StoreRequest {
            batch_id: id1,
            batch: Some(batch1),
        },
    )
    .unwrap();
    assert_eq!(drain_availability_messages(&mut out_rx).len(), 1);
    assert_eq!(drain_availability_messages(&mut inc_rx).len(), 0);

    // Close outgoing stream; prune_closed_senders promotes the live incoming stream.
    drop(out_rx);
    c.prune_closed_senders();

    let (id2, batch2) = sample_batch(0, b"fallback-incoming");
    c.on_store_request(
        &b.member,
        StoreRequest {
            batch_id: id2,
            batch: Some(batch2),
        },
    )
    .unwrap();
    let inc_msgs = drain_availability_messages(&mut inc_rx);
    assert!(
        inc_msgs
            .iter()
            .any(|m| matches!(m, availability_message::Message::StoreResponse(_))),
        "promoted incoming stream must receive StoreResponse after outgoing closes"
    );
}
