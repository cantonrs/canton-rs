//! Integration tests for U-74 Slice 3 Part 2:
//! - L8 `NodeRoundRobin` peer selection and `3s` / `500ms` / immediate epoch-start cadence
//! - L3 `RequestMissingPrePrepare` official `EpochStatus` builder + 2-peer sender + round-trip
//! - `BftNodeRateLimiter`-modeled token bucket in `retransmission_server`

#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use canton_bft_orderer::node::{ConsensusNode, KeyLookup, Signer};
use canton_bft_orderer::topology::EpochInfo;
use canton_bft_orderer::wire::{
    sign_message, unwrap_versioned, verify_message_signature, AuthenticatedMessageType,
};
use canton_participant::topology_wire::Ed25519Key;
use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
    self as bft, bft_ordering_message_body::Message, retransmission_message, BftOrderingMessage,
    ConsensusMessage,
};
use canton_sequencer_server::bft_p2p::{
    build_missing_pre_prepare_status, verify_signed_message, Consensus, NodeRoundRobin,
    RetransmissionRateLimiter, RetransmissionScheduler, END_OF_EPOCH_RETRANSMISSION_REQUEST_PERIOD,
    RETRANSMISSION_REQUEST_PERIOD,
};
use canton_sequencer_server::onboarding::{Registered, Registry};
use prost::Message as _;

struct NodeIdentity {
    member: String,
    seed: [u8; 32],
    key: ed25519_dalek::SigningKey,
    fingerprint: String,
}

fn make_identity(name: &str, seed_byte: u8) -> NodeIdentity {
    let seed = [seed_byte; 32];
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let fingerprint =
        canton_participant::topology_wire::fingerprint(&key.verifying_key().to_bytes());
    NodeIdentity {
        member: format!("SEQ::{name}::{fingerprint}"),
        seed,
        key,
        fingerprint,
    }
}

fn make_cluster(count: usize, epoch_length: Option<i64>) -> (Vec<NodeIdentity>, Arc<Registry>) {
    let mut ids: Vec<NodeIdentity> = (0..count)
        .map(|i| make_identity(&format!("n{i}"), (i + 1) as u8))
        .collect();
    ids.sort_by(|a, b| a.member.cmp(&b.member));
    let registry = Arc::new(Registry::default());
    for id in &ids {
        let raw = canton_algo::member_signature::own_ed25519_key(
            &Ed25519Key::from_signing_key(id.key.clone()).spki_der,
        )
        .unwrap();
        registry.insert(Registered {
            member: id.member.clone(),
            signing_keys: vec![raw.clone()],
            authentication_keys: vec![raw],
            encryption_keys: Vec::new(),
        });
    }
    let _ = epoch_length;
    (ids, registry)
}

fn key_lookup_for(registry: &Arc<Registry>) -> KeyLookup {
    let reg = Arc::clone(registry);
    Box::new(move |from, fp| {
        reg.get(from)
            .and_then(|r| r.signing_keys.into_iter().find(|k| k.id == fp))
    })
}

fn signed_consensus(by: &NodeIdentity, msg: ConsensusMessage) -> bft::SignedMessage {
    let evidence = canton_bft_orderer::wire::wrap_versioned(30, &msg.encode_to_vec());
    let sig = sign_message(
        AuthenticatedMessageType::BftSignedConsensusMessage,
        &by.member,
        &evidence,
        &by.key,
        &by.fingerprint,
    )
    .unwrap();
    bft::SignedMessage {
        message: evidence,
        from: by.member.clone(),
        signature: Some(sig),
    }
}

fn signed_status(by: &NodeIdentity, status: &bft::EpochStatus) -> bft::SignedMessage {
    let evidence = canton_bft_orderer::wire::wrap_versioned(30, &status.encode_to_vec());
    let sig = sign_message(
        AuthenticatedMessageType::BftSignedRetransmissionMessage,
        &by.member,
        &evidence,
        &by.key,
        &by.fingerprint,
    )
    .unwrap();
    bft::SignedMessage {
        message: evidence,
        from: by.member.clone(),
        signature: Some(sig),
    }
}

fn make_epoch_certificates(
    ids: &[NodeIdentity],
    registry: &Arc<Registry>,
    epoch: i64,
    prev_commits: Vec<bft::SignedMessage>,
) -> Vec<bft::CommitCertificate> {
    let nodes: Vec<String> = ids.iter().map(|id| id.member.clone()).collect();
    let length = nodes.len() as i64 * 2;
    let start_block = epoch * length;
    let info = EpochInfo {
        number: epoch,
        start_block_number: start_block,
        length,
    };
    let mut sim_nodes: Vec<ConsensusNode> = ids
        .iter()
        .map(|id| {
            let mut node = ConsensusNode::new(
                &id.member,
                &nodes,
                info,
                Signer {
                    key: id.key.clone(),
                    fingerprint: id.fingerprint.clone(),
                },
                key_lookup_for(registry),
                0,
            );
            if !prev_commits.is_empty() {
                node.restore_epoch_boundary(prev_commits.clone(), Some(1_000));
            }
            node
        })
        .collect();

    let mut certs = std::collections::BTreeMap::new();
    let mut outbound: Vec<bft::SignedMessage> = Vec::new();
    for step in 1u64..=32 {
        let now_ms = step * 600;
        for node in &mut sim_nodes {
            outbound.extend(node.tick(now_ms, 1_000_000 + (step as i64) * 1_000));
        }
        let batch = std::mem::take(&mut outbound);
        for msg in batch {
            for node in &mut sim_nodes {
                outbound.extend(node.on_message(
                    msg.clone(),
                    now_ms,
                    1_000_000 + (step as i64) * 1_000,
                ));
            }
        }
        for ev in sim_nodes[0].take_events() {
            if let canton_bft_orderer::node::Event::BlockCertified {
                block, certificate, ..
            } = ev
            {
                certs.insert(
                    block,
                    bft::CommitCertificate::decode(certificate.as_slice()).unwrap(),
                );
            }
        }
        if certs.len() == length as usize {
            break;
        }
    }
    assert_eq!(
        certs.len(),
        length as usize,
        "all {length} blocks of epoch {epoch} must certify"
    );
    certs.into_values().collect()
}

fn drain_retransmission_requests(
    rx: &mut tokio::sync::mpsc::Receiver<BftOrderingMessage>,
) -> Vec<bft::SignedMessage> {
    let mut out = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        if let Some(Message::RetransmissionMessage(rm)) = msg.body.and_then(|b| b.message) {
            if let Some(retransmission_message::Message::RetransmissionRequest(req)) = rm.message {
                out.push(req);
            }
        }
    }
    out
}

#[test]
fn node_round_robin_skips_self_and_offsets_by_node_index() {
    let sorted = vec![
        "SEQ::a::1".to_string(),
        "SEQ::b::2".to_string(),
        "SEQ::c::3".to_string(),
        "SEQ::d::4".to_string(),
    ];

    let mut rr_a = NodeRoundRobin::new();
    let mut rr_b = NodeRoundRobin::new();
    let mut rr_c = NodeRoundRobin::new();
    let mut rr_d = NodeRoundRobin::new();

    let seq_a: Vec<_> = (0..6)
        .map(|_| rr_a.next_node("SEQ::a::1", &sorted).unwrap())
        .collect();
    let seq_b: Vec<_> = (0..6)
        .map(|_| rr_b.next_node("SEQ::b::2", &sorted).unwrap())
        .collect();
    let seq_c: Vec<_> = (0..6)
        .map(|_| rr_c.next_node("SEQ::c::3", &sorted).unwrap())
        .collect();
    let seq_d: Vec<_> = (0..6)
        .map(|_| rr_d.next_node("SEQ::d::4", &sorted).unwrap())
        .collect();

    assert_eq!(
        seq_a,
        vec![
            "SEQ::b::2",
            "SEQ::c::3",
            "SEQ::d::4",
            "SEQ::b::2",
            "SEQ::c::3",
            "SEQ::d::4"
        ]
    );
    assert_eq!(
        seq_b,
        vec![
            "SEQ::c::3",
            "SEQ::d::4",
            "SEQ::a::1",
            "SEQ::c::3",
            "SEQ::d::4",
            "SEQ::a::1"
        ]
    );
    assert_eq!(
        seq_c,
        vec![
            "SEQ::d::4",
            "SEQ::a::1",
            "SEQ::b::2",
            "SEQ::d::4",
            "SEQ::a::1",
            "SEQ::b::2"
        ]
    );
    assert_eq!(
        seq_d,
        vec![
            "SEQ::a::1",
            "SEQ::b::2",
            "SEQ::c::3",
            "SEQ::a::1",
            "SEQ::b::2",
            "SEQ::c::3"
        ]
    );

    // Single-node / empty topologies never pick self.
    assert_eq!(rr_a.next_node("SEQ::a::1", &[]), None);
    assert_eq!(
        rr_a.next_node("SEQ::a::1", &["SEQ::a::1".to_string()]),
        None
    );

    // Shrinking topology still skips self cleanly.
    let shrunk = vec!["SEQ::a::1".to_string(), "SEQ::c::3".to_string()];
    assert_eq!(
        rr_a.next_node("SEQ::a::1", &shrunk),
        Some("SEQ::c::3".to_string())
    );
    assert_eq!(
        rr_a.next_node("SEQ::a::1", &shrunk),
        Some("SEQ::c::3".to_string())
    );
}

#[test]
fn retransmission_scheduler_cadence_3s_500ms_and_epoch_start_reset() {
    let nodes = vec![
        "SEQ::a::1".to_string(),
        "SEQ::b::2".to_string(),
        "SEQ::c::3".to_string(),
        "SEQ::d::4".to_string(),
    ];
    let t0 = Instant::now();
    let mut sched = RetransmissionScheduler::new();

    sched.on_epoch_started(t0);
    assert!(!sched.is_end_of_epoch());
    assert_eq!(sched.current_period(), RETRANSMISSION_REQUEST_PERIOD);

    // Immediate epoch-start status due at t0.
    assert_eq!(
        sched.poll_due_peer(t0, "SEQ::a::1", &nodes),
        Some("SEQ::b::2".to_string())
    );
    assert_eq!(
        sched.poll_due_peer(t0 + Duration::from_millis(2999), "SEQ::a::1", &nodes),
        None
    );
    assert_eq!(
        sched.poll_due_peer(t0 + Duration::from_millis(3000), "SEQ::a::1", &nodes),
        Some("SEQ::c::3".to_string())
    );

    // Own segment completes -> switches to 500ms cadence.
    sched.on_segment_complete(t0 + Duration::from_millis(3100));
    assert!(sched.is_end_of_epoch());
    assert_eq!(
        sched.current_period(),
        END_OF_EPOCH_RETRANSMISSION_REQUEST_PERIOD
    );
    assert_eq!(
        sched.poll_due_peer(t0 + Duration::from_millis(3599), "SEQ::a::1", &nodes),
        None
    );
    assert_eq!(
        sched.poll_due_peer(t0 + Duration::from_millis(3600), "SEQ::a::1", &nodes),
        Some("SEQ::d::4".to_string())
    );
    assert_eq!(
        sched.poll_due_peer(t0 + Duration::from_millis(4100), "SEQ::a::1", &nodes),
        Some("SEQ::b::2".to_string())
    );

    // Next epoch starts -> resets to 3s period and triggers immediately.
    let t_next = t0 + Duration::from_millis(4200);
    sched.on_epoch_started(t_next);
    assert!(!sched.is_end_of_epoch());
    assert_eq!(sched.current_period(), RETRANSMISSION_REQUEST_PERIOD);
    assert_eq!(
        sched.poll_due_peer(t_next, "SEQ::a::1", &nodes),
        Some("SEQ::c::3".to_string())
    );
    assert_eq!(
        sched.poll_due_peer(t_next + Duration::from_millis(2999), "SEQ::a::1", &nodes),
        None
    );
    assert_eq!(
        sched.poll_due_peer(t_next + Duration::from_millis(3000), "SEQ::a::1", &nodes),
        Some("SEQ::d::4".to_string())
    );
}

#[test]
fn consensus_tick_sends_single_round_robin_peer_with_3s_500ms_and_immediate_epoch_start() {
    let (ids, registry) = make_cluster(4, Some(8));
    let nodes: Vec<String> = ids.iter().map(|i| i.member.clone()).collect();
    let me = &ids[0];
    let consensus = Consensus::new(
        me.member.clone(),
        me.seed,
        me.fingerprint.clone(),
        Some(8),
        Arc::clone(&registry),
    );
    consensus.set_nodes(nodes);

    let mut rxs = Vec::new();
    for peer in &ids[1..] {
        let (tx, rx) = tokio::sync::mpsc::channel(32);
        consensus.register_peer(&peer.member, tx);
        rxs.push((peer.member.clone(), rx));
    }
    // Also attach a broadcast `add_sender` channel to verify `send_status` routes strictly via
    // `peer_senders` to the single round-robin peer rather than broadcasting on `senders`.
    let (bcast_tx, mut bcast_rx) = tokio::sync::mpsc::channel(32);
    consensus.add_sender(bcast_tx);

    consensus.start_genesis_or_resume().unwrap();
    let t0 = Instant::now();

    // Immediate epoch-start request fires on the first tick at t0 -> only peer 1 (`ids[1]`).
    consensus.tick_at(t0).unwrap();
    assert_eq!(drain_retransmission_requests(&mut rxs[0].1).len(), 1);
    assert_eq!(drain_retransmission_requests(&mut rxs[1].1).len(), 0);
    assert_eq!(drain_retransmission_requests(&mut rxs[2].1).len(), 0);
    assert_eq!(drain_retransmission_requests(&mut bcast_rx).len(), 0);

    // Before 3s elapses: no retransmission request sent.
    consensus.tick_at(t0 + Duration::from_millis(2900)).unwrap();
    for (_, rx) in &mut rxs {
        assert!(drain_retransmission_requests(rx).is_empty());
    }

    // At 3s: next round-robin peer (`ids[2]`) receives 1 request.
    consensus.tick_at(t0 + Duration::from_millis(3000)).unwrap();
    assert_eq!(drain_retransmission_requests(&mut rxs[0].1).len(), 0);
    assert_eq!(drain_retransmission_requests(&mut rxs[1].1).len(), 1);
    assert_eq!(drain_retransmission_requests(&mut rxs[2].1).len(), 0);

    // Build real commit certificates for epoch 0 (blocks 0..8) and complete ONLY `ids[0]`'s segment
    // slots (0 and 4) while leaving other segments incomplete -> triggers 500ms end-of-epoch mode.
    let certs = make_epoch_certificates(&ids, &registry, 0, Vec::new());
    consensus.on_commit_certificate(certs[0].clone()).unwrap();
    assert!(!consensus.is_end_of_epoch_retransmission());
    consensus.on_commit_certificate(certs[4].clone()).unwrap();
    assert!(
        consensus.is_end_of_epoch_retransmission(),
        "completing own segment must switch cadence to 500ms"
    );

    let t_seg = Instant::now();
    consensus
        .tick_at(t_seg + Duration::from_millis(400))
        .unwrap();
    for (_, rx) in &mut rxs {
        assert!(drain_retransmission_requests(rx).is_empty());
    }
    consensus
        .tick_at(t_seg + Duration::from_millis(600))
        .unwrap();
    assert_eq!(drain_retransmission_requests(&mut rxs[0].1).len(), 0);
    assert_eq!(drain_retransmission_requests(&mut rxs[1].1).len(), 0);
    assert_eq!(drain_retransmission_requests(&mut rxs[2].1).len(), 1);

    consensus
        .tick_at(t_seg + Duration::from_millis(1100))
        .unwrap();
    assert_eq!(drain_retransmission_requests(&mut rxs[0].1).len(), 1);
    assert_eq!(drain_retransmission_requests(&mut rxs[1].1).len(), 0);
    assert_eq!(drain_retransmission_requests(&mut rxs[2].1).len(), 0);

    // Finish remaining blocks of epoch 0 -> epoch 1 starts, resetting end-of-epoch mode and making
    // epoch-1 status immediately due.
    for b in [1usize, 2, 3, 5, 6, 7] {
        consensus.on_commit_certificate(certs[b].clone()).unwrap();
    }
    assert!(
        !consensus.is_end_of_epoch_retransmission(),
        "starting epoch 1 must reset end-of-epoch fast polling"
    );
    let t_ep1 = Instant::now();
    consensus.tick_at(t_ep1).unwrap();
    assert_eq!(drain_retransmission_requests(&mut rxs[0].1).len(), 0);
    let reqs_ep1 = drain_retransmission_requests(&mut rxs[1].1);
    assert_eq!(reqs_ep1.len(), 1);
    assert_eq!(drain_retransmission_requests(&mut rxs[2].1).len(), 0);

    let inner = unwrap_versioned(&reqs_ep1[0].message, 30).unwrap();
    let status = bft::EpochStatus::decode(inner.as_slice()).unwrap();
    assert_eq!(status.epoch_number, 1);

    // Verify cadence returned to 3s (600ms is not due yet).
    consensus
        .tick_at(t_ep1 + Duration::from_millis(600))
        .unwrap();
    for (_, rx) in &mut rxs {
        assert!(drain_retransmission_requests(rx).is_empty());
    }
}

#[test]
fn l3_missing_pre_prepare_builds_official_epoch_status_and_sends_to_at_most_two_peers() {
    // 7 nodes -> weak_quorum = 3, allowing RequestMissingPrePrepare with 3 distinct peers and
    // verifying `Random.shuffle(...).take(2)` selects at most 2 distinct peers.
    let (ids, registry) = make_cluster(7, Some(14));
    let nodes: Vec<String> = ids.iter().map(|i| i.member.clone()).collect();
    let me = &ids[0];
    let consensus = Consensus::new(
        me.member.clone(),
        me.seed,
        me.fingerprint.clone(),
        Some(14),
        Arc::clone(&registry),
    );
    consensus.set_nodes(nodes.clone());

    let mut rxs = Vec::new();
    for peer in &ids[1..] {
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        consensus.register_peer(&peer.member, tx);
        rxs.push((peer.member.clone(), rx));
    }
    consensus.start_genesis_or_resume().unwrap();

    // Build valid PrePrepare + Prepares + Commits for block 1 (segment 1 led by `ids[1]`, slots [1, 8]).
    let info = EpochInfo {
        number: 0,
        start_block_number: 0,
        length: 14,
    };
    let mut leader_node = ConsensusNode::new(
        &ids[1].member,
        &nodes,
        info,
        Signer {
            key: ids[1].key.clone(),
            fingerprint: ids[1].fingerprint.clone(),
        },
        key_lookup_for(&registry),
        0,
    );
    let leader_msgs = leader_node.tick(600, 1_000_000);
    let pp = leader_msgs
        .iter()
        .find(|m| canton_sequencer_server::bft_p2p::pbft_discriminator(m) == Some((0, 1, 0, 0)))
        .cloned()
        .unwrap();
    let pp_hash = canton_bft_orderer::consensus::block_hash_of_evidence(&pp.message).unwrap();

    // Feed 3 Prepares for block 1 into `consensus` (weak_quorum(7) = 3) WITHOUT PrePrepare!
    let prepare_senders = [&ids[1], &ids[2], &ids[3]];
    for sender in prepare_senders {
        let prep = signed_consensus(
            sender,
            ConsensusMessage {
                block_metadata: Some(bft::BlockMetadata {
                    epoch_number: 0,
                    block_number: 1,
                }),
                view_number: 0,
                from: sender.member.clone(),
                message: Some(bft::consensus_message::Message::Prepare(bft::Prepare {
                    block_hash: pp_hash.clone(),
                })),
            },
        );
        consensus.on_message(prep).unwrap();
    }

    // Exactly 2 distinct peers among `ids[1..=3]` must receive the signed RetransmissionRequest,
    // and peers outside `nodes_with_pre_prepare` (`ids[4..=6]`) must receive 0.
    let mut asked_peers = Vec::new();
    let mut received_requests = Vec::new();
    for (idx, (peer_id, rx)) in rxs.iter_mut().enumerate() {
        let reqs = drain_retransmission_requests(rx);
        if idx < 3 {
            if !reqs.is_empty() {
                assert_eq!(reqs.len(), 1);
                asked_peers.push(peer_id.clone());
                received_requests.push(reqs.into_iter().next().unwrap());
            }
        } else {
            assert!(
                reqs.is_empty(),
                "peer {peer_id} not in nodes_with_pre_prepare must not be asked"
            );
        }
    }
    assert_eq!(
        asked_peers.len(),
        2,
        "must select at most 2 distinct peers from nodes_with_pre_prepare: {asked_peers:?}"
    );
    assert_eq!(asked_peers.iter().collect::<BTreeSet<_>>().len(), 2);

    // Verify official signature and exact EpochStatus shape (`prePrepareRetransmissionMessage`).
    let req = &received_requests[0];
    verify_signed_message(
        &registry,
        AuthenticatedMessageType::BftSignedRetransmissionMessage,
        req,
    )
    .unwrap();
    let sig = req.signature.as_ref().unwrap();
    let own_pub = canton_algo::member_signature::own_ed25519_key(
        &Ed25519Key::from_signing_key(me.key.clone()).spki_der,
    )
    .unwrap();
    verify_message_signature(
        AuthenticatedMessageType::BftSignedRetransmissionMessage,
        &me.member,
        &req.message,
        sig,
        &own_pub,
    )
    .unwrap();

    let status =
        bft::EpochStatus::decode(unwrap_versioned(&req.message, 30).unwrap().as_slice()).unwrap();
    assert_eq!(status.epoch_number, 0);
    assert_eq!(status.segments.len(), 7);
    for (si, seg) in status.segments.iter().enumerate() {
        if si == 1 {
            let Some(bft::segment_status::Status::InProgress(in_prog)) = &seg.status else {
                panic!("target segment 1 must be InProgress");
            };
            assert_eq!(in_prog.view_number, 0);
            assert_eq!(in_prog.block_statuses.len(), 2);
            let Some(bft::block_status::Status::InProgress(b1)) = &in_prog.block_statuses[0].status
            else {
                panic!("target slot 0 (block 1) must be InProgress");
            };
            assert!(!b1.pre_prepared);
            assert_eq!(b1.prepares_present, vec![true; 7]);
            assert_eq!(b1.commits_present, vec![true; 7]);
            assert!(matches!(
                in_prog.block_statuses[1].status,
                Some(bft::block_status::Status::Complete(()))
            ));
        } else {
            assert!(
                matches!(seg.status, Some(bft::segment_status::Status::Complete(()))),
                "non-target segment {si} must be Complete"
            );
        }
    }

    // Negative check on helper: unknown block returns None.
    let epoch = canton_bft_orderer::epoch::Epoch::new(info, &nodes);
    assert!(build_missing_pre_prepare_status(0, &epoch, 7, 999).is_none());

    // Full L3 round-trip: `ids[1]` holds `pp` and answers `req` via `answer_retransmission_at`
    // sending ONLY the missing `PrePrepare` back to `ids[0]`.
    let responder = Consensus::new(
        ids[1].member.clone(),
        ids[1].seed,
        ids[1].fingerprint.clone(),
        Some(14),
        Arc::clone(&registry),
    );
    responder.set_nodes(nodes);
    let (tx_to_n0, mut rx_n0) = tokio::sync::mpsc::channel(16);
    responder.register_peer(&me.member, tx_to_n0);
    responder.start_genesis_or_resume().unwrap();
    responder.on_message(pp).unwrap();
    // Drain responder's own Prepare broadcast from on_message(pp) before checking retransmission output.
    while rx_n0.try_recv().is_ok() {}

    let sent = responder
        .answer_retransmission_at(req, Instant::now())
        .unwrap();
    assert_eq!(
        sent, 1,
        "only the missing PrePrepare should be retransmitted"
    );
    let mut retransmitted_msgs = Vec::new();
    while let Ok(msg) = rx_n0.try_recv() {
        if let Some(Message::ConsensusMessage(signed)) = msg.body.and_then(|b| b.message) {
            retransmitted_msgs.push(signed);
        }
    }
    assert_eq!(retransmitted_msgs.len(), 1);
    assert_eq!(
        canton_sequencer_server::bft_p2p::pbft_discriminator(&retransmitted_msgs[0]),
        Some((0, 1, 0, 0)),
        "retransmitted message must be PrePrepare for block 1"
    );

    // Feeding the retransmitted PrePrepare completes `ids[0]`'s own prepare emission.
    consensus.on_message(retransmitted_msgs.remove(0)).unwrap();
}

#[test]
fn token_bucket_rate_limiter_allows_500ms_polling_and_l3_bursts_while_throttling_floods() {
    let t0 = Instant::now();
    let mut limiter = RetransmissionRateLimiter::default();

    // Steady 500ms end-of-epoch polling (2 req/s < 2.333 req/s sustained) must NEVER be dropped.
    for step in 0..=20 {
        let now = t0 + Duration::from_millis(step * 500);
        assert!(
            limiter.check_and_update_rate("SEQ::peer-a::1", now),
            "500ms polling at step {step} must be allowed"
        );
    }

    // Burst up to maxBurst = 6.0 * (1/3 + 2) = 14.0 is allowed, 15th at the same instant is dropped.
    let burst_t = t0 + Duration::from_secs(60);
    for i in 0..14 {
        assert!(
            limiter.check_and_update_rate("SEQ::peer-burst::2", burst_t),
            "burst request {i} of 14 must be allowed"
        );
    }
    assert!(
        !limiter.check_and_update_rate("SEQ::peer-burst::2", burst_t),
        "15th immediate burst request must be throttled"
    );

    // Independent per-peer bucket: flooding `peer-burst` does not affect `peer-other`.
    assert!(limiter.check_and_update_rate("SEQ::peer-other::3", burst_t));

    // After 500ms (~1.167 tokens refilled, approved_tasks = 14 - 1.167 = 12.833 < 14), 2 requests
    // pass (13.833, 14.833) and the 3rd at the same instant is throttled.
    let refill_t = burst_t + Duration::from_millis(500);
    assert!(limiter.check_and_update_rate("SEQ::peer-burst::2", refill_t));
    assert!(limiter.check_and_update_rate("SEQ::peer-burst::2", refill_t));
    assert!(!limiter.check_and_update_rate("SEQ::peer-burst::2", refill_t));

    // End-to-end check on `Consensus::answer_retransmission_at`: 500ms polling answers every request,
    // while an abusive flood > 14 requests is dropped with Ok(0).
    let (ids, registry) = make_cluster(4, Some(8));
    let nodes: Vec<String> = ids.iter().map(|i| i.member.clone()).collect();
    let responder = Consensus::new(
        ids[0].member.clone(),
        ids[0].seed,
        ids[0].fingerprint.clone(),
        Some(8),
        Arc::clone(&registry),
    );
    responder.set_nodes(nodes);
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    responder.register_peer(&ids[1].member, tx);
    responder.start_genesis_or_resume().unwrap();
    let cert0 = make_epoch_certificates(&ids, &registry, 0, Vec::new())
        .into_iter()
        .next()
        .unwrap();
    responder.on_commit_certificate(cert0).unwrap();

    // Build an EpochStatus reporting block 0 incomplete so `responder` always has cert0 to answer.
    let status = bft::EpochStatus {
        epoch_number: 0,
        segments: vec![bft::SegmentStatus {
            status: Some(bft::segment_status::Status::InProgress(
                bft::SegmentInProgress {
                    view_number: 0,
                    block_statuses: vec![bft::BlockStatus {
                        status: Some(bft::block_status::Status::InProgress(
                            bft::BlockInProgress {
                                pre_prepared: false,
                                prepares_present: vec![false; 4],
                                commits_present: vec![false; 4],
                            },
                        )),
                    }],
                },
            )),
        }],
    };
    let req_from_1 = signed_status(&ids[1], &status);
    let srv_t0 = Instant::now();
    for step in 0..4 {
        let count = responder
            .answer_retransmission_at(&req_from_1, srv_t0 + Duration::from_millis(step * 500))
            .unwrap();
        assert_eq!(count, 1, "500ms request #{step} must be answered");
    }
    while rx.try_recv().is_ok() {}

    let req_from_2 = signed_status(&ids[2], &status);
    let (tx2, mut rx2) = tokio::sync::mpsc::channel(64);
    responder.register_peer(&ids[2].member, tx2);
    let flood_t = srv_t0 + Duration::from_secs(10);
    let mut answered_flood = 0usize;
    for _ in 0..20 {
        answered_flood += responder
            .answer_retransmission_at(&req_from_2, flood_t)
            .unwrap();
    }
    assert_eq!(
        answered_flood, 14,
        "burst capped at 14, remaining 6 dropped"
    );
    while rx2.try_recv().is_ok() {}
}
