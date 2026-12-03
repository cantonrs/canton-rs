//! Integration tests for U-74 Slice 6 Part B (`bft-orderer` §3 Parity Diffs & Config):
//! - `BftOrdererConfig` Canton 3.7.2 defaults and validation
//! - First block BFT time `Epoch + 1ms` lower bound (`OutputModule.scala:1558-1563`)
//! - Dynamic `2 * topology.len()` future-view window for `ViewChange` and unbounded `NewView`
//!   advancement (`SegmentState.scala:522-553`)
//! - ViewChange completion replay order (votes before `NewView` `PrePrepare`s, discarding queued
//!   `PrePrepare`s, preserving `> view` queued messages) and unbounded `rehydrated_future`
//!   (`SegmentState.scala:448-457, 915-944`)
//! - `Event::BlockStarted` early-fetch trigger and output backpressure epoch gating
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::BTreeMap;

use canton_algo::signing::PublicKey;
use canton_bft_orderer::availability::{batch_id, sign_ack, Request};
use canton_bft_orderer::bft_time::{first_block_bft_time, MINIMUM_BLOCK_TIME_GRANULARITY_MICROS};
use canton_bft_orderer::config::{
    BftOrdererConfig, DEFAULT_AVAILABILITY_MAX_NON_ORDERED_BATCHES_PER_NODE,
    DEFAULT_CONSENSUS_EMPTY_BLOCK_CREATION_TIMEOUT_MS, DEFAULT_CONSENSUS_QUEUE_MAX_SIZE,
    DEFAULT_CONSENSUS_QUEUE_PER_NODE_QUOTA,
    DEFAULT_CONSENSUS_WINDOW_SIZE_FOR_RETRANSMISSION_OF_COMMIT_CERTIFICATES,
    DEFAULT_MAX_MEMPOOL_QUEUE_SIZE, DEFAULT_OUTPUT_BACKPRESSURE_PAUSE_THRESHOLD,
    DEFAULT_OUTPUT_BACKPRESSURE_RESUME_THRESHOLD,
};
use canton_bft_orderer::consensus::{
    block_hash_of_evidence, commit_message, consensus_evidence, pre_prepare_message,
    prepare_message,
};
use canton_bft_orderer::node::{ConsensusNode, Event, KeyLookup, Signer};
use canton_bft_orderer::topology::{strong_quorum_size, EpochInfo};
use canton_bft_orderer::wire::{sign_message, unwrap_versioned, AuthenticatedMessageType};
use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30 as bft;
use ed25519_dalek::SigningKey;
use prost::Message as _;

fn sign_key(i: usize) -> SigningKey {
    SigningKey::from_bytes(&[(i as u8).wrapping_add(11); 32])
}

fn fp(name: &str) -> String {
    format!("fp-{name}")
}

fn make_names(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("SEQ::node{i:02}")).collect()
}

fn keys_of(names: &[String]) -> KeyLookup {
    let pub_map: BTreeMap<(String, String), PublicKey> = names
        .iter()
        .enumerate()
        .map(|(i, peer)| {
            let vk = sign_key(i).verifying_key();
            let mut spki = vec![
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
            ];
            spki.extend_from_slice(&vk.to_bytes());
            let mut pk = canton_algo::member_signature::own_ed25519_key(&spki).unwrap();
            let f = fp(peer);
            pk.id = f.clone();
            ((peer.clone(), f), pk)
        })
        .collect();
    Box::new(move |from, f| pub_map.get(&(from.to_string(), f.to_string())).cloned())
}

fn sign_as(i: usize, name: &str, msg: &bft::ConsensusMessage) -> bft::SignedMessage {
    let evidence = consensus_evidence(msg);
    let sig = sign_message(
        AuthenticatedMessageType::BftSignedConsensusMessage,
        name,
        &evidence,
        &sign_key(i),
        &fp(name),
    )
    .unwrap();
    bft::SignedMessage {
        message: evidence,
        from: name.to_string(),
        signature: Some(sig),
    }
}

fn decode_consensus(signed: &bft::SignedMessage) -> Option<bft::ConsensusMessage> {
    let inner = unwrap_versioned(&signed.message, 30).ok()?;
    bft::ConsensusMessage::decode(inner.as_slice()).ok()
}

fn make_node(i: usize, names: &[String], length: i64, config: BftOrdererConfig) -> ConsensusNode {
    ConsensusNode::with_config(
        &names[i],
        names,
        EpochInfo {
            number: 0,
            start_block_number: 0,
            length,
        },
        Signer {
            key: sign_key(i),
            fingerprint: fp(&names[i]),
        },
        keys_of(names),
        0,
        None,
        config,
    )
}

#[test]
fn bft_orderer_config_matches_canton_defaults_and_validates() {
    let cfg = BftOrdererConfig::default();
    assert_eq!(cfg.max_mempool_queue_size, 10 * 1_024);
    assert_eq!(cfg.max_mempool_queue_size, DEFAULT_MAX_MEMPOOL_QUEUE_SIZE);
    assert_eq!(cfg.consensus_queue_max_size, 10 * 1_024);
    assert_eq!(
        cfg.consensus_queue_max_size,
        DEFAULT_CONSENSUS_QUEUE_MAX_SIZE
    );
    assert_eq!(cfg.consensus_queue_per_node_quota, 1_024);
    assert_eq!(
        cfg.consensus_queue_per_node_quota,
        DEFAULT_CONSENSUS_QUEUE_PER_NODE_QUOTA
    );
    assert_eq!(cfg.consensus_empty_block_creation_timeout_ms, 500);
    assert_eq!(
        cfg.consensus_empty_block_creation_timeout_ms,
        DEFAULT_CONSENSUS_EMPTY_BLOCK_CREATION_TIMEOUT_MS
    );
    assert_eq!(cfg.availability_max_non_ordered_batches_per_node, 1_000);
    assert_eq!(
        cfg.availability_max_non_ordered_batches_per_node,
        DEFAULT_AVAILABILITY_MAX_NON_ORDERED_BATCHES_PER_NODE
    );
    assert_eq!(
        cfg.consensus_window_size_for_retransmission_of_commit_certificates,
        Some(10)
    );
    assert_eq!(
        DEFAULT_CONSENSUS_WINDOW_SIZE_FOR_RETRANSMISSION_OF_COMMIT_CERTIFICATES,
        10
    );
    assert_eq!(
        cfg.output_backpressure_max_buffered_blocks,
        DEFAULT_OUTPUT_BACKPRESSURE_PAUSE_THRESHOLD
    );
    assert_eq!(
        cfg.output_backpressure_resume_blocks,
        DEFAULT_OUTPUT_BACKPRESSURE_RESUME_THRESHOLD
    );
    assert!(cfg.enable_performance_metrics);
    assert!(cfg.validate().is_ok());

    let mut bad = cfg;
    bad.output_backpressure_max_buffered_blocks = 10;
    bad.output_backpressure_resume_blocks = 20;
    assert!(bad.validate().is_err(), "pause < resume must fail validate");
}

#[test]
fn first_block_bft_time_enforces_epoch_plus_one_millisecond_lower_bound() {
    assert_eq!(
        first_block_bft_time(&[]),
        MINIMUM_BLOCK_TIME_GRANULARITY_MICROS
    );
    assert_eq!(first_block_bft_time(&[500]), 1_000);
    assert_eq!(first_block_bft_time(&[2_500]), 2_500);

    let names = make_names(4);
    let mut nodes: Vec<ConsensusNode> = (0..4)
        .map(|i| make_node(i, &names, 4, BftOrdererConfig::default()))
        .collect();
    for n in &mut nodes {
        n.take_events();
    }

    // Leader 0 proposes genesis block 0 (empty canonical commit set) at 500ms.
    let pp0 = nodes[0].tick(500, 100);
    let mut prepares = Vec::new();
    for (idx, n) in nodes.iter_mut().enumerate().skip(1) {
        let mut out = Vec::new();
        for m in &pp0 {
            out.extend(n.on_message(m.clone(), 500, 100 + idx as i64));
        }
        prepares.extend(out);
    }
    let mut commits = Vec::new();
    for (idx, n) in nodes.iter_mut().enumerate() {
        for m in &prepares {
            commits.extend(n.on_message(m.clone(), 500, 200 + idx as i64));
        }
    }
    for m in &commits {
        nodes[0].on_message(m.clone(), 500, 300);
    }
    let output_time = nodes[0].take_events().into_iter().find_map(|e| match e {
        Event::BlockOutput {
            block: 0,
            bft_time_micros,
            previous_known,
            ..
        } => Some((bft_time_micros, previous_known)),
        _ => None,
    });
    assert_eq!(
        output_time,
        Some((1_000, false)),
        "genesis block 0 must emit Epoch + 1ms (1_000us)"
    );
}

#[test]
fn view_change_window_scales_with_topology_and_allows_distant_new_view() {
    // 10 nodes -> window = 2 * 10 = 20 (exceeds old fixed MAX_FUTURE_VIEWS = 16).
    let names10 = make_names(10);
    let mut node10 = make_node(0, &names10, 10, BftOrdererConfig::default());
    node10.take_events();

    let vc_meta = bft::BlockMetadata {
        epoch_number: 0,
        block_number: 0,
    };
    let make_vc = |idx: usize, view: i64| {
        sign_as(
            idx,
            &names10[idx],
            &bft::ConsensusMessage {
                block_metadata: Some(vc_meta),
                view_number: view,
                from: names10[idx].clone(),
                message: Some(bft::consensus_message::Message::ViewChange(
                    bft::ViewChange {
                        consensus_certs: Vec::new(),
                    },
                )),
            },
        )
    };

    // View 19 (<= 20) is accepted (not dropped as distant future view).
    node10.on_message(make_vc(1, 19), 100, 100_000);
    assert!(
        node10
            .take_events()
            .iter()
            .all(|e| !matches!(e, Event::Dropped(_))),
        "view 19 in 10-node cluster (window=20) must be accepted"
    );

    // View 21 (> 20) IS dropped.
    node10.on_message(make_vc(2, 21), 100, 100_000);
    assert!(
        node10
            .take_events()
            .iter()
            .any(|e| matches!(e, Event::Dropped(msg) if msg.contains("distant future view 21"))),
        "view 21 (> 2*10) must be dropped"
    );

    // Now test that a valid NewView advancing directly to view 25 (> 20) is NOT rejected!
    let target_view: i64 = 25;
    let strong = strong_quorum_size(names10.len()); // 7
    let vcs: Vec<bft::SignedMessage> = (0..strong).map(|idx| make_vc(idx, target_view)).collect();
    // Leader of segment 0 in view 25: original leader 0 + 25 mod 10 = 5.
    let nv_leader = 5;
    let pp_empty = sign_as(
        nv_leader,
        &names10[nv_leader],
        &pre_prepare_message(
            0,
            0,
            target_view,
            &names10[nv_leader],
            bft::OrderingBlock { proofs: vec![] },
            bft::CanonicalCommitSet {
                canonical_commits: vec![],
            },
        ),
    );
    let new_view = sign_as(
        nv_leader,
        &names10[nv_leader],
        &bft::ConsensusMessage {
            block_metadata: Some(vc_meta),
            view_number: target_view,
            from: names10[nv_leader].clone(),
            message: Some(bft::consensus_message::Message::NewView(bft::NewView {
                view_changes: vcs,
                pre_prepares: vec![pp_empty],
            })),
        },
    );
    node10.on_message(new_view, 200, 200_000);
    let events = node10.take_events();
    assert!(
        events.iter().any(|e| matches!(
            e,
            Event::ViewChangeCompleted {
                epoch: 0,
                first_block: 0,
                view: 25
            }
        )),
        "valid NewView at view 25 must complete view change past 2*N window; got {events:?}"
    );
}

#[test]
fn view_change_replays_votes_before_pre_prepare_and_uses_unbounded_rehydrated_queue() {
    let names = make_names(4);
    // Tiny per-node quota (= 1) on network future-view queue to prove rehydrated replay bypasses it!
    let cfg = BftOrdererConfig {
        consensus_queue_per_node_quota: 1,
        ..Default::default()
    };
    let mut node0 = make_node(0, &names, 4, cfg);
    node0.take_events();

    let view1: i64 = 1;
    // Leader of segment 0 in view 1 is node 1.
    let pp1 = sign_as(
        1,
        &names[1],
        &pre_prepare_message(
            0,
            0,
            view1,
            &names[1],
            bft::OrderingBlock { proofs: vec![] },
            bft::CanonicalCommitSet {
                canonical_commits: vec![],
            },
        ),
    );
    let pp1_hash = block_hash_of_evidence(&pp1.message).unwrap();

    // Rehydrate 3 future-view messages from node 0 itself (would overflow quota=1 if put in FairBoundedQueue!).
    let self_prepare_v1 = sign_as(
        0,
        &names[0],
        &prepare_message(0, 0, view1, &names[0], pp1_hash.clone()),
    );
    let self_commit_v1 = sign_as(
        0,
        &names[0],
        &commit_message(0, 0, view1, &names[0], pp1_hash.clone(), 5_000),
    );
    // Also a future view 2 commit from node 0 that must survive view 1 completion.
    let self_commit_v2 = sign_as(
        0,
        &names[0],
        &commit_message(0, 0, 2, &names[0], pp1_hash.clone(), 6_000),
    );
    node0.replay_message(self_prepare_v1, 10, 10_000);
    node0.replay_message(self_commit_v1, 10, 10_000);
    node0.replay_message(self_commit_v2, 10, 10_000);
    assert!(
        node0
            .take_events()
            .iter()
            .all(|e| !matches!(e, Event::Dropped(_))),
        "rehydrated future-view messages must not be dropped by FairBoundedQueue quota"
    );

    // Also enqueue network peer votes for view 1 (strong quorum = 3 commits total with self_commit_v1).
    let commit1 = sign_as(
        1,
        &names[1],
        &commit_message(0, 0, view1, &names[1], pp1_hash.clone(), 5_100),
    );
    let commit2 = sign_as(
        2,
        &names[2],
        &commit_message(0, 0, view1, &names[2], pp1_hash, 5_200),
    );
    node0.on_message(commit1, 20, 20_000);
    node0.on_message(commit2, 20, 20_000);

    // Queue a bogus PrePrepare for view 1 from node 0 (wrong proposer) into future queue;
    // SegmentState.completeViewChange must discard queued PrePrepares and only use NewView's PrePrepare!
    let bogus_pp = sign_as(
        3,
        &names[3],
        &pre_prepare_message(
            0,
            0,
            view1,
            &names[3],
            bft::OrderingBlock { proofs: vec![] },
            bft::CanonicalCommitSet {
                canonical_commits: vec![],
            },
        ),
    );
    node0.on_message(bogus_pp, 20, 20_000);

    // Now install NewView for view 1 carrying pp1.
    let vc_meta = bft::BlockMetadata {
        epoch_number: 0,
        block_number: 0,
    };
    let vcs: Vec<bft::SignedMessage> = (0..3)
        .map(|idx| {
            sign_as(
                idx,
                &names[idx],
                &bft::ConsensusMessage {
                    block_metadata: Some(vc_meta),
                    view_number: view1,
                    from: names[idx].clone(),
                    message: Some(bft::consensus_message::Message::ViewChange(
                        bft::ViewChange {
                            consensus_certs: Vec::new(),
                        },
                    )),
                },
            )
        })
        .collect();
    let new_view = sign_as(
        1,
        &names[1],
        &bft::ConsensusMessage {
            block_metadata: Some(vc_meta),
            view_number: view1,
            from: names[1].clone(),
            message: Some(bft::consensus_message::Message::NewView(bft::NewView {
                view_changes: vcs,
                pre_prepares: vec![pp1],
            })),
        },
    );
    let out = node0.on_message(new_view, 30, 30_000);
    let events = node0.take_events();

    // Because rehydrated Prepare+Commit were replayed BEFORE NewView's PrePrepare:
    // 1) node0 must NOT emit a duplicate Prepare or Commit for block 0 in view 1!
    for m in &out {
        if let Some(c) = decode_consensus(m) {
            if matches!(
                c.message,
                Some(bft::consensus_message::Message::Prepare(_))
                    | Some(bft::consensus_message::Message::Commit(_))
            ) {
                panic!("rehydrated self Prepare/Commit must suppress duplicate vote emission, got {c:?}");
            }
        }
    }
    // 2) block 0 immediately orders during complete_view_change because all 3 commits were ready!
    assert!(
        events.iter().any(|e| matches!(
            e,
            Event::BlockOrdered {
                epoch: 0,
                block: 0,
                ..
            }
        )),
        "queued votes replayed before NewView PrePrepare must immediately order block 0; events={events:?}"
    );
}

#[test]
fn non_empty_pre_prepare_emits_block_started_and_output_backpressure_pauses_next_epoch() {
    let names = make_names(4);
    let mut node0 = make_node(0, &names, 8, BftOrdererConfig::default());
    let mut node1 = make_node(1, &names, 8, BftOrdererConfig::default());
    node0.take_events();
    node1.take_events();

    // Order genesis block 0 (must be empty) first so slot 1 (block 4) has valid canonical commits.
    let pp0 = node0.tick(500, 100);
    let mut p0_prepares = Vec::new();
    for m in &pp0 {
        p0_prepares.extend(node1.on_message(m.clone(), 500, 101));
    }
    for idx in 2..4 {
        let mut temp = make_node(idx, &names, 8, BftOrdererConfig::default());
        for m in &pp0 {
            p0_prepares.extend(temp.on_message(m.clone(), 500, 100 + idx as i64));
        }
    }
    let mut commits0 = Vec::new();
    for m in &p0_prepares {
        commits0.extend(node0.on_message(m.clone(), 500, 200));
        commits0.extend(node1.on_message(m.clone(), 500, 201));
    }
    let pp0_hash = block_hash_of_evidence(&pp0[0].message).unwrap();
    let extra_commit = sign_as(
        2,
        &names[2],
        &commit_message(0, 0, 0, &names[2], pp0_hash, 202),
    );
    commits0.push(extra_commit);
    for c in &commits0 {
        node0.on_message(c.clone(), 500, 300);
        node1.on_message(c.clone(), 500, 301);
    }
    node1.take_events();

    // Build a valid proof of availability for epoch 0.
    let reqs = [Request {
        tag: "send".into(),
        payload: b"early-fetch-payload".to_vec(),
    }];
    let bid = batch_id(&reqs, 0, 37).unwrap();
    let acks: Vec<bft::AvailabilityAck> = (0..2)
        .map(|i| bft::AvailabilityAck {
            from: names[i].clone(),
            signature: Some(sign_ack(&bid, 0, &names[i], &sign_key(i), &fp(&names[i])).unwrap()),
        })
        .collect();
    let proof = bft::ProofOfAvailability {
        batch_id: bid.0.clone(),
        acks,
        epoch_number: 0,
    };

    // Node 0 proposes block 4 (slot 1 of segment 0) with that proof -> node 1 emits Event::BlockStarted.
    node0.queue_proof(proof).unwrap();
    let pp4 = node0.tick(1_000, 400_000);
    for m in pp4 {
        node1.on_message(m, 1_000, 400_000);
    }
    let events = node1.take_events();
    assert!(
        events.iter().any(|e| matches!(
            e,
            Event::BlockStarted {
                epoch: 0,
                block: 4,
                batches
            } if batches.len() == 1 && batches[0].id == bid.0
        )),
        "non-empty PrePrepare must emit Event::BlockStarted for early batch prefetch; got {events:?}"
    );

    // Output backpressure pauses automatic epoch advancement when epoch completes.
    let mut nodes: Vec<ConsensusNode> = (0..4)
        .map(|i| make_node(i, &names, 4, BftOrdererConfig::default()))
        .collect();
    nodes[0].set_output_backpressure(true);
    assert!(nodes[0].is_output_backpressure_active());

    let mut queue = std::collections::VecDeque::new();
    for (idx, n) in nodes.iter_mut().enumerate() {
        for m in n.tick(500, 1_000) {
            queue.push_back((idx, m));
        }
    }
    let mut t = 550u64;
    for _ in 0..16 {
        while let Some((from, m)) = queue.pop_front() {
            for (idx, n) in nodes.iter_mut().enumerate() {
                if idx != from {
                    for resp in n.on_message(m.clone(), t, t as i64 * 1_000) {
                        queue.push_back((idx, resp));
                    }
                }
            }
        }
        t += 500;
        for (idx, n) in nodes.iter_mut().enumerate() {
            for m in n.tick(t, t as i64 * 1_000) {
                queue.push_back((idx, m));
            }
        }
        if nodes[0].awaiting_next_epoch() {
            break;
        }
    }
    assert!(
        nodes[0].awaiting_next_epoch(),
        "output backpressure must pause node 0 at epoch boundary"
    );
    assert_eq!(nodes[0].epoch_number(), 0);

    // Releasing backpressure and calling start_next_epoch advances cleanly to epoch 1.
    nodes[0].set_output_backpressure(false);
    let _ = nodes[0].start_next_epoch(None, None, t, t as i64 * 1_000);
    assert_eq!(nodes[0].epoch_number(), 1);
    assert!(!nodes[0].awaiting_next_epoch());
}
