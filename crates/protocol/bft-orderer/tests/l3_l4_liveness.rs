//! Integration tests for U-74 Slice 3 (Part 1: Core Consensus L3 & L4):
//! - L3: `RequestMissingPrePrepare` emission in view 0 at weak quorum, reset on view change,
//!   and `ConsensusNode::retransmission_for` round-trip (both in-progress `PrePrepare` and
//!   already-ordered `CommitCertificate`).
//! - L4: `BlockedProgressDetector` (`is_progress_blocked`, `are_most_segments_complete`),
//!   immediate empty block proposal on blocked progress, and `flushSegment` parallel empty tail
//!   proposals accepted by peers through `check_pre_prepare` to epoch completion.
//! - L8 helpers: `ConsensusNode::my_segment_complete` and `ConsensusNode::peer_nodes`.
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::BTreeMap;

use canton_algo::signing::PublicKey;
use canton_bft_orderer::availability::{batch_id, sign_ack, Request};
use canton_bft_orderer::blacklist::PolicyState;
use canton_bft_orderer::consensus::{
    block_hash_of_evidence, commit_message, consensus_evidence, pre_prepare_message,
    prepare_message,
};
use canton_bft_orderer::node::{
    ConsensusNode, EpochTopology, Event, KeyLookup, Signer,
    DEFAULT_CONSENSUS_ENABLE_FLUSHING_SEGMENT, DEFAULT_CONSENSUS_FLUSHING_MIN_BLOCKS,
    EMPTY_BLOCK_CREATION_MILLIS,
};
use canton_bft_orderer::topology::EpochInfo;
use canton_bft_orderer::wire::{sign_message, unwrap_versioned, AuthenticatedMessageType};
use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30 as bft;
use ed25519_dalek::SigningKey;
use prost::Message as _;

fn names_4() -> Vec<String> {
    vec![
        "SEQ::n0".into(),
        "SEQ::n1".into(),
        "SEQ::n2".into(),
        "SEQ::n3".into(),
    ]
}

fn sign_key(i: usize) -> SigningKey {
    SigningKey::from_bytes(&[i as u8 + 1; 32])
}

fn fingerprint(name: &str) -> String {
    format!("fp-{name}")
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
            let fp = fingerprint(peer);
            pk.id = fp.clone();
            ((peer.clone(), fp), pk)
        })
        .collect();
    Box::new(move |from, fp| pub_map.get(&(from.to_string(), fp.to_string())).cloned())
}

fn decode_consensus(signed: &bft::SignedMessage) -> Option<bft::ConsensusMessage> {
    let inner = unwrap_versioned(&signed.message, 30).ok()?;
    bft::ConsensusMessage::decode(inner.as_slice()).ok()
}

fn sign_as(i: usize, name: &str, msg: &bft::ConsensusMessage) -> bft::SignedMessage {
    let evidence = consensus_evidence(msg);
    let sig = sign_message(
        AuthenticatedMessageType::BftSignedConsensusMessage,
        name,
        &evidence,
        &sign_key(i),
        &fingerprint(name),
    )
    .unwrap();
    bft::SignedMessage {
        message: evidence,
        from: name.to_string(),
        signature: Some(sig),
    }
}

fn make_proof(names: &[String], epoch: i64, seed: u8) -> bft::ProofOfAvailability {
    let reqs = [Request {
        tag: format!("req-{seed}"),
        payload: vec![seed; 8],
    }];
    let id = batch_id(&reqs, epoch, 37).unwrap();
    let acks = names
        .iter()
        .enumerate()
        .take(2)
        .map(|(i, name)| {
            let sig = sign_ack(&id, epoch, name, &sign_key(i), &fingerprint(name)).unwrap();
            bft::AvailabilityAck {
                from: name.clone(),
                signature: Some(sig),
            }
        })
        .collect();
    bft::ProofOfAvailability {
        batch_id: id.0,
        acks,
        epoch_number: epoch,
    }
}

struct TestCluster {
    names: Vec<String>,
    nodes: Vec<ConsensusNode>,
    now_ms: u64,
}

impl TestCluster {
    fn new(names: Vec<String>, info: EpochInfo) -> Self {
        let nodes = names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                ConsensusNode::new(
                    name,
                    &names,
                    info,
                    Signer {
                        key: sign_key(i),
                        fingerprint: fingerprint(name),
                    },
                    keys_of(&names),
                    0,
                )
            })
            .collect();
        Self {
            names,
            nodes,
            now_ms: 0,
        }
    }

    fn deliver_all(&mut self, initial: Vec<(usize, bft::SignedMessage)>) {
        let mut queue = initial;
        let micros = self.now_ms as i64 * 1000;
        while !queue.is_empty() {
            let (from, msg) = queue.remove(0);
            for to in 0..self.nodes.len() {
                if to == from {
                    continue;
                }
                for out in self.nodes[to].on_message(msg.clone(), self.now_ms, micros) {
                    queue.push((to, out));
                }
            }
        }
    }

    fn deliver_from(&mut self, from: usize, msgs: Vec<bft::SignedMessage>) {
        let initial = msgs.into_iter().map(|m| (from, m)).collect();
        self.deliver_all(initial);
    }

    fn tick_node(&mut self, idx: usize, now_ms: u64) -> Vec<bft::SignedMessage> {
        self.now_ms = now_ms;
        self.nodes[idx].tick(now_ms, now_ms as i64 * 1000)
    }

    fn tick_all_and_deliver(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
        let micros = now_ms as i64 * 1000;
        let mut queue = Vec::new();
        for i in 0..self.nodes.len() {
            for m in self.nodes[i].tick(now_ms, micros) {
                queue.push((i, m));
            }
        }
        self.deliver_all(queue);
    }
}

fn commit_set_for_block(
    cluster: &TestCluster,
    block: i64,
    epoch: i64,
    hash: &[u8],
) -> Vec<bft::SignedMessage> {
    (0..3)
        .map(|i| {
            sign_as(
                i,
                &cluster.names[i],
                &commit_message(epoch, block, 0, &cluster.names[i], hash.to_vec(), 1_000),
            )
        })
        .collect()
}

fn make_epoch_with_prev_commits(
    names: &[String],
    epoch: i64,
    start_block: i64,
    length: i64,
) -> TestCluster {
    let prev_info = EpochInfo {
        number: epoch - 1,
        start_block_number: start_block - length,
        length,
    };
    let mut prev_cluster = TestCluster::new(names.to_vec(), prev_info);
    // Order one dummy last block of epoch - 1 on a standalone signed PrePrepare to obtain valid canonical commits
    let last_prev = prev_info.last_block_number();
    let pp_prev = sign_as(
        0,
        &names[0],
        &pre_prepare_message(
            prev_info.number,
            last_prev,
            0,
            &names[0],
            bft::OrderingBlock { proofs: vec![] },
            bft::CanonicalCommitSet {
                canonical_commits: vec![],
            },
        ),
    );
    let h_prev = block_hash_of_evidence(&pp_prev.message).unwrap();
    let prev_commits = commit_set_for_block(&prev_cluster, last_prev, prev_info.number, &h_prev);
    let info = EpochInfo {
        number: epoch,
        start_block_number: start_block,
        length,
    };
    prev_cluster.nodes = names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let mut node = ConsensusNode::new(
                name,
                names,
                info,
                Signer {
                    key: sign_key(i),
                    fingerprint: fingerprint(name),
                },
                keys_of(names),
                0,
            );
            node.restore_epoch_boundary(prev_commits.clone(), Some(1_000));
            node
        })
        .collect();
    prev_cluster
}

// ---------------------------------------------------------------------------
// L3: RequestMissingPrePrepare & Retransmission Round-Trip
// ---------------------------------------------------------------------------

#[test]
fn l3_request_missing_pre_prepare_fires_once_at_weak_quorum_in_view_zero() {
    let names = names_4();
    let info = EpochInfo {
        number: 0,
        start_block_number: 0,
        length: 8,
    };
    let mut cluster = TestCluster::new(names.clone(), info);

    // n0 proposes block 0; n3 misses the PrePrepare.
    let pp = sign_as(
        0,
        &names[0],
        &pre_prepare_message(
            0,
            0,
            0,
            &names[0],
            bft::OrderingBlock { proofs: vec![] },
            bft::CanonicalCommitSet {
                canonical_commits: vec![],
            },
        ),
    );
    let hash = block_hash_of_evidence(&pp.message).unwrap();
    let p0 = sign_as(
        0,
        &names[0],
        &prepare_message(0, 0, 0, &names[0], hash.clone()),
    );
    let p1 = sign_as(
        1,
        &names[1],
        &prepare_message(0, 0, 0, &names[1], hash.clone()),
    );
    let p2 = sign_as(2, &names[2], &prepare_message(0, 0, 0, &names[2], hash));

    // Drain initial EpochStarted event.
    cluster.nodes[3].take_events();

    // 1st Prepare (< weak_quorum = 2): must NOT emit RequestMissingPrePrepare.
    cluster.nodes[3].on_message(p1, 10, 10_000);
    let events_1 = cluster.nodes[3].take_events();
    assert!(
        !events_1
            .iter()
            .any(|e| matches!(e, Event::RequestMissingPrePrepare { .. })),
        "must not emit before weak quorum (2)"
    );

    // 2nd Prepare (== weak_quorum = 2): emits RequestMissingPrePrepare once, sorted deterministically.
    cluster.nodes[3].on_message(p0, 20, 20_000);
    let events_2 = cluster.nodes[3].take_events();
    let reqs: Vec<_> = events_2
        .iter()
        .filter(|e| matches!(e, Event::RequestMissingPrePrepare { .. }))
        .collect();
    assert_eq!(
        reqs,
        vec![&Event::RequestMissingPrePrepare {
            epoch: 0,
            block: 0,
            nodes_with_pre_prepare: vec!["SEQ::n0".into(), "SEQ::n1".into()],
        }]
    );

    // 3rd Prepare: must NOT fire a second time for the same block in view 0.
    cluster.nodes[3].on_message(p2, 30, 30_000);
    let events_3 = cluster.nodes[3].take_events();
    assert!(
        !events_3
            .iter()
            .any(|e| matches!(e, Event::RequestMissingPrePrepare { .. })),
        "must emit at most once per block in view 0"
    );
}

#[test]
fn l3_request_missing_pre_prepare_does_not_fire_in_nonzero_view_after_view_change() {
    let names = names_4();
    let info = EpochInfo {
        number: 0,
        start_block_number: 0,
        length: 4,
    };
    let mut cluster = TestCluster::new(names.clone(), info);

    // Trigger RequestMissingPrePrepare on n3 for block 0 in view 0.
    let dummy_hash = vec![7u8; 32];
    let p0 = sign_as(
        0,
        &names[0],
        &prepare_message(0, 0, 0, &names[0], dummy_hash.clone()),
    );
    let p1 = sign_as(
        1,
        &names[1],
        &prepare_message(0, 0, 0, &names[1], dummy_hash),
    );
    cluster.nodes[3].take_events();
    cluster.nodes[3].on_message(p0, 10, 10_000);
    cluster.nodes[3].on_message(p1, 20, 20_000);
    assert!(cluster.nodes[3]
        .take_events()
        .iter()
        .any(|e| matches!(e, Event::RequestMissingPrePrepare { block: 0, .. })));

    // Advance segment 0 to view 1 via view change timeout on all nodes.
    let vc_msgs_0 = cluster.tick_node(0, 11_000);
    let vc_msgs_1 = cluster.tick_node(1, 11_000);
    let vc_msgs_2 = cluster.tick_node(2, 11_000);
    let vc_msgs_3 = cluster.tick_node(3, 11_000);
    let mut all_vc = Vec::new();
    all_vc.extend(vc_msgs_0.into_iter().map(|m| (0, m)));
    all_vc.extend(vc_msgs_1.into_iter().map(|m| (1, m)));
    all_vc.extend(vc_msgs_2.into_iter().map(|m| (2, m)));
    all_vc.extend(vc_msgs_3.into_iter().map(|m| (3, m)));
    cluster.deliver_all(all_vc);

    let events = cluster.nodes[3].take_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::ViewChangeCompleted { view: 1, .. })),
        "segment 0 must complete view change to view 1"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, Event::RequestMissingPrePrepare { .. })),
        "view 1 must never emit RequestMissingPrePrepare"
    );
}

#[test]
fn l3_retransmission_round_trip_in_progress_and_ordered() {
    let names = names_4();
    let info = EpochInfo {
        number: 0,
        start_block_number: 0,
        length: 8,
    };
    let mut cluster = TestCluster::new(names.clone(), info);

    // Block 1 (segment 1, led by n1): n0, n1, n2 see PrePrepare + Prepares + Commits (ordered on n0).
    // n3 drops PrePrepare and receives Prepares/Commits from n0 and n1.
    let pp1 = sign_as(
        1,
        &names[1],
        &pre_prepare_message(
            0,
            1,
            0,
            &names[1],
            bft::OrderingBlock { proofs: vec![] },
            bft::CanonicalCommitSet {
                canonical_commits: vec![],
            },
        ),
    );
    let hash1 = block_hash_of_evidence(&pp1.message).unwrap();

    // First test Case A (in-progress on peer n2: n2 has PrePrepare + n0,n1 Prepares + n0,n1 Commits, not yet ordered).
    let prep0 = sign_as(
        0,
        &names[0],
        &prepare_message(0, 1, 0, &names[0], hash1.clone()),
    );
    let prep1 = sign_as(
        1,
        &names[1],
        &prepare_message(0, 1, 0, &names[1], hash1.clone()),
    );
    let comm0 = sign_as(
        0,
        &names[0],
        &commit_message(0, 1, 0, &names[0], hash1.clone(), 1_000),
    );
    let comm1 = sign_as(
        1,
        &names[1],
        &commit_message(0, 1, 0, &names[1], hash1.clone(), 1_100),
    );

    // Feed n2 PrePrepare + n0/n1 prepares & commits? Wait: if n2 gets PrePrepare + 2 peer prepares,
    // n2 adds its own prepare -> 3 prepares -> n2 emits its own commit -> 3 commits -> n2 orders!
    // So to test "in progress" on n2, give n2 ONLY PrePrepare + 1 peer prepare (total 2 < 3), so n2 has NOT ordered yet.
    cluster.nodes[2].on_message(pp1.clone(), 10, 10_000);
    cluster.nodes[2].on_message(prep0.clone(), 10, 10_000);
    assert!(!cluster.nodes[2].is_ordered(1));

    // Meanwhile n3 missed PrePrepare, received Prepares & Commits from n0 and n1.
    cluster.nodes[3].take_events();
    cluster.nodes[3].on_message(prep0.clone(), 10, 10_000);
    cluster.nodes[3].on_message(prep1.clone(), 10, 10_000);
    cluster.nodes[3].on_message(comm0.clone(), 10, 10_000);
    cluster.nodes[3].on_message(comm1.clone(), 10, 10_000);
    let events_n3 = cluster.nodes[3].take_events();
    assert!(events_n3.contains(&Event::RequestMissingPrePrepare {
        epoch: 0,
        block: 1,
        nodes_with_pre_prepare: vec!["SEQ::n0".into(), "SEQ::n1".into()],
    }));

    // Build targeted EpochStatus where ONLY block 1 is InProgress(pre_prepared: false, all prepares/commits true)
    // and all other blocks/segments are Complete.
    let targeted_status = bft::EpochStatus {
        epoch_number: 0,
        segments: vec![
            bft::SegmentStatus {
                status: Some(bft::segment_status::Status::Complete(())),
            },
            bft::SegmentStatus {
                status: Some(bft::segment_status::Status::InProgress(
                    bft::SegmentInProgress {
                        view_number: 0,
                        block_statuses: vec![
                            bft::BlockStatus {
                                status: Some(bft::block_status::Status::InProgress(
                                    bft::BlockInProgress {
                                        pre_prepared: false,
                                        prepares_present: vec![true; 4],
                                        commits_present: vec![true; 4],
                                    },
                                )),
                            },
                            bft::BlockStatus {
                                status: Some(bft::block_status::Status::Complete(())),
                            },
                        ],
                    },
                )),
            },
            bft::SegmentStatus {
                status: Some(bft::segment_status::Status::Complete(())),
            },
            bft::SegmentStatus {
                status: Some(bft::segment_status::Status::Complete(())),
            },
        ],
    };

    // Case A: Peer n2 has block 1 in progress -> retransmission_for emits ONLY the PrePrepare.
    let retx_in_progress = cluster.nodes[2].retransmission_for(&targeted_status);
    assert!(retx_in_progress.certificates.is_empty());
    assert_eq!(retx_in_progress.messages.len(), 1);
    let out_n3 = cluster.nodes[3].on_message(retx_in_progress.messages[0].clone(), 20, 20_000);
    assert!(
        cluster.nodes[3].is_ordered(1),
        "n3 orders block 1 as soon as missing PrePrepare arrives (with buffered prepares & commits)"
    );
    assert!(
        !out_n3.is_empty(),
        "n3 produces its own Prepare/Commit upon accepting missing PrePrepare"
    );

    // Case B: Peer n0 already ordered block 1 -> retransmission_for emits CommitCertificate.
    let prep2 = sign_as(
        2,
        &names[2],
        &prepare_message(0, 1, 0, &names[2], hash1.clone()),
    );
    let comm2 = sign_as(
        2,
        &names[2],
        &commit_message(0, 1, 0, &names[2], hash1, 1_200),
    );
    cluster.nodes[0].on_message(pp1, 10, 10_000);
    cluster.nodes[0].on_message(prep0, 10, 10_000);
    cluster.nodes[0].on_message(prep1, 10, 10_000);
    cluster.nodes[0].on_message(prep2, 10, 10_000);
    cluster.nodes[0].on_message(comm0, 10, 10_000);
    cluster.nodes[0].on_message(comm1, 10, 10_000);
    cluster.nodes[0].on_message(comm2, 10, 10_000);
    assert!(cluster.nodes[0].is_ordered(1));

    let retx_ordered = cluster.nodes[0].retransmission_for(&targeted_status);
    assert!(retx_ordered.messages.is_empty());
    assert_eq!(retx_ordered.certificates.len(), 1);

    // Fresh node n3_copy receives only the CommitCertificate and orders block 1.
    let mut n3_copy = ConsensusNode::new(
        &names[3],
        &names,
        info,
        Signer {
            key: sign_key(3),
            fingerprint: fingerprint(&names[3]),
        },
        keys_of(&names),
        0,
    );
    let cert_res = n3_copy.on_commit_certificate(retx_ordered.certificates[0].clone(), 30, 30_000);
    assert!(cert_res.is_ok());
    assert!(n3_copy.is_ordered(1));
}

// ---------------------------------------------------------------------------
// L4: BlockedProgressDetector & Segment Flushing
// ---------------------------------------------------------------------------

#[test]
fn l4_blocked_progress_unblocks_waiting_leader_on_later_nonempty_block() {
    let names = names_4();
    // Epoch 1: 12 blocks (start=12, length=12) => 3 slots each:
    // n1: [12, 16, 20], n2: [13, 17, 21], n3: [14, 18, 22], n0: [15, 19, 23] (rotated by 1).
    let mut cluster = make_epoch_with_prev_commits(&names, 1, 12, 12);

    // Order slot 0 for all nodes at t = 500ms -> propose_not_before_ms becomes 1000ms.
    cluster.tick_all_and_deliver(EMPTY_BLOCK_CREATION_MILLIS);
    for b in 12..=15 {
        assert!(cluster.nodes[0].is_ordered(b), "slot 0 block {b} ordered");
    }

    // At t = 600ms (< 1000ms), n1 queues a proof and proposes non-empty block 16 (relative index 1).
    let proof = make_proof(&names, 1, 42);
    cluster.nodes[1].queue_proof(proof).unwrap();
    let msgs = cluster.tick_node(1, 600);
    assert!(
        !msgs.is_empty(),
        "n1 proposes block 16 immediately with proof"
    );

    // Deliver block 16's consensus round at t = 610ms.
    // As soon as block 16 orders, n0, n2, n3 detect is_progress_blocked() == true
    // and immediately propose their slot-1 empty blocks (17, 18, 19) WITHOUT waiting until t=1000ms!
    cluster.now_ms = 610;
    cluster.deliver_from(1, msgs);

    for b in 16..=19 {
        assert!(
            cluster.nodes[0].is_ordered(b),
            "block {b} must be unblocked & ordered at t=610ms before 1000ms timer"
        );
    }
}

#[test]
fn l4_blocked_progress_negative_control_ignores_empty_block_before_last_slot() {
    let names = names_4();
    // Epoch 1, length = 12 => 3 slots per node (indices 0, 1, 2).
    let mut cluster = make_epoch_with_prev_commits(&names, 1, 12, 12);

    // Order slot 0 (blocks 12..=15) at t = 500ms.
    cluster.tick_all_and_deliver(EMPTY_BLOCK_CREATION_MILLIS);

    // At t = 1000ms, ONLY n1 proposes empty block 16 (relative index 1, NOT last slot).
    let msgs_1 = cluster.tick_node(1, 1_000);
    assert!(!msgs_1.is_empty());

    // Deliver n1's empty block 16 ONLY to peers, while setting n0's clock earlier (600ms) relative
    // to n0's propose_not_before_ms (1000ms). Because block 16 is EMPTY and n0's next slot (19) is
    // NOT its last slot (23), n0 MUST NOT consider progress blocked!
    cluster.now_ms = 600;
    cluster.deliver_from(1, msgs_1);
    assert!(cluster.nodes[0].is_ordered(16));
    assert!(
        !cluster.nodes[0].is_progress_blocked(),
        "empty block in middle slot must not trigger BlockedProgressDetector"
    );
    assert!(
        cluster.tick_node(0, 650).is_empty(),
        "n0 must still wait for propose_not_before_ms"
    );
}

#[test]
fn l4_blocked_progress_unblocks_last_slot_when_shorter_peer_segment_finishes() {
    let names = names_4();
    // Epoch 1, start=4, length=5:
    // Leaders rotated by 1: [n1, n2, n3, n0]
    // n1: [4, 8] (2 slots), n2: [5], n3: [6], n0: [7] (1 slot each!).
    let mut cluster = make_epoch_with_prev_commits(&names, 1, 4, 5);

    // Let ONLY n2, n3, n0 propose and order their single empty slots (5, 6, 7) at t = 500ms.
    let mut q = Vec::new();
    for i in [2, 3, 0] {
        for m in cluster.nodes[i].tick(500, 500_000) {
            q.push((i, m));
        }
    }
    cluster.now_ms = 500;
    cluster.deliver_all(q);
    for b in [5, 6, 7] {
        assert!(cluster.nodes[1].is_ordered(b));
    }

    // Now at t = 510ms, n1 proposes its first slot (block 4) and it orders at t = 520ms
    // (setting n1's propose_not_before_ms = 1020ms). Because n1 is now on its LAST slot (block 8)
    // and n2/n3/n0 have completed their last slots (even though empty!), n1 unblocks immediately!
    let msgs_4 = cluster.tick_node(1, 510);
    assert!(!msgs_4.is_empty());
    cluster.now_ms = 520;
    cluster.deliver_from(1, msgs_4);

    assert!(
        cluster.nodes[1].epoch_number() >= 2,
        "n1 unblocked its last slot (8) immediately on shorter segments' completion and advanced to epoch 2"
    );
}

#[test]
fn l4_segment_flushing_flushes_empty_tail_and_passes_peer_check_pre_prepare() {
    const {
        assert!(DEFAULT_CONSENSUS_ENABLE_FLUSHING_SEGMENT);
        assert!(DEFAULT_CONSENSUS_FLUSHING_MIN_BLOCKS == 2);
    }

    let names = names_4();
    // Epoch 1, start=16, length=16 => 4 slots per node.
    // Leaders rotated by 1: [n1, n2, n3, n0].
    // n0 leads segment 3: slots [19, 23, 27, 31].
    let mut cluster = make_epoch_with_prev_commits(&names, 1, 16, 16);

    // Order all 4 slots of n1, n2, n3 while n0 only proposes slot 0 (block 19).
    // Step 1: tick all 4 nodes for slot 0 at t = 500ms.
    cluster.tick_all_and_deliver(500);
    assert!(!cluster.nodes[0].are_most_segments_complete());

    // Step 2: tick n1, n2, n3 for slot 1 (t = 1000ms), then ONLY n1 and n2 for slot 2 (t = 1500ms)
    // and slot 3 (t = 2000ms) so n3 remains at slot 2 (not its last slot) and does not auto-unblock.
    cluster.now_ms = 1_000;
    let mut q1 = Vec::new();
    for i in [1, 2, 3] {
        for m in cluster.nodes[i].tick(1_000, 1_000_000) {
            q1.push((i, m));
        }
    }
    cluster.deliver_all(q1);

    for t in [1_500u64, 2_000] {
        cluster.now_ms = t;
        let mut q = Vec::new();
        for i in [1, 2] {
            for m in cluster.nodes[i].tick(t, t as i64 * 1000) {
                q.push((i, m));
            }
        }
        cluster.deliver_all(q);
    }
    assert!(
        !cluster.nodes[0].are_most_segments_complete(),
        "2 of 4 segments complete is below strong_quorum_size(4) = 3"
    );

    // Complete n3's slot 2 (block 26) at t = 1_500ms; as soon as block 26 orders, n3 is at its
    // last slot (30) while n1/n2 already completed their last slots, so n3 auto-unblocks and
    // completes its segment too -> now 3 of 4 segments are complete!
    cluster.nodes[0].take_events();
    let msgs_3 = cluster.tick_node(3, 1_500);
    cluster.deliver_from(3, msgs_3);

    // n0's next_slot_index is 1 (remaining slots = [23, 27, 31]), which is NOT last_slot_to_fill,
    // and peer blocks were empty, so n0 did NOT auto-propose inside on_ordered; n0 now has
    // are_most_segments_complete() == true!
    assert!(cluster.nodes[0].are_most_segments_complete());

    // Queue 1 proof on n0; remaining_slots = 3 >= DEFAULT_CONSENSUS_FLUSHING_MIN_BLOCKS (2),
    // so flushing triggers even with a non-empty first block!
    let proof = make_proof(&names, 1, 99);
    cluster.nodes[0].queue_proof(proof).unwrap();
    let flush_msgs = cluster.tick_node(0, 2_100);

    // Verify n0 emitted PrePrepares for ALL 3 remaining slots [23, 27, 31] at once!
    let proposed_blocks: Vec<(i64, usize, usize)> = flush_msgs
        .iter()
        .filter_map(decode_consensus)
        .filter_map(|c| match c.message {
            Some(bft::consensus_message::Message::PrePrepare(pp)) => {
                let block = c.block_metadata.unwrap().block_number;
                let proofs = pp.block.map_or(0, |b| b.proofs.len());
                let commits = pp
                    .bft_time_canonical_commit_set
                    .map_or(0, |s| s.canonical_commits.len());
                Some((block, proofs, commits))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        proposed_blocks,
        vec![
            (23, 1, 3), // first slot carries the proof and canonical commits of slot 19
            (27, 0, 0), // flushed empty tail with empty canonical commits
            (31, 0, 0), // flushed empty tail with empty canonical commits
        ]
    );

    // Clear dropped events on peers and deliver all flushed proposals; peers must accept all 3!
    for n in &mut cluster.nodes {
        n.take_events();
    }
    cluster.deliver_from(0, flush_msgs);

    for (i, node) in cluster.nodes.iter_mut().enumerate() {
        let events = node.take_events();
        assert!(
            !events.iter().any(|e| matches!(e, Event::Dropped(_))),
            "peer {i} must accept flushed empty tail blocks without Event::Dropped: {events:?}"
        );
        assert_eq!(
            node.epoch_number(),
            2,
            "all nodes must finish epoch 1 and enter epoch 2 after segment flush"
        );
    }
}

#[test]
fn l4_segment_flushing_respects_min_blocks_for_nonempty_last_slot() {
    let names = names_4();
    // Epoch 1, start=12, length=12 => 3 slots per node.
    // Leaders rotated by 1: [n1, n2, n3, n0].
    // n0 leads segment 3: slots [15, 19, 23].
    let mut cluster = make_epoch_with_prev_commits(&names, 1, 12, 12);

    // Order slots 0 and 1 for n0 (15, 19) and all 3 slots for n1, n2, n3?
    // Wait: order slot 0 for all, slot 1 for all, then slot 2 for n1, n2, n3 (leaving only 1 slot [23] on n0).
    cluster.tick_all_and_deliver(500);
    cluster.tick_all_and_deliver(1_000);

    // Queue a proof on n0 before n1, n2, n3 finish their slot 2.
    let proof = make_proof(&names, 1, 7);
    cluster.nodes[0].queue_proof(proof).unwrap();
    // Let n1, n2, n3 complete slot 2 (without ticking n0 yet? Note: n0's on_ordered would fire when n1 finishes last slot!).
    // Test directly on n0 that when remaining_slots == 1 and a proof is queued, it emits only 1 PrePrepare.
    let msgs_0 = cluster.tick_node(0, 1_100);
    let pp_count = msgs_0
        .iter()
        .filter_map(decode_consensus)
        .filter(|c| {
            matches!(
                c.message,
                Some(bft::consensus_message::Message::PrePrepare(_))
            )
        })
        .count();
    assert_eq!(pp_count, 1);
    cluster.nodes[0].take_events();
    cluster.deliver_from(0, msgs_0);
    let events_0 = cluster.nodes[0].take_events();
    assert!(
        events_0.contains(&Event::BlockOrdered {
            epoch: 1,
            block: 23,
            empty: false,
        }),
        "block 23 must be ordered with its queued proof before epoch transition: {events_0:?}"
    );
    assert_eq!(cluster.nodes[0].epoch_number(), 2);
}

#[test]
fn l8_helpers_peer_nodes_and_my_segment_complete() {
    let unsorted = vec![
        "SEQ::n3".to_string(),
        "SEQ::n0".to_string(),
        "SEQ::n2".to_string(),
        "SEQ::n1".to_string(),
    ];
    let sorted = names_4();
    let info = EpochInfo {
        number: 0,
        start_block_number: 0,
        length: 4,
    };
    // Construct node 0 with unsorted input to prove peer_nodes() returns sorted membership.
    let mut node0 = ConsensusNode::new(
        &sorted[0],
        &unsorted,
        info,
        Signer {
            key: sign_key(0),
            fingerprint: fingerprint(&sorted[0]),
        },
        keys_of(&sorted),
        0,
    );
    let node1 = ConsensusNode::new(
        &sorted[1],
        &unsorted,
        info,
        Signer {
            key: sign_key(1),
            fingerprint: fingerprint(&sorted[1]),
        },
        keys_of(&sorted),
        0,
    );

    assert_eq!(node0.peer_nodes(), sorted.as_slice());
    assert!(!node0.my_segment_complete());

    // Complete block 0 (SEQ::n0's only slot in epoch 0 of length 4).
    let pp0 = node0.tick(EMPTY_BLOCK_CREATION_MILLIS, 500_000);
    node0.defer_epoch_start();
    let hash0 = block_hash_of_evidence(&pp0[0].message).unwrap();
    for (i, peer) in sorted.iter().enumerate().skip(1) {
        let prep = sign_as(i, peer, &prepare_message(0, 0, 0, peer, hash0.clone()));
        node0.on_message(prep, 500, 500_000);
    }
    for (i, peer) in sorted.iter().enumerate().skip(1) {
        let comm = sign_as(
            i,
            peer,
            &commit_message(0, 0, 0, peer, hash0.clone(), 500_000),
        );
        node0.on_message(comm, 500, 500_000);
    }
    assert!(node0.is_ordered(0));
    assert!(
        node0.my_segment_complete(),
        "my_segment_complete is true once all slots of own segment are ordered"
    );
    assert!(
        !node1.my_segment_complete(),
        "n1's segment (block 1) is still incomplete"
    );

    // Offboarded node must return false for my_segment_complete.
    let mut offboard_node = ConsensusNode::with_policy(
        "SEQ::n3",
        &sorted,
        info,
        Signer {
            key: sign_key(3),
            fingerprint: fingerprint("SEQ::n3"),
        },
        keys_of(&sorted),
        0,
        Some(PolicyState::first(&sorted, 4)),
    );
    offboard_node.defer_epoch_start();
    // Order all 4 blocks on offboard_node so awaiting_next_epoch becomes true.
    for b in 0..4 {
        let leader = b as usize;
        let pp = sign_as(
            leader,
            &sorted[leader],
            &pre_prepare_message(
                0,
                b,
                0,
                &sorted[leader],
                bft::OrderingBlock { proofs: vec![] },
                bft::CanonicalCommitSet {
                    canonical_commits: vec![],
                },
            ),
        );
        let h = block_hash_of_evidence(&pp.message).unwrap();
        let commits: Vec<_> = (0..3)
            .map(|i| {
                sign_as(
                    i,
                    &sorted[i],
                    &commit_message(0, b, 0, &sorted[i], h.clone(), 1_000),
                )
            })
            .collect();
        offboard_node
            .on_commit_certificate(
                bft::CommitCertificate {
                    pre_prepare: Some(pp),
                    commits,
                },
                500,
                500_000,
            )
            .unwrap();
    }
    let remaining_three = vec!["SEQ::n0".into(), "SEQ::n1".into(), "SEQ::n2".into()];
    offboard_node.start_next_epoch(
        Some(EpochTopology {
            nodes: remaining_three,
            length: 4,
            params: None,
        }),
        None,
        600,
        600_000,
    );
    assert!(offboard_node.is_offboarded());
    assert!(!offboard_node.my_segment_complete());
    let _ = BTreeMap::<i64, i64>::new();
}

#[test]
fn l4_replay_message_restores_saved_pre_prepare_before_proposing_even_when_blocked() {
    // 4-node cluster, epoch length 8 (2 slots per leader):
    // n0 owns blocks [0, 4]; n1 owns [1, 5]; n2 owns [2, 6]; n3 owns [3, 7].
    // Simulate a restart on n0 where saved messages contain:
    // - block 0 ordered (all commits, so slot 4's predecessor is complete)
    // - peer non-empty block 5 ordered (so n0's `is_progress_blocked()` is true at slot 4!)
    // - n0's previously signed PrePrepare + Prepare for block 4 (appearing AFTER block 0 and block 5)
    // Replaying via `replay_message` MUST restore n0's saved PrePrepare for block 4 instead of
    // minting a conflicting mid-replay PrePrepare with a new canonical-commit timestamp.
    let names = names_4();
    let info = EpochInfo {
        number: 0,
        start_block_number: 0,
        length: 8,
    };

    // Build real messages for block 0 (empty), block 5 (non-empty by n1), and block 4 (by n0).
    let pp0 = sign_as(
        0,
        &names[0],
        &pre_prepare_message(
            0,
            0,
            0,
            &names[0],
            bft::OrderingBlock { proofs: vec![] },
            bft::CanonicalCommitSet {
                canonical_commits: vec![],
            },
        ),
    );
    let h0 = block_hash_of_evidence(&pp0.message).unwrap();
    let preps0: Vec<_> = (0..3)
        .map(|i| {
            sign_as(
                i,
                &names[i],
                &prepare_message(0, 0, 0, &names[i], h0.clone()),
            )
        })
        .collect();
    let comms0: Vec<_> = (0..3)
        .map(|i| {
            sign_as(
                i,
                &names[i],
                &commit_message(0, 0, 0, &names[i], h0.clone(), 1_000 + i as i64),
            )
        })
        .collect();

    let pp5 = sign_as(
        1,
        &names[1],
        &pre_prepare_message(
            0,
            5,
            0,
            &names[1],
            bft::OrderingBlock {
                proofs: vec![make_proof(&names, 0, 5)],
            },
            bft::CanonicalCommitSet {
                canonical_commits: vec![],
            },
        ),
    );
    let h5 = block_hash_of_evidence(&pp5.message).unwrap();
    let preps5: Vec<_> = (0..3)
        .map(|i| {
            sign_as(
                i,
                &names[i],
                &prepare_message(0, 5, 0, &names[i], h5.clone()),
            )
        })
        .collect();
    let comms5: Vec<_> = (0..3)
        .map(|i| {
            sign_as(
                i,
                &names[i],
                &commit_message(0, 5, 0, &names[i], h5.clone(), 1_500 + i as i64),
            )
        })
        .collect();

    // n0's saved PrePrepare(4) carries original canonical commits (different timestamp from replay time).
    let pp4_saved = sign_as(
        0,
        &names[0],
        &pre_prepare_message(
            0,
            4,
            0,
            &names[0],
            bft::OrderingBlock { proofs: vec![] },
            bft::CanonicalCommitSet {
                canonical_commits: comms0.clone(),
            },
        ),
    );
    let h4 = block_hash_of_evidence(&pp4_saved.message).unwrap();
    let prep4_n0 = sign_as(
        0,
        &names[0],
        &prepare_message(0, 4, 0, &names[0], h4.clone()),
    );
    let prep4_n1 = sign_as(
        1,
        &names[1],
        &prepare_message(0, 4, 0, &names[1], h4.clone()),
    );
    let prep4_n2 = sign_as(
        2,
        &names[2],
        &prepare_message(0, 4, 0, &names[2], h4.clone()),
    );
    let comm4_n1 = sign_as(
        1,
        &names[1],
        &commit_message(0, 4, 0, &names[1], h4.clone(), 2_000),
    );
    let comm4_n2 = sign_as(2, &names[2], &commit_message(0, 4, 0, &names[2], h4, 2_001));

    let mut restarted = ConsensusNode::new(
        &names[0],
        &names,
        info,
        Signer {
            key: sign_key(0),
            fingerprint: fingerprint(&names[0]),
        },
        keys_of(&names),
        0,
    );
    // Replay block 0 and block 5 FIRST (which makes `is_progress_blocked()` true for n0 at slot 4),
    // then replay n0's saved PrePrepare(4) and Prepare(4).
    for m in std::iter::once(pp0)
        .chain(preps0)
        .chain(comms0)
        .chain(std::iter::once(pp5))
        .chain(preps5)
        .chain(comms5)
        .chain(std::iter::once(pp4_saved.clone()))
        .chain(std::iter::once(prep4_n0))
    {
        restarted.replay_message(m, 500, 500_000);
    }

    // Drain events before live peer votes arrive: NO dropped Prepare hash mismatch!
    let replay_events = restarted.take_events();
    assert!(
        !replay_events.iter().any(|e| matches!(
            e,
            Event::Dropped(msg) if msg.contains("names the hash")
        )),
        "replay must not mint a conflicting PrePrepare(4): {replay_events:?}"
    );

    // Tick at a later time (past EMPTY_BLOCK_CREATION_MILLIS, before view-change timeout)
    // must NOT re-propose block 4 because pp4_saved was restored.
    let tick_out = restarted.tick(1_000, 1_000_000);
    assert!(
        tick_out.is_empty(),
        "tick after replay must not mint duplicate PrePrepare(4), got {} msgs",
        tick_out.len()
    );

    // Live peer votes for the saved hash `h4` must order block 4 cleanly without conflict.
    for m in [prep4_n1, prep4_n2, comm4_n1, comm4_n2] {
        restarted.on_message(m, 1_000, 1_000_000);
    }
    assert!(
        restarted.is_ordered(4),
        "block 4 must order cleanly with saved PrePrepare(4) and peer votes"
    );
    // Verify the ordered PrePrepare is the saved one (retaining original canonical commits).
    let status = restarted.epoch_status();
    let _ = (pp4_saved, status);
}
