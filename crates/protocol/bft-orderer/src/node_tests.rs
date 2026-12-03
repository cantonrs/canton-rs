use super::*;
use crate::consensus::{
    block_hash_of_evidence, commit_message, pre_prepare_message, prepare_message,
};
use crate::wire::verify_message_signature;
use prost::Message;

/// The keys of `names` as the cluster signs: node i has the seed `[i + 1; 32]` and the fingerprint `fp-<name>`.
fn keys_of(names: &[String]) -> KeyLookup {
    let names = names.to_vec();
    Box::new(move |from, fp| {
        let i = names.iter().position(|n| n == from)?;
        (fp == format!("fp-{from}")).then(|| {
            crate::wire::test_key(
                &ed25519_dalek::SigningKey::from_bytes(&[i as u8 + 1; 32]).verifying_key(),
                Some(fp),
            )
        })
    })
}

/// Which messages a node never gets.
type LostMessages = fn(&bft::SignedMessage) -> bool;

struct Cluster {
    /// Nodes that are away: they neither tick nor receive.
    dead: Vec<bool>,
    nodes: Vec<ConsensusNode>,
    keys: Vec<ed25519_dalek::VerifyingKey>,
    names: Vec<String>,
    /// Messages in flight: (sender index, message).
    bus: Vec<(usize, bft::SignedMessage)>,
    now_ms: u64,
    delivered: usize,
    /// Messages that never reach a node: (receiver, which messages).
    lost: Vec<(usize, LostMessages)>,
}

impl Cluster {
    fn new(names: &[&str], info: EpochInfo) -> Self {
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let mut nodes = Vec::new();
        let mut keys = Vec::new();
        for (i, n) in names.iter().enumerate() {
            let key = ed25519_dalek::SigningKey::from_bytes(&[i as u8 + 1; 32]);
            keys.push(key.verifying_key());
            nodes.push(ConsensusNode::new(
                n,
                &names,
                info,
                Signer {
                    key,
                    fingerprint: format!("fp-{n}"),
                },
                keys_of(&names),
                0,
            ));
        }
        let dead = vec![false; nodes.len()];
        Self {
            nodes,
            keys,
            names,
            bus: Vec::new(),
            now_ms: 0,
            delivered: 0,
            dead,
            lost: Vec::new(),
        }
    }

    /// Moves the clock by `ms` and delivers everything until the bus is empty. Every signature is checked the way a peer checks it.
    fn run(&mut self, ms: u64) {
        for _ in 0..ms / 50 {
            self.now_ms += 50;
            let micros = self.now_ms as i64 * 1000;
            for i in 0..self.nodes.len() {
                if self.dead[i] {
                    continue;
                }
                for m in self.nodes[i].tick(self.now_ms, micros) {
                    self.bus.push((i, m));
                }
            }
            while !self.bus.is_empty() {
                let (from, m) = self.bus.remove(0);
                let sender = self.names.iter().position(|n| *n == m.from).unwrap();
                assert_eq!(sender, from);
                verify_message_signature(
                    AuthenticatedMessageType::BftSignedConsensusMessage,
                    &m.from,
                    &m.message,
                    m.signature.as_ref().unwrap(),
                    &crate::wire::test_key(&self.keys[sender], Some(&format!("fp-{}", m.from))),
                )
                .expect("what a node sends verifies for its peers");
                for to in 0..self.nodes.len() {
                    if to != from
                        && !self.dead[to]
                        && !self.lost.iter().any(|(t, lose)| *t == to && lose(&m))
                    {
                        self.delivered += 1;
                        for out in self.nodes[to].on_message(m.clone(), self.now_ms, micros) {
                            self.bus.push((to, out));
                        }
                    }
                }
            }
        }
    }
}

fn info() -> EpochInfo {
    EpochInfo {
        number: 3,
        start_block_number: 60,
        length: 12,
    }
}

#[test]
fn the_others_change_the_view_of_a_segment_whose_leader_is_away_and_go_on() {
    // four nodes (strong quorum 3), epoch of 12 blocks, one segment per node; "SEQ::d" never answers
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    for node in &mut c.nodes {
        node.set_view_change_timeout(2_000, 0);
    }
    c.dead[3] = true;
    let d_segment = c.nodes[0].epoch.segment_of("SEQ::d").unwrap().slots.clone();
    c.run(4_000);
    let mut started = Vec::new();
    let mut completed = 0;
    let mut ordered = Vec::new();
    for i in 0..3 {
        for e in c.nodes[i].take_events() {
            match e {
                Event::ViewChangeStarted {
                    first_block,
                    view,
                    leader,
                    ..
                } => started.push((i, first_block, view, leader)),
                Event::ViewChangeCompleted { .. } => completed += 1,
                Event::BlockOrdered {
                    epoch: 3, block, ..
                } => ordered.push((i, block)),
                _ => {}
            }
        }
    }
    // the three alive nodes moved the segment of d to view 1, led by the next leader of the list
    for i in 0..3 {
        assert!(
            started
                .iter()
                .any(|(n, first, view, _)| *n == i && *first == d_segment[0] && *view == 1),
            "node {i} started the view change of d's segment: {started:?}"
        );
    }
    assert!(completed >= 3, "every alive node finished it");
    // and every alive node ordered all twelve blocks of the epoch, d's among them (empty blocks of the new view)
    for i in 0..3 {
        let mut mine: Vec<i64> = ordered
            .iter()
            .filter(|(n, _)| *n == i)
            .map(|(_, b)| *b)
            .collect();
        mine.sort();
        assert_eq!(
            mine,
            (60..72).collect::<Vec<i64>>(),
            "node {i} ordered the whole epoch"
        );
    }
}

#[test]
fn a_leader_with_an_available_batch_proposes_it_without_waiting_for_the_empty_block_timer() {
    let names: Vec<String> = ["SEQ::a", "SEQ::b", "SEQ::c"]
        .iter()
        .map(|n| n.to_string())
        .collect();
    let key = ed25519_dalek::SigningKey::from_bytes(&[2u8; 32]);
    let mut node = ConsensusNode::new(
        "SEQ::b",
        &names,
        info(),
        Signer {
            key,
            fingerprint: "fp-b".into(),
        },
        keys_of(&names),
        0,
    );
    // nothing to order and the empty block is not due yet: no proposal
    assert!(node.tick(10, 10_000).is_empty());
    node.queue_proof(bft::ProofOfAvailability {
        batch_id: vec![1; 34],
        acks: vec![bft::AvailabilityAck {
            from: "SEQ::b".into(),
            signature: None,
        }],
        epoch_number: 3,
    })
    .unwrap();
    let sent = node.tick(20, 20_000);
    let proposal = sent
        .iter()
        .filter_map(ConsensusNode::decode_consensus)
        .find_map(|c| match c.message {
            Some(bft::consensus_message::Message::PrePrepare(p)) => Some(p),
            _ => None,
        })
        .expect("the leader proposes");
    assert_eq!(
        proposal.block.unwrap().proofs.len(),
        1,
        "the proposal names the batch"
    );
}

#[test]
fn a_certificate_has_to_hold_what_the_official_validator_demands() {
    let c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    let leader = &c.nodes[0];
    let block = 60;
    let pre_prepare = leader.sign(&pre_prepare_message(
        3,
        block,
        0,
        "SEQ::a",
        bft::OrderingBlock { proofs: vec![] },
        bft::CanonicalCommitSet {
            canonical_commits: vec![],
        },
    ));
    let hash = block_hash_of_evidence(&pre_prepare.message).unwrap();
    let prepare_by = |i: usize, hash: Vec<u8>, view: i64, block: i64| {
        c.nodes[i].sign(&prepare_message(3, block, view, &c.names[i], hash))
    };
    let cert = |prepares: Vec<bft::SignedMessage>| bft::ConsensusCertificate {
        certificate: Some(bft::consensus_certificate::Certificate::PrepareCertificate(
            bft::PrepareCertificate {
                pre_prepare: Some(pre_prepare.clone()),
                prepares,
            },
        )),
    };
    // a strong quorum (3 of 4) of prepares of view 0 for the proposal: it holds in view 1
    let good = cert(vec![
        prepare_by(0, hash.clone(), 0, block),
        prepare_by(1, hash.clone(), 0, block),
        prepare_by(2, hash.clone(), 0, block),
    ]);
    assert_eq!(leader.verify_certificate(&good, 1), Ok(()));
    // a quorum that is too small, a wrong hash, a repeated sender, another block, a view that is not before the new one
    let few = cert(vec![
        prepare_by(0, hash.clone(), 0, block),
        prepare_by(1, hash.clone(), 0, block),
    ]);
    assert!(leader
        .verify_certificate(&few, 1)
        .unwrap_err()
        .contains("at least 3"));
    let wrong_hash = cert(vec![
        prepare_by(0, hash.clone(), 0, block),
        prepare_by(1, hash.clone(), 0, block),
        prepare_by(2, vec![1, 2, 3], 0, block),
    ]);
    assert!(leader
        .verify_certificate(&wrong_hash, 1)
        .unwrap_err()
        .contains("non-matching hash"));
    let twice = cert(vec![
        prepare_by(0, hash.clone(), 0, block),
        prepare_by(0, hash.clone(), 0, block),
        prepare_by(1, hash.clone(), 0, block),
    ]);
    assert!(leader
        .verify_certificate(&twice, 1)
        .unwrap_err()
        .contains("more than one"));
    let other_block = cert(vec![
        prepare_by(0, hash.clone(), 0, block),
        prepare_by(1, hash.clone(), 0, block),
        prepare_by(2, hash, 0, block + 1),
    ]);
    assert!(leader
        .verify_certificate(&other_block, 1)
        .unwrap_err()
        .contains("wrong block"));
    assert!(leader
        .verify_certificate(&good, 0)
        .unwrap_err()
        .contains("not before"));
    assert!(leader
        .verify_certificate(&cert(vec![]), 1)
        .unwrap_err()
        .contains("without"));
}

#[test]
fn a_leader_that_needed_a_view_change_sits_out_the_next_epoch() {
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    for node in &mut c.nodes {
        node.set_view_change_timeout(2_000, 0);
    }
    c.dead[3] = true;
    c.run(8_000);
    let mut changes: Vec<(i64, i64)> = Vec::new();
    let mut epoch4_blocks = std::collections::BTreeSet::new();
    for e in c.nodes[0].take_events() {
        match e {
            Event::ViewChangeStarted {
                epoch, first_block, ..
            } => changes.push((epoch, first_block)),
            Event::BlockOrdered {
                epoch: 4, block, ..
            } => {
                epoch4_blocks.insert(block);
            }
            _ => {}
        }
    }
    // epoch 3: d led a segment and the others moved it to a new view; epoch 4: d is blacklisted, it leads nothing, and no view change is needed
    assert!(
        changes.iter().any(|(e, _)| *e == 3),
        "d's segment changed its view in epoch 3: {changes:?}"
    );
    assert!(
        !changes.iter().any(|(e, _)| *e == 4),
        "no view change in epoch 4: {changes:?}"
    );
    assert_eq!(
        epoch4_blocks,
        (72..84).collect(),
        "the others ordered all of epoch 4"
    );
    assert!(c.nodes[0].epoch.info.number >= 5);
    // the epoch after (5) is the one d is back on trial in: the node computed the same leader lists as the official nodes would
    assert!(c.nodes[0].policy.blacklist.contains_key("SEQ::d"));
}

#[test]
fn a_restarted_leader_does_not_propose_a_slot_that_already_has_a_proposal() {
    // a node restarted in the middle of an epoch learns its earlier proposals again from the peers' retransmission: it must not make a second proposal for them
    let names: Vec<String> = ["SEQ::a", "SEQ::b", "SEQ::c"]
        .iter()
        .map(|n| n.to_string())
        .collect();
    let key = ed25519_dalek::SigningKey::from_bytes(&[2u8; 32]);
    let mut node = ConsensusNode::new(
        "SEQ::b",
        &names,
        info(),
        Signer {
            key,
            fingerprint: "fp-b".into(),
        },
        keys_of(&names),
        0,
    );
    let slots = node.epoch.segment_of("SEQ::b").unwrap().slots.clone();
    // its own proposal for its first slot, as the others would send it back
    let earlier = node.sign(&pre_prepare_message(
        3,
        slots[0],
        0,
        "SEQ::b",
        bft::OrderingBlock { proofs: vec![] },
        bft::CanonicalCommitSet {
            canonical_commits: vec![],
        },
    ));
    node.on_message(earlier, 10, 10_000);
    assert!(node
        .blocks
        .get(&slots[0])
        .is_some_and(|b| b.pre_prepare.is_some()));
    // its clock runs far past the time it would propose
    let sent = node.tick(5_000, 5_000_000);
    let again = sent.iter().any(|m| {
        unwrap_versioned(&m.message, 30)
            .ok()
            .and_then(|i| bft::ConsensusMessage::decode(i.as_slice()).ok())
            .is_some_and(|c| {
                matches!(
                    c.message,
                    Some(bft::consensus_message::Message::PrePrepare(_))
                ) && c.block_metadata.is_some_and(|m| m.block_number == slots[0])
            })
    });
    assert!(!again, "no second proposal for a slot that has one");
    // the next slot waits for the first one to be ordered
    assert!(sent.is_empty());
}

#[test]
fn three_nodes_order_the_blocks_of_an_epoch_and_go_on_to_the_next() {
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c"], info());
    // 12 blocks, each leader proposes four, 500 ms apart: a few seconds
    c.run(6_000);
    for node in &mut c.nodes {
        let ordered: Vec<i64> = node
            .take_events()
            .into_iter()
            .filter_map(|e| match e {
                Event::BlockOrdered {
                    epoch: 3,
                    block,
                    empty: true,
                } => Some(block),
                _ => None,
            })
            .collect();
        let mut sorted = ordered.clone();
        sorted.sort();
        assert_eq!(
            sorted,
            (60..72).collect::<Vec<i64>>(),
            "every node ordered all the blocks of epoch 3"
        );
        // and went on: epoch 4 started at block 72
        assert!(node.epoch().info.number >= 4);
    }
}

#[test]
fn a_node_that_does_not_answer_stops_the_cluster_of_three() {
    // the strong quorum of three nodes is three: without the vote of one of them nothing is ordered
    let names = ["SEQ::a", "SEQ::b", "SEQ::c"];
    let mut c = Cluster::new(&names, info());
    let silent = 2;
    for _ in 0..40 {
        c.now_ms += 50;
        let micros = c.now_ms as i64 * 1000;
        for i in 0..2 {
            for m in c.nodes[i].tick(c.now_ms, micros) {
                c.bus.push((i, m));
            }
        }
        while !c.bus.is_empty() {
            let (from, m) = c.bus.remove(0);
            for to in 0..2 {
                if to != from && to != silent {
                    for out in c.nodes[to].on_message(m.clone(), c.now_ms, micros) {
                        c.bus.push((to, out));
                    }
                }
            }
        }
    }
    assert!(c.nodes[0]
        .take_events()
        .iter()
        .all(|e| !matches!(e, Event::BlockOrdered { .. })));
}

#[test]
fn a_pre_prepare_of_a_node_that_does_not_lead_the_block_is_dropped() {
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c"], info());
    c.nodes[0].take_events();
    // epoch 3 rotates by 0: a leads 60, b leads 61; b sends a pre-prepare for 60
    let forged = {
        let m = pre_prepare_message(
            3,
            60,
            0,
            "SEQ::b",
            bft::OrderingBlock { proofs: vec![] },
            bft::CanonicalCommitSet {
                canonical_commits: vec![],
            },
        );
        let evidence = consensus_evidence(&m);
        bft::SignedMessage {
            message: evidence,
            from: "SEQ::b".into(),
            signature: None,
        }
    };
    let out = c.nodes[0].on_message(forged, 0, 0);
    assert!(out.is_empty());
    assert!(c.nodes[0]
        .take_events()
        .iter()
        .any(|e| matches!(e, Event::Dropped(_))));
}

fn acked_proposal(
    c: &Cluster,
    ackers: &[usize],
    epoch: i64,
    key_of: impl Fn(usize) -> ed25519_dalek::SigningKey,
) -> bft::PrePrepare {
    use ed25519_dalek::Signer;
    let batch = crate::availability::batch_id(
        &[crate::availability::Request {
            tag: "send".into(),
            payload: b"x".to_vec(),
        }],
        epoch,
        37,
    )
    .unwrap();
    let acks = ackers
        .iter()
        .map(|&i| {
            let digest = crate::availability::ack_hash(&batch, epoch, &c.names[i]).unwrap();
            bft::AvailabilityAck {
                from: c.names[i].clone(),
                signature: Some(
                    canton_proto::com::digitalasset::canton::crypto::v30::Signature {
                        format: 1,
                        signature: key_of(i)
                            .sign(&crate::wire::bytes_to_sign(&digest))
                            .to_bytes()
                            .to_vec(),
                        signed_by: format!("fp-{}", c.names[i]),
                        signing_algorithm_spec: 1,
                        signature_delegation: None,
                    },
                ),
            }
        })
        .collect();
    bft::PrePrepare {
        block: Some(bft::OrderingBlock {
            proofs: vec![bft::ProofOfAvailability {
                batch_id: batch.0,
                acks,
                epoch_number: epoch,
            }],
        }),
        bft_time_canonical_commit_set: Some(bft::CanonicalCommitSet {
            canonical_commits: vec![],
        }),
    }
}

#[test]
fn the_proofs_of_a_proposal_are_checked() {
    let c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c"], info());
    let key_of = |i: usize| ed25519_dalek::SigningKey::from_bytes(&[i as u8 + 1; 32]);
    // two acks of three nodes are a weak quorum (one) many times over
    let good = acked_proposal(&c, &[1, 2], 3, key_of);
    assert_eq!(c.nodes[0].check_proofs(&good.block.unwrap().proofs), Ok(()));
    // an ack signed by another node's key
    let forged = acked_proposal(&c, &[1, 2], 3, |i| key_of((i + 1) % 3));
    assert!(c.nodes[0]
        .check_proofs(&forged.block.unwrap().proofs)
        .is_err());
    // no acks, a duplicate ack, a node that is not in the topology, a batch of a later epoch, a batch that expired
    let none = acked_proposal(&c, &[], 3, key_of);
    assert!(c.nodes[0]
        .check_proofs(&none.block.unwrap().proofs)
        .is_err());
    let twice = acked_proposal(&c, &[1, 1], 3, key_of);
    assert!(c.nodes[0]
        .check_proofs(&twice.block.unwrap().proofs)
        .is_err());
    let later = acked_proposal(&c, &[1, 2], 4, key_of);
    assert!(c.nodes[0]
        .check_proofs(&later.block.unwrap().proofs)
        .is_err());
    let old = acked_proposal(&c, &[1, 2], 3 - BATCH_VALIDITY_EPOCHS - 1, key_of);
    assert!(c.nodes[0].check_proofs(&old.block.unwrap().proofs).is_err());
}

/// U-74 S1: `PMV:104-105` keeps a batch valid only while `poa.epochNumber > epoch - 500`. In epoch 3 a batch of epoch `3 - 500` (exactly 500 epochs
/// old) is refused, as the official nodes refuse it; one epoch younger is still valid. Before the fix the exact boundary was accepted.
#[test]
fn a_batch_exactly_500_epochs_old_is_refused_as_the_official_nodes_refuse_it() {
    let c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c"], info());
    let key_of = |i: usize| ed25519_dalek::SigningKey::from_bytes(&[i as u8 + 1; 32]);
    let boundary = acked_proposal(&c, &[1, 2], 3 - BATCH_VALIDITY_EPOCHS, key_of);
    assert!(
        c.nodes[0]
            .check_proofs(&boundary.block.unwrap().proofs)
            .is_err(),
        "a batch 500 epochs old is expired"
    );
    let last_valid = acked_proposal(&c, &[1, 2], 3 - BATCH_VALIDITY_EPOCHS + 1, key_of);
    assert_eq!(
        c.nodes[0].check_proofs(&last_valid.block.unwrap().proofs),
        Ok(())
    );
    assert!(!crate::verify::batch_still_valid(0, 500));
    assert!(crate::verify::batch_still_valid(1, 500));
}

/// `message` signed by node `signer` with its own key and fingerprint, under its own name.
fn signed_by(c: &Cluster, signer: usize, message: &bft::ConsensusMessage) -> bft::SignedMessage {
    let evidence = consensus_evidence(message);
    let signature = sign_message(
        AuthenticatedMessageType::BftSignedConsensusMessage,
        &c.names[signer],
        &evidence,
        &ed25519_dalek::SigningKey::from_bytes(&[signer as u8 + 1; 32]),
        &format!("fp-{}", c.names[signer]),
    )
    .unwrap();
    bft::SignedMessage {
        message: evidence,
        from: c.names[signer].clone(),
        signature: Some(signature),
    }
}

#[test]
fn a_retransmitted_commit_certificate_orders_a_block_only_when_it_verifies() {
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    let epoch = info().number;
    let block = c.nodes[0].epoch.segment_of("SEQ::b").unwrap().slots[0];
    let pre_prepare = signed_by(
        &c,
        1,
        &pre_prepare_message(
            epoch,
            block,
            0,
            "SEQ::b",
            bft::OrderingBlock { proofs: vec![] },
            bft::CanonicalCommitSet {
                canonical_commits: vec![],
            },
        ),
    );
    let hash = block_hash_of_evidence(&pre_prepare.message).unwrap();
    // a commit naming `claimed` as its sender, signed by `signer`
    let commit = |signer: usize, claimed: usize, hash: &[u8]| {
        signed_by(
            &c,
            signer,
            &commit_message(epoch, block, 0, &c.names[claimed], hash.to_vec(), 1),
        )
    };
    let certificate = |commits: Vec<bft::SignedMessage>| bft::CommitCertificate {
        pre_prepare: Some(pre_prepare.clone()),
        commits,
    };
    let forged: Vec<bft::SignedMessage> = (1..4)
        .map(|i| {
            let mut m = commit(0, i, &hash);
            m.from = c.names[i].clone();
            if let Some(s) = m.signature.as_mut() {
                s.signed_by = format!("fp-{}", c.names[i]);
            }
            m
        })
        .collect();
    let impersonated: Vec<bft::SignedMessage> = (1..4).map(|i| commit(1, i, &hash)).collect();
    let duplicated = vec![
        commit(1, 1, &hash),
        commit(1, 1, &hash),
        commit(1, 1, &hash),
    ];
    let other_hash: Vec<bft::SignedMessage> = (1..4).map(|i| commit(i, i, &[7u8; 34])).collect();
    let genuine: Vec<bft::SignedMessage> = (1..4).map(|i| commit(i, i, &hash)).collect();

    for (what, commits) in [
        ("signatures by another node's key", forged),
        ("one node signing for the others", impersonated),
        ("one sender three times", duplicated),
        ("commits of another hash", other_hash),
    ] {
        let _ = c.nodes[0].on_commit_certificate(certificate(commits), 0, 0);
        assert!(
            !c.nodes[0].is_ordered(block),
            "a certificate with {what} must not order the block"
        );
    }
    let _ = c.nodes[0].on_commit_certificate(certificate(genuine), 0, 0);
    assert!(
        c.nodes[0].is_ordered(block),
        "a genuine certificate orders the block"
    );
}

#[test]
fn a_commit_certificate_completes_a_block_whose_proposal_here_is_of_an_earlier_view() {
    // `SegmentBlockState.completeBlock`: a verified commit certificate completes the block whatever is in progress here. Found by the simulation
    // (`testing`): a node that restarted with b's view-0 proposal of a block the others ordered in view 1 stayed in the view change for good.
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    let epoch = info().number;
    let si = c.nodes[0]
        .epoch
        .segments
        .iter()
        .position(|s| s.original_leader == "SEQ::b")
        .unwrap();
    let block = c.nodes[0].epoch.segments[si].slots[0];
    let proposal = |c: &Cluster, signer: usize, view: i64| {
        signed_by(
            c,
            signer,
            &pre_prepare_message(
                epoch,
                block,
                view,
                &c.names[signer],
                bft::OrderingBlock { proofs: vec![] },
                bft::CanonicalCommitSet {
                    canonical_commits: vec![],
                },
            ),
        )
    };
    let by_b = proposal(&c, 1, 0);
    c.nodes[0].on_message(by_b, 0, 0);
    let new_leader = c.nodes[0].leader_in_view(si, 1).unwrap();
    let new_leader = c.names.iter().position(|n| *n == new_leader).unwrap();
    let ordered_in_view_1 = proposal(&c, new_leader, 1);
    let hash = block_hash_of_evidence(&ordered_in_view_1.message).unwrap();
    let commits = [1, 2, 3]
        .into_iter()
        .map(|i| {
            signed_by(
                &c,
                i,
                &commit_message(epoch, block, 1, &c.names[i], hash.clone(), 1),
            )
        })
        .collect();
    let sent = c.nodes[0]
        .on_commit_certificate(
            bft::CommitCertificate {
                pre_prepare: Some(ordered_in_view_1),
                commits,
            },
            0,
            0,
        )
        .unwrap();
    assert!(
        c.nodes[0].is_ordered(block),
        "the certificate completes the block"
    );
    assert!(
        sent.is_empty(),
        "a block completed by a certificate is not voted on"
    );
}

#[test]
fn a_vote_counts_only_for_the_node_that_signed_it() {
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    let epoch = info().number;
    let block = c.nodes[0].epoch.segment_of("SEQ::b").unwrap().slots[0];
    let pre_prepare = signed_by(
        &c,
        1,
        &pre_prepare_message(
            epoch,
            block,
            0,
            "SEQ::b",
            bft::OrderingBlock { proofs: vec![] },
            bft::CanonicalCommitSet {
                canonical_commits: vec![],
            },
        ),
    );
    let hash = block_hash_of_evidence(&pre_prepare.message).unwrap();
    // a commit naming `claimed` as its sender inside, sent and signed by `signer`
    let commit = |signer: usize, claimed: usize| {
        signed_by(
            &c,
            signer,
            &commit_message(epoch, block, 0, &c.names[claimed], hash.clone(), 1),
        )
    };
    let (own, as_c, as_d) = (commit(1, 1), commit(1, 2), commit(1, 3));
    let (from_c, from_d) = (commit(2, 2), commit(3, 3));
    c.nodes[0].on_message(pre_prepare, 0, 0);
    for vote in [own, as_c, as_d] {
        c.nodes[0].on_message(vote, 0, 0);
    }
    assert!(
        !c.nodes[0].is_ordered(block),
        "one node's commits under the others' names are not a quorum"
    );
    for vote in [from_c, from_d] {
        c.nodes[0].on_message(vote, 0, 0);
    }
    assert!(
        c.nodes[0].is_ordered(block),
        "the commits of three nodes order the block"
    );
}

#[test]
fn a_node_checks_the_signatures_a_certificate_embeds_without_further_setup() {
    // S-19: a node as constructed knows its peers' keys; no later call is needed to switch signature checks on
    let c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    let block = 60;
    let pre_prepare = signed_by(
        &c,
        0,
        &pre_prepare_message(
            3,
            block,
            0,
            "SEQ::a",
            bft::OrderingBlock { proofs: vec![] },
            bft::CanonicalCommitSet {
                canonical_commits: vec![],
            },
        ),
    );
    let hash = block_hash_of_evidence(&pre_prepare.message).unwrap();
    // node a signs the prepares of b, c and d under their names and fingerprints
    let forged: Vec<bft::SignedMessage> = (1..4)
        .map(|i| {
            let mut m = signed_by(
                &c,
                0,
                &prepare_message(3, block, 0, &c.names[i], hash.clone()),
            );
            m.from = c.names[i].clone();
            if let Some(s) = m.signature.as_mut() {
                s.signed_by = format!("fp-{}", c.names[i]);
            }
            m
        })
        .collect();
    let cert = bft::ConsensusCertificate {
        certificate: Some(bft::consensus_certificate::Certificate::PrepareCertificate(
            bft::PrepareCertificate {
                pre_prepare: Some(pre_prepare),
                prepares: forged,
            },
        )),
    };
    assert!(
        c.nodes[0].verify_certificate(&cert, 1).is_err(),
        "prepares signed with another node's key are refused"
    );
}

#[test]
fn a_proposal_is_taken_only_with_a_canonical_commit_set_that_holds() {
    // S-8 (`PbftMessageValidatorImpl.validateCanonicalCommitSet`): the second block of b's segment carries the commits that ordered the first one,
    // a strong quorum (3 of 4) of distinct nodes, each signed by the node it names
    let names = ["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"];
    let slots = Cluster::new(&names, info()).nodes[0]
        .epoch
        .segment_of("SEQ::b")
        .unwrap()
        .slots
        .clone();
    let (previous, block) = (slots[0], slots[1]);
    let taken = |commits: &dyn Fn(&Cluster) -> Vec<bft::SignedMessage>| {
        let mut c = Cluster::new(&names, info());
        let set = commits(&c);
        let proposal = signed_by(
            &c,
            1,
            &pre_prepare_message(
                3,
                block,
                0,
                "SEQ::b",
                bft::OrderingBlock { proofs: vec![] },
                bft::CanonicalCommitSet {
                    canonical_commits: set,
                },
            ),
        );
        c.nodes[0].on_message(proposal, 0, 0);
        c.nodes[0]
            .blocks
            .get(&block)
            .is_some_and(|b| b.pre_prepare.is_some())
    };
    let commit = |c: &Cluster, signer: usize, claimed: usize, of_block: i64| {
        let mut m = signed_by(
            c,
            signer,
            &commit_message(3, of_block, 0, &c.names[claimed], vec![5; 34], 7),
        );
        m.from = c.names[claimed].clone();
        if let Some(s) = m.signature.as_mut() {
            s.signed_by = format!("fp-{}", c.names[claimed]);
        }
        m
    };
    assert!(
        taken(&|c| vec![
            commit(c, 0, 0, previous),
            commit(c, 2, 2, previous),
            commit(c, 3, 3, previous)
        ]),
        "the commits of three nodes for the previous block of the segment"
    );
    assert!(
        !taken(&|c| vec![commit(c, 0, 0, previous), commit(c, 2, 2, previous)]),
        "two commits are below the strong quorum"
    );
    assert!(
        !taken(&|c| vec![
            commit(c, 0, 0, previous),
            commit(c, 0, 0, previous),
            commit(c, 2, 2, previous)
        ]),
        "a sender twice"
    );
    assert!(
        !taken(&|c| vec![
            commit(c, 0, 0, previous),
            commit(c, 2, 2, previous),
            commit(c, 0, 3, previous)
        ]),
        "a commit signed by another node than the one it names"
    );
    assert!(
        !taken(&|c| vec![
            commit(c, 0, 0, block),
            commit(c, 2, 2, block),
            commit(c, 3, 3, block)
        ]),
        "commits of a block that is not the previous one of the segment"
    );
}

#[test]
fn a_node_takes_the_topology_in_force_at_every_epoch_boundary() {
    // S-9: from epoch 4 on the topology no longer has d; the nodes leave it out of the leaders, the quorums and the epoch length
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    for node in &mut c.nodes {
        node.set_topology_source(Box::new(|epoch| {
            (epoch >= 4).then(|| EpochTopology {
                nodes: ["SEQ::a", "SEQ::b", "SEQ::c"].map(String::from).to_vec(),
                length: 9,
                params: None,
            })
        }));
    }
    c.run(4_000);
    let a = &c.nodes[0];
    assert!(a.epoch().info.number >= 4, "epoch 3 is over");
    assert_eq!(
        a.epoch().leaders.len(),
        3,
        "d leads nothing: {:?}",
        a.epoch().leaders
    );
    assert!(!a.epoch().leaders.contains(&"SEQ::d".to_string()));
    // the three nodes order a whole epoch of nine blocks without d (its votes would not count)
    c.dead[3] = true;
    c.run(8_000);
    assert!(
        c.nodes[0].epoch().info.number >= 5,
        "epoch 4 was ordered without d"
    );
    let ordered: std::collections::BTreeSet<i64> = c.nodes[0]
        .take_events()
        .into_iter()
        .filter_map(|e| match e {
            Event::BlockOrdered {
                epoch: 4, block, ..
            } => Some(block),
            _ => None,
        })
        .collect();
    assert_eq!(
        ordered,
        (72..81).collect(),
        "epoch 4 has the nine blocks of its topology"
    );
}

#[test]
fn one_node_cannot_fill_the_queue_of_future_epochs() {
    // `IssConsensusModule.futurePbftMessageQueue`: 1024 messages a node, the newest dropped
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    let flood: Vec<bft::SignedMessage> = (0..2_000)
        .map(|i| {
            signed_by(
                &c,
                1,
                &prepare_message(4, 72, 0, "SEQ::b", vec![i as u8; 34]),
            )
        })
        .collect();
    for m in flood {
        c.nodes[0].on_message(m, 0, 0);
    }
    let from_c = signed_by(&c, 2, &prepare_message(4, 72, 0, "SEQ::c", vec![1; 34]));
    c.nodes[0].on_message(from_c, 0, 0);
    assert_eq!(
        c.nodes[0].future.len(),
        crate::fair_queue::CONSENSUS_QUEUE_PER_NODE_QUOTA + 1,
        "b's quota is full, c still has room"
    );
}

#[test]
fn rt030_pending_proofs_rejects_past_cap_with_queue_full() {
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    let node = &mut c.nodes[0];
    for i in 0..MAX_PENDING_PROOFS {
        let mut batch_id = vec![0u8; 34];
        batch_id[..8].copy_from_slice(&(i as u64).to_be_bytes());
        node.queue_proof(bft::ProofOfAvailability {
            batch_id,
            acks: Vec::new(),
            epoch_number: 3,
        })
        .expect("within MAX_PENDING_PROOFS");
    }
    assert_eq!(node.pending_proofs_len(), MAX_PENDING_PROOFS);
    let err = node
        .queue_proof(bft::ProofOfAvailability {
            batch_id: vec![9; 34],
            acks: Vec::new(),
            epoch_number: 3,
        })
        .expect_err("MAX_PENDING_PROOFS + 1 must be rejected");
    assert_eq!(
        err,
        ProofQueueFull {
            queued: MAX_PENDING_PROOFS,
            limit: MAX_PENDING_PROOFS,
        }
    );
    assert_eq!(node.pending_proofs_len(), MAX_PENDING_PROOFS);
}

#[test]
fn rt030_buffered_events_bounded_and_preserves_protocol_events_under_drop_flood() {
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    let node = &mut c.nodes[0];
    let bad = bft::SignedMessage {
        message: vec![0xff, 0x00, 0x01],
        from: "SEQ::b".into(),
        signature: None,
    };
    for _ in 0..(MAX_BUFFERED_EVENTS + 2_000) {
        let _ = node.on_message(bad.clone(), 0, 0);
    }
    assert_eq!(node.buffered_events_len(), MAX_BUFFERED_EVENTS);
    let events = node.take_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::EpochStarted { epoch: 3, .. })),
        "diagnostic Dropped flood must not displace protocol EpochStarted event"
    );
}

#[test]
fn rt033_single_byzantine_node_cannot_forge_new_view_quorum() {
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    let first_block = c.nodes[0].epoch().segments[0].slots[0];
    let evil_name = c.nodes[0]
        .leader_in_view(0, 1)
        .expect("segment 0 has a view-1 leader");
    let evil_idx = c.names.iter().position(|n| n == &evil_name).unwrap();
    let victim_idx = (evil_idx + 1) % c.names.len();
    // Evil view-1 leader signs 3 ViewChange messages with inner `vc.from` spoofed as 3 distinct nodes
    // while outer `SignedMessage.from` is always `evil_name`.
    let mut forged_vcs = Vec::new();
    for victim in &c.names[..3] {
        let vc = bft::ConsensusMessage {
            block_metadata: Some(bft::BlockMetadata {
                epoch_number: 3,
                block_number: first_block,
            }),
            view_number: 1,
            from: victim.clone(),
            message: Some(bft::consensus_message::Message::ViewChange(
                bft::ViewChange {
                    consensus_certs: Vec::new(),
                },
            )),
        };
        forged_vcs.push(signed_by(&c, evil_idx, &vc));
    }
    let slots = c.nodes[0].epoch().segments[0].slots.clone();
    let empty_pps: Vec<bft::SignedMessage> = slots
        .iter()
        .map(|&block| {
            let pp = crate::consensus::pre_prepare_message(
                3,
                block,
                1,
                &evil_name,
                bft::OrderingBlock { proofs: Vec::new() },
                bft::CanonicalCommitSet {
                    canonical_commits: Vec::new(),
                },
            );
            signed_by(&c, evil_idx, &pp)
        })
        .collect();
    let forged_nv = bft::ConsensusMessage {
        block_metadata: Some(bft::BlockMetadata {
            epoch_number: 3,
            block_number: first_block,
        }),
        view_number: 1,
        from: evil_name,
        message: Some(bft::consensus_message::Message::NewView(bft::NewView {
            view_changes: forged_vcs,
            pre_prepares: empty_pps,
        })),
    };
    let signed_nv = signed_by(&c, evil_idx, &forged_nv);
    let _ = c.nodes[victim_idx].on_message(signed_nv, 100, 100_000);
    assert_eq!(
        c.nodes[victim_idx].segments[0].view, 0,
        "honest node must reject spoofed NewView and remain in view 0"
    );
    let events = c.nodes[victim_idx].take_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Dropped(msg) if msg.contains("signed as"))),
        "expected spoofed sender rejection, got {events:?}"
    );
}

#[test]
fn rt033_poisoned_view_change_certificate_cannot_stall_honest_leader() {
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    for node in &mut c.nodes {
        node.set_view_change_timeout(2_000, 0);
    }
    let first_block = c.nodes[0].epoch().segments[0].slots[0];
    let orig_leader = c.nodes[0].epoch().segments[0].original_leader.clone();
    let orig_idx = c.names.iter().position(|n| n == &orig_leader).unwrap();
    let view1_leader = c.nodes[0].leader_in_view(0, 1).unwrap();
    let view1_idx = c.names.iter().position(|n| n == &view1_leader).unwrap();
    let evil_idx = (0..c.names.len())
        .find(|&i| i != orig_idx && i != view1_idx)
        .unwrap();
    let evil_name = c.names[evil_idx].clone();

    // Evil node sends a ViewChange for view 1 containing a forged CommitCertificate
    // with view_number = i64::MAX and invalid commits, PLUS a distant future view-change (view = 999).
    let fake_pp = crate::consensus::pre_prepare_message(
        3,
        first_block,
        i64::MAX,
        &evil_name,
        bft::OrderingBlock { proofs: Vec::new() },
        bft::CanonicalCommitSet {
            canonical_commits: Vec::new(),
        },
    );
    let poisoned_vc = bft::ConsensusMessage {
        block_metadata: Some(bft::BlockMetadata {
            epoch_number: 3,
            block_number: first_block,
        }),
        view_number: 1,
        from: evil_name.clone(),
        message: Some(bft::consensus_message::Message::ViewChange(
            bft::ViewChange {
                consensus_certs: vec![bft::ConsensusCertificate {
                    certificate: Some(bft::consensus_certificate::Certificate::CommitCertificate(
                        bft::CommitCertificate {
                            pre_prepare: Some(signed_by(&c, evil_idx, &fake_pp)),
                            commits: Vec::new(),
                        },
                    )),
                }],
            },
        )),
    };
    let distant_vc = bft::ConsensusMessage {
        block_metadata: Some(bft::BlockMetadata {
            epoch_number: 3,
            block_number: first_block,
        }),
        view_number: 999,
        from: evil_name.clone(),
        message: Some(bft::consensus_message::Message::ViewChange(
            bft::ViewChange {
                consensus_certs: Vec::new(),
            },
        )),
    };
    // Inject poisoned + distant ViewChanges into honest view-1 leader and peers BEFORE honest view change.
    let signed_poisoned = signed_by(&c, evil_idx, &poisoned_vc);
    let signed_distant = signed_by(&c, evil_idx, &distant_vc);
    for target in 0..c.names.len() {
        if target == orig_idx || target == evil_idx {
            continue;
        }
        let _ = c.nodes[target].on_message(signed_poisoned.clone(), 500, 500_000);
        let _ = c.nodes[target].on_message(signed_distant.clone(), 500, 500_000);
        assert!(
            !c.nodes[target].segments[0].view_changes.contains_key(&999),
            "distant future view must be dropped"
        );
        assert!(
            c.nodes[target].segments[0]
                .view_changes
                .get(&1)
                .is_none_or(|vc_state| !vc_state.view_changes.contains_key(&evil_name)),
            "poisoned ViewChange with invalid certificate must be dropped before storage"
        );
    }
    // Now kill original leader of segment 0 and run the cluster: honest view-1 leader must complete view 1 cleanly!
    c.dead[orig_idx] = true;
    c.run(4_000);
    let events = c.nodes[view1_idx].take_events();
    assert!(
        events.iter().any(|e| matches!(
            e,
            Event::ViewChangeCompleted {
                epoch: 3,
                first_block: fb,
                view: 1,
            } if *fb == first_block
        )),
        "honest leader {view1_leader} must complete view 1 change without being stalled by poisoned ViewChange: {events:?}"
    );
    assert!(
        events.iter().any(|e| matches!(
            e,
            Event::BlockOrdered {
                epoch: 3,
                block,
                ..
            } if *block == first_block
        )),
        "segment 0 first block must order in epoch 3 after view change: {events:?}"
    );
}

#[test]
fn rt033_verify_certificate_rejects_proposal_sender_and_view_mismatch() {
    let c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    let leader = &c.nodes[0];
    let block = 60;
    // 1. proposal.from != pp.from (inner says SEQ::a, signed by SEQ::b).
    let spoofed_pp = signed_by(
        &c,
        1,
        &crate::consensus::pre_prepare_message(
            3,
            block,
            0,
            "SEQ::a",
            bft::OrderingBlock { proofs: Vec::new() },
            bft::CanonicalCommitSet {
                canonical_commits: Vec::new(),
            },
        ),
    );
    let spoofed_hash = crate::consensus::block_hash_of_evidence(&spoofed_pp.message).unwrap();
    let prepares = |view: i64, hash: Vec<u8>| -> Vec<bft::SignedMessage> {
        [0, 1, 2]
            .into_iter()
            .map(|i| {
                signed_by(
                    &c,
                    i,
                    &prepare_message(3, block, view, &c.names[i], hash.clone()),
                )
            })
            .collect()
    };
    let bad_sender_cert = bft::ConsensusCertificate {
        certificate: Some(bft::consensus_certificate::Certificate::PrepareCertificate(
            bft::PrepareCertificate {
                pre_prepare: Some(spoofed_pp),
                prepares: prepares(0, spoofed_hash),
            },
        )),
    };
    let err = leader
        .verify_certificate(&bad_sender_cert, 1)
        .expect_err("proposal.from != pp.from must be rejected");
    assert!(err.contains("signed as"), "{err}");

    // 2. vote.view_number (0) < proposal.view_number (2) must be rejected.
    let future_view_pp = signed_by(
        &c,
        0,
        &crate::consensus::pre_prepare_message(
            3,
            block,
            2,
            "SEQ::a",
            bft::OrderingBlock { proofs: Vec::new() },
            bft::CanonicalCommitSet {
                canonical_commits: Vec::new(),
            },
        ),
    );
    let future_hash = crate::consensus::block_hash_of_evidence(&future_view_pp.message).unwrap();
    let mismatched_view_cert = bft::ConsensusCertificate {
        certificate: Some(bft::consensus_certificate::Certificate::PrepareCertificate(
            bft::PrepareCertificate {
                pre_prepare: Some(future_view_pp),
                prepares: prepares(0, future_hash),
            },
        )),
    };
    let err = leader
        .verify_certificate(&mismatched_view_cert, 3)
        .expect_err("vote.view_number < proposal.view_number must be rejected");
    assert!(err.contains("precede pre-prepare view"), "{err}");
}

#[test]
fn rt031_start_group_bomb_rejected_safely_in_bft_orderer() {
    use canton_proto::com::digitalasset::canton::version::v1::{
        untyped_versioned_message::Wrapper, UntypedVersionedMessage,
    };
    let mut bomb = Vec::with_capacity(40_000);
    let start_tag = (999u64 << 3) | 3;
    let end_tag = (999u64 << 3) | 4;
    for _ in 0..10_000 {
        prost::encoding::encode_varint(start_tag, &mut bomb);
    }
    for _ in 0..10_000 {
        prost::encoding::encode_varint(end_tag, &mut bomb);
    }

    // 1. Raw StartGroup bomb in outer UntypedVersionedMessage is rejected before prost::decode.
    let err = unwrap_versioned(&bomb, 30)
        .expect_err("10k-deep StartGroup bomb must fail unwrap_versioned cleanly");
    assert!(
        matches!(err, crate::wire::UnwrapError::Undecodable(_)),
        "unexpected error: {err:?}"
    );

    // 2. StartGroup bomb inside a valid version-30 UntypedVersionedMessage is rejected cleanly
    //    by both verify::decode_consensus and ConsensusNode::on_message without stack overflow.
    let wrapped = UntypedVersionedMessage {
        wrapper: Some(Wrapper::Data(bomb)),
        version: 30,
    }
    .encode_to_vec();
    let signed = bft::SignedMessage {
        message: wrapped,
        from: "SEQ::a".into(),
        signature: None,
    };
    assert!(
        crate::verify::decode_consensus(&signed).is_none(),
        "decode_consensus must reject 10k-deep StartGroup bomb"
    );

    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    let out = c.nodes[0].on_message(signed, 10, 10_000);
    assert!(
        out.is_empty(),
        "ConsensusNode::on_message must drop 10k-deep StartGroup bomb cleanly"
    );
}

#[test]
fn complete_view_change_epoch_rollover_shrunk_segments_no_panic_or_leak() {
    // Epoch 0, length 4, 4 nodes -> 4 segments (1 slot each: blocks 0, 1, 2, 3).
    let mut c = Cluster::new(
        &["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"],
        EpochInfo {
            number: 0,
            start_block_number: 0,
            length: 4,
        },
    );
    let make_cert =
        |c: &Cluster, block: i64, view: i64, leader_idx: usize| -> bft::CommitCertificate {
            let leader = c.names[leader_idx].as_str();
            let pp = signed_by(
                c,
                leader_idx,
                &crate::consensus::pre_prepare_message(
                    0,
                    block,
                    view,
                    leader,
                    bft::OrderingBlock { proofs: Vec::new() },
                    bft::CanonicalCommitSet {
                        canonical_commits: Vec::new(),
                    },
                ),
            );
            let hash = crate::consensus::block_hash_of_evidence(&pp.message).unwrap();
            let commits = (0..3)
                .map(|i| {
                    signed_by(
                        c,
                        i,
                        &crate::consensus::commit_message(
                            0,
                            block,
                            view,
                            &c.names[i],
                            hash.clone(),
                            1_000_000 + block * 1_000,
                        ),
                    )
                })
                .collect();
            bft::CommitCertificate {
                pre_prepare: Some(pp),
                commits,
            }
        };

    // Order blocks 0, 1, 2 on SEQ::d (node 3) in view 0.
    for (b, leader_idx) in [(0, 0), (1, 1), (2, 2)] {
        let cert = make_cert(&c, b, 0, leader_idx);
        c.nodes[3]
            .on_commit_certificate(cert, 1_000, 1_000_000)
            .unwrap();
    }
    // Block 3 (segment 3, original leader SEQ::d) has a CommitCertificate from view 1 (leader SEQ::a),
    // which punishes SEQ::d so epoch 1 shrinks to 3 segments.
    let cert_b3_v1 = make_cert(&c, 3, 1, 0);
    let vc_with_cert = |sender_idx: usize, certs: Vec<bft::ConsensusCertificate>| {
        signed_by(
            &c,
            sender_idx,
            &bft::ConsensusMessage {
                block_metadata: Some(bft::BlockMetadata {
                    epoch_number: 0,
                    block_number: 3,
                }),
                view_number: 2,
                from: c.names[sender_idx].clone(),
                message: Some(bft::consensus_message::Message::ViewChange(
                    bft::ViewChange {
                        consensus_certs: certs,
                    },
                )),
            },
        )
    };
    let nv = signed_by(
        &c,
        1, // leader of segment 3 in view 2 is (3 + 2) % 4 = 1 (SEQ::b)
        &bft::ConsensusMessage {
            block_metadata: Some(bft::BlockMetadata {
                epoch_number: 0,
                block_number: 3,
            }),
            view_number: 2,
            from: c.names[1].clone(),
            message: Some(bft::consensus_message::Message::NewView(bft::NewView {
                view_changes: vec![
                    vc_with_cert(
                        0,
                        vec![bft::ConsensusCertificate {
                            certificate: Some(
                                bft::consensus_certificate::Certificate::CommitCertificate(
                                    cert_b3_v1.clone(),
                                ),
                            ),
                        }],
                    ),
                    vc_with_cert(1, vec![]),
                    vc_with_cert(2, vec![]),
                ],
                pre_prepares: vec![cert_b3_v1.pre_prepare.unwrap()],
            })),
        },
    );

    let out = c.nodes[3].on_message(nv, 2_000, 2_000_000);
    let events = c.nodes[3].take_events();
    assert_eq!(c.nodes[3].epoch_number(), 1);
    assert_eq!(c.nodes[3].segments.len(), 3);
    assert!(
        c.nodes[3].blocks.is_empty(),
        "epoch 1 blocks map must stay clean after epoch rollover in complete_view_change"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, Event::ViewChangeCompleted { epoch: 1, .. })),
        "must not emit ViewChangeCompleted for epoch 1: {events:?}"
    );
    assert!(
        events.iter().any(|e| matches!(
            e,
            Event::ViewChangeCompleted {
                epoch: 0,
                first_block: 3,
                view: 2,
            }
        )),
        "must emit ViewChangeCompleted for epoch 0: {events:?}"
    );
    assert!(
        !out.iter().any(|m| {
            ConsensusNode::decode_consensus(m).is_some_and(|cm| {
                cm.block_metadata
                    .is_some_and(|meta| meta.epoch_number == 1 && meta.block_number < 4)
            })
        }),
        "must not emit any epoch-1 message referencing epoch-0 blocks"
    );
}

#[test]
fn complete_view_change_epoch_rollover_segment_zero_clean_state() {
    let mut c = Cluster::new(
        &["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"],
        EpochInfo {
            number: 0,
            start_block_number: 0,
            length: 4,
        },
    );
    let make_cert =
        |c: &Cluster, block: i64, view: i64, leader_idx: usize| -> bft::CommitCertificate {
            let leader = c.names[leader_idx].as_str();
            let pp = signed_by(
                c,
                leader_idx,
                &crate::consensus::pre_prepare_message(
                    0,
                    block,
                    view,
                    leader,
                    bft::OrderingBlock { proofs: Vec::new() },
                    bft::CanonicalCommitSet {
                        canonical_commits: Vec::new(),
                    },
                ),
            );
            let hash = crate::consensus::block_hash_of_evidence(&pp.message).unwrap();
            let commits = (0..3)
                .map(|i| {
                    signed_by(
                        c,
                        i,
                        &crate::consensus::commit_message(
                            0,
                            block,
                            view,
                            &c.names[i],
                            hash.clone(),
                            1_000_000 + block * 1_000,
                        ),
                    )
                })
                .collect();
            bft::CommitCertificate {
                pre_prepare: Some(pp),
                commits,
            }
        };

    // Order blocks 1, 2, 3 on SEQ::d (node 3), leaving block 0 (segment 0) as the final block.
    for (b, leader_idx) in [(1, 1), (2, 2), (3, 3)] {
        let cert = make_cert(&c, b, 0, leader_idx);
        c.nodes[3]
            .on_commit_certificate(cert, 1_000, 1_000_000)
            .unwrap();
    }
    let cert_b0_v0 = make_cert(&c, 0, 0, 0);
    let vc = |sender_idx: usize, certs: Vec<bft::ConsensusCertificate>| {
        signed_by(
            &c,
            sender_idx,
            &bft::ConsensusMessage {
                block_metadata: Some(bft::BlockMetadata {
                    epoch_number: 0,
                    block_number: 0,
                }),
                view_number: 1,
                from: c.names[sender_idx].clone(),
                message: Some(bft::consensus_message::Message::ViewChange(
                    bft::ViewChange {
                        consensus_certs: certs,
                    },
                )),
            },
        )
    };
    let nv = signed_by(
        &c,
        1, // leader of segment 0 in view 1 is SEQ::b
        &bft::ConsensusMessage {
            block_metadata: Some(bft::BlockMetadata {
                epoch_number: 0,
                block_number: 0,
            }),
            view_number: 1,
            from: c.names[1].clone(),
            message: Some(bft::consensus_message::Message::NewView(bft::NewView {
                view_changes: vec![
                    vc(
                        0,
                        vec![bft::ConsensusCertificate {
                            certificate: Some(
                                bft::consensus_certificate::Certificate::CommitCertificate(
                                    cert_b0_v0.clone(),
                                ),
                            ),
                        }],
                    ),
                    vc(1, vec![]),
                    vc(2, vec![]),
                ],
                pre_prepares: vec![cert_b0_v0.pre_prepare.unwrap()],
            })),
        },
    );

    let out = c.nodes[3].on_message(nv, 2_000, 2_000_000);
    let events = c.nodes[3].take_events();
    assert_eq!(c.nodes[3].epoch_number(), 1);
    assert!(
        c.nodes[3].blocks.is_empty(),
        "epoch 1 blocks map must not be polluted by epoch 0 block 0 pre-prepare"
    );
    let vc_pos = events.iter().position(|e| {
        matches!(
            e,
            Event::ViewChangeCompleted {
                epoch: 0,
                first_block: 0,
                view: 1,
            }
        )
    });
    let ep_pos = events.iter().position(|e| {
        matches!(
            e,
            Event::EpochStarted {
                epoch: 1,
                start_block: 4,
            }
        )
    });
    assert!(
        matches!((vc_pos, ep_pos), (Some(v), Some(e)) if v < e),
        "ViewChangeCompleted(epoch=0) must precede EpochStarted(epoch=1): {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, Event::ViewChangeCompleted { epoch: 1, .. })),
        "must not emit ViewChangeCompleted for epoch 1: {events:?}"
    );
    assert!(
        !out.iter().any(|m| {
            ConsensusNode::decode_consensus(m).is_some_and(|cm| {
                cm.block_metadata
                    .is_some_and(|meta| meta.epoch_number == 1 && meta.block_number == 0)
            })
        }),
        "must not emit Prepare(epoch=1, block=0) after epoch rollover"
    );
}

#[test]
fn tick_stops_segment_loop_when_view_change_advances_epoch_with_shrunk_segments() {
    // Segment 0 times out in tick() while SEQ::b (node 1) already holds 2 peer ViewChanges
    // carrying a CommitCertificate for block 0 from view 1 (so SEQ::a is punished -> epoch 1 has 3 segments).
    // When tick() triggers start_view_change(0, 2) on SEQ::b, SEQ::b becomes the 3rd ViewChange,
    // immediately creates NewView, completes view change, and advances to epoch 1 (3 segments).
    // tick()'s loop `for si in 0..4` must break cleanly instead of indexing stale segments[3]!
    let mut c = Cluster::new(
        &["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"],
        EpochInfo {
            number: 0,
            start_block_number: 0,
            length: 4,
        },
    );
    let make_cert =
        |c: &Cluster, block: i64, view: i64, leader_idx: usize| -> bft::CommitCertificate {
            let leader = c.names[leader_idx].as_str();
            let pp = signed_by(
                c,
                leader_idx,
                &crate::consensus::pre_prepare_message(
                    0,
                    block,
                    view,
                    leader,
                    bft::OrderingBlock { proofs: Vec::new() },
                    bft::CanonicalCommitSet {
                        canonical_commits: Vec::new(),
                    },
                ),
            );
            let hash = crate::consensus::block_hash_of_evidence(&pp.message).unwrap();
            let commits = (0..3)
                .map(|i| {
                    signed_by(
                        c,
                        i,
                        &crate::consensus::commit_message(
                            0,
                            block,
                            view,
                            &c.names[i],
                            hash.clone(),
                            1_000_000 + block * 1_000,
                        ),
                    )
                })
                .collect();
            bft::CommitCertificate {
                pre_prepare: Some(pp),
                commits,
            }
        };

    // Order blocks 1, 2, 3 on SEQ::b (node 1), leaving block 0 (segment 0).
    for (b, leader_idx) in [(1, 1), (2, 2), (3, 3)] {
        let cert = make_cert(&c, b, 0, leader_idx);
        c.nodes[1]
            .on_commit_certificate(cert, 1_000, 1_000_000)
            .unwrap();
    }
    // Block 0 has a CommitCertificate from view 1 (leader SEQ::b), punishing SEQ::a -> 3 segments in epoch 1.
    let cert_b0_v1 = make_cert(&c, 0, 1, 1);
    // White-box setup: seed 2 peer ViewChanges for view 1 into segment 0 so that tick() firing
    // start_view_change(0, 1) adds SEQ::b's own ViewChange (reaching strong quorum = 3),
    // creates NewView, completes view change, and advances to epoch 1 (3 segments).
    // tick()'s segment loop (`0..4`) must break cleanly on epoch change instead of indexing segments[3].
    let vc_c = signed_by(
        &c,
        2,
        &bft::ConsensusMessage {
            block_metadata: Some(bft::BlockMetadata {
                epoch_number: 0,
                block_number: 0,
            }),
            view_number: 1,
            from: c.names[2].clone(),
            message: Some(bft::consensus_message::Message::ViewChange(
                bft::ViewChange {
                    consensus_certs: vec![bft::ConsensusCertificate {
                        certificate: Some(
                            bft::consensus_certificate::Certificate::CommitCertificate(cert_b0_v1),
                        ),
                    }],
                },
            )),
        },
    );
    let vc_d = signed_by(
        &c,
        3,
        &bft::ConsensusMessage {
            block_metadata: Some(bft::BlockMetadata {
                epoch_number: 0,
                block_number: 0,
            }),
            view_number: 1,
            from: c.names[3].clone(),
            message: Some(bft::consensus_message::Message::ViewChange(
                bft::ViewChange {
                    consensus_certs: vec![],
                },
            )),
        },
    );
    let vc_entry = c.nodes[1].segments[0].view_changes.entry(1).or_default();
    vc_entry.view_changes.insert(c.names[2].clone(), vc_c);
    vc_entry.view_changes.insert(c.names[3].clone(), vc_d);
    c.nodes[1].segments[0].timer_deadline_ms = Some(5_000);

    let _ = c.nodes[1].tick(5_000, 5_000_000);
    assert_eq!(c.nodes[1].epoch_number(), 1);
    assert_eq!(c.nodes[1].segments.len(), 3);
}

/// U-74 L2 (`IssSegmentModule.scala:304-317, 476-486`): what a leader proposed stays tracked until its block is ordered. A block ordered without
/// those batches (a bottom block after a view change) gives the still-valid ones back to the front of the queue; a block ordered with them, or an
/// expired one, gives nothing back. Before the fix proposed proofs were gone once proposed.
#[test]
fn proofs_of_a_proposal_that_is_not_ordered_are_proposed_again() {
    let names: Vec<String> = ["SEQ::a", "SEQ::b", "SEQ::c"]
        .iter()
        .map(|n| n.to_string())
        .collect();
    let mut node = ConsensusNode::new(
        "SEQ::b",
        &names,
        info(),
        Signer {
            key: ed25519_dalek::SigningKey::from_bytes(&[2u8; 32]),
            fingerprint: "fp-b".into(),
        },
        keys_of(&names),
        0,
    );
    let proof = |id: u8, epoch: i64| bft::ProofOfAvailability {
        batch_id: vec![id; 34],
        acks: vec![bft::AvailabilityAck {
            from: "SEQ::b".into(),
            signature: None,
        }],
        epoch_number: epoch,
    };
    node.queue_proof(proof(1, 3)).unwrap();
    node.queue_proof(proof(2, 3 - BATCH_VALIDITY_EPOCHS))
        .unwrap();
    let sent = node.tick(20, 20_000);
    let block = sent
        .iter()
        .filter_map(ConsensusNode::decode_consensus)
        .find(|c| {
            matches!(
                c.message,
                Some(bft::consensus_message::Message::PrePrepare(_))
            )
        })
        .and_then(|c| c.block_metadata)
        .map(|m| m.block_number)
        .expect("the leader proposes");
    assert_eq!(node.pending_proofs_len(), 0, "both went into the proposal");
    assert_eq!(node.proposed_proofs.get(&block).map(Vec::len), Some(2));

    // ordered with its batches: nothing comes back
    let mut kept = node.proposed_proofs.clone();
    let ordered: std::collections::BTreeSet<Vec<u8>> =
        [vec![1; 34], vec![2; 34]].into_iter().collect();
    node.return_unordered_proofs(block, &ordered);
    assert_eq!(node.pending_proofs_len(), 0);
    assert!(node.proposed_proofs.is_empty());

    // ordered as a bottom block (no batches): the valid one comes back, the one 500 epochs old does not
    std::mem::swap(&mut node.proposed_proofs, &mut kept);
    node.return_unordered_proofs(block, &std::collections::BTreeSet::new());
    assert_eq!(node.pending_proofs_len(), 1);
    assert_eq!(node.pending_proofs[0].batch_id, vec![1; 34]);
    assert!(node.proposed_proofs.is_empty());
}

/// U-74 L1 (`PbftBlockState.messagesToRetransmit`): with one node away, a block needs every other node. A node that lost the leader's proposal
/// stalls it (no view change within the test: its timeout is long). Its status, answered by the leader with the real retransmission code, brings
/// the proposal back and the block is ordered. Before the fix the answer was certificates only, so nothing came back for a block not yet ordered.
#[test]
fn a_lost_proposal_comes_back_by_retransmission_and_the_block_is_ordered() {
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    for node in &mut c.nodes {
        node.set_view_change_timeout(600_000, 0);
    }
    c.dead[3] = true;
    fn proposal_of_a(m: &bft::SignedMessage) -> bool {
        m.from == "SEQ::a"
            && ConsensusNode::decode_consensus(m).is_some_and(|c| {
                matches!(
                    c.message,
                    Some(bft::consensus_message::Message::PrePrepare(_))
                )
            })
    }
    c.lost.push((2, proposal_of_a));
    let a_first = c.nodes[0].epoch.segment_of("SEQ::a").unwrap().slots[0];
    c.run(3_000);
    assert!(
        (0..3).all(|i| !c.nodes[i].is_ordered(a_first)),
        "without c's votes a's block cannot be ordered"
    );
    assert!(
        c.nodes[0].is_ordered(c.nodes[0].epoch.segment_of("SEQ::b").unwrap().slots[0]),
        "the others' blocks go on"
    );

    let status = c.nodes[2].epoch_status();
    let answer = c.nodes[0].retransmission_for(&status);
    let kinds: Vec<&str> = answer
        .messages
        .iter()
        .filter_map(ConsensusNode::decode_consensus)
        .filter(|m| {
            m.block_metadata
                .as_ref()
                .is_some_and(|b| b.block_number == a_first)
        })
        .map(|m| match m.message {
            Some(bft::consensus_message::Message::PrePrepare(_)) => "pre-prepare",
            Some(bft::consensus_message::Message::Prepare(_)) => "prepare",
            Some(bft::consensus_message::Message::Commit(_)) => "commit",
            _ => "other",
        })
        .collect();
    assert_eq!(
        kinds.first().copied(),
        Some("pre-prepare"),
        "the proposal it lacks comes first: {kinds:?}"
    );
    let micros = c.now_ms as i64 * 1000;
    for m in answer.messages {
        for out in c.nodes[2].on_message(m, c.now_ms, micros) {
            c.bus.push((2, out));
        }
    }
    c.run(1_000);
    assert!(
        (0..3).all(|i| c.nodes[i].is_ordered(a_first)),
        "with the proposal back, c votes and the block is ordered"
    );
}

/// `PbftBlockState.messagesToRetransmit`: votes the peer lacks, at most what completes its strong quorum (3 of 4); nothing it already has, and no
/// proposal for a peer that has it.
#[test]
fn retransmitted_votes_are_capped_at_what_completes_a_strong_quorum() {
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    for node in &mut c.nodes {
        node.set_view_change_timeout(600_000, 0);
    }
    c.dead[3] = true;
    fn proposal_of_a(m: &bft::SignedMessage) -> bool {
        m.from == "SEQ::a"
            && ConsensusNode::decode_consensus(m).is_some_and(|c| {
                matches!(
                    c.message,
                    Some(bft::consensus_message::Message::PrePrepare(_))
                )
            })
    }
    c.lost.push((2, proposal_of_a));
    c.run(3_000);
    let node = &c.nodes[0];
    let block = node.epoch.segment_of("SEQ::a").unwrap().slots[0];
    let state = node.blocks.get(&block).expect("a's stalled block");
    assert_eq!(state.prepares.len(), 2, "a and b prepared, c could not");
    let kinds = |messages: &[bft::SignedMessage]| -> Vec<(String, &'static str)> {
        messages
            .iter()
            .filter_map(ConsensusNode::decode_consensus)
            .map(|m| {
                let kind = match m.message {
                    Some(bft::consensus_message::Message::PrePrepare(_)) => "pre-prepare",
                    Some(bft::consensus_message::Message::Prepare(_)) => "prepare",
                    Some(bft::consensus_message::Message::Commit(_)) => "commit",
                    _ => "other",
                };
                (m.from, kind)
            })
            .collect()
    };
    // the peer has c's and d's prepares: one more completes 3, so only one of the two a has goes (a's own, first in node order)
    let remote = bft::BlockInProgress {
        pre_prepared: true,
        prepares_present: vec![false, false, true, true],
        commits_present: vec![false; 4],
    };
    assert_eq!(
        kinds(&node.block_messages_to_retransmit(state, &remote)),
        vec![("SEQ::a".to_string(), "prepare")]
    );
    // a peer without the proposal gets it first, then both prepares (2 = 3 - 1 it has)
    let remote = bft::BlockInProgress {
        pre_prepared: false,
        prepares_present: vec![false, false, false, true],
        commits_present: vec![false; 4],
    };
    assert_eq!(
        kinds(&node.block_messages_to_retransmit(state, &remote)),
        vec![
            ("SEQ::a".to_string(), "pre-prepare"),
            ("SEQ::a".to_string(), "prepare"),
            ("SEQ::b".to_string(), "prepare")
        ]
    );
    let full = bft::BlockInProgress {
        pre_prepared: true,
        prepares_present: vec![true; 4],
        commits_present: vec![true; 4],
    };
    assert!(node.block_messages_to_retransmit(state, &full).is_empty());
}

/// U-74 S6 (`OutputModule.fetchNewEpochTopologyIfNeeded`, `IssConsensusModule.startNewEpochUnlessOffboarded`): a node that defers its epoch start
/// waits, with every block of the epoch ordered, until it is given the next epoch's topology; a node that topology does not have is off-boarded and
/// takes no further part, while the others order the new epoch without it.
#[test]
fn a_deferred_epoch_starts_on_the_topology_it_is_given_and_a_node_left_out_is_off_boarded() {
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    for node in &mut c.nodes {
        node.defer_epoch_start();
    }
    c.run(4_000);
    for node in &c.nodes {
        assert_eq!(
            node.epoch_number(),
            3,
            "the epoch does not change by itself"
        );
        assert!(
            node.awaiting_next_epoch(),
            "every block of epoch 3 is ordered"
        );
    }
    let without_d = EpochTopology {
        nodes: ["SEQ::a", "SEQ::b", "SEQ::c"].map(String::from).to_vec(),
        length: 9,
        params: None,
    };
    let (now, micros) = (c.now_ms, c.now_ms as i64 * 1000);
    for i in 0..4 {
        for m in c.nodes[i].start_next_epoch(Some(without_d.clone()), None, now, micros) {
            c.bus.push((i, m));
        }
    }
    assert!(c.nodes[3].is_offboarded());
    assert!(c.nodes[3]
        .take_events()
        .iter()
        .any(|e| matches!(e, Event::OffBoarded { epoch: 4 })));
    assert!(!c.nodes[0].is_offboarded());
    c.run(6_000);
    for i in 0..3 {
        assert_eq!(c.nodes[i].epoch_number(), 4);
        assert!(
            c.nodes[i].awaiting_next_epoch(),
            "{} ordered the nine blocks of epoch 4 without d",
            c.names[i]
        );
    }
    assert!(
        c.nodes[3].tick(c.now_ms + 60_000, 0).is_empty(),
        "d proposes nothing"
    );
    let prepare = c.nodes[0].sign(&prepare_message(4, 72, 0, "SEQ::a", vec![1; 32]));
    assert!(
        c.nodes[3].on_message(prepare, now, micros).is_empty(),
        "d votes on nothing"
    );
}

/// U-74 S6 (`IssConsensusSignatureVerifier.scala:147-166`): the canonical commits of the epoch before are verified with that epoch's keys. With the
/// keys rotated at the boundary, the first proposal of the new epoch holds with the previous keys kept, and not without them.
#[test]
fn canonical_commits_of_the_epoch_before_are_verified_with_its_keys() {
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    for node in &mut c.nodes {
        node.defer_epoch_start();
    }
    c.run(4_000);
    let a = &mut c.nodes[0];
    let (now, micros) = (c.now_ms, c.now_ms as i64 * 1000);
    // the keys all rotated: none of the old fingerprints is known any more
    let rotated: KeyLookup = Box::new(|_, _| None);
    let _ = a.start_next_epoch(None, Some(rotated), now, micros);
    let commits = a.last_epoch_last_commits.clone();
    assert!(!commits.is_empty());
    let pp = bft::PrePrepare {
        block: Some(bft::OrderingBlock { proofs: vec![] }),
        bft_time_canonical_commit_set: Some(bft::CanonicalCommitSet {
            canonical_commits: commits,
        }),
    };
    let nodes = a.nodes.clone();
    let place = |previous_keys| crate::verify::ProposalPlace {
        epoch: 4,
        block: 72,
        epoch_start_block: 72,
        previous_in_segment: None,
        current: &nodes,
        previous: Some(&nodes),
        previous_keys,
        max_proofs: crate::verify::MAX_PROOFS_PER_PROPOSAL,
    };
    assert_eq!(
        crate::verify::check_pre_prepare(&pp, &place(a.previous_keys.as_ref()), &a.keys),
        Ok(())
    );
    assert!(
        crate::verify::check_pre_prepare(&pp, &place(None), &a.keys).is_err(),
        "with only the rotated keys the old commits do not verify"
    );
}

/// U-74 S9 (`IssConsensusModule.processNewEpochTopology`, `BlacklistLeaderSelectionPolicyState.updateBlacklist`): an epoch runs on the sequencing
/// parameters of its topology. Its view change timeouts and blacklisting are the new ones, and an epoch whose topology has none keeps them.
#[test]
fn an_epoch_runs_on_the_sequencing_parameters_of_its_topology() {
    use crate::blacklist::{BlacklistConfig, HowLongToBlacklist, HowManyCanWeBlacklist};
    use crate::sequencing_parameters::SequencingParameters;
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    for node in &mut c.nodes {
        node.defer_epoch_start();
    }
    c.run(4_000);
    let params = SequencingParameters {
        view_change_timeout_ms: 3_000,
        view_change_timeout_step_ms: 500,
        view_change_timeout_upper_bound_ms: 1_000,
        segment_length: 2,
        blacklist: BlacklistConfig {
            how_long: HowLongToBlacklist::Exponential {
                maximum: Some(5),
                initial_value: 0,
            },
            how_many: HowManyCanWeBlacklist::NoBlacklisting,
        },
        max_requests_in_batch: 4,
        max_batches_per_proposal: 2,
        stricter_detection_of_requests_potentially_changing_ordering_topology: true,
    };
    let nodes: Vec<String> = ["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"]
        .map(String::from)
        .to_vec();
    let (now, micros) = (c.now_ms, c.now_ms as i64 * 1000);
    let a = &mut c.nodes[0];
    assert_eq!(a.sequencing_parameters(), SequencingParameters::default());
    let _ = a.start_next_epoch(
        Some(EpochTopology {
            nodes,
            length: params.epoch_length(4),
            params: Some(params),
        }),
        None,
        now,
        micros,
    );
    assert_eq!(a.epoch_number(), 4);
    assert_eq!(a.sequencing_parameters(), params);
    assert_eq!(a.policy_state().config, params.blacklist);
    assert_eq!(
        a.policy_state().epoch_length,
        8,
        "segment length 2 × 4 nodes"
    );
    assert_eq!(a.timeout_for_view(0), 3_000);
    assert_eq!(a.timeout_for_view(4), 4_000, "3 s + at most 1 s of steps");
}

/// U-74 S8 (`OriginalLeaderSegmentState.scala:84-89, 122-129, 211-213`; `IssSegmentModule.scala:435, 471-475`):
/// an original leader still in view 0 stops proposing new view-0 slots once any block in its own
/// segment is ordered with `view_number > 0`, resumes proposing in the next epoch, and also sets
/// the guard during startup PBFT replay of a `view > 0` block.
#[test]
fn s8_leader_stops_proposing_after_observing_nonzero_view_ordered_block() {
    use crate::blacklist::{BlacklistConfig, HowLongToBlacklist, HowManyCanWeBlacklist};
    use crate::sequencing_parameters::SequencingParameters;

    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    let no_blacklist = SequencingParameters {
        blacklist: BlacklistConfig {
            how_long: HowLongToBlacklist::NoBlacklisting,
            how_many: HowManyCanWeBlacklist::NoBlacklisting,
        },
        ..SequencingParameters::default()
    };
    c.nodes[0].set_sequencing_parameters(no_blacklist);
    c.nodes[0].set_view_change_timeout(600_000, 0);

    let si = c.nodes[0]
        .epoch()
        .segments
        .iter()
        .position(|s| s.original_leader == "SEQ::a")
        .unwrap();
    let a_slots = c.nodes[0].epoch().segments[si].slots.clone();
    let view1_leader = c.nodes[0].leader_in_view(si, 1).unwrap();
    let view1_idx = c.names.iter().position(|n| n == &view1_leader).unwrap();

    let cert_for = |c: &Cluster, block: i64, view: i64, leader_idx: usize, leader_name: &str| {
        let pp = signed_by(
            c,
            leader_idx,
            &pre_prepare_message(
                3,
                block,
                view,
                leader_name,
                bft::OrderingBlock { proofs: vec![] },
                bft::CanonicalCommitSet {
                    canonical_commits: vec![],
                },
            ),
        );
        let hash = block_hash_of_evidence(&pp.message).unwrap();
        let commits: Vec<bft::SignedMessage> = [1, 2, 3]
            .into_iter()
            .map(|i| {
                signed_by(
                    c,
                    i,
                    &commit_message(3, block, view, &c.names[i], hash.clone(), 1_000),
                )
            })
            .collect();
        bft::CommitCertificate {
            pre_prepare: Some(pp),
            commits,
        }
    };

    // 1. Leader `SEQ::a` is still in view 0 and receives a CommitCertificate with view 1 for slot 0.
    let cert_slot0_v1 = cert_for(&c, a_slots[0], 1, view1_idx, &view1_leader);
    c.nodes[0]
        .on_commit_certificate(cert_slot0_v1.clone(), 100, 100_000)
        .unwrap();
    assert!(c.nodes[0].is_ordered(a_slots[0]));
    assert_eq!(c.nodes[0].segments[si].view, 0, "leader stayed in view 0");
    assert!(c.nodes[0].observed_nonzero_view_block);

    // Queue a valid signed proof and advance clock far past EMPTY_BLOCK_CREATION_MILLIS.
    let key_of = |i: usize| ed25519_dalek::SigningKey::from_bytes(&[i as u8 + 1; 32]);
    let proof = acked_proposal(&c, &[0, 1], 3, key_of)
        .block
        .unwrap()
        .proofs
        .pop()
        .unwrap();
    c.nodes[0].queue_proof(proof.clone()).unwrap();
    let sent = c.nodes[0].tick(10_000, 10_000_000);
    assert!(
        !sent
            .iter()
            .filter_map(ConsensusNode::decode_consensus)
            .any(|m| {
                matches!(
                    m.message,
                    Some(bft::consensus_message::Message::PrePrepare(_))
                )
            }),
        "must not propose slot 1 in epoch 3 after observing view > 0 ordered block in own segment"
    );
    assert_eq!(c.nodes[0].pending_proofs_len(), 1);

    // 2. Complete the remaining blocks of epoch 3 so `SEQ::a` enters epoch 4, then verify resumption.
    for block in 60..72 {
        if c.nodes[0].is_ordered(block) {
            continue;
        }
        let leader_name = c.nodes[0].epoch().leader_of(block).unwrap().to_string();
        let leader_idx = c.names.iter().position(|n| n == &leader_name).unwrap();
        let cert = cert_for(&c, block, 0, leader_idx, &leader_name);
        c.nodes[0]
            .on_commit_certificate(cert, 10_100, 10_100_000)
            .unwrap();
    }
    assert_eq!(c.nodes[0].epoch_number(), 4);
    assert!(!c.nodes[0].observed_nonzero_view_block);
    assert_eq!(c.nodes[0].pending_proofs_len(), 1);

    let next_epoch_sent = c.nodes[0].tick(11_000, 11_000_000);
    let next_pp = next_epoch_sent
        .iter()
        .filter_map(ConsensusNode::decode_consensus)
        .find_map(|m| match m.message {
            Some(bft::consensus_message::Message::PrePrepare(pp)) => Some((m.block_metadata, pp)),
            _ => None,
        })
        .expect("leader resumes proposing in the next epoch");
    assert_eq!(next_pp.0.unwrap().epoch_number, 4);
    assert_eq!(next_pp.1.block.unwrap().proofs.len(), 1);

    // 3. Startup PBFT replay of a view > 0 block (both `Commit`+`NewView` replay and `CommitCertificate` replay).
    let mut restarted = ConsensusNode::new(
        "SEQ::a",
        &c.names,
        info(),
        Signer {
            key: key_of(0),
            fingerprint: "fp-SEQ::a".into(),
        },
        keys_of(&c.names),
        0,
    );
    restarted.set_view_change_timeout(600_000, 0);
    let view_changes: Vec<bft::SignedMessage> = [1, 2, 3]
        .into_iter()
        .map(|i| {
            signed_by(
                &c,
                i,
                &bft::ConsensusMessage {
                    block_metadata: Some(bft::BlockMetadata {
                        epoch_number: 3,
                        block_number: a_slots[0],
                    }),
                    view_number: 1,
                    from: c.names[i].clone(),
                    message: Some(bft::consensus_message::Message::ViewChange(
                        bft::ViewChange {
                            consensus_certs: Vec::new(),
                        },
                    )),
                },
            )
        })
        .collect();
    let pre_prepares: Vec<bft::SignedMessage> = a_slots
        .iter()
        .map(|&block| {
            signed_by(
                &c,
                view1_idx,
                &pre_prepare_message(
                    3,
                    block,
                    1,
                    &view1_leader,
                    bft::OrderingBlock { proofs: vec![] },
                    bft::CanonicalCommitSet {
                        canonical_commits: vec![],
                    },
                ),
            )
        })
        .collect();
    let hash_replay = block_hash_of_evidence(&pre_prepares[0].message).unwrap();
    for i in [1, 2, 3] {
        let commit = signed_by(
            &c,
            i,
            &commit_message(3, a_slots[0], 1, &c.names[i], hash_replay.clone(), 1_000),
        );
        let _ = restarted.on_message(commit, 10, 10_000);
    }
    let nv = signed_by(
        &c,
        view1_idx,
        &bft::ConsensusMessage {
            block_metadata: Some(bft::BlockMetadata {
                epoch_number: 3,
                block_number: a_slots[0],
            }),
            view_number: 1,
            from: view1_leader,
            message: Some(bft::consensus_message::Message::NewView(bft::NewView {
                view_changes,
                pre_prepares,
            })),
        },
    );
    let _ = restarted.on_message(nv, 20, 20_000);
    assert!(restarted.is_ordered(a_slots[0]));
    assert!(restarted.observed_nonzero_view_block);
    restarted.queue_proof(proof.clone()).unwrap();
    let replay_sent = restarted.tick(10_000, 10_000_000);
    assert!(
        !replay_sent
            .iter()
            .filter_map(ConsensusNode::decode_consensus)
            .any(|m| matches!(
                m.message,
                Some(bft::consensus_message::Message::PrePrepare(_))
            )),
        "restarted node must not propose after PBFT replay of view > 0 block"
    );

    let mut restarted_cert = ConsensusNode::new(
        "SEQ::a",
        &c.names,
        info(),
        Signer {
            key: key_of(0),
            fingerprint: "fp-SEQ::a".into(),
        },
        keys_of(&c.names),
        0,
    );
    restarted_cert.set_view_change_timeout(600_000, 0);
    restarted_cert
        .on_commit_certificate(cert_slot0_v1, 20, 20_000)
        .unwrap();
    assert!(restarted_cert.observed_nonzero_view_block);
    restarted_cert.queue_proof(proof).unwrap();
    let replay_cert_sent = restarted_cert.tick(10_000, 10_000_000);
    assert!(replay_cert_sent.is_empty());
}

/// U-74 S12a (`ViewChangeMessageValidator.scala:70-83, 182-187`): both standalone `ViewChange`
/// and `NewView` embedding a `ViewChange` must reject duplicate consensus certificates for the
/// same `block_number`.
#[test]
fn s12_view_change_with_duplicate_block_certificates_is_rejected() {
    let mut c = Cluster::new(&["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"], info());
    let slots = c.nodes[0].epoch().segments[0].slots.clone();
    let first_block = slots[0];
    let orig_leader = c.nodes[0].epoch().segments[0].original_leader.clone();
    let orig_idx = c.names.iter().position(|n| n == &orig_leader).unwrap();
    let view1_leader = c.nodes[0].leader_in_view(0, 1).unwrap();
    let view1_idx = c.names.iter().position(|n| n == &view1_leader).unwrap();
    let view2_leader = c.nodes[0].leader_in_view(0, 2).unwrap();
    let view2_idx = c.names.iter().position(|n| n == &view2_leader).unwrap();

    let make_prepare_cert = |view: i64, leader_idx: usize, leader_name: &str, voters: &[usize]| {
        let pp = signed_by(
            &c,
            leader_idx,
            &pre_prepare_message(
                3,
                first_block,
                view,
                leader_name,
                bft::OrderingBlock { proofs: vec![] },
                bft::CanonicalCommitSet {
                    canonical_commits: vec![],
                },
            ),
        );
        let hash = block_hash_of_evidence(&pp.message).unwrap();
        let prepares = voters
            .iter()
            .map(|&i| {
                signed_by(
                    &c,
                    i,
                    &prepare_message(3, first_block, view, &c.names[i], hash.clone()),
                )
            })
            .collect();
        (
            pp.clone(),
            bft::ConsensusCertificate {
                certificate: Some(bft::consensus_certificate::Certificate::PrepareCertificate(
                    bft::PrepareCertificate {
                        pre_prepare: Some(pp),
                        prepares,
                    },
                )),
            },
        )
    };

    let (_pp_v0, cert_v0) = make_prepare_cert(0, orig_idx, &orig_leader, &[0, 1, 2]);
    let (pp_v1, cert_v1) = make_prepare_cert(1, view1_idx, &view1_leader, &[1, 2, 3]);
    assert_eq!(c.nodes[0].verify_certificate(&cert_v0, 2), Ok(()));
    assert_eq!(c.nodes[0].verify_certificate(&cert_v1, 2), Ok(()));

    // 1. Standalone ViewChange carrying two valid certificates for `first_block`.
    let evil_idx = 3;
    let evil_name = c.names[evil_idx].clone();
    let dup_vc_msg = bft::ConsensusMessage {
        block_metadata: Some(bft::BlockMetadata {
            epoch_number: 3,
            block_number: first_block,
        }),
        view_number: 2,
        from: evil_name.clone(),
        message: Some(bft::consensus_message::Message::ViewChange(
            bft::ViewChange {
                consensus_certs: vec![cert_v0, cert_v1],
            },
        )),
    };
    let signed_dup_vc = signed_by(&c, evil_idx, &dup_vc_msg);
    let _ = c.nodes[0].on_message(signed_dup_vc.clone(), 100, 100_000);
    assert!(
        c.nodes[0].segments[0]
            .view_changes
            .get(&2)
            .is_none_or(|vs| !vs.view_changes.contains_key(&evil_name)),
        "standalone ViewChange with duplicate certs for one block must not be stored"
    );
    let vc_events = c.nodes[0].take_events();
    assert!(
        vc_events.iter().any(|e| matches!(
            e,
            Event::Dropped(msg) if msg.contains("more than one consensus certificate for block")
        )),
        "expected duplicate certificate drop event, got {vc_events:?}"
    );

    // 2. Embedded ViewChange inside NewView carrying the same duplicate certificates.
    let mut view_changes = vec![signed_dup_vc];
    for i in [1usize, 2usize] {
        view_changes.push(signed_by(
            &c,
            i,
            &bft::ConsensusMessage {
                block_metadata: Some(bft::BlockMetadata {
                    epoch_number: 3,
                    block_number: first_block,
                }),
                view_number: 2,
                from: c.names[i].clone(),
                message: Some(bft::consensus_message::Message::ViewChange(
                    bft::ViewChange {
                        consensus_certs: Vec::new(),
                    },
                )),
            },
        ));
    }
    let mut pre_prepares = vec![pp_v1];
    for &block in &slots[1..] {
        pre_prepares.push(signed_by(
            &c,
            view2_idx,
            &pre_prepare_message(
                3,
                block,
                2,
                &view2_leader,
                bft::OrderingBlock { proofs: vec![] },
                bft::CanonicalCommitSet {
                    canonical_commits: vec![],
                },
            ),
        ));
    }
    let nv_msg = bft::ConsensusMessage {
        block_metadata: Some(bft::BlockMetadata {
            epoch_number: 3,
            block_number: first_block,
        }),
        view_number: 2,
        from: view2_leader,
        message: Some(bft::consensus_message::Message::NewView(bft::NewView {
            view_changes,
            pre_prepares,
        })),
    };
    let err = c.nodes[0].validate_new_view(0, 2, &nv_msg).unwrap_err();
    assert!(
        err.contains("more than one consensus certificate for block"),
        "expected duplicate block certificate error from validate_new_view, got: {err}"
    );
    let signed_nv = signed_by(&c, view2_idx, &nv_msg);
    let _ = c.nodes[0].on_message(signed_nv, 150, 150_000);
    assert_eq!(c.nodes[0].segments[0].view, 0);
    let nv_events = c.nodes[0].take_events();
    assert!(
        nv_events.iter().any(|e| matches!(
            e,
            Event::Dropped(msg) if msg.contains("more than one consensus certificate for block")
        )),
        "expected NewView drop event, got {nv_events:?}"
    );
}

/// U-74 S11 (`DisseminationStatus.scala:78-107`, `AvailabilityModule.scala:821-901`):
/// `revalidate_pending_proofs` on epoch transition strips acks from removed or unverified nodes,
/// retains proofs still meeting the new weak quorum with trimmed acks, moves proofs below weak
/// quorum to `regressed_proofs`, and drops expired proofs.
#[test]
fn s11_pending_proofs_revalidated_across_epoch_topology_change() {
    let names_0 = ["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::d"];
    let info_0 = EpochInfo {
        number: 0,
        start_block_number: 0,
        length: 4,
    };
    let mut c = Cluster::new(&names_0, info_0);
    for node in &mut c.nodes {
        node.defer_epoch_start();
    }
    c.run(2_000);
    assert!(c.nodes.iter().all(|n| n.awaiting_next_epoch()));

    let sign_proof = |payload: &[u8], epoch: i64, ackers: &[usize]| -> bft::ProofOfAvailability {
        let batch = crate::availability::batch_id(
            &[crate::availability::Request {
                tag: "send".into(),
                payload: payload.to_vec(),
            }],
            epoch,
            37,
        )
        .unwrap();
        let acks = ackers
            .iter()
            .map(|&i| {
                let key = ed25519_dalek::SigningKey::from_bytes(&[i as u8 + 1; 32]);
                let sig = crate::availability::sign_ack(
                    &batch,
                    epoch,
                    &c.names[i],
                    &key,
                    &format!("fp-{}", c.names[i]),
                )
                .unwrap();
                bft::AvailabilityAck {
                    from: c.names[i].clone(),
                    signature: Some(sig),
                }
            })
            .collect();
        bft::ProofOfAvailability {
            batch_id: batch.0,
            acks,
            epoch_number: epoch,
        }
    };

    // In epoch 0 (`{a, b, c, d}`, weak = 2), both {a, b, d} and {a, d} are valid.
    let proof1 = sign_proof(b"keep-after-removal", 0, &[0, 1, 3]);
    let proof2 = sign_proof(b"regress-after-removal", 0, &[0, 3]);
    assert_eq!(
        c.nodes[0].check_proofs(&[proof1.clone(), proof2.clone()]),
        Ok(())
    );
    c.nodes[0].queue_proof(proof1.clone()).unwrap();
    c.nodes[0].queue_proof(proof2.clone()).unwrap();
    assert_eq!(c.nodes[0].pending_proofs_len(), 2);

    // Advance to epoch 1 removing `d` and adding `e` (`{a, b, c, e}`, n = 4 => weak = 2).
    // Note `weak_quorum_size(3) == 1` per `OrderingTopology.scala:168-181`, so 4-node `{a, b, c, e}`
    // preserves `weak = 2` where `{a, b}` stays valid and `{a}` falls below weak quorum.
    let names_1 = ["SEQ::a", "SEQ::b", "SEQ::c", "SEQ::e"]
        .map(String::from)
        .to_vec();
    let keys_1 = || -> KeyLookup {
        let names = names_1.clone();
        Box::new(move |from, fp| {
            let seed = match from {
                "SEQ::a" => 1u8,
                "SEQ::b" => 2u8,
                "SEQ::c" => 3u8,
                "SEQ::e" => 5u8,
                _ => return None,
            };
            let _ = names.iter().find(|n| n.as_str() == from)?;
            (fp == format!("fp-{from}")).then(|| {
                crate::wire::test_key(
                    &ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key(),
                    Some(fp),
                )
            })
        })
    };
    let topo_1 = EpochTopology {
        nodes: names_1.clone(),
        length: 4,
        params: None,
    };
    let (now, micros) = (c.now_ms, c.now_ms as i64 * 1000);
    for i in 0..4 {
        let _ = c.nodes[i].start_next_epoch(Some(topo_1.clone()), Some(keys_1()), now, micros);
    }
    assert!(c.nodes[3].is_offboarded());
    assert_eq!(c.nodes[0].epoch_number(), 1);
    assert_eq!(c.nodes[0].pending_proofs_len(), 1);

    let regressed = c.nodes[0].take_regressed_proofs();
    assert_eq!(regressed.len(), 1);
    assert_eq!(regressed[0].batch_id, proof2.batch_id);
    let reg_ackers: Vec<&str> = regressed[0].acks.iter().map(|a| a.from.as_str()).collect();
    assert_eq!(
        reg_ackers,
        vec!["SEQ::a"],
        "removed node d must be stripped"
    );
    assert!(c.nodes[0].take_regressed_proofs().is_empty());

    // `proof1` stays queued with `{a, b}` (`d` stripped) and is proposed validly in epoch 1.
    let sent = c.nodes[0].tick(now + 100, micros + 100_000);
    let pp_signed = sent
        .iter()
        .find(|m| {
            ConsensusNode::decode_consensus(m).is_some_and(|cm| {
                matches!(
                    cm.message,
                    Some(bft::consensus_message::Message::PrePrepare(_))
                )
            })
        })
        .cloned()
        .expect("SEQ::a proposes proof1 in epoch 1");
    let pp = match ConsensusNode::decode_consensus(&pp_signed).unwrap().message {
        Some(bft::consensus_message::Message::PrePrepare(pp)) => pp,
        _ => unreachable!(),
    };
    let proposed_proofs = &pp.block.unwrap().proofs;
    assert_eq!(proposed_proofs.len(), 1);
    assert_eq!(proposed_proofs[0].batch_id, proof1.batch_id);
    let kept_ackers: Vec<&str> = proposed_proofs[0]
        .acks
        .iter()
        .map(|a| a.from.as_str())
        .collect();
    assert_eq!(kept_ackers, vec!["SEQ::a", "SEQ::b"]);
    assert_eq!(c.nodes[1].check_proofs(proposed_proofs), Ok(()));
    let _ = c.nodes[1].on_message(pp_signed, now + 100, micros + 100_000);
    let peer_events = c.nodes[1].take_events();
    assert!(
        !peer_events.iter().any(|e| matches!(e, Event::Dropped(_))),
        "peer must accept trimmed proof proposal without dropping: {peer_events:?}"
    );

    // Expired proofs (> BATCH_VALIDITY_EPOCHS old) are dropped outright, not regressed.
    let mut aged = ConsensusNode::new(
        "SEQ::a",
        &names_1,
        EpochInfo {
            number: BATCH_VALIDITY_EPOCHS,
            start_block_number: BATCH_VALIDITY_EPOCHS * 4,
            length: 4,
        },
        Signer {
            key: ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]),
            fingerprint: "fp-SEQ::a".into(),
        },
        keys_1(),
        0,
    );
    aged.queue_proof(proof1).unwrap();
    aged.revalidate_pending_proofs();
    assert_eq!(aged.pending_proofs_len(), 0);
    assert!(aged.take_regressed_proofs().is_empty());
}
