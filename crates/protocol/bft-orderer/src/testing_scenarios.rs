//! Scenarios on the simulated cluster: the faults bundle 6 closed (a forged certificate, a manipulated canonical commit set, a node that floods
//! future-epoch messages, a crash and restart in the middle of an epoch) and a property run over many seeds.
use super::*;
use crate::consensus::{commit_message, pre_prepare_message, prepare_message};

const NODES: usize = 4;
const EPOCH_LENGTH: i64 = 8;
const FAULTY: usize = 3;

fn assert_safe(sim: &Sim) {
    assert!(
        sim.conflicts.is_empty(),
        "two blocks at one height: {:?}",
        &sim.conflicts[..sim.conflicts.len().min(3)]
    );
}

fn last_outputs(sim: &Sim) -> Vec<Option<i64>> {
    (0..sim.len()).map(|i| sim.last_output(i)).collect()
}

/// Every honest node output at least `blocks` blocks after `before`.
fn assert_live(sim: &Sim, before: &[Option<i64>], blocks: i64) {
    for i in sim.honest() {
        let from = before[i].unwrap_or(-1);
        let now = sim.last_output(i).unwrap_or(-1);
        assert!(
            now - from >= blocks,
            "{} output blocks up to {now} after {from}, fewer than {blocks} more (outputs of all: {:?})",
            sim.name(i),
            last_outputs(sim)
        );
    }
}

/// The honest outputs of blocks the faulty node led whose proposal is of view 0 (the faulty node's own, not an empty block of a new view).
fn faulty_proposals_output(sim: &Sim) -> usize {
    sim.honest()
        .flat_map(|i| sim.outputs[i].values())
        .filter(|o| o.original_leader == sim.name(FAULTY) && o.proposal_view == 0)
        .count()
}

/// The faulty node runs nothing and sends, for every block it leads that node 0 has not ordered, a commit certificate of an empty proposal of its
/// own: with `genuine`, commits signed by the nodes they name; otherwise all signed by the faulty node under the others' names.
fn run_with_certificates(genuine: bool) -> Sim {
    let mut sim = Sim::new(NODES, EPOCH_LENGTH, 7);
    sim.byzantine.insert(FAULTY);
    sim.crash(FAULTY);
    sim.run_with(15_000, |sim| {
        if !sim.now_ms.is_multiple_of(500) {
            return;
        }
        let Some(epoch) = sim.node(0).map(|n| n.epoch().clone()) else {
            return;
        };
        let Some(segment) = epoch.segment_of(sim.name(FAULTY)).cloned() else {
            return;
        };
        for block in segment.slots {
            if sim.node(0).is_some_and(|n| n.is_ordered(block)) {
                continue;
            }
            let proposal = sim.sign_as(
                FAULTY,
                FAULTY,
                &pre_prepare_message(
                    epoch.info.number,
                    block,
                    0,
                    sim.name(FAULTY),
                    bft::OrderingBlock { proofs: vec![] },
                    bft::CanonicalCommitSet {
                        canonical_commits: vec![],
                    },
                ),
            );
            let hash = block_hash_of_evidence(&proposal.message).unwrap();
            let commits: Vec<bft::SignedMessage> = [FAULTY, 0, 1]
                .into_iter()
                .map(|claimed| {
                    let signer = if genuine { claimed } else { FAULTY };
                    sim.sign_as(
                        signer,
                        claimed,
                        &commit_message(
                            epoch.info.number,
                            block,
                            0,
                            sim.name(claimed),
                            hash.clone(),
                            sim.now_ms as i64 * 1_000,
                        ),
                    )
                })
                .collect();
            for to in 0..FAULTY {
                sim.post(
                    FAULTY,
                    to,
                    Wire::Certificate(bft::CommitCertificate {
                        pre_prepare: Some(proposal.clone()),
                        commits: commits.clone(),
                    }),
                );
            }
        }
    });
    sim
}

#[test]
fn a_certificate_with_forged_commits_orders_nothing_and_the_others_go_on() {
    // the control: the same certificates with genuine commits are taken, so the run would see a forged one that got through
    let genuine = run_with_certificates(true);
    assert!(
        faulty_proposals_output(&genuine) > 0,
        "genuine certificates order the faulty node's proposals"
    );
    assert_safe(&genuine);

    let sim = run_with_certificates(false);
    assert_safe(&sim);
    assert_eq!(
        faulty_proposals_output(&sim),
        0,
        "no proposal of a forged certificate is output"
    );
    assert!(sim.some_honest_dropped("a commit certificate refused"));
    assert_live(&sim, &[None; NODES], 2 * EPOCH_LENGTH);
}

/// The faulty node's proposals go out with the last commit of their canonical commit set re-signed by the faulty node under the name it carries
/// (`PbftMessageValidatorImpl.validateCanonicalCommitSet`: each commit is the signature of the node it names).
fn forge_a_canonical_commit(sim: &Sim, from: usize, m: bft::SignedMessage) -> bft::SignedMessage {
    let Some(mut message) = decode_consensus(&m) else {
        return m;
    };
    let Some(bft::consensus_message::Message::PrePrepare(pp)) = message.message.as_mut() else {
        return m;
    };
    let Some(set) = pp.bft_time_canonical_commit_set.as_mut() else {
        return m;
    };
    let Some(target) = set
        .canonical_commits
        .iter()
        .position(|c| c.from != sim.name(from))
    else {
        return m;
    };
    let Some(commit) = decode_consensus(&set.canonical_commits[target]) else {
        return m;
    };
    let claimed = (0..sim.len())
        .find(|i| sim.name(*i) == commit.from)
        .unwrap();
    set.canonical_commits[target] = sim.sign_as(from, claimed, &commit);
    sim.sign_as(from, from, &message)
}

#[test]
fn proposals_with_a_forged_canonical_commit_are_refused_and_the_others_go_on() {
    let mut sim = Sim::new(NODES, EPOCH_LENGTH, 21);
    sim.set_tamper(FAULTY, forge_a_canonical_commit);
    sim.run_for(15_000);
    assert_safe(&sim);
    assert!(
        sim.some_honest_dropped("that does not hold"),
        "the honest nodes refused the faulty proposals"
    );
    assert_live(&sim, &[None; NODES], 2 * EPOCH_LENGTH);
}

#[test]
fn a_node_that_floods_messages_of_future_epochs_does_not_stop_the_others() {
    let mut sim = Sim::new(NODES, EPOCH_LENGTH, 33);
    sim.byzantine.insert(FAULTY);
    let mut flooded = 0u64;
    sim.run_with(12_000, |sim| {
        if !sim.now_ms.is_multiple_of(250) {
            return;
        }
        let Some(epoch) = sim.node(0).map(ConsensusNode::epoch_number) else {
            return;
        };
        for k in 0..100u64 {
            flooded += 1;
            let mut hash = vec![0u8; 34];
            hash[..8].copy_from_slice(&flooded.to_be_bytes());
            let junk = sim.sign_as(
                FAULTY,
                FAULTY,
                &prepare_message(
                    epoch + 50,
                    (epoch + 50) * EPOCH_LENGTH + (k as i64 % EPOCH_LENGTH),
                    0,
                    sim.name(FAULTY),
                    hash,
                ),
            );
            for to in 0..FAULTY {
                sim.post(FAULTY, to, Wire::Consensus(junk.clone()));
            }
        }
    });
    assert!(
        flooded > 4 * crate::fair_queue::CONSENSUS_QUEUE_PER_NODE_QUOTA as u64,
        "the flood is over the quota"
    );
    assert!(sim.some_honest_dropped("PerNodeQuotaExceeded"));
    assert_safe(&sim);
    assert_live(&sim, &[None; NODES], 3 * EPOCH_LENGTH);
}

#[test]
fn a_node_that_crashes_in_the_middle_of_an_epoch_restarts_and_catches_up() {
    let mut sim = Sim::new(NODES, EPOCH_LENGTH, 45);
    let victim = 2;
    // until the victim has output a block in the middle of an epoch after the first
    for _ in 0..1_000 {
        if sim
            .last_output(victim)
            .is_some_and(|b| b >= EPOCH_LENGTH && (b + 1) % EPOCH_LENGTH != 0)
        {
            break;
        }
        sim.run_for(TICK_MS);
    }
    let crashed_at = sim.last_output(victim).unwrap();
    assert!(
        (crashed_at + 1) % EPOCH_LENGTH != 0,
        "in the middle of an epoch"
    );
    sim.crash(victim);
    sim.run_for(5_000);
    let others = last_outputs(&sim);
    assert!(
        others[0].unwrap() > crashed_at + EPOCH_LENGTH,
        "the three others went on without it"
    );
    sim.restart(victim);
    sim.run_for(15_000);
    assert_safe(&sim);
    let epochs: Vec<i64> = (0..NODES)
        .map(|i| sim.node(i).unwrap().epoch_number())
        .collect();
    assert!(
        epochs[victim] + 1 >= epochs[0],
        "the restarted node caught up: epochs {epochs:?}"
    );
    assert_live(&sim, &others, 2 * EPOCH_LENGTH);
}

/// A run of one seed: messages dropped, delayed and duplicated at rates drawn from the seed, one node crashed and restarted at drawn times; then the
/// network heals. Returns the run and the honest outputs at the moment it healed.
fn faulty_then_healed(seed: u64) -> (Sim, Vec<Option<i64>>) {
    let mut schedule = Rng::new(seed.wrapping_mul(31).wrapping_add(17));
    let mut sim = Sim::new(NODES, EPOCH_LENGTH, seed);
    sim.faults = Faults {
        drop_pct: schedule.below(25),
        dup_pct: schedule.below(25),
        max_delay_ms: 1 + schedule.below(300),
    };
    let victim = schedule.below(NODES as u64) as usize;
    let crash_at = 1_000 + schedule.below(5_000);
    let down_for = 1_000 + schedule.below(4_000);
    sim.run_for(crash_at);
    sim.crash(victim);
    sim.run_for(down_for);
    sim.restart(victim);
    sim.run_for(10_000 - (crash_at + down_for).min(9_000));
    sim.faults = Faults::NONE;
    let healed = last_outputs(&sim);
    sim.run_for(12_000);
    (sim, healed)
}

const SEEDS: u64 = 16;

#[test]
fn over_many_seeds_no_two_blocks_at_one_height_and_blocks_go_on_once_the_faults_heal() {
    let failures: Vec<String> = std::thread::scope(|scope| {
        let runs: Vec<_> = (0..SEEDS)
            .map(|seed| {
                scope.spawn(move || {
                    let (sim, healed) = faulty_then_healed(seed);
                    let mut failed = Vec::new();
                    if !sim.conflicts.is_empty() {
                        failed.push(format!("seed {seed}: {:?}", &sim.conflicts[..1]));
                    }
                    for i in sim.honest() {
                        let (from, now) = (healed[i].unwrap_or(-1), sim.last_output(i).unwrap_or(-1));
                        if now - from < 2 * EPOCH_LENGTH {
                            failed.push(format!(
                                "seed {seed}: {} output up to {now} after healing at {from} (all: {:?})",
                                sim.name(i),
                                last_outputs(&sim)
                            ));
                        }
                    }
                    failed
                })
            })
            .collect();
        runs.into_iter().flat_map(|r| r.join().unwrap()).collect()
    });
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn a_seed_gives_the_same_run() {
    let (a, _) = faulty_then_healed(5);
    let (b, _) = faulty_then_healed(5);
    assert_eq!(a.fingerprint_of_run(), b.fingerprint_of_run());
    let (c, _) = faulty_then_healed(6);
    assert_ne!(a.fingerprint_of_run(), c.fingerprint_of_run());
}

/// U-71: what a node keeps to answer a state transfer is the certificate it ordered the block with (`Event::BlockCertified`). Every one of them, of
/// every node and every block, holds for a requester's check (`verify_certificate`, as `on_block_transfer_response` runs it) and names its block;
/// with a commit taken out it no longer does (negative control).
#[test]
fn every_certified_block_carries_a_commit_certificate_that_verifies() {
    use prost::Message as _;
    let mut sim = Sim::new(NODES, EPOCH_LENGTH, 11);
    sim.run_for(12_000);
    assert_safe(&sim);
    let names = sim.names().to_vec();
    let membership = crate::verify::Membership {
        nodes: &names,
        strong_quorum: crate::topology::strong_quorum_size(names.len()),
    };
    let keys = sim.keys();
    let mut checked = 0usize;
    for i in 0..sim.len() {
        assert!(
            sim.certified[i].len() as i64 >= 2 * EPOCH_LENGTH,
            "{} certified only {} blocks",
            sim.name(i),
            sim.certified[i].len()
        );
        for (block, raw) in &sim.certified[i] {
            let cert = bft::CommitCertificate::decode(raw.as_slice()).expect("certificate decodes");
            let named = cert
                .pre_prepare
                .as_ref()
                .and_then(|pp| crate::wire::unwrap_versioned(&pp.message, 30).ok())
                .and_then(|inner| bft::ConsensusMessage::decode(inner.as_slice()).ok())
                .and_then(|m| m.block_metadata)
                .map(|m| m.block_number);
            assert_eq!(named, Some(*block), "the certificate is of its own block");
            let wrap = |c: bft::CommitCertificate| bft::ConsensusCertificate {
                certificate: Some(bft::consensus_certificate::Certificate::CommitCertificate(
                    c,
                )),
            };
            crate::verify::verify_certificate(&wrap(cert.clone()), &membership, &keys, None)
                .unwrap_or_else(|e| panic!("{} block {block}: {e}", sim.name(i)));
            let mut short = cert;
            short.commits.pop();
            assert!(
                crate::verify::verify_certificate(&wrap(short), &membership, &keys, None).is_err(),
                "a certificate short of a strong quorum must not hold"
            );
            checked += 1;
        }
    }
    assert!(checked > 0);
}

fn status_of(epoch: &crate::epoch::Epoch, complete: impl Fn(i64) -> bool) -> bft::EpochStatus {
    use bft::{block_status, segment_status};
    bft::EpochStatus {
        epoch_number: epoch.info.number,
        segments: epoch
            .segments
            .iter()
            .map(|segment| bft::SegmentStatus {
                status: Some(segment_status::Status::InProgress(bft::SegmentInProgress {
                    view_number: 0,
                    block_statuses: segment
                        .slots
                        .iter()
                        .map(|b| bft::BlockStatus {
                            status: Some(if complete(*b) {
                                block_status::Status::Complete(())
                            } else {
                                block_status::Status::InProgress(bft::BlockInProgress::default())
                            }),
                        })
                        .collect(),
                })),
            })
            .collect(),
    }
}

/// U-71: a running node answers a peer's status of its epoch with the commit certificates of exactly the blocks it ordered that the status reports
/// as not complete, each one holding for the peer's check; a status that has every block gets nothing (negative control).
#[test]
fn a_status_of_the_current_epoch_is_answered_with_the_certificates_it_lacks() {
    let mut sim = Sim::new(NODES, EPOCH_LENGTH, 13);
    sim.run_for(2_500);
    // a moment when node 0 ordered some, not all, of its epoch's blocks
    let ordered_now = |sim: &Sim| {
        let node = sim.node(0).expect("node 0 runs");
        let epoch = node.epoch().clone();
        let ordered: Vec<i64> = (epoch.info.start_block_number..=epoch.info.last_block_number())
            .filter(|b| node.is_ordered(*b))
            .collect();
        (epoch, ordered)
    };
    let mut steps = 0;
    while ordered_now(&sim).1.is_empty() && steps < 1_000 {
        sim.run_for(TICK_MS);
        steps += 1;
    }
    let (epoch, ordered) = ordered_now(&sim);
    let node = sim.node(0).expect("node 0 runs");
    assert!(
        !ordered.is_empty(),
        "node 0 ordered blocks of epoch {}",
        epoch.info.number
    );
    let lacking = ordered[0];
    let answer = node.certificates_missing_from(&status_of(&epoch, |b| b != lacking));
    assert_eq!(answer.len(), 1, "only the block the status lacks");
    let names = sim.names().to_vec();
    let membership = crate::verify::Membership {
        nodes: &names,
        strong_quorum: crate::topology::strong_quorum_size(names.len()),
    };
    let wrapped = bft::ConsensusCertificate {
        certificate: Some(bft::consensus_certificate::Certificate::CommitCertificate(
            answer[0].clone(),
        )),
    };
    crate::verify::verify_certificate(&wrapped, &membership, &sim.keys(), None).expect("holds");
    let all = node.certificates_missing_from(&status_of(&epoch, |_| false));
    assert_eq!(
        all.len(),
        ordered.len(),
        "every ordered block for a status with none"
    );
    assert!(node
        .certificates_missing_from(&status_of(&epoch, |_| true))
        .is_empty());
    let mut other_epoch = status_of(&epoch, |_| false);
    other_epoch.epoch_number += 1;
    assert!(
        node.certificates_missing_from(&other_epoch).is_empty(),
        "another epoch is not answered from the consensus"
    );
}

/// `PreviousEpochsRetransmissionsTracker`: the k-th block of a past epoch is slot k / n of segment k % n.
#[test]
fn a_status_of_a_past_epoch_picks_the_certificates_by_segment_and_slot() {
    use bft::{block_status, segment_status};
    let certs: Vec<bft::CommitCertificate> = (0..6)
        .map(|k| bft::CommitCertificate {
            pre_prepare: Some(bft::SignedMessage {
                message: vec![k],
                from: String::new(),
                signature: None,
            }),
            commits: Vec::new(),
        })
        .collect();
    let in_progress = |complete: &[bool]| bft::SegmentStatus {
        status: Some(segment_status::Status::InProgress(bft::SegmentInProgress {
            view_number: 0,
            block_statuses: complete
                .iter()
                .map(|c| bft::BlockStatus {
                    status: Some(if *c {
                        block_status::Status::Complete(())
                    } else {
                        block_status::Status::InProgress(bft::BlockInProgress::default())
                    }),
                })
                .collect(),
        })),
    };
    // three segments: segment 0 has blocks 0 and 3, segment 1 has 1 and 4, segment 2 (complete) has 2 and 5
    let status = bft::EpochStatus {
        epoch_number: 4,
        segments: vec![
            in_progress(&[true, false]),
            in_progress(&[false, false]),
            bft::SegmentStatus {
                status: Some(segment_status::Status::Complete(())),
            },
        ],
    };
    let picked: Vec<u8> = crate::node::past_certificates_missing_from(&status, &certs)
        .iter()
        .map(|c| c.pre_prepare.as_ref().expect("pp").message[0])
        .collect();
    assert_eq!(picked, vec![1, 3, 4]);
}
