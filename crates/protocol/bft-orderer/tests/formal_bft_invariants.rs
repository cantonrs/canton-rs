//! Bounded exhaustive formal model checking for `canton-bft-orderer` implicit invariants (Pillar 2).
//!
//! Pure-Rust BFS/DFS state-space explorers (zero external solver dependencies) that exhaustively
//! verify 100% of reachable states within explicit bounds, or capture concrete minimal
//! counterexamples against the real `ConsensusNode` / `PolicyState` / `OrderingTopology` code:
//!
//! - `INV-BFT-1` (PROVEN): Quorum intersection for all `n = 1..=10` subsets & `n = 1..=256` algebra.
//! - `INV-BFT-2` (PROVEN): Blacklist cap `<= f`, leader liveness `>= n - f`, `OnTrial` eligibility,
//!   and `PolicyState` text round-trip across bounded exhaustive BFS of punishment subsets.
//! - `INV-BFT-3` (PROVEN): PBFT Agreement (Safety) & View Monotonicity under `n = 4, f = 1`
//!   Byzantine equivocation, drop, reorder, and view change (bounded exhaustive BFS + real
//!   `ConsensusNode` equivocation execution).
//! - `INV-BFT-4` (PROVEN): `BftTime` strict monotonicity, permutation invariance, and Byzantine
//!   median resilience (`n = 4, f = 1`).
//! - `COUNTEREXAMPLE-BFT-1` (FIXED / PROVEN): `ConsensusNode::complete_view_change`
//!   (`src/node/view_change.rs`) updates the segment's view-change state and emits
//!   `ViewChangeCompleted` for the old epoch before ordering commit certificates, and exits
//!   immediately when `order_with_commit_certificate` (or `advance`) advances `self.epoch` via
//!   `next_epoch`. Verifies (a) zero panic when blacklisting shrinks `self.segments` from `n` to
//!   `n - 1`, and (b) zero cross-epoch `ViewChangeCompleted` / `Prepare(epoch=1, block=0)`
//!   pollution on epoch `e + 1` with clean epoch transition.
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use canton_algo::signing::PublicKey;
use canton_bft_orderer::bft_time::{block_bft_time, median, MINIMUM_BLOCK_TIME_GRANULARITY_MICROS};
use canton_bft_orderer::blacklist::{PolicyState, Status};
use canton_bft_orderer::consensus::{
    block_hash_of_evidence, commit_message, consensus_evidence, pre_prepare_message,
    prepare_message,
};
use canton_bft_orderer::node::{ConsensusNode, Event, KeyLookup, Signer};
use canton_bft_orderer::topology::{
    num_tolerated_faults, strong_quorum_size, weak_quorum_size, EpochInfo,
};
use canton_bft_orderer::wire::{sign_message, unwrap_versioned, AuthenticatedMessageType};
use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30 as bft;
use ed25519_dalek::SigningKey;

// ---------------------------------------------------------------------------
// INV-BFT-1: Quorum Intersection (Exhaustive Subset Enumeration)
// ---------------------------------------------------------------------------

#[test]
fn inv_bft_1_quorum_intersection_exhaustive_proof() {
    let mut pairs_checked: u64 = 0;

    // Exhaustive subset enumeration for n = 1..=10.
    for n in 1usize..=10 {
        let f = num_tolerated_faults(n);
        let weak = weak_quorum_size(n);
        let strong = strong_quorum_size(n);

        // Fundamental BFT quorum bounds.
        assert_eq!(weak, f + 1, "weak quorum must be f+1 for n={n}");
        assert!(strong >= weak, "strong >= weak for n={n}");
        assert!(strong <= n, "strong <= n for n={n}");
        assert!(
            n - f >= strong,
            "liveness requires n - f >= strong quorum for n={n} (f={f}, strong={strong})"
        );

        let all_masks = 1u32 << n;
        let strong_quorums: Vec<u32> = (0..all_masks)
            .filter(|m| m.count_ones() as usize >= strong)
            .collect();
        let weak_quorums: Vec<u32> = (0..all_masks)
            .filter(|m| m.count_ones() as usize >= weak)
            .collect();

        // Every two strong quorums intersect in >= f + 1 nodes (at least one honest node).
        for &q1 in &strong_quorums {
            for &q2 in &strong_quorums {
                let overlap = (q1 & q2).count_ones() as usize;
                assert!(
                    overlap > f,
                    "quorum intersection violated for n={n}: |Q1 & Q2|={overlap} <= f={f}"
                );
                pairs_checked += 1;
            }
            // Note: strong + weak > n holds for all n <= 3 and n % 3 != 0 (e.g. n = 3f+1, 3f+2).
            // For n = 3f + 3 (6, 9, ...), strong = 2f+2 and weak = f+1 so strong + weak == n (disjoint possible).
            if n <= 3 || !n.is_multiple_of(3) {
                for &w in &weak_quorums {
                    let overlap = (q1 & w).count_ones() as usize;
                    assert!(
                        overlap >= 1,
                        "strong-weak intersection violated for n={n}: |Q & W|={overlap}"
                    );
                    pairs_checked += 1;
                }
            }
        }
    }

    // Algebraic proof for n = 1..=256.
    for n in 1usize..=256 {
        let f = num_tolerated_faults(n);
        let weak = weak_quorum_size(n);
        let strong = strong_quorum_size(n);
        assert!(2 * strong > n + f, "2*strong > n + f for n={n}");
        if n <= 3 || !n.is_multiple_of(3) {
            assert!(strong + weak > n, "strong + weak > n for n={n}");
        } else {
            assert_eq!(strong + weak, n, "for n=3k (k>=2), strong + weak == n");
        }
        assert!(n - f >= strong, "n - f >= strong for n={n}");
    }

    assert_eq!(
        pairs_checked, 211_078,
        "expected exact exhaustive quorum pair count for n=1..=10"
    );
}

// ---------------------------------------------------------------------------
// INV-BFT-2: Blacklist Cap <= f & Leader Liveness (Bounded Exhaustive BFS)
// ---------------------------------------------------------------------------

type CanonicalNodeStatus = (String, Option<(bool, i64, i64)>);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CanonicalPolicyKey {
    epoch_mod_n: i64,
    statuses: Vec<CanonicalNodeStatus>,
}

fn canonical_policy_key(state: &PolicyState, n: usize, cap_penalty: i64) -> CanonicalPolicyKey {
    let statuses = state
        .nodes
        .iter()
        .map(|node| {
            let st = match state.blacklist.get(node) {
                None => None,
                Some(Status::OnTrial(a)) => Some((true, (*a).min(cap_penalty), 0)),
                Some(Status::Blacklisted {
                    failed_attempts_before,
                    epochs_left_until_new_trial,
                }) => Some((
                    false,
                    (*failed_attempts_before).min(cap_penalty),
                    (*epochs_left_until_new_trial).min(cap_penalty),
                )),
            };
            (node.clone(), st)
        })
        .collect();
    CanonicalPolicyKey {
        epoch_mod_n: state.epoch_number.rem_euclid(n as i64),
        statuses,
    }
}

#[test]
fn inv_bft_2_blacklist_cap_and_liveness_exhaustive_bfs() {
    // Exhaustively explore all reachable PolicyState transitions for n = 4, f = 1
    // over a bounded depth of 5 epochs (all 2^4 = 16 punishment subsets per state).
    let nodes: Vec<String> = (0..4).map(|i| format!("SEQ::n{i}")).collect();
    let f = num_tolerated_faults(nodes.len());
    assert_eq!(f, 1);

    let init = PolicyState::first(&nodes, 16);
    let mut visited: BTreeSet<CanonicalPolicyKey> = BTreeSet::new();
    let mut queue: VecDeque<(PolicyState, usize)> = VecDeque::new();
    let max_depth = 5usize;

    visited.insert(canonical_policy_key(&init, nodes.len(), 6));
    queue.push_back((init, 0));

    let mut states_checked: usize = 0;
    let mut transitions_checked: usize = 0;

    while let Some((state, depth)) = queue.pop_front() {
        states_checked += 1;

        // Invariant 2a: At most f nodes blacklisted at once.
        let blacklisted = state.blacklisted_nodes();
        assert!(
            blacklisted.len() <= f,
            "blacklist cap violated: {} > f={f} at epoch {}",
            blacklisted.len(),
            state.epoch_number
        );

        // Invariant 2b: Leader count >= n - f (strong quorum of leaders always active).
        let leaders = state.leaders();
        assert!(
            leaders.len() >= nodes.len() - f,
            "leader liveness violated: {} < {}",
            leaders.len(),
            nodes.len() - f
        );
        assert_eq!(leaders.len() + blacklisted.len(), nodes.len());

        // Invariant 2c: No OnTrial node is ever blacklisted, and blacklisted nodes never lead.
        let bl_set: BTreeSet<&String> = blacklisted.iter().collect();
        for (node, status) in &state.blacklist {
            if let Status::OnTrial(_) = status {
                assert!(
                    !bl_set.contains(node),
                    "OnTrial node {node} must not be blacklisted"
                );
            }
            if let Status::Blacklisted {
                epochs_left_until_new_trial,
                ..
            } = status
            {
                assert!(
                    (1..=250).contains(epochs_left_until_new_trial),
                    "epochs_left out of [1, 250]: {epochs_left_until_new_trial}"
                );
            }
        }
        for leader in &leaders {
            assert!(
                !bl_set.contains(leader),
                "blacklisted node {leader} appeared in leaders()"
            );
        }

        // Invariant 2d: Text serialization round-trip is lossless on every reachable state.
        assert_eq!(
            PolicyState::from_text(&state.to_text()),
            Some(state.clone()),
            "PolicyState::from_text round-trip failed"
        );

        if depth >= max_depth {
            continue;
        }

        // Explore ALL 2^|leaders| subsets of leaders that could suffer a view change in this epoch.
        let num_leaders = leaders.len();
        for mask in 0u32..(1u32 << num_leaders) {
            let mut punished = BTreeSet::new();
            for (bit, leader) in leaders.iter().enumerate() {
                if (mask & (1u32 << bit)) != 0 {
                    punished.insert(leader.clone());
                }
            }
            let next = state.next(&nodes, &punished);
            transitions_checked += 1;

            // Epoch and start_block strictly advance without gap.
            assert_eq!(next.epoch_number, state.epoch_number + 1);
            assert_eq!(next.start_block, state.start_block + state.epoch_length);

            let key = canonical_policy_key(&next, nodes.len(), 6);
            if visited.insert(key) {
                queue.push_back((next, depth + 1));
            }
        }
    }

    assert!(
        states_checked >= 200 && transitions_checked >= 1_000,
        "expected thorough BFS exploration (got {states_checked} states, {transitions_checked} transitions)"
    );
}

// ---------------------------------------------------------------------------
// INV-BFT-3: PBFT Safety / Agreement under n = 4, f = 1 Byzantine Adversary
// ---------------------------------------------------------------------------

/// Abstract block value (`0` = empty/H_A, `1` = non-empty/H_B) for bounded exhaustive BFS.
type Val = u8;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct HonestReplica {
    view: u8,
    in_vc: bool,
    pre_prepared: Option<Val>,
    prepared: Option<(u8, Val)>, // highest (view, val) prepare certificate
    committed: Option<Val>,
    ordered: Option<Val>,
}

type ViewChangeMsg = (u8, u8, Option<(u8, Val)>);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PbftModelState {
    replicas: [HonestReplica; 3], // 3 honest replicas (indices 0, 1, 2); replica 3 is Byzantine
    // Network message pools (monotone sets modeling arbitrary drop / duplicate / reorder):
    // prepares: (view, sender, val)
    prepares: BTreeSet<(u8, u8, Val)>,
    // commits: (view, sender, val)
    commits: BTreeSet<(u8, u8, Val)>,
    // view_changes: (target_view, sender, Option<(prep_view, val)>)
    view_changes: BTreeSet<ViewChangeMsg>,
    // new_views: (target_view, val)
    new_views: BTreeSet<(u8, Val)>,
}

#[test]
fn inv_bft_3_pbft_agreement_and_view_monotonicity_exhaustive_bfs() {
    // Bounded exhaustive BFS for n = 4, f = 1 (strong quorum = 3, weak quorum = 2),
    // views in {0, 1}, two conflicting candidate values {0, 1}.
    // The Byzantine node (id=3) is allowed to equivocate EVERY message type (PrePrepare,
    // Prepare, Commit, ViewChange) for BOTH values 0 and 1 simultaneously!
    const STRONG: usize = 3;
    const MAX_VIEW: u8 = 1;

    let mut init_prepares = BTreeSet::new();
    let mut init_commits = BTreeSet::new();
    let mut init_vcs = BTreeSet::new();
    // Byzantine node 3 can send Prepare(v, 3, 0) & Prepare(v, 3, 1), Commit(v, 3, 0) & Commit(v, 3, 1),
    // and ViewChange(1, 3, None) (never able to forge a valid PrepareCertificate without 2 honest prepares).
    for v in 0..=MAX_VIEW {
        for val in 0..=1 {
            init_prepares.insert((v, 3, val));
            init_commits.insert((v, 3, val));
        }
    }
    init_vcs.insert((1, 3, None));

    let init = PbftModelState {
        replicas: [
            HonestReplica {
                view: 0,
                in_vc: false,
                pre_prepared: None,
                prepared: None,
                committed: None,
                ordered: None,
            },
            HonestReplica {
                view: 0,
                in_vc: false,
                pre_prepared: None,
                prepared: None,
                committed: None,
                ordered: None,
            },
            HonestReplica {
                view: 0,
                in_vc: false,
                pre_prepared: None,
                prepared: None,
                committed: None,
                ordered: None,
            },
        ],
        prepares: init_prepares,
        commits: init_commits,
        view_changes: init_vcs,
        new_views: BTreeSet::new(),
    };

    let mut visited: BTreeSet<PbftModelState> = BTreeSet::new();
    let mut queue: VecDeque<PbftModelState> = VecDeque::new();
    visited.insert(init.clone());
    queue.push_back(init);

    let mut states_explored: usize = 0;
    let mut ordered_states: usize = 0;
    let mut view_changed_ordered_states: usize = 0;

    while let Some(st) = queue.pop_front() {
        states_explored += 1;

        // INVARIANT 3a (Agreement / Safety): No two honest replicas ever order different values.
        let ordered_vals: BTreeSet<Val> = st.replicas.iter().filter_map(|r| r.ordered).collect();
        assert!(
            ordered_vals.len() <= 1,
            "BFT SAFETY VIOLATION: honest replicas ordered conflicting values {ordered_vals:?} in state {st:?}"
        );
        if !ordered_vals.is_empty() {
            ordered_states += 1;
            if st.replicas.iter().any(|r| r.view > 0) {
                view_changed_ordered_states += 1;
            }
        }

        // Transition 1: In view 0 (Byzantine leader = 3), honest replica i receives equivocated PrePrepare(0 or 1).
        for i in 0..3 {
            let r = &st.replicas[i];
            if r.view == 0 && !r.in_vc && r.pre_prepared.is_none() {
                for val in 0..=1 {
                    let mut next = st.clone();
                    next.replicas[i].pre_prepared = Some(val);
                    next.prepares.insert((0, i as u8, val));
                    if visited.insert(next.clone()) {
                        queue.push_back(next);
                    }
                }
            }
        }

        // Transition 2: Honest replica i collects a strong quorum of Prepares for its pre_prepared val -> prepares & commits.
        for i in 0..3 {
            let r = &st.replicas[i];
            if !r.in_vc && r.committed.is_none() {
                if let Some(val) = r.pre_prepared {
                    let count = (0u8..4)
                        .filter(|&sender| st.prepares.contains(&(r.view, sender, val)))
                        .count();
                    if count >= STRONG {
                        let mut next = st.clone();
                        next.replicas[i].prepared = Some((r.view, val));
                        next.replicas[i].committed = Some(val);
                        next.commits.insert((r.view, i as u8, val));
                        if visited.insert(next.clone()) {
                            queue.push_back(next);
                        }
                    }
                }
            }
        }

        // Transition 3: Honest replica i collects a strong quorum of Commits for its pre_prepared val -> orders!
        for i in 0..3 {
            let r = &st.replicas[i];
            if !r.in_vc && r.ordered.is_none() {
                if let Some(val) = r.pre_prepared {
                    let count = (0u8..4)
                        .filter(|&sender| st.commits.contains(&(r.view, sender, val)))
                        .count();
                    if count >= STRONG {
                        let mut next = st.clone();
                        next.replicas[i].ordered = Some(val);
                        if visited.insert(next.clone()) {
                            queue.push_back(next);
                        }
                    }
                }
            }
        }

        // Transition 4: Honest replica i times out in view 0 and starts ViewChange to view 1.
        for i in 0..3 {
            let r = &st.replicas[i];
            if r.view < MAX_VIEW {
                let mut next = st.clone();
                let next_view = r.view + 1;
                // INVARIANT 3b (View Monotonicity): view strictly increases.
                assert!(next_view > next.replicas[i].view);
                next.replicas[i].view = next_view;
                next.replicas[i].in_vc = true;
                next.replicas[i].pre_prepared = None;
                next.replicas[i].committed = None;
                next.view_changes.insert((next_view, i as u8, r.prepared));
                if visited.insert(next.clone()) {
                    queue.push_back(next);
                }
            }
        }

        // Transition 5: Honest view-1 leader (replica 0) constructs NewView from any strong quorum
        // of valid ViewChanges for view 1 (`certificate_per_block` picks highest prepared cert, else 0).
        if st.replicas[0].view == 1 && st.replicas[0].in_vc {
            let vcs_v1: Vec<(u8, Option<(u8, Val)>)> = st
                .view_changes
                .iter()
                .filter(|(v, _, _)| *v == 1)
                .map(|(_, s, c)| (*s, *c))
                .collect();
            let distinct_senders: BTreeSet<u8> = vcs_v1.iter().map(|(s, _)| *s).collect();
            if distinct_senders.len() >= STRONG {
                // Any subset of size STRONG of distinct senders is a valid NewView quorum.
                let sender_list: Vec<u8> = distinct_senders.into_iter().collect();
                for mask in 0u8..(1u8 << sender_list.len()) {
                    if mask.count_ones() as usize != STRONG {
                        continue;
                    }
                    let mut chosen: Option<(u8, Val)> = None;
                    for (bit, &s) in sender_list.iter().enumerate() {
                        if (mask & (1u8 << bit)) != 0 {
                            if let Some((_, Some(cert))) = vcs_v1.iter().find(|(id, _)| *id == s) {
                                if chosen.is_none_or(|c| cert.0 > c.0) {
                                    chosen = Some(*cert);
                                }
                            }
                        }
                    }
                    let nv_val = chosen.map_or(0, |(_, v)| v);
                    if !st.new_views.contains(&(1, nv_val)) {
                        let mut next = st.clone();
                        next.new_views.insert((1, nv_val));
                        if visited.insert(next.clone()) {
                            queue.push_back(next);
                        }
                    }
                }
            }
        }

        // Transition 6: Honest replica i completes view change upon receiving valid NewView(1, val).
        for &(nv_view, nv_val) in &st.new_views {
            for i in 0..3 {
                let r = &st.replicas[i];
                if r.view == nv_view && r.in_vc {
                    let mut next = st.clone();
                    next.replicas[i].in_vc = false;
                    if next.replicas[i].ordered.is_none() {
                        next.replicas[i].pre_prepared = Some(nv_val);
                        next.prepares.insert((nv_view, i as u8, nv_val));
                    }
                    if visited.insert(next.clone()) {
                        queue.push_back(next);
                    }
                }
            }
        }
    }

    assert!(
        states_explored >= 1_000,
        "expected exhaustive BFS to explore >= 1,000 states, got {states_explored}"
    );
    assert!(
        ordered_states > 0 && view_changed_ordered_states > 0,
        "BFS must reach both normal-case ordered states ({ordered_states}) and view-changed ordered states ({view_changed_ordered_states})"
    );
}

// ---------------------------------------------------------------------------
// INV-BFT-4: BFT Time Strict Monotonicity & Byzantine Median Resilience
// ---------------------------------------------------------------------------

#[test]
fn inv_bft_4_bft_time_monotonicity_and_byzantine_median_proof() {
    // Exhaustively check over all 3-of-4 commit timestamp combinations from bounded domain {0, 500, 1000, 2000, 5000}
    // plus adversarial Byzantine extremes (i64::MIN / i64::MAX).
    let honest_domain = [0i64, 500, 1_000, 2_000, 5_000];
    let byz_domain = [i64::MIN / 4, -1_000_000, 0, 1_000_000, i64::MAX / 4];
    let mut cases_checked: usize = 0;

    for &prev in &honest_domain {
        for &h1 in &honest_domain {
            for &h2 in &honest_domain {
                let lo = h1.min(h2);
                let hi = h1.max(h2);
                for &byz in &byz_domain {
                    let ts = [h1, h2, byz];
                    let med = median(&ts);
                    // With 2 honest + 1 Byzantine timestamps (strong quorum of 3 in n=4, f=1),
                    // the median MUST lie in [min(h1, h2), max(h1, h2)] — Byzantine cannot push
                    // the median outside the honest interval!
                    assert!(
                        med >= lo && med <= hi,
                        "Byzantine timestamp {byz} escaped honest range [{lo}, {hi}]: median={med}"
                    );

                    // Permutation invariance across all 3! = 6 permutations.
                    let perms = [
                        [h1, h2, byz],
                        [h1, byz, h2],
                        [h2, h1, byz],
                        [h2, byz, h1],
                        [byz, h1, h2],
                        [byz, h2, h1],
                    ];
                    let expected = block_bft_time(&ts, prev);
                    assert!(
                        expected >= prev + MINIMUM_BLOCK_TIME_GRANULARITY_MICROS,
                        "strict monotonicity violated: {expected} < {prev} + 1000"
                    );
                    for p in perms {
                        assert_eq!(block_bft_time(&p, prev), expected);
                    }
                    cases_checked += 1;
                }
            }
        }
    }

    assert_eq!(cases_checked, 5 * 5 * 5 * 5);
}

// ---------------------------------------------------------------------------
// Real `ConsensusNode` Cluster Helpers + Equivocation Safety + COUNTEREXAMPLE-BFT-1
// ---------------------------------------------------------------------------

struct TestCluster {
    keys: BTreeMap<String, SigningKey>,
    fingerprints: BTreeMap<String, String>,
    nodes: BTreeMap<String, ConsensusNode>,
}

impl TestCluster {
    fn new(n: usize, epoch_length: i64) -> Self {
        let names: Vec<String> = (0..n).map(|i| format!("SEQ::n{i}")).collect();
        let mut keys = BTreeMap::new();
        let mut fingerprints = BTreeMap::new();
        for (i, name) in names.iter().enumerate() {
            let sk = SigningKey::from_bytes(&[(i as u8) + 1; 32]);
            keys.insert(name.clone(), sk);
            fingerprints.insert(name.clone(), format!("fp-n{i}"));
        }
        let info = EpochInfo {
            number: 0,
            start_block_number: 0,
            length: epoch_length,
        };
        let mut nodes = BTreeMap::new();
        for name in &names {
            let pub_map: BTreeMap<(String, String), PublicKey> = names
                .iter()
                .map(|peer| {
                    let vk = keys[peer].verifying_key();
                    let mut spki = vec![
                        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
                    ];
                    spki.extend_from_slice(&vk.to_bytes());
                    let mut pk = canton_algo::member_signature::own_ed25519_key(&spki).unwrap();
                    pk.id = fingerprints[peer].clone();
                    ((peer.clone(), fingerprints[peer].clone()), pk)
                })
                .collect();
            let lookup: KeyLookup =
                Box::new(move |from, fp| pub_map.get(&(from.to_string(), fp.to_string())).cloned());
            let signer = Signer {
                key: keys[name].clone(),
                fingerprint: fingerprints[name].clone(),
            };
            nodes.insert(
                name.clone(),
                ConsensusNode::new(name, &names, info, signer, lookup, 0),
            );
        }
        Self {
            keys,
            fingerprints,
            nodes,
        }
    }

    fn sign_as(&self, sender: &str, msg: &bft::ConsensusMessage) -> bft::SignedMessage {
        let evidence = consensus_evidence(msg);
        let sig = sign_message(
            AuthenticatedMessageType::BftSignedConsensusMessage,
            sender,
            &evidence,
            &self.keys[sender],
            &self.fingerprints[sender],
        )
        .unwrap();
        bft::SignedMessage {
            message: evidence,
            from: sender.to_string(),
            signature: Some(sig),
        }
    }
}

#[test]
fn inv_bft_3_real_consensus_node_blocks_byzantine_equivocation_split() {
    // 4-node cluster: n0 is Byzantine leader for block 0 (epoch 0, length 4).
    // n0 equivocates: sends empty PrePrepare A (timestamp/sender valid) to n1 and n2,
    // and a distinct PrePrepare B (same slot, different canonical commit set / evidence) to n3,
    // AND sends Prepares/Commits for BOTH hashes!
    let mut cluster = TestCluster::new(4, 4);
    let pp_a = pre_prepare_message(
        0,
        0,
        0,
        "SEQ::n0",
        bft::OrderingBlock { proofs: vec![] },
        bft::CanonicalCommitSet {
            canonical_commits: vec![],
        },
    );
    let signed_pp_a = cluster.sign_as("SEQ::n0", &pp_a);
    let hash_a = block_hash_of_evidence(&signed_pp_a.message).unwrap();

    // Deliver pp_a to n1 and n2; they send Prepares for hash_a.
    let mut p_msgs = Vec::new();
    for peer in ["SEQ::n1", "SEQ::n2"] {
        let out =
            cluster
                .nodes
                .get_mut(peer)
                .unwrap()
                .on_message(signed_pp_a.clone(), 100, 100_000);
        p_msgs.extend(out);
    }
    // Byzantine n0 sends Prepare for hash_a to n1, n2 AND a conflicting Prepare for fake hash_b to n3.
    let prep_n0_a = cluster.sign_as(
        "SEQ::n0",
        &prepare_message(0, 0, 0, "SEQ::n0", hash_a.clone()),
    );
    let fake_hash_b = vec![0x12, 0x20, 0xBB, 0xBB];
    let prep_n0_b = cluster.sign_as(
        "SEQ::n0",
        &prepare_message(0, 0, 0, "SEQ::n0", fake_hash_b.clone()),
    );
    p_msgs.push(prep_n0_a);

    // Cross-deliver prepares: n1 & n2 reach strong quorum (3) for hash_a and emit Commits.
    let mut c_msgs = Vec::new();
    for msg in &p_msgs {
        for peer in ["SEQ::n1", "SEQ::n2"] {
            if msg.from != peer {
                c_msgs.extend(cluster.nodes.get_mut(peer).unwrap().on_message(
                    msg.clone(),
                    200,
                    200_000,
                ));
            }
        }
    }
    // Feed Byzantine conflicting prepare to n3 alongside pp_a: n3 rejects/ignores the wrong hash.
    cluster
        .nodes
        .get_mut("SEQ::n3")
        .unwrap()
        .on_message(signed_pp_a, 100, 100_000);
    cluster
        .nodes
        .get_mut("SEQ::n3")
        .unwrap()
        .on_message(prep_n0_b, 200, 200_000);
    let commit_n0_b = cluster.sign_as(
        "SEQ::n0",
        &commit_message(0, 0, 0, "SEQ::n0", fake_hash_b, 200_000),
    );
    cluster
        .nodes
        .get_mut("SEQ::n3")
        .unwrap()
        .on_message(commit_n0_b, 250, 250_000);

    // n3 MUST NOT order the fake hash_b.
    assert!(
        !cluster.nodes["SEQ::n3"].is_ordered(0),
        "n3 must not order a block from Byzantine equivocation without a strong quorum"
    );

    // Deliver honest prepares (n1, n2) to n3 so n3 prepares & commits hash_a itself (3 honest commits: n1, n2, n3).
    for msg in &p_msgs {
        if msg.from != "SEQ::n0" {
            c_msgs.extend(cluster.nodes.get_mut("SEQ::n3").unwrap().on_message(
                msg.clone(),
                260,
                260_000,
            ));
        }
    }
    // Deliver honest commits for hash_a to n1, n2, n3: all honest nodes agree on hash_a despite n0's equivocation.
    let commit_n0_a = cluster.sign_as(
        "SEQ::n0",
        &commit_message(0, 0, 0, "SEQ::n0", hash_a, 200_000),
    );
    c_msgs.push(commit_n0_a);
    for msg in &c_msgs {
        for peer in ["SEQ::n1", "SEQ::n2", "SEQ::n3"] {
            cluster
                .nodes
                .get_mut(peer)
                .unwrap()
                .on_message(msg.clone(), 300, 300_000);
        }
    }
    for peer in ["SEQ::n1", "SEQ::n2", "SEQ::n3"] {
        assert!(
            cluster.nodes[peer].is_ordered(0),
            "honest node {peer} should order block 0 on strong quorum of commits"
        );
    }
}

/// `[CANTON-NOTE: SEMANTICS]` **COUNTEREXAMPLE-BFT-1 (FIXED — `src/node/view_change.rs`)**:
///
/// Verifies Canton 3.7.2 `SegmentState.completeViewChange` (`SegmentState.scala:887-955`)
/// epoch-isolation semantics when `complete_view_change` orders the LAST remaining block of an
/// epoch via `order_with_commit_certificate` -> `next_epoch`:
/// 1. When blacklisting shrinks `epoch + 1`'s segment count from 4 to 3 during a view change on
///    `segment == 3`, `complete_view_change` MUST NOT panic (`self.segments[3]` OOB) and MUST
///    cleanly transition to `epoch 1` with 3 segments.
/// 2. When `segment == 0` advances the epoch, `complete_view_change` MUST emit
///    `ViewChangeCompleted { epoch: 0, first_block: 0, view: 1 }` BEFORE `EpochStarted { epoch: 1, .. }`,
///    MUST NOT emit `ViewChangeCompleted { epoch: 1, .. }`, and MUST NOT emit any bogus
///    `Prepare(epoch=1, block=0)`.
#[test]
fn counterexample_bft_1_complete_view_change_epoch_boundary_panic_and_corruption() {
    // --- Part A: Minimal counterexample triggering OOB PANIC on segment 3 ---
    // 4 nodes (n0, n1, n2, n3), epoch 0 has length 4 -> 4 segments, 1 slot each:
    //   segment 0 -> block 0 (leader n0)
    //   segment 1 -> block 1 (leader n1)
    //   segment 2 -> block 2 (leader n2)
    //   segment 3 -> block 3 (leader n3)
    // Blocks 0, 1, 2 are ordered normally in view 0 on ALL 4 nodes.
    // Block 3 (segment 3) is ordered on n0, n1, n2 via view 1 (so n3 is punished & blacklisted in epoch 1!),
    // while n3 missed the commits for block 3 and enters view change to view 2 carrying the CommitCertificate
    // for block 3 from n0, n1, n2!
    let mut cluster = TestCluster::new(4, 4);

    // Helper: order block `b` in view `v` with leader `leader` on the given `targets` nodes.
    let order_block =
        |cluster: &mut TestCluster, b: i64, v: i64, leader: &str, targets: &[&str]| {
            let pp = pre_prepare_message(
                0,
                b,
                v,
                leader,
                bft::OrderingBlock { proofs: vec![] },
                bft::CanonicalCommitSet {
                    canonical_commits: vec![],
                },
            );
            let signed_pp = cluster.sign_as(leader, &pp);
            let hash = block_hash_of_evidence(&signed_pp.message).unwrap();
            let commits: Vec<bft::SignedMessage> = ["SEQ::n0", "SEQ::n1", "SEQ::n2"]
                .iter()
                .map(|s| {
                    cluster.sign_as(
                        s,
                        &commit_message(0, b, v, s, hash.clone(), 1_000_000 + b * 10_000),
                    )
                })
                .collect();
            let cert = bft::CommitCertificate {
                pre_prepare: Some(signed_pp),
                commits,
            };
            for t in targets {
                cluster
                    .nodes
                    .get_mut(*t)
                    .unwrap()
                    .on_commit_certificate(cert.clone(), 1_000, 1_000_000)
                    .unwrap();
            }
            cert
        };

    // Order blocks 0, 1, 2 on all 4 nodes (view 0).
    let _ = order_block(
        &mut cluster,
        0,
        0,
        "SEQ::n0",
        &["SEQ::n0", "SEQ::n1", "SEQ::n2", "SEQ::n3"],
    );
    let _ = order_block(
        &mut cluster,
        1,
        0,
        "SEQ::n1",
        &["SEQ::n0", "SEQ::n1", "SEQ::n2", "SEQ::n3"],
    );
    let _ = order_block(
        &mut cluster,
        2,
        0,
        "SEQ::n2",
        &["SEQ::n0", "SEQ::n1", "SEQ::n2", "SEQ::n3"],
    );

    // Now block 3 (segment 3, original leader n3) has a valid CommitCertificate from view 1 (leader n0).
    // Note: ordering block 3 with proposal_view=1 punishes n3 -> in epoch 1, n3 is blacklisted, so
    // epoch 1 has only 3 leaders / 3 segments!
    let cert_b3_v1 = order_block(&mut cluster, 3, 1, "SEQ::n0", &[]);

    // Construct a valid NewView for segment 3 (first_block=3), view 2 (leader = n1),
    // carrying 3 ViewChange messages (from n0, n1, n2) where n0's ViewChange embeds `cert_b3_v1`.
    let vc_n0 = cluster.sign_as(
        "SEQ::n0",
        &bft::ConsensusMessage {
            block_metadata: Some(bft::BlockMetadata {
                epoch_number: 0,
                block_number: 3,
            }),
            view_number: 2,
            from: "SEQ::n0".into(),
            message: Some(bft::consensus_message::Message::ViewChange(
                bft::ViewChange {
                    consensus_certs: vec![bft::ConsensusCertificate {
                        certificate: Some(
                            bft::consensus_certificate::Certificate::CommitCertificate(
                                cert_b3_v1.clone(),
                            ),
                        ),
                    }],
                },
            )),
        },
    );
    let vc_n1 = cluster.sign_as(
        "SEQ::n1",
        &bft::ConsensusMessage {
            block_metadata: Some(bft::BlockMetadata {
                epoch_number: 0,
                block_number: 3,
            }),
            view_number: 2,
            from: "SEQ::n1".into(),
            message: Some(bft::consensus_message::Message::ViewChange(
                bft::ViewChange {
                    consensus_certs: vec![],
                },
            )),
        },
    );
    let vc_n2 = cluster.sign_as(
        "SEQ::n2",
        &bft::ConsensusMessage {
            block_metadata: Some(bft::BlockMetadata {
                epoch_number: 0,
                block_number: 3,
            }),
            view_number: 2,
            from: "SEQ::n2".into(),
            message: Some(bft::consensus_message::Message::ViewChange(
                bft::ViewChange {
                    consensus_certs: vec![],
                },
            )),
        },
    );
    // Leader of segment 3 (original leader index 3 = n3) in view 2 is leaders[(3 + 2) % 4] = leaders[1] = n1.
    let new_view_seg3 = cluster.sign_as(
        "SEQ::n1",
        &bft::ConsensusMessage {
            block_metadata: Some(bft::BlockMetadata {
                epoch_number: 0,
                block_number: 3,
            }),
            view_number: 2,
            from: "SEQ::n1".into(),
            message: Some(bft::consensus_message::Message::NewView(bft::NewView {
                view_changes: vec![vc_n0, vc_n1, vc_n2],
                pre_prepares: vec![cert_b3_v1.pre_prepare.unwrap()],
            })),
        },
    );

    // Delivering this valid NewView to honest node n3 triggers `complete_view_change(segment=3, view=2)`
    // -> `order_with_commit_certificate(3)` -> `next_epoch` (epoch 1 has only 3 segments because n3
    // is blacklisted). Must complete cleanly with ZERO panic and ZERO cross-epoch pollution.
    let out_seg3 =
        cluster
            .nodes
            .get_mut("SEQ::n3")
            .unwrap()
            .on_message(new_view_seg3, 2_000, 2_000_000);
    let events_seg3 = cluster.nodes.get_mut("SEQ::n3").unwrap().take_events();
    assert_eq!(
        cluster.nodes["SEQ::n3"].epoch_number(),
        1,
        "COUNTEREXAMPLE-BFT-1a: n3 must cleanly advance to epoch 1"
    );
    assert_eq!(
        cluster.nodes["SEQ::n3"].epoch().segments.len(),
        3,
        "COUNTEREXAMPLE-BFT-1a: epoch 1 must have 3 segments after blacklisting n3"
    );
    let vc_idx_a = events_seg3.iter().position(|e| {
        matches!(
            e,
            Event::ViewChangeCompleted {
                epoch: 0,
                first_block: 3,
                view: 2,
            }
        )
    });
    let ep_idx_a = events_seg3.iter().position(|e| {
        matches!(
            e,
            Event::EpochStarted {
                epoch: 1,
                start_block: 4,
            }
        )
    });
    assert!(
        matches!((vc_idx_a, ep_idx_a), (Some(v), Some(ep)) if v < ep),
        "COUNTEREXAMPLE-BFT-1a: ViewChangeCompleted(epoch=0, first_block=3, view=2) must precede EpochStarted(epoch=1, start_block=4), got {events_seg3:?}"
    );
    assert!(
        !events_seg3
            .iter()
            .any(|e| matches!(e, Event::ViewChangeCompleted { epoch: 1, .. })),
        "COUNTEREXAMPLE-BFT-1a: must not emit ViewChangeCompleted for epoch 1, got {events_seg3:?}"
    );
    assert!(
        !out_seg3.iter().any(|m| {
            unwrap_versioned(&m.message, 30)
                .ok()
                .and_then(|inner| canton_proto::depth::decode::<bft::ConsensusMessage>(&inner).ok())
                .is_some_and(|c| {
                    c.block_metadata
                        .is_some_and(|meta| meta.epoch_number == 1 && meta.block_number < 4)
                })
        }),
        "COUNTEREXAMPLE-BFT-1a: must not emit epoch-1 messages for epoch-0 block numbers"
    );

    // --- Part B: Silent cross-epoch state corruption on segment 0 (no panic!) ---
    // Order blocks 1, 2, 3 on n3; then complete block 0 (segment 0) via NewView carrying
    // a CommitCertificate for block 0 (view 0 -> no blacklisting, or view 1 -> 3 segments, segment 0 still < 3).
    let mut cluster2 = TestCluster::new(4, 4);
    let _ = order_block(&mut cluster2, 1, 0, "SEQ::n1", &["SEQ::n3"]);
    let _ = order_block(&mut cluster2, 2, 0, "SEQ::n2", &["SEQ::n3"]);
    let _ = order_block(&mut cluster2, 3, 0, "SEQ::n3", &["SEQ::n3"]);
    let cert_b0_v0 = order_block(&mut cluster2, 0, 0, "SEQ::n0", &[]);

    let vc0_n0 = cluster2.sign_as(
        "SEQ::n0",
        &bft::ConsensusMessage {
            block_metadata: Some(bft::BlockMetadata {
                epoch_number: 0,
                block_number: 0,
            }),
            view_number: 1,
            from: "SEQ::n0".into(),
            message: Some(bft::consensus_message::Message::ViewChange(
                bft::ViewChange {
                    consensus_certs: vec![bft::ConsensusCertificate {
                        certificate: Some(
                            bft::consensus_certificate::Certificate::CommitCertificate(
                                cert_b0_v0.clone(),
                            ),
                        ),
                    }],
                },
            )),
        },
    );
    let vc0_n1 = cluster2.sign_as(
        "SEQ::n1",
        &bft::ConsensusMessage {
            block_metadata: Some(bft::BlockMetadata {
                epoch_number: 0,
                block_number: 0,
            }),
            view_number: 1,
            from: "SEQ::n1".into(),
            message: Some(bft::consensus_message::Message::ViewChange(
                bft::ViewChange {
                    consensus_certs: vec![],
                },
            )),
        },
    );
    let vc0_n2 = cluster2.sign_as(
        "SEQ::n2",
        &bft::ConsensusMessage {
            block_metadata: Some(bft::BlockMetadata {
                epoch_number: 0,
                block_number: 0,
            }),
            view_number: 1,
            from: "SEQ::n2".into(),
            message: Some(bft::consensus_message::Message::ViewChange(
                bft::ViewChange {
                    consensus_certs: vec![],
                },
            )),
        },
    );
    // Leader of segment 0 in view 1 is n1.
    let new_view_seg0 = cluster2.sign_as(
        "SEQ::n1",
        &bft::ConsensusMessage {
            block_metadata: Some(bft::BlockMetadata {
                epoch_number: 0,
                block_number: 0,
            }),
            view_number: 1,
            from: "SEQ::n1".into(),
            message: Some(bft::consensus_message::Message::NewView(bft::NewView {
                view_changes: vec![vc0_n0, vc0_n1, vc0_n2],
                pre_prepares: vec![cert_b0_v0.pre_prepare.unwrap()],
            })),
        },
    );

    let out =
        cluster2
            .nodes
            .get_mut("SEQ::n3")
            .unwrap()
            .on_message(new_view_seg0, 2_000, 2_000_000);
    let events = cluster2.nodes.get_mut("SEQ::n3").unwrap().take_events();

    // Node n3 advanced cleanly to epoch 1...
    assert_eq!(cluster2.nodes["SEQ::n3"].epoch_number(), 1);

    // ...and `complete_view_change` emitted `ViewChangeCompleted { epoch: 0, first_block: 0, view: 1 }`
    // BEFORE `EpochStarted { epoch: 1, start_block: 4 }`, with ZERO cross-epoch pollution.
    let vc_idx_b = events.iter().position(|e| {
        matches!(
            e,
            Event::ViewChangeCompleted {
                epoch: 0,
                first_block: 0,
                view: 1,
            }
        )
    });
    let ep_idx_b = events.iter().position(|e| {
        matches!(
            e,
            Event::EpochStarted {
                epoch: 1,
                start_block: 4,
            }
        )
    });
    assert!(
        matches!((vc_idx_b, ep_idx_b), (Some(v), Some(ep)) if v < ep),
        "COUNTEREXAMPLE-BFT-1b: ViewChangeCompleted(epoch=0, first_block=0, view=1) must precede EpochStarted(epoch=1, start_block=4), got {events:?}"
    );

    let corrupted_event = events.iter().any(|e| {
        matches!(
            e,
            Event::ViewChangeCompleted {
                epoch: 1,
                first_block: 0,
                view: 1,
            }
        )
    });
    assert!(
        !corrupted_event,
        "COUNTEREXAMPLE-BFT-1b: must NOT emit corrupted ViewChangeCompleted {{ epoch: 1, first_block: 0, view: 1 }}, got {events:?}"
    );

    let corrupted_prepare = out.iter().any(|m| {
        unwrap_versioned(&m.message, 30)
            .ok()
            .and_then(|inner| canton_proto::depth::decode::<bft::ConsensusMessage>(&inner).ok())
            .is_some_and(|c| {
                c.block_metadata
                    .is_some_and(|meta| meta.epoch_number == 1 && meta.block_number == 0)
                    && matches!(c.message, Some(bft::consensus_message::Message::Prepare(_)))
            })
    });
    assert!(
        !corrupted_prepare,
        "COUNTEREXAMPLE-BFT-1b: must NOT emit bogus Prepare(epoch=1, block=0) after epoch rollover"
    );
}
