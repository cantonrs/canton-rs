//! A state transfer of the epochs between the one a node's state is for and the one it joins (U-52): the blocks of each, with the view of their
//! proposals, rebuild the leader selection state epoch by epoch (`BlacklistLeaderSelectionPolicy`), and the blocks after the last one this node's
//! sequencer got go to the output (S-20).
//!
//! [CANTON-NOTE: SEMANTICS] `StateTransferManager.handleStoredBlock` sends every transferred block to the output (`OrderingMode.StateTransfer`), and
//! the output provides blocks only from its initial height on (`OutputModule`: `firstBlockToProcess` is `initialHeightToProvide` when onboarding,
//! the block after the last one stored when restarting; `PekkoBlockSubscription` starts its Peano queue at the sequencer's initial height). This
//! node has no onboarding snapshot: without a block to resume after, its first height is the first block of the epoch it joins, and nothing
//! transferred is output.
use canton_bft_orderer::node::BatchRef;
use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30 as bft;
use prost::Message as _;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use super::{
    lock_critical, lock_or_recover, pbft_discriminator, BftOrderingMessage, SignedMessage,
};

/// Maximum number of epochs in the prefetch window (`BftBlockOrdererConfig.DefaultEpochStateTransferHowManyFutureEpochsToDownloadInParallel = 5`).
/// While requesting the active catch-up epoch `e`, up to `4` upcoming epochs (`e + 1 ..= min(max, e + 4)`) are requested in parallel (5 epochs in flight total),
/// and responses up to `e + 5` are accepted into the verified prefetch buffer.
pub(super) const STATE_TRANSFER_MAX_EPOCHS_TO_PREFETCH: i64 = 5;

/// Retry timeout for unanswered single-peer block transfer requests (`BftBlockOrdererConfig.DefaultEpochStateTransferTimeout = 4.seconds`).
pub(super) const BLOCK_TRANSFER_RETRY_INTERVAL: Duration = Duration::from_secs(4);

/// Maximum total postponed PBFT messages held in `Consensus::pending` during startup/catch-up.
pub(super) const MAX_PENDING_TOTAL: usize = 4_096;

/// Maximum postponed PBFT messages per sender in `Consensus::pending` (`FairBoundedQueue` per-node quota).
pub(super) const MAX_PENDING_PER_NODE: usize = 256;

/// Minimum per-node quota floor in `Consensus::pending` when cluster size is large.
pub(super) const MIN_PENDING_PER_NODE: usize = 64;

/// Computes the fair per-sender quota for `Consensus::pending` (`[MIN_PENDING_PER_NODE, MAX_PENDING_PER_NODE]`).
pub(super) fn pending_per_node_quota(node_count: usize) -> usize {
    (MAX_PENDING_TOTAL / node_count.max(1)).clamp(MIN_PENDING_PER_NODE, MAX_PENDING_PER_NODE)
}

/// Enqueues a postponed PBFT message into `pending` enforcing both the total capacity (`MAX_PENDING_TOTAL`)
/// and the per-sender quota (`pending_per_node_quota(node_count)`), using `DropNewest` semantics matching
/// Canton's `FairBoundedQueue` (`StateTransferBehavior.scala:116-128`, `IssConsensusModule.scala:494-514`).
pub(super) fn enqueue_pending_bounded(
    pending: &mut Vec<SignedMessage>,
    signed: SignedMessage,
    node_count: usize,
) -> bool {
    if pending.len() >= MAX_PENDING_TOTAL {
        return false;
    }
    let quota = pending_per_node_quota(node_count);
    let sender_count = pending.iter().filter(|m| m.from == signed.from).count();
    if sender_count >= quota {
        return false;
    }
    pending.push(signed);
    true
}

/// Drops postponed PBFT messages strictly older than `current_epoch` (`StateTransferBehavior.cleanUpConsensusPostponedMessageQueue`).
pub(super) fn prune_pending_before_epoch(pending: &mut Vec<SignedMessage>, current_epoch: i64) {
    pending.retain(|m| pbft_discriminator(m).is_none_or(|(e, ..)| e >= current_epoch));
}

/// Selects the next single peer to query for an epoch using round-robin across sorted peers, skipping `me`
/// and preferring peers not yet recorded in `empty_from`.
pub(super) fn select_next_peer(
    me: &str,
    sorted_nodes: &[String],
    peer_senders_keys: &[String],
    empty_from: &BTreeSet<String>,
    cursor: &mut usize,
) -> Option<String> {
    let mut candidates: Vec<&String> = sorted_nodes
        .iter()
        .filter(|n| n.as_str() != me && peer_senders_keys.iter().any(|k| k == *n))
        .collect();
    if candidates.is_empty() {
        candidates = peer_senders_keys
            .iter()
            .filter(|k| k.as_str() != me)
            .collect();
    }
    if candidates.is_empty() {
        return None;
    }
    let len = candidates.len();
    for offset in 0..len {
        let idx = (*cursor + offset) % len;
        if !empty_from.contains(candidates[idx]) {
            *cursor = (idx + 1) % len;
            return Some(candidates[idx].clone());
        }
    }
    let idx = *cursor % len;
    *cursor = (idx + 1) % len;
    Some(candidates[idx].clone())
}

/// Verified state buffered for a future epoch (`epoch > policy.epoch_number`) during parallel prefetch
/// (`StateTransferManager.scala` — `maxEpochsToPrefetch` = 5).
#[derive(Default)]
pub(super) struct PrefetchedEpoch {
    pub(super) collected: BTreeMap<i64, i64>,
    pub(super) voters: BTreeSet<String>,
    pub(super) proposals: BTreeMap<i64, bft::SignedMessage>,
    pub(super) certificates: BTreeMap<i64, Vec<u8>>,
    pub(super) verified_nodes: Vec<String>,
    pub(super) empty_from: BTreeSet<String>,
    pub(super) last_request: Option<Instant>,
    pub(super) peer_cursor: usize,
}

impl PrefetchedEpoch {
    pub(super) fn new_for(epoch: i64) -> Self {
        Self {
            peer_cursor: usize::try_from(epoch.max(0)).unwrap_or(0),
            ..Self::default()
        }
    }
}

/// A block for the output stage, as `OutputState.waiting` holds it: `(epoch, block, BFT time, last in its epoch, leader, batches)`.
pub(super) type WaitingBlock = (i64, i64, i64, bool, String, Vec<BatchRef>);

pub(super) struct CatchUp {
    pub(super) policy: canton_bft_orderer::blacklist::PolicyState,
    /// The epoch the node joins (non-onboarding: pinned at start) or the target epoch observed during onboarding.
    pub(super) target_epoch: i64,
    /// Fixed target epoch pinned when non-onboarding catch-up starts (`StateTransferBehavior.scala:116-128`).
    pub(super) pinned_target_epoch: i64,
    pub(super) trigger: Option<bft::SignedMessage>,
    /// The blocks of the epoch being fetched and the view of their proposals.
    pub(super) collected: BTreeMap<i64, i64>,
    /// The nodes whose commits the transferred certificates of that epoch carry: the ordering topology the epoch had.
    pub(super) voters: BTreeSet<String>,
    pub(super) last_request: Option<Instant>,
    /// Epoch number associated with `last_request` so epoch advances never inherit an old epoch's timer.
    pub(super) last_request_epoch: Option<i64>,
    /// Round-robin peer cursor for the epoch currently being fetched.
    pub(super) current_peer_cursor: usize,
    /// The verified proposals of the blocks of the epoch being fetched.
    proposals: BTreeMap<i64, bft::SignedMessage>,
    /// The last block this node's sequencer got and its BFT time; `None` when the node has nothing to resume after.
    output_after: Option<(i64, i64)>,
    /// The verified commit certificates of the epoch being fetched, encoded, by block: kept once the epoch is complete so this node can serve it
    /// in turn (`StateTransferManager.storeBlock`, U-74 L7).
    pub(super) certificates: BTreeMap<i64, Vec<u8>>,
    /// The peers that answered the epoch being fetched with nothing (U-74 S7).
    pub(super) empty_from: BTreeSet<String>,
    /// Verified buffered certificates and metadata for prefetched epochs `> policy.epoch_number`.
    pub(super) prefetched: BTreeMap<i64, PrefetchedEpoch>,
    /// Per-peer FIFO of outstanding requested epochs, used to correlate explicit empty `BlockResponse`s (which omit epoch on the wire).
    pub(super) in_flight_by_peer: BTreeMap<String, VecDeque<i64>>,
    /// True when this node started catch-up prior to onboarding (`self.member` absent from initial
    /// non-empty membership, no persisted epoch/policy/output, and no deferred epoch topology).
    pub(super) pre_onboarding: bool,
    /// True when catch-up was initialized from an `OnboardingStateForSequencerV2` snapshot
    /// (`StateTransferBehavior.scala:324-459`, U-74 L9b).
    pub(super) onboarding: bool,
    /// Start block number of the epoch currently being fetched (`policy.start_block`).
    pub(super) start_block: i64,
    /// Ordering topology query timestamp (`TopologyActivationTime`) of the epoch currently being fetched.
    pub(super) topology_ts: i64,
    /// Canonical commits of the last block of the last completed epoch (epoch boundary for `build_node`).
    pub(super) last_epoch_commits: Vec<bft::SignedMessage>,
    /// BFT timestamp of the last block of the last completed epoch (`previousBftTime`).
    pub(super) last_epoch_bft_time: Option<i64>,
    /// True when `first_block == 0 && previous_bft_time.is_none()` so block 0 uses raw `median(&commit_times)`.
    pub(super) boundary_is_before_block_zero: bool,
    /// Deferred epoch advance waiting for an in-flight batch download so `TopologyStore` updates first.
    pub(super) awaiting_output_topology: Option<(i64, i64, Vec<(i64, i64)>, i64, usize)>,
    /// Snapshot last block height; blocks `<= h` update BFT timestamp chaining but are NOT emitted to `OutputSink`.
    pub(super) skip_output_through: Option<i64>,
    /// Set to `Some(epoch)` once `epoch` has collected all its blocks and is awaiting output/advance, preventing duplicate triggers from lagging peer responses.
    pub(super) settling_epoch: Option<i64>,
}

fn decode(signed: &bft::SignedMessage) -> Option<bft::ConsensusMessage> {
    let inner = canton_bft_orderer::wire::unwrap_versioned(&signed.message, 30).ok()?;
    canton_proto::depth::decode::<bft::ConsensusMessage>(inner.as_slice()).ok()
}

pub(super) fn decode_consensus(signed: &bft::SignedMessage) -> Option<bft::ConsensusMessage> {
    decode(signed)
}

impl CatchUp {
    pub(super) fn new(
        policy: canton_bft_orderer::blacklist::PolicyState,
        target_epoch: i64,
        trigger: bft::SignedMessage,
        output_after: Option<(i64, i64)>,
        pre_onboarding: bool,
    ) -> Self {
        let start_block = policy.start_block;
        Self {
            policy,
            target_epoch,
            pinned_target_epoch: target_epoch,
            trigger: Some(trigger),
            collected: BTreeMap::new(),
            voters: BTreeSet::new(),
            last_request: None,
            last_request_epoch: None,
            current_peer_cursor: 0,
            proposals: BTreeMap::new(),
            output_after,
            certificates: BTreeMap::new(),
            empty_from: BTreeSet::new(),
            prefetched: BTreeMap::new(),
            in_flight_by_peer: BTreeMap::new(),
            pre_onboarding,
            onboarding: false,
            start_block,
            topology_ts: 0,
            last_epoch_commits: Vec::new(),
            last_epoch_bft_time: None,
            boundary_is_before_block_zero: false,
            awaiting_output_topology: None,
            skip_output_through: None,
            settling_epoch: None,
        }
    }

    pub(super) fn new_onboarding(
        mut policy: canton_bft_orderer::blacklist::PolicyState,
        start_epoch: i64,
        first_block: i64,
        topology_ts: i64,
        previous_bft_time: Option<i64>,
        boundary_is_before_block_zero: bool,
        skip_output_through: Option<i64>,
    ) -> Self {
        policy.start_block = first_block;
        Self {
            policy,
            target_epoch: start_epoch,
            pinned_target_epoch: start_epoch,
            trigger: None,
            collected: BTreeMap::new(),
            voters: BTreeSet::new(),
            last_request: None,
            last_request_epoch: None,
            current_peer_cursor: 0,
            proposals: BTreeMap::new(),
            output_after: Some((first_block - 1, previous_bft_time.unwrap_or(0))),
            certificates: BTreeMap::new(),
            empty_from: BTreeSet::new(),
            prefetched: BTreeMap::new(),
            in_flight_by_peer: BTreeMap::new(),
            pre_onboarding: false,
            onboarding: true,
            start_block: first_block,
            topology_ts,
            last_epoch_commits: Vec::new(),
            last_epoch_bft_time: previous_bft_time,
            boundary_is_before_block_zero,
            awaiting_output_topology: None,
            skip_output_through,
            settling_epoch: None,
        }
    }

    /// [CANTON-NOTE: SEMANTICS] Non-onboarding catch-up pins `target_epoch` fixed at start (`StateTransferBehavior.scala:116-128`)
    /// so mid-transfer epoch progress by peers does not slide the finish line endlessly; onboarding catch-up (`c.onboarding`)
    /// raises `target_epoch` until it reaches the cluster epoch containing `self.member`.
    pub(super) fn maybe_raise_onboarding_target(&mut self, peer_epoch: i64) {
        if self.onboarding {
            if peer_epoch > self.target_epoch {
                self.target_epoch = peer_epoch;
            }
        } else {
            self.target_epoch = self.pinned_target_epoch;
        }
    }

    /// Highest epoch to actively request in parallel (`e ..= min(limit, e + 4)` -> up to 5 epochs in flight simultaneously).
    pub(super) fn prefetch_max_epoch(&self) -> i64 {
        let cap = if self.onboarding {
            self.target_epoch
        } else {
            self.target_epoch.saturating_sub(1)
        };
        let window_end = self
            .policy
            .epoch_number
            .saturating_add(STATE_TRANSFER_MAX_EPOCHS_TO_PREFETCH - 1);
        cap.min(window_end).max(self.policy.epoch_number)
    }

    /// Highest epoch accepted in incoming `BlockTransferResponse`s (`e ..= min(limit, e + 5)`).
    pub(super) fn accept_max_epoch(&self) -> i64 {
        let cap = if self.onboarding {
            self.target_epoch
        } else {
            self.target_epoch.saturating_sub(1)
        };
        let window_end = self
            .policy
            .epoch_number
            .saturating_add(STATE_TRANSFER_MAX_EPOCHS_TO_PREFETCH);
        cap.min(window_end).max(self.policy.epoch_number)
    }

    pub(super) fn record_in_flight(&mut self, peer: &str, epoch: i64) {
        let q = self.in_flight_by_peer.entry(peer.to_string()).or_default();
        if !q.contains(&epoch) {
            q.push_back(epoch);
        }
    }

    pub(super) fn clear_in_flight_epoch(&mut self, peer: &str, epoch: i64) {
        if let Some(q) = self.in_flight_by_peer.get_mut(peer) {
            q.retain(|&e| e != epoch);
            if q.is_empty() {
                self.in_flight_by_peer.remove(peer);
            }
        }
    }

    pub(super) fn take_in_flight_for_empty(&mut self, peer: &str) -> Option<i64> {
        let ep = self.in_flight_by_peer.get_mut(peer)?.pop_front();
        if self
            .in_flight_by_peer
            .get(peer)
            .is_some_and(VecDeque::is_empty)
        {
            self.in_flight_by_peer.remove(peer);
        }
        ep
    }

    pub(super) fn cleanup_stale_state(&mut self, current_epoch: i64) {
        self.prefetched.retain(|&ep, _| ep >= current_epoch);
        self.in_flight_by_peer.retain(|_, q| {
            q.retain(|&ep| ep >= current_epoch);
            !q.is_empty()
        });
    }

    /// Computes `(last_block_bft_time, last_block_batches_len)` for the buffered proposals before
    /// `take_output` consumes them, used as fallback activation hint if output blocks were skipped.
    pub(super) fn onboarding_epoch_tail_info(&self) -> (i64, usize) {
        let Some((mut prev_block, mut prev_time)) = self.output_after else {
            return (self.last_epoch_bft_time.unwrap_or(0), 0);
        };
        let mut last_requests = 0usize;
        for (&block, signed) in &self.proposals {
            let Some(message) = decode(signed) else {
                continue;
            };
            let Some(bft::consensus_message::Message::PrePrepare(pp)) = message.message else {
                continue;
            };
            let commit_times: Vec<i64> = pp
                .bft_time_canonical_commit_set
                .iter()
                .flat_map(|set| &set.canonical_commits)
                .filter_map(|m| match decode(m)?.message {
                    Some(bft::consensus_message::Message::Commit(c)) => Some(c.local_timestamp),
                    _ => None,
                })
                .collect();
            let time = if self.boundary_is_before_block_zero && prev_block == -1 {
                canton_bft_orderer::bft_time::median(&commit_times)
            } else {
                canton_bft_orderer::bft_time::block_bft_time(&commit_times, prev_time)
            };
            last_requests = pp.block.map_or(0, |b| b.proofs.len());
            if block >= prev_block {
                prev_block = block;
                prev_time = time;
            }
        }
        (prev_time, last_requests)
    }

    /// The proposal of a transferred block whose certificate holds.
    pub(super) fn keep_proposal(&mut self, block: i64, pre_prepare: bft::SignedMessage) {
        self.proposals.insert(block, pre_prepare);
    }

    /// The blocks of the complete epoch `epoch` that go to the output: those after the last one the sequencer got, in order, each with the BFT time
    /// that follows from the commits its proposal carries and the block before (`BftTime.blockBftTime`), its leader the node that proposed it
    /// (`StateTransferMessageSender.sendBlockToOutput` passes `prePrepare.from`).
    ///
    /// [CANTON-NOTE: SEMANTICS] Matches `StateTransferManager.scala:594-606` (`handleStoredBlock`): when a block height gap exists,
    /// retain higher buffered proposals in `self.proposals` and advance `output_after` only through the last contiguous block emitted.
    pub(super) fn take_output(&mut self, epoch: i64) -> Vec<WaitingBlock> {
        let Some((mut last_block, mut last_time)) = self.output_after else {
            self.proposals.clear();
            return Vec::new();
        };
        let mut last_of_epoch: BTreeMap<i64, i64> = BTreeMap::new();
        for (&block, signed) in &self.proposals {
            if let Some(msg) = decode(signed) {
                let ep = msg
                    .block_metadata
                    .as_ref()
                    .map_or(epoch, |m| m.epoch_number);
                last_of_epoch
                    .entry(ep)
                    .and_modify(|max_b| *max_b = (*max_b).max(block))
                    .or_insert(block);
            }
        }
        let mut out = Vec::new();
        while let Some((&block, _)) = self.proposals.first_key_value() {
            if block <= last_block {
                self.proposals.pop_first();
                continue;
            }
            if block != last_block + 1 {
                break;
            }
            let Some(signed) = self.proposals.get(&block) else {
                break;
            };
            let Some(message) = decode(signed) else {
                break;
            };
            let block_epoch = message
                .block_metadata
                .as_ref()
                .map_or(epoch, |m| m.epoch_number);
            let Some(bft::consensus_message::Message::PrePrepare(pp)) = message.message else {
                break;
            };
            let commit_times: Vec<i64> = pp
                .bft_time_canonical_commit_set
                .iter()
                .flat_map(|set| &set.canonical_commits)
                .filter_map(|m| match decode(m)?.message {
                    Some(bft::consensus_message::Message::Commit(c)) => Some(c.local_timestamp),
                    _ => None,
                })
                .collect();
            let time = if self.boundary_is_before_block_zero && last_block == -1 {
                canton_bft_orderer::bft_time::median(&commit_times)
            } else {
                canton_bft_orderer::bft_time::block_bft_time(&commit_times, last_time)
            };
            let batches = pp
                .block
                .into_iter()
                .flat_map(|b| b.proofs)
                .map(|p| BatchRef {
                    id: p.batch_id,
                    epoch: p.epoch_number,
                    ackers: p.acks.into_iter().map(|a| a.from).collect(),
                })
                .collect();
            self.proposals.pop_first();
            if self.skip_output_through.is_none_or(|h| block > h) {
                out.push((
                    block_epoch,
                    block,
                    time,
                    last_of_epoch.get(&block_epoch) == Some(&block),
                    message.from,
                    batches,
                ));
            }
            (last_block, last_time) = (block, time);
        }
        self.output_after = Some((last_block, last_time));
        out
    }
}

pub(super) struct VerifiedResponseParts {
    pub(super) blocks: Vec<(i64, i64)>,
    pub(super) proposals: Vec<(i64, bft::SignedMessage, Vec<u8>)>,
    pub(super) voters: BTreeSet<String>,
}

pub(super) enum TransferAction {
    Legacy {
        output: Vec<WaitingBlock>,
        certificates: BTreeMap<i64, Vec<u8>>,
        again: bool,
        done: Option<Box<CatchUp>>,
    },
    Onboarding {
        epoch_policy: canton_bft_orderer::blacklist::PolicyState,
        epoch_topology_ts: i64,
        epoch_start_block: i64,
        epoch_length: i64,
        all_blocks: Vec<(i64, i64)>,
        output: Vec<WaitingBlock>,
        certificates: BTreeMap<i64, Vec<u8>>,
        fallback_time: i64,
        fallback_reqs: usize,
    },
}

impl super::Consensus {
    pub const STATE_TRANSFER_MAX_EPOCHS_TO_PREFETCH: i64 = STATE_TRANSFER_MAX_EPOCHS_TO_PREFETCH;
    pub const BLOCK_TRANSFER_RETRY_INTERVAL: Duration = BLOCK_TRANSFER_RETRY_INTERVAL;
    pub const MAX_PENDING_TOTAL: usize = MAX_PENDING_TOTAL;
    pub const MAX_PENDING_PER_NODE: usize = MAX_PENDING_PER_NODE;

    /// Returns the currently active catch-up `target_epoch` if state transfer is in progress.
    pub fn catchup_target_epoch(&self) -> Option<i64> {
        self.lock_catchup()
            .ok()
            .and_then(|g| g.as_ref().map(|c| c.target_epoch))
    }

    /// Returns the epoch numbers that currently hold buffered verified certificates in the prefetch map.
    pub fn catchup_prefetched_epochs(&self) -> Vec<i64> {
        self.lock_catchup()
            .ok()
            .and_then(|g| {
                g.as_ref().map(|c| {
                    c.prefetched
                        .iter()
                        .filter(|(_, p)| !p.collected.is_empty())
                        .map(|(ep, _)| *ep)
                        .collect()
                })
            })
            .unwrap_or_default()
    }

    /// Returns the number of postponed PBFT messages waiting in `Consensus::pending`.
    pub fn pending_len(&self) -> usize {
        lock_critical(&self.pending, "pending").map_or(0, |g| g.len())
    }

    /// The transferred blocks join the output stage behind what is already there (the epochs come in order, and the node starts its own epoch
    /// after the transfer is done).
    pub(super) fn output_transferred(&self, blocks: Vec<WaitingBlock>) -> Result<(), String> {
        let (Some(first), Some(last)) = (blocks.first(), blocks.last()) else {
            return Ok(());
        };
        crate::diag::diag_eprintln!(
            "OUTPUT state transfer: blocks {} to {} of epoch {} go to the output",
            first.1,
            last.1,
            first.0
        );
        {
            let mut output = self.lock_output()?;
            output.waiting.extend(blocks);
        }
        // [CANTON-NOTE: INVARIANT] Drop `self.output` lock BEFORE calling `release_output()` to avoid self-deadlock.
        self.release_output()
    }

    pub(super) fn resolve_epoch_nodes(
        &self,
        nodes: &[String],
        pre_onboarding: bool,
        policy_nodes: &[String],
    ) -> Vec<String> {
        if pre_onboarding {
            nodes
                .iter()
                .filter(|n| **n != self.member)
                .cloned()
                .collect()
        } else if !policy_nodes.is_empty() {
            policy_nodes.to_vec()
        } else {
            nodes.to_vec()
        }
    }

    pub(super) fn verify_transfer_certificates(
        &self,
        sent_by: &str,
        expected_epoch: i64,
        epoch_nodes: &[String],
        onboarding_bounds: Option<(i64, i64)>,
        certificates: Vec<bft::CommitCertificate>,
    ) -> Option<(VerifiedResponseParts, usize)> {
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
            consensus_certificate::Certificate, ConsensusCertificate, ConsensusMessage,
        };
        let membership = canton_bft_orderer::verify::Membership::of(epoch_nodes);
        let keys = self.key_lookup();
        let mut blocks = Vec::with_capacity(certificates.len());
        let mut voters = BTreeSet::new();
        let mut proposals = Vec::with_capacity(certificates.len());
        for cert in certificates {
            let proposal = cert
                .pre_prepare
                .as_ref()
                .and_then(|pp| canton_bft_orderer::wire::unwrap_versioned(&pp.message, 30).ok())
                .and_then(|i| canton_proto::depth::decode::<ConsensusMessage>(i.as_slice()).ok());
            let Some((meta, view)) =
                proposal.and_then(|p| p.block_metadata.map(|m| (m, p.view_number)))
            else {
                crate::diag::diag_eprintln!(
                    "P2P {sent_by}: a block transfer response with an undecodable pre-prepare, dropped"
                );
                return None;
            };
            if meta.epoch_number != expected_epoch {
                crate::diag::diag_eprintln!(
                    "P2P {sent_by}: a block transfer response with a block of epoch {}, not {expected_epoch}, dropped",
                    meta.epoch_number
                );
                return None;
            }
            if let Some((start_block, epoch_length)) = onboarding_bounds {
                if meta.block_number < start_block
                    || meta.block_number >= start_block + epoch_length
                {
                    crate::diag::diag_eprintln!(
                        "P2P {sent_by}: a block transfer response with block {} outside epoch {expected_epoch} [{start_block}, {}), dropped",
                        meta.block_number,
                        start_block + epoch_length
                    );
                    return None;
                }
            }
            let senders: Vec<String> = cert.commits.iter().map(|m| m.from.clone()).collect();
            let pre_prepare = cert.pre_prepare.clone().unwrap_or_default();
            let encoded = cert.encode_to_vec();
            let wrapped = ConsensusCertificate {
                certificate: Some(Certificate::CommitCertificate(cert)),
            };
            if let Err(e) =
                canton_bft_orderer::verify::verify_certificate(&wrapped, &membership, &keys, None)
            {
                crate::diag::diag_eprintln!(
                    "P2P {sent_by}: a transferred certificate of block {} does not hold, the response is dropped: {e}",
                    meta.block_number
                );
                return None;
            }
            blocks.push((meta.block_number, view));
            proposals.push((meta.block_number, pre_prepare, encoded));
            voters.extend(senders);
        }
        Some((
            VerifiedResponseParts {
                blocks,
                proposals,
                voters,
            },
            membership.strong_quorum,
        ))
    }

    fn sign_block_transfer_request(&self, epoch: i64) -> Option<SignedMessage> {
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::{
            v30::BlockTransferRequest,
            v31::{state_transfer_message, StateTransferMessage},
        };
        let body = StateTransferMessage {
            message: Some(state_transfer_message::Message::BlockRequest(
                BlockTransferRequest { epoch },
            )),
        };
        let evidence = canton_bft_orderer::wire::wrap_versioned(31, &body.encode_to_vec());
        let signature = canton_bft_orderer::wire::sign_message(
            canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedStateTransferMessage,
            &self.member,
            &evidence,
            &ed25519_dalek::SigningKey::from_bytes(&self.signing_seed),
            &self.fingerprint,
        )
        .ok()?;
        Some(SignedMessage {
            message: evidence,
            from: self.member.clone(),
            signature: Some(signature),
        })
    }

    fn dispatch_block_transfer_request(
        &self,
        epoch: i64,
        target_peer: Option<&str>,
        fallback_cursor: usize,
    ) {
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
            bft_ordering_message_body::Message, BftOrderingMessageBody,
        };
        let Some(signed) = self.sign_block_transfer_request(epoch) else {
            return;
        };
        let msg = BftOrderingMessage {
            trace_context: String::new(),
            body: Some(BftOrderingMessageBody {
                message: Some(Message::StateTransferMessage(signed)),
            }),
            sent_by: self.member.clone(),
            sent_at: None,
        };
        if let Some(peer) = target_peer {
            let sender = {
                let mut peers = lock_or_recover(&self.peer_senders, "peer_senders");
                peers.retain(|_, s| !s.is_closed());
                peers.get(peer).cloned()
            };
            if let Some(sender) = sender {
                crate::diag::diag_eprintln!(
                    "CONSENSUS state transfer: asks {peer} for the blocks of epoch {epoch}"
                );
                let _ = sender.try_send(msg);
                return;
            }
        }
        // Fallback for isolated unit tests that attach channels via `add_sender` without `register_peer`.
        let senders = {
            let mut s = lock_or_recover(&self.senders, "senders");
            s.retain(|ch| !ch.is_closed());
            s.clone()
        };
        if let Some(sender) = senders.get(fallback_cursor % senders.len().max(1)) {
            crate::diag::diag_eprintln!(
                "CONSENSUS state transfer: asks fallback peer for the blocks of epoch {epoch}"
            );
            let _ = sender.try_send(msg);
        }
    }

    /// Asks a single round-robin peer for the current catch-up epoch and up to 4 prefetched future epochs (`e ..= min(limit, e + 4)`).
    pub(super) fn request_epoch(&self) -> Result<(), String> {
        self.request_epoch_at(Instant::now())
    }

    /// Deterministic-clock version of [`Self::request_epoch`]: dispatches due single-peer requests for `current ..= prefetch_max`
    /// under [`BLOCK_TRANSFER_RETRY_INTERVAL`] (`4s`).
    pub(super) fn request_epoch_at(&self, now: Instant) -> Result<(), String> {
        let mut nodes = lock_or_recover(&self.nodes, "nodes").clone();
        nodes.sort();
        nodes.dedup();
        let peer_keys: Vec<String> = {
            let mut peers = lock_or_recover(&self.peer_senders, "peer_senders");
            peers.retain(|_, s| !s.is_closed());
            peers.keys().cloned().collect()
        };
        let has_senders = !peer_keys.is_empty()
            || lock_or_recover(&self.senders, "senders")
                .iter()
                .any(|s| !s.is_closed());
        let configured_len = self.epoch_length;
        let params = self.sequencing_parameters();

        let dispatches: Vec<(i64, Option<String>, usize)> = {
            let mut guard = self.lock_catchup()?;
            let Some(c) = guard.as_mut() else {
                return Ok(());
            };
            if c.settling_epoch.is_some() || c.awaiting_output_topology.is_some() {
                return Ok(());
            }
            let current_epoch = c.policy.epoch_number;
            c.cleanup_stale_state(current_epoch);
            let max_ep = c.prefetch_max_epoch();
            let mut out = Vec::new();
            for ep in current_epoch..=max_ep {
                if ep == current_epoch {
                    let is_due = if c.last_request_epoch != Some(current_epoch) {
                        true
                    } else {
                        c.last_request.is_none_or(|t| {
                            now.saturating_duration_since(t) >= BLOCK_TRANSFER_RETRY_INTERVAL
                        })
                    };
                    if !is_due {
                        continue;
                    }
                    let cursor_used = c.current_peer_cursor;
                    let target = select_next_peer(
                        &self.member,
                        &nodes,
                        &peer_keys,
                        &c.empty_from,
                        &mut c.current_peer_cursor,
                    );
                    if target.is_some() || has_senders {
                        c.last_request = Some(now);
                        c.last_request_epoch = Some(current_epoch);
                        if let Some(peer) = &target {
                            c.record_in_flight(peer, ep);
                        }
                        out.push((ep, target, cursor_used));
                    }
                } else {
                    let onboarding = c.onboarding;
                    let fallback_len = c.policy.epoch_length;
                    let pref = c
                        .prefetched
                        .entry(ep)
                        .or_insert_with(|| PrefetchedEpoch::new_for(ep));
                    let expected_len = configured_len
                        .or_else(|| {
                            (!onboarding && !pref.voters.is_empty())
                                .then(|| params.epoch_length(pref.voters.len()))
                        })
                        .unwrap_or(fallback_len);
                    if !pref.collected.is_empty() && (pref.collected.len() as i64) >= expected_len {
                        continue;
                    }
                    let is_due = pref.last_request.is_none_or(|t| {
                        now.saturating_duration_since(t) >= BLOCK_TRANSFER_RETRY_INTERVAL
                    });
                    if !is_due {
                        continue;
                    }
                    let cursor_used = pref.peer_cursor;
                    let target = select_next_peer(
                        &self.member,
                        &nodes,
                        &peer_keys,
                        &pref.empty_from,
                        &mut pref.peer_cursor,
                    );
                    if target.is_some() || has_senders {
                        pref.last_request = Some(now);
                        if let Some(peer) = &target {
                            c.record_in_flight(peer, ep);
                        }
                        out.push((ep, target, cursor_used));
                    }
                }
            }
            out
        };
        for (ep, target, cursor_used) in dispatches {
            self.dispatch_block_transfer_request(ep, target.as_deref(), cursor_used);
        }
        Ok(())
    }

    pub(super) fn finish_or_advance_catchup(
        &self,
        nodes: &[String],
        all_blocks: &[(i64, i64)],
        guard: &mut Option<CatchUp>,
    ) -> (Option<CatchUp>, bool) {
        let Some(c) = guard.as_mut() else {
            return (None, false);
        };
        let done_epoch = c.policy.epoch_number;
        // the next epoch is the one the node joins (this node's current topology), or another past one: its topology is read from its own
        // certificates when they arrive (`on_transferred_blocks`), until then it is taken to be the one before
        let joins_next = done_epoch + 1 >= c.target_epoch;
        let next_nodes = if joins_next {
            nodes.to_vec()
        } else {
            c.policy.nodes.clone()
        };
        c.policy = c.policy.after_blocks(&next_nodes, all_blocks);
        if joins_next {
            if let Some(length) = self.epoch_length_of(nodes.len()) {
                c.policy.epoch_length = length;
            }
        }
        c.collected.clear();
        c.voters.clear();
        c.certificates.clear();
        c.empty_from.clear();
        c.last_request = None;
        c.last_request_epoch = None;
        c.current_peer_cursor = usize::try_from(c.policy.epoch_number.max(0)).unwrap_or(0);
        c.cleanup_stale_state(c.policy.epoch_number);
        crate::diag::diag_eprintln!(
            "CONSENSUS state transfer: epoch {done_epoch} is complete, leaders of epoch {} are {:?}, blacklisted {:?}",
            c.policy.epoch_number,
            c.policy.leaders(),
            c.policy.blacklisted_nodes()
        );
        if c.policy.epoch_number >= c.target_epoch {
            (guard.take(), false)
        } else {
            (None, true)
        }
    }

    fn apply_prefetched_into_current(&self, c: &mut CatchUp, pref: PrefetchedEpoch) {
        for (block, view) in pref.collected {
            c.collected.insert(block, view);
        }
        c.voters.extend(pref.voters);
        for (block, pp) in pref.proposals {
            c.keep_proposal(block, pp);
        }
        for (block, raw) in pref.certificates {
            c.certificates.entry(block).or_insert(raw);
        }
        c.empty_from.extend(pref.empty_from);
        if c.last_request.is_none() {
            c.last_request = pref.last_request;
            c.last_request_epoch = Some(c.policy.epoch_number);
        }
        c.current_peer_cursor = pref.peer_cursor;
    }

    fn promote_prefetched_legacy(
        &self,
        nodes: &[String],
    ) -> Result<
        Option<(
            i64,
            Vec<WaitingBlock>,
            BTreeMap<i64, Vec<u8>>,
            Option<Box<CatchUp>>,
            bool,
        )>,
        String,
    > {
        let taken = {
            let mut guard = self.lock_catchup()?;
            let Some(c) = guard.as_mut() else {
                return Ok(None);
            };
            if c.onboarding || c.settling_epoch.is_some() {
                return Ok(None);
            }
            let cur = c.policy.epoch_number;
            let Some(pref) = c.prefetched.remove(&cur) else {
                return Ok(None);
            };
            let expected_nodes = self.resolve_epoch_nodes(nodes, c.pre_onboarding, &c.policy.nodes);
            (cur, pref, expected_nodes)
        };
        let (cur, mut pref, expected_nodes) = taken;
        if pref.verified_nodes != expected_nodes {
            let certs: Vec<bft::CommitCertificate> = pref
                .certificates
                .values()
                .filter_map(|raw| bft::CommitCertificate::decode(raw.as_slice()).ok())
                .collect();
            if certs.len() != pref.certificates.len() {
                return Ok(None);
            }
            let Some((parts, _)) = self.verify_transfer_certificates(
                "prefetch-promote",
                cur,
                &expected_nodes,
                None,
                certs,
            ) else {
                return Ok(None);
            };
            pref.collected = parts.blocks.into_iter().collect();
            pref.voters = parts.voters;
            pref.proposals.clear();
            pref.certificates.clear();
            for (b, pp, enc) in parts.proposals {
                pref.proposals.insert(b, pp);
                pref.certificates.insert(b, enc);
            }
            pref.verified_nodes = expected_nodes;
        }
        let mut guard = self.lock_catchup()?;
        let Some(c) = guard.as_mut() else {
            return Ok(None);
        };
        if c.onboarding || c.policy.epoch_number != cur {
            return Ok(None);
        }
        self.apply_prefetched_into_current(c, pref);
        if let Some(length) = self
            .epoch_length_of(c.voters.len())
            .filter(|_| self.epoch_length.is_none() && !c.voters.is_empty())
        {
            c.policy.nodes = c.voters.iter().cloned().collect();
            c.policy.epoch_length = length;
        }
        if (c.collected.len() as i64) < c.policy.epoch_length {
            return Ok(None);
        }
        let all: Vec<(i64, i64)> = c.collected.iter().map(|(b, v)| (*b, *v)).collect();
        let output = c.take_output(cur);
        let certificates = std::mem::take(&mut c.certificates);
        let (done, again) = self.finish_or_advance_catchup(nodes, &all, &mut guard);
        Ok(Some((cur, output, certificates, done.map(Box::new), again)))
    }

    fn settle_ready_prefetched_legacy(
        &self,
        nodes: &[String],
    ) -> Result<(Option<Box<CatchUp>>, bool), String> {
        while let Some((cur, output, certificates, done, again)) =
            self.promote_prefetched_legacy(nodes)?
        {
            self.keep_transferred_epoch(cur, certificates);
            self.output_transferred(output)?;
            if done.is_some() || !again {
                return Ok((done, again));
            }
        }
        Ok((None, true))
    }

    pub(super) fn settle_ready_prefetched_onboarding(&self) -> Result<bool, String> {
        loop {
            let taken = {
                let mut guard = self.lock_catchup()?;
                let Some(c) = guard.as_mut() else {
                    return Ok(false);
                };
                if !c.onboarding || c.settling_epoch.is_some() {
                    return Ok(false);
                }
                let cur = c.policy.epoch_number;
                let Some(pref) = c.prefetched.remove(&cur) else {
                    return Ok(true);
                };
                (
                    cur,
                    pref,
                    c.policy.nodes.clone(),
                    c.start_block,
                    c.policy.epoch_length,
                )
            };
            let (cur, mut pref, expected_nodes, start_block, epoch_length) = taken;
            let certs: Vec<bft::CommitCertificate> = pref
                .certificates
                .values()
                .filter_map(|raw| bft::CommitCertificate::decode(raw.as_slice()).ok())
                .collect();
            if certs.len() != pref.certificates.len() {
                return Ok(true);
            }
            let Some((parts, _)) = self.verify_transfer_certificates(
                "prefetch-onboarding",
                cur,
                &expected_nodes,
                Some((start_block, epoch_length)),
                certs,
            ) else {
                return Ok(true);
            };
            pref.collected = parts.blocks.into_iter().collect();
            pref.voters = parts.voters;
            pref.proposals.clear();
            pref.certificates.clear();
            for (b, pp, enc) in parts.proposals {
                pref.proposals.insert(b, pp);
                pref.certificates.insert(b, enc);
            }
            pref.verified_nodes = expected_nodes;

            let action = {
                let mut guard = self.lock_catchup()?;
                let Some(c) = guard.as_mut() else {
                    return Ok(false);
                };
                if !c.onboarding || c.policy.epoch_number != cur || c.settling_epoch.is_some() {
                    return Ok(false);
                }
                self.apply_prefetched_into_current(c, pref);
                if (c.collected.len() as i64) < c.policy.epoch_length {
                    return Ok(true);
                }
                let all_blocks: Vec<(i64, i64)> =
                    c.collected.iter().map(|(b, v)| (*b, *v)).collect();
                let (fallback_time, fallback_reqs) = c.onboarding_epoch_tail_info();
                let last_block = c.start_block + c.policy.epoch_length - 1;
                if let Some(last_raw) = c.certificates.get(&last_block) {
                    c.last_epoch_commits =
                        super::onboarding_snapshot::extract_commits_from_cert_bytes(last_raw);
                }
                let output = c.take_output(cur);
                c.last_epoch_bft_time = Some(output.last().map_or(fallback_time, |b| b.2));
                let certificates = std::mem::take(&mut c.certificates);
                let epoch_policy = c.policy.clone();
                let epoch_topology_ts = c.topology_ts;
                let epoch_start_block = c.start_block;
                let ep_length = c.policy.epoch_length;
                c.collected.clear();
                c.voters.clear();
                c.empty_from.clear();
                c.settling_epoch = Some(cur);
                (
                    epoch_policy,
                    epoch_topology_ts,
                    epoch_start_block,
                    ep_length,
                    all_blocks,
                    output,
                    certificates,
                    fallback_time,
                    fallback_reqs,
                )
            };
            let (
                epoch_policy,
                epoch_topology_ts,
                epoch_start_block,
                ep_length,
                all_blocks,
                output,
                certificates,
                fallback_time,
                fallback_reqs,
            ) = action;
            self.persist_transferred_epoch(
                cur,
                epoch_start_block,
                ep_length,
                epoch_topology_ts,
                &epoch_policy,
            )?;
            self.keep_transferred_epoch(cur, certificates);
            self.output_transferred(output)?;
            if !self.advance_onboarding_catchup_epoch(
                cur,
                ep_length,
                all_blocks,
                fallback_time,
                fallback_reqs,
            )? {
                return Ok(false);
            }
        }
    }

    pub(super) fn finish_legacy_catchup(
        &self,
        again: bool,
        done: Option<Box<CatchUp>>,
        nodes: &[String],
    ) -> Result<(), String> {
        let (final_done, still_again) = if again && done.is_none() {
            self.settle_ready_prefetched_legacy(nodes)?
        } else {
            (done, again)
        };
        if let Some(c) = final_done {
            self.save_policy(&c.policy)?;
            *self.lock_ready_policy()? = Some(c.policy);
            // the message that told the epoch starts the node, with the pending ones after it
            if let Some(trigger) = c.trigger {
                self.on_message(trigger)?;
            }
        } else if still_again {
            if let Some(cur) = self.lock_catchup()?.as_ref().map(|c| c.policy.epoch_number) {
                let mut pending = lock_critical(&self.pending, "pending")?;
                prune_pending_before_epoch(&mut pending, cur);
            }
            self.request_epoch()?;
        }
        Ok(())
    }

    pub(super) fn rotate_epoch_immediately_if_untried(&self, epoch: i64) -> Result<(), String> {
        let mut nodes = lock_or_recover(&self.nodes, "nodes").clone();
        nodes.sort();
        nodes.dedup();
        let peer_keys: Vec<String> = {
            let mut peers = lock_or_recover(&self.peer_senders, "peer_senders");
            peers.retain(|_, s| !s.is_closed());
            peers.keys().cloned().collect()
        };
        if peer_keys.is_empty() {
            return Ok(());
        }
        let now = Instant::now();
        let dispatch = {
            let mut guard = self.lock_catchup()?;
            let Some(c) = guard.as_mut() else {
                return Ok(());
            };
            if c.settling_epoch.is_some() || c.awaiting_output_topology.is_some() {
                return Ok(());
            }
            if epoch == c.policy.epoch_number {
                let has_untried = peer_keys
                    .iter()
                    .any(|k| k != &self.member && !c.empty_from.contains(k));
                if !has_untried {
                    None
                } else {
                    let cursor_used = c.current_peer_cursor;
                    let target = select_next_peer(
                        &self.member,
                        &nodes,
                        &peer_keys,
                        &c.empty_from,
                        &mut c.current_peer_cursor,
                    );
                    target.map(|peer| {
                        c.last_request = Some(now);
                        c.last_request_epoch = Some(epoch);
                        c.record_in_flight(&peer, epoch);
                        (peer, cursor_used)
                    })
                }
            } else {
                let chosen = if let Some(pref) = c.prefetched.get_mut(&epoch) {
                    let has_untried = peer_keys
                        .iter()
                        .any(|k| k != &self.member && !pref.empty_from.contains(k));
                    if !has_untried {
                        None
                    } else {
                        let cursor_used = pref.peer_cursor;
                        let target = select_next_peer(
                            &self.member,
                            &nodes,
                            &peer_keys,
                            &pref.empty_from,
                            &mut pref.peer_cursor,
                        );
                        target.map(|peer| {
                            pref.last_request = Some(now);
                            (peer, cursor_used)
                        })
                    }
                } else {
                    None
                };
                if let Some((ref peer, _)) = chosen {
                    c.record_in_flight(peer, epoch);
                }
                chosen
            }
        };
        if let Some((peer, cursor_used)) = dispatch {
            self.dispatch_block_transfer_request(epoch, Some(&peer), cursor_used);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use canton_bft_orderer::consensus::{commit_message, pre_prepare_message};
    use std::sync::{Arc, Mutex};

    fn signed_msg(from: &str, message: &bft::ConsensusMessage) -> bft::SignedMessage {
        let evidence = canton_bft_orderer::wire::wrap_versioned(30, &message.encode_to_vec());
        bft::SignedMessage {
            message: evidence,
            from: from.to_string(),
            signature: None,
        }
    }

    fn pp_block(epoch: i64, block: i64, from: &str, commit_ts: i64) -> bft::SignedMessage {
        let commit = signed_msg(
            from,
            &commit_message(epoch, block, 0, from, vec![0; 34], commit_ts),
        );
        signed_msg(
            from,
            &pre_prepare_message(
                epoch,
                block,
                0,
                from,
                bft::OrderingBlock { proofs: vec![] },
                bft::CanonicalCommitSet {
                    canonical_commits: vec![commit],
                },
            ),
        )
    }

    #[test]
    fn take_output_keeps_buffered_blocks_after_gap_until_missing_block_arrives() {
        let trigger = pp_block(1, 20, "SEQ::b::fp", 20_000);
        let policy = canton_bft_orderer::blacklist::PolicyState::first(
            &["SEQ::a::fp".into(), "SEQ::b::fp".into()],
            20,
        );
        let mut catchup = CatchUp::new(policy, 1, trigger, Some((7, 7_000)), false);
        for block in [8, 9, 11, 12] {
            catchup.keep_proposal(block, pp_block(0, block, "SEQ::b::fp", block * 1_000));
        }
        let first = catchup.take_output(0);
        let first_blocks: Vec<i64> = first.iter().map(|b| b.1).collect();
        assert_eq!(first_blocks, vec![8, 9]);
        assert_eq!(catchup.output_after, Some((9, 9_000)));
        assert!(!first[1].3, "block 9 is not the last buffered block");

        catchup.keep_proposal(10, pp_block(0, 10, "SEQ::b::fp", 10_000));
        let second = catchup.take_output(0);
        let second_blocks: Vec<i64> = second.iter().map(|b| b.1).collect();
        assert_eq!(
            second_blocks,
            vec![10, 11, 12],
            "buffered blocks 11 and 12 after gap at 10 must emit once block 10 arrives"
        );
        assert_eq!(catchup.output_after, Some((12, 12_000)));
        assert!(!second[0].3 && !second[1].3 && second[2].3);

        // Gap right at the start of buffered proposals (`{14, 15}` when `output_after == 12`, then `13`).
        for block in [14, 15] {
            catchup.keep_proposal(block, pp_block(0, block, "SEQ::b::fp", block * 1_000));
        }
        assert!(catchup.take_output(0).is_empty());
        assert_eq!(catchup.output_after, Some((12, 12_000)));
        catchup.keep_proposal(13, pp_block(0, 13, "SEQ::b::fp", 13_000));
        let unblocked = catchup.take_output(0);
        let unblocked_blocks: Vec<i64> = unblocked.iter().map(|b| b.1).collect();
        assert_eq!(unblocked_blocks, vec![13, 14, 15]);
    }

    #[test]
    fn poisoned_output_lock_fails_boundary_catchup_and_delivery() {
        let registry = Arc::new(crate::onboarding::Registry::default());
        let consensus = super::super::Consensus::new(
            "SEQ::rs1::fp".into(),
            [3; 32],
            "fp".into(),
            None,
            registry,
        );
        let nodes = vec!["SEQ::a::fp".to_string(), "SEQ::b::fp".to_string()];
        consensus.set_nodes(nodes.clone());
        {
            let mut out = consensus.output.lock().unwrap_or_else(|e| e.into_inner());
            out.restored_last_output_block = Some(7);
            out.restored_last_bft_time = Some(7_000);
        }
        {
            let mut persisted = consensus
                .persisted_policy
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *persisted = Some(canton_bft_orderer::blacklist::PolicyState::first(
                &nodes, 20,
            ));
        }

        let delivered: Arc<Mutex<Vec<(i64, i64)>>> = Arc::new(Mutex::new(Vec::new()));
        let delivered_sink = Arc::clone(&delivered);
        consensus.set_block_end_sink(Arc::new(move |block, time, _tick| {
            if let Ok(mut g) = delivered_sink.lock() {
                g.push((block, time));
            }
            false
        }));

        // Deliberately poison `consensus.output`.
        std::thread::scope(|s| {
            let h = s.spawn(|| {
                if let Ok(_guard) = consensus.output.lock() {
                    panic!("deliberate test poison of consensus.output");
                }
            });
            let _ = h.join();
        });
        assert!(consensus.output.is_poisoned());

        // (a) `on_message` reaching CatchUp creation must propagate error and not install CatchUp.
        let last_commit_ep0 = signed_msg(
            "SEQ::b::fp",
            &commit_message(0, 19, 0, "SEQ::b::fp", vec![0; 34], 19_000),
        );
        let boundary_trigger = signed_msg(
            "SEQ::b::fp",
            &pre_prepare_message(
                1,
                20,
                0,
                "SEQ::b::fp",
                bft::OrderingBlock { proofs: vec![] },
                bft::CanonicalCommitSet {
                    canonical_commits: vec![last_commit_ep0],
                },
            ),
        );
        let err_msg = consensus
            .on_message(boundary_trigger)
            .expect_err("poisoned output lock must cause on_message at boundary to fail");
        assert!(
            err_msg.contains("output") && err_msg.contains("poisoned"),
            "{err_msg}"
        );
        assert!(
            consensus
                .catchup
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_none(),
            "failed CatchUp entry must not partially initialize CatchUp state"
        );

        // (b) `output_transferred` must propagate error and deliver 0 blocks.
        let err_tx = consensus
            .output_transferred(vec![(0, 8, 8_000, false, "SEQ::b::fp".into(), vec![])])
            .expect_err("poisoned output lock must reject output_transferred");
        assert!(
            err_tx.contains("output") && err_tx.contains("poisoned"),
            "{err_tx}"
        );
        let got = delivered.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert!(
            got.is_empty(),
            "poisoned output lock must halt transfer delivery instead of delivering blocks: {got:?}"
        );
    }
}
