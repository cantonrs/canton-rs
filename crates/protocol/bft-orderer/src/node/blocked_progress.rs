//! Blocked-progress detection and segment flushing (`BlockedProgressDetector`,
//! `OriginalLeaderSegmentState`, `IssSegmentModule.flushSegment`).
//!
//! [CANTON-NOTE: SEMANTICS] `BlockedProgressDetector.scala:1-66`,
//! `OriginalLeaderSegmentState.scala:67-71, 189-199`, `IssSegmentModule.scala:556-632`,
//! `BftBlockOrdererConfig.scala:286-287, 349`: when a leader waiting on
//! `EMPTY_BLOCK_CREATION_MILLIS` is blocking progress of another segment or epoch transition, it
//! immediately proposes an empty block; when most other segments are already complete, it flushes
//! the remaining slots of its own segment with empty blocks in parallel.

use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30 as bft;

use crate::consensus::pre_prepare_message;
use crate::epoch::Segment;
use crate::topology::is_strong_quorum_reached;

use super::ConsensusNode;

/// `BftBlockOrdererConfig.consensusEnableFlushingSegment` (`BftBlockOrdererConfig.scala:286`).
pub const DEFAULT_CONSENSUS_ENABLE_FLUSHING_SEGMENT: bool = true;

/// `BftBlockOrdererConfig.DefaultConsensusFlushingMinBlocks` (`BftBlockOrdererConfig.scala:349`).
pub const DEFAULT_CONSENSUS_FLUSHING_MIN_BLOCKS: usize = 2;

/// Inputs for proposing the next segment slot (and flushing remaining slots when applicable).
pub(super) struct ProposalSpec<'a> {
    pub slots: &'a [i64],
    pub slot_idx: usize,
    pub proofs: Vec<bft::ProofOfAvailability>,
    pub commits: Vec<bft::SignedMessage>,
    pub now_ms: u64,
    pub now_micros: i64,
}

impl ConsensusNode {
    fn is_block_empty(&self, block: i64) -> bool {
        self.blocks
            .get(&block)
            .and_then(|b| b.pre_prepare.as_ref())
            .is_some_and(|pp| pp.empty)
    }

    /// Returns this node's own original segment and the next relative slot index to propose
    /// (skipping any slots already populated with a `PrePrepare`, e.g. after restart replay) if
    /// proposing in view 0 is currently permitted (`OriginalLeaderSegmentState.canReceiveProposals`).
    pub(super) fn next_proposable_slot(&self) -> Option<(&Segment, usize)> {
        if self.offboarded || self.observed_nonzero_view_block {
            return None;
        }
        let segment = self.epoch.segment_of(&self.me)?;
        let first_block = *segment.slots.first()?;
        let si = self.segment_index_of_block(first_block)?;
        if self.segments[si].view != 0 || self.segments[si].in_view_change {
            return None;
        }
        let mut idx = self.next_slot_index;
        while segment
            .slots
            .get(idx)
            .is_some_and(|b| self.blocks.get(b).is_some_and(|s| s.pre_prepare.is_some()))
        {
            idx += 1;
        }
        if idx >= segment.slots.len() {
            return None;
        }
        if idx > 0 && !self.is_ordered(segment.slots[idx - 1]) {
            return None;
        }
        Some((segment, idx))
    }

    /// Whether a strong quorum of all segments in the epoch has completed among *other* leaders'
    /// segments (`BlockedProgressDetector.areMostSegmentsComplete`, `BlockedProgressDetector.scala:38-43`).
    pub fn are_most_segments_complete(&self) -> bool {
        let Some(my_segment) = self.epoch.segment_of(&self.me) else {
            return false;
        };
        let total_segments = self.epoch.segments.len();
        let other_complete = self
            .epoch
            .segments
            .iter()
            .filter(|s| s.original_leader != my_segment.original_leader)
            .filter(|s| s.slots.iter().all(|b| self.is_ordered(*b)))
            .count();
        is_strong_quorum_reached(total_segments, other_complete)
    }

    /// Whether this node can propose in view 0 and is blocking progress of another leader's segment
    /// or the epoch transition (`OriginalLeaderSegmentState.isProgressBlocked` /
    /// `BlockedProgressDetector.isEpochProgressBlocked`, `BlockedProgressDetector.scala:55-65`).
    pub fn is_progress_blocked(&self) -> bool {
        let Some((my_segment, next_slot)) = self.next_proposable_slot() else {
            return false;
        };
        let last_slot_to_fill = next_slot + 1 == my_segment.slots.len();
        self.epoch
            .segments
            .iter()
            .filter(|s| s.original_leader != my_segment.original_leader)
            .any(|other| {
                let last_complete =
                    last_slot_to_fill && other.slots.last().is_some_and(|b| self.is_ordered(*b));
                let later_non_empty_complete = other
                    .slots
                    .iter()
                    .skip(next_slot)
                    .any(|b| self.is_ordered(*b) && !self.is_block_empty(*b));
                last_complete || later_non_empty_complete
            })
    }

    /// Proposes the next slot (`block`, with `proofs` and `commits`) and, when segment flushing is
    /// active (`IssSegmentModule.scala:556-632`), immediately assigns empty `PrePrepare`s with
    /// empty canonical commit sets (`OriginalLeaderSegmentState.scala:189-199`) to all remaining
    /// slots of this node's segment in view 0.
    pub(super) fn propose_slot_or_flush(
        &mut self,
        spec: ProposalSpec<'_>,
        out: &mut Vec<bft::SignedMessage>,
    ) {
        let ProposalSpec {
            slots,
            slot_idx,
            proofs,
            commits,
            now_ms,
            now_micros,
        } = spec;
        let block = slots[slot_idx];
        let remaining_slots = slots.len() - slot_idx;
        let should_flush = DEFAULT_CONSENSUS_ENABLE_FLUSHING_SEGMENT
            && self.are_most_segments_complete()
            && (proofs.is_empty() || DEFAULT_CONSENSUS_FLUSHING_MIN_BLOCKS <= remaining_slots);
        self.propose_not_before_ms = u64::MAX;
        if should_flush {
            let epoch = self.epoch.info.number;
            self.next_slot_index = slots.len();
            self.emit_proposal(block, proofs, commits, now_ms, now_micros, out);
            for &tail_block in &slots[slot_idx + 1..] {
                if self.epoch.info.number != epoch {
                    break;
                }
                if self
                    .blocks
                    .get(&tail_block)
                    .is_some_and(|s| s.pre_prepare.is_some())
                {
                    continue;
                }
                self.emit_proposal(tail_block, Vec::new(), Vec::new(), now_ms, now_micros, out);
            }
        } else {
            self.next_slot_index = slot_idx + 1;
            self.emit_proposal(block, proofs, commits, now_ms, now_micros, out);
        }
    }

    fn emit_proposal(
        &mut self,
        block: i64,
        proofs: Vec<bft::ProofOfAvailability>,
        commits: Vec<bft::SignedMessage>,
        now_ms: u64,
        now_micros: i64,
        out: &mut Vec<bft::SignedMessage>,
    ) {
        let message = pre_prepare_message(
            self.epoch.info.number,
            block,
            0,
            &self.me,
            bft::OrderingBlock { proofs },
            bft::CanonicalCommitSet {
                canonical_commits: commits,
            },
        );
        let signed = self.sign(&message);
        // the proposal comes back into this node as if it had been received (its own Prepare follows)
        let mut mine = Vec::new();
        self.accept(signed.clone(), now_ms, now_micros, &mut mine);
        out.push(signed);
        out.extend(mine);
    }
}
