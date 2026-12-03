//! Ordering of a consensus node: commit certificates, pre-prepares, output draining and epochs.

use std::collections::BTreeSet;

use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30 as bft;

use crate::consensus::{block_hash_of_evidence, commit_message, prepare_message};
use crate::epoch::Epoch;

use super::{
    hex_of, BatchRef, ConsensusNode, EpochTopology, Event, ReceivedCommit, StoredPrePrepare,
};

impl ConsensusNode {
    /// A block completed by a commit certificate (a quorum of commits and the proposal they name): ordered without this node's own votes.
    ///
    /// [CANTON-NOTE: SEMANTICS] `SegmentBlockState.completeBlock`: a verified certificate completes the block whatever this node has of it in
    /// progress (a proposal of an earlier view, votes for another hash), and this node does not vote on it.
    pub(super) fn order_with_commit_certificate(
        &mut self,
        block: i64,
        cert: bft::CommitCertificate,
        now_ms: u64,
        now_micros: i64,
        out: &mut Vec<bft::SignedMessage>,
    ) {
        let Some(signed) = cert.pre_prepare.clone() else {
            return;
        };
        let Some(bft::consensus_message::Message::PrePrepare(pp)) =
            Self::decode_consensus(&signed).and_then(|c| c.message)
        else {
            return;
        };
        let Ok(hash) = block_hash_of_evidence(&signed.message) else {
            return;
        };
        if let Some(state) = self.blocks.get_mut(&block) {
            if state.pre_prepare.as_ref().is_some_and(|p| p.hash != hash) {
                state.pre_prepare = None;
            }
        }
        self.take_pre_prepare(block, signed, pp);
        let Some(state) = self.blocks.get_mut(&block) else {
            return;
        };
        if state.pre_prepare.as_ref().is_none_or(|p| p.hash != hash) {
            return;
        }
        for commit in cert.commits {
            if let Some(c) = Self::decode_consensus(&commit) {
                if let Some(bft::consensus_message::Message::Commit(body)) = c.message {
                    state
                        .commits
                        .insert(c.from, (body.block_hash, body.local_timestamp, commit));
                }
            }
        }
        self.complete_if_committed(block, &hash, now_ms, now_micros, out);
    }

    /// A proposal for a block (its leader checked by the caller): both parts present, its proofs hold, then it is the block's pre-prepare.
    pub(super) fn take_pre_prepare(
        &mut self,
        block: i64,
        signed: bft::SignedMessage,
        pp: bft::PrePrepare,
    ) {
        // both parts have to be there (an empty block carries an empty one): the nodes refuse the message otherwise
        if pp.block.is_none() || pp.bft_time_canonical_commit_set.is_none() {
            self.push_event(Event::Dropped(
                "a pre-prepare without its block or commit set".into(),
            ));
            return;
        }
        let state = self.blocks.entry(block).or_default();
        if state.pre_prepare.is_some() {
            return;
        }
        let Ok(hash) = block_hash_of_evidence(&signed.message) else {
            return;
        };
        let proofs = pp
            .block
            .as_ref()
            .map(|b| b.proofs.clone())
            .unwrap_or_default();
        if let Err(why) = self.check_proofs(&proofs) {
            self.push_event(Event::Dropped(format!(
                "a pre-prepare for block {block} with proofs that do not hold: {why}"
            )));
            return;
        }
        let empty = proofs.is_empty();
        let started_batches: Vec<BatchRef> = if !self.replaying && !empty {
            proofs
                .iter()
                .map(|p| BatchRef {
                    id: p.batch_id.clone(),
                    epoch: p.epoch_number,
                    ackers: p.acks.iter().map(|a| a.from.clone()).collect(),
                })
                .collect()
        } else {
            Vec::new()
        };
        if std::env::var_os("BFT_NODE_DUMP").is_some() {
            self.push_event(Event::Dropped(format!(
                "DUMP pre-prepare block {block} evidence {} hash {}",
                hex_of(&signed.message),
                hex_of(&hash)
            )));
        }
        let already_ordered = {
            let state = self.blocks.entry(block).or_default();
            state.missing_pre_prepare_requested = false;
            state.pre_prepare = Some(StoredPrePrepare {
                hash,
                empty,
                signed,
            });
            state.ordered.is_some()
        };
        if !already_ordered && !started_batches.is_empty() {
            // [CANTON-NOTE: SEMANTICS] `OutputModule.scala:616-629`, `IssConsensusModule.scala:449, 894`:
            // notify availability as soon as a non-empty `PrePrepare` arrives so missing batches
            // can be pre-fetched before consensus completes.
            self.push_event(Event::BlockStarted {
                epoch: self.epoch.info.number,
                block,
                batches: started_batches,
            });
        }
    }

    /// The steps of a block that its state allows, once each (`PbftBlockState.advance`).
    pub(super) fn advance(
        &mut self,
        block: i64,
        now_ms: u64,
        now_micros: i64,
        out: &mut Vec<bft::SignedMessage>,
    ) {
        let strong = self.strong();
        let me = self.me.clone();
        let epoch = self.epoch.info.number;
        let Some(state) = self.blocks.get(&block) else {
            return;
        };
        let Some(pp) = &state.pre_prepare else {
            // [CANTON-NOTE: SEMANTICS] `PbftBlockState.scala:142-160, 249-250`: in view 0, once
            // a weak quorum of `Prepare`s arrives while `PrePrepare` is still missing, emit
            // `RequestMissingPrePrepare` once per block from `prepareMap` keys.
            let weak = crate::topology::weak_quorum_size(self.nodes.len());
            if state.view == 0
                && !state.missing_pre_prepare_requested
                && state.ordered.is_none()
                && state.prepares.len() >= weak
            {
                let nodes_with_pre_prepare: Vec<String> = state.prepares.keys().cloned().collect();
                if let Some(state_mut) = self.blocks.get_mut(&block) {
                    state_mut.missing_pre_prepare_requested = true;
                }
                self.push_event(Event::RequestMissingPrePrepare {
                    epoch,
                    block,
                    nodes_with_pre_prepare,
                });
            }
            return;
        };
        let hash = pp.hash.clone();
        let view = state.view;
        // my Prepare: every node sends one, the leader too
        if !state.prepares.contains_key(&me) {
            let signed = self.sign(&prepare_message(epoch, block, view, &me, hash.clone()));
            self.blocks
                .get_mut(&block)
                .expect("the block has a state")
                .prepares
                .insert(me.clone(), (hash.clone(), signed.clone()));
            out.push(signed);
        }
        // my Commit: a strong quorum of Prepares of this hash (the block is prepared: its certificate is what a view change carries)
        let state = self.blocks.get(&block).expect("the block has a state");
        let matching_prepares = state.prepares.values().filter(|h| h.0 == hash).count();
        if matching_prepares >= strong {
            let state = self.blocks.get_mut(&block).expect("the block has a state");
            if let Some(pre_prepare) = state.pre_prepare.as_ref().map(|p| p.signed.clone()) {
                // the prepares of the quorum, by sender (`PbftBlockState.prepareCertificate`)
                let prepares: Vec<bft::SignedMessage> = state
                    .prepares
                    .values()
                    .filter(|h| h.0 == hash)
                    .map(|h| h.1.clone())
                    .take(strong)
                    .collect();
                state.prepare_cert = Some(bft::PrepareCertificate {
                    pre_prepare: Some(pre_prepare),
                    prepares,
                });
            }
        }
        let state = self.blocks.get(&block).expect("the block has a state");
        if matching_prepares >= strong && !state.commit_sent {
            let signed = self.sign(&commit_message(
                epoch,
                block,
                view,
                &me,
                hash.clone(),
                now_micros,
            ));
            let state = self.blocks.get_mut(&block).expect("the block has a state");
            state.commit_sent = true;
            state
                .commits
                .entry(me)
                .or_insert((hash.clone(), now_micros, signed.clone()));
            out.push(signed);
        }
        self.complete_if_committed(block, &hash, now_ms, now_micros, out);
    }

    /// The block is ordered once it has a strong quorum of Commits of the hash of its proposal (a commit certificate): whether or not this node voted.
    fn complete_if_committed(
        &mut self,
        block: i64,
        hash: &[u8],
        now_ms: u64,
        now_micros: i64,
        out: &mut Vec<bft::SignedMessage>,
    ) {
        let strong = self.strong();
        let epoch = self.epoch.info.number;
        let Some(state) = self.blocks.get_mut(&block) else {
            return;
        };
        let Some(empty) = state.pre_prepare.as_ref().map(|p| p.empty) else {
            return;
        };
        if state.ordered.is_some() {
            return;
        }
        let mut matching: Vec<(&String, &ReceivedCommit)> =
            state.commits.iter().filter(|(_, c)| c.0 == hash).collect();
        if matching.len() < strong {
            return;
        }
        matching.sort_by(|a, b| (a.0, a.1 .1).cmp(&(b.0, b.1 .1)));
        let certificate: Vec<bft::SignedMessage> = matching
            .into_iter()
            .take(strong)
            .map(|(_, c)| c.2.clone())
            .collect();
        let certified = state.pre_prepare.as_ref().map(|pp| {
            use prost::Message as _;
            bft::CommitCertificate {
                pre_prepare: Some(pp.signed.clone()),
                commits: certificate.clone(),
            }
            .encode_to_vec()
        });
        state.ordered = Some(certificate);
        let ordered_batches: std::collections::BTreeSet<Vec<u8>> = state
            .pre_prepare
            .as_ref()
            .and_then(|p| Self::decode_consensus(&p.signed))
            .and_then(|c| match c.message {
                Some(bft::consensus_message::Message::PrePrepare(pp)) => pp.block,
                _ => None,
            })
            .map(|b| b.proofs.into_iter().map(|p| p.batch_id).collect())
            .unwrap_or_default();
        // a block ordered in a view other than the first (its proposal is the one of a new view): its original leader is punished in the next epoch
        let proposal_view = state
            .pre_prepare
            .as_ref()
            .and_then(|p| Self::decode_consensus(&p.signed))
            .map(|c| c.view_number)
            .unwrap_or(0);
        if proposal_view != 0 {
            if let Some(leader) = self.epoch.leader_of(block) {
                self.punished.insert(leader.to_string());
            }
        }
        // [CANTON-NOTE: SEMANTICS] `OriginalLeaderSegmentState.scala:84-89, 211-213` and
        // `IssSegmentModule.scala:435, 471-475`: once any block in this node's own original
        // segment is ordered with `view_number > 0` (via normal commits, `CommitCertificate`
        // retransmission, `NewView`, or startup PBFT replay), a quorum has already view-changed
        // the segment, so the original leader stops proposing view-0 blocks for this epoch.
        if proposal_view > 0
            && self
                .epoch
                .segment_of(&self.me)
                .is_some_and(|s| s.slots.contains(&block))
        {
            self.observed_nonzero_view_block = true;
        }
        if let Some(certificate) = certified {
            self.push_event(Event::BlockCertified {
                epoch,
                block,
                certificate,
            });
        }
        self.push_event(Event::BlockOrdered {
            epoch,
            block,
            empty,
        });
        self.return_unordered_proofs(block, &ordered_batches);
        self.drain_output();
        self.on_ordered(block, now_ms, now_micros, out);
    }

    /// What this node proposed for `block` and the ordered block does not carry goes back to the front of `pending_proofs`, if still valid: the
    /// next proposal names it again.
    ///
    /// [CANTON-NOTE: SEMANTICS] `IssSegmentModule.scala:304-317, 476-486`, `AvailabilityModule.scala:793-818`: availability keeps a proposal's batches
    /// until consensus reports them ordered, and proposes again what a bottom block (a new view's empty block) replaced. U-74 L2: the proofs used to
    /// be gone once proposed, so the requests of a proposal lost to a view change were never ordered.
    /// [CANTON-NOTE: LIMITATION] The proposed proofs are in memory, as `pending_proofs` is: a restart loses them (the official availability state is
    /// in memory too, and its dissemination starts over).
    pub(super) fn return_unordered_proofs(
        &mut self,
        block: i64,
        ordered_batches: &std::collections::BTreeSet<Vec<u8>>,
    ) {
        let Some(proposed) = self.proposed_proofs.remove(&block) else {
            return;
        };
        let epoch = self.epoch.info.number;
        let back: Vec<bft::ProofOfAvailability> = proposed
            .into_iter()
            .filter(|p| !ordered_batches.contains(&p.batch_id))
            .filter(|p| crate::verify::batch_still_valid(p.epoch_number, epoch))
            .collect();
        if back.is_empty() {
            return;
        }
        let room = crate::node::MAX_PENDING_PROOFS.saturating_sub(self.pending_proofs.len());
        let count = back.len().min(room);
        self.pending_proofs
            .splice(0..0, back.into_iter().take(count));
    }

    /// Drains availability proofs whose valid acks fell below the active weak quorum after a
    /// topology or key change so the availability layer can re-disseminate them
    /// (`DisseminationStatus.changeMembership`).
    pub fn take_regressed_proofs(&mut self) -> Vec<bft::ProofOfAvailability> {
        std::mem::take(&mut self.regressed_proofs)
    }

    /// Revalidates `self.pending_proofs` against the active epoch's topology, keys, and epoch
    /// validity window, trimming stale/invalid acks and moving proofs below weak quorum into
    /// `self.regressed_proofs`.
    ///
    /// [CANTON-NOTE: SEMANTICS] `DisseminationStatus.scala:78-107` and
    /// `AvailabilityModule.scala:821-901`: when the ordering topology or keys change at an epoch
    /// boundary, acks from removed nodes or unverified keys are stripped (`updateAcks`); proofs
    /// still meeting `weak_quorum_size(nodes.len())` remain queued for proposal while proofs below
    /// weak quorum regress for re-dissemination instead of producing invalid proposals (`check_proofs`).
    pub fn revalidate_pending_proofs(&mut self) {
        let epoch = self.epoch.info.number;
        let weak = crate::topology::weak_quorum_size(self.nodes.len());
        let pending = std::mem::take(&mut self.pending_proofs);
        let mut kept = Vec::with_capacity(pending.len());
        for mut proof in pending {
            if proof.epoch_number > epoch
                || !crate::verify::batch_still_valid(proof.epoch_number, epoch)
            {
                continue;
            }
            let Ok(batch_id) = crate::availability::BatchId::from_proto(&proof.batch_id) else {
                continue;
            };
            let mut seen = BTreeSet::new();
            let mut valid_acks = Vec::with_capacity(proof.acks.len());
            for ack in proof.acks {
                if !self.nodes.contains(&ack.from) || seen.contains(&ack.from) {
                    continue;
                }
                let Some(sig) = ack.signature.as_ref() else {
                    continue;
                };
                let Some(key) = (self.keys)(&ack.from, &sig.signed_by) else {
                    continue;
                };
                if crate::availability::verify_ack(
                    &batch_id,
                    proof.epoch_number,
                    &ack.from,
                    sig,
                    &key,
                )
                .is_ok()
                {
                    seen.insert(ack.from.clone());
                    valid_acks.push(ack);
                }
            }
            proof.acks = valid_acks;
            if proof.acks.len() >= weak {
                kept.push(proof);
            } else if self.regressed_proofs.len() < super::MAX_PENDING_PROOFS {
                self.regressed_proofs.push(proof);
            }
        }
        self.pending_proofs = kept;
    }

    /// The blocks that are ordered and whose turn it is, in the order of their numbers (`OutputModule`): each gets its BFT time from the commits that ordered the block
    /// before it (`BftTime.blockBftTime`, the median of the canonical commit set and at least a millisecond after the previous block).
    fn drain_output(&mut self) {
        loop {
            let block = self.next_output_block;
            let Some(state) = self.blocks.get(&block) else {
                return;
            };
            if state.ordered.is_none() {
                return;
            }
            let Some(proposal) = state
                .pre_prepare
                .as_ref()
                .and_then(|p| Self::decode_consensus(&p.signed))
            else {
                return;
            };
            let proposal_view = proposal.view_number;
            let original_leader = self.epoch.leader_of(block).unwrap_or_default().to_string();
            let Some(bft::consensus_message::Message::PrePrepare(pp)) = proposal.message else {
                return;
            };
            let commit_times: Vec<i64> = pp
                .bft_time_canonical_commit_set
                .map(|set| set.canonical_commits)
                .unwrap_or_default()
                .iter()
                .filter_map(|m| match Self::decode_consensus(m)?.message {
                    Some(bft::consensus_message::Message::Commit(c)) => Some(c.local_timestamp),
                    _ => None,
                })
                .collect();
            let (time, previous_known) = match self.last_block_bft_time {
                Some(previous) => (
                    crate::bft_time::block_bft_time(&commit_times, previous),
                    true,
                ),
                // [CANTON-NOTE: SEMANTICS] `OutputModule.scala:1558-1563`, `BftTime.scala:37-45`:
                // when no prior block BFT time is recorded, Canton passes `CantonTimestamp.Epoch` (0)
                // to `BftTime.blockBftTime`, yielding `max(median, Epoch + 1ms)`.
                None => (crate::bft_time::first_block_bft_time(&commit_times), false),
            };
            self.last_block_bft_time = Some(time);
            self.next_output_block += 1;
            let is_last_in_epoch =
                block == self.epoch.info.start_block_number + self.epoch.info.length - 1;
            self.push_event(Event::BlockOutput {
                epoch: self.epoch.info.number,
                block,
                bft_time_micros: time,
                previous_known,
                is_last_in_epoch,
                batches: pp
                    .block
                    .map(|b| {
                        b.proofs
                            .into_iter()
                            .map(|p| BatchRef {
                                id: p.batch_id,
                                epoch: p.epoch_number,
                                ackers: p.acks.into_iter().map(|a| a.from).collect(),
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                original_leader,
                proposal_view,
            });
        }
    }

    fn on_ordered(
        &mut self,
        block: i64,
        now_ms: u64,
        now_micros: i64,
        out: &mut Vec<bft::SignedMessage>,
    ) {
        // a leader proposes its next block a while after its previous one was ordered
        if self
            .epoch
            .segment_of(&self.me)
            .is_some_and(|s| s.slots.contains(&block))
        {
            self.propose_not_before_ms =
                now_ms + self.config.consensus_empty_block_creation_timeout_ms;
        }
        // the segment made progress: its timer starts over (`IssSegmentModule`, after `OrderedBlockStored`), and stops when the segment is complete
        if let Some(si) = self.segment_index_of_block(block) {
            if !self.segments[si].in_view_change {
                let view = self.segments[si].view;
                self.segments[si].timer_deadline_ms = if self.segment_complete(si) {
                    None
                } else {
                    Some(now_ms + self.timeout_for_view(view))
                };
            }
        }
        let ordered = self.blocks.values().filter(|b| b.ordered.is_some()).count() as i64;
        if ordered == self.epoch.info.length {
            self.next_epoch(now_ms, now_micros, out);
        } else if !self.replaying && self.is_progress_blocked() {
            // [CANTON-NOTE: SEMANTICS] `IssSegmentModule.scala:355-361`: after any block orders,
            // if this leader can propose and is blocking progress, immediately propose an empty
            // block (or flush remaining slots) without waiting for `EMPTY_BLOCK_CREATION_MILLIS`.
            // Suppressed during restart replay (`self.replaying`) so saved `PrePrepare`s are
            // restored before any new proposals are minted.
            self.maybe_propose(now_ms, now_micros, out);
        }
    }

    /// The next epoch: the next number, after this one, the same length, the leaders rotated.
    fn next_epoch(&mut self, now_ms: u64, now_micros: i64, out: &mut Vec<bft::SignedMessage>) {
        let last = self.epoch.info.last_block_number();
        self.last_epoch_last_commits = self
            .blocks
            .get(&last)
            .and_then(|b| b.ordered.clone())
            .unwrap_or_default();
        // [CANTON-NOTE: SEMANTICS] `OutputModule.fetchNewEpochTopologyIfNeeded` / `IssConsensusModule.processNewEpochTopology`:
        // the next epoch starts once the output has the epoch's last block and the topology at its end (`NewEpochMembership`),
        // and pauses while downstream output backpressure is active (`OutputModule.scala:1351-1370`).
        if self.deferred_epoch_start || self.output_paused {
            self.awaiting_next_epoch = true;
            return;
        }
        let topology = self
            .topology_source
            .as_ref()
            .and_then(|source| source(self.epoch.info.number + 1));
        self.enter_next_epoch(topology, None, now_ms, now_micros, out);
    }

    /// The next epoch on `topology` (or the current nodes and length), with `keys` when they changed.
    pub(super) fn enter_next_epoch(
        &mut self,
        topology: Option<EpochTopology>,
        keys: Option<crate::verify::KeyLookup>,
        now_ms: u64,
        now_micros: i64,
        out: &mut Vec<bft::SignedMessage>,
    ) {
        // [CANTON-NOTE: SEMANTICS] The next epoch runs on the ordering topology in force at its start (`NewEpochTopology`): its nodes lead, vote and
        // make its quorums, and the leader selection carries the blacklist over to them.
        let next = topology
            .map(|mut t| {
                t.nodes.sort();
                t.nodes.dedup();
                t
            })
            .filter(|t| !t.nodes.is_empty() && t.length > 0)
            .unwrap_or_else(|| EpochTopology {
                nodes: self.nodes.clone(),
                length: self.epoch.info.length,
                params: None,
            });
        // the next epoch's parameters, and its blacklisting for the leader selection (`updateBlacklist` reads the new topology's)
        if let Some(params) = next.params {
            self.params = params;
        }
        let info = self.epoch.info.next(next.length);
        self.previous_nodes = Some(std::mem::replace(&mut self.nodes, next.nodes));
        // the keys of the epoch before stay for the canonical commits of its last block (`previousCryptoProvider`)
        self.previous_keys = keys.map(|k| std::mem::replace(&mut self.keys, k));
        self.policy = self
            .policy
            .next_with(&self.nodes, &self.punished, self.params.blacklist);
        self.policy.epoch_length = next.length;
        self.punished.clear();
        self.epoch = Epoch::with_leaders(info, self.policy.leaders());
        self.blocks.clear();
        // [CANTON-NOTE: SEMANTICS] `IssConsensusModule.scala:721-748`: a node the new ordering topology does not have does not start the epoch and
        // waits to be decommissioned; it neither proposes nor votes (U-74 S6).
        if !self.nodes.contains(&self.me) {
            self.offboarded = true;
            self.push_event(Event::OffBoarded { epoch: info.number });
            return;
        }
        self.revalidate_pending_proofs();
        self.reset_segments(now_ms);
        self.next_slot_index = 0;
        self.observed_nonzero_view_block = false;
        self.propose_not_before_ms = now_ms + self.config.consensus_empty_block_creation_timeout_ms;
        self.push_event(Event::EpochStarted {
            epoch: info.number,
            start_block: info.start_block_number,
        });
        // what the others sent for this epoch before it started here
        for signed in self.future.drain() {
            self.accept(signed, now_ms, now_micros, out);
        }
    }

    pub(super) fn maybe_propose(
        &mut self,
        now_ms: u64,
        now_micros: i64,
        out: &mut Vec<bft::SignedMessage>,
    ) {
        let Some((slots, slot_idx)) = self
            .next_proposable_slot()
            .map(|(s, idx)| (s.slots.clone(), idx))
        else {
            return;
        };
        // [CANTON-NOTE: SEMANTICS] `OriginalLeaderSegmentState.scala:67-68` and
        // `IssSegmentModule.scala:355-361`: do not wait for `EMPTY_BLOCK_CREATION_MILLIS` when
        // proofs are pending or `BlockedProgressDetector` sees this segment blocking progress.
        if now_ms < self.propose_not_before_ms
            && self.pending_proofs.is_empty()
            && !self.is_progress_blocked()
        {
            return;
        }
        let block = slots[slot_idx];
        // the commits that ordered the previous block of the segment, or the last block of the epoch before
        let commits: Vec<bft::SignedMessage> = if slot_idx > 0 {
            self.blocks
                .get(&slots[slot_idx - 1])
                .and_then(|b| b.ordered.clone())
                .unwrap_or_default()
        } else {
            self.last_epoch_last_commits.clone()
        };
        // the first block of a genesis segment is empty (its canonical commit set is), or the others refuse it
        let proofs = if self.epoch.info.number == 0 && slot_idx == 0 {
            Vec::new()
        } else {
            let take = self
                .pending_proofs
                .len()
                .min(self.params.max_batches_per_proposal);
            let drained: Vec<_> = self.pending_proofs.drain(..take).collect();
            if !drained.is_empty() {
                self.proposed_proofs.insert(block, drained.clone());
            }
            if self.pending_proofs.capacity() > 256
                && self.pending_proofs.len().saturating_mul(4) < self.pending_proofs.capacity()
            {
                self.pending_proofs
                    .shrink_to(self.pending_proofs.len().max(64));
            }
            drained
        };
        self.propose_slot_or_flush(
            super::blocked_progress::ProposalSpec {
                slots: &slots,
                slot_idx,
                proofs,
                commits,
                now_ms,
                now_micros,
            },
            out,
        );
    }
}
