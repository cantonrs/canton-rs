//! View changes of a consensus node: segments, leaders, new views and their validation.

use std::collections::{BTreeMap, BTreeSet};

use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30 as bft;

use crate::consensus::pre_prepare_message;

use super::{ConsensusNode, Event};

/// Factor multiplied by `topology.len()` for the maximum accepted future `ViewChange` view
/// (`SegmentState.ViewNumbersWindowTopologySizeFactor`, `SegmentState.scala:66-69, 970`).
pub const VIEW_NUMBERS_WINDOW_TOPOLOGY_SIZE_FACTOR: usize = 2;

impl ConsensusNode {
    pub(super) fn segment_index_of_block(&self, block: i64) -> Option<usize> {
        self.epoch
            .segments
            .iter()
            .position(|s| s.slots.contains(&block))
    }

    /// The leader of a segment in a view (`SegmentState.computeLeaderOfView`): the leader list, from the original leader on, by the view number.
    pub(super) fn leader_in_view(&self, segment: usize, view: i64) -> Option<String> {
        let leaders = &self.epoch.leaders;
        if leaders.is_empty() {
            return None;
        }
        let original = leaders
            .iter()
            .position(|l| *l == self.epoch.segments[segment].original_leader)?;
        let n = leaders.len() as i64;
        Some(leaders[((original as i64 + view.rem_euclid(n)) % n) as usize].clone())
    }

    fn view_change_window_size(&self) -> i64 {
        let factor = self.config.consensus_view_change_numbers_window_factor;
        self.nodes.len().saturating_mul(factor) as i64
    }

    fn weak(&self) -> usize {
        crate::topology::weak_quorum_size(self.nodes.len())
    }

    pub(super) fn segment_complete(&self, segment: usize) -> bool {
        self.epoch.segments[segment]
            .slots
            .iter()
            .all(|b| self.is_ordered(*b))
    }

    /// The consensus certificates a `ViewChange` carries: for every block of the segment the commit certificate if it was ordered, otherwise the prepare
    /// certificate of the highest view it was prepared in (`SegmentBlockState.consensusCertificate`).
    fn certificates_of_segment(&self, segment: usize) -> Vec<bft::ConsensusCertificate> {
        let mut certs = Vec::new();
        for block in &self.epoch.segments[segment].slots {
            let Some(state) = self.blocks.get(block) else {
                continue;
            };
            if let (Some(commits), Some(pp)) = (&state.ordered, &state.pre_prepare) {
                certs.push(bft::ConsensusCertificate {
                    certificate: Some(bft::consensus_certificate::Certificate::CommitCertificate(
                        bft::CommitCertificate {
                            pre_prepare: Some(pp.signed.clone()),
                            commits: commits.clone(),
                        },
                    )),
                });
            } else if let Some(prepared) = &state.prepare_cert {
                certs.push(bft::ConsensusCertificate {
                    certificate: Some(bft::consensus_certificate::Certificate::PrepareCertificate(
                        prepared.clone(),
                    )),
                });
            }
        }
        certs
    }

    fn view_change_metadata(&self, segment: usize) -> bft::BlockMetadata {
        bft::BlockMetadata {
            epoch_number: self.epoch.info.number,
            block_number: self.epoch.segments[segment].slots[0],
        }
    }

    pub(super) fn decode_consensus(signed: &bft::SignedMessage) -> Option<bft::ConsensusMessage> {
        crate::verify::decode_consensus(signed)
    }

    /// A node moves its segment to a new view (`startViewChangeAction`): it makes its own `ViewChange` and sends it (`sendViewChangeAction`).
    pub(super) fn start_view_change(
        &mut self,
        segment: usize,
        view: i64,
        now_ms: u64,
        out: &mut Vec<bft::SignedMessage>,
    ) {
        if self.segments[segment].view >= view {
            return;
        }
        self.push_event(Event::ViewChangeStarted {
            epoch: self.epoch.info.number,
            first_block: self.epoch.segments[segment].slots[0],
            view,
            leader: self.leader_in_view(segment, view).unwrap_or_default(),
        });
        let certs = self.certificates_of_segment(segment);
        let seg = &mut self.segments[segment];
        seg.view = view;
        seg.in_view_change = true;
        seg.strong_quorum_seen = false;
        seg.timer_deadline_ms = None;
        let already = seg
            .view_changes
            .get(&view)
            .is_some_and(|v| v.new_view.is_some() || v.view_changes.contains_key(&self.me));
        if !already {
            let message = bft::ConsensusMessage {
                block_metadata: Some(self.view_change_metadata(segment)),
                view_number: view,
                from: self.me.clone(),
                message: Some(bft::consensus_message::Message::ViewChange(
                    bft::ViewChange {
                        consensus_certs: certs,
                    },
                )),
            };
            let signed = self.sign(&message);
            self.segments[segment]
                .view_changes
                .entry(view)
                .or_default()
                .view_changes
                .insert(self.me.clone(), signed.clone());
            out.push(signed);
        }
        self.advance_view_change(segment, view, now_ms, now_ms as i64 * 1000, out);
    }

    /// What the state of a view change allows, once each (`SegmentState.advanceViewChange`): start it on a weak quorum of view changes, start the nested timer on a
    /// strong quorum, make the `NewView` when this node leads the view, and finish with a `NewView`.
    fn advance_view_change(
        &mut self,
        segment: usize,
        view: i64,
        now_ms: u64,
        now_micros: i64,
        out: &mut Vec<bft::SignedMessage>,
    ) {
        let weak = self.weak();
        let strong = self.strong();
        let (count, has_new_view) = match self.segments[segment].view_changes.get(&view) {
            Some(v) => (v.view_changes.len(), v.new_view.is_some()),
            None => return,
        };
        if self.segments[segment].view < view && (count >= weak || has_new_view) {
            self.start_view_change(segment, view, now_ms, out);
            return;
        }
        if self.segments[segment].view != view || !self.segments[segment].in_view_change {
            return;
        }
        if count >= strong && !self.segments[segment].strong_quorum_seen {
            self.segments[segment].strong_quorum_seen = true;
            // the nested timer: a view change that has its quorum must finish in time, or the next view is tried
            self.segments[segment].timer_deadline_ms = Some(now_ms + self.timeout_for_view(view));
        }
        let leads = self.leader_in_view(segment, view).as_deref() == Some(self.me.as_str());
        let made = self.segments[segment]
            .view_changes
            .get(&view)
            .is_some_and(|v| v.new_view_made);
        if leads && count >= strong && !has_new_view && !made {
            if let Some(signed) = self.make_new_view(segment, view) {
                let state = self.segments[segment].view_changes.entry(view).or_default();
                state.new_view_made = true;
                state.new_view = Some(signed.clone());
                out.push(signed);
            }
        }
        let new_view = self.segments[segment]
            .view_changes
            .get(&view)
            .and_then(|v| v.new_view.clone());
        if let Some(new_view) = new_view {
            self.complete_view_change(segment, view, &new_view, now_ms, now_micros, out);
        }
    }

    /// `ViewChange.consensusCerts` of a strong quorum, one per block: the commit certificate of the highest view if any, otherwise the prepare certificate of the
    /// highest view (`NewView.computeCertificatePerBlock`).
    fn certificate_per_block(
        view_changes: &[bft::ViewChange],
    ) -> BTreeMap<i64, bft::ConsensusCertificate> {
        let mut best: BTreeMap<i64, (bool, i64, bft::ConsensusCertificate)> = BTreeMap::new();
        for vc in view_changes {
            for cert in &vc.consensus_certs {
                let (is_commit, pre_prepare) = match &cert.certificate {
                    Some(bft::consensus_certificate::Certificate::CommitCertificate(c)) => {
                        (true, c.pre_prepare.as_ref())
                    }
                    Some(bft::consensus_certificate::Certificate::PrepareCertificate(c)) => {
                        (false, c.pre_prepare.as_ref())
                    }
                    None => continue,
                };
                let Some(pp) = pre_prepare.and_then(Self::decode_consensus) else {
                    continue;
                };
                let block = pp.block_metadata.map(|m| m.block_number).unwrap_or(-1);
                let rank = (is_commit, pp.view_number);
                let better = match best.get(&block) {
                    None => true,
                    Some((c, v, _)) => rank > (*c, *v),
                };
                if better {
                    best.insert(block, (is_commit, pp.view_number, cert.clone()));
                }
            }
        }
        best.into_iter().map(|(b, (_, _, c))| (b, c)).collect()
    }

    fn pre_prepare_of(cert: &bft::ConsensusCertificate) -> Option<bft::SignedMessage> {
        match &cert.certificate {
            Some(bft::consensus_certificate::Certificate::CommitCertificate(c)) => {
                c.pre_prepare.clone()
            }
            Some(bft::consensus_certificate::Certificate::PrepareCertificate(c)) => {
                c.pre_prepare.clone()
            }
            None => None,
        }
    }

    /// The `NewView` of the leader of a view (`constructPrePreparesForNewView`, `createNewViewMessage`): the view changes of a strong quorum (by sender), and a
    /// pre-prepare for every block of the segment: the certified one where the quorum has a certificate, otherwise an empty block of the new view.
    fn make_new_view(&mut self, segment: usize, view: i64) -> Option<bft::SignedMessage> {
        let strong = self.strong();
        let set: Vec<bft::SignedMessage> = self.segments[segment]
            .view_changes
            .get(&view)?
            .view_changes
            .values()
            .take(strong)
            .cloned()
            .collect();
        let decoded: Vec<bft::ViewChange> = set
            .iter()
            .filter_map(|m| match Self::decode_consensus(m)?.message {
                Some(bft::consensus_message::Message::ViewChange(v)) => Some(v),
                _ => None,
            })
            .collect();
        let certs = Self::certificate_per_block(&decoded);
        let epoch = self.epoch.info.number;
        let slots = self.epoch.segments[segment].slots.clone();
        let mut pre_prepares = Vec::new();
        for block in slots {
            match certs.get(&block).and_then(Self::pre_prepare_of) {
                Some(signed) => pre_prepares.push(signed),
                None => {
                    let message = pre_prepare_message(
                        epoch,
                        block,
                        view,
                        &self.me,
                        bft::OrderingBlock { proofs: vec![] },
                        bft::CanonicalCommitSet {
                            canonical_commits: vec![],
                        },
                    );
                    pre_prepares.push(self.sign(&message));
                }
            }
        }
        let message = bft::ConsensusMessage {
            block_metadata: Some(self.view_change_metadata(segment)),
            view_number: view,
            from: self.me.clone(),
            message: Some(bft::consensus_message::Message::NewView(bft::NewView {
                view_changes: set,
                pre_prepares,
            })),
        };
        Some(self.sign(&message))
    }

    /// Validates all consensus certificates embedded in a `ViewChange` message for `segment` and
    /// `view`.
    ///
    /// [CANTON-NOTE: SEMANTICS] `ViewChangeMessageValidator.scala:70-83, 182-187`: every embedded
    /// certificate must verify for the epoch, belong to `segment`, and target a distinct
    /// `block_number` (at most one consensus certificate per block in a `ViewChange`).
    fn check_view_change_certs(
        &self,
        segment: usize,
        view: i64,
        vc: &bft::ViewChange,
    ) -> Result<(), String> {
        let epoch = self.epoch.info.number;
        let slots = &self.epoch.segments[segment].slots;
        let mut seen_blocks = BTreeSet::new();
        for cert in &vc.consensus_certs {
            self.verify_certificate(cert, view)?;
            let Some(pp) = Self::pre_prepare_of(cert).and_then(|s| Self::decode_consensus(&s))
            else {
                return Err("an undecodable certificate proposal".into());
            };
            let cmeta = pp.block_metadata.unwrap_or_default();
            if cmeta.epoch_number != epoch || !slots.contains(&cmeta.block_number) {
                return Err(format!(
                    "a certificate for block {} of epoch {} outside segment",
                    cmeta.block_number, cmeta.epoch_number
                ));
            }
            if !seen_blocks.insert(cmeta.block_number) {
                return Err(format!(
                    "more than one consensus certificate for block {}",
                    cmeta.block_number
                ));
            }
        }
        Ok(())
    }

    /// A `ViewChange` or `NewView` of another node (its signature checked by the caller).
    pub(super) fn on_view_change_message(
        &mut self,
        signed: bft::SignedMessage,
        message: bft::ConsensusMessage,
        now_ms: u64,
        now_micros: i64,
        out: &mut Vec<bft::SignedMessage>,
    ) {
        let Some(meta) = message.block_metadata else {
            return;
        };
        let Some(segment) = self
            .epoch
            .segments
            .iter()
            .position(|s| s.slots.first() == Some(&meta.block_number))
        else {
            return;
        };
        let view = message.view_number;
        if view < self.segments[segment].view
            || (view == self.segments[segment].view && !self.segments[segment].in_view_change)
        {
            return;
        }
        // [CANTON-NOTE: SEMANTICS] `SegmentState.scala:522-553`: reject `ViewChange` messages
        // beyond `currentView + 2 * topology.len()`, but NEVER reject valid `NewView` messages
        // advancing past the window (since a `NewView` embeds a strong quorum).
        let window_size = self.view_change_window_size();
        if matches!(
            message.message,
            Some(bft::consensus_message::Message::ViewChange(_))
        ) && view > self.segments[segment].view.saturating_add(window_size)
        {
            self.push_event(Event::Dropped(format!(
                "a view-change message of {} for distant future view {view} (current {}, window {window_size})",
                message.from, self.segments[segment].view
            )));
            return;
        }
        match message.message {
            Some(bft::consensus_message::Message::ViewChange(ref vc)) => {
                // [CANTON-NOTE: INVARIANT] Validate every certificate embedded in a `ViewChange`
                // before storing it so a Byzantine peer cannot poison an honest leader's `make_new_view` (`RT-033`).
                if let Err(why) = self.check_view_change_certs(segment, view, vc) {
                    self.push_event(Event::Dropped(format!(
                        "a view change of {} for view {view} carries an invalid certificate: {why}",
                        message.from
                    )));
                    return;
                }
                self.segments[segment]
                    .view_changes
                    .entry(view)
                    .or_default()
                    .view_changes
                    .entry(message.from)
                    .or_insert(signed);
            }
            Some(bft::consensus_message::Message::NewView(_)) => {
                if self.leader_in_view(segment, view).as_deref() != Some(message.from.as_str()) {
                    self.push_event(Event::Dropped(format!(
                        "a new view of {} for view {view}, which it does not lead",
                        message.from
                    )));
                    return;
                }
                if let Err(why) = self.validate_new_view(segment, view, &message) {
                    self.push_event(Event::Dropped(format!(
                        "a new view that does not hold: {why}"
                    )));
                    return;
                }
                self.segments[segment]
                    .view_changes
                    .entry(view)
                    .or_default()
                    .new_view
                    .get_or_insert(signed);
            }
            _ => return,
        }
        self.advance_view_change(segment, view, now_ms, now_micros, out);
    }

    /// `ViewChangeMessageValidator.validateNewViewMessage`: the view changes are of this segment and view, from distinct nodes and enough of them, and the
    /// pre-prepares are exactly what the view changes call for. Signatures of what a `NewView` embeds are checked when the node has the keys.
    pub(super) fn validate_new_view(
        &self,
        segment: usize,
        view: i64,
        message: &bft::ConsensusMessage,
    ) -> Result<(), String> {
        let Some(bft::consensus_message::Message::NewView(nv)) = &message.message else {
            return Err("not a new view".into());
        };
        let slots = &self.epoch.segments[segment].slots;
        let first = slots[0];
        let epoch = self.epoch.info.number;
        let mut senders = BTreeSet::new();
        let mut decoded = Vec::new();
        for m in &nv.view_changes {
            self.verify_embedded(m)?;
            let Some(vc) = Self::decode_consensus(m) else {
                return Err("an undecodable view change".into());
            };
            // [CANTON-NOTE: INVARIANT] The verified signature binds `m.from`; inner `vc.from` must
            // agree with `m.from` so a single Byzantine node cannot forge a strong quorum of
            // `ViewChange` messages under other nodes' identities (`RT-033`).
            if vc.from != m.from {
                return Err(format!("a view change of {} signed as {}", vc.from, m.from));
            }
            let meta = vc.block_metadata.unwrap_or_default();
            if meta.epoch_number != epoch || meta.block_number != first || vc.view_number != view {
                return Err("a view change of another epoch, segment or view".into());
            }
            let Some(bft::consensus_message::Message::ViewChange(v)) = vc.message else {
                return Err("a new view contains a message that is not a view change".into());
            };
            if !senders.insert(vc.from.clone()) || !self.nodes.contains(&vc.from) {
                return Err("a view change from a repeated or unknown sender".into());
            }
            decoded.push(v);
        }
        if senders.len() < self.strong() {
            return Err(format!(
                "{} view changes, a strong quorum is {}",
                senders.len(),
                self.strong()
            ));
        }
        for vc in &decoded {
            self.check_view_change_certs(segment, view, vc)?;
        }
        let certs = Self::certificate_per_block(&decoded);
        if nv.pre_prepares.len() != slots.len() {
            return Err("not a pre-prepare for every block of the segment".into());
        }
        for (block, signed) in slots.iter().zip(&nv.pre_prepares) {
            self.verify_embedded(signed)?;
            let Some(pp) = Self::decode_consensus(signed) else {
                return Err("an undecodable pre-prepare".into());
            };
            if pp.from != signed.from {
                return Err(format!(
                    "the pre-prepare for block {block} is from {} but signed as {}",
                    pp.from, signed.from
                ));
            }
            let pmeta = pp.block_metadata.unwrap_or_default();
            if pmeta.epoch_number != epoch || pmeta.block_number != *block {
                return Err("pre-prepares out of order".into());
            }
            match certs.get(block).and_then(Self::pre_prepare_of) {
                Some(expected) => {
                    if expected.message != signed.message || expected.from != signed.from {
                        return Err(format!(
                            "the pre-prepare for block {block} is not the certified one"
                        ));
                    }
                }
                None => {
                    let empty = matches!(&pp.message, Some(bft::consensus_message::Message::PrePrepare(p))
                        if p.block.as_ref().is_some_and(|b| b.proofs.is_empty())
                            && p.bft_time_canonical_commit_set.as_ref().is_some_and(|c| c.canonical_commits.is_empty()));
                    if pp.view_number != view || pp.from != message.from || !empty {
                        return Err(format!("the pre-prepare for block {block} should be an empty block of view {view}"));
                    }
                }
            }
        }
        Ok(())
    }

    fn verify_embedded(&self, signed: &bft::SignedMessage) -> Result<(), String> {
        crate::verify::verify_embedded(&self.keys, signed)
    }

    /// [`crate::verify::verify_certificate`] against this epoch's topology, for a view change to `current_view`.
    pub(super) fn verify_certificate(
        &self,
        cert: &bft::ConsensusCertificate,
        current_view: i64,
    ) -> Result<(), String> {
        crate::verify::verify_certificate(
            cert,
            &crate::verify::Membership::of(&self.nodes),
            &self.keys,
            Some(current_view),
        )
    }

    /// The view change finished with a `NewView` (`SegmentState.completeViewChange`): blocks the new view's certificates have completed are ordered, the others
    /// start over in the new view with the pre-prepare the new view carries.
    ///
    /// [CANTON-NOTE: SEMANTICS] Canton 3.7.2 `SegmentState.completeViewChange`
    /// (`SegmentState.scala:887-955`) and `IssSegmentModule` (`IssSegmentModule.scala:819-860`):
    /// `SegmentState` is bound to a single epoch and emits `ViewChangeCompleted` for that epoch
    /// (`completeViewChangeResult ++ completedBlockResults ++ postViewChangeResults ++ futureMessageQueueResults`,
    /// `SegmentState.scala:946-954`) before `CompletedBlock` results advance the epoch in
    /// `IssConsensusModule.setNewEpochState` (`IssConsensusModule.scala:750-795`). Because
    /// `ConsensusNode` advances `self.epoch` synchronously inside `order_with_commit_certificate`
    /// (and `advance`), we update the segment's view-change state and emit `ViewChangeCompleted`
    /// with the captured `epoch` before ordering blocks, and return immediately whenever
    /// `self.epoch.info.number != epoch` so no stale `segment` index or old-epoch `slots` leak
    /// into the newly started epoch.
    fn drain_votes_for_view(seg: &mut super::SegmentView, view: i64) -> Vec<bft::SignedMessage> {
        let mut votes = Vec::new();
        let mut keep_rehydrated = std::collections::VecDeque::new();
        while let Some(signed) = seg.rehydrated_future.pop_front() {
            let Some(msg) = Self::decode_consensus(&signed) else {
                continue;
            };
            if msg.view_number == view {
                if matches!(
                    msg.message,
                    Some(
                        bft::consensus_message::Message::Prepare(_)
                            | bft::consensus_message::Message::Commit(_)
                    )
                ) {
                    votes.push(signed);
                }
            } else if msg.view_number > view {
                keep_rehydrated.push_back(signed);
            }
        }
        seg.rehydrated_future = keep_rehydrated;

        for signed in seg.future.drain() {
            let Some(msg) = Self::decode_consensus(&signed) else {
                continue;
            };
            if msg.view_number == view {
                if matches!(
                    msg.message,
                    Some(
                        bft::consensus_message::Message::Prepare(_)
                            | bft::consensus_message::Message::Commit(_)
                    )
                ) {
                    votes.push(signed);
                }
            } else if msg.view_number > view {
                let from = signed.from.clone();
                let _ = seg.future.enqueue(&from, signed);
            }
        }
        votes
    }

    fn complete_view_change(
        &mut self,
        segment: usize,
        view: i64,
        new_view: &bft::SignedMessage,
        now_ms: u64,
        now_micros: i64,
        out: &mut Vec<bft::SignedMessage>,
    ) {
        let Some(message) = Self::decode_consensus(new_view) else {
            return;
        };
        let Some(bft::consensus_message::Message::NewView(nv)) = message.message else {
            return;
        };
        let decoded: Vec<bft::ViewChange> = nv
            .view_changes
            .iter()
            .filter_map(|m| match Self::decode_consensus(m)?.message {
                Some(bft::consensus_message::Message::ViewChange(v)) => Some(v),
                _ => None,
            })
            .collect();
        let certs = Self::certificate_per_block(&decoded);
        let epoch = self.epoch.info.number;
        let slots = self.epoch.segments[segment].slots.clone();
        let timeout = self.timeout_for_view(view);
        let already_complete = self.segment_complete(segment);
        let seg = &mut self.segments[segment];
        seg.in_view_change = false;
        seg.strong_quorum_seen = false;
        seg.timer_deadline_ms = if already_complete {
            None
        } else {
            Some(now_ms + timeout)
        };
        seg.view_changes.retain(|v, _| *v >= view);
        self.push_event(Event::ViewChangeCompleted {
            epoch,
            first_block: slots[0],
            view,
        });
        let vote_micros = if now_micros > 0 {
            now_micros
        } else {
            now_ms as i64 * 1000
        };
        // a block that is complete stays; the others begin the new view
        for block in &slots {
            if self.is_ordered(*block) {
                continue;
            }
            if let Some(bft::consensus_certificate::Certificate::CommitCertificate(c)) =
                certs.get(block).and_then(|c| c.certificate.clone())
            {
                self.order_with_commit_certificate(*block, c, now_ms, vote_micros, out);
                if self.epoch.info.number != epoch {
                    return;
                }
                continue;
            }
            let state = self.blocks.entry(*block).or_default();
            state.view = view;
            state.pre_prepare = None;
            state.prepares.clear();
            state.commits.clear();
            state.commit_sent = false;
            state.missing_pre_prepare_requested = false;
        }
        // [CANTON-NOTE: SEMANTICS] `SegmentState.scala:915-944`: replay queued `Prepare`/`Commit`
        // votes (discarding queued `PrePrepare`s) BEFORE installing the `NewView`'s `PrePrepare`s so
        // rehydrated local votes suppress duplicate signing and queued quorum votes advance immediately.
        let queued_votes = Self::drain_votes_for_view(&mut self.segments[segment], view);
        for message in queued_votes {
            self.accept(message, now_ms, vote_micros, out);
            if self.epoch.info.number != epoch {
                return;
            }
        }
        // the proposals the new view carries, as pre-prepares of the blocks that are not complete
        for (block, signed) in slots.iter().zip(&nv.pre_prepares) {
            if self.is_ordered(*block) {
                continue;
            }
            if let Some(bft::consensus_message::Message::PrePrepare(pp)) =
                Self::decode_consensus(signed).and_then(|c| c.message)
            {
                self.take_pre_prepare(*block, signed.clone(), pp);
            }
        }
        for block in &slots {
            self.advance(*block, now_ms, vote_micros, out);
            if self.epoch.info.number != epoch {
                return;
            }
        }
    }
}
