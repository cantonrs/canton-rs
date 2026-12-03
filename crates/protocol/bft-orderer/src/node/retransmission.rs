//! The answering side of retransmissions: what a peer's status (`EpochStatus`) says it lacks — commit certificates of blocks this node ordered, and
//! for blocks still in progress the proposal, prepares and commits it misses, or the view change messages and new view of a segment changing view
//! (`RetransmissionsManager`, `SegmentState.messagesToRetransmit`, `PbftBlockState.messagesToRetransmit`,
//! `PbftViewChangeState.viewChangeMessagesToRetransmit`, `PreviousEpochsRetransmissionsTracker`).
//!
//! [CANTON-NOTE: SEMANTICS] U-74 L1: this node used to answer with certificates only. A peer that lost a proposal or votes of a block in progress then
//! could not complete it, and a segment whose view change messages were lost had neither a timer nor a resend (U-72, U-73).

use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30 as bft;

use super::{BlockState, ConsensusNode, ViewChangeState};

/// What goes back to a peer: consensus messages it lacks, and commit certificates of blocks it has not completed (`RetransmissionResult`).
#[derive(Debug, Default)]
pub struct Retransmission {
    pub messages: Vec<bft::SignedMessage>,
    pub certificates: Vec<bft::CommitCertificate>,
}

/// A peer's view of one segment: its view, for each slot whether the block is complete (`None`) or what it has of it, and in a view change which
/// nodes' view change messages it has.
struct RemoteSegment {
    view: i64,
    blocks: Vec<Option<bft::BlockInProgress>>,
    view_changes_present: Option<Vec<bool>>,
}

fn remote_segment(status: &bft::SegmentStatus, nodes: usize) -> Option<RemoteSegment> {
    use bft::{block_status, segment_status};
    match &status.status {
        Some(segment_status::Status::InProgress(p)) => Some(RemoteSegment {
            view: p.view_number,
            blocks: p
                .block_statuses
                .iter()
                .map(|b| match &b.status {
                    Some(block_status::Status::InProgress(ip)) => Some(ip.clone()),
                    _ => None,
                })
                .collect(),
            view_changes_present: None,
        }),
        // `SegmentState.addMessages`: a block not complete in a view change counts as pre-prepared with no votes
        Some(segment_status::Status::InViewChange(v)) => Some(RemoteSegment {
            view: v.view_number,
            blocks: v
                .are_blocks_complete
                .iter()
                .map(|complete| {
                    (!complete).then(|| bft::BlockInProgress {
                        pre_prepared: true,
                        prepares_present: vec![false; nodes],
                        commits_present: vec![false; nodes],
                    })
                })
                .collect(),
            view_changes_present: Some(v.view_change_messages_present.clone()),
        }),
        Some(segment_status::Status::Complete(_)) | None => None,
    }
}

/// For each segment of `status` (by its position), whether each of its blocks (by slot) is complete; `None` for a segment that is complete.
fn completeness(status: &bft::EpochStatus) -> Vec<Option<Vec<bool>>> {
    use bft::{block_status, segment_status};
    status
        .segments
        .iter()
        .map(|segment| match &segment.status {
            Some(segment_status::Status::InProgress(p)) => Some(
                p.block_statuses
                    .iter()
                    .map(|b| matches!(b.status, Some(block_status::Status::Complete(_))))
                    .collect(),
            ),
            Some(segment_status::Status::InViewChange(v)) => Some(v.are_blocks_complete.clone()),
            Some(segment_status::Status::Complete(_)) | None => None,
        })
        .collect()
}

/// The certificates of `certificates` (all the blocks of a completed past epoch, in block order) whose blocks `status` reports as not complete
/// (`PreviousEpochsRetransmissionsTracker.processRetransmissionsRequest`): the `k`-th block of the epoch is slot `k / n` of segment `k % n`, `n`
/// being the number of segments of the status.
pub fn past_certificates_missing_from(
    status: &bft::EpochStatus,
    certificates: &[bft::CommitCertificate],
) -> Vec<bft::CommitCertificate> {
    let complete = completeness(status);
    let segments = complete.len();
    if segments == 0 {
        return Vec::new();
    }
    certificates
        .iter()
        .enumerate()
        .filter(|(index, _)| {
            let Some(Some(blocks)) = complete.get(index % segments) else {
                return false;
            };
            !blocks.get(index / segments).copied().unwrap_or(true)
        })
        .map(|(_, cert)| cert.clone())
        .collect()
}

impl ConsensusNode {
    /// What a peer whose `status` is of this node's epoch lacks (`SegmentState.messagesToRetransmit`, segment by segment).
    pub fn retransmission_for(&self, status: &bft::EpochStatus) -> Retransmission {
        let mut out = Retransmission::default();
        if status.epoch_number != self.epoch.info.number {
            return out;
        }
        for (index, segment) in self.epoch.segments.iter().enumerate() {
            let Some(remote) = status
                .segments
                .get(index)
                .and_then(|s| remote_segment(s, self.nodes.len()))
            else {
                continue;
            };
            let Some(local) = self.segments.get(index) else {
                continue;
            };
            // the peer is in a later view: only what is certain, the certificates
            if remote.view > local.view {
                self.add_block_messages(&segment.slots, &remote.blocks, false, &mut out);
                continue;
            }
            if local.in_view_change {
                // help the peer through the view change; certificates come with the new view
                if remote.view < local.view {
                    let known_new_view = local
                        .view_changes
                        .range(remote.view..)
                        .rev()
                        .find_map(|(view, state)| state.new_view.clone().map(|nv| (*view, nv)));
                    match known_new_view {
                        Some((new_view, message)) => {
                            out.messages.push(message);
                            for view in (new_view + 1)..=local.view {
                                if let Some(state) = local.view_changes.get(&view) {
                                    out.messages
                                        .extend(self.view_changes_to_retransmit(state, &[]));
                                }
                            }
                        }
                        None => {
                            for view in remote.view..=local.view {
                                let present: &[bool] = match &remote.view_changes_present {
                                    Some(present) if view == remote.view => present,
                                    _ => &[],
                                };
                                if let Some(state) = local.view_changes.get(&view) {
                                    out.messages
                                        .extend(self.view_changes_to_retransmit(state, present));
                                }
                            }
                        }
                    }
                } else if let Some(present) = &remote.view_changes_present {
                    if let Some(state) = local.view_changes.get(&local.view) {
                        out.messages
                            .extend(self.view_changes_to_retransmit(state, present));
                    }
                }
                continue;
            }
            // the peer is behind (an earlier view, or a view change this node completed): the new view first
            let same_view_in_progress =
                remote.view == local.view && remote.view_changes_present.is_none();
            if !same_view_in_progress {
                if let Some(new_view) = local
                    .view_changes
                    .get(&local.view)
                    .and_then(|s| s.new_view.clone())
                {
                    out.messages.push(new_view);
                }
            }
            self.add_block_messages(&segment.slots, &remote.blocks, true, &mut out);
        }
        out
    }

    /// The commit certificates of the blocks of this node's epoch that it has ordered and that a peer's `status` reports as not complete.
    pub fn certificates_missing_from(
        &self,
        status: &bft::EpochStatus,
    ) -> Vec<bft::CommitCertificate> {
        self.retransmission_for(status).certificates
    }

    /// `SegmentState.addMessages`: for each slot the peer has not completed, the certificate if this node ordered the block, otherwise (with
    /// `include_messages`) the messages of the block it lacks.
    fn add_block_messages(
        &self,
        slots: &[i64],
        remote_blocks: &[Option<bft::BlockInProgress>],
        include_messages: bool,
        out: &mut Retransmission,
    ) {
        for (slot, block) in slots.iter().enumerate() {
            let Some(Some(remote)) = remote_blocks.get(slot) else {
                continue;
            };
            let Some(state) = self.blocks.get(block) else {
                continue;
            };
            if let (Some(pp), Some(commits)) = (&state.pre_prepare, &state.ordered) {
                out.certificates.push(bft::CommitCertificate {
                    pre_prepare: Some(pp.signed.clone()),
                    commits: commits.clone(),
                });
            } else if include_messages {
                out.messages
                    .extend(self.block_messages_to_retransmit(state, remote));
            }
        }
    }

    /// `PbftBlockState.messagesToRetransmit`: the proposal if the peer lacks it (only in the first view: later ones come with the new view), then the
    /// prepares and commits it lacks, at most as many as complete its strong quorum. This node's own prepare goes only once it has the proposal, its
    /// own commit only once it committed (the same order it sent them in, after storing what they rest on).
    pub(super) fn block_messages_to_retransmit(
        &self,
        state: &BlockState,
        remote: &bft::BlockInProgress,
    ) -> Vec<bft::SignedMessage> {
        let strong = self.strong();
        let mut out = Vec::new();
        if !remote.pre_prepared && state.view == 0 {
            if let Some(pp) = &state.pre_prepare {
                out.push(pp.signed.clone());
            }
        }
        let missing =
            |present: &[bool], mine_ok: bool, get: &dyn Fn(&str) -> Option<bft::SignedMessage>| {
                let have = present.iter().filter(|p| **p).count();
                self.nodes
                    .iter()
                    .zip(present)
                    .filter(|(_, has)| !**has)
                    .filter_map(|(node, _)| {
                        if *node == self.me && !mine_ok {
                            None
                        } else {
                            get(node)
                        }
                    })
                    .take(strong.saturating_sub(have))
                    .collect::<Vec<_>>()
            };
        out.extend(missing(
            &remote.prepares_present,
            state.pre_prepare.is_some(),
            &|node| state.prepares.get(node).map(|(_, m)| m.clone()),
        ));
        out.extend(missing(
            &remote.commits_present,
            state.commit_sent,
            &|node| state.commits.get(node).map(|(_, _, m)| m.clone()),
        ));
        out
    }

    /// `PbftViewChangeState.viewChangeMessagesToRetransmit`: the view change messages the peer lacks (all of them if it reported none), this node's
    /// own first, at most as many as complete its strong quorum.
    fn view_changes_to_retransmit(
        &self,
        state: &ViewChangeState,
        present: &[bool],
    ) -> Vec<bft::SignedMessage> {
        let lacking: Vec<bft::SignedMessage> = if present.is_empty() {
            state.view_changes.values().cloned().collect()
        } else {
            self.nodes
                .iter()
                .zip(present)
                .filter(|(_, has)| !**has)
                .filter_map(|(node, _)| state.view_changes.get(node).cloned())
                .collect()
        };
        let (mine, others): (Vec<_>, Vec<_>) = lacking.into_iter().partition(|m| m.from == self.me);
        let have = present.iter().filter(|p| **p).count();
        mine.into_iter()
            .chain(others)
            .take(self.strong().saturating_sub(have))
            .collect()
    }
}
