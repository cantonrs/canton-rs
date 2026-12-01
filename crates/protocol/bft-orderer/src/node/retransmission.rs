//! The answering side of retransmissions (U-71): the commit certificates of the blocks a peer's status reports as not complete
//! (`RetransmissionsManager`, `EpochState.processRetransmissionsRequest`, `PreviousEpochsRetransmissionsTracker`).
//!
//! [CANTON-NOTE: LIMITATION] The official node also re-sends the proposals, prepares and commits of blocks still in progress (and view change
//! messages) so a peer can vote on them; this node answers with certificates of ordered blocks only. A peer that lacks the messages of a block in
//! progress gets them from the live traffic or, once the block is ordered, as a certificate.

use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30 as bft;

use super::ConsensusNode;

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
    /// The commit certificates of the blocks of this node's epoch that it has ordered and that a peer's `status` (of the same epoch) reports as not
    /// complete, in block order (`EpochState.processRetransmissionsRequest`, the certificate part).
    pub fn certificates_missing_from(
        &self,
        status: &bft::EpochStatus,
    ) -> Vec<bft::CommitCertificate> {
        if status.epoch_number != self.epoch.info.number {
            return Vec::new();
        }
        let complete = completeness(status);
        let mut out: Vec<(i64, bft::CommitCertificate)> = Vec::new();
        for (index, segment) in self.epoch.segments.iter().enumerate() {
            let Some(Some(blocks)) = complete.get(index) else {
                continue;
            };
            for (slot, block) in segment.slots.iter().enumerate() {
                if blocks.get(slot).copied().unwrap_or(true) {
                    continue;
                }
                let Some(state) = self.blocks.get(block) else {
                    continue;
                };
                if let (Some(pp), Some(commits)) = (&state.pre_prepare, &state.ordered) {
                    out.push((
                        *block,
                        bft::CommitCertificate {
                            pre_prepare: Some(pp.signed.clone()),
                            commits: commits.clone(),
                        },
                    ));
                }
            }
        }
        out.sort_by_key(|(block, _)| *block);
        out.into_iter().map(|(_, cert)| cert).collect()
    }
}
