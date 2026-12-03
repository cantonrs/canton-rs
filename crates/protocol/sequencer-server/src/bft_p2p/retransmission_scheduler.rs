//! Retransmission scheduling, round-robin peer selection, and L3 missing-`PrePrepare` request
//! builder (`RetransmissionsManager.scala`, `IssSegmentModule.scala`).

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30 as bft;
use prost::Message as _;
use rand::seq::SliceRandom as _;

use super::{lock_critical, lock_or_recover, BftOrderingMessage, Consensus, SignedMessage};

/// Normal periodic retransmission status interval (`RetransmissionsManager.RetransmissionRequestPeriod`).
pub const RETRANSMISSION_REQUEST_PERIOD: Duration = Duration::from_secs(3);

/// Fast periodic retransmission status interval after this node's own segment completes while the
/// epoch is still in progress (`RetransmissionsManager.EndOfEpochRetransmissionRequestPeriod`).
pub const END_OF_EPOCH_RETRANSMISSION_REQUEST_PERIOD: Duration = Duration::from_millis(500);

/// Maximum number of peers asked in parallel when requesting a missing `PrePrepare`
/// (`IssSegmentModule.scala:794`).
pub const MAX_MISSING_PRE_PREPARE_PEERS: usize = 2;

/// Per-node round-robin peer selector (`RetransmissionsManager.NodeRoundRobin`).
///
/// [CANTON-NOTE: SEMANTICS] `RetransmissionsManager.scala:492-505`: every node starts from its
/// own index in `sorted_nodes`, incrementing `round_robin_count` and wrapping `0 -> 1` so self is
/// skipped. Because each node begins at a different offset, status requests spread evenly across
/// peers rather than synchronizing on one peer.
#[derive(Debug, Default)]
pub struct NodeRoundRobin {
    round_robin_count: usize,
}

impl NodeRoundRobin {
    pub fn new() -> Self {
        Self {
            round_robin_count: 0,
        }
    }

    pub fn next_node(&mut self, me: &str, sorted_nodes: &[String]) -> Option<String> {
        let n = sorted_nodes.len();
        if n == 0 {
            return None;
        }
        if let Some(my_index) = sorted_nodes.iter().position(|node| node == me) {
            if n <= 1 || sorted_nodes.iter().all(|node| node == me) {
                return None;
            }
            self.round_robin_count = self.round_robin_count.wrapping_add(1);
            if self.round_robin_count.is_multiple_of(n) {
                self.round_robin_count = 1;
            }
            let current_index = (my_index + self.round_robin_count) % n;
            Some(sorted_nodes[current_index].clone())
        } else {
            let idx = self.round_robin_count % n;
            self.round_robin_count = self.round_robin_count.wrapping_add(1);
            Some(sorted_nodes[idx].clone())
        }
    }
}

/// Cadence and peer-selection state machine for periodic `EpochStatus` retransmission requests
/// (`RetransmissionsManager.scala:118-167, 310-314, 381-401`).
#[derive(Debug, Default)]
pub struct RetransmissionScheduler {
    round_robin: NodeRoundRobin,
    end_of_epoch: bool,
    next_due: Option<Instant>,
}

impl RetransmissionScheduler {
    pub fn new() -> Self {
        Self {
            round_robin: NodeRoundRobin::new(),
            end_of_epoch: false,
            next_due: None,
        }
    }

    pub fn is_end_of_epoch(&self) -> bool {
        self.end_of_epoch
    }

    pub fn current_period(&self) -> Duration {
        if self.end_of_epoch {
            END_OF_EPOCH_RETRANSMISSION_REQUEST_PERIOD
        } else {
            RETRANSMISSION_REQUEST_PERIOD
        }
    }

    /// Resets end-of-epoch fast polling and marks a status request immediately due
    /// (`RetransmissionsManager.startEpoch`, `!initInProgress`).
    pub fn on_epoch_started(&mut self, now: Instant) {
        self.end_of_epoch = false;
        self.next_due = Some(now);
    }

    /// Switches from `3s` to `500ms` polling once this node's own segment completes
    /// (`RetransmissionsManager.segmentEnded`).
    pub fn on_segment_complete(&mut self, now: Instant) {
        if self.end_of_epoch {
            return;
        }
        self.end_of_epoch = true;
        if !self.next_due.is_some_and(|due| due <= now) {
            self.next_due = Some(now + END_OF_EPOCH_RETRANSMISSION_REQUEST_PERIOD);
        }
    }

    /// Returns the next round-robin peer if a periodic status request is due at `now`, advancing
    /// `next_due` by the active cadence (`3s` normal, `500ms` end-of-epoch).
    pub fn poll_due_peer(
        &mut self,
        now: Instant,
        me: &str,
        sorted_nodes: &[String],
    ) -> Option<String> {
        if self.next_due.is_some_and(|due| now < due) {
            return None;
        }
        self.next_due = Some(now + self.current_period());
        self.round_robin.next_node(me, sorted_nodes)
    }

    /// Advances round-robin peer selection without altering the periodic timer (used by unstarted
    /// nodes replying to peer status announcements).
    pub fn next_peer(&mut self, me: &str, sorted_nodes: &[String]) -> Option<String> {
        self.round_robin.next_node(me, sorted_nodes)
    }
}

/// Builds the official L3 missing-`PrePrepare` status (`IssSegmentModule.prePrepareRetransmissionMessage`):
/// every segment except the one containing `block_number` is `Complete`, and inside the target segment
/// every slot except `block_number` is `Complete`, while `block_number` has `pre_prepared = false` and
/// all `prepares_present`/`commits_present` flags set to `true` so peers retransmit only the `PrePrepare`.
///
/// [CANTON-NOTE: SEMANTICS] `IssSegmentModule.scala:961-986`.
pub fn build_missing_pre_prepare_status(
    epoch_number: i64,
    epoch: &canton_bft_orderer::epoch::Epoch,
    num_nodes: usize,
    block_number: i64,
) -> Option<bft::EpochStatus> {
    if epoch.segments.is_empty()
        || !epoch
            .segments
            .iter()
            .any(|segment| segment.slots.contains(&block_number))
    {
        return None;
    }
    let segments = epoch
        .segments
        .iter()
        .map(|segment| {
            if segment.slots.contains(&block_number) {
                let block_statuses = segment
                    .slots
                    .iter()
                    .map(|&slot| {
                        let status = if slot == block_number {
                            bft::block_status::Status::InProgress(bft::BlockInProgress {
                                pre_prepared: false,
                                prepares_present: vec![true; num_nodes],
                                commits_present: vec![true; num_nodes],
                            })
                        } else {
                            bft::block_status::Status::Complete(())
                        };
                        bft::BlockStatus {
                            status: Some(status),
                        }
                    })
                    .collect();
                bft::SegmentStatus {
                    status: Some(bft::segment_status::Status::InProgress(
                        bft::SegmentInProgress {
                            view_number: 0,
                            block_statuses,
                        },
                    )),
                }
            } else {
                bft::SegmentStatus {
                    status: Some(bft::segment_status::Status::Complete(())),
                }
            }
        })
        .collect();
    Some(bft::EpochStatus {
        epoch_number,
        segments,
    })
}

impl Consensus {
    fn sign_retransmission_request(&self, status: &bft::EpochStatus) -> Option<SignedMessage> {
        let evidence = canton_bft_orderer::wire::wrap_versioned(30, &status.encode_to_vec());
        let signature = canton_bft_orderer::wire::sign_message(
            canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedRetransmissionMessage,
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

    fn send_retransmission_request_to(&self, request: SignedMessage, target: &str) -> bool {
        use bft::{
            bft_ordering_message_body::Message, retransmission_message, BftOrderingMessageBody,
            RetransmissionMessage,
        };
        let sender = {
            let mut peers = lock_or_recover(&self.peer_senders, "peer_senders");
            peers.retain(|_, s| !s.is_closed());
            peers.get(target).cloned()
        };
        let Some(sender) = sender else {
            return false;
        };
        sender
            .try_send(BftOrderingMessage {
                trace_context: String::new(),
                body: Some(BftOrderingMessageBody {
                    message: Some(Message::RetransmissionMessage(RetransmissionMessage {
                        message: Some(retransmission_message::Message::RetransmissionRequest(
                            request,
                        )),
                    })),
                }),
                sent_by: self.member.clone(),
                sent_at: None,
            })
            .is_ok()
    }

    /// Sends a single `RetransmissionRequest` to the next round-robin peer when `peer_nodes` has
    /// at least one peer (`RetransmissionsManager.sendStatus`, `RetransmissionsManager.scala:381-401`).
    pub(super) fn send_status_to_peer(
        &self,
        status: bft::EpochStatus,
        sorted_nodes: &[String],
        fallback_peer: Option<&str>,
    ) {
        let target = {
            let mut sched =
                lock_or_recover(&self.retransmission_scheduler, "retransmission_scheduler");
            sched.next_peer(&self.member, sorted_nodes).or_else(|| {
                fallback_peer
                    .filter(|p| *p != self.member)
                    .map(str::to_string)
            })
        };
        let Some(target) = target else {
            return;
        };
        let epoch_number = status.epoch_number;
        let Some(request) = self.sign_retransmission_request(&status) else {
            return;
        };
        crate::diag::diag_eprintln!(
            "CONSENSUS asks {target} for what it has of epoch {epoch_number}"
        );
        let _ = self.send_retransmission_request_to(request, &target);
    }

    /// Updates retransmission cadence from consensus events (`EpochStarted` -> immediate due & reset
    /// to `3s`; `my_segment_complete` -> `500ms` end-of-epoch polling).
    pub(super) fn sync_retransmission_cadence(
        &self,
        epoch_started: bool,
        has_block_ordered: bool,
        now: Instant,
    ) -> Result<(), String> {
        if !epoch_started && !has_block_ordered {
            return Ok(());
        }
        if self.lock_catchup()?.is_some() {
            return Ok(());
        }
        let (active, my_segment_complete) = {
            let guard = lock_critical(&self.node, "node")?;
            match guard.as_ref() {
                Some(node) if !node.is_offboarded() => (true, node.my_segment_complete()),
                _ => (false, false),
            }
        };
        if !active {
            return Ok(());
        }
        let mut sched = lock_or_recover(&self.retransmission_scheduler, "retransmission_scheduler");
        if epoch_started {
            sched.on_epoch_started(now);
        }
        if has_block_ordered && my_segment_complete {
            sched.on_segment_complete(now);
        }
        Ok(())
    }

    /// Sends a periodic `EpochStatus` retransmission request if due under the active cadence (`3s`
    /// normal, `500ms` end-of-epoch, immediate on epoch start) to a single round-robin peer.
    pub(super) fn maybe_send_periodic_status(&self, now: Instant) -> Result<(), String> {
        let (my_segment_complete, sorted_nodes) = {
            let guard = lock_critical(&self.node, "node")?;
            let Some(node) = guard.as_ref() else {
                return Ok(());
            };
            if node.is_offboarded() {
                return Ok(());
            }
            (node.my_segment_complete(), node.peer_nodes().to_vec())
        };
        let target = {
            let mut sched =
                lock_or_recover(&self.retransmission_scheduler, "retransmission_scheduler");
            if my_segment_complete {
                sched.on_segment_complete(now);
            }
            sched.poll_due_peer(now, &self.member, &sorted_nodes)
        };
        let Some(target) = target else {
            return Ok(());
        };
        let status = {
            let guard = lock_critical(&self.node, "node")?;
            match guard.as_ref() {
                Some(node) if !node.is_offboarded() => node.epoch_status(),
                _ => return Ok(()),
            }
        };
        let epoch_number = status.epoch_number;
        let Some(request) = self.sign_retransmission_request(&status) else {
            return Ok(());
        };
        crate::diag::diag_eprintln!(
            "CONSENSUS asks {target} for what it has of epoch {epoch_number}"
        );
        let _ = self.send_retransmission_request_to(request, &target);
        Ok(())
    }

    /// Handles `Event::RequestMissingPrePrepare` by building the official missing-`PrePrepare`
    /// `EpochStatus`, signing it once, and sending `RetransmissionRequest` to up to 2 shuffled
    /// distinct peers from `nodes_with_pre_prepare` (`IssSegmentModule.scala:779-817, 959-986`).
    pub(super) fn send_missing_pre_prepare_request(
        &self,
        epoch: i64,
        block: i64,
        nodes_with_pre_prepare: &[String],
    ) -> Result<(), String> {
        let status = {
            let guard = lock_critical(&self.node, "node")?;
            let Some(node) = guard.as_ref() else {
                return Ok(());
            };
            if node.is_offboarded() || node.epoch_number() != epoch {
                return Ok(());
            }
            build_missing_pre_prepare_status(epoch, node.epoch(), node.peer_nodes().len(), block)
        };
        let Some(status) = status else {
            return Ok(());
        };
        let mut candidates: Vec<String> = nodes_with_pre_prepare
            .iter()
            .filter(|peer| *peer != &self.member)
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if candidates.is_empty() {
            return Ok(());
        }
        candidates.shuffle(&mut rand::thread_rng());
        candidates.truncate(MAX_MISSING_PRE_PREPARE_PEERS);
        let Some(request) = self.sign_retransmission_request(&status) else {
            return Ok(());
        };
        crate::diag::diag_eprintln!(
            "CONSENSUS requesting missing pre-prepare for block {block} of epoch {epoch} from {:?}",
            candidates
        );
        for peer in &candidates {
            let _ = self.send_retransmission_request_to(request.clone(), peer);
        }
        Ok(())
    }

    /// Returns whether the retransmission scheduler is currently in `500ms` end-of-epoch mode.
    pub fn is_end_of_epoch_retransmission(&self) -> bool {
        lock_or_recover(&self.retransmission_scheduler, "retransmission_scheduler")
            .is_end_of_epoch()
    }
}
