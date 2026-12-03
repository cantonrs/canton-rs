//! Atomic BFT orderer metrics, non-compliance tracking, health degradation state,
//! oversized P2P message checks, and per-workflow outbound peer filtering (`BftOrderingMetrics.scala`,
//! `BftBlockOrderer.scala:364, 762-778`, `P2PNetworkOutModule.scala:233-310, 353-501`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
    bft_ordering_message_body::Message as BodyMessage, BftOrderingMessage,
};
use prost::Message as _;
use rand::seq::SliceRandom;

use super::lock_or_recover;

/// Violation types matching `BftOrderingMetrics.security.noncompliant.labels.violationType.values`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NonComplianceType {
    ConsensusInvalidMessage,
    ConsensusRoleEquivocation,
    ConsensusDataEquivocation,
    AvailabilityInvalidMessage,
    RetransmissionResponseInvalidMessage,
    StateTransferInvalidMessage,
    WrongGrpcMessageSentByBftNodeId,
}

/// Snapshot of BFT orderer health (`BftBlockOrderer.health`, `BftBlockOrderer.scala:762-778`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BftHealthStatus {
    pub healthy: bool,
    pub reason: Option<String>,
}

/// Atomic health flag tripped on persistent storage faults or critical invariant failures.
#[derive(Debug)]
pub struct BftHealth {
    healthy: AtomicBool,
    reason: Mutex<Option<String>>,
}

impl Default for BftHealth {
    fn default() -> Self {
        Self {
            healthy: AtomicBool::new(true),
            reason: Mutex::new(None),
        }
    }
}

impl BftHealth {
    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }

    pub fn trip(&self, reason: impl Into<String>) {
        let msg = reason.into();
        let mut guard = lock_or_recover(&self.reason, "bft_health_reason");
        if guard.is_none() {
            *guard = Some(msg);
        }
        self.healthy.store(false, Ordering::Release);
    }

    pub fn status(&self) -> BftHealthStatus {
        let healthy = self.is_healthy();
        let reason = if healthy {
            None
        } else {
            lock_or_recover(&self.reason, "bft_health_reason").clone()
        };
        BftHealthStatus { healthy, reason }
    }
}

/// Point-in-time snapshot of all atomic BFT metrics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BftMetricsSnapshot {
    pub noncompliant_total: u64,
    pub noncompliant_consensus_invalid: u64,
    pub noncompliant_consensus_role_equivocation: u64,
    pub noncompliant_consensus_data_equivocation: u64,
    pub noncompliant_availability_invalid: u64,
    pub noncompliant_retransmission_invalid: u64,
    pub noncompliant_state_transfer_invalid: u64,
    pub noncompliant_wrong_sent_by: u64,
    pub epochs_started: u64,
    pub blocks_ordered: u64,
    pub blocks_ordered_empty: u64,
    pub blocks_output: u64,
    pub consensus_votes_sent: u64,
    pub consensus_votes_received: u64,
    pub view_changes_started: u64,
    pub view_changes_completed: u64,
    pub retransmission_requests_in: u64,
    pub retransmission_requests_out: u64,
    pub retransmission_rate_limited: u64,
    pub retransmission_responses_sent: u64,
    pub retransmission_certs_sent: u64,
    pub state_transfer_requests_in: u64,
    pub state_transfer_requests_out: u64,
    pub state_transfer_epochs_completed: u64,
    pub batches_disseminated: u64,
    pub disseminating_pruned: u64,
    pub oversized_messages_sent: u64,
    pub p2p_sends_dropped: u64,
    pub output_backpressure_active: bool,
    pub output_backpressure_events: u64,
    pub output_buffered_blocks: u64,
    pub performance_samples: u64,
    pub total_output_requests_timed: u64,
}

/// Lock-free atomic metrics registry for Canton BFT ordering (`BftOrderingMetrics.scala`).
#[derive(Debug, Default)]
pub struct BftMetrics {
    noncompliant_total: AtomicU64,
    noncompliant_consensus_invalid: AtomicU64,
    noncompliant_consensus_role_equivocation: AtomicU64,
    noncompliant_consensus_data_equivocation: AtomicU64,
    noncompliant_availability_invalid: AtomicU64,
    noncompliant_retransmission_invalid: AtomicU64,
    noncompliant_state_transfer_invalid: AtomicU64,
    noncompliant_wrong_sent_by: AtomicU64,
    noncompliant_by_peer: Mutex<BTreeMap<(String, NonComplianceType), u64>>,
    epochs_started: AtomicU64,
    blocks_ordered: AtomicU64,
    blocks_ordered_empty: AtomicU64,
    blocks_output: AtomicU64,
    consensus_votes_sent: AtomicU64,
    consensus_votes_received: AtomicU64,
    view_changes_started: AtomicU64,
    view_changes_completed: AtomicU64,
    retransmission_requests_in: AtomicU64,
    retransmission_requests_out: AtomicU64,
    retransmission_rate_limited: AtomicU64,
    retransmission_responses_sent: AtomicU64,
    retransmission_certs_sent: AtomicU64,
    state_transfer_requests_in: AtomicU64,
    state_transfer_requests_out: AtomicU64,
    state_transfer_epochs_completed: AtomicU64,
    batches_disseminated: AtomicU64,
    disseminating_pruned: AtomicU64,
    oversized_messages_sent: AtomicU64,
    p2p_sends_dropped: AtomicU64,
    output_backpressure_active: AtomicBool,
    output_backpressure_events: AtomicU64,
    output_buffered_blocks: AtomicU64,
    performance_samples: AtomicU64,
    total_output_requests_timed: AtomicU64,
}

impl BftMetrics {
    /// Records a peer non-compliance violation (`IssConsensusModuleMetrics.emitNonCompliance`).
    pub fn emit_non_compliance(&self, peer: &str, kind: NonComplianceType) {
        self.noncompliant_total.fetch_add(1, Ordering::Relaxed);
        let bucket = match kind {
            NonComplianceType::ConsensusInvalidMessage => &self.noncompliant_consensus_invalid,
            NonComplianceType::ConsensusRoleEquivocation => {
                &self.noncompliant_consensus_role_equivocation
            }
            NonComplianceType::ConsensusDataEquivocation => {
                &self.noncompliant_consensus_data_equivocation
            }
            NonComplianceType::AvailabilityInvalidMessage => {
                &self.noncompliant_availability_invalid
            }
            NonComplianceType::RetransmissionResponseInvalidMessage => {
                &self.noncompliant_retransmission_invalid
            }
            NonComplianceType::StateTransferInvalidMessage => {
                &self.noncompliant_state_transfer_invalid
            }
            NonComplianceType::WrongGrpcMessageSentByBftNodeId => &self.noncompliant_wrong_sent_by,
        };
        bucket.fetch_add(1, Ordering::Relaxed);
        let mut by_peer = lock_or_recover(&self.noncompliant_by_peer, "noncompliant_by_peer");
        *by_peer.entry((peer.to_string(), kind)).or_insert(0) += 1;
    }

    pub fn non_compliance_count_for(&self, peer: &str, kind: NonComplianceType) -> u64 {
        lock_or_recover(&self.noncompliant_by_peer, "noncompliant_by_peer")
            .get(&(peer.to_string(), kind))
            .copied()
            .unwrap_or(0)
    }

    pub fn record_epoch_started(&self) {
        self.epochs_started.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_block_ordered(&self, empty: bool) {
        self.blocks_ordered.fetch_add(1, Ordering::Relaxed);
        if empty {
            self.blocks_ordered_empty.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_block_output(&self) {
        self.blocks_output.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_consensus_votes_sent(&self, count: u64) {
        self.consensus_votes_sent
            .fetch_add(count, Ordering::Relaxed);
    }

    pub fn record_consensus_vote_received(&self) {
        self.consensus_votes_received
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_view_change_started(&self) {
        self.view_changes_started.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_view_change_completed(&self) {
        self.view_changes_completed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_retransmission_request_in(&self) {
        self.retransmission_requests_in
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_retransmission_request_out(&self, count: u64) {
        self.retransmission_requests_out
            .fetch_add(count, Ordering::Relaxed);
    }

    pub fn record_retransmission_rate_limited(&self) {
        self.retransmission_rate_limited
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_retransmission_response_sent(&self, certs: u64) {
        self.retransmission_responses_sent
            .fetch_add(1, Ordering::Relaxed);
        self.retransmission_certs_sent
            .fetch_add(certs, Ordering::Relaxed);
    }

    pub fn record_state_transfer_request_in(&self) {
        self.state_transfer_requests_in
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_state_transfer_request_out(&self) {
        self.state_transfer_requests_out
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_state_transfer_epoch_completed(&self) {
        self.state_transfer_epochs_completed
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_batch_disseminated(&self) {
        self.batches_disseminated.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_disseminating_pruned(&self, count: u64) {
        if count > 0 {
            self.disseminating_pruned
                .fetch_add(count, Ordering::Relaxed);
        }
    }

    pub fn record_oversized_message_sent(&self) {
        self.oversized_messages_sent.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_p2p_send_dropped(&self) {
        self.p2p_sends_dropped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_output_backpressure(&self, active: bool) {
        let prev = self
            .output_backpressure_active
            .swap(active, Ordering::Relaxed);
        if active && !prev {
            self.output_backpressure_events
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn set_output_buffered_blocks(&self, count: u64) {
        self.output_buffered_blocks.store(count, Ordering::Relaxed);
    }

    /// Performance-gated metrics (`BftBlockOrdererConfig.enablePerformanceMetrics`).
    pub fn record_performance_sample(&self, enabled: bool, requests: u64) {
        if enabled {
            self.performance_samples.fetch_add(1, Ordering::Relaxed);
            self.total_output_requests_timed
                .fetch_add(requests, Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self) -> BftMetricsSnapshot {
        BftMetricsSnapshot {
            noncompliant_total: self.noncompliant_total.load(Ordering::Relaxed),
            noncompliant_consensus_invalid: self
                .noncompliant_consensus_invalid
                .load(Ordering::Relaxed),
            noncompliant_consensus_role_equivocation: self
                .noncompliant_consensus_role_equivocation
                .load(Ordering::Relaxed),
            noncompliant_consensus_data_equivocation: self
                .noncompliant_consensus_data_equivocation
                .load(Ordering::Relaxed),
            noncompliant_availability_invalid: self
                .noncompliant_availability_invalid
                .load(Ordering::Relaxed),
            noncompliant_retransmission_invalid: self
                .noncompliant_retransmission_invalid
                .load(Ordering::Relaxed),
            noncompliant_state_transfer_invalid: self
                .noncompliant_state_transfer_invalid
                .load(Ordering::Relaxed),
            noncompliant_wrong_sent_by: self.noncompliant_wrong_sent_by.load(Ordering::Relaxed),
            epochs_started: self.epochs_started.load(Ordering::Relaxed),
            blocks_ordered: self.blocks_ordered.load(Ordering::Relaxed),
            blocks_ordered_empty: self.blocks_ordered_empty.load(Ordering::Relaxed),
            blocks_output: self.blocks_output.load(Ordering::Relaxed),
            consensus_votes_sent: self.consensus_votes_sent.load(Ordering::Relaxed),
            consensus_votes_received: self.consensus_votes_received.load(Ordering::Relaxed),
            view_changes_started: self.view_changes_started.load(Ordering::Relaxed),
            view_changes_completed: self.view_changes_completed.load(Ordering::Relaxed),
            retransmission_requests_in: self.retransmission_requests_in.load(Ordering::Relaxed),
            retransmission_requests_out: self.retransmission_requests_out.load(Ordering::Relaxed),
            retransmission_rate_limited: self.retransmission_rate_limited.load(Ordering::Relaxed),
            retransmission_responses_sent: self
                .retransmission_responses_sent
                .load(Ordering::Relaxed),
            retransmission_certs_sent: self.retransmission_certs_sent.load(Ordering::Relaxed),
            state_transfer_requests_in: self.state_transfer_requests_in.load(Ordering::Relaxed),
            state_transfer_requests_out: self.state_transfer_requests_out.load(Ordering::Relaxed),
            state_transfer_epochs_completed: self
                .state_transfer_epochs_completed
                .load(Ordering::Relaxed),
            batches_disseminated: self.batches_disseminated.load(Ordering::Relaxed),
            disseminating_pruned: self.disseminating_pruned.load(Ordering::Relaxed),
            oversized_messages_sent: self.oversized_messages_sent.load(Ordering::Relaxed),
            p2p_sends_dropped: self.p2p_sends_dropped.load(Ordering::Relaxed),
            output_backpressure_active: self.output_backpressure_active.load(Ordering::Relaxed),
            output_backpressure_events: self.output_backpressure_events.load(Ordering::Relaxed),
            output_buffered_blocks: self.output_buffered_blocks.load(Ordering::Relaxed),
            performance_samples: self.performance_samples.load(Ordering::Relaxed),
            total_output_requests_timed: self.total_output_requests_timed.load(Ordering::Relaxed),
        }
    }
}

/// Returns a short human-readable type label for a `BftOrderingMessage`.
pub(super) fn describe_p2p_message(msg: &BftOrderingMessage) -> &'static str {
    match msg.body.as_ref().and_then(|b| b.message.as_ref()) {
        Some(BodyMessage::AvailabilityMessage(_)) => "AvailabilityMessage",
        Some(BodyMessage::ConsensusMessage(_)) => "ConsensusMessage",
        Some(BodyMessage::RetransmissionMessage(_)) => "RetransmissionMessage",
        Some(BodyMessage::StateTransferMessage(_)) => "StateTransferMessage",
        Some(BodyMessage::ConnectionOpened(_)) => "ConnectionOpened",
        None => "Empty",
    }
}

/// Checks whether a serialized `BftOrderingMessage` body exceeds `permitted_bytes` and emits
/// Canton's warning (`P2PNetworkOutModule.checkForOversizedNetworkMessage`, `P2PNetworkOutModule.scala:295-310`).
pub(super) fn check_oversized_p2p_message(
    msg: &BftOrderingMessage,
    permitted_bytes: usize,
    is_multicast: bool,
    metrics: &BftMetrics,
) -> bool {
    let body_size = msg.body.as_ref().map_or(0, |b| b.encoded_len());
    if body_size > permitted_bytes {
        let message_type = describe_p2p_message(msg);
        crate::diag::diag_eprintln!(
            "P2P WARNING: Sending {message_type} w/ size {body_size} is larger than max allowed {permitted_bytes}, multicast: {is_multicast}; message will likely be dropped by the receiving peer."
        );
        metrics.record_oversized_message_sent();
        true
    } else {
        false
    }
}

/// Optional per-workflow outbound send filter hook (`SendToRandomAuthenticated` / `EndWorkflow`).
pub type OutboundSendFilter = std::sync::Arc<dyn Fn(Option<&str>, &str) -> bool + Send + Sync>;

/// Per-workflow temporary peer blacklist (`P2PNetworkOutModule.scala:353-501`).
#[derive(Debug, Default)]
pub(super) struct WorkflowBlacklistState {
    workflows: BTreeMap<String, BTreeMap<String, Instant>>,
}

impl WorkflowBlacklistState {
    pub(super) fn record_failures_and_expire(
        &mut self,
        workflow_id: &str,
        failed_peers: &[String],
        now: Instant,
        ttl: Duration,
    ) {
        let entry = self.workflows.entry(workflow_id.to_string()).or_default();
        for peer in failed_peers {
            entry.insert(peer.clone(), now);
        }
        entry.retain(|_, failed_at| now.saturating_duration_since(*failed_at) < ttl);
    }

    pub(super) fn blacklisted_set(&self, workflow_id: Option<&str>) -> BTreeSet<String> {
        match workflow_id {
            Some(id) => self
                .workflows
                .get(id)
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default(),
            None => BTreeSet::new(),
        }
    }

    pub(super) fn end_workflow(&mut self, workflow_id: &str) {
        self.workflows.remove(workflow_id);
    }
}

/// Selects one authenticated peer from `first_choice` (excluding `blacklisted` and `filter`),
/// falling back to any other authenticated candidate when all candidates are blacklisted
/// (`P2PNetworkOutModule.selectRecipients`, `P2PNetworkOutModule.scala:433-501`).
pub(super) fn select_arbitrary_authenticated_peer(
    authenticated_peers: &[String],
    first_choice: &[String],
    blacklisted: &BTreeSet<String>,
    workflow_id: Option<&str>,
    filter: Option<&OutboundSendFilter>,
) -> Option<String> {
    let allowed =
        |peer: &String| -> bool { filter.is_none_or(|hook| hook(workflow_id, peer.as_str())) };
    let candidate_pool: Vec<String> = if first_choice.is_empty() {
        authenticated_peers
            .iter()
            .filter(|p| allowed(p))
            .cloned()
            .collect()
    } else {
        authenticated_peers
            .iter()
            .filter(|p| first_choice.contains(*p) && allowed(p))
            .cloned()
            .collect()
    };
    let non_blacklisted: Vec<String> = candidate_pool
        .iter()
        .filter(|p| !blacklisted.contains(*p))
        .cloned()
        .collect();
    let mut rng = rand::thread_rng();
    if let Some(chosen) = non_blacklisted.choose(&mut rng) {
        return Some(chosen.clone());
    }
    if let Some(chosen) = candidate_pool.choose(&mut rng) {
        return Some(chosen.clone());
    }
    if !first_choice.is_empty() {
        let any_other: Vec<String> = authenticated_peers
            .iter()
            .filter(|p| !blacklisted.contains(*p) && allowed(p))
            .cloned()
            .collect();
        if let Some(chosen) = any_other.choose(&mut rng) {
            return Some(chosen.clone());
        }
    }
    None
}

impl super::Consensus {
    /// Updates hysteresis-based output backpressure (`OutputModule.scala:1351-1370`).
    pub(super) fn update_output_backpressure(&self) -> Result<bool, String> {
        let cfg = self.config();
        let pause = cfg.output_backpressure_max_buffered_blocks.max(1);
        let resume = cfg.output_backpressure_resume_blocks.min(pause);
        let (active, len) = {
            let mut out = self.lock_output()?;
            let len = out.waiting.len();
            if out.backpressure_active {
                if len <= resume {
                    out.backpressure_active = false;
                }
            } else if len >= pause {
                out.backpressure_active = true;
            }
            (out.backpressure_active, len)
        };
        self.metrics.set_output_buffered_blocks(len as u64);
        self.metrics.set_output_backpressure(active);
        Ok(active)
    }

    /// Returns whether downstream output backpressure is currently active.
    pub fn is_output_backpressure_active(&self) -> bool {
        self.lock_output()
            .map(|o| o.backpressure_active)
            .unwrap_or(false)
    }

    /// Sends a message to one arbitrary authenticated peer (`P2PNetworkOut.SendToRandomAuthenticated`),
    /// honoring per-workflow blacklists (`send_blacklist_ttl_secs`) and `outbound_send_filter`.
    pub fn send_to_arbitrary_authenticated_peer(
        &self,
        first_choice_candidates: &[String],
        workflow_id: Option<&str>,
        failed_peers: &[String],
        message: BftOrderingMessage,
    ) -> Option<String> {
        self.send_to_arbitrary_authenticated_peer_at(
            first_choice_candidates,
            workflow_id,
            failed_peers,
            message,
            Instant::now(),
        )
    }

    /// Deterministic-clock version of [`Self::send_to_arbitrary_authenticated_peer`].
    pub fn send_to_arbitrary_authenticated_peer_at(
        &self,
        first_choice_candidates: &[String],
        workflow_id: Option<&str>,
        failed_peers: &[String],
        message: BftOrderingMessage,
        now: Instant,
    ) -> Option<String> {
        let ttl = Duration::from_secs(self.config().send_blacklist_ttl_secs);
        let blacklisted = {
            let mut wl = lock_or_recover(&self.workflow_blacklists, "workflow_blacklists");
            if let Some(id) = workflow_id {
                wl.record_failures_and_expire(id, failed_peers, now, ttl);
            }
            wl.blacklisted_set(workflow_id)
        };
        let auth_peers: Vec<String> = {
            let mut p = lock_or_recover(&self.peer_senders, "peer_senders");
            p.retain(|_, s| !s.is_closed());
            p.keys().filter(|k| *k != &self.member).cloned().collect()
        };
        let filter = lock_or_recover(&self.outbound_send_filter, "outbound_send_filter").clone();
        let target = select_arbitrary_authenticated_peer(
            &auth_peers,
            first_choice_candidates,
            &blacklisted,
            workflow_id,
            filter.as_ref(),
        );
        let Some(peer) = target else {
            self.metrics.record_p2p_send_dropped();
            return None;
        };
        check_oversized_p2p_message(
            &message,
            super::MAX_REQUEST_PAYLOAD_BYTES,
            false,
            &self.metrics,
        );
        self.send_to_peer_or_retry_at(&peer, message, now);
        Some(peer)
    }

    /// Clears per-workflow send blacklist state (`P2PNetworkOut.EndWorkflow`).
    pub fn end_send_workflow(&self, workflow_id: &str) {
        lock_or_recover(&self.workflow_blacklists, "workflow_blacklists").end_workflow(workflow_id);
    }

    /// Pre-fetches missing batches for a newly started block (`Output.BlockConsensusStarted`).
    pub(super) fn prefetch_block_batches(
        &self,
        block: i64,
        batches: &[canton_bft_orderer::node::BatchRef],
        now: Instant,
    ) -> Result<(), String> {
        let missing: Vec<_> = {
            let stored = lock_or_recover(&self.batches, "batches");
            batches
                .iter()
                .filter(|b| !stored.contains_key(&b.id))
                .cloned()
                .collect()
        };
        if missing.is_empty() {
            return Ok(());
        }
        {
            let mut o = self.lock_output()?;
            let ids = o.early_fetch_blocks.entry(block).or_default();
            for b in &missing {
                if !ids.contains(&b.id) {
                    ids.push(b.id.clone());
                }
            }
        }
        self.fetch_missing_batches(block, missing, now)
    }

    /// Fetches `missing` batches for `block` from selected ackers (or connected peers).
    pub(super) fn fetch_missing_batches(
        &self,
        block: i64,
        missing: Vec<canton_bft_orderer::node::BatchRef>,
        now: Instant,
    ) -> Result<(), String> {
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
            availability_message, AvailabilityMessage, BatchRequest,
        };
        let in_state_transfer = self.lock_catchup()?.is_some();
        let connected_peers: BTreeSet<String> = {
            let mut p = lock_or_recover(&self.peer_senders, "peer_senders");
            p.retain(|_, s| !s.is_closed());
            p.keys().filter(|k| *k != &self.member).cloned().collect()
        };
        for b in missing {
            let targets = {
                let mut o = self.lock_output()?;
                if o.asked
                    .get(&b.id)
                    .is_some_and(|existing| !existing.is_due(now))
                {
                    continue;
                }
                let state = o.asked.entry(b.id.clone()).or_insert_with(|| {
                    super::mempool::OutputBatchFetchState::new(&b.ackers, &self.member, now)
                });
                state.select_next_targets(&connected_peers, in_state_transfer, now)
            };
            if targets.is_empty() {
                crate::diag::diag_eprintln!("OUTPUT no node to ask for a batch of block {block}");
            } else {
                for node in targets {
                    self.send_availability(
                        &node,
                        AvailabilityMessage {
                            message: Some(availability_message::Message::BatchRequest(
                                BatchRequest {
                                    batch_id: b.id.clone(),
                                    epoch_number: b.epoch,
                                },
                            )),
                        },
                    );
                    crate::diag::diag_eprintln!("OUTPUT asked {node} for a batch of block {block}");
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::bft_p2p::Consensus;
    use crate::onboarding::Registry;

    #[test]
    fn storage_fault_trips_consensus_health_status() {
        let consensus = Consensus::new(
            "SEQ::n0::1220aa".into(),
            [1; 32],
            "1220aa".into(),
            Some(4),
            Arc::new(Registry::default()),
        );
        assert!(consensus.is_healthy());
        consensus.inject_storage_fault_for_test("simulated pg write error");
        assert!(!consensus.is_healthy());
        let st = consensus.health_status();
        assert!(!st.healthy);
        assert!(st
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("simulated pg write error")));
    }
}
