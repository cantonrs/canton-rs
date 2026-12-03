//! BFT orderer mempool (`MempoolModule`, `MempoolState`) and availability fetch/redissemination helpers (U-74 S4).
//!
//! [CANTON-NOTE: SEMANTICS] Primary sources in Canton 3.7.2:
//! - `MempoolModule.scala:70-225`, `MempoolState.scala:16-79`, `BftBlockOrdererConfig.scala:338-366`
//! - `OutputModule.scala:852-856`, `AvailabilityModule.scala:1593-1710, 2034`

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::time::{Duration, Instant};

use canton_participant::sequencing_wire as sw;
use canton_participant::topology_wire as tw;
use canton_proto::com::digitalasset::canton::protocol::v30::SignedContent;
use canton_proto::com::digitalasset::canton::protocol::v33::SubmissionRequest;
use rand::seq::SliceRandom;
use rand::Rng;

use super::batch_limits::{
    dequeue_for_batch as batch_dequeue, MempoolEntry, MAX_REQUEST_PAYLOAD_BYTES,
};
use super::MAX_MEMPOOL_QUEUE_SIZE;

/// `BftBlockOrdererConfig.DefaultMinRequestsInBatch` (`BftBlockOrdererConfig.scala:339`).
pub const MIN_REQUESTS_FOR_BATCH: usize = 3;

/// `BftBlockOrdererConfig.DefaultMaxBatchCreationInterval` (`BftBlockOrdererConfig.scala:340`).
pub const MAX_BATCH_CREATION_WAIT: Duration = Duration::from_millis(300);

/// `AvailabilityModule.DisseminateAheadMultiplier` (`AvailabilityModule.scala:2034`).
pub const DISSEMINATE_AHEAD_MULTIPLIER: usize = 2;

/// Cooldown before re-sending `StoreRequest` to a peer that has not yet acknowledged (`DisseminationStatus`).
pub const AVAILABILITY_REDISSEMINATION_COOLDOWN: Duration = Duration::from_secs(1);

/// `BftBlockOrdererConfig.DefaultOutputFetchHowManyRecipients` (`BftBlockOrdererConfig.scala:366`).
pub const OUTPUT_FETCH_HOW_MANY_RECIPIENTS: usize = 2;

/// `BftBlockOrdererConfig.DefaultOutputFetchTimeout` (`BftBlockOrdererConfig.scala:363`): 200ms base.
pub const OUTPUT_FETCH_BASE_TIMEOUT: Duration = Duration::from_millis(200);

/// Lower bound of jittered output-fetch timeout (`200ms - 50ms = 150ms`).
pub const OUTPUT_FETCH_TIMEOUT_MIN_MS: u64 = 150;

/// Upper bound of jittered output-fetch timeout (`200ms + 50ms = 250ms`).
pub const OUTPUT_FETCH_TIMEOUT_MAX_MS: u64 = 250;

/// Explicit rejection reasons returned by [`super::Consensus::submit_order_request`]
/// (`SequencerNode.RequestRejected.Reason`, `SequencerNode.scala:17-48`, `MempoolModule.scala:70-112`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrderRequestRejection {
    P2PNotReady {
        authenticated: usize,
        dissemination_quorum: usize,
    },
    Blacklisted,
    QueueFull {
        max_queue_size: usize,
    },
    InvalidTag {
        tag: String,
    },
    MaxRequestSizeExceeded {
        size: usize,
        max_size: usize,
    },
}

impl fmt::Display for OrderRequestRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::P2PNotReady {
                authenticated,
                dissemination_quorum,
            } => write!(
                f,
                "P2P connectivity is not ready (authenticated = {authenticated} < dissemination quorum = {dissemination_quorum}), rejecting"
            ),
            Self::Blacklisted => write!(
                f,
                "Mempool received client request but this node is currently blacklisted, rejecting"
            ),
            Self::QueueFull { max_queue_size } => write!(
                f,
                "Mempool received client request but the queue is full ({max_queue_size}), rejecting"
            ),
            Self::InvalidTag { tag } => write!(
                f,
                "Mempool received a client request with an invalid tag '{tag}', valid tags are: (acknowledge, send), rejecting"
            ),
            Self::MaxRequestSizeExceeded { size, max_size } => write!(
                f,
                "Mempool received client request of size {size} but it exceeds the maximum ({max_size}), rejecting"
            ),
        }
    }
}

impl std::error::Error for OrderRequestRejection {}

/// Optional parameters for [`super::Consensus::submit_order_request_with_spec`].
#[derive(Debug, Clone)]
pub struct OrderRequestSpec<'a> {
    pub tag: &'a str,
    pub message_id: &'a str,
    pub payload: Vec<u8>,
    pub max_sequencing_time_micros: Option<i64>,
    pub now: Instant,
}

#[derive(Debug, Clone)]
pub(super) struct QueuedOrderRequest {
    pub(super) tag: String,
    pub(super) message_id: String,
    pub(super) payload: Vec<u8>,
    pub(super) enqueued_at: Instant,
    pub(super) max_sequencing_time_micros: Option<i64>,
}

/// In-memory mempool queue and monotonic output BFT-time expiry cutoff (`MempoolState.scala:16-79`).
#[derive(Debug, Default)]
pub(super) struct MempoolState {
    requests: VecDeque<QueuedOrderRequest>,
    latest_known_sequencing_time_micros: Option<i64>,
    batch_wait_enabled: bool,
}

impl MempoolState {
    pub(super) fn len(&self) -> usize {
        self.requests.len()
    }

    pub(super) fn set_batch_wait_enabled(&mut self, enabled: bool) {
        self.batch_wait_enabled = enabled;
    }

    pub(super) fn enqueue(&mut self, req: QueuedOrderRequest) {
        self.requests.push_back(req);
    }

    /// Advances the expiry cutoff monotonically (`MempoolState.scala:35-37`).
    pub(super) fn update_latest_sequencing_time(&mut self, bft_time_micros: i64) {
        match self.latest_known_sequencing_time_micros {
            Some(prev) if bft_time_micros <= prev => {}
            _ => self.latest_known_sequencing_time_micros = Some(bft_time_micros),
        }
    }

    pub(super) fn latest_sequencing_time_micros(&self) -> Option<i64> {
        self.latest_known_sequencing_time_micros
    }

    fn is_expired(&self, req: &QueuedOrderRequest) -> bool {
        matches!(
            (req.max_sequencing_time_micros, self.latest_known_sequencing_time_micros),
            (Some(max_ts), Some(latest)) if max_ts <= latest
        )
    }

    /// Discards any expired requests at the front of the queue so batch-wait decisions are based on live items.
    fn prune_expired_front(&mut self) -> usize {
        let mut dropped = 0usize;
        while let Some(front) = self.requests.front() {
            if self.is_expired(front) {
                self.requests.pop_front();
                dropped += 1;
            } else {
                break;
            }
        }
        dropped
    }

    /// Returns whether a batch should be created now (`MempoolModule.scala:118-123, 166-171`):
    /// either `force_flush` / batch-wait disabled, queued live count `>= MIN_REQUESTS_FOR_BATCH (3)`,
    /// or the oldest queued live request has waited at least `MAX_BATCH_CREATION_WAIT (300ms)`.
    pub(super) fn should_create_batch(&mut self, now: Instant, force_flush: bool) -> (bool, usize) {
        let expired_front = self.prune_expired_front();
        if self.requests.is_empty() {
            return (false, expired_front);
        }
        if force_flush || !self.batch_wait_enabled {
            return (true, expired_front);
        }
        if self.requests.len() >= MIN_REQUESTS_FOR_BATCH {
            return (true, expired_front);
        }
        let waited = self.requests.front().is_some_and(|oldest| {
            now.saturating_duration_since(oldest.enqueued_at) >= MAX_BATCH_CREATION_WAIT
        });
        (waited, expired_front)
    }

    /// Dequeues up to `max_requests` non-expired requests fitting `max_combined_bytes`
    /// (`MempoolState.scala:47-71`), delegating size/count budgeting to `batch_limits::dequeue_for_batch`.
    /// Returns `(batch, expired_dropped, oversized_dropped)`.
    pub(super) fn dequeue_for_batch(
        &mut self,
        max_requests: usize,
        max_combined_bytes: usize,
    ) -> (Vec<QueuedOrderRequest>, usize, usize) {
        let mut expired_dropped = 0usize;
        let mut candidates: Vec<MempoolEntry> = Vec::new();
        let mut candidate_meta: Vec<(Instant, Option<i64>)> = Vec::new();
        while candidates.len() < max_requests {
            let Some(front) = self.requests.front() else {
                break;
            };
            if self.is_expired(front) {
                self.requests.pop_front();
                expired_dropped += 1;
                continue;
            }
            if let Some(req) = self.requests.pop_front() {
                if req.payload.len() > max_combined_bytes {
                    // Preserve `oversized_dropped` handling inside `batch_dequeue` below.
                    candidates.push((req.tag, req.message_id, req.payload));
                    candidate_meta.push((req.enqueued_at, req.max_sequencing_time_micros));
                    // Oversized entries don't consume a batch slot, so keep scanning if `candidates` grew;
                    // `batch_dequeue` stops at `max_requests` kept items.
                    continue;
                }
                candidates.push((req.tag, req.message_id, req.payload));
                candidate_meta.push((req.enqueued_at, req.max_sequencing_time_micros));
            }
        }
        // If oversized items were popped into `candidates`, allow additional candidates up to `max_requests` non-oversized.
        let non_oversized = candidates
            .iter()
            .filter(|(_, _, p)| p.len() <= max_combined_bytes)
            .count();
        if non_oversized < max_requests {
            while let Some(front) = self.requests.front() {
                if self.is_expired(front) {
                    self.requests.pop_front();
                    expired_dropped += 1;
                    continue;
                }
                let count_ready = candidates
                    .iter()
                    .filter(|(_, _, p)| p.len() <= max_combined_bytes)
                    .count();
                if count_ready >= max_requests {
                    break;
                }
                if let Some(req) = self.requests.pop_front() {
                    candidates.push((req.tag, req.message_id, req.payload));
                    candidate_meta.push((req.enqueued_at, req.max_sequencing_time_micros));
                }
            }
        }
        let meta_by_pos: Vec<(Instant, Option<i64>)> = candidate_meta;
        let mut meta_iter = meta_by_pos.into_iter();
        let mut kept_meta = Vec::new();
        let mut leftover_meta = Vec::new();
        let mut remaining_budget = max_combined_bytes;
        let mut taken_count = 0usize;
        let mut hit_budget_wall = false;
        for (_, _, payload) in &candidates {
            let Some(meta) = meta_iter.next() else {
                break;
            };
            if hit_budget_wall || taken_count >= max_requests {
                leftover_meta.push(meta);
                continue;
            }
            if payload.len() > max_combined_bytes {
                continue;
            }
            if payload.len() > remaining_budget {
                hit_budget_wall = true;
                leftover_meta.push(meta);
                continue;
            }
            remaining_budget -= payload.len();
            taken_count += 1;
            kept_meta.push(meta);
        }
        let (taken, oversized_dropped) =
            batch_dequeue(&mut candidates, max_requests, max_combined_bytes);
        // Push any unconsumed candidates back onto the front in reverse order to preserve FIFO order.
        for ((tag, message_id, payload), (enqueued_at, max_sequencing_time_micros)) in
            candidates.into_iter().zip(leftover_meta).rev()
        {
            self.requests.push_front(QueuedOrderRequest {
                tag,
                message_id,
                payload,
                enqueued_at,
                max_sequencing_time_micros,
            });
        }
        let batch = taken
            .into_iter()
            .zip(kept_meta)
            .map(
                |((tag, message_id, payload), (enqueued_at, max_sequencing_time_micros))| {
                    QueuedOrderRequest {
                        tag,
                        message_id,
                        payload,
                        enqueued_at,
                        max_sequencing_time_micros,
                    }
                },
            )
            .collect();
        (batch, expired_dropped, oversized_dropped)
    }
}

/// Validates a client order request following `MempoolModule.scala:70-112`.
pub(super) fn validate_order_request(
    enforce_p2p_readiness: bool,
    authenticated_including_self: usize,
    weak_quorum: usize,
    is_blacklisted: bool,
    mempool_len: usize,
    consensus_queue_full: bool,
    tag: &str,
    payload_len: usize,
) -> Result<(), OrderRequestRejection> {
    if enforce_p2p_readiness && authenticated_including_self < weak_quorum {
        return Err(OrderRequestRejection::P2PNotReady {
            authenticated: authenticated_including_self,
            dissemination_quorum: weak_quorum,
        });
    }
    if is_blacklisted {
        return Err(OrderRequestRejection::Blacklisted);
    }
    if consensus_queue_full || mempool_len >= MAX_MEMPOOL_QUEUE_SIZE {
        return Err(OrderRequestRejection::QueueFull {
            max_queue_size: MAX_MEMPOOL_QUEUE_SIZE,
        });
    }
    if !matches!(tag, "send" | "acknowledge") {
        return Err(OrderRequestRejection::InvalidTag {
            tag: tag.to_string(),
        });
    }
    if payload_len > MAX_REQUEST_PAYLOAD_BYTES {
        return Err(OrderRequestRejection::MaxRequestSizeExceeded {
            size: payload_len,
            max_size: MAX_REQUEST_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

/// Extracts `SubmissionRequest.max_sequencing_time` (microseconds) when `tag == "send"` and `payload` is a versioned `SignedContent`.
pub(super) fn extract_max_sequencing_time_micros(tag: &str, payload: &[u8]) -> Option<i64> {
    if tag != "send" {
        return None;
    }
    let (data, version) = tw::unversioned(payload)?;
    if version != sw::SIGNED_CONTENT_VERSION {
        return None;
    }
    let signed = canton_proto::depth::decode::<SignedContent>(data.as_slice()).ok()?;
    let (request_bytes, request_version) = tw::unversioned(&signed.content?)?;
    if request_version != sw::SUBMISSION_REQUEST_VERSION {
        return None;
    }
    let request =
        canton_proto::depth::decode::<SubmissionRequest>(request_bytes.as_slice()).ok()?;
    Some(request.max_sequencing_time)
}

/// Per-batch remote fetch attempt tracking (`MissingBatchStatus`, `OutputFetchProtocolState.scala:48-57`).
#[derive(Clone, Debug)]
pub(super) struct OutputBatchFetchState {
    pub(super) remaining_acks: Vec<String>,
    pub(super) timed_out_peers: BTreeSet<String>,
    pub(super) in_flight_peers: Vec<String>,
    pub(super) last_attempt: Instant,
    pub(super) next_timeout: Duration,
    pub(super) attempts: u32,
}

impl OutputBatchFetchState {
    pub(super) fn new(ackers: &[String], self_member: &str, now: Instant) -> Self {
        let mut remaining_acks = Vec::new();
        for acker in ackers {
            if acker != self_member && !remaining_acks.iter().any(|p| p == acker) {
                remaining_acks.push(acker.clone());
            }
        }
        Self {
            remaining_acks,
            timed_out_peers: BTreeSet::new(),
            in_flight_peers: Vec::new(),
            last_attempt: now,
            next_timeout: jittered_fetch_timeout(),
            attempts: 0,
        }
    }

    pub(super) fn is_due(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_attempt) >= self.next_timeout
    }

    /// Marks timed-out in-flight peers from the previous attempt and selects up to
    /// `OUTPUT_FETCH_HOW_MANY_RECIPIENTS (2)` random remaining ackers, or falls back to all
    /// connected peers when `in_state_transfer` is true or `remaining_acks` is exhausted
    /// (`AvailabilityModule.scala:1593-1687`).
    pub(super) fn select_next_targets(
        &mut self,
        connected_peers: &BTreeSet<String>,
        in_state_transfer: bool,
        now: Instant,
    ) -> Vec<String> {
        if self.attempts > 0 {
            let timed_out = std::mem::take(&mut self.in_flight_peers);
            for peer in &timed_out {
                self.timed_out_peers.insert(peer.clone());
            }
            self.remaining_acks
                .retain(|p| !timed_out.iter().any(|t| t == p));
        }

        let ack_candidates: Vec<String> = self
            .remaining_acks
            .iter()
            .filter(|p| connected_peers.contains(*p) && !self.timed_out_peers.contains(*p))
            .cloned()
            .collect();

        let chosen: Vec<String> = if !in_state_transfer && !ack_candidates.is_empty() {
            let mut rng = rand::thread_rng();
            ack_candidates
                .choose_multiple(&mut rng, OUTPUT_FETCH_HOW_MANY_RECIPIENTS)
                .cloned()
                .collect()
        } else {
            connected_peers.iter().cloned().collect()
        };

        self.in_flight_peers = chosen.clone();
        self.last_attempt = now;
        self.next_timeout = jittered_fetch_timeout();
        self.attempts = self.attempts.saturating_add(1);
        chosen
    }
}

fn jittered_fetch_timeout() -> Duration {
    let millis =
        rand::thread_rng().gen_range(OUTPUT_FETCH_TIMEOUT_MIN_MS..=OUTPUT_FETCH_TIMEOUT_MAX_MS);
    Duration::from_millis(millis)
}

impl super::Consensus {
    /// Enables or disables the L10 300ms batch-creation wait (`MempoolModule.scala:118-123, 166-171`).
    pub fn set_mempool_batch_wait(&self, enabled: bool) {
        super::lock_or_recover(&self.mempool, "mempool").set_batch_wait_enabled(enabled);
    }

    /// Returns `(can_disseminate, authenticated_including_self, weak_quorum)` for write-readiness checks
    /// (`MempoolModule.scala:70-74, 156-163`, `P2PNetworkOutModule.scala:930-941`).
    pub fn is_mempool_write_ready(&self) -> (bool, usize, usize) {
        let (_, nodes, _, _) = self.ordering_topology();
        let weak_quorum = canton_bft_orderer::topology::weak_quorum_size(nodes.len().max(1));
        let mut authenticated_peers = BTreeSet::new();
        {
            let mut peers = super::lock_or_recover(&self.peer_senders, "peer_senders");
            peers.retain(|_, s| !s.is_closed());
            for peer in peers.keys() {
                if peer != &self.member {
                    authenticated_peers.insert(peer.clone());
                }
            }
        }
        for peer in super::lock_or_recover(&self.incoming_peers, "incoming_peers").iter() {
            if peer != &self.member {
                authenticated_peers.insert(peer.clone());
            }
        }
        let authenticated_including_self = authenticated_peers.len() + 1;
        (
            authenticated_including_self >= weak_quorum,
            authenticated_including_self,
            weak_quorum,
        )
    }

    /// Returns whether `member` belongs to the currently known ordering topology.
    pub fn is_topology_member(&self, member: &str) -> bool {
        self.ordering_topology().1.iter().any(|n| n == member)
    }

    /// Advances the mempool expiry cutoff monotonically (`OutputModule.scala:852-856`, `MempoolState.scala:35-37`).
    pub fn update_latest_sequencing_time(&self, bft_time_micros: i64) {
        super::lock_or_recover(&self.mempool, "mempool")
            .update_latest_sequencing_time(bft_time_micros);
    }

    /// Returns the latest BFT sequencing time known to the mempool, if any.
    pub fn latest_sequencing_time_micros(&self) -> Option<i64> {
        super::lock_or_recover(&self.mempool, "mempool").latest_sequencing_time_micros()
    }

    /// Returns `(in_flight_batches, max_in_flight_batches)` for L10 availability pull backpressure.
    pub fn availability_in_flight_limit(&self) -> (usize, usize) {
        let pending_proofs = self
            .node
            .try_lock()
            .ok()
            .and_then(|g| g.as_ref().map(|n| n.pending_proofs_len()))
            .unwrap_or(0);
        let disseminating = super::lock_critical(&self.disseminating, "disseminating")
            .map(|g| g.len())
            .unwrap_or(0);
        let max_in_flight = self
            .sequencing_parameters()
            .max_batches_per_proposal
            .saturating_mul(DISSEMINATE_AHEAD_MULTIPLIER);
        (disseminating + pending_proofs, max_in_flight)
    }

    /// Validates and enqueues a submission request into the mempool (`MempoolModule.scala:70-127`),
    /// returning structured Canton rejection reasons (`P2PNotReady`, `Blacklisted`, `QueueFull`,
    /// `InvalidTag`, `MaxRequestSizeExceeded`).
    pub fn submit_order_request(
        &self,
        tag: &str,
        message_id: &str,
        payload: Vec<u8>,
    ) -> Result<(), OrderRequestRejection> {
        self.submit_order_request_with_spec(OrderRequestSpec {
            tag,
            message_id,
            payload,
            max_sequencing_time_micros: None,
            now: Instant::now(),
        })
    }

    /// Same as [`Self::submit_order_request`] with explicit timestamp and optional `max_sequencing_time_micros`.
    pub fn submit_order_request_with_spec(
        &self,
        spec: OrderRequestSpec<'_>,
    ) -> Result<(), OrderRequestRejection> {
        self.enqueue_order_request(spec, true)
    }

    /// Compatibility mempool enqueue entry point returning `bool` (skips P2P-readiness enforcement
    /// for standalone unit tests with no registered peers; see [`Self::submit_order_request`]).
    pub fn order_request(&self, tag: &str, message_id: &str, payload: Vec<u8>) -> bool {
        self.enqueue_order_request(
            OrderRequestSpec {
                tag,
                message_id,
                payload,
                max_sequencing_time_micros: None,
                now: Instant::now(),
            },
            false,
        )
        .is_ok()
    }

    fn enqueue_order_request(
        &self,
        spec: OrderRequestSpec<'_>,
        enforce_p2p_readiness: bool,
    ) -> Result<(), OrderRequestRejection> {
        let (_, _, _, blacklisted) = self.ordering_topology();
        let is_blacklisted = blacklisted.iter().any(|n| n == &self.member);
        let (authenticated, weak_quorum) = if enforce_p2p_readiness {
            let (_, auth, weak) = self.is_mempool_write_ready();
            (auth, weak)
        } else {
            (1, 1)
        };
        // [CANTON-NOTE: DEFENSIVE] Apply backpressure before accepting new mempool items when the
        // consensus node's `pending_proofs` queue is full during a quorum stall (`RT-030`).
        let consensus_queue_full = self
            .node
            .try_lock()
            .ok()
            .and_then(|g| g.as_ref().map(|n| n.pending_proofs_len()))
            .is_some_and(|len| len >= canton_bft_orderer::node::MAX_PENDING_PROOFS);

        let max_seq = spec
            .max_sequencing_time_micros
            .or_else(|| extract_max_sequencing_time_micros(spec.tag, &spec.payload));
        let mut mempool = super::lock_or_recover(&self.mempool, "mempool");
        if let Err(err) = validate_order_request(
            enforce_p2p_readiness,
            authenticated,
            weak_quorum,
            is_blacklisted,
            mempool.len(),
            consensus_queue_full,
            spec.tag,
            spec.payload.len(),
        ) {
            crate::diag::diag_eprintln!("MEMPOOL request {} rejected: {err}", spec.message_id);
            return Err(err);
        }
        mempool.enqueue(QueuedOrderRequest {
            tag: spec.tag.to_string(),
            message_id: spec.message_id.to_string(),
            payload: spec.payload,
            enqueued_at: spec.now,
            max_sequencing_time_micros: max_seq,
        });
        Ok(())
    }

    /// Forgets the batches no block can name any more (`OrderingRequestBatch.BatchValidityDurationEpochs`).
    fn prune_batches(&self, current_epoch: i64) {
        {
            let mut last = super::lock_or_recover(&self.last_prune, "last_prune");
            if last.elapsed() < Duration::from_secs(60) {
                return;
            }
            *last = Instant::now();
        }
        let oldest = current_epoch - canton_bft_orderer::node::BATCH_VALIDITY_EPOCHS - 1;
        let mut batches = super::lock_or_recover(&self.batches, "batches");
        let before = batches.len();
        batches.retain(|_, b| b.epoch_number >= oldest);
        {
            let mut quota = super::lock_or_recover(&self.store_quota, "store_quota");
            for ids in quota.values_mut() {
                ids.retain(|id| batches.contains_key(id));
            }
        }
        if batches.len() < before {
            crate::diag::diag_eprintln!(
                "AVAILABILITY forgot {} batch(es) older than epoch {oldest}",
                before - batches.len()
            );
        }
    }

    /// Re-sends `StoreRequest` for in-flight batches to active peers (or one specific `only_peer`)
    /// not yet in `entry.acks` that either never received the request or whose cooldown elapsed
    /// (`AvailabilityModule.scala:868-898`).
    fn redisseminate_matching(&self, only_peer: Option<&str>, now: Instant) -> Result<(), String> {
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
            availability_message, AvailabilityMessage, StoreRequest,
        };
        let peers: Vec<String> = {
            let mut p = super::lock_or_recover(&self.peer_senders, "peer_senders");
            p.retain(|_, s| !s.is_closed());
            match only_peer {
                Some(target) if target != self.member && p.contains_key(target) => {
                    vec![target.to_string()]
                }
                Some(_) => return Ok(()),
                None => p.keys().filter(|k| *k != &self.member).cloned().collect(),
            }
        };
        if peers.is_empty() {
            return Ok(());
        }
        let to_send: Vec<(Vec<u8>, Vec<String>)> = {
            let mut d = super::lock_critical(&self.disseminating, "disseminating")?;
            let mut out = Vec::new();
            for (batch_id, entry) in d.iter_mut() {
                if entry.proof_queued {
                    continue;
                }
                let mut targets = Vec::new();
                for peer in &peers {
                    if entry.acks.contains_key(peer) {
                        continue;
                    }
                    let due = entry.sent_to.get(peer).is_none_or(|t| {
                        now.saturating_duration_since(*t) >= AVAILABILITY_REDISSEMINATION_COOLDOWN
                    });
                    if due {
                        entry.sent_to.insert(peer.clone(), now);
                        targets.push(peer.clone());
                    }
                }
                if !targets.is_empty() {
                    out.push((batch_id.clone(), targets));
                }
            }
            out
        };
        if to_send.is_empty() {
            return Ok(());
        }
        let batches_to_send: Vec<_> = {
            let stored = super::lock_or_recover(&self.batches, "batches");
            to_send
                .into_iter()
                .filter_map(|(id, targets)| stored.get(&id).cloned().map(|b| (id, b, targets)))
                .collect()
        };
        for (id, batch, targets) in batches_to_send {
            for peer in targets {
                self.send_availability(
                    &peer,
                    AvailabilityMessage {
                        message: Some(availability_message::Message::StoreRequest(StoreRequest {
                            batch_id: id.clone(),
                            batch: Some(batch.clone()),
                        })),
                    },
                );
            }
        }
        Ok(())
    }

    pub(super) fn redisseminate_to_peer(&self, peer: &str, now: Instant) {
        if let Err(err) = self.redisseminate_matching(Some(peer), now) {
            crate::diag::diag_eprintln!("AVAILABILITY peer {peer} redissemination failed: {err}");
        }
    }

    /// Makes a batch of what waits in the mempool and asks the others to store it (`AvailabilityModule`, the dissemination of a batch).
    pub(super) fn disseminate(&self) -> Result<(), String> {
        self.disseminate_inner(Instant::now(), false)
    }

    /// Same as [`Self::disseminate`] with an explicit monotonic timestamp for deterministic batch-wait testing.
    pub fn disseminate_at(&self, now: Instant) -> Result<(), String> {
        self.disseminate_inner(now, false)
    }

    /// Explicitly flushes a batch from the mempool immediately, bypassing the 300ms batch-creation wait.
    pub fn disseminate_now(&self) -> Result<(), String> {
        self.disseminate_inner(Instant::now(), true)
    }

    fn disseminate_inner(&self, now: Instant, force_flush: bool) -> Result<(), String> {
        use canton_bft_orderer::availability::{batch_id, sign_ack, Request as BatchRequest};
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
            availability_message, AvailabilityMessage, Batch, OrderingRequest, StoreRequest,
        };
        let (epoch, pending_proofs_len) = match super::lock_critical(&self.node, "node")?.as_ref() {
            Some(n) => (n.epoch_number(), n.pending_proofs_len()),
            None => return Ok(()),
        };
        self.prune_batches(epoch);
        self.redisseminate_matching(None, now)?;

        // [CANTON-NOTE: SEMANTICS] `AvailabilityModule.initiateMempoolPull` (`AvailabilityModule.scala:1704`):
        // bound in-flight availability batches to `maxBatchesPerBlockProposal * 2` (`32` by default).
        let disseminating_len = super::lock_critical(&self.disseminating, "disseminating")?.len();
        let max_in_flight = self
            .sequencing_parameters()
            .max_batches_per_proposal
            .saturating_mul(DISSEMINATE_AHEAD_MULTIPLIER);
        if disseminating_len + pending_proofs_len >= max_in_flight {
            return Ok(());
        }

        let requests: Vec<QueuedOrderRequest> = {
            let mut m = super::lock_or_recover(&self.mempool, "mempool");
            let (should_batch, expired_front) = m.should_create_batch(now, force_flush);
            if expired_front > 0 {
                crate::diag::diag_eprintln!(
                    "MEMPOOL dropped {expired_front} expired request(s) past latest BFT time"
                );
            }
            if !should_batch {
                return Ok(());
            }
            // [CANTON-NOTE: SEMANTICS] `MempoolState.dequeueForBatch` with the topology's limits: at most `maxRequestsInBatch` (32) requests whose
            // payloads together fit `maxRequestPayloadBytes` and whose `max_sequencing_time` is still ahead of the latest output BFT time.
            let (requests, expired_deq, oversized_dropped) = m.dequeue_for_batch(
                self.sequencing_parameters().max_requests_in_batch,
                MAX_REQUEST_PAYLOAD_BYTES,
            );
            if expired_deq > 0 {
                crate::diag::diag_eprintln!(
                    "MEMPOOL dropped {expired_deq} expired request(s) during batch dequeue"
                );
            }
            if oversized_dropped > 0 {
                crate::diag::diag_eprintln!(
                    "MEMPOOL dropped {oversized_dropped} request(s) bigger than {MAX_REQUEST_PAYLOAD_BYTES} bytes"
                );
            }
            if requests.is_empty() {
                return Ok(());
            }
            requests
        };
        let batch = Batch {
            ordering_requests: requests
                .iter()
                .map(|r| OrderingRequest {
                    trace_context: String::new(),
                    tag: r.tag.clone(),
                    message_id: r.message_id.clone(),
                    payload: r.payload.clone(),
                    ordering_start_instant: None,
                })
                .collect(),
            epoch_number: epoch,
        };
        let for_hash: Vec<BatchRequest> = requests
            .iter()
            .map(|r| BatchRequest {
                tag: r.tag.clone(),
                payload: r.payload.clone(),
            })
            .collect();
        let Ok(id) = batch_id(&for_hash, epoch, crate::PROTOCOL_VERSION as u32) else {
            return Ok(());
        };
        let Ok(own_ack) = sign_ack(
            &id,
            epoch,
            &self.member,
            &ed25519_dalek::SigningKey::from_bytes(&self.signing_seed),
            &self.fingerprint,
        ) else {
            return Ok(());
        };
        super::lock_or_recover(&self.batches, "batches").insert(id.0.clone(), batch.clone());
        self.save_batch_to_ord(&id.0, epoch, &batch)?;
        let peers: Vec<String> = {
            let mut p = super::lock_or_recover(&self.peer_senders, "peer_senders");
            p.retain(|_, s| !s.is_closed());
            p.keys().filter(|k| *k != &self.member).cloned().collect()
        };
        let sent_to: std::collections::BTreeMap<String, Instant> =
            peers.iter().map(|peer| (peer.clone(), now)).collect();
        {
            let mut d = super::lock_critical(&self.disseminating, "disseminating")?;
            let mut acks = std::collections::BTreeMap::new();
            acks.insert(self.member.clone(), own_ack);
            d.insert(
                id.0.clone(),
                super::Dissemination {
                    epoch,
                    acks,
                    proof_queued: false,
                    sent_to,
                },
            );
        }
        for peer in &peers {
            self.send_availability(
                peer,
                AvailabilityMessage {
                    message: Some(availability_message::Message::StoreRequest(StoreRequest {
                        batch_id: id.0.clone(),
                        batch: Some(batch.clone()),
                    })),
                },
            );
        }
        crate::diag::diag_eprintln!(
            "AVAILABILITY made a batch of {} request(s) for epoch {epoch} and asked {} peer(s) to store it",
            requests.len(),
            peers.len()
        );
        self.finish_dissemination(&id.0)
    }
}
