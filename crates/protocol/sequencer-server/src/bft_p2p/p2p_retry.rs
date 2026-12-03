//! BFT P2P startup quorum gating, bounded per-peer send retry, reconnect backoff,
//! and L11 client/receiver transport defaults (`U-74 S5`, resolving `U-73`).
//!
//! [CANTON-NOTE: SEMANTICS] Primary Canton `3.7.2` specifications:
//! - Genesis / startup quorum gating: `P2PNetworkOutModule.scala:695-744, 962-975`
//! - Bounded send retry (`5` retries, `2s..30s` jittered): `PekkoP2PGrpcNetworking.scala:45-58, 319-354, 480-529`
//!   and `BftBlockOrdererConfig.scala:386-390`
//! - Duplicate connection consolidation (`addSenderIfMissing`): `P2PGrpcConnectionManager.scala:164-187, 587-593`
//!   and `P2PGrpcConnectionState.scala:496-518, 762-791`
//! - L11 client keepalive, `10 MiB` gRPC limit, `5s` auth timeout, and exponential reconnect backoff:
//!   `ClientChannelBuilder.scala:50-56, 188-201`, `ServerConfig.scala:124, 292-297`,
//!   `P2PGrpcStreamingReceiver.scala:346, 376`, `P2PGrpcConnectionManager.scala:889-904`,
//!   and `BftBlockOrdererConfig.scala:494-501`

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
    bft_ordering_service_client::BftOrderingServiceClient, BftOrderingMessage, ProofOfAvailability,
};
use rand::Rng;

use super::{lock_or_recover, Consensus};

/// `BftBlockOrdererConfig.DefaultNetworkSendAttempts` (`5` retries after failed send).
pub const MAX_SEND_RETRIES: u32 = 5;

/// `BftBlockOrdererConfig.DefaultNetworkSendRetryMinimumDelay` (`2s`).
pub const SEND_RETRY_MIN_DELAY: Duration = Duration::from_secs(2);

/// `BftBlockOrdererConfig.DefaultNetworkSendRetryMaximumDelay` (`30s`).
pub const SEND_RETRY_MAX_DELAY: Duration = Duration::from_secs(30);

/// Per-peer cap on queued retry sends so a permanently unreachable peer cannot grow memory unboundedly.
pub const MAX_RETRY_QUEUE_PER_PEER: usize = 256;

/// `ServerConfig.defaultMaxInboundMessageSize` (`10 MiB`) for P2P client and server messages.
pub const P2P_MAX_GRPC_MESSAGE_SIZE: usize = crate::transport::MAX_INBOUND_MESSAGE_SIZE;

/// `KeepAliveClientConfig.time` (`40s`) on outgoing P2P gRPC channels (`ClientChannelBuilder.scala:50-56`).
pub const P2P_CLIENT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(40);

/// `KeepAliveClientConfig.timeout` (`15s`) on outgoing P2P gRPC channels.
pub const P2P_CLIENT_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(15);

/// `P2PGrpcStreamingReceiver.AuthenticationTimeout` (`5s`) for P2P handshake authentication.
pub const P2P_AUTH_TIMEOUT: Duration = Duration::from_secs(5);

/// `P2PConnectionManagementConfig.initialConnectionRetryDelay` (`500ms`).
pub const INITIAL_CONNECTION_RETRY_DELAY: Duration = Duration::from_millis(500);

/// `P2PConnectionManagementConfig.maxConnectionRetryDelay` (`120s` / `2m`).
pub const MAX_CONNECTION_RETRY_DELAY: Duration = Duration::from_secs(120);

/// `P2PConnectionManagementConfig.connectionRetryDelayMultiplier` (`2`).
pub const CONNECTION_RETRY_MULTIPLIER: u32 = 2;

/// `P2PConnectionManagementConfig.maxConnectionAttemptsBeforeWarning` (`30`).
pub const MAX_CONNECTION_ATTEMPTS_BEFORE_WARNING: u32 = 30;

/// Healthy stream duration required before resetting reconnect backoff after stream close.
pub const RECONNECT_BACKOFF_RESET_COOLDOWN: Duration = Duration::from_secs(5);

/// Builds a Tonic [`tonic::transport::Endpoint`] configured with Canton's P2P keepalive & connect defaults.
pub fn configure_p2p_endpoint(url: &str) -> Result<tonic::transport::Endpoint, String> {
    tonic::transport::Endpoint::from_shared(url.to_string())
        .map_err(|e| e.to_string())
        .map(|ep| {
            ep.connect_timeout(Duration::from_secs(10))
                .http2_keep_alive_interval(P2P_CLIENT_KEEPALIVE_INTERVAL)
                .keep_alive_timeout(P2P_CLIENT_KEEPALIVE_TIMEOUT)
                .keep_alive_while_idle(true)
        })
}

/// Wraps a P2P [`tonic::transport::Channel`] in [`BftOrderingServiceClient`] with Canton's `10 MiB`
/// inbound/outbound message limits (`P2P_MAX_GRPC_MESSAGE_SIZE`).
pub fn configure_bft_p2p_client(
    channel: tonic::transport::Channel,
) -> BftOrderingServiceClient<tonic::transport::Channel> {
    BftOrderingServiceClient::new(channel)
        .max_decoding_message_size(P2P_MAX_GRPC_MESSAGE_SIZE)
        .max_encoding_message_size(P2P_MAX_GRPC_MESSAGE_SIZE)
}

/// Exponential send-retry delay for attempt `1..=5` (`2s, 4s, 8s, 16s, 30s` with ±20% jitter,
/// clamped to `[SEND_RETRY_MIN_DELAY, SEND_RETRY_MAX_DELAY]`).
///
/// `jitter_permille` is in `800..=1200` (representing `0.8x..=1.2x`).
pub fn send_retry_backoff_with_permille(attempt: u32, jitter_permille: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(10);
    let min_ms = SEND_RETRY_MIN_DELAY.as_millis() as u64;
    let max_ms = SEND_RETRY_MAX_DELAY.as_millis() as u64;
    let base_ms = min_ms.saturating_mul(1u64 << shift).min(max_ms);
    let permille = u64::from(jitter_permille.clamp(800, 1_200));
    let jittered_ms = base_ms.saturating_mul(permille) / 1_000;
    Duration::from_millis(jittered_ms.clamp(min_ms, max_ms))
}

/// Samples a jittered send-retry backoff for attempt `1..=MAX_SEND_RETRIES`.
pub fn next_send_retry_delay(attempt: u32) -> Duration {
    let permille = rand::thread_rng().gen_range(800..=1_200);
    send_retry_backoff_with_permille(attempt, permille)
}

/// Exponential reconnect backoff (`500ms × 2^attempt` capped at `120s`, jittered to `[base/2, base)`,
/// matching `P2PGrpcConnectionManager.scala:889-904`).
#[derive(Debug, Clone, Default)]
pub struct ReconnectBackoff {
    attempt: u32,
}

impl ReconnectBackoff {
    pub fn new() -> Self {
        Self { attempt: 0 }
    }

    pub fn attempts(&self) -> u32 {
        self.attempt
    }

    /// Computes the next jittered reconnect delay using `jitter_permille` in `0..=999`,
    /// advancing the attempt counter.
    pub fn next_delay_with_permille(&mut self, jitter_permille: u32) -> Duration {
        let initial_ms = INITIAL_CONNECTION_RETRY_DELAY.as_millis() as u64;
        let max_ms = MAX_CONNECTION_RETRY_DELAY.as_millis() as u64;
        let factor = u64::from(CONNECTION_RETRY_MULTIPLIER)
            .checked_pow(self.attempt.min(16))
            .unwrap_or(u64::MAX);
        let base_ms = initial_ms.saturating_mul(factor).min(max_ms);
        let half_ms = base_ms / 2;
        let span_ms = base_ms.saturating_sub(half_ms);
        let permille = u64::from(jitter_permille.min(999));
        let jittered_ms = half_ms.saturating_add(span_ms.saturating_mul(permille) / 1_000);
        self.attempt = self.attempt.saturating_add(1);
        Duration::from_millis(jittered_ms.max(1))
    }

    /// Samples the next jittered reconnect delay and increments the attempt counter.
    pub fn next_delay(&mut self) -> Duration {
        let permille = rand::thread_rng().gen_range(0..1_000);
        self.next_delay_with_permille(permille)
    }

    /// Resets the backoff back to initial `500ms` base.
    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    /// Resets the backoff once an authenticated stream stayed healthy for at least `cooldown`.
    pub fn on_stream_closed(
        &mut self,
        open_duration: Duration,
        authenticated: bool,
        cooldown: Duration,
    ) {
        if authenticated && open_duration >= cooldown {
            self.reset();
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct QueuedPeerSend {
    message: BftOrderingMessage,
    retries_done: u32,
    next_retry_at: Instant,
}

/// Bounded per-peer retry queues for targeted P2P sends (`PekkoP2PGrpcNetworking.scala:319-354`).
#[derive(Debug, Default)]
pub(super) struct PeerRetryQueues {
    queues: BTreeMap<String, VecDeque<QueuedPeerSend>>,
}

impl PeerRetryQueues {
    pub(super) fn enqueue(&mut self, peer: &str, message: BftOrderingMessage, now: Instant) {
        let queue = self.queues.entry(peer.to_string()).or_default();
        if queue.len() >= MAX_RETRY_QUEUE_PER_PEER {
            queue.pop_front();
            crate::diag::diag_eprintln!(
                "BFT_P2P retry queue for {peer} reached cap ({MAX_RETRY_QUEUE_PER_PEER}); dropped oldest pending send"
            );
        }
        queue.push_back(QueuedPeerSend {
            message,
            retries_done: 0,
            next_retry_at: now + next_send_retry_delay(1),
        });
    }

    pub(super) fn pending_for_peer(&self, peer: &str) -> usize {
        self.queues.get(peer).map_or(0, VecDeque::len)
    }

    pub(super) fn clear(&mut self) {
        self.queues.clear();
    }

    /// Attempts delivery for due items (or all items for `peer_filter` when `force_due` is set on reconnect).
    pub(super) fn flush(
        &mut self,
        peer_filter: Option<&str>,
        force_due: bool,
        senders: &BTreeMap<String, tokio::sync::mpsc::Sender<BftOrderingMessage>>,
        now: Instant,
    ) -> usize {
        let target_peers: Vec<String> = match peer_filter {
            Some(peer) if self.queues.contains_key(peer) => vec![peer.to_string()],
            Some(_) => return 0,
            None => self.queues.keys().cloned().collect(),
        };
        let mut delivered = 0usize;
        for peer in target_peers {
            let Some(mut queue) = self.queues.remove(&peer) else {
                continue;
            };
            let sender = senders.get(&peer).filter(|s| !s.is_closed());
            let mut remaining = VecDeque::with_capacity(queue.len());
            while let Some(mut item) = queue.pop_front() {
                if !force_due && item.next_retry_at > now {
                    remaining.push_back(item);
                    continue;
                }
                if let Some(tx) = sender {
                    if tx.try_send(item.message.clone()).is_ok() {
                        delivered += 1;
                        continue;
                    }
                }
                item.retries_done = item.retries_done.saturating_add(1);
                if item.retries_done >= MAX_SEND_RETRIES {
                    crate::diag::diag_eprintln!(
                        "BFT_P2P send to {peer} dropped after {MAX_SEND_RETRIES} failed retries"
                    );
                } else {
                    item.next_retry_at = now + next_send_retry_delay(item.retries_done + 1);
                    remaining.push_back(item);
                }
            }
            if !remaining.is_empty() {
                self.queues.insert(peer, remaining);
            }
        }
        delivered
    }
}

/// Startup quorum gate state matching `P2PNetworkOutModule.scala:695-744, 962-975`.
///
/// [CANTON-NOTE: INVARIANT] `max_authenticated_including_self` is tracked monotonically so a transient
/// peer flap right at the quorum boundary never stalls startup once quorum has been reached.
#[derive(Debug)]
pub(super) struct QuorumGateState {
    pub(super) enabled: bool,
    pub(super) deferred_genesis_start: bool,
    pub(super) max_authenticated_including_self: usize,
    pub(super) availability_unblocked_logged: bool,
    pub(super) consensus_unblocked_logged: bool,
    pub(super) pending_startup_proofs: Vec<ProofOfAvailability>,
}

impl Default for QuorumGateState {
    fn default() -> Self {
        Self {
            enabled: false,
            deferred_genesis_start: false,
            max_authenticated_including_self: 1,
            availability_unblocked_logged: false,
            consensus_unblocked_logged: false,
            pending_startup_proofs: Vec::new(),
        }
    }
}

impl QuorumGateState {
    pub(super) fn observe(&mut self, current_including_self: usize, nodes_len: usize) {
        if current_including_self > self.max_authenticated_including_self {
            self.max_authenticated_including_self = current_including_self;
        }
        if !self.enabled {
            return;
        }
        let n = nodes_len.max(1);
        let weak = canton_bft_orderer::topology::weak_quorum_size(n);
        let strong = canton_bft_orderer::topology::strong_quorum_size(n);
        if self.max_authenticated_including_self >= weak && !self.availability_unblocked_logged {
            self.availability_unblocked_logged = true;
            crate::diag::diag_eprintln!(
                "BFT_P2P availability quorum unblocked: authenticated {}/{weak} (nodes={n})",
                self.max_authenticated_including_self
            );
        }
        if self.max_authenticated_including_self >= strong && !self.consensus_unblocked_logged {
            self.consensus_unblocked_logged = true;
            crate::diag::diag_eprintln!(
                "BFT_P2P consensus quorum unblocked: authenticated {}/{strong} (nodes={n})",
                self.max_authenticated_including_self
            );
        }
    }

    pub(super) fn is_availability_ready(&self, nodes_len: usize) -> bool {
        let weak = canton_bft_orderer::topology::weak_quorum_size(nodes_len.max(1));
        self.max_authenticated_including_self >= weak
    }

    pub(super) fn is_consensus_ready(&self, nodes_len: usize) -> bool {
        let strong = canton_bft_orderer::topology::strong_quorum_size(nodes_len.max(1));
        self.max_authenticated_including_self >= strong
    }
}

impl Consensus {
    /// Enables or disables startup quorum gating (`P2PNetworkOutModule.scala:695-744`).
    ///
    /// Standalone unit tests leave this disabled by default so synchronous single-node tests can
    /// drive `Consensus::tick()` directly; live `run-bft`/`bft-peer` and P2P servers enable it.
    pub fn set_quorum_gating(&self, enabled: bool) {
        {
            let mut gate = lock_or_recover(&self.quorum_gate, "quorum_gate");
            gate.enabled = enabled;
        }
        self.refresh_quorum_gates();
    }

    /// Returns whether startup quorum gating is currently enforced.
    pub fn quorum_gating_enabled(&self) -> bool {
        lock_or_recover(&self.quorum_gate, "quorum_gate").enabled
    }

    /// Counts `self` plus distinct authenticated peers currently present in the active ordering topology.
    pub fn authenticated_peers_in_topology_including_self(&self) -> usize {
        let nodes: BTreeSet<String> = lock_or_recover(&self.nodes, "nodes")
            .iter()
            .cloned()
            .collect();
        let mut distinct = BTreeSet::new();
        {
            let mut peers = lock_or_recover(&self.peer_senders, "peer_senders");
            peers.retain(|_, s| !s.is_closed());
            for peer in peers.keys() {
                if peer != &self.member && (nodes.is_empty() || nodes.contains(peer)) {
                    distinct.insert(peer.clone());
                }
            }
        }
        for peer in lock_or_recover(&self.incoming_peers, "incoming_peers").iter() {
            if peer != &self.member && (nodes.is_empty() || nodes.contains(peer)) {
                distinct.insert(peer.clone());
            }
        }
        distinct.len() + 1
    }

    /// Updates monotonic peak authenticated node count and logs availability/consensus unblock transitions.
    pub(super) fn refresh_quorum_gates(&self) {
        let nodes_len = lock_or_recover(&self.nodes, "nodes").len().max(1);
        let auth_including_self = self.authenticated_peers_in_topology_including_self();
        let mut gate = lock_or_recover(&self.quorum_gate, "quorum_gate");
        gate.observe(auth_including_self, nodes_len);
    }

    /// Returns whether authenticated peers (`self + distinct peers`) meet `weak_quorum_size(nodes.len())`.
    pub fn is_availability_quorum_ready(&self) -> bool {
        self.refresh_quorum_gates();
        let nodes_len = lock_or_recover(&self.nodes, "nodes").len().max(1);
        lock_or_recover(&self.quorum_gate, "quorum_gate").is_availability_ready(nodes_len)
    }

    /// Returns whether authenticated peers (`self + distinct peers`) meet `strong_quorum_size(nodes.len())`.
    pub fn is_consensus_quorum_ready(&self) -> bool {
        self.refresh_quorum_gates();
        let nodes_len = lock_or_recover(&self.nodes, "nodes").len().max(1);
        lock_or_recover(&self.quorum_gate, "quorum_gate").is_consensus_ready(nodes_len)
    }

    pub(super) fn mark_deferred_genesis_start(&self) {
        lock_or_recover(&self.quorum_gate, "quorum_gate").deferred_genesis_start = true;
    }

    pub(super) fn take_deferred_genesis_start(&self) -> bool {
        let mut gate = lock_or_recover(&self.quorum_gate, "quorum_gate");
        std::mem::take(&mut gate.deferred_genesis_start)
    }

    pub(super) fn push_pending_startup_proof(&self, proof: ProofOfAvailability) {
        let mut gate = lock_or_recover(&self.quorum_gate, "quorum_gate");
        if gate.pending_startup_proofs.len() < canton_bft_orderer::node::MAX_PENDING_PROOFS {
            gate.pending_startup_proofs.push(proof);
        }
    }

    pub(super) fn take_pending_startup_proofs(&self) -> Vec<ProofOfAvailability> {
        let mut gate = lock_or_recover(&self.quorum_gate, "quorum_gate");
        std::mem::take(&mut gate.pending_startup_proofs)
    }

    /// Sends `message` to `peer` immediately if an open sender exists and accepts it,
    /// otherwise enqueues it in the bounded retry queue (`MAX_SEND_RETRIES = 5`, `2s..30s`).
    pub fn send_to_peer_or_retry(&self, peer: &str, message: BftOrderingMessage) -> bool {
        self.send_to_peer_or_retry_at(peer, message, Instant::now())
    }

    /// Deterministic-clock version of [`Self::send_to_peer_or_retry`].
    pub fn send_to_peer_or_retry_at(
        &self,
        peer: &str,
        message: BftOrderingMessage,
        now: Instant,
    ) -> bool {
        let target = {
            let mut peers = lock_or_recover(&self.peer_senders, "peer_senders");
            peers.retain(|_, s| !s.is_closed());
            peers.get(peer).cloned()
        };
        if let Some(sender) = target {
            match sender.try_send(message) {
                Ok(()) => return true,
                Err(tokio::sync::mpsc::error::TrySendError::Full(msg))
                | Err(tokio::sync::mpsc::error::TrySendError::Closed(msg)) => {
                    lock_or_recover(&self.peer_retry_queues, "peer_retry_queues")
                        .enqueue(peer, msg, now);
                    return false;
                }
            }
        }
        lock_or_recover(&self.peer_retry_queues, "peer_retry_queues").enqueue(peer, message, now);
        false
    }

    /// Flushes any due retry queue entries across all connected peers (`tick_at` driver).
    pub fn flush_peer_retries_at(&self, now: Instant) -> usize {
        let senders = {
            let mut peers = lock_or_recover(&self.peer_senders, "peer_senders");
            peers.retain(|_, s| !s.is_closed());
            peers.clone()
        };
        lock_or_recover(&self.peer_retry_queues, "peer_retry_queues")
            .flush(None, false, &senders, now)
    }

    /// Immediately flushes all queued retry entries for `peer` once a stream connects/re-registers.
    pub fn flush_peer_retries_for(&self, peer: &str, now: Instant) -> usize {
        let senders = {
            let mut peers = lock_or_recover(&self.peer_senders, "peer_senders");
            peers.retain(|_, s| !s.is_closed());
            peers.clone()
        };
        lock_or_recover(&self.peer_retry_queues, "peer_retry_queues").flush(
            Some(peer),
            true,
            &senders,
            now,
        )
    }

    /// Number of currently queued retry messages waiting for `peer`.
    pub fn pending_retry_count(&self, peer: &str) -> usize {
        lock_or_recover(&self.peer_retry_queues, "peer_retry_queues").pending_for_peer(peer)
    }

    /// Returns whether `member` currently has a live outbound or incoming bidirectional sender.
    pub fn has_active_stream_for(&self, member: &str) -> bool {
        let mut peers = lock_or_recover(&self.peer_senders, "peer_senders");
        peers.retain(|_, s| !s.is_closed());
        if peers.contains_key(member) {
            return true;
        }
        drop(peers);
        let mut inc = lock_or_recover(&self.incoming_senders, "incoming_senders");
        inc.retain(|_, s| !s.is_closed());
        inc.contains_key(member)
    }

    /// Atomically registers an outgoing stream for `member` only if no live stream already exists
    /// (`P2PGrpcConnectionState.addSenderIfMissing`, `P2PGrpcConnectionState.scala:496-518`).
    pub fn try_register_outgoing_stream(
        &self,
        member: &str,
        sender: tokio::sync::mpsc::Sender<BftOrderingMessage>,
    ) -> bool {
        let won = {
            let mut peers = lock_or_recover(&self.peer_senders, "peer_senders");
            peers.retain(|_, s| !s.is_closed());
            if peers.contains_key(member) {
                false
            } else {
                peers.insert(member.to_string(), sender.clone());
                true
            }
        };
        if !won {
            return false;
        }
        self.add_sender(sender);
        self.refresh_quorum_gates();
        self.flush_peer_retries_for(member, Instant::now());
        self.redisseminate_to_peer(member, Instant::now());
        true
    }

    /// Atomically registers an incoming stream for `member` only if no live stream already exists
    /// (`P2PGrpcConnectionManager.scala:587-593`). Returns `false` if a duplicate active stream won.
    pub fn try_register_incoming_stream(
        &self,
        member: &str,
        sender: tokio::sync::mpsc::Sender<BftOrderingMessage>,
    ) -> bool {
        let won = {
            let mut peers = lock_or_recover(&self.peer_senders, "peer_senders");
            peers.retain(|_, s| !s.is_closed());
            if peers.contains_key(member) {
                false
            } else {
                peers.insert(member.to_string(), sender.clone());
                true
            }
        };
        if !won {
            return false;
        }
        {
            let mut inc = lock_or_recover(&self.incoming_senders, "incoming_senders");
            inc.retain(|_, s| !s.is_closed());
            inc.insert(member.to_string(), sender.clone());
        }
        self.record_incoming_peer(member);
        self.add_sender(sender);
        self.refresh_quorum_gates();
        self.flush_peer_retries_for(member, Instant::now());
        self.redisseminate_to_peer(member, Instant::now());
        true
    }

    /// Returns `true` if this node is starting at genesis (epoch 0 with no persisted epoch/policy > 0
    /// and no ordered output yet), matching `P2PNetworkOutModule.isGenesis`.
    pub(super) fn is_genesis_startup(&self) -> Result<bool, String> {
        let saved_epoch = super::lock_critical(&self.persisted_epoch, "persisted_epoch")?
            .as_ref()
            .map(|e| e.epoch_number);
        let saved_policy = super::lock_critical(&self.persisted_policy, "persisted_policy")?
            .as_ref()
            .map(|p| p.epoch_number);
        let latest_output = self.lock_output()?.latest_output;
        Ok(saved_epoch.unwrap_or(0) == 0
            && saved_policy.unwrap_or(0) == 0
            && latest_output.is_none())
    }

    /// Drains any availability proofs that reached weak quorum before consensus unblocked.
    pub(super) fn drain_pending_startup_proofs(
        &self,
        node: &mut canton_bft_orderer::node::ConsensusNode,
    ) {
        for proof in self.take_pending_startup_proofs() {
            if let Err(full) = node.queue_proof(proof) {
                crate::diag::diag_eprintln!(
                    "BFT_P2P startup proof queue full ({}/{}): backpressure active",
                    full.queued,
                    full.limit
                );
                break;
            }
        }
    }

    /// Disseminates mempool requests once availability weak quorum is reached even while consensus
    /// is still waiting for strong quorum (`P2PNetworkOutModule.scala:708-720`).
    pub(super) fn disseminate_pre_consensus(&self, now: Instant) -> Result<(), String> {
        use canton_bft_orderer::availability::{batch_id, sign_ack, Request as BatchRequest};
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
            availability_message, AvailabilityMessage, Batch, OrderingRequest, StoreRequest,
        };
        let epoch = self.last_known_epoch()?;
        let max_in_flight = self
            .sequencing_parameters()
            .max_batches_per_proposal
            .saturating_mul(super::DISSEMINATE_AHEAD_MULTIPLIER);
        let disseminating_len = super::lock_critical(&self.disseminating, "disseminating")?.len();
        if disseminating_len >= max_in_flight {
            return Ok(());
        }
        let requests = {
            let mut m = lock_or_recover(&self.mempool, "mempool");
            let (should_batch, _) = m.should_create_batch(now, false);
            if !should_batch {
                return Ok(());
            }
            let (reqs, _, _) = m.dequeue_for_batch(
                self.sequencing_parameters().max_requests_in_batch,
                super::batch_limits::MAX_REQUEST_PAYLOAD_BYTES,
            );
            if reqs.is_empty() {
                return Ok(());
            }
            reqs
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
        lock_or_recover(&self.batches, "batches").insert(id.0.clone(), batch.clone());
        self.save_batch_to_ord(&id.0, epoch, &batch)?;
        let peers: Vec<String> = {
            let mut p = lock_or_recover(&self.peer_senders, "peer_senders");
            p.retain(|_, s| !s.is_closed());
            p.keys().filter(|k| *k != &self.member).cloned().collect()
        };
        let sent_to: BTreeMap<String, Instant> =
            peers.iter().map(|peer| (peer.clone(), now)).collect();
        {
            let mut d = super::lock_critical(&self.disseminating, "disseminating")?;
            let mut acks = BTreeMap::new();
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
        self.finish_dissemination(&id.0)
    }
}
