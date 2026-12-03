//! The p2p endpoint of a Rust BFT orderer node (U-49 B2b): what the other sequencers of the synchronizer connect to.
//!
//! [CANTON-NOTE: SEMANTICS] Source: `BftBlockOrderer.scala` (the p2p server), `bindings/p2p/grpc/authentication/*`. The endpoint serves two services on one port: the
//! sequencer's `SequencerAuthenticationService` (so the orderers need not know the sequencers' API endpoints) and the `BftOrderingService` (`Receive`, a stream
//! each way). A peer that connects has to be authenticated as a **sequencer**: it answers the challenge of the authentication service with its sequencer
//! authentication key (the key its `OwnerToKeyMapping` in the synchronizer's topology lists) and sends the token with each call (`memberid`, `authtoken-bin`).
use crate::onboarding::Registry;
use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::BftOrderingMessage;
use state_transfer::CatchUp;
pub use batch_limits::{MAX_REQUESTS_IN_BATCH, MAX_REQUEST_PAYLOAD_BYTES};
pub use epoch_topology::{OrderingTopologyAt, OrderingTopologySource};
pub use state_transfer_server::{block_transfer_request_of, StateTransferVersion};
use std::sync::Arc;

mod batch_limits;
mod catchup_detector;
mod dissemination;
mod epoch_store;
mod epoch_topology;
mod mempool;
pub mod metrics;
mod onboarding_snapshot;
mod ordering;
mod p2p_retry;
mod pbft_cache;
mod peer_manager;
mod registry;
mod retransmission_scheduler;
mod retransmission_server;
mod state_transfer;
mod state_transfer_server;
mod storage;
#[cfg(test)]
mod tests;
mod transport;

pub use canton_bft_orderer::config::BftOrdererConfig;
pub use metrics::{BftHealthStatus, BftMetricsSnapshot, NonComplianceType, OutboundSendFilter};

pub use mempool::{
    OrderRequestRejection, OrderRequestSpec, AVAILABILITY_REDISSEMINATION_COOLDOWN,
    DISSEMINATE_AHEAD_MULTIPLIER, MAX_BATCH_CREATION_WAIT, MIN_REQUESTS_FOR_BATCH,
    OUTPUT_FETCH_BASE_TIMEOUT, OUTPUT_FETCH_HOW_MANY_RECIPIENTS, OUTPUT_FETCH_TIMEOUT_MAX_MS,
    OUTPUT_FETCH_TIMEOUT_MIN_MS,
};

pub use p2p_retry::{
    configure_bft_p2p_client, configure_p2p_endpoint, next_send_retry_delay,
    send_retry_backoff_with_permille, ReconnectBackoff, CONNECTION_RETRY_MULTIPLIER,
    INITIAL_CONNECTION_RETRY_DELAY, MAX_CONNECTION_ATTEMPTS_BEFORE_WARNING,
    MAX_CONNECTION_RETRY_DELAY, MAX_RETRY_QUEUE_PER_PEER, MAX_SEND_RETRIES, P2P_AUTH_TIMEOUT,
    P2P_CLIENT_KEEPALIVE_INTERVAL, P2P_CLIENT_KEEPALIVE_TIMEOUT, P2P_MAX_GRPC_MESSAGE_SIZE,
    RECONNECT_BACKOFF_RESET_COOLDOWN, SEND_RETRY_MAX_DELAY, SEND_RETRY_MIN_DELAY,
};
pub use peer_manager::{
    BftClientTls, BftPeerConfig, BftPeerManager, BftServerTls, PeerConnState,
    PeerEndpointStatusView,
};
pub use registry::{mediator_groups_of, registry_of, sequencer_registry};
pub use retransmission_scheduler::{
    build_missing_pre_prepare_status, NodeRoundRobin, RetransmissionScheduler,
    END_OF_EPOCH_RETRANSMISSION_REQUEST_PERIOD, MAX_MISSING_PRE_PREPARE_PEERS,
    RETRANSMISSION_REQUEST_PERIOD,
};
pub use retransmission_server::{
    RetransmissionRateLimiter, MAX_CERTIFICATES_PER_RETRANSMISSION_RESPONSE,
};
pub use transport::{
    build_peer_manager, dispatch_p2p_message, handle_availability_signed_message, serve,
    serve_with_options, serve_with_shutdown, verify_signed_message, BftServeOptions, Outgoing,
    P2pService,
};

/// [CANTON-NOTE: INVARIANT] Two mutex-poison tiers in `bft_p2p`:
/// - `lock_or_recover`: strictly for benign diagnostics/caches (`senders`, `peer_senders`,
///   `incoming_peers`, `incoming_senders`, `peer_retry_queues`, `quorum_gate`, `batches`,
///   `recent_pbft`, `store_quota`, `last_status`, `last_prune`, `mempool`, `sink`,
///   `block_end_sink`, `nodes`, `BftPeerManager::{endpoints, incoming_members, incoming_streams}`).
/// - `lock_critical`: invariant-critical consensus, catch-up, output, and persistence state
///   (`node`, `output`, `pending`, `replay`, `store`, `persisted_policy`, `persisted_epoch`,
///   `saved_epoch_started`, `ord_store`, `policy_file`, `last_policy_epoch`, `catchup`,
///   `ready_policy`, `disseminating`, `snapshot_meta`); poisoning MUST fail loudly rather than
///   continue with torn state.
fn lock_or_recover<'a, T>(
    mutex: &'a std::sync::Mutex<T>,
    label: &str,
) -> std::sync::MutexGuard<'a, T> {
    mutex.lock().unwrap_or_else(|e| {
        crate::diag::diag_eprintln!("BFT_P2P {label} lock poisoned; recovering inner state");
        e.into_inner()
    })
}

pub(super) fn lock_critical<'a, T>(
    mutex: &'a std::sync::Mutex<T>,
    label: &str,
) -> Result<std::sync::MutexGuard<'a, T>, String> {
    mutex.lock().map_err(|_| {
        let msg = format!("BFT_P2P {label} lock poisoned");
        crate::diag::diag_eprintln!("{msg}");
        msg
    })
}

/// A request of a block the orderer decided, in the order of the block, with the time the orderer gave it (what `BlockFormat.OrderedRequest` carries).
pub struct OutputRequest {
    pub block: i64,
    pub time_micros: i64,
    /// `send` or `acknowledge`.
    pub tag: String,
    pub body: Vec<u8>,
    /// The sequencer that led the block (the traffic of its requests is accounted to it).
    pub orderer: String,
}

/// Where the requests of the decided blocks go (a sequencer that applies them).
pub type OutputSink = Arc<dyn Fn(OutputRequest) + Send + Sync>;

/// Called after all requests of an ordered block are handed to [`OutputSink`] with `(block, base_block_time, tick_topology_at_least)`:
/// returns whether topology changes are still pending past epoch end for the next epoch.
pub type BlockEndSink = Arc<dyn Fn(i64, i64, Option<i64>) -> bool + Send + Sync>;

/// A batch this node made and has asked the others to store: the acks it has, until there are enough for a proof of availability (`DisseminationProtocolState`).
struct Dissemination {
    epoch: i64,
    acks: std::collections::BTreeMap<
        String,
        canton_proto::com::digitalasset::canton::crypto::v30::Signature,
    >,
    proof_queued: bool,
    /// Per-peer timestamp of the last `StoreRequest` send (`DisseminationStatus.sentToLast`).
    sent_to: std::collections::BTreeMap<String, std::time::Instant>,
}

/// The output stage of the orderer (`OutputModule` and `OutputFetchProtocolState`): the blocks wait here until all the batches they name are at hand.
#[derive(Default)]
struct OutputState {
    waiting: std::collections::VecDeque<(
        i64,
        i64,
        i64,
        bool,
        String,
        Vec<canton_bft_orderer::node::BatchRef>,
    )>,
    asked: std::collections::BTreeMap<Vec<u8>, mempool::OutputBatchFetchState>,
    current_epoch: Option<i64>,
    epoch_could_alter_topology: bool,
    pending_next_epoch_topology: bool,
    latest_topology_tx_ts: Option<i64>,
    /// Blocks up to this number were already emitted to `sink` before restart (`ord_metadata_output_blocks`).
    restored_last_output_block: Option<i64>,
    restored_last_bft_time: Option<i64>,
    epoch_boundary_bft_time: Option<i64>,
    /// Latest output block observed `(epoch_number, block_number, bft_ts_micros)` for pruning status.
    latest_output: Option<(i64, i64, i64)>,
    /// Batch IDs pre-fetched via `Event::BlockStarted` per block number (`OutputModule.earlyFetchedBatchesForBlock`),
    /// cleaned up once the block passes output even if replaced by an empty view-change block.
    early_fetch_blocks: std::collections::BTreeMap<i64, Vec<Vec<u8>>>,
    /// True while `waiting.len()` exceeds the output backpressure pause threshold until it drains
    /// below the resume threshold (`OutputModule.scala:1351-1370`).
    backpressure_active: bool,
}

/// The consensus of this node and the streams it sends on (B3, B4): what the incoming messages are given to and what the node sends goes out through.
///
/// [CANTON-NOTE: SEMANTICS] A node that joins a running cluster does not know which epoch the peers are in or where it started. It learns it from the first
/// `PrePrepare` of an epoch it sees: the canonical commit set of a leader's first block holds the commits of the **last block of the epoch before**
/// (`doc/slices/BFT-CONSENSUS-SPEC.md` 3.2), so the epoch starts one block after it. The epoch length is given or the default (`segmentLength` 10 per node).
pub struct Consensus {
    node: std::sync::Mutex<Option<canton_bft_orderer::node::ConsensusNode>>,
    senders: std::sync::Mutex<Vec<tokio::sync::mpsc::Sender<BftOrderingMessage>>>,
    member: String,
    signing_seed: [u8; 32],
    fingerprint: String,
    epoch_length: Option<i64>,
    /// The nodes of the synchronizer, refreshed from its topology before the node starts.
    nodes: Arc<std::sync::Mutex<Vec<String>>>,
    /// Whether the first non-empty topology seen by `set_nodes` excluded `self.member` (pre-onboarding fresh join).
    joined_without_initial_membership: std::sync::atomic::AtomicBool,
    initial_nodes_recorded: std::sync::atomic::AtomicBool,
    /// The keys of the sequencers, to check the acks of the batches a proposal carries.
    registry: Arc<Registry>,
    /// Messages that came before the node knew its epoch (a retransmission can start mid-epoch): they are replayed when it starts.
    pending: std::sync::Mutex<Vec<SignedMessage>>,
    /// Where this node writes what it signed (`persist_to`): one hex line per consensus message.
    store: std::sync::Mutex<Option<(std::path::PathBuf, std::fs::File, i64)>>,
    /// Optional PostgreSQL `ord_*` persistence store.
    ord_store: std::sync::Mutex<Option<Arc<crate::ord_store::OrdStore>>>,
    /// Epoch recovered from `ord_epochs`, when resuming from PostgreSQL.
    persisted_epoch: std::sync::Mutex<Option<crate::ord_store::OrdEpoch>>,
    saved_epoch_started: std::sync::Mutex<i64>,
    /// Recent PBFT messages by `(epoch, block)`: journal deduplication, and what `BlockOrdered` promotes into `ord_pbft_messages_completed`.
    recent_pbft: std::sync::Mutex<pbft_cache::RecentPbft>,
    /// The highest epoch each peer was seen in, to tell when this node is far enough behind to catch up by state transfer (U-71).
    peer_epochs: std::sync::Mutex<catchup_detector::PeerEpochs>,
    /// The commit certificates of the completed epochs, kept next to the state file to answer a peer's state transfer (U-71).
    epoch_files: std::sync::Mutex<Option<epoch_store::EpochFiles>>,
    retained_epochs: std::sync::atomic::AtomicUsize,
    /// The storage failure that stopped consensus (U-74 S5): set once, cleared only by a restart.
    storage_fault: std::sync::Mutex<Option<String>>,
    /// Where the next epochs' ordering topology comes from (U-74 S6); with it an epoch starts only once the output has its predecessor's end.
    sequencer_group_source: std::sync::Mutex<Option<epoch_topology::OrderingTopologySource>>,
    /// The sequencing parameters of the current epoch, from the topology (U-74 S9).
    sequencing_params: std::sync::Mutex<canton_bft_orderer::sequencing_parameters::SequencingParameters>,
    /// The epoch whose last block the output has, and the topology activation time at its end, until consensus starts the next one.
    pending_epoch_start: std::sync::Mutex<Option<(i64, i64)>>,
    /// Per-peer token-bucket rate limiter for incoming retransmission requests (`BftNodeRateLimiter`).
    retransmitted_to: std::sync::Mutex<retransmission_server::RetransmissionRateLimiter>,
    /// Periodic status cadence (`3s` / `500ms` / epoch-start) and round-robin peer selector (`RetransmissionsManager`).
    retransmission_scheduler: std::sync::Mutex<retransmission_scheduler::RetransmissionScheduler>,
    /// What this node signed before it was restarted, put back when it starts.
    replay: std::sync::Mutex<Vec<SignedMessage>>,
    /// The leader selection state a node kept in its state file (`persist_to`), the file it is written to, and the epoch it was last written for.
    persisted_policy: std::sync::Mutex<Option<canton_bft_orderer::blacklist::PolicyState>>,
    policy_file: std::sync::Mutex<Option<std::path::PathBuf>>,
    last_policy_epoch: std::sync::Mutex<i64>,
    /// The stream to each peer by its identity (learned from the answer headers of the stream this node opened to it): a reply goes to the one that asked.
    peer_senders: std::sync::Mutex<std::collections::BTreeMap<String, tokio::sync::mpsc::Sender<BftOrderingMessage>>>,
    /// Authenticated peers currently connected via incoming `BftOrderingService::Receive` streams (`P2PNetworkOutModule`).
    incoming_peers: std::sync::Mutex<std::collections::BTreeSet<String>>,
    /// Server-side response-stream senders for incoming `BftOrderingService::Receive` connections (`P2PGrpcConnectionState`).
    incoming_senders: std::sync::Mutex<
        std::collections::BTreeMap<String, tokio::sync::mpsc::Sender<BftOrderingMessage>>,
    >,
    /// Bounded per-peer retry queues for failed/disconnected targeted P2P sends (L5).
    peer_retry_queues: std::sync::Mutex<p2p_retry::PeerRetryQueues>,
    /// Startup weak/strong quorum gating state (L5, `P2PNetworkOutModule.scala:695-744`).
    quorum_gate: std::sync::Mutex<p2p_retry::QuorumGateState>,
    /// The batches this node stores for the others (`StoreRequest`), by batch id (`AvailabilityStore`).
    batches: std::sync::Mutex<std::collections::BTreeMap<Vec<u8>, canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::Batch>>,
    /// When the stored batches were last pruned.
    last_prune: std::sync::Mutex<std::time::Instant>,
    /// The batches each peer had this node store that are not ordered yet (`DisseminationQuotas`), by peer.
    store_quota: std::sync::Mutex<std::collections::BTreeMap<String, std::collections::BTreeSet<Vec<u8>>>>,
    /// The requests this node's sequencer was sent and that wait to be made into a batch (`MempoolState`).
    mempool: std::sync::Mutex<mempool::MempoolState>,
    /// The batches this node disseminates, by batch id.
    disseminating: std::sync::Mutex<std::collections::BTreeMap<Vec<u8>, Dissemination>>,
    /// The sequencer that takes the requests of the blocks, when this node has one.
    sink: std::sync::Mutex<Option<OutputSink>>,
    /// Called at the end of each decided block to emit any post-ordering topology ticks and report pending changes.
    block_end_sink: std::sync::Mutex<Option<BlockEndSink>>,
    /// The output stage: blocks whose batches are being collected, in block order, and when each batch was last asked for.
    output: std::sync::Mutex<OutputState>,
    /// Held while blocks are let out (`release_output`), so one block goes to the sequencer once and in order whichever thread (consensus,
    /// a batch response, a state transfer) lets them out.
    output_release: std::sync::Mutex<()>,
    /// A state transfer in progress: the node learned an epoch later than the one its state is for and fetches the epochs between (U-52).
    catchup: std::sync::Mutex<Option<CatchUp>>,
    /// The leader selection state a finished state transfer produced, for the node that starts next.
    ready_policy: std::sync::Mutex<Option<canton_bft_orderer::blacklist::PolicyState>>,
    /// The view change timeout of the official nodes (their `view-change-timeout-override`), in milliseconds; none means the defaults.
    view_change_timeout_ms: Option<u64>,
    /// Bounded historic epoch, block, leader policy, and certificate metadata for snapshot
    /// export and onboarding (`SequencerSnapshotAdditionalInfoProvider`, U-74 L9b).
    snapshot_meta: std::sync::Mutex<onboarding_snapshot::SnapshotMeta>,
    started: std::time::Instant,
    last_status: std::sync::Mutex<Option<std::time::Instant>>,
    performance_metrics_enabled: std::sync::atomic::AtomicBool,
    config: std::sync::Mutex<canton_bft_orderer::config::BftOrdererConfig>,
    metrics: metrics::BftMetrics,
    health: metrics::BftHealth,
    workflow_blacklists: std::sync::Mutex<metrics::WorkflowBlacklistState>,
    outbound_send_filter: std::sync::Mutex<Option<metrics::OutboundSendFilter>>,
}

/// `BftBlockOrdererConfig.DefaultMaxMempoolQueueSize`: the requests waiting to be made into batches.
pub const MAX_MEMPOOL_QUEUE_SIZE: usize = 10 * 1_024;

/// `BftBlockOrdererConfig.DefaultAvailabilityMaxNonOrderedBatchesPerNode`: the batches a peer may have this node store before they are ordered.
pub const MAX_NON_ORDERED_BATCHES_PER_NODE: usize = 1_000;

type SignedMessage = canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::SignedMessage;

/// Decodes `(epoch_number, block_number, view_number, discriminator)` from a signed `ConsensusMessage`.
pub fn pbft_discriminator(signed: &SignedMessage) -> Option<(i64, i64, i64, i16)> {
    use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
        consensus_message::Message, ConsensusMessage,
    };
    let inner = canton_bft_orderer::wire::unwrap_versioned(&signed.message, 30).ok()?;
    let msg = canton_proto::depth::decode::<ConsensusMessage>(inner.as_slice()).ok()?;
    let meta = msg.block_metadata?;
    let disc = match msg.message? {
        Message::PrePrepare(_) => 0,
        Message::Prepare(_) => 1,
        Message::Commit(_) => 2,
        Message::ViewChange(_) => 3,
        Message::NewView(_) => 4,
    };
    Some((meta.epoch_number, meta.block_number, msg.view_number, disc))
}

impl Consensus {
    /// A node that starts when it sees the epoch the peers are in (`epoch_length`: the length of an epoch, `None` for ten blocks per node).
    pub fn new(
        member: String,
        signing_seed: [u8; 32],
        fingerprint: String,
        epoch_length: Option<i64>,
        registry: Arc<Registry>,
    ) -> Self {
        Self::build_with_config(
            member,
            signing_seed,
            fingerprint,
            epoch_length,
            registry,
            canton_bft_orderer::config::BftOrdererConfig::default(),
            // [CANTON-NOTE: WHY] `Consensus::new` keeps `performance_metrics_enabled` false until
            // enabled via Admin RPC or `with_config` so `bft_admin_and_tls` defaults remain stable.
            false,
        )
    }

    /// Constructs [`Consensus`] with explicit [`BftOrdererConfig`] knobs.
    pub fn with_config(
        member: String,
        signing_seed: [u8; 32],
        fingerprint: String,
        epoch_length: Option<i64>,
        registry: Arc<Registry>,
        config: canton_bft_orderer::config::BftOrdererConfig,
    ) -> Self {
        let perf_enabled = config.enable_performance_metrics;
        Self::build_with_config(
            member,
            signing_seed,
            fingerprint,
            epoch_length,
            registry,
            config,
            perf_enabled,
        )
    }

    fn build_with_config(
        member: String,
        signing_seed: [u8; 32],
        fingerprint: String,
        epoch_length: Option<i64>,
        registry: Arc<Registry>,
        config: canton_bft_orderer::config::BftOrdererConfig,
        perf_enabled: bool,
    ) -> Self {
        let view_change_timeout_ms = config.view_change_timeout_override_ms;
        let extra_retrans =
            config.consensus_extra_allowed_retransmission_requests_per_second as f64;
        Self {
            node: std::sync::Mutex::new(None),
            senders: std::sync::Mutex::new(Vec::new()),
            member,
            signing_seed,
            fingerprint,
            epoch_length,
            nodes: Arc::new(std::sync::Mutex::new(Vec::new())),
            joined_without_initial_membership: std::sync::atomic::AtomicBool::new(false),
            initial_nodes_recorded: std::sync::atomic::AtomicBool::new(false),
            registry,
            pending: std::sync::Mutex::new(Vec::new()),
            persisted_policy: std::sync::Mutex::new(None),
            policy_file: std::sync::Mutex::new(None),
            last_policy_epoch: std::sync::Mutex::new(-1),
            peer_senders: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            incoming_peers: std::sync::Mutex::new(std::collections::BTreeSet::new()),
            incoming_senders: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            peer_retry_queues: std::sync::Mutex::new(p2p_retry::PeerRetryQueues::default()),
            quorum_gate: std::sync::Mutex::new(p2p_retry::QuorumGateState::default()),
            batches: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            last_prune: std::sync::Mutex::new(std::time::Instant::now()),
            store_quota: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            mempool: std::sync::Mutex::new(mempool::MempoolState::default()),
            disseminating: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            sink: std::sync::Mutex::new(None),
            block_end_sink: std::sync::Mutex::new(None),
            output: std::sync::Mutex::new(OutputState::default()),
            output_release: std::sync::Mutex::new(()),
            catchup: std::sync::Mutex::new(None),
            ready_policy: std::sync::Mutex::new(None),
            view_change_timeout_ms,
            store: std::sync::Mutex::new(None),
            ord_store: std::sync::Mutex::new(None),
            persisted_epoch: std::sync::Mutex::new(None),
            saved_epoch_started: std::sync::Mutex::new(-1),
            recent_pbft: std::sync::Mutex::new(pbft_cache::RecentPbft::default()),
            peer_epochs: std::sync::Mutex::new(catchup_detector::PeerEpochs::default()),
            epoch_files: std::sync::Mutex::new(None),
            retained_epochs: std::sync::atomic::AtomicUsize::new(
                epoch_store::DEFAULT_RETAINED_EPOCHS,
            ),
            retransmitted_to: std::sync::Mutex::new(
                retransmission_server::RetransmissionRateLimiter::with_extra_rps(extra_retrans),
            ),
            retransmission_scheduler: std::sync::Mutex::new(
                retransmission_scheduler::RetransmissionScheduler::new(),
            ),
            storage_fault: std::sync::Mutex::new(None),
            sequencer_group_source: std::sync::Mutex::new(None),
            sequencing_params: std::sync::Mutex::new(
                canton_bft_orderer::sequencing_parameters::SequencingParameters::default(),
            ),
            pending_epoch_start: std::sync::Mutex::new(None),
            replay: std::sync::Mutex::new(Vec::new()),
            snapshot_meta: std::sync::Mutex::new(onboarding_snapshot::SnapshotMeta::default()),
            started: std::time::Instant::now(),
            last_status: std::sync::Mutex::new(None),
            performance_metrics_enabled: std::sync::atomic::AtomicBool::new(perf_enabled),
            config: std::sync::Mutex::new(config),
            metrics: metrics::BftMetrics::default(),
            health: metrics::BftHealth::default(),
            workflow_blacklists: std::sync::Mutex::new(metrics::WorkflowBlacklistState::default()),
            outbound_send_filter: std::sync::Mutex::new(None),
        }
    }

    pub fn prune_closed_senders(&self) {
        let incoming: Vec<(String, tokio::sync::mpsc::Sender<BftOrderingMessage>)> = {
            let mut inc = lock_or_recover(&self.incoming_senders, "incoming_senders");
            inc.retain(|_, x| !x.is_closed());
            inc.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        let mut promoted = Vec::new();
        {
            let mut peers = lock_or_recover(&self.peer_senders, "peer_senders");
            peers.retain(|_, x| !x.is_closed());
            // [CANTON-NOTE: SEMANTICS] Canton P2P deduplication (`P2PGrpcConnectionState.scala:771`)
            // closes duplicate outgoing streams when an incoming connection already exists; promote
            // the live incoming response stream so replies and broadcasts keep flowing.
            for (member, inc_tx) in incoming {
                if let std::collections::btree_map::Entry::Vacant(e) = peers.entry(member) {
                    e.insert(inc_tx.clone());
                    promoted.push(inc_tx);
                }
            }
        }
        let mut senders = lock_or_recover(&self.senders, "senders");
        senders.retain(|x| !x.is_closed());
        for tx in promoted {
            if !senders.iter().any(|existing| existing.same_channel(&tx)) {
                senders.push(tx);
            }
        }
    }

    pub fn clear_senders(&self) {
        lock_or_recover(&self.senders, "senders").clear();
        lock_or_recover(&self.peer_senders, "peer_senders").clear();
        lock_or_recover(&self.incoming_senders, "incoming_senders").clear();
        lock_or_recover(&self.peer_retry_queues, "peer_retry_queues").clear();
    }

    pub fn set_performance_metrics_enabled(&self, enabled: bool) {
        self.performance_metrics_enabled
            .store(enabled, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn performance_metrics_enabled(&self) -> bool {
        self.performance_metrics_enabled
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Returns a clone of the active [`BftOrdererConfig`].
    pub fn config(&self) -> canton_bft_orderer::config::BftOrdererConfig {
        lock_or_recover(&self.config, "config").clone()
    }

    /// Applies updated [`BftOrdererConfig`] knobs to [`Consensus`] and any running [`ConsensusNode`].
    pub fn set_config(&self, config: canton_bft_orderer::config::BftOrdererConfig) {
        self.set_performance_metrics_enabled(config.enable_performance_metrics);
        let extra = config.consensus_extra_allowed_retransmission_requests_per_second as f64;
        *lock_or_recover(&self.retransmitted_to, "retransmitted_to") =
            retransmission_server::RetransmissionRateLimiter::with_extra_rps(extra);
        *lock_or_recover(&self.config, "config") = config.clone();
        if let Ok(mut guard) = lock_critical(&self.node, "node") {
            if let Some(node) = guard.as_mut() {
                node.set_config(config);
            }
        }
    }

    /// Returns whether the BFT orderer is healthy (`BftBlockOrderer.health`, `BftBlockOrderer.scala:762-778`).
    /// Degrades to `false` on any persistent storage fault or critical failure.
    pub fn is_healthy(&self) -> bool {
        self.health.is_healthy() && self.storage_fault().is_none()
    }

    /// Returns detailed BFT orderer health status and degradation reason, if unhealthy.
    pub fn health_status(&self) -> metrics::BftHealthStatus {
        if let Some(fault) = self.storage_fault() {
            return metrics::BftHealthStatus {
                healthy: false,
                reason: Some(format!("persistent storage fault: {fault}")),
            };
        }
        self.health.status()
    }

    /// Marks the BFT orderer unhealthy due to a critical failure.
    pub fn trip_health(&self, reason: impl Into<String>) {
        self.health.trip(reason);
    }

    /// Returns a point-in-time snapshot of all atomic BFT metrics.
    pub fn metrics_snapshot(&self) -> metrics::BftMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Records a peer non-compliance event (`emitNonCompliance`).
    pub fn emit_non_compliance(&self, peer: &str, kind: metrics::NonComplianceType) {
        self.metrics.emit_non_compliance(peer, kind);
    }

    /// Returns the number of non-compliance violations recorded for `(peer, kind)`.
    pub fn non_compliance_count_for(&self, peer: &str, kind: metrics::NonComplianceType) -> u64 {
        self.metrics.non_compliance_count_for(peer, kind)
    }

    /// Installs an optional per-workflow outbound send filter hook (`SendToRandomAuthenticated`).
    pub fn set_outbound_send_filter(&self, filter: Option<metrics::OutboundSendFilter>) {
        *lock_or_recover(&self.outbound_send_filter, "outbound_send_filter") = filter;
    }

    pub fn ord_store_handle(&self) -> Option<Arc<crate::ord_store::OrdStore>> {
        lock_critical(&self.ord_store, "ord_store")
            .ok()
            .and_then(|g| g.clone())
    }

    fn lock_output(&self) -> Result<std::sync::MutexGuard<'_, OutputState>, String> {
        lock_critical(&self.output, "output")
    }

    fn lock_catchup(&self) -> Result<std::sync::MutexGuard<'_, Option<CatchUp>>, String> {
        lock_critical(&self.catchup, "catchup")
    }

    fn lock_ready_policy(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, Option<canton_bft_orderer::blacklist::PolicyState>>, String>
    {
        lock_critical(&self.ready_policy, "ready_policy")
    }

    fn lock_snapshot_meta(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, onboarding_snapshot::SnapshotMeta>, String> {
        lock_critical(&self.snapshot_meta, "snapshot_meta")
    }

    pub fn latest_output_info(&self) -> (i64, i64, Option<i64>) {
        let Ok(out) = self.lock_output() else {
            return (0, 0, None);
        };
        if let Some((ep, blk, ts)) = out.latest_output {
            return (ep, blk, Some(ts));
        }
        if let Some(blk) = out.restored_last_output_block {
            return (
                out.current_epoch.unwrap_or(0),
                blk,
                out.restored_last_bft_time,
            );
        }
        (0, 0, None)
    }

    pub fn ordering_topology(&self) -> (i64, Vec<String>, Vec<String>, Vec<String>) {
        let mut nodes = lock_or_recover(&self.nodes, "nodes").clone();
        if !nodes.contains(&self.member) {
            nodes.push(self.member.clone());
        }
        nodes.sort();
        nodes.dedup();
        let node_policy = lock_critical(&self.node, "node")
            .ok()
            .and_then(|g| g.as_ref().map(|n| n.policy_state().clone()));
        let active_policy = node_policy
            .or_else(|| self.lock_ready_policy().ok().and_then(|g| g.clone()))
            .or_else(|| {
                lock_critical(&self.persisted_policy, "persisted_policy")
                    .ok()
                    .and_then(|g| g.clone())
            });
        match active_policy {
            Some(p) => {
                let mut ep_nodes = p.nodes.clone();
                if ep_nodes.is_empty() {
                    ep_nodes = nodes;
                }
                ep_nodes.sort();
                (p.epoch_number, ep_nodes, p.leaders(), p.blacklisted_nodes())
            }
            None => (0, nodes.clone(), nodes, Vec::new()),
        }
    }
}
