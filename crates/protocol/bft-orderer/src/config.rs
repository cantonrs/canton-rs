//! Configuration for the Canton BFT block orderer (`BftBlockOrdererConfig.scala`).
//!
//! [CANTON-NOTE: SEMANTICS] Default values mirror Canton `3.7.2`
//! `BftBlockOrdererConfig.scala:265-391, 853-863` and `SegmentState.scala:970` so Rust and JVM
//! nodes agree on queue bounds, timers, retransmission windows, and backpressure thresholds.

/// `BftBlockOrdererConfig.DefaultMaxMempoolQueueSize` (`BftBlockOrdererConfig.scala:338`).
pub const DEFAULT_MAX_MEMPOOL_QUEUE_SIZE: usize = 10 * 1_024;

/// `BftBlockOrdererConfig.DefaultMinRequestsInBatch` (`BftBlockOrdererConfig.scala:339`).
pub const DEFAULT_MIN_REQUESTS_IN_BATCH: usize = 3;

/// `BftBlockOrdererConfig.DefaultMaxBatchCreationInterval` (`BftBlockOrdererConfig.scala:340`).
pub const DEFAULT_MAX_BATCH_CREATION_INTERVAL_MS: u64 = 300;

/// `BftBlockOrdererConfig.DefaultAvailabilityNumberOfAttemptsOfDownloadingOutputFetchBeforeWarning` (`:341`).
pub const DEFAULT_AVAILABILITY_OUTPUT_FETCH_ATTEMPTS_BEFORE_WARNING: usize = 5;

/// `BftBlockOrdererConfig.DefaultAvailabilityMaxNonOrderedBatchesPerNode` (`:342`).
pub const DEFAULT_AVAILABILITY_MAX_NON_ORDERED_BATCHES_PER_NODE: usize = 1_000;

/// `BftBlockOrdererConfig.DefaultAvailabilityMinProposalCreationDelay` (`:344`).
pub const DEFAULT_AVAILABILITY_MIN_PROPOSAL_CREATION_DELAY_MS: u64 = 300;

/// `BftBlockOrdererConfig.DefaultConsensusQueueMaxSize` (`BftBlockOrdererConfig.scala:345`).
pub const DEFAULT_CONSENSUS_QUEUE_MAX_SIZE: usize = 10 * 1_024;

/// `BftBlockOrdererConfig.DefaultConsensusQueuePerNodeQuota` (`BftBlockOrdererConfig.scala:346`).
pub const DEFAULT_CONSENSUS_QUEUE_PER_NODE_QUOTA: usize = 1_024;

/// `BftBlockOrdererConfig.DefaultConsensusBlockCompletionTimeout` (`BftBlockOrdererConfig.scala:347`).
pub const DEFAULT_CONSENSUS_BLOCK_COMPLETION_TIMEOUT_MS: u64 = 10_000;

/// `BftBlockOrdererConfig.DefaultConsensusEmptyBlockCreationTimeout` (`BftBlockOrdererConfig.scala:348`).
pub const DEFAULT_CONSENSUS_EMPTY_BLOCK_CREATION_TIMEOUT_MS: u64 = 500;

/// `BftBlockOrdererConfig.DefaultConsensusFlushingMinBlocks` (`BftBlockOrdererConfig.scala:349`).
pub const DEFAULT_CONSENSUS_FLUSHING_MIN_BLOCKS: usize = 2;

/// `BftBlockOrdererConfig.DefaultConsensusWindowSizeForRetransmissionOfCommitCertificates` (`:350-352`).
pub const DEFAULT_CONSENSUS_WINDOW_SIZE_FOR_RETRANSMISSION_OF_COMMIT_CERTIFICATES: usize = 10;

/// `BftBlockOrdererConfig.DefaultConsensusWindowSizeForStateTransferOfCommitCertificates` (`:353-355`).
pub const DEFAULT_CONSENSUS_WINDOW_SIZE_FOR_STATE_TRANSFER_OF_COMMIT_CERTIFICATES: usize = 10;

/// `BftBlockOrdererConfig.DefaultConsensusExtraAllowedRetransmissionRequestsPerSecond` (`:356`).
pub const DEFAULT_CONSENSUS_EXTRA_ALLOWED_RETRANSMISSION_REQUESTS_PER_SECOND: usize = 2;

/// `BftBlockOrdererConfig.DefaultDelayedInitQueueMaxSize` (`BftBlockOrdererConfig.scala:357`).
pub const DEFAULT_DELAYED_INIT_QUEUE_MAX_SIZE: usize = 1_024;

/// `BftBlockOrdererConfig.DefaultConsensusNewEpochTopologyWarnTimeout` (`:358`).
pub const DEFAULT_CONSENSUS_NEW_EPOCH_TOPOLOGY_WARN_TIMEOUT_MS: u64 = 2_000;

/// `BftBlockOrdererConfig.DefaultEpochStateTransferHowManyFutureEpochsToDownloadInParallel` (`:359-360`).
pub const DEFAULT_EPOCH_STATE_TRANSFER_FUTURE_EPOCHS_IN_PARALLEL: usize = 5;

/// `BftBlockOrdererConfig.DefaultEpochStateTransferTimeout` (`BftBlockOrdererConfig.scala:361`).
pub const DEFAULT_EPOCH_STATE_TRANSFER_RETRY_TIMEOUT_MS: u64 = 4_000;

/// `BftBlockOrdererConfig.DefaultEpochStateTransferTimeoutForFutureEpoch` (`:362`).
pub const DEFAULT_EPOCH_STATE_TRANSFER_FUTURE_EPOCH_TIMEOUT_MS: u64 = 500;

/// `BftBlockOrdererConfig.DefaultOutputFetchTimeout` (`BftBlockOrdererConfig.scala:363`).
pub const DEFAULT_OUTPUT_FETCH_TIMEOUT_MS: u64 = 200;

/// `BftBlockOrdererConfig.DefaultOutputFetchHowManyRecipients` (`BftBlockOrdererConfig.scala:366`).
pub const DEFAULT_OUTPUT_FETCH_HOW_MANY_RECIPIENTS: usize = 2;

/// `SequencerCoreSubscriptionConfig.pauseOrdererThresholdBufferSize` (`BftBlockOrdererConfig.scala:855`).
pub const DEFAULT_OUTPUT_BACKPRESSURE_PAUSE_THRESHOLD: usize = 5_000;

/// `SequencerCoreSubscriptionConfig.resumeOrdererThresholdBufferSize` /
/// `OutputModule.BackpressureBufferResumeThreshold` (`BftBlockOrdererConfig.scala:856`, `OutputModule.scala:1767`).
pub const DEFAULT_OUTPUT_BACKPRESSURE_RESUME_THRESHOLD: usize = 1_000;

/// `BftBlockOrdererConfig.DefaultSendBlacklistTtl` (`BftBlockOrdererConfig.scala:371`).
pub const DEFAULT_SEND_BLACKLIST_TTL_SECS: u64 = 180;

/// `BftBlockOrdererConfig.DefaultNetworkSendAttempts` (`BftBlockOrdererConfig.scala:386`).
pub const DEFAULT_NETWORK_SEND_ATTEMPTS: u32 = 5;

/// `BftBlockOrdererConfig.DefaultNetworkSendRetryMinimumDelay` (`BftBlockOrdererConfig.scala:388`).
pub const DEFAULT_NETWORK_SEND_RETRY_MIN_DELAY_MS: u64 = 2_000;

/// `BftBlockOrdererConfig.DefaultNetworkSendRetryMaximumDelay` (`BftBlockOrdererConfig.scala:390`).
pub const DEFAULT_NETWORK_SEND_RETRY_MAX_DELAY_MS: u64 = 30_000;

/// `SegmentState.ViewNumbersWindowTopologySizeFactor` (`SegmentState.scala:970`).
pub const DEFAULT_VIEW_CHANGE_NUMBERS_WINDOW_FACTOR: usize = 2;

/// Configuration knobs for [`crate::node::ConsensusNode`] and the BFT P2P/availability/output runtime
/// (`BftBlockOrdererConfig.scala:265-326`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BftOrdererConfig {
    pub segment_length_override: Option<i64>,
    pub view_change_timeout_override_ms: Option<u64>,
    pub max_mempool_queue_size: usize,
    pub min_requests_in_batch: usize,
    pub max_batch_creation_interval_ms: u64,
    pub availability_output_fetch_attempts_before_warning: usize,
    pub availability_max_non_ordered_batches_per_node: usize,
    pub availability_min_proposal_creation_delay_ms: u64,
    pub consensus_queue_max_size: usize,
    pub consensus_queue_per_node_quota: usize,
    pub consensus_block_completion_timeout_ms: u64,
    pub consensus_empty_block_creation_timeout_ms: u64,
    pub consensus_new_epoch_topology_warn_timeout_ms: u64,
    pub consensus_enable_log_end_of_epoch_progress: bool,
    pub consensus_enable_flushing_segment: bool,
    pub consensus_flushing_min_blocks: usize,
    pub consensus_window_size_for_retransmission_of_commit_certificates: Option<usize>,
    pub consensus_window_size_for_state_transfer_of_commit_certificates: Option<usize>,
    pub consensus_extra_allowed_retransmission_requests_per_second: usize,
    pub consensus_view_change_numbers_window_factor: usize,
    pub delayed_init_queue_max_size: usize,
    pub epoch_state_transfer_future_epoch_queue_max_size: usize,
    pub epoch_state_transfer_future_epoch_queue_per_node_quota: usize,
    pub epoch_state_transfer_how_many_future_epochs_to_download_in_parallel: usize,
    pub epoch_state_transfer_retry_timeout_ms: u64,
    pub epoch_state_transfer_future_epoch_timeout_ms: u64,
    pub output_fetch_timeout_ms: u64,
    pub output_fetch_how_many_recipients: usize,
    pub output_backpressure_max_buffered_blocks: usize,
    pub output_backpressure_resume_blocks: usize,
    pub send_blacklist_ttl_secs: u64,
    pub network_send_attempts: u32,
    pub network_send_retry_min_delay_ms: u64,
    pub network_send_retry_max_delay_ms: u64,
    pub enable_performance_metrics: bool,
    pub enable_p2p_transport_metrics: bool,
}

impl Default for BftOrdererConfig {
    fn default() -> Self {
        Self {
            segment_length_override: None,
            view_change_timeout_override_ms: None,
            max_mempool_queue_size: DEFAULT_MAX_MEMPOOL_QUEUE_SIZE,
            min_requests_in_batch: DEFAULT_MIN_REQUESTS_IN_BATCH,
            max_batch_creation_interval_ms: DEFAULT_MAX_BATCH_CREATION_INTERVAL_MS,
            availability_output_fetch_attempts_before_warning:
                DEFAULT_AVAILABILITY_OUTPUT_FETCH_ATTEMPTS_BEFORE_WARNING,
            availability_max_non_ordered_batches_per_node:
                DEFAULT_AVAILABILITY_MAX_NON_ORDERED_BATCHES_PER_NODE,
            availability_min_proposal_creation_delay_ms:
                DEFAULT_AVAILABILITY_MIN_PROPOSAL_CREATION_DELAY_MS,
            consensus_queue_max_size: DEFAULT_CONSENSUS_QUEUE_MAX_SIZE,
            consensus_queue_per_node_quota: DEFAULT_CONSENSUS_QUEUE_PER_NODE_QUOTA,
            consensus_block_completion_timeout_ms: DEFAULT_CONSENSUS_BLOCK_COMPLETION_TIMEOUT_MS,
            consensus_empty_block_creation_timeout_ms:
                DEFAULT_CONSENSUS_EMPTY_BLOCK_CREATION_TIMEOUT_MS,
            consensus_new_epoch_topology_warn_timeout_ms:
                DEFAULT_CONSENSUS_NEW_EPOCH_TOPOLOGY_WARN_TIMEOUT_MS,
            consensus_enable_log_end_of_epoch_progress: false,
            consensus_enable_flushing_segment: true,
            consensus_flushing_min_blocks: DEFAULT_CONSENSUS_FLUSHING_MIN_BLOCKS,
            consensus_window_size_for_retransmission_of_commit_certificates: Some(
                DEFAULT_CONSENSUS_WINDOW_SIZE_FOR_RETRANSMISSION_OF_COMMIT_CERTIFICATES,
            ),
            consensus_window_size_for_state_transfer_of_commit_certificates: Some(
                DEFAULT_CONSENSUS_WINDOW_SIZE_FOR_STATE_TRANSFER_OF_COMMIT_CERTIFICATES,
            ),
            consensus_extra_allowed_retransmission_requests_per_second:
                DEFAULT_CONSENSUS_EXTRA_ALLOWED_RETRANSMISSION_REQUESTS_PER_SECOND,
            consensus_view_change_numbers_window_factor: DEFAULT_VIEW_CHANGE_NUMBERS_WINDOW_FACTOR,
            delayed_init_queue_max_size: DEFAULT_DELAYED_INIT_QUEUE_MAX_SIZE,
            epoch_state_transfer_future_epoch_queue_max_size: DEFAULT_CONSENSUS_QUEUE_MAX_SIZE,
            epoch_state_transfer_future_epoch_queue_per_node_quota:
                DEFAULT_CONSENSUS_QUEUE_PER_NODE_QUOTA,
            epoch_state_transfer_how_many_future_epochs_to_download_in_parallel:
                DEFAULT_EPOCH_STATE_TRANSFER_FUTURE_EPOCHS_IN_PARALLEL,
            epoch_state_transfer_retry_timeout_ms: DEFAULT_EPOCH_STATE_TRANSFER_RETRY_TIMEOUT_MS,
            epoch_state_transfer_future_epoch_timeout_ms:
                DEFAULT_EPOCH_STATE_TRANSFER_FUTURE_EPOCH_TIMEOUT_MS,
            output_fetch_timeout_ms: DEFAULT_OUTPUT_FETCH_TIMEOUT_MS,
            output_fetch_how_many_recipients: DEFAULT_OUTPUT_FETCH_HOW_MANY_RECIPIENTS,
            output_backpressure_max_buffered_blocks: DEFAULT_OUTPUT_BACKPRESSURE_PAUSE_THRESHOLD,
            output_backpressure_resume_blocks: DEFAULT_OUTPUT_BACKPRESSURE_RESUME_THRESHOLD,
            send_blacklist_ttl_secs: DEFAULT_SEND_BLACKLIST_TTL_SECS,
            network_send_attempts: DEFAULT_NETWORK_SEND_ATTEMPTS,
            network_send_retry_min_delay_ms: DEFAULT_NETWORK_SEND_RETRY_MIN_DELAY_MS,
            network_send_retry_max_delay_ms: DEFAULT_NETWORK_SEND_RETRY_MAX_DELAY_MS,
            enable_performance_metrics: true,
            enable_p2p_transport_metrics: true,
        }
    }
}

impl BftOrdererConfig {
    /// Validates internal invariants matching `BftBlockOrdererConfig.scala:858-862` and
    /// positive queue/window requirements.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(len) = self.segment_length_override {
            if len <= 0 {
                return Err(format!("segment_length_override must be > 0, got {len}"));
            }
        }
        if self.max_mempool_queue_size == 0 || self.consensus_queue_max_size == 0 {
            return Err("queue max sizes must be > 0".into());
        }
        if self.consensus_queue_per_node_quota == 0 {
            return Err("consensus_queue_per_node_quota must be > 0".into());
        }
        if self.output_backpressure_max_buffered_blocks < self.output_backpressure_resume_blocks {
            return Err(format!(
                "output_backpressure_max_buffered_blocks ({}) must be >= output_backpressure_resume_blocks ({})",
                self.output_backpressure_max_buffered_blocks,
                self.output_backpressure_resume_blocks
            ));
        }
        if let Some(0) = self.consensus_window_size_for_retransmission_of_commit_certificates {
            return Err(
                "consensus_window_size_for_retransmission_of_commit_certificates must be > 0"
                    .into(),
            );
        }
        if let Some(0) = self.consensus_window_size_for_state_transfer_of_commit_certificates {
            return Err(
                "consensus_window_size_for_state_transfer_of_commit_certificates must be > 0"
                    .into(),
            );
        }
        Ok(())
    }
}
