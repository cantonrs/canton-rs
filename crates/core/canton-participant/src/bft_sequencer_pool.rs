//! Multi-SV BFT Sequencer Pool & Threshold Event Aggregation (`S-DEVNET-004`).
//!
//! [CANTON-NOTE: SEMANTICS] On Canton / Splice DevNet and MainNet synchronizers, a participant connects to
//! multiple independent Super Validator (SV) sequencers (`N` peers) with a configured `sequencer_trust_threshold`
//! (`1 <= threshold <= N`, typically `2f + 1` or `f + 1` matching the synchronizer's BFT trust model).
//! Each honest sequencer delivers the identical canonical `SequencedEvent` payload (signed with its own
//! sequencer key inside `SignedContent`). A participant MUST only accept and emit an event once at least
//! `sequencer_trust_threshold` distinct sequencers agree on the canonical payload digest, while tolerating
//! up to `N - threshold` peer disconnects and recording any Byzantine / equivocating peer without crashing
//! honest delivery.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use canton_proto::com::digitalasset::canton::crypto::v30::{
    Signature, SignatureFormat, SigningAlgorithmSpec,
};
use canton_proto::com::digitalasset::canton::protocol::v30::SignedContent;
use canton_proto::com::digitalasset::canton::protocol::v32::SequencedEvent;
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::sequencer_connect::{
    validate_endpoint, ReconnectPolicy, ResilientSubscribeRequest, SequencerConnect,
    SequencerTransportConfig, Token,
};
use crate::sequencing_wire::{event_hash, SEQUENCED_EVENT_VERSION, SIGNED_CONTENT_VERSION};
use crate::topology_wire::unversioned;

/// Poll interval used by the BFT coordinator loop to check external cancellation and deadlines.
const COORDINATOR_POLL_INTERVAL: Duration = Duration::from_millis(25);
/// Bounded capacity for the per-peer event fan-in channel in [`BftSequencerPool::subscribe_bft`] (`RT-048`).
const PEER_EVENT_CHANNEL_BOUND: usize = 256;
/// Default maximum undecided slots buffered per peer in [`ThresholdEventAggregator`] (`RT-048`).
pub const DEFAULT_MAX_PENDING_SLOTS_PER_PEER: usize = 1024;
/// Default maximum cumulative `sample_signed_bytes` retained in `pending` (`RT-048`).
pub const DEFAULT_MAX_PENDING_BYTES: usize = 256 * 1024 * 1024;
/// Default sliding window of recently decided slots kept for duplicate/divergence attribution (`RT-048`).
pub const DEFAULT_DECIDED_WINDOW: usize = 4096;
/// Default maximum deduplicated [`DivergentObservation`] records retained per peer (`RT-048`).
pub const DEFAULT_MAX_DIVERGENT_PER_PEER: usize = 256;

/// Typed error domain for [`BftSequencerPool`] configuration, connection, and quorum enforcement.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BftPoolError {
    /// No sequencer peers were provided in the pool configuration.
    #[error("BFT sequencer pool requires at least one peer")]
    EmptyPeers,
    /// `sequencer_trust_threshold` was configured as `0`.
    #[error("sequencer_trust_threshold must be at least 1")]
    ZeroThreshold,
    /// `sequencer_trust_threshold` exceeds the total number of configured peers.
    #[error(
        "sequencer_trust_threshold ({threshold}) exceeds configured peer count ({peer_count})"
    )]
    ThresholdExceedsPeers { threshold: usize, peer_count: usize },
    /// A peer entry had an empty or whitespace-only alias.
    #[error("sequencer peer at index {index} has an empty alias")]
    EmptyPeerAlias { index: usize },
    /// Two or more peers shared the same alias (after whitespace trimming).
    #[error("duplicate sequencer peer alias '{alias}'")]
    DuplicatePeerAlias { alias: String },
    /// Two or more peers resolved to the same normalized `(scheme, host, port)` endpoint (`RT-050`).
    #[error(
        "duplicate sequencer peer endpoint '{endpoint}' shared by '{first_alias}' and '{duplicate_alias}'"
    )]
    DuplicatePeerEndpoint {
        endpoint: String,
        first_alias: String,
        duplicate_alias: String,
    },
    /// A peer's endpoint URI or transport configuration failed upfront validation.
    #[error("invalid configuration for sequencer peer '{alias}': {reason}")]
    InvalidPeerConfig { alias: String, reason: String },
    /// The pool's reconnect policy failed upfront validation.
    #[error("invalid reconnect policy: {reason}")]
    InvalidReconnectPolicy { reason: String },
    /// Fewer than `sequencer_trust_threshold` peers connected during pool startup.
    #[error(
        "insufficient initial sequencer peers: connected {connected}, required threshold {threshold}"
    )]
    InsufficientInitialPeers {
        connected: usize,
        threshold: usize,
        failed: BTreeMap<String, String>,
    },
    /// Active healthy peers dropped below `sequencer_trust_threshold` mid-subscription.
    #[error("BFT sequencer quorum lost: alive {alive} < threshold {threshold}")]
    QuorumLost {
        alive: usize,
        threshold: usize,
        failed: BTreeMap<String, String>,
    },
    /// Unexpected internal transport or synchronization failure.
    #[error("BFT sequencer pool transport error: {0}")]
    Transport(String),
}

/// Configuration for one sequencer peer in a [`BftSequencerPool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencerPeerSpec {
    /// Unique human-readable peer alias (e.g. `"sv1"`, `"sv2"`, `"sv3"`).
    pub alias: String,
    /// gRPC endpoint URI (`http://host:port` or `https://host:port`).
    pub endpoint: String,
    /// Per-peer TLS, keepalive, timeout, and message-size settings.
    pub transport: SequencerTransportConfig,
}

/// Configuration for [`BftSequencerPool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BftSequencerPoolConfig {
    /// Configured sequencer peers (`N >= sequencer_trust_threshold >= 1`).
    pub peers: Vec<SequencerPeerSpec>,
    /// Minimum number of distinct sequencer peers that must agree on an event digest before emission.
    pub sequencer_trust_threshold: usize,
    /// Optional reconnect/backoff policy applied to each peer's resilient subscription.
    /// When `None`, peers do not retry on mid-stream disconnects and fail over immediately.
    pub reconnect_policy: Option<ReconnectPolicy>,
}

impl BftSequencerPoolConfig {
    /// Validates the entire pool configuration upfront before opening any network sockets.
    pub fn validate(&self) -> Result<(), BftPoolError> {
        if self.peers.is_empty() {
            return Err(BftPoolError::EmptyPeers);
        }
        if self.sequencer_trust_threshold == 0 {
            return Err(BftPoolError::ZeroThreshold);
        }
        if self.sequencer_trust_threshold > self.peers.len() {
            return Err(BftPoolError::ThresholdExceedsPeers {
                threshold: self.sequencer_trust_threshold,
                peer_count: self.peers.len(),
            });
        }
        if let Some(policy) = &self.reconnect_policy {
            policy
                .validate()
                .map_err(|e| BftPoolError::InvalidReconnectPolicy {
                    reason: e.to_string(),
                })?;
        }

        let mut seen_aliases = BTreeSet::new();
        let mut seen_endpoints: BTreeMap<(String, String, u16), String> = BTreeMap::new();
        for (index, peer) in self.peers.iter().enumerate() {
            let trimmed = peer.alias.trim();
            if trimmed.is_empty() {
                return Err(BftPoolError::EmptyPeerAlias { index });
            }
            if !seen_aliases.insert(trimmed.to_string()) {
                return Err(BftPoolError::DuplicatePeerAlias {
                    alias: trimmed.to_string(),
                });
            }
            peer.transport
                .validate()
                .map_err(|e| BftPoolError::InvalidPeerConfig {
                    alias: trimmed.to_string(),
                    reason: e.to_string(),
                })?;
            validate_endpoint(&peer.endpoint, &peer.transport.tls).map_err(|e| {
                BftPoolError::InvalidPeerConfig {
                    alias: trimmed.to_string(),
                    reason: e.to_string(),
                }
            })?;
            let (scheme, host, port) =
                normalize_endpoint_key(&peer.endpoint).map_err(|reason| {
                    BftPoolError::InvalidPeerConfig {
                        alias: trimmed.to_string(),
                        reason,
                    }
                })?;
            let canonical = format!("{scheme}://{host}:{port}");
            if let Some(first_alias) =
                seen_endpoints.insert((scheme, host, port), trimmed.to_string())
            {
                return Err(BftPoolError::DuplicatePeerEndpoint {
                    endpoint: canonical,
                    first_alias,
                    duplicate_alias: trimmed.to_string(),
                });
            }
        }
        Ok(())
    }
}

/// Normalizes a validated `http://` or `https://` endpoint URI to `(scheme, lowercase_host, effective_port)`
/// so duplicate endpoints with casing or implicit-default-port differences cannot collapse BFT quorum (`RT-050`).
fn normalize_endpoint_key(endpoint: &str) -> Result<(String, String, u16), String> {
    let uri: tonic::transport::Uri = endpoint
        .parse()
        .map_err(|e| format!("invalid sequencer endpoint URI: {e}"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| "sequencer endpoint URI must include a scheme".to_string())?
        .to_ascii_lowercase();
    let host = uri
        .host()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "sequencer endpoint URI must include a host".to_string())?
        .to_ascii_lowercase();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = uri.port_u16().unwrap_or(default_port);
    Ok((scheme, host, port))
}

/// Deterministic ordering slot for a sequenced event in [`ThresholdEventAggregator`].
///
/// [CANTON-NOTE: INVARIANT] Standard Canton `SignedContent(SequencedEvent)` payloads carry a strictly
/// monotonic `timestamp` in microseconds (`EventSlot::Timestamp`). Unframed opaque payloads (e.g.
/// synthetic test fixtures) fall back to their per-peer 0-indexed arrival counter (`EventSlot::Sequence`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EventSlot {
    /// Canton `SequencedEvent.timestamp` in microseconds since the Unix epoch.
    Timestamp(i64),
    /// Per-peer 0-indexed sequence counter when no `SequencedEvent` envelope is present.
    Sequence(u64),
}

/// Record of a peer submitting a payload digest that disagrees with the threshold-agreed digest
/// (or self-equivocating by sending two distinct digests for the same slot).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DivergentObservation {
    pub slot: EventSlot,
    pub expected_digest: [u8; 32],
    pub observed_digest: [u8; 32],
}

/// A sequenced event confirmed by at least `sequencer_trust_threshold` distinct sequencer peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BftAgreedEvent {
    /// Deterministic slot key (`Timestamp(micros)` for Canton `SequencedEvent`s).
    pub slot: EventSlot,
    /// Decoded `SequencedEvent.timestamp` in microseconds, if the payload was a valid `SignedContent`.
    pub timestamp_micros: Option<i64>,
    /// Canonical SHA-256 digest over the `SequencedEvent` payload bytes (excluding per-sequencer signatures).
    pub digest: [u8; 32],
    /// Representative `SignedContent` bytes from the agreeing quorum (ready for `decode_delivered`).
    pub signed_event_bytes: Vec<u8>,
    /// Distinct peer aliases that agreed on `digest` at the moment threshold was reached.
    pub agreeing_peers: BTreeSet<String>,
}

/// Point-in-time health and Byzantine-divergence snapshot of a [`BftSequencerPool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BftHealthSnapshot {
    pub threshold: usize,
    pub total_peers: usize,
    pub connected_peers: BTreeSet<String>,
    pub failed_peers: BTreeMap<String, String>,
    pub divergent_peers: BTreeMap<String, Vec<DivergentObservation>>,
}

/// Extracts `(timestamp_micros, sha256_digest)` from a raw `SubscriptionResponse.signed_sequenced_event`.
///
/// [CANTON-NOTE: SEMANTICS] Each SV sequencer signs the same `SequencedEvent` with its own signing key,
/// so the outer `SignedContent` bytes differ across honest sequencers while `SignedContent.content`
/// (the versioned `SequencedEvent` bytes) is byte-for-byte identical. Hashing `SignedContent.content`
/// ensures honest peers with distinct keys produce the exact same canonical digest while any tampering
/// with the event payload, batch, recipients, or timestamp changes the digest immediately.
pub fn canonical_event_digest(raw_bytes: &[u8]) -> (Option<i64>, [u8; 32]) {
    if let Some((content_bytes, timestamp_micros)) = extract_signed_event_content(raw_bytes) {
        let digest: [u8; 32] = Sha256::digest(&content_bytes).into();
        (Some(timestamp_micros), digest)
    } else {
        let digest: [u8; 32] = Sha256::digest(raw_bytes).into();
        (None, digest)
    }
}

enum ParsedSignedEvent {
    Signed {
        content_bytes: Vec<u8>,
        timestamp_micros: i64,
        signatures: Vec<Signature>,
    },
    MalformedSignedEnvelope,
    Opaque,
}

fn parse_signed_event(raw_bytes: &[u8]) -> ParsedSignedEvent {
    let Some((data, version)) = unversioned(raw_bytes) else {
        return ParsedSignedEvent::Opaque;
    };
    if version != SIGNED_CONTENT_VERSION {
        return ParsedSignedEvent::Opaque;
    }
    let Ok(signed) = canton_proto::depth::decode::<SignedContent>(data.as_slice()) else {
        return ParsedSignedEvent::MalformedSignedEnvelope;
    };
    let Some(content) = signed.content else {
        return ParsedSignedEvent::MalformedSignedEnvelope;
    };
    let Some((event_bytes, event_version)) = unversioned(&content) else {
        return ParsedSignedEvent::MalformedSignedEnvelope;
    };
    if event_version != SEQUENCED_EVENT_VERSION {
        return ParsedSignedEvent::MalformedSignedEnvelope;
    }
    let Ok(event) = canton_proto::depth::decode::<SequencedEvent>(event_bytes.as_slice()) else {
        return ParsedSignedEvent::MalformedSignedEnvelope;
    };
    ParsedSignedEvent::Signed {
        content_bytes: content,
        timestamp_micros: event.timestamp,
        signatures: signed.signatures,
    }
}

fn extract_signed_event_content(raw_bytes: &[u8]) -> Option<(Vec<u8>, i64)> {
    match parse_signed_event(raw_bytes) {
        ParsedSignedEvent::Signed {
            content_bytes,
            timestamp_micros,
            ..
        } => Some((content_bytes, timestamp_micros)),
        ParsedSignedEvent::MalformedSignedEnvelope | ParsedSignedEvent::Opaque => None,
    }
}

fn has_structurally_valid_ed25519_signature(signatures: &[Signature]) -> bool {
    let Some(sig) = signatures.last() else {
        return false;
    };
    let format_ok = sig.format == 0
        || sig.format == SignatureFormat::Concat as i32
        || sig.format == SignatureFormat::Raw as i32;
    let algo_ok = sig.signing_algorithm_spec == 0
        || sig.signing_algorithm_spec == SigningAlgorithmSpec::Ed25519 as i32;
    format_ok && algo_ok && sig.signature.len() == 64
}

/// Verifies the `SignedContent`'s last signature over `event_hash(content_bytes)` using `verify_strict`
/// against any of the peer's configured Ed25519 verifying keys (`RT-047`).
fn verify_peer_ed25519_signature(
    content_bytes: &[u8],
    signatures: &[Signature],
    keys: &[VerifyingKey],
) -> bool {
    if keys.is_empty() || !has_structurally_valid_ed25519_signature(signatures) {
        return false;
    }
    let Some(sig) = signatures.last() else {
        return false;
    };
    let Ok(raw_sig): Result<[u8; 64], _> = sig.signature.as_slice().try_into() else {
        return false;
    };
    let ed_sig = Ed25519Signature::from_bytes(&raw_sig);
    let hash = event_hash(content_bytes);
    keys.iter()
        .any(|vk| vk.verify_strict(&hash, &ed_sig).is_ok())
}

/// Memory and retention bounds for [`ThresholdEventAggregator`] (`RT-048`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AggregatorLimits {
    /// Maximum undecided slots a single peer may hold in `pending` concurrently.
    pub max_pending_slots_per_peer: usize,
    /// Maximum cumulative byte size of `sample_signed_bytes` across all `pending` buckets.
    pub max_pending_bytes: usize,
    /// Number of most-recently-decided slots retained in `decided` before sliding-window pruning.
    pub decided_window: usize,
    /// Maximum deduplicated [`DivergentObservation`] records retained per peer.
    pub max_divergent_per_peer: usize,
}

impl Default for AggregatorLimits {
    fn default() -> Self {
        Self {
            max_pending_slots_per_peer: DEFAULT_MAX_PENDING_SLOTS_PER_PEER,
            max_pending_bytes: DEFAULT_MAX_PENDING_BYTES,
            decided_window: DEFAULT_DECIDED_WINDOW,
            max_divergent_per_peer: DEFAULT_MAX_DIVERGENT_PER_PEER,
        }
    }
}

#[derive(Debug, Clone)]
struct PendingCandidate {
    agreeing_peers: BTreeSet<String>,
    sample_signed_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
struct DecidedSlot {
    digest: [u8; 32],
    agreeing_peers: BTreeSet<String>,
}

/// Deterministic BFT threshold agreement state machine over multi-sequencer event observations.
///
/// [CANTON-NOTE: INVARIANT] All internal maps and sets use `BTreeMap` / `BTreeSet` so digest grouping,
/// peer attribution, and divergence reporting are 100% deterministic across runs and platforms.
#[derive(Debug, Clone)]
pub struct ThresholdEventAggregator {
    threshold: usize,
    limits: AggregatorLimits,
    peer_verifying_keys: BTreeMap<String, Vec<VerifyingKey>>,
    pending: BTreeMap<EventSlot, BTreeMap<[u8; 32], PendingCandidate>>,
    pending_bytes: usize,
    peer_pending_slots: BTreeMap<String, BTreeSet<EventSlot>>,
    decided: BTreeMap<EventSlot, DecidedSlot>,
    decided_total: usize,
    pruned_below_timestamp: Option<i64>,
    pruned_below_sequence: Option<u64>,
    peer_votes: BTreeMap<String, BTreeMap<EventSlot, [u8; 32]>>,
    divergent_peers: BTreeMap<String, Vec<DivergentObservation>>,
    seen_divergent_slots: BTreeMap<String, BTreeSet<EventSlot>>,
    rejected_signatures: BTreeMap<String, usize>,
}

impl ThresholdEventAggregator {
    /// Creates a new aggregator requiring `threshold` distinct peers per event (`threshold >= 1`).
    pub fn new(threshold: usize) -> Result<Self, BftPoolError> {
        if threshold == 0 {
            return Err(BftPoolError::ZeroThreshold);
        }
        Ok(Self {
            threshold,
            limits: AggregatorLimits::default(),
            peer_verifying_keys: BTreeMap::new(),
            pending: BTreeMap::new(),
            pending_bytes: 0,
            peer_pending_slots: BTreeMap::new(),
            decided: BTreeMap::new(),
            decided_total: 0,
            pruned_below_timestamp: None,
            pruned_below_sequence: None,
            peer_votes: BTreeMap::new(),
            divergent_peers: BTreeMap::new(),
            seen_divergent_slots: BTreeMap::new(),
            rejected_signatures: BTreeMap::new(),
        })
    }

    /// Configures memory and sliding-window retention bounds for this aggregator (`RT-048`).
    #[must_use]
    pub fn with_limits(mut self, limits: AggregatorLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Configures per-peer Ed25519 verifying keys (`RT-047`). When non-empty, every vote observed via
    /// [`Self::observe_raw`] MUST carry a valid Ed25519 signature over `event_hash(content)` by one of
    /// that peer's registered keys before being counted or cached in `pending`.
    #[must_use]
    pub fn with_peer_verifying_keys(mut self, keys: BTreeMap<String, Vec<VerifyingKey>>) -> Self {
        self.peer_verifying_keys = keys;
        self
    }

    /// Registers an Ed25519 verifying key for `peer_alias` (`RT-047`).
    pub fn set_peer_verifying_key(&mut self, peer_alias: impl Into<String>, key: VerifyingKey) {
        self.peer_verifying_keys
            .entry(peer_alias.into())
            .or_default()
            .push(key);
    }

    /// Returns the configured trust threshold.
    pub fn threshold(&self) -> usize {
        self.threshold
    }

    /// Returns all divergent / equivocating peer observations recorded so far.
    pub fn divergent_peers(&self) -> &BTreeMap<String, Vec<DivergentObservation>> {
        &self.divergent_peers
    }

    /// Returns per-peer counts of votes rejected due to missing, malformed, or invalid Ed25519 signatures.
    pub fn rejected_signatures(&self) -> &BTreeMap<String, usize> {
        &self.rejected_signatures
    }

    /// Returns the total number of slots that have reached threshold agreement (including pruned slots).
    pub fn decided_count(&self) -> usize {
        self.decided_total
    }

    /// Returns the number of undecided slots currently buffered in `pending`.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Returns the cumulative byte size of `sample_signed_bytes` currently buffered in `pending`.
    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    /// Returns the number of recently decided slots retained in the sliding window.
    pub fn retained_decided_len(&self) -> usize {
        self.decided.len()
    }

    fn is_slot_pruned(&self, slot: EventSlot) -> bool {
        match slot {
            EventSlot::Timestamp(ts) => self.pruned_below_timestamp.is_some_and(|cut| ts <= cut),
            EventSlot::Sequence(seq) => self.pruned_below_sequence.is_some_and(|cut| seq <= cut),
        }
    }

    fn record_divergent(&mut self, peer_alias: &str, obs: DivergentObservation) {
        if self.limits.max_divergent_per_peer == 0
            || self
                .divergent_peers
                .get(peer_alias)
                .is_some_and(|entries| entries.len() >= self.limits.max_divergent_per_peer)
        {
            return;
        }
        let seen = self
            .seen_divergent_slots
            .entry(peer_alias.to_string())
            .or_default();
        if !seen.insert(obs.slot) {
            return;
        }
        self.divergent_peers
            .entry(peer_alias.to_string())
            .or_default()
            .push(obs);
    }

    fn prune_sliding_window(&mut self) {
        while self.decided.len() > self.limits.decided_window {
            let Some((old_slot, _)) = self.decided.pop_first() else {
                break;
            };
            match old_slot {
                EventSlot::Timestamp(ts) => {
                    self.pruned_below_timestamp =
                        Some(self.pruned_below_timestamp.map_or(ts, |prev| prev.max(ts)));
                }
                EventSlot::Sequence(seq) => {
                    self.pruned_below_sequence =
                        Some(self.pruned_below_sequence.map_or(seq, |prev| prev.max(seq)));
                }
            }
            for votes in self.peer_votes.values_mut() {
                votes.remove(&old_slot);
            }
        }

        // Also evict any stale undecided slots that fell behind the pruned watermark.
        let stale_slots: Vec<EventSlot> = self
            .pending
            .keys()
            .copied()
            .filter(|&slot| self.is_slot_pruned(slot))
            .collect();
        for stale in stale_slots {
            if let Some(buckets) = self.pending.remove(&stale) {
                for candidate in buckets.values() {
                    self.pending_bytes = self
                        .pending_bytes
                        .saturating_sub(candidate.sample_signed_bytes.len());
                    for peer in &candidate.agreeing_peers {
                        if let Some(slots) = self.peer_pending_slots.get_mut(peer) {
                            slots.remove(&stale);
                        }
                    }
                }
            }
            for votes in self.peer_votes.values_mut() {
                votes.remove(&stale);
            }
        }
    }

    /// Observes a raw `signed_sequenced_event` from `peer_alias` (with fallback `peer_seq` if the
    /// payload is not a Canton `SignedContent(SequencedEvent)`).
    ///
    /// Returns `Some(BftAgreedEvent)` **once** when `agreeing_peers.len() >= threshold` is first
    /// reached for that slot; subsequent confirmations or divergent payloads for the same slot
    /// return `None`.
    pub fn observe_raw(
        &mut self,
        peer_alias: &str,
        peer_seq: u64,
        raw_bytes: Vec<u8>,
    ) -> Option<BftAgreedEvent> {
        let enforce_keys = !self.peer_verifying_keys.is_empty();
        match parse_signed_event(&raw_bytes) {
            ParsedSignedEvent::Signed {
                content_bytes,
                timestamp_micros,
                signatures,
            } => {
                if enforce_keys {
                    let keys = self
                        .peer_verifying_keys
                        .get(peer_alias)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    if !verify_peer_ed25519_signature(&content_bytes, &signatures, keys) {
                        *self
                            .rejected_signatures
                            .entry(peer_alias.to_string())
                            .or_default() += 1;
                        return None;
                    }
                } else if !has_structurally_valid_ed25519_signature(&signatures) {
                    // [CANTON-NOTE: DEFENSIVE] Even without per-peer topology keys configured,
                    // never allow an unsigned or malformed `SignedContent` to vote or poison
                    // `PendingCandidate::sample_signed_bytes` (`RT-047`).
                    *self
                        .rejected_signatures
                        .entry(peer_alias.to_string())
                        .or_default() += 1;
                    return None;
                }
                let digest: [u8; 32] = Sha256::digest(&content_bytes).into();
                self.observe(
                    peer_alias,
                    EventSlot::Timestamp(timestamp_micros),
                    Some(timestamp_micros),
                    digest,
                    raw_bytes,
                )
            }
            ParsedSignedEvent::MalformedSignedEnvelope => {
                *self
                    .rejected_signatures
                    .entry(peer_alias.to_string())
                    .or_default() += 1;
                None
            }
            ParsedSignedEvent::Opaque => {
                if enforce_keys {
                    *self
                        .rejected_signatures
                        .entry(peer_alias.to_string())
                        .or_default() += 1;
                    return None;
                }
                let digest: [u8; 32] = Sha256::digest(&raw_bytes).into();
                self.observe(
                    peer_alias,
                    EventSlot::Sequence(peer_seq),
                    None,
                    digest,
                    raw_bytes,
                )
            }
        }
    }

    /// Observes an explicitly keyed `(slot, digest, signed_bytes)` vote from `peer_alias`.
    pub fn observe(
        &mut self,
        peer_alias: &str,
        slot: EventSlot,
        timestamp_micros: Option<i64>,
        digest: [u8; 32],
        signed_bytes: Vec<u8>,
    ) -> Option<BftAgreedEvent> {
        if self.is_slot_pruned(slot) {
            return None;
        }

        // Case 1: Slot already decided — deduplicate honest confirmations, flag divergent payloads.
        if let Some(decided) = self.decided.get_mut(&slot) {
            if decided.digest == digest {
                decided.agreeing_peers.insert(peer_alias.to_string());
            } else {
                let expected_digest = decided.digest;
                self.record_divergent(
                    peer_alias,
                    DivergentObservation {
                        slot,
                        expected_digest,
                        observed_digest: digest,
                    },
                );
            }
            return None;
        }

        // Guard against a single peer self-equivocating on an undecided slot.
        if let Some(&prior_digest) = self
            .peer_votes
            .get(peer_alias)
            .and_then(|slots| slots.get(&slot))
        {
            if prior_digest != digest {
                self.record_divergent(
                    peer_alias,
                    DivergentObservation {
                        slot,
                        expected_digest: prior_digest,
                        observed_digest: digest,
                    },
                );
            }
            return None;
        }

        // Enforce per-peer undecided slot cap and global pending byte cap before allocating (`RT-048`).
        let peer_pending_count = self
            .peer_pending_slots
            .get(peer_alias)
            .map_or(0, BTreeSet::len);
        if peer_pending_count >= self.limits.max_pending_slots_per_peer {
            return None;
        }
        let candidate_exists = self
            .pending
            .get(&slot)
            .is_some_and(|buckets| buckets.contains_key(&digest));
        if !candidate_exists
            && self.pending_bytes.saturating_add(signed_bytes.len()) > self.limits.max_pending_bytes
        {
            return None;
        }

        self.peer_votes
            .entry(peer_alias.to_string())
            .or_default()
            .insert(slot, digest);
        self.peer_pending_slots
            .entry(peer_alias.to_string())
            .or_default()
            .insert(slot);

        // Case 2: Record vote in the pending bucket for `(slot, digest)`.
        let reached_threshold = {
            let slot_buckets = self.pending.entry(slot).or_default();
            let pending_bytes = &mut self.pending_bytes;
            let candidate = slot_buckets.entry(digest).or_insert_with(|| {
                *pending_bytes = pending_bytes.saturating_add(signed_bytes.len());
                PendingCandidate {
                    agreeing_peers: BTreeSet::new(),
                    sample_signed_bytes: signed_bytes,
                }
            });
            candidate.agreeing_peers.insert(peer_alias.to_string());
            candidate.agreeing_peers.len() >= self.threshold
        };

        if !reached_threshold {
            return None;
        }

        // Threshold reached: finalize the slot and attribute any earlier losing buckets as divergent.
        let mut slot_buckets = self.pending.remove(&slot)?;
        for candidate in slot_buckets.values() {
            self.pending_bytes = self
                .pending_bytes
                .saturating_sub(candidate.sample_signed_bytes.len());
            for peer in &candidate.agreeing_peers {
                if let Some(slots) = self.peer_pending_slots.get_mut(peer) {
                    slots.remove(&slot);
                }
            }
        }
        let winning = slot_buckets.remove(&digest)?;
        for (losing_digest, losing_candidate) in slot_buckets {
            for losing_peer in losing_candidate.agreeing_peers {
                self.record_divergent(
                    &losing_peer,
                    DivergentObservation {
                        slot,
                        expected_digest: digest,
                        observed_digest: losing_digest,
                    },
                );
            }
        }

        let agreeing_peers = winning.agreeing_peers;
        self.decided.insert(
            slot,
            DecidedSlot {
                digest,
                agreeing_peers: agreeing_peers.clone(),
            },
        );
        self.decided_total = self.decided_total.saturating_add(1);
        self.prune_sliding_window();

        Some(BftAgreedEvent {
            slot,
            timestamp_micros,
            digest,
            signed_event_bytes: winning.sample_signed_bytes,
            agreeing_peers,
        })
    }
}

/// Parameters for [`BftSequencerPool::subscribe_bft`].
pub struct BftSubscribeRequest<'a> {
    pub member: &'a str,
    pub synchronizer_id: &'a str,
    pub token: &'a Token,
    /// Inclusive starting timestamp in microseconds (`None` starts from the sequencer's beginning).
    pub after_micros: Option<i64>,
    /// Stop once this many threshold-agreed events have been delivered (`None`: run until `wait`, `cancel`, EOF, or callback returns `false`).
    pub max_events: Option<usize>,
    /// Optional wall-clock budget for the subscription (`None`: run until stopped).
    pub wait: Option<Duration>,
    /// Optional cooperative cancellation flag checked continuously during aggregation.
    pub cancel: Option<Arc<AtomicBool>>,
}

/// Summary returned when [`BftSequencerPool::subscribe_bft`] finishes cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BftSubscribeOutcome {
    /// Total number of deduplicated threshold-agreed events delivered to the callback.
    pub events_delivered: usize,
    /// Next inclusive cursor timestamp (`last_ts + 1`) for subsequent resumption.
    pub next_cursor: Option<i64>,
    /// Whether the subscription stopped because `cancel` was signalled.
    pub cancelled: bool,
    /// Final pool health and Byzantine-divergence snapshot.
    pub health: BftHealthSnapshot,
}

enum PeerMessage {
    Event {
        alias: String,
        peer_seq: u64,
        raw_bytes: Vec<u8>,
    },
    Failed {
        alias: String,
        reason: String,
    },
    EndedCleanly {
        alias: String,
    },
}

/// Multi-SV BFT sequencer client pool with threshold event aggregation (`S-DEVNET-004`).
pub struct BftSequencerPool {
    threshold: usize,
    total_peers: usize,
    reconnect_policy: Option<ReconnectPolicy>,
    aggregator_limits: AggregatorLimits,
    peer_verifying_keys: BTreeMap<String, Vec<VerifyingKey>>,
    peers: BTreeMap<String, SequencerConnect>,
    failed_peers: BTreeMap<String, String>,
    divergent_peers: BTreeMap<String, Vec<DivergentObservation>>,
    seen_divergent_slots: BTreeMap<String, BTreeSet<EventSlot>>,
    rejected_signatures: BTreeMap<String, usize>,
}

impl BftSequencerPool {
    /// Validates `config`, connects to every configured sequencer peer, and fails loudly upfront
    /// if fewer than `config.sequencer_trust_threshold` peers are reachable.
    pub fn connect(config: BftSequencerPoolConfig) -> Result<Self, BftPoolError> {
        config.validate()?;
        let total_peers = config.peers.len();
        let threshold = config.sequencer_trust_threshold;
        let reconnect_policy = config.reconnect_policy;

        let mut peers = BTreeMap::new();
        let mut failed_peers = BTreeMap::new();

        for spec in config.peers {
            let alias = spec.alias.trim().to_string();
            match SequencerConnect::connect_with_config(&spec.endpoint, spec.transport) {
                Ok(mut conn) => {
                    if let Some(ref policy) = reconnect_policy {
                        conn.set_reconnect_policy(policy.clone());
                    }
                    peers.insert(alias, conn);
                }
                Err(err) => {
                    failed_peers.insert(alias, err.to_string());
                }
            }
        }

        if peers.len() < threshold {
            return Err(BftPoolError::InsufficientInitialPeers {
                connected: peers.len(),
                threshold,
                failed: failed_peers,
            });
        }

        Ok(Self {
            threshold,
            total_peers,
            reconnect_policy,
            aggregator_limits: AggregatorLimits::default(),
            peer_verifying_keys: BTreeMap::new(),
            peers,
            failed_peers,
            divergent_peers: BTreeMap::new(),
            seen_divergent_slots: BTreeMap::new(),
            rejected_signatures: BTreeMap::new(),
        })
    }

    /// Configures per-peer Ed25519 verifying keys for cryptographic vote verification (`RT-047`).
    #[must_use]
    pub fn with_peer_verifying_keys(mut self, keys: BTreeMap<String, Vec<VerifyingKey>>) -> Self {
        self.peer_verifying_keys = keys;
        self
    }

    /// Replaces the pool's per-peer Ed25519 verifying keys (`RT-047`).
    pub fn set_peer_verifying_keys(&mut self, keys: BTreeMap<String, Vec<VerifyingKey>>) {
        self.peer_verifying_keys = keys;
    }

    /// Registers an Ed25519 verifying key for `alias` (`RT-047`).
    pub fn add_peer_verifying_key(&mut self, alias: impl Into<String>, key: VerifyingKey) {
        self.peer_verifying_keys
            .entry(alias.into())
            .or_default()
            .push(key);
    }

    /// Configures memory and sliding-window bounds for event aggregation (`RT-048`).
    #[must_use]
    pub fn with_aggregator_limits(mut self, limits: AggregatorLimits) -> Self {
        self.aggregator_limits = limits;
        self
    }

    /// Returns per-peer counts of votes rejected due to missing, malformed, or invalid signatures.
    pub fn rejected_signatures(&self) -> &BTreeMap<String, usize> {
        &self.rejected_signatures
    }

    /// Returns the configured trust threshold (`1 <= threshold <= total_peers`).
    pub fn threshold(&self) -> usize {
        self.threshold
    }

    /// Returns a deterministic snapshot of connected, failed, and divergent peers.
    pub fn health_snapshot(&self) -> BftHealthSnapshot {
        BftHealthSnapshot {
            threshold: self.threshold,
            total_peers: self.total_peers,
            connected_peers: self.peers.keys().cloned().collect(),
            failed_peers: self.failed_peers.clone(),
            divergent_peers: self.divergent_peers.clone(),
        }
    }

    /// Subscribes concurrently to all connected sequencer peers and emits each event to `on_event`
    /// only once at least `sequencer_trust_threshold` distinct peers agree on its canonical digest.
    ///
    /// - Tolerates up to `alive - threshold` mid-stream peer failures without interrupting delivery.
    /// - Records Byzantine / equivocating peers in [`BftHealthSnapshot::divergent_peers`] without
    ///   crashing honest delivery.
    /// - Fails loudly with [`BftPoolError::QuorumLost`] if remaining active peers drop below
    ///   `sequencer_trust_threshold`.
    pub fn subscribe_bft(
        &mut self,
        req: BftSubscribeRequest<'_>,
        mut on_event: impl FnMut(BftAgreedEvent) -> bool,
    ) -> Result<BftSubscribeOutcome, BftPoolError> {
        if self.peers.len() < self.threshold {
            return Err(BftPoolError::QuorumLost {
                alive: self.peers.len(),
                threshold: self.threshold,
                failed: self.failed_peers.clone(),
            });
        }

        let mut aggregator = ThresholdEventAggregator::new(self.threshold)?
            .with_limits(self.aggregator_limits)
            .with_peer_verifying_keys(self.peer_verifying_keys.clone());
        let internal_cancel = Arc::new(AtomicBool::new(false));
        let external_cancel = req.cancel.as_ref().map(Arc::clone);
        let deadline = req.wait.map(|w| Instant::now() + w);

        let peer_policy = self.reconnect_policy.clone().unwrap_or(ReconnectPolicy {
            max_retries: 0,
            initial_backoff: Duration::ZERO,
            max_backoff: Duration::ZERO,
            jitter_percent: 0,
        });

        let (tx, rx) = mpsc::sync_channel::<PeerMessage>(PEER_EVENT_CHANNEL_BOUND);
        let mut active_peers: BTreeSet<String> = self.peers.keys().cloned().collect();
        let mut newly_failed: BTreeMap<String, String> = BTreeMap::new();
        let mut events_delivered: usize = 0;
        let mut next_cursor = req.after_micros;
        let mut cancelled = false;
        let mut quorum_lost = false;

        let member = req.member;
        let synchronizer_id = req.synchronizer_id;
        let token = req.token;
        let after_micros = req.after_micros;
        let wait = req.wait;
        let max_events = req.max_events;
        let threshold = self.threshold;

        // [CANTON-NOTE: INVARIANT] `std::thread::scope` guarantees every per-peer subscription thread
        // observes `internal_cancel` and exits cleanly before `subscribe_bft` returns, eliminating
        // dangling background tasks or leaked gRPC streams on early exit or error.
        std::thread::scope(|scope| {
            for (alias, conn) in &mut self.peers {
                let alias_owned = alias.clone();
                let tx_peer = tx.clone();
                let cancel_peer = Arc::clone(&internal_cancel);
                let policy_peer = peer_policy.clone();

                scope.spawn(move || {
                    let mut peer_seq: u64 = 0;
                    let sub_req = ResilientSubscribeRequest {
                        member,
                        synchronizer_id,
                        token,
                        after_micros,
                        max_events: None,
                        wait,
                        policy: policy_peer,
                        cancel: Some(Arc::clone(&cancel_peer)),
                    };
                    let result = conn.subscribe_resilient(sub_req, |raw_bytes| {
                        if cancel_peer.load(Ordering::Acquire) {
                            return false;
                        }
                        let seq = peer_seq;
                        peer_seq = peer_seq.saturating_add(1);
                        tx_peer
                            .send(PeerMessage::Event {
                                alias: alias_owned.clone(),
                                peer_seq: seq,
                                raw_bytes,
                            })
                            .is_ok()
                    });

                    // Ignore post-cancellation teardown statuses so clean shutdown never looks like a fault.
                    if cancel_peer.load(Ordering::Acquire) {
                        return;
                    }
                    match result {
                        Ok(_) => {
                            let _ = tx_peer.send(PeerMessage::EndedCleanly { alias: alias_owned });
                        }
                        Err(err) => {
                            let _ = tx_peer.send(PeerMessage::Failed {
                                alias: alias_owned,
                                reason: err.to_string(),
                            });
                        }
                    }
                });
            }
            // Drop coordinator's sender so `rx` returns Disconnected once all peer threads exit.
            drop(tx);

            loop {
                if external_cancel
                    .as_ref()
                    .is_some_and(|flag| flag.load(Ordering::Acquire))
                {
                    cancelled = true;
                    internal_cancel.store(true, Ordering::Release);
                    break;
                }
                if max_events.is_some_and(|max| events_delivered >= max) {
                    internal_cancel.store(true, Ordering::Release);
                    break;
                }
                if deadline.is_some_and(|dl| Instant::now() >= dl) {
                    internal_cancel.store(true, Ordering::Release);
                    break;
                }

                let timeout = match deadline {
                    Some(dl) => dl
                        .saturating_duration_since(Instant::now())
                        .min(COORDINATOR_POLL_INTERVAL),
                    None => COORDINATOR_POLL_INTERVAL,
                };

                match rx.recv_timeout(timeout) {
                    Ok(PeerMessage::Event {
                        alias,
                        peer_seq,
                        raw_bytes,
                    }) => {
                        if let Some(agreed) = aggregator.observe_raw(&alias, peer_seq, raw_bytes) {
                            if let Some(ts) = agreed.timestamp_micros {
                                let candidate = ts.saturating_add(1);
                                next_cursor =
                                    Some(next_cursor.map_or(candidate, |prev| prev.max(candidate)));
                            }
                            events_delivered += 1;
                            let keep_going = on_event(agreed);
                            if !keep_going || max_events.is_some_and(|max| events_delivered >= max)
                            {
                                internal_cancel.store(true, Ordering::Release);
                                break;
                            }
                        }
                    }
                    Ok(PeerMessage::Failed { alias, reason }) => {
                        active_peers.remove(&alias);
                        newly_failed.insert(alias, reason);
                        if active_peers.len() < threshold {
                            quorum_lost = true;
                            internal_cancel.store(true, Ordering::Release);
                            break;
                        }
                    }
                    Ok(PeerMessage::EndedCleanly { alias }) => {
                        active_peers.remove(&alias);
                        if active_peers.len() < threshold {
                            let still_need_events =
                                max_events.is_some_and(|max| events_delivered < max);
                            if !newly_failed.is_empty() || still_need_events {
                                quorum_lost = true;
                            }
                            internal_cancel.store(true, Ordering::Release);
                            break;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        if max_events.is_some_and(|max| events_delivered < max)
                            && !newly_failed.is_empty()
                        {
                            quorum_lost = true;
                        }
                        break;
                    }
                }
            }
            // [CANTON-NOTE: INVARIANT] Drop `rx` BEFORE `std::thread::scope` joins peer threads so any
            // peer blocked on a full bounded `sync_channel` wakes immediately with `SendError` (`RT-048`).
            drop(rx);
        });

        // Merge newly observed failures, divergent peers, and rejected signatures into persistent health state.
        for (alias, reason) in &newly_failed {
            self.peers.remove(alias);
            self.failed_peers.insert(alias.clone(), reason.clone());
        }
        let max_div = self.aggregator_limits.max_divergent_per_peer;
        for (alias, observations) in aggregator.divergent_peers() {
            let seen = self.seen_divergent_slots.entry(alias.clone()).or_default();
            let list = self.divergent_peers.entry(alias.clone()).or_default();
            for obs in observations {
                if list.len() >= max_div {
                    break;
                }
                if seen.insert(obs.slot) {
                    list.push(obs.clone());
                }
            }
        }
        for (alias, &count) in aggregator.rejected_signatures() {
            let entry = self.rejected_signatures.entry(alias.clone()).or_default();
            *entry = entry.saturating_add(count);
        }

        if quorum_lost {
            return Err(BftPoolError::QuorumLost {
                alive: active_peers.len(),
                threshold: self.threshold,
                failed: self.failed_peers.clone(),
            });
        }

        Ok(BftSubscribeOutcome {
            events_delivered,
            next_cursor,
            cancelled,
            health: self.health_snapshot(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sequencing_wire::signed_sequenced_event;
    use crate::topology_wire::Ed25519Key;

    fn make_peer(alias: &str, endpoint: &str) -> SequencerPeerSpec {
        SequencerPeerSpec {
            alias: alias.to_string(),
            endpoint: endpoint.to_string(),
            transport: SequencerTransportConfig::default(),
        }
    }

    fn make_signed_event(ts: i64, message_id: &str, key_seed: u8) -> Vec<u8> {
        let key = Ed25519Key::from_seed([key_seed; 32]);
        let event = SequencedEvent {
            timestamp: ts,
            physical_synchronizer_id: "devnet::1220test::37-0".to_string(),
            message_id: Some(message_id.to_string()),
            ..Default::default()
        };
        signed_sequenced_event(&event, &key)
    }

    #[test]
    fn config_validate_rejects_empty_zero_excess_duplicate_and_bad_transport() {
        let empty = BftSequencerPoolConfig {
            peers: Vec::new(),
            sequencer_trust_threshold: 1,
            reconnect_policy: None,
        };
        assert_eq!(empty.validate(), Err(BftPoolError::EmptyPeers));

        let zero = BftSequencerPoolConfig {
            peers: vec![make_peer("sv1", "http://127.0.0.1:5001")],
            sequencer_trust_threshold: 0,
            reconnect_policy: None,
        };
        assert_eq!(zero.validate(), Err(BftPoolError::ZeroThreshold));

        let exceeds = BftSequencerPoolConfig {
            peers: vec![
                make_peer("sv1", "http://127.0.0.1:5001"),
                make_peer("sv2", "http://127.0.0.1:5002"),
            ],
            sequencer_trust_threshold: 3,
            reconnect_policy: None,
        };
        assert_eq!(
            exceeds.validate(),
            Err(BftPoolError::ThresholdExceedsPeers {
                threshold: 3,
                peer_count: 2
            })
        );

        let dup = BftSequencerPoolConfig {
            peers: vec![
                make_peer("sv1", "http://127.0.0.1:5001"),
                make_peer("sv1", "http://127.0.0.1:5002"),
            ],
            sequencer_trust_threshold: 2,
            reconnect_policy: None,
        };
        assert_eq!(
            dup.validate(),
            Err(BftPoolError::DuplicatePeerAlias {
                alias: "sv1".to_string()
            })
        );

        let empty_alias = BftSequencerPoolConfig {
            peers: vec![make_peer("   ", "http://127.0.0.1:5001")],
            sequencer_trust_threshold: 1,
            reconnect_policy: None,
        };
        assert_eq!(
            empty_alias.validate(),
            Err(BftPoolError::EmptyPeerAlias { index: 0 })
        );

        let mut bad_transport = make_peer("sv1", "http://127.0.0.1:5001");
        bad_transport.transport.connect_timeout = Duration::ZERO;
        let bad_cfg = BftSequencerPoolConfig {
            peers: vec![bad_transport],
            sequencer_trust_threshold: 1,
            reconnect_policy: None,
        };
        assert!(matches!(
            bad_cfg.validate(),
            Err(BftPoolError::InvalidPeerConfig { alias, .. }) if alias == "sv1"
        ));
    }

    #[test]
    fn canonical_digest_matches_across_distinct_sv_signing_keys() {
        let ev_sv1 = make_signed_event(1_000, "msg-1", 1);
        let ev_sv2 = make_signed_event(1_000, "msg-1", 2);
        assert_ne!(
            ev_sv1, ev_sv2,
            "distinct SV keys produce distinct wire bytes"
        );
        assert_eq!(
            canonical_event_digest(&ev_sv1),
            canonical_event_digest(&ev_sv2),
            "canonical digest hashes inner SequencedEvent payload only"
        );

        let tampered = make_signed_event(1_000, "msg-tampered", 3);
        assert_ne!(
            canonical_event_digest(&ev_sv1).1,
            canonical_event_digest(&tampered).1,
            "tampered payload must produce a different digest"
        );
    }

    #[test]
    fn aggregator_emits_once_at_threshold_and_flags_byzantine_peers_in_both_orders() {
        let mut agg = ThresholdEventAggregator::new(2).unwrap();

        // Order A: 2 honest peers agree first, then Byzantine peer arrives late for ts=100.
        let ev100_a = make_signed_event(100, "honest-100", 1);
        let ev100_b = make_signed_event(100, "honest-100", 2);
        let ev100_byz = make_signed_event(100, "tampered-100", 3);

        assert!(agg.observe_raw("sv1", 0, ev100_a).is_none());
        let agreed = agg
            .observe_raw("sv2", 0, ev100_b.clone())
            .expect("threshold=2 reached");
        assert_eq!(agreed.timestamp_micros, Some(100));
        assert_eq!(
            agreed.agreeing_peers,
            BTreeSet::from(["sv1".to_string(), "sv2".to_string()])
        );
        // Duplicate confirmation from sv2 must not re-emit.
        assert!(agg.observe_raw("sv2", 0, ev100_b).is_none());
        // Late Byzantine peer must not emit and must be recorded as divergent.
        assert!(agg.observe_raw("sv3", 0, ev100_byz).is_none());
        assert_eq!(agg.divergent_peers().get("sv3").map(Vec::len), Some(1));

        // Order B: Byzantine peer arrives FIRST for ts=200, then 2 honest peers agree.
        let ev200_byz = make_signed_event(200, "tampered-200", 3);
        let ev200_a = make_signed_event(200, "honest-200", 1);
        let ev200_b = make_signed_event(200, "honest-200", 2);

        assert!(agg.observe_raw("sv3", 1, ev200_byz).is_none());
        assert!(agg.observe_raw("sv1", 1, ev200_a).is_none());
        let agreed2 = agg
            .observe_raw("sv2", 1, ev200_b)
            .expect("honest quorum overrides early Byzantine vote");
        assert_eq!(agreed2.timestamp_micros, Some(200));
        assert_eq!(agg.divergent_peers().get("sv3").map(Vec::len), Some(2));
        assert_eq!(agg.decided_count(), 2);
    }

    #[test]
    fn aggregator_blocks_self_equivocating_peer_from_reaching_threshold_alone() {
        let mut agg = ThresholdEventAggregator::new(2).unwrap();
        let ev_a = make_signed_event(500, "v1", 1);
        let ev_b = make_signed_event(500, "v2", 1);

        assert!(agg.observe_raw("sv1", 0, ev_a.clone()).is_none());
        // Same peer repeating identical vote does not count twice.
        assert!(agg.observe_raw("sv1", 0, ev_a).is_none());
        // Same peer submitting conflicting vote is flagged as divergent and does not emit.
        assert!(agg.observe_raw("sv1", 0, ev_b).is_none());
        assert_eq!(agg.decided_count(), 0);
        assert_eq!(agg.divergent_peers().get("sv1").map(Vec::len), Some(1));
    }
}
