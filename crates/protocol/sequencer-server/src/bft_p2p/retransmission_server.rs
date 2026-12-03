//! A running node answers a peer's retransmission request (U-71, U-74 L1): the messages and commit certificates the peer's status says it lacks,
//! of this node's epoch from the consensus, of an earlier epoch from the completed epochs it keeps (`RetransmissionsManager.handleMessage`).

use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30 as bft;

use super::epoch_store::EpochLookup;
use super::{lock_critical, lock_or_recover, BftOrderingMessage, Consensus, SignedMessage};

/// `BftBlockOrdererConfig.DefaultConsensusWindowSizeForRetransmissionOfCommitCertificates`
/// (`RetransmissionsManager.scala:470-489`, `BftBlockOrdererConfig.scala:350-352`).
pub const MAX_CERTIFICATES_PER_RETRANSMISSION_RESPONSE: usize =
    canton_bft_orderer::config::DEFAULT_CONSENSUS_WINDOW_SIZE_FOR_RETRANSMISSION_OF_COMMIT_CERTIFICATES;

/// `RetransmissionsManager.RetransmissionRequestPeriod`: 3 seconds (`1/3` req/sec base rate).
const RETRANSMISSION_REQUEST_PERIOD_SECS: f64 = 3.0;
/// `BftBlockOrdererConfig.DefaultConsensusExtraAllowedRetransmissionRequestsPerSecond`.
const EXTRA_ALLOWED_RETRANSMISSION_REQUESTS_PER_SECOND: f64 = 2.0;
/// `RetransmissionsManager.MaxRetransmissionRequestBurstFactorPerNode`.
const MAX_RETRANSMISSION_REQUEST_BURST_FACTOR_PER_NODE: f64 = 6.0;

#[derive(Debug, Clone)]
struct TokenBucketState {
    last_update: std::time::Instant,
    approved_tasks: f64,
}

/// Per-peer token-bucket rate limiter modeled after Canton's `BftNodeRateLimiter` + `RateLimiter`
/// (`RetransmissionsManager.scala:95-104`, `BftNodeRateLimiter.scala:12-35`, `RateLimiter.scala:30-66`).
///
/// [CANTON-NOTE: SEMANTICS] Sustained rate `1/3 + 2.0 = 2.333... req/s` with burst factor `6.0`
/// (`maxBurst = 14.0`) allows `500ms` end-of-epoch status polling (`2.0 req/s`) and L3
/// missing-`PrePrepare` bursts while throttling abusive floods.
#[derive(Debug)]
pub struct RetransmissionRateLimiter {
    max_tasks_per_second: f64,
    max_burst: f64,
    peers: std::collections::BTreeMap<String, TokenBucketState>,
}

impl Default for RetransmissionRateLimiter {
    fn default() -> Self {
        Self::with_extra_rps(EXTRA_ALLOWED_RETRANSMISSION_REQUESTS_PER_SECOND)
    }
}

impl RetransmissionRateLimiter {
    pub fn with_extra_rps(extra_rps: f64) -> Self {
        Self::new(
            1.0 / RETRANSMISSION_REQUEST_PERIOD_SECS + extra_rps,
            MAX_RETRANSMISSION_REQUEST_BURST_FACTOR_PER_NODE,
        )
    }

    pub fn new(max_tasks_per_second: f64, max_burst_factor: f64) -> Self {
        Self {
            max_tasks_per_second,
            max_burst: max_burst_factor * max_tasks_per_second,
            peers: std::collections::BTreeMap::new(),
        }
    }

    pub fn check_and_update_rate(&mut self, peer: &str, now: std::time::Instant) -> bool {
        let state = self
            .peers
            .entry(peer.to_string())
            .or_insert(TokenBucketState {
                last_update: now,
                approved_tasks: 0.0,
            });
        let elapsed_secs = now
            .saturating_duration_since(state.last_update)
            .as_secs_f64();
        let adjust = self.max_tasks_per_second * elapsed_secs;
        let new_approved = (state.approved_tasks - adjust).max(0.0);
        state.last_update = now;
        if new_approved < self.max_burst {
            state.approved_tasks = new_approved + 1.0;
            true
        } else {
            state.approved_tasks = new_approved;
            false
        }
    }
}

impl Consensus {
    /// Enforces the per-peer retransmission token bucket BEFORE Ed25519 signature verification
    /// (`RetransmissionsManager.scala:191-198, 326-347`), preventing signature-verification CPU DoS.
    pub fn check_retransmission_rate_limit(&self, peer: &str, now: std::time::Instant) -> bool {
        self.metrics.record_retransmission_request_in();
        let allowed = lock_or_recover(&self.retransmitted_to, "retransmitted_to")
            .check_and_update_rate(peer, now);
        if !allowed {
            self.metrics.record_retransmission_rate_limited();
            crate::diag::diag_eprintln!(
                "RETRANSMISSION dropped request from {peer} due to pre-verify rate limiting"
            );
        }
        allowed
    }

    /// A peer's retransmission request, its signature checked by the caller. Returns how many certificates/messages went back.
    pub(super) fn answer_retransmission(&self, signed: &SignedMessage) -> Result<usize, String> {
        self.answer_retransmission_at(signed, std::time::Instant::now())
    }

    pub(super) fn answer_retransmission_pre_rate_limited(
        &self,
        signed: &SignedMessage,
    ) -> Result<usize, String> {
        self.answer_retransmission_inner(signed, None)
    }

    /// Same as [`Self::answer_retransmission`] with an explicit monotonic timestamp for deterministic testing.
    pub fn answer_retransmission_at(
        &self,
        signed: &SignedMessage,
        now: std::time::Instant,
    ) -> Result<usize, String> {
        self.answer_retransmission_inner(signed, Some(now))
    }

    fn answer_retransmission_inner(
        &self,
        signed: &SignedMessage,
        rate_limit_now: Option<std::time::Instant>,
    ) -> Result<usize, String> {
        let Some(status) = canton_bft_orderer::wire::unwrap_versioned(&signed.message, 30)
            .ok()
            .and_then(|inner| {
                canton_proto::depth::decode::<bft::EpochStatus>(inner.as_slice()).ok()
            })
        else {
            if rate_limit_now.is_some() {
                self.metrics.record_retransmission_request_in();
            }
            return Ok(0);
        };
        if let Some(now) = rate_limit_now {
            if !self.check_retransmission_rate_limit(&signed.from, now) {
                return Ok(0);
            }
        }
        let current = {
            let guard = lock_critical(&self.node, "node").inspect_err(|e| self.health.trip(e))?;
            match guard.as_ref() {
                Some(node) if node.epoch_number() == status.epoch_number => {
                    Some(node.retransmission_for(&status))
                }
                Some(node) if node.epoch_number() < status.epoch_number => return Ok(0),
                Some(_) => None,
                None => return Ok(0),
            }
        };
        let answer = match current {
            Some(answer) => answer,
            // `PreviousEpochsRetransmissionsTracker`: an earlier epoch this node completed, certificates only
            None => canton_bft_orderer::node::Retransmission {
                messages: Vec::new(),
                certificates: match self.lookup_epoch(status.epoch_number) {
                    Ok(EpochLookup::Found(all)) => {
                        canton_bft_orderer::node::past_certificates_missing_from(&status, &all)
                    }
                    Ok(_) => Vec::new(),
                    Err(err) => {
                        crate::diag::diag_eprintln!(
                            "RETRANSMISSION epoch {} of {} cannot be read: {err}",
                            status.epoch_number,
                            signed.from
                        );
                        Vec::new()
                    }
                },
            },
        };
        if answer.messages.is_empty() && answer.certificates.is_empty() {
            return Ok(0);
        }
        let sender = lock_or_recover(&self.peer_senders, "peer_senders")
            .get(&signed.from)
            .cloned();
        let Some(sender) = sender else {
            return Ok(0);
        };
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
            bft_ordering_message_body::Message, retransmission_message, BftOrderingMessageBody, RetransmissionMessage,
        };
        let envelope = |message: Message| BftOrderingMessage {
            trace_context: String::new(),
            body: Some(BftOrderingMessageBody {
                message: Some(message),
            }),
            sent_by: self.member.clone(),
            sent_at: None,
        };
        // `IssSegmentModule.scala:409-418`: the messages go to the peer as consensus messages (their signatures are their senders'),
        // and certificates are chunked into windows of `MAX_CERTIFICATES_PER_RETRANSMISSION_RESPONSE` (`RetransmissionsManager.scala:470-489`).
        let message_count = answer.messages.len();
        for (sent_messages, message) in answer.messages.into_iter().enumerate() {
            let msg = envelope(Message::ConsensusMessage(message));
            super::metrics::check_oversized_p2p_message(
                &msg,
                super::MAX_REQUEST_PAYLOAD_BYTES,
                false,
                &self.metrics,
            );
            if sender.try_send(msg).is_err() {
                self.metrics.record_p2p_send_dropped();
                return Ok(sent_messages);
            }
        }
        let window = self
            .config()
            .consensus_window_size_for_retransmission_of_commit_certificates;
        let cert_chunks: Vec<Vec<bft::CommitCertificate>> = if answer.certificates.is_empty() {
            Vec::new()
        } else {
            match window {
                Some(w) => {
                    let size = w.max(1);
                    answer
                        .certificates
                        .chunks(size)
                        .map(|c| c.to_vec())
                        .collect()
                }
                None => vec![answer.certificates],
            }
        };
        let mut sent_certs = 0usize;
        for chunk in cert_chunks {
            let chunk_len = chunk.len();
            let msg = envelope(Message::RetransmissionMessage(RetransmissionMessage {
                message: Some(retransmission_message::Message::RetransmissionResponse(
                    bft::RetransmissionResponse {
                        commit_certificates: chunk,
                    },
                )),
            }));
            super::metrics::check_oversized_p2p_message(
                &msg,
                super::MAX_REQUEST_PAYLOAD_BYTES,
                false,
                &self.metrics,
            );
            if sender.try_send(msg).is_err() {
                self.metrics.record_p2p_send_dropped();
                return Ok(message_count + sent_certs);
            }
            sent_certs += chunk_len;
            self.metrics
                .record_retransmission_response_sent(chunk_len as u64);
        }
        crate::diag::diag_eprintln!(
            "RETRANSMISSION sends {message_count} message(s) and {sent_certs} commit certificate(s) of epoch {} to {}",
            status.epoch_number,
            signed.from
        );
        Ok(message_count + sent_certs)
    }

    /// Runs pre-verify per-peer rate limiting on an incoming `RetransmissionRequest` before
    /// invoking `verify_fn` (`RetransmissionsManager.scala:191-198, 326-347`).
    ///
    /// Returns `true` if the request passed rate limiting and signature verification (and was
    /// dispatched), `false` if dropped by rate limiting or failed verification.
    pub fn dispatch_retransmission_request_with_verifier<F>(
        &self,
        sent_by: &str,
        signed: &SignedMessage,
        now: std::time::Instant,
        verify_fn: F,
    ) -> bool
    where
        F: FnOnce(&SignedMessage) -> Result<(), String>,
    {
        let rate_key = if sent_by.is_empty() {
            signed.from.as_str()
        } else {
            sent_by
        };
        if !self.check_retransmission_rate_limit(rate_key, now) {
            return false;
        }
        match verify_fn(signed) {
            Ok(()) => {
                if let Some(epoch) = super::catchup_detector::status_epoch_of(signed) {
                    if let Err(err) = self.observe_peer_epoch(&signed.from, epoch) {
                        self.health.trip(&err);
                        crate::diag::diag_eprintln!(
                            "P2P {sent_by}: catch-up detection halted on poisoned state: {err}"
                        );
                    }
                }
                self.on_status_pre_rate_limited(signed);
                true
            }
            Err(e) => {
                self.emit_non_compliance(
                    rate_key,
                    super::NonComplianceType::ConsensusInvalidMessage,
                );
                crate::diag::diag_eprintln!(
                    "P2P {sent_by}: epoch status, signature NOT verified: {e}"
                );
                false
            }
        }
    }
}

/// Dispatches an incoming `RetransmissionRequest`, enforcing pre-verify rate limiting before
/// running Ed25519 signature verification (`RetransmissionsManager.scala:191-198`).
pub(super) async fn handle_incoming_retransmission_request(
    registry: &crate::onboarding::Registry,
    consensus: &Option<std::sync::Arc<Consensus>>,
    admin_url: &str,
    physical: &str,
    sent_by: &str,
    signed: SignedMessage,
) {
    use canton_bft_orderer::wire::AuthenticatedMessageType as Kind;
    let Some(c) = consensus else {
        return;
    };
    let rate_key = if sent_by.is_empty() {
        signed.from.as_str()
    } else {
        sent_by
    };
    if !c.check_retransmission_rate_limit(rate_key, std::time::Instant::now()) {
        return;
    }
    match super::transport::verify_signed_message(
        registry,
        Kind::BftSignedRetransmissionMessage,
        &signed,
    ) {
        Ok(()) => {
            if !c.is_started() && !admin_url.is_empty() {
                if let Ok(r) = super::registry::sequencer_registry(admin_url, physical).await {
                    c.set_nodes(r.members());
                }
            }
            if let Some(epoch) = super::catchup_detector::status_epoch_of(&signed) {
                if let Err(err) = c.observe_peer_epoch(&signed.from, epoch) {
                    c.trip_health(&err);
                    crate::diag::diag_eprintln!(
                        "P2P {sent_by}: catch-up detection halted on poisoned state: {err}"
                    );
                }
            }
            c.on_status_pre_rate_limited(&signed);
            crate::diag::diag_eprintln!("P2P {sent_by}: epoch status, signature VERIFIED");
        }
        Err(e) => {
            c.emit_non_compliance(rate_key, super::NonComplianceType::ConsensusInvalidMessage);
            crate::diag::diag_eprintln!("P2P {sent_by}: epoch status, signature NOT verified: {e}");
        }
    }
}
