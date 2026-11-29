//! The rate of a participant's confirmation requests (`GrpcSequencerService.checkRate`).
//!
//! [CANTON-NOTE: SEMANTICS] A request is a confirmation request when a participant sends it to participants and mediators only
//! (`SubmissionRequestType.submissionRequestType`). Its sender's rate is bounded by the synchronizer's
//! `participant_synchronizer_limits.confirmation_requests_max_rate` (`DynamicSynchronizerParameters.defaultConfirmationRequestsMaxRate`,
//! 1000000/s), with bursts of `max-confirmation-requests-burst-factor` (`SequencerNodeParameterConfig`, 0.5) times the rate, by Canton's
//! `RateLimiter`: the approved tasks drain at the rate, and a request is approved while fewer than the burst are outstanding. A refused
//! request is `SequencerErrors.Overloaded`.
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use tonic::Status;

use crate::submission::Submission;

/// Canton's `maxConfirmationRequestsBurstFactor` default.
pub const BURST_FACTOR: f64 = 0.5;

/// Canton's `defaultConfirmationRequestsMaxRate`.
pub const DEFAULT_MAX_RATE: u32 = 1_000_000;

/// Default per-member rate limit (requests/sec) for non-confirmation submissions (time proofs,
/// self-sends, broadcasts) to prevent unbounded flood DoS (`RT-001`). Burst capacity is `0.5 * rate`
/// (`5_000`), keeping normal bursts and fast test suites unaffected while throttling sustained floods.
pub const DEFAULT_NON_CONFIRMATION_MAX_RATE: u32 = 10_000;

/// Idle duration after which a fully drained per-member rate limiter entry may be evicted (`RT-030`).
pub const DEFAULT_LIMITER_IDLE_TTL: Duration = Duration::from_secs(600);

/// Upper bound on tracked sender entries per rate-limiter map before idle/LRU eviction (`RT-030`).
pub const MAX_TRACKED_LIMITERS: usize = 4_096;

static CACHED_NON_CONFIRMATION_MAX_RATE: OnceLock<u32> = OnceLock::new();

fn default_non_confirmation_max_rate() -> u32 {
    *CACHED_NON_CONFIRMATION_MAX_RATE.get_or_init(|| {
        std::env::var("RUST_SEQUENCER_NON_CONFIRMATION_MAX_RATE")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_NON_CONFIRMATION_MAX_RATE)
    })
}

/// One participant's `RateLimiter` state.
#[derive(Debug, Clone, Copy)]
struct Limiter {
    rate: u32,
    last: Option<Instant>,
    approved: f64,
}

impl Limiter {
    fn new(rate: u32) -> Self {
        Self {
            rate,
            last: None,
            approved: 0.0,
        }
    }

    fn check_and_update(&mut self, now: Instant) -> bool {
        let rate = f64::from(self.rate);
        let drained = match self.last {
            Some(last) => (self.approved - rate * now.duration_since(last).as_secs_f64()).max(0.0),
            None => 0.0,
        };
        self.last = Some(now);
        if drained < BURST_FACTOR * rate {
            self.approved = drained + 1.0;
            true
        } else {
            self.approved = drained;
            false
        }
    }

    fn is_idle_at(&self, now: Instant, ttl: Duration) -> bool {
        let Some(last) = self.last else {
            return true;
        };
        let elapsed = now.saturating_duration_since(last);
        if elapsed < ttl {
            return false;
        }
        let rate = f64::from(self.rate);
        (self.approved - rate * elapsed.as_secs_f64()).max(0.0) == 0.0
    }
}

fn bound_limiter_map(limiters: &mut BTreeMap<String, Limiter>, sender: &str, now: Instant) {
    if limiters.contains_key(sender) || limiters.len() < MAX_TRACKED_LIMITERS {
        return;
    }
    limiters.retain(|_, l| !l.is_idle_at(now, DEFAULT_LIMITER_IDLE_TTL));
    while limiters.len() >= MAX_TRACKED_LIMITERS {
        let oldest = limiters
            .iter()
            .min_by_key(|(_, l)| l.last)
            .map(|(k, _)| k.clone());
        let Some(key) = oldest else {
            break;
        };
        limiters.remove(&key);
    }
}

/// The limiters of every member that sent confirmation or non-confirmation requests.
#[derive(Debug, Default)]
pub struct ConfirmationRates {
    limiters: Mutex<BTreeMap<String, Limiter>>,
    non_confirmation_limiters: Mutex<BTreeMap<String, Limiter>>,
}

impl ConfirmationRates {
    /// Refuses `submission` when it is a participant's confirmation request past `rate` per second,
    /// or when a non-confirmation request exceeds the per-member non-confirmation flood limit (`RT-001`).
    pub(crate) fn check(&self, submission: &Submission, rate: u32) -> Result<(), Status> {
        self.check_at(submission, rate, Instant::now())
    }

    pub(crate) fn check_at(
        &self,
        submission: &Submission,
        rate: u32,
        now: Instant,
    ) -> Result<(), Status> {
        if !is_confirmation_request(submission) {
            return self.check_sender_in(
                &self.non_confirmation_limiters,
                &submission.sender,
                default_non_confirmation_max_rate(),
                now,
                "Non-confirmation submission rate exceeds rate limit",
            );
        }
        self.check_sender_in(
            &self.limiters,
            &submission.sender,
            rate,
            now,
            "Submission rate exceeds rate limit",
        )
    }

    fn check_sender_in(
        &self,
        map: &Mutex<BTreeMap<String, Limiter>>,
        sender: &str,
        rate: u32,
        now: Instant,
        prefix: &str,
    ) -> Result<(), Status> {
        // [CANTON-NOTE: DEFENSIVE] The limiters are counters: a poisoned lock keeps them.
        let mut limiters = map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        bound_limiter_map(&mut limiters, sender, now);
        let limiter = limiters
            .entry(sender.to_string())
            .or_insert_with(|| Limiter::new(rate));
        // a changed rate starts a new limiter (`getOrUpdateRateLimiter`)
        if limiter.rate != rate {
            *limiter = Limiter::new(rate);
        }
        if limiter.check_and_update(now) {
            Ok(())
        } else {
            Err(crate::sequencing::overloaded(format!(
                "{prefix} of {rate}/s."
            )))
        }
    }

    /// Evicts idle, fully-drained rate limiter entries older than [`DEFAULT_LIMITER_IDLE_TTL`] (`RT-030`).
    pub fn evict_idle(&self) -> usize {
        self.evict_idle_at(Instant::now(), DEFAULT_LIMITER_IDLE_TTL)
    }

    /// Evicts idle, fully-drained rate limiter entries older than `ttl` relative to `now` (`RT-030`).
    pub fn evict_idle_at(&self, now: Instant, ttl: Duration) -> usize {
        let mut removed = 0usize;
        for map in [&self.limiters, &self.non_confirmation_limiters] {
            let mut limiters = map
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let before = limiters.len();
            limiters.retain(|_, l| !l.is_idle_at(now, ttl));
            removed += before - limiters.len();
        }
        removed
    }

    /// Returns `(confirmation_limiters, non_confirmation_limiters)` currently tracked.
    pub fn tracked_counts(&self) -> (usize, usize) {
        let conf = self
            .limiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        let non_conf = self
            .non_confirmation_limiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        (conf, non_conf)
    }
}

fn is_confirmation_request(submission: &Submission) -> bool {
    if !submission.sender.starts_with("PAR::") {
        return false;
    }
    let addresses = submission.addresses();
    let participants = addresses.iter().any(|a| a.starts_with("PAR::"));
    let mediators = addresses
        .iter()
        .any(|a| a.starts_with("MED::") || a.starts_with("MGR::"));
    let others = addresses
        .iter()
        .any(|a| !(a.starts_with("PAR::") || a.starts_with("MED::") || a.starts_with("MGR::")));
    participants && mediators && !others
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bursts_up_to_half_the_rate_then_the_rate() {
        let start = Instant::now();
        let mut limiter = Limiter::new(10);
        let approved = (0..10).filter(|_| limiter.check_and_update(start)).count();
        assert_eq!(approved, 5, "a burst of 0.5 x 10");
        // 150 ms drain 1.5 of the 5 outstanding: 3.5 and 4.5 are under the burst, 5.5 is not
        let later = start + std::time::Duration::from_millis(150);
        let approved = (0..10).filter(|_| limiter.check_and_update(later)).count();
        assert_eq!(approved, 2);
    }

    #[test]
    fn a_rate_of_zero_refuses_everything() {
        assert!(!Limiter::new(0).check_and_update(Instant::now()));
    }

    #[test]
    fn rt030_idle_limiters_evicted_after_ttl_while_active_retained() {
        let rates = ConfirmationRates::default();
        let t0 = Instant::now();
        for i in 0..1_000 {
            let sender = format!("PAR::churn-{i}::1220aa");
            rates
                .check_sender_in(&rates.limiters, &sender, DEFAULT_MAX_RATE, t0, "test")
                .unwrap();
        }
        assert_eq!(rates.tracked_counts().0, 1_000);
        // Active sender within TTL is NOT evicted (negative control).
        let mid = t0 + DEFAULT_LIMITER_IDLE_TTL - Duration::from_secs(1);
        assert_eq!(rates.evict_idle_at(mid, DEFAULT_LIMITER_IDLE_TTL), 0);
        assert_eq!(rates.tracked_counts().0, 1_000);

        // Refresh one active sender just before TTL elapses, then evict at t0 + TTL.
        rates
            .check_sender_in(
                &rates.limiters,
                "PAR::active::1220bb",
                DEFAULT_MAX_RATE,
                mid,
                "test",
            )
            .unwrap();
        let after_ttl = t0 + DEFAULT_LIMITER_IDLE_TTL;
        let evicted = rates.evict_idle_at(after_ttl, DEFAULT_LIMITER_IDLE_TTL);
        assert_eq!(evicted, 1_000, "all 1,000 idle senders must be evicted");
        assert_eq!(
            rates.tracked_counts().0,
            1,
            "recently active sender must remain"
        );
        // Once the active sender also passes TTL, map drops to 0.
        assert_eq!(
            rates.evict_idle_at(mid + DEFAULT_LIMITER_IDLE_TTL, DEFAULT_LIMITER_IDLE_TTL),
            1
        );
        assert_eq!(rates.tracked_counts().0, 0);
    }
}
