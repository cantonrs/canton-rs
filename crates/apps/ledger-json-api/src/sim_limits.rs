//! S-SIM-004: Synchronizer limit pre-check engine (`LimitCheckEntry`, `LimitVerdict`, `evaluate_limits`)
//! for `SimulationReport.limits` (`L1`: dynamic `max_request_size`, `L2`: participant available traffic balance).
//!
//! [CANTON-NOTE: SEMANTICS]
//! - All size and traffic comparisons are pure `u64`/`u128` integer math (`A6`, `L-A4`) — zero floating-point types.
//! - `L1` compares the cumulative decompressed `EnvelopeWithoutRecipients` byte count of the confirmation request
//!   batch against the dynamic synchronizer parameter `max_request_size` (`DEFAULT_MAX_REQUEST_SIZE` = 10 MiB when unset):
//!   `observed <= limit` -> `"ok"`, `observed > limit` -> `"exceeds"` (`L-A1`, `L-A2`), matching sequencer `Submission::parse`
//!   and participant `sequencing_wire::check_submission_request_size`.
//! - `L2` compares `cost.total` against the participant's available traffic at timestamp `at`:
//!   `available = base_available.saturating_add(extra_purchased.saturating_sub(extra_consumed))` (matching
//!   `sequencer-server/src/traffic.rs`), ONLY when `enforce_rate_limiting == true` (`L-A3`). When
//!   `enforce_rate_limiting == false`, `L2` is strictly `"not-enforced"` regardless of balance or cost (`L-05`).
use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};

/// Default dynamic synchronizer `max_request_size` (10 MiB = 10,485,760 bytes) when unset.
pub const DEFAULT_MAX_REQUEST_SIZE: u64 = 10 * 1024 * 1024;

/// Limit identifier for dynamic `max_request_size` enforcement (`S-SIM-004` `L1`).
pub const LIMIT_ID_MAX_REQUEST_SIZE: &str = "L1";

/// Limit identifier for participant available traffic balance (`S-SIM-004` `L2`).
pub const LIMIT_ID_TRAFFIC_BALANCE: &str = "L2";

/// Verdict of a single synchronizer limit pre-check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum LimitVerdict {
    #[serde(rename = "ok")]
    Ok,
    #[serde(rename = "exceeds")]
    Exceeds,
    #[serde(rename = "not-enforced")]
    NotEnforced,
}

impl LimitVerdict {
    /// Canonical lowercase JSON/display label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Exceeds => "exceeds",
            Self::NotEnforced => "not-enforced",
        }
    }
}

impl fmt::Display for LimitVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One row of `SimulationReport.limits`.
///
/// [CANTON-NOTE: INVARIANT] Fields are declared in alphabetical order so serde JSON serialization matches
/// canonical `BTreeMap` key ordering (`A1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitCheckEntry {
    pub id: String,
    pub limit: u64,
    pub name: String,
    pub observed: u64,
    pub verdict: LimitVerdict,
}

impl LimitCheckEntry {
    /// Converts this entry into a deterministic `BTreeMap` JSON representation.
    pub fn to_json_map(&self) -> BTreeMap<&'static str, Json> {
        let mut map = BTreeMap::new();
        map.insert("id", json!(self.id));
        map.insert("limit", json!(self.limit));
        map.insert("name", json!(self.name));
        map.insert("observed", json!(self.observed));
        map.insert("verdict", json!(self.verdict.as_str()));
        map
    }
}

/// Participant traffic balance snapshot at an evaluation timestamp `at`.
///
/// [CANTON-NOTE: SEMANTICS] Mirrors Canton's `TrafficState` (`sequencer-server/src/traffic.rs`):
/// `base_available` is the base traffic remainder (refilled up to `max_base` at `at`), while `extra_purchased`
/// and `extra_consumed` track cumulative extra traffic. Extra traffic underflow (`extra_consumed > extra_purchased`)
/// saturates extra remainder to `0` without reducing `base_available` or panicking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrafficBalanceSnapshot {
    /// Base traffic available at evaluation time `at`.
    pub base_available: u64,
    /// Cumulative extra traffic purchased for the member.
    pub extra_purchased: u64,
    /// Cumulative extra traffic spent by the member.
    pub extra_consumed: u64,
}

impl TrafficBalanceSnapshot {
    /// Creates a snapshot from raw Canton `TrafficState` fields (clamping negative `i64` values to `0`)
    /// and computes integer base refill from `state_at_micros` to `at_micros` with zero floating-point math.
    pub fn from_traffic_state_at(
        base_remainder: i64,
        extra_purchased: i64,
        extra_consumed: i64,
        state_at_micros: i64,
        at_micros: i64,
        max_base: u64,
        accumulation_micros: i64,
    ) -> Self {
        let base_rem = u64::try_from(base_remainder.max(0)).unwrap_or(0);
        let purchased = u64::try_from(extra_purchased.max(0)).unwrap_or(0);
        let consumed = u64::try_from(extra_consumed.max(0)).unwrap_or(0);
        let base_available = compute_base_at_integer(
            base_rem,
            state_at_micros,
            at_micros,
            max_base,
            accumulation_micros,
        );
        Self {
            base_available,
            extra_purchased: purchased,
            extra_consumed: consumed,
        }
    }

    /// Total traffic available for spending at `at`, using saturating `u64` arithmetic:
    /// `base_available + (extra_purchased - extra_consumed)` with underflow/overflow saturation.
    pub const fn available(self) -> u64 {
        let extra_remaining = self.extra_purchased.saturating_sub(self.extra_consumed);
        self.base_available.saturating_add(extra_remaining)
    }
}

/// Computes refilled base traffic at `at_micros` from `base_remainder` recorded at `state_at_micros`
/// using pure `u128`/`u64` integer division (zero floats, zero overflow panics).
pub fn compute_base_at_integer(
    base_remainder: u64,
    state_at_micros: i64,
    at_micros: i64,
    max_base: u64,
    accumulation_micros: i64,
) -> u64 {
    if accumulation_micros <= 0 {
        return max_base.min(base_remainder);
    }
    let elapsed_i128 = i128::from(at_micros) - i128::from(state_at_micros);
    if elapsed_i128 <= 0 {
        return max_base.min(base_remainder);
    }
    let elapsed = elapsed_i128 as u128;
    let refill_u128 = elapsed.saturating_mul(u128::from(max_base)) / (accumulation_micros as u128);
    let refill = u64::try_from(refill_u128).unwrap_or(u64::MAX);
    max_base.min(base_remainder.saturating_add(refill))
}

/// Exact protobuf-encoded byte length of an unsigned `EnvelopeWithoutRecipients` with `content_len` bytes.
///
/// [CANTON-NOTE: SEMANTICS] Matches `EnvelopeWithoutRecipients { content, signatures: [] }.encoded_len()`
/// and `canton_participant::sequencing_wire::envelope_decompressed_len(content_len, &[])`: field 1 (`bytes content`)
/// is omitted when empty (0 bytes) and otherwise takes 1 tag byte + varint length + `content_len`.
pub fn envelope_decompressed_len(content_len: usize) -> u64 {
    if content_len == 0 {
        0
    } else {
        let len = content_len as u64;
        1u64.saturating_add(prost::encoding::encoded_len_varint(len) as u64)
            .saturating_add(len)
    }
}

/// Cumulative decompressed `EnvelopeWithoutRecipients` byte count for a batch of unsigned envelopes given their
/// plain content lengths — the exact `L1` observed metric enforced by sequencer `Submission::parse`.
pub fn batch_envelopes_observed_bytes(envelope_content_lens: &[usize]) -> u64 {
    envelope_content_lens.iter().fold(0u64, |acc, &len| {
        acc.saturating_add(envelope_decompressed_len(len))
    })
}

/// Inputs to [`evaluate_limits`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitEvaluationInput {
    /// Dynamic synchronizer `max_request_size` in bytes (`None` falls back to [`DEFAULT_MAX_REQUEST_SIZE`]).
    pub max_request_size: Option<u64>,
    /// Observed cumulative decompressed `EnvelopeWithoutRecipients` byte size of the submission batch.
    pub observed_request_bytes: u64,
    /// Whether `TrafficControlParameters.enforce_rate_limiting` is enabled on the synchronizer.
    pub enforce_rate_limiting: bool,
    /// Estimated total traffic cost (`cost.total`) of the submission.
    pub cost_total: u64,
    /// Participant traffic balance snapshot at evaluation time `at`.
    pub traffic_balance: TrafficBalanceSnapshot,
}

/// Evaluates `L1` (`max_request_size`) and `L2` (`traffic_balance`) in deterministic `[L1, L2]` order.
pub fn evaluate_limits(input: &LimitEvaluationInput) -> Vec<LimitCheckEntry> {
    let max_req_limit = input.max_request_size.unwrap_or(DEFAULT_MAX_REQUEST_SIZE);
    let l1_verdict = if input.observed_request_bytes <= max_req_limit {
        LimitVerdict::Ok
    } else {
        LimitVerdict::Exceeds
    };

    let available_traffic = input.traffic_balance.available();
    let l2_verdict = if !input.enforce_rate_limiting {
        LimitVerdict::NotEnforced
    } else if input.cost_total <= available_traffic {
        LimitVerdict::Ok
    } else {
        LimitVerdict::Exceeds
    };

    vec![
        LimitCheckEntry {
            id: LIMIT_ID_MAX_REQUEST_SIZE.to_string(),
            limit: max_req_limit,
            name: "max_request_size".to_string(),
            observed: input.observed_request_bytes,
            verdict: l1_verdict,
        },
        LimitCheckEntry {
            id: LIMIT_ID_TRAFFIC_BALANCE.to_string(),
            limit: available_traffic,
            name: "traffic_balance".to_string(),
            observed: input.cost_total,
            verdict: l2_verdict,
        },
    ]
}

/// Returns `true` if any evaluated limit entry has verdict [`LimitVerdict::Exceeds`].
/// Used by `S-SIM-003` CLI to return exit code `3` even when LF interpretation succeeded.
pub fn has_exceeded_limit(entries: &[LimitCheckEntry]) -> bool {
    entries.iter().any(|e| e.verdict == LimitVerdict::Exceeds)
}

/// Returns a single-line warning banner for the first exceeded limit, or `None` iff `!has_exceeded_limit(entries)`.
/// Ready for `S-SIM-003` text output first-line warning.
pub fn first_warning_line(entries: &[LimitCheckEntry]) -> Option<String> {
    let exceeded = entries
        .iter()
        .find(|e| e.verdict == LimitVerdict::Exceeds)?;
    Some(format!(
        "WARNING: synchronizer limit {} ({}) exceeded: observed {} > limit {}",
        exceeded.id, exceeded.name, exceeded.observed, exceeded.limit
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use canton_proto::com::digitalasset::canton::protocol::v31::EnvelopeWithoutRecipients;
    use prost::Message;

    #[test]
    fn default_max_request_size_allows_small_request_and_not_enforced_when_rate_limiting_off() {
        let entries = evaluate_limits(&LimitEvaluationInput {
            max_request_size: None,
            observed_request_bytes: 2_048,
            enforce_rate_limiting: false,
            cost_total: 5_000,
            traffic_balance: TrafficBalanceSnapshot::default(),
        });
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].id, "L1");
        assert_eq!(entries[0].limit, DEFAULT_MAX_REQUEST_SIZE);
        assert_eq!(entries[0].observed, 2_048);
        assert_eq!(entries[0].verdict, LimitVerdict::Ok);
        assert_eq!(entries[1].id, "L2");
        assert_eq!(entries[1].limit, 0);
        assert_eq!(entries[1].observed, 5_000);
        assert_eq!(entries[1].verdict, LimitVerdict::NotEnforced);
        assert!(!has_exceeded_limit(&entries));
        assert_eq!(first_warning_line(&entries), None);
    }

    #[test]
    fn exact_boundaries_for_l1_and_l2_honor_less_than_or_equal() {
        let eq_entries = evaluate_limits(&LimitEvaluationInput {
            max_request_size: Some(1_000),
            observed_request_bytes: 1_000,
            enforce_rate_limiting: true,
            cost_total: 500,
            traffic_balance: TrafficBalanceSnapshot {
                base_available: 200,
                extra_purchased: 400,
                extra_consumed: 100,
            },
        });
        assert_eq!(eq_entries[0].verdict, LimitVerdict::Ok);
        assert_eq!(eq_entries[1].limit, 500);
        assert_eq!(eq_entries[1].verdict, LimitVerdict::Ok);
        assert!(!has_exceeded_limit(&eq_entries));
        assert_eq!(first_warning_line(&eq_entries), None);

        let l1_over = evaluate_limits(&LimitEvaluationInput {
            max_request_size: Some(1_000),
            observed_request_bytes: 1_001,
            enforce_rate_limiting: true,
            cost_total: 500,
            traffic_balance: TrafficBalanceSnapshot {
                base_available: 500,
                extra_purchased: 0,
                extra_consumed: 0,
            },
        });
        assert_eq!(l1_over[0].verdict, LimitVerdict::Exceeds);
        assert_eq!(l1_over[1].verdict, LimitVerdict::Ok);
        assert!(has_exceeded_limit(&l1_over));
        let warn = first_warning_line(&l1_over).expect("warning present");
        assert!(warn.contains("L1") && warn.contains("1001") && warn.contains("1000"));

        let l2_over = evaluate_limits(&LimitEvaluationInput {
            max_request_size: Some(1_000),
            observed_request_bytes: 1_000,
            enforce_rate_limiting: true,
            cost_total: 501,
            traffic_balance: TrafficBalanceSnapshot {
                base_available: 200,
                extra_purchased: 400,
                extra_consumed: 100,
            },
        });
        assert_eq!(l2_over[0].verdict, LimitVerdict::Ok);
        assert_eq!(l2_over[1].verdict, LimitVerdict::Exceeds);
        assert!(has_exceeded_limit(&l2_over));
        let warn2 = first_warning_line(&l2_over).expect("warning present");
        assert!(warn2.contains("L2") && warn2.contains("501") && warn2.contains("500"));
    }

    #[test]
    fn adversarial_zero_overflow_underflow_and_deterministic_json_keys() {
        // limit == 0, observed == 0 => ok; observed == 1 => exceeds
        let zero_ok = evaluate_limits(&LimitEvaluationInput {
            max_request_size: Some(0),
            observed_request_bytes: 0,
            enforce_rate_limiting: true,
            cost_total: 0,
            traffic_balance: TrafficBalanceSnapshot {
                base_available: 0,
                extra_purchased: 10,
                extra_consumed: 999, // underflows extra to 0
            },
        });
        assert_eq!(zero_ok[0].verdict, LimitVerdict::Ok);
        assert_eq!(zero_ok[1].limit, 0);
        assert_eq!(zero_ok[1].verdict, LimitVerdict::Ok);

        // extra_consumed > extra_purchased must NOT eat into base_available
        let extra_underflow = TrafficBalanceSnapshot {
            base_available: 750,
            extra_purchased: 100,
            extra_consumed: 500,
        };
        assert_eq!(extra_underflow.available(), 750);

        // base + purchased overflow saturates cleanly to u64::MAX
        let overflow = evaluate_limits(&LimitEvaluationInput {
            max_request_size: Some(u64::MAX),
            observed_request_bytes: u64::MAX,
            enforce_rate_limiting: true,
            cost_total: u64::MAX,
            traffic_balance: TrafficBalanceSnapshot {
                base_available: u64::MAX,
                extra_purchased: u64::MAX,
                extra_consumed: 0,
            },
        });
        assert_eq!(overflow[0].verdict, LimitVerdict::Ok);
        assert_eq!(overflow[1].limit, u64::MAX);
        assert_eq!(overflow[1].verdict, LimitVerdict::Ok);

        // deterministic JSON key order matches BTreeMap alphabetical order
        let json_struct = serde_json::to_string(&overflow[0]).expect("serialize entry");
        let json_map = serde_json::to_string(&overflow[0].to_json_map()).expect("serialize map");
        assert_eq!(json_struct, json_map);
    }

    #[test]
    fn envelope_decompressed_len_matches_prost_encoding_across_varint_boundaries() {
        for len in [0usize, 1, 127, 128, 16_383, 16_384, 65_536] {
            let encoded_len = EnvelopeWithoutRecipients {
                content: vec![0u8; len],
                signatures: Vec::new(),
            }
            .encode_to_vec()
            .len();
            assert_eq!(
                envelope_decompressed_len(len),
                encoded_len as u64,
                "mismatch at content len {len}"
            );
        }
    }

    #[test]
    fn integer_base_refill_handles_elapsed_cap_negative_and_overflow_without_floats() {
        // 1000 bytes over 600_000_000 micros, 2_610_000 micros elapsed => floor(2610000*1000/600000000) = 4
        assert_eq!(
            compute_base_at_integer(886, 1_000_000_000, 1_002_610_000, 1_000, 600_000_000),
            890
        );
        // Caps at max_base
        assert_eq!(compute_base_at_integer(900, 0, i64::MAX, 1_000, 1), 1_000);
        // Backwards clock does not panic or decrease below remainder (clamped to max_base)
        assert_eq!(
            compute_base_at_integer(500, 1_000, 500, 1_000, 600_000_000),
            500
        );
        // Non-positive accumulation duration never divides by zero
        assert_eq!(compute_base_at_integer(500, 0, 1000, 1_000, 0), 500);
        assert_eq!(compute_base_at_integer(500, 0, 1000, 1_000, -5), 500);
        // Negative proto fields clamp safely to 0
        let snap = TrafficBalanceSnapshot::from_traffic_state_at(-50, -10, -5, 0, 100, 1_000, 100);
        assert_eq!(snap.base_available, 1_000);
        assert_eq!(snap.extra_purchased, 0);
        assert_eq!(snap.extra_consumed, 0);
    }
}
