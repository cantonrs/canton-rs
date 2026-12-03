//! The synchronizer's dynamic sequencing parameters the orderer runs an epoch on (`SequencingParameters`, U-74 S9): view change timeouts, segment
//! length, leader blacklisting, batch and proposal limits. They come from the topology (`DynamicSequencingParametersState`, an opaque versioned
//! `v31.DynamicSequencingParametersPayload`), read at each epoch's start; missing or unparseable parameters are the defaults
//! (`CantonOrderingTopologyProvider.scala:289-327`).

use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v31;

use crate::blacklist::{BlacklistConfig, HowLongToBlacklist, HowManyCanWeBlacklist};

/// `SequencingParameters` (`framework/data/topology/SequencingParameters.scala`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SequencingParameters {
    pub view_change_timeout_ms: u64,
    pub view_change_timeout_step_ms: u64,
    pub view_change_timeout_upper_bound_ms: u64,
    /// Blocks per leader in an epoch: an epoch is `segment_length × nodes` blocks (`SegmentLength.epochLength`).
    pub segment_length: i64,
    pub blacklist: BlacklistConfig,
    pub max_requests_in_batch: usize,
    pub max_batches_per_proposal: usize,
    pub stricter_detection_of_requests_potentially_changing_ordering_topology: bool,
}

impl Default for SequencingParameters {
    /// `SequencingParameters.Default` (`SequencingParameters.scala:149-200`).
    fn default() -> Self {
        Self {
            view_change_timeout_ms: 10_000,
            view_change_timeout_step_ms: 2_000,
            view_change_timeout_upper_bound_ms: 30_000,
            segment_length: 10,
            blacklist: BlacklistConfig::default(),
            max_requests_in_batch: 32,
            max_batches_per_proposal: 16,
            stricter_detection_of_requests_potentially_changing_ordering_topology: false,
        }
    }
}

/// `BftTime.MaxRequestsPerBlock`.
const MAX_REQUESTS_PER_BLOCK: i32 = 999;

fn millis(d: &prost_types::Duration) -> Result<u64, String> {
    if d.seconds < 0 || d.nanos < 0 {
        return Err("a negative duration".into());
    }
    let ms = (d.seconds as u64)
        .checked_mul(1_000)
        .and_then(|s| s.checked_add(d.nanos as u64 / 1_000_000))
        .ok_or("a duration that overflows")?;
    Ok(ms)
}

impl SequencingParameters {
    /// The epoch length of a topology of `nodes` nodes.
    pub fn epoch_length(&self, nodes: usize) -> i64 {
        self.segment_length.saturating_mul(nodes as i64)
    }

    /// The view change timeout of `view` (`IssSegmentModule.scala:1033-1052`): the base plus a step per view, at most the upper bound.
    pub fn view_change_timeout_ms(&self, view: i64) -> u64 {
        self.view_change_timeout_ms
            + (self
                .view_change_timeout_step_ms
                .saturating_mul(view.max(0) as u64))
            .min(self.view_change_timeout_upper_bound_ms)
    }

    /// The parameters a `DynamicSequencingParametersState` payload holds (`SequencingParameters.fromByteString` → `fromProto31`): the versioned
    /// wrapper of version 31, the required view change timeout (positive), segment length (positive) and blacklisting policy, the defaults for an
    /// absent step, upper bound, `0` request or batch limit, and the official bounds (`SequencingParameters.scala:66-93`).
    pub fn from_payload(payload: &[u8]) -> Result<Self, String> {
        let inner = crate::wire::unwrap_versioned(payload, 31)
            .map_err(|e| format!("the payload is not a version 31 message: {e:?}"))?;
        let proto = canton_proto::depth::decode::<v31::DynamicSequencingParametersPayload>(
            inner.as_slice(),
        )
        .map_err(|e| format!("the payload does not decode: {e}"))?;
        let defaults = Self::default();
        let view_change_timeout_ms = proto
            .pbft_view_change_timeout
            .as_ref()
            .ok_or("pbftViewChangeTimeout is not set")
            .map_err(str::to_string)
            .and_then(|d| {
                // `PositiveFiniteDuration`: positive, even below a millisecond (then one millisecond here)
                if d.seconds == 0 && d.nanos == 0 {
                    return Err("pbftViewChangeTimeout must be positive".to_string());
                }
                millis(d).map(|ms| ms.max(1))
            })?;
        let view_change_timeout_step_ms = match &proto.pbft_view_change_timeout_step {
            Some(d) => millis(d)?,
            None => defaults.view_change_timeout_step_ms,
        };
        let view_change_timeout_upper_bound_ms = match &proto.pbft_view_change_timeout_upper_bound {
            Some(d) => millis(d)?,
            None => defaults.view_change_timeout_upper_bound_ms,
        };
        if proto.segment_length <= 0 {
            return Err(format!(
                "segmentLength {} must be positive",
                proto.segment_length
            ));
        }
        let policy = proto
            .blacklist_leader_selection_policy
            .as_ref()
            .ok_or("blacklistLeaderSelectionPolicy is not set")?;
        let blacklist = blacklist_config(policy)?;
        // [CANTON-NOTE: SEMANTICS] `0` is the default and anything else is cut to a `Short` (`.toShort`, wrapping like `as i16`); the bounds are checked
        // in the official order: the block size (`Short * Short`), then each limit (`SequencingParameters.scala:66-93`, oracle vectors in the tests).
        let limit = |value: i32, default: usize| -> i16 {
            if value == 0 {
                i16::try_from(default).unwrap_or(i16::MAX)
            } else {
                value as i16
            }
        };
        let requests = limit(proto.max_requests_in_batch, defaults.max_requests_in_batch);
        let batches = limit(
            proto.max_batches_per_proposal,
            defaults.max_batches_per_proposal,
        );
        let per_block = i32::from(requests) * i32::from(batches);
        if per_block >= MAX_REQUESTS_PER_BLOCK {
            return Err(format!(
                "Maximum block size too big: {requests} maximum requests per batch and {batches} maximum batches per block proposal means \
                 {per_block} maximum requests per block, but the maximum number allowed of requests per block is {MAX_REQUESTS_PER_BLOCK}"
            ));
        }
        if requests > 32 {
            return Err(format!(
                "Max request in batch too big: {requests} exceeds maximum allowed of 32"
            ));
        }
        if batches > 31 {
            return Err(format!(
                "Max batches per block proposal too big: {batches} exceeds maximum allowed of 31"
            ));
        }
        // [CANTON-NOTE: LIMITATION] The official node keeps a negative limit (no request goes into a batch, no batch into a proposal, and every
        // peer batch is over it); here it is 0, which differs only in that an empty peer batch is not over it.
        let max_requests_in_batch = usize::try_from(requests).unwrap_or(0);
        let max_batches_per_proposal = usize::try_from(batches).unwrap_or(0);
        Ok(Self {
            view_change_timeout_ms,
            view_change_timeout_step_ms,
            view_change_timeout_upper_bound_ms,
            segment_length: proto.segment_length,
            blacklist,
            max_requests_in_batch,
            max_batches_per_proposal,
            stricter_detection_of_requests_potentially_changing_ordering_topology: proto
                .stricter_detection_of_requests_potentially_changing_ordering_topology,
        })
    }

    /// The parameters in force for a topology whose `DynamicSequencingParametersState` payload is `payload` (`CantonOrderingTopologyProvider`):
    /// none, or one that does not parse (with the reason), is the defaults.
    pub fn from_topology(payload: Option<&[u8]>) -> (Self, Option<String>) {
        match payload.map(Self::from_payload) {
            None => (Self::default(), None),
            Some(Ok(params)) => (params, None),
            Some(Err(why)) => (Self::default(), Some(why)),
        }
    }
}

impl SequencingParameters {
    /// `SequencingParameters.toProto31` (what `GetOrderingTopology` reports).
    pub fn to_proto(&self) -> v31::DynamicSequencingParametersPayload {
        use v31::blacklist_leader_selection_policy::{
            HowLongToBlacklist as L, HowManyCanWeBlacklist as M,
        };
        let duration = |ms: u64| prost_types::Duration {
            seconds: i64::try_from(ms / 1_000).unwrap_or(i64::MAX),
            nanos: i32::try_from((ms % 1_000) * 1_000_000).unwrap_or(0),
        };
        let how_long = match self.blacklist.how_long {
            HowLongToBlacklist::Linear { maximum } => L::HowLongLinear(v31::HowLongLinear {
                maximum_epoch_length_blacklisted: maximum,
            }),
            HowLongToBlacklist::NoBlacklisting => {
                L::HowLongNoBlacklisting(v31::HowLongNoBlacklisting {})
            }
            HowLongToBlacklist::LinearWithParameters {
                maximum,
                slope,
                initial_value,
            } => L::HowLongLinearWithParameters(v31::HowLongLinearWithParameters {
                slope,
                initial_value,
                maximum_epoch_length_blacklisted: maximum,
            }),
            HowLongToBlacklist::Exponential {
                maximum,
                initial_value,
            } => L::HowLongExponential(v31::HowLongExponential {
                initial_value,
                maximum_epoch_length_blacklisted: maximum,
            }),
        };
        let how_many = match self.blacklist.how_many {
            HowManyCanWeBlacklist::NumFaultsTolerated => {
                M::HowManyNumFaultsTolerated(v31::HowManyNumFaultsTolerated {})
            }
            HowManyCanWeBlacklist::NoBlacklisting => {
                M::HowManyNoBlacklisting(v31::HowManyNoBlacklisting {})
            }
        };
        v31::DynamicSequencingParametersPayload {
            pbft_view_change_timeout: Some(duration(self.view_change_timeout_ms)),
            segment_length: self.segment_length,
            blacklist_leader_selection_policy: Some(v31::BlacklistLeaderSelectionPolicy {
                how_long_to_blacklist: Some(how_long),
                how_many_can_we_blacklist: Some(how_many),
            }),
            max_requests_in_batch: i32::try_from(self.max_requests_in_batch).unwrap_or(i32::MAX),
            max_batches_per_proposal: i32::try_from(self.max_batches_per_proposal)
                .unwrap_or(i32::MAX),
            pbft_view_change_timeout_step: Some(duration(self.view_change_timeout_step_ms)),
            pbft_view_change_timeout_upper_bound: Some(duration(
                self.view_change_timeout_upper_bound_ms,
            )),
            stricter_detection_of_requests_potentially_changing_ordering_topology: self
                .stricter_detection_of_requests_potentially_changing_ordering_topology,
        }
    }
}

/// `BlacklistLeaderSelectionPolicyConfig.fromProto`: both choices are required.
fn blacklist_config(
    policy: &v31::BlacklistLeaderSelectionPolicy,
) -> Result<BlacklistConfig, String> {
    use v31::blacklist_leader_selection_policy::{
        HowLongToBlacklist as L, HowManyCanWeBlacklist as M,
    };
    let how_long = match &policy.how_long_to_blacklist {
        None => return Err("howLongToBlacklist is not set".into()),
        Some(L::HowLongLinear(l)) => HowLongToBlacklist::Linear {
            maximum: l.maximum_epoch_length_blacklisted,
        },
        Some(L::HowLongNoBlacklisting(_)) => HowLongToBlacklist::NoBlacklisting,
        Some(L::HowLongLinearWithParameters(l)) => HowLongToBlacklist::LinearWithParameters {
            maximum: l.maximum_epoch_length_blacklisted,
            slope: l.slope,
            initial_value: l.initial_value,
        },
        Some(L::HowLongExponential(e)) => HowLongToBlacklist::Exponential {
            maximum: e.maximum_epoch_length_blacklisted,
            initial_value: e.initial_value,
        },
    };
    let how_many = match &policy.how_many_can_we_blacklist {
        None => return Err("howManyCanWeBlacklist is not set".into()),
        Some(M::HowManyNumFaultsTolerated(_)) => HowManyCanWeBlacklist::NumFaultsTolerated,
        Some(M::HowManyNoBlacklisting(_)) => HowManyCanWeBlacklist::NoBlacklisting,
    };
    Ok(BlacklistConfig { how_long, how_many })
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message as _;

    fn payload(proto: &v31::DynamicSequencingParametersPayload) -> Vec<u8> {
        crate::wire::wrap_versioned(31, &proto.encode_to_vec())
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn with(edit: impl FnOnce(&mut SequencingParameters)) -> SequencingParameters {
        let mut params = SequencingParameters::default();
        edit(&mut params);
        params
    }

    #[test]
    fn no_payload_is_the_official_defaults() {
        let (params, why) = SequencingParameters::from_topology(None);
        assert_eq!(why, None);
        assert_eq!(params, SequencingParameters::default());
        assert_eq!(
            params.epoch_length(4),
            40,
            "segment length 10 times 4 nodes"
        );
        assert_eq!(params.view_change_timeout_ms(0), 10_000);
        assert_eq!(params.view_change_timeout_ms(3), 16_000, "10 s + 3 × 2 s");
        assert_eq!(
            params.view_change_timeout_ms(100),
            40_000,
            "the step part is capped at 30 s"
        );
    }

    /// The payloads the official Canton 3.7.2 classes make and what they parse them to (`SequencingParameters.create(...).toByteString` and
    /// `SequencingParameters.fromByteString`, protocol version 37; `doc/evidence/2026-12-02-u74-s9/05-oracle-sequencing-parameters.log`). The
    /// invalid ones are the default's proto with one field changed, in the version 31 wrapper.
    #[test]
    fn the_official_payloads_parse_as_the_official_node_parses_them() {
        let default = SequencingParameters::default();
        let custom = SequencingParameters {
            view_change_timeout_ms: 4_500,
            view_change_timeout_step_ms: 750,
            view_change_timeout_upper_bound_ms: 9_000,
            segment_length: 3,
            blacklist: BlacklistConfig {
                how_long: HowLongToBlacklist::LinearWithParameters {
                    maximum: Some(9),
                    slope: 2,
                    initial_value: 1,
                },
                how_many: HowManyCanWeBlacklist::NoBlacklisting,
            },
            max_requests_in_batch: 8,
            max_batches_per_proposal: 4,
            stricter_detection_of_requests_potentially_changing_ordering_topology: true,
        };
        let exponential = with(|p| {
            p.blacklist.how_long = HowLongToBlacklist::Exponential {
                maximum: None,
                initial_value: 5,
            }
        });
        let no_blacklisting = with(|p| {
            p.blacklist = BlacklistConfig {
                how_long: HowLongToBlacklist::NoBlacklisting,
                how_many: HowManyCanWeBlacklist::NoBlacklisting,
            }
        });
        let made: [(&str, &str, SequencingParameters); 6] = [
            ("default", "0a1b0a02080a100a1a070a0308fa011a0020202810320208023a02081e101f", default),
            (
                "custom",
                "0a2a0a0808041080cab5ee0110031a0a22002a060802100118092008280432061080afd0e5023a0208094001101f",
                custom,
            ),
            ("exponential", "0a1a0a02080a100a1a061a003202080520202810320208023a02081e101f", exponential),
            ("no-blacklisting", "0a180a02080a100a1a041200220020202810320208023a02081e101f", no_blacklisting),
            (
                "edge-limits",
                "0a1b0a02080a100a1a070a0308fa011a002020281f320208023a02081e101f",
                with(|p| p.max_batches_per_proposal = 31),
            ),
            ("zero-limits", "0a170a02080a100a1a070a0308fa011a00320208023a02081e101f", default),
        ];
        for (name, bytes, expected) in made {
            assert_eq!(
                SequencingParameters::from_payload(&hex(bytes)),
                Ok(expected),
                "{name}"
            );
        }
        // what this node reports is the message the official node makes (scalapb writes a message's oneof fields by field number, prost in
        // declaration order: the same message, the bytes of `custom` differ in that order only)
        for (name, bytes, params) in &made[..4] {
            let official = crate::wire::unwrap_versioned(&hex(bytes), 31).unwrap();
            assert_eq!(
                v31::DynamicSequencingParametersPayload::decode(official.as_slice()).unwrap(),
                params.to_proto(),
                "{name}"
            );
        }
        // the official parser keeps a negative limit (`.toShort`); this node takes it as 0 and the rest of the parameters as they are
        assert_eq!(
            SequencingParameters::from_payload(&hex(
                "0a240a02080a100a1a070a0308fa011a0020ffffffffffffffffff012810320208023a02081e101f"
            )),
            Ok(with(|p| p.max_requests_in_batch = 0)),
            "raw-negative-limit"
        );
        let refused = [
            (
                "too-many-requests",
                "0a1b0a02080a100a1a070a0308fa011a0020212810320208023a02081e101f",
                "Max request in batch too big",
            ),
            (
                "too-many-batches",
                "0a1b0a02080a100a1a070a0308fa011a0020202820320208023a02081e101f",
                "Maximum block size too big",
            ),
            (
                "zero-segment-length",
                "0a190a02080a1a070a0308fa011a0020202810320208023a02081e101f",
                "segmentLength",
            ),
            (
                "no-timeout",
                "0a17100a1a070a0308fa011a0020202810320208023a02081e101f",
                "pbftViewChangeTimeout",
            ),
            (
                "no-policy",
                "0a120a02080a100a20202810320208023a02081e101f",
                "blacklistLeaderSelectionPolicy",
            ),
        ];
        for (name, bytes, why) in refused {
            let bytes = hex(bytes);
            let error = SequencingParameters::from_payload(&bytes).unwrap_err();
            assert!(error.contains(why), "{name}: {error}");
            let (params, reason) = SequencingParameters::from_topology(Some(&bytes));
            assert_eq!(params, default, "{name}: the defaults apply");
            assert!(reason.is_some(), "{name}");
        }
    }

    #[test]
    fn absent_optional_fields_take_the_defaults() {
        let mut proto = SequencingParameters::default().to_proto();
        proto.pbft_view_change_timeout_step = None;
        proto.pbft_view_change_timeout_upper_bound = None;
        assert_eq!(
            SequencingParameters::from_payload(&payload(&proto)),
            Ok(SequencingParameters::default())
        );
        // a positive timeout under a millisecond is positive (`PositiveFiniteDuration`)
        proto.pbft_view_change_timeout = Some(prost_types::Duration {
            seconds: 0,
            nanos: 1_000,
        });
        assert_eq!(
            SequencingParameters::from_payload(&payload(&proto)).map(|p| p.view_change_timeout_ms),
            Ok(1)
        );
        // a limit beyond a `Short` is cut as `.toShort` cuts it: 65 544 is 8
        proto.max_requests_in_batch = 65_544;
        assert_eq!(
            SequencingParameters::from_payload(&payload(&proto)).map(|p| p.max_requests_in_batch),
            Ok(8)
        );
        // not a version 31 message
        assert!(SequencingParameters::from_payload(&proto.encode_to_vec()).is_err());
    }
}
