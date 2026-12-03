//! Sequencer snapshot and `OnboardingStateForSequencerV2` wire codec, streaming helpers, and initialization service (U-74 L9b).
//!
//! [CANTON-NOTE: SEMANTICS] Ported directly from Canton 3.7.2:
//! - `SequencerSnapshot.scala` (`toProtoV30`, `toProtoV31`, `fromProtoV30`, `fromProtoV31`, `parseInFlightAggregationWithId`)
//! - `SequencerPruningStatus.scala` (`SequencerMemberStatus` v30/v31, `SequencerPruningStatus` v30/v31)
//! - `OnboardingStateForSequencerV2.scala` (`toProtoV30`, `toProtoV31`, `fromProtoV30`, `fromProtoV31`)
//! - `GrpcSequencerInitializationService.scala:432-562` (`initializeSequencerFromOnboardingStateV2`, `checkForEqual`, `emptyStreamError`)
//! - `GrpcStreamingUtils.scala:53-54` (`defaultChunkSize = 2 MiB`)
//! - `HasVersionedWrapper.scala:123-133, 326-352` (`writeDelimitedTo`, `parseDelimitedFromTrusted`)

use canton_proto::com::digitalasset::canton::crypto::v30::Signature;
use canton_proto::com::digitalasset::canton::protocol::v30::{
    AggregationRule, TrafficConsumed, TrafficPurchased,
};
use canton_proto::com::digitalasset::canton::protocol::v31::StaticSynchronizerParameters as StaticParamsV31;
use canton_proto::com::digitalasset::canton::protocol::v32::StaticSynchronizerParameters as StaticParamsV32;
use canton_proto::com::digitalasset::canton::sequencer::admin::v30 as admin_v30;
use canton_proto::com::digitalasset::canton::sequencer::admin::v30::sequencer_administration_service_client::SequencerAdministrationServiceClient;
use canton_proto::com::digitalasset::canton::sequencer::admin::v30::sequencer_initialization_service_server::SequencerInitializationService;
use canton_proto::com::digitalasset::canton::sequencer::admin::v31 as admin_v31;
pub use canton_proto::com::digitalasset::canton::topology::admin::v30::topology_transactions::Item as TopologyItem;
use canton_proto::com::digitalasset::canton::version::v1::{
    untyped_versioned_message::Wrapper, UntypedVersionedMessage,
};
use prost::Message;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tonic::{Request, Response, Status};

/// Default chunk size for streaming `OnboardingStateV2Response` (`GrpcStreamingUtils.scala:53-54`: 2 MiB).
pub const ONBOARDING_STREAM_CHUNK_SIZE: usize = 2 * 1024 * 1024;

/// Maximum decoding message size for the `OnboardingStateV2` admin client (64 MiB).
pub const MAX_ONBOARDING_DECODING_SIZE: usize = 64 * 1024 * 1024;

/// Defensive cap on buffered client-streamed onboarding bytes in [`InitializationService`] (512 MiB).
const MAX_INIT_STREAM_BYTES: usize = 512 * 1024 * 1024;

/// Protocol version number for `SequencerSnapshot` v30 (PV 36).
pub const SEQUENCER_SNAPSHOT_PROTO_V30: i32 = 30;
/// Protocol version number for `SequencerSnapshot` v31 (PV 37).
pub const SEQUENCER_SNAPSHOT_PROTO_V31: i32 = 31;
/// Protocol version number for `OnboardingStateForSequencerV2` v30 (PV 36).
pub const ONBOARDING_STATE_V2_PROTO_V30: i32 = 30;
/// Protocol version number for `OnboardingStateForSequencerV2` v31 (PV 37).
pub const ONBOARDING_STATE_V2_PROTO_V31: i32 = 31;
/// Protocol version number for `StoredTopologyTransaction` (`TopologyStore.scala:250`).
pub const STORED_TOPOLOGY_TX_PROTO_V30: i32 = 30;
/// Protocol version numbers accepted for `StaticSynchronizerParameters` (`SynchronizerParameters.scala:203-214`).
pub const STATIC_PARAMS_PROTO_V31: i32 = 31;
pub const STATIC_PARAMS_PROTO_V32: i32 = 32;

/// Async callback injecting implementation-specific snapshot metadata (`BlockSequencer.scala:906-915`).
pub type AdditionalInfoProvider = Arc<
    dyn Fn(
            i64,
        ) -> Pin<
            Box<dyn Future<Output = Result<Option<ImplementationSpecificInfo>, String>> + Send>,
        > + Send
        + Sync,
>;

/// Async callback executed by [`InitializationService`] once an `OnboardingStateForSequencerV2` stream is decoded.
/// Returns `Ok(replicated)` on success.
pub type InitializationHandler = Arc<
    dyn Fn(DecodedOnboardingStateV2) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send>>
        + Send
        + Sync,
>;

/// Additional sequencer-implementation-specific snapshot payload (`SequencerSnapshot.ImplementationSpecificInfo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImplementationSpecificInfo {
    pub implementation_name: String,
    pub info: Vec<u8>,
}

/// Member lifecycle status in a `SequencerSnapshot` (`SequencerPruningStatus.scala:26-156`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotMemberStatus {
    Onboarding(String),
    Active {
        member: String,
        registered_at: i64,
        last_acknowledged: Option<i64>,
    },
    Disabled {
        member: String,
        registered_at: Option<i64>,
        last_acknowledged: Option<i64>,
    },
}

/// Extra traffic purchased record in a `SequencerSnapshot` (`TrafficPurchased.scala:32-47`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotTrafficPurchased {
    pub member: String,
    pub serial: u32,
    pub extra_traffic_purchased: u64,
    pub sequencing_timestamp: i64,
}

/// Traffic consumed state record in a `SequencerSnapshot` (`TrafficConsumed.scala:40-46`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotTrafficConsumed {
    pub member: String,
    pub extra_traffic_consumed: u64,
    pub base_traffic_remainder: u64,
    pub last_consumed_cost: u64,
    pub sequencing_timestamp: i64,
}

/// One sender's contribution to an in-flight aggregation (`SequencerSnapshot.scala:64-72`).
#[derive(Debug, Clone, PartialEq)]
pub struct SnapshotAggregationSender {
    pub sender: String,
    pub sequencing_timestamp: i64,
    pub signatures_by_envelope: Vec<Vec<Signature>>,
}

/// In-flight aggregation snapshot entry (`SequencerSnapshot.scala:49-74`).
#[derive(Debug, Clone, PartialEq)]
pub struct SnapshotAggregation {
    /// Multihash bytes (`Hash.getCryptographicEvidence`: `[0x12, 0x20, ...32 bytes]`).
    pub aggregation_id: Vec<u8>,
    pub aggregation_rule: AggregationRule,
    pub max_sequencing_time: i64,
    pub aggregated_senders: Vec<SnapshotAggregationSender>,
}

/// Decoded `SequencerSnapshot` (`SequencerSnapshot.scala:34-43`).
#[derive(Debug, Clone, PartialEq)]
pub struct SequencerSnapshotData {
    pub latest_timestamp: i64,
    pub last_block_height: u64,
    pub previous_timestamps: BTreeMap<String, Option<i64>>,
    pub status_now: i64,
    pub earliest_event_timestamp: i64,
    pub members: Vec<SnapshotMemberStatus>,
    pub additional: Option<ImplementationSpecificInfo>,
    pub in_flight_aggregations: Vec<SnapshotAggregation>,
    pub traffic_purchased: Vec<SnapshotTrafficPurchased>,
    pub traffic_consumed: Vec<SnapshotTrafficConsumed>,
}

/// Fully decoded `OnboardingStateForSequencerV2` stream (`GrpcSequencerInitializationService.scala:458-508`).
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedOnboardingStateV2 {
    pub static_parameters_versioned: Vec<u8>,
    pub static_parameters_protocol_version: i32,
    pub static_parameters_serial: u32,
    pub snapshot: SequencerSnapshotData,
    pub topology_items: Vec<TopologyItem>,
}

/// Selector for [`fetch_onboarding_state_v2_from`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnboardingSelector {
    SequencerUid(String),
    TimestampMicros(i64),
}

/// Converts microseconds since Unix epoch to a `prost_types::Timestamp` (`CantonTimestamp.toProtoTimestamp`).
pub(crate) fn micros_to_timestamp(micros: i64) -> prost_types::Timestamp {
    prost_types::Timestamp {
        seconds: micros.div_euclid(1_000_000),
        nanos: (micros.rem_euclid(1_000_000) * 1_000) as i32,
    }
}

/// Converts a `prost_types::Timestamp` to microseconds since Unix epoch (`CantonTimestamp.fromProtoTimestamp`).
pub(crate) fn timestamp_to_micros(ts: &prost_types::Timestamp) -> Result<i64, String> {
    if !(0..1_000_000_000).contains(&ts.nanos) {
        return Err(format!("invalid timestamp nanos: {}", ts.nanos));
    }
    ts.seconds
        .checked_mul(1_000_000)
        .and_then(|secs_micros| secs_micros.checked_add(i64::from(ts.nanos) / 1_000))
        .ok_or_else(|| format!("timestamp out of i64 microsecond range: {}s", ts.seconds))
}

/// Wraps serialized protobuf payload inside `UntypedVersionedMessage { data, version }`.
pub(crate) fn wrap_versioned(data: Vec<u8>, version: i32) -> UntypedVersionedMessage {
    UntypedVersionedMessage {
        wrapper: Some(Wrapper::Data(data)),
        version,
    }
}

/// Unwraps `UntypedVersionedMessage` using bounded-depth protobuf decoding.
pub(crate) fn unwrap_versioned(bytes: &[u8]) -> Result<(i32, Vec<u8>), String> {
    let msg = canton_proto::depth::decode::<UntypedVersionedMessage>(bytes)
        .map_err(|e| format!("failed to decode UntypedVersionedMessage: {e}"))?;
    let Wrapper::Data(data) = msg
        .wrapper
        .ok_or_else(|| "UntypedVersionedMessage missing data wrapper".to_string())?;
    Ok((msg.version, data))
}

fn push_length_delimited(out: &mut Vec<u8>, msg: &UntypedVersionedMessage) {
    let encoded = msg.encode_to_vec();
    prost::encoding::encode_varint(encoded.len() as u64, out);
    out.extend_from_slice(&encoded);
}

fn validate_member_str(member: &str, field: &str) -> Result<(), String> {
    let Some((prefix, rest)) = member.split_once("::") else {
        return Err(format!(
            "invalid member {field}: missing '::' in '{member}'"
        ));
    };
    if !matches!(prefix, "PAR" | "MED" | "SEQ") {
        return Err(format!("invalid member prefix in {field}: '{member}'"));
    }
    let Some((ident, ns)) = rest.split_once("::") else {
        return Err(format!("invalid member uid in {field}: '{member}'"));
    };
    if ident.is_empty() || ns.is_empty() || ns.contains("::") {
        return Err(format!("malformed member uid in {field}: '{member}'"));
    }
    Ok(())
}

fn validate_aggregation_id(id: &[u8]) -> Result<(), String> {
    // [CANTON-NOTE: SEMANTICS] `AggregationId.fromProtoPrimitive` calls `Hash.fromProtoPrimitive` (`Hash.scala:190-200`),
    // which encodes SHA-256 hashes as `[0x12, 0x20, ...32 digest bytes]`.
    if id.len() != 34 || id[0] != 0x12 || id[1] != 0x20 {
        return Err(format!(
            "invalid aggregation_id multihash: expected 34 bytes starting with [0x12, 0x20], got {} bytes",
            id.len()
        ));
    }
    Ok(())
}

fn validate_aggregation_rule(rule: &AggregationRule) -> Result<(), String> {
    match rule.eligible_members.as_slice() {
        [] => Ok(()),
        [group] if group == crate::aggregation::SEQUENCER_GROUP => Ok(()),
        [group] if group.starts_with("MGR::") => {
            let idx = group.trim_start_matches("MGR::");
            idx.parse::<i32>()
                .ok()
                .filter(|&v| v >= 0)
                .map(|_| ())
                .ok_or_else(|| format!("invalid mediator group index in AggregationRule: '{group}'"))
        }
        other => Err(format!(
            "invalid AggregationRule eligible_members {other:?} (expected [], [\"SOD::\"], or [\"MGR::<idx>\"])"
        )),
    }
}

fn serialize_in_flight_aggregation(
    agg: &SnapshotAggregation,
) -> admin_v30::sequencer_snapshot::InFlightAggregationWithId {
    admin_v30::sequencer_snapshot::InFlightAggregationWithId {
        aggregation_id: agg.aggregation_id.clone(),
        aggregation_rule: Some(agg.aggregation_rule.clone()),
        max_sequencing_time: agg.max_sequencing_time,
        aggregated_senders: agg
            .aggregated_senders
            .iter()
            .map(|s| admin_v30::sequencer_snapshot::AggregationBySender {
                sender: s.sender.clone(),
                sequencing_timestamp: s.sequencing_timestamp,
                signatures_by_envelope: s
                    .signatures_by_envelope
                    .iter()
                    .map(
                        |sigs| admin_v30::sequencer_snapshot::SignaturesForEnvelope {
                            signatures: sigs.clone(),
                        },
                    )
                    .collect(),
            })
            .collect(),
    }
}

fn parse_in_flight_aggregation(
    proto: admin_v30::sequencer_snapshot::InFlightAggregationWithId,
) -> Result<SnapshotAggregation, String> {
    validate_aggregation_id(&proto.aggregation_id)?;
    let aggregation_rule = proto
        .aggregation_rule
        .ok_or_else(|| "InFlightAggregationWithId missing aggregation_rule".to_string())?;
    validate_aggregation_rule(&aggregation_rule)?;
    let mut envelope_counts: BTreeSet<usize> = BTreeSet::new();
    let mut aggregated_senders = Vec::with_capacity(proto.aggregated_senders.len());
    for sender_p in proto.aggregated_senders {
        validate_member_str(&sender_p.sender, "aggregated_senders.sender")?;
        if sender_p.sequencing_timestamp > proto.max_sequencing_time {
            return Err(format!(
                "aggregated sender {} sequencing_timestamp {} exceeds max_sequencing_time {}",
                sender_p.sender, sender_p.sequencing_timestamp, proto.max_sequencing_time
            ));
        }
        envelope_counts.insert(sender_p.signatures_by_envelope.len());
        aggregated_senders.push(SnapshotAggregationSender {
            sender: sender_p.sender,
            sequencing_timestamp: sender_p.sequencing_timestamp,
            signatures_by_envelope: sender_p
                .signatures_by_envelope
                .into_iter()
                .map(|s| s.signatures)
                .collect(),
        });
    }
    if envelope_counts.len() > 1 {
        return Err(format!(
            "aggregated senders have varying numbers of envelopes: {envelope_counts:?}"
        ));
    }
    if aggregation_rule.eligible_members.is_empty() && aggregated_senders.len() > 1 {
        return Err("sender-deduplication aggregation cannot have multiple senders".to_string());
    }
    Ok(SnapshotAggregation {
        aggregation_id: proto.aggregation_id,
        aggregation_rule,
        max_sequencing_time: proto.max_sequencing_time,
        aggregated_senders,
    })
}

fn serialize_traffic_purchased(tp: &SnapshotTrafficPurchased) -> TrafficPurchased {
    TrafficPurchased {
        member: tp.member.clone(),
        serial: tp.serial,
        extra_traffic_purchased: tp.extra_traffic_purchased,
        sequencing_timestamp: tp.sequencing_timestamp,
    }
}

fn parse_traffic_purchased(proto: TrafficPurchased) -> Result<SnapshotTrafficPurchased, String> {
    validate_member_str(&proto.member, "traffic_purchased.member")?;
    if proto.serial == 0 {
        return Err("traffic_purchased.serial must be positive (>= 1)".to_string());
    }
    Ok(SnapshotTrafficPurchased {
        member: proto.member,
        serial: proto.serial,
        extra_traffic_purchased: proto.extra_traffic_purchased,
        sequencing_timestamp: proto.sequencing_timestamp,
    })
}

fn serialize_traffic_consumed(tc: &SnapshotTrafficConsumed) -> TrafficConsumed {
    TrafficConsumed {
        member: tc.member.clone(),
        extra_traffic_consumed: tc.extra_traffic_consumed,
        base_traffic_remainder: tc.base_traffic_remainder,
        last_consumed_cost: tc.last_consumed_cost,
        sequencing_timestamp: tc.sequencing_timestamp,
    }
}

fn parse_traffic_consumed(proto: TrafficConsumed) -> Result<SnapshotTrafficConsumed, String> {
    validate_member_str(&proto.member, "traffic_consumed.member")?;
    Ok(SnapshotTrafficConsumed {
        member: proto.member,
        extra_traffic_consumed: proto.extra_traffic_consumed,
        base_traffic_remainder: proto.base_traffic_remainder,
        last_consumed_cost: proto.last_consumed_cost,
        sequencing_timestamp: proto.sequencing_timestamp,
    })
}

fn to_proto_snapshot_v31(snapshot: &SequencerSnapshotData) -> admin_v31::SequencerSnapshot {
    let members = snapshot
        .members
        .iter()
        .map(|m| {
            let (member, status) = match m {
                SnapshotMemberStatus::Onboarding(member) => (
                    member.clone(),
                    Some(admin_v31::sequencer_member_status::Status::Onboarding(
                        admin_v31::sequencer_member_status::Onboarding {},
                    )),
                ),
                SnapshotMemberStatus::Active {
                    member,
                    registered_at,
                    last_acknowledged,
                } => (
                    member.clone(),
                    Some(admin_v31::sequencer_member_status::Status::Active(
                        admin_v31::sequencer_member_status::Active {
                            registered_at: *registered_at,
                            last_acknowledged: *last_acknowledged,
                        },
                    )),
                ),
                SnapshotMemberStatus::Disabled {
                    member,
                    registered_at,
                    last_acknowledged,
                } => (
                    member.clone(),
                    Some(admin_v31::sequencer_member_status::Status::Disabled(
                        admin_v31::sequencer_member_status::Disabled {
                            registered_at: *registered_at,
                            last_acknowledged: *last_acknowledged,
                        },
                    )),
                ),
            };
            admin_v31::SequencerMemberStatus { member, status }
        })
        .collect();
    admin_v31::SequencerSnapshot {
        latest_timestamp: snapshot.latest_timestamp,
        last_block_height: snapshot.last_block_height,
        status: Some(admin_v31::SequencerPruningStatus {
            now: snapshot.status_now,
            earliest_event_timestamp: snapshot.earliest_event_timestamp,
            members,
        }),
        additional: snapshot
            .additional
            .as_ref()
            .map(|a| admin_v30::ImplementationSpecificInfo {
                implementation_name: a.implementation_name.clone(),
                info: a.info.clone(),
            }),
        in_flight_aggregations: snapshot
            .in_flight_aggregations
            .iter()
            .map(serialize_in_flight_aggregation)
            .collect(),
        traffic_purchased: snapshot
            .traffic_purchased
            .iter()
            .map(serialize_traffic_purchased)
            .collect(),
        traffic_consumed: snapshot
            .traffic_consumed
            .iter()
            .map(serialize_traffic_consumed)
            .collect(),
        member_previous_timestamps: snapshot
            .previous_timestamps
            .iter()
            .map(
                |(member, ts)| admin_v30::sequencer_snapshot::MemberPreviousTimestamp {
                    member: member.clone(),
                    previous_timestamp: *ts,
                },
            )
            .collect(),
    }
}

fn to_proto_snapshot_v30(
    snapshot: &SequencerSnapshotData,
) -> Result<admin_v30::SequencerSnapshot, String> {
    let mut members = Vec::with_capacity(snapshot.members.len());
    for m in &snapshot.members {
        match m {
            SnapshotMemberStatus::Onboarding(member) => {
                return Err(format!(
                    "Cannot serialize onboarding member '{member}' to v30 SequencerMemberStatus"
                ));
            }
            SnapshotMemberStatus::Disabled {
                member,
                registered_at: None,
                ..
            } => {
                return Err(format!(
                    "Cannot serialize disabled onboarding member '{member}' without registered_at to v30 SequencerMemberStatus"
                ));
            }
            SnapshotMemberStatus::Active {
                member,
                registered_at,
                last_acknowledged,
            } => {
                members.push(admin_v30::SequencerMemberStatus {
                    member: member.clone(),
                    registered_at: *registered_at,
                    last_acknowledged: *last_acknowledged,
                    enabled: true,
                });
            }
            SnapshotMemberStatus::Disabled {
                member,
                registered_at: Some(registered_at),
                last_acknowledged,
            } => {
                members.push(admin_v30::SequencerMemberStatus {
                    member: member.clone(),
                    registered_at: *registered_at,
                    last_acknowledged: *last_acknowledged,
                    enabled: false,
                });
            }
        }
    }
    Ok(admin_v30::SequencerSnapshot {
        latest_timestamp: snapshot.latest_timestamp,
        last_block_height: snapshot.last_block_height,
        status: Some(admin_v30::SequencerPruningStatus {
            now: snapshot.status_now,
            earliest_event_timestamp: snapshot.earliest_event_timestamp,
            members,
        }),
        additional: snapshot
            .additional
            .as_ref()
            .map(|a| admin_v30::ImplementationSpecificInfo {
                implementation_name: a.implementation_name.clone(),
                info: a.info.clone(),
            }),
        in_flight_aggregations: snapshot
            .in_flight_aggregations
            .iter()
            .map(serialize_in_flight_aggregation)
            .collect(),
        traffic_purchased: snapshot
            .traffic_purchased
            .iter()
            .map(serialize_traffic_purchased)
            .collect(),
        traffic_consumed: snapshot
            .traffic_consumed
            .iter()
            .map(serialize_traffic_consumed)
            .collect(),
        member_previous_timestamps: snapshot
            .previous_timestamps
            .iter()
            .map(
                |(member, ts)| admin_v30::sequencer_snapshot::MemberPreviousTimestamp {
                    member: member.clone(),
                    previous_timestamp: *ts,
                },
            )
            .collect(),
    })
}

fn from_proto_snapshot_v30(
    proto: admin_v30::SequencerSnapshot,
) -> Result<SequencerSnapshotData, String> {
    let status = proto
        .status
        .ok_or_else(|| "v30 SequencerSnapshot missing status".to_string())?;
    let mut members = Vec::with_capacity(status.members.len());
    for m in status.members {
        validate_member_str(&m.member, "status.members.member")?;
        if m.enabled {
            members.push(SnapshotMemberStatus::Active {
                member: m.member,
                registered_at: m.registered_at,
                last_acknowledged: m.last_acknowledged,
            });
        } else {
            members.push(SnapshotMemberStatus::Disabled {
                member: m.member,
                registered_at: Some(m.registered_at),
                last_acknowledged: m.last_acknowledged,
            });
        }
    }
    from_proto_snapshot_common(
        proto.latest_timestamp,
        proto.last_block_height,
        status.now,
        status.earliest_event_timestamp,
        members,
        proto.additional,
        proto.in_flight_aggregations,
        proto.traffic_purchased,
        proto.traffic_consumed,
        proto.member_previous_timestamps,
    )
}

fn from_proto_snapshot_v31(
    proto: admin_v31::SequencerSnapshot,
) -> Result<SequencerSnapshotData, String> {
    let status = proto
        .status
        .ok_or_else(|| "v31 SequencerSnapshot missing status".to_string())?;
    let mut members = Vec::with_capacity(status.members.len());
    for m in status.members {
        validate_member_str(&m.member, "status.members.member")?;
        let parsed = match m
            .status
            .ok_or_else(|| format!("v31 SequencerMemberStatus missing status for {}", m.member))?
        {
            admin_v31::sequencer_member_status::Status::Onboarding(_) => {
                SnapshotMemberStatus::Onboarding(m.member)
            }
            admin_v31::sequencer_member_status::Status::Active(a) => SnapshotMemberStatus::Active {
                member: m.member,
                registered_at: a.registered_at,
                last_acknowledged: a.last_acknowledged,
            },
            admin_v31::sequencer_member_status::Status::Disabled(d) => {
                SnapshotMemberStatus::Disabled {
                    member: m.member,
                    registered_at: d.registered_at,
                    last_acknowledged: d.last_acknowledged,
                }
            }
        };
        members.push(parsed);
    }
    from_proto_snapshot_common(
        proto.latest_timestamp,
        proto.last_block_height,
        status.now,
        status.earliest_event_timestamp,
        members,
        proto.additional,
        proto.in_flight_aggregations,
        proto.traffic_purchased,
        proto.traffic_consumed,
        proto.member_previous_timestamps,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "shared internal normalizer for v30 and v31 SequencerSnapshot fields"
)]
fn from_proto_snapshot_common(
    latest_timestamp: i64,
    last_block_height: u64,
    status_now: i64,
    earliest_event_timestamp: i64,
    members: Vec<SnapshotMemberStatus>,
    additional: Option<admin_v30::ImplementationSpecificInfo>,
    in_flight_aggregations_p: Vec<admin_v30::sequencer_snapshot::InFlightAggregationWithId>,
    traffic_purchased_p: Vec<TrafficPurchased>,
    traffic_consumed_p: Vec<TrafficConsumed>,
    member_previous_timestamps_p: Vec<admin_v30::sequencer_snapshot::MemberPreviousTimestamp>,
) -> Result<SequencerSnapshotData, String> {
    let mut previous_timestamps = BTreeMap::new();
    for entry in member_previous_timestamps_p {
        validate_member_str(&entry.member, "member_previous_timestamps.member")?;
        previous_timestamps.insert(entry.member, entry.previous_timestamp);
    }
    let in_flight_aggregations = in_flight_aggregations_p
        .into_iter()
        .map(parse_in_flight_aggregation)
        .collect::<Result<Vec<_>, _>>()?;
    let traffic_purchased = traffic_purchased_p
        .into_iter()
        .map(parse_traffic_purchased)
        .collect::<Result<Vec<_>, _>>()?;
    let traffic_consumed = traffic_consumed_p
        .into_iter()
        .map(parse_traffic_consumed)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SequencerSnapshotData {
        latest_timestamp,
        last_block_height,
        previous_timestamps,
        status_now,
        earliest_event_timestamp,
        members,
        additional: additional.map(|a| ImplementationSpecificInfo {
            implementation_name: a.implementation_name,
            info: a.info,
        }),
        in_flight_aggregations,
        traffic_purchased,
        traffic_consumed,
    })
}

/// Encodes [`SequencerSnapshotData`] as `UntypedVersionedMessage(version = 31, admin::v31::SequencerSnapshot)`.
pub fn encode_versioned_snapshot_v31(snapshot: &SequencerSnapshotData) -> Vec<u8> {
    let inner = to_proto_snapshot_v31(snapshot).encode_to_vec();
    wrap_versioned(inner, SEQUENCER_SNAPSHOT_PROTO_V31).encode_to_vec()
}

/// Encodes [`SequencerSnapshotData`] as `UntypedVersionedMessage(version = 30, admin::v30::SequencerSnapshot)`.
pub fn encode_versioned_snapshot_v30(snapshot: &SequencerSnapshotData) -> Result<Vec<u8>, String> {
    let inner = to_proto_snapshot_v30(snapshot)?.encode_to_vec();
    Ok(wrap_versioned(inner, SEQUENCER_SNAPSHOT_PROTO_V30).encode_to_vec())
}

/// Decodes `UntypedVersionedMessage` (`version = 30` or `version = 31`) into [`SequencerSnapshotData`].
pub fn decode_versioned_snapshot(bytes: &[u8]) -> Result<SequencerSnapshotData, String> {
    let (version, data) = unwrap_versioned(bytes)?;
    match version {
        SEQUENCER_SNAPSHOT_PROTO_V30 => {
            let proto = canton_proto::depth::decode::<admin_v30::SequencerSnapshot>(&data)
                .map_err(|e| format!("failed to decode v30 SequencerSnapshot: {e}"))?;
            from_proto_snapshot_v30(proto)
        }
        SEQUENCER_SNAPSHOT_PROTO_V31 => {
            let proto = canton_proto::depth::decode::<admin_v31::SequencerSnapshot>(&data)
                .map_err(|e| format!("failed to decode v31 SequencerSnapshot: {e}"))?;
            from_proto_snapshot_v31(proto)
        }
        other => Err(format!(
            "unsupported SequencerSnapshot proto version {other}"
        )),
    }
}

/// Encodes v32 `StaticSynchronizerParameters` inside `UntypedVersionedMessage(version = 32, ...)`.
pub fn encode_static_synchronizer_parameters_v32(params: &StaticParamsV32) -> Vec<u8> {
    wrap_versioned(params.encode_to_vec(), STATIC_PARAMS_PROTO_V32).encode_to_vec()
}

/// Decodes versioned `StaticSynchronizerParameters` (v31 or v32) and returns `(protocol_version, serial)`.
pub fn decode_static_synchronizer_parameters(bytes: &[u8]) -> Result<(i32, u32), String> {
    let (version, data) = unwrap_versioned(bytes)?;
    match version {
        STATIC_PARAMS_PROTO_V31 => {
            let p = canton_proto::depth::decode::<StaticParamsV31>(&data)
                .map_err(|e| format!("failed to decode v31 StaticSynchronizerParameters: {e}"))?;
            if p.required_signing_specs.is_none() || p.required_encryption_specs.is_none() {
                return Err(
                    "v31 StaticSynchronizerParameters missing required signing or encryption specs"
                        .to_string(),
                );
            }
            let serial = u32::try_from(p.serial).map_err(|_| {
                format!("negative StaticSynchronizerParameters serial: {}", p.serial)
            })?;
            Ok((p.protocol_version, serial))
        }
        STATIC_PARAMS_PROTO_V32 => {
            let p = canton_proto::depth::decode::<StaticParamsV32>(&data)
                .map_err(|e| format!("failed to decode v32 StaticSynchronizerParameters: {e}"))?;
            if p.required_signing_specs.is_none() || p.required_encryption_specs.is_none() {
                return Err(
                    "v32 StaticSynchronizerParameters missing required signing or encryption specs"
                        .to_string(),
                );
            }
            let serial = u32::try_from(p.serial).map_err(|_| {
                format!("negative StaticSynchronizerParameters serial: {}", p.serial)
            })?;
            Ok((p.protocol_version, serial))
        }
        other => Err(format!(
            "unsupported StaticSynchronizerParameters proto version {other}"
        )),
    }
}

/// Encodes a length-delimited `OnboardingStateForSequencerV2` stream (`GrpcSequencerAdministrationService.scala:238-263`).
///
/// Frame 1 carries `static_synchronizer_parameters` (versioned) and `sequencer_snapshot` (`v31::SequencerSnapshot`);
/// frames `2..=N` carry each versioned `StoredTopologyTransaction` item in `stored_txs`.
pub fn encode_onboarding_state_v2_stream(
    snapshot: &SequencerSnapshotData,
    static_params_versioned: &[u8],
    stored_txs: &[Vec<u8>],
) -> Vec<u8> {
    let mut out = Vec::new();
    let frame1 = admin_v31::OnboardingStateForSequencerV2 {
        topology_transaction: None,
        static_synchronizer_parameters: Some(static_params_versioned.to_vec()),
        sequencer_snapshot: Some(to_proto_snapshot_v31(snapshot)),
    };
    push_length_delimited(
        &mut out,
        &wrap_versioned(frame1.encode_to_vec(), ONBOARDING_STATE_V2_PROTO_V31),
    );
    for stored_tx in stored_txs {
        let frame = admin_v31::OnboardingStateForSequencerV2 {
            topology_transaction: Some(stored_tx.clone()),
            static_synchronizer_parameters: None,
            sequencer_snapshot: None,
        };
        push_length_delimited(
            &mut out,
            &wrap_versioned(frame.encode_to_vec(), ONBOARDING_STATE_V2_PROTO_V31),
        );
    }
    out
}

/// Splits raw delimited onboarding stream bytes into `OnboardingStateV2Response` chunks of at most `chunk_size` bytes.
pub fn chunk_bytes(bytes: &[u8], chunk_size: usize) -> Vec<admin_v30::OnboardingStateV2Response> {
    let size = chunk_size.max(1);
    bytes
        .chunks(size)
        .map(|chunk| admin_v30::OnboardingStateV2Response {
            onboarding_state_for_sequencer: chunk.to_vec(),
        })
        .collect()
}

fn check_for_equal<T: PartialEq + std::fmt::Debug>(
    field: &str,
    prev: Option<T>,
    next: Option<T>,
) -> Result<Option<T>, String> {
    match (prev, next) {
        (None, None) => Ok(None),
        (Some(a), Some(b)) => {
            if a == b {
                Ok(Some(b))
            } else {
                Err(format!(
                    "InvariantViolation({field}): Multiple provided values didn't match"
                ))
            }
        }
        (a, b) => Ok(a.or(b)),
    }
}

/// Decodes a concatenated stream of length-delimited `UntypedVersionedMessage(OnboardingStateForSequencerV2)` frames
/// (`GrpcSequencerInitializationService.scala:453-533`).
pub fn decode_onboarding_state_v2_stream(bytes: &[u8]) -> Result<DecodedOnboardingStateV2, String> {
    if bytes.is_empty() {
        return Err("No elements were received in stream".to_string());
    }
    let mut cursor = bytes;
    let mut topology_items = Vec::new();
    let mut static_params: Option<(Vec<u8>, i32, u32)> = None;
    let mut snapshot_opt: Option<SequencerSnapshotData> = None;

    while !cursor.is_empty() {
        let len_u64 = prost::encoding::decode_varint(&mut cursor)
            .map_err(|e| format!("failed to decode length delimiter in onboarding stream: {e}"))?;
        let len = usize::try_from(len_u64)
            .map_err(|_| format!("length delimiter {len_u64} exceeds addressable usize"))?;
        if len > cursor.len() {
            return Err(format!(
                "truncated onboarding stream frame: expected {len} bytes, {} remaining",
                cursor.len()
            ));
        }
        let (frame_bytes, rest) = cursor.split_at(len);
        cursor = rest;

        let (version, data) = unwrap_versioned(frame_bytes)?;
        let (topo_tx_opt, static_params_opt, snapshot_data_opt) = match version {
            ONBOARDING_STATE_V2_PROTO_V30 => {
                let frame =
                    canton_proto::depth::decode::<admin_v30::OnboardingStateForSequencerV2>(&data)
                        .map_err(|e| {
                            format!("failed to decode v30 OnboardingStateForSequencerV2: {e}")
                        })?;
                match (
                    frame.static_synchronizer_parameters,
                    frame.sequencer_snapshot,
                ) {
                    (None, None) => (frame.topology_transaction, None, None),
                    (Some(params_bytes), Some(snap_proto)) => {
                        let (pv, serial) = decode_static_synchronizer_parameters(&params_bytes)?;
                        let snap = from_proto_snapshot_v30(snap_proto)?;
                        (
                            frame.topology_transaction,
                            Some((params_bytes, pv, serial)),
                            Some(snap),
                        )
                    }
                    _ => {
                        return Err("Onboarding state must contain both static synchronizer parameters and sequencer snapshot or neither of them".to_string());
                    }
                }
            }
            ONBOARDING_STATE_V2_PROTO_V31 => {
                let frame =
                    canton_proto::depth::decode::<admin_v31::OnboardingStateForSequencerV2>(&data)
                        .map_err(|e| {
                            format!("failed to decode v31 OnboardingStateForSequencerV2: {e}")
                        })?;
                match (
                    frame.static_synchronizer_parameters,
                    frame.sequencer_snapshot,
                ) {
                    (None, None) => (frame.topology_transaction, None, None),
                    (Some(params_bytes), Some(snap_proto)) => {
                        let (pv, serial) = decode_static_synchronizer_parameters(&params_bytes)?;
                        let snap = from_proto_snapshot_v31(snap_proto)?;
                        (
                            frame.topology_transaction,
                            Some((params_bytes, pv, serial)),
                            Some(snap),
                        )
                    }
                    _ => {
                        return Err("Onboarding state must contain both static synchronizer parameters and sequencer snapshot or neither of them".to_string());
                    }
                }
            }
            other => {
                return Err(format!(
                    "unsupported OnboardingStateForSequencerV2 proto version {other}"
                ));
            }
        };

        static_params = check_for_equal(
            "static_synchronizer_parameters",
            static_params,
            static_params_opt,
        )?;
        snapshot_opt = check_for_equal("sequencer_snapshot", snapshot_opt, snapshot_data_opt)?;

        if let Some(tx_bytes) = topo_tx_opt {
            let (tx_version, tx_inner) = unwrap_versioned(&tx_bytes)?;
            if tx_version != STORED_TOPOLOGY_TX_PROTO_V30 {
                return Err(format!(
                    "unsupported StoredTopologyTransaction proto version {tx_version} (expected {STORED_TOPOLOGY_TX_PROTO_V30})"
                ));
            }
            let item = canton_proto::depth::decode::<TopologyItem>(&tx_inner)
                .map_err(|e| format!("failed to decode StoredTopologyTransaction Item: {e}"))?;
            topology_items.push(item);
        }
    }

    let (static_parameters_versioned, static_parameters_protocol_version, static_parameters_serial) =
        static_params.ok_or_else(|| "FieldNotSet(static_synchronizer_parameters)".to_string())?;
    let snapshot = snapshot_opt.ok_or_else(|| "FieldNotSet(sequencer_snapshot)".to_string())?;

    Ok(DecodedOnboardingStateV2 {
        static_parameters_versioned,
        static_parameters_protocol_version,
        static_parameters_serial,
        snapshot,
        topology_items,
    })
}

/// Normalizes a sequencer UID (`SEQ::<ident>::<ns>` or `<ident>::<ns>`) into a `UniqueIdentifier` string
/// (`<ident>::<ns>`) while rejecting non-sequencer member prefixes or malformed identifiers
/// (`GrpcSequencerAdministrationService.scala:276`).
pub fn normalize_sequencer_uid(raw: &str) -> Result<String, String> {
    // [CANTON-NOTE: SEMANTICS] `OnboardingStateV2Request.sequencer_uid` carries a `UniqueIdentifier`
    // (`ident::ns`, `GrpcSequencerAdministrationService.scala:276`); accept an optional `SEQ::`
    // member prefix while rejecting non-sequencer member prefixes or malformed strings.
    let uid = raw.strip_prefix("SEQ::").unwrap_or(raw);
    if uid.starts_with("PAR::") || uid.starts_with("MED::") {
        return Err(format!(
            "expected sequencer UID, got non-sequencer member '{raw}'"
        ));
    }
    let Some((ident, ns)) = uid.split_once("::") else {
        return Err(format!(
            "invalid sequencer_uid '{raw}': missing '::' separator"
        ));
    };
    if ident.is_empty()
        || ns.is_empty()
        || ns.contains("::")
        || ident.chars().any(char::is_whitespace)
        || ns.chars().any(char::is_whitespace)
    {
        return Err(format!("malformed sequencer_uid '{raw}'"));
    }
    Ok(uid.to_string())
}

/// Connects to an existing sequencer's `SequencerAdministrationService` at `admin_url`, fetches
/// `OnboardingStateV2`, and returns the concatenated raw delimited `OnboardingStateForSequencerV2` stream bytes.
pub async fn fetch_onboarding_state_v2_from(
    admin_url: &str,
    selector: OnboardingSelector,
) -> Result<Vec<u8>, String> {
    let req_variant = match selector {
        OnboardingSelector::SequencerUid(uid) => {
            admin_v30::onboarding_state_v2_request::Request::SequencerUid(normalize_sequencer_uid(
                &uid,
            )?)
        }
        OnboardingSelector::TimestampMicros(ts) => {
            admin_v30::onboarding_state_v2_request::Request::Timestamp(micros_to_timestamp(ts))
        }
    };
    let channel = tonic::transport::Endpoint::from_shared(admin_url.to_string())
        .map_err(|e| format!("invalid admin URL '{admin_url}': {e}"))?
        .connect()
        .await
        .map_err(|e| format!("failed to connect to {admin_url}: {e}"))?;
    let mut client = SequencerAdministrationServiceClient::new(channel)
        .max_decoding_message_size(MAX_ONBOARDING_DECODING_SIZE);
    let mut stream = client
        .onboarding_state_v2(admin_v30::OnboardingStateV2Request {
            request: Some(req_variant),
        })
        .await
        .map_err(|e| format!("OnboardingStateV2 RPC failed: {e}"))?
        .into_inner();
    let mut out = Vec::new();
    while let Some(chunk) = tokio_stream::StreamExt::next(&mut stream).await {
        let chunk = chunk.map_err(|e| format!("OnboardingStateV2 stream error: {e}"))?;
        out.extend_from_slice(&chunk.onboarding_state_for_sequencer);
    }
    if out.is_empty() {
        return Err("OnboardingStateV2 returned an empty stream".to_string());
    }
    Ok(out)
}

/// Callback-backed gRPC `SequencerInitializationService` (`GrpcSequencerInitializationService.scala`).
#[derive(Clone, Default)]
pub struct InitializationService {
    handler: Option<InitializationHandler>,
}

/// Alias emphasizing onboarding initialization usage.
pub type OnboardingInitService = InitializationService;

impl InitializationService {
    pub fn new(handler: InitializationHandler) -> Self {
        Self {
            handler: Some(handler),
        }
    }

    pub fn unconfigured() -> Self {
        Self { handler: None }
    }
}

#[tonic::async_trait]
impl SequencerInitializationService for InitializationService {
    async fn initialize_sequencer_from_genesis_state(
        &self,
        _request: Request<tonic::Streaming<admin_v30::InitializeSequencerFromGenesisStateRequest>>,
    ) -> Result<Response<admin_v30::InitializeSequencerFromGenesisStateResponse>, Status> {
        Err(Status::unimplemented(
            "InitializeSequencerFromGenesisState is not served by the Rust sequencer",
        ))
    }

    async fn initialize_sequencer_from_lsu_predecessor(
        &self,
        _request: Request<
            tonic::Streaming<admin_v30::InitializeSequencerFromLsuPredecessorRequest>,
        >,
    ) -> Result<Response<admin_v30::InitializeSequencerFromLsuPredecessorResponse>, Status> {
        Err(Status::unimplemented(
            "InitializeSequencerFromLsuPredecessor is not served by the Rust sequencer",
        ))
    }

    async fn initialize_sequencer_from_genesis_state_v2(
        &self,
        _request: Request<
            tonic::Streaming<admin_v30::InitializeSequencerFromGenesisStateV2Request>,
        >,
    ) -> Result<Response<admin_v30::InitializeSequencerFromGenesisStateV2Response>, Status> {
        Err(Status::unimplemented(
            "InitializeSequencerFromGenesisStateV2 is not served by the Rust sequencer",
        ))
    }

    async fn initialize_sequencer_from_onboarding_state_v2(
        &self,
        request: Request<
            tonic::Streaming<admin_v30::InitializeSequencerFromOnboardingStateV2Request>,
        >,
    ) -> Result<Response<admin_v30::InitializeSequencerFromOnboardingStateV2Response>, Status> {
        let Some(handler) = &self.handler else {
            return Err(Status::unimplemented(
                "InitializeSequencerFromOnboardingStateV2 handler is not configured",
            ));
        };
        let mut stream = request.into_inner();
        let mut buf = Vec::new();
        while let Some(chunk) = tokio_stream::StreamExt::next(&mut stream).await {
            let chunk = chunk?;
            if buf.len().saturating_add(chunk.onboarding_state.len()) > MAX_INIT_STREAM_BYTES {
                return Err(Status::resource_exhausted(
                    "onboarding stream exceeded maximum buffered size",
                ));
            }
            buf.extend_from_slice(&chunk.onboarding_state);
        }
        let decoded = decode_onboarding_state_v2_stream(&buf).map_err(Status::invalid_argument)?;
        let replicated = handler(decoded)
            .await
            .map_err(Status::failed_precondition)?;
        Ok(Response::new(
            admin_v30::InitializeSequencerFromOnboardingStateV2Response { replicated },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use canton_proto::com::digitalasset::canton::crypto::v30::SignatureFormat;

    fn sample_signature(tag: u8) -> Signature {
        Signature {
            format: SignatureFormat::Concat as i32,
            signature: vec![tag; 64],
            signed_by: format!("1220{:064x}", tag),
            signing_algorithm_spec: 1,
            signature_delegation: None,
        }
    }

    fn sample_snapshot() -> SequencerSnapshotData {
        let mut agg_id = vec![0x12, 0x20];
        agg_id.extend_from_slice(&[0xab; 32]);
        SequencerSnapshotData {
            latest_timestamp: 5_000_000,
            last_block_height: 42,
            previous_timestamps: BTreeMap::from([
                ("PAR::alice::1220aa".to_string(), Some(4_500_000)),
                ("PAR::bob::1220bb".to_string(), None),
            ]),
            status_now: 5_000_000,
            earliest_event_timestamp: 1_000_000,
            members: vec![
                SnapshotMemberStatus::Active {
                    member: "PAR::alice::1220aa".to_string(),
                    registered_at: 1_000_000,
                    last_acknowledged: Some(4_000_000),
                },
                SnapshotMemberStatus::Onboarding("PAR::carol::1220cc".to_string()),
                SnapshotMemberStatus::Disabled {
                    member: "PAR::dave::1220dd".to_string(),
                    registered_at: Some(900_000),
                    last_acknowledged: None,
                },
                SnapshotMemberStatus::Disabled {
                    member: "PAR::eve::1220ee".to_string(),
                    registered_at: None,
                    last_acknowledged: None,
                },
            ],
            additional: Some(ImplementationSpecificInfo {
                implementation_name: "BlockSequencer".to_string(),
                info: vec![1, 2, 3, 4],
            }),
            in_flight_aggregations: vec![SnapshotAggregation {
                aggregation_id: agg_id,
                aggregation_rule: AggregationRule {
                    eligible_members: vec!["MGR::0".to_string()],
                    threshold: 0,
                },
                max_sequencing_time: 10_000_000,
                aggregated_senders: vec![SnapshotAggregationSender {
                    sender: "MED::m1::122011".to_string(),
                    sequencing_timestamp: 4_800_000,
                    signatures_by_envelope: vec![vec![sample_signature(7)]],
                }],
            }],
            traffic_purchased: vec![SnapshotTrafficPurchased {
                member: "PAR::alice::1220aa".to_string(),
                serial: 2,
                extra_traffic_purchased: 50_000,
                sequencing_timestamp: 3_000_000,
            }],
            traffic_consumed: vec![SnapshotTrafficConsumed {
                member: "PAR::alice::1220aa".to_string(),
                extra_traffic_consumed: 1_234,
                base_traffic_remainder: 766,
                last_consumed_cost: 109,
                sequencing_timestamp: 4_500_000,
            }],
        }
    }

    #[test]
    fn sequencer_snapshot_v31_round_trips_all_member_statuses_and_state() {
        let original = sample_snapshot();
        let encoded = encode_versioned_snapshot_v31(&original);
        let decoded = decode_versioned_snapshot(&encoded).expect("v31 snapshot decodes");
        assert_eq!(decoded, original);
    }

    #[test]
    fn sequencer_snapshot_v30_round_trips_active_and_disabled_and_rejects_onboarding() {
        let mut snap = sample_snapshot();
        // v30 rejects Onboarding or Disabled without registered_at
        assert!(encode_versioned_snapshot_v30(&snap).is_err());

        snap.members = vec![
            SnapshotMemberStatus::Active {
                member: "PAR::alice::1220aa".to_string(),
                registered_at: 1_000_000,
                last_acknowledged: Some(4_000_000),
            },
            SnapshotMemberStatus::Disabled {
                member: "PAR::dave::1220dd".to_string(),
                registered_at: Some(900_000),
                last_acknowledged: None,
            },
        ];
        let encoded = encode_versioned_snapshot_v30(&snap).expect("v30 snapshot encodes");
        let decoded = decode_versioned_snapshot(&encoded).expect("v30 snapshot decodes");
        assert_eq!(decoded, snap);
    }

    #[test]
    fn onboarding_state_v2_multi_chunk_round_trip_and_negative_controls() {
        let snap = sample_snapshot();
        let static_params = encode_static_synchronizer_parameters_v32(&crate::static_parameters(3));
        // Create enough topology items so the serialized stream exceeds 2 MiB and spans multiple chunks.
        let big_payload = vec![0x5a_u8; 300_000];
        let mut stored_txs = Vec::new();
        for i in 0..8 {
            let item = TopologyItem {
                sequenced: Some(micros_to_timestamp(100 + i)),
                valid_from: Some(micros_to_timestamp(350 + i)),
                valid_until: None,
                transaction: big_payload.clone(),
                rejection_reason: None,
            };
            stored_txs.push(
                wrap_versioned(item.encode_to_vec(), STORED_TOPOLOGY_TX_PROTO_V30).encode_to_vec(),
            );
        }
        let stream_bytes = encode_onboarding_state_v2_stream(&snap, &static_params, &stored_txs);
        assert!(
            stream_bytes.len() > ONBOARDING_STREAM_CHUNK_SIZE,
            "expected stream > 2 MiB, got {}",
            stream_bytes.len()
        );
        let chunks = chunk_bytes(&stream_bytes, ONBOARDING_STREAM_CHUNK_SIZE);
        assert!(chunks.len() >= 2);
        let reassembled: Vec<u8> = chunks
            .into_iter()
            .flat_map(|c| c.onboarding_state_for_sequencer)
            .collect();
        let decoded =
            decode_onboarding_state_v2_stream(&reassembled).expect("onboarding stream decodes");
        assert_eq!(decoded.static_parameters_protocol_version, 37);
        assert_eq!(decoded.static_parameters_serial, 3);
        assert_eq!(decoded.snapshot, snap);
        assert_eq!(decoded.topology_items.len(), 8);

        // Negative control 1: empty stream rejected
        assert!(decode_onboarding_state_v2_stream(&[]).is_err());

        // Negative control 2: mismatching duplicate static_synchronizer_parameters rejected
        let other_params = encode_static_synchronizer_parameters_v32(&crate::static_parameters(4));
        let mut dup_params_bytes = stream_bytes.clone();
        let dup_frame = admin_v31::OnboardingStateForSequencerV2 {
            topology_transaction: None,
            static_synchronizer_parameters: Some(other_params),
            sequencer_snapshot: Some(to_proto_snapshot_v31(&snap)),
        };
        push_length_delimited(
            &mut dup_params_bytes,
            &wrap_versioned(dup_frame.encode_to_vec(), ONBOARDING_STATE_V2_PROTO_V31),
        );
        let err = decode_onboarding_state_v2_stream(&dup_params_bytes).unwrap_err();
        assert!(
            err.contains("static_synchronizer_parameters"),
            "unexpected error: {err}"
        );

        // Negative control 3: mismatching duplicate sequencer_snapshot rejected
        let mut other_snap = snap;
        other_snap.last_block_height = 999;
        let mut dup_snap_bytes = stream_bytes;
        let dup_snap_frame = admin_v31::OnboardingStateForSequencerV2 {
            topology_transaction: None,
            static_synchronizer_parameters: Some(static_params),
            sequencer_snapshot: Some(to_proto_snapshot_v31(&other_snap)),
        };
        push_length_delimited(
            &mut dup_snap_bytes,
            &wrap_versioned(
                dup_snap_frame.encode_to_vec(),
                ONBOARDING_STATE_V2_PROTO_V31,
            ),
        );
        let err = decode_onboarding_state_v2_stream(&dup_snap_bytes).unwrap_err();
        assert!(
            err.contains("sequencer_snapshot"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn fetch_onboarding_state_v2_strips_seq_prefix_for_wire_uid_and_rejects_invalid_uid() {
        use admin_v30::sequencer_administration_service_server::{
            SequencerAdministrationService, SequencerAdministrationServiceServer,
        };
        use std::sync::Mutex;

        struct RecordingAdmin {
            seen_requests: Arc<Mutex<Vec<Option<admin_v30::onboarding_state_v2_request::Request>>>>,
            payload: Vec<u8>,
        }

        #[tonic::async_trait]
        impl SequencerAdministrationService for RecordingAdmin {
            async fn get_lsu_traffic_control_state(
                &self,
                _request: Request<admin_v30::GetLsuTrafficControlStateRequest>,
            ) -> Result<Response<admin_v30::GetLsuTrafficControlStateResponse>, Status>
            {
                Err(Status::unimplemented("unused"))
            }
            async fn set_lsu_traffic_control_state(
                &self,
                _request: Request<admin_v30::SetLsuTrafficControlStateRequest>,
            ) -> Result<Response<admin_v30::SetLsuTrafficControlStateResponse>, Status>
            {
                Err(Status::unimplemented("unused"))
            }
            async fn set_throughput_cap(
                &self,
                _request: Request<admin_v30::SetThroughputCapRequest>,
            ) -> Result<Response<admin_v30::SetThroughputCapResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn get_throughput_cap(
                &self,
                _request: Request<admin_v30::GetThroughputCapRequest>,
            ) -> Result<Response<admin_v30::GetThroughputCapResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn snapshot(
                &self,
                _request: Request<admin_v30::SnapshotRequest>,
            ) -> Result<Response<admin_v30::SnapshotResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }

            type OnboardingStateV2Stream = Pin<
                Box<
                    dyn tokio_stream::Stream<
                            Item = Result<admin_v30::OnboardingStateV2Response, Status>,
                        > + Send,
                >,
            >;

            async fn onboarding_state_v2(
                &self,
                request: Request<admin_v30::OnboardingStateV2Request>,
            ) -> Result<Response<Self::OnboardingStateV2Stream>, Status> {
                self.seen_requests
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(request.into_inner().request);
                let chunks: Vec<Result<admin_v30::OnboardingStateV2Response, Status>> =
                    chunk_bytes(&self.payload, ONBOARDING_STREAM_CHUNK_SIZE)
                        .into_iter()
                        .map(Ok)
                        .collect();
                Ok(Response::new(Box::pin(tokio_stream::iter(chunks))))
            }

            async fn disable_member(
                &self,
                _request: Request<admin_v30::DisableMemberRequest>,
            ) -> Result<Response<admin_v30::DisableMemberResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn generate_authentication_token(
                &self,
                _request: Request<admin_v30::GenerateAuthenticationTokenRequest>,
            ) -> Result<Response<admin_v30::GenerateAuthenticationTokenResponse>, Status>
            {
                Err(Status::unimplemented("unused"))
            }
            async fn perform_lsu_sequencing_test(
                &self,
                _request: Request<admin_v30::PerformLsuSequencingTestRequest>,
            ) -> Result<Response<admin_v30::PerformLsuSequencingTestResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn pruning_status(
                &self,
                _request: Request<admin_v30::PruningStatusRequest>,
            ) -> Result<Response<admin_v30::PruningStatusResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn traffic_control_state(
                &self,
                _request: Request<admin_v30::TrafficControlStateRequest>,
            ) -> Result<Response<admin_v30::TrafficControlStateResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn set_traffic_purchased(
                &self,
                _request: Request<admin_v30::SetTrafficPurchasedRequest>,
            ) -> Result<Response<admin_v30::SetTrafficPurchasedResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
        }

        let snap = sample_snapshot();
        let static_params = encode_static_synchronizer_parameters_v32(&crate::static_parameters(3));
        let payload = encode_onboarding_state_v2_stream(&snap, &static_params, &[]);
        let seen_requests = Arc::new(Mutex::new(Vec::new()));
        let svc = RecordingAdmin {
            seen_requests: Arc::clone(&seen_requests),
            payload,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(SequencerAdministrationServiceServer::new(svc))
                .serve_with_incoming(incoming)
                .await;
        });

        let url = format!("http://{addr}");
        let raw = fetch_onboarding_state_v2_from(
            &url,
            OnboardingSelector::SequencerUid(
                "SEQ::rs1::1220e8b768d61afea87eabd96239d43d201637a4162109d14b66e8a9daef43a24619"
                    .to_string(),
            ),
        )
        .await
        .expect("normalized SEQ:: UID should succeed");
        let decoded = decode_onboarding_state_v2_stream(&raw).expect("stream decodes");
        assert_eq!(decoded.snapshot, snap);

        // Negative controls: non-sequencer prefixes and malformed UIDs fail before sending RPC.
        assert!(fetch_onboarding_state_v2_from(
            &url,
            OnboardingSelector::SequencerUid("PAR::alice::1220abcd".to_string()),
        )
        .await
        .is_err());
        assert!(fetch_onboarding_state_v2_from(
            &url,
            OnboardingSelector::SequencerUid("malformed-uid".to_string()),
        )
        .await
        .is_err());

        let recorded = seen_requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(
            recorded,
            vec![Some(
                admin_v30::onboarding_state_v2_request::Request::SequencerUid(
                    "rs1::1220e8b768d61afea87eabd96239d43d201637a4162109d14b66e8a9daef43a24619"
                        .to_string()
                )
            )],
            "wire OnboardingStateV2Request.sequencer_uid must omit SEQ:: prefix for Canton UniqueIdentifier compatibility"
        );
        server_task.abort();
    }
}
