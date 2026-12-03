//! Onboarding snapshot metadata (`SequencerSnapshotAdditionalInfo`), leader-selection policy state codecs
//! (`BlacklistLeaderSelectionPolicyState`), and onboarding detection (`BootstrapDetector`) ported from Canton 3.7.2 (U-74 L9b).
//!
//! [CANTON-NOTE: SEMANTICS] Wire rules from `SequencerSnapshotAdditionalInfo.scala:25-106` and
//! `BlacklistLeaderSelectionPolicyState.scala:119-189`:
//! - `BftSequencerSnapshotAdditionalInfo` is serialized as **raw** `admin::v30` protobuf (NOT wrapped in `UntypedVersionedMessage`).
//! - `SequencerActiveAt.leader_selection_policy_state` IS wrapped in `UntypedVersionedMessage(version = 30, v30.BlacklistLeaderSelectionPolicyState)`.
//! - Every protobuf decode uses `canton_proto::depth::decode` to enforce the protobuf recursion limit.

use std::collections::{BTreeMap, HashMap};

use canton_proto::com::digitalasset::canton::sequencer::admin::v30 as admin_v30;
use prost::Message as _;

use crate::blacklist::{BlacklistConfig, PolicyState, Status};
use crate::wire::{unwrap_versioned, wrap_versioned};

/// Wire version of `BlacklistLeaderSelectionPolicyState` inside `UntypedVersionedMessage`
/// (`BlacklistLeaderSelectionPolicyState.scala:180-189`, matching `sequencer-server::ord_store`).
pub const LEADER_POLICY_PROTO_VERSION: i32 = 30;

/// Sentinel `EpochNumber` indicating that a node has not yet completed any epoch
/// (`Bootstrap.BootstrapEpochNumber`, `Bootstrap.scala:21`).
pub const BOOTSTRAP_EPOCH_NUMBER: i64 = -1;

/// `CantonTimestamp.MinValue` in microseconds (`0001-01-01T00:00:00.000000Z`, `Time.scala:140-141`).
pub const CANTON_TIMESTAMP_MIN_MICROS: i64 = -62_135_596_800_000_000;

/// `CantonTimestamp.MaxValue` in microseconds (`9999-12-31T23:59:59.999999Z`, `Time.scala:143-144`).
pub const CANTON_TIMESTAMP_MAX_MICROS: i64 = 253_402_300_799_999_999;

/// Returns `true` when `epoch_number` is [`BOOTSTRAP_EPOCH_NUMBER`] (`-1`).
pub fn is_bootstrap_epoch(epoch_number: i64) -> bool {
    epoch_number == BOOTSTRAP_EPOCH_NUMBER
}

/// Validates a `CantonTimestamp` microsecond primitive (`CantonTimestamp.fromProtoPrimitive` ->
/// `LfTimestamp.fromLong`, `CantonTimestamp.scala:123-124`, `Time.scala:140-156`).
///
/// [CANTON-NOTE: SEMANTICS] Valid timestamps span `0001-01-01T00:00:00.000000Z` through
/// `9999-12-31T23:59:59.999999Z`; negative values down to `CANTON_TIMESTAMP_MIN_MICROS` are valid
/// (`SequencerSnapshotAdditionalInfoTest.scala:43-44` exercises both `MinValue` and `Epoch - 1s`).
pub fn validate_canton_timestamp_micros(micros: i64) -> Result<i64, String> {
    if (CANTON_TIMESTAMP_MIN_MICROS..=CANTON_TIMESTAMP_MAX_MICROS).contains(&micros) {
        Ok(micros)
    } else {
        Err(format!(
            "cannot convert long {micros} into CantonTimestamp (expected [{CANTON_TIMESTAMP_MIN_MICROS}, {CANTON_TIMESTAMP_MAX_MICROS}])"
        ))
    }
}

fn status_to_proto(
    status: Status,
) -> admin_v30::blacklist_leader_selection_policy_state::BlacklistStatus {
    use admin_v30::blacklist_leader_selection_policy_state::{
        blacklist_status::{Blacklisted, OnTrial, Status as ProtoStatus},
        BlacklistStatus,
    };
    let s = match status {
        Status::OnTrial(failed_attempts_before_trial) => ProtoStatus::OnTrial(OnTrial {
            failed_attempts_before_trial,
        }),
        Status::Blacklisted {
            failed_attempts_before,
            epochs_left_until_new_trial,
        } => ProtoStatus::Blacklisted(Blacklisted {
            failed_attempts_before,
            epochs_left_until_new_trial,
        }),
    };
    BlacklistStatus { status: Some(s) }
}

fn status_from_proto(
    entry: admin_v30::blacklist_leader_selection_policy_state::BlacklistStatus,
) -> Option<Status> {
    use admin_v30::blacklist_leader_selection_policy_state::blacklist_status::Status as ProtoStatus;
    entry.status.map(|status| match status {
        ProtoStatus::OnTrial(t) => Status::OnTrial(t.failed_attempts_before_trial),
        ProtoStatus::Blacklisted(b) => Status::Blacklisted {
            failed_attempts_before: b.failed_attempts_before,
            epochs_left_until_new_trial: b.epochs_left_until_new_trial,
        },
    })
}

fn sort_dedup_nodes(nodes: &[String]) -> Vec<String> {
    let mut sorted = nodes.to_vec();
    sorted.sort();
    sorted.dedup();
    sorted
}

/// Topology-independent `BlacklistLeaderSelectionPolicyState` data
/// (`BlacklistLeaderSelectionPolicyState.scala:109-189`).
///
/// [CANTON-NOTE: WHY] Wire protobufs (`SequencerSnapshotAdditionalInfo` and `ord_leader_selection_state`)
/// persist only `(epoch_number, start_block, blacklist)`, whereas [`PolicyState`] also carries
/// `nodes`, `epoch_length`, and `config` from topology. Decoding into `RawPolicyState` allows
/// snapshot/storage codecs to parse bytes before the epoch's topology is loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawPolicyState {
    pub epoch_number: i64,
    pub start_block: i64,
    pub blacklist: BTreeMap<String, Status>,
}

impl RawPolicyState {
    /// Hydrates a full [`PolicyState`] using the epoch's topology node list, length, and blacklist config.
    pub fn into_policy_state(
        self,
        nodes: &[String],
        epoch_length: i64,
        config: BlacklistConfig,
    ) -> PolicyState {
        PolicyState {
            epoch_number: self.epoch_number,
            start_block: self.start_block,
            blacklist: self.blacklist,
            nodes: sort_dedup_nodes(nodes),
            epoch_length,
            config,
        }
    }

    /// Non-consuming variant of [`Self::into_policy_state`].
    pub fn to_policy_state(
        &self,
        nodes: &[String],
        epoch_length: i64,
        config: BlacklistConfig,
    ) -> PolicyState {
        self.clone().into_policy_state(nodes, epoch_length, config)
    }

    /// Converts into the `v30.BlacklistLeaderSelectionPolicyState` protobuf message
    /// (`BlacklistLeaderSelectionPolicyState.scala:119-124`).
    pub fn to_proto_v30(&self) -> admin_v30::BlacklistLeaderSelectionPolicyState {
        let blacklist: HashMap<_, _> = self
            .blacklist
            .iter()
            .map(|(node, status)| (node.clone(), status_to_proto(*status)))
            .collect();
        admin_v30::BlacklistLeaderSelectionPolicyState {
            epoch_number: self.epoch_number,
            start_block_number: self.start_block,
            blacklist,
        }
    }

    /// Converts from a decoded `v30.BlacklistLeaderSelectionPolicyState` protobuf message
    /// (`BlacklistLeaderSelectionPolicyState.scala:154-178`).
    pub fn from_proto_v30(proto: admin_v30::BlacklistLeaderSelectionPolicyState) -> Self {
        let mut blacklist = BTreeMap::new();
        for (node, entry) in proto.blacklist {
            if let Some(mapped) = status_from_proto(entry) {
                blacklist.insert(node, mapped);
            }
        }
        Self {
            epoch_number: proto.epoch_number,
            start_block: proto.start_block_number,
            blacklist,
        }
    }

    /// Encodes as `UntypedVersionedMessage(version = 30, v30.BlacklistLeaderSelectionPolicyState)`.
    ///
    /// [CANTON-NOTE: WHY] `canton-proto` generates `HashMap` for protobuf `map` fields. Encoding
    /// the scalar header and then each `(node, status)` entry in `BTreeMap` key order keeps wire
    /// bytes deterministic across calls (`BlacklistLeaderSelectionPolicyState.scala:119-124, 180-189`).
    pub fn encode(&self) -> Vec<u8> {
        let mut inner = admin_v30::BlacklistLeaderSelectionPolicyState {
            epoch_number: self.epoch_number,
            start_block_number: self.start_block,
            blacklist: HashMap::new(),
        }
        .encode_to_vec();
        for (node, status) in &self.blacklist {
            let mut single_map = HashMap::with_capacity(1);
            single_map.insert(node.clone(), status_to_proto(*status));
            let single = admin_v30::BlacklistLeaderSelectionPolicyState {
                epoch_number: 0,
                start_block_number: 0,
                blacklist: single_map,
            };
            inner.extend_from_slice(&single.encode_to_vec());
        }
        wrap_versioned(LEADER_POLICY_PROTO_VERSION, &inner)
    }

    /// Decodes `UntypedVersionedMessage(version = 30, v30.BlacklistLeaderSelectionPolicyState)`
    /// bytes with recursion-depth enforcement (`BlacklistLeaderSelectionPolicyState.scala:154-189`).
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let inner = unwrap_versioned(bytes, LEADER_POLICY_PROTO_VERSION).map_err(|e| match e {
            crate::wire::UnwrapError::Undecodable(_) => {
                "leader selection state is not a valid UntypedVersionedMessage".to_string()
            }
            crate::wire::UnwrapError::VersionMismatch { got, expected } => format!(
                "unsupported BlacklistLeaderSelectionPolicyState version {got} (expected {expected})"
            ),
            crate::wire::UnwrapError::MissingData => {
                "leader selection state UntypedVersionedMessage is missing data".to_string()
            }
        })?;
        let proto = canton_proto::depth::decode::<admin_v30::BlacklistLeaderSelectionPolicyState>(
            inner.as_slice(),
        )
        .map_err(|e| format!("decode BlacklistLeaderSelectionPolicyState: {e}"))?;
        Ok(Self::from_proto_v30(proto))
    }
}

impl From<&PolicyState> for RawPolicyState {
    fn from(policy: &PolicyState) -> Self {
        Self {
            epoch_number: policy.epoch_number,
            start_block: policy.start_block,
            blacklist: policy.blacklist.clone(),
        }
    }
}

impl From<PolicyState> for RawPolicyState {
    fn from(policy: PolicyState) -> Self {
        Self {
            epoch_number: policy.epoch_number,
            start_block: policy.start_block,
            blacklist: policy.blacklist,
        }
    }
}

/// Encodes [`PolicyState`] as versioned v30 `BlacklistLeaderSelectionPolicyState`
/// (`UntypedVersionedMessage`, matching `BlacklistLeaderSelectionPolicyState.scala:119-189` and
/// `sequencer-server::ord_store`).
pub fn encode_policy_state_v30(policy: &PolicyState) -> Vec<u8> {
    RawPolicyState::from(policy).encode()
}

/// Decodes versioned v30 `BlacklistLeaderSelectionPolicyState` bytes into [`PolicyState`] with
/// `BlacklistConfig::default()` (`BlacklistLeaderSelectionPolicyState.scala:154-189`).
pub fn decode_policy_state_v30(
    bytes: &[u8],
    nodes: Vec<String>,
    epoch_length: i64,
) -> Result<PolicyState, String> {
    RawPolicyState::decode(bytes)
        .map(|raw| raw.into_policy_state(&nodes, epoch_length, BlacklistConfig::default()))
}

/// Convenience wrapper for [`encode_policy_state_v30`].
pub fn encode_policy_state(policy: &PolicyState) -> Vec<u8> {
    encode_policy_state_v30(policy)
}

/// Convenience wrapper for [`decode_policy_state_v30`].
pub fn decode_policy_state(
    bytes: &[u8],
    nodes: Vec<String>,
    epoch_length: i64,
) -> Result<PolicyState, String> {
    decode_policy_state_v30(bytes, nodes, epoch_length)
}

/// Per-sequencer onboarding metadata in [`SequencerSnapshotAdditionalInfo`]
/// (`SequencerSnapshotAdditionalInfo.scala:108-117`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeActiveAt {
    /// Onboarding topology activation timestamp in microseconds (`CantonTimestamp` micros).
    pub timestamp: i64,
    pub start_epoch_number: Option<i64>,
    pub first_block_number_in_start_epoch: Option<i64>,
    pub start_epoch_topology_query_timestamp: Option<i64>,
    pub start_epoch_could_alter_ordering_topology: Option<bool>,
    pub previous_bft_time: Option<i64>,
    pub previous_epoch_topology_query_timestamp: Option<i64>,
    pub leader_selection_policy_state: Option<RawPolicyState>,
}

impl NodeActiveAt {
    /// Converts into `v30.BftSequencerSnapshotAdditionalInfo.SequencerActiveAt`
    /// (`SequencerSnapshotAdditionalInfo.scala:28-37`).
    pub fn to_proto_v30(
        &self,
    ) -> admin_v30::bft_sequencer_snapshot_additional_info::SequencerActiveAt {
        admin_v30::bft_sequencer_snapshot_additional_info::SequencerActiveAt {
            timestamp: self.timestamp,
            start_epoch_number: self.start_epoch_number,
            first_block_number_in_start_epoch: self.first_block_number_in_start_epoch,
            start_epoch_topology_query_timestamp: self.start_epoch_topology_query_timestamp,
            start_epoch_could_alter_ordering_topology: self
                .start_epoch_could_alter_ordering_topology,
            previous_bft_time: self.previous_bft_time,
            previous_epoch_topology_query_timestamp: self.previous_epoch_topology_query_timestamp,
            leader_selection_policy_state: self
                .leader_selection_policy_state
                .as_ref()
                .map(RawPolicyState::encode),
        }
    }

    /// Converts from `v30.BftSequencerSnapshotAdditionalInfo.SequencerActiveAt`, validating
    /// `CantonTimestamp` bounds and decoding the nested versioned policy state
    /// (`SequencerSnapshotAdditionalInfo.scala:57-99`).
    pub fn from_proto_v30(
        proto: admin_v30::bft_sequencer_snapshot_additional_info::SequencerActiveAt,
    ) -> Result<Self, String> {
        let timestamp = validate_canton_timestamp_micros(proto.timestamp)?;
        let start_epoch_topology_query_timestamp = proto
            .start_epoch_topology_query_timestamp
            .map(validate_canton_timestamp_micros)
            .transpose()?;
        let previous_bft_time = proto
            .previous_bft_time
            .map(validate_canton_timestamp_micros)
            .transpose()?;
        let previous_epoch_topology_query_timestamp = proto
            .previous_epoch_topology_query_timestamp
            .map(validate_canton_timestamp_micros)
            .transpose()?;
        let leader_selection_policy_state = proto
            .leader_selection_policy_state
            .as_deref()
            .map(RawPolicyState::decode)
            .transpose()?;
        Ok(Self {
            timestamp,
            start_epoch_number: proto.start_epoch_number,
            first_block_number_in_start_epoch: proto.first_block_number_in_start_epoch,
            start_epoch_topology_query_timestamp,
            start_epoch_could_alter_ordering_topology: proto
                .start_epoch_could_alter_ordering_topology,
            previous_bft_time,
            previous_epoch_topology_query_timestamp,
            leader_selection_policy_state,
        })
    }
}

/// BFT orderer onboarding metadata carried inside `SequencerSnapshot.additional_info`
/// (`SequencerSnapshotAdditionalInfo.scala:21-106`).
///
/// [CANTON-NOTE: SEMANTICS] Unlike [`RawPolicyState`] (which is wrapped in `UntypedVersionedMessage` v30),
/// `BftSequencerSnapshotAdditionalInfo` itself is raw `v30` protobuf (`SequencerSnapshotAdditionalInfo.scala:25-55`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SequencerSnapshotAdditionalInfo {
    pub node_active_at: BTreeMap<String, NodeActiveAt>,
}

impl SequencerSnapshotAdditionalInfo {
    /// Converts into `v30.BftSequencerSnapshotAdditionalInfo` (`SequencerSnapshotAdditionalInfo.scala:25-42`).
    pub fn to_proto_v30(&self) -> admin_v30::BftSequencerSnapshotAdditionalInfo {
        let sequencers_active_at: HashMap<_, _> = self
            .node_active_at
            .iter()
            .map(|(node, active_at)| (node.clone(), active_at.to_proto_v30()))
            .collect();
        admin_v30::BftSequencerSnapshotAdditionalInfo {
            sequencers_active_at,
        }
    }

    /// Converts from `v30.BftSequencerSnapshotAdditionalInfo` (`SequencerSnapshotAdditionalInfo.scala:55-105`).
    pub fn from_proto_v30(
        proto: admin_v30::BftSequencerSnapshotAdditionalInfo,
    ) -> Result<Self, String> {
        // [CANTON-NOTE: WHY] Sort entries by node ID before converting so validation errors are deterministic.
        let ordered: BTreeMap<String, _> = proto.sequencers_active_at.into_iter().collect();
        let mut node_active_at = BTreeMap::new();
        for (node, active_at_proto) in ordered {
            let active_at = NodeActiveAt::from_proto_v30(active_at_proto)?;
            node_active_at.insert(node, active_at);
        }
        Ok(Self { node_active_at })
    }

    /// Encodes as raw `v30.BftSequencerSnapshotAdditionalInfo` bytes (NOT wrapped in `UntypedVersionedMessage`).
    ///
    /// [CANTON-NOTE: WHY] Encoding entries one at a time in `BTreeMap` key order keeps the wire
    /// output deterministic even though prost represents protobuf `map` as `HashMap`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (node, active_at) in &self.node_active_at {
            let mut single_map = HashMap::with_capacity(1);
            single_map.insert(node.clone(), active_at.to_proto_v30());
            let single = admin_v30::BftSequencerSnapshotAdditionalInfo {
                sequencers_active_at: single_map,
            };
            out.extend_from_slice(&single.encode_to_vec());
        }
        out
    }

    /// Decodes raw `v30.BftSequencerSnapshotAdditionalInfo` bytes with recursion-depth enforcement
    /// (`SequencerSnapshotAdditionalInfo.scala:47-105`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let proto =
            canton_proto::depth::decode::<admin_v30::BftSequencerSnapshotAdditionalInfo>(bytes)
                .map_err(|e| format!("decode BftSequencerSnapshotAdditionalInfo: {e}"))?;
        Self::from_proto_v30(proto)
    }
}

/// Result of [`detect_bootstrap`] (`BootstrapDetector.scala:63-67`, carrying the onboarding
/// fields read from `NodeActiveAt` at startup).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootstrapKind {
    RegularStartup,
    Onboarding {
        start_epoch: i64,
        first_block: i64,
        start_epoch_length: i64,
        start_epoch_topology_query_timestamp: i64,
        previous_bft_time: Option<i64>,
        previous_epoch_topology_query_timestamp: Option<i64>,
        start_epoch_could_alter_ordering_topology: bool,
        leader_selection_policy_state: Option<RawPolicyState>,
    },
}

/// Detects whether a node starts via onboarding state transfer or regular startup
/// (`BootstrapDetector.scala:29-61`).
///
/// [CANTON-NOTE: SEMANTICS] Onboarding triggers iff ALL of the following hold (`BootstrapDetector.scala:36-37`):
/// 1. `additional_info` is `Some(...)`,
/// 2. `latest_completed_epoch == BOOTSTRAP_EPOCH_NUMBER` (`-1`, `Bootstrap.scala:21`),
/// 3. `topology_nodes` contains at least one peer other than `my_id`
///    (`Membership.otherNodes = orderingTopology.nodes - myId`, `Membership.scala:28`; when onboarding
///    onto a 1-node genesis cluster, `initialTopology` excludes `my_id` per
///    `BftOrderingModuleSystemInitializer.scala:419-421`, so `other_nodes > 0` holds even when `topology_nodes.len() == 1`).
pub fn detect_bootstrap(
    my_id: &str,
    topology_nodes: &[String],
    epoch_length: i64,
    latest_completed_epoch: i64,
    additional_info: Option<&SequencerSnapshotAdditionalInfo>,
) -> Result<BootstrapKind, String> {
    let has_other_nodes = topology_nodes.iter().any(|node| node != my_id);
    let Some(info) = additional_info else {
        return Ok(BootstrapKind::RegularStartup);
    };
    if !is_bootstrap_epoch(latest_completed_epoch) || !has_other_nodes {
        return Ok(BootstrapKind::RegularStartup);
    }

    let active_at = info.node_active_at.get(my_id).ok_or_else(|| {
        format!("New node {my_id} not found in sequencer snapshot additional info")
    })?;

    let start_epoch = active_at
        .start_epoch_number
        .ok_or_else(|| "No starting epoch number found for new node onboarding".to_string())?;
    let first_block = active_at.first_block_number_in_start_epoch.ok_or_else(|| {
        "No starting epoch's first block number found for new node onboarding".to_string()
    })?;
    let start_epoch_topology_query_timestamp = active_at
        .start_epoch_topology_query_timestamp
        .ok_or_else(|| {
            "No starting epoch's topology query timestamp found for new node onboarding".to_string()
        })?;

    Ok(BootstrapKind::Onboarding {
        start_epoch,
        first_block,
        start_epoch_length: epoch_length,
        start_epoch_topology_query_timestamp,
        previous_bft_time: active_at.previous_bft_time,
        previous_epoch_topology_query_timestamp: active_at.previous_epoch_topology_query_timestamp,
        start_epoch_could_alter_ordering_topology: active_at
            .start_epoch_could_alter_ordering_topology
            .unwrap_or(false),
        leader_selection_policy_state: active_at.leader_selection_policy_state.clone(),
    })
}

/// Verifies that onboarding snapshot metadata for `my_id` carries `leader_selection_policy_state`
/// (`BlacklistLeaderSelectionInitializer.scala:83-94`).
pub fn validate_onboarding_policy<'a>(
    my_id: &str,
    additional_info: &'a SequencerSnapshotAdditionalInfo,
) -> Result<&'a RawPolicyState, String> {
    let active_at = additional_info.node_active_at.get(my_id).ok_or_else(|| {
        "Activation information is required when onboarding but it's empty".to_string()
    })?;
    active_at
        .leader_selection_policy_state
        .as_ref()
        .ok_or_else(|| {
            "Leader selection policy state is required when onboarding but it's empty".to_string()
        })
}

/// Validates and hydrates the initial [`PolicyState`] from an onboarding snapshot for `my_id`
/// (`BlacklistLeaderSelectionInitializer.scala:42-48, 83-101`).
pub fn onboarding_policy_state(
    my_id: &str,
    additional_info: &SequencerSnapshotAdditionalInfo,
    nodes: &[String],
    epoch_length: i64,
    config: BlacklistConfig,
) -> Result<PolicyState, String> {
    let raw = validate_onboarding_policy(my_id, additional_info)?;
    Ok(raw.to_policy_state(nodes, epoch_length, config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use canton_proto::com::digitalasset::canton::version::v1::{
        untyped_versioned_message::Wrapper, UntypedVersionedMessage,
    };
    use proptest::prelude::{
        any, prop, prop_assert, prop_assert_eq, prop_oneof, proptest, Strategy,
    };

    fn status_strategy() -> impl Strategy<Value = Status> {
        prop_oneof![
            any::<i64>().prop_map(Status::OnTrial),
            (any::<i64>(), any::<i64>()).prop_map(|(a, b)| Status::Blacklisted {
                failed_attempts_before: a,
                epochs_left_until_new_trial: b,
            }),
        ]
    }

    fn raw_policy_state_strategy() -> impl Strategy<Value = RawPolicyState> {
        (
            any::<i64>(),
            any::<i64>(),
            prop::collection::btree_map("[a-z0-9:-]{1,12}", status_strategy(), 0..6),
        )
            .prop_map(|(epoch_number, start_block, blacklist)| RawPolicyState {
                epoch_number,
                start_block,
                blacklist,
            })
    }

    fn canton_timestamp_strategy() -> impl Strategy<Value = i64> {
        CANTON_TIMESTAMP_MIN_MICROS..=CANTON_TIMESTAMP_MAX_MICROS
    }

    fn node_active_at_strategy() -> impl Strategy<Value = NodeActiveAt> {
        (
            canton_timestamp_strategy(),
            prop::option::of(any::<i64>()),
            prop::option::of(any::<i64>()),
            prop::option::of(canton_timestamp_strategy()),
            prop::option::of(any::<bool>()),
            prop::option::of(canton_timestamp_strategy()),
            prop::option::of(canton_timestamp_strategy()),
            prop::option::of(raw_policy_state_strategy()),
        )
            .prop_map(
                |(
                    timestamp,
                    start_epoch_number,
                    first_block_number_in_start_epoch,
                    start_epoch_topology_query_timestamp,
                    start_epoch_could_alter_ordering_topology,
                    previous_bft_time,
                    previous_epoch_topology_query_timestamp,
                    leader_selection_policy_state,
                )| NodeActiveAt {
                    timestamp,
                    start_epoch_number,
                    first_block_number_in_start_epoch,
                    start_epoch_topology_query_timestamp,
                    start_epoch_could_alter_ordering_topology,
                    previous_bft_time,
                    previous_epoch_topology_query_timestamp,
                    leader_selection_policy_state,
                },
            )
    }

    fn snapshot_additional_info_strategy() -> impl Strategy<Value = SequencerSnapshotAdditionalInfo>
    {
        prop::collection::btree_map("[a-z0-9:-]{1,16}", node_active_at_strategy(), 0..5)
            .prop_map(|node_active_at| SequencerSnapshotAdditionalInfo { node_active_at })
    }

    /// Exact test vector from `SequencerSnapshotAdditionalInfoTest.scala:23-67`, plus byte-level
    /// checks for raw outer `BftSequencerSnapshotAdditionalInfo` vs versioned v30 inner
    /// `BlacklistLeaderSelectionPolicyState`.
    #[test]
    fn canton_test_vector_snapshot_additional_info_round_trips_with_exact_wire_rules() {
        let a_topology_activation_time = 0i64; // CantonTimestamp.Epoch
        let mut blacklist = BTreeMap::new();
        blacklist.insert("node1".to_string(), Status::OnTrial(1));
        blacklist.insert(
            "node2".to_string(),
            Status::Blacklisted {
                failed_attempts_before: 1,
                epochs_left_until_new_trial: 2,
            },
        );

        let mut node_active_at = BTreeMap::new();
        node_active_at.insert(
            "sequencer1".to_string(),
            NodeActiveAt {
                timestamp: a_topology_activation_time,
                start_epoch_number: None,
                first_block_number_in_start_epoch: None,
                start_epoch_topology_query_timestamp: None,
                start_epoch_could_alter_ordering_topology: None,
                previous_bft_time: None,
                previous_epoch_topology_query_timestamp: None,
                leader_selection_policy_state: None,
            },
        );
        node_active_at.insert(
            "sequencer2".to_string(),
            NodeActiveAt {
                timestamp: a_topology_activation_time,
                start_epoch_number: Some(7),
                first_block_number_in_start_epoch: Some(70),
                start_epoch_topology_query_timestamp: Some(a_topology_activation_time),
                start_epoch_could_alter_ordering_topology: Some(true),
                previous_bft_time: Some(CANTON_TIMESTAMP_MIN_MICROS),
                previous_epoch_topology_query_timestamp: Some(-1_000_000),
                leader_selection_policy_state: Some(RawPolicyState {
                    epoch_number: 7,
                    start_block: 70,
                    blacklist,
                }),
            },
        );
        let expected = SequencerSnapshotAdditionalInfo { node_active_at };

        let bytes = expected.to_bytes();
        assert_eq!(bytes, expected.to_bytes(), "encoding must be deterministic");
        assert_eq!(
            SequencerSnapshotAdditionalInfo::from_bytes(&bytes),
            Ok(expected.clone())
        );

        // Wire rule 1: outer `BftSequencerSnapshotAdditionalInfo` is RAW protobuf, not `UntypedVersionedMessage`.
        assert!(
            unwrap_versioned(&bytes, LEADER_POLICY_PROTO_VERSION).is_err(),
            "outer snapshot additional info must not be wrapped in UntypedVersionedMessage"
        );
        let raw_proto =
            canton_proto::depth::decode::<admin_v30::BftSequencerSnapshotAdditionalInfo>(&bytes)
                .unwrap();
        assert_eq!(
            SequencerSnapshotAdditionalInfo::from_proto_v30(expected.to_proto_v30()),
            Ok(expected.clone())
        );

        // Negative control: mistakenly wrapping the outer payload in UntypedVersionedMessage(v30)
        // must never round-trip back to the original snapshot info.
        let wrongly_wrapped_outer = wrap_versioned(LEADER_POLICY_PROTO_VERSION, &bytes);
        assert_ne!(
            SequencerSnapshotAdditionalInfo::from_bytes(&wrongly_wrapped_outer),
            Ok(expected)
        );

        // Wire rule 2: inner `leader_selection_policy_state` IS wrapped in `UntypedVersionedMessage(v30)`.
        let seq2_proto = raw_proto.sequencers_active_at.get("sequencer2").unwrap();
        let inner_policy_bytes = seq2_proto.leader_selection_policy_state.as_deref().unwrap();
        let unwrapped_inner = unwrap_versioned(inner_policy_bytes, 30).unwrap();
        let policy_proto = canton_proto::depth::decode::<
            admin_v30::BlacklistLeaderSelectionPolicyState,
        >(&unwrapped_inner)
        .unwrap();
        assert_eq!(policy_proto.epoch_number, 7);
        assert_eq!(policy_proto.start_block_number, 70);

        // Negative control: raw unversioned inner policy state or wrong version is rejected.
        let mut bad_proto = raw_proto.clone();
        bad_proto
            .sequencers_active_at
            .get_mut("sequencer2")
            .unwrap()
            .leader_selection_policy_state = Some(unwrapped_inner.clone());
        assert!(
            SequencerSnapshotAdditionalInfo::from_bytes(&bad_proto.encode_to_vec()).is_err(),
            "unversioned inner leader_selection_policy_state must be rejected"
        );

        let mut wrong_ver_proto = raw_proto;
        wrong_ver_proto
            .sequencers_active_at
            .get_mut("sequencer2")
            .unwrap()
            .leader_selection_policy_state = Some(wrap_versioned(31, &unwrapped_inner));
        assert!(
            SequencerSnapshotAdditionalInfo::from_bytes(&wrong_ver_proto.encode_to_vec()).is_err(),
            "wrong version inner leader_selection_policy_state must be rejected"
        );
    }

    #[test]
    fn policy_state_v30_round_trip_and_invalid_inputs() {
        let nodes = vec!["n2".to_string(), "n1".to_string(), "n1".to_string()];
        let mut blacklist = BTreeMap::new();
        blacklist.insert("n1".to_string(), Status::OnTrial(2));
        blacklist.insert(
            "n2".to_string(),
            Status::Blacklisted {
                failed_attempts_before: 3,
                epochs_left_until_new_trial: 4,
            },
        );
        let policy = PolicyState {
            epoch_number: 12,
            start_block: 240,
            blacklist,
            nodes: vec!["n1".to_string(), "n2".to_string()],
            epoch_length: 20,
            config: BlacklistConfig::default(),
        };

        let encoded = encode_policy_state_v30(&policy);
        assert_eq!(encoded, encode_policy_state(&policy));
        assert_eq!(
            decode_policy_state_v30(&encoded, nodes.clone(), 20),
            Ok(policy.clone())
        );
        assert_eq!(decode_policy_state(&encoded, nodes, 20), Ok(policy));

        // Wrong version, missing wrapper data, and `Status.Empty` handling.
        let inner = unwrap_versioned(&encoded, 30).unwrap();
        assert!(RawPolicyState::decode(&wrap_versioned(29, &inner)).is_err());
        let missing_data = UntypedVersionedMessage {
            wrapper: None,
            version: 30,
        }
        .encode_to_vec();
        assert!(RawPolicyState::decode(&missing_data).is_err());

        let mut proto_with_empty =
            canton_proto::depth::decode::<admin_v30::BlacklistLeaderSelectionPolicyState>(&inner)
                .unwrap();
        proto_with_empty.blacklist.insert(
            "empty-entry".to_string(),
            admin_v30::blacklist_leader_selection_policy_state::BlacklistStatus { status: None },
        );
        let reencoded = wrap_versioned(30, &proto_with_empty.encode_to_vec());
        let decoded = RawPolicyState::decode(&reencoded).unwrap();
        assert!(!decoded.blacklist.contains_key("empty-entry"));
        assert_eq!(decoded.blacklist.len(), 2);
    }

    #[test]
    fn snapshot_timestamp_bounds_reject_out_of_range_values() {
        let boundary = SequencerSnapshotAdditionalInfo {
            node_active_at: BTreeMap::from([(
                "seq1".to_string(),
                NodeActiveAt {
                    timestamp: CANTON_TIMESTAMP_MAX_MICROS,
                    start_epoch_number: Some(0),
                    first_block_number_in_start_epoch: Some(0),
                    start_epoch_topology_query_timestamp: Some(CANTON_TIMESTAMP_MIN_MICROS),
                    start_epoch_could_alter_ordering_topology: Some(false),
                    previous_bft_time: Some(CANTON_TIMESTAMP_MAX_MICROS),
                    previous_epoch_topology_query_timestamp: Some(CANTON_TIMESTAMP_MIN_MICROS),
                    leader_selection_policy_state: None,
                },
            )]),
        };
        assert_eq!(
            SequencerSnapshotAdditionalInfo::from_bytes(&boundary.to_bytes()),
            Ok(boundary.clone())
        );

        for out_of_bounds in [
            CANTON_TIMESTAMP_MIN_MICROS - 1,
            CANTON_TIMESTAMP_MAX_MICROS + 1,
            i64::MIN,
            i64::MAX,
        ] {
            let mut bad_ts = boundary.clone();
            bad_ts.node_active_at.get_mut("seq1").unwrap().timestamp = out_of_bounds;
            assert!(SequencerSnapshotAdditionalInfo::from_bytes(&bad_ts.to_bytes()).is_err());

            let mut bad_query = boundary.clone();
            bad_query
                .node_active_at
                .get_mut("seq1")
                .unwrap()
                .start_epoch_topology_query_timestamp = Some(out_of_bounds);
            assert!(SequencerSnapshotAdditionalInfo::from_bytes(&bad_query.to_bytes()).is_err());

            let mut bad_prev_bft = boundary.clone();
            bad_prev_bft
                .node_active_at
                .get_mut("seq1")
                .unwrap()
                .previous_bft_time = Some(out_of_bounds);
            assert!(SequencerSnapshotAdditionalInfo::from_bytes(&bad_prev_bft.to_bytes()).is_err());

            let mut bad_prev_query = boundary.clone();
            bad_prev_query
                .node_active_at
                .get_mut("seq1")
                .unwrap()
                .previous_epoch_topology_query_timestamp = Some(out_of_bounds);
            assert!(
                SequencerSnapshotAdditionalInfo::from_bytes(&bad_prev_query.to_bytes()).is_err()
            );
        }
    }

    #[test]
    fn detect_bootstrap_covers_regular_startup_onboarding_and_all_errors() {
        let my_id = "self";
        let other_id = "other";
        let two_nodes = vec![my_id.to_string(), other_id.to_string()];
        let one_node = vec![my_id.to_string()];
        let genesis_only = vec![other_id.to_string()];

        let raw_policy = RawPolicyState {
            epoch_number: 1500,
            start_block: 15000,
            blacklist: BTreeMap::from([("other".to_string(), Status::OnTrial(1))]),
        };
        let full_snapshot = SequencerSnapshotAdditionalInfo {
            node_active_at: BTreeMap::from([(
                my_id.to_string(),
                NodeActiveAt {
                    timestamp: 42,
                    start_epoch_number: Some(1500),
                    first_block_number_in_start_epoch: Some(15000),
                    start_epoch_topology_query_timestamp: Some(100),
                    start_epoch_could_alter_ordering_topology: Some(true),
                    previous_bft_time: Some(90),
                    previous_epoch_topology_query_timestamp: Some(50),
                    leader_selection_policy_state: Some(raw_policy.clone()),
                },
            )]),
        };

        // RegularStartup cases: no snapshot, single node, non-bootstrap completed epoch, empty topology.
        assert_eq!(
            detect_bootstrap(my_id, &two_nodes, 10, BOOTSTRAP_EPOCH_NUMBER, None),
            Ok(BootstrapKind::RegularStartup)
        );
        assert_eq!(
            detect_bootstrap(
                my_id,
                &one_node,
                10,
                BOOTSTRAP_EPOCH_NUMBER,
                Some(&full_snapshot)
            ),
            Ok(BootstrapKind::RegularStartup)
        );
        assert_eq!(
            detect_bootstrap(my_id, &two_nodes, 10, 7, Some(&full_snapshot)),
            Ok(BootstrapKind::RegularStartup)
        );
        assert_eq!(
            detect_bootstrap(my_id, &[], 10, BOOTSTRAP_EPOCH_NUMBER, Some(&full_snapshot)),
            Ok(BootstrapKind::RegularStartup)
        );

        // Valid Onboarding (including onboarding onto a 1-node genesis topology that excludes `my_id`).
        let expected_onboarding = BootstrapKind::Onboarding {
            start_epoch: 1500,
            first_block: 15000,
            start_epoch_length: 10,
            start_epoch_topology_query_timestamp: 100,
            previous_bft_time: Some(90),
            previous_epoch_topology_query_timestamp: Some(50),
            start_epoch_could_alter_ordering_topology: true,
            leader_selection_policy_state: Some(raw_policy.clone()),
        };
        assert_eq!(
            detect_bootstrap(
                my_id,
                &two_nodes,
                10,
                BOOTSTRAP_EPOCH_NUMBER,
                Some(&full_snapshot)
            ),
            Ok(expected_onboarding.clone())
        );
        assert_eq!(
            detect_bootstrap(
                my_id,
                &genesis_only,
                10,
                BOOTSTRAP_EPOCH_NUMBER,
                Some(&full_snapshot)
            ),
            Ok(expected_onboarding)
        );

        // Missing `my_id` in snapshot.
        let empty_snapshot = SequencerSnapshotAdditionalInfo::default();
        let err = detect_bootstrap(
            my_id,
            &two_nodes,
            10,
            BOOTSTRAP_EPOCH_NUMBER,
            Some(&empty_snapshot),
        )
        .unwrap_err();
        assert!(err.contains("New node self not found"), "{err}");

        // Missing required onboarding fields.
        let mut missing_epoch = full_snapshot.clone();
        missing_epoch
            .node_active_at
            .get_mut(my_id)
            .unwrap()
            .start_epoch_number = None;
        assert_eq!(
            detect_bootstrap(
                my_id,
                &two_nodes,
                10,
                BOOTSTRAP_EPOCH_NUMBER,
                Some(&missing_epoch)
            )
            .unwrap_err(),
            "No starting epoch number found for new node onboarding"
        );

        let mut missing_block = full_snapshot.clone();
        missing_block
            .node_active_at
            .get_mut(my_id)
            .unwrap()
            .first_block_number_in_start_epoch = None;
        assert_eq!(
            detect_bootstrap(
                my_id,
                &two_nodes,
                10,
                BOOTSTRAP_EPOCH_NUMBER,
                Some(&missing_block)
            )
            .unwrap_err(),
            "No starting epoch's first block number found for new node onboarding"
        );

        let mut missing_query_ts = full_snapshot.clone();
        missing_query_ts
            .node_active_at
            .get_mut(my_id)
            .unwrap()
            .start_epoch_topology_query_timestamp = None;
        assert_eq!(
            detect_bootstrap(
                my_id,
                &two_nodes,
                10,
                BOOTSTRAP_EPOCH_NUMBER,
                Some(&missing_query_ts)
            )
            .unwrap_err(),
            "No starting epoch's topology query timestamp found for new node onboarding"
        );

        // BlacklistLeaderSelectionInitializer requirement (`validate_onboarding_policy`).
        assert_eq!(
            validate_onboarding_policy(my_id, &full_snapshot),
            Ok(&raw_policy)
        );
        let hydrated = onboarding_policy_state(
            my_id,
            &full_snapshot,
            &two_nodes,
            10,
            BlacklistConfig::default(),
        )
        .unwrap();
        assert_eq!(hydrated.epoch_number, 1500);
        assert_eq!(hydrated.start_block, 15000);
        assert_eq!(hydrated.nodes, vec!["other", "self"]);

        assert!(validate_onboarding_policy(my_id, &empty_snapshot).is_err());
        let mut missing_policy = full_snapshot;
        missing_policy
            .node_active_at
            .get_mut(my_id)
            .unwrap()
            .leader_selection_policy_state = None;
        assert_eq!(
            validate_onboarding_policy(my_id, &missing_policy).unwrap_err(),
            "Leader selection policy state is required when onboarding but it's empty"
        );
    }

    proptest! {
        #[test]
        fn proptest_raw_policy_state_round_trip_and_determinism(
            raw in raw_policy_state_strategy(),
            nodes in prop::collection::vec("[a-z0-9]{1,8}", 1..6),
            epoch_length in 1i64..=1000,
        ) {
            let bytes_a = raw.encode();
            let bytes_b = raw.encode();
            prop_assert_eq!(&bytes_a, &bytes_b);
            prop_assert_eq!(RawPolicyState::decode(&bytes_a), Ok(raw.clone()));

            let policy = raw.to_policy_state(&nodes, epoch_length, BlacklistConfig::default());
            let policy_bytes = encode_policy_state_v30(&policy);
            prop_assert_eq!(&policy_bytes, &bytes_a);
            prop_assert_eq!(
                decode_policy_state_v30(&policy_bytes, nodes, epoch_length),
                Ok(policy)
            );
        }

        #[test]
        fn proptest_snapshot_additional_info_round_trip_and_determinism(
            info in snapshot_additional_info_strategy(),
        ) {
            let bytes_a = info.to_bytes();
            let bytes_b = info.to_bytes();
            prop_assert_eq!(&bytes_a, &bytes_b);
            prop_assert_eq!(SequencerSnapshotAdditionalInfo::from_bytes(&bytes_a), Ok(info));
        }

        #[test]
        fn proptest_wrong_version_and_corrupted_bytes_rejected(
            raw in raw_policy_state_strategy(),
            info in snapshot_additional_info_strategy(),
            bad_version in any::<i32>().prop_filter("must differ from v30", |v| *v != LEADER_POLICY_PROTO_VERSION),
            garbage in prop::collection::vec(any::<u8>(), 1..64),
        ) {
            let valid_wrapped = raw.encode();
            prop_assert!(RawPolicyState::decode(&valid_wrapped[..valid_wrapped.len() - 1]).is_err());

            let inner = unwrap_versioned(&valid_wrapped, LEADER_POLICY_PROTO_VERSION).unwrap();
            let wrong_version_bytes = UntypedVersionedMessage {
                wrapper: Some(Wrapper::Data(inner)),
                version: bad_version,
            }
            .encode_to_vec();
            prop_assert!(RawPolicyState::decode(&wrong_version_bytes).is_err());

            let snapshot_bytes = info.to_bytes();
            if !snapshot_bytes.is_empty() {
                prop_assert!(
                    SequencerSnapshotAdditionalInfo::from_bytes(
                        &snapshot_bytes[..snapshot_bytes.len() - 1]
                    )
                    .is_err()
                );
            }

            // Arbitrary bytes must never panic; if randomly a valid message decodes, re-encoding
            // round-trips cleanly.
            if let Ok(decoded) = RawPolicyState::decode(&garbage) {
                let reencoded = decoded.encode();
                prop_assert_eq!(RawPolicyState::decode(&reencoded), Ok(decoded));
            }
            if let Ok(decoded_info) = SequencerSnapshotAdditionalInfo::from_bytes(&garbage) {
                let reencoded = decoded_info.to_bytes();
                prop_assert_eq!(
                    SequencerSnapshotAdditionalInfo::from_bytes(&reencoded),
                    Ok(decoded_info)
                );
            }
        }
    }
}
