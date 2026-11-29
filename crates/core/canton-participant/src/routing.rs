//! Whether this participant may submit for the parties of a command on its synchronizer, checked before a request is built or sent.
//!
//! [CANTON-NOTE: SEMANTICS] Port of `AdmissibleSynchronizersComputation.ensureSynchronizerSuitability` for the one synchronizer a node is
//! connected to. A synchronizer is suitable when every submitter is hosted by the local participant with **submission** permission and a
//! hosting threshold of 1; otherwise routing refuses the command with `NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT`, or with
//! `DECENTRALIZED_PARTY_CANNOT_SUBMIT` when the threshold is the only reason. The receiving side checks the same hosting
//! ([`crate::view_validation::check_authorization`], `TopologySnapshot.canNotSubmit`).

use crate::topology_state::Tracker;
use crate::view_validation::HostsOf;
use std::collections::{BTreeMap, BTreeSet};

/// `ParticipantPermission.PARTICIPANT_PERMISSION_SUBMISSION` (topology.proto).
pub const SUBMISSION: i32 = 1;
/// `ParticipantPermission.PARTICIPANT_PERMISSION_CONFIRMATION` (topology.proto).
pub const CONFIRMATION: i32 = 2;
/// `ParticipantPermission.PARTICIPANT_PERMISSION_OBSERVATION` (topology.proto).
pub const OBSERVATION: i32 = 3;

/// The prefix of a refusal by routing: `refused by routing: <gRPC code>:<CODE>(<category>,0): <cause>`, the shape of
/// [`crate::node::REJECTION_NOTE`]'s status so the API layer reads both the same way.
pub const ROUTING_REFUSAL: &str = "refused by routing: ";

/// Refuses `act_as` unless every party is hosted by `me` (a participant uid) with submission permission and a threshold of 1.
pub fn check_submitters(act_as: &[String], me: &str, hosts_of: &HostsOf<'_>) -> Result<(), String> {
    let submitters: BTreeSet<&str> = act_as.iter().map(String::as_str).collect();
    let mut unknown = Vec::new();
    let mut without_permission = Vec::new();
    let mut decentralized = Vec::new();
    for party in &submitters {
        let hosting = hosts_of(party);
        let mine = hosting.as_ref().and_then(|(_, hosts)| {
            hosts
                .iter()
                .find(|(uid, _)| uid == me)
                .map(|(_, permission)| *permission)
        });
        match (hosting.as_ref(), mine) {
            (_, None) => unknown.push(*party),
            (Some((threshold, hosts)), Some(_))
                if *threshold > 1 && hosts.iter().any(|(_, p)| *p == SUBMISSION) =>
            {
                decentralized.push(*party)
            }
            (_, Some(permission)) if permission != SUBMISSION => without_permission.push(*party),
            _ => {}
        }
    }
    if unknown.is_empty() && without_permission.is_empty() {
        if decentralized.is_empty() {
            return Ok(());
        }
        return Err(format!(
            "{ROUTING_REFUSAL}9:DECENTRALIZED_PARTY_CANNOT_SUBMIT(9,0): Submission is not supported for parties that are hosted with \
             Submission permission and have a confirmation threshold greater than 1: {}.",
            decentralized.join(", ")
        ));
    }
    let cause = if submitters.len() == 1 {
        "This participant cannot submit as the given submitter on any connected synchronizer"
    } else {
        "Not connected to a synchronizer on which this participant can submit for all submitters"
    };
    Err(format!(
        "{ROUTING_REFUSAL}5:NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT(11,0): {cause}"
    ))
}

/// Maps a Canton `ParticipantPermission` proto integer to its canonical diagnostic string.
pub fn permission_label(permission: i32) -> &'static str {
    match permission {
        SUBMISSION => "SUBMISSION",
        CONFIRMATION => "CONFIRMATION",
        OBSERVATION => "OBSERVATION",
        _ => "UNSPECIFIED",
    }
}

/// Strips any leading `PAR::` prefix so participant UIDs compare identically regardless of member vs UID form.
pub fn strip_participant_prefix(participant: &str) -> &str {
    participant.strip_prefix("PAR::").unwrap_or(participant)
}

/// Normalizes a participant identifier into the `PAR::<uid>` member representation without double-prefixing.
pub fn format_participant_member(participant: &str) -> String {
    let uid = strip_participant_prefix(participant);
    if uid.is_empty() {
        String::new()
    } else {
        format!("PAR::{uid}")
    }
}

/// Per-party routing classification for `S-DIAG-004` diagnostics.
///
/// [CANTON-NOTE: INVARIANT] Kept strictly separate from [`check_submitters`] wire error strings
/// (`INV-1`) so official Canton 3.7.2 Ledger API error responses remain byte-for-byte unchanged.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RoutingFailureReason {
    OkLocalSubmission,
    OkExternalSubmission,
    UnknownParty,
    HostedOnOtherParticipant,
    InsufficientPermission,
    #[serde(rename = "DECENTRALIZED_THRESHOLD_GT_1")]
    DecentralizedThresholdGt1,
    PendingTopologyConvergence,
    NoCommonSynchronizerIntersection,
}

/// A participant hosting a party together with its effective permission label.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostedParticipant {
    pub participant_id: String,
    pub permission: String,
}

/// Structured diagnosis of one failing submitter (or non-routable `readAs`/`informee` party).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FailingSubmitter {
    pub party: String,
    pub reason: RoutingFailureReason,
    pub local_permission: Option<String>,
    pub threshold: Option<u32>,
    pub hosted_by: Vec<HostedParticipant>,
    pub synchronizer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_serial: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub admissible_synchronizers: Vec<String>,
}

/// Structured, deterministic multi-party routing diagnosis (`S-DIAG-004`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingDiagnosis {
    pub routable: bool,
    pub official_error_code: Option<String>,
    pub official_grpc_code: Option<i32>,
    pub official_error_category: Option<u64>,
    pub local_participant_id: String,
    pub connected_synchronizers: Vec<String>,
    pub common_admissible_synchronizers: Vec<String>,
    pub valid_submitters: Vec<String>,
    pub failing_submitters: Vec<FailingSubmitter>,
    pub remediation_hints: Vec<String>,
}

/// Read-only snapshot of party hosting and unconverged proposals on one connected synchronizer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SynchronizerRoutingView {
    pub synchronizer_id: String,
    /// Party -> `(threshold, Vec<(participant_uid_or_member, permission)>)`.
    pub hosting: BTreeMap<String, (u32, Vec<(String, i32)>)>,
    /// Party -> highest pending `PartyToParticipant` proposal serial (`Outcome::Waiting`).
    pub pending_serials: BTreeMap<String, u32>,
    /// Parties authorized for external submission (external signing keys present in topology).
    pub external_parties: BTreeSet<String>,
}

impl SynchronizerRoutingView {
    /// Builds a read-only routing view from an active topology [`Tracker`].
    pub fn from_tracker(synchronizer_id: impl Into<String>, tracker: &Tracker) -> Self {
        let hosting = tracker
            .all_party_hosting_snapshots()
            .into_iter()
            .map(|(party, snap)| (party, (snap.threshold, snap.hosts)))
            .collect();
        let pending_serials = tracker
            .all_pending_party_proposals()
            .into_iter()
            .filter_map(|(party, proposals)| {
                proposals
                    .into_iter()
                    .map(|p| p.serial)
                    .max()
                    .map(|s| (party, s))
            })
            .collect();
        Self {
            synchronizer_id: synchronizer_id.into(),
            hosting,
            pending_serials,
            external_parties: BTreeSet::new(),
        }
    }
}

/// Single-synchronizer routing diagnosis mirroring [`check_submitters`] without changing wire errors.
pub fn diagnose_submitters(
    act_as: &[String],
    me: &str,
    synchronizer_id: &str,
    hosts_of: &HostsOf<'_>,
) -> RoutingDiagnosis {
    diagnose_submitters_with_pending(act_as, me, synchronizer_id, hosts_of, &|_| None)
}

/// Single-synchronizer routing diagnosis that also inspects unconverged `PartyToParticipant` proposals.
pub fn diagnose_submitters_with_pending(
    act_as: &[String],
    me: &str,
    synchronizer_id: &str,
    hosts_of: &HostsOf<'_>,
    pending_serial_of: &dyn Fn(&str) -> Option<u32>,
) -> RoutingDiagnosis {
    let mut view = SynchronizerRoutingView {
        synchronizer_id: synchronizer_id.to_string(),
        hosting: BTreeMap::new(),
        pending_serials: BTreeMap::new(),
        external_parties: BTreeSet::new(),
    };
    for party in act_as {
        if let Some(hosting) = hosts_of(party) {
            view.hosting.insert(party.clone(), hosting);
        }
        if let Some(serial) = pending_serial_of(party) {
            view.pending_serials.insert(party.clone(), serial);
        }
    }
    diagnose_submitters_multi_sync(act_as, &[], &[], None, me, &[view])
}

#[derive(Debug, Clone)]
struct PartySyncEval {
    reason: RoutingFailureReason,
    local_permission: Option<String>,
    threshold: Option<u32>,
    hosted_by: Vec<HostedParticipant>,
    synchronizer_id: String,
    pending_serial: Option<u32>,
}

fn normalized_hosts(hosts: &[(String, i32)]) -> Vec<HostedParticipant> {
    let mut dedup: BTreeMap<String, i32> = BTreeMap::new();
    for (uid, perm) in hosts {
        let member = format_participant_member(uid);
        dedup
            .entry(member)
            .and_modify(|existing| {
                // Keep strongest permission (lowest positive code: 1 SUBMISSION < 2 CONFIRMATION < 3 OBSERVATION).
                if *perm > 0 && (*existing <= 0 || *perm < *existing) {
                    *existing = *perm;
                }
            })
            .or_insert(*perm);
    }
    dedup
        .into_iter()
        .map(|(participant_id, perm)| HostedParticipant {
            participant_id,
            permission: permission_label(perm).to_string(),
        })
        .collect()
}

fn evaluate_submitter_on_sync(
    party: &str,
    me_uid: &str,
    view: &SynchronizerRoutingView,
) -> PartySyncEval {
    let pending_serial = view.pending_serials.get(party).copied();
    let hosting = view
        .hosting
        .get(party)
        .filter(|(_, hosts)| !hosts.is_empty());
    let Some((threshold, hosts)) = hosting else {
        let reason = if pending_serial.is_some() {
            RoutingFailureReason::PendingTopologyConvergence
        } else {
            RoutingFailureReason::UnknownParty
        };
        return PartySyncEval {
            reason,
            local_permission: None,
            threshold: None,
            hosted_by: Vec::new(),
            synchronizer_id: view.synchronizer_id.clone(),
            pending_serial,
        };
    };

    let mine = hosts
        .iter()
        .find(|(uid, _)| strip_participant_prefix(uid) == me_uid)
        .map(|(_, perm)| *perm);
    let hosted_by = normalized_hosts(hosts);
    let local_permission = mine.map(|p| permission_label(p).to_string());

    // [CANTON-NOTE: SEMANTICS] Preserve exact `check_submitters` classification precedence:
    // 1. Not hosted locally (unless pending proposal exists -> PendingTopologyConvergence)
    // 2. Threshold > 1 with any Submission host -> DecentralizedThresholdGt1 (or OkExternalSubmission if external keys exist)
    // 3. Hosted locally without Submission permission (unless pending proposal exists -> PendingTopologyConvergence)
    // 4. Hosted locally with Submission permission and threshold == 1 -> OkLocalSubmission
    let reason = match mine {
        None => {
            if pending_serial.is_some() {
                RoutingFailureReason::PendingTopologyConvergence
            } else {
                RoutingFailureReason::HostedOnOtherParticipant
            }
        }
        Some(perm) if *threshold > 1 && hosts.iter().any(|(_, p)| *p == SUBMISSION) => {
            if view.external_parties.contains(party) && matches!(perm, SUBMISSION | CONFIRMATION) {
                RoutingFailureReason::OkExternalSubmission
            } else {
                RoutingFailureReason::DecentralizedThresholdGt1
            }
        }
        Some(perm) if perm != SUBMISSION => {
            if view.external_parties.contains(party) && perm == CONFIRMATION {
                RoutingFailureReason::OkExternalSubmission
            } else if pending_serial.is_some() {
                RoutingFailureReason::PendingTopologyConvergence
            } else {
                RoutingFailureReason::InsufficientPermission
            }
        }
        Some(_) => RoutingFailureReason::OkLocalSubmission,
    };

    PartySyncEval {
        reason,
        local_permission,
        threshold: Some(*threshold),
        hosted_by,
        synchronizer_id: view.synchronizer_id.clone(),
        pending_serial: matches!(reason, RoutingFailureReason::PendingTopologyConvergence)
            .then_some(pending_serial)
            .flatten(),
    }
}

fn evaluate_reader_on_sync(
    party: &str,
    me_uid: &str,
    view: &SynchronizerRoutingView,
) -> PartySyncEval {
    let pending_serial = view.pending_serials.get(party).copied();
    let hosting = view
        .hosting
        .get(party)
        .filter(|(_, hosts)| !hosts.is_empty());
    let Some((threshold, hosts)) = hosting else {
        let reason = if pending_serial.is_some() {
            RoutingFailureReason::PendingTopologyConvergence
        } else {
            RoutingFailureReason::UnknownParty
        };
        return PartySyncEval {
            reason,
            local_permission: None,
            threshold: None,
            hosted_by: Vec::new(),
            synchronizer_id: view.synchronizer_id.clone(),
            pending_serial,
        };
    };
    let mine = hosts
        .iter()
        .find(|(uid, _)| strip_participant_prefix(uid) == me_uid)
        .map(|(_, perm)| *perm);
    let hosted_by = normalized_hosts(hosts);
    let local_permission = mine.map(|p| permission_label(p).to_string());
    let reason = match mine {
        Some(SUBMISSION | CONFIRMATION | OBSERVATION) => RoutingFailureReason::OkLocalSubmission,
        Some(_) => RoutingFailureReason::InsufficientPermission,
        None if pending_serial.is_some() => RoutingFailureReason::PendingTopologyConvergence,
        None => RoutingFailureReason::HostedOnOtherParticipant,
    };
    PartySyncEval {
        reason,
        local_permission,
        threshold: Some(*threshold),
        hosted_by,
        synchronizer_id: view.synchronizer_id.clone(),
        pending_serial: matches!(reason, RoutingFailureReason::PendingTopologyConvergence)
            .then_some(pending_serial)
            .flatten(),
    }
}

fn evaluate_informee_on_sync(
    party: &str,
    me_uid: &str,
    view: &SynchronizerRoutingView,
) -> PartySyncEval {
    let pending_serial = view.pending_serials.get(party).copied();
    let hosting = view
        .hosting
        .get(party)
        .filter(|(_, hosts)| !hosts.is_empty());
    let Some((threshold, hosts)) = hosting else {
        let reason = if pending_serial.is_some() {
            RoutingFailureReason::PendingTopologyConvergence
        } else {
            RoutingFailureReason::UnknownParty
        };
        return PartySyncEval {
            reason,
            local_permission: None,
            threshold: None,
            hosted_by: Vec::new(),
            synchronizer_id: view.synchronizer_id.clone(),
            pending_serial,
        };
    };
    let mine = hosts
        .iter()
        .find(|(uid, _)| strip_participant_prefix(uid) == me_uid)
        .map(|(_, perm)| *perm);
    PartySyncEval {
        reason: RoutingFailureReason::OkLocalSubmission,
        local_permission: mine.map(|p| permission_label(p).to_string()),
        threshold: Some(*threshold),
        hosted_by: normalized_hosts(hosts),
        synchronizer_id: view.synchronizer_id.clone(),
        pending_serial: None,
    }
}

fn is_admissible_reason(reason: RoutingFailureReason) -> bool {
    matches!(
        reason,
        RoutingFailureReason::OkLocalSubmission | RoutingFailureReason::OkExternalSubmission
    )
}

/// Ranking to pick the most informative non-admissible failure when inspecting multiple synchronizers.
fn failure_informativeness(reason: RoutingFailureReason) -> u8 {
    match reason {
        RoutingFailureReason::DecentralizedThresholdGt1 => 5,
        RoutingFailureReason::PendingTopologyConvergence => 4,
        RoutingFailureReason::InsufficientPermission => 3,
        RoutingFailureReason::HostedOnOtherParticipant => 2,
        RoutingFailureReason::UnknownParty => 1,
        RoutingFailureReason::NoCommonSynchronizerIntersection
        | RoutingFailureReason::OkLocalSubmission
        | RoutingFailureReason::OkExternalSubmission => 0,
    }
}

fn sync_matches(connected_id: &str, prescribed: &str) -> bool {
    connected_id == prescribed
        || crate::multi_node::logical(connected_id) == crate::multi_node::logical(prescribed)
}

/// Multi-synchronizer routing diagnosis across all connected synchronizer views (`S-DIAG-004`).
///
/// Computes `common_admissible_synchronizers` as the exact intersection of admissible synchronizers
/// across `act_as`, optional `read_as`, and optional `informees` (filtered by `prescribed_synchronizer_id`
/// if provided), cleanly separating `valid_submitters` from `failing_submitters` with official Canton
/// error metadata and deterministic remediation hints.
pub fn diagnose_submitters_multi_sync(
    act_as: &[String],
    read_as: &[String],
    informees: &[String],
    prescribed_synchronizer_id: Option<&str>,
    me: &str,
    views: &[SynchronizerRoutingView],
) -> RoutingDiagnosis {
    let me_uid = strip_participant_prefix(me);
    let local_participant_id = format_participant_member(me_uid);

    // Deterministically order connected synchronizers by synchronizer_id.
    let mut ordered_views: BTreeMap<String, &SynchronizerRoutingView> = BTreeMap::new();
    for view in views {
        ordered_views.insert(view.synchronizer_id.clone(), view);
    }
    let connected_synchronizers: Vec<String> = ordered_views.keys().cloned().collect();

    let prescribed_clean = prescribed_synchronizer_id
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let candidate_views: Vec<&SynchronizerRoutingView> = match prescribed_clean {
        Some(target) => ordered_views
            .values()
            .copied()
            .filter(|v| sync_matches(&v.synchronizer_id, target))
            .collect(),
        None => ordered_views.values().copied().collect(),
    };

    let submitters: BTreeSet<&str> = act_as
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect();
    let extra_readers: BTreeSet<&str> = read_as
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty() && !submitters.contains(*s))
        .collect();
    let extra_informees: BTreeSet<&str> = informees
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty() && !submitters.contains(*s) && !extra_readers.contains(*s))
        .collect();

    // Evaluate every submitter, reader, and informee on every candidate synchronizer.
    let mut submitter_evals: BTreeMap<&str, Vec<PartySyncEval>> = BTreeMap::new();
    for &party in &submitters {
        let evals = candidate_views
            .iter()
            .map(|v| evaluate_submitter_on_sync(party, me_uid, v))
            .collect();
        submitter_evals.insert(party, evals);
    }

    let mut reader_evals: BTreeMap<&str, Vec<PartySyncEval>> = BTreeMap::new();
    for &party in &extra_readers {
        let evals = candidate_views
            .iter()
            .map(|v| evaluate_reader_on_sync(party, me_uid, v))
            .collect();
        reader_evals.insert(party, evals);
    }

    let mut informee_evals: BTreeMap<&str, Vec<PartySyncEval>> = BTreeMap::new();
    for &party in &extra_informees {
        let evals = candidate_views
            .iter()
            .map(|v| evaluate_informee_on_sync(party, me_uid, v))
            .collect();
        informee_evals.insert(party, evals);
    }

    let mut common_admissible_synchronizers = Vec::new();
    for (idx, view) in candidate_views.iter().enumerate() {
        let submitters_ok = submitter_evals.values().all(|evals| {
            evals
                .get(idx)
                .is_some_and(|e| is_admissible_reason(e.reason))
        });
        let readers_ok = reader_evals.values().all(|evals| {
            evals
                .get(idx)
                .is_some_and(|e| is_admissible_reason(e.reason))
        });
        let informees_ok = informee_evals.values().all(|evals| {
            evals
                .get(idx)
                .is_some_and(|e| is_admissible_reason(e.reason))
        });
        if submitters_ok && readers_ok && informees_ok {
            common_admissible_synchronizers.push(view.synchronizer_id.clone());
        }
    }

    if submitters.is_empty() && extra_readers.is_empty() && extra_informees.is_empty() {
        return RoutingDiagnosis {
            routable: !common_admissible_synchronizers.is_empty() || candidate_views.is_empty(),
            official_error_code: None,
            official_grpc_code: None,
            official_error_category: None,
            local_participant_id,
            connected_synchronizers,
            common_admissible_synchronizers,
            valid_submitters: Vec::new(),
            failing_submitters: Vec::new(),
            remediation_hints: Vec::new(),
        };
    }

    if !common_admissible_synchronizers.is_empty() {
        return RoutingDiagnosis {
            routable: true,
            official_error_code: None,
            official_grpc_code: None,
            official_error_category: None,
            local_participant_id,
            connected_synchronizers,
            common_admissible_synchronizers,
            valid_submitters: submitters.into_iter().map(String::from).collect(),
            failing_submitters: Vec::new(),
            remediation_hints: Vec::new(),
        };
    }

    // Not routable: check if every individual party is admissible on at least one candidate sync
    // (pure multi-synchronizer intersection failure, DG4-03) vs at least one party failing everywhere.
    let admissible_syncs_of = |evals: &[PartySyncEval]| -> Vec<String> {
        evals
            .iter()
            .filter(|e| is_admissible_reason(e.reason))
            .map(|e| e.synchronizer_id.clone())
            .collect()
    };

    let all_individually_admissible = !candidate_views.is_empty()
        && submitter_evals
            .values()
            .chain(reader_evals.values())
            .chain(informee_evals.values())
            .all(|evals| evals.iter().any(|e| is_admissible_reason(e.reason)));

    let mut valid_submitters = Vec::new();
    let mut failing_submitters = Vec::new();

    if all_individually_admissible {
        // Every party is valid on >=1 candidate synchronizer, yet their common intersection is empty.
        for (&party, evals) in &submitter_evals {
            let admissible = admissible_syncs_of(evals);
            if admissible.len() == candidate_views.len() {
                valid_submitters.push(party.to_string());
            } else {
                let rep = evals
                    .iter()
                    .find(|e| is_admissible_reason(e.reason))
                    .or_else(|| evals.first());
                failing_submitters.push(FailingSubmitter {
                    party: party.to_string(),
                    reason: RoutingFailureReason::NoCommonSynchronizerIntersection,
                    local_permission: rep.and_then(|e| e.local_permission.clone()),
                    threshold: rep.and_then(|e| e.threshold),
                    hosted_by: rep.map(|e| e.hosted_by.clone()).unwrap_or_default(),
                    synchronizer_id: admissible.first().cloned(),
                    pending_serial: None,
                    admissible_synchronizers: admissible,
                });
            }
        }
        for (&party, evals) in reader_evals.iter().chain(informee_evals.iter()) {
            let admissible = admissible_syncs_of(evals);
            if admissible.len() < candidate_views.len() {
                let rep = evals
                    .iter()
                    .find(|e| is_admissible_reason(e.reason))
                    .or_else(|| evals.first());
                failing_submitters.push(FailingSubmitter {
                    party: party.to_string(),
                    reason: RoutingFailureReason::NoCommonSynchronizerIntersection,
                    local_permission: rep.and_then(|e| e.local_permission.clone()),
                    threshold: rep.and_then(|e| e.threshold),
                    hosted_by: rep.map(|e| e.hosted_by.clone()).unwrap_or_default(),
                    synchronizer_id: admissible.first().cloned(),
                    pending_serial: None,
                    admissible_synchronizers: admissible,
                });
            }
        }
    } else {
        let best_failure = |party: &str, evals: &[PartySyncEval]| -> FailingSubmitter {
            if let Some(best) = evals
                .iter()
                .filter(|e| !is_admissible_reason(e.reason))
                .max_by_key(|e| failure_informativeness(e.reason))
            {
                FailingSubmitter {
                    party: party.to_string(),
                    reason: best.reason,
                    local_permission: best.local_permission.clone(),
                    threshold: best.threshold,
                    hosted_by: best.hosted_by.clone(),
                    synchronizer_id: Some(best.synchronizer_id.clone()),
                    pending_serial: best.pending_serial,
                    admissible_synchronizers: Vec::new(),
                }
            } else {
                FailingSubmitter {
                    party: party.to_string(),
                    reason: RoutingFailureReason::UnknownParty,
                    local_permission: None,
                    threshold: None,
                    hosted_by: Vec::new(),
                    synchronizer_id: prescribed_clean.map(String::from),
                    pending_serial: None,
                    admissible_synchronizers: Vec::new(),
                }
            }
        };

        for (&party, evals) in &submitter_evals {
            if evals.iter().any(|e| is_admissible_reason(e.reason)) {
                valid_submitters.push(party.to_string());
            } else {
                failing_submitters.push(best_failure(party, evals));
            }
        }
        for (&party, evals) in reader_evals.iter().chain(informee_evals.iter()) {
            if !evals.iter().any(|e| is_admissible_reason(e.reason)) {
                failing_submitters.push(best_failure(party, evals));
            }
        }
    }

    // Official error metadata: DECENTRALIZED_PARTY_CANNOT_SUBMIT iff on at least one candidate
    // synchronizer every failing submitter failed strictly due to threshold > 1 (matching
    // `check_submitters` precedence) and all readers/informees are valid on that synchronizer.
    let decentralized_only = !candidate_views.is_empty()
        && candidate_views.iter().enumerate().any(|(idx, _)| {
            let mut saw_decentralized = false;
            let submitters_decentralized_or_ok = submitter_evals.values().all(|evals| {
                evals.get(idx).is_some_and(|e| match e.reason {
                    RoutingFailureReason::DecentralizedThresholdGt1 => {
                        saw_decentralized = true;
                        true
                    }
                    r if is_admissible_reason(r) => true,
                    _ => false,
                })
            });
            let others_ok = reader_evals
                .values()
                .chain(informee_evals.values())
                .all(|evals| {
                    evals
                        .get(idx)
                        .is_some_and(|e| is_admissible_reason(e.reason))
                });
            saw_decentralized && submitters_decentralized_or_ok && others_ok
        });

    let (official_error_code, official_grpc_code, official_error_category) = if decentralized_only {
        (
            Some("DECENTRALIZED_PARTY_CANNOT_SUBMIT".to_string()),
            Some(9),
            Some(9),
        )
    } else {
        (
            Some("NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT".to_string()),
            Some(5),
            Some(11),
        )
    };

    let remediation_hints = build_remediation_hints(
        &failing_submitters,
        prescribed_clean,
        candidate_views.is_empty(),
        submitters.len(),
    );

    RoutingDiagnosis {
        routable: false,
        official_error_code,
        official_grpc_code,
        official_error_category,
        local_participant_id,
        connected_synchronizers,
        common_admissible_synchronizers,
        valid_submitters,
        failing_submitters,
        remediation_hints,
    }
}

fn build_remediation_hints(
    failing: &[FailingSubmitter],
    prescribed: Option<&str>,
    no_candidate_syncs: bool,
    submitter_count: usize,
) -> Vec<String> {
    let mut hints = Vec::new();
    let reasons: BTreeSet<RoutingFailureReason> = failing.iter().map(|f| f.reason).collect();

    if let Some(target) = prescribed.filter(|_| no_candidate_syncs) {
        hints.push(format!(
            "Prescribed synchronizer '{target}' is not among the participant's connected synchronizers; connect to it or omit prescribedSynchronizerId."
        ));
    } else if no_candidate_syncs {
        hints.push(
            "Connect the participant to at least one synchronizer before submitting commands."
                .to_string(),
        );
    }

    if reasons.contains(&RoutingFailureReason::HostedOnOtherParticipant)
        || reasons.contains(&RoutingFailureReason::InsufficientPermission)
    {
        hints.push(
            "Submit from a participant with SUBMISSION permission for all actAs parties, use Interactive Submission for external/multi-hosted parties, or demote non-authorizing signatories to observers."
                .to_string(),
        );
    }
    if reasons.contains(&RoutingFailureReason::DecentralizedThresholdGt1) {
        hints.push(
            "Decentralized parties (threshold > 1) cannot submit via local submission; use Interactive Submission (prepare/execute) with external signatures."
                .to_string(),
        );
    }
    if reasons.contains(&RoutingFailureReason::PendingTopologyConvergence) {
        hints.push(
            "Wait for pending PartyToParticipant topology proposals to collect required co-signatures and converge across all participants before submitting."
                .to_string(),
        );
    }
    if reasons.contains(&RoutingFailureReason::UnknownParty) {
        hints.push(
            "Allocate or onboard unknown actAs parties on a connected synchronizer before submitting."
                .to_string(),
        );
    }
    if reasons.contains(&RoutingFailureReason::NoCommonSynchronizerIntersection) {
        hints.push(
            "Host all actAs (and informee) parties on at least one common connected synchronizer so a single synchronizer can route the submission."
                .to_string(),
        );
    }
    if submitter_count > 1 && hints.is_empty() {
        hints.push(
            "Verify every actAs party is hosted with SUBMISSION permission (threshold 1) on a common synchronizer, or demote non-authorizing signatories to observers."
                .to_string(),
        );
    }
    hints
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(party: &str) -> Option<(u32, Vec<(String, i32)>)> {
        match party {
            "own" => Some((1, vec![("me".into(), SUBMISSION)])),
            "confirming" => Some((
                1,
                vec![("me".into(), CONFIRMATION), ("other".into(), SUBMISSION)],
            )),
            "elsewhere" => Some((1, vec![("other".into(), SUBMISSION)])),
            "decentralized" => Some((
                2,
                vec![("me".into(), SUBMISSION), ("other".into(), CONFIRMATION)],
            )),
            _ => None,
        }
    }

    fn check(parties: &[&str]) -> Result<(), String> {
        let act_as: Vec<String> = parties.iter().map(|p| p.to_string()).collect();
        check_submitters(&act_as, "me", &table)
    }

    #[test]
    fn a_party_hosted_here_with_submission_permission_may_submit() {
        assert_eq!(check(&["own"]), Ok(()));
    }

    #[test]
    fn a_party_hosted_elsewhere_or_unknown_is_refused() {
        for party in ["elsewhere", "nobody", "confirming"] {
            let error = check(&[party]).expect_err(party);
            assert!(
                error.starts_with(ROUTING_REFUSAL)
                    && error.contains("5:NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT(11,0): This participant cannot submit as the given submitter"),
                "{error}"
            );
        }
        let error = check(&["own", "elsewhere"]).expect_err("two submitters");
        assert!(error.ends_with("Not connected to a synchronizer on which this participant can submit for all submitters"), "{error}");
    }

    #[test]
    fn a_threshold_above_one_alone_is_a_decentralized_party() {
        let error = check(&["own", "decentralized"]).expect_err("threshold 2");
        assert!(
            error.contains("9:DECENTRALIZED_PARTY_CANNOT_SUBMIT(9,0)")
                && error.ends_with(": decentralized."),
            "{error}"
        );
        let error = check(&["decentralized", "elsewhere"]).expect_err("also unknown");
        assert!(
            error.contains("NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT"),
            "{error}"
        );
    }

    /// DG4-01 & NC-DG4-01/NC-DG4-02: separates valid `bank` from failing `beneficiary` (other participant)
    /// and `depositor` (CONFIRMATION only), while `check_submitters` wire format stays 100% invariant.
    #[test]
    fn dg4_01_multi_party_breakdown_separates_valid_from_failing_submitters() {
        let hosts = |party: &str| -> Option<(u32, Vec<(String, i32)>)> {
            match party {
                "bank::1220aaa" => Some((1, vec![("p1::1220p1".into(), SUBMISSION)])),
                "beneficiary::1220bbb" => Some((1, vec![("p2::1220p2".into(), SUBMISSION)])),
                "depositor::1220ccc" => Some((
                    1,
                    vec![
                        ("p1::1220p1".into(), CONFIRMATION),
                        ("p3::1220p3".into(), SUBMISSION),
                    ],
                )),
                _ => None,
            }
        };
        let act_as = vec![
            "bank::1220aaa".to_string(),
            "beneficiary::1220bbb".to_string(),
            "depositor::1220ccc".to_string(),
        ];

        // INV-1 / NC-DG4-01: official check_submitters string must remain byte-for-byte unchanged.
        let wire_err =
            check_submitters(&act_as, "p1::1220p1", &hosts).expect_err("must refuse routing");
        assert_eq!(
            wire_err,
            "refused by routing: 5:NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT(11,0): Not connected to a synchronizer on which this participant can submit for all submitters"
        );

        let diag = diagnose_submitters(&act_as, "PAR::p1::1220p1", "syncA::1220s1::37-0", &hosts);
        assert!(!diag.routable);
        assert_eq!(
            diag.official_error_code.as_deref(),
            Some("NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT")
        );
        assert_eq!(diag.official_grpc_code, Some(5));
        assert_eq!(diag.official_error_category, Some(11));
        assert_eq!(diag.local_participant_id, "PAR::p1::1220p1");
        assert_eq!(diag.connected_synchronizers, vec!["syncA::1220s1::37-0"]);
        assert!(diag.common_admissible_synchronizers.is_empty());
        // NC-DG4-02: valid `bank` must NEVER be misclassified as failing.
        assert_eq!(diag.valid_submitters, vec!["bank::1220aaa"]);
        assert_eq!(diag.failing_submitters.len(), 2);

        let ben = &diag.failing_submitters[0];
        assert_eq!(ben.party, "beneficiary::1220bbb");
        assert_eq!(ben.reason, RoutingFailureReason::HostedOnOtherParticipant);
        assert_eq!(ben.local_permission, None);
        assert_eq!(ben.threshold, Some(1));
        assert_eq!(
            ben.hosted_by,
            vec![HostedParticipant {
                participant_id: "PAR::p2::1220p2".to_string(),
                permission: "SUBMISSION".to_string(),
            }]
        );
        assert_eq!(ben.synchronizer_id.as_deref(), Some("syncA::1220s1::37-0"));

        let dep = &diag.failing_submitters[1];
        assert_eq!(dep.party, "depositor::1220ccc");
        assert_eq!(dep.reason, RoutingFailureReason::InsufficientPermission);
        assert_eq!(dep.local_permission.as_deref(), Some("CONFIRMATION"));
        assert_eq!(dep.threshold, Some(1));
        assert_eq!(
            dep.hosted_by,
            vec![
                HostedParticipant {
                    participant_id: "PAR::p1::1220p1".to_string(),
                    permission: "CONFIRMATION".to_string(),
                },
                HostedParticipant {
                    participant_id: "PAR::p3::1220p3".to_string(),
                    permission: "SUBMISSION".to_string(),
                },
            ]
        );
        assert!(!diag.remediation_hints.is_empty());
    }

    /// DG4-02 & NC-DG4-03: threshold > 1 party alone yields DECENTRALIZED_PARTY_CANNOT_SUBMIT and
    /// serializes reason as exact `"DECENTRALIZED_THRESHOLD_GT_1"`.
    #[test]
    fn dg4_02_decentralized_party_alone_reports_threshold_gt_1() {
        let act_as = vec!["own".to_string(), "decentralized".to_string()];
        let diag = diagnose_submitters(&act_as, "me", "syncA::1220s1::37-0", &table);
        assert!(!diag.routable);
        assert_eq!(
            diag.official_error_code.as_deref(),
            Some("DECENTRALIZED_PARTY_CANNOT_SUBMIT")
        );
        assert_eq!(diag.official_grpc_code, Some(9));
        assert_eq!(diag.official_error_category, Some(9));
        assert_eq!(diag.valid_submitters, vec!["own"]);
        assert_eq!(diag.failing_submitters.len(), 1);
        assert_eq!(
            diag.failing_submitters[0].reason,
            RoutingFailureReason::DecentralizedThresholdGt1
        );
        assert_eq!(diag.failing_submitters[0].threshold, Some(2));
        let json_val = serde_json::to_value(&diag).expect("serialize RoutingDiagnosis");
        assert_eq!(
            json_val["failingSubmitters"][0]["reason"],
            "DECENTRALIZED_THRESHOLD_GT_1"
        );
    }

    /// DG4-03: two synchronizers hosting different submitters report empty intersection and
    /// `NO_COMMON_SYNCHRONIZER_INTERSECTION` with each party's admissible synchronizers.
    #[test]
    fn dg4_03_multi_synchronizer_empty_intersection() {
        let mut sync_a = SynchronizerRoutingView {
            synchronizer_id: "syncA::1220aaa::37-0".to_string(),
            ..Default::default()
        };
        sync_a.hosting.insert(
            "alice::1220a".to_string(),
            (1, vec![("p1".into(), SUBMISSION)]),
        );
        let mut sync_b = SynchronizerRoutingView {
            synchronizer_id: "syncB::1220bbb::37-0".to_string(),
            ..Default::default()
        };
        sync_b.hosting.insert(
            "bob::1220b".to_string(),
            (1, vec![("p1".into(), SUBMISSION)]),
        );

        let diag = diagnose_submitters_multi_sync(
            &["alice::1220a".to_string(), "bob::1220b".to_string()],
            &[],
            &[],
            None,
            "p1",
            &[sync_b, sync_a],
        );
        assert!(!diag.routable);
        assert_eq!(
            diag.official_error_code.as_deref(),
            Some("NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT")
        );
        assert_eq!(
            diag.connected_synchronizers,
            vec!["syncA::1220aaa::37-0", "syncB::1220bbb::37-0"]
        );
        assert!(diag.common_admissible_synchronizers.is_empty());
        assert!(diag.valid_submitters.is_empty());
        assert_eq!(diag.failing_submitters.len(), 2);
        assert_eq!(
            diag.failing_submitters[0].reason,
            RoutingFailureReason::NoCommonSynchronizerIntersection
        );
        assert_eq!(
            diag.failing_submitters[0].admissible_synchronizers,
            vec!["syncA::1220aaa::37-0"]
        );
        assert_eq!(
            diag.failing_submitters[1].reason,
            RoutingFailureReason::NoCommonSynchronizerIntersection
        );
        assert_eq!(
            diag.failing_submitters[1].admissible_synchronizers,
            vec!["syncB::1220bbb::37-0"]
        );
    }

    /// DG4-04: an unconverged `PartyToParticipant` proposal surfaces `PENDING_TOPOLOGY_CONVERGENCE`
    /// with its `pendingSerial` instead of collapsing into `UNKNOWN_PARTY`.
    #[test]
    fn dg4_04_pending_topology_proposal_reports_pending_convergence() {
        let diag = diagnose_submitters_with_pending(
            &["own".to_string(), "joining::1220new".to_string()],
            "me",
            "syncA::1220s1::37-0",
            &table,
            &|party| (party == "joining::1220new").then_some(3),
        );
        assert!(!diag.routable);
        assert_eq!(diag.valid_submitters, vec!["own"]);
        assert_eq!(diag.failing_submitters.len(), 1);
        let f = &diag.failing_submitters[0];
        assert_eq!(f.party, "joining::1220new");
        assert_eq!(f.reason, RoutingFailureReason::PendingTopologyConvergence);
        assert_eq!(f.pending_serial, Some(3));
        assert_eq!(
            serde_json::to_value(f).expect("serialize")["pendingSerial"],
            3
        );
    }

    /// Positive routable case & PAR:: prefix idempotence.
    #[test]
    fn routable_submission_reports_common_synchronizer_and_normalizes_par_prefix() {
        let diag = diagnose_submitters(
            &["own".to_string()],
            "PAR::me",
            "syncA::1220s1::37-0",
            &table,
        );
        assert!(diag.routable);
        assert_eq!(diag.official_error_code, None);
        assert_eq!(diag.official_grpc_code, None);
        assert_eq!(diag.official_error_category, None);
        assert_eq!(diag.local_participant_id, "PAR::me");
        assert_eq!(
            diag.common_admissible_synchronizers,
            vec!["syncA::1220s1::37-0"]
        );
        assert_eq!(diag.valid_submitters, vec!["own"]);
        assert!(diag.failing_submitters.is_empty());
        assert!(diag.remediation_hints.is_empty());
    }
}
