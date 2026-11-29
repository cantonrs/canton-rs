//! `S-DIAG-001` traffic byte decomposition, contention hotspot detection, and stakeholder/observer
//! exposure summary for `POST /_simulate` (`"diagnose"` option).
//!
//! [CANTON-NOTE: INVARIANT] Strictly read-only (`INV-2`, `A5`):
//! - Never mutates ledger state, `obs(I)`, `ledger_end`, `completions`, `dedup_store`,
//!   `prepared_cache`, `submission_seq`, or sequencer batches.
//! - Uses `canton_algo::traffic_cost::event_cost` as the single pricing SSOT and pure `u64`/`u128`
//!   integer arithmetic (`INV-2`, `A6`, zero `f32`/`f64`).
//! - Uses `BTreeMap`/`BTreeSet` everywhere for byte-for-byte deterministic serialization (`INV-3`).

use std::collections::{BTreeMap, BTreeSet};

use lf_eval::EngineEvent;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::cost_estimation::{
    envelope_cost_bytes, marginal_participant_request_cost, DetailedPricedEnvelope,
    TrafficCostInputs,
};
use crate::diagnostics::routing::{diagnose_service_routing, RoutingDiagnoseRequest};
use crate::diagnostics::scu::diagnose_service_scu;
use crate::service::{
    ExecutionService, GenericContract, ProtocolCommitter, ProtocolRoutingView, TransactionCommit,
};
use crate::v2_commands::{value_json, Ev};

/// Default threshold for `WIDE_OBSERVER_EXPOSURE` warnings (`DG1-04`, README `S-DIAG-001`).
pub const DEFAULT_MAX_OBSERVERS: u64 = 5;

/// Formula version tag emitted under `diagnostics.traffic` when traffic control is enabled.
pub const TRAFFIC_FORMULA_VERSION: &str = "canton-3.7.2-event-cost-v1";

/// Parsed `"diagnose"` request option on `POST /_simulate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnoseOptions {
    pub traffic: bool,
    pub contention: bool,
    pub exposure: bool,
    pub scu: bool,
    pub routing: bool,
    pub max_observers: u64,
}

impl DiagnoseOptions {
    /// Default flags enabled by `"diagnose": true`.
    pub fn default_enabled() -> Self {
        Self {
            traffic: true,
            contention: true,
            exposure: true,
            scu: false,
            routing: false,
            max_observers: DEFAULT_MAX_OBSERVERS,
        }
    }
}

/// Parses optional `"diagnose"` from a `POST /_simulate` request body BEFORE interpretation starts
/// (`SM-10`, `F7`).
///
/// Accepted forms:
/// - absent / `null` / `false` -> `Ok(None)` (omit `"diagnostics"` for 100% `S-SIM-003` parity)
/// - `true` -> `Ok(Some(DiagnoseOptions::default_enabled()))`
/// - `{ "traffic"?: bool, "contention"?: bool, "exposure"?: bool, "scu"?: bool, "routing"?: bool,
///      "maxObservers"?: positive u64 }`
pub fn parse_diagnose_options(body: &Json) -> Result<Option<DiagnoseOptions>, String> {
    let Some(raw) = body.get("diagnose") else {
        return Ok(None);
    };
    match raw {
        Json::Null | Json::Bool(false) => Ok(None),
        Json::Bool(true) => Ok(Some(DiagnoseOptions::default_enabled())),
        Json::Object(map) => {
            let parse_bool = |key: &str, default: bool| -> Result<bool, String> {
                match map.get(key) {
                    None | Some(Json::Null) => Ok(default),
                    Some(Json::Bool(b)) => Ok(*b),
                    Some(_) => Err(format!(
                        "Invalid value for: body (expected boolean at 'diagnose.{key}')"
                    )),
                }
            };
            let max_observers = match map.get("maxObservers") {
                None | Some(Json::Null) => DEFAULT_MAX_OBSERVERS,
                Some(Json::Number(n)) => match n.as_u64() {
                    Some(v) if v >= 1 => v,
                    _ => {
                        return Err(
                            "Invalid value for: body (expected positive integer at 'diagnose.maxObservers')"
                                .to_string(),
                        );
                    }
                },
                Some(_) => {
                    return Err(
                        "Invalid value for: body (expected positive integer at 'diagnose.maxObservers')"
                            .to_string(),
                    );
                }
            };
            Ok(Some(DiagnoseOptions {
                traffic: parse_bool("traffic", true)?,
                contention: parse_bool("contention", true)?,
                exposure: parse_bool("exposure", true)?,
                scu: parse_bool("scu", false)?,
                routing: parse_bool("routing", false)?,
                max_observers,
            }))
        }
        _ => Err("Invalid value for: body (expected boolean or object at 'diagnose')".to_string()),
    }
}

/// Top-level `SimulationReport.diagnostics` payload (`S-DIAG-001` + `S-DIAG-002` + `S-DIAG-004`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulationDiagnostics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contention: Option<ContentionDiagnostics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposure: Option<ExposureDiagnostics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing: Option<Json>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scu: Option<Json>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic: Option<TrafficDiagnostics>,
}

/// Sequencer traffic byte decomposition (`diagnostics.traffic`, `DG1-01`, `DG1-02`, `DG1-04`, `DG1-07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficDiagnostics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_event_cost: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelopes: Option<Vec<TrafficEnvelopeBreakdown>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formula_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_confirmation_responses: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payer_breakdown: Option<PayerBreakdown>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_vs_sequenced: Option<PreparedVsSequenced>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_vs_write_scaling_factor: Option<u64>,
    pub traffic_control: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_pattern_hint: Option<String>,
}

impl TrafficDiagnostics {
    /// Honest status-only traffic diagnostics with zero fabricated numeric fields (`INV-2`, `F5`).
    pub fn status_only(status: &str) -> Self {
        Self {
            base_event_cost: None,
            envelopes: None,
            formula_version: None,
            free_confirmation_responses: None,
            payer_breakdown: None,
            prepared_vs_sequenced: None,
            read_vs_write_scaling_factor: None,
            traffic_control: status.to_string(),
            workflow_pattern_hint: None,
        }
    }
}

/// Per-envelope breakdown priced by `canton_algo::traffic_cost::event_cost` (`INV-2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficEnvelopeBreakdown {
    pub cost_bytes: u64,
    pub kind: String,
    pub plain_bytes: u64,
    pub recipients: u64,
}

/// Participant-role traffic payer attribution (`DG1-01`, `DG1-04`, `NC-DG1-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PayerBreakdown {
    pub confirming_participants: Vec<ConfirmingParticipantCost>,
    pub observer_only_participants: Vec<ObserverOnlyParticipantCost>,
    pub submitting_participant: SubmittingParticipantCost,
}

/// Traffic paid by the submitting participant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmittingParticipantCost {
    pub participant_id: String,
    pub request_cost_bytes: u64,
    pub response_cost_bytes: u64,
    pub total_cost_bytes: u64,
}

/// Confirmation response traffic paid by a non-submitting confirming participant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmingParticipantCost {
    pub participant_id: String,
    pub response_cost_bytes: u64,
}

/// Observer-only participant entry: always pays `0` traffic itself (`estimatedTrafficPaidBytes == 0`),
/// while recording the exact marginal bytes it adds to the submitter's request envelopes (`DG1-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObserverOnlyParticipantCost {
    pub added_request_cost_to_submitter_bytes: u64,
    pub estimated_traffic_paid_bytes: u64,
    pub participant_id: String,
}

/// Comparison between `PreparedTransaction` protobuf byte size and actual Sequencer request cost (`DG1-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedVsSequenced {
    pub prepared_transaction_bytes: u64,
    pub ratio_bps: u64,
    pub sequenced_request_cost_bytes: u64,
}

/// Contention hotspot summary (`diagnostics.contention`, `DG1-03`, `NC-DG1-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContentionDiagnostics {
    pub hotspots: Vec<ContentionHotspot>,
    pub risk_level: String,
}

/// Individual contention hotspot detected in the simulated command batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContentionHotspot {
    pub access_kind: String,
    pub code: String,
    pub contract_id: String,
    pub mitigation: String,
    pub reference_count: u64,
    pub severity: String,
    pub template_id: String,
}

/// Stakeholder and observer exposure summary (`diagnostics.exposure`, `DG1-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExposureDiagnostics {
    pub choice_observers: Vec<String>,
    pub informees: Vec<String>,
    pub observer_only_parties: Vec<String>,
    pub observers: Vec<String>,
    pub participant_fanout: Vec<String>,
    pub signatories: Vec<String>,
    pub unique_informee_parties: u64,
    pub unique_recipient_participants: u64,
    pub warnings: Vec<ExposureWarning>,
}

/// Wide observer exposure warning emitted when observer count reaches `maxObservers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExposureWarning {
    pub code: String,
    pub message: String,
    pub observer_count: u64,
    pub severity: String,
    pub threshold: u64,
}

/// Computes `floor(prepared_bytes * 10_000 / max(1, sequenced_cost_bytes))` in pure `u128` integer
/// arithmetic (zero floats `INV-2`, zero div-by-zero, saturating to `u64::MAX`, `DG1-02`, `F3`).
pub fn compute_ratio_bps(
    prepared_transaction_bytes: u64,
    sequenced_request_cost_bytes: u64,
) -> u64 {
    let denom = u128::from(sequenced_request_cost_bytes.max(1));
    let bps = u128::from(prepared_transaction_bytes).saturating_mul(10_000) / denom;
    u64::try_from(bps).unwrap_or(u64::MAX)
}

/// Normalizes a participant UID or member string into canonical `PAR::<uid>` form without double-prefixing.
pub fn format_participant_member(participant: &str) -> String {
    let uid = participant.strip_prefix("PAR::").unwrap_or(participant);
    if uid.is_empty() {
        String::new()
    } else {
        format!("PAR::{uid}")
    }
}

/// Disjoint participant-role partition matching `canton_participant::view_informees::partition_participant_roles`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParticipantRoles {
    pub submitting_participant: String,
    pub confirming_participants: BTreeSet<String>,
    pub observer_only_participants: BTreeSet<String>,
    pub confirmers_by_participant: BTreeMap<String, BTreeSet<String>>,
}

/// Partitions hosting participants into strictly disjoint submitting, confirming, and observer-only
/// sets (`F1`, `DG1-01`, `DG1-04`).
pub fn partition_roles(
    submitting_participant: &str,
    informee_parties: &BTreeSet<String>,
    confirming_parties: &BTreeSet<String>,
    hosting: &BTreeMap<String, (u32, Vec<(String, i32)>)>,
) -> ParticipantRoles {
    #[cfg(feature = "protocol")]
    {
        let part = canton_participant::view_informees::partition_participant_roles(
            submitting_participant,
            informee_parties,
            confirming_parties,
            hosting,
        );
        ParticipantRoles {
            submitting_participant: part.submitting_participant,
            confirming_participants: part.confirming_participants,
            observer_only_participants: part.observer_only_participants,
            confirmers_by_participant: part.confirmers_by_participant,
        }
    }
    #[cfg(not(feature = "protocol"))]
    {
        const SUBMISSION: i32 = 1;
        const CONFIRMATION: i32 = 2;

        let submitting = format_participant_member(submitting_participant);
        let mut confirming_participants = BTreeSet::new();
        let mut observer_only_participants = BTreeSet::new();
        let mut confirmers_by_participant: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for party in confirming_parties {
            let Some((_, hosts)) = hosting.get(party) else {
                continue;
            };
            for (host, perm) in hosts {
                let member = format_participant_member(host);
                if member.is_empty() {
                    continue;
                }
                if *perm == SUBMISSION || *perm == CONFIRMATION {
                    confirmers_by_participant
                        .entry(member.clone())
                        .or_default()
                        .insert(party.clone());
                    if member != submitting {
                        confirming_participants.insert(member);
                    }
                }
            }
        }

        for party in informee_parties {
            let Some((_, hosts)) = hosting.get(party) else {
                continue;
            };
            for (host, _perm) in hosts {
                let member = format_participant_member(host);
                if member.is_empty()
                    || member == submitting
                    || confirming_participants.contains(&member)
                {
                    continue;
                }
                observer_only_participants.insert(member);
            }
        }

        ParticipantRoles {
            submitting_participant: submitting,
            confirming_participants,
            observer_only_participants,
            confirmers_by_participant,
        }
    }
}

/// Inputs bundled for [`build_simulation_diagnostics`] to keep argument counts bounded (`S-QUAL-003`).
pub(crate) struct DiagnosticsBuildInput<'a> {
    pub options: &'a DiagnoseOptions,
    pub service: &'a ExecutionService,
    pub snapshot: &'a ExecutionService,
    pub cmds_obj: &'a Json,
    pub act_as: &'a [String],
    pub read_as: &'a [String],
    pub synchronizer_req: Option<&'a str>,
    pub is_accepted: bool,
    pub events: &'a [Ev],
    pub commits: &'a [TransactionCommit],
    pub cid_remap: &'a BTreeMap<String, String>,
    pub committer: Option<&'a dyn ProtocolCommitter>,
    pub traffic: Option<&'a TrafficCostInputs>,
    pub detailed_envelopes: Option<&'a [DetailedPricedEnvelope]>,
    pub report_request_cost: Option<u64>,
    pub report_response_cost: Option<u64>,
    pub prepared_transaction_bytes: Option<u64>,
    pub now_micros: i64,
}

/// Builds the full optional `SimulationDiagnostics` payload for both accepted and rejected
/// `POST /_simulate` evaluations without mutating any ledger or topology state (`INV-2`, `F7`).
pub(crate) fn build_simulation_diagnostics(
    input: &DiagnosticsBuildInput<'_>,
) -> SimulationDiagnostics {
    let opts = input.options;
    let cmds_array = input
        .cmds_obj
        .get("commands")
        .and_then(Json::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let (local_participant_id, raw_views) = input.service.routing_views();
    let hosting = select_hosting_map(&raw_views, input.synchronizer_req);

    let party_roles = collect_party_sets(
        input.snapshot,
        cmds_array,
        input.events,
        input.commits,
        input.act_as,
        input.read_as,
        input.is_accepted,
    );

    let traffic = if opts.traffic {
        Some(build_traffic_diagnostics(
            input,
            cmds_array,
            &local_participant_id,
            &hosting,
            &party_roles,
        ))
    } else {
        None
    };

    let contention = if opts.contention {
        Some(analyze_contention(
            input.snapshot,
            cmds_array,
            input.events,
            input.commits,
            input.cid_remap,
            input.is_accepted,
        ))
    } else {
        None
    };

    let exposure = if opts.exposure {
        Some(build_exposure_diagnostics(
            &party_roles,
            &local_participant_id,
            &hosting,
            opts.max_observers,
        ))
    } else {
        None
    };

    let scu = if opts.scu {
        let raw = diagnose_service_scu(input.snapshot, input.cmds_obj);
        raw.get("scu").cloned()
    } else {
        None
    };

    let routing = if opts.routing {
        let informees: Vec<String> = party_roles.informees.iter().cloned().collect();
        let raw = diagnose_service_routing(
            input.service,
            &RoutingDiagnoseRequest {
                act_as: input.act_as.to_vec(),
                read_as: input.read_as.to_vec(),
                informees,
                prescribed_synchronizer_id: input.synchronizer_req.map(String::from),
            },
        );
        raw.get("routing").cloned()
    } else {
        None
    };

    SimulationDiagnostics {
        contention,
        exposure,
        routing,
        scu,
        traffic,
    }
}

fn logical_synchronizer(id: &str) -> &str {
    match id.rsplit_once("::") {
        Some((prefix, tail)) if tail.contains('-') => prefix,
        _ => id,
    }
}

fn select_hosting_map(
    views: &[ProtocolRoutingView],
    prescribed: Option<&str>,
) -> BTreeMap<String, (u32, Vec<(String, i32)>)> {
    if let Some(req) = prescribed {
        if let Some(matched) = views.iter().find(|v| {
            v.synchronizer_id == req
                || logical_synchronizer(&v.synchronizer_id) == logical_synchronizer(req)
        }) {
            return matched.hosting.clone();
        }
    }
    let mut merged: BTreeMap<String, (u32, Vec<(String, i32)>)> = BTreeMap::new();
    for view in views {
        for (party, entry) in &view.hosting {
            merged.entry(party.clone()).or_insert_with(|| entry.clone());
        }
    }
    merged
}

#[derive(Default)]
struct CollectedPartySets {
    signatories: BTreeSet<String>,
    observers: BTreeSet<String>,
    choice_observers: BTreeSet<String>,
    acting: BTreeSet<String>,
    maintainers: BTreeSet<String>,
    informees: BTreeSet<String>,
    max_single_contract_observers: u64,
}

impl CollectedPartySets {
    fn confirming_parties(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        out.extend(self.signatories.iter().cloned());
        out.extend(self.acting.iter().cloned());
        out.extend(self.maintainers.iter().cloned());
        out
    }

    fn observer_only_parties(&self) -> BTreeSet<String> {
        let confirming = self.confirming_parties();
        self.informees.difference(&confirming).cloned().collect()
    }

    fn record_contract(&mut self, contract: &GenericContract) {
        let sig_set: BTreeSet<&str> = contract.signatories.iter().map(String::as_str).collect();
        let mut non_sig_obs_count = 0u64;
        for p in &contract.signatories {
            self.signatories.insert(p.clone());
            self.informees.insert(p.clone());
        }
        for p in &contract.observers {
            self.informees.insert(p.clone());
            if !sig_set.contains(p.as_str()) {
                self.observers.insert(p.clone());
                non_sig_obs_count = non_sig_obs_count.saturating_add(1);
            }
        }
        for p in &contract.key_maintainers {
            self.maintainers.insert(p.clone());
            self.informees.insert(p.clone());
        }
        if non_sig_obs_count > self.max_single_contract_observers {
            self.max_single_contract_observers = non_sig_obs_count;
        }
    }
}

fn collect_party_sets(
    snapshot: &ExecutionService,
    cmds_array: &[Json],
    events: &[Ev],
    commits: &[TransactionCommit],
    act_as: &[String],
    read_as: &[String],
    is_accepted: bool,
) -> CollectedPartySets {
    let mut out = CollectedPartySets::default();
    if is_accepted || !events.is_empty() {
        for ev in events {
            out.record_contract(&ev.contract);
            if let Some(ex) = &ev.exercise {
                for p in &ex.acting {
                    out.acting.insert(p.clone());
                    out.informees.insert(p.clone());
                }
                for p in &ex.choice_observers {
                    out.choice_observers.insert(p.clone());
                    out.informees.insert(p.clone());
                }
            }
        }
        for commit in commits {
            for ev in &commit.engine_events {
                if let EngineEvent::Fetch {
                    contract_id,
                    authorizers,
                    ..
                } = ev
                {
                    for p in authorizers {
                        out.acting.insert(p.clone());
                        out.informees.insert(p.clone());
                    }
                    if let Some(contract) = snapshot.v2_contract(contract_id) {
                        out.record_contract(&contract);
                    }
                }
            }
        }
        return out;
    }

    // Rejected path: gather parties from `actAs` and any known contracts referenced in the batch
    // that are visible to `act_as ∪ read_as`.
    // [CANTON-NOTE: DEFENSIVE] RT-021: Never leak signatories/observers/hosting participants of
    // contracts that none of `act_as ∪ read_as` is a stakeholder of on rejected simulations.
    let caller_parties: BTreeSet<&str> = act_as
        .iter()
        .chain(read_as.iter())
        .map(String::as_str)
        .filter(|p| !p.is_empty())
        .collect();
    let is_visible_to_caller = |contract: &GenericContract| -> bool {
        contract
            .signatories
            .iter()
            .chain(contract.observers.iter())
            .any(|p| caller_parties.contains(p.as_str()))
    };
    for p in act_as {
        if !p.is_empty() {
            out.acting.insert(p.clone());
            out.informees.insert(p.clone());
        }
    }
    for cmd in cmds_array {
        if let Some(ex) = cmd.get("ExerciseCommand") {
            if let Some(cid) = ex.get("contractId").and_then(Json::as_str) {
                if let Some(contract) = snapshot.v2_contract(cid) {
                    if is_visible_to_caller(&contract) {
                        out.record_contract(&contract);
                    }
                }
            }
        } else if let Some(ex_key) = cmd.get("ExerciseByKeyCommand") {
            if let Some(tpl_ref) = ex_key.get("templateId").and_then(Json::as_str) {
                if let Some(wanted_key) = ex_key.get("contractKey") {
                    for contract in find_contracts_matching_key(snapshot, tpl_ref, wanted_key) {
                        if is_visible_to_caller(&contract) {
                            out.record_contract(&contract);
                        }
                    }
                }
            }
        }
    }
    out
}

fn is_multi_root(cmds_array: &[Json], commits: &[TransactionCommit], is_accepted: bool) -> bool {
    if is_accepted {
        if commits.len() > 1 {
            return true;
        }
        if let Some(first) = commits.first() {
            if first.lf_tree.parts().0.len() > 1 {
                return true;
            }
        }
        false
    } else {
        cmds_array.len() > 1
            || cmds_array
                .iter()
                .any(|c| c.get("CreateAndExerciseCommand").is_some())
    }
}

fn build_traffic_diagnostics(
    input: &DiagnosticsBuildInput<'_>,
    cmds_array: &[Json],
    local_participant_id: &str,
    hosting: &BTreeMap<String, (u32, Vec<(String, i32)>)>,
    party_roles: &CollectedPartySets,
) -> TrafficDiagnostics {
    if is_multi_root(cmds_array, input.commits, input.is_accepted) {
        return TrafficDiagnostics::status_only("unsupported-multi-root");
    }
    let Some(t) = input.traffic else {
        return TrafficDiagnostics::status_only("off");
    };
    if !input.is_accepted {
        return TrafficDiagnostics::status_only("unavailable-rejected");
    }
    let Some(detailed_envelopes) = input.detailed_envelopes else {
        return TrafficDiagnostics::status_only("unsupported-multi-root");
    };

    let envelope_items: Vec<TrafficEnvelopeBreakdown> = detailed_envelopes
        .iter()
        .map(|e| TrafficEnvelopeBreakdown {
            cost_bytes: envelope_cost_bytes(t.read_vs_write_scaling, e.size, e.recipients),
            kind: e.kind.clone(),
            plain_bytes: u64::try_from(e.size).unwrap_or(u64::MAX),
            recipients: u64::try_from(e.recipients).unwrap_or(u64::MAX),
        })
        .collect();

    let computed_request_cost = t.base_event_cost.saturating_add(
        envelope_items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.cost_bytes)),
    );
    let request_cost = input.report_request_cost.unwrap_or(computed_request_cost);
    let response_cost = input.report_response_cost.unwrap_or_else(|| {
        if t.free_confirmation_responses {
            0
        } else {
            crate::cost_estimation::response_cost(t).unwrap_or(0)
        }
    });
    let Some(total_cost) = request_cost.checked_add(response_cost) else {
        return TrafficDiagnostics::status_only("unsupported-multi-root");
    };

    let confirming_parties = party_roles.confirming_parties();
    let mut roles = partition_roles(
        local_participant_id,
        &party_roles.informees,
        &confirming_parties,
        hosting,
    );
    // Ensure any distinct participant actually addressed in the built envelopes (that is neither
    // submitting nor confirming) is included as observer-only.
    for env in detailed_envelopes {
        for member in &env.participant_recipients {
            let norm = format_participant_member(member);
            if !norm.is_empty()
                && norm != roles.submitting_participant
                && !roles.confirming_participants.contains(&norm)
            {
                roles.observer_only_participants.insert(norm);
            }
        }
    }

    let confirming_participants: Vec<ConfirmingParticipantCost> = roles
        .confirming_participants
        .iter()
        .map(|participant_id| {
            let resp_bytes = if t.free_confirmation_responses {
                0
            } else {
                let parties: Vec<String> = roles
                    .confirmers_by_participant
                    .get(participant_id)
                    .map(|set| set.iter().cloned().collect())
                    .unwrap_or_default();
                input
                    .committer
                    .and_then(|c| {
                        c.estimate_participant_response_envelope(
                            participant_id,
                            &parties,
                            input.now_micros,
                        )
                    })
                    .map(|pair| {
                        canton_algo::traffic_cost::event_cost(
                            t.read_vs_write_scaling,
                            t.base_event_cost,
                            &[pair],
                        )
                    })
                    .unwrap_or(response_cost)
            };
            ConfirmingParticipantCost {
                participant_id: participant_id.clone(),
                response_cost_bytes: resp_bytes,
            }
        })
        .collect();

    let observer_only_participants: Vec<ObserverOnlyParticipantCost> = roles
        .observer_only_participants
        .iter()
        .map(|participant_id| ObserverOnlyParticipantCost {
            added_request_cost_to_submitter_bytes: marginal_participant_request_cost(
                t,
                detailed_envelopes,
                participant_id,
            ),
            // [CANTON-NOTE: INVARIANT] DG1-01 / NC-DG1-01: observer-only participants never send
            // confirmation responses and ALWAYS pay 0 traffic bytes themselves.
            estimated_traffic_paid_bytes: 0,
            participant_id: participant_id.clone(),
        })
        .collect();

    let prepared_bytes = input.prepared_transaction_bytes.unwrap_or(0);
    let prepared_vs_sequenced = PreparedVsSequenced {
        prepared_transaction_bytes: prepared_bytes,
        ratio_bps: compute_ratio_bps(prepared_bytes, request_cost),
        sequenced_request_cost_bytes: request_cost,
    };

    let workflow_pattern_hint = detect_workflow_pattern_hint(input.events, request_cost);

    TrafficDiagnostics {
        base_event_cost: Some(t.base_event_cost),
        envelopes: Some(envelope_items),
        formula_version: Some(TRAFFIC_FORMULA_VERSION.to_string()),
        free_confirmation_responses: Some(t.free_confirmation_responses),
        payer_breakdown: Some(PayerBreakdown {
            confirming_participants,
            observer_only_participants,
            submitting_participant: SubmittingParticipantCost {
                participant_id: roles.submitting_participant,
                request_cost_bytes: request_cost,
                response_cost_bytes: response_cost,
                total_cost_bytes: total_cost,
            },
        }),
        prepared_vs_sequenced: Some(prepared_vs_sequenced),
        read_vs_write_scaling_factor: Some(t.read_vs_write_scaling),
        traffic_control: "on".to_string(),
        workflow_pattern_hint,
    }
}

/// Emits a workflow pattern cost hint when a 2-step `TransferInstruction`/offer workflow is
/// simulated instead of a 1-step `TransferPreapproval` direct transfer (`DG1-07`).
fn detect_workflow_pattern_hint(events: &[Ev], request_cost: u64) -> Option<String> {
    let is_two_step = events.iter().any(|ev| {
        let entity = ev.contract.template_id.entity_name.to_ascii_lowercase();
        let choice = ev
            .exercise
            .as_ref()
            .map(|e| e.choice.to_ascii_lowercase())
            .unwrap_or_default();
        entity.contains("transferinstruction")
            || entity.contains("transferoffer")
            || (entity.contains("proposal") && ev.created)
            || choice.contains("transferinstruction_accept")
            || (choice == "accept" && entity.contains("offer"))
    });
    if !is_two_step {
        return None;
    }
    let estimated_two_step = request_cost.saturating_mul(2);
    Some(format!(
        "2-step TransferInstruction/offer workflow detected (this step request cost: {request_cost} B; estimated 2-step propose+accept request total: ~{estimated_two_step} B). Using a 1-step TransferPreapproval direct transfer eliminates the second sequencer round-trip and extra view/root-hash envelopes."
    ))
}

#[derive(Default)]
struct ContractAccess {
    template_id: String,
    consuming_count: u64,
    non_consuming_count: u64,
    fetch_count: u64,
    singleton_consuming: bool,
}

#[derive(Default)]
struct KeyAccess {
    contract_id: String,
    template_id: String,
    count: u64,
}

/// Identifies singleton/shared-mutable-state template naming patterns that become contention
/// bottlenecks under consuming exercises (`DG1-03`).
fn is_singleton_template_entity(entity_name: &str) -> bool {
    let lower = entity_name.to_ascii_lowercase();
    lower.contains("registry")
        || lower.contains("rules")
        || lower.contains("counter")
        || lower.contains("singleton")
        || lower.contains("globalstate")
}

fn canonical_json_string(val: &Json) -> String {
    match val {
        Json::Null => "null".to_string(),
        Json::Bool(b) => b.to_string(),
        Json::Number(n) => n.to_string(),
        Json::String(s) => serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\"")),
        Json::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json_string).collect();
            format!("[{}]", parts.join(","))
        }
        Json::Object(map) => {
            let mut sorted: BTreeMap<&str, String> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.as_str(), canonical_json_string(v));
            }
            let parts: Vec<String> = sorted
                .into_iter()
                .map(|(k, v)| format!("{k}:{v}"))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

fn template_local_name(raw_ref: &str) -> String {
    let mut parts = raw_ref.splitn(3, ':');
    let first = parts.next().unwrap_or("");
    let second = parts.next();
    let third = parts.next();
    match (second, third) {
        (Some(m), Some(e)) => format!("{m}:{e}"),
        (Some(e), None) => format!("{first}:{e}"),
        _ => raw_ref.to_string(),
    }
}

fn template_entity_name(raw_ref: &str) -> &str {
    raw_ref.rsplit(':').next().unwrap_or(raw_ref)
}

fn is_choice_consuming_on_snapshot(
    snapshot: &ExecutionService,
    contract: Option<&GenericContract>,
    raw_template_ref: &str,
    choice: &str,
) -> bool {
    if let Some(c) = contract {
        let local = format!(
            "{}:{}",
            c.template_id.module_name, c.template_id.entity_name
        );
        if let Some(pkg) = snapshot.v2_lf_package(&c.package_id) {
            let types = lf_eval::typed_json::Types::new(&pkg.world);
            if let Ok(ct) = types.choice(&c.package_id, &local, choice) {
                return ct.consuming;
            }
        }
    }
    let local = template_local_name(raw_template_ref);
    let pkg_part = raw_template_ref.split(':').next().unwrap_or("");
    let pkg_id = if let Some(pkg_name) = pkg_part.strip_prefix('#') {
        snapshot
            .v2_resolve_package_for_name(pkg_name, &[])
            .map(|(id, _, _, _)| id)
    } else if !pkg_part.is_empty() {
        Some(pkg_part.to_string())
    } else {
        None
    };
    if let Some(pid) = pkg_id {
        if let Some(pkg) = snapshot.v2_lf_package(&pid) {
            let types = lf_eval::typed_json::Types::new(&pkg.world);
            if let Ok(ct) = types.choice(&pid, &local, choice) {
                return ct.consuming;
            }
            if let Ok(ct) = types.interface_choice(&pid, &local, choice) {
                return ct.consuming;
            }
        }
    }
    // Archive is always consuming in Daml; otherwise default to true only for unresolved exercises
    // on explicitly targeted contracts so double-exercise contention isn't silently missed.
    choice == "Archive" || !choice.is_empty()
}

fn find_contracts_matching_key(
    snapshot: &ExecutionService,
    raw_template_ref: &str,
    wanted_key: &Json,
) -> Vec<GenericContract> {
    let local = template_local_name(raw_template_ref);
    let (module_name, entity_name) = local.split_once(':').unwrap_or(("", &local));
    let wanted_canon = canonical_json_string(wanted_key);
    let mut by_id: BTreeMap<String, GenericContract> = BTreeMap::new();
    for c in snapshot.v2_active_contracts() {
        if c.template_id.module_name == module_name && c.template_id.entity_name == entity_name {
            if let Some(ref kv) = c.key_value {
                if canonical_json_string(&value_json(kv)) == wanted_canon {
                    by_id.insert(c.contract_id.clone(), c);
                }
            }
        }
    }
    by_id.into_values().collect()
}

/// Analyzes the simulated batch for `CONSUMING_HOTSPOT`, `KEY_CONTENTION`, and
/// `SHARED_DISCLOSED_OR_FETCH_MUTATION` across all roots, including rejected batches (`DG1-03`, `F4`).
pub(crate) fn analyze_contention(
    snapshot: &ExecutionService,
    cmds_array: &[Json],
    events: &[Ev],
    commits: &[TransactionCommit],
    cid_remap: &BTreeMap<String, String>,
    is_accepted: bool,
) -> ContentionDiagnostics {
    let mut contracts: BTreeMap<String, ContractAccess> = BTreeMap::new();
    let mut keys: BTreeMap<String, KeyAccess> = BTreeMap::new();

    if is_accepted {
        for ev in events {
            let cid = ev.contract.contract_id.clone();
            let tpl_str = ev.contract.template_id.to_string();
            let tpl_local = format!(
                "{}:{}",
                ev.contract.template_id.module_name, ev.contract.template_id.entity_name
            );
            if ev.created {
                if let Some(ref kv) = ev.contract.key_value {
                    let key_id = format!("{tpl_local}|{}", canonical_json_string(&value_json(kv)));
                    let entry = keys.entry(key_id).or_default();
                    if entry.contract_id.is_empty() {
                        entry.contract_id = cid.clone();
                        entry.template_id = tpl_str.clone();
                    }
                    entry.count = entry.count.saturating_add(1);
                } else if !ev.contract.contract_key_hash.is_empty() {
                    let key_id = format!("{tpl_local}|hash:{}", ev.contract.contract_key_hash);
                    let entry = keys.entry(key_id).or_default();
                    if entry.contract_id.is_empty() {
                        entry.contract_id = cid.clone();
                        entry.template_id = tpl_str.clone();
                    }
                    entry.count = entry.count.saturating_add(1);
                }
            }
            if let Some(ex) = &ev.exercise {
                let entry = contracts.entry(cid).or_default();
                if entry.template_id.is_empty() {
                    entry.template_id = tpl_str;
                }
                if ex.consuming {
                    entry.consuming_count = entry.consuming_count.saturating_add(1);
                    if is_singleton_template_entity(&ev.contract.template_id.entity_name) {
                        entry.singleton_consuming = true;
                    }
                } else {
                    entry.non_consuming_count = entry.non_consuming_count.saturating_add(1);
                }
            }
        }

        // Collect `Fetch` nodes and in-choice `lookupByKey` events from the engine journals.
        for commit in commits {
            for ev in &commit.engine_events {
                if let EngineEvent::Fetch { contract_id, .. } = ev {
                    let remapped = cid_remap
                        .get(contract_id)
                        .cloned()
                        .unwrap_or_else(|| contract_id.clone());
                    let entry = contracts.entry(remapped).or_default();
                    entry.fetch_count = entry.fetch_count.saturating_add(1);
                    if entry.template_id.is_empty() {
                        if let Some(c) = snapshot.v2_contract(contract_id) {
                            entry.template_id = c.template_id.to_string();
                        } else if let Some(hc) = commit
                            .history
                            .as_ref()
                            .and_then(|h| h.contracts.get(contract_id))
                        {
                            entry.template_id = format!("{}:{}", hc.package_id, hc.template_id);
                        }
                    }
                }
            }
            for kl in &commit.engine_key_lookups {
                let key_id = format!(
                    "{}|{}",
                    kl.lookup.template_id,
                    canonical_json_string(&value_json(&kl.lookup.key))
                );
                let entry = keys.entry(key_id).or_default();
                if entry.template_id.is_empty() {
                    entry.template_id = kl.lookup.template_id.clone();
                }
                if entry.contract_id.is_empty() {
                    entry.contract_id = kl
                        .lookup
                        .contract_ids
                        .first()
                        .map(|cid| cid_remap.get(cid).cloned().unwrap_or_else(|| cid.clone()))
                        .unwrap_or_else(|| format!("key:{}", kl.lookup.template_id));
                }
                entry.count = entry.count.saturating_add(1);
            }
        }

        // Also record root `ExerciseByKeyCommand` invocations (resolved before `Engine::exercise`).
        for cmd in cmds_array {
            if let Some(ex_key) = cmd.get("ExerciseByKeyCommand") {
                if let (Some(tpl_ref), Some(key_val)) = (
                    ex_key.get("templateId").and_then(Json::as_str),
                    ex_key.get("contractKey"),
                ) {
                    let local = template_local_name(tpl_ref);
                    let key_id = format!("{local}|{}", canonical_json_string(key_val));
                    let entry = keys.entry(key_id).or_default();
                    if entry.template_id.is_empty() {
                        entry.template_id = tpl_ref.to_string();
                    }
                    if entry.contract_id.is_empty() {
                        entry.contract_id = find_contracts_matching_key(snapshot, tpl_ref, key_val)
                            .first()
                            .map(|c| c.contract_id.clone())
                            .unwrap_or_else(|| format!("key:{local}"));
                    }
                    entry.count = entry.count.saturating_add(1);
                }
            }
        }
    } else {
        // Rejected batch (e.g., 2 consuming exercises on the same CID failing with `CONTRACT_NOT_ACTIVE`):
        // inspect ALL commands statically against `&snapshot` so contention hotspots are still reported.
        for cmd in cmds_array {
            if let Some(ex) = cmd.get("ExerciseCommand") {
                let cid = ex
                    .get("contractId")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .trim();
                let tpl_ref = ex
                    .get("templateId")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .trim();
                let choice = ex.get("choice").and_then(Json::as_str).unwrap_or("").trim();
                if cid.is_empty() {
                    continue;
                }
                let contract = snapshot.v2_contract(cid);
                let consuming =
                    is_choice_consuming_on_snapshot(snapshot, contract.as_ref(), tpl_ref, choice);
                let tpl_display = contract
                    .as_ref()
                    .map(|c| c.template_id.to_string())
                    .unwrap_or_else(|| tpl_ref.to_string());
                let entity = contract
                    .as_ref()
                    .map(|c| c.template_id.entity_name.as_str())
                    .unwrap_or_else(|| template_entity_name(tpl_ref));
                let entry = contracts.entry(cid.to_string()).or_default();
                if entry.template_id.is_empty() {
                    entry.template_id = tpl_display;
                }
                if consuming {
                    entry.consuming_count = entry.consuming_count.saturating_add(1);
                    if is_singleton_template_entity(entity) {
                        entry.singleton_consuming = true;
                    }
                } else {
                    entry.non_consuming_count = entry.non_consuming_count.saturating_add(1);
                }
            } else if let Some(ex_key) = cmd.get("ExerciseByKeyCommand") {
                let tpl_ref = ex_key
                    .get("templateId")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .trim();
                let choice = ex_key
                    .get("choice")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .trim();
                if let Some(key_val) = ex_key.get("contractKey") {
                    let local = template_local_name(tpl_ref);
                    let key_id = format!("{local}|{}", canonical_json_string(key_val));
                    let matched = find_contracts_matching_key(snapshot, tpl_ref, key_val);
                    let first = matched.first();
                    let kentry = keys.entry(key_id).or_default();
                    if kentry.template_id.is_empty() {
                        kentry.template_id = first
                            .map(|c| c.template_id.to_string())
                            .unwrap_or_else(|| tpl_ref.to_string());
                    }
                    if kentry.contract_id.is_empty() {
                        kentry.contract_id = first
                            .map(|c| c.contract_id.clone())
                            .unwrap_or_else(|| format!("key:{local}"));
                    }
                    kentry.count = kentry.count.saturating_add(1);

                    if let Some(c) = first {
                        let consuming =
                            is_choice_consuming_on_snapshot(snapshot, Some(c), tpl_ref, choice);
                        let centry = contracts.entry(c.contract_id.clone()).or_default();
                        if centry.template_id.is_empty() {
                            centry.template_id = c.template_id.to_string();
                        }
                        if consuming {
                            centry.consuming_count = centry.consuming_count.saturating_add(1);
                            if is_singleton_template_entity(&c.template_id.entity_name) {
                                centry.singleton_consuming = true;
                            }
                        } else {
                            centry.non_consuming_count =
                                centry.non_consuming_count.saturating_add(1);
                        }
                    }
                }
            }
        }
    }

    let mut hotspots = Vec::new();
    for (cid, rec) in &contracts {
        if rec.consuming_count >= 2 {
            hotspots.push(ContentionHotspot {
                access_kind: "consuming".to_string(),
                code: "CONSUMING_HOTSPOT".to_string(),
                contract_id: cid.clone(),
                mitigation: "Split mutable state into per-party UTXO holdings or make read-only rules non-consuming.".to_string(),
                reference_count: rec.consuming_count,
                severity: "HIGH".to_string(),
                template_id: rec.template_id.clone(),
            });
        } else if rec.consuming_count == 1 && rec.singleton_consuming {
            hotspots.push(ContentionHotspot {
                access_kind: "consuming".to_string(),
                code: "CONSUMING_HOTSPOT".to_string(),
                contract_id: cid.clone(),
                mitigation: "Avoid consuming singleton/registry/rules/counter contracts on hot paths; use non-consuming choices or shard mutable state into per-party UTXO contracts.".to_string(),
                reference_count: 1,
                severity: "HIGH".to_string(),
                template_id: rec.template_id.clone(),
            });
        }

        if rec.consuming_count >= 1 && (rec.fetch_count >= 1 || rec.non_consuming_count >= 1) {
            let access_kind = if rec.fetch_count >= 1 {
                "fetch"
            } else {
                "non-consuming"
            };
            hotspots.push(ContentionHotspot {
                access_kind: access_kind.to_string(),
                code: "SHARED_DISCLOSED_OR_FETCH_MUTATION".to_string(),
                contract_id: cid.clone(),
                mitigation: "Separate read-only fetched/referenced contracts from consuming mutations to avoid active-contract lock contention.".to_string(),
                reference_count: rec
                    .consuming_count
                    .saturating_add(rec.fetch_count)
                    .saturating_add(rec.non_consuming_count),
                severity: "MEDIUM".to_string(),
                template_id: rec.template_id.clone(),
            });
        }
    }

    for rec in keys.values() {
        if rec.count >= 2 {
            hotspots.push(ContentionHotspot {
                access_kind: "key-lookup".to_string(),
                code: "KEY_CONTENTION".to_string(),
                contract_id: rec.contract_id.clone(),
                mitigation: "Avoid hot shared contract keys across concurrent commands; shard keys by party/epoch or pass explicit contract IDs.".to_string(),
                reference_count: rec.count,
                severity: "HIGH".to_string(),
                template_id: rec.template_id.clone(),
            });
        }
    }

    hotspots.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.contract_id.cmp(&b.contract_id))
            .then_with(|| a.template_id.cmp(&b.template_id))
            .then_with(|| a.access_kind.cmp(&b.access_kind))
    });

    let risk_level = hotspots
        .iter()
        .map(|h| h.severity.as_str())
        .max_by_key(|s| severity_rank(s))
        .unwrap_or("NONE")
        .to_string();

    ContentionDiagnostics {
        hotspots,
        risk_level,
    }
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

fn build_exposure_diagnostics(
    party_roles: &CollectedPartySets,
    local_participant_id: &str,
    hosting: &BTreeMap<String, (u32, Vec<(String, i32)>)>,
    max_observers: u64,
) -> ExposureDiagnostics {
    let observer_only_parties_set = party_roles.observer_only_parties();
    let mut fanout: BTreeSet<String> = BTreeSet::new();
    for party in &party_roles.informees {
        if let Some((_, hosts)) = hosting.get(party) {
            for (host, _) in hosts {
                let member = format_participant_member(host);
                if !member.is_empty() {
                    fanout.insert(member);
                }
            }
        }
    }
    if fanout.is_empty() && !party_roles.informees.is_empty() {
        let local = format_participant_member(local_participant_id);
        if !local.is_empty() {
            fanout.insert(local);
        }
    }

    let total_observer_count = u64::try_from(observer_only_parties_set.len()).unwrap_or(u64::MAX);
    let effective_observer_count =
        total_observer_count.max(party_roles.max_single_contract_observers);
    let mut warnings = Vec::new();
    if effective_observer_count >= max_observers {
        warnings.push(ExposureWarning {
            code: "WIDE_OBSERVER_EXPOSURE".to_string(),
            message: format!(
                "Transaction exposes contract state to {effective_observer_count} observer(s) across {} recipient participant(s) (threshold: {max_observers}), increasing privacy surface and submitter traffic fanout.",
                fanout.len()
            ),
            observer_count: effective_observer_count,
            severity: "MEDIUM".to_string(),
            threshold: max_observers,
        });
    }

    ExposureDiagnostics {
        choice_observers: party_roles.choice_observers.iter().cloned().collect(),
        informees: party_roles.informees.iter().cloned().collect(),
        observer_only_parties: observer_only_parties_set.into_iter().collect(),
        observers: party_roles.observers.iter().cloned().collect(),
        participant_fanout: fanout.iter().cloned().collect(),
        signatories: party_roles.signatories.iter().cloned().collect(),
        unique_informee_parties: u64::try_from(party_roles.informees.len()).unwrap_or(u64::MAX),
        unique_recipient_participants: u64::try_from(fanout.len()).unwrap_or(u64::MAX),
        warnings,
    }
}

/// Converts raw `(size, recipients)` envelopes (e.g., from a mock committer that only implements
/// `priced_confirmation_request`) into [`DetailedPricedEnvelope`] entries using Canton's standard
/// envelope layout (`0: mediator_message`, `1: root_hash_message`, `2..: encrypted_view`).
pub fn fallback_detailed_envelopes(
    raw_envelopes: &[(usize, usize)],
    all_participants: &[String],
) -> Vec<DetailedPricedEnvelope> {
    raw_envelopes
        .iter()
        .enumerate()
        .map(|(idx, &(size, recipients))| {
            let (kind, participant_recipients) = match idx {
                0 => ("mediator_message".to_string(), Vec::new()),
                1 => ("root_hash_message".to_string(), all_participants.to_vec()),
                _ => ("encrypted_view".to_string(), all_participants.to_vec()),
            };
            DetailedPricedEnvelope {
                kind,
                size,
                recipients,
                participant_recipients,
            }
        })
        .collect()
}

/// Resolves the sorted recipient `PAR::...` members hosting any party in `informees`.
pub fn resolve_recipient_participants(
    service: &ExecutionService,
    informees: &[String],
    prescribed: Option<&str>,
) -> Vec<String> {
    let (local_id, views) = service.routing_views();
    let hosting = select_hosting_map(&views, prescribed);
    let mut out = BTreeSet::new();
    for party in informees {
        if let Some((_, hosts)) = hosting.get(party) {
            for (h, _) in hosts {
                let m = format_participant_member(h);
                if !m.is_empty() {
                    out.insert(m);
                }
            }
        }
    }
    if out.is_empty() && !informees.is_empty() {
        let m = format_participant_member(&local_id);
        if !m.is_empty() {
            out.insert(m);
        }
    }
    out.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn compute_ratio_bps_matches_spec_and_handles_boundaries() {
        // README S-DIAG-001 example: 7410 * 10_000 / 2515 = 29463
        assert_eq!(compute_ratio_bps(7_410, 2_515), 29_463);
        // Zero prepared bytes -> 0
        assert_eq!(compute_ratio_bps(0, 2_515), 0);
        // Zero sequenced bytes -> safe (no div-by-zero), denom clamped to 1
        assert_eq!(compute_ratio_bps(500, 0), 5_000_000);
        // Overflow safety on u64::MAX -> saturates cleanly to u64::MAX without wrap
        assert_eq!(compute_ratio_bps(u64::MAX, 1), u64::MAX);
        assert_eq!(compute_ratio_bps(u64::MAX, u64::MAX), 10_000);
    }

    #[test]
    fn parse_diagnose_options_validates_types_and_bounds() {
        assert_eq!(parse_diagnose_options(&json!({})), Ok(None));
        assert_eq!(
            parse_diagnose_options(&json!({"diagnose": false})),
            Ok(None)
        );
        assert_eq!(parse_diagnose_options(&json!({"diagnose": null})), Ok(None));
        assert_eq!(
            parse_diagnose_options(&json!({"diagnose": true})),
            Ok(Some(DiagnoseOptions::default_enabled()))
        );
        assert_eq!(
            parse_diagnose_options(&json!({
                "diagnose": { "scu": true, "routing": true, "maxObservers": 3 }
            })),
            Ok(Some(DiagnoseOptions {
                traffic: true,
                contention: true,
                exposure: true,
                scu: true,
                routing: true,
                max_observers: 3,
            }))
        );
        assert!(parse_diagnose_options(&json!({"diagnose": "yes"})).is_err());
        assert!(parse_diagnose_options(&json!({"diagnose": { "maxObservers": 0 }})).is_err());
        assert!(parse_diagnose_options(&json!({"diagnose": { "traffic": 1 }})).is_err());
    }

    #[test]
    fn observer_only_marginal_cost_matches_exact_event_cost_delta() {
        let traffic = TrafficCostInputs {
            read_vs_write_scaling: 200,
            base_event_cost: 7,
            free_confirmation_responses: false,
            response: Some((400, 1)),
        };
        let envelopes = vec![
            DetailedPricedEnvelope {
                kind: "mediator_message".into(),
                size: 480,
                recipients: 1,
                participant_recipients: vec![],
            },
            DetailedPricedEnvelope {
                kind: "root_hash_message".into(),
                size: 214,
                recipients: 4,
                participant_recipients: vec![
                    "PAR::p1::ns".into(),
                    "PAR::p2::ns".into(),
                    "PAR::p3::ns".into(),
                ],
            },
            DetailedPricedEnvelope {
                kind: "encrypted_view".into(),
                size: 1728,
                recipients: 3,
                participant_recipients: vec![
                    "PAR::p1::ns".into(),
                    "PAR::p2::ns".into(),
                    "PAR::p3::ns".into(),
                ],
            },
        ];
        // Additive conservation: base_event_cost + Σ envelope_cost_bytes == event_cost(all)
        let pairs: Vec<(usize, usize)> = envelopes.iter().map(|e| (e.size, e.recipients)).collect();
        let full = canton_algo::traffic_cost::event_cost(200, 7, &pairs);
        let sum_parts = 7u64
            + envelopes
                .iter()
                .map(|e| envelope_cost_bytes(200, e.size, e.recipients))
                .sum::<u64>();
        assert_eq!(full, sum_parts);

        // Marginal delta for distinct observer p3:
        // root_hash: floor(214*4*200/10000)=17 vs floor(214*3*200/10000)=12 -> +5
        // encrypted_view: floor(1728*3*200/10000)=103 vs floor(1728*2*200/10000)=69 -> +34
        // total exact delta = 39!
        let delta = marginal_participant_request_cost(&traffic, &envelopes, "PAR::p3::ns");
        assert_eq!(delta, 39);
        // Uninvolved participant adds 0.
        assert_eq!(
            marginal_participant_request_cost(&traffic, &envelopes, "PAR::p9::ns"),
            0
        );
    }
}
