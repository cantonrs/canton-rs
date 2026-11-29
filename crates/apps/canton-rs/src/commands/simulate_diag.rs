//! Typed diagnostics request builder, response parser, and pure-integer text/JSON renderer
//! for `canton-rs simulate --diagnose` and `canton-rs test --diagnose` (`S-DIAG-001`).
//!
//! [CANTON-NOTE: INVARIANT] Enforces `INV-2`, `INV-3`, `A4`, and `A6`:
//! - Zero floating-point arithmetic (`f32`/`f64`): `ratioBps` is formatted using pure integer
//!   division/remainder (`ratio_bps / 10_000` and `(ratio_bps % 10_000) / 100`).
//! - Deterministic `BTreeMap` serialization order across all structs and forward-compatible
//!   `extra` maps.
//! - IDE-ledger mode (`canton-rs test --diagnose`) emits `trafficControl: "unavailable-in-ide-ledger"`
//!   with zero fabricated numeric traffic fields (`DG1-05`).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json};

use crate::commands::simulate::{canonicalize_json, SimulationReport};

/// Default observer count threshold for `WIDE_OBSERVER_EXPOSURE` warnings (`S-DIAG-001`).
pub const DEFAULT_MAX_OBSERVERS: u64 = 5;

/// Honest `trafficControl` marker for IDE-ledger runs (`DG1-05`, `INV-2`).
pub const TRAFFIC_CONTROL_UNAVAILABLE_IDE_LEDGER: &str = "unavailable-in-ide-ledger";

/// Single envelope cost breakdown entry in `diagnostics.traffic.envelopes`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficEnvelopeEntry {
    #[serde(default)]
    pub cost_bytes: u64,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub plain_bytes: u64,
    #[serde(default)]
    pub recipients: u64,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Submitter traffic attribution in `diagnostics.traffic.payerBreakdown.submittingParticipant`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmittingParticipantCost {
    #[serde(default)]
    pub participant_id: String,
    #[serde(default)]
    pub request_cost_bytes: u64,
    #[serde(default)]
    pub response_cost_bytes: u64,
    #[serde(default)]
    pub total_cost_bytes: u64,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Confirming participant traffic attribution in `diagnostics.traffic.payerBreakdown.confirmingParticipants`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmingParticipantCost {
    #[serde(default)]
    pub participant_id: String,
    #[serde(default)]
    pub response_cost_bytes: u64,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Observer-only participant attribution (`estimatedTrafficPaidBytes` is always `0` in Canton 3.7.2).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObserverOnlyParticipantCost {
    #[serde(default)]
    pub added_request_cost_to_submitter_bytes: u64,
    #[serde(default)]
    pub estimated_traffic_paid_bytes: u64,
    #[serde(default)]
    pub participant_id: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Role-attributed traffic payer breakdown (`DG1-01`, `DG1-04`, `NC-DG1-01`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficPayerBreakdown {
    #[serde(default)]
    pub confirming_participants: Vec<ConfirmingParticipantCost>,
    #[serde(default)]
    pub observer_only_participants: Vec<ObserverOnlyParticipantCost>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitting_participant: Option<SubmittingParticipantCost>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Prepared transaction vs sequenced request cost ratio in integer basis points (`DG1-02`, `A6`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedVsSequenced {
    #[serde(default)]
    pub prepared_transaction_bytes: u64,
    #[serde(default)]
    pub ratio_bps: u64,
    #[serde(default)]
    pub sequenced_request_cost_bytes: u64,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Traffic decomposition payload (`diagnostics.traffic`, `S-DIAG-001` §2.5).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficDiagnostics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_event_cost: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub envelopes: Vec<TrafficEnvelopeEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formula_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_confirmation_responses: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payer_breakdown: Option<TrafficPayerBreakdown>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_vs_sequenced: Option<PreparedVsSequenced>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_vs_write_scaling_factor: Option<u64>,
    #[serde(default)]
    pub traffic_control: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_pattern_hint: Option<Json>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

impl TrafficDiagnostics {
    /// Constructs the honest IDE-ledger traffic payload with ZERO numeric cost fields (`DG1-05`, `INV-2`).
    pub fn unavailable_in_ide_ledger() -> Self {
        Self {
            traffic_control: TRAFFIC_CONTROL_UNAVAILABLE_IDE_LEDGER.to_string(),
            ..Self::default()
        }
    }
}

/// Single contention hotspot entry (`diagnostics.contention.hotspots`, `DG1-03`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContentionHotspot {
    #[serde(default)]
    pub access_kind: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub contract_id: String,
    #[serde(default, alias = "suggestedMitigation")]
    pub mitigation: String,
    #[serde(default)]
    pub reference_count: u64,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub template_id: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Contention diagnosis section (`diagnostics.contention`, `DG1-03`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContentionDiagnostics {
    #[serde(default)]
    pub hotspots: Vec<ContentionHotspot>,
    #[serde(default)]
    pub risk_level: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Structured exposure warning entry (`WIDE_OBSERVER_EXPOSURE`, etc.).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExposureWarningDetail {
    #[serde(default)]
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_id: Option<String>,
    #[serde(default)]
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observer_count: Option<u64>,
    #[serde(default)]
    pub severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<u64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Exposure warning entry accepting either a structured object or a plain string.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ExposureWarning {
    Structured(ExposureWarningDetail),
    Message(String),
}

/// Stakeholder & observer exposure summary (`diagnostics.exposure`, `DG1-04`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExposureDiagnostics {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub choice_observers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub informees: Vec<String>,
    #[serde(default)]
    pub observer_only_parties: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub participant_fanout: Option<Json>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatories: Vec<String>,
    #[serde(default)]
    pub unique_informee_parties: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unique_recipient_participants: Option<u64>,
    #[serde(default, alias = "unexpectedWideExposureWarnings")]
    pub warnings: Vec<ExposureWarning>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Per-command SCU package resolution row (`S-DIAG-002`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScuResolutionEntry {
    #[serde(default)]
    pub coexisting_vetted_versions: Vec<String>,
    #[serde(default)]
    pub command_index: u64,
    #[serde(default)]
    pub package_name: String,
    #[serde(default)]
    pub requested_ref: String,
    #[serde(default)]
    pub resolution_reason: String,
    #[serde(default)]
    pub resolved_package_id: String,
    #[serde(default)]
    pub resolved_version: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// SCU warning entry (`SILENT_HIGHEST_VERSION_SELECTION` / `DOWNGRADE_DROP_DEFINED_OPTIONAL`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScuWarningEntry {
    #[serde(default)]
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub defined_optional_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predicted_error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_version: Option<String>,
    #[serde(default)]
    pub severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// SCU diagnostics section (`diagnostics.scu`, `S-DIAG-002`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScuDiagnostics {
    #[serde(default)]
    pub package_id_selection_preference: Vec<String>,
    #[serde(default)]
    pub resolutions: Vec<ScuResolutionEntry>,
    #[serde(default)]
    pub warnings: Vec<ScuWarningEntry>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Failing submitter detail in `diagnostics.routing.failingSubmitters` (`S-DIAG-004`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingFailingSubmitter {
    #[serde(default)]
    pub local_permission: Option<String>,
    #[serde(default)]
    pub party: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub synchronizer_id: Option<String>,
    #[serde(default)]
    pub threshold: Option<u64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Multi-party routing diagnostics section (`diagnostics.routing`, `S-DIAG-004`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingDiagnostics {
    #[serde(default)]
    pub common_admissible_synchronizers: Vec<String>,
    #[serde(default)]
    pub connected_synchronizers: Vec<String>,
    #[serde(default)]
    pub failing_submitters: Vec<RoutingFailingSubmitter>,
    #[serde(default)]
    pub local_participant_id: String,
    #[serde(default)]
    pub official_error_category: Option<u64>,
    #[serde(default)]
    pub official_error_code: Option<String>,
    #[serde(default)]
    pub official_grpc_code: Option<u64>,
    #[serde(default)]
    pub remediation_hints: Vec<String>,
    #[serde(default)]
    pub routable: bool,
    #[serde(default)]
    pub valid_submitters: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Complete typed `SimulationReport.diagnostics` container (forward-compatible via `extra`).
///
/// Field order is alphabetical in camelCase so struct serialization matches `BTreeMap` key order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulationDiagnostics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contention: Option<ContentionDiagnostics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposure: Option<ExposureDiagnostics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing: Option<RoutingDiagnostics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scu: Option<ScuDiagnostics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic: Option<TrafficDiagnostics>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Formats integer basis points (1/10,000 units) into `<whole>.<hundredths>x` with zero floats (`A6`, `INV-2`).
///
/// Examples: `29_463` -> `"2.94x"`, `30_000` -> `"3.00x"`, `0` -> `"0.00x"`.
pub fn format_ratio_bps(ratio_bps: u64) -> String {
    let whole = ratio_bps / 10_000;
    let hundredths = (ratio_bps % 10_000) / 100;
    format!("{whole}.{hundredths:02}x")
}

/// Injects or merges the `"diagnose"` request options object into a cloned `POST /_simulate` JSON
/// payload without mutating the caller's on-disk file.
///
/// [CANTON-NOTE: SEMANTICS]
/// - If `payload` already contains a `"diagnose"` JSON object, existing user-provided boolean flags
///   (`traffic`, `contention`, `exposure`, `scu`, `routing`) are respected while missing flags
///   default to `true`.
/// - If `max_observers_override` is `Some(n)`, `"maxObservers"` is set to `n`; otherwise an existing
///   user `"maxObservers"` is preserved or defaulted to [`DEFAULT_MAX_OBSERVERS`] (`5`).
pub fn inject_diagnose_options(payload: &Json, max_observers_override: Option<u64>) -> Json {
    let mut cloned = payload.clone();
    let Some(root) = cloned.as_object_mut() else {
        return cloned;
    };

    let mut diag_obj = match root.get("diagnose").and_then(Json::as_object) {
        Some(existing) => existing.clone(),
        None => Map::new(),
    };

    for key in ["contention", "exposure", "routing", "scu", "traffic"] {
        diag_obj.entry(key.to_string()).or_insert(Json::Bool(true));
    }

    match max_observers_override {
        Some(n) => {
            diag_obj.insert("maxObservers".to_string(), Json::from(n));
        }
        None => {
            diag_obj
                .entry("maxObservers".to_string())
                .or_insert_with(|| Json::from(DEFAULT_MAX_OBSERVERS));
        }
    }

    root.insert("diagnose".to_string(), Json::Object(diag_obj));
    cloned
}

/// Parses `report.diagnostics` into [`SimulationDiagnostics`] when present and non-null.
pub fn parse_diagnostics(raw: &Json) -> Option<SimulationDiagnostics> {
    if raw.is_null() {
        return None;
    }
    serde_json::from_value(raw.clone()).ok()
}

/// Returns `true` iff `report.diagnostics` contains one or more contention hotspots.
pub fn has_contention_hotspots(report: &SimulationReport) -> bool {
    let Some(ref raw) = report.diagnostics else {
        return false;
    };
    if let Some(parsed) = parse_diagnostics(raw) {
        if let Some(ref contention) = parsed.contention {
            return !contention.hotspots.is_empty();
        }
    }
    raw.get("contention")
        .and_then(|c| c.get("hotspots"))
        .and_then(Json::as_array)
        .is_some_and(|arr| !arr.is_empty())
}

/// Renders a raw `SimulationReport.diagnostics` JSON value into human-readable text sections.
///
/// Falls back to canonical pretty-printed JSON if the value does not match the typed schema, and
/// also prints any forward-compatible unknown `extra` keys so no diagnostic data is ever dropped.
pub fn render_diagnostics_value_text(raw: &Json) -> String {
    if raw.is_null() {
        return String::new();
    }
    if let Some(parsed) = parse_diagnostics(raw) {
        let has_known = parsed.traffic.is_some()
            || parsed.contention.is_some()
            || parsed.exposure.is_some()
            || parsed.scu.is_some()
            || parsed.routing.is_some();
        if has_known {
            return render_diagnostics_text(&parsed);
        }
    }
    let canonical = canonicalize_json(raw.clone());
    match serde_json::to_string_pretty(&canonical) {
        Ok(pretty) => format!("Diagnostics:\n{pretty}\n"),
        Err(_) => String::new(),
    }
}

/// Renders a typed [`SimulationDiagnostics`] report into deterministic human-readable text.
pub fn render_diagnostics_text(diag: &SimulationDiagnostics) -> String {
    let mut out = String::new();
    out.push_str("Diagnostics:\n");

    if let Some(ref traffic) = diag.traffic {
        render_traffic_section(&mut out, traffic);
    }
    if let Some(ref contention) = diag.contention {
        render_contention_section(&mut out, contention);
    }
    if let Some(ref exposure) = diag.exposure {
        render_exposure_section(&mut out, exposure);
    }
    if let Some(ref scu) = diag.scu {
        render_scu_section(&mut out, scu);
    }
    if let Some(ref routing) = diag.routing {
        render_routing_section(&mut out, routing);
    }
    if !diag.extra.is_empty() {
        let extra_val = canonicalize_json(Json::Object(
            diag.extra
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        ));
        if let Ok(pretty) = serde_json::to_string_pretty(&extra_val) {
            out.push_str("  Additional Diagnostics:\n");
            for line in pretty.lines() {
                let _ = writeln!(out, "    {line}");
            }
        }
    }

    out
}

fn render_traffic_section(out: &mut String, traffic: &TrafficDiagnostics) {
    out.push_str("  Traffic Breakdown:\n");
    let _ = write!(out, "    trafficControl={}", traffic.traffic_control);
    if let Some(ref ver) = traffic.formula_version {
        let _ = write!(out, "  formula={ver}");
    }
    if let Some(base) = traffic.base_event_cost {
        let _ = write!(out, "  baseEventCost={base}");
    }
    if let Some(scale) = traffic.read_vs_write_scaling_factor {
        let _ = write!(out, "  scaling={scale}");
    }
    if let Some(free) = traffic.free_confirmation_responses {
        let _ = write!(out, "  freeConfirmationResponses={free}");
    }
    out.push('\n');

    if !traffic.envelopes.is_empty() {
        let _ = writeln!(out, "    envelopes ({}):", traffic.envelopes.len());
        for env in &traffic.envelopes {
            let _ = writeln!(
                out,
                "      - {}  plainBytes={}  recipients={}  costBytes={}",
                env.kind, env.plain_bytes, env.recipients, env.cost_bytes
            );
        }
    }

    if let Some(ref payers) = traffic.payer_breakdown {
        out.push_str("    payers:\n");
        if let Some(ref sub) = payers.submitting_participant {
            let _ = writeln!(
                out,
                "      submitter      {}  request={}  response={}  total={}",
                sub.participant_id,
                sub.request_cost_bytes,
                sub.response_cost_bytes,
                sub.total_cost_bytes
            );
        }
        for conf in &payers.confirming_participants {
            let _ = writeln!(
                out,
                "      confirmer      {}  response={}",
                conf.participant_id, conf.response_cost_bytes
            );
        }
        for obs in &payers.observer_only_participants {
            let _ = writeln!(
                out,
                "      observer-only  {}  {} paid (+{} added to submitter)",
                obs.participant_id,
                obs.estimated_traffic_paid_bytes,
                obs.added_request_cost_to_submitter_bytes
            );
        }
    }

    if let Some(ref pvs) = traffic.prepared_vs_sequenced {
        let ratio = format_ratio_bps(pvs.ratio_bps);
        let _ = writeln!(
            out,
            "    preparedVsSequenced: prepared={}B  sequenced={}B  ratio={} ({} bps)",
            pvs.prepared_transaction_bytes, pvs.sequenced_request_cost_bytes, ratio, pvs.ratio_bps
        );
    }

    if let Some(ref hint) = traffic.workflow_pattern_hint {
        match hint {
            Json::String(text) if !text.is_empty() => {
                let _ = writeln!(out, "    workflowPatternHint: {text}");
            }
            Json::Null => {}
            other => {
                let canonical = canonicalize_json(other.clone());
                let _ = writeln!(out, "    workflowPatternHint: {canonical}");
            }
        }
    }
}

fn render_contention_section(out: &mut String, contention: &ContentionDiagnostics) {
    let risk = if contention.risk_level.is_empty() {
        "NONE"
    } else {
        contention.risk_level.as_str()
    };
    let _ = writeln!(
        out,
        "  Contention Hotspots (risk={risk}, count={}):",
        contention.hotspots.len()
    );
    if contention.hotspots.is_empty() {
        out.push_str("    (none)\n");
        return;
    }
    for spot in &contention.hotspots {
        let _ = writeln!(
            out,
            "    - [{}] {}  contract={}  template={}  access={}  refs={}",
            spot.severity,
            spot.code,
            spot.contract_id,
            spot.template_id,
            spot.access_kind,
            spot.reference_count
        );
        if !spot.mitigation.is_empty() {
            let _ = writeln!(out, "      mitigation: {}", spot.mitigation);
        }
    }
}

fn render_exposure_section(out: &mut String, exposure: &ExposureDiagnostics) {
    out.push_str("  Exposure Summary:\n");
    match exposure.unique_recipient_participants {
        Some(participants) => {
            let _ = writeln!(
                out,
                "    uniqueInformeeParties={}  uniqueRecipientParticipants={participants}",
                exposure.unique_informee_parties
            );
        }
        None => {
            let _ = writeln!(
                out,
                "    uniqueInformeeParties={}",
                exposure.unique_informee_parties
            );
        }
    }
    if !exposure.signatories.is_empty() {
        let _ = writeln!(out, "    signatories=[{}]", exposure.signatories.join(", "));
    }
    if !exposure.observers.is_empty() {
        let _ = writeln!(out, "    observers=[{}]", exposure.observers.join(", "));
    }
    if !exposure.choice_observers.is_empty() {
        let _ = writeln!(
            out,
            "    choiceObservers=[{}]",
            exposure.choice_observers.join(", ")
        );
    }
    if !exposure.observer_only_parties.is_empty() {
        let _ = writeln!(
            out,
            "    observerOnlyParties=[{}]",
            exposure.observer_only_parties.join(", ")
        );
    }
    if exposure.warnings.is_empty() {
        out.push_str("    warnings: (none)\n");
    } else {
        let _ = writeln!(out, "    warnings ({}):", exposure.warnings.len());
        for warn in &exposure.warnings {
            match warn {
                ExposureWarning::Structured(detail) => {
                    let sev = if detail.severity.is_empty() {
                        "WARN"
                    } else {
                        detail.severity.as_str()
                    };
                    let _ = writeln!(out, "      - [{sev}] {}: {}", detail.code, detail.message);
                }
                ExposureWarning::Message(msg) => {
                    let _ = writeln!(out, "      - {msg}");
                }
            }
        }
    }
}

fn render_scu_section(out: &mut String, scu: &ScuDiagnostics) {
    out.push_str("  SCU Diagnostics:\n");
    if !scu.package_id_selection_preference.is_empty() {
        let _ = writeln!(
            out,
            "    packageIdSelectionPreference=[{}]",
            scu.package_id_selection_preference.join(", ")
        );
    }
    if !scu.resolutions.is_empty() {
        let _ = writeln!(out, "    resolutions ({}):", scu.resolutions.len());
        for res in &scu.resolutions {
            let _ = writeln!(
                out,
                "      - cmd[{}] {} -> {}@{} ({})",
                res.command_index,
                res.requested_ref,
                res.package_name,
                res.resolved_version,
                res.resolution_reason
            );
        }
    }
    if scu.warnings.is_empty() {
        out.push_str("    warnings: (none)\n");
    } else {
        let _ = writeln!(out, "    warnings ({}):", scu.warnings.len());
        for warn in &scu.warnings {
            let sev = if warn.severity.is_empty() {
                "WARN"
            } else {
                warn.severity.as_str()
            };
            if let Some(ref msg) = warn.message {
                let _ = writeln!(out, "      - [{sev}] {}: {msg}", warn.code);
            } else {
                let tpl = warn.template.as_deref().unwrap_or("-");
                let src = warn.source_version.as_deref().unwrap_or("?");
                let dst = warn.target_version.as_deref().unwrap_or("?");
                let fields = warn.defined_optional_fields.join(", ");
                let _ = writeln!(
                    out,
                    "      - [{sev}] {}: template={tpl} {src}->{dst} fields=[{fields}]",
                    warn.code
                );
            }
        }
    }
}

fn render_routing_section(out: &mut String, routing: &RoutingDiagnostics) {
    out.push_str("  Routing Breakdown:\n");
    let _ = writeln!(
        out,
        "    routable={}  localParticipant={}  admissible=[{}]",
        routing.routable,
        routing.local_participant_id,
        routing.common_admissible_synchronizers.join(", ")
    );
    if let Some(ref code) = routing.official_error_code {
        let _ = writeln!(out, "    officialErrorCode={code}");
    }
    if !routing.valid_submitters.is_empty() {
        let _ = writeln!(
            out,
            "    validSubmitters=[{}]",
            routing.valid_submitters.join(", ")
        );
    }
    if !routing.failing_submitters.is_empty() {
        let _ = writeln!(
            out,
            "    failingSubmitters ({}):",
            routing.failing_submitters.len()
        );
        for fail in &routing.failing_submitters {
            let perm = fail.local_permission.as_deref().unwrap_or("NONE");
            let _ = writeln!(
                out,
                "      - {}  reason={}  localPermission={perm}",
                fail.party, fail.reason
            );
        }
    }
    for hint in &routing.remediation_hints {
        let _ = writeln!(out, "    hint: {hint}");
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        format_ratio_bps, inject_diagnose_options, parse_diagnostics, render_diagnostics_text,
        TrafficDiagnostics, DEFAULT_MAX_OBSERVERS, TRAFFIC_CONTROL_UNAVAILABLE_IDE_LEDGER,
    };

    #[test]
    fn format_ratio_bps_uses_pure_integer_math() {
        assert_eq!(format_ratio_bps(0), "0.00x");
        assert_eq!(format_ratio_bps(99), "0.00x");
        assert_eq!(format_ratio_bps(100), "0.01x");
        assert_eq!(format_ratio_bps(500), "0.05x");
        assert_eq!(format_ratio_bps(10_000), "1.00x");
        assert_eq!(format_ratio_bps(29_463), "2.94x");
        assert_eq!(format_ratio_bps(30_000), "3.00x");
        assert_eq!(format_ratio_bps(123_456), "12.34x");
    }

    #[test]
    fn inject_diagnose_options_sets_defaults_and_merges_cleanly() {
        let base = json!({
            "commands": [],
            "actAs": ["alice::1220"]
        });
        let injected = inject_diagnose_options(&base, None);
        // Original payload must not be mutated.
        assert!(base.get("diagnose").is_none());
        assert_eq!(
            injected["diagnose"],
            json!({
                "traffic": true,
                "contention": true,
                "exposure": true,
                "scu": true,
                "routing": true,
                "maxObservers": DEFAULT_MAX_OBSERVERS
            })
        );

        let custom = inject_diagnose_options(&base, Some(2));
        assert_eq!(custom["diagnose"]["maxObservers"], json!(2));

        // Existing user diagnose object: respect explicit false flags, fill missing, override maxObservers only when explicit.
        let with_existing = json!({
            "commands": [],
            "actAs": ["alice::1220"],
            "diagnose": {
                "scu": false,
                "maxObservers": 9
            }
        });
        let merged_keep = inject_diagnose_options(&with_existing, None);
        assert_eq!(merged_keep["diagnose"]["scu"], json!(false));
        assert_eq!(merged_keep["diagnose"]["traffic"], json!(true));
        assert_eq!(merged_keep["diagnose"]["maxObservers"], json!(9));

        let merged_override = inject_diagnose_options(&with_existing, Some(3));
        assert_eq!(merged_override["diagnose"]["scu"], json!(false));
        assert_eq!(merged_override["diagnose"]["maxObservers"], json!(3));
    }

    #[test]
    fn unavailable_in_ide_ledger_serializes_without_any_numeric_cost_fields() {
        let t = TrafficDiagnostics::unavailable_in_ide_ledger();
        let val = serde_json::to_value(&t).expect("serialize");
        assert_eq!(
            val,
            json!({ "trafficControl": TRAFFIC_CONTROL_UNAVAILABLE_IDE_LEDGER })
        );
    }

    #[test]
    fn parses_and_renders_full_s_diag_001_schema_in_text() {
        let raw = json!({
            "traffic": {
                "trafficControl": "on",
                "formulaVersion": "canton-3.7.2-event-cost-v1",
                "baseEventCost": 7,
                "readVsWriteScalingFactor": 200,
                "freeConfirmationResponses": false,
                "envelopes": [
                    { "kind": "encrypted_view", "plainBytes": 1728, "recipients": 2, "costBytes": 1797 }
                ],
                "payerBreakdown": {
                    "submittingParticipant": {
                        "participantId": "PAR::p1::1220",
                        "requestCostBytes": 2515,
                        "responseCostBytes": 417,
                        "totalCostBytes": 2932
                    },
                    "confirmingParticipants": [
                        { "participantId": "PAR::p2::1220", "responseCostBytes": 417 }
                    ],
                    "observerOnlyParticipants": [
                        {
                            "participantId": "PAR::p3::1220",
                            "estimatedTrafficPaidBytes": 0,
                            "addedRequestCostToSubmitterBytes": 34
                        }
                    ]
                },
                "preparedVsSequenced": {
                    "preparedTransactionBytes": 7410,
                    "sequencedRequestCostBytes": 2515,
                    "ratioBps": 29463
                }
            },
            "contention": {
                "riskLevel": "HIGH",
                "hotspots": [
                    {
                        "code": "CONSUMING_HOTSPOT",
                        "contractId": "00ab",
                        "templateId": "#my-app:Main:RegistryState",
                        "accessKind": "consuming",
                        "referenceCount": 2,
                        "severity": "HIGH",
                        "mitigation": "Split mutable state into per-party UTXO holdings."
                    }
                ]
            },
            "exposure": {
                "uniqueInformeeParties": 3,
                "uniqueRecipientParticipants": 3,
                "observerOnlyParties": ["Auditor::1220"],
                "warnings": [
                    {
                        "code": "WIDE_OBSERVER_EXPOSURE",
                        "severity": "MEDIUM",
                        "message": "Contract has 5 observers (threshold 5)"
                    }
                ]
            },
            "scu": {
                "packageIdSelectionPreference": [],
                "resolutions": [
                    {
                        "commandIndex": 0,
                        "requestedRef": "#app:Main:Asset",
                        "resolvedPackageId": "pkg2",
                        "packageName": "app",
                        "resolvedVersion": "0.2.0",
                        "resolutionReason": "highest_vetted_version_auto",
                        "coexistingVettedVersions": ["0.1.0", "0.2.0"]
                    }
                ],
                "warnings": [
                    {
                        "code": "SILENT_HIGHEST_VERSION_SELECTION",
                        "severity": "MEDIUM",
                        "message": "auto-selected 0.2.0"
                    }
                ]
            },
            "routing": {
                "routable": true,
                "localParticipantId": "PAR::p1::1220",
                "commonAdmissibleSynchronizers": ["sync::1220"],
                "validSubmitters": ["alice::1220"],
                "failingSubmitters": [],
                "remediationHints": []
            }
        });

        let parsed = parse_diagnostics(&raw).expect("parse diagnostics");
        let text = render_diagnostics_text(&parsed);
        assert!(text.contains("Traffic Breakdown:"), "{text}");
        assert!(
            text.contains("observer-only  PAR::p3::1220  0 paid (+34 added to submitter)"),
            "{text}"
        );
        assert!(text.contains("ratio=2.94x (29463 bps)"), "{text}");
        assert!(
            text.contains("Contention Hotspots (risk=HIGH, count=1):"),
            "{text}"
        );
        assert!(text.contains("CONSUMING_HOTSPOT"), "{text}");
        assert!(text.contains("Exposure Summary:"), "{text}");
        assert!(text.contains("WIDE_OBSERVER_EXPOSURE"), "{text}");
        assert!(text.contains("SCU Diagnostics:"), "{text}");
        assert!(text.contains("SILENT_HIGHEST_VERSION_SELECTION"), "{text}");
        assert!(text.contains("Routing Breakdown:"), "{text}");
        assert!(text.contains("routable=true"), "{text}");
    }
}
