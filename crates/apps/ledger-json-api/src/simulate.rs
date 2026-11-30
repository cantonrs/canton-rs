//! `POST /_simulate` — admin-protected, strictly read-only transaction pre-execution simulation
//! returning a deterministic [`SimulationReport`] (`S-SIM-003` + `S-SIM-004`).
//!
//! [CANTON-NOTE: INVARIANT] Zero-mutation guarantee (`S-A1`, `A5`):
//! - Interpretation runs against an ephemeral isolated read snapshot (`ExecutionService::read_snapshot_for_simulation`)
//!   constructed under brief `.read()` locks (never holding `v2_submit_lock` or ledger write locks across
//!   Daml-LF interpretation, so concurrent real submissions proceed freely under `SM-07`).
//! - Never mutates `obs(I)`, `ledger_end`, `completions`, `dedup_store`, `prepared_cache`, `submission_seq`,
//!   `contract_counter`, X-Ray counters, request-log stores, or sequencer batches.
//! - Admin JWT gate runs in `auth::admit` BEFORE `handle_http` is ever entered (`S-A7`, `SM-10`), and
//!   [`simulate_interpretation_calls`] is incremented strictly after request and cost-hint validation pass.
//! - All cost, size, engine, and limit numbers are pure `u64` integers (`A6`, zero floats).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};

use crate::cost_estimation::{
    estimate_submission_cost, mock_external_authorization, parse_cost_hints, plain_envelope_bytes,
    unsupported_algorithm, unsupported_algorithm_cause, CostHints, Estimate,
};
use crate::diagnostics::routing::{diagnose_service_routing, RoutingDiagnoseRequest};
use crate::diagnostics::traffic_contention::{
    build_simulation_diagnostics, fallback_detailed_envelopes, parse_diagnose_options,
    resolve_recipient_participants, DiagnoseOptions, DiagnosticsBuildInput, SimulationDiagnostics,
};
use crate::http::{HttpRequest, HttpResponse};
use crate::service::{ExecutionService, TransactionCommit};
use crate::sim_limits::{
    batch_envelopes_observed_bytes, evaluate_limits, LimitCheckEntry, LimitEvaluationInput,
    TrafficBalanceSnapshot,
};
use crate::sim_trace::{build_simulation_trace, parse_trace_option, SimulationTrace};
use crate::v2_commands::{
    bad_body, canton_error, dry_run_prepare_commands, enter_want_blob, events_json,
    transaction_format, transaction_json_for, Ev, Kind, Shape, StoredUpdate,
};
use prost::Message as _;

/// Deterministic transaction UUID used for isolated simulation dry-runs (never bumps `submission_seq`).
const SIM_TX_UUID: &str = "00000000-0000-4000-8000-000000000000";

/// Deterministic update identifier emitted in simulated `LEDGER_EFFECTS` transactions (`S-A6`).
const SIM_UPDATE_ID: &str = "12200000000000000000000000000000000000000000000000000000000000000000";

/// Deterministic RFC 3339 timestamp for simulated transaction metadata so reports excluding
/// `engine.evalMicros` are byte-identical across runs (`S-A6`).
const SIM_EPOCH_RFC3339: &str = "1970-01-01T00:00:00.000000Z";

/// Maximum number of commands permitted in a single `POST /_simulate` request (`RT-020`).
pub const MAX_SIMULATE_COMMANDS: usize = 128;

/// Process-wide count of admitted `POST /_simulate` interpretations started (`S-A7`, `SM-10`).
static SIMULATE_INTERPRETATION_CALLS: AtomicU64 = AtomicU64::new(0);

/// Returns the total number of `POST /_simulate` interpretations started after auth and request validation.
///
/// [CANTON-NOTE: INVARIANT] Unauthenticated (`401`), non-admin (`403`), and malformed (`400`) requests
/// never increment this counter (`delta == 0`, `SM-10`).
pub fn simulate_interpretation_calls() -> u64 {
    SIMULATE_INTERPRETATION_CALLS.load(Ordering::SeqCst)
}

/// Official Canton error details reported when a simulated submission would be rejected (`S-A3`, `S-A4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationError {
    pub category: u32,
    pub code: String,
    pub message: String,
}

/// Summary of a contract created during simulation (with deterministic temporary contract ID).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulatedCreated {
    pub contract_id: String,
    pub observers: Vec<String>,
    pub signatories: Vec<String>,
    pub template_id: String,
}

/// Summary of a contract archived during simulation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulatedArchived {
    pub contract_id: String,
    pub template_id: String,
}

/// Sub-transaction privacy view summary (`S-SIM-003`, `SM-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationView {
    pub index: u64,
    pub informees: Vec<String>,
}

/// Traffic cost estimate attached to an accepted simulation (`S-SIM-001` shared estimator, `S-A5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulatedCost {
    pub request: u64,
    pub response: u64,
    pub total: u64,
    pub traffic_control: String,
}

/// Confirmation request batch envelope sizing (`u64`, zero floats `A6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulationSize {
    pub envelopes: u64,
    pub request_envelope_bytes: u64,
}

/// Daml-LF evaluation metrics (`steps` is deterministic across runs; `evalMicros` is wall-clock elapsed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulationEngineStats {
    pub eval_micros: u64,
    pub steps: u64,
}

/// Structured report returned by `POST /_simulate` (`S-SIM-003` + `S-SIM-004`).
///
/// [CANTON-NOTE: INVARIANT] Fields are declared in alphabetical order of their serialized JSON keys
/// AND serialized through [`CanonicalJson`] (`BTreeMap`) so key order is 100% deterministic (`S-A6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationReport {
    pub archived: Vec<SimulatedArchived>,
    pub cost: Option<SimulatedCost>,
    pub created: Vec<SimulatedCreated>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<SimulationDiagnostics>,
    pub engine: SimulationEngineStats,
    pub error: Option<SimulationError>,
    pub limits: Vec<LimitCheckEntry>,
    pub outcome: String,
    pub size: SimulationSize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<SimulationTrace>,
    pub transaction: Option<Json>,
    pub views: Vec<SimulationView>,
}

/// Canonical JSON wrapper enforcing recursive `BTreeMap` key ordering independent of `serde_json` features.
#[derive(Serialize)]
#[serde(untagged)]
enum CanonicalJson {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<CanonicalJson>),
    Object(BTreeMap<String, CanonicalJson>),
}

impl CanonicalJson {
    fn from_value(v: Json) -> Self {
        match v {
            Json::Null => Self::Null,
            Json::Bool(b) => Self::Bool(b),
            Json::Number(n) => Self::Number(n),
            Json::String(s) => Self::String(s),
            Json::Array(items) => Self::Array(items.into_iter().map(Self::from_value).collect()),
            Json::Object(map) => {
                let mut sorted = BTreeMap::new();
                for (k, val) in map {
                    sorted.insert(k, Self::from_value(val));
                }
                Self::Object(sorted)
            }
        }
    }
}

/// Handles `POST /_simulate` after admin JWT admission (`auth::admit`).
pub fn handle_http(service: &ExecutionService, req: &HttpRequest) -> HttpResponse {
    let body: Json = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(_) => return bad_body("Invalid value for: body".to_string()),
    };
    if !body.is_object() {
        return bad_body("Invalid value for: body".to_string());
    }
    let (cmds, prefix) = match body.get("commands") {
        Some(inner) if inner.is_object() => (inner, "commands."),
        _ => (&body, ""),
    };
    let missing: Vec<String> = ["commands", "actAs"]
        .iter()
        .filter(|k| cmds.get(**k).is_none())
        .map(|k| format!("Missing required field at '{prefix}{k}'"))
        .collect();
    if !missing.is_empty() {
        return bad_body(format!("Invalid value for: body ({})", missing.join(", ")));
    }
    let Some(cmds_array) = cmds["commands"].as_array() else {
        return bad_body(format!(
            "Invalid value for: body (expected array at '{prefix}commands')"
        ));
    };
    if cmds_array.len() > MAX_SIMULATE_COMMANDS {
        return bad_body(format!(
            "Invalid value for: body ('{prefix}commands' length {} exceeds maximum {MAX_SIMULATE_COMMANDS})",
            cmds_array.len()
        ));
    }
    if !cmds["actAs"].is_array() {
        return bad_body(format!(
            "Invalid value for: body (expected array at '{prefix}actAs')"
        ));
    }
    // Validate `estimateTrafficCost` identically to `v2_interactive/prepare.rs` (`K-07`) BEFORE
    // incrementing the interpretation counter (`S-A7`, `SM-10`).
    let cost_hints = match parse_cost_hints(&body) {
        Ok(h) => h,
        Err(text) => return bad_body(text),
    };
    if let Some(name) = cost_hints.as_ref().and_then(unsupported_algorithm) {
        return canton_error(
            Kind::RequestCorrelated,
            400,
            "INVALID_FIELD",
            unsupported_algorithm_cause(name),
            8,
            3,
            json!([]),
        );
    }
    if let Err(resp) = crate::dedup::validate_period(cmds.get("deduplicationPeriod")) {
        return resp;
    }
    // Validate optional `"diagnose"` and `"trace"` BEFORE incrementing `SIMULATE_INTERPRETATION_CALLS` (`SM-10`, `F7`, `TR-04`).
    let diagnose_opts = match parse_diagnose_options(&body) {
        Ok(opts) => opts,
        Err(text) => return bad_body(text),
    };
    let trace_enabled = match parse_trace_option(&body) {
        Ok(enabled) => enabled,
        Err(text) => return bad_body(text),
    };

    // [CANTON-NOTE: DEFENSIVE] RT-020: Enforce finite simulation concurrency cap before taking a
    // snapshot or entering Daml-LF interpretation to prevent concurrent-clone OOM / writer starvation.
    let _sim_guard = match service.try_enter_simulation() {
        Ok(guard) => guard,
        Err(()) => {
            return HttpResponse::json(
                429,
                &json!({
                    "code": "SIMULATION_CONCURRENCY_LIMIT_EXCEEDED",
                    "cause": "Too many concurrent /_simulate requests in flight; retry shortly",
                    "errorCategory": 9,
                }),
            );
        }
    };

    SIMULATE_INTERPRETATION_CALLS.fetch_add(1, Ordering::SeqCst);
    service.observability.record_simulate_interpretation_call();

    let report = match run_simulation(
        service,
        &body,
        cmds,
        cost_hints.as_ref(),
        diagnose_opts.as_ref(),
        trace_enabled,
    ) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    let canonical = match serde_json::to_value(&report) {
        Ok(val) => CanonicalJson::from_value(val),
        Err(err) => {
            return HttpResponse::error_json(
                500,
                format!("failed to serialize simulation report: {err}"),
            );
        }
    };
    let encoded = match serde_json::to_vec(&canonical) {
        Ok(bytes) => bytes,
        Err(err) => {
            return HttpResponse::error_json(
                500,
                format!("failed to encode simulation report: {err}"),
            );
        }
    };
    let mut resp = HttpResponse::json(200, &Json::Null);
    resp.body = encoded;
    resp.headers
        .insert("Content-Length".into(), resp.body.len().to_string());
    resp
}

pub(crate) fn logical_synchronizer(id: &str) -> &str {
    match id.rsplit_once("::") {
        Some((prefix, tail)) if tail.contains('-') => prefix,
        _ => id,
    }
}

fn synchronizer_matches(active: &str, requested: &str) -> bool {
    active == requested || logical_synchronizer(active) == logical_synchronizer(requested)
}

fn extract_simulation_error(resp: &HttpResponse) -> SimulationError {
    if let Ok(val) = serde_json::from_slice::<Json>(&resp.body) {
        if let Some(code) = val.get("code").and_then(Json::as_str) {
            let category = val
                .get("errorCategory")
                .and_then(Json::as_u64)
                .and_then(|c| u32::try_from(c).ok())
                .unwrap_or(8);
            let message = val
                .get("cause")
                .and_then(Json::as_str)
                .or_else(|| val.get("message").and_then(Json::as_str))
                .unwrap_or("")
                .to_string();
            return SimulationError {
                category,
                code: code.to_string(),
                message,
            };
        }
    }
    let fallback_msg = String::from_utf8_lossy(&resp.body).into_owned();
    SimulationError {
        category: 8,
        code: "INVALID_ARGUMENT".to_string(),
        message: fallback_msg,
    }
}

fn rejected_report(
    error: SimulationError,
    steps: u64,
    eval_micros: u64,
    diagnostics: Option<SimulationDiagnostics>,
    trace: Option<SimulationTrace>,
) -> SimulationReport {
    SimulationReport {
        archived: Vec::new(),
        cost: None,
        created: Vec::new(),
        diagnostics,
        engine: SimulationEngineStats { eval_micros, steps },
        error: Some(error),
        limits: Vec::new(),
        outcome: "rejected".to_string(),
        size: SimulationSize {
            envelopes: 0,
            request_envelope_bytes: 0,
        },
        trace,
        transaction: None,
        views: Vec::new(),
    }
}

/// Formats a deterministic 138-character Canton V12 temporary contract ID (`00<64-hex>ca121220<64-hex>`).
///
/// [CANTON-NOTE: SEMANTICS] Matches Canton V12 contract ID grammar (`well_formed_contract_id`) and
/// `S-DX-005` `norm` literal recognition (`len >= 68`, starts with `"00"`, all hex) so `norm(report.transaction)`
/// alpha-normalizes nested contract IDs inside `createArgument`/`choiceArgument`/`exerciseResult` identically
/// to real submissions (`S-A2`, `S-A6`).
fn deterministic_temp_cid(index: u64) -> String {
    format!("00{index:064x}ca121220{index:064x}")
}

fn remap_json_cids(val: &mut Json, map: &BTreeMap<String, String>) {
    match val {
        Json::String(s) => {
            if let Some(to) = map.get(s.as_str()) {
                *s = to.clone();
            }
        }
        Json::Array(items) => {
            for item in items {
                remap_json_cids(item, map);
            }
        }
        Json::Object(obj) => {
            let old = std::mem::take(obj);
            for (mut k, mut v) in old {
                if let Some(to) = map.get(k.as_str()) {
                    k = to.clone();
                }
                remap_json_cids(&mut v, map);
                obj.insert(k, v);
            }
        }
        _ => {}
    }
}

fn remap_lf_value_cids(val: &mut lf_eval::Value, map: &BTreeMap<String, String>) {
    use lf_eval::Value as V;
    match val {
        V::ContractId(id) => {
            if let Some(to) = map.get(id.as_str()) {
                *id = to.clone();
            }
        }
        V::List(items) => {
            let updated: Vec<V> = items
                .iter()
                .map(|item| {
                    let mut copy = item.clone();
                    remap_lf_value_cids(&mut copy, map);
                    copy
                })
                .collect();
            *items = lf_eval::List::from(updated);
        }
        V::Optional(Some(inner))
        | V::Variant { value: inner, .. }
        | V::AnyException { payload: inner, .. }
        | V::Any { payload: inner, .. }
        | V::Iface { payload: inner, .. } => remap_lf_value_cids(inner, map),
        V::Record { fields, .. } | V::Struct(fields) => {
            for (_, v) in fields {
                remap_lf_value_cids(v, map);
            }
        }
        V::Map(entries) => {
            for (k, v) in entries {
                remap_lf_value_cids(k, map);
                remap_lf_value_cids(v, map);
            }
        }
        _ => {}
    }
}

fn build_temp_cid_map(events: &[Ev], commits: &[TransactionCommit]) -> BTreeMap<String, String> {
    let mut created_in_sim: BTreeSet<String> = BTreeSet::new();
    for ev in events {
        if ev.created {
            created_in_sim.insert(ev.contract.contract_id.clone());
        }
    }
    for commit in commits {
        for c in &commit.created_contracts {
            created_in_sim.insert(c.contract_id.clone());
        }
    }
    let mut remap: BTreeMap<String, String> = BTreeMap::new();
    let mut next_idx = 0u64;
    for ev in events {
        let cid = &ev.contract.contract_id;
        if created_in_sim.contains(cid) && !remap.contains_key(cid) {
            remap.insert(cid.clone(), deterministic_temp_cid(next_idx));
            next_idx = next_idx.saturating_add(1);
        }
    }
    for cid in &created_in_sim {
        if !remap.contains_key(cid) {
            remap.insert(cid.clone(), deterministic_temp_cid(next_idx));
            next_idx = next_idx.saturating_add(1);
        }
    }
    remap
}

fn remap_events(events: &[Ev], remap: &BTreeMap<String, String>) -> Vec<Ev> {
    events
        .iter()
        .map(|ev| {
            let mut copy = ev.clone();
            let was_created = remap.contains_key(&copy.contract.contract_id);
            if let Some(temp) = remap.get(&copy.contract.contract_id) {
                copy.contract.contract_id = temp.clone();
            }
            if was_created {
                copy.contract.created_at_micros = 0;
                copy.contract.created_event_blob.clear();
            }
            remap_json_cids(&mut copy.contract.json_payload, remap);
            remap_lf_value_cids(&mut copy.contract.payload_value, remap);
            if let Some(ref mut kv) = copy.contract.key_value {
                remap_lf_value_cids(kv, remap);
            }
            if let Some(ref mut ex) = copy.exercise {
                remap_json_cids(&mut ex.argument, remap);
                remap_json_cids(&mut ex.result, remap);
                if let Some(ref mut av) = ex.argument_value {
                    remap_lf_value_cids(av, remap);
                }
                if let Some(ref mut rv) = ex.result_value {
                    remap_lf_value_cids(rv, remap);
                }
            }
            copy
        })
        .collect()
}

fn collect_all_informees(events: &[Ev]) -> Vec<String> {
    let mut parties = BTreeSet::new();
    for ev in events {
        for p in &ev.contract.signatories {
            parties.insert(p.clone());
        }
        for p in &ev.contract.observers {
            parties.insert(p.clone());
        }
        if let Some(ex) = &ev.exercise {
            for p in &ex.acting {
                parties.insert(p.clone());
            }
            for p in &ex.choice_observers {
                parties.insert(p.clone());
            }
        }
    }
    parties.into_iter().collect()
}

fn event_informees(ev: &Ev) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for p in &ev.contract.signatories {
        set.insert(p.clone());
    }
    for p in &ev.contract.observers {
        set.insert(p.clone());
    }
    if let Some(ex) = &ev.exercise {
        for p in &ex.acting {
            set.insert(p.clone());
        }
        for p in &ex.choice_observers {
            set.insert(p.clone());
        }
    }
    set
}

fn build_views(events: &[Ev]) -> Vec<SimulationView> {
    let mut views = Vec::new();
    let mut stack: Vec<(u64, BTreeSet<String>)> = Vec::new();
    for ev in events {
        while let Some((last_desc, _)) = stack.last() {
            if ev.node <= *last_desc {
                break;
            }
            stack.pop();
        }
        let informees = event_informees(ev);
        let starts_new_view = match stack.last() {
            None => true,
            Some((_, parent_informees)) => parent_informees != &informees,
        };
        if starts_new_view {
            let index = u64::try_from(views.len()).unwrap_or(u64::MAX);
            views.push(SimulationView {
                index,
                informees: informees.iter().cloned().collect(),
            });
        }
        if let Some(ex) = &ev.exercise {
            stack.push((ex.last_descendant, informees));
        }
    }
    views
}

fn dedup_preserve_order(items: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        if !out.contains(item) {
            out.push(item.clone());
        }
    }
    out
}

fn build_created_and_archived(events: &[Ev]) -> (Vec<SimulatedCreated>, Vec<SimulatedArchived>) {
    let mut created = Vec::new();
    let mut archived = Vec::new();
    for ev in events {
        let template_id = ev.contract.template_id.to_string();
        if ev.created {
            let signatories = dedup_preserve_order(&ev.contract.signatories);
            let non_sig_obs: Vec<String> = ev
                .contract
                .observers
                .iter()
                .filter(|o| !signatories.contains(o))
                .cloned()
                .collect();
            let observers = dedup_preserve_order(&non_sig_obs);
            created.push(SimulatedCreated {
                contract_id: ev.contract.contract_id.clone(),
                observers,
                signatories,
                template_id,
            });
        } else if ev.exercise.as_ref().is_none_or(|x| x.consuming) {
            archived.push(SimulatedArchived {
                contract_id: ev.contract.contract_id.clone(),
                template_id,
            });
        }
    }
    (created, archived)
}

fn build_mock_external_auth(
    service: &ExecutionService,
    hints: &CostHints,
    act_as: &[String],
) -> Option<canton_proto::com::digitalasset::canton::protocol::v32::ExternalAuthorization> {
    let recorded = service
        .v2_state()
        .external_parties
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let parties: Vec<_> = act_as
        .iter()
        .map(|p| {
            (
                p.clone(),
                crate::external_keys::signing_keys(service, p, recorded.get(p)),
            )
        })
        .collect();
    mock_external_authorization(hints, &parties)
}

fn check_protocol_routing(
    service: &ExecutionService,
    act_as: &[String],
    read_as: &[String],
    informees: &[String],
    prescribed: Option<&str>,
) -> Option<SimulationError> {
    let committer = service.committer.read().ok().and_then(|c| c.clone())?;
    let views = committer.routing_views()?;
    if views.is_empty() {
        return None;
    }
    let prescribed_for_routing = prescribed.and_then(|req_sync| {
        if views
            .iter()
            .any(|v| synchronizer_matches(&v.synchronizer_id, req_sync))
        {
            Some(req_sync.to_string())
        } else if views.len() == 1
            && synchronizer_matches(&service.v2_state().synchronizer_id(), req_sync)
        {
            None
        } else {
            Some(req_sync.to_string())
        }
    });
    let diag = diagnose_service_routing(
        service,
        &RoutingDiagnoseRequest {
            act_as: act_as.to_vec(),
            read_as: read_as.to_vec(),
            informees: informees.to_vec(),
            prescribed_synchronizer_id: prescribed_for_routing,
        },
    );
    let routing = diag.get("routing")?;
    if routing.get("routable").and_then(Json::as_bool) == Some(true) {
        return None;
    }
    let code = routing
        .get("officialErrorCode")
        .and_then(Json::as_str)
        .unwrap_or("NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT")
        .to_string();
    let category = routing
        .get("officialErrorCategory")
        .and_then(Json::as_u64)
        .and_then(|c| u32::try_from(c).ok())
        .unwrap_or(match code.as_str() {
            "INVALID_PRESCRIBED_SYNCHRONIZER_ID" => 8,
            _ => 11,
        });
    let message = routing
        .get("remediationHints")
        .and_then(Json::as_array)
        .and_then(|arr| arr.first())
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| {
            "Not connected to a synchronizer on which this participant can submit for all submitters"
                .to_string()
        });
    Some(SimulationError {
        category,
        code,
        message,
    })
}

fn run_simulation(
    service: &ExecutionService,
    body: &Json,
    cmds: &Json,
    cost_hints: Option<&CostHints>,
    diagnose_opts: Option<&DiagnoseOptions>,
    trace_enabled: bool,
) -> Result<SimulationReport, HttpResponse> {
    let started = Instant::now();
    let act_as: Vec<String> = cmds["actAs"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let read_as_req: Vec<String> = cmds
        .get("readAs")
        .and_then(Json::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let command_id = cmds
        .get("commandId")
        .and_then(Json::as_str)
        .unwrap_or("simulate")
        .to_string();
    let synchronizer_req = cmds
        .get("synchronizerId")
        .or_else(|| body.get("synchronizerId"))
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let committer = service.committer.read().ok().and_then(|c| c.clone());
    let now_micros = crate::clock::now_micros();
    let empty_remap = BTreeMap::new();

    // Check prescribed synchronizer match before interpretation (matches `prepare.rs`).
    if let Some(req_sync) = synchronizer_req {
        let active_sync = service.v2_state().synchronizer_id();
        let committer_syncs: Vec<String> = committer
            .as_ref()
            .map(|c| {
                let mut ids: Vec<String> =
                    c.synchronizers().into_iter().map(|(_, id)| id).collect();
                if let Some(views) = c.routing_views() {
                    ids.extend(views.into_iter().map(|v| v.synchronizer_id));
                }
                ids
            })
            .unwrap_or_default();
        let known = synchronizer_matches(&active_sync, req_sync)
            || committer_syncs
                .iter()
                .any(|s| synchronizer_matches(s, req_sync));
        if !known {
            let diagnostics = diagnose_opts.map(|opts| {
                let traffic = committer
                    .as_ref()
                    .and_then(|c| c.traffic_cost_inputs(&act_as, now_micros));
                build_simulation_diagnostics(&DiagnosticsBuildInput {
                    options: opts,
                    service,
                    snapshot: service,
                    cmds_obj: cmds,
                    act_as: &act_as,
                    read_as: &read_as_req,
                    synchronizer_req,
                    is_accepted: false,
                    events: &[],
                    commits: &[],
                    cid_remap: &empty_remap,
                    committer: committer.as_deref(),
                    traffic: traffic.as_ref(),
                    detailed_envelopes: None,
                    report_request_cost: None,
                    report_response_cost: None,
                    prepared_transaction_bytes: None,
                    now_micros,
                })
            });
            let eval_micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            let err = SimulationError {
                category: 8,
                code: "INVALID_PRESCRIBED_SYNCHRONIZER_ID".to_string(),
                message: format!("The prescribed synchronizer '{req_sync}' is not connected"),
            };
            let trace = trace_enabled
                .then(|| build_simulation_trace(lf_eval::ExecutionTrace::default(), Some(&err)));
            return Ok(rejected_report(err, 0, eval_micros, diagnostics, trace));
        }
    }

    // Build isolated point-in-time read snapshot so zero write locks / `v2_submit_lock` are held
    // across Daml-LF interpretation (`SM-07`, `S-A1`).
    let snapshot = service
        .read_snapshot_for_simulation()
        .map_err(|e| HttpResponse::error_json(500, e.to_string()))?;

    // [CANTON-NOTE: DEFENSIVE] RT-020: Enforce a single cumulative CEK step limit and wall-clock
    // timeout across all commands and nested choices in this simulation request.
    let step_limit = service.simulate_step_limit();
    let timeout = std::time::Duration::from_millis(service.simulate_timeout_ms());
    let ((dry_res, captured_trace), steps_taken) =
        lf_eval::with_eval_budget(step_limit, timeout, || {
            if trace_enabled {
                let ((res, trace), steps) = lf_eval::measure_eval_steps(|| {
                    lf_eval::capture_execution_trace(|| {
                        dry_run_prepare_commands(&snapshot, cmds, SIM_TX_UUID)
                    })
                });
                ((res, Some(trace)), steps)
            } else {
                let (res, steps) = lf_eval::measure_eval_steps(|| {
                    dry_run_prepare_commands(&snapshot, cmds, SIM_TX_UUID)
                });
                ((res, None), steps)
            }
        });
    let eval_micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);

    let (events, commits, disclosed, read_as) = match dry_res {
        Ok(res) => res,
        Err(err_resp) => {
            let diagnostics = diagnose_opts.map(|opts| {
                let traffic = committer
                    .as_ref()
                    .and_then(|c| c.traffic_cost_inputs(&act_as, now_micros));
                build_simulation_diagnostics(&DiagnosticsBuildInput {
                    options: opts,
                    service,
                    snapshot: &snapshot,
                    cmds_obj: cmds,
                    act_as: &act_as,
                    read_as: &read_as_req,
                    synchronizer_req,
                    is_accepted: false,
                    events: &[],
                    commits: &[],
                    cid_remap: &empty_remap,
                    committer: committer.as_deref(),
                    traffic: traffic.as_ref(),
                    detailed_envelopes: None,
                    report_request_cost: None,
                    report_response_cost: None,
                    prepared_transaction_bytes: None,
                    now_micros,
                })
            });
            let sim_err = extract_simulation_error(&err_resp);
            let trace = captured_trace.map(|t| build_simulation_trace(t, Some(&sim_err)));
            return Ok(rejected_report(
                sim_err,
                steps_taken,
                eval_micros,
                diagnostics,
                trace,
            ));
        }
    };

    let all_informees = collect_all_informees(&events);
    if let Some(routing_err) =
        check_protocol_routing(service, &act_as, &read_as, &all_informees, synchronizer_req)
    {
        let diagnostics = diagnose_opts.map(|opts| {
            let traffic = committer
                .as_ref()
                .and_then(|c| c.traffic_cost_inputs(&act_as, now_micros));
            build_simulation_diagnostics(&DiagnosticsBuildInput {
                options: opts,
                service,
                snapshot: &snapshot,
                cmds_obj: cmds,
                act_as: &act_as,
                read_as: &read_as,
                synchronizer_req,
                is_accepted: false,
                events: &events,
                commits: &commits,
                cid_remap: &empty_remap,
                committer: committer.as_deref(),
                traffic: traffic.as_ref(),
                detailed_envelopes: None,
                report_request_cost: None,
                report_response_cost: None,
                prepared_transaction_bytes: None,
                now_micros,
            })
        });
        let trace = captured_trace.map(|t| build_simulation_trace(t, Some(&routing_err)));
        return Ok(rejected_report(
            routing_err,
            steps_taken,
            eval_micros,
            diagnostics,
            trace,
        ));
    }

    // Remap newly-created contracts to deterministic temp CIDs in first-seen pre-order (`S-A2`, `S-A6`).
    let cid_remap = build_temp_cid_map(&events, &commits);
    let remapped_events = remap_events(&events, &cid_remap);
    let (created, archived) = build_created_and_archived(&remapped_events);
    let views = build_views(&remapped_events);

    let sim_offset = snapshot
        .v2_state()
        .ledger_end
        .load(Ordering::SeqCst)
        .saturating_add(1);
    let stored_update = StoredUpdate {
        update_id: SIM_UPDATE_ID.to_string(),
        offset: sim_offset,
        command_id: command_id.clone(),
        effective_at: SIM_EPOCH_RFC3339.to_string(),
        events: remapped_events.clone(),
        at_micros: 0,
        external_transaction_hash: None,
        reassignment: None,
        topology: None,
        official: None,
        trace_parent: None,
        act_as: act_as.clone(),
    };
    let witnesses = match transaction_format(&snapshot, body) {
        Some((parties, _)) if !parties.is_empty() => parties,
        _ => collect_all_informees(&remapped_events),
    };
    let _blob_guard = enter_want_blob(false);
    let mut rendered_events = events_json(
        &snapshot,
        &stored_update,
        &witnesses,
        Shape::LedgerEffects,
        false,
    );
    for ev in &mut rendered_events {
        remap_json_cids(ev, &cid_remap);
    }
    let tx_json = transaction_json_for(&snapshot, &stored_update, rendered_events, &witnesses);

    // Query live committer read-only for traffic parameters, confirmation-request envelope sizing,
    // and synchronizer limits (`S-SIM-001` + `S-SIM-004` + `S-DIAG-001`).
    // [CANTON-NOTE: INVARIANT] Build the confirmation request ONCE so `report.cost.request`,
    // `report.size`, `report.limits`, and `diagnostics.traffic` share exact envelope bytes with
    // zero Zstd-salt drift (`DG1-01`, `DG1-02`, `F2`).
    let traffic = committer
        .as_ref()
        .and_then(|c| c.traffic_cost_inputs(&act_as, now_micros));
    let default_hints = CostHints::default();
    let effective_hints = cost_hints.unwrap_or(&default_hints);
    let detailed_protocol_envelopes = committer.as_ref().and_then(|c| {
        let mocks = build_mock_external_auth(service, effective_hints, &act_as);
        if let Some(res) = c.detailed_confirmation_request(&commits, &command_id, mocks.as_ref()) {
            res.map_err(|e| {
                crate::diag::diag_eprintln!(
                    "simulate: detailed confirmation request not built for sizing/cost: {e:?}"
                );
            })
            .ok()
        } else {
            let raw = c
                .priced_confirmation_request(&commits, &command_id, mocks.as_ref())
                .and_then(|res| {
                    res.map_err(|e| {
                        crate::diag::diag_eprintln!(
                            "simulate: confirmation request not built for sizing/cost: {e:?}"
                        );
                    })
                    .ok()
                })?;
            let all_participants =
                resolve_recipient_participants(service, &all_informees, synchronizer_req);
            Some(fallback_detailed_envelopes(&raw, &all_participants))
        }
    });
    let protocol_envelopes: Option<Vec<(usize, usize)>> = detailed_protocol_envelopes
        .as_ref()
        .map(|envs| envs.iter().map(|e| (e.size, e.recipients)).collect());
    let envelopes = protocol_envelopes.clone().unwrap_or_else(|| {
        crate::service::standalone_envelopes_for_commits(
            &commits,
            &snapshot.v2_state().synchronizer_id(),
            0,
        )
    });

    let size = SimulationSize {
        envelopes: u64::try_from(envelopes.len()).unwrap_or(u64::MAX),
        request_envelope_bytes: plain_envelope_bytes(&envelopes),
    };

    let traffic_control_label = if traffic.is_some() { "on" } else { "off" };
    let estimate = estimate_submission_cost(
        cost_hints,
        traffic.as_ref(),
        protocol_envelopes.as_deref(),
        String::new(),
    );
    let cost = match &estimate {
        Estimate::Made(e) => Some(SimulatedCost {
            request: e.request,
            response: e.response,
            total: e.total,
            traffic_control: traffic_control_label.to_string(),
        }),
        Estimate::Disabled | Estimate::RequestNotBuilt { .. } => None,
    };

    // For `L2`, if rate limiting is enforced while the caller disabled `cost`, estimate internally
    // using default hints so balance enforcement still catches traffic exhaustion (`§2.1`).
    let cost_total_for_limits = match &cost {
        Some(c) => c.total,
        None => match estimate_submission_cost(
            Some(&default_hints),
            traffic.as_ref(),
            protocol_envelopes.as_deref(),
            String::new(),
        ) {
            Estimate::Made(e) => e.total,
            Estimate::Disabled | Estimate::RequestNotBuilt { .. } => 0,
        },
    };

    let content_lens: Vec<usize> = envelopes.iter().map(|(sz, _)| *sz).collect();
    let observed_request_bytes = batch_envelopes_observed_bytes(&content_lens);
    let limit_input = if let Some(ctx) = committer
        .as_ref()
        .and_then(|c| c.simulation_limit_context(now_micros))
    {
        LimitEvaluationInput {
            max_request_size: ctx.max_request_size,
            observed_request_bytes,
            enforce_rate_limiting: ctx.enforce_rate_limiting,
            cost_total: cost_total_for_limits,
            traffic_balance: ctx.traffic_balance,
        }
    } else {
        let enforce_rate_limiting = service.traffic_enforcement_enabled();
        let traffic_balance = if enforce_rate_limiting {
            let participant_id = service.v2_state().participant_id();
            let avail = crate::v2_traffic::available_account_traffic(service, &participant_id);
            TrafficBalanceSnapshot {
                base_available: avail,
                extra_purchased: 0,
                extra_consumed: 0,
            }
        } else {
            TrafficBalanceSnapshot::default()
        };
        LimitEvaluationInput {
            max_request_size: None,
            observed_request_bytes,
            enforce_rate_limiting,
            cost_total: cost_total_for_limits,
            traffic_balance,
        }
    };
    let limits = evaluate_limits(&limit_input);

    let diagnostics = diagnose_opts.map(|opts| {
        let prepared_bytes =
            if opts.traffic && traffic.is_some() && detailed_protocol_envelopes.is_some() {
                let sync_id = synchronizer_req
                    .map(String::from)
                    .unwrap_or_else(|| snapshot.v2_state().synchronizer_id());
                let prepared = crate::v2_interactive::prepare_tree_from_commits(
                    &snapshot,
                    &commits,
                    &disclosed,
                    &act_as,
                    &command_id,
                    &sync_id,
                    SIM_TX_UUID,
                    None,
                    None,
                );
                Some(u64::try_from(prepared.encoded_len()).unwrap_or(u64::MAX))
            } else {
                None
            };
        build_simulation_diagnostics(&DiagnosticsBuildInput {
            options: opts,
            service,
            snapshot: &snapshot,
            cmds_obj: cmds,
            act_as: &act_as,
            read_as: &read_as,
            synchronizer_req,
            is_accepted: true,
            events: &remapped_events,
            commits: &commits,
            cid_remap: &cid_remap,
            committer: committer.as_deref(),
            traffic: traffic.as_ref(),
            detailed_envelopes: detailed_protocol_envelopes.as_deref(),
            report_request_cost: cost.as_ref().map(|c| c.request),
            report_response_cost: cost.as_ref().map(|c| c.response),
            prepared_transaction_bytes: prepared_bytes,
            now_micros,
        })
    });

    let trace = captured_trace.map(|t| build_simulation_trace(t, None));

    Ok(SimulationReport {
        archived,
        cost,
        created,
        diagnostics,
        engine: SimulationEngineStats {
            eval_micros,
            steps: steps_taken,
        },
        error: None,
        limits,
        outcome: "accepted".to_string(),
        size,
        trace,
        transaction: Some(tx_json),
        views,
    })
}
