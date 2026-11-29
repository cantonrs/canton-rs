//! Pre-execution transaction simulation CLI (`canton-rs simulate`, `S-SIM-003` + `S-SIM-004`).
//!
//! [CANTON-NOTE: INVARIANT] This command is strictly read-only (`POST /_simulate`) and enforces:
//! - Axiom `A4` + `S-SIM-004` exit codes:
//!   - `0` (`EXIT_OK`): `outcome == "accepted"` and no `limits` entry has `verdict == "exceeds"`.
//!   - `3` (`EXIT_MISMATCH`): `outcome == "rejected"` or any `limits` entry has `verdict == "exceeds"`.
//!   - `2` (`EXIT_PREFLIGHT`): invalid CLI args, missing/unreadable/oversized/invalid `--commands`,
//!     non-object JSON payload, unresolved instance/endpoint, invalid explicit token args, or HTTP `400`.
//!   - `1` (`EXIT_INTERNAL`): HTTP connection/transport error, non-`200` server error (`401`/`403`/`500`),
//!     or unparseable/invalid response JSON.
//! - Axiom `A6`: all cost, size, engine, and limit quantities are unsigned integers (`u64`), never floats.
//! - Token hygiene: bearer tokens resolved from `--token-file`, `--token-env`, or loopback `--dev-auth`
//!   are forwarded only in `Authorization: Bearer <token>` and scrubbed from all error messages.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::fs::File;
use std::io::{self, Read};
use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::commands::exit_code::{
    decode_exit, exit_with_message, silent_exit, EXIT_INTERNAL, EXIT_MISMATCH, EXIT_OK,
    EXIT_PREFLIGHT,
};
use crate::commands::json_http;
use crate::commands::simulate_diag::{
    has_contention_hotspots, inject_diagnose_options, render_diagnostics_value_text,
};
use crate::commands::simulate_record::{
    execute_simulate_subcommand, record_simulation_run, resolve_record_dir, RecordRunSpec,
    SimulateSubcommand,
};
use crate::commands::simulate_view::{
    execute_simulate_export, execute_simulate_tui, SimulateExportArgs, SimulateTuiArgs,
};
use crate::commands::supervisor::creds::ExplicitTokenArgs;
use crate::commands::supervisor::query::{
    resolve_query_auth, resolve_query_endpoint, EndpointTarget,
};
use crate::commands::supervisor::tx_explain::{
    build_visibility_matrix_from_simulation_with_stakeholders, fetch_simulation_stakeholders,
    render_visibility_value_text,
};

/// Maximum JSON payload accepted via `--commands` (64 MiB, matching `json_http` response cap).
const MAX_COMMANDS_INPUT_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum error snippet length printed to stderr after scrubbing secrets.
const MAX_ERROR_DETAIL_CHARS: usize = 512;

/// Output format for `canton-rs simulate`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum SimulateFormatArg {
    #[default]
    Text,
    Json,
}

/// Combined subcommands under `canton-rs simulate` (`S-SIM-011` + `S-SIM-012`).
#[derive(Subcommand, Debug, Clone)]
pub enum SimulateCliSubcommand {
    /// Recorded `.simrun/1` subcommands (`list`, `show`, `rerun`).
    #[command(flatten)]
    Record(SimulateSubcommand),

    /// Interactive 5-tab TUI viewer for a `.simrun/1` bundle or `--live` simulation (`S-SIM-012`).
    Tui(SimulateTuiArgs),

    /// Export a verified `.simrun/1` bundle to a single zero-network offline HTML file (`S-SIM-012`).
    Export(SimulateExportArgs),
}

/// CLI arguments for `canton-rs simulate` (`S-SIM-003` + `S-SIM-011` + `S-SIM-012`).
#[derive(Args, Debug, Clone)]
pub struct SimulateArgs {
    /// Subcommands (`list`, `show`, `rerun`, `tui`, `export`).
    #[command(subcommand)]
    pub action: Option<SimulateCliSubcommand>,

    /// Named supervisor instance registered via `canton-rs daemon` (`S-DX-003`).
    #[arg(long)]
    pub name: Option<String>,

    /// Explicit supervisor state directory (cannot be combined with `--name`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Target participant service name within the instance (e.g. `participant1`).
    #[arg(long)]
    pub participant: Option<String>,

    /// Explicit Participant Ledger JSON API base URL (`http://<host>:<port>`).
    #[arg(long)]
    pub url: Option<String>,

    /// Fork a snapshot bundle (`S-DX-004`) into an ephemeral isolated instance and simulate against it (`S-SIM-009`).
    #[arg(long, value_name = "PATH")]
    pub from_snapshot: Option<PathBuf>,

    /// Sequential JSONL command bundles submitted to the ephemeral snapshot fork before simulating `--commands` (`S-SIM-009`).
    #[arg(long, value_name = "FILE")]
    pub steps: Option<PathBuf>,

    /// Read bearer JWT from a file path (mutually exclusive with `--token-env`).
    #[arg(long)]
    pub token_file: Option<PathBuf>,

    /// Read bearer JWT from an environment variable (mutually exclusive with `--token-file`).
    #[arg(long)]
    pub token_env: Option<String>,

    /// Path to JSON commands payload file, or `-` to read from stdin.
    #[arg(long)]
    pub commands: Option<String>,

    /// Output format (`text` or `json`).
    #[arg(long, value_enum, default_value_t = SimulateFormatArg::Text)]
    pub format: SimulateFormatArg,

    /// Request `S-DIAG-001`/`002`/`004` diagnostics (traffic, contention, exposure, SCU, routing).
    #[arg(long, default_value_t = false)]
    pub diagnose: bool,

    /// Exit `3` (`EXIT_MISMATCH`) if any contention hotspot is reported (implies `--diagnose`).
    #[arg(long, default_value_t = false)]
    pub fail_on_contention: bool,

    /// Observer count threshold for `WIDE_OBSERVER_EXPOSURE` warnings (default: `5`; must be >= 1).
    #[arg(long)]
    pub max_observers: Option<u64>,

    /// Record an immutable `.simrun/1` execution bundle (defaults to `<state-dir>/simruns/`).
    #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "DIR")]
    pub record: Option<String>,

    /// Include raw contract arguments/results in recorded `.simrun/1` bundles (default: redacted).
    #[arg(long, default_value_t = false)]
    pub include_payload: bool,

    /// Request `S-SIM-006` Daml-LF execution trace (`"trace": true` in `POST /_simulate`).
    #[arg(long, default_value_t = false)]
    pub trace: bool,

    /// Compute and render the `S-SIM-007` 6-reason transaction visibility matrix.
    #[arg(long, default_value_t = false)]
    pub visibility: bool,
}

/// Simulation verdict returned by `POST /_simulate`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SimulationOutcome {
    Accepted,
    Rejected,
}

impl SimulationOutcome {
    /// Uppercase label for human-readable text output.
    pub const fn display_label(self) -> &'static str {
        match self {
            Self::Accepted => "ACCEPTED",
            Self::Rejected => "REJECTED",
        }
    }
}

/// Official Canton error details populated when `outcome == "rejected"`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulationError {
    pub category: u64,
    pub code: String,
    pub message: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Created contract summary row in `SimulationReport.created`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulationCreatedEntry {
    pub contract_id: String,
    #[serde(default)]
    pub observers: Vec<String>,
    #[serde(default)]
    pub signatories: Vec<String>,
    pub template_id: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Archived contract summary row in `SimulationReport.archived`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulationArchivedEntry {
    pub contract_id: String,
    pub template_id: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Sub-transaction view summary row in `SimulationReport.views`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulationViewEntry {
    pub index: u64,
    #[serde(default)]
    pub informees: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Whether synchronizer traffic control was enabled during cost estimation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrafficControlState {
    On,
    Off,
}

impl TrafficControlState {
    /// Lowercase text representation matching serialized JSON.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

impl fmt::Display for TrafficControlState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Integer traffic cost estimate in `SimulationReport.cost` (`A6`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulationCost {
    pub request: u64,
    pub response: u64,
    pub total: u64,
    pub traffic_control: TrafficControlState,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Confirmation request batch sizing in `SimulationReport.size` (`A6`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulationSize {
    pub envelopes: u64,
    pub request_envelope_bytes: u64,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Daml-LF evaluation metrics in `SimulationReport.engine` (`A6`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulationEngine {
    pub eval_micros: u64,
    pub steps: u64,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Verdict of one synchronizer limit check (`S-SIM-004`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SimulationLimitVerdict {
    #[serde(rename = "ok")]
    Ok,
    #[serde(rename = "exceeds")]
    Exceeds,
    #[serde(rename = "not-enforced")]
    NotEnforced,
}

impl SimulationLimitVerdict {
    /// Canonical lowercase label matching `sim_limits::LimitVerdict`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Exceeds => "exceeds",
            Self::NotEnforced => "not-enforced",
        }
    }
}

impl fmt::Display for SimulationLimitVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One row of `SimulationReport.limits` (`S-SIM-004`).
///
/// [CANTON-NOTE: SEMANTICS] `name` is optional so both full `sim_limits::LimitCheckEntry` payloads
/// and minimal `{ id, limit, observed, verdict }` payloads deserialize cleanly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulationLimitEntry {
    pub id: String,
    pub limit: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub observed: u64,
    pub verdict: SimulationLimitVerdict,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Complete `POST /_simulate` response contract (`S-SIM-003` + `S-SIM-004` + `S-DIAG-001` + `S-SIM-006/007`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulationReport {
    #[serde(default)]
    pub archived: Vec<SimulationArchivedEntry>,
    #[serde(default)]
    pub cost: Option<SimulationCost>,
    #[serde(default)]
    pub created: Vec<SimulationCreatedEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<Json>,
    pub engine: SimulationEngine,
    #[serde(default)]
    pub error: Option<SimulationError>,
    #[serde(default)]
    pub limits: Vec<SimulationLimitEntry>,
    pub outcome: SimulationOutcome,
    pub size: SimulationSize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<Json>,
    #[serde(default)]
    pub transaction: Option<Json>,
    #[serde(default)]
    pub views: Vec<SimulationViewEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<Json>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Json>,
}

/// Returns `true` iff any entry in `limits` has `verdict == "exceeds"`.
pub fn has_exceeded_limit(limits: &[SimulationLimitEntry]) -> bool {
    limits
        .iter()
        .any(|entry| entry.verdict == SimulationLimitVerdict::Exceeds)
}

/// Builds the mandatory single-line first-line warning banner when any limit has `verdict == "exceeds"` (`S-SIM-004`).
pub fn exceeded_limits_warning_line(limits: &[SimulationLimitEntry]) -> Option<String> {
    let parts: Vec<String> = limits
        .iter()
        .filter(|entry| entry.verdict == SimulationLimitVerdict::Exceeds)
        .map(
            |entry| match entry.name.as_deref().filter(|s| !s.is_empty()) {
                Some(name) => format!(
                    "{} ({name}) observed={} > limit={}",
                    entry.id, entry.observed, entry.limit
                ),
                None => format!(
                    "{} observed={} > limit={}",
                    entry.id, entry.observed, entry.limit
                ),
            },
        )
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(format!(
            "WARNING: synchronizer limit exceeded: {}",
            parts.join("; ")
        ))
    }
}

/// Computes the exact CLI exit code (`0` or `3`) for a valid `SimulationReport` (`A4` + `S-SIM-004`).
pub fn determine_exit_code(report: &SimulationReport) -> i32 {
    if report.outcome == SimulationOutcome::Accepted && !has_exceeded_limit(&report.limits) {
        EXIT_OK
    } else {
        EXIT_MISMATCH
    }
}

/// Computes the CLI exit code (`0` or `3`), additionally failing with `EXIT_MISMATCH` (`3`) when
/// `fail_on_contention` is enabled and `diagnostics.contention.hotspots` is non-empty (`S-DIAG-001`).
pub fn determine_exit_code_with_options(
    report: &SimulationReport,
    fail_on_contention: bool,
) -> i32 {
    if determine_exit_code(report) != EXIT_OK {
        return EXIT_MISMATCH;
    }
    if fail_on_contention && has_contention_hotspots(report) {
        return EXIT_MISMATCH;
    }
    EXIT_OK
}

/// Recursively sorts all JSON object keys in deterministic `BTreeMap` order (`A1`).
pub fn canonicalize_json(value: Json) -> Json {
    match value {
        Json::Object(map) => {
            let sorted: BTreeMap<String, Json> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_json(v)))
                .collect();
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Json::Object(out)
        }
        Json::Array(items) => Json::Array(items.into_iter().map(canonicalize_json).collect()),
        other => other,
    }
}

/// Renders `SimulationReport` as deterministic pretty-printed JSON with `BTreeMap` key order (`A1`).
pub fn render_report_json(report: &SimulationReport) -> Result<String, String> {
    let value = serde_json::to_value(report).map_err(|e| e.to_string())?;
    let canonical = canonicalize_json(value);
    serde_json::to_string_pretty(&canonical).map_err(|e| e.to_string())
}

/// Renders `SimulationReport` as human-readable text.
///
/// [CANTON-NOTE: INVARIANT] Per `S-SIM-004` line 377, if ANY limit has `verdict == "exceeds"`,
/// the VERY FIRST LINE MUST start with `WARNING: synchronizer limit exceeded: ...`.
pub fn render_report_text(report: &SimulationReport) -> String {
    let mut out = String::new();
    if let Some(warning) = exceeded_limits_warning_line(&report.limits) {
        out.push_str(&warning);
        out.push('\n');
    }

    out.push_str(&format!("Outcome : {}\n", report.outcome.display_label()));

    if let Some(ref err) = report.error {
        out.push_str(&format!(
            "Error   : {} (category={}): {}\n",
            err.code, err.category, err.message
        ));
    }

    out.push_str(&format!("Created : {}\n", report.created.len()));
    for entry in &report.created {
        out.push_str(&format!(
            "  - {}  {}  signatories=[{}]  observers=[{}]\n",
            entry.contract_id,
            entry.template_id,
            entry.signatories.join(", "),
            entry.observers.join(", "),
        ));
    }

    out.push_str(&format!("Archived: {}\n", report.archived.len()));
    for entry in &report.archived {
        out.push_str(&format!(
            "  - {}  {}\n",
            entry.contract_id, entry.template_id
        ));
    }

    out.push_str(&format!("Views   : {}\n", report.views.len()));
    for view in &report.views {
        out.push_str(&format!(
            "  - view[{}]  informees=[{}]\n",
            view.index,
            view.informees.join(", "),
        ));
    }

    match &report.cost {
        Some(cost) => {
            out.push_str(&format!(
                "Cost    : request={} response={} total={} (trafficControl: {})\n",
                cost.request, cost.response, cost.total, cost.traffic_control
            ));
        }
        None => {
            out.push_str("Cost    : none\n");
        }
    }

    out.push_str(&format!(
        "Size    : requestEnvelopeBytes={} envelopes={}\n",
        report.size.request_envelope_bytes, report.size.envelopes
    ));
    out.push_str(&format!(
        "Engine  : steps={} evalMicros={}\n",
        report.engine.steps, report.engine.eval_micros
    ));

    if report.limits.is_empty() {
        out.push_str("Limits  : (none)\n");
    } else {
        out.push_str("Limits  :\n");
        for entry in &report.limits {
            let name = entry.name.as_deref().unwrap_or("-");
            out.push_str(&format!(
                "  {}  {}  observed={}  limit={}  verdict={}\n",
                entry.id, name, entry.observed, entry.limit, entry.verdict
            ));
        }
    }

    if let Some(ref diag) = report.diagnostics {
        if !diag.is_null() {
            out.push_str(&render_diagnostics_value_text(diag));
        }
    }

    if let Some(ref trace) = report.trace {
        if !trace.is_null() {
            out.push_str(&render_trace_value_text(trace));
        }
    }

    if let Some(ref vis) = report.visibility {
        if !vis.is_null() {
            out.push_str(&render_visibility_value_text(vis));
        }
    }

    out
}

/// Injects `"trace": true` into a cloned `POST /_simulate` request body without mutating `payload`.
pub fn inject_trace_option(payload: &Json) -> Json {
    let mut cloned = payload.clone();
    if let Some(root) = cloned.as_object_mut() {
        root.insert("trace".to_string(), Json::Bool(true));
    }
    cloned
}

/// Computes and attaches the `S-SIM-007` 6-reason [`VisibilityMatrix`] onto `report.visibility`
/// using only in-report metadata (offline).
#[cfg(test)]
pub fn attach_visibility_matrix(report: &mut SimulationReport) -> Result<(), String> {
    if let Some(matrix) =
        crate::commands::supervisor::tx_explain::build_visibility_matrix_from_simulation(report)
    {
        let val = serde_json::to_value(&matrix).map_err(|e| e.to_string())?;
        report.visibility = Some(canonicalize_json(val));
    }
    Ok(())
}

/// Computes and attaches the `S-SIM-007` 6-reason [`VisibilityMatrix`] onto `report.visibility`,
/// performing best-effort read-only `POST /v2/contracts/contract-by-id` stakeholder lookups for
/// pre-existing exercised contracts (`E-A3`).
pub fn attach_visibility_matrix_with_endpoint(
    report: &mut SimulationReport,
    ep: &EndpointTarget,
    token: Option<&str>,
) -> Result<(), String> {
    let external_stakeholders = fetch_simulation_stakeholders(ep, token, report);
    if let Some(matrix) =
        build_visibility_matrix_from_simulation_with_stakeholders(report, &external_stakeholders)
    {
        let val = serde_json::to_value(&matrix).map_err(|e| e.to_string())?;
        report.visibility = Some(canonicalize_json(val));
    }
    Ok(())
}

fn format_trace_path(val: Option<&Json>) -> String {
    match val {
        Some(Json::Array(items)) => {
            let parts: Vec<String> = items
                .iter()
                .map(|v| v.as_u64().map_or_else(|| v.to_string(), |n| n.to_string()))
                .collect();
            format!("[{}]", parts.join(","))
        }
        Some(Json::String(s)) => s.clone(),
        _ => "[]".to_string(),
    }
}

fn format_trace_location(val: Option<&Json>) -> Option<String> {
    let obj = val?.as_object()?;
    let module = obj.get("module").and_then(Json::as_str).unwrap_or("?");
    let line = obj.get("line").and_then(Json::as_u64)?;
    let col = obj.get("column").and_then(Json::as_u64).unwrap_or(0);
    Some(format!("{module}:{line}:{col}"))
}

fn format_trace_authorization(val: Option<&Json>) -> String {
    match val {
        Some(Json::String(s)) => s.clone(),
        Some(Json::Object(obj)) => {
            if let Some(missing) = obj.get("missing").and_then(Json::as_array) {
                let parties: Vec<&str> = missing.iter().filter_map(Json::as_str).collect();
                format!("missing:[{}]", parties.join(", "))
            } else {
                "unknown".to_string()
            }
        }
        _ => "-".to_string(),
    }
}

/// Renders a `SimulationReport.trace` JSON object into deterministic human-readable text (`S-SIM-006`).
pub fn render_trace_value_text(raw: &Json) -> String {
    if raw.is_null() {
        return String::new();
    }
    let Some(obj) = raw.as_object() else {
        let canonical = canonicalize_json(raw.clone());
        return serde_json::to_string_pretty(&canonical)
            .map(|p| format!("Trace   :\n{p}\n"))
            .unwrap_or_default();
    };
    let Some(nodes) = obj.get("nodes").and_then(Json::as_array) else {
        let canonical = canonicalize_json(raw.clone());
        return serde_json::to_string_pretty(&canonical)
            .map(|p| format!("Trace   :\n{p}\n"))
            .unwrap_or_default();
    };

    let mut out = String::from("Trace   :\n");
    if let Some(failure) = obj.get("failure").filter(|v| !v.is_null()) {
        let kind = failure
            .get("kind")
            .and_then(Json::as_str)
            .unwrap_or("error");
        let path = format_trace_path(failure.get("path"));
        let msg = failure.get("message").and_then(Json::as_str).unwrap_or("");
        match format_trace_location(failure.get("location")) {
            Some(loc) => {
                let _ = writeln!(out, "  Failure : {kind} at path={path} ({loc}): {msg}");
            }
            None => {
                let _ = writeln!(out, "  Failure : {kind} at path={path}: {msg}");
            }
        }
    }

    let _ = writeln!(out, "  Nodes ({}):", nodes.len());
    for node in nodes {
        let path = format_trace_path(node.get("path"));
        let kind = node.get("kind").and_then(Json::as_str).unwrap_or("unknown");
        let ledger_event = node.get("ledgerEvent").and_then(Json::as_bool);
        let tpl = node.get("templateId").and_then(Json::as_str).unwrap_or("-");
        let choice = node.get("choice").and_then(Json::as_str);
        let inc = node
            .pointer("/steps/inclusive")
            .and_then(Json::as_u64)
            .unwrap_or(0);
        let exc = node
            .pointer("/steps/exclusive")
            .and_then(Json::as_u64)
            .unwrap_or(0);
        let auth = format_trace_authorization(node.get("authorization"));
        let _ = write!(out, "    - path={path}  kind={kind}");
        if let Some(is_ledger) = ledger_event {
            let _ = write!(out, "  ledgerEvent={is_ledger}");
        }
        let _ = write!(out, "  template={tpl}");
        if let Some(ch) = choice {
            let _ = write!(out, "  choice={ch}");
        }
        let _ = write!(out, "  steps=(inc={inc}, exc={exc})  auth={auth}");
        if let Some(loc) = format_trace_location(node.get("location")) {
            let _ = write!(out, "  loc={loc}");
        }
        out.push('\n');
    }
    out
}

fn read_bounded(mut reader: impl Read, source_label: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take(MAX_COMMANDS_INPUT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("cannot read --commands {source_label}: {e}"),
            )
        })?;
    if bytes.len() as u64 > MAX_COMMANDS_INPUT_BYTES {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "--commands {source_label} exceeds maximum size ({MAX_COMMANDS_INPUT_BYTES} bytes)"
            ),
        ));
    }
    Ok(bytes)
}

/// Parses raw command JSON bytes and enforces that the payload is a JSON object (`EXIT_PREFLIGHT`).
pub fn parse_commands_payload(bytes: &[u8], source_label: &str) -> Result<Json, String> {
    let value: Json = serde_json::from_slice(bytes).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("invalid JSON in --commands {source_label}: {e}"),
        )
    })?;
    if !value.is_object() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("--commands {source_label} must be a JSON object"),
        ));
    }
    Ok(value)
}

pub(crate) fn load_commands_payload(spec: &str) -> Result<Json, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "--commands path must not be empty",
        ));
    }
    if trimmed == "-" {
        let stdin = io::stdin();
        let bytes = read_bounded(stdin.lock(), "stdin")?;
        return parse_commands_payload(&bytes, "stdin");
    }
    let file = File::open(trimmed).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("cannot open --commands file '{trimmed}': {e}"),
        )
    })?;
    let bytes = read_bounded(file, &format!("'{trimmed}'"))?;
    parse_commands_payload(&bytes, &format!("'{trimmed}'"))
}

/// Replaces any exact occurrence of `token` with `****` and caps the message length.
///
/// [CANTON-NOTE: DEFENSIVE] Scrubbing runs BEFORE truncation so a secret that straddles the
/// truncation boundary can never leak a partial prefix into stderr.
pub fn scrub_and_truncate(msg: &str, token: Option<&str>) -> String {
    let scrubbed = match token.filter(|t| !t.is_empty()) {
        Some(secret) => msg.replace(secret, "****"),
        None => msg.to_string(),
    };
    let mut chars = scrubbed.chars();
    let truncated: String = chars.by_ref().take(MAX_ERROR_DETAIL_CHARS).collect();
    if chars.next().is_some() {
        format!("{truncated}...")
    } else {
        truncated
    }
}

pub(crate) fn ensure_exit_code(err: String, code: i32, token: Option<&str>) -> String {
    let (_existing, decoded) = decode_exit(&err);
    let clean = scrub_and_truncate(decoded.unwrap_or(&err), token);
    exit_with_message(code, clean)
}

/// Executes `canton-rs simulate` (`S-SIM-003` + `S-SIM-004` + `S-SIM-011` + `S-SIM-012`).
pub fn execute_simulate(args: SimulateArgs) -> Result<(), String> {
    if let Some(sub) = args.action {
        return match sub {
            SimulateCliSubcommand::Record(rec) => execute_simulate_subcommand(rec),
            SimulateCliSubcommand::Tui(tui_args) => execute_simulate_tui(tui_args),
            SimulateCliSubcommand::Export(exp_args) => execute_simulate_export(exp_args),
        };
    }

    // [CANTON-NOTE: INVARIANT] Validate local inputs and parse `--commands` BEFORE resolving
    // endpoints, creating temp dirs, or opening any TCP socket so invalid inputs exit `2` cleanly.
    if args.from_snapshot.is_some() {
        if args.name.is_some() || args.state_dir.is_some() || args.url.is_some() {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "cannot combine --from-snapshot with --name, --state-dir, or --url",
            ));
        }
        if args.max_observers == Some(0) {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "--max-observers must be at least 1, got 0",
            ));
        }
        if args.commands.is_none() {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "missing required argument '--commands <FILE>'",
            ));
        }
        if let Some(ref raw_rec) = args.record {
            if raw_rec.trim().is_empty() {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    "--record requires an explicit directory path when using --from-snapshot because the ephemeral state directory is deleted on exit",
                ));
            }
        }
        let record_dir = resolve_record_dir(args.record.as_deref(), None, None, None)?;
        return crate::commands::simulate_fork::execute_simulate_from_snapshot(args, record_dir);
    }
    if args.steps.is_some() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "--steps requires --from-snapshot",
        ));
    }
    if args.name.is_some() && args.state_dir.is_some() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "cannot combine --name with --state-dir",
        ));
    }
    if args.max_observers == Some(0) {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "--max-observers must be at least 1, got 0",
        ));
    }
    let Some(commands_spec) = args.commands.as_deref() else {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "missing required argument '--commands <FILE>' (or subcommand: list, show, rerun, tui, export)",
        ));
    };
    let record_dir = resolve_record_dir(
        args.record.as_deref(),
        args.url.as_deref(),
        args.name.as_deref(),
        args.state_dir.as_deref(),
    )?;
    let raw_payload = load_commands_payload(commands_spec)?;
    let diagnose_enabled = args.diagnose || args.fail_on_contention;
    let mut payload = if diagnose_enabled {
        inject_diagnose_options(&raw_payload, args.max_observers)
    } else {
        raw_payload
    };
    if args.trace {
        payload = inject_trace_option(&payload);
    }

    let resolved = resolve_query_endpoint(
        args.url.as_deref(),
        args.name.as_deref(),
        args.state_dir.as_deref(),
        args.participant.as_deref(),
    )
    .map_err(|e| ensure_exit_code(e, EXIT_PREFLIGHT, None))?;

    let auth = resolve_query_auth(
        &resolved,
        args.url.as_deref(),
        args.name.as_deref(),
        args.state_dir.as_deref(),
        ExplicitTokenArgs {
            token_env: args.token_env.as_deref(),
            token_file: args.token_file.as_deref(),
        },
    )
    .map_err(|e| ensure_exit_code(e, EXIT_PREFLIGHT, None))?;

    let token = auth.as_ref().map(|a| a.token.as_str());
    let ep = &resolved.target;

    let (status, resp_json) = json_http::call_json_with_token(
        &ep.host,
        ep.port,
        "POST",
        "/_simulate",
        Some(&payload),
        token,
    )
    .map_err(|e| {
        ensure_exit_code(
            format!("POST {}/_simulate failed: {e}", ep.base_url),
            EXIT_INTERNAL,
            token,
        )
    })?;

    if status != 200 {
        let exit_code = if status == 400 {
            EXIT_PREFLIGHT
        } else {
            EXIT_INTERNAL
        };
        let cause = json_http::error_cause(&resp_json);
        return Err(ensure_exit_code(
            format!(
                "POST {}/_simulate returned HTTP {status}: {cause}",
                ep.base_url
            ),
            exit_code,
            token,
        ));
    }

    let mut report: SimulationReport = serde_json::from_value(resp_json).map_err(|e| {
        ensure_exit_code(
            format!(
                "invalid response schema from POST {}/_simulate: {e}",
                ep.base_url
            ),
            EXIT_INTERNAL,
            token,
        )
    })?;

    if args.visibility {
        // [CANTON-NOTE: INVARIANT] RT-023: strictly read-only `simulate --visibility` must NEVER
        // mutate the live participant user store via `ensure_dev_admin_rights`.
        attach_visibility_matrix_with_endpoint(&mut report, ep, token).map_err(|e| {
            let msg = if e.contains("HTTP 403") || e.contains("PERMISSION_DENIED") {
                format!(
                    "{e} (hint: read-only simulate never grants CanReadAsAnyParty; provision read rights explicitly via POST /v2/users/<user>/rights)"
                )
            } else {
                e
            };
            ensure_exit_code(msg, EXIT_INTERNAL, token)
        })?;
    }

    if let Some(dir) = record_dir {
        let instance_label = args
            .name
            .clone()
            .or_else(|| args.state_dir.as_ref().map(|p| p.display().to_string()))
            .unwrap_or_else(|| ep.base_url.clone());
        let (_run_id, run_path) = record_simulation_run(&RecordRunSpec {
            record_dir: dir,
            include_payload: args.include_payload,
            instance_label,
            endpoint: ep,
            token,
            raw_input: &payload,
            report: &report,
        })?;
        eprintln!("Recorded simrun: {}", run_path.display());
    }

    match args.format {
        SimulateFormatArg::Json => {
            let rendered = render_report_json(&report)
                .map_err(|e| ensure_exit_code(e, EXIT_INTERNAL, token))?;
            println!("{rendered}");
        }
        SimulateFormatArg::Text => {
            print!("{}", render_report_text(&report));
        }
    }

    let code = determine_exit_code_with_options(&report, args.fail_on_contention);
    if code == EXIT_OK {
        Ok(())
    } else {
        // [CANTON-NOTE: INVARIANT] Return a silent exit code 3 (`EXIT_MISMATCH`) so `--format json`
        // stdout stays strictly valid JSON and `--format text` emits no trailing stderr noise.
        Err(silent_exit(code))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value as Json};

    use super::{
        attach_visibility_matrix, determine_exit_code, exceeded_limits_warning_line,
        has_exceeded_limit, inject_trace_option, parse_commands_payload, render_report_json,
        render_report_text, render_trace_value_text, scrub_and_truncate, SimulationLimitVerdict,
        SimulationOutcome, SimulationReport,
    };
    use crate::commands::exit_code::{decode_exit, EXIT_MISMATCH, EXIT_OK, EXIT_PREFLIGHT};

    fn sample_accepted_report(limits: Json) -> SimulationReport {
        serde_json::from_value(json!({
            "outcome": "accepted",
            "error": null,
            "transaction": {
                "updateId": "sim-tx-1",
                "events": []
            },
            "created": [
                {
                    "contractId": "#sim-0",
                    "templateId": "pkg1:Main:Asset",
                    "signatories": ["alice::1220"],
                    "observers": ["bob::1220"]
                }
            ],
            "archived": [],
            "views": [
                {
                    "index": 0,
                    "informees": ["alice::1220", "bob::1220"]
                }
            ],
            "cost": {
                "request": 3080,
                "response": 420,
                "total": 3500,
                "trafficControl": "on"
            },
            "size": {
                "requestEnvelopeBytes": 1024,
                "envelopes": 1
            },
            "engine": {
                "steps": 1234,
                "evalMicros": 420
            },
            "limits": limits
        }))
        .expect("parse sample accepted report")
    }

    #[test]
    fn parse_commands_payload_accepts_object_and_rejects_non_objects() {
        let ok = parse_commands_payload(br#"{"commands":[]}"#, "test.json").expect("valid object");
        assert!(ok.is_object());

        for bad in [
            b"".as_slice(),
            b"   ",
            b"{not json",
            b"[]",
            b"123",
            b"\"s\"",
            b"null",
            b"true",
        ] {
            let err = parse_commands_payload(bad, "bad.json").expect_err("must reject");
            let (code, _) = decode_exit(&err);
            assert_eq!(code, EXIT_PREFLIGHT, "expected exit 2 for {:?}", bad);
        }
    }

    #[test]
    fn exit_codes_and_warning_banner_follow_s_sim_003_and_004() {
        // Accepted + ok + not-enforced -> exit 0, zero warning
        let report_ok = sample_accepted_report(json!([
            { "id": "L1", "name": "max_request_size", "limit": 10485760, "observed": 1024, "verdict": "ok" },
            { "id": "L2", "name": "traffic_balance", "limit": 0, "observed": 3500, "verdict": "not-enforced" }
        ]));
        assert_eq!(determine_exit_code(&report_ok), EXIT_OK);
        assert!(!has_exceeded_limit(&report_ok.limits));
        assert_eq!(exceeded_limits_warning_line(&report_ok.limits), None);
        let text_ok = render_report_text(&report_ok);
        assert!(
            !text_ok.contains("WARNING:"),
            "unexpected warning:\n{text_ok}"
        );
        assert!(text_ok.starts_with("Outcome : ACCEPTED\n"), "{text_ok}");
        assert!(text_ok.contains("trafficControl: on"), "{text_ok}");
        assert!(text_ok.contains("verdict=not-enforced"), "{text_ok}");

        // Accepted + L1 exceeds -> exit 3 AND very first line starts with WARNING:
        let report_exceeds = sample_accepted_report(json!([
            { "id": "L1", "limit": 512, "observed": 1024, "verdict": "exceeds" },
            { "id": "L2", "name": "traffic_balance", "limit": 5000, "observed": 3500, "verdict": "ok" }
        ]));
        assert_eq!(determine_exit_code(&report_exceeds), EXIT_MISMATCH);
        assert!(has_exceeded_limit(&report_exceeds.limits));
        let text_exc = render_report_text(&report_exceeds);
        let first_line = text_exc.lines().next().unwrap_or("");
        assert!(
            first_line.starts_with("WARNING: synchronizer limit exceeded:"),
            "first line must be WARNING:, got: {first_line}"
        );
        assert!(
            first_line.contains("L1") && first_line.contains("1024") && first_line.contains("512")
        );

        // Rejected -> exit 3, shows code + category + message
        let report_rej: SimulationReport = serde_json::from_value(json!({
            "outcome": "rejected",
            "error": {
                "code": "DAML_AUTHORIZATION_ERROR",
                "category": 11,
                "message": "Missing authorization from bob::1220"
            },
            "transaction": null,
            "created": [],
            "archived": [],
            "views": [],
            "cost": null,
            "size": { "requestEnvelopeBytes": 0, "envelopes": 0 },
            "engine": { "steps": 88, "evalMicros": 50 },
            "limits": []
        }))
        .expect("parse rejected");
        assert_eq!(report_rej.outcome, SimulationOutcome::Rejected);
        assert_eq!(determine_exit_code(&report_rej), EXIT_MISMATCH);
        let text_rej = render_report_text(&report_rej);
        assert!(!text_rej.contains("WARNING:"), "{text_rej}");
        assert!(text_rej.contains("Outcome : REJECTED"), "{text_rej}");
        assert!(
            text_rej.contains(
                "DAML_AUTHORIZATION_ERROR (category=11): Missing authorization from bob::1220"
            ),
            "{text_rej}"
        );
        assert!(text_rej.contains("Cost    : none"), "{text_rej}");
    }

    #[test]
    fn json_rendering_is_deterministic_and_preserves_optional_diagnostics() {
        let r1: SimulationReport = serde_json::from_str(
            r#"{
                "views": [{"informees": ["alice::1220"], "index": 0}],
                "size": {"envelopes": 1, "requestEnvelopeBytes": 900},
                "outcome": "accepted",
                "limits": [{"verdict": "ok", "observed": 900, "limit": 1000, "id": "L1"}],
                "error": null,
                "engine": {"steps": 42, "evalMicros": 10},
                "diagnostics": {"zField": 2, "aField": 1},
                "created": [],
                "cost": {"trafficControl": "off", "total": 0, "response": 0, "request": 0},
                "archived": [],
                "transaction": {"z": 1, "a": 2}
            }"#,
        )
        .expect("parse shuffled report");
        let r2: SimulationReport = serde_json::from_str(
            r#"{
                "archived": [],
                "cost": {"request": 0, "response": 0, "total": 0, "trafficControl": "off"},
                "created": [],
                "diagnostics": {"aField": 1, "zField": 2},
                "engine": {"evalMicros": 10, "steps": 42},
                "error": null,
                "limits": [{"id": "L1", "limit": 1000, "observed": 900, "verdict": "ok"}],
                "outcome": "accepted",
                "size": {"envelopes": 1, "requestEnvelopeBytes": 900},
                "transaction": {"a": 2, "z": 1},
                "views": [{"index": 0, "informees": ["alice::1220"]}]
            }"#,
        )
        .expect("parse sorted report");

        let j1 = render_report_json(&r1).expect("render j1");
        let j2 = render_report_json(&r2).expect("render j2");
        assert_eq!(j1, j2);
        assert_eq!(r1.limits[0].verdict, SimulationLimitVerdict::Ok);
        // Verify alphabetical key ordering inside nested objects too.
        let pos_a = j1.find("\"aField\"").expect("aField present");
        let pos_z = j1.find("\"zField\"").expect("zField present");
        assert!(pos_a < pos_z, "diagnostics keys must be sorted:\n{j1}");
        let pos_archived = j1.find("\"archived\"").expect("archived present");
        let pos_views = j1.find("\"views\"").expect("views present");
        assert!(
            pos_archived < pos_views,
            "top-level keys must be sorted:\n{j1}"
        );
    }

    #[test]
    fn scrub_and_truncate_redacts_token_even_across_truncation_boundary() {
        let secret = "SIM-TOKEN-SECRET-boundary-9999999999";
        let padded = format!("{}prefix-{secret}-suffix", "x".repeat(500));
        let cleaned = scrub_and_truncate(&padded, Some(secret));
        assert!(!cleaned.contains(secret));
        assert!(!cleaned.contains("SIM-TOKEN-SECRET"));
        assert!(cleaned.contains("****"));
        assert!(cleaned.ends_with("..."));
    }

    #[test]
    fn trace_injection_and_trace_visibility_text_rendering() {
        let base = json!({ "commands": [], "actAs": ["alice::1220"] });
        let traced = inject_trace_option(&base);
        assert!(base.get("trace").is_none());
        assert_eq!(traced["trace"], json!(true));

        let mut report = sample_accepted_report(json!([]));
        report.transaction = Some(json!({
            "updateId": "sim-tx-1",
            "events": [
                {
                    "CreatedEvent": {
                        "nodeId": 0,
                        "contractId": "#sim-0",
                        "templateId": "pkg1:Main:Asset",
                        "signatories": ["alice::1220"],
                        "observers": ["bob::1220"],
                        "witnessParties": ["alice::1220", "bob::1220"]
                    }
                }
            ]
        }));
        report.trace = Some(json!({
            "failure": {
                "kind": "authorization",
                "path": [0, 1],
                "location": { "module": "Main", "line": 42, "column": 5 },
                "message": "Missing authorization from bob::1220"
            },
            "nodes": [
                {
                    "path": [0],
                    "kind": "exercise",
                    "ledgerEvent": true,
                    "templateId": "pkg1:Main:Asset",
                    "choice": "Transfer",
                    "actors": ["alice::1220"],
                    "authorizers": ["alice::1220"],
                    "authorization": "ok",
                    "steps": { "inclusive": 30, "exclusive": 10 },
                    "location": { "module": "Main", "line": 20, "column": 3 }
                },
                {
                    "path": [0, 1],
                    "kind": "create",
                    "ledgerEvent": true,
                    "templateId": "pkg1:Main:Asset",
                    "choice": null,
                    "actors": [],
                    "authorizers": ["alice::1220"],
                    "authorization": { "missing": ["bob::1220"] },
                    "steps": { "inclusive": 20, "exclusive": 20 },
                    "location": { "module": "Main", "line": 42, "column": 5 }
                }
            ]
        }));
        attach_visibility_matrix(&mut report).expect("attach visibility");

        let trace_text = render_trace_value_text(report.trace.as_ref().expect("trace"));
        assert!(trace_text.contains("Failure : authorization at path=[0,1] (Main:42:5)"));
        assert!(trace_text.contains("steps=(inc=30, exc=10)"));
        assert!(trace_text.contains("auth=missing:[bob::1220]"));

        let full_text = render_report_text(&report);
        assert!(full_text.contains("Trace   :"), "{full_text}");
        assert!(full_text.contains("Visibility:"), "{full_text}");
        assert!(full_text.contains("YES (signatory)"), "{full_text}");
        assert!(full_text.contains("YES (observer)"), "{full_text}");
    }
}
