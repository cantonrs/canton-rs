//! Per-submission traffic cost report for `canton-rs script --cost-report` (`S-SIM-005`).
//!
//! [CANTON-NOTE: INVARIANT] Enforces `S-SIM-005` axioms:
//! - `R-A1`: each row `k` is captured from `POST /v2/interactive-submission/prepare` invoked
//!   strictly BEFORE submission `k` (`sigma_k`, never `sigma_{k+1}`).
//! - `R-A2`: script execution results (`--output-file`, stdout, and final ledger state) remain
//!   byte-identical with and without `--cost-report`; default report output goes to `stderr` or
//!   a distinct `--cost-report-file`.
//! - `R-A3` & Axiom `A6`: all costs, byte sizes, and per-`(templateId, choice)` aggregates use
//!   pure `u64` integer arithmetic (`avg = sum / count`, `remainder = sum % count`,
//!   `sum == avg * count + remainder`), with zero `f32`/`f64`.
//! - `R-A4` & Axiom `A1`: reports use deterministic `BTreeMap` ordering and omit wall-clock
//!   timestamps (`estimationTimestamp`), so repeated runs on identical initial ledger state
//!   produce byte-identical JSON and text reports.
//! - `RP-05`: `--ide-ledger` combined with any `--cost-report*` flag is rejected immediately with
//!   `EXIT_PREFLIGHT (2)` before executing any script.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf, MAIN_SEPARATOR_STR};
use std::sync::atomic::{AtomicU64, Ordering};

use clap::ValueEnum;
use lf_eval::script::LedgerCommand;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::commands::exit_code::{exit_with_message, EXIT_PREFLIGHT};
use crate::commands::simulate::canonicalize_json;

/// Stable JSON schema identifier for `canton-rs script --cost-report --cost-report-format json`.
pub const COST_REPORT_SCHEMA: &str = "canton-rs.script-cost-report/1";

/// Maximum error snippet length persisted in `prepareError` or stderr after scrubbing tokens.
const MAX_ERROR_DETAIL_CHARS: usize = 512;

/// Counter for unique sibling temp filenames during atomic `--cost-report-file` writes.
static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Output format for `canton-rs script --cost-report` (`--cost-report-format`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum CostReportFormatArg {
    #[default]
    Text,
    Json,
}

/// Validated cost-report options produced during CLI preflight (`RP-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CostReportOptions {
    pub format: CostReportFormatArg,
    pub output_path: Option<PathBuf>,
}

/// Parsed traffic cost and envelope size from one `POST /v2/interactive-submission/prepare` 2xx body.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedPrepareCost {
    pub request: Option<u64>,
    pub response: Option<u64>,
    pub total: Option<u64>,
    pub envelope_bytes: Option<u64>,
}

/// Per-submission cost report row (`S-SIM-005`, `R-A1`, `RP-01`, `RP-04`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptCostRow {
    pub seq: u64,
    pub command_kind: String,
    pub template_id: String,
    pub choice: Option<String>,
    pub request: Option<u64>,
    pub response: Option<u64>,
    pub total: Option<u64>,
    pub envelope_bytes: Option<u64>,
    pub prepare_error: Option<String>,
}

/// Pure-integer aggregate statistics for one `(templateId, choice)` group (`R-A3`, `RP-03`, `A6`).
///
/// [CANTON-NOTE: INVARIANT] Always satisfies `sum == avg * count + remainder` with pure `u64`
/// arithmetic (`avg = sum / count`, `remainder = sum % count`) and zero floating-point operations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptCostAggregate {
    pub template_id: String,
    pub choice: Option<String>,
    pub count: u64,
    pub sum: u64,
    pub min: u64,
    pub max: u64,
    pub avg: u64,
    pub remainder: u64,
}

/// Pure-integer run-wide summary counters (`A6`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptCostSummary {
    pub total_submissions: u64,
    pub priced_submissions: u64,
    pub failed_prepare_submissions: u64,
    pub unpriced_submissions: u64,
    pub total_request_cost: u64,
    pub total_response_cost: u64,
    pub total_traffic_cost: u64,
    pub total_envelope_bytes: u64,
}

/// Complete deterministic `canton-rs script --cost-report` payload (`S-SIM-005`, `R-A4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptCostReport {
    pub schema: String,
    pub script_name: String,
    pub submissions: Vec<ScriptCostRow>,
    pub aggregates: Vec<ScriptCostAggregate>,
    pub summary: ScriptCostSummary,
}

/// Accumulates per-submission `prepare` cost rows in execution order.
#[derive(Clone, Debug, Default)]
pub struct ScriptCostCollector {
    rows: Vec<ScriptCostRow>,
}

impl ScriptCostCollector {
    /// Creates an empty collector.
    pub fn new() -> Self {
        Self { rows: Vec::new() }
    }

    /// Appends one submission row and assigns its 1-based sequence number (`k = 1..n`).
    pub fn push_row(&mut self, mut row: ScriptCostRow) {
        row.seq = (self.rows.len() as u64).saturating_add(1);
        self.rows.push(row);
    }

    /// Finalizes collected rows into a deterministic [`ScriptCostReport`].
    pub fn into_report(self, script_name: &str) -> ScriptCostReport {
        build_cost_report(script_name, self.rows)
    }
}

/// Builds a complete deterministic [`ScriptCostReport`] from per-submission rows.
pub fn build_cost_report(script_name: &str, rows: Vec<ScriptCostRow>) -> ScriptCostReport {
    let aggregates = compute_aggregates(&rows);
    let summary = compute_summary(&rows);
    ScriptCostReport {
        schema: COST_REPORT_SCHEMA.to_string(),
        script_name: script_name.to_string(),
        submissions: rows,
        aggregates,
        summary,
    }
}

/// Summarizes a submission's command slice into deterministic `(commandKind, templateId, choice)`.
///
/// [CANTON-NOTE: SEMANTICS] Single-command submissions report their exact `create`, `exercise`,
/// or `createAndExercise` kind. Empty submissions report `empty`, and multi-command batches report
/// `batch` with deterministic template and choice labels so no shape panics or drops information.
pub fn summarize_commands(commands: &[LedgerCommand]) -> (String, String, Option<String>) {
    match commands {
        [] => ("empty".to_string(), String::new(), None),
        [single] => single_command_identity(single),
        many => {
            let mut unique_templates = BTreeSet::new();
            let mut choices: Vec<Option<String>> = Vec::with_capacity(many.len());
            for cmd in many {
                let (_, tid, choice) = single_command_identity(cmd);
                unique_templates.insert(tid);
                choices.push(choice);
            }
            let template_id = unique_templates.into_iter().collect::<Vec<_>>().join(",");
            let all_same_choice = choices
                .first()
                .is_some_and(|first| choices.iter().all(|c| c == first));
            let choice = if all_same_choice {
                choices.into_iter().next().flatten()
            } else {
                let labels: Vec<String> = choices
                    .into_iter()
                    .map(|c| c.unwrap_or_else(|| "(create)".to_string()))
                    .collect();
                Some(labels.join(","))
            };
            ("batch".to_string(), template_id, choice)
        }
    }
}

fn single_command_identity(command: &LedgerCommand) -> (String, String, Option<String>) {
    match command {
        LedgerCommand::Create {
            package_id,
            template,
            ..
        } => (
            "create".to_string(),
            format!("{package_id}:{template}"),
            None,
        ),
        LedgerCommand::Exercise {
            package_id,
            template,
            choice,
            ..
        } => (
            "exercise".to_string(),
            format!("{package_id}:{template}"),
            Some(choice.clone()),
        ),
        LedgerCommand::CreateAndExercise {
            package_id,
            template,
            choice,
            ..
        } => (
            "createAndExercise".to_string(),
            format!("{package_id}:{template}"),
            Some(choice.clone()),
        ),
    }
}

/// Parses an unsigned integer JSON field (`u64` or base-10 unsigned string) without floats.
fn parse_json_u64(val: &Json) -> Option<u64> {
    val.as_u64()
        .or_else(|| val.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}

/// Computes the exact decoded byte length of a standard or URL-safe base64 string without panics.
///
/// [CANTON-NOTE: DEFENSIVE] Validates alphabet, padding count (`<= 2`), and placement so malformed
/// base64 returns `None` rather than panicking or fabricating a byte count.
pub fn decode_base64_byte_len(encoded: &str) -> Option<u64> {
    let mut non_ws_len: u64 = 0;
    let mut pad_count: u64 = 0;
    let mut saw_pad = false;

    for b in encoded.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            saw_pad = true;
            pad_count = pad_count.checked_add(1)?;
            if pad_count > 2 {
                return None;
            }
            non_ws_len = non_ws_len.checked_add(1)?;
            continue;
        }
        if saw_pad {
            // Non-padding character after `=` is malformed base64.
            return None;
        }
        let valid_digit = b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_');
        if !valid_digit {
            return None;
        }
        non_ws_len = non_ws_len.checked_add(1)?;
    }

    if non_ws_len == 0 {
        return Some(0);
    }
    if pad_count > 0 && !non_ws_len.is_multiple_of(4) {
        return None;
    }
    let data_chars = non_ws_len.checked_sub(pad_count)?;
    if data_chars % 4 == 1 {
        return None;
    }
    let full_quads = data_chars / 4;
    let tail_chars = data_chars % 4;
    let tail_bytes = match tail_chars {
        0 => 0u64,
        2 => 1u64,
        3 => 2u64,
        _ => return None,
    };
    full_quads.checked_mul(3)?.checked_add(tail_bytes)
}

/// Parses `costEstimation` and `envelopeBytes` from a 2xx `POST /v2/interactive-submission/prepare` body.
///
/// [CANTON-NOTE: SEMANTICS] When `costEstimation` is `null` or absent (e.g. traffic control
/// disabled or unpriced shape), all three cost fields remain `None` without erroring.
/// `envelopeBytes` prefers decoded `preparedTransaction` base64 length and falls back to numeric
/// `preparedTransactionBytes` if present.
pub fn parse_prepare_cost_response(answer: &Json) -> ParsedPrepareCost {
    let cost_obj = answer.get("costEstimation").and_then(Json::as_object);
    let request = cost_obj
        .and_then(|o| o.get("confirmationRequestTrafficCostEstimation"))
        .and_then(parse_json_u64);
    let response = cost_obj
        .and_then(|o| o.get("confirmationResponseTrafficCostEstimation"))
        .and_then(parse_json_u64);
    let total = cost_obj
        .and_then(|o| o.get("totalTrafficCostEstimation"))
        .and_then(parse_json_u64);

    let envelope_bytes = answer
        .get("preparedTransaction")
        .and_then(Json::as_str)
        .and_then(decode_base64_byte_len)
        .or_else(|| {
            answer
                .get("preparedTransactionBytes")
                .and_then(parse_json_u64)
        });

    ParsedPrepareCost {
        request,
        response,
        total,
        envelope_bytes,
    }
}

/// Pure `u64` integer aggregate tuple: `(count, sum, min, max, avg, remainder)`.
///
/// [CANTON-NOTE: INVARIANT] Zero floating-point operations (`A6`, `R-A3`). Guards `count == 0`
/// safely and uses `saturating_add` so `sum == avg * count + remainder` holds for all inputs.
pub fn aggregate_u64_values(values: &[u64]) -> (u64, u64, u64, u64, u64, u64) {
    if values.is_empty() {
        return (0, 0, 0, 0, 0, 0);
    }
    let count = values.len() as u64;
    let mut sum = 0u64;
    let mut min_val = u64::MAX;
    let mut max_val = 0u64;
    for &v in values {
        sum = sum.saturating_add(v);
        if v < min_val {
            min_val = v;
        }
        if v > max_val {
            max_val = v;
        }
    }
    let avg = sum / count;
    let remainder = sum % count;
    (count, sum, min_val, max_val, avg, remainder)
}

/// Computes deterministic per-`(templateId, choice)` pure-integer aggregates (`R-A3`, `RP-03`).
///
/// [CANTON-NOTE: INVARIANT] Only rows with a priced `total: Some(v)` enter numeric statistics so
/// failed-`prepare` (`submitMustFail`/`trySubmit`) or unpriced rows (`total == None`) NEVER
/// pollute `count`, `min`, `max`, `sum`, or `avg`.
pub fn compute_aggregates(rows: &[ScriptCostRow]) -> Vec<ScriptCostAggregate> {
    let mut grouped: BTreeMap<(String, Option<String>), Vec<u64>> = BTreeMap::new();
    for row in rows {
        if let Some(total) = row.total {
            grouped
                .entry((row.template_id.clone(), row.choice.clone()))
                .or_default()
                .push(total);
        }
    }

    grouped
        .into_iter()
        .map(|((template_id, choice), values)| {
            let (count, sum, min, max, avg, remainder) = aggregate_u64_values(&values);
            ScriptCostAggregate {
                template_id,
                choice,
                count,
                sum,
                min,
                max,
                avg,
                remainder,
            }
        })
        .collect()
}

/// Computes pure-integer run-wide summary counters from per-submission rows (`A6`).
pub fn compute_summary(rows: &[ScriptCostRow]) -> ScriptCostSummary {
    let mut summary = ScriptCostSummary::default();
    for row in rows {
        summary.total_submissions = summary.total_submissions.saturating_add(1);
        if row.prepare_error.is_some() {
            summary.failed_prepare_submissions =
                summary.failed_prepare_submissions.saturating_add(1);
        } else if row.total.is_some() {
            summary.priced_submissions = summary.priced_submissions.saturating_add(1);
        } else {
            summary.unpriced_submissions = summary.unpriced_submissions.saturating_add(1);
        }
        if let Some(req) = row.request {
            summary.total_request_cost = summary.total_request_cost.saturating_add(req);
        }
        if let Some(resp) = row.response {
            summary.total_response_cost = summary.total_response_cost.saturating_add(resp);
        }
        if let Some(total) = row.total {
            summary.total_traffic_cost = summary.total_traffic_cost.saturating_add(total);
        }
        if let Some(bytes) = row.envelope_bytes {
            summary.total_envelope_bytes = summary.total_envelope_bytes.saturating_add(bytes);
        }
    }
    summary
}

/// Renders [`ScriptCostReport`] as canonical pretty-printed JSON with `BTreeMap` key order (`R-A4`).
pub fn render_cost_report_json(report: &ScriptCostReport) -> Result<String, String> {
    let value = serde_json::to_value(report).map_err(|e| e.to_string())?;
    let canonical = canonicalize_json(value);
    serde_json::to_string_pretty(&canonical).map_err(|e| e.to_string())
}

/// Renders [`ScriptCostReport`] as deterministic human-readable text (`S-SIM-005`, `A6`).
pub fn render_cost_report_text(report: &ScriptCostReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("Script Cost Report: {}\n", report.script_name));
    out.push_str("Submissions:\n");
    if report.submissions.is_empty() {
        out.push_str("  (none)\n");
    } else {
        out.push_str(
            "  seq  kind               templateId  choice  request  response  total  envelopeBytes  status\n",
        );
        for row in &report.submissions {
            let choice = row.choice.as_deref().unwrap_or("-");
            let req = fmt_opt_u64(row.request);
            let resp = fmt_opt_u64(row.response);
            let total = fmt_opt_u64(row.total);
            let bytes = fmt_opt_u64(row.envelope_bytes);
            let status = match &row.prepare_error {
                Some(err) => format!("ERROR: {err}"),
                None if row.total.is_none() => "unpriced".to_string(),
                None => "ok".to_string(),
            };
            out.push_str(&format!(
                "  {:<3}  {:<17}  {}  {}  {}  {}  {}  {}  {}\n",
                row.seq, row.command_kind, row.template_id, choice, req, resp, total, bytes, status
            ));
        }
    }

    out.push_str("Aggregates (by templateId, choice):\n");
    if report.aggregates.is_empty() {
        out.push_str("  (none)\n");
    } else {
        out.push_str("  templateId  choice  count  sum  min  max  avg  remainder\n");
        for agg in &report.aggregates {
            let choice = agg.choice.as_deref().unwrap_or("-");
            out.push_str(&format!(
                "  {}  {}  count={}  sum={}  min={}  max={}  avg={}  rem={}\n",
                agg.template_id,
                choice,
                agg.count,
                agg.sum,
                agg.min,
                agg.max,
                agg.avg,
                agg.remainder
            ));
        }
    }

    let s = &report.summary;
    out.push_str(&format!(
        "Summary: submissions={} priced={} failedPrepare={} unpriced={} totalCost={} (request={} response={}) envelopeBytes={}\n",
        s.total_submissions,
        s.priced_submissions,
        s.failed_prepare_submissions,
        s.unpriced_submissions,
        s.total_traffic_cost,
        s.total_request_cost,
        s.total_response_cost,
        s.total_envelope_bytes
    ));
    out
}

fn fmt_opt_u64(val: Option<u64>) -> String {
    match val {
        Some(v) => v.to_string(),
        None => "-".to_string(),
    }
}

/// Replaces any exact occurrence of `token` with `****` and caps the message length.
///
/// [CANTON-NOTE: DEFENSIVE] Scrubbing runs BEFORE truncation so a secret straddling the truncation
/// boundary can never leak a partial prefix into stderr or `prepareError`.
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

/// Validates `--cost-report*` flags before any DAR loading, script evaluation, or HTTP I/O (`RP-05`).
pub fn validate_cost_report_preflight(
    ide_ledger: bool,
    cost_report: bool,
    cost_report_format: Option<CostReportFormatArg>,
    cost_report_file: Option<&str>,
    output_file: Option<&str>,
) -> Result<Option<CostReportOptions>, String> {
    let any_cost_flag = cost_report || cost_report_format.is_some() || cost_report_file.is_some();

    if ide_ledger && any_cost_flag {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "--cost-report cannot be used with --ide-ledger: the in-memory IDE ledger has no synchronizer, participant topology, or traffic control parameters (run against a remote participant with --ledger-host and --ledger-port)",
        ));
    }

    if !cost_report {
        if cost_report_format.is_some() || cost_report_file.is_some() {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "--cost-report-format and --cost-report-file require --cost-report",
            ));
        }
        return Ok(None);
    }

    let output_path = if let Some(raw_file) = cost_report_file {
        let trimmed = raw_file.trim();
        if trimmed.is_empty() {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "--cost-report-file must not be empty",
            ));
        }
        let report_path = PathBuf::from(trimmed);
        reject_symlink_or_directory(&report_path)?;

        if let Some(parent) = report_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if let Ok(meta) = fs::metadata(parent) {
                if !meta.is_dir() {
                    return Err(exit_with_message(
                        EXIT_PREFLIGHT,
                        format!(
                            "parent of --cost-report-file '{}' is not a directory",
                            report_path.display()
                        ),
                    ));
                }
            }
        }

        if let Some(raw_out) = output_file.map(str::trim).filter(|s| !s.is_empty()) {
            let out_path = Path::new(raw_out);
            if paths_collide(&report_path, out_path)? {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    format!(
                        "--cost-report-file '{}' must not point to the same path as --output-file '{}'",
                        report_path.display(),
                        out_path.display()
                    ),
                ));
            }
        }
        Some(report_path)
    } else {
        None
    };

    Ok(Some(CostReportOptions {
        format: cost_report_format.unwrap_or_default(),
        output_path,
    }))
}

/// Maximum symlink expansions allowed when normalizing paths for collision checks (POSIX `SYMLOOP_MAX`).
const MAX_SYMLINK_HOPS: usize = 40;

fn strip_trailing_separators(path: &Path) -> PathBuf {
    // [CANTON-NOTE: DEFENSIVE] On POSIX/macOS, `fs::symlink_metadata("sym/")` dereferences `sym`
    // when a trailing `/` is present. Strip trailing separators while preserving root `/`.
    let raw = path.as_os_str().to_string_lossy();
    let trimmed = raw.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        if raw.starts_with('/') || raw.starts_with('\\') {
            PathBuf::from(MAIN_SEPARATOR_STR)
        } else {
            path.to_path_buf()
        }
    } else {
        PathBuf::from(trimmed)
    }
}

fn reject_symlink_or_directory(path: &Path) -> Result<(), String> {
    let check_path = strip_trailing_separators(path);
    match fs::symlink_metadata(&check_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    format!(
                        "refusing to write --cost-report-file to symlink '{}'",
                        path.display()
                    ),
                ));
            }
            if meta.is_dir() {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    format!(
                        "--cost-report-file '{}' is a directory, expected a file path",
                        path.display()
                    ),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "cannot inspect --cost-report-file '{}': {e}",
                path.display()
            ),
        )),
    }
}

#[derive(Clone, Debug)]
enum OwnedComponent {
    Prefix(OsString),
    Root,
    Cur,
    Parent,
    Normal(OsString),
}

fn push_components_front(queue: &mut VecDeque<OwnedComponent>, path: &Path) {
    let items: Vec<OwnedComponent> = path
        .components()
        .map(|c| match c {
            Component::Prefix(p) => OwnedComponent::Prefix(p.as_os_str().to_os_string()),
            Component::RootDir => OwnedComponent::Root,
            Component::CurDir => OwnedComponent::Cur,
            Component::ParentDir => OwnedComponent::Parent,
            Component::Normal(n) => OwnedComponent::Normal(n.to_os_string()),
        })
        .collect();
    for item in items.into_iter().rev() {
        queue.push_front(item);
    }
}

/// Resolves a path component-by-component, expanding intermediate and leaf symlinks (including
/// broken/dangling symlinks whose final target does not exist yet) up to `MAX_SYMLINK_HOPS`.
///
/// [CANTON-NOTE: DEFENSIVE] Unlike `Path::exists()` / `fs::canonicalize()`, inspecting every
/// prefix with `fs::symlink_metadata` + `fs::read_link` resolves dangling `--output-file` symlinks
/// (`out_link.json -> shared_target.json`) to their eventual target path so `paths_collide` catches
/// collisions BEFORE any script executes or writes files (`AC-SIM5-1`, `R-A2`).
fn normalize_path_for_comparison(path: &Path) -> Result<PathBuf, String> {
    let stripped = strip_trailing_separators(path);
    let abs = if stripped.is_absolute() {
        stripped
    } else {
        std::env::current_dir()
            .map_err(|e| format!("cannot determine current working directory: {e}"))?
            .join(&stripped)
    };

    let mut queue: VecDeque<OwnedComponent> = VecDeque::new();
    push_components_front(&mut queue, &abs);

    let mut resolved = PathBuf::new();
    let mut hops: usize = 0;

    while let Some(comp) = queue.pop_front() {
        match comp {
            OwnedComponent::Prefix(p) => resolved.push(p),
            OwnedComponent::Root => resolved.push(MAIN_SEPARATOR_STR),
            OwnedComponent::Cur => {}
            OwnedComponent::Parent => {
                let can_pop = matches!(
                    resolved.components().next_back(),
                    Some(Component::Normal(_))
                );
                if can_pop {
                    resolved.pop();
                } else if !resolved.has_root() {
                    resolved.push("..");
                }
            }
            OwnedComponent::Normal(part) => {
                resolved.push(&part);
                if let Ok(meta) = fs::symlink_metadata(&resolved) {
                    if meta.file_type().is_symlink() {
                        hops = hops.saturating_add(1);
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(exit_with_message(
                                EXIT_PREFLIGHT,
                                format!(
                                    "too many levels of symbolic links while resolving '{}'",
                                    path.display()
                                ),
                            ));
                        }
                        let target = fs::read_link(&resolved).map_err(|e| {
                            exit_with_message(
                                EXIT_PREFLIGHT,
                                format!(
                                    "cannot read symlink '{}' while validating paths: {e}",
                                    resolved.display()
                                ),
                            )
                        })?;
                        resolved.pop();
                        if target.is_absolute() {
                            resolved.clear();
                        }
                        push_components_front(&mut queue, &target);
                    }
                }
            }
        }
    }

    Ok(resolved)
}

fn paths_collide(a: &Path, b: &Path) -> Result<bool, String> {
    let norm_a = normalize_path_for_comparison(a)?;
    let norm_b = normalize_path_for_comparison(b)?;
    if norm_a == norm_b {
        return Ok(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (fs::metadata(a), fs::metadata(b)) {
            if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Atomically writes `--cost-report-file` via a sibling temporary file + `fsync` + `rename`,
/// refusing symlink or directory targets right before persisting.
pub fn write_cost_report_file(path: &Path, content: &str) -> Result<(), String> {
    reject_symlink_or_directory(path)?;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("cost-report");
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp-{}-{seq}", std::process::id()));

    let write_res = (|| -> Result<(), String> {
        let mut f = File::create(&tmp_path).map_err(|e| {
            format!(
                "cannot create temporary cost report file '{}': {e}",
                tmp_path.display()
            )
        })?;
        f.write_all(content.as_bytes()).map_err(|e| {
            format!(
                "cannot write temporary cost report file '{}': {e}",
                tmp_path.display()
            )
        })?;
        f.sync_all().map_err(|e| {
            format!(
                "cannot sync temporary cost report file '{}': {e}",
                tmp_path.display()
            )
        })?;
        // Re-check symlink immediately before rename to close any TOCTOU window.
        reject_symlink_or_directory(path)?;
        fs::rename(&tmp_path, path)
            .map_err(|e| format!("cannot persist cost report to '{}': {e}", path.display()))
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::exit_code::decode_exit;
    use serde_json::json;

    #[test]
    fn base64_byte_len_handles_valid_and_malformed_inputs() {
        assert_eq!(decode_base64_byte_len(""), Some(0));
        // "a" -> "YQ==" (1 byte)
        assert_eq!(decode_base64_byte_len("YQ=="), Some(1));
        assert_eq!(decode_base64_byte_len("YQ"), Some(1));
        // "ab" -> "YWI=" (2 bytes)
        assert_eq!(decode_base64_byte_len("YWI="), Some(2));
        assert_eq!(decode_base64_byte_len("YWI"), Some(2));
        // "abc" -> "YWJj" (3 bytes)
        assert_eq!(decode_base64_byte_len("YWJj"), Some(3));
        // URL-safe & whitespace
        assert_eq!(decode_base64_byte_len("YWJj\n-_8="), Some(5));
        // Malformed cases never panic and return None
        assert_eq!(decode_base64_byte_len("!!!not-base64!!!"), None);
        assert_eq!(decode_base64_byte_len("A"), None);
        assert_eq!(decode_base64_byte_len("YQ="), None);
        assert_eq!(decode_base64_byte_len("YQ=A"), None);
        assert_eq!(decode_base64_byte_len("A==="), None);
    }

    #[test]
    fn parse_prepare_cost_response_handles_made_null_and_fallback() {
        let made = json!({
            "preparedTransaction": "YWJjZA==",
            "costEstimation": {
                "estimationTimestamp": "2026-11-28T00:00:00Z",
                "confirmationRequestTrafficCostEstimation": 1200,
                "confirmationResponseTrafficCostEstimation": 350,
                "totalTrafficCostEstimation": 1550,
                "reassignmentCosts": []
            }
        });
        assert_eq!(
            parse_prepare_cost_response(&made),
            ParsedPrepareCost {
                request: Some(1200),
                response: Some(350),
                total: Some(1550),
                envelope_bytes: Some(4),
            }
        );

        let null_cost = json!({
            "preparedTransaction": "!!!bad-b64!!!",
            "preparedTransactionBytes": 777,
            "costEstimation": null
        });
        assert_eq!(
            parse_prepare_cost_response(&null_cost),
            ParsedPrepareCost {
                request: None,
                response: None,
                total: None,
                envelope_bytes: Some(777),
            }
        );
    }

    #[test]
    fn aggregate_u64_values_satisfies_integer_identity_and_guards_empty_and_overflow() {
        assert_eq!(aggregate_u64_values(&[]), (0, 0, 0, 0, 0, 0));

        let (count, sum, min, max, avg, rem) = aggregate_u64_values(&[100, 101, 101]);
        assert_eq!((count, sum, min, max, avg, rem), (3, 302, 100, 101, 100, 2));
        assert_eq!(sum, avg * count + rem);

        let (c2, s2, mn2, mx2, a2, r2) = aggregate_u64_values(&[u64::MAX, 10]);
        assert_eq!(c2, 2);
        assert_eq!(s2, u64::MAX);
        assert_eq!(mn2, 10);
        assert_eq!(mx2, u64::MAX);
        assert_eq!(s2, a2 * c2 + r2);
    }

    #[test]
    fn failed_prepare_rows_never_pollute_numeric_aggregates() {
        let rows = vec![
            ScriptCostRow {
                seq: 1,
                command_kind: "create".to_string(),
                template_id: "pkg:M:T".to_string(),
                choice: None,
                request: Some(400),
                response: Some(100),
                total: Some(500),
                envelope_bytes: Some(120),
                prepare_error: None,
            },
            ScriptCostRow {
                seq: 2,
                command_kind: "create".to_string(),
                template_id: "pkg:M:T".to_string(),
                choice: None,
                request: None,
                response: None,
                total: None,
                envelope_bytes: None,
                prepare_error: Some("HTTP 400: DAML_AUTHORIZATION_ERROR".to_string()),
            },
            ScriptCostRow {
                seq: 3,
                command_kind: "create".to_string(),
                template_id: "pkg:M:T".to_string(),
                choice: None,
                request: Some(401),
                response: Some(100),
                total: Some(501),
                envelope_bytes: Some(121),
                prepare_error: None,
            },
        ];
        let aggs = compute_aggregates(&rows);
        assert_eq!(aggs.len(), 1);
        let a = &aggs[0];
        assert_eq!(a.count, 2);
        assert_eq!(a.min, 500);
        assert_eq!(a.max, 501);
        assert_eq!(a.sum, 1001);
        assert_eq!(a.avg, 500);
        assert_eq!(a.remainder, 1);
        assert_eq!(a.sum, a.avg * a.count + a.remainder);

        let summary = compute_summary(&rows);
        assert_eq!(summary.total_submissions, 3);
        assert_eq!(summary.priced_submissions, 2);
        assert_eq!(summary.failed_prepare_submissions, 1);
        assert_eq!(summary.unpriced_submissions, 0);
        assert_eq!(summary.total_traffic_cost, 1001);
    }

    #[test]
    fn preflight_rejects_ide_ledger_and_output_file_collisions() {
        let err = validate_cost_report_preflight(true, true, None, None, None)
            .expect_err("--ide-ledger --cost-report must fail");
        assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT);

        let err_fmt = validate_cost_report_preflight(
            true,
            false,
            Some(CostReportFormatArg::Json),
            None,
            None,
        )
        .expect_err("--ide-ledger --cost-report-format must fail");
        assert_eq!(decode_exit(&err_fmt).0, EXIT_PREFLIGHT);

        let err_file = validate_cost_report_preflight(true, false, None, Some("cost.json"), None)
            .expect_err("--ide-ledger --cost-report-file must fail");
        assert_eq!(decode_exit(&err_file).0, EXIT_PREFLIGHT);

        let err_collide = validate_cost_report_preflight(
            false,
            true,
            Some(CostReportFormatArg::Json),
            Some("./out.json"),
            Some("out.json"),
        )
        .expect_err("colliding --cost-report-file and --output-file must fail");
        assert_eq!(decode_exit(&err_collide).0, EXIT_PREFLIGHT);
    }

    #[test]
    fn scrub_and_truncate_redacts_secret_before_truncation() {
        let secret = "super-secret-jwt-token-99999";
        let prefix = "x".repeat(MAX_ERROR_DETAIL_CHARS - 5);
        let msg = format!("{prefix}{secret}tail");
        let out = scrub_and_truncate(&msg, Some(secret));
        assert!(!out.contains("super-secret"));
        assert!(out.contains("****"));
        assert!(out.ends_with("..."));
    }

    #[cfg(unix)]
    #[test]
    fn preflight_detects_dangling_symlink_output_collision_and_symlink_loop() {
        use std::os::unix::fs::symlink;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "crs-costrep-dangling-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("mkdir");

        // Dangling relative symlink: out_link.json -> shared_target.json (does not exist yet)
        let shared_target = dir.join("shared_target.json");
        let out_link = dir.join("out_link.json");
        symlink("shared_target.json", &out_link).expect("symlink");

        let err = validate_cost_report_preflight(
            false,
            true,
            Some(CostReportFormatArg::Json),
            shared_target.to_str(),
            out_link.to_str(),
        )
        .expect_err("dangling symlink --output-file colliding with --cost-report-file must fail");
        assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT);

        // Chained dangling symlink: chain_link.json -> ./out_link.json -> shared_target.json
        let chain_link = dir.join("chain_link.json");
        symlink("./out_link.json", &chain_link).expect("chain symlink");
        let err_chain = validate_cost_report_preflight(
            false,
            true,
            Some(CostReportFormatArg::Json),
            shared_target.to_str(),
            chain_link.to_str(),
        )
        .expect_err("chained dangling symlink collision must fail");
        assert_eq!(decode_exit(&err_chain).0, EXIT_PREFLIGHT);

        // Symlink loop must fail cleanly with EXIT_PREFLIGHT (no infinite loop)
        let loop_a = dir.join("loop_a.json");
        let loop_b = dir.join("loop_b.json");
        symlink(&loop_b, &loop_a).expect("loop_a");
        symlink(&loop_a, &loop_b).expect("loop_b");
        let err_loop = validate_cost_report_preflight(
            false,
            true,
            Some(CostReportFormatArg::Json),
            shared_target.to_str(),
            loop_a.to_str(),
        )
        .expect_err("symlink loop must fail cleanly");
        assert_eq!(decode_exit(&err_loop).0, EXIT_PREFLIGHT);

        // Trailing slash on symlink --cost-report-file must still be rejected as symlink
        let trailing_sym = format!("{}/", out_link.display());
        let err_trailing = validate_cost_report_preflight(
            false,
            true,
            Some(CostReportFormatArg::Json),
            Some(&trailing_sym),
            None,
        )
        .expect_err("trailing-slash symlink --cost-report-file must fail");
        assert_eq!(decode_exit(&err_trailing).0, EXIT_PREFLIGHT);

        let _ = fs::remove_dir_all(&dir);
    }
}
