//! Deterministic Overview Graph & Transaction Tree Model for `S-SIM-012`.
//!
//! [CANTON-NOTE: INVARIANT]
//! - Pure integer arithmetic only (`usize` / `u64`, zero `f32`/`f64`, Axiom `A6`).
//! - Deterministic `BTreeMap` / `BTreeSet` iteration order only (zero `HashMap`/`HashSet`, `VW-A5`).
//! - Never recomputes numeric values from `report.json`, `trace.json`, or `visibility.json` (`VW-A1`).
//! - Edge set `{(party, path)}` matches `vis_on(run)` 1:1 when within `(P_MAX = 8, N_MAX = 24)`
//!   (`VW-A7`), suppresses all edges with scale notice when exceeded (`VW-A8`), and suppresses all
//!   edges with `"not recorded"` when `visibility.json` is absent (`VW-A9`).
//! - Primary edge reason follows `S-SIM-007` §3 listing priority:
//!   `signatory > observer > actor > choice-observer > witness-by-ancestor > divulged`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde_json::Value as Json;

use crate::commands::simulate::SimulationReport;
use crate::commands::supervisor::tx_explain::{VisibilityEventKind, VisibilityMatrix};

use super::SimViewRun;

/// Maximum number of parties rendered in the HTML overview SVG graph (`VW-A8`, `VW-09`).
pub const OVERVIEW_P_MAX: usize = 8;

/// Maximum number of transaction tree nodes rendered in the HTML overview SVG graph (`VW-A8`).
pub const OVERVIEW_N_MAX: usize = 24;

/// Maximum transaction tree nesting depth tracked in `OverviewModel` and HTML rendering (`RT-042`).
///
/// [CANTON-NOTE: DEFENSIVE] Caps `AncestorFrame` nesting and path lengths so deeply nested
/// `ExercisedEvent` chains (`N = 10,000+`) cannot cause $O(N^2)$ memory/string amplification or
/// stack overflow. Legitimate Canton/Daml transactions are bounded below 100 levels.
pub const MAX_TX_TREE_DEPTH: usize = 128;

/// Canonical `S-SIM-007` §3 reason precedence for overview SVG edge coloring and `data-reason`.
///
/// [CANTON-NOTE: SEMANTICS] `VisibilityMatrix` serializes `reasons` alphabetically (`actor` before
/// `signatory`), whereas `S-SIM-012` §3 mandates coloring/selecting the first reason in `S-SIM-007`
/// §3 listing order. Full reasons are preserved in `<title>`.
pub const REASON_PRIORITY: [&str; 6] = [
    "signatory",
    "observer",
    "actor",
    "choice-observer",
    "witness-by-ancestor",
    "divulged",
];

/// Selects the primary visibility reason according to [`REASON_PRIORITY`] (`S-SIM-007` §3 order).
pub fn select_primary_reason(reasons: &[String]) -> Option<String> {
    for &prio in &REASON_PRIORITY {
        if reasons.iter().any(|r| r == prio) {
            return Some(prio.to_string());
        }
    }
    reasons.first().cloned()
}

/// Formats a tree `path` (`[0, 1]`) into canonical compact bracket syntax (`"[0,1]"`).
///
/// [CANTON-NOTE: DEFENSIVE] Caps formatted segments at `MAX_TX_TREE_DEPTH + 1` in a single
/// allocation to prevent $O(N^2)$ string amplification on adversarial paths (`RT-042`).
pub fn format_path(path: &[usize]) -> String {
    let max_segments = MAX_TX_TREE_DEPTH + 1;
    let shown = path.len().min(max_segments);
    let mut out = String::with_capacity(shown.saturating_mul(3).saturating_add(2));
    out.push('[');
    for (idx, seg) in path.iter().take(shown).enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{seg}");
    }
    if path.len() > max_segments {
        let _ = write!(out, ",...+{}", path.len() - max_segments);
    }
    out.push(']');
    out
}

/// Formats a canonical template identifier from either string or `{ packageId, moduleName, entityName }`.
pub fn format_template_id(val: Option<&Json>) -> String {
    let Some(v) = val else {
        return "-".to_string();
    };
    if let Some(s) = v.as_str() {
        if !s.is_empty() {
            return s.to_string();
        }
    }
    if let Some(obj) = v.as_object() {
        let pkg = obj.get("packageId").and_then(Json::as_str).unwrap_or("");
        let module = obj.get("moduleName").and_then(Json::as_str).unwrap_or("");
        let entity = obj.get("entityName").and_then(Json::as_str).unwrap_or("");
        if !pkg.is_empty() || !module.is_empty() || !entity.is_empty() {
            return format!("{pkg}:{module}:{entity}");
        }
    }
    "-".to_string()
}

fn parse_u64_json(v: Option<&Json>) -> Option<u64> {
    v.and_then(|x| x.as_u64().or_else(|| x.as_str()?.parse::<u64>().ok()))
}

fn parse_path_json(v: Option<&Json>) -> Vec<usize> {
    let Some(arr) = v.and_then(Json::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .take(MAX_TX_TREE_DEPTH + 1)
        .filter_map(|item| item.as_u64().and_then(|n| usize::try_from(n).ok()))
        .collect()
}

fn extract_string_vec(body: &Json, key: &str) -> Vec<String> {
    body.get(key)
        .and_then(Json::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Json::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

fn format_trace_location(val: Option<&Json>) -> Option<String> {
    let obj = val?.as_object()?;
    let module = obj.get("module").and_then(Json::as_str).unwrap_or("?");
    let line = obj.get("line").and_then(Json::as_u64)?;
    let col = obj.get("column").and_then(Json::as_u64).unwrap_or(0);
    Some(format!("{module}:{line}:{col}"))
}

/// Party entry in the Overview left column.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverviewParty {
    pub party: String,
    pub roles: Vec<String>,
    pub missing_auth: bool,
}

/// Transaction tree node derived from `report.transaction.events` (pre-order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxTreeNode {
    pub index: usize,
    pub path: Vec<usize>,
    pub path_str: String,
    pub depth: usize,
    pub parent_index: Option<usize>,
    pub children: Vec<usize>,
    pub node_id: u64,
    pub kind: String,
    pub template_id: String,
    pub contract_id: String,
    pub choice: Option<String>,
    pub consuming: Option<bool>,
    pub signatories: Vec<String>,
    pub observers: Vec<String>,
    pub acting_parties: Vec<String>,
    pub payload_fields: BTreeMap<String, Json>,
    pub steps_inclusive: Option<u64>,
    pub is_failure: bool,
}

/// Trace failure record extracted from `trace.failure`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceFailureSummary {
    pub kind: String,
    pub path: Vec<usize>,
    pub path_str: String,
    pub location: Option<String>,
    pub message: String,
}

/// Trace node row extracted from `trace.nodes` (ordered by `path`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceNodeSummary {
    pub path: Vec<usize>,
    pub path_str: String,
    pub kind: String,
    pub ledger_event: bool,
    pub template_id: String,
    pub choice: Option<String>,
    pub steps_inclusive: u64,
    pub steps_exclusive: u64,
    pub auth_status: String,
    pub missing_parties: Vec<String>,
    pub location: Option<String>,
    pub is_failure: bool,
}

/// Single visible `(party, node)` edge rendered as one inline SVG `<path>` (`VW-A7`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverviewEdge {
    pub party: String,
    pub party_index: usize,
    pub path_str: String,
    pub node_index: usize,
    pub primary_reason: String,
    pub all_reasons: Vec<String>,
}

/// Overview SVG edge pane state (`VW-A7`, `VW-A8`, `VW-A9`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OverviewEdgeStatus {
    Rendered {
        edges: Vec<OverviewEdge>,
    },
    ScaleExceeded {
        party_count: usize,
        node_count: usize,
    },
    NotRecorded,
}

/// Complete deterministic Overview & Tree model shared by HTML export and TUI.
#[derive(Clone, Debug)]
pub struct OverviewModel {
    pub run_id: String,
    pub canton_rs_commit: String,
    pub base_state_summary: String,
    pub outcome: String,
    pub cost_total: Option<u64>,
    pub traffic_control: String,
    pub parties: Vec<OverviewParty>,
    pub nodes: Vec<TxTreeNode>,
    pub trace_nodes: Vec<TraceNodeSummary>,
    pub trace_failure: Option<TraceFailureSummary>,
    pub visibility_matrix: Option<VisibilityMatrix>,
    pub edge_status: OverviewEdgeStatus,
}

struct AncestorFrame {
    last_descendant: u64,
    path: Vec<usize>,
    node_index: usize,
    next_child_idx: usize,
}

/// Extracts `actAs` / `readAs` role badges from `input.json` (both top-level and nested `commands`).
pub fn extract_input_roles(input: &Json) -> (Vec<String>, Vec<String>) {
    let mut act_as = Vec::new();
    let mut read_as = Vec::new();
    let mut seen_act = BTreeSet::new();
    let mut seen_read = BTreeSet::new();

    let scopes: [Option<&Json>; 2] = [Some(input), input.get("commands").filter(|v| v.is_object())];
    for scope in scopes.into_iter().flatten() {
        for key in ["actAs", "act_as"] {
            if let Some(arr) = scope.get(key).and_then(Json::as_array) {
                for item in arr {
                    if let Some(p) = item.as_str().filter(|s| !s.is_empty()) {
                        if seen_act.insert(p.to_string()) {
                            act_as.push(p.to_string());
                        }
                    }
                }
            }
        }
        for key in ["readAs", "read_as"] {
            if let Some(arr) = scope.get(key).and_then(Json::as_array) {
                for item in arr {
                    if let Some(p) = item.as_str().filter(|s| !s.is_empty()) {
                        if seen_read.insert(p.to_string()) {
                            read_as.push(p.to_string());
                        }
                    }
                }
            }
        }
    }
    (act_as, read_as)
}

fn roles_for_party(
    party: &str,
    act_as: &BTreeSet<String>,
    read_as: &BTreeSet<String>,
) -> Vec<String> {
    let mut roles = Vec::new();
    if act_as.contains(party) {
        roles.push("actAs".to_string());
    }
    if read_as.contains(party) {
        roles.push("readAs".to_string());
    }
    if roles.is_empty() {
        roles.push("other".to_string());
    }
    roles
}

/// Parses `trace.json` into sorted `TraceNodeSummary` rows, optional failure, and missing-auth parties.
pub fn parse_trace_summary(
    raw: Option<&Json>,
) -> (
    Vec<TraceNodeSummary>,
    Option<TraceFailureSummary>,
    BTreeSet<String>,
) {
    let Some(obj) = raw.and_then(Json::as_object) else {
        return (Vec::new(), None, BTreeSet::new());
    };

    let failure = obj.get("failure").filter(|v| !v.is_null()).map(|f| {
        let path = parse_path_json(f.get("path"));
        TraceFailureSummary {
            kind: f
                .get("kind")
                .and_then(Json::as_str)
                .unwrap_or("error")
                .to_string(),
            path_str: format_path(&path),
            path,
            location: format_trace_location(f.get("location")),
            message: f
                .get("message")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string(),
        }
    });

    let failure_path = failure.as_ref().map(|f| f.path.as_slice());
    let mut missing_all = BTreeSet::new();
    let mut nodes = Vec::new();

    if let Some(arr) = obj.get("nodes").and_then(Json::as_array) {
        for node in arr {
            let path = parse_path_json(node.get("path"));
            let path_str = format_path(&path);
            let kind = node
                .get("kind")
                .and_then(Json::as_str)
                .unwrap_or("unknown")
                .to_string();
            let template_id = format_template_id(node.get("templateId"));
            let choice = node
                .get("choice")
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from);
            let steps_inclusive = node
                .pointer("/steps/inclusive")
                .and_then(Json::as_u64)
                .unwrap_or(0);
            let steps_exclusive = node
                .pointer("/steps/exclusive")
                .and_then(Json::as_u64)
                .unwrap_or(0);

            let mut missing_parties = Vec::new();
            let auth_status = match node.get("authorization") {
                Some(Json::String(s)) => s.clone(),
                Some(Json::Object(auth_obj)) => {
                    if let Some(arr_m) = auth_obj.get("missing").and_then(Json::as_array) {
                        for p in arr_m.iter().filter_map(Json::as_str) {
                            if !p.is_empty() {
                                missing_parties.push(p.to_string());
                                missing_all.insert(p.to_string());
                            }
                        }
                        format!("missing:[{}]", missing_parties.join(", "))
                    } else {
                        "unknown".to_string()
                    }
                }
                _ => "-".to_string(),
            };

            let is_failure = failure_path.is_some_and(|fp| fp == path.as_slice());
            let ledger_event = node
                .get("ledgerEvent")
                .and_then(Json::as_bool)
                .unwrap_or(kind != "fetch" && kind != "lookup");
            nodes.push(TraceNodeSummary {
                path,
                path_str,
                kind,
                ledger_event,
                template_id,
                choice,
                steps_inclusive,
                steps_exclusive,
                auth_status,
                missing_parties,
                location: format_trace_location(node.get("location")),
                is_failure,
            });
        }
    }

    // [CANTON-NOTE: SEMANTICS] Per S-SIM-012 §3, list trace nodes in deterministic `path` order.
    nodes.sort_by(|a, b| a.path.cmp(&b.path));
    (nodes, failure, missing_all)
}

fn unwrap_tx_event(ev: &Json) -> Option<(&'static str, &Json)> {
    if let Some(ce) = ev.get("CreatedEvent") {
        Some(("create", ce))
    } else if let Some(ee) = ev.get("ExercisedEvent") {
        Some(("exercise", ee))
    } else if let Some(ae) = ev.get("ArchivedEvent") {
        Some(("archive", ae))
    } else if let Some(fe) = ev.get("FetchEvent") {
        Some(("fetch", fe))
    } else {
        None
    }
}

fn extract_payload_fields(body: &Json) -> BTreeMap<String, Json> {
    let mut out = BTreeMap::new();
    for key in [
        "createArgument",
        "createArguments",
        "choiceArgument",
        "exerciseResult",
        "contractKey",
    ] {
        if let Some(val) = body.get(key).filter(|v| !v.is_null()) {
            out.insert(key.to_string(), val.clone());
        }
    }
    out
}

/// Projects `trace_nodes` (`ledger_event == true` only) onto ledger-event-only tree paths so
/// non-ledger `fetch`/`lookup` nodes do not shift sibling `steps.inclusive` or `failure` matching.
fn build_ledger_trace_lookup(
    trace_nodes: &[TraceNodeSummary],
    failure_path: Option<&[usize]>,
) -> (BTreeMap<Vec<usize>, u64>, Option<Vec<usize>>) {
    let mut trace_to_ledger: BTreeMap<Vec<usize>, Vec<usize>> = BTreeMap::new();
    let mut next_child: BTreeMap<Vec<usize>, usize> = BTreeMap::new();
    let mut steps_by_ledger_path: BTreeMap<Vec<usize>, u64> = BTreeMap::new();
    let mut ledger_failure_path: Option<Vec<usize>> = None;

    for t in trace_nodes {
        if !t.ledger_event {
            continue;
        }
        let parent_ledger = if t.path.len() <= 1 {
            Vec::new()
        } else {
            let parent_trace = &t.path[..t.path.len() - 1];
            trace_to_ledger
                .get(parent_trace)
                .cloned()
                .unwrap_or_else(|| parent_trace.to_vec())
        };
        let child_idx = next_child.entry(parent_ledger.clone()).or_insert(0);
        let mut ledger_path = parent_ledger;
        ledger_path.push(*child_idx);
        *child_idx += 1;

        if failure_path.is_some_and(|fp| fp == t.path.as_slice()) {
            ledger_failure_path = Some(ledger_path.clone());
        }
        trace_to_ledger.insert(t.path.clone(), ledger_path.clone());
        steps_by_ledger_path.insert(ledger_path, t.steps_inclusive);
    }

    (steps_by_ledger_path, ledger_failure_path)
}

/// Extracts transaction tree nodes in exact pre-order matching `S-SIM-007` `path` numbering.
pub fn extract_tx_tree_nodes(
    report: &SimulationReport,
    trace_nodes: &[TraceNodeSummary],
    failure_path: Option<&[usize]>,
) -> Vec<TxTreeNode> {
    let (steps_by_path, mapped_failure_path) = build_ledger_trace_lookup(trace_nodes, failure_path);
    let effective_failure_path = mapped_failure_path.as_deref().or(failure_path);

    let Some(events) = report
        .transaction
        .as_ref()
        .and_then(|tx| tx.get("events"))
        .and_then(Json::as_array)
    else {
        return Vec::new();
    };

    let mut nodes: Vec<TxTreeNode> = Vec::with_capacity(events.len());
    let mut stack: Vec<AncestorFrame> = Vec::new();
    let mut root_next_idx = 0usize;

    for (raw_idx, ev) in events.iter().enumerate() {
        let Some((kind, body)) = unwrap_tx_event(ev) else {
            continue;
        };
        let node_id = parse_u64_json(body.get("nodeId")).unwrap_or(raw_idx as u64);
        let last_desc = parse_u64_json(body.get("lastDescendantNodeId")).unwrap_or(node_id);

        while stack
            .last()
            .is_some_and(|top| node_id > top.last_descendant)
        {
            stack.pop();
        }

        let (path, parent_index) = if let Some(parent) = stack.last_mut() {
            let mut p = parent.path.clone();
            p.push(parent.next_child_idx);
            parent.next_child_idx += 1;
            (p, Some(parent.node_index))
        } else {
            let p = vec![root_next_idx];
            root_next_idx += 1;
            (p, None)
        };

        let index = nodes.len();
        if let Some(pidx) = parent_index {
            if let Some(parent_node) = nodes.get_mut(pidx) {
                parent_node.children.push(index);
            }
        }

        let depth = path.len().saturating_sub(1);
        let path_str = format_path(&path);
        let steps_inclusive = steps_by_path.get(&path).copied();
        let is_failure = effective_failure_path.is_some_and(|fp| fp == path.as_slice());

        nodes.push(TxTreeNode {
            index,
            path: path.clone(),
            path_str,
            depth,
            parent_index,
            children: Vec::new(),
            node_id,
            kind: kind.to_string(),
            template_id: format_template_id(body.get("templateId")),
            contract_id: body
                .get("contractId")
                .and_then(Json::as_str)
                .unwrap_or("-")
                .to_string(),
            choice: body
                .get("choice")
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from),
            consuming: body.get("consuming").and_then(Json::as_bool),
            signatories: extract_string_vec(body, "signatories"),
            observers: extract_string_vec(body, "observers"),
            acting_parties: extract_string_vec(body, "actingParties"),
            payload_fields: extract_payload_fields(body),
            steps_inclusive,
            is_failure,
        });

        // [CANTON-NOTE: DEFENSIVE] Bound ancestor stack depth to `MAX_TX_TREE_DEPTH` (`RT-042`).
        // Descendants beyond the cap attach under the deepest retained frame so path cloning
        // remains strictly O(N * MAX_TX_TREE_DEPTH) rather than O(N^2).
        if kind == "exercise" && last_desc > node_id && stack.len() < MAX_TX_TREE_DEPTH {
            stack.push(AncestorFrame {
                last_descendant: last_desc,
                path,
                node_index: index,
                next_child_idx: 0,
            });
        }
    }

    nodes
}

fn build_nodes_from_visibility(
    matrix: &VisibilityMatrix,
    trace_nodes: &[TraceNodeSummary],
    failure_path: Option<&[usize]>,
) -> Vec<TxTreeNode> {
    let steps_by_path: BTreeMap<&[usize], u64> = trace_nodes
        .iter()
        .map(|t| (t.path.as_slice(), t.steps_inclusive))
        .collect();
    let mut nodes: Vec<TxTreeNode> = Vec::with_capacity(matrix.events.len());
    let mut path_to_idx: BTreeMap<Vec<usize>, usize> = BTreeMap::new();

    for row in &matrix.events {
        let index = nodes.len();
        let parent_index = if row.path.len() > 1 {
            let parent_path = &row.path[..row.path.len() - 1];
            path_to_idx.get(parent_path).copied()
        } else {
            None
        };
        if let Some(pidx) = parent_index {
            if let Some(parent_node) = nodes.get_mut(pidx) {
                parent_node.children.push(index);
            }
        }
        let path_str = format_path(&row.path);
        let depth = row.path.len().saturating_sub(1);
        let steps_inclusive = steps_by_path.get(row.path.as_slice()).copied();
        let is_failure = failure_path.is_some_and(|fp| fp == row.path.as_slice());

        path_to_idx.insert(row.path.clone(), index);
        nodes.push(TxTreeNode {
            index,
            path: row.path.clone(),
            path_str,
            depth,
            parent_index,
            children: Vec::new(),
            node_id: row.node_id,
            kind: row.kind.as_str().to_string(),
            template_id: row.template_id.clone(),
            contract_id: row.contract_id.clone(),
            choice: row.choice.clone(),
            consuming: row.consuming,
            signatories: Vec::new(),
            observers: Vec::new(),
            acting_parties: Vec::new(),
            payload_fields: BTreeMap::new(),
            steps_inclusive,
            is_failure,
        });
    }

    nodes
}

fn derive_fallback_parties(
    act_as_ordered: &[String],
    read_as_ordered: &[String],
    report: &SimulationReport,
    nodes: &[TxTreeNode],
    missing_auth: &BTreeSet<String>,
) -> Vec<String> {
    let mut ordered = Vec::new();
    let mut seen = BTreeSet::new();

    for p in act_as_ordered.iter().chain(read_as_ordered.iter()) {
        if seen.insert(p.clone()) {
            ordered.push(p.clone());
        }
    }

    let mut extra = BTreeSet::new();
    for created in &report.created {
        extra.extend(created.signatories.iter().cloned());
        extra.extend(created.observers.iter().cloned());
    }
    for view in &report.views {
        extra.extend(view.informees.iter().cloned());
    }
    for node in nodes {
        extra.extend(node.signatories.iter().cloned());
        extra.extend(node.observers.iter().cloned());
        extra.extend(node.acting_parties.iter().cloned());
    }
    extra.extend(missing_auth.iter().cloned());

    for p in extra {
        if !p.is_empty() && seen.insert(p.clone()) {
            ordered.push(p);
        }
    }
    ordered
}

/// Builds the complete deterministic [`OverviewModel`] from a verified or live [`SimViewRun`].
pub fn build_overview_model(run: &SimViewRun) -> OverviewModel {
    let (trace_nodes, trace_failure, missing_auth) = parse_trace_summary(run.trace.as_ref());
    let failure_path = trace_failure.as_ref().map(|f| f.path.as_slice());

    let visibility_matrix: Option<VisibilityMatrix> = run
        .visibility
        .as_ref()
        .filter(|v| !v.is_null())
        .and_then(|v| serde_json::from_value::<VisibilityMatrix>(v.clone()).ok());

    let mut nodes = extract_tx_tree_nodes(&run.report, &trace_nodes, failure_path);
    if nodes.is_empty() {
        if let Some(ref matrix) = visibility_matrix {
            nodes = build_nodes_from_visibility(matrix, &trace_nodes, failure_path);
        }
    } else if let Some(ref matrix) = visibility_matrix {
        // Ensure any visibility event absent from `report.transaction` (e.g. synthetic fetch)
        // still has a deterministic node slot so no `vis_on` edge is dropped (`VW-A7`).
        let mut existing_paths: BTreeSet<Vec<usize>> =
            nodes.iter().map(|n| n.path.clone()).collect();
        let steps_by_path: BTreeMap<&[usize], u64> = trace_nodes
            .iter()
            .map(|t| (t.path.as_slice(), t.steps_inclusive))
            .collect();
        for row in &matrix.events {
            if existing_paths.insert(row.path.clone()) {
                let index = nodes.len();
                let path_str = format_path(&row.path);
                let depth = row.path.len().saturating_sub(1);
                let steps_inclusive = steps_by_path.get(row.path.as_slice()).copied();
                let is_failure = failure_path.is_some_and(|fp| fp == row.path.as_slice());
                nodes.push(TxTreeNode {
                    index,
                    path: row.path.clone(),
                    path_str,
                    depth,
                    parent_index: None,
                    children: Vec::new(),
                    node_id: row.node_id,
                    kind: row.kind.as_str().to_string(),
                    template_id: row.template_id.clone(),
                    contract_id: row.contract_id.clone(),
                    choice: row.choice.clone(),
                    consuming: row.consuming,
                    signatories: Vec::new(),
                    observers: Vec::new(),
                    acting_parties: Vec::new(),
                    payload_fields: BTreeMap::new(),
                    steps_inclusive,
                    is_failure,
                });
            }
        }
    }

    let (act_as_ordered, read_as_ordered) = extract_input_roles(&run.input);
    let act_as_set: BTreeSet<String> = act_as_ordered.iter().cloned().collect();
    let read_as_set: BTreeSet<String> = read_as_ordered.iter().cloned().collect();

    let party_names: Vec<String> = match &visibility_matrix {
        // [CANTON-NOTE: INVARIANT] Exact `visibility.json` column order when recorded (`S-SIM-012` §3).
        Some(matrix) => matrix.parties.clone(),
        None => derive_fallback_parties(
            &act_as_ordered,
            &read_as_ordered,
            &run.report,
            &nodes,
            &missing_auth,
        ),
    };

    let parties: Vec<OverviewParty> = party_names
        .iter()
        .map(|p| OverviewParty {
            party: p.clone(),
            roles: roles_for_party(p, &act_as_set, &read_as_set),
            missing_auth: missing_auth.contains(p),
        })
        .collect();

    let edge_status = match &visibility_matrix {
        None => OverviewEdgeStatus::NotRecorded,
        Some(matrix) => {
            let party_count = matrix.parties.len();
            let node_count = nodes.len().max(matrix.events.len());
            if party_count > OVERVIEW_P_MAX || node_count > OVERVIEW_N_MAX {
                OverviewEdgeStatus::ScaleExceeded {
                    party_count,
                    node_count,
                }
            } else {
                let path_to_node_idx: BTreeMap<&[usize], usize> =
                    nodes.iter().map(|n| (n.path.as_slice(), n.index)).collect();
                let mut edges = Vec::new();
                for row in &matrix.events {
                    let node_index = path_to_node_idx
                        .get(row.path.as_slice())
                        .copied()
                        .unwrap_or(row.event_index.min(nodes.len().saturating_sub(1)));
                    let path_str = format_path(&row.path);
                    for (party_index, party) in matrix.parties.iter().enumerate() {
                        let Some(cell) = row.cells.get(party) else {
                            continue;
                        };
                        if !cell.visible {
                            continue;
                        }
                        let all_reasons: Vec<String> = cell
                            .reasons
                            .iter()
                            .map(|r| r.as_str().to_string())
                            .collect();
                        let primary_reason =
                            select_primary_reason(&all_reasons).unwrap_or_else(|| {
                                if row.kind == VisibilityEventKind::Fetch {
                                    "divulged".to_string()
                                } else {
                                    "witness-by-ancestor".to_string()
                                }
                            });
                        edges.push(OverviewEdge {
                            party: party.clone(),
                            party_index,
                            path_str: path_str.clone(),
                            node_index,
                            primary_reason,
                            all_reasons,
                        });
                    }
                }
                OverviewEdgeStatus::Rendered { edges }
            }
        }
    };

    let cost_total = run.report.cost.as_ref().map(|c| c.total);
    let traffic_control = run.report.cost.as_ref().map_or_else(
        || "none".to_string(),
        |c| c.traffic_control.as_str().to_string(),
    );

    OverviewModel {
        run_id: run.id.clone(),
        canton_rs_commit: run.manifest.canton_rs_commit.clone(),
        base_state_summary: run.manifest.base_state.summary(),
        outcome: run.report.outcome.display_label().to_lowercase(),
        cost_total,
        traffic_control,
        parties,
        nodes,
        trace_nodes,
        trace_failure,
        visibility_matrix,
        edge_status,
    }
}

#[cfg(test)]
mod tests {
    use super::{select_primary_reason, OVERVIEW_N_MAX, OVERVIEW_P_MAX};

    #[test]
    fn reason_priority_follows_s_sim_007_order_not_alphabetical() {
        assert_eq!(OVERVIEW_P_MAX, 8);
        assert_eq!(OVERVIEW_N_MAX, 24);
        // Alphabetically "actor" precedes "signatory", but S-SIM-007 §3 puts signatory first.
        let r = vec!["actor".to_string(), "signatory".to_string()];
        assert_eq!(select_primary_reason(&r).as_deref(), Some("signatory"));

        let r2 = vec![
            "actor".to_string(),
            "divulged".to_string(),
            "observer".to_string(),
        ];
        assert_eq!(select_primary_reason(&r2).as_deref(), Some("observer"));

        let r3 = vec!["divulged".to_string()];
        assert_eq!(select_primary_reason(&r3).as_deref(), Some("divulged"));
    }
}
