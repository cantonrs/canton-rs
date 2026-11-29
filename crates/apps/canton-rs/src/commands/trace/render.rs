//! Deterministic `json`, `tree`, and injection-safe Graphviz `dot` renderers for `canton-rs trace` (`S-OPS-002`).
//!
//! [CANTON-NOTE: INVARIANT]
//! - Strictly deterministic: uses `BTreeMap` and `BTreeSet` everywhere (zero `HashMap`/`HashSet`).
//! - Zero `f32`/`f64` floats (`A6`).
//! - DOT injection safety (`AC-CLI-3`): node identifiers are synthesized ASCII `n0`, `n1`, ...
//!   and all labels escape `\`, `"`, `\n`, `\r`, `\t`, `<`, `>`, `{`, `}`, `|`, and control chars.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value as Json;

use super::graph::{TraceEdge, TraceNode, TraceReport};

/// Recursively canonicalizes JSON object keys in alphabetical `BTreeMap` order (`A1`).
pub fn canonicalize_json(val: &Json) -> Json {
    match val {
        Json::Null | Json::Bool(_) | Json::Number(_) | Json::String(_) => val.clone(),
        Json::Array(items) => Json::Array(items.iter().map(canonicalize_json).collect()),
        Json::Object(map) => {
            let mut sorted: BTreeMap<String, Json> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Json::Object(out)
        }
    }
}

/// Renders a [`TraceReport`] as deterministic canonical pretty-printed JSON (`A1`).
pub fn render_json(report: &TraceReport) -> Result<String, String> {
    let raw = serde_json::to_value(report).map_err(|e| format!("serialize trace report: {e}"))?;
    let canonical = canonicalize_json(&raw);
    serde_json::to_string_pretty(&canonical).map_err(|e| format!("format trace JSON: {e}"))
}

/// Renders a [`TraceReport`] as a deterministic ASCII DAG tree.
pub fn render_tree(report: &TraceReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Canton Multi-Hop Trace [mode={} target={}",
        report.query.mode, report.query.target
    ));
    if let Some(ref p) = report.query.party {
        out.push_str(&format!(" party={p}"));
    }
    if let Some(off) = report.query.since_offset {
        out.push_str(&format!(" sinceOffset={off}"));
    }
    if let Some(ref tpl) = report.query.template {
        out.push_str(&format!(" template={tpl}"));
    }
    out.push_str(&format!(
        "]\nNodes: {} | Edges: {} | MaxHops: {} | Truncated: {}\nPrivacy: {}\n",
        report.nodes.len(),
        report.edges.len(),
        report.max_hops,
        report.truncated,
        report.privacy_note
    ));

    let node_map: BTreeMap<&str, &TraceNode> = report
        .nodes
        .iter()
        .map(|n| (n.node_id.as_str(), n))
        .collect();
    let mut children: BTreeMap<&str, Vec<&TraceEdge>> = BTreeMap::new();
    let mut has_parent: BTreeSet<&str> = BTreeSet::new();
    for edge in &report.edges {
        children.entry(edge.from.as_str()).or_default().push(edge);
        has_parent.insert(edge.to.as_str());
    }

    let roots: Vec<&TraceNode> = report
        .nodes
        .iter()
        .filter(|n| !has_parent.contains(n.node_id.as_str()))
        .collect();

    let tree_ctx = TreeRenderCtx {
        node_map: &node_map,
        children: &children,
    };
    let mut printed: BTreeSet<&str> = BTreeSet::new();
    for root in roots {
        render_tree_branch(&tree_ctx, root, "", true, None, &mut printed, &mut out);
    }
    // Print any remaining unprinted nodes (e.g. if all nodes had an incoming edge).
    for node in &report.nodes {
        if !printed.contains(node.node_id.as_str()) {
            render_tree_branch(&tree_ctx, node, "", true, None, &mut printed, &mut out);
        }
    }

    if let Some(ref xrays) = report.xray {
        out.push_str("\nX-Ray Zero-Payload Metadata:\n");
        for xr in xrays {
            out.push_str(&format!(
                "  - root_hash={} blinded_view_count={} sealed_envelope_bytes={} daml_eval_us={} is_participant_estimate={}",
                xr.root_hash,
                xr.blinded_view_count,
                xr.sealed_envelope_bytes,
                xr.daml_eval_us,
                xr.is_participant_estimate
            ));
            if let Some(ref uid) = xr.update_id {
                out.push_str(&format!(" update_id={uid}"));
            }
            if let Some(ref verdict) = xr.verdict {
                out.push_str(&format!(" verdict={verdict}"));
            }
            out.push('\n');
        }
    }

    out
}

struct TreeRenderCtx<'a> {
    node_map: &'a BTreeMap<&'a str, &'a TraceNode>,
    children: &'a BTreeMap<&'a str, Vec<&'a TraceEdge>>,
}

fn render_tree_branch<'a>(
    ctx: &TreeRenderCtx<'a>,
    node: &'a TraceNode,
    prefix: &str,
    is_last: bool,
    incoming_rel: Option<&str>,
    printed: &mut BTreeSet<&'a str>,
    out: &mut String,
) {
    let branch = if incoming_rel.is_none() {
        ""
    } else if is_last {
        "`-- "
    } else {
        "|-- "
    };
    let rel_tag = incoming_rel.map(|r| format!("[{r}] ")).unwrap_or_default();

    let already = !printed.insert(node.node_id.as_str());
    let summary = format_node_line(node);
    if already {
        out.push_str(&format!(
            "{prefix}{branch}{rel_tag}[ref -> {}]\n",
            node.node_id
        ));
        return;
    }
    out.push_str(&format!("{prefix}{branch}{rel_tag}{summary}\n"));

    if let Some(edges) = ctx.children.get(node.node_id.as_str()) {
        let next_prefix = if incoming_rel.is_none() {
            String::new()
        } else if is_last {
            format!("{prefix}    ")
        } else {
            format!("{prefix}|   ")
        };
        for (idx, edge) in edges.iter().enumerate() {
            let child_is_last = idx + 1 == edges.len();
            if let Some(child_node) = ctx.node_map.get(edge.to.as_str()) {
                render_tree_branch(
                    ctx,
                    child_node,
                    &next_prefix,
                    child_is_last,
                    Some(edge.relation.as_str()),
                    printed,
                    out,
                );
            }
        }
    }
}

fn format_node_line(node: &TraceNode) -> String {
    if node.redacted {
        return format!(
            "[hop {}] Redacted ({}) cid={} template={}",
            node.hop, node.visibility, node.contract_id, node.template_id
        );
    }
    let kind_desc = match (node.kind.as_str(), node.choice.as_deref(), node.consuming) {
        ("Exercise", Some(choice), Some(true)) => format!("Exercise({choice}, consuming)"),
        ("Exercise", Some(choice), Some(false)) => format!("Exercise({choice}, non-consuming)"),
        ("Exercise", Some(choice), None) => format!("Exercise({choice})"),
        _ => node.kind.clone(),
    };
    let mut line = format!(
        "[hop {}] {} update={} offset={} template={} cid={}",
        node.hop, kind_desc, node.update_id, node.offset, node.template_id, node.contract_id
    );
    if let Some(ref tp) = node.traceparent {
        line.push_str(&format!(" traceparent={tp}"));
    }
    line
}

/// Strictly escapes a string for inclusion inside a double-quoted Graphviz DOT label (`AC-CLI-3`).
///
/// Escapes `\`, `"`, `\n`, `\r`, `\t`, `<`, `>`, `{`, `}`, `|`, and control characters so arbitrary
/// ledger strings can never inject DOT syntax, attributes, or edges.
pub fn escape_dot_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\<"),
            '>' => out.push_str("\\>"),
            '{' => out.push_str("\\{"),
            '}' => out.push_str("\\}"),
            '|' => out.push_str("\\|"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:04x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Renders a [`TraceReport`] as a valid, injection-safe Graphviz DOT digraph (`AC-CLI-3`).
pub fn render_dot(report: &TraceReport) -> String {
    let mut out = String::from("digraph canton_trace {\n  rankdir=LR;\n  node [shape=box];\n");

    // Assign strictly safe ASCII identifiers `n0`, `n1`, ... in deterministic sorted order.
    let mut dot_ids: BTreeMap<&str, String> = BTreeMap::new();
    for (idx, node) in report.nodes.iter().enumerate() {
        let dot_id = format!("n{idx}");
        dot_ids.insert(node.node_id.as_str(), dot_id.clone());

        let label_raw = if node.redacted {
            format!(
                "hop {}: {}\ncid: {}",
                node.hop, node.visibility, node.contract_id
            )
        } else {
            let kind_str = match (node.kind.as_str(), node.choice.as_deref()) {
                ("Exercise", Some(c)) => format!("Exercise:{c}"),
                _ => node.kind.clone(),
            };
            format!(
                "hop {}: {}\nupdate: {}\ntemplate: {}\ncid: {}",
                node.hop, kind_str, node.update_id, node.template_id, node.contract_id
            )
        };
        let escaped_label = escape_dot_label(&label_raw);
        let style = if node.redacted { ", style=dashed" } else { "" };
        out.push_str(&format!("  {dot_id} [label=\"{escaped_label}\"{style}];\n"));
    }

    for edge in &report.edges {
        if let (Some(from_id), Some(to_id)) = (
            dot_ids.get(edge.from.as_str()),
            dot_ids.get(edge.to.as_str()),
        ) {
            let escaped_rel = escape_dot_label(&edge.relation);
            out.push_str(&format!(
                "  {from_id} -> {to_id} [label=\"{escaped_rel}\"];\n"
            ));
        }
    }

    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{escape_dot_label, render_dot, render_json, render_tree};
    use crate::commands::trace::graph::{
        build_trace_graph, BuildGraphInput, ParsedUpdate, RawEventKind, RawTraceEvent,
        TraceQuerySummary,
    };

    #[test]
    fn dot_escaping_neutralizes_label_and_edge_injection() {
        let evil = "evil\" -> pwned; [label=\"<script>{a|b}\n\r\\x\"]";
        let escaped = escape_dot_label(evil);
        assert!(!escaped.contains('\n'));
        assert!(!escaped.contains('\r'));
        assert!(escaped.contains("\\\""));
        assert!(escaped.contains("\\<script\\>"));
        assert!(escaped.contains("\\{a\\|b\\}"));
        assert!(escaped.contains("\\\\x"));

        let upd = ParsedUpdate {
            update_id: evil.to_string(),
            offset: 1,
            root_hash: None,
            traceparent: None,
            root_event_ids: vec!["0".to_string()],
            events: vec![RawTraceEvent {
                local_id: "0".to_string(),
                node_id: 0,
                last_descendant_node_id: None,
                update_id: evil.to_string(),
                offset: 1,
                kind: RawEventKind::Create,
                contract_id: evil.to_string(),
                template_id: "pkg:Asset:Holding".to_string(),
                child_event_ids: Vec::new(),
                witness_parties: BTreeSet::from(["BankA".to_string()]),
                signatories: BTreeSet::new(),
                observers: BTreeSet::new(),
                acting_parties: BTreeSet::new(),
                traceparent: None,
                record_time: None,
            }],
        };
        let report = build_trace_graph(BuildGraphInput {
            query: TraceQuerySummary {
                mode: "update".to_string(),
                target: evil.to_string(),
                party: None,
                since_offset: None,
                template: None,
            },
            updates: &[upd],
            seed_update_ids: &BTreeSet::from([evil.to_string()]),
            template_filter: None,
            max_hops: 8,
            xray_records: &[],
        });
        let dot = render_dot(&report);
        // Node IDs are safe `n0`, never raw user strings; quotes inside label are escaped.
        assert!(dot.contains("  n0 [label=\""));
        assert!(!dot.contains("\n  evil"));
        assert!(!dot.contains(" -> pwned;"));

        let tree = render_tree(&report);
        assert!(tree.contains("Canton Multi-Hop Trace"));
        let json_str = render_json(&report).expect("canonical json");
        assert!(json_str.contains("\"maxHops\": 8"));
    }
}
