//! Deterministic multi-hop transaction & view DAG engine for `canton-rs trace` (`S-OPS-002`).
//!
//! [CANTON-NOTE: INVARIANT]
//! - Strictly deterministic: uses `BTreeMap` and `BTreeSet` everywhere (zero `HashMap`/`HashSet`).
//! - Strictly integer/boolean/string metadata (Axiom `A6`, zero `f32`/`f64`).
//! - Strictly Zero-Payload: contract `createArgument`, `choiceArgument`, `exerciseResult`, and
//!   `payload` fields are never parsed, retained, or emitted by this module.
//! - Subtransaction privacy (`NC-OPS2-04`): references to child events or contract origins outside
//!   the caller's visible projection are never fabricated and are labeled verbatim as
//!   `"redacted / not-visible-to-party"`.
//! - Cycle & hop safety (`NC-OPS2-05`): bounded BFS with a `BTreeSet` visited guard guarantees
//!   termination on cyclic/self-referential inputs and flags `truncated: true` when any edge
//!   crosses `max_hops`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::Serialize;

pub use super::parse::{
    extract_trace_id_from_traceparent, filter_update_for_party, matches_template_suffix,
    parse_update_json, parse_xray_records, validate_max_hops, validate_trace_id,
};
pub use super::render::{render_dot, render_json, render_tree};

/// Canonical label for events or contract origins outside the caller's visibility boundary.
pub const REDACTED_LABEL: &str = "redacted / not-visible-to-party";

/// Default hop limit for multi-hop graph expansion.
pub const DEFAULT_MAX_HOPS: usize = 8;

/// Hard upper bound for `--max-hops` (`NC-OPS2-05`).
pub const MAX_HOPS_LIMIT: usize = 32;

/// Default privacy summary included in every `TraceReport`.
pub const PRIVACY_NOTE: &str = "subtransaction-scoped: only caller-visible events are included; \
    references outside party visibility are labeled 'redacted / not-visible-to-party' and zero \
    contract payloads are retained";

/// Describes the user query that produced a [`TraceReport`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceQuerySummary {
    pub mode: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub party: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since_offset: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
}

/// Zero-payload event kind parsed from Ledger API v2 or PQS projections.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RawEventKind {
    Create,
    Exercise { choice: String, consuming: bool },
    Archive,
}

/// Zero-payload ledger event metadata extracted from a committed update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawTraceEvent {
    pub local_id: String,
    pub node_id: u64,
    pub last_descendant_node_id: Option<u64>,
    pub update_id: String,
    pub offset: i64,
    pub kind: RawEventKind,
    pub contract_id: String,
    pub template_id: String,
    pub child_event_ids: Vec<String>,
    pub witness_parties: BTreeSet<String>,
    pub signatories: BTreeSet<String>,
    pub observers: BTreeSet<String>,
    pub acting_parties: BTreeSet<String>,
    pub traceparent: Option<String>,
    pub record_time: Option<String>,
}

impl RawTraceEvent {
    /// Returns `true` iff `party` appears in this event's visible party sets.
    pub fn is_visible_to(&self, party: &str) -> bool {
        self.witness_parties.contains(party)
            || self.signatories.contains(party)
            || self.observers.contains(party)
            || self.acting_parties.contains(party)
    }

    /// Canonical globally-unique node identifier (`<update_id>:<local_id>`).
    pub fn canonical_id(&self) -> String {
        canonical_event_id(&self.update_id, &self.local_id)
    }
}

/// Parsed Ledger API v2 update holding zero-payload events and trace metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedUpdate {
    pub update_id: String,
    pub offset: i64,
    pub root_hash: Option<String>,
    pub traceparent: Option<String>,
    pub root_event_ids: Vec<String>,
    pub events: Vec<RawTraceEvent>,
}

/// Zero-Payload X-Ray metadata cross-joined from `GET /_xray` (`M-09`).
///
/// [CANTON-NOTE: INVARIANT] `is_participant_estimate` is always preserved (defaulting to `true`
/// when omitted) and zero floating-point fields exist in this struct (`A6`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct XRayJoinSummary {
    pub root_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_id: Option<String>,
    pub blinded_view_count: u32,
    pub sealed_envelope_bytes: u64,
    pub daml_eval_us: u64,
    pub is_participant_estimate: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub submitter_participant: Option<String>,
}

/// Single node in the reconstructed deterministic trace DAG.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceNode {
    pub node_id: String,
    pub hop: usize,
    pub update_id: String,
    pub offset: i64,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub choice: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consuming: Option<bool>,
    pub contract_id: String,
    pub template_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
    pub visibility: String,
    pub redacted: bool,
}

/// Directed edge between two nodes in the reconstructed trace DAG.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceEdge {
    pub from: String,
    pub to: String,
    pub relation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_id: Option<String>,
}

/// Final deterministic multi-hop trace report rendered to `tree`, `json`, or `dot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceReport {
    pub query: TraceQuerySummary,
    pub nodes: Vec<TraceNode>,
    pub edges: Vec<TraceEdge>,
    pub max_hops: usize,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xray: Option<Vec<XRayJoinSummary>>,
    pub privacy_note: String,
}

/// Inputs bundled for [`build_trace_graph`] (kept compact to satisfy clippy argument limits).
pub struct BuildGraphInput<'a> {
    pub query: TraceQuerySummary,
    pub updates: &'a [ParsedUpdate],
    pub seed_update_ids: &'a BTreeSet<String>,
    pub template_filter: Option<&'a str>,
    pub max_hops: usize,
    pub xray_records: &'a [XRayJoinSummary],
}

/// Builds a canonical node identifier for an event within an update.
pub fn canonical_event_id(update_id: &str, local_id: &str) -> String {
    format!("{update_id}:{local_id}")
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct AdjTarget {
    to: String,
    relation: String,
    contract_id: Option<String>,
}

/// Reconstructs a deterministic, cycle-safe, hop-bounded multi-hop trace DAG (`OPS2-03`).
pub fn build_trace_graph(input: BuildGraphInput<'_>) -> TraceReport {
    let mut visible_nodes: BTreeMap<String, RawTraceEvent> = BTreeMap::new();
    let mut by_update_local: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut by_update_node_id: BTreeMap<(String, u64), String> = BTreeMap::new();
    let mut creates_by_contract: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut update_root_hashes: BTreeMap<String, String> = BTreeMap::new();
    let mut redacted_nodes: BTreeMap<String, TraceNode> = BTreeMap::new();
    let mut adj: BTreeMap<String, BTreeSet<AdjTarget>> = BTreeMap::new();

    // 1. Index all visible events deterministically.
    for upd in input.updates {
        if let Some(ref rh) = upd.root_hash {
            update_root_hashes.insert(upd.update_id.clone(), rh.clone());
        }
        for ev in &upd.events {
            let cid_key = ev.canonical_id();
            by_update_local.insert(
                (upd.update_id.clone(), ev.local_id.clone()),
                cid_key.clone(),
            );
            by_update_node_id.insert((upd.update_id.clone(), ev.node_id), cid_key.clone());
            if matches!(ev.kind, RawEventKind::Create) && !ev.contract_id.is_empty() {
                creates_by_contract
                    .entry(ev.contract_id.clone())
                    .or_default()
                    .push(cid_key.clone());
            }
            visible_nodes.insert(cid_key, ev.clone());
        }
    }
    for list in creates_by_contract.values_mut() {
        list.sort();
        list.dedup();
    }

    // 2. Build intra-transaction parent-child edges (`childEventIds` and `nodeId`/`lastDescendantNodeId`).
    for upd in input.updates {
        for ev in &upd.events {
            let parent_key = ev.canonical_id();
            if !ev.child_event_ids.is_empty() {
                for child_ref in &ev.child_event_ids {
                    if let Some(child_key) = resolve_local_child(
                        &upd.update_id,
                        child_ref,
                        &by_update_local,
                        &visible_nodes,
                    ) {
                        let child_cid = visible_nodes
                            .get(&child_key)
                            .map(|c| c.contract_id.clone())
                            .filter(|s| !s.is_empty());
                        adj.entry(parent_key.clone())
                            .or_default()
                            .insert(AdjTarget {
                                to: child_key,
                                relation: "child_event".to_string(),
                                contract_id: child_cid,
                            });
                    } else {
                        // Hidden child event outside caller visibility boundary (`NC-OPS2-04`).
                        let redacted_id = format!("redacted:{}:{child_ref}", upd.update_id);
                        redacted_nodes
                            .entry(redacted_id.clone())
                            .or_insert_with(|| TraceNode {
                                node_id: redacted_id.clone(),
                                hop: 0,
                                update_id: upd.update_id.clone(),
                                offset: upd.offset,
                                kind: "Redacted".to_string(),
                                choice: None,
                                consuming: None,
                                contract_id: REDACTED_LABEL.to_string(),
                                template_id: REDACTED_LABEL.to_string(),
                                traceparent: upd.traceparent.clone(),
                                visibility: REDACTED_LABEL.to_string(),
                                redacted: true,
                            });
                        adj.entry(parent_key.clone())
                            .or_default()
                            .insert(AdjTarget {
                                to: redacted_id,
                                relation: "child_event".to_string(),
                                contract_id: None,
                            });
                    }
                }
            }
        }

        // Stack-based `nodeId` / `lastDescendantNodeId` fallback when `childEventIds` is absent.
        let mut stack: Vec<(u64, String)> = Vec::new();
        let mut children_attached: BTreeSet<String> = BTreeSet::new();
        for ev in &upd.events {
            let ev_key = ev.canonical_id();
            while let Some((parent_last, _)) = stack.last() {
                if ev.node_id <= *parent_last {
                    break;
                }
                stack.pop();
            }
            if let Some((_, parent_key)) = stack.last() {
                let parent_has_explicit = visible_nodes
                    .get(parent_key)
                    .is_some_and(|p| !p.child_event_ids.is_empty());
                if !parent_has_explicit && parent_key != &ev_key {
                    let child_cid = (!ev.contract_id.is_empty()).then(|| ev.contract_id.clone());
                    adj.entry(parent_key.clone())
                        .or_default()
                        .insert(AdjTarget {
                            to: ev_key.clone(),
                            relation: "child_event".to_string(),
                            contract_id: child_cid,
                        });
                    children_attached.insert(parent_key.clone());
                }
            }
            if let RawEventKind::Exercise { .. } = ev.kind {
                if let Some(last_desc) = ev.last_descendant_node_id {
                    if last_desc > ev.node_id && ev.child_event_ids.is_empty() {
                        stack.push((last_desc, ev_key));
                    }
                }
            }
        }

        // Any exercise with `lastDescendantNodeId > nodeId` and zero visible descendants indicates
        // redacted sub-transaction children outside the caller's view (`NC-OPS2-04`).
        for ev in &upd.events {
            if let RawEventKind::Exercise { .. } = ev.kind {
                let ev_key = ev.canonical_id();
                if ev.child_event_ids.is_empty()
                    && ev.last_descendant_node_id.is_some_and(|ld| ld > ev.node_id)
                    && !children_attached.contains(&ev_key)
                {
                    let redacted_id =
                        format!("redacted:{}:children-of-{}", upd.update_id, ev.local_id);
                    redacted_nodes
                        .entry(redacted_id.clone())
                        .or_insert_with(|| TraceNode {
                            node_id: redacted_id.clone(),
                            hop: 0,
                            update_id: upd.update_id.clone(),
                            offset: upd.offset,
                            kind: "Redacted".to_string(),
                            choice: None,
                            consuming: None,
                            contract_id: REDACTED_LABEL.to_string(),
                            template_id: REDACTED_LABEL.to_string(),
                            traceparent: upd.traceparent.clone(),
                            visibility: REDACTED_LABEL.to_string(),
                            redacted: true,
                        });
                    adj.entry(ev_key).or_default().insert(AdjTarget {
                        to: redacted_id,
                        relation: "child_event".to_string(),
                        contract_id: None,
                    });
                }
            }
        }
    }

    // 3. Build cross-update (and intra-update) contract lineage edges (`Create -> Exercise/Archive`).
    for (ev_key, ev) in &visible_nodes {
        let relation = match ev.kind {
            RawEventKind::Create => continue,
            RawEventKind::Exercise {
                consuming: true, ..
            }
            | RawEventKind::Archive => "consumes",
            RawEventKind::Exercise {
                consuming: false, ..
            } => "exercises",
        };
        if ev.contract_id.is_empty() {
            continue;
        }
        if let Some(creators) = creates_by_contract.get(&ev.contract_id) {
            for creator_key in creators {
                if creator_key != ev_key {
                    adj.entry(creator_key.clone())
                        .or_default()
                        .insert(AdjTarget {
                            to: ev_key.clone(),
                            relation: relation.to_string(),
                            contract_id: Some(ev.contract_id.clone()),
                        });
                }
            }
        } else {
            // Contract was exercised/archived, but its creation is outside this party's visibility.
            let redacted_id = format!("redacted:origin:{}", ev.contract_id);
            redacted_nodes
                .entry(redacted_id.clone())
                .or_insert_with(|| TraceNode {
                    node_id: redacted_id.clone(),
                    hop: 0,
                    update_id: REDACTED_LABEL.to_string(),
                    offset: 0,
                    kind: "Redacted".to_string(),
                    choice: None,
                    consuming: None,
                    contract_id: ev.contract_id.clone(),
                    template_id: if ev.template_id.is_empty() {
                        REDACTED_LABEL.to_string()
                    } else {
                        ev.template_id.clone()
                    },
                    traceparent: None,
                    visibility: REDACTED_LABEL.to_string(),
                    redacted: true,
                });
            adj.entry(redacted_id).or_default().insert(AdjTarget {
                to: ev_key.clone(),
                relation: "redacted_origin".to_string(),
                contract_id: Some(ev.contract_id.clone()),
            });
        }
    }

    // 4. Compute deterministic seed roots for BFS.
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    for id in visible_nodes.keys().chain(redacted_nodes.keys()) {
        in_degree.insert(id.clone(), 0);
    }
    for targets in adj.values() {
        for edge in targets {
            *in_degree.entry(edge.to.clone()).or_insert(0) += 1;
        }
    }

    let seed_ids = select_seed_nodes(
        &visible_nodes,
        &redacted_nodes,
        &adj,
        &in_degree,
        input.seed_update_ids,
        input.template_filter,
    );

    // 5. Bounded, cycle-safe BFS traversal (`BTreeSet` visited guard).
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut node_hops: BTreeMap<String, usize> = BTreeMap::new();
    let mut out_nodes: BTreeMap<String, TraceNode> = BTreeMap::new();
    let mut out_edges: BTreeSet<TraceEdge> = BTreeSet::new();
    let mut truncated = false;

    let run_bfs_from = |starts: &[String],
                        visited: &mut BTreeSet<String>,
                        node_hops: &mut BTreeMap<String, usize>,
                        out_nodes: &mut BTreeMap<String, TraceNode>,
                        out_edges: &mut BTreeSet<TraceEdge>,
                        truncated: &mut bool| {
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();
        for s in starts {
            if visited.insert(s.clone()) {
                node_hops.insert(s.clone(), 0);
                queue.push_back((s.clone(), 0));
            }
        }
        while let Some((curr, depth)) = queue.pop_front() {
            if let Some(node) = materialize_node(&curr, depth, &visible_nodes, &redacted_nodes) {
                out_nodes.insert(curr.clone(), node);
            }
            if let Some(neighbors) = adj.get(&curr) {
                for edge in neighbors {
                    if visited.contains(&edge.to) {
                        // Cycle back-edge or diamond convergence: never re-enqueue.
                        if edge.to != curr && node_hops.get(&edge.to).is_some_and(|&h| h > depth) {
                            out_edges.insert(TraceEdge {
                                from: curr.clone(),
                                to: edge.to.clone(),
                                relation: edge.relation.clone(),
                                contract_id: edge.contract_id.clone(),
                            });
                        }
                        continue;
                    }
                    if depth >= input.max_hops {
                        *truncated = true;
                        continue;
                    }
                    visited.insert(edge.to.clone());
                    node_hops.insert(edge.to.clone(), depth + 1);
                    out_edges.insert(TraceEdge {
                        from: curr.clone(),
                        to: edge.to.clone(),
                        relation: edge.relation.clone(),
                        contract_id: edge.contract_id.clone(),
                    });
                    queue.push_back((edge.to.clone(), depth + 1));
                }
            }
        }
    };

    run_bfs_from(
        &seed_ids,
        &mut visited,
        &mut node_hops,
        &mut out_nodes,
        &mut out_edges,
        &mut truncated,
    );

    // For unfiltered party graphs, ensure pure cycles (components unreachable from any
    // in-degree-0 root) are also traversed deterministically without re-seeding nodes that
    // were intentionally truncated by `--max-hops`.
    if input.seed_update_ids.is_empty() && input.template_filter.is_none() {
        let mut reachable_unbounded: BTreeSet<String> = BTreeSet::new();
        let mark_reachable = |starts: &[String], reachable: &mut BTreeSet<String>| {
            let mut q: VecDeque<String> = VecDeque::new();
            for s in starts {
                if reachable.insert(s.clone()) {
                    q.push_back(s.clone());
                }
            }
            while let Some(curr) = q.pop_front() {
                if let Some(neighbors) = adj.get(&curr) {
                    for edge in neighbors {
                        if reachable.insert(edge.to.clone()) {
                            q.push_back(edge.to.clone());
                        }
                    }
                }
            }
        };
        mark_reachable(&seed_ids, &mut reachable_unbounded);

        let all_visible_ids: Vec<String> = visible_nodes.keys().cloned().collect();
        for start in all_visible_ids {
            if !reachable_unbounded.contains(&start) {
                mark_reachable(std::slice::from_ref(&start), &mut reachable_unbounded);
                run_bfs_from(
                    &[start],
                    &mut visited,
                    &mut node_hops,
                    &mut out_nodes,
                    &mut out_edges,
                    &mut truncated,
                );
            }
        }
    }

    let mut sorted_nodes: Vec<TraceNode> = out_nodes.into_values().collect();
    sorted_nodes.sort_by(|a, b| {
        a.hop
            .cmp(&b.hop)
            .then_with(|| a.offset.cmp(&b.offset))
            .then_with(|| a.update_id.cmp(&b.update_id))
            .then_with(|| a.node_id.cmp(&b.node_id))
    });
    let sorted_edges: Vec<TraceEdge> = out_edges.into_iter().collect();

    // 6. Cross-join X-Ray Zero-Payload summaries (`M-09`) by `update_id` / `root_hash`.
    let mut traced_keys: BTreeSet<String> = BTreeSet::new();
    for node in &sorted_nodes {
        if !node.redacted && !node.update_id.is_empty() {
            traced_keys.insert(node.update_id.clone());
            if let Some(rh) = update_root_hashes.get(&node.update_id) {
                traced_keys.insert(rh.clone());
            }
        }
    }
    let mut joined_xray: BTreeSet<XRayJoinSummary> = BTreeSet::new();
    for xr in input.xray_records {
        let matched = traced_keys.contains(&xr.root_hash)
            || xr
                .update_id
                .as_deref()
                .is_some_and(|uid| traced_keys.contains(uid));
        if matched {
            joined_xray.insert(xr.clone());
        }
    }
    let xray = (!joined_xray.is_empty()).then(|| joined_xray.into_iter().collect());

    TraceReport {
        query: input.query,
        nodes: sorted_nodes,
        edges: sorted_edges,
        max_hops: input.max_hops,
        truncated,
        xray,
        privacy_note: PRIVACY_NOTE.to_string(),
    }
}

fn resolve_local_child(
    update_id: &str,
    child_ref: &str,
    by_update_local: &BTreeMap<(String, String), String>,
    visible_nodes: &BTreeMap<String, RawTraceEvent>,
) -> Option<String> {
    if let Some(found) = by_update_local.get(&(update_id.to_string(), child_ref.to_string())) {
        return Some(found.clone());
    }
    if visible_nodes.contains_key(child_ref) {
        return Some(child_ref.to_string());
    }
    None
}

fn select_seed_nodes(
    visible_nodes: &BTreeMap<String, RawTraceEvent>,
    redacted_nodes: &BTreeMap<String, TraceNode>,
    adj: &BTreeMap<String, BTreeSet<AdjTarget>>,
    in_degree: &BTreeMap<String, usize>,
    seed_update_ids: &BTreeSet<String>,
    template_filter: Option<&str>,
) -> Vec<String> {
    let mut seeds: BTreeSet<String> = BTreeSet::new();

    if !seed_update_ids.is_empty() {
        let seed_set: BTreeSet<String> = visible_nodes
            .iter()
            .filter(|(_, ev)| seed_update_ids.contains(&ev.update_id))
            .map(|(k, _)| k.clone())
            .collect();
        let mut internal_in: BTreeMap<String, usize> = BTreeMap::new();
        for id in &seed_set {
            internal_in.insert(id.clone(), 0);
        }
        for id in &seed_set {
            if let Some(targets) = adj.get(id) {
                for t in targets {
                    if seed_set.contains(&t.to) {
                        *internal_in.entry(t.to.clone()).or_insert(0) += 1;
                    }
                }
            }
        }
        for (id, deg) in &internal_in {
            if *deg == 0 {
                seeds.insert(id.clone());
            }
        }
        if seeds.is_empty() {
            seeds.extend(seed_set.iter().cloned());
        }
        // Include redacted-origin placeholders pointing directly into a seed update so
        // invisible contract origins are explicitly surfaced.
        for (from, targets) in adj {
            if redacted_nodes.contains_key(from) && targets.iter().any(|t| seed_set.contains(&t.to))
            {
                seeds.insert(from.clone());
            }
        }
    } else if let Some(tpl) = template_filter {
        let matching: BTreeSet<String> = visible_nodes
            .iter()
            .filter(|(_, ev)| matches_template_suffix(&ev.template_id, tpl))
            .map(|(k, _)| k.clone())
            .collect();
        let mut matched_in: BTreeMap<String, usize> = BTreeMap::new();
        for id in &matching {
            matched_in.insert(id.clone(), 0);
        }
        for id in &matching {
            if let Some(targets) = adj.get(id) {
                for t in targets {
                    if matching.contains(&t.to) {
                        *matched_in.entry(t.to.clone()).or_insert(0) += 1;
                    }
                }
            }
        }
        for (id, deg) in &matched_in {
            if *deg == 0 {
                seeds.insert(id.clone());
            }
        }
        if seeds.is_empty() {
            seeds.extend(matching);
        }
    } else {
        for (id, deg) in in_degree {
            if *deg == 0 {
                seeds.insert(id.clone());
            }
        }
    }

    let mut ordered: Vec<String> = seeds.into_iter().collect();
    ordered.sort_by(|a, b| {
        seed_sort_key(a, visible_nodes, redacted_nodes).cmp(&seed_sort_key(
            b,
            visible_nodes,
            redacted_nodes,
        ))
    });
    ordered
}

fn seed_sort_key<'a>(
    id: &'a str,
    visible_nodes: &'a BTreeMap<String, RawTraceEvent>,
    redacted_nodes: &'a BTreeMap<String, TraceNode>,
) -> (u8, i64, &'a str, &'a str) {
    if let Some(ev) = visible_nodes.get(id) {
        (0u8, ev.offset, ev.update_id.as_str(), id)
    } else if let Some(rn) = redacted_nodes.get(id) {
        (1u8, rn.offset, rn.update_id.as_str(), id)
    } else {
        (2u8, 0i64, "", id)
    }
}

fn materialize_node(
    id: &str,
    hop: usize,
    visible_nodes: &BTreeMap<String, RawTraceEvent>,
    redacted_nodes: &BTreeMap<String, TraceNode>,
) -> Option<TraceNode> {
    if let Some(ev) = visible_nodes.get(id) {
        let (kind, choice, consuming) = match &ev.kind {
            RawEventKind::Create => ("Create".to_string(), None, None),
            RawEventKind::Exercise { choice, consuming } => (
                "Exercise".to_string(),
                Some(choice.clone()),
                Some(*consuming),
            ),
            RawEventKind::Archive => ("Archive".to_string(), None, Some(true)),
        };
        return Some(TraceNode {
            node_id: id.to_string(),
            hop,
            update_id: ev.update_id.clone(),
            offset: ev.offset,
            kind,
            choice,
            consuming,
            contract_id: ev.contract_id.clone(),
            template_id: ev.template_id.clone(),
            traceparent: ev.traceparent.clone(),
            visibility: "visible".to_string(),
            redacted: false,
        });
    }
    redacted_nodes.get(id).map(|rn| {
        let mut cloned = rn.clone();
        cloned.hop = hop;
        cloned
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::json;

    use super::{
        build_trace_graph, filter_update_for_party, parse_update_json, parse_xray_records,
        render_dot, render_json, render_tree, BuildGraphInput, ParsedUpdate, RawEventKind,
        RawTraceEvent, TraceQuerySummary, REDACTED_LABEL,
    };

    fn party_set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    struct TestEventSpec<'a> {
        update_id: &'a str,
        local_id: &'a str,
        node_id: u64,
        offset: i64,
        kind: RawEventKind,
        contract_id: &'a str,
        template_id: &'a str,
        child_event_ids: &'a [&'a str],
        witnesses: &'a [&'a str],
    }

    fn make_event(spec: TestEventSpec<'_>) -> RawTraceEvent {
        RawTraceEvent {
            local_id: spec.local_id.to_string(),
            node_id: spec.node_id,
            last_descendant_node_id: None,
            update_id: spec.update_id.to_string(),
            offset: spec.offset,
            kind: spec.kind,
            contract_id: spec.contract_id.to_string(),
            template_id: spec.template_id.to_string(),
            child_event_ids: spec
                .child_event_ids
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            witness_parties: party_set(spec.witnesses),
            signatories: BTreeSet::new(),
            observers: BTreeSet::new(),
            acting_parties: BTreeSet::new(),
            traceparent: None,
            record_time: None,
        }
    }

    #[test]
    fn cyclic_graph_edges_terminate_cleanly_without_infinite_loop() {
        // Adversarial cyclic mock: A -> B -> A and self-loop on A.
        let upd = ParsedUpdate {
            update_id: "tx-cyc".to_string(),
            offset: 1,
            root_hash: None,
            traceparent: None,
            root_event_ids: vec!["A".to_string()],
            events: vec![
                make_event(TestEventSpec {
                    update_id: "tx-cyc",
                    local_id: "A",
                    node_id: 0,
                    offset: 1,
                    kind: RawEventKind::Exercise {
                        choice: "Ping".to_string(),
                        consuming: false,
                    },
                    contract_id: "cid-loop",
                    template_id: "pkg:Mod:Loop",
                    child_event_ids: &["B", "A"],
                    witnesses: &["Alice"],
                }),
                make_event(TestEventSpec {
                    update_id: "tx-cyc",
                    local_id: "B",
                    node_id: 1,
                    offset: 1,
                    kind: RawEventKind::Exercise {
                        choice: "Pong".to_string(),
                        consuming: false,
                    },
                    contract_id: "cid-loop",
                    template_id: "pkg:Mod:Loop",
                    child_event_ids: &["A"],
                    witnesses: &["Alice"],
                }),
            ],
        };

        let report = build_trace_graph(BuildGraphInput {
            query: TraceQuerySummary {
                mode: "party".to_string(),
                target: "Alice".to_string(),
                party: Some("Alice".to_string()),
                since_offset: Some(0),
                template: None,
            },
            updates: &[upd],
            seed_update_ids: &BTreeSet::new(),
            template_filter: None,
            max_hops: 8,
            xray_records: &[],
        });

        assert!(!report.truncated);
        assert!(report.nodes.iter().any(|n| n.node_id == "tx-cyc:A"));
        assert!(report.nodes.iter().any(|n| n.node_id == "tx-cyc:B"));
        let tree = render_tree(&report);
        assert!(tree.contains("tx-cyc:A") || tree.contains("Ping"));
        let dot = render_dot(&report);
        assert!(dot.starts_with("digraph canton_trace {"));
    }

    #[test]
    fn max_hops_2_truncates_chain_at_depth_2_with_truncated_true() {
        // Chain: Create(c1) [hop 0] -> Exercise(c1) [hop 1] -> Create(c2) [hop 2] -> Exercise(c2) [hop 3, truncated]
        let u1 = ParsedUpdate {
            update_id: "tx1".to_string(),
            offset: 1,
            root_hash: None,
            traceparent: None,
            root_event_ids: vec!["0".to_string()],
            events: vec![make_event(TestEventSpec {
                update_id: "tx1",
                local_id: "0",
                node_id: 0,
                offset: 1,
                kind: RawEventKind::Create,
                contract_id: "c1",
                template_id: "pkg:Asset:Holding",
                child_event_ids: &[],
                witnesses: &["BankA"],
            })],
        };
        let u2 = ParsedUpdate {
            update_id: "tx2".to_string(),
            offset: 2,
            root_hash: None,
            traceparent: None,
            root_event_ids: vec!["0".to_string()],
            events: vec![
                make_event(TestEventSpec {
                    update_id: "tx2",
                    local_id: "0",
                    node_id: 0,
                    offset: 2,
                    kind: RawEventKind::Exercise {
                        choice: "Transfer".to_string(),
                        consuming: true,
                    },
                    contract_id: "c1",
                    template_id: "pkg:Asset:Holding",
                    child_event_ids: &["1"],
                    witnesses: &["BankA"],
                }),
                make_event(TestEventSpec {
                    update_id: "tx2",
                    local_id: "1",
                    node_id: 1,
                    offset: 2,
                    kind: RawEventKind::Create,
                    contract_id: "c2",
                    template_id: "pkg:Asset:Holding",
                    child_event_ids: &[],
                    witnesses: &["BankA"],
                }),
            ],
        };
        let u3 = ParsedUpdate {
            update_id: "tx3".to_string(),
            offset: 3,
            root_hash: None,
            traceparent: None,
            root_event_ids: vec!["0".to_string()],
            events: vec![make_event(TestEventSpec {
                update_id: "tx3",
                local_id: "0",
                node_id: 0,
                offset: 3,
                kind: RawEventKind::Exercise {
                    choice: "Settle".to_string(),
                    consuming: true,
                },
                contract_id: "c2",
                template_id: "pkg:Asset:Holding",
                child_event_ids: &[],
                witnesses: &["BankA"],
            })],
        };

        let report = build_trace_graph(BuildGraphInput {
            query: TraceQuerySummary {
                mode: "party".to_string(),
                target: "BankA".to_string(),
                party: Some("BankA".to_string()),
                since_offset: Some(0),
                template: None,
            },
            updates: &[u1, u2, u3],
            seed_update_ids: &BTreeSet::new(),
            template_filter: None,
            max_hops: 2,
            xray_records: &[],
        });

        assert!(report.truncated, "depth 3 edge must set truncated=true");
        assert_eq!(report.max_hops, 2);
        assert!(report.nodes.iter().all(|n| n.hop <= 2));
        assert_eq!(report.nodes.len(), 3);
        assert!(!report.nodes.iter().any(|n| n.update_id == "tx3"));
    }

    #[test]
    fn parses_tree_and_flat_updates_redacts_invisible_children_and_joins_xray() {
        let tree_json = json!({
            "transaction": {
                "updateId": "upd-2",
                "offset": 20,
                "rootHash": "rh-2",
                "traceContext": {
                    "traceparent": "00-11111111111111111111111111111111-2222222222222222-01"
                },
                "eventsById": {
                    "0": {
                        "ExercisedTreeEvent": {
                            "value": {
                                "nodeId": 0,
                                "contractId": "cid-hidden-origin",
                                "templateId": "pkg:Asset:Holding",
                                "choice": "Transfer",
                                "consuming": true,
                                "childEventIds": ["1"],
                                "witnessParties": ["BankA"],
                                "choiceArgument": { "secret": "SECRET_SALARY_999" }
                            }
                        }
                    }
                }
            }
        });
        let parsed = parse_update_json(&tree_json).expect("parse tree");
        let filtered = filter_update_for_party(&parsed, "BankA").expect("visible to BankA");
        assert!(filter_update_for_party(&parsed, "BankC").is_none());

        let xray_json = json!({
            "traces": [{
                "root_hash": "rh-2",
                "blinded_view_count": 2,
                "sealed_envelope_bytes": 512,
                "daml_eval_us": 420,
                "is_participant_estimate": true,
                "verdict": "approved"
            }]
        });
        let xrays = parse_xray_records(&xray_json);
        let report = build_trace_graph(BuildGraphInput {
            query: TraceQuerySummary {
                mode: "update".to_string(),
                target: "upd-2".to_string(),
                party: Some("BankA".to_string()),
                since_offset: None,
                template: None,
            },
            updates: &[filtered],
            seed_update_ids: &BTreeSet::from(["upd-2".to_string()]),
            template_filter: None,
            max_hops: 8,
            xray_records: &xrays,
        });

        let json_out = render_json(&report).expect("json");
        assert!(!json_out.contains("SECRET_SALARY_999"));
        assert!(report
            .nodes
            .iter()
            .any(|n| n.redacted && n.visibility == REDACTED_LABEL));
        let xr = report.xray.as_ref().expect("xray joined");
        assert_eq!(xr.len(), 1);
        assert!(xr[0].is_participant_estimate);
        assert_eq!(xr[0].blinded_view_count, 2);
    }
}
