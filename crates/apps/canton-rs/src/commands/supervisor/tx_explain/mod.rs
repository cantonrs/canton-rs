//! Transaction visibility matrix explanation (`canton-rs daemon tx explain`, `S-SIM-007`) and
//! shared 6-reason classifier reused by `canton-rs simulate --visibility`.
//!
//! [CANTON-NOTE: INVARIANT] Enforces `E-A1`, `E-A2`, and `E-A3`:
//! - Per-party `LEDGER_EFFECTS` projections (`POST /v2/updates/update-by-id`) are queried
//!   independently so `cell.visible == true <=> event ∈ proj(U, party)` (never leaking an
//!   unprojected admin view to non-witness parties such as Carol in `E-01`).
//! - Every visible cell carries `>= 1` reason from the exact 6-reason vocabulary
//!   (`actor`, `choice-observer`, `divulged`, `observer`, `signatory`, `witness-by-ancestor`),
//!   and every non-visible cell carries `reasons: []`.
//! - `VisibilityMatrix` contains strictly zero contract payload fields (`createArgument`,
//!   `choiceArgument`, `exerciseResult`, `contractKey`, `createdEventBlob`, `viewValue`),
//!   guaranteeing zero-payload `visibility.json` storage in `.simrun/1` (`RR-06`).
//! - Uses `BTreeMap`/`BTreeSet` exclusively with zero floats (`f32`/`f64`) and scrubs bearer
//!   tokens from all error messages.

mod render;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};

use crate::commands::exit_code::{
    decode_exit, exit_with_message, EXIT_INTERNAL, EXIT_MISMATCH, EXIT_PREFLIGHT,
};
use crate::commands::json_http;
use crate::commands::simulate::{scrub_and_truncate, SimulationReport};

pub use self::render::{render_matrix_json, render_matrix_text, render_visibility_value_text};

use super::cli::{QueryConnectionArgs, StatusFormatArg, TxExplainArgs};
use super::creds::ExplicitTokenArgs;
use super::query::{
    build_event_format, canonical_template_string, parse_u64_json, resolve_query_auth,
    resolve_query_endpoint, EndpointTarget,
};

/// Exact 6 visibility reasons specified by `S-SIM-007` (`E-A3`).
///
/// Variant order is alphabetical in kebab-case so `BTreeSet<VisibilityReason>` serialization
/// order is deterministic across all platforms and runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VisibilityReason {
    Actor,
    ChoiceObserver,
    Divulged,
    Observer,
    Signatory,
    WitnessByAncestor,
}

impl VisibilityReason {
    /// Canonical kebab-case string representation matching `S-SIM-007`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Actor => "actor",
            Self::ChoiceObserver => "choice-observer",
            Self::Divulged => "divulged",
            Self::Observer => "observer",
            Self::Signatory => "signatory",
            Self::WitnessByAncestor => "witness-by-ancestor",
        }
    }
}

impl fmt::Display for VisibilityReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Ledger event kind tracked inside [`VisibilityEventRow`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VisibilityEventKind {
    Archive,
    Create,
    Exercise,
    Fetch,
}

impl VisibilityEventKind {
    /// Canonical lowercase label matching JSON serialization.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Archive => "archive",
            Self::Create => "create",
            Self::Exercise => "exercise",
            Self::Fetch => "fetch",
        }
    }
}

impl fmt::Display for VisibilityEventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One cell of the visibility matrix (`vis(U, e, p) = (visible, reasons)`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VisibilityCell {
    pub reasons: Vec<VisibilityReason>,
    pub visible: bool,
}

/// One ordered event row in [`VisibilityMatrix`] (tree pre-order, zero contract payloads).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VisibilityEventRow {
    pub cells: BTreeMap<String, VisibilityCell>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub choice: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consuming: Option<bool>,
    pub contract_id: String,
    pub event_index: usize,
    pub kind: VisibilityEventKind,
    pub node_id: u64,
    pub path: Vec<usize>,
    pub template_id: String,
}

/// Canonical 6-reason transaction visibility matrix (`S-SIM-007`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VisibilityMatrix {
    pub events: Vec<VisibilityEventRow>,
    pub parties: Vec<String>,
    pub update_id: String,
}

/// Contract-level stakeholder metadata `(signatories, observers)` resolved from same-tx creates
/// or best-effort `POST /v2/contracts/contract-by-id`.
pub type ContractStakeholderMap = BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)>;

#[derive(Clone, Debug)]
struct MergedEvent {
    node_id: u64,
    last_descendant_node_id: u64,
    kind: VisibilityEventKind,
    contract_id: String,
    template_id: String,
    choice: Option<String>,
    consuming: Option<bool>,
    signatories: BTreeSet<String>,
    observers: BTreeSet<String>,
    acting_parties: BTreeSet<String>,
    choice_observers: BTreeSet<String>,
    divulged_parties: BTreeSet<String>,
    visible_parties: BTreeSet<String>,
}

struct AncestorFrame {
    last_descendant: u64,
    path: Vec<usize>,
    next_child_idx: usize,
    visible_parties: BTreeSet<String>,
}

fn ensure_exit(err: String, code: i32, token: Option<&str>) -> String {
    let (_existing, decoded) = decode_exit(&err);
    let clean = scrub_and_truncate(decoded.unwrap_or(&err), token);
    exit_with_message(code, clean)
}

fn extract_string_set(body: &Json, key: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(arr) = body.get(key).and_then(Json::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                if !s.is_empty() {
                    set.insert(s.to_string());
                }
            }
        }
    }
    set
}

fn unwrap_event_variant(ev: &Json) -> Option<(VisibilityEventKind, &Json)> {
    if let Some(ce) = ev.get("CreatedEvent") {
        Some((VisibilityEventKind::Create, ce))
    } else if let Some(ee) = ev.get("ExercisedEvent") {
        Some((VisibilityEventKind::Exercise, ee))
    } else if let Some(ae) = ev.get("ArchivedEvent") {
        Some((VisibilityEventKind::Archive, ae))
    } else if let Some(fe) = ev.get("FetchEvent") {
        Some((VisibilityEventKind::Fetch, fe))
    } else {
        None
    }
}

/// Validates and parses `--parties` entries (`EXIT_PREFLIGHT (2)` on empty/invalid entries).
///
/// Accepts both comma-separated (`--parties p1,p2`) and repeated (`--parties p1 --parties p2`) forms.
pub fn parse_parties_arg(raw_entries: &[String]) -> Result<Option<BTreeSet<String>>, String> {
    if raw_entries.is_empty() {
        return Ok(None);
    }
    let mut parties = BTreeSet::new();
    for entry in raw_entries {
        if entry.is_empty() {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "invalid --parties: empty party entry",
            ));
        }
        for segment in entry.split(',') {
            let trimmed = segment.trim();
            if trimmed.is_empty()
                || trimmed != segment
                || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    format!(
                        "invalid --parties entry '{segment}': party IDs must be non-empty without whitespace or control characters"
                    ),
                ));
            }
            parties.insert(trimmed.to_string());
        }
    }
    if parties.is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "invalid --parties: at least one party is required when --parties is specified",
        ));
    }
    Ok(Some(parties))
}

/// Performs all local preflight checks BEFORE endpoint resolution or any HTTP request (`EXIT_PREFLIGHT`).
pub fn validate_explain_args(
    conn: &QueryConnectionArgs,
    args: &TxExplainArgs,
) -> Result<Option<BTreeSet<String>>, String> {
    if conn.name.is_some() && conn.state_dir.is_some() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "cannot combine --name with --state-dir",
        ));
    }
    if conn.url.is_some() && (conn.name.is_some() || conn.state_dir.is_some()) {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "cannot combine --url with --name or --state-dir",
        ));
    }
    if conn.token_env.is_some() && conn.token_file.is_some() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "cannot combine --token-env with --token-file",
        ));
    }
    let id = args.id.as_str();
    if id.trim().is_empty() || id.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "invalid --id: update ID must be non-empty and contain no whitespace or control characters",
        ));
    }
    parse_parties_arg(&args.parties)
}

/// Fetches all known parties from `GET /v2/parties` in deterministic sorted order.
fn fetch_known_parties(
    ep: &EndpointTarget,
    token: Option<&str>,
) -> Result<BTreeSet<String>, String> {
    let (status, resp) =
        json_http::call_with_token(&ep.host, ep.port, "GET", "/v2/parties", None, token).map_err(
            |e| {
                ensure_exit(
                    format!("GET {}/v2/parties failed: {e}", ep.base_url),
                    EXIT_INTERNAL,
                    token,
                )
            },
        )?;
    if status != 200 {
        let code = if status == 400 {
            EXIT_PREFLIGHT
        } else {
            EXIT_INTERNAL
        };
        let cause = json_http::error_cause(&resp);
        return Err(ensure_exit(
            format!(
                "GET {}/v2/parties returned HTTP {status}: {cause}",
                ep.base_url
            ),
            code,
            token,
        ));
    }

    let mut parties = BTreeSet::new();
    if let Some(arr) = resp.get("partyDetails").and_then(Json::as_array) {
        for item in arr {
            if let Some(p) = item.get("party").and_then(Json::as_str) {
                if !p.is_empty() {
                    parties.insert(p.to_string());
                }
            }
        }
    } else if let Some(arr) = resp.get("parties").and_then(Json::as_array) {
        for item in arr {
            if let Some(p) = item.as_str() {
                if !p.is_empty() {
                    parties.insert(p.to_string());
                }
            }
        }
    }
    Ok(parties)
}

/// Queries one party's `LEDGER_EFFECTS` projection for update `update_id` (`S-DX-005` semantics).
fn fetch_party_projection(
    ep: &EndpointTarget,
    token: Option<&str>,
    update_id: &str,
    party: &str,
) -> Result<Vec<Json>, String> {
    let req = json!({
        "updateId": update_id,
        "updateFormat": {
            "includeTransactions": {
                "eventFormat": build_event_format(party, None, &[]),
                "transactionShape": "TRANSACTION_SHAPE_LEDGER_EFFECTS"
            }
        }
    });
    let (status, resp) = json_http::call_json_with_token(
        &ep.host,
        ep.port,
        "POST",
        "/v2/updates/update-by-id",
        Some(&req),
        token,
    )
    .map_err(|e| {
        ensure_exit(
            format!("POST {}/v2/updates/update-by-id failed: {e}", ep.base_url),
            EXIT_INTERNAL,
            token,
        )
    })?;

    if status == 404 {
        return Ok(Vec::new());
    }
    if status != 200 {
        let code = if status == 400 {
            EXIT_PREFLIGHT
        } else {
            EXIT_INTERNAL
        };
        let cause = json_http::error_cause(&resp);
        return Err(ensure_exit(
            format!(
                "POST {}/v2/updates/update-by-id failed ({status}): {cause}",
                ep.base_url
            ),
            code,
            token,
        ));
    }

    let events = resp
        .pointer("/update/Transaction/value/events")
        .or_else(|| resp.pointer("/transaction/events"))
        .or_else(|| resp.get("events"))
        .and_then(Json::as_array)
        .cloned()
        .unwrap_or_default();
    Ok(events)
}

/// Best-effort read-only stakeholder lookup for pre-existing exercised contracts via
/// `POST /v2/contracts/contract-by-id` (active or archived).
///
/// [CANTON-NOTE: SEMANTICS] Canton 3.7.2 `ExercisedEvent` protobuf does not repeat contract
/// `signatories`/`observers` on the wire (`event.proto:261-373`). Querying `contract-by-id`
/// recovers exact stakeholders for pre-existing contracts so `E-02` vs `E-03` (`observer` vs
/// `divulged`) classifies accurately against live Canton/canton-rs participants.
fn fetch_contract_stakeholders(
    ep: &EndpointTarget,
    token: Option<&str>,
    contract_id: &str,
    querying_parties: &[String],
) -> Option<(BTreeSet<String>, BTreeSet<String>)> {
    if contract_id.is_empty() {
        return None;
    }
    let req = json!({
        "contractId": contract_id,
        "queryingParties": querying_parties,
    });
    let (status, resp) = json_http::call_json_with_token(
        &ep.host,
        ep.port,
        "POST",
        "/v2/contracts/contract-by-id",
        Some(&req),
        token,
    )
    .ok()?;
    if status != 200 {
        return None;
    }
    let ce = resp.get("createdEvent").unwrap_or(&resp);
    let sigs = extract_string_set(ce, "signatories");
    let obs = extract_string_set(ce, "observers");
    if sigs.is_empty() && obs.is_empty() {
        None
    } else {
        Some((sigs, obs))
    }
}

fn classify_visible_reasons(
    ev: &MergedEvent,
    party: &str,
    ancestor_visible_parties: &BTreeSet<String>,
    created_in_update: &BTreeSet<String>,
) -> Vec<VisibilityReason> {
    let mut reasons = BTreeSet::new();

    if ev.signatories.contains(party) {
        reasons.insert(VisibilityReason::Signatory);
    }
    if ev.observers.contains(party) {
        reasons.insert(VisibilityReason::Observer);
    }
    if ev.kind == VisibilityEventKind::Exercise && ev.acting_parties.contains(party) {
        reasons.insert(VisibilityReason::Actor);
    }
    if ev.kind == VisibilityEventKind::Exercise && ev.choice_observers.contains(party) {
        reasons.insert(VisibilityReason::ChoiceObserver);
    }
    if ev.divulged_parties.contains(party) {
        reasons.insert(VisibilityReason::Divulged);
    }

    if reasons.is_empty() {
        if ev.kind == VisibilityEventKind::Fetch {
            reasons.insert(VisibilityReason::Divulged);
        } else if ancestor_visible_parties.contains(party) {
            // [CANTON-NOTE: SEMANTICS] In Canton (`V-03` / `E-03`), when an enclosing exercise
            // fetches or exercises a pre-existing contract (`!created_in_update`) whose
            // stakeholders do not include `party`, that contract is divulged to `party`.
            // Newly created child events (or exercises on tx-local contracts) seen via an
            // enclosing exercise are `witness-by-ancestor`.
            if ev.kind == VisibilityEventKind::Exercise
                && !ev.contract_id.is_empty()
                && !created_in_update.contains(&ev.contract_id)
            {
                reasons.insert(VisibilityReason::Divulged);
            } else {
                reasons.insert(VisibilityReason::WitnessByAncestor);
            }
        } else if ev.kind == VisibilityEventKind::Exercise {
            // [CANTON-NOTE: SEMANTICS] Canton 3.7.2 Ledger API v2 `ExercisedEvent` does not carry
            // a dedicated `choiceObservers` wire field; a non-stakeholder, non-actor party who
            // witnesses a root exercise without an enclosing ancestor is a `choice-observer`.
            reasons.insert(VisibilityReason::ChoiceObserver);
        } else {
            reasons.insert(VisibilityReason::Divulged);
        }
    }

    reasons.into_iter().collect()
}

/// Builds the canonical 6-reason [`VisibilityMatrix`] from per-party `LEDGER_EFFECTS` projections.
///
/// [CANTON-NOTE: INVARIANT] `cell.visible == true` iff the event was present in `projections[party]`.
/// Events are unioned across parties by `nodeId` in deterministic ascending tree pre-order,
/// preserving sparse `nodeId` gaps and computing exact parent-child `path` vectors from
/// `lastDescendantNodeId`.
pub fn build_visibility_matrix(
    update_id: &str,
    parties: &BTreeSet<String>,
    projections: &BTreeMap<String, Vec<Json>>,
    external_stakeholders: &ContractStakeholderMap,
) -> VisibilityMatrix {
    let mut merged: BTreeMap<u64, MergedEvent> = BTreeMap::new();

    for (party, events) in projections {
        for (idx, ev) in events.iter().enumerate() {
            let Some((kind, body)) = unwrap_event_variant(ev) else {
                continue;
            };
            let node_id = parse_u64_json(body.get("nodeId")).unwrap_or(idx as u64);
            let last_desc = parse_u64_json(body.get("lastDescendantNodeId")).unwrap_or(node_id);
            let contract_id = body
                .get("contractId")
                .and_then(Json::as_str)
                .unwrap_or_default()
                .to_string();
            let template_id = canonical_template_string(body.get("templateId"));
            let choice = body
                .get("choice")
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from);
            let consuming = body.get("consuming").and_then(Json::as_bool);
            let sigs = extract_string_set(body, "signatories");
            let obs = extract_string_set(body, "observers");
            let actors = extract_string_set(body, "actingParties");
            let choice_obs = extract_string_set(body, "choiceObservers");
            let mut divulged = extract_string_set(body, "divulgedTo");
            divulged.extend(extract_string_set(body, "fetchWitnessParties"));
            if body.get("divulged").and_then(Json::as_bool) == Some(true) {
                divulged.insert(party.clone());
            }

            let entry = merged.entry(node_id).or_insert_with(|| MergedEvent {
                node_id,
                last_descendant_node_id: last_desc,
                kind,
                contract_id: contract_id.clone(),
                template_id: template_id.clone(),
                choice: choice.clone(),
                consuming,
                signatories: BTreeSet::new(),
                observers: BTreeSet::new(),
                acting_parties: BTreeSet::new(),
                choice_observers: BTreeSet::new(),
                divulged_parties: BTreeSet::new(),
                visible_parties: BTreeSet::new(),
            });
            if last_desc > entry.last_descendant_node_id {
                entry.last_descendant_node_id = last_desc;
            }
            if entry.contract_id.is_empty() && !contract_id.is_empty() {
                entry.contract_id = contract_id;
            }
            if (entry.template_id.is_empty() || entry.template_id == "<unknown>")
                && !template_id.is_empty()
            {
                entry.template_id = template_id;
            }
            if entry.choice.is_none() {
                entry.choice = choice;
            }
            if entry.consuming.is_none() {
                entry.consuming = consuming;
            }
            entry.signatories.extend(sigs);
            entry.observers.extend(obs);
            entry.acting_parties.extend(actors);
            entry.choice_observers.extend(choice_obs);
            entry.divulged_parties.extend(divulged);
            entry.visible_parties.insert(party.clone());
        }
    }

    // Track contracts created within this update and assemble complete contract stakeholder map.
    let mut created_in_update: BTreeSet<String> = BTreeSet::new();
    let mut stakeholders: ContractStakeholderMap = external_stakeholders.clone();
    for ev in merged.values() {
        if ev.kind == VisibilityEventKind::Create && !ev.contract_id.is_empty() {
            created_in_update.insert(ev.contract_id.clone());
            let entry = stakeholders
                .entry(ev.contract_id.clone())
                .or_insert_with(|| (BTreeSet::new(), BTreeSet::new()));
            entry.0.extend(ev.signatories.iter().cloned());
            entry.1.extend(ev.observers.iter().cloned());
        }
    }

    for ev in merged.values_mut() {
        if ev.kind != VisibilityEventKind::Create && !ev.contract_id.is_empty() {
            if let Some((sigs, obs)) = stakeholders.get(&ev.contract_id) {
                if ev.signatories.is_empty() {
                    ev.signatories.extend(sigs.iter().cloned());
                }
                if ev.observers.is_empty() {
                    ev.observers.extend(obs.iter().cloned());
                }
            }
        }
    }

    let ordered_parties: Vec<String> = parties.iter().cloned().collect();
    let mut rows = Vec::with_capacity(merged.len());
    let mut stack: Vec<AncestorFrame> = Vec::new();
    let mut root_next_idx = 0usize;

    for (event_index, ev) in merged.values().enumerate() {
        while stack
            .last()
            .is_some_and(|top| ev.node_id > top.last_descendant)
        {
            stack.pop();
        }
        let path = if let Some(parent) = stack.last_mut() {
            let mut p = parent.path.clone();
            p.push(parent.next_child_idx);
            parent.next_child_idx += 1;
            p
        } else {
            let p = vec![root_next_idx];
            root_next_idx += 1;
            p
        };

        let mut ancestor_visible = BTreeSet::new();
        for frame in &stack {
            ancestor_visible.extend(frame.visible_parties.iter().cloned());
        }

        let mut cells = BTreeMap::new();
        for party in &ordered_parties {
            let visible = ev.visible_parties.contains(party);
            let reasons = if visible {
                classify_visible_reasons(ev, party, &ancestor_visible, &created_in_update)
            } else {
                Vec::new()
            };
            cells.insert(party.clone(), VisibilityCell { reasons, visible });
        }

        rows.push(VisibilityEventRow {
            cells,
            choice: ev.choice.clone(),
            consuming: ev.consuming,
            contract_id: ev.contract_id.clone(),
            event_index,
            kind: ev.kind,
            node_id: ev.node_id,
            path: path.clone(),
            template_id: ev.template_id.clone(),
        });

        if ev.kind == VisibilityEventKind::Exercise && ev.last_descendant_node_id > ev.node_id {
            stack.push(AncestorFrame {
                last_descendant: ev.last_descendant_node_id,
                path,
                next_child_idx: 0,
                visible_parties: ev.visible_parties.clone(),
            });
        }
    }

    VisibilityMatrix {
        events: rows,
        parties: ordered_parties,
        update_id: update_id.to_string(),
    }
}

fn collect_event_cids(
    events: &[Json],
    created_cids: &mut BTreeSet<String>,
    needed_cids: &mut BTreeSet<String>,
) {
    for ev in events {
        let Some((kind, body)) = unwrap_event_variant(ev) else {
            continue;
        };
        let Some(cid) = body
            .get("contractId")
            .and_then(Json::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if kind == VisibilityEventKind::Create {
            created_cids.insert(cid.to_string());
        } else {
            let has_sigs = !extract_string_set(body, "signatories").is_empty();
            let has_obs = !extract_string_set(body, "observers").is_empty();
            if !has_sigs && !has_obs {
                needed_cids.insert(cid.to_string());
            }
        }
    }
}

/// Best-effort read-only lookup of pre-existing exercised contract stakeholders for a
/// [`SimulationReport`] via `POST /v2/contracts/contract-by-id`.
///
/// [CANTON-NOTE: SEMANTICS] Mirrors [`cmd_tx_explain`] Step 4 so `canton-rs simulate --visibility`
/// and `simulate rerun` resolve true contract `signatories`/`observers` for pre-existing contracts
/// whose `ExercisedEvent` wire JSON omits them (`event.proto:261-373`). Issues zero HTTP requests
/// when all exercised contracts were created inside the simulation or already carry inline fields.
pub fn fetch_simulation_stakeholders(
    ep: &EndpointTarget,
    token: Option<&str>,
    report: &SimulationReport,
) -> ContractStakeholderMap {
    let Some(raw_events) = report
        .transaction
        .as_ref()
        .and_then(|tx| tx.get("events"))
        .and_then(Json::as_array)
    else {
        return BTreeMap::new();
    };

    let mut created_cids = BTreeSet::new();
    let mut parties = BTreeSet::new();
    for created in &report.created {
        if !created.contract_id.is_empty() {
            created_cids.insert(created.contract_id.clone());
        }
        parties.extend(created.signatories.iter().cloned());
        parties.extend(created.observers.iter().cloned());
    }
    for view in &report.views {
        parties.extend(view.informees.iter().cloned());
    }

    let mut needed_cids = BTreeSet::new();
    collect_event_cids(raw_events, &mut created_cids, &mut needed_cids);
    needed_cids.retain(|cid| !created_cids.contains(cid));
    if needed_cids.is_empty() {
        return BTreeMap::new();
    }

    for ev in raw_events {
        if let Some((_, body)) = unwrap_event_variant(ev) {
            for key in [
                "witnessParties",
                "signatories",
                "observers",
                "actingParties",
                "choiceObservers",
            ] {
                parties.extend(extract_string_set(body, key));
            }
        }
    }
    let querying_parties: Vec<String> = parties.into_iter().collect();

    let mut out = BTreeMap::new();
    for cid in needed_cids {
        if let Some(pair) = fetch_contract_stakeholders(ep, token, &cid, &querying_parties) {
            out.insert(cid, pair);
        }
    }
    out
}

/// Computes the 6-reason [`VisibilityMatrix`] offline from a [`SimulationReport`] for
/// `canton-rs simulate --visibility` (`S-SIM-007` + `S-SIM-011`).
///
/// Delegates to [`build_visibility_matrix_from_simulation_with_stakeholders`] with an empty
/// external stakeholder map (suitable for offline unit tests and create-only reports).
#[cfg(test)]
pub fn build_visibility_matrix_from_simulation(
    report: &SimulationReport,
) -> Option<VisibilityMatrix> {
    build_visibility_matrix_from_simulation_with_stakeholders(report, &BTreeMap::new())
}

/// Computes the 6-reason [`VisibilityMatrix`] from a [`SimulationReport`] merged with optional
/// pre-existing contract stakeholders resolved via [`fetch_simulation_stakeholders`].
///
/// Builds exact per-party projections `proj(tx, p) = { e ∈ tx.events | p ∈ witnessParties(e) }`
/// and feeds them into [`build_visibility_matrix`] so `simulate --visibility` and
/// `daemon tx explain` share identical classification logic.
pub fn build_visibility_matrix_from_simulation_with_stakeholders(
    report: &SimulationReport,
    external_stakeholders: &ContractStakeholderMap,
) -> Option<VisibilityMatrix> {
    let tx = report.transaction.as_ref()?;
    let raw_events = tx.get("events").and_then(Json::as_array)?;
    let update_id = tx
        .get("updateId")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("simulated");

    let mut parties: BTreeSet<String> = BTreeSet::new();
    let mut stakeholders: ContractStakeholderMap = external_stakeholders.clone();

    for created in &report.created {
        let sigs: BTreeSet<String> = created.signatories.iter().cloned().collect();
        let obs: BTreeSet<String> = created.observers.iter().cloned().collect();
        parties.extend(sigs.iter().cloned());
        parties.extend(obs.iter().cloned());
        if !created.contract_id.is_empty() {
            stakeholders.insert(created.contract_id.clone(), (sigs, obs));
        }
    }
    for view in &report.views {
        parties.extend(view.informees.iter().cloned());
    }
    for ev in raw_events {
        if let Some((_, body)) = unwrap_event_variant(ev) {
            for key in [
                "witnessParties",
                "signatories",
                "observers",
                "actingParties",
                "choiceObservers",
                "divulgedTo",
                "fetchWitnessParties",
            ] {
                parties.extend(extract_string_set(body, key));
            }
        }
    }

    // Build per-party projections honoring `witnessParties` strictly (`V-A2`).
    // If a minimal synthetic fixture omits `witnessParties` entirely on an event, fall back to
    // its direct stakeholders/actors + enclosing exercise witnesses.
    let mut projections: BTreeMap<String, Vec<Json>> = BTreeMap::new();
    for party in &parties {
        projections.insert(party.clone(), Vec::new());
    }

    let mut fallback_stack: Vec<(u64, BTreeSet<String>)> = Vec::new();
    for (idx, ev) in raw_events.iter().enumerate() {
        let Some((kind, body)) = unwrap_event_variant(ev) else {
            continue;
        };
        let node_id = parse_u64_json(body.get("nodeId")).unwrap_or(idx as u64);
        let last_desc = parse_u64_json(body.get("lastDescendantNodeId")).unwrap_or(node_id);
        while fallback_stack
            .last()
            .is_some_and(|(top_last, _)| node_id > *top_last)
        {
            fallback_stack.pop();
        }

        let witnesses: BTreeSet<String> = if body.get("witnessParties").is_some() {
            extract_string_set(body, "witnessParties")
        } else {
            let mut inferred = extract_string_set(body, "signatories");
            inferred.extend(extract_string_set(body, "observers"));
            inferred.extend(extract_string_set(body, "actingParties"));
            inferred.extend(extract_string_set(body, "choiceObservers"));
            inferred.extend(extract_string_set(body, "divulgedTo"));
            if let Some(cid) = body.get("contractId").and_then(Json::as_str) {
                if let Some((sigs, obs)) = stakeholders.get(cid) {
                    inferred.extend(sigs.iter().cloned());
                    if kind != VisibilityEventKind::Exercise
                        || body.get("consuming").and_then(Json::as_bool) != Some(false)
                    {
                        inferred.extend(obs.iter().cloned());
                    }
                }
            }
            for (_, anc_w) in &fallback_stack {
                inferred.extend(anc_w.iter().cloned());
            }
            inferred
        };

        for party in &witnesses {
            parties.insert(party.clone());
            projections
                .entry(party.clone())
                .or_default()
                .push(ev.clone());
        }
        if kind == VisibilityEventKind::Exercise && last_desc > node_id {
            fallback_stack.push((last_desc, witnesses));
        }
    }

    Some(build_visibility_matrix(
        update_id,
        &parties,
        &projections,
        &stakeholders,
    ))
}

#[cfg(test)]
#[derive(Default)]
struct NodeRoleMeta {
    signatories: BTreeSet<String>,
    observers: BTreeSet<String>,
    actors: BTreeSet<String>,
}

/// Checks `E-A1` (projection equivalence) and `E-A3` (reason soundness) across every cell of a
/// [`VisibilityMatrix`], returning a list of violation descriptions (empty iff sound).
#[cfg(test)]
pub fn verify_matrix_soundness(
    matrix: &VisibilityMatrix,
    projections: &BTreeMap<String, Vec<Json>>,
    contract_stakeholders: &ContractStakeholderMap,
) -> Vec<String> {
    let mut violations = Vec::new();
    let mut proj_nodes: BTreeMap<&str, BTreeSet<u64>> = BTreeMap::new();
    let mut node_meta: BTreeMap<u64, NodeRoleMeta> = BTreeMap::new();

    for (party, events) in projections {
        let set = proj_nodes.entry(party.as_str()).or_default();
        for (idx, ev) in events.iter().enumerate() {
            if let Some((_, body)) = unwrap_event_variant(ev) {
                let nid = parse_u64_json(body.get("nodeId")).unwrap_or(idx as u64);
                set.insert(nid);
                let meta = node_meta.entry(nid).or_default();
                meta.signatories
                    .extend(extract_string_set(body, "signatories"));
                meta.observers.extend(extract_string_set(body, "observers"));
                meta.actors
                    .extend(extract_string_set(body, "actingParties"));
            }
        }
    }

    for row in &matrix.events {
        let mut expected_sigs = BTreeSet::new();
        let mut expected_obs = BTreeSet::new();
        let mut expected_actors = BTreeSet::new();
        if let Some(meta) = node_meta.get(&row.node_id) {
            expected_sigs.extend(meta.signatories.iter().cloned());
            expected_obs.extend(meta.observers.iter().cloned());
            expected_actors.extend(meta.actors.iter().cloned());
        }
        if let Some((s, o)) = contract_stakeholders.get(&row.contract_id) {
            if expected_sigs.is_empty() {
                expected_sigs.extend(s.iter().cloned());
            }
            if expected_obs.is_empty() {
                expected_obs.extend(o.iter().cloned());
            }
        }

        for party in &matrix.parties {
            let Some(cell) = row.cells.get(party) else {
                violations.push(format!(
                    "E-A1: missing cell for node={} party={party}",
                    row.node_id
                ));
                continue;
            };
            let in_proj = proj_nodes
                .get(party.as_str())
                .is_some_and(|nodes| nodes.contains(&row.node_id));
            if cell.visible != in_proj {
                violations.push(format!(
                    "E-A1: node={} party={party} visible={} != in_proj={in_proj}",
                    row.node_id, cell.visible
                ));
            }
            if cell.visible && cell.reasons.is_empty() {
                violations.push(format!(
                    "E-A3: visible cell at node={} party={party} has empty reasons",
                    row.node_id
                ));
            }
            if !cell.visible && !cell.reasons.is_empty() {
                violations.push(format!(
                    "E-A3: non-visible cell at node={} party={party} has non-empty reasons {:?}",
                    row.node_id, cell.reasons
                ));
            }
            if cell.visible {
                let has_sig = cell.reasons.contains(&VisibilityReason::Signatory);
                let has_obs = cell.reasons.contains(&VisibilityReason::Observer);
                let has_act = cell.reasons.contains(&VisibilityReason::Actor);
                if has_sig != expected_sigs.contains(party) {
                    violations.push(format!(
                        "E-A3: signatory reason mismatch at node={} party={party} (has={has_sig}, expected={})",
                        row.node_id,
                        expected_sigs.contains(party)
                    ));
                }
                if has_obs != expected_obs.contains(party) {
                    violations.push(format!(
                        "E-A3: observer reason mismatch at node={} party={party} (has={has_obs}, expected={})",
                        row.node_id,
                        expected_obs.contains(party)
                    ));
                }
                if row.kind == VisibilityEventKind::Exercise
                    && has_act != expected_actors.contains(party)
                {
                    violations.push(format!(
                        "E-A3: actor reason mismatch at node={} party={party} (has={has_act}, expected={})",
                        row.node_id,
                        expected_actors.contains(party)
                    ));
                }
            }
        }
    }

    violations
}

/// Executes `canton-rs daemon tx explain` (`S-SIM-007`).
pub fn cmd_tx_explain(conn: &QueryConnectionArgs, args: TxExplainArgs) -> Result<(), String> {
    // Step 1: Strict local preflight BEFORE endpoint resolution or any TCP connection (`EXIT_PREFLIGHT`).
    let requested_parties = validate_explain_args(conn, &args)?;

    let resolved = resolve_query_endpoint(
        conn.url.as_deref(),
        conn.name.as_deref(),
        conn.state_dir.as_deref(),
        conn.participant.as_deref(),
    )
    .map_err(|e| ensure_exit(e, EXIT_PREFLIGHT, None))?;

    let auth = resolve_query_auth(
        &resolved,
        conn.url.as_deref(),
        conn.name.as_deref(),
        conn.state_dir.as_deref(),
        ExplicitTokenArgs {
            token_env: conn.token_env.as_deref(),
            token_file: conn.token_file.as_deref(),
        },
    )
    .map_err(|e| ensure_exit(e, EXIT_PREFLIGHT, None))?;

    let token = auth.as_ref().map(|a| a.token.as_str());
    let ep = &resolved.target;

    // [CANTON-NOTE: INVARIANT] RT-023: strictly read-only `daemon tx explain` must NEVER mutate
    // the live participant user store via `ensure_dev_admin_rights` (`POST /v2/users/*/rights`).
    // If the caller lacks read rights for a party, fail cleanly with an explicit operator hint.

    // Step 2: Determine party set (explicit `--parties` or discovered via `GET /v2/parties`).
    let parties = match requested_parties {
        Some(p) => p,
        None => fetch_known_parties(ep, token)?,
    };
    if parties.is_empty() {
        return Err(exit_with_message(
            EXIT_MISMATCH,
            format!(
                "update '{}' cannot be explained: no parties found on participant {}",
                args.id, ep.base_url
            ),
        ));
    }

    // Step 3: Query per-party `LEDGER_EFFECTS` projections independently (`E-A1`).
    let mut projections: BTreeMap<String, Vec<Json>> = BTreeMap::new();
    let mut total_events = 0usize;
    let mut created_cids = BTreeSet::new();
    let mut exercised_cids_needing_stakeholders = BTreeSet::new();

    for party in &parties {
        let events = fetch_party_projection(ep, token, &args.id, party)?;
        total_events += events.len();
        collect_event_cids(
            &events,
            &mut created_cids,
            &mut exercised_cids_needing_stakeholders,
        );
        projections.insert(party.clone(), events);
    }

    if total_events == 0 {
        return Err(exit_with_message(
            EXIT_MISMATCH,
            format!(
                "update '{}' not found or not visible to any queried party",
                args.id
            ),
        ));
    }

    // Step 4: Best-effort stakeholder lookup for pre-existing exercised contracts.
    let party_vec: Vec<String> = parties.iter().cloned().collect();
    let mut external_stakeholders: ContractStakeholderMap = BTreeMap::new();
    for cid in exercised_cids_needing_stakeholders {
        if created_cids.contains(&cid) {
            continue;
        }
        if let Some(pair) = fetch_contract_stakeholders(ep, token, &cid, &party_vec) {
            external_stakeholders.insert(cid, pair);
        }
    }

    // Step 5: Build and render canonical `VisibilityMatrix`.
    let matrix = build_visibility_matrix(&args.id, &parties, &projections, &external_stakeholders);
    match args.format {
        StatusFormatArg::Json => {
            let rendered =
                render_matrix_json(&matrix).map_err(|e| ensure_exit(e, EXIT_INTERNAL, token))?;
            println!("{rendered}");
        }
        StatusFormatArg::Text => {
            print!("{}", render_matrix_text(&matrix));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::{json, Value as Json};

    use super::{
        build_visibility_matrix, build_visibility_matrix_from_simulation, parse_parties_arg,
        render_matrix_json, render_matrix_text, validate_explain_args, verify_matrix_soundness,
        ContractStakeholderMap, VisibilityEventKind, VisibilityReason,
    };
    use crate::commands::exit_code::{decode_exit, EXIT_PREFLIGHT};
    use crate::commands::simulate::SimulationReport;
    use crate::commands::supervisor::cli::{QueryConnectionArgs, StatusFormatArg, TxExplainArgs};

    fn party_set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn base_args() -> (QueryConnectionArgs, TxExplainArgs) {
        (
            QueryConnectionArgs {
                name: None,
                state_dir: None,
                url: Some("http://127.0.0.1:7575".to_string()),
                participant: None,
                token_env: None,
                token_file: None,
            },
            TxExplainArgs {
                id: "1220deadbeef".to_string(),
                parties: Vec::new(),
                format: StatusFormatArg::Json,
            },
        )
    }

    #[test]
    fn preflight_rejects_empty_id_bad_parties_and_conflicting_flags() {
        let (conn, mut bad_id) = base_args();
        bad_id.id = "   ".to_string();
        assert_eq!(
            decode_exit(&validate_explain_args(&conn, &bad_id).expect_err("empty id")).0,
            EXIT_PREFLIGHT
        );

        for bad_parties in [
            vec!["".to_string()],
            vec!["alice,,bob".to_string()],
            vec!["alice, ".to_string()],
            vec!["alice bob".to_string()],
        ] {
            assert_eq!(
                decode_exit(&parse_parties_arg(&bad_parties).expect_err("bad parties")).0,
                EXIT_PREFLIGHT
            );
        }

        let (mut conflict_ep, args_ep) = base_args();
        conflict_ep.name = Some("inst1".to_string());
        assert_eq!(
            decode_exit(&validate_explain_args(&conflict_ep, &args_ep).expect_err("url+name")).0,
            EXIT_PREFLIGHT
        );

        let (mut conflict_tok, args_tok) = base_args();
        conflict_tok.token_env = Some("TOK".to_string());
        conflict_tok.token_file = Some(std::path::PathBuf::from("/tmp/tok"));
        assert_eq!(
            decode_exit(
                &validate_explain_args(&conflict_tok, &args_tok).expect_err("tok conflict")
            )
            .0,
            EXIT_PREFLIGHT
        );

        let parsed = parse_parties_arg(&["bob,alice".to_string(), "carol".to_string()])
            .expect("valid parties")
            .expect("some");
        assert_eq!(parsed, party_set(&["alice", "bob", "carol"]));
    }

    #[test]
    fn e01_simple_create_hides_carol_and_classifies_signatory_and_observer() {
        let parties = party_set(&["Alice", "Bob", "Carol"]);
        let created = |witness: &str| {
            json!({
                "CreatedEvent": {
                    "nodeId": 0,
                    "contractId": "00box1",
                    "templateId": "pkg1:Events:Box",
                    "signatories": ["Alice"],
                    "observers": ["Bob"],
                    "witnessParties": [witness]
                }
            })
        };
        let mut projs = BTreeMap::new();
        projs.insert("Alice".to_string(), vec![created("Alice")]);
        projs.insert("Bob".to_string(), vec![created("Bob")]);
        projs.insert("Carol".to_string(), vec![]);

        let matrix = build_visibility_matrix("u-e01", &parties, &projs, &BTreeMap::new());
        assert_eq!(matrix.events.len(), 1);
        let row = &matrix.events[0];
        assert_eq!(row.kind, VisibilityEventKind::Create);
        assert_eq!(row.path, vec![0]);
        assert!(row.cells["Alice"].visible);
        assert_eq!(
            row.cells["Alice"].reasons,
            vec![VisibilityReason::Signatory]
        );
        assert!(row.cells["Bob"].visible);
        assert_eq!(row.cells["Bob"].reasons, vec![VisibilityReason::Observer]);
        assert!(!row.cells["Carol"].visible);
        assert!(row.cells["Carol"].reasons.is_empty());
        assert!(verify_matrix_soundness(&matrix, &projs, &BTreeMap::new()).is_empty());
    }

    #[test]
    fn e02_e03_nested_exercise_divulgence_ancestor_and_choice_observer() {
        let parties = party_set(&["Alice", "Bob", "Carol", "Dave"]);

        // Helper(Alice, Carol):Run exercises pre-existing Box(Alice) [divulged to Carol],
        // creates child Box2(Alice, Bob) [witness-by-ancestor to Carol], and Gift:Share has
        // choiceObserver Dave at root.
        let run_ex = |w: &str| {
            json!({
                "ExercisedEvent": {
                    "nodeId": 0,
                    "lastDescendantNodeId": 2,
                    "contractId": "00helper",
                    "templateId": "pkg1:Events:Helper",
                    "choice": "Run",
                    "consuming": true,
                    "actingParties": ["Alice"],
                    "witnessParties": [w]
                }
            })
        };
        let peek_ex = |w: &str| {
            json!({
                "ExercisedEvent": {
                    "nodeId": 1,
                    "lastDescendantNodeId": 1,
                    "contractId": "00privatebox",
                    "templateId": "pkg1:Events:Box",
                    "choice": "Peek",
                    "consuming": false,
                    "actingParties": ["Alice"],
                    "witnessParties": [w]
                }
            })
        };
        let child_create = |w: &str| {
            json!({
                "CreatedEvent": {
                    "nodeId": 2,
                    "contractId": "00childbox",
                    "templateId": "pkg1:Events:Box",
                    "signatories": ["Alice"],
                    "observers": ["Bob"],
                    "witnessParties": [w]
                }
            })
        };
        let share_ex = |w: &str| {
            json!({
                "ExercisedEvent": {
                    "nodeId": 5,
                    "lastDescendantNodeId": 5,
                    "contractId": "00gift",
                    "templateId": "pkg1:Events:Gift",
                    "choice": "Share",
                    "consuming": false,
                    "actingParties": ["Alice"],
                    "choiceObservers": ["Dave"],
                    "witnessParties": [w]
                }
            })
        };

        let mut projs: BTreeMap<String, Vec<Json>> = BTreeMap::new();
        projs.insert(
            "Alice".to_string(),
            vec![
                run_ex("Alice"),
                peek_ex("Alice"),
                child_create("Alice"),
                share_ex("Alice"),
            ],
        );
        projs.insert("Bob".to_string(), vec![child_create("Bob")]);
        projs.insert(
            "Carol".to_string(),
            vec![run_ex("Carol"), peek_ex("Carol"), child_create("Carol")],
        );
        projs.insert("Dave".to_string(), vec![share_ex("Dave")]);

        let mut ext: ContractStakeholderMap = BTreeMap::new();
        ext.insert(
            "00helper".to_string(),
            (party_set(&["Alice"]), party_set(&["Carol"])),
        );
        ext.insert(
            "00privatebox".to_string(),
            (party_set(&["Alice"]), BTreeSet::new()),
        );
        ext.insert(
            "00gift".to_string(),
            (party_set(&["Alice"]), party_set(&["Bob"])),
        );

        let matrix = build_visibility_matrix("u-e02-e03", &parties, &projs, &ext);
        assert_eq!(matrix.events.len(), 4);
        assert_eq!(matrix.events[0].path, vec![0]);
        assert_eq!(matrix.events[1].path, vec![0, 0]);
        assert_eq!(matrix.events[2].path, vec![0, 1]);
        assert_eq!(matrix.events[3].path, vec![1]);

        // Node 0 (Helper:Run): Alice = actor+signatory, Carol = observer, Bob/Dave = hidden
        assert_eq!(
            matrix.events[0].cells["Alice"].reasons,
            vec![VisibilityReason::Actor, VisibilityReason::Signatory]
        );
        assert_eq!(
            matrix.events[0].cells["Carol"].reasons,
            vec![VisibilityReason::Observer]
        );
        assert!(!matrix.events[0].cells["Bob"].visible);

        // Node 1 (Box:Peek on pre-existing private box): Carol = divulged!
        assert_eq!(
            matrix.events[1].cells["Carol"].reasons,
            vec![VisibilityReason::Divulged]
        );

        // Node 2 (CreatedEvent child Box): Bob = observer, Carol = witness-by-ancestor!
        assert_eq!(
            matrix.events[2].cells["Bob"].reasons,
            vec![VisibilityReason::Observer]
        );
        assert_eq!(
            matrix.events[2].cells["Carol"].reasons,
            vec![VisibilityReason::WitnessByAncestor]
        );

        // Node 5 (sparse nodeId root Gift:Share): Dave = choice-observer!
        assert_eq!(
            matrix.events[3].cells["Dave"].reasons,
            vec![VisibilityReason::ChoiceObserver]
        );
        assert!(!matrix.events[3].cells["Carol"].visible);

        assert!(verify_matrix_soundness(&matrix, &projs, &ext).is_empty());

        let text = render_matrix_text(&matrix);
        assert!(text.contains("YES (divulged)"), "{text}");
        assert!(text.contains("YES (witness-by-ancestor)"), "{text}");
        assert!(text.contains("YES (choice-observer)"), "{text}");

        let json_str = render_matrix_json(&matrix).expect("json");
        assert!(json_str.contains("\"divulged\""));
        assert!(json_str.contains("\"witness-by-ancestor\""));
        assert!(json_str.contains("\"choice-observer\""));
    }

    #[test]
    fn simulation_report_builds_zero_payload_visibility_matrix() {
        let report: SimulationReport = serde_json::from_value(json!({
            "outcome": "accepted",
            "error": null,
            "transaction": {
                "updateId": "sim-u1",
                "events": [
                    {
                        "CreatedEvent": {
                            "nodeId": 0,
                            "contractId": "#sim-0",
                            "templateId": "pkg1:Main:Asset",
                            "signatories": ["alice::1220"],
                            "observers": ["bob::1220"],
                            "witnessParties": ["alice::1220", "bob::1220"],
                            "createArgument": { "secret": "SIMRUN-SECRET-NEVER-LEAK" }
                        }
                    }
                ]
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
            "views": [{ "index": 0, "informees": ["alice::1220", "bob::1220"] }],
            "cost": { "request": 100, "response": 20, "total": 120, "trafficControl": "on" },
            "size": { "requestEnvelopeBytes": 100, "envelopes": 1 },
            "engine": { "steps": 10, "evalMicros": 5 },
            "limits": []
        }))
        .expect("parse report");

        let matrix = build_visibility_matrix_from_simulation(&report).expect("matrix");
        assert_eq!(matrix.update_id, "sim-u1");
        assert_eq!(matrix.parties, vec!["alice::1220", "bob::1220"]);
        assert_eq!(
            matrix.events[0].cells["alice::1220"].reasons,
            vec![VisibilityReason::Signatory]
        );
        assert_eq!(
            matrix.events[0].cells["bob::1220"].reasons,
            vec![VisibilityReason::Observer]
        );
        let serialized = render_matrix_json(&matrix).expect("json");
        assert!(!serialized.contains("SIMRUN-SECRET-NEVER-LEAK"));
    }
}
