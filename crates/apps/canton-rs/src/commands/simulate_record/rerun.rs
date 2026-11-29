//! Base-state capture/verification, canonical report diffing (volatile-field stripping +
//! deterministic ephemeral contract ID alpha-renaming), and manifest diffing for `simulate rerun`
//! (`S-SIM-011`, `RR-03`, `RR-04`, `RR-05`, `RR-09`).
//!
//! [CANTON-NOTE: SEMANTICS]
//! - `cmp(a, b) = strip_volatile(rename_ephemeral_cids(a)) == strip_volatile(rename_ephemeral_cids(b))`.
//! - Volatile keys stripped: `estimationTimestamp`, `estimation_timestamp`, `evalMicros`,
//!   `eval_micros`, `timestamp`.
//! - Ephemeral contract IDs (all `created[*].contractId` plus any `#sim-*` simulated IDs) are
//!   alpha-renamed in deterministic pre-order first-appearance order (`#cid0`, `#cid1`, ...), while
//!   pre-existing archived base-state contract IDs remain unchanged so unexpected archive changes
//!   are still detected.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value as Json};

use crate::commands::json_http;
use crate::commands::simulate::{canonicalize_json, scrub_and_truncate, SimulationReport};
use crate::commands::supervisor::query::EndpointTarget;

use super::store::{sha256_hex, BaseStateRef, SimRunManifest};

/// Volatile JSON keys excluded from `simulate rerun` semantic comparison (`S-SIM-011` L685).
const VOLATILE_DIFF_KEYS: [&str; 5] = [
    "estimationTimestamp",
    "estimation_timestamp",
    "evalMicros",
    "eval_micros",
    "timestamp",
];

/// Maximum byte jitter tolerated solely on Zstd-compressed confirmation-request envelope sizes
/// (`size.requestEnvelopeBytes` and `L1` `max_request_size` observed bytes when `limit` & `verdict`
/// are identical) caused by fresh `OsRng` Merkle view-blinding salts across live stack runs.
///
/// [CANTON-NOTE: SEMANTICS] Pure integer bound (`abs_diff <= 32`, zero floats); never applies to
/// `cost.*`, `engine.steps`, `size.envelopes`, `limits[*].verdict`, or zero-vs-nonzero transitions.
const ZSTD_SALT_ENVELOPE_JITTER_BYTES: u64 = 32;

/// Single JSON difference emitted by `simulate rerun` when reports diverge (`RR-04`, `RR-09`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonDiffEntry {
    pub new: Json,
    pub old: Json,
    pub path: String,
}

/// Single manifest metadata difference surfaced alongside report diffs (`S-SIM-011` L686).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestDiffEntry {
    pub field: String,
    pub new: Json,
    pub old: Json,
}

/// Live instance metadata captured via read-only Ledger JSON API queries (`RR-05`).
#[derive(Clone, Debug)]
pub struct LiveInstanceSnapshot {
    pub ledger_end: u64,
    pub acs_digest: String,
    pub dar_sha256: Vec<String>,
    pub party_mapping: BTreeMap<String, String>,
}

fn parse_u64_json(v: Option<&Json>) -> Option<u64> {
    v.and_then(|x| x.as_u64().or_else(|| x.as_str()?.parse::<u64>().ok()))
}

fn canonical_template_id(val: Option<&Json>) -> String {
    let Some(v) = val else {
        return String::new();
    };
    if let Some(s) = v.as_str() {
        return s.to_string();
    }
    if let Some(obj) = v.as_object() {
        let pkg = obj.get("packageId").and_then(Json::as_str).unwrap_or("");
        let module = obj.get("moduleName").and_then(Json::as_str).unwrap_or("");
        let entity = obj.get("entityName").and_then(Json::as_str).unwrap_or("");
        return format!("{pkg}:{module}:{entity}");
    }
    String::new()
}

fn sorted_string_array(val: Option<&Json>) -> Vec<String> {
    let mut set = BTreeSet::new();
    if let Some(arr) = val.and_then(Json::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                set.insert(s.to_string());
            }
        }
    }
    set.into_iter().collect()
}

/// Computes the deterministic SHA-256 digest of a normalized ACS response (`norm` ACS digest).
pub fn compute_normalized_acs_digest(resp: &Json) -> Result<String, String> {
    let items = resp
        .as_array()
        .or_else(|| resp.get("activeContracts").and_then(Json::as_array))
        .ok_or_else(|| "unexpected /v2/state/active-contracts response shape".to_string())?;

    let mut rows: Vec<Json> = Vec::new();
    for entry in items {
        let ce = entry
            .pointer("/contractEntry/JsActiveContract/createdEvent")
            .or_else(|| entry.pointer("/JsActiveContract/createdEvent"))
            .or_else(|| entry.get("createdEvent"))
            .unwrap_or(entry);
        let Some(obj) = ce.as_object() else {
            continue;
        };
        if !obj.contains_key("contractId") && !obj.contains_key("templateId") {
            continue;
        }
        let cid = obj
            .get("contractId")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string();
        let template_id = canonical_template_id(obj.get("templateId"));
        let signatories = sorted_string_array(obj.get("signatories"));
        let observers = sorted_string_array(obj.get("observers"));
        let create_argument = obj
            .get("createArgument")
            .or_else(|| obj.get("createArguments"))
            .map(|v| canonicalize_json(v.clone()))
            .unwrap_or(Json::Null);

        rows.push(canonicalize_json(json!({
            "contractId": cid,
            "createArgument": create_argument,
            "observers": observers,
            "signatories": signatories,
            "templateId": template_id,
        })));
    }

    rows.sort_by(|a, b| {
        let sa = serde_json::to_string(a).unwrap_or_default();
        let sb = serde_json::to_string(b).unwrap_or_default();
        sa.cmp(&sb)
    });

    let payload = serde_json::to_vec(&Json::Array(rows))
        .map_err(|e| format!("serialize normalized ACS: {e}"))?;
    Ok(sha256_hex(&payload))
}

/// Fetches live `ledgerEnd` (`GET /v2/state/ledger-end`) and normalized `acsDigest`
/// (`POST /v2/state/active-contracts`) from an instance endpoint without mutating ledger state.
pub fn fetch_live_base_state(
    ep: &EndpointTarget,
    token: Option<&str>,
    fallback_parties: &[String],
) -> Result<(u64, String), String> {
    let (status, le_resp) = json_http::call_with_token(
        &ep.host,
        ep.port,
        "GET",
        "/v2/state/ledger-end",
        None,
        token,
    )
    .map_err(|e| {
        scrub_and_truncate(
            &format!("GET {}/v2/state/ledger-end failed: {e}", ep.base_url),
            token,
        )
    })?;
    if status != 200 {
        let cause = json_http::error_cause(&le_resp);
        return Err(scrub_and_truncate(
            &format!(
                "GET {}/v2/state/ledger-end returned HTTP {status}: {cause}",
                ep.base_url
            ),
            token,
        ));
    }
    let ledger_end = parse_u64_json(le_resp.get("offset")).ok_or_else(|| {
        scrub_and_truncate(
            &format!(
                "missing `offset` in {}/v2/state/ledger-end response",
                ep.base_url
            ),
            token,
        )
    })?;

    let any_party_req = json!({
        "eventFormat": {
            "filtersForAnyParty": {
                "cumulative": [
                    {
                        "identifierFilter": {
                            "WildcardFilter": {
                                "value": {
                                    "includeCreatedEventBlob": false
                                }
                            }
                        }
                    }
                ]
            },
            "verbose": false
        },
        "activeAtOffset": ledger_end
    });

    let (acs_status, acs_resp) = json_http::call_json_with_token(
        &ep.host,
        ep.port,
        "POST",
        "/v2/state/active-contracts",
        Some(&any_party_req),
        token,
    )
    .map_err(|e| {
        scrub_and_truncate(
            &format!("POST {}/v2/state/active-contracts failed: {e}", ep.base_url),
            token,
        )
    })?;

    let acs_json = if acs_status == 200 {
        acs_resp
    } else if (acs_status == 400 || acs_status == 403) && !fallback_parties.is_empty() {
        // Fallback for non-ReadAsAnyParty callers or mocks requiring explicit `filtersByParty`.
        let mut by_party = Map::new();
        for party in fallback_parties {
            by_party.insert(
                party.clone(),
                json!({
                    "cumulative": [
                        {
                            "identifierFilter": {
                                "WildcardFilter": {
                                    "value": {
                                        "includeCreatedEventBlob": false
                                    }
                                }
                            }
                        }
                    ]
                }),
            );
        }
        let fallback_req = json!({
            "eventFormat": {
                "filtersByParty": by_party,
                "verbose": false
            },
            "activeAtOffset": ledger_end
        });
        let (fb_status, fb_resp) = json_http::call_json_with_token(
            &ep.host,
            ep.port,
            "POST",
            "/v2/state/active-contracts",
            Some(&fallback_req),
            token,
        )
        .map_err(|e| {
            scrub_and_truncate(
                &format!("POST {}/v2/state/active-contracts failed: {e}", ep.base_url),
                token,
            )
        })?;
        if fb_status != 200 {
            let cause = json_http::error_cause(&fb_resp);
            return Err(scrub_and_truncate(
                &format!(
                    "POST {}/v2/state/active-contracts returned HTTP {fb_status}: {cause}",
                    ep.base_url
                ),
                token,
            ));
        }
        fb_resp
    } else {
        let cause = json_http::error_cause(&acs_resp);
        return Err(scrub_and_truncate(
            &format!(
                "POST {}/v2/state/active-contracts returned HTTP {acs_status}: {cause}",
                ep.base_url
            ),
            token,
        ));
    };

    let acs_digest =
        compute_normalized_acs_digest(&acs_json).map_err(|e| scrub_and_truncate(&e, token))?;
    Ok((ledger_end, acs_digest))
}

/// Extracts unique party identifiers mentioned in `actAs` / `readAs` of a commands payload.
pub fn extract_parties_from_input(input: &Json) -> Vec<String> {
    let mut parties = BTreeSet::new();
    let cmds = match input.get("commands") {
        Some(inner) if inner.is_object() => inner,
        _ => input,
    };
    for key in ["actAs", "readAs"] {
        if let Some(arr) = cmds.get(key).and_then(Json::as_array) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    if !s.is_empty() {
                        parties.insert(s.to_string());
                    }
                }
            }
        }
    }
    parties.into_iter().collect()
}

/// Best-effort read-only fetch of package SHA-256 IDs (`GET /v2/packages`) and party hint mapping
/// (`GET /v2/parties`, merged with hints from `input`).
pub fn fetch_supplementary_metadata(
    ep: &EndpointTarget,
    token: Option<&str>,
    input: &Json,
) -> (Vec<String>, BTreeMap<String, String>) {
    let mut dar_set = BTreeSet::new();
    if let Ok((200, resp)) =
        json_http::call_with_token(&ep.host, ep.port, "GET", "/v2/packages", None, token)
    {
        if let Some(arr) = resp.get("packageIds").and_then(Json::as_array) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    dar_set.insert(s.to_string());
                }
            }
        }
    }

    let mut party_mapping = BTreeMap::new();
    for party in extract_parties_from_input(input) {
        let hint = party
            .split_once("::")
            .map_or(party.as_str(), |(h, _)| h)
            .to_string();
        party_mapping.insert(hint, party);
    }
    if let Ok((200, resp)) =
        json_http::call_with_token(&ep.host, ep.port, "GET", "/v2/parties", None, token)
    {
        if let Some(arr) = resp.get("partyDetails").and_then(Json::as_array) {
            for item in arr {
                if let Some(full) = item.get("party").and_then(Json::as_str) {
                    let hint = full.split_once("::").map_or(full, |(h, _)| h).to_string();
                    party_mapping.insert(hint, full.to_string());
                }
            }
        }
    }

    (dar_set.into_iter().collect(), party_mapping)
}

/// Captures full live instance base state and supplementary manifest metadata.
pub fn capture_live_instance_snapshot(
    ep: &EndpointTarget,
    token: Option<&str>,
    input: &Json,
) -> Result<LiveInstanceSnapshot, String> {
    let fallback_parties = extract_parties_from_input(input);
    let (ledger_end, acs_digest) = fetch_live_base_state(ep, token, &fallback_parties)?;
    let (dar_sha256, party_mapping) = fetch_supplementary_metadata(ep, token, input);
    Ok(LiveInstanceSnapshot {
        ledger_end,
        acs_digest,
        dar_sha256,
        party_mapping,
    })
}

/// Extracts `trafficParams` snapshot from a [`SimulationReport`] for `manifest.json`.
pub fn extract_traffic_params(report: &SimulationReport) -> Option<Json> {
    if let Some(ref diag) = report.diagnostics {
        if let Some(traffic) = diag.get("traffic").and_then(Json::as_object) {
            let mut out = BTreeMap::new();
            for key in [
                "baseEventCost",
                "formulaVersion",
                "freeConfirmationResponses",
                "readVsWriteScalingFactor",
                "trafficControl",
            ] {
                if let Some(v) = traffic.get(key) {
                    out.insert(key.to_string(), canonicalize_json(v.clone()));
                }
            }
            if !out.is_empty() {
                let mut map = Map::new();
                for (k, v) in out {
                    map.insert(k, v);
                }
                return Some(Json::Object(map));
            }
        }
    }
    report.cost.as_ref().map(|c| {
        canonicalize_json(json!({
            "trafficControl": c.traffic_control.as_str(),
        }))
    })
}

/// Resolves the `cantonRsCommit` metadata value for `manifest.json`.
pub fn current_canton_rs_commit() -> String {
    if let Ok(env_commit) = std::env::var("CANTON_RS_COMMIT") {
        let trimmed = env_commit.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(build_sha) = option_env!("CANTON_RS_GIT_COMMIT") {
        if !build_sha.is_empty() {
            return build_sha.to_string();
        }
    }
    format!("v{}", env!("CARGO_PKG_VERSION"))
}

struct EphemeralCidRenamer {
    ephemeral_set: BTreeSet<String>,
    mapping: BTreeMap<String, String>,
}

impl EphemeralCidRenamer {
    fn new(report: &SimulationReport) -> Self {
        let mut ephemeral_set = BTreeSet::new();
        for created in &report.created {
            if !created.contract_id.is_empty() {
                ephemeral_set.insert(created.contract_id.clone());
            }
        }
        Self {
            ephemeral_set,
            mapping: BTreeMap::new(),
        }
    }

    fn is_ephemeral(&self, s: &str) -> bool {
        self.ephemeral_set.contains(s) || s.starts_with("#sim-") || s.starts_with("sim-cid-")
    }

    fn rename_str(&mut self, s: &str) -> String {
        if !self.is_ephemeral(s) {
            return s.to_string();
        }
        if let Some(existing) = self.mapping.get(s) {
            return existing.clone();
        }
        let next = format!("#cid{}", self.mapping.len());
        self.mapping.insert(s.to_string(), next.clone());
        next
    }

    fn normalize_value(&mut self, value: &Json) -> Json {
        match value {
            Json::Null | Json::Bool(_) | Json::Number(_) => value.clone(),
            Json::String(s) => Json::String(self.rename_str(s)),
            Json::Array(items) => {
                Json::Array(items.iter().map(|v| self.normalize_value(v)).collect())
            }
            Json::Object(map) => {
                let sorted: BTreeMap<&String, &Json> = map.iter().collect();
                let mut out = Map::new();
                for (k, v) in sorted {
                    if VOLATILE_DIFF_KEYS.contains(&k.as_str()) {
                        continue;
                    }
                    let nk = self.rename_str(k);
                    let nv = self.normalize_value(v);
                    out.insert(nk, nv);
                }
                Json::Object(out)
            }
        }
    }
}

/// Normalizes a [`SimulationReport`] for `rerun` comparison (`strip_volatile(rename_cids(report))`).
pub fn normalize_report_for_diff(report: &SimulationReport) -> Result<Json, String> {
    let raw = serde_json::to_value(report).map_err(|e| format!("serialize report: {e}"))?;
    let mut renamer = EphemeralCidRenamer::new(report);
    Ok(renamer.normalize_value(&raw))
}

fn join_path(base: &str, seg: &str) -> String {
    if base.is_empty() {
        seg.to_string()
    } else {
        format!("{base}.{seg}")
    }
}

fn collect_json_diffs(path: &str, old: &Json, new: &Json, out: &mut Vec<JsonDiffEntry>) {
    if old == new {
        return;
    }
    match (old, new) {
        (Json::Object(o_map), Json::Object(n_map)) => {
            let mut keys = BTreeSet::new();
            for k in o_map.keys() {
                keys.insert(k);
            }
            for k in n_map.keys() {
                keys.insert(k);
            }
            for k in keys {
                let child_path = join_path(path, k);
                match (o_map.get(k), n_map.get(k)) {
                    (Some(ov), Some(nv)) => collect_json_diffs(&child_path, ov, nv, out),
                    (Some(ov), None) => out.push(JsonDiffEntry {
                        path: child_path,
                        old: ov.clone(),
                        new: Json::Null,
                    }),
                    (None, Some(nv)) => out.push(JsonDiffEntry {
                        path: child_path,
                        old: Json::Null,
                        new: nv.clone(),
                    }),
                    (None, None) => {}
                }
            }
        }
        (Json::Array(o_arr), Json::Array(n_arr)) => {
            let max_len = o_arr.len().max(n_arr.len());
            for i in 0..max_len {
                let elem_path = format!("{path}[{i}]");
                match (o_arr.get(i), n_arr.get(i)) {
                    (Some(ov), Some(nv)) => collect_json_diffs(&elem_path, ov, nv, out),
                    (Some(ov), None) => out.push(JsonDiffEntry {
                        path: elem_path,
                        old: ov.clone(),
                        new: Json::Null,
                    }),
                    (None, Some(nv)) => out.push(JsonDiffEntry {
                        path: elem_path,
                        old: Json::Null,
                        new: nv.clone(),
                    }),
                    (None, None) => {}
                }
            }
        }
        _ => {
            out.push(JsonDiffEntry {
                path: if path.is_empty() {
                    "$".to_string()
                } else {
                    path.to_string()
                },
                old: old.clone(),
                new: new.clone(),
            });
        }
    }
}

fn is_zstd_salt_envelope_jitter(entry: &JsonDiffEntry, norm_old: &Json, norm_new: &Json) -> bool {
    let (Some(o), Some(n)) = (entry.old.as_u64(), entry.new.as_u64()) else {
        return false;
    };
    if o == 0 || n == 0 || o.abs_diff(n) > ZSTD_SALT_ENVELOPE_JITTER_BYTES {
        return false;
    }
    if entry.path == "size.requestEnvelopeBytes" {
        return true;
    }
    if let Some(idx_str) = entry
        .path
        .strip_prefix("limits[")
        .and_then(|s| s.strip_suffix("].observed"))
    {
        if let Ok(idx) = idx_str.parse::<usize>() {
            let old_l = norm_old.get("limits").and_then(|a| a.get(idx));
            let new_l = norm_new.get("limits").and_then(|a| a.get(idx));
            if let (Some(ol), Some(nl)) = (old_l, new_l) {
                return ol.get("id").and_then(Json::as_str) == Some("L1")
                    && nl.get("id").and_then(Json::as_str) == Some("L1")
                    && ol.get("limit") == nl.get("limit")
                    && ol.get("verdict") == nl.get("verdict");
            }
        }
    }
    false
}

/// Computes all semantic JSON diffs between two [`SimulationReport`]s (`RR-03`, `RR-04`, `RR-09`).
pub fn diff_reports(
    old: &SimulationReport,
    new: &SimulationReport,
) -> Result<Vec<JsonDiffEntry>, String> {
    let norm_old = normalize_report_for_diff(old)?;
    let norm_new = normalize_report_for_diff(new)?;
    let mut diffs = Vec::new();
    collect_json_diffs("", &norm_old, &norm_new, &mut diffs);
    diffs.retain(|d| !is_zstd_salt_envelope_jitter(d, &norm_old, &norm_new));
    Ok(diffs)
}

/// Computes manifest-level diffs across `cantonRsCommit`, `darSha256`, and `trafficParams`.
pub fn diff_manifests(old: &SimRunManifest, new: &SimRunManifest) -> Vec<ManifestDiffEntry> {
    let mut diffs = Vec::new();
    if old.canton_rs_commit != new.canton_rs_commit {
        diffs.push(ManifestDiffEntry {
            field: "cantonRsCommit".to_string(),
            old: Json::String(old.canton_rs_commit.clone()),
            new: Json::String(new.canton_rs_commit.clone()),
        });
    }
    if old.dar_sha256 != new.dar_sha256 {
        diffs.push(ManifestDiffEntry {
            field: "darSha256".to_string(),
            old: json!(old.dar_sha256),
            new: json!(new.dar_sha256),
        });
    }
    if old.traffic_params != new.traffic_params {
        diffs.push(ManifestDiffEntry {
            field: "trafficParams".to_string(),
            old: old.traffic_params.clone().unwrap_or(Json::Null),
            new: new.traffic_params.clone().unwrap_or(Json::Null),
        });
    }
    diffs
}

/// Verifies live `(ledgerEnd, acsDigest)` against recorded `BaseStateRef::Instance` (`RR-05`).
pub fn check_base_state_match(
    recorded: &BaseStateRef,
    live_ledger_end: u64,
    live_acs_digest: &str,
) -> Result<(), String> {
    if let BaseStateRef::Instance {
        instance,
        ledger_end,
        acs_digest,
    } = recorded
    {
        if *ledger_end != live_ledger_end || acs_digest != live_acs_digest {
            return Err(format!(
                "base state changed for instance '{instance}': recorded(ledgerEnd={ledger_end}, acsDigest={acs_digest}) != live(ledgerEnd={live_ledger_end}, acsDigest={live_acs_digest})"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{compute_normalized_acs_digest, diff_reports};
    use crate::commands::simulate::SimulationReport;

    fn sample_report(
        cid: &str,
        eval_micros: u64,
        req_cost: u64,
        total_cost: u64,
    ) -> SimulationReport {
        serde_json::from_value(json!({
            "outcome": "accepted",
            "error": null,
            "transaction": {
                "updateId": "sim-tx",
                "timestamp": "2026-11-28T01:02:03Z",
                "events": [
                    { "CreatedEvent": { "contractId": cid, "templateId": "pkg:M:T" } }
                ]
            },
            "created": [
                {
                    "contractId": cid,
                    "templateId": "pkg:M:T",
                    "signatories": ["alice::1220"],
                    "observers": []
                }
            ],
            "archived": [],
            "views": [{ "index": 0, "informees": ["alice::1220"] }],
            "cost": {
                "request": req_cost,
                "response": 400,
                "total": total_cost,
                "trafficControl": "on",
                "estimationTimestamp": "2026-11-28T01:02:03Z"
            },
            "size": { "requestEnvelopeBytes": 1000, "envelopes": 1 },
            "engine": { "steps": 500, "evalMicros": eval_micros },
            "limits": []
        }))
        .expect("parse report")
    }

    #[test]
    fn diff_ignores_volatile_timestamps_and_alpha_renames_ephemeral_cids() {
        let a = sample_report(
            "00aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            100,
            3000,
            3400,
        );
        let mut b = sample_report(
            "00bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            9999,
            3000,
            3400,
        );
        if let Some(ref mut cost) = b.cost {
            cost.extra.insert(
                "estimationTimestamp".to_string(),
                json!("2026-11-29T09:09:09Z"),
            );
        }
        let diffs = diff_reports(&a, &b).expect("diff");
        assert!(diffs.is_empty(), "expected no diffs, got: {diffs:?}");
    }

    #[test]
    fn diff_detects_cost_changes_with_exact_paths() {
        let a = sample_report("#sim-0", 100, 3000, 3400);
        let b = sample_report("#sim-0", 120, 3500, 3900);
        let diffs = diff_reports(&a, &b).expect("diff");
        let paths: Vec<&str> = diffs.iter().map(|d| d.path.as_str()).collect();
        assert!(paths.contains(&"cost.request"), "paths={paths:?}");
        assert!(paths.contains(&"cost.total"), "paths={paths:?}");
    }

    #[test]
    fn acs_digest_is_order_independent_and_change_sensitive() {
        let c1 = json!({
            "contractEntry": {
                "JsActiveContract": {
                    "createdEvent": {
                        "contractId": "001",
                        "templateId": "p:M:T",
                        "signatories": ["alice::1"],
                        "observers": ["bob::2"],
                        "createArgument": { "x": 1, "y": 2 },
                        "offset": 10
                    }
                }
            }
        });
        let c2 = json!({
            "contractEntry": {
                "JsActiveContract": {
                    "createdEvent": {
                        "contractId": "002",
                        "templateId": "p:M:T",
                        "signatories": ["alice::1"],
                        "observers": [],
                        "createArgument": { "y": 2, "x": 1 },
                        "offset": 11
                    }
                }
            }
        });
        let d1 = compute_normalized_acs_digest(&json!([&c1, &c2])).expect("d1");
        let d2 = compute_normalized_acs_digest(&json!([&c2, &c1])).expect("d2");
        let d3 = compute_normalized_acs_digest(&json!([&c1])).expect("d3");
        assert_eq!(d1, d2);
        assert_ne!(d1, d3);
    }

    #[test]
    fn diff_alpha_renames_ephemeral_cids_inside_visibility_matrix() {
        let cid_a = "00aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let cid_b = "00bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let mut a = sample_report(cid_a, 100, 3000, 3400);
        let mut b = sample_report(cid_b, 200, 3000, 3400);
        a.visibility = Some(json!({
            "updateId": "sim-tx",
            "parties": ["alice::1220"],
            "events": [{
                "eventIndex": 0,
                "nodeId": 0,
                "path": [0],
                "kind": "create",
                "contractId": cid_a,
                "templateId": "pkg:M:T",
                "cells": { "alice::1220": { "visible": true, "reasons": ["signatory"] } }
            }]
        }));
        b.visibility = Some(json!({
            "updateId": "sim-tx",
            "parties": ["alice::1220"],
            "events": [{
                "eventIndex": 0,
                "nodeId": 0,
                "path": [0],
                "kind": "create",
                "contractId": cid_b,
                "templateId": "pkg:M:T",
                "cells": { "alice::1220": { "visible": true, "reasons": ["signatory"] } }
            }]
        }));
        let diffs = diff_reports(&a, &b).expect("diff");
        assert!(diffs.is_empty(), "expected no diffs, got: {diffs:?}");
    }

    #[test]
    fn diff_tolerates_zstd_salt_jitter_only_on_envelope_bytes_and_l1_same_verdict() {
        let mut a = sample_report("#sim-0", 100, 3000, 3400);
        a.size.request_envelope_bytes = 2645;
        a.limits = serde_json::from_value(json!([
            { "id": "L1", "name": "max_request_size", "limit": 10485760, "observed": 2654, "verdict": "ok" }
        ]))
        .expect("limits");

        // 5-byte Zstd view-salt jitter with same verdict -> Same
        let mut b = a.clone();
        b.size.request_envelope_bytes = 2640;
        b.limits[0].observed = 2649;
        assert!(diff_reports(&a, &b).expect("diff").is_empty());

        // >32-byte envelope change -> Diff
        let mut c = a.clone();
        c.size.request_envelope_bytes = 2750;
        assert!(!diff_reports(&a, &c).expect("diff").is_empty());

        // Small cost change (even 5 units) -> Diff (zero tolerance on cost)
        let mut d = a.clone();
        if let Some(ref mut cost) = d.cost {
            cost.request += 5;
        }
        assert!(!diff_reports(&a, &d).expect("diff").is_empty());

        // 2-byte L1 change that flips verdict -> Diff
        let mut e = a.clone();
        e.limits[0].observed = 2656;
        e.limits[0].verdict = crate::commands::simulate::SimulationLimitVerdict::Exceeds;
        assert!(!diff_reports(&a, &e).expect("diff").is_empty());
    }
}
