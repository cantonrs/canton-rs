//! Strictly Read-Only BFF `/api/v1/*` handlers for `canton-rs ui` (`S-ECO-004`).
//!
//! [CANTON-NOTE: INVARIANT] Every upstream request flows strictly through [`ReadOnlyLedgerClient`]
//! and [`ReadOnlyRoute`] (`E-RO`), never invokes any write/command route, preserves Participant-
//! scoped party visibility (`NC-E4-6`), enforces `MAX_UI_PAGE_LIMIT` (`<= 200`), uses [`BTreeMap`]
//! for deterministic JSON keys (`E5`), and redacts any active bearer token (`E4`).

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value as Json};

use crate::commands::exit_code::decode_exit;
use crate::commands::mcp::readonly_guard::{
    percent_decode, redact_token_text, ReadOnlyRoute, DEFAULT_BLOCKING_TIMEOUT,
};
use crate::commands::supervisor::projection::build_raw_event_tree;
use crate::commands::supervisor::query::{build_event_format, TemplateFilterSpec};
use crate::commands::supervisor::status::DaemonStatusReport;

use super::snippets::redact_snippets;
use super::{UiServer, MAX_UI_PAGE_LIMIT};

/// Schema identifier emitted on every successful `canton-rs ui` JSON API response.
pub(crate) const UI_API_SCHEMA: &str = "canton-rs.ui-api/1";

/// Structured HTTP response produced by a BFF handler.
pub(crate) struct ApiResponse {
    pub status: u16,
    pub reason: &'static str,
    pub body: Json,
}

impl ApiResponse {
    pub(crate) fn ok(body: Json) -> Self {
        Self {
            status: 200,
            reason: "OK",
            body,
        }
    }

    pub(crate) fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: 400,
            reason: "Bad Request",
            body: json!({ "error": message.into() }),
        }
    }

    pub(crate) fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: 404,
            reason: "Not Found",
            body: json!({ "error": message.into() }),
        }
    }

    pub(crate) fn too_many_requests(code: &str, message: impl Into<String>) -> Self {
        Self {
            status: 429,
            reason: "Too Many Requests",
            body: json!({
                "code": code,
                "error": message.into(),
            }),
        }
    }

    pub(crate) fn bad_gateway(message: impl Into<String>, secret: Option<&str>) -> Self {
        let msg = redact_token_text(&message.into(), secret);
        Self {
            status: 502,
            reason: "Bad Gateway",
            body: json!({ "error": msg }),
        }
    }
}

/// Parses an `application/x-www-form-urlencoded` HTTP query string (`k=v&k2=v2`, matching
/// browser `URLSearchParams` where `+` decodes to `' '` and `%2B` decodes to `'+'`) into a
/// deterministic `BTreeMap`.
pub(crate) fn parse_query_params(raw_query: Option<&str>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(q) = raw_query else {
        return out;
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key = percent_decode(&k.replace('+', " "));
        let val = percent_decode(&v.replace('+', " "));
        if !key.is_empty() {
            out.insert(key, val);
        }
    }
    out
}

fn query_str<'a>(params: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    params
        .get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn query_u64(params: &BTreeMap<String, String>, key: &str) -> Result<Option<u64>, String> {
    let Some(raw) = query_str(params, key) else {
        return Ok(None);
    };
    raw.parse::<u64>()
        .map(Some)
        .map_err(|_| format!("query parameter '{key}' must be a non-negative integer"))
}

pub(super) fn query_limit(
    params: &BTreeMap<String, String>,
    default_limit: usize,
) -> Result<usize, String> {
    let Some(raw) = query_str(params, "limit") else {
        return Ok(default_limit.clamp(1, MAX_UI_PAGE_LIMIT));
    };
    let parsed = raw
        .parse::<usize>()
        .map_err(|_| "query parameter 'limit' must be a positive integer".to_string())?;
    if parsed == 0 {
        return Err("query parameter 'limit' must be >= 1".to_string());
    }
    Ok(parsed.min(MAX_UI_PAGE_LIMIT))
}

fn parse_u64_json(v: Option<&Json>) -> Option<u64> {
    v.and_then(|x| x.as_u64().or_else(|| x.as_str()?.parse::<u64>().ok()))
}

fn canonical_template_id(val: Option<&Json>) -> String {
    let Some(v) = val else {
        return "<unknown>".to_string();
    };
    if let Some(s) = v.as_str() {
        return s.to_string();
    }
    if let Some(obj) = v.as_object() {
        let pkg = obj.get("packageId").and_then(Json::as_str).unwrap_or("");
        let m = obj.get("moduleName").and_then(Json::as_str).unwrap_or("");
        let e = obj.get("entityName").and_then(Json::as_str).unwrap_or("");
        return format!("{pkg}:{m}:{e}");
    }
    "<unknown>".to_string()
}

pub(super) fn validate_path_param(raw: &str, label: &str) -> Result<String, String> {
    let decoded = percent_decode(raw);
    let trimmed = decoded.trim();
    if trimmed.is_empty() {
        return Err(format!("missing required '{label}' path parameter"));
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || matches!(b, b'/' | b'\\' | b'?' | b'#'))
        || trimmed == "."
        || trimmed == ".."
    {
        return Err(format!("'{label}' contains forbidden path characters"));
    }
    Ok(trimmed.to_string())
}

pub(super) fn wrap_envelope(endpoint: &str, data: Json, snippets: Json) -> Json {
    let mut map = BTreeMap::new();
    map.insert("data", data);
    map.insert("endpoint", json!(endpoint));
    map.insert("readOnly", json!(true));
    map.insert("schema", json!(UI_API_SCHEMA));
    map.insert("scope", json!("participant-scoped"));
    map.insert("snippets", snippets);
    serde_json::to_value(map).unwrap_or_else(|_| json!({}))
}

pub(super) fn redact_json_value(value: Json, secret: Option<&str>) -> Json {
    let Some(tok) = secret.filter(|s| s.len() >= 4) else {
        return value;
    };
    match serde_json::to_string(&value) {
        Ok(raw) if raw.contains(tok) => {
            let clean = raw.replace(tok, "$CANTON_RS_TOKEN");
            serde_json::from_str(&clean).unwrap_or(value)
        }
        _ => value,
    }
}

/// Assembles deterministic per-node telemetry (`name`, `role`, `state`, `endpoint`, `metricsEndpoint`,
/// `pid`, `uptimeSecs`) from [`DaemonStatusReport`] and optional `daemon.pids.json`.
fn build_daemon_nodes_and_uptime(
    ds: &DaemonStatusReport,
    fallback_uptime: u64,
) -> (Vec<Json>, u64) {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut pid_map: BTreeMap<String, (String, Option<u32>, Option<u64>)> = BTreeMap::new();
    let pids_path = Path::new(&ds.state_dir).join("daemon.pids.json");
    if let Ok(raw) = std::fs::read_to_string(&pids_path) {
        if let Ok(parsed) = serde_json::from_str::<Json>(&raw) {
            if let Some(entries) = parsed.get("entries").and_then(Json::as_array) {
                for entry in entries {
                    let Some(name) = entry.get("name").and_then(Json::as_str) else {
                        continue;
                    };
                    let role = entry
                        .get("role")
                        .and_then(Json::as_str)
                        .unwrap_or("service")
                        .to_string();
                    let pid = entry
                        .get("pid")
                        .and_then(Json::as_u64)
                        .and_then(|v| u32::try_from(v).ok());
                    let up = entry
                        .get("started_at_unix")
                        .and_then(Json::as_u64)
                        .map(|started| now_unix.saturating_sub(started));
                    pid_map.insert(name.to_string(), (role, pid, up));
                }
            }
        }
    }

    let global_metrics = ds.endpoints.get("metrics").map(|ep| ep.url.clone());
    let mut grouped: BTreeMap<String, (String, String, String, Option<String>)> = BTreeMap::new();
    for (label, ep) in &ds.endpoints {
        if label == "metrics" {
            continue;
        }
        let (svc, kind) = label.split_once('.').unwrap_or((label.as_str(), "http"));
        let inferred_role = match kind {
            "public" => "sequencer",
            "json" => "participant",
            "admin" if svc.starts_with('m') => "mediator",
            "admin" => "sequencer",
            _ => "service",
        };
        let entry = grouped.entry(svc.to_string()).or_insert_with(|| {
            (
                inferred_role.to_string(),
                ep.state.as_str().to_string(),
                ep.url.clone(),
                None,
            )
        });
        if matches!(kind, "public" | "json") {
            entry.0 = inferred_role.to_string();
            entry.1 = ep.state.as_str().to_string();
            entry.2 = ep.url.clone();
        } else if kind == "metrics" {
            entry.3 = Some(ep.url.clone());
        }
    }

    let mut nodes = Vec::new();
    let mut best_uptime: Option<u64> = None;
    for (name, (inferred_role, state, endpoint, mut metrics_ep)) in grouped {
        let (role, pid, node_uptime) = match pid_map.get(&name) {
            Some((r, p, u)) => (r.clone(), *p, *u),
            None => (inferred_role, None, None),
        };
        if metrics_ep.is_none() && role == "participant" {
            metrics_ep = global_metrics.clone();
        }
        if let Some(u) = node_uptime {
            best_uptime = Some(best_uptime.map_or(u, |cur| cur.max(u)));
        }
        let mut row = BTreeMap::new();
        row.insert("endpoint", json!(endpoint));
        row.insert("metricsEndpoint", json!(metrics_ep));
        row.insert("name", json!(name));
        row.insert("pid", json!(pid));
        row.insert("role", json!(role));
        row.insert("state", json!(state));
        row.insert("uptimeSecs", json!(node_uptime.unwrap_or(fallback_uptime)));
        if let Ok(v) = serde_json::to_value(row) {
            nodes.push(v);
        }
    }

    (nodes, best_uptime.unwrap_or(fallback_uptime))
}

/// `GET /api/v1/health`
pub(crate) async fn handle_health(server: &UiServer) -> ApiResponse {
    let secret = server.active_secret_token();
    let (client, daemon_status) = match server.resolve_ledger_target().await {
        Ok(resolved) => resolved,
        Err(e) => return ApiResponse::bad_gateway(e, secret.as_deref()),
    };

    let version = match client
        .request_ok_async(ReadOnlyRoute::Version, None, DEFAULT_BLOCKING_TIMEOUT)
        .await
    {
        Ok(v) => v,
        Err(e) => return ApiResponse::bad_gateway(e, secret.as_deref()),
    };
    let ledger_end = match client
        .request_ok_async(ReadOnlyRoute::LedgerEnd, None, DEFAULT_BLOCKING_TIMEOUT)
        .await
    {
        Ok(v) => v,
        Err(e) => return ApiResponse::bad_gateway(e, secret.as_deref()),
    };
    let connected_syncs = client
        .request_async(
            ReadOnlyRoute::ConnectedSynchronizers,
            None,
            DEFAULT_BLOCKING_TIMEOUT,
        )
        .await
        .ok()
        .and_then(|(st, v)| (200..300).contains(&st).then_some(v))
        .unwrap_or_else(|| json!({ "connectedSynchronizers": [] }));
    let participant_id = client
        .request_async(ReadOnlyRoute::ParticipantId, None, DEFAULT_BLOCKING_TIMEOUT)
        .await
        .ok()
        .and_then(|(st, v)| {
            (200..300).contains(&st).then(|| {
                v.get("participantId")
                    .and_then(Json::as_str)
                    .map(String::from)
            })
        })
        .flatten();
    let ready = client
        .request_async(ReadOnlyRoute::Readyz, None, DEFAULT_BLOCKING_TIMEOUT)
        .await
        .is_ok_and(|(st, _)| (200..300).contains(&st));

    let ledger_end_offset = parse_u64_json(ledger_end.get("offset")).unwrap_or(0);
    let mut data = BTreeMap::new();
    data.insert("baseUrl", json!(client.base_url()));
    data.insert(
        "connectedSynchronizers",
        connected_syncs
            .get("connectedSynchronizers")
            .cloned()
            .unwrap_or(connected_syncs),
    );
    let pid_str = participant_id.unwrap_or_else(|| "<unknown>".to_string());
    let fallback_up = server.uptime_secs();
    let (nodes_json, cluster_uptime) = if let Some(ref ds) = daemon_status {
        build_daemon_nodes_and_uptime(ds, fallback_up)
    } else {
        let short_name = pid_str
            .split_once("::")
            .map(|(prefix, _)| prefix)
            .filter(|p| !p.is_empty() && *p != "<unknown>")
            .unwrap_or("participant");
        let single = json!({
            "endpoint": client.base_url(),
            "metricsEndpoint": Json::Null,
            "name": short_name,
            "pid": Json::Null,
            "role": "participant",
            "state": if ready { "up" } else { "down" },
            "uptimeSecs": fallback_up,
        });
        (vec![single], fallback_up)
    };

    if let Some(ds) = daemon_status {
        if let Some(ref inst) = ds.instance {
            data.insert("instance", json!(inst));
        }
        if let Ok(val) = serde_json::to_value(ds) {
            data.insert("daemonStatus", val);
        }
    }
    data.insert("ledgerEnd", ledger_end);
    data.insert("ledgerEndOffset", json!(ledger_end_offset));
    data.insert("localDarsCount", json!(server.local_dars().len()));
    data.insert("nodes", json!(nodes_json));
    data.insert("participantId", json!(pid_str));
    data.insert("privacyBadge", json!("Read-Only · Participant-Scoped View"));
    data.insert("ready", json!(ready));
    data.insert("uptimeSecs", json!(cluster_uptime));
    data.insert("version", version);

    let snippets = redact_snippets(
        server
            .snippets_for(Some(&client))
            .for_health(server.participant_override()),
        secret.as_deref(),
    );
    let payload = wrap_envelope(
        "/api/v1/health",
        serde_json::to_value(data).unwrap_or_else(|_| json!({})),
        snippets,
    );
    ApiResponse::ok(redact_json_value(payload, secret.as_deref()))
}

/// `GET /api/v1/parties`
pub(crate) async fn handle_parties(
    server: &UiServer,
    params: &BTreeMap<String, String>,
) -> ApiResponse {
    let secret = server.active_secret_token();
    let limit = match query_limit(params, MAX_UI_PAGE_LIMIT) {
        Ok(n) => n,
        Err(e) => return ApiResponse::bad_request(e),
    };
    let page_token = query_str(params, "page_token");

    let (client, _) = match server.resolve_ledger_target().await {
        Ok(resolved) => resolved,
        Err(e) => return ApiResponse::bad_gateway(e, secret.as_deref()),
    };

    let resp = match client
        .request_ok_async(
            ReadOnlyRoute::ListParties {
                page_size: Some(limit),
                page_token: page_token.map(String::from),
            },
            None,
            DEFAULT_BLOCKING_TIMEOUT,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => return ApiResponse::bad_gateway(e, secret.as_deref()),
    };

    let mut parties = resp
        .get("partyDetails")
        .and_then(Json::as_array)
        .cloned()
        .unwrap_or_default();
    parties.sort_by(|a, b| {
        let pa = a.get("party").and_then(Json::as_str).unwrap_or("");
        let pb = b.get("party").and_then(Json::as_str).unwrap_or("");
        pa.cmp(pb)
    });
    let truncated_local = parties.len() > limit;
    parties.truncate(limit);

    let next_token = resp
        .get("nextPageToken")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from);

    let mut data = BTreeMap::new();
    data.insert("count", json!(parties.len()));
    data.insert("limit", json!(limit));
    data.insert("nextPageToken", json!(next_token));
    data.insert("parties", Json::Array(parties));
    data.insert("truncated", json!(truncated_local || next_token.is_some()));

    let snippets = redact_snippets(
        server
            .snippets_for(Some(&client))
            .for_parties(limit, page_token),
        secret.as_deref(),
    );
    let payload = wrap_envelope(
        "/api/v1/parties",
        serde_json::to_value(data).unwrap_or_else(|_| json!({})),
        snippets,
    );
    ApiResponse::ok(redact_json_value(payload, secret.as_deref()))
}

/// `GET /api/v1/acs?party=<p>&template=<t>&offset=<o>&limit=<n>&q=<kw>`
pub(crate) async fn handle_acs(
    server: &UiServer,
    params: &BTreeMap<String, String>,
) -> ApiResponse {
    let secret = server.active_secret_token();
    let Some(party) = query_str(params, "party") else {
        return ApiResponse::bad_request("missing required 'party' query parameter");
    };
    let template = query_str(params, "template");
    let tpl_filter = match template.map(TemplateFilterSpec::parse).transpose() {
        Ok(f) => f,
        Err(e) => {
            let msg = decode_exit(&e).1.unwrap_or(&e).to_string();
            return ApiResponse::bad_request(msg);
        }
    };
    let at_offset = match query_u64(params, "offset") {
        Ok(o) => o,
        Err(e) => return ApiResponse::bad_request(e),
    };
    let limit = match query_limit(params, MAX_UI_PAGE_LIMIT) {
        Ok(n) => n,
        Err(e) => return ApiResponse::bad_request(e),
    };
    let keyword = query_str(params, "q").map(str::to_ascii_lowercase);
    let page_token = query_str(params, "page_token");

    let (client, _) = match server.resolve_ledger_target().await {
        Ok(resolved) => resolved,
        Err(e) => return ApiResponse::bad_gateway(e, secret.as_deref()),
    };

    let active_at = match at_offset {
        Some(off) => off,
        None => match client
            .request_ok_async(ReadOnlyRoute::LedgerEnd, None, DEFAULT_BLOCKING_TIMEOUT)
            .await
        {
            Ok(end_resp) => match parse_u64_json(end_resp.get("offset")) {
                Some(off) => off,
                None => {
                    return ApiResponse::bad_gateway(
                        format!("missing offset in /v2/state/ledger-end: {end_resp}"),
                        secret.as_deref(),
                    );
                }
            },
            Err(e) => return ApiResponse::bad_gateway(e, secret.as_deref()),
        },
    };

    let mut req_body = json!({
        "eventFormat": build_event_format(party, tpl_filter.as_ref(), &[]),
        "activeAtOffset": active_at,
        "maxPageSize": limit,
    });
    if let Some(tok) = page_token {
        req_body["pageToken"] = Json::String(tok.to_string());
    }

    let resp = match client
        .request_ok_async(
            ReadOnlyRoute::ActiveContractsPage,
            Some(req_body),
            DEFAULT_BLOCKING_TIMEOUT,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => return ApiResponse::bad_gateway(e, secret.as_deref()),
    };

    let Some(items) = resp
        .get("activeContracts")
        .and_then(Json::as_array)
        .or_else(|| resp.as_array())
    else {
        return ApiResponse::bad_gateway(
            "unexpected /v2/state/active-contracts-page payload",
            secret.as_deref(),
        );
    };

    let mut contracts = Vec::new();
    for entry in items {
        let Some(active) = entry
            .pointer("/contractEntry/JsActiveContract")
            .or_else(|| entry.get("JsActiveContract"))
        else {
            continue;
        };
        let Some(ce) = active.get("createdEvent") else {
            continue;
        };
        if let Some(ref flt) = tpl_filter {
            if !flt.matches_event(ce) {
                continue;
            }
        }
        let cid = ce
            .get("contractId")
            .and_then(Json::as_str)
            .unwrap_or_default();
        let tpl = canonical_template_id(ce.get("templateId"));
        let pkg_name = ce
            .get("packageName")
            .and_then(Json::as_str)
            .unwrap_or_default();
        let create_arg = ce.get("createArgument").cloned().unwrap_or(Json::Null);

        if let Some(ref kw) = keyword {
            let arg_text = create_arg.to_string().to_ascii_lowercase();
            let hit = cid.to_ascii_lowercase().contains(kw)
                || tpl.to_ascii_lowercase().contains(kw)
                || pkg_name.to_ascii_lowercase().contains(kw)
                || arg_text.contains(kw);
            if !hit {
                continue;
            }
        }

        let mut row = BTreeMap::new();
        row.insert("contractId", json!(cid));
        row.insert("createArgument", create_arg);
        row.insert(
            "createdAtOffset",
            json!(parse_u64_json(ce.get("offset")).unwrap_or(0)),
        );
        row.insert(
            "observers",
            ce.get("observers").cloned().unwrap_or_else(|| json!([])),
        );
        row.insert("packageName", json!(pkg_name));
        row.insert(
            "signatories",
            ce.get("signatories").cloned().unwrap_or_else(|| json!([])),
        );
        row.insert(
            "synchronizerId",
            active.get("synchronizerId").cloned().unwrap_or(Json::Null),
        );
        row.insert("templateId", json!(tpl));
        row.insert(
            "witnessParties",
            ce.get("witnessParties")
                .cloned()
                .unwrap_or_else(|| json!([])),
        );
        contracts.push(serde_json::to_value(row).unwrap_or_else(|_| json!({})));
    }

    contracts.sort_by(|a, b| {
        let ca = a.get("contractId").and_then(Json::as_str).unwrap_or("");
        let cb = b.get("contractId").and_then(Json::as_str).unwrap_or("");
        ca.cmp(cb)
    });
    contracts.truncate(limit);

    let next_page = resp
        .get("nextPageToken")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from);

    let count = contracts.len();
    let mut data = BTreeMap::new();
    data.insert("activeAtOffset", json!(active_at));
    data.insert("contracts", Json::Array(contracts));
    data.insert("count", json!(count));
    data.insert("limit", json!(limit));
    data.insert("nextPageToken", json!(next_page));
    data.insert("party", json!(party));

    let snippets = redact_snippets(
        server
            .snippets_for(Some(&client))
            .for_acs(party, template, Some(active_at), limit),
        secret.as_deref(),
    );
    let payload = wrap_envelope(
        "/api/v1/acs",
        serde_json::to_value(data).unwrap_or_else(|_| json!({})),
        snippets,
    );
    ApiResponse::ok(redact_json_value(payload, secret.as_deref()))
}

/// `GET /api/v1/contracts/{contract_id}?party=<p>`
pub(crate) async fn handle_contract_detail(
    server: &UiServer,
    raw_contract_id: &str,
    params: &BTreeMap<String, String>,
) -> ApiResponse {
    let secret = server.active_secret_token();
    let contract_id = match validate_path_param(raw_contract_id, "contract_id") {
        Ok(id) => id,
        Err(e) => return ApiResponse::bad_request(e),
    };
    let Some(party) = query_str(params, "party") else {
        return ApiResponse::bad_request("missing required 'party' query parameter");
    };

    let (client, _) = match server.resolve_ledger_target().await {
        Ok(resolved) => resolved,
        Err(e) => return ApiResponse::bad_gateway(e, secret.as_deref()),
    };

    let req_body = json!({
        "contractId": contract_id,
        "eventFormat": build_event_format(party, None, &[]),
    });

    let (status, resp) = match client
        .request_async(
            ReadOnlyRoute::EventsByContractId,
            Some(req_body),
            DEFAULT_BLOCKING_TIMEOUT,
        )
        .await
    {
        Ok(res) => res,
        Err(e) => return ApiResponse::bad_gateway(e, secret.as_deref()),
    };

    if status == 404 {
        return ApiResponse::not_found(format!(
            "contract '{contract_id}' not found or not visible to party '{party}'"
        ));
    }
    if !(200..300).contains(&status) {
        return ApiResponse::bad_gateway(
            format!(
                "POST /v2/events/events-by-contract-id failed (HTTP {status}): {}",
                crate::commands::json_http::error_cause(&resp)
            ),
            secret.as_deref(),
        );
    }

    let created = resp.get("created").cloned().unwrap_or(Json::Null);
    let archived = resp.get("archived").cloned().filter(|v| !v.is_null());

    let mut data = BTreeMap::new();
    data.insert("active", json!(archived.is_none()));
    data.insert("archived", archived.unwrap_or(Json::Null));
    data.insert("contractId", json!(contract_id));
    data.insert("created", created);
    data.insert("party", json!(party));

    let snippets = redact_snippets(
        server
            .snippets_for(Some(&client))
            .for_contract(&contract_id, party),
        secret.as_deref(),
    );
    let payload = wrap_envelope(
        "/api/v1/contracts/{contract_id}",
        serde_json::to_value(data).unwrap_or_else(|_| json!({})),
        snippets,
    );
    ApiResponse::ok(redact_json_value(payload, secret.as_deref()))
}

/// Converts a raw `/v2/updates` element into a UI-friendly object with hierarchical `eventTree`.
pub(crate) fn format_update_item(item: &Json) -> Json {
    if let Some(tx) = item
        .pointer("/update/Transaction/value")
        .or_else(|| item.get("transaction"))
    {
        let raw_events = tx
            .get("events")
            .and_then(Json::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let event_tree = build_raw_event_tree(raw_events);
        let mut obj = BTreeMap::new();
        obj.insert(
            "commandId",
            json!(tx
                .get("commandId")
                .and_then(Json::as_str)
                .unwrap_or_default()),
        );
        obj.insert(
            "effectiveAt",
            tx.get("effectiveAt").cloned().unwrap_or(Json::Null),
        );
        obj.insert("eventCount", json!(raw_events.len()));
        obj.insert(
            "eventTree",
            serde_json::to_value(&event_tree).unwrap_or_else(|_| json!([])),
        );
        obj.insert("kind", json!("Transaction"));
        obj.insert(
            "offset",
            json!(parse_u64_json(tx.get("offset")).unwrap_or(0)),
        );
        obj.insert(
            "recordTime",
            tx.get("recordTime").cloned().unwrap_or(Json::Null),
        );
        obj.insert(
            "synchronizerId",
            tx.get("synchronizerId").cloned().unwrap_or(Json::Null),
        );
        obj.insert(
            "updateId",
            json!(tx
                .get("updateId")
                .and_then(Json::as_str)
                .unwrap_or_default()),
        );
        obj.insert(
            "workflowId",
            json!(tx
                .get("workflowId")
                .and_then(Json::as_str)
                .unwrap_or_default()),
        );
        return serde_json::to_value(obj).unwrap_or_else(|_| json!({}));
    }

    if let Some(reas) = item.pointer("/update/Reassignment/value") {
        let mut obj = BTreeMap::new();
        obj.insert("kind", json!("Reassignment"));
        obj.insert(
            "offset",
            json!(parse_u64_json(reas.get("offset")).unwrap_or(0)),
        );
        obj.insert("raw", reas.clone());
        obj.insert(
            "updateId",
            json!(reas
                .get("updateId")
                .and_then(Json::as_str)
                .unwrap_or_default()),
        );
        return serde_json::to_value(obj).unwrap_or_else(|_| json!({}));
    }

    let mut obj = BTreeMap::new();
    obj.insert("kind", json!("Other"));
    obj.insert("raw", item.clone());
    serde_json::to_value(obj).unwrap_or_else(|_| json!({}))
}

/// `GET /api/v1/updates?party=<p>&begin=<o>&limit=<n>`
pub(crate) async fn handle_updates(
    server: &UiServer,
    params: &BTreeMap<String, String>,
) -> ApiResponse {
    let secret = server.active_secret_token();
    let Some(party) = query_str(params, "party") else {
        return ApiResponse::bad_request("missing required 'party' query parameter");
    };
    let begin_exclusive = match query_u64(params, "begin") {
        Ok(b) => b.unwrap_or(0),
        Err(e) => return ApiResponse::bad_request(e),
    };
    let end_param = match query_u64(params, "end") {
        Ok(e) => e,
        Err(e) => return ApiResponse::bad_request(e),
    };
    let limit = match query_limit(params, 50) {
        Ok(n) => n,
        Err(e) => return ApiResponse::bad_request(e),
    };

    let (client, _) = match server.resolve_ledger_target().await {
        Ok(resolved) => resolved,
        Err(e) => return ApiResponse::bad_gateway(e, secret.as_deref()),
    };

    let resolved_end = match end_param {
        Some(e) => e,
        None => match client
            .request_ok_async(ReadOnlyRoute::LedgerEnd, None, DEFAULT_BLOCKING_TIMEOUT)
            .await
        {
            Ok(end_resp) => parse_u64_json(end_resp.get("offset")).unwrap_or(0),
            Err(e) => return ApiResponse::bad_gateway(e, secret.as_deref()),
        },
    };

    let mut formatted_updates: Vec<Json> = Vec::new();
    if begin_exclusive < resolved_end {
        let req_body = json!({
            "beginExclusive": begin_exclusive,
            "endInclusive": resolved_end,
            "updateFormat": {
                "includeTransactions": {
                    "eventFormat": build_event_format(party, None, &[]),
                    "transactionShape": "TRANSACTION_SHAPE_LEDGER_EFFECTS"
                }
            }
        });
        let resp = match client
            .request_ok_async(
                ReadOnlyRoute::Updates { limit: Some(limit) },
                Some(req_body),
                DEFAULT_BLOCKING_TIMEOUT,
            )
            .await
        {
            Ok(v) => v,
            Err(e) => return ApiResponse::bad_gateway(e, secret.as_deref()),
        };
        if let Some(items) = resp.as_array() {
            for item in items.iter().take(limit) {
                formatted_updates.push(format_update_item(item));
            }
        }
    }

    let mut data = BTreeMap::new();
    data.insert("beginExclusive", json!(begin_exclusive));
    data.insert("count", json!(formatted_updates.len()));
    data.insert("endInclusive", json!(resolved_end));
    data.insert("limit", json!(limit));
    data.insert("party", json!(party));
    data.insert("updates", Json::Array(formatted_updates));

    let snippets = redact_snippets(
        server.snippets_for(Some(&client)).for_updates(
            party,
            begin_exclusive,
            Some(resolved_end),
            limit,
        ),
        secret.as_deref(),
    );
    let payload = wrap_envelope(
        "/api/v1/updates",
        serde_json::to_value(data).unwrap_or_else(|_| json!({})),
        snippets,
    );
    ApiResponse::ok(redact_json_value(payload, secret.as_deref()))
}
