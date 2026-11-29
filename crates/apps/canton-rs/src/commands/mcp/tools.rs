//! All 11 read-only MCP tools (`S-ECO-003`) with `ToolAnnotations`, `max_items` bounds,
//! `BTreeMap` deterministic responses, copyable CLI/`curl` snippets, and PG `READ ONLY` queries.
//!
//! [CANTON-NOTE: INVARIANT] Every tool in this catalog declares `readOnlyHint: true`,
//! `destructiveHint: false`, `idempotentHint: true`, and `openWorldHint: false`. No tool can
//! invoke a write Ledger API route or execute a writable PostgreSQL transaction (`E-RO`).

use std::collections::BTreeMap;

use serde_json::{json, Value as Json};

use crate::commands::dpm_vision::{MAX_FUZZ_SEEDS, MAX_FUZZ_STEPS};
use crate::commands::exit_code::decode_exit;
use crate::commands::supervisor::query::TemplateFilterSpec;

use super::local_tools::{
    tool_daemon_doctor, tool_dar_diff_and_upgrade_check, tool_dar_inspect,
    tool_dar_privacy_and_auth_audit, tool_pqs_query_active, tool_pqs_query_exercises,
};
use super::readonly_guard::{ReadOnlyLedgerClient, ReadOnlyRoute, DEFAULT_BLOCKING_TIMEOUT};
use super::snippets::CopyableSnippets;
use super::{McpServer, HARD_MAX_ITEMS};

/// Schema identifier emitted on every successful `canton-rs mcp` tool payload.
pub(crate) const MCP_RESULT_SCHEMA: &str = "canton-rs.mcp-result/1";

/// Standard MCP `ToolAnnotations` applied identically to all 11 read-only tools.
fn read_only_annotations() -> Json {
    json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    })
}

/// Returns the deterministic catalog of all 11 read-only MCP tool definitions for `tools/list`.
pub(crate) fn tool_definitions() -> Vec<Json> {
    let ann = read_only_annotations();
    vec![
        json!({
            "name": "ledger_status",
            "description": "Read-only cluster and participant status: daemon endpoint probe plus GET /v2/version, /v2/state/ledger-end, and /v2/state/connected-synchronizers.",
            "annotations": ann,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "participant": { "type": "string", "description": "Optional participant service name override." }
                }
            }
        }),
        json!({
            "name": "ledger_list_parties",
            "description": "Read-only paginated list of parties known to the participant via GET /v2/parties.",
            "annotations": ann,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": HARD_MAX_ITEMS },
                    "page_token": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "ledger_query_acs",
            "description": "Read-only query of active contracts visible to a party via POST /v2/state/active-contracts-page with optional template filter and offset.",
            "annotations": ann,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "party": { "type": "string", "description": "Party ID whose visible ACS to query." },
                    "template": { "type": "string", "description": "Optional template filter ('#pkg:Module:Entity' or '<pkgId>:Module:Entity')." },
                    "at_offset": { "type": "integer", "minimum": 0 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": HARD_MAX_ITEMS },
                    "page_token": { "type": "string" }
                },
                "required": ["party"]
            }
        }),
        json!({
            "name": "ledger_list_updates",
            "description": "Read-only query of committed ledger updates visible to a party via POST /v2/updates, update-by-id, or update-by-offset.",
            "annotations": ann,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "party": { "type": "string", "description": "Party ID whose visible updates to query." },
                    "begin_exclusive": { "type": "integer", "minimum": 0 },
                    "end_inclusive": { "type": "integer", "minimum": 0 },
                    "update_id": { "type": "string", "description": "Optional exact update ID lookup (POST /v2/updates/update-by-id)." },
                    "offset": { "type": "integer", "minimum": 1, "description": "Optional exact ledger offset lookup (POST /v2/updates/update-by-offset)." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": HARD_MAX_ITEMS }
                },
                "required": ["party"]
            }
        }),
        json!({
            "name": "ledger_list_packages",
            "description": "Read-only list of uploaded and vetted packages on the participant via GET /v2/packages and POST /v2/package-vetting/list.",
            "annotations": ann,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "package_id": { "type": "string", "description": "Optional specific package ID to inspect status." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": HARD_MAX_ITEMS }
                }
            }
        }),
        json!({
            "name": "pqs_query_active",
            "description": "Read-only query of projected active contracts in PostgreSQL pqs_contracts inside BEGIN TRANSACTION READ ONLY.",
            "annotations": ann,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "template": { "type": "string", "description": "Optional full template ID or Module:Entity suffix." },
                    "party": { "type": "string", "description": "Optional signatory/observer party filter." },
                    "filter_json": { "description": "Optional JSON object containment filter (payload @> filter::jsonb)." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": HARD_MAX_ITEMS }
                }
            }
        }),
        json!({
            "name": "pqs_query_exercises",
            "description": "Read-only query of projected choice exercises in PostgreSQL pqs_exercises inside BEGIN TRANSACTION READ ONLY.",
            "annotations": ann,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "template": { "type": "string", "description": "Optional full template ID or Module:Entity suffix." },
                    "choice": { "type": "string", "description": "Optional choice name filter." },
                    "party": { "type": "string", "description": "Optional acting/signatory/observer party filter (enforced automatically when server is party-scoped)." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": HARD_MAX_ITEMS }
                }
            }
        }),
        json!({
            "name": "dar_inspect",
            "description": "Offline read-only inspection of a local .dar archive (packages, modules, templates, choices, interfaces, dependencies, upload check) confined under --root.",
            "annotations": ann,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "dar_path": { "type": "string", "description": "Path to .dar under --root (optional if server was started with --dar)." }
                }
            }
        }),
        json!({
            "name": "dar_diff_and_upgrade_check",
            "description": "Offline read-only semantic diff and Canton upgrade compatibility check between two local .dar archives confined under --root.",
            "annotations": ann,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "old_dar_path": { "type": "string", "description": "Earlier .dar path under --root." },
                    "new_dar_path": { "type": "string", "description": "Newer .dar path under --root." }
                },
                "required": ["old_dar_path", "new_dar_path"]
            }
        }),
        json!({
            "name": "dar_privacy_and_auth_audit",
            "description": "Offline read-only DAR static privacy audit, bounded multi-party authorization fuzzing, or Selective Audit Capsule (.audit-pack) verification confined under --root.",
            "annotations": ann,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": { "type": "string", "enum": ["privacy", "fuzz", "capsule", "all"], "default": "privacy" },
                    "dar_path": { "type": "string", "description": "DAR path under --root (used for privacy/fuzz/all)." },
                    "pack_path": { "type": "string", "description": ".audit-pack path under --root (used for capsule mode)." },
                    "expected_signer_key_hex": { "type": "string", "description": "Optional 64-hex-char Ed25519 public key for capsule verification." },
                    "seeds": { "type": "integer", "minimum": 1, "maximum": MAX_FUZZ_SEEDS },
                    "steps": { "type": "integer", "minimum": 1, "maximum": MAX_FUZZ_STEPS }
                }
            }
        }),
        json!({
            "name": "daemon_doctor",
            "description": "Side-effect-free preflight host/port/hub/disk/DAR/PostgreSQL diagnostics (D1..D10) without mutating disk or binding ports.",
            "annotations": ann,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "manifest_path": { "type": "string", "description": "Optional canton-daemon.yaml path under --root." },
                    "state_in_files": { "type": "boolean", "default": false },
                    "port_offset": { "type": "integer", "minimum": 0, "maximum": 65535 }
                }
            }
        }),
    ]
}

pub(super) fn wrap_envelope(
    tool: &str,
    data: Json,
    snippets: CopyableSnippets,
) -> Result<Json, String> {
    let snippets_val = serde_json::to_value(snippets).map_err(|e| e.to_string())?;
    let mut map = BTreeMap::new();
    map.insert("data", data);
    map.insert("readOnly", json!(true));
    map.insert("schema", json!(MCP_RESULT_SCHEMA));
    map.insert("snippets", snippets_val);
    map.insert("tool", json!(tool));
    serde_json::to_value(map).map_err(|e| e.to_string())
}

pub(super) fn require_str<'a>(args: Option<&'a Json>, key: &str) -> Result<&'a str, String> {
    args.and_then(|a| a.get(key))
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing required non-empty '{key}' argument"))
}

pub(super) fn opt_str<'a>(args: Option<&'a Json>, key: &str) -> Result<Option<&'a str>, String> {
    match args.and_then(|a| a.get(key)) {
        None | Some(Json::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(|s| {
                let t = s.trim();
                (!t.is_empty()).then_some(t)
            })
            .ok_or_else(|| format!("'{key}' must be a string")),
    }
}

pub(super) fn opt_u64(args: Option<&Json>, key: &str) -> Result<Option<u64>, String> {
    match args.and_then(|a| a.get(key)) {
        None | Some(Json::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("'{key}' must be a non-negative integer")),
    }
}

pub(super) fn opt_bool(args: Option<&Json>, key: &str, default: bool) -> Result<bool, String> {
    match args.and_then(|a| a.get(key)) {
        None | Some(Json::Null) => Ok(default),
        Some(v) => v
            .as_bool()
            .ok_or_else(|| format!("'{key}' must be a boolean")),
    }
}

pub(super) fn limit_arg(args: Option<&Json>, default_max: usize) -> Result<usize, String> {
    match args.and_then(|a| a.get("limit")) {
        None | Some(Json::Null) => Ok(default_max.clamp(1, HARD_MAX_ITEMS)),
        Some(v) => {
            let n = v
                .as_u64()
                .and_then(|u| usize::try_from(u).ok())
                .ok_or_else(|| "'limit' must be a positive integer".to_string())?;
            if n == 0 {
                return Err("'limit' must be >= 1".to_string());
            }
            Ok(n.min(HARD_MAX_ITEMS))
        }
    }
}

pub(super) fn size_arg(args: Option<&Json>, key: &str, default: usize) -> Result<usize, String> {
    match args.and_then(|a| a.get(key)) {
        None | Some(Json::Null) => Ok(default),
        Some(v) => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| format!("'{key}' must be a non-negative integer")),
    }
}

pub(super) fn clean_cli_err(err: String) -> String {
    let (_, msg) = decode_exit(&err);
    msg.unwrap_or(&err).to_string()
}

/// Dispatches one `tools/call` invocation across the 11 whitelisted read-only tools.
pub(crate) async fn call_tool(
    server: &McpServer,
    name: &str,
    args: Option<&Json>,
) -> Result<Json, String> {
    match name {
        "ledger_status" => tool_ledger_status(server, args).await,
        "ledger_list_parties" => tool_ledger_list_parties(server, args).await,
        "ledger_query_acs" => tool_ledger_query_acs(server, args).await,
        "ledger_list_updates" => tool_ledger_list_updates(server, args).await,
        "ledger_list_packages" => tool_ledger_list_packages(server, args).await,
        "pqs_query_active" => tool_pqs_query_active(server, args).await,
        "pqs_query_exercises" => tool_pqs_query_exercises(server, args).await,
        "dar_inspect" => tool_dar_inspect(server, args).await,
        "dar_diff_and_upgrade_check" => tool_dar_diff_and_upgrade_check(server, args).await,
        "dar_privacy_and_auth_audit" => tool_dar_privacy_and_auth_audit(server, args).await,
        "daemon_doctor" => tool_daemon_doctor(server, args).await,
        other => Err(format!(
            "unknown or forbidden tool '{other}': canton-rs mcp is strictly read-only"
        )),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Ledger Read-Only Data Fetchers (shared with `resources.rs`)
// ─────────────────────────────────────────────────────────────────────────────

pub(crate) async fn fetch_ledger_status_data(
    server: &McpServer,
    participant: Option<&str>,
) -> Result<(Json, ReadOnlyLedgerClient), String> {
    let (client, daemon_status) = server.resolve_ledger_target(participant).await?;
    let version = client
        .request_ok_async(ReadOnlyRoute::Version, None, DEFAULT_BLOCKING_TIMEOUT)
        .await?;
    let ledger_end = client
        .request_ok_async(ReadOnlyRoute::LedgerEnd, None, DEFAULT_BLOCKING_TIMEOUT)
        .await?;
    let connected_syncs = client
        .request_ok_async(
            ReadOnlyRoute::ConnectedSynchronizers,
            None,
            DEFAULT_BLOCKING_TIMEOUT,
        )
        .await?;
    let participant_id = match client
        .request_async(ReadOnlyRoute::ParticipantId, None, DEFAULT_BLOCKING_TIMEOUT)
        .await
    {
        Ok((200, val)) => val
            .get("participantId")
            .and_then(Json::as_str)
            .map(String::from),
        _ => None,
    };

    let mut data = BTreeMap::new();
    data.insert("baseUrl", json!(client.base_url()));
    data.insert(
        "connectedSynchronizers",
        connected_syncs
            .get("connectedSynchronizers")
            .cloned()
            .unwrap_or(connected_syncs),
    );
    if let Some(ds) = daemon_status {
        data.insert(
            "daemonStatus",
            serde_json::to_value(ds).map_err(|e| e.to_string())?,
        );
    }
    data.insert("ledgerEnd", ledger_end);
    if let Some(pid) = participant_id {
        data.insert("participantId", json!(pid));
    }
    data.insert("version", version);

    let val = serde_json::to_value(data).map_err(|e| e.to_string())?;
    Ok((val, client))
}

pub(crate) async fn fetch_list_parties_data(
    server: &McpServer,
    limit: usize,
    page_token: Option<&str>,
) -> Result<(Json, ReadOnlyLedgerClient), String> {
    let (client, _) = server.resolve_ledger_target(None).await?;
    let resp = client
        .request_ok_async(
            ReadOnlyRoute::ListParties {
                page_size: Some(limit),
                page_token: page_token.map(String::from),
            },
            None,
            DEFAULT_BLOCKING_TIMEOUT,
        )
        .await?;
    let mut details = resp
        .get("partyDetails")
        .and_then(Json::as_array)
        .cloned()
        .unwrap_or_default();
    let truncated_local = details.len() > limit;
    details.truncate(limit);
    let next_token = resp
        .get("nextPageToken")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from);

    let mut data = BTreeMap::new();
    data.insert("count", json!(details.len()));
    data.insert("limit", json!(limit));
    data.insert("nextPageToken", json!(next_token));
    data.insert("partyDetails", Json::Array(details));
    data.insert("truncated", json!(truncated_local || next_token.is_some()));

    let val = serde_json::to_value(data).map_err(|e| e.to_string())?;
    Ok((val, client))
}

fn build_wire_event_format(party: &str, tpl_filter: Option<&TemplateFilterSpec>) -> Json {
    let filter_entry = match tpl_filter {
        Some(TemplateFilterSpec::ByPkgName {
            pkg_name,
            module_entity,
        }) => json!({
            "identifierFilter": {
                "TemplateFilter": {
                    "value": {
                        "templateId": format!("#{pkg_name}:{module_entity}"),
                        "includeCreatedEventBlob": false
                    }
                }
            }
        }),
        _ => json!({
            "identifierFilter": {
                "WildcardFilter": {
                    "value": {
                        "includeCreatedEventBlob": false
                    }
                }
            }
        }),
    };
    json!({
        "filtersByParty": {
            party: {
                "cumulative": [filter_entry]
            }
        },
        "verbose": false
    })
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

pub(crate) async fn fetch_query_acs_data(
    server: &McpServer,
    party: &str,
    template: Option<&str>,
    at_offset: Option<u64>,
    limit: usize,
    page_token: Option<&str>,
) -> Result<(Json, u64, ReadOnlyLedgerClient), String> {
    server.check_party_allowed(party)?;
    let tpl_filter = template
        .map(TemplateFilterSpec::parse)
        .transpose()
        .map_err(clean_cli_err)?;
    let (client, _) = server.resolve_ledger_target(None).await?;
    let active_at = match at_offset {
        Some(off) => off,
        None => {
            let end_resp = client
                .request_ok_async(ReadOnlyRoute::LedgerEnd, None, DEFAULT_BLOCKING_TIMEOUT)
                .await?;
            parse_u64_json(end_resp.get("offset"))
                .ok_or_else(|| format!("missing offset in /v2/state/ledger-end: {end_resp}"))?
        }
    };

    let mut req_body = json!({
        "eventFormat": build_wire_event_format(party, tpl_filter.as_ref()),
        "activeAtOffset": active_at,
        "maxPageSize": limit,
    });
    if let Some(tok) = page_token.filter(|s| !s.is_empty()) {
        req_body["pageToken"] = Json::String(tok.to_string());
    }

    let resp = client
        .request_ok_async(
            ReadOnlyRoute::ActiveContractsPage,
            Some(req_body),
            DEFAULT_BLOCKING_TIMEOUT,
        )
        .await?;

    let items = resp
        .get("activeContracts")
        .and_then(Json::as_array)
        .or_else(|| resp.as_array())
        .ok_or_else(|| format!("unexpected active-contracts-page response: {resp}"))?;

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
        let mut row = BTreeMap::new();
        row.insert(
            "contractId",
            json!(ce
                .get("contractId")
                .and_then(Json::as_str)
                .unwrap_or_default()),
        );
        row.insert(
            "createArgument",
            ce.get("createArgument").cloned().unwrap_or(Json::Null),
        );
        row.insert(
            "createdAtOffset",
            json!(parse_u64_json(ce.get("offset")).unwrap_or(0)),
        );
        row.insert(
            "observers",
            ce.get("observers").cloned().unwrap_or_else(|| json!([])),
        );
        row.insert(
            "packageName",
            json!(ce
                .get("packageName")
                .and_then(Json::as_str)
                .unwrap_or_default()),
        );
        row.insert(
            "signatories",
            ce.get("signatories").cloned().unwrap_or_else(|| json!([])),
        );
        row.insert(
            "synchronizerId",
            active.get("synchronizerId").cloned().unwrap_or(Json::Null),
        );
        row.insert(
            "templateId",
            json!(canonical_template_id(ce.get("templateId"))),
        );
        contracts.push(serde_json::to_value(row).map_err(|e| e.to_string())?);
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

    let val = serde_json::to_value(data).map_err(|e| e.to_string())?;
    Ok((val, active_at, client))
}

pub(crate) async fn fetch_list_packages_data(
    server: &McpServer,
    package_id: Option<&str>,
    limit: usize,
) -> Result<(Json, ReadOnlyLedgerClient), String> {
    let (client, _) = server.resolve_ledger_target(None).await?;
    let ids_resp = client
        .request_ok_async(ReadOnlyRoute::ListPackages, None, DEFAULT_BLOCKING_TIMEOUT)
        .await?;
    let vetting_resp = client
        .request_async(
            ReadOnlyRoute::ListPackageVetting,
            Some(json!({})),
            DEFAULT_BLOCKING_TIMEOUT,
        )
        .await
        .ok()
        .and_then(|(st, val)| (200..300).contains(&st).then_some(val));

    let mut vetted_meta: BTreeMap<String, (String, String, Option<String>, Option<String>)> =
        BTreeMap::new();
    for pkg in vetting_resp
        .as_ref()
        .and_then(|v| v.get("vettedPackages"))
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .filter_map(|vp| vp.get("packages").and_then(Json::as_array))
        .flatten()
    {
        if let Some(pid) = pkg.get("packageId").and_then(Json::as_str) {
            let name = pkg
                .get("packageName")
                .and_then(Json::as_str)
                .unwrap_or_default()
                .to_string();
            let ver = pkg
                .get("packageVersion")
                .and_then(Json::as_str)
                .unwrap_or_default()
                .to_string();
            let vf = pkg
                .get("validFromInclusive")
                .and_then(Json::as_str)
                .map(String::from);
            let vu = pkg
                .get("validUntilExclusive")
                .and_then(Json::as_str)
                .map(String::from);
            vetted_meta.insert(pid.to_string(), (name, ver, vf, vu));
        }
    }

    let mut ids: Vec<String> = ids_resp
        .get("packageIds")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    ids.sort();
    ids.dedup();
    if let Some(wanted) = package_id {
        ids.retain(|id| id == wanted);
    }

    let total = ids.len();
    let truncated = total > limit;
    ids.truncate(limit);

    let mut packages = Vec::with_capacity(ids.len());
    for pid in ids {
        let mut entry = BTreeMap::new();
        entry.insert("packageId", json!(pid));
        if let Some((name, ver, vf, vu)) = vetted_meta.get(&pid) {
            entry.insert("packageName", json!(name));
            entry.insert("packageVersion", json!(ver));
            entry.insert("validFromInclusive", json!(vf));
            entry.insert("validUntilExclusive", json!(vu));
            entry.insert("vetted", json!(true));
        } else {
            entry.insert("packageName", json!(""));
            entry.insert("packageVersion", json!(""));
            entry.insert("vetted", json!(false));
        }
        packages.push(serde_json::to_value(entry).map_err(|e| e.to_string())?);
    }

    let mut data = BTreeMap::new();
    data.insert("count", json!(packages.len()));
    data.insert("limit", json!(limit));
    data.insert("packages", Json::Array(packages));
    data.insert("totalPackages", json!(total));
    data.insert("truncated", json!(truncated));

    if let Some(pid) = package_id {
        let status_resp = client
            .request_ok_async(
                ReadOnlyRoute::GetPackageStatus {
                    package_id: pid.to_string(),
                },
                None,
                DEFAULT_BLOCKING_TIMEOUT,
            )
            .await?;
        data.insert("packageStatus", status_resp);
    }

    let val = serde_json::to_value(data).map_err(|e| e.to_string())?;
    Ok((val, client))
}

// ─────────────────────────────────────────────────────────────────────────────
// 11 MCP Tool Handlers
// ─────────────────────────────────────────────────────────────────────────────

async fn tool_ledger_status(server: &McpServer, args: Option<&Json>) -> Result<Json, String> {
    let participant = opt_str(args, "participant")?;
    let (data, client) = fetch_ledger_status_data(server, participant).await?;
    let snippets = server
        .snippets_for(Some(&client))
        .for_ledger_status(participant);
    wrap_envelope("ledger_status", data, snippets)
}

async fn tool_ledger_list_parties(server: &McpServer, args: Option<&Json>) -> Result<Json, String> {
    let limit = limit_arg(args, server.max_items())?;
    let page_token = opt_str(args, "page_token")?;
    let (data, client) = fetch_list_parties_data(server, limit, page_token).await?;
    let snippets = server
        .snippets_for(Some(&client))
        .for_list_parties(limit, page_token);
    wrap_envelope("ledger_list_parties", data, snippets)
}

async fn tool_ledger_query_acs(server: &McpServer, args: Option<&Json>) -> Result<Json, String> {
    let party = require_str(args, "party")?;
    let template = opt_str(args, "template")?;
    let at_offset = opt_u64(args, "at_offset")?;
    let limit = limit_arg(args, server.max_items())?;
    let page_token = opt_str(args, "page_token")?;
    let (data, active_at, client) =
        fetch_query_acs_data(server, party, template, at_offset, limit, page_token).await?;
    let snippets =
        server
            .snippets_for(Some(&client))
            .for_query_acs(party, template, Some(active_at), limit);
    wrap_envelope("ledger_query_acs", data, snippets)
}

async fn tool_ledger_list_updates(server: &McpServer, args: Option<&Json>) -> Result<Json, String> {
    let party = require_str(args, "party")?;
    server.check_party_allowed(party)?;
    let begin_exclusive = opt_u64(args, "begin_exclusive")?.unwrap_or(0);
    let end_inclusive = opt_u64(args, "end_inclusive")?;
    let update_id = opt_str(args, "update_id")?;
    let offset = opt_u64(args, "offset")?;
    let limit = limit_arg(args, server.max_items())?;

    let (client, _) = server.resolve_ledger_target(None).await?;
    let update_format = json!({
        "includeTransactions": {
            "eventFormat": build_wire_event_format(party, None),
            "transactionShape": "TRANSACTION_SHAPE_LEDGER_EFFECTS"
        }
    });

    let (data, effective_end) = if let Some(uid) = update_id {
        let req = json!({
            "updateId": uid,
            "updateFormat": update_format,
        });
        let resp = client
            .request_ok_async(
                ReadOnlyRoute::UpdateById,
                Some(req),
                DEFAULT_BLOCKING_TIMEOUT,
            )
            .await?;
        let mut map = BTreeMap::new();
        map.insert("mode", json!("update-by-id"));
        map.insert("party", json!(party));
        map.insert("update", resp);
        (
            serde_json::to_value(map).map_err(|e| e.to_string())?,
            end_inclusive,
        )
    } else if let Some(off) = offset {
        if off == 0 {
            return Err("'offset' must be >= 1 for update-by-offset lookup".to_string());
        }
        let req = json!({
            "offset": off,
            "updateFormat": update_format,
        });
        let resp = client
            .request_ok_async(
                ReadOnlyRoute::UpdateByOffset,
                Some(req),
                DEFAULT_BLOCKING_TIMEOUT,
            )
            .await?;
        let mut map = BTreeMap::new();
        map.insert("mode", json!("update-by-offset"));
        map.insert("offset", json!(off));
        map.insert("party", json!(party));
        map.insert("update", resp);
        (
            serde_json::to_value(map).map_err(|e| e.to_string())?,
            Some(off),
        )
    } else {
        let resolved_end = match end_inclusive {
            Some(e) => e,
            None => {
                let end_resp = client
                    .request_ok_async(ReadOnlyRoute::LedgerEnd, None, DEFAULT_BLOCKING_TIMEOUT)
                    .await?;
                parse_u64_json(end_resp.get("offset"))
                    .ok_or_else(|| format!("missing offset in /v2/state/ledger-end: {end_resp}"))?
            }
        };
        let mut updates: Vec<Json> = if begin_exclusive < resolved_end {
            let req = json!({
                "beginExclusive": begin_exclusive,
                "endInclusive": resolved_end,
                "updateFormat": update_format,
            });
            let resp = client
                .request_ok_async(
                    ReadOnlyRoute::Updates { limit: Some(limit) },
                    Some(req),
                    DEFAULT_BLOCKING_TIMEOUT,
                )
                .await?;
            resp.as_array().cloned().unwrap_or_default()
        } else {
            Vec::new()
        };
        updates.truncate(limit);

        let mut map = BTreeMap::new();
        map.insert("beginExclusive", json!(begin_exclusive));
        map.insert("count", json!(updates.len()));
        map.insert("endInclusive", json!(resolved_end));
        map.insert("limit", json!(limit));
        map.insert("mode", json!("range"));
        map.insert("party", json!(party));
        map.insert("updates", Json::Array(updates));
        (
            serde_json::to_value(map).map_err(|e| e.to_string())?,
            Some(resolved_end),
        )
    };

    let snippets = server.snippets_for(Some(&client)).for_list_updates(
        party,
        begin_exclusive,
        effective_end,
        update_id,
        offset,
        limit,
    );
    wrap_envelope("ledger_list_updates", data, snippets)
}

async fn tool_ledger_list_packages(
    server: &McpServer,
    args: Option<&Json>,
) -> Result<Json, String> {
    let package_id = opt_str(args, "package_id")?;
    let limit = limit_arg(args, server.max_items())?;
    let (data, client) = fetch_list_packages_data(server, package_id, limit).await?;
    let snippets = server
        .snippets_for(Some(&client))
        .for_list_packages(package_id);
    wrap_envelope("ledger_list_packages", data, snippets)
}
