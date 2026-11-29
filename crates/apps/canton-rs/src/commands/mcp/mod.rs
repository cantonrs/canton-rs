//! Read-Only MCP server (`canton-rs mcp`, `S-ECO-003`): direct JSON-RPC 2.0 implementation
//! over `stdio` (default) and Stateless Streamable HTTP (`POST /mcp`).
//!
//! [CANTON-NOTE: INVARIANT] Zero external `rmcp`/`schemars` dependency: extends `dpm_mcp.rs`'s
//! bounded JSON-RPC 2.0 loop with 11 strictly read-only tools, 4 read-only `canton://` resources,
//! `ReadOnlyLedgerClient`, `CVE-2026-42559` `Host`/`Origin` `403` validation, and copyable
//! CLI/`curl` snippets (`E1`–`E6`).

pub(crate) mod http_transport;
pub(crate) mod local_tools;
pub(crate) mod readonly_guard;
pub(crate) mod resources;
pub(crate) mod snippets;
pub(crate) mod tools;

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, ValueEnum};
use serde_json::{json, Value as Json};
use tokio::sync::Notify;

use crate::commands::dpm_mcp::MAX_REQUEST_LINE_BYTES;
use crate::commands::exit_code::{exit_with_message, EXIT_PREFLIGHT};
use crate::commands::supervisor::creds::{
    resolve_cli_auth, resolve_explicit_token, CliAuthTarget, ExplicitTokenArgs,
};
use crate::commands::supervisor::query::parse_http_url;
use crate::commands::supervisor::registry::resolve_target_state_dir;
use crate::commands::supervisor::status::{collect_daemon_status, DaemonStatusReport};

use self::http_transport::{bind_http_listener, serve_http, DEFAULT_SHUTDOWN_DRAIN};
use self::readonly_guard::{
    extract_jwt_party_scope, redact_token_text, resolve_http_auth_token, validate_bind_and_port,
    McpRootGuard, ReadOnlyLedgerClient, DEFAULT_BLOCKING_TIMEOUT,
};
use self::resources::ResourceError;
use self::snippets::SnippetGenerator;

/// Default maximum item count returned by paginated/list MCP tools (`--max-items`).
pub(crate) const DEFAULT_MAX_ITEMS: usize = 200;
/// Hard ceiling on `--max-items` and per-call `limit` arguments.
pub(crate) const HARD_MAX_ITEMS: usize = 1000;
/// Maximum serialized response payload size returned by any tool or resource (2 MiB).
pub(crate) const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// Default Streamable HTTP listener port (`127.0.0.1:18765`, disjoint from `PROTECTED_HUB_PORTS`).
pub(crate) const DEFAULT_MCP_HTTP_PORT: u16 = 18_765;

/// Transport mode for `canton-rs mcp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum McpTransport {
    /// Line-delimited JSON-RPC 2.0 over stdin/stdout (opens zero network sockets).
    Stdio,
    /// Stateless Streamable HTTP (`POST /mcp`, loopback default, `CVE-2026-42559` 403 guard).
    Http,
}

/// CLI arguments for `canton-rs mcp` (`S-ECO-003`).
#[derive(Args, Debug, Clone)]
pub struct McpArgs {
    /// Transport protocol (`stdio` or `http`).
    #[arg(long, value_enum, default_value = "stdio")]
    pub transport: McpTransport,

    /// HTTP listener bind address (`--transport http` only; defaults to `127.0.0.1`).
    #[arg(long, default_value = "127.0.0.1")]
    pub bind: String,

    /// HTTP listener port (`--transport http` only; protected hub ports rejected with exit 2).
    #[arg(long, default_value_t = DEFAULT_MCP_HTTP_PORT)]
    pub port: u16,

    /// Explicit opt-in required to bind `--bind` on a non-loopback interface (`--transport http`).
    #[arg(long, default_value_t = false)]
    pub allow_non_loopback: bool,

    /// Registered `canton-rs daemon` instance name (`<root>/instances/<name>`).
    #[arg(long, conflicts_with = "state_dir")]
    pub name: Option<String>,

    /// Explicit supervisor state directory (`daemon.sock` / `localnet-status.json`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Explicit Participant Ledger JSON API v2 base URL (`http://<host>:<port>`).
    #[arg(long)]
    pub url: Option<String>,

    /// Participant service name within the daemon stack (defaults to the first participant).
    #[arg(long)]
    pub participant: Option<String>,

    /// Optional PostgreSQL URL for read-only PQS tools (`pqs_query_active`, `pqs_query_exercises`).
    #[arg(long, env = "CANTON_RS_PQS_PG_URL", hide_env_values = true)]
    pub pqs_pg_url: Option<String>,

    /// Root directory confining client-supplied `.dar`, `.audit-pack`, and manifest paths (default: CWD).
    #[arg(long)]
    pub root: Option<PathBuf>,

    /// Optional operator-trusted default `.dar` path used when a DAR tool omits `dar_path`.
    #[arg(long)]
    pub dar: Option<PathBuf>,

    /// Environment variable holding a bearer JWT for authenticated Participant Ledger JSON APIs.
    #[arg(long, conflicts_with = "token_file")]
    pub token_env: Option<String>,

    /// File holding a bearer JWT for authenticated Participant Ledger JSON APIs.
    #[arg(long)]
    pub token_file: Option<PathBuf>,

    /// Environment variable holding a shared bearer token required on incoming HTTP requests
    /// (`--transport http` only). Mandatory when `--allow-non-loopback` is enabled (`RT-014`).
    #[arg(long)]
    pub http_auth_token_env: Option<String>,

    /// Restrict ledger and PQS queries to specific party ID(s) (repeatable; alias `--party`, `RT-014`).
    #[arg(long = "allowed-party", alias = "party")]
    pub allowed_parties: Vec<String>,

    /// Default item limit for list/query tools (`1..=1000`, default `200`).
    #[arg(long, default_value_t = DEFAULT_MAX_ITEMS)]
    pub max_items: usize,
}

/// Shared runtime configuration for all read-only MCP tool and resource handlers.
#[derive(Clone, Debug)]
pub(crate) struct McpServer {
    root_guard: McpRootGuard,
    name: Option<String>,
    state_dir: Option<PathBuf>,
    url: Option<String>,
    participant: Option<String>,
    pqs_pg_url: Option<String>,
    token_env: Option<String>,
    token_file: Option<PathBuf>,
    http_auth_token: Option<String>,
    allow_non_loopback: bool,
    allowed_parties: BTreeSet<String>,
    max_items: usize,
}

impl McpServer {
    /// Validates `args` fail-closed (`EXIT_PREFLIGHT = 2` on invalid input) and builds [`McpServer`].
    pub(crate) fn from_args(args: &McpArgs) -> Result<Self, String> {
        if args.max_items == 0 || args.max_items > HARD_MAX_ITEMS {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "--max-items must be within 1..={HARD_MAX_ITEMS}, got {}",
                    args.max_items
                ),
            ));
        }
        if let Some(ref raw_url) = args.url {
            let _ = parse_http_url(raw_url)?;
        }
        let resolved_state_dir = if args.name.is_some() || args.state_dir.is_some() {
            Some(resolve_target_state_dir(
                args.name.as_deref(),
                args.state_dir.as_deref(),
            )?)
        } else {
            None
        };
        let explicit = ExplicitTokenArgs {
            token_env: args.token_env.as_deref(),
            token_file: args.token_file.as_deref(),
        };
        let _ = resolve_explicit_token(&explicit)?;

        // [CANTON-NOTE: DEFENSIVE] RT-014: when exposing HTTP transport on a non-loopback
        // interface, require explicit client bearer auth (--http-auth-token-env) and refuse
        // auto-minted dev-auth participant_admin JWT proxying.
        let http_auth_token = if args.transport == McpTransport::Http {
            let tok = resolve_http_auth_token(
                args.http_auth_token_env.as_deref(),
                args.allow_non_loopback,
            )?;
            if args.allow_non_loopback
                && args.token_env.is_none()
                && args.token_file.is_none()
                && resolved_state_dir
                    .as_deref()
                    .is_some_and(|d| d.join("dev-jwt.key").is_file())
            {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    "refusing --allow-non-loopback with local dev-auth auto-minted participant_admin JWT; bind loopback or pass an explicit scoped --token-env/--token-file",
                ));
            }
            tok
        } else {
            resolve_http_auth_token(args.http_auth_token_env.as_deref(), false)?
        };

        let allowed_parties: BTreeSet<String> = args
            .allowed_parties
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .map(String::from)
            .collect();

        let root_path = match &args.root {
            Some(r) => r.clone(),
            None => std::env::current_dir().map_err(|e| exit_with_message(EXIT_PREFLIGHT, e))?,
        };
        let root_guard = McpRootGuard::new(&root_path, args.dar.clone())
            .map_err(|e| exit_with_message(EXIT_PREFLIGHT, e))?;

        Ok(Self {
            root_guard,
            name: args.name.clone(),
            state_dir: args.state_dir.clone(),
            url: args.url.clone(),
            participant: args.participant.clone(),
            pqs_pg_url: args.pqs_pg_url.clone(),
            token_env: args.token_env.clone(),
            token_file: args.token_file.clone(),
            http_auth_token,
            allow_non_loopback: args.allow_non_loopback,
            allowed_parties,
            max_items: args.max_items,
        })
    }

    pub(crate) fn root_guard(&self) -> &McpRootGuard {
        &self.root_guard
    }

    pub(crate) fn max_items(&self) -> usize {
        self.max_items
    }

    pub(crate) fn http_auth_token(&self) -> Option<&str> {
        self.http_auth_token.as_deref()
    }

    /// Computes the effective allowed party scope from explicit `--allowed-party`/`--party`
    /// flags and any party-scoped claims inside an explicit bearer JWT (`RT-014`).
    pub(crate) fn effective_allowed_parties(&self) -> Option<BTreeSet<String>> {
        let cli_scope = (!self.allowed_parties.is_empty()).then(|| self.allowed_parties.clone());
        let jwt_scope = self
            .active_secret_token()
            .as_deref()
            .and_then(extract_jwt_party_scope);
        match (cli_scope, jwt_scope) {
            (Some(c), Some(j)) => Some(c.intersection(&j).cloned().collect()),
            (Some(c), None) => Some(c),
            (None, Some(j)) => Some(j),
            (None, None) => None,
        }
    }

    /// Validates that `party` is permitted under any active party scope (`RT-014`).
    pub(crate) fn check_party_allowed(&self, party: &str) -> Result<(), String> {
        let Some(allowed) = self.effective_allowed_parties() else {
            return Ok(());
        };
        if allowed.is_empty() {
            return Err(
                "party access denied: active --allowed-party and JWT party scopes have no overlap"
                    .to_string(),
            );
        }
        if allowed.contains(party) {
            Ok(())
        } else {
            Err(format!(
                "party '{party}' is outside the allowed party scope for this MCP server"
            ))
        }
    }

    /// Resolves the effective party filter list for PQS queries (`RT-014`).
    ///
    /// - When unscoped: returns `requested` as a 1-element list, or `None` if `requested` is `None`.
    /// - When scoped: rejects any `requested` party outside the allowed set; if `requested` is
    ///   `None`, automatically restricts the query to the allowed party set.
    pub(crate) fn resolve_scoped_parties(
        &self,
        requested: Option<&str>,
    ) -> Result<Option<Vec<String>>, String> {
        let Some(allowed) = self.effective_allowed_parties() else {
            return Ok(requested.map(|p| vec![p.to_string()]));
        };
        if allowed.is_empty() {
            return Err(
                "party access denied: active --allowed-party and JWT party scopes have no overlap"
                    .to_string(),
            );
        }
        match requested {
            Some(p) => {
                if allowed.contains(p) {
                    Ok(Some(vec![p.to_string()]))
                } else {
                    Err(format!(
                        "party '{p}' is outside the allowed party scope for this MCP server"
                    ))
                }
            }
            None => Ok(Some(allowed.into_iter().collect())),
        }
    }

    pub(crate) fn pqs_pg_url(&self) -> Option<&str> {
        self.pqs_pg_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    pub(crate) fn resolved_state_dir_for_doctor(&self) -> Result<Option<PathBuf>, String> {
        if self.name.is_none() && self.state_dir.is_none() {
            return Ok(None);
        }
        let dir = resolve_target_state_dir(self.name.as_deref(), self.state_dir.as_deref())?;
        Ok(Some(dir))
    }

    /// Reads any active explicit bearer token purely for belt-and-suspenders output redaction.
    pub(crate) fn active_secret_token(&self) -> Option<String> {
        let explicit = ExplicitTokenArgs {
            token_env: self.token_env.as_deref(),
            token_file: self.token_file.as_deref(),
        };
        resolve_explicit_token(&explicit).ok().flatten()
    }

    /// Constructs a [`SnippetGenerator`] targeting the resolved or configured participant URL.
    pub(crate) fn snippets_for(&self, client: Option<&ReadOnlyLedgerClient>) -> SnippetGenerator {
        let base_url = client
            .map(|c| c.base_url().to_string())
            .or_else(|| self.url.clone());
        let has_auth = client.is_some_and(ReadOnlyLedgerClient::has_token)
            || self.token_env.is_some()
            || self.token_file.is_some();
        SnippetGenerator::new(base_url, has_auth)
    }

    /// Resolves the live read-only participant client and optional [`DaemonStatusReport`] on a
    /// detached blocking thread so nested Tokio runtimes inside `collect_daemon_status` never panic.
    pub(crate) async fn resolve_ledger_target(
        &self,
        participant_override: Option<&str>,
    ) -> Result<(ReadOnlyLedgerClient, Option<DaemonStatusReport>), String> {
        let url_cfg = self.url.clone();
        let name_cfg = self.name.clone();
        let state_dir_cfg = self.state_dir.clone();
        let participant_cfg = participant_override
            .map(String::from)
            .or_else(|| self.participant.clone());
        let token_env_cfg = self.token_env.clone();
        let token_file_cfg = self.token_file.clone();
        let allow_non_loopback = self.allow_non_loopback;

        run_detached_blocking("resolve-target", DEFAULT_BLOCKING_TIMEOUT, move || {
            let (target, resolved_participant, daemon_status) = if let Some(ref raw_url) = url_cfg {
                let parsed = parse_http_url(raw_url).map_err(|e| {
                    crate::commands::exit_code::decode_exit(&e)
                        .1
                        .unwrap_or(&e)
                        .to_string()
                })?;
                let status = if name_cfg.is_some() || state_dir_cfg.is_some() {
                    resolve_target_state_dir(name_cfg.as_deref(), state_dir_cfg.as_deref())
                        .ok()
                        .and_then(|dir| collect_daemon_status(&dir).ok())
                } else {
                    None
                };
                (parsed, participant_cfg.clone(), status)
            } else {
                let dir = resolve_target_state_dir(name_cfg.as_deref(), state_dir_cfg.as_deref())
                    .map_err(|e| {
                    crate::commands::exit_code::decode_exit(&e)
                        .1
                        .unwrap_or(&e)
                        .to_string()
                })?;
                let report = collect_daemon_status(&dir)?;
                let found = if let Some(ref p) = participant_cfg {
                    report
                        .endpoints
                        .get_key_value(&format!("{p}.json"))
                        .or_else(|| report.endpoints.get_key_value(p))
                        .or_else(|| report.endpoints.get_key_value(&format!("{p}_json")))
                } else {
                    report
                        .endpoints
                        .iter()
                        .find(|(k, _)| k.ends_with(".json") || k.ends_with("_json"))
                };
                let Some((ep_key, ep)) = found else {
                    let wanted = participant_cfg
                        .as_deref()
                        .unwrap_or("<default participant>");
                    return Err(format!(
                        "no Ledger JSON API endpoint found for {wanted} under {}",
                        dir.display()
                    ));
                };
                let parsed = parse_http_url(&ep.url).map_err(|e| {
                    crate::commands::exit_code::decode_exit(&e)
                        .1
                        .unwrap_or(&e)
                        .to_string()
                })?;
                let part_name = ep_key
                    .strip_suffix(".json")
                    .or_else(|| ep_key.strip_suffix("_json"))
                    .unwrap_or(ep_key)
                    .to_string();
                (parsed, Some(part_name), Some(report))
            };

            let auth = resolve_cli_auth(&CliAuthTarget {
                url: url_cfg.as_deref(),
                name: name_cfg.as_deref(),
                state_dir: state_dir_cfg.as_deref(),
                participant: resolved_participant.as_deref(),
                target_host: &target.host,
                target_base_url: &target.base_url,
                explicit: ExplicitTokenArgs {
                    token_env: token_env_cfg.as_deref(),
                    token_file: token_file_cfg.as_deref(),
                },
            })
            .map_err(|e| {
                crate::commands::exit_code::decode_exit(&e)
                    .1
                    .unwrap_or(&e)
                    .to_string()
            })?;

            if allow_non_loopback && auth.as_ref().is_some_and(|a| a.is_dev_auto_signed) {
                return Err(
                    "refusing to proxy auto-minted dev-auth participant_admin JWT over non-loopback MCP HTTP listener"
                        .to_string(),
                );
            }
            let token = auth.map(|a| a.token);
            Ok((ReadOnlyLedgerClient::new(target, token), daemon_status))
        })
        .await
    }

    /// Dispatches one parsed JSON-RPC 2.0 request value; returns `None` for notifications.
    pub(crate) async fn handle_jsonrpc_value(&self, req: &Json) -> Option<Json> {
        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Json::as_str).unwrap_or("");
        if id.is_none() || method.starts_with("notifications/") {
            return None;
        }
        let id = id.unwrap_or(Json::Null);
        let params = req.get("params");

        let resp = match method {
            "initialize" => {
                let requested_version = params
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(Json::as_str);
                let negotiated = match requested_version {
                    Some("2024-11-05") => "2024-11-05",
                    _ => "2025-03-26",
                };
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": negotiated,
                        "capabilities": {
                            "tools": {},
                            "resources": {}
                        },
                        "serverInfo": {
                            "name": "canton-rs-mcp",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }
                })
            }
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": tools::tool_definitions()
                }
            }),
            "tools/call" => {
                let name = params
                    .and_then(|p| p.get("name"))
                    .and_then(Json::as_str)
                    .unwrap_or("");
                let tool_args = params.and_then(|p| p.get("arguments"));
                let active_secret = self.active_secret_token();
                let (raw_text, is_error) = match tools::call_tool(self, name, tool_args).await {
                    Ok(val) => match serde_json::to_string_pretty(&val) {
                        Ok(text) if text.len() <= MAX_RESPONSE_BYTES => (text, false),
                        Ok(_) => (
                            format!(
                                "response payload exceeds {MAX_RESPONSE_BYTES} byte limit; narrow filters or lower 'limit'"
                            ),
                            true,
                        ),
                        Err(e) => (e.to_string(), true),
                    },
                    Err(err_msg) => (err_msg, true),
                };
                let sanitized = redact_token_text(
                    &redact_token_text(&raw_text, active_secret.as_deref()),
                    self.http_auth_token(),
                );
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": sanitized }],
                        "isError": is_error
                    }
                })
            }
            "resources/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "resources": resources::resource_definitions()
                }
            }),
            "resources/templates/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "resourceTemplates": resources::resource_template_definitions()
                }
            }),
            "resources/read" => {
                let Some(uri) = params.and_then(|p| p.get("uri")).and_then(Json::as_str) else {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "missing required 'uri' parameter" }
                    }));
                };
                let active_secret = self.active_secret_token();
                match resources::read_resource(self, uri).await {
                    Ok(text) if text.len() <= MAX_RESPONSE_BYTES => {
                        let sanitized = redact_token_text(&text, active_secret.as_deref());
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "contents": [{
                                    "uri": uri,
                                    "mimeType": "application/json",
                                    "text": sanitized
                                }]
                            }
                        })
                    }
                    Ok(_) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32603,
                            "message": format!("resource '{uri}' exceeds {MAX_RESPONSE_BYTES} byte limit")
                        }
                    }),
                    Err(ResourceError::NotFound(msg)) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32002, "message": format!("Resource not found: {msg}") }
                    }),
                    Err(ResourceError::InvalidParams(msg)) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": msg }
                    }),
                    Err(ResourceError::Internal(msg)) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32603,
                            "message": redact_token_text(&msg, active_secret.as_deref())
                        }
                    }),
                }
            }
            other => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {other}") }
            }),
        };

        Some(resp)
    }

    /// Runs the line-delimited JSON-RPC 2.0 stdio loop with `MAX_REQUEST_LINE_BYTES` framing.
    pub(crate) async fn run_stdio_loop<R: BufRead, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<(), String> {
        loop {
            let line = match read_request_line(reader)? {
                RequestLine::Eof => break,
                RequestLine::TooLong => {
                    let resp = json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": {
                            "code": -32600,
                            "message": format!("request line exceeds {MAX_REQUEST_LINE_BYTES} bytes")
                        }
                    });
                    write_frame(writer, &resp)?;
                    continue;
                }
                RequestLine::Line(line) => line,
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let req: Json = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(e) => {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": { "code": -32700, "message": format!("Parse error: {e}") }
                    });
                    write_frame(writer, &err_resp)?;
                    continue;
                }
            };
            if let Some(resp) = self.handle_jsonrpc_value(&req).await {
                write_frame(writer, &resp)?;
            }
        }
        Ok(())
    }
}

enum RequestLine {
    Eof,
    Line(String),
    TooLong,
}

fn read_request_line<R: BufRead>(reader: &mut R) -> Result<RequestLine, String> {
    let mut buf = Vec::new();
    let n = reader
        .by_ref()
        .take(MAX_REQUEST_LINE_BYTES + 1)
        .read_until(b'\n', &mut buf)
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Ok(RequestLine::Eof);
    }
    if buf.len() as u64 > MAX_REQUEST_LINE_BYTES && buf.last() != Some(&b'\n') {
        reader.skip_until(b'\n').map_err(|e| e.to_string())?;
        return Ok(RequestLine::TooLong);
    }
    Ok(RequestLine::Line(
        String::from_utf8_lossy(&buf).into_owned(),
    ))
}

fn write_frame<W: Write>(writer: &mut W, frame: &Json) -> Result<(), String> {
    writeln!(writer, "{frame}").map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())
}

/// Runs a blocking closure on a dedicated OS thread outside any entered Tokio runtime context,
/// bounded by `timeout`.
///
/// [CANTON-NOTE: INVARIANT] Helpers such as `collect_daemon_status` or `postgres::Client` construct
/// an internal current-thread Tokio runtime, which panics if invoked directly on a Tokio worker or
/// inside `spawn_blocking` without detaching to a clean OS thread (`AGENTS.md` §2.5).
pub(crate) async fn run_detached_blocking<T, F>(
    label: &'static str,
    timeout: Duration,
    work: F,
) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name(format!("mcp-{label}"))
        .spawn(move || {
            let res = work();
            let _ = tx.send(res);
        })
        .map_err(|e| format!("failed to spawn worker thread for {label}: {e}"))?;
    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err(format!("worker thread for {label} terminated unexpectedly")),
        Err(_) => Err(format!("{label} timed out after {}s", timeout.as_secs())),
    }
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// CLI entrypoint for `canton-rs mcp`.
pub fn execute_mcp(args: McpArgs) -> Result<(), String> {
    if args.transport == McpTransport::Http {
        validate_bind_and_port(&args.bind, args.port, args.allow_non_loopback)?;
    }

    let server = Arc::new(McpServer::from_args(&args)?);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build MCP async runtime: {e}"))?;

    match args.transport {
        McpTransport::Stdio => rt.block_on(async move {
            let stdin = io::stdin();
            let stdout = io::stdout();
            let mut reader = stdin.lock();
            let mut writer = stdout.lock();
            server.run_stdio_loop(&mut reader, &mut writer).await
        }),
        McpTransport::Http => rt.block_on(async move {
            let listener =
                bind_http_listener(&args.bind, args.port, args.allow_non_loopback).await?;
            let local_addr = listener.local_addr().map_err(|e| e.to_string())?;
            eprintln!("canton-rs mcp (read-only) listening on http://{local_addr}/mcp");
            if server.http_auth_token().is_none()
                && (args.token_env.is_some()
                    || args.token_file.is_some()
                    || args.name.is_some()
                    || args.state_dir.is_some())
            {
                eprintln!(
                    "canton-rs mcp: warning: loopback HTTP listener has no --http-auth-token-env; \
                     any local process on this host can invoke MCP tools with the server's backend credentials"
                );
            }

            let shutdown = Arc::new(Notify::new());
            let sig_shutdown = Arc::clone(&shutdown);
            tokio::spawn(async move {
                wait_shutdown_signal().await;
                sig_shutdown.notify_waiters();
            });

            serve_http(
                listener,
                server,
                args.allow_non_loopback,
                shutdown,
                DEFAULT_SHUTDOWN_DRAIN,
            )
            .await
        }),
    }
}
