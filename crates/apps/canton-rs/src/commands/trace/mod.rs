//! Multi-hop transaction & view graph tracer CLI (`canton-rs trace`, `S-OPS-002`).
//!
//! Covers:
//! - `canton-rs trace update <update-id>`
//! - `canton-rs trace party <party-id>`
//! - `canton-rs trace trace-id <32-hex-trace-id>`
//!
//! [CANTON-NOTE: INVARIANT]
//! - Strictly read-only: queries Ledger JSON API v2 (`GET /v2/updates/transaction-tree-by-id/:id`,
//!   `GET /v2/state/ledger-end`, `POST /v2/updates`), optional `GET /_xray`, and optional PQS
//!   PostgreSQL (`SET default_transaction_read_only = on` + `BEGIN TRANSACTION READ ONLY` on a
//!   dedicated OS thread so Tokio worker threads are never blocked).
//! - Preflight validation (`--max-hops` in `1..=32`, strict lowercase non-zero 32-hex `trace-id`,
//!   non-empty IDs, URL syntax, token inputs) runs BEFORE any network or DB call (`EXIT_PREFLIGHT = 2`).
//! - Bearer tokens and PostgreSQL passwords are scrubbed from all stdout/stderr/error messages.

pub mod graph;
pub mod parse;
pub mod render;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use canton_participant::pgconn::{connect as pg_connect, PgTarget};
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{json, Value as Json};
use thiserror::Error;

use crate::commands::exit_code::{
    decode_exit, exit_with_message, EXIT_INTERNAL, EXIT_MISMATCH, EXIT_PREFLIGHT,
};
use crate::commands::json_http;
use crate::commands::supervisor::creds::ExplicitTokenArgs;
use crate::commands::supervisor::query::{
    parse_http_url, resolve_query_auth, resolve_query_endpoint, EndpointTarget,
};

use graph::{
    build_trace_graph, extract_trace_id_from_traceparent, filter_update_for_party,
    parse_update_json, parse_xray_records, render_dot, render_json, render_tree, validate_max_hops,
    validate_trace_id, BuildGraphInput, ParsedUpdate, RawEventKind, RawTraceEvent,
    TraceQuerySummary, XRayJoinSummary, DEFAULT_MAX_HOPS,
};

/// Maximum error message characters emitted to stderr after secret scrubbing.
const MAX_ERROR_DETAIL_CHARS: usize = 512;

/// Initial page size for `/v2/updates` requests (halved automatically on HTTP 413).
const DEFAULT_UPDATES_PAGE_SIZE: usize = 500;

/// Safety cap on PQS SQL rows fetched per table.
const MAX_PQS_TRACE_ROWS: i64 = 10_000;

/// Output format for `canton-rs trace`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum TraceFormatArg {
    #[default]
    Tree,
    Json,
    Dot,
}

/// Top-level arguments for `canton-rs trace` (`S-OPS-002`).
#[derive(Args, Debug, Clone)]
pub struct TraceArgs {
    #[command(subcommand)]
    pub action: TraceAction,
}

/// Subcommands for `canton-rs trace`.
#[derive(Subcommand, Debug, Clone)]
pub enum TraceAction {
    /// Trace a specific committed update ID and its multi-hop contract lineage.
    Update(TraceUpdateArgs),
    /// Trace multi-hop contract/transaction lineage visible to a specific party.
    Party(TracePartyArgs),
    /// Trace updates correlated by a 32-hex lowercase W3C `trace-id`.
    #[command(name = "trace-id")]
    TraceId(TraceIdArgs),
}

/// Shared connection, authentication, and output flags for `canton-rs trace`.
#[derive(Args, Debug, Clone)]
pub struct TraceCommonArgs {
    /// Named supervisor instance registered via `canton-rs daemon`.
    #[arg(long)]
    pub name: Option<String>,

    /// Explicit supervisor state directory (cannot be combined with `--name`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Target participant service name within the instance.
    #[arg(long)]
    pub participant: Option<String>,

    /// Explicit Participant Ledger JSON API base URL (`http://<host>:<port>`).
    #[arg(long = "json-api-url", alias = "url")]
    pub json_api_url: Option<String>,

    /// Optional read-only PQS PostgreSQL URL or JDBC URL for cross-checking/enrichment.
    #[arg(long)]
    pub pqs_pg_url: Option<String>,

    /// Optional X-Ray endpoint URL (`http://<host>:<port>` or `http://<host>:<port>/_xray`).
    #[arg(long)]
    pub xray_url: Option<String>,

    /// Read bearer JWT from a file path (mutually exclusive with `--token-env`).
    #[arg(long)]
    pub token_file: Option<PathBuf>,

    /// Read bearer JWT from an environment variable (mutually exclusive with `--token-file`).
    #[arg(long)]
    pub token_env: Option<String>,

    /// Maximum graph traversal hops (`1..=32`, default `8`).
    #[arg(long, default_value_t = DEFAULT_MAX_HOPS)]
    pub max_hops: usize,

    /// Output format (`tree`, `json`, or `dot`).
    #[arg(long, value_enum, default_value_t = TraceFormatArg::Tree)]
    pub format: TraceFormatArg,
}

/// Arguments for `canton-rs trace update <update-id>`.
#[derive(Args, Debug, Clone)]
pub struct TraceUpdateArgs {
    /// Committed Ledger API v2 update ID to trace.
    pub update_id: String,

    /// Optional party visibility scope for subtransaction filtering.
    #[arg(long)]
    pub party: Option<String>,

    #[command(flatten)]
    pub common: TraceCommonArgs,
}

/// Arguments for `canton-rs trace party <party-id>`.
#[derive(Args, Debug, Clone)]
pub struct TracePartyArgs {
    /// Party ID whose visible multi-hop lineage will be traced.
    pub party_id: String,

    /// Start scanning ledger updates strictly after this offset (default `0`).
    #[arg(long, default_value_t = 0)]
    pub since_offset: i64,

    /// Optional template ID or suffix filter (e.g. `Asset:Holding` or `pkg:Asset:Holding`).
    #[arg(long)]
    pub template: Option<String>,

    #[command(flatten)]
    pub common: TraceCommonArgs,
}

/// Arguments for `canton-rs trace trace-id <32-hex-trace-id>`.
#[derive(Args, Debug, Clone)]
pub struct TraceIdArgs {
    /// Strict 32-character lowercase non-zero W3C `trace-id`.
    pub trace_id: String,

    /// Optional party visibility scope for subtransaction filtering.
    #[arg(long)]
    pub party: Option<String>,

    #[command(flatten)]
    pub common: TraceCommonArgs,
}

/// Domain error enum for `canton-rs trace` mapped to Axiom `A4` exit codes.
#[derive(Debug, Error)]
pub enum TraceError {
    #[error("{0}")]
    Preflight(String),
    #[error("{0}")]
    NotFoundOrDenied(String),
    #[error("{0}")]
    Transport(String),
}

impl TraceError {
    fn into_cli_error(self, token: Option<&str>, pg_url: Option<&str>) -> String {
        let code = match self {
            Self::Preflight(_) => EXIT_PREFLIGHT,
            Self::NotFoundOrDenied(_) => EXIT_MISMATCH,
            Self::Transport(_) => EXIT_INTERNAL,
        };
        let raw = self.to_string();
        let (_, decoded) = decode_exit(&raw);
        let clean = scrub_error_message(decoded.unwrap_or(&raw), token, pg_url);
        exit_with_message(code, clean)
    }
}

/// Scrubs bearer tokens, PostgreSQL URL passwords (including `jdbc:?password=`, `@`-in-password,
/// query parameters, and libpq `password=...`), and truncates safely after scrubbing.
///
/// [CANTON-NOTE: DEFENSIVE] Scrubbing always runs BEFORE truncation so a secret straddling the
/// truncation boundary can never leak a partial prefix into stdout or stderr.
pub fn scrub_error_message(msg: &str, token: Option<&str>, pg_url: Option<&str>) -> String {
    let mut cleaned = redact_secret_urls_in_text(msg);
    if let Some(secret) = token.filter(|t| !t.is_empty()) {
        cleaned = cleaned.replace(secret, "****");
    }
    if let Some(raw_pg) = pg_url.filter(|u| !u.is_empty()) {
        let masked_pg = redact_single_url(raw_pg);
        if masked_pg != raw_pg {
            cleaned = cleaned.replace(raw_pg, &masked_pg);
        }
        if let Some(pw) = extract_url_password(raw_pg) {
            if !pw.is_empty() {
                cleaned = cleaned.replace(&pw, "****");
            }
        }
    }
    let mut chars = cleaned.chars();
    let truncated: String = chars.by_ref().take(MAX_ERROR_DETAIL_CHARS).collect();
    if chars.next().is_some() {
        format!("{truncated}...")
    } else {
        truncated
    }
}

/// Masks credentials inside any URL or libpq `password=` token appearing within arbitrary text.
pub fn redact_secret_urls_in_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for (idx, part) in input.split(' ').enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let redacted = if part.contains("://") {
            redact_token_preserving_punct(part)
        } else {
            redact_kv_token(part)
        };
        out.push_str(&redacted);
    }
    out
}

fn redact_token_preserving_punct(token: &str) -> String {
    let leading_trim = token.trim_start_matches(['(', '[', '\'', '"']);
    let prefix_len = token.len() - leading_trim.len();
    let core = leading_trim.trim_end_matches([')', ']', '\'', '"', ',', ';']);
    let suffix_len = leading_trim.len() - core.len();
    let prefix = &token[..prefix_len];
    let suffix = &leading_trim[leading_trim.len() - suffix_len..];
    format!("{prefix}{}{suffix}", redact_single_url(core))
}

/// Redacts credentials inside a single URL (`postgres://`, `postgresql://`, `jdbc:postgresql://`,
/// `http://`, etc.), handling `@`-in-password via `rsplit_once('@')` and sensitive query params.
pub fn redact_single_url(url: &str) -> String {
    let Some(scheme_pos) = url.find("://") else {
        return redact_kv_token(url);
    };
    let scheme_prefix = &url[..scheme_pos + 3];
    let rest = &url[scheme_pos + 3..];

    let (without_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let (auth_and_path, query) = match without_frag.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (without_frag, None),
    };
    let (authority, path) = match auth_and_path.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (auth_and_path, None),
    };
    let redacted_authority = match authority.rsplit_once('@') {
        Some((userinfo, hostport)) => match userinfo.split_once(':') {
            Some((user, _pass)) => format!("{user}:****@{hostport}"),
            None => format!("****@{hostport}"),
        },
        None => authority.to_string(),
    };
    let mut rebuilt = format!("{scheme_prefix}{redacted_authority}");
    if let Some(p) = path {
        rebuilt.push('/');
        rebuilt.push_str(p);
    }
    if let Some(q) = query {
        rebuilt.push('?');
        rebuilt.push_str(&redact_query_params(q));
    }
    if let Some(f) = frag {
        rebuilt.push('#');
        rebuilt.push_str(f);
    }
    rebuilt
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "password" | "pass" | "passwd" | "pwd" | "secret" | "token" | "api_key" | "apikey"
    ) || lower.contains("password")
        || lower.contains("secret")
        || lower.contains("token")
}

fn redact_query_params(query: &str) -> String {
    query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, _v)) if is_sensitive_key(k) => format!("{k}=****"),
            _ => pair.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn redact_kv_token(token: &str) -> String {
    if let Some((k, _v)) = token.split_once('=') {
        let clean_k = k.trim_start_matches(['(', '[', '\'', '"']);
        if is_sensitive_key(clean_k) {
            return format!("{k}=****");
        }
    }
    token.to_string()
}

fn extract_url_password(url: &str) -> Option<String> {
    let scheme_pos = url.find("://")?;
    let rest = &url[scheme_pos + 3..];
    let without_frag = rest.split_once('#').map_or(rest, |(a, _)| a);
    let (auth_and_path, query) = match without_frag.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (without_frag, None),
    };
    let authority = auth_and_path
        .split_once('/')
        .map_or(auth_and_path, |(a, _)| a);
    if let Some((userinfo, _)) = authority.rsplit_once('@') {
        if let Some((_, pass)) = userinfo.split_once(':') {
            if !pass.is_empty() {
                return Some(pass.to_string());
            }
        }
    }
    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if is_sensitive_key(k) && !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

/// Parsed X-Ray target endpoint (`http://<host>:<port>` + request path).
#[derive(Clone, Debug, PartialEq, Eq)]
struct XRayEndpoint {
    host: String,
    port: u16,
    path: String,
}

fn parse_xray_url(raw: &str) -> Result<XRayEndpoint, TraceError> {
    let target = parse_http_url(raw).map_err(|e| TraceError::Preflight(strip_exit_code(&e)))?;
    let trimmed = raw.trim().trim_end_matches('/');
    let after_scheme = trimmed.strip_prefix("http://").unwrap_or("");
    let path = match after_scheme.split_once('/') {
        Some((_, rest)) if !rest.is_empty() => format!("/{rest}"),
        _ => "/_xray".to_string(),
    };
    Ok(XRayEndpoint {
        host: target.host,
        port: target.port,
        path,
    })
}

fn strip_exit_code(err: &str) -> String {
    let (_, msg) = decode_exit(err);
    msg.unwrap_or(err).to_string()
}

fn validate_non_empty_id(raw: &str, label: &str) -> Result<String, TraceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw {
        return Err(TraceError::Preflight(format!(
            "{label} must be non-empty without leading or trailing whitespace"
        )));
    }
    if raw
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b' ' || b == b'\t')
    {
        return Err(TraceError::Preflight(format!(
            "{label} contains forbidden whitespace or control characters"
        )));
    }
    Ok(raw.to_string())
}

fn percent_encode_path_segment(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

struct ResolvedTraceContext {
    json_api: Option<EndpointTarget>,
    xray: Option<XRayEndpoint>,
    token: Option<String>,
    pqs_pg_url: Option<String>,
    max_hops: usize,
    format: TraceFormatArg,
}

fn validate_and_resolve_common(
    common: &TraceCommonArgs,
) -> Result<ResolvedTraceContext, TraceError> {
    let max_hops = validate_max_hops(common.max_hops).map_err(TraceError::Preflight)?;
    if common.name.is_some() && common.state_dir.is_some() {
        return Err(TraceError::Preflight(
            "cannot combine --name with --state-dir".to_string(),
        ));
    }
    if common.token_file.is_some() && common.token_env.is_some() {
        return Err(TraceError::Preflight(
            "give either '--token-env' or '--token-file', not both".to_string(),
        ));
    }
    if let Some(ref u) = common.json_api_url {
        let _ = parse_http_url(u).map_err(|e| TraceError::Preflight(strip_exit_code(&e)))?;
    }
    let explicit_xray = common.xray_url.as_deref().map(parse_xray_url).transpose()?;

    // Validate explicit token args BEFORE touching endpoints or sockets (`NC-OPS2-05`).
    let explicit_token =
        crate::commands::supervisor::creds::resolve_explicit_token(&ExplicitTokenArgs {
            token_env: common.token_env.as_deref(),
            token_file: common.token_file.as_deref(),
        })
        .map_err(|e| TraceError::Preflight(strip_exit_code(&e)))?;

    let has_http_target =
        common.json_api_url.is_some() || common.name.is_some() || common.state_dir.is_some();

    let (json_api, token, xray) = if has_http_target || common.pqs_pg_url.is_none() {
        let resolved = resolve_query_endpoint(
            common.json_api_url.as_deref(),
            common.name.as_deref(),
            common.state_dir.as_deref(),
            common.participant.as_deref(),
        )
        .map_err(|e| TraceError::Preflight(strip_exit_code(&e)))?;

        let auth_tok = if explicit_token.is_some() {
            explicit_token
        } else {
            resolve_query_auth(
                &resolved,
                common.json_api_url.as_deref(),
                common.name.as_deref(),
                common.state_dir.as_deref(),
                ExplicitTokenArgs::default(),
            )
            .map_err(|e| TraceError::Preflight(strip_exit_code(&e)))?
            .map(|a| a.token)
        };

        let derived_xray = explicit_xray.or_else(|| {
            Some(XRayEndpoint {
                host: resolved.target.host.clone(),
                port: resolved.target.port,
                path: "/_xray".to_string(),
            })
        });
        (Some(resolved.target), auth_tok, derived_xray)
    } else {
        (None, explicit_token, explicit_xray)
    };

    Ok(ResolvedTraceContext {
        json_api,
        xray,
        token,
        pqs_pg_url: common.pqs_pg_url.clone(),
        max_hops,
        format: common.format,
    })
}

/// Entrypoint for `canton-rs trace` (`S-OPS-002`).
pub fn execute_trace(args: TraceArgs) -> Result<(), String> {
    let (token_hint, pg_hint) = match &args.action {
        TraceAction::Update(a) => (
            a.common
                .token_env
                .as_deref()
                .and_then(|v| std::env::var(v).ok()),
            a.common.pqs_pg_url.clone(),
        ),
        TraceAction::Party(a) => (
            a.common
                .token_env
                .as_deref()
                .and_then(|v| std::env::var(v).ok()),
            a.common.pqs_pg_url.clone(),
        ),
        TraceAction::TraceId(a) => (
            a.common
                .token_env
                .as_deref()
                .and_then(|v| std::env::var(v).ok()),
            a.common.pqs_pg_url.clone(),
        ),
    };

    match run_trace_inner(args) {
        Ok(rendered) => {
            println!("{rendered}");
            Ok(())
        }
        Err((err, active_token)) => {
            let tok = active_token.as_deref().or(token_hint.as_deref());
            Err(err.into_cli_error(tok, pg_hint.as_deref()))
        }
    }
}

fn run_trace_inner(args: TraceArgs) -> Result<String, (TraceError, Option<String>)> {
    match args.action {
        TraceAction::Update(a) => {
            let update_id =
                validate_non_empty_id(&a.update_id, "update-id").map_err(|e| (e, None))?;
            let party = a
                .party
                .as_deref()
                .map(|p| validate_non_empty_id(p, "--party"))
                .transpose()
                .map_err(|e| (e, None))?;
            let ctx = validate_and_resolve_common(&a.common).map_err(|e| (e, None))?;
            let active_token = ctx.token.clone();
            execute_trace_update(&ctx, &update_id, party.as_deref()).map_err(|e| (e, active_token))
        }
        TraceAction::Party(a) => {
            let party_id = validate_non_empty_id(&a.party_id, "party-id").map_err(|e| (e, None))?;
            if a.since_offset < 0 {
                return Err((
                    TraceError::Preflight(format!(
                        "--since-offset must be non-negative, got {}",
                        a.since_offset
                    )),
                    None,
                ));
            }
            let ctx = validate_and_resolve_common(&a.common).map_err(|e| (e, None))?;
            let active_token = ctx.token.clone();
            execute_trace_party(&ctx, &party_id, a.since_offset, a.template.as_deref())
                .map_err(|e| (e, active_token))
        }
        TraceAction::TraceId(a) => {
            let trace_id =
                validate_trace_id(&a.trace_id).map_err(|e| (TraceError::Preflight(e), None))?;
            let party = a
                .party
                .as_deref()
                .map(|p| validate_non_empty_id(p, "--party"))
                .transpose()
                .map_err(|e| (e, None))?;
            let ctx = validate_and_resolve_common(&a.common).map_err(|e| (e, None))?;
            let active_token = ctx.token.clone();
            execute_trace_by_trace_id(&ctx, &trace_id, party.as_deref())
                .map_err(|e| (e, active_token))
        }
    }
}

fn execute_trace_update(
    ctx: &ResolvedTraceContext,
    update_id: &str,
    party: Option<&str>,
) -> Result<String, TraceError> {
    let mut updates_map: BTreeMap<String, ParsedUpdate> = BTreeMap::new();

    if let Some(ref ep) = ctx.json_api {
        let seed_opt = fetch_transaction_tree_by_id(ep, update_id, party, ctx.token.as_deref())?;
        if let Some(seed) = seed_opt {
            let scoped = match party {
                Some(p) => filter_update_for_party(&seed, p),
                None => Some(seed),
            };
            if let Some(u) = scoped {
                updates_map.insert(u.update_id.clone(), u);
            }
        }
        // Best-effort fetch of surrounding updates for multi-hop contract lineage when max_hops > 1.
        if !updates_map.is_empty() && ctx.max_hops > 1 {
            if let Ok(extra) = fetch_updates_range(ep, 0, party, ctx.token.as_deref()) {
                for upd in extra {
                    let scoped = match party {
                        Some(p) => filter_update_for_party(&upd, p),
                        None => Some(upd),
                    };
                    if let Some(u) = scoped {
                        updates_map.entry(u.update_id.clone()).or_insert(u);
                    }
                }
            }
        }
    }

    if let Some(ref pg_url) = ctx.pqs_pg_url {
        let pqs_updates = query_pqs_updates_off_tokio(pg_url, party, 0, None, None)?;
        for upd in pqs_updates {
            updates_map.entry(upd.update_id.clone()).or_insert(upd);
        }
    }

    if !updates_map.contains_key(update_id) {
        return Err(TraceError::NotFoundOrDenied(format!(
            "update '{update_id}' not found or not visible to caller (0 visible events)"
        )));
    }

    let xrays = fetch_xray_optional(ctx.xray.as_ref(), ctx.token.as_deref());
    let updates: Vec<ParsedUpdate> = updates_map.into_values().collect();
    let seed_ids = BTreeSet::from([update_id.to_string()]);
    let report = build_trace_graph(BuildGraphInput {
        query: TraceQuerySummary {
            mode: "update".to_string(),
            target: update_id.to_string(),
            party: party.map(String::from),
            since_offset: None,
            template: None,
        },
        updates: &updates,
        seed_update_ids: &seed_ids,
        template_filter: None,
        max_hops: ctx.max_hops,
        xray_records: &xrays,
    });

    if report.nodes.is_empty() {
        return Err(TraceError::NotFoundOrDenied(format!(
            "update '{update_id}' contains 0 visible events"
        )));
    }

    render_report(&report, ctx.format)
}

fn execute_trace_party(
    ctx: &ResolvedTraceContext,
    party_id: &str,
    since_offset: i64,
    template: Option<&str>,
) -> Result<String, TraceError> {
    let mut updates_map: BTreeMap<String, ParsedUpdate> = BTreeMap::new();

    if let Some(ref ep) = ctx.json_api {
        let fetched = fetch_updates_range(ep, since_offset, Some(party_id), ctx.token.as_deref())?;
        for upd in fetched {
            if let Some(scoped) = filter_update_for_party(&upd, party_id) {
                updates_map.insert(scoped.update_id.clone(), scoped);
            }
        }
    }

    if let Some(ref pg_url) = ctx.pqs_pg_url {
        let pqs_updates =
            query_pqs_updates_off_tokio(pg_url, Some(party_id), since_offset, template, None)?;
        for upd in pqs_updates {
            updates_map.entry(upd.update_id.clone()).or_insert(upd);
        }
    }

    let updates: Vec<ParsedUpdate> = updates_map.into_values().collect();
    let xrays = fetch_xray_optional(ctx.xray.as_ref(), ctx.token.as_deref());
    let report = build_trace_graph(BuildGraphInput {
        query: TraceQuerySummary {
            mode: "party".to_string(),
            target: party_id.to_string(),
            party: Some(party_id.to_string()),
            since_offset: Some(since_offset),
            template: template.map(String::from),
        },
        updates: &updates,
        seed_update_ids: &BTreeSet::new(),
        template_filter: template,
        max_hops: ctx.max_hops,
        xray_records: &xrays,
    });

    if report.nodes.is_empty() {
        return Err(TraceError::NotFoundOrDenied(format!(
            "no visible trace events found for party '{party_id}'"
        )));
    }

    render_report(&report, ctx.format)
}

fn execute_trace_by_trace_id(
    ctx: &ResolvedTraceContext,
    trace_id: &str,
    party: Option<&str>,
) -> Result<String, TraceError> {
    let mut updates_map: BTreeMap<String, ParsedUpdate> = BTreeMap::new();

    if let Some(ref ep) = ctx.json_api {
        let fetched = fetch_updates_range(ep, 0, party, ctx.token.as_deref())?;
        for upd in fetched {
            let scoped = match party {
                Some(p) => filter_update_for_party(&upd, p),
                None => Some(upd),
            };
            if let Some(u) = scoped {
                updates_map.insert(u.update_id.clone(), u);
            }
        }
    }

    if let Some(ref pg_url) = ctx.pqs_pg_url {
        let pqs_updates = query_pqs_updates_off_tokio(pg_url, party, 0, None, Some(trace_id))?;
        for upd in pqs_updates {
            updates_map.entry(upd.update_id.clone()).or_insert(upd);
        }
    }

    let seed_ids: BTreeSet<String> = updates_map
        .values()
        .filter(|u| {
            u.traceparent
                .as_deref()
                .and_then(extract_trace_id_from_traceparent)
                .as_deref()
                == Some(trace_id)
        })
        .map(|u| u.update_id.clone())
        .collect();

    if seed_ids.is_empty() {
        return Err(TraceError::NotFoundOrDenied(format!(
            "no visible updates found matching trace-id '{trace_id}'"
        )));
    }

    let updates: Vec<ParsedUpdate> = updates_map.into_values().collect();
    let xrays = fetch_xray_optional(ctx.xray.as_ref(), ctx.token.as_deref());
    let report = build_trace_graph(BuildGraphInput {
        query: TraceQuerySummary {
            mode: "trace-id".to_string(),
            target: trace_id.to_string(),
            party: party.map(String::from),
            since_offset: None,
            template: None,
        },
        updates: &updates,
        seed_update_ids: &seed_ids,
        template_filter: None,
        max_hops: ctx.max_hops,
        xray_records: &xrays,
    });

    if report.nodes.is_empty() {
        return Err(TraceError::NotFoundOrDenied(format!(
            "no visible trace events found matching trace-id '{trace_id}'"
        )));
    }

    render_report(&report, ctx.format)
}

fn render_report(
    report: &graph::TraceReport,
    format: TraceFormatArg,
) -> Result<String, TraceError> {
    match format {
        TraceFormatArg::Tree => Ok(render_tree(report)),
        TraceFormatArg::Json => render_json(report).map_err(TraceError::Transport),
        TraceFormatArg::Dot => Ok(render_dot(report)),
    }
}

fn fetch_transaction_tree_by_id(
    ep: &EndpointTarget,
    update_id: &str,
    party: Option<&str>,
    token: Option<&str>,
) -> Result<Option<ParsedUpdate>, TraceError> {
    let encoded_id = percent_encode_path_segment(update_id);
    let path = match party {
        Some(p) => format!(
            "/v2/updates/transaction-tree-by-id/{encoded_id}?parties={}",
            percent_encode_path_segment(p)
        ),
        None => format!("/v2/updates/transaction-tree-by-id/{encoded_id}"),
    };
    let (status, resp) = json_http::call_with_token(&ep.host, ep.port, "GET", &path, None, token)
        .map_err(TraceError::Transport)?;
    match status {
        200 => Ok(parse_update_json(&resp)),
        401 | 403 => Err(TraceError::NotFoundOrDenied(format!(
            "access denied (HTTP {status}) for update '{update_id}': not visible to caller"
        ))),
        404 => Ok(None),
        400 => Err(TraceError::NotFoundOrDenied(format!(
            "update '{update_id}' rejected by participant (HTTP 400): {}",
            json_http::error_cause(&resp)
        ))),
        other => Err(TraceError::Transport(format!(
            "GET {}{path} failed (HTTP {other}): {}",
            ep.base_url,
            json_http::error_cause(&resp)
        ))),
    }
}

fn fetch_ledger_end(ep: &EndpointTarget, token: Option<&str>) -> Result<i64, TraceError> {
    let (status, resp) = json_http::call_with_token(
        &ep.host,
        ep.port,
        "GET",
        "/v2/state/ledger-end",
        None,
        token,
    )
    .map_err(TraceError::Transport)?;
    match status {
        200 => resp
            .get("offset")
            .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse::<i64>().ok()))
            .ok_or_else(|| {
                TraceError::Transport(format!(
                    "missing integer 'offset' in GET {}/v2/state/ledger-end response",
                    ep.base_url
                ))
            }),
        401 | 403 => Err(TraceError::NotFoundOrDenied(format!(
            "access denied (HTTP {status}) reading ledger end"
        ))),
        other => Err(TraceError::Transport(format!(
            "GET {}/v2/state/ledger-end failed (HTTP {other}): {}",
            ep.base_url,
            json_http::error_cause(&resp)
        ))),
    }
}

fn build_updates_request_body(
    begin_exclusive: i64,
    end_inclusive: i64,
    party: Option<&str>,
) -> Json {
    let wildcard = json!({
        "cumulative": [{
            "identifierFilter": {
                "WildcardFilter": {
                    "value": { "includeCreatedEventBlob": false }
                }
            }
        }]
    });
    let event_format = match party {
        Some(p) => json!({
            "filtersByParty": { p: wildcard },
            "verbose": false
        }),
        None => json!({
            "filtersForAnyParty": wildcard,
            "verbose": false
        }),
    };
    json!({
        "beginExclusive": begin_exclusive,
        "endInclusive": end_inclusive,
        "updateFormat": {
            "includeTransactions": {
                "eventFormat": event_format,
                "transactionShape": "TRANSACTION_SHAPE_LEDGER_EFFECTS"
            }
        }
    })
}

fn fetch_updates_range(
    ep: &EndpointTarget,
    begin_exclusive: i64,
    party: Option<&str>,
    token: Option<&str>,
) -> Result<Vec<ParsedUpdate>, TraceError> {
    let ledger_end = fetch_ledger_end(ep, token)?;
    if begin_exclusive >= ledger_end {
        return Ok(Vec::new());
    }

    let mut cursor = begin_exclusive;
    let mut page_size = DEFAULT_UPDATES_PAGE_SIZE;
    let mut out = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();

    loop {
        if page_size == 0 {
            return Err(TraceError::Transport(
                "participant refused even 1 update per request (HTTP 413)".to_string(),
            ));
        }
        let body = build_updates_request_body(cursor, ledger_end, party);
        let path = format!("/v2/updates?limit={page_size}");
        let (status, resp) =
            json_http::call_json_with_token(&ep.host, ep.port, "POST", &path, Some(&body), token)
                .map_err(TraceError::Transport)?;

        match status {
            413 => {
                page_size /= 2;
                continue;
            }
            401 | 403 => {
                return Err(TraceError::NotFoundOrDenied(format!(
                    "access denied (HTTP {status}) querying /v2/updates"
                )));
            }
            200 => {}
            other => {
                return Err(TraceError::Transport(format!(
                    "POST {}{path} failed (HTTP {other}): {}",
                    ep.base_url,
                    json_http::error_cause(&resp)
                )));
            }
        }

        let items = resp
            .as_array()
            .or_else(|| resp.get("updates").and_then(Json::as_array))
            .ok_or_else(|| {
                TraceError::Transport("expected JSON array from POST /v2/updates".to_string())
            })?;

        let full_page = items.len() >= page_size;
        let mut advanced = false;
        for item in items {
            if let Some(parsed) = parse_update_json(item) {
                if parsed.offset > cursor {
                    cursor = parsed.offset;
                    advanced = true;
                }
                if seen_ids.insert(parsed.update_id.clone()) {
                    out.push(parsed);
                }
            }
        }

        if !full_page || !advanced || cursor >= ledger_end {
            break;
        }
    }

    Ok(out)
}

/// Optional Zero-Payload X-Ray enrichment (`M-09`): degrades cleanly on 404/disabled/error.
fn fetch_xray_optional(xray: Option<&XRayEndpoint>, token: Option<&str>) -> Vec<XRayJoinSummary> {
    let Some(ep) = xray else {
        return Vec::new();
    };
    let Ok((200, resp)) =
        json_http::call_with_token(&ep.host, ep.port, "GET", &ep.path, None, token)
    else {
        return Vec::new();
    };
    parse_xray_records(&resp)
}

/// Queries PQS PostgreSQL in strict `READ ONLY` mode on a dedicated OS thread (`AGENTS.md` §2.5).
///
/// [CANTON-NOTE: INVARIANT] Synchronous `postgres::Client` never runs on a Tokio worker thread.
/// Only zero-payload metadata columns are selected (`payload`, `choice_argument`, and
/// `exercise_result` are never fetched from the database).
fn query_pqs_updates_off_tokio(
    pg_url: &str,
    party: Option<&str>,
    since_offset: i64,
    template: Option<&str>,
    trace_id_filter: Option<&str>,
) -> Result<Vec<ParsedUpdate>, TraceError> {
    let pg_owned = pg_url.to_string();
    let party_owned = party.map(String::from);
    let template_owned = template.map(String::from);
    let trace_id_owned = trace_id_filter.map(String::from);

    let handle = std::thread::Builder::new()
        .name("trace-pqs-ro".to_string())
        .spawn(move || {
            query_pqs_updates_sync(
                &pg_owned,
                party_owned.as_deref(),
                since_offset,
                template_owned.as_deref(),
                trace_id_owned.as_deref(),
            )
        })
        .map_err(|e| TraceError::Transport(format!("failed to spawn PQS query thread: {e}")))?;

    handle
        .join()
        .map_err(|_| TraceError::Transport("PQS query thread panicked".to_string()))?
}

fn query_pqs_updates_sync(
    pg_url: &str,
    party: Option<&str>,
    since_offset: i64,
    template: Option<&str>,
    trace_id_filter: Option<&str>,
) -> Result<Vec<ParsedUpdate>, TraceError> {
    let masked = redact_single_url(pg_url);
    let target = PgTarget::from_url_or_jdbc(
        pg_url,
        None,
        None,
        Some("SET default_transaction_read_only = on"),
    )
    .map_err(|e| TraceError::Preflight(format!("invalid --pqs-pg-url ({masked}): {e}")))?;

    let mut client = pg_connect(&target).map_err(|e| {
        TraceError::Transport(format!("cannot connect to PQS PostgreSQL ({masked}): {e}"))
    })?;
    client
        .batch_execute("BEGIN TRANSACTION READ ONLY")
        .map_err(|e| {
            TraceError::Transport(format!("failed to begin READ ONLY PQS transaction: {e}"))
        })?;

    let contracts_has_tp = client
        .query_opt(
            "SELECT 1 FROM information_schema.columns \
             WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2",
            &[&"pqs_contracts", &"traceparent"],
        )
        .ok()
        .flatten()
        .is_some();
    let exercises_has_tp = client
        .query_opt(
            "SELECT 1 FROM information_schema.columns \
             WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2",
            &[&"pqs_exercises", &"traceparent"],
        )
        .ok()
        .flatten()
        .is_some();

    let contracts_sql = if contracts_has_tp {
        "SELECT contract_id, template_id, create_offset, record_time, signatories, observers, traceparent \
         FROM pqs_contracts \
         WHERE create_offset > $1 \
         AND ($2::text IS NULL OR $2 = ANY(signatories) OR $2 = ANY(observers)) \
         AND ($3::text IS NULL OR template_id = $3 OR right(template_id, length($3) + 1) = ':' || $3) \
         ORDER BY create_offset ASC, contract_id ASC \
         LIMIT $4"
    } else {
        "SELECT contract_id, template_id, create_offset, record_time, signatories, observers, NULL::text AS traceparent \
         FROM pqs_contracts \
         WHERE create_offset > $1 \
         AND ($2::text IS NULL OR $2 = ANY(signatories) OR $2 = ANY(observers)) \
         AND ($3::text IS NULL OR template_id = $3 OR right(template_id, length($3) + 1) = ':' || $3) \
         ORDER BY create_offset ASC, contract_id ASC \
         LIMIT $4"
    };

    let exercises_sql = if exercises_has_tp {
        "SELECT offset_id, node_id, update_id, contract_id, template_id, choice, acting_parties, consuming, record_time, traceparent \
         FROM pqs_exercises \
         WHERE offset_id > $1 \
         AND ($2::text IS NULL OR template_id = $2 OR right(template_id, length($2) + 1) = ':' || $2) \
         ORDER BY offset_id ASC, node_id ASC \
         LIMIT $3"
    } else {
        "SELECT offset_id, node_id, update_id, contract_id, template_id, choice, acting_parties, consuming, record_time, NULL::text AS traceparent \
         FROM pqs_exercises \
         WHERE offset_id > $1 \
         AND ($2::text IS NULL OR template_id = $2 OR right(template_id, length($2) + 1) = ':' || $2) \
         ORDER BY offset_id ASC, node_id ASC \
         LIMIT $3"
    };

    let contract_rows = client
        .query(
            contracts_sql,
            &[&since_offset, &party, &template, &MAX_PQS_TRACE_ROWS],
        )
        .map_err(|e| {
            let _ = client.batch_execute("ROLLBACK");
            TraceError::Transport(format!("PQS contracts query failed: {e}"))
        })?;

    let exercise_rows = client
        .query(
            exercises_sql,
            &[&since_offset, &template, &MAX_PQS_TRACE_ROWS],
        )
        .map_err(|e| {
            let _ = client.batch_execute("ROLLBACK");
            TraceError::Transport(format!("PQS exercises query failed: {e}"))
        })?;

    let _ = client.batch_execute("ROLLBACK");

    let mut visible_cids: BTreeSet<String> = BTreeSet::new();
    let mut by_update: BTreeMap<String, ParsedUpdate> = BTreeMap::new();

    for row in contract_rows {
        let contract_id: String = row.get(0);
        let template_id: String = row.get(1);
        let create_offset: i64 = row.get(2);
        let record_time: Option<String> = row.get(3);
        let signatories: Vec<String> = row.get(4);
        let observers: Vec<String> = row.get(5);
        let raw_tp: Option<String> = row.get(6);
        let valid_tp = raw_tp
            .as_deref()
            .filter(|tp| extract_trace_id_from_traceparent(tp).is_some())
            .map(String::from);

        if let Some(wanted_tid) = trace_id_filter {
            let matched = valid_tp
                .as_deref()
                .and_then(extract_trace_id_from_traceparent)
                .as_deref()
                == Some(wanted_tid);
            if !matched {
                continue;
            }
        }

        visible_cids.insert(contract_id.clone());
        let update_id = format!("pqs-offset-{create_offset}");
        let mut witnesses: BTreeSet<String> = BTreeSet::new();
        witnesses.extend(signatories.iter().cloned());
        witnesses.extend(observers.iter().cloned());

        let entry = by_update
            .entry(update_id.clone())
            .or_insert_with(|| ParsedUpdate {
                update_id: update_id.clone(),
                offset: create_offset,
                root_hash: None,
                traceparent: valid_tp.clone(),
                root_event_ids: Vec::new(),
                events: Vec::new(),
            });
        let local_id = format!("create-{contract_id}");
        let node_id = entry.events.len() as u64;
        entry.events.push(RawTraceEvent {
            local_id,
            node_id,
            last_descendant_node_id: None,
            update_id,
            offset: create_offset,
            kind: RawEventKind::Create,
            contract_id,
            template_id,
            child_event_ids: Vec::new(),
            witness_parties: witnesses,
            signatories: signatories.into_iter().collect(),
            observers: observers.into_iter().collect(),
            acting_parties: BTreeSet::new(),
            traceparent: valid_tp,
            record_time,
        });
    }

    for row in exercise_rows {
        let offset_id: i64 = row.get(0);
        let node_id_i32: i32 = row.get(1);
        let update_id: String = row.get(2);
        let contract_id: String = row.get(3);
        let template_id: String = row.get(4);
        let choice: String = row.get(5);
        let acting_parties: Vec<String> = row.get(6);
        let consuming: bool = row.get(7);
        let record_time: Option<String> = row.get(8);
        let raw_tp: Option<String> = row.get(9);
        let valid_tp = raw_tp
            .as_deref()
            .filter(|tp| extract_trace_id_from_traceparent(tp).is_some())
            .map(String::from);

        // Enforce party visibility filtering (`AC-CLI-2`).
        if let Some(p) = party {
            let is_actor = acting_parties.iter().any(|a| a == p);
            if !is_actor && !visible_cids.contains(&contract_id) {
                continue;
            }
        }
        if let Some(wanted_tid) = trace_id_filter {
            let matched = valid_tp
                .as_deref()
                .and_then(extract_trace_id_from_traceparent)
                .as_deref()
                == Some(wanted_tid);
            if !matched {
                continue;
            }
        }

        let effective_uid = if update_id.is_empty() {
            format!("pqs-offset-{offset_id}")
        } else {
            update_id
        };
        let mut witnesses: BTreeSet<String> = acting_parties.iter().cloned().collect();
        if let Some(p) = party {
            if visible_cids.contains(&contract_id) {
                witnesses.insert(p.to_string());
            }
        }
        let node_u64 = u64::try_from(node_id_i32).unwrap_or(0);
        let entry = by_update
            .entry(effective_uid.clone())
            .or_insert_with(|| ParsedUpdate {
                update_id: effective_uid.clone(),
                offset: offset_id,
                root_hash: None,
                traceparent: valid_tp.clone(),
                root_event_ids: Vec::new(),
                events: Vec::new(),
            });
        if entry.traceparent.is_none() {
            entry.traceparent = valid_tp.clone();
        }
        entry.events.push(RawTraceEvent {
            local_id: node_u64.to_string(),
            node_id: node_u64,
            last_descendant_node_id: None,
            update_id: effective_uid,
            offset: offset_id,
            kind: RawEventKind::Exercise { choice, consuming },
            contract_id,
            template_id,
            child_event_ids: Vec::new(),
            witness_parties: witnesses,
            signatories: BTreeSet::new(),
            observers: BTreeSet::new(),
            acting_parties: acting_parties.into_iter().collect(),
            traceparent: valid_tp,
            record_time,
        });
    }

    Ok(by_update.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::{redact_single_url, scrub_error_message, validate_non_empty_id};

    #[test]
    fn scrubs_bearer_tokens_and_pg_passwords_including_jdbc_and_at_in_password() {
        let token = "SECRET-BEARER-JWT-991122";
        let jdbc = "jdbc:postgresql://127.0.0.1:5432/canton?user=pqs&password=JdbcSecretPw_999";
        let at_pw = "postgres://canton:p@ssw0rd!@127.0.0.1:5432/canton?password=QueryPw_777";

        assert_eq!(
            redact_single_url(jdbc),
            "jdbc:postgresql://127.0.0.1:5432/canton?user=pqs&password=****"
        );
        assert_eq!(
            redact_single_url(at_pw),
            "postgres://canton:****@127.0.0.1:5432/canton?password=****"
        );

        let err = format!(
            "HTTP 401 with token {token} while querying {jdbc} and {at_pw} password=InlineSecret"
        );
        let scrubbed = scrub_error_message(&err, Some(token), Some(jdbc));
        assert!(!scrubbed.contains(token));
        assert!(!scrubbed.contains("JdbcSecretPw_999"));
        assert!(!scrubbed.contains("p@ssw0rd!"));
        assert!(!scrubbed.contains("QueryPw_777"));
        assert!(!scrubbed.contains("InlineSecret"));
        assert!(scrubbed.contains("****"));
    }

    #[test]
    fn scrubs_token_before_truncation_boundary() {
        let token = "BOUNDARY-SECRET-TOKEN-1234567890";
        let msg = format!("{} {token} {}", "x".repeat(505), "y".repeat(20));
        let scrubbed = scrub_error_message(&msg, Some(token), None);
        assert!(!scrubbed.contains("BOUNDARY-SECRET"));
        assert!(scrubbed.contains("****"));
        assert!(scrubbed.ends_with("..."));
    }

    #[test]
    fn rejects_empty_and_whitespace_ids() {
        assert!(validate_non_empty_id("", "update-id").is_err());
        assert!(validate_non_empty_id("  ", "update-id").is_err());
        assert!(validate_non_empty_id(" tx-1", "update-id").is_err());
        assert!(validate_non_empty_id("tx\n1", "update-id").is_err());
        assert_eq!(
            validate_non_empty_id("tx-1", "update-id").expect("valid"),
            "tx-1"
        );
    }
}
