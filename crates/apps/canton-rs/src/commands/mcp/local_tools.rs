//! Read-only PQS PostgreSQL (`BEGIN TRANSACTION READ ONLY`), offline DAR verification, and
//! side-effect-free `daemon_doctor` MCP tools (`S-ECO-003`).
//!
//! [CANTON-NOTE: INVARIANT] PostgreSQL queries run off Tokio worker threads inside a dedicated
//! OS worker bridged via `tokio::task::spawn_blocking`, setting `default_transaction_read_only = on`
//! and wrapping every `SELECT` in `BEGIN TRANSACTION READ ONLY` (`E-RO`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use canton_participant::pgconn::{connect as pg_connect, PgTarget};
use canton_participant::pqs_index::{PqsContractRow, PqsExerciseRow};
use ledger_json_api::canton_log::LogEncoder;
use serde_json::{json, Value as Json};
use yaml_rust2::{Yaml, YamlLoader};

use crate::commands::dar::diff::diff_loaded_dars;
use crate::commands::dar::inspect::{inspect_loaded_dar, load_dar_verified};
use crate::commands::dpm_vision::{
    audit_dar_privacy, check_dar_like_upload, fuzz_dar_authorization, parse_signer_trust,
    read_and_verify_pack, MAX_FUZZ_SEEDS, MAX_FUZZ_STEPS,
};
use crate::commands::supervisor::cli::UpArgs;
use crate::commands::supervisor::doctor::{
    resolve_doctor_plan, run_doctor, DoctorHost, DoctorPlan,
};
use crate::commands::supervisor::{
    mask_secret_url, DEFAULT_LOG_MAX_BYTES, DEFAULT_LOG_MAX_FILES, DEFAULT_TRACE_RATE_LIMIT,
};

use super::readonly_guard::{McpRootGuard, DEFAULT_BLOCKING_TIMEOUT};
use super::tools::{
    clean_cli_err, limit_arg, opt_bool, opt_str, opt_u64, require_str, size_arg, wrap_envelope,
};
use super::{run_detached_blocking, McpServer, HARD_MAX_ITEMS};

const MAX_DOCTOR_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_DOCTOR_HOCON_BYTES: usize = 1024 * 1024;
const MAX_HOCON_INCLUDE_DEPTH: usize = 16;

/// Runs a synchronous PostgreSQL read-only PQS query via `tokio::task::spawn_blocking` (bridging
/// onto a fresh OS thread so `postgres::Client`'s internal runtime never nests inside Tokio).
async fn run_pg_readonly_blocking<T, F>(label: &'static str, work: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    let handle = tokio::task::spawn_blocking(move || {
        std::thread::Builder::new()
            .name(format!("mcp-pg-{label}"))
            .spawn(work)
            .map_err(|e| format!("failed to spawn PG worker for {label}: {e}"))?
            .join()
            .map_err(|_| format!("PG worker thread panicked for {label}"))?
    });
    match tokio::time::timeout(DEFAULT_BLOCKING_TIMEOUT, handle).await {
        Ok(Ok(res)) => res,
        Ok(Err(join_err)) => Err(format!("PG blocking task failed for {label}: {join_err}")),
        Err(_) => Err(format!(
            "PG read-only query {label} timed out after {}s",
            DEFAULT_BLOCKING_TIMEOUT.as_secs()
        )),
    }
}

/// Executes a read-only SQL query against `pqs_contracts` inside `BEGIN TRANSACTION READ ONLY`.
pub(crate) fn query_pqs_active_readonly_sync(
    pg_url: &str,
    template: Option<&str>,
    parties: Option<&[String]>,
    filter_json: Option<&Json>,
    limit: usize,
) -> Result<Vec<PqsContractRow>, String> {
    let masked = mask_secret_url(pg_url);
    let target = PgTarget::from_url_or_jdbc(
        pg_url,
        None,
        None,
        Some("SET default_transaction_read_only = on"),
    )
    .map_err(|e| format!("invalid PQS PostgreSQL URL ({masked}): {e}"))?;
    let mut client = pg_connect(&target)
        .map_err(|e| format!("cannot connect to PQS PostgreSQL ({masked}): {e}"))?;
    client
        .batch_execute("BEGIN TRANSACTION READ ONLY")
        .map_err(|e| format!("failed to begin READ ONLY transaction: {e}"))?;

    let filter_str = filter_json.map(Json::to_string);
    let limit_i64 = i64::try_from(limit.clamp(1, HARD_MAX_ITEMS)).unwrap_or(HARD_MAX_ITEMS as i64);
    let query_res = client.query(
        "SELECT contract_id, template_id, package_id, module_name, entity_name, \
         create_offset, record_time, payload::text, contract_key::text, \
         signatories, observers, archive_offset, archive_record_time \
         FROM pqs_contracts \
         WHERE archive_offset IS NULL AND unassign_offset IS NULL \
         AND ($1::text IS NULL OR template_id = $1 OR right(template_id, length($1) + 1) = ':' || $1) \
         AND ($2::text[] IS NULL OR signatories && $2::text[] OR observers && $2::text[]) \
         AND ($3::text IS NULL OR payload @> ($3::text)::jsonb) \
         ORDER BY create_offset ASC, contract_id ASC \
         LIMIT $4",
        &[&template, &parties, &filter_str, &limit_i64],
    );
    let _ = client.batch_execute("ROLLBACK");

    let rows = query_res.map_err(|e| format!("PQS read-only active query failed: {e}"))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let payload_txt: String = r.get(7);
        let key_txt: Option<String> = r.get(8);
        out.push(PqsContractRow {
            contract_id: r.get(0),
            template_id: r.get(1),
            package_id: r.get(2),
            module_name: r.get(3),
            entity_name: r.get(4),
            create_offset: r.get(5),
            record_time: r.get(6),
            payload: serde_json::from_str(&payload_txt).map_err(|e| e.to_string())?,
            contract_key: key_txt
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|e| e.to_string())?,
            signatories: r.get(9),
            observers: r.get(10),
            archive_offset: r.get(11),
            archive_record_time: r.get(12),
        });
    }
    Ok(out)
}

/// Executes a read-only SQL query against `pqs_exercises` inside `BEGIN TRANSACTION READ ONLY`.
///
/// [CANTON-NOTE: DEFENSIVE] RT-014: when `parties` is `Some`, filters rows via `acting_parties`
/// or the exercised contract's `signatories`/`observers` so scoped MCP servers never expose
/// cross-party exercise arguments or results.
pub(crate) fn query_pqs_exercises_readonly_sync(
    pg_url: &str,
    template: Option<&str>,
    choice: Option<&str>,
    parties: Option<&[String]>,
    limit: usize,
) -> Result<Vec<PqsExerciseRow>, String> {
    let masked = mask_secret_url(pg_url);
    let target = PgTarget::from_url_or_jdbc(
        pg_url,
        None,
        None,
        Some("SET default_transaction_read_only = on"),
    )
    .map_err(|e| format!("invalid PQS PostgreSQL URL ({masked}): {e}"))?;
    let mut client = pg_connect(&target)
        .map_err(|e| format!("cannot connect to PQS PostgreSQL ({masked}): {e}"))?;
    client
        .batch_execute("BEGIN TRANSACTION READ ONLY")
        .map_err(|e| format!("failed to begin READ ONLY transaction: {e}"))?;

    let limit_i64 = i64::try_from(limit.clamp(1, HARD_MAX_ITEMS)).unwrap_or(HARD_MAX_ITEMS as i64);
    let query_res = client.query(
        "SELECT e.offset_id, e.node_id, e.update_id, e.contract_id, e.template_id, e.interface_id, \
         e.choice, e.choice_argument::text, e.exercise_result::text, e.acting_parties, e.consuming, e.record_time \
         FROM pqs_exercises e \
         LEFT JOIN pqs_contracts c ON c.contract_id = e.contract_id \
         WHERE ($1::text IS NULL OR e.template_id = $1 OR right(e.template_id, length($1) + 1) = ':' || $1) \
         AND ($2::text IS NULL OR e.choice = $2) \
         AND ($3::text[] IS NULL OR e.acting_parties && $3::text[] \
              OR (c.contract_id IS NOT NULL AND (c.signatories && $3::text[] OR c.observers && $3::text[]))) \
         ORDER BY e.offset_id ASC, e.node_id ASC \
         LIMIT $4",
        &[&template, &choice, &parties, &limit_i64],
    );
    let _ = client.batch_execute("ROLLBACK");

    let rows = query_res.map_err(|e| format!("PQS read-only exercises query failed: {e}"))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let arg_txt: String = r.get(7);
        let res_txt: Option<String> = r.get(8);
        out.push(PqsExerciseRow {
            offset_id: r.get(0),
            node_id: r.get(1),
            update_id: r.get(2),
            contract_id: r.get(3),
            template_id: r.get(4),
            interface_id: r.get(5),
            choice: r.get(6),
            choice_argument: serde_json::from_str(&arg_txt).map_err(|e| e.to_string())?,
            exercise_result: res_txt
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|e| e.to_string())?,
            acting_parties: r.get(9),
            consuming: r.get(10),
            record_time: r.get(11),
        });
    }
    Ok(out)
}

pub(super) async fn tool_pqs_query_active(
    server: &McpServer,
    args: Option<&Json>,
) -> Result<Json, String> {
    let template = opt_str(args, "template")?.map(String::from);
    let party = opt_str(args, "party")?.map(String::from);
    // [CANTON-NOTE: DEFENSIVE] RT-014: enforce party scoping before querying PQS PostgreSQL.
    let scoped_parties = server.resolve_scoped_parties(party.as_deref())?;
    let pg_url = server
        .pqs_pg_url()
        .ok_or_else(|| {
            "PQS PostgreSQL URL is not configured (pass --pqs-pg-url or set CANTON_RS_PQS_PG_URL)"
                .to_string()
        })?
        .to_string();
    let filter_val: Option<Json> = match args.and_then(|a| a.get("filter_json")) {
        None | Some(Json::Null) => None,
        Some(Json::String(s)) => {
            let parsed: Json = serde_json::from_str(s)
                .map_err(|e| format!("invalid 'filter_json' JSON string: {e}"))?;
            if !parsed.is_object() {
                return Err("'filter_json' must be a JSON object".to_string());
            }
            Some(parsed)
        }
        Some(v) if v.is_object() => Some(v.clone()),
        Some(_) => {
            return Err("'filter_json' must be a JSON object or JSON object string".to_string())
        }
    };
    let filter_display = filter_val.as_ref().map(Json::to_string);
    let limit = limit_arg(args, server.max_items())?;

    let t_clone = template.clone();
    let p_clone = scoped_parties.clone();
    let f_clone = filter_val.clone();
    let rows = run_pg_readonly_blocking("pqs-active", move || {
        query_pqs_active_readonly_sync(
            &pg_url,
            t_clone.as_deref(),
            p_clone.as_deref(),
            f_clone.as_ref(),
            limit,
        )
    })
    .await?;

    let mut data = BTreeMap::new();
    data.insert(
        "contracts",
        serde_json::to_value(&rows).map_err(|e| e.to_string())?,
    );
    data.insert("count", json!(rows.len()));
    data.insert("limit", json!(limit));
    data.insert("readOnlyTransaction", json!(true));
    let snippet_party = party.as_deref().or_else(|| {
        scoped_parties
            .as_deref()
            .and_then(|ps| ps.first().map(String::as_str))
    });
    let snippets = server.snippets_for(None).for_pqs_active(
        template.as_deref(),
        snippet_party,
        filter_display.as_deref(),
    );
    wrap_envelope(
        "pqs_query_active",
        serde_json::to_value(data).map_err(|e| e.to_string())?,
        snippets,
    )
}

pub(super) async fn tool_pqs_query_exercises(
    server: &McpServer,
    args: Option<&Json>,
) -> Result<Json, String> {
    let template = opt_str(args, "template")?.map(String::from);
    let choice = opt_str(args, "choice")?.map(String::from);
    let party = opt_str(args, "party")?.map(String::from);
    // [CANTON-NOTE: DEFENSIVE] RT-014: enforce party scoping before querying PQS PostgreSQL.
    let scoped_parties = server.resolve_scoped_parties(party.as_deref())?;
    let pg_url = server
        .pqs_pg_url()
        .ok_or_else(|| {
            "PQS PostgreSQL URL is not configured (pass --pqs-pg-url or set CANTON_RS_PQS_PG_URL)"
                .to_string()
        })?
        .to_string();
    let limit = limit_arg(args, server.max_items())?;

    let t_clone = template.clone();
    let c_clone = choice.clone();
    let p_clone = scoped_parties;
    let rows = run_pg_readonly_blocking("pqs-exercises", move || {
        query_pqs_exercises_readonly_sync(
            &pg_url,
            t_clone.as_deref(),
            c_clone.as_deref(),
            p_clone.as_deref(),
            limit,
        )
    })
    .await?;

    let mut data = BTreeMap::new();
    data.insert("count", json!(rows.len()));
    data.insert(
        "exercises",
        serde_json::to_value(&rows).map_err(|e| e.to_string())?,
    );
    data.insert("limit", json!(limit));
    data.insert("readOnlyTransaction", json!(true));
    let snippets = server
        .snippets_for(None)
        .for_pqs_exercises(template.as_deref(), choice.as_deref());
    wrap_envelope(
        "pqs_query_exercises",
        serde_json::to_value(data).map_err(|e| e.to_string())?,
        snippets,
    )
}

fn display_relative_to_root(root: &Path, path: &Path) -> String {
    path.strip_prefix(root).map_or_else(
        |_| path.display().to_string(),
        |rel| rel.display().to_string(),
    )
}

pub(super) async fn tool_dar_inspect(
    server: &McpServer,
    args: Option<&Json>,
) -> Result<Json, String> {
    let raw = opt_str(args, "dar_path")?;
    let path = server.root_guard().resolve_dar_path(raw)?;
    let display = display_relative_to_root(server.root_guard().root(), &path);
    let path_for_task = path.clone();

    let data = run_detached_blocking("dar-inspect", DEFAULT_BLOCKING_TIMEOUT, move || {
        let loaded = load_dar_verified(&path_for_task).map_err(clean_cli_err)?;
        let inspection = inspect_loaded_dar(&loaded)?;
        let upload_check = match check_dar_like_upload(&path_for_task) {
            Ok(()) => "accepted".to_string(),
            Err(e) => format!("refused: {e}"),
        };
        let mut map = BTreeMap::new();
        map.insert(
            "inspection",
            serde_json::to_value(&inspection).map_err(|e| e.to_string())?,
        );
        map.insert("mainPackageId", json!(inspection.main_package_id));
        map.insert("uploadCheck", json!(upload_check));
        serde_json::to_value(map).map_err(|e| e.to_string())
    })
    .await?;

    let snippets = server.snippets_for(None).for_dar_inspect(&display);
    wrap_envelope("dar_inspect", data, snippets)
}

pub(super) async fn tool_dar_diff_and_upgrade_check(
    server: &McpServer,
    args: Option<&Json>,
) -> Result<Json, String> {
    let old_raw = require_str(args, "old_dar_path")?;
    let new_raw = require_str(args, "new_dar_path")?;
    let old_path = server.root_guard().resolve_client_path(old_raw)?;
    let new_path = server.root_guard().resolve_client_path(new_raw)?;
    let old_display = display_relative_to_root(server.root_guard().root(), &old_path);
    let new_display = display_relative_to_root(server.root_guard().root(), &new_path);

    let data = run_detached_blocking("dar-diff", DEFAULT_BLOCKING_TIMEOUT, move || {
        let loaded_a = load_dar_verified(&old_path).map_err(clean_cli_err)?;
        let loaded_b = load_dar_verified(&new_path).map_err(clean_cli_err)?;
        let report = diff_loaded_dars(&loaded_a, &loaded_b)?;
        serde_json::to_value(report).map_err(|e| e.to_string())
    })
    .await?;

    let snippets = server
        .snippets_for(None)
        .for_dar_diff(&old_display, &new_display);
    wrap_envelope("dar_diff_and_upgrade_check", data, snippets)
}

pub(super) async fn tool_dar_privacy_and_auth_audit(
    server: &McpServer,
    args: Option<&Json>,
) -> Result<Json, String> {
    let mode = opt_str(args, "mode")?.unwrap_or("privacy").to_string();
    match mode.as_str() {
        "privacy" => {
            let raw = opt_str(args, "dar_path")?;
            let path = server.root_guard().resolve_dar_path(raw)?;
            let display = display_relative_to_root(server.root_guard().root(), &path);
            let data = run_detached_blocking("dar-privacy", DEFAULT_BLOCKING_TIMEOUT, move || {
                let rep = audit_dar_privacy(&path)?;
                serde_json::to_value(rep).map_err(|e| e.to_string())
            })
            .await?;
            let snippets = server
                .snippets_for(None)
                .for_dar_audit("privacy", &display, None, None);
            wrap_envelope("dar_privacy_and_auth_audit", data, snippets)
        }
        "fuzz" => {
            let raw = opt_str(args, "dar_path")?;
            let path = server.root_guard().resolve_dar_path(raw)?;
            let display = display_relative_to_root(server.root_guard().root(), &path);
            let seeds = size_arg(args, "seeds", 2)?;
            let steps = size_arg(args, "steps", 6)?;
            if seeds > MAX_FUZZ_SEEDS || steps > MAX_FUZZ_STEPS {
                return Err(format!(
                    "fuzz size {seeds} seeds x {steps} steps exceeds limit ({MAX_FUZZ_SEEDS} x {MAX_FUZZ_STEPS})"
                ));
            }
            let data = run_detached_blocking("dar-fuzz", Duration::from_secs(30), move || {
                let rep = fuzz_dar_authorization(&path, 0xCA47_0425_2026_0001, seeds, steps)?;
                serde_json::to_value(rep).map_err(|e| e.to_string())
            })
            .await?;
            let snippets =
                server
                    .snippets_for(None)
                    .for_dar_audit("fuzz", &display, Some(seeds), Some(steps));
            wrap_envelope("dar_privacy_and_auth_audit", data, snippets)
        }
        "capsule" | "verify_audit_capsule" => {
            let raw = require_str(args, "pack_path")?;
            let pack_path = server.root_guard().resolve_client_path(raw)?;
            let display = display_relative_to_root(server.root_guard().root(), &pack_path);
            let expected = opt_str(args, "expected_signer_key_hex")?.map(String::from);
            let data = run_detached_blocking("dar-capsule", DEFAULT_BLOCKING_TIMEOUT, move || {
                let trust = parse_signer_trust(expected.as_deref())?;
                let verified = read_and_verify_pack(&pack_path, trust)?;
                serde_json::to_value(verified).map_err(|e| e.to_string())
            })
            .await?;
            let snippets = server
                .snippets_for(None)
                .for_dar_audit("capsule", &display, None, None);
            wrap_envelope("dar_privacy_and_auth_audit", data, snippets)
        }
        "all" | "privacy_and_fuzz" => {
            let raw = opt_str(args, "dar_path")?;
            let path = server.root_guard().resolve_dar_path(raw)?;
            let display = display_relative_to_root(server.root_guard().root(), &path);
            let seeds = size_arg(args, "seeds", 2)?;
            let steps = size_arg(args, "steps", 6)?;
            if seeds > MAX_FUZZ_SEEDS || steps > MAX_FUZZ_STEPS {
                return Err(format!(
                    "fuzz size {seeds} seeds x {steps} steps exceeds limit ({MAX_FUZZ_SEEDS} x {MAX_FUZZ_STEPS})"
                ));
            }
            let data = run_detached_blocking("dar-audit-all", Duration::from_secs(30), move || {
                let privacy = audit_dar_privacy(&path)?;
                let fuzz = fuzz_dar_authorization(&path, 0xCA47_0425_2026_0001, seeds, steps)?;
                let mut map = BTreeMap::new();
                map.insert(
                    "fuzz",
                    serde_json::to_value(fuzz).map_err(|e| e.to_string())?,
                );
                map.insert(
                    "privacy",
                    serde_json::to_value(privacy).map_err(|e| e.to_string())?,
                );
                serde_json::to_value(map).map_err(|e| e.to_string())
            })
            .await?;
            let snippets = server.snippets_for(None).for_dar_audit(
                "privacy",
                &display,
                Some(seeds),
                Some(steps),
            );
            wrap_envelope("dar_privacy_and_auth_audit", data, snippets)
        }
        other => Err(format!(
            "invalid audit mode '{other}': expected one of 'privacy', 'fuzz', 'capsule', or 'all'"
        )),
    }
}

fn minimal_up_args(
    manifest: PathBuf,
    state_dir: Option<PathBuf>,
    state_in_files: bool,
    port_offset: u16,
    pg_url: Option<String>,
) -> UpArgs {
    UpArgs {
        file: Some(manifest),
        config: None,
        bootstrap: None,
        detach: false,
        name: None,
        state_dir,
        official_pg_addr: None,
        conf_auth_cert: None,
        dar: None,
        state_in_files,
        port_offset: (port_offset != 0).then_some(port_offset),
        same_identity: false,
        official_write: false,
        strict_config: false,
        log_encoder: LogEncoder::Text,
        log_level: None,
        log_diagnostics: None,
        suppress_idle_polls: None,
        no_restart: false,
        metrics_port: None,
        metrics_bind: "127.0.0.1".to_string(),
        observability: false,
        dev_auth: false,
        bind: "127.0.0.1".to_string(),
        log_max_bytes: DEFAULT_LOG_MAX_BYTES,
        log_max_files: DEFAULT_LOG_MAX_FILES,
        xray: false,
        trace_rate_limit: DEFAULT_TRACE_RATE_LIMIT,
        shadow_verify: false,
        shadow_jvm_url: None,
        profile: Vec::new(),
        group: Vec::new(),
        token_env: None,
        token_file: None,
        pg_url,
        worker: false,
    }
}

/// Reads a bounded UTF-8 file without allocating unbounded memory (`RT-012`).
fn read_bounded_utf8(path: &Path, max_bytes: usize, label: &str) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|_| format!("cannot read {label}"))?;
    if meta.len() > max_bytes as u64 {
        return Err(format!("{label} exceeds {max_bytes} byte limit"));
    }
    std::fs::read_to_string(path).map_err(|_| format!("cannot read {label}"))
}

fn yaml_opt_str<'a>(doc: &'a Yaml, key: &str) -> Option<&'a str> {
    doc[key].as_str().map(str::trim).filter(|s| !s.is_empty())
}

fn yaml_str_list<'a>(doc: &'a Yaml, key: &str) -> Vec<&'a str> {
    let val = &doc[key];
    if let Some(arr) = val.as_vec() {
        return arr
            .iter()
            .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
            .collect();
    }
    if let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        return vec![s];
    }
    Vec::new()
}

/// Scans a HOCON file for unquoted `include` directives, rejecting `url(...)`/`classpath(...)`,
/// `${...}` environment substitutions, and any included path escaping `guard.root()` (`RT-012`).
fn validate_hocon_under_root(
    guard: &McpRootGuard,
    path: &Path,
    visited: &mut BTreeSet<PathBuf>,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_HOCON_INCLUDE_DEPTH {
        return Err(format!(
            "HOCON include nesting exceeds limit ({MAX_HOCON_INCLUDE_DEPTH})"
        ));
    }
    let canon = path
        .canonicalize()
        .map_err(|_| guard.manifest_path_refused())?;
    if !canon.starts_with(guard.root()) || !canon.is_file() {
        return Err(guard.manifest_path_refused());
    }
    if !visited.insert(canon.clone()) {
        return Ok(());
    }

    let text = read_bounded_utf8(&canon, MAX_DOCTOR_HOCON_BYTES, "HOCON config")?;
    if text.contains("${") {
        return Err(
            "MCP daemon_doctor refuses HOCON variable interpolation (${...}) to prevent process environment leakage"
                .to_string(),
        );
    }

    let cur_dir = canon.parent().unwrap_or_else(|| guard.root());
    for inc_target in extract_hocon_include_paths(&text)? {
        let resolved_inc = guard.resolve_manifest_path(cur_dir, &inc_target, true)?;
        validate_hocon_under_root(guard, &resolved_inc, visited, depth + 1)?;
    }
    Ok(())
}

/// Extracts all file paths referenced by unquoted HOCON `include` directives while skipping
/// `#`/`//` comments and quoted string literals (`RT-012`).
fn extract_hocon_include_paths(text: &str) -> Result<Vec<String>, String> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();

    while i < bytes.len() {
        match bytes[i] {
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                i = skip_hocon_quoted(bytes, i);
            }
            b'i' if bytes[i..].starts_with(b"include") => {
                let prev_is_ident = i > 0
                    && matches!(
                        bytes[i - 1],
                        b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-' | b'.'
                    );
                let next_ok = matches!(bytes.get(i + 7).copied(), Some(b' ' | b'\t' | b'"' | b'('));
                if !prev_is_ident && next_ok {
                    i += 7;
                    let (inc_path, next_pos) = parse_hocon_include_arg(bytes, i)?;
                    out.push(inc_path);
                    i = next_pos;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }

    Ok(out)
}

fn skip_hocon_quoted(bytes: &[u8], start: usize) -> usize {
    if bytes[start..].starts_with(b"\"\"\"") {
        let mut i = start + 3;
        while i + 2 < bytes.len() {
            if &bytes[i..i + 3] == b"\"\"\"" {
                return i + 3;
            }
            i += 1;
        }
        return bytes.len();
    }
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn parse_hocon_include_arg(bytes: &[u8], mut i: usize) -> Result<(String, usize), String> {
    let skip_ws = |pos: &mut usize| {
        while matches!(bytes.get(*pos).copied(), Some(b' ' | b'\t')) {
            *pos += 1;
        }
    };
    skip_ws(&mut i);

    let mut close_parens = 0usize;
    if bytes[i..].starts_with(b"required")
        && matches!(bytes.get(i + 8).copied(), Some(b' ' | b'\t' | b'('))
    {
        i += 8;
        skip_ws(&mut i);
        if bytes.get(i) != Some(&b'(') {
            return Err("malformed HOCON include required(...) directive".to_string());
        }
        i += 1;
        close_parens += 1;
        skip_ws(&mut i);
    }

    for forbidden in [b"url".as_slice(), b"classpath".as_slice()] {
        if bytes[i..].starts_with(forbidden)
            && matches!(
                bytes.get(i + forbidden.len()).copied(),
                Some(b' ' | b'\t' | b'(')
            )
        {
            return Err(
                "MCP daemon_doctor refuses HOCON url()/classpath() include directives".to_string(),
            );
        }
    }

    if bytes[i..].starts_with(b"file")
        && matches!(bytes.get(i + 4).copied(), Some(b' ' | b'\t' | b'('))
    {
        i += 4;
        skip_ws(&mut i);
        if bytes.get(i) != Some(&b'(') {
            return Err("malformed HOCON include file(...) directive".to_string());
        }
        i += 1;
        close_parens += 1;
        skip_ws(&mut i);
    }

    if bytes.get(i) != Some(&b'"') {
        return Err("MCP daemon_doctor requires quoted file paths in HOCON include".to_string());
    }
    i += 1;
    let mut path_buf = Vec::new();
    let mut closed = false;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            path_buf.push(bytes[i + 1]);
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            i += 1;
            closed = true;
            break;
        }
        path_buf.push(bytes[i]);
        i += 1;
    }
    if !closed {
        return Err("unterminated quoted path in HOCON include".to_string());
    }

    for _ in 0..close_parens {
        skip_ws(&mut i);
        if bytes.get(i) != Some(&b')') {
            return Err("unclosed parenthesis in HOCON include directive".to_string());
        }
        i += 1;
    }

    let path_str = String::from_utf8(path_buf)
        .map_err(|_| "HOCON include path must be valid UTF-8".to_string())?;
    Ok((path_str, i))
}

/// Validates a `canton-daemon.yaml` manifest BEFORE invoking `resolve_doctor_plan` (`RT-012`):
/// 1. Refuses `${...}` interpolation so `expand_env_vars` cannot read process environment secrets.
/// 2. Confines every manifest path (`state_dir`, `canton_conf` + recursive HOCON `include`,
///    `bootstrap`, `dar`, `auth_cert`, `token_file`, `services.*.{dars,dar_dir,history,auth_cert,token_file}`)
///    strictly inside `guard.root()` with identical existence-hiding errors.
pub(crate) fn validate_mcp_doctor_manifest(
    guard: &McpRootGuard,
    manifest_path: &Path,
) -> Result<(), String> {
    let raw = read_bounded_utf8(manifest_path, MAX_DOCTOR_MANIFEST_BYTES, "manifest")?;
    if raw.contains("${") {
        return Err(
            "MCP daemon_doctor refuses manifest variable interpolation (${...}) to prevent process environment leakage"
                .to_string(),
        );
    }
    let docs = YamlLoader::load_from_str(&raw)
        .map_err(|e| format!("invalid YAML syntax in manifest: {e}"))?;
    let doc = docs
        .first()
        .ok_or_else(|| "manifest YAML document is empty".to_string())?;
    if !matches!(doc, Yaml::Hash(_)) {
        return Err("manifest root must be a YAML mapping".to_string());
    }

    let base_dir = manifest_path.parent().unwrap_or_else(|| guard.root());

    if let Some(state_dir) = yaml_opt_str(doc, "state_dir") {
        let _ = guard.resolve_manifest_path(base_dir, state_dir, false)?;
    }
    if let Some(conf_raw) = yaml_opt_str(doc, "canton_conf") {
        let conf_path = guard.resolve_manifest_path(base_dir, conf_raw, true)?;
        let mut visited = BTreeSet::new();
        validate_hocon_under_root(guard, &conf_path, &mut visited, 0)?;
    }
    if let Some(boot_raw) = yaml_opt_str(doc, "bootstrap") {
        let _ = guard.resolve_manifest_path(base_dir, boot_raw, true)?;
    }
    for key in ["dar", "auth_cert", "token_file"] {
        if let Some(p) = yaml_opt_str(doc, key) {
            let _ = guard.resolve_manifest_path(base_dir, p, false)?;
        }
    }
    if let Some(tok_file) = yaml_opt_str(&doc["token"], "file") {
        let _ = guard.resolve_manifest_path(base_dir, tok_file, false)?;
    }

    if let Some(services) = doc["services"].as_hash() {
        for (_k, svc) in services {
            for dar in yaml_str_list(svc, "dars") {
                let _ = guard.resolve_manifest_path(base_dir, dar, false)?;
            }
            for key in ["dar_dir", "history", "auth_cert", "token_file"] {
                if let Some(p) = yaml_opt_str(svc, key) {
                    let _ = guard.resolve_manifest_path(base_dir, p, false)?;
                }
            }
            if let Some(tok_file) = yaml_opt_str(&svc["token"], "file") {
                let _ = guard.resolve_manifest_path(base_dir, tok_file, false)?;
            }
        }
    }

    Ok(())
}

fn sanitize_root_in_text(text: &str, root: &Path) -> String {
    let root_str = root.display().to_string();
    if root_str.is_empty() || root_str == "/" {
        return text.to_string();
    }
    let with_sep = format!("{root_str}/");
    text.replace(&with_sep, "./").replace(&root_str, ".")
}

pub(super) async fn tool_daemon_doctor(
    server: &McpServer,
    args: Option<&Json>,
) -> Result<Json, String> {
    let manifest_raw = opt_str(args, "manifest_path")?;
    let state_in_files = opt_bool(args, "state_in_files", false)?;
    let port_offset_u64 = opt_u64(args, "port_offset")?.unwrap_or(0);
    let port_offset = u16::try_from(port_offset_u64)
        .map_err(|_| "'port_offset' must fit in 0..=65535".to_string())?;

    let resolved_manifest = match manifest_raw {
        Some(raw) => Some(server.root_guard().resolve_client_path(raw)?),
        None => {
            let candidate = server.root_guard().root().join("canton-daemon.yaml");
            candidate.is_file().then_some(candidate)
        }
    };
    let manifest_display = resolved_manifest
        .as_deref()
        .map(|p| display_relative_to_root(server.root_guard().root(), p));

    let target_state_dir = server.resolved_state_dir_for_doctor()?;
    let has_cli_state_dir = target_state_dir.is_some();
    let fallback_dir = target_state_dir
        .clone()
        .unwrap_or_else(|| server.root_guard().root().to_path_buf());
    let pg_url = server.pqs_pg_url().map(String::from);
    let root_guard = server.root_guard().clone();

    let report = run_detached_blocking("daemon-doctor", DEFAULT_BLOCKING_TIMEOUT, move || {
        let mut plan = if let Some(manifest) = resolved_manifest {
            // [CANTON-NOTE: DEFENSIVE] RT-012: block `${VAR}` env expansion and confine all
            // manifest-referenced paths + HOCON includes strictly inside `--root` BEFORE
            // `resolve_doctor_plan` parses the manifest or reads any referenced file.
            validate_mcp_doctor_manifest(&root_guard, &manifest)?;

            let up = minimal_up_args(
                manifest,
                target_state_dir,
                state_in_files,
                port_offset,
                pg_url.clone(),
            );
            let mut resolved_plan =
                resolve_doctor_plan(&up, pg_url.as_deref()).map_err(clean_cli_err)?;

            // Belt-and-suspenders post-plan confinement checks on all resolved paths.
            if !has_cli_state_dir {
                let s = resolved_plan.state_dir.to_string_lossy();
                let _ = root_guard.resolve_manifest_path(root_guard.root(), &s, false)?;
            }
            for dar_file in &resolved_plan.dar_files {
                let s = dar_file.to_string_lossy();
                let _ = root_guard.resolve_manifest_path(root_guard.root(), &s, false)?;
            }
            for dar_dir in &resolved_plan.dar_dirs {
                let s = dar_dir.to_string_lossy();
                let _ = root_guard.resolve_manifest_path(root_guard.root(), &s, false)?;
            }

            // [CANTON-NOTE: DEFENSIVE] RT-012: never probe manifest-supplied `storage.url`
            // endpoints in MCP doctor mode (prevents TCP/PostgreSQL SSRF). Only an operator-
            // configured `--pqs-pg-url` may be probed.
            resolved_plan.pg_urls = pg_url.into_iter().collect();
            resolved_plan
        } else {
            DoctorPlan {
                state_dir: fallback_dir,
                state_dir_is_default: false,
                ports: Vec::new(),
                pg_urls: pg_url.into_iter().collect(),
                dar_files: Vec::new(),
                dar_dirs: Vec::new(),
                metrics_port: None,
            }
        };
        // Never allow duplicate or empty PG URLs into D8.
        plan.pg_urls.retain(|u| !u.trim().is_empty());

        let mut rep = run_doctor(&plan, &DoctorHost::live());
        for chk in &mut rep.checks {
            chk.message = sanitize_root_in_text(&chk.message, root_guard.root());
            if let Some(fix) = chk.fix.as_mut() {
                *fix = sanitize_root_in_text(fix, root_guard.root());
            }
        }
        serde_json::to_value(rep).map_err(|e| e.to_string())
    })
    .await?;

    let resolved_client = server
        .resolve_ledger_target(None)
        .await
        .ok()
        .map(|(c, _)| c);
    let snippets = server
        .snippets_for(resolved_client.as_ref())
        .for_daemon_doctor(manifest_display.as_deref());
    wrap_envelope("daemon_doctor", report, snippets)
}
