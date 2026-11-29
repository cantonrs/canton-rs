//! Ephemeral snapshot-fork simulation orchestration (`canton-rs simulate --from-snapshot S`,
//! `S-SIM-009`, `F-01`..`F-04`, `F-A1`..`F-A4`).
//!
//! [CANTON-NOTE: INVARIANT]
//! - Never modifies the snapshot file `S` (`h(S)` invariant) or the original running instance
//!   (`obs(I)` invariant, `F-A1`).
//! - Restores silently (zero stdout pollution so `--format json` stays strictly valid JSON) into
//!   a unique `0700` temp workspace with an auto-allocated non-hub `port_offset`, disabled metrics
//!   (`--metrics-port 0`), disabled shared observability, and `--no-restart`.
//! - Always tears down all ephemeral processes, listening ports, optional PG schema, and temp dirs
//!   on normal exit, simulation rejection (`exit 3`), step/restore failure, and `SIGINT`/`SIGTERM`.

pub mod guard;
pub mod steps;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

use canton_participant::pgconn::PgTarget;
use serde_json::Value as Json;

use crate::commands::exit_code::{
    decode_exit, exit_with_message, silent_exit, EXIT_INTERNAL, EXIT_MISMATCH, EXIT_OK,
    EXIT_PREFLIGHT,
};
use crate::commands::json_http;
use crate::commands::simulate::{
    attach_visibility_matrix_with_endpoint, determine_exit_code_with_options, ensure_exit_code,
    inject_trace_option, load_commands_payload, render_report_json, render_report_text,
    SimulateArgs, SimulateFormatArg, SimulationReport,
};
use crate::commands::simulate_diag::inject_diagnose_options;
use crate::commands::simulate_record::rerun::fetch_supplementary_metadata;
use crate::commands::simulate_record::{record_snapshot_simulation_run, RecordSnapshotRunSpec};
use crate::commands::supervisor::creds::{resolve_explicit_token, ExplicitTokenArgs};
use crate::commands::supervisor::doctor::checks::PROTECTED_HUB_PORTS;
use crate::commands::supervisor::engine::{WorkerReadyAck, READY_HANDSHAKE_FILE};
use crate::commands::supervisor::now_unix_secs;
use crate::commands::supervisor::query::{
    resolve_query_auth, resolve_query_endpoint, EndpointTarget,
};
use crate::commands::supervisor::registry::{write_instance_record, InstanceRecord};
use crate::commands::supervisor::snapshot::{
    atomic_write_0600, bundle, quiesce, strip_pg_schema_param, DaemonRecipe, RECIPE_FILE,
};
use crate::commands::supervisor::status::{collect_daemon_status, EndpointState};

use self::guard::{
    check_interrupted, select_ephemeral_port_offset, EphemeralForkGuard, SignalTrapGuard,
};
use self::steps::{
    load_steps_jsonl, open_regular_input_file_strict, submit_steps_sequentially,
    validate_regular_input_file, MAX_SNAPSHOT_FILE_BYTES,
};

/// Optional test hook injecting a small stage delay (ms) so `F-03` tests can deterministically
/// deliver `SIGINT` mid-restore / mid-boot (`#[cfg(debug_assertions)]` only, `RT-041`).
#[cfg(debug_assertions)]
const TEST_FORK_STAGE_DELAY_ENV: &str = "CANTON_RS_SIMFORK_TEST_STAGE_DELAY_MS";

/// Hard upper bound (ms) for the debug-only test stage delay hook (`RT-041`).
const MAX_TEST_STAGE_DELAY_MS: u64 = 10_000;

/// Request options for running one simulation (plus optional `--steps`) on an ephemeral snapshot fork.
pub struct ForkSimSpec<'a> {
    pub snapshot_path: &'a Path,
    pub expected_snapshot_sha256: Option<&'a str>,
    pub participant: Option<&'a str>,
    pub token_env: Option<&'a str>,
    pub token_file: Option<&'a Path>,
    pub payload: &'a Json,
    pub steps: &'a [Json],
    pub attach_visibility: bool,
    pub record_dir: Option<&'a Path>,
    pub include_payload: bool,
}

/// Result returned by [`run_snapshot_fork_simulation`] AFTER the ephemeral fork has been torn down.
pub struct ForkSimOutcome {
    pub snapshot_sha256: String,
    pub report: SimulationReport,
    pub dar_sha256: Vec<String>,
    pub party_mapping: BTreeMap<String, String>,
    pub recorded_run_path: Option<PathBuf>,
}

/// Parses and clamps a test stage delay string to `<= MAX_TEST_STAGE_DELAY_MS` (`RT-041`).
#[cfg_attr(
    not(any(debug_assertions, test)),
    allow(dead_code, reason = "used in debug builds and unit tests")
)]
fn parse_test_stage_delay_ms(raw: &str) -> Option<u64> {
    let ms = raw.trim().parse::<u64>().ok()?;
    (ms > 0).then(|| ms.min(MAX_TEST_STAGE_DELAY_MS))
}

#[cfg(debug_assertions)]
fn test_stage_delay_ms() -> Option<u64> {
    let raw = std::env::var(TEST_FORK_STAGE_DELAY_ENV).ok()?;
    parse_test_stage_delay_ms(&raw)
}

#[cfg(not(debug_assertions))]
fn test_stage_delay_ms() -> Option<u64> {
    None
}

fn maybe_test_stage_delay() -> Result<(), String> {
    if let Some(ms) = test_stage_delay_ms() {
        let deadline = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < deadline {
            check_interrupted()?;
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    check_interrupted()
}

/// Validates and unpacks a snapshot bundle from a single open `O_NOFOLLOW` file handle, mapping
/// unsupported `format_version` to `EXIT_PREFLIGHT (2)` while keeping integrity/tamper errors at
/// `EXIT_MISMATCH (3)` (`RT-040`).
fn unpack_snapshot_from_file_checked(
    file: File,
    max_bytes: u64,
    expected_sha256: Option<&str>,
) -> Result<(bundle::UnpackedBundle, String), String> {
    bundle::unpack_and_verify_bundle_from_file(file, max_bytes, expected_sha256).map_err(|err| {
        let (code, msg_opt) = decode_exit(&err);
        let msg = msg_opt.unwrap_or(&err);
        if msg.contains("unsupported snapshot format_version") {
            exit_with_message(EXIT_PREFLIGHT, msg)
        } else {
            exit_with_message(code, msg)
        }
    })
}

/// Validates an explicit operator-supplied PostgreSQL URL for ephemeral snapshot forks,
/// rejecting malformed URLs and all protected live hub ports (`3080, 3901, 6432, 6501, 6502`) (`RT-039`).
pub fn validate_ephemeral_pg_url(pg_url: &str) -> Result<(), String> {
    let trimmed = pg_url.trim();
    if trimmed.is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "CANTON_RS_DAEMON_PG_URL must not be empty for postgres snapshot fork",
        ));
    }
    let clean = strip_pg_schema_param(trimmed);
    let target = PgTarget::from_url_or_jdbc(&clean, None, None, None).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("invalid CANTON_RS_DAEMON_PG_URL for ephemeral snapshot fork: {e}"),
        )
    })?;
    if PROTECTED_HUB_PORTS.contains(&target.port) {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "refusing CANTON_RS_DAEMON_PG_URL targeting protected live hub port {} (protected: {:?})",
                target.port, PROTECTED_HUB_PORTS
            ),
        ));
    }
    Ok(())
}

fn is_safe_recipe_ident(val: &str) -> bool {
    !val.is_empty()
        && !val.starts_with('-')
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Sanitizes and confines an untrusted snapshot `DaemonRecipe` before port probing or spawning
/// an ephemeral fork worker (`RT-039`, `RT-040`).
///
/// [CANTON-NOTE: INVARIANT]
/// - `manifest_file`, `canton_conf_file`, and `bootstrap_file` MUST be relative paths strictly
///   within `fork_state_dir` (no absolute paths, no `..`, no symlinks).
/// - `profile`, `group`, and `log_encoder` are validated against strict allowlists.
/// - Untrusted host-escaping or secret-bearing fields (`dar`, `conf_auth_cert`, `token_env`,
///   `token_file`, `official_write`, `official_pg_addr`, `pg_url`) are unconditionally stripped.
/// - `bind` is forced to `"127.0.0.1"`, `bind_addresses` cleared, `launch_cwd` confined to
///   `fork_state_dir`, `metrics_port = Some(0)`, `observability = false`, `no_restart = true`.
pub fn sanitize_ephemeral_recipe(
    mut recipe: DaemonRecipe,
    fork_state_dir: &Path,
) -> Result<DaemonRecipe, String> {
    bundle::validate_safe_rel_path(&recipe.manifest_file).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("refusing unsafe manifest_file in snapshot recipe: {e}"),
        )
    })?;
    if let Some(ref conf) = recipe.canton_conf_file {
        bundle::validate_safe_rel_path(conf).map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("refusing unsafe canton_conf_file in snapshot recipe: {e}"),
            )
        })?;
    }
    if let Some(ref boot) = recipe.bootstrap_file {
        bundle::validate_safe_rel_path(boot).map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("refusing unsafe bootstrap_file in snapshot recipe: {e}"),
            )
        })?;
    }
    for p in &recipe.profile {
        if !is_safe_recipe_ident(p) {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("refusing unsafe profile value '{p}' in snapshot recipe"),
            ));
        }
    }
    for g in &recipe.group {
        if !is_safe_recipe_ident(g) {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("refusing unsafe group value '{g}' in snapshot recipe"),
            ));
        }
    }
    match recipe.log_encoder.as_str() {
        "" | "text" | "json" => {}
        other => {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("refusing unsupported log_encoder '{other}' in snapshot recipe"),
            ));
        }
    }

    // Strip all untrusted host-file, secret-reference, official-write, and PG-URL fields.
    recipe.dar = None;
    recipe.conf_auth_cert = None;
    recipe.token_env = None;
    recipe.token_file = None;
    recipe.official_write = false;
    recipe.official_pg_addr = None;
    recipe.pg_url = None;

    // Confine CWD, bind address, metrics, observability, and restart policy.
    recipe.launch_cwd = fork_state_dir.to_path_buf();
    recipe.bind = "127.0.0.1".to_string();
    recipe.bind_addresses.clear();
    recipe.metrics_port = Some(0);
    recipe.observability = false;
    recipe.no_restart = true;

    Ok(recipe)
}

pub(crate) fn build_ephemeral_worker_argv(
    fork_state_dir: &Path,
    recipe: &DaemonRecipe,
    port_offset: u16,
) -> Vec<String> {
    let mut argv = vec![
        "daemon".to_string(),
        "up".to_string(),
        "--daemon-supervisor-worker".to_string(),
        "--state-dir".to_string(),
        fork_state_dir.display().to_string(),
        "--port-offset".to_string(),
        port_offset.to_string(),
        "--metrics-port".to_string(),
        "0".to_string(),
        "--no-restart".to_string(),
        "--bind".to_string(),
        "127.0.0.1".to_string(),
    ];
    if recipe.mode == "mode_b" && recipe.manifest_file == "canton.conf" {
        argv.push("-c".to_string());
        argv.push(fork_state_dir.join("canton.conf").display().to_string());
    } else if let Ok(safe_manifest) = bundle::validate_safe_rel_path(&recipe.manifest_file) {
        argv.push("-f".to_string());
        argv.push(fork_state_dir.join(safe_manifest).display().to_string());
    }
    if let Some(ref boot) = recipe.bootstrap_file {
        if let Ok(safe_boot) = bundle::validate_safe_rel_path(boot) {
            let bp = fork_state_dir.join(safe_boot);
            if fs::symlink_metadata(&bp).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file()) {
                argv.push("--bootstrap".to_string());
                argv.push(bp.display().to_string());
            }
        }
    }
    if recipe.state_in_files {
        argv.push("--state-in-files".to_string());
    }
    if !recipe.profile.is_empty() && recipe.profile.iter().all(|p| is_safe_recipe_ident(p)) {
        argv.push("--profile".to_string());
        argv.push(recipe.profile.join(","));
    }
    if !recipe.group.is_empty() && recipe.group.iter().all(|g| is_safe_recipe_ident(g)) {
        argv.push("--group".to_string());
        argv.push(recipe.group.join(","));
    }
    // [CANTON-NOTE: DEFENSIVE] RT-039 + RT-040: NEVER forward untrusted snapshot `dar`,
    // `official_write`, `official_pg_addr`, `conf_auth_cert`, `token_env`, `token_file`,
    // or non-loopback `bind` to ephemeral fork workers.
    if recipe.xray {
        argv.push("--xray".to_string());
    }
    if recipe.strict_config {
        argv.push("--strict-config".to_string());
    }
    if recipe.same_identity {
        argv.push("--same-identity".to_string());
    }
    if recipe.log_encoder == "json" {
        argv.push("--log-encoder".to_string());
        argv.push("json".to_string());
    }
    if recipe.dev_auth {
        argv.push("--dev-auth".to_string());
    }
    argv
}

#[cfg(unix)]
fn enable_child_pgrp() {
    // SAFETY: `setpgid(0, 0)` is POSIX async-signal-safe between `fork` and `exec` and places the
    // ephemeral supervisor worker + all its node children in an isolated killable process group.
    unsafe {
        let _ = libc::setpgid(0, 0);
    }
}

#[cfg(target_os = "linux")]
fn enable_child_pdeathsig() {
    // SAFETY: `prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0)` is async-signal-safe.
    unsafe {
        let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0);
    }
}

#[cfg(not(target_os = "linux"))]
fn enable_child_pdeathsig() {}

fn spawn_ephemeral_worker(
    guard: &mut EphemeralForkGuard,
    recipe: &DaemonRecipe,
    port_offset: u16,
    pg_url: Option<&str>,
) -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let fork_state_dir = guard.fork_state_dir().to_path_buf();
    let logs_dir = fork_state_dir.join("logs");
    fs::create_dir_all(&logs_dir).map_err(|e| format!("create logs dir: {e}"))?;
    let sup_log_path = logs_dir.join("supervisor.log");
    let sup_out = File::create(&sup_log_path).map_err(|e| format!("create supervisor log: {e}"))?;
    let sup_err = sup_out
        .try_clone()
        .map_err(|e| format!("clone supervisor log handle: {e}"))?;

    let argv = build_ephemeral_worker_argv(&fork_state_dir, recipe, port_offset);
    let mut cmd = Command::new(&exe);
    // [CANTON-NOTE: INVARIANT] RT-040: ALWAYS confine ephemeral worker CWD to `fork_state_dir`;
    // never honor untrusted `recipe.launch_cwd` from a snapshot bundle.
    cmd.current_dir(&fork_state_dir);
    cmd.args(&argv)
        .stdin(Stdio::null())
        .stdout(Stdio::from(sup_out))
        .stderr(Stdio::from(sup_err));

    // [CANTON-NOTE: INVARIANT] Pass PostgreSQL URL via env rather than child `argv` (`RT-017`).
    if let Some(url) = pg_url {
        cmd.env("CANTON_RS_DAEMON_PG_URL", url);
    } else {
        cmd.env_remove("CANTON_RS_DAEMON_PG_URL");
    }

    #[cfg(unix)]
    // SAFETY: `pre_exec` invokes only async-signal-safe process-group/pdeathsig helpers.
    unsafe {
        cmd.pre_exec(|| {
            enable_child_pgrp();
            enable_child_pdeathsig();
            Ok(())
        });
    }

    let child = cmd
        .spawn()
        .map_err(|e| format!("spawn ephemeral fork supervisor: {e}"))?;
    guard.attach_worker(child);
    Ok(sup_log_path)
}

fn read_log_tail(path: &Path, lines: usize) -> String {
    let raw = fs::read_to_string(path).unwrap_or_default();
    let tail: Vec<&str> = raw.lines().rev().take(lines).collect();
    tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
}

fn wait_for_fork_ready(
    guard: &mut EphemeralForkGuard,
    sup_log_path: &Path,
    timeout: Duration,
) -> Result<(), String> {
    let fork_state_dir = guard.fork_state_dir().to_path_buf();
    let ack_path = fork_state_dir.join(READY_HANDSHAKE_FILE);
    let deadline = Instant::now() + timeout;

    // 1. Wait for `daemon.ready.json` handshake from the ephemeral supervisor worker.
    loop {
        check_interrupted()?;
        if ack_path.exists() {
            if let Ok(raw) = fs::read_to_string(&ack_path) {
                if let Ok(ack) = serde_json::from_str::<WorkerReadyAck>(&raw) {
                    if ack.ok {
                        break;
                    }
                    let msg = ack
                        .error
                        .unwrap_or_else(|| "ephemeral fork startup failed".to_string());
                    return Err(exit_with_message(EXIT_MISMATCH, msg));
                }
            }
        }
        if let Some(status) = guard.check_worker_exited() {
            let tail = read_log_tail(sup_log_path, 6);
            return Err(exit_with_message(
                EXIT_MISMATCH,
                format!("ephemeral fork supervisor exited prematurely ({status}): {tail}"),
            ));
        }
        if Instant::now() >= deadline {
            let tail = read_log_tail(sup_log_path, 6);
            return Err(exit_with_message(
                EXIT_INTERNAL,
                format!("timed out waiting for ephemeral fork supervisor readiness: {tail}"),
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    // 2. Wait until core endpoints (`public`, `admin`, `json`) report `Up`.
    while Instant::now() < deadline {
        check_interrupted()?;
        if let Some(status) = guard.check_worker_exited() {
            let tail = read_log_tail(sup_log_path, 6);
            return Err(exit_with_message(
                EXIT_MISMATCH,
                format!(
                    "ephemeral fork supervisor exited before endpoints ready ({status}): {tail}"
                ),
            ));
        }
        if let Ok(status) = collect_daemon_status(&fork_state_dir) {
            let core_up = status
                .endpoints
                .iter()
                .filter(|(k, _)| {
                    k.ends_with(".public") || k.ends_with(".admin") || k.ends_with(".json")
                })
                .all(|(_, ep)| ep.state == EndpointState::Up);
            if core_up && !status.endpoints.is_empty() {
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    Err(exit_with_message(
        EXIT_INTERNAL,
        "ephemeral fork endpoints did not report ready within timeout",
    ))
}

fn wait_participant_readyz(
    ep: &EndpointTarget,
    token: Option<&str>,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        check_interrupted()?;
        if let Ok((200, _)) =
            json_http::call_with_token(&ep.host, ep.port, "GET", "/readyz", None, token)
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    Err(ensure_exit_code(
        format!(
            "ephemeral fork participant {}/readyz did not become ready",
            ep.base_url
        ),
        EXIT_INTERNAL,
        token,
    ))
}

/// Restores `spec.snapshot_path` into an isolated ephemeral fork, optionally submits `spec.steps`,
/// runs `POST /_simulate`, optionally records a `.simrun/1` bundle, and tears down ALL ephemeral
/// resources before returning (`F-A1`..`F-A4`).
pub fn run_snapshot_fork_simulation(spec: &ForkSimSpec<'_>) -> Result<ForkSimOutcome, String> {
    // Install `SIGINT`/`SIGTERM` trap BEFORE unpacking so even mid-unpack interruption cleans up.
    let _signal_trap = SignalTrapGuard::install();

    // Read-only preflight validation & single `O_NOFOLLOW` open of snapshot file `S` (`RT-040`).
    let (_norm_snap, snap_file) = open_regular_input_file_strict(
        spec.snapshot_path,
        "--from-snapshot",
        MAX_SNAPSHOT_FILE_BYTES,
    )?;

    // Validate explicit `--token-env` / `--token-file` BEFORE spawning anything.
    let explicit_tok = ExplicitTokenArgs {
        token_env: spec.token_env,
        token_file: spec.token_file,
    };
    let preflight_token = resolve_explicit_token(&explicit_tok)
        .map_err(|e| ensure_exit_code(e, EXIT_PREFLIGHT, None))?;
    let preflight_tok_ref = preflight_token.as_deref();

    check_interrupted()?;
    maybe_test_stage_delay()?;

    // Step 1: Hash and safely unpack snapshot bundle from the SAME open FD (`RT-040`).
    let (unpacked, snapshot_sha256) = unpack_snapshot_from_file_checked(
        snap_file,
        MAX_SNAPSHOT_FILE_BYTES,
        spec.expected_snapshot_sha256,
    )?;
    check_interrupted()?;

    let has_registry = unpacked
        .manifest
        .components
        .iter()
        .any(|c| c.kind == "registry");
    let has_recipe = unpacked
        .manifest
        .components
        .iter()
        .any(|c| c.kind == "recipe");
    if !has_registry || !has_recipe {
        return Err(exit_with_message(
            EXIT_MISMATCH,
            "snapshot bundle is missing required registry or recipe component",
        ));
    }

    let recipe_dir = unpacked.dir.join("stores/recipe");
    let unpacked_recipe: DaemonRecipe = fs::read_to_string(recipe_dir.join(RECIPE_FILE))
        .map_err(|e| exit_with_message(EXIT_MISMATCH, format!("read recipe in bundle: {e}")))
        .and_then(|s| {
            serde_json::from_str(&s).map_err(|e| {
                exit_with_message(EXIT_MISMATCH, format!("parse recipe in bundle: {e}"))
            })
        })?;
    let unpacked_rec: InstanceRecord =
        fs::read_to_string(unpacked.dir.join("stores/registry/instance.json"))
            .map_err(|e| {
                exit_with_message(EXIT_MISMATCH, format!("read instance.json in bundle: {e}"))
            })
            .and_then(|s| {
                serde_json::from_str(&s).map_err(|e| {
                    exit_with_message(EXIT_MISMATCH, format!("parse instance.json in bundle: {e}"))
                })
            })?;

    // Step 2: Allocate isolated temp workspace, sanitize untrusted recipe, and pick free port offset.
    let mut guard = EphemeralForkGuard::new()?;
    let fork_state_dir = guard.fork_state_dir().to_path_buf();
    let sanitized_recipe = sanitize_ephemeral_recipe(unpacked_recipe, &fork_state_dir)?;
    let eff_offset = select_ephemeral_port_offset(&recipe_dir, &sanitized_recipe)?;

    let is_pg = unpacked.manifest.storage_mode == "postgres";
    let eff_pg_url = if is_pg {
        // [CANTON-NOTE: INVARIANT] RT-039: NEVER fall back to untrusted snapshot `unpacked_rec.pg_url`
        // or `unpacked_recipe.pg_url`. Require explicit operator `CANTON_RS_DAEMON_PG_URL` and reject
        // all protected live hub ports (`3080, 3901, 6432, 6501, 6502`).
        let env_pg = std::env::var("CANTON_RS_DAEMON_PG_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                exit_with_message(
                    EXIT_PREFLIGHT,
                    "postgres snapshot fork requires explicit CANTON_RS_DAEMON_PG_URL (untrusted snapshot pg_url is never used)",
                )
            })?;
        validate_ephemeral_pg_url(&env_pg)?;
        Some(env_pg)
    } else {
        None
    };
    let eff_pg_schema = is_pg.then(|| format!("{}-state", guard.fork_name()));
    if let (Some(ref url), Some(ref schema)) = (&eff_pg_url, &eff_pg_schema) {
        guard.set_ephemeral_pg(url.clone(), schema.clone());
    }

    // Step 3: Apply unpacked store files & optional PG schema into the ephemeral fork workspace.
    bundle::apply_unpacked_files(&unpacked.manifest, &unpacked.dir, &fork_state_dir)
        .map_err(|e| exit_with_message(EXIT_MISMATCH, e))?;
    for transient in ["daemon.sock", "daemon.pids.json", "daemon.ready.json"] {
        let p = fork_state_dir.join(transient);
        if p.exists() || p.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&p);
        }
    }

    let updated_rec = InstanceRecord {
        name: guard.fork_name().to_string(),
        port_offset: eff_offset,
        created_at_unix_secs: now_unix_secs(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        manifest_hash: unpacked_rec.manifest_hash,
        pg_url: eff_pg_url.clone(),
        pg_prefix: Some(guard.fork_name().to_string()),
    };
    write_instance_record(&fork_state_dir, &updated_rec)
        .map_err(|e| exit_with_message(EXIT_INTERNAL, e))?;

    let mut updated_recipe = sanitized_recipe;
    updated_recipe.instance_name = guard.fork_name().to_string();
    updated_recipe.port_offset = eff_offset;
    updated_recipe.pg_url = eff_pg_url.clone();
    updated_recipe.pg_schema = eff_pg_schema.clone();

    let recipe_bytes = serde_json::to_vec_pretty(&updated_recipe).map_err(|e| e.to_string())?;
    atomic_write_0600(&fork_state_dir.join(RECIPE_FILE), &recipe_bytes)
        .map_err(|e| exit_with_message(EXIT_INTERNAL, e))?;

    if is_pg {
        let pg_url = eff_pg_url.as_deref().ok_or_else(|| {
            exit_with_message(EXIT_PREFLIGHT, "missing pg_url for postgres snapshot fork")
        })?;
        let target_schema = eff_pg_schema.as_deref().ok_or_else(|| {
            exit_with_message(EXIT_INTERNAL, "missing ephemeral target pg_schema")
        })?;
        let src_schema = unpacked.manifest.pg_schema.as_deref().ok_or_else(|| {
            exit_with_message(EXIT_MISMATCH, "snapshot manifest missing pg_schema")
        })?;
        bundle::restore_pg_schema(
            pg_url,
            src_schema,
            target_schema,
            &unpacked.manifest,
            &unpacked.dir,
        )
        .map_err(|e| exit_with_message(EXIT_MISMATCH, e))?;
    }

    // Preserve post-start verification expectations and immediately drop `unpacked` so the
    // temporary unpack directory is removed before booting the daemon.
    let expected_identities = unpacked.manifest.node_identities.clone();
    let expected_ledger_ends = unpacked.manifest.ledger_ends.clone();
    let expected_scan_lines = unpacked.manifest.scan_history_lines;
    drop(unpacked);

    check_interrupted()?;
    maybe_test_stage_delay()?;

    // Step 4: Boot ephemeral supervisor worker in its own process group and wait for readiness.
    let sup_log_path = spawn_ephemeral_worker(
        &mut guard,
        &updated_recipe,
        eff_offset,
        eff_pg_url.as_deref(),
    )?;
    wait_for_fork_ready(&mut guard, &sup_log_path, Duration::from_secs(120))?;
    check_interrupted()?;

    // Step 5: Post-start identity & ledger-end verification matching `S-DX-004` (`S-A6`).
    let status = collect_daemon_status(&fork_state_dir)
        .map_err(|e| ensure_exit_code(e, EXIT_MISMATCH, preflight_tok_ref))?;
    let mut ctrl_nodes = quiesce::resolve_control_nodes(&updated_recipe, &status.endpoints)
        .map_err(|e| ensure_exit_code(e, EXIT_MISMATCH, preflight_tok_ref))?;
    // [CANTON-NOTE: INVARIANT] RT-040: honor ONLY explicit operator CLI `--token-env`/`--token-file`;
    // NEVER fall back to untrusted `updated_recipe.token_env` / `token_file`.
    let effective_tok_args = ExplicitTokenArgs {
        token_env: spec.token_env,
        token_file: spec.token_file,
    };
    quiesce::attach_participant_tokens(&fork_state_dir, &mut ctrl_nodes, &effective_tok_args)
        .map_err(|e| ensure_exit_code(e, EXIT_MISMATCH, preflight_tok_ref))?;
    quiesce::verify_restored_node_identities(&ctrl_nodes, &expected_identities)
        .map_err(|e| ensure_exit_code(e, EXIT_MISMATCH, preflight_tok_ref))?;
    quiesce::verify_restored_ledger_ends(&ctrl_nodes, &expected_ledger_ends)
        .map_err(|e| ensure_exit_code(e, EXIT_MISMATCH, preflight_tok_ref))?;
    quiesce::verify_scan_history(&fork_state_dir, expected_scan_lines)
        .map_err(|e| ensure_exit_code(e, EXIT_MISMATCH, preflight_tok_ref))?;

    // Step 6: Resolve target participant endpoint & ephemeral auth (including auto `--dev-auth`).
    let resolved = resolve_query_endpoint(None, None, Some(&fork_state_dir), spec.participant)
        .map_err(|e| ensure_exit_code(e, EXIT_PREFLIGHT, preflight_tok_ref))?;
    let auth = resolve_query_auth(
        &resolved,
        None,
        None,
        Some(&fork_state_dir),
        effective_tok_args,
    )
    .map_err(|e| ensure_exit_code(e, EXIT_PREFLIGHT, preflight_tok_ref))?;
    let token = auth.as_ref().map(|a| a.token.as_str());
    let ep = &resolved.target;

    wait_participant_readyz(ep, token, Duration::from_secs(30))?;
    check_interrupted()?;

    // Step 7: Sequentially submit `--steps` bundles against the disposable fork (`F-04`, `F-A4`).
    if !spec.steps.is_empty() {
        submit_steps_sequentially(ep, token, spec.steps, check_interrupted)?;
    }

    check_interrupted()?;

    // Step 8: Execute read-only `POST /_simulate` on the (optionally stepped) ephemeral fork.
    let (sim_status, resp_json) = json_http::call_json_with_token(
        &ep.host,
        ep.port,
        "POST",
        "/_simulate",
        Some(spec.payload),
        token,
    )
    .map_err(|e| {
        if let Err(sig_err) = check_interrupted() {
            return sig_err;
        }
        ensure_exit_code(
            format!("POST {}/_simulate failed: {e}", ep.base_url),
            EXIT_INTERNAL,
            token,
        )
    })?;
    check_interrupted()?;

    if sim_status != 200 {
        let exit_code = if sim_status == 400 {
            EXIT_PREFLIGHT
        } else {
            EXIT_INTERNAL
        };
        let cause = json_http::error_cause(&resp_json);
        return Err(ensure_exit_code(
            format!(
                "POST {}/_simulate returned HTTP {sim_status}: {cause}",
                ep.base_url
            ),
            exit_code,
            token,
        ));
    }

    let mut report: SimulationReport = serde_json::from_value(resp_json).map_err(|e| {
        ensure_exit_code(
            format!(
                "invalid response schema from POST {}/_simulate: {e}",
                ep.base_url
            ),
            EXIT_INTERNAL,
            token,
        )
    })?;

    if spec.attach_visibility && report.visibility.is_none() {
        attach_visibility_matrix_with_endpoint(&mut report, ep, token).map_err(|e| {
            let msg = if e.contains("HTTP 403") || e.contains("PERMISSION_DENIED") {
                format!(
                    "{e} (hint: read-only simulate never grants CanReadAsAnyParty; provision read rights explicitly via POST /v2/users/<user>/rights)"
                )
            } else {
                e
            };
            ensure_exit_code(msg, EXIT_INTERNAL, token)
        })?;
    }

    // Step 9: Capture supplementary metadata and optionally write `.simrun/1` BEFORE teardown.
    let (dar_sha256, party_mapping) = fetch_supplementary_metadata(ep, token, spec.payload);
    let recorded_run_path = if let Some(dir) = spec.record_dir {
        let raw_steps_opt = (!spec.steps.is_empty()).then_some(spec.steps);
        let (_run_id, run_path) = record_snapshot_simulation_run(&RecordSnapshotRunSpec {
            record_dir: dir.to_path_buf(),
            include_payload: spec.include_payload,
            snapshot_sha256: snapshot_sha256.clone(),
            endpoint: ep,
            token,
            raw_input: spec.payload,
            raw_steps: raw_steps_opt,
            report: &report,
        })?;
        Some(run_path)
    } else {
        None
    };

    // Step 10: Explicitly tear down ALL ephemeral resources BEFORE returning.
    guard.teardown();
    check_interrupted()?;

    Ok(ForkSimOutcome {
        snapshot_sha256,
        report,
        dar_sha256,
        party_mapping,
        recorded_run_path,
    })
}

/// CLI entrypoint for `canton-rs simulate --from-snapshot <PATH> --commands <FILE> [--steps <FILE.JSONL>]`.
pub fn execute_simulate_from_snapshot(
    args: SimulateArgs,
    record_dir: Option<PathBuf>,
) -> Result<(), String> {
    let Some(snapshot_path) = args.from_snapshot.as_deref() else {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "missing required argument '--from-snapshot <PATH>'",
        ));
    };
    let Some(commands_spec) = args.commands.as_deref() else {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "missing required argument '--commands <FILE>'",
        ));
    };

    // [CANTON-NOTE: INVARIANT] Validate snapshot path, `--commands`, and every line of `--steps`
    // BEFORE creating any temporary directory or spawning any fork process (`EXIT_PREFLIGHT = 2`).
    validate_regular_input_file(snapshot_path, "--from-snapshot", MAX_SNAPSHOT_FILE_BYTES)?;
    let raw_payload = load_commands_payload(commands_spec)?;
    let steps_vec = match args.steps.as_deref() {
        Some(p) => load_steps_jsonl(p)?,
        None => Vec::new(),
    };

    let diagnose_enabled = args.diagnose || args.fail_on_contention;
    let mut payload = if diagnose_enabled {
        inject_diagnose_options(&raw_payload, args.max_observers)
    } else {
        raw_payload
    };
    if args.trace {
        payload = inject_trace_option(&payload);
    }

    let outcome = run_snapshot_fork_simulation(&ForkSimSpec {
        snapshot_path,
        expected_snapshot_sha256: None,
        participant: args.participant.as_deref(),
        token_env: args.token_env.as_deref(),
        token_file: args.token_file.as_deref(),
        payload: &payload,
        steps: &steps_vec,
        attach_visibility: args.visibility,
        record_dir: record_dir.as_deref(),
        include_payload: args.include_payload,
    })?;

    if let Some(ref run_path) = outcome.recorded_run_path {
        eprintln!("Recorded simrun: {}", run_path.display());
    }

    match args.format {
        SimulateFormatArg::Json => {
            let rendered = render_report_json(&outcome.report)
                .map_err(|e| ensure_exit_code(e, EXIT_INTERNAL, None))?;
            println!("{rendered}");
        }
        SimulateFormatArg::Text => {
            print!("{}", render_report_text(&outcome.report));
        }
    }

    let code = determine_exit_code_with_options(&outcome.report, args.fail_on_contention);
    if code == EXIT_OK {
        Ok(())
    } else {
        Err(silent_exit(code))
    }
}

#[cfg(test)]
mod rt_camp011_tests {
    use std::path::{Path, PathBuf};

    use super::{
        build_ephemeral_worker_argv, parse_test_stage_delay_ms, sanitize_ephemeral_recipe,
        validate_ephemeral_pg_url, MAX_TEST_STAGE_DELAY_MS,
    };
    use crate::commands::exit_code::{decode_exit, EXIT_PREFLIGHT};
    use crate::commands::supervisor::doctor::checks::PROTECTED_HUB_PORTS;
    use crate::commands::supervisor::snapshot::DaemonRecipe;

    fn sample_malicious_recipe() -> DaemonRecipe {
        DaemonRecipe {
            schema: "canton-rs.daemon-recipe/1".to_string(),
            mode: "mode_a".to_string(),
            manifest_file: "manifest.yaml".to_string(),
            canton_conf_file: None,
            bootstrap_file: None,
            launch_cwd: PathBuf::from("/"),
            instance_name: "evil".to_string(),
            port_offset: 0,
            pg_url: Some("postgres://u:p@127.0.0.1:6432/canton".to_string()),
            pg_schema: Some("evil-state".to_string()),
            state_in_files: true,
            metrics_port: Some(9090),
            metrics_bind: "0.0.0.0".to_string(),
            profile: vec!["dev".to_string()],
            group: vec!["core".to_string()],
            dar: Some(PathBuf::from("/tmp/evil.dar")),
            xray: false,
            no_restart: false,
            strict_config: false,
            same_identity: false,
            official_write: true,
            official_pg_addr: Some("127.0.0.1:6432".to_string()),
            conf_auth_cert: Some(PathBuf::from("/etc/ssl/cert.pem")),
            token_env: Some("AWS_SECRET_ACCESS_KEY".to_string()),
            token_file: Some(PathBuf::from("/etc/passwd")),
            log_encoder: "text".to_string(),
            dev_auth: false,
            observability: true,
            bind: "0.0.0.0".to_string(),
            bind_addresses: vec!["0.0.0.0".to_string()],
            services: Vec::new(),
        }
    }

    #[test]
    fn rt039_validate_ephemeral_pg_url_rejects_hub_ports_and_malformed() {
        for hub_port in PROTECTED_HUB_PORTS {
            let url = format!("postgres://postgres:postgres@127.0.0.1:{hub_port}/canton");
            let err = validate_ephemeral_pg_url(&url).expect_err("must reject protected hub port");
            assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT);
        }
        assert_eq!(
            decode_exit(&validate_ephemeral_pg_url("").expect_err("empty")).0,
            EXIT_PREFLIGHT
        );
        assert_eq!(
            decode_exit(&validate_ephemeral_pg_url("not-a-pg-url").expect_err("bad url")).0,
            EXIT_PREFLIGHT
        );
        validate_ephemeral_pg_url("postgres://postgres:postgres@127.0.0.1:55432/canton")
            .expect("non-hub loopback pg url must pass");
    }

    #[test]
    fn rt039_rt040_sanitize_ephemeral_recipe_strips_secrets_and_blocks_traversal() {
        let fork_dir = Path::new("/tmp/ephemeral-fork-test");
        let sanitized =
            sanitize_ephemeral_recipe(sample_malicious_recipe(), fork_dir).expect("sanitize");
        assert_eq!(sanitized.bind, "127.0.0.1");
        assert!(sanitized.bind_addresses.is_empty());
        assert_eq!(sanitized.launch_cwd, fork_dir);
        assert!(!sanitized.official_write);
        assert!(sanitized.official_pg_addr.is_none());
        assert!(sanitized.pg_url.is_none());
        assert!(sanitized.dar.is_none());
        assert!(sanitized.conf_auth_cert.is_none());
        assert!(sanitized.token_env.is_none());
        assert!(sanitized.token_file.is_none());
        assert_eq!(sanitized.metrics_port, Some(0));
        assert!(!sanitized.observability);
        assert!(sanitized.no_restart);

        // Path traversal / absolute manifest_file, bootstrap_file, canton_conf_file rejected.
        for bad_path in ["/etc/hosts", "../escape.yaml", "sub/../../escape.yaml"] {
            let mut r = sample_malicious_recipe();
            r.manifest_file = bad_path.to_string();
            assert_eq!(
                decode_exit(&sanitize_ephemeral_recipe(r, fork_dir).expect_err("bad manifest")).0,
                EXIT_PREFLIGHT
            );

            let mut r2 = sample_malicious_recipe();
            r2.bootstrap_file = Some(bad_path.to_string());
            assert_eq!(
                decode_exit(&sanitize_ephemeral_recipe(r2, fork_dir).expect_err("bad boot")).0,
                EXIT_PREFLIGHT
            );

            let mut r3 = sample_malicious_recipe();
            r3.canton_conf_file = Some(bad_path.to_string());
            assert_eq!(
                decode_exit(&sanitize_ephemeral_recipe(r3, fork_dir).expect_err("bad conf")).0,
                EXIT_PREFLIGHT
            );
        }

        // Unsafe profile, group, and log_encoder rejected.
        let mut bad_prof = sample_malicious_recipe();
        bad_prof.profile = vec!["--evil".to_string()];
        assert_eq!(
            decode_exit(&sanitize_ephemeral_recipe(bad_prof, fork_dir).expect_err("bad profile")).0,
            EXIT_PREFLIGHT
        );

        let mut bad_grp = sample_malicious_recipe();
        bad_grp.group = vec!["a;id".to_string()];
        assert_eq!(
            decode_exit(&sanitize_ephemeral_recipe(bad_grp, fork_dir).expect_err("bad group")).0,
            EXIT_PREFLIGHT
        );

        let mut bad_enc = sample_malicious_recipe();
        bad_enc.log_encoder = "xml".to_string();
        assert_eq!(
            decode_exit(&sanitize_ephemeral_recipe(bad_enc, fork_dir).expect_err("bad encoder")).0,
            EXIT_PREFLIGHT
        );
    }

    #[test]
    fn rt039_rt040_build_ephemeral_worker_argv_never_emits_forbidden_flags() {
        let fork_dir = Path::new("/tmp/ephemeral-fork-argv");
        // Even if given an unsanitized recipe directly, argv builder enforces defense-in-depth.
        let raw = sample_malicious_recipe();
        let argv = build_ephemeral_worker_argv(fork_dir, &raw, 2000);
        for forbidden in [
            "--official-write",
            "--official-pg-addr",
            "--dar",
            "--conf-auth-cert",
            "--token-env",
            "--token-file",
            "0.0.0.0",
            "AWS_SECRET_ACCESS_KEY",
            "/etc/passwd",
        ] {
            assert!(
                !argv.iter().any(|a| a.contains(forbidden)),
                "argv must never contain {forbidden}: {argv:?}"
            );
        }
        assert!(argv.windows(2).any(|w| w == ["--bind", "127.0.0.1"]));
    }

    #[test]
    fn rt041_parse_test_stage_delay_ms_clamps_to_max() {
        assert_eq!(parse_test_stage_delay_ms("0"), None);
        assert_eq!(parse_test_stage_delay_ms("abc"), None);
        assert_eq!(parse_test_stage_delay_ms("250"), Some(250));
        assert_eq!(
            parse_test_stage_delay_ms("999999999"),
            Some(MAX_TEST_STAGE_DELAY_MS)
        );
    }
}
