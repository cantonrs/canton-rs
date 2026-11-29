//! Safe apply execution, pre-apply snapshot guard, live DAR upload, stack reload with full
//! recipe flag preservation, `/readyz` verification, and `0600` append-only audit log (`S-OPS-001`).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ledger_json_api::canton_log::LogEncoder;
use rand::RngCore;

use super::diff::{forbids_skipping_pre_snapshot, ChangeCategory};
use super::hash::{
    append_audit_line_0600, compute_plan_hash, current_operator_uid, read_regular_file,
    redact_secret_url, sha256_bytes_hex, validate_plan_hash_format, verify_backup_dir_writable,
    verify_plan_ttl,
};
use super::{
    compute_plan, ApplyReport, ComputedPlan, PlanAuditEntry, PlanDocument, PlanGateError,
    PlanInput, APPLY_JSON_SCHEMA, PLAN_AUDIT_FILE, PLAN_AUDIT_SCHEMA, PRE_APPLY_BACKUP_DIR,
};
use crate::commands::exit_code::exit_with_message;
use crate::commands::json_http;
use crate::commands::supervisor::cli::{
    cmd_down_with_writer, DaemonApplyArgs, DownArgs, StatusFormatArg,
};
use crate::commands::supervisor::creds::ExplicitTokenArgs;
use crate::commands::supervisor::ipc::socket_path;
use crate::commands::supervisor::registry::{
    compute_manifest_hash, is_instance_alive, read_instance_record, resolve_target_state_dir,
    write_instance_record,
};
use crate::commands::supervisor::snapshot::bundle::sha256_file_no_follow;
use crate::commands::supervisor::snapshot::quiesce::{
    attach_participant_tokens, resolve_control_nodes, resume_all, ControlNode, ControlRole,
};
use crate::commands::supervisor::snapshot::{atomic_write_0600, read_daemon_recipe, DaemonRecipe};
use crate::commands::supervisor::status::{collect_daemon_status, EndpointState};
use crate::commands::supervisor::{now_unix_secs, DEFAULT_SHUTDOWN_TIMEOUT_SECS};

/// Validates a `--plan-file` document against `--plan-hash`, its own embedded `canonical` payload,
/// and the current timestamp `now` (`AC-3`, Blocker-1 fix).
pub(super) fn validate_plan_file(
    path: &Path,
    expected_plan_hash: &str,
    now_unix_secs: u64,
) -> Result<PlanDocument, PlanGateError> {
    let bytes = read_regular_file(path)?;
    let file_doc: PlanDocument = serde_json::from_slice(&bytes)
        .map_err(|e| PlanGateError::Resolution(format!("invalid plan file: {e}")))?;
    validate_plan_hash_format(&file_doc.plan_hash)?;
    if file_doc.plan_hash != expected_plan_hash {
        return Err(PlanGateError::PlanFileHashMismatch {
            file_hash: file_doc.plan_hash,
            cli_hash: expected_plan_hash.to_string(),
        });
    }
    let canonical_hash = compute_plan_hash(&file_doc.canonical)?;
    if canonical_hash != file_doc.plan_hash
        || file_doc.source_state_fingerprint != file_doc.canonical.source_state_fingerprint
    {
        return Err(PlanGateError::PlanFileTampered {
            recorded_hash: file_doc.plan_hash,
            recomputed_canonical_hash: canonical_hash,
        });
    }
    verify_plan_ttl(
        file_doc.created_at_unix_secs,
        file_doc.expires_at_unix_secs,
        now_unix_secs,
    )?;
    Ok(file_doc)
}

fn take_pre_apply_snapshot(
    computed: &ComputedPlan,
    args: &DaemonApplyArgs,
) -> Result<(PathBuf, String), PlanGateError> {
    let backup_dir = computed.state_dir.join(PRE_APPLY_BACKUP_DIR);
    // Probe writability BEFORE calling `daemon snapshot` (which quiesces/stops live nodes).
    verify_backup_dir_writable(&backup_dir)?;

    let ts = now_unix_secs();
    let short_hash = &computed.doc.plan_hash[..12.min(computed.doc.plan_hash.len())];
    // [CANTON-NOTE: INVARIANT] RT-017: include CSPRNG nonce in pre-apply snapshot filename and
    // verify neither backup_dir nor snap_path is a symlink.
    let mut nonce = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let snap_path = backup_dir.join(format!("{short_hash}-{ts}-{}.tar", hex::encode(nonce)));
    if fs::symlink_metadata(&snap_path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(PlanGateError::SnapshotFailed(format!(
            "refusing symlink pre-apply snapshot path {}",
            snap_path.display()
        )));
    }

    let exe = std::env::current_exe()
        .map_err(|e| PlanGateError::SnapshotFailed(format!("locate canton-rs binary: {e}")))?;
    let mut cmd = Command::new(&exe);
    cmd.args(["daemon", "snapshot", "--state-dir"])
        .arg(&computed.state_dir)
        .args(["--out"])
        .arg(&snap_path)
        .args([
            "--quiesce-timeout-secs",
            &args.quiesce_timeout_secs.max(1).to_string(),
            "--format",
            "json",
        ]);
    if let Some(ref te) = computed.target_up_args.token_env {
        cmd.args(["--token-env", te]);
    } else if let Some(ref tf) = computed.target_up_args.token_file {
        cmd.args(["--token-file"]).arg(tf);
    }
    cmd.stdin(Stdio::null());

    let output = cmd
        .output()
        .map_err(|e| PlanGateError::SnapshotFailed(format!("spawn pre-apply snapshot: {e}")))?;
    if !output.status.success() {
        // Ensure zero partial `.tar` remnants remain on failure (`NC-OPS1-04`).
        if snap_path.exists() {
            if let Err(rm_err) = fs::remove_file(&snap_path) {
                eprintln!(
                    "WARN: failed to remove partial pre-apply snapshot {}: {rm_err}",
                    snap_path.display()
                );
            }
        }
        best_effort_resume_live_nodes(&computed.state_dir, computed.baseline_recipe.as_ref(), args);
        let stderr = redact_secret_url(String::from_utf8_lossy(&output.stderr).trim());
        return Err(PlanGateError::SnapshotFailed(format!(
            "pre-apply snapshot exited with {}: {stderr}",
            output.status
        )));
    }

    let (sha256, _) = sha256_file_no_follow(&snap_path).map_err(PlanGateError::SnapshotFailed)?;
    Ok((snap_path, sha256))
}

fn best_effort_resume_live_nodes(
    state_dir: &Path,
    recipe: Option<&DaemonRecipe>,
    args: &DaemonApplyArgs,
) {
    let Some(rec) = recipe else {
        return;
    };
    let Ok(status) = collect_daemon_status(state_dir) else {
        return;
    };
    let Ok(mut nodes) = resolve_control_nodes(rec, &status.endpoints) else {
        return;
    };
    let tok = ExplicitTokenArgs {
        token_env: args.token_env.as_deref().or(rec.token_env.as_deref()),
        token_file: args.token_file.as_deref().or(rec.token_file.as_deref()),
    };
    if let Err(tok_err) = attach_participant_tokens(state_dir, &mut nodes, &tok) {
        eprintln!("WARN: could not attach participant tokens during quiesce resume: {tok_err}");
    }
    let refs: Vec<&ControlNode> = nodes.iter().collect();
    resume_all(&refs);
}

fn format_rollback_command(
    eff_name: Option<&str>,
    state_dir: &Path,
    snap_path: Option<&Path>,
) -> Option<String> {
    let snap = snap_path?;
    match eff_name {
        Some(name) => Some(format!(
            "canton-rs daemon restore --name {name} --from {} --force",
            snap.display()
        )),
        None => Some(format!(
            "canton-rs daemon restore --from {} --state-dir {} --force",
            snap.display(),
            state_dir.display()
        )),
    }
}

/// Re-verifies every approved target DAR, manifest, `.env`, `canton.conf`, and `bootstrap.sc`
/// on disk against the hashes pinned when `plan_hash` was computed (`RT-016` TOCTOU defense).
pub(super) fn verify_pinned_target_unchanged(computed: &ComputedPlan) -> Result<(), PlanGateError> {
    let target = &computed.doc.canonical.target;
    for (key, path) in &computed.target_dar_paths {
        let Some(expected_fp) = target.dars.get(key) else {
            continue;
        };
        let disk_bytes = read_regular_file(path)?;
        let actual_sha = sha256_bytes_hex(&disk_bytes);
        if actual_sha != expected_fp.sha256 {
            return Err(PlanGateError::PlanHashMismatch {
                expected: expected_fp.sha256.clone(),
                actual: actual_sha,
            });
        }
    }
    if let (Some(ref f), Some(ref expected)) =
        (&computed.target_up_args.file, &target.manifest_sha256)
    {
        let disk_bytes = read_regular_file(f)?;
        let actual = format!("sha256:{}", sha256_bytes_hex(&disk_bytes));
        if actual != *expected {
            return Err(PlanGateError::PlanHashMismatch {
                expected: expected.clone(),
                actual,
            });
        }
        if let Some(ref pinned_env) = computed.pinned.dotenv_bytes {
            let envp = f.parent().map(|p| p.join(".env"));
            if let Some(ep) = envp {
                let disk_env = read_regular_file(&ep)?;
                let expected_env = sha256_bytes_hex(pinned_env);
                let actual_env = sha256_bytes_hex(&disk_env);
                if actual_env != expected_env {
                    return Err(PlanGateError::PlanHashMismatch {
                        expected: expected_env,
                        actual: actual_env,
                    });
                }
            }
        }
    }
    if let (Some(ref c), Some(ref expected)) =
        (&computed.target_up_args.config, &target.canton_conf_sha256)
    {
        let disk_bytes = read_regular_file(c)?;
        let actual = format!("sha256:{}", sha256_bytes_hex(&disk_bytes));
        if actual != *expected {
            return Err(PlanGateError::PlanHashMismatch {
                expected: expected.clone(),
                actual,
            });
        }
    }
    if let (Some(ref b), Some(ref pinned_boot)) = (
        &computed.target_up_args.bootstrap,
        &computed.pinned.bootstrap_bytes,
    ) {
        let disk_bytes = read_regular_file(b)?;
        let expected = format!("sha256:{}", sha256_bytes_hex(pinned_boot));
        let actual = format!("sha256:{}", sha256_bytes_hex(&disk_bytes));
        if actual != expected {
            return Err(PlanGateError::PlanHashMismatch { expected, actual });
        }
    }
    Ok(())
}

fn hot_upload_dars_to_participants(
    computed: &ComputedPlan,
    active_recipe: Option<&DaemonRecipe>,
    args: &DaemonApplyArgs,
) -> Result<(), PlanGateError> {
    verify_pinned_target_unchanged(computed)?;
    let rec = active_recipe.ok_or_else(|| {
        PlanGateError::ApplyFailed("missing daemon.recipe.json for live DAR upload".to_string())
    })?;
    let status = collect_daemon_status(&computed.state_dir)
        .map_err(|e| PlanGateError::ApplyFailed(format!("collect live status: {e}")))?;
    let mut ctrl_nodes = resolve_control_nodes(rec, &status.endpoints)
        .map_err(|e| PlanGateError::ApplyFailed(format!("resolve control nodes: {e}")))?;
    let tok = ExplicitTokenArgs {
        token_env: args.token_env.as_deref().or(rec.token_env.as_deref()),
        token_file: args.token_file.as_deref().or(rec.token_file.as_deref()),
    };
    attach_participant_tokens(&computed.state_dir, &mut ctrl_nodes, &tok)
        .map_err(|e| PlanGateError::ApplyFailed(format!("attach participant tokens: {e}")))?;

    let participants: Vec<&ControlNode> = ctrl_nodes
        .iter()
        .filter(|n| n.role == ControlRole::Participant)
        .collect();
    if participants.is_empty() {
        return Err(PlanGateError::ApplyFailed(
            "no running participant endpoints available for DAR upload".to_string(),
        ));
    }

    let dar_diff_keys: Vec<&str> = computed
        .doc
        .diff
        .iter()
        .filter(|item| {
            matches!(
                item.category,
                ChangeCategory::NewDarUpload | ChangeCategory::DarPackageUpgrade
            )
        })
        .filter_map(|item| item.path.strip_prefix("dars."))
        .collect();

    for key in dar_diff_keys {
        let Some(bytes) = computed.pinned.dar_bytes.get(key) else {
            continue;
        };
        if let Some(expected_fp) = computed.doc.canonical.target.dars.get(key) {
            let actual_sha = sha256_bytes_hex(bytes);
            if actual_sha != expected_fp.sha256 {
                return Err(PlanGateError::PlanHashMismatch {
                    expected: expected_fp.sha256.clone(),
                    actual: actual_sha,
                });
            }
        }
        for p in &participants {
            let (code, body) = json_http::call_with_token(
                &p.target.host,
                p.target.port,
                "POST",
                "/v2/packages",
                Some((bytes, "application/octet-stream")),
                p.token.as_deref(),
            )
            .map_err(|e| {
                PlanGateError::ApplyFailed(format!("upload DAR '{}' to {}: {e}", key, p.name))
            })?;
            if code >= 300 {
                return Err(PlanGateError::ApplyFailed(format!(
                    "participant {} rejected DAR '{}' with HTTP {code}: {}",
                    p.name,
                    key,
                    json_http::error_cause(&body)
                )));
            }
        }
    }
    Ok(())
}

fn persist_updated_manifest_files(computed: &ComputedPlan) -> Result<(), PlanGateError> {
    verify_pinned_target_unchanged(computed)?;
    if let Some(ref bytes) = computed.pinned.manifest_bytes {
        let persisted_bytes = match (
            computed.target_up_args.file.as_deref(),
            std::str::from_utf8(bytes).ok(),
        ) {
            (Some(src_path), Some(raw_yaml)) => {
                crate::commands::supervisor::manifest::resolve_manifest_dars_for_state_dir(
                    raw_yaml, src_path,
                )
                .into_bytes()
            }
            _ => bytes.clone(),
        };
        atomic_write_0600(&computed.state_dir.join("manifest.yaml"), &persisted_bytes)
            .map_err(PlanGateError::ApplyFailed)?;
        if let Some(ref eb) = computed.pinned.dotenv_bytes {
            atomic_write_0600(&computed.state_dir.join(".env"), eb)
                .map_err(PlanGateError::ApplyFailed)?;
        }
    } else if let Some(ref bytes) = computed.pinned.canton_conf_bytes {
        atomic_write_0600(&computed.state_dir.join("canton.conf"), bytes)
            .map_err(PlanGateError::ApplyFailed)?;
    }
    if let Ok(Some(mut rec)) = read_instance_record(&computed.state_dir) {
        rec.manifest_hash = compute_manifest_hash(
            computed.target_up_args.file.as_deref(),
            computed.target_up_args.config.as_deref(),
        );
        write_instance_record(&computed.state_dir, &rec).map_err(PlanGateError::ApplyFailed)?;
    }
    Ok(())
}

/// Builds the full `daemon up -d` argv for stack reload preserving all inherited recipe flags.
pub(super) fn build_reload_up_argv(computed: &ComputedPlan) -> Vec<String> {
    let up = &computed.target_up_args;
    let mut argv = vec!["daemon".to_string(), "up".to_string(), "-d".to_string()];

    let is_named_dir = computed
        .eff_instance_name
        .as_deref()
        .and_then(|n| resolve_target_state_dir(Some(n), None).ok())
        .is_some_and(|named| named == computed.state_dir);
    if let (true, Some(name)) = (is_named_dir, computed.eff_instance_name.as_deref()) {
        argv.extend(["--name".to_string(), name.to_string()]);
    } else {
        argv.extend([
            "--state-dir".to_string(),
            computed.state_dir.display().to_string(),
        ]);
    }

    if let Some(ref f) = up.file {
        argv.extend(["-f".to_string(), f.display().to_string()]);
    } else if let Some(ref c) = up.config {
        argv.extend(["-c".to_string(), c.display().to_string()]);
    }
    if let Some(ref b) = up.bootstrap {
        argv.extend(["--bootstrap".to_string(), b.display().to_string()]);
    }
    if let Some(off) = up.port_offset {
        argv.extend(["--port-offset".to_string(), off.to_string()]);
    }
    if up.state_in_files {
        argv.push("--state-in-files".to_string());
    }
    // [CANTON-NOTE: INVARIANT] RT-017: never place `--pg-url <secret>` on child process `argv`;
    // `reload_live_stack_with_target` passes it via `CANTON_RS_DAEMON_PG_URL` env instead.
    if let Some(mp) = up.metrics_port {
        argv.extend(["--metrics-port".to_string(), mp.to_string()]);
    }
    if !up.metrics_bind.is_empty() && up.metrics_bind != "127.0.0.1" {
        argv.extend(["--metrics-bind".to_string(), up.metrics_bind.clone()]);
    }
    if let Some(ref lvl) = up.log_level {
        argv.extend(["--log-level".to_string(), lvl.clone()]);
    }
    match up.log_encoder {
        LogEncoder::Text => {}
        LogEncoder::Plain => argv.extend(["--log-encoder".to_string(), "plain".to_string()]),
        LogEncoder::Json => argv.extend(["--log-encoder".to_string(), "json".to_string()]),
    }
    if let Some(ref dar) = up.dar {
        argv.extend(["--dar".to_string(), dar.display().to_string()]);
    }
    if !up.profile.is_empty() {
        argv.extend(["--profile".to_string(), up.profile.join(",")]);
    }
    if !up.group.is_empty() {
        argv.extend(["--group".to_string(), up.group.join(",")]);
    }
    if up.xray {
        argv.push("--xray".to_string());
    }
    if up.no_restart {
        argv.push("--no-restart".to_string());
    }
    if up.strict_config {
        argv.push("--strict-config".to_string());
    }
    if up.same_identity {
        argv.push("--same-identity".to_string());
    }
    if up.official_write {
        argv.push("--official-write".to_string());
    }
    if let Some(ref addr) = up.official_pg_addr {
        argv.extend(["--official-pg-addr".to_string(), addr.clone()]);
    }
    if let Some(ref cert) = up.conf_auth_cert {
        argv.extend(["--conf-auth-cert".to_string(), cert.display().to_string()]);
    }
    if up.dev_auth {
        argv.push("--dev-auth".to_string());
    }
    if up.observability {
        argv.push("--observability".to_string());
    }
    if !up.bind.is_empty() && up.bind != "127.0.0.1" {
        argv.extend(["--bind".to_string(), up.bind.clone()]);
    }
    if let Some(ref te) = up.token_env {
        argv.extend(["--token-env".to_string(), te.clone()]);
    } else if let Some(ref tf) = up.token_file {
        argv.extend(["--token-file".to_string(), tf.display().to_string()]);
    }
    argv
}

fn reload_live_stack_with_target(computed: &ComputedPlan) -> Result<(), PlanGateError> {
    // [CANTON-NOTE: INVARIANT] RT-016: re-verify pinned artifacts BEFORE stopping the running
    // stack so any post-snapshot disk tamper aborts with `EXIT_MISMATCH` and zero downtime.
    verify_pinned_target_unchanged(computed)?;

    let down = DownArgs {
        name: None,
        state_dir: Some(computed.state_dir.clone()),
        timeout_secs: DEFAULT_SHUTDOWN_TIMEOUT_SECS,
        clean_files: false,
        verbose: false,
    };
    let mut sink = io::sink();
    cmd_down_with_writer(&down, &mut sink)
        .map_err(|e| PlanGateError::ApplyFailed(format!("stop running stack: {e}")))?;

    let sock = socket_path(&computed.state_dir);
    let stop_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < stop_deadline
        && (sock.exists() || is_instance_alive(&computed.state_dir))
    {
        std::thread::sleep(Duration::from_millis(50));
    }

    // Re-verify once more immediately prior to `daemon up -d` spawn.
    verify_pinned_target_unchanged(computed)?;

    let exe = std::env::current_exe()
        .map_err(|e| PlanGateError::ApplyFailed(format!("locate canton-rs binary: {e}")))?;
    let argv = build_reload_up_argv(computed);
    let mut cmd = Command::new(&exe);
    cmd.args(&argv)
        .env("CANTON_RS_DETACH_TIMEOUT_SECS", "120")
        .stdin(Stdio::null());
    if let Some(ref pg) = computed.target_up_args.pg_url {
        cmd.env("CANTON_RS_DAEMON_PG_URL", pg);
    } else {
        cmd.env_remove("CANTON_RS_DAEMON_PG_URL");
    }

    let out = cmd
        .output()
        .map_err(|e| PlanGateError::ApplyFailed(format!("spawn daemon up: {e}")))?;
    if !out.status.success() {
        let stderr = redact_secret_url(String::from_utf8_lossy(&out.stderr).trim());
        return Err(PlanGateError::ApplyFailed(format!(
            "daemon up failed ({}): {stderr}",
            out.status
        )));
    }
    Ok(())
}

fn verify_live_readyz(
    computed: &ComputedPlan,
    active_recipe: Option<&DaemonRecipe>,
    args: &DaemonApplyArgs,
) -> Result<(), PlanGateError> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut last_err = "no endpoints reported ready".to_string();
    while Instant::now() < deadline {
        match collect_daemon_status(&computed.state_dir) {
            Ok(status) => {
                let core_eps: Vec<(
                    &String,
                    &crate::commands::supervisor::status::EndpointStatus,
                )> = status
                    .endpoints
                    .iter()
                    .filter(|(k, _)| {
                        k.ends_with(".public") || k.ends_with(".admin") || k.ends_with(".json")
                    })
                    .collect();
                if !core_eps.is_empty()
                    && core_eps.iter().all(|(_, ep)| ep.state == EndpointState::Up)
                {
                    if let Some(rec) = active_recipe {
                        if let Ok(mut nodes) = resolve_control_nodes(rec, &status.endpoints) {
                            let tok = ExplicitTokenArgs {
                                token_env: args.token_env.as_deref().or(rec.token_env.as_deref()),
                                token_file: args
                                    .token_file
                                    .as_deref()
                                    .or(rec.token_file.as_deref()),
                            };
                            if let Err(tok_err) =
                                attach_participant_tokens(&computed.state_dir, &mut nodes, &tok)
                            {
                                last_err =
                                    format!("attach participant tokens for /readyz: {tok_err}");
                                std::thread::sleep(Duration::from_millis(200));
                                continue;
                            }
                            let mut all_ready = true;
                            for n in nodes.iter().filter(|n| n.role == ControlRole::Participant) {
                                match json_http::call_with_token(
                                    &n.target.host,
                                    n.target.port,
                                    "GET",
                                    "/readyz",
                                    None,
                                    n.token.as_deref(),
                                ) {
                                    Ok((200, _)) => {}
                                    Ok((code, _)) => {
                                        all_ready = false;
                                        last_err = format!(
                                            "participant {} /readyz returned HTTP {code}",
                                            n.name
                                        );
                                    }
                                    Err(e) => {
                                        all_ready = false;
                                        last_err =
                                            format!("participant {} /readyz error: {e}", n.name);
                                    }
                                }
                            }
                            if all_ready {
                                return Ok(());
                            }
                        } else {
                            return Ok(());
                        }
                    } else {
                        return Ok(());
                    }
                } else {
                    let down: Vec<String> = core_eps
                        .iter()
                        .filter(|(_, ep)| ep.state != EndpointState::Up)
                        .map(|(k, ep)| format!("{k}={}", ep.state.as_str()))
                        .collect();
                    last_err = format!("endpoints not ready: {}", down.join(", "));
                }
            }
            Err(e) => {
                last_err = e;
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(PlanGateError::ReadyzFailed(last_err))
}

fn record_audit_entry(
    state_dir: &Path,
    doc: &PlanDocument,
    snap_path: Option<&Path>,
    snap_sha256: Option<&str>,
    outcome: &str,
) -> Result<PathBuf, PlanGateError> {
    let audit_path = state_dir.join(PLAN_AUDIT_FILE);
    let entry = PlanAuditEntry {
        schema: PLAN_AUDIT_SCHEMA.to_string(),
        plan_hash: doc.plan_hash.clone(),
        operator_uid: current_operator_uid(),
        risk_level: doc.risk_level,
        pre_snapshot_path: snap_path.map(|p| p.display().to_string()),
        pre_snapshot_sha256: snap_sha256.map(String::from),
        outcome: outcome.to_string(),
        timestamp_unix_secs: now_unix_secs(),
        change_count: doc.diff.len(),
    };
    let line =
        serde_json::to_string(&entry).map_err(|e| PlanGateError::Serialization(e.to_string()))?;
    append_audit_line_0600(&audit_path, &line)?;
    Ok(audit_path)
}

/// Implements `canton-rs daemon apply --plan-hash <64-hex>`.
pub fn cmd_daemon_apply(args: DaemonApplyArgs) -> Result<(), String> {
    // 0. Strict 64-lowercase-hex validation (malformed -> EXIT_PREFLIGHT = 2).
    validate_plan_hash_format(&args.plan_hash).map_err(PlanGateError::into_cli_error)?;

    let now = now_unix_secs();

    // 1. Validate `--plan-file` hash match, canonical integrity, and TTL BEFORE any snapshot/mutation.
    if let Some(ref pf) = args.plan_file {
        validate_plan_file(pf, &args.plan_hash, now).map_err(PlanGateError::into_cli_error)?;
    }

    // 2. Step 1 (TOCTOU Drift Prevention): recompute live plan at apply time.
    let input = PlanInput::from(&args);
    let computed = compute_plan(&input, now).map_err(PlanGateError::into_cli_error)?;
    if computed.doc.plan_hash != args.plan_hash {
        return Err(PlanGateError::PlanHashMismatch {
            expected: args.plan_hash,
            actual: computed.doc.plan_hash,
        }
        .into_cli_error());
    }

    // 3. Step 3 (Blocked LSU / Serial Guard): fail closed even when plan_hash matches.
    if computed.doc.blocked {
        return Err(
            PlanGateError::PlanBlocked(computed.doc.block_reasons.join("; ")).into_cli_error(),
        );
    }

    // 4. Step 4 (Pre-Apply Snapshot Policy): refuse opt-out on CRITICAL/LSU or HIGH DAR SCU.
    if args.no_pre_snapshot_i_understand_risk {
        if let Some(reason) = forbids_skipping_pre_snapshot(&computed.doc.diff, args.lsu_target_pv)
        {
            return Err(PlanGateError::SnapshotOptOutForbidden(reason).into_cli_error());
        }
    }

    let (pre_snap_path, pre_snap_sha) =
        if computed.live_state.instance_running && !args.no_pre_snapshot_i_understand_risk {
            let (p, sha) =
                take_pre_apply_snapshot(&computed, &args).map_err(PlanGateError::into_cli_error)?;
            (Some(p), Some(sha))
        } else {
            (None, None)
        };

    let rollback_cmd = format_rollback_command(
        computed.eff_instance_name.as_deref(),
        &computed.state_dir,
        pre_snap_path.as_deref(),
    );

    // 5. Step 5 (Apply + Readyz + Audit Log).
    let needs_restart = computed.doc.diff.iter().any(|i| i.requires_restart);
    let has_dar_changes = computed.doc.diff.iter().any(|i| {
        matches!(
            i.category,
            ChangeCategory::NewDarUpload | ChangeCategory::DarPackageUpgrade
        )
    });

    let outcome = if computed.live_state.instance_running {
        let mut active_recipe = computed.baseline_recipe.clone();
        let apply_res: Result<(), PlanGateError> = if needs_restart {
            reload_live_stack_with_target(&computed).and_then(|()| {
                // Re-read `daemon.recipe.json` after reload so new services/ports/tokens are used.
                if let Ok(reloaded) = read_daemon_recipe(&computed.state_dir) {
                    active_recipe = Some(reloaded);
                }
                if has_dar_changes {
                    hot_upload_dars_to_participants(&computed, active_recipe.as_ref(), &args)?;
                }
                Ok(())
            })
        } else if has_dar_changes {
            hot_upload_dars_to_participants(&computed, active_recipe.as_ref(), &args)
                .and_then(|()| persist_updated_manifest_files(&computed))
        } else {
            persist_updated_manifest_files(&computed)
        };

        if let Err(err) = apply_res {
            let audit_note = match record_audit_entry(
                &computed.state_dir,
                &computed.doc,
                pre_snap_path.as_deref(),
                pre_snap_sha.as_deref(),
                "failed_apply",
            ) {
                Ok(_) => String::new(),
                Err(audit_err) => format!("\nAudit log warning: {audit_err}"),
            };
            let hint = rollback_cmd
                .as_deref()
                .map(|c| format!("\nRollback with: {c}"))
                .unwrap_or_default();
            return Err(exit_with_message(
                err.exit_code(),
                format!("{err}{hint}{audit_note}"),
            ));
        }

        if let Err(err) = verify_live_readyz(&computed, active_recipe.as_ref(), &args) {
            let audit_note = match record_audit_entry(
                &computed.state_dir,
                &computed.doc,
                pre_snap_path.as_deref(),
                pre_snap_sha.as_deref(),
                "failed_readyz",
            ) {
                Ok(_) => String::new(),
                Err(audit_err) => format!("\nAudit log warning: {audit_err}"),
            };
            let hint = rollback_cmd
                .as_deref()
                .map(|c| format!("\nRollback with: {c}"))
                .unwrap_or_default();
            return Err(exit_with_message(
                err.exit_code(),
                format!("{err}{hint}{audit_note}"),
            ));
        }
        "applied".to_string()
    } else {
        if computed.state_dir.is_dir() {
            persist_updated_manifest_files(&computed).map_err(PlanGateError::into_cli_error)?;
        }
        "applied_offline".to_string()
    };

    let audit_path = record_audit_entry(
        &computed.state_dir,
        &computed.doc,
        pre_snap_path.as_deref(),
        pre_snap_sha.as_deref(),
        &outcome,
    )
    .map_err(PlanGateError::into_cli_error)?;

    let report = ApplyReport {
        schema: APPLY_JSON_SCHEMA.to_string(),
        plan_hash: computed.doc.plan_hash,
        risk_level: computed.doc.risk_level,
        outcome,
        applied_changes: computed.doc.diff.len(),
        pre_snapshot_path: pre_snap_path.map(|p| p.display().to_string()),
        pre_snapshot_sha256: pre_snap_sha,
        audit_log_path: audit_path.display().to_string(),
        rollback_command: rollback_cmd,
    };

    match args.format {
        StatusFormatArg::Json => {
            let encoded = serde_json::to_string_pretty(&report)
                .map_err(|e| PlanGateError::Serialization(e.to_string()).into_cli_error())?;
            println!("{encoded}");
        }
        StatusFormatArg::Text => {
            println!(
                "Applied plan {} (risk={}, outcome={}, changes={}).",
                report.plan_hash, report.risk_level, report.outcome, report.applied_changes
            );
            if let Some(ref snap) = report.pre_snapshot_path {
                println!(
                    "  pre_snapshot : {snap} (sha256={})",
                    report.pre_snapshot_sha256.as_deref().unwrap_or("-")
                );
            }
            println!("  audit_log    : {}", report.audit_log_path);
        }
    }

    Ok(())
}
