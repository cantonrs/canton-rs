//! Immutable `.simrun/1` execution records and `simulate list|show|rerun` subcommands (`S-SIM-011`).
//!
//! [CANTON-NOTE: INVARIANT]
//! - `record`: atomically stages a `.simrun/1` bundle with `0700` dir / `0600` file permissions,
//!   default contract payload redaction (`RR-06`), and sorted `BTreeMap` `SHA256SUMS`.
//! - `list`: scans a directory with zero index file, ignoring `.tmp*`, symlinks, and incomplete runs.
//! - `show`: strictly verifies `SHA256SUMS` offline (`0` HTTP calls, `exit 3` on tampering) and
//!   renders `report.json` (`RR-01`, `RR-02`).
//! - `rerun`: verifies `SHA256SUMS` (`exit 3`), rejects redacted inputs (`exit 2`), guards live
//!   instance `ledgerEnd` + `acsDigest` BEFORE calling `/_simulate` (`exit 2`, `RR-05`), diffs
//!   canonical reports (`exit 0` on `Same`, `exit 3` on `Diff`, or writes a new immutable bundle
//!   and exits `0` with `--update`).

pub mod redact;
pub mod rerun;
pub mod store;

use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use serde_json::{json, Value as Json};

use crate::commands::exit_code::{
    decode_exit, exit_with_message, silent_exit, EXIT_INTERNAL, EXIT_MISMATCH, EXIT_PREFLIGHT,
};
use crate::commands::json_http;
use crate::commands::simulate::{
    attach_visibility_matrix_with_endpoint, canonicalize_json, render_report_json,
    render_report_text, scrub_and_truncate, SimulateFormatArg, SimulationReport,
};
use crate::commands::supervisor::creds::ExplicitTokenArgs;
use crate::commands::supervisor::query::{
    resolve_query_auth, resolve_query_endpoint, EndpointTarget,
};
use crate::commands::supervisor::registry::{resolve_target_state_dir, validate_instance_name};

use self::redact::{canonical_json_sha256, RedactionContext};
use self::rerun::{
    capture_live_instance_snapshot, check_base_state_match, current_canton_rs_commit,
    diff_manifests, diff_reports, extract_parties_from_input, extract_traffic_params,
    fetch_live_base_state, fetch_supplementary_metadata, JsonDiffEntry, ManifestDiffEntry,
};
use self::store::{
    list_simruns, load_and_verify_simrun, now_utc_timestamps, strip_trailing_separators,
    write_simrun_bundle, BaseStateRef, PayloadMode, SimRunError, SimRunExtras, SimRunManifest,
    WriteBundleSpec, SIMRUN_FORMAT_VERSION,
};

/// Subcommands under `canton-rs simulate` (`S-SIM-011`).
#[derive(Subcommand, Debug, Clone)]
pub enum SimulateSubcommand {
    /// List recorded `.simrun/1` bundles without an index file (`S-SIM-011`).
    List(SimulateListArgs),

    /// Verify `SHA256SUMS` and display a recorded `.simrun/1` report offline (`S-SIM-011`).
    Show(SimulateShowArgs),

    /// Re-run a recorded `.simrun/1` simulation against its base state and compare results (`S-SIM-011`).
    Rerun(SimulateRerunArgs),
}

/// CLI arguments for `canton-rs simulate list [DIR]`.
#[derive(Args, Debug, Clone)]
pub struct SimulateListArgs {
    /// Directory containing `.simrun` bundles (defaults to `<state-dir>/simruns/`).
    pub dir: Option<PathBuf>,

    /// Named supervisor instance whose `<state-dir>/simruns/` directory to list.
    #[arg(long)]
    pub name: Option<String>,

    /// Explicit supervisor state directory whose `simruns/` subdirectory to list.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Output format (`text` or `json`).
    #[arg(long, value_enum, default_value_t = SimulateFormatArg::Text)]
    pub format: SimulateFormatArg,
}

/// CLI arguments for `canton-rs simulate show <RUN>`.
#[derive(Args, Debug, Clone)]
pub struct SimulateShowArgs {
    /// Path to a `.simrun` bundle directory.
    pub run: PathBuf,

    /// Output format (`text` or `json`).
    #[arg(long, value_enum, default_value_t = SimulateFormatArg::Text)]
    pub format: SimulateFormatArg,
}

/// CLI arguments for `canton-rs simulate rerun <RUN>`.
#[derive(Args, Debug, Clone)]
pub struct SimulateRerunArgs {
    /// Path to a `.simrun` bundle directory.
    pub run: PathBuf,

    /// Named supervisor instance registered via `canton-rs daemon` (`S-DX-003`).
    #[arg(long)]
    pub name: Option<String>,

    /// Explicit supervisor state directory (cannot be combined with `--name`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Target participant service name within the instance (e.g. `participant1`).
    #[arg(long)]
    pub participant: Option<String>,

    /// Explicit Participant Ledger JSON API base URL (`http://<host>:<port>`).
    #[arg(long)]
    pub url: Option<String>,

    /// Path to snapshot bundle (`S-DX-004`) used to fork and rerun a snapshot-based `.simrun/1` record (`S-SIM-009`).
    #[arg(long, value_name = "PATH")]
    pub snapshot: Option<PathBuf>,

    /// Read bearer JWT from a file path (mutually exclusive with `--token-env`).
    #[arg(long)]
    pub token_file: Option<PathBuf>,

    /// Read bearer JWT from an environment variable (mutually exclusive with `--token-file`).
    #[arg(long)]
    pub token_env: Option<String>,

    /// Accept detected differences by writing a new immutable `.simrun` bundle (original untouched).
    #[arg(long, default_value_t = false)]
    pub update: bool,

    /// Output format (`text` or `json`).
    #[arg(long, value_enum, default_value_t = SimulateFormatArg::Text)]
    pub format: SimulateFormatArg,
}

/// Context passed from `canton-rs simulate --record` to persist an immutable `.simrun/1` bundle.
pub struct RecordRunSpec<'a> {
    pub record_dir: PathBuf,
    pub include_payload: bool,
    pub instance_label: String,
    pub endpoint: &'a EndpointTarget,
    pub token: Option<&'a str>,
    pub raw_input: &'a Json,
    pub report: &'a SimulationReport,
}

/// Context passed from `canton-rs simulate --from-snapshot ... --record <DIR>` to persist an
/// immutable snapshot-based `.simrun/1` bundle (including optional `steps.jsonl`).
pub struct RecordSnapshotRunSpec<'a> {
    pub record_dir: PathBuf,
    pub include_payload: bool,
    pub snapshot_sha256: String,
    pub endpoint: &'a EndpointTarget,
    pub token: Option<&'a str>,
    pub raw_input: &'a Json,
    pub raw_steps: Option<&'a [Json]>,
    pub report: &'a SimulationReport,
}

pub(crate) fn map_simrun_err(err: SimRunError, token: Option<&str>) -> String {
    let code = match err {
        SimRunError::Integrity(_) => EXIT_MISMATCH,
        SimRunError::Preflight(_) => EXIT_PREFLIGHT,
        SimRunError::Io(_) => EXIT_INTERNAL,
    };
    let clean = scrub_and_truncate(&err.to_string(), token);
    exit_with_message(code, clean)
}

fn ensure_exit(err: String, code: i32, token: Option<&str>) -> String {
    let (_existing, decoded) = decode_exit(&err);
    let clean = scrub_and_truncate(decoded.unwrap_or(&err), token);
    exit_with_message(code, clean)
}

/// Resolves the target `simruns` directory for `simulate --record [DIR]` BEFORE any HTTP request.
pub fn resolve_record_dir(
    record_opt: Option<&str>,
    url: Option<&str>,
    name: Option<&str>,
    state_dir: Option<&Path>,
) -> Result<Option<PathBuf>, String> {
    let Some(raw) = record_opt else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    let dir = if !trimmed.is_empty() {
        strip_trailing_separators(Path::new(trimmed))
    } else {
        if url.is_some() && name.is_none() && state_dir.is_none() {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "--record requires an explicit directory path when using --url without --name or --state-dir",
            ));
        }
        let resolved_state = resolve_target_state_dir(name, state_dir)
            .map_err(|e| ensure_exit(e, EXIT_PREFLIGHT, None))?;
        resolved_state.join("simruns")
    };
    // [CANTON-NOTE: DEFENSIVE] Reject symlinked ancestors or symlinked/non-directory `--record` targets
    // before any HTTP call (`RT-044`).
    store::reject_symlink_ancestors(&dir).map_err(|e| map_simrun_err(e, None))?;
    if let Ok(meta) = std::fs::symlink_metadata(&dir) {
        if meta.file_type().is_symlink() {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("refusing symlinked simruns directory {}", dir.display()),
            ));
        }
        if !meta.is_dir() {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("simruns path {} is not a directory", dir.display()),
            ));
        }
    }
    Ok(Some(dir))
}

/// Extracts optional Stage 4 `trace.json` and `visibility.json` companion payloads from
/// [`SimulationReport`] (applying per-bundle salted redaction when `redactor` is `Some`).
fn extract_stage4_extras(
    report: &SimulationReport,
    redactor: Option<&RedactionContext>,
) -> SimRunExtras {
    let trace = report
        .trace
        .as_ref()
        .or_else(|| report.extra.get("trace"))
        .filter(|v| !v.is_null())
        .map(|v| match redactor {
            Some(ctx) => ctx.redact_json_value(v),
            None => canonicalize_json(v.clone()),
        });
    let visibility = report
        .visibility
        .as_ref()
        .or_else(|| report.extra.get("visibility"))
        .filter(|v| !v.is_null())
        .map(|v| match redactor {
            Some(ctx) => ctx.redact_json_value(v),
            None => canonicalize_json(v.clone()),
        });
    SimRunExtras {
        trace,
        visibility,
        steps: None,
    }
}

/// Applies per-bundle salted payload redaction to a [`SimulationReport`] when `redactor` is `Some`.
fn prepare_report_for_storage(
    report: &SimulationReport,
    redactor: Option<&RedactionContext>,
) -> Result<SimulationReport, String> {
    let Some(ctx) = redactor else {
        return Ok(report.clone());
    };
    let raw = serde_json::to_value(report).map_err(|e| format!("serialize report: {e}"))?;
    let redacted = ctx.redact_json_value(&raw);
    serde_json::from_value(redacted).map_err(|e| format!("deserialize redacted report: {e}"))
}

/// Captures base state + metadata and atomically writes an immutable `.simrun/1` bundle.
pub fn record_simulation_run(spec: &RecordRunSpec<'_>) -> Result<(String, PathBuf), String> {
    let live = capture_live_instance_snapshot(spec.endpoint, spec.token, spec.raw_input)
        .map_err(|e| ensure_exit(e, EXIT_INTERNAL, spec.token))?;

    let (created_at, compact_ts) = now_utc_timestamps();
    let payload_mode = if spec.include_payload {
        PayloadMode::Included
    } else {
        PayloadMode::Redacted
    };

    // [CANTON-NOTE: DEFENSIVE] RT-024: generate a single ephemeral 256-bit OsRng redaction key
    // per bundle in memory and drop it once the bundle is serialized (never reused across bundles).
    let redactor = (!spec.include_payload).then(RedactionContext::new_random);
    let stored_input = match redactor.as_ref() {
        Some(ctx) => ctx.redact_json_value(spec.raw_input),
        None => canonicalize_json(spec.raw_input.clone()),
    };
    let stored_report = prepare_report_for_storage(spec.report, redactor.as_ref())
        .map_err(|e| ensure_exit(e, EXIT_INTERNAL, spec.token))?;
    let extras = extract_stage4_extras(spec.report, redactor.as_ref());

    let hints = spec
        .raw_input
        .get("estimateTrafficCost")
        .map(|v| canonicalize_json(v.clone()));
    let traffic_params = extract_traffic_params(spec.report);

    let manifest = SimRunManifest {
        base_state: BaseStateRef::Instance {
            acs_digest: live.acs_digest,
            instance: spec.instance_label.clone(),
            ledger_end: live.ledger_end,
        },
        canton_rs_commit: current_canton_rs_commit(),
        created_at,
        dar_sha256: live.dar_sha256,
        format_version: SIMRUN_FORMAT_VERSION.to_string(),
        hints,
        mode: "instance".to_string(),
        party_mapping: live.party_mapping,
        payload: payload_mode,
        traffic_params,
    };

    let write_spec = WriteBundleSpec {
        parent_dir: spec.record_dir.clone(),
        input_hash_hex: canonical_json_sha256(spec.raw_input),
        manifest,
        input: stored_input,
        report: stored_report,
        extras,
    };
    write_simrun_bundle(&write_spec, &compact_ts).map_err(|e| map_simrun_err(e, spec.token))
}

/// Captures snapshot-fork metadata (including optional redacted/raw `steps.jsonl`) and atomically
/// writes an immutable `.simrun/1` bundle with `baseState: {"snapshot": sha256}`.
pub fn record_snapshot_simulation_run(
    spec: &RecordSnapshotRunSpec<'_>,
) -> Result<(String, PathBuf), String> {
    let (dar_sha256, party_mapping) =
        fetch_supplementary_metadata(spec.endpoint, spec.token, spec.raw_input);
    let (created_at, compact_ts) = now_utc_timestamps();
    let payload_mode = if spec.include_payload {
        PayloadMode::Included
    } else {
        PayloadMode::Redacted
    };

    // [CANTON-NOTE: DEFENSIVE] RT-024 + RR-06: use one ephemeral 256-bit OsRng salt per bundle
    // across `input.json`, `steps.jsonl`, `report.json`, `trace.json`, and `visibility.json`.
    let redactor = (!spec.include_payload).then(RedactionContext::new_random);
    let stored_input = match redactor.as_ref() {
        Some(ctx) => ctx.redact_json_value(spec.raw_input),
        None => canonicalize_json(spec.raw_input.clone()),
    };
    let stored_report = prepare_report_for_storage(spec.report, redactor.as_ref())
        .map_err(|e| ensure_exit(e, EXIT_INTERNAL, spec.token))?;
    let mut extras = extract_stage4_extras(spec.report, redactor.as_ref());
    extras.steps = spec.raw_steps.filter(|s| !s.is_empty()).map(|steps| {
        steps
            .iter()
            .map(|step| match redactor.as_ref() {
                Some(ctx) => ctx.redact_json_value(step),
                None => canonicalize_json(step.clone()),
            })
            .collect()
    });

    let hints = spec
        .raw_input
        .get("estimateTrafficCost")
        .map(|v| canonicalize_json(v.clone()));
    let traffic_params = extract_traffic_params(spec.report);

    let manifest = SimRunManifest {
        base_state: BaseStateRef::Snapshot {
            snapshot: spec.snapshot_sha256.clone(),
        },
        canton_rs_commit: current_canton_rs_commit(),
        created_at,
        dar_sha256,
        format_version: SIMRUN_FORMAT_VERSION.to_string(),
        hints,
        mode: "snapshot".to_string(),
        party_mapping,
        payload: payload_mode,
        traffic_params,
    };

    let write_spec = WriteBundleSpec {
        parent_dir: spec.record_dir.clone(),
        input_hash_hex: canonical_json_sha256(spec.raw_input),
        manifest,
        input: stored_input,
        report: stored_report,
        extras,
    };
    write_simrun_bundle(&write_spec, &compact_ts).map_err(|e| map_simrun_err(e, spec.token))
}

/// Dispatches `canton-rs simulate list|show|rerun`.
pub fn execute_simulate_subcommand(sub: SimulateSubcommand) -> Result<(), String> {
    match sub {
        SimulateSubcommand::List(args) => execute_simulate_list(args),
        SimulateSubcommand::Show(args) => execute_simulate_show(args),
        SimulateSubcommand::Rerun(args) => execute_simulate_rerun(args),
    }
}

/// Executes `canton-rs simulate list [DIR] [--format text|json]`.
pub fn execute_simulate_list(args: SimulateListArgs) -> Result<(), String> {
    if args.name.is_some() && args.state_dir.is_some() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "cannot combine --name with --state-dir",
        ));
    }
    let dir = match args.dir {
        Some(explicit) => explicit,
        None => {
            let state = resolve_target_state_dir(args.name.as_deref(), args.state_dir.as_deref())
                .map_err(|e| ensure_exit(e, EXIT_PREFLIGHT, None))?;
            state.join("simruns")
        }
    };

    let entries = list_simruns(&dir).map_err(|e| map_simrun_err(e, None))?;

    match args.format {
        SimulateFormatArg::Json => {
            let doc = canonicalize_json(json!({
                "dir": dir.display().to_string(),
                "runs": entries,
            }));
            let rendered = serde_json::to_string_pretty(&doc)
                .map_err(|e| ensure_exit(e.to_string(), EXIT_INTERNAL, None))?;
            println!("{rendered}");
        }
        SimulateFormatArg::Text => {
            if entries.is_empty() {
                println!("(no simruns found in {})", dir.display());
            } else {
                println!(
                    "{:<34}  {:<20}  {:<8}  {:<10}  BASE_STATE",
                    "ID", "CREATED_AT", "OUTCOME", "TOTAL_COST"
                );
                for row in &entries {
                    let cost = row
                        .total_cost
                        .map_or_else(|| "-".to_string(), |c| c.to_string());
                    println!(
                        "{:<34}  {:<20}  {:<8}  {:<10}  {}",
                        row.id,
                        row.created_at,
                        row.outcome,
                        cost,
                        row.base_state.summary()
                    );
                }
            }
        }
    }
    Ok(())
}

/// Executes `canton-rs simulate show <RUN> [--format text|json]` strictly offline (`0` HTTP calls).
pub fn execute_simulate_show(args: SimulateShowArgs) -> Result<(), String> {
    let verified = load_and_verify_simrun(&args.run).map_err(|e| map_simrun_err(e, None))?;
    let mut report = verified.report;
    if report.trace.is_none() {
        report.trace = verified.trace;
    }
    if report.visibility.is_none() {
        report.visibility = verified.visibility;
    }
    match args.format {
        SimulateFormatArg::Json => {
            let rendered =
                render_report_json(&report).map_err(|e| ensure_exit(e, EXIT_INTERNAL, None))?;
            println!("{rendered}");
        }
        SimulateFormatArg::Text => {
            print!("{}", render_report_text(&report));
        }
    }
    Ok(())
}

fn render_rerun_text(
    run_id: &str,
    status: &str,
    diffs: &[JsonDiffEntry],
    manifest_diffs: &[ManifestDiffEntry],
    new_run: Option<&Path>,
) -> String {
    let mut out = String::new();
    out.push_str(&format!("Rerun   : {run_id}\n"));
    out.push_str(&format!("Status  : {status}\n"));
    if let Some(path) = new_run {
        out.push_str(&format!("NewRun  : {}\n", path.display()));
    }
    if !manifest_diffs.is_empty() {
        out.push_str("Manifest Diffs:\n");
        for md in manifest_diffs {
            out.push_str(&format!("  - {}: {} -> {}\n", md.field, md.old, md.new));
        }
    }
    if !diffs.is_empty() {
        out.push_str(&format!("Report Diffs ({}):\n", diffs.len()));
        for d in diffs {
            out.push_str(&format!("  - {}: old={}  new={}\n", d.path, d.old, d.new));
        }
    }
    out
}

/// Executes `canton-rs simulate rerun <RUN> [...]` (`RR-03`, `RR-04`, `RR-05`, `RR-09`).
pub fn execute_simulate_rerun(args: SimulateRerunArgs) -> Result<(), String> {
    if args.name.is_some() && args.state_dir.is_some() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "cannot combine --name with --state-dir",
        ));
    }
    if args.snapshot.is_some()
        && (args.name.is_some() || args.state_dir.is_some() || args.url.is_some())
    {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "cannot combine --snapshot with --name, --state-dir, or --url",
        ));
    }

    // Step 1: Strictly verify SHA256SUMS BEFORE any network call or fork (`RR-02`, `AC-SIM11-4`).
    let verified = load_and_verify_simrun(&args.run).map_err(|e| map_simrun_err(e, None))?;

    // Step 2: Refuse redacted inputs loudly BEFORE any network call or fork (`AC-SIM11-4`).
    if verified.manifest.payload == PayloadMode::Redacted {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "cannot rerun '{}': input.json has redacted contract payloads; re-record with --include-payload to enable rerun",
                verified.id
            ),
        ));
    }

    // Step 3..5: Branch on snapshot-fork rerun (`--snapshot`) vs live endpoint rerun.
    let (new_report, live_base_for_update, dar_sha256, party_mapping, token_for_scrub) =
        if let Some(ref snapshot_path) = args.snapshot {
            let BaseStateRef::Snapshot {
                snapshot: ref expected_sha,
            } = verified.manifest.base_state
            else {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    format!(
                        "cannot use --snapshot when rerunning instance-based simrun '{}'",
                        verified.id
                    ),
                ));
            };
            // [CANTON-NOTE: INVARIANT] RT-040: single `O_NOFOLLOW` open + SHA-256 verification +
            // tar unpack on the same FD; `expected_snapshot_sha256` mismatch fails with `EXIT_PREFLIGHT`
            // BEFORE creating any temp dir or extracting any files.
            let attach_vis = verified.visibility.is_some() || verified.report.visibility.is_some();
            let steps_slice = verified.steps.as_deref().unwrap_or(&[]);
            let outcome = crate::commands::simulate_fork::run_snapshot_fork_simulation(
                &crate::commands::simulate_fork::ForkSimSpec {
                    snapshot_path,
                    expected_snapshot_sha256: Some(expected_sha.as_str()),
                    participant: args.participant.as_deref(),
                    token_env: args.token_env.as_deref(),
                    token_file: args.token_file.as_deref(),
                    payload: &verified.input,
                    steps: steps_slice,
                    attach_visibility: attach_vis,
                    record_dir: None,
                    include_payload: true,
                },
            )?;
            (
                outcome.report,
                BaseStateRef::Snapshot {
                    snapshot: outcome.snapshot_sha256,
                },
                outcome.dar_sha256,
                outcome.party_mapping,
                None,
            )
        } else {
            // Live endpoint rerun path (`RT-022`: NEVER trust URL or path-like `baseState.instance`).
            let (eff_url, eff_name, eff_state_dir): (
                Option<String>,
                Option<String>,
                Option<PathBuf>,
            ) = if args.url.is_none() && args.name.is_none() && args.state_dir.is_none() {
                if args.token_env.is_some() || args.token_file.is_some() {
                    return Err(exit_with_message(
                        EXIT_PREFLIGHT,
                        "refusing to send --token-env/--token-file credentials to an implicit target from bundle manifest; pass an explicit --url, --name, or --state-dir",
                    ));
                }
                match &verified.manifest.base_state {
                    BaseStateRef::Instance { instance, .. } => {
                        if !instance.contains("://")
                            && !instance.contains('/')
                            && !instance.contains('\\')
                            && validate_instance_name(instance).is_ok()
                        {
                            (None, Some(instance.clone()), None)
                        } else {
                            return Err(exit_with_message(
                                EXIT_PREFLIGHT,
                                format!(
                                    "refusing to auto-target untrusted URL/path baseState.instance '{}' from bundle manifest; pass an explicit --url, --name, or --state-dir",
                                    instance
                                ),
                            ));
                        }
                    }
                    BaseStateRef::Snapshot { .. } => {
                        return Err(exit_with_message(
                            EXIT_PREFLIGHT,
                            "snapshot-based simrun rerun requires --snapshot <PATH> (or explicit --url, --name, or --state-dir)",
                        ));
                    }
                }
            } else {
                (args.url.clone(), args.name.clone(), args.state_dir.clone())
            };

            let resolved = resolve_query_endpoint(
                eff_url.as_deref(),
                eff_name.as_deref(),
                eff_state_dir.as_deref(),
                args.participant.as_deref(),
            )
            .map_err(|e| ensure_exit(e, EXIT_PREFLIGHT, None))?;

            let auth = resolve_query_auth(
                &resolved,
                eff_url.as_deref(),
                eff_name.as_deref(),
                eff_state_dir.as_deref(),
                ExplicitTokenArgs {
                    token_env: args.token_env.as_deref(),
                    token_file: args.token_file.as_deref(),
                },
            )
            .map_err(|e| ensure_exit(e, EXIT_PREFLIGHT, None))?;

            let token_owned = auth.map(|a| a.token);
            let token = token_owned.as_deref();
            let ep = &resolved.target;

            // Guard live instance `ledgerEnd` + normalized `acsDigest` BEFORE `/_simulate` (`RR-05`).
            let mut live_base = verified.manifest.base_state.clone();
            if let BaseStateRef::Instance { ref instance, .. } = verified.manifest.base_state {
                let fallback_parties = extract_parties_from_input(&verified.input);
                let (live_ledger_end, live_acs_digest) =
                    fetch_live_base_state(ep, token, &fallback_parties)
                        .map_err(|e| ensure_exit(e, EXIT_INTERNAL, token))?;
                if let Err(msg) = check_base_state_match(
                    &verified.manifest.base_state,
                    live_ledger_end,
                    &live_acs_digest,
                ) {
                    return Err(exit_with_message(EXIT_PREFLIGHT, msg));
                }
                live_base = BaseStateRef::Instance {
                    acs_digest: live_acs_digest,
                    instance: instance.clone(),
                    ledger_end: live_ledger_end,
                };
            }

            // Execute `POST /_simulate` with the verified unredacted `input.json`.
            let (status, resp_json) = json_http::call_json_with_token(
                &ep.host,
                ep.port,
                "POST",
                "/_simulate",
                Some(&verified.input),
                token,
            )
            .map_err(|e| {
                ensure_exit(
                    format!("POST {}/_simulate failed: {e}", ep.base_url),
                    EXIT_INTERNAL,
                    token,
                )
            })?;

            if status != 200 {
                let exit_code = if status == 400 {
                    EXIT_PREFLIGHT
                } else {
                    EXIT_INTERNAL
                };
                let cause = json_http::error_cause(&resp_json);
                return Err(ensure_exit(
                    format!(
                        "POST {}/_simulate returned HTTP {status}: {cause}",
                        ep.base_url
                    ),
                    exit_code,
                    token,
                ));
            }

            let mut report: SimulationReport = serde_json::from_value(resp_json).map_err(|e| {
                ensure_exit(
                    format!(
                        "invalid response schema from POST {}/_simulate: {e}",
                        ep.base_url
                    ),
                    EXIT_INTERNAL,
                    token,
                )
            })?;
            if (verified.visibility.is_some() || verified.report.visibility.is_some())
                && report.visibility.is_none()
            {
                // [CANTON-NOTE: INVARIANT] RT-023: read-only `simulate rerun` must NEVER mutate live
                // user rights (`POST /v2/users/*/rights`). Surface an explicit operator hint on 403.
                attach_visibility_matrix_with_endpoint(&mut report, ep, token).map_err(|e| {
                    let msg = if e.contains("HTTP 403") || e.contains("PERMISSION_DENIED") {
                        format!(
                            "{e} (hint: read-only simulate rerun never grants CanReadAsAnyParty; provision read rights explicitly via POST /v2/users/<user>/rights)"
                        )
                    } else {
                        e
                    };
                    ensure_exit(msg, EXIT_INTERNAL, token)
                })?;
            }

            let (dars, parties) = fetch_supplementary_metadata(ep, token, &verified.input);
            (report, live_base, dars, parties, token_owned)
        };

    let token = token_for_scrub.as_deref();

    // Step 6: Build new manifest metadata & compute report + manifest diffs.
    let (created_at, compact_ts) = now_utc_timestamps();
    let new_manifest = SimRunManifest {
        base_state: live_base_for_update,
        canton_rs_commit: current_canton_rs_commit(),
        created_at,
        dar_sha256,
        format_version: SIMRUN_FORMAT_VERSION.to_string(),
        hints: verified.manifest.hints.clone(),
        mode: verified.manifest.mode.clone(),
        party_mapping,
        payload: PayloadMode::Included,
        traffic_params: extract_traffic_params(&new_report),
    };

    let diffs = diff_reports(&verified.report, &new_report)
        .map_err(|e| ensure_exit(e, EXIT_INTERNAL, token))?;
    let manifest_diffs = diff_manifests(&verified.manifest, &new_manifest);

    if diffs.is_empty() {
        match args.format {
            SimulateFormatArg::Json => {
                let doc = canonicalize_json(json!({
                    "diffs": [],
                    "manifestDiffs": manifest_diffs,
                    "run": verified.id,
                    "status": "same",
                }));
                let rendered = serde_json::to_string_pretty(&doc)
                    .map_err(|e| ensure_exit(e.to_string(), EXIT_INTERNAL, token))?;
                println!("{rendered}");
            }
            SimulateFormatArg::Text => {
                print!(
                    "{}",
                    render_rerun_text(&verified.id, "SAME", &[], &manifest_diffs, None)
                );
            }
        }
        return Ok(());
    }

    if args.update {
        let parent_dir = verified
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let mut update_extras = extract_stage4_extras(&new_report, None);
        update_extras.steps = verified.steps.clone();
        let write_spec = WriteBundleSpec {
            parent_dir,
            input_hash_hex: canonical_json_sha256(&verified.input),
            manifest: new_manifest,
            input: canonicalize_json(verified.input.clone()),
            report: new_report,
            extras: update_extras,
        };
        let (new_id, new_path) =
            write_simrun_bundle(&write_spec, &compact_ts).map_err(|e| map_simrun_err(e, token))?;

        match args.format {
            SimulateFormatArg::Json => {
                let doc = canonicalize_json(json!({
                    "diffs": diffs,
                    "manifestDiffs": manifest_diffs,
                    "newRun": new_path.display().to_string(),
                    "newRunId": new_id,
                    "run": verified.id,
                    "status": "updated",
                }));
                let rendered = serde_json::to_string_pretty(&doc)
                    .map_err(|e| ensure_exit(e.to_string(), EXIT_INTERNAL, token))?;
                println!("{rendered}");
            }
            SimulateFormatArg::Text => {
                print!(
                    "{}",
                    render_rerun_text(
                        &verified.id,
                        "UPDATED",
                        &diffs,
                        &manifest_diffs,
                        Some(&new_path)
                    )
                );
            }
        }
        return Ok(());
    }

    match args.format {
        SimulateFormatArg::Json => {
            let doc = canonicalize_json(json!({
                "diffs": diffs,
                "manifestDiffs": manifest_diffs,
                "run": verified.id,
                "status": "diff",
            }));
            let rendered = serde_json::to_string_pretty(&doc)
                .map_err(|e| ensure_exit(e.to_string(), EXIT_INTERNAL, token))?;
            println!("{rendered}");
        }
        SimulateFormatArg::Text => {
            print!(
                "{}",
                render_rerun_text(&verified.id, "DIFF", &diffs, &manifest_diffs, None)
            );
        }
    }
    Err(silent_exit(EXIT_MISMATCH))
}
