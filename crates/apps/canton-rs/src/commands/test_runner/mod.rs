//! Parallel isolated Daml Script test runner (`canton-rs test`, `S-SIM-008`).
//!
//! [CANTON-NOTE: INVARIANT] Enforces `S-SIM-008` axioms (`TE-A1`..`TE-A4`, `A1`, `A2`, `A4`, `A6`):
//! - Per-script isolation (`TE-A2`): every discovered `Script a` runs on its own fresh in-memory
//!   IDE ledger (`lf_eval::script::ScriptHost::new(&world)`, static time from the epoch). Workers
//!   share `&lf_eval::World` read-only and spawn with an 8 MiB stack so recursive scripts never
//!   overflow macOS's 512 KiB default worker-thread stack.
//! - Deterministic aggregation (`A1`, `TE-A2`): worker results are collected into a `BTreeMap`
//!   keyed by `Module:Name` before rendering `text`, `json`, or `junit` output, so reports are
//!   independent of `-j` parallelism and `--shuffle-seed` execution order.
//! - Exact exit codes (`A4` + `S-SIM-008`):
//!   - `0` (`EXIT_OK`): all executed scripts passed.
//!   - `3` (`EXIT_MISMATCH`): one or more executed scripts failed (emitted via `silent_exit` after
//!     writing the formatted report so stdout JSON/JUnit stays strictly valid).
//!   - `2` (`EXIT_PREFLIGHT`): invalid input (`-j 0`, missing/corrupt DAR, invalid `--match` glob,
//!     0 matched/discovered scripts, or invalid/unwritable `--output` destination).
//!   - `1` (`EXIT_INTERNAL`): unexpected runtime/thread failure.
//! - Zero floating-point arithmetic (`A6`): all durations and counts use unsigned integers (`u64`).

pub mod diag;
pub mod discover;
pub mod junit;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};

use crate::commands::exit_code::{
    exit_with_message, silent_exit, EXIT_INTERNAL, EXIT_MISMATCH, EXIT_PREFLIGHT,
};
use crate::commands::script::{
    run_ide_script_value, run_ide_script_value_with_diag, ScriptIdeDiagnostics,
};
use crate::commands::simulate_diag::{
    render_diagnostics_text, SimulationDiagnostics, DEFAULT_MAX_OBSERVERS,
};

use self::diag::aggregate_ide_diagnostics;
use self::discover::{discover_scripts, GlobPattern};
use self::junit::render_junit;

/// Explicit stack size (8 MiB) for worker threads so recursive Daml scripts match main-thread
/// stack headroom on macOS (where `std::thread::spawn` defaults to 512 KiB).
const WORKER_STACK_SIZE_BYTES: usize = 8 * 1024 * 1024;

/// Output report format for `canton-rs test`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum TestFormatArg {
    #[default]
    Text,
    Json,
    Junit,
}

/// CLI arguments for `canton-rs test` (`S-SIM-008`).
#[derive(Args, Debug, Clone)]
pub struct TestArgs {
    /// Path to the compiled `.dar` archive file (`--dar`).
    #[arg(long)]
    pub dar: PathBuf,

    /// Filter discovered `Module:Name` scripts using a glob pattern (`*`, `?`, `[...]`).
    #[arg(long = "match")]
    pub match_pattern: Option<String>,

    /// Number of parallel worker threads (defaults to available parallelism; `0` exits `2`).
    #[arg(short = 'j', long = "jobs")]
    pub jobs: Option<usize>,

    /// Output format (`text`, `json`, or `junit`).
    #[arg(long, value_enum, default_value_t = TestFormatArg::Text)]
    pub format: TestFormatArg,

    /// Write the formatted report atomically to this file instead of stdout.
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Optional PRNG seed to shuffle script execution order (verifies order independence `TE-A2`).
    #[arg(long)]
    pub shuffle_seed: Option<u64>,

    /// Collect `S-DIAG-001` IDE-ledger contention & exposure diagnostics (`trafficControl: "unavailable-in-ide-ledger"`).
    #[arg(long, default_value_t = false)]
    pub diagnose: bool,

    /// Exit `3` (`EXIT_MISMATCH`) if any contention hotspot is detected (implies `--diagnose`).
    #[arg(long, default_value_t = false)]
    pub fail_on_contention: bool,

    /// Observer count threshold for `WIDE_OBSERVER_EXPOSURE` warnings (default: `5`; must be >= 1).
    #[arg(long)]
    pub max_observers: Option<u64>,
}

/// Pass/fail status of a single executed `Script a`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScriptStatus {
    Passed,
    Failed,
}

/// Structured outcome of a single script execution (`S-SIM-008`).
///
/// Field order is alphabetical in camelCase so struct serialization matches `BTreeMap` key order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptTestOutcome {
    pub duration_micros: u64,
    pub error: Option<String>,
    pub name: String,
    pub status: ScriptStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
}

/// Deterministic JSON test report emitted by `canton-rs test --format json`.
///
/// Field order is alphabetical in camelCase so struct serialization matches `BTreeMap` key order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestRunReport {
    pub dar: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<SimulationDiagnostics>,
    pub failed: u64,
    pub passed: u64,
    pub results: Vec<ScriptTestOutcome>,
    pub total: u64,
}

/// Runs `canton-rs test` according to `args`.
pub fn execute_test(args: TestArgs) -> Result<(), String> {
    let jobs = resolve_jobs(args.jobs)?;
    if args.max_observers == Some(0) {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "--max-observers must be at least 1, got 0",
        ));
    }
    let diagnose_enabled = args.diagnose || args.fail_on_contention;
    let max_observers = args.max_observers.unwrap_or(DEFAULT_MAX_OBSERVERS);

    let compiled_glob = match &args.match_pattern {
        Some(pat) => Some(
            GlobPattern::compile(pat)
                .map_err(|e| exit_with_message(EXIT_PREFLIGHT, e.to_string()))?,
        ),
        None => None,
    };

    if let Some(output_path) = &args.output {
        preflight_output_path(output_path)?;
    }

    let loaded_dar = lf_archive::load_dar_file_allow_dev(&args.dar).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("failed to load DAR '{}': {e}", args.dar.display()),
        )
    })?;

    let discovered = discover_scripts(&loaded_dar).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "failed to discover scripts in '{}': {e}",
                args.dar.display()
            ),
        )
    })?;

    if discovered.is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "no top-level Script definitions found in main package of '{}'",
                args.dar.display()
            ),
        ));
    }

    let mut selected: Vec<String> = match &compiled_glob {
        Some(glob) => discovered
            .iter()
            .filter(|name| glob.matches(name))
            .cloned()
            .collect(),
        None => discovered.iter().cloned().collect(),
    };

    if selected.is_empty() {
        let pat = args.match_pattern.as_deref().unwrap_or("");
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "no scripts matched --match '{pat}' in '{}' (discovered {} scripts)",
                args.dar.display(),
                discovered.len()
            ),
        ));
    }

    if let Some(seed) = args.shuffle_seed {
        shuffle_deterministic(&mut selected, seed);
    }

    let world = lf_eval::World::from_loaded(loaded_dar).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "failed to initialize Daml-LF world from '{}': {e}",
                args.dar.display()
            ),
        )
    })?;

    let (results, diagnostics) = if diagnose_enabled {
        let diag_run = run_scripts_parallel_with_diag(&world, &selected, jobs)?;
        let aggregated = aggregate_ide_diagnostics(&diag_run.script_diags, max_observers);
        (diag_run.outcomes, Some(aggregated))
    } else {
        (run_scripts_parallel(&world, &selected, jobs)?, None)
    };
    let has_hotspots = diagnostics
        .as_ref()
        .and_then(|d| d.contention.as_ref())
        .is_some_and(|c| !c.hotspots.is_empty());
    let report = build_report(&args.dar, &results, diagnostics);
    let rendered = render_report(args.format, &args.dar, &report, &results)?;

    if let Some(output_path) = &args.output {
        write_output_atomic(output_path, rendered.as_bytes())?;
    } else {
        print!("{rendered}");
    }

    if report.failed > 0 || (args.fail_on_contention && has_hotspots) {
        return Err(silent_exit(EXIT_MISMATCH));
    }
    Ok(())
}

fn resolve_jobs(requested: Option<usize>) -> Result<usize, String> {
    match requested {
        Some(0) => Err(exit_with_message(
            EXIT_PREFLIGHT,
            "--jobs (-j) must be at least 1, got 0",
        )),
        Some(n) => Ok(n),
        None => Ok(std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)),
    }
}

/// Executes `scripts` on isolated fresh IDE ledgers across `min(jobs, scripts.len())` worker
/// threads and aggregates outcomes into a deterministic `BTreeMap` keyed by `Module:Name`.
pub fn run_scripts_parallel(
    world: &lf_eval::World,
    scripts: &[String],
    jobs: usize,
) -> Result<BTreeMap<String, ScriptTestOutcome>, String> {
    if scripts.is_empty() {
        return Ok(BTreeMap::new());
    }
    let worker_count = jobs.min(scripts.len()).max(1);
    let next_index = AtomicUsize::new(0);
    let collected: Mutex<BTreeMap<String, ScriptTestOutcome>> = Mutex::new(BTreeMap::new());
    let thread_error: Mutex<Option<String>> = Mutex::new(None);

    std::thread::scope(|scope| -> Result<(), String> {
        let mut handles = Vec::with_capacity(worker_count);
        for worker_id in 0..worker_count {
            let next_ref = &next_index;
            let collected_ref = &collected;
            let err_ref = &thread_error;
            let handle = std::thread::Builder::new()
                .name(format!("canton-test-{worker_id}"))
                .stack_size(WORKER_STACK_SIZE_BYTES)
                .spawn_scoped(scope, move || loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    let Some(script_name) = scripts.get(idx) else {
                        break;
                    };
                    let outcome = execute_single_script(world, script_name);
                    match collected_ref.lock() {
                        Ok(mut guard) => {
                            guard.insert(script_name.clone(), outcome);
                        }
                        Err(_) => {
                            if let Ok(mut err_guard) = err_ref.lock() {
                                *err_guard =
                                    Some("test result collector lock poisoned".to_string());
                            }
                            break;
                        }
                    }
                })
                .map_err(|e| {
                    exit_with_message(
                        EXIT_INTERNAL,
                        format!("failed to spawn test worker thread {worker_id}: {e}"),
                    )
                })?;
            handles.push(handle);
        }

        for (worker_id, handle) in handles.into_iter().enumerate() {
            if handle.join().is_err() {
                return Err(exit_with_message(
                    EXIT_INTERNAL,
                    format!("test worker thread {worker_id} panicked"),
                ));
            }
        }
        Ok(())
    })?;

    if let Ok(mut err_guard) = thread_error.lock() {
        if let Some(msg) = err_guard.take() {
            return Err(exit_with_message(EXIT_INTERNAL, msg));
        }
    }

    collected
        .into_inner()
        .map_err(|_| exit_with_message(EXIT_INTERNAL, "test result collector lock poisoned"))
}

/// Aggregated outcomes and per-script IDE-ledger telemetry from [`run_scripts_parallel_with_diag`].
#[derive(Clone, Debug, Default)]
pub struct ParallelTestDiagRun {
    pub outcomes: BTreeMap<String, ScriptTestOutcome>,
    pub script_diags: BTreeMap<String, ScriptIdeDiagnostics>,
}

/// Executes `scripts` on isolated fresh IDE ledgers across `min(jobs, scripts.len())` worker
/// threads and returns both deterministic outcomes and per-script IDE-ledger telemetry (`S-DIAG-001`).
pub fn run_scripts_parallel_with_diag(
    world: &lf_eval::World,
    scripts: &[String],
    jobs: usize,
) -> Result<ParallelTestDiagRun, String> {
    if scripts.is_empty() {
        return Ok(ParallelTestDiagRun::default());
    }
    let worker_count = jobs.min(scripts.len()).max(1);
    let next_index = AtomicUsize::new(0);
    let collected: Mutex<BTreeMap<String, ScriptTestOutcome>> = Mutex::new(BTreeMap::new());
    let collected_diags: Mutex<BTreeMap<String, ScriptIdeDiagnostics>> =
        Mutex::new(BTreeMap::new());
    let thread_error: Mutex<Option<String>> = Mutex::new(None);

    std::thread::scope(|scope| -> Result<(), String> {
        let mut handles = Vec::with_capacity(worker_count);
        for worker_id in 0..worker_count {
            let next_ref = &next_index;
            let collected_ref = &collected;
            let diags_ref = &collected_diags;
            let err_ref = &thread_error;
            let handle = std::thread::Builder::new()
                .name(format!("canton-test-diag-{worker_id}"))
                .stack_size(WORKER_STACK_SIZE_BYTES)
                .spawn_scoped(scope, move || loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    let Some(script_name) = scripts.get(idx) else {
                        break;
                    };
                    let (outcome, diag) = execute_single_script_with_diag(world, script_name);
                    let inserted = match (collected_ref.lock(), diags_ref.lock()) {
                        (Ok(mut guard), Ok(mut diag_guard)) => {
                            guard.insert(script_name.clone(), outcome);
                            diag_guard.insert(script_name.clone(), diag);
                            true
                        }
                        _ => false,
                    };
                    if !inserted {
                        if let Ok(mut err_guard) = err_ref.lock() {
                            *err_guard =
                                Some("test diagnostics collector lock poisoned".to_string());
                        }
                        break;
                    }
                })
                .map_err(|e| {
                    exit_with_message(
                        EXIT_INTERNAL,
                        format!("failed to spawn test worker thread {worker_id}: {e}"),
                    )
                })?;
            handles.push(handle);
        }

        for (worker_id, handle) in handles.into_iter().enumerate() {
            if handle.join().is_err() {
                return Err(exit_with_message(
                    EXIT_INTERNAL,
                    format!("test worker thread {worker_id} panicked"),
                ));
            }
        }
        Ok(())
    })?;

    if let Ok(mut err_guard) = thread_error.lock() {
        if let Some(msg) = err_guard.take() {
            return Err(exit_with_message(EXIT_INTERNAL, msg));
        }
    }

    let outcomes = collected
        .into_inner()
        .map_err(|_| exit_with_message(EXIT_INTERNAL, "test result collector lock poisoned"))?;
    let script_diags = collected_diags.into_inner().map_err(|_| {
        exit_with_message(EXIT_INTERNAL, "test diagnostics collector lock poisoned")
    })?;
    Ok(ParallelTestDiagRun {
        outcomes,
        script_diags,
    })
}

fn execute_single_script_with_diag(
    world: &lf_eval::World,
    script_name: &str,
) -> (ScriptTestOutcome, ScriptIdeDiagnostics) {
    let started = Instant::now();
    let (result, diag) = match script_name.rsplit_once(':') {
        Some((module, name)) => run_ide_script_value_with_diag(world, module, name),
        None => (
            Err(format!(
                "invalid script name '{script_name}' (expected Module:Name)"
            )),
            ScriptIdeDiagnostics::default(),
        ),
    };
    let duration_micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let outcome = match result {
        Ok(value) => ScriptTestOutcome {
            duration_micros,
            error: None,
            name: script_name.to_string(),
            status: ScriptStatus::Passed,
            value: Some(value),
        },
        Err(err_msg) => ScriptTestOutcome {
            duration_micros,
            error: Some(err_msg),
            name: script_name.to_string(),
            status: ScriptStatus::Failed,
            value: None,
        },
    };
    (outcome, diag)
}

fn execute_single_script(world: &lf_eval::World, script_name: &str) -> ScriptTestOutcome {
    let started = Instant::now();
    let result = match script_name.rsplit_once(':') {
        Some((module, name)) => run_ide_script_value(world, module, name),
        None => Err(format!(
            "invalid script name '{script_name}' (expected Module:Name)"
        )),
    };
    let duration_micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    match result {
        Ok(value) => ScriptTestOutcome {
            duration_micros,
            error: None,
            name: script_name.to_string(),
            status: ScriptStatus::Passed,
            value: Some(value),
        },
        Err(err_msg) => ScriptTestOutcome {
            duration_micros,
            error: Some(err_msg),
            name: script_name.to_string(),
            status: ScriptStatus::Failed,
            value: None,
        },
    }
}

fn build_report(
    dar_path: &Path,
    results: &BTreeMap<String, ScriptTestOutcome>,
    diagnostics: Option<SimulationDiagnostics>,
) -> TestRunReport {
    let mut passed = 0u64;
    let mut failed = 0u64;
    let mut ordered = Vec::with_capacity(results.len());
    for outcome in results.values() {
        match outcome.status {
            ScriptStatus::Passed => passed = passed.saturating_add(1),
            ScriptStatus::Failed => failed = failed.saturating_add(1),
        }
        ordered.push(outcome.clone());
    }
    let total = passed.saturating_add(failed);
    TestRunReport {
        dar: dar_path.display().to_string(),
        diagnostics,
        failed,
        passed,
        results: ordered,
        total,
    }
}

fn render_report(
    format: TestFormatArg,
    dar_path: &Path,
    report: &TestRunReport,
    results: &BTreeMap<String, ScriptTestOutcome>,
) -> Result<String, String> {
    match format {
        TestFormatArg::Text => Ok(render_text(report)),
        TestFormatArg::Json => serde_json::to_string_pretty(report)
            .map(|mut s| {
                s.push('\n');
                s
            })
            .map_err(|e| {
                exit_with_message(
                    EXIT_INTERNAL,
                    format!("failed to serialize JSON report: {e}"),
                )
            }),
        TestFormatArg::Junit => {
            let suite_name = dar_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| dar_path.display().to_string());
            Ok(render_junit(&suite_name, results))
        }
    }
}

/// Formats an integer microsecond duration for human-readable text output without floats (`A6`).
pub fn format_duration_text(micros: u64) -> String {
    if micros < 1_000 {
        format!("{micros}us")
    } else if micros < 1_000_000 {
        format!("{}.{:03}ms", micros / 1_000, micros % 1_000)
    } else {
        format!(
            "{}.{:03}s",
            micros / 1_000_000,
            (micros % 1_000_000) / 1_000
        )
    }
}

/// Renders deterministic human-readable text output (`S-SIM-008`).
pub fn render_text(report: &TestRunReport) -> String {
    let mut out = String::new();
    for item in &report.results {
        let label = match item.status {
            ScriptStatus::Passed => "PASS",
            ScriptStatus::Failed => "FAIL",
        };
        let dur = format_duration_text(item.duration_micros);
        let _ = writeln!(out, "{label} {} ({dur})", item.name);
        if let Some(err) = &item.error {
            for line in err.lines() {
                let _ = writeln!(out, "  {line}");
            }
        }
    }
    let _ = writeln!(
        out,
        "Summary: {} passed, {} failed, {} total",
        report.passed, report.failed, report.total
    );
    if let Some(ref diag) = report.diagnostics {
        out.push_str(&render_diagnostics_text(diag));
    }
    out
}

/// Deterministic Fisher-Yates shuffle driven by SplitMix64 (zero platform/crate RNG drift).
pub fn shuffle_deterministic<T>(items: &mut [T], seed: u64) {
    let mut state = seed;
    let mut next_u64 = || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    for i in (1..items.len()).rev() {
        let bound = (i as u64).saturating_add(1);
        let j = (next_u64() % bound) as usize;
        items.swap(i, j);
    }
}

fn preflight_output_path(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "--output path must not be empty",
        ));
    }
    if path.is_dir() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("--output path '{}' is a directory", path.display()),
        ));
    }
    let parent = output_parent_dir(path);
    if !parent.exists() || !parent.is_dir() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "--output parent directory '{}' does not exist",
                parent.display()
            ),
        ));
    }
    // Verify parent directory is writable before executing the full script suite.
    let probe = unique_temp_path(parent, "probe");
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe);
            Ok(())
        }
        Err(e) => Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "--output parent directory '{}' is not writable: {e}",
                parent.display()
            ),
        )),
    }
}

fn output_parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

fn unique_temp_path(parent: &Path, tag: &str) -> PathBuf {
    static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(
        ".canton-rs-test-{tag}-{}-{nanos}-{seq}.tmp",
        std::process::id()
    ))
}

/// Writes `bytes` atomically to `path` via a unique sibling temp file + `rename` (`A2`).
pub fn write_output_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = output_parent_dir(path);
    let tmp_path = unique_temp_path(parent, "report");
    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        let code = match err.kind() {
            ErrorKind::NotFound
            | ErrorKind::PermissionDenied
            | ErrorKind::IsADirectory
            | ErrorKind::NotADirectory
            | ErrorKind::ReadOnlyFilesystem => EXIT_PREFLIGHT,
            _ => EXIT_INTERNAL,
        };
        return Err(exit_with_message(
            code,
            format!("failed to write --output '{}': {err}", path.display()),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::exit_code::decode_exit;

    #[test]
    fn resolve_jobs_rejects_zero_with_exit_2() {
        let err = resolve_jobs(Some(0)).unwrap_err();
        assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT);
        assert_eq!(resolve_jobs(Some(4)).unwrap(), 4);
        assert!(resolve_jobs(None).unwrap() >= 1);
    }

    #[test]
    fn shuffle_is_deterministic_and_permutes() {
        let base: Vec<u64> = (0..16).collect();
        let mut a = base.clone();
        let mut b = base.clone();
        let mut c = base.clone();
        shuffle_deterministic(&mut a, 42);
        shuffle_deterministic(&mut b, 42);
        shuffle_deterministic(&mut c, 99);
        assert_eq!(a, b);
        assert_ne!(a, base);
        assert_ne!(a, c);
        a.sort();
        assert_eq!(a, base);
    }

    #[test]
    fn format_duration_text_is_pure_integer() {
        assert_eq!(format_duration_text(0), "0us");
        assert_eq!(format_duration_text(999), "999us");
        assert_eq!(format_duration_text(1_000), "1.000ms");
        assert_eq!(format_duration_text(12_345), "12.345ms");
        assert_eq!(format_duration_text(1_234_567), "1.234s");
    }

    #[test]
    fn atomic_output_write_replaces_file_cleanly() {
        let dir = std::env::temp_dir().join(format!("crs-test-atomic-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let out_file = dir.join("report.json");
        preflight_output_path(&out_file).unwrap();
        write_output_atomic(&out_file, b"{\"ok\":true}\n").unwrap();
        assert_eq!(fs::read_to_string(&out_file).unwrap(), "{\"ok\":true}\n");
        let missing = dir.join("nonexistent-subdir").join("report.json");
        let err = preflight_output_path(&missing).unwrap_err();
        assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT);
        let _ = fs::remove_dir_all(&dir);
    }
}
