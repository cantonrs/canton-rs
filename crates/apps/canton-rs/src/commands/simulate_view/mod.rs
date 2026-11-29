//! Simulation Viewer: 5-Tab TUI and Deterministic Zero-Network Offline HTML Export (`S-SIM-012`).
//!
//! [CANTON-NOTE: INVARIANT]
//! - `<run>` mode strictly verifies `SHA256SUMS` offline (`0` HTTP calls) via
//!   [`crate::commands::simulate_record::store::load_and_verify_simrun`] before rendering TUI or
//!   exporting HTML (`EXIT_MISMATCH (3)` on tamper/symlink, `EXIT_PREFLIGHT (2)` on unsupported
//!   `formatVersion`).
//! - `--live` mode executes a strictly read-only simulation (`POST /_simulate` + read-only
//!   stakeholder lookup for visibility) in memory without touching disk until the user presses `[w]`
//!   (which atomically writes a `.simrun/1` bundle with `0700`/`0600` perms, redacted by default
//!   unless `--include-payload`).
//! - Both TUI and HTML display exact `u64` quantities verbatim from `report.json`, `trace.json`,
//!   and `visibility.json` (Axiom `VW-A1`, zero recomputation, zero floats `A6`).

pub mod html;
pub mod overview;
pub mod tui;

use std::collections::BTreeMap;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use serde_json::Value as Json;

use crate::commands::exit_code::{exit_with_message, EXIT_INTERNAL, EXIT_MISMATCH, EXIT_PREFLIGHT};
use crate::commands::json_http;
use crate::commands::simulate::{
    attach_visibility_matrix_with_endpoint, ensure_exit_code, inject_trace_option,
    load_commands_payload, scrub_and_truncate, SimulationReport,
};
use crate::commands::simulate_record::rerun::{current_canton_rs_commit, extract_traffic_params};
use crate::commands::simulate_record::store::{
    load_and_verify_simrun, strip_trailing_separators, BaseStateRef, PayloadMode, SimRunError,
    SimRunManifest, VerifiedSimRun, SIMRUN_FORMAT_VERSION,
};
use crate::commands::simulate_record::{record_simulation_run, resolve_record_dir, RecordRunSpec};
use crate::commands::supervisor::creds::ExplicitTokenArgs;
use crate::commands::supervisor::query::{
    resolve_query_auth, resolve_query_endpoint, EndpointTarget,
};

/// Missing-section marker for absent `trace.json` / `visibility.json` (`VW-A9`, `VW-10`).
pub const NOT_RECORDED_LABEL: &str = "not recorded";

/// Scale-cap fallback notice when parties > `P_MAX` or nodes > `N_MAX` (`VW-A8`, `VW-09`).
pub const SCALE_EXCEEDED_LABEL: &str = "scale limit exceeded";

/// Authorization failure badge when a party appears in `trace.authorization.missing`.
pub const MISSING_AUTH_LABEL: &str = "missing auth";

/// Five tabs of the `canton-rs simulate tui` viewer (`S-SIM-012`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum SimViewTab {
    /// `[t]` Transaction tree, created/archived contracts, views, and error details.
    #[default]
    Tree,
    /// `[c]` Traffic cost, request/envelope sizes, and engine step metrics.
    Cost,
    /// `[v]` 6-reason transaction visibility matrix (`S-SIM-007`).
    Visibility,
    /// `[s]` Daml-LF execution trace, steps, authorization, and failure location (`S-SIM-006`).
    Trace,
    /// `[l]` Synchronizer limits (`L1`, `L2`, ...) and verdicts (`S-SIM-004`).
    Limits,
}

impl SimViewTab {
    /// All tabs in canonical UI display order.
    pub const ALL: [Self; 5] = [
        Self::Tree,
        Self::Cost,
        Self::Visibility,
        Self::Trace,
        Self::Limits,
    ];

    /// Tab bar label showing shortcut key and title.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Tree => "[t] Tree",
            Self::Cost => "[c] Cost & Size",
            Self::Visibility => "[v] Visibility",
            Self::Trace => "[s] Trace",
            Self::Limits => "[l] Limits",
        }
    }

    /// Maps shortcut characters (`t`, `c`, `v`, `s`, `l`) to their tab.
    pub const fn from_key(ch: char) -> Option<Self> {
        match ch {
            't' | 'T' => Some(Self::Tree),
            'c' | 'C' => Some(Self::Cost),
            'v' | 'V' => Some(Self::Visibility),
            's' | 'S' => Some(Self::Trace),
            'l' | 'L' => Some(Self::Limits),
            _ => None,
        }
    }

    /// Cycles to the next tab in display order.
    pub const fn next(self) -> Self {
        match self {
            Self::Tree => Self::Cost,
            Self::Cost => Self::Visibility,
            Self::Visibility => Self::Trace,
            Self::Trace => Self::Limits,
            Self::Limits => Self::Tree,
        }
    }

    /// Cycles to the previous tab in display order.
    pub const fn prev(self) -> Self {
        match self {
            Self::Tree => Self::Limits,
            Self::Cost => Self::Tree,
            Self::Visibility => Self::Cost,
            Self::Trace => Self::Visibility,
            Self::Limits => Self::Trace,
        }
    }
}

/// CLI arguments for `canton-rs simulate tui <RUN> | --live ...` (`S-SIM-012`).
#[derive(Args, Debug, Clone)]
pub struct SimulateTuiArgs {
    /// Path to a recorded `.simrun/1` bundle directory (mutually exclusive with `--live`).
    pub run: Option<PathBuf>,

    /// Run a read-only live simulation in memory (`[w]` writes a `.simrun/1` bundle on demand).
    #[arg(long, default_value_t = false)]
    pub live: bool,

    /// Named supervisor instance registered via `canton-rs daemon` (`--live` mode).
    #[arg(long)]
    pub name: Option<String>,

    /// Explicit supervisor state directory (`--live` mode; cannot combine with `--name`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Target participant service name within the instance (`--live` mode).
    #[arg(long)]
    pub participant: Option<String>,

    /// Explicit Participant Ledger JSON API base URL (`--live` mode).
    #[arg(long)]
    pub url: Option<String>,

    /// Read bearer JWT from a file path (`--live` mode; mutually exclusive with `--token-env`).
    #[arg(long)]
    pub token_file: Option<PathBuf>,

    /// Read bearer JWT from an environment variable (`--live` mode; mutually exclusive with `--token-file`).
    #[arg(long)]
    pub token_env: Option<String>,

    /// Path to JSON commands payload file, or `-` for stdin (required with `--live`).
    #[arg(long)]
    pub commands: Option<String>,

    /// Request `S-SIM-006` Daml-LF execution trace in `--live` mode (enabled by default).
    #[arg(long, default_value_t = false)]
    pub trace: bool,

    /// Disable `S-SIM-006` execution trace in `--live` mode.
    #[arg(long, default_value_t = false)]
    pub no_trace: bool,

    /// Compute `S-SIM-007` transaction visibility matrix in `--live` mode (enabled by default).
    #[arg(long, default_value_t = false)]
    pub visibility: bool,

    /// Disable `S-SIM-007` visibility matrix computation in `--live` mode.
    #[arg(long, default_value_t = false)]
    pub no_visibility: bool,

    /// Target directory when pressing `[w]` to save a `--live` run as `.simrun/1`.
    #[arg(long)]
    pub record_dir: Option<PathBuf>,

    /// Include unredacted contract payloads when saving with `[w]` (default: redacted).
    #[arg(long, default_value_t = false)]
    pub include_payload: bool,

    /// Render a single tab via headless `TestBackend` to stdout without requiring a TTY.
    #[arg(long, value_enum)]
    pub headless_tab: Option<SimViewTab>,

    /// Viewport width in columns for `--headless-tab` rendering (default: `120`).
    #[arg(long, default_value_t = 120)]
    pub width: u16,

    /// Viewport height in rows for `--headless-tab` rendering (default: `40`).
    #[arg(long, default_value_t = 40)]
    pub height: u16,
}

/// CLI arguments for `canton-rs simulate export <RUN> --html <OUT>` (`S-SIM-012`).
#[derive(Args, Debug, Clone)]
pub struct SimulateExportArgs {
    /// Path to a recorded `.simrun/1` bundle directory.
    pub run: PathBuf,

    /// Output path for the single self-contained zero-network HTML report.
    #[arg(long)]
    pub html: PathBuf,
}

/// Live in-memory context retained so `[w]` can persist the exact inspected run as `.simrun/1`.
#[derive(Clone, Debug)]
pub struct LiveSaveContext {
    pub endpoint: EndpointTarget,
    pub token: Option<String>,
    pub instance_label: String,
    pub record_dir: Option<PathBuf>,
    pub include_payload: bool,
    pub raw_input: Json,
    pub saved_path: Option<PathBuf>,
}

/// Unified in-memory view model shared by both the 5-tab TUI and the static HTML exporter.
#[derive(Clone, Debug)]
pub struct SimViewRun {
    pub id: String,
    pub manifest: SimRunManifest,
    pub input: Json,
    pub report: SimulationReport,
    pub trace: Option<Json>,
    pub visibility: Option<Json>,
    pub live: Option<LiveSaveContext>,
}

impl SimViewRun {
    /// Builds a [`SimViewRun`] from an offline-verified `.simrun/1` bundle.
    pub fn from_verified(verified: VerifiedSimRun) -> Self {
        let trace = verified
            .trace
            .filter(|v| !v.is_null())
            .or_else(|| verified.report.trace.clone().filter(|v| !v.is_null()))
            .or_else(|| {
                verified
                    .report
                    .extra
                    .get("trace")
                    .cloned()
                    .filter(|v| !v.is_null())
            });
        let visibility = verified
            .visibility
            .filter(|v| !v.is_null())
            .or_else(|| verified.report.visibility.clone().filter(|v| !v.is_null()))
            .or_else(|| {
                verified
                    .report
                    .extra
                    .get("visibility")
                    .cloned()
                    .filter(|v| !v.is_null())
            });
        Self {
            id: verified.id,
            manifest: verified.manifest,
            input: verified.input,
            report: verified.report,
            trace,
            visibility,
            live: None,
        }
    }

    /// Persists a `--live` in-memory run as an atomic `.simrun/1` bundle when `[w]` is pressed.
    pub fn persist_live_bundle(&mut self) -> Result<PathBuf, String> {
        let Some(ref mut ctx) = self.live else {
            return Err("already viewing a recorded .simrun bundle".to_string());
        };
        if let Some(ref existing) = ctx.saved_path {
            return Ok(existing.clone());
        }
        let Some(ref target_dir) = ctx.record_dir else {
            return Err(
                "cannot save without target directory: pass --record-dir <DIR> (or use --name/--state-dir)"
                    .to_string(),
            );
        };
        let (run_id, run_path) = record_simulation_run(&RecordRunSpec {
            record_dir: target_dir.clone(),
            include_payload: ctx.include_payload,
            instance_label: ctx.instance_label.clone(),
            endpoint: &ctx.endpoint,
            token: ctx.token.as_deref(),
            raw_input: &ctx.raw_input,
            report: &self.report,
        })?;
        self.id = run_id;
        ctx.saved_path = Some(run_path.clone());
        Ok(run_path)
    }
}

fn map_simrun_err(err: SimRunError, token: Option<&str>) -> String {
    let code = match err {
        SimRunError::Integrity(_) => EXIT_MISMATCH,
        SimRunError::Preflight(_) => EXIT_PREFLIGHT,
        SimRunError::Io(_) => EXIT_INTERNAL,
    };
    let clean = scrub_and_truncate(&err.to_string(), token);
    exit_with_message(code, clean)
}

fn run_live_simulation_in_memory(
    args: &SimulateTuiArgs,
    resolved_record_dir: Option<PathBuf>,
) -> Result<SimViewRun, String> {
    let commands_spec = args.commands.as_deref().ok_or_else(|| {
        exit_with_message(
            EXIT_PREFLIGHT,
            "missing required argument '--commands <FILE>' for 'simulate tui --live'",
        )
    })?;
    let raw_payload = load_commands_payload(commands_spec)?;

    let want_trace = !args.no_trace;
    let want_visibility = !args.no_visibility;
    let payload = if want_trace {
        inject_trace_option(&raw_payload)
    } else {
        raw_payload
    };

    let resolved = resolve_query_endpoint(
        args.url.as_deref(),
        args.name.as_deref(),
        args.state_dir.as_deref(),
        args.participant.as_deref(),
    )
    .map_err(|e| ensure_exit_code(e, EXIT_PREFLIGHT, None))?;

    let auth = resolve_query_auth(
        &resolved,
        args.url.as_deref(),
        args.name.as_deref(),
        args.state_dir.as_deref(),
        ExplicitTokenArgs {
            token_env: args.token_env.as_deref(),
            token_file: args.token_file.as_deref(),
        },
    )
    .map_err(|e| ensure_exit_code(e, EXIT_PREFLIGHT, None))?;

    let token = auth.as_ref().map(|a| a.token.as_str());
    let ep = &resolved.target;

    let (status, resp_json) = json_http::call_json_with_token(
        &ep.host,
        ep.port,
        "POST",
        "/_simulate",
        Some(&payload),
        token,
    )
    .map_err(|e| {
        ensure_exit_code(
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
        return Err(ensure_exit_code(
            format!(
                "POST {}/_simulate returned HTTP {status}: {cause}",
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

    if want_visibility {
        // [CANTON-NOTE: INVARIANT] Strictly read-only live viewer never grants CanReadAsAnyParty.
        attach_visibility_matrix_with_endpoint(&mut report, ep, token)
            .map_err(|e| ensure_exit_code(e, EXIT_INTERNAL, token))?;
    }

    let instance_label = args
        .name
        .clone()
        .or_else(|| args.state_dir.as_ref().map(|p| p.display().to_string()))
        .unwrap_or_else(|| ep.base_url.clone());

    let trace = report
        .trace
        .clone()
        .filter(|v| !v.is_null())
        .or_else(|| report.extra.get("trace").cloned().filter(|v| !v.is_null()));
    let visibility = report
        .visibility
        .clone()
        .filter(|v| !v.is_null())
        .or_else(|| {
            report
                .extra
                .get("visibility")
                .cloned()
                .filter(|v| !v.is_null())
        });

    let payload_mode = if args.include_payload {
        PayloadMode::Included
    } else {
        PayloadMode::Redacted
    };
    let manifest = SimRunManifest {
        base_state: BaseStateRef::Instance {
            acs_digest: "live".to_string(),
            instance: instance_label.clone(),
            ledger_end: 0,
        },
        canton_rs_commit: current_canton_rs_commit(),
        created_at: String::new(),
        dar_sha256: Vec::new(),
        format_version: SIMRUN_FORMAT_VERSION.to_string(),
        hints: payload.get("estimateTrafficCost").cloned(),
        mode: "live".to_string(),
        party_mapping: BTreeMap::new(),
        payload: payload_mode,
        traffic_params: extract_traffic_params(&report),
    };

    Ok(SimViewRun {
        id: "live".to_string(),
        manifest,
        input: payload.clone(),
        report,
        trace,
        visibility,
        live: Some(LiveSaveContext {
            endpoint: ep.clone(),
            token: token.map(String::from),
            instance_label,
            record_dir: resolved_record_dir,
            include_payload: args.include_payload,
            raw_input: payload,
            saved_path: None,
        }),
    })
}

fn resolve_live_record_dir(args: &SimulateTuiArgs) -> Result<Option<PathBuf>, String> {
    if let Some(ref explicit) = args.record_dir {
        let s = explicit.to_string_lossy();
        return resolve_record_dir(
            Some(s.as_ref()),
            args.url.as_deref(),
            args.name.as_deref(),
            args.state_dir.as_deref(),
        );
    }
    if args.name.is_some() || args.state_dir.is_some() {
        return resolve_record_dir(
            Some(""),
            args.url.as_deref(),
            args.name.as_deref(),
            args.state_dir.as_deref(),
        );
    }
    Ok(None)
}

fn validate_tui_args(args: &SimulateTuiArgs) -> Result<(), String> {
    if args.live && args.run.is_some() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "cannot combine --live with a <RUN> bundle path",
        ));
    }
    if !args.live && args.run.is_none() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "provide either <RUN> or --live --commands <FILE>",
        ));
    }
    if args.name.is_some() && args.state_dir.is_some() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "cannot combine --name with --state-dir",
        ));
    }
    if args.trace && args.no_trace {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "cannot combine --trace with --no-trace",
        ));
    }
    if args.visibility && args.no_visibility {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "cannot combine --visibility with --no-visibility",
        ));
    }
    if !args.live && args.commands.is_some() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "--commands requires --live",
        ));
    }
    if args.width < 20 || args.height < 8 {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "invalid TUI viewport {}x{}: minimum is 20x8",
                args.width, args.height
            ),
        ));
    }
    Ok(())
}

/// Executes `canton-rs simulate tui <RUN> | --live ...` (`S-SIM-012`).
pub fn execute_simulate_tui(args: SimulateTuiArgs) -> Result<(), String> {
    validate_tui_args(&args)?;

    let view_run = if args.live {
        let resolved_record_dir = resolve_live_record_dir(&args)?;
        if args.headless_tab.is_none()
            && (!io::stdout().is_terminal() || !io::stdin().is_terminal())
        {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "canton-rs simulate tui requires an interactive TTY (or use --headless-tab / 'simulate show')",
            ));
        }
        run_live_simulation_in_memory(&args, resolved_record_dir)?
    } else {
        let run_path = args.run.as_deref().unwrap_or_else(|| Path::new(""));
        let verified = load_and_verify_simrun(run_path).map_err(|e| map_simrun_err(e, None))?;
        let run = SimViewRun::from_verified(verified);
        if args.headless_tab.is_none()
            && (!io::stdout().is_terminal() || !io::stdin().is_terminal())
        {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "canton-rs simulate tui requires an interactive TTY (or use --headless-tab / 'simulate export <run> --html <out.html>')",
            ));
        }
        run
    };

    if let Some(tab) = args.headless_tab {
        let rendered = tui::render_tui_to_string(&view_run, tab, args.width, args.height)?;
        print!("{rendered}");
        return Ok(());
    }

    tui::run_interactive_tui(view_run)
}

/// Executes `canton-rs simulate export <RUN> --html <OUT>` strictly offline (`S-SIM-012`).
pub fn execute_simulate_export(args: SimulateExportArgs) -> Result<(), String> {
    // [CANTON-NOTE: INVARIANT] Verify SHA256SUMS (`exit 3` on tamper/symlink) BEFORE touching any
    // output path, then validate `--html` target (`exit 2` on symlink/directory) before writing.
    let verified = load_and_verify_simrun(&args.run).map_err(|e| map_simrun_err(e, None))?;
    let target = html::validate_export_target(&args.html)?;

    let view_run = SimViewRun::from_verified(verified);
    let rendered = html::render_html(&view_run)?;
    let include_payload = view_run.manifest.payload == PayloadMode::Included;

    // [CANTON-NOTE: DEFENSIVE] Always write HTML exports with mode 0600 (`RT-044`), even for
    // `PayloadMode::Redacted`, because party IDs, template IDs, visibility matrices, and errors
    // are sensitive ledger metadata.
    html::write_html_atomic(&target, rendered.as_bytes(), true)?;

    if include_payload {
        let norm = strip_trailing_separators(&target);
        eprintln!(
            "WARNING: simrun '{}' includes unredacted contract payloads; exported HTML '{}' written with mode 0600",
            view_run.id,
            norm.display()
        );
    }

    Ok(())
}
