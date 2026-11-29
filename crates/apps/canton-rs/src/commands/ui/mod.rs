//! Zero-Docker / Zero-NPM / Zero-CDN embedded local Participant web viewer (`canton-rs ui`, `S-ECO-004`).
//!
//! [CANTON-NOTE: INVARIANT] Strictly read-only, participant-scoped BFF (`E-RO`): every upstream
//! call passes through `ReadOnlyLedgerClient` or read-only RFC 6455 WS `/v2/updates`, binds
//! `127.0.0.1:18080` by default (`E2`/`E3`), rejects `PROTECTED_HUB_PORTS` and unapproved
//! non-loopback addresses with `EXIT_PREFLIGHT (2)`, enforces strict CSP + `Host`/`Origin` `403`,
//! and masks bearer tokens with `$CANTON_RS_TOKEN` (`E4`).

pub(crate) mod api_proxy;
pub(crate) mod lab;
pub(crate) mod packages;
pub(crate) mod server;
pub(crate) mod snippets;
pub(crate) mod ws_bridge;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Args;
use serde::Serialize;
use tokio::sync::{Notify, Semaphore};

use crate::commands::dar::cache::{resolve_dar_source, ResolveOptions};
use crate::commands::dar::inspect::{
    inspect_loaded_dar, load_dar_verified, DependencySummary, PackageInspection,
};
use crate::commands::exit_code::{decode_exit, exit_with_message, EXIT_PREFLIGHT};
use crate::commands::mcp::http_transport::DEFAULT_SHUTDOWN_DRAIN;
use crate::commands::mcp::readonly_guard::{
    resolve_http_auth_token, validate_bind_and_port, ReadOnlyLedgerClient, DEFAULT_BLOCKING_TIMEOUT,
};
use crate::commands::mcp::run_detached_blocking;
use crate::commands::supervisor::creds::{
    resolve_cli_auth, resolve_explicit_token, CliAuthTarget, ExplicitTokenArgs,
};
use crate::commands::supervisor::query::parse_http_url;
use crate::commands::supervisor::registry::resolve_target_state_dir;
use crate::commands::supervisor::status::{collect_daemon_status, DaemonStatusReport};

use self::lab::LabState;
use self::server::{bind_ui_listener, serve_ui};
use self::snippets::UiSnippets;
use self::ws_bridge::MAX_CONCURRENT_SSE_STREAMS;

/// Default local UI listener port (`127.0.0.1:18080`, disjoint from `PROTECTED_HUB_PORTS`).
pub(crate) const DEFAULT_UI_PORT: u16 = 18_080;

/// Maximum items returned by paginated UI BFF endpoints (`/api/v1/acs`, `/api/v1/parties`, `/api/v1/updates`).
pub(crate) const MAX_UI_PAGE_LIMIT: usize = 200;

/// CLI arguments for `canton-rs ui` (`S-ECO-004`).
#[derive(Args, Debug, Clone)]
pub struct UiArgs {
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

    /// HTTP listener bind address (defaults to `127.0.0.1`; non-loopback requires `--allow-non-loopback`).
    #[arg(long, default_value = "127.0.0.1")]
    pub bind: String,

    /// HTTP listener port (defaults to `18080`; protected hub ports rejected with exit 2).
    #[arg(long, default_value_t = DEFAULT_UI_PORT)]
    pub port: u16,

    /// Explicit opt-in required to bind `--bind` on a non-loopback interface.
    #[arg(long, default_value_t = false)]
    pub allow_non_loopback: bool,

    /// Environment variable holding a bearer JWT for authenticated Participant Ledger JSON APIs.
    #[arg(long, conflicts_with = "token_file")]
    pub token_env: Option<String>,

    /// File holding a bearer JWT for authenticated Participant Ledger JSON APIs.
    #[arg(long)]
    pub token_file: Option<PathBuf>,

    /// Environment variable holding a shared bearer token required on incoming HTTP requests.
    /// Mandatory when `--allow-non-loopback` is enabled (`RT-014`).
    #[arg(long)]
    pub http_auth_token_env: Option<String>,

    /// Local `.dar` archive(s) or remote DAR source(s) (`https://...`, `gh:owner/repo@tag/asset.dar`)
    /// resolved at CLI startup into the verified local cache (`R7` Zero-CDN preserved).
    #[arg(long = "dar")]
    pub dars: Vec<String>,

    /// Open the local UI URL in the default desktop browser after binding.
    #[arg(long, default_value_t = false)]
    pub open: bool,
}

/// Summary metadata for one operator-provided `--dar` archive.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LocalDarSummary {
    pub path: String,
    pub main_package_id: String,
    pub main_package_name: Option<String>,
    pub main_package_version: Option<String>,
    pub package_count: usize,
}

/// Pre-inspected package entry indexed from an operator-provided `--dar` archive.
#[derive(Clone, Debug)]
pub(crate) struct LocalDarPackageEntry {
    pub dar_path_display: String,
    pub inspection: PackageInspection,
    pub dependencies: Vec<DependencySummary>,
}

/// Shared runtime state for `canton-rs ui` HTTP BFF and SSE handlers.
#[derive(Clone, Debug)]
pub(crate) struct UiServer {
    name: Option<String>,
    state_dir: Option<PathBuf>,
    url: Option<String>,
    participant: Option<String>,
    token_env: Option<String>,
    token_file: Option<PathBuf>,
    http_auth_token: Option<String>,
    allow_non_loopback: bool,
    local_packages: Arc<BTreeMap<String, LocalDarPackageEntry>>,
    local_dars: Arc<Vec<LocalDarSummary>>,
    lab: Arc<LabState>,
    sse_permits: Arc<Semaphore>,
    started_at: Instant,
}

impl UiServer {
    /// Validates `args` fail-closed (`EXIT_PREFLIGHT = 2` / `EXIT_MISMATCH = 3`) and constructs [`UiServer`].
    pub(crate) fn from_args(args: &UiArgs) -> Result<Self, String> {
        validate_bind_and_port(&args.bind, args.port, args.allow_non_loopback)?;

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

        // [CANTON-NOTE: DEFENSIVE] RT-014: non-loopback UI listeners require explicit
        // `--http-auth-token-env` and refuse proxying auto-minted dev-auth participant_admin JWTs.
        let http_auth_token =
            resolve_http_auth_token(args.http_auth_token_env.as_deref(), args.allow_non_loopback)?;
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

        let mut local_packages: BTreeMap<String, LocalDarPackageEntry> = BTreeMap::new();
        let mut local_dars: Vec<LocalDarSummary> = Vec::with_capacity(args.dars.len());
        // [CANTON-NOTE: INVARIANT] Axiom R7: resolve any remote `--dar` sources during CLI
        // startup into the verified local cache so embedded UI assets remain 100% Zero-CDN.
        // [CANTON-NOTE: DEFENSIVE] RT-014: expose only the DAR basename (not host absolute paths)
        // in UI API responses.
        for raw_dar in &args.dars {
            let resolved = resolve_dar_source(raw_dar, &ResolveOptions::default())?;
            let loaded = load_dar_verified(&resolved.local_path)?;
            let inspected =
                inspect_loaded_dar(&loaded).map_err(|e| exit_with_message(EXIT_PREFLIGHT, e))?;
            let path_display = resolved
                .local_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("local.dar")
                .to_string();
            local_dars.push(LocalDarSummary {
                path: path_display.clone(),
                main_package_id: inspected.main_package_id.clone(),
                main_package_name: inspected.main_package_name.clone(),
                main_package_version: inspected.main_package_version.clone(),
                package_count: inspected.packages.len(),
            });
            for pkg in inspected.packages {
                local_packages
                    .entry(pkg.package_id.clone())
                    .or_insert_with(|| LocalDarPackageEntry {
                        dar_path_display: path_display.clone(),
                        inspection: pkg,
                        dependencies: inspected.dependencies.clone(),
                    });
            }
        }
        local_dars.sort_by(|a, b| a.path.cmp(&b.path));

        Ok(Self {
            name: args.name.clone(),
            state_dir: args.state_dir.clone(),
            url: args.url.clone(),
            participant: args.participant.clone(),
            token_env: args.token_env.clone(),
            token_file: args.token_file.clone(),
            http_auth_token,
            allow_non_loopback: args.allow_non_loopback,
            local_packages: Arc::new(local_packages),
            local_dars: Arc::new(local_dars),
            lab: Arc::new(LabState::new()),
            sse_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_SSE_STREAMS)),
            started_at: Instant::now(),
        })
    }

    pub(crate) fn lab(&self) -> &LabState {
        &self.lab
    }

    pub(crate) fn http_auth_token(&self) -> Option<&str> {
        self.http_auth_token.as_deref()
    }

    pub(crate) fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub(crate) fn participant_override(&self) -> Option<&str> {
        self.participant.as_deref()
    }

    pub(crate) fn local_package(&self, package_id: &str) -> Option<&LocalDarPackageEntry> {
        self.local_packages.get(package_id)
    }

    pub(crate) fn local_dars(&self) -> &[LocalDarSummary] {
        &self.local_dars
    }

    pub(crate) fn sse_permits(&self) -> &Arc<Semaphore> {
        &self.sse_permits
    }

    /// Reads any configured explicit bearer token purely for belt-and-suspenders output redaction.
    pub(crate) fn active_secret_token(&self) -> Option<String> {
        let explicit = ExplicitTokenArgs {
            token_env: self.token_env.as_deref(),
            token_file: self.token_file.as_deref(),
        };
        resolve_explicit_token(&explicit).ok().flatten()
    }

    /// Builds a deterministic [`UiSnippets`] formatter targeting the active participant URL.
    pub(crate) fn snippets_for(&self, client: Option<&ReadOnlyLedgerClient>) -> UiSnippets {
        let base_url = client
            .map(|c| c.base_url().to_string())
            .or_else(|| self.url.clone());
        let has_auth = client.is_some_and(ReadOnlyLedgerClient::has_token)
            || self.token_env.is_some()
            || self.token_file.is_some();
        UiSnippets::new(base_url, has_auth)
    }

    /// Resolves the live read-only participant client and optional [`DaemonStatusReport`] on a
    /// detached OS thread so `collect_daemon_status`'s internal Tokio runtime never panics.
    pub(crate) async fn resolve_ledger_target(
        &self,
    ) -> Result<(ReadOnlyLedgerClient, Option<DaemonStatusReport>), String> {
        let url_cfg = self.url.clone();
        let name_cfg = self.name.clone();
        let state_dir_cfg = self.state_dir.clone();
        let participant_cfg = self.participant.clone();
        let token_env_cfg = self.token_env.clone();
        let token_file_cfg = self.token_file.clone();
        let allow_non_loopback = self.allow_non_loopback;

        run_detached_blocking("ui-resolve-target", DEFAULT_BLOCKING_TIMEOUT, move || {
            let (target, resolved_participant, daemon_status) = if let Some(ref raw_url) = url_cfg {
                let parsed = parse_http_url(raw_url)
                    .map_err(|e| decode_exit(&e).1.unwrap_or(&e).to_string())?;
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
                    .map_err(|e| decode_exit(&e).1.unwrap_or(&e).to_string())?;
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
                let parsed = parse_http_url(&ep.url)
                    .map_err(|e| decode_exit(&e).1.unwrap_or(&e).to_string())?;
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
            .map_err(|e| decode_exit(&e).1.unwrap_or(&e).to_string())?;

            if allow_non_loopback && auth.as_ref().is_some_and(|a| a.is_dev_auto_signed) {
                return Err(
                    "refusing to proxy auto-minted dev-auth participant_admin JWT over non-loopback UI HTTP listener"
                        .to_string(),
                );
            }
            let token = auth.map(|a| a.token);
            Ok((ReadOnlyLedgerClient::new(target, token), daemon_status))
        })
        .await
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

fn try_open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let opener = "open";
    #[cfg(all(unix, not(target_os = "macos")))]
    let opener = "xdg-open";
    #[cfg(not(unix))]
    let opener = "cmd";

    #[cfg(unix)]
    let res = Command::new(opener)
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    #[cfg(not(unix))]
    let res = Command::new(opener)
        .args(["/C", "start", "", url])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    if let Err(e) = res {
        eprintln!("canton-rs ui: could not open browser via '{opener}': {e}");
    }
}

fn format_startup_banner(
    ui_url: &str,
    args: &UiArgs,
    local_dars: &[LocalDarSummary],
    total_local_packages: usize,
) -> String {
    let version = env!("CARGO_PKG_VERSION");

    let mut target = if let Some(ref name) = args.name {
        name.clone()
    } else if let Some(ref url) = args.url {
        url.clone()
    } else if let Some(ref dir) = args.state_dir {
        dir.display().to_string()
    } else {
        "localnet (auto)".to_string()
    };
    if let Some(ref participant) = args.participant {
        target.push_str(&format!(" · participant: {participant}"));
    }

    let dars_summary = if local_dars.is_empty() {
        "none (live participant packages)".to_string()
    } else {
        let first_name = Path::new(&local_dars[0].path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&local_dars[0].path);
        if local_dars.len() == 1 {
            format!("{first_name} ({total_local_packages} packages indexed)")
        } else {
            format!(
                "{first_name} (+{} more, {total_local_packages} packages indexed)",
                local_dars.len() - 1
            )
        }
    };

    format!(
        "\n\
         \x20 Canton Studio v{version}\n\
         \x20 ──────────────────────────────────────────────────────\n\
         \x20 Local   {ui_url}\n\
         \x20 Target  {target} (Live: Read-Only · Lab: In-Memory)\n\
         \x20 DARs    {dars_summary}\n\
         \x20 Stop    press Ctrl+C\n"
    )
}

fn print_startup_banner(ui_url: &str, args: &UiArgs, server: &UiServer) {
    if std::io::stderr().is_terminal() {
        let banner = format_startup_banner(
            ui_url,
            args,
            server.local_dars(),
            server.local_packages.len(),
        );
        eprintln!("{banner}");
    } else {
        eprintln!("canton-rs ui (read-only, participant-scoped) listening on {ui_url}");
    }
}

/// CLI entrypoint for `canton-rs ui` (`S-ECO-004`).
pub fn execute_ui(args: UiArgs) -> Result<(), String> {
    let server = Arc::new(UiServer::from_args(&args)?);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build UI async runtime: {e}"))?;

    rt.block_on(async move {
        let listener = bind_ui_listener(&args.bind, args.port, args.allow_non_loopback).await?;
        let local_addr = listener.local_addr().map_err(|e| e.to_string())?;
        let ui_url = format!("http://{local_addr}/");
        print_startup_banner(&ui_url, &args, &server);
        if server.http_auth_token().is_none()
            && (args.token_env.is_some()
                || args.token_file.is_some()
                || args.name.is_some()
                || args.state_dir.is_some())
        {
            eprintln!(
                "canton-rs ui: warning: loopback HTTP listener has no --http-auth-token-env; \
                 local processes on this host can query the UI BFF with the server's backend credentials"
            );
        }
        if args.open {
            try_open_browser(&ui_url);
        }

        let shutdown = Arc::new(Notify::new());
        let sig_shutdown = Arc::clone(&shutdown);
        tokio::spawn(async move {
            wait_shutdown_signal().await;
            sig_shutdown.notify_waiters();
        });

        serve_ui(
            listener,
            server,
            args.allow_non_loopback,
            shutdown,
            Duration::from_secs(DEFAULT_SHUTDOWN_DRAIN.as_secs()),
        )
        .await
    })
}
