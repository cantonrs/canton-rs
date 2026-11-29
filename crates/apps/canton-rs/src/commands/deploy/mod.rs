//! One-command declarative idempotent project deployment (`canton-rs deploy`, `S-ECO-002`).
//!
//! Covers:
//! - `canton-rs deploy init [--from-daml-yaml <path>] [--output <path>] [--force]`
//! - `canton-rs deploy [--profile <name>] [--file <path>] [--dry-run] [--no-build] [--skip-scripts] [--re-run-scripts] [--format text|json]`
//! - `canton-rs deploy status [--profile <name>] [--file <path>] [--format text|json]`
//!
//! [CANTON-NOTE: INVARIANT] `--dry-run` and `deploy status` MUST issue only read-only Ledger API
//! requests (`GET` and `POST /v2/package-vetting/list`) and zero write mutations, and NEVER write
//! `.canton-deploy/<profile>.lock.json`. Plaintext Bearer tokens are never written to lock files
//! or emitted in error messages (`Axiom E4`).

pub mod builder;
pub mod executor;
pub mod lock;
pub mod manifest;
pub mod planner;
pub mod remote;

#[cfg(test)]
mod tests;

use std::fs;
use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};

use crate::commands::exit_code::{exit_with_message, EXIT_PREFLIGHT};

use self::builder::{
    load_and_validate_dars, resolve_and_build_dars, DarBuildOptions, OsBuilderRunner,
};
use self::executor::execute_deployment_plan;
use self::manifest::{
    load_deploy_lock, load_deploy_manifest, lock_file_path, parse_daml_yaml, render_init_manifest,
    resolve_profile_participants, validate_profile_config,
};
use self::planner::{
    build_deploy_plan, fetch_all_participant_states, render_plan_json, render_plan_text,
    PlanBuildOptions,
};

/// Output format for `canton-rs deploy` and `canton-rs deploy status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum DeployFormatArg {
    Text,
    Json,
}

/// Top-level arguments for `canton-rs deploy`.
#[derive(Args, Debug, Clone)]
pub struct DeployArgs {
    #[command(subcommand)]
    pub action: Option<DeployAction>,

    /// Deployment profile name defined under `profiles:` in the manifest.
    #[arg(long, default_value = "localnet")]
    pub profile: String,

    /// Path to the declarative deployment manifest (`canton-deploy.yaml`).
    #[arg(short = 'f', long = "file", default_value = "canton-deploy.yaml")]
    pub file: PathBuf,

    /// Compute and display the deployment plan without performing any remote writes.
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,

    /// Skip invoking external `dpm`/`damlc` build tools and consume prebuilt DARs directly.
    #[arg(long, default_value_t = false)]
    pub no_build: bool,

    /// Skip stage 5 (`scripts:`) execution.
    #[arg(long, default_value_t = false)]
    pub skip_scripts: bool,

    /// Re-run scripts even when their `run_once_key` is already recorded in the lock file.
    #[arg(long, default_value_t = false)]
    pub re_run_scripts: bool,

    /// Resolve remote DARs strictly from local content-addressed cache without network calls.
    #[arg(long, default_value_t = false)]
    pub offline: bool,

    /// Fail closed (exit 3) if any remote DAR is missing from lock.json or its SHA-256 differs from the lock.
    #[arg(long, default_value_t = false)]
    pub frozen_lockfile: bool,

    /// Bypass cached remote DAR index entries and re-fetch from remote origin (incompatible with --offline).
    #[arg(long, default_value_t = false)]
    pub refresh: bool,

    /// Override the content-addressed remote DAR cache directory.
    #[arg(long = "cache-dir")]
    pub cache_dir: Option<PathBuf>,

    /// Output format (`text` or `json`).
    #[arg(long, value_enum, default_value = "text")]
    pub format: DeployFormatArg,
}

/// Subcommands under `canton-rs deploy`.
#[derive(Subcommand, Debug, Clone)]
pub enum DeployAction {
    /// Generate a starter `canton-deploy.yaml` manifest (optionally seeded from `daml.yaml`).
    Init(DeployInitArgs),

    /// Inspect live remote status and pending deployment drift without mutating participants.
    Status(DeployStatusArgs),
}

/// Arguments for `canton-rs deploy init`.
#[derive(Args, Debug, Clone)]
pub struct DeployInitArgs {
    /// Optional `daml.yaml` file used to pre-populate project metadata and `init-script`.
    #[arg(long = "from-daml-yaml")]
    pub from_daml_yaml: Option<PathBuf>,

    /// Destination manifest file path.
    #[arg(short = 'o', long = "output", default_value = "canton-deploy.yaml")]
    pub output: PathBuf,

    /// Overwrite the output file if it already exists.
    #[arg(long, default_value_t = false)]
    pub force: bool,
}

/// Arguments for `canton-rs deploy status`.
#[derive(Args, Debug, Clone)]
pub struct DeployStatusArgs {
    /// Deployment profile name defined under `profiles:` in the manifest.
    #[arg(long, default_value = "localnet")]
    pub profile: String,

    /// Path to the declarative deployment manifest (`canton-deploy.yaml`).
    #[arg(short = 'f', long = "file", default_value = "canton-deploy.yaml")]
    pub file: PathBuf,

    /// Resolve remote DARs strictly from local content-addressed cache without network calls.
    #[arg(long, default_value_t = false)]
    pub offline: bool,

    /// Fail closed (exit 3) if any remote DAR is missing from lock.json or its SHA-256 differs from the lock.
    #[arg(long, default_value_t = false)]
    pub frozen_lockfile: bool,

    /// Override the content-addressed remote DAR cache directory.
    #[arg(long = "cache-dir")]
    pub cache_dir: Option<PathBuf>,

    /// Output format (`text` or `json`).
    #[arg(long, value_enum, default_value = "text")]
    pub format: DeployFormatArg,
}

/// Redacts any known secret values from user-visible error strings (`Axiom E4`).
pub(crate) fn sanitize_secrets(raw: &str, secrets: &[String]) -> String {
    let mut sanitized = raw.to_string();
    for secret in secrets {
        if !secret.is_empty() && sanitized.contains(secret.as_str()) {
            sanitized = sanitized.replace(secret.as_str(), "[REDACTED]");
        }
    }
    sanitized
}

/// Dispatches `canton-rs deploy` (`init`, `status`, or default apply/`--dry-run`).
pub fn execute_deploy(args: DeployArgs) -> Result<(), String> {
    match args.action {
        Some(DeployAction::Init(init_args)) => cmd_init(&init_args),
        Some(DeployAction::Status(status_args)) => cmd_apply_or_status(&DeployRunRequest {
            profile: status_args.profile,
            file: status_args.file,
            dry_run: true,
            no_build: true,
            skip_scripts: false,
            re_run_scripts: false,
            offline: status_args.offline,
            frozen_lockfile: status_args.frozen_lockfile,
            refresh: false,
            cache_dir: status_args.cache_dir,
            format: status_args.format,
        }),
        None => cmd_apply_or_status(&DeployRunRequest {
            profile: args.profile,
            file: args.file,
            dry_run: args.dry_run,
            no_build: args.no_build,
            skip_scripts: args.skip_scripts,
            re_run_scripts: args.re_run_scripts,
            offline: args.offline,
            frozen_lockfile: args.frozen_lockfile,
            refresh: args.refresh,
            cache_dir: args.cache_dir,
            format: args.format,
        }),
    }
}

struct DeployRunRequest {
    profile: String,
    file: PathBuf,
    dry_run: bool,
    no_build: bool,
    skip_scripts: bool,
    re_run_scripts: bool,
    offline: bool,
    frozen_lockfile: bool,
    refresh: bool,
    cache_dir: Option<PathBuf>,
    format: DeployFormatArg,
}

fn cmd_init(args: &DeployInitArgs) -> Result<(), String> {
    if args.output.exists() && !args.force {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "refusing to overwrite existing '{}' (pass --force to overwrite)",
                args.output.display()
            ),
        ));
    }

    let daml_meta = match &args.from_daml_yaml {
        Some(path) => Some((path.as_path(), parse_daml_yaml(path)?)),
        None => None,
    };

    let yaml = render_init_manifest(daml_meta.as_ref().map(|(p, m)| (*p, m)));
    if let Some(parent) = args.output.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
    }
    fs::write(&args.output, yaml)
        .map_err(|e| format!("failed to write '{}': {e}", args.output.display()))?;
    println!("Wrote deployment manifest to {}", args.output.display());
    Ok(())
}

fn cmd_apply_or_status(req: &DeployRunRequest) -> Result<(), String> {
    if req.offline && req.refresh {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "--offline and --refresh cannot be used together",
        ));
    }

    let manifest = load_deploy_manifest(&req.file)?;
    let profile = manifest.profile(&req.profile)?;
    let participants = resolve_profile_participants(profile)?;
    let mut secrets: Vec<String> = participants
        .values()
        .filter_map(|p| p.token.clone())
        .collect();
    // [CANTON-NOTE: INVARIANT] Also scrub remote DAR registry credentials (`R6`, `NC-DAR3-2`)
    // from stdout, stderr, and error messages.
    for env_key in ["GITHUB_TOKEN", "GH_TOKEN", "CANTON_RS_OCI_TOKEN"] {
        if let Ok(val) = std::env::var(env_key) {
            if !val.is_empty() {
                let trimmed = val.trim().to_string();
                if !trimmed.is_empty() && trimmed != val {
                    secrets.push(trimmed);
                }
                secrets.push(val);
            }
        }
    }

    let run = || -> Result<(String, Vec<String>), String> {
        validate_profile_config(profile, &participants)?;

        // Load existing lock file BEFORE Stage 1 (read-only; never written on `--dry-run` or
        // `deploy status`) so `--frozen-lockfile` and `--offline` enforce remote DAR pins before
        // any remote fetch or ledger mutation (`S-DAR-003`).
        let lock_path = lock_file_path(&manifest.base_dir, &req.profile)?;
        let mut lock = load_deploy_lock(&lock_path, &req.profile)?;

        // Stage 1: Build or resolve prebuilt/remote DARs (never builds in `deploy status` or `--no-build`).
        let runner = OsBuilderRunner;
        let dar_opts = DarBuildOptions {
            no_build: req.no_build,
            offline: req.offline,
            frozen_lockfile: req.frozen_lockfile,
            refresh: req.refresh,
            cache_dir: req.cache_dir.clone(),
        };
        let build_result = resolve_and_build_dars(
            &manifest.project,
            &manifest.base_dir,
            &dar_opts,
            &lock,
            &runner,
        )?;

        // Stage 2 (local): SHA-256 package ID verification, upload checks, and cross-DAR upgrade checks.
        let validated_dars = load_and_validate_dars(&build_result.dars)?;

        // Read-only remote inspection + Stage 2 remote upgrade check against vetted participant packages.
        let remote_states = fetch_all_participant_states(
            profile,
            &participants,
            &validated_dars,
            profile.upgrade_check,
        )?;

        let plan_opts = PlanBuildOptions {
            profile_name: &req.profile,
            base_dir: &manifest.base_dir,
            dry_run: req.dry_run,
            skip_scripts: req.skip_scripts,
            re_run_scripts: req.re_run_scripts,
            frozen_lockfile: req.frozen_lockfile,
            default_init_script: build_result
                .daml_meta
                .as_ref()
                .and_then(|m| m.init_script.as_deref()),
        };
        let planned = build_deploy_plan(
            profile,
            &participants,
            &validated_dars,
            &remote_states,
            &lock,
            &plan_opts,
        )?;

        let final_plan = if req.dry_run {
            planned.plan
        } else {
            execute_deployment_plan(
                &planned,
                &participants,
                &validated_dars,
                &build_result.remote_dars,
                &lock_path,
                &mut lock,
            )?
        };

        let rendered = match req.format {
            DeployFormatArg::Json => render_plan_json(&final_plan)?,
            DeployFormatArg::Text => render_plan_text(&final_plan),
        };
        Ok((rendered, build_result.warnings))
    };

    match run() {
        Ok((rendered, warnings)) => {
            for warning in &warnings {
                eprintln!("warning: {}", sanitize_secrets(warning, &secrets));
            }
            println!("{}", sanitize_secrets(&rendered, &secrets));
            Ok(())
        }
        Err(err) => Err(sanitize_secrets(&err, &secrets)),
    }
}
