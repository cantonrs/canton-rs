//! Terraform-style deterministic Plan-Hash apply gate & automatic pre-apply snapshot guard
//! (`canton-rs daemon plan` / `canton-rs daemon apply`, `S-OPS-001` Tier 0).
//!
//! [CANTON-NOTE: INVARIANT]
//! - `daemon plan` is strictly side-effect-free on `<state_dir>`: it never creates directories,
//!   never binds sockets, never calls `/_quiesce/pause`, and never writes under `<state_dir>`.
//! - `daemon apply --plan-hash <64-hex>` validates `--plan-file` canonical integrity & TTL,
//!   recomputes the live plan at apply time (TOCTOU drift protection), blocks on failed LSU/serial
//!   pre-flight, takes an automatic pre-apply snapshot (`<state_dir>/pre-apply-backups/<plan_hash[..12]>-<ts>.tar`)
//!   after probing backup dir writability, verifies `/readyz`, and records a `0600` append-only
//!   audit entry in `<state_dir>/plan-audit.jsonl`.

pub mod apply;
pub mod diff;
pub mod hash;

pub use self::apply::cmd_daemon_apply;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ledger_json_api::canton_log::LogEncoder;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use thiserror::Error;

use self::diff::{
    aggregate_risk_level, compute_plan_diff, evaluate_lsu_preflight, forbids_skipping_pre_snapshot,
    parse_psid_pv_and_serial, probe_lsu_preflight, requires_lsu_preflight, CanonicalStackState,
    LivePackageInfo, LsuPreflightDiag, ObservedLiveState, PlanDiffItem, RiskLevel,
};
use self::hash::{
    canonicalize_stack, compute_expires_at, compute_plan_hash, redact_secret_url,
    sha256_file_prefixed, write_plan_file_0600, CanonicalizeStackOpts, DEFAULT_PLAN_TTL_SECS,
};
use super::cli::{resolve_spec_for_up, DaemonApplyArgs, DaemonPlanArgs, StatusFormatArg, UpArgs};
use super::creds::{non_loopback_addresses, ExplicitTokenArgs};
use super::doctor::resolve_doctor_plan;
use super::registry::{is_instance_alive, read_instance_record, resolve_target_state_dir};
use super::snapshot::quiesce::{attach_participant_tokens, resolve_control_nodes, ControlRole};
use super::snapshot::{read_daemon_recipe, DaemonRecipe};
use super::status::collect_daemon_status;
use super::{
    now_unix_secs, DEFAULT_LOG_MAX_BYTES, DEFAULT_LOG_MAX_FILES, DEFAULT_TRACE_RATE_LIMIT,
};
use crate::commands::exit_code::{exit_with_message, EXIT_MISMATCH, EXIT_PREFLIGHT};
use crate::commands::json_http;

/// JSON schema identifier for `canton-rs daemon plan --format json` and `--out <plan.json>`.
pub const PLAN_JSON_SCHEMA: &str = "canton-rs.plan/1";
/// JSON schema identifier for `canton-rs daemon apply --format json`.
pub const APPLY_JSON_SCHEMA: &str = "canton-rs.apply/1";
/// JSON schema identifier for `<state_dir>/plan-audit.jsonl` entries.
pub const PLAN_AUDIT_SCHEMA: &str = "canton-rs.plan-audit/1";
/// Filename of the append-only apply audit log inside `<state_dir>` (mode `0600`).
pub const PLAN_AUDIT_FILE: &str = "plan-audit.jsonl";
/// Subdirectory under `<state_dir>` holding automatic pre-apply snapshot bundles.
pub const PRE_APPLY_BACKUP_DIR: &str = "pre-apply-backups";
/// Optional environment override injecting a deterministic LSU pre-flight JSON snapshot (for tests).
pub const LSU_PREFLIGHT_ENV: &str = "CANTON_RS_LSU_PREFLIGHT_JSON";

/// Domain errors emitted by `plan_gate`.
#[derive(Debug, Error)]
pub enum PlanGateError {
    #[error("malformed --plan-hash '{provided}': expected exactly 64 lowercase hex characters [0-9a-f]{{64}}")]
    MalformedPlanHash { provided: String },
    #[error("invalid --ttl-secs {0}: must be >= 1")]
    InvalidTtl(u64),
    #[error(
        "plan hash mismatch / TOCTOU drift detected: expected '{expected}', recomputed '{actual}'"
    )]
    PlanHashMismatch { expected: String, actual: String },
    #[error("plan file hash mismatch: --plan-file records '{file_hash}' but --plan-hash is '{cli_hash}'")]
    PlanFileHashMismatch { file_hash: String, cli_hash: String },
    #[error("tampered --plan-file: embedded canonical payload hashes to '{recomputed_canonical_hash}', expected '{recorded_hash}'")]
    PlanFileTampered {
        recorded_hash: String,
        recomputed_canonical_hash: String,
    },
    #[error("PlanExpired: plan created_at={created_at_unix_secs}, expires_at={expires_at_unix_secs}, now={now_unix_secs}")]
    PlanExpired {
        created_at_unix_secs: u64,
        expires_at_unix_secs: u64,
        now_unix_secs: u64,
    },
    #[error("apply blocked by pre-flight safety guard: {0}")]
    PlanBlocked(String),
    #[error("pre-apply snapshot opt-out refused: {0}")]
    SnapshotOptOutForbidden(String),
    #[error("pre-apply snapshot failed: {0}")]
    SnapshotFailed(String),
    #[error("apply mutation failed: {0}")]
    ApplyFailed(String),
    #[error("post-apply /readyz verification failed: {0}")]
    ReadyzFailed(String),
    #[error("plan audit log error: {0}")]
    AuditLog(String),
    #[error("manifest/plan resolution error: {0}")]
    Resolution(String),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("I/O error on {path}: {detail}")]
    Io { path: String, detail: String },
}

impl PlanGateError {
    /// Maps each domain error to the structured CLI exit code (`EXIT_PREFLIGHT = 2`, `EXIT_MISMATCH = 3`).
    ///
    /// [CANTON-NOTE: SEMANTICS] Per `S-OPS-001` contract: malformed `--plan-hash` / invalid CLI
    /// flags return `EXIT_PREFLIGHT (2)`; hash mismatch, tampered plan file, TOCTOU drift,
    /// `PlanExpired`, `BLOCKED` LSU, snapshot failure, and readyz failure return `EXIT_MISMATCH (3)`.
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::MalformedPlanHash { .. }
            | Self::InvalidTtl(_)
            | Self::SnapshotOptOutForbidden(_)
            | Self::Resolution(_) => EXIT_PREFLIGHT,
            Self::PlanHashMismatch { .. }
            | Self::PlanFileHashMismatch { .. }
            | Self::PlanFileTampered { .. }
            | Self::PlanExpired { .. }
            | Self::PlanBlocked(_)
            | Self::SnapshotFailed(_)
            | Self::ApplyFailed(_)
            | Self::ReadyzFailed(_) => EXIT_MISMATCH,
            Self::AuditLog(_) | Self::Serialization(_) | Self::Io { .. } => EXIT_PREFLIGHT,
        }
    }

    /// Converts to the CLI `Result<(), String>` encoded exit-code error string.
    pub fn into_cli_error(self) -> String {
        exit_with_message(self.exit_code(), self)
    }
}

/// Canonical payload hashed to produce `plan_hash`.
///
/// [CANTON-NOTE: INVARIANT] Excludes `created_at_unix_secs`, `expires_at_unix_secs`, temp dir
/// prefixes, PIDs, and hostnames so repeated runs produce bit-exact identical `plan_hash` values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanCanonicalPayload {
    pub schema_version: String,
    pub target: CanonicalStackState,
    pub lsu_target_pv: Option<u32>,
    pub source_state_fingerprint: String,
}

/// Complete plan document written to `--out <plan.json>` (`0600`) and printed on `--format json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanDocument {
    pub schema: String,
    pub plan_hash: String,
    pub created_at_unix_secs: u64,
    pub expires_at_unix_secs: u64,
    pub ttl_secs: u64,
    pub risk_level: RiskLevel,
    pub blocked: bool,
    pub block_reasons: Vec<String>,
    pub requires_pre_snapshot: bool,
    pub pre_snapshot_opt_out_forbidden: bool,
    pub pre_snapshot_opt_out_reason: Option<String>,
    pub source_state_fingerprint: String,
    pub lsu_preflight: Option<LsuPreflightDiag>,
    pub diff: Vec<PlanDiffItem>,
    pub canonical: PlanCanonicalPayload,
}

/// One append-only audit entry persisted to `<state_dir>/plan-audit.jsonl` (mode `0600`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanAuditEntry {
    pub schema: String,
    pub plan_hash: String,
    pub operator_uid: String,
    pub risk_level: RiskLevel,
    pub pre_snapshot_path: Option<String>,
    pub pre_snapshot_sha256: Option<String>,
    pub outcome: String,
    pub timestamp_unix_secs: u64,
    pub change_count: usize,
}

/// Machine-readable report emitted by `canton-rs daemon apply --format json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyReport {
    pub schema: String,
    pub plan_hash: String,
    pub risk_level: RiskLevel,
    pub outcome: String,
    pub applied_changes: usize,
    pub pre_snapshot_path: Option<String>,
    pub pre_snapshot_sha256: Option<String>,
    pub audit_log_path: String,
    pub rollback_command: Option<String>,
}

/// Common input bundle shared by `daemon plan` and `daemon apply`.
#[derive(Clone, Debug)]
pub(super) struct PlanInput {
    pub(super) file: Option<PathBuf>,
    pub(super) config: Option<PathBuf>,
    pub(super) bootstrap: Option<PathBuf>,
    pub(super) name: Option<String>,
    pub(super) state_dir: Option<PathBuf>,
    pub(super) dar: Option<PathBuf>,
    pub(super) port_offset: Option<u16>,
    pub(super) state_in_files: bool,
    pub(super) pg_url: Option<String>,
    pub(super) metrics_port: Option<u16>,
    pub(super) log_level: Option<String>,
    pub(super) bind: String,
    pub(super) lsu_target_pv: Option<u32>,
    pub(super) lsu_max_pending_txs: u64,
    pub(super) ttl_secs: u64,
    pub(super) token_env: Option<String>,
    pub(super) token_file: Option<PathBuf>,
}

/// Hash-pinned in-memory snapshot of target files captured at `compute_plan` time (`RT-016`).
///
/// [CANTON-NOTE: INVARIANT] `cmd_daemon_apply` re-verifies on-disk digests against these pinned
/// digests and uploads/persists ONLY these verified bytes, closing the post-`plan_hash` TOCTOU
/// window across the multi-second pre-apply snapshot.
#[derive(Clone, Debug, Default)]
pub(super) struct PinnedApplyArtifacts {
    pub(super) dar_bytes: BTreeMap<String, Vec<u8>>,
    pub(super) manifest_bytes: Option<Vec<u8>>,
    pub(super) dotenv_bytes: Option<Vec<u8>>,
    pub(super) canton_conf_bytes: Option<Vec<u8>>,
    pub(super) bootstrap_bytes: Option<Vec<u8>>,
}

/// Resolved internal plan computation output (includes concrete target paths for `apply`).
pub(super) struct ComputedPlan {
    pub(super) doc: PlanDocument,
    pub(super) state_dir: PathBuf,
    pub(super) eff_instance_name: Option<String>,
    pub(super) target_up_args: UpArgs,
    pub(super) target_dar_paths: BTreeMap<String, PathBuf>,
    pub(super) pinned: PinnedApplyArtifacts,
    pub(super) live_state: ObservedLiveState,
    pub(super) baseline_recipe: Option<DaemonRecipe>,
}

impl From<&DaemonPlanArgs> for PlanInput {
    fn from(a: &DaemonPlanArgs) -> Self {
        Self {
            file: a.file.clone(),
            config: a.config.clone(),
            bootstrap: a.bootstrap.clone(),
            name: a.name.clone(),
            state_dir: a.state_dir.clone(),
            dar: a.dar.clone(),
            port_offset: a.port_offset,
            state_in_files: a.state_in_files,
            pg_url: a.pg_url.clone(),
            metrics_port: a.metrics_port,
            log_level: a.log_level.clone(),
            bind: a.bind.clone(),
            lsu_target_pv: a.lsu_target_pv,
            lsu_max_pending_txs: a.lsu_max_pending_txs,
            ttl_secs: a.ttl_secs,
            token_env: a.token_env.clone(),
            token_file: a.token_file.clone(),
        }
    }
}

impl From<&DaemonApplyArgs> for PlanInput {
    fn from(a: &DaemonApplyArgs) -> Self {
        Self {
            file: a.file.clone(),
            config: a.config.clone(),
            bootstrap: a.bootstrap.clone(),
            name: a.name.clone(),
            state_dir: a.state_dir.clone(),
            dar: a.dar.clone(),
            port_offset: a.port_offset,
            state_in_files: a.state_in_files,
            pg_url: a.pg_url.clone(),
            metrics_port: a.metrics_port,
            log_level: a.log_level.clone(),
            bind: a.bind.clone(),
            lsu_target_pv: a.lsu_target_pv,
            lsu_max_pending_txs: a.lsu_max_pending_txs,
            ttl_secs: DEFAULT_PLAN_TTL_SECS,
            token_env: a.token_env.clone(),
            token_file: a.token_file.clone(),
        }
    }
}

fn parse_log_encoder_label(raw: &str) -> LogEncoder {
    match raw {
        "plain" => LogEncoder::Plain,
        "json" => LogEncoder::Json,
        _ => LogEncoder::Text,
    }
}

/// Builds a non-mutating [`UpArgs`] inheriting persisted runtime flags from `existing_recipe`
/// (when present) so unchanged manifests never report spurious drift or lose flags on reload.
fn build_synthetic_up_args(
    input: &PlanInput,
    resolved_state_dir: Option<&Path>,
    inherited_port_offset: Option<u16>,
    existing_recipe: Option<&DaemonRecipe>,
    fallback_manifest: Option<PathBuf>,
) -> UpArgs {
    let file = match (&input.file, &input.config) {
        (Some(f), _) => Some(f.clone()),
        (None, Some(_)) => None,
        (None, None) => {
            let default_yaml = PathBuf::from("canton-daemon.yaml");
            if default_yaml.exists() {
                Some(default_yaml)
            } else {
                fallback_manifest
            }
        }
    };
    let eff_state_in_files =
        input.state_in_files || existing_recipe.is_some_and(|r| r.state_in_files);
    let eff_bind = if input.bind != "127.0.0.1" {
        input.bind.clone()
    } else {
        existing_recipe
            .map(|r| r.bind.as_str())
            .filter(|b| !b.is_empty())
            .unwrap_or("127.0.0.1")
            .to_string()
    };
    let eff_metrics_bind = existing_recipe
        .map(|r| r.metrics_bind.as_str())
        .filter(|b| !b.is_empty())
        .unwrap_or("127.0.0.1")
        .to_string();
    let (eff_token_env, eff_token_file) = match (&input.token_env, &input.token_file) {
        (Some(te), _) => (Some(te.clone()), None),
        (None, Some(tf)) => (None, Some(tf.clone())),
        (None, None) => (
            existing_recipe.and_then(|r| r.token_env.clone()),
            existing_recipe.and_then(|r| r.token_file.clone()),
        ),
    };
    let eff_pg_url = if eff_state_in_files {
        input.pg_url.clone()
    } else {
        input
            .pg_url
            .clone()
            .or_else(|| existing_recipe.and_then(|r| r.pg_url.clone()))
    };

    UpArgs {
        file,
        config: input.config.clone(),
        bootstrap: input.bootstrap.clone(),
        detach: false,
        name: input.name.clone(),
        state_dir: resolved_state_dir
            .map(Path::to_path_buf)
            .or_else(|| input.state_dir.clone()),
        official_pg_addr: existing_recipe.and_then(|r| r.official_pg_addr.clone()),
        conf_auth_cert: existing_recipe.and_then(|r| r.conf_auth_cert.clone()),
        dar: input
            .dar
            .clone()
            .or_else(|| existing_recipe.and_then(|r| r.dar.clone())),
        state_in_files: eff_state_in_files,
        port_offset: input.port_offset.or(inherited_port_offset),
        same_identity: existing_recipe.is_some_and(|r| r.same_identity),
        official_write: existing_recipe.is_some_and(|r| r.official_write),
        strict_config: existing_recipe.is_some_and(|r| r.strict_config),
        log_encoder: existing_recipe
            .map(|r| parse_log_encoder_label(&r.log_encoder))
            .unwrap_or(LogEncoder::Text),
        log_level: input.log_level.clone(),
        log_diagnostics: None,
        suppress_idle_polls: None,
        no_restart: existing_recipe.is_some_and(|r| r.no_restart),
        metrics_port: input
            .metrics_port
            .or_else(|| existing_recipe.and_then(|r| r.metrics_port)),
        metrics_bind: eff_metrics_bind,
        observability: existing_recipe.is_some_and(|r| r.observability),
        dev_auth: existing_recipe.is_some_and(|r| r.dev_auth),
        bind: eff_bind,
        log_max_bytes: DEFAULT_LOG_MAX_BYTES,
        log_max_files: DEFAULT_LOG_MAX_FILES,
        xray: existing_recipe.is_some_and(|r| r.xray),
        trace_rate_limit: DEFAULT_TRACE_RATE_LIMIT,
        shadow_verify: false,
        shadow_jvm_url: None,
        profile: existing_recipe
            .map(|r| r.profile.clone())
            .unwrap_or_default(),
        group: existing_recipe.map(|r| r.group.clone()).unwrap_or_default(),
        token_env: eff_token_env,
        token_file: eff_token_file,
        pg_url: eff_pg_url,
        worker: false,
    }
}

fn load_baseline_stack(state_dir: &Path, recipe: &DaemonRecipe) -> Option<CanonicalStackState> {
    let manifest_copy = state_dir.join(&recipe.manifest_file);
    let is_conf = recipe.mode == "mode_b" && recipe.manifest_file == "canton.conf";
    let base_up = UpArgs {
        file: (!is_conf && manifest_copy.is_file()).then_some(manifest_copy.clone()),
        config: is_conf.then_some(manifest_copy).or_else(|| {
            recipe
                .canton_conf_file
                .as_deref()
                .map(|f| state_dir.join(f))
                .filter(|p| p.is_file())
        }),
        bootstrap: recipe
            .bootstrap_file
            .as_deref()
            .map(|f| state_dir.join(f))
            .filter(|p| p.is_file()),
        detach: false,
        name: Some(recipe.instance_name.clone()),
        state_dir: Some(state_dir.to_path_buf()),
        official_pg_addr: recipe.official_pg_addr.clone(),
        conf_auth_cert: recipe.conf_auth_cert.clone(),
        dar: recipe.dar.clone(),
        state_in_files: recipe.state_in_files,
        port_offset: Some(recipe.port_offset),
        same_identity: recipe.same_identity,
        official_write: recipe.official_write,
        strict_config: recipe.strict_config,
        log_encoder: parse_log_encoder_label(&recipe.log_encoder),
        log_level: None,
        log_diagnostics: None,
        suppress_idle_polls: None,
        no_restart: recipe.no_restart,
        metrics_port: recipe.metrics_port,
        metrics_bind: if recipe.metrics_bind.is_empty() {
            "127.0.0.1".to_string()
        } else {
            recipe.metrics_bind.clone()
        },
        observability: recipe.observability,
        dev_auth: recipe.dev_auth,
        bind: if recipe.bind.is_empty() {
            "127.0.0.1".to_string()
        } else {
            recipe.bind.clone()
        },
        log_max_bytes: DEFAULT_LOG_MAX_BYTES,
        log_max_files: DEFAULT_LOG_MAX_FILES,
        xray: recipe.xray,
        trace_rate_limit: DEFAULT_TRACE_RATE_LIMIT,
        shadow_verify: false,
        shadow_jvm_url: None,
        profile: recipe.profile.clone(),
        group: recipe.group.clone(),
        token_env: recipe.token_env.clone(),
        token_file: recipe.token_file.clone(),
        pg_url: recipe.pg_url.clone(),
        worker: false,
    };
    let mut spec = resolve_spec_for_up(&base_up).ok()?;
    // Reflect `dev_auth` in pure memory without touching `state_dir` (never calls `ensure_dev_jwt_key`).
    spec.dev_auth = base_up.dev_auth && non_loopback_addresses(&spec.bind_addresses).is_empty();
    let opts = CanonicalizeStackOpts {
        cli_pg_url: recipe.pg_url.as_deref(),
        pg_schema: recipe.pg_schema.as_deref(),
        cli_dar: recipe.dar.as_deref(),
        extra_dar_files: &[],
        cli_token_env: recipe.token_env.as_deref(),
        cli_token_file: recipe.token_file.as_deref(),
        strict_missing_dars: false,
    };
    let (canon, _) = canonicalize_stack(&spec, &opts).ok()?;
    Some(canon)
}

fn collect_observed_live_state(
    state_dir: &Path,
    recipe: Option<&DaemonRecipe>,
    explicit_tok: &ExplicitTokenArgs<'_>,
) -> Result<ObservedLiveState, PlanGateError> {
    let mut obs = ObservedLiveState {
        instance_exists: state_dir.is_dir(),
        instance_running: state_dir.is_dir() && is_instance_alive(state_dir),
        ..ObservedLiveState::default()
    };

    let recipe_path = state_dir.join(super::snapshot::RECIPE_FILE);
    if recipe_path.is_file() {
        obs.recipe_digest = Some(sha256_file_prefixed(&recipe_path)?);
    }
    if let Some(rec) = recipe {
        let mp = state_dir.join(&rec.manifest_file);
        if mp.is_file() {
            obs.baseline_manifest_digest = Some(sha256_file_prefixed(&mp)?);
        }
    }

    if !obs.instance_running {
        return Ok(obs);
    }

    // [CANTON-NOTE: INVARIANT] RT-016: fail closed when probing a running instance. Swallowing
    // status/auth/participant HTTP errors would present an empty `loaded_packages` set and
    // misclassify a HIGH-risk DAR SCU upgrade as a benign new DAR upload.
    let status = collect_daemon_status(state_dir).map_err(|e| {
        PlanGateError::Resolution(format!(
            "live daemon status probe failed: {}",
            redact_secret_url(&e)
        ))
    })?;
    let rec = recipe.ok_or_else(|| {
        PlanGateError::Resolution(format!(
            "running instance at {} is missing daemon.recipe.json",
            state_dir.display()
        ))
    })?;
    let mut ctrl_nodes = resolve_control_nodes(rec, &status.endpoints).map_err(|e| {
        PlanGateError::Resolution(format!(
            "failed to resolve live control nodes: {}",
            redact_secret_url(&e)
        ))
    })?;
    attach_participant_tokens(state_dir, &mut ctrl_nodes, explicit_tok).map_err(|e| {
        PlanGateError::Resolution(format!(
            "failed to attach participant tokens for live probe: {}",
            redact_secret_url(&e)
        ))
    })?;

    for node in &ctrl_nodes {
        match node.role {
            ControlRole::Participant => {
                let (end_code, end_body) = json_http::call_with_token(
                    &node.target.host,
                    node.target.port,
                    "GET",
                    "/v2/state/ledger-end",
                    None,
                    node.token.as_deref(),
                )
                .map_err(|e| {
                    PlanGateError::Resolution(format!(
                        "participant '{}' GET /v2/state/ledger-end probe failed: {}",
                        node.name,
                        redact_secret_url(&e)
                    ))
                })?;
                if end_code != 200 {
                    return Err(PlanGateError::Resolution(format!(
                        "participant '{}' GET /v2/state/ledger-end returned HTTP {end_code}: {}",
                        node.name,
                        json_http::error_cause(&end_body)
                    )));
                }
                if let Some(offset) = end_body.get("offset").and_then(Json::as_u64) {
                    obs.ledger_ends.insert(node.name.clone(), offset);
                }

                let (pkg_code, pkg_body) = json_http::call_with_token(
                    &node.target.host,
                    node.target.port,
                    "GET",
                    "/v2/packages",
                    None,
                    node.token.as_deref(),
                )
                .map_err(|e| {
                    PlanGateError::Resolution(format!(
                        "participant '{}' GET /v2/packages probe failed: {}",
                        node.name,
                        redact_secret_url(&e)
                    ))
                })?;
                if pkg_code != 200 {
                    return Err(PlanGateError::Resolution(format!(
                        "participant '{}' GET /v2/packages returned HTTP {pkg_code}: {}",
                        node.name,
                        json_http::error_cause(&pkg_body)
                    )));
                }
                if let Some(arr) = pkg_body.get("packageIds").and_then(Json::as_array) {
                    let set: BTreeSet<String> = arr
                        .iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect();
                    obs.loaded_package_ids.insert(node.name.clone(), set);
                }

                // [CANTON-NOTE: INVARIANT] Participant `/v2/package-vetting/list` populates
                // loaded package metadata ONLY; never copy its `topologySerial` into synchronizer
                // `topology_serial_head` (which must come strictly from the sequencer for LSU).
                let (vet_code, vet_body) = json_http::call_json_with_token(
                    &node.target.host,
                    node.target.port,
                    "POST",
                    "/v2/package-vetting/list",
                    Some(&json!({})),
                    node.token.as_deref(),
                )
                .map_err(|e| {
                    PlanGateError::Resolution(format!(
                        "participant '{}' POST /v2/package-vetting/list probe failed: {}",
                        node.name,
                        redact_secret_url(&e)
                    ))
                })?;
                if vet_code != 200 {
                    return Err(PlanGateError::Resolution(format!(
                        "participant '{}' POST /v2/package-vetting/list returned HTTP {vet_code}: {}",
                        node.name,
                        json_http::error_cause(&vet_body)
                    )));
                }
                if let Some(groups) = vet_body.get("vettedPackages").and_then(Json::as_array) {
                    for group in groups {
                        if let Some(pkgs) = group.get("packages").and_then(Json::as_array) {
                            for pkg in pkgs {
                                if let Some(pid) = pkg.get("packageId").and_then(Json::as_str) {
                                    obs.loaded_packages.insert(LivePackageInfo {
                                        package_id: pid.to_string(),
                                        package_name: pkg
                                            .get("packageName")
                                            .and_then(Json::as_str)
                                            .filter(|s| !s.is_empty())
                                            .map(String::from),
                                        package_version: pkg
                                            .get("packageVersion")
                                            .and_then(Json::as_str)
                                            .filter(|s| !s.is_empty())
                                            .map(String::from),
                                    });
                                }
                            }
                        }
                    }
                }
            }
            ControlRole::Sequencer => {
                obs.sequencer_nodes_probed = obs.sequencer_nodes_probed.saturating_add(1);
                match json_http::call(&node.target.host, node.target.port, "GET", "/status", None) {
                    Ok((200, body)) => {
                        if let Some(psid) =
                            body.get("physical_synchronizer_id").and_then(Json::as_str)
                        {
                            obs.synchronizer_psids
                                .insert(node.name.clone(), psid.to_string());
                            if let Some((pv, serial)) = parse_psid_pv_and_serial(psid) {
                                obs.synchronizer_protocol_version = Some(pv);
                                obs.topology_serial_head = Some(serial);
                            }
                        }
                        if let Some(serial) = body
                            .get("topology_serial")
                            .or_else(|| body.get("serial"))
                            .and_then(Json::as_u64)
                        {
                            obs.topology_serial_head = Some(serial);
                        }
                        // [CANTON-NOTE: DEFENSIVE] Never fabricate `pending_topology_txs = Some(0)`
                        // when sequencer `/status` omits the counter; leaving it `None` makes LSU
                        // pre-flight fail closed until verified (`#9474`, `AC-5`).
                        if let Some(pending) = body
                            .get("pending_topology_txs")
                            .or_else(|| body.get("pending_topology_changes"))
                            .and_then(Json::as_u64)
                        {
                            obs.pending_topology_txs = Some(pending);
                        }
                    }
                    Ok((code, body)) => {
                        obs.sequencer_probe_errors.insert(
                            node.name.clone(),
                            format!("HTTP {code}: {}", json_http::error_cause(&body)),
                        );
                    }
                    Err(err) => {
                        obs.sequencer_probe_errors
                            .insert(node.name.clone(), redact_secret_url(&err));
                    }
                }
            }
            ControlRole::Mediator => {}
        }
    }

    Ok(obs)
}

fn capture_pinned_artifacts(
    up_args: &UpArgs,
    target_canonical: &CanonicalStackState,
    target_dar_paths: &BTreeMap<String, PathBuf>,
) -> Result<PinnedApplyArtifacts, PlanGateError> {
    let mut dar_bytes = BTreeMap::new();
    for (key, path) in target_dar_paths {
        let bytes = self::hash::read_regular_file(path)?;
        let actual_sha = self::hash::sha256_bytes_hex(&bytes);
        if let Some(fp) = target_canonical.dars.get(key) {
            if actual_sha != fp.sha256 {
                return Err(PlanGateError::PlanHashMismatch {
                    expected: fp.sha256.clone(),
                    actual: actual_sha,
                });
            }
        }
        dar_bytes.insert(key.clone(), bytes);
    }

    let manifest_bytes = if let Some(ref f) = up_args.file {
        if f.is_file() {
            let bytes = self::hash::read_regular_file(f)?;
            let actual = format!("sha256:{}", self::hash::sha256_bytes_hex(&bytes));
            if let Some(ref expected) = target_canonical.manifest_sha256 {
                if actual != *expected {
                    return Err(PlanGateError::PlanHashMismatch {
                        expected: expected.clone(),
                        actual,
                    });
                }
            }
            Some(bytes)
        } else {
            None
        }
    } else {
        None
    };

    let dotenv_bytes = up_args
        .file
        .as_deref()
        .and_then(Path::parent)
        .map(|p| p.join(".env"))
        .filter(|p| p.is_file())
        .map(|p| self::hash::read_regular_file(&p))
        .transpose()?;

    let canton_conf_bytes = if let Some(ref c) = up_args.config {
        if c.is_file() {
            let bytes = self::hash::read_regular_file(c)?;
            let actual = format!("sha256:{}", self::hash::sha256_bytes_hex(&bytes));
            if let Some(ref expected) = target_canonical.canton_conf_sha256 {
                if actual != *expected {
                    return Err(PlanGateError::PlanHashMismatch {
                        expected: expected.clone(),
                        actual,
                    });
                }
            }
            Some(bytes)
        } else {
            None
        }
    } else {
        None
    };

    let bootstrap_bytes = if let Some(ref b) = up_args.bootstrap {
        if b.is_file() {
            let bytes = self::hash::read_regular_file(b)?;
            let actual = format!("sha256:{}", self::hash::sha256_bytes_hex(&bytes));
            if let Some(ref expected) = target_canonical.bootstrap_sha256 {
                if actual != *expected {
                    return Err(PlanGateError::PlanHashMismatch {
                        expected: expected.clone(),
                        actual,
                    });
                }
            }
            Some(bytes)
        } else {
            None
        }
    } else {
        None
    };

    Ok(PinnedApplyArtifacts {
        dar_bytes,
        manifest_bytes,
        dotenv_bytes,
        canton_conf_bytes,
        bootstrap_bytes,
    })
}

pub(super) fn compute_plan(
    input: &PlanInput,
    now_secs: u64,
) -> Result<ComputedPlan, PlanGateError> {
    let expires_at_unix_secs = compute_expires_at(now_secs, input.ttl_secs)?;

    // Resolve target state_dir without creating any directories or touching disk.
    let explicit_or_named_dir = if input.name.is_some() || input.state_dir.is_some() {
        Some(
            resolve_target_state_dir(input.name.as_deref(), input.state_dir.as_deref())
                .map_err(|e| PlanGateError::Resolution(redact_secret_url(&e)))?,
        )
    } else {
        None
    };

    let existing_rec = explicit_or_named_dir
        .as_deref()
        .and_then(|d| read_instance_record(d).ok().flatten());
    let existing_recipe = explicit_or_named_dir
        .as_deref()
        .and_then(|d| read_daemon_recipe(d).ok());

    let inherited_offset = existing_rec
        .as_ref()
        .map(|r| r.port_offset)
        .or_else(|| existing_recipe.as_ref().map(|r| r.port_offset));
    let fallback_manifest = explicit_or_named_dir.as_deref().and_then(|d| {
        existing_recipe
            .as_ref()
            .map(|r| d.join(&r.manifest_file))
            .filter(|p| p.is_file())
    });

    let up_args = build_synthetic_up_args(
        input,
        explicit_or_named_dir.as_deref(),
        inherited_offset,
        existing_recipe.as_ref(),
        fallback_manifest,
    );

    // Reuse non-mutating `resolve_doctor_plan` (`D-A1`).
    let doctor_plan = resolve_doctor_plan(&up_args, up_args.pg_url.as_deref())
        .map_err(|e| PlanGateError::Resolution(redact_secret_url(&e)))?;

    let state_dir = explicit_or_named_dir.unwrap_or_else(|| doctor_plan.state_dir.clone());
    let baseline_rec = existing_rec.or_else(|| read_instance_record(&state_dir).ok().flatten());
    let baseline_recipe = existing_recipe.or_else(|| read_daemon_recipe(&state_dir).ok());
    let eff_instance_name = input
        .name
        .clone()
        .or_else(|| baseline_rec.as_ref().map(|r| r.name.clone()))
        .or_else(|| baseline_recipe.as_ref().map(|r| r.instance_name.clone()));

    let mut target_spec = resolve_spec_for_up(&up_args)
        .map_err(|e| PlanGateError::Resolution(redact_secret_url(&e)))?;
    // Reflect `dev_auth` in pure memory without touching `state_dir`.
    target_spec.dev_auth =
        up_args.dev_auth && non_loopback_addresses(&target_spec.bind_addresses).is_empty();

    let eff_pg_schema = if !up_args.state_in_files && up_args.pg_url.is_some() {
        eff_instance_name.as_deref().map(|n| format!("{n}-state"))
    } else {
        baseline_recipe
            .as_ref()
            .and_then(|r| r.pg_schema.clone())
            .filter(|_| !up_args.state_in_files)
    };

    let target_opts = CanonicalizeStackOpts {
        cli_pg_url: up_args.pg_url.as_deref(),
        pg_schema: eff_pg_schema.as_deref(),
        cli_dar: up_args.dar.as_deref(),
        extra_dar_files: &doctor_plan.dar_files,
        cli_token_env: up_args.token_env.as_deref(),
        cli_token_file: up_args.token_file.as_deref(),
        strict_missing_dars: true,
    };
    let (target_canonical, target_dar_paths) = canonicalize_stack(&target_spec, &target_opts)?;
    let pinned = capture_pinned_artifacts(&up_args, &target_canonical, &target_dar_paths)?;

    let baseline_canonical = baseline_recipe
        .as_ref()
        .and_then(|r| load_baseline_stack(&state_dir, r));

    let explicit_tok = ExplicitTokenArgs {
        token_env: up_args.token_env.as_deref(),
        token_file: up_args.token_file.as_deref(),
    };
    let live_state =
        collect_observed_live_state(&state_dir, baseline_recipe.as_ref(), &explicit_tok)?;

    let source_state_fingerprint = format!("sha256:{}", compute_plan_hash(&live_state)?);

    let diff = compute_plan_diff(
        baseline_canonical.as_ref(),
        &live_state,
        &target_canonical,
        input.lsu_target_pv,
    );

    let lsu_preflight = if requires_lsu_preflight(&diff, input.lsu_target_pv) {
        let snap = probe_lsu_preflight(
            &live_state,
            input.lsu_target_pv,
            input.lsu_max_pending_txs,
            LSU_PREFLIGHT_ENV,
        );
        Some(evaluate_lsu_preflight(&snap))
    } else {
        None
    };

    let (blocked, block_reasons) = match &lsu_preflight {
        Some(diag) if diag.blocked => (true, diag.reasons.clone()),
        _ => (false, Vec::new()),
    };

    let risk_level = aggregate_risk_level(&diff);
    let pre_snapshot_opt_out_reason = forbids_skipping_pre_snapshot(&diff, input.lsu_target_pv);
    let pre_snapshot_opt_out_forbidden = pre_snapshot_opt_out_reason.is_some();
    let requires_pre_snapshot = live_state.instance_running;

    let canonical = PlanCanonicalPayload {
        schema_version: "canton-rs-plan/v1".to_string(),
        target: target_canonical,
        lsu_target_pv: input.lsu_target_pv,
        source_state_fingerprint: source_state_fingerprint.clone(),
    };
    let plan_hash = compute_plan_hash(&canonical)?;

    let doc = PlanDocument {
        schema: PLAN_JSON_SCHEMA.to_string(),
        plan_hash,
        created_at_unix_secs: now_secs,
        expires_at_unix_secs,
        ttl_secs: input.ttl_secs,
        risk_level,
        blocked,
        block_reasons,
        requires_pre_snapshot,
        pre_snapshot_opt_out_forbidden,
        pre_snapshot_opt_out_reason,
        source_state_fingerprint,
        lsu_preflight,
        diff,
        canonical,
    };

    Ok(ComputedPlan {
        doc,
        state_dir,
        eff_instance_name,
        target_up_args: up_args,
        target_dar_paths,
        pinned,
        live_state,
        baseline_recipe,
    })
}

/// Renders a human-readable summary of [`PlanDocument`].
pub fn render_plan_text(doc: &PlanDocument) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "canton-rs daemon plan (schema={}, risk={}, blocked={})\n",
        doc.schema, doc.risk_level, doc.blocked
    ));
    out.push_str(&format!("  plan_hash                : {}\n", doc.plan_hash));
    out.push_str(&format!(
        "  source_state_fingerprint : {}\n",
        doc.source_state_fingerprint
    ));
    out.push_str(&format!(
        "  ttl_secs                 : {} (expires_at={})\n",
        doc.ttl_secs, doc.expires_at_unix_secs
    ));
    out.push_str(&format!(
        "  pre_apply_snapshot       : required={} (opt_out_forbidden={})\n",
        doc.requires_pre_snapshot, doc.pre_snapshot_opt_out_forbidden
    ));
    if let Some(ref lsu) = doc.lsu_preflight {
        out.push_str(&format!(
            "  lsu_preflight            : blocked={}, current_pv={:?}, target_pv={:?}, serial={:?}, pending_txs={:?}/{}\n",
            lsu.blocked,
            lsu.current_protocol_version,
            lsu.target_protocol_version,
            lsu.topology_serial_head,
            lsu.pending_topology_txs,
            lsu.max_pending_topology_txs
        ));
    }
    for reason in &doc.block_reasons {
        out.push_str(&format!("  [BLOCKED] {reason}\n"));
    }
    if doc.diff.is_empty() {
        out.push_str("  changes                  : 0 (no drift)\n");
    } else {
        out.push_str(&format!("  changes ({}):\n", doc.diff.len()));
        for item in &doc.diff {
            out.push_str(&format!(
                "    [{:<8}] {} — {}\n",
                item.risk.as_str(),
                item.path,
                item.summary
            ));
        }
    }
    out
}

/// Implements `canton-rs daemon plan` (strictly read-only on `state_dir`).
pub fn cmd_daemon_plan(args: DaemonPlanArgs) -> Result<(), String> {
    let input = PlanInput::from(&args);
    let computed = compute_plan(&input, now_unix_secs()).map_err(PlanGateError::into_cli_error)?;

    if let Some(ref out_path) = args.out {
        let encoded = serde_json::to_vec_pretty(&computed.doc)
            .map_err(|e| PlanGateError::Serialization(e.to_string()).into_cli_error())?;
        write_plan_file_0600(out_path, &encoded).map_err(PlanGateError::into_cli_error)?;
    }

    match args.format {
        StatusFormatArg::Json => {
            let encoded = serde_json::to_string_pretty(&computed.doc)
                .map_err(|e| PlanGateError::Serialization(e.to_string()).into_cli_error())?;
            println!("{encoded}");
        }
        StatusFormatArg::Text => {
            print!("{}", render_plan_text(&computed.doc));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    use super::apply::{build_reload_up_argv, validate_plan_file};
    use super::diff::{
        aggregate_risk_level, compute_plan_diff, evaluate_lsu_preflight,
        forbids_skipping_pre_snapshot, parse_psid_pv_and_serial, probe_lsu_preflight,
        CanonicalServiceSpec, CanonicalStackState, ChangeCategory, LivePackageInfo,
        LsuPreflightSnapshot, ObservedLiveState, RiskLevel, DEFAULT_LSU_MAX_PENDING_TXS,
    };
    use super::hash::{
        compute_plan_hash, sha256_bytes_hex, sha256_prefixed, validate_plan_hash_format,
        DarFingerprint, PLAN_HASH_DOMAIN_PREFIX,
    };
    use super::*;
    use crate::commands::supervisor::NodePorts;

    fn sample_service(name: &str, role: &str, http_port: Option<u16>) -> CanonicalServiceSpec {
        CanonicalServiceSpec {
            name: name.to_string(),
            role: role.to_string(),
            ports: NodePorts {
                public: None,
                http_json: http_port,
                grpc_ledger: None,
                admin: None,
                metrics: None,
                p2p: None,
            },
            bind_host: "127.0.0.1".to_string(),
            restart: "unless-stopped".to_string(),
            depends_on: BTreeSet::new(),
            synchronizer_domain: Some("sync-a".to_string()),
            also_synchronizers: BTreeSet::new(),
            storage_kind: "files".to_string(),
            pg_schema: None,
            storage_url_masked: None,
            storage_url_digest: None,
            auth_mode: "none".to_string(),
            auth_cert_sha256: None,
            token_digest: None,
            same_identity: false,
            official_write: false,
            xray: false,
            group: None,
            profiles: BTreeSet::new(),
            dar_digests: BTreeMap::new(),
            env_digests: BTreeMap::new(),
            sanitized_argv: vec!["json-api".to_string()],
            argv_digest: sha256_prefixed("json-api"),
        }
    }

    fn sample_stack() -> CanonicalStackState {
        let mut services = BTreeMap::new();
        services.insert(
            "p1".to_string(),
            sample_service("p1", "participant", Some(7575)),
        );
        CanonicalStackState {
            stack_name: "local-dev".to_string(),
            synchronizer: "sync-a".to_string(),
            logging_level: "info".to_string(),
            logging_diagnostics: "normal".to_string(),
            suppress_idle_polls: true,
            log_encoder: "text".to_string(),
            log_max_bytes: DEFAULT_LOG_MAX_BYTES,
            log_max_files: DEFAULT_LOG_MAX_FILES,
            metrics_port: Some(9464),
            metrics_bind: "127.0.0.1".to_string(),
            xray: false,
            trace_rate_limit_per_sec: DEFAULT_TRACE_RATE_LIMIT,
            observability: false,
            dev_auth: false,
            same_identity: false,
            official_write: false,
            strict_config: false,
            manifest_sha256: Some(sha256_prefixed("yaml-v1")),
            canton_conf_sha256: None,
            bootstrap_sha256: None,
            pg_url_masked: None,
            pg_url_digest: None,
            pg_schema: None,
            cli_token_digest: None,
            masked_env_digests: BTreeMap::new(),
            dars: BTreeMap::new(),
            services,
        }
    }

    #[test]
    fn plan_hash_uses_domain_prefix_and_is_bit_deterministic() {
        let payload = PlanCanonicalPayload {
            schema_version: "canton-rs-plan/v1".to_string(),
            target: sample_stack(),
            lsu_target_pv: None,
            source_state_fingerprint: sha256_prefixed("state-1"),
        };
        let h1 = compute_plan_hash(&payload).expect("hash 1");
        let h2 = compute_plan_hash(&payload).expect("hash 2");
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
        assert!(validate_plan_hash_format(&h1).is_ok());

        let canonical_bytes = hash::canonical_json_bytes(&payload).expect("canonical json");
        let mut expected_input = Vec::from(PLAN_HASH_DOMAIN_PREFIX);
        expected_input.extend_from_slice(&canonical_bytes);
        assert_eq!(h1, sha256_bytes_hex(&expected_input));

        let mut mutated = payload;
        mutated.target.logging_level = "debug".to_string();
        let h3 = compute_plan_hash(&mutated).expect("hash 3");
        assert_ne!(h1, h3);
    }

    #[test]
    fn classifies_all_four_risk_tiers_and_enforces_snapshot_opt_out_policy() {
        let base = sample_stack();
        let live = ObservedLiveState::default();

        // 1. LOW: log level tweak
        let mut low_target = base.clone();
        low_target.logging_level = "debug".to_string();
        let low_diff = compute_plan_diff(Some(&base), &live, &low_target, None);
        assert_eq!(aggregate_risk_level(&low_diff), RiskLevel::Low);
        assert!(forbids_skipping_pre_snapshot(&low_diff, None).is_none());

        // 2. MEDIUM: brand-new DAR upload
        let mut med_target = base.clone();
        med_target.dars.insert(
            "brand-new.dar".to_string(),
            DarFingerprint {
                file_name: "brand-new.dar".to_string(),
                sha256: "1".repeat(64),
                size_bytes: 100,
                main_package_id: Some("2".repeat(64)),
                package_name: Some("brand-new-pkg".to_string()),
                package_version: Some("1.0.0".to_string()),
            },
        );
        let med_diff = compute_plan_diff(Some(&base), &live, &med_target, None);
        assert_eq!(aggregate_risk_level(&med_diff), RiskLevel::Medium);
        assert_eq!(med_diff[0].category, ChangeCategory::NewDarUpload);
        assert!(forbids_skipping_pre_snapshot(&med_diff, None).is_none());

        // 3. HIGH: same-package-name DAR upgrade (SCU) — also forbids snapshot opt-out!
        let mut live_with_v1 = ObservedLiveState::default();
        live_with_v1.loaded_packages.insert(LivePackageInfo {
            package_id: "3".repeat(64),
            package_name: Some("sdx006-pkg".to_string()),
            package_version: Some("1.0.0".to_string()),
        });
        let mut high_target = base.clone();
        high_target.logging_level = "debug".to_string();
        high_target.dars.insert(
            "sdx006-pkg-v2.dar".to_string(),
            DarFingerprint {
                file_name: "sdx006-pkg-v2.dar".to_string(),
                sha256: "4".repeat(64),
                size_bytes: 120,
                main_package_id: Some("5".repeat(64)),
                package_name: Some("sdx006-pkg".to_string()),
                package_version: Some("2.0.0".to_string()),
            },
        );
        let high_diff = compute_plan_diff(Some(&base), &live_with_v1, &high_target, None);
        assert_eq!(aggregate_risk_level(&high_diff), RiskLevel::High);
        assert!(high_diff
            .iter()
            .any(|i| i.category == ChangeCategory::DarPackageUpgrade));
        assert!(forbids_skipping_pre_snapshot(&high_diff, None).is_some());

        // 4. CRITICAL: LSU protocol version switch — also forbids snapshot opt-out!
        let crit_diff = compute_plan_diff(Some(&base), &live, &base, Some(38));
        assert_eq!(aggregate_risk_level(&crit_diff), RiskLevel::Critical);
        assert!(forbids_skipping_pre_snapshot(&crit_diff, Some(38)).is_some());
    }

    #[test]
    fn lsu_preflight_blocks_missing_serial_excessive_pending_and_live_probe_gaps() {
        assert_eq!(
            parse_psid_pv_and_serial("localnet-sync::1220abcdef::37-4"),
            Some((37, 4))
        );

        let missing_serial = evaluate_lsu_preflight(&LsuPreflightSnapshot {
            synchronizer_id: Some("sync::1220aa".to_string()),
            current_protocol_version: Some(37),
            target_protocol_version: Some(38),
            topology_serial_head: None,
            pending_topology_txs: Some(0),
            max_pending_topology_txs: DEFAULT_LSU_MAX_PENDING_TXS,
            probe_error: None,
        });
        assert!(missing_serial.blocked);
        assert!(missing_serial.reasons.iter().any(|r| r.contains("serial")));

        let too_many_pending = evaluate_lsu_preflight(&LsuPreflightSnapshot {
            synchronizer_id: Some("sync::1220aa::37-2".to_string()),
            current_protocol_version: Some(37),
            target_protocol_version: Some(38),
            topology_serial_head: Some(2),
            pending_topology_txs: Some(150),
            max_pending_topology_txs: DEFAULT_LSU_MAX_PENDING_TXS,
            probe_error: None,
        });
        assert!(too_many_pending.blocked);
        assert!(too_many_pending
            .reasons
            .iter()
            .any(|r| r.contains("TOPOLOGY_TOO_MANY_PENDING_TOPOLOGY_TRANSACTIONS")));

        // Blocker-3 regression: live sequencer error, 0 sequencers probed, or omitted pending_txs MUST block!
        let mut live_seq_err = ObservedLiveState {
            instance_running: true,
            sequencer_nodes_probed: 1,
            topology_serial_head: Some(2),
            pending_topology_txs: Some(0),
            ..ObservedLiveState::default()
        };
        live_seq_err
            .sequencer_probe_errors
            .insert("s1".to_string(), "HTTP 503".to_string());
        let diag_err = evaluate_lsu_preflight(&probe_lsu_preflight(
            &live_seq_err,
            Some(38),
            DEFAULT_LSU_MAX_PENDING_TXS,
            "CANTON_RS_UNSET_LSU_TEST_ENV",
        ));
        assert!(diag_err.blocked, "sequencer /status error must fail closed");

        let live_omitted_pending = ObservedLiveState {
            instance_running: true,
            sequencer_nodes_probed: 1,
            topology_serial_head: Some(2),
            pending_topology_txs: None,
            ..ObservedLiveState::default()
        };
        let diag_omitted = evaluate_lsu_preflight(&probe_lsu_preflight(
            &live_omitted_pending,
            Some(38),
            DEFAULT_LSU_MAX_PENDING_TXS,
            "CANTON_RS_UNSET_LSU_TEST_ENV",
        ));
        assert!(
            diag_omitted.blocked,
            "omitted pending_topology_txs must fail closed (never fabricated as 0)"
        );

        let clean = evaluate_lsu_preflight(&LsuPreflightSnapshot {
            synchronizer_id: Some("sync::1220aa::37-2".to_string()),
            current_protocol_version: Some(37),
            target_protocol_version: Some(38),
            topology_serial_head: Some(2),
            pending_topology_txs: Some(5),
            max_pending_topology_txs: DEFAULT_LSU_MAX_PENDING_TXS,
            probe_error: None,
        });
        assert!(!clean.blocked);
    }

    #[test]
    fn validate_plan_file_rejects_tampered_canonical_payload() {
        let dir =
            std::env::temp_dir().join(format!("plan-gate-tamper-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("tampered-plan.json");

        let canonical = PlanCanonicalPayload {
            schema_version: "canton-rs-plan/v1".to_string(),
            target: sample_stack(),
            lsu_target_pv: None,
            source_state_fingerprint: sha256_prefixed("state-1"),
        };
        let valid_hash = compute_plan_hash(&canonical).expect("valid hash");
        let mut tampered_canonical = canonical;
        tampered_canonical.target.logging_level = "TAMPERED_EVIL_LEVEL".to_string();
        tampered_canonical.lsu_target_pv = Some(999);

        let doc = PlanDocument {
            schema: PLAN_JSON_SCHEMA.to_string(),
            plan_hash: valid_hash.clone(),
            created_at_unix_secs: 1_000,
            expires_at_unix_secs: 2_000,
            ttl_secs: 1_000,
            risk_level: RiskLevel::Low,
            blocked: false,
            block_reasons: Vec::new(),
            requires_pre_snapshot: false,
            pre_snapshot_opt_out_forbidden: false,
            pre_snapshot_opt_out_reason: None,
            source_state_fingerprint: sha256_prefixed("state-1"),
            lsu_preflight: None,
            diff: Vec::new(),
            canonical: tampered_canonical,
        };
        std::fs::write(&path, serde_json::to_vec_pretty(&doc).expect("json")).expect("write");

        let err = validate_plan_file(&path, &valid_hash, 1_500)
            .expect_err("tampered canonical payload must be rejected");
        assert_eq!(err.exit_code(), EXIT_MISMATCH);
        assert!(err.to_string().contains("tampered --plan-file"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reload_argv_preserves_all_inherited_recipe_runtime_flags() {
        let recipe = DaemonRecipe {
            schema: "canton-rs.daemon-recipe/1".to_string(),
            mode: "mode_a".to_string(),
            manifest_file: "manifest.yaml".to_string(),
            canton_conf_file: None,
            bootstrap_file: None,
            launch_cwd: PathBuf::from("."),
            instance_name: "ops-inst".to_string(),
            port_offset: 1000,
            pg_url: None,
            pg_schema: None,
            state_in_files: true,
            metrics_port: Some(9500),
            metrics_bind: "0.0.0.0".to_string(),
            profile: vec!["core".to_string(), "edge".to_string()],
            group: vec!["cell-a".to_string()],
            dar: None,
            xray: true,
            no_restart: true,
            strict_config: true,
            same_identity: true,
            official_write: true,
            official_pg_addr: None,
            conf_auth_cert: None,
            token_env: Some("MY_BEARER".to_string()),
            token_file: None,
            log_encoder: "json".to_string(),
            dev_auth: true,
            observability: true,
            bind: "127.0.0.1".to_string(),
            bind_addresses: vec!["127.0.0.1".to_string()],
            services: Vec::new(),
        };
        let input = PlanInput {
            file: Some(PathBuf::from("canton-daemon.yaml")),
            config: None,
            bootstrap: None,
            name: Some("ops-inst".to_string()),
            state_dir: Some(PathBuf::from("/tmp/ops-inst")),
            dar: None,
            port_offset: None,
            state_in_files: false,
            pg_url: None,
            metrics_port: None,
            log_level: None,
            bind: "127.0.0.1".to_string(),
            lsu_target_pv: None,
            lsu_max_pending_txs: DEFAULT_LSU_MAX_PENDING_TXS,
            ttl_secs: DEFAULT_PLAN_TTL_SECS,
            token_env: None,
            token_file: None,
        };
        let up = build_synthetic_up_args(
            &input,
            Some(Path::new("/tmp/ops-inst")),
            Some(recipe.port_offset),
            Some(&recipe),
            None,
        );
        let canonical = PlanCanonicalPayload {
            schema_version: "canton-rs-plan/v1".to_string(),
            target: sample_stack(),
            lsu_target_pv: None,
            source_state_fingerprint: sha256_prefixed("s"),
        };
        let computed = ComputedPlan {
            doc: PlanDocument {
                schema: PLAN_JSON_SCHEMA.to_string(),
                plan_hash: "a".repeat(64),
                created_at_unix_secs: 1,
                expires_at_unix_secs: 2,
                ttl_secs: 1,
                risk_level: RiskLevel::Low,
                blocked: false,
                block_reasons: Vec::new(),
                requires_pre_snapshot: false,
                pre_snapshot_opt_out_forbidden: false,
                pre_snapshot_opt_out_reason: None,
                source_state_fingerprint: sha256_prefixed("s"),
                lsu_preflight: None,
                diff: Vec::new(),
                canonical,
            },
            state_dir: PathBuf::from("/tmp/ops-inst"),
            eff_instance_name: Some("ops-inst".to_string()),
            target_up_args: up,
            target_dar_paths: BTreeMap::new(),
            pinned: PinnedApplyArtifacts::default(),
            live_state: ObservedLiveState::default(),
            baseline_recipe: Some(recipe),
        };
        let argv = build_reload_up_argv(&computed);
        for expected in [
            "--dev-auth",
            "--xray",
            "--observability",
            "--log-encoder",
            "json",
            "--profile",
            "core,edge",
            "--group",
            "cell-a",
            "--no-restart",
            "--strict-config",
            "--same-identity",
            "--official-write",
            "--metrics-bind",
            "0.0.0.0",
            "--token-env",
            "MY_BEARER",
        ] {
            assert!(
                argv.iter().any(|a| a == expected),
                "reload argv missing '{expected}': {argv:?}"
            );
        }
        // RT-017: --pg-url secret must NEVER appear on child argv.
        assert!(
            !argv.iter().any(|a| a == "--pg-url"),
            "reload argv must not expose --pg-url: {argv:?}"
        );
    }

    #[test]
    fn rt016_verify_pinned_target_rejects_post_plan_dar_and_manifest_toctou() {
        let dir = std::env::temp_dir().join(format!("rt016-toctou-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let dar_path = dir.join("app.dar");
        let manifest_path = dir.join("canton-daemon.yaml");
        std::fs::write(&dar_path, b"original-dar-bytes").expect("write dar");
        std::fs::write(&manifest_path, b"name: test\nservices: {}\n").expect("write manifest");

        let dar_sha = self::hash::sha256_bytes_hex(b"original-dar-bytes");
        let mf_sha = format!(
            "sha256:{}",
            self::hash::sha256_bytes_hex(b"name: test\nservices: {}\n")
        );
        let mut target = sample_stack();
        target.manifest_sha256 = Some(mf_sha);
        target.dars.insert(
            "app.dar".to_string(),
            self::hash::DarFingerprint {
                file_name: "app.dar".to_string(),
                sha256: dar_sha,
                size_bytes: 18,
                main_package_id: None,
                package_name: None,
                package_version: None,
            },
        );
        let mut target_dar_paths = BTreeMap::new();
        target_dar_paths.insert("app.dar".to_string(), dar_path.clone());
        let mut up = build_synthetic_up_args(
            &PlanInput {
                file: Some(manifest_path.clone()),
                config: None,
                bootstrap: None,
                name: None,
                state_dir: Some(dir.clone()),
                dar: None,
                port_offset: None,
                state_in_files: true,
                pg_url: None,
                metrics_port: None,
                log_level: None,
                bind: "127.0.0.1".to_string(),
                lsu_target_pv: None,
                lsu_max_pending_txs: DEFAULT_LSU_MAX_PENDING_TXS,
                ttl_secs: DEFAULT_PLAN_TTL_SECS,
                token_env: None,
                token_file: None,
            },
            Some(&dir),
            None,
            None,
            None,
        );
        up.pg_url = Some("postgres://u:SuperSecretPgPass@127.0.0.1:5432/canton".to_string());
        let pinned = capture_pinned_artifacts(&up, &target, &target_dar_paths).expect("pin");
        let canonical = PlanCanonicalPayload {
            schema_version: "canton-rs-plan/v1".to_string(),
            target,
            lsu_target_pv: None,
            source_state_fingerprint: sha256_prefixed("s"),
        };
        let computed = ComputedPlan {
            doc: PlanDocument {
                schema: PLAN_JSON_SCHEMA.to_string(),
                plan_hash: "b".repeat(64),
                created_at_unix_secs: 1,
                expires_at_unix_secs: 2,
                ttl_secs: 1,
                risk_level: RiskLevel::Low,
                blocked: false,
                block_reasons: Vec::new(),
                requires_pre_snapshot: false,
                pre_snapshot_opt_out_forbidden: false,
                pre_snapshot_opt_out_reason: None,
                source_state_fingerprint: sha256_prefixed("s"),
                lsu_preflight: None,
                diff: Vec::new(),
                canonical,
            },
            state_dir: dir.clone(),
            eff_instance_name: None,
            target_up_args: up,
            target_dar_paths,
            pinned,
            live_state: ObservedLiveState::default(),
            baseline_recipe: None,
        };

        // Unchanged disk passes, and reload argv NEVER exposes PG password.
        super::apply::verify_pinned_target_unchanged(&computed).expect("unchanged passes");
        let argv = build_reload_up_argv(&computed);
        assert!(
            !argv.iter().any(|a| a.contains("SuperSecretPgPass")),
            "RT-017: PG password must never appear in reload argv: {argv:?}"
        );

        // Mutate DAR by 1 byte -> PlanHashMismatch (EXIT_MISMATCH = 3).
        std::fs::write(&dar_path, b"original-dar-byteX").expect("tamper dar");
        let err_dar = super::apply::verify_pinned_target_unchanged(&computed)
            .expect_err("tampered DAR must fail");
        assert_eq!(err_dar.exit_code(), EXIT_MISMATCH);

        // Restore DAR, mutate manifest -> PlanHashMismatch (EXIT_MISMATCH = 3).
        std::fs::write(&dar_path, b"original-dar-bytes").expect("restore dar");
        std::fs::write(&manifest_path, b"name: tampered\nservices: {}\n").expect("tamper mf");
        let err_mf = super::apply::verify_pinned_target_unchanged(&computed)
            .expect_err("tampered manifest must fail");
        assert_eq!(err_mf.exit_code(), EXIT_MISMATCH);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rt016_release_lsu_probe_never_honors_env_override() {
        let offline_live = ObservedLiveState::default();
        let snap = self::diff::probe_lsu_preflight_live_only(&offline_live, Some(35), 0);
        let diag = evaluate_lsu_preflight(&snap);
        assert!(
            diag.blocked,
            "release LSU probe must stay BLOCKED on offline instance regardless of env"
        );
    }

    #[test]
    fn d2_unchanged_loaded_dar_main_package_id_produces_zero_scu_diff() {
        let base = sample_stack();
        let pkg_id = "0fe75100f5ff1234567890abcdef1234567890abcdef1234567890abcdef1234".to_string();

        // Live participant already loaded `sample-contract` v0.1.0 with `pkg_id`, while `base.dars`
        // does not carry the raw file SHA-256 (e.g. dynamic upload or relative-path baseline).
        let mut live = ObservedLiveState {
            instance_exists: true,
            instance_running: true,
            ..ObservedLiveState::default()
        };
        live.loaded_packages.insert(LivePackageInfo {
            package_id: pkg_id.clone(),
            package_name: Some("sample-contract".to_string()),
            package_version: Some("0.1.0".to_string()),
        });
        live.loaded_package_ids
            .insert("p1".to_string(), BTreeSet::from([pkg_id.clone()]));

        // Positive control: identical `main_package_id` produces ZERO diff (no false-positive HIGH SCU).
        let mut unchanged_target = base.clone();
        unchanged_target.dars.insert(
            "sample-contract.dar".to_string(),
            DarFingerprint {
                file_name: "sample-contract.dar".to_string(),
                sha256: "cf085cac5583".repeat(5) + "0000",
                size_bytes: 258_649,
                main_package_id: Some(pkg_id),
                package_name: Some("sample-contract".to_string()),
                package_version: Some("0.1.0".to_string()),
            },
        );
        let unchanged_diff = compute_plan_diff(Some(&base), &live, &unchanged_target, None);
        assert!(
            unchanged_diff.is_empty(),
            "unchanged DAR with identical main_package_id must emit zero diff, got: {unchanged_diff:?}"
        );
        assert_eq!(aggregate_risk_level(&unchanged_diff), RiskLevel::Low);
        assert!(forbids_skipping_pre_snapshot(&unchanged_diff, None).is_none());

        // Negative control: different `main_package_id` for same package name MUST still emit HIGH SCU.
        let mut upgraded_target = base.clone();
        upgraded_target.dars.insert(
            "sample-contract.dar".to_string(),
            DarFingerprint {
                file_name: "sample-contract.dar".to_string(),
                sha256: "9999".repeat(16),
                size_bytes: 260_000,
                main_package_id: Some("aaaa".repeat(16)),
                package_name: Some("sample-contract".to_string()),
                package_version: Some("0.2.0".to_string()),
            },
        );
        let upgraded_diff = compute_plan_diff(Some(&base), &live, &upgraded_target, None);
        assert_eq!(upgraded_diff.len(), 1);
        assert_eq!(upgraded_diff[0].category, ChangeCategory::DarPackageUpgrade);
        assert_eq!(upgraded_diff[0].risk, RiskLevel::High);
        assert!(forbids_skipping_pre_snapshot(&upgraded_diff, None).is_some());
    }
}
