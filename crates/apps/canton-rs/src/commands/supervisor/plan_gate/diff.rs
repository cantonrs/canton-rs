//! Deterministic diff computation, 4-tier risk classification (`LOW` < `MEDIUM` < `HIGH` < `CRITICAL`),
//! pre-snapshot policy enforcement, and LSU/topology-serial pre-flight guard (`#9474`, `#9280`)
//! for `S-OPS-001`.
//!
//! [CANTON-NOTE: INVARIANT] All collections use `BTreeMap` / `BTreeSet` so diff items and risk
//! classification are 100% deterministic across runs and platforms.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::hash::DarFingerprint;
use crate::commands::supervisor::NodePorts;

/// Default maximum number of pending topology transactions allowed before LSU pre-flight blocks.
pub const DEFAULT_LSU_MAX_PENDING_TXS: u64 = 100;

/// Ordered risk tier assigned to every plan diff item (`LOW` < `MEDIUM` < `HIGH` < `CRITICAL`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    /// Canonical uppercase label string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }
}

impl std::fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Semantic change category determining risk level and pre-snapshot policy enforcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeCategory {
    LogConfig,
    MetricsConfig,
    NonDestructiveConfig,
    NewDarUpload,
    ConfigAddition,
    DarPackageUpgrade,
    ServiceRestartOrTopology,
    PortOrBindChange,
    SecretOrEnvChange,
    LsuProtocolVersion,
    StorageOrSchemaChange,
    TopologyKeyChange,
}

impl ChangeCategory {
    /// Maps each semantic category to its exact [`RiskLevel`].
    pub const fn risk_level(self) -> RiskLevel {
        match self {
            Self::LogConfig | Self::MetricsConfig | Self::NonDestructiveConfig => RiskLevel::Low,
            Self::NewDarUpload | Self::ConfigAddition => RiskLevel::Medium,
            Self::DarPackageUpgrade
            | Self::ServiceRestartOrTopology
            | Self::PortOrBindChange
            | Self::SecretOrEnvChange => RiskLevel::High,
            Self::LsuProtocolVersion | Self::StorageOrSchemaChange | Self::TopologyKeyChange => {
                RiskLevel::Critical
            }
        }
    }
}

/// One deterministic change detected between current instance baseline and target manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanDiffItem {
    pub path: String,
    pub category: ChangeCategory,
    pub risk: RiskLevel,
    pub summary: String,
    pub before: Option<String>,
    pub after: Option<String>,
    /// Whether applying this change requires restarting/reloading supervised nodes.
    pub requires_restart: bool,
}

/// Canonical, secret-free representation of one supervised service slot used for diff & hashing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalServiceSpec {
    pub name: String,
    pub role: String,
    pub ports: NodePorts,
    pub bind_host: String,
    pub restart: String,
    pub depends_on: BTreeSet<String>,
    pub synchronizer_domain: Option<String>,
    pub also_synchronizers: BTreeSet<String>,
    pub storage_kind: String,
    pub pg_schema: Option<String>,
    pub storage_url_masked: Option<String>,
    pub storage_url_digest: Option<String>,
    pub auth_mode: String,
    pub auth_cert_sha256: Option<String>,
    pub token_digest: Option<String>,
    pub same_identity: bool,
    pub official_write: bool,
    pub xray: bool,
    pub group: Option<String>,
    pub profiles: BTreeSet<String>,
    pub dar_digests: BTreeMap<String, DarFingerprint>,
    /// Every env var value masked as `sha256:<64-hex>` — never plaintext.
    pub env_digests: BTreeMap<String, String>,
    /// Sanitized argv (secrets replaced with `****`, temp paths normalized).
    pub sanitized_argv: Vec<String>,
    /// `sha256:<64-hex>` digest of raw normalized argv so secret CLI flag changes still drift.
    pub argv_digest: String,
}

/// Canonical stack state (secret-free) used for both baseline and target diffing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalStackState {
    pub stack_name: String,
    pub synchronizer: String,
    pub logging_level: String,
    pub logging_diagnostics: String,
    pub suppress_idle_polls: bool,
    pub log_encoder: String,
    pub log_max_bytes: u64,
    pub log_max_files: usize,
    pub metrics_port: Option<u16>,
    pub metrics_bind: String,
    pub xray: bool,
    pub trace_rate_limit_per_sec: u32,
    pub observability: bool,
    pub dev_auth: bool,
    pub same_identity: bool,
    pub official_write: bool,
    pub strict_config: bool,
    pub manifest_sha256: Option<String>,
    pub canton_conf_sha256: Option<String>,
    pub bootstrap_sha256: Option<String>,
    pub pg_url_masked: Option<String>,
    pub pg_url_digest: Option<String>,
    pub pg_schema: Option<String>,
    /// Masked `sha256:<64-hex>` digest of CLI `--token-env` / `--token-file` (never plaintext).
    #[serde(default)]
    pub cli_token_digest: Option<String>,
    /// All `.env` and referenced process env vars masked as `sha256:<64-hex>`.
    pub masked_env_digests: BTreeMap<String, String>,
    pub dars: BTreeMap<String, DarFingerprint>,
    pub services: BTreeMap<String, CanonicalServiceSpec>,
}

/// Observed live package identity loaded on running participants.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LivePackageInfo {
    pub package_id: String,
    #[serde(default)]
    pub package_name: Option<String>,
    #[serde(default)]
    pub package_version: Option<String>,
}

/// Observed non-volatile baseline state captured from `daemon.recipe.json` and live endpoints.
///
/// [CANTON-NOTE: INVARIANT] Excludes volatile runtime fields (`pid`, `uptime_secs`, `rss_bytes`,
/// timestamps) so two `daemon plan` runs against an idle cluster produce bit-identical hashes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedLiveState {
    pub instance_exists: bool,
    pub instance_running: bool,
    pub recipe_digest: Option<String>,
    pub baseline_manifest_digest: Option<String>,
    pub ledger_ends: BTreeMap<String, u64>,
    pub loaded_package_ids: BTreeMap<String, BTreeSet<String>>,
    pub loaded_packages: BTreeSet<LivePackageInfo>,
    pub synchronizer_psids: BTreeMap<String, String>,
    pub synchronizer_protocol_version: Option<u32>,
    pub topology_serial_head: Option<u64>,
    pub pending_topology_txs: Option<u64>,
    /// Count of sequencer `/status` endpoints attempted during live observation.
    #[serde(default)]
    pub sequencer_nodes_probed: usize,
    /// Explicit sequencer `/status` HTTP/network probe errors (causes LSU pre-flight to fail closed).
    #[serde(default)]
    pub sequencer_probe_errors: BTreeMap<String, String>,
}

/// Input snapshot inspected by the LSU / topology-serial pre-flight guard (`#9474`, `#9280`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsuPreflightSnapshot {
    pub synchronizer_id: Option<String>,
    pub current_protocol_version: Option<u32>,
    pub target_protocol_version: Option<u32>,
    pub topology_serial_head: Option<u64>,
    pub pending_topology_txs: Option<u64>,
    pub max_pending_topology_txs: u64,
    pub probe_error: Option<String>,
}

/// Diagnostic verdict emitted by the LSU / serial pre-flight guard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsuPreflightDiag {
    pub checked: bool,
    pub blocked: bool,
    pub synchronizer_id: Option<String>,
    pub current_protocol_version: Option<u32>,
    pub target_protocol_version: Option<u32>,
    pub topology_serial_head: Option<u64>,
    pub pending_topology_txs: Option<u64>,
    pub max_pending_topology_txs: u64,
    pub reasons: Vec<String>,
}

/// Parses Canton physical synchronizer ID `<name>::<fingerprint>::<pv>-<serial>` into `(pv, serial)`.
pub fn parse_psid_pv_and_serial(psid: &str) -> Option<(u32, u64)> {
    let tail = psid.rsplit("::").next()?;
    let (pv_str, serial_str) = tail.split_once('-')?;
    let pv = pv_str.parse::<u32>().ok()?;
    let serial = serial_str.parse::<u64>().ok()?;
    Some((pv, serial))
}

/// Evaluates the LSU / serial pre-flight guard in strict fail-closed mode (`#9474`, `#9280`, `NC-OPS1-05`).
pub fn evaluate_lsu_preflight(snap: &LsuPreflightSnapshot) -> LsuPreflightDiag {
    let mut reasons = Vec::new();
    if let Some(err) = &snap.probe_error {
        reasons.push(format!(
            "BLOCKED: LSU pre-flight synchronizer probe failed: {err}"
        ));
    }
    if snap.topology_serial_head.is_none() {
        reasons.push(
            "BLOCKED: missing topology serial head on synchronizer (No serial provided; #9280)"
                .to_string(),
        );
    }
    match snap.pending_topology_txs {
        None => {
            reasons.push(
                "BLOCKED: pending_topology_txs could not be verified on synchronizer".to_string(),
            );
        }
        Some(pending) if pending > snap.max_pending_topology_txs => {
            reasons.push(format!(
                "BLOCKED: pending_topology_txs ({pending}) exceeds threshold ({}) (TOPOLOGY_TOO_MANY_PENDING_TOPOLOGY_TRANSACTIONS; #9474)",
                snap.max_pending_topology_txs
            ));
        }
        Some(_) => {}
    }

    LsuPreflightDiag {
        checked: true,
        blocked: !reasons.is_empty(),
        synchronizer_id: snap.synchronizer_id.clone(),
        current_protocol_version: snap.current_protocol_version,
        target_protocol_version: snap.target_protocol_version,
        topology_serial_head: snap.topology_serial_head,
        pending_topology_txs: snap.pending_topology_txs,
        max_pending_topology_txs: snap.max_pending_topology_txs,
        reasons,
    }
}

/// Computes the deterministic list of diff items between an optional baseline stack + live state
/// and the target stack + optional `--lsu-target-pv`.
pub fn compute_plan_diff(
    baseline: Option<&CanonicalStackState>,
    live: &ObservedLiveState,
    target: &CanonicalStackState,
    lsu_target_pv: Option<u32>,
) -> Vec<PlanDiffItem> {
    let mut items = Vec::new();

    if let Some(target_pv) = lsu_target_pv {
        items.push(PlanDiffItem {
            path: "synchronizer.protocol_version".to_string(),
            category: ChangeCategory::LsuProtocolVersion,
            risk: RiskLevel::Critical,
            summary: format!(
                "LSU protocol version transition to PV {target_pv} (current={})",
                live.synchronizer_protocol_version
                    .map_or_else(|| "unknown".to_string(), |v| v.to_string())
            ),
            before: live
                .synchronizer_protocol_version
                .map(|v| format!("PV {v}")),
            after: Some(format!("PV {target_pv}")),
            requires_restart: true,
        });
    }

    let Some(base) = baseline else {
        // Fresh deployment / no baseline recipe in state_dir: classify DARs & initial services.
        for (dar_key, fp) in &target.dars {
            let (cat, summary) = classify_dar_against_live(fp, live);
            if let Some(category) = cat {
                items.push(PlanDiffItem {
                    path: format!("dars.{dar_key}"),
                    category,
                    risk: category.risk_level(),
                    summary,
                    before: None,
                    after: Some(format_dar_after_label(fp)),
                    requires_restart: false,
                });
            }
        }
        for (svc_name, svc) in &target.services {
            items.push(PlanDiffItem {
                path: format!("services.{svc_name}"),
                category: ChangeCategory::ConfigAddition,
                risk: RiskLevel::Medium,
                summary: format!("Initialize service '{svc_name}' (role={})", svc.role),
                before: None,
                after: Some(format!("role={}, storage={}", svc.role, svc.storage_kind)),
                requires_restart: true,
            });
        }
        sort_diff_items(&mut items);
        return items;
    };

    // 1. Synchronizer domain switch -> CRITICAL
    if base.synchronizer != target.synchronizer {
        items.push(PlanDiffItem {
            path: "synchronizer".to_string(),
            category: ChangeCategory::LsuProtocolVersion,
            risk: RiskLevel::Critical,
            summary: format!(
                "Synchronizer domain changed: '{}' -> '{}'",
                base.synchronizer, target.synchronizer
            ),
            before: Some(base.synchronizer.clone()),
            after: Some(target.synchronizer.clone()),
            requires_restart: true,
        });
    }

    // 2. Stack-level storage/PG schema -> CRITICAL
    if base.pg_schema != target.pg_schema || base.pg_url_masked != target.pg_url_masked {
        items.push(PlanDiffItem {
            path: "storage.postgres".to_string(),
            category: ChangeCategory::StorageOrSchemaChange,
            risk: RiskLevel::Critical,
            summary: "PostgreSQL connection or schema changed".to_string(),
            before: Some(format!(
                "url={} schema={}",
                base.pg_url_masked.as_deref().unwrap_or("none"),
                base.pg_schema.as_deref().unwrap_or("default")
            )),
            after: Some(format!(
                "url={} schema={}",
                target.pg_url_masked.as_deref().unwrap_or("none"),
                target.pg_schema.as_deref().unwrap_or("default")
            )),
            requires_restart: true,
        });
    } else if base.pg_url_digest != target.pg_url_digest {
        items.push(PlanDiffItem {
            path: "storage.postgres.credentials".to_string(),
            category: ChangeCategory::SecretOrEnvChange,
            risk: RiskLevel::High,
            summary: "PostgreSQL credentials digest changed (secret rotated)".to_string(),
            before: base.pg_url_digest.clone(),
            after: target.pg_url_digest.clone(),
            requires_restart: true,
        });
    }

    // 3. Topology / identity key policy -> CRITICAL
    if base.same_identity != target.same_identity {
        items.push(PlanDiffItem {
            path: "topology.same_identity".to_string(),
            category: ChangeCategory::TopologyKeyChange,
            risk: RiskLevel::Critical,
            summary: format!(
                "Topology identity key adoption changed: {} -> {}",
                base.same_identity, target.same_identity
            ),
            before: Some(base.same_identity.to_string()),
            after: Some(target.same_identity.to_string()),
            requires_restart: true,
        });
    }

    // 4. Low-risk logging & observability config
    if base.logging_level != target.logging_level {
        items.push(PlanDiffItem {
            path: "logging.level".to_string(),
            category: ChangeCategory::LogConfig,
            risk: RiskLevel::Low,
            summary: format!(
                "Log level changed: {} -> {}",
                base.logging_level, target.logging_level
            ),
            before: Some(base.logging_level.clone()),
            after: Some(target.logging_level.clone()),
            requires_restart: true,
        });
    }
    if base.logging_diagnostics != target.logging_diagnostics
        || base.suppress_idle_polls != target.suppress_idle_polls
        || base.log_encoder != target.log_encoder
        || base.log_max_bytes != target.log_max_bytes
        || base.log_max_files != target.log_max_files
    {
        items.push(PlanDiffItem {
            path: "logging.policy".to_string(),
            category: ChangeCategory::LogConfig,
            risk: RiskLevel::Low,
            summary: format!(
                "Logging policy updated (encoder={} -> {}, max_bytes={} -> {}, max_files={} -> {})",
                base.log_encoder,
                target.log_encoder,
                base.log_max_bytes,
                target.log_max_bytes,
                base.log_max_files,
                target.log_max_files
            ),
            before: Some(format!(
                "{}/{}/{}",
                base.log_encoder, base.log_max_bytes, base.log_max_files
            )),
            after: Some(format!(
                "{}/{}/{}",
                target.log_encoder, target.log_max_bytes, target.log_max_files
            )),
            requires_restart: true,
        });
    }
    if base.metrics_port != target.metrics_port || base.metrics_bind != target.metrics_bind {
        items.push(PlanDiffItem {
            path: "metrics".to_string(),
            category: ChangeCategory::MetricsConfig,
            risk: RiskLevel::Low,
            summary: format!(
                "Metrics endpoint changed: {}:{} -> {}:{}",
                base.metrics_bind,
                base.metrics_port
                    .map_or_else(|| "disabled".to_string(), |p| p.to_string()),
                target.metrics_bind,
                target
                    .metrics_port
                    .map_or_else(|| "disabled".to_string(), |p| p.to_string())
            ),
            before: Some(format!("{}:{:?}", base.metrics_bind, base.metrics_port)),
            after: Some(format!("{}:{:?}", target.metrics_bind, target.metrics_port)),
            requires_restart: true,
        });
    }
    if base.xray != target.xray
        || base.trace_rate_limit_per_sec != target.trace_rate_limit_per_sec
        || base.observability != target.observability
    {
        items.push(PlanDiffItem {
            path: "observability".to_string(),
            category: ChangeCategory::NonDestructiveConfig,
            risk: RiskLevel::Low,
            summary: format!(
                "Observability/X-Ray config changed (xray={} -> {}, rate={} -> {})",
                base.xray,
                target.xray,
                base.trace_rate_limit_per_sec,
                target.trace_rate_limit_per_sec
            ),
            before: Some(format!("xray={},obs={}", base.xray, base.observability)),
            after: Some(format!("xray={},obs={}", target.xray, target.observability)),
            requires_restart: true,
        });
    }

    // 5. Masked .env / referenced process env / CLI token changes
    if base.cli_token_digest != target.cli_token_digest {
        items.push(PlanDiffItem {
            path: "auth.cli_token".to_string(),
            category: ChangeCategory::SecretOrEnvChange,
            risk: RiskLevel::High,
            summary: "CLI bearer token digest changed (value masked)".to_string(),
            before: base.cli_token_digest.clone(),
            after: target.cli_token_digest.clone(),
            requires_restart: true,
        });
    }
    diff_env_maps(
        "env",
        &base.masked_env_digests,
        &target.masked_env_digests,
        &mut items,
    );

    // 6. DAR additions & upgrades (SCU)
    diff_dars(base, live, target, &mut items);

    // 7. Per-service diffs
    let all_services: BTreeSet<&str> = base
        .services
        .keys()
        .chain(target.services.keys())
        .map(String::as_str)
        .collect();
    for svc_name in all_services {
        match (base.services.get(svc_name), target.services.get(svc_name)) {
            (None, Some(new_svc)) => {
                items.push(PlanDiffItem {
                    path: format!("services.{svc_name}"),
                    category: ChangeCategory::ConfigAddition,
                    risk: RiskLevel::Medium,
                    summary: format!("Add service '{svc_name}' (role={})", new_svc.role),
                    before: None,
                    after: Some(format!(
                        "role={}, storage={}",
                        new_svc.role, new_svc.storage_kind
                    )),
                    requires_restart: true,
                });
            }
            (Some(old_svc), None) => {
                items.push(PlanDiffItem {
                    path: format!("services.{svc_name}"),
                    category: ChangeCategory::ServiceRestartOrTopology,
                    risk: RiskLevel::High,
                    summary: format!("Remove service '{svc_name}' (role={})", old_svc.role),
                    before: Some(format!("role={}", old_svc.role)),
                    after: None,
                    requires_restart: true,
                });
            }
            (Some(old_svc), Some(new_svc)) => {
                diff_single_service(svc_name, old_svc, new_svc, &mut items);
            }
            (None, None) => {}
        }
    }

    sort_diff_items(&mut items);
    items
}

fn diff_env_maps(
    prefix: &str,
    base_env: &BTreeMap<String, String>,
    target_env: &BTreeMap<String, String>,
    items: &mut Vec<PlanDiffItem>,
) {
    let keys: BTreeSet<&str> = base_env
        .keys()
        .chain(target_env.keys())
        .map(String::as_str)
        .collect();
    for key in keys {
        if key == "CANTON_RS_LOG" {
            // Tracked semantically by `logging.level` / `logging.policy` (`LOW`).
            continue;
        }
        match (base_env.get(key), target_env.get(key)) {
            (None, Some(after)) => {
                items.push(PlanDiffItem {
                    path: format!("{prefix}.{key}"),
                    category: ChangeCategory::ConfigAddition,
                    risk: RiskLevel::Medium,
                    summary: format!("Environment key '{key}' added (value masked)"),
                    before: None,
                    after: Some(after.clone()),
                    requires_restart: true,
                });
            }
            (Some(before), None) => {
                items.push(PlanDiffItem {
                    path: format!("{prefix}.{key}"),
                    category: ChangeCategory::SecretOrEnvChange,
                    risk: RiskLevel::High,
                    summary: format!("Environment key '{key}' removed (value masked)"),
                    before: Some(before.clone()),
                    after: None,
                    requires_restart: true,
                });
            }
            (Some(before), Some(after)) if before != after => {
                items.push(PlanDiffItem {
                    path: format!("{prefix}.{key}"),
                    category: ChangeCategory::SecretOrEnvChange,
                    risk: RiskLevel::High,
                    summary: format!("Environment key '{key}' digest changed (value masked)"),
                    before: Some(before.clone()),
                    after: Some(after.clone()),
                    requires_restart: true,
                });
            }
            _ => {}
        }
    }
}

fn is_package_loaded_live(pid: &str, live: &ObservedLiveState) -> bool {
    if !live.loaded_package_ids.is_empty() {
        live.loaded_package_ids
            .values()
            .all(|ids| ids.contains(pid))
    } else {
        live.loaded_packages.iter().any(|p| p.package_id == pid)
    }
}

fn format_dar_after_label(fp: &DarFingerprint) -> String {
    if let Some(ref pid) = fp.main_package_id {
        format!("{} ({}..)", fp.file_name, &pid[..12.min(pid.len())])
    } else {
        format!(
            "{} (sha256:{}..)",
            fp.file_name,
            &fp.sha256[..12.min(fp.sha256.len())]
        )
    }
}

fn classify_dar_against_live(
    fp: &DarFingerprint,
    live: &ObservedLiveState,
) -> (Option<ChangeCategory>, String) {
    if let Some(ref pid) = fp.main_package_id {
        if is_package_loaded_live(pid, live) {
            return (None, String::new());
        }
    }
    if let Some(ref pkg_name) = fp.package_name {
        if let Some(existing) = live
            .loaded_packages
            .iter()
            .find(|p| p.package_name.as_deref() == Some(pkg_name.as_str()))
        {
            return (
                Some(ChangeCategory::DarPackageUpgrade),
                format!(
                    "Upgrade DAR package '{pkg_name}' ({} -> {}) [SCU]",
                    existing.package_version.as_deref().unwrap_or("loaded"),
                    fp.package_version.as_deref().unwrap_or("new")
                ),
            );
        }
    }
    (
        Some(ChangeCategory::NewDarUpload),
        format!(
            "Upload new DAR '{}' (package={})",
            fp.file_name,
            fp.package_name.as_deref().unwrap_or("unknown")
        ),
    )
}

fn diff_dars(
    base: &CanonicalStackState,
    live: &ObservedLiveState,
    target: &CanonicalStackState,
    items: &mut Vec<PlanDiffItem>,
) {
    // [CANTON-NOTE: SEMANTICS] D2: Compare a DAR's parsed Daml-LF `main_package_id` against the
    // participant's loaded package IDs instead of requiring raw `.dar` file SHA-256 equality
    // against `base.dars`. When a DAR is already loaded on live participants (identical
    // `main_package_id`), emit zero diff; only genuinely different package IDs or new packages
    // trigger SCU upgrade / new-upload diffs.
    let mut base_by_pkg_name: BTreeMap<&str, (&str, Option<&str>)> = BTreeMap::new();
    let mut base_pkg_ids: BTreeSet<&str> = BTreeSet::new();
    let mut base_sha256s: BTreeSet<&str> = BTreeSet::new();

    for fp in base.dars.values() {
        base_sha256s.insert(fp.sha256.as_str());
        if let Some(ref pid) = fp.main_package_id {
            base_pkg_ids.insert(pid.as_str());
        }
        if let Some(ref name) = fp.package_name {
            let id_or_sha = fp.main_package_id.as_deref().unwrap_or(fp.sha256.as_str());
            base_by_pkg_name.insert(name.as_str(), (id_or_sha, fp.package_version.as_deref()));
        }
    }
    for lp in &live.loaded_packages {
        if let Some(ref name) = lp.package_name {
            base_by_pkg_name
                .entry(name.as_str())
                .or_insert((lp.package_id.as_str(), lp.package_version.as_deref()));
        }
    }

    let has_live_inventory = live.instance_running
        || !live.loaded_packages.is_empty()
        || !live.loaded_package_ids.is_empty();

    for (dar_key, target_fp) in &target.dars {
        // Already loaded with identical Daml-LF `main_package_id` (or identical raw SHA-256 when
        // LF metadata is unavailable)?
        if let Some(ref target_pid) = target_fp.main_package_id {
            let already_present = if has_live_inventory {
                is_package_loaded_live(target_pid, live)
            } else {
                base_pkg_ids.contains(target_pid.as_str())
            };
            if already_present {
                continue;
            }
        } else if base_sha256s.contains(target_fp.sha256.as_str()) {
            continue;
        }

        // Same package_name with different main_package_id -> HIGH SCU upgrade.
        if let Some(ref pkg_name) = target_fp.package_name {
            if let Some((old_id_or_sha, old_ver)) = base_by_pkg_name.get(pkg_name.as_str()) {
                items.push(PlanDiffItem {
                    path: format!("dars.{dar_key}"),
                    category: ChangeCategory::DarPackageUpgrade,
                    risk: RiskLevel::High,
                    summary: format!(
                        "SCU DAR package upgrade for '{pkg_name}' ({} -> {})",
                        old_ver.unwrap_or("previous"),
                        target_fp.package_version.as_deref().unwrap_or("new")
                    ),
                    before: Some(format!(
                        "{} ({}..)",
                        pkg_name,
                        &old_id_or_sha[..12.min(old_id_or_sha.len())]
                    )),
                    after: Some(format_dar_after_label(target_fp)),
                    requires_restart: false,
                });
                continue;
            }
        }

        // Same DAR key/filename replaced with different bytes -> HIGH SCU upgrade.
        if let Some(old_fp) = base.dars.get(dar_key) {
            if old_fp.sha256 != target_fp.sha256 {
                items.push(PlanDiffItem {
                    path: format!("dars.{dar_key}"),
                    category: ChangeCategory::DarPackageUpgrade,
                    risk: RiskLevel::High,
                    summary: format!(
                        "DAR '{}' content updated in place [SCU]",
                        target_fp.file_name
                    ),
                    before: Some(format!(
                        "sha256:{}..",
                        &old_fp.sha256[..12.min(old_fp.sha256.len())]
                    )),
                    after: Some(format!(
                        "sha256:{}..",
                        &target_fp.sha256[..12.min(target_fp.sha256.len())]
                    )),
                    requires_restart: false,
                });
                continue;
            }
        }

        // Otherwise brand-new DAR upload -> MEDIUM.
        items.push(PlanDiffItem {
            path: format!("dars.{dar_key}"),
            category: ChangeCategory::NewDarUpload,
            risk: RiskLevel::Medium,
            summary: format!(
                "Upload new DAR '{}' (package={})",
                target_fp.file_name,
                target_fp.package_name.as_deref().unwrap_or("unknown")
            ),
            before: None,
            after: Some(format_dar_after_label(target_fp)),
            requires_restart: false,
        });
    }
}

fn diff_single_service(
    svc_name: &str,
    old: &CanonicalServiceSpec,
    new: &CanonicalServiceSpec,
    items: &mut Vec<PlanDiffItem>,
) {
    if old.storage_kind != new.storage_kind
        || old.pg_schema != new.pg_schema
        || old.storage_url_masked != new.storage_url_masked
    {
        items.push(PlanDiffItem {
            path: format!("services.{svc_name}.storage"),
            category: ChangeCategory::StorageOrSchemaChange,
            risk: RiskLevel::Critical,
            summary: format!(
                "Service '{svc_name}' storage changed: {} -> {}",
                old.storage_kind, new.storage_kind
            ),
            before: Some(format!(
                "{} (schema={:?}, url={:?})",
                old.storage_kind, old.pg_schema, old.storage_url_masked
            )),
            after: Some(format!(
                "{} (schema={:?}, url={:?})",
                new.storage_kind, new.pg_schema, new.storage_url_masked
            )),
            requires_restart: true,
        });
    } else if old.storage_url_digest != new.storage_url_digest {
        items.push(PlanDiffItem {
            path: format!("services.{svc_name}.storage.credentials"),
            category: ChangeCategory::SecretOrEnvChange,
            risk: RiskLevel::High,
            summary: format!("Service '{svc_name}' storage credentials digest changed"),
            before: old.storage_url_digest.clone(),
            after: new.storage_url_digest.clone(),
            requires_restart: true,
        });
    }

    if old.synchronizer_domain != new.synchronizer_domain
        || old.also_synchronizers != new.also_synchronizers
    {
        items.push(PlanDiffItem {
            path: format!("services.{svc_name}.synchronizer"),
            category: ChangeCategory::LsuProtocolVersion,
            risk: RiskLevel::Critical,
            summary: format!("Service '{svc_name}' synchronizer binding changed"),
            before: old.synchronizer_domain.clone(),
            after: new.synchronizer_domain.clone(),
            requires_restart: true,
        });
    }

    if old.same_identity != new.same_identity || old.auth_cert_sha256 != new.auth_cert_sha256 {
        items.push(PlanDiffItem {
            path: format!("services.{svc_name}.topology_keys"),
            category: ChangeCategory::TopologyKeyChange,
            risk: RiskLevel::Critical,
            summary: format!("Service '{svc_name}' identity/auth key material changed"),
            before: old.auth_cert_sha256.clone(),
            after: new.auth_cert_sha256.clone(),
            requires_restart: true,
        });
    }

    if old.ports != new.ports || old.bind_host != new.bind_host {
        let only_metrics_port = old.bind_host == new.bind_host
            && old.ports.public == new.ports.public
            && old.ports.http_json == new.ports.http_json
            && old.ports.grpc_ledger == new.ports.grpc_ledger
            && old.ports.admin == new.ports.admin
            && old.ports.p2p == new.ports.p2p
            && old.ports.metrics != new.ports.metrics;
        let category = if only_metrics_port {
            ChangeCategory::MetricsConfig
        } else {
            ChangeCategory::PortOrBindChange
        };
        items.push(PlanDiffItem {
            path: format!("services.{svc_name}.network"),
            category,
            risk: category.risk_level(),
            summary: format!(
                "Service '{svc_name}' ports/bind changed: {} [{}] -> {} [{}]",
                old.bind_host,
                old.ports.summary(),
                new.bind_host,
                new.ports.summary()
            ),
            before: Some(format!("{} [{}]", old.bind_host, old.ports.summary())),
            after: Some(format!("{} [{}]", new.bind_host, new.ports.summary())),
            requires_restart: true,
        });
    }

    if old.role != new.role || old.restart != new.restart || old.depends_on != new.depends_on {
        items.push(PlanDiffItem {
            path: format!("services.{svc_name}.lifecycle"),
            category: ChangeCategory::ServiceRestartOrTopology,
            risk: RiskLevel::High,
            summary: format!("Service '{svc_name}' role/restart/dependencies changed"),
            before: Some(format!("role={}, restart={}", old.role, old.restart)),
            after: Some(format!("role={}, restart={}", new.role, new.restart)),
            requires_restart: true,
        });
    }

    if old.token_digest != new.token_digest || old.auth_mode != new.auth_mode {
        items.push(PlanDiffItem {
            path: format!("services.{svc_name}.auth"),
            category: ChangeCategory::SecretOrEnvChange,
            risk: RiskLevel::High,
            summary: format!("Service '{svc_name}' auth mode or token digest changed"),
            before: Some(old.auth_mode.clone()),
            after: Some(new.auth_mode.clone()),
            requires_restart: true,
        });
    }

    if old.xray != new.xray {
        items.push(PlanDiffItem {
            path: format!("services.{svc_name}.xray"),
            category: ChangeCategory::NonDestructiveConfig,
            risk: RiskLevel::Low,
            summary: format!(
                "Service '{svc_name}' xray toggled: {} -> {}",
                old.xray, new.xray
            ),
            before: Some(old.xray.to_string()),
            after: Some(new.xray.to_string()),
            requires_restart: true,
        });
    }

    diff_env_maps(
        &format!("services.{svc_name}.env"),
        &old.env_digests,
        &new.env_digests,
        items,
    );
}

fn sort_diff_items(items: &mut [PlanDiffItem]) {
    items.sort_by(|a, b| {
        b.risk
            .cmp(&a.risk)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.category.cmp(&b.category))
    });
}

/// Computes the aggregate risk level across all diff items (`Low` when empty).
pub fn aggregate_risk_level(items: &[PlanDiffItem]) -> RiskLevel {
    items.iter().map(|i| i.risk).max().unwrap_or(RiskLevel::Low)
}

/// Returns `Some(reason)` when `--no-pre-snapshot-i-understand-risk` MUST be refused (fail-closed).
///
/// [CANTON-NOTE: INVARIANT] Checks EVERY diff item (not just the first) and refuses opt-out
/// whenever the plan includes an LSU / `CRITICAL` change or a `HIGH` DAR SCU package upgrade.
pub fn forbids_skipping_pre_snapshot(
    items: &[PlanDiffItem],
    lsu_target_pv: Option<u32>,
) -> Option<String> {
    if let Some(pv) = lsu_target_pv {
        return Some(format!(
            "--no-pre-snapshot-i-understand-risk is forbidden for CRITICAL LSU transition (--lsu-target-pv {pv})"
        ));
    }
    for item in items {
        if item.category == ChangeCategory::LsuProtocolVersion || item.risk == RiskLevel::Critical {
            return Some(format!(
                "--no-pre-snapshot-i-understand-risk is forbidden for CRITICAL change '{}': {}",
                item.path, item.summary
            ));
        }
        if item.category == ChangeCategory::DarPackageUpgrade {
            return Some(format!(
                "--no-pre-snapshot-i-understand-risk is forbidden for HIGH DAR package upgrade (SCU) '{}': {}",
                item.path, item.summary
            ));
        }
    }
    None
}

/// Returns `true` when LSU / synchronizer pre-flight validation must run for this plan.
pub fn requires_lsu_preflight(items: &[PlanDiffItem], lsu_target_pv: Option<u32>) -> bool {
    lsu_target_pv.is_some()
        || items
            .iter()
            .any(|i| i.category == ChangeCategory::LsuProtocolVersion)
}

/// Builds an [`LsuPreflightSnapshot`] strictly from live synchronizer state (used unconditionally
/// in release builds so `CANTON_RS_LSU_PREFLIGHT_JSON` can never bypass `CRITICAL` LSU `BLOCKED`,
/// `RT-016`).
pub(super) fn probe_lsu_preflight_live_only(
    live: &ObservedLiveState,
    lsu_target_pv: Option<u32>,
    max_pending_txs: u64,
) -> LsuPreflightSnapshot {
    if !live.instance_running {
        return LsuPreflightSnapshot {
            synchronizer_id: None,
            current_protocol_version: None,
            target_protocol_version: lsu_target_pv,
            topology_serial_head: None,
            pending_topology_txs: None,
            max_pending_topology_txs: max_pending_txs,
            probe_error: Some(
                "instance is not running; cannot query live synchronizer topology serial head or pending_topology_txs"
                    .to_string(),
            ),
        };
    }

    let sync_id = live.synchronizer_psids.values().next().cloned();
    let probe_error = if !live.sequencer_probe_errors.is_empty() {
        let joined: Vec<String> = live
            .sequencer_probe_errors
            .iter()
            .map(|(name, err)| format!("{name}: {err}"))
            .collect();
        Some(format!(
            "sequencer /status probe failed ({})",
            joined.join("; ")
        ))
    } else if live.sequencer_nodes_probed == 0 {
        Some("no running sequencer /status endpoint discovered for LSU pre-flight".to_string())
    } else if sync_id.is_none() && live.topology_serial_head.is_none() {
        Some("sequencer /status did not return physical_synchronizer_id".to_string())
    } else {
        None
    };

    LsuPreflightSnapshot {
        synchronizer_id: sync_id,
        current_protocol_version: live.synchronizer_protocol_version,
        target_protocol_version: lsu_target_pv,
        topology_serial_head: live.topology_serial_head,
        pending_topology_txs: live.pending_topology_txs,
        max_pending_topology_txs: max_pending_txs,
        probe_error,
    }
}

/// Builds an [`LsuPreflightSnapshot`] from live synchronizer state, allowing the
/// `CANTON_RS_LSU_PREFLIGHT_JSON` test hook ONLY in debug/test builds (`RT-016`).
pub(super) fn probe_lsu_preflight(
    live: &ObservedLiveState,
    lsu_target_pv: Option<u32>,
    max_pending_txs: u64,
    override_env_name: &str,
) -> LsuPreflightSnapshot {
    // [CANTON-NOTE: INVARIANT] RT-016: never honor `CANTON_RS_LSU_PREFLIGHT_JSON` in release
    // binaries (`not(debug_assertions)`) so operators/scripts cannot bypass `BLOCKED` LSU gates.
    #[cfg(debug_assertions)]
    if let Ok(raw_override) = std::env::var(override_env_name) {
        let trimmed = raw_override.trim();
        if !trimmed.is_empty() {
            match serde_json::from_str::<serde_json::Value>(trimmed) {
                Ok(v) => {
                    let sync_id = v
                        .get("synchronizer_id")
                        .and_then(serde_json::Value::as_str)
                        .map(String::from);
                    let cur_pv = v
                        .get("current_protocol_version")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|n| u32::try_from(n).ok());
                    let serial = v
                        .get("topology_serial_head")
                        .and_then(serde_json::Value::as_u64);
                    let pending = v
                        .get("pending_topology_txs")
                        .and_then(serde_json::Value::as_u64);
                    let probe_error = v
                        .get("probe_error")
                        .and_then(serde_json::Value::as_str)
                        .map(String::from);
                    return LsuPreflightSnapshot {
                        synchronizer_id: sync_id,
                        current_protocol_version: cur_pv,
                        target_protocol_version: lsu_target_pv,
                        topology_serial_head: serial,
                        pending_topology_txs: pending,
                        max_pending_topology_txs: max_pending_txs,
                        probe_error,
                    };
                }
                Err(err) => {
                    return LsuPreflightSnapshot {
                        synchronizer_id: None,
                        current_protocol_version: None,
                        target_protocol_version: lsu_target_pv,
                        topology_serial_head: None,
                        pending_topology_txs: None,
                        max_pending_topology_txs: max_pending_txs,
                        probe_error: Some(format!("invalid {override_env_name}: {err}")),
                    };
                }
            }
        }
    }
    #[cfg(not(debug_assertions))]
    let _ = override_env_name;

    probe_lsu_preflight_live_only(live, lsu_target_pv, max_pending_txs)
}
