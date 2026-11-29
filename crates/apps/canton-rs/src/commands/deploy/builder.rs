//! Stage 1 (Build / prebuilt DAR discovery) and Stage 2 local validation for `canton-rs deploy` (`S-ECO-002`).
//!
//! [CANTON-NOTE: SEMANTICS] `builder: auto` prefers `dpm build`, falls back to `damlc build`, and
//! seamlessly consumes prebuilt DARs (`.daml/dist/<name>-<version>.dar` or explicit `project.dars`)
//! when neither compiler is installed (`#9320` offline/air-gapped environments).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use lf_archive::LoadedDar;
use sha2::{Digest, Sha256};

use crate::commands::dar::cache::{resolve_dar_source, ResolveOptions};
use crate::commands::dar::check_upgrade_refs;
use crate::commands::dar::inspect::load_dar_verified_bytes;
use crate::commands::dar::source::{looks_like_remote_source, validate_sha256_hex, DarSource};
use crate::commands::exit_code::{decode_exit, exit_with_message, EXIT_MISMATCH, EXIT_PREFLIGHT};

use super::lock::{DeployLock, LockedRemoteDar};
use super::manifest::{parse_daml_yaml, BuilderMode, DamlProjectMeta, ProjectSpec};

/// Options controlling Stage 1 DAR build, remote resolution, and lock verification (`S-DAR-003`).
#[derive(Clone, Debug, Default)]
pub struct DarBuildOptions {
    pub no_build: bool,
    pub offline: bool,
    pub frozen_lockfile: bool,
    pub refresh: bool,
    pub cache_dir: Option<PathBuf>,
}

/// One DAR file resolved by Stage 1 for upload and script execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedDarSpec {
    pub is_main: bool,
    pub path: PathBuf,
    pub built: bool,
    pub remote_source: Option<String>,
    /// Expected lowercase 64-hex SHA-256 verified in Stage 1 (re-checked on the single Stage 2
    /// byte read to eliminate Stage 1 -> Stage 2 TOCTOU, `RT-008`).
    pub expected_sha256: Option<String>,
}

/// Output of Stage 1 (`resolve_and_build_dars`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildStageOutput {
    pub daml_meta: Option<DamlProjectMeta>,
    pub dars: Vec<ResolvedDarSpec>,
    /// Resolved remote DAR provenance keyed by canonical remote source (`S-DAR-003`).
    pub remote_dars: BTreeMap<String, LockedRemoteDar>,
    /// Non-fatal warnings (e.g. remote DAR digest drift when `--frozen-lockfile` is not set).
    pub warnings: Vec<String>,
}

/// Validated DAR loaded into memory for Stage 2 upgrade checks and Stage 3 upload.
pub struct ValidatedDar {
    pub is_main: bool,
    pub path: PathBuf,
    pub remote_source: Option<String>,
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub loaded: LoadedDar,
}

impl ValidatedDar {
    /// Human-readable short identifier `<name>@<version> (<pkg_prefix>)` for plans and logs.
    pub fn display_label(&self) -> String {
        let name = self
            .loaded
            .archive
            .package_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("dar");
        let ver = self
            .loaded
            .archive
            .package_version
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("0.0.0");
        let pkg = &self.loaded.archive.main_package_id;
        let short_pkg = pkg.get(..12).unwrap_or(pkg.as_str());
        format!("{name}@{ver} ({short_pkg})")
    }

    /// Main package ID of the DAR.
    pub fn main_package_id(&self) -> &str {
        &self.loaded.archive.main_package_id
    }
}

/// Abstraction over external `dpm` / `damlc` process discovery and invocation (injectable in L0 tests).
pub trait BuilderRunner {
    fn tool_available(&self, tool: &str) -> bool;
    fn run_build(&self, tool: &str, work_dir: &Path) -> Result<(), String>;
}

/// Live OS implementation of [`BuilderRunner`].
pub struct OsBuilderRunner;

impl BuilderRunner for OsBuilderRunner {
    fn tool_available(&self, tool: &str) -> bool {
        let Some(path_var) = std::env::var_os("PATH") else {
            return false;
        };
        std::env::split_paths(&path_var).any(|dir| {
            let candidate = dir.join(tool);
            candidate.is_file()
        })
    }

    fn run_build(&self, tool: &str, work_dir: &Path) -> Result<(), String> {
        let output = Command::new(tool)
            .arg("build")
            .current_dir(work_dir)
            .output()
            .map_err(|e| {
                exit_with_message(
                    EXIT_PREFLIGHT,
                    format!(
                        "failed to launch '{tool} build' in '{}': {e}",
                        work_dir.display()
                    ),
                )
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let detail = if !stderr.trim().is_empty() {
                stderr.trim()
            } else {
                stdout.trim()
            };
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "'{tool} build' failed in '{}' (exit {:?}): {detail}",
                    work_dir.display(),
                    output.status.code()
                ),
            ));
        }
        Ok(())
    }
}

/// Stage 1: optionally invokes `dpm`/`damlc` and resolves every local or remote DAR to deploy.
pub fn resolve_and_build_dars(
    project: &ProjectSpec,
    _base_dir: &Path,
    opts: &DarBuildOptions,
    lock: &DeployLock,
    runner: &dyn BuilderRunner,
) -> Result<BuildStageOutput, String> {
    if opts.offline && opts.refresh {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "--offline and --refresh cannot be used together",
        ));
    }

    let mut dars: Vec<ResolvedDarSpec> = Vec::new();
    let mut seen_paths: BTreeSet<PathBuf> = BTreeSet::new();
    let mut daml_meta: Option<DamlProjectMeta> = None;
    let mut remote_dars: BTreeMap<String, LockedRemoteDar> = BTreeMap::new();
    let mut warnings: Vec<String> = Vec::new();

    if let Some(ref daml_yaml_path) = project.daml_yaml {
        let meta = parse_daml_yaml(daml_yaml_path)?;
        let expected_dar = meta.dist_dar_path();

        let should_build = !opts.no_build && project.builder != BuilderMode::None;
        let mut built = false;

        if should_build {
            match project.builder {
                BuilderMode::Dpm => {
                    if !runner.tool_available("dpm") {
                        return Err(exit_with_message(
                            EXIT_PREFLIGHT,
                            "project.builder is 'dpm', but 'dpm' was not found on PATH (pass --no-build to use prebuilt DARs)",
                        ));
                    }
                    runner.run_build("dpm", &meta.project_dir)?;
                    built = true;
                }
                BuilderMode::Damlc => {
                    if !runner.tool_available("damlc") {
                        return Err(exit_with_message(
                            EXIT_PREFLIGHT,
                            "project.builder is 'damlc', but 'damlc' was not found on PATH (pass --no-build to use prebuilt DARs)",
                        ));
                    }
                    runner.run_build("damlc", &meta.project_dir)?;
                    built = true;
                }
                BuilderMode::Auto => {
                    if runner.tool_available("dpm") {
                        runner.run_build("dpm", &meta.project_dir)?;
                        built = true;
                    } else if runner.tool_available("damlc") {
                        runner.run_build("damlc", &meta.project_dir)?;
                        built = true;
                    } else if !expected_dar.is_file() && project.dars.is_empty() {
                        return Err(exit_with_message(
                            EXIT_PREFLIGHT,
                            format!(
                                "neither 'dpm' nor 'damlc' was found on PATH and prebuilt DAR '{}' does not exist (install dpm/damlc or specify prebuilt 'project.dars' with --no-build)",
                                expected_dar.display()
                            ),
                        ));
                    }
                }
                BuilderMode::None => {}
            }
        }

        if expected_dar.is_file() {
            seen_paths.insert(expected_dar.clone());
            dars.push(ResolvedDarSpec {
                is_main: true,
                path: expected_dar,
                built,
                remote_source: None,
                expected_sha256: None,
            });
        } else if built || project.dars.is_empty() {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "expected DAR '{}' was not found (build the project or provide prebuilt DARs under 'project.dars')",
                    expected_dar.display()
                ),
            ));
        }
        daml_meta = Some(meta);
    }

    for extra in &project.dars {
        let raw = extra.to_str().ok_or_else(|| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("configured DAR '{}' is not valid UTF-8", extra.display()),
            )
        })?;
        let (resolved_path, remote_source, expected_sha256) = if looks_like_remote_source(raw) {
            let outcome = resolve_remote_dar_entry(raw, opts, lock)?;
            if let Some(warn) = outcome.warning {
                warnings.push(warn);
            }
            let sha = outcome.lock_entry.sha256.clone();
            remote_dars.insert(outcome.canonical_key.clone(), outcome.lock_entry);
            (outcome.local_path, Some(outcome.canonical_key), Some(sha))
        } else {
            if !extra.is_file() {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    format!("configured DAR '{}' does not exist", extra.display()),
                ));
            }
            (extra.clone(), None, None)
        };
        if seen_paths.insert(resolved_path.clone()) {
            let is_main = dars.is_empty();
            dars.push(ResolvedDarSpec {
                is_main,
                path: resolved_path,
                built: false,
                remote_source,
                expected_sha256,
            });
        }
    }

    if dars.is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "no DARs resolved to deploy (configure 'project.daml_yaml' or 'project.dars')",
        ));
    }

    Ok(BuildStageOutput {
        daml_meta,
        dars,
        remote_dars,
        warnings,
    })
}

struct ResolvedRemoteOutcome {
    local_path: PathBuf,
    canonical_key: String,
    lock_entry: LockedRemoteDar,
    warning: Option<String>,
}

fn resolve_remote_dar_entry(
    raw: &str,
    opts: &DarBuildOptions,
    lock: &DeployLock,
) -> Result<ResolvedRemoteOutcome, String> {
    let trimmed = raw.trim();
    let parsed = DarSource::parse(trimmed)?;
    let canonical_key = parsed.canonical_key();
    let inline_pin = parsed.pinned_sha256();
    let locked_entry = lock.remote_dars.get(&canonical_key);

    let resolve_opts = ResolveOptions {
        offline: opts.offline,
        refresh: opts.refresh,
        cache_dir: opts.cache_dir.clone(),
    };

    let (resolved, locked_sha_opt) = if opts.frozen_lockfile {
        let locked = locked_entry.ok_or_else(|| {
            exit_with_message(
                EXIT_MISMATCH,
                format!(
                    "remote DAR '{canonical_key}' is missing from deploy lock file and --frozen-lockfile was specified"
                ),
            )
        })?;
        let locked_sha = validate_sha256_hex(&locked.sha256).map_err(|_| {
            exit_with_message(
                EXIT_MISMATCH,
                format!(
                    "deploy lock entry for remote DAR '{canonical_key}' has invalid sha256 '{}'",
                    locked.sha256
                ),
            )
        })?;
        if let Some(pin) = inline_pin {
            if pin != locked_sha {
                return Err(exit_with_message(
                    EXIT_MISMATCH,
                    format!(
                        "remote DAR '{canonical_key}' inline #sha256={pin} conflicts with locked sha256={locked_sha} under --frozen-lockfile"
                    ),
                ));
            }
        }
        // [CANTON-NOTE: INVARIANT] Under `--frozen-lockfile`, pass the locked `#sha256=` pin so
        // offline cache lookup deterministically reads `blobs/sha256/<locked>.dar` and online
        // fetches reject any remote byte drift with `EXIT_MISMATCH (3)` before committing to cache
        // (`R2`, `NC-DAR3-1`).
        let pinned_spec = if inline_pin.is_some() {
            trimmed.to_string()
        } else {
            format!("{trimmed}#sha256={locked_sha}")
        };
        let res = resolve_dar_source(&pinned_spec, &resolve_opts)?;
        if res.sha256 != locked_sha {
            return Err(exit_with_message(
                EXIT_MISMATCH,
                format!(
                    "remote DAR '{canonical_key}' sha256 mismatch under --frozen-lockfile: locked {locked_sha}, got {}",
                    res.sha256
                ),
            ));
        }
        if !locked.main_package_id.is_empty() && res.main_package_id != locked.main_package_id {
            return Err(exit_with_message(
                EXIT_MISMATCH,
                format!(
                    "remote DAR '{canonical_key}' mainPackageId mismatch under --frozen-lockfile: locked {}, got {}",
                    locked.main_package_id, res.main_package_id
                ),
            ));
        }
        (res, Some(locked_sha))
    } else if opts.offline {
        let locked_sha = locked_entry.and_then(|l| validate_sha256_hex(&l.sha256).ok());
        if inline_pin.is_none() {
            if let Some(ref lsha) = locked_sha {
                let pinned_spec = format!("{trimmed}#sha256={lsha}");
                match resolve_dar_source(&pinned_spec, &resolve_opts) {
                    Ok(res) => (res, Some(lsha.clone())),
                    Err(err) if decode_exit(&err).0 == EXIT_PREFLIGHT => {
                        let res = resolve_dar_source(trimmed, &resolve_opts)?;
                        (res, Some(lsha.clone()))
                    }
                    Err(err) => return Err(err),
                }
            } else {
                (resolve_dar_source(trimmed, &resolve_opts)?, None)
            }
        } else {
            (resolve_dar_source(trimmed, &resolve_opts)?, locked_sha)
        }
    } else {
        let locked_sha = locked_entry.and_then(|l| validate_sha256_hex(&l.sha256).ok());
        (resolve_dar_source(trimmed, &resolve_opts)?, locked_sha)
    };

    let mut warning = None;
    if !opts.frozen_lockfile {
        if let Some(locked) = locked_entry {
            let locked_matches = locked_sha_opt.as_deref() == Some(resolved.sha256.as_str());
            if !locked_matches {
                warning = Some(format!(
                    "remote DAR '{canonical_key}' sha256 drifted from lock ({} -> {}); pass --frozen-lockfile to block drift",
                    locked.sha256, resolved.sha256
                ));
            }
        }
    }

    // [CANTON-NOTE: INVARIANT] Reuse existing locked `resolved_url` on matching offline/frozen
    // cache hits so loopback test hooks (`CANTON_RS_GH_BASE_URL`) need not remain set offline and
    // idempotent `--offline --frozen-lockfile` deploys do not dirty `lock.json`.
    let resolved_url = if let Some(locked) = locked_entry.filter(|l| {
        l.sha256.eq_ignore_ascii_case(&resolved.sha256)
            && l.main_package_id == resolved.main_package_id
            && !l.resolved_url.is_empty()
            && (opts.offline || opts.frozen_lockfile || resolved.cache_hit)
    }) {
        locked.resolved_url.clone()
    } else {
        parsed
            .expand_fetch_url()?
            .map(|u| u.to_url_string())
            .unwrap_or_else(|| resolved.source.clone())
    };

    Ok(ResolvedRemoteOutcome {
        local_path: resolved.local_path,
        canonical_key,
        lock_entry: LockedRemoteDar {
            resolved_url,
            sha256: resolved.sha256,
            main_package_id: resolved.main_package_id,
        },
        warning,
    })
}

/// Stage 2 (local): loads every DAR with SHA-256 package ID verification (`EXIT_MISMATCH=3` on tamper),
/// runs `lf_archive::check_dar_for_upload`, and runs `dar::check_upgrade_refs` across all manifest DARs.
pub fn load_and_validate_dars(specs: &[ResolvedDarSpec]) -> Result<Vec<ValidatedDar>, String> {
    let mut out = Vec::with_capacity(specs.len());
    for spec in specs {
        // [CANTON-NOTE: INVARIANT] RT-008: read each DAR once into memory, verify its SHA-256
        // against Stage 1's pinned/locked digest (when present), and parse via
        // `load_dar_verified_bytes` (`R-A1`) on that exact byte slice (zero check-vs-use TOCTOU).
        let bytes = fs::read(&spec.path).map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("cannot read DAR '{}': {e}", spec.path.display()),
            )
        })?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        if let Some(ref expected) = spec.expected_sha256 {
            if sha256 != *expected {
                return Err(exit_with_message(
                    EXIT_MISMATCH,
                    format!(
                        "DAR '{}' changed after resolution: expected sha256={expected}, got sha256={sha256}",
                        spec.path.display()
                    ),
                ));
            }
        }
        let loaded = load_dar_verified_bytes(&bytes, &spec.path.display().to_string())?;
        lf_archive::check_dar_for_upload(&loaded, &HashSet::new()).map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "DAR upload validation failed for '{}': {}: {e}",
                    spec.path.display(),
                    e.node_code()
                ),
            )
        })?;
        out.push(ValidatedDar {
            is_main: spec.is_main,
            path: spec.path.clone(),
            remote_source: spec.remote_source.clone(),
            bytes,
            sha256,
            loaded,
        });
    }

    if !out.is_empty() {
        let refs: Vec<&LoadedDar> = out.iter().map(|d| &d.loaded).collect();
        check_upgrade_refs(&refs).map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("local DAR upgrade validation failed: {e}"),
            )
        })?;
    }

    Ok(out)
}
