//! Offline DAR inspection, semantic diffing, participant upgrade checks (`S-DX-006`),
//! and remote DAR fetching / content-addressed caching (`S-DAR-001`).
//!
//! Covers:
//! - `canton-rs dar check-upgrade <old> <new> [--offline] [--cache-dir <dir>] [--downgrade-risk] [--format text|json] [--fail-on-risk]`
//! - `canton-rs dar inspect <dar> [--offline] [--cache-dir <dir>] [--format text|json]`
//! - `canton-rs dar diff <a> <b> [--offline] [--cache-dir <dir>] [--format text|json]`
//! - `canton-rs dar fetch <source> [--offline] [--refresh] [--cache-dir <dir>] [--format text|json]`
//! - `canton-rs dar cache ls [--cache-dir <dir>] [--format text|json]`
//! - `canton-rs dar cache clean [--cache-dir <dir>] [--all | --sha256 <hex>]`

pub mod cache;
pub mod diff;
pub mod downgrade_risk;
pub mod http;
pub mod inspect;
pub mod oci;
pub mod source;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
use lf_archive::{LoadedDar, PackageSignature};

use crate::commands::dpm::{
    execute_dpm, CodegenArgs, DpmAction, DpmArgs, PackagesArgs, ValidateDarArgs,
};
use crate::commands::dpm_tui::DpmTuiArgs;
use crate::commands::dpm_vision::{AuditPackArgs, FuzzDarArgs};
use crate::commands::exit_code::{exit_with_message, EXIT_MISMATCH};
use crate::commands::script::{execute_script, ScriptArgs};

use self::cache::{clean_cache, list_cache, resolve_dar_source, ResolveOptions};
use self::diff::{diff_loaded_dars, render_diff_text};
use self::downgrade_risk::{evaluate_upgrade_with_downgrade_risk, render_downgrade_risk_text};
use self::inspect::{inspect_loaded_dar, load_dar_verified, render_inspect_text};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum DarFormatArg {
    Text,
    Json,
}

#[derive(Args, Debug)]
pub struct DarArgs {
    #[command(subcommand)]
    pub action: DarAction,
}

#[derive(Subcommand, Debug)]
pub enum DarCacheAction {
    /// Lists cached content-addressed DAR blobs deterministically (`S-DAR-001`).
    Ls {
        /// Override the DAR cache directory (`--cache-dir` > `CANTON_RS_DAR_CACHE` > OS default).
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value = "text")]
        format: DarFormatArg,
    },
    /// Removes cached DAR blobs (`--all` or a specific `--sha256 <64-hex>`).
    Clean {
        /// Override the DAR cache directory (`--cache-dir` > `CANTON_RS_DAR_CACHE` > OS default).
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        /// Remove all cached DAR blobs and reset the cache index.
        #[arg(long, default_value_t = false, conflicts_with = "sha256")]
        all: bool,
        /// Remove a single cached DAR blob by its 64-character SHA-256 digest.
        #[arg(long)]
        sha256: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum DarAction {
    /// Runs the upgrade checks a participant runs when it vets both DARs (Canton's `upgrade-check`): each package
    /// name must form a lineage of valid upgrades, ordered by package version whatever the argument order.
    CheckUpgrade {
        /// The DAR with the earlier version (local path, `https://...`, `gh:...`, or `oci://...`).
        old: String,
        /// The DAR with the later version (local path, `https://...`, `gh:...`, or `oci://...`).
        new: String,
        /// Fail on cache miss without opening any network socket (`R4`).
        #[arg(long, default_value_t = false)]
        offline: bool,
        /// Override the DAR cache directory.
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        /// Also run static SCU downgrade-risk analysis (`S-DIAG-002`).
        #[arg(long, default_value_t = false)]
        downgrade_risk: bool,
        /// Output format (`text` or `json`, used with `--downgrade-risk`).
        #[arg(long, value_enum, default_value = "text")]
        format: DarFormatArg,
        /// Exit with code 3 when `--downgrade-risk` finds one or more downgrade risks.
        #[arg(long, default_value_t = false, requires = "downgrade_risk")]
        fail_on_risk: bool,
    },
    /// Inspects packages, modules, templates, choices, interfaces, and dependencies of a DAR (`S-DX-006`).
    Inspect {
        /// Path or remote DAR source (`https://...`, `gh:owner/repo@tag/asset.dar`, or `oci://registry/repo:tag`).
        dar: String,
        /// Fail on cache miss without opening any network socket (`R4`).
        #[arg(long, default_value_t = false)]
        offline: bool,
        /// Override the DAR cache directory.
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value = "text")]
        format: DarFormatArg,
    },
    /// Compares two DARs by package name and attaches upgrade compatibility results (`S-DX-006`).
    Diff {
        /// First `.dar` archive (local path or remote DAR source).
        a: String,
        /// Second `.dar` archive (local path or remote DAR source).
        b: String,
        /// Fail on cache miss without opening any network socket (`R4`).
        #[arg(long, default_value_t = false)]
        offline: bool,
        /// Override the DAR cache directory.
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value = "text")]
        format: DarFormatArg,
    },
    /// Fetches and verifies a DAR into the local content-addressed cache (`S-DAR-001`, `S-DAR-002`).
    Fetch {
        /// DAR source (local path, `https://...`, `gh:owner/repo@tag/asset.dar`, or `oci://registry/repo:tag`).
        source: String,
        /// Fail on cache miss without opening any network socket (`R4`).
        #[arg(long, default_value_t = false)]
        offline: bool,
        /// Bypass any cached entry and re-fetch from the remote origin.
        #[arg(long, default_value_t = false)]
        refresh: bool,
        /// Override the DAR cache directory.
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value = "text")]
        format: DarFormatArg,
    },
    /// Manages the local content-addressed DAR cache.
    Cache {
        #[command(subcommand)]
        action: DarCacheAction,
    },
    /// Validate a compiled DAR archive's package hashes, ZIP bounds, LF 2.1-2.4 gate, and template surfaces.
    #[command(alias = "validate-dar")]
    Validate(ValidateDarArgs),
    /// Generate typed Rust bindings or JSON template schemas from a DAR archive.
    Codegen(CodegenArgs),
    /// Run deterministic multi-party authorization & stakeholder-isolation fuzzing against a `.dar` archive.
    Fuzz(FuzzDarArgs),
    /// Create or offline-verify a Selective Audit Capsule (`.audit-pack`) with Blinded Merkle proof & Ed25519 signature.
    AuditPack(AuditPackArgs),
    /// Dynamic runtime DAR package upload and listing.
    Packages(PackagesArgs),
    /// Launch the interactive theme-safe `ratatui` DAR Surface, Privacy Audit & Live Fuzzer TUI (`dar top`).
    #[command(visible_alias = "top")]
    Tui(DpmTuiArgs),
    /// Display `canton-rs` SDK version and supported Daml-LF build info.
    Version,
    /// Run a compiled Daml Script (`Module:Name`) from a `.dar` archive on the IDE ledger or a remote participant.
    Script(Box<ScriptArgs>),
}

pub fn execute_dar(args: DarArgs) -> Result<(), String> {
    match args.action {
        DarAction::CheckUpgrade {
            old,
            new,
            offline,
            cache_dir,
            downgrade_risk,
            format,
            fail_on_risk,
        } => {
            let opts = ResolveOptions {
                offline,
                refresh: false,
                cache_dir,
            };
            let resolved_old = resolve_dar_source(&old, &opts)?;
            let resolved_new = resolve_dar_source(&new, &opts)?;
            let load = |p: &std::path::Path| {
                lf_archive::load_dar_file_allow_dev(p)
                    .map_err(|e| format!("Error reading DAR from {}: {e}", p.display()))
            };
            let loaded_old = load(&resolved_old.local_path)?;
            let loaded_new = load(&resolved_new.local_path)?;
            if !downgrade_risk {
                check_upgrade_refs(&[&loaded_old, &loaded_new])?;
                println!("Upgrade checks passed for {old} and {new}.");
                return Ok(());
            }

            let report = evaluate_upgrade_with_downgrade_risk(&loaded_old, &loaded_new)?;
            match format {
                DarFormatArg::Text => println!("{}", render_downgrade_risk_text(&report)),
                DarFormatArg::Json => {
                    let body = serde_json::to_string_pretty(&report)
                        .map_err(|e| format!("failed to serialize downgrade-risk JSON: {e}"))?;
                    println!("{body}");
                }
            }
            if !report.upgrade_passed {
                return Err(report.upgrade_errors.join("; "));
            }
            if fail_on_risk && !report.downgrade_risks.is_empty() {
                return Err(exit_with_message(
                    EXIT_MISMATCH,
                    format!(
                        "{} static downgrade risk(s) detected (--fail-on-risk)",
                        report.downgrade_risks.len()
                    ),
                ));
            }
            Ok(())
        }
        DarAction::Inspect {
            dar,
            offline,
            cache_dir,
            format,
        } => {
            let resolved = resolve_dar_source(
                &dar,
                &ResolveOptions {
                    offline,
                    refresh: false,
                    cache_dir,
                },
            )?;
            let loaded = load_dar_verified(&resolved.local_path)?;
            let inspection = inspect_loaded_dar(&loaded)?;
            match format {
                DarFormatArg::Text => println!("{}", render_inspect_text(&inspection)),
                DarFormatArg::Json => {
                    let body = serde_json::to_string_pretty(&inspection)
                        .map_err(|e| format!("failed to serialize DAR inspection JSON: {e}"))?;
                    println!("{body}");
                }
            }
            Ok(())
        }
        DarAction::Diff {
            a,
            b,
            offline,
            cache_dir,
            format,
        } => {
            let opts = ResolveOptions {
                offline,
                refresh: false,
                cache_dir,
            };
            let resolved_a = resolve_dar_source(&a, &opts)?;
            let resolved_b = resolve_dar_source(&b, &opts)?;
            let loaded_a = load_dar_verified(&resolved_a.local_path)?;
            let loaded_b = load_dar_verified(&resolved_b.local_path)?;
            let report = diff_loaded_dars(&loaded_a, &loaded_b)?;
            match format {
                DarFormatArg::Text => println!("{}", render_diff_text(&report)),
                DarFormatArg::Json => {
                    let body = serde_json::to_string_pretty(&report)
                        .map_err(|e| format!("failed to serialize DAR diff JSON: {e}"))?;
                    println!("{body}");
                }
            }
            Ok(())
        }
        DarAction::Fetch {
            source,
            offline,
            refresh,
            cache_dir,
            format,
        } => {
            let resolved = resolve_dar_source(
                &source,
                &ResolveOptions {
                    offline,
                    refresh,
                    cache_dir,
                },
            )?;
            match format {
                DarFormatArg::Text => {
                    println!("Source:       {}", resolved.source);
                    println!("Local Path:   {}", resolved.local_path.display());
                    println!("SHA-256:      {}", resolved.sha256);
                    println!("Main Package: {}", resolved.main_package_id);
                    println!("Cache Hit:    {}", resolved.cache_hit);
                }
                DarFormatArg::Json => {
                    let body = serde_json::to_string_pretty(&resolved)
                        .map_err(|e| format!("failed to serialize DAR fetch JSON: {e}"))?;
                    println!("{body}");
                }
            }
            Ok(())
        }
        DarAction::Cache { action } => match action {
            DarCacheAction::Ls { cache_dir, format } => {
                let listing = list_cache(cache_dir.as_deref())?;
                match format {
                    DarFormatArg::Text => {
                        println!(
                            "DAR Cache: {} ({} blob(s))",
                            listing.cache_dir.display(),
                            listing.count
                        );
                        for entry in &listing.entries {
                            let srcs = if entry.sources.is_empty() {
                                "<unindexed>".to_string()
                            } else {
                                entry.sources.join(", ")
                            };
                            println!(
                                "  - {}  {} bytes  {}  [{}]",
                                entry.sha256,
                                entry.bytes,
                                entry.path.display(),
                                srcs
                            );
                        }
                    }
                    DarFormatArg::Json => {
                        let body = serde_json::to_string_pretty(&listing)
                            .map_err(|e| format!("failed to serialize DAR cache JSON: {e}"))?;
                        println!("{body}");
                    }
                }
                Ok(())
            }
            DarCacheAction::Clean {
                cache_dir,
                all,
                sha256,
            } => {
                let report = clean_cache(cache_dir.as_deref(), all, sha256.as_deref())?;
                println!(
                    "Removed {} cached DAR blob(s) ({} bytes) from {}.",
                    report.removed_blobs,
                    report.removed_bytes,
                    report.cache_dir.display()
                );
                Ok(())
            }
        },
        DarAction::Validate(v_args) => execute_dpm(DpmArgs {
            action: DpmAction::ValidateDar(v_args),
        }),
        DarAction::Codegen(c_args) => execute_dpm(DpmArgs {
            action: DpmAction::Codegen(c_args),
        }),
        DarAction::Fuzz(fz_args) => execute_dpm(DpmArgs {
            action: DpmAction::Fuzz(fz_args),
        }),
        DarAction::AuditPack(ap_args) => execute_dpm(DpmArgs {
            action: DpmAction::AuditPack(ap_args),
        }),
        DarAction::Packages(p_args) => execute_dpm(DpmArgs {
            action: DpmAction::Packages(p_args),
        }),
        DarAction::Tui(tui_args) => execute_dpm(DpmArgs {
            action: DpmAction::Tui(tui_args),
        }),
        DarAction::Version => execute_dpm(DpmArgs {
            action: DpmAction::Version,
        }),
        DarAction::Script(s_args) => execute_script(*s_args),
    }
}

/// `UpgradeCheckMain.check`: every package of the DARs is new and vetted, nothing else is known.
pub(crate) fn check_upgrade_refs(dars: &[&LoadedDar]) -> Result<(), String> {
    let mut vetted = BTreeMap::new();
    for dar in dars {
        vetted.extend(PackageSignature::of_dar(dar).map_err(|e| e.to_string())?);
    }
    let all: BTreeSet<String> = vetted.keys().cloned().collect();
    lf_archive::validate_upgrade(&all, &vetted, &BTreeMap::new())
        .map_err(|e| format!("{}: {e}", e.code()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn fixture(name: &str) -> LoadedDar {
        lf_archive::load_dar_file(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../tests/oracle/upgrade")
                .join(name),
        )
        .expect("fixture")
    }

    /// v2 with its main package under a new id and without the choice `Rebuild`.
    fn v2_without_rebuild() -> LoadedDar {
        let mut dar = fixture("upg-2.0.0.dar");
        let main = dar.archive.main_package_id.clone();
        let mut package = dar.packages.remove(&main).expect("main");
        let strings = package.interned_strings.clone();
        package.modules[0].templates[0].choices.retain(|c| {
            usize::try_from(c.name_interned_str)
                .ok()
                .and_then(|i| strings.get(i))
                .is_none_or(|n| n != "Rebuild")
        });
        let lf = dar.package_versions[&main].clone();
        dar.packages.insert("edited".into(), package);
        dar.package_versions.insert("edited".into(), lf);
        dar
    }

    #[test]
    fn a_removed_choice_is_reported_with_the_canton_code() {
        assert_eq!(
            check_upgrade_refs(&[&fixture("upg-1.0.0.dar"), &fixture("upg-2.0.0.dar")]),
            Ok(())
        );
        let err = check_upgrade_refs(&[&fixture("upg-1.0.0.dar"), &v2_without_rebuild()])
            .expect_err("refused");
        assert!(
            err.starts_with(
                "NOT_VALID_UPGRADE_PACKAGE: Upgrade checks indicate that edited (upg v2.0.0) cannot be an upgrade of "
            ) && err.ends_with(
                "Reason: Choice Rebuild appears in package that is being upgraded, but does not appear in the upgrading package."
            ),
            "{err}"
        );
    }
}
