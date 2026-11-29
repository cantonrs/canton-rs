//! CLI reporting and deterministic text/JSON rendering for
//! `canton-rs dar check-upgrade <old> <new> --downgrade-risk` (`S-DIAG-002`).

use std::collections::BTreeSet;
use std::fmt::Write as _;

use lf_archive::{
    analyze_dar_downgrade_risk, DowngradeRiskItem, DowngradeRiskReport, DowngradeRiskSummary,
    LoadedDar, PackageDescriptor, SurfacePackage,
};
use serde::{Deserialize, Serialize};

use super::check_upgrade_refs;

/// Combined upgrade-legality + static downgrade-risk report emitted by
/// `canton-rs dar check-upgrade <old> <new> --downgrade-risk`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckUpgradeDowngradeReport {
    pub upgrade_passed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upgrade_errors: Vec<String>,
    pub old_package: PackageDescriptor,
    pub new_package: PackageDescriptor,
    pub downgrade_risks: Vec<DowngradeRiskItem>,
    pub summary: DowngradeRiskSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_reports: Vec<DowngradeRiskReport>,
}

/// Runs both `validate_upgrade` (100% identical to plain `dar check-upgrade`) and static
/// downgrade-risk analysis across `old_dar` and `new_dar`.
pub fn evaluate_upgrade_with_downgrade_risk(
    old_dar: &LoadedDar,
    new_dar: &LoadedDar,
) -> Result<CheckUpgradeDowngradeReport, String> {
    let (upgrade_passed, upgrade_errors) = match check_upgrade_refs(&[old_dar, new_dar]) {
        Ok(()) => (true, Vec::new()),
        Err(msg) => (false, vec![msg]),
    };

    let package_reports = analyze_dar_downgrade_risk(old_dar, new_dar)
        .map_err(|e| format!("failed to analyze downgrade risk: {e}"))?;

    let (old_package, new_package) =
        select_primary_descriptors(old_dar, new_dar, &package_reports)?;

    let mut unique_risks = BTreeSet::new();
    let mut nesting_limit_reached = false;
    for rep in &package_reports {
        if rep.summary.nesting_limit_reached {
            nesting_limit_reached = true;
        }
        for item in &rep.downgrade_risks {
            unique_risks.insert(item.clone());
        }
    }
    let downgrade_risks: Vec<DowngradeRiskItem> = unique_risks.into_iter().collect();
    let summary = DowngradeRiskSummary::from_items(&downgrade_risks, nesting_limit_reached);

    Ok(CheckUpgradeDowngradeReport {
        upgrade_passed,
        upgrade_errors,
        old_package,
        new_package,
        downgrade_risks,
        summary,
        package_reports,
    })
}

fn select_primary_descriptors(
    old_dar: &LoadedDar,
    new_dar: &LoadedDar,
    reports: &[DowngradeRiskReport],
) -> Result<(PackageDescriptor, PackageDescriptor), String> {
    let main_old_name = old_dar.archive.package_name.as_deref();
    if let Some(primary) = reports
        .iter()
        .find(|r| main_old_name.is_some_and(|n| n == r.old_package.name))
        .or_else(|| reports.first())
    {
        return Ok((primary.old_package.clone(), primary.new_package.clone()));
    }

    let old_desc = main_descriptor(old_dar)?;
    let new_desc = main_descriptor(new_dar)?;
    Ok((old_desc, new_desc))
}

fn main_descriptor(dar: &LoadedDar) -> Result<PackageDescriptor, String> {
    let main_id = &dar.archive.main_package_id;
    let Some(pkg) = dar.packages.get(main_id) else {
        return Ok(PackageDescriptor {
            package_id: main_id.clone(),
            name: dar.archive.package_name.clone().unwrap_or_default(),
            version: dar.archive.package_version.clone().unwrap_or_default(),
        });
    };
    let surface = SurfacePackage::from_package(main_id, pkg)
        .map_err(|e| format!("failed to decode main package {main_id}: {e}"))?;
    Ok(surface.descriptor())
}

/// Renders deterministic human-readable text output for `dar check-upgrade --downgrade-risk`.
pub fn render_downgrade_risk_text(report: &CheckUpgradeDowngradeReport) -> String {
    let mut out = String::new();
    if report.upgrade_passed {
        let _ = writeln!(
            out,
            "Upgrade check: PASS ({} v{} -> v{})",
            report.old_package.name, report.old_package.version, report.new_package.version
        );
    } else {
        let _ = writeln!(
            out,
            "Upgrade check: FAIL ({} v{} -> v{})",
            report.old_package.name, report.old_package.version, report.new_package.version
        );
        for err in &report.upgrade_errors {
            let _ = writeln!(out, "  - {err}");
        }
    }

    let _ = writeln!(
        out,
        "Downgrade risks: {} total ({} high, {} medium)",
        report.summary.total_risks, report.summary.high_count, report.summary.medium_count
    );
    if report.summary.nesting_limit_reached {
        let _ = writeln!(
            out,
            "  [WARN] Type nesting depth cap ({}) reached; deeper fields were not traversed.",
            lf_archive::MAX_DOWNGRADE_NESTING_DEPTH
        );
    }

    for risk in &report.downgrade_risks {
        let loc = match (&risk.choice, &risk.field_path, &risk.constructor) {
            (Some(ch), Some(fp), Some(con)) => {
                format!("{}:{ch} field '{fp}' constructor '{con}'", risk.template)
            }
            (Some(ch), Some(fp), None) => format!("{}:{ch} field '{fp}'", risk.template),
            (Some(ch), None, Some(con)) => format!("{}:{ch} constructor '{con}'", risk.template),
            (None, Some(fp), Some(con)) => {
                format!("{} field '{fp}' constructor '{con}'", risk.template)
            }
            (None, Some(fp), None) => format!("{} field '{fp}'", risk.template),
            (_, None, Some(con)) => format!("{} constructor '{con}'", risk.template),
            _ => risk.template.clone(),
        };
        let _ = writeln!(
            out,
            "  - [{}] {} @ {}",
            risk.severity.as_str(),
            risk.code.as_code(),
            loc
        );
        let _ = writeln!(out, "      {}", risk.message);
        if let Some(pred) = &risk.predicted_error_code {
            let _ = writeln!(out, "      predictedErrorCode: {pred}");
        }
        for item in &risk.checklist {
            let _ = writeln!(out, "      [ ] {item}");
        }
    }

    out.trim_end().to_string()
}
