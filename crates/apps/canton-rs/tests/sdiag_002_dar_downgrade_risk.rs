//! Integration tests for `S-DIAG-002` static downgrade-risk analysis via
//! `canton-rs dar check-upgrade <old> <new> [--downgrade-risk] [--format text|json]`.
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::Value;

fn canton_bin() -> PathBuf {
    let mut bin = std::env::current_exe().unwrap();
    bin.pop();
    if bin.ends_with("deps") {
        bin.pop();
    }
    bin.join("canton-rs")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn run_check_upgrade(dars: &[&str], extra_args: &[&str]) -> Output {
    let root = repo_root();
    Command::new(canton_bin())
        .args(["dar", "check-upgrade"])
        .args(dars.iter().map(|d| root.join(d)))
        .args(extra_args)
        .output()
        .unwrap()
}

#[test]
fn dg2_04_check_upgrade_downgrade_risk_json_and_text_exit_zero() {
    let pair = [
        "tests/oracle/upgrade/upg-1.0.0.dar",
        "tests/oracle/upgrade/upg-2.0.0.dar",
    ];

    let json_out = run_check_upgrade(&pair, &["--downgrade-risk", "--format", "json"]);
    assert!(
        json_out.status.success(),
        "expected exit 0, got {:?}; stderr={}",
        json_out.status.code(),
        String::from_utf8_lossy(&json_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&json_out.stdout);
    let parsed: Value = serde_json::from_str(&stdout).unwrap();

    assert_eq!(parsed["upgradePassed"], Value::Bool(true));
    assert_eq!(parsed["oldPackage"]["name"], "upg");
    assert_eq!(parsed["oldPackage"]["version"], "1.0.0");
    assert_eq!(parsed["newPackage"]["name"], "upg");
    assert_eq!(parsed["newPackage"]["version"], "2.0.0");
    assert_eq!(parsed["summary"]["totalRisks"], 1);
    assert_eq!(parsed["summary"]["highCount"], 1);
    assert_eq!(parsed["summary"]["mediumCount"], 0);
    assert_eq!(
        parsed["summary"]["byCode"]["ADDED_OPTIONAL_TEMPLATE_FIELD"],
        1
    );

    let risks = parsed["downgradeRisks"].as_array().unwrap();
    assert_eq!(risks.len(), 1);
    assert_eq!(risks[0]["code"], "ADDED_OPTIONAL_TEMPLATE_FIELD");
    assert_eq!(risks[0]["severity"], "HIGH");
    assert_eq!(risks[0]["template"], "Main:Account");
    assert_eq!(risks[0]["fieldPath"], "note");
    assert_eq!(risks[0]["fieldType"], "Optional Text");
    assert_eq!(
        risks[0]["predictedErrorCode"],
        "INTERPRETATION_UPGRADE_ERROR_TRANSLATION_FAILED"
    );

    // Deterministic output regardless of DAR argument order.
    let reverse_out = run_check_upgrade(
        &[pair[1], pair[0]],
        &["--downgrade-risk", "--format", "json"],
    );
    assert!(reverse_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&reverse_out.stdout),
        stdout,
        "downgrade-risk JSON must be deterministic regardless of argument order"
    );

    // Text mode also exits 0 and includes the risk code and field name.
    let text_out = run_check_upgrade(&pair, &["--downgrade-risk", "--format", "text"]);
    assert!(text_out.status.success());
    let text_stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(text_stdout.contains("Upgrade check: PASS"), "{text_stdout}");
    assert!(
        text_stdout.contains("ADDED_OPTIONAL_TEMPLATE_FIELD"),
        "{text_stdout}"
    );
    assert!(text_stdout.contains("note"), "{text_stdout}");
    assert!(
        text_stdout.contains("INTERPRETATION_UPGRADE_ERROR_TRANSLATION_FAILED"),
        "{text_stdout}"
    );

    // Optional strict CI gate `--fail-on-risk` exits 3 when risks exist.
    let fail_out = run_check_upgrade(
        &pair,
        &["--downgrade-risk", "--format", "json", "--fail-on-risk"],
    );
    assert_eq!(fail_out.status.code(), Some(3));
}

#[test]
fn dg2_04_keyed_template_upgrade_reports_keyed_advisory_and_optional_field() {
    let pair = [
        "contracts/fixtures/sdx006-v1/target/sdx006-pkg.dar",
        "contracts/fixtures/sdx006-v2/target/sdx006-pkg.dar",
    ];

    let out = run_check_upgrade(&pair, &["--downgrade-risk", "--format", "json"]);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).unwrap();
    assert_eq!(parsed["upgradePassed"], Value::Bool(true));

    let risks = parsed["downgradeRisks"].as_array().unwrap();
    assert!(risks.iter().any(|r| {
        r["code"] == "ADDED_OPTIONAL_TEMPLATE_FIELD"
            && r["template"] == "Main:Vault"
            && r["fieldPath"] == "note"
    }));
    let keyed = risks
        .iter()
        .find(|r| r["code"] == "KEYED_TEMPLATE_UPGRADED")
        .expect("KEYED_TEMPLATE_UPGRADED advisory");
    assert_eq!(keyed["template"], "Main:Vault");
    assert_eq!(keyed["severity"], "MEDIUM");
    assert!(keyed["checklist"].as_array().is_some_and(|c| !c.is_empty()));
}

#[test]
fn dg2_07_plain_check_upgrade_backwards_compatible_and_invalid_pair_fails() {
    // 1. Plain valid check-upgrade keeps exact existing stdout and exit 0.
    let ok_out = run_check_upgrade(
        &[
            "tests/oracle/upgrade/upg-1.0.0.dar",
            "tests/oracle/upgrade/upg-2.0.0.dar",
        ],
        &[],
    );
    assert!(ok_out.status.success());
    let ok_stdout = String::from_utf8_lossy(&ok_out.stdout);
    assert!(
        ok_stdout.starts_with("Upgrade checks passed for "),
        "{ok_stdout}"
    );
    assert!(
        !ok_stdout.contains("Downgrade risks:"),
        "plain check-upgrade must not emit downgrade-risk output: {ok_stdout}"
    );

    // 2. Plain invalid upgrade fails non-zero with `NOT_VALID_UPGRADE_PACKAGE`.
    let bad_pair = [
        "contracts/fixtures/sdx006-v1/target/sdx006-pkg.dar",
        "contracts/fixtures/sdx006-v3-dropfield/target/sdx006-pkg.dar",
    ];
    let bad_plain = run_check_upgrade(&bad_pair, &[]);
    assert!(!bad_plain.status.success());
    let bad_stderr = String::from_utf8_lossy(&bad_plain.stderr);
    assert!(
        bad_stderr.contains("NOT_VALID_UPGRADE_PACKAGE"),
        "{bad_stderr}"
    );

    // 3. Invalid upgrade with `--downgrade-risk --format json` still fails non-zero and emits
    // valid JSON with `upgradePassed: false`.
    let bad_risk = run_check_upgrade(&bad_pair, &["--downgrade-risk", "--format", "json"]);
    assert!(!bad_risk.status.success());
    let parsed: Value = serde_json::from_str(&String::from_utf8_lossy(&bad_risk.stdout)).unwrap();
    assert_eq!(parsed["upgradePassed"], Value::Bool(false));
    assert!(parsed["upgradeErrors"]
        .as_array()
        .is_some_and(|errs| errs.iter().any(|e| e
            .as_str()
            .is_some_and(|s| s.contains("NOT_VALID_UPGRADE_PACKAGE")))));
}
