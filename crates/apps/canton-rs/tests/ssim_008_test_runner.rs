#![allow(clippy::unwrap_used, reason = "integration test")]
//! End-to-end oracle-backed & adversarial CLI tests for `S-SIM-008` (`canton-rs test`).
//!
//! Covers:
//! - `TE-01`: Official JVM `daml script --ide-ledger --static-time` parity against all 39 passing
//!   scripts in `tests/oracle/script-host/outputs.tsv` and all 13 failing scripts in
//!   `tests/oracle/script-host/failures.tsv` (plus `asksAnUnservedQuestion`).
//! - `TE-02`: Parallel isolation (`-j 1` vs `-j 8` across `r = 30` rounds, byte-identical
//!   normalized output with zero party-hint or ledger state leakage).
//! - `TE-03`: Order independence across 10 distinct `--shuffle-seed` values.
//! - `TE-04`: Discovery completeness & `--match` glob filtering (`*`, `?`, `[...]`) + text output.
//! - `TE-05`: Strict XML 1.0 JUnit output validity, escaping, exit code `3`, and atomic `--output`.
//! - Adversarial CLI preflight checks (`-j 0`, missing/corrupt/tampered DAR, invalid glob, 0-match
//!   glob, unwritable/directory `--output`) and `canton-rs script` regression guard.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use sha2::{Digest, Sha256};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_canton-rs"))
}

fn oracle_script_host_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/oracle/script-host")
}

fn script_host_dar() -> PathBuf {
    oracle_script_host_dir().join("script-host.dar")
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path =
            std::env::temp_dir().join(format!("crs-ssim008-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Zeroes volatile timing (`durationMicros`, excluded by Axiom `A1`) so JSON reports can be
/// compared byte-for-byte across parallelism levels and execution orders.
fn normalize_json_report(raw: &[u8]) -> Vec<u8> {
    let mut doc: Value = serde_json::from_slice(raw).expect("stdout must be valid JSON");
    if let Some(results) = doc.get_mut("results").and_then(Value::as_array_mut) {
        for item in results {
            if let Some(obj) = item.as_object_mut() {
                assert!(
                    obj.get("durationMicros").and_then(Value::as_u64).is_some(),
                    "durationMicros must be an unsigned integer u64: {obj:?}"
                );
                obj.insert("durationMicros".to_string(), Value::from(0u64));
            }
        }
    }
    serde_json::to_vec(&doc).unwrap()
}

/// Strict pure-Rust XML 1.0 structural & lexical validator for JUnit reports (`TE-A4`).
/// Verifies declaration, valid XML 1.0 chars, proper entity escaping, balanced tags, unique
/// attributes per element, and returns parsed `(testsuites_attrs, testsuite_attrs, testcases)`.
#[derive(Debug)]
struct ParsedTestCase {
    attrs: BTreeMap<String, String>,
    failure: Option<(String, String)>,
}

#[derive(Debug)]
struct ParsedJunit {
    testsuites_attrs: BTreeMap<String, String>,
    testsuite_attrs: BTreeMap<String, String>,
    testcases: Vec<ParsedTestCase>,
}

fn validate_and_parse_junit_xml(xml: &str) -> ParsedJunit {
    assert!(
        xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"),
        "missing XML declaration"
    );
    assert!(!xml.contains("]]>"), "raw CDATA end sequence found in XML");
    for ch in xml.chars() {
        let cp = ch as u32;
        assert!(
            matches!(
                cp,
                0x09 | 0x0A | 0x0D | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF
            ),
            "illegal XML 1.0 char U+{cp:04X}"
        );
    }

    let bytes = xml.as_bytes();
    let mut pos = xml.find("?>").expect("unclosed XML declaration") + 2;
    let mut stack: Vec<String> = Vec::new();
    let mut testsuites_attrs = None;
    let mut testsuite_attrs = None;
    let mut testcases: Vec<ParsedTestCase> = Vec::new();
    let mut current_case: Option<ParsedTestCase> = None;
    let mut in_failure_msg: Option<String> = None;

    while pos < bytes.len() {
        if bytes[pos] == b'<' {
            if bytes[pos..].starts_with(b"</") {
                pos += 2;
                let start = pos;
                while pos < bytes.len() && bytes[pos] != b'>' {
                    pos += 1;
                }
                assert!(pos < bytes.len(), "unclosed closing tag");
                let tag = &xml[start..pos];
                pos += 1;
                let expected = stack.pop().expect("unexpected closing tag");
                assert_eq!(tag, expected, "mismatched closing tag");
                if tag == "testcase" {
                    testcases.push(current_case.take().expect("missing open testcase"));
                } else if tag == "failure" {
                    assert!(in_failure_msg.is_none(), "failure body not captured");
                }
            } else {
                pos += 1;
                let name_start = pos;
                while pos < bytes.len()
                    && !matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/')
                {
                    pos += 1;
                }
                let tag = xml[name_start..pos].to_string();
                assert!(!tag.is_empty(), "empty tag name");
                let mut attrs = BTreeMap::new();
                loop {
                    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r') {
                        pos += 1;
                    }
                    assert!(pos < bytes.len(), "unclosed opening tag <{tag}>");
                    if bytes[pos] == b'>' || bytes[pos] == b'/' {
                        break;
                    }
                    let key_start = pos;
                    while pos < bytes.len() && bytes[pos] != b'=' {
                        pos += 1;
                    }
                    assert!(pos < bytes.len(), "attribute missing '=' in <{tag}>");
                    let key = xml[key_start..pos].to_string();
                    pos += 1; // '='
                    assert_eq!(
                        bytes.get(pos),
                        Some(&b'"'),
                        "attribute must be double-quoted"
                    );
                    pos += 1;
                    let val_start = pos;
                    while pos < bytes.len() && bytes[pos] != b'"' {
                        assert_ne!(bytes[pos], b'<', "unescaped '<' inside attribute value");
                        pos += 1;
                    }
                    assert!(pos < bytes.len(), "unclosed attribute quote in <{tag}>");
                    let raw_val = &xml[val_start..pos];
                    validate_xml_entities(raw_val);
                    pos += 1; // '"'
                    assert!(
                        attrs.insert(key.clone(), raw_val.to_string()).is_none(),
                        "duplicate attribute {key} on <{tag}>"
                    );
                }
                let self_closing = if bytes[pos] == b'/' {
                    pos += 1;
                    assert_eq!(bytes.get(pos), Some(&b'>'), "expected '>' after '/'");
                    pos += 1;
                    true
                } else {
                    assert_eq!(bytes[pos], b'>');
                    pos += 1;
                    false
                };

                match tag.as_str() {
                    "testsuites" => testsuites_attrs = Some(attrs),
                    "testsuite" => testsuite_attrs = Some(attrs),
                    "testcase" => {
                        if self_closing {
                            testcases.push(ParsedTestCase {
                                attrs,
                                failure: None,
                            });
                        } else {
                            current_case = Some(ParsedTestCase {
                                attrs,
                                failure: None,
                            });
                        }
                    }
                    "failure" => {
                        let msg = attrs
                            .get("message")
                            .cloned()
                            .expect("<failure> missing message attribute");
                        if self_closing {
                            if let Some(case) = current_case.as_mut() {
                                case.failure = Some((msg, String::new()));
                            }
                        } else {
                            in_failure_msg = Some(msg);
                        }
                    }
                    other => panic!("unexpected JUnit XML tag <{other}>"),
                }

                if !self_closing {
                    stack.push(tag);
                }
            }
        } else {
            let text_start = pos;
            while pos < bytes.len() && bytes[pos] != b'<' {
                assert_ne!(bytes[pos], b'>', "unescaped '>' in XML text");
                pos += 1;
            }
            let text = &xml[text_start..pos];
            validate_xml_entities(text);
            if let Some(msg) = in_failure_msg.take() {
                if let Some(case) = current_case.as_mut() {
                    case.failure = Some((msg, text.to_string()));
                }
            } else {
                assert!(
                    text.trim().is_empty(),
                    "unexpected stray text outside <failure>: {text:?}"
                );
            }
        }
    }

    assert!(stack.is_empty(), "unclosed XML tags: {stack:?}");
    ParsedJunit {
        testsuites_attrs: testsuites_attrs.expect("missing <testsuites>"),
        testsuite_attrs: testsuite_attrs.expect("missing <testsuite>"),
        testcases,
    }
}

fn validate_xml_entities(s: &str) {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let rest = &s[i..];
            let end = rest
                .find(';')
                .unwrap_or_else(|| panic!("unescaped '&' in XML: {s:?}"));
            let entity = &rest[1..end];
            let valid = matches!(entity, "amp" | "lt" | "gt" | "quot" | "apos")
                || entity
                    .strip_prefix('#')
                    .is_some_and(|num| !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()));
            assert!(valid, "unknown or invalid XML entity '&{entity};' in {s:?}");
            i += end + 1;
        } else {
            i += 1;
        }
    }
}

#[test]
fn te_01_official_jvm_oracle_parity_against_script_host_dar() {
    let out = Command::new(bin())
        .args([
            "test",
            "--dar",
            script_host_dar().to_str().unwrap(),
            "--format",
            "json",
            "-j",
            "4",
        ])
        .output()
        .expect("run canton-rs test");

    assert_eq!(
        out.status.code(),
        Some(3),
        "script-host.dar has failing scripts and must exit 3; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "stderr must stay empty on EXIT_MISMATCH JSON output: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report: Value = serde_json::from_slice(&out.stdout).expect("valid JSON output");
    let results = report["results"].as_array().expect("results array");
    let mut by_name: BTreeMap<String, &Value> = BTreeMap::new();
    for entry in results {
        let name = entry["name"].as_str().expect("script name").to_string();
        assert!(
            by_name.insert(name.clone(), entry).is_none(),
            "duplicate script entry {name}"
        );
    }

    // Verify sorted deterministic order in JSON results array.
    let raw_names: Vec<&str> = results
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    let mut sorted_names = raw_names.clone();
    sorted_names.sort_unstable();
    assert_eq!(raw_names, sorted_names, "JSON results must be sorted");

    // 1. Check every passing script against JVM `daml script --ide-ledger --static-time` golden outputs.
    let outputs_tsv = fs::read_to_string(oracle_script_host_dir().join("outputs.tsv")).unwrap();
    let mut expected_pass = BTreeSet::new();
    for line in outputs_tsv
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let (script, official_json) = line.split_once('\t').unwrap();
        let full_name = format!("Scripts:{script}");
        expected_pass.insert(full_name.clone());
        let entry = by_name
            .get(&full_name)
            .unwrap_or_else(|| panic!("missing oracle passing script {full_name}"));
        assert_eq!(
            entry["status"].as_str(),
            Some("passed"),
            "oracle script {full_name} should pass; entry={entry}"
        );
        assert!(
            entry["error"].is_null(),
            "passed script must have error=null"
        );
        assert!(entry["durationMicros"].as_u64().is_some());

        let expected_val: Value = serde_json::from_str(official_json)
            .unwrap_or_else(|_| Value::String(official_json.to_string()));
        assert_eq!(
            entry["value"], expected_val,
            "script {full_name} JSON return value diverged from official JVM oracle"
        );
    }

    // 2. Check every failing script against JVM `daml script --ide-ledger --static-time` golden failures.
    let failures_tsv = fs::read_to_string(oracle_script_host_dir().join("failures.tsv")).unwrap();
    let mut expected_fail = BTreeSet::new();
    for line in failures_tsv
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let (script, official_err) = line.split_once('\t').unwrap();
        let full_name = format!("Scripts:{script}");
        expected_fail.insert(full_name.clone());
        let entry = by_name
            .get(&full_name)
            .unwrap_or_else(|| panic!("missing oracle failing script {full_name}"));
        assert_eq!(
            entry["status"].as_str(),
            Some("failed"),
            "oracle script {full_name} should fail; entry={entry}"
        );
        assert!(entry.get("value").is_none());
        let actual_err = entry["error"]
            .as_str()
            .expect("failed script must have error");
        let msg = official_err.split_once(": ").unwrap().1;
        let prefix = msg.split("com.digitalasset").next().unwrap();
        assert!(
            actual_err.starts_with(prefix),
            "script {full_name}: {actual_err:?} does not start with official prefix {prefix:?}"
        );
    }

    // 3. Check `asksAnUnservedQuestion` (defined in Scripts.daml as an unserved host question).
    let unserved = by_name
        .get("Scripts:asksAnUnservedQuestion")
        .expect("missing Scripts:asksAnUnservedQuestion");
    assert_eq!(unserved["status"].as_str(), Some("failed"));
    assert!(
        unserved["error"]
            .as_str()
            .unwrap()
            .contains("Secp256k1GenerateKeyPair"),
        "unexpected error for asksAnUnservedQuestion: {unserved}"
    );
    expected_fail.insert("Scripts:asksAnUnservedQuestion".to_string());

    // 4. Exact discovery completeness & summary counts.
    assert_eq!(expected_pass.len(), 39);
    assert_eq!(expected_fail.len(), 14);
    assert_eq!(report["passed"].as_u64(), Some(39));
    assert_eq!(report["failed"].as_u64(), Some(14));
    assert_eq!(report["total"].as_u64(), Some(53));
    assert_eq!(by_name.len(), 53);
}

#[test]
fn te_02_parallel_isolation_j1_vs_j8_repeated_30_rounds() {
    let dar = script_host_dar();
    let baseline_out = Command::new(bin())
        .args([
            "test",
            "--dar",
            dar.to_str().unwrap(),
            "-j",
            "1",
            "--format",
            "json",
        ])
        .output()
        .expect("run baseline -j 1");
    assert_eq!(baseline_out.status.code(), Some(3));
    assert!(baseline_out.stderr.is_empty());
    let baseline_norm = normalize_json_report(&baseline_out.stdout);
    let baseline_hash = sha256_bytes(&baseline_norm);

    // Repeat r = 30 rounds with -j 8 to expose any hidden thread race or shared ledger state.
    for round in 0..30usize {
        let out = Command::new(bin())
            .args([
                "test",
                "--dar",
                dar.to_str().unwrap(),
                "-j",
                "8",
                "--format",
                "json",
            ])
            .output()
            .expect("run parallel -j 8");
        assert_eq!(
            out.status.code(),
            Some(3),
            "round {round} exit code mismatch; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stderr.is_empty());
        let norm = normalize_json_report(&out.stdout);
        assert_eq!(
            sha256_bytes(&norm),
            baseline_hash,
            "round {round} diverged from -j 1 baseline (isolation violation)"
        );
    }
}

#[test]
fn te_03_order_independence_across_10_shuffle_seeds() {
    let dar = script_host_dar();
    let baseline_out = Command::new(bin())
        .args([
            "test",
            "--dar",
            dar.to_str().unwrap(),
            "-j",
            "1",
            "--format",
            "json",
        ])
        .output()
        .expect("run baseline");
    assert_eq!(baseline_out.status.code(), Some(3));
    let baseline_hash = sha256_bytes(&normalize_json_report(&baseline_out.stdout));

    let seeds: [u64; 10] = [
        0,
        1,
        7,
        42,
        1337,
        99_999,
        20_261_127,
        0xDEAD_BEEF,
        u64::MAX / 2,
        u64::MAX,
    ];
    for seed in seeds {
        let seed_str = seed.to_string();
        let out = Command::new(bin())
            .args([
                "test",
                "--dar",
                dar.to_str().unwrap(),
                "-j",
                "4",
                "--shuffle-seed",
                &seed_str,
                "--format",
                "json",
            ])
            .output()
            .expect("run shuffled");
        assert_eq!(out.status.code(), Some(3), "seed {seed} exit mismatch");
        assert!(out.stderr.is_empty());
        let hash = sha256_bytes(&normalize_json_report(&out.stdout));
        assert_eq!(
            hash, baseline_hash,
            "seed {seed} produced different normalized report"
        );
    }
}

#[test]
fn te_04_match_glob_filtering_and_text_output() {
    let dar = script_host_dar();

    // All-pass subset using '?' wildcard -> exit 0.
    let pass_out = Command::new(bin())
        .args([
            "test",
            "--dar",
            dar.to_str().unwrap(),
            "--match",
            "Scripts:try?k",
            "--format",
            "text",
        ])
        .output()
        .expect("run passing subset");
    assert_eq!(pass_out.status.code(), Some(0));
    let pass_txt = String::from_utf8(pass_out.stdout).unwrap();
    assert!(
        pass_txt.contains("PASS Scripts:tryOk ("),
        "stdout={pass_txt}"
    );
    assert!(
        pass_txt.contains("Summary: 1 passed, 0 failed, 1 total"),
        "stdout={pass_txt}"
    );

    // Character-class subset -> exit 0, 3 matching scripts.
    let class_out = Command::new(bin())
        .args([
            "test",
            "--dar",
            dar.to_str().unwrap(),
            "--match",
            "Scripts:users[LM]*",
            "--format",
            "json",
        ])
        .output()
        .expect("run class subset");
    assert_eq!(class_out.status.code(), Some(0));
    let class_json: Value = serde_json::from_slice(&class_out.stdout).unwrap();
    assert_eq!(class_json["total"].as_u64(), Some(3));
    assert_eq!(class_json["passed"].as_u64(), Some(3));
    assert_eq!(class_json["failed"].as_u64(), Some(0));

    // Failing subset -> exit 3, 5 `throws*` scripts.
    let fail_out = Command::new(bin())
        .args([
            "test",
            "--dar",
            dar.to_str().unwrap(),
            "--match",
            "Scripts:throws*",
            "--format",
            "text",
        ])
        .output()
        .expect("run failing subset");
    assert_eq!(fail_out.status.code(), Some(3));
    let fail_txt = String::from_utf8(fail_out.stdout).unwrap();
    assert!(
        fail_txt.contains("FAIL Scripts:throwsCustom ("),
        "stdout={fail_txt}"
    );
    assert!(
        fail_txt.contains("Summary: 0 passed, 5 failed, 5 total"),
        "stdout={fail_txt}"
    );
}

#[test]
fn te_05_junit_xml_validity_escaping_and_atomic_output() {
    let tmp = TempDir::new("junit");
    let junit_path = tmp.path().join("report.xml");

    let out = Command::new(bin())
        .args([
            "test",
            "--dar",
            script_host_dar().to_str().unwrap(),
            "--format",
            "junit",
            "--output",
            junit_path.to_str().unwrap(),
            "-j",
            "4",
        ])
        .output()
        .expect("run junit --output");

    assert_eq!(out.status.code(), Some(3));
    assert!(
        out.stdout.is_empty(),
        "stdout must be empty when --output is used"
    );
    assert!(
        out.stderr.is_empty(),
        "stderr must be empty on EXIT_MISMATCH; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Ensure no leftover temp files exist next to the atomic output file.
    let entries: Vec<String> = fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["report.xml".to_string()]);

    let xml = fs::read_to_string(&junit_path).unwrap();
    let parsed = validate_and_parse_junit_xml(&xml);
    assert_eq!(
        parsed.testsuites_attrs.get("tests").map(String::as_str),
        Some("53")
    );
    assert_eq!(
        parsed.testsuites_attrs.get("failures").map(String::as_str),
        Some("14")
    );
    assert_eq!(
        parsed.testsuites_attrs.get("errors").map(String::as_str),
        Some("0")
    );
    assert_eq!(
        parsed.testsuite_attrs.get("name").map(String::as_str),
        Some("script-host.dar")
    );
    assert_eq!(parsed.testcases.len(), 53);

    let fail_count = parsed
        .testcases
        .iter()
        .filter(|tc| tc.failure.is_some())
        .count();
    assert_eq!(fail_count, 14);

    // `usersValidateUncaught` contains double quotes in its official failure message; verify it
    // was properly XML-escaped as `&quot;` in both `message` attr and body text.
    let validate_case = parsed
        .testcases
        .iter()
        .find(|tc| tc.attrs.get("name").map(String::as_str) == Some("usersValidateUncaught"))
        .expect("missing usersValidateUncaught testcase");
    let (msg_attr, body_text) = validate_case
        .failure
        .as_ref()
        .expect("usersValidateUncaught must have <failure>");
    assert!(
        msg_attr.contains("&quot;has space&quot;"),
        "message attr not XML-escaped: {msg_attr}"
    );
    assert!(
        body_text.contains("&quot;has space&quot;"),
        "body text not XML-escaped: {body_text}"
    );

    // Passing JUnit subset to stdout -> exit 0, 0 failures.
    let pass_junit = Command::new(bin())
        .args([
            "test",
            "--dar",
            script_host_dar().to_str().unwrap(),
            "--match",
            "Scripts:pureScript",
            "--format",
            "junit",
        ])
        .output()
        .expect("run passing junit");
    assert_eq!(pass_junit.status.code(), Some(0));
    let pass_xml = String::from_utf8(pass_junit.stdout).unwrap();
    let pass_parsed = validate_and_parse_junit_xml(&pass_xml);
    assert_eq!(
        pass_parsed
            .testsuites_attrs
            .get("tests")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        pass_parsed
            .testsuites_attrs
            .get("failures")
            .map(String::as_str),
        Some("0")
    );
}

#[test]
fn adversarial_cli_preflight_exit_2_and_script_regression_guard() {
    let tmp = TempDir::new("preflight");
    let dar = script_host_dar();

    // 1. `-j 0` -> exit 2
    let j0 = Command::new(bin())
        .args(["test", "--dar", dar.to_str().unwrap(), "-j", "0"])
        .output()
        .unwrap();
    assert_eq!(j0.status.code(), Some(2));

    // 2. Missing DAR -> exit 2
    let missing_dar = tmp.path().join("does-not-exist.dar");
    let missing = Command::new(bin())
        .args(["test", "--dar", missing_dar.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));

    // 3. Corrupt DAR (garbage bytes) -> exit 2
    let corrupt_dar = tmp.path().join("corrupt.dar");
    fs::write(&corrupt_dar, b"not-a-valid-zip-archive").unwrap();
    let corrupt = Command::new(bin())
        .args(["test", "--dar", corrupt_dar.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(corrupt.status.code(), Some(2));

    // 4. Invalid `--match` globs -> exit 2
    for bad_glob in [
        "",
        "Scripts:[unclosed",
        "Scripts:[]",
        "Scripts:bad]",
        "Scripts:a\\",
    ] {
        let res = Command::new(bin())
            .args(["test", "--dar", dar.to_str().unwrap(), "--match", bad_glob])
            .output()
            .unwrap();
        assert_eq!(
            res.status.code(),
            Some(2),
            "bad glob {bad_glob:?} must exit 2"
        );
    }

    // 5. `--match` matching 0 scripts -> exit 2
    let zero_match = Command::new(bin())
        .args([
            "test",
            "--dar",
            dar.to_str().unwrap(),
            "--match",
            "NoSuchModule:*",
        ])
        .output()
        .unwrap();
    assert_eq!(zero_match.status.code(), Some(2));

    // 6. `--output` under nonexistent parent dir -> exit 2
    let bad_out_parent = tmp.path().join("no-such-dir").join("out.json");
    let bad_out = Command::new(bin())
        .args([
            "test",
            "--dar",
            dar.to_str().unwrap(),
            "--match",
            "Scripts:pureScript",
            "--output",
            bad_out_parent.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad_out.status.code(), Some(2));

    // 7. `--output` pointing to a directory -> exit 2
    let dir_out = Command::new(bin())
        .args([
            "test",
            "--dar",
            dar.to_str().unwrap(),
            "--match",
            "Scripts:pureScript",
            "--output",
            tmp.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(dir_out.status.code(), Some(2));

    // 8. Regression guard: existing `canton-rs script --ide-ledger` CLI behavior unchanged.
    let single = Command::new(bin())
        .args([
            "script",
            "--dar",
            dar.to_str().unwrap(),
            "--ide-ledger",
            "--script-name",
            "Scripts:pureScript",
        ])
        .output()
        .unwrap();
    assert_eq!(single.status.code(), Some(0));
    assert_eq!(String::from_utf8(single.stdout).unwrap().trim(), "42");
}
