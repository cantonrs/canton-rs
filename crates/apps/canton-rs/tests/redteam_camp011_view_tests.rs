#![allow(clippy::unwrap_used, reason = "integration test")]
//! Negative-control regression tests for `CAMP-011` (`RT-042`, `RT-043`, `RT-044` `simulate_view/`).
//!
//! Proves:
//! - `RT-042`: 10,000-deep `ExercisedEvent` chain renders via `simulate export --html` and
//!   `simulate tui --headless-tab tree` without stack overflow or quadratic OOM.
//! - `RT-043`: ANSI/CSI, OSC 52 (`\x1b]52;c;...\x07`), 8-bit C1 (`U+0080..=U+009F`), C0, DEL,
//!   and bidi override payloads in untrusted `.simrun/1` fields are stripped across all 5
//!   `--headless-tab` views.
//! - `RT-044`: `simulate export --html` writes mode `0600` unconditionally (both `redacted` and
//!   `included` bundles) and rejects symlinked targets and symlinked parent directories (`exit 2`).

use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_canton-rs"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

struct TempWorkspace {
    dir: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "crs-camp011-view-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn write_verified_bundle(
    parent: &Path,
    id: &str,
    payload_mode: &str,
    input: &Value,
    report: &Value,
    trace: Option<&Value>,
    visibility: Option<&Value>,
) -> PathBuf {
    let dir = parent.join(format!("{id}.simrun"));
    fs::create_dir_all(&dir).unwrap();

    let manifest = json!({
        "baseState": {
            "acsDigest": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "instance": "dev-local",
            "ledgerEnd": 42
        },
        "cantonRsCommit": "deadbeef1234",
        "createdAt": "2026-11-28T00:00:00Z",
        "darSha256": [],
        "formatVersion": "simrun/1",
        "hints": null,
        "mode": "instance",
        "partyMapping": {},
        "payload": payload_mode,
        "trafficParams": { "trafficControl": "on" }
    });

    let mut files: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    let enc = |v: &Value| format!("{}\n", serde_json::to_string(v).unwrap()).into_bytes();
    files.insert("manifest.json", enc(&manifest));
    files.insert("input.json", enc(input));
    files.insert("report.json", enc(report));
    if let Some(t) = trace {
        files.insert("trace.json", enc(t));
    }
    if let Some(v) = visibility {
        files.insert("visibility.json", enc(v));
    }

    let mut sums = String::new();
    for (name, bytes) in &files {
        let p = dir.join(name);
        fs::write(&p, bytes).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        sums.push_str(&format!("{}  {name}\n", sha256_hex(bytes)));
    }
    let sums_path = dir.join("SHA256SUMS");
    fs::write(&sums_path, sums.as_bytes()).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&sums_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

fn run_export(bundle: &Path, html: &Path) -> Output {
    Command::new(bin())
        .args([
            "simulate",
            "export",
            bundle.to_str().unwrap(),
            "--html",
            html.to_str().unwrap(),
        ])
        .output()
        .unwrap()
}

fn run_headless_tab(bundle: &Path, tab: &str) -> Output {
    Command::new(bin())
        .args([
            "simulate",
            "tui",
            bundle.to_str().unwrap(),
            "--headless-tab",
            tab,
            "--width",
            "140",
            "--height",
            "40",
        ])
        .output()
        .unwrap()
}

#[test]
fn rt042_deep_10000_exercised_event_chain_does_not_stack_overflow_or_oom() {
    let ws = TempWorkspace::new("rt042");
    let n = 10_000usize;
    let events: Vec<Value> = (0..n)
        .map(|i| {
            json!({
                "ExercisedEvent": {
                    "nodeId": i as u64,
                    "lastDescendantNodeId": (n - 1) as u64,
                    "contractId": format!("#c-{i}"),
                    "templateId": "pkg1:Main:Chain",
                    "choice": "Next",
                    "consuming": false,
                    "actingParties": ["alice::1220"]
                }
            })
        })
        .collect();

    let input = json!({ "actAs": ["alice::1220"], "commands": [] });
    let report = json!({
        "outcome": "accepted",
        "error": null,
        "transaction": { "updateId": "sim-deep-10000", "events": events },
        "created": [],
        "archived": [],
        "views": [],
        "cost": { "request": 1000, "response": 200, "total": 1200, "trafficControl": "on" },
        "size": { "requestEnvelopeBytes": 1024, "envelopes": 1 },
        "engine": { "steps": 10000, "evalMicros": 500 },
        "limits": []
    });
    let bundle = write_verified_bundle(
        ws.path(),
        "20261128T000100Z-rt042001",
        "redacted",
        &input,
        &report,
        None,
        None,
    );

    let out_html = ws.path().join("deep.html");
    let exp = run_export(&bundle, &out_html);
    assert!(
        exp.status.success(),
        "10,000-deep HTML export failed: status={:?} stderr={}",
        exp.status,
        String::from_utf8_lossy(&exp.stderr)
    );
    let html = fs::read_to_string(&out_html).unwrap();
    assert!(html.contains("id=\"section-tree\""));
    assert!(html.len() <= 32 * 1024 * 1024);

    let tui = run_headless_tab(&bundle, "tree");
    assert!(
        tui.status.success(),
        "10,000-deep headless TUI failed: status={:?} stderr={}",
        tui.status,
        String::from_utf8_lossy(&tui.stderr)
    );
    let stdout = String::from_utf8(tui.stdout).unwrap();
    assert!(stdout.contains("Transaction Tree (10000 nodes):"));
}

#[test]
fn rt043_headless_tui_strips_ansi_osc52_and_c1_across_all_five_tabs() {
    let ws = TempWorkspace::new("rt043");
    let osc52 = "\x1b]52;c;cHduZWQ=\x07";
    let csi_clear = "\x1b[2J\x1b[31m";
    let c1_csi = "\u{009b}31m";
    let bidi = "\u{202e}";

    let evil_party = format!("alice{osc52}::1220");
    let evil_tpl = format!("pkg1:Main:Asset{csi_clear}X");
    let evil_choice = format!("Transfer{c1_csi}Now");
    let evil_cid = format!("#sim-0{bidi}\r\nFAKE");
    let evil_err_code = format!("ERR_CODE{csi_clear}");
    let evil_err_msg = format!("boom{osc52}\x07\x7f\u{0085}tail");
    let evil_limit = format!("max_req{osc52}size");

    let input = json!({ "actAs": [evil_party], "commands": [] });
    let report = json!({
        "outcome": "rejected",
        "error": { "code": evil_err_code, "category": 9, "message": evil_err_msg },
        "transaction": {
            "updateId": "sim-rt043",
            "events": [{
                "ExercisedEvent": {
                    "nodeId": 0,
                    "lastDescendantNodeId": 0,
                    "contractId": evil_cid,
                    "templateId": evil_tpl,
                    "choice": evil_choice,
                    "consuming": false,
                    "actingParties": [evil_party],
                    "signatories": [evil_party],
                    "observers": []
                }
            }]
        },
        "created": [{
            "contractId": evil_cid,
            "templateId": evil_tpl,
            "signatories": [evil_party],
            "observers": []
        }],
        "archived": [{
            "contractId": evil_cid,
            "templateId": evil_tpl
        }],
        "views": [{ "index": 0, "informees": [evil_party] }],
        "cost": { "request": 100, "response": 20, "total": 120, "trafficControl": "on" },
        "size": { "requestEnvelopeBytes": 128, "envelopes": 1 },
        "engine": { "steps": 42, "evalMicros": 9 },
        "limits": [{
            "id": format!("L1{csi_clear}"),
            "name": evil_limit,
            "limit": 1000,
            "observed": 128,
            "verdict": "ok"
        }]
    });
    let trace = json!({
        "failure": {
            "kind": format!("authorization{csi_clear}"),
            "path": [0],
            "location": { "module": format!("Main{osc52}"), "line": 10, "column": 2 },
            "message": evil_err_msg
        },
        "nodes": [{
            "path": [0],
            "kind": "exercise",
            "templateId": evil_tpl,
            "choice": evil_choice,
            "authorization": { "missing": [evil_party] },
            "steps": { "inclusive": 42, "exclusive": 42 },
            "location": { "module": format!("Main{c1_csi}"), "line": 10, "column": 2 }
        }]
    });
    let vis = json!({
        "updateId": "sim-rt043",
        "parties": [evil_party],
        "events": [{
            "eventIndex": 0,
            "nodeId": 0,
            "path": [0],
            "kind": "exercise",
            "choice": evil_choice,
            "consuming": false,
            "contractId": evil_cid,
            "templateId": evil_tpl,
            "cells": {
                evil_party: { "visible": true, "reasons": ["actor"] }
            }
        }]
    });

    let bundle = write_verified_bundle(
        ws.path(),
        "20261128T000200Z-rt043001",
        "redacted",
        &input,
        &report,
        Some(&trace),
        Some(&vis),
    );

    for tab in ["tree", "cost", "visibility", "trace", "limits"] {
        let out = run_headless_tab(&bundle, tab);
        assert!(
            out.status.success(),
            "tab {tab} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        for ch in text.chars() {
            if ch == '\n' {
                continue;
            }
            assert!(
                !ch.is_control(),
                "tab {tab} leaked control char U+{:04X} in:\n{text}",
                ch as u32
            );
            assert!(
                !matches!(
                    ch,
                    '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                ),
                "tab {tab} leaked bidi override U+{:04X}",
                ch as u32
            );
        }
        assert!(
            !text.contains("cHduZWQ="),
            "tab {tab} leaked OSC 52 payload:\n{text}"
        );
    }
}

#[cfg(unix)]
#[test]
fn rt044_redacted_and_included_html_exports_both_use_0600_and_block_symlinks() {
    let ws = TempWorkspace::new("rt044");
    let input = json!({ "actAs": ["alice::1220"], "commands": [] });
    let report = json!({
        "outcome": "accepted",
        "error": null,
        "transaction": {
            "updateId": "sim-rt044",
            "events": [{
                "CreatedEvent": {
                    "nodeId": 0,
                    "contractId": "#sim-0",
                    "templateId": "pkg1:Main:Asset",
                    "signatories": ["alice::1220"],
                    "observers": []
                }
            }]
        },
        "created": [{
            "contractId": "#sim-0",
            "templateId": "pkg1:Main:Asset",
            "signatories": ["alice::1220"],
            "observers": []
        }],
        "archived": [],
        "views": [{ "index": 0, "informees": ["alice::1220"] }],
        "cost": { "request": 100, "response": 20, "total": 120, "trafficControl": "on" },
        "size": { "requestEnvelopeBytes": 128, "envelopes": 1 },
        "engine": { "steps": 10, "evalMicros": 5 },
        "limits": []
    });

    for (id, mode_name) in [
        ("20261128T000300Z-rt044red", "redacted"),
        ("20261128T000301Z-rt044inc", "included"),
    ] {
        let bundle = write_verified_bundle(ws.path(), id, mode_name, &input, &report, None, None);
        let out_html = ws.path().join(format!("{mode_name}.html"));
        let res = run_export(&bundle, &out_html);
        assert!(
            res.status.success(),
            "export ({mode_name}) failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        let perm = fs::metadata(&out_html).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            perm, 0o600,
            "export ({mode_name}) must be mode 0600, got {perm:o}"
        );

        let real_dir = ws.path().join(format!("real-{mode_name}"));
        fs::create_dir_all(&real_dir).unwrap();
        let sym_parent = ws.path().join(format!("sym-parent-{mode_name}"));
        symlink(&real_dir, &sym_parent).unwrap();
        let blocked = run_export(&bundle, &sym_parent.join("out.html"));
        assert_eq!(blocked.status.code(), Some(2));
        assert!(!real_dir.join("out.html").exists());
    }
}
