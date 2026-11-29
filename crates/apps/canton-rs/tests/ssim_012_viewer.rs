#![allow(clippy::unwrap_used, reason = "integration test")]
//! End-to-end black-box CLI integration tests for `S-SIM-012`:
//! Simulation Viewer (5-Tab TUI & Deterministic Zero-Network Offline HTML Export).
//!
//! Covers `VW-01..VW-10`, `VW-A1..VW-A9`, `r = 30` PTY clean shutdown (`VW-07`),
//! integrity/symlink/preflight guards, and all 5 `S-SIM-012` negative controls.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const PROTECTED_HUB_PORTS: [u16; 5] = [3080, 3901, 6432, 6501, 6502];
const EXPECTED_CSP: &str = r#"<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">"#;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_canton-rs"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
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

fn run_export_raw(bundle: &str, html: &str) -> Output {
    Command::new(bin())
        .args(["simulate", "export", bundle, "--html", html])
        .output()
        .unwrap()
}

fn run_tui_tab(bundle: &Path, tab: &str) -> String {
    let out = Command::new(bin())
        .args([
            "simulate",
            "tui",
            bundle.to_str().unwrap(),
            "--headless-tab",
            tab,
            "--width",
            "140",
            "--height",
            "32",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "headless tab {tab} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn accepted_report(update_id: &str, events: Value, cost: (u64, u64, u64)) -> Value {
    json!({
        "outcome": "accepted",
        "error": null,
        "transaction": { "updateId": update_id, "events": events },
        "created": [],
        "archived": [],
        "views": [],
        "cost": { "request": cost.0, "response": cost.1, "total": cost.2, "trafficControl": "on" },
        "size": { "requestEnvelopeBytes": 256, "envelopes": 1 },
        "engine": { "steps": 50, "evalMicros": 10 },
        "limits": []
    })
}

struct TempWorkspace {
    dir: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("crs-ssim012-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn write_file(&self, rel: &str, content: &str) -> PathBuf {
        let path = self.dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, content).unwrap();
        path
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
        "darSha256": ["1111111111111111111111111111111111111111111111111111111111111111"],
        "formatVersion": "simrun/1",
        "hints": null,
        "mode": "instance",
        "partyMapping": {},
        "payload": payload_mode,
        "trafficParams": { "trafficControl": "on" }
    });

    let mut files: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    let enc = |v: &Value| format!("{}\n", serde_json::to_string_pretty(v).unwrap()).into_bytes();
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

fn extract_svg_edges(html: &str) -> Vec<(String, String, String, String)> {
    let mut out = Vec::new();
    let mut cursor = html;
    while let Some(pos) = cursor.find("<path class=\"vis-edge") {
        let rest = &cursor[pos..];
        let Some(end_path) = rest.find("</path>") else {
            break;
        };
        let chunk = &rest[..end_path];
        let party = extract_attr(chunk, "data-party").unwrap_or_default();
        let path = extract_attr(chunk, "data-path").unwrap_or_default();
        let reason = extract_attr(chunk, "data-reason").unwrap_or_default();
        let title = match (chunk.find("<title>"), chunk.find("</title>")) {
            (Some(s), Some(e)) if s + 7 <= e => chunk[s + 7..e].to_string(),
            _ => String::new(),
        };
        out.push((party, path, reason, title));
        cursor = &rest[end_path + 7..];
    }
    out
}

fn extract_attr(tag: &str, name: &str) -> Option<String> {
    let needle = format!("{name}=\"");
    let start = tag.find(&needle)? + needle.len();
    let rem = &tag[start..];
    Some(rem[..rem.find('"')?].to_string())
}

fn extract_embedded_simrun_json_raw(html: &str) -> Option<&str> {
    let marker = r#"<script id="simrun-data" type="application/json">"#;
    let start = html.find(marker)? + marker.len();
    let rem = &html[start..];
    Some(&rem[..rem.find("</script>")?])
}

fn check_vw_a2_zero_network(html: &str) -> Result<(), String> {
    if !html.contains(EXPECTED_CSP) {
        return Err("missing exact CSP meta tag".to_string());
    }
    for forbidden in [
        "src=\"http://",
        "src=\"https://",
        "src=\"//",
        "src='http://",
        "src='https://",
        "src='//",
        "href=\"http://",
        "href=\"https://",
        "href=\"//",
        "href='http://",
        "href='https://",
        "href='//",
        "xmlns=\"http://",
        "fetch(",
        "XMLHttpRequest",
        "WebSocket",
        "import(",
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
    ] {
        if html.contains(forbidden) {
            return Err(format!("forbidden token '{forbidden}' found in HTML"));
        }
    }
    Ok(())
}

fn check_vw_a3_injection_safe(html: &str) -> Result<Value, String> {
    let script_open_count = html.matches("<script").count();
    if script_open_count != 2 {
        return Err(format!(
            "expected exactly 2 <script> elements (simrun-data + inline viewer), got {script_open_count}"
        ));
    }
    let raw_json = extract_embedded_simrun_json_raw(html)
        .ok_or_else(|| "missing <script id=\"simrun-data\">".to_string())?;
    if raw_json.contains("</") || raw_json.contains("<!--") || raw_json.contains("-->") {
        return Err("unescaped breakout sequence inside simrun-data JSON".to_string());
    }
    serde_json::from_str::<Value>(raw_json)
        .map_err(|e| format!("simrun-data JSON failed to parse: {e}"))
}

fn check_vw_a7_edge_parity(html: &str, vis_json: &Value) -> Result<(), String> {
    let edges = extract_svg_edges(html);
    let mut expected: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let parties = vis_json["parties"].as_array().unwrap();
    for ev in vis_json["events"].as_array().unwrap() {
        let parts: Vec<String> = ev["path"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_u64().unwrap().to_string())
            .collect();
        let path_str = format!("[{}]", parts.join(","));
        let cells = ev["cells"].as_object().unwrap();
        for p in parties {
            let p_str = p.as_str().unwrap();
            if let Some(cell) = cells
                .get(p_str)
                .filter(|c| c["visible"].as_bool() == Some(true))
            {
                let reasons: BTreeSet<String> = cell["reasons"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect();
                expected.insert((p_str.to_string(), path_str.clone()), reasons);
            }
        }
    }
    if edges.len() != expected.len() {
        return Err(format!(
            "edge count mismatch: html={}, vis_on={}",
            edges.len(),
            expected.len()
        ));
    }
    let mut seen = BTreeSet::new();
    for (party, path, reason, _) in &edges {
        let key = (party.clone(), path.clone());
        let allowed = expected
            .get(&key)
            .ok_or_else(|| format!("unexpected edge ({party}, {path}) not in vis_on"))?;
        if !allowed.contains(reason) {
            return Err(format!(
                "edge ({party}, {path}) reason '{reason}' not in {allowed:?}"
            ));
        }
        if !seen.insert(key) {
            return Err(format!("duplicate edge ({party}, {path})"));
        }
    }
    Ok(())
}

fn sample_sm02_bundle(ws: &TempWorkspace, id: &str) -> (PathBuf, Value) {
    let input = json!({
        "actAs": ["alice::1220"],
        "readAs": ["bob::1220"],
        "commands": [{ "CreateCommand": { "templateId": "pkg1:Main:Asset", "createArguments": { "redacted": "a".repeat(64) } } }]
    });
    // Deliberately make `cost.total` (3599) distinct from `request + response` (3080 + 420 = 3500)
    // to prove zero recomputation (`VW-A1`, NC-2).
    let report = json!({
        "outcome": "accepted",
        "error": null,
        "transaction": {
            "updateId": "sim-tx-sm02",
            "events": [{
                "CreatedEvent": {
                    "nodeId": 0, "contractId": "#sim-0", "templateId": "pkg1:Main:Asset",
                    "signatories": ["alice::1220"], "observers": ["bob::1220"],
                    "witnessParties": ["alice::1220", "bob::1220"]
                }
            }]
        },
        "created": [{ "contractId": "#sim-0", "templateId": "pkg1:Main:Asset", "signatories": ["alice::1220"], "observers": ["bob::1220"] }],
        "archived": [],
        "views": [{ "index": 0, "informees": ["alice::1220", "bob::1220"] }],
        "cost": { "request": 3080, "response": 420, "total": 3599, "trafficControl": "on" },
        "size": { "requestEnvelopeBytes": 1024, "envelopes": 3 },
        "engine": { "steps": 1234, "evalMicros": 567 },
        "limits": [
            { "id": "L1", "name": "max_request_size", "limit": 10485760, "observed": 1024, "verdict": "ok" },
            { "id": "L2", "name": "traffic_balance", "limit": 5000, "observed": 3599, "verdict": "ok" }
        ]
    });
    let trace = json!({
        "failure": null,
        "nodes": [{
            "path": [0], "kind": "create", "ledgerEvent": true, "templateId": "pkg1:Main:Asset",
            "choice": null, "authorization": "ok",
            "steps": { "inclusive": 1234, "exclusive": 1234 },
            "location": { "module": "Main", "line": 12, "column": 4 }
        }]
    });
    let vis = json!({
        "updateId": "sim-tx-sm02",
        "parties": ["alice::1220", "bob::1220", "carol::1220"],
        "events": [{
            "eventIndex": 0, "nodeId": 0, "path": [0], "kind": "create",
            "contractId": "#sim-0", "templateId": "pkg1:Main:Asset",
            "cells": {
                "alice::1220": { "visible": true, "reasons": ["signatory"] },
                "bob::1220": { "visible": true, "reasons": ["observer"] },
                "carol::1220": { "visible": false, "reasons": [] }
            }
        }]
    });
    let dir = write_verified_bundle(
        ws.path(),
        id,
        "redacted",
        &input,
        &report,
        Some(&trace),
        Some(&vis),
    );
    (dir, vis)
}

#[test]
fn vw01_vw02_vw03_vw06_tui_and_html_value_fidelity_zero_network_and_determinism() {
    let ws = TempWorkspace::new("vw01-02-03-06");
    let (bundle, vis) = sample_sm02_bundle(&ws, "20261128T000001Z-11111111");

    // VW-01: All 5 tabs rendered headlessly via TestBackend (0 TTY, 0 HTTP).
    let t_tree = run_tui_tab(&bundle, "tree");
    for needle in ["pkg1:Main:Asset", "#sim-0", "alice::1220", "bob::1220"] {
        assert!(t_tree.contains(needle), "missing {needle} in:\n{t_tree}");
    }
    let t_cost = run_tui_tab(&bundle, "cost");
    for needle in ["3080", "420", "3599", "1024", "1234", "567"] {
        assert!(t_cost.contains(needle), "missing {needle} in:\n{t_cost}");
    }
    let t_vis = run_tui_tab(&bundle, "visibility");
    assert!(
        t_vis.contains("YES (signatory)")
            && t_vis.contains("YES (observer)")
            && t_vis.contains("carol::1220")
    );
    let t_trace = run_tui_tab(&bundle, "trace");
    assert!(
        t_trace.contains("steps=(inc=1234, exc=1234)")
            && t_trace.contains("auth=ok")
            && t_trace.contains("Main:12:4")
    );
    let t_limits = run_tui_tab(&bundle, "limits");
    assert!(
        t_limits.contains("L1")
            && t_limits.contains("10485760")
            && t_limits.contains("L2")
            && t_limits.contains("5000")
    );

    // VW-02 + VW-03 + VW-06: Export twice -> byte-identical SHA-256, zero network, exact values.
    let html_a = ws.path().join("export-a.html");
    let html_b = ws.path().join("export-b.html");
    let out_a = run_export(&bundle, &html_a);
    assert!(
        out_a.status.success(),
        "{}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    assert!(!String::from_utf8_lossy(&out_a.stderr).contains("unredacted contract payloads"));

    thread::sleep(Duration::from_millis(25));
    assert!(run_export(&bundle, &html_b).status.success());

    let bytes_a = fs::read(&html_a).unwrap();
    let bytes_b = fs::read(&html_b).unwrap();
    assert_eq!(sha256_hex(&bytes_a), sha256_hex(&bytes_b));
    assert_eq!(bytes_a, bytes_b);

    let html_str = String::from_utf8(bytes_a).unwrap();
    check_vw_a2_zero_network(&html_str).unwrap();
    let embedded = check_vw_a3_injection_safe(&html_str).unwrap();
    assert_eq!(embedded["report"]["cost"]["total"], json!(3599));

    let positions: Vec<usize> = [
        "id=\"section-overview\"",
        "id=\"section-tree\"",
        "id=\"section-cost\"",
        "id=\"section-visibility\"",
        "id=\"section-trace\"",
        "id=\"section-limits\"",
    ]
    .iter()
    .map(|id| html_str.find(id).unwrap())
    .collect();
    assert!(positions.windows(2).all(|w| w[0] < w[1]));

    for needle in [
        "deadbeef1234",
        "3080",
        "420",
        "3599",
        "10485760",
        "const P_MAX = 8;",
        "const N_MAX = 24;",
    ] {
        assert!(html_str.contains(needle), "missing {needle}");
    }
    check_vw_a7_edge_parity(&html_str, &vis).unwrap();
}

#[test]
fn vw04_xss_injection_safety_and_0600_perms_on_included_payload() {
    let ws = TempWorkspace::new("vw04-xss");
    let attack = "</script><script>alert(1)</script><!-- breakout -->";
    let tpl = format!("pkg1:Main:{attack}");
    let input = json!({
        "actAs": ["alice::1220"],
        "commands": [{ "CreateCommand": { "templateId": tpl, "createArguments": { "note": attack } } }]
    });
    let report = accepted_report(
        "sim-tx-xss",
        json!([{
            "CreatedEvent": {
                "nodeId": 0, "contractId": "#sim-0", "templateId": tpl,
                "signatories": ["alice::1220"], "observers": [],
                "createArgument": { "note": attack }
            }
        }]),
        (100, 20, 120),
    );
    let bundle = write_verified_bundle(
        ws.path(),
        "20261128T000002Z-22222222",
        "included",
        &input,
        &report,
        None,
        None,
    );
    let out_html = ws.path().join("xss.html");

    let out = run_export(&bundle, &out_html);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("WARNING:") && stderr.contains("0600"),
        "{stderr}"
    );
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&out_html).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let html = fs::read_to_string(&out_html).unwrap();
    check_vw_a2_zero_network(&html).unwrap();
    let parsed = check_vw_a3_injection_safe(&html).unwrap();
    assert_eq!(
        parsed["input"]["commands"][0]["CreateCommand"]["createArguments"]["note"],
        json!(attack)
    );
    assert!(html.contains("&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("<script>alert(1)</script>"));
}

#[test]
fn vw05_redacted_simrun_leaks_zero_secret_in_html_and_all_five_tui_tabs() {
    let ws = TempWorkspace::new("vw05-redact");
    let secret = "SIMVIEW-SECRET-REDACT-739182645";
    let mock = MockSimServer::spawn(mock_accepted_report_with_secret(secret));
    let cmd_file = ws.write_file(
        "cmd.json",
        &serde_json::to_string(&json!({
            "actAs": ["alice::1220"],
            "commands": [{ "CreateCommand": { "templateId": "pkg1:Main:Asset", "createArguments": { "memo": secret, "amount": "100" } } }]
        }))
        .unwrap(),
    );
    let rec_dir = ws.path().join("simruns");
    let rec = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &mock.base_url(),
            "--commands",
            cmd_file.to_str().unwrap(),
            "--trace",
            "--visibility",
            "--record",
            rec_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        rec.status.success(),
        "{}",
        String::from_utf8_lossy(&rec.stderr)
    );

    let bundle = find_single_simrun(&rec_dir);
    let out_html = ws.path().join("redacted.html");
    assert!(run_export(&bundle, &out_html).status.success());
    assert!(!fs::read_to_string(&out_html).unwrap().contains(secret));

    for tab in ["tree", "cost", "visibility", "trace", "limits"] {
        assert!(
            !run_tui_tab(&bundle, tab).contains(secret),
            "tab {tab} leaked secret"
        );
    }
}

#[test]
fn vw08_overview_svg_edges_match_e01_e02_e03_with_s_sim_007_reason_priority() {
    let ws = TempWorkspace::new("vw08-edges");

    // E-01: Carol invisible -> 0 edges for Carol.
    let (e01_dir, e01_vis) = sample_sm02_bundle(&ws, "20261128T000011Z-e0100001");
    let e01_path = ws.path().join("e01.html");
    assert!(run_export(&e01_dir, &e01_path).status.success());
    let e01_html = fs::read_to_string(&e01_path).unwrap();
    check_vw_a7_edge_parity(&e01_html, &e01_vis).unwrap();
    let e01_edges = extract_svg_edges(&e01_html);
    assert_eq!(e01_edges.len(), 2);
    assert!(e01_edges.iter().all(|(p, _, _, _)| p != "carol::1220"));

    // E-02: Multi-reason ["actor", "signatory"] picks S-SIM-007 priority "signatory" + full <title>.
    let e02_input = json!({ "actAs": ["alice::1220"], "commands": [] });
    let e02_report = accepted_report(
        "sim-tx-e02",
        json!([
            { "ExercisedEvent": { "nodeId": 0, "lastDescendantNodeId": 1, "contractId": "00parent", "templateId": "pkg1:Main:Parent", "choice": "Delegate", "consuming": true, "actingParties": ["alice::1220"], "signatories": ["alice::1220"], "observers": ["bob::1220"], "choiceObservers": ["charlie::1220"] } },
            { "CreatedEvent": { "nodeId": 1, "contractId": "#sim-child", "templateId": "pkg1:Main:Child", "signatories": ["alice::1220"], "observers": ["dave::1220"] } }
        ]),
        (500, 100, 600),
    );
    let e02_vis = json!({
        "updateId": "sim-tx-e02",
        "parties": ["alice::1220", "bob::1220", "charlie::1220", "dave::1220"],
        "events": [
            {
                "eventIndex": 0, "nodeId": 0, "path": [0], "kind": "exercise", "choice": "Delegate", "consuming": true, "contractId": "00parent", "templateId": "pkg1:Main:Parent",
                "cells": {
                    "alice::1220": { "visible": true, "reasons": ["actor", "signatory"] },
                    "bob::1220": { "visible": true, "reasons": ["observer"] },
                    "charlie::1220": { "visible": true, "reasons": ["choice-observer"] },
                    "dave::1220": { "visible": false, "reasons": [] }
                }
            },
            {
                "eventIndex": 1, "nodeId": 1, "path": [0, 0], "kind": "create", "contractId": "#sim-child", "templateId": "pkg1:Main:Child",
                "cells": {
                    "alice::1220": { "visible": true, "reasons": ["signatory", "witness-by-ancestor"] },
                    "bob::1220": { "visible": true, "reasons": ["witness-by-ancestor"] },
                    "charlie::1220": { "visible": true, "reasons": ["witness-by-ancestor"] },
                    "dave::1220": { "visible": true, "reasons": ["observer"] }
                }
            }
        ]
    });
    let e02_trace = json!({
        "failure": { "kind": "authorization", "path": [0, 0], "location": { "module": "Main", "line": 42, "column": 5 }, "message": "Missing authorization from dave::1220" },
        "nodes": [
            { "path": [0], "kind": "exercise", "templateId": "pkg1:Main:Parent", "choice": "Delegate", "authorization": "ok", "steps": { "inclusive": 50, "exclusive": 20 } },
            { "path": [0, 0], "kind": "create", "templateId": "pkg1:Main:Child", "authorization": { "missing": ["dave::1220"] }, "steps": { "inclusive": 30, "exclusive": 30 } }
        ]
    });
    let e02_dir = write_verified_bundle(
        ws.path(),
        "20261128T000012Z-e0200002",
        "redacted",
        &e02_input,
        &e02_report,
        Some(&e02_trace),
        Some(&e02_vis),
    );
    let e02_path = ws.path().join("e02.html");
    assert!(run_export(&e02_dir, &e02_path).status.success());
    let e02_html = fs::read_to_string(&e02_path).unwrap();
    check_vw_a7_edge_parity(&e02_html, &e02_vis).unwrap();
    let e02_edges = extract_svg_edges(&e02_html);
    let alice_root = e02_edges
        .iter()
        .find(|(p, path, _, _)| p == "alice::1220" && path == "[0]")
        .unwrap();
    assert_eq!(alice_root.2, "signatory");
    assert!(alice_root.3.contains("actor") && alice_root.3.contains("signatory"));
    assert!(e02_html.contains("missing auth"));
    assert!(e02_html.contains(">failure<"));

    // E-03: Fetch divulgence -> data-reason="divulged".
    let e03_input = json!({ "actAs": ["alice::1220"], "commands": [] });
    let e03_report = accepted_report(
        "sim-tx-e03",
        json!([
            { "ExercisedEvent": { "nodeId": 0, "lastDescendantNodeId": 1, "contractId": "00fetcher", "templateId": "pkg1:Main:Fetcher", "choice": "DoFetch", "consuming": false, "actingParties": ["alice::1220"] } },
            { "FetchEvent": { "nodeId": 1, "contractId": "00secret", "templateId": "pkg1:Main:Secret", "signatories": ["bob::1220"], "divulgedTo": ["charlie::1220"] } }
        ]),
        (400, 80, 480),
    );
    let e03_vis = json!({
        "updateId": "sim-tx-e03",
        "parties": ["alice::1220", "bob::1220", "charlie::1220"],
        "events": [
            {
                "eventIndex": 0, "nodeId": 0, "path": [0], "kind": "exercise", "choice": "DoFetch", "consuming": false, "contractId": "00fetcher", "templateId": "pkg1:Main:Fetcher",
                "cells": {
                    "alice::1220": { "visible": true, "reasons": ["actor"] },
                    "bob::1220": { "visible": false, "reasons": [] },
                    "charlie::1220": { "visible": false, "reasons": [] }
                }
            },
            {
                "eventIndex": 1, "nodeId": 1, "path": [0, 0], "kind": "fetch", "contractId": "00secret", "templateId": "pkg1:Main:Secret",
                "cells": {
                    "alice::1220": { "visible": true, "reasons": ["witness-by-ancestor"] },
                    "bob::1220": { "visible": true, "reasons": ["signatory"] },
                    "charlie::1220": { "visible": true, "reasons": ["divulged"] }
                }
            }
        ]
    });
    let e03_dir = write_verified_bundle(
        ws.path(),
        "20261128T000013Z-e0300003",
        "redacted",
        &e03_input,
        &e03_report,
        None,
        Some(&e03_vis),
    );
    let e03_path = ws.path().join("e03.html");
    assert!(run_export(&e03_dir, &e03_path).status.success());
    let e03_html = fs::read_to_string(&e03_path).unwrap();
    check_vw_a7_edge_parity(&e03_html, &e03_vis).unwrap();
    let e03_edges = extract_svg_edges(&e03_html);
    let charlie_fetch = e03_edges
        .iter()
        .find(|(p, path, _, _)| p == "charlie::1220" && path == "[0,0]")
        .unwrap();
    assert_eq!(charlie_fetch.2, "divulged");
}

fn build_scale_bundle(
    ws: &TempWorkspace,
    id: &str,
    party_count: usize,
    node_count: usize,
) -> (PathBuf, Value) {
    let parties: Vec<String> = (0..party_count).map(|i| format!("p{i:02}::1220")).collect();
    let mut tx_events = Vec::new();
    let mut vis_events = Vec::new();
    for n in 0..node_count {
        tx_events.push(json!({
            "CreatedEvent": { "nodeId": n as u64, "contractId": format!("#sim-{n}"), "templateId": "pkg1:Main:Item", "signatories": [parties[0]], "observers": parties[1..].to_vec() }
        }));
        let mut cells = serde_json::Map::new();
        for (pi, p) in parties.iter().enumerate() {
            let reason = if pi == 0 { "signatory" } else { "observer" };
            cells.insert(p.clone(), json!({ "visible": true, "reasons": [reason] }));
        }
        vis_events.push(json!({
            "eventIndex": n, "nodeId": n as u64, "path": [n], "kind": "create",
            "contractId": format!("#sim-{n}"), "templateId": "pkg1:Main:Item", "cells": cells
        }));
    }
    let input = json!({ "actAs": [parties[0]], "commands": [] });
    let report = accepted_report(
        &format!("sim-{id}"),
        Value::Array(tx_events),
        (100, 10, 110),
    );
    let vis = json!({ "updateId": format!("sim-{id}"), "parties": parties, "events": vis_events });
    let dir = write_verified_bundle(ws.path(), id, "redacted", &input, &report, None, Some(&vis));
    (dir, vis)
}

#[test]
fn vw09_scale_boundaries_pmax_8_vs_9_and_nmax_24_vs_25() {
    let ws = TempWorkspace::new("vw09-scale");

    // (8, 2) -> full graph; (9, 2) -> 0 edges + scale notice; (2, 24) -> full graph; (2, 25) -> 0 edges.
    for (id, p, n, expect_edges) in [
        ("20261128T000020Z-p0800001", 8, 2, Some(16usize)),
        ("20261128T000021Z-p0900001", 9, 2, None),
        ("20261128T000022Z-n2400001", 2, 24, Some(48usize)),
        ("20261128T000023Z-n2500001", 2, 25, None),
    ] {
        let (bundle, vis) = build_scale_bundle(&ws, id, p, n);
        let html_path = ws.path().join(format!("s-{p}x{n}.html"));
        assert!(run_export(&bundle, &html_path).status.success());
        let html = fs::read_to_string(&html_path).unwrap();
        match expect_edges {
            Some(cnt) => {
                check_vw_a7_edge_parity(&html, &vis).unwrap();
                assert_eq!(extract_svg_edges(&html).len(), cnt);
                assert!(!html.contains("scale limit exceeded"));
            }
            None => {
                assert_eq!(extract_svg_edges(&html).len(), 0);
                assert!(html.contains("scale limit exceeded"));
                assert!(html.contains("href=\"#section-visibility\""));
            }
        }
    }
}

#[test]
fn vw10_missing_visibility_and_trace_degrade_gracefully_with_zero_edges() {
    let ws = TempWorkspace::new("vw10-missing");
    let input = json!({ "actAs": ["alice::1220"], "readAs": ["bob::1220"], "commands": [] });
    let report = accepted_report(
        "sim-tx-no-vis",
        json!([{ "CreatedEvent": { "nodeId": 0, "contractId": "#sim-0", "templateId": "pkg1:Main:Asset", "signatories": ["alice::1220"], "observers": ["bob::1220"] } }]),
        (100, 20, 120),
    );
    let bundle = write_verified_bundle(
        ws.path(),
        "20261128T000030Z-novis001",
        "redacted",
        &input,
        &report,
        None,
        None,
    );
    let html_path = ws.path().join("novis.html");

    let exp = run_export(&bundle, &html_path);
    assert!(
        exp.status.success(),
        "{}",
        String::from_utf8_lossy(&exp.stderr)
    );
    let html = fs::read_to_string(&html_path).unwrap();
    assert_eq!(extract_svg_edges(&html).len(), 0);
    assert!(html.contains("not recorded"));
    assert!(html.contains("data-party=\"alice::1220\""));
    assert!(html.contains("data-party=\"bob::1220\""));
    assert!(html.contains("data-path=\"[0]\""));

    for tab in ["visibility", "trace"] {
        assert!(run_tui_tab(&bundle, tab).contains("not recorded"));
    }
}

#[test]
fn integrity_tamper_symlink_and_preflight_guards_enforced() {
    let ws = TempWorkspace::new("guards");
    let (bundle, _) = sample_sm02_bundle(&ws, "20261128T000040Z-guard001");

    // 1. 1-byte tamper -> both `tui` and `export` exit 3 (`EXIT_MISMATCH`), 0 output file.
    let tampered = ws.path().join("tampered.simrun");
    fs::create_dir_all(&tampered).unwrap();
    for e in fs::read_dir(&bundle).unwrap() {
        let e = e.unwrap();
        fs::copy(e.path(), tampered.join(e.file_name())).unwrap();
    }
    let mut rep_bytes = fs::read(tampered.join("report.json")).unwrap();
    rep_bytes.push(b' ');
    fs::write(tampered.join("report.json"), rep_bytes).unwrap();

    let out_no = ws.path().join("should-not-exist.html");
    assert_eq!(run_export(&tampered, &out_no).status.code(), Some(3));
    assert!(!out_no.exists());
    let tui_tamper = Command::new(bin())
        .args(["simulate", "tui", tampered.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(tui_tamper.status.code(), Some(3));

    // 2. Non-TTY interactive `simulate tui <bundle>` -> exit 2.
    let tui_notty = Command::new(bin())
        .args(["simulate", "tui", bundle.to_str().unwrap()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(tui_notty.status.code(), Some(2));

    // 3. Directory target (with trailing `/`) -> exit 2.
    let dir_target = ws.path().join("out-dir");
    fs::create_dir_all(&dir_target).unwrap();
    assert_eq!(
        run_export_raw(
            bundle.to_str().unwrap(),
            &format!("{}/", dir_target.display())
        )
        .status
        .code(),
        Some(2)
    );

    // 4. Symlinked `<run>/` -> exit 3; symlinked `--html` & symlinked parent -> exit 2.
    #[cfg(unix)]
    {
        let sym_run = ws.path().join("sym.simrun");
        symlink(&bundle, &sym_run).unwrap();
        assert_eq!(
            run_export_raw(&format!("{}/", sym_run.display()), out_no.to_str().unwrap())
                .status
                .code(),
            Some(3)
        );
        assert!(!out_no.exists());

        let dangling = ws.path().join("dangling.html");
        symlink(ws.path().join("nonexistent.html"), &dangling).unwrap();
        assert_eq!(run_export(&bundle, &dangling).status.code(), Some(2));

        let real_dir = ws.path().join("real-parent");
        let existing_sub = real_dir.join("existing-sub");
        fs::create_dir_all(&existing_sub).unwrap();
        let sym_parent = ws.path().join("sym-parent");
        symlink(&real_dir, &sym_parent).unwrap();
        assert_eq!(
            run_export(&bundle, &sym_parent.join("out.html"))
                .status
                .code(),
            Some(2)
        );
        assert!(!real_dir.join("out.html").exists());

        // B1 regression 1: symlinked ancestor above an EXISTING subdir must be rejected (`exit 2`).
        assert_eq!(
            run_export(&bundle, &sym_parent.join("existing-sub").join("out.html"))
                .status
                .code(),
            Some(2)
        );
        assert!(!existing_sub.join("out.html").exists());

        // B1 regression 2: symlinked ancestor above a NON-EXISTENT subdir must be rejected (`exit 2`).
        assert_eq!(
            run_export(&bundle, &sym_parent.join("new-sub").join("out.html"))
                .status
                .code(),
            Some(2)
        );
        assert!(!real_dir.join("new-sub").exists());

        // B1 regression 3: non-existent subdir directly under `/tmp` (OS root alias on macOS) MUST succeed!
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let tmp_new_root = PathBuf::from(format!(
            "/tmp/crs-ssim012-b1-{}-{nanos}",
            std::process::id()
        ));
        let tmp_nested_html = tmp_new_root.join("nested").join("out.html");
        let tmp_res = run_export(&bundle, &tmp_nested_html);
        let tmp_ok = tmp_res.status.success();
        let tmp_exists = tmp_nested_html.is_file();
        let _ = fs::remove_dir_all(&tmp_new_root);
        assert!(
            tmp_ok && tmp_exists,
            "export to /tmp/<new-subdir>/nested/out.html must succeed: {}",
            String::from_utf8_lossy(&tmp_res.stderr)
        );
    }
}

#[test]
fn all_five_negative_controls_are_caught_by_axioms() {
    let ws = TempWorkspace::new("neg-controls");
    let (bundle, vis) = sample_sm02_bundle(&ws, "20261128T000050Z-neg00001");
    let html_path = ws.path().join("clean.html");
    assert!(run_export(&bundle, &html_path).status.success());
    let clean_html = fs::read_to_string(&html_path).unwrap();

    // NC-1: Unescaped `</` inside simrun-data JSON -> VW-A3 fails.
    let nc1 = clean_html.replacen(
        r#"<script id="simrun-data" type="application/json">"#,
        r#"<script id="simrun-data" type="application/json">{"x":"</script><script>alert(1)</script>"}<!--"#,
        1,
    );
    assert!(check_vw_a3_injection_safe(&nc1).is_err());

    // NC-2: Recomputing cost.total (dropping response) diverges from report.cost.total (3599).
    let cost_buf = run_tui_tab(&bundle, "cost");
    assert!(cost_buf.contains("cost.total           : 3599"));
    assert!(!cost_buf
        .replace("3599", "3080")
        .contains("cost.total           : 3599"));

    // NC-3: External CDN script tag -> VW-A2 fails.
    let nc3 = clean_html.replacen(
        "</head>",
        "<script src=\"https://cdn.example.invalid/app.js\"></script></head>",
        1,
    );
    assert!(check_vw_a2_zero_network(&nc3).is_err());

    // NC-4: Full Cartesian product adding Carol edge -> VW-A7 fails.
    let nc4 = clean_html.replacen(
        "</svg>",
        "<path class=\"vis-edge reason-observer\" d=\"M 0 112 C 90 112, 130 24, 220 24\" data-party=\"carol::1220\" data-path=\"[0]\" data-reason=\"observer\"><title>carol</title></path></svg>",
        1,
    );
    assert!(check_vw_a7_edge_parity(&nc4, &vis).is_err());

    // NC-5: Bypassing scale limit on 9 parties -> detected by non-empty edge set.
    let (b9, _) = build_scale_bundle(&ws, "20261128T000051Z-nc500001", 9, 2);
    let h9_path = ws.path().join("nc5.html");
    assert!(run_export(&b9, &h9_path).status.success());
    let h9 = fs::read_to_string(&h9_path).unwrap();
    assert_eq!(extract_svg_edges(&h9).len(), 0);
    let nc5 = format!("{h9}<svg><path class=\"vis-edge reason-signatory\" data-party=\"p00::1220\" data-path=\"[0]\" data-reason=\"signatory\"><title>sig</title></path></svg>");
    assert!(!extract_svg_edges(&nc5).is_empty());
}

#[cfg(unix)]
#[test]
fn vw07_live_tui_clean_shutdown_r30_and_on_demand_write() {
    let ws = TempWorkspace::new("vw07-live");
    let secret = "LIVE-WRITE-SECRET-555111999";
    let mock = MockSimServer::spawn(mock_accepted_report_with_secret(secret));
    let cmd_file = ws.write_file(
        "live-cmd.json",
        &serde_json::to_string(&json!({
            "actAs": ["alice::1220"],
            "commands": [{ "CreateCommand": { "templateId": "pkg1:Main:Asset", "createArguments": { "secret": secret } } }]
        }))
        .unwrap(),
    );
    let record_dir = ws.path().join("live-simruns");

    // Part A: `--live` touches 0 files until `[w]` is pressed, then writes a redacted `.simrun/1`.
    assert!(!record_dir.exists());
    {
        let (master_fd, slave_fd) = open_pty_pair();
        let (slave_in, slave_out, slave_err) = pty_slave_stdio(slave_fd);
        let mut child = Command::new(bin())
            .args([
                "simulate",
                "tui",
                "--live",
                "--url",
                &mock.base_url(),
                "--commands",
                cmd_file.to_str().unwrap(),
                "--record-dir",
                record_dir.to_str().unwrap(),
            ])
            .stdin(slave_in)
            .stdout(slave_out)
            .stderr(slave_err)
            .spawn()
            .unwrap();

        assert!(!wait_for_pty_output(master_fd, Duration::from_secs(3)).is_empty());
        assert!(!record_dir.exists(), "--live must NOT write before [w]");

        write_pty_bytes(master_fd, b"w");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let _ = drain_pty_nonblocking(master_fd);
            if record_dir.exists() && fs::read_dir(&record_dir).unwrap().next().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        write_pty_bytes(master_fd, b"q");
        let (status, _) =
            wait_child_bounded_draining(master_fd, &mut child, Duration::from_secs(2));
        assert!(status.success(), "live [w]+[q] exited with {status:?}");
        close_fd(master_fd);

        let saved = find_single_simrun(&record_dir);
        let show = Command::new(bin())
            .args(["simulate", "show", saved.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(show.status.success());
        for entry in fs::read_dir(&saved).unwrap() {
            let text = fs::read_to_string(entry.unwrap().path()).unwrap();
            assert!(!text.contains(secret));
        }
    }

    // Part B: `VW-07` (`r = 30`) — `< 1s` clean exit, 0 active connections, restored termios + alt screen.
    for iter in 0..30usize {
        let (master_fd, slave_fd) = open_pty_pair();
        let (slave_in, slave_out, slave_err) = pty_slave_stdio(slave_fd);
        let mut child = Command::new(bin())
            .args([
                "simulate",
                "tui",
                "--live",
                "--url",
                &mock.base_url(),
                "--commands",
                cmd_file.to_str().unwrap(),
            ])
            .stdin(slave_in)
            .stdout(slave_out)
            .stderr(slave_err)
            .spawn()
            .unwrap();

        let mut pty_out = wait_for_pty_output(master_fd, Duration::from_secs(3));
        assert!(!pty_out.is_empty(), "iter {iter}: no initial frame");

        let t0 = Instant::now();
        match iter % 4 {
            0 => write_pty_bytes(master_fd, &[0x03]),
            1 => send_signal(child.id(), libc::SIGINT),
            2 => send_signal(child.id(), libc::SIGTERM),
            _ => write_pty_bytes(master_fd, b"q"),
        }
        let (status, tail) =
            wait_child_bounded_draining(master_fd, &mut child, Duration::from_secs(1));
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "iter {iter}: shutdown >= 1s"
        );
        assert!(status.success(), "iter {iter}: exited {status:?}");

        pty_out.extend_from_slice(&tail);
        pty_out.extend_from_slice(&drain_pty_nonblocking(master_fd));
        assert!(
            String::from_utf8_lossy(&pty_out).contains("\x1b[?1049l"),
            "iter {iter}: no alt-screen restore"
        );

        if let Some(term) = get_termios(master_fd) {
            assert_ne!(
                term.c_lflag & libc::ICANON,
                0,
                "iter {iter}: ICANON not restored"
            );
            assert_ne!(
                term.c_lflag & libc::ECHO,
                0,
                "iter {iter}: ECHO not restored"
            );
        }
        assert_eq!(
            mock.active_connections(),
            0,
            "iter {iter}: dangling server connections"
        );
        close_fd(master_fd);
    }
}

#[cfg(unix)]
fn pty_slave_stdio(slave_fd: libc::c_int) -> (Stdio, Stdio, Stdio) {
    use std::os::fd::FromRawFd;
    // SAFETY: `slave_fd` is a freshly opened valid PTY slave descriptor.
    let dup_in = unsafe { libc::dup(slave_fd) };
    assert!(dup_in >= 0);
    // SAFETY: `dup_in` is a uniquely owned valid file descriptor returned by `libc::dup`.
    let slave_in = unsafe { Stdio::from_raw_fd(dup_in) };
    // SAFETY: `slave_fd` is still open and valid.
    let dup_out = unsafe { libc::dup(slave_fd) };
    assert!(dup_out >= 0);
    // SAFETY: `dup_out` is a uniquely owned valid file descriptor returned by `libc::dup`.
    let slave_out = unsafe { Stdio::from_raw_fd(dup_out) };
    // SAFETY: Transferring ownership of `slave_fd` to `Stdio` closes it once dropped.
    let slave_err = unsafe { Stdio::from_raw_fd(slave_fd) };
    (slave_in, slave_out, slave_err)
}

#[cfg(unix)]
fn close_fd(fd: libc::c_int) {
    // SAFETY: Closing a valid owned PTY master file descriptor once.
    unsafe {
        libc::close(fd);
    }
}

#[cfg(unix)]
fn send_signal(pid: u32, sig: libc::c_int) {
    // SAFETY: Sending a standard POSIX termination signal to our spawned child PID.
    unsafe {
        libc::kill(pid as libc::pid_t, sig);
    }
}

#[cfg(unix)]
fn get_termios(fd: libc::c_int) -> Option<libc::termios> {
    // SAFETY: `libc::termios` is a plain C POD struct valid for zero-initialization.
    let mut term: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is an open PTY descriptor and `term` is a valid mutable stack struct.
    let rc = unsafe { libc::tcgetattr(fd, &mut term) };
    (rc == 0).then_some(term)
}

#[cfg(unix)]
fn open_pty_pair() -> (libc::c_int, libc::c_int) {
    let (mut master, mut slave) = (-1, -1);
    let mut ws = libc::winsize {
        ws_row: 30,
        ws_col: 120,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: Passing valid mutable pointers to stack `master`, `slave`, and `ws` structs.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut ws,
        )
    };
    assert_eq!(rc, 0, "openpty failed");
    (master, slave)
}

#[cfg(unix)]
fn write_pty_bytes(master_fd: libc::c_int, bytes: &[u8]) {
    // SAFETY: Writing `bytes.len()` bytes from a valid slice to open `master_fd`.
    let n = unsafe { libc::write(master_fd, bytes.as_ptr().cast(), bytes.len()) };
    assert_eq!(n as usize, bytes.len());
}

#[cfg(unix)]
fn wait_for_pty_output(master_fd: libc::c_int, timeout: Duration) -> Vec<u8> {
    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while Instant::now() < deadline {
        let mut pfd = libc::pollfd {
            fd: master_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: Polling 1 valid stack `pollfd` describing open `master_fd`.
        let rc = unsafe { libc::poll(&mut pfd, 1, 20) };
        if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
            // SAFETY: Reading up to `buf.len()` bytes from ready `master_fd` into stack `buf`.
            let n = unsafe { libc::read(master_fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                out.extend_from_slice(&buf[..n as usize]);
                if out.windows(8).any(|w| w == b"\x1b[?1049h") && out.len() > 64 {
                    break;
                }
            }
        }
    }
    out
}

#[cfg(unix)]
fn drain_pty_nonblocking(master_fd: libc::c_int) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let mut pfd = libc::pollfd {
            fd: master_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: Polling 1 valid stack `pollfd` describing open `master_fd`.
        let rc = unsafe { libc::poll(&mut pfd, 1, 20) };
        if rc <= 0 || (pfd.revents & libc::POLLIN) == 0 {
            break;
        }
        // SAFETY: Reading up to `buf.len()` bytes from ready `master_fd` into stack `buf`.
        let n = unsafe { libc::read(master_fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    out
}

#[cfg(unix)]
fn wait_child_bounded_draining(
    master_fd: libc::c_int,
    child: &mut std::process::Child,
    timeout: Duration,
) -> (std::process::ExitStatus, Vec<u8>) {
    let deadline = Instant::now() + timeout;
    let mut captured = Vec::new();
    loop {
        captured.extend_from_slice(&drain_pty_nonblocking(master_fd));
        if let Some(status) = child.try_wait().unwrap() {
            captured.extend_from_slice(&drain_pty_nonblocking(master_fd));
            return (status, captured);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "child did not exit within {timeout:?}; captured {} bytes",
                captured.len()
            );
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn find_single_simrun(dir: &Path) -> PathBuf {
    let runs: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("simrun"))
        .collect();
    assert_eq!(runs.len(), 1);
    runs.into_iter().next().unwrap()
}

fn mock_accepted_report_with_secret(secret: &str) -> Value {
    json!({
        "outcome": "accepted",
        "error": null,
        "transaction": {
            "updateId": "sim-live-1",
            "events": [{
                "CreatedEvent": {
                    "nodeId": 0, "contractId": "#sim-0", "templateId": "pkg1:Main:Asset",
                    "signatories": ["alice::1220"], "observers": ["bob::1220"],
                    "witnessParties": ["alice::1220", "bob::1220"],
                    "createArgument": { "memo": secret, "owner": "alice::1220" }
                }
            }]
        },
        "created": [{ "contractId": "#sim-0", "templateId": "pkg1:Main:Asset", "signatories": ["alice::1220"], "observers": ["bob::1220"] }],
        "archived": [],
        "views": [{ "index": 0, "informees": ["alice::1220", "bob::1220"] }],
        "cost": { "request": 1000, "response": 200, "total": 1200, "trafficControl": "on" },
        "size": { "requestEnvelopeBytes": 512, "envelopes": 1 },
        "engine": { "steps": 99, "evalMicros": 12 },
        "limits": [{ "id": "L1", "name": "max_request_size", "limit": 10485760, "observed": 512, "verdict": "ok" }],
        "trace": {
            "failure": null,
            "nodes": [{ "path": [0], "kind": "create", "templateId": "pkg1:Main:Asset", "authorization": "ok", "steps": { "inclusive": 99, "exclusive": 99 } }]
        }
    })
}

struct MockSimServer {
    addr: SocketAddr,
    active_conns: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockSimServer {
    fn spawn(simulate_response: Value) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(!PROTECTED_HUB_PORTS.contains(&addr.port()));

        let resp_shared = Arc::new(Mutex::new(simulate_response));
        let active_conns = Arc::new(AtomicUsize::new(0));
        let active_bg = Arc::clone(&active_conns);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || loop {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            active_bg.fetch_add(1, Ordering::SeqCst);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos);
                        for line in String::from_utf8_lossy(&raw[..pos]).lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(pos) = header_end {
                    if raw.len() >= pos + 4 + content_len {
                        break;
                    }
                }
            }
            let head_str = header_end
                .map(|p| String::from_utf8_lossy(&raw[..p]).to_string())
                .unwrap_or_default();
            let req_path = head_str
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            let body = match req_path {
                "/_simulate" => resp_shared.lock().unwrap().clone(),
                "/v2/state/ledger-end" => json!({ "offset": 10 }),
                "/v2/state/active-contracts" => json!([]),
                "/v2/packages" => json!({ "packageIds": [] }),
                "/v2/parties" => json!({ "partyDetails": [] }),
                _ => json!({}),
            };
            let body_bytes = serde_json::to_vec(&body).unwrap();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_bytes.len()
            );
            let _ = stream.write_all(http.as_bytes());
            let _ = stream.write_all(&body_bytes);
            drop(stream);
            active_bg.fetch_sub(1, Ordering::SeqCst);
        });

        Self {
            addr,
            active_conns,
            stop,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn active_connections(&self) -> usize {
        self.active_conns.load(Ordering::SeqCst)
    }
}

impl Drop for MockSimServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}
