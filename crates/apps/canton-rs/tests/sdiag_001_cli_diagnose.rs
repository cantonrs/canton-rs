#![allow(clippy::unwrap_used, reason = "integration test")]
//! End-to-end & adversarial CLI tests for `S-DIAG-001` (`canton-rs simulate --diagnose` &
//! `canton-rs test --diagnose`).
//!
//! Covers:
//! - `DG1-05` / `INV-2`: `canton-rs test --dar tests/oracle/script-host/script-host.dar --diagnose`
//!   emits strictly `diagnostics.traffic == { "trafficControl": "unavailable-in-ide-ledger" }` with
//!   ZERO numeric cost fields, deterministic `contention` & `exposure` across `-j 1` vs `-j 8` and
//!   `--shuffle-seed`, and zero cross-script CID collision false positives (`F6`).
//! - `canton-rs test --diagnose --fail-on-contention`: exit `3` when hotspots exist even if all
//!   scripts passed, exit `0` when hotspots empty, and implies `--diagnose` when passed alone.
//! - `canton-rs test --diagnose --max-observers N`: triggers `WIDE_OBSERVER_EXPOSURE` when `N=1` on
//!   observer contracts and stays silent when `N=5`; `--max-observers 0` exits `2`.
//! - `canton-rs test --diagnose --format junit` keeps well-formed XML 1.0 output (`F8`).
//! - `canton-rs simulate --diagnose` mock-HTTP tests: POST body `"diagnose"` injection & merging,
//!   omitted `--diagnose` sends NO `"diagnose"` key, full `traffic`/`contention`/`exposure`/`scu`/
//!   `routing` text & deterministic JSON rendering, pure-integer `ratioBps` formatting (`29463` ->
//!   `2.94x`, `0` -> `0.00x`), `unsupported-multi-root` & `off` traffic modes (`F5`), `S-SIM-004`
//!   line-1 `WARNING:` preservation (`F8`), `--fail-on-contention` exit `3`/`0`, and pre-HTTP
//!   `--max-observers 0` exit `2`.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const PROTECTED_HUB_PORTS: [u16; 5] = [3080, 3901, 6432, 6501, 6502];

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_canton-rs"))
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn script_host_dar() -> PathBuf {
    repo_root().join("tests/oracle/script-host/script-host.dar")
}

fn tx_corpus_dar() -> PathBuf {
    repo_root().join("tests/oracle/tx-corpus/tx-corpus.dar")
}

fn sha256_bytes(bytes: &[u8]) -> String {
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
        let dir =
            std::env::temp_dir().join(format!("crs-sdiag001-{tag}-{}-{nanos}", std::process::id()));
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
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[derive(Clone, Debug)]
struct CapturedRequest {
    method: String,
    path: String,
    body: Value,
}

struct MockSimulateServer {
    addr: SocketAddr,
    captured: Arc<Mutex<Vec<CapturedRequest>>>,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockSimulateServer {
    fn spawn(status_code: u16, status_text: &'static str, response_body: String) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(
            !PROTECTED_HUB_PORTS.contains(&addr.port()),
            "mock server must never bind protected hub port {}",
            addr.port()
        );
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_bg = Arc::clone(&captured);
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || loop {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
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
                        let head_str = String::from_utf8_lossy(&raw[..pos]);
                        for line in head_str.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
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
            if let Some(pos) = header_end {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let head_str = String::from_utf8_lossy(&raw[..pos]);
                let req_line = head_str.lines().next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let body_slice = &raw[pos + 4..raw.len().min(pos + 4 + content_len)];
                let body: Value = serde_json::from_slice(body_slice).unwrap_or(Value::Null);
                captured_bg
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(CapturedRequest { method, path, body });
            }

            let resp = format!(
                "HTTP/1.1 {status_code} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                response_body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        });

        Self {
            addr,
            captured,
            hits,
            stop,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    fn hit_count(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn take_requests(&self) -> Vec<CapturedRequest> {
        self.captured
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl Drop for MockSimulateServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn sample_commands_json() -> String {
    json!({
        "commands": [
            {
                "CreateCommand": {
                    "templateId": "pkg1:Main:Asset",
                    "createArguments": { "issuer": "alice::1220", "owner": "bob::1220" }
                }
            }
        ],
        "actAs": ["alice::1220"],
        "readAs": []
    })
    .to_string()
}

fn full_diagnostics_response(ratio_bps: u64, hotspots: Value, limits: Value) -> Value {
    json!({
        "outcome": "accepted",
        "error": null,
        "transaction": { "events": [] },
        "created": [
            {
                "contractId": "00ab",
                "templateId": "#my-app:Main:RegistryState",
                "signatories": ["alice::1220"],
                "observers": ["auditor::1220"]
            }
        ],
        "archived": [],
        "views": [
            { "index": 0, "informees": ["alice::1220", "bob::1220", "auditor::1220"] }
        ],
        "cost": { "request": 2515, "response": 417, "total": 2932, "trafficControl": "on" },
        "size": { "requestEnvelopeBytes": 2422, "envelopes": 3 },
        "engine": { "steps": 410, "evalMicros": 120 },
        "limits": limits,
        "diagnostics": {
            "traffic": {
                "trafficControl": "on",
                "formulaVersion": "canton-3.7.2-event-cost-v1",
                "baseEventCost": 7,
                "readVsWriteScalingFactor": 200,
                "freeConfirmationResponses": false,
                "envelopes": [
                    { "kind": "encrypted_view", "plainBytes": 1728, "recipients": 2, "costBytes": 1797 },
                    { "kind": "root_hash_message", "plainBytes": 214, "recipients": 2, "costBytes": 222 },
                    { "kind": "mediator_message", "plainBytes": 480, "recipients": 1, "costBytes": 489 }
                ],
                "payerBreakdown": {
                    "submittingParticipant": {
                        "participantId": "PAR::p1::1220",
                        "requestCostBytes": 2515,
                        "responseCostBytes": 417,
                        "totalCostBytes": 2932
                    },
                    "confirmingParticipants": [
                        { "participantId": "PAR::p2::1220", "responseCostBytes": 417 }
                    ],
                    "observerOnlyParticipants": [
                        {
                            "participantId": "PAR::p3::1220",
                            "estimatedTrafficPaidBytes": 0,
                            "addedRequestCostToSubmitterBytes": 34
                        }
                    ]
                },
                "preparedVsSequenced": {
                    "preparedTransactionBytes": 7410,
                    "sequencedRequestCostBytes": 2515,
                    "ratioBps": ratio_bps
                }
            },
            "contention": {
                "riskLevel": if hotspots.as_array().is_some_and(|a| !a.is_empty()) { "HIGH" } else { "NONE" },
                "hotspots": hotspots
            },
            "exposure": {
                "uniqueInformeeParties": 3,
                "uniqueRecipientParticipants": 3,
                "signatories": ["alice::1220"],
                "observers": ["auditor::1220"],
                "observerOnlyParties": ["auditor::1220"],
                "warnings": [
                    {
                        "code": "WIDE_OBSERVER_EXPOSURE",
                        "severity": "MEDIUM",
                        "message": "Contract exposes to 1 observer (>= maxObservers=1)"
                    }
                ]
            },
            "scu": {
                "packageIdSelectionPreference": [],
                "resolutions": [
                    {
                        "commandIndex": 0,
                        "requestedRef": "#my-app:Main:RegistryState",
                        "resolvedPackageId": "pkg2",
                        "packageName": "my-app",
                        "resolvedVersion": "0.2.0",
                        "resolutionReason": "highest_vetted_version_auto",
                        "coexistingVettedVersions": ["0.1.0", "0.2.0"]
                    }
                ],
                "warnings": [
                    {
                        "code": "SILENT_HIGHEST_VERSION_SELECTION",
                        "severity": "MEDIUM",
                        "message": "auto-selected 0.2.0 over 0.1.0"
                    }
                ]
            },
            "routing": {
                "routable": true,
                "localParticipantId": "PAR::p1::1220",
                "connectedSynchronizers": ["sync::1220"],
                "commonAdmissibleSynchronizers": ["sync::1220"],
                "validSubmitters": ["alice::1220"],
                "failingSubmitters": [],
                "remediationHints": []
            }
        }
    })
}

fn sample_hotspot() -> Value {
    json!({
        "code": "CONSUMING_HOTSPOT",
        "contractId": "00ab",
        "templateId": "#my-app:Main:RegistryState",
        "accessKind": "consuming",
        "referenceCount": 2,
        "severity": "HIGH",
        "mitigation": "Split mutable state into per-party UTXO holdings."
    })
}

#[test]
fn dg1_05_test_diagnose_ide_ledger_honesty_and_parallel_determinism() {
    let dar = script_host_dar();

    // Baseline plain `canton-rs test` (no --diagnose) MUST NOT emit `diagnostics`.
    let plain = Command::new(bin())
        .args([
            "test",
            "--dar",
            dar.to_str().unwrap(),
            "--match",
            "Scripts:createThenQuery",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(plain.status.code(), Some(0));
    let plain_doc: Value = serde_json::from_slice(&plain.stdout).unwrap();
    assert!(
        plain_doc.get("diagnostics").is_none(),
        "plain `test` without --diagnose must omit diagnostics: {plain_doc}"
    );

    // Run full script-host.dar with --diagnose at -j 1, -j 8, and shuffled seeds.
    let run_j1 = Command::new(bin())
        .args([
            "test",
            "--dar",
            dar.to_str().unwrap(),
            "--diagnose",
            "-j",
            "1",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run_j1.status.code(),
        Some(3),
        "script-host.dar contains failing scripts -> exit 3; stderr={}",
        String::from_utf8_lossy(&run_j1.stderr)
    );
    assert!(run_j1.stderr.is_empty());

    let doc_j1: Value = serde_json::from_slice(&run_j1.stdout).unwrap();
    let diag_j1 = doc_j1.get("diagnostics").expect("diagnostics object");

    // DG1-05 / INV-2: traffic MUST be strictly {"trafficControl": "unavailable-in-ide-ledger"}
    // with ZERO fabricated numeric cost fields (not even 0s).
    let traffic = diag_j1["traffic"].as_object().expect("traffic object");
    assert_eq!(
        traffic.len(),
        1,
        "IDE-ledger traffic must contain ONLY trafficControl, got: {traffic:?}"
    );
    assert_eq!(
        traffic.get("trafficControl").and_then(Value::as_str),
        Some("unavailable-in-ide-ledger")
    );

    // Exposure must not invent participant counts in IDE-ledger mode.
    let exposure = diag_j1["exposure"].as_object().expect("exposure object");
    assert!(
        exposure.get("uniqueRecipientParticipants").is_none(),
        "IDE-ledger exposure must not invent participant fanout: {exposure:?}"
    );
    assert!(
        exposure["uniqueInformeeParties"].as_u64().unwrap() > 0,
        "expected non-zero informees across script-host.dar"
    );

    // Contention: Scripts:keys triggers KEY_CONTENTION, while unrelated scripts with identical
    // IDE contract IDs (e.g. createThenQuery + exerciseThenQuery) MUST NOT collide into fake
    // CONSUMING_HOTSPOTs (F6).
    let contention = diag_j1["contention"]
        .as_object()
        .expect("contention object");
    assert_eq!(contention["riskLevel"].as_str(), Some("HIGH"));
    let hotspots = contention["hotspots"].as_array().expect("hotspots array");
    assert!(
        hotspots.iter().any(|h| {
            h["code"].as_str() == Some("KEY_CONTENTION")
                && h["script"].as_str() == Some("Scripts:keys")
        }),
        "expected KEY_CONTENTION on Scripts:keys, got: {hotspots:?}"
    );
    assert!(
        !hotspots
            .iter()
            .any(|h| h["code"].as_str() == Some("CONSUMING_HOTSPOT")),
        "unrelated scripts must never collide into fake CONSUMING_HOTSPOTs: {hotspots:?}"
    );

    let baseline_diag_bytes = serde_json::to_vec(diag_j1).unwrap();
    let baseline_hash = sha256_bytes(&baseline_diag_bytes);

    // Compare -j 8 and shuffled orders against -j 1 baseline -> byte-identical diagnostics!
    for (jobs, seed) in [("8", None), ("8", Some("42")), ("4", Some("1337"))] {
        let mut cmd = Command::new(bin());
        cmd.args([
            "test",
            "--dar",
            dar.to_str().unwrap(),
            "--diagnose",
            "-j",
            jobs,
            "--format",
            "json",
        ]);
        if let Some(s) = seed {
            cmd.args(["--shuffle-seed", s]);
        }
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(3));
        assert!(out.stderr.is_empty());
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        let diag_bytes = serde_json::to_vec(&doc["diagnostics"]).unwrap();
        assert_eq!(
            sha256_bytes(&diag_bytes),
            baseline_hash,
            "diagnostics diverged for jobs={jobs}, seed={seed:?}"
        );
    }

    // Text mode renders Diagnostics summary cleanly.
    let run_text = Command::new(bin())
        .args([
            "test",
            "--dar",
            dar.to_str().unwrap(),
            "--match",
            "Scripts:keys",
            "--diagnose",
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    assert_eq!(run_text.status.code(), Some(0));
    let txt = String::from_utf8(run_text.stdout).unwrap();
    assert!(txt.contains("Diagnostics:"), "{txt}");
    assert!(
        txt.contains("trafficControl=unavailable-in-ide-ledger"),
        "{txt}"
    );
    assert!(txt.contains("KEY_CONTENTION"), "{txt}");

    // JUnit mode with --diagnose stays valid XML 1.0 (F8).
    let run_junit = Command::new(bin())
        .args([
            "test",
            "--dar",
            dar.to_str().unwrap(),
            "--match",
            "Scripts:createThenQuery",
            "--diagnose",
            "--format",
            "junit",
        ])
        .output()
        .unwrap();
    assert_eq!(run_junit.status.code(), Some(0));
    let xml = String::from_utf8(run_junit.stdout).unwrap();
    assert!(
        xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"),
        "{xml}"
    );
    assert!(xml.contains("</testsuites>"), "{xml}");
}

#[test]
fn test_diagnose_fail_on_contention_and_max_observers_controls() {
    let dar = script_host_dar();

    // 1. Clean script + --fail-on-contention -> exit 0.
    let clean = Command::new(bin())
        .args([
            "test",
            "--dar",
            dar.to_str().unwrap(),
            "--match",
            "Scripts:createThenQuery",
            "--diagnose",
            "--fail-on-contention",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(clean.status.code(), Some(0));
    let clean_doc: Value = serde_json::from_slice(&clean.stdout).unwrap();
    assert_eq!(clean_doc["diagnostics"]["contention"]["riskLevel"], "NONE");
    assert_eq!(
        clean_doc["diagnostics"]["contention"]["hotspots"],
        json!([])
    );

    // 2. Contended passing script (`Scripts:keys`) + --diagnose --fail-on-contention -> exit 3!
    let contended = Command::new(bin())
        .args([
            "test",
            "--dar",
            dar.to_str().unwrap(),
            "--match",
            "Scripts:keys",
            "--diagnose",
            "--fail-on-contention",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(contended.status.code(), Some(3));
    assert!(
        contended.stderr.is_empty(),
        "stderr must be empty on JSON exit 3"
    );
    let contended_doc: Value = serde_json::from_slice(&contended.stdout).unwrap();
    assert_eq!(contended_doc["passed"].as_u64(), Some(1));
    assert_eq!(contended_doc["failed"].as_u64(), Some(0));
    assert!(!contended_doc["diagnostics"]["contention"]["hotspots"]
        .as_array()
        .unwrap()
        .is_empty());

    // 3. Passing `--fail-on-contention` alone implies `--diagnose` -> exit 3 (never silently ignored).
    let implied = Command::new(bin())
        .args([
            "test",
            "--dar",
            dar.to_str().unwrap(),
            "--match",
            "Scripts:keys",
            "--fail-on-contention",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(implied.status.code(), Some(3));
    let implied_doc: Value = serde_json::from_slice(&implied.stdout).unwrap();
    assert_eq!(
        implied_doc["diagnostics"]["traffic"]["trafficControl"],
        "unavailable-in-ide-ledger"
    );

    // 4. `--max-observers 1` on observer-bearing contract (`Tx:cidNoteWatchers` in tx-corpus.dar)
    // triggers WIDE_OBSERVER_EXPOSURE, while `--max-observers 5` emits zero warnings.
    let tx_dar = tx_corpus_dar();
    let wide = Command::new(bin())
        .args([
            "test",
            "--dar",
            tx_dar.to_str().unwrap(),
            "--match",
            "Tx:cidNoteWatchers",
            "--diagnose",
            "--max-observers",
            "1",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        wide.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&wide.stderr)
    );
    let wide_doc: Value = serde_json::from_slice(&wide.stdout).unwrap();
    let warnings = wide_doc["diagnostics"]["exposure"]["warnings"]
        .as_array()
        .expect("warnings array");
    assert!(
        warnings
            .iter()
            .any(|w| w["code"].as_str() == Some("WIDE_OBSERVER_EXPOSURE")),
        "expected WIDE_OBSERVER_EXPOSURE warning with --max-observers 1, got: {warnings:?}"
    );
    assert!(
        !wide_doc["diagnostics"]["exposure"]["observerOnlyParties"]
            .as_array()
            .unwrap()
            .is_empty(),
        "expected observerOnlyParties to include Watcher"
    );

    let default_thresh = Command::new(bin())
        .args([
            "test",
            "--dar",
            tx_dar.to_str().unwrap(),
            "--match",
            "Tx:cidNoteWatchers",
            "--diagnose",
            "--max-observers",
            "5",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(default_thresh.status.code(), Some(0));
    let default_doc: Value = serde_json::from_slice(&default_thresh.stdout).unwrap();
    assert_eq!(
        default_doc["diagnostics"]["exposure"]["warnings"],
        json!([]),
        "1 observer must not warn at --max-observers 5"
    );

    // 5. `--max-observers 0` -> exit 2 (EXIT_PREFLIGHT).
    let zero_obs = Command::new(bin())
        .args([
            "test",
            "--dar",
            dar.to_str().unwrap(),
            "--diagnose",
            "--max-observers",
            "0",
        ])
        .output()
        .unwrap();
    assert_eq!(zero_obs.status.code(), Some(2));
}

#[test]
fn simulate_diagnose_injects_request_renders_all_sections_and_formats_integer_ratio() {
    let ws = TempWorkspace::new("sim-diag");
    let raw_cmds = sample_commands_json();
    let cmds_file = ws.write_file("cmds.json", &raw_cmds);
    let existing_diag_cmds = ws.write_file(
        "cmds_with_diag.json",
        &json!({
            "commands": [],
            "actAs": ["alice::1220"],
            "diagnose": { "scu": false }
        })
        .to_string(),
    );

    let resp = full_diagnostics_response(29_463, json!([sample_hotspot()]), json!([]));
    let server = MockSimulateServer::spawn(200, "OK", resp.to_string());
    let url = server.base_url();

    // 1. Omitted `--diagnose` sends NO `"diagnose"` key in POST body!
    let plain = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &url,
            "--commands",
            &cmds_file.display().to_string(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(plain.status.code(), Some(0));

    // 2. `--diagnose --format text` injects default diagnose object and renders all sections.
    let diag_text = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &url,
            "--commands",
            &cmds_file.display().to_string(),
            "--diagnose",
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    assert_eq!(
        diag_text.status.code(),
        Some(0),
        "without --fail-on-contention hotspots must still exit 0; stderr={}",
        String::from_utf8_lossy(&diag_text.stderr)
    );
    let text = String::from_utf8(diag_text.stdout).unwrap();
    assert!(text.contains("Diagnostics:"), "{text}");
    assert!(text.contains("Traffic Breakdown:"), "{text}");
    assert!(
        text.contains("observer-only  PAR::p3::1220  0 paid (+34 added to submitter)"),
        "{text}"
    );
    assert!(
        text.contains("ratio=2.94x (29463 bps)"),
        "ratioBps=29463 must format as 2.94x:\n{text}"
    );
    assert!(
        text.contains("Contention Hotspots (risk=HIGH, count=1):"),
        "{text}"
    );
    assert!(text.contains("CONSUMING_HOTSPOT"), "{text}");
    assert!(text.contains("Exposure Summary:"), "{text}");
    assert!(text.contains("WIDE_OBSERVER_EXPOSURE"), "{text}");
    assert!(text.contains("SCU Diagnostics:"), "{text}");
    assert!(text.contains("SILENT_HIGHEST_VERSION_SELECTION"), "{text}");
    assert!(text.contains("Routing Breakdown:"), "{text}");
    assert!(text.contains("routable=true"), "{text}");

    // Original user file on disk MUST remain unmutated.
    assert_eq!(fs::read_to_string(&cmds_file).unwrap(), raw_cmds);

    // 3. `--diagnose --max-observers 2 --format json` -> deterministic BTreeMap JSON + custom threshold.
    let diag_json = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &url,
            "--commands",
            &cmds_file.display().to_string(),
            "--diagnose",
            "--max-observers",
            "2",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(diag_json.status.code(), Some(0));
    let json_str = String::from_utf8(diag_json.stdout).unwrap();
    assert!(
        json_str.find("\"contention\"").unwrap() < json_str.find("\"exposure\"").unwrap()
            && json_str.find("\"exposure\"").unwrap() < json_str.find("\"traffic\"").unwrap(),
        "diagnostics keys must follow BTreeMap order:\n{json_str}"
    );

    // 4. Existing user `"diagnose": { "scu": false }` merges cleanly with `--diagnose`.
    let merged = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &url,
            "--commands",
            &existing_diag_cmds.display().to_string(),
            "--diagnose",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(merged.status.code(), Some(0));

    let reqs = server.take_requests();
    assert_eq!(reqs.len(), 4);
    assert_eq!(reqs[0].method, "POST");
    assert_eq!(reqs[0].path, "/_simulate");
    assert!(
        reqs[0].body.get("diagnose").is_none(),
        "plain simulate must NOT send diagnose key: {}",
        reqs[0].body
    );
    assert_eq!(
        reqs[1].body["diagnose"],
        json!({
            "traffic": true,
            "contention": true,
            "exposure": true,
            "scu": true,
            "routing": true,
            "maxObservers": 5
        })
    );
    assert_eq!(reqs[2].body["diagnose"]["maxObservers"], json!(2));
    assert_eq!(reqs[3].body["diagnose"]["scu"], json!(false));
    assert_eq!(reqs[3].body["diagnose"]["traffic"], json!(true));
    assert_eq!(reqs[3].body["diagnose"]["maxObservers"], json!(5));
}

#[test]
fn simulate_ratio_zero_multi_root_warning_banner_and_fail_on_contention() {
    let ws = TempWorkspace::new("sim-edge");
    let cmds_file = ws.write_file("cmds.json", &sample_commands_json());

    // 1. ratioBps=0 -> "0.00x", plus exceeded limit preserves line-1 WARNING banner (F8).
    let resp_zero_and_exceed = full_diagnostics_response(
        0,
        json!([sample_hotspot()]),
        json!([
            { "id": "L1", "name": "max_request_size", "limit": 1000, "observed": 2422, "verdict": "exceeds" }
        ]),
    );
    let srv_zero = MockSimulateServer::spawn(200, "OK", resp_zero_and_exceed.to_string());
    let out_zero = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &srv_zero.base_url(),
            "--commands",
            &cmds_file.display().to_string(),
            "--diagnose",
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    assert_eq!(out_zero.status.code(), Some(3));
    let txt_zero = String::from_utf8(out_zero.stdout).unwrap();
    let first_line = txt_zero.lines().next().unwrap_or("");
    assert!(
        first_line.starts_with("WARNING: synchronizer limit exceeded:"),
        "line 1 must remain WARNING: banner even with --diagnose, got: {first_line}"
    );
    assert!(
        txt_zero.contains("ratio=0.00x (0 bps)"),
        "ratioBps=0 must format as 0.00x:\n{txt_zero}"
    );

    // 2. `--fail-on-contention` with non-empty hotspots -> exit 3 (even without explicit --diagnose).
    let resp_hot = full_diagnostics_response(29_463, json!([sample_hotspot()]), json!([]));
    let srv_hot = MockSimulateServer::spawn(200, "OK", resp_hot.to_string());
    let out_hot = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &srv_hot.base_url(),
            "--commands",
            &cmds_file.display().to_string(),
            "--fail-on-contention",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_hot.status.code(), Some(3));
    assert!(out_hot.stderr.is_empty());
    let parsed_hot: Value = serde_json::from_slice(&out_hot.stdout).unwrap();
    assert_eq!(parsed_hot["outcome"], "accepted");
    assert_eq!(
        srv_hot.take_requests()[0].body["diagnose"]["contention"],
        json!(true)
    );

    // 3. `--diagnose --fail-on-contention` with EMPTY hotspots -> exit 0.
    let resp_clean = full_diagnostics_response(29_463, json!([]), json!([]));
    let srv_clean = MockSimulateServer::spawn(200, "OK", resp_clean.to_string());
    let out_clean = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &srv_clean.base_url(),
            "--commands",
            &cmds_file.display().to_string(),
            "--diagnose",
            "--fail-on-contention",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_clean.status.code(), Some(0));

    // 4. `trafficControl: "unsupported-multi-root"` deserializes & renders cleanly (F5).
    let resp_multi = json!({
        "outcome": "accepted",
        "error": null,
        "transaction": { "events": [] },
        "created": [],
        "archived": [],
        "views": [],
        "cost": null,
        "size": { "requestEnvelopeBytes": 0, "envelopes": 0 },
        "engine": { "steps": 50, "evalMicros": 15 },
        "limits": [],
        "diagnostics": {
            "traffic": { "trafficControl": "unsupported-multi-root" },
            "contention": { "riskLevel": "NONE", "hotspots": [] },
            "exposure": { "uniqueInformeeParties": 1, "observerOnlyParties": [], "warnings": [] }
        }
    });
    let srv_multi = MockSimulateServer::spawn(200, "OK", resp_multi.to_string());
    let out_multi = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &srv_multi.base_url(),
            "--commands",
            &cmds_file.display().to_string(),
            "--diagnose",
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    assert_eq!(out_multi.status.code(), Some(0));
    let txt_multi = String::from_utf8(out_multi.stdout).unwrap();
    assert!(
        txt_multi.contains("trafficControl=unsupported-multi-root"),
        "{txt_multi}"
    );

    // 5. `--max-observers 0` exits 2 BEFORE sending any HTTP request!
    let out_bad_obs = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &srv_multi.base_url(),
            "--commands",
            &cmds_file.display().to_string(),
            "--diagnose",
            "--max-observers",
            "0",
        ])
        .output()
        .unwrap();
    assert_eq!(out_bad_obs.status.code(), Some(2));
    assert_eq!(
        srv_multi.hit_count(),
        1,
        "max-observers=0 must fail locally without making an HTTP request"
    );
}
