#![allow(clippy::unwrap_used, reason = "integration test")]
//! End-to-end black-box CLI tests for `S-SIM-011`: Immutable `.simrun/1` execution records
//! and `canton-rs simulate list|show|rerun`.
//!
//! Covers:
//! - `RR-01` / `RR-A1`: `--record --include-payload` round-trip (`show` byte-identical, offline 0 HTTP).
//! - `RR-02` / `RR-A2` / `AC-SIM11-1`: 1-byte tamper in every bundle file + `SHA256SUMS`, extra unlisted
//!   files, missing listed files, duplicates, uppercase/bad hex, path traversal, and symlinks -> `exit 3`.
//! - `RR-03` / `RR-A3`: Snapshot-based record `rerun` 2x with volatile timestamps & different ephemeral
//!   contract IDs -> `Same` (`exit 0`).
//! - `RR-04` / `RR-A4`: DAR change adding a created contract -> `Diff` (`exit 3`, `created` path +
//!   `darSha256` manifest diff), plus `rerun --update` writing a new immutable bundle (`exit 0`).
//! - `RR-05` / `RR-A5`: Instance base-state change (`ledgerEnd` or `acsDigest`) -> `"base state changed"`,
//!   `exit 2`, `0` `/_simulate` calls; redacted input `rerun` -> `exit 2`, `0` HTTP calls.
//! - `RR-06` / `RR-A6` / `AC-SIM11-2`: Default redaction leaves 0 occurrences of `SIMRUN-SECRET-<rand>`
//!   anywhere in `.simrun/`, records `"payload": "redacted"`, scrubs bearer tokens.
//! - `RR-07` / `RR-A7` / `AC-SIM11-3`: Real child-process `SIGKILL` (`r = 30` iterations via
//!   `CANTON_RS_SIMRUN_TEST_STAGE_DELAY_MS`) proves 0 half-written runs in `simulate list`.
//! - `RR-08`: Strict Unix permissions (`0700` dir, `0600` every file).
//! - `RR-09`: `tau.base_event_cost` change -> `Diff` (`exit 3`, `cost.request` & `cost.total` paths
//!   + `trafficParams` manifest diff).
//! - Stage 4 hooks (`trace.json` and `visibility.json`) + `simulate list` resilience.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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
        let dir =
            std::env::temp_dir().join(format!("crs-ssim011-{tag}-{}-{nanos}", std::process::id()));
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

#[derive(Clone, Debug)]
struct MockLedgerState {
    ledger_end: u64,
    active_contracts: Value,
    package_ids: Vec<String>,
    parties: Vec<String>,
    simulate_status: u16,
    simulate_response: Value,
    eval_micros_counter: u64,
    rotate_ephemeral_cid: bool,
}

impl MockLedgerState {
    fn default_accepted(secret: Option<&str>) -> Self {
        let note = secret.unwrap_or("public-note");
        Self {
            ledger_end: 10,
            active_contracts: json!([
                {
                    "contractEntry": {
                        "JsActiveContract": {
                            "createdEvent": {
                                "contractId": "00base00000000000000000000000000000000000000000000000000000000000001",
                                "templateId": "pkg1:Main:Asset",
                                "signatories": ["alice::1220abcd"],
                                "observers": ["bob::1220ef01"],
                                "createArgument": { "owner": "alice::1220abcd", "amount": "10" },
                                "offset": 5
                            }
                        }
                    }
                }
            ]),
            package_ids: vec![
                "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
            ],
            parties: vec!["alice::1220abcd".to_string(), "bob::1220ef01".to_string()],
            simulate_status: 200,
            simulate_response: json!({
                "outcome": "accepted",
                "error": null,
                "transaction": {
                    "updateId": "sim-tx-1",
                    "timestamp": "2026-11-28T00:00:01Z",
                    "events": [
                        {
                            "CreatedEvent": {
                                "contractId": "#sim-0",
                                "templateId": "pkg1:Main:Asset",
                                "createArgument": { "memo": note, "issuer": "alice::1220abcd" },
                                "contractKey": { "keyMemo": note },
                                "interfaceViews": [{ "viewValue": { "viewMemo": note } }]
                            }
                        },
                        {
                            "ExercisedEvent": {
                                "contractId": "#sim-0",
                                "choice": "Transfer",
                                "choiceArgument": { "note": note },
                                "exerciseResult": { "receipt": note }
                            }
                        }
                    ]
                },
                "created": [
                    {
                        "contractId": "#sim-0",
                        "templateId": "pkg1:Main:Asset",
                        "signatories": ["alice::1220abcd"],
                        "observers": ["bob::1220ef01"]
                    }
                ],
                "archived": [],
                "views": [
                    { "index": 0, "informees": ["alice::1220abcd", "bob::1220ef01"] }
                ],
                "cost": {
                    "request": 3080,
                    "response": 420,
                    "total": 3500,
                    "trafficControl": "on",
                    "estimationTimestamp": "2026-11-28T00:00:01Z"
                },
                "size": { "requestEnvelopeBytes": 1024, "envelopes": 1 },
                "engine": { "steps": 1234, "evalMicros": 420 },
                "limits": [
                    { "id": "L1", "name": "max_request_size", "limit": 10485760, "observed": 1024, "verdict": "ok" }
                ],
                "diagnostics": {
                    "traffic": {
                        "trafficControl": "on",
                        "baseEventCost": 2000,
                        "readVsWriteScalingFactor": 200,
                        "freeConfirmationResponses": false
                    }
                }
            }),
            eval_micros_counter: 420,
            rotate_ephemeral_cid: false,
        }
    }
}

struct MockLedgerServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockLedgerState>>,
    simulate_hits: Arc<AtomicUsize>,
    total_hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockLedgerServer {
    fn spawn(initial: MockLedgerState) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(!PROTECTED_HUB_PORTS.contains(&addr.port()));

        let state = Arc::new(Mutex::new(initial));
        let state_bg = Arc::clone(&state);
        let simulate_hits = Arc::new(AtomicUsize::new(0));
        let simulate_hits_bg = Arc::clone(&simulate_hits);
        let total_hits = Arc::new(AtomicUsize::new(0));
        let total_hits_bg = Arc::clone(&total_hits);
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
            let Some(pos) = header_end else {
                continue;
            };
            total_hits_bg.fetch_add(1, Ordering::SeqCst);
            let head_str = String::from_utf8_lossy(&raw[..pos]);
            let req_line = head_str.lines().next().unwrap_or("");
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("");

            let (status, body_json) = {
                let mut st = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                match (method, path) {
                    ("GET", "/v2/state/ledger-end") => (200u16, json!({ "offset": st.ledger_end })),
                    ("POST", "/v2/state/active-contracts") => (200u16, st.active_contracts.clone()),
                    ("GET", "/v2/packages") => (200u16, json!({ "packageIds": st.package_ids })),
                    ("GET", "/v2/parties") => {
                        let details: Vec<Value> = st
                            .parties
                            .iter()
                            .map(|p| json!({ "party": p, "isLocal": true }))
                            .collect();
                        (200u16, json!({ "partyDetails": details }))
                    }
                    ("POST", "/_simulate") => {
                        simulate_hits_bg.fetch_add(1, Ordering::SeqCst);
                        st.eval_micros_counter += 17;
                        let mut resp = st.simulate_response.clone();
                        if st.simulate_status == 200 {
                            if let Some(eng) = resp.get_mut("engine").and_then(Value::as_object_mut)
                            {
                                eng.insert("evalMicros".to_string(), json!(st.eval_micros_counter));
                            }
                            if let Some(cost) = resp.get_mut("cost").and_then(Value::as_object_mut)
                            {
                                cost.insert(
                                    "estimationTimestamp".to_string(),
                                    json!(format!(
                                        "2026-11-28T00:00:{:02}Z",
                                        st.eval_micros_counter % 60
                                    )),
                                );
                            }
                            if st.rotate_ephemeral_cid {
                                let fresh_cid = format!("00{:064x}", st.eval_micros_counter);
                                let text = resp.to_string().replace("#sim-0", &fresh_cid);
                                resp = serde_json::from_str(&text).unwrap_or(resp);
                            }
                        }
                        (st.simulate_status, resp)
                    }
                    _ => (404u16, json!({ "code": "NOT_FOUND", "cause": path })),
                }
            };

            let body_str = body_json.to_string();
            let reason = match status {
                200 => "OK",
                400 => "Bad Request",
                401 => "Unauthorized",
                404 => "Not Found",
                _ => "Internal Server Error",
            };
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
                body_str.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        });

        Self {
            addr,
            state,
            simulate_hits,
            total_hits,
            stop,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    fn simulate_hits(&self) -> usize {
        self.simulate_hits.load(Ordering::SeqCst)
    }

    fn reset_hits(&self) {
        self.simulate_hits.store(0, Ordering::SeqCst);
        self.total_hits.store(0, Ordering::SeqCst);
    }

    fn mutate<F: FnOnce(&mut MockLedgerState)>(&self, f: F) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard);
    }
}

impl Drop for MockLedgerServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn sample_commands_with_secret(secret: &str) -> String {
    json!({
        "commands": [
            {
                "CreateCommand": {
                    "templateId": "pkg1:Main:Asset",
                    "createArguments": { "issuer": "alice::1220abcd", "secretNote": secret }
                }
            },
            {
                "CreateAndExerciseCommand": {
                    "templateId": "pkg1:Main:Asset",
                    "createArguments": { "nested": secret },
                    "choice": "Transfer",
                    "choiceArgument": { "memo": secret }
                }
            },
            {
                "ExerciseByKeyCommand": {
                    "templateId": "pkg1:Main:Asset",
                    "contractKey": { "secretKey": secret },
                    "choice": "Archive",
                    "choice_argument": { "reason": secret }
                }
            }
        ],
        "disclosedContracts": [
            {
                "templateId": "pkg1:Main:Asset",
                "contractId": "00disclosed",
                "createdEventBlob": format!("BLOB-{secret}")
            }
        ],
        "actAs": ["alice::1220abcd"],
        "readAs": ["bob::1220ef01"]
    })
    .to_string()
}

fn find_single_simrun_dir(parent: &Path) -> PathBuf {
    let mut dirs: Vec<PathBuf> = fs::read_dir(parent)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| !n.starts_with('.') && n.ends_with(".simrun"))
        })
        .collect();
    dirs.sort();
    assert_eq!(
        dirs.len(),
        1,
        "expected exactly 1 .simrun dir in {}, found: {:?}",
        parent.display(),
        dirs
    );
    dirs.remove(0)
}

fn write_snapshot_bundle(
    parent: &Path,
    name: &str,
    snapshot_sha: &str,
    input: &Value,
    report: &Value,
    traffic_params: &Value,
    dar_sha256: &[&str],
) -> PathBuf {
    let dir = parent.join(format!("{name}.simrun"));
    fs::create_dir_all(&dir).unwrap();
    let manifest = json!({
        "baseState": { "snapshot": snapshot_sha },
        "cantonRsCommit": "v0.8.1",
        "createdAt": "2026-11-28T03:00:00Z",
        "darSha256": dar_sha256,
        "formatVersion": "simrun/1",
        "hints": null,
        "mode": "snapshot",
        "partyMapping": { "alice": "alice::1220abcd" },
        "payload": "included",
        "trafficParams": traffic_params
    });
    let mut files = BTreeMap::new();
    files.insert(
        "input.json".to_string(),
        format!("{}\n", serde_json::to_string_pretty(input).unwrap()),
    );
    files.insert(
        "manifest.json".to_string(),
        format!("{}\n", serde_json::to_string_pretty(&manifest).unwrap()),
    );
    files.insert(
        "report.json".to_string(),
        format!("{}\n", serde_json::to_string_pretty(report).unwrap()),
    );

    let mut sums = String::new();
    for (fname, content) in &files {
        fs::write(dir.join(fname), content.as_bytes()).unwrap();
        sums.push_str(&format!("{}  {fname}\n", sha256_hex(content.as_bytes())));
    }
    fs::write(dir.join("SHA256SUMS"), sums.as_bytes()).unwrap();
    dir
}

/// RR-01 (round-trip byte-identical + offline 0 HTTP), RR-08 (strict 0700/0600 perms),
/// and Stage 4 `trace.json` / `visibility.json` hooks.
#[test]
fn rr01_rr08_roundtrip_offline_show_permissions_and_stage4_hooks() {
    let ws = TempWorkspace::new("rr01-rr08");
    let cmds = ws.write_file("cmds.json", &sample_commands_with_secret("visible-payload"));
    let runs_dir = ws.path().join("simruns");

    let mut initial = MockLedgerState::default_accepted(Some("visible-payload"));
    initial.simulate_response["trace"] = json!({
        "nodes": [{ "path": "0", "steps": { "inclusive": 100 }, "createArgument": { "k": "v" } }]
    });
    initial.simulate_response["visibility"] = json!({
        "parties": ["alice::1220abcd", "bob::1220ef01"],
        "matrix": [[true, true]]
    });

    let server = MockLedgerServer::spawn(initial);
    let url = server.base_url();

    let rec_out = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &url,
            "--commands",
            cmds.to_str().unwrap(),
            "--format",
            "json",
            "--record",
            runs_dir.to_str().unwrap(),
            "--include-payload",
        ])
        .output()
        .unwrap();
    assert_eq!(
        rec_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&rec_out.stderr)
    );
    let recorded_stdout = String::from_utf8(rec_out.stdout).unwrap();

    // Shut down the server BEFORE running `show` and `list` to prove 100% offline execution (0 HTTP).
    drop(server);

    let bundle_dir = find_single_simrun_dir(&runs_dir);

    // RR-08: strict Unix permissions (`0700` dir, `0600` every file).
    #[cfg(unix)]
    {
        let dir_mode = fs::metadata(&bundle_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "bundle dir must be 0700, got {dir_mode:o}");
        for expected_file in [
            "manifest.json",
            "input.json",
            "report.json",
            "trace.json",
            "visibility.json",
            "SHA256SUMS",
        ] {
            let p = bundle_dir.join(expected_file);
            assert!(p.exists(), "missing expected bundle file {expected_file}");
            let fmode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(fmode, 0o600, "{expected_file} must be 0600, got {fmode:o}");
        }
    }

    // RR-01 / RR-A1: `simulate show --format json` is byte-identical to `simulate --format json`.
    let show_out = Command::new(bin())
        .args([
            "simulate",
            "show",
            bundle_dir.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        show_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&show_out.stderr)
    );
    let show_stdout = String::from_utf8(show_out.stdout).unwrap();
    assert_eq!(
        show_stdout, recorded_stdout,
        "RR-A1 violated: show(record(r)) != r byte-for-byte"
    );

    // `simulate list` offline works without index file.
    let list_out = Command::new(bin())
        .args([
            "simulate",
            "list",
            runs_dir.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(list_out.status.code(), Some(0));
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    let runs = list_json["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0]["outcome"], "accepted");
    assert_eq!(runs[0]["totalCost"], 3500);
    assert_eq!(runs[0]["payload"], "included");
}

/// RR-02 / RR-A2 / AC-SIM11-1: Integrity tampering, extra files, missing files, duplicates,
/// uppercase hex, path traversal, and symlinks all fail with `exit 3` on both `show` and `rerun`.
#[test]
fn rr02_integrity_tamper_forgery_traversal_and_symlinks_exit_3() {
    let ws = TempWorkspace::new("rr02-tamper");
    let cmds = ws.write_file("cmds.json", &sample_commands_with_secret("plain"));
    let runs_dir = ws.path().join("simruns");

    let mut initial = MockLedgerState::default_accepted(Some("plain"));
    initial.simulate_response["trace"] = json!({ "nodes": [] });
    initial.simulate_response["visibility"] = json!({ "parties": [] });
    let server = MockLedgerServer::spawn(initial);

    let rec = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &server.base_url(),
            "--commands",
            cmds.to_str().unwrap(),
            "--record",
            runs_dir.to_str().unwrap(),
            "--include-payload",
        ])
        .output()
        .unwrap();
    assert_eq!(rec.status.code(), Some(0));
    let orig_bundle = find_single_simrun_dir(&runs_dir);

    let clone_bundle = |tag: &str| -> PathBuf {
        let dst = ws.path().join(format!("copy-{tag}.simrun"));
        fs::create_dir_all(&dst).unwrap();
        for entry in fs::read_dir(&orig_bundle).unwrap().flatten() {
            fs::copy(entry.path(), dst.join(entry.file_name())).unwrap();
        }
        dst
    };

    // 1. 1-byte flip in each bundle file + SHA256SUMS -> exit 3 on BOTH `show` and `rerun` (0 HTTP).
    for target in [
        "manifest.json",
        "input.json",
        "report.json",
        "trace.json",
        "visibility.json",
        "SHA256SUMS",
    ] {
        let tampered = clone_bundle(&format!("flip-{target}"));
        let p = tampered.join(target);
        let mut bytes = fs::read(&p).unwrap();
        let last = bytes.len() - 1;
        bytes[last] = if bytes[last] == b'X' { b'Y' } else { b'X' };
        fs::write(&p, &bytes).unwrap();

        let show_out = Command::new(bin())
            .args(["simulate", "show", tampered.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(
            show_out.status.code(),
            Some(3),
            "show must exit 3 when {target} is tampered"
        );

        server.reset_hits();
        let rerun_out = Command::new(bin())
            .args([
                "simulate",
                "rerun",
                tampered.to_str().unwrap(),
                "--url",
                &server.base_url(),
            ])
            .output()
            .unwrap();
        assert_eq!(
            rerun_out.status.code(),
            Some(3),
            "rerun must exit 3 when {target} is tampered"
        );
        assert_eq!(
            server.simulate_hits(),
            0,
            "tampered rerun must make 0 /_simulate calls"
        );
    }

    // 2. Extra unlisted file -> exit 3
    let extra_dir = clone_bundle("extra-file");
    fs::write(extra_dir.join("evil.txt"), b"unlisted").unwrap();
    assert_eq!(
        Command::new(bin())
            .args(["simulate", "show", extra_dir.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .code(),
        Some(3)
    );

    // 3. Missing listed file -> exit 3
    let missing_dir = clone_bundle("missing-file");
    fs::remove_file(missing_dir.join("trace.json")).unwrap();
    assert_eq!(
        Command::new(bin())
            .args(["simulate", "show", missing_dir.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .code(),
        Some(3)
    );

    // 4. Duplicate entry in SHA256SUMS -> exit 3
    let dup_dir = clone_bundle("dup-entry");
    let sums = fs::read_to_string(dup_dir.join("SHA256SUMS")).unwrap();
    let first_line = sums.lines().next().unwrap().to_string();
    fs::write(dup_dir.join("SHA256SUMS"), format!("{sums}{first_line}\n")).unwrap();
    assert_eq!(
        Command::new(bin())
            .args(["simulate", "show", dup_dir.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .code(),
        Some(3)
    );

    // 5. Uppercase hex in SHA256SUMS -> exit 3
    let upper_dir = clone_bundle("upper-hex");
    let sums = fs::read_to_string(upper_dir.join("SHA256SUMS")).unwrap();
    let upper_sums: String = sums
        .lines()
        .map(|l| {
            let (h, f) = l.split_once("  ").unwrap();
            format!("{}  {f}\n", h.to_ascii_uppercase())
        })
        .collect();
    fs::write(upper_dir.join("SHA256SUMS"), upper_sums).unwrap();
    assert_eq!(
        Command::new(bin())
            .args(["simulate", "show", upper_dir.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .code(),
        Some(3)
    );

    // 6. Path traversal in SHA256SUMS -> exit 3
    let trav_dir = clone_bundle("traversal");
    let outside = ws.write_file("outside.txt", "outside-secret");
    let outside_sha = sha256_hex(fs::read(&outside).unwrap().as_slice());
    let sums = fs::read_to_string(trav_dir.join("SHA256SUMS")).unwrap();
    fs::write(
        trav_dir.join("SHA256SUMS"),
        format!("{sums}{outside_sha}  ../outside.txt\n"),
    )
    .unwrap();
    assert_eq!(
        Command::new(bin())
            .args(["simulate", "show", trav_dir.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .code(),
        Some(3)
    );

    // 7. Symlink inside bundle & symlink as bundle dir -> exit 3
    #[cfg(unix)]
    {
        let sym_inside = clone_bundle("symlink-inside");
        symlink(&outside, sym_inside.join("link.txt")).unwrap();
        assert_eq!(
            Command::new(bin())
                .args(["simulate", "show", sym_inside.to_str().unwrap()])
                .output()
                .unwrap()
                .status
                .code(),
            Some(3)
        );

        let cli_code = |args: &[&str]| {
            Command::new(bin())
                .args(args)
                .output()
                .unwrap()
                .status
                .code()
        };
        let sym_bundle = ws.path().join("linked.simrun");
        symlink(&orig_bundle, &sym_bundle).unwrap();
        for suffix in ["", "/", "/."] {
            let arg = format!("{}{suffix}", sym_bundle.display());
            assert_eq!(
                cli_code(&["simulate", "show", &arg]),
                Some(3),
                "show '{arg}'"
            );
            server.reset_hits();
            assert_eq!(
                cli_code(&["simulate", "rerun", &arg, "--url", &server.base_url()]),
                Some(3),
                "rerun '{arg}'"
            );
            assert_eq!(server.simulate_hits(), 0);
        }

        // Trailing-slash symlink on `list` and `--record` -> exit 2, 0 writes through symlink.
        let real_runs = ws.path().join("real-target-runs");
        fs::create_dir_all(&real_runs).unwrap();
        let sym_runs = ws.path().join("sym-runs");
        symlink(&real_runs, &sym_runs).unwrap();
        for suffix in ["", "/", "/."] {
            let arg = format!("{}{suffix}", sym_runs.display());
            assert_eq!(
                cli_code(&["simulate", "list", &arg]),
                Some(2),
                "list '{arg}'"
            );
            server.reset_hits();
            assert_eq!(
                cli_code(&[
                    "simulate",
                    "--url",
                    &server.base_url(),
                    "--commands",
                    cmds.to_str().unwrap(),
                    "--record",
                    &arg,
                ]),
                Some(2),
                "--record '{arg}'"
            );
            assert_eq!(server.simulate_hits(), 0);
            assert_eq!(fs::read_dir(&real_runs).unwrap().count(), 0);
        }
    }

    // 8. Integrity-valid bundle with unsupported `formatVersion` -> exit 2 (README:857).
    let bad_ver = clone_bundle("bad-version");
    let mut m: Value =
        serde_json::from_str(&fs::read_to_string(bad_ver.join("manifest.json")).unwrap()).unwrap();
    m["formatVersion"] = json!("simrun/99");
    fs::write(
        bad_ver.join("manifest.json"),
        format!("{}\n", serde_json::to_string_pretty(&m).unwrap()),
    )
    .unwrap();
    let sums_str: String = fs::read_dir(&bad_ver)
        .unwrap()
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_str()?.to_string();
            (n != "SHA256SUMS").then(|| (n, sha256_hex(&fs::read(e.path()).unwrap())))
        })
        .collect::<BTreeMap<_, _>>()
        .into_iter()
        .map(|(k, v)| format!("{v}  {k}\n"))
        .collect();
    fs::write(bad_ver.join("SHA256SUMS"), sums_str).unwrap();
    assert_eq!(
        Command::new(bin())
            .args(["simulate", "show", bad_ver.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
}

/// RR-03 (determinism across 2 reruns with volatile timestamps & ephemeral CID rotation),
/// RR-04 (DAR change adding a created contract + `--update` preserving original),
/// and RR-09 (`tau.base_event_cost` change detecting `cost.request` & `cost.total`).
#[test]
fn rr03_rr04_rr09_snapshot_rerun_determinism_diff_update_and_cost_change() {
    let ws = TempWorkspace::new("rr03-04-09");
    let runs_dir = ws.path().join("simruns");
    fs::create_dir_all(&runs_dir).unwrap();

    let mut initial = MockLedgerState::default_accepted(Some("snap-payload"));
    initial.rotate_ephemeral_cid = true;
    let input_val: Value =
        serde_json::from_str(&sample_commands_with_secret("snap-payload")).unwrap();
    let report_val = initial.simulate_response.clone();
    let traffic_v1 = json!({
        "baseEventCost": 2000,
        "freeConfirmationResponses": false,
        "readVsWriteScalingFactor": 200,
        "trafficControl": "on"
    });
    let orig_dar = "1111111111111111111111111111111111111111111111111111111111111111";

    let snap_bundle = write_snapshot_bundle(
        &runs_dir,
        "20261128T030000Z-deadbeef",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        &input_val,
        &report_val,
        &traffic_v1,
        &[orig_dar],
    );
    let orig_sums = fs::read(snap_bundle.join("SHA256SUMS")).unwrap();

    let server = MockLedgerServer::spawn(initial);

    // RR-03: Rerun twice — volatile `evalMicros`/`estimationTimestamp` & ephemeral CIDs differ each time,
    // yet semantic comparison returns `Same` and exit `0` both times!
    for round in 1..=2 {
        let out = Command::new(bin())
            .args([
                "simulate",
                "rerun",
                snap_bundle.to_str().unwrap(),
                "--url",
                &server.base_url(),
                "--format",
                "json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "RR-03 round {round} failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["status"], "same");
        assert_eq!(doc["diffs"].as_array().unwrap().len(), 0);
    }

    // RR-04: Simulate DAR change adding a second created contract + new DAR SHA-256.
    server.mutate(|st| {
        st.package_ids =
            vec!["2222222222222222222222222222222222222222222222222222222222222222".to_string()];
        st.simulate_response["created"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "contractId": "#sim-1",
                "templateId": "pkg2:Main:Bonus",
                "signatories": ["alice::1220abcd"],
                "observers": []
            }));
    });
    let diff_out = Command::new(bin())
        .args([
            "simulate",
            "rerun",
            snap_bundle.to_str().unwrap(),
            "--url",
            &server.base_url(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(diff_out.status.code(), Some(3), "RR-04 must exit 3");
    let diff_doc: Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert_eq!(diff_doc["status"], "diff");
    let diff_paths: Vec<&str> = diff_doc["diffs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["path"].as_str())
        .collect();
    assert!(
        diff_paths.iter().any(|p| p.starts_with("created")),
        "RR-04 must report `created` diff path, got: {diff_paths:?}"
    );
    let manifest_fields: Vec<&str> = diff_doc["manifestDiffs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["field"].as_str())
        .collect();
    assert!(
        manifest_fields.contains(&"darSha256"),
        "expected darSha256 in manifestDiffs: {manifest_fields:?}"
    );

    // RR-04 `--update`: writes a NEW `.simrun` bundle, leaves original untouched, exits 0.
    let upd_out = Command::new(bin())
        .args([
            "simulate",
            "rerun",
            snap_bundle.to_str().unwrap(),
            "--url",
            &server.base_url(),
            "--update",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        upd_out.status.code(),
        Some(0),
        "rerun --update failed: {}",
        String::from_utf8_lossy(&upd_out.stderr)
    );
    let upd_doc: Value = serde_json::from_slice(&upd_out.stdout).unwrap();
    assert_eq!(upd_doc["status"], "updated");
    let new_run_path = PathBuf::from(upd_doc["newRun"].as_str().unwrap());
    assert!(new_run_path.is_dir());
    assert_ne!(new_run_path, snap_bundle);
    assert_eq!(
        fs::read(snap_bundle.join("SHA256SUMS")).unwrap(),
        orig_sums,
        "original bundle must remain immutable after --update"
    );

    // RR-09: Restore created list and change only `tau.base_event_cost` (+3000) -> cost.request & cost.total diff.
    server.mutate(|st| {
        st.package_ids = vec![orig_dar.to_string()];
        st.simulate_response["created"]
            .as_array_mut()
            .unwrap()
            .truncate(1);
        st.simulate_response["cost"]["request"] = json!(6080);
        st.simulate_response["cost"]["total"] = json!(6500);
        st.simulate_response["diagnostics"]["traffic"]["baseEventCost"] = json!(5000);
    });
    let cost_out = Command::new(bin())
        .args([
            "simulate",
            "rerun",
            snap_bundle.to_str().unwrap(),
            "--url",
            &server.base_url(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(cost_out.status.code(), Some(3), "RR-09 must exit 3");
    let cost_doc: Value = serde_json::from_slice(&cost_out.stdout).unwrap();
    let cost_paths: Vec<&str> = cost_doc["diffs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["path"].as_str())
        .collect();
    assert!(
        cost_paths.contains(&"cost.request") && cost_paths.contains(&"cost.total"),
        "RR-09 must report cost.request and cost.total, got: {cost_paths:?}"
    );
    let mfields: Vec<&str> = cost_doc["manifestDiffs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["field"].as_str())
        .collect();
    assert!(
        mfields.contains(&"trafficParams"),
        "RR-09 should surface trafficParams manifest diff: {mfields:?}"
    );
}

/// RR-05 / RR-A5: Instance base-state change (`ledgerEnd` OR `acsDigest`) aborts with
/// `"base state changed"`, exit `2`, and ZERO `/_simulate` calls; redacted input also aborts with exit `2`.
#[test]
fn rr05_instance_base_state_guard_and_redacted_rerun_refusal() {
    let ws = TempWorkspace::new("rr05-base-guard");
    let cmds = ws.write_file("cmds.json", &sample_commands_with_secret("inst-secret"));
    let runs_inc = ws.path().join("runs-included");
    let runs_red = ws.path().join("runs-redacted");

    let server = MockLedgerServer::spawn(MockLedgerState::default_accepted(Some("inst-secret")));

    // Record included bundle at ledgerEnd=10.
    let rec_inc = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &server.base_url(),
            "--commands",
            cmds.to_str().unwrap(),
            "--record",
            runs_inc.to_str().unwrap(),
            "--include-payload",
        ])
        .output()
        .unwrap();
    assert_eq!(rec_inc.status.code(), Some(0));
    let bundle_inc = find_single_simrun_dir(&runs_inc);

    // Record default (redacted) bundle.
    let rec_red = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &server.base_url(),
            "--commands",
            cmds.to_str().unwrap(),
            "--record",
            runs_red.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(rec_red.status.code(), Some(0));
    let bundle_red = find_single_simrun_dir(&runs_red);

    // 1. Redacted bundle rerun MUST fail loudly with exit 2 and 0 HTTP hits.
    server.reset_hits();
    let red_out = Command::new(bin())
        .args([
            "simulate",
            "rerun",
            bundle_red.to_str().unwrap(),
            "--url",
            &server.base_url(),
        ])
        .output()
        .unwrap();
    assert_eq!(red_out.status.code(), Some(2));
    let red_err = String::from_utf8_lossy(&red_out.stderr);
    assert!(
        red_err.contains("--include-payload"),
        "expected --include-payload guidance, got: {red_err}"
    );
    assert_eq!(server.simulate_hits(), 0);
    assert_eq!(server.total_hits.load(Ordering::SeqCst), 0);

    // 2. Mutate ledgerEnd (10 -> 11) + ACS -> exit 2, "base state changed", 0 `/_simulate` hits!
    server.mutate(|st| {
        st.ledger_end = 11;
        st.active_contracts.as_array_mut().unwrap().push(json!({
            "contractEntry": {
                "JsActiveContract": {
                    "createdEvent": {
                        "contractId": "00newcontract",
                        "templateId": "pkg1:Main:Asset",
                        "signatories": ["alice::1220abcd"],
                        "observers": [],
                        "createArgument": { "amount": "999" },
                        "offset": 11
                    }
                }
            }
        }));
    });
    server.reset_hits();
    let rr05_out = Command::new(bin())
        .args([
            "simulate",
            "rerun",
            bundle_inc.to_str().unwrap(),
            "--url",
            &server.base_url(),
        ])
        .output()
        .unwrap();
    assert_eq!(rr05_out.status.code(), Some(2), "RR-05 must exit 2");
    let rr05_err = String::from_utf8_lossy(&rr05_out.stderr);
    assert!(
        rr05_err.contains("base state changed"),
        "RR-05 stderr must mention 'base state changed', got: {rr05_err}"
    );
    assert_eq!(
        server.simulate_hits(),
        0,
        "RR-05 MUST execute 0 /_simulate calls when base state changed"
    );

    // 3. Same ledgerEnd=10, but ACS digest changed -> still exit 2 and 0 `/_simulate` hits!
    server.mutate(|st| {
        st.ledger_end = 10;
    });
    server.reset_hits();
    let acs_out = Command::new(bin())
        .args([
            "simulate",
            "rerun",
            bundle_inc.to_str().unwrap(),
            "--url",
            &server.base_url(),
        ])
        .output()
        .unwrap();
    assert_eq!(acs_out.status.code(), Some(2));
    assert_eq!(server.simulate_hits(), 0);
}

/// RR-06 / RR-A6 / AC-SIM11-2: Default `--record` leaks ZERO occurrences of `SIMRUN-SECRET-<rand>`
/// anywhere in the bundle and scrubs bearer tokens from all files and errors.
#[test]
fn rr06_default_redaction_zero_secret_leaks_and_token_scrubbing() {
    let ws = TempWorkspace::new("rr06-redact");
    let secret = format!("SIMRUN-SECRET-{}", std::process::id());
    let bearer_secret = "SIMRUN-BEARER-TOKEN-88442211";
    let cmds = ws.write_file("cmds.json", &sample_commands_with_secret(&secret));
    let runs_dir = ws.path().join("simruns");

    let mut initial = MockLedgerState::default_accepted(Some(&secret));
    initial.simulate_response["trace"] = json!({
        "nodes": [
            { "path": "0", "createArgument": { "secret": secret }, "exerciseResult": { "out": secret } }
        ]
    });
    let server = MockLedgerServer::spawn(initial);

    let out = Command::new(bin())
        .env("SIMRUN_TEST_TOKEN", bearer_secret)
        .args([
            "simulate",
            "--url",
            &server.base_url(),
            "--token-env",
            "SIMRUN_TEST_TOKEN",
            "--commands",
            cmds.to_str().unwrap(),
            "--record",
            runs_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let bundle_dir = find_single_simrun_dir(&runs_dir);

    // Walk every single file in the bundle: 0 occurrences of secret AND 0 occurrences of bearer token!
    let mut file_count = 0usize;
    for entry in fs::read_dir(&bundle_dir).unwrap().flatten() {
        let raw = fs::read_to_string(entry.path()).unwrap();
        file_count += 1;
        assert!(
            !raw.contains(&secret),
            "RR-06 VIOLATION: secret leaked into {}",
            entry.path().display()
        );
        assert!(
            !raw.contains(bearer_secret),
            "bearer token leaked into {}",
            entry.path().display()
        );
    }
    assert!(
        file_count >= 5,
        "expected manifest/input/report/trace/SHA256SUMS"
    );

    let manifest: Value =
        serde_json::from_str(&fs::read_to_string(bundle_dir.join("manifest.json")).unwrap())
            .unwrap();
    assert_eq!(manifest["formatVersion"], "simrun/1");
    assert_eq!(manifest["payload"], "redacted");

    let input: Value =
        serde_json::from_str(&fs::read_to_string(bundle_dir.join("input.json")).unwrap()).unwrap();
    let hash = input["commands"][0]["CreateCommand"]["createArguments"]["redacted"]
        .as_str()
        .unwrap();
    assert_eq!(hash.len(), 64);
    assert!(hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    // Verify bearer token scrubbing on server error echoing the token.
    server.mutate(|st| {
        st.simulate_status = 401;
        st.simulate_response = json!({
            "code": "UNAUTHENTICATED",
            "cause": format!("bad token {bearer_secret}")
        });
    });
    let err_out = Command::new(bin())
        .env("SIMRUN_TEST_TOKEN", bearer_secret)
        .args([
            "simulate",
            "--url",
            &server.base_url(),
            "--token-env",
            "SIMRUN_TEST_TOKEN",
            "--commands",
            cmds.to_str().unwrap(),
            "--record",
            runs_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(err_out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&err_out.stderr);
    assert!(
        !stderr.contains(bearer_secret),
        "bearer token leaked in stderr: {stderr}"
    );
}

/// RR-07 / RR-A7 / AC-SIM11-3: Real child-process `SIGKILL` mid-write (`r = 30` iterations)
/// proves ZERO half-written `.simrun` runs appear in `simulate list`.
#[cfg(unix)]
#[test]
fn rr07_atomic_write_sigkill_30_iterations_zero_partial_runs() {
    let ws = TempWorkspace::new("rr07-sigkill");
    let cmds = ws.write_file("cmds.json", &sample_commands_with_secret("atomic"));
    let runs_dir = ws.path().join("simruns");
    fs::create_dir_all(&runs_dir).unwrap();

    let server = MockLedgerServer::spawn(MockLedgerState::default_accepted(Some("atomic")));

    let mut observed_tmp_stages = 0usize;
    for iter in 0..30u64 {
        let mut child = Command::new(bin())
            .env("CANTON_RS_SIMRUN_TEST_STAGE_DELAY_MS", "35")
            .args([
                "simulate",
                "--url",
                &server.base_url(),
                "--commands",
                cmds.to_str().unwrap(),
                "--record",
                runs_dir.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        // Wait until `.tmp-*` staging dir appears (up to 2s), then SIGKILL immediately mid-write!
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut saw_tmp = false;
        while std::time::Instant::now() < deadline {
            if fs::read_dir(&runs_dir).unwrap().flatten().any(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(".tmp-"))
            }) {
                saw_tmp = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        if saw_tmp {
            observed_tmp_stages += 1;
        }
        // SAFETY: `child.id()` is a live OS process spawned above; SIGKILL terminates it immediately.
        unsafe {
            libc::kill(child.id() as libc::pid_t, libc::SIGKILL);
        }
        let _ = child.wait();

        // `simulate list` MUST show 0 incomplete runs after EVERY single SIGKILL iteration!
        let list_out = Command::new(bin())
            .args([
                "simulate",
                "list",
                runs_dir.to_str().unwrap(),
                "--format",
                "json",
            ])
            .output()
            .unwrap();
        assert_eq!(list_out.status.code(), Some(0));
        let list_doc: Value = serde_json::from_slice(&list_out.stdout).unwrap();
        let runs = list_doc["runs"].as_array().unwrap();
        for run in runs {
            let id = run["id"].as_str().unwrap();
            let path = runs_dir.join(format!("{id}.simrun"));
            let show = Command::new(bin())
                .args(["simulate", "show", path.to_str().unwrap()])
                .output()
                .unwrap();
            assert_eq!(
                show.status.code(),
                Some(0),
                "iter {iter}: half-written bundle '{id}' leaked into simulate list!"
            );
        }
        // Clean up leftover `.tmp-*` directories so disk stays tidy while proving list ignored them.
        for entry in fs::read_dir(&runs_dir).unwrap().flatten() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(".tmp-"))
            {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }

    assert!(
        observed_tmp_stages >= 25,
        "expected SIGKILL to hit mid-staging in at least 25/30 iterations, hit {observed_tmp_stages}"
    );
}

/// CLI preflight guards & `simulate list` resilience against `.tmp*`, symlinks, and invalid dirs.
#[test]
fn cli_preflight_guards_and_list_ignores_noise() {
    let ws = TempWorkspace::new("preflight-list");
    let cmds = ws.write_file("cmds.json", &sample_commands_with_secret("x"));
    let runs_dir = ws.path().join("simruns");
    fs::create_dir_all(&runs_dir).unwrap();

    // Missing both subcommand and `--commands` -> exit 2 (EXIT_PREFLIGHT).
    let no_args = Command::new(bin()).args(["simulate"]).output().unwrap();
    assert_eq!(no_args.status.code(), Some(2));

    // `--url` + bare `--record` (no DIR, no --name/--state-dir) -> exit 2 (0 HTTP).
    let bad_rec = Command::new(bin())
        .args([
            "simulate",
            "--url",
            "http://127.0.0.1:1",
            "--commands",
            cmds.to_str().unwrap(),
            "--record",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_rec.status.code(), Some(2));

    // Populate noise in `runs_dir`: `.tmp-half.simrun`, invalid dir, plain file, symlink.
    fs::create_dir_all(runs_dir.join(".tmp-half.simrun")).unwrap();
    fs::write(runs_dir.join(".tmp-half.simrun/manifest.json"), b"{bad").unwrap();
    fs::create_dir_all(runs_dir.join("corrupt.simrun")).unwrap();
    fs::write(runs_dir.join("corrupt.simrun/manifest.json"), b"{}").unwrap();
    fs::write(runs_dir.join("not-a-dir.simrun"), b"file").unwrap();
    #[cfg(unix)]
    symlink(ws.path(), runs_dir.join("symlinked.simrun")).unwrap();

    let list_out = Command::new(bin())
        .args([
            "simulate",
            "list",
            runs_dir.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(list_out.status.code(), Some(0));
    let doc: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(doc["runs"].as_array().unwrap().len(), 0);
}

/// Instance-based `rerun` `Same` (text + json), `--record` flag ordering before `--commands`,
/// default `<state-dir>/simruns/` resolution, and text rendering of `show`/`list`.
#[test]
fn instance_rerun_same_and_record_flag_ordering_with_text_output() {
    let ws = TempWorkspace::new("inst-same-text");
    let cmds = ws.write_file("cmds.json", &sample_commands_with_secret("ok-payload"));
    let runs_dir = ws.path().join("explicit-runs");

    let server = MockLedgerServer::spawn(MockLedgerState::default_accepted(Some("ok-payload")));

    // Pass `--record <DIR>` BEFORE `--commands` and `--include-payload` to prove clap flag order safety.
    let rec = Command::new(bin())
        .args([
            "simulate",
            "--record",
            runs_dir.to_str().unwrap(),
            "--include-payload",
            "--commands",
            cmds.to_str().unwrap(),
            "--url",
            &server.base_url(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        rec.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&rec.stderr)
    );
    let bundle = find_single_simrun_dir(&runs_dir);

    // Instance-based rerun when base state is unchanged -> Same (exit 0) in text format.
    let rerun_text = Command::new(bin())
        .args([
            "simulate",
            "rerun",
            bundle.to_str().unwrap(),
            "--url",
            &server.base_url(),
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    assert_eq!(
        rerun_text.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&rerun_text.stderr)
    );
    let rerun_stdout = String::from_utf8(rerun_text.stdout).unwrap();
    assert!(rerun_stdout.contains("Status  : SAME"), "{rerun_stdout}");

    // `simulate list` and `simulate show` in text format.
    let list_text = Command::new(bin())
        .args(["simulate", "list", runs_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(list_text.status.code(), Some(0));
    let list_stdout = String::from_utf8(list_text.stdout).unwrap();
    assert!(list_stdout.contains("BASE_STATE") && list_stdout.contains("accepted"));

    let show_text = Command::new(bin())
        .args(["simulate", "show", bundle.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(show_text.status.code(), Some(0));
    let show_stdout = String::from_utf8(show_text.stdout).unwrap();
    assert!(show_stdout.contains("Outcome : ACCEPTED"));
}
