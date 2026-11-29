#![allow(clippy::unwrap_used, reason = "integration test")]
//! End-to-end black-box CLI tests for `S-SIM-003` + `S-SIM-004` (`canton-rs simulate`).
//!
//! Covers:
//! - Accepted simulation (`exit 0`, deterministic `BTreeMap` JSON, text summary, `Authorization` header).
//! - Rejected simulation (`exit 3`, official Canton error code/category/message).
//! - Synchronizer limit exceeded (`L1`/`L2` `verdict == "exceeds"` -> `exit 3`, very first line `WARNING:`).
//! - Unenforced traffic limit (`L2` `verdict == "not-enforced"` -> `exit 0`, zero warning).
//! - Forward-compatible optional `diagnostics` (`S-DIAG-001`) and minimal limit rows.
//! - Pre-HTTP local input validation (`exit 2`, zero HTTP requests sent).
//! - HTTP `401`/`403`/`500`/malformed-response/connection-refused (`exit 1`) and `400` (`exit 2`)
//!   with strict bearer-token redaction across stdout and stderr.
//! - Named instance registry (`S-DX-002`/`S-DX-003`) + loopback `--dev-auth` JWT discovery (`S-DX-007`).

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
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
            std::env::temp_dir().join(format!("crs-ssim003-{tag}-{}-{nanos}", std::process::id()));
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
struct CapturedRequest {
    method: String,
    path: String,
    authorization: Option<String>,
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
                let mut lines = head_str.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let mut authorization = None;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("authorization") {
                            authorization = Some(v.trim().to_string());
                        }
                    }
                }
                let body_slice = &raw[pos + 4..raw.len().min(pos + 4 + content_len)];
                let body: Value = serde_json::from_slice(body_slice).unwrap_or(Value::Null);
                captured_bg
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(CapturedRequest {
                        method,
                        path,
                        authorization,
                        body,
                    });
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

#[test]
fn accepted_ok_exit_0_text_and_json_deterministic_and_auth_header() {
    let ws = TempWorkspace::new("accepted-ok");
    let cmds_file = ws.write_file("cmds.json", &sample_commands_json());
    let env_secret = "SIM-TOKEN-SECRET-env-8841201";
    let file_secret = "SIM-TOKEN-SECRET-file-9930142";
    let tok_file = ws.write_file("admin.jwt", &format!("  {file_secret}\n\n"));

    // Deliberately return shuffled JSON keys to verify CLI canonical BTreeMap ordering.
    let raw_response = r##"{
        "views": [
            { "informees": ["alice::1220", "bob::1220"], "index": 0 }
        ],
        "transaction": { "zKey": "last", "aKey": "first" },
        "size": { "requestEnvelopeBytes": 1024, "envelopes": 1 },
        "outcome": "accepted",
        "limits": [
            { "verdict": "ok", "observed": 1024, "name": "max_request_size", "limit": 10485760, "id": "L1" }
        ],
        "error": null,
        "engine": { "steps": 1234, "evalMicros": 420 },
        "created": [
            {
                "templateId": "pkg1:Main:Asset",
                "signatories": ["alice::1220"],
                "observers": ["bob::1220"],
                "contractId": "#sim-0"
            }
        ],
        "cost": { "trafficControl": "on", "total": 3500, "response": 420, "request": 3080 },
        "archived": [
            { "templateId": "pkg1:Main:OldAsset", "contractId": "00deadbeef" }
        ]
    }"##
    .to_string();

    let server = MockSimulateServer::spawn(200, "OK", raw_response);
    let url = server.base_url();

    // Run 1: --commands <file>, --token-env, --format json
    let run1 = Command::new(bin())
        .env("SIM_TEST_ADMIN_JWT", env_secret)
        .args([
            "simulate",
            "--url",
            &url,
            "--token-env",
            "SIM_TEST_ADMIN_JWT",
            "--commands",
            &cmds_file.display().to_string(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();

    // Run 2: --commands - (stdin), --token-file (with whitespace/newlines), --format json
    let mut child = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &url,
            "--token-file",
            &tok_file.display().to_string(),
            "--commands",
            "-",
            "--format",
            "json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(sample_commands_json().as_bytes())
        .unwrap();
    let run2 = child.wait_with_output().unwrap();

    // Run 3: --format text
    let run_text = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &url,
            "--token-file",
            &tok_file.display().to_string(),
            "--commands",
            &cmds_file.display().to_string(),
            "--format",
            "text",
        ])
        .output()
        .unwrap();

    assert_eq!(
        run1.status.code(),
        Some(0),
        "expected exit 0\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run1.stdout),
        String::from_utf8_lossy(&run1.stderr)
    );
    assert_eq!(run2.status.code(), Some(0));
    assert_eq!(run_text.status.code(), Some(0));
    assert!(run1.stderr.is_empty());
    assert!(run2.stderr.is_empty());
    assert!(run_text.stderr.is_empty());

    // Deterministic byte-identical JSON across file & stdin runs.
    assert_eq!(sha256_bytes(&run1.stdout), sha256_bytes(&run2.stdout));
    let json_str = String::from_utf8_lossy(&run1.stdout);
    assert!(
        json_str.find("\"archived\"").unwrap() < json_str.find("\"cost\"").unwrap()
            && json_str.find("\"cost\"").unwrap() < json_str.find("\"views\"").unwrap(),
        "top-level JSON keys must follow BTreeMap order:\n{json_str}"
    );
    assert!(
        json_str.find("\"aKey\"").unwrap() < json_str.find("\"zKey\"").unwrap(),
        "nested transaction JSON keys must follow BTreeMap order:\n{json_str}"
    );
    assert!(!json_str.contains(env_secret));
    assert!(!String::from_utf8_lossy(&run2.stdout).contains(file_secret));

    let text = String::from_utf8_lossy(&run_text.stdout);
    assert!(!text.contains("WARNING:"), "unexpected warning:\n{text}");
    assert!(text.starts_with("Outcome : ACCEPTED\n"), "{text}");
    assert!(text.contains("Created : 1"), "{text}");
    assert!(text.contains("Archived: 1"), "{text}");
    assert!(text.contains("Views   : 1"), "{text}");
    assert!(
        text.contains("Cost    : request=3080 response=420 total=3500 (trafficControl: on)"),
        "{text}"
    );
    assert!(
        text.contains("Size    : requestEnvelopeBytes=1024 envelopes=1"),
        "{text}"
    );
    assert!(
        text.contains("Engine  : steps=1234 evalMicros=420"),
        "{text}"
    );
    assert!(text.contains("L1  max_request_size"), "{text}");
    assert!(text.contains("verdict=ok"), "{text}");
    assert!(!text.contains(file_secret));

    let reqs = server.take_requests();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].method, "POST");
    assert_eq!(reqs[0].path, "/_simulate");
    assert_eq!(
        reqs[0].authorization.as_deref(),
        Some(format!("Bearer {env_secret}").as_str())
    );
    assert_eq!(
        reqs[1].authorization.as_deref(),
        Some(format!("Bearer {file_secret}").as_str())
    );
    assert_eq!(reqs[0].body["actAs"], json!(["alice::1220"]));
    assert_eq!(reqs[1].body["actAs"], json!(["alice::1220"]));
}

#[test]
fn rejected_exit_3_shows_official_code_and_category() {
    let ws = TempWorkspace::new("rejected");
    let cmds_file = ws.write_file("cmds.json", &sample_commands_json());

    let payload = json!({
        "outcome": "rejected",
        "error": {
            "code": "DAML_AUTHORIZATION_ERROR",
            "category": 11,
            "message": "Missing authorization from bob::1220"
        },
        "transaction": null,
        "created": [],
        "archived": [],
        "views": [],
        "cost": null,
        "size": { "requestEnvelopeBytes": 0, "envelopes": 0 },
        "engine": { "steps": 95, "evalMicros": 77 },
        "limits": []
    });
    let server = MockSimulateServer::spawn(200, "OK", payload.to_string());
    let url = server.base_url();

    let out_text = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &url,
            "--commands",
            &cmds_file.display().to_string(),
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    let out_json = Command::new(bin())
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

    assert_eq!(out_text.status.code(), Some(3));
    assert_eq!(out_json.status.code(), Some(3));
    assert!(
        out_json.stderr.is_empty(),
        "json mode exit 3 must keep stderr clean"
    );

    let text = String::from_utf8_lossy(&out_text.stdout);
    assert!(!text.contains("WARNING:"), "{text}");
    assert!(text.contains("Outcome : REJECTED"), "{text}");
    assert!(text.contains("DAML_AUTHORIZATION_ERROR"), "{text}");
    assert!(text.contains("category=11"), "{text}");
    assert!(
        text.contains("Missing authorization from bob::1220"),
        "{text}"
    );
    assert!(text.contains("Cost    : none"), "{text}");

    let parsed: Value = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(parsed["outcome"], "rejected");
    assert_eq!(parsed["error"]["code"], "DAML_AUTHORIZATION_ERROR");
    assert_eq!(parsed["error"]["category"], 11);
}

#[test]
fn accepted_l1_and_l2_exceeds_exit_3_and_first_line_starts_with_warning() {
    let ws = TempWorkspace::new("limits-exceeds");
    let cmds_file = ws.write_file("cmds.json", &sample_commands_json());

    let payload_l1 = json!({
        "outcome": "accepted",
        "error": null,
        "transaction": { "events": [] },
        "created": [],
        "archived": [],
        "views": [],
        "cost": { "request": 400, "response": 100, "total": 500, "trafficControl": "on" },
        "size": { "requestEnvelopeBytes": 2048, "envelopes": 1 },
        "engine": { "steps": 300, "evalMicros": 90 },
        "limits": [
            { "id": "L1", "name": "max_request_size", "limit": 1024, "observed": 2048, "verdict": "exceeds" },
            { "id": "L2", "name": "traffic_balance", "limit": 1000, "observed": 500, "verdict": "ok" }
        ]
    });
    let server_l1 = MockSimulateServer::spawn(200, "OK", payload_l1.to_string());

    let out_text = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &server_l1.base_url(),
            "--commands",
            &cmds_file.display().to_string(),
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    let out_json = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &server_l1.base_url(),
            "--commands",
            &cmds_file.display().to_string(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();

    assert_eq!(out_text.status.code(), Some(3));
    assert_eq!(out_json.status.code(), Some(3));
    assert!(out_json.stderr.is_empty());

    let text = String::from_utf8_lossy(&out_text.stdout);
    let first_line = text.lines().next().unwrap_or("");
    assert!(
        first_line.starts_with("WARNING: synchronizer limit exceeded:"),
        "VERY FIRST LINE must start with WARNING:, got: {first_line}\nfull:\n{text}"
    );
    assert!(
        first_line.contains("L1") && first_line.contains("2048") && first_line.contains("1024"),
        "warning line must include L1 details: {first_line}"
    );
    assert!(text.contains("Outcome : ACCEPTED"), "{text}");

    let parsed: Value = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(parsed["outcome"], "accepted");
    assert_eq!(parsed["limits"][0]["verdict"], "exceeds");

    // Both L1 and L2 exceed -> both reported on first WARNING line, exit 3.
    let payload_both = json!({
        "outcome": "accepted",
        "error": null,
        "transaction": null,
        "created": [],
        "archived": [],
        "views": [],
        "cost": { "request": 400, "response": 200, "total": 600, "trafficControl": "on" },
        "size": { "requestEnvelopeBytes": 2048, "envelopes": 1 },
        "engine": { "steps": 300, "evalMicros": 90 },
        "limits": [
            { "id": "L1", "limit": 1024, "observed": 2048, "verdict": "exceeds" },
            { "id": "L2", "name": "traffic_balance", "limit": 100, "observed": 600, "verdict": "exceeds" }
        ]
    });
    let server_both = MockSimulateServer::spawn(200, "OK", payload_both.to_string());
    let out_both = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &server_both.base_url(),
            "--commands",
            &cmds_file.display().to_string(),
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    assert_eq!(out_both.status.code(), Some(3));
    let both_text = String::from_utf8_lossy(&out_both.stdout);
    let both_first = both_text.lines().next().unwrap_or("");
    assert!(both_first.starts_with("WARNING: synchronizer limit exceeded:"));
    assert!(
        both_first.contains("L1") && both_first.contains("L2"),
        "{both_first}"
    );
}

#[test]
fn accepted_l2_not_enforced_exit_0_without_warning_and_forward_compat_diagnostics() {
    let ws = TempWorkspace::new("not-enforced");
    let cmds_file = ws.write_file("cmds.json", &sample_commands_json());

    let payload = json!({
        "outcome": "accepted",
        "error": null,
        "transaction": { "events": [] },
        "created": [],
        "archived": [],
        "views": [],
        "cost": { "request": 0, "response": 0, "total": 0, "trafficControl": "off" },
        "size": { "requestEnvelopeBytes": 512, "envelopes": 1 },
        "engine": { "steps": 150, "evalMicros": 40 },
        "limits": [
            { "id": "L1", "limit": 10485760, "observed": 512, "verdict": "ok" },
            { "id": "L2", "name": "traffic_balance", "limit": 0, "observed": 999999, "verdict": "not-enforced" }
        ],
        "diagnostics": {
            "zNote": "second",
            "aNote": "first"
        }
    });
    let server = MockSimulateServer::spawn(200, "OK", payload.to_string());

    let out_text = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &server.base_url(),
            "--commands",
            &cmds_file.display().to_string(),
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    let out_json = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &server.base_url(),
            "--commands",
            &cmds_file.display().to_string(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();

    assert_eq!(out_text.status.code(), Some(0));
    assert_eq!(out_json.status.code(), Some(0));
    assert!(out_text.stderr.is_empty());
    assert!(out_json.stderr.is_empty());

    let text = String::from_utf8_lossy(&out_text.stdout);
    assert!(
        !text.contains("WARNING:"),
        "not-enforced must NEVER emit WARNING:\n{text}"
    );
    assert!(text.starts_with("Outcome : ACCEPTED\n"), "{text}");
    assert!(text.contains("verdict=not-enforced"), "{text}");
    assert!(text.contains("Diagnostics:"), "{text}");

    let json_text = String::from_utf8_lossy(&out_json.stdout);
    assert!(
        json_text.find("\"aNote\"").unwrap() < json_text.find("\"zNote\"").unwrap(),
        "diagnostics keys must be BTreeMap-sorted:\n{json_text}"
    );
    let parsed: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed["limits"][1]["verdict"], "not-enforced");
    assert_eq!(parsed["diagnostics"]["aNote"], "first");
}

#[test]
fn invalid_local_inputs_exit_2_without_sending_any_http_request() {
    let ws = TempWorkspace::new("invalid-inputs");
    let valid_cmds = ws.write_file("valid.json", &sample_commands_json());
    let malformed = ws.write_file("bad.json", "{not valid json");
    let array_json = ws.write_file("array.json", "[1, 2, 3]");
    let number_json = ws.write_file("number.json", "123");
    let string_json = ws.write_file("string.json", "\"hello\"");
    let null_json = ws.write_file("null.json", "null");
    let bool_json = ws.write_file("bool.json", "true");
    let tok_file = ws.write_file("tok.txt", "dummy-token\n");
    let missing_cmds = ws.path().join("does-not-exist.json");
    let missing_tok = ws.path().join("missing-tok.txt");
    let empty_cwd = ws.path().join("empty-cwd");
    let empty_xdg = ws.path().join("empty-xdg");
    fs::create_dir_all(&empty_cwd).unwrap();
    fs::create_dir_all(&empty_xdg).unwrap();

    let server = MockSimulateServer::spawn(200, "OK", "{}".to_string());
    let url = server.base_url();

    // 1. Missing file, malformed JSON, and every non-object JSON type -> exit 2
    for bad_path in [
        &missing_cmds,
        &malformed,
        &array_json,
        &number_json,
        &string_json,
        &null_json,
        &bool_json,
    ] {
        let out = Command::new(bin())
            .args([
                "simulate",
                "--url",
                &url,
                "--commands",
                &bad_path.display().to_string(),
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {}\nstdout: {}\nstderr: {}",
            bad_path.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
    }

    // 2. Empty stdin and non-object stdin -> exit 2
    for stdin_bytes in [b"".as_slice(), b"   ", b"[]", b"{bad"] {
        let mut child = Command::new(bin())
            .args(["simulate", "--url", &url, "--commands", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(stdin_bytes).unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for stdin {:?}",
            String::from_utf8_lossy(stdin_bytes)
        );
        assert!(out.stdout.is_empty());
    }

    // 3. Invalid token flags (--token-file + --token-env, unset env, missing file) -> exit 2
    let out_both_tok = Command::new(bin())
        .env("SIM_BOTH_TOK", "tok-val")
        .args([
            "simulate",
            "--url",
            &url,
            "--token-env",
            "SIM_BOTH_TOK",
            "--token-file",
            &tok_file.display().to_string(),
            "--commands",
            &valid_cmds.display().to_string(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_both_tok.status.code(), Some(2));

    let out_unset_env = Command::new(bin())
        .env_remove("SIM_UNSET_TOKEN_VAR_999")
        .args([
            "simulate",
            "--url",
            &url,
            "--token-env",
            "SIM_UNSET_TOKEN_VAR_999",
            "--commands",
            &valid_cmds.display().to_string(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_unset_env.status.code(), Some(2));

    let out_missing_tok = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &url,
            "--token-file",
            &missing_tok.display().to_string(),
            "--commands",
            &valid_cmds.display().to_string(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_missing_tok.status.code(), Some(2));

    // 4. Missing --name and --url when no default instance exists -> exit 2
    let out_no_target = Command::new(bin())
        .current_dir(&empty_cwd)
        .env("XDG_STATE_HOME", &empty_xdg)
        .args(["simulate", "--commands", &valid_cmds.display().to_string()])
        .output()
        .unwrap();
    assert_eq!(
        out_no_target.status.code(),
        Some(2),
        "missing target without default instance must exit 2\nstderr: {}",
        String::from_utf8_lossy(&out_no_target.stderr)
    );

    // 5. Nonexistent named instance -> exit 2
    let out_bad_name = Command::new(bin())
        .env("XDG_STATE_HOME", &empty_xdg)
        .args([
            "simulate",
            "--name",
            "no-such-instance",
            "--commands",
            &valid_cmds.display().to_string(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_bad_name.status.code(), Some(2));

    // 6. Invalid --url scheme -> exit 2
    let out_bad_url = Command::new(bin())
        .args([
            "simulate",
            "--url",
            "https://127.0.0.1:7575",
            "--commands",
            &valid_cmds.display().to_string(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_bad_url.status.code(), Some(2));

    // 7. Missing required --commands arg (clap exit 2)
    let out_no_cmds = Command::new(bin())
        .args(["simulate", "--url", &url])
        .output()
        .unwrap();
    assert_eq!(out_no_cmds.status.code(), Some(2));

    // CRITICAL: Zero HTTP requests must have reached the mock server.
    assert_eq!(
        server.hit_count(),
        0,
        "local input failures must NEVER send HTTP requests"
    );
}

#[test]
fn server_errors_and_malformed_response_exit_1_and_never_leak_token() {
    let ws = TempWorkspace::new("server-errors");
    let cmds_file = ws.write_file("cmds.json", &sample_commands_json());
    let secret = "SIM-TOKEN-SECRET-adversarial-7719402";

    // 401, 403, 500 echoing the bearer token -> exit 1, zero token leaks in stdout or stderr.
    for (status, reason, code) in [
        (401u16, "Unauthorized", "UNAUTHENTICATED"),
        (403u16, "Forbidden", "PERMISSION_DENIED"),
        (500u16, "Internal Server Error", "INTERNAL"),
    ] {
        let body = json!({
            "code": code,
            "cause": format!("denied bearer token {secret} during simulation")
        });
        let server = MockSimulateServer::spawn(status, reason, body.to_string());
        let out = Command::new(bin())
            .env("SIM_ERR_SECRET_TOK", secret)
            .args([
                "simulate",
                "--url",
                &server.base_url(),
                "--token-env",
                "SIM_ERR_SECRET_TOK",
                "--commands",
                &cmds_file.display().to_string(),
                "--format",
                "json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "HTTP {status} must exit 1\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stdout.is_empty(), "HTTP {status} must not write stdout");
        assert!(stderr.contains(&status.to_string()), "{stderr}");
        assert!(
            !stdout.contains(secret) && !stderr.contains(secret),
            "bearer token leaked on HTTP {status}: stderr={stderr}"
        );
    }

    // HTTP 400 (invalid request payload rejected by server, e.g. K-07 bad hints) -> exit 2, scrubbed.
    let server_400 = MockSimulateServer::spawn(
        400,
        "Bad Request",
        json!({
            "code": "INVALID_ARGUMENT",
            "cause": format!("bad estimateTrafficCost for {secret}")
        })
        .to_string(),
    );
    let out_400 = Command::new(bin())
        .env("SIM_ERR_SECRET_TOK", secret)
        .args([
            "simulate",
            "--url",
            &server_400.base_url(),
            "--token-env",
            "SIM_ERR_SECRET_TOK",
            "--commands",
            &cmds_file.display().to_string(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_400.status.code(), Some(2));
    assert!(out_400.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out_400.stderr).contains(secret));

    // HTTP 200 with malformed non-JSON body echoing secret -> exit 1, scrubbed.
    let server_bad_json =
        MockSimulateServer::spawn(200, "OK", format!("<html>not json {secret}</html>"));
    let out_bad_json = Command::new(bin())
        .env("SIM_ERR_SECRET_TOK", secret)
        .args([
            "simulate",
            "--url",
            &server_bad_json.base_url(),
            "--token-env",
            "SIM_ERR_SECRET_TOK",
            "--commands",
            &cmds_file.display().to_string(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_bad_json.status.code(), Some(1));
    assert!(out_bad_json.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out_bad_json.stderr).contains(secret));

    // HTTP 200 with JSON missing required SimulationReport fields -> exit 1, scrubbed.
    let server_bad_schema =
        MockSimulateServer::spawn(200, "OK", json!({ "unexpected": secret }).to_string());
    let out_bad_schema = Command::new(bin())
        .env("SIM_ERR_SECRET_TOK", secret)
        .args([
            "simulate",
            "--url",
            &server_bad_schema.base_url(),
            "--token-env",
            "SIM_ERR_SECRET_TOK",
            "--commands",
            &cmds_file.display().to_string(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_bad_schema.status.code(), Some(1));
    assert!(out_bad_schema.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out_bad_schema.stderr).contains(secret));

    // Closed port (connection refused) -> exit 1, zero token leaks.
    let closed_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    let out_conn = Command::new(bin())
        .env("SIM_ERR_SECRET_TOK", secret)
        .args([
            "simulate",
            "--url",
            &format!("http://127.0.0.1:{closed_port}"),
            "--token-env",
            "SIM_ERR_SECRET_TOK",
            "--commands",
            &cmds_file.display().to_string(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_conn.status.code(), Some(1));
    assert!(out_conn.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out_conn.stderr).contains(secret));
}

#[test]
fn instance_registry_and_loopback_dev_auth_discovery_sends_admin_jwt() {
    let ws = TempWorkspace::new("registry-dev-auth");
    let cmds_file = ws.write_file("cmds.json", &sample_commands_json());

    let accepted = json!({
        "outcome": "accepted",
        "error": null,
        "transaction": { "events": [] },
        "created": [],
        "archived": [],
        "views": [],
        "cost": { "request": 0, "response": 0, "total": 0, "trafficControl": "off" },
        "size": { "requestEnvelopeBytes": 128, "envelopes": 1 },
        "engine": { "steps": 42, "evalMicros": 12 },
        "limits": [
            { "id": "L1", "name": "max_request_size", "limit": 10485760, "observed": 128, "verdict": "ok" }
        ]
    });
    let server = MockSimulateServer::spawn(200, "OK", accepted.to_string());
    let base_url = server.base_url();

    // Create a minimal synthetic named instance under XDG_STATE_HOME/canton-rs/instances/simdemo.
    let xdg = ws.path().join("xdg");
    let inst_dir = xdg.join("canton-rs/instances/simdemo");
    fs::create_dir_all(inst_dir.join("participant1")).unwrap();
    let dev_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    fs::write(inst_dir.join("dev-jwt.key"), format!("{dev_key}\n")).unwrap();
    fs::write(
        inst_dir.join("participant1/participant-id"),
        "PAR::participant1::1220deadbeef\n",
    )
    .unwrap();
    fs::write(
        inst_dir.join("localnet-status.json"),
        json!({
            "pid": std::process::id(),
            "instance": "simdemo",
            "endpoints": [
                {
                    "label": "participant1.json",
                    "url": base_url,
                    "role": "participant"
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        inst_dir.join("daemon.recipe.json"),
        json!({
            "schema": "canton-rs.daemon-recipe/1",
            "mode": "manifest",
            "manifest_file": "canton-daemon.yaml",
            "launch_cwd": ws.path().display().to_string(),
            "instance_name": "simdemo",
            "port_offset": 0,
            "state_in_files": true,
            "dev_auth": true,
            "bind": "127.0.0.1",
            "bind_addresses": ["127.0.0.1"],
            "metrics_port": null,
            "metrics_bind": "127.0.0.1",
            "services": [
                {
                    "name": "participant1",
                    "role": "participant",
                    "state_dir_rel": "participant1",
                    "storage_kind": "memory"
                }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let out = Command::new(bin())
        .env("XDG_STATE_HOME", &xdg)
        .args([
            "simulate",
            "--name",
            "simdemo",
            "--participant",
            "participant1",
            "--commands",
            &cmds_file.display().to_string(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "expected exit 0 via registry + dev-auth\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.is_empty());
    assert!(!stdout.contains(dev_key) && !stderr.contains(dev_key));

    let reqs = server.take_requests();
    let sim_reqs: Vec<_> = reqs.iter().filter(|r| r.path == "/_simulate").collect();
    assert_eq!(
        sim_reqs.len(),
        1,
        "expected 1 POST /_simulate request, got: {reqs:?}"
    );
    assert_eq!(sim_reqs[0].method, "POST");
    let auth_hdr = sim_reqs[0]
        .authorization
        .as_deref()
        .expect("dev-auth should auto-mint Authorization header");
    let jwt = auth_hdr
        .strip_prefix("Bearer ")
        .expect("expected Bearer prefix");
    assert_eq!(
        jwt.split('.').count(),
        3,
        "auto-minted token must be a 3-segment JWT: {jwt}"
    );
    assert!(!stdout.contains(jwt) && !stderr.contains(jwt));
}
