#![allow(clippy::unwrap_used, reason = "integration test")]
//! End-to-end black-box CLI tests for `S-DIAG-004` (`canton-rs daemon doctor --check-routing`).
//!
//! Covers `DG4-05a`, `DG4-05b`, and `DG4-05c` using ephemeral `127.0.0.1:0` mock HTTP servers.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::Command;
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

#[derive(Clone, Debug)]
struct CapturedRequest {
    method: String,
    path: String,
    authorization: Option<String>,
    body: Value,
}

struct MockRoutingServer {
    addr: SocketAddr,
    captured: Arc<Mutex<Vec<CapturedRequest>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockRoutingServer {
    fn spawn(
        status_code: u16,
        status_text: &'static str,
        response_body: String,
        max_reqs: usize,
    ) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(
            !PROTECTED_HUB_PORTS.contains(&addr.port()),
            "mock server must never bind protected hub port {}",
            addr.port()
        );
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_bg = Arc::clone(&captured);

        let handle = thread::spawn(move || {
            for _ in 0..max_reqs {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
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
            }
        });

        Self {
            addr,
            captured,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    fn take_requests(&self) -> Vec<CapturedRequest> {
        self.captured
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl Drop for MockRoutingServer {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn dg4_05a_routable_true_exit_0_json_and_text() {
    let payload = json!({
        "routing": {
            "routable": true,
            "officialErrorCode": null,
            "officialGrpcCode": null,
            "officialErrorCategory": null,
            "localParticipantId": "PAR::p1::1220aaaa",
            "connectedSynchronizers": ["syncA::1220sync::37-0"],
            "commonAdmissibleSynchronizers": ["syncA::1220sync::37-0"],
            "validSubmitters": ["alice::1220a", "bob::1220b"],
            "failingSubmitters": [],
            "remediationHints": []
        }
    });
    let server = MockRoutingServer::spawn(200, "OK", payload.to_string(), 3);
    let url = server.base_url();

    let run1 = Command::new(bin())
        .args([
            "daemon",
            "doctor",
            "--check-routing",
            "--url",
            &url,
            "--act-as",
            "alice::1220a,bob::1220b",
            "--read-as",
            "auditor::1220r",
            "--informees",
            "observer::1220o",
            "--synchronizer",
            "syncA::1220sync::37-0",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    let run2 = Command::new(bin())
        .args([
            "daemon",
            "doctor",
            "--check-routing",
            "--url",
            &url,
            "--act-as",
            "alice::1220a",
            "--act-as",
            "bob::1220b",
            "--read-as",
            "auditor::1220r",
            "--informees",
            "observer::1220o",
            "--synchronizer",
            "syncA::1220sync::37-0",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    let text_run = Command::new(bin())
        .args([
            "daemon",
            "doctor",
            "--check-routing",
            "--url",
            &url,
            "--act-as",
            "alice::1220a,bob::1220b",
            "--format",
            "text",
        ])
        .output()
        .unwrap();

    assert_eq!(
        run1.status.code(),
        Some(0),
        "expected exit=0\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run1.stdout),
        String::from_utf8_lossy(&run1.stderr)
    );
    assert_eq!(run2.status.code(), Some(0));
    assert_eq!(text_run.status.code(), Some(0));
    assert!(
        run1.stderr.is_empty(),
        "expected clean stderr on exit 0, got: {}",
        String::from_utf8_lossy(&run1.stderr)
    );

    // Byte-for-byte deterministic JSON output across runs.
    assert_eq!(sha256_bytes(&run1.stdout), sha256_bytes(&run2.stdout));

    let parsed: Value = serde_json::from_slice(&run1.stdout).unwrap();
    assert_eq!(parsed["routing"]["routable"], true);
    assert_eq!(parsed["routing"]["localParticipantId"], "PAR::p1::1220aaaa");
    assert_eq!(
        parsed["routing"]["validSubmitters"],
        json!(["alice::1220a", "bob::1220b"])
    );
    assert_eq!(parsed["routing"]["failingSubmitters"], json!([]));

    let text = String::from_utf8_lossy(&text_run.stdout);
    assert!(text.contains("routable=true"), "{text}");
    assert!(text.contains("[OK  ] alice::1220a"), "{text}");
    assert!(text.contains("[OK  ] bob::1220b"), "{text}");
    assert!(text.contains("Failing Submitters (0):"), "{text}");

    let reqs = server.take_requests();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].method, "POST");
    assert_eq!(reqs[0].path, "/_diagnose/routing");
    assert_eq!(reqs[0].body["actAs"], json!(["alice::1220a", "bob::1220b"]));
    assert_eq!(reqs[0].body["readAs"], json!(["auditor::1220r"]));
    assert_eq!(reqs[0].body["informees"], json!(["observer::1220o"]));
    assert_eq!(
        reqs[0].body["prescribedSynchronizerId"],
        "syncA::1220sync::37-0"
    );
    assert_eq!(reqs[1].body["actAs"], json!(["alice::1220a", "bob::1220b"]));
    assert!(reqs[2].body["prescribedSynchronizerId"].is_null());
}

#[test]
fn dg4_05b_routable_false_exit_3_json_and_text() {
    // Deliberately return unsorted lists from the mock to verify CLI canonicalization & determinism.
    let raw_response = r#"{
        "routing": {
            "remediationHints": [
                "Submit from a participant with SUBMISSION permission for all actAs parties, use Interactive Submission for external/multi-hosted parties, or demote non-authorizing signatories to observers."
            ],
            "failingSubmitters": [
                {
                    "party": "depositor::1220dep",
                    "reason": "INSUFFICIENT_PERMISSION",
                    "localPermission": "CONFIRMATION",
                    "threshold": 1,
                    "hostedBy": [
                        { "participantId": "PAR::p3::1220p3", "permission": "SUBMISSION" },
                        { "participantId": "PAR::p1::1220p1", "permission": "CONFIRMATION" }
                    ],
                    "synchronizerId": "syncA::1220sync::37-0"
                },
                {
                    "party": "beneficiary::1220ben",
                    "reason": "HOSTED_ON_OTHER_PARTICIPANT",
                    "localPermission": null,
                    "threshold": 1,
                    "hostedBy": [
                        { "participantId": "PAR::p2::1220p2", "permission": "SUBMISSION" }
                    ],
                    "synchronizerId": "syncA::1220sync::37-0"
                }
            ],
            "validSubmitters": ["bank::1220bank"],
            "commonAdmissibleSynchronizers": [],
            "connectedSynchronizers": ["syncA::1220sync::37-0"],
            "localParticipantId": "PAR::p1::1220p1",
            "officialErrorCategory": 11,
            "officialGrpcCode": 5,
            "officialErrorCode": "NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT",
            "routable": false
        }
    }"#
    .to_string();

    let server = MockRoutingServer::spawn(200, "OK", raw_response, 3);
    let url = server.base_url();

    let json1 = Command::new(bin())
        .args([
            "daemon",
            "doctor",
            "--check-routing",
            "--url",
            &url,
            "--act-as",
            "bank::1220bank,beneficiary::1220ben,depositor::1220dep",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    let json2 = Command::new(bin())
        .args([
            "daemon",
            "doctor",
            "--check-routing",
            "--url",
            &url,
            "--act-as",
            "bank::1220bank,beneficiary::1220ben,depositor::1220dep",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    let text_out = Command::new(bin())
        .args([
            "daemon",
            "doctor",
            "--check-routing",
            "--url",
            &url,
            "--act-as",
            "bank::1220bank,beneficiary::1220ben,depositor::1220dep",
            "--format",
            "text",
        ])
        .output()
        .unwrap();

    // Exit code 3 (`EXIT_MISMATCH`) with pure JSON stdout and empty stderr (`DG4-05`).
    assert_eq!(
        json1.status.code(),
        Some(3),
        "expected exit=3 for routable=false\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&json1.stdout),
        String::from_utf8_lossy(&json1.stderr)
    );
    assert_eq!(json2.status.code(), Some(3));
    assert_eq!(text_out.status.code(), Some(3));
    assert!(
        json1.stderr.is_empty(),
        "JSON mode on exit 3 must not pollute stderr: {}",
        String::from_utf8_lossy(&json1.stderr)
    );
    assert_eq!(sha256_bytes(&json1.stdout), sha256_bytes(&json2.stdout));

    let doc: Value = serde_json::from_slice(&json1.stdout).unwrap();
    let routing = &doc["routing"];
    assert_eq!(routing["routable"], false);
    assert_eq!(
        routing["officialErrorCode"],
        "NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT"
    );
    assert_eq!(routing["officialGrpcCode"], 5);
    assert_eq!(routing["officialErrorCategory"], 11);
    assert_eq!(routing["validSubmitters"], json!(["bank::1220bank"]));
    let failing = routing["failingSubmitters"].as_array().unwrap();
    assert_eq!(failing.len(), 2);
    assert_eq!(failing[0]["party"], "beneficiary::1220ben");
    assert_eq!(failing[0]["reason"], "HOSTED_ON_OTHER_PARTICIPANT");
    assert!(failing[0]["localPermission"].is_null());
    assert_eq!(failing[0]["threshold"], 1);
    assert_eq!(
        failing[0]["hostedBy"][0]["participantId"],
        "PAR::p2::1220p2"
    );
    assert_eq!(failing[1]["party"], "depositor::1220dep");
    assert_eq!(failing[1]["reason"], "INSUFFICIENT_PERMISSION");
    assert_eq!(failing[1]["localPermission"], "CONFIRMATION");
    assert_eq!(
        failing[1]["hostedBy"][0]["participantId"],
        "PAR::p1::1220p1"
    );
    assert_eq!(
        failing[1]["hostedBy"][1]["participantId"],
        "PAR::p3::1220p3"
    );

    let text = String::from_utf8_lossy(&text_out.stdout);
    assert!(text.contains("routable=false"), "{text}");
    assert!(
        text.contains("NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT"),
        "{text}"
    );
    assert!(text.contains("[OK  ] bank::1220bank"), "{text}");
    assert!(text.contains("[FAIL] beneficiary::1220ben"), "{text}");
    assert!(text.contains("HOSTED_ON_OTHER_PARTICIPANT"), "{text}");
    assert!(text.contains("PAR::p2::1220p2 (SUBMISSION)"), "{text}");
    assert!(text.contains("[FAIL] depositor::1220dep"), "{text}");
    assert!(text.contains("INSUFFICIENT_PERMISSION"), "{text}");
    assert!(text.contains("CONFIRMATION"), "{text}");
    assert!(text.contains("PAR::p3::1220p3 (SUBMISSION)"), "{text}");
    assert!(text.contains("Remediation Hints:"), "{text}");
    assert!(text.contains("Interactive Submission"), "{text}");
}

#[test]
fn dg4_05c_token_forwarding_no_leak_and_preflight_errors() {
    let secret_env_tok = "dg4-super-secret-env-bearer-token-987654";
    let secret_file_tok = "dg4-super-secret-file-bearer-token-123456";

    // 1. --token-env forwards Authorization: Bearer <token> and NEVER leaks it in stdout or stderr.
    let ok_payload = json!({
        "routing": {
            "routable": true,
            "officialErrorCode": null,
            "officialGrpcCode": null,
            "officialErrorCategory": null,
            "localParticipantId": "PAR::p1::1220",
            "connectedSynchronizers": ["syncA::1220::37-0"],
            "commonAdmissibleSynchronizers": ["syncA::1220::37-0"],
            "validSubmitters": ["bank::1220"],
            "failingSubmitters": [],
            "remediationHints": []
        }
    });
    let server_ok = MockRoutingServer::spawn(200, "OK", ok_payload.to_string(), 2);
    let url_ok = server_ok.base_url();

    let out_env = Command::new(bin())
        .env("DG4_TEST_ADMIN_TOKEN", secret_env_tok)
        .args([
            "daemon",
            "doctor",
            "--check-routing",
            "--url",
            &url_ok,
            "--act-as",
            "bank::1220",
            "--token-env",
            "DG4_TEST_ADMIN_TOKEN",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_env.status.code(), Some(0));
    let env_stdout = String::from_utf8_lossy(&out_env.stdout);
    let env_stderr = String::from_utf8_lossy(&out_env.stderr);
    assert!(
        !env_stdout.contains(secret_env_tok),
        "token leaked to stdout"
    );
    assert!(
        !env_stderr.contains(secret_env_tok),
        "token leaked to stderr"
    );

    // Also test --token-file forwarding & non-leakage.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tok_file =
        std::env::temp_dir().join(format!("crs-dg4-tok-{}-{nanos}.txt", std::process::id()));
    std::fs::write(&tok_file, format!("{secret_file_tok}\n")).unwrap();
    let out_file = Command::new(bin())
        .args([
            "daemon",
            "doctor",
            "--check-routing",
            "--url",
            &url_ok,
            "--act-as",
            "bank::1220",
            "--token-file",
            &tok_file.display().to_string(),
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&tok_file);
    assert_eq!(out_file.status.code(), Some(0));
    assert!(
        !String::from_utf8_lossy(&out_file.stdout).contains(secret_file_tok),
        "token-file leaked to stdout"
    );
    assert!(
        !String::from_utf8_lossy(&out_file.stderr).contains(secret_file_tok),
        "token-file leaked to stderr"
    );

    let reqs = server_ok.take_requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(
        reqs[0].authorization.as_deref(),
        Some(format!("Bearer {secret_env_tok}").as_str())
    );
    assert_eq!(
        reqs[1].authorization.as_deref(),
        Some(format!("Bearer {secret_file_tok}").as_str())
    );

    // 2. Missing or empty --act-as -> exit 2 (EXIT_PREFLIGHT).
    let missing_act_as = Command::new(bin())
        .args(["daemon", "doctor", "--check-routing", "--url", &url_ok])
        .output()
        .unwrap();
    assert_eq!(
        missing_act_as.status.code(),
        Some(2),
        "missing --act-as must exit 2\nstderr: {}",
        String::from_utf8_lossy(&missing_act_as.stderr)
    );

    let empty_act_as = Command::new(bin())
        .args([
            "daemon",
            "doctor",
            "--check-routing",
            "--url",
            &url_ok,
            "--act-as",
            " , ",
        ])
        .output()
        .unwrap();
    assert_eq!(empty_act_as.status.code(), Some(2));

    // 3. HTTP 403 (even if an adversarial response echoes the token) -> exit 2, token scrubbed.
    let err_403_body = json!({
        "code": "PERMISSION_DENIED",
        "cause": format!("admin role required (rejected {secret_env_tok})")
    });
    let server_403 = MockRoutingServer::spawn(403, "Forbidden", err_403_body.to_string(), 1);
    let out_403 = Command::new(bin())
        .env("DG4_TEST_ADMIN_TOKEN", secret_env_tok)
        .args([
            "daemon",
            "doctor",
            "--check-routing",
            "--url",
            &server_403.base_url(),
            "--act-as",
            "bank::1220",
            "--token-env",
            "DG4_TEST_ADMIN_TOKEN",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_403.status.code(),
        Some(2),
        "HTTP 403 must exit 2\nstderr: {}",
        String::from_utf8_lossy(&out_403.stderr)
    );
    let err_403_stdout = String::from_utf8_lossy(&out_403.stdout);
    let err_403_stderr = String::from_utf8_lossy(&out_403.stderr);
    assert!(err_403_stdout.is_empty(), "403 must not emit JSON stdout");
    assert!(
        err_403_stderr.contains("403"),
        "403 stderr should report HTTP status: {err_403_stderr}"
    );
    assert!(
        !err_403_stderr.contains(secret_env_tok),
        "token must NEVER appear in 403 stderr: {err_403_stderr}"
    );

    // 4. HTTP 401 -> exit 2.
    let err_401_body = json!({ "code": "UNAUTHENTICATED", "cause": "missing bearer token" });
    let server_401 = MockRoutingServer::spawn(401, "Unauthorized", err_401_body.to_string(), 1);
    let out_401 = Command::new(bin())
        .args([
            "daemon",
            "doctor",
            "--check-routing",
            "--url",
            &server_401.base_url(),
            "--act-as",
            "bank::1220",
        ])
        .output()
        .unwrap();
    assert_eq!(out_401.status.code(), Some(2));

    // 5. Connection failure (closed ephemeral port) -> exit 2.
    let closed_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    let out_conn = Command::new(bin())
        .args([
            "daemon",
            "doctor",
            "--check-routing",
            "--url",
            &format!("http://127.0.0.1:{closed_port}"),
            "--act-as",
            "bank::1220",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_conn.status.code(),
        Some(2),
        "connection failure must exit 2\nstderr: {}",
        String::from_utf8_lossy(&out_conn.stderr)
    );

    // 6. Unset --token-env -> exit 2.
    let out_unset_env = Command::new(bin())
        .env_remove("DG4_UNSET_TOKEN_ENV_VAR")
        .args([
            "daemon",
            "doctor",
            "--check-routing",
            "--url",
            &url_ok,
            "--act-as",
            "bank::1220",
            "--token-env",
            "DG4_UNSET_TOKEN_ENV_VAR",
        ])
        .output()
        .unwrap();
    assert_eq!(out_unset_env.status.code(), Some(2));

    // 7. HTTP 500 -> exit 2.
    let err_500_body = json!({ "code": "INTERNAL", "cause": "routing snapshot unavailable" });
    let server_500 =
        MockRoutingServer::spawn(500, "Internal Server Error", err_500_body.to_string(), 1);
    let out_500 = Command::new(bin())
        .args([
            "daemon",
            "doctor",
            "--check-routing",
            "--url",
            &server_500.base_url(),
            "--act-as",
            "bank::1220",
        ])
        .output()
        .unwrap();
    assert_eq!(out_500.status.code(), Some(2));
}
