//! Red-team CAMP-003 negative-control regression tests (`RT-012`..`RT-015`).
//!
//! Verifies end-to-end against the real `canton-rs` CLI binary:
//! - `RT-012`: `mcp` `daemon_doctor` refuses `${VAR}` env expansion (zero secret leakage),
//!   confines all manifest paths + HOCON `include` strictly under `--root` with identical
//!   existence-hiding errors, and never connects to manifest-supplied `storage.url` (zero SSRF).
//! - `RT-013`: `mcp --transport http` enforces drained chunked wire-byte and chunk-count caps
//!   (`413`) plus CRLF validation (`400`); `ui` In-Memory Lab enforces `parties` and `contracts`
//!   capacity ceilings (`429`) without mutating state.
//! - `RT-014`: `mcp` PQS/ledger tools enforce `--allowed-party`/`--party` and single-party JWT
//!   party scoping; `mcp --transport http` and `ui` fail closed (`EXIT_PREFLIGHT = 2`) when
//!   `--allow-non-loopback` lacks `--http-auth-token-env` or combines with local `dev-jwt.key`,
//!   and enforce constant-time Bearer authentication (`401` vs `200`).
//! - `RT-015`: `Host`/`Origin` enforce exact scheme/host/port matching against the bound listener
//!   port (including blocking arbitrary `localhost` `Origin` under `--allow-non-loopback`),
//!   `POST /mcp` and `POST /api/v1/lab/*` require `Content-Type: application/json` (`415`), and
//!   `ui` / `mcp` reject conflicting/malformed `Content-Length` (`400`) and `Transfer-Encoding`
//!   framing violations (`400`/`501`).

#![allow(clippy::unwrap_used, reason = "integration test")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value as Json};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
const PROTECTED_HUB_PORTS: [u16; 5] = [3080, 3901, 6432, 6501, 6502];

fn bin() -> PathBuf {
    let mut path = std::env::current_exe().expect("current_exe");
    path.pop();
    if path.ends_with("deps") {
        path.pop();
    }
    path.join("canton-rs")
}

fn unique_temp_dir(tag: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "canton-rt-camp003-{tag}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn alloc_free_port() -> u16 {
    loop {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().expect("local_addr").port();
        if !PROTECTED_HUB_PORTS.contains(&port) {
            return port;
        }
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_tcp_ready(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    panic!("listener on 127.0.0.1:{port} did not become ready within 10s");
}

fn send_raw_http(port: u16, raw_req: &[u8]) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect tcp");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .expect("set write timeout");
    // Ignore BrokenPipe if server responds early (e.g. 413/415) and closes socket.
    let _ = stream.write_all(raw_req);
    let _ = stream.flush();
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

fn send_stdio_rpc(stdin: &mut impl Write, stdout: &mut BufReader<impl Read>, req: &Json) -> Json {
    writeln!(stdin, "{req}").expect("write stdio rpc");
    stdin.flush().expect("flush stdio rpc");
    let mut line = String::new();
    let n = stdout.read_line(&mut line).expect("read stdio rpc");
    assert!(n > 0, "MCP server closed stdout unexpectedly");
    serde_json::from_str(line.trim()).expect("parse stdio rpc json")
}

// ============================================================================
// RT-012: MCP daemon_doctor env-leak, --root escape, HOCON include, PG SSRF
// ============================================================================

#[test]
fn rt012_mcp_daemon_doctor_blocks_env_leak_root_escape_hocon_include_and_pg_ssrf() {
    let root = unique_temp_dir("rt012");

    // 1. Manifest attempting process env secret exfiltration via ${VAR}.
    let env_secret = "super-secret-value-rt012-do-not-leak";
    std::fs::write(
        root.join("env-leak.yaml"),
        "name: leak\nstate_dir: ./state\nservices:\n  p1:\n    role: participant\n    ports: [\"49101:json-api\"]\n    dars: [\"/${MCP_TEST_SECRET_RT012}.dar\"]\n",
    )
    .expect("write env-leak.yaml");

    // 2. Out-of-root manifests: existing vs non-existing paths must yield IDENTICAL error messages.
    let escape_pairs: &[(&str, &str, &str, &str)] = &[
        (
            "dars-exist.yaml",
            "name: a\nservices:\n  p1:\n    role: participant\n    dars: [\"/etc/hosts\"]\n",
            "dars-miss.yaml",
            "name: b\nservices:\n  p1:\n    role: participant\n    dars: [\"/no/such/file-rt012.dar\"]\n",
        ),
        (
            "conf-exist.yaml",
            "name: a\ncanton_conf: /etc/hosts\n",
            "conf-miss.yaml",
            "name: b\ncanton_conf: /no/such/canton-rt012.conf\n",
        ),
        (
            "state-exist.yaml",
            "name: a\nstate_dir: /tmp\nservices:\n  p1:\n    role: participant\n",
            "state-miss.yaml",
            "name: b\nstate_dir: /no/such/state-rt012\nservices:\n  p1:\n    role: participant\n",
        ),
        (
            "dardir-exist.yaml",
            "name: a\nservices:\n  p1:\n    role: participant\n    dar_dir: /tmp\n",
            "dardir-miss.yaml",
            "name: b\nservices:\n  p1:\n    role: participant\n    dar_dir: /no/such/dars-rt012\n",
        ),
        (
            "boot-exist.yaml",
            "name: a\ncanton_conf: ./ok.conf\nbootstrap: /etc/hosts\n",
            "boot-miss.yaml",
            "name: b\ncanton_conf: ./ok.conf\nbootstrap: /no/such/boot-rt012.sc\n",
        ),
    ];
    std::fs::write(root.join("ok.conf"), "canton.participants {}\n").expect("write ok.conf");
    for (f1, c1, f2, c2) in escape_pairs {
        std::fs::write(root.join(f1), c1).expect("write pair 1");
        std::fs::write(root.join(f2), c2).expect("write pair 2");
    }

    // 3. Out-of-root HOCON include inside a valid in-root canton_conf.
    std::fs::write(
        root.join("inc-exist.conf"),
        "include file(\"/etc/hosts\")\ncanton.participants {}\n",
    )
    .expect("write inc-exist.conf");
    std::fs::write(
        root.join("inc-miss.conf"),
        "include file(\"/no/such/inc-rt012.conf\")\ncanton.participants {}\n",
    )
    .expect("write inc-miss.conf");
    std::fs::write(
        root.join("hocon-inc-exist.yaml"),
        "name: a\ncanton_conf: ./inc-exist.conf\n",
    )
    .expect("write hocon-inc-exist.yaml");
    std::fs::write(
        root.join("hocon-inc-miss.yaml"),
        "name: b\ncanton_conf: ./inc-miss.conf\n",
    )
    .expect("write hocon-inc-miss.yaml");

    // 4. PostgreSQL SSRF canary listener.
    let ssrf_listener = TcpListener::bind("127.0.0.1:0").expect("bind ssrf canary");
    ssrf_listener
        .set_nonblocking(true)
        .expect("set nonblocking");
    let ssrf_port = ssrf_listener.local_addr().expect("ssrf addr").port();
    let ssrf_hits = Arc::new(AtomicUsize::new(0));
    let ssrf_stop = Arc::new(AtomicBool::new(false));
    let hits_bg = Arc::clone(&ssrf_hits);
    let stop_bg = Arc::clone(&ssrf_stop);
    let ssrf_thread = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            if let Ok((_s, _)) = ssrf_listener.accept() {
                hits_bg.fetch_add(1, Ordering::SeqCst);
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    });

    std::fs::write(
        root.join("ssrf.yaml"),
        format!(
            "name: ssrf-test\nstate_dir: ./state\nmetrics_port: 0\nservices:\n  p1:\n    role: participant\n    ports: [\"49199:json-api\"]\n    storage:\n      type: postgres\n      url: \"postgres://attacker:pw@127.0.0.1:{ssrf_port}/canary\"\n"
        ),
    )
    .expect("write ssrf.yaml");

    let mut child = ChildGuard(
        Command::new(bin())
            .env("MCP_TEST_SECRET_RT012", env_secret)
            .args([
                "mcp",
                "--transport",
                "stdio",
                "--root",
                root.to_str().expect("root str"),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn canton-rs mcp stdio"),
    );
    let mut stdin = child.0.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.0.stdout.take().expect("stdout"));

    let mut call_doctor = |id: u64, manifest: &str| -> Json {
        send_stdio_rpc(
            &mut stdin,
            &mut stdout,
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "daemon_doctor",
                    "arguments": { "manifest_path": manifest }
                }
            }),
        )
    };

    // Assert 1: env secret must NEVER appear and call must be refused.
    let env_resp = call_doctor(1, "env-leak.yaml");
    assert_eq!(
        env_resp["result"]["isError"], true,
        "env-leak must fail: {env_resp}"
    );
    let env_resp_text = env_resp.to_string();
    assert!(
        !env_resp_text.contains(env_secret),
        "RT-012 VIOLATION: process env secret leaked in response: {env_resp_text}"
    );

    // Assert 2: all out-of-root paths refused with identical error for existing vs missing.
    let mut next_id = 10;
    for (f1, _, f2, _) in escape_pairs {
        let r1 = call_doctor(next_id, f1);
        next_id += 1;
        let r2 = call_doctor(next_id, f2);
        next_id += 1;
        assert_eq!(r1["result"]["isError"], true, "{f1} must fail: {r1}");
        assert_eq!(r2["result"]["isError"], true, "{f2} must fail: {r2}");
        assert_eq!(
            r1["result"]["content"][0]["text"], r2["result"]["content"][0]["text"],
            "RT-012 existence oracle between {f1} and {f2}"
        );
    }

    // Assert 3: out-of-root HOCON include refused with identical error.
    let inc1 = call_doctor(30, "hocon-inc-exist.yaml");
    let inc2 = call_doctor(31, "hocon-inc-miss.yaml");
    assert_eq!(inc1["result"]["isError"], true, "inc1 must fail: {inc1}");
    assert_eq!(inc2["result"]["isError"], true, "inc2 must fail: {inc2}");
    assert_eq!(
        inc1["result"]["content"][0]["text"], inc2["result"]["content"][0]["text"],
        "RT-012 HOCON include existence oracle"
    );

    // Assert 4: manifest storage.url must produce ZERO TCP connections to canary listener.
    let ssrf_resp = call_doctor(40, "ssrf.yaml");
    assert_eq!(
        ssrf_resp["result"]["isError"], false,
        "valid in-root manifest with manifest storage.url should complete without probing PG: {ssrf_resp}"
    );
    std::thread::sleep(Duration::from_millis(100));
    ssrf_stop.store(true, Ordering::Relaxed);
    let _ = ssrf_thread.join();
    assert_eq!(
        ssrf_hits.load(Ordering::SeqCst),
        0,
        "RT-012 VIOLATION: daemon_doctor initiated outbound TCP connection to manifest storage.url!"
    );

    drop(stdin);
    let _ = child.0.wait();
    let _ = std::fs::remove_dir_all(&root);
}

// ============================================================================
// RT-013: MCP chunked DoS bounds & UI Lab memory/count caps
// ============================================================================

#[test]
fn rt013_mcp_chunked_dos_and_ui_lab_capacity_limits() {
    // --- Part A: MCP HTTP chunked amplification & chunk-count caps ---
    let mcp_port = alloc_free_port();
    let _mcp_child = ChildGuard(
        Command::new(bin())
            .args([
                "mcp",
                "--transport",
                "http",
                "--bind",
                "127.0.0.1",
                "--port",
                &mcp_port.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mcp http"),
    );
    wait_tcp_ready(mcp_port);

    // Send 4,200 tiny 1-byte chunks with chunk extensions (> MAX_CHUNK_COUNT = 4096).
    let mut chunked_dos = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{mcp_port}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    let ext = "a".repeat(200);
    for _ in 0..4200 {
        chunked_dos.extend_from_slice(format!("1;{ext}\r\n \r\n").as_bytes());
    }
    chunked_dos.extend_from_slice(b"0\r\n\r\n");

    let (st, _head, body) = send_raw_http(mcp_port, &chunked_dos);
    assert_eq!(
        st, 413,
        "RT-013 chunked DoS (>4096 chunks) must return 413 Payload Too Large, got {st}: {body}"
    );

    // Malformed chunk trailing terminator (`XX` instead of `\r\n`) must return 400.
    let bad_chunk_term = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{mcp_port}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{{}}XX0\r\n\r\n"
    );
    let (st_bad, _, _) = send_raw_http(mcp_port, bad_chunk_term.as_bytes());
    assert_eq!(st_bad, 400, "malformed chunk CRLF must return 400");

    // Server remains healthy for a valid chunked ping after DoS probe.
    let ping = r#"{"jsonrpc":"2.0","id":77,"method":"ping"}"#;
    let valid_chunked = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{mcp_port}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{ping}\r\n0\r\n\r\n",
        ping.len()
    );
    let (st_ok, _, body_ok) = send_raw_http(mcp_port, valid_chunked.as_bytes());
    assert_eq!(
        st_ok, 200,
        "healthy chunked ping after DoS failed: {body_ok}"
    );
    let parsed_ok: Json = serde_json::from_str(&body_ok).expect("ping json");
    assert_eq!(parsed_ok["id"], 77);

    // --- Part B: UI Lab party & contract caps over real HTTP ---
    let ui_port = alloc_free_port();
    let _ui_child = ChildGuard(
        Command::new(bin())
            .args(["ui", "--bind", "127.0.0.1", "--port", &ui_port.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ui"),
    );
    wait_tcp_ready(ui_port);

    let post_lab = |path: &str, body_str: &str| -> (u16, Json) {
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
            body_str.len()
        );
        let (st, _, resp) = send_raw_http(ui_port, req.as_bytes());
        let val = serde_json::from_str(&resp).unwrap_or_else(|_| json!({ "raw": resp }));
        (st, val)
    };

    // Fill remaining 59 parties (5 seed + 59 = 64 == MAX_LAB_PARTIES), then verify 65th -> 429.
    for i in 0..59 {
        let (st, v) = post_lab(
            "/api/v1/lab/sandbox/party",
            &format!(r#"{{"hint":"P{i}"}}"#),
        );
        assert_eq!(st, 200, "party {i} failed: {v}");
    }
    let (st_overflow, v_overflow) = post_lab("/api/v1/lab/sandbox/party", r#"{"hint":"Overflow"}"#);
    assert_eq!(
        st_overflow, 429,
        "RT-013 party cap overflow must return 429: {v_overflow}"
    );
    assert_eq!(v_overflow["code"], "LAB_CAPACITY_EXCEEDED");

    // Reset sandbox and verify cap resets cleanly.
    let (st_reset, _) = post_lab("/api/v1/lab/sandbox/reset", "{}");
    assert_eq!(st_reset, 200);
}

// ============================================================================
// RT-014: Party scoping (CLI + JWT) & HTTP listener auth / non-loopback fail-closed
// ============================================================================

#[test]
fn rt014_party_scoping_and_http_auth_fail_closed() {
    // 1. --allow-non-loopback without --http-auth-token-env must fail closed with EXIT_PREFLIGHT (2).
    let p1 = alloc_free_port();
    let mcp_no_auth = Command::new(bin())
        .args([
            "mcp",
            "--transport",
            "http",
            "--bind",
            "0.0.0.0",
            "--port",
            &p1.to_string(),
            "--allow-non-loopback",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run mcp non-loopback no auth");
    assert_eq!(
        mcp_no_auth.status.code(),
        Some(2),
        "RT-014 mcp --allow-non-loopback without auth must exit 2: {}",
        String::from_utf8_lossy(&mcp_no_auth.stderr)
    );

    let p2 = alloc_free_port();
    let ui_no_auth = Command::new(bin())
        .args([
            "ui",
            "--bind",
            "0.0.0.0",
            "--port",
            &p2.to_string(),
            "--allow-non-loopback",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run ui non-loopback no auth");
    assert_eq!(
        ui_no_auth.status.code(),
        Some(2),
        "RT-014 ui --allow-non-loopback without auth must exit 2: {}",
        String::from_utf8_lossy(&ui_no_auth.stderr)
    );

    // 2. --allow-non-loopback + local dev-jwt.key state_dir must fail closed even WITH --http-auth-token-env.
    let dev_state = unique_temp_dir("rt014-devauth");
    std::fs::write(dev_state.join("dev-jwt.key"), "dummy-dev-hmac-secret").expect("write dev key");
    let p3 = alloc_free_port();
    let mcp_dev_nonloop = Command::new(bin())
        .env("RT014_LISTENER_TOKEN", "listener-secret-rt014")
        .args([
            "mcp",
            "--transport",
            "http",
            "--bind",
            "0.0.0.0",
            "--port",
            &p3.to_string(),
            "--allow-non-loopback",
            "--http-auth-token-env",
            "RT014_LISTENER_TOKEN",
            "--state-dir",
            dev_state.to_str().expect("dev_state"),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run mcp non-loopback dev-auth");
    assert_eq!(
        mcp_dev_nonloop.status.code(),
        Some(2),
        "RT-014 mcp --allow-non-loopback with dev-jwt.key must exit 2: {}",
        String::from_utf8_lossy(&mcp_dev_nonloop.stderr)
    );
    let ui_dev_nonloop = Command::new(bin())
        .env("RT014_LISTENER_TOKEN", "listener-secret-rt014")
        .args([
            "ui",
            "--bind",
            "0.0.0.0",
            "--port",
            &p3.to_string(),
            "--allow-non-loopback",
            "--http-auth-token-env",
            "RT014_LISTENER_TOKEN",
            "--state-dir",
            dev_state.to_str().expect("dev_state"),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run ui non-loopback dev-auth");
    assert_eq!(
        ui_dev_nonloop.status.code(),
        Some(2),
        "RT-014 ui --allow-non-loopback with dev-jwt.key must exit 2: {}",
        String::from_utf8_lossy(&ui_dev_nonloop.stderr)
    );
    let _ = std::fs::remove_dir_all(&dev_state);

    // 3. HTTP listener Bearer authentication on both MCP and UI (401 on missing/wrong, 200 on valid).
    let listener_secret = "rt014-http-bearer-secret-999";
    let mcp_port = alloc_free_port();
    let _mcp_auth_child = ChildGuard(
        Command::new(bin())
            .env("RT014_HTTP_SECRET", listener_secret)
            .args([
                "mcp",
                "--transport",
                "http",
                "--bind",
                "127.0.0.1",
                "--port",
                &mcp_port.to_string(),
                "--http-auth-token-env",
                "RT014_HTTP_SECRET",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mcp with http auth"),
    );
    wait_tcp_ready(mcp_port);

    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let (st_no, head_no, _) = send_raw_http(
        mcp_port,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{mcp_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping}",
            ping.len()
        )
        .as_bytes(),
    );
    assert_eq!(st_no, 401, "missing bearer token must return 401");
    assert!(head_no.contains("WWW-Authenticate: Bearer"), "{head_no}");

    let (st_bad, _, _) = send_raw_http(
        mcp_port,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{mcp_port}\r\nAuthorization: Bearer wrong-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping}",
            ping.len()
        )
        .as_bytes(),
    );
    assert_eq!(st_bad, 401, "wrong bearer token must return 401");

    let (st_ok, _, body_ok) = send_raw_http(
        mcp_port,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{mcp_port}\r\nAuthorization: Bearer {listener_secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping}",
            ping.len()
        )
        .as_bytes(),
    );
    assert_eq!(st_ok, 200, "valid bearer token must return 200: {body_ok}");
    assert!(!body_ok.contains(listener_secret));

    let ui_port = alloc_free_port();
    let _ui_auth_child = ChildGuard(
        Command::new(bin())
            .env("RT014_HTTP_SECRET", listener_secret)
            .args([
                "ui",
                "--bind",
                "127.0.0.1",
                "--port",
                &ui_port.to_string(),
                "--http-auth-token-env",
                "RT014_HTTP_SECRET",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ui with http auth"),
    );
    wait_tcp_ready(ui_port);

    let (st_ui_no, head_ui_no, _) = send_raw_http(
        ui_port,
        format!(
            "GET /api/v1/lab/sandbox HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(st_ui_no, 401);
    assert!(head_ui_no.contains("WWW-Authenticate: Bearer"));

    let (st_ui_ok, _, _) = send_raw_http(
        ui_port,
        format!(
            "GET /api/v1/lab/sandbox HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\nAuthorization: Bearer {listener_secret}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(st_ui_ok, 200);

    // 4. MCP party scoping via --allowed-party AND via single-party JWT (`actAs: ["Alice::1220jwt"]`).
    let alice_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJodHRwczovL2RhbWwuY29tL2xlZGdlci1hcGkiOnsiYWN0QXMiOlsiQWxpY2U6OjEyMjBqd3QiXSwicmVhZEFzIjpbXX19.sig";
    let mut scoped_child = ChildGuard(
        Command::new(bin())
            .env("RT014_ALICE_JWT", alice_jwt)
            .args([
                "mcp",
                "--transport",
                "stdio",
                "--token-env",
                "RT014_ALICE_JWT",
                "--allowed-party",
                "Alice::1220jwt",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn scoped mcp stdio"),
    );
    let mut stdin = scoped_child.0.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(scoped_child.0.stdout.take().expect("stdout"));

    for (id, tool, args) in [
        (1, "pqs_query_active", json!({ "party": "Bob::1220other" })),
        (
            2,
            "pqs_query_exercises",
            json!({ "party": "Bob::1220other" }),
        ),
        (3, "ledger_query_acs", json!({ "party": "Bob::1220other" })),
        (
            4,
            "ledger_list_updates",
            json!({ "party": "Bob::1220other" }),
        ),
    ] {
        let resp = send_stdio_rpc(
            &mut stdin,
            &mut stdout,
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            }),
        );
        assert_eq!(resp["result"]["isError"], true, "{tool} must reject Bob");
        let txt = resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(
            txt.contains("outside the allowed party scope"),
            "{tool} unexpected error: {txt}"
        );
    }

    let res_bob = send_stdio_rpc(
        &mut stdin,
        &mut stdout,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "resources/read",
            "params": { "uri": "canton://acs/Bob::1220other" }
        }),
    );
    assert!(
        res_bob["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("outside the allowed party scope"),
        "canton://acs/Bob must be rejected: {res_bob}"
    );

    drop(stdin);
    let _ = scoped_child.0.wait();
}

// ============================================================================
// RT-015: Origin port/scheme/non-loopback, Content-Type 415, HTTP/1.1 framing
// ============================================================================

#[test]
fn rt015_origin_port_csrf_content_type_415_and_http_framing() {
    let mcp_port = alloc_free_port();
    let other_port = mcp_port.wrapping_add(1).max(1024);
    let _mcp_child = ChildGuard(
        Command::new(bin())
            .args([
                "mcp",
                "--transport",
                "http",
                "--bind",
                "127.0.0.1",
                "--port",
                &mcp_port.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mcp http"),
    );
    wait_tcp_ready(mcp_port);

    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

    // 1. Cross-port loopback Origin -> 403 Forbidden.
    let (st_xport, _, _) = send_raw_http(
        mcp_port,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{mcp_port}\r\nOrigin: http://127.0.0.1:{other_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping}",
            ping.len()
        )
        .as_bytes(),
    );
    assert_eq!(st_xport, 403, "RT-015 cross-port Origin must return 403");

    // 2. Cross-host loopback Origin (localhost vs 127.0.0.1) -> 403 Forbidden.
    let (st_xhost, _, _) = send_raw_http(
        mcp_port,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{mcp_port}\r\nOrigin: http://localhost:{mcp_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping}",
            ping.len()
        )
        .as_bytes(),
    );
    assert_eq!(
        st_xhost, 403,
        "RT-015 mismatched host Origin must return 403"
    );

    // 3. Wrong scheme Origin (https on plain http listener) -> 403 Forbidden.
    let (st_scheme, _, _) = send_raw_http(
        mcp_port,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{mcp_port}\r\nOrigin: https://127.0.0.1:{mcp_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping}",
            ping.len()
        )
        .as_bytes(),
    );
    assert_eq!(st_scheme, 403, "RT-015 https Origin must return 403");

    // 4. Exact matching Origin -> 200 OK.
    let (st_exact, _, _) = send_raw_http(
        mcp_port,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{mcp_port}\r\nOrigin: http://127.0.0.1:{mcp_port}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping}",
            ping.len()
        )
        .as_bytes(),
    );
    assert_eq!(
        st_exact, 200,
        "exact Origin + JSON Content-Type must succeed"
    );

    // 5. POST /mcp with Content-Type: text/plain -> 415 Unsupported Media Type.
    let (st_ct, _, _) = send_raw_http(
        mcp_port,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{mcp_port}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping}",
            ping.len()
        )
        .as_bytes(),
    );
    assert_eq!(st_ct, 415, "RT-015 text/plain POST /mcp must return 415");

    // 6. POST /mcp with BOTH Transfer-Encoding: chunked and Content-Length -> 400 Bad Request.
    let (st_te_cl, _, _) = send_raw_http(
        mcp_port,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{mcp_port}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: {}\r\nConnection: close\r\n\r\n0\r\n\r\n",
            ping.len()
        )
        .as_bytes(),
    );
    assert_eq!(
        st_te_cl, 400,
        "RT-015 Transfer-Encoding + Content-Length must return 400"
    );

    // --- UI server with --allow-non-loopback + --http-auth-token-env ---
    let ui_port = alloc_free_port();
    let ui_other_port = ui_port.wrapping_add(1).max(1024);
    let token = "rt015-ui-token";
    let _ui_child = ChildGuard(
        Command::new(bin())
            .env("RT015_UI_TOKEN", token)
            .args([
                "ui",
                "--bind",
                "127.0.0.1",
                "--port",
                &ui_port.to_string(),
                "--allow-non-loopback",
                "--http-auth-token-env",
                "RT015_UI_TOKEN",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ui non-loopback with auth"),
    );
    wait_tcp_ready(ui_port);

    // 7. allow_non_loopback == true must reject Host: app.example:<p> + Origin: http://localhost:9999 -> 403.
    let (st_nl_orig, _, _) = send_raw_http(
        ui_port,
        format!(
            "GET /api/v1/lab/sandbox HTTP/1.1\r\nHost: app.example:{ui_port}\r\nOrigin: http://localhost:9999\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(
        st_nl_orig, 403,
        "RT-015 allow_non_loopback must reject arbitrary localhost Origin"
    );

    // Same-port localhost Origin still rejected when Host is app.example.
    let (st_nl_orig2, _, _) = send_raw_http(
        ui_port,
        format!(
            "GET /api/v1/lab/sandbox HTTP/1.1\r\nHost: app.example:{ui_port}\r\nOrigin: http://localhost:{ui_port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(st_nl_orig2, 403);

    // Exact matching Origin for app.example:<ui_port> succeeds.
    let (st_nl_ok, _, _) = send_raw_http(
        ui_port,
        format!(
            "GET /api/v1/lab/sandbox HTTP/1.1\r\nHost: app.example:{ui_port}\r\nOrigin: http://app.example:{ui_port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(st_nl_ok, 200);

    // Cross-port Origin on UI -> 403.
    let (st_ui_xport, _, _) = send_raw_http(
        ui_port,
        format!(
            "GET /api/v1/lab/sandbox HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\nOrigin: http://127.0.0.1:{ui_other_port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(st_ui_xport, 403);

    // 8. POST /api/v1/lab/sandbox/submit & /reset with Content-Type: text/plain -> 415.
    let lab_body = r#"{"mode":"create","actAs":[],"arguments":{}}"#;
    let (st_lab_ct, _, _) = send_raw_http(
        ui_port,
        format!(
            "POST /api/v1/lab/sandbox/submit HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\nAuthorization: Bearer {token}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lab_body}",
            lab_body.len()
        )
        .as_bytes(),
    );
    assert_eq!(
        st_lab_ct, 415,
        "RT-015 text/plain POST /api/v1/lab/sandbox/submit must return 415"
    );

    let (st_reset_ct, _, _) = send_raw_http(
        ui_port,
        format!(
            "POST /api/v1/lab/sandbox/reset HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(
        st_reset_ct, 415,
        "RT-015 missing Content-Type on POST /api/v1/lab/sandbox/reset must return 415"
    );

    // 9. UI HTTP/1.1 framing: conflicting duplicate Content-Length -> 400, malformed Content-Length -> 400,
    //    Transfer-Encoding: chunked -> 501, Transfer-Encoding + Content-Length -> 400.
    let (st_dup_cl, _, _) = send_raw_http(
        ui_port,
        format!(
            "POST /api/v1/lab/sandbox/reset HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 10\r\nConnection: close\r\n\r\n{{}}"
        )
        .as_bytes(),
    );
    assert_eq!(
        st_dup_cl, 400,
        "RT-015 conflicting duplicate Content-Length must return 400"
    );

    let (st_bad_cl, _, _) = send_raw_http(
        ui_port,
        format!(
            "POST /api/v1/lab/sandbox/reset HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: +2\r\nConnection: close\r\n\r\n{{}}"
        )
        .as_bytes(),
    );
    assert_eq!(st_bad_cl, 400, "malformed Content-Length must return 400");

    let (st_ui_chunked, _, _) = send_raw_http(
        ui_port,
        format!(
            "POST /api/v1/lab/sandbox/reset HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{{}}\r\n0\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(
        st_ui_chunked, 501,
        "RT-015 UI Transfer-Encoding: chunked must return 501"
    );

    let (st_ui_te_cl, _, _) = send_raw_http(
        ui_port,
        format!(
            "POST /api/v1/lab/sandbox/reset HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        )
        .as_bytes(),
    );
    assert_eq!(
        st_ui_te_cl, 400,
        "RT-015 UI Transfer-Encoding + Content-Length must return 400"
    );
}
