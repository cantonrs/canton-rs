//! L2 live integration tests for `S-ECO-004` (`canton-rs ui`):
//! - `ECO4-01`: `GET /`, `GET /assets/app.js`, `GET /assets/style.css` -> `200 OK` + strict CSP/nosniff/no-referrer.
//! - `ECO4-02`: `/api/v1/health`, `/api/v1/parties`, `/api/v1/acs`, `/api/v1/contracts/{id}`,
//!   `/api/v1/updates`, `/api/v1/packages`, `/api/v1/packages/{id}/inspect` with copyable `snippets`.
//! - `ECO4-03`: Live SSE `/api/v1/updates/stream` delivers `event: update` within 2s of contract creation.
//! - Negative Controls `NC-E4-1`..`NC-E4-7` (bind preflight, hub ports, write blocking, DNS rebinding,
//!   Zero-CDN/Zero-`innerHTML`/strict CSP, multi-party visibility boundary, 3 concurrent SSE clients
//!   draining within 3s on `SIGINT` with Participant WS subscriptions returning to 0).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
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

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("canonicalize repo root")
}

fn sample_dar() -> PathBuf {
    repo_root().join("contracts/target/sample-contract.dar")
}

fn unique_temp_path(tag: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("seco004-ui-{tag}-{}-{seq}", std::process::id()))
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

fn raw_http_call(
    port: u16,
    method: &str,
    path: &str,
    host_header: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect tcp");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("read timeout");
    let payload = body.unwrap_or("");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if method != "GET" || !payload.is_empty() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    req.push_str(&format!("Connection: close\r\n\r\n{payload}"));
    stream.write_all(req.as_bytes()).expect("write http");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read http");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, head.to_string(), resp_body.to_string())
}

fn participant_json_call(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&Json>,
    token: Option<&str>,
) -> (u16, Json) {
    let body_str = body.map(Json::to_string);
    let mut hdrs: Vec<(&str, &str)> = Vec::new();
    let auth_val;
    if let Some(t) = token {
        auth_val = format!("Bearer {t}");
        hdrs.push(("Authorization", auth_val.as_str()));
    }
    let (status, _head, resp_body) = raw_http_call(
        port,
        method,
        path,
        &format!("127.0.0.1:{port}"),
        &hdrs,
        body_str.as_deref(),
    );
    let json = if resp_body.trim().is_empty() {
        Json::Null
    } else {
        serde_json::from_str(&resp_body).unwrap_or_else(|_| Json::String(resp_body))
    };
    (status, json)
}

fn participant_ws_active_subs(port: u16) -> usize {
    let (st, _head, body) = raw_http_call(
        port,
        "GET",
        "/metrics",
        &format!("127.0.0.1:{port}"),
        &[],
        None,
    );
    assert_eq!(st, 200, "GET /metrics failed: {body}");
    for line in body.lines() {
        if line.starts_with("canton_rs_active_subscriptions{") && line.contains("transport=\"ws\"")
        {
            if let Some(val_str) = line.split_whitespace().last() {
                if let Ok(n) = val_str.parse::<usize>() {
                    return n;
                }
            }
        }
    }
    panic!("missing canton_rs_active_subscriptions{{...,transport=\"ws\"}} in /metrics:\n{body}");
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn write_daemon_manifest(dir: &Path, name: &str) -> (PathBuf, u16) {
    std::fs::create_dir_all(dir).expect("mkdir manifest dir");
    let s_pub = alloc_free_port();
    let s_adm = alloc_free_port();
    let m_adm = alloc_free_port();
    let p_json = alloc_free_port();
    let metrics = alloc_free_port();
    let dar = sample_dar();
    let manifest = dir.join("canton-daemon.yaml");
    let yaml = format!(
        "name: {name}
synchronizer: seco004-ui-sync
state_dir: ./canton-rs-state
metrics_port: {metrics}
services:
  s1:
    role: sequencer
    ports: [\"{s_pub}:public\", \"{s_adm}:admin\", \"{s_adm}:metrics\"]
    restart: unless-stopped
  m1:
    role: mediator
    ports: [\"{m_adm}:admin\"]
    depends_on: [s1]
    restart: unless-stopped
  p1:
    role: participant
    ports: [\"{p_json}:json-api\"]
    dars: [\"{dar}\"]
    depends_on: [s1, m1]
    restart: unless-stopped
",
        dar = dar.display()
    );
    std::fs::write(&manifest, yaml).expect("write manifest");
    (manifest, p_json)
}

struct LiveDaemon {
    xdg: PathBuf,
    work: PathBuf,
    name: String,
    p1_port: u16,
}

impl LiveDaemon {
    fn start(tag: &str, dev_auth: bool) -> Self {
        let work = unique_temp_path(tag);
        let xdg = work.join("xdg");
        std::fs::create_dir_all(&xdg).expect("mkdir xdg");
        let name = format!("seco004-{tag}-{}", std::process::id());
        let (manifest, p1_port) = write_daemon_manifest(&work, &name);

        let mut cmd = Command::new(bin());
        cmd.env("XDG_STATE_HOME", &xdg).args([
            "daemon",
            "up",
            "--name",
            &name,
            "-f",
            manifest.to_str().expect("manifest str"),
            "--state-in-files",
            "-d",
        ]);
        if dev_auth {
            cmd.arg("--dev-auth");
        }
        let up = cmd.stdin(Stdio::null()).output().expect("spawn daemon up");
        assert!(
            up.status.success(),
            "daemon up failed ({}):\nstdout:{}\nstderr:{}",
            up.status,
            String::from_utf8_lossy(&up.stdout),
            String::from_utf8_lossy(&up.stderr)
        );

        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Ok(mut s) = TcpStream::connect(("127.0.0.1", p1_port)) {
                let _ = s.write_all(
                    format!("GET /readyz HTTP/1.1\r\nHost: 127.0.0.1:{p1_port}\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                );
                let mut buf = String::new();
                let _ = s.read_to_string(&mut buf);
                if buf.starts_with("HTTP/1.1 200") {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        Self {
            xdg,
            work,
            name,
            p1_port,
        }
    }
}

impl Drop for LiveDaemon {
    fn drop(&mut self) {
        let _ = Command::new(bin())
            .env("XDG_STATE_HOME", &self.xdg)
            .args(["daemon", "remove", "--name", &self.name, "--force"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.work);
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for_ui_ready(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("canton-rs ui on port {port} did not become ready within 10s");
}

fn open_sse_stream(port: u16, party: &str, from: u64) -> BufReader<TcpStream> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect sse");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("sse read timeout");
    let req = format!(
        "GET /api/v1/updates/stream?party={}&from={from} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n\r\n",
        percent_encode_query(party)
    );
    stream.write_all(req.as_bytes()).expect("write sse req");
    let mut reader = BufReader::new(stream);

    // Read HTTP response headers and verify 200 OK + text/event-stream + CSP.
    let mut headers = String::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read sse header line");
        assert!(n > 0, "SSE closed before headers finished: {headers}");
        headers.push_str(&line);
        if line == "\r\n" || line == "\n" {
            break;
        }
    }
    assert!(
        headers.starts_with("HTTP/1.1 200 OK"),
        "expected 200 on SSE stream, got:\n{headers}"
    );
    assert!(
        headers.contains("Content-Type: text/event-stream"),
        "missing text/event-stream:\n{headers}"
    );
    assert!(
        headers.contains("Content-Security-Policy: default-src 'self'"),
        "SSE response missing strict CSP:\n{headers}"
    );

    // Wait for initial `event: ready` frame proving upstream WS subscription is established.
    let mut saw_ready = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read sse ready frame");
        assert!(n > 0, "SSE closed before event: ready");
        if line.trim() == "event: ready" {
            saw_ready = true;
        } else if saw_ready && line.trim().is_empty() {
            return reader;
        }
    }
    panic!("timed out waiting for SSE event: ready");
}

fn create_asset_contract(p1_port: u16, bank: &str, cmd_id: &str, symbol: &str) -> String {
    let (st, resp) = participant_json_call(
        p1_port,
        "POST",
        "/v2/commands/submit-and-wait-for-transaction",
        Some(&json!({
            "commands": {
                "commandId": cmd_id,
                "actAs": [bank],
                "readAs": [],
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "createArguments": {
                            "bank": bank,
                            "owner": bank,
                            "auditor": bank,
                            "assetSymbol": symbol,
                            "amount": "250.0"
                        }
                    }
                }]
            }
        })),
        None,
    );
    assert_eq!(st, 200, "create AssetHolding ({cmd_id}) failed: {resp}");
    resp["transaction"]["events"]
        .as_array()
        .expect("events array")
        .iter()
        .find_map(|e| {
            e.pointer("/CreatedEvent/contractId")
                .and_then(Json::as_str)
                .map(String::from)
        })
        .expect("created contractId")
}

#[test]
fn ui_l2_eco4_01_02_03_live_daemon_bff_sse_and_nc_e4_3_4_5_6_7() {
    let daemon = LiveDaemon::start("live", false);

    // Allocate two separate parties to verify NC-E4-6 (Participant-Scoped Privacy Boundary).
    let (st, bank_resp) = participant_json_call(
        daemon.p1_port,
        "POST",
        "/v2/parties",
        Some(&json!({ "partyIdHint": "Bank" })),
        None,
    );
    assert_eq!(st, 200, "allocate Bank failed: {bank_resp}");
    let bank = bank_resp["partyDetails"]["party"]
        .as_str()
        .expect("Bank party")
        .to_string();

    let (st, outsider_resp) = participant_json_call(
        daemon.p1_port,
        "POST",
        "/v2/parties",
        Some(&json!({ "partyIdHint": "Outsider" })),
        None,
    );
    assert_eq!(st, 200, "allocate Outsider failed: {outsider_resp}");
    let outsider = outsider_resp["partyDetails"]["party"]
        .as_str()
        .expect("Outsider party")
        .to_string();

    // Seed a Bank-only contract containing an XSS-like text payload to verify safe handling.
    let seeded_cid = create_asset_contract(
        daemon.p1_port,
        &bank,
        "ui-seed-1",
        "<script>alert('xss')</script>",
    );

    let ui_port = alloc_free_port();
    let dar_path = sample_dar();
    let mut ui_child = ChildGuard(
        Command::new(bin())
            .env("XDG_STATE_HOME", &daemon.xdg)
            .args([
                "ui",
                "--name",
                &daemon.name,
                "--bind",
                "127.0.0.1",
                "--port",
                &ui_port.to_string(),
                "--dar",
                dar_path.to_str().expect("dar str"),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn canton-rs ui"),
    );
    wait_for_ui_ready(ui_port);
    let host = format!("127.0.0.1:{ui_port}");

    // ECO4-01 & NC-E4-5: static assets return 200 OK with strict CSP, zero CDN URLs, zero innerHTML.
    for path in ["/", "/assets/app.js", "/assets/style.css"] {
        let (st, head, body) = raw_http_call(ui_port, "GET", path, &host, &[], None);
        assert_eq!(st, 200, "ECO4-01 GET {path} failed");
        assert!(
            head.contains("Content-Security-Policy: default-src 'self'"),
            "NC-E4-5 missing CSP on {path}: {head}"
        );
        assert!(!head.contains("unsafe-inline"));
        assert!(!head.contains("unsafe-eval"));
        assert!(head.contains("X-Content-Type-Options: nosniff"));
        assert!(head.contains("Referrer-Policy: no-referrer"));
        let lower = body.to_ascii_lowercase();
        assert!(!lower.contains("http://"), "NC-E4-5 http:// in {path}");
        assert!(!lower.contains("https://"), "NC-E4-5 https:// in {path}");
        assert!(!lower.contains("innerhtml"), "NC-E4-5 innerHTML in {path}");
    }

    // ECO4-02: GET /api/v1/health, /parties, /acs, /contracts/{id}, /updates, /packages, /packages/{id}/inspect.
    let (st, _h, body) = raw_http_call(ui_port, "GET", "/api/v1/health", &host, &[], None);
    assert_eq!(st, 200, "health failed: {body}");
    let health: Json = serde_json::from_str(&body).expect("health json");
    assert_eq!(health["readOnly"], true);
    assert_eq!(health["data"]["ready"], true);
    assert!(!health["snippets"]["cli"].as_str().unwrap_or("").is_empty());
    assert!(!health["snippets"]["curl"].as_str().unwrap_or("").is_empty());

    let (st, _h, body) = raw_http_call(ui_port, "GET", "/api/v1/parties", &host, &[], None);
    assert_eq!(st, 200, "parties failed: {body}");
    let parties_json: Json = serde_json::from_str(&body).expect("parties json");
    let party_ids: Vec<&str> = parties_json["data"]["parties"]
        .as_array()
        .expect("parties array")
        .iter()
        .filter_map(|p| p["party"].as_str())
        .collect();
    assert!(party_ids.contains(&bank.as_str()));
    assert!(party_ids.contains(&outsider.as_str()));
    assert!(!parties_json["snippets"]["curl"]
        .as_str()
        .unwrap_or("")
        .is_empty());

    let bank_q = percent_encode_query(&bank);
    let (st, _h, body) = raw_http_call(
        ui_port,
        "GET",
        &format!("/api/v1/acs?party={bank_q}&limit=50"),
        &host,
        &[],
        None,
    );
    assert_eq!(st, 200, "acs failed: {body}");
    let acs_json: Json = serde_json::from_str(&body).expect("acs json");
    assert_eq!(acs_json["data"]["count"], 1, "Bank ACS: {acs_json}");
    assert_eq!(acs_json["data"]["contracts"][0]["contractId"], seeded_cid);
    assert!(!acs_json["snippets"]["cli"]
        .as_str()
        .unwrap_or("")
        .is_empty());
    assert!(!acs_json["snippets"]["curl"]
        .as_str()
        .unwrap_or("")
        .is_empty());

    let (st, _h, body) = raw_http_call(
        ui_port,
        "GET",
        &format!(
            "/api/v1/contracts/{}?party={bank_q}",
            percent_encode_query(&seeded_cid)
        ),
        &host,
        &[],
        None,
    );
    assert_eq!(st, 200, "contract detail failed: {body}");
    let detail_json: Json = serde_json::from_str(&body).expect("contract detail json");
    assert_eq!(detail_json["data"]["contractId"], seeded_cid);
    assert_eq!(detail_json["data"]["active"], true);
    assert!(!detail_json["snippets"]["curl"]
        .as_str()
        .unwrap_or("")
        .is_empty());

    let (st, _h, body) = raw_http_call(
        ui_port,
        "GET",
        &format!("/api/v1/updates?party={bank_q}&begin=0&limit=50"),
        &host,
        &[],
        None,
    );
    assert_eq!(st, 200, "updates failed: {body}");
    let updates_json: Json = serde_json::from_str(&body).expect("updates json");
    assert!(
        updates_json["data"]["count"].as_u64().unwrap_or(0) >= 1,
        "updates: {updates_json}"
    );
    assert!(
        updates_json["data"]["updates"][0]["eventTree"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "updates must include build_event_tree hierarchy: {updates_json}"
    );

    let (st, _h, body) = raw_http_call(ui_port, "GET", "/api/v1/packages", &host, &[], None);
    assert_eq!(st, 200, "packages failed: {body}");
    let pkgs_json: Json = serde_json::from_str(&body).expect("packages json");
    let loaded_sample = lf_archive::load_dar_file_allow_dev(&dar_path).expect("load sample dar");
    let main_pkg_id = loaded_sample.archive.main_package_id;
    assert!(
        pkgs_json["data"]["packages"]
            .as_array()
            .expect("packages arr")
            .iter()
            .any(|p| p["packageId"] == main_pkg_id),
        "sample-contract main package missing: {pkgs_json}"
    );

    let (st, _h, body) = raw_http_call(
        ui_port,
        "GET",
        &format!("/api/v1/packages/{main_pkg_id}/inspect"),
        &host,
        &[],
        None,
    );
    assert_eq!(st, 200, "package inspect failed: {body}");
    let pkg_ins: Json = serde_json::from_str(&body).expect("inspect json");
    assert_eq!(pkg_ins["data"]["source"], "local-dar");
    assert!(pkg_ins["data"]["package"]["modules"]
        .as_array()
        .expect("modules")
        .iter()
        .any(|m| m["name"] == "AssetHolding"));

    // NC-E4-6: Outsider must see ZERO of Bank's contracts on both /api/v1/acs and /api/v1/contracts/{id}.
    let outsider_q = percent_encode_query(&outsider);
    let (st, _h, body) = raw_http_call(
        ui_port,
        "GET",
        &format!("/api/v1/acs?party={outsider_q}&limit=50"),
        &host,
        &[],
        None,
    );
    assert_eq!(st, 200, "outsider acs failed: {body}");
    let outsider_acs: Json = serde_json::from_str(&body).expect("outsider acs json");
    assert_eq!(
        outsider_acs["data"]["count"], 0,
        "NC-E4-6 VIOLATION: Outsider saw Bank's contracts: {outsider_acs}"
    );

    let (st, _h, _body) = raw_http_call(
        ui_port,
        "GET",
        &format!(
            "/api/v1/contracts/{}?party={outsider_q}",
            percent_encode_query(&seeded_cid)
        ),
        &host,
        &[],
        None,
    );
    assert_eq!(
        st, 404,
        "NC-E4-6 VIOLATION: Outsider accessed Bank's contract detail!"
    );

    // NC-E4-3: write paths / non-GET requests rejected with 405, ledger_end unchanged.
    let (_, end_before) =
        participant_json_call(daemon.p1_port, "GET", "/v2/state/ledger-end", None, None);
    for (method, path) in [
        ("POST", "/api/v1/commands/submit"),
        ("POST", "/api/v1/parties"),
        ("DELETE", "/api/v1/acs"),
    ] {
        let (st, _h, _b) = raw_http_call(ui_port, method, path, &host, &[], Some("{}"));
        assert!(
            st == 404 || st == 405,
            "NC-E4-3 {method} {path} returned unexpected {st}"
        );
    }
    let (_, end_after) =
        participant_json_call(daemon.p1_port, "GET", "/v2/state/ledger-end", None, None);
    assert_eq!(
        end_before["offset"], end_after["offset"],
        "NC-E4-3 ledger_end mutated!"
    );

    // NC-E4-4: DNS Rebinding / CSRF evil Host, evil Origin, duplicate Origin -> 403.
    let (st_host, _, _) = raw_http_call(
        ui_port,
        "GET",
        "/api/v1/health",
        &format!("attacker.tld:{ui_port}"),
        &[],
        None,
    );
    assert_eq!(st_host, 403, "NC-E4-4 evil Host must return 403");

    let (st_origin, _, _) = raw_http_call(
        ui_port,
        "GET",
        "/api/v1/health",
        &host,
        &[("Origin", "https://attacker.tld")],
        None,
    );
    assert_eq!(st_origin, 403, "NC-E4-4 evil Origin must return 403");

    let (st_dup, _, _) = raw_http_call(
        ui_port,
        "GET",
        "/api/v1/health",
        &host,
        &[
            ("Origin", "https://attacker.tld"),
            ("Origin", &format!("http://127.0.0.1:{ui_port}")),
        ],
        None,
    );
    assert_eq!(st_dup, 403, "NC-E4-4 duplicate Origin must return 403");

    // ECO4-03: Live SSE stream receives `event: update` within 2 seconds of contract creation.
    let start_off = end_after["offset"].as_u64().expect("current ledger end");
    let mut sse_live = open_sse_stream(ui_port, &bank, start_off);

    let live_cid = create_asset_contract(daemon.p1_port, &bank, "ui-live-sse-2", "LIVE_USD");
    let t_sse = Instant::now();
    let mut got_update_event = false;
    let mut got_live_cid = false;
    while t_sse.elapsed() < Duration::from_secs(2) {
        let mut line = String::new();
        let n = sse_live.read_line(&mut line).expect("read sse update");
        assert!(n > 0, "SSE closed prematurely before live update");
        if line.trim() == "event: update" {
            got_update_event = true;
        }
        if got_update_event && line.starts_with("data:") && line.contains(&live_cid) {
            got_live_cid = true;
            break;
        }
    }
    assert!(
        got_update_event && got_live_cid,
        "ECO4-03: did not receive event: update with {live_cid} within 2s"
    );
    drop(sse_live);

    // Wait briefly for dropped client's WS subscription to close before starting NC-E4-7.
    let drop_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < drop_deadline && participant_ws_active_subs(daemon.p1_port) != 0 {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        participant_ws_active_subs(daemon.p1_port),
        0,
        "single SSE client disconnect must clean up upstream WS subscription"
    );

    // NC-E4-7: 3 concurrent SSE clients -> SIGINT -> <= 3s drain + Participant active WS count returns to 0.
    let mut sse_clients = [
        open_sse_stream(ui_port, &bank, start_off),
        open_sse_stream(ui_port, &bank, start_off),
        open_sse_stream(ui_port, &bank, start_off),
    ];

    let active_before = participant_ws_active_subs(daemon.p1_port);
    assert!(
        active_before >= 3,
        "NC-E4-7 expected >= 3 active WS subscriptions before shutdown, got {active_before}"
    );

    #[cfg(unix)]
    {
        let pid = ui_child.0.id();
        let t_stop = Instant::now();
        // SAFETY: Sending SIGINT to our own spawned test child process via its valid PID.
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGINT) };
        assert_eq!(rc, 0, "failed to send SIGINT to canton-rs ui");
        let exit_status = ui_child.0.wait().expect("wait canton-rs ui after SIGINT");
        let elapsed = t_stop.elapsed();
        assert!(
            exit_status.success(),
            "NC-E4-7: canton-rs ui must exit 0 on SIGINT, got {exit_status}"
        );
        assert!(
            elapsed <= Duration::from_secs(3),
            "NC-E4-7: shutdown drain exceeded 3s ({elapsed:?})"
        );
    }

    // Confirm all 3 SSE sockets closed cleanly.
    for (idx, client) in sse_clients.iter_mut().enumerate() {
        let mut sink = String::new();
        let _ = client.read_to_string(&mut sink);
        assert!(
            sink.contains("shutdown") || sink.is_empty(),
            "SSE client {idx} unexpected trailing data: {sink}"
        );
    }
    drop(sse_clients);

    let ws_deadline = Instant::now() + Duration::from_secs(3);
    let mut active_after = participant_ws_active_subs(daemon.p1_port);
    while active_after != 0 && Instant::now() < ws_deadline {
        std::thread::sleep(Duration::from_millis(50));
        active_after = participant_ws_active_subs(daemon.p1_port);
    }
    assert_eq!(
        active_after, 0,
        "NC-E4-7 VIOLATION: Participant active WS subscriptions remained {active_after} after shutdown!"
    );
}

#[test]
fn ui_l2_nc_e4_1_2_preflight_and_dev_auth_single_dalf_inspect() {
    // NC-E4-1: non-loopback bind without --allow-non-loopback exits with EXIT_PREFLIGHT (2).
    let free_port = alloc_free_port();
    let non_loop = Command::new(bin())
        .args(["ui", "--bind", "0.0.0.0", "--port", &free_port.to_string()])
        .stdin(Stdio::null())
        .output()
        .expect("run ui non-loopback");
    assert_eq!(
        non_loop.status.code(),
        Some(2),
        "NC-E4-1 non-loopback bind must exit 2: stderr={}",
        String::from_utf8_lossy(&non_loop.stderr)
    );

    // NC-E4-2: all 5 protected hub ports exit with EXIT_PREFLIGHT (2).
    for hub_port in PROTECTED_HUB_PORTS {
        let out = Command::new(bin())
            .args(["ui", "--port", &hub_port.to_string()])
            .stdin(Stdio::null())
            .output()
            .expect("run ui hub port");
        assert_eq!(
            out.status.code(),
            Some(2),
            "NC-E4-2 hub port {hub_port} must exit 2: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Authenticated --dev-auth daemon + single-DALF participant inspect (WITHOUT --dar) + token masking.
    let daemon = LiveDaemon::start("auth", true);
    let creds_out = Command::new(bin())
        .env("XDG_STATE_HOME", &daemon.xdg)
        .args([
            "daemon",
            "creds",
            "--name",
            &daemon.name,
            "--format",
            "json",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run daemon creds");
    assert!(
        creds_out.status.success(),
        "daemon creds failed: {}",
        String::from_utf8_lossy(&creds_out.stderr)
    );
    let creds_json: Json = serde_json::from_slice(&creds_out.stdout).expect("creds json");
    let jwt_secret = creds_json["token"]
        .as_str()
        .expect("dev jwt token")
        .to_string();
    assert!(!jwt_secret.is_empty());

    let ui_port = alloc_free_port();
    let p1_url = format!("http://127.0.0.1:{}", daemon.p1_port);
    let mut ui_child = ChildGuard(
        Command::new(bin())
            .env("TEST_UI_SECRET_JWT", &jwt_secret)
            .args([
                "ui",
                "--bind",
                "127.0.0.1",
                "--port",
                &ui_port.to_string(),
                "--url",
                &p1_url,
                "--token-env",
                "TEST_UI_SECRET_JWT",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn authenticated canton-rs ui"),
    );
    wait_for_ui_ready(ui_port);
    let host = format!("127.0.0.1:{ui_port}");

    let loaded_sample = lf_archive::load_dar_file_allow_dev(sample_dar()).expect("sample dar");
    let main_pkg_id = loaded_sample.archive.main_package_id;

    for path in [
        "/api/v1/health".to_string(),
        "/api/v1/parties".to_string(),
        "/api/v1/packages".to_string(),
        format!("/api/v1/packages/{main_pkg_id}/inspect"),
    ] {
        let (st, _head, body) = raw_http_call(ui_port, "GET", &path, &host, &[], None);
        assert_eq!(st, 200, "authenticated GET {path} failed: {body}");
        assert!(
            !body.contains(&jwt_secret),
            "SECRET LEAK: raw JWT appeared in GET {path}!"
        );
        let parsed: Json = serde_json::from_str(&body).expect("api json");
        let curl = parsed["snippets"]["curl"].as_str().expect("snippets.curl");
        assert!(
            curl.contains("$CANTON_RS_TOKEN"),
            "snippet must mask bearer token with $CANTON_RS_TOKEN on {path}: {curl}"
        );
        if path.ends_with("/inspect") {
            assert_eq!(
                parsed["data"]["source"], "participant-dalf",
                "expected single-DALF participant decoding without --dar: {parsed}"
            );
            assert!(
                parsed["data"]["package"]["modules"]
                    .as_array()
                    .expect("modules")
                    .iter()
                    .any(|m| m["name"] == "AssetHolding"),
                "single-DALF inspect missing AssetHolding: {parsed}"
            );
        }
    }

    #[cfg(unix)]
    {
        let pid = ui_child.0.id();
        // SAFETY: Sending SIGINT to our own spawned test child process via its valid PID.
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGINT) };
        assert_eq!(rc, 0, "failed to send SIGINT to auth UI child");
        let exit_status = ui_child.0.wait().expect("wait auth UI after SIGINT");
        assert!(exit_status.success(), "auth UI exit status: {exit_status}");
    }

    // Confirm pinned fixture stayed untouched (`258,649` bytes).
    let dar_len = std::fs::metadata(sample_dar())
        .expect("sample dar metadata")
        .len();
    assert_eq!(dar_len, 258_649);
}
