//! L2 live integration tests for `S-ECO-003` (`canton-rs mcp`):
//! - `ECO3-01`: `stdio` `initialize` + `tools/list` (all 11 tools with read-only `ToolAnnotations`).
//! - `ECO3-02`: Live `canton-rs daemon` queries (`ledger_status`, `ledger_list_parties`,
//!   `ledger_query_acs`, `ledger_list_updates`, `ledger_list_packages`, `daemon_doctor`) with
//!   copyable `snippets.cli` and `snippets.curl`.
//! - `ECO3-03`: Local `contracts/target/sample-contract.dar` (`dar_inspect`,
//!   `dar_privacy_and_auth_audit`) + `resources/read` (`canton://status`, `canton://parties`,
//!   `canton://packages`, `canton://acs/{party}`).
//! - `ECO3-04`: Streamable HTTP (`127.0.0.1:<ephemeral>`) `initialize` + authenticated
//!   `tools/call` + `GET /mcp -> 405` + `SIGINT` graceful shutdown.
//! - Negative Controls `NC-E3-1`..`NC-E3-6`.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{json, Value as Json};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
const PROTECTED_HUB_PORTS: [u16; 5] = [3080, 3901, 6432, 6501, 6502];
const MAX_REQUEST_LINE_BYTES: usize = 1 << 20;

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
    std::env::temp_dir().join(format!("seco003-mcp-{tag}-{}-{seq}", std::process::id()))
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
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    let payload = body.unwrap_or("");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!(
        "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    ));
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
synchronizer: seco003-mcp-sync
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
        let name = format!("seco003-{tag}-{}", std::process::id());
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

        // Wait until /readyz responds 200 on p1.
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

fn send_stdio_rpc(stdin: &mut impl Write, stdout: &mut BufReader<impl Read>, line: &str) -> Json {
    writeln!(stdin, "{line}").expect("write stdio rpc");
    stdin.flush().expect("flush stdio rpc");
    let mut resp = String::new();
    let n = stdout.read_line(&mut resp).expect("read stdio rpc");
    assert!(n > 0, "MCP server closed stdout unexpectedly");
    serde_json::from_str(resp.trim()).expect("parse stdio rpc json")
}

#[test]
fn mcp_l2_eco3_01_02_03_live_daemon_stdio_and_nc_e3_1_2_5() {
    let daemon = LiveDaemon::start("stdio", false);

    // Seed live participant with party Bank + one AssetHolding contract so ACS & updates are non-empty.
    let (st, party_resp) = participant_json_call(
        daemon.p1_port,
        "POST",
        "/v2/parties",
        Some(&json!({ "partyIdHint": "Bank" })),
        None,
    );
    assert_eq!(st, 200, "allocate Bank failed: {party_resp}");
    let bank = party_resp["partyDetails"]["party"]
        .as_str()
        .expect("Bank party id")
        .to_string();

    let (st, submit_resp) = participant_json_call(
        daemon.p1_port,
        "POST",
        "/v2/commands/submit-and-wait-for-transaction",
        Some(&json!({
            "commands": {
                "commandId": "mcp-seed-asset-1",
                "actAs": [bank],
                "readAs": [],
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "createArguments": {
                            "bank": bank,
                            "owner": bank,
                            "auditor": bank,
                            "assetSymbol": "MCP_USD",
                            "amount": "100.0"
                        }
                    }
                }]
            }
        })),
        None,
    );
    assert_eq!(st, 200, "seed create failed: {submit_resp}");

    // Launch real `canton-rs mcp --transport stdio --name <instance> --root <repo_root>`.
    let mut child = ChildGuard(
        Command::new(bin())
            .env("XDG_STATE_HOME", &daemon.xdg)
            .args([
                "mcp",
                "--transport",
                "stdio",
                "--name",
                &daemon.name,
                "--root",
                repo_root().to_str().expect("repo root str"),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn canton-rs mcp stdio"),
    );

    let mut stdin = child.0.stdin.take().expect("mcp stdin");
    let mut stdout = BufReader::new(child.0.stdout.take().expect("mcp stdout"));

    // ECO3-01: initialize + notifications/initialized + tools/list
    let init = send_stdio_rpc(
        &mut stdin,
        &mut stdout,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "canton-rs-mcp");
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
    )
    .expect("write notification");
    stdin.flush().expect("flush notification");

    let list = send_stdio_rpc(
        &mut stdin,
        &mut stdout,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
    );
    let tools = list["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 11, "expected 11 tools");
    for t in tools {
        assert_eq!(t["annotations"]["readOnlyHint"], true);
        assert_eq!(t["annotations"]["destructiveHint"], false);
        assert_eq!(t["annotations"]["idempotentHint"], true);
        assert_eq!(t["annotations"]["openWorldHint"], false);
    }

    // ECO3-02: call all live ledger + doctor tools and verify snippets.{cli,curl}
    let calls = [
        (3, "ledger_status", json!({})),
        (4, "ledger_list_parties", json!({ "limit": 50 })),
        (
            5,
            "ledger_query_acs",
            json!({ "party": bank, "template": "#sample-contract:AssetHolding:AssetHolding", "limit": 50 }),
        ),
        (
            6,
            "ledger_list_updates",
            json!({ "party": bank, "limit": 50 }),
        ),
        (7, "ledger_list_packages", json!({ "limit": 50 })),
        (8, "daemon_doctor", json!({})),
    ];

    for (id, tool_name, args) in calls {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": tool_name, "arguments": args }
        });
        let resp = send_stdio_rpc(&mut stdin, &mut stdout, &req.to_string());
        assert_eq!(
            resp["result"]["isError"], false,
            "ECO3-02 tool {tool_name} failed: {resp}"
        );
        let env_txt = resp["result"]["content"][0]["text"]
            .as_str()
            .expect("content text");
        let env: Json = serde_json::from_str(env_txt).expect("envelope json");
        assert_eq!(env["schema"], "canton-rs.mcp-result/1");
        assert_eq!(env["tool"], tool_name);
        assert_eq!(env["readOnly"], true);
        assert!(
            !env["snippets"]["cli"].as_str().unwrap_or("").is_empty(),
            "{tool_name} missing snippets.cli"
        );
        assert!(
            !env["snippets"]["curl"].as_str().unwrap_or("").is_empty(),
            "{tool_name} missing snippets.curl"
        );
        if tool_name == "ledger_query_acs" {
            assert_eq!(
                env["data"]["count"], 1,
                "ACS must show seeded contract: {env}"
            );
        }
        if tool_name == "ledger_list_updates" {
            assert!(
                env["data"]["count"].as_u64().unwrap_or(0) >= 1,
                "updates must show seeded tx: {env}"
            );
        }
        if tool_name == "ledger_list_packages" {
            assert!(
                env["data"]["count"].as_u64().unwrap_or(0) >= 1,
                "packages must include sample-contract: {env}"
            );
        }
    }

    // ECO3-03: dar_inspect, dar_privacy_and_auth_audit, and resources/read
    for (id, tool_name, args) in [
        (
            9,
            "dar_inspect",
            json!({ "dar_path": "contracts/target/sample-contract.dar" }),
        ),
        (
            10,
            "dar_privacy_and_auth_audit",
            json!({ "mode": "privacy", "dar_path": "contracts/target/sample-contract.dar" }),
        ),
    ] {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": tool_name, "arguments": args }
        });
        let resp = send_stdio_rpc(&mut stdin, &mut stdout, &req.to_string());
        assert_eq!(resp["result"]["isError"], false, "{tool_name}: {resp}");
    }

    for (id, uri) in [
        (11, "canton://status".to_string()),
        (12, "canton://parties".to_string()),
        (13, "canton://packages".to_string()),
        (14, format!("canton://acs/{bank}")),
    ] {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "resources/read",
            "params": { "uri": uri }
        });
        let resp = send_stdio_rpc(&mut stdin, &mut stdout, &req.to_string());
        assert!(
            resp.get("error").is_none(),
            "resource {uri} errored: {resp}"
        );
        let contents = resp["result"]["contents"]
            .as_array()
            .expect("contents array");
        assert_eq!(contents.len(), 1);
        assert_eq!(contents[0]["uri"], uri);
        let parsed: Json =
            serde_json::from_str(contents[0]["text"].as_str().expect("resource text"))
                .expect("valid resource json");
        assert!(parsed.is_object(), "resource {uri} json: {parsed}");
    }

    // Snapshot ledger state BEFORE NC-E3-1 write attempts.
    let (_, end_before) =
        participant_json_call(daemon.p1_port, "GET", "/v2/state/ledger-end", None, None);
    let (_, parties_before) =
        participant_json_call(daemon.p1_port, "GET", "/v2/parties", None, None);
    let (_, pkgs_before) = participant_json_call(daemon.p1_port, "GET", "/v2/packages", None, None);

    // NC-E3-1: write/unregistered tools refused with isError: true and zero ledger mutation.
    for (idx, bad_tool) in [
        "submit_command",
        "allocate_party",
        "upload_dar",
        "prune_pqs",
    ]
    .iter()
    .enumerate()
    {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 20 + idx,
            "method": "tools/call",
            "params": { "name": bad_tool, "arguments": {} }
        });
        let resp = send_stdio_rpc(&mut stdin, &mut stdout, &req.to_string());
        assert_eq!(
            resp["result"]["isError"], true,
            "NC-E3-1 {bad_tool}: {resp}"
        );
    }

    let (_, end_after) =
        participant_json_call(daemon.p1_port, "GET", "/v2/state/ledger-end", None, None);
    let (_, parties_after) =
        participant_json_call(daemon.p1_port, "GET", "/v2/parties", None, None);
    let (_, pkgs_after) = participant_json_call(daemon.p1_port, "GET", "/v2/packages", None, None);
    assert_eq!(
        end_before["offset"], end_after["offset"],
        "NC-E3-1 ledger_end changed!"
    );
    assert_eq!(
        parties_before["partyDetails"].as_array().map(Vec::len),
        parties_after["partyDetails"].as_array().map(Vec::len),
        "NC-E3-1 party count changed!"
    );
    assert_eq!(
        pkgs_before["packageIds"].as_array().map(Vec::len),
        pkgs_after["packageIds"].as_array().map(Vec::len),
        "NC-E3-1 package count changed!"
    );

    // NC-E3-2: path escape vs non-existent path produce identical error message.
    let esc_resp = send_stdio_rpc(
        &mut stdin,
        &mut stdout,
        r#"{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"dar_inspect","arguments":{"dar_path":"/etc/hosts"}}}"#,
    );
    let miss_resp = send_stdio_rpc(
        &mut stdin,
        &mut stdout,
        r#"{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"dar_inspect","arguments":{"dar_path":"/no/such/file.dar"}}}"#,
    );
    assert_eq!(esc_resp["result"]["isError"], true);
    assert_eq!(miss_resp["result"]["isError"], true);
    assert_eq!(
        esc_resp["result"]["content"][0]["text"],
        miss_resp["result"]["content"][0]["text"]
    );

    // NC-E3-5: oversized frame (> 1 MiB) yields -32600 and server stays alive for next ping.
    let mut huge = String::from(r#"{"jsonrpc":"2.0","id":40,"method":"ping","pad":""#);
    huge.push_str(&"a".repeat(MAX_REQUEST_LINE_BYTES + 10));
    huge.push_str("\"}");
    let huge_resp = send_stdio_rpc(&mut stdin, &mut stdout, &huge);
    assert_eq!(huge_resp["error"]["code"], -32600);
    let ping_after = send_stdio_rpc(
        &mut stdin,
        &mut stdout,
        r#"{"jsonrpc":"2.0","id":41,"method":"ping"}"#,
    );
    assert_eq!(ping_after["id"], 41);
    assert_eq!(ping_after["result"], json!({}));

    drop(stdin);
    let status = child.0.wait().expect("wait stdio mcp");
    assert!(status.success(), "stdio MCP should exit 0 on EOF: {status}");
}

#[test]
fn mcp_l2_eco3_04_http_sigint_and_nc_e3_3_4_6_dev_auth() {
    // NC-E3-4: non-loopback bind without opt-in and all 5 protected hub ports exit with EXIT_PREFLIGHT (2).
    let free_port = alloc_free_port();
    let non_loop_out = Command::new(bin())
        .args([
            "mcp",
            "--transport",
            "http",
            "--bind",
            "0.0.0.0",
            "--port",
            &free_port.to_string(),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run mcp non-loopback");
    assert_eq!(
        non_loop_out.status.code(),
        Some(2),
        "non-loopback bind must exit 2: stderr={}",
        String::from_utf8_lossy(&non_loop_out.stderr)
    );

    for hub_port in PROTECTED_HUB_PORTS {
        let out = Command::new(bin())
            .args([
                "mcp",
                "--transport",
                "http",
                "--port",
                &hub_port.to_string(),
            ])
            .stdin(Stdio::null())
            .output()
            .expect("run mcp hub port");
        assert_eq!(
            out.status.code(),
            Some(2),
            "hub port {hub_port} must exit 2: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Start live --dev-auth daemon and mint a real HS256 JWT via `daemon creds`.
    let daemon = LiveDaemon::start("http-auth", true);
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
    let creds_json: Json =
        serde_json::from_slice(&creds_out.stdout).expect("parse daemon creds json");
    let jwt_secret = creds_json["token"]
        .as_str()
        .expect("dev jwt token")
        .to_string();
    assert!(!jwt_secret.is_empty());

    // Start `canton-rs mcp --transport http` with --token-env pointing to our real JWT.
    let mcp_port = alloc_free_port();
    let p1_url = format!("http://127.0.0.1:{}", daemon.p1_port);
    let mut child = ChildGuard(
        Command::new(bin())
            .env("TEST_MCP_SECRET_JWT", &jwt_secret)
            .args([
                "mcp",
                "--transport",
                "http",
                "--bind",
                "127.0.0.1",
                "--port",
                &mcp_port.to_string(),
                "--url",
                &p1_url,
                "--token-env",
                "TEST_MCP_SECRET_JWT",
                "--root",
                repo_root().to_str().expect("repo root"),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn canton-rs mcp http"),
    );

    // Wait for TCP listener readiness.
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", mcp_port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let valid_host = format!("127.0.0.1:{mcp_port}");

    // ECO3-04: initialize over Streamable HTTP POST /mcp
    let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#;
    let (st, _h, body) = raw_http_call(mcp_port, "POST", "/mcp", &valid_host, &[], Some(init_req));
    assert_eq!(st, 200, "init failed: {body}");
    let init_val: Json = serde_json::from_str(&body).expect("init json");
    assert_eq!(init_val["result"]["serverInfo"]["name"], "canton-rs-mcp");

    // ECO3-04 + NC-E3-6: authenticated tools/call against --dev-auth participant + secret masking check.
    for (id, tool) in [(2, "ledger_status"), (3, "ledger_list_parties")] {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": tool, "arguments": {} }
        })
        .to_string();
        let (st, _h, body) = raw_http_call(mcp_port, "POST", "/mcp", &valid_host, &[], Some(&req));
        assert_eq!(st, 200, "{tool} http status: {body}");
        assert!(
            !body.contains(&jwt_secret),
            "NC-E3-6 VIOLATION: raw JWT leaked in {tool} response!"
        );
        let parsed: Json = serde_json::from_str(&body).expect("tool json");
        assert_eq!(
            parsed["result"]["isError"], false,
            "{tool} failed: {parsed}"
        );
        let env: Json = serde_json::from_str(
            parsed["result"]["content"][0]["text"]
                .as_str()
                .expect("text"),
        )
        .expect("envelope");
        let curl = env["snippets"]["curl"].as_str().expect("curl");
        assert!(
            curl.contains("$CANTON_RS_TOKEN"),
            "NC-E3-6 snippet must mask token with $CANTON_RS_TOKEN: {curl}"
        );
        assert!(!curl.contains(&jwt_secret));
    }

    // Stateless HTTP spec: GET /mcp -> 405 Method Not Allowed.
    let (st, head, _b) = raw_http_call(mcp_port, "GET", "/mcp", &valid_host, &[], None);
    assert_eq!(st, 405, "GET /mcp must return 405");
    assert!(head.contains("Allow: POST"), "missing Allow header: {head}");

    // NC-E3-3: CVE-2026-42559 evil Host and evil Origin -> 403 Forbidden.
    let (st_host, _, _) = raw_http_call(
        mcp_port,
        "POST",
        "/mcp",
        &format!("evil.example:{mcp_port}"),
        &[],
        Some(init_req),
    );
    assert_eq!(st_host, 403, "NC-E3-3 evil Host must be 403");

    let (st_origin, _, _) = raw_http_call(
        mcp_port,
        "POST",
        "/mcp",
        &valid_host,
        &[("Origin", "https://evil.example")],
        Some(init_req),
    );
    assert_eq!(st_origin, 403, "NC-E3-3 evil Origin must be 403");

    // ECO3-04: verify SIGINT triggers graceful shutdown cleanly.
    #[cfg(unix)]
    {
        let pid = child.0.id();
        let t0 = Instant::now();
        // SAFETY: Sending SIGINT to our own spawned test child process via its valid PID.
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGINT) };
        assert_eq!(rc, 0, "failed to send SIGINT to MCP child");
        let exit_status = child.0.wait().expect("wait after SIGINT");
        assert!(
            exit_status.success(),
            "MCP HTTP server should exit 0 on SIGINT, got {exit_status}"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "SIGINT shutdown exceeded 3s: {:?}",
            t0.elapsed()
        );
    }

    // Confirm no static fixture mutation (`sample-contract.dar` stays 258,649 bytes).
    let dar_len = std::fs::metadata(sample_dar())
        .expect("sample dar meta")
        .len();
    assert_eq!(dar_len, 258_649);
    // Keep BTreeSet import meaningful across cfgs by asserting unique protected hub ports.
    let unique_hub: BTreeSet<u16> = PROTECTED_HUB_PORTS.into_iter().collect();
    assert_eq!(unique_hub.len(), 5);
}
