//! L0 unit tests for `canton-rs mcp` (`S-ECO-003`): `ECO3-01`, `ECO3-03`, `ECO3-04`, and
//! negative controls `NC-E3-1`..`NC-E3-6` plus compile-time `ReadOnlyRoute` disjointness proofs.

use std::collections::BTreeSet;
use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value as Json};
use tokio::sync::Notify;

use crate::commands::dpm_mcp::MAX_REQUEST_LINE_BYTES;
use crate::commands::exit_code::{decode_exit, EXIT_PREFLIGHT};
use crate::commands::supervisor::doctor::checks::PROTECTED_HUB_PORTS;

use super::http_transport::{bind_http_listener, serve_http};
use super::readonly_guard::{
    check_host_and_origin, dechunk_bytes, redact_token_text, validate_bind_and_port, McpRootGuard,
    ReadOnlyLedgerClient, ReadOnlyRoute,
};
use super::snippets::SnippetGenerator;
use super::tools::MCP_RESULT_SCHEMA;
use super::{McpArgs, McpServer, McpTransport, DEFAULT_MAX_ITEMS, DEFAULT_MCP_HTTP_PORT};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("canonicalize repo root")
}

fn base_args() -> McpArgs {
    McpArgs {
        transport: McpTransport::Stdio,
        bind: "127.0.0.1".to_string(),
        port: DEFAULT_MCP_HTTP_PORT,
        allow_non_loopback: false,
        name: None,
        state_dir: None,
        url: None,
        participant: None,
        pqs_pg_url: None,
        root: Some(repo_root()),
        dar: None,
        token_env: None,
        token_file: None,
        http_auth_token_env: None,
        allowed_parties: Vec::new(),
        max_items: DEFAULT_MAX_ITEMS,
    }
}

fn run_stdio_frames(server: &McpServer, input: &str) -> Vec<Json> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");
    let mut reader = Cursor::new(input.as_bytes().to_vec());
    let mut output = Vec::new();
    rt.block_on(server.run_stdio_loop(&mut reader, &mut output))
        .expect("run stdio loop");
    String::from_utf8(output)
        .expect("valid utf8 frames")
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid json frame"))
        .collect()
}

/// Mirror of `crates/apps/ledger-json-api/src/http.rs::is_command_or_write_path` plus admin
/// mutating routes (`POST /_quiesce*`, `POST /_xray`, `POST /v2/prune`, `POST /v2/traffic/*`).
fn is_write_or_mutating_path(method: &str, path: &str) -> bool {
    let without_query = path.split('?').next().unwrap_or(path);
    let clean = without_query.trim_end_matches('/');
    match method {
        "POST" => {
            clean.starts_with("/v2/commands/submit")
                || clean == "/v2/commands/async/submit"
                || clean == "/v2/commands/async/submit-reassignment"
                || clean.starts_with("/v2/interactive-submission/execute")
                || clean == "/v1/create"
                || clean == "/v1/exercise"
                || clean == "/v1/command/submit-and-wait"
                || clean == "/v2/command/submit-and-wait"
                || clean == "/v2/dars"
                || clean == "/v2/packages"
                || clean == "/v2/package-vetting/update"
                || clean == "/v2/admin/prune"
                || clean == "/v2/prune"
                || clean == "/v2/parties"
                || clean == "/v2/parties/external/allocate"
                || clean == "/v2/users"
                || (clean.starts_with("/v2/users/") && clean.ends_with("/rights"))
                || clean == "/v2/idps"
                || clean.starts_with("/_quiesce")
                || clean == "/_resume"
                || clean == "/_xray"
                || clean == "/v2/traffic/accounts"
                || clean == "/v2/traffic/prune"
                || clean == "/v2/traffic/events/prune"
        }
        "PATCH" | "DELETE" | "PUT" => true,
        _ => false,
    }
}

#[test]
fn mcp_readonly_route_whitelist_is_strictly_disjoint_from_write_paths() {
    let samples = ReadOnlyRoute::all_sample_routes();
    assert!(!samples.is_empty());
    for route in &samples {
        let method = route.method();
        let path = route.path().expect("valid sample route path");
        assert!(
            !is_write_or_mutating_path(method, &path),
            "ReadOnlyRoute::{route:?} ({method} {path}) overlaps mutating write path!"
        );
        assert!(
            !is_write_or_mutating_path(method, route.base_path()),
            "ReadOnlyRoute::{route:?} base path overlaps mutating write path!"
        );
    }

    // Negative check: every known write path is recognized by the reference predicate.
    for (m, p) in [
        ("POST", "/v2/commands/submit-and-wait"),
        ("POST", "/v2/interactive-submission/execute"),
        ("POST", "/v2/dars"),
        ("POST", "/v2/packages"),
        ("POST", "/v2/package-vetting/update"),
        ("POST", "/v2/admin/prune"),
        ("POST", "/v2/parties"),
        ("POST", "/v2/users"),
        ("POST", "/v2/users/alice/rights"),
        ("PATCH", "/v2/parties/alice::1220"),
        ("DELETE", "/v2/users/alice"),
        ("POST", "/_quiesce/pause"),
        ("POST", "/_xray"),
    ] {
        assert!(is_write_or_mutating_path(m, p), "expected write: {m} {p}");
    }

    // Reject path traversal / control chars in package_id segments.
    for bad in ["", "../admin", "foo/bar", "pkg?x=1", "pkg#frag", ".."] {
        assert!(
            ReadOnlyRoute::GetPackage {
                package_id: bad.to_string()
            }
            .path()
            .is_err(),
            "must reject unsafe package_id '{bad}'"
        );
        assert!(
            ReadOnlyRoute::GetPackageStatus {
                package_id: bad.to_string()
            }
            .path()
            .is_err(),
            "must reject unsafe status package_id '{bad}'"
        );
    }
}

#[test]
fn mcp_eco3_01_stdio_initialize_tools_list_and_resources_list() {
    let server = McpServer::from_args(&base_args()).expect("create server");
    let frames = run_stdio_frames(
        &server,
        concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"resources/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":5,"method":"resources/templates/list"}"#,
            "\n"
        ),
    );
    assert_eq!(frames.len(), 5, "notification must produce zero frames");
    assert_eq!(frames[0]["result"]["serverInfo"]["name"], "canton-rs-mcp");
    assert_eq!(frames[0]["result"]["protocolVersion"], "2025-03-26");
    assert!(frames[0]["result"]["capabilities"]["tools"].is_object());
    assert!(frames[0]["result"]["capabilities"]["resources"].is_object());
    assert_eq!(frames[1]["id"], 2);

    let tools = frames[2]["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_eq!(tools.len(), 11, "must expose exactly 11 read-only tools");

    let expected_names: BTreeSet<&str> = [
        "ledger_status",
        "ledger_list_parties",
        "ledger_query_acs",
        "ledger_list_updates",
        "ledger_list_packages",
        "pqs_query_active",
        "pqs_query_exercises",
        "dar_inspect",
        "dar_diff_and_upgrade_check",
        "dar_privacy_and_auth_audit",
        "daemon_doctor",
    ]
    .into_iter()
    .collect();

    let mut actual_names = BTreeSet::new();
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        actual_names.insert(name);
        let ann = &tool["annotations"];
        assert_eq!(ann["readOnlyHint"], true, "{name}: readOnlyHint");
        assert_eq!(ann["destructiveHint"], false, "{name}: destructiveHint");
        assert_eq!(ann["idempotentHint"], true, "{name}: idempotentHint");
        assert_eq!(ann["openWorldHint"], false, "{name}: openWorldHint");
    }
    assert_eq!(actual_names, expected_names);

    let res_uris: BTreeSet<&str> = frames[3]["result"]["resources"]
        .as_array()
        .expect("resources array")
        .iter()
        .filter_map(|r| r["uri"].as_str())
        .collect();
    assert_eq!(
        res_uris,
        BTreeSet::from(["canton://status", "canton://parties", "canton://packages"])
    );

    let templates = frames[4]["result"]["resourceTemplates"]
        .as_array()
        .expect("resourceTemplates");
    assert_eq!(templates.len(), 1);
    assert_eq!(templates[0]["uriTemplate"], "canton://acs/{party}");
}

#[test]
fn mcp_eco3_03_dar_inspect_diff_and_privacy_auth_audit() {
    let server = McpServer::from_args(&base_args()).expect("create server");
    let frames = run_stdio_frames(
        &server,
        concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dar_inspect","arguments":{"dar_path":"contracts/target/sample-contract.dar"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"dar_privacy_and_auth_audit","arguments":{"mode":"privacy","dar_path":"contracts/target/sample-contract.dar"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"dar_privacy_and_auth_audit","arguments":{"mode":"fuzz","dar_path":"contracts/target/sample-contract.dar","seeds":1,"steps":2}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"dar_diff_and_upgrade_check","arguments":{"old_dar_path":"contracts/fixtures/sdx006-v1/target/sdx006-pkg.dar","new_dar_path":"contracts/fixtures/sdx006-v2/target/sdx006-pkg.dar"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"dar_diff_and_upgrade_check","arguments":{"old_dar_path":"contracts/fixtures/sdx006-v1/target/sdx006-pkg.dar","new_dar_path":"contracts/fixtures/sdx006-v3-dropfield/target/sdx006-pkg.dar"}}}"#,
            "\n"
        ),
    );
    assert_eq!(frames.len(), 5);
    for (idx, frame) in frames.iter().enumerate() {
        assert_eq!(
            frame["result"]["isError"], false,
            "frame {idx} failed: {frame}"
        );
        let text = frame["result"]["content"][0]["text"]
            .as_str()
            .expect("content text");
        let parsed: Json = serde_json::from_str(text).expect("envelope json");
        assert_eq!(parsed["schema"], MCP_RESULT_SCHEMA);
        assert_eq!(parsed["readOnly"], true);
        assert!(!parsed["snippets"]["cli"].as_str().unwrap_or("").is_empty());
        assert!(!parsed["snippets"]["curl"].as_str().unwrap_or("").is_empty());
    }

    let inspect_env: Json = serde_json::from_str(
        frames[0]["result"]["content"][0]["text"]
            .as_str()
            .expect("txt"),
    )
    .expect("inspect json");
    assert_eq!(inspect_env["data"]["uploadCheck"], "accepted");

    let fuzz_env: Json = serde_json::from_str(
        frames[2]["result"]["content"][0]["text"]
            .as_str()
            .expect("txt"),
    )
    .expect("fuzz json");
    assert_eq!(fuzz_env["data"]["verdict"], "PASS");

    let good_diff: Json = serde_json::from_str(
        frames[3]["result"]["content"][0]["text"]
            .as_str()
            .expect("txt"),
    )
    .expect("diff ok json");
    assert_eq!(good_diff["data"]["upgradeCheck"]["passed"], true);

    let bad_diff: Json = serde_json::from_str(
        frames[4]["result"]["content"][0]["text"]
            .as_str()
            .expect("txt"),
    )
    .expect("diff fail json");
    assert_eq!(bad_diff["data"]["upgradeCheck"]["passed"], false);
}

#[test]
fn mcp_nc_e3_1_write_and_unregistered_tools_are_refused() {
    let server = McpServer::from_args(&base_args()).expect("create server");
    let frames = run_stdio_frames(
        &server,
        concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"submit_command","arguments":{}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"allocate_party","arguments":{"hint":"Evil"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"upload_dar","arguments":{"dar_path":"contracts/target/sample-contract.dar"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"prune_pqs","arguments":{"before_offset":10}}}"#,
            "\n"
        ),
    );
    assert_eq!(frames.len(), 4);
    for frame in &frames {
        assert_eq!(frame["result"]["isError"], true, "must refuse: {frame}");
        let msg = frame["result"]["content"][0]["text"]
            .as_str()
            .expect("error text");
        assert!(msg.contains("read-only"), "got: {msg}");
    }
}

#[test]
fn mcp_nc_e3_2_root_confinement_returns_identical_error_for_missing_and_outside() {
    let server = McpServer::from_args(&base_args()).expect("create server");
    let frames = run_stdio_frames(
        &server,
        concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dar_inspect","arguments":{"dar_path":"/etc/hosts"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"dar_inspect","arguments":{"dar_path":"/no/such/file.dar"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"daemon_doctor","arguments":{"manifest_path":"/etc/hosts"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"daemon_doctor","arguments":{"manifest_path":"/no/such/canton-daemon.yaml"}}}"#,
            "\n"
        ),
    );
    assert_eq!(frames.len(), 4);
    for f in &frames {
        assert_eq!(f["result"]["isError"], true);
    }
    let dar_outside = frames[0]["result"]["content"][0]["text"]
        .as_str()
        .expect("txt");
    let dar_missing = frames[1]["result"]["content"][0]["text"]
        .as_str()
        .expect("txt");
    assert!(dar_outside.contains("under the MCP root"), "{dar_outside}");
    assert_eq!(dar_outside, dar_missing, "must not leak path existence");

    let doc_outside = frames[2]["result"]["content"][0]["text"]
        .as_str()
        .expect("txt");
    let doc_missing = frames[3]["result"]["content"][0]["text"]
        .as_str()
        .expect("txt");
    assert_eq!(doc_outside, doc_missing, "must not leak manifest existence");

    #[cfg(unix)]
    {
        let tmp = std::env::temp_dir().join(format!("mcp-symlink-nc-e3-2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let link = tmp.join("escape.dar");
        std::os::unix::fs::symlink("/etc/hosts", &link).expect("symlink");
        let guard = McpRootGuard::new(&tmp, None).expect("guard");
        let sym_err = guard
            .resolve_client_path("escape.dar")
            .expect_err("symlink outside root must fail");
        let miss_err = guard
            .resolve_client_path("missing.dar")
            .expect_err("missing file must fail");
        assert_eq!(sym_err, miss_err);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}

#[test]
fn mcp_nc_e3_3_cve_2026_42559_host_and_origin_validation() {
    for (valid_host, bound_port) in [
        ("localhost", 80),
        ("LOCALHOST:18765", 18765),
        ("127.0.0.1", 80),
        ("127.0.0.1:18765", 18765),
        ("[::1]", 80),
        ("[::1]:18765", 18765),
    ] {
        assert!(
            check_host_and_origin(Some(valid_host), None, bound_port, false).is_ok(),
            "should accept loopback Host '{valid_host}' on port {bound_port}"
        );
    }
    for (valid_host, valid_origin, bound_port) in [
        ("localhost:18080", "http://localhost:18080", 18080),
        ("127.0.0.1:18080", "http://127.0.0.1:18080", 18080),
        ("[::1]:18080", "http://[::1]:18080", 18080),
    ] {
        assert!(
            check_host_and_origin(Some(valid_host), Some(valid_origin), bound_port, false).is_ok(),
            "should accept exact loopback Origin '{valid_origin}' for Host '{valid_host}'"
        );
    }

    assert!(check_host_and_origin(None, None, 18765, false).is_err());
    for bad_host in [
        "",
        "evil.example",
        "evil.example:18765",
        "127.0.0.1.evil.example:18765",
        "localhost.attacker.tld",
        "0.0.0.0:18765",
        "192.168.1.10:18765",
        "localhost@evil.example",
        "localhost/mcp",
        "127.0.0.1:9999",
    ] {
        assert!(
            check_host_and_origin(Some(bad_host), None, 18765, false).is_err(),
            "must reject Host '{bad_host}'"
        );
    }
    for bad_origin in [
        "https://evil.example",
        "http://attacker.tld:18765",
        "null",
        "file:///etc/passwd",
        "http://127.0.0.1.nip.io:18765",
        // RT-015: cross-port, cross-host, and scheme mismatches must all be rejected.
        "http://127.0.0.1:3000",
        "http://localhost:18765",
        "https://127.0.0.1:18765",
    ] {
        assert!(
            check_host_and_origin(Some("127.0.0.1:18765"), Some(bad_origin), 18765, false).is_err(),
            "must reject Origin '{bad_origin}'"
        );
    }
    // RT-015: allow_non_loopback == true must NOT accept arbitrary localhost Origins.
    assert!(check_host_and_origin(
        Some("app.example:18080"),
        Some("http://localhost:9999"),
        18080,
        true
    )
    .is_err());
    assert!(check_host_and_origin(
        Some("app.example:18080"),
        Some("http://localhost:18080"),
        18080,
        true
    )
    .is_err());
    assert!(check_host_and_origin(
        Some("app.example:18080"),
        Some("http://app.example:18080"),
        18080,
        true
    )
    .is_ok());
}

#[test]
fn mcp_nc_e3_4_bind_and_protected_hub_ports_fail_with_exit_preflight() {
    assert!(validate_bind_and_port("127.0.0.1", 18765, false).is_ok());
    assert!(validate_bind_and_port("localhost", 18765, false).is_ok());
    assert!(validate_bind_and_port("::1", 18765, false).is_ok());

    for non_loop in ["0.0.0.0", "::", "192.168.1.25", "10.0.0.5"] {
        let err = validate_bind_and_port(non_loop, 18765, false)
            .expect_err("non-loopback without opt-in must fail");
        assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT, "{err}");
        assert!(
            validate_bind_and_port(non_loop, 18765, true).is_ok(),
            "--allow-non-loopback should allow {non_loop}"
        );
    }

    for hub_port in PROTECTED_HUB_PORTS {
        let err = validate_bind_and_port("127.0.0.1", hub_port, false)
            .expect_err("hub port must be rejected");
        assert_eq!(
            decode_exit(&err).0,
            EXIT_PREFLIGHT,
            "port {hub_port}: {err}"
        );
        let err_opt_in = validate_bind_and_port("0.0.0.0", hub_port, true)
            .expect_err("hub port must be rejected even with --allow-non-loopback");
        assert_eq!(decode_exit(&err_opt_in).0, EXIT_PREFLIGHT);
    }
}

#[test]
fn mcp_nc_e3_5_oversized_stdio_line_returns_32600_and_keeps_serving() {
    let server = McpServer::from_args(&base_args()).expect("create server");
    let mut requests = String::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping","pad":""#);
    requests.push_str(&"x".repeat(MAX_REQUEST_LINE_BYTES as usize + 10));
    requests.push_str("\"}\n");
    requests.push_str(r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#);
    requests.push('\n');

    let frames = run_stdio_frames(&server, &requests);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0]["error"]["code"], -32600);
    assert_eq!(frames[1]["id"], 2);
    assert_eq!(frames[1]["result"], json!({}));
}

#[test]
fn mcp_nc_e3_6_secret_masking_and_deterministic_snippets() {
    let secret = "eyJhbGciOiJIUzI1NiJ9.SUPER_SECRET_PAYLOAD_9999.SIG";
    let client = ReadOnlyLedgerClient::from_url("http://127.0.0.1:47100", Some(secret.to_string()))
        .expect("client");
    assert_eq!(client.host(), "127.0.0.1");
    assert_eq!(client.port(), 47100);
    assert_eq!(client.token_for_upstream(), Some(secret));

    let dbg_str = format!("{client:?}");
    assert!(
        !dbg_str.contains(secret),
        "Debug output leaked secret: {dbg_str}"
    );
    assert!(dbg_str.contains("<redacted>"));

    let gen = SnippetGenerator::new(Some(client.base_url().to_string()), client.has_token());
    let acs_a = gen.for_query_acs("Bank::1220abc", Some("#pkg:Mod:Ent"), Some(14), 200);
    let acs_b = gen.for_query_acs("Bank::1220abc", Some("#pkg:Mod:Ent"), Some(14), 200);
    assert_eq!(acs_a, acs_b, "snippets must be deterministic");
    assert!(acs_a.curl.contains("$CANTON_RS_TOKEN"));
    assert!(acs_a.cli.contains("--token-env CANTON_RS_TOKEN"));
    assert!(!acs_a.curl.contains(secret));
    assert!(!acs_a.cli.contains(secret));

    let ev = gen.for_contract_events("00cid123", "Bank::1220abc");
    assert!(ev.curl.contains("/v2/events/events-by-contract-id"));
    assert!(ev.curl.contains("$CANTON_RS_TOKEN"));

    let pqs_a = gen.for_pqs_active(Some("Mod:Ent"), Some("Bank::1"), Some(r#"{"a":1}"#));
    assert!(pqs_a.cli.contains("$CANTON_RS_PQS_PG_URL"));
    let pqs_e = gen.for_pqs_exercises(Some("Mod:Ent"), Some("Transfer"));
    assert!(pqs_e.cli.contains("$CANTON_RS_PQS_PG_URL"));

    let redacted = redact_token_text(&format!("upstream failed with {secret}"), Some(secret));
    assert!(!redacted.contains(secret));
    assert!(redacted.contains("$CANTON_RS_TOKEN"));
}

fn raw_http_exchange(port: u16, raw_request: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect mcp http");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    stream
        .write_all(raw_request.as_bytes())
        .expect("write http request");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).expect("read http response");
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

#[test]
fn mcp_eco3_04_http_transport_guards_403_405_413_and_bounded_notify_shutdown() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio rt");

    let server = Arc::new(McpServer::from_args(&base_args()).expect("server"));
    let listener = rt
        .block_on(bind_http_listener("127.0.0.1", 0, false))
        .expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    let shutdown = Arc::new(Notify::new());
    let srv_shutdown = Arc::clone(&shutdown);

    let handle = rt.spawn(async move {
        serve_http(
            listener,
            server,
            false,
            srv_shutdown,
            Duration::from_secs(2),
        )
        .await
    });

    // 1. Valid POST /mcp initialize
    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let (st, _h, body) = raw_http_exchange(
        port,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
            init_body.len()
        ),
    );
    assert_eq!(st, 200, "body={body}");
    let init_json: Json = serde_json::from_str(&body).expect("init json");
    assert_eq!(init_json["result"]["serverInfo"]["name"], "canton-rs-mcp");

    // 2. Notification returns 202 Accepted
    let notif_body = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let (st, _h, _b) = raw_http_exchange(
        port,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{notif_body}",
            notif_body.len()
        ),
    );
    assert_eq!(st, 202);

    // 3. GET /mcp returns 405 Method Not Allowed with Allow: POST
    let (st, head, _b) = raw_http_exchange(
        port,
        &format!("GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    );
    assert_eq!(st, 405);
    assert!(head.contains("Allow: POST"), "head={head}");

    // 4. NC-E3-3: DNS Rebinding evil Host -> 403 Forbidden
    let (st, _h, _b) = raw_http_exchange(
        port,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: evil.example:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
            init_body.len()
        ),
    );
    assert_eq!(st, 403, "evil Host must be 403");

    // 5. NC-E3-3: Cross-origin evil Origin -> 403 Forbidden
    let (st, _h, _b) = raw_http_exchange(
        port,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
            init_body.len()
        ),
    );
    assert_eq!(st, 403, "evil Origin must be 403");

    // 5b. NC-E3-3 smuggling regression: duplicate Origin headers (evil + loopback) -> 403 Forbidden
    let (st, _h, _b) = raw_http_exchange(
        port,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
            init_body.len()
        ),
    );
    assert_eq!(st, 403, "duplicate Origin (evil then loopback) must be 403");

    let (st, _h, _b) = raw_http_exchange(
        port,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nOrigin: http://localhost:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
            init_body.len()
        ),
    );
    assert_eq!(st, 403, "any duplicate Origin header must be 403");

    // 6. NC-E3-5: Oversized Content-Length > 1 MiB -> 413 + JSON-RPC -32600, server stays healthy
    let oversized_len = MAX_REQUEST_LINE_BYTES + 10;
    let (st, _h, body) = raw_http_exchange(
        port,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {oversized_len}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert_eq!(st, 413, "oversized body must be 413");
    let err_json: Json = serde_json::from_str(&body).expect("413 json");
    assert_eq!(err_json["error"]["code"], -32600);

    // Server still responds cleanly after oversized probe.
    let ping_body = r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#;
    let (st, _h, body) = raw_http_exchange(
        port,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping_body}",
            ping_body.len()
        ),
    );
    assert_eq!(st, 200);
    assert_eq!(serde_json::from_str::<Json>(&body).expect("ping")["id"], 9);

    // 7. Graceful Notify shutdown completes cleanly within bounded time.
    let t0 = Instant::now();
    shutdown.notify_waiters();
    let res = rt.block_on(handle).expect("join serve_http");
    assert!(res.is_ok(), "serve_http shutdown error: {res:?}");
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "shutdown took too long: {:?}",
        t0.elapsed()
    );
}

#[test]
fn mcp_readonly_client_raw_bytes_and_get_enforcement() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock");
    let port = listener.local_addr().expect("addr").port();
    let handle = std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nDALF",
            );
        }
    });

    let client =
        ReadOnlyLedgerClient::from_url(&format!("http://127.0.0.1:{port}"), None).expect("client");
    let (st, bytes) = client
        .request_raw_bytes(&ReadOnlyRoute::GetPackage {
            package_id: "abc123".to_string(),
        })
        .expect("fetch raw bytes");
    assert_eq!(st, 200);
    assert_eq!(bytes, b"DALF");
    assert!(client
        .request_raw_bytes(&ReadOnlyRoute::ActiveContractsPage)
        .is_err());
    let _ = handle.join();
}

#[test]
fn mcp_readonly_client_decodes_chunked_raw_bytes_and_guards_chunk_overflow() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind chunked mock");
    let port = listener.local_addr().expect("addr").port();
    let handle = std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                  4;ext=1\r\nDALF\r\n6\r\n-BYTES\r\n0\r\n\r\n",
            );
        }
    });

    let client =
        ReadOnlyLedgerClient::from_url(&format!("http://127.0.0.1:{port}"), None).expect("client");
    let (st, bytes) = client
        .request_raw_bytes(&ReadOnlyRoute::GetPackage {
            package_id: "chunked-pkg".to_string(),
        })
        .expect("fetch chunked raw bytes");
    assert_eq!(st, 200);
    assert_eq!(bytes, b"DALF-BYTES");
    let _ = handle.join();

    // Negative controls: overflowing hex size, truncated chunk, missing CRLF, missing terminator.
    assert!(dechunk_bytes(b"ffffffffffffffff\r\nabcd\r\n0\r\n\r\n").is_err());
    assert!(dechunk_bytes(b"10\r\nshort\r\n0\r\n\r\n").is_err());
    assert!(dechunk_bytes(b"4\r\nDALFXX0\r\n\r\n").is_err());
    assert!(dechunk_bytes(b"4\r\nDALF\r\n").is_err());
}

#[test]
fn mcp_rt014_party_scope_resolution_and_jwt_claim_extraction() {
    use super::readonly_guard::extract_jwt_party_scope;

    // Admin JWT is not party-restricted.
    let admin_jwt =
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJwYXJ0aWNpcGFudF9hZG1pbiIsImFkbWluIjp0cnVlfQ.sig";
    assert_eq!(extract_jwt_party_scope(admin_jwt), None);

    // Single-party Daml JWT (`actAs: ["Alice::1220aaa"]`) extracts scoped party set.
    let alice_payload_b64 =
        "eyJodHRwczovL2RhbWwuY29tL2xlZGdlci1hcGkiOnsiYWN0QXMiOlsiQWxpY2U6OjEyMjBhYWEiXSwicmVhZEFzIjpbXX19";
    let alice_jwt = format!("eyJhbGciOiJIUzI1NiJ9.{alice_payload_b64}.sig");
    let extracted = extract_jwt_party_scope(&alice_jwt).expect("scoped party");
    assert_eq!(extracted, BTreeSet::from(["Alice::1220aaa".to_string()]));

    // Explicit --allowed-party scopes resolve_scoped_parties(None) and rejects other parties.
    let mut args = base_args();
    args.allowed_parties = vec!["Alice::1220aaa".to_string()];
    let server = McpServer::from_args(&args).expect("scoped server");
    assert_eq!(
        server.resolve_scoped_parties(None).expect("default scope"),
        Some(vec!["Alice::1220aaa".to_string()])
    );
    assert_eq!(
        server
            .resolve_scoped_parties(Some("Alice::1220aaa"))
            .expect("matching party"),
        Some(vec!["Alice::1220aaa".to_string()])
    );
    assert!(
        server.resolve_scoped_parties(Some("Bob::1220bbb")).is_err(),
        "out-of-scope party must be rejected"
    );
    assert!(server.check_party_allowed("Bob::1220bbb").is_err());
}

#[test]
fn mcp_rt012_manifest_validator_blocks_env_interpolation_and_hocon_include_escape() {
    use super::local_tools::validate_mcp_doctor_manifest;

    let tmp = std::env::temp_dir().join(format!("mcp-rt012-unit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let guard = McpRootGuard::new(&tmp, None).expect("guard");

    // 1. `${VAR}` interpolation rejected.
    let env_yaml = tmp.join("env.yaml");
    std::fs::write(
        &env_yaml,
        "name: t\nservices:\n  p1:\n    role: participant\n    dars: [\"/${SECRET}.dar\"]\n",
    )
    .expect("write env yaml");
    let err = validate_mcp_doctor_manifest(&guard, &env_yaml).expect_err("must reject ${VAR}");
    assert!(err.contains("variable interpolation"), "err={err}");

    // 2. Out-of-root HOCON include rejected with identical error for existing vs missing file.
    let conf_a = tmp.join("a.conf");
    std::fs::write(&conf_a, "include file(\"/etc/hosts\")\n").expect("write conf_a");
    let yaml_a = tmp.join("a.yaml");
    std::fs::write(&yaml_a, "name: a\ncanton_conf: ./a.conf\n").expect("write yaml_a");

    let conf_b = tmp.join("b.conf");
    std::fs::write(&conf_b, "include file(\"/no/such/file-rt012.conf\")\n").expect("write conf_b");
    let yaml_b = tmp.join("b.yaml");
    std::fs::write(&yaml_b, "name: b\ncanton_conf: ./b.conf\n").expect("write yaml_b");

    let err_a = validate_mcp_doctor_manifest(&guard, &yaml_a).expect_err("must reject /etc/hosts");
    let err_b = validate_mcp_doctor_manifest(&guard, &yaml_b).expect_err("must reject missing");
    assert_eq!(err_a, err_b, "HOCON include escape must not leak existence");

    let _ = std::fs::remove_dir_all(&tmp);
}
