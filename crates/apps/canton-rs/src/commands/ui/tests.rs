//! L0 unit tests for `canton-rs ui` (`S-ECO-004`):
//! `ECO4-01`, `NC-E4-1`..`NC-E4-5`, SSE concurrency cap (`503`), snippet token masking,
//! `build_raw_event_tree`, and local DAR / single-DALF / fallback package inspection.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value as Json};
use tokio::sync::Notify;

use crate::commands::exit_code::{decode_exit, EXIT_PREFLIGHT};
use crate::commands::supervisor::doctor::checks::PROTECTED_HUB_PORTS;
use crate::commands::supervisor::projection::build_raw_event_tree;

use super::api_proxy::{parse_query_params, validate_path_param};
use super::packages::{decode_single_dalf_inspection, handle_package_inspect};
use super::server::{bind_ui_listener, serve_ui, APP_JS, INDEX_HTML, STYLE_CSS, UI_CSP_HEADER};
use super::snippets::{redact_snippets, UiSnippets};
use super::ws_bridge::MAX_CONCURRENT_SSE_STREAMS;
use super::{UiArgs, UiServer, DEFAULT_UI_PORT};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("canonicalize repo root")
}

fn sample_dar() -> PathBuf {
    repo_root().join("contracts/target/sample-contract.dar")
}

fn base_args() -> UiArgs {
    UiArgs {
        name: None,
        state_dir: None,
        url: None,
        participant: None,
        bind: "127.0.0.1".to_string(),
        port: DEFAULT_UI_PORT,
        allow_non_loopback: false,
        token_env: None,
        token_file: None,
        http_auth_token_env: None,
        dars: Vec::new(),
        open: false,
    }
}

fn raw_http_exchange(port: u16, raw_request: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect ui http");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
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

fn assert_security_headers(head: &str, context: &str) {
    assert!(
        head.contains(&format!("Content-Security-Policy: {UI_CSP_HEADER}")),
        "{context}: missing exact CSP header in:\n{head}"
    );
    assert!(
        head.contains("X-Content-Type-Options: nosniff"),
        "{context}: missing X-Content-Type-Options: nosniff in:\n{head}"
    );
    assert!(
        head.contains("Referrer-Policy: no-referrer"),
        "{context}: missing Referrer-Policy: no-referrer in:\n{head}"
    );
}

#[test]
fn ui_nc_e4_1_non_loopback_bind_rejected_with_exit_preflight() {
    let env_name = "CANTON_RS_UI_TEST_HTTP_AUTH_TOKEN_NC_E4_1";
    std::env::set_var(env_name, "test-ui-listener-secret-token");
    for bind in ["0.0.0.0", "::", "192.168.1.42", "10.0.0.5"] {
        let mut args = base_args();
        args.bind = bind.to_string();
        args.allow_non_loopback = false;
        let err = UiServer::from_args(&args).expect_err("non-loopback bind must fail");
        assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT, "bind={bind}: {err}");

        // RT-014: --allow-non-loopback without --http-auth-token-env must ALSO fail closed (exit 2).
        args.allow_non_loopback = true;
        let err_no_auth = UiServer::from_args(&args)
            .expect_err("non-loopback without --http-auth-token-env must fail");
        assert_eq!(
            decode_exit(&err_no_auth).0,
            EXIT_PREFLIGHT,
            "bind={bind}: {err_no_auth}"
        );

        // With explicit --http-auth-token-env, --allow-non-loopback succeeds.
        args.http_auth_token_env = Some(env_name.to_string());
        assert!(
            UiServer::from_args(&args).is_ok(),
            "--allow-non-loopback with --http-auth-token-env should allow {bind}"
        );
    }
    std::env::remove_var(env_name);
}

#[test]
fn ui_nc_e4_2_all_protected_hub_ports_rejected_with_exit_preflight() {
    for hub_port in PROTECTED_HUB_PORTS {
        let mut args = base_args();
        args.port = hub_port;
        let err = UiServer::from_args(&args).expect_err("hub port must be rejected");
        assert_eq!(
            decode_exit(&err).0,
            EXIT_PREFLIGHT,
            "port={hub_port}: {err}"
        );

        args.bind = "0.0.0.0".to_string();
        args.allow_non_loopback = true;
        let err_opt_in =
            UiServer::from_args(&args).expect_err("hub port must fail even with opt-in");
        assert_eq!(decode_exit(&err_opt_in).0, EXIT_PREFLIGHT);
    }
}

#[test]
fn ui_nc_e4_5_embedded_assets_zero_cdn_zero_inner_html_and_strict_csp() {
    let assets = [
        ("index.html", INDEX_HTML),
        ("app.js", APP_JS),
        ("style.css", STYLE_CSS),
    ];
    let forbidden_tokens = [
        "http://",
        "https://",
        "innerhtml",
        "outerhtml",
        "insertadjacenthtml",
        "document.write",
        "eval(",
        "new function",
    ];

    for (name, content) in assets {
        assert!(!content.trim().is_empty(), "asset {name} must not be empty");
        let lower = content.to_ascii_lowercase();
        for tok in forbidden_tokens {
            assert!(
                !lower.contains(tok),
                "NC-E4-5 VIOLATION: embedded asset {name} contains forbidden pattern '{tok}'"
            );
        }
    }

    // Verify no inline script/style blocks or inline event handler attributes in index.html.
    assert!(
        !INDEX_HTML.contains("<style"),
        "NC-E4-5: index.html must not contain inline <style>"
    );
    assert!(
        !INDEX_HTML.contains("onclick="),
        "NC-E4-5: index.html must not contain inline onclick handlers"
    );
    assert!(
        INDEX_HTML.contains("Read-Only · Participant-Scoped View"),
        "index.html must display Participant-Scoped View badge"
    );

    // Verify strict CSP directives and absence of unsafe-inline / unsafe-eval.
    for required in [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "connect-src 'self'",
        "img-src 'self' data:",
        "object-src 'none'",
        "frame-ancestors 'none'",
        "base-uri 'self'",
    ] {
        assert!(
            UI_CSP_HEADER.contains(required),
            "CSP missing '{required}': {UI_CSP_HEADER}"
        );
    }
    assert!(!UI_CSP_HEADER.contains("unsafe-inline"));
    assert!(!UI_CSP_HEADER.contains("unsafe-eval"));
}

#[test]
fn ui_nc_e4_3_nc_e4_4_http_server_guards_403_405_404_csp_and_duplicate_origin() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio rt");

    let server = Arc::new(UiServer::from_args(&base_args()).expect("create ui server"));
    let listener = rt
        .block_on(bind_ui_listener("127.0.0.1", 0, false))
        .expect("bind ephemeral ui port");
    let port = listener.local_addr().expect("local addr").port();
    let shutdown = Arc::new(Notify::new());
    let srv_shutdown = Arc::clone(&shutdown);

    let handle = rt.spawn(async move {
        serve_ui(
            listener,
            server,
            false,
            srv_shutdown,
            Duration::from_secs(2),
        )
        .await
    });

    // ECO4-01: embedded static assets serve 200 OK with strict security headers.
    for (path, expected_ct) in [
        ("/", "Content-Type: text/html; charset=utf-8"),
        (
            "/assets/app.js",
            "Content-Type: application/javascript; charset=utf-8",
        ),
        ("/assets/style.css", "Content-Type: text/css; charset=utf-8"),
    ] {
        let (st, head, body) = raw_http_exchange(
            port,
            &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
        );
        assert_eq!(st, 200, "GET {path} failed");
        assert!(head.contains(expected_ct), "GET {path} head={head}");
        assert_security_headers(&head, path);
        assert!(!body.is_empty());
    }

    // NC-E4-3: write/non-GET methods are refused with 405 + Allow: GET + security headers.
    for (method, path) in [
        ("POST", "/api/v1/commands/submit"),
        ("POST", "/api/v1/parties"),
        ("DELETE", "/api/v1/acs"),
        ("PUT", "/api/v1/packages"),
        ("PATCH", "/api/v1/health"),
    ] {
        let (st, head, _body) = raw_http_exchange(
            port,
            &format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        );
        assert_eq!(st, 405, "{method} {path} must return 405");
        assert!(head.contains("Allow: GET"), "{method} {path} head={head}");
        assert_security_headers(&head, path);
    }

    // Unknown GET path -> 404 Not Found with security headers.
    let (st, head, _body) = raw_http_exchange(
        port,
        &format!(
            "GET /api/v1/commands/submit HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert_eq!(st, 404);
    assert_security_headers(&head, "404");

    // NC-E4-4: DNS Rebinding / CSRF evil Host, evil Origin, duplicate Origin, conflicting :authority -> 403.
    let forbidden_cases = [
        (
            "evil Host",
            format!(
                "GET / HTTP/1.1\r\nHost: attacker.tld:{port}\r\nConnection: close\r\n\r\n"
            ),
        ),
        (
            "evil Origin",
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://attacker.tld\r\nConnection: close\r\n\r\n"
            ),
        ),
        (
            "duplicate Origin (evil + loopback)",
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://attacker.tld\r\nOrigin: http://127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            ),
        ),
        (
            "duplicate Origin (both loopback)",
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nOrigin: http://localhost:{port}\r\nConnection: close\r\n\r\n"
            ),
        ),
        (
            "conflicting :authority",
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n:authority: attacker.tld:{port}\r\nConnection: close\r\n\r\n"
            ),
        ),
        (
            "evil :authority without Host",
            format!(
                "GET / HTTP/1.1\r\n:authority: attacker.tld:{port}\r\nConnection: close\r\n\r\n"
            ),
        ),
    ];
    for (label, req) in forbidden_cases {
        let (st, head, _body) = raw_http_exchange(port, &req);
        assert_eq!(st, 403, "NC-E4-4 {label} must return 403");
        assert_security_headers(&head, label);
    }

    // Bounded Notify shutdown completes cleanly.
    let t0 = Instant::now();
    shutdown.notify_waiters();
    let res = rt.block_on(handle).expect("join serve_ui");
    assert!(res.is_ok(), "serve_ui shutdown error: {res:?}");
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "shutdown took {:?}",
        t0.elapsed()
    );
}

#[test]
fn ui_snippets_mask_bearer_token_and_are_deterministic() {
    let secret = "eyJhbGciOiJIUzI1NiJ9.UI_SECRET_PAYLOAD_7777.SIG";
    let gen = UiSnippets::new(Some("http://127.0.0.1:47100".to_string()), true);

    let all = [
        gen.for_health(Some("p1")),
        gen.for_parties(50, None),
        gen.for_acs("Bank::1220abc", Some("#pkg:Mod:Ent"), Some(42), 200),
        gen.for_contract("00cid001", "Bank::1220abc"),
        gen.for_updates("Bank::1220abc", 0, Some(42), 50),
        gen.for_updates_stream("Bank::1220abc", 42),
        gen.for_packages(),
        gen.for_package_inspect("deadbeef1234", Some("contracts/target/sample-contract.dar")),
        gen.for_package_inspect("deadbeef1234", None),
    ];
    for sn in &all {
        assert!(!sn.cli.is_empty());
        assert!(!sn.curl.is_empty());
        assert!(sn.ledger_api.is_some());
        assert!(
            sn.curl.contains("$CANTON_RS_TOKEN"),
            "curl missing $CANTON_RS_TOKEN: {}",
            sn.curl
        );
        assert!(!sn.cli.contains(secret));
        assert!(!sn.curl.contains(secret));
    }

    // Determinism check
    let stream_a = gen.for_updates_stream("Bank::1220abc", 10);
    let stream_b = gen.for_updates_stream("Bank::1220abc", 10);
    assert_eq!(stream_a, stream_b);

    // Belt-and-suspenders redaction check
    let leaked = crate::commands::mcp::snippets::CopyableSnippets {
        cli: format!("canton-rs --token {secret}"),
        curl: format!("curl -H 'Authorization: Bearer {secret}'"),
        ledger_api: None,
    };
    let clean = redact_snippets(leaked, Some(secret));
    let clean_str = clean.to_string();
    assert!(!clean_str.contains(secret));
    assert!(clean_str.contains("$CANTON_RS_TOKEN"));
}

#[test]
fn ui_package_inspect_local_dar_single_dalf_and_corrupt_fallback() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio rt");

    let dar_path = sample_dar();
    let loaded = lf_archive::load_dar_file_allow_dev(&dar_path).expect("load sample dar");
    let main_pkg_id = loaded.archive.main_package_id;

    // 1. Local --dar inspection matches sample-contract main package.
    let mut args = base_args();
    args.dars = vec![dar_path.display().to_string()];
    let server = UiServer::from_args(&args).expect("ui server with --dar");
    let resp = rt.block_on(handle_package_inspect(&server, &main_pkg_id));
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body["data"]["source"], "local-dar");
    assert_eq!(resp.body["data"]["package"]["packageId"], main_pkg_id);
    let modules = resp.body["data"]["package"]["modules"]
        .as_array()
        .expect("modules array");
    let asset_mod = modules
        .iter()
        .find(|m| m["name"] == "AssetHolding")
        .expect("AssetHolding module");
    let asset_tpl = asset_mod["templates"]
        .as_array()
        .expect("templates")
        .iter()
        .find(|t| t["name"] == "AssetHolding")
        .expect("AssetHolding template");
    assert!(!asset_tpl["fields"].as_array().expect("fields").is_empty());
    assert!(!asset_tpl["choices"].as_array().expect("choices").is_empty());

    // 2. Single-DALF payload decoding (both raw ArchivePayload and full Archive bytes).
    let dar_bytes = std::fs::read(&dar_path).expect("read dar bytes");
    let entries = lf_archive::dalf_entries(&dar_bytes).expect("dalf entries");
    let (_, archive_bytes, payload_bytes) = entries
        .into_iter()
        .find(|(id, _, _)| id == &main_pkg_id)
        .expect("main dalf entry");

    let from_payload =
        decode_single_dalf_inspection(&main_pkg_id, &payload_bytes).expect("decode raw payload");
    let from_archive =
        decode_single_dalf_inspection(&main_pkg_id, &archive_bytes).expect("decode archive");
    assert_eq!(from_payload.modules, from_archive.modules);
    assert!(from_payload
        .modules
        .iter()
        .any(|m| m.name == "AssetHolding"));

    // 3. Corrupt single-DALF bytes from upstream fall back safely to metadata-fallback (HTTP 200).
    let mock_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock participant");
    let mock_port = mock_listener.local_addr().expect("addr").port();
    let mock_thread = std::thread::spawn(move || {
        // Expect 3 requests: GET /v2/packages/{id}, POST /v2/package-vetting/list, GET /v2/packages/{id}/status
        for _ in 0..3 {
            if let Ok((mut s, _)) = mock_listener.accept() {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 1024];
                let header_end = loop {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                    let n = s.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break 0;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                };
                let head_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let content_len: usize = head_str
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while raw.len() < header_end + 4 + content_len {
                    let n = s.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                }
                if head_str.starts_with("GET /v2/packages/corrupt123/status") {
                    let body = r#"{"packageStatus":"PACKAGE_STATUS_REGISTERED"}"#;
                    let _ = s.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    );
                } else if head_str.starts_with("POST /v2/package-vetting/list") {
                    let body = r#"{"vettedPackages":[{"packages":[{"packageId":"corrupt123","packageName":"demo-pkg","packageVersion":"1.2.3"}]}]}"#;
                    let _ = s.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    );
                } else {
                    let body = b"NOT-A-VALID-DALF-PROTOBUF";
                    let _ = s.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .as_bytes(),
                    );
                    let _ = s.write_all(body);
                }
                let _ = s.flush();
            }
        }
    });

    let mut fallback_args = base_args();
    fallback_args.url = Some(format!("http://127.0.0.1:{mock_port}"));
    let fallback_server = UiServer::from_args(&fallback_args).expect("fallback server");
    let fallback_resp = rt.block_on(handle_package_inspect(&fallback_server, "corrupt123"));
    let _ = mock_thread.join();

    assert_eq!(fallback_resp.status, 200);
    assert_eq!(fallback_resp.body["data"]["source"], "metadata-fallback");
    assert_eq!(fallback_resp.body["data"]["package"]["name"], "demo-pkg");
    assert_eq!(fallback_resp.body["data"]["package"]["version"], "1.2.3");
    assert!(fallback_resp.body["data"]["decodeWarning"].is_string());
}

#[test]
fn ui_event_tree_preserves_nested_hierarchy_and_real_ids() {
    let cid_parent = "00aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let cid_child = "00bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let bank = "Bank::1220aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let raw_events = vec![
        json!({
            "ExercisedEvent": {
                "nodeId": 0,
                "lastDescendantNodeId": 2,
                "contractId": cid_parent,
                "templateId": "pkg1:AssetHolding:AssetHolding",
                "choice": "Transfer",
                "consuming": true,
                "actingParties": [bank],
                "witnessParties": [bank],
                "choiceArgument": { "newOwner": bank }
            }
        }),
        json!({
            "CreatedEvent": {
                "nodeId": 1,
                "contractId": cid_child,
                "templateId": "pkg1:AssetHolding:AssetHolding",
                "signatories": [bank],
                "observers": [],
                "witnessParties": [bank],
                "createArgument": { "amount": "50.0" }
            }
        }),
        json!({
            "ArchivedEvent": {
                "nodeId": 2,
                "contractId": cid_parent,
                "templateId": "pkg1:AssetHolding:AssetHolding",
                "witnessParties": [bank]
            }
        }),
    ];

    let tree = build_raw_event_tree(&raw_events);
    assert_eq!(tree.len(), 1, "root should be single Exercised node");
    assert_eq!(tree[0].kind, "Exercised");
    assert_eq!(tree[0].contract_id, cid_parent);
    assert_eq!(tree[0].choice.as_deref(), Some("Transfer"));
    assert_eq!(tree[0].consuming, Some(true));
    assert_eq!(tree[0].witness_parties, vec![bank.to_string()]);
    assert_eq!(tree[0].children.len(), 2);
    assert_eq!(tree[0].children[0].kind, "Created");
    assert_eq!(tree[0].children[0].contract_id, cid_child);
    assert_eq!(tree[0].children[1].kind, "Archived");
    assert_eq!(tree[0].children[1].contract_id, cid_parent);
}

#[test]
fn ui_sse_max_concurrent_streams_returns_503() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio rt");

    let server = Arc::new(UiServer::from_args(&base_args()).expect("ui server"));
    let held_permits: Vec<_> = (0..MAX_CONCURRENT_SSE_STREAMS)
        .map(|_| {
            Arc::clone(server.sse_permits())
                .try_acquire_owned()
                .expect("acquire permit")
        })
        .collect();
    assert_eq!(held_permits.len(), 16);

    let listener = rt
        .block_on(bind_ui_listener("127.0.0.1", 0, false))
        .expect("bind ui port");
    let port = listener.local_addr().expect("addr").port();
    let shutdown = Arc::new(Notify::new());
    let srv_shutdown = Arc::clone(&shutdown);
    let srv = Arc::clone(&server);

    let handle = rt.spawn(async move {
        serve_ui(listener, srv, false, srv_shutdown, Duration::from_secs(2)).await
    });

    let (st, head, body) = raw_http_exchange(
        port,
        &format!(
            "GET /api/v1/updates/stream?party=Bank HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert_eq!(
        st, 503,
        "17th concurrent SSE stream must return 503: {body}"
    );
    assert_security_headers(&head, "503 SSE cap");
    let parsed: Json = serde_json::from_str(&body).expect("503 json");
    assert!(parsed["error"]
        .as_str()
        .unwrap_or("")
        .contains("maximum concurrent SSE streams"));

    drop(held_permits);
    shutdown.notify_waiters();
    assert!(rt.block_on(handle).expect("join serve_ui").is_ok());
}

#[test]
fn ui_query_params_decode_form_plus_as_space_and_preserve_percent_2b_and_path_plus() {
    let params = parse_query_params(Some(
        "q=my+asset&party=Bank+One%3A%3A1220abcd&expr=a%2Bb+c&k+1=v%201",
    ));
    assert_eq!(params.get("q").map(String::as_str), Some("my asset"));
    assert_eq!(
        params.get("party").map(String::as_str),
        Some("Bank One::1220abcd")
    );
    assert_eq!(params.get("expr").map(String::as_str), Some("a+b c"));
    assert_eq!(params.get("k 1").map(String::as_str), Some("v 1"));

    // Path segments must preserve literal '+' verbatim (RFC 3986 path semantics).
    let path_cid = validate_path_param("cid+with+plus%20ok", "contract_id").expect("valid path");
    assert_eq!(path_cid, "cid+with+plus ok");
}

#[test]
fn ui_in_memory_lab_scenarios_and_sandbox_lifecycle_and_negative_controls() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio rt");

    let server = Arc::new(UiServer::from_args(&base_args()).expect("create ui server"));
    let listener = rt
        .block_on(bind_ui_listener("127.0.0.1", 0, false))
        .expect("bind ephemeral ui port");
    let port = listener.local_addr().expect("local addr").port();
    let shutdown = Arc::new(Notify::new());
    let srv_shutdown = Arc::clone(&shutdown);

    let handle = rt.spawn(async move {
        serve_ui(
            listener,
            server,
            false,
            srv_shutdown,
            Duration::from_secs(2),
        )
        .await
    });

    // 1. GET /api/v1/lab/scenarios returns un-executed scenario descriptors (Option A).
    let (st, head, body) = raw_http_exchange(
        port,
        &format!("GET /api/v1/lab/scenarios HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    );
    assert_eq!(st, 200, "GET /api/v1/lab/scenarios failed: {body}");
    assert_security_headers(&head, "/api/v1/lab/scenarios");
    let sc_json: Json = serde_json::from_str(&body).expect("scenarios json");
    let sc_list = sc_json["data"]["scenarios"]
        .as_array()
        .expect("scenarios array");
    assert_eq!(sc_list.len(), 6);
    assert!(
        sc_list[0].get("status").is_none(),
        "initial list must be un-executed"
    );

    // 2. POST /api/v1/lab/scenarios/run-all executes all 6 scenarios (5 PASS + 1 FAIL).
    let run_all_body = "{}";
    let (st, head, body) = raw_http_exchange(
        port,
        &format!(
            "POST /api/v1/lab/scenarios/run-all HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{run_all_body}",
            run_all_body.len()
        ),
    );
    assert_eq!(st, 200, "run-all failed: {body}");
    assert_security_headers(&head, "run-all");
    let run_all: Json = serde_json::from_str(&body).expect("run-all json");
    let ran = run_all["scenarios"].as_array().expect("ran scenarios");
    assert_eq!(ran.len(), 6);
    assert_eq!(
        ran.iter()
            .filter(|x| x["status"].as_str() == Some("PASS"))
            .count(),
        5
    );
    assert_eq!(
        ran.iter()
            .filter(|x| x["status"].as_str() == Some("FAIL"))
            .count(),
        1
    );

    // 3. POST /api/v1/lab/sandbox/party allocates a virtual party strictly in memory.
    let party_body = r#"{"hint":"Broker"}"#;
    let (st, _head, body) = raw_http_exchange(
        port,
        &format!(
            "POST /api/v1/lab/sandbox/party HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{party_body}",
            party_body.len()
        ),
    );
    assert_eq!(st, 200, "allocate party failed: {body}");
    let party_res: Json = serde_json::from_str(&body).expect("party json");
    let broker = party_res["party"].as_str().expect("broker party id");
    assert!(broker.starts_with("Broker::1220sbx"));

    // 4. Negative control: missing co-signatory returns 400 DAML_AUTHORIZATION_ERROR with missingParties.
    let sbx_parties = party_res["data"]["parties"]
        .as_array()
        .expect("sbx parties");
    let bank = sbx_parties[0].as_str().expect("bank");
    let investor = sbx_parties[1].as_str().expect("investor");
    let unauth_req = serde_json::to_string(&json!({
        "mode": "create",
        "templateId": "#sample-contract:AssetHolding:AssetHolding",
        "actAs": [bank],
        "arguments": {
            "bank": bank,
            "owner": investor,
            "auditor": bank,
            "assetSymbol": "USD",
            "amount": "100.00"
        }
    }))
    .expect("serialize unauth req");
    let (st, _head, body) = raw_http_exchange(
        port,
        &format!(
            "POST /api/v1/lab/sandbox/submit HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{unauth_req}",
            unauth_req.len()
        ),
    );
    assert_eq!(st, 400, "missing signatory must return 400: {body}");
    let err_json: Json = serde_json::from_str(&body).expect("err json");
    assert_eq!(err_json["code"].as_str(), Some("DAML_AUTHORIZATION_ERROR"));
    assert_eq!(err_json["missingParties"][0].as_str(), Some(investor));

    // 5. Authorized multi-party create succeeds in memory.
    let auth_req = serde_json::to_string(&json!({
        "mode": "create",
        "templateId": "#sample-contract:AssetHolding:AssetHolding",
        "actAs": [bank, investor],
        "arguments": {
            "bank": bank,
            "owner": investor,
            "auditor": bank,
            "assetSymbol": "USD",
            "amount": "100.00"
        }
    }))
    .expect("serialize auth req");
    let (st, _head, body) = raw_http_exchange(
        port,
        &format!(
            "POST /api/v1/lab/sandbox/submit HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{auth_req}",
            auth_req.len()
        ),
    );
    assert_eq!(st, 200, "authorized create failed: {body}");
    let ok_json: Json = serde_json::from_str(&body).expect("ok json");
    assert_eq!(ok_json["ok"].as_bool(), Some(true));

    // 6. Negative control: DELETE on /api/v1/lab/sandbox -> 405 Method Not Allowed.
    let (st, head, _body) = raw_http_exchange(
        port,
        &format!("DELETE /api/v1/lab/sandbox HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    );
    assert_eq!(st, 405);
    assert!(head.contains("Allow: GET, POST"));

    shutdown.notify_waiters();
    assert!(rt.block_on(handle).expect("join serve_ui").is_ok());
}

#[test]
fn ui_rt013_lab_enforces_party_contract_hint_and_memory_caps_without_mutating_state() {
    use super::lab::{LabState, MAX_LAB_CONTRACTS, MAX_LAB_PARTIES, MAX_LAB_PARTY_HINT_LEN};

    let lab = LabState::new();

    // 1. Overly long party hint rejected with 400.
    let long_hint = "A".repeat(MAX_LAB_PARTY_HINT_LEN + 1);
    let resp_long = lab.handle_allocate_party(&json!({ "hint": long_hint }));
    assert_eq!(resp_long.status, 400);

    // 2. Allocate up to MAX_LAB_PARTIES; next new party returns 429 and does not mutate parties.
    let initial_parties = lab.handle_get_sandbox().body["data"]["parties"]
        .as_array()
        .expect("parties")
        .len();
    for idx in initial_parties..MAX_LAB_PARTIES {
        let r = lab.handle_allocate_party(&json!({ "hint": format!("Party{idx}") }));
        assert_eq!(r.status, 200, "party {idx} should succeed: {}", r.body);
    }
    let before_cap = lab.handle_get_sandbox().body["data"]["parties"]
        .as_array()
        .expect("parties")
        .len();
    assert_eq!(before_cap, MAX_LAB_PARTIES);

    let overflow_party = lab.handle_allocate_party(&json!({ "hint": "OverflowParty" }));
    assert_eq!(overflow_party.status, 429, "party overflow must return 429");
    assert_eq!(
        overflow_party.body["code"].as_str(),
        Some("LAB_CAPACITY_EXCEEDED")
    );
    let after_cap = lab.handle_get_sandbox().body["data"]["parties"]
        .as_array()
        .expect("parties")
        .len();
    assert_eq!(
        after_cap, MAX_LAB_PARTIES,
        "failed party allocation must leave state unchanged"
    );

    // 3. Create up to MAX_LAB_CONTRACTS; next create returns 429 and leaves offset & count unchanged.
    let snap0 = lab.handle_get_sandbox().body["data"].clone();
    let bank = snap0["parties"][0].as_str().expect("bank").to_string();
    let initial_contracts = snap0["contracts"].as_array().expect("contracts").len();
    for idx in initial_contracts..MAX_LAB_CONTRACTS {
        let r = lab.handle_sandbox_submit(&json!({
            "mode": "create",
            "templateId": "#custom:Demo:Note",
            "actAs": [&bank],
            "arguments": { "idx": idx }
        }));
        assert_eq!(r.status, 200, "contract {idx} should succeed: {}", r.body);
    }
    let snap_full = lab.handle_get_sandbox().body["data"].clone();
    let offset_before = snap_full["offset"].as_u64().expect("offset");
    assert_eq!(
        snap_full["contracts"].as_array().expect("contracts").len(),
        MAX_LAB_CONTRACTS
    );

    let overflow_contract = lab.handle_sandbox_submit(&json!({
        "mode": "create",
        "templateId": "#custom:Demo:Note",
        "actAs": [&bank],
        "arguments": { "idx": 9999 }
    }));
    assert_eq!(
        overflow_contract.status, 429,
        "contract overflow must return 429"
    );
    assert_eq!(
        overflow_contract.body["code"].as_str(),
        Some("LAB_CAPACITY_EXCEEDED")
    );
    let snap_after = lab.handle_get_sandbox().body["data"].clone();
    assert_eq!(
        snap_after["offset"].as_u64(),
        Some(offset_before),
        "failed create must not advance offset"
    );
    assert_eq!(
        snap_after["contracts"].as_array().expect("contracts").len(),
        MAX_LAB_CONTRACTS
    );

    // 4. Local DAR path display exposes basename only (RT-014).
    let mut args = base_args();
    args.dars = vec![sample_dar().display().to_string()];
    let server = UiServer::from_args(&args).expect("ui server");
    assert_eq!(server.local_dars()[0].path, "sample-contract.dar");
}
