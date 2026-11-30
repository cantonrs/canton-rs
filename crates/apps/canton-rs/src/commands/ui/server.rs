//! Zero-dependency Tokio HTTP/1.1 + SSE server for `canton-rs ui` (`S-ECO-004`).
//!
//! [CANTON-NOTE: DEFENSIVE] Applies strict security headers (`Content-Security-Policy`,
//! `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`) to EVERY response, enforces
//! `CVE-2026-42559` `Host`/`:authority` + `Origin` (including duplicate `Origin`) `403 Forbidden`
//! before routing, restricts all routes strictly to `GET` (returning `405 Method Not Allowed` with
//! `Allow: GET` on any non-GET method), and drains active HTTP/SSE tasks cleanly within a bounded
//! deadline on `Notify` shutdown (`AGENTS.md` §2.5, `NC-E4-3`..`NC-E4-7`).

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value as Json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify, Semaphore};
use tokio::task::JoinSet;

use crate::commands::mcp::http_transport::{
    bind_labeled_http_listener, read_body_fixed_bounded, read_http_head_with_policy,
    write_http_bytes, BodyReadError, HeadParsePolicy, HeadReadError,
};
use crate::commands::mcp::readonly_guard::{
    check_host_and_origin, is_json_content_type, verify_http_bearer_auth,
};

use super::api_proxy::{
    handle_acs, handle_contract_detail, handle_health, handle_parties, handle_updates,
    parse_query_params,
};
use super::lab::MAX_LAB_BODY_BYTES;
use super::packages::{handle_package_inspect, handle_packages};
use super::ws_bridge::handle_updates_stream;
use super::UiServer;

/// Embedded Zero-NPM / Zero-CDN frontend HTML (`include_str!`).
pub(crate) const INDEX_HTML: &str = include_str!("assets/index.html");
/// Embedded Zero-NPM / Zero-CDN frontend JavaScript (`include_str!`).
pub(crate) const APP_JS: &str = include_str!("assets/app.js");
/// Embedded Zero-NPM / Zero-CDN frontend CSS (`include_str!`).
pub(crate) const STYLE_CSS: &str = include_str!("assets/style.css");

/// Strict Content-Security-Policy header attached to every UI response (`NC-E4-5`).
pub(crate) const UI_CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'";

const MAX_CONCURRENT_CONNECTIONS: usize = 128;

const UI_HEAD_POLICY: HeadParsePolicy = HeadParsePolicy {
    allow_chunked: false,
    allow_pseudo_authority: true,
    duplicate_host_is_forbidden: true,
    reject_te_message: "Transfer-Encoding is not supported by canton-rs ui (RFC 9112 §6.3)",
};

/// Validates bind/port against `E2`/`E3` and binds a [`TcpListener`] for `canton-rs ui`.
pub(crate) async fn bind_ui_listener(
    bind: &str,
    port: u16,
    allow_non_loopback: bool,
) -> Result<TcpListener, String> {
    bind_labeled_http_listener(bind, port, allow_non_loopback, "UI").await
}

/// Runs the local UI HTTP/1.1 + SSE server until `shutdown` is notified, then broadcasts stop to
/// all in-flight tasks (including active SSE bridges) and drains within `drain_timeout`.
pub(crate) async fn serve_ui(
    listener: TcpListener,
    server: Arc<UiServer>,
    allow_non_loopback: bool,
    shutdown: Arc<Notify>,
    drain_timeout: Duration,
) -> Result<(), String> {
    let bound_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut join_set: JoinSet<()> = JoinSet::new();

    let shutdown_fut = shutdown.notified();
    tokio::pin!(shutdown_fut);

    loop {
        while join_set.try_join_next().is_some() {}

        tokio::select! {
            biased;
            _ = &mut shutdown_fut => {
                let _ = stop_tx.send(true);
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                            let mut s = stream;
                            write_json_response(
                                &mut s,
                                503,
                                "Service Unavailable",
                                &[],
                                &json!({ "error": "too many concurrent UI connections" }),
                            )
                            .await;
                            continue;
                        };
                        let srv = Arc::clone(&server);
                        let task_stop = stop_rx.clone();
                        join_set.spawn(async move {
                            let _permit = permit;
                            handle_connection(stream, srv, bound_port, allow_non_loopback, task_stop).await;
                        });
                    }
                    Err(e) => {
                        if e.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        }
    }

    let _ = tokio::time::timeout(drain_timeout, async {
        while join_set.join_next().await.is_some() {}
    })
    .await;
    join_set.abort_all();
    while join_set.join_next().await.is_some() {}
    Ok(())
}

async fn read_lab_json_body(
    stream: &mut TcpStream,
    content_length: Option<usize>,
    body: Vec<u8>,
) -> Result<Json, (u16, &'static str, String)> {
    let content_len = match content_length {
        Some(len) => len,
        None => {
            if !body.is_empty() {
                return Err((
                    400,
                    "Bad Request",
                    "missing Content-Length header for non-empty request body".to_string(),
                ));
            }
            0
        }
    };
    let body = read_body_fixed_bounded(stream, body, content_len, MAX_LAB_BODY_BYTES)
        .await
        .map_err(|e| match e {
            BodyReadError::TooLarge => (
                413,
                "Payload Too Large",
                format!("lab request body exceeds {MAX_LAB_BODY_BYTES} bytes"),
            ),
            BodyReadError::BadRequest(msg) => (400, "Bad Request", msg),
        })?;
    if body.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(&body)
        .map_err(|e| (400, "Bad Request", format!("invalid JSON body: {e}")))
}

fn security_headers_block() -> String {
    format!(
        "Content-Security-Policy: {UI_CSP_HEADER}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n"
    )
}

/// Writes an HTTP/1.1 response carrying all mandatory UI security headers.
pub(crate) async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(), std::io::Error> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Cache-Control: no-store\r\n\
         {}\
         Content-Length: {}\r\n\
         Connection: close\r\n",
        security_headers_block(),
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    write_http_bytes(stream, head.as_bytes(), body, "HTTP response write timeout").await
}

/// Writes an SSE (`text/event-stream`) HTTP/1.1 header block carrying all mandatory UI security headers.
pub(crate) async fn write_sse_head(stream: &mut TcpStream) -> Result<(), std::io::Error> {
    let head = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/event-stream; charset=utf-8\r\n\
         Cache-Control: no-cache, no-store\r\n\
         Connection: keep-alive\r\n\
         X-Accel-Buffering: no\r\n\
         {}\r\n",
        security_headers_block()
    );
    write_http_bytes(stream, head.as_bytes(), &[], "SSE header write timeout").await
}

/// Writes a JSON HTTP/1.1 response carrying all mandatory UI security headers.
pub(crate) async fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    payload: &Json,
) {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let _ = write_http_response(
        stream,
        status,
        reason,
        "application/json; charset=utf-8",
        extra_headers,
        &body,
    )
    .await;
}

async fn handle_connection(
    mut stream: TcpStream,
    server: Arc<UiServer>,
    bound_port: u16,
    allow_non_loopback: bool,
    stop_rx: watch::Receiver<bool>,
) {
    let parsed = match read_http_head_with_policy(&mut stream, UI_HEAD_POLICY).await {
        Ok(h) => h,
        Err(HeadReadError::EmptyEof) => return,
        Err(HeadReadError::HeadersTooLarge) => {
            write_json_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                &[],
                &json!({ "error": "request headers exceed maximum size" }),
            )
            .await;
            return;
        }
        Err(HeadReadError::BadRequest(msg)) => {
            write_json_response(
                &mut stream,
                400,
                "Bad Request",
                &[],
                &json!({ "error": msg }),
            )
            .await;
            return;
        }
        Err(HeadReadError::Forbidden(msg)) => {
            write_json_response(&mut stream, 403, "Forbidden", &[], &json!({ "error": msg })).await;
            return;
        }
        Err(HeadReadError::NotImplemented(msg)) => {
            write_json_response(
                &mut stream,
                501,
                "Not Implemented",
                &[],
                &json!({ "error": msg }),
            )
            .await;
            return;
        }
    };

    // [CANTON-NOTE: DEFENSIVE] Validate Host/:authority and Origin against the listening bound port
    // BEFORE routing (`CVE-2026-42559`, `RT-015`).
    let host_hdr = parsed.headers.get("host").map(String::as_str);
    let authority_hdr = parsed.headers.get(":authority").map(String::as_str);
    if let (Some(h), Some(a)) = (host_hdr, authority_hdr) {
        if !h.eq_ignore_ascii_case(a) {
            write_json_response(
                &mut stream,
                403,
                "Forbidden",
                &[],
                &json!({ "error": "conflicting Host and :authority headers" }),
            )
            .await;
            return;
        }
    }
    let effective_host = host_hdr.or(authority_hdr);
    let origin_hdr = parsed.headers.get("origin").map(String::as_str);
    if let Err(reason) =
        check_host_and_origin(effective_host, origin_hdr, bound_port, allow_non_loopback)
    {
        write_json_response(
            &mut stream,
            403,
            "Forbidden",
            &[],
            &json!({ "error": reason }),
        )
        .await;
        return;
    }

    // [CANTON-NOTE: DEFENSIVE] RT-014: enforce constant-time Bearer auth whenever
    // --http-auth-token-env is configured (mandatory under --allow-non-loopback).
    let auth_hdr = parsed.headers.get("authorization").map(String::as_str);
    if let Err(reason) = verify_http_bearer_auth(auth_hdr, server.http_auth_token()) {
        write_json_response(
            &mut stream,
            401,
            "Unauthorized",
            &[("WWW-Authenticate", "Bearer realm=\"canton-rs-ui\"")],
            &json!({ "error": reason }),
        )
        .await;
        return;
    }

    let (raw_path, raw_query) = match parsed.path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (parsed.path.as_str(), None),
    };

    // [CANTON-NOTE: INVARIANT] Isolated In-Memory Lab routes (`/api/v1/lab/*`) never touch live
    // Participant clients (`ReadOnlyLedgerClient`); all live routes remain strictly GET-only (`NC-E4-3`).
    if raw_path.starts_with("/api/v1/lab/") {
        if parsed.method == "GET" {
            let resp = match raw_path {
                "/api/v1/lab/scenarios" => server.lab().handle_list_scenarios(),
                "/api/v1/lab/sandbox" => server.lab().handle_get_sandbox(),
                _ => {
                    write_json_response(
                        &mut stream,
                        404,
                        "Not Found",
                        &[],
                        &json!({ "error": format!("endpoint not found: {raw_path}") }),
                    )
                    .await;
                    return;
                }
            };
            write_json_response(&mut stream, resp.status, resp.reason, &[], &resp.body).await;
            return;
        }
        if parsed.method == "POST" {
            // [CANTON-NOTE: DEFENSIVE] RT-015: require Content-Type: application/json on all
            // lab state-mutating POST routes to block CORS-simple text/plain cross-port CSRF.
            let content_type = parsed.headers.get("content-type").map(String::as_str);
            if !is_json_content_type(content_type) {
                write_json_response(
                    &mut stream,
                    415,
                    "Unsupported Media Type",
                    &[],
                    &json!({ "error": "Content-Type must be application/json" }),
                )
                .await;
                return;
            }
            let payload =
                match read_lab_json_body(&mut stream, parsed.content_length, parsed.leftover).await
                {
                    Ok(v) => v,
                    Err((st, reason, msg)) => {
                        write_json_response(&mut stream, st, reason, &[], &json!({ "error": msg }))
                            .await;
                        return;
                    }
                };
            let resp = match raw_path {
                "/api/v1/lab/scenarios/run" => server.lab().handle_run_scenario(&payload),
                "/api/v1/lab/scenarios/run-all" => server.lab().handle_run_all_scenarios(),
                "/api/v1/lab/sandbox/reset" => server.lab().handle_reset_sandbox(),
                "/api/v1/lab/sandbox/party" => server.lab().handle_allocate_party(&payload),
                "/api/v1/lab/sandbox/submit" => server.lab().handle_sandbox_submit(&payload),
                _ => {
                    write_json_response(
                        &mut stream,
                        404,
                        "Not Found",
                        &[],
                        &json!({ "error": format!("endpoint not found: {raw_path}") }),
                    )
                    .await;
                    return;
                }
            };
            write_json_response(&mut stream, resp.status, resp.reason, &[], &resp.body).await;
            return;
        }
        write_json_response(
            &mut stream,
            405,
            "Method Not Allowed",
            &[("Allow", "GET, POST")],
            &json!({ "error": format!("method {} not allowed on {raw_path}", parsed.method) }),
        )
        .await;
        return;
    }

    // [CANTON-NOTE: INVARIANT] Strictly GET-only Read-Only BFF for all live Participant routes (`NC-E4-3`).
    if parsed.method != "GET" {
        write_json_response(
            &mut stream,
            405,
            "Method Not Allowed",
            &[("Allow", "GET")],
            &json!({
                "error": format!(
                    "method {} is not allowed: canton-rs ui is strictly read-only (GET only)",
                    parsed.method
                )
            }),
        )
        .await;
        return;
    }

    let params = parse_query_params(raw_query);

    match raw_path {
        "/" | "/index.html" => {
            let _ = write_http_response(
                &mut stream,
                200,
                "OK",
                "text/html; charset=utf-8",
                &[],
                INDEX_HTML.as_bytes(),
            )
            .await;
        }
        "/assets/app.js" => {
            let _ = write_http_response(
                &mut stream,
                200,
                "OK",
                "application/javascript; charset=utf-8",
                &[],
                APP_JS.as_bytes(),
            )
            .await;
        }
        "/assets/style.css" => {
            let _ = write_http_response(
                &mut stream,
                200,
                "OK",
                "text/css; charset=utf-8",
                &[],
                STYLE_CSS.as_bytes(),
            )
            .await;
        }
        "/api/v1/health" => {
            let resp = handle_health(&server).await;
            write_json_response(&mut stream, resp.status, resp.reason, &[], &resp.body).await;
        }
        "/api/v1/parties" => {
            let resp = handle_parties(&server, &params).await;
            write_json_response(&mut stream, resp.status, resp.reason, &[], &resp.body).await;
        }
        "/api/v1/acs" => {
            let resp = handle_acs(&server, &params).await;
            write_json_response(&mut stream, resp.status, resp.reason, &[], &resp.body).await;
        }
        "/api/v1/updates" => {
            let resp = handle_updates(&server, &params).await;
            write_json_response(&mut stream, resp.status, resp.reason, &[], &resp.body).await;
        }
        "/api/v1/updates/stream" => {
            handle_updates_stream(stream, server, &params, stop_rx).await;
        }
        "/api/v1/packages" => {
            let resp = handle_packages(&server, &params).await;
            write_json_response(&mut stream, resp.status, resp.reason, &[], &resp.body).await;
        }
        path => {
            if let Some(cid_seg) = path.strip_prefix("/api/v1/contracts/") {
                if !cid_seg.is_empty() && !cid_seg.contains('/') {
                    let resp = handle_contract_detail(&server, cid_seg, &params).await;
                    write_json_response(&mut stream, resp.status, resp.reason, &[], &resp.body)
                        .await;
                    return;
                }
            }
            if let Some(rest) = path.strip_prefix("/api/v1/packages/") {
                if let Some(pkg_seg) = rest.strip_suffix("/inspect") {
                    if !pkg_seg.is_empty() && !pkg_seg.contains('/') {
                        let resp = handle_package_inspect(&server, pkg_seg).await;
                        write_json_response(&mut stream, resp.status, resp.reason, &[], &resp.body)
                            .await;
                        return;
                    }
                }
            }
            write_json_response(
                &mut stream,
                404,
                "Not Found",
                &[],
                &json!({ "error": format!("endpoint not found: {raw_path}") }),
            )
            .await;
        }
    }
}
