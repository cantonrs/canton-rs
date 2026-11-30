//! Stateless Streamable HTTP transport (`POST /mcp`, `GET /mcp -> 405`) for `canton-rs mcp` (`S-ECO-003`).
//!
//! [CANTON-NOTE: DEFENSIVE] Implements `CVE-2026-42559` DNS rebinding protection (`Host` and `Origin`
//! loopback validation -> `HTTP 403 Forbidden`), enforces `MAX_REQUEST_LINE_BYTES` (1 MiB) and
//! `MAX_RESPONSE_BYTES` (2 MiB) caps, rejects conflicting duplicate `Host`/`Content-Length` headers,
//! and drains in-flight requests on `Notify` shutdown within a bounded deadline (`AGENTS.md` §2.5).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value as Json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;

use crate::commands::dpm_mcp::MAX_REQUEST_LINE_BYTES;

use super::readonly_guard::{
    check_host_and_origin, is_json_content_type, validate_bind_and_port, verify_http_bearer_auth,
};
use super::{McpServer, MAX_RESPONSE_BYTES};

/// Default bounded drain grace window when shutting down the HTTP MCP transport.
pub(crate) const DEFAULT_SHUTDOWN_DRAIN: Duration = Duration::from_secs(3);

const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_HEADERS: usize = 128;
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_CONNECTIONS: usize = 64;
/// Maximum raw wire bytes accepted while reading a chunked HTTP request body (`RT-013`).
const MAX_CHUNKED_WIRE_BYTES: usize = (MAX_REQUEST_LINE_BYTES as usize) * 2;
/// Maximum number of chunks accepted in a single chunked HTTP request body (`RT-013`).
const MAX_CHUNK_COUNT: usize = 4096;

/// Formats `<bind>:<port>` cleanly for both IPv4/hostnames and raw IPv6 addresses.
pub(crate) fn format_bind_addr(bind: &str, port: u16) -> String {
    let trimmed = bind.trim();
    if trimmed.starts_with('[') {
        format!("{trimmed}:{port}")
    } else if trimmed.contains(':') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

/// Validates bind/port against `E2`/`E3` and binds a [`TcpListener`] with a diagnostic label.
pub(crate) async fn bind_labeled_http_listener(
    bind: &str,
    port: u16,
    allow_non_loopback: bool,
    label: &str,
) -> Result<TcpListener, String> {
    validate_bind_and_port(bind, port, allow_non_loopback)?;
    let addr = format_bind_addr(bind, port);
    TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("failed to bind {label} HTTP listener on {addr}: {e}"))
}

/// Validates bind/port against `E2`/`E3` and binds a [`TcpListener`] for Streamable HTTP MCP.
pub(crate) async fn bind_http_listener(
    bind: &str,
    port: u16,
    allow_non_loopback: bool,
) -> Result<TcpListener, String> {
    bind_labeled_http_listener(bind, port, allow_non_loopback, "MCP").await
}

/// Runs the Stateless Streamable HTTP MCP server until `shutdown` is notified, then drains
/// in-flight connections for at most `drain_timeout` before aborting stragglers.
pub(crate) async fn serve_http(
    listener: TcpListener,
    server: Arc<McpServer>,
    allow_non_loopback: bool,
    shutdown: Arc<Notify>,
    drain_timeout: Duration,
) -> Result<(), String> {
    let bound_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let mut join_set: JoinSet<()> = JoinSet::new();

    let shutdown_fut = shutdown.notified();
    tokio::pin!(shutdown_fut);

    loop {
        while join_set.try_join_next().is_some() {}

        tokio::select! {
            biased;
            _ = &mut shutdown_fut => {
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                            let mut s = stream;
                            let _ = write_http_response(
                                &mut s,
                                503,
                                "Service Unavailable",
                                &[],
                                br#"{"error":"too many concurrent MCP connections"}"#,
                            )
                            .await;
                            continue;
                        };
                        let srv = Arc::clone(&server);
                        join_set.spawn(async move {
                            let _permit = permit;
                            handle_connection(stream, srv, bound_port, allow_non_loopback).await;
                        });
                    }
                    Err(e) => {
                        // Brief backoff avoids hot-spinning on transient EMFILE / accept errors.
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

/// Parsed HTTP/1.x request head shared by local loopback servers (`canton-rs mcp` and `canton-rs ui`).
pub(crate) struct ParsedHttpHead {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) headers: BTreeMap<String, String>,
    pub(crate) content_length: Option<usize>,
    pub(crate) chunked: bool,
    pub(crate) leftover: Vec<u8>,
}

/// Error returned while reading and validating an HTTP/1.x request head.
pub(crate) enum HeadReadError {
    EmptyEof,
    BadRequest(String),
    Forbidden(String),
    HeadersTooLarge,
    NotImplemented(String),
}

/// Per-server policy differences for [`read_http_head_with_policy`].
#[derive(Clone, Copy)]
pub(crate) struct HeadParsePolicy {
    pub(crate) allow_chunked: bool,
    pub(crate) allow_pseudo_authority: bool,
    pub(crate) duplicate_host_is_forbidden: bool,
    pub(crate) reject_te_message: &'static str,
}

const MCP_HEAD_POLICY: HeadParsePolicy = HeadParsePolicy {
    allow_chunked: true,
    allow_pseudo_authority: false,
    duplicate_host_is_forbidden: false,
    reject_te_message: "unsupported Transfer-Encoding value (only 'chunked' is accepted)",
};

/// Reads and strictly validates an HTTP/1.x request head under the given [`HeadParsePolicy`].
pub(crate) async fn read_http_head_with_policy(
    stream: &mut TcpStream,
    policy: HeadParsePolicy,
) -> Result<ParsedHttpHead, HeadReadError> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(HeadReadError::HeadersTooLarge);
        }
        let n = match tokio::time::timeout(HTTP_READ_TIMEOUT, stream.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(HeadReadError::BadRequest(format!("read error: {e}"))),
            Err(_) => {
                return Err(HeadReadError::BadRequest(
                    "request header timeout".to_string(),
                ));
            }
        };
        if n == 0 {
            return if buf.is_empty() {
                Err(HeadReadError::EmptyEof)
            } else {
                Err(HeadReadError::BadRequest(
                    "truncated HTTP request headers".to_string(),
                ))
            };
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| HeadReadError::BadRequest("HTTP headers must be valid UTF-8".to_string()))?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| HeadReadError::BadRequest("missing HTTP request line".to_string()))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| HeadReadError::BadRequest("missing HTTP method".to_string()))?
        .to_ascii_uppercase();
    let path = parts
        .next()
        .ok_or_else(|| HeadReadError::BadRequest("missing HTTP request target".to_string()))?
        .to_string();
    let version = parts
        .next()
        .ok_or_else(|| HeadReadError::BadRequest("missing HTTP version".to_string()))?;
    if !version.starts_with("HTTP/1.") || parts.next().is_some() {
        return Err(HeadReadError::BadRequest(
            "malformed HTTP/1.x request line".to_string(),
        ));
    }

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut has_transfer_encoding = false;
    for (count, line) in lines.enumerate() {
        if count >= MAX_HTTP_HEADERS {
            return Err(HeadReadError::HeadersTooLarge);
        }
        if line.is_empty() {
            continue;
        }
        let Some((raw_key, raw_val)) = (if policy.allow_pseudo_authority {
            if let Some(rest) = line.strip_prefix(':') {
                rest.split_once(':').map(|(k, v)| (format!(":{k}"), v))
            } else {
                line.split_once(':').map(|(k, v)| (k.to_string(), v))
            }
        } else {
            line.split_once(':').map(|(k, v)| (k.to_string(), v))
        }) else {
            return Err(HeadReadError::BadRequest(
                "malformed HTTP header line".to_string(),
            ));
        };
        let key = raw_key.trim().to_ascii_lowercase();
        if policy.allow_pseudo_authority && (key.is_empty() || key == ":") {
            return Err(HeadReadError::BadRequest(
                "malformed empty HTTP header name".to_string(),
            ));
        }
        let val = raw_val.trim().to_string();
        if key == "host" && headers.contains_key("host") {
            return if policy.duplicate_host_is_forbidden {
                Err(HeadReadError::Forbidden(
                    "duplicate Host header (DNS rebinding protection)".to_string(),
                ))
            } else {
                Err(HeadReadError::BadRequest(
                    "duplicate Host header".to_string(),
                ))
            };
        }
        if policy.allow_pseudo_authority
            && key == ":authority"
            && headers.contains_key(":authority")
        {
            return Err(HeadReadError::Forbidden(
                "duplicate :authority header (DNS rebinding protection)".to_string(),
            ));
        }
        if key == "origin" && headers.contains_key("origin") {
            return Err(HeadReadError::Forbidden(
                "duplicate Origin header (DNS rebinding protection)".to_string(),
            ));
        }
        if key == "content-length" {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HeadReadError::BadRequest(
                    "invalid Content-Length header".to_string(),
                ));
            }
            let parsed = val.parse::<usize>().map_err(|_| {
                HeadReadError::BadRequest("invalid Content-Length header".to_string())
            })?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err(HeadReadError::BadRequest(
                        "conflicting Content-Length headers".to_string(),
                    ));
                }
            }
            content_length = Some(parsed);
        }
        if key == "transfer-encoding" {
            if policy.allow_chunked {
                if has_transfer_encoding {
                    return Err(HeadReadError::BadRequest(
                        "duplicate Transfer-Encoding header".to_string(),
                    ));
                }
                has_transfer_encoding = true;
                if val.eq_ignore_ascii_case("chunked") {
                    chunked = true;
                } else {
                    return Err(HeadReadError::BadRequest(
                        policy.reject_te_message.to_string(),
                    ));
                }
            } else {
                has_transfer_encoding = true;
            }
        }
        headers.insert(key, val);
    }

    // [CANTON-NOTE: DEFENSIVE] RFC 9112 §6.3 / RT-015: reject any request carrying both
    // Transfer-Encoding and Content-Length to prevent request smuggling.
    if has_transfer_encoding {
        if content_length.is_some() {
            return Err(HeadReadError::BadRequest(
                "conflicting Transfer-Encoding and Content-Length headers (RFC 9112 §6.3)"
                    .to_string(),
            ));
        }
        if !policy.allow_chunked {
            return Err(HeadReadError::NotImplemented(
                policy.reject_te_message.to_string(),
            ));
        }
    }

    let leftover = buf.split_off(header_end + 4);
    Ok(ParsedHttpHead {
        method,
        path,
        headers,
        content_length,
        chunked,
        leftover,
    })
}

async fn read_http_head(stream: &mut TcpStream) -> Result<ParsedHttpHead, HeadReadError> {
    read_http_head_with_policy(stream, MCP_HEAD_POLICY).await
}

pub(crate) enum BodyReadError {
    TooLarge,
    BadRequest(String),
}

/// Reads an exact `expected_len` HTTP body bounded by `max_bytes` and [`HTTP_READ_TIMEOUT`].
pub(crate) async fn read_body_fixed_bounded(
    stream: &mut TcpStream,
    mut buf: Vec<u8>,
    expected_len: usize,
    max_bytes: usize,
) -> Result<Vec<u8>, BodyReadError> {
    if expected_len > max_bytes {
        return Err(BodyReadError::TooLarge);
    }
    if buf.len() > expected_len {
        buf.truncate(expected_len);
    }
    let deadline = tokio::time::Instant::now() + HTTP_READ_TIMEOUT;
    let mut tmp = [0u8; 8192];
    while buf.len() < expected_len {
        let remaining = expected_len - buf.len();
        let to_read = remaining.min(tmp.len());
        let n = match tokio::time::timeout_at(deadline, stream.read(&mut tmp[..to_read])).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(BodyReadError::BadRequest(format!("body read error: {e}"))),
            Err(_) => {
                return Err(BodyReadError::BadRequest(
                    "request body timeout".to_string(),
                ));
            }
        };
        if n == 0 {
            return Err(BodyReadError::BadRequest(
                "unexpected EOF while reading request body".to_string(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(buf)
}

async fn read_body_fixed(
    stream: &mut TcpStream,
    buf: Vec<u8>,
    expected_len: usize,
) -> Result<Vec<u8>, BodyReadError> {
    read_body_fixed_bounded(stream, buf, expected_len, MAX_REQUEST_LINE_BYTES as usize).await
}

/// Decodes a `Transfer-Encoding: chunked` HTTP request body with bounded memory and time (`RT-013`).
///
/// [CANTON-NOTE: DEFENSIVE] Drains consumed raw bytes after each chunk, enforces caps on total
/// decoded payload (`MAX_REQUEST_LINE_BYTES`), total wire bytes (`MAX_CHUNKED_WIRE_BYTES`),
/// chunk count (`MAX_CHUNK_COUNT`), and total body read deadline (`HTTP_READ_TIMEOUT`), and
/// verifies trailing `\r\n` terminators after every chunk.
async fn read_body_chunked(
    stream: &mut TcpStream,
    mut raw: Vec<u8>,
) -> Result<Vec<u8>, BodyReadError> {
    let mut out = Vec::new();
    let mut total_wire_bytes = raw.len();
    if total_wire_bytes > MAX_CHUNKED_WIRE_BYTES {
        return Err(BodyReadError::TooLarge);
    }
    let mut chunk_count: usize = 0;
    let deadline = tokio::time::Instant::now() + HTTP_READ_TIMEOUT;
    let mut tmp = [0u8; 8192];

    loop {
        let line_end = loop {
            if let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if raw.len() > 1024 {
                return Err(BodyReadError::BadRequest(
                    "chunk header too long".to_string(),
                ));
            }
            let n = match tokio::time::timeout_at(deadline, stream.read(&mut tmp)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => {
                    return Err(BodyReadError::BadRequest(format!("chunk read error: {e}")))
                }
                Err(_) => {
                    return Err(BodyReadError::BadRequest(
                        "chunked body timeout".to_string(),
                    ))
                }
            };
            if n == 0 {
                return Err(BodyReadError::BadRequest(
                    "unexpected EOF in chunked body".to_string(),
                ));
            }
            total_wire_bytes = total_wire_bytes.saturating_add(n);
            if total_wire_bytes > MAX_CHUNKED_WIRE_BYTES {
                return Err(BodyReadError::TooLarge);
            }
            raw.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&raw[..line_end])
            .map_err(|_| BodyReadError::BadRequest("invalid UTF-8 chunk size".to_string()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| BodyReadError::BadRequest("invalid hex chunk size".to_string()))?;
        let data_start = line_end + 2;

        if chunk_size == 0 {
            break;
        }
        chunk_count = chunk_count.saturating_add(1);
        if chunk_count > MAX_CHUNK_COUNT {
            return Err(BodyReadError::TooLarge);
        }
        if (out.len().saturating_add(chunk_size)) as u64 > MAX_REQUEST_LINE_BYTES {
            return Err(BodyReadError::TooLarge);
        }

        let need_end = data_start
            .checked_add(chunk_size)
            .and_then(|v| v.checked_add(2))
            .ok_or(BodyReadError::TooLarge)?;
        while raw.len() < need_end {
            let n = match tokio::time::timeout_at(deadline, stream.read(&mut tmp)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => {
                    return Err(BodyReadError::BadRequest(format!(
                        "chunk data read error: {e}"
                    )))
                }
                Err(_) => return Err(BodyReadError::BadRequest("chunk data timeout".to_string())),
            };
            if n == 0 {
                return Err(BodyReadError::BadRequest(
                    "unexpected EOF reading chunk data".to_string(),
                ));
            }
            total_wire_bytes = total_wire_bytes.saturating_add(n);
            if total_wire_bytes > MAX_CHUNKED_WIRE_BYTES {
                return Err(BodyReadError::TooLarge);
            }
            raw.extend_from_slice(&tmp[..n]);
        }

        if &raw[data_start + chunk_size..need_end] != b"\r\n" {
            return Err(BodyReadError::BadRequest(
                "malformed chunk terminator: expected CRLF".to_string(),
            ));
        }

        out.extend_from_slice(&raw[data_start..data_start + chunk_size]);
        raw.drain(..need_end);
    }

    Ok(out)
}

/// Writes a raw HTTP head + optional body with [`HTTP_WRITE_TIMEOUT`].
pub(crate) async fn write_http_bytes(
    stream: &mut TcpStream,
    head: &[u8],
    body: &[u8],
    timeout_msg: &'static str,
) -> Result<(), std::io::Error> {
    let write_fut = async {
        stream.write_all(head).await?;
        if !body.is_empty() {
            stream.write_all(body).await?;
        }
        stream.flush().await
    };
    match tokio::time::timeout(HTTP_WRITE_TIMEOUT, write_fut).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            timeout_msg,
        )),
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(), std::io::Error> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    write_http_bytes(stream, head.as_bytes(), body, "HTTP response write timeout").await
}

async fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    payload: &Json,
) {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let _ = write_http_response(stream, status, reason, extra_headers, &body).await;
}

async fn handle_connection(
    mut stream: TcpStream,
    server: Arc<McpServer>,
    bound_port: u16,
    allow_non_loopback: bool,
) {
    let parsed = match read_http_head(&mut stream).await {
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
    };

    // [CANTON-NOTE: DEFENSIVE] CVE-2026-42559 / RT-015: validate Host and Origin against the
    // listening bound port BEFORE routing or body parsing so DNS rebinding and cross-port CSRF
    // probes receive HTTP 403 immediately on every path and method.
    let host_hdr = parsed.headers.get("host").map(String::as_str);
    let origin_hdr = parsed.headers.get("origin").map(String::as_str);
    if let Err(reason) = check_host_and_origin(host_hdr, origin_hdr, bound_port, allow_non_loopback)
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
            &[("WWW-Authenticate", "Bearer realm=\"canton-rs-mcp\"")],
            &json!({ "error": reason }),
        )
        .await;
        return;
    }

    let path_only = parsed.path.split('?').next().unwrap_or(&parsed.path);
    let clean_path = path_only.trim_end_matches('/');
    if clean_path != "/mcp" {
        write_json_response(
            &mut stream,
            404,
            "Not Found",
            &[],
            &json!({ "error": format!("endpoint not found: {path_only}; use POST /mcp") }),
        )
        .await;
        return;
    }

    if parsed.method != "POST" {
        write_json_response(
            &mut stream,
            405,
            "Method Not Allowed",
            &[("Allow", "POST")],
            &json!({
                "error": format!(
                    "method {} is not allowed on /mcp; this stateless read-only MCP server accepts POST /mcp only",
                    parsed.method
                )
            }),
        )
        .await;
        return;
    }

    // [CANTON-NOTE: DEFENSIVE] RT-015: require Content-Type: application/json on POST /mcp to
    // defeat CORS-simple text/plain cross-port blind CSRF.
    let content_type = parsed.headers.get("content-type").map(String::as_str);
    if !is_json_content_type(content_type) {
        write_json_response(
            &mut stream,
            415,
            "Unsupported Media Type",
            &[],
            &json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {
                    "code": -32600,
                    "message": "Content-Type must be application/json"
                }
            }),
        )
        .await;
        return;
    }

    let body = if parsed.chunked {
        read_body_chunked(&mut stream, parsed.leftover).await
    } else if let Some(len) = parsed.content_length {
        read_body_fixed(&mut stream, parsed.leftover, len).await
    } else if parsed.leftover.is_empty() {
        Ok(Vec::new())
    } else if parsed.leftover.len() as u64 > MAX_REQUEST_LINE_BYTES {
        Err(BodyReadError::TooLarge)
    } else {
        Ok(parsed.leftover)
    };

    let body = match body {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            write_json_response(
                &mut stream,
                413,
                "Payload Too Large",
                &[],
                &json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32600,
                        "message": format!("request body exceeds {MAX_REQUEST_LINE_BYTES} bytes")
                    }
                }),
            )
            .await;
            return;
        }
        Err(BodyReadError::BadRequest(msg)) => {
            write_json_response(
                &mut stream,
                400,
                "Bad Request",
                &[],
                &json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32600, "message": msg }
                }),
            )
            .await;
            return;
        }
    };

    let req: Json = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            write_json_response(
                &mut stream,
                400,
                "Bad Request",
                &[],
                &json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                }),
            )
            .await;
            return;
        }
    };

    let Some(resp) = server.handle_jsonrpc_value(&req).await else {
        // MCP Streamable HTTP: notifications produce 202 Accepted with empty body.
        let _ = write_http_response(&mut stream, 202, "Accepted", &[], b"").await;
        return;
    };

    let encoded = match serde_json::to_vec(&resp) {
        Ok(bytes) if bytes.len() <= MAX_RESPONSE_BYTES => bytes,
        Ok(_) => {
            let err_resp = json!({
                "jsonrpc": "2.0",
                "id": req.get("id").cloned().unwrap_or(Json::Null),
                "error": {
                    "code": -32603,
                    "message": format!("response exceeds {MAX_RESPONSE_BYTES} byte limit")
                }
            });
            serde_json::to_vec(&err_resp).unwrap_or_else(|_| b"{}".to_vec())
        }
        Err(e) => {
            let err_resp = json!({
                "jsonrpc": "2.0",
                "id": req.get("id").cloned().unwrap_or(Json::Null),
                "error": { "code": -32603, "message": e.to_string() }
            });
            serde_json::to_vec(&err_resp).unwrap_or_else(|_| b"{}".to_vec())
        }
    };

    let _ = write_http_response(&mut stream, 200, "OK", &[], &encoded).await;
}
