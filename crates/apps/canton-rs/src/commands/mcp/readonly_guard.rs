//! Shared read-only security boundaries for `canton-rs mcp` (`S-ECO-003`) and `canton-rs ui` (`S-ECO-004`).
//!
//! [CANTON-NOTE: INVARIANT] This module enforces Axioms `E2` (protected hub port isolation),
//! `E3` (loopback default binding and `CVE-2026-42559` DNS rebinding defense via `Host`/`Origin`
//! validation), and `E4` (`E-RO` compile-time read-only Ledger API v2 whitelist, secret masking,
//! and `--root` path confinement with existence hiding).

use std::collections::BTreeSet;
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde_json::Value as Json;

use crate::commands::exit_code::{exit_with_message, EXIT_PREFLIGHT};
use crate::commands::json_http;
use crate::commands::supervisor::creds::{extract_host_from_bind, is_loopback_host};
use crate::commands::supervisor::doctor::checks::PROTECTED_HUB_PORTS;
use crate::commands::supervisor::query::{parse_http_url, EndpointTarget};

/// Default timeout applied to `spawn_blocking` HTTP and PostgreSQL calls (`AGENTS.md` §2.5).
pub(crate) const DEFAULT_BLOCKING_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum raw HTTP byte payload read by [`ReadOnlyLedgerClient::request_raw_bytes`].
const MAX_RAW_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;

/// Compile-time whitelist of strictly read-only Ledger JSON API v2 routes (`E-RO`).
///
/// [CANTON-NOTE: INVARIANT] No write/command route (`is_command_or_write_path`, `POST /_quiesce/*`,
/// `POST /_xray`, `POST /v2/prune`, `POST /v2/traffic/*`) can be represented by this enum.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "shared read-only route whitelist reused by Wave 2 UI (S-ECO-004)"
)]
pub(crate) enum ReadOnlyRoute {
    Livez,
    Readyz,
    Telemetry,
    Version,
    LedgerEnd,
    ConnectedSynchronizers,
    LatestPrunedOffsets,
    ParticipantId,
    ListParties {
        page_size: Option<usize>,
        page_token: Option<String>,
    },
    ActiveContractsPage,
    ActiveContracts,
    EventsByContractId,
    ContractById,
    Updates {
        limit: Option<usize>,
    },
    UpdatesPage,
    UpdateById,
    UpdateByOffset,
    ListPackages,
    GetPackage {
        package_id: String,
    },
    GetPackageStatus {
        package_id: String,
    },
    ListPackageVetting,
}

impl ReadOnlyRoute {
    /// Returns the HTTP method permitted for this read-only route.
    pub(crate) const fn method(&self) -> &'static str {
        match self {
            Self::Livez
            | Self::Readyz
            | Self::Telemetry
            | Self::Version
            | Self::LedgerEnd
            | Self::ConnectedSynchronizers
            | Self::LatestPrunedOffsets
            | Self::ParticipantId
            | Self::ListParties { .. }
            | Self::ListPackages
            | Self::GetPackage { .. }
            | Self::GetPackageStatus { .. } => "GET",
            Self::ActiveContractsPage
            | Self::ActiveContracts
            | Self::EventsByContractId
            | Self::ContractById
            | Self::Updates { .. }
            | Self::UpdatesPage
            | Self::UpdateById
            | Self::UpdateByOffset
            | Self::ListPackageVetting => "POST",
        }
    }

    /// Returns the canonical path prefix (without query string or path parameter value).
    pub(crate) const fn base_path(&self) -> &'static str {
        match self {
            Self::Livez => "/livez",
            Self::Readyz => "/readyz",
            Self::Telemetry => "/_telemetry",
            Self::Version => "/v2/version",
            Self::LedgerEnd => "/v2/state/ledger-end",
            Self::ConnectedSynchronizers => "/v2/state/connected-synchronizers",
            Self::LatestPrunedOffsets => "/v2/state/latest-pruned-offsets",
            Self::ParticipantId => "/v2/parties/participant-id",
            Self::ListParties { .. } => "/v2/parties",
            Self::ActiveContractsPage => "/v2/state/active-contracts-page",
            Self::ActiveContracts => "/v2/state/active-contracts",
            Self::EventsByContractId => "/v2/events/events-by-contract-id",
            Self::ContractById => "/v2/contracts/contract-by-id",
            Self::Updates { .. } => "/v2/updates",
            Self::UpdatesPage => "/v2/updates/get-updates-page",
            Self::UpdateById => "/v2/updates/update-by-id",
            Self::UpdateByOffset => "/v2/updates/update-by-offset",
            Self::ListPackages => "/v2/packages",
            Self::GetPackage { .. } => "/v2/packages/{package_id}",
            Self::GetPackageStatus { .. } => "/v2/packages/{package_id}/status",
            Self::ListPackageVetting => "/v2/package-vetting/list",
        }
    }

    /// Formats the concrete request target (path + validated/encoded parameters).
    pub(crate) fn path(&self) -> Result<String, String> {
        match self {
            Self::Livez => Ok("/livez".to_string()),
            Self::Readyz => Ok("/readyz".to_string()),
            Self::Telemetry => Ok("/_telemetry".to_string()),
            Self::Version => Ok("/v2/version".to_string()),
            Self::LedgerEnd => Ok("/v2/state/ledger-end".to_string()),
            Self::ConnectedSynchronizers => Ok("/v2/state/connected-synchronizers".to_string()),
            Self::LatestPrunedOffsets => Ok("/v2/state/latest-pruned-offsets".to_string()),
            Self::ParticipantId => Ok("/v2/parties/participant-id".to_string()),
            Self::ListParties {
                page_size,
                page_token,
            } => {
                let mut params = Vec::new();
                if let Some(size) = page_size {
                    params.push(format!("pageSize={size}"));
                }
                if let Some(tok) = page_token.as_deref().filter(|s| !s.is_empty()) {
                    params.push(format!("pageToken={}", percent_encode(tok)));
                }
                if params.is_empty() {
                    Ok("/v2/parties".to_string())
                } else {
                    Ok(format!("/v2/parties?{}", params.join("&")))
                }
            }
            Self::ActiveContractsPage => Ok("/v2/state/active-contracts-page".to_string()),
            Self::ActiveContracts => Ok("/v2/state/active-contracts".to_string()),
            Self::EventsByContractId => Ok("/v2/events/events-by-contract-id".to_string()),
            Self::ContractById => Ok("/v2/contracts/contract-by-id".to_string()),
            Self::Updates { limit } => match limit {
                Some(n) => Ok(format!("/v2/updates?limit={n}")),
                None => Ok("/v2/updates".to_string()),
            },
            Self::UpdatesPage => Ok("/v2/updates/get-updates-page".to_string()),
            Self::UpdateById => Ok("/v2/updates/update-by-id".to_string()),
            Self::UpdateByOffset => Ok("/v2/updates/update-by-offset".to_string()),
            Self::ListPackages => Ok("/v2/packages".to_string()),
            Self::GetPackage { package_id } => {
                validate_path_segment(package_id, "package_id")?;
                Ok(format!("/v2/packages/{}", percent_encode(package_id)))
            }
            Self::GetPackageStatus { package_id } => {
                validate_path_segment(package_id, "package_id")?;
                Ok(format!(
                    "/v2/packages/{}/status",
                    percent_encode(package_id)
                ))
            }
            Self::ListPackageVetting => Ok("/v2/package-vetting/list".to_string()),
        }
    }

    /// Exhaustive list of `(method, concrete_example_path)` pairs for unit-test invariance proofs.
    #[cfg(test)]
    pub(crate) fn all_sample_routes() -> Vec<Self> {
        vec![
            Self::Livez,
            Self::Readyz,
            Self::Telemetry,
            Self::Version,
            Self::LedgerEnd,
            Self::ConnectedSynchronizers,
            Self::LatestPrunedOffsets,
            Self::ParticipantId,
            Self::ListParties {
                page_size: Some(50),
                page_token: None,
            },
            Self::ActiveContractsPage,
            Self::ActiveContracts,
            Self::EventsByContractId,
            Self::ContractById,
            Self::Updates { limit: Some(50) },
            Self::UpdatesPage,
            Self::UpdateById,
            Self::UpdateByOffset,
            Self::ListPackages,
            Self::GetPackage {
                package_id: "0123456789abcdef".to_string(),
            },
            Self::GetPackageStatus {
                package_id: "0123456789abcdef".to_string(),
            },
            Self::ListPackageVetting,
        ]
    }
}

fn validate_path_segment(value: &str, label: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("'{label}' must not be empty"));
    }
    if value
        .bytes()
        .any(|b| b.is_ascii_control() || matches!(b, b'/' | b'\\' | b'?' | b'#'))
    {
        return Err(format!("'{label}' contains forbidden path characters"));
    }
    if value == "." || value == ".." {
        return Err(format!("'{label}' must not be a dot path segment"));
    }
    Ok(())
}

/// Percent-encodes a query parameter or single path segment per RFC 3986 unreserved characters.
pub(crate) fn percent_encode(input: &str) -> String {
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

/// Percent-decodes `%XX` sequences (used for `canton://acs/{party}` resource URIs).
pub(crate) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whitelist-only HTTP client for a Canton Participant's Ledger JSON API v2 (`E-RO`).
///
/// [CANTON-NOTE: DEFENSIVE] Bearer credentials are stored privately and redacted in [`fmt::Debug`]
/// and error messages so tokens never leak into logs, MCP responses, or UI diagnostics.
#[derive(Clone)]
pub(crate) struct ReadOnlyLedgerClient {
    target: EndpointTarget,
    token: Option<String>,
}

impl fmt::Debug for ReadOnlyLedgerClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadOnlyLedgerClient")
            .field("target", &self.target)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl ReadOnlyLedgerClient {
    /// Constructs a read-only client targeting `target` with an optional bearer token.
    pub(crate) fn new(target: EndpointTarget, token: Option<String>) -> Self {
        Self { target, token }
    }

    /// Parses a plain `http://<host>:<port>` URL into a read-only client.
    #[allow(
        dead_code,
        reason = "shared read-only client constructor reused by Wave 2 UI (S-ECO-004) and unit tests"
    )]
    pub(crate) fn from_url(base_url: &str, token: Option<String>) -> Result<Self, String> {
        let target = parse_http_url(base_url)?;
        Ok(Self::new(target, token))
    }

    pub(crate) fn base_url(&self) -> &str {
        &self.target.base_url
    }

    #[allow(
        dead_code,
        reason = "shared read-only client accessor reused by Wave 2 UI (S-ECO-004)"
    )]
    pub(crate) fn host(&self) -> &str {
        &self.target.host
    }

    #[allow(
        dead_code,
        reason = "shared read-only client accessor reused by Wave 2 UI (S-ECO-004)"
    )]
    pub(crate) fn port(&self) -> u16 {
        self.target.port
    }

    pub(crate) fn has_token(&self) -> bool {
        self.token.is_some()
    }

    /// Returns the raw token strictly for attaching an `Authorization` header on outbound upstream
    /// requests (e.g. WebSocket bridge in `S-ECO-004`); never log or render this value.
    #[allow(
        dead_code,
        reason = "shared upstream auth accessor reused by Wave 2 UI WS bridge (S-ECO-004)"
    )]
    pub(crate) fn token_for_upstream(&self) -> Option<&str> {
        self.token.as_deref()
    }

    /// Executes one whitelisted read-only JSON request synchronously.
    ///
    /// [CANTON-NOTE: INVARIANT] Callers running inside an async Tokio runtime MUST use
    /// [`Self::request_async`] or `tokio::task::spawn_blocking` instead of calling this directly.
    pub(crate) fn request(
        &self,
        route: &ReadOnlyRoute,
        body: Option<&Json>,
    ) -> Result<(u16, Json), String> {
        let method = route.method();
        let path = route.path()?;
        let effective_body = if method == "GET" { None } else { body };
        json_http::call_json_with_token(
            &self.target.host,
            self.target.port,
            method,
            &path,
            effective_body,
            self.token.as_deref(),
        )
        .map_err(|e| redact_token_text(&e, self.token.as_deref()))
    }

    /// Executes one whitelisted read-only JSON request and requires an HTTP `2xx` status.
    #[expect(
        dead_code,
        reason = "shared synchronous read-only helper exposed for Wave 2 UI (S-ECO-004)"
    )]
    pub(crate) fn request_ok(
        &self,
        route: &ReadOnlyRoute,
        body: Option<&Json>,
    ) -> Result<Json, String> {
        let method = route.method();
        let path = route.path()?;
        let (status, resp) = self.request(route, body)?;
        if !(200..300).contains(&status) {
            let cause = json_http::error_cause(&resp);
            return Err(redact_token_text(
                &format!(
                    "{method} {}{path} failed (HTTP {status}): {cause}",
                    self.target.base_url
                ),
                self.token.as_deref(),
            ));
        }
        Ok(resp)
    }

    /// Executes [`Self::request`] off the Tokio worker threads via `spawn_blocking` with a bounded timeout.
    pub(crate) async fn request_async(
        &self,
        route: ReadOnlyRoute,
        body: Option<Json>,
        timeout: Duration,
    ) -> Result<(u16, Json), String> {
        let client = self.clone();
        let label = format!("{} {}", route.method(), route.base_path());
        let handle = tokio::task::spawn_blocking(move || client.request(&route, body.as_ref()));
        match tokio::time::timeout(timeout, handle).await {
            Ok(Ok(res)) => res,
            Ok(Err(join_err)) => Err(format!("ledger read worker failed for {label}: {join_err}")),
            Err(_) => Err(format!(
                "ledger read request {label} timed out after {}s",
                timeout.as_secs()
            )),
        }
    }

    /// Executes [`Self::request_ok`] off the Tokio worker threads via `spawn_blocking` with a bounded timeout.
    pub(crate) async fn request_ok_async(
        &self,
        route: ReadOnlyRoute,
        body: Option<Json>,
        timeout: Duration,
    ) -> Result<Json, String> {
        let method = route.method();
        let path = route.path()?;
        let (status, resp) = self.request_async(route, body, timeout).await?;
        if !(200..300).contains(&status) {
            let cause = json_http::error_cause(&resp);
            return Err(redact_token_text(
                &format!(
                    "{method} {}{path} failed (HTTP {status}): {cause}",
                    self.target.base_url
                ),
                self.token.as_deref(),
            ));
        }
        Ok(resp)
    }

    /// Executes a whitelisted `GET` route returning raw response bytes (e.g. DALF bytes from
    /// `GET /v2/packages/{id}` for Wave 2 UI package inspection).
    #[allow(
        dead_code,
        reason = "shared raw byte reader reused by Wave 2 UI package inspect (S-ECO-004)"
    )]
    pub(crate) fn request_raw_bytes(
        &self,
        route: &ReadOnlyRoute,
    ) -> Result<(u16, Vec<u8>), String> {
        if route.method() != "GET" {
            return Err(format!(
                "request_raw_bytes only accepts GET read-only routes, got {}",
                route.method()
            ));
        }
        if let Some(t) = self.token.as_deref() {
            if t.as_bytes().iter().any(|&b| matches!(b, b'\r' | b'\n' | 0)) {
                return Err(
                    "bearer token contains forbidden CR/LF/NUL control characters".to_string(),
                );
            }
        }
        let path = route.path()?;
        let mut stream = TcpStream::connect((self.target.host.as_str(), self.target.port))
            .map_err(|e| {
                format!(
                    "cannot reach JSON Ledger API at {}: {e}",
                    self.target.base_url
                )
            })?;
        stream
            .set_read_timeout(Some(DEFAULT_BLOCKING_TIMEOUT))
            .map_err(|e| e.to_string())?;
        let auth = self
            .token
            .as_deref()
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let head = format!(
            "GET {path} HTTP/1.1\r\nHost: {}:{}\r\n{auth}Connection: close\r\n\r\n",
            self.target.host, self.target.port
        );
        stream
            .write_all(head.as_bytes())
            .map_err(|e| redact_token_text(&format!("GET {path}: {e}"), self.token.as_deref()))?;
        let mut raw = Vec::new();
        stream
            .take(MAX_RAW_RESPONSE_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|e| format!("GET {path}: {e}"))?;
        if raw.len() as u64 > MAX_RAW_RESPONSE_BYTES {
            return Err(format!(
                "GET {path}: HTTP response exceeded {MAX_RAW_RESPONSE_BYTES} byte limit"
            ));
        }
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| format!("GET {path}: missing HTTP header terminator"))?;
        let head_str = String::from_utf8_lossy(&raw[..split]);
        let status: u16 = head_str
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("GET {path}: malformed HTTP status line"))?;
        let raw_body = &raw[split + 4..];
        let body = if is_chunked_response(&head_str) {
            dechunk_bytes(raw_body).map_err(|e| format!("GET {path}: {e}"))?
        } else {
            raw_body.to_vec()
        };
        Ok((status, body))
    }
}

#[allow(
    dead_code,
    reason = "helper for ReadOnlyLedgerClient::request_raw_bytes reused by Wave 2 UI (S-ECO-004)"
)]
fn is_chunked_response(headers: &str) -> bool {
    headers.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    })
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body with checked arithmetic (`S-QUAL-002`).
#[allow(
    dead_code,
    reason = "helper for ReadOnlyLedgerClient::request_raw_bytes reused by Wave 2 UI (S-ECO-004)"
)]
pub(crate) fn dechunk_bytes(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < body.len() {
        let Some(eol) = body[at..].windows(2).position(|w| w == b"\r\n") else {
            return Err(
                "malformed chunked HTTP response: missing CRLF after chunk size".to_string(),
            );
        };
        let size_end = at
            .checked_add(eol)
            .ok_or_else(|| "chunked HTTP response offset overflow".to_string())?;
        let size_line = std::str::from_utf8(&body[at..size_end])
            .map_err(|_| "malformed chunked HTTP response: non-UTF8 chunk size".to_string())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| {
            format!("malformed chunked HTTP response: invalid hex size '{size_hex}'")
        })?;
        at = size_end
            .checked_add(2)
            .ok_or_else(|| "chunked HTTP response offset overflow".to_string())?;
        if size == 0 {
            return Ok(out);
        }
        let end = at
            .checked_add(size)
            .ok_or_else(|| "chunked HTTP response chunk size overflow".to_string())?;
        if end > body.len() {
            return Err("truncated chunked HTTP response body".to_string());
        }
        out.extend_from_slice(&body[at..end]);
        let next = end
            .checked_add(2)
            .ok_or_else(|| "chunked HTTP response offset overflow".to_string())?;
        if next > body.len() || &body[end..next] != b"\r\n" {
            return Err(
                "malformed chunked HTTP response: missing CRLF after chunk data".to_string(),
            );
        }
        at = next;
    }
    Err("truncated chunked HTTP response: missing terminating 0-size chunk".to_string())
}

/// Validates listener bind address and port against Axioms `E2` (protected hub ports) and `E3`
/// (loopback default unless `--allow-non-loopback` is explicitly passed).
///
/// Fails closed with `EXIT_PREFLIGHT (2)` so CLI commands exit deterministically before binding.
pub(crate) fn validate_bind_and_port(
    bind: &str,
    port: u16,
    allow_non_loopback: bool,
) -> Result<(), String> {
    if PROTECTED_HUB_PORTS.contains(&port) {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "refusing to bind protected hub port {port} (protected hub ports: {PROTECTED_HUB_PORTS:?})"
            ),
        ));
    }
    let trimmed = bind.trim();
    if trimmed.is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "bind address must not be empty",
        ));
    }
    let host = extract_host_from_bind(trimmed);
    if !is_loopback_host(host) && !allow_non_loopback {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "refusing to bind non-loopback address '{trimmed}' without explicit --allow-non-loopback"
            ),
        ));
    }
    Ok(())
}

/// Returns `true` iff `host` (without port or IPv6 brackets) is an allowed loopback hostname or IP.
fn is_allowed_loopback_authority_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Parsed HTTP authority (`host[:port]` or `[ipv6][:port]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ParsedAuthority<'a> {
    host: &'a str,
    port: Option<u16>,
}

/// Parses an HTTP authority (`host`, `host:port`, `[ipv6]`, or `[ipv6]:port`) and extracts its
/// host and optional port.
fn parse_authority(authority: &str) -> Result<ParsedAuthority<'_>, String> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return Err("empty authority".to_string());
    }
    if trimmed.bytes().any(|b| {
        b.is_ascii_whitespace()
            || b.is_ascii_control()
            || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#')
    }) {
        return Err("malformed authority characters".to_string());
    }
    if let Some(after_bracket) = trimmed.strip_prefix('[') {
        let (ipv6, rest) = after_bracket
            .split_once(']')
            .ok_or_else(|| "unterminated IPv6 bracket in authority".to_string())?;
        if ipv6.is_empty() {
            return Err("empty IPv6 literal in authority".to_string());
        }
        let port = if rest.is_empty() {
            None
        } else {
            let port_str = rest
                .strip_prefix(':')
                .ok_or_else(|| "invalid trailing characters after IPv6 authority".to_string())?;
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid port in IPv6 authority".to_string());
            }
            let p = port_str
                .parse::<u16>()
                .map_err(|_| "invalid port in IPv6 authority".to_string())?;
            if p == 0 {
                return Err("port 0 is forbidden in IPv6 authority".to_string());
            }
            Some(p)
        };
        return Ok(ParsedAuthority { host: ipv6, port });
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if host.contains(':') {
            return Err("unbracketed IPv6 address in authority".to_string());
        }
        if host.is_empty() || port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid host:port authority".to_string());
        }
        let p = port_str
            .parse::<u16>()
            .map_err(|_| "invalid host:port authority".to_string())?;
        if p == 0 {
            return Err("port 0 is forbidden in authority".to_string());
        }
        Ok(ParsedAuthority {
            host,
            port: Some(p),
        })
    } else {
        Ok(ParsedAuthority {
            host: trimmed,
            port: None,
        })
    }
}

/// Parses an HTTP `Origin` header (`http://<authority>`) and returns its `(scheme, authority)`.
///
/// [CANTON-NOTE: DEFENSIVE] RT-015: Both `canton-rs mcp --transport http` and `canton-rs ui` serve
/// plain HTTP; `Origin` must use the exact `http` scheme and match the bound listener port and
/// `Host` authority with no trailing path or userinfo.
fn parse_origin(origin: &str) -> Result<(&'static str, ParsedAuthority<'_>), String> {
    let trimmed = origin.trim();
    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return Err("Origin must include an explicit http:// scheme".to_string());
    };
    if !scheme_raw.eq_ignore_ascii_case("http") {
        return Err(format!(
            "Origin scheme '{scheme_raw}' is forbidden for plain HTTP listener (expected http)"
        ));
    }
    let auth = parse_authority(rest)?;
    Ok(("http", auth))
}

/// Enforces `CVE-2026-42559` / `GHSA-89vp-x53w-74fx` DNS Rebinding and cross-port CSRF protection (`E3`, `RT-015`).
///
/// [CANTON-NOTE: DEFENSIVE] Validates:
/// 1. `Host` is present, parses cleanly, and its effective port (`port.unwrap_or(80)`) matches `bound_port`.
/// 2. On loopback listeners (`allow_non_loopback == false`), `Host` must be a loopback host.
/// 3. When `Origin` is present, its scheme must be `http`, its effective port must match `bound_port`,
///    and its host must match `Host` (case-insensitively) — removing the `allow_non_loopback`
///    exception that previously allowed arbitrary `localhost` `Origin` values.
pub(crate) fn check_host_and_origin(
    host_header: Option<&str>,
    origin_header: Option<&str>,
    bound_port: u16,
    allow_non_loopback: bool,
) -> Result<(), String> {
    let raw_host = host_header
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing required Host header".to_string())?;
    let host_auth = parse_authority(raw_host).map_err(|e| format!("forbidden Host header: {e}"))?;

    let host_port = host_auth.port.unwrap_or(80);
    if host_port != bound_port {
        return Err(format!(
            "forbidden Host port in '{raw_host}': expected listener port {bound_port}"
        ));
    }

    if !allow_non_loopback && !is_allowed_loopback_authority_host(host_auth.host) {
        return Err(format!(
            "forbidden non-loopback Host header '{raw_host}' (DNS rebinding protection)"
        ));
    }

    if let Some(raw_origin) = origin_header {
        let (_scheme, origin_auth) =
            parse_origin(raw_origin).map_err(|e| format!("forbidden Origin header: {e}"))?;
        let origin_port = origin_auth.port.unwrap_or(80);
        if origin_port != bound_port {
            return Err(format!(
                "forbidden cross-port Origin header '{raw_origin}': expected listener port {bound_port}"
            ));
        }
        if !allow_non_loopback && !is_allowed_loopback_authority_host(origin_auth.host) {
            return Err(format!(
                "forbidden non-loopback Origin header '{raw_origin}' (DNS rebinding protection)"
            ));
        }
        if !origin_auth.host.eq_ignore_ascii_case(host_auth.host) {
            return Err(format!(
                "forbidden cross-origin Origin header '{raw_origin}' for Host '{raw_host}'"
            ));
        }
    }

    Ok(())
}

/// Returns `true` iff `content_type` declares the `application/json` media type (ignoring optional
/// parameters such as `; charset=utf-8`).
///
/// [CANTON-NOTE: DEFENSIVE] RT-015: blocks CORS-simple `text/plain` and form-encoded cross-port
/// blind CSRF requests on `POST /mcp` and `POST /api/v1/lab/*`.
pub(crate) fn is_json_content_type(content_type: Option<&str>) -> bool {
    let Some(raw) = content_type else {
        return false;
    };
    let media_type = raw.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}

/// Constant-time byte-slice equality comparison for bearer authentication tokens (`RT-014`).
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Resolves and validates `--http-auth-token-env`, failing closed with `EXIT_PREFLIGHT (2)` when
/// `--allow-non-loopback` is enabled without client authentication (`RT-014`).
pub(crate) fn resolve_http_auth_token(
    env_var: Option<&str>,
    allow_non_loopback: bool,
) -> Result<Option<String>, String> {
    let Some(raw_var) = env_var.map(str::trim) else {
        if allow_non_loopback {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "refusing --allow-non-loopback without explicit HTTP listener authentication (--http-auth-token-env)",
            ));
        }
        return Ok(None);
    };
    if raw_var.is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "--http-auth-token-env variable name must not be empty",
        ));
    }
    let val = std::env::var(raw_var).map_err(|_| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("--http-auth-token-env '{raw_var}' is not set in environment"),
        )
    })?;
    let token = val.trim().to_string();
    if token.is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("--http-auth-token-env '{raw_var}' is empty"),
        ));
    }
    if token
        .as_bytes()
        .iter()
        .any(|&b| matches!(b, b'\r' | b'\n' | 0))
    {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "--http-auth-token-env '{raw_var}' contains forbidden CR/LF/NUL control characters"
            ),
        ));
    }
    Ok(Some(token))
}

/// Verifies an incoming HTTP `Authorization: Bearer <token>` header against an optional expected
/// listener token using constant-time equality (`RT-014`).
pub(crate) fn verify_http_bearer_auth(
    auth_header: Option<&str>,
    expected_token: Option<&str>,
) -> Result<(), String> {
    let Some(expected) = expected_token else {
        return Ok(());
    };
    let Some(raw) = auth_header.map(str::trim) else {
        return Err("unauthorized: missing Authorization Bearer token".to_string());
    };
    let Some((scheme, rest)) = raw.split_once(' ') else {
        return Err("unauthorized: malformed Authorization header".to_string());
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err("unauthorized: Authorization scheme must be Bearer".to_string());
    }
    let provided = rest.trim();
    if provided.is_empty() || !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
        return Err("unauthorized: invalid Bearer token".to_string());
    }
    Ok(())
}

/// Decodes an unpadded or padded base64url segment (RFC 4648 §5) for JWT payload inspection.
fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.trim_end_matches('=').bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1u32 << bits) - 1;
        }
    }
    Some(out)
}

/// Extracts any party-scoping constraint embedded in an unverified bearer JWT payload (`RT-014`).
///
/// [CANTON-NOTE: SEMANTICS] Recognizes:
/// - Daml Ledger API custom claim `"https://daml.com/ledger-api"` (`actAs` / `readAs`; returns `None` when `admin == true`).
/// - Top-level `"actAs"` / `"readAs"` / `"parties"` / `"party"` claims.
/// - Canton party-shaped `"sub"` (`"<Hint>::<fingerprint>"`) when `"admin"` is not `true`.
///
/// Returns `None` for admin tokens (`participant_admin`, `admin: true`) or non-JWT opaque tokens.
pub(crate) fn extract_jwt_party_scope(token: &str) -> Option<BTreeSet<String>> {
    let mut parts = token.trim().split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let payload_bytes = decode_base64url(payload_b64)?;
    let claims: Json = serde_json::from_slice(&payload_bytes).ok()?;
    let obj = claims.as_object()?;

    if obj.get("admin").and_then(Json::as_bool) == Some(true) {
        return None;
    }

    let mut parties = BTreeSet::new();
    let collect_arr = |arr: &[Json], out: &mut BTreeSet<String>| {
        for item in arr {
            if let Some(p) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                out.insert(p.to_string());
            }
        }
    };

    if let Some(daml) = obj
        .get("https://daml.com/ledger-api")
        .and_then(Json::as_object)
    {
        if daml.get("admin").and_then(Json::as_bool) == Some(true) {
            return None;
        }
        if let Some(arr) = daml.get("actAs").and_then(Json::as_array) {
            collect_arr(arr, &mut parties);
        }
        if let Some(arr) = daml.get("readAs").and_then(Json::as_array) {
            collect_arr(arr, &mut parties);
        }
    }

    for key in ["actAs", "readAs", "parties"] {
        if let Some(arr) = obj.get(key).and_then(Json::as_array) {
            collect_arr(arr, &mut parties);
        }
    }
    if let Some(p) = obj
        .get("party")
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        parties.insert(p.to_string());
    }

    if parties.is_empty() {
        if let Some(sub) = obj.get("sub").and_then(Json::as_str).map(str::trim) {
            if sub.contains("::")
                && !sub.eq_ignore_ascii_case("participant_admin")
                && !sub.eq_ignore_ascii_case("ledger-api-user")
            {
                parties.insert(sub.to_string());
            }
        }
    }

    (!parties.is_empty()).then_some(parties)
}

/// Canonical `--root` filesystem confinement guard inherited from `dpm_mcp.rs` (`E4`, `NC-E3-2`).
///
/// [CANTON-NOTE: DEFENSIVE] Missing files and files outside `root` return the exact same error
/// string so a prompt-injected agent cannot probe host filesystem existence outside `--root`.
#[derive(Clone, Debug)]
pub(crate) struct McpRootGuard {
    root: PathBuf,
    default_dar: Option<PathBuf>,
}

impl McpRootGuard {
    /// Creates a new root guard with canonicalized `root` and optional trusted `--dar` default.
    pub(crate) fn new(root: &Path, default_dar: Option<PathBuf>) -> Result<Self, String> {
        let canonical_root = root
            .canonicalize()
            .map_err(|e| format!("invalid MCP root '{}': {e}", root.display()))?;
        if !canonical_root.is_dir() {
            return Err(format!(
                "MCP root '{}' is not a directory",
                canonical_root.display()
            ));
        }
        Ok(Self {
            root: canonical_root,
            default_dar,
        })
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// Resolves a client-supplied file path strictly under `self.root`.
    ///
    /// Returns an identical error message whether the path does not exist, points outside `root`,
    /// follows a symlink outside `root`, or is not a regular file.
    pub(crate) fn resolve_client_path(&self, raw: &str) -> Result<PathBuf, String> {
        let refused = || {
            format!(
                "path is not a readable file under the MCP root {}",
                self.root.display()
            )
        };
        if raw.trim().is_empty() || raw.as_bytes().contains(&0) {
            return Err(refused());
        }
        let joined = self.root.join(raw);
        let resolved = joined.canonicalize().map_err(|_| refused())?;
        if resolved.starts_with(&self.root) && resolved.is_file() {
            Ok(resolved)
        } else {
            Err(refused())
        }
    }

    /// Resolves an optional `dar_path` argument via [`Self::resolve_client_path`], falling back to
    /// the operator-configured trusted `--dar` default when omitted.
    pub(crate) fn resolve_dar_path(&self, raw: Option<&str>) -> Result<PathBuf, String> {
        if let Some(p) = raw {
            return self.resolve_client_path(p);
        }
        self.default_dar.clone().ok_or_else(|| {
            "missing required 'dar_path' argument (and no --dar default configured)".to_string()
        })
    }

    /// Returns the uniform existence-hiding error used for any manifest-referenced path escaping
    /// `--root` (`RT-012`).
    pub(crate) fn manifest_path_refused(&self) -> String {
        format!(
            "manifest path is outside or inaccessible under the MCP root {}",
            self.root.display()
        )
    }

    /// Confines a manifest-referenced path (relative to `base_dir` or absolute) strictly under
    /// `self.root`, returning [`Self::manifest_path_refused`] identically whether an out-of-root
    /// path exists or not (`RT-012`).
    ///
    /// When `must_exist_file` is `true`, the resolved path must also exist and be a regular file
    /// (e.g. `canton_conf`, HOCON `include`, `bootstrap`). When `false`, non-existent subpaths
    /// inside `self.root` (e.g. `./canton-rs-state` or a not-yet-built `./foo.dar`) are permitted
    /// only after verifying their deepest existing ancestor canonicalizes inside `self.root` and
    /// rejecting any dangling symlink escape.
    pub(crate) fn resolve_manifest_path(
        &self,
        base_dir: &Path,
        raw: &str,
        must_exist_file: bool,
    ) -> Result<PathBuf, String> {
        let refused = || self.manifest_path_refused();
        if raw.trim().is_empty() || raw.as_bytes().contains(&0) {
            return Err(refused());
        }
        let raw_path = Path::new(raw);
        let joined = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            base_dir.join(raw_path)
        };
        let normalized = normalize_lexical_path(&joined);

        if must_exist_file {
            let resolved = normalized.canonicalize().map_err(|_| refused())?;
            return if resolved.starts_with(&self.root) && resolved.is_file() {
                Ok(resolved)
            } else {
                Err(refused())
            };
        }

        // Reject dangling symlinks inside root pointing anywhere outside (or to unknown targets).
        if normalized.symlink_metadata().is_ok() {
            let resolved = normalized.canonicalize().map_err(|_| refused())?;
            return if resolved.starts_with(&self.root) {
                Ok(resolved)
            } else {
                Err(refused())
            };
        }

        // Walk upward to the deepest existing ancestor, canonicalize it, and re-attach remaining
        // normal components so symlinked ancestors (including macOS `/var -> /private/var`) are
        // verified without revealing whether an out-of-root path exists.
        let mut cursor = normalized.as_path();
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        loop {
            if cursor.exists() {
                let canon = cursor.canonicalize().map_err(|_| refused())?;
                let mut rebuilt = canon;
                for seg in tail.into_iter().rev() {
                    rebuilt.push(seg);
                }
                return if rebuilt.starts_with(&self.root) {
                    Ok(rebuilt)
                } else {
                    Err(refused())
                };
            }
            let Some(name) = cursor.file_name() else {
                return Err(refused());
            };
            tail.push(name.to_os_string());
            let Some(parent) = cursor.parent() else {
                return Err(refused());
            };
            cursor = parent;
        }
    }
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Replaces any occurrence of an active bearer token in `text` with `$CANTON_RS_TOKEN`.
pub(crate) fn redact_token_text(text: &str, secret: Option<&str>) -> String {
    match secret {
        Some(tok) if tok.len() >= 4 && text.contains(tok) => text.replace(tok, "$CANTON_RS_TOKEN"),
        _ => text.to_string(),
    }
}
