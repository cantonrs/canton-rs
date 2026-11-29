//! Bounded pure-Rust HTTP/1.1 + `rustls` TLS client shared by remote DAR resolvers (`S-DAR-001`, `S-DAR-002`).
//!
//! [CANTON-NOTE: INVARIANT] Enforces Axioms `R5` and `R6`:
//! - `R5`: Bounded streaming transfers (`64 MiB` hard cap for DAR blobs, `4 MiB` for OCI JSON
//!   manifests/tokens, max `5` redirects, `30s` total timeout, zero HTTPS -> HTTP downgrade).
//! - `R6`: Bearer tokens are attached ONLY to explicitly authorized `(scheme, host, port)` origins,
//!   stripped permanently on the first cross-origin `3xx` redirect, and scrubbed from all errors.

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use sha2::{Digest, Sha256};

use crate::commands::dar::source::{
    is_loopback_host, ParsedUrl, UrlOrigin, UrlScheme, ENV_GH_BASE_URL,
};
use crate::commands::exit_code::{exit_with_message, EXIT_PREFLIGHT};

/// Optional custom CA PEM bundle path for HTTPS DAR fetching (useful for private CAs/tests).
pub const ENV_DAR_CA_FILE: &str = "CANTON_RS_DAR_CA_FILE";

/// Maximum permitted remote DAR download size (`64 MiB`, Axiom `R5`).
pub const MAX_DAR_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum permitted OCI JSON manifest or Bearer token response size (`4 MiB`, Axiom `R5`).
pub const MAX_JSON_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum number of HTTP `3xx` redirects followed (`5`, Axiom `R5`).
pub const MAX_REDIRECTS: usize = 5;

/// Network connect / read / total fetch timeout (`30s`, Axiom `R5`).
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Default `Accept` header for binary DAR downloads.
pub const ACCEPT_DAR_BINARY: &str = "application/octet-stream, */*";

const MAX_HEADER_BYTES: usize = 64 * 1024;
const STREAM_BUF_BYTES: usize = 32 * 1024;

/// Request transport, timeout, and `R6` authorization boundary options.
pub(crate) struct HttpRequestOptions<'a> {
    pub allow_loopback: bool,
    pub accept: &'a str,
    pub auth_token: Option<&'a str>,
    pub authorized_origins: &'a [UrlOrigin],
    pub deadline: Instant,
}

/// Bounded in-memory HTTP response returned by [`fetch_bounded_bytes`].
pub(crate) struct HttpBytesResponse {
    pub status: u16,
    pub www_authenticate: Option<String>,
    pub docker_content_digest: Option<String>,
    pub body: Vec<u8>,
    pub sha256: String,
}

/// Outcome of a staging-file blob download that may encounter an OCI `401` challenge.
pub(crate) enum BlobDownloadOutcome {
    Downloaded { sha256: String },
    Unauthorized { www_authenticate: Option<String> },
}

/// Reads an optional secret token from an environment variable, rejecting CR/LF/NUL injection.
pub(crate) fn read_env_token(var_name: &str) -> Result<Option<String>, String> {
    let raw = std::env::var(var_name).ok().filter(|s| !s.is_empty());
    if let Some(ref tok) = raw {
        if tok
            .as_bytes()
            .iter()
            .any(|&b| matches!(b, b'\r' | b'\n' | 0))
        {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("{var_name} contains forbidden CR/LF/NUL control characters"),
            ));
        }
    }
    Ok(raw)
}

/// Reads `GITHUB_TOKEN` (or fallback `GH_TOKEN`) with CR/LF/NUL injection validation.
pub(crate) fn read_github_token() -> Result<Option<String>, String> {
    if let Some(tok) = read_env_token("GITHUB_TOKEN")? {
        return Ok(Some(tok));
    }
    read_env_token("GH_TOKEN")
}

/// Builds the `R6` authorized origin list for GitHub Release downloads.
pub(crate) fn build_github_authorized_origins(allow_loopback: bool) -> Vec<UrlOrigin> {
    let mut origins = vec![
        UrlOrigin {
            scheme: UrlScheme::Https,
            host: "github.com".to_string(),
            port: 443,
        },
        UrlOrigin {
            scheme: UrlScheme::Https,
            host: "api.github.com".to_string(),
            port: 443,
        },
    ];
    if allow_loopback {
        if let Ok(base_raw) = std::env::var(ENV_GH_BASE_URL) {
            let trimmed = base_raw.trim();
            if !trimmed.is_empty() {
                if let Ok(parsed) = ParsedUrl::parse(trimmed, true) {
                    if is_loopback_host(&parsed.host) {
                        origins.push(parsed.origin());
                    }
                }
            }
        }
    }
    origins
}

/// Replaces any occurrence of `secret` inside `text` with `[REDACTED]` (`R6`).
pub(crate) fn redact_secret(text: &str, secret: Option<&str>) -> String {
    match secret {
        Some(tok) if !tok.is_empty() => text.replace(tok, "[REDACTED]"),
        _ => text.to_string(),
    }
}

/// Replaces every non-empty secret in `secrets` inside `text` with `[REDACTED]` (`R6`).
pub(crate) fn redact_secrets(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    out
}

/// Streams a remote HTTP(S) response body directly to `dest_path`, returning its SHA-256 hex digest.
pub(crate) fn download_to_staging_file(
    initial_url: &ParsedUrl,
    dest_path: &Path,
    opts: &HttpRequestOptions<'_>,
) -> Result<String, String> {
    match download_to_staging_file_inner(initial_url, dest_path, opts, false)? {
        BlobDownloadOutcome::Downloaded { sha256 } => Ok(sha256),
        BlobDownloadOutcome::Unauthorized { .. } => Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "remote DAR download failed with HTTP 401 from {}",
                initial_url.display_origin()
            ),
        )),
    }
}

/// Streams a remote HTTP(S) blob to `dest_path`, returning [`BlobDownloadOutcome::Unauthorized`]
/// without creating `dest_path` when the server responds with `HTTP 401`.
pub(crate) fn download_to_staging_file_with_challenge(
    initial_url: &ParsedUrl,
    dest_path: &Path,
    opts: &HttpRequestOptions<'_>,
) -> Result<BlobDownloadOutcome, String> {
    download_to_staging_file_inner(initial_url, dest_path, opts, true)
}

fn download_to_staging_file_inner(
    initial_url: &ParsedUrl,
    dest_path: &Path,
    opts: &HttpRequestOptions<'_>,
    return_on_401: bool,
) -> Result<BlobDownloadOutcome, String> {
    let mut current_url = initial_url.clone();
    // [CANTON-NOTE: INVARIANT] Axiom R6: auth starts eligible only when the initial origin is
    // authorized, and becomes permanently false on the first cross-origin (scheme/host/port) redirect.
    let mut auth_allowed =
        opts.auth_token.is_some() && opts.authorized_origins.contains(&current_url.origin());

    for hop in 0..=MAX_REDIRECTS {
        let _ = remaining_timeout(opts.deadline)?;
        let send_token = if auth_allowed && opts.authorized_origins.contains(&current_url.origin())
        {
            opts.auth_token
        } else {
            None
        };

        let mut stream = connect_http_stream(&current_url, opts.allow_loopback, opts.deadline)?;
        write_get_request(&mut stream, &current_url, opts.accept, send_token)?;

        let mut reader = BufReader::with_capacity(STREAM_BUF_BYTES, stream);
        let head = read_response_head(&mut reader, opts.deadline)?;

        if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
            current_url = follow_redirect(
                &current_url,
                &head,
                hop,
                opts.allow_loopback,
                &mut auth_allowed,
            )?;
            continue;
        }

        if head.status == 401 && return_on_401 {
            return Ok(BlobDownloadOutcome::Unauthorized {
                www_authenticate: head.www_authenticate,
            });
        }

        if head.status != 200 {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "remote DAR download failed with HTTP {} from {}",
                    head.status,
                    current_url.display_origin()
                ),
            ));
        }

        if let Some(cl) = head.content_length {
            if cl > MAX_DAR_BYTES {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    format!(
                        "remote DAR Content-Length ({cl} bytes) exceeds maximum limit of {MAX_DAR_BYTES} bytes"
                    ),
                ));
            }
        }

        let sha256 = stream_response_body_to_file(
            &mut reader,
            dest_path,
            head.is_chunked,
            head.content_length,
            opts.deadline,
        )?;
        return Ok(BlobDownloadOutcome::Downloaded { sha256 });
    }

    Err(exit_with_message(
        EXIT_PREFLIGHT,
        format!("remote DAR download exceeded maximum redirect limit ({MAX_REDIRECTS})"),
    ))
}

/// Fetches a bounded HTTP(S) response body into memory (e.g. OCI manifest or Bearer token JSON).
///
/// Returns `Ok` for `HTTP 200` (with body + SHA-256) and `HTTP 401` (with `WWW-Authenticate` and
/// empty body so OCI callers can perform a single Bearer token exchange).
pub(crate) fn fetch_bounded_bytes(
    initial_url: &ParsedUrl,
    max_bytes: u64,
    opts: &HttpRequestOptions<'_>,
) -> Result<HttpBytesResponse, String> {
    let mut current_url = initial_url.clone();
    let mut auth_allowed =
        opts.auth_token.is_some() && opts.authorized_origins.contains(&current_url.origin());

    for hop in 0..=MAX_REDIRECTS {
        let _ = remaining_timeout(opts.deadline)?;
        let send_token = if auth_allowed && opts.authorized_origins.contains(&current_url.origin())
        {
            opts.auth_token
        } else {
            None
        };

        let mut stream = connect_http_stream(&current_url, opts.allow_loopback, opts.deadline)?;
        write_get_request(&mut stream, &current_url, opts.accept, send_token)?;

        let mut reader = BufReader::with_capacity(STREAM_BUF_BYTES, stream);
        let head = read_response_head(&mut reader, opts.deadline)?;

        if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
            current_url = follow_redirect(
                &current_url,
                &head,
                hop,
                opts.allow_loopback,
                &mut auth_allowed,
            )?;
            continue;
        }

        if head.status == 401 {
            return Ok(HttpBytesResponse {
                status: 401,
                www_authenticate: head.www_authenticate,
                docker_content_digest: head.docker_content_digest,
                body: Vec::new(),
                sha256: String::new(),
            });
        }

        if head.status != 200 {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "HTTP request failed with status {} from {}",
                    head.status,
                    current_url.display_origin()
                ),
            ));
        }

        if let Some(cl) = head.content_length {
            if cl > max_bytes {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    format!(
                        "HTTP response Content-Length ({cl} bytes) exceeds maximum limit of {max_bytes} bytes"
                    ),
                ));
            }
        }

        let mut body = Vec::new();
        let mut hasher = Sha256::new();
        if head.is_chunked {
            stream_chunked_body(
                &mut reader,
                &mut body,
                &mut hasher,
                max_bytes,
                opts.deadline,
            )?;
        } else {
            stream_plain_body(
                &mut reader,
                &mut body,
                &mut hasher,
                head.content_length,
                max_bytes,
                opts.deadline,
            )?;
        }
        let sha256 = hex::encode(hasher.finalize());

        return Ok(HttpBytesResponse {
            status: 200,
            www_authenticate: head.www_authenticate,
            docker_content_digest: head.docker_content_digest,
            body,
            sha256,
        });
    }

    Err(exit_with_message(
        EXIT_PREFLIGHT,
        format!("HTTP request exceeded maximum redirect limit ({MAX_REDIRECTS})"),
    ))
}

fn remaining_timeout(deadline: Instant) -> Result<Duration, String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "remote DAR download timed out after {}s",
                HTTP_TIMEOUT.as_secs()
            ),
        ));
    }
    Ok(remaining)
}

fn follow_redirect(
    current_url: &ParsedUrl,
    head: &ResponseHead,
    hop: usize,
    allow_loopback: bool,
    auth_allowed: &mut bool,
) -> Result<ParsedUrl, String> {
    if hop == MAX_REDIRECTS {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("remote DAR download exceeded maximum redirect limit ({MAX_REDIRECTS})"),
        ));
    }
    let location = head.location.as_deref().ok_or_else(|| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "remote DAR server returned HTTP {} without a Location header",
                head.status
            ),
        )
    })?;
    // [CANTON-NOTE: INVARIANT] RT-007: even when `CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP=1` is set
    // for local tests, a non-loopback origin must never redirect into a loopback target.
    let allow_loopback_target = allow_loopback && is_loopback_host(&current_url.host);
    let next_url = current_url.resolve_redirect(location, allow_loopback_target)?;
    if next_url.origin() != current_url.origin() {
        *auth_allowed = false;
    }
    Ok(next_url)
}

/// Returns `true` if `ip` belongs to a forbidden non-public address range (`RT-007`).
///
/// Rejects loopback (unless `allow_loopback` is `true` for a literal loopback host), RFC 1918
/// private networks, link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT
/// (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), unspecified/multicast/broadcast/documentation/reserved
/// ranges, and all IPv4-mapped/compatible IPv6 addresses (`::ffff:0:0/96`, `::/96`).
pub(crate) fn is_forbidden_remote_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4, allow_loopback),
        IpAddr::V6(v6) => {
            if v6.to_ipv4_mapped().is_some() {
                // [CANTON-NOTE: INVARIANT] Always block IPv4-mapped IPv6 (`::ffff:0:0/96`) so
                // hex-encoded loopback/metadata literals like `[::ffff:7f00:1]` or
                // `[::ffff:a9fe:a9fe]` can never bypass IPv4 SSRF rules.
                return true;
            }
            let segs = v6.segments();
            // Reject deprecated IPv4-compatible IPv6 (`::/96`, except `::1` when allow_loopback).
            if segs[0..6] == [0, 0, 0, 0, 0, 0] && !v6.is_loopback() {
                return true;
            }
            if v6.is_loopback() {
                return !allow_loopback;
            }
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
            let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8;
            let is_nat64 = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0];
            v6.is_unspecified()
                || v6.is_multicast()
                || is_ula
                || is_link_local
                || is_site_local
                || is_doc
                || is_nat64
        }
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr, allow_loopback: bool) -> bool {
    if v4.is_loopback() {
        return !allow_loopback;
    }
    let [a, b, c, _d] = v4.octets();
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    let is_this_network = a == 0;
    let is_benchmarking = a == 198 && (b == 18 || b == 19);
    let is_reserved = a >= 240;
    let is_ietf_protocol = a == 192 && b == 0 && c == 0;
    v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.is_documentation()
        || is_cgnat
        || is_this_network
        || is_benchmarking
        || is_reserved
        || is_ietf_protocol
}

enum HttpTransport {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl HttpTransport {
    fn tcp_ref(&self) -> &TcpStream {
        match self {
            Self::Plain(s) => s,
            Self::Tls(tls) => tls.get_ref(),
        }
    }
}

/// Transport wrapper enforcing a single wall-clock `deadline` across every socket read/write (`RT-007`).
struct DeadlineTransport {
    inner: HttpTransport,
    deadline: Instant,
}

impl DeadlineTransport {
    fn remaining_io(&self) -> io::Result<Duration> {
        let rem = self.deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "remote DAR transfer exceeded total wall-clock deadline",
            ));
        }
        // [CANTON-NOTE: DEFENSIVE] Clamp socket timeout floor to 1ms so BSD/macOS
        // `setsockopt(SO_RCVTIMEO)` never truncates a tiny sub-millisecond remainder to `{0, 0}`
        // (which the kernel interprets as an infinite wait).
        Ok(rem.max(Duration::from_millis(1)))
    }
}

impl Read for DeadlineTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let sock_timeout = self.remaining_io()?;
        let _ = self.inner.tcp_ref().set_read_timeout(Some(sock_timeout));
        let res = match &mut self.inner {
            HttpTransport::Plain(s) => s.read(buf),
            HttpTransport::Tls(s) => match s.read(buf) {
                Ok(n) => Ok(n),
                // Some HTTPS servers close TCP FIN without TLS close_notify after sending full body.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
                Err(e) => Err(e),
            },
        };
        match res {
            Ok(n) => {
                if Instant::now() > self.deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "remote DAR transfer exceeded total wall-clock deadline",
                    ));
                }
                Ok(n)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "remote DAR transfer exceeded total wall-clock deadline",
                ))
            }
            Err(e) => Err(e),
        }
    }
}

impl Write for DeadlineTransport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let sock_timeout = self.remaining_io()?;
        let _ = self.inner.tcp_ref().set_write_timeout(Some(sock_timeout));
        match &mut self.inner {
            HttpTransport::Plain(s) => s.write(buf),
            HttpTransport::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let sock_timeout = self.remaining_io()?;
        let _ = self.inner.tcp_ref().set_write_timeout(Some(sock_timeout));
        match &mut self.inner {
            HttpTransport::Plain(s) => s.flush(),
            HttpTransport::Tls(s) => s.flush(),
        }
    }
}

fn connect_http_stream(
    url: &ParsedUrl,
    allow_loopback: bool,
    deadline: Instant,
) -> Result<DeadlineTransport, String> {
    // [CANTON-NOTE: INVARIANT] RT-007: resolve DNS once and validate every resolved IP BEFORE
    // opening any TCP socket. Even when `allow_loopback` is enabled for unit tests, loopback IPs
    // are permitted ONLY when `url.host` itself is a literal loopback host (`127.0.0.1` / `::1`),
    // blocking DNS-rebinding domains that resolve to loopback or private networks.
    let allow_loopback_for_host = allow_loopback && is_loopback_host(&url.host);
    let addrs: Vec<_> = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("DNS resolution failed for {}: {e}", url.display_origin()),
            )
        })?
        .collect();
    if addrs.is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("no socket addresses resolved for {}", url.display_origin()),
        ));
    }

    for addr in &addrs {
        if is_forbidden_remote_ip(addr.ip(), allow_loopback_for_host) {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "refused remote DAR connection to {} (resolved IP '{}' is in a forbidden private/loopback/link-local range)",
                    url.display_origin(),
                    addr.ip()
                ),
            ));
        }
    }

    let mut last_err = String::new();
    let mut connected = None;
    for addr in addrs {
        let remaining = remaining_timeout(deadline)?;
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(s) => {
                connected = Some(s);
                break;
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    let tcp = connected.ok_or_else(|| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("failed to connect to {}: {last_err}", url.display_origin()),
        )
    })?;
    let initial_rem = remaining_timeout(deadline)?.max(Duration::from_millis(1));
    let _ = tcp.set_read_timeout(Some(initial_rem));
    let _ = tcp.set_write_timeout(Some(initial_rem));

    let inner = match url.scheme {
        UrlScheme::Http => HttpTransport::Plain(tcp),
        UrlScheme::Https => {
            let cfg = build_https_client_config()?;
            let server_name = ServerName::try_from(url.host.clone()).map_err(|e| {
                exit_with_message(
                    EXIT_PREFLIGHT,
                    format!("invalid TLS server name '{}': {e}", url.host),
                )
            })?;
            let conn = rustls::ClientConnection::new(cfg, server_name).map_err(|e| {
                exit_with_message(EXIT_PREFLIGHT, format!("TLS client setup failed: {e}"))
            })?;
            HttpTransport::Tls(Box::new(rustls::StreamOwned::new(conn, tcp)))
        }
    };
    Ok(DeadlineTransport { inner, deadline })
}

fn build_https_client_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    let mut loaded = 0usize;
    let candidates: Vec<String> = [
        std::env::var(ENV_DAR_CA_FILE).ok(),
        std::env::var("SSL_CERT_FILE").ok(),
        Some("/etc/ssl/certs/ca-certificates.crt".to_string()),
        Some("/etc/pki/tls/certs/ca-bundle.crt".to_string()),
        Some("/etc/ssl/cert.pem".to_string()),
    ]
    .into_iter()
    .flatten()
    .filter(|p| !p.trim().is_empty())
    .collect();

    for path in candidates {
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        for cert in CertificateDer::pem_slice_iter(&bytes).flatten() {
            if roots.add(cert).is_ok() {
                loaded += 1;
            }
        }
        if loaded > 0 {
            break;
        }
    }
    if loaded == 0 {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "no trusted CA certificates found for HTTPS DAR download (set {ENV_DAR_CA_FILE} or SSL_CERT_FILE)"
            ),
        ));
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| exit_with_message(EXIT_PREFLIGHT, format!("TLS protocol config error: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn write_get_request<W: Write>(
    writer: &mut W,
    url: &ParsedUrl,
    accept: &str,
    auth_token: Option<&str>,
) -> Result<(), String> {
    let version = env!("CARGO_PKG_VERSION");
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: canton-rs/{version}\r\nAccept: {accept}\r\nConnection: close\r\n",
        url.path_and_query,
        url.host_header()
    );
    if let Some(tok) = auth_token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    writer.write_all(req.as_bytes()).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "failed to send HTTP request to {}: {e}",
                url.display_origin()
            ),
        )
    })?;
    writer.flush().map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "failed to flush HTTP request to {}: {e}",
                url.display_origin()
            ),
        )
    })
}

struct ResponseHead {
    status: u16,
    location: Option<String>,
    content_length: Option<u64>,
    is_chunked: bool,
    www_authenticate: Option<String>,
    docker_content_digest: Option<String>,
}

fn read_response_head<R: BufRead>(
    reader: &mut R,
    deadline: Instant,
) -> Result<ResponseHead, String> {
    let mut total_header_bytes = 0usize;
    let status_line = read_crlf_line(reader, &mut total_header_bytes, deadline)?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("malformed HTTP status line: {status_line:?}"),
            )
        })?;

    let mut location = None;
    let mut content_length = None;
    let mut is_chunked = false;
    let mut www_authenticate = None;
    let mut docker_content_digest = None;

    loop {
        let line = read_crlf_line(reader, &mut total_header_bytes, deadline)?;
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let v = value.trim();
            if name.eq_ignore_ascii_case("location") {
                location = Some(v.to_string());
            } else if name.eq_ignore_ascii_case("content-length") {
                let parsed = v.parse::<u64>().map_err(|_| {
                    exit_with_message(
                        EXIT_PREFLIGHT,
                        format!("invalid HTTP Content-Length header: {v:?}"),
                    )
                })?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err(exit_with_message(
                            EXIT_PREFLIGHT,
                            format!("conflicting HTTP Content-Length headers: {prev} vs {parsed}"),
                        ));
                    }
                }
                content_length = Some(parsed);
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name.eq_ignore_ascii_case("www-authenticate") {
                www_authenticate = Some(v.to_string());
            } else if name.eq_ignore_ascii_case("docker-content-digest") {
                docker_content_digest = Some(v.to_string());
            }
        }
    }

    Ok(ResponseHead {
        status,
        location,
        content_length,
        is_chunked,
        www_authenticate,
        docker_content_digest,
    })
}

fn read_crlf_line<R: BufRead>(
    reader: &mut R,
    budget: &mut usize,
    deadline: Instant,
) -> Result<String, String> {
    let mut raw = Vec::new();
    loop {
        let _ = remaining_timeout(deadline)?;
        let n = reader.read_until(b'\n', &mut raw).map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("failed reading HTTP header line: {e}"),
            )
        })?;
        if n == 0 {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "unexpected EOF while reading HTTP response headers",
            ));
        }
        *budget = budget.saturating_add(n);
        if *budget > MAX_HEADER_BYTES {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("HTTP response headers exceeded {MAX_HEADER_BYTES} bytes"),
            ));
        }
        if Instant::now() > deadline {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "remote DAR download timed out after {}s",
                    HTTP_TIMEOUT.as_secs()
                ),
            ));
        }
        if raw.ends_with(b"\n") {
            break;
        }
    }
    let line = std::str::from_utf8(&raw).map_err(|_| {
        exit_with_message(EXIT_PREFLIGHT, "non-UTF-8 bytes in HTTP response headers")
    })?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn stream_response_body_to_file<R: BufRead>(
    reader: &mut R,
    dest_path: &Path,
    is_chunked: bool,
    content_length: Option<u64>,
    deadline: Instant,
) -> Result<String, String> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(dest_path)
        .map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("failed to create staging DAR file: {e}"),
            )
        })?;
    let mut hasher = Sha256::new();

    if is_chunked {
        stream_chunked_body(reader, &mut file, &mut hasher, MAX_DAR_BYTES, deadline)?;
    } else {
        stream_plain_body(
            reader,
            &mut file,
            &mut hasher,
            content_length,
            MAX_DAR_BYTES,
            deadline,
        )?;
    }

    file.flush().map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("failed to flush staging DAR file: {e}"),
        )
    })?;
    file.sync_all().map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("failed to fsync staging DAR file: {e}"),
        )
    })?;

    Ok(hex::encode(hasher.finalize()))
}

fn stream_plain_body<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    hasher: &mut Sha256,
    content_length: Option<u64>,
    max_bytes: u64,
    deadline: Instant,
) -> Result<u64, String> {
    let mut buf = [0u8; STREAM_BUF_BYTES];
    let mut total_bytes = 0u64;
    loop {
        if Instant::now() > deadline {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "remote DAR download timed out after {}s",
                    HTTP_TIMEOUT.as_secs()
                ),
            ));
        }
        let max_to_read = match content_length {
            Some(cl) => {
                let rem = cl.saturating_sub(total_bytes);
                if rem == 0 {
                    break;
                }
                usize::try_from(rem.min(buf.len() as u64)).unwrap_or(buf.len())
            }
            None => buf.len(),
        };
        let n = reader.read(&mut buf[..max_to_read]).map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("failed reading remote DAR body: {e}"),
            )
        })?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n as u64);
        if total_bytes > max_bytes {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("remote DAR stream exceeded maximum allowed size of {max_bytes} bytes"),
            ));
        }
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n]).map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("failed writing remote response body: {e}"),
            )
        })?;
    }
    if let Some(cl) = content_length {
        if total_bytes != cl {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("truncated remote DAR body (expected {cl} bytes, received {total_bytes})"),
            ));
        }
    }
    Ok(total_bytes)
}

fn stream_chunked_body<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    hasher: &mut Sha256,
    max_bytes: u64,
    deadline: Instant,
) -> Result<u64, String> {
    let mut buf = [0u8; STREAM_BUF_BYTES];
    let mut total_bytes = 0u64;
    loop {
        if Instant::now() > deadline {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "remote DAR chunked download timed out after {}s",
                    HTTP_TIMEOUT.as_secs()
                ),
            ));
        }
        let mut line_budget = 0usize;
        let size_line = read_crlf_line(reader, &mut line_budget, deadline)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = u64::from_str_radix(size_hex, 16).map_err(|_| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("invalid HTTP chunk size {size_hex:?}"),
            )
        })?;
        if chunk_size == 0 {
            return Ok(total_bytes);
        }
        if total_bytes.saturating_add(chunk_size) > max_bytes {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "remote DAR chunked stream exceeded maximum allowed size of {max_bytes} bytes"
                ),
            ));
        }

        let mut remaining = chunk_size;
        while remaining > 0 {
            if Instant::now() > deadline {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    format!(
                        "remote DAR chunked download timed out after {}s",
                        HTTP_TIMEOUT.as_secs()
                    ),
                ));
            }
            let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            let n = reader.read(&mut buf[..want]).map_err(|e| {
                exit_with_message(
                    EXIT_PREFLIGHT,
                    format!("failed reading HTTP chunk body: {e}"),
                )
            })?;
            if n == 0 {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    "unexpected EOF inside HTTP chunk body",
                ));
            }
            total_bytes = total_bytes.saturating_add(n as u64);
            hasher.update(&buf[..n]);
            writer.write_all(&buf[..n]).map_err(|e| {
                exit_with_message(
                    EXIT_PREFLIGHT,
                    format!("failed writing remote chunked body: {e}"),
                )
            })?;
            remaining -= n as u64;
        }

        if Instant::now() > deadline {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "remote DAR chunked download timed out after {}s",
                    HTTP_TIMEOUT.as_secs()
                ),
            ));
        }
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("truncated CRLF after HTTP chunk: {e}"),
            )
        })?;
        if crlf != *b"\r\n" {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "malformed HTTP chunk delimiter (expected CRLF)",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use rand::RngCore;

    use crate::commands::exit_code::decode_exit;

    fn sample_dar_path() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/target/sample-contract.dar")
    }

    fn temp_dir(label: &str) -> PathBuf {
        let mut nonce = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let dir = std::env::temp_dir().join(format!(
            "sdar-http-unit-{label}-{}-{}",
            std::process::id(),
            hex::encode(nonce)
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn r5_oversized_content_length_enforces_64_mib_cap() {
        let dir = temp_dir("cap");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let server = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 67108865\r\nConnection: close\r\n\r\n",
                );
            }
        });

        let url =
            ParsedUrl::parse(&format!("http://127.0.0.1:{port}/huge.dar"), true).expect("url");
        let dest = dir.join("should-not-exist.part");
        let opts = HttpRequestOptions {
            allow_loopback: true,
            accept: ACCEPT_DAR_BINARY,
            auth_token: None,
            authorized_origins: &[],
            deadline: Instant::now() + HTTP_TIMEOUT,
        };
        let err = download_to_staging_file(&url, &dest, &opts)
            .expect_err("64 MiB + 1 Content-Length must fail");
        assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT);
        assert!(!dest.exists());

        let _ = server.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r6_cross_origin_redirect_strips_authorization_header() {
        let dir = temp_dir("r6");
        let dar_bytes = fs::read(sample_dar_path()).expect("read sample dar");
        let expected_sha = hex::encode(Sha256::digest(&dar_bytes));

        let listener_b = TcpListener::bind("127.0.0.1:0").expect("bind B");
        let port_b = listener_b.local_addr().expect("addr B").port();
        let listener_a = TcpListener::bind("127.0.0.1:0").expect("bind A");
        let port_a = listener_a.local_addr().expect("addr A").port();

        let secret = "unit-secret-token-xyz";
        let a_saw_auth = Arc::new(AtomicUsize::new(0));
        let b_saw_auth = Arc::new(AtomicUsize::new(0));

        let a_flag = Arc::clone(&a_saw_auth);
        let server_a = thread::spawn(move || {
            if let Ok((mut s, _)) = listener_a.accept() {
                let mut req = [0u8; 2048];
                let n = s.read(&mut req).unwrap_or(0);
                let text = String::from_utf8_lossy(&req[..n]);
                if text.contains("Authorization: Bearer unit-secret-token-xyz") {
                    a_flag.fetch_add(1, Ordering::SeqCst);
                }
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}/signed.dar\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let b_flag = Arc::clone(&b_saw_auth);
        let server_b = thread::spawn(move || {
            if let Ok((mut s, _)) = listener_b.accept() {
                let mut req = [0u8; 2048];
                let n = s.read(&mut req).unwrap_or(0);
                let text = String::from_utf8_lossy(&req[..n]).to_ascii_lowercase();
                if text.contains("authorization:") {
                    b_flag.fetch_add(1, Ordering::SeqCst);
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    dar_bytes.len()
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.write_all(&dar_bytes);
            }
        });

        let url_a = ParsedUrl::parse(&format!("http://127.0.0.1:{port_a}/release.dar"), true)
            .expect("url a");
        let authorized = vec![url_a.origin()];
        let dest = dir.join("dl.part");
        let opts = HttpRequestOptions {
            allow_loopback: true,
            accept: ACCEPT_DAR_BINARY,
            auth_token: Some(secret),
            authorized_origins: &authorized,
            deadline: Instant::now() + HTTP_TIMEOUT,
        };
        let got_sha =
            download_to_staging_file(&url_a, &dest, &opts).expect("redirect download succeeds");
        assert_eq!(got_sha, expected_sha);
        assert_eq!(
            a_saw_auth.load(Ordering::SeqCst),
            1,
            "origin A must get auth"
        );
        assert_eq!(
            b_saw_auth.load(Ordering::SeqCst),
            0,
            "cross-origin B must NEVER receive Authorization header"
        );

        let _ = server_a.join();
        let _ = server_b.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r5_chunked_encoding_and_redirect_loop_limit_enforced() {
        let dir = temp_dir("chunked-redir");
        let dar_bytes = fs::read(sample_dar_path()).expect("read sample dar");
        let expected_sha = hex::encode(Sha256::digest(&dar_bytes));

        // 1. Chunked transfer encoding decodes exact bytes and matches SHA-256.
        let listener_c = TcpListener::bind("127.0.0.1:0").expect("bind chunked");
        let port_c = listener_c.local_addr().expect("addr").port();
        let chunk_bytes = dar_bytes;
        let server_c = thread::spawn(move || {
            if let Ok((mut s, _)) = listener_c.accept() {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                );
                for chunk in chunk_bytes.chunks(16_384) {
                    let hdr = format!("{:x}\r\n", chunk.len());
                    let _ = s.write_all(hdr.as_bytes());
                    let _ = s.write_all(chunk);
                    let _ = s.write_all(b"\r\n");
                }
                let _ = s.write_all(b"0\r\n\r\n");
            }
        });
        let url_c =
            ParsedUrl::parse(&format!("http://127.0.0.1:{port_c}/chunked.dar"), true).expect("url");
        let dest_c = dir.join("chunked.part");
        let opts = HttpRequestOptions {
            allow_loopback: true,
            accept: ACCEPT_DAR_BINARY,
            auth_token: None,
            authorized_origins: &[],
            deadline: Instant::now() + HTTP_TIMEOUT,
        };
        let got_sha =
            download_to_staging_file(&url_c, &dest_c, &opts).expect("chunked download succeeds");
        assert_eq!(got_sha, expected_sha);
        let _ = server_c.join();

        // 2. Redirect loop (> MAX_REDIRECTS hops) fails with EXIT_PREFLIGHT (2).
        let listener_r = TcpListener::bind("127.0.0.1:0").expect("bind redir");
        let port_r = listener_r.local_addr().expect("addr").port();
        let server_r = thread::spawn(move || {
            for hop in 0..=MAX_REDIRECTS {
                if let Ok((mut s, _)) = listener_r.accept() {
                    let mut req = [0u8; 1024];
                    let _ = s.read(&mut req);
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: /loop/{}\r\nConnection: close\r\n\r\n",
                        hop + 1
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            }
        });
        let url_r =
            ParsedUrl::parse(&format!("http://127.0.0.1:{port_r}/loop/0"), true).expect("url");
        let dest_r = dir.join("redir.part");
        let err =
            download_to_staging_file(&url_r, &dest_r, &opts).expect_err("redirect loop must fail");
        assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT);
        assert!(!dest_r.exists());
        let _ = server_r.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rt007_is_forbidden_remote_ip_blocks_non_public_and_ipv4_mapped_ranges() {
        let always_forbidden = [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
        ];
        for raw in always_forbidden {
            let ip: IpAddr = raw.parse().expect("valid ip");
            assert!(
                is_forbidden_remote_ip(ip, false),
                "expected {raw} forbidden (allow_loopback=false)"
            );
            assert!(
                is_forbidden_remote_ip(ip, true),
                "expected {raw} forbidden even with allow_loopback=true"
            );
        }

        for loopback in ["127.0.0.1", "127.0.0.2", "::1"] {
            let ip: IpAddr = loopback.parse().expect("valid loopback");
            assert!(
                is_forbidden_remote_ip(ip, false),
                "expected {loopback} forbidden when allow_loopback=false"
            );
            assert!(
                !is_forbidden_remote_ip(ip, true),
                "expected {loopback} allowed when allow_loopback=true"
            );
        }

        for public in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            let ip: IpAddr = public.parse().expect("valid public ip");
            assert!(
                !is_forbidden_remote_ip(ip, false),
                "expected public {public} allowed"
            );
        }
    }

    #[test]
    fn rt007_slowloris_header_and_chunked_body_abort_within_wall_clock_deadline() {
        let dir = temp_dir("slowloris");

        // 1. Slowloris header drip (1 byte every 80ms) must fail within 350ms deadline.
        let listener_h = TcpListener::bind("127.0.0.1:0").expect("bind header slowloris");
        let port_h = listener_h.local_addr().expect("addr").port();
        let server_h = thread::spawn(move || {
            if let Ok((mut s, _)) = listener_h.accept() {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\n");
                for _ in 0..40 {
                    thread::sleep(Duration::from_millis(80));
                    if s.write_all(b"X-Slow: a\r\n").is_err() {
                        break;
                    }
                }
            }
        });
        let url_h = ParsedUrl::parse(&format!("http://127.0.0.1:{port_h}/slow-hdr.dar"), true)
            .expect("url");
        let dest_h = dir.join("slow-hdr.part");
        let started_h = Instant::now();
        let opts_h = HttpRequestOptions {
            allow_loopback: true,
            accept: ACCEPT_DAR_BINARY,
            auth_token: None,
            authorized_origins: &[],
            deadline: started_h + Duration::from_millis(350),
        };
        let err_h = download_to_staging_file(&url_h, &dest_h, &opts_h)
            .expect_err("slowloris header must time out");
        assert_eq!(decode_exit(&err_h).0, EXIT_PREFLIGHT, "err={err_h}");
        assert!(
            started_h.elapsed() < Duration::from_secs(2),
            "slowloris header exceeded deadline bound: {:?}",
            started_h.elapsed()
        );
        assert!(!dest_h.exists());

        // 2. Slowloris chunked body drip (1 byte every 80ms inside one chunk) must fail within 350ms.
        let listener_c = TcpListener::bind("127.0.0.1:0").expect("bind chunk slowloris");
        let port_c = listener_c.local_addr().expect("addr").port();
        let server_c = thread::spawn(move || {
            if let Ok((mut s, _)) = listener_c.accept() {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n400\r\n",
                );
                for _ in 0..40 {
                    thread::sleep(Duration::from_millis(80));
                    if s.write_all(b"A").is_err() {
                        break;
                    }
                }
            }
        });
        let url_c = ParsedUrl::parse(&format!("http://127.0.0.1:{port_c}/slow-chunk.dar"), true)
            .expect("url");
        let dest_c = dir.join("slow-chunk.part");
        let started_c = Instant::now();
        let opts_c = HttpRequestOptions {
            allow_loopback: true,
            accept: ACCEPT_DAR_BINARY,
            auth_token: None,
            authorized_origins: &[],
            deadline: started_c + Duration::from_millis(350),
        };
        let err_c = download_to_staging_file(&url_c, &dest_c, &opts_c)
            .expect_err("slowloris chunked body must time out");
        assert_eq!(decode_exit(&err_c).0, EXIT_PREFLIGHT, "err={err_c}");
        assert!(
            started_c.elapsed() < Duration::from_secs(2),
            "slowloris chunk exceeded deadline bound: {:?}",
            started_c.elapsed()
        );

        let _ = server_h.join();
        let _ = server_c.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rt007_redirect_to_metadata_or_ipv4_mapped_v6_is_blocked_before_connect() {
        let dir = temp_dir("ssrf-redir");
        for target_loc in [
            "https://169.254.169.254/latest/meta-data",
            "https://[::ffff:7f00:1]:443/secret.dar",
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind redir");
            let port = listener.local_addr().expect("addr").port();
            let loc = target_loc.to_string();
            let server = thread::spawn(move || {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut req = [0u8; 1024];
                    let _ = s.read(&mut req);
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nConnection: close\r\n\r\n"
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            });
            let url =
                ParsedUrl::parse(&format!("http://127.0.0.1:{port}/start.dar"), true).expect("url");
            let dest = dir.join("blocked.part");
            let opts = HttpRequestOptions {
                allow_loopback: true,
                accept: ACCEPT_DAR_BINARY,
                auth_token: None,
                authorized_origins: &[],
                deadline: Instant::now() + Duration::from_secs(5),
            };
            let err = download_to_staging_file(&url, &dest, &opts)
                .expect_err("SSRF redirect must be blocked");
            assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT, "err={err}");
            assert!(
                err.contains("forbidden private/loopback/link-local"),
                "expected SSRF block error for {target_loc}, got: {err}"
            );
            assert!(!dest.exists());
            let _ = server.join();
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
