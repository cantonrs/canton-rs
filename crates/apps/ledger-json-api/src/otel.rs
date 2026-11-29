//! Pure-Rust Zero-New-Dep OpenTelemetry OTLP/HTTP JSON (`POST /v1/traces`) pipeline (`S-OPS-002`).
//!
//! [CANTON-NOTE: INVARIANT] Default configuration (`otel_endpoint: None`) is a strict zero-overhead
//! no-op: 0 background tasks, 0 threads, and 0 network sockets (`OPS2-04`).
//! [CANTON-NOTE: INVARIANT] Zero-Payload privacy boundary (`NC-OPS2-03`): span attributes are
//! restricted to [`ALLOWED_ATTRIBUTE_KEYS`] both on insertion and during OTLP JSON serialization,
//! and status messages only accept compile-time `&'static str` labels so contract arguments, choice
//! payloads, exercise results, and dynamic error texts can never leak into exported OTLP JSON.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value as Json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, Notify};

use crate::trace_context::{generate_span_id, is_valid_span_id, is_valid_trace_id};

/// Default bounded queue capacity for the async OTLP `BatchSpanProcessor`.
pub const DEFAULT_MAX_QUEUE_SIZE: usize = 2048;

/// Default deterministic trace sampling ratio in integer basis points (`10_000` = 100%).
pub const DEFAULT_SAMPLE_RATIO_BPS: u32 = 10_000;

/// Maximum basis points (`100.00%`). Values above this are rejected during config validation.
pub const MAX_SAMPLE_RATIO_BPS: u32 = 10_000;

/// Bounded graceful shutdown drain timeout (`OPS2-02`, `NC-OPS2-02`).
pub const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

/// Internal drain I/O budget anchored at shutdown signal with scheduling headroom under 3 seconds.
const DRAIN_IO_BUDGET: Duration = Duration::from_millis(2_800);

/// Default maximum spans sent in a single OTLP/HTTP JSON `POST /v1/traces` batch.
const DEFAULT_MAX_BATCH_SIZE: usize = 64;

/// Default periodic flush interval in milliseconds.
const DEFAULT_FLUSH_INTERVAL_MS: u64 = 200;

/// Default per-export HTTP connect + I/O timeout in milliseconds (bounded below the 3s drain cap).
const DEFAULT_IO_TIMEOUT_MS: u64 = 1_500;

/// Strict Zero-Payload allowlist of OpenTelemetry span attribute keys (`NC-OPS2-03`).
pub const ALLOWED_ATTRIBUTE_KEYS: [&str; 10] = [
    "canton.update_id",
    "canton.offset",
    "canton.template_id",
    "canton.view_count",
    "canton.verdict",
    "canton.root_hash",
    "rpc.method",
    "http.method",
    "http.status_code",
    "service.layer",
];

/// Returns `true` if `key` is permitted by the Zero-Payload OTel attribute allowlist.
pub fn is_allowed_attribute_key(key: &str) -> bool {
    ALLOWED_ATTRIBUTE_KEYS.contains(&key)
}

/// Configuration validation errors for the OTLP/HTTP exporter.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OtelConfigError {
    #[error("invalid OTLP sample_ratio_bps {0}: must be in 0..={MAX_SAMPLE_RATIO_BPS}")]
    InvalidSampleRatioBps(u32),
    #[error("invalid OTLP max_queue_size 0: must be at least 1")]
    InvalidMaxQueueSize,
    #[error("invalid OTLP endpoint '{endpoint}': {reason}")]
    InvalidEndpoint {
        endpoint: String,
        reason: &'static str,
    },
}

/// Runtime configuration for the pure-Rust OTLP/HTTP JSON `BatchSpanProcessor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtelConfig {
    /// Target OTLP/HTTP collector base URL (e.g. `http://127.0.0.1:4318`). `None` disables OTel with zero overhead.
    pub otel_endpoint: Option<String>,
    /// Deterministic head-sampling ratio in integer basis points (`0..=10_000`; error spans are always sampled 100%).
    pub sample_ratio_bps: u32,
    /// Bounded span channel capacity; excess spans are dropped without blocking request handlers.
    pub max_queue_size: usize,
    /// Maximum spans per OTLP/HTTP JSON POST batch.
    pub max_batch_size: usize,
    /// Periodic flush cadence in milliseconds.
    pub flush_interval_ms: u64,
    /// Per-HTTP-request connect + I/O timeout in milliseconds (bounded so stalled collectors never block drain).
    pub io_timeout_ms: u64,
    /// `service.name` resource attribute emitted in `resourceSpans`.
    pub service_name: String,
}

impl Default for OtelConfig {
    fn default() -> Self {
        Self {
            otel_endpoint: None,
            sample_ratio_bps: DEFAULT_SAMPLE_RATIO_BPS,
            max_queue_size: DEFAULT_MAX_QUEUE_SIZE,
            max_batch_size: DEFAULT_MAX_BATCH_SIZE,
            flush_interval_ms: DEFAULT_FLUSH_INTERVAL_MS,
            io_timeout_ms: DEFAULT_IO_TIMEOUT_MS,
            service_name: "canton-rs".to_string(),
        }
    }
}

impl OtelConfig {
    /// Convenience constructor for enabling OTLP/HTTP export to `endpoint` with safe defaults.
    pub fn with_endpoint(endpoint: impl Into<String>) -> Self {
        Self {
            otel_endpoint: Some(endpoint.into()),
            ..Self::default()
        }
    }

    /// Validates configuration parameters and parses the optional OTLP/HTTP endpoint.
    pub fn validate(&self) -> Result<Option<ParsedOtlpEndpoint>, OtelConfigError> {
        if self.sample_ratio_bps > MAX_SAMPLE_RATIO_BPS {
            return Err(OtelConfigError::InvalidSampleRatioBps(
                self.sample_ratio_bps,
            ));
        }
        if self.max_queue_size == 0 {
            return Err(OtelConfigError::InvalidMaxQueueSize);
        }
        match self.otel_endpoint.as_deref() {
            None => Ok(None),
            Some(raw) => ParsedOtlpEndpoint::parse(raw).map(Some),
        }
    }
}

/// Validated `http://host:port/v1/traces` OTLP endpoint components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOtlpEndpoint {
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub traces_path: String,
}

/// Redacts credentials (`userinfo@` including `@`-in-password, plus query/fragment strings) from
/// an endpoint string before echoing it into error diagnostics (`NC-OPS2-03`).
pub fn redact_endpoint_for_error(raw: &str) -> String {
    let single_line: String = raw
        .trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let (scheme_prefix, body) = match single_line.split_once("://") {
        Some((scheme, rest)) => (format!("{scheme}://"), rest),
        None => (String::new(), single_line.as_str()),
    };
    let path_start = body.find(['/', '?', '#']).unwrap_or(body.len());
    let (authority, tail) = body.split_at(path_start);
    let safe_authority = match authority.rsplit_once('@') {
        Some((_, host_part)) => format!("***@{host_part}"),
        None => authority.to_string(),
    };
    let safe_tail = if let Some((before_q, _)) = tail.split_once('?') {
        format!("{before_q}?<redacted>")
    } else if let Some((before_f, _)) = tail.split_once('#') {
        format!("{before_f}#<redacted>")
    } else {
        tail.to_string()
    };
    format!("{scheme_prefix}{safe_authority}{safe_tail}")
}

impl ParsedOtlpEndpoint {
    /// Parses and sanitizes an OTLP/HTTP endpoint URL (`http://host[:port][/prefix]`).
    pub fn parse(raw: &str) -> Result<Self, OtelConfigError> {
        let safe_ep = || redact_endpoint_for_error(raw);
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(OtelConfigError::InvalidEndpoint {
                endpoint: safe_ep(),
                reason: "endpoint must not be empty",
            });
        }
        if trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == b'\r' || b == b'\n' || b == 0x7f)
        {
            return Err(OtelConfigError::InvalidEndpoint {
                endpoint: safe_ep(),
                reason: "endpoint contains whitespace or control characters",
            });
        }
        let rest =
            trimmed
                .strip_prefix("http://")
                .ok_or_else(|| OtelConfigError::InvalidEndpoint {
                    endpoint: safe_ep(),
                    reason: "only http:// OTLP/HTTP endpoints are supported",
                })?;
        let (authority, raw_path) = match rest.split_once('/') {
            Some((auth, path_rest)) => (auth, format!("/{path_rest}")),
            None => (rest, String::new()),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(OtelConfigError::InvalidEndpoint {
                endpoint: safe_ep(),
                reason: "authority must be host[:port] without userinfo",
            });
        }
        let (host, port, host_header) = if let Some(after_open) = authority.strip_prefix('[') {
            let (ipv6, tail) =
                after_open
                    .split_once(']')
                    .ok_or_else(|| OtelConfigError::InvalidEndpoint {
                        endpoint: safe_ep(),
                        reason: "unterminated IPv6 host bracket",
                    })?;
            if ipv6.is_empty() {
                return Err(OtelConfigError::InvalidEndpoint {
                    endpoint: safe_ep(),
                    reason: "empty IPv6 host",
                });
            }
            let port = if tail.is_empty() {
                4318
            } else if let Some(p) = tail.strip_prefix(':') {
                parse_nonzero_port(p, &safe_ep())?
            } else {
                return Err(OtelConfigError::InvalidEndpoint {
                    endpoint: safe_ep(),
                    reason: "unexpected characters after IPv6 host",
                });
            };
            (ipv6.to_string(), port, format!("[{ipv6}]:{port}"))
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            if h.is_empty() {
                return Err(OtelConfigError::InvalidEndpoint {
                    endpoint: safe_ep(),
                    reason: "empty host",
                });
            }
            let port = parse_nonzero_port(p, &safe_ep())?;
            (h.to_string(), port, format!("{h}:{port}"))
        } else {
            (authority.to_string(), 4318, format!("{authority}:4318"))
        };

        if host.contains('%') {
            return Err(OtelConfigError::InvalidEndpoint {
                endpoint: safe_ep(),
                reason: "IPv6 zone identifiers are not permitted in OTLP endpoints",
            });
        }
        // [CANTON-NOTE: DEFENSIVE] RT-028: Block cloud metadata hostnames and forbidden literal
        // IPs (link-local/IMDS 169.254.0.0/16, fe80::/10, unspecified, multicast, broadcast, and
        // non-loopback private networks unless explicitly opted in) before any connection attempt.
        let lower_host = host.to_ascii_lowercase();
        if matches!(
            lower_host.as_str(),
            "metadata.google.internal" | "metadata.goog" | "instance-data"
        ) || lower_host.ends_with(".metadata.google.internal")
        {
            return Err(OtelConfigError::InvalidEndpoint {
                endpoint: safe_ep(),
                reason: "cloud metadata hostnames are forbidden for OTLP endpoints",
            });
        }
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            if is_forbidden_otlp_ip(ip, otlp_allow_private_from_env()) {
                return Err(OtelConfigError::InvalidEndpoint {
                    endpoint: safe_ep(),
                    reason: "OTLP endpoint IP is forbidden (link-local, cloud metadata, or private network address)",
                });
            }
        }

        let clean_path = raw_path
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .trim_end_matches('/');
        let traces_path = if clean_path.is_empty() {
            "/v1/traces".to_string()
        } else if clean_path.ends_with("/v1/traces") {
            clean_path.to_string()
        } else {
            format!("{clean_path}/v1/traces")
        };

        Ok(Self {
            host,
            port,
            host_header,
            traces_path,
        })
    }
}

fn parse_nonzero_port(raw_port: &str, endpoint: &str) -> Result<u16, OtelConfigError> {
    let port: u16 = raw_port
        .parse()
        .map_err(|_| OtelConfigError::InvalidEndpoint {
            endpoint: endpoint.to_string(),
            reason: "invalid TCP port",
        })?;
    if port == 0 {
        return Err(OtelConfigError::InvalidEndpoint {
            endpoint: endpoint.to_string(),
            reason: "TCP port must be non-zero",
        });
    }
    Ok(port)
}

/// Environment opt-in allowing non-loopback private (RFC 1918 / ULA) OTLP collectors.
/// Cloud metadata / link-local ranges (`169.254.0.0/16`, `fe80::/10`) remain unconditionally blocked.
pub const OTLP_ALLOW_PRIVATE_ENV: &str = "CANTON_RS_OTLP_ALLOW_PRIVATE";

fn otlp_allow_private_from_env() -> bool {
    std::env::var(OTLP_ALLOW_PRIVATE_ENV)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

/// Returns `true` when `ip` must be blocked as an OTLP/HTTP export target (`RT-028`).
///
/// [CANTON-NOTE: INVARIANT] Loopback (`127.0.0.0/8`, `::1`) is always allowed. Link-local /
/// cloud IMDS (`169.254.0.0/16`, `fe80::/10`), unspecified (`0.0.0.0`, `::`), broadcast, and
/// multicast addresses are ALWAYS blocked (including IPv4-mapped IPv6 `::ffff:0:0/96`).
/// Non-loopback private networks (RFC 1918, CGNAT `100.64.0.0/10`, IPv6 ULA `fc00::/7`) are
/// blocked unless `allow_private` is explicitly `true`.
pub fn is_forbidden_otlp_ip(ip: std::net::IpAddr, allow_private: bool) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_forbidden_otlp_v4(v4, allow_private),
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_otlp_v4(mapped, allow_private);
            }
            if v6.is_loopback() {
                return false;
            }
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            if is_link_local || v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            if !allow_private {
                let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
                if is_unique_local {
                    return true;
                }
            }
            false
        }
    }
}

fn is_forbidden_otlp_v4(v4: std::net::Ipv4Addr, allow_private: bool) -> bool {
    if v4.is_loopback() {
        return false;
    }
    if v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() {
        return true;
    }
    if !allow_private {
        let [a, b, _, _] = v4.octets();
        let is_cgnat = a == 100 && (64..=127).contains(&b);
        if v4.is_private() || is_cgnat {
            return true;
        }
    }
    false
}

/// Allowed OTLP span attribute value types (zero floating-point types).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OtelAttrValue {
    String(String),
    Int(i64),
    Bool(bool),
}

/// OpenTelemetry `Span.SpanKind` numeric values per OTLP v1.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SpanKind {
    Internal = 1,
    Server = 2,
    Client = 3,
}

/// OpenTelemetry `Status.StatusCode` numeric values per OTLP v1.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SpanStatus {
    Unset = 0,
    Ok = 1,
    Error = 2,
}

/// Single OpenTelemetry span with compile-time/runtime Zero-Payload attribute enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtelSpan {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub name: String,
    pub kind: SpanKind,
    pub start_time_unix_nano: u64,
    pub end_time_unix_nano: u64,
    attributes: BTreeMap<String, OtelAttrValue>,
    pub status: SpanStatus,
    /// Static status code label only (never dynamic user/contract error text).
    status_label: Option<&'static str>,
}

impl OtelSpan {
    /// Constructs a new span after validating its trace and span identifiers.
    pub fn new(
        trace_id: impl Into<String>,
        span_id: impl Into<String>,
        parent_span_id: Option<String>,
        name: impl Into<String>,
        kind: SpanKind,
        start_time_unix_nano: u64,
        end_time_unix_nano: u64,
    ) -> Option<Self> {
        let trace_id = trace_id.into();
        let span_id = span_id.into();
        if !is_valid_trace_id(&trace_id) || !is_valid_span_id(&span_id) {
            return None;
        }
        let parent_span_id = parent_span_id.filter(|p| is_valid_span_id(p));
        let end = end_time_unix_nano.max(start_time_unix_nano);
        Some(Self {
            trace_id,
            span_id,
            parent_span_id,
            name: name.into(),
            kind,
            start_time_unix_nano,
            end_time_unix_nano: end,
            attributes: BTreeMap::new(),
            status: SpanStatus::Ok,
            status_label: None,
        })
    }

    /// Sets a span attribute ONLY if `key` is in [`ALLOWED_ATTRIBUTE_KEYS`].
    ///
    /// Returns `true` if inserted, or `false` if stripped by the Zero-Payload allowlist (`NC-OPS2-03`).
    pub fn try_set_attribute(&mut self, key: &str, value: OtelAttrValue) -> bool {
        if !is_allowed_attribute_key(key) {
            return false;
        }
        self.attributes.insert(key.to_string(), value);
        true
    }

    /// Convenience helper for allowlisted string attributes.
    pub fn set_str_attr(&mut self, key: &str, value: impl Into<String>) -> bool {
        self.try_set_attribute(key, OtelAttrValue::String(value.into()))
    }

    /// Convenience helper for allowlisted `i64` attributes.
    pub fn set_i64_attr(&mut self, key: &str, value: i64) -> bool {
        self.try_set_attribute(key, OtelAttrValue::Int(value))
    }

    /// Convenience helper for allowlisted `bool` attributes.
    pub fn set_bool_attr(&mut self, key: &str, value: bool) -> bool {
        self.try_set_attribute(key, OtelAttrValue::Bool(value))
    }

    /// Marks the span status with an optional static label (never dynamic error text).
    pub fn set_status(&mut self, status: SpanStatus, static_label: Option<&'static str>) {
        self.status = status;
        self.status_label = static_label;
    }

    /// Returns the deterministically ordered map of allowlisted attributes.
    pub fn attributes(&self) -> &BTreeMap<String, OtelAttrValue> {
        &self.attributes
    }
}

/// Deterministic integer basis-point trace sampling with 100% error-span tail sampling.
///
/// [CANTON-NOTE: INVARIANT] Uses integer arithmetic only (`0..=10_000`, zero `f32`/`f64`) over the
/// low 64 bits of `trace_id`, guaranteeing identical head-sampling decisions across all 4 layers.
pub fn should_sample(trace_id: &str, sample_ratio_bps: u32, status: SpanStatus) -> bool {
    if status == SpanStatus::Error {
        return true;
    }
    if sample_ratio_bps == 0 {
        return false;
    }
    if sample_ratio_bps >= MAX_SAMPLE_RATIO_BPS {
        return true;
    }
    if !is_valid_trace_id(trace_id) {
        return false;
    }
    let low_u64 = u64::from_str_radix(&trace_id[16..32], 16).unwrap_or(0);
    (low_u64 % u64::from(MAX_SAMPLE_RATIO_BPS)) < u64::from(sample_ratio_bps)
}

/// Encodes a batch of spans into standard OpenTelemetry OTLP v1.3 HTTP/JSON (`resourceSpans`).
pub fn encode_otlp_traces_json(service_name: &str, spans: &[OtelSpan]) -> Json {
    let encoded_spans: Vec<Json> = spans
        .iter()
        .filter(|s| is_valid_trace_id(&s.trace_id) && is_valid_span_id(&s.span_id))
        .map(|s| {
            // [CANTON-NOTE: DEFENSIVE] Re-enforce the Zero-Payload allowlist at serialization time.
            let attrs: Vec<Json> = s
                .attributes
                .iter()
                .filter(|(k, _)| is_allowed_attribute_key(k))
                .map(|(k, v)| {
                    let val_json = match v {
                        OtelAttrValue::String(text) => json!({ "stringValue": text }),
                        OtelAttrValue::Int(num) => json!({ "intValue": num.to_string() }),
                        OtelAttrValue::Bool(flag) => json!({ "boolValue": flag }),
                    };
                    json!({ "key": k, "value": val_json })
                })
                .collect();
            let mut status_obj = serde_json::Map::new();
            status_obj.insert("code".to_string(), json!(s.status as u8));
            if let Some(label) = s.status_label {
                status_obj.insert("message".to_string(), json!(label));
            }
            let mut span_obj = serde_json::Map::new();
            span_obj.insert("traceId".to_string(), json!(s.trace_id));
            span_obj.insert("spanId".to_string(), json!(s.span_id));
            if let Some(ref parent) = s.parent_span_id {
                if is_valid_span_id(parent) {
                    span_obj.insert("parentSpanId".to_string(), json!(parent));
                }
            }
            span_obj.insert("name".to_string(), json!(s.name));
            span_obj.insert("kind".to_string(), json!(s.kind as u8));
            span_obj.insert(
                "startTimeUnixNano".to_string(),
                json!(s.start_time_unix_nano.to_string()),
            );
            span_obj.insert(
                "endTimeUnixNano".to_string(),
                json!(s.end_time_unix_nano.to_string()),
            );
            span_obj.insert("attributes".to_string(), Json::Array(attrs));
            span_obj.insert("status".to_string(), Json::Object(status_obj));
            Json::Object(span_obj)
        })
        .collect();

    json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    { "key": "service.name", "value": { "stringValue": service_name } },
                    { "key": "service.version", "value": { "stringValue": env!("CARGO_PKG_VERSION") } }
                ]
            },
            "scopeSpans": [{
                "scope": {
                    "name": "canton-rs.otel",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "spans": encoded_spans
            }]
        }]
    })
}

/// Snapshot of runtime OTLP `BatchSpanProcessor` counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OtelStatsSnapshot {
    pub enabled: bool,
    pub active_workers: usize,
    pub enqueued_spans: u64,
    pub exported_spans: u64,
    pub dropped_spans: u64,
    pub export_errors: u64,
    pub sampled_out_spans: u64,
}

#[derive(Default)]
struct OtelCounters {
    enqueued_spans: AtomicU64,
    exported_spans: AtomicU64,
    dropped_spans: AtomicU64,
    export_errors: AtomicU64,
    sampled_out_spans: AtomicU64,
    active_workers: AtomicUsize,
}

struct ActiveBatchProcessor {
    tx: mpsc::Sender<OtelSpan>,
    sample_ratio_bps: u32,
    counters: Arc<OtelCounters>,
    shutdown_notify: Arc<Notify>,
    shutdown_started: Arc<AtomicBool>,
    shutdown_at: Arc<Mutex<Option<std::time::Instant>>>,
    finished: Arc<(Mutex<bool>, Condvar)>,
    finished_notify: Arc<Notify>,
    worker_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl ActiveBatchProcessor {
    fn signal_shutdown(&self) {
        if !self.shutdown_started.swap(true, Ordering::SeqCst) {
            let mut slot = self.shutdown_at.lock().unwrap_or_else(|e| e.into_inner());
            if slot.is_none() {
                *slot = Some(std::time::Instant::now());
            }
            drop(slot);
            self.shutdown_notify.notify_waiters();
        }
    }

    fn wait_finished_blocking(&self, timeout: Duration) -> bool {
        let (lock, cvar) = &*self.finished;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let (guard, _) = cvar
            .wait_timeout_while(guard, timeout, |done| !*done)
            .unwrap_or_else(|e| e.into_inner());
        let done = *guard;
        drop(guard);
        if done {
            if let Ok(mut slot) = self.worker_thread.lock() {
                if let Some(handle) = slot.take() {
                    let _ = handle.join();
                }
            }
        }
        done
    }

    async fn wait_finished_async(&self, timeout: Duration) -> bool {
        let is_done = || {
            let (lock, _) = &*self.finished;
            *lock.lock().unwrap_or_else(|e| e.into_inner())
        };
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.finished_notify.notified();
            tokio::pin!(notified);
            // Register waiter BEFORE checking `is_done()` so a concurrent completion cannot be missed.
            notified.as_mut().enable();
            if is_done() {
                return true;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return is_done();
            }
            if tokio::time::timeout(remaining, notified).await.is_err() {
                return is_done();
            }
        }
    }
}

impl Drop for ActiveBatchProcessor {
    fn drop(&mut self) {
        self.signal_shutdown();
    }
}

/// Pure-Rust OpenTelemetry `BatchSpanProcessor` facade (`None` inner = zero-overhead no-op).
#[derive(Default)]
pub struct OtelTracer {
    inner: Option<ActiveBatchProcessor>,
}

impl OtelTracer {
    /// Constructs a zero-overhead no-op tracer (`0` tasks, `0` threads, `0` sockets).
    pub fn noop() -> Self {
        Self { inner: None }
    }

    /// Creates a tracer from [`OtelConfig`].
    ///
    /// When `config.otel_endpoint` is `None`, validates integer parameters and returns a no-op
    /// tracer without spawning any thread, Tokio runtime, or network socket (`OPS2-04`).
    pub fn new(config: OtelConfig) -> Result<Self, OtelConfigError> {
        let Some(endpoint) = config.validate()? else {
            return Ok(Self::noop());
        };
        let max_batch_size = config.max_batch_size.max(1);
        let flush_interval = Duration::from_millis(config.flush_interval_ms.max(10));
        let io_timeout = Duration::from_millis(config.io_timeout_ms.clamp(50, 3_000));
        let (tx, rx) = mpsc::channel::<OtelSpan>(config.max_queue_size);
        let counters = Arc::new(OtelCounters::default());
        let shutdown_notify = Arc::new(Notify::new());
        let shutdown_started = Arc::new(AtomicBool::new(false));
        let shutdown_at = Arc::new(Mutex::new(None));
        let finished = Arc::new((Mutex::new(false), Condvar::new()));
        let finished_notify = Arc::new(Notify::new());
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<()>(1);

        let worker_counters = Arc::clone(&counters);
        let worker_shutdown = Arc::clone(&shutdown_notify);
        let worker_shutdown_flag = Arc::clone(&shutdown_started);
        let worker_shutdown_at = Arc::clone(&shutdown_at);
        let worker_finished = Arc::clone(&finished);
        let worker_finished_notify = Arc::clone(&finished_notify);
        let service_name = config.service_name;

        counters.active_workers.fetch_add(1, Ordering::SeqCst);
        let endpoint_desc = endpoint.host_header.clone();

        // [CANTON-NOTE: INVARIANT] Run the async OTLP BatchSpanProcessor on a dedicated single-thread
        // Tokio runtime thread so both sync HTTP threads (`http.rs`) and async gRPC tasks (`server.rs`)
        // can enqueue non-blocking spans via `try_send` without requiring an ambient Tokio runtime.
        let spawn_res = std::thread::Builder::new()
            .name("canton-otel-batch".to_string())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build();
                if let Ok(runtime) = rt {
                    runtime.block_on(batch_worker_loop(
                        rx,
                        endpoint,
                        service_name,
                        max_batch_size,
                        flush_interval,
                        io_timeout,
                        Arc::clone(&worker_counters),
                        worker_shutdown,
                        worker_shutdown_flag,
                        worker_shutdown_at,
                        ready_tx,
                    ));
                } else {
                    let _ = ready_tx.send(());
                    worker_counters
                        .export_errors
                        .fetch_add(1, Ordering::Relaxed);
                }
                worker_counters
                    .active_workers
                    .fetch_sub(1, Ordering::SeqCst);
                let (lock, cvar) = &*worker_finished;
                let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
                *done = true;
                cvar.notify_all();
                drop(done);
                worker_finished_notify.notify_waiters();
            });

        let handle = match spawn_res {
            Ok(h) => h,
            Err(_) => {
                counters.active_workers.fetch_sub(1, Ordering::SeqCst);
                return Err(OtelConfigError::InvalidEndpoint {
                    endpoint: endpoint_desc,
                    reason: "failed to spawn OTLP exporter worker thread",
                });
            }
        };
        // Wait until the worker has registered its pinned `shutdown_notify` waiter so an immediate
        // `shutdown_notify().notify_waiters()` call right after `OtelTracer::new()` can never race.
        let _ = ready_rx.recv_timeout(Duration::from_secs(1));

        Ok(Self {
            inner: Some(ActiveBatchProcessor {
                tx,
                sample_ratio_bps: config.sample_ratio_bps,
                counters,
                shutdown_notify,
                shutdown_started,
                shutdown_at,
                finished,
                finished_notify,
                worker_thread: Mutex::new(Some(handle)),
            }),
        })
    }

    /// Returns `true` when OTLP export is enabled.
    pub fn is_enabled(&self) -> bool {
        self.inner.is_some()
    }

    /// Returns the shutdown [`Notify`] handle when active (used by graceful teardown & tests).
    pub fn shutdown_notify(&self) -> Option<Arc<Notify>> {
        self.inner
            .as_ref()
            .map(|inner| Arc::clone(&inner.shutdown_notify))
    }

    /// Non-blocking span submission (`try_send` on bounded channel; increments `dropped_spans` when full).
    pub fn record_span(&self, span: OtelSpan) {
        let Some(inner) = self.inner.as_ref() else {
            return;
        };
        if !should_sample(&span.trace_id, inner.sample_ratio_bps, span.status) {
            inner
                .counters
                .sampled_out_spans
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        match inner.tx.try_send(span) {
            Ok(()) => {
                inner
                    .counters
                    .enqueued_spans
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Full(_)) | Err(TrySendError::Closed(_)) => {
                inner.counters.dropped_spans.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Emits a PQS projection-layer span correlated to a transaction's W3C `traceparent` (`OPS2-01`).
    pub fn record_pqs_projection_span(
        &self,
        traceparent: &str,
        update_id: &str,
        offset: i64,
        template_id: Option<&str>,
        ok: bool,
    ) -> bool {
        if !self.is_enabled() {
            return false;
        }
        let Some(tp) = crate::trace_context::parse_traceparent(traceparent) else {
            return false;
        };
        let now = now_unix_nanos();
        let Some(mut span) = OtelSpan::new(
            tp.trace_id,
            generate_span_id(),
            Some(tp.parent_id),
            "pqs.project_update",
            SpanKind::Internal,
            now,
            now,
        ) else {
            return false;
        };
        span.set_str_attr("service.layer", "pqs");
        if !update_id.is_empty() {
            span.set_str_attr("canton.update_id", update_id);
        }
        span.set_i64_attr("canton.offset", offset);
        if let Some(tpl) = template_id.filter(|s| !s.is_empty()) {
            span.set_str_attr("canton.template_id", tpl);
        }
        span.set_str_attr("canton.verdict", if ok { "approved" } else { "rejected" });
        if ok {
            span.set_status(SpanStatus::Ok, None);
        } else {
            span.set_status(SpanStatus::Error, Some("pqs_error"));
        }
        self.record_span(span);
        true
    }

    /// Triggers bounded 3-second graceful drain synchronously and waits for worker completion.
    pub fn shutdown_blocking(&self) -> bool {
        let Some(inner) = self.inner.as_ref() else {
            return true;
        };
        inner.signal_shutdown();
        inner.wait_finished_blocking(SHUTDOWN_DRAIN_TIMEOUT + Duration::from_millis(250))
    }

    /// Triggers bounded 3-second graceful drain asynchronously and waits for worker completion.
    pub async fn shutdown(&self) -> bool {
        let Some(inner) = self.inner.as_ref() else {
            return true;
        };
        inner.signal_shutdown();
        inner
            .wait_finished_async(SHUTDOWN_DRAIN_TIMEOUT + Duration::from_millis(250))
            .await
    }

    /// Waits for the worker to finish after an external `shutdown_notify().notify_waiters()`.
    pub async fn wait_drained(&self, timeout: Duration) -> bool {
        let Some(inner) = self.inner.as_ref() else {
            return true;
        };
        inner.wait_finished_async(timeout).await
    }

    /// Returns a consistent snapshot of exporter counters.
    pub fn stats(&self) -> OtelStatsSnapshot {
        let Some(inner) = self.inner.as_ref() else {
            return OtelStatsSnapshot::default();
        };
        OtelStatsSnapshot {
            enabled: true,
            active_workers: inner.counters.active_workers.load(Ordering::SeqCst),
            enqueued_spans: inner.counters.enqueued_spans.load(Ordering::Relaxed),
            exported_spans: inner.counters.exported_spans.load(Ordering::Relaxed),
            dropped_spans: inner.counters.dropped_spans.load(Ordering::Relaxed),
            export_errors: inner.counters.export_errors.load(Ordering::Relaxed),
            sampled_out_spans: inner.counters.sampled_out_spans.load(Ordering::Relaxed),
        }
    }
}

fn remaining_drain_budget(shutdown_at: &Mutex<Option<std::time::Instant>>) -> Duration {
    let mut slot = shutdown_at.lock().unwrap_or_else(|e| e.into_inner());
    let started = *slot.get_or_insert_with(std::time::Instant::now);
    drop(slot);
    DRAIN_IO_BUDGET.saturating_sub(started.elapsed())
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal worker loop unpacks exporter runtime parameters directly"
)]
async fn batch_worker_loop(
    mut rx: mpsc::Receiver<OtelSpan>,
    endpoint: ParsedOtlpEndpoint,
    service_name: String,
    max_batch_size: usize,
    flush_interval: Duration,
    io_timeout: Duration,
    counters: Arc<OtelCounters>,
    shutdown_notify: Arc<Notify>,
    shutdown_started: Arc<AtomicBool>,
    shutdown_at: Arc<Mutex<Option<std::time::Instant>>>,
    ready_tx: std::sync::mpsc::SyncSender<()>,
) {
    let mut batch: Vec<OtelSpan> = Vec::with_capacity(max_batch_size);
    let mut tick = tokio::time::interval(flush_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the immediate initial tick so empty startup does not trigger unnecessary work.
    tick.tick().await;

    // [CANTON-NOTE: INVARIANT] Pin and `.enable()` the shutdown `Notified` future ONCE outside the
    // loop before signaling `ready_tx`, so `notify_waiters()` fired during `flush_batch()` or right
    // after construction is never lost across loop iterations.
    let shutdown_fut = shutdown_notify.notified();
    tokio::pin!(shutdown_fut);
    shutdown_fut.as_mut().enable();
    let _ = ready_tx.send(());

    let mut collector_healthy = true;
    loop {
        if shutdown_started.load(Ordering::Acquire) {
            break;
        }
        let should_flush = tokio::select! {
            biased;
            _ = &mut shutdown_fut => {
                break;
            }
            maybe_span = rx.recv() => {
                match maybe_span {
                    Some(span) => {
                        batch.push(span);
                        while batch.len() < max_batch_size {
                            match rx.try_recv() {
                                Ok(next) => batch.push(next),
                                Err(_) => break,
                            }
                        }
                        batch.len() >= max_batch_size
                    }
                    None => break,
                }
            }
            _ = tick.tick() => !batch.is_empty(),
        };

        if should_flush {
            let flush_fut =
                flush_batch(&endpoint, &service_name, &mut batch, io_timeout, &counters);
            tokio::pin!(flush_fut);
            let (flushed_ok, saw_shutdown) = tokio::select! {
                biased;
                ok = &mut flush_fut => (ok, false),
                _ = &mut shutdown_fut => {
                    // [CANTON-NOTE: INVARIANT] Shutdown fired while an HTTP export was in-flight:
                    // cap the in-flight attempt to the single shared drain budget anchored at
                    // shutdown start so blackhole collectors can never cause double timeouts (>3s).
                    let rem = remaining_drain_budget(&shutdown_at);
                    if rem.is_zero() {
                        counters.export_errors.fetch_add(1, Ordering::Relaxed);
                        (false, true)
                    } else {
                        match tokio::time::timeout(rem, &mut flush_fut).await {
                            Ok(ok) => (ok, true),
                            Err(_) => {
                                counters.export_errors.fetch_add(1, Ordering::Relaxed);
                                (false, true)
                            }
                        }
                    }
                }
            };
            collector_healthy = flushed_ok;
            if saw_shutdown {
                break;
            }
        }
    }

    // [CANTON-NOTE: INVARIANT] Bounded 3-second graceful drain (`OPS2-02`, `NC-OPS2-02`):
    // share the single drain deadline anchored at `shutdown_at` and skip futile reconnects if the
    // in-flight export just failed/timed out against a dead or blackholed collector.
    if !collector_healthy {
        return;
    }
    let initial_rem = remaining_drain_budget(&shutdown_at);
    if initial_rem.is_zero() {
        return;
    }
    let _ = tokio::time::timeout(initial_rem, async {
        loop {
            while batch.len() < max_batch_size {
                match rx.try_recv() {
                    Ok(span) => batch.push(span),
                    Err(_) => break,
                }
            }
            if batch.is_empty() {
                break;
            }
            let remaining = remaining_drain_budget(&shutdown_at);
            if remaining.is_zero() {
                counters.export_errors.fetch_add(1, Ordering::Relaxed);
                break;
            }
            let req_timeout = io_timeout.min(remaining);
            if !flush_batch(&endpoint, &service_name, &mut batch, req_timeout, &counters).await {
                break;
            }
        }
    })
    .await;
}

async fn flush_batch(
    endpoint: &ParsedOtlpEndpoint,
    service_name: &str,
    batch: &mut Vec<OtelSpan>,
    io_timeout: Duration,
    counters: &OtelCounters,
) -> bool {
    if batch.is_empty() {
        return true;
    }
    let to_send = std::mem::take(batch);
    let count = to_send.len() as u64;
    let payload = encode_otlp_traces_json(service_name, &to_send);
    let Ok(body) = serde_json::to_vec(&payload) else {
        counters.export_errors.fetch_add(1, Ordering::Relaxed);
        return false;
    };
    match post_otlp_http(endpoint, &body, io_timeout).await {
        Ok(()) => {
            counters.exported_spans.fetch_add(count, Ordering::Relaxed);
            true
        }
        Err(()) => {
            counters.export_errors.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

async fn post_otlp_http(
    endpoint: &ParsedOtlpEndpoint,
    body: &[u8],
    io_timeout: Duration,
) -> Result<(), ()> {
    let deadline = tokio::time::Instant::now() + io_timeout;
    let remaining = || deadline.saturating_duration_since(tokio::time::Instant::now());

    // [CANTON-NOTE: DEFENSIVE] RT-028: Resolve DNS once, validate every resolved IP against the
    // SSRF policy (blocking IMDS/link-local/private targets), and connect directly to the
    // validated SocketAddr so DNS rebinding cannot redirect traffic to metadata endpoints.
    let allow_private = otlp_allow_private_from_env();
    let addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(
        remaining(),
        tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port)),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?
    .collect();
    if addrs.is_empty()
        || addrs
            .iter()
            .any(|addr| is_forbidden_otlp_ip(addr.ip(), allow_private))
    {
        return Err(());
    }
    let target = addrs[0];

    let mut stream = tokio::time::timeout(remaining(), TcpStream::connect(target))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;

    let header = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        endpoint.traces_path,
        endpoint.host_header,
        body.len()
    );
    tokio::time::timeout(remaining(), async {
        stream.write_all(header.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?;

    let mut resp_buf = [0u8; 512];
    let n = tokio::time::timeout(remaining(), stream.read(&mut resp_buf))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    if n == 0 {
        return Err(());
    }
    let head = std::str::from_utf8(&resp_buf[..n]).map_err(|_| ())?;
    let status_line = head.lines().next().ok_or(())?;
    let mut parts = status_line.split_whitespace();
    let proto = parts.next().ok_or(())?;
    if !proto.starts_with("HTTP/1.") {
        return Err(());
    }
    let code: u16 = parts.next().ok_or(())?.parse().map_err(|_| ())?;
    if (200..300).contains(&code) {
        Ok(())
    } else {
        Err(())
    }
}

/// Safe structural metadata extracted from a Ledger API response (strictly Zero-Payload).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct SafeResponseMeta {
    pub update_id: Option<String>,
    pub offset: Option<i64>,
    pub template_id: Option<String>,
    pub view_count: Option<i64>,
    pub verdict: &'static str,
    pub root_hash: Option<String>,
}

/// Returns `true` for Ledger API submission/commit paths that emit a Participant-layer span.
pub(crate) fn is_submission_path(method: &str, path: &str) -> bool {
    if method != "POST" {
        return false;
    }
    let clean = path.split('?').next().unwrap_or(path).trim_end_matches('/');
    clean.starts_with("/v2/commands/submit")
        || clean == "/v2/commands/async/submit"
        || clean == "/v2/commands/async/submit-reassignment"
        || clean.starts_with("/v2/interactive-submission/execute")
        || clean == "/v1/create"
        || clean == "/v1/exercise"
        || clean == "/v1/command/submit-and-wait"
        || clean == "/v2/command/submit-and-wait"
}

/// Extracts ONLY allowlisted structural metadata from a Ledger API JSON response.
///
/// [CANTON-NOTE: INVARIANT] Never inspects `createArgument`, `createArguments`, `choiceArgument`,
/// `exerciseResult`, `cause`, or any payload field (`NC-OPS2-03`).
pub(crate) fn extract_safe_response_meta(
    method: &str,
    path: &str,
    status: u16,
    body: &[u8],
) -> SafeResponseMeta {
    let verdict = if status < 400 { "approved" } else { "rejected" };
    let mut meta = SafeResponseMeta {
        verdict,
        ..SafeResponseMeta::default()
    };
    if status >= 400 || !is_submission_path(method, path) {
        return meta;
    }
    let Ok(val) = serde_json::from_slice::<Json>(body) else {
        return meta;
    };
    let tx = val.get("transaction").unwrap_or(&val);
    if let Some(uid) = tx
        .get("updateId")
        .or_else(|| val.get("updateId"))
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 256)
    {
        meta.update_id = Some(uid.to_string());
    }
    meta.offset = tx
        .get("offset")
        .or_else(|| val.get("completionOffset"))
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
        });
    if let Some(events) = tx.get("events").and_then(Json::as_array) {
        meta.view_count = i64::try_from(events.len()).ok();
        for ev in events {
            let inner = ev
                .get("CreatedEvent")
                .or_else(|| ev.get("ExercisedEvent"))
                .or_else(|| ev.get("ArchivedEvent"));
            if let Some(tpl) = inner.and_then(|e| e.get("templateId")) {
                if let Some(tpl_str) = format_safe_template_id(tpl) {
                    meta.template_id = Some(tpl_str);
                    break;
                }
            }
        }
    }
    if let Some(hash) = tx
        .get("externalTransactionHash")
        .or_else(|| tx.get("transactionHash"))
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        meta.root_hash = Some(hash.to_string());
    }
    meta
}

fn format_safe_template_id(v: &Json) -> Option<String> {
    if let Some(s) = v.as_str() {
        return (!s.is_empty() && s.len() <= 256).then(|| s.to_string());
    }
    let pkg = v.get("packageId").and_then(Json::as_str)?;
    let module_name = v.get("moduleName").and_then(Json::as_str)?;
    let entity_name = v.get("entityName").and_then(Json::as_str)?;
    if pkg.is_empty() || module_name.is_empty() || entity_name.is_empty() {
        return None;
    }
    Some(format!("{pkg}:{module_name}:{entity_name}"))
}

/// Returns current wall-clock Unix nanoseconds.
pub fn now_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_strips_payload_and_non_allowlisted_keys() {
        let mut span = OtelSpan::new(
            "4bf92f3577b34da6a3ce929d0e0e4736",
            "00f067aa0ba902b7",
            None,
            "POST /v2/commands/submit-and-wait-for-transaction",
            SpanKind::Server,
            1_000,
            2_000,
        )
        .expect("valid span");
        assert!(span.set_str_attr("service.layer", "execution"));
        assert!(span.set_i64_attr("canton.offset", 7));
        assert!(!span.set_str_attr("create_arguments", "SECRET_SALARY_999"));
        assert!(!span.set_str_attr("choice_argument", "SECRET_SALARY_999"));
        assert!(!span.set_str_attr("exercise_result", "SECRET_SALARY_999"));
        assert!(!span.set_str_attr("custom.secret", "SECRET_SALARY_999"));

        let payload = encode_otlp_traces_json("canton-rs", &[span]);
        let raw = serde_json::to_string(&payload).expect("serialize");
        assert!(!raw.contains("SECRET_SALARY_999"));
        assert!(!raw.contains("create_arguments"));
        assert!(raw.contains("resourceSpans"));
        assert!(raw.contains("canton.offset"));
    }

    #[test]
    fn config_validation_rejects_invalid_bps_queue_and_endpoint() {
        assert!(matches!(
            OtelConfig {
                sample_ratio_bps: 10_001,
                ..OtelConfig::default()
            }
            .validate(),
            Err(OtelConfigError::InvalidSampleRatioBps(10_001))
        ));
        assert!(matches!(
            OtelConfig {
                max_queue_size: 0,
                ..OtelConfig::default()
            }
            .validate(),
            Err(OtelConfigError::InvalidMaxQueueSize)
        ));
        assert!(OtelConfig::with_endpoint("ftp://127.0.0.1:4318")
            .validate()
            .is_err());
        assert!(OtelConfig::with_endpoint("http://127.0.0.1:4318\r\nX: y")
            .validate()
            .is_err());
        let parsed = ParsedOtlpEndpoint::parse("http://127.0.0.1:4318").expect("parse");
        assert_eq!(parsed.traces_path, "/v1/traces");
        let parsed2 = ParsedOtlpEndpoint::parse("http://127.0.0.1:4318/v1/traces").expect("parse");
        assert_eq!(parsed2.traces_path, "/v1/traces");
        let parsed3 = ParsedOtlpEndpoint::parse("http://127.0.0.1:4318/collector").expect("parse");
        assert_eq!(parsed3.traces_path, "/collector/v1/traces");
    }

    #[test]
    fn invalid_endpoint_redacts_userinfo_at_in_password_and_query_secrets() {
        let err = ParsedOtlpEndpoint::parse("http://user:OtelCredLeak_555@127.0.0.1:4318")
            .expect_err("userinfo rejected");
        let msg = err.to_string();
        assert!(!msg.contains("OtelCredLeak_555"), "password leaked: {msg}");
        assert!(!msg.contains("user:"), "username leaked: {msg}");
        assert!(msg.contains("http://***@127.0.0.1:4318"), "{msg}");

        let err2 = ParsedOtlpEndpoint::parse(
            "http://svc:p@ssWord_777@127.0.0.1:4318/v1/traces?api_key=SecretQuery_888",
        )
        .expect_err("userinfo with @ rejected");
        let msg2 = err2.to_string();
        assert!(!msg2.contains("p@ssWord_777"), "password leaked: {msg2}");
        assert!(
            !msg2.contains("SecretQuery_888"),
            "query secret leaked: {msg2}"
        );
        assert!(
            msg2.contains("http://***@127.0.0.1:4318/v1/traces?<redacted>"),
            "{msg2}"
        );
    }

    #[test]
    fn deterministic_bps_sampling_and_error_tail_sampling() {
        let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
        assert!(!should_sample(tid, 0, SpanStatus::Ok));
        assert!(should_sample(tid, 0, SpanStatus::Error));
        assert!(should_sample(tid, 10_000, SpanStatus::Ok));
        // Deterministic across repeated calls
        let decision = should_sample(tid, 5_000, SpanStatus::Ok);
        assert_eq!(decision, should_sample(tid, 5_000, SpanStatus::Ok));
    }

    #[test]
    fn noop_tracer_creates_zero_workers_and_zero_overhead() {
        let tracer = OtelTracer::new(OtelConfig::default()).expect("noop");
        assert!(!tracer.is_enabled());
        let stats = tracer.stats();
        assert_eq!(stats.active_workers, 0);
        assert!(!stats.enabled);
    }
}
