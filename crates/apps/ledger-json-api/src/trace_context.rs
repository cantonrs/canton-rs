//! The W3C trace context of a submission, kept with the update and the completion it leads to (their `traceContext`).
//!
//! [CANTON-NOTE: SEMANTICS] Canton's submitting participant processes a command under the trace of the call that submitted it (the
//! `traceparent` the gRPC metadata or the HTTP headers carried) and records that trace with the update and the completion
//! (`Update.traceContext`, `Completion.traceContext`).
//! [CANTON-NOTE: INVARIANT] W3C Trace Context `traceparent` validation is strict: exact lowercase hex `<2>-<32>-<16>-<2>`,
//! `version != "ff"`, non-zero `trace-id`, and non-zero `parent-id`. Invalid or absent client headers NEVER poison
//! `Update.traceContext` and preserve the Ledger API v2 [`EMPTY`] sentinel (`NC-OPS2-01`).

use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value as Json};
use std::sync::atomic::{AtomicU64, Ordering};

/// The header the HTTP server adds to a request whose `traceparent` it made up for its request log (the client sent none).
pub const GENERATED_HEADER: &str = "x-canton-rs-generated-traceparent";

/// Internal in-process header carrying the upstream gRPC span `(trace_id, span_id)` into `ExecutionService` dispatch.
///
/// [CANTON-NOTE: DEFENSIVE] Stripped on external wire ingress in `http::parse_within` alongside `VIA_GRPC_HEADER`
/// and `GENERATED_HEADER` so external HTTP clients can never spoof internal parent span linkage.
pub const OTEL_PARENT_HEADER: &str = "x-canton-rs-otel-parent";

/// The trace context of a command that names none.
pub const EMPTY: &str = "00-00000000000000000000000000000000-0000000000000000-00";

/// Parsed and strictly validated W3C Trace Context `traceparent` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct W3cTraceParent {
    pub version: String,
    pub trace_id: String,
    pub parent_id: String,
    pub flags: String,
}

impl W3cTraceParent {
    /// Formats the canonical lowercase W3C `traceparent` header value.
    pub fn canonical(&self) -> String {
        format!(
            "{}-{}-{}-{}",
            self.version, self.trace_id, self.parent_id, self.flags
        )
    }

    /// Returns whether the W3C `sampled` flag bit (`0x01`) is set.
    pub fn is_sampled_flag(&self) -> bool {
        u8::from_str_radix(&self.flags, 16)
            .map(|b| (b & 0x01) != 0)
            .unwrap_or(false)
    }
}

thread_local! {
    static SUBMISSION: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// The submission the current thread runs carries `traceparent` until the guard is dropped.
pub(crate) struct SubmissionTrace;

impl Drop for SubmissionTrace {
    fn drop(&mut self) {
        SUBMISSION.with(|s| *s.borrow_mut() = None);
    }
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_nonzero_hex(s: &str) -> bool {
    s.bytes().any(|b| b != b'0')
}

/// Validates a 32-character lowercase hex W3C `trace-id` (must not be all zeros).
pub fn is_valid_trace_id(raw: &str) -> bool {
    is_lower_hex(raw, 32) && is_nonzero_hex(raw)
}

/// Validates a 16-character lowercase hex W3C `span-id` / `parent-id` (must not be all zeros).
pub fn is_valid_span_id(raw: &str) -> bool {
    is_lower_hex(raw, 16) && is_nonzero_hex(raw)
}

/// Strictly parses a W3C `traceparent` (`<2hex-ver>-<32hex-trace-id>-<16hex-parent-id>-<2hex-flags>`).
///
/// Rejects `version == "ff"`, all-zero `trace-id`, all-zero `parent-id`, uppercase hex `A-F`,
/// wrong segment counts/lengths, non-hex characters, and leading/trailing whitespace.
pub fn parse_traceparent(traceparent: &str) -> Option<W3cTraceParent> {
    if traceparent.len() != 55 {
        return None;
    }
    let mut iter = traceparent.split('-');
    let version = iter.next()?;
    let trace_id = iter.next()?;
    let parent_id = iter.next()?;
    let flags = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    if !is_lower_hex(version, 2)
        || version == "ff"
        || !is_valid_trace_id(trace_id)
        || !is_valid_span_id(parent_id)
        || !is_lower_hex(flags, 2)
    {
        return None;
    }
    Some(W3cTraceParent {
        version: version.to_string(),
        trace_id: trace_id.to_string(),
        parent_id: parent_id.to_string(),
        flags: flags.to_string(),
    })
}

/// Returns `true` if `traceparent` is a strictly valid W3C `traceparent`.
pub fn is_valid_traceparent(traceparent: &str) -> bool {
    parse_traceparent(traceparent).is_some()
}

/// Formats an internal parent-span linkage token (`<32hex-trace-id>-<16hex-span-id>`).
pub fn format_otel_parent(trace_id: &str, span_id: &str) -> Option<String> {
    if !is_valid_trace_id(trace_id) || !is_valid_span_id(span_id) {
        return None;
    }
    Some(format!("{trace_id}-{span_id}"))
}

/// Parses an internal parent-span linkage token (`<32hex-trace-id>-<16hex-span-id>`).
pub fn parse_otel_parent(raw: &str) -> Option<(String, String)> {
    if raw.len() != 49 {
        return None;
    }
    let (trace_id, span_id) = raw.split_once('-')?;
    if !is_valid_trace_id(trace_id) || !is_valid_span_id(span_id) {
        return None;
    }
    Some((trace_id.to_string(), span_id.to_string()))
}

fn fill_nonzero_random(buf: &mut [u8]) {
    static FALLBACK_SEQ: AtomicU64 = AtomicU64::new(1);
    let rng = SystemRandom::new();
    if rng.fill(buf).is_err() || buf.iter().all(|&b| b == 0) {
        // [CANTON-NOTE: DEFENSIVE] Non-panicking fallback if OS CSPRNG ever fails or draws all zeros:
        // derive non-zero bytes from process id, monotonic counter, and current timestamp.
        let seq = FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed);
        let micros = crate::clock::now_micros() as u64;
        let pid = u64::from(std::process::id());
        let seed = [seq.to_be_bytes(), micros.to_be_bytes(), pid.to_be_bytes()];
        for (idx, byte) in buf.iter_mut().enumerate() {
            let chunk = seed[idx / 8 % seed.len()];
            *byte = chunk[idx % 8];
        }
        if buf.iter().all(|&b| b == 0) {
            if let Some(last) = buf.last_mut() {
                *last = 1;
            }
        }
    }
}

/// Generates a non-zero 32-character lowercase hex W3C `trace-id`.
pub fn generate_trace_id() -> String {
    let mut bytes = [0u8; 16];
    fill_nonzero_random(&mut bytes);
    hex::encode(bytes)
}

/// Generates a non-zero 16-character lowercase hex W3C `span-id`.
pub fn generate_span_id() -> String {
    let mut bytes = [0u8; 8];
    fill_nonzero_random(&mut bytes);
    hex::encode(bytes)
}

/// The client's `traceparent` of a request (none when the server made it up or it is not a W3C trace context).
pub fn of_request(headers: &std::collections::HashMap<String, String>) -> Option<String> {
    if headers.contains_key(GENERATED_HEADER) {
        return None;
    }
    let given = headers
        .get("traceparent")
        .or_else(|| headers.get("Traceparent"))?;
    parse_traceparent(given).map(|tp| tp.canonical())
}

pub(crate) fn enter(traceparent: Option<String>) -> SubmissionTrace {
    SUBMISSION.with(|s| *s.borrow_mut() = traceparent);
    SubmissionTrace
}

/// The `traceparent` of the submission the current thread runs.
pub(crate) fn current() -> Option<String> {
    SUBMISSION.with(|s| s.borrow().clone())
}

/// The `traceContext` of an update or a completion: the official participant's when it recorded one, else the submission's, else empty.
pub(crate) fn json(official: Option<Option<&str>>, own: Option<&str>) -> Json {
    match official {
        Some(recorded) => json!({ "traceparent": recorded, "tracestate": null }),
        None => json!({ "traceparent": own.unwrap_or(EMPTY), "tracestate": null }),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        format_otel_parent, generate_span_id, generate_trace_id, is_valid_span_id,
        is_valid_trace_id, is_valid_traceparent, of_request, parse_otel_parent, parse_traceparent,
        GENERATED_HEADER,
    };
    use std::collections::HashMap;

    #[test]
    fn only_a_strict_lowercase_w3c_traceparent_is_kept() {
        let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let parsed = parse_traceparent(valid).expect("valid traceparent");
        assert_eq!(parsed.version, "00");
        assert_eq!(parsed.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(parsed.parent_id, "00f067aa0ba902b7");
        assert_eq!(parsed.flags, "01");
        assert!(parsed.is_sampled_flag());
        assert_eq!(parsed.canonical(), valid);

        // Zero trace-id / zero parent-id
        assert!(!is_valid_traceparent(
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01"
        ));
        assert!(!is_valid_traceparent(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"
        ));
        // Version ff / FF
        assert!(!is_valid_traceparent(
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        ));
        assert!(!is_valid_traceparent(
            "FF-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        ));
        // Uppercase hex rejected (NC-OPS2-01)
        assert!(!is_valid_traceparent(
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"
        ));
        assert!(!is_valid_traceparent(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00F067AA0BA902B7-01"
        ));
        assert!(!is_valid_traceparent(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0A"
        ));
        // Wrong length / trailing garbage / whitespace / extra segments
        assert!(!is_valid_traceparent(
            "00-4bf92f3577b34da6a3ce929d0e0e473-00f067aa0ba902b7-01"
        ));
        assert!(!is_valid_traceparent(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra"
        ));
        assert!(!is_valid_traceparent(
            " 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        ));
        assert!(!is_valid_traceparent(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01 "
        ));
        assert!(!is_valid_traceparent("not a trace"));
    }

    #[test]
    fn generated_header_is_excluded_from_client_trace_context() {
        let mut headers = HashMap::new();
        headers.insert(
            "traceparent".to_string(),
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
        );
        headers.insert(GENERATED_HEADER.to_string(), "1".to_string());
        assert_eq!(of_request(&headers), None);
    }

    #[test]
    fn generated_ids_and_otel_parent_tokens_are_valid() {
        let tid = generate_trace_id();
        let sid = generate_span_id();
        assert!(is_valid_trace_id(&tid));
        assert!(is_valid_span_id(&sid));
        let tok = format_otel_parent(&tid, &sid).expect("token");
        assert_eq!(parse_otel_parent(&tok), Some((tid, sid)));
        assert_eq!(parse_otel_parent("bad"), None);
    }
}
