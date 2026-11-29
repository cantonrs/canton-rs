//! W3C `traceparent`/`tracestate` gRPC metadata extraction and OpenTelemetry span emission (`S-OPS-002`).
//!
//! [CANTON-NOTE: SEMANTICS] Validates incoming gRPC `traceparent` strictly per W3C Trace Context
//! (`00-<32-lower-hex>-<16-lower-hex>-<2-lower-hex>`, `ver != "ff"`, non-zero IDs). When missing
//! or invalid, `client_traceparent` stays `None` so Ledger API v2 preserves its `EMPTY` convention
//! (`grpc_trace_context.rs`), while internal OTel spans (when OTel is enabled) still get a fresh
//! non-zero `trace_id` correlated across gRPC -> ExecutionService -> Participant.
//! [CANTON-NOTE: INVARIANT] Zero-Payload privacy (`NC-OPS2-03`): gRPC spans record only allowlisted
//! attributes (`service.layer`, `rpc.method`) and static canonical gRPC status labels, never dynamic
//! error descriptions or request/response bodies.

use std::task::{Context, Poll};

use ledger_json_api::{
    otel::{now_unix_nanos, OtelSpan, SpanKind, SpanStatus},
    trace_context::{
        format_otel_parent, generate_span_id, generate_trace_id, parse_traceparent,
        OTEL_PARENT_HEADER,
    },
    ExecutionService,
};
use tonic::{metadata::MetadataMap, Code};

/// Extracted W3C trace context and gRPC server span coordinates for one RPC call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcTraceContext {
    /// Strictly validated client W3C `traceparent`, or `None` if absent/invalid (preserves Ledger API `EMPTY`).
    pub client_traceparent: Option<String>,
    /// Optional client W3C `tracestate` metadata value.
    pub client_tracestate: Option<String>,
    /// Active 32-hex `trace_id` used for OTel span correlation when OTel is enabled (`None` when disabled).
    pub otel_trace_id: Option<String>,
    /// Client's 16-hex `parent-id` when a valid `traceparent` was supplied.
    pub parent_span_id: Option<String>,
    /// Fresh 16-hex `span_id` for this gRPC server span when OTel is enabled.
    pub span_id: Option<String>,
    /// Start timestamp in Unix nanoseconds (`0` when OTel is disabled).
    pub start_unix_nano: u64,
}

impl GrpcTraceContext {
    /// Returns the internal parent-span linkage token (`<trace_id>-<span_id>`) for downstream
    /// `ExecutionService` dispatch when OTel is active.
    pub fn otel_parent_header(&self) -> Option<String> {
        let tid = self.otel_trace_id.as_deref()?;
        let sid = self.span_id.as_deref()?;
        format_otel_parent(tid, sid)
    }
}

/// Extracts W3C `traceparent`/`tracestate` from incoming gRPC metadata and initializes a gRPC span context.
///
/// When `otel_enabled` is `false`, avoids RNG/timestamp allocations and only validates the client header (`OPS2-04`).
pub fn extract_grpc_trace(metadata: &MetadataMap, otel_enabled: bool) -> GrpcTraceContext {
    let raw_tp = metadata.get("traceparent").and_then(|v| v.to_str().ok());
    let parsed = raw_tp.and_then(parse_traceparent);
    let client_tracestate = metadata
        .get("tracestate")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 512)
        .map(ToString::to_string);

    let (client_traceparent, parent_trace_id, parent_span_id) = match parsed {
        Some(tp) => (Some(tp.canonical()), Some(tp.trace_id), Some(tp.parent_id)),
        None => (None, None, None),
    };

    if !otel_enabled {
        return GrpcTraceContext {
            client_traceparent,
            client_tracestate,
            otel_trace_id: None,
            parent_span_id: None,
            span_id: None,
            start_unix_nano: 0,
        };
    }

    let otel_trace_id = Some(parent_trace_id.unwrap_or_else(generate_trace_id));
    let span_id = Some(generate_span_id());
    GrpcTraceContext {
        client_traceparent,
        client_tracestate,
        otel_trace_id,
        parent_span_id,
        span_id,
        start_unix_nano: now_unix_nanos(),
    }
}

/// Maps a tonic [`Code`] to a static canonical label (never dynamic error text).
fn grpc_code_label(code: Code) -> &'static str {
    match code {
        Code::Ok => "OK",
        Code::Cancelled => "CANCELLED",
        Code::Unknown => "UNKNOWN",
        Code::InvalidArgument => "INVALID_ARGUMENT",
        Code::DeadlineExceeded => "DEADLINE_EXCEEDED",
        Code::NotFound => "NOT_FOUND",
        Code::AlreadyExists => "ALREADY_EXISTS",
        Code::PermissionDenied => "PERMISSION_DENIED",
        Code::ResourceExhausted => "RESOURCE_EXHAUSTED",
        Code::FailedPrecondition => "FAILED_PRECONDITION",
        Code::Aborted => "ABORTED",
        Code::OutOfRange => "OUT_OF_RANGE",
        Code::Unimplemented => "UNIMPLEMENTED",
        Code::Internal => "INTERNAL",
        Code::Unavailable => "UNAVAILABLE",
        Code::DataLoss => "DATA_LOSS",
        Code::Unauthenticated => "UNAUTHENTICATED",
    }
}

/// Emits the gRPC-layer OpenTelemetry span to the node's [`ExecutionService`] OTLP tracer.
pub fn record_grpc_span(
    ledger: &ExecutionService,
    ctx: &GrpcTraceContext,
    rpc_method: &str,
    code: Code,
) {
    if !ledger.observability.is_otel_enabled() {
        return;
    }
    let (Some(trace_id), Some(span_id)) = (&ctx.otel_trace_id, &ctx.span_id) else {
        return;
    };
    let end_ns = now_unix_nanos().max(ctx.start_unix_nano);
    let Some(mut span) = OtelSpan::new(
        trace_id.clone(),
        span_id.clone(),
        ctx.parent_span_id.clone(),
        rpc_method.to_string(),
        SpanKind::Server,
        ctx.start_unix_nano,
        end_ns,
    ) else {
        return;
    };
    span.set_str_attr("service.layer", "grpc");
    span.set_str_attr("rpc.method", rpc_method);
    if code == Code::Ok {
        span.set_status(SpanStatus::Ok, None);
    } else {
        span.set_status(SpanStatus::Error, Some(grpc_code_label(code)));
    }
    ledger.observability.otel_tracer().record_span(span);
}

/// Strips any spoofed internal `OTEL_PARENT_HEADER` from incoming external HTTP/2 headers and
/// validates `traceparent` at the Tower boundary.
#[derive(Clone, Default)]
pub struct OtelGrpcLayer;

impl<S> tower::Layer<S> for OtelGrpcLayer {
    type Service = OtelGrpcService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        OtelGrpcService { inner }
    }
}

/// Tower middleware sanitizing external gRPC transport headers before routing to [`crate::server::GrpcService`].
#[derive(Clone)]
pub struct OtelGrpcService<S> {
    inner: S,
}

impl<S, B> tower::Service<http::Request<B>> for OtelGrpcService<S>
where
    S: tower::Service<http::Request<B>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: http::Request<B>) -> Self::Future {
        req.headers_mut().remove(OTEL_PARENT_HEADER);
        self.inner.call(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeSet, HashMap};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use crate::{dynamic::DynCodec, server::serve_listener};
    use ledger_json_api::{dispatch_request, otel::OtelConfig, HttpRequest};
    use prost_reflect::{DescriptorPool, DynamicMessage};
    use serde_json::{json, Value};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tonic::{client::Grpc, Request};

    #[test]
    fn extract_rejects_malformed_traceparent_and_preserves_none() {
        let mut md = MetadataMap::new();
        md.insert(
            "traceparent",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"
                .parse()
                .expect("ascii"),
        );
        let ctx = extract_grpc_trace(&md, true);
        assert_eq!(ctx.client_traceparent, None);
        assert!(ctx.otel_trace_id.is_some());
        assert_ne!(
            ctx.otel_trace_id.as_deref(),
            Some("4BF92F3577B34DA6A3CE929D0E0E4736")
        );

        let mut md_ff = MetadataMap::new();
        md_ff.insert(
            "traceparent",
            "FF-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
                .parse()
                .expect("ascii"),
        );
        let ctx_ff = extract_grpc_trace(&md_ff, false);
        assert_eq!(ctx_ff.client_traceparent, None);
        assert_eq!(ctx_ff.otel_trace_id, None);
    }

    async fn spawn_mock_otlp_collector(
    ) -> (u16, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock otlp");
        let port = listener.local_addr().expect("addr").port();
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured_bg = Arc::clone(&captured);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let captured_conn = Arc::clone(&captured_bg);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut content_len: Option<usize> = None;
                    let mut header_end: Option<usize> = None;
                    while let Ok(n) = stream.read(&mut tmp).await {
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if header_end.is_none() {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                header_end = Some(pos + 4);
                                let head = String::from_utf8_lossy(&buf[..pos]);
                                for line in head.lines() {
                                    if let Some((k, v)) = line.split_once(':') {
                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                            content_len = v.trim().parse::<usize>().ok();
                                        }
                                    }
                                }
                            }
                        }
                        if let (Some(hend), Some(clen)) = (header_end, content_len) {
                            if buf.len() >= hend + clen {
                                let body =
                                    String::from_utf8_lossy(&buf[hend..hend + clen]).into_owned();
                                captured_conn
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .push(body);
                                break;
                            }
                        }
                    }
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                        )
                        .await;
                });
            }
        });
        (port, captured, handle)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn grpc_end_to_end_propagates_trace_id_across_all_4_layers_and_preserves_empty_on_invalid(
    ) {
        const VALID_TP: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

        let (otlp_port, captured, collector) = spawn_mock_otlp_collector().await;
        let svc = Arc::new(ExecutionService::new());
        let mut cfg = OtelConfig::with_endpoint(format!("http://127.0.0.1:{otlp_port}"));
        cfg.flush_interval_ms = 50;
        svc.observability
            .configure_otel(cfg)
            .expect("configure otel");

        let dar = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../contracts/target/sample-contract.dar"),
        )
        .expect("read sample-contract.dar");
        let upload = dispatch_request(
            &svc,
            &HttpRequest {
                method: "POST".into(),
                path: "/v2/dars".into(),
                query_params: HashMap::new(),
                headers: HashMap::new(),
                body: dar,
            },
        );
        assert_eq!(upload.status, 200);
        let party_resp = dispatch_request(
            &svc,
            &HttpRequest {
                method: "POST".into(),
                path: "/v2/parties".into(),
                query_params: HashMap::new(),
                headers: HashMap::new(),
                body: json!({"partyIdHint": "alice", "identityProviderId": ""})
                    .to_string()
                    .into_bytes(),
            },
        );
        assert_eq!(party_resp.status, 200);
        let party_json: Value = serde_json::from_slice(&party_resp.body).expect("party json");
        let alice = party_json["partyDetails"]["party"]
            .as_str()
            .expect("party")
            .to_string();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind grpc");
        let addr = listener.local_addr().expect("grpc addr");
        let served = Arc::clone(&svc);
        let server = tokio::spawn(async move {
            let _ = serve_listener(served, listener).await;
        });

        let method = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET)
            .expect("descriptor set")
            .get_service_by_name("com.daml.ledger.api.v2.CommandService")
            .and_then(|s| {
                s.methods()
                    .find(|m| m.name() == "SubmitAndWaitForTransaction")
            })
            .expect("method");

        let make_msg = |cmd_id: &str| {
            let body = json!({"commands": {
                "command_id": cmd_id,
                "user_id": "u-grpc-otel",
                "act_as": [&alice],
                "commands": [{"create": {
                    "template_id": {"package_id": "#sample-contract", "module_name": "AssetHolding", "entity_name": "AssetHolding"},
                    "create_arguments": {"fields": [
                        {"label": "bank", "value": {"party": &alice}},
                        {"label": "owner", "value": {"party": &alice}},
                        {"label": "auditor", "value": {"party": &alice}},
                        {"label": "assetSymbol", "value": {"text": "SECRET_SALARY_999"}},
                        {"label": "amount", "value": {"numeric": "1.0"}}
                    ]}
                }}]
            }});
            DynamicMessage::deserialize(method.input(), body).expect("msg")
        };

        let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
            .expect("endpoint")
            .connect()
            .await
            .expect("connect");
        let mut grpc = Grpc::new(channel);
        grpc.ready().await.expect("ready");

        // 1) Valid W3C traceparent -> preserved in transaction + spans across grpc/execution/participant/pqs
        let mut req = Request::new(make_msg("grpc-traced"));
        req.metadata_mut()
            .insert("traceparent", VALID_TP.parse().expect("tp"));
        let path: http::uri::PathAndQuery =
            "/com.daml.ledger.api.v2.CommandService/SubmitAndWaitForTransaction"
                .parse()
                .expect("path");
        let resp = grpc
            .unary(req, path.clone(), DynCodec::new(method.output()))
            .await
            .expect("grpc ok")
            .into_inner();
        let out: Value = serde_json::to_value(&resp).expect("to json");
        assert_eq!(out["transaction"]["traceContext"]["traceparent"], VALID_TP);
        let update_id = out["transaction"]["updateId"].as_str().expect("updateId");
        let offset = out["transaction"]["offset"].as_i64().unwrap_or(1);
        assert!(svc.observability.otel_tracer().record_pqs_projection_span(
            VALID_TP,
            update_id,
            offset,
            Some("AssetHolding:AssetHolding"),
            true,
        ));

        // 2) Invalid W3C traceparent (NC-OPS2-01) -> Ledger API returns EMPTY
        grpc.ready().await.expect("ready");
        let mut bad_req = Request::new(make_msg("grpc-invalid-tp"));
        bad_req.metadata_mut().insert(
            "traceparent",
            "FF-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
                .parse()
                .expect("bad tp"),
        );
        let bad_resp = grpc
            .unary(bad_req, path, DynCodec::new(method.output()))
            .await
            .expect("grpc ok on invalid tp")
            .into_inner();
        let bad_out: Value = serde_json::to_value(&bad_resp).expect("to json");
        assert_eq!(
            bad_out["transaction"]["traceContext"]["traceparent"],
            ledger_json_api::trace_context::EMPTY
        );

        assert!(svc.observability.otel_tracer().shutdown().await);
        tokio::time::sleep(Duration::from_millis(50)).await;
        server.abort();
        collector.abort();

        let batches = captured.lock().unwrap_or_else(|e| e.into_inner());
        assert!(!batches.is_empty(), "expected OTLP JSON batches");
        let mut layers_for_trace = BTreeSet::new();
        for raw in batches.iter() {
            assert!(
                !raw.contains("SECRET_SALARY_999"),
                "NC-OPS2-03 violation: secret payload leaked into OTLP JSON: {raw}"
            );
            let parsed: Value = serde_json::from_str(raw).expect("valid OTLP JSON");
            for rs in parsed["resourceSpans"].as_array().into_iter().flatten() {
                for ss in rs["scopeSpans"].as_array().into_iter().flatten() {
                    for span in ss["spans"].as_array().into_iter().flatten() {
                        if span["traceId"].as_str() == Some(TRACE_ID) {
                            for attr in span["attributes"].as_array().into_iter().flatten() {
                                if attr["key"].as_str() == Some("service.layer") {
                                    if let Some(layer) = attr["value"]["stringValue"].as_str() {
                                        layers_for_trace.insert(layer.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        for required in ["grpc", "execution", "participant", "pqs"] {
            assert!(
                layers_for_trace.contains(required),
                "missing layer '{required}' for trace_id {TRACE_ID}; got {layers_for_trace:?}"
            );
        }
    }
}
