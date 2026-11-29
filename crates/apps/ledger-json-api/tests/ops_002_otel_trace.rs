//! Integration & adversarial test suite for `S-OPS-002` Tier 0:
//! Pure-Rust Zero-New-Dep OTLP/HTTP Tracing Pipeline & 4-Layer W3C `traceparent` Propagation.
//!
//! Covers:
//! - `OPS2-01`: End-to-end W3C `traceparent` propagation across gRPC/HTTP/ExecutionService/Participant/PQS
//! - `OPS2-02`: In-memory mock OTLP/HTTP JSON receiver (`POST /v1/traces`) + 3-second graceful drain
//! - `OPS2-04`: Default `otel_endpoint: None` creates 0 background workers/sockets & `/metrics` unchanged
//! - `NC-OPS2-01`: Malformed W3C `traceparent` rejected cleanly -> `EMPTY` preserved & no trace poisoning
//! - `NC-OPS2-02`: Unreachable & blackhole/stalled collector + queue flood never block/fail Ledger API
//! - `NC-OPS2-03`: Zero-Payload privacy (`SECRET_SALARY_999` 0 bytes in OTLP JSON & `/metrics`) + allowlist
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use canton_participant::pqs_index::{extract_trace_id, parse_update, parse_update_traceparent};
use ledger_json_api::observability::VIA_GRPC_HEADER;
use ledger_json_api::otel::{
    is_allowed_attribute_key, now_unix_nanos, OtelConfig, OtelSpan, OtelTracer, SpanKind,
};
use ledger_json_api::trace_context::{
    format_otel_parent, generate_span_id, EMPTY, OTEL_PARENT_HEADER,
};
use ledger_json_api::{dispatch_request, ExecutionService, HttpRequest};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const VALID_TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const VALID_PARENT_ID: &str = "00f067aa0ba902b7";
const VALID_TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

#[derive(Debug, Clone)]
struct CapturedOtlpRequest {
    request_line: String,
    content_type: String,
    body: String,
}

async fn start_mock_otlp_receiver() -> (
    u16,
    Arc<Mutex<Vec<CapturedOtlpRequest>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock OTLP receiver");
    let port = listener.local_addr().expect("local addr").port();
    let captured = Arc::new(Mutex::new(Vec::<CapturedOtlpRequest>::new()));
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
                let mut header_end: Option<usize> = None;
                let mut content_len: Option<usize> = None;
                let mut req_line = String::new();
                let mut content_type = String::new();

                while let Ok(n) = stream.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let head = String::from_utf8_lossy(&buf[..pos]);
                            let mut lines = head.lines();
                            if let Some(first) = lines.next() {
                                req_line = first.to_string();
                            }
                            for line in lines {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse::<usize>().ok();
                                    } else if k.trim().eq_ignore_ascii_case("content-type") {
                                        content_type = v.trim().to_string();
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
                                .push(CapturedOtlpRequest {
                                    request_line: req_line,
                                    content_type,
                                    body,
                                });
                            break;
                        }
                    }
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await;
            });
        }
    });

    (port, captured, handle)
}

fn setup_service_with_alice() -> (ExecutionService, String) {
    let svc = ExecutionService::new();
    let dar = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../contracts/target/sample-contract.dar"),
    )
    .expect("read sample-contract.dar");
    let dar_resp = dispatch_request(
        &svc,
        &HttpRequest {
            method: "POST".into(),
            path: "/v2/dars".into(),
            query_params: HashMap::new(),
            headers: HashMap::new(),
            body: dar,
        },
    );
    assert_eq!(dar_resp.status, 200);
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
    let party_json: Value = serde_json::from_slice(&party_resp.body).unwrap();
    let alice = party_json["partyDetails"]["party"]
        .as_str()
        .unwrap()
        .to_string();
    (svc, alice)
}

fn submit_create(
    svc: &ExecutionService,
    alice: &str,
    command_id: &str,
    asset_symbol: &str,
    extra_headers: HashMap<String, String>,
) -> (u16, Value) {
    let body = json!({"commands": {
        "commands": [{"CreateCommand": {
            "templateId": "#sample-contract:AssetHolding:AssetHolding",
            "createArguments": {
                "bank": alice,
                "owner": alice,
                "auditor": alice,
                "assetSymbol": asset_symbol,
                "amount": "42.0"
            }
        }}],
        "userId": "u-ops2",
        "commandId": command_id,
        "actAs": [alice]
    }});
    let resp = dispatch_request(
        svc,
        &HttpRequest {
            method: "POST".into(),
            path: "/v2/commands/submit-and-wait-for-transaction".into(),
            query_params: HashMap::new(),
            headers: extra_headers,
            body: body.to_string().into_bytes(),
        },
    );
    (
        resp.status,
        serde_json::from_slice(&resp.body).unwrap_or(Value::Null),
    )
}

fn collect_exported_spans(reqs: &[CapturedOtlpRequest]) -> Vec<Value> {
    let mut spans = Vec::new();
    for req in reqs {
        let parsed: Value = serde_json::from_str(&req.body).expect("valid OTLP JSON");
        for rs in parsed["resourceSpans"].as_array().into_iter().flatten() {
            for ss in rs["scopeSpans"].as_array().into_iter().flatten() {
                for sp in ss["spans"].as_array().into_iter().flatten() {
                    spans.push(sp.clone());
                }
            }
        }
    }
    spans
}

fn span_attr_str<'a>(span: &'a Value, key: &str) -> Option<&'a str> {
    span["attributes"]
        .as_array()?
        .iter()
        .find(|a| a["key"].as_str() == Some(key))
        .and_then(|a| a["value"]["stringValue"].as_str())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops2_01_end_to_end_four_layer_traceparent_propagation() {
    let (port, captured, collector) = start_mock_otlp_receiver().await;
    let (svc, alice) = setup_service_with_alice();

    let mut cfg = OtelConfig::with_endpoint(format!("http://127.0.0.1:{port}"));
    cfg.flush_interval_ms = 50;
    svc.observability.configure_otel(cfg).unwrap();

    // 1) Direct HTTP submission carrying valid W3C traceparent
    let mut http_headers = HashMap::new();
    http_headers.insert("traceparent".into(), VALID_TRACEPARENT.into());
    let (status, tx_resp) = submit_create(&svc, &alice, "ops2-01-http", "USD", http_headers);
    assert_eq!(status, 200, "{tx_resp}");
    assert_eq!(
        tx_resp["transaction"]["traceContext"]["traceparent"],
        VALID_TRACEPARENT
    );

    // 2) gRPC-originated dispatch with VIA_GRPC_HEADER + OTEL_PARENT_HEADER carrying the exact same trace_id
    let grpc_span_id = generate_span_id();
    let now = now_unix_nanos();
    let mut grpc_span = OtelSpan::new(
        VALID_TRACE_ID,
        &grpc_span_id,
        Some(VALID_PARENT_ID.into()),
        "com.daml.ledger.api.v2.CommandService/SubmitAndWaitForTransaction",
        SpanKind::Server,
        now,
        now,
    )
    .unwrap();
    grpc_span.set_str_attr("service.layer", "grpc");
    grpc_span.set_str_attr(
        "rpc.method",
        "com.daml.ledger.api.v2.CommandService/SubmitAndWaitForTransaction",
    );
    svc.observability.otel_tracer().record_span(grpc_span);

    let mut grpc_headers = HashMap::new();
    grpc_headers.insert("traceparent".into(), VALID_TRACEPARENT.into());
    grpc_headers.insert(VIA_GRPC_HEADER.into(), "1".into());
    grpc_headers.insert(
        OTEL_PARENT_HEADER.into(),
        format_otel_parent(VALID_TRACE_ID, &grpc_span_id).unwrap(),
    );
    let (status2, tx_resp2) = submit_create(&svc, &alice, "ops2-01-grpc", "EUR", grpc_headers);
    assert_eq!(status2, 200, "{tx_resp2}");
    assert_eq!(
        tx_resp2["transaction"]["traceContext"]["traceparent"],
        VALID_TRACEPARENT
    );

    // 3) Read back /v2/updates/update-by-id and project through PQS parser + PQS OTel span
    let update_id = tx_resp2["transaction"]["updateId"].as_str().unwrap();
    let by_id_resp = dispatch_request(
        &svc,
        &HttpRequest {
            method: "POST".into(),
            path: "/v2/updates/update-by-id".into(),
            query_params: HashMap::new(),
            headers: HashMap::new(),
            body: json!({
                "updateId": update_id,
                "updateFormat": {
                    "includeTransactions": {
                        "eventFormat": { "filtersByParty": { &alice: {} }, "verbose": false },
                        "transactionShape": "TRANSACTION_SHAPE_ACS_DELTA"
                    }
                }
            })
            .to_string()
            .into_bytes(),
        },
    );
    assert_eq!(by_id_resp.status, 200);
    let by_id_json: Value = serde_json::from_slice(&by_id_resp.body).unwrap();
    assert_eq!(
        by_id_json["update"]["Transaction"]["value"]["traceContext"]["traceparent"],
        VALID_TRACEPARENT
    );

    let pqs_update = parse_update(&by_id_json, std::slice::from_ref(&alice)).unwrap();
    let pqs_tp = parse_update_traceparent(&by_id_json).expect("PQS extracted valid traceparent");
    assert_eq!(pqs_tp, VALID_TRACEPARENT);
    assert_eq!(extract_trace_id(&pqs_tp), Some(VALID_TRACE_ID));
    assert!(svc.observability.otel_tracer().record_pqs_projection_span(
        &pqs_tp,
        &pqs_update.update_id,
        pqs_update.offset,
        Some("AssetHolding:AssetHolding"),
        true,
    ));

    assert!(svc.observability.otel_tracer().shutdown().await);
    collector.abort();

    let reqs = captured.lock().unwrap();
    assert!(!reqs.is_empty(), "expected OTLP POST /v1/traces batches");
    let spans = collect_exported_spans(&reqs);

    let mut layers_seen = BTreeSet::new();
    let mut saw_grpc_child_link = false;
    for sp in &spans {
        if sp["traceId"].as_str() == Some(VALID_TRACE_ID) {
            if let Some(layer) = span_attr_str(sp, "service.layer") {
                layers_seen.insert(layer.to_string());
                if layer == "execution"
                    && sp["parentSpanId"].as_str() == Some(grpc_span_id.as_str())
                {
                    saw_grpc_child_link = true;
                }
            }
        }
    }
    for required in ["grpc", "http", "execution", "participant", "pqs"] {
        assert!(
            layers_seen.contains(required),
            "missing layer '{required}' sharing trace_id {VALID_TRACE_ID}; got {layers_seen:?}"
        );
    }
    assert!(
        saw_grpc_child_link,
        "expected execution span parentSpanId to link directly to upstream gRPC span_id"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops2_02_otlp_http_batching_and_3s_graceful_drain() {
    let (port, captured, collector) = start_mock_otlp_receiver().await;
    let mut cfg = OtelConfig::with_endpoint(format!("http://127.0.0.1:{port}"));
    // Very long periodic flush so spans sit queued until shutdown Notify drains them.
    cfg.flush_interval_ms = 60_000;
    cfg.max_batch_size = 16;
    let tracer = OtelTracer::new(cfg).unwrap();

    let total_spans = 40_u64;
    let now = now_unix_nanos();
    for i in 0..total_spans {
        let mut sp = OtelSpan::new(
            VALID_TRACE_ID,
            generate_span_id(),
            None,
            "POST /v2/commands/submit-and-wait",
            SpanKind::Server,
            now + i,
            now + i + 10,
        )
        .unwrap();
        sp.set_str_attr("service.layer", "execution");
        sp.set_i64_attr("canton.offset", i as i64 + 1);
        tracer.record_span(sp);
    }

    let notify = tracer.shutdown_notify().expect("active shutdown notify");
    let drain_started = Instant::now();
    notify.notify_waiters();
    assert!(
        tracer.wait_drained(Duration::from_secs(3)).await,
        "expected graceful drain within 3 seconds"
    );
    let elapsed = drain_started.elapsed();
    assert!(
        elapsed < Duration::from_secs(3),
        "drain took too long: {elapsed:?}"
    );
    collector.abort();

    let stats = tracer.stats();
    assert_eq!(stats.enqueued_spans, total_spans);
    assert_eq!(stats.exported_spans, total_spans);
    assert_eq!(stats.dropped_spans, 0);
    assert_eq!(stats.export_errors, 0);
    assert_eq!(stats.active_workers, 0);

    let reqs = captured.lock().unwrap();
    assert!(!reqs.is_empty());
    for req in reqs.iter() {
        assert!(
            req.request_line.starts_with("POST /v1/traces HTTP/1.1"),
            "unexpected request line: {}",
            req.request_line
        );
        assert_eq!(req.content_type, "application/json");
    }
    let exported = collect_exported_spans(&reqs);
    assert_eq!(exported.len() as u64, total_spans);
}

#[test]
fn ops2_04_default_disabled_zero_overhead_and_metrics_unchanged() {
    let (svc, alice) = setup_service_with_alice();
    assert!(!svc.observability.is_otel_enabled());
    let stats = svc.observability.otel_stats();
    assert!(!stats.enabled);
    assert_eq!(stats.active_workers, 0);
    assert_eq!(stats.enqueued_spans, 0);

    // Explicitly configuring default (otel_endpoint: None) stays zero-overhead.
    svc.observability
        .configure_otel(OtelConfig::default())
        .unwrap();
    assert!(!svc.observability.is_otel_enabled());
    assert_eq!(svc.observability.otel_stats().active_workers, 0);

    let (status, resp) = submit_create(&svc, &alice, "ops2-04-noop", "USD", HashMap::new());
    assert_eq!(status, 200, "{resp}");
    assert_eq!(svc.observability.otel_stats().enqueued_spans, 0);
    assert_eq!(svc.observability.otel_stats().active_workers, 0);

    let prom = svc.observability.render_prometheus(&svc);
    assert!(prom.contains("canton_rs_node_up{"));
    assert!(prom.contains("canton_rs_api_requests_total{"));
    assert!(prom.contains("daml_health_status{component=\"participant\"}"));
    assert!(prom.contains("daml_http_requests_total{"));
    assert!(prom.contains("daml_http_requests_duration_seconds_count{"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nc_ops2_01_malformed_traceparent_rejected_and_empty_preserved() {
    let (port, captured, collector) = start_mock_otlp_receiver().await;
    let (svc, alice) = setup_service_with_alice();
    let mut cfg = OtelConfig::with_endpoint(format!("http://127.0.0.1:{port}"));
    cfg.flush_interval_ms = 50;
    svc.observability.configure_otel(cfg).unwrap();

    let malformed_cases = [
        (
            "zero-trace",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
        ),
        (
            "zero-parent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
        ),
        (
            "ver-ff",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        ),
        (
            "ver-FF",
            "FF-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        ),
        (
            "upper-trace",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
        ),
        (
            "short",
            "00-4bf92f3577b34da6a3ce929d0e0e473-00f067aa0ba902b7-01",
        ),
        (
            "extra-seg",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
        ),
        (
            "non-hex",
            "00-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-00f067aa0ba902b7-01",
        ),
    ];

    for (label, bad_tp) in malformed_cases {
        let mut headers = HashMap::new();
        headers.insert("traceparent".into(), bad_tp.into());
        let (status, resp) =
            submit_create(&svc, &alice, &format!("nc-ops2-01-{label}"), "USD", headers);
        assert_eq!(status, 200, "case {label}: {resp}");
        assert_eq!(
            resp["transaction"]["traceContext"]["traceparent"], EMPTY,
            "case {label} must preserve Ledger API EMPTY"
        );
        let update_wrapper =
            json!({ "update": { "Transaction": { "value": resp["transaction"] } } });
        assert_eq!(parse_update_traceparent(&update_wrapper), None);
    }

    assert!(svc.observability.otel_tracer().shutdown().await);
    collector.abort();

    let reqs = captured.lock().unwrap();
    let spans = collect_exported_spans(&reqs);
    assert!(!spans.is_empty());
    for sp in &spans {
        let tid = sp["traceId"].as_str().unwrap();
        assert_ne!(tid, "00000000000000000000000000000000");
        assert_ne!(tid, "4BF92F3577B34DA6A3CE929D0E0E4736");
        assert!(
            tid.len() == 32 && tid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "invalid exported traceId: {tid}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nc_ops2_02_unreachable_and_stalled_collector_and_queue_overflow_never_block() {
    // Part A: Connection-refused collector never fails or blocks Ledger API
    let closed_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let (svc, alice) = setup_service_with_alice();
    let mut cfg = OtelConfig::with_endpoint(format!("http://127.0.0.1:{closed_port}"));
    cfg.flush_interval_ms = 20;
    cfg.io_timeout_ms = 200;
    svc.observability.configure_otel(cfg).unwrap();

    let t0 = Instant::now();
    let (status, resp) = submit_create(&svc, &alice, "nc-ops2-02-refused", "USD", HashMap::new());
    assert_eq!(status, 200, "{resp}");
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "Ledger API submit must not block on unreachable OTLP collector"
    );
    assert!(svc.observability.otel_tracer().shutdown().await);
    let stats_a = svc.observability.otel_stats();
    assert!(
        stats_a.export_errors > 0,
        "expected export_errors > 0 on refused collector, got {stats_a:?}"
    );

    // Part B: TCP-accepting blackhole/stalled collector + bounded queue flood + 3s drain cap
    let blackhole = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bh_port = blackhole.local_addr().unwrap().port();
    let bh_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = blackhole.accept().await {
            // Keep accepted sockets open without ever writing a response.
            held.push(socket);
        }
    });

    let mut cfg_bh = OtelConfig::with_endpoint(format!("http://127.0.0.1:{bh_port}"));
    cfg_bh.max_queue_size = 4;
    cfg_bh.max_batch_size = 2;
    cfg_bh.flush_interval_ms = 10;
    cfg_bh.io_timeout_ms = 250;
    svc.observability.configure_otel(cfg_bh).unwrap();

    // Flood 64 spans synchronously: try_send must never block and must count drops.
    let flood_start = Instant::now();
    let now = now_unix_nanos();
    for i in 0..64_u64 {
        let mut sp = OtelSpan::new(
            VALID_TRACE_ID,
            generate_span_id(),
            None,
            "POST /v2/commands/submit-and-wait",
            SpanKind::Server,
            now + i,
            now + i + 1,
        )
        .unwrap();
        sp.set_str_attr("service.layer", "execution");
        svc.observability.otel_tracer().record_span(sp);
    }
    assert!(
        flood_start.elapsed() < Duration::from_millis(250),
        "queue flood blocked caller thread"
    );

    // Ledger API submission still succeeds promptly while collector is stalled.
    let (status_bh, resp_bh) =
        submit_create(&svc, &alice, "nc-ops2-02-blackhole", "USD", HashMap::new());
    assert_eq!(status_bh, 200, "{resp_bh}");

    let drain_start = Instant::now();
    assert!(
        svc.observability.otel_tracer().shutdown().await,
        "shutdown must finish within bounded 3s drain even on stalled collector"
    );
    assert!(
        drain_start.elapsed() <= Duration::from_millis(3_500),
        "shutdown exceeded bounded 3s grace: {:?}",
        drain_start.elapsed()
    );
    bh_task.abort();

    let stats_bh = svc.observability.otel_stats();
    assert!(
        stats_bh.dropped_spans > 0,
        "expected dropped_spans > 0 on queue flood, got {stats_bh:?}"
    );
    assert!(
        stats_bh.export_errors > 0,
        "expected export_errors > 0 on blackhole collector, got {stats_bh:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nc_ops2_02_blackhole_with_3000ms_io_timeout_drains_within_3s_without_double_timeout() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let blackhole = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bh_port = blackhole.local_addr().unwrap().port();
    let accepted_conns = Arc::new(AtomicUsize::new(0));
    let accepted_bg = Arc::clone(&accepted_conns);
    let bh_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = blackhole.accept().await {
            accepted_bg.fetch_add(1, Ordering::SeqCst);
            held.push(socket);
        }
    });

    // Worst-case io_timeout_ms = 3_000 (upper clamp) while a batch is already in-flight
    // against a TCP-accepting blackhole collector when shutdown() fires.
    let mut cfg = OtelConfig::with_endpoint(format!("http://127.0.0.1:{bh_port}"));
    cfg.io_timeout_ms = 3_000;
    cfg.flush_interval_ms = 20;
    cfg.max_batch_size = 2;
    cfg.max_queue_size = 32;
    let tracer = OtelTracer::new(cfg).unwrap();

    let now = now_unix_nanos();
    for i in 0..8_u64 {
        let mut sp = OtelSpan::new(
            VALID_TRACE_ID,
            generate_span_id(),
            None,
            "POST /v2/commands/submit-and-wait",
            SpanKind::Server,
            now + i,
            now + i + 1,
        )
        .unwrap();
        sp.set_str_attr("service.layer", "execution");
        tracer.record_span(sp);
    }

    // Wait briefly until the first batch is actively connected and stuck in-flight on the blackhole.
    for _ in 0..50 {
        if accepted_conns.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        accepted_conns.load(Ordering::SeqCst),
        1,
        "expected an active in-flight blackhole connection before shutdown"
    );

    let drain_start = Instant::now();
    let drained = tracer.shutdown().await;
    let elapsed = drain_start.elapsed();
    bh_task.abort();

    assert!(
        drained,
        "shutdown() must return true within bounded 3s grace even with io_timeout_ms=3000 (elapsed={elapsed:?})"
    );
    assert!(
        elapsed < Duration::from_millis(3_250),
        "shutdown exceeded 3.25s cap on blackhole with io_timeout_ms=3000: {elapsed:?}"
    );
    assert_eq!(
        accepted_conns.load(Ordering::SeqCst),
        1,
        "shutdown must not open a futile second connection to a stalled blackhole collector"
    );
    let stats = tracer.stats();
    assert_eq!(stats.active_workers, 0);
    assert!(
        stats.export_errors > 0,
        "expected export_errors > 0: {stats:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nc_ops2_03_zero_payload_privacy_allowlist_and_error_tail_sampling() {
    const SECRET: &str = "SECRET_SALARY_999";

    let (port, captured, collector) = start_mock_otlp_receiver().await;
    let (svc, alice) = setup_service_with_alice();

    let mut cfg = OtelConfig::with_endpoint(format!("http://127.0.0.1:{port}"));
    cfg.flush_interval_ms = 50;
    svc.observability.configure_otel(cfg).unwrap();

    // 1) Create contract with SECRET in createArguments
    let mut headers = HashMap::new();
    headers.insert("traceparent".into(), VALID_TRACEPARENT.into());
    let (create_status, create_resp) =
        submit_create(&svc, &alice, "nc-ops2-03-create", SECRET, headers.clone());
    assert_eq!(create_status, 200, "{create_resp}");
    let cid = create_resp["transaction"]["events"][0]["CreatedEvent"]["contractId"]
        .as_str()
        .expect("contractId")
        .to_string();

    // 2) Exercise choice with SECRET in choiceArgument (even if rejected or accepted, secret must never leak)
    let ex_body = json!({"commands": {
        "commands": [{"ExerciseCommand": {
            "templateId": "#sample-contract:AssetHolding:AssetHolding",
            "contractId": &cid,
            "choice": "Transfer",
            "choiceArgument": { "newOwner": SECRET }
        }}],
        "userId": "u-ops2",
        "commandId": "nc-ops2-03-exercise",
        "actAs": [&alice]
    }});
    let _ex_resp = dispatch_request(
        &svc,
        &HttpRequest {
            method: "POST".into(),
            path: "/v2/commands/submit-and-wait-for-transaction".into(),
            query_params: HashMap::new(),
            headers,
            body: ex_body.to_string().into_bytes(),
        },
    );

    assert!(svc.observability.otel_tracer().shutdown().await);

    // Verify 0 bytes of SECRET in captured OTLP JSON and strict allowlist on every attribute key.
    {
        let reqs = captured.lock().unwrap();
        assert!(!reqs.is_empty());
        for req in reqs.iter() {
            assert!(
                !req.body.contains(SECRET),
                "NC-OPS2-03 violation: secret leaked in raw OTLP JSON: {}",
                req.body
            );
        }
        let spans = collect_exported_spans(&reqs);
        assert!(!spans.is_empty());
        for sp in &spans {
            for attr in sp["attributes"].as_array().into_iter().flatten() {
                let key = attr["key"].as_str().expect("attr key");
                assert!(
                    is_allowed_attribute_key(key),
                    "non-allowlisted attribute key exported: {key}"
                );
            }
        }
    }

    // Verify /metrics contains 0 occurrences of SECRET, contractId, or partyId in labels.
    let prom = svc.observability.render_prometheus(&svc);
    assert!(!prom.contains(SECRET), "secret leaked into /metrics");
    assert!(!prom.contains(&cid), "contractId leaked into /metrics");
    assert!(!prom.contains(&alice), "partyId leaked into /metrics");

    // Verify 0 bps sampling drops OK spans while 100% error-span tail sampling still exports errors.
    let mut cfg_zero = OtelConfig::with_endpoint(format!("http://127.0.0.1:{port}"));
    cfg_zero.sample_ratio_bps = 0;
    cfg_zero.flush_interval_ms = 50;
    svc.observability.configure_otel(cfg_zero).unwrap();

    // OK request (GET /v2/version) -> sampled out
    let ok_resp = dispatch_request(
        &svc,
        &HttpRequest {
            method: "GET".into(),
            path: "/v2/version".into(),
            query_params: HashMap::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(ok_resp.status, 200);
    // Error request (404) -> 100% tail-sampled
    let err_resp = dispatch_request(
        &svc,
        &HttpRequest {
            method: "GET".into(),
            path: "/v2/does-not-exist".into(),
            query_params: HashMap::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(err_resp.status, 404);

    assert!(svc.observability.otel_tracer().shutdown().await);
    collector.abort();

    let stats_zero = svc.observability.otel_stats();
    assert!(
        stats_zero.sampled_out_spans > 0,
        "expected OK spans sampled out at 0 bps: {stats_zero:?}"
    );
    assert!(
        stats_zero.exported_spans > 0,
        "expected 100% error-span tail sampling to export 404 error spans: {stats_zero:?}"
    );
}
