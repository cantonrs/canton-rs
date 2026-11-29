#![allow(clippy::unwrap_used, reason = "integration test")]
//! End-to-end tests for `S-SIM-005` (`canton-rs script --cost-report`).
//!
//! Covers every acceptance criterion (`RP-01..RP-05`), formal axiom (`R-A1..R-A4`, `A1`, `A4`,
//! `A5`, `A6`), both negative controls, and adversarial checks:
//! - `RP-01` & `R-A1` + Negative Control #1: strict `prepare`-before-`submit` ordering against a
//!   real `ledger_json_api::ExecutionService` with traffic control `tau` enabled; exact row match
//!   against standalone `prepare` at `sigma_k`, and proof that post-submit `prepare` on a
//!   consuming choice (`Note:Append`) fails at `sigma_{k+1}`.
//! - `RP-02` & `R-A2`: 100% byte-identical `--output-file`, stdout, and final ledger `obs`
//!   (ledger-end + active contracts) with and without `--cost-report`; stderr emission when
//!   `--cost-report-file` is omitted.
//! - `RP-03` & `R-A3` + Negative Control #2: pure `u64` integer aggregates in `BTreeMap` order
//!   satisfying `sum == avg * count + remainder` (with non-zero remainders), zero `f32`/`f64`,
//!   and proof that floating-point average breaks the integer identity.
//! - `RP-04`: `submitMustFail` / `trySubmit` rows record `prepareError` with null cost fields,
//!   never pollute numeric aggregates, and preserve identical script output.
//! - `RP-05`: `--ide-ledger` + `--cost-report*`, `--cost-report-file` colliding with
//!   `--output-file` (including `./out.json` vs `out.json` and `sub/../out.json`), and symlink /
//!   directory targets exit `2` (`EXIT_PREFLIGHT`) with zero script execution and zero HTTP calls.
//! - Adversarial hygiene: bearer token forwarding + strict token scrubbing on `prepare` errors,
//!   `costEstimation: null`, malformed `preparedTransaction` base64 + `preparedTransactionBytes`
//!   fallback, and `R-A4` byte-identical canonical JSON across repeated runs.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ledger_json_api::cost_estimation::TrafficCostInputs;
use ledger_json_api::service::{ApiError, ProtocolCommitter, TransactionCommit};
use ledger_json_api::{dispatch_request, ExecutionService, HttpRequest};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const PROTECTED_HUB_PORTS: [u16; 5] = [3080, 3901, 6432, 6501, 6502];

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_canton-rs"))
}

fn script_host_dar() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/oracle/script-host/script-host.dar")
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

struct TempWorkspace {
    dir: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("crs-ssim005-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Deterministic `ProtocolCommitter` with traffic control `tau` enabled (`S-SIM-001` / `S-SIM-005`).
///
/// Envelope sizes are derived deterministically from each transaction commit's created/archived
/// event counts and payload structure (never wall-clock or random salts), so repeated runs on the
/// same initial ledger state produce byte-identical cost reports (`R-A4`).
struct DeterministicTrafficCommitter {
    traffic: TrafficCostInputs,
}

impl DeterministicTrafficCommitter {
    fn new() -> Self {
        Self {
            traffic: TrafficCostInputs {
                read_vs_write_scaling: 2_000,
                base_event_cost: 100,
                free_confirmation_responses: false,
                response: Some((151, 1)),
            },
        }
    }
}

impl ProtocolCommitter for DeterministicTrafficCommitter {
    fn commit(&self, _commit: &TransactionCommit) -> Result<(), ApiError> {
        Ok(())
    }

    fn traffic_cost_inputs(
        &self,
        _act_as: &[String],
        _at_micros: i64,
    ) -> Option<TrafficCostInputs> {
        Some(self.traffic.clone())
    }

    fn priced_confirmation_request(
        &self,
        commits: &[TransactionCommit],
        _command_id: &str,
        _external: Option<
            &canton_proto::com::digitalasset::canton::protocol::v32::ExternalAuthorization,
        >,
    ) -> Option<Result<Vec<(usize, usize)>, ApiError>> {
        // Compute a deterministic non-trivial envelope size per commit so creates, consuming
        // exercises, and batches have distinct realistic traffic costs.
        let mut created_bytes: usize = 0;
        let mut archived_count: usize = 0;
        for commit in commits {
            for c in &commit.created_contracts {
                created_bytes = created_bytes
                    .saturating_add(c.template_id.module_name.len())
                    .saturating_add(c.template_id.entity_name.len())
                    .saturating_add(c.json_payload.to_string().len());
            }
            archived_count = archived_count
                .saturating_add(commit.archived_cids.len())
                .saturating_add(commit.consumed_cids.len());
        }
        let view_size = 250usize
            .saturating_add(created_bytes)
            .saturating_add(archived_count.saturating_mul(113));
        Some(Ok(vec![(128, 1), (view_size, 2), (64, 1)]))
    }
}

#[derive(Clone, Debug)]
struct RecordedHttpExchange {
    method: String,
    path: String,
    req_body: Value,
    status: u16,
    resp_body: Value,
}

/// Real loopback HTTP/1.1 server backed by a live `ledger_json_api::ExecutionService` with
/// traffic control enabled and full HTTP request/response tracing.
struct LiveLedgerServer {
    addr: SocketAddr,
    service: Arc<ExecutionService>,
    exchanges: Arc<Mutex<Vec<RecordedHttpExchange>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LiveLedgerServer {
    fn spawn_with_script_dar() -> Self {
        let svc = Arc::new(ExecutionService::new());
        let committer = Arc::new(DeterministicTrafficCommitter::new());
        svc.set_committer(committer);

        let dar_bytes = fs::read(script_host_dar()).expect("read script-host.dar");
        let upload_resp = dispatch_request(
            &svc,
            &HttpRequest {
                method: "POST".to_string(),
                path: "/v2/dars".to_string(),
                query_params: HashMap::new(),
                headers: HashMap::new(),
                body: dar_bytes,
            },
        );
        assert_eq!(
            upload_resp.status,
            200,
            "DAR upload failed: {}",
            String::from_utf8_lossy(&upload_resp.body)
        );

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(!PROTECTED_HUB_PORTS.contains(&addr.port()));

        let svc_bg = Arc::clone(&svc);
        let exchanges = Arc::new(Mutex::new(Vec::new()));
        let exchanges_bg = Arc::clone(&exchanges);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || loop {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            let Some((method, path, headers, body_bytes)) = read_http_request(&mut stream) else {
                continue;
            };
            let req_json = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);

            let resp = dispatch_request(
                &svc_bg,
                &HttpRequest {
                    method: method.clone(),
                    path: path.clone(),
                    query_params: HashMap::new(),
                    headers,
                    body: body_bytes,
                },
            );
            let resp_json = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
            exchanges_bg
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(RecordedHttpExchange {
                    method,
                    path,
                    req_body: req_json,
                    status: resp.status,
                    resp_body: resp_json,
                });

            write_http_response(&mut stream, resp.status, &resp.body);
        });

        Self {
            addr,
            service: svc,
            exchanges,
            stop,
            handle: Some(handle),
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn exchanges(&self) -> Vec<RecordedHttpExchange> {
        self.exchanges
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn ledger_end_offset(&self) -> u64 {
        let resp = dispatch_request(
            &self.service,
            &HttpRequest {
                method: "GET".to_string(),
                path: "/v2/state/ledger-end".to_string(),
                query_params: HashMap::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(resp.status, 200);
        let json: Value = serde_json::from_slice(&resp.body).unwrap();
        json["offset"].as_u64().unwrap()
    }

    /// Reads all active `Scripts:Note` payloads (sorted) for a party to compare final ledger `obs`.
    fn active_note_texts(&self, party: &str) -> Vec<String> {
        let offset = self.ledger_end_offset();
        let req_body = json!({
            "eventFormat": {
                "filtersByParty": {
                    party: {
                        "cumulative": [{
                            "identifierFilter": {
                                "WildcardFilter": {
                                    "value": { "includeCreatedEventBlob": false }
                                }
                            }
                        }]
                    }
                },
                "verbose": true
            },
            "activeAtOffset": offset
        });
        let resp = dispatch_request(
            &self.service,
            &HttpRequest {
                method: "POST".to_string(),
                path: "/v2/state/active-contracts".to_string(),
                query_params: HashMap::new(),
                headers: HashMap::new(),
                body: serde_json::to_vec(&req_body).unwrap(),
            },
        );
        assert_eq!(resp.status, 200);
        let arr: Vec<Value> = serde_json::from_slice(&resp.body).unwrap();
        let mut texts: Vec<String> = arr
            .iter()
            .filter_map(|entry| {
                entry
                    .pointer("/contractEntry/JsActiveContract/createdEvent/createArgument/text")
                    .and_then(Value::as_str)
                    .map(String::from)
            })
            .collect();
        texts.sort();
        texts
    }
}

impl Drop for LiveLedgerServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

type ParsedHttpReq = (String, String, HashMap<String, String>, Vec<u8>);

fn read_http_request(stream: &mut TcpStream) -> Option<ParsedHttpReq> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;
    while let Ok(n) = stream.read(&mut buf) {
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if header_end.is_none() {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let head = String::from_utf8_lossy(&raw[..pos]);
                for line in head.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
        }
        if let Some(hend) = header_end {
            if raw.len() >= hend + content_len {
                break;
            }
        }
    }
    let hend = header_end?;
    let head = String::from_utf8_lossy(&raw[..hend - 4]);
    let mut lines = head.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let end = (hend + content_len).min(raw.len());
    let body = raw[hend..end].to_vec();
    Some((method, path, headers, body))
}

fn write_http_response(stream: &mut TcpStream, status: u16, body: &[u8]) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}

#[test]
fn rp01_rp02_r_a4_and_negative_control_post_submit_prepare_on_live_engine() {
    let ws = TempWorkspace::new("rp01-rp02");
    let dar = script_host_dar();

    // Run 1: WITH --cost-report --cost-report-format json --cost-report-file cost1.json
    let srv_with = LiveLedgerServer::spawn_with_script_dar();
    let out_with = ws.path().join("out_with.json");
    let cost_file_1 = ws.path().join("cost1.json");
    let run_with = Command::new(bin())
        .args([
            "script",
            "--ledger-host",
            "127.0.0.1",
            "--ledger-port",
            &srv_with.port().to_string(),
            "--dar",
            dar.to_str().unwrap(),
            "--script-name",
            "Scripts:queryOrder",
            "--output-file",
            out_with.to_str().unwrap(),
            "--cost-report",
            "--cost-report-format",
            "json",
            "--cost-report-file",
            cost_file_1.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        run_with.status.success(),
        "run_with failed: stderr={}",
        String::from_utf8_lossy(&run_with.stderr)
    );

    // Run 2: WITHOUT --cost-report on a fresh identical ExecutionService (`RP-02`, `R-A2`)
    let srv_without = LiveLedgerServer::spawn_with_script_dar();
    let out_without = ws.path().join("out_without.json");
    let run_without = Command::new(bin())
        .args([
            "script",
            "--ledger-host",
            "127.0.0.1",
            "--ledger-port",
            &srv_without.port().to_string(),
            "--dar",
            dar.to_str().unwrap(),
            "--script-name",
            "Scripts:queryOrder",
            "--output-file",
            out_without.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        run_without.status.success(),
        "run_without failed: stderr={}",
        String::from_utf8_lossy(&run_without.stderr)
    );

    // RP-02 / R-A2: --output-file AND stdout MUST be 100% byte-identical!
    let bytes_with = fs::read(&out_with).unwrap();
    let bytes_without = fs::read(&out_without).unwrap();
    assert_eq!(
        bytes_with, bytes_without,
        "--output-file must be byte-identical"
    );
    assert_eq!(
        run_with.stdout, run_without.stdout,
        "stdout must be byte-identical"
    );

    // RP-02 / A5: final ledger obs (ledger-end offset and active contracts) MUST be identical!
    assert_eq!(
        srv_with.ledger_end_offset(),
        srv_without.ledger_end_offset(),
        "prepare calls must not advance ledger_end (Axiom A5)"
    );
    let alice_with = srv_with
        .exchanges()
        .iter()
        .find(|e| e.method == "POST" && e.path == "/v2/parties")
        .unwrap()
        .resp_body["partyDetails"]["party"]
        .as_str()
        .unwrap()
        .to_string();
    let alice_without = srv_without
        .exchanges()
        .iter()
        .find(|e| e.method == "POST" && e.path == "/v2/parties")
        .unwrap()
        .resp_body["partyDetails"]["party"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        srv_with.active_note_texts(&alice_with),
        srv_without.active_note_texts(&alice_without),
        "final active contract state obs must be identical"
    );

    // RP-01 / R-A1: strict `prepare` BEFORE `submit-and-wait-for-transaction` for EVERY submission k=1..8
    let exchanges = srv_with.exchanges();
    let tx_calls: Vec<&RecordedHttpExchange> = exchanges
        .iter()
        .filter(|e| {
            e.path == "/v2/interactive-submission/prepare"
                || e.path == "/v2/commands/submit-and-wait-for-transaction"
        })
        .collect();
    // Scripts:queryOrder performs 8 submissions: 6 creates + 1 consuming Append + 1 2-cmd create batch
    assert_eq!(tx_calls.len(), 16, "expected 8 (prepare, submit) pairs");
    let cost_raw_1 = fs::read(&cost_file_1).unwrap();
    let cost_doc: Value = serde_json::from_slice(&cost_raw_1).unwrap();
    assert_eq!(cost_doc["schema"], "canton-rs.script-cost-report/1");
    assert_eq!(cost_doc["scriptName"], "Scripts:queryOrder");
    let rows = cost_doc["submissions"].as_array().unwrap();
    assert_eq!(rows.len(), 8);

    let mut consuming_append_prepare_req: Option<Value> = None;
    for k in 0..8 {
        let prep = tx_calls[k * 2];
        let sub = tx_calls[k * 2 + 1];
        assert_eq!(
            prep.path,
            "/v2/interactive-submission/prepare",
            "submission {} must call prepare STRICTLY BEFORE submit",
            k + 1
        );
        assert_eq!(sub.path, "/v2/commands/submit-and-wait-for-transaction");
        assert_eq!(prep.status, 200);
        assert_eq!(sub.status, 200);
        // Must omit estimateTrafficCost to use Canton 3.7.2 default hints
        assert!(prep.req_body.get("estimateTrafficCost").is_none());
        // Commands sent to prepare and submit must be identical
        assert_eq!(
            prep.req_body["commands"],
            sub.req_body["commands"]["commands"]
        );
        assert_eq!(prep.req_body["actAs"], sub.req_body["commands"]["actAs"]);
        assert_eq!(prep.req_body["readAs"], sub.req_body["commands"]["readAs"]);
        assert_eq!(prep.req_body["userId"], sub.req_body["commands"]["userId"]);

        let row = &rows[k];
        assert_eq!(row["seq"].as_u64(), Some((k + 1) as u64));
        assert!(row["prepareError"].is_null());
        let expected_req = prep.resp_body["costEstimation"]
            ["confirmationRequestTrafficCostEstimation"]
            .as_u64()
            .unwrap();
        let expected_resp = prep.resp_body["costEstimation"]
            ["confirmationResponseTrafficCostEstimation"]
            .as_u64()
            .unwrap();
        let expected_total = prep.resp_body["costEstimation"]["totalTrafficCostEstimation"]
            .as_u64()
            .unwrap();
        assert!(
            expected_total > 0,
            "traffic control tau must produce > 0 cost"
        );
        assert_eq!(row["request"].as_u64(), Some(expected_req));
        assert_eq!(row["response"].as_u64(), Some(expected_resp));
        assert_eq!(row["total"].as_u64(), Some(expected_total));
        assert!(row["envelopeBytes"].as_u64().unwrap() > 0);

        if k == 6 {
            assert_eq!(row["commandKind"], "exercise");
            assert_eq!(row["choice"], "Append");
            consuming_append_prepare_req = Some(prep.req_body.clone());
        }
        if k == 7 {
            assert_eq!(row["commandKind"], "batch");
        }
    }

    // Negative Control #1: calling `prepare` for consuming `Append` AFTER submission (at sigma_{k+1})
    // MUST fail because the contract was already archived!
    let post_submit_prepare = dispatch_request(
        &srv_with.service,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v2/interactive-submission/prepare".to_string(),
            query_params: HashMap::new(),
            headers: HashMap::new(),
            body: serde_json::to_vec(&consuming_append_prepare_req.unwrap()).unwrap(),
        },
    );
    assert_ne!(
        post_submit_prepare.status,
        200,
        "Negative Control #1: post-submit prepare on consuming choice MUST fail at sigma_{{k+1}}, got 200"
    );

    // R-A4 Determinism: a second run on a fresh identical ledger produces BYTE-IDENTICAL cost JSON!
    let srv_det = LiveLedgerServer::spawn_with_script_dar();
    let cost_file_2 = ws.path().join("cost2.json");
    let run_det = Command::new(bin())
        .args([
            "script",
            "--ledger-host",
            "127.0.0.1",
            "--ledger-port",
            &srv_det.port().to_string(),
            "--dar",
            dar.to_str().unwrap(),
            "--script-name",
            "Scripts:queryOrder",
            "--cost-report",
            "--cost-report-format",
            "json",
            "--cost-report-file",
            cost_file_2.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(run_det.status.success());
    let cost_raw_2 = fs::read(&cost_file_2).unwrap();
    assert_eq!(
        sha256_bytes(&cost_raw_1),
        sha256_bytes(&cost_raw_2),
        "R-A4: cost report JSON must be byte-identical across repeated runs"
    );

    // When --cost-report-file is omitted, cost report goes to stderr and stdout stays identical!
    let srv_stderr = LiveLedgerServer::spawn_with_script_dar();
    let run_stderr = Command::new(bin())
        .args([
            "script",
            "--ledger-host",
            "127.0.0.1",
            "--ledger-port",
            &srv_stderr.port().to_string(),
            "--dar",
            dar.to_str().unwrap(),
            "--script-name",
            "Scripts:queryOrder",
            "--cost-report",
            "--cost-report-format",
            "text",
        ])
        .output()
        .unwrap();
    assert!(run_stderr.status.success());
    assert_eq!(
        run_stderr.stdout, run_without.stdout,
        "omitting --cost-report-file must never pollute stdout"
    );
    let stderr_text = String::from_utf8_lossy(&run_stderr.stderr);
    assert!(stderr_text.contains("Script Cost Report: Scripts:queryOrder"));
    assert!(stderr_text.contains("Aggregates (by templateId, choice):"));
    assert!(stderr_text.contains("rem="));
}

#[test]
fn rp03_integer_aggregates_with_remainders_and_negative_control_f64_check() {
    // Use a stateful loopback server backed by LiveLedgerServer, overriding prepare's
    // `costEstimation` on `Scripts:queryOrder` (6 creates + 1 Append + 1 batch create) so we get
    // exact known non-divisible integer sums to exercise `sum == avg * count + remainder` (`RP-03`).
    let ws = TempWorkspace::new("rp03");
    let svc = Arc::new(ExecutionService::new());
    let dar_bytes = fs::read(script_host_dar()).unwrap();
    let up = dispatch_request(
        &svc,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v2/dars".to_string(),
            query_params: HashMap::new(),
            headers: HashMap::new(),
            body: dar_bytes,
        },
    );
    assert_eq!(up.status, 200);

    // 7 Create-group rows (6 single Create Note + 1 2-cmd batch Create Note, both choice=null)
    // and 1 Exercise Append row -> let's test `Scripts:remoteSuite` OR override per-prepare-call costs:
    // Totals for the 7 `(Note, null)` rows: 100, 101, 101, 102, 103, 104, 105 -> sum = 716, count = 7
    // avg = 716 / 7 = 102, remainder = 716 % 7 = 2  (102 * 7 + 2 = 716!)
    // Total for the 1 `(Note, Some("Append"))` row: 333 -> count = 1, avg = 333, remainder = 0.
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let svc_bg = Arc::clone(&svc);
    let handle = thread::spawn(move || {
        let create_totals: [u64; 7] = [100, 101, 101, 102, 103, 104, 105];
        let mut create_idx = 0usize;
        loop {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            let Some((method, path, headers, body_bytes)) = read_http_request(&mut stream) else {
                continue;
            };
            let req_json: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
            let mut resp = dispatch_request(
                &svc_bg,
                &HttpRequest {
                    method,
                    path: path.clone(),
                    query_params: HashMap::new(),
                    headers,
                    body: body_bytes,
                },
            );
            if path == "/v2/interactive-submission/prepare" && resp.status == 200 {
                let mut doc: Value = serde_json::from_slice(&resp.body).unwrap();
                let is_exercise = req_json["commands"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|c| c.get("ExerciseCommand"))
                    .is_some();
                let total = if is_exercise {
                    333u64
                } else {
                    let v = create_totals[create_idx.min(create_totals.len() - 1)];
                    create_idx += 1;
                    v
                };
                doc["costEstimation"] = json!({
                    "estimationTimestamp": "2026-11-28T00:00:00Z",
                    "confirmationRequestTrafficCostEstimation": total - 50,
                    "confirmationResponseTrafficCostEstimation": 50,
                    "totalTrafficCostEstimation": total,
                    "reassignmentCosts": []
                });
                resp.body = serde_json::to_vec(&doc).unwrap();
            }
            write_http_response(&mut stream, resp.status, &resp.body);
        }
    });

    let cost_json_path = ws.path().join("rp03-cost.json");
    let out = Command::new(bin())
        .args([
            "script",
            "--ledger-host",
            "127.0.0.1",
            "--ledger-port",
            &addr.port().to_string(),
            "--dar",
            script_host_dar().to_str().unwrap(),
            "--script-name",
            "Scripts:queryOrder",
            "--cost-report",
            "--cost-report-format",
            "json",
            "--cost-report-file",
            cost_json_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    stop.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect(addr);
    let _ = handle.join();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report: Value = serde_json::from_slice(&fs::read(&cost_json_path).unwrap()).unwrap();
    let aggs = report["aggregates"].as_array().unwrap();
    assert_eq!(aggs.len(), 2, "expected (Note, null) and (Note, Append)");

    // Deterministic BTreeMap order: choice=null comes before choice="Append"
    let create_agg = &aggs[0];
    assert!(create_agg["choice"].is_null());
    assert_eq!(create_agg["count"].as_u64(), Some(7));
    assert_eq!(create_agg["sum"].as_u64(), Some(716));
    assert_eq!(create_agg["min"].as_u64(), Some(100));
    assert_eq!(create_agg["max"].as_u64(), Some(105));
    assert_eq!(create_agg["avg"].as_u64(), Some(102));
    assert_eq!(create_agg["remainder"].as_u64(), Some(2));
    assert_eq!(
        create_agg["sum"].as_u64().unwrap(),
        create_agg["avg"].as_u64().unwrap() * create_agg["count"].as_u64().unwrap()
            + create_agg["remainder"].as_u64().unwrap()
    );

    let append_agg = &aggs[1];
    assert_eq!(append_agg["choice"].as_str(), Some("Append"));
    assert_eq!(append_agg["count"].as_u64(), Some(1));
    assert_eq!(append_agg["sum"].as_u64(), Some(333));
    assert_eq!(append_agg["min"].as_u64(), Some(333));
    assert_eq!(append_agg["max"].as_u64(), Some(333));
    assert_eq!(append_agg["avg"].as_u64(), Some(333));
    assert_eq!(append_agg["remainder"].as_u64(), Some(0));

    // Verify EVERY numeric field in the entire JSON report is an integer (zero JSON floats!)
    fn assert_all_numbers_integer(v: &Value, path: &str) {
        match v {
            Value::Number(n) => {
                assert!(n.is_u64(), "non-u64 number at {path}: {n}");
            }
            Value::Array(arr) => {
                for (i, item) in arr.iter().enumerate() {
                    assert_all_numbers_integer(item, &format!("{path}[{i}]"));
                }
            }
            Value::Object(map) => {
                for (k, val) in map {
                    assert_all_numbers_integer(val, &format!("{path}.{k}"));
                }
            }
            _ => {}
        }
    }
    assert_all_numbers_integer(&report, "$");

    // Negative Control #2: computing average via rounded f64 breaks `sum == avg * count + rem`
    // AND static source check proves `script_cost_report.rs` contains zero `f32`/`f64` types.
    let f64_rounded_avg = (302.0_f64 / 3.0_f64).round() as u64; // 101 instead of floor 100
    let rem_mod = 302u64 % 3; // 2
    assert_ne!(
        f64_rounded_avg * 3 + rem_mod,
        302,
        "Negative Control #2: f64 rounded avg breaks integer identity"
    );
    let prod_src = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/commands/script_cost_report.rs"),
    )
    .unwrap();
    let code_before_tests = prod_src.split("#[cfg(test)]").next().unwrap();
    // Strip comment lines (`//`) before checking for f32/f64 tokens in production code.
    let non_comment_code: String = code_before_tests
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !non_comment_code.contains("f32") && !non_comment_code.contains("f64"),
        "production script_cost_report.rs must contain ZERO f32/f64"
    );
}

#[test]
fn rp04_submit_must_fail_and_mixed_remote_suite_record_prepare_error_without_polluting_aggregates()
{
    let ws = TempWorkspace::new("rp04");
    let dar = script_host_dar();

    // 1. Standalone `Scripts:mustFailThenQuery`
    let srv_mf = LiveLedgerServer::spawn_with_script_dar();
    let out_mf = ws.path().join("mf_out.json");
    let cost_mf = ws.path().join("mf_cost.json");
    let run_mf = Command::new(bin())
        .args([
            "script",
            "--ledger-host",
            "127.0.0.1",
            "--ledger-port",
            &srv_mf.port().to_string(),
            "--dar",
            dar.to_str().unwrap(),
            "--script-name",
            "Scripts:mustFailThenQuery",
            "--output-file",
            out_mf.to_str().unwrap(),
            "--cost-report",
            "--cost-report-format",
            "json",
            "--cost-report-file",
            cost_mf.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        run_mf.status.success(),
        "mustFailThenQuery must still succeed: stderr={}",
        String::from_utf8_lossy(&run_mf.stderr)
    );
    assert_eq!(fs::read_to_string(&out_mf).unwrap(), "0");

    let doc_mf: Value = serde_json::from_slice(&fs::read(&cost_mf).unwrap()).unwrap();
    let rows_mf = doc_mf["submissions"].as_array().unwrap();
    assert_eq!(rows_mf.len(), 1);
    assert_eq!(rows_mf[0]["seq"].as_u64(), Some(1));
    assert!(rows_mf[0]["request"].is_null());
    assert!(rows_mf[0]["response"].is_null());
    assert!(rows_mf[0]["total"].is_null());
    assert!(rows_mf[0]["envelopeBytes"].is_null());
    assert!(
        rows_mf[0]["prepareError"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "failed prepare must record prepareError"
    );
    assert_eq!(doc_mf["aggregates"].as_array().unwrap().len(), 0);
    assert_eq!(
        doc_mf["summary"]["failedPrepareSubmissions"].as_u64(),
        Some(1)
    );
    assert_eq!(doc_mf["summary"]["pricedSubmissions"].as_u64(), Some(0));

    // 2. Full `Scripts:remoteSuite` (mixes creates, consuming exercises, batches, `submitMustFail`,
    //    `tryFails`, `catchesCustom`, `atomicBatch`, etc.) WITH vs WITHOUT `--cost-report`!
    let srv_suite_with = LiveLedgerServer::spawn_with_script_dar();
    let suite_out_with = ws.path().join("suite_with.json");
    let suite_cost = ws.path().join("suite_cost.json");
    let run_suite_with = Command::new(bin())
        .args([
            "script",
            "--ledger-host",
            "127.0.0.1",
            "--ledger-port",
            &srv_suite_with.port().to_string(),
            "--dar",
            dar.to_str().unwrap(),
            "--script-name",
            "Scripts:remoteSuite",
            "--output-file",
            suite_out_with.to_str().unwrap(),
            "--cost-report",
            "--cost-report-format",
            "json",
            "--cost-report-file",
            suite_cost.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        run_suite_with.status.success(),
        "remoteSuite with --cost-report failed: stderr={}",
        String::from_utf8_lossy(&run_suite_with.stderr)
    );

    let srv_suite_without = LiveLedgerServer::spawn_with_script_dar();
    let suite_out_without = ws.path().join("suite_without.json");
    let run_suite_without = Command::new(bin())
        .args([
            "script",
            "--ledger-host",
            "127.0.0.1",
            "--ledger-port",
            &srv_suite_without.port().to_string(),
            "--dar",
            dar.to_str().unwrap(),
            "--script-name",
            "Scripts:remoteSuite",
            "--output-file",
            suite_out_without.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(run_suite_without.status.success());

    // Script result JSON is structurally identical (party suffixes are fresh per participant,
    // so check array length and all non-party-suffix entries match!)
    let suite_val_with: Value =
        serde_json::from_slice(&fs::read(&suite_out_with).unwrap()).unwrap();
    let suite_val_without: Value =
        serde_json::from_slice(&fs::read(&suite_out_without).unwrap()).unwrap();
    let arr_w = suite_val_with.as_array().unwrap();
    let arr_wo = suite_val_without.as_array().unwrap();
    assert_eq!(arr_w.len(), arr_wo.len());
    // Entries 3..16 are deterministic script outputs (hi, (hi there,1), 0, ab, 2, (1,0), caught MyError, 0, (5,1,0), failed, ok, 7, not visible)
    assert_eq!(&arr_w[3..16], &arr_wo[3..16]);

    let suite_doc: Value = serde_json::from_slice(&fs::read(&suite_cost).unwrap()).unwrap();
    assert!(
        suite_doc["summary"]["failedPrepareSubmissions"]
            .as_u64()
            .unwrap()
            >= 3,
        "remoteSuite contains submitMustFail/atomicBatch/tryFails/catchesCustom"
    );
    assert!(suite_doc["summary"]["pricedSubmissions"].as_u64().unwrap() >= 10);
    // Verify EVERY aggregate has min > 0 (failed-prepare rows NEVER polluted min with 0!)
    // and satisfies sum == avg * count + remainder
    for agg in suite_doc["aggregates"].as_array().unwrap() {
        let count = agg["count"].as_u64().unwrap();
        let sum = agg["sum"].as_u64().unwrap();
        let min = agg["min"].as_u64().unwrap();
        let max = agg["max"].as_u64().unwrap();
        let avg = agg["avg"].as_u64().unwrap();
        let rem = agg["remainder"].as_u64().unwrap();
        assert!(count >= 1);
        assert!(min > 0, "failed-prepare row polluted aggregate min: {agg}");
        assert!(min <= avg && avg <= max);
        assert_eq!(sum, avg * count + rem);
    }
}

#[test]
fn rp05_ide_ledger_collision_and_symlink_guards_exit_2_before_execution() {
    let ws = TempWorkspace::new("rp05");
    // Deliberately point --dar to a NON-EXISTENT file to prove preflight fails with exit 2
    // BEFORE even opening the DAR or executing any script!
    let missing_dar = ws.path().join("does-not-exist.dar");

    for extra_args in [
        vec!["--cost-report"],
        vec!["--cost-report-format", "json"],
        vec!["--cost-report-file", "cost.json"],
        vec!["--cost-report", "--cost-report-format", "text"],
    ] {
        let mut args = vec![
            "script",
            "--ide-ledger",
            "--dar",
            missing_dar.to_str().unwrap(),
            "--script-name",
            "Scripts:pureScript",
        ];
        args.extend(extra_args.iter().copied());
        let out = Command::new(bin()).args(&args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "args={extra_args:?} must exit 2, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--ide-ledger") && stderr.contains("--cost-report"),
            "stderr must explain why --ide-ledger rejects --cost-report: {stderr}"
        );
    }

    // --cost-report-file / --cost-report-format without --cost-report on remote ledger -> exit 2
    let no_flag = Command::new(bin())
        .args([
            "script",
            "--ledger-host",
            "127.0.0.1",
            "--ledger-port",
            "1",
            "--dar",
            missing_dar.to_str().unwrap(),
            "--script-name",
            "Scripts:pureScript",
            "--cost-report-format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(no_flag.status.code(), Some(2));

    // Path collision: `--output-file out.json` vs `--cost-report-file ./out.json` and `sub/../out.json`
    let sub_dir = ws.path().join("sub");
    fs::create_dir_all(&sub_dir).unwrap();
    let out_file = ws.path().join("out.json");
    let dot_out = ws.path().join("./out.json");
    let parent_out = ws.path().join("sub/../out.json");

    for colliding in [&out_file, &dot_out, &parent_out] {
        let out = Command::new(bin())
            .args([
                "script",
                "--ledger-host",
                "127.0.0.1",
                "--ledger-port",
                "1",
                "--dar",
                missing_dar.to_str().unwrap(),
                "--script-name",
                "Scripts:pureScript",
                "--output-file",
                out_file.to_str().unwrap(),
                "--cost-report",
                "--cost-report-file",
                colliding.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "colliding path {} must exit 2, stderr={}",
            colliding.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Directory target on --cost-report-file -> exit 2
    let dir_out = Command::new(bin())
        .args([
            "script",
            "--ledger-host",
            "127.0.0.1",
            "--ledger-port",
            "1",
            "--dar",
            missing_dar.to_str().unwrap(),
            "--script-name",
            "Scripts:pureScript",
            "--cost-report",
            "--cost-report-file",
            sub_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(dir_out.status.code(), Some(2));

    // Symlink target on --cost-report-file -> exit 2, target untouched!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real_target = ws.path().join("protected.txt");
        fs::write(&real_target, "DO-NOT-OVERWRITE").unwrap();
        let link_path = ws.path().join("cost-link.json");
        symlink(&real_target, &link_path).unwrap();

        let sym_out = Command::new(bin())
            .args([
                "script",
                "--ledger-host",
                "127.0.0.1",
                "--ledger-port",
                "1",
                "--dar",
                missing_dar.to_str().unwrap(),
                "--script-name",
                "Scripts:pureScript",
                "--cost-report",
                "--cost-report-file",
                link_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(
            sym_out.status.code(),
            Some(2),
            "symlink --cost-report-file must exit 2, stderr={}",
            String::from_utf8_lossy(&sym_out.stderr)
        );
        assert_eq!(
            fs::read_to_string(&real_target).unwrap(),
            "DO-NOT-OVERWRITE"
        );

        // Trailing-slash symlink on --cost-report-file must also exit 2
        let trailing_link = format!("{}/", link_path.display());
        let trailing_sym_out = Command::new(bin())
            .args([
                "script",
                "--ledger-host",
                "127.0.0.1",
                "--ledger-port",
                "1",
                "--dar",
                missing_dar.to_str().unwrap(),
                "--script-name",
                "Scripts:pureScript",
                "--cost-report",
                "--cost-report-file",
                &trailing_link,
            ])
            .output()
            .unwrap();
        assert_eq!(
            trailing_sym_out.status.code(),
            Some(2),
            "trailing-slash symlink --cost-report-file must exit 2, stderr={}",
            String::from_utf8_lossy(&trailing_sym_out.stderr)
        );
        assert_eq!(
            fs::read_to_string(&real_target).unwrap(),
            "DO-NOT-OVERWRITE"
        );

        // Regression test for AC-SIM5-1 / Blocker #3: dangling symlink `--output-file`
        // (`out_link.json -> shared_target.json` where `shared_target.json` does not exist yet)
        // colliding with `--cost-report-file shared_target.json` MUST exit 2 BEFORE execution
        // with zero HTTP calls and zero files written!
        let srv_live = LiveLedgerServer::spawn_with_script_dar();
        let shared_target = ws.path().join("shared_target.json");
        let dangling_out_link = ws.path().join("out_link.json");
        symlink("shared_target.json", &dangling_out_link).unwrap();

        let dangling_collision = Command::new(bin())
            .args([
                "script",
                "--ledger-host",
                "127.0.0.1",
                "--ledger-port",
                &srv_live.port().to_string(),
                "--dar",
                script_host_dar().to_str().unwrap(),
                "--script-name",
                "Scripts:pureScript",
                "--output-file",
                dangling_out_link.to_str().unwrap(),
                "--cost-report",
                "--cost-report-format",
                "json",
                "--cost-report-file",
                shared_target.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(
            dangling_collision.status.code(),
            Some(2),
            "dangling-symlink --output-file collision must exit 2, stderr={}",
            String::from_utf8_lossy(&dangling_collision.stderr)
        );
        assert!(
            !shared_target.exists(),
            "shared_target.json must NOT be created when preflight rejects collision"
        );
        assert!(
            srv_live.exchanges().is_empty(),
            "zero HTTP requests may be sent when dangling-symlink collision is rejected"
        );
    }
}

#[test]
fn adversarial_token_scrubbing_null_cost_and_malformed_base64_fallback() {
    let ws = TempWorkspace::new("adversarial");
    let secret = "jwt-top-secret-sim5-token-987654321";
    let token_file = ws.path().join("bearer.jwt");
    fs::write(&token_file, format!("{secret}\n")).unwrap();

    let svc = Arc::new(ExecutionService::new());
    let dar_bytes = fs::read(script_host_dar()).unwrap();
    let up = dispatch_request(
        &svc,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v2/dars".to_string(),
            query_params: HashMap::new(),
            headers: HashMap::new(),
            body: dar_bytes,
        },
    );
    assert_eq!(up.status, 200);

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let svc_bg = Arc::clone(&svc);
    let seen_auths = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let seen_auths_bg = Arc::clone(&seen_auths);
    let secret_bg = secret.to_string();

    let handle = thread::spawn(move || {
        let mut prepare_calls = 0usize;
        loop {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            let Some((method, path, headers, body_bytes)) = read_http_request(&mut stream) else {
                continue;
            };
            seen_auths_bg
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(headers.get("authorization").cloned());

            if path == "/v2/interactive-submission/prepare" {
                prepare_calls += 1;
                if prepare_calls == 1 {
                    // Row 1: server echoes bearer token inside HTTP 500 error body!
                    let err_body = json!({
                        "code": "INTERNAL_PREPARE_FAULT",
                        "cause": format!("prepare crashed while processing bearer {secret_bg}")
                    });
                    write_http_response(&mut stream, 500, &serde_json::to_vec(&err_body).unwrap());
                    continue;
                } else {
                    // Row 2: `costEstimation: null`, malformed base64 `preparedTransaction`,
                    // valid `preparedTransactionBytes` fallback!
                    let ok_body = json!({
                        "preparedTransaction": "!!!malformed-base64!!!",
                        "preparedTransactionBytes": 4242,
                        "preparedTransactionHash": "",
                        "hashingSchemeVersion": "HASHING_SCHEME_VERSION_V2",
                        "hashingDetails": null,
                        "costEstimation": null
                    });
                    write_http_response(&mut stream, 200, &serde_json::to_vec(&ok_body).unwrap());
                    continue;
                }
            }

            let resp = dispatch_request(
                &svc_bg,
                &HttpRequest {
                    method,
                    path,
                    query_params: HashMap::new(),
                    headers,
                    body: body_bytes,
                },
            );
            write_http_response(&mut stream, resp.status, &resp.body);
        }
    });

    let cost_file = ws.path().join("adv_cost.json");
    let out_file = ws.path().join("adv_out.json");
    // `Scripts:exerciseThenQuery` has exactly 2 submissions (Create Note + Exercise Append).
    let run = Command::new(bin())
        .args([
            "script",
            "--ledger-host",
            "127.0.0.1",
            "--ledger-port",
            &addr.port().to_string(),
            "--dar",
            script_host_dar().to_str().unwrap(),
            "--script-name",
            "Scripts:exerciseThenQuery",
            "--token-file",
            token_file.to_str().unwrap(),
            "--output-file",
            out_file.to_str().unwrap(),
            "--cost-report",
            "--cost-report-format",
            "json",
            "--cost-report-file",
            cost_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    stop.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect(addr);
    let _ = handle.join();

    assert!(
        run.status.success(),
        "script must still succeed despite prepare HTTP 500: stderr={}",
        String::from_utf8_lossy(&run.stderr)
    );
    // Exact result of Scripts:exerciseThenQuery ("hi there", 1)
    assert_eq!(
        fs::read_to_string(&out_file).unwrap(),
        r#"{"_1":"hi there","_2":1}"#
    );

    // Every HTTP call received Authorization: Bearer <secret>
    let expected_auth = format!("Bearer {secret}");
    let auths = seen_auths.lock().unwrap();
    assert!(!auths.is_empty());
    for a in auths.iter() {
        assert_eq!(a.as_deref(), Some(expected_auth.as_str()));
    }

    // Secret MUST appear 0 times in cost report, stdout, and stderr!
    let cost_text = fs::read_to_string(&cost_file).unwrap();
    let stdout_text = String::from_utf8_lossy(&run.stdout);
    let stderr_text = String::from_utf8_lossy(&run.stderr);
    assert!(
        !cost_text.contains(secret),
        "bearer token leaked in cost report!"
    );
    assert!(
        !stdout_text.contains(secret),
        "bearer token leaked in stdout!"
    );
    assert!(
        !stderr_text.contains(secret),
        "bearer token leaked in stderr!"
    );

    let doc: Value = serde_json::from_str(&cost_text).unwrap();
    let rows = doc["submissions"].as_array().unwrap();
    assert_eq!(rows.len(), 2);

    // Row 1: scrubbed prepare error
    assert!(rows[0]["prepareError"].as_str().unwrap().contains("****"));
    assert!(rows[0]["total"].is_null());

    // Row 2: null costEstimation + malformed base64 safely fell back to preparedTransactionBytes
    assert!(rows[1]["prepareError"].is_null());
    assert!(rows[1]["request"].is_null());
    assert!(rows[1]["response"].is_null());
    assert!(rows[1]["total"].is_null());
    assert_eq!(rows[1]["envelopeBytes"].as_u64(), Some(4242));
    assert_eq!(doc["summary"]["failedPrepareSubmissions"].as_u64(), Some(1));
    assert_eq!(doc["summary"]["unpricedSubmissions"].as_u64(), Some(1));
    assert_eq!(doc["summary"]["pricedSubmissions"].as_u64(), Some(0));

    // Also verify BTreeMap key order in serialized JSON keys
    let parsed_map: BTreeMap<String, Value> = serde_json::from_str(&cost_text).unwrap();
    assert!(parsed_map.contains_key("aggregates"));
    assert!(parsed_map.contains_key("schema"));
    assert!(parsed_map.contains_key("scriptName"));
    assert!(parsed_map.contains_key("submissions"));
    assert!(parsed_map.contains_key("summary"));
}
