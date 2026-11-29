#![allow(clippy::unwrap_used, reason = "integration test")]
//! End-to-end & adversarial black-box CLI tests for `S-OPS-002` (`canton-rs trace`).
//!
//! Covers:
//! - `OPS2-03`: 3-hop asset transfer (`Issuer -> BankA -> SecB -> CustodianC`) via mock HTTP JSON
//!   API + X-Ray server (`tree`, `json`, `dot`), verifying exact parent-child DAG order,
//!   deterministic canonical JSON, subtransaction privacy redaction, zero payload exposure, and
//!   X-Ray `is_participant_estimate: true` (`M-09`) + clean degradation when `/_xray` returns `404`.
//! - `trace update <id>` & `trace trace-id <32-hex>` end-to-end flows.
//! - `NC-OPS2-04`: Non-party (`BankC`) token requesting `trace update <tx-of-A-and-B>` receives
//!   `403`/empty view with 0 leaked contract events, 0 secret payload exposure, and scrubbed tokens.
//! - `NC-OPS2-05`: `--max-hops 0`, `--max-hops 33`, invalid/uppercase/all-zero `trace-id`, empty
//!   IDs, negative `--since-offset`, nonexistent `update-id` -> clear domain exit code, zero panic,
//!   and 0 HTTP requests on preflight failures.
//! - Adversarial E2E: cyclic graph termination, `--max-hops 2` truncation (`truncated: true`),
//!   DOT label/edge injection escaping, and PG URL password scrubbing on connection failures.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

const PROTECTED_HUB_PORTS: [u16; 5] = [3080, 3901, 6432, 6501, 6502];

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_canton-rs"))
}

struct TempDirGuard {
    dir: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("crs-sops002-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn write_file(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, contents).unwrap();
        path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[derive(Clone, Debug)]
struct MockReq {
    method: String,
    path: String,
    authorization: Option<String>,
    body: Value,
}

type RouteHandler = Arc<dyn Fn(&MockReq) -> (u16, Value) + Send + Sync>;

struct MockTraceServer {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<MockReq>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockTraceServer {
    fn spawn(handler: RouteHandler) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(
            !PROTECTED_HUB_PORTS.contains(&addr.port()),
            "mock server must never bind protected hub port {}",
            addr.port()
        );
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let reqs_bg = Arc::clone(&requests);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || loop {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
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
                        header_end = Some(pos);
                        let head_str = String::from_utf8_lossy(&raw[..pos]);
                        for line in head_str.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(pos) = header_end {
                    if raw.len() >= pos + 4 + content_len {
                        break;
                    }
                }
            }
            let Some(pos) = header_end else {
                continue;
            };
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let head_str = String::from_utf8_lossy(&raw[..pos]);
            let mut lines = head_str.lines();
            let req_line = lines.next().unwrap_or("");
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let mut authorization = None;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("authorization") {
                        authorization = Some(v.trim().to_string());
                    }
                }
            }
            let body_slice = &raw[pos + 4..raw.len().min(pos + 4 + content_len)];
            let body: Value = serde_json::from_slice(body_slice).unwrap_or(Value::Null);
            let req = MockReq {
                method,
                path,
                authorization,
                body,
            };
            reqs_bg
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(req.clone());

            let (status, resp_json) = handler(&req);
            let status_text = match status {
                200 => "OK",
                400 => "Bad Request",
                401 => "Unauthorized",
                403 => "Forbidden",
                404 => "Not Found",
                500 => "Internal Server Error",
                _ => "Status",
            };
            let body_str = resp_json.to_string();
            let resp = format!(
                "HTTP/1.1 {status} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
                body_str.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        });

        Self {
            addr,
            hits,
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    fn hit_count(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn recorded_requests(&self) -> Vec<MockReq> {
        self.requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl Drop for MockTraceServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

const TRACE_ID_3HOP: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const TRACEPARENT_3HOP: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

/// Builds a 3-hop asset transfer ledger fixture (`Issuer -> BankA -> SecB -> CustodianC`).
fn three_hop_updates_for(party: Option<&str>) -> Vec<Value> {
    // tx1: Issuer creates cid-1 (Issuer + BankA)
    let tx1 = json!({
        "update": {
            "Transaction": {
                "value": {
                    "updateId": "tx-hop-1",
                    "offset": 1,
                    "rootHash": "rh-hop-1",
                    "traceContext": { "traceparent": TRACEPARENT_3HOP },
                    "events": [{
                        "CreatedEvent": {
                            "nodeId": 0,
                            "contractId": "00cid-asset-1",
                            "templateId": "pkg1:Asset:Holding",
                            "signatories": ["Issuer"],
                            "observers": ["BankA"],
                            "witnessParties": ["Issuer", "BankA"],
                            "createArgument": { "secretSalary": "SECRET_SALARY_999" }
                        }
                    }]
                }
            }
        }
    });

    // tx2: BankA exercises Transfer on cid-1 (consuming) -> creates cid-2 (BankA + SecB)
    let tx2 = json!({
        "update": {
            "Transaction": {
                "value": {
                    "updateId": "tx-hop-2",
                    "offset": 2,
                    "rootHash": "rh-hop-2",
                    "traceContext": { "traceparent": TRACEPARENT_3HOP },
                    "events": [
                        {
                            "ExercisedEvent": {
                                "nodeId": 0,
                                "lastDescendantNodeId": 1,
                                "contractId": "00cid-asset-1",
                                "templateId": "pkg1:Asset:Holding",
                                "choice": "Transfer",
                                "consuming": true,
                                "childEventIds": ["1"],
                                "actingParties": ["BankA"],
                                "witnessParties": ["Issuer", "BankA"],
                                "choiceArgument": { "note": "SECRET_TRANSFER_BANKA" }
                            }
                        },
                        {
                            "CreatedEvent": {
                                "nodeId": 1,
                                "contractId": "00cid-asset-2",
                                "templateId": "pkg1:Asset:Holding",
                                "signatories": ["BankA"],
                                "observers": ["SecB"],
                                "witnessParties": ["BankA", "SecB"],
                                "createArgument": { "amount": "SECRET_AMOUNT_777" }
                            }
                        }
                    ]
                }
            }
        }
    });

    // tx3: SecB exercises Transfer on cid-2 (consuming) -> creates cid-3 (SecB + CustodianC).
    // Under Canton subtransaction privacy, BankA witnesses the consuming exercise on cid-2,
    // but NEVER sees the newly created cid-3 (childEventId "1")!
    let tx3_events = match party {
        Some("BankA") => vec![json!({
            "ExercisedEvent": {
                "nodeId": 0,
                "lastDescendantNodeId": 1,
                "contractId": "00cid-asset-2",
                "templateId": "pkg1:Asset:Holding",
                "choice": "Transfer",
                "consuming": true,
                "childEventIds": ["1"],
                "actingParties": ["SecB"],
                "witnessParties": ["BankA", "SecB"],
                "choiceArgument": { "secret": "SECRET_SECB_CHOICE" }
            }
        })],
        _ => vec![
            json!({
                "ExercisedEvent": {
                    "nodeId": 0,
                    "lastDescendantNodeId": 1,
                    "contractId": "00cid-asset-2",
                    "templateId": "pkg1:Asset:Holding",
                    "choice": "Transfer",
                    "consuming": true,
                    "childEventIds": ["1"],
                    "actingParties": ["SecB"],
                    "witnessParties": ["BankA", "SecB"]
                }
            }),
            json!({
                "CreatedEvent": {
                    "nodeId": 1,
                    "contractId": "00cid-asset-3",
                    "templateId": "pkg1:Asset:Holding",
                    "signatories": ["SecB"],
                    "observers": ["CustodianC"],
                    "witnessParties": ["SecB", "CustodianC"],
                    "createArgument": { "vault": "SECRET_CUSTODIAN_VAULT" }
                }
            }),
        ],
    };
    let tx3 = json!({
        "update": {
            "Transaction": {
                "value": {
                    "updateId": "tx-hop-3",
                    "offset": 3,
                    "rootHash": "rh-hop-3",
                    "traceContext": { "traceparent": TRACEPARENT_3HOP },
                    "events": tx3_events
                }
            }
        }
    });

    // tx4: CustodianC settles cid-3 -> cid-4 (SecB + CustodianC ONLY; invisible to BankA).
    let tx4 = json!({
        "update": {
            "Transaction": {
                "value": {
                    "updateId": "tx-hop-4",
                    "offset": 4,
                    "rootHash": "rh-hop-4",
                    "events": [{
                        "ExercisedEvent": {
                            "nodeId": 0,
                            "contractId": "00cid-asset-3",
                            "templateId": "pkg1:Asset:Holding",
                            "choice": "Settle",
                            "consuming": true,
                            "actingParties": ["CustodianC"],
                            "witnessParties": ["SecB", "CustodianC"]
                        }
                    }]
                }
            }
        }
    });

    match party {
        Some("BankA") => vec![tx1, tx2, tx3],
        _ => vec![tx1, tx2, tx3, tx4],
    }
}

#[test]
fn ops2_03_three_hop_asset_transfer_party_view_formats_and_xray() {
    let xray_enabled = Arc::new(AtomicBool::new(true));
    let xray_flag = Arc::clone(&xray_enabled);

    let server = MockTraceServer::spawn(Arc::new(move |req: &MockReq| {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/v2/state/ledger-end") => (200, json!({ "offset": 4 })),
            ("POST", p) if p.starts_with("/v2/updates") => {
                let party = req
                    .body
                    .pointer("/updateFormat/includeTransactions/eventFormat/filtersByParty")
                    .and_then(Value::as_object)
                    .and_then(|m| m.keys().next())
                    .map(String::as_str);
                (200, Value::Array(three_hop_updates_for(party)))
            }
            ("GET", "/_xray") => {
                if !xray_flag.load(Ordering::SeqCst) {
                    return (
                        404,
                        json!({ "code": "NOT_FOUND", "cause": "xray disabled" }),
                    );
                }
                (
                    200,
                    json!({
                        "traces": [
                            {
                                "root_hash": "rh-hop-1",
                                "update_id": "tx-hop-1",
                                "blinded_view_count": 1,
                                "sealed_envelope_bytes": 384,
                                "daml_eval_us": 110,
                                "is_participant_estimate": true,
                                "verdict": "approved"
                            },
                            {
                                "root_hash": "rh-hop-2",
                                "update_id": "tx-hop-2",
                                "blinded_view_count": 2,
                                "sealed_envelope_bytes": 640,
                                "daml_eval_us": 245,
                                "is_participant_estimate": true,
                                "verdict": "approved"
                            }
                        ]
                    }),
                )
            }
            _ => (
                404,
                json!({ "code": "NOT_FOUND", "cause": "unknown route" }),
            ),
        }
    }));

    // 1. JSON format (run twice to verify byte-identical deterministic canonical JSON).
    let run_json = || {
        let out = Command::new(bin())
            .args([
                "trace",
                "party",
                "BankA",
                "--json-api-url",
                &server.base_url(),
                "--xray-url",
                &format!("{}/_xray", server.base_url()),
                "--format",
                "json",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let json_a = run_json();
    let json_b = run_json();
    assert_eq!(
        json_a, json_b,
        "trace JSON output must be byte-deterministic"
    );

    // Zero-payload invariant: no Daml argument secrets anywhere.
    for secret in [
        "SECRET_SALARY_999",
        "SECRET_TRANSFER_BANKA",
        "SECRET_AMOUNT_777",
        "SECRET_SECB_CHOICE",
        "SECRET_CUSTODIAN_VAULT",
        "00cid-asset-3",
        "tx-hop-4",
    ] {
        assert!(
            !json_a.contains(secret),
            "trace output leaked invisible/secret data '{secret}':\n{json_a}"
        );
    }

    let doc: Value = serde_json::from_str(&json_a).unwrap();
    assert_eq!(doc["query"]["mode"], "party");
    assert_eq!(doc["query"]["target"], "BankA");
    assert_eq!(doc["maxHops"], 8);
    assert_eq!(doc["truncated"], false);

    let nodes = doc["nodes"].as_array().unwrap();
    // Exact BankA DAG hops: tx1:0 (hop 0) -> tx2:0 (hop 1) -> tx2:1 (hop 2) -> tx3:0 (hop 3) -> redacted:tx-hop-3:1 (hop 4)
    let node_ids: Vec<&str> = nodes
        .iter()
        .map(|n| n["nodeId"].as_str().unwrap())
        .collect();
    assert_eq!(
        node_ids,
        vec![
            "tx-hop-1:0",
            "tx-hop-2:0",
            "tx-hop-2:1",
            "tx-hop-3:0",
            "redacted:tx-hop-3:1"
        ]
    );
    assert_eq!(nodes[0]["hop"], 0);
    assert_eq!(nodes[1]["hop"], 1);
    assert_eq!(nodes[2]["hop"], 2);
    assert_eq!(nodes[3]["hop"], 3);
    assert_eq!(nodes[4]["hop"], 4);
    assert_eq!(nodes[4]["redacted"], true);
    assert_eq!(nodes[4]["visibility"], "redacted / not-visible-to-party");

    let xrays = doc["xray"].as_array().unwrap();
    assert_eq!(xrays.len(), 2);
    for xr in xrays {
        assert_eq!(xr["is_participant_estimate"], true);
    }

    // 2. Tree format
    let tree_out = Command::new(bin())
        .args([
            "trace",
            "party",
            "BankA",
            "--json-api-url",
            &server.base_url(),
            "--format",
            "tree",
        ])
        .output()
        .unwrap();
    assert!(tree_out.status.success());
    let tree_str = String::from_utf8(tree_out.stdout).unwrap();
    assert!(tree_str.contains("tx-hop-1"));
    assert!(tree_str.contains("Exercise(Transfer, consuming)"));
    assert!(tree_str.contains("redacted / not-visible-to-party"));
    assert!(tree_str.contains("is_participant_estimate=true"));
    assert!(!tree_str.contains("tx-hop-4"));

    // 3. DOT format
    let dot_out = Command::new(bin())
        .args([
            "trace",
            "party",
            "BankA",
            "--json-api-url",
            &server.base_url(),
            "--format",
            "dot",
        ])
        .output()
        .unwrap();
    assert!(dot_out.status.success());
    let dot_str = String::from_utf8(dot_out.stdout).unwrap();
    assert!(dot_str.starts_with("digraph canton_trace {"));
    assert!(dot_str.contains("n0 -> n1"));
    assert!(dot_str.contains("style=dashed"));

    // 4. Clean X-Ray degradation when /_xray returns 404.
    xray_enabled.store(false, Ordering::SeqCst);
    let no_xray_out = Command::new(bin())
        .args([
            "trace",
            "party",
            "BankA",
            "--json-api-url",
            &server.base_url(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(no_xray_out.status.success());
    let no_xray_doc: Value = serde_json::from_slice(&no_xray_out.stdout).unwrap();
    assert!(
        no_xray_doc.get("xray").is_none(),
        "xray block must be cleanly omitted when /_xray is 404"
    );
}

#[test]
fn trace_update_and_trace_id_end_to_end() {
    let server = MockTraceServer::spawn(Arc::new(|req: &MockReq| {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", p) if p.starts_with("/v2/updates/transaction-tree-by-id/tx-hop-2") => (
                200,
                json!({
                    "transaction": {
                        "updateId": "tx-hop-2",
                        "offset": 2,
                        "rootHash": "rh-hop-2",
                        "traceContext": { "traceparent": TRACEPARENT_3HOP },
                        "eventsById": {
                            "0": {
                                "ExercisedTreeEvent": {
                                    "value": {
                                        "nodeId": 0,
                                        "contractId": "00cid-asset-1",
                                        "templateId": "pkg1:Asset:Holding",
                                        "choice": "Transfer",
                                        "consuming": true,
                                        "childEventIds": ["1"],
                                        "witnessParties": ["BankA"]
                                    }
                                }
                            },
                            "1": {
                                "CreatedTreeEvent": {
                                    "value": {
                                        "nodeId": 1,
                                        "contractId": "00cid-asset-2",
                                        "templateId": "pkg1:Asset:Holding",
                                        "witnessParties": ["BankA", "SecB"]
                                    }
                                }
                            }
                        }
                    }
                }),
            ),
            ("GET", "/v2/state/ledger-end") => (200, json!({ "offset": 4 })),
            ("POST", p) if p.starts_with("/v2/updates") => {
                (200, Value::Array(three_hop_updates_for(Some("BankA"))))
            }
            ("GET", "/_xray") => (404, json!({})),
            _ => (
                404,
                json!({ "code": "UPDATE_NOT_FOUND", "cause": "not found" }),
            ),
        }
    }));

    // 1. `trace update tx-hop-2 --party BankA`
    let upd_out = Command::new(bin())
        .args([
            "trace",
            "update",
            "tx-hop-2",
            "--party",
            "BankA",
            "--json-api-url",
            &server.base_url(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        upd_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&upd_out.stderr)
    );
    let upd_doc: Value = serde_json::from_slice(&upd_out.stdout).unwrap();
    assert_eq!(upd_doc["query"]["mode"], "update");
    assert_eq!(upd_doc["query"]["target"], "tx-hop-2");
    let ids: Vec<&str> = upd_doc["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["nodeId"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"tx-hop-2:0"));
    assert!(ids.contains(&"tx-hop-2:1"));
    assert!(ids.contains(&"tx-hop-3:0"));
    assert!(ids.contains(&"redacted:tx-hop-3:1"));

    // 2. `trace trace-id <32-hex>`
    let tid_out = Command::new(bin())
        .args([
            "trace",
            "trace-id",
            TRACE_ID_3HOP,
            "--json-api-url",
            &server.base_url(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        tid_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&tid_out.stderr)
    );
    let tid_doc: Value = serde_json::from_slice(&tid_out.stdout).unwrap();
    assert_eq!(tid_doc["query"]["mode"], "trace-id");
    assert_eq!(tid_doc["query"]["target"], TRACE_ID_3HOP);
    assert!(!tid_doc["nodes"].as_array().unwrap().is_empty());

    // 3. Valid but unmatched trace-id -> exit 3 (EXIT_MISMATCH)
    let miss_out = Command::new(bin())
        .args([
            "trace",
            "trace-id",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--json-api-url",
            &server.base_url(),
        ])
        .output()
        .unwrap();
    assert_eq!(miss_out.status.code(), Some(3));
}

#[test]
fn nc_ops2_04_non_party_bankc_zero_leaks_and_token_scrubbing() {
    let ws = TempDirGuard::new("nc-ops2-04");
    let bankc_token = "BANKC-SUPER-SECRET-JWT-449911";
    let tok_file = ws.write_file("bankc.jwt", &format!("{bankc_token}\n"));

    let server = MockTraceServer::spawn(Arc::new(move |req: &MockReq| {
        match (req.method.as_str(), req.path.as_str()) {
            // Case A: Server enforces JWT and rejects BankC with 403, echoing the token adversarially.
            ("GET", "/v2/updates/transaction-tree-by-id/tx-ab-forbidden") => (
                403,
                json!({
                    "code": "PERMISSION_DENIED",
                    "cause": format!("BankC forbidden for tx-ab with token {bankc_token}")
                }),
            ),
            // Case B: Misconfigured server returns A/B-only event when BankC queries with --party BankC.
            ("GET", p) if p.starts_with("/v2/updates/transaction-tree-by-id/tx-ab-misscoped") => (
                200,
                json!({
                    "transaction": {
                        "updateId": "tx-ab-misscoped",
                        "offset": 10,
                        "events": [{
                            "CreatedEvent": {
                                "nodeId": 0,
                                "contractId": "00cid-secret-ab",
                                "templateId": "pkg:Private:Deal",
                                "signatories": ["BankA"],
                                "observers": ["BankB"],
                                "witnessParties": ["BankA", "BankB"],
                                "createArgument": { "secret": "TOP_SECRET_DEAL_AB" }
                            }
                        }]
                    }
                }),
            ),
            // Case C: Server returns 500 echoing the bearer token.
            ("GET", "/v2/updates/transaction-tree-by-id/tx-500") => (
                500,
                json!({
                    "code": "INTERNAL",
                    "cause": format!("crash while checking {bankc_token}")
                }),
            ),
            _ => (
                404,
                json!({ "code": "UPDATE_NOT_FOUND", "cause": "not found" }),
            ),
        }
    }));

    // Case A: 403 Forbidden via --token-file
    let out_403 = Command::new(bin())
        .args([
            "trace",
            "update",
            "tx-ab-forbidden",
            "--json-api-url",
            &server.base_url(),
            "--token-file",
            tok_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_403.status.code(), Some(3));
    let combined_403 = format!(
        "{}{}",
        String::from_utf8_lossy(&out_403.stdout),
        String::from_utf8_lossy(&out_403.stderr)
    );
    assert!(out_403.stdout.is_empty(), "403 must emit 0 stdout events");
    assert!(
        !combined_403.contains(bankc_token),
        "bearer token leaked on 403: {combined_403}"
    );
    assert!(
        server
            .recorded_requests()
            .iter()
            .any(|r| r.authorization.as_deref() == Some(&format!("Bearer {bankc_token}"))),
        "CLI must forward Authorization: Bearer header"
    );

    // Case B: Defense-in-depth party scope drops all BankA/BankB events for BankC
    let out_empty = Command::new(bin())
        .args([
            "trace",
            "update",
            "tx-ab-misscoped",
            "--party",
            "BankC",
            "--json-api-url",
            &server.base_url(),
            "--token-env",
            "TEST_BANKC_JWT",
        ])
        .env("TEST_BANKC_JWT", bankc_token)
        .output()
        .unwrap();
    assert_eq!(out_empty.status.code(), Some(3));
    let combined_empty = format!(
        "{}{}",
        String::from_utf8_lossy(&out_empty.stdout),
        String::from_utf8_lossy(&out_empty.stderr)
    );
    assert!(!combined_empty.contains("00cid-secret-ab"));
    assert!(!combined_empty.contains("TOP_SECRET_DEAL_AB"));
    assert!(!combined_empty.contains(bankc_token));

    // Case C: 500 error scrubs bearer token
    let out_500 = Command::new(bin())
        .args([
            "trace",
            "update",
            "tx-500",
            "--json-api-url",
            &server.base_url(),
            "--token-env",
            "TEST_BANKC_JWT",
        ])
        .env("TEST_BANKC_JWT", bankc_token)
        .output()
        .unwrap();
    assert_eq!(out_500.status.code(), Some(1));
    let stderr_500 = String::from_utf8_lossy(&out_500.stderr);
    assert!(
        !stderr_500.contains(bankc_token),
        "bearer token leaked on 500: {stderr_500}"
    );
    assert!(stderr_500.contains("****"));
}

#[test]
fn nc_ops2_05_preflight_validation_zero_http_calls_and_nonexistent_update() {
    let server = MockTraceServer::spawn(Arc::new(|_req: &MockReq| {
        (
            404,
            json!({
                "code": "UPDATE_NOT_FOUND",
                "cause": "Update not found, or not visible."
            }),
        )
    }));
    let base = server.base_url();

    let preflight_cases: Vec<Vec<String>> = vec![
        vec![
            "trace".into(),
            "update".into(),
            "tx-1".into(),
            "--json-api-url".into(),
            base.clone(),
            "--max-hops".into(),
            "0".into(),
        ],
        vec![
            "trace".into(),
            "update".into(),
            "tx-1".into(),
            "--json-api-url".into(),
            base.clone(),
            "--max-hops".into(),
            "33".into(),
        ],
        vec![
            "trace".into(),
            "trace-id".into(),
            "00000000000000000000000000000000".into(),
            "--json-api-url".into(),
            base.clone(),
        ],
        vec![
            "trace".into(),
            "trace-id".into(),
            "4BF92F3577B34DA6A3CE929D0E0E4736".into(),
            "--json-api-url".into(),
            base.clone(),
        ],
        vec![
            "trace".into(),
            "trace-id".into(),
            "too-short".into(),
            "--json-api-url".into(),
            base.clone(),
        ],
        vec![
            "trace".into(),
            "update".into(),
            "".into(),
            "--json-api-url".into(),
            base.clone(),
        ],
        vec![
            "trace".into(),
            "party".into(),
            "".into(),
            "--json-api-url".into(),
            base.clone(),
        ],
        vec![
            "trace".into(),
            "party".into(),
            "BankA".into(),
            "--since-offset".into(),
            "-5".into(),
            "--json-api-url".into(),
            base.clone(),
        ],
    ];

    for args in &preflight_cases {
        let out = Command::new(bin()).args(args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected EXIT_PREFLIGHT (2) for {args:?}, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(
        server.hit_count(),
        0,
        "preflight validation errors must make 0 HTTP calls"
    );

    // Nonexistent update-id reaches server and returns EXIT_MISMATCH (3) cleanly without panic.
    let missing = Command::new(bin())
        .args([
            "trace",
            "update",
            "nonexistent-update-999",
            "--json-api-url",
            &base,
        ])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(3));
    assert_eq!(server.hit_count(), 1);
}

#[test]
fn adversarial_cyclic_truncation_dot_injection_and_pg_password_scrub() {
    let evil_cid = "00evil\" -> pwned; <tag>{a|b}\n";
    let server = MockTraceServer::spawn(Arc::new(move |req: &MockReq| {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/v2/state/ledger-end") => (200, json!({ "offset": 3 })),
            ("POST", p) if p.starts_with("/v2/updates") => (
                200,
                json!([
                    {
                        "update": {
                            "Transaction": {
                                "value": {
                                    "updateId": "u-cyc",
                                    "offset": 1,
                                    "events": [
                                        {
                                            "CreatedEvent": {
                                                "nodeId": 0,
                                                "contractId": evil_cid,
                                                "templateId": "pkg:Evil:Node",
                                                "witnessParties": ["Alice"]
                                            }
                                        },
                                        {
                                            "ExercisedEvent": {
                                                "nodeId": 1,
                                                "contractId": evil_cid,
                                                "templateId": "pkg:Evil:Node",
                                                "choice": "Loop",
                                                "consuming": false,
                                                "childEventIds": ["2", "1"],
                                                "witnessParties": ["Alice"]
                                            }
                                        },
                                        {
                                            "CreatedEvent": {
                                                "nodeId": 2,
                                                "contractId": "00cid-mid",
                                                "templateId": "pkg:Evil:Node",
                                                "witnessParties": ["Alice"]
                                            }
                                        },
                                        {
                                            "ExercisedEvent": {
                                                "nodeId": 3,
                                                "contractId": "00cid-mid",
                                                "templateId": "pkg:Evil:Node",
                                                "choice": "Back",
                                                "consuming": true,
                                                "childEventIds": ["1", "4"],
                                                "witnessParties": ["Alice"]
                                            }
                                        },
                                        {
                                            "CreatedEvent": {
                                                "nodeId": 4,
                                                "contractId": "00deep-child",
                                                "templateId": "pkg:Evil:Node",
                                                "witnessParties": ["Alice"]
                                            }
                                        }
                                    ]
                                }
                            }
                        }
                    }
                ]),
            ),
            ("GET", "/_xray") => (404, json!({})),
            _ => (404, json!({})),
        }
    }));

    // 1. --max-hops 2 truncates depth-3 node with truncated=true and terminates despite cycle.
    let trunc_out = Command::new(bin())
        .args([
            "trace",
            "party",
            "Alice",
            "--json-api-url",
            &server.base_url(),
            "--max-hops",
            "2",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        trunc_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&trunc_out.stderr)
    );
    let doc: Value = serde_json::from_slice(&trunc_out.stdout).unwrap();
    assert_eq!(doc["truncated"], true);
    assert_eq!(doc["maxHops"], 2);
    assert_eq!(doc["nodes"].as_array().unwrap().len(), 3);
    for n in doc["nodes"].as_array().unwrap() {
        assert!(n["hop"].as_u64().unwrap() <= 2);
    }

    // 1b. Full cyclic traversal (--max-hops 8) terminates cleanly without infinite loop.
    let full_out = Command::new(bin())
        .args([
            "trace",
            "party",
            "Alice",
            "--json-api-url",
            &server.base_url(),
            "--max-hops",
            "8",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(full_out.status.success());
    let full_doc: Value = serde_json::from_slice(&full_out.stdout).unwrap();
    assert_eq!(full_doc["truncated"], false);
    assert_eq!(full_doc["nodes"].as_array().unwrap().len(), 5);

    // 2. DOT format escapes quotes, newlines, brackets, braces, pipes, and uses safe IDs.
    let dot_out = Command::new(bin())
        .args([
            "trace",
            "party",
            "Alice",
            "--json-api-url",
            &server.base_url(),
            "--format",
            "dot",
        ])
        .output()
        .unwrap();
    assert!(dot_out.status.success());
    let dot = String::from_utf8(dot_out.stdout).unwrap();
    assert!(dot.starts_with("digraph canton_trace {"));
    assert!(!dot.contains(" -> pwned;"));
    assert!(dot.contains("\\\" -\\> pwned;"));
    assert!(dot.contains("\\<tag\\>\\{a\\|b\\}\\n"));

    // 3. PG URL password scrubbing on unreachable PG host (standalone --pqs-pg-url).
    for (url, secret) in [
        (
            "jdbc:postgresql://127.0.0.1:1/canton?user=pqs&password=JDBC_PW_SECRET_999",
            "JDBC_PW_SECRET_999",
        ),
        (
            "postgres://pqs:at@pw_secret_888@127.0.0.1:1/canton",
            "at@pw_secret_888",
        ),
    ] {
        let pg_out = Command::new(bin())
            .args(["trace", "party", "Alice", "--pqs-pg-url", url])
            .output()
            .unwrap();
        assert!(!pg_out.status.success());
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&pg_out.stdout),
            String::from_utf8_lossy(&pg_out.stderr)
        );
        assert!(
            !combined.contains(secret),
            "PG password '{secret}' leaked into output: {combined}"
        );
    }
}
