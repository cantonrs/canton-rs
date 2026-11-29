#![allow(clippy::unwrap_used, reason = "integration test")]
//! End-to-end black-box CLI integration tests for Stage 4B (`S-SIM-007` + `S-SIM-006/011` CLI wiring):
//! - `canton-rs daemon tx explain`: `E-01`, `E-02`, `E-03`, `E-04`, `E-A1..E-A3`, both negative controls,
//!   unknown update `EXIT_MISMATCH (3)`, preflight validation `EXIT_PREFLIGHT (2)` with 0 HTTP calls,
//!   and bearer token scrubbing.
//! - `canton-rs simulate --trace --visibility [--record]`: `"trace": true` body injection, zero injection
//!   when `--trace` is omitted, text/JSON rendering, `.simrun/1` `trace.json` + `visibility.json`
//!   `SHA256SUMS` + `0600` perms + default payload redaction (`0` secret leaks), offline `show`, and
//!   `rerun` determinism with rotating ephemeral contract IDs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const PROTECTED_HUB_PORTS: [u16; 5] = [3080, 3901, 6432, 6501, 6502];

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_canton-rs"))
}

fn sha256_hex(bytes: &[u8]) -> String {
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
            std::env::temp_dir().join(format!("crs-ssim007-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn write_file(&self, rel: &str, content: &str) -> PathBuf {
        let path = self.dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, content).unwrap();
        path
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

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    path: String,
    auth: Option<String>,
    body: Value,
}

#[derive(Clone, Debug)]
struct MockExplainState {
    parties: Vec<String>,
    /// `updateId -> (party -> events)`
    projections: BTreeMap<String, BTreeMap<String, Vec<Value>>>,
    /// `contractId -> (signatories, observers)` served via `POST /v2/contracts/contract-by-id`
    contracts: BTreeMap<String, (Vec<String>, Vec<String>)>,
    /// Optional forced HTTP error status + message on `/v2/updates/update-by-id`
    force_update_status: Option<(u16, String)>,
    /// Simulate response + ledger state for `--trace`/`--visibility`/`--record` tests
    ledger_end: u64,
    active_contracts: Value,
    simulate_response: Value,
    rotate_ephemeral_cid: bool,
    sim_counter: u64,
}

impl Default for MockExplainState {
    fn default() -> Self {
        Self {
            parties: Vec::new(),
            projections: BTreeMap::new(),
            contracts: BTreeMap::new(),
            force_update_status: None,
            ledger_end: 10,
            active_contracts: json!([]),
            simulate_response: json!({}),
            rotate_ephemeral_cid: false,
            sim_counter: 0,
        }
    }
}

struct MockExplainServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockExplainState>>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    total_hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockExplainServer {
    fn spawn(initial: MockExplainState) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(!PROTECTED_HUB_PORTS.contains(&addr.port()));

        let state = Arc::new(Mutex::new(initial));
        let state_bg = Arc::clone(&state);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let requests_bg = Arc::clone(&requests);
        let total_hits = Arc::new(AtomicUsize::new(0));
        let total_hits_bg = Arc::clone(&total_hits);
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
            let head_str = String::from_utf8_lossy(&raw[..pos]);
            let mut lines = head_str.lines();
            let req_line = lines.next().unwrap_or("");
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let mut auth = None;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("authorization") {
                        auth = Some(v.trim().to_string());
                    }
                }
            }
            let body_slice = &raw[(pos + 4)..raw.len().min(pos + 4 + content_len)];
            let body_json: Value = serde_json::from_slice(body_slice).unwrap_or(Value::Null);

            total_hits_bg.fetch_add(1, Ordering::SeqCst);
            requests_bg.lock().unwrap().push(RecordedRequest {
                method: method.clone(),
                path: path.clone(),
                auth: auth.clone(),
                body: body_json.clone(),
            });

            let (status, resp_json) = {
                let mut st = state_bg.lock().unwrap();
                match (method.as_str(), path.as_str()) {
                    ("GET", "/v2/parties") => {
                        let details: Vec<Value> = st
                            .parties
                            .iter()
                            .map(|p| json!({ "party": p, "isLocal": true }))
                            .collect();
                        (200u16, json!({ "partyDetails": details }))
                    }
                    ("POST", "/v2/updates/update-by-id") => {
                        if let Some((code, ref msg)) = st.force_update_status {
                            let leaked = auth.as_deref().unwrap_or("");
                            (
                                code,
                                json!({ "code": "INTERNAL", "cause": format!("{msg} {leaked}") }),
                            )
                        } else {
                            let uid = body_json
                                .get("updateId")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let queried_party = body_json
                                .pointer(
                                    "/updateFormat/includeTransactions/eventFormat/filtersByParty",
                                )
                                .and_then(Value::as_object)
                                .and_then(|m| m.keys().next().cloned())
                                .unwrap_or_default();
                            match st
                                .projections
                                .get(uid)
                                .and_then(|by_p| by_p.get(&queried_party))
                            {
                                Some(events) if !events.is_empty() => (
                                    200,
                                    json!({
                                        "update": {
                                            "Transaction": {
                                                "value": {
                                                    "updateId": uid,
                                                    "offset": 10,
                                                    "events": events,
                                                }
                                            }
                                        }
                                    }),
                                ),
                                _ => (
                                    404,
                                    json!({
                                        "code": "UPDATE_NOT_FOUND",
                                        "cause": "Update not found, or not visible."
                                    }),
                                ),
                            }
                        }
                    }
                    ("POST", "/v2/contracts/contract-by-id") => {
                        let cid = body_json
                            .get("contractId")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        match st.contracts.get(cid) {
                            Some((sigs, obs)) => (
                                200,
                                json!({
                                    "createdEvent": {
                                        "contractId": cid,
                                        "signatories": sigs,
                                        "observers": obs,
                                    }
                                }),
                            ),
                            None => (
                                404,
                                json!({
                                    "code": "CONTRACT_PAYLOAD_NOT_FOUND",
                                    "cause": "not found"
                                }),
                            ),
                        }
                    }
                    ("GET", "/v2/state/ledger-end") => (200, json!({ "offset": st.ledger_end })),
                    ("POST", "/v2/state/active-contracts") => (200, st.active_contracts.clone()),
                    ("GET", "/v2/packages") => (
                        200,
                        json!({ "packageIds": ["1111111111111111111111111111111111111111111111111111111111111111"] }),
                    ),
                    ("POST", "/_simulate") => {
                        st.sim_counter += 1;
                        let mut resp = st.simulate_response.clone();
                        if st.rotate_ephemeral_cid {
                            let new_cid = format!("#sim-rot-{}", st.sim_counter);
                            let raw_str = serde_json::to_string(&resp)
                                .unwrap()
                                .replace("#sim-0", &new_cid);
                            resp = serde_json::from_str(&raw_str).unwrap();
                        }
                        if body_json.get("trace") != Some(&Value::Bool(true)) {
                            if let Some(obj) = resp.as_object_mut() {
                                obj.remove("trace");
                            }
                        }
                        (200, resp)
                    }
                    _ => (404, json!({ "code": "NOT_FOUND", "cause": path })),
                }
            };

            let resp_bytes = serde_json::to_vec(&resp_json).unwrap();
            let reason = match status {
                200 => "OK",
                404 => "Not Found",
                500 => "Internal Server Error",
                _ => "Error",
            };
            let header = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_bytes.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(&resp_bytes);
            let _ = stream.flush();
        });

        Self {
            addr,
            state,
            requests,
            total_hits,
            stop,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn hits(&self) -> usize {
        self.total_hits.load(Ordering::SeqCst)
    }

    fn recorded_requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for MockExplainServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Checks `E-A1` & `E-A3` invariants on a parsed `VisibilityMatrix` JSON document.
fn assert_e_a1_a3_invariants(
    matrix: &Value,
    projections: &BTreeMap<String, Vec<Value>>,
    contracts: &BTreeMap<String, (Vec<String>, Vec<String>)>,
) -> Result<(), String> {
    let valid_reasons: BTreeSet<&str> = [
        "actor",
        "choice-observer",
        "divulged",
        "observer",
        "signatory",
        "witness-by-ancestor",
    ]
    .into_iter()
    .collect();

    let parties: Vec<String> = matrix["parties"]
        .as_array()
        .ok_or("missing parties array")?
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    let events = matrix["events"].as_array().ok_or("missing events array")?;

    #[derive(Default)]
    struct EventRoleMeta {
        signatories: BTreeSet<String>,
        observers: BTreeSet<String>,
        actors: BTreeSet<String>,
    }

    let mut proj_nodes: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
    let mut ev_meta: BTreeMap<u64, EventRoleMeta> = BTreeMap::new();
    for (party, evs) in projections {
        let entry = proj_nodes.entry(party.clone()).or_default();
        for ev in evs {
            let body = ev
                .get("CreatedEvent")
                .or_else(|| ev.get("ExercisedEvent"))
                .or_else(|| ev.get("ArchivedEvent"))
                .or_else(|| ev.get("FetchEvent"))
                .unwrap();
            let nid = body["nodeId"].as_u64().unwrap();
            entry.insert(nid);
            let meta = ev_meta.entry(nid).or_default();
            for (slot, key) in [
                (&mut meta.signatories, "signatories"),
                (&mut meta.observers, "observers"),
                (&mut meta.actors, "actingParties"),
            ] {
                if let Some(arr) = body.get(key).and_then(Value::as_array) {
                    for s in arr.iter().filter_map(Value::as_str) {
                        slot.insert(s.to_string());
                    }
                }
            }
        }
    }

    for row in events {
        let nid = row["nodeId"].as_u64().unwrap();
        let cid = row["contractId"].as_str().unwrap();
        let kind = row["kind"].as_str().unwrap();
        let mut expected_sigs = ev_meta
            .get(&nid)
            .map(|m| m.signatories.clone())
            .unwrap_or_default();
        let mut expected_obs = ev_meta
            .get(&nid)
            .map(|m| m.observers.clone())
            .unwrap_or_default();
        let expected_actors = ev_meta
            .get(&nid)
            .map(|m| m.actors.clone())
            .unwrap_or_default();
        if let Some((s, o)) = contracts.get(cid) {
            if expected_sigs.is_empty() {
                expected_sigs.extend(s.iter().cloned());
            }
            if expected_obs.is_empty() {
                expected_obs.extend(o.iter().cloned());
            }
        }

        for p in &parties {
            let cell = &row["cells"][p];
            let visible = cell["visible"].as_bool().ok_or("missing cell.visible")?;
            let reasons: Vec<&str> = cell["reasons"]
                .as_array()
                .ok_or("missing cell.reasons")?
                .iter()
                .map(|r| r.as_str().unwrap())
                .collect();
            for r in &reasons {
                if !valid_reasons.contains(r) {
                    return Err(format!("invalid reason '{r}' at node {nid} party {p}"));
                }
            }
            let in_proj = proj_nodes.get(p).is_some_and(|nodes| nodes.contains(&nid));
            if visible != in_proj {
                return Err(format!(
                    "E-A1 violation at node {nid} party {p}: visible={visible} != in_proj={in_proj}"
                ));
            }
            if visible && reasons.is_empty() {
                return Err(format!(
                    "E-A3 violation at node {nid} party {p}: visible cell has empty reasons"
                ));
            }
            if !visible && !reasons.is_empty() {
                return Err(format!(
                    "E-A3 violation at node {nid} party {p}: hidden cell has reasons {reasons:?}"
                ));
            }
            if visible {
                if reasons.contains(&"signatory") != expected_sigs.contains(p) {
                    return Err(format!(
                        "E-A3 signatory mismatch at node {nid} party {p}: reasons={reasons:?} sigs={expected_sigs:?}"
                    ));
                }
                if reasons.contains(&"observer") != expected_obs.contains(p) {
                    return Err(format!(
                        "E-A3 observer mismatch at node {nid} party {p}: reasons={reasons:?} obs={expected_obs:?}"
                    ));
                }
                if kind == "exercise" && reasons.contains(&"actor") != expected_actors.contains(p) {
                    return Err(format!(
                        "E-A3 actor mismatch at node {nid} party {p}: reasons={reasons:?} actors={expected_actors:?}"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// E-01 (V-01 simple create): Alice signatory, Bob observer, Carol hidden on every row;
/// verifies both explicit `--parties` and automatic `GET /v2/parties` discovery.
#[test]
fn e01_simple_create_hides_carol_and_discovers_parties() {
    let created = |w: &str| {
        json!({
            "CreatedEvent": {
                "nodeId": 0,
                "contractId": "00box_e01",
                "templateId": "pkg1:Events:Box",
                "signatories": ["Alice::1220"],
                "observers": ["Bob::1220"],
                "witnessParties": [w]
            }
        })
    };
    let mut by_party = BTreeMap::new();
    by_party.insert("Alice::1220".to_string(), vec![created("Alice::1220")]);
    by_party.insert("Bob::1220".to_string(), vec![created("Bob::1220")]);
    by_party.insert("Carol::1220".to_string(), vec![]);

    let mut projections = BTreeMap::new();
    projections.insert("1220e01".to_string(), by_party.clone());
    let server = MockExplainServer::spawn(MockExplainState {
        parties: vec![
            "Carol::1220".to_string(),
            "Alice::1220".to_string(),
            "Bob::1220".to_string(),
        ],
        projections,
        ..Default::default()
    });

    // 1. Omitting `--parties` discovers all 3 parties via `GET /v2/parties` and sorts them.
    let out = Command::new(bin())
        .args([
            "daemon",
            "tx",
            "explain",
            "--url",
            &server.base_url(),
            "--id",
            "1220e01",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["updateId"], json!("1220e01"));
    assert_eq!(
        doc["parties"],
        json!(["Alice::1220", "Bob::1220", "Carol::1220"])
    );
    assert_eq!(doc["events"].as_array().unwrap().len(), 1);
    let row = &doc["events"][0];
    assert_eq!(row["cells"]["Alice::1220"]["visible"], json!(true));
    assert_eq!(row["cells"]["Alice::1220"]["reasons"], json!(["signatory"]));
    assert_eq!(row["cells"]["Bob::1220"]["visible"], json!(true));
    assert_eq!(row["cells"]["Bob::1220"]["reasons"], json!(["observer"]));
    assert_eq!(row["cells"]["Carol::1220"]["visible"], json!(false));
    assert_eq!(row["cells"]["Carol::1220"]["reasons"], json!([]));
    assert_e_a1_a3_invariants(&doc, &by_party, &BTreeMap::new()).unwrap();

    // Verify per-party `LEDGER_EFFECTS` requests were made once per party.
    let update_reqs: Vec<RecordedRequest> = server
        .recorded_requests()
        .into_iter()
        .filter(|r| r.path == "/v2/updates/update-by-id")
        .collect();
    assert_eq!(update_reqs.len(), 3);
    for req in &update_reqs {
        assert_eq!(req.method, "POST");
        assert_eq!(
            req.body
                .pointer("/updateFormat/includeTransactions/transactionShape"),
            Some(&json!("TRANSACTION_SHAPE_LEDGER_EFFECTS"))
        );
        let filters = req
            .body
            .pointer("/updateFormat/includeTransactions/eventFormat/filtersByParty")
            .and_then(Value::as_object)
            .unwrap();
        assert_eq!(filters.len(), 1, "must query one party per projection call");
    }

    // 2. Text mode with explicit `--parties` renders cleanly.
    let text_out = Command::new(bin())
        .args([
            "daemon",
            "tx",
            "explain",
            "--url",
            &server.base_url(),
            "--id",
            "1220e01",
            "--parties",
            "Carol::1220,Alice::1220,Bob::1220",
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    assert_eq!(text_out.status.code(), Some(0));
    let text = String::from_utf8(text_out.stdout).unwrap();
    assert!(text.contains("Update  : 1220e01"), "{text}");
    assert!(text.contains("YES (signatory)"), "{text}");
    assert!(text.contains("YES (observer)"), "{text}");
    assert!(text.contains(" -"), "{text}");
}

/// E-02 + E-03 + E-04: Nested exercise (with sparse nodeIds), divulgence on pre-existing
/// contract (`V-03`), `witness-by-ancestor` on child create, `choice-observer` (both explicit
/// and wire-protobuf fallback), and full `E-A1`/`E-A3` verification across every cell.
#[test]
fn e02_e03_e04_nested_divulgence_ancestor_choice_observer_and_soundness() {
    let run_ex = |w: &str| {
        json!({
            "ExercisedEvent": {
                "nodeId": 0,
                "lastDescendantNodeId": 10,
                "contractId": "00helper",
                "templateId": "pkg1:Events:Helper",
                "choice": "Run",
                "consuming": true,
                "actingParties": ["Alice::1220"],
                "witnessParties": [w]
            }
        })
    };
    let peek_ex = |w: &str| {
        json!({
            "ExercisedEvent": {
                "nodeId": 2,
                "lastDescendantNodeId": 2,
                "contractId": "00privatebox",
                "templateId": "pkg1:Events:Box",
                "choice": "Peek",
                "consuming": false,
                "actingParties": ["Alice::1220"],
                "witnessParties": [w]
            }
        })
    };
    let bump_ex = |w: &str| {
        json!({
            "ExercisedEvent": {
                "nodeId": 4,
                "lastDescendantNodeId": 7,
                "contractId": "00privatebox",
                "templateId": "pkg1:Events:Box",
                "choice": "Bump",
                "consuming": true,
                "actingParties": ["Alice::1220"],
                "witnessParties": [w]
            }
        })
    };
    let child_box = |w: &str| {
        json!({
            "CreatedEvent": {
                "nodeId": 7,
                "contractId": "00childbox",
                "templateId": "pkg1:Events:Box",
                "signatories": ["Alice::1220"],
                "observers": [],
                "witnessParties": [w]
            }
        })
    };
    let second_child = |w: &str| {
        json!({
            "CreatedEvent": {
                "nodeId": 10,
                "contractId": "00childbox2",
                "templateId": "pkg1:Events:Box",
                "signatories": ["Alice::1220"],
                "observers": ["Bob::1220"],
                "witnessParties": [w]
            }
        })
    };
    // Root Gift:Share where wire ExercisedEvent has NO choiceObservers field (Canton 3.7.2 protobuf!)
    // yet Dave witnesses it -> must classify Dave as `choice-observer`.
    let share_ex = |w: &str| {
        json!({
            "ExercisedEvent": {
                "nodeId": 20,
                "lastDescendantNodeId": 20,
                "contractId": "00gift",
                "templateId": "pkg1:Events:Gift",
                "choice": "Share",
                "consuming": false,
                "actingParties": ["Alice::1220"],
                "witnessParties": [w]
            }
        })
    };

    let mut by_party = BTreeMap::new();
    by_party.insert(
        "Alice::1220".to_string(),
        vec![
            run_ex("Alice::1220"),
            peek_ex("Alice::1220"),
            bump_ex("Alice::1220"),
            child_box("Alice::1220"),
            second_child("Alice::1220"),
            share_ex("Alice::1220"),
        ],
    );
    by_party.insert("Bob::1220".to_string(), vec![second_child("Bob::1220")]);
    by_party.insert(
        "Carol::1220".to_string(),
        vec![
            run_ex("Carol::1220"),
            peek_ex("Carol::1220"),
            bump_ex("Carol::1220"),
            child_box("Carol::1220"),
            second_child("Carol::1220"),
        ],
    );
    by_party.insert("Dave::1220".to_string(), vec![share_ex("Dave::1220")]);

    let mut contracts = BTreeMap::new();
    contracts.insert(
        "00helper".to_string(),
        (
            vec!["Alice::1220".to_string()],
            vec!["Carol::1220".to_string()],
        ),
    );
    contracts.insert(
        "00privatebox".to_string(),
        (vec!["Alice::1220".to_string()], vec![]),
    );
    contracts.insert(
        "00gift".to_string(),
        (
            vec!["Alice::1220".to_string()],
            vec!["Bob::1220".to_string()],
        ),
    );

    let mut st = MockExplainState::default();
    st.projections
        .insert("1220v03".to_string(), by_party.clone());
    st.contracts = contracts.clone();
    let server = MockExplainServer::spawn(st);

    let out = Command::new(bin())
        .args([
            "daemon",
            "tx",
            "explain",
            "--url",
            &server.base_url(),
            "--id",
            "1220v03",
            "--parties",
            "Alice::1220,Bob::1220,Carol::1220,Dave::1220",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    let rows = doc["events"].as_array().unwrap();
    assert_eq!(rows.len(), 6);

    // Exact tree paths reconstructed across sparse nodeIds (0, 2, 4, 7, 10, 20).
    assert_eq!(rows[0]["path"], json!([0]));
    assert_eq!(rows[1]["path"], json!([0, 0]));
    assert_eq!(rows[2]["path"], json!([0, 1]));
    assert_eq!(rows[3]["path"], json!([0, 1, 0]));
    assert_eq!(rows[4]["path"], json!([0, 2]));
    assert_eq!(rows[5]["path"], json!([1]));

    // Node 0 (Helper:Run): Alice = actor+signatory, Carol = observer, Bob/Dave = hidden
    assert_eq!(
        rows[0]["cells"]["Alice::1220"]["reasons"],
        json!(["actor", "signatory"])
    );
    assert_eq!(
        rows[0]["cells"]["Carol::1220"]["reasons"],
        json!(["observer"])
    );
    assert_eq!(rows[0]["cells"]["Bob::1220"]["visible"], json!(false));

    // E-03: Nodes 1 & 2 (Box:Peek & Box:Bump on pre-existing private Box): Carol = divulged!
    assert_eq!(rows[1]["cells"]["Carol::1220"]["visible"], json!(true));
    assert_eq!(
        rows[1]["cells"]["Carol::1220"]["reasons"],
        json!(["divulged"])
    );
    assert_eq!(rows[2]["cells"]["Carol::1220"]["visible"], json!(true));
    assert_eq!(
        rows[2]["cells"]["Carol::1220"]["reasons"],
        json!(["divulged"])
    );

    // E-02: Nodes 3 & 4 (child CreatedEvents under Helper:Run): Carol = witness-by-ancestor!
    assert_eq!(
        rows[3]["cells"]["Carol::1220"]["reasons"],
        json!(["witness-by-ancestor"])
    );
    assert_eq!(
        rows[4]["cells"]["Carol::1220"]["reasons"],
        json!(["witness-by-ancestor"])
    );
    assert_eq!(
        rows[4]["cells"]["Bob::1220"]["reasons"],
        json!(["observer"])
    );

    // Node 5 (root Gift:Share): Dave = choice-observer; Carol/Bob hidden!
    assert_eq!(rows[5]["cells"]["Dave::1220"]["visible"], json!(true));
    assert_eq!(
        rows[5]["cells"]["Dave::1220"]["reasons"],
        json!(["choice-observer"])
    );
    assert_eq!(rows[5]["cells"]["Carol::1220"]["visible"], json!(false));
    assert_eq!(rows[5]["cells"]["Bob::1220"]["visible"], json!(false));

    // E-04: Full E-A1 & E-A3 soundness passes across every single cell!
    assert_e_a1_a3_invariants(&doc, &by_party, &contracts).unwrap();

    // Negative Control #1 (`README.md` L534): omitting `observer` from Bob's cell MUST fail E-04!
    let mut mutated = doc.clone();
    mutated["events"][4]["cells"]["Bob::1220"]["reasons"] = json!(["witness-by-ancestor"]);
    let nc1_err = assert_e_a1_a3_invariants(&mutated, &by_party, &contracts)
        .expect_err("omitting observer reason must fail E-04");
    assert!(nc1_err.contains("observer mismatch"), "err={nc1_err}");
}

/// Negative Control #2 (`README.md` L535) + unknown update `EXIT_MISMATCH (3)`:
/// - If a buggy server leaks the full admin tree to Carol, `E-01` MUST detect `Carol.visible == true`.
/// - Unknown update `U` (not visible to any queried party) MUST exit `3` (`EXIT_MISMATCH`).
#[test]
fn negative_control_full_tree_leak_and_unknown_update_exit_3() {
    let created = json!({
        "CreatedEvent": {
            "nodeId": 0,
            "contractId": "00box_leak",
            "templateId": "pkg1:Events:Box",
            "signatories": ["Alice::1220"],
            "observers": ["Bob::1220"],
            "witnessParties": ["Alice::1220", "Bob::1220"]
        }
    });
    // Buggy server leaks `created` to Carol as well!
    let mut leaked_by_party = BTreeMap::new();
    leaked_by_party.insert("Alice::1220".to_string(), vec![created.clone()]);
    leaked_by_party.insert("Bob::1220".to_string(), vec![created.clone()]);
    leaked_by_party.insert("Carol::1220".to_string(), vec![created]);

    let mut st = MockExplainState::default();
    st.projections
        .insert("1220leak".to_string(), leaked_by_party);
    let server = MockExplainServer::spawn(st);

    let out = Command::new(bin())
        .args([
            "daemon",
            "tx",
            "explain",
            "--url",
            &server.base_url(),
            "--id",
            "1220leak",
            "--parties",
            "Alice::1220,Bob::1220,Carol::1220",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    // E-01 expectation fails because Carol received the leaked event!
    assert_eq!(
        doc["events"][0]["cells"]["Carol::1220"]["visible"],
        json!(true),
        "client must faithfully reflect server projection leak so E-01 catches it"
    );

    // Unknown update ID -> exit 3 (`EXIT_MISMATCH`), never exit 0 with empty matrix!
    let missing = Command::new(bin())
        .args([
            "daemon",
            "tx",
            "explain",
            "--url",
            &server.base_url(),
            "--id",
            "1220doesnotexist",
            "--parties",
            "Alice::1220,Carol::1220",
        ])
        .output()
        .unwrap();
    assert_eq!(
        missing.status.code(),
        Some(3),
        "unknown update must exit 3, stderr: {}",
        String::from_utf8_lossy(&missing.stderr)
    );
}

/// Preflight guards (`EXIT_PREFLIGHT = 2` with `0` HTTP calls) and bearer token scrubbing.
#[test]
fn preflight_validation_zero_http_and_token_scrubbing() {
    let server = MockExplainServer::spawn(MockExplainState {
        force_update_status: Some((500, "backend exploded with bearer".to_string())),
        ..Default::default()
    });
    let url = server.base_url();

    // 1. Empty --id -> exit 2, 0 HTTP calls
    let empty_id = Command::new(bin())
        .args(["daemon", "tx", "explain", "--url", &url, "--id", "   "])
        .output()
        .unwrap();
    assert_eq!(empty_id.status.code(), Some(2));
    assert_eq!(server.hits(), 0);

    // 2. Invalid --parties -> exit 2, 0 HTTP calls
    for bad in ["", "Alice,,Bob", "Alice, ", "Alice Bob"] {
        let out = Command::new(bin())
            .args([
                "daemon",
                "tx",
                "explain",
                "--url",
                &url,
                "--id",
                "1220abc",
                "--parties",
                bad,
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "bad parties '{bad}' must exit 2"
        );
        assert_eq!(server.hits(), 0);
    }

    // 3. Conflicting endpoint flags (`--url` + `--name`, `--name` + `--state-dir`) -> exit 2, 0 HTTP
    let conflict_ep = Command::new(bin())
        .args([
            "daemon", "tx", "explain", "--url", &url, "--name", "inst1", "--id", "1220abc",
        ])
        .output()
        .unwrap();
    assert_eq!(conflict_ep.status.code(), Some(2));
    assert_eq!(server.hits(), 0);

    // 4. Token scrubbing on HTTP 500 error that echoes Authorization header back in cause!
    let secret = "TX-EXPLAIN-BEARER-SECRET-99887766";
    let err_out = Command::new(bin())
        .env("TX_EXPLAIN_TOK", secret)
        .args([
            "daemon",
            "tx",
            "explain",
            "--url",
            &url,
            "--token-env",
            "TX_EXPLAIN_TOK",
            "--id",
            "1220abc",
            "--parties",
            "Alice::1220",
        ])
        .output()
        .unwrap();
    assert_eq!(err_out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&err_out.stderr);
    assert!(
        !stderr.contains(secret),
        "bearer token leaked in stderr: {stderr}"
    );
    assert!(
        stderr.contains("****"),
        "expected scrubbed mask in stderr: {stderr}"
    );
    assert_eq!(
        server
            .recorded_requests()
            .last()
            .and_then(|r| r.auth.as_deref()),
        Some("Bearer TX-EXPLAIN-BEARER-SECRET-99887766")
    );
}

/// `simulate --trace --visibility --record <DIR>` end-to-end:
/// - Injects `"trace": true` iff `--trace` is passed (zero injection when omitted).
/// - Renders `trace` + `visibility` in text and JSON.
/// - Writes `trace.json` and `visibility.json` into `.simrun/1`, hashed in `SHA256SUMS` (`0600`),
///   with ZERO occurrences of `SIMRUN-SECRET-*` anywhere in `.simrun/` when default redacted.
/// - Offline `simulate show` round-trips cleanly and exits `3` on 1-byte tamper of `trace.json`/`visibility.json`.
/// - `simulate --trace --visibility --record --include-payload` + `simulate rerun` returns `SAME` (`exit 0`)
///   even when ephemeral simulated contract IDs rotate!
#[test]
fn simulate_trace_visibility_and_simrun_bundle_end_to_end() {
    let ws = TempWorkspace::new("sim-trace-vis");
    let secret = "SIMRUN-SECRET-4488221199";
    let cmds_path = ws.write_file(
        "cmds.json",
        &serde_json::to_string_pretty(&json!({
            "actAs": ["Alice::1220"],
            "commands": [
                {
                    "CreateCommand": {
                        "templateId": "pkg1:Events:Box",
                        "createArguments": { "owner": "Alice::1220", "note": secret }
                    }
                }
            ]
        }))
        .unwrap(),
    );

    let server = MockExplainServer::spawn(MockExplainState {
        parties: vec!["Alice::1220".to_string(), "Bob::1220".to_string()],
        simulate_response: json!({
            "outcome": "accepted",
            "error": null,
            "transaction": {
                "updateId": "sim-u-trace-vis",
                "events": [
                    {
                        "CreatedEvent": {
                            "nodeId": 0,
                            "contractId": "#sim-0",
                            "templateId": "pkg1:Events:Box",
                            "signatories": ["Alice::1220"],
                            "observers": ["Bob::1220"],
                            "witnessParties": ["Alice::1220", "Bob::1220"],
                            "createArgument": { "note": secret }
                        }
                    }
                ]
            },
            "created": [
                {
                    "contractId": "#sim-0",
                    "templateId": "pkg1:Events:Box",
                    "signatories": ["Alice::1220"],
                    "observers": ["Bob::1220"]
                }
            ],
            "archived": [],
            "views": [{ "index": 0, "informees": ["Alice::1220", "Bob::1220"] }],
            "cost": { "request": 2100, "response": 300, "total": 2400, "trafficControl": "on" },
            "size": { "requestEnvelopeBytes": 512, "envelopes": 1 },
            "engine": { "steps": 42, "evalMicros": 120 },
            "limits": [],
            "trace": {
                "failure": null,
                "nodes": [
                    {
                        "path": [0],
                        "kind": "create",
                        "ledgerEvent": true,
                        "templateId": "pkg1:Events:Box",
                        "choice": null,
                        "actors": [],
                        "authorizers": ["Alice::1220"],
                        "authorization": "ok",
                        "steps": { "inclusive": 42, "exclusive": 42 },
                        "location": { "module": "Events", "line": 12, "column": 5 },
                        "createArgument": { "secretLeakTest": secret }
                    }
                ]
            }
        }),
        ..Default::default()
    });

    // 1. Without `--trace`, request body MUST NOT contain `"trace"` (`TR-A5` / `AC-SIM6-1`).
    let no_trace = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &server.base_url(),
            "--commands",
            cmds_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(no_trace.status.code(), Some(0));
    let no_trace_doc: Value = serde_json::from_slice(&no_trace.stdout).unwrap();
    assert!(no_trace_doc.get("trace").is_none());
    assert!(no_trace_doc.get("visibility").is_none());
    let first_sim_req = server
        .recorded_requests()
        .into_iter()
        .find(|r| r.path == "/_simulate")
        .unwrap();
    assert!(
        first_sim_req.body.get("trace").is_none(),
        "must not inject trace when --trace is omitted"
    );

    // 2. With `--trace --visibility --record <DIR>` (default redacted):
    let runs_redacted = ws.path().join("runs-redacted");
    let rec_out = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &server.base_url(),
            "--commands",
            cmds_path.to_str().unwrap(),
            "--trace",
            "--visibility",
            "--record",
            runs_redacted.to_str().unwrap(),
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    assert_eq!(
        rec_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&rec_out.stderr)
    );
    let rec_text = String::from_utf8(rec_out.stdout).unwrap();
    assert!(rec_text.contains("Trace   :"), "{rec_text}");
    assert!(rec_text.contains("steps=(inc=42, exc=42)"), "{rec_text}");
    assert!(rec_text.contains("loc=Events:12:5"), "{rec_text}");
    assert!(rec_text.contains("Visibility:"), "{rec_text}");
    assert!(rec_text.contains("YES (signatory)"), "{rec_text}");
    assert!(rec_text.contains("YES (observer)"), "{rec_text}");

    // Verify `"trace": true` was sent to `POST /_simulate`.
    let sim_reqs: Vec<RecordedRequest> = server
        .recorded_requests()
        .into_iter()
        .filter(|r| r.path == "/_simulate")
        .collect();
    assert_eq!(sim_reqs.last().unwrap().body["trace"], json!(true));

    // Verify `.simrun/1` bundle contents, `SHA256SUMS`, `0600` perms, and 0 secret occurrences!
    let bundle_dir = fs::read_dir(&runs_redacted)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e == "simrun"))
        .expect("redacted bundle");

    let sums = fs::read_to_string(bundle_dir.join("SHA256SUMS")).unwrap();
    for name in [
        "manifest.json",
        "input.json",
        "report.json",
        "trace.json",
        "visibility.json",
    ] {
        let fpath = bundle_dir.join(name);
        assert!(fpath.exists(), "missing {name}");
        let bytes = fs::read(&fpath).unwrap();
        let digest = sha256_hex(&bytes);
        assert!(
            sums.contains(&format!("{digest}  {name}\n")),
            "SHA256SUMS missing {name}: {sums}"
        );
        let text_content = String::from_utf8_lossy(&bytes);
        assert!(
            !text_content.contains(secret),
            "SECRET LEAKED into {name}:\n{text_content}"
        );
        #[cfg(unix)]
        {
            let mode = fs::metadata(&fpath).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name} must be 0600, got {mode:o}");
        }
    }

    // 3. With `--trace --visibility --record --include-payload`, then `simulate rerun` with rotating CID!
    let runs_full = ws.path().join("runs-full");
    let rec_full = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &server.base_url(),
            "--commands",
            cmds_path.to_str().unwrap(),
            "--trace",
            "--visibility",
            "--record",
            runs_full.to_str().unwrap(),
            "--include-payload",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(rec_full.status.code(), Some(0));
    let full_doc: Value = serde_json::from_slice(&rec_full.stdout).unwrap();
    assert!(full_doc.get("trace").is_some());
    assert!(full_doc.get("visibility").is_some());

    let full_bundle = fs::read_dir(&runs_full)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e == "simrun"))
        .expect("full bundle");

    // Enable rotating ephemeral contract IDs on the server and rerun -> must still be SAME (exit 0)!
    server.state.lock().unwrap().rotate_ephemeral_cid = true;
    let rerun_out = Command::new(bin())
        .args([
            "simulate",
            "rerun",
            full_bundle.to_str().unwrap(),
            "--url",
            &server.base_url(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        rerun_out.status.code(),
        Some(0),
        "rerun failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rerun_out.stdout),
        String::from_utf8_lossy(&rerun_out.stderr)
    );
    let rerun_doc: Value = serde_json::from_slice(&rerun_out.stdout).unwrap();
    assert_eq!(rerun_doc["status"], json!("same"));

    // 4. Drop server (prove offline 0 HTTP), verify `simulate show`, then tamper `visibility.json` -> exit 3!
    drop(server);
    let show_ok = Command::new(bin())
        .args([
            "simulate",
            "show",
            full_bundle.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(show_ok.status.code(), Some(0));
    assert_eq!(show_ok.stdout, rec_full.stdout);

    let vis_path = full_bundle.join("visibility.json");
    let mut vis_bytes = fs::read(&vis_path).unwrap();
    vis_bytes.push(b' ');
    fs::write(&vis_path, vis_bytes).unwrap();
    let show_tampered = Command::new(bin())
        .args(["simulate", "show", full_bundle.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        show_tampered.status.code(),
        Some(3),
        "tampering visibility.json must fail SHA256SUMS with exit 3"
    );
}

/// Regression for Stage 4 red-team blocker (`#236` / `E-A3`):
/// `canton-rs simulate --visibility` (and `simulate rerun`) on pre-existing contract exercises
/// whose `ExercisedEvent` wire JSON omits `signatories`/`observers` MUST resolve stakeholders via
/// read-only `POST /v2/contracts/contract-by-id` and classify:
/// - Consuming `Box:Bump` as Alice -> `Alice = ["actor", "signatory"]`, `Bob = ["observer"]`
/// - Non-consuming `Box:Peek` as Bob -> `Alice = ["signatory"]`, `Bob = ["actor", "observer"]`
#[test]
fn simulate_visibility_resolves_preexisting_contract_stakeholders() {
    let ws = TempWorkspace::new("sim-vis-preexisting");
    let cmds_path = ws.write_file(
        "exercise.json",
        &serde_json::to_string_pretty(&json!({
            "actAs": ["Alice::1220"],
            "commands": [{
                "ExerciseCommand": {
                    "templateId": "pkg1:Events:Box",
                    "contractId": "00preexistingbox",
                    "choice": "Bump",
                    "choiceArgument": {}
                }
            }]
        }))
        .unwrap(),
    );

    let mut contracts = BTreeMap::new();
    contracts.insert(
        "00preexistingbox".to_string(),
        (
            vec!["Alice::1220".to_string()],
            vec!["Bob::1220".to_string()],
        ),
    );

    // 1. Consuming exercise `Box:Bump` as Alice (wire ExercisedEvent has NO signatories/observers).
    let bump_resp = json!({
        "outcome": "accepted",
        "error": null,
        "transaction": {
            "updateId": "sim-bump",
            "events": [
                {
                    "ExercisedEvent": {
                        "nodeId": 0,
                        "lastDescendantNodeId": 1,
                        "contractId": "00preexistingbox",
                        "templateId": "pkg1:Events:Box",
                        "choice": "Bump",
                        "consuming": true,
                        "actingParties": ["Alice::1220"],
                        "witnessParties": ["Alice::1220", "Bob::1220"]
                    }
                },
                {
                    "CreatedEvent": {
                        "nodeId": 1,
                        "contractId": "#sim-0",
                        "templateId": "pkg1:Events:Box",
                        "signatories": ["Alice::1220"],
                        "observers": ["Bob::1220"],
                        "witnessParties": ["Alice::1220", "Bob::1220"]
                    }
                }
            ]
        },
        "created": [{
            "contractId": "#sim-0",
            "templateId": "pkg1:Events:Box",
            "signatories": ["Alice::1220"],
            "observers": ["Bob::1220"]
        }],
        "archived": [{
            "contractId": "00preexistingbox",
            "templateId": "pkg1:Events:Box"
        }],
        "views": [{ "index": 0, "informees": ["Alice::1220", "Bob::1220"] }],
        "cost": { "request": 2100, "response": 300, "total": 2400, "trafficControl": "on" },
        "size": { "requestEnvelopeBytes": 512, "envelopes": 1 },
        "engine": { "steps": 50, "evalMicros": 100 },
        "limits": []
    });

    let server = MockExplainServer::spawn(MockExplainState {
        parties: vec!["Alice::1220".to_string(), "Bob::1220".to_string()],
        contracts,
        simulate_response: bump_resp,
        ..Default::default()
    });

    let runs_dir = ws.path().join("runs");
    let bump_out = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &server.base_url(),
            "--commands",
            cmds_path.to_str().unwrap(),
            "--visibility",
            "--record",
            runs_dir.to_str().unwrap(),
            "--include-payload",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        bump_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&bump_out.stderr)
    );
    let bump_doc: Value = serde_json::from_slice(&bump_out.stdout).unwrap();
    let bump_ev0 = &bump_doc["visibility"]["events"][0];
    assert_eq!(
        bump_ev0["cells"]["Alice::1220"]["reasons"],
        json!(["actor", "signatory"])
    );
    assert_eq!(
        bump_ev0["cells"]["Bob::1220"]["reasons"],
        json!(["observer"])
    );

    // Verify `simulate rerun` ALSO resolves pre-existing stakeholders and reports SAME (`exit 0`)!
    let bundle = fs::read_dir(&runs_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e == "simrun"))
        .expect("recorded bundle");
    let rerun_out = Command::new(bin())
        .args([
            "simulate",
            "rerun",
            bundle.to_str().unwrap(),
            "--url",
            &server.base_url(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        rerun_out.status.code(),
        Some(0),
        "rerun stderr: {}",
        String::from_utf8_lossy(&rerun_out.stderr)
    );
    let rerun_doc: Value = serde_json::from_slice(&rerun_out.stdout).unwrap();
    assert_eq!(rerun_doc["status"], json!("same"));

    // 2. Non-consuming exercise `Box:Peek` as observer Bob -> Alice MUST be `signatory`, Bob `actor`+`observer`!
    server.state.lock().unwrap().simulate_response = json!({
        "outcome": "accepted",
        "error": null,
        "transaction": {
            "updateId": "sim-peek",
            "events": [
                {
                    "ExercisedEvent": {
                        "nodeId": 0,
                        "lastDescendantNodeId": 0,
                        "contractId": "00preexistingbox",
                        "templateId": "pkg1:Events:Box",
                        "choice": "Peek",
                        "consuming": false,
                        "actingParties": ["Bob::1220"],
                        "witnessParties": ["Alice::1220", "Bob::1220"]
                    }
                }
            ]
        },
        "created": [],
        "archived": [],
        "views": [{ "index": 0, "informees": ["Alice::1220", "Bob::1220"] }],
        "cost": { "request": 1800, "response": 200, "total": 2000, "trafficControl": "on" },
        "size": { "requestEnvelopeBytes": 300, "envelopes": 1 },
        "engine": { "steps": 30, "evalMicros": 50 },
        "limits": []
    });
    let peek_out = Command::new(bin())
        .args([
            "simulate",
            "--url",
            &server.base_url(),
            "--commands",
            cmds_path.to_str().unwrap(),
            "--visibility",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(peek_out.status.code(), Some(0));
    let peek_doc: Value = serde_json::from_slice(&peek_out.stdout).unwrap();
    let peek_ev0 = &peek_doc["visibility"]["events"][0];
    assert_eq!(
        peek_ev0["cells"]["Alice::1220"]["reasons"],
        json!(["signatory"])
    );
    assert_eq!(
        peek_ev0["cells"]["Bob::1220"]["reasons"],
        json!(["actor", "observer"])
    );
}
