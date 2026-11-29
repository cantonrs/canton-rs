//! S-SIM-003 (`POST /_simulate` + `SimulationReport`) and `S-SIM-004` (`limits`) integration &
//! adversarial test suite covering `SM-01`..`SM-10`, `S-A1`..`S-A7`, `A5`, and `A6`.
#![allow(clippy::unwrap_used, reason = "integration test")]

mod common;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use common::{acs, call, dar_bytes, post};
use ledger_json_api::cost_estimation::TrafficCostInputs;
use ledger_json_api::http::{dispatch_request, HttpRequest};
use ledger_json_api::observability::ObservabilityState;
use ledger_json_api::service::{
    ApiError, ProtocolCommitter, ProtocolRoutingView, SimulationLimitContext, TransactionCommit,
};
use ledger_json_api::sim_limits::{
    batch_envelopes_observed_bytes, LimitVerdict, TrafficBalanceSnapshot, DEFAULT_MAX_REQUEST_SIZE,
};
use ledger_json_api::{simulate_interpretation_calls, AuthConfig, ExecutionService};
use serde_json::{json, Value};

fn events_dar_bytes() -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/oracle/events-dar/events-oracle.dar");
    std::fs::read(p).expect("events-oracle.dar")
}

fn setup_standalone_with_parties(hints: &[&str]) -> (ExecutionService, String, Vec<String>) {
    let svc = ExecutionService::new();
    assert_eq!(call(&svc, "POST", "/v2/dars", dar_bytes()).0, 200);
    let (_, sync) = call(&svc, "GET", "/v2/state/connected-synchronizers", vec![]);
    let sync = sync["connectedSynchronizers"][0]["synchronizerId"]
        .as_str()
        .unwrap()
        .to_string();
    let mut parties = Vec::new();
    for hint in hints {
        let (st, alloc) = post(&svc, "/v2/parties", json!({ "partyIdHint": hint }));
        assert_eq!(st, 200, "allocate {hint}: {alloc}");
        parties.push(alloc["partyDetails"]["party"].as_str().unwrap().to_string());
    }
    (svc, sync, parties)
}

fn ledger_end(svc: &ExecutionService) -> u64 {
    let (st, v) = call(svc, "GET", "/v2/state/ledger-end", vec![]);
    assert_eq!(st, 200, "{v}");
    v["offset"].as_u64().unwrap()
}

fn completions_count(svc: &ExecutionService, user_id: &str, parties: &[String]) -> usize {
    let (st, v) = post(
        svc,
        "/v2/commands/completions",
        json!({
            "userId": user_id,
            "parties": parties,
            "beginExclusive": 0
        }),
    );
    assert_eq!(st, 200, "{v}");
    v.as_array().map_or(0, Vec::len)
}

fn simulate_raw(svc: &ExecutionService, body: &Value, token: Option<&str>) -> (u16, String, Value) {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    if let Some(tok) = token {
        headers.insert("authorization".to_string(), format!("Bearer {tok}"));
    }
    let req = HttpRequest {
        method: "POST".to_string(),
        path: "/_simulate".to_string(),
        query_params: HashMap::new(),
        headers,
        body: serde_json::to_vec(body).unwrap(),
    };
    let resp = dispatch_request(svc, &req);
    let text = String::from_utf8(resp.body).unwrap_or_default();
    let parsed = serde_json::from_str(&text).unwrap_or(Value::Null);
    (resp.status, text, parsed)
}

fn ledger_effects_format(parties: &[&str]) -> Value {
    let mut by_party = serde_json::Map::new();
    for party in parties {
        by_party.insert(
            (*party).to_string(),
            json!({
                "cumulative": [{
                    "identifierFilter": {
                        "WildcardFilter": {
                            "value": { "includeCreatedEventBlob": false }
                        }
                    }
                }]
            }),
        );
    }
    json!({
        "eventFormat": {
            "filtersByParty": by_party,
            "verbose": true
        },
        "transactionShape": "TRANSACTION_SHAPE_LEDGER_EFFECTS"
    })
}

/// S-DX-005 `norm`: alpha-normalizes contract IDs in first-seen pre-order and strips volatile
/// transaction metadata (`updateId`, `offset`, `effectiveAt`, `recordTime`, `createdAt`) so
/// `norm(report.transaction) == norm(submit.transaction)` (`S-A2`).
struct NormEnv {
    cids: BTreeMap<String, String>,
}

impl NormEnv {
    fn new() -> Self {
        Self {
            cids: BTreeMap::new(),
        }
    }

    fn intern_cid(&mut self, raw: &str) -> String {
        if let Some(existing) = self.cids.get(raw) {
            return existing.clone();
        }
        let next = format!("c{}", self.cids.len());
        self.cids.insert(raw.to_string(), next.clone());
        next
    }

    fn is_cid_literal(s: &str) -> bool {
        s.len() >= 68 && s.starts_with("00") && s.bytes().all(|b| b.is_ascii_hexdigit())
    }

    fn normalize_value(&mut self, v: &Value) -> Value {
        match v {
            Value::Null | Value::Bool(_) | Value::Number(_) => v.clone(),
            Value::String(s) => {
                if Self::is_cid_literal(s) {
                    Value::String(self.intern_cid(s))
                } else {
                    Value::String(s.clone())
                }
            }
            Value::Array(items) => {
                Value::Array(items.iter().map(|i| self.normalize_value(i)).collect())
            }
            Value::Object(map) => {
                let mut sorted: BTreeMap<String, &Value> = BTreeMap::new();
                for (k, val) in map {
                    sorted.insert(k.clone(), val);
                }
                let mut out = serde_json::Map::new();
                for (k, val) in sorted {
                    let nk = if Self::is_cid_literal(&k) {
                        self.intern_cid(&k)
                    } else {
                        k
                    };
                    out.insert(nk, self.normalize_value(val));
                }
                Value::Object(out)
            }
        }
    }

    fn normalize_party_set(arr: Option<&Value>) -> Vec<String> {
        let set: BTreeSet<String> = arr
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect();
        set.into_iter().collect()
    }

    fn normalize_tx(&mut self, tx: &Value) -> Value {
        let events = tx["events"].as_array().expect("transaction.events array");
        let mut norm_events = Vec::new();
        for ev in events {
            if let Some(c) = ev.get("CreatedEvent") {
                let cid = self.intern_cid(c["contractId"].as_str().unwrap());
                norm_events.push(json!({
                    "kind": "Created",
                    "nodeId": c["nodeId"],
                    "contractId": cid,
                    "templateId": c["templateId"],
                    "createArgument": self.normalize_value(&c["createArgument"]),
                    "signatories": Self::normalize_party_set(c.get("signatories")),
                    "observers": Self::normalize_party_set(c.get("observers")),
                    "witnessParties": Self::normalize_party_set(c.get("witnessParties")),
                }));
            } else if let Some(x) = ev.get("ExercisedEvent") {
                let cid = self.intern_cid(x["contractId"].as_str().unwrap());
                norm_events.push(json!({
                    "kind": "Exercised",
                    "nodeId": x["nodeId"],
                    "lastDescendantNodeId": x["lastDescendantNodeId"],
                    "contractId": cid,
                    "templateId": x["templateId"],
                    "interfaceId": x["interfaceId"],
                    "choice": x["choice"],
                    "consuming": x["consuming"],
                    "choiceArgument": self.normalize_value(&x["choiceArgument"]),
                    "exerciseResult": self.normalize_value(&x["exerciseResult"]),
                    "actingParties": Self::normalize_party_set(x.get("actingParties")),
                    "witnessParties": Self::normalize_party_set(x.get("witnessParties")),
                }));
            } else if let Some(a) = ev.get("ArchivedEvent") {
                let cid = self.intern_cid(a["contractId"].as_str().unwrap());
                norm_events.push(json!({
                    "kind": "Archived",
                    "nodeId": a["nodeId"],
                    "contractId": cid,
                    "templateId": a["templateId"],
                    "witnessParties": Self::normalize_party_set(a.get("witnessParties")),
                }));
            } else {
                panic!("unexpected event variant: {ev}");
            }
        }
        json!({ "events": norm_events })
    }
}

fn norm_tx(tx: &Value) -> Value {
    NormEnv::new().normalize_tx(tx)
}

/// Asserts that a JSON tree contains zero floating-point numbers (`A6`).
fn assert_zero_floats(v: &Value, path: &str) {
    match v {
        Value::Number(n) => {
            assert!(
                n.is_u64() || n.is_i64(),
                "floating-point number forbidden by A6 at {path}: {n}"
            );
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                assert_zero_floats(item, &format!("{path}[{i}]"));
            }
        }
        Value::Object(map) => {
            for (k, val) in map {
                assert_zero_floats(val, &format!("{path}.{k}"));
            }
        }
        _ => {}
    }
}

/// Asserts that top-level keys of a raw JSON object string appear in strict alphabetical order (`BTreeMap`).
fn assert_keys_sorted_in_raw_json(raw: &str) {
    let parsed: Value = serde_json::from_str(raw).expect("valid JSON");
    let obj = parsed.as_object().expect("top-level JSON object");
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    let expected: Vec<&str> = {
        let mut s = keys.clone();
        s.sort_unstable();
        s
    };
    assert_eq!(keys, expected);
    // Also verify physical byte order of top-level keys in raw JSON text.
    let mut last_pos = 0usize;
    keys.sort_unstable();
    for k in keys {
        let needle = format!("\"{k}\":");
        let pos = raw[last_pos..]
            .find(&needle)
            .unwrap_or_else(|| panic!("key {needle} out of alphabetical order in {raw}"));
        last_pos += pos + needle.len();
    }
}

fn base64url_encode(bytes: &[u8]) -> String {
    lf_eval::fat_contract::encode_base64(bytes)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}

fn hs256_jwt(secret: &str, payload: &Value) -> String {
    let header = base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let body = base64url_encode(&serde_json::to_vec(payload).unwrap());
    let signing_input = format!("{header}.{body}");
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    let sig = ring::hmac::sign(&key, signing_input.as_bytes());
    format!("{signing_input}.{}", base64url_encode(sig.as_ref()))
}

/// `SM-01` (`S-A2`, `S-A6`, `A6`): Create command with Alice signatory & Bob observer -> `accepted`,
/// `norm(report.transaction) == norm(submit.transaction)`, deterministic temp CID, zero floats.
#[test]
fn sm01_create_accepted_and_norm_matches_submit() {
    let (svc, sync, parties) = setup_standalone_with_parties(&["alice", "bob"]);
    let (alice, bob) = (&parties[0], &parties[1]);

    let cmd = json!({
        "commandId": "sm01-create",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": sync,
        "commands": [{
            "CreateCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "createArguments": {
                    "bank": alice,
                    "owner": alice,
                    "auditor": bob,
                    "assetSymbol": "USD",
                    "amount": "100.0"
                }
            }
        }]
    });

    let end_before = ledger_end(&svc);
    let (st, raw, report) = simulate_raw(&svc, &cmd, None);
    assert_eq!(st, 200, "SM-01 simulate failed: {raw}");
    assert_keys_sorted_in_raw_json(&raw);
    assert_zero_floats(&report, "report");

    assert_eq!(report["outcome"], json!("accepted"));
    assert!(report["error"].is_null());
    assert!(report["transaction"].is_object());
    assert_eq!(report["created"].as_array().unwrap().len(), 1);
    assert!(report["archived"].as_array().unwrap().is_empty());

    let created = &report["created"][0];
    let temp_cid = created["contractId"].as_str().unwrap();
    assert!(
        temp_cid.len() == 138
            && temp_cid.starts_with("00")
            && temp_cid[66..].starts_with("ca121220"),
        "expected deterministic V12 temp CID, got {temp_cid}"
    );
    assert_eq!(created["signatories"], json!([alice]));
    assert_eq!(created["observers"], json!([bob]));

    let views = report["views"].as_array().unwrap();
    assert_eq!(views.len(), 1);
    assert_eq!(views[0]["index"], json!(0));
    let mut expected_informees = vec![alice.clone(), bob.clone()];
    expected_informees.sort();
    assert_eq!(views[0]["informees"], json!(expected_informees));

    assert_eq!(
        report["cost"],
        json!({ "request": 0, "response": 0, "total": 0, "trafficControl": "off" })
    );
    assert!(report["size"]["envelopes"].as_u64().unwrap() > 0);
    assert!(report["size"]["requestEnvelopeBytes"].as_u64().unwrap() > 0);
    assert!(
        report["engine"]["steps"].as_u64().unwrap() > 0,
        "SM-01 must report non-zero real lf-eval CEK steps"
    );
    let limits = report["limits"].as_array().unwrap();
    assert_eq!(limits.len(), 2);
    assert_eq!(limits[0]["id"], json!("L1"));
    assert_eq!(limits[0]["limit"], json!(DEFAULT_MAX_REQUEST_SIZE));
    assert_eq!(limits[0]["verdict"], json!("ok"));
    assert_eq!(limits[1]["id"], json!("L2"));
    assert_eq!(limits[1]["verdict"], json!("not-enforced"));

    // Ledger must still be untouched before submit.
    assert_eq!(ledger_end(&svc), end_before);

    // Real submit on the same σ must succeed and match `norm(report.transaction)` 1:1.
    let (sub_st, sub_resp) = post(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": cmd,
            "transactionFormat": ledger_effects_format(&[alice, bob])
        }),
    );
    assert_eq!(sub_st, 200, "SM-01 submit failed: {sub_resp}");
    assert_eq!(
        norm_tx(&report["transaction"]),
        norm_tx(&sub_resp["transaction"]),
        "S-A2: norm(report.transaction) must equal norm(submit.transaction)"
    );
}

/// `SM-02` (`S-A2`, nested exercise + multiple views): exercises `Events:Inspector.Inspect` (which
/// fetches `Events:Tag` via `Labeled` interface and exercises nested `GetLabel`) AND
/// `AssetHolding:SplitTransfer` (consuming root creating 2 child contracts), asserting `views >= 1`
/// and exact `norm` parity with real submit.
#[test]
fn sm02_nested_exercise_views_and_norm_parity() {
    let (svc, sync, parties) = setup_standalone_with_parties(&["alice", "bob", "charlie"]);
    let (alice, bob, charlie) = (&parties[0], &parties[1], &parties[2]);
    assert_eq!(call(&svc, "POST", "/v2/dars", events_dar_bytes()).0, 200);

    // Seed Tag (signatory alice, observer bob), Inspector (signatory alice only -> distinct informees!),
    // and AssetHolding (bank: alice, owner: bob, auditor: charlie).
    let (st, seed_resp) = post(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": {
                "commandId": "sm02-seed",
                "userId": "participant_admin",
                "actAs": [alice, bob],
                "synchronizerId": sync,
                "commands": [
                    {
                        "CreateCommand": {
                            "templateId": "#events-oracle:Events:Tag",
                            "createArguments": { "owner": alice, "watcher": bob, "text": "nested-v2" }
                        }
                    },
                    {
                        "CreateCommand": {
                            "templateId": "#events-oracle:Events:Inspector",
                            "createArguments": { "owner": alice }
                        }
                    },
                    {
                        "CreateCommand": {
                            "templateId": "#sample-contract:AssetHolding:AssetHolding",
                            "createArguments": {
                                "bank": alice,
                                "owner": bob,
                                "auditor": charlie,
                                "assetSymbol": "EUR",
                                "amount": "50.0"
                            }
                        }
                    }
                ]
            },
            "transactionFormat": ledger_effects_format(&[alice, bob, charlie])
        }),
    );
    assert_eq!(st, 200, "seed failed: {seed_resp}");
    let evs = seed_resp["transaction"]["events"].as_array().unwrap();
    let tag_cid = evs[0]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();
    let insp_cid = evs[1]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();
    let holding_cid = evs[2]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();

    // Case 2a: Inspector.Inspect -> nested Fetch(Tag) + Exercised(GetLabel) with distinct view informees!
    let inspect_cmd = json!({
        "commandId": "sm02-inspect",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": sync,
        "commands": [{
            "ExerciseCommand": {
                "templateId": "#events-oracle:Events:Inspector",
                "contractId": insp_cid,
                "choice": "Inspect",
                "choiceArgument": { "tag": tag_cid }
            }
        }]
    });
    let (st, raw, report) = simulate_raw(&svc, &inspect_cmd, None);
    assert_eq!(st, 200, "SM-02a simulate: {raw}");
    assert_eq!(report["outcome"], json!("accepted"));
    let views = report["views"].as_array().unwrap();
    assert!(
        views.len() >= 2,
        "expected distinct root Inspector view [alice] and nested Tag view [alice, bob], got {views:?}"
    );
    assert!(report["engine"]["steps"].as_u64().unwrap() > 0);

    let (sub_st, sub_resp) = post(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": inspect_cmd,
            "transactionFormat": ledger_effects_format(&[alice, bob])
        }),
    );
    assert_eq!(sub_st, 200, "SM-02a submit: {sub_resp}");
    assert_eq!(
        norm_tx(&report["transaction"]),
        norm_tx(&sub_resp["transaction"]),
        "SM-02a nested exercise norm parity failed"
    );

    // Case 2b: AssetHolding.SplitTransfer -> archives 1 contract and creates 2 child contracts!
    let split_cmd = json!({
        "commandId": "sm02-split",
        "userId": "participant_admin",
        "actAs": [bob, alice],
        "synchronizerId": sync,
        "commands": [{
            "ExerciseCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "contractId": holding_cid,
                "choice": "SplitTransfer",
                "choiceArgument": {
                    "recipient": alice,
                    "transferAmount": "20.0"
                }
            }
        }]
    });
    let (st2, raw2, report2) = simulate_raw(&svc, &split_cmd, None);
    assert_eq!(st2, 200, "SM-02b simulate: {raw2}");
    assert_eq!(report2["outcome"], json!("accepted"));
    assert_eq!(report2["archived"].as_array().unwrap().len(), 1);
    assert_eq!(report2["archived"][0]["contractId"], json!(holding_cid));
    assert_eq!(report2["created"].as_array().unwrap().len(), 2);
    assert!(!report2["views"].as_array().unwrap().is_empty());

    let (sub_st2, sub_resp2) = post(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": split_cmd,
            "transactionFormat": ledger_effects_format(&[alice, bob, charlie])
        }),
    );
    assert_eq!(sub_st2, 200, "SM-02b submit: {sub_resp2}");
    assert_eq!(
        norm_tx(&report2["transaction"]),
        norm_tx(&sub_resp2["transaction"]),
        "SM-02b SplitTransfer norm parity failed"
    );
}

/// `SM-03`, `SM-04`, `SM-05` (`S-A3`, `S-A4`): Rejected submissions return HTTP 200 with
/// `outcome: "rejected"` and exact official Canton 3.7.2 `code`, `category`, and `message`
/// matching real `/v2/commands/submit-and-wait` 1:1.
#[test]
fn sm03_sm04_sm05_rejected_errors_match_submit_codes_and_categories() {
    let (svc, sync, parties) = setup_standalone_with_parties(&["alice", "bob"]);
    let (alice, bob) = (&parties[0], &parties[1]);

    // SM-03: Missing signatory (Bob required as owner, only Alice acts) -> DAML_AUTHORIZATION_ERROR (cat 8)
    let sm03_cmd = json!({
        "commandId": "sm03-auth",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": sync,
        "commands": [{
            "CreateCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "createArguments": {
                    "bank": alice,
                    "owner": bob,
                    "auditor": alice,
                    "assetSymbol": "USD",
                    "amount": "10.0"
                }
            }
        }]
    });
    let (st, _, sim03) = simulate_raw(&svc, &sm03_cmd, None);
    assert_eq!(st, 200, "SM-03 must return HTTP 200 SimulationReport");
    assert_eq!(sim03["outcome"], json!("rejected"));
    assert!(sim03["transaction"].is_null());
    assert!(sim03["created"].as_array().unwrap().is_empty());
    assert!(sim03["archived"].as_array().unwrap().is_empty());
    assert!(sim03["views"].as_array().unwrap().is_empty());
    assert_eq!(sim03["error"]["code"], json!("DAML_AUTHORIZATION_ERROR"));
    assert_eq!(sim03["error"]["category"], json!(8));

    let (sub_st03, sub03) = post(&svc, "/v2/commands/submit-and-wait", sm03_cmd);
    assert_eq!(sub_st03, 400);
    assert_eq!(sim03["error"]["code"], sub03["code"]);
    assert_eq!(sim03["error"]["category"], sub03["errorCategory"]);

    // Seed and archive a contract for SM-04.
    let (c_st, c_resp) = post(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": {
                "commandId": "sm04-create",
                "userId": "participant_admin",
                "actAs": [alice],
                "synchronizerId": sync,
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "createArguments": {
                            "bank": alice,
                            "owner": alice,
                            "auditor": bob,
                            "assetSymbol": "USD",
                            "amount": "25.0"
                        }
                    }
                }]
            }
        }),
    );
    assert_eq!(c_st, 200);
    let cid = c_resp["transaction"]["events"][0]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();
    let (a_st, _) = post(
        &svc,
        "/v2/commands/submit-and-wait",
        json!({
            "commandId": "sm04-settle",
            "userId": "participant_admin",
            "actAs": [alice],
            "synchronizerId": sync,
            "commands": [{
                "ExerciseCommand": {
                    "templateId": "#sample-contract:AssetHolding:AssetHolding",
                    "contractId": cid,
                    "choice": "Settle",
                    "choiceArgument": {}
                }
            }]
        }),
    );
    assert_eq!(a_st, 200);

    // SM-04: Exercise already consumed contract -> CONTRACT_NOT_FOUND (cat 11)
    let sm04_cmd = json!({
        "commandId": "sm04-double-settle",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": sync,
        "commands": [{
            "ExerciseCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "contractId": cid,
                "choice": "Settle",
                "choiceArgument": {}
            }
        }]
    });
    let (st4, _, sim04) = simulate_raw(&svc, &sm04_cmd, None);
    assert_eq!(st4, 200);
    assert_eq!(sim04["outcome"], json!("rejected"));
    assert_eq!(sim04["error"]["code"], json!("CONTRACT_NOT_FOUND"));
    assert_eq!(sim04["error"]["category"], json!(11));

    let (sub_st04, sub04) = post(&svc, "/v2/commands/submit-and-wait", sm04_cmd);
    assert_eq!(sub_st04, 404);
    assert_eq!(sim04["error"]["code"], sub04["code"]);
    assert_eq!(sim04["error"]["category"], sub04["errorCategory"]);

    // SM-05: User error (`ensure amount > 0` fails with 0.0) -> DAML_FAILURE (cat 9)
    let sm05_cmd = json!({
        "commandId": "sm05-ensure",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": sync,
        "commands": [{
            "CreateCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "createArguments": {
                    "bank": alice,
                    "owner": alice,
                    "auditor": bob,
                    "assetSymbol": "USD",
                    "amount": "0.0"
                }
            }
        }]
    });
    let (st5, _, sim05) = simulate_raw(&svc, &sm05_cmd, None);
    assert_eq!(st5, 200);
    assert_eq!(sim05["outcome"], json!("rejected"));
    assert_eq!(sim05["error"]["code"], json!("DAML_FAILURE"));
    assert_eq!(sim05["error"]["category"], json!(9));
    assert!(
        sim05["error"]["message"]
            .as_str()
            .unwrap()
            .contains("PreconditionFailed"),
        "expected PreconditionFailed in message: {sim05}"
    );
    assert!(
        sim05["engine"]["steps"].as_u64().unwrap() > 0,
        "rejected ensure evaluation must still record executed CEK steps"
    );

    let (sub_st05, sub05) = post(&svc, "/v2/commands/submit-and-wait", sm05_cmd);
    assert_eq!(sub_st05, 400);
    assert_eq!(sim05["error"]["code"], sub05["code"]);
    assert_eq!(sim05["error"]["category"], sub05["errorCategory"]);

    // Bonus: INVALID_PRESCRIBED_SYNCHRONIZER_ID -> rejected cat 8
    let bad_sync_cmd = json!({
        "commandId": "sm-bad-sync",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": "unknown::1220deadbeef",
        "commands": [{
            "CreateCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "createArguments": {
                    "bank": alice,
                    "owner": alice,
                    "auditor": bob,
                    "assetSymbol": "USD",
                    "amount": "5.0"
                }
            }
        }]
    });
    let (st_bs, _, sim_bs) = simulate_raw(&svc, &bad_sync_cmd, None);
    assert_eq!(st_bs, 200);
    assert_eq!(sim_bs["outcome"], json!("rejected"));
    assert_eq!(
        sim_bs["error"]["code"],
        json!("INVALID_PRESCRIBED_SYNCHRONIZER_ID")
    );
    assert_eq!(sim_bs["error"]["category"], json!(8));
}

/// `SM-06` (`S-A1`, `A5`): 20x repeats across all 5 scenarios (`SM-01`..`SM-05`, 100 simulations)
/// mutate ZERO ledger state (`obs(I)`, `ledger_end`, `completions`, `dedup_store`, `xray` counters,
/// and `store::is_logged == false`).
#[test]
fn sm06_twenty_repeats_all_scenarios_zero_state_mutation() {
    let (svc, sync, parties) = setup_standalone_with_parties(&["bank", "owner"]);
    let (bank, owner) = (&parties[0], &parties[1]);

    // Seed one active contract (for nested/consuming exercise) and one archived contract (for SM-04).
    let (st_a, resp_a) = post(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": {
                "commandId": "seed-active",
                "userId": "participant_admin",
                "actAs": [bank, owner],
                "synchronizerId": sync,
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "createArguments": {
                            "bank": bank,
                            "owner": owner,
                            "auditor": bank,
                            "assetSymbol": "USD",
                            "amount": "100.0"
                        }
                    }
                }]
            }
        }),
    );
    assert_eq!(st_a, 200);
    let active_cid = resp_a["transaction"]["events"][0]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();

    let (st_b, resp_b) = post(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": {
                "commandId": "seed-to-archive",
                "userId": "participant_admin",
                "actAs": [bank, owner],
                "synchronizerId": sync,
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "createArguments": {
                            "bank": bank,
                            "owner": owner,
                            "auditor": bank,
                            "assetSymbol": "USD",
                            "amount": "10.0"
                        }
                    }
                }]
            }
        }),
    );
    assert_eq!(st_b, 200);
    let archived_cid = resp_b["transaction"]["events"][0]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        post(
            &svc,
            "/v2/commands/submit-and-wait",
            json!({
                "commandId": "seed-archive-now",
                "userId": "participant_admin",
                "actAs": [bank, owner],
                "synchronizerId": sync,
                "commands": [{
                    "ExerciseCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "contractId": archived_cid,
                        "choice": "Settle",
                        "choiceArgument": {}
                    }
                }]
            }),
        )
        .0,
        200
    );

    // Enable X-Ray to prove simulations NEVER emit X-Ray records or increment X-Ray counters!
    svc.observability.set_wiretap_active(true);

    let obs_before = common::snapshot(&svc);
    let end_before = ledger_end(&svc);
    let comp_before = completions_count(&svc, "participant_admin", &parties);
    let dedup_before = svc.v2_state().dedup_entry_count();
    let xray_before = svc.observability.xray_cost_estimation_calls();

    let scenarios = [
        // SM-01: Create
        (
            "accepted",
            json!({
                "commandId": "sm06-1",
                "userId": "participant_admin",
                "actAs": [bank, owner],
                "synchronizerId": sync,
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "createArguments": {
                            "bank": bank,
                            "owner": owner,
                            "auditor": bank,
                            "assetSymbol": "USD",
                            "amount": "55.0"
                        }
                    }
                }]
            }),
        ),
        // SM-02: Consuming SplitTransfer on active contract (MUST NOT archive active_cid!)
        (
            "accepted",
            json!({
                "commandId": "sm06-2",
                "userId": "participant_admin",
                "actAs": [owner, bank],
                "synchronizerId": sync,
                "commands": [{
                    "ExerciseCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "contractId": active_cid,
                        "choice": "SplitTransfer",
                        "choiceArgument": { "recipient": bank, "transferAmount": "40.0" }
                    }
                }]
            }),
        ),
        // SM-03: Auth failure
        (
            "rejected",
            json!({
                "commandId": "sm06-3",
                "userId": "participant_admin",
                "actAs": [bank],
                "synchronizerId": sync,
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "createArguments": {
                            "bank": bank,
                            "owner": owner,
                            "auditor": bank,
                            "assetSymbol": "USD",
                            "amount": "12.0"
                        }
                    }
                }]
            }),
        ),
        // SM-04: Already archived contract
        (
            "rejected",
            json!({
                "commandId": "sm06-4",
                "userId": "participant_admin",
                "actAs": [bank, owner],
                "synchronizerId": sync,
                "commands": [{
                    "ExerciseCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "contractId": archived_cid,
                        "choice": "Settle",
                        "choiceArgument": {}
                    }
                }]
            }),
        ),
        // SM-05: Ensure failure
        (
            "rejected",
            json!({
                "commandId": "sm06-5",
                "userId": "participant_admin",
                "actAs": [bank, owner],
                "synchronizerId": sync,
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "createArguments": {
                            "bank": bank,
                            "owner": owner,
                            "auditor": bank,
                            "assetSymbol": "USD",
                            "amount": "0.0"
                        }
                    }
                }]
            }),
        ),
    ];

    for round in 0..20 {
        for (idx, (expected_outcome, body)) in scenarios.iter().enumerate() {
            let (st, raw, report) = simulate_raw(&svc, body, None);
            assert_eq!(st, 200, "round {round} scenario {idx}: {raw}");
            assert_eq!(
                report["outcome"].as_str(),
                Some(*expected_outcome),
                "round {round} scenario {idx}: {report}"
            );
        }
    }

    assert_eq!(common::snapshot(&svc), obs_before, "S-A1: obs(I) mutated!");
    assert_eq!(ledger_end(&svc), end_before, "S-A1: ledger_end mutated!");
    assert_eq!(
        completions_count(&svc, "participant_admin", &parties),
        comp_before,
        "S-A1: completions mutated!"
    );
    assert_eq!(
        svc.v2_state().dedup_entry_count(),
        dedup_before,
        "S-A1: dedup_store mutated!"
    );
    assert_eq!(
        svc.observability.xray_cost_estimation_calls(),
        xray_before,
        "S-A1: X-Ray cost estimation counter mutated by /_simulate!"
    );

    // Verify store::is_logged excludes POST /_simulate (`A5`) and observability normalizes it.
    let sim_req = HttpRequest::json_post("/_simulate", &json!({}));
    assert!(
        !ledger_json_api::store::is_logged(&sim_req),
        "A5: POST /_simulate MUST NOT be logged by store::is_logged"
    );
    assert_eq!(
        ObservabilityState::normalize_method("POST", "/_simulate"),
        "POST /_simulate"
    );
}

/// `SM-07` (`r = 30` + 50+ concurrent simulations interleaved with live submissions):
/// proves zero deadlocks, zero write-lock blocking across interpretation, exact `ledger_end` growth,
/// and zero mixed/phantom contracts.
#[test]
fn sm07_concurrent_simulations_interleaved_with_live_submissions() {
    let (svc, sync, parties) = setup_standalone_with_parties(&["alice", "bob"]);
    let svc = Arc::new(svc);
    let (alice, bob) = (parties[0].clone(), parties[1].clone());

    let start_end = ledger_end(&svc);
    let live_submissions = 30usize;
    let stop = Arc::new(AtomicBool::new(false));
    let sim_completed = Arc::new(AtomicUsize::new(0));

    // Spawn 4 concurrent simulator threads running 60 total simulations (accepted creates + rejected auths)
    // interleaved with 30 live submissions.
    let mut sim_handles = Vec::new();
    for worker in 0..4usize {
        let svc_c = Arc::clone(&svc);
        let sync_c = sync.clone();
        let alice_c = alice.clone();
        let bob_c = bob.clone();
        let done_c = Arc::clone(&sim_completed);
        let stop_c = Arc::clone(&stop);
        sim_handles.push(thread::spawn(move || {
            for iter in 0..15usize {
                let is_reject = (worker + iter).is_multiple_of(3);
                let body = if is_reject {
                    json!({
                        "commandId": format!("sim-r-{worker}-{iter}"),
                        "userId": "participant_admin",
                        "actAs": [alice_c],
                        "synchronizerId": sync_c,
                        "commands": [{
                            "CreateCommand": {
                                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                                "createArguments": {
                                    "bank": alice_c,
                                    "owner": bob_c,
                                    "auditor": alice_c,
                                    "assetSymbol": "SIM-PHANTOM",
                                    "amount": "1.0"
                                }
                            }
                        }]
                    })
                } else {
                    json!({
                        "commandId": format!("sim-ok-{worker}-{iter}"),
                        "userId": "participant_admin",
                        "actAs": [alice_c],
                        "synchronizerId": sync_c,
                        "commands": [{
                            "CreateCommand": {
                                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                                "createArguments": {
                                    "bank": alice_c,
                                    "owner": alice_c,
                                    "auditor": bob_c,
                                    "assetSymbol": "SIM-PHANTOM",
                                    "amount": format!("{}.0", iter + 1)
                                }
                            }
                        }]
                    })
                };
                let (st, raw, rep) = simulate_raw(&svc_c, &body, None);
                assert_eq!(st, 200, "concurrent sim {worker}/{iter}: {raw}");
                if is_reject {
                    assert_eq!(rep["outcome"], json!("rejected"));
                    assert_eq!(rep["error"]["code"], json!("DAML_AUTHORIZATION_ERROR"));
                } else {
                    assert_eq!(rep["outcome"], json!("accepted"));
                    assert_eq!(rep["created"].as_array().unwrap().len(), 1);
                    assert!(rep["engine"]["steps"].as_u64().unwrap() > 0);
                }
                done_c.fetch_add(1, Ordering::SeqCst);
            }
            // Keep simulating lightly until live submits finish so overlap is guaranteed.
            while !stop_c.load(Ordering::Relaxed) {
                let body = json!({
                    "commandId": format!("sim-tail-{worker}"),
                    "userId": "participant_admin",
                    "actAs": [alice_c],
                    "synchronizerId": sync_c,
                    "commands": [{
                        "CreateCommand": {
                            "templateId": "#sample-contract:AssetHolding:AssetHolding",
                            "createArguments": {
                                "bank": alice_c,
                                "owner": alice_c,
                                "auditor": bob_c,
                                "assetSymbol": "SIM-PHANTOM",
                                "amount": "7.0"
                            }
                        }
                    }]
                });
                let (st, _, rep) = simulate_raw(&svc_c, &body, None);
                assert_eq!(st, 200);
                assert_eq!(rep["outcome"], json!("accepted"));
                done_c.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }

    // Live submitter executes 30 real creates concurrently.
    for i in 0..live_submissions {
        let (st, resp) = post(
            &svc,
            "/v2/commands/submit-and-wait",
            json!({
                "commandId": format!("live-sub-{i}"),
                "userId": "participant_admin",
                "actAs": [alice],
                "synchronizerId": sync,
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "createArguments": {
                            "bank": alice,
                            "owner": alice,
                            "auditor": bob,
                            "assetSymbol": format!("LIVE-{i}"),
                            "amount": format!("{}.0", i + 10)
                        }
                    }
                }]
            }),
        );
        assert_eq!(st, 200, "live submit {i}: {resp}");
    }
    stop.store(true, Ordering::Relaxed);
    for h in sim_handles {
        h.join().expect("simulator thread cleanly joined");
    }

    assert!(sim_completed.load(Ordering::SeqCst) >= 60);
    assert_eq!(
        ledger_end(&svc) - start_end,
        live_submissions as u64,
        "SM-07: ledger_end growth must equal exact number of live submissions"
    );
    let acs_json = acs(&svc, &alice);
    let acs_text = acs_json.to_string();
    assert!(
        !acs_text.contains("SIM-PHANTOM"),
        "SM-07: simulated phantom contracts must NEVER leak into live ACS"
    );
    assert_eq!(acs_json.as_array().unwrap().len(), live_submissions);
}

/// `SM-08` (`S-A6`, `A1`, `A6`): Repeated runs on the same state `σ` produce byte-identical JSON
/// when `engine.evalMicros` is excluded, with identical positive `engine.steps` and sorted keys.
#[test]
fn sm08_determinism_byte_identical_excluding_eval_micros() {
    let (svc, sync, parties) = setup_standalone_with_parties(&["alice", "bob", "charlie"]);
    let (alice, bob, charlie) = (&parties[0], &parties[1], &parties[2]);

    let (st, seed) = post(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": {
                "commandId": "sm08-seed",
                "userId": "participant_admin",
                "actAs": [alice, bob],
                "synchronizerId": sync,
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "createArguments": {
                            "bank": alice,
                            "owner": bob,
                            "auditor": charlie,
                            "assetSymbol": "USD",
                            "amount": "100.0"
                        }
                    }
                }]
            }
        }),
    );
    assert_eq!(st, 200);
    let cid = seed["transaction"]["events"][0]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();

    let cmd = json!({
        "commandId": "sm08-split",
        "userId": "participant_admin",
        "actAs": [bob, alice],
        "synchronizerId": sync,
        "commands": [{
            "ExerciseCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "contractId": cid,
                "choice": "SplitTransfer",
                "choiceArgument": {
                    "recipient": alice,
                    "transferAmount": "35.0"
                }
            }
        }]
    });

    let strip_eval_micros = |raw: &str| -> (String, u64) {
        assert_keys_sorted_in_raw_json(raw);
        let mut v: Value = serde_json::from_str(raw).unwrap();
        assert_zero_floats(&v, "sm08");
        assert_eq!(
            v["outcome"],
            json!("accepted"),
            "SM-08 must be accepted: {v}"
        );
        let steps = v["engine"]["steps"].as_u64().unwrap();
        assert!(steps > 0);
        v["engine"]["evalMicros"] = json!(0);
        (serde_json::to_string(&v).unwrap(), steps)
    };

    let (st1, raw1, _) = simulate_raw(&svc, &cmd, None);
    let (st2, raw2, _) = simulate_raw(&svc, &cmd, None);
    let (st3, raw3, _) = simulate_raw(&svc, &cmd, None);
    assert_eq!((st1, st2, st3), (200, 200, 200));

    let (norm1, steps1) = strip_eval_micros(&raw1);
    let (norm2, steps2) = strip_eval_micros(&raw2);
    let (norm3, steps3) = strip_eval_micros(&raw3);
    assert_eq!(steps1, steps2, "S-A6: engine.steps must be deterministic");
    assert_eq!(steps2, steps3, "S-A6: engine.steps must be deterministic");
    assert_eq!(
        norm1, norm2,
        "S-A6: SimulationReport minus evalMicros must be byte-identical"
    );
    assert_eq!(norm2, norm3);
}

/// Deterministic mock committer for `SM-09` (`S-A5` cost parity, `K-07` hints, `S-SIM-004` `L1`/`L2`
/// boundaries, and protocol routing rejection `NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT`).
struct SimMockCommitter {
    traffic: Mutex<Option<TrafficCostInputs>>,
    envelopes: Mutex<Option<Vec<(usize, usize)>>>,
    limits: Mutex<Option<SimulationLimitContext>>,
    routing: Mutex<Option<Vec<ProtocolRoutingView>>>,
}

impl SimMockCommitter {
    fn new(
        traffic: Option<TrafficCostInputs>,
        envelopes: Option<Vec<(usize, usize)>>,
        limits: Option<SimulationLimitContext>,
    ) -> Self {
        Self {
            traffic: Mutex::new(traffic),
            envelopes: Mutex::new(envelopes),
            limits: Mutex::new(limits),
            routing: Mutex::new(None),
        }
    }
}

impl ProtocolCommitter for SimMockCommitter {
    fn commit(&self, _commit: &TransactionCommit) -> Result<(), ApiError> {
        Ok(())
    }

    fn traffic_cost_inputs(
        &self,
        _act_as: &[String],
        _at_micros: i64,
    ) -> Option<TrafficCostInputs> {
        self.traffic.lock().unwrap().clone()
    }

    fn priced_confirmation_request(
        &self,
        _commits: &[TransactionCommit],
        _command_id: &str,
        _external: Option<
            &canton_proto::com::digitalasset::canton::protocol::v32::ExternalAuthorization,
        >,
    ) -> Option<Result<Vec<(usize, usize)>, ApiError>> {
        self.envelopes.lock().unwrap().clone().map(Ok)
    }

    fn simulation_limit_context(&self, _at_micros: i64) -> Option<SimulationLimitContext> {
        self.limits.lock().unwrap().clone()
    }

    fn routing_views(&self) -> Option<Vec<ProtocolRoutingView>> {
        self.routing.lock().unwrap().clone()
    }
}

/// `SM-09` (`S-A5`, `K-07`, `S-SIM-004` `L1`/`L2` + routing error):
/// - exact cost parity between `POST /_simulate` and `POST /v2/interactive-submission/prepare`
/// - `disabled: true` -> `cost: null`
/// - `K-07` malformed/unsupported `estimateTrafficCost` -> 400 with `simulate_interpretation_calls` delta == 0
/// - `L1` exact `EnvelopeWithoutRecipients` byte metric (ok at `N`, exceeds at `N - 1` while `outcome` stays `"accepted"`)
/// - `L2` `ok`, `exceeds` (while `outcome` stays `"accepted"`), and `not-enforced`
/// - `NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT` routing rejection.
#[test]
fn sm09_cost_parity_k07_hints_limits_and_routing_rejection() {
    let (svc, sync, parties) = setup_standalone_with_parties(&["alice", "bob"]);
    let (alice, bob) = (&parties[0], &parties[1]);

    let envelopes = vec![(1200usize, 2usize), (350, 1), (800, 3)];
    let expected_l1_observed = batch_envelopes_observed_bytes(&[1200, 350, 800]);
    let raw_sum: u64 = 1200 + 350 + 800;
    assert!(
        expected_l1_observed > raw_sum,
        "L1 observed must include EnvelopeWithoutRecipients protobuf framing overhead"
    );

    let traffic = TrafficCostInputs {
        read_vs_write_scaling: 200,
        base_event_cost: 7,
        free_confirmation_responses: false,
        response: Some((150, 1)),
    };
    let mock = Arc::new(SimMockCommitter::new(
        Some(traffic),
        Some(envelopes),
        Some(SimulationLimitContext {
            max_request_size: Some(expected_l1_observed),
            enforce_rate_limiting: true,
            traffic_balance: TrafficBalanceSnapshot {
                base_available: 10_000,
                extra_purchased: 0,
                extra_consumed: 0,
            },
        }),
    ));
    svc.set_committer(Arc::clone(&mock) as Arc<dyn ProtocolCommitter>);

    let base_cmd = json!({
        "commandId": "sm09-cost",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": sync,
        "packageIdSelectionPreference": [],
        "commands": [{
            "CreateCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "createArguments": {
                    "bank": alice,
                    "owner": alice,
                    "auditor": bob,
                    "assetSymbol": "USD",
                    "amount": "10.0"
                }
            }
        }]
    });

    // 1. Exact cost parity with `/v2/interactive-submission/prepare` + exact L1 boundary (`observed == limit` => ok).
    let (p_st, prep) = post(&svc, "/v2/interactive-submission/prepare", base_cmd.clone());
    assert_eq!(p_st, 200, "prepare: {prep}");
    let (s_st, _, sim) = simulate_raw(&svc, &base_cmd, None);
    assert_eq!(s_st, 200, "simulate: {sim}");
    assert_eq!(sim["outcome"], json!("accepted"));
    assert_eq!(sim["cost"]["trafficControl"], json!("on"));
    assert_eq!(
        sim["cost"]["request"],
        prep["costEstimation"]["confirmationRequestTrafficCostEstimation"]
    );
    assert_eq!(
        sim["cost"]["response"],
        prep["costEstimation"]["confirmationResponseTrafficCostEstimation"]
    );
    assert_eq!(
        sim["cost"]["total"],
        prep["costEstimation"]["totalTrafficCostEstimation"]
    );
    let cost_total = sim["cost"]["total"].as_u64().unwrap();
    assert!(cost_total > 0);
    assert_eq!(sim["size"]["envelopes"], json!(3));
    assert_eq!(sim["size"]["requestEnvelopeBytes"], json!(raw_sum));
    assert_eq!(sim["limits"][0]["id"], json!("L1"));
    assert_eq!(sim["limits"][0]["observed"], json!(expected_l1_observed));
    assert_eq!(sim["limits"][0]["limit"], json!(expected_l1_observed));
    assert_eq!(sim["limits"][0]["verdict"], json!("ok"));
    assert_eq!(sim["limits"][1]["id"], json!("L2"));
    assert_eq!(sim["limits"][1]["observed"], json!(cost_total));
    assert_eq!(sim["limits"][1]["verdict"], json!("ok"));

    // 2. Lower L1 limit by 1 byte & lower L2 balance by 1 -> BOTH exceed, outcome MUST stay "accepted"!
    *mock.limits.lock().unwrap() = Some(SimulationLimitContext {
        max_request_size: Some(expected_l1_observed - 1),
        enforce_rate_limiting: true,
        traffic_balance: TrafficBalanceSnapshot {
            base_available: cost_total - 1,
            extra_purchased: 0,
            extra_consumed: 0,
        },
    });
    let (s_over, _, sim_over) = simulate_raw(&svc, &base_cmd, None);
    assert_eq!(s_over, 200);
    assert_eq!(
        sim_over["outcome"],
        json!("accepted"),
        "S-SIM-004: exceeded limits must NOT flip outcome to rejected"
    );
    assert_eq!(sim_over["limits"][0]["verdict"], json!("exceeds"));
    assert_eq!(sim_over["limits"][1]["verdict"], json!("exceeds"));

    // 3. Disable rate limiting -> L2 is strictly "not-enforced" even with 0 balance.
    *mock.limits.lock().unwrap() = Some(SimulationLimitContext {
        max_request_size: Some(expected_l1_observed),
        enforce_rate_limiting: false,
        traffic_balance: TrafficBalanceSnapshot::default(),
    });
    let (s_off, _, sim_off) = simulate_raw(&svc, &base_cmd, None);
    assert_eq!(s_off, 200);
    assert_eq!(sim_off["limits"][0]["verdict"], json!("ok"));
    assert_eq!(
        sim_off["limits"][1]["verdict"],
        json!(LimitVerdict::NotEnforced.as_str())
    );

    // 4. `estimateTrafficCost.disabled = true` -> `cost: null` (`S-A5`, `K-07`).
    let mut disabled_cmd = base_cmd.clone();
    disabled_cmd["estimateTrafficCost"] = json!({
        "disabled": true,
        "expectedSignatures": []
    });
    let (s_dis, _, sim_dis) = simulate_raw(&svc, &disabled_cmd, None);
    assert_eq!(s_dis, 200);
    assert_eq!(sim_dis["outcome"], json!("accepted"));
    assert!(sim_dis["cost"].is_null());

    // 5. `K-07` invalid hints -> HTTP 400 AND `simulate_interpretation_calls` delta == 0!
    let calls_before = svc.observability.simulate_interpretation_calls();
    let mut missing_sigs = base_cmd.clone();
    missing_sigs["estimateTrafficCost"] = json!({ "disabled": false });
    let (st_ms, txt_ms, _) = simulate_raw(&svc, &missing_sigs, None);
    assert_eq!(st_ms, 400, "{txt_ms}");
    assert!(txt_ms.contains("estimateTrafficCost.expectedSignatures"));

    let mut unsupported_algo = base_cmd.clone();
    unsupported_algo["estimateTrafficCost"] = json!({
        "disabled": false,
        "expectedSignatures": ["SIGNING_ALGORITHM_SPEC_UNSPECIFIED"]
    });
    let (st_ua, _, body_ua) = simulate_raw(&svc, &unsupported_algo, None);
    assert_eq!(st_ua, 400, "{body_ua}");
    assert_eq!(body_ua["code"], json!("INVALID_FIELD"));

    let mut unsupported_mldsa = base_cmd.clone();
    unsupported_mldsa["estimateTrafficCost"] = json!({
        "disabled": false,
        "expectedSignatures": ["SIGNING_ALGORITHM_SPEC_ML_DSA_65"]
    });
    let (st_ml, _, body_ml) = simulate_raw(&svc, &unsupported_mldsa, None);
    assert_eq!(st_ml, 400, "{body_ml}");
    assert_eq!(body_ml["code"], json!("INVALID_FIELD"));

    assert_eq!(
        svc.observability.simulate_interpretation_calls() - calls_before,
        0,
        "K-07 invalid hints must be rejected before starting interpretation"
    );

    // 6. Unhosted submitter routing view -> HTTP 200 `rejected` with `NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT`.
    *mock.routing.lock().unwrap() = Some(vec![ProtocolRoutingView {
        synchronizer_id: sync,
        hosting: BTreeMap::new(),
        pending_serials: BTreeMap::new(),
    }]);
    let (st_rt, _, sim_rt) = simulate_raw(&svc, &base_cmd, None);
    assert_eq!(st_rt, 200, "{sim_rt}");
    assert_eq!(sim_rt["outcome"], json!("rejected"));
    assert_eq!(
        sim_rt["error"]["code"],
        json!("NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT")
    );
    assert_eq!(sim_rt["error"]["category"], json!(11));
}

/// `SM-10` (`S-A7`): Missing token (`401`), invalid JWT (`401`), non-admin user JWT (`403`, even
/// with `CanActAs` for Alice!), and malformed JSON body (`400`) MUST NOT start interpretation
/// (`simulate_interpretation_calls` delta == 0). Admin JWT succeeds and increments by exactly 1.
#[test]
fn sm10_admin_auth_enforced_before_interpretation() {
    let (svc, sync, parties) = setup_standalone_with_parties(&["alice", "bob"]);
    let (alice, bob) = (&parties[0], &parties[1]);

    // Create a non-admin user with explicit `CanActAs(alice)` right.
    let (u_st, u_resp) = post(
        &svc,
        "/v2/users",
        json!({
            "user": {
                "id": "alice_user",
                "primaryParty": alice,
                "isDeactivated": false,
                "metadata": { "resourceVersion": "", "annotations": {} },
                "identityProviderId": ""
            },
            "rights": [
                { "kind": { "CanActAs": { "value": { "party": alice } } } },
                { "kind": { "CanReadAs": { "value": { "party": bob } } } }
            ]
        }),
    );
    assert_eq!(u_st, 200, "create user: {u_resp}");

    // Grant `CanActAs(alice)` to `participant_admin` (`RT-021`: `ParticipantAdmin` alone does not
    // authorize impersonating parties on `POST /_simulate`).
    let (grant_st, grant_resp) = post(
        &svc,
        "/v2/users/participant_admin/rights",
        json!({
            "userId": "participant_admin",
            "rights": [
                { "kind": { "CanActAs": { "value": { "party": alice } } } }
            ]
        }),
    );
    assert_eq!(grant_st, 200, "grant admin actAs: {grant_resp}");

    let secret = "sim003-test-secret-key-32-bytes!";
    let mut cfg = AuthConfig::hmac(secret);
    cfg.max_lifetime_secs = i64::MAX / 4;
    svc.set_auth(cfg);

    let user_tok = hs256_jwt(
        secret,
        &json!({
            "sub": "alice_user",
            "scope": "daml_ledger_api",
            "exp": 4_102_444_800u64
        }),
    );
    let admin_tok = hs256_jwt(
        secret,
        &json!({
            "sub": "participant_admin",
            "scope": "daml_ledger_api",
            "exp": 4_102_444_800u64
        }),
    );

    let cmd = json!({
        "commandId": "sm10-auth-check",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": sync,
        "commands": [{
            "CreateCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "createArguments": {
                    "bank": alice,
                    "owner": alice,
                    "auditor": bob,
                    "assetSymbol": "USD",
                    "amount": "15.0"
                }
            }
        }]
    });

    let global_before = simulate_interpretation_calls();
    let svc_before = svc.observability.simulate_interpretation_calls();

    // 1. Missing token -> 401
    let (st_none, _, _) = simulate_raw(&svc, &cmd, None);
    assert_eq!(st_none, 401, "missing token must return 401");

    // 2. Malformed / bad-signature JWT -> 401
    let (st_bad, _, _) = simulate_raw(&svc, &cmd, Some("not.a.valid.jwt"));
    assert_eq!(st_bad, 401, "malformed token must return 401");

    // 3. Valid non-admin user token (even with CanActAs(alice)!) -> 403
    let (st_user, _, _) = simulate_raw(&svc, &cmd, Some(&user_tok));
    assert_eq!(st_user, 403, "non-admin user token must return 403");

    // 4. Admin token with malformed JSON body -> 400 (still before interpretation!)
    let mut bad_headers = HashMap::new();
    bad_headers.insert("authorization".to_string(), format!("Bearer {admin_tok}"));
    let bad_resp = dispatch_request(
        &svc,
        &HttpRequest {
            method: "POST".into(),
            path: "/_simulate".into(),
            query_params: HashMap::new(),
            headers: bad_headers,
            body: b"{not valid json".to_vec(),
        },
    );
    assert_eq!(bad_resp.status, 400);

    // Confirm ZERO interpretations were started on this service for all rejected calls (`S-A7`, `SM-10`).
    assert_eq!(
        svc.observability.simulate_interpretation_calls() - svc_before,
        0,
        "SM-10: per-service simulate_interpretation_calls delta must be 0 on 401/403/400"
    );

    // 5. Valid admin token -> 200 accepted and both per-service and global counters advance!
    let (st_ok, raw_ok, rep_ok) = simulate_raw(&svc, &cmd, Some(&admin_tok));
    assert_eq!(st_ok, 200, "admin token must succeed: {raw_ok}");
    assert_eq!(rep_ok["outcome"], json!("accepted"));
    assert_eq!(
        svc.observability.simulate_interpretation_calls() - svc_before,
        1
    );
    assert!(
        simulate_interpretation_calls() > global_before,
        "global simulate_interpretation_calls counter must increment on admitted admin simulate"
    );
}

#[cfg(feature = "protocol")]
mod protocol_tests {
    use super::*;
    use canton_participant::node::Node;
    use canton_proto::com::digitalasset::canton::protocol::v30::TrafficControlParameters;
    use canton_sequencer_server::synchronizer_state::parameters_transaction;
    use ledger_json_api::protocol::NodeCommitter;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    fn dar_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../contracts/target/sample-contract.dar")
    }

    struct LiveSync {
        url: String,
        config: canton_sequencer_server::SynchronizerConfig,
        connect: canton_sequencer_server::ConnectService,
        rt_handle: tokio::runtime::Handle,
        _dir: tempfile::TempDir,
    }

    impl LiveSync {
        fn start() -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind port");
            let addr = listener.local_addr().expect("local addr");
            drop(listener);
            let config = canton_sequencer_server::new_synchronizer_with_groups("sim3sync", "s3", 1);
            let connect =
                canton_sequencer_server::ConnectService::open(config.clone(), Some(dir.path()))
                    .expect("open connect service");
            let serve_config = config.clone();
            let serve_connect = connect.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .expect("tokio runtime");
                let _ = tx.send(rt.handle().clone());
                rt.block_on(canton_sequencer_server::serve_connect(
                    addr,
                    serve_config,
                    serve_connect,
                ))
                .expect("serve connect");
            });
            let rt_handle = rx.recv().expect("rt handle");
            for _ in 0..50 {
                if std::net::TcpStream::connect(addr).is_ok() {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            Self {
                url: format!("http://{addr}"),
                config,
                connect,
                rt_handle,
                _dir: dir,
            }
        }

        fn update_params_with_base(
            &self,
            max_request_size: Option<u32>,
            max_base_traffic_amount: u64,
            scaling: u32,
            base_event_cost: u64,
            enforce_rate_limiting: bool,
            free_confirmation_responses: bool,
        ) {
            let _enter = self.rt_handle.enter();
            let sequencer = self.connect.sequencer();
            let (serial, mut dyn_params) = sequencer.store().parameters().unwrap();
            if let Some(m) = max_request_size {
                dyn_params.max_request_size = m;
            }
            let mut accum_dur = dyn_params
                .confirmation_response_timeout
                .expect("default dynamic parameters carry a Duration");
            accum_dur.seconds = 600;
            accum_dur.nanos = 0;
            let mut window_dur = accum_dur;
            window_dur.seconds = 120;
            dyn_params.traffic_control = Some(TrafficControlParameters {
                max_base_traffic_amount,
                max_base_traffic_accumulation_duration: Some(accum_dur),
                read_vs_write_scaling_factor: scaling,
                set_balance_request_submission_window_size: Some(window_dur),
                enforce_rate_limiting,
                base_event_cost: Some(base_event_cost),
                free_confirmation_responses,
            });
            let tx = parameters_transaction(
                &self.config.keys,
                &self.config.synchronizer_uid(),
                serial + 1,
                dyn_params,
            );
            let outcomes = sequencer.sequence_topology(&[tx]);
            assert!(!outcomes.is_empty(), "parameters_transaction sequenced");
        }

        fn update_params(
            &self,
            max_request_size: Option<u32>,
            scaling: u32,
            base_event_cost: u64,
            enforce_rate_limiting: bool,
        ) {
            self.update_params_with_base(
                max_request_size,
                500_000,
                scaling,
                base_event_cost,
                enforce_rate_limiting,
                false,
            );
        }

        /// Counts non-`tick-` submission/confirmation-request `H` batches from `alpha` in the
        /// sequencer journal, excluding asynchronous `A` acknowledgements and `E` deliveries so
        /// `S-A1` 0-batch assertions are deterministic and non-flaky.
        fn alpha_submission_batch_count(&self) -> usize {
            std::fs::read_to_string(self._dir.path().join("journal"))
                .unwrap_or_default()
                .lines()
                .filter(|line| {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    parts.first() == Some(&"H")
                        && parts.get(2).is_some_and(|s| s.starts_with("PAR::alpha::"))
                        && parts.get(3).is_some_and(|e| *e != "-" && !e.is_empty())
                        && !line.contains("tick-")
                })
                .count()
        }
    }

    fn connect_participant(url: &str, name: &str) -> Arc<ExecutionService> {
        let node = Node::connect(url, name, &dar_path()).expect("participant joins");
        let svc = Arc::new(ExecutionService::new());
        svc.load_dar(&dar_path()).expect("load DAR");
        let committer = Arc::new(NodeCommitter::new(
            node,
            "sample-contract",
            Duration::from_secs(30),
        ));
        committer
            .show_remote_transactions_in(Arc::clone(&svc))
            .expect("show remote transactions");
        svc.set_committer(committer);
        svc
    }

    fn eventually(what: &str, mut ok: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while !ok() {
            assert!(Instant::now() < deadline, "timed out waiting for: {what}");
            thread::sleep(Duration::from_millis(100));
        }
    }

    /// `SM-09` (protocol mode): live sequencer with `τ` traffic control on + dynamic `max_request_size`:
    /// - `simulate` `cost` matches `prepare` `costEstimation` within Canton Zstd salt bound (`S-A5`, `C-A1`)
    /// - sequencer journal batch count increases by 0 during simulations (`S-A1`, `A5`)
    /// - lowering dynamic `max_request_size` causes `L1 == "exceeds"` while `outcome` stays `"accepted"`.
    #[test]
    fn sm09_protocol_live_traffic_cost_parity_zero_sequencer_batches_and_dynamic_l1() {
        let sync = LiveSync::start();
        let alpha = connect_participant(&sync.url, "alpha");
        let alice = alpha.protocol_party("alice").unwrap().unwrap();
        let (_, cs) = call(&alpha, "GET", "/v2/state/connected-synchronizers", vec![]);
        let sync_id = cs["connectedSynchronizers"][0]["synchronizerId"]
            .as_str()
            .unwrap()
            .to_string();

        // Enable traffic control (`τ ≠ ⊥`) on the live synchronizer.
        sync.update_params(None, 200, 7, true);

        let cmd = json!({
            "commandId": "sm09-proto-create",
            "userId": "participant_admin",
            "actAs": [alice],
            "synchronizerId": sync_id,
            "packageIdSelectionPreference": [],
            "commands": [{
                "CreateCommand": {
                    "templateId": "#sample-contract:AssetHolding:AssetHolding",
                    "createArguments": {
                        "bank": alice,
                        "owner": alice,
                        "auditor": alice,
                        "assetSymbol": "USD",
                        "amount": "42.0"
                    }
                }
            }]
        });

        // Wait until participant topology tracker observes `τ ≠ ⊥`.
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let (st, _, rep) = simulate_raw(&alpha, &cmd, None);
            if st == 200 && rep["cost"]["trafficControl"] == json!("on") {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for traffic control on; last_status={st} body={rep}"
            );
            thread::sleep(Duration::from_millis(100));
        }

        // Verify 0 submission/confirmation-request batches are emitted by 5 consecutive simulations (`S-A1`, `A5`).
        let batches_before = sync.alpha_submission_batch_count();
        let mut last_sim = Value::Null;
        for _ in 0..5 {
            let (st, raw, rep) = simulate_raw(&alpha, &cmd, None);
            assert_eq!(st, 200, "proto simulate: {raw}");
            assert_eq!(rep["outcome"], json!("accepted"));
            last_sim = rep;
        }
        assert_eq!(
            sync.alpha_submission_batch_count(),
            batches_before,
            "S-A1: POST /_simulate must emit 0 sequencer submission batches!"
        );

        // Compare with `prepare` costEstimation (`S-A5` within Canton Zstd salt bound).
        let (p_st, prep) = post(&alpha, "/v2/interactive-submission/prepare", cmd.clone());
        assert_eq!(p_st, 200, "proto prepare: {prep}");
        let sim_req = last_sim["cost"]["request"].as_u64().unwrap();
        let prep_req = prep["costEstimation"]["confirmationRequestTrafficCostEstimation"]
            .as_u64()
            .unwrap();
        let sim_resp = last_sim["cost"]["response"].as_u64().unwrap();
        let prep_resp = prep["costEstimation"]["confirmationResponseTrafficCostEstimation"]
            .as_u64()
            .unwrap();
        assert_eq!(sim_resp, prep_resp, "response cost must match exactly");
        let diff = sim_req.abs_diff(prep_req);
        let bound = (prep_req / 100).max(20);
        assert!(
            diff <= bound,
            "S-A5: sim_req={sim_req} vs prep_req={prep_req} (diff={diff} > bound={bound})"
        );
        assert_eq!(last_sim["limits"][0]["verdict"], json!("ok"));
        assert_eq!(last_sim["limits"][1]["verdict"], json!("ok"));

        // Lower dynamic `max_request_size` to 500 bytes -> `L1 == "exceeds"` while `outcome` stays `"accepted"`!
        sync.update_params(Some(500), 200, 7, true);
        eventually(
            "participant observes lowered max_request_size = 500",
            || {
                let (st, _, rep) = simulate_raw(&alpha, &cmd, None);
                st == 200
                    && rep["outcome"] == json!("accepted")
                    && rep["limits"][0]["limit"] == json!(500)
                    && rep["limits"][0]["verdict"] == json!("exceeds")
            },
        );
    }

    /// `S-SIM-004` `L-04` (`L-A3`) live protocol test:
    /// Draining participant base traffic via a real submission causes `POST /_simulate` to query the
    /// sequencer's live traffic balance (`GetTrafficStateForMember`), report `outcome == "accepted"`
    /// with `L2 == "exceeds"` and `limit < max_base_traffic_amount`, and matches real submission
    /// rejection with HTTP `400` `SEQUENCER_NOT_ENOUGH_TRAFFIC_CREDIT`.
    #[test]
    fn sm09_protocol_l04_exhausted_traffic_predicts_l2_exceeds_and_submit_rejects() {
        let sync = LiveSync::start();
        let alpha = connect_participant(&sync.url, "alpha");
        let alice = alpha.protocol_party("alice").unwrap().unwrap();
        let (_, cs) = call(&alpha, "GET", "/v2/state/connected-synchronizers", vec![]);
        let sync_id = cs["connectedSynchronizers"][0]["synchronizerId"]
            .as_str()
            .unwrap()
            .to_string();

        let mk_cmd = |cmd_id: &str| {
            json!({
                "commandId": cmd_id,
                "userId": "participant_admin",
                "actAs": [alice],
                "synchronizerId": sync_id,
                "packageIdSelectionPreference": [],
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "createArguments": {
                            "bank": alice,
                            "owner": alice,
                            "auditor": alice,
                            "assetSymbol": "USD",
                            "amount": "42.0"
                        }
                    }
                }]
            })
        };

        // 1. Measure one create's traffic cost with generous base budget (free_confirmation_responses = true
        // so the first submission spends exactly its request cost and leaves a predictable remainder).
        sync.update_params_with_base(None, 500_000, 200, 7, true, true);
        let probe_cmd = mk_cmd("l04-probe");
        let mut single_cost = 0u64;
        eventually(
            "participant observes traffic control for L-04 probe",
            || {
                let (st, _, rep) = simulate_raw(&alpha, &probe_cmd, None);
                if st == 200 && rep["cost"]["trafficControl"] == json!("on") {
                    single_cost = rep["cost"]["total"].as_u64().unwrap_or(0);
                    return single_cost > 0;
                }
                false
            },
        );

        // 2. Set tight `max_base_traffic_amount` = single_cost + 500 (enough for 1 create, NOT 2).
        let tight_base = single_cost + 500;
        sync.update_params_with_base(None, tight_base, 200, 7, true, true);
        eventually("participant observes tight max_base_traffic_amount", || {
            let (st, _, rep) = simulate_raw(&alpha, &probe_cmd, None);
            st == 200
                && rep["limits"][1]["id"] == json!("L2")
                && rep["limits"][1]["limit"].as_u64() == Some(tight_base)
                && rep["limits"][1]["verdict"] == json!("ok")
        });

        // 3. Submit 1 real create -> succeeds and drains base traffic remainder below `single_cost`!
        let (st1, resp1) = post(
            &alpha,
            "/v2/commands/submit-and-wait",
            mk_cmd("l04-drain-1"),
        );
        assert_eq!(
            st1, 200,
            "first create within tight base must succeed: {resp1}"
        );

        // 4. Immediately simulate a second create -> MUST report `outcome == "accepted"`,
        // `L2 == "exceeds"`, and live drained `limit < tight_base`!
        let second_cmd = mk_cmd("l04-second-over-limit");
        let (sim_st, sim_raw, sim_rep) = simulate_raw(&alpha, &second_cmd, None);
        assert_eq!(sim_st, 200, "L-04 simulate failed: {sim_raw}");
        assert_eq!(
            sim_rep["outcome"],
            json!("accepted"),
            "S-SIM-004: exceeded L2 must keep outcome == accepted"
        );
        let l2 = &sim_rep["limits"][1];
        assert_eq!(l2["id"], json!("L2"));
        assert_eq!(
            l2["verdict"],
            json!("exceeds"),
            "L-04: drained traffic balance must report L2 exceeds: {sim_rep}"
        );
        let drained_limit = l2["limit"].as_u64().unwrap();
        let observed_cost = l2["observed"].as_u64().unwrap();
        assert!(
            drained_limit < tight_base,
            "L-04: live sequencer balance ({drained_limit}) must be strictly less than max_base_traffic_amount ({tight_base})"
        );
        assert!(
            observed_cost > drained_limit,
            "L-04: observed cost ({observed_cost}) must exceed live balance ({drained_limit})"
        );

        // 5. Real submission of that exact command MUST be rejected with HTTP 400 `SEQUENCER_NOT_ENOUGH_TRAFFIC_CREDIT`!
        let (sub_st, sub_resp) = post(&alpha, "/v2/commands/submit-and-wait", second_cmd);
        assert_eq!(
            sub_st, 400,
            "L-04: real submission with exhausted traffic must fail with HTTP 400: {sub_resp}"
        );
        assert_eq!(
            sub_resp["code"],
            json!("SEQUENCER_NOT_ENOUGH_TRAFFIC_CREDIT"),
            "L-04 / L-A3: expected SEQUENCER_NOT_ENOUGH_TRAFFIC_CREDIT, got {sub_resp}"
        );
    }
}
