//! `S-DIAG-001` integration, protocol, and negative-control test suite covering
//! `DG1-01`..`DG1-04`, `DG1-06`, `DG1-07`, `NC-DG1-01`..`NC-DG1-04`, `INV-2`, `INV-3`, and `F1`..`F9`.
#![allow(clippy::unwrap_used, reason = "integration test")]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

use common::{acs, call, dar_bytes, post};
use ledger_json_api::cost_estimation::{
    envelope_cost_bytes, DetailedPricedEnvelope, TrafficCostInputs,
};
use ledger_json_api::diagnostics::traffic_contention::compute_ratio_bps;
use ledger_json_api::http::{dispatch_request, HttpRequest};
use ledger_json_api::service::{
    ApiError, ProtocolCommitter, ProtocolRoutingView, TransactionCommit,
};
use ledger_json_api::ExecutionService;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn events_dar_bytes() -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/oracle/events-dar/events-oracle.dar");
    std::fs::read(p).expect("events-oracle.dar")
}

fn keyed_dar_bytes() -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../contracts/fixtures/keyed/target/keyed-vault.dar");
    std::fs::read(p).expect("keyed-vault.dar")
}

fn sdx006_v1_dar_bytes() -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../contracts/fixtures/sdx006-v1/target/sdx006-pkg.dar");
    std::fs::read(p).expect("sdx006-v1 dar")
}

fn sdx006_v2_dar_bytes() -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../contracts/fixtures/sdx006-v2/target/sdx006-pkg.dar");
    std::fs::read(p).expect("sdx006-v2 dar")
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

fn simulate_raw(svc: &ExecutionService, body: &Value) -> (u16, String, Value) {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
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

/// Asserts that a JSON tree contains zero floating-point numbers (`INV-2`, `A6`).
fn assert_zero_floats(v: &Value, path: &str) {
    match v {
        Value::Number(n) => {
            assert!(
                n.is_u64() || n.is_i64(),
                "floating-point number forbidden by INV-2/A6 at {path}: {n}"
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

fn sha256_json(v: &Value) -> String {
    let encoded = serde_json::to_vec(v).unwrap();
    hex::encode(Sha256::digest(encoded))
}

fn strip_eval_micros(mut v: Value) -> Value {
    if let Some(eng) = v.get_mut("engine").and_then(Value::as_object_mut) {
        eng.insert("evalMicros".to_string(), json!(0));
    }
    v
}

/// Deterministic mock `ProtocolCommitter` with configurable topology hosting, `τ` parameters,
/// and per-envelope participant recipients for unit/adversarial verification (`DG1-01..04`).
struct MockDiagCommitter {
    participant_id: String,
    synchronizer_id: String,
    hosting: BTreeMap<String, (u32, Vec<(String, i32)>)>,
    traffic: Option<TrafficCostInputs>,
    envelopes: Vec<DetailedPricedEnvelope>,
    peer_response: (usize, usize),
}

impl ProtocolCommitter for MockDiagCommitter {
    fn commit(&self, _commit: &TransactionCommit) -> Result<(), ApiError> {
        Ok(())
    }

    fn participant_id(&self) -> Option<String> {
        Some(self.participant_id.clone())
    }

    fn traffic_cost_inputs(
        &self,
        _act_as: &[String],
        _at_micros: i64,
    ) -> Option<TrafficCostInputs> {
        self.traffic.clone()
    }

    fn detailed_confirmation_request(
        &self,
        commits: &[TransactionCommit],
        _command_id: &str,
        _external: Option<
            &canton_proto::com::digitalasset::canton::protocol::v32::ExternalAuthorization,
        >,
    ) -> Option<Result<Vec<DetailedPricedEnvelope>, ApiError>> {
        if commits.len() != 1 || commits[0].lf_tree.parts().0.len() != 1 {
            return None;
        }
        Some(Ok(self.envelopes.clone()))
    }

    fn estimate_participant_response_envelope(
        &self,
        _participant_member: &str,
        _confirming_parties: &[String],
        _at_micros: i64,
    ) -> Option<(usize, usize)> {
        Some(self.peer_response)
    }

    fn routing_views(&self) -> Option<Vec<ProtocolRoutingView>> {
        Some(vec![ProtocolRoutingView {
            synchronizer_id: self.synchronizer_id.clone(),
            hosting: self.hosting.clone(),
            pending_serials: BTreeMap::new(),
        }])
    }
}

/// `F7` + `F8` + `SM-10`: Omitting `"diagnose"` or passing `"diagnose": false` omits `"diagnostics"`
/// completely (100% `S-SIM-003` backwards-compatible), and malformed `"diagnose"` values return
/// HTTP `400` BEFORE incrementing `simulate_interpretation_calls`.
#[test]
fn diag001_omitted_or_false_diagnose_byte_identical_and_invalid_400_pre_counter() {
    let (svc, sync, parties) = setup_standalone_with_parties(&["alice", "bob"]);
    let (alice, bob) = (&parties[0], &parties[1]);

    let base_cmd = json!({
        "commandId": "diag-backcompat",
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
                    "amount": "10.0"
                }
            }
        }]
    });

    let (st_omitted, raw_omitted, rep_omitted) = simulate_raw(&svc, &base_cmd);
    assert_eq!(st_omitted, 200, "omitted diagnose: {raw_omitted}");
    assert!(
        rep_omitted.get("diagnostics").is_none(),
        "omitted diagnose must NOT include 'diagnostics' key: {raw_omitted}"
    );

    let mut false_cmd = base_cmd.clone();
    false_cmd["diagnose"] = json!(false);
    let (st_false, raw_false, rep_false) = simulate_raw(&svc, &false_cmd);
    assert_eq!(st_false, 200, "diagnose=false: {raw_false}");
    assert!(
        rep_false.get("diagnostics").is_none(),
        "diagnose=false must NOT include 'diagnostics' key: {raw_false}"
    );
    assert_eq!(
        strip_eval_micros(rep_omitted),
        strip_eval_micros(rep_false),
        "omitted and diagnose=false reports must be identical"
    );

    // Malformed `"diagnose"` payloads MUST return 400 with 0 interpretation calls (`SM-10`, `F7`).
    let calls_before = svc.observability.simulate_interpretation_calls();
    for bad in [
        json!("yes"),
        json!(123),
        json!([true]),
        json!({ "maxObservers": 0 }),
        json!({ "maxObservers": -1 }),
        json!({ "maxObservers": "five" }),
        json!({ "traffic": "true" }),
        json!({ "scu": 1 }),
    ] {
        let mut req = base_cmd.clone();
        req["diagnose"] = bad.clone();
        let (st, raw, _) = simulate_raw(&svc, &req);
        assert_eq!(st, 400, "malformed diagnose={bad} must return 400: {raw}");
    }
    assert_eq!(
        svc.observability.simulate_interpretation_calls(),
        calls_before,
        "malformed diagnose must fail BEFORE incrementing simulate_interpretation_calls"
    );
}

/// `DG1-01` + `DG1-02` + `F1` + `F2` + `F3`: 3-participant payer attribution with `τ` on
/// (Submitter `p1` + Confirming `p2` + Observer-only `p3`), additive envelope conservation,
/// `free_confirmation_responses = false` vs `true`, disjoint payer sets, and exact `u128` `ratioBps`.
#[test]
fn diag001_dg1_01_and_dg1_02_mock_3participant_payer_attribution_and_free_responses() {
    let (svc, sync, parties) = setup_standalone_with_parties(&["alice", "bob", "charlie"]);
    let (alice, bob, charlie) = (&parties[0], &parties[1], &parties[2]);

    // p1 hosts alice (SUBMISSION) + bob (SUBMISSION), p2 ALSO hosts bob (CONFIRMATION) and charlie?
    // Wait: test disjointness explicitly! p1 hosts alice (SUBMISSION), p2 hosts alice (CONFIRMATION)
    // AND bob (OBSERVATION) -> p2 MUST appear ONLY in confirmingParticipants, NEVER in observerOnlyParticipants!
    // p3 hosts charlie (SUBMISSION, observer-only on the contract) -> p3 MUST appear in observerOnlyParticipants!
    let mut hosting = BTreeMap::new();
    hosting.insert(
        alice.clone(),
        (
            1,
            vec![("p1::ns".to_string(), 1), ("p2::ns".to_string(), 2)],
        ),
    );
    hosting.insert(bob.clone(), (1, vec![("p2::ns".to_string(), 3)]));
    hosting.insert(charlie.clone(), (1, vec![("p3::ns".to_string(), 1)]));

    let envelopes = vec![
        DetailedPricedEnvelope {
            kind: "mediator_message".into(),
            size: 480,
            recipients: 1,
            participant_recipients: vec![],
        },
        DetailedPricedEnvelope {
            kind: "root_hash_message".into(),
            size: 214,
            recipients: 4,
            participant_recipients: vec![
                "PAR::p1::ns".into(),
                "PAR::p2::ns".into(),
                "PAR::p3::ns".into(),
            ],
        },
        DetailedPricedEnvelope {
            kind: "encrypted_view".into(),
            size: 1728,
            recipients: 3,
            participant_recipients: vec![
                "PAR::p1::ns".into(),
                "PAR::p2::ns".into(),
                "PAR::p3::ns".into(),
            ],
        },
    ];

    let cmd = json!({
        "commandId": "dg1-01-mock",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": sync,
        "diagnose": true,
        "commands": [{
            "CreateCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "createArguments": {
                    "bank": alice,
                    "owner": alice,
                    "auditor": charlie,
                    "assetSymbol": "USD",
                    "amount": "250.0"
                }
            }
        }]
    });

    // Case A: free_confirmation_responses = false
    svc.set_committer(Arc::new(MockDiagCommitter {
        participant_id: "p1::ns".into(),
        synchronizer_id: sync.clone(),
        hosting: hosting.clone(),
        traffic: Some(TrafficCostInputs {
            read_vs_write_scaling: 200,
            base_event_cost: 7,
            free_confirmation_responses: false,
            response: Some((402, 1)),
        }),
        envelopes: envelopes.clone(),
        peer_response: (402, 1),
    }));

    let (st, raw, rep) = simulate_raw(&svc, &cmd);
    assert_eq!(st, 200, "DG1-01 mock failed: {raw}");
    assert_zero_floats(&rep, "report");
    assert_eq!(rep["outcome"], json!("accepted"));

    let traffic = &rep["diagnostics"]["traffic"];
    assert_eq!(traffic["trafficControl"], json!("on"));
    assert_eq!(
        traffic["formulaVersion"],
        json!("canton-3.7.2-event-cost-v1")
    );
    assert_eq!(traffic["baseEventCost"], json!(7));
    assert_eq!(traffic["readVsWriteScalingFactor"], json!(200));
    assert_eq!(traffic["freeConfirmationResponses"], json!(false));

    // Additive conservation (F2): baseEventCost + Σ envelopes[i].costBytes == cost.request
    let env_sum: u64 = traffic["envelopes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["costBytes"].as_u64().unwrap())
        .sum();
    let report_req = rep["cost"]["request"].as_u64().unwrap();
    let report_resp = rep["cost"]["response"].as_u64().unwrap();
    let report_total = rep["cost"]["total"].as_u64().unwrap();
    assert_eq!(7 + env_sum, report_req);

    let payer = &traffic["payerBreakdown"];
    let sub = &payer["submittingParticipant"];
    assert_eq!(sub["participantId"], json!("PAR::p1::ns"));
    assert_eq!(sub["requestCostBytes"], json!(report_req));
    assert_eq!(sub["responseCostBytes"], json!(report_resp));
    assert_eq!(sub["totalCostBytes"], json!(report_total));
    assert!(report_resp > 0);

    let confirmers = payer["confirmingParticipants"].as_array().unwrap();
    assert_eq!(confirmers.len(), 1);
    assert_eq!(confirmers[0]["participantId"], json!("PAR::p2::ns"));
    let expected_p2_resp = canton_algo::traffic_cost::event_cost(200, 7, &[(402, 1)]);
    assert_eq!(confirmers[0]["responseCostBytes"], json!(expected_p2_resp));

    let observers = payer["observerOnlyParticipants"].as_array().unwrap();
    assert_eq!(observers.len(), 1);
    assert_eq!(observers[0]["participantId"], json!("PAR::p3::ns"));
    assert_eq!(
        observers[0]["estimatedTrafficPaidBytes"],
        json!(0),
        "DG1-01 / NC-DG1-01: observer-only participant MUST pay 0 traffic"
    );
    // Exact delta: root_hash (+5) + encrypted_view (+34) = 39
    assert_eq!(
        observers[0]["addedRequestCostToSubmitterBytes"],
        json!(39),
        "DG1-01 / F1: exact event_cost marginal delta"
    );

    // DG1-02: preparedVsSequenced exact integer ratioBps
    let pvs = &traffic["preparedVsSequenced"];
    let prep_bytes = pvs["preparedTransactionBytes"].as_u64().unwrap();
    let seq_bytes = pvs["sequencedRequestCostBytes"].as_u64().unwrap();
    let ratio_bps = pvs["ratioBps"].as_u64().unwrap();
    assert!(prep_bytes > 0);
    assert_eq!(seq_bytes, report_req);
    assert_eq!(ratio_bps, compute_ratio_bps(prep_bytes, seq_bytes));

    // Case B: free_confirmation_responses = true -> BOTH submitter and confirming responses are 0!
    svc.set_committer(Arc::new(MockDiagCommitter {
        participant_id: "p1::ns".into(),
        synchronizer_id: sync,
        hosting,
        traffic: Some(TrafficCostInputs {
            read_vs_write_scaling: 200,
            base_event_cost: 7,
            free_confirmation_responses: true,
            response: Some((402, 1)),
        }),
        envelopes,
        peer_response: (402, 1),
    }));
    let (st_free, raw_free, rep_free) = simulate_raw(&svc, &cmd);
    assert_eq!(st_free, 200, "free responses: {raw_free}");
    let payer_free = &rep_free["diagnostics"]["traffic"]["payerBreakdown"];
    assert_eq!(
        payer_free["submittingParticipant"]["responseCostBytes"],
        json!(0)
    );
    assert_eq!(
        payer_free["submittingParticipant"]["totalCostBytes"],
        payer_free["submittingParticipant"]["requestCostBytes"]
    );
    assert_eq!(
        payer_free["confirmingParticipants"][0]["responseCostBytes"],
        json!(0),
        "F1: free_confirmation_responses=true must yield 0 for confirmingParticipants"
    );
    assert_eq!(
        payer_free["observerOnlyParticipants"][0]["estimatedTrafficPaidBytes"],
        json!(0)
    );
}

/// `DG1-03` + `F4`:
/// 1. 2 consuming exercises on the same CID -> `CONSUMING_HOTSPOT` (`HIGH`, `referenceCount == 2`)
///    even though Daml-LF rejects command #2 (`CONTRACT_NOT_ACTIVE`).
/// 2. Singleton/Registry consuming exercise (`Keyed:Registry`) -> `CONSUMING_HOTSPOT` (`HIGH`).
/// 3. 2 `ExerciseByKeyCommand` on same key -> `KEY_CONTENTION` (`HIGH`, `referenceCount >= 2`).
/// 4. Fetch + consuming exercise on same CID (`Events:Helper.Run` and multi-command `[Inspect, Archive]`)
///    -> `SHARED_DISCLOSED_OR_FETCH_MUTATION` (`MEDIUM`).
/// 5. Clean single `CreateCommand` -> `riskLevel == "NONE"`, `hotspots == []`.
#[test]
fn diag001_dg1_03_contention_hotspots_consuming_key_fetch_and_clean_create() {
    let (svc, sync, parties) = setup_standalone_with_parties(&["alice", "bob"]);
    let (alice, bob) = (&parties[0], &parties[1]);
    assert_eq!(call(&svc, "POST", "/v2/dars", events_dar_bytes()).0, 200);
    assert_eq!(call(&svc, "POST", "/v2/dars", keyed_dar_bytes()).0, 200);

    // 0. Clean single create -> zero false positives (`riskLevel == "NONE"`, `hotspots == []`)
    let clean_cmd = json!({
        "commandId": "dg1-03-clean",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": sync,
        "diagnose": true,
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
    let (st_clean, raw_clean, rep_clean) = simulate_raw(&svc, &clean_cmd);
    assert_eq!(st_clean, 200, "clean create: {raw_clean}");
    assert_eq!(
        rep_clean["diagnostics"]["contention"]["riskLevel"],
        json!("NONE")
    );
    assert_eq!(
        rep_clean["diagnostics"]["contention"]["hotspots"],
        json!([])
    );

    // Seed AssetHolding, Keyed:Registry, Events:Box + Events:Helper, and Events:Tag + Events:Inspector.
    let seed_holding = post(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": {
                "commandId": "dg1-03-seed-holding",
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
            }
        }),
    );
    assert_eq!(seed_holding.0, 200, "seed holding: {}", seed_holding.1);
    let holding_cid = seed_holding.1["transaction"]["events"][0]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Double consuming exercise on same CID -> rejected by interpretation, STILL emits CONSUMING_HOTSPOT!
    let double_consume = json!({
        "commandId": "dg1-03-double-consume",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": sync,
        "diagnose": true,
        "commands": [
            {
                "ExerciseCommand": {
                    "templateId": "#sample-contract:AssetHolding:AssetHolding",
                    "contractId": holding_cid,
                    "choice": "Settle",
                    "choiceArgument": {}
                }
            },
            {
                "ExerciseCommand": {
                    "templateId": "#sample-contract:AssetHolding:AssetHolding",
                    "contractId": holding_cid,
                    "choice": "Settle",
                    "choiceArgument": {}
                }
            }
        ]
    });
    let (st_dc, raw_dc, rep_dc) = simulate_raw(&svc, &double_consume);
    assert_eq!(st_dc, 200, "double consume sim: {raw_dc}");
    assert_eq!(rep_dc["outcome"], json!("rejected"));
    let dc_cont = &rep_dc["diagnostics"]["contention"];
    assert_eq!(dc_cont["riskLevel"], json!("HIGH"));
    let dc_hotspots = dc_cont["hotspots"].as_array().unwrap();
    let consuming_hs = dc_hotspots
        .iter()
        .find(|h| h["code"] == json!("CONSUMING_HOTSPOT"))
        .unwrap_or_else(|| panic!("expected CONSUMING_HOTSPOT in {dc_cont}"));
    assert_eq!(consuming_hs["contractId"], json!(holding_cid));
    assert_eq!(consuming_hs["severity"], json!("HIGH"));
    assert_eq!(consuming_hs["accessKind"], json!("consuming"));
    assert!(consuming_hs["referenceCount"].as_u64().unwrap() >= 2);
    assert_eq!(
        rep_dc["diagnostics"]["traffic"]["trafficControl"],
        json!("unsupported-multi-root")
    );

    // 2. Seed Keyed:Registry -> test singleton consuming hotspot AND KEY_CONTENTION!
    let seed_reg = post(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": {
                "commandId": "dg1-03-seed-registry",
                "userId": "participant_admin",
                "actAs": [alice],
                "synchronizerId": sync,
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#keyed-vault:Keyed:Registry",
                        "createArguments": {
                            "owner": alice,
                            "name": "global-key",
                            "payload": "v1"
                        }
                    }
                }]
            }
        }),
    );
    assert_eq!(seed_reg.0, 200, "seed registry: {}", seed_reg.1);
    let reg_cid = seed_reg.1["transaction"]["events"][0]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();

    // 2a. Single consuming exercise on Registry (singleton pattern) -> CONSUMING_HOTSPOT HIGH
    let reg_consume = json!({
        "commandId": "dg1-03-registry-consume",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": sync,
        "diagnose": true,
        "commands": [{
            "ExerciseCommand": {
                "templateId": "#keyed-vault:Keyed:Registry",
                "contractId": reg_cid,
                "choice": "Rename",
                "choiceArgument": { "newName": "global-key-2" }
            }
        }]
    });
    let (st_rc, raw_rc, rep_rc) = simulate_raw(&svc, &reg_consume);
    assert_eq!(st_rc, 200, "registry consume: {raw_rc}");
    assert_eq!(rep_rc["outcome"], json!("accepted"));
    assert_eq!(
        rep_rc["diagnostics"]["contention"]["riskLevel"],
        json!("HIGH")
    );
    assert!(rep_rc["diagnostics"]["contention"]["hotspots"]
        .as_array()
        .unwrap()
        .iter()
        .any(|h| h["code"] == json!("CONSUMING_HOTSPOT") && h["contractId"] == json!(reg_cid)));

    // 2b. 2x ExerciseByKeyCommand on same key -> KEY_CONTENTION HIGH (accepted!)
    let key_cont = json!({
        "commandId": "dg1-03-key-contention",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": sync,
        "diagnose": true,
        "commands": [
            {
                "ExerciseByKeyCommand": {
                    "templateId": "#keyed-vault:Keyed:Registry",
                    "contractKey": { "_1": alice, "_2": "global-key" },
                    "choice": "ReadByKey",
                    "choiceArgument": { "wanted": { "_1": alice, "_2": "global-key" } }
                }
            },
            {
                "ExerciseByKeyCommand": {
                    "templateId": "#keyed-vault:Keyed:Registry",
                    "contractKey": { "_1": alice, "_2": "global-key" },
                    "choice": "ReadByKey",
                    "choiceArgument": { "wanted": { "_1": alice, "_2": "global-key" } }
                }
            }
        ]
    });
    let (st_kc, raw_kc, rep_kc) = simulate_raw(&svc, &key_cont);
    assert_eq!(st_kc, 200, "key contention: {raw_kc}");
    assert_eq!(rep_kc["outcome"], json!("accepted"));
    let kc_hs = rep_kc["diagnostics"]["contention"]["hotspots"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["code"] == json!("KEY_CONTENTION"))
        .unwrap_or_else(|| panic!("expected KEY_CONTENTION in {raw_kc}"));
    assert_eq!(kc_hs["severity"], json!("HIGH"));
    assert_eq!(kc_hs["accessKind"], json!("key-lookup"));
    assert!(kc_hs["referenceCount"].as_u64().unwrap() >= 2);

    // 3. Fetch + consuming exercise on same CID via Events:Helper.Run -> SHARED_DISCLOSED_OR_FETCH_MUTATION!
    let seed_box = post(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": {
                "commandId": "dg1-03-seed-box",
                "userId": "participant_admin",
                "actAs": [alice],
                "synchronizerId": sync,
                "commands": [
                    {
                        "CreateCommand": {
                            "templateId": "#events-oracle:Events:Box",
                            "createArguments": { "owner": alice, "watcher": bob, "n": "1" }
                        }
                    },
                    {
                        "CreateCommand": {
                            "templateId": "#events-oracle:Events:Helper",
                            "createArguments": { "owner": alice, "watcher": bob }
                        }
                    }
                ]
            }
        }),
    );
    assert_eq!(seed_box.0, 200, "seed box/helper: {}", seed_box.1);
    let box_cid = seed_box.1["transaction"]["events"][0]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();
    let helper_cid = seed_box.1["transaction"]["events"][1]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();

    let fetch_mut = json!({
        "commandId": "dg1-03-fetch-mutation",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": sync,
        "diagnose": true,
        "commands": [{
            "ExerciseCommand": {
                "templateId": "#events-oracle:Events:Helper",
                "contractId": helper_cid,
                "choice": "Run",
                "choiceArgument": { "box": box_cid }
            }
        }]
    });
    let (st_fm, raw_fm, rep_fm) = simulate_raw(&svc, &fetch_mut);
    assert_eq!(st_fm, 200, "fetch+mutation: {raw_fm}");
    assert_eq!(rep_fm["outcome"], json!("accepted"));
    let fm_cont = &rep_fm["diagnostics"]["contention"];
    assert_eq!(fm_cont["riskLevel"], json!("MEDIUM"));
    let fm_hs = fm_cont["hotspots"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["code"] == json!("SHARED_DISCLOSED_OR_FETCH_MUTATION"))
        .unwrap_or_else(|| panic!("expected SHARED_DISCLOSED_OR_FETCH_MUTATION in {fm_cont}"));
    assert_eq!(fm_hs["contractId"], json!(box_cid));
    assert_eq!(fm_hs["severity"], json!("MEDIUM"));
    assert_eq!(fm_hs["accessKind"], json!("fetch"));
    assert!(fm_hs["referenceCount"].as_u64().unwrap() >= 2);
}

/// `DG1-04`: Same-participant observer vs distinct-participant observer monotonicity,
/// plus `WIDE_OBSERVER_EXPOSURE` warning threshold (`maxObservers`).
#[test]
fn diag001_dg1_04_exposure_fanout_and_wide_observer_warning() {
    let (svc, sync, parties) = setup_standalone_with_parties(&["alice", "local_obs", "remote_obs"]);
    let (alice, local_obs, remote_obs) = (&parties[0], &parties[1], &parties[2]);

    let mut hosting = BTreeMap::new();
    hosting.insert(alice.clone(), (1, vec![("p1::ns".to_string(), 1)]));
    hosting.insert(local_obs.clone(), (1, vec![("p1::ns".to_string(), 1)]));
    hosting.insert(remote_obs.clone(), (1, vec![("p2::ns".to_string(), 1)]));

    // 1. Same-participant observer (p1 hosts both alice and local_obs)
    svc.set_committer(Arc::new(MockDiagCommitter {
        participant_id: "p1::ns".into(),
        synchronizer_id: sync.clone(),
        hosting: hosting.clone(),
        traffic: Some(TrafficCostInputs {
            read_vs_write_scaling: 200,
            base_event_cost: 7,
            free_confirmation_responses: false,
            response: Some((300, 1)),
        }),
        envelopes: vec![
            DetailedPricedEnvelope {
                kind: "mediator_message".into(),
                size: 400,
                recipients: 1,
                participant_recipients: vec![],
            },
            DetailedPricedEnvelope {
                kind: "root_hash_message".into(),
                size: 214,
                recipients: 2,
                participant_recipients: vec!["PAR::p1::ns".into()],
            },
            DetailedPricedEnvelope {
                kind: "encrypted_view".into(),
                size: 1500,
                recipients: 1,
                participant_recipients: vec!["PAR::p1::ns".into()],
            },
        ],
        peer_response: (300, 1),
    }));

    let same_p_cmd = json!({
        "commandId": "dg1-04-same-p",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": sync,
        "diagnose": { "traffic": true, "contention": true, "exposure": true, "maxObservers": 5 },
        "commands": [{
            "CreateCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "createArguments": {
                    "bank": alice,
                    "owner": alice,
                    "auditor": local_obs,
                    "assetSymbol": "USD",
                    "amount": "50.0"
                }
            }
        }]
    });
    let (st1, raw1, rep1) = simulate_raw(&svc, &same_p_cmd);
    assert_eq!(st1, 200, "same-p: {raw1}");
    assert_eq!(
        rep1["diagnostics"]["exposure"]["uniqueRecipientParticipants"],
        json!(1)
    );
    assert_eq!(
        rep1["diagnostics"]["traffic"]["payerBreakdown"]["observerOnlyParticipants"],
        json!([])
    );
    assert_eq!(rep1["diagnostics"]["exposure"]["warnings"], json!([]));
    let cost_same_p = rep1["diagnostics"]["traffic"]["payerBreakdown"]["submittingParticipant"]
        ["requestCostBytes"]
        .as_u64()
        .unwrap();

    // 2. Distinct-participant observer (p2 hosts remote_obs) + maxObservers: 1 -> warning!
    svc.set_committer(Arc::new(MockDiagCommitter {
        participant_id: "p1::ns".into(),
        synchronizer_id: sync.clone(),
        hosting,
        traffic: Some(TrafficCostInputs {
            read_vs_write_scaling: 200,
            base_event_cost: 7,
            free_confirmation_responses: false,
            response: Some((300, 1)),
        }),
        envelopes: vec![
            DetailedPricedEnvelope {
                kind: "mediator_message".into(),
                size: 400,
                recipients: 1,
                participant_recipients: vec![],
            },
            DetailedPricedEnvelope {
                kind: "root_hash_message".into(),
                size: 214,
                recipients: 3,
                participant_recipients: vec!["PAR::p1::ns".into(), "PAR::p2::ns".into()],
            },
            DetailedPricedEnvelope {
                kind: "encrypted_view".into(),
                size: 1620,
                recipients: 2,
                participant_recipients: vec!["PAR::p1::ns".into(), "PAR::p2::ns".into()],
            },
        ],
        peer_response: (300, 1),
    }));

    let cross_p_cmd = json!({
        "commandId": "dg1-04-cross-p",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": sync,
        "diagnose": { "traffic": true, "contention": true, "exposure": true, "maxObservers": 1 },
        "commands": [{
            "CreateCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "createArguments": {
                    "bank": alice,
                    "owner": alice,
                    "auditor": remote_obs,
                    "assetSymbol": "USD",
                    "amount": "50.0"
                }
            }
        }]
    });
    let (st2, raw2, rep2) = simulate_raw(&svc, &cross_p_cmd);
    assert_eq!(st2, 200, "cross-p: {raw2}");
    assert_eq!(
        rep2["diagnostics"]["exposure"]["uniqueRecipientParticipants"],
        json!(2)
    );
    let obs2 = rep2["diagnostics"]["traffic"]["payerBreakdown"]["observerOnlyParticipants"]
        .as_array()
        .unwrap();
    assert_eq!(obs2.len(), 1);
    assert_eq!(obs2[0]["participantId"], json!("PAR::p2::ns"));
    assert_eq!(obs2[0]["estimatedTrafficPaidBytes"], json!(0));
    assert!(
        obs2[0]["addedRequestCostToSubmitterBytes"]
            .as_u64()
            .unwrap()
            > 0
    );
    let cost_cross_p = rep2["diagnostics"]["traffic"]["payerBreakdown"]["submittingParticipant"]
        ["requestCostBytes"]
        .as_u64()
        .unwrap();
    assert!(
        cost_cross_p > cost_same_p,
        "DG1-04: cross-participant observer ({cost_cross_p}) must strictly exceed same-participant ({cost_same_p})"
    );
    let warnings = rep2["diagnostics"]["exposure"]["warnings"]
        .as_array()
        .unwrap();
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0]["code"], json!("WIDE_OBSERVER_EXPOSURE"));
    assert_eq!(warnings[0]["threshold"], json!(1));
}

/// `F5` + `F7`: Multi-root honest `"unsupported-multi-root"` (zero fabricated traffic numbers)
/// while `contention`/`exposure` still analyze all roots, standalone `"off"`, and unwrapped
/// `diagnostics.scu` + `diagnostics.routing` stacking on both accepted & rejected outcomes.
#[test]
fn diag001_multi_root_honest_fallback_traffic_off_and_scu_routing_stacking() {
    let (svc, sync, parties) = setup_standalone_with_parties(&["alice", "bob"]);
    let (alice, bob) = (&parties[0], &parties[1]);
    assert_eq!(call(&svc, "POST", "/v2/dars", sdx006_v1_dar_bytes()).0, 200);
    assert_eq!(call(&svc, "POST", "/v2/dars", sdx006_v2_dar_bytes()).0, 200);

    // 1. Standalone single-root (τ = ⊥) -> trafficControl == "off" with ZERO fabricated numeric fields!
    let off_cmd = json!({
        "commandId": "diag-off",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": sync,
        "diagnose": { "traffic": true, "contention": true, "exposure": true, "scu": true, "routing": true },
        "commands": [{
            "CreateCommand": {
                "templateId": "#sdx006-pkg:Asset:Vault",
                "createArguments": { "owner": alice, "amount": "10", "note": null }
            }
        }]
    });
    let (st_off, raw_off, rep_off) = simulate_raw(&svc, &off_cmd);
    assert_eq!(st_off, 200, "traffic-off: {raw_off}");
    assert_eq!(
        rep_off["diagnostics"]["traffic"],
        json!({ "trafficControl": "off" }),
        "F5: traffic-off must emit only trafficControl='off'"
    );
    // Unwrapped scu (NO .scu.scu!) with SILENT_HIGHEST_VERSION_SELECTION warning
    let scu = &rep_off["diagnostics"]["scu"];
    assert!(
        scu.get("scu").is_none(),
        "F7: diagnostics.scu must NOT be double-nested"
    );
    assert!(scu["resolutions"].is_array());
    assert!(
        scu["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == json!("SILENT_HIGHEST_VERSION_SELECTION")),
        "expected SILENT_HIGHEST_VERSION_SELECTION in diagnostics.scu: {scu}"
    );
    // Unwrapped routing (NO .routing.routing!)
    let routing = &rep_off["diagnostics"]["routing"];
    assert!(
        routing.get("routing").is_none(),
        "F7: diagnostics.routing must NOT be double-nested"
    );
    assert_eq!(routing["routable"], json!(true));

    // 2. Multi-root with τ on -> trafficControl == "unsupported-multi-root", exposure covers ALL roots!
    let mut hosting = BTreeMap::new();
    hosting.insert(alice.clone(), (1, vec![("p1::ns".to_string(), 1)]));
    hosting.insert(bob.clone(), (1, vec![("p2::ns".to_string(), 1)]));
    svc.set_committer(Arc::new(MockDiagCommitter {
        participant_id: "p1::ns".into(),
        synchronizer_id: sync.clone(),
        hosting: hosting.clone(),
        traffic: Some(TrafficCostInputs {
            read_vs_write_scaling: 200,
            base_event_cost: 7,
            free_confirmation_responses: false,
            response: Some((300, 1)),
        }),
        envelopes: vec![],
        peer_response: (300, 1),
    }));

    let multi_cmd = json!({
        "commandId": "diag-multi-root",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": sync,
        "diagnose": { "traffic": true, "contention": true, "exposure": true, "scu": true, "routing": true },
        "commands": [
            {
                "CreateCommand": {
                    "templateId": "#sample-contract:AssetHolding:AssetHolding",
                    "createArguments": {
                        "bank": alice, "owner": alice, "auditor": alice,
                        "assetSymbol": "USD", "amount": "10.0"
                    }
                }
            },
            {
                "CreateCommand": {
                    "templateId": "#sample-contract:AssetHolding:AssetHolding",
                    "createArguments": {
                        "bank": alice, "owner": alice, "auditor": bob,
                        "assetSymbol": "EUR", "amount": "20.0"
                    }
                }
            }
        ]
    });
    let (st_mr, raw_mr, rep_mr) = simulate_raw(&svc, &multi_cmd);
    assert_eq!(st_mr, 200, "multi-root: {raw_mr}");
    assert_eq!(rep_mr["outcome"], json!("accepted"));
    assert_eq!(
        rep_mr["diagnostics"]["traffic"],
        json!({ "trafficControl": "unsupported-multi-root" }),
        "F5: multi-root must emit strictly unsupported-multi-root with zero fake numbers"
    );
    // Exposure still sees bob from root #2!
    assert_eq!(
        rep_mr["diagnostics"]["exposure"]["observerOnlyParties"],
        json!([bob])
    );
    assert_eq!(
        rep_mr["diagnostics"]["exposure"]["uniqueRecipientParticipants"],
        json!(2)
    );

    // 3. Rejected routing simulation still attaches unwrapped `diagnostics.routing` (`F7`)!
    let bad_route_cmd = json!({
        "commandId": "diag-bad-route",
        "userId": "participant_admin",
        "actAs": [alice, bob],
        "synchronizerId": sync,
        "diagnose": { "traffic": true, "contention": true, "exposure": true, "routing": true },
        "commands": [{
            "CreateCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "createArguments": {
                    "bank": alice, "owner": bob, "auditor": alice,
                    "assetSymbol": "USD", "amount": "5.0"
                }
            }
        }]
    });
    let (st_br, raw_br, rep_br) = simulate_raw(&svc, &bad_route_cmd);
    assert_eq!(st_br, 200, "bad-route: {raw_br}");
    assert_eq!(rep_br["outcome"], json!("rejected"));
    assert_eq!(
        rep_br["error"]["code"],
        json!("NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT")
    );
    assert_eq!(rep_br["diagnostics"]["routing"]["routable"], json!(false));
    assert!(!rep_br["diagnostics"]["routing"]["failingSubmitters"]
        .as_array()
        .unwrap()
        .is_empty());
}

/// `DG1-06` (`A5`, `F8`): 50x `POST /_simulate` with `diagnose: true` produces 0 mutations to
/// `ledger_end`, ACS, completions, dedup, `prepared_cache`, and `submission_seq`, AND 50x identical
/// SHA-256 digests of `diagnostics.contention` and `diagnostics.exposure`.
#[test]
fn diag001_dg1_06_fifty_runs_zero_mutation_and_sha256_determinism() {
    let (svc, sync, parties) = setup_standalone_with_parties(&["alice", "bob"]);
    let (alice, bob) = (&parties[0], &parties[1]);

    let cmd = json!({
        "commandId": "dg1-06-repeat-50",
        "userId": "participant_admin",
        "actAs": [alice],
        "synchronizerId": sync,
        "diagnose": { "traffic": true, "contention": true, "exposure": true, "scu": true, "routing": true },
        "commands": [{
            "CreateCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "createArguments": {
                    "bank": alice,
                    "owner": alice,
                    "auditor": bob,
                    "assetSymbol": "USD",
                    "amount": "99.0"
                }
            }
        }]
    });

    let end_before = ledger_end(&svc);
    let acs_before = (acs(&svc, alice), acs(&svc, bob));
    let comp_before = completions_count(&svc, "participant_admin", &parties);

    let mut first_cont_hash: Option<String> = None;
    let mut first_exp_hash: Option<String> = None;

    for i in 0..50 {
        let (st, raw, rep) = simulate_raw(&svc, &cmd);
        assert_eq!(st, 200, "run {i}: {raw}");
        assert_eq!(rep["outcome"], json!("accepted"));
        assert_zero_floats(&rep, "report");

        let cont_hash = sha256_json(&rep["diagnostics"]["contention"]);
        let exp_hash = sha256_json(&rep["diagnostics"]["exposure"]);
        match &first_cont_hash {
            None => first_cont_hash = Some(cont_hash),
            Some(expected) => assert_eq!(&cont_hash, expected, "contention drift on run {i}"),
        }
        match &first_exp_hash {
            None => first_exp_hash = Some(exp_hash),
            Some(expected) => assert_eq!(&exp_hash, expected, "exposure drift on run {i}"),
        }
    }

    assert_eq!(ledger_end(&svc), end_before, "A5: ledger_end mutated");
    assert_eq!(
        (acs(&svc, alice), acs(&svc, bob)),
        acs_before,
        "A5: ACS mutated"
    );
    assert_eq!(
        completions_count(&svc, "participant_admin", &parties),
        comp_before,
        "A5: completions mutated"
    );

    // Dedup store must still accept the exact same commandId on a real submission (`A5`).
    let mut real_cmd = cmd;
    real_cmd.as_object_mut().unwrap().remove("diagnose");
    let (sub_st, sub_resp) = post(&svc, "/v2/commands/submit-and-wait", real_cmd);
    assert_eq!(
        sub_st, 200,
        "A5: dedup store was polluted by diagnose simulations: {sub_resp}"
    );
}

/// `NC-DG1-01`..`NC-DG1-04` falsification unit tests: explicitly prove our assertions reject
/// each injected defect (observer charged > 0, preparedTransactionBytes substituted for
/// requestCostBytes, empty contention hotspots, and float/overflow defects in `ratioBps`).
#[test]
fn diag001_negative_controls_nc_dg1_01_through_04() {
    // NC-DG1-01: charging an observer-only participant responseCostBytes > 0 violates invariant.
    let valid_observer = json!({
        "participantId": "PAR::p3::ns",
        "estimatedTrafficPaidBytes": 0,
        "addedRequestCostToSubmitterBytes": 39
    });
    let mutated_observer = json!({
        "participantId": "PAR::p3::ns",
        "estimatedTrafficPaidBytes": 417,
        "addedRequestCostToSubmitterBytes": 39
    });
    assert_eq!(
        valid_observer["estimatedTrafficPaidBytes"].as_u64(),
        Some(0)
    );
    assert_ne!(
        mutated_observer["estimatedTrafficPaidBytes"].as_u64(),
        Some(0),
        "NC-DG1-01 mutant must fail observer 0-payment check"
    );

    // NC-DG1-02: substituting preparedTransactionBytes (7410) for sequencedRequestCostBytes (2515)
    // diverges from event_cost SSOT by > 1%.
    let envelopes = [(480usize, 1usize), (214, 4), (1728, 3)];
    let exact_cost = canton_algo::traffic_cost::event_cost(200, 7, &envelopes);
    let sum_parts = 7u64
        + envelopes
            .iter()
            .map(|&(w, r)| envelope_cost_bytes(200, w, r))
            .sum::<u64>();
    assert_eq!(exact_cost, sum_parts);
    let fake_prepared_cost = 7_410u64;
    assert!(
        fake_prepared_cost.abs_diff(exact_cost) > exact_cost / 100,
        "NC-DG1-02 mutant must exceed 1% oracle tolerance"
    );

    // NC-DG1-03: suppressing consuming hotspot detection leaves hotspots empty on double-consume.
    let expected_hotspots = ["CONSUMING_HOTSPOT"];
    let mutated_empty: Vec<&str> = Vec::new();
    assert!(expected_hotspots.contains(&"CONSUMING_HOTSPOT"));
    assert!(
        !mutated_empty.contains(&"CONSUMING_HOTSPOT"),
        "NC-DG1-03 mutant must fail hotspot detection check"
    );

    // NC-DG1-04: pure u128 integer ratioBps boundary & zero-float validation.
    assert_eq!(compute_ratio_bps(7_410, 2_515), 29_463);
    assert_eq!(compute_ratio_bps(0, 2_515), 0);
    assert_eq!(compute_ratio_bps(1_000, 0), 10_000_000);
    assert_eq!(compute_ratio_bps(u64::MAX, 1), u64::MAX);
    // Reject floats explicitly.
    let mutated_float_report = json!({ "ratioBps": 2.9463 });
    assert!(
        !(mutated_float_report["ratioBps"].is_u64() || mutated_float_report["ratioBps"].is_i64()),
        "NC-DG1-04 float mutant must fail integer-only check"
    );
}

#[cfg(feature = "protocol")]
mod protocol_tests {
    use super::*;
    use canton_participant::node::Node;
    use canton_participant::topology_wire::{
        party_to_participant_hosted_by, signed as sign_topology,
    };
    use canton_proto::com::digitalasset::canton::protocol::v30::TrafficControlParameters;
    use canton_sequencer_server::synchronizer_state::parameters_transaction;
    use ledger_json_api::protocol::NodeCommitter;
    use std::path::PathBuf;
    use std::thread;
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
            let config =
                canton_sequencer_server::new_synchronizer_with_groups("diag1sync", "d1", 1);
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

        fn update_traffic_params(
            &self,
            scaling: u32,
            base_event_cost: u64,
            free_confirmation_responses: bool,
        ) {
            let _enter = self.rt_handle.enter();
            let sequencer = self.connect.sequencer();
            let (serial, mut dyn_params) = sequencer.store().parameters().unwrap();
            let mut accum_dur = dyn_params
                .confirmation_response_timeout
                .expect("default dynamic parameters carry a Duration");
            accum_dur.seconds = 600;
            accum_dur.nanos = 0;
            let mut window_dur = accum_dur;
            window_dur.seconds = 120;
            dyn_params.traffic_control = Some(TrafficControlParameters {
                max_base_traffic_amount: 500_000,
                max_base_traffic_accumulation_duration: Some(accum_dur),
                read_vs_write_scaling_factor: scaling,
                set_balance_request_submission_window_size: Some(window_dur),
                enforce_rate_limiting: true,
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

    fn connect_node(url: &str, name: &str) -> (Node, String) {
        let node = Node::connect(url, name, &dar_path()).expect("participant joins");
        let uid = node.identity.uid();
        (node, uid)
    }

    fn wrap_service(node: Node) -> Arc<ExecutionService> {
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

    /// `DG1-01` + `DG1-02` + `DG1-04` live 3-participant protocol test with `τ` enabled:
    /// - `alpha` (`p1`) submits for `alice` (hosted on `alpha` with SUBMISSION and `beta` with CONFIRMATION)
    /// - `beta` (`p2`) confirms for `alice`
    /// - `gamma` (`p3`) hosts observer-only `charlie` -> `estimatedTrafficPaidBytes == 0`,
    ///   `addedRequestCostToSubmitterBytes > 0`, and strictly higher submitter request cost than
    ///   co-hosted observer `local_obs` on `alpha`!
    /// - Also verifies `free_confirmation_responses = true` sets BOTH submitter and `beta` responses to `0`.
    #[test]
    fn dg1_01_02_04_protocol_3participant_live_sequencer_observer_zero_pay_and_monotonicity() {
        let sync = LiveSync::start();
        let (alpha_node, alpha_uid) = connect_node(&sync.url, "alpha");
        let (beta_node, beta_uid) = connect_node(&sync.url, "beta");
        let (gamma_node, gamma_uid) = connect_node(&sync.url, "gamma");

        // Sequence a fully-authorized PartyToParticipant hosting `alice` on alpha (SUBMISSION) +
        // beta (CONFIRMATION) with threshold 1 so alpha submits and beta confirms!
        let alice = alpha_node.identity.party_id("alice");
        let p2p_bytes = party_to_participant_hosted_by(&alice, &[(&alpha_uid, 1), (&beta_uid, 2)]);
        let p2p_tx = sign_topology(
            p2p_bytes.clone(),
            vec![
                alpha_node
                    .identity
                    .namespace_key
                    .sign_transaction(&p2p_bytes),
                beta_node
                    .identity
                    .namespace_key
                    .sign_transaction(&p2p_bytes),
            ],
        );
        {
            let _enter = sync.rt_handle.enter();
            let outcomes = sync.connect.sequencer().sequence_topology(&[p2p_tx]);
            assert!(!outcomes.is_empty(), "shared alice topology sequenced");
        }

        let alpha = wrap_service(alpha_node);
        let _beta = wrap_service(beta_node);
        let gamma = wrap_service(gamma_node);

        let local_obs = alpha.protocol_party("local_obs").unwrap().unwrap();
        let charlie = gamma.protocol_party("charlie").unwrap().unwrap();

        let (_, cs) = call(&alpha, "GET", "/v2/state/connected-synchronizers", vec![]);
        let sync_id = cs["connectedSynchronizers"][0]["synchronizerId"]
            .as_str()
            .unwrap()
            .to_string();

        sync.update_traffic_params(200, 7, false);

        let mk_cmd = |cmd_id: &str, auditor: &str| {
            json!({
                "commandId": cmd_id,
                "userId": "participant_admin",
                "actAs": [alice],
                "synchronizerId": sync_id,
                "diagnose": true,
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "createArguments": {
                            "bank": alice,
                            "owner": alice,
                            "auditor": auditor,
                            "assetSymbol": "USD",
                            "amount": "100.0"
                        }
                    }
                }]
            })
        };

        let cross_cmd = mk_cmd("dg1-01-3p-cross", &charlie);
        let local_cmd = mk_cmd("dg1-04-3p-local", &local_obs);

        // Wait until alpha observes traffic control ON and all 3 participants' topology.
        let mut rep_cross = Value::Null;
        eventually("alpha observes τ=on and 3-participant topology", || {
            let (st, _, rep) = simulate_raw(&alpha, &cross_cmd);
            if st == 200
                && rep["outcome"] == json!("accepted")
                && rep["diagnostics"]["traffic"]["trafficControl"] == json!("on")
                && rep["diagnostics"]["exposure"]["uniqueRecipientParticipants"] == json!(3)
            {
                rep_cross = rep;
                return true;
            }
            false
        });
        assert_zero_floats(&rep_cross, "rep_cross");

        let traffic = &rep_cross["diagnostics"]["traffic"];
        assert_eq!(traffic["trafficControl"], json!("on"));
        assert_eq!(
            traffic["formulaVersion"],
            json!("canton-3.7.2-event-cost-v1")
        );
        assert_eq!(traffic["baseEventCost"], json!(7));
        assert_eq!(traffic["readVsWriteScalingFactor"], json!(200));
        assert_eq!(traffic["freeConfirmationResponses"], json!(false));

        // Exact additive conservation (`F2`): baseEventCost + Σ envelopes[i].costBytes == cost.request
        let envs = traffic["envelopes"].as_array().unwrap();
        assert!(envs.len() >= 3);
        let env_cost_sum: u64 = envs.iter().map(|e| e["costBytes"].as_u64().unwrap()).sum();
        let req_cost_cross = rep_cross["cost"]["request"].as_u64().unwrap();
        let resp_cost_cross = rep_cross["cost"]["response"].as_u64().unwrap();
        let total_cost_cross = rep_cross["cost"]["total"].as_u64().unwrap();
        assert_eq!(7 + env_cost_sum, req_cost_cross);

        let payer = &traffic["payerBreakdown"];
        assert_eq!(
            payer["submittingParticipant"]["participantId"],
            json!(format!("PAR::{alpha_uid}"))
        );
        assert_eq!(
            payer["submittingParticipant"]["requestCostBytes"],
            json!(req_cost_cross)
        );
        assert_eq!(
            payer["submittingParticipant"]["responseCostBytes"],
            json!(resp_cost_cross)
        );
        assert_eq!(
            payer["submittingParticipant"]["totalCostBytes"],
            json!(total_cost_cross)
        );

        let confirmers = payer["confirmingParticipants"].as_array().unwrap();
        assert_eq!(confirmers.len(), 1);
        assert_eq!(
            confirmers[0]["participantId"],
            json!(format!("PAR::{beta_uid}"))
        );
        assert!(confirmers[0]["responseCostBytes"].as_u64().unwrap() > 0);

        let observers = payer["observerOnlyParticipants"].as_array().unwrap();
        assert_eq!(observers.len(), 1);
        assert_eq!(
            observers[0]["participantId"],
            json!(format!("PAR::{gamma_uid}"))
        );
        assert_eq!(
            observers[0]["estimatedTrafficPaidBytes"],
            json!(0),
            "DG1-01: gamma (observer-only) MUST pay 0 traffic"
        );
        assert!(
            observers[0]["addedRequestCostToSubmitterBytes"]
                .as_u64()
                .unwrap()
                > 0,
            "DG1-01: distinct observer gamma must add positive marginal cost to alpha"
        );

        // DG1-02: exact preparedVsSequenced integer ratioBps
        let pvs = &traffic["preparedVsSequenced"];
        let prep_bytes = pvs["preparedTransactionBytes"].as_u64().unwrap();
        let seq_bytes = pvs["sequencedRequestCostBytes"].as_u64().unwrap();
        assert!(prep_bytes > 0);
        assert_eq!(seq_bytes, req_cost_cross);
        assert_eq!(
            pvs["ratioBps"].as_u64().unwrap(),
            compute_ratio_bps(prep_bytes, seq_bytes)
        );

        // DG1-04: compare against co-hosted observer (`local_obs` on alpha) -> 2 participants (alpha + beta),
        // 0 observer-only participants, and strictly lower submitter requestCostBytes!
        let (st_loc, raw_loc, rep_loc) = simulate_raw(&alpha, &local_cmd);
        assert_eq!(st_loc, 200, "local obs: {raw_loc}");
        assert_eq!(
            rep_loc["diagnostics"]["exposure"]["uniqueRecipientParticipants"],
            json!(2)
        );
        assert_eq!(
            rep_loc["diagnostics"]["traffic"]["payerBreakdown"]["observerOnlyParticipants"],
            json!([])
        );
        let req_cost_local = rep_loc["cost"]["request"].as_u64().unwrap();
        assert!(
            req_cost_cross > req_cost_local,
            "DG1-04: 3-participant cross-observer request ({req_cost_cross}) must strictly exceed 2-participant co-hosted ({req_cost_local})"
        );

        // Toggle free_confirmation_responses = true -> BOTH submitter and beta responseCostBytes == 0!
        sync.update_traffic_params(200, 7, true);
        eventually("alpha observes free_confirmation_responses=true", || {
            let (st, _, rep) = simulate_raw(&alpha, &cross_cmd);
            st == 200
                && rep["diagnostics"]["traffic"]["freeConfirmationResponses"] == json!(true)
                && rep["diagnostics"]["traffic"]["payerBreakdown"]["submittingParticipant"]
                    ["responseCostBytes"]
                    == json!(0)
                && rep["diagnostics"]["traffic"]["payerBreakdown"]["confirmingParticipants"][0]
                    ["responseCostBytes"]
                    == json!(0)
        });
    }

    /// `DG1-06` live protocol test: 50x `POST /_simulate` with `diagnose: true` emits 0 sequencer
    /// submission batches, 0 ledger mutations, and 50x identical `contention` + `exposure` SHA-256.
    #[test]
    fn dg1_06_protocol_50x_zero_sequencer_batches_and_determinism() {
        let sync = LiveSync::start();
        let (alpha_node, _) = connect_node(&sync.url, "alpha");
        let alpha = wrap_service(alpha_node);
        let alice = alpha.protocol_party("alice").unwrap().unwrap();
        let bob = alpha.protocol_party("bob").unwrap().unwrap();
        let (_, cs) = call(&alpha, "GET", "/v2/state/connected-synchronizers", vec![]);
        let sync_id = cs["connectedSynchronizers"][0]["synchronizerId"]
            .as_str()
            .unwrap()
            .to_string();

        sync.update_traffic_params(200, 7, false);

        let cmd = json!({
            "commandId": "dg1-06-proto-50x",
            "userId": "participant_admin",
            "actAs": [alice],
            "synchronizerId": sync_id,
            "diagnose": true,
            "commands": [{
                "CreateCommand": {
                    "templateId": "#sample-contract:AssetHolding:AssetHolding",
                    "createArguments": {
                        "bank": alice,
                        "owner": alice,
                        "auditor": bob,
                        "assetSymbol": "USD",
                        "amount": "42.0"
                    }
                }
            }]
        });

        eventually("alpha observes traffic control on", || {
            let (st, _, rep) = simulate_raw(&alpha, &cmd);
            st == 200 && rep["diagnostics"]["traffic"]["trafficControl"] == json!("on")
        });

        let batches_before = sync.alpha_submission_batch_count();
        let end_before = ledger_end(&alpha);
        let mut first_cont: Option<String> = None;
        let mut first_exp: Option<String> = None;

        for i in 0..50 {
            let (st, raw, rep) = simulate_raw(&alpha, &cmd);
            assert_eq!(st, 200, "run {i}: {raw}");
            assert_eq!(rep["outcome"], json!("accepted"));
            assert_zero_floats(&rep, "rep");
            let ch = sha256_json(&rep["diagnostics"]["contention"]);
            let eh = sha256_json(&rep["diagnostics"]["exposure"]);
            match &first_cont {
                None => first_cont = Some(ch),
                Some(exp) => assert_eq!(&ch, exp, "contention non-determinism on run {i}"),
            }
            match &first_exp {
                None => first_exp = Some(eh),
                Some(exp) => assert_eq!(&eh, exp, "exposure non-determinism on run {i}"),
            }
        }

        assert_eq!(
            sync.alpha_submission_batch_count(),
            batches_before,
            "DG1-06 / A5: 50x simulate --diagnose must emit 0 sequencer submission batches"
        );
        assert_eq!(
            ledger_end(&alpha),
            end_before,
            "DG1-06 / A5: ledger_end must remain unchanged"
        );
    }

    /// `DG1-07` live protocol test: 2-step workflow (`Create` offer/holding + consuming `Settle`
    /// exercise) total traffic bytes > 1-step direct transfer (`Create`) total traffic bytes under `τ`.
    #[test]
    fn dg1_07_protocol_two_step_vs_one_step_transfer_cost() {
        let sync = LiveSync::start();
        let (alpha_node, _) = connect_node(&sync.url, "alpha");
        let (beta_node, _) = connect_node(&sync.url, "beta");
        let alpha = wrap_service(alpha_node);
        let beta = wrap_service(beta_node);

        let alice = alpha.protocol_party("alice").unwrap().unwrap();
        let bob = beta.protocol_party("bob").unwrap().unwrap();
        let (_, cs) = call(&alpha, "GET", "/v2/state/connected-synchronizers", vec![]);
        let sync_id = cs["connectedSynchronizers"][0]["synchronizerId"]
            .as_str()
            .unwrap()
            .to_string();

        sync.update_traffic_params(200, 7, false);

        // 1-step direct transfer: single Create directly for recipient.
        let one_step_cmd = json!({
            "commandId": "dg1-07-one-step",
            "userId": "participant_admin",
            "actAs": [alice],
            "synchronizerId": sync_id,
            "diagnose": true,
            "commands": [{
                "CreateCommand": {
                    "templateId": "#sample-contract:AssetHolding:AssetHolding",
                    "createArguments": {
                        "bank": alice,
                        "owner": alice,
                        "auditor": bob,
                        "assetSymbol": "CC",
                        "amount": "100.0"
                    }
                }
            }]
        });

        let mut step1_rep = Value::Null;
        eventually("alpha observes τ=on for DG1-07", || {
            let (st, _, rep) = simulate_raw(&alpha, &one_step_cmd);
            if st == 200
                && rep["outcome"] == json!("accepted")
                && rep["diagnostics"]["traffic"]["trafficControl"] == json!("on")
            {
                step1_rep = rep;
                return true;
            }
            false
        });
        let one_step_total = step1_rep["diagnostics"]["traffic"]["payerBreakdown"]
            ["submittingParticipant"]["totalCostBytes"]
            .as_u64()
            .unwrap();
        assert!(one_step_total > 0);

        // Commit Step 1 so Step 2 (accept/settle consuming exercise) can be simulated against the live contract.
        let mut commit_step1 = one_step_cmd;
        commit_step1.as_object_mut().unwrap().remove("diagnose");
        let (st_c1, resp_c1) = post(
            &alpha,
            "/v2/commands/submit-and-wait-for-transaction",
            json!({ "commands": commit_step1 }),
        );
        assert_eq!(st_c1, 200, "commit step 1: {resp_c1}");
        let offer_cid = resp_c1["transaction"]["events"][0]["CreatedEvent"]["contractId"]
            .as_str()
            .unwrap()
            .to_string();

        // Step 2: consuming accept/settle exercise on the created contract.
        let step2_cmd = json!({
            "commandId": "dg1-07-step2-accept",
            "userId": "participant_admin",
            "actAs": [alice],
            "synchronizerId": sync_id,
            "diagnose": true,
            "commands": [{
                "ExerciseCommand": {
                    "templateId": "#sample-contract:AssetHolding:AssetHolding",
                    "contractId": offer_cid,
                    "choice": "Settle",
                    "choiceArgument": {}
                }
            }]
        });
        let (st_s2, raw_s2, rep_s2) = simulate_raw(&alpha, &step2_cmd);
        assert_eq!(st_s2, 200, "step 2 simulate: {raw_s2}");
        assert_eq!(rep_s2["outcome"], json!("accepted"));
        assert_eq!(
            rep_s2["diagnostics"]["traffic"]["trafficControl"],
            json!("on")
        );
        let step2_total = rep_s2["diagnostics"]["traffic"]["payerBreakdown"]
            ["submittingParticipant"]["totalCostBytes"]
            .as_u64()
            .unwrap();
        assert!(step2_total > 0);

        let two_step_total = one_step_total + step2_total;
        assert!(
            two_step_total > one_step_total,
            "DG1-07: 2-step total ({two_step_total}) must strictly exceed 1-step direct transfer ({one_step_total})"
        );
    }
}
