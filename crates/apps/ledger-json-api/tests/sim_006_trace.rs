//! `S-SIM-006` (`POST /_simulate` `"trace": true`) integration & adversarial test suite
//! covering `TR-01`..`TR-04`, `TR-A1`..`TR-A5`, `A5`, `A6`, and both spec negative controls.
#![allow(clippy::unwrap_used, reason = "integration test")]

mod common;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::RwLock;

/// Serializes `tr_04`'s process-wide instrumentation counter zero-delta checks against sibling
/// tests in this binary that run `"trace": true` concurrently.
static TRACE_COUNTER_LOCK: RwLock<()> = RwLock::new(());

use canton_proto::daml_lf::{archive_payload, Archive, ArchivePayload, HashFunction};
use canton_proto::daml_lf_2 as lf2;
use common::{acs, call, dar_bytes, post};
use ledger_json_api::http::{dispatch_request, HttpRequest};
use ledger_json_api::sim_trace::{SimulationTrace, TraceAuthorizationJson};
use ledger_json_api::{
    simulate_interpretation_calls, trace_node_instrumentation_count, ExecutionService,
    SimulationReport,
};
use prost::Message as _;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};

fn events_dar_bytes() -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/oracle/events-dar/events-oracle.dar");
    std::fs::read(p).expect("events-oracle.dar")
}

fn key_diff_dar_bytes() -> Vec<u8> {
    let p =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/oracle/key-diff/key-diff.dar");
    std::fs::read(p).expect("key-diff.dar")
}

fn setup_with_dars(dars: &[Vec<u8>], hints: &[&str]) -> (ExecutionService, String, Vec<String>) {
    let svc = ExecutionService::new();
    for dar in dars {
        let (st, resp) = call(&svc, "POST", "/v2/dars", dar.clone());
        assert_eq!(st, 200, "upload dar failed: {resp}");
    }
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

/// Validates `TR-A1`: `trace.nodes` in `path` order matches `report.transaction.events`
/// (`fetch` and `lookup` explicitly labeled `ledgerEvent == false`).
fn verify_tr_a1(trace: &SimulationTrace, tx: &Value) -> Result<(), String> {
    // Paths must be strictly sorted in tree pre-order (lexicographical on path vectors).
    for window in trace.nodes.windows(2) {
        if window[0].path >= window[1].path {
            return Err(format!(
                "TR-A1 violation: paths not strictly ordered: {:?} >= {:?}",
                window[0].path, window[1].path
            ));
        }
    }

    // Check `ledgerEvent` flag consistency with `kind`.
    for node in &trace.nodes {
        let expected_ledger = matches!(node.kind.as_str(), "create" | "exercise");
        if node.ledger_event != expected_ledger {
            return Err(format!(
                "TR-A1 violation: node {:?} kind={} has ledgerEvent={} (expected {expected_ledger})",
                node.path, node.kind, node.ledger_event
            ));
        }
    }

    let ledger_nodes: Vec<_> = trace.nodes.iter().filter(|n| n.ledger_event).collect();
    let events = tx["events"]
        .as_array()
        .ok_or_else(|| "missing transaction.events".to_string())?;
    if ledger_nodes.len() != events.len() {
        return Err(format!(
            "TR-A1 violation: {} ledger trace nodes vs {} transaction events",
            ledger_nodes.len(),
            events.len()
        ));
    }

    for (idx, (node, ev)) in ledger_nodes.iter().zip(events.iter()).enumerate() {
        if let Some(created) = ev.get("CreatedEvent") {
            if node.kind != "create" {
                return Err(format!(
                    "TR-A1 violation at event {idx}: expected create, got {}",
                    node.kind
                ));
            }
            let ev_tpl = created["templateId"].as_str().unwrap_or("");
            if node.template_id != ev_tpl {
                return Err(format!(
                    "TR-A1 violation at event {idx}: templateId {} != {ev_tpl}",
                    node.template_id
                ));
            }
            if node.choice.is_some() {
                return Err(format!(
                    "TR-A1 violation at event {idx}: create node has choice {:?}",
                    node.choice
                ));
            }
        } else if let Some(exercised) = ev.get("ExercisedEvent") {
            if node.kind != "exercise" {
                return Err(format!(
                    "TR-A1 violation at event {idx}: expected exercise, got {}",
                    node.kind
                ));
            }
            let ev_tpl = exercised["templateId"].as_str().unwrap_or("");
            if node.template_id != ev_tpl {
                return Err(format!(
                    "TR-A1 violation at event {idx}: templateId {} != {ev_tpl}",
                    node.template_id
                ));
            }
            let ev_choice = exercised["choice"].as_str().unwrap_or("");
            if node.choice.as_deref() != Some(ev_choice) {
                return Err(format!(
                    "TR-A1 violation at event {idx}: choice {:?} != {ev_choice}",
                    node.choice
                ));
            }
        } else {
            return Err(format!(
                "TR-A1 violation: unexpected event variant at {idx}: {ev}"
            ));
        }
    }

    Ok(())
}

/// Validates `TR-A2`: `Σ node.steps.exclusive == engine_steps` AND for every node
/// `node.steps.inclusive == node.steps.exclusive + Σ direct_child.steps.inclusive`.
fn verify_tr_a2(trace: &SimulationTrace, engine_steps: u64) -> Result<(), String> {
    let sum_exclusive: u64 = trace
        .nodes
        .iter()
        .map(|n| n.steps.exclusive)
        .fold(0u64, u64::saturating_add);
    if sum_exclusive != engine_steps {
        return Err(format!(
            "TR-A2 violation: Σ exclusive ({sum_exclusive}) != engine.steps ({engine_steps})"
        ));
    }

    let mut children_inclusive: BTreeMap<&[usize], u64> = BTreeMap::new();
    for node in &trace.nodes {
        if node.path.len() >= 2 {
            let parent = &node.path[..node.path.len() - 1];
            let entry = children_inclusive.entry(parent).or_insert(0);
            *entry = entry.saturating_add(node.steps.inclusive);
        }
    }

    for node in &trace.nodes {
        let child_sum = children_inclusive
            .get(node.path.as_slice())
            .copied()
            .unwrap_or(0);
        let expected_inclusive = node.steps.exclusive.saturating_add(child_sum);
        if node.steps.inclusive != expected_inclusive {
            return Err(format!(
                "TR-A2 violation at path {:?}: inclusive ({}) != exclusive ({}) + Σ child.inclusive ({child_sum})",
                node.path, node.steps.inclusive, node.steps.exclusive
            ));
        }
    }

    Ok(())
}

/// Validates `TR-A3`: on authorization failure, `trace.failure.path` points to the exact node
/// carrying `authorization: { "missing": [...] }` matching `expected_missing`, and NOT an ancestor
/// node whose own authorization succeeded.
fn verify_tr_a3(
    trace: &SimulationTrace,
    expected_path: &[usize],
    expected_missing: &BTreeSet<String>,
) -> Result<(), String> {
    let failure = trace
        .failure
        .as_ref()
        .ok_or_else(|| "TR-A3 violation: missing trace.failure".to_string())?;
    if failure.kind != "authorization" {
        return Err(format!(
            "TR-A3 violation: failure.kind={} (expected authorization)",
            failure.kind
        ));
    }
    if failure.path != expected_path {
        return Err(format!(
            "TR-A3 violation: failure.path={:?} != expected {:?}",
            failure.path, expected_path
        ));
    }
    let failing_node = trace
        .nodes
        .iter()
        .find(|n| n.path == failure.path)
        .ok_or_else(|| {
            format!(
                "TR-A3 violation: no node in trace.nodes at failure.path {:?}",
                failure.path
            )
        })?;
    match &failing_node.authorization {
        TraceAuthorizationJson::Missing(missing) => {
            let actual: BTreeSet<String> = missing.iter().cloned().collect();
            if &actual != expected_missing {
                return Err(format!(
                    "TR-A3 violation at {:?}: missing {:?} != expected {:?}",
                    failure.path, actual, expected_missing
                ));
            }
            Ok(())
        }
        TraceAuthorizationJson::Ok => Err(format!(
            "TR-A3 violation: node at failure.path {:?} has authorization='ok' instead of missing",
            failure.path
        )),
    }
}

fn submit_create_cid(
    svc: &ExecutionService,
    cmd_id: &str,
    act_as: &[&str],
    template_id: &str,
    create_args: Value,
) -> String {
    let (st, sub) = post(
        svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": {
                "commandId": cmd_id,
                "actAs": act_as,
                "commands": [{
                    "CreateCommand": {
                        "templateId": template_id,
                        "createArguments": create_args
                    }
                }]
            }
        }),
    );
    assert_eq!(st, 200, "create {cmd_id}: {sub}");
    sub["transaction"]["events"][0]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string()
}

fn simulate_exercise(
    svc: &ExecutionService,
    cmd_id: &str,
    act_as: &[&str],
    template_id: &str,
    contract_id: &str,
    choice: &str,
    choice_arg: Value,
) -> SimulationReport {
    let (st, raw, body) = simulate_raw(
        svc,
        &json!({
            "trace": true,
            "commands": {
                "commandId": cmd_id,
                "actAs": act_as,
                "commands": [{
                    "ExerciseCommand": {
                        "templateId": template_id,
                        "contractId": contract_id,
                        "choice": choice,
                        "choiceArgument": choice_arg
                    }
                }]
            }
        }),
    );
    assert_eq!(st, 200, "simulate {cmd_id}: {raw}");
    assert_zero_floats(&body, cmd_id);
    serde_json::from_value(body).expect("SimulationReport")
}

fn find_template_id(svc: &ExecutionService, module: &str, entity: &str) -> String {
    let (st, pkgs) = call(svc, "GET", "/v2/packages", vec![]);
    assert_eq!(st, 200, "GET /v2/packages: {pkgs}");
    for pkg in pkgs["packageIds"].as_array().unwrap() {
        let pkg_id = pkg.as_str().unwrap();
        let candidate = format!("{pkg_id}:{module}:{entity}");
        let tpl = ledger_json_api::TemplateId::new(pkg_id, module, entity);
        if svc.v2_template_fields(&tpl).is_some() {
            return candidate;
        }
    }
    panic!("template {module}:{entity} not found in loaded packages");
}

#[test]
fn tr_01_tree_order_and_step_accounting_sm02_and_lookup_and_rollback() {
    let _shared = TRACE_COUNTER_LOCK.read().unwrap();
    let (svc, _sync, parties) = setup_with_dars(
        &[events_dar_bytes(), key_diff_dar_bytes()],
        &["Alice", "Bob"],
    );
    let alice = &parties[0];
    let bob = &parties[1];

    let box_tpl = find_template_id(&svc, "Events", "Box");
    let helper_tpl = find_template_id(&svc, "Events", "Helper");
    let item_tpl = find_template_id(&svc, "Keys", "Item");
    let prober_tpl = find_template_id(&svc, "Keys", "Prober");

    // Seed Box and Helper contracts for SM-02 (fetch + non-consuming exercise + consuming exercise + creates).
    let box_cid = submit_create_cid(
        &svc,
        "seed-box-tr01",
        &[alice],
        &box_tpl,
        json!({ "owner": alice, "watcher": bob, "n": "10" }),
    );
    let helper_cid = submit_create_cid(
        &svc,
        "seed-helper-tr01",
        &[alice],
        &helper_tpl,
        json!({ "owner": alice, "watcher": bob }),
    );

    // Snapshot ledger state before simulation to prove A5 zero-mutation.
    let end_before = ledger_end(&svc);
    let acs_before = acs(&svc, alice);

    let report = simulate_exercise(
        &svc,
        "sim-tr01-sm02",
        &[alice],
        &helper_tpl,
        &helper_cid,
        "Run",
        json!({ "box": box_cid }),
    );
    assert_eq!(report.outcome, "accepted");
    assert!(report.engine.steps > 0, "expected positive engine steps");
    let trace = report.trace.as_ref().expect("trace must be present");
    assert!(trace.failure.is_none());

    // TR-A1: tree shape matches transaction events + fetch is marked ledgerEvent=false.
    verify_tr_a1(trace, report.transaction.as_ref().unwrap()).unwrap();
    let paths: Vec<&[usize]> = trace.nodes.iter().map(|n| n.path.as_slice()).collect();
    assert_eq!(
        paths,
        vec![
            &[0][..],
            &[0, 0][..],
            &[0, 1][..],
            &[0, 2][..],
            &[0, 2, 0][..],
            &[0, 3][..],
        ]
    );
    assert_eq!(trace.nodes[0].kind, "exercise");
    assert_eq!(trace.nodes[0].choice.as_deref(), Some("Run"));
    assert_eq!(trace.nodes[1].kind, "fetch");
    assert!(!trace.nodes[1].ledger_event);
    assert_eq!(trace.nodes[2].kind, "exercise");
    assert_eq!(trace.nodes[2].choice.as_deref(), Some("Peek"));
    assert_eq!(trace.nodes[3].kind, "exercise");
    assert_eq!(trace.nodes[3].choice.as_deref(), Some("Bump"));
    assert_eq!(trace.nodes[4].kind, "create");
    assert_eq!(trace.nodes[5].kind, "create");

    // TR-A2: exact step conservation across the whole tree.
    verify_tr_a2(trace, report.engine.steps).unwrap();
    assert!(
        trace.nodes[0].steps.inclusive == report.engine.steps,
        "single root inclusive must equal total engine.steps"
    );
    assert!(
        trace.nodes[0].steps.inclusive > trace.nodes[0].steps.exclusive,
        "parent inclusive must strictly exceed parent exclusive when children ran"
    );

    // A5: zero mutation under `"trace": true`.
    assert_eq!(ledger_end(&svc), end_before);
    assert_eq!(acs(&svc, alice), acs_before);

    // Also verify `lookup` node (`ledgerEvent: false`) + rolled-back `try` (`RbFetch`) + multi-command batch (`[0]`, `[1]`).
    let (st, item_sub) = post(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": {
                "commandId": "seed-item-tr01",
                "actAs": [alice],
                "commands": [
                    {
                        "CreateCommand": {
                            "templateId": item_tpl,
                            "createArguments": { "owner": alice, "label": "k1", "note": "v1" }
                        }
                    },
                    {
                        "CreateCommand": {
                            "templateId": prober_tpl,
                            "createArguments": { "owner": alice }
                        }
                    }
                ]
            }
        }),
    );
    assert_eq!(st, 200, "seed keys: {item_sub}");
    let prober_cid = item_sub["transaction"]["events"][1]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();

    // Multi-command batch: `[0]` CreateTwiceThenQuery (creates 2 items + 1 lookup), `[1]` RbFetch (rolled-back try with fetch).
    let (st, raw_text, body) = simulate_raw(
        &svc,
        &json!({
            "trace": true,
            "commands": {
                "commandId": "sim-tr01-lookup-and-rb",
                "actAs": [alice],
                "commands": [
                    {
                        "ExerciseCommand": {
                            "templateId": prober_tpl,
                            "contractId": prober_cid,
                            "choice": "CreateTwiceThenQuery",
                            "choiceArgument": { "lbl": "k1" }
                        }
                    },
                    {
                        "ExerciseCommand": {
                            "templateId": prober_tpl,
                            "contractId": prober_cid,
                            "choice": "RbFetch",
                            "choiceArgument": { "lbl": "k1" }
                        }
                    }
                ]
            }
        }),
    );
    assert_eq!(st, 200, "simulate lookup+rb failed: {raw_text}");
    let report2: SimulationReport = serde_json::from_value(body).expect("SimulationReport");
    assert_eq!(report2.outcome, "accepted");
    let trace2 = report2.trace.as_ref().expect("trace must be present");
    verify_tr_a1(trace2, report2.transaction.as_ref().unwrap()).unwrap();
    verify_tr_a2(trace2, report2.engine.steps).unwrap();

    // Verify `[0, 2]` is the `lookup` node marked `ledgerEvent == false` and `[1]` is the second root (`RbFetch`).
    let lookup_node = trace2
        .nodes
        .iter()
        .find(|n| n.path == vec![0, 2])
        .expect("lookup node at [0, 2]");
    assert_eq!(lookup_node.kind, "lookup");
    assert!(!lookup_node.ledger_event);
    assert!(
        trace2
            .nodes
            .iter()
            .any(|n| n.path == vec![1] && n.choice.as_deref() == Some("RbFetch")),
        "second root command must be at path [1]"
    );
    assert!(
        !trace2
            .nodes
            .iter()
            .any(|n| n.path.first() == Some(&1) && n.path.len() > 1),
        "rolled-back fetch inside RbFetch must not appear in committed trace tree"
    );
}

#[test]
fn tr_02_authorization_failure_root_and_nested_exact_path_and_missing_parties() {
    let _shared = TRACE_COUNTER_LOCK.read().unwrap();
    let (svc, _sync, parties) = setup_with_dars(
        &[dar_bytes(), key_diff_dar_bytes()],
        &["Alice", "Bob", "Carol"],
    );
    let alice = &parties[0];
    let bob = &parties[1];
    let carol = &parties[2];

    let asset_tpl = find_template_id(&svc, "AssetHolding", "AssetHolding");
    let prober_tpl = find_template_id(&svc, "Keys", "Prober");
    let multi3_tpl = find_template_id(&svc, "Keys", "MultiSig3");

    // 1. Root authorization failure (SM-03): create AssetHolding acting only as Alice (bank), missing Bob (owner).
    let (st, raw_text, body) = simulate_raw(
        &svc,
        &json!({
            "trace": true,
            "commands": {
                "commandId": "sim-tr02-root-auth",
                "actAs": [alice],
                "commands": [{
                    "CreateCommand": {
                        "templateId": asset_tpl,
                        "createArguments": {
                            "bank": alice,
                            "owner": bob,
                            "auditor": carol,
                            "assetSymbol": "USD",
                            "amount": "100.0"
                        }
                    }
                }]
            }
        }),
    );
    assert_eq!(st, 200, "simulate root auth: {raw_text}");
    let root_rep: SimulationReport = serde_json::from_value(body).expect("SimulationReport");
    assert_eq!(root_rep.outcome, "rejected");
    let root_err = root_rep.error.as_ref().expect("SimulationError");
    assert_eq!(root_err.code, "DAML_AUTHORIZATION_ERROR");
    assert!(
        root_err.message.contains(bob),
        "Canton error message must name missing party Bob: {}",
        root_err.message
    );
    let root_trace = root_rep.trace.as_ref().expect("trace must be present");
    let expected_missing_bob: BTreeSet<String> = [bob.clone()].into_iter().collect();
    verify_tr_a3(root_trace, &[0], &expected_missing_bob).unwrap();
    verify_tr_a2(root_trace, root_rep.engine.steps).unwrap();

    // 2. Nested create authorization failure (`Keys:Prober` -> `NestedAuthFail`):
    //    `[0]` exercise `NestedAuthFail` (ok) -> `[0, 0]` create Item(Alice) (ok) ->
    //    caught `try (abort "rb")` -> `[0, 1]` create Item(Bob) (MISSING Bob!).
    let prober_cid = submit_create_cid(
        &svc,
        "seed-prober-tr02",
        &[alice],
        &prober_tpl,
        json!({ "owner": alice }),
    );

    let nested_rep = simulate_exercise(
        &svc,
        "sim-tr02-nested-auth",
        &[alice],
        &prober_tpl,
        &prober_cid,
        "NestedAuthFail",
        json!({ "lbl": "nested", "other": bob }),
    );
    assert_eq!(nested_rep.outcome, "rejected");
    let nested_err = nested_rep.error.as_ref().expect("SimulationError");
    assert_eq!(nested_err.code, "DAML_AUTHORIZATION_ERROR");
    assert!(
        nested_err.message.contains(bob),
        "nested auth error must name missing party Bob: {}",
        nested_err.message
    );

    let nested_trace = nested_rep.trace.as_ref().expect("trace must be present");
    // Root [0] and first child [0, 0] MUST be authorized ("ok"), while [0, 1] carries missing=[Bob].
    assert_eq!(nested_trace.nodes[0].path, vec![0]);
    assert_eq!(
        nested_trace.nodes[0].authorization,
        TraceAuthorizationJson::Ok
    );
    assert_eq!(nested_trace.nodes[1].path, vec![0, 0]);
    assert_eq!(
        nested_trace.nodes[1].authorization,
        TraceAuthorizationJson::Ok
    );
    verify_tr_a3(nested_trace, &[0, 1], &expected_missing_bob).unwrap();
    verify_tr_a2(nested_trace, nested_rep.engine.steps).unwrap();

    // 3. Nested fetch authorization failure (`Keys:Prober` -> `NestedFetchAuth` with `readAs: [Bob]`):
    //    `[0, 0]` create Item(Alice) (ok), `[0, 1]` fetch MultiSig3(Bob, Carol, Bob) fails with missing stakeholders!
    let multi_cid = submit_create_cid(
        &svc,
        "seed-multi3-tr02",
        &[bob, carol],
        &multi3_tpl,
        json!({ "p1": bob, "p2": carol, "p3": bob }),
    );

    let (st, raw_text, body) = simulate_raw(
        &svc,
        &json!({
            "trace": true,
            "commands": {
                "commandId": "sim-tr02-nested-fetch-auth",
                "actAs": [alice],
                "readAs": [bob],
                "commands": [{
                    "ExerciseCommand": {
                        "templateId": prober_tpl,
                        "contractId": prober_cid,
                        "choice": "NestedFetchAuth",
                        "choiceArgument": { "lbl": "f", "multi": multi_cid }
                    }
                }]
            }
        }),
    );
    assert_eq!(st, 200, "simulate nested fetch auth: {raw_text}");
    let fetch_rep: SimulationReport = serde_json::from_value(body).expect("SimulationReport");
    assert_eq!(fetch_rep.outcome, "rejected");
    let fetch_trace = fetch_rep.trace.as_ref().expect("trace must be present");
    let expected_missing_stakeholders: BTreeSet<String> =
        [bob.clone(), carol.clone()].into_iter().collect();
    verify_tr_a3(fetch_trace, &[0, 1], &expected_missing_stakeholders).unwrap();
    assert_eq!(fetch_trace.nodes[2].kind, "fetch");
    assert!(!fetch_trace.nodes[2].ledger_event);
    verify_tr_a2(fetch_trace, fetch_rep.engine.steps).unwrap();
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let (mut out, mut cd) = (Vec::new(), Vec::new());
    let put_u16 = |buf: &mut Vec<u8>, v: u16| buf.extend_from_slice(&v.to_le_bytes());
    let put_u32 = |buf: &mut Vec<u8>, v: u32| buf.extend_from_slice(&v.to_le_bytes());
    for (name, data) in entries {
        let (off, crc, len, nb) = (
            out.len() as u32,
            crc32_ieee(data),
            data.len() as u32,
            name.as_bytes(),
        );
        put_u32(&mut out, 0x0403_4b50);
        for v in [20u16, 0, 0, 0, 0] {
            put_u16(&mut out, v);
        }
        for v in [crc, len, len] {
            put_u32(&mut out, v);
        }
        put_u16(&mut out, nb.len() as u16);
        put_u16(&mut out, 0);
        out.extend_from_slice(nb);
        out.extend_from_slice(data);

        put_u32(&mut cd, 0x0201_4b50);
        for v in [20u16, 20, 0, 0, 0, 0] {
            put_u16(&mut cd, v);
        }
        for v in [crc, len, len] {
            put_u32(&mut cd, v);
        }
        for v in [nb.len() as u16, 0, 0, 0, 0] {
            put_u16(&mut cd, v);
        }
        put_u32(&mut cd, 0);
        put_u32(&mut cd, off);
        cd.extend_from_slice(nb);
    }
    let (cd_off, cd_sz, cnt) = (out.len() as u32, cd.len() as u32, entries.len() as u16);
    out.extend_from_slice(&cd);
    put_u32(&mut out, 0x0605_4b50);
    for v in [0u16, 0, cnt, cnt] {
        put_u16(&mut out, v);
    }
    put_u32(&mut out, cd_sz);
    put_u32(&mut out, cd_off);
    put_u16(&mut out, 0);
    out
}

/// Constructs a valid Daml-LF 2.1 DAR containing `TraceProbe:Probe` with explicit Daml-LF
/// `Expr.location` metadata (0-based protobuf -> 1-based report) on:
/// - `FailAssert`: `throw AssertionFailed "bad input"` at `TraceProbe:27:9`
/// - `FailError`: `ERROR "boom error"` at `TraceProbe:34:11`
/// - `FailStatus`: `FAIL_WITH_STATUS "CUSTOM_ERR" 9 "status failed" emptyMap` at `TraceProbe:41:13`
/// - `NestedFail`: `exercise self FailAssert` at callsite `TraceProbe:48:9`
fn build_location_probe_dar() -> Vec<u8> {
    let mut strings: Vec<String> = Vec::new();
    let mut intern_str = |s: &str| -> i32 {
        if let Some(pos) = strings.iter().position(|x| x == s) {
            return pos as i32;
        }
        let idx = strings.len() as i32;
        strings.push(s.to_string());
        idx
    };

    let mut dnames: Vec<lf2::InternedDottedName> = Vec::new();
    let mut intern_dname = |parts: &[&str], intern_str: &mut dyn FnMut(&str) -> i32| -> i32 {
        let segs: Vec<i32> = parts.iter().map(|p| intern_str(p)).collect();
        let idx = dnames.len() as i32;
        dnames.push(lf2::InternedDottedName {
            segments_interned_str: segs,
        });
        idx
    };

    let s_pkg_name = intern_str("trace-probe");
    let s_pkg_ver = intern_str("1.0.0");
    let s_owner = intern_str("owner");
    let s_this = intern_str("this");
    let s_self = intern_str("self");
    let s_arg = intern_str("arg");
    let s_message = intern_str("message");
    let s_fail_assert = intern_str("FailAssert");
    let s_fail_error = intern_str("FailError");
    let s_fail_status = intern_str("FailStatus");
    let s_nested_fail = intern_str("NestedFail");
    let s_bad_input = intern_str("bad input");
    let s_boom_error = intern_str("boom error");
    let s_custom_err = intern_str("CUSTOM_ERR");
    let s_status_failed = intern_str("status failed");

    let d_mod = intern_dname(&["TraceProbe"], &mut intern_str);
    let d_probe = intern_dname(&["Probe"], &mut intern_str);
    let d_fail_assert_arg = intern_dname(&["FailAssert"], &mut intern_str);
    let d_fail_error_arg = intern_dname(&["FailError"], &mut intern_str);
    let d_fail_status_arg = intern_dname(&["FailStatus"], &mut intern_str);
    let d_nested_fail_arg = intern_dname(&["NestedFail"], &mut intern_str);
    let d_assert_mod = intern_dname(&["DA", "Exception", "AssertionFailed"], &mut intern_str);
    let d_assert_exc = intern_dname(&["AssertionFailed"], &mut intern_str);

    let self_pkg = || lf2::SelfOrImportedPackageId {
        sum: Some(lf2::self_or_imported_package_id::Sum::SelfPackageId(
            lf2::Unit {},
        )),
    };
    let probe_mod = lf2::ModuleId {
        package_id: Some(self_pkg()),
        module_name_interned_dname: d_mod,
    };
    let assert_mod = lf2::ModuleId {
        package_id: Some(self_pkg()),
        module_name_interned_dname: d_assert_mod,
    };
    let probe_tycon = lf2::TypeConId {
        module: Some(probe_mod),
        name_interned_dname: d_probe,
    };
    let assert_tycon = lf2::TypeConId {
        module: Some(assert_mod),
        name_interned_dname: d_assert_exc,
    };

    let mut interned_types: Vec<lf2::Type> = Vec::new();
    let mut intern_ty = |t: lf2::Type| -> lf2::Type {
        let idx = interned_types.len() as i32;
        interned_types.push(t);
        lf2::Type {
            sum: Some(lf2::r#type::Sum::InternedType(idx)),
        }
    };
    let builtin_ty = |b: lf2::BuiltinType, args: Vec<lf2::Type>| lf2::Type {
        sum: Some(lf2::r#type::Sum::Builtin(lf2::r#type::Builtin {
            builtin: b as i32,
            args,
        })),
    };
    let con_ty = |tycon: lf2::TypeConId| lf2::Type {
        sum: Some(lf2::r#type::Sum::Con(lf2::r#type::Con {
            tycon: Some(tycon),
            args: Vec::new(),
        })),
    };

    let t_party = intern_ty(builtin_ty(lf2::BuiltinType::Party, vec![]));
    let t_text = intern_ty(builtin_ty(lf2::BuiltinType::Text, vec![]));
    let t_unit = intern_ty(builtin_ty(lf2::BuiltinType::Unit, vec![]));
    let t_assert_exc = con_ty(assert_tycon);
    let wrap_pure = |expr: lf2::Expr| lf2::Expr {
        location: None,
        sum: Some(lf2::expr::Sum::Update(Box::new(lf2::Update {
            sum: Some(lf2::update::Sum::Pure(Box::new(lf2::Pure {
                r#type: Some(t_unit.clone()),
                expr: Some(Box::new(expr)),
            }))),
        }))),
    };

    let arg_ty = |dname: i32| -> lf2::Type {
        con_ty(lf2::TypeConId {
            module: Some(probe_mod),
            name_interned_dname: dname,
        })
    };

    let make_loc = |line_zero: i32, col_zero: i32| {
        Some(lf2::Location {
            module: Some(probe_mod),
            range: Some(lf2::location::Range {
                start_line: line_zero,
                start_col: col_zero,
                end_line: line_zero,
                end_col: col_zero + 12,
            }),
        })
    };

    let owner_singleton = lf2::Expr {
        location: None,
        sum: Some(lf2::expr::Sum::Cons(Box::new(lf2::expr::Cons {
            r#type: Some(t_party.clone()),
            front: vec![lf2::Expr {
                location: None,
                sum: Some(lf2::expr::Sum::RecProj(Box::new(lf2::expr::RecProj {
                    tycon: Some(lf2::r#type::Con {
                        tycon: Some(probe_tycon),
                        args: Vec::new(),
                    }),
                    field_interned_str: s_owner,
                    record: Some(Box::new(lf2::Expr {
                        location: None,
                        sum: Some(lf2::expr::Sum::VarInternedStr(s_this)),
                    })),
                }))),
            }],
            tail: Some(Box::new(lf2::Expr {
                location: None,
                sum: Some(lf2::expr::Sum::Nil(lf2::expr::Nil {
                    r#type: Some(t_party.clone()),
                })),
            })),
        }))),
    };

    let lit_text = |idx: i32| lf2::Expr {
        location: None,
        sum: Some(lf2::expr::Sum::BuiltinLit(lf2::BuiltinLit {
            sum: Some(lf2::builtin_lit::Sum::TextInternedStr(idx)),
        })),
    };
    let builtin_tyapp = |b: lf2::BuiltinFunction, ty: lf2::Type| lf2::Expr {
        location: None,
        sum: Some(lf2::expr::Sum::TyApp(Box::new(lf2::expr::TyApp {
            expr: Some(Box::new(lf2::Expr {
                location: None,
                sum: Some(lf2::expr::Sum::Builtin(b as i32)),
            })),
            types: vec![ty],
        }))),
    };

    // Line 27, col 9 (0-based 26, 8): throw AssertionFailed { message = "bad input" }
    let fail_assert_update = wrap_pure(lf2::Expr {
        location: make_loc(26, 8),
        sum: Some(lf2::expr::Sum::Throw(Box::new(lf2::expr::Throw {
            return_type: Some(t_unit.clone()),
            exception_type: Some(t_assert_exc.clone()),
            exception_expr: Some(Box::new(lf2::Expr {
                location: None,
                sum: Some(lf2::expr::Sum::RecCon(lf2::expr::RecCon {
                    tycon: Some(lf2::r#type::Con {
                        tycon: Some(assert_tycon),
                        args: Vec::new(),
                    }),
                    fields: vec![lf2::FieldWithExpr {
                        field_interned_str: s_message,
                        expr: Some(lit_text(s_bad_input)),
                    }],
                })),
            })),
        }))),
    });

    // Line 34, col 11 (0-based 33, 10): ERROR @Unit "boom error"
    let fail_error_update = wrap_pure(lf2::Expr {
        location: make_loc(33, 10),
        sum: Some(lf2::expr::Sum::App(Box::new(lf2::expr::App {
            fun: Some(Box::new(builtin_tyapp(
                lf2::BuiltinFunction::Error,
                t_unit.clone(),
            ))),
            args: vec![lit_text(s_boom_error)],
        }))),
    });

    // Line 41, col 13 (0-based 40, 12): FAIL_WITH_STATUS @Unit "CUSTOM_ERR" 9 "status failed" (TEXTMAP_EMPTY @Text)
    let fail_status_update = wrap_pure(lf2::Expr {
        location: make_loc(40, 12),
        sum: Some(lf2::expr::Sum::App(Box::new(lf2::expr::App {
            fun: Some(Box::new(builtin_tyapp(
                lf2::BuiltinFunction::FailWithStatus,
                t_unit.clone(),
            ))),
            args: vec![
                lit_text(s_custom_err),
                lf2::Expr {
                    location: None,
                    sum: Some(lf2::expr::Sum::BuiltinLit(lf2::BuiltinLit {
                        sum: Some(lf2::builtin_lit::Sum::FailureCategory(9)),
                    })),
                },
                lit_text(s_status_failed),
                builtin_tyapp(lf2::BuiltinFunction::TextmapEmpty, t_text.clone()),
            ],
        }))),
    });

    // Line 48, col 9 (0-based 47, 8): nested `exercise self FailAssert`
    let nested_fail_update = lf2::Expr {
        location: make_loc(47, 8),
        sum: Some(lf2::expr::Sum::Update(Box::new(lf2::Update {
            sum: Some(lf2::update::Sum::Exercise(Box::new(
                lf2::update::Exercise {
                    template: Some(probe_tycon),
                    choice_interned_str: s_fail_assert,
                    cid: Some(Box::new(lf2::Expr {
                        location: None,
                        sum: Some(lf2::expr::Sum::VarInternedStr(s_self)),
                    })),
                    arg: Some(Box::new(lf2::Expr {
                        location: None,
                        sum: Some(lf2::expr::Sum::RecCon(lf2::expr::RecCon {
                            tycon: Some(lf2::r#type::Con {
                                tycon: Some(lf2::TypeConId {
                                    module: Some(probe_mod),
                                    name_interned_dname: d_fail_assert_arg,
                                }),
                                args: Vec::new(),
                            }),
                            fields: Vec::new(),
                        })),
                    })),
                },
            ))),
        }))),
    };

    let empty_record = |name_interned_dname: i32| lf2::DefDataType {
        name_interned_dname,
        params: Vec::new(),
        serializable: true,
        location: None,
        data_cons: Some(lf2::def_data_type::DataCons::Record(
            lf2::def_data_type::Fields { fields: Vec::new() },
        )),
    };
    let make_choice = |name_str: i32, arg_dname: i32, update: lf2::Expr| lf2::TemplateChoice {
        location: None,
        name_interned_str: name_str,
        consuming: false,
        controllers: Some(owner_singleton.clone()),
        observers: None,
        arg_binder: Some(lf2::VarWithType {
            var_interned_str: s_arg,
            r#type: Some(arg_ty(arg_dname)),
        }),
        ret_type: Some(t_unit.clone()),
        update: Some(update),
        self_binder_interned_str: s_self,
        authorizers: None,
    };

    let probe_module = lf2::Module {
        name_interned_dname: d_mod,
        flags: Some(lf2::FeatureFlags {
            forbid_party_literals: true,
            dont_divulge_contract_ids_in_create_arguments: true,
            dont_disclose_non_consuming_choices_to_observers: true,
        }),
        data_types: vec![
            lf2::DefDataType {
                name_interned_dname: d_probe,
                params: Vec::new(),
                serializable: true,
                location: None,
                data_cons: Some(lf2::def_data_type::DataCons::Record(
                    lf2::def_data_type::Fields {
                        fields: vec![lf2::FieldWithType {
                            field_interned_str: s_owner,
                            r#type: Some(t_party),
                        }],
                    },
                )),
            },
            empty_record(d_fail_assert_arg),
            empty_record(d_fail_error_arg),
            empty_record(d_fail_status_arg),
            empty_record(d_nested_fail_arg),
        ],
        templates: vec![lf2::DefTemplate {
            tycon_interned_dname: d_probe,
            param_interned_str: s_this,
            precond: None,
            signatories: Some(owner_singleton.clone()),
            observers: None,
            choices: vec![
                make_choice(s_fail_assert, d_fail_assert_arg, fail_assert_update),
                make_choice(s_fail_error, d_fail_error_arg, fail_error_update),
                make_choice(s_fail_status, d_fail_status_arg, fail_status_update),
                make_choice(s_nested_fail, d_nested_fail_arg, nested_fail_update),
            ],
            location: None,
            key: None,
            implements: Vec::new(),
        }],
        ..Default::default()
    };

    let s_e = intern_str("e");
    let assert_module = lf2::Module {
        name_interned_dname: d_assert_mod,
        flags: Some(lf2::FeatureFlags {
            forbid_party_literals: true,
            dont_divulge_contract_ids_in_create_arguments: true,
            dont_disclose_non_consuming_choices_to_observers: true,
        }),
        data_types: vec![lf2::DefDataType {
            name_interned_dname: d_assert_exc,
            params: Vec::new(),
            serializable: true,
            location: None,
            data_cons: Some(lf2::def_data_type::DataCons::Record(
                lf2::def_data_type::Fields {
                    fields: vec![lf2::FieldWithType {
                        field_interned_str: s_message,
                        r#type: Some(t_text),
                    }],
                },
            )),
        }],
        exceptions: vec![lf2::DefException {
            name_interned_dname: d_assert_exc,
            location: None,
            message: Some(lf2::Expr {
                location: None,
                sum: Some(lf2::expr::Sum::Abs(Box::new(lf2::expr::Abs {
                    param: vec![lf2::VarWithType {
                        var_interned_str: s_e,
                        r#type: Some(t_assert_exc),
                    }],
                    body: Some(Box::new(lf2::Expr {
                        location: None,
                        sum: Some(lf2::expr::Sum::RecProj(Box::new(lf2::expr::RecProj {
                            tycon: Some(lf2::r#type::Con {
                                tycon: Some(lf2::TypeConId {
                                    module: Some(lf2::ModuleId {
                                        package_id: Some(self_pkg()),
                                        module_name_interned_dname: d_assert_mod,
                                    }),
                                    name_interned_dname: d_assert_exc,
                                }),
                                args: Vec::new(),
                            }),
                            field_interned_str: s_message,
                            record: Some(Box::new(lf2::Expr {
                                location: None,
                                sum: Some(lf2::expr::Sum::VarInternedStr(s_e)),
                            })),
                        }))),
                    })),
                }))),
            }),
        }],
        ..Default::default()
    };

    let pkg = lf2::Package {
        modules: vec![probe_module, assert_module],
        interned_strings: strings,
        interned_dotted_names: dnames,
        metadata: Some(lf2::PackageMetadata {
            name_interned_str: s_pkg_name,
            version_interned_str: s_pkg_ver,
            upgraded_package_id: None,
        }),
        interned_types,
        ..Default::default()
    };

    let payload = ArchivePayload {
        minor: "1".to_string(),
        patch: 0,
        sum: Some(archive_payload::Sum::DamlLf2(pkg.encode_to_vec())),
    };
    let payload_bytes = payload.encode_to_vec();
    let pkg_id = hex::encode(Sha256::digest(&payload_bytes));
    let archive = Archive {
        hash_function: HashFunction::Sha256 as i32,
        payload: payload_bytes,
        hash: pkg_id.clone(),
    };
    let dalf_bytes = archive.encode_to_vec();
    let dalf_name = format!("trace-probe-1.0.0-{pkg_id}.dalf");
    let manifest = format!(
        "Manifest-Version: 1.0\r\nMain-Dalf: {dalf_name}\r\nDalfs: {dalf_name}\r\nFormat: daml-lf\r\nEncryption: non-encrypted\r\n"
    );
    build_stored_zip(&[
        ("META-INF/MANIFEST.MF", manifest.as_bytes()),
        (&dalf_name, &dalf_bytes),
    ])
}

#[test]
fn tr_03_source_location_accuracy_on_assert_abort_and_synthetic_error_fail_with_status() {
    let _shared = TRACE_COUNTER_LOCK.read().unwrap();
    let (svc, _sync, parties) = setup_with_dars(
        &[
            build_location_probe_dar(),
            dar_bytes(),
            key_diff_dar_bytes(),
        ],
        &["Alice", "Bob", "Carol"],
    );
    let alice = &parties[0];
    let bob = &parties[1];
    let carol = &parties[2];

    let probe_tpl = find_template_id(&svc, "TraceProbe", "Probe");
    let asset_tpl = find_template_id(&svc, "AssetHolding", "AssetHolding");
    let prober_tpl = find_template_id(&svc, "Keys", "Prober");

    let probe_cid = submit_create_cid(
        &svc,
        "seed-loc-probe-tr03",
        &[alice],
        &probe_tpl,
        json!({ "owner": alice }),
    );

    // Check TR-A4 for FailAssert (27:9), FailError (34:11), FailStatus (41:13).
    for (cmd_id, choice, expected_kind, exp_line, exp_col) in [
        ("sim-tr03-probe-assert", "FailAssert", "assert", 27u32, 9u32),
        ("sim-tr03-probe-error", "FailError", "exception", 34, 11),
        ("sim-tr03-probe-status", "FailStatus", "exception", 41, 13),
    ] {
        let rep = simulate_exercise(
            &svc,
            cmd_id,
            &[alice],
            &probe_tpl,
            &probe_cid,
            choice,
            json!({}),
        );
        assert_eq!(rep.outcome, "rejected");
        let trace = rep.trace.as_ref().expect("trace");
        let fail = trace.failure.as_ref().expect("failure");
        assert_eq!(fail.path, vec![0]);
        assert_eq!(fail.kind, expected_kind);
        let loc = fail.location.as_ref().expect("location must be present");
        assert_eq!(
            (loc.module.as_str(), loc.line, loc.column),
            ("TraceProbe", exp_line, exp_col)
        );
        verify_tr_a2(trace, rep.engine.steps).unwrap();
    }

    // 4. TR-A4 nested: `NestedFail` at TraceProbe:48:9 exercises `FailAssert` which fails at TraceProbe:27:9!
    let rep = simulate_exercise(
        &svc,
        "sim-tr03-probe-nested",
        &[alice],
        &probe_tpl,
        &probe_cid,
        "NestedFail",
        json!({}),
    );
    assert_eq!(rep.outcome, "rejected");
    let trace = rep.trace.as_ref().expect("trace");
    let fail = trace.failure.as_ref().expect("failure");
    assert_eq!(fail.path, vec![0, 0]);
    assert_eq!(fail.kind, "assert");
    let fail_loc = fail.location.as_ref().expect("nested failure location");
    assert_eq!(
        (fail_loc.module.as_str(), fail_loc.line, fail_loc.column),
        ("TraceProbe", 27, 9)
    );
    // Child node [0, 0] also records its callsite location in parent `NestedFail` (line 48, col 9).
    let child_loc = trace.nodes[1]
        .location
        .as_ref()
        .expect("child callsite location");
    assert_eq!(
        (child_loc.module.as_str(), child_loc.line, child_loc.column),
        ("TraceProbe", 48, 9)
    );
    verify_tr_a2(trace, rep.engine.steps).unwrap();

    // 5. DARs compiled without choice-body Expr.location (`key-diff.dar`, `sample-contract.dar`):
    //    must report exact `kind`, exact `path`, exact `TR-A2`, and `location: null` (never leaking
    //    bogus `daml-stdlib` internal line numbers as user module lines).
    let prober_cid = submit_create_cid(
        &svc,
        "seed-prober-tr03",
        &[alice],
        &prober_tpl,
        json!({ "owner": alice }),
    );
    let asset_cid = submit_create_cid(
        &svc,
        "seed-asset-tr03",
        &[alice, bob],
        &asset_tpl,
        json!({
            "bank": alice,
            "owner": bob,
            "auditor": carol,
            "assetSymbol": "USD",
            "amount": "100.0"
        }),
    );

    let rep = simulate_exercise(
        &svc,
        "sim-tr03-keys-fail-assert",
        &[alice],
        &prober_tpl,
        &prober_cid,
        "FailAssert",
        json!({}),
    );
    assert_eq!(rep.outcome, "rejected");
    let trace = rep.trace.as_ref().unwrap();
    let fail = trace.failure.as_ref().unwrap();
    assert_eq!(fail.path, vec![0]);
    assert_eq!(fail.kind, "assert");
    assert_eq!(fail.location, None);
    verify_tr_a2(trace, rep.engine.steps).unwrap();

    let rep = simulate_exercise(
        &svc,
        "sim-tr03-asset-split",
        &[bob],
        &asset_tpl,
        &asset_cid,
        "SplitTransfer",
        json!({ "transferAmount": "150.0", "recipient": carol }),
    );
    assert_eq!(rep.outcome, "rejected");
    let trace = rep.trace.as_ref().unwrap();
    let fail = trace.failure.as_ref().unwrap();
    assert_eq!(fail.path, vec![0]);
    assert_eq!(fail.kind, "assert");
    assert_eq!(fail.location, None);
    verify_tr_a2(trace, rep.engine.steps).unwrap();
}

#[test]
fn tr_04_disabled_zero_overhead_and_strict_boolean_validation() {
    let _exclusive = TRACE_COUNTER_LOCK.write().unwrap();
    let (svc, _sync, parties) = setup_with_dars(&[dar_bytes()], &["Alice", "Bob", "Carol"]);
    let alice = &parties[0];
    let bob = &parties[1];
    let carol = &parties[2];
    let asset_tpl = find_template_id(&svc, "AssetHolding", "AssetHolding");

    let base_commands = json!({
        "commandId": "sim-tr04-sm01",
        "actAs": [alice, bob],
        "commands": [{
            "CreateCommand": {
                "templateId": asset_tpl,
                "createArguments": {
                    "bank": alice,
                    "owner": bob,
                    "auditor": carol,
                    "assetSymbol": "USD",
                    "amount": "50.0"
                }
            }
        }]
    });

    // 1. Omitted `"trace"` -> instrumentation counter delta MUST be strictly 0 and key omitted!
    let count_before_omit = trace_node_instrumentation_count();
    let (st, raw_omit, mut body_omit) = simulate_raw(&svc, &json!({ "commands": base_commands }));
    let count_after_omit = trace_node_instrumentation_count();
    assert_eq!(st, 200, "omitted trace failed: {raw_omit}");
    assert_eq!(
        count_after_omit - count_before_omit,
        0,
        "TR-A5 violation: instrumentation counter incremented without trace"
    );
    assert!(
        body_omit.get("trace").is_none(),
        "omitted trace must not emit `trace` field in SimulationReport"
    );

    // 2. Explicit `"trace": false` -> instrumentation counter delta MUST be strictly 0 and byte-identical (sans evalMicros)!
    let count_before_false = trace_node_instrumentation_count();
    let (st, raw_false, mut body_false) =
        simulate_raw(&svc, &json!({ "trace": false, "commands": base_commands }));
    let count_after_false = trace_node_instrumentation_count();
    assert_eq!(st, 200, "trace=false failed: {raw_false}");
    assert_eq!(
        count_after_false - count_before_false,
        0,
        "TR-A5 violation: instrumentation counter incremented with trace=false"
    );
    assert!(
        body_false.get("trace").is_none(),
        "trace=false must omit `trace` field in SimulationReport"
    );
    body_omit["engine"]["evalMicros"] = json!(0);
    body_false["engine"]["evalMicros"] = json!(0);
    assert_eq!(body_omit, body_false);

    // 3. Explicit `"trace": true` -> instrumentation counter delta MUST be > 0!
    let count_before_true = trace_node_instrumentation_count();
    let (st, raw_true, body_true) =
        simulate_raw(&svc, &json!({ "trace": true, "commands": base_commands }));
    let count_after_true = trace_node_instrumentation_count();
    assert_eq!(st, 200, "trace=true failed: {raw_true}");
    assert!(
        count_after_true > count_before_true,
        "expected instrumentation counter > 0 when trace=true"
    );
    assert!(body_true.get("trace").is_some());

    // 4. Non-boolean `"trace"` values MUST return HTTP 400 BEFORE incrementing SIMULATE_INTERPRETATION_CALLS!
    for bad_trace in [json!("yes"), json!(123), json!({}), json!([]), json!(null)] {
        let calls_before = simulate_interpretation_calls();
        let instr_before = trace_node_instrumentation_count();
        let (st, text, _) = simulate_raw(
            &svc,
            &json!({ "trace": bad_trace, "commands": base_commands }),
        );
        assert_eq!(
            st, 400,
            "non-boolean trace={bad_trace} must return HTTP 400, got {st}: {text}"
        );
        assert_eq!(
            simulate_interpretation_calls() - calls_before,
            0,
            "SM-10 violation: malformed trace={bad_trace} incremented SIMULATE_INTERPRETATION_CALLS"
        );
        assert_eq!(
            trace_node_instrumentation_count() - instr_before,
            0,
            "TR-A5 violation: malformed trace={bad_trace} incremented instrumentation counter"
        );
    }
}

#[test]
fn negative_control_double_counted_exclusive_fails_tr_a2() {
    let _shared = TRACE_COUNTER_LOCK.read().unwrap();
    let (svc, _sync, parties) = setup_with_dars(&[events_dar_bytes()], &["Alice", "Bob"]);
    let alice = &parties[0];
    let bob = &parties[1];
    let box_tpl = find_template_id(&svc, "Events", "Box");
    let helper_tpl = find_template_id(&svc, "Events", "Helper");

    let box_cid = submit_create_cid(
        &svc,
        "nc1-box",
        &[alice],
        &box_tpl,
        json!({ "owner": alice, "watcher": bob, "n": "1" }),
    );
    let helper_cid = submit_create_cid(
        &svc,
        "nc1-helper",
        &[alice],
        &helper_tpl,
        json!({ "owner": alice, "watcher": bob }),
    );

    let report = simulate_exercise(
        &svc,
        "nc1-sim",
        &[alice],
        &helper_tpl,
        &helper_cid,
        "Run",
        json!({ "box": box_cid }),
    );
    let mut mutated = report.trace.clone().unwrap();
    verify_tr_a2(&mutated, report.engine.steps).expect("unmodified trace must pass TR-A2");

    // Inject negative-control defect: double-count child [0, 2] exclusive steps into parent [0] exclusive.
    let child_excl = mutated
        .nodes
        .iter()
        .find(|n| n.path == vec![0, 2])
        .unwrap()
        .steps
        .exclusive;
    assert!(child_excl > 0);
    mutated.nodes[0].steps.exclusive = mutated.nodes[0].steps.exclusive.saturating_add(child_excl);

    let err = verify_tr_a2(&mutated, report.engine.steps)
        .expect_err("double-counting child exclusive into parent MUST fail TR-A2");
    assert!(err.contains("TR-A2 violation"), "unexpected err: {err}");
}

#[test]
fn negative_control_root_path_on_nested_auth_failure_fails_tr_a3() {
    let _shared = TRACE_COUNTER_LOCK.read().unwrap();
    let (svc, _sync, parties) = setup_with_dars(&[key_diff_dar_bytes()], &["Alice", "Bob"]);
    let alice = &parties[0];
    let bob = &parties[1];
    let prober_tpl = find_template_id(&svc, "Keys", "Prober");

    let prober_cid = submit_create_cid(
        &svc,
        "nc2-seed",
        &[alice],
        &prober_tpl,
        json!({ "owner": alice }),
    );

    let report = simulate_exercise(
        &svc,
        "nc2-sim",
        &[alice],
        &prober_tpl,
        &prober_cid,
        "NestedAuthFail",
        json!({ "lbl": "nc2", "other": bob }),
    );
    let mut mutated = report.trace.unwrap();
    let expected_missing: BTreeSet<String> = [bob.clone()].into_iter().collect();
    verify_tr_a3(&mutated, &[0, 1], &expected_missing).expect("unmodified trace must pass TR-A3");

    // Inject negative-control defect: report root [0] instead of nested failing child [0, 1].
    mutated.failure.as_mut().unwrap().path = vec![0];

    let err = verify_tr_a3(&mutated, &[0, 1], &expected_missing)
        .expect_err("reporting root [0] for nested failure MUST fail TR-A3");
    assert!(err.contains("TR-A3 violation"), "unexpected err: {err}");
}
