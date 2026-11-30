#![allow(clippy::unwrap_used, reason = "integration test")]
//! External ecosystem compatibility regression tests for HTTP JSON Ledger API & backend
//! (Bugs #6, #7, #10, #11, #12, #13, #14, #15, #16, #17, #18, #19).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ledger_json_api::auth::sign_token;
use ledger_json_api::http::{run_server_with, HttpLimits};
use ledger_json_api::{dispatch_request, AuthConfig, ExecutionService, HttpRequest};
use serde_json::{json, Value};

fn sample_dar_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/target/sample-contract.dar")
}

fn call(
    svc: &ExecutionService,
    method: &str,
    path: &str,
    body: Option<Value>,
    headers: HashMap<String, String>,
    query_params: HashMap<String, String>,
) -> (u16, Value) {
    let req = HttpRequest {
        method: method.into(),
        path: path.into(),
        query_params,
        headers,
        body: body.map_or_else(Vec::new, |v| serde_json::to_vec(&v).unwrap()),
    };
    let resp = dispatch_request(svc, &req);
    let parsed = serde_json::from_slice(&resp.body)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&resp.body).into_owned()));
    (resp.status, parsed)
}

fn post(svc: &ExecutionService, path: &str, body: Value) -> (u16, Value) {
    call(
        svc,
        "POST",
        path,
        Some(body),
        HashMap::new(),
        HashMap::new(),
    )
}

fn get(svc: &ExecutionService, path: &str) -> (u16, Value) {
    call(svc, "GET", path, None, HashMap::new(), HashMap::new())
}

fn allocate_party(svc: &ExecutionService, hint: &str) -> String {
    let (st, v) = post(svc, "/v2/parties", json!({ "partyIdHint": hint }));
    assert_eq!(st, 200, "allocate_party({hint}): {v}");
    v["partyDetails"]["party"].as_str().unwrap().to_string()
}

fn sign_hs256(secret: &str, claims: &Value) -> String {
    sign_token(secret, claims)
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn send_raw_http(port: u16, bytes: &[u8]) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(bytes).unwrap();
    stream.flush().unwrap();
    let mut out = Vec::new();
    let _ = stream.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn bug06_chunked_transfer_encoding_decode_and_guards() {
    let svc = Arc::new(ExecutionService::new());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let shutdown = Arc::new(AtomicBool::new(false));
    let s_bg = Arc::clone(&svc);
    let sh_bg = Arc::clone(&shutdown);
    let limits = HttpLimits {
        max_body_bytes: 64,
        ..HttpLimits::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with(s_bg, listener, sh_bg, limits);
    });
    std::thread::sleep(Duration::from_millis(20));

    // 1. Valid multi-chunk POST /v2/parties with chunk extension and trailer header.
    let part1 = r#"{"partyIdHint":"#;
    let part2 = r#""ChunkedDotNet"}"#;
    let chunked_req = format!(
        "POST /v2/parties HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x};ext=1\r\n{}\r\n{:x}\r\n{}\r\n0\r\nX-Trailer: ok\r\n\r\n",
        part1.len(),
        part1,
        part2.len(),
        part2
    );
    let resp = send_raw_http(port, chunked_req.as_bytes());
    assert!(
        resp.starts_with("HTTP/1.1 200 "),
        "chunked POST failed: {resp}"
    );
    assert!(
        resp.contains("ChunkedDotNet::"),
        "party not allocated: {resp}"
    );

    // 2. Both Transfer-Encoding and Content-Length -> 400.
    let both = "POST /v2/parties HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n";
    let both_resp = send_raw_http(port, both.as_bytes());
    assert!(
        both_resp.starts_with("HTTP/1.1 400 "),
        "expected 400: {both_resp}"
    );

    // 3. Unknown Transfer-Encoding -> 501.
    let unknown = "POST /v2/parties HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip\r\n\r\n";
    let unknown_resp = send_raw_http(port, unknown.as_bytes());
    assert!(
        unknown_resp.starts_with("HTTP/1.1 501 "),
        "expected 501: {unknown_resp}"
    );

    // 4. Duplicate chunked -> 400.
    let dup = "POST /v2/parties HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n";
    let dup_resp = send_raw_http(port, dup.as_bytes());
    assert!(
        dup_resp.starts_with("HTTP/1.1 400 "),
        "expected 400: {dup_resp}"
    );

    // 5. Exceeding max_body_bytes (64) -> 413 Payload Too Large.
    let big = "a".repeat(80);
    let too_big = format!(
        "POST /v2/parties HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        big.len(),
        big
    );
    let big_resp = send_raw_http(port, too_big.as_bytes());
    assert!(
        big_resp.starts_with("HTTP/1.1 413 "),
        "expected 413: {big_resp}"
    );

    // 6. Malformed chunk size -> 400.
    let bad_size = "POST /v2/parties HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\nab\r\n0\r\n\r\n";
    let bad_size_resp = send_raw_http(port, bad_size.as_bytes());
    assert!(
        bad_size_resp.starts_with("HTTP/1.1 400 "),
        "expected 400: {bad_size_resp}"
    );

    shutdown.store(true, Ordering::SeqCst);
}

#[test]
fn bug07_startup_dar_vetting_preferred_packages_and_hash_name() {
    let svc = ExecutionService::new();
    svc.load_dar(&sample_dar_path())
        .expect("load sample-contract.dar");
    let bank = allocate_party(&svc, "Bank");
    let alice = allocate_party(&svc, "Alice");
    let auditor = allocate_party(&svc, "Auditor");

    // 1. GET /v2/package-vetting exposes vetted packages from startup --dar.
    let (st, vetting) = get(&svc, "/v2/package-vetting");
    assert_eq!(st, 200, "vetting: {vetting}");
    let groups = vetting["vettedPackages"].as_array().unwrap();
    assert!(
        !groups.is_empty(),
        "expected vetted packages for --dar: {vetting}"
    );
    let pkgs = groups[0]["packages"].as_array().unwrap();
    assert!(
        pkgs.iter().any(|p| p["packageName"] == "sample-contract"),
        "sample-contract missing from vettedPackages: {vetting}"
    );

    // 2. GET /v2/interactive-submission/preferred-package-version resolves sample-contract.
    let mut qp = HashMap::new();
    qp.insert("package-name".into(), "sample-contract".into());
    qp.insert("parties".into(), alice.clone());
    let (st, pref_ver) = call(
        &svc,
        "GET",
        "/v2/interactive-submission/preferred-package-version",
        None,
        HashMap::new(),
        qp,
    );
    assert_eq!(st, 200, "preferred-package-version: {pref_ver}");
    assert_eq!(
        pref_ver["packagePreference"]["packageReference"]["packageName"],
        json!("sample-contract")
    );

    // 3. POST /v2/interactive-submission/preferred-packages resolves sample-contract.
    let (st, prefs) = post(
        &svc,
        "/v2/interactive-submission/preferred-packages",
        json!({
            "packageVettingRequirements": [{
                "packageName": "sample-contract",
                "parties": [alice]
            }]
        }),
    );
    assert_eq!(st, 200, "preferred-packages: {prefs}");
    assert_eq!(
        prefs["packageReferences"][0]["packageName"],
        json!("sample-contract")
    );

    // 4. #<package-name> template resolution works on submit-and-wait.
    let (st, res) = post(
        &svc,
        "/v2/commands/submit-and-wait",
        json!({
            "commandId": "cmd-hash-pkg",
            "actAs": [bank, alice],
            "commands": [{
                "CreateCommand": {
                    "templateId": "#sample-contract:AssetHolding:AssetHolding",
                    "createArguments": {
                        "bank": bank,
                        "owner": alice,
                        "assetSymbol": "USD",
                        "amount": "10.0",
                        "auditor": auditor
                    }
                }
            }]
        }),
    );
    assert_eq!(st, 200, "#sample-contract create failed: {res}");
}

#[test]
fn bug10_and_bug17_prepare_optional_fields_verbose_hashing_and_execute_scheme_errors() {
    let svc = ExecutionService::new();
    svc.load_dar(&sample_dar_path())
        .expect("load sample-contract.dar");
    let bank = allocate_party(&svc, "Bank");
    let alice = allocate_party(&svc, "Alice");
    let auditor = allocate_party(&svc, "Auditor");

    // Bug #10 & #17: omit synchronizerId and packageIdSelectionPreference; set verboseHashing: true.
    let (st, prep) = post(
        &svc,
        "/v2/interactive-submission/prepare",
        json!({
            "userId": "sdk-user",
            "commandId": "cmd-prep-opt",
            "actAs": [bank, alice],
            "readAs": [],
            "commands": [{
                "CreateCommand": {
                    "templateId": "#sample-contract:AssetHolding:AssetHolding",
                    "createArguments": {
                        "bank": bank,
                        "owner": alice,
                        "assetSymbol": "USD",
                        "amount": "25.0",
                        "auditor": auditor
                    }
                }
            }],
            "verboseHashing": true
        }),
    );
    assert_eq!(st, 200, "prepare without optional fields failed: {prep}");
    let details = prep["hashingDetails"]
        .as_str()
        .expect("verboseHashing=true must populate hashingDetails");
    assert!(
        details.contains("HASHING_SCHEME_VERSION_V2") && details.contains("cmd-prep-opt"),
        "unexpected hashingDetails: {details}"
    );

    // verboseHashing: false -> hashingDetails is null.
    let (st, prep_quiet) = post(
        &svc,
        "/v2/interactive-submission/prepare",
        json!({
            "commandId": "cmd-prep-quiet",
            "actAs": [bank, alice],
            "commands": [{
                "CreateCommand": {
                    "templateId": "#sample-contract:AssetHolding:AssetHolding",
                    "createArguments": {
                        "bank": bank,
                        "owner": alice,
                        "assetSymbol": "USD",
                        "amount": "25.0",
                        "auditor": auditor
                    }
                }
            }]
        }),
    );
    assert_eq!(st, 200, "prepare quiet failed: {prep_quiet}");
    assert!(prep_quiet["hashingDetails"].is_null());

    // Bug #17: ExecuteSubmission missing or unspecified hashingSchemeVersion -> structured MISSING_FIELD.
    let prepared_tx = prep["preparedTransaction"].as_str().unwrap();
    for bad_scheme in [
        None,
        Some(json!("HASHING_SCHEME_VERSION_UNSPECIFIED")),
        Some(json!(0)),
    ] {
        let mut req = json!({
            "preparedTransaction": prepared_tx,
            "partySignatures": { "signatures": [] },
            "deduplicationPeriod": { "Empty": {} },
            "submissionId": "sub-1"
        });
        if let Some(s) = bad_scheme {
            req["hashingSchemeVersion"] = s;
        }
        let (st, err) = post(&svc, "/v2/interactive-submission/execute", req);
        assert_eq!(st, 400, "expected 400: {err}");
        assert_eq!(
            err["code"],
            json!("MISSING_FIELD"),
            "expected MISSING_FIELD: {err}"
        );
        assert!(
            err["cause"]
                .as_str()
                .unwrap_or("")
                .contains("hashing_scheme_version"),
            "expected hashing_scheme_version in cause: {err}"
        );
    }

    // Unsupported hashingSchemeVersion -> structured INVALID_FIELD.
    let (st, err) = post(
        &svc,
        "/v2/interactive-submission/execute",
        json!({
            "preparedTransaction": prepared_tx,
            "partySignatures": { "signatures": [] },
            "deduplicationPeriod": { "Empty": {} },
            "submissionId": "sub-2",
            "hashingSchemeVersion": "HASHING_SCHEME_VERSION_V99"
        }),
    );
    assert_eq!(st, 400, "expected 400: {err}");
    assert_eq!(
        err["code"],
        json!("INVALID_FIELD"),
        "expected INVALID_FIELD: {err}"
    );
}

#[test]
fn bug11_acs_negative_offset_genesis_and_continuation_token() {
    let svc = ExecutionService::new();
    svc.load_dar(&sample_dar_path())
        .expect("load sample-contract.dar");
    let bank = allocate_party(&svc, "Bank");
    let alice = allocate_party(&svc, "Alice");
    let auditor = allocate_party(&svc, "Auditor");

    for i in 1..=3 {
        let (st, res) = post(
            &svc,
            "/v2/commands/submit-and-wait",
            json!({
                "commandId": format!("cmd-acs-{i}"),
                "actAs": [bank, alice],
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "createArguments": {
                            "bank": bank,
                            "owner": alice,
                            "assetSymbol": "USD",
                            "amount": format!("{i}.0"),
                            "auditor": auditor
                        }
                    }
                }]
            }),
        );
        assert_eq!(st, 200, "create {i}: {res}");
    }

    let (_, end_resp) = get(&svc, "/v2/state/ledger-end");
    let end = end_resp["offset"].as_u64().unwrap();
    let ef = json!({
        "filtersByParty": {
            &alice: { "cumulative": [{ "identifierFilter": { "WildcardFilter": { "value": {} } } }] }
        }
    });

    // 1. activeAtOffset: -1 -> 400 NEGATIVE_OFFSET.
    let (st, neg) = post(
        &svc,
        "/v2/state/active-contracts",
        json!({ "activeAtOffset": -1, "eventFormat": ef }),
    );
    assert_eq!(st, 400, "expected 400: {neg}");
    assert_eq!(neg["code"], json!("NEGATIVE_OFFSET"));

    let (st, neg_page) = post(
        &svc,
        "/v2/state/active-contracts-page",
        json!({ "activeAtOffset": -1, "eventFormat": ef }),
    );
    assert_eq!(st, 400, "expected 400: {neg_page}");
    assert_eq!(neg_page["code"], json!("NEGATIVE_OFFSET"));

    // 2. activeAtOffset: 0 -> empty ACS (Genesis).
    let (st, genesis) = post(
        &svc,
        "/v2/state/active-contracts",
        json!({ "activeAtOffset": 0, "eventFormat": ef }),
    );
    assert_eq!(st, 200, "genesis: {genesis}");
    assert_eq!(genesis.as_array().unwrap().len(), 0);

    // 3. Full ACS returns 3 items; resuming with item[1]'s streamContinuationToken returns only item[2].
    let (st, full) = post(
        &svc,
        "/v2/state/active-contracts",
        json!({ "activeAtOffset": end, "eventFormat": ef }),
    );
    assert_eq!(st, 200, "full: {full}");
    let items = full.as_array().unwrap();
    assert_eq!(items.len(), 3);
    let tok_after_2 = items[1]["streamContinuationToken"].as_str().unwrap();
    assert_eq!(tok_after_2, "2");

    // Plain decimal token "2"
    let (st, resumed) = post(
        &svc,
        "/v2/state/active-contracts",
        json!({
            "activeAtOffset": end,
            "eventFormat": ef,
            "streamContinuationToken": tok_after_2
        }),
    );
    assert_eq!(st, 200, "resumed: {resumed}");
    let resumed_items = resumed.as_array().unwrap();
    assert_eq!(resumed_items.len(), 1);
    assert_eq!(
        resumed_items[0]["contractEntry"]["JsActiveContract"]["createdEvent"]["contractId"],
        items[2]["contractEntry"]["JsActiveContract"]["createdEvent"]["contractId"]
    );

    // Base64 token "Mg==" (gRPC/proto format for "2")
    let (st, resumed_b64) = post(
        &svc,
        "/v2/state/active-contracts",
        json!({
            "activeAtOffset": end,
            "eventFormat": ef,
            "streamContinuationToken": "Mg=="
        }),
    );
    assert_eq!(st, 200, "resumed_b64: {resumed_b64}");
    assert_eq!(resumed_b64.as_array().unwrap().len(), 1);
}

#[test]
fn bug12_patch_user_metadata_subtree_mask() {
    let svc = ExecutionService::new();
    let party = allocate_party(&svc, "Provider");
    let (st, _) = post(
        &svc,
        "/v2/users",
        json!({ "user": { "id": "backend-user", "primaryParty": "" } }),
    );
    assert_eq!(st, 200);

    let (st, patched) = call(
        &svc,
        "PATCH",
        "/v2/users/backend-user",
        Some(json!({
            "user": {
                "id": "backend-user",
                "primaryParty": party,
                "metadata": {
                    "resourceVersion": "",
                    "annotations": { "username": "backend-user" }
                }
            },
            "updateMask": { "paths": ["primary_party", "metadata"] }
        })),
        HashMap::new(),
        HashMap::new(),
    );
    assert_eq!(st, 200, "PATCH user metadata failed: {patched}");
    assert_eq!(patched["user"]["primaryParty"], json!(party));
    assert_eq!(
        patched["user"]["metadata"]["annotations"]["username"],
        json!("backend-user")
    );
    assert_eq!(patched["user"]["metadata"]["resourceVersion"], json!("1"));
}

#[test]
fn bug13_ledger_end_synchronizer_times() {
    let svc = ExecutionService::new();
    let (st_sync, syncs) = get(&svc, "/v2/state/connected-synchronizers");
    assert_eq!(st_sync, 200);
    let sync_id = syncs["connectedSynchronizers"][0]["synchronizerId"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, empty) = get(&svc, "/v2/state/ledger-end");
    assert_eq!(st, 200);
    assert_eq!(empty["synchronizerTimes"], json!([]));

    let mut qp = HashMap::new();
    qp.insert("synchronizer-id".into(), sync_id.clone());
    let (st, with_times) = call(
        &svc,
        "GET",
        "/v2/state/ledger-end",
        None,
        HashMap::new(),
        qp,
    );
    assert_eq!(st, 200, "ledger-end with synchronizer-id: {with_times}");
    let times = with_times["synchronizerTimes"].as_array().unwrap();
    assert_eq!(times.len(), 1);
    assert_eq!(times[0]["synchronizerId"], json!(sync_id));
    assert!(times[0]["recordTime"].as_str().unwrap().ends_with('Z'));
}

#[test]
fn bug14_v1_query_non_admin_auth_and_403_negative_control() {
    let svc = ExecutionService::new();
    svc.load_dar(&sample_dar_path())
        .expect("load sample-contract.dar");
    let bank = allocate_party(&svc, "Bank");
    let alice = allocate_party(&svc, "Alice");
    let bob = allocate_party(&svc, "Bob");
    let auditor = allocate_party(&svc, "Auditor");

    // Create two contracts: one for Alice, one for Bob.
    for (cmd_id, owner) in [("c-alice", &alice), ("c-bob", &bob)] {
        let (st, res) = post(
            &svc,
            "/v2/commands/submit-and-wait",
            json!({
                "commandId": cmd_id,
                "actAs": [bank, owner],
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "createArguments": {
                            "bank": bank,
                            "owner": owner,
                            "assetSymbol": "USD",
                            "amount": "10.0",
                            "auditor": auditor
                        }
                    }
                }]
            }),
        );
        assert_eq!(st, 200, "create {cmd_id}: {res}");
    }

    // Create non-admin user with CanActAs [alice] and no-rights user.
    let (st, _) = post(
        &svc,
        "/v2/users",
        json!({
            "user": { "id": "ledger-api-user", "primaryParty": alice },
            "rights": [{ "kind": { "CanActAs": { "value": { "party": alice } } } }]
        }),
    );
    assert_eq!(st, 200);
    let (st, _) = post(
        &svc,
        "/v2/users",
        json!({
            "user": { "id": "no-rights-user", "primaryParty": "" },
            "rights": []
        }),
    );
    assert_eq!(st, 200);

    let secret = "v1-query-test-secret";
    let aud = "https://canton.network.global";
    svc.set_auth(AuthConfig::hmac(secret).with_audience(aud));

    let user_tok = sign_hs256(
        secret,
        &json!({ "sub": "ledger-api-user", "aud": aud, "exp": now_secs() + 120 }),
    );
    let mut user_hdrs = HashMap::new();
    user_hdrs.insert("authorization".into(), format!("Bearer {user_tok}"));

    // Authenticated non-admin user gets 200 and sees ONLY Alice's contract.
    let (st, res) = call(
        &svc,
        "POST",
        "/v1/query",
        Some(json!({})),
        user_hdrs.clone(),
        HashMap::new(),
    );
    assert_eq!(st, 200, "non-admin /v1/query failed: {res}");
    let rows = res["result"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "must only see alice's contract: {res}");
    assert_eq!(rows[0]["payload"]["owner"], json!(alice));

    // Negative control 1: unauthenticated -> 401.
    let (st, _) = post(&svc, "/v1/query", json!({}));
    assert_eq!(st, 401);

    // Negative control 2: user with no rights -> 403.
    let no_rights_tok = sign_hs256(
        secret,
        &json!({ "sub": "no-rights-user", "aud": aud, "exp": now_secs() + 120 }),
    );
    let mut no_rights_hdrs = HashMap::new();
    no_rights_hdrs.insert("authorization".into(), format!("Bearer {no_rights_tok}"));
    let (st, _) = call(
        &svc,
        "POST",
        "/v1/query",
        Some(json!({})),
        no_rights_hdrs,
        HashMap::new(),
    );
    assert_eq!(st, 403, "no-rights user must be rejected with 403");

    // Negative control 3: requesting unauthorized party via header -> 403.
    let mut bad_party_hdrs = user_hdrs;
    bad_party_hdrs.insert("x-daml-read-as".into(), bob);
    let (st, _) = call(
        &svc,
        "POST",
        "/v1/query",
        Some(json!({})),
        bad_party_hdrs,
        HashMap::new(),
    );
    assert_eq!(
        st, 403,
        "unauthorized party header must be rejected with 403"
    );
}

#[test]
fn bug15_completions_emit_before_offset_checkpoint() {
    let svc = ExecutionService::new();
    svc.load_dar(&sample_dar_path())
        .expect("load sample-contract.dar");
    let bank = allocate_party(&svc, "Bank");
    let alice = allocate_party(&svc, "Alice");
    let auditor = allocate_party(&svc, "Auditor");

    for cmd_id in ["comp-1", "comp-2"] {
        let (st, res) = post(
            &svc,
            "/v2/commands/submit-and-wait",
            json!({
                "userId": "sdk-user",
                "commandId": cmd_id,
                "actAs": [bank, alice],
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "createArguments": {
                            "bank": bank,
                            "owner": alice,
                            "assetSymbol": "USD",
                            "amount": "5.0",
                            "auditor": auditor
                        }
                    }
                }]
            }),
        );
        assert_eq!(st, 200, "{cmd_id}: {res}");
    }

    let (st, list) = post(
        &svc,
        "/v2/commands/completions",
        json!({
            "userId": "sdk-user",
            "parties": [bank, alice],
            "beginExclusive": 0
        }),
    );
    assert_eq!(st, 200, "completions: {list}");
    let arr = list.as_array().unwrap();
    assert_eq!(
        arr.len(),
        3,
        "expected 2 completions + 1 checkpoint: {list}"
    );
    assert!(arr[0].pointer("/completionResponse/Completion").is_some());
    assert!(arr[1].pointer("/completionResponse/Completion").is_some());
    assert!(arr[2]
        .pointer("/completionResponse/OffsetCheckpoint")
        .is_some());

    let o0 = arr[0]["completionResponse"]["Completion"]["value"]["offset"]
        .as_u64()
        .unwrap();
    let o1 = arr[1]["completionResponse"]["Completion"]["value"]["offset"]
        .as_u64()
        .unwrap();
    let oc = arr[2]["completionResponse"]["OffsetCheckpoint"]["value"]["offset"]
        .as_u64()
        .unwrap();
    assert!(
        o0 <= o1 && o1 <= oc,
        "offsets must be non-decreasing: {o0}, {o1}, {oc}"
    );
}

#[test]
fn bug16_parties_empty_hint_generates_non_empty_prefix() {
    let svc = ExecutionService::new();
    let (st1, p1) = post(&svc, "/v2/parties", json!({}));
    assert_eq!(st1, 200, "empty body: {p1}");
    let id1 = p1["partyDetails"]["party"].as_str().unwrap();
    assert!(!id1.starts_with("::"), "malformed party id: {id1}");
    let (prefix1, fp1) = id1.split_once("::").expect("party must contain ::");
    assert!(!prefix1.is_empty() && !fp1.is_empty());

    let (st2, p2) = post(&svc, "/v2/parties", json!({ "partyIdHint": "" }));
    assert_eq!(st2, 200, "empty hint: {p2}");
    let id2 = p2["partyDetails"]["party"].as_str().unwrap();
    assert!(!id2.starts_with("::"), "malformed party id: {id2}");
    assert_ne!(
        id1, id2,
        "distinct empty-hint allocations must produce distinct parties"
    );
}

#[test]
fn bug18_jwt_max_lifetime_zero_allows_exp_less_tokens() {
    let secret = "unsafe";
    let aud = "https://canton.network.global";
    let exp_less_tok = sign_hs256(secret, &json!({ "sub": "participant_admin", "aud": aud }));
    let mut hdrs = HashMap::new();
    hdrs.insert("authorization".into(), format!("Bearer {exp_less_tok}"));

    // Default max_lifetime_secs (300) MUST still reject exp-less tokens with 401.
    let svc_default = ExecutionService::new();
    svc_default.set_auth(AuthConfig::hmac(secret).with_audience(aud));
    let (st, _) = call(
        &svc_default,
        "GET",
        "/v2/users",
        None,
        hdrs.clone(),
        HashMap::new(),
    );
    assert_eq!(
        st, 401,
        "default max_lifetime_secs=300 must reject exp-less JWT"
    );

    // max_lifetime_secs == 0 (dev Inf mode) allows exp-less tokens.
    let svc_inf = ExecutionService::new();
    let mut cfg = AuthConfig::hmac(secret).with_audience(aud);
    cfg.max_lifetime_secs = 0;
    svc_inf.set_auth(cfg);
    let (st, _) = call(&svc_inf, "GET", "/v2/users", None, hdrs, HashMap::new());
    assert_eq!(
        st, 200,
        "max_lifetime_secs=0 must accept exp-less HS256 JWT"
    );

    // Even in max_lifetime_secs == 0 mode, an explicitly expired token is still rejected.
    let expired_tok = sign_hs256(
        secret,
        &json!({ "sub": "participant_admin", "aud": aud, "exp": now_secs() - 600 }),
    );
    let mut exp_hdrs = HashMap::new();
    exp_hdrs.insert("authorization".into(), format!("Bearer {expired_tok}"));
    let (st, _) = call(&svc_inf, "GET", "/v2/users", None, exp_hdrs, HashMap::new());
    assert_eq!(
        st, 401,
        "expired JWT must still be rejected even when max_lifetime_secs=0"
    );
}

#[test]
fn bug19_decimal_json_numbers_and_consistent_template_filter() {
    let svc = ExecutionService::new();
    let info = svc
        .load_dar(&sample_dar_path())
        .expect("load sample-contract.dar");
    let bank = allocate_party(&svc, "Bank");
    let alice = allocate_party(&svc, "Alice");
    let auditor = allocate_party(&svc, "Auditor");

    // 1. Both JSON integer (42) and JSON decimal (42.25) decode cleanly as Decimal.
    for (cmd_id, amount, expected) in [
        ("dec-int", json!(42), "42.0000000000"),
        ("dec-frac", json!(42.25), "42.2500000000"),
    ] {
        let (st, res) = post(
            &svc,
            "/v2/commands/submit-and-wait-for-transaction",
            json!({
                "commands": {
                    "commandId": cmd_id,
                    "actAs": [bank, alice],
                    "commands": [{
                        "CreateCommand": {
                            "templateId": "#sample-contract:AssetHolding:AssetHolding",
                            "createArguments": {
                                "bank": bank,
                                "owner": alice,
                                "assetSymbol": "USD",
                                "amount": amount,
                                "auditor": auditor
                            }
                        }
                    }]
                }
            }),
        );
        assert_eq!(st, 200, "{cmd_id}: {res}");
        assert_eq!(
            res["transaction"]["events"][0]["CreatedEvent"]["createArgument"]["amount"],
            json!(expected)
        );
    }

    // Negative controls: invalid decimal forms still rejected with 400.
    for (cmd_id, bad_amount) in [
        ("dec-sci", json!("1e2")),
        ("dec-nan", json!("NaN")),
        ("dec-11dp", json!(0.12345678901_f64)),
    ] {
        let (st, res) = post(
            &svc,
            "/v2/commands/submit-and-wait",
            json!({
                "commandId": cmd_id,
                "actAs": [bank, alice],
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#sample-contract:AssetHolding:AssetHolding",
                        "createArguments": {
                            "bank": bank,
                            "owner": alice,
                            "assetSymbol": "USD",
                            "amount": bad_amount,
                            "auditor": auditor
                        }
                    }
                }]
            }),
        );
        assert_eq!(st, 400, "{cmd_id} must fail: {res}");
    }

    // 2. Consistent TemplateFilter.templateId validation between /v2/state/active-contracts and /v2/updates{,/flats}.
    let raw_pkg_tpl = format!("{}:AssetHolding:AssetHolding", info.main_package_id);
    let raw_ef = json!({
        "filtersByParty": {
            &alice: {
                "cumulative": [{
                    "identifierFilter": {
                        "TemplateFilter": { "value": { "templateId": raw_pkg_tpl } }
                    }
                }]
            }
        }
    });
    let (st_acs, err_acs) = post(
        &svc,
        "/v2/state/active-contracts",
        json!({ "eventFormat": raw_ef }),
    );
    assert_eq!(st_acs, 400, "ACS raw pkg id: {err_acs}");
    assert_eq!(err_acs["code"], json!("INVALID_FIELD"));

    let updates_body = json!({
        "beginExclusive": 0,
        "updateFormat": {
            "includeTransactions": {
                "eventFormat": raw_ef,
                "transactionShape": "TRANSACTION_SHAPE_ACS_DELTA"
            }
        }
    });
    let (st_upd, err_upd) = post(&svc, "/v2/updates", updates_body.clone());
    assert_eq!(st_upd, 400, "/v2/updates raw pkg id: {err_upd}");
    assert_eq!(err_upd["code"], json!("INVALID_FIELD"));

    let (st_flats, err_flats) = post(&svc, "/v2/updates/flats", updates_body);
    assert_eq!(st_flats, 400, "/v2/updates/flats raw pkg id: {err_flats}");
    assert_eq!(err_flats["code"], json!("INVALID_FIELD"));

    // Positive control: #<package-name> works consistently on all three.
    let name_ef = json!({
        "filtersByParty": {
            &alice: {
                "cumulative": [{
                    "identifierFilter": {
                        "TemplateFilter": { "value": { "templateId": "#sample-contract:AssetHolding:AssetHolding" } }
                    }
                }]
            }
        }
    });
    let (st_acs_ok, acs_ok) = post(
        &svc,
        "/v2/state/active-contracts",
        json!({ "eventFormat": name_ef }),
    );
    assert_eq!(st_acs_ok, 200);
    assert_eq!(acs_ok.as_array().unwrap().len(), 2);

    let ok_updates = json!({
        "beginExclusive": 0,
        "updateFormat": {
            "includeTransactions": {
                "eventFormat": name_ef,
                "transactionShape": "TRANSACTION_SHAPE_ACS_DELTA"
            }
        }
    });
    let (st_upd_ok, upd_ok) = post(&svc, "/v2/updates", ok_updates.clone());
    assert_eq!(st_upd_ok, 200);
    assert_eq!(upd_ok.as_array().unwrap().len(), 2);

    let (st_flats_ok, flats_ok) = post(&svc, "/v2/updates/flats", ok_updates);
    assert_eq!(st_flats_ok, 200);
    assert_eq!(flats_ok.as_array().unwrap().len(), 2);
}
