//! Wave 3 Red-Team Server Remediation negative-control regression suite (`RT-019`, `RT-020`,
//! `RT-021`, `RT-027`, `RT-028`, `RT-029`).
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use ledger_json_api::auth::{sign_token, AuthConfig};
use ledger_json_api::cli::validate_auth_flag_conflicts;
use ledger_json_api::diagnostics::scu::MAX_SCU_COMMANDS;
use ledger_json_api::history::UpdateRecorder;
use ledger_json_api::otel::{is_forbidden_otlp_ip, ParsedOtlpEndpoint};
use ledger_json_api::service::ExecutionService;
use ledger_json_api::simulate::{simulate_interpretation_calls, MAX_SIMULATE_COMMANDS};
use ledger_json_api::{dispatch_request, HttpRequest};
use serde_json::{json, Value};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn sample_dar_path() -> PathBuf {
    repo_root().join("contracts/target/sample-contract.dar")
}

fn upg_v1_dar() -> Vec<u8> {
    std::fs::read(repo_root().join("tests/oracle/upgrade/upg-1.0.0.dar")).unwrap()
}

fn upg_v2_dar() -> Vec<u8> {
    std::fs::read(repo_root().join("tests/oracle/upgrade/upg-2.0.0.dar")).unwrap()
}

fn post_json(
    svc: &ExecutionService,
    path: &str,
    body: Value,
    bearer: Option<&str>,
) -> (u16, Value) {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    if let Some(tok) = bearer {
        headers.insert("authorization".to_string(), format!("Bearer {tok}"));
    }
    let req = HttpRequest {
        method: "POST".into(),
        path: path.into(),
        query_params: HashMap::new(),
        headers,
        body: body.to_string().into_bytes(),
    };
    let resp = dispatch_request(svc, &req);
    let parsed: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
    (resp.status, parsed)
}

fn upload_dar(svc: &ExecutionService, dar_bytes: Vec<u8>, bearer: Option<&str>) -> String {
    let main_pkg_id = lf_archive::parse_dar_bytes(&dar_bytes)
        .expect("parse dar")
        .main_package_id;
    let mut headers = HashMap::new();
    headers.insert(
        "content-type".to_string(),
        "application/octet-stream".to_string(),
    );
    if let Some(tok) = bearer {
        headers.insert("authorization".to_string(), format!("Bearer {tok}"));
    }
    let req = HttpRequest {
        method: "POST".into(),
        path: "/v2/dars".into(),
        query_params: HashMap::new(),
        headers,
        body: dar_bytes,
    };
    let resp = dispatch_request(svc, &req);
    assert_eq!(
        resp.status,
        200,
        "upload dar failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    main_pkg_id
}

fn allocate_party(svc: &ExecutionService, hint: &str, bearer: Option<&str>) -> String {
    let (st, resp) = post_json(
        svc,
        "/v2/parties",
        json!({ "partyIdHint": hint, "identityProviderId": "" }),
        bearer,
    );
    assert_eq!(st, 200, "allocate party {hint}: {resp}");
    resp["partyDetails"]["party"].as_str().unwrap().to_string()
}

fn setup_sample_service(parties: &[&str]) -> (ExecutionService, String, Vec<String>) {
    let svc = ExecutionService::new();
    svc.load_dar(&sample_dar_path()).expect("load sample dar");
    let sync = svc.v2_synchronizer_id();
    let allocated = parties
        .iter()
        .map(|hint| allocate_party(&svc, hint, None))
        .collect();
    (svc, sync, allocated)
}

fn create_asset_cmd(sync: &str, bank: &str, owner: &str, auditor: &str, cmd_id: &str) -> Value {
    json!({
        "commandId": cmd_id,
        "userId": "participant_admin",
        "actAs": [bank],
        "synchronizerId": sync,
        "commands": [{
            "CreateCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "createArguments": {
                    "bank": bank,
                    "owner": owner,
                    "auditor": auditor,
                    "assetSymbol": "USD",
                    "amount": "10.0"
                }
            }
        }]
    })
}

/// `NC-RT019-1`: CLI auth flags MUST fail closed instead of silently overwriting `--canton-conf`
/// `auth-services` (RS256/JWKS) or combining `--auth-cert` with HMAC secrets.
#[test]
fn nc_rt019_1_auth_flag_conflicts_fail_closed() {
    assert!(validate_auth_flag_conflicts(true, true, false, false).is_err());
    assert!(validate_auth_flag_conflicts(true, false, true, false).is_err());
    assert!(validate_auth_flag_conflicts(true, false, false, true).is_err());
    assert!(validate_auth_flag_conflicts(false, true, false, true).is_err());
    assert!(validate_auth_flag_conflicts(false, false, true, true).is_err());

    // Valid non-conflicting configurations succeed.
    assert!(validate_auth_flag_conflicts(true, false, false, false).is_ok());
    assert!(validate_auth_flag_conflicts(false, true, false, false).is_ok());
    assert!(validate_auth_flag_conflicts(false, false, true, false).is_ok());
    assert!(validate_auth_flag_conflicts(false, false, false, true).is_ok());
    assert!(validate_auth_flag_conflicts(false, false, false, false).is_ok());
}

/// `NC-RT020-1`: Concurrency cap on `POST /_simulate` rejects excess requests with HTTP `429`
/// before incrementing `simulate_interpretation_calls`.
#[test]
fn nc_rt020_1_simulate_concurrency_cap_returns_429() {
    let (svc, sync, parties) = setup_sample_service(&["alice", "bob"]);
    let (alice, bob) = (&parties[0], &parties[1]);
    let cmd = create_asset_cmd(&sync, alice, alice, bob, "rt020-cap");

    svc.set_max_concurrent_simulations(0);
    let before = svc.observability.simulate_interpretation_calls();
    let (st, resp) = post_json(&svc, "/_simulate", cmd.clone(), None);
    assert_eq!(
        st, 429,
        "saturated concurrency limit must return 429: {resp}"
    );
    assert_eq!(resp["code"], json!("SIMULATION_CONCURRENCY_LIMIT_EXCEEDED"));
    assert_eq!(
        svc.observability.simulate_interpretation_calls() - before,
        0,
        "429 rejection must not increment simulate_interpretation_calls"
    );

    // Restoring a positive limit admits the simulation cleanly.
    svc.set_max_concurrent_simulations(2);
    let (st_ok, resp_ok) = post_json(&svc, "/_simulate", cmd, None);
    assert_eq!(st_ok, 200, "admitted simulation failed: {resp_ok}");
    assert_eq!(resp_ok["outcome"], json!("accepted"));
}

/// `NC-RT020-2`: 50 concurrent simulation snapshots share the exact same `Arc<LfPackage>` pointers
/// (`Arc::ptr_eq`) with zero package AST deep clones.
#[test]
fn nc_rt020_2_simulation_snapshots_share_lf_packages_by_arc() {
    let (svc, _sync, _parties) = setup_sample_service(&["alice"]);
    let svc = Arc::new(svc);
    let base_ptrs = svc.lf_package_arc_ptrs();
    assert!(!base_ptrs.is_empty(), "sample DAR must load LfPackage");

    let barrier = Arc::new(Barrier::new(10));
    let mut handles = Vec::new();
    for _ in 0..10 {
        let svc_c = Arc::clone(&svc);
        let bar_c = Arc::clone(&barrier);
        let expected = base_ptrs.clone();
        handles.push(thread::spawn(move || {
            bar_c.wait();
            for _ in 0..5 {
                let snap_ptrs = svc_c
                    .simulation_snapshot_lf_package_ptrs()
                    .expect("snapshot");
                assert_eq!(
                    snap_ptrs, expected,
                    "simulation snapshot must share Arc<LfPackage> pointers without deep cloning"
                );
            }
        }));
    }
    for h in handles {
        h.join().expect("worker joined");
    }
}

/// `NC-RT020-3`: Command batch length cap (`400`), cumulative `STEP_LIMIT` across multiple commands
/// in a single request (not reset per command/choice), and execution timeout guard.
#[test]
fn nc_rt020_3_command_batch_cap_cumulative_steps_and_timeout() {
    let (svc, sync, parties) = setup_sample_service(&["alice", "bob"]);
    let (alice, bob) = (&parties[0], &parties[1]);

    // 1. Over-limit commands[] array rejected with 400 before interpretation.
    let single_create = json!({
        "CreateCommand": {
            "templateId": "#sample-contract:AssetHolding:AssetHolding",
            "createArguments": {
                "bank": alice,
                "owner": alice,
                "auditor": bob,
                "assetSymbol": "USD",
                "amount": "1.0"
            }
        }
    });
    let oversized_cmds = vec![single_create.clone(); MAX_SIMULATE_COMMANDS + 1];
    let before = svc.observability.simulate_interpretation_calls();
    let (st_400, _) = post_json(
        &svc,
        "/_simulate",
        json!({
            "commandId": "rt020-batch-cap",
            "actAs": [alice],
            "synchronizerId": sync,
            "commands": oversized_cmds,
        }),
        None,
    );
    assert_eq!(st_400, 400);
    assert_eq!(svc.observability.simulate_interpretation_calls(), before);

    // 2. Measure single-command step count, then prove a 2-command batch shares ONE cumulative budget.
    let one_cmd = json!({
        "commandId": "rt020-one",
        "actAs": [alice],
        "synchronizerId": sync,
        "commands": [&single_create],
    });
    let (st1, rep1) = post_json(&svc, "/_simulate", one_cmd.clone(), None);
    assert_eq!(st1, 200, "{rep1}");
    assert_eq!(rep1["outcome"], json!("accepted"));
    let one_steps = rep1["engine"]["steps"].as_u64().unwrap();
    assert!(one_steps > 0, "expected positive step count");

    // Budget enough for 1 command (~1.4x) but NOT 2 commands (2x) -> 1 command passes, 2 commands fail!
    let tight_budget = one_steps + (one_steps / 2).max(1);
    svc.set_simulate_step_limit(tight_budget);
    let (st_one_tight, rep_one_tight) = post_json(&svc, "/_simulate", one_cmd, None);
    assert_eq!(st_one_tight, 200);
    assert_eq!(
        rep_one_tight["outcome"],
        json!("accepted"),
        "single command should fit within tight cumulative budget: {rep_one_tight}"
    );

    let two_cmds = json!({
        "commandId": "rt020-two",
        "actAs": [alice],
        "synchronizerId": sync,
        "commands": [single_create.clone(), single_create],
    });
    let (st_two, rep_two) = post_json(&svc, "/_simulate", two_cmds, None);
    assert_eq!(st_two, 200);
    assert_eq!(
        rep_two["outcome"],
        json!("rejected"),
        "2-command batch must exhaust shared cumulative step limit: {rep_two}"
    );
    assert!(
        rep_two["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("steps"),
        "expected step limit error message, got: {rep_two}"
    );

    // 3. Wall-clock timeout = 0ms immediately aborts execution.
    svc.set_simulate_step_limit(5_000_000);
    svc.set_simulate_timeout_ms(0);
    let (st_to, rep_to) = post_json(
        &svc,
        "/_simulate",
        create_asset_cmd(&sync, alice, alice, bob, "rt020-timeout"),
        None,
    );
    assert_eq!(st_to, 200);
    assert_eq!(rep_to["outcome"], json!("rejected"), "{rep_to}");
    assert!(
        rep_to["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("deadline"),
        "expected deadline error, got: {rep_to}"
    );
}

/// `NC-RT021-1`: `ParticipantAdmin`-only token without `CanActAs(Alice)` or `CanReadAsAnyParty`
/// MUST be rejected with HTTP `403` on `POST /_simulate` (`actAs: [Alice]`) without incrementing
/// `simulate_interpretation_calls`.
#[test]
fn nc_rt021_1_simulate_denies_admin_only_token_impersonating_party() {
    let (svc, sync, parties) = setup_sample_service(&["alice", "bob"]);
    let (alice, bob) = (&parties[0], &parties[1]);

    // Create two admin users: one with `CanActAs(alice)` only, and one with `CanReadAsAnyParty`.
    let (st_u1, r1) = post_json(
        &svc,
        "/v2/users",
        json!({
            "user": { "id": "admin_alice", "primaryParty": "" },
            "rights": [
                { "kind": { "ParticipantAdmin": { "value": {} } } },
                { "kind": { "CanActAs": { "value": { "party": alice } } } }
            ]
        }),
        None,
    );
    assert_eq!(st_u1, 200, "{r1}");
    let (st_u2, r2) = post_json(
        &svc,
        "/v2/users",
        json!({
            "user": { "id": "admin_read_any", "primaryParty": "" },
            "rights": [
                { "kind": { "ParticipantAdmin": { "value": {} } } },
                { "kind": { "CanReadAsAnyParty": { "value": {} } } }
            ]
        }),
        None,
    );
    assert_eq!(st_u2, 200, "{r2}");

    let secret = "rt021-test-secret";
    let mut cfg = AuthConfig::hmac(secret);
    cfg.max_lifetime_secs = i64::MAX / 4;
    svc.set_auth(cfg);

    let admin_only_tok = sign_token(
        secret,
        &json!({ "sub": "participant_admin", "scope": "daml_ledger_api", "exp": 4_102_444_800i64 }),
    );
    let admin_alice_tok = sign_token(
        secret,
        &json!({ "sub": "admin_alice", "scope": "daml_ledger_api", "exp": 4_102_444_800i64 }),
    );
    let admin_read_any_tok = sign_token(
        secret,
        &json!({ "sub": "admin_read_any", "scope": "daml_ledger_api", "exp": 4_102_444_800i64 }),
    );

    let alice_cmd = create_asset_cmd(&sync, alice, alice, bob, "rt021-alice");
    let bob_cmd = create_asset_cmd(&sync, bob, bob, alice, "rt021-bob");

    let global_before = simulate_interpretation_calls();
    let svc_before = svc.observability.simulate_interpretation_calls();

    // 1. ParticipantAdmin-only token CANNOT impersonate Alice -> 403, 0 interpretation calls!
    let (st_denied, _) = post_json(&svc, "/_simulate", alice_cmd.clone(), Some(&admin_only_tok));
    assert_eq!(st_denied, 403, "ParticipantAdmin-only token must get 403");
    assert_eq!(
        svc.observability.simulate_interpretation_calls(),
        svc_before
    );
    assert_eq!(simulate_interpretation_calls(), global_before);

    // 2. Admin with `CanActAs(alice)` succeeds for Alice, but is denied for Bob!
    let (st_bob_denied, _) = post_json(&svc, "/_simulate", bob_cmd, Some(&admin_alice_tok));
    assert_eq!(st_bob_denied, 403, "admin_alice must not actAs bob");
    let (st_alice_ok, rep_ok) = post_json(
        &svc,
        "/_simulate",
        alice_cmd.clone(),
        Some(&admin_alice_tok),
    );
    assert_eq!(st_alice_ok, 200, "{rep_ok}");
    assert_eq!(rep_ok["outcome"], json!("accepted"));

    // 3. Admin with `CanReadAsAnyParty` can simulate read-only across parties.
    let (st_any_ok, rep_any) = post_json(&svc, "/_simulate", alice_cmd, Some(&admin_read_any_tok));
    assert_eq!(st_any_ok, 200, "{rep_any}");
    assert_eq!(rep_any["outcome"], json!("accepted"));
}

/// `NC-RT021-2`: Rejected `POST /_simulate` with `"diagnose": true` MUST NOT leak stakeholders of
/// a non-visible contract into `diagnostics.exposure`.
#[test]
fn nc_rt021_2_rejected_diagnose_does_not_leak_non_stakeholder_parties() {
    let (svc, sync, parties) = setup_sample_service(&["alice", "bob", "charlie"]);
    let (alice, bob, charlie) = (&parties[0], &parties[1], &parties[2]);

    // Alice creates an AssetHolding where ONLY Alice and Charlie are stakeholders (Bob is NOT).
    let (st_c, created) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({ "commands": create_asset_cmd(&sync, alice, alice, charlie, "rt021-secret-asset") }),
        None,
    );
    assert_eq!(st_c, 200, "{created}");
    let secret_cid = created["transaction"]["events"][0]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();

    // Bob (not a stakeholder) attempts to exercise Alice's contract with `"diagnose": true`.
    let (st_sim, rep) = post_json(
        &svc,
        "/_simulate",
        json!({
            "commandId": "rt021-probe",
            "actAs": [bob],
            "synchronizerId": sync,
            "diagnose": { "exposure": true, "contention": true },
            "commands": [{
                "ExerciseCommand": {
                    "templateId": "#sample-contract:AssetHolding:AssetHolding",
                    "contractId": secret_cid,
                    "choice": "Transfer",
                    "choiceArgument": { "newOwner": bob }
                }
            }]
        }),
        None,
    );
    assert_eq!(st_sim, 200, "{rep}");
    assert_eq!(rep["outcome"], json!("rejected"));
    let exposure_str = rep["diagnostics"]["exposure"].to_string();
    assert!(
        !exposure_str.contains(alice),
        "rejected exposure leaked non-stakeholder signatory Alice: {exposure_str}"
    );
    assert!(
        !exposure_str.contains(charlie),
        "rejected exposure leaked non-stakeholder observer Charlie: {exposure_str}"
    );
}

/// `NC-RT027-1` + `NC-RT027-2`: `POST /_diagnose/scu` scopes candidate contracts to the caller's
/// read rights (ParticipantAdmin-only token never sees Alice's `contractId`/`definedOptionalFields`)
/// and rejects batches exceeding `MAX_SCU_COMMANDS` with HTTP `400`.
#[test]
fn nc_rt027_scu_read_party_scoping_and_batch_cap() {
    let svc = ExecutionService::new();
    let v1 = upload_dar(&svc, upg_v1_dar(), None);
    let v2 = upload_dar(&svc, upg_v2_dar(), None);
    let alice = allocate_party(&svc, "alice", None);
    let sync = svc.v2_synchronizer_id();

    // Create a v2 contract for Alice with a defined optional field (`note = Some("secret-note")`).
    let (st_c, created) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": {
                "commandId": "rt027-v2-create",
                "userId": "participant_admin",
                "actAs": [alice],
                "synchronizerId": sync,
                "commands": [{
                    "CreateCommand": {
                        "templateId": format!("{v2}:Main:Account"),
                        "createArguments": { "owner": alice, "balance": "10", "note": "secret-note" }
                    }
                }]
            }
        }),
        None,
    );
    assert_eq!(st_c, 200, "{created}");
    let alice_cid = created["transaction"]["events"][0]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();

    // Create an admin user WITH `CanReadAs(alice)`.
    let (st_u, u_resp) = post_json(
        &svc,
        "/v2/users",
        json!({
            "user": { "id": "admin_reader", "primaryParty": "" },
            "rights": [
                { "kind": { "ParticipantAdmin": { "value": {} } } },
                { "kind": { "CanReadAs": { "value": { "party": alice } } } }
            ]
        }),
        None,
    );
    assert_eq!(st_u, 200, "{u_resp}");

    let secret = "rt027-secret";
    let mut cfg = AuthConfig::hmac(secret);
    cfg.max_lifetime_secs = i64::MAX / 4;
    svc.set_auth(cfg);

    let admin_only_tok = sign_token(
        secret,
        &json!({ "sub": "participant_admin", "scope": "daml_ledger_api", "exp": 4_102_444_800i64 }),
    );
    let admin_reader_tok = sign_token(
        secret,
        &json!({ "sub": "admin_reader", "scope": "daml_ledger_api", "exp": 4_102_444_800i64 }),
    );

    // Pin target version to v1 so downgrade detection inspects active v2 contracts.
    let diag_req = json!({
        "packageIdSelectionPreference": [v1],
        "commands": [{
            "CreateCommand": {
                "templateId": "#upg:Main:Account",
                "createArguments": { "owner": alice, "balance": "1" }
            }
        }]
    });

    // NC-RT027-1: ParticipantAdmin-only token (no read rights) MUST NOT leak Alice's contractId or optional fields.
    let (st_admin, rep_admin) = post_json(
        &svc,
        "/_diagnose/scu",
        diag_req.clone(),
        Some(&admin_only_tok),
    );
    assert_eq!(st_admin, 200, "{rep_admin}");
    let admin_body = rep_admin.to_string();
    assert!(
        !admin_body.contains(&alice_cid),
        "ParticipantAdmin-only token leaked Alice's contractId: {admin_body}"
    );
    assert!(
        !admin_body.contains("definedOptionalFields"),
        "ParticipantAdmin-only token leaked definedOptionalFields: {admin_body}"
    );

    // Positive control: Admin WITH `CanReadAs(alice)` DOES see the downgrade warning for Alice's contract.
    let (st_reader, rep_reader) =
        post_json(&svc, "/_diagnose/scu", diag_req, Some(&admin_reader_tok));
    assert_eq!(st_reader, 200, "{rep_reader}");
    let reader_body = rep_reader.to_string();
    assert!(
        reader_body.contains(&alice_cid) && reader_body.contains("DOWNGRADE_DROP_DEFINED_OPTIONAL"),
        "authorized reader should still receive downgrade warning: {reader_body}"
    );

    // NC-RT027-2: Oversized command batch rejected with 400.
    let too_many = vec![
        json!({
            "CreateCommand": {
                "templateId": "#upg:Main:Account",
                "createArguments": { "owner": alice, "balance": "1" }
            }
        });
        MAX_SCU_COMMANDS + 1
    ];
    let (st_cap, _) = post_json(
        &svc,
        "/_diagnose/scu",
        json!({ "commands": too_many }),
        Some(&admin_only_tok),
    );
    assert_eq!(st_cap, 400);
}

/// `NC-RT028-2`: OTLP endpoint parsing and IP SSRF guard block IMDS (`169.254.169.254`),
/// link-local IPv6 (`fe80::1`), IPv4-mapped IPv6 (`::ffff:169.254.169.254`), metadata hostnames,
/// and non-loopback private networks while permitting loopback targets.
#[test]
fn nc_rt028_2_otlp_endpoint_blocks_imds_link_local_and_private_ssrf() {
    for forbidden in [
        "http://169.254.169.254:80",
        "http://169.254.169.254/latest/meta-data",
        "http://[fe80::1]:4318",
        "http://[::ffff:169.254.169.254]:80",
        "http://metadata.google.internal:80",
        "http://0.0.0.0:4318",
        "http://[::]:4318",
        "http://10.0.0.1:4318",
        "http://192.168.1.5:4318",
        "http://172.16.0.10:4318",
        "http://[fd00::1]:4318",
    ] {
        assert!(
            ParsedOtlpEndpoint::parse(forbidden).is_err(),
            "forbidden OTLP endpoint must be rejected: {forbidden}"
        );
    }

    for allowed in [
        "http://127.0.0.1:4318",
        "http://[::1]:4318",
        "http://localhost:4318/v1/traces",
    ] {
        assert!(
            ParsedOtlpEndpoint::parse(allowed).is_ok(),
            "loopback OTLP endpoint must be allowed: {allowed}"
        );
    }

    // Even with `allow_private = true`, link-local/IMDS MUST remain unconditionally blocked.
    assert!(is_forbidden_otlp_ip(
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        true
    ));
    assert!(is_forbidden_otlp_ip(
        IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap()),
        true
    ));
    assert!(is_forbidden_otlp_ip(
        IpAddr::V6("::ffff:169.254.169.254".parse::<Ipv6Addr>().unwrap()),
        true
    ));
    assert!(!is_forbidden_otlp_ip(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        true
    ));
    assert!(is_forbidden_otlp_ip(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        false
    ));
}

/// `NC-RT029-1`: `POST /v2/admin/prune` physically reclaims `v2.updates`, `update_stream`,
/// `journal`, `dedup_store`, `v2.created_offsets`, and `UpdateRecorder::created_at`.
#[test]
fn nc_rt029_1_prune_reclaims_all_auxiliary_tables() {
    let dir = tempfile::tempdir().unwrap();
    let history_path = dir.path().join("history.jsonl");
    let (svc, sync, parties) = setup_sample_service(&["alice", "bob"]);
    let (alice, bob) = (&parties[0], &parties[1]);
    svc.set_max_dedup(Duration::from_secs(0));

    let recorder = Arc::new(UpdateRecorder::new(&history_path, &sync, 0));
    svc.set_update_recorder(Arc::clone(&recorder));

    // Create and archive 50 contracts so all auxiliary tables grow.
    let mut last_archive_offset = 0u64;
    for i in 0..50usize {
        let (st_c, created) = post_json(
            &svc,
            "/v2/commands/submit-and-wait-for-transaction",
            json!({ "commands": create_asset_cmd(&sync, alice, alice, bob, &format!("rt029-create-{i}")) }),
            None,
        );
        assert_eq!(st_c, 200, "create {i}: {created}");
        let cid = created["transaction"]["events"][0]["CreatedEvent"]["contractId"]
            .as_str()
            .unwrap()
            .to_string();

        let (st_a, archived) = post_json(
            &svc,
            "/v2/commands/submit-and-wait-for-transaction",
            json!({
                "commands": {
                    "commandId": format!("rt029-archive-{i}"),
                    "userId": "participant_admin",
                    "actAs": [alice],
                    "synchronizerId": sync,
                    "commands": [{
                        "ExerciseCommand": {
                            "templateId": "#sample-contract:AssetHolding:AssetHolding",
                            "contractId": cid,
                            "choice": "Archive",
                            "choiceArgument": {}
                        }
                    }]
                }
            }),
            None,
        );
        assert_eq!(st_a, 200, "archive {i}: {archived}");
        last_archive_offset = archived["transaction"]["offset"].as_u64().unwrap();
    }

    assert!(svc.update_stream_len() >= 50);
    assert!(svc.journal_len() >= 50);
    assert_eq!(recorder.created_at_len(), 50);
    assert!(svc.v2_updates_len() >= 50);
    assert!(svc.v2_created_offsets_len() >= 50);

    // Emit one trailing commit so `last_archive_offset < ledger_end` (Canton prune precondition).
    let (st_tail, tail) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({ "commands": create_asset_cmd(&sync, alice, alice, bob, "rt029-tail-sentinel") }),
        None,
    );
    assert_eq!(st_tail, 200, "tail sentinel failed: {tail}");

    // Prune up to `last_archive_offset` and verify all pruned entries across auxiliary tables are reclaimed.
    let (st_p, prune_resp) = post_json(
        &svc,
        "/v2/admin/prune",
        json!({ "pruneUpTo": last_archive_offset }),
        None,
    );
    assert_eq!(st_p, 200, "prune failed: {prune_resp}");

    assert_eq!(svc.v2_updates_len(), 1, "only trailing update may remain");
    assert!(
        svc.update_stream_len() <= 1,
        "update_stream not pruned: {}",
        svc.update_stream_len()
    );
    assert!(
        svc.journal_len() <= 1,
        "journal not pruned: {}",
        svc.journal_len()
    );
    assert_eq!(svc.dedup_store_len(), 0, "dedup_store not pruned");
    assert_eq!(
        svc.v2_created_offsets_len(),
        1,
        "only the active trailing contract offset may remain in created_offsets"
    );
    assert_eq!(
        recorder.created_at_len(),
        1,
        "only the active trailing contract may remain in UpdateRecorder.created_at"
    );
}
