//! L0/L2 integration tests for `S-DIAG-003` Stage 3A:
//! Participant Scan Registry (`scan_api/registry.rs`) & Splice Wallet `TransferPreapproval`
//! `direct`/`offer`/`self` branching, strict expiry boundary (`NC-DG3-01`), disclosedContracts
//! enforcement (`NC-DG3-02`), `expectedAdmin` validation (`NC-DG3-03`), cancel -> 404 (`DG3-03`),
//! and Allocation factory + choice-contexts (`DG3-04`) across both Amulet (official Splice `0.10.1`
//! DARs) and `da-registry-local` (`TestTokenV2`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use canton_participant::scan_api::{LocalTransferPreapproval, UpdateHistory};
use canton_participant::{handle_splice_http, SpliceAppRuntime, SpliceBootstrapConfig};
use lf_eval::fat_contract::encode_auth_data_v30;
use lf_eval::scan_state::parse_micros;
use lf_eval::scan_update::{render_update, UpdateMeta};
use lf_eval::typed_json::{format_timestamp_trimmed, Types};
use lf_eval::{ContractIdAllocator, Engine, NewContract, World};
use serde_json::{json, Value as Json};

struct HexCidAllocator {
    next: u64,
}

impl ContractIdAllocator for HexCidAllocator {
    fn allocate(&mut self, _new: &NewContract<'_>) -> String {
        let id = self.next;
        self.next += 1;
        format!("00{id:064x}")
    }
}

fn splice_dar_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join("tests/oracle/splice-dars")
}

fn http_json(
    rt: &Mutex<SpliceAppRuntime>,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Json>,
) -> (u16, Json) {
    let hdrs: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    let body_bytes = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
    let resp = handle_splice_http(rt, method, path, &hdrs, &body_bytes);
    let parsed: Json =
        serde_json::from_str(&resp.body).unwrap_or_else(|_| json!({ "raw": resp.body }));
    (resp.status, parsed)
}

fn setup_bootstrapped_runtime() -> (Mutex<SpliceAppRuntime>, String, String, String, String) {
    let rt = Mutex::new(
        SpliceAppRuntime::from_dar_dir(&splice_dar_dir(), SpliceBootstrapConfig::default())
            .expect("load official Splice 0.10.1 DARs"),
    );
    let (st, boot) = http_json(&rt, "POST", "/v0/admin/bootstrap", &[], None);
    assert_eq!(st, 200, "bootstrap: {boot}");

    let dso = rt.lock().expect("runtime lock").config().dso_party.clone();
    let mut parties = Vec::new();
    for name in ["alice", "bob", "carol"] {
        let (st, reg) = http_json(
            &rt,
            "POST",
            "/api/validator/v0/admin/users",
            &[],
            Some(json!({ "name": name })),
        );
        assert_eq!(st, 200, "register {name}: {reg}");
        let pid = reg["party_id"]
            .as_str()
            .expect("registered party_id")
            .to_string();
        parties.push(pid);
    }
    (
        rt,
        dso,
        parties[0].clone(),
        parties[1].clone(),
        parties[2].clone(),
    )
}

fn transfer_factory_v1_request(expected_admin: &str, sender: &str, receiver: &str) -> Json {
    json!({
        "choiceArguments": {
            "expectedAdmin": expected_admin,
            "transfer": {
                "sender": sender,
                "receiver": receiver,
                "amount": "10.0000000000",
                "instrumentId": { "admin": expected_admin, "id": "Amulet" },
                "requestedAt": "2026-11-14T01:35:00Z",
                "executeBefore": "2026-11-15T01:35:00Z",
                "inputHoldingCids": [],
                "meta": { "values": {} }
            },
            "extraArgs": {
                "context": { "values": {} },
                "meta": { "values": {} }
            }
        },
        "excludeDebugFields": false
    })
}

fn disclosed_templates(body: &Json) -> Vec<String> {
    body["choiceContext"]["disclosedContracts"]
        .as_array()
        .expect("disclosedContracts array")
        .iter()
        .map(|d| {
            let tid = d["templateId"].as_str().expect("templateId");
            tid.split_once(':')
                .map(|(_, rest)| rest.to_string())
                .unwrap_or_else(|| tid.to_string())
        })
        .collect()
}

fn find_interface_package(world: &World, template_id: &str, interface_id: &str) -> String {
    let (module, name) = template_id.split_once(':').expect("module:name");
    let tmpl_pkg = world
        .template_package(None, module, name)
        .expect("template package");
    world
        .template_implemented_interfaces(&tmpl_pkg, template_id)
        .expect("implemented interfaces")
        .into_iter()
        .find_map(|(pkg, iface)| (iface == interface_id).then_some(pkg))
        .expect("interface package")
}

fn sorted_context_keys(values_obj: &Json) -> Vec<String> {
    values_obj
        .as_object()
        .expect("values object")
        .keys()
        .cloned()
        .collect()
}

#[test]
fn dg3_01_transfer_factory_direct_offer_self_and_featured_app_right() {
    let (rt, dso, alice, bob, carol) = setup_bootstrapped_runtime();

    // 1. Before preapproval: alice -> bob is "offer", alice -> alice is "self".
    let (st, offer_resp) = http_json(
        &rt,
        "POST",
        "/registry/transfer-instruction/v1/transfer-factory",
        &[],
        Some(transfer_factory_v1_request(&dso, &alice, &bob)),
    );
    assert_eq!(st, 200, "offer transfer-factory: {offer_resp}");
    assert_eq!(offer_resp["transferKind"], json!("offer"));
    assert_eq!(
        sorted_context_keys(&offer_resp["choiceContext"]["choiceContextData"]["values"]),
        vec!["amulet-rules", "external-party-config-state", "open-round",]
    );
    assert_eq!(
        disclosed_templates(&offer_resp),
        vec![
            "Splice.AmuletRules:AmuletRules",
            "Splice.Round:OpenMiningRound",
            "Splice.ExternalPartyConfigState:ExternalPartyConfigState",
            "Splice.ExternalPartyAmuletRules:ExternalPartyAmuletRules",
        ]
    );

    let (st, self_resp) = http_json(
        &rt,
        "POST",
        "/registry/transfer-instruction/v1/transfer-factory",
        &[],
        Some(transfer_factory_v1_request(&dso, &alice, &alice)),
    );
    assert_eq!(st, 200, "self transfer-factory: {self_resp}");
    assert_eq!(self_resp["transferKind"], json!("self"));

    // 2. Create TransferPreapproval for bob (using expires_in_secs).
    let (st, pre) = http_json(
        &rt,
        "POST",
        "/v0/admin/transfer-preapprovals",
        &[],
        Some(json!({
            "receiver_party_id": bob,
            "expires_in_secs": 86_400,
        })),
    );
    assert_eq!(st, 200, "create preapproval: {pre}");
    let pre_cid = pre["transfer_preapproval_contract_id"]
        .as_str()
        .expect("preapproval cid")
        .to_string();
    assert!(pre["expires_at"].is_string(), "expires_at returned: {pre}");

    // 3. alice -> bob is now "direct" with transfer-preapproval in context & disclosedContracts.
    let (st, direct_resp) = http_json(
        &rt,
        "POST",
        "/registry/transfer-instruction/v1/transfer-factory",
        &[],
        Some(transfer_factory_v1_request(&dso, &alice, &bob)),
    );
    assert_eq!(st, 200, "direct transfer-factory: {direct_resp}");
    assert_eq!(direct_resp["transferKind"], json!("direct"));
    let values = &direct_resp["choiceContext"]["choiceContextData"]["values"];
    assert_eq!(
        sorted_context_keys(values),
        vec![
            "amulet-rules",
            "external-party-config-state",
            "open-round",
            "transfer-preapproval",
        ]
    );
    assert_eq!(
        values["transfer-preapproval"],
        json!({ "tag": "AV_ContractId", "value": pre_cid })
    );
    assert!(
        values.get("featured-app-right").is_none(),
        "featured-app-right must be omitted cleanly when absent"
    );
    assert_eq!(
        disclosed_templates(&direct_resp),
        vec![
            "Splice.AmuletRules:AmuletRules",
            "Splice.Round:OpenMiningRound",
            "Splice.ExternalPartyConfigState:ExternalPartyConfigState",
            "Splice.AmuletRules:TransferPreapproval",
            "Splice.ExternalPartyAmuletRules:ExternalPartyAmuletRules",
        ]
    );
    for disc in direct_resp["choiceContext"]["disclosedContracts"]
        .as_array()
        .expect("disclosedContracts")
    {
        assert!(
            !disc["createdEventBlob"]
                .as_str()
                .unwrap_or_default()
                .is_empty(),
            "every disclosedContract must carry a non-empty createdEventBlob: {disc}"
        );
    }

    // 4. CIP-0112 V2 account object shape (`{ "owner": ... }`) also resolves "direct".
    let (st, v2_direct) = http_json(
        &rt,
        "POST",
        "/registry/transfer-instruction/v2/transfer-factory",
        &[],
        Some(json!({
            "choiceArguments": {
                "transfer": {
                    "sender": { "owner": alice, "provider": null, "id": "" },
                    "receiver": { "owner": bob, "provider": null, "id": "" },
                    "amount": "10.0000000000",
                    "instrumentId": { "admin": dso, "id": "Amulet" },
                    "requestedAt": "2026-11-14T01:35:00Z",
                    "executeBefore": "2026-11-15T01:35:00Z",
                    "inputHoldingCids": [],
                    "meta": { "values": {} }
                },
                "actors": [alice],
                "extraArgs": { "context": { "values": {} }, "meta": { "values": {} } }
            },
            "excludeDebugFields": true
        })),
    );
    assert_eq!(st, 200, "v2 direct transfer-factory: {v2_direct}");
    assert_eq!(v2_direct["transferKind"], json!("direct"));
    assert_eq!(
        v2_direct["choiceContext"]["choiceContextData"]["values"]["transfer-preapproval"],
        json!({ "tag": "AV_ContractId", "value": pre_cid })
    );
    // excludeDebugFields: true omits debug fields (null).
    assert!(
        v2_direct["choiceContext"]["disclosedContracts"][0]["debugPayload"].is_null(),
        "excludeDebugFields=true must null debugPayload"
    );

    // 5. Unapproved carol remains "offer", and bob -> bob remains "self" (no preapproval attached).
    let (st, carol_resp) = http_json(
        &rt,
        "POST",
        "/registry/transfer-instruction/v1/transfer-factory",
        &[],
        Some(transfer_factory_v1_request(&dso, &alice, &carol)),
    );
    assert_eq!(st, 200);
    assert_eq!(carol_resp["transferKind"], json!("offer"));

    let (st, bob_self) = http_json(
        &rt,
        "POST",
        "/registry/transfer-instruction/v1/transfer-factory",
        &[],
        Some(transfer_factory_v1_request(&dso, &bob, &bob)),
    );
    assert_eq!(st, 200);
    assert_eq!(bob_self["transferKind"], json!("self"));
    assert!(
        bob_self["choiceContext"]["choiceContextData"]["values"]
            .get("transfer-preapproval")
            .is_none(),
        "self transfer must not attach transfer-preapproval"
    );

    // 6. Grant FeaturedAppRight to the preapproval provider (validator) via SV governance vote.
    let validator_party = rt
        .lock()
        .expect("runtime lock")
        .config()
        .validator_party
        .clone();
    let (st, vr) = http_json(
        &rt,
        "POST",
        "/api/sv/v0/admin/sv/voterequest/create",
        &[],
        Some(json!({
            "action": {
                "tag": "ARC_DsoRules",
                "value": {
                    "dsoAction": {
                        "tag": "SRARC_GrantFeaturedAppRight",
                        "value": { "provider": validator_party }
                    }
                }
            },
            "url": "https://governance.example/featured-validator",
            "description": "Grant featured app right to validator provider",
        })),
    );
    assert_eq!(st, 200, "vote request: {vr}");
    let (st, adv) = http_json(
        &rt,
        "POST",
        "/v0/admin/time/advance",
        &[],
        Some(json!({ "microseconds": 650_000_000, "tick": true })),
    );
    assert_eq!(st, 200, "advance + tick: {adv}");
    assert_eq!(adv["tick_report"]["vote_requests_closed"], json!(1));

    // 7. Re-query transfer-factory: now "featured-app-right" is included in exact Splice 0.10.1 order.
    let (st, featured_resp) = http_json(
        &rt,
        "POST",
        "/registry/transfer-instruction/v1/transfer-factory",
        &[],
        Some(transfer_factory_v1_request(&dso, &alice, &bob)),
    );
    assert_eq!(st, 200, "featured direct transfer-factory: {featured_resp}");
    assert_eq!(featured_resp["transferKind"], json!("direct"));
    let f_values = &featured_resp["choiceContext"]["choiceContextData"]["values"];
    assert_eq!(
        sorted_context_keys(f_values),
        vec![
            "amulet-rules",
            "external-party-config-state",
            "featured-app-right",
            "open-round",
            "transfer-preapproval",
        ]
    );
    assert_eq!(
        f_values["featured-app-right"]["tag"],
        json!("AV_ContractId")
    );
    assert_eq!(
        disclosed_templates(&featured_resp),
        vec![
            "Splice.AmuletRules:AmuletRules",
            "Splice.Round:OpenMiningRound",
            "Splice.ExternalPartyConfigState:ExternalPartyConfigState",
            "Splice.AmuletRules:TransferPreapproval",
            "Splice.Amulet:FeaturedAppRight",
            "Splice.ExternalPartyAmuletRules:ExternalPartyAmuletRules",
        ]
    );
}

#[test]
fn dg3_03_preapproval_cancel_returns_404_and_falls_back_to_offer() {
    let (rt, dso, alice, bob, _) = setup_bootstrapped_runtime();
    let now = rt.lock().expect("runtime lock").now_micros();
    let expires_at_rfc = format_timestamp_trimmed(now + 3_600_000_000);

    // Create using explicit RFC3339 `expires_at`.
    let (st, pre) = http_json(
        &rt,
        "POST",
        "/v0/admin/transfer-preapprovals",
        &[],
        Some(json!({
            "receiver": bob,
            "expires_at": expires_at_rfc,
        })),
    );
    assert_eq!(st, 200, "create preapproval with expires_at: {pre}");
    assert_eq!(pre["expires_at"], json!(expires_at_rfc));

    // Both validator admin lookup and scan lookup succeed (200), and transfer-factory returns "direct".
    let (st, admin_lookup) = http_json(
        &rt,
        "GET",
        &format!("/v0/admin/transfer-preapprovals/by-party/{bob}"),
        &[],
        None,
    );
    assert_eq!(st, 200, "admin lookup: {admin_lookup}");
    let (st, scan_lookup) = http_json(
        &rt,
        "GET",
        &format!("/api/scan/v0/transfer-preapprovals/by-party/{bob}"),
        &[],
        None,
    );
    assert_eq!(st, 200, "scan lookup: {scan_lookup}");
    let (st, before_cancel) = http_json(
        &rt,
        "POST",
        "/registry/transfer-instruction/v1/transfer-factory",
        &[],
        Some(transfer_factory_v1_request(&dso, &alice, &bob)),
    );
    assert_eq!(st, 200);
    assert_eq!(before_cancel["transferKind"], json!("direct"));

    // Cancel TransferPreapproval.
    let (st, cancel_resp) = http_json(
        &rt,
        "DELETE",
        &format!("/v0/admin/transfer-preapprovals/by-party/{bob}"),
        &[],
        None,
    );
    assert_eq!(st, 200, "cancel preapproval: {cancel_resp}");

    // Both lookups return 404 after cancel.
    let (st, _) = http_json(
        &rt,
        "GET",
        &format!("/v0/admin/transfer-preapprovals/by-party/{bob}"),
        &[],
        None,
    );
    assert_eq!(st, 404, "admin lookup after cancel must be 404");
    let (st, _) = http_json(
        &rt,
        "GET",
        &format!("/api/scan/v0/transfer-preapprovals/by-party/{bob}"),
        &[],
        None,
    );
    assert_eq!(st, 404, "scan lookup after cancel must be 404");

    // Repeated cancel returns 404.
    let (st, _) = http_json(
        &rt,
        "DELETE",
        &format!("/v0/admin/transfer-preapprovals/by-party/{bob}"),
        &[],
        None,
    );
    assert_eq!(st, 404);

    // transfer-factory immediately falls back to "offer" without transfer-preapproval.
    let (st, after_cancel) = http_json(
        &rt,
        "POST",
        "/registry/transfer-instruction/v1/transfer-factory",
        &[],
        Some(transfer_factory_v1_request(&dso, &alice, &bob)),
    );
    assert_eq!(st, 200);
    assert_eq!(after_cancel["transferKind"], json!("offer"));
    assert!(after_cancel["choiceContext"]["choiceContextData"]["values"]
        .get("transfer-preapproval")
        .is_none());
}

#[test]
fn nc_dg3_01_expired_preapproval_strict_boundary_returns_offer() {
    let (rt, dso, alice, bob, _) = setup_bootstrapped_runtime();

    let (st, pre) = http_json(
        &rt,
        "POST",
        "/v0/admin/transfer-preapprovals",
        &[],
        Some(json!({
            "receiver_party_id": bob,
            "expires_in_secs": 60,
        })),
    );
    assert_eq!(st, 200, "create short-lived preapproval: {pre}");
    let expires_at_str = pre["expires_at"].as_str().expect("expires_at string");
    let expires_at_micros = parse_micros(expires_at_str).expect("parse expires_at");

    // Deterministic boundary checks via UpdateHistory::handle_at (zero sleeps!).
    let scan = rt
        .lock()
        .expect("runtime lock")
        .scan_history()
        .expect("build scan history");
    let req_body = transfer_factory_v1_request(&dso, &alice, &bob).to_string();

    // 1 microsecond before expiry: expiresAt > now -> "direct".
    let before = scan.handle_at(
        "POST",
        "/registry/transfer-instruction/v1/transfer-factory",
        &req_body,
        expires_at_micros - 1,
    );
    assert_eq!(before.status, 200, "{}", before.body);
    let before_json: Json = serde_json::from_str(&before.body).expect("json");
    assert_eq!(before_json["transferKind"], json!("direct"));

    // Exact boundary expiresAt == now -> MUST fall back to "offer" (NC-DG3-01)!
    let exact = scan.handle_at(
        "POST",
        "/registry/transfer-instruction/v1/transfer-factory",
        &req_body,
        expires_at_micros,
    );
    assert_eq!(exact.status, 200, "{}", exact.body);
    let exact_json: Json = serde_json::from_str(&exact.body).expect("json");
    assert_eq!(
        exact_json["transferKind"],
        json!("offer"),
        "exact boundary expiresAt == now must return offer"
    );
    assert!(exact_json["choiceContext"]["choiceContextData"]["values"]
        .get("transfer-preapproval")
        .is_none());

    // Scan preapproval lookup at exact boundary also returns 404.
    let lookup_exact = scan.handle_at(
        "GET",
        &format!("/api/scan/v0/transfer-preapprovals/by-party/{bob}"),
        "",
        expires_at_micros,
    );
    assert_eq!(lookup_exact.status, 404);

    // Strictly past expiry: expiresAt < now -> "offer".
    let after = scan.handle_at(
        "POST",
        "/registry/transfer-instruction/v1/transfer-factory",
        &req_body,
        expires_at_micros + 1,
    );
    assert_eq!(after.status, 200);
    let after_json: Json = serde_json::from_str(&after.body).expect("json");
    assert_eq!(after_json["transferKind"], json!("offer"));

    // Advance SpliceAppRuntime simulated clock past expires_at -> both wallet lookup & registry agree.
    let (st, _) = http_json(
        &rt,
        "POST",
        "/v0/admin/time/advance",
        &[],
        Some(json!({ "seconds": 61, "tick": false })),
    );
    assert_eq!(st, 200);
    let (st, _) = http_json(
        &rt,
        "GET",
        &format!("/v0/admin/transfer-preapprovals/by-party/{bob}"),
        &[],
        None,
    );
    assert_eq!(st, 404, "expired preapproval wallet lookup must return 404");
    let (st, rt_after) = http_json(
        &rt,
        "POST",
        "/registry/transfer-instruction/v1/transfer-factory",
        &[],
        Some(transfer_factory_v1_request(&dso, &alice, &bob)),
    );
    assert_eq!(st, 200);
    assert_eq!(rt_after["transferKind"], json!("offer"));
}

#[test]
fn nc_dg3_02_direct_transfer_executes_with_disclosed_preapproval_and_fails_without_it() {
    let (rt, dso, alice, bob, _) = setup_bootstrapped_runtime();

    // Tap 100 Amulet for alice and create TransferPreapproval for bob.
    let (st, tap) = http_json(
        &rt,
        "POST",
        "/v0/wallet/tap",
        &[("x-wallet-user", "alice")],
        Some(json!({ "amount": "100.0" })),
    );
    assert_eq!(st, 200, "tap: {tap}");
    let alice_amulet_cid = tap["contract_id"]
        .as_str()
        .expect("tapped amulet cid")
        .to_string();

    let (st, pre) = http_json(
        &rt,
        "POST",
        "/v0/admin/transfer-preapprovals",
        &[],
        Some(json!({
            "receiver_party_id": bob,
            "expires_in_secs": 86_400,
        })),
    );
    assert_eq!(st, 200, "create preapproval: {pre}");
    let pre_cid = pre["transfer_preapproval_contract_id"]
        .as_str()
        .expect("preapproval cid")
        .to_string();

    let (st, tf_resp) = http_json(
        &rt,
        "POST",
        "/registry/transfer-instruction/v1/transfer-factory",
        &[],
        Some(transfer_factory_v1_request(&dso, &alice, &bob)),
    );
    assert_eq!(st, 200, "transfer-factory: {tf_resp}");
    assert_eq!(tf_resp["transferKind"], json!("direct"));

    let factory_id = tf_resp["factoryId"]
        .as_str()
        .expect("factoryId")
        .to_string();
    let context_data = tf_resp["choiceContext"]["choiceContextData"].clone();
    let disclosed_cids: Vec<String> = tf_resp["choiceContext"]["disclosedContracts"]
        .as_array()
        .expect("disclosedContracts")
        .iter()
        .map(|d| d["contractId"].as_str().expect("contractId").to_string())
        .collect();
    assert!(
        disclosed_cids.contains(&pre_cid),
        "disclosedContracts must include TransferPreapproval"
    );

    // Load the unmodified official splice-amulet DAR and run TransferFactory_Transfer
    // on lf_eval::Engine disclosing ONLY what registry.rs returned.
    let world =
        World::open(&splice_dar_dir().join("splice-amulet-0.1.25.dar")).expect("open amulet DAR");
    let types = Types::new(&world);
    let now_micros = rt.lock().expect("runtime lock").now_micros();
    let requested_at = format_timestamp_trimmed(now_micros - 1_000_000);
    let execute_before = format_timestamp_trimmed(now_micros + 3_600_000_000);

    let all_contracts: Vec<lf_eval::Contract> = {
        let guard = rt.lock().expect("runtime lock");
        [
            "Splice.AmuletRules:AmuletRules",
            "Splice.Round:OpenMiningRound",
            "Splice.ExternalPartyConfigState:ExternalPartyConfigState",
            "Splice.ExternalPartyAmuletRules:ExternalPartyAmuletRules",
            "Splice.AmuletRules:TransferPreapproval",
            "Splice.Amulet:Amulet",
        ]
        .iter()
        .flat_map(|t| guard.find_contracts(t).into_iter().cloned())
        .collect()
    };

    let choice_arg_json = json!({
        "expectedAdmin": dso,
        "transfer": {
            "sender": alice,
            "receiver": bob,
            "amount": "10.0000000000",
            "instrumentId": { "admin": dso, "id": "Amulet" },
            "requestedAt": requested_at,
            "executeBefore": execute_before,
            "inputHoldingCids": [alice_amulet_cid],
            "meta": { "values": {} }
        },
        "extraArgs": {
            "context": context_data,
            "meta": { "values": {} }
        }
    });
    let iface_id = "Splice.Api.Token.TransferInstructionV1:TransferFactory";
    let iface_pkg = find_interface_package(
        &world,
        "Splice.ExternalPartyAmuletRules:ExternalPartyAmuletRules",
        iface_id,
    );
    let choice_types = types
        .interface_choice(&iface_pkg, iface_id, "TransferFactory_Transfer")
        .expect("TransferFactory_Transfer types");
    let choice_arg = types
        .decode(&choice_types.argument, &choice_arg_json)
        .expect("decode TransferFactory_Transfer argument");

    // Positive control (DG3-02): with all registry disclosedContracts, 1-step direct transfer succeeds!
    let mut engine_ok = Engine::new(&world);
    engine_ok.set_time_micros(now_micros);
    for c in &all_contracts {
        engine_ok.import_contract(c.clone()).expect("import");
    }
    for cid in &disclosed_cids {
        engine_ok.disclose(cid);
    }
    let outcome = engine_ok
        .execute_exercise_interface(
            &[alice.as_str()],
            &iface_pkg,
            iface_id,
            &factory_id,
            "TransferFactory_Transfer",
            &choice_arg,
        )
        .expect("direct transfer must succeed with registry disclosedContracts");
    let result_json = types
        .encode(&choice_types.result, &outcome.result)
        .expect("encode result");
    assert_eq!(
        result_json["output"]["tag"],
        json!("TransferInstructionResult_Completed"),
        "direct transfer must complete in 1 step without TransferInstruction: {result_json}"
    );
    assert!(
        !outcome
            .created
            .iter()
            .any(|c| c.template_id.contains("AmuletTransferInstruction")),
        "no AmuletTransferInstruction may be created on direct transfer"
    );

    // Negative control (NC-DG3-02): omit TransferPreapproval from disclosedContracts -> MUST fail!
    let mut engine_missing = Engine::new(&world);
    engine_missing.set_time_micros(now_micros);
    for c in &all_contracts {
        engine_missing.import_contract(c.clone()).expect("import");
    }
    for cid in &disclosed_cids {
        if cid != &pre_cid {
            engine_missing.disclose(cid);
        }
    }
    let err = engine_missing
        .execute_exercise_interface(
            &[alice.as_str()],
            &iface_pkg,
            iface_id,
            &factory_id,
            "TransferFactory_Transfer",
            &choice_arg,
        )
        .expect_err("NC-DG3-02: omitting TransferPreapproval from disclosedContracts MUST fail");
    let err_msg = err.to_string();
    assert!(
        !err_msg.is_empty(),
        "expected authorization/visibility error when TransferPreapproval is not disclosed"
    );
}

#[test]
fn nc_dg3_03_wrong_expected_admin_returns_400_on_transfer_and_allocation_factory() {
    let (rt, dso, alice, bob, _) = setup_bootstrapped_runtime();
    let wrong_admin =
        "WrongAdmin::1220deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

    // Wrong expectedAdmin on transfer-factory v1 -> 400
    let (st, body) = http_json(
        &rt,
        "POST",
        "/registry/transfer-instruction/v1/transfer-factory",
        &[],
        Some(transfer_factory_v1_request(wrong_admin, &alice, &bob)),
    );
    assert_eq!(st, 400, "wrong expectedAdmin on transfer-factory: {body}");

    // Missing expectedAdmin on transfer-factory v1 -> 400
    let (st, body) = http_json(
        &rt,
        "POST",
        "/registry/transfer-instruction/v1/transfer-factory",
        &[],
        Some(json!({
            "choiceArguments": {
                "transfer": {
                    "sender": alice,
                    "receiver": bob,
                    "amount": "1.0",
                    "instrumentId": { "admin": dso, "id": "Amulet" }
                }
            }
        })),
    );
    assert_eq!(st, 400, "missing expectedAdmin on transfer-factory: {body}");

    // Wrong expectedAdmin on allocation-factory v1 -> 400
    let (st, body) = http_json(
        &rt,
        "POST",
        "/registry/allocation-instruction/v1/allocation-factory",
        &[],
        Some(json!({
            "choiceArguments": {
                "expectedAdmin": wrong_admin,
                "allocation": {
                    "transferLeg": {
                        "sender": alice,
                        "receiver": bob,
                        "amount": "10.0",
                        "instrumentId": { "admin": wrong_admin, "id": "Amulet" }
                    }
                }
            }
        })),
    );
    assert_eq!(st, 400, "wrong expectedAdmin on allocation-factory: {body}");

    // Mismatched embedded allocation.admin on allocation-factory v2 -> 400
    let (st, body) = http_json(
        &rt,
        "POST",
        "/registry/allocation-instruction/v2/allocation-factory",
        &[],
        Some(json!({
            "choiceArguments": {
                "allocation": {
                    "admin": wrong_admin,
                    "transferLegSides": [{ "instrumentId": "Amulet" }]
                }
            }
        })),
    );
    assert_eq!(st, 400, "wrong admin on allocation-factory v2: {body}");
}

#[test]
fn dg3_04_allocation_factory_and_choice_contexts_for_amulet_and_da_registry_local() {
    // Part 1: Amulet real DAR allocation-factory + real AmuletAllocation choice-contexts.
    let (rt, dso, alice, bob, carol) = setup_bootstrapped_runtime();
    let (st, tap) = http_json(
        &rt,
        "POST",
        "/v0/wallet/tap",
        &[("x-wallet-user", "alice")],
        Some(json!({ "amount": "50.0" })),
    );
    assert_eq!(st, 200, "tap: {tap}");
    let alice_amulet_cid = tap["contract_id"].as_str().expect("amulet cid").to_string();

    // POST /registry/allocation-instruction/v1/allocation-factory
    let (st, alloc_fac) = http_json(
        &rt,
        "POST",
        "/registry/allocation-instruction/v1/allocation-factory",
        &[],
        Some(json!({
            "choiceArguments": {
                "expectedAdmin": dso,
                "allocation": {
                    "settlement": {
                        "executor": carol,
                        "settlementRef": { "id": "dvp-1", "cid": null },
                        "requestedAt": "2026-11-14T01:35:00Z",
                        "allocateBefore": "2026-11-14T02:35:00Z",
                        "settleBefore": "2026-11-14T03:35:00Z",
                        "meta": { "values": {} }
                    },
                    "transferLegId": "leg-1",
                    "transferLeg": {
                        "sender": alice,
                        "receiver": bob,
                        "amount": "15.0000000000",
                        "instrumentId": { "admin": dso, "id": "Amulet" },
                        "meta": { "values": {} }
                    }
                },
                "requestedAt": "2026-11-14T01:35:00Z",
                "inputHoldingCids": [alice_amulet_cid],
                "extraArgs": { "context": { "values": {} }, "meta": { "values": {} } }
            },
            "excludeDebugFields": false
        })),
    );
    assert_eq!(st, 200, "allocation-factory: {alloc_fac}");
    let factory_id = alloc_fac["factoryId"]
        .as_str()
        .expect("factoryId")
        .to_string();
    assert_eq!(
        sorted_context_keys(&alloc_fac["choiceContext"]["choiceContextData"]["values"]),
        vec!["amulet-rules", "external-party-config-state", "open-round"]
    );
    assert_eq!(
        disclosed_templates(&alloc_fac),
        vec![
            "Splice.AmuletRules:AmuletRules",
            "Splice.Round:OpenMiningRound",
            "Splice.ExternalPartyConfigState:ExternalPartyConfigState",
            "Splice.ExternalPartyAmuletRules:ExternalPartyAmuletRules",
        ]
    );

    // Exercise real V1 AllocationFactory_Allocate against splice-amulet DAR to produce an
    // active AmuletAllocation + LockedAmulet, append that update to UpdateHistory, and query
    // `/registry/allocation/v1/{cid}/choice-contexts/{withdraw,cancel,execute}`.
    let world =
        World::open(&splice_dar_dir().join("splice-amulet-0.1.25.dar")).expect("open amulet DAR");
    let types = Types::new(&world);
    let now_micros = rt.lock().expect("runtime lock").now_micros();
    let requested_at = format_timestamp_trimmed(now_micros - 1_000_000);
    let allocate_before = format_timestamp_trimmed(now_micros + 3_600_000_000);
    let settle_before = format_timestamp_trimmed(now_micros + 7_200_000_000);

    let all_contracts: Vec<lf_eval::Contract> = {
        let guard = rt.lock().expect("runtime lock");
        [
            "Splice.AmuletRules:AmuletRules",
            "Splice.Round:OpenMiningRound",
            "Splice.ExternalPartyConfigState:ExternalPartyConfigState",
            "Splice.ExternalPartyAmuletRules:ExternalPartyAmuletRules",
            "Splice.Amulet:Amulet",
        ]
        .iter()
        .flat_map(|t| guard.find_contracts(t).into_iter().cloned())
        .collect()
    };
    let iface_id = "Splice.Api.Token.AllocationInstructionV1:AllocationFactory";
    let iface_pkg = find_interface_package(
        &world,
        "Splice.ExternalPartyAmuletRules:ExternalPartyAmuletRules",
        iface_id,
    );
    let choice_types = types
        .interface_choice(&iface_pkg, iface_id, "AllocationFactory_Allocate")
        .expect("AllocationFactory_Allocate types");
    let alloc_arg_json = json!({
        "expectedAdmin": dso,
        "allocation": {
            "settlement": {
                "executor": carol,
                "settlementRef": { "id": "dvp-1", "cid": null },
                "requestedAt": requested_at,
                "allocateBefore": allocate_before,
                "settleBefore": settle_before,
                "meta": { "values": {} }
            },
            "transferLegId": "leg-1",
            "transferLeg": {
                "sender": alice,
                "receiver": bob,
                "amount": "15.0000000000",
                "instrumentId": { "admin": dso, "id": "Amulet" },
                "meta": { "values": {} }
            }
        },
        "requestedAt": requested_at,
        "inputHoldingCids": [alice_amulet_cid],
        "extraArgs": {
            "context": alloc_fac["choiceContext"]["choiceContextData"],
            "meta": { "values": {} }
        }
    });
    let alloc_arg = types
        .decode(&choice_types.argument, &alloc_arg_json)
        .expect("decode AllocationFactory_Allocate");
    let mut engine = Engine::new(&world);
    engine.set_time_micros(now_micros);
    engine.set_contract_id_allocator(HexCidAllocator { next: 0xaa00_0001 });
    for c in &all_contracts {
        engine.import_contract(c.clone()).expect("import");
        engine.disclose(&c.contract_id);
    }
    let alloc_outcome = engine
        .execute_exercise_interface(
            &[alice.as_str()],
            &iface_pkg,
            iface_id,
            &factory_id,
            "AllocationFactory_Allocate",
            &alloc_arg,
        )
        .expect("execute AllocationFactory_Allocate");
    let alloc_cid = alloc_outcome
        .created
        .iter()
        .find(|c| c.template_id == "Splice.AmuletAllocation:AmuletAllocation")
        .expect("created AmuletAllocation")
        .contract_id
        .clone();
    let locked_cid = alloc_outcome
        .created
        .iter()
        .find(|c| c.template_id == "Splice.Amulet:LockedAmulet")
        .expect("created LockedAmulet")
        .contract_id
        .clone();

    let sync_id = rt
        .lock()
        .expect("runtime lock")
        .config()
        .synchronizer_id
        .clone();
    let meta = UpdateMeta {
        update_id: "1220alloc000000000000000000000000000000000000000000000000000000000001",
        migration_id: 0,
        workflow_id: "diag003-alloc-test",
        synchronizer_id: &sync_id,
        record_time_micros: now_micros + 500,
        effective_at_micros: now_micros,
    };
    let rendered_alloc_update =
        render_update(&types, &engine, &meta, &alloc_outcome.events).expect("render alloc update");

    // Combine runtime updates with our allocation update in a fresh UpdateHistory.
    let mut updates = rt.lock().expect("runtime lock").updates().to_vec();
    updates.push(rendered_alloc_update);
    let mut auth = HashMap::new();
    // Copy salts for all active contracts from scan history via dummy salt for newly created ones.
    for u in &updates {
        if let Some(events) = u["events_by_id"].as_object() {
            for ev in events.values() {
                if ev["event_type"] == "created_event" {
                    if let Some(cid) = ev["contract_id"].as_str() {
                        auth.entry(cid.to_string())
                            .or_insert_with(|| encode_auth_data_v30(&[7u8; 32]));
                    }
                }
            }
        }
    }
    let worlds = [
        "splice-amulet-0.1.25.dar",
        "splice-dso-governance-0.1.31.dar",
        "splice-validator-lifecycle-0.1.7.dar",
        "splice-wallet-0.1.26.dar",
    ]
    .iter()
    .map(|d| World::open(&splice_dar_dir().join(d)).expect("open dar"))
    .collect();
    let scan_with_alloc = UpdateHistory::new(updates)
        .with_contracts(worlds, auth)
        .expect("with_contracts");

    for verb in ["withdraw", "cancel", "execute"] {
        let resp = scan_with_alloc.handle_at(
            "POST",
            &format!("/registry/allocation/v1/{alloc_cid}/choice-contexts/{verb}"),
            r#"{"excludeDebugFields":false}"#,
            now_micros,
        );
        assert_eq!(resp.status, 200, "allocation {verb}: {}", resp.body);
        let body: Json = serde_json::from_str(&resp.body).expect("json");
        let vals = &body["choiceContextData"]["values"];
        assert_eq!(
            sorted_context_keys(vals),
            vec![
                "amulet-rules",
                "expire-lock",
                "external-party-config-state",
                "open-round",
            ]
        );
        assert_eq!(
            vals["expire-lock"],
            json!({ "tag": "AV_Bool", "value": true })
        );
        let disc_ids: Vec<&str> = body["disclosedContracts"]
            .as_array()
            .expect("disclosed")
            .iter()
            .map(|d| d["contractId"].as_str().expect("cid"))
            .collect();
        assert!(
            disc_ids.contains(&locked_cid.as_str()),
            "{verb} must disclose LockedAmulet"
        );
    }

    // Official Splice 0.10.1 OpenAPI plural alias `allocations/v1/{cid}/choice-contexts/execute-transfer`.
    let plural_exec = scan_with_alloc.handle_at(
        "POST",
        &format!("/registry/allocations/v1/{alloc_cid}/choice-contexts/execute-transfer"),
        r#"{"excludeDebugFields":true}"#,
        now_micros,
    );
    assert_eq!(plural_exec.status, 200, "{}", plural_exec.body);

    // Unknown allocation CID -> 404.
    let unknown_alloc = scan_with_alloc.handle_at(
        "POST",
        "/registry/allocation/v1/00deadbeef/choice-contexts/execute",
        "{}",
        now_micros,
    );
    assert_eq!(unknown_alloc.status, 404);

    // Part 2: Local DA Registry (`da-registry-local`, TestTokenV2 without AmuletRules/DsoRules).
    let reg_admin =
        "RegistryAdmin::1220111111111111111111111111111111111111111111111111111111111111";
    let local_alice = "alice::1220222222222222222222222222222222222222222222222222222222222222";
    let local_bob = "bob::1220333333333333333333333333333333333333333333333333333333333333";
    let rules_cid = "00rules0000000000000000000000000000000000000000000000000000000001";
    let token_usdx_cid = "00usdx00000000000000000000000000000000000000000000000000000000002";
    let token_bondx_cid = "00bondx0000000000000000000000000000000000000000000000000000000003";
    let local_alloc_cid = "00alloc0000000000000000000000000000000000000000000000000000000004";

    let local_updates = vec![json!({
        "update_id": "#da-local-1",
        "migration_id": 0,
        "record_time": "2026-11-27T01:00:00Z",
        "synchronizer_id": "global-domain::1220sync",
        "root_event_ids": ["#da-local-1:0", "#da-local-1:1", "#da-local-1:2", "#da-local-1:3"],
        "events_by_id": {
            "#da-local-1:0": {
                "event_type": "created_event",
                "event_id": "#da-local-1:0",
                "contract_id": rules_cid,
                "template_id": "pkg-v2:Splice.Testing.Tokens.TestTokenV2:TokenRules",
                "package_name": "splice-test-token-v2",
                "create_arguments": { "admin": reg_admin },
                "created_at": "2026-11-27T01:00:00Z",
                "signatories": [reg_admin],
                "observers": []
            },
            "#da-local-1:1": {
                "event_type": "created_event",
                "event_id": "#da-local-1:1",
                "contract_id": token_usdx_cid,
                "template_id": "pkg-v2:Splice.Testing.Tokens.TestTokenV2.Holding:Token",
                "package_name": "splice-test-token-v2",
                "create_arguments": {
                    "holding": {
                        "owner": local_alice,
                        "instrumentId": { "admin": reg_admin, "id": "USDX" },
                        "amount": "1000.2500000000",
                        "lock": null
                    }
                },
                "created_at": "2026-11-27T01:00:00Z",
                "signatories": [reg_admin, local_alice],
                "observers": []
            },
            "#da-local-1:2": {
                "event_type": "created_event",
                "event_id": "#da-local-1:2",
                "contract_id": token_bondx_cid,
                "template_id": "pkg-v2:Splice.Testing.Tokens.TestTokenV2.Holding:Token",
                "package_name": "splice-test-token-v2",
                "create_arguments": {
                    "holding": {
                        "owner": local_bob,
                        "instrumentId": { "admin": reg_admin, "id": "BONDX" },
                        "amount": "50.0000000000",
                        "lock": null
                    }
                },
                "created_at": "2026-11-27T01:00:00Z",
                "signatories": [reg_admin, local_bob],
                "observers": []
            },
            "#da-local-1:3": {
                "event_type": "created_event",
                "event_id": "#da-local-1:3",
                "contract_id": local_alloc_cid,
                "template_id": "pkg-v2:Splice.Testing.Tokens.TestTokenV2.Allocation:TokenAllocationV2",
                "package_name": "splice-test-token-v2",
                "create_arguments": {
                    "allocation": { "admin": reg_admin },
                    "lockedTokens": { "USDX": [token_usdx_cid] }
                },
                "created_at": "2026-11-27T01:00:00Z",
                "signatories": [reg_admin, local_alice],
                "observers": []
            }
        }
    })];
    let mut prebuilt = HashMap::new();
    prebuilt.insert(rules_cid.to_string(), "YmxvYi1ydWxlcw==".to_string());
    prebuilt.insert(token_usdx_cid.to_string(), "YmxvYi11c2R4".to_string());
    prebuilt.insert(token_bondx_cid.to_string(), "YmxvYi1ib25keA==".to_string());
    prebuilt.insert(local_alloc_cid.to_string(), "YmxvYi1hbGxvYw==".to_string());

    let local_now = 1_795_700_000_000_000_i64;
    let da_scan = UpdateHistory::new(local_updates)
        .with_contracts(Vec::new(), HashMap::new())
        .expect("da-registry-local with_contracts")
        .with_prebuilt_blobs(prebuilt)
        .with_local_preapprovals([LocalTransferPreapproval {
            receiver: local_bob.to_string(),
            provider: reg_admin.to_string(),
            admin: reg_admin.to_string(),
            instrument_id: "USDX".to_string(),
            policy_id: "da-preapproval-usdx-bob".to_string(),
            created_at_micros: local_now - 1_000_000,
            expires_at_micros: local_now + 60_000_000,
        }]);

    // metadata/v1/info & instruments work without AmuletRules/DsoRules!
    let info_resp = da_scan.handle_at("GET", "/registry/metadata/v1/info", "", local_now);
    assert_eq!(info_resp.status, 200, "{}", info_resp.body);
    let info_json: Json = serde_json::from_str(&info_resp.body).expect("json");
    assert_eq!(info_json["adminId"], json!(reg_admin));

    let inst_resp = da_scan.handle_at("GET", "/registry/metadata/v1/instruments", "", local_now);
    assert_eq!(inst_resp.status, 200, "{}", inst_resp.body);
    let inst_json: Json = serde_json::from_str(&inst_resp.body).expect("json");
    let inst_ids: Vec<&str> = inst_json["instruments"]
        .as_array()
        .expect("instruments")
        .iter()
        .map(|i| i["id"].as_str().expect("id"))
        .collect();
    assert_eq!(inst_ids, vec!["BONDX", "USDX"]);

    let usdx_resp = da_scan.handle_at(
        "GET",
        "/registry/metadata/v1/instruments/USDX",
        "",
        local_now,
    );
    assert_eq!(usdx_resp.status, 200);
    let usdx_json: Json = serde_json::from_str(&usdx_resp.body).expect("json");
    assert_eq!(usdx_json["totalSupply"], json!("1000.2500000000"));

    // transfer-factory for USDX -> local_bob: "direct" before expiry, "offer" at exact expiry!
    let da_tf_req = json!({
        "choiceArguments": {
            "expectedAdmin": reg_admin,
            "transfer": {
                "sender": { "owner": local_alice, "provider": null, "id": "" },
                "receiver": { "owner": local_bob, "provider": null, "id": "" },
                "amount": "25.0000000000",
                "instrumentId": { "admin": reg_admin, "id": "USDX" }
            }
        }
    })
    .to_string();
    let da_direct = da_scan.handle_at(
        "POST",
        "/registry/transfer-instruction/v1/transfer-factory",
        &da_tf_req,
        local_now,
    );
    assert_eq!(da_direct.status, 200, "{}", da_direct.body);
    let da_direct_json: Json = serde_json::from_str(&da_direct.body).expect("json");
    assert_eq!(da_direct_json["factoryId"], json!(rules_cid));
    assert_eq!(da_direct_json["transferKind"], json!("direct"));
    assert_eq!(
        sorted_context_keys(&da_direct_json["choiceContext"]["choiceContextData"]["values"]),
        vec![
            "testTokenV2/accountConfigs",
            "testTokenV2/tokenRules",
            "transfer-preapproval",
        ]
    );

    let da_expired = da_scan.handle_at(
        "POST",
        "/registry/transfer-instruction/v1/transfer-factory",
        &da_tf_req,
        local_now + 60_000_000,
    );
    assert_eq!(da_expired.status, 200);
    let da_expired_json: Json = serde_json::from_str(&da_expired.body).expect("json");
    assert_eq!(da_expired_json["transferKind"], json!("offer"));

    // allocation-factory & allocation/v1/{cid}/choice-contexts/{withdraw,cancel,execute} on da-registry-local.
    let da_af_req = json!({
        "choiceArguments": {
            "expectedAdmin": reg_admin,
            "allocation": {
                "admin": reg_admin,
                "transferLegSides": [{ "instrumentId": "USDX" }]
            }
        }
    })
    .to_string();
    let da_af = da_scan.handle_at(
        "POST",
        "/registry/allocation-instruction/v1/allocation-factory",
        &da_af_req,
        local_now,
    );
    assert_eq!(da_af.status, 200, "{}", da_af.body);
    let da_af_json: Json = serde_json::from_str(&da_af.body).expect("json");
    assert_eq!(da_af_json["factoryId"], json!(rules_cid));
    assert_eq!(
        sorted_context_keys(&da_af_json["choiceContext"]["choiceContextData"]["values"]),
        vec!["testTokenV2/accountConfigs", "testTokenV2/tokenRules"]
    );

    for verb in ["withdraw", "cancel", "execute"] {
        let resp = da_scan.handle_at(
            "POST",
            &format!("/registry/allocation/v1/{local_alloc_cid}/choice-contexts/{verb}"),
            "{}",
            local_now,
        );
        assert_eq!(resp.status, 200, "da-local alloc {verb}: {}", resp.body);
        let body: Json = serde_json::from_str(&resp.body).expect("json");
        assert_eq!(
            sorted_context_keys(&body["choiceContextData"]["values"]),
            vec!["testTokenV2/accountConfigs", "testTokenV2/tokenRules"]
        );
        let disc_ids: Vec<&str> = body["disclosedContracts"]
            .as_array()
            .expect("disclosed")
            .iter()
            .map(|d| d["contractId"].as_str().expect("cid"))
            .collect();
        assert!(disc_ids.contains(&rules_cid));
        assert!(disc_ids.contains(&token_usdx_cid));
    }

    // Wrong expectedAdmin on da-registry-local -> 400 Bad Request (NC-DG3-03).
    let bad_da = da_scan.handle_at(
        "POST",
        "/registry/allocation-instruction/v1/allocation-factory",
        &json!({
            "choiceArguments": {
                "expectedAdmin": "Wrong::122000",
                "allocation": { "admin": "Wrong::122000", "transferLegSides": [{ "instrumentId": "USDX" }] }
            }
        })
        .to_string(),
        local_now,
    );
    assert_eq!(bad_da.status, 400);
}
