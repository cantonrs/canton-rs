//! S-SPL-030: dynamic multi-DAR upload (`POST /v2/packages`) and signed `VettedPackages`
//! topology broadcast across two Rust participants on a Rust synchronizer. No JVM.
#![allow(clippy::unwrap_used, reason = "integration test helper")]
#![cfg(feature = "protocol")]
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use canton_participant::multi_node::MultiNode;
use canton_participant::node::Node;
use ledger_json_api::models::json_api::*;
use ledger_json_api::models::ledger_api::*;
use ledger_json_api::protocol::NodeCommitter;
use ledger_json_api::service::{ExecutionService, ProtocolVettedPackage};
use ledger_json_api::v2_packages::{
    admin_get_dar, admin_remove_dar, admin_remove_package, admin_upload_dars, admin_vet_dar,
    UploadDarItem,
};
use ledger_json_api::{dispatch_request, HttpRequest, HttpResponse};
use serde_json::json;

fn sample_dar() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/target/sample-contract.dar")
}

fn tree_dar() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../contracts/fixtures/tree/target/tree-view.dar")
}

fn ext_fetch_dar() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../contracts/fixtures/extfetch/target/ext-fetch.dar")
}

fn synchronizer_named(name: &str) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let config = canton_sequencer_server::new_synchronizer_with_groups(name, "vs1", 1);
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(canton_sequencer_server::serve(address, config))
            .unwrap();
    });
    for _ in 0..50 {
        if std::net::TcpStream::connect(address).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    format!("http://{address}")
}

fn synchronizer() -> String {
    synchronizer_named("vetsync")
}

fn participant(url: &str, name: &str) -> Arc<ExecutionService> {
    let node = Node::connect(url, name, &sample_dar()).expect("join synchronizer");
    let service = Arc::new(ExecutionService::new());
    service.load_dar(&sample_dar()).expect("load boot DAR");
    let committer = Arc::new(NodeCommitter::new(
        node,
        "sample-contract",
        Duration::from_secs(30),
    ));
    committer
        .show_remote_transactions_in(Arc::clone(&service))
        .expect("show remote transactions");
    service.set_committer(committer);
    service
}

fn get(service: &ExecutionService, path: &str) -> HttpResponse {
    dispatch_request(
        service,
        &HttpRequest {
            method: "GET".into(),
            path: path.into(),
            query_params: HashMap::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    )
}

fn post(service: &ExecutionService, path: &str, body: Vec<u8>) -> HttpResponse {
    post_with_query(service, path, HashMap::new(), body)
}

fn post_with_query(
    service: &ExecutionService,
    path: &str,
    query_params: HashMap<String, String>,
    body: Vec<u8>,
) -> HttpResponse {
    dispatch_request(
        service,
        &HttpRequest {
            method: "POST".into(),
            path: path.into(),
            query_params,
            headers: HashMap::new(),
            body,
        },
    )
}

fn eventually(what: &str, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !ok() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn corrupt_dar_upload_returns_400_negative_control() {
    let url = synchronizer();
    let alpha = participant(&url, "alpha");
    let resp = post(&alpha, "/v2/packages", b"not-a-valid-dar".to_vec());
    assert_eq!(resp.status, 400, "{}", String::from_utf8_lossy(&resp.body));
    let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(body["code"], json!("INVALID_DAR"));
}

#[test]
fn dynamic_dar_upload_vets_topology_and_enables_cross_participant_execution() {
    let url = synchronizer();
    let alpha = participant(&url, "alpha");
    let beta = participant(&url, "beta");
    let alice = alpha.protocol_party("alice").unwrap().unwrap();
    let bob = beta.protocol_party("bob").unwrap().unwrap();

    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_archive = lf_archive::parse_dar_file(tree_dar()).unwrap();
    let tree_pkg_id = tree_archive.main_package_id;

    // Upload tree-view.dar to alpha only via HTTP POST /v2/packages
    let upload_alpha = post(&alpha, "/v2/packages", tree_bytes.clone());
    assert_eq!(
        upload_alpha.status,
        200,
        "alpha DAR upload failed: {}",
        String::from_utf8_lossy(&upload_alpha.body)
    );

    // Alpha's package vetting list includes tree_pkg_id with bumped serial
    let vetting = post(&alpha, "/v2/package-vetting/list", b"{}".to_vec());
    assert_eq!(vetting.status, 200);
    let vetting_json: serde_json::Value = serde_json::from_slice(&vetting.body).unwrap();
    let vetted_ids: Vec<&str> = vetting_json["vettedPackages"][0]["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["packageId"].as_str())
        .collect();
    assert!(
        vetted_ids.contains(&tree_pkg_id.as_str()),
        "tree-view package missing from vetted list: {vetting_json}"
    );
    assert!(
        vetting_json["vettedPackages"][0]["topologySerial"]
            .as_u64()
            .unwrap()
            >= 2
    );

    // Creating a contract shared with beta fails before beta vets the package
    let err = alpha
        .json_create(
            std::slice::from_ref(&alice),
            CreateRequest {
                template_id: TemplateId::new(&tree_pkg_id, "Tree", "Held"),
                payload: json!({ "r": alice, "a": bob }),
                meta: None,
            },
        )
        .expect_err("unvetted peer beta must cause refusal");
    let msg = err.to_string();
    assert!(
        msg.contains("PACKAGE_NOT_VETTED_BY_RECIPIENTS"),
        "expected PACKAGE_NOT_VETTED_BY_RECIPIENTS, got: {msg}"
    );

    // Now upload tree-view.dar to beta via HTTP POST /v2/packages
    let upload_beta = post(&beta, "/v2/packages", tree_bytes);
    assert_eq!(
        upload_beta.status,
        200,
        "beta DAR upload failed: {}",
        String::from_utf8_lossy(&upload_beta.body)
    );

    // Cross-participant create of Tree:Held now succeeds and shows up on beta
    std::thread::sleep(Duration::from_millis(50));
    let held_id = alpha
        .json_create(
            std::slice::from_ref(&alice),
            CreateRequest {
                template_id: TemplateId::new(&tree_pkg_id, "Tree", "Held"),
                payload: json!({ "r": alice, "a": bob }),
                meta: None,
            },
        )
        .expect("create succeeds once both peers vetted tree-view.dar")
        .result
        .contract_id;

    eventually("beta never saw Tree:Held", || {
        beta.get_active_contracts(&[])
            .unwrap()
            .active_contracts
            .iter()
            .any(|c| c.contract_id == held_id)
    });

    // Bob exercises consuming choice Touch on Tree:Held, creating Tree:Receipt on both peers
    beta.json_exercise(
        std::slice::from_ref(&bob),
        ExerciseRequest {
            template_id: TemplateId::new(&tree_pkg_id, "Tree", "Held"),
            contract_id: held_id.clone(),
            choice: "Touch".into(),
            argument: json!({}),
            meta: None,
        },
    )
    .expect("bob exercises Tree:Held.Touch");

    eventually("alpha never saw Tree:Receipt or archival of Held", || {
        let active = alpha.get_active_contracts(&[]).unwrap().active_contracts;
        !active.iter().any(|c| c.contract_id == held_id)
            && active
                .iter()
                .any(|c| c.template_id.entity_name == "Receipt")
    });
    eventually("beta never saw Tree:Receipt", || {
        beta.get_active_contracts(&[])
            .unwrap()
            .active_contracts
            .iter()
            .any(|c| c.template_id.entity_name == "Receipt")
    });

    // Boot DAR templates (sample-contract AssetHolding) continue working seamlessly
    let holding_id = alpha
        .json_create(
            std::slice::from_ref(&alice),
            CreateRequest {
                template_id: TemplateId::asset_holding(),
                payload: json!({
                    "bank": alice,
                    "owner": alice,
                    "auditor": bob,
                    "assetSymbol": "USD",
                    "amount": "15.0"
                }),
                meta: None,
            },
        )
        .expect("boot DAR AssetHolding create still succeeds")
        .result
        .contract_id;

    eventually("beta never saw boot DAR AssetHolding", || {
        beta.get_active_contracts(&[])
            .unwrap()
            .active_contracts
            .iter()
            .any(|c| c.contract_id == holding_id)
    });
}

fn post_json(
    service: &ExecutionService,
    path: &str,
    body: serde_json::Value,
) -> (u16, serde_json::Value) {
    let resp = post(service, path, body.to_string().into_bytes());
    let json = serde_json::from_slice::<serde_json::Value>(&resp.body).unwrap_or_default();
    (resp.status, json)
}

fn vetted_ids_for_sync(list_body: &serde_json::Value, sync_id: &str) -> Vec<String> {
    list_body["vettedPackages"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|g| g["synchronizerId"].as_str() == Some(sync_id))
        .and_then(|g| g["packages"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|p| p["packageId"].as_str().map(String::from))
        .collect()
}

/// U-61-R2-F1 + F5: `/v2/package-vetting/update` propagates Unvet and validity windows to protocol
/// topology so `submit_create` enforces them (removing `sync_vetted_entries` fails this test),
/// returns the real resolved synchronizer ID, and fails closed on unknown `synchronizerId`.
#[test]
fn vetting_update_unvet_and_validity_window_propagate_to_topology_and_reject_unknown_sync() {
    let url = synchronizer();
    let alpha = participant(&url, "alpha-u61-f1");
    let alice = alpha.protocol_party("alice").unwrap().unwrap();

    let sample_pkg = lf_archive::parse_dar_file(sample_dar())
        .unwrap()
        .main_package_id;
    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;

    let upload_resp = post(&alpha, "/v2/packages", tree_bytes);
    assert_eq!(
        upload_resp.status,
        200,
        "{}",
        String::from_utf8_lossy(&upload_resp.body)
    );

    // Real synchronizer ID is exposed by /v2/package-vetting/list (not hardcoded SYNCHRONIZER).
    let (st_list, list_before) = post_json(&alpha, "/v2/package-vetting/list", json!({}));
    assert_eq!(st_list, 200, "{list_before}");
    let real_sync_id = list_before["vettedPackages"][0]["synchronizerId"]
        .as_str()
        .expect("synchronizerId")
        .to_string();
    assert!(
        real_sync_id.starts_with("vetsync::"),
        "expected real synchronizer id vetsync::..., got {real_sync_id}"
    );
    let ids_before = vetted_ids_for_sync(&list_before, &real_sync_id);
    assert!(ids_before.contains(&sample_pkg));
    assert!(ids_before.contains(&tree_pkg));

    // Negative control: `NoPrior` against a live protocol node with serial >= 1 MUST fail with
    // HTTP 400 `TOPOLOGY_SERIAL_MISMATCH` (`expected = "None"`, `actual = "Some(...)"`).
    let serial_before_noprior = list_before["vettedPackages"][0]["topologySerial"]
        .as_u64()
        .expect("topologySerial");
    assert!(serial_before_noprior >= 1);
    let (st_noprior, err_noprior) = post_json(
        &alpha,
        "/v2/package-vetting/update",
        json!({
            "expectedTopologySerial": { "serial": { "NoPrior": {} } },
            "changes": [{
                "operation": {
                    "Unvet": {
                        "value": { "packages": [{ "packageId": tree_pkg }] }
                    }
                }
            }]
        }),
    );
    assert_eq!(
        st_noprior, 400,
        "NoPrior on non-zero serial must return 400: {err_noprior}"
    );
    assert_eq!(
        err_noprior["code"],
        json!("TOPOLOGY_SERIAL_MISMATCH"),
        "{err_noprior}"
    );
    assert_eq!(err_noprior["context"]["expected"], json!("None"));
    assert_eq!(
        err_noprior["context"]["actual"],
        json!(format!("Some({serial_before_noprior})"))
    );

    // Negative control: unknown/disconnected synchronizerId MUST be rejected (fail-closed).
    let (st_unknown, err_unknown) = post_json(
        &alpha,
        "/v2/package-vetting/update",
        json!({
            "synchronizerId": "disconnected::1220aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "changes": [{
                "operation": {
                    "Unvet": {
                        "value": { "packages": [{ "packageId": tree_pkg }] }
                    }
                }
            }]
        }),
    );
    assert_eq!(
        st_unknown, 400,
        "unknown synchronizer must be rejected: {err_unknown}"
    );
    assert_eq!(
        err_unknown["code"],
        json!("PACKAGE_SERVICE_NOT_CONNECTED_TO_SYNCHRONIZER"),
        "{err_unknown}"
    );

    // Creating Tree:Held succeeds before unvetting.
    alpha
        .json_create(
            std::slice::from_ref(&alice),
            CreateRequest {
                template_id: TemplateId::new(&tree_pkg, "Tree", "Held"),
                payload: json!({ "r": alice, "a": alice }),
                meta: None,
            },
        )
        .expect("Tree:Held create succeeds while vetted");

    // Unvet tree_pkg via JSON API /v2/package-vetting/update.
    let (st_unvet, unvet_resp) = post_json(
        &alpha,
        "/v2/package-vetting/update",
        json!({
            "changes": [{
                "operation": {
                    "Unvet": {
                        "value": { "packages": [{ "packageId": tree_pkg }] }
                    }
                }
            }]
        }),
    );
    assert_eq!(st_unvet, 200, "{unvet_resp}");
    assert_eq!(
        unvet_resp["pastVettedPackages"]["synchronizerId"],
        json!(real_sync_id)
    );
    assert_eq!(
        unvet_resp["newVettedPackages"]["synchronizerId"],
        json!(real_sync_id)
    );

    // Subsequent create of Tree:Held MUST be refused by protocol topology check (proving topology sync ran).
    let refused = alpha
        .json_create(
            std::slice::from_ref(&alice),
            CreateRequest {
                template_id: TemplateId::new(&tree_pkg, "Tree", "Held"),
                payload: json!({ "r": alice, "a": alice }),
                meta: None,
            },
        )
        .expect_err("unvetting via /v2/package-vetting/update must make protocol submit fail");
    assert!(
        refused
            .to_string()
            .contains("PACKAGE_NOT_VETTED_BY_RECIPIENTS"),
        "expected PACKAGE_NOT_VETTED_BY_RECIPIENTS, got: {refused}"
    );

    // Boot DAR sample-contract remains vetted and executable.
    alpha
        .json_create(
            std::slice::from_ref(&alice),
            CreateRequest {
                template_id: TemplateId::asset_holding(),
                payload: json!({
                    "bank": alice,
                    "owner": alice,
                    "auditor": alice,
                    "assetSymbol": "USD",
                    "amount": "10.0"
                }),
                meta: None,
            },
        )
        .expect("boot DAR AssetHolding must remain vetted after unvetting tree_pkg");

    // U-61-R2-F5: setting a future validity window propagates to topology and blocks current-time create.
    let (st_win, win_resp) = post_json(
        &alpha,
        "/v2/package-vetting/update",
        json!({
            "changes": [{
                "operation": {
                    "Vet": {
                        "value": {
                            "packages": [{ "packageId": sample_pkg }],
                            "newValidFromInclusive": "2099-01-01T00:00:00Z",
                            "newValidUntilExclusive": "2100-01-01T00:00:00Z"
                        }
                    }
                }
            }]
        }),
    );
    assert_eq!(st_win, 200, "{win_resp}");
    let (_, list_win) = post_json(
        &alpha,
        "/v2/package-vetting/list",
        json!({ "packageMetadataFilter": { "packageIds": [sample_pkg] } }),
    );
    assert_eq!(
        list_win["vettedPackages"][0]["packages"][0]["validFromInclusive"],
        json!("2099-01-01T00:00:00Z"),
        "{list_win}"
    );
    assert_eq!(
        list_win["vettedPackages"][0]["packages"][0]["validUntilExclusive"],
        json!("2100-01-01T00:00:00Z"),
        "{list_win}"
    );
    let serial_with_win = list_win["vettedPackages"][0]["topologySerial"]
        .as_u64()
        .expect("topologySerial");
    // U-61-R3-F2: equivalent RFC 3339 representations normalize to the same timestamp -> no-op,
    // without bumping topologySerial.
    let (st_noop, noop_resp) = post_json(
        &alpha,
        "/v2/package-vetting/update",
        json!({
            "changes": [{
                "operation": {
                    "Vet": {
                        "value": {
                            "packages": [{ "packageId": sample_pkg }],
                            "newValidFromInclusive": "2099-01-01T00:00:00.000000Z",
                            "newValidUntilExclusive": "2100-01-01T00:00:00+00:00"
                        }
                    }
                }
            }]
        }),
    );
    assert_eq!(st_noop, 200, "{noop_resp}");
    assert_eq!(
        noop_resp["newVettedPackages"]["topologySerial"].as_u64(),
        Some(serial_with_win),
        "equivalent RFC 3339 timestamps must be a no-op without bumping serial: {noop_resp}"
    );
    // U-61-R3-F2: empty validity period (from >= until) must be rejected immediately with HTTP 400.
    let (st_empty, empty_resp) = post_json(
        &alpha,
        "/v2/package-vetting/update",
        json!({
            "changes": [{
                "operation": {
                    "Vet": {
                        "value": {
                            "packages": [{ "packageId": sample_pkg }],
                            "newValidFromInclusive": "2100-01-01T00:00:00Z",
                            "newValidUntilExclusive": "2100-01-01T00:00:00Z"
                        }
                    }
                }
            }]
        }),
    );
    assert_eq!(
        st_empty, 400,
        "empty validity interval must return 400: {empty_resp}"
    );
    assert_eq!(
        empty_resp["code"],
        json!("TOPOLOGY_INVALID_MAPPING"),
        "{empty_resp}"
    );
    let refused_future = alpha
        .json_create(
            std::slice::from_ref(&alice),
            CreateRequest {
                template_id: TemplateId::asset_holding(),
                payload: json!({
                    "bank": alice,
                    "owner": alice,
                    "auditor": alice,
                    "assetSymbol": "USD",
                    "amount": "11.0"
                }),
                meta: None,
            },
        )
        .expect_err("future validity window must reject current-time create");
    assert!(
        refused_future
            .to_string()
            .contains("PACKAGE_NOT_VETTED_BY_RECIPIENTS"),
        "expected PACKAGE_NOT_VETTED_BY_RECIPIENTS, got: {refused_future}"
    );

    // Clearing the validity window back to unbounded re-enables creation.
    let (st_clear, clear_resp) = post_json(
        &alpha,
        "/v2/package-vetting/update",
        json!({
            "changes": [{
                "operation": {
                    "Vet": {
                        "value": { "packages": [{ "packageId": sample_pkg }] }
                    }
                }
            }]
        }),
    );
    assert_eq!(st_clear, 200, "{clear_resp}");
    alpha
        .json_create(
            std::slice::from_ref(&alice),
            CreateRequest {
                template_id: TemplateId::asset_holding(),
                payload: json!({
                    "bank": alice,
                    "owner": alice,
                    "auditor": alice,
                    "assetSymbol": "USD",
                    "amount": "12.0"
                }),
                meta: None,
            },
        )
        .expect("clearing validity window restores create");
}

/// U-61-R2-F1 (multi-synchronizer): omitting `synchronizerId` on a multi-sync participant fails
/// closed with `PACKAGE_SERVICE_CANNOT_AUTODETECT_SYNCHRONIZER`, and updating vetting on one
/// synchronizer computes from that synchronizer's topology without cross-contaminating the other.
#[test]
fn multi_sync_vetting_rejects_omitted_sync_and_isolates_per_synchronizer_vetting() {
    let url_a = synchronizer_named("syncA");
    let url_b = synchronizer_named("syncB");
    let multi = MultiNode::connect_in(&[&url_a, &url_b], "p-multi-vet", &sample_dar(), None)
        .expect("join both synchronizers");
    let mut nodes = multi.nodes.into_iter();
    let (a, b) = (nodes.next().unwrap(), nodes.next().unwrap());
    let sync_a = canton_participant::multi_node::logical(a.physical_synchronizer_id());
    let sync_b = canton_participant::multi_node::logical(b.physical_synchronizer_id());

    let svc = Arc::new(ExecutionService::new());
    svc.load_dar(&sample_dar()).expect("load boot DAR");
    let committer = Arc::new(NodeCommitter::new_multi(
        vec![("syncA".into(), a), ("syncB".into(), b)],
        "sample-contract",
        Duration::from_secs(30),
    ));
    committer
        .show_remote_transactions_in(Arc::clone(&svc))
        .expect("show remote transactions");
    svc.set_committer(committer);
    let alice = svc.protocol_party("alice").unwrap().unwrap();

    let sample_pkg = lf_archive::parse_dar_file(sample_dar())
        .unwrap()
        .main_package_id;
    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;

    // Omitting synchronizerId on POST /v2/packages with 2 connected synchronizers MUST fail closed
    // (`PACKAGE_SERVICE_CANNOT_AUTODETECT_SYNCHRONIZER`) without vetting on either synchronizer.
    let up_ambig = post(&svc, "/v2/packages", tree_bytes.clone());
    assert_eq!(
        up_ambig.status,
        400,
        "POST /v2/packages without synchronizerId on 2 syncs must fail: {}",
        String::from_utf8_lossy(&up_ambig.body)
    );
    let up_ambig_json: serde_json::Value = serde_json::from_slice(&up_ambig.body).unwrap();
    assert_eq!(
        up_ambig_json["code"],
        json!("PACKAGE_SERVICE_CANNOT_AUTODETECT_SYNCHRONIZER"),
        "{up_ambig_json}"
    );
    let (st_pre, list_pre) = post_json(&svc, "/v2/package-vetting/list", json!({}));
    assert_eq!(st_pre, 200, "{list_pre}");
    assert!(!vetted_ids_for_sync(&list_pre, &sync_a).contains(&tree_pkg));
    assert!(!vetted_ids_for_sync(&list_pre, &sync_b).contains(&tree_pkg));

    // Uploading with `?synchronizerId=syncA` vets tree_pkg ONLY on syncA (NOT syncB).
    let up_a = post_with_query(
        &svc,
        "/v2/packages",
        HashMap::from([("synchronizerId".to_string(), sync_a.clone())]),
        tree_bytes,
    );
    assert_eq!(
        up_a.status,
        200,
        "POST /v2/packages?synchronizerId=syncA failed: {}",
        String::from_utf8_lossy(&up_a.body)
    );
    let (st_after_a, list_after_a) = post_json(&svc, "/v2/package-vetting/list", json!({}));
    assert_eq!(st_after_a, 200, "{list_after_a}");
    assert!(
        vetted_ids_for_sync(&list_after_a, &sync_a).contains(&tree_pkg),
        "tree_pkg must be vetted on syncA: {list_after_a}"
    );
    assert!(
        !vetted_ids_for_sync(&list_after_a, &sync_b).contains(&tree_pkg),
        "tree_pkg must NOT be vetted on syncB when uploaded with synchronizerId=syncA: {list_after_a}"
    );

    // Admin VetDar without synchronizerId on 2 syncs fails closed; with syncB vets on syncB.
    let err_vet_ambig =
        admin_vet_dar(&svc, &tree_pkg, None).expect_err("admin_vet_dar(None) on 2 syncs must fail");
    assert_eq!(err_vet_ambig.0, 9);
    assert!(
        err_vet_ambig
            .1
            .contains("PACKAGE_SERVICE_CANNOT_AUTODETECT_SYNCHRONIZER"),
        "{err_vet_ambig:?}"
    );
    admin_vet_dar(&svc, &tree_pkg, Some(&sync_b))
        .expect("admin_vet_dar with explicit syncB must succeed");
    let (st_both, list_both) = post_json(&svc, "/v2/package-vetting/list", json!({}));
    assert_eq!(st_both, 200, "{list_both}");
    assert!(vetted_ids_for_sync(&list_both, &sync_a).contains(&tree_pkg));
    assert!(vetted_ids_for_sync(&list_both, &sync_b).contains(&tree_pkg));

    // Omitting synchronizerId on 2 connected synchronizers MUST fail closed.
    let (st_ambig, err_ambig) = post_json(
        &svc,
        "/v2/package-vetting/update",
        json!({
            "changes": [{
                "operation": {
                    "Unvet": {
                        "value": { "packages": [{ "packageId": tree_pkg }] }
                    }
                }
            }]
        }),
    );
    assert_eq!(st_ambig, 400, "{err_ambig}");
    assert_eq!(
        err_ambig["code"],
        json!("PACKAGE_SERVICE_CANNOT_AUTODETECT_SYNCHRONIZER"),
        "{err_ambig}"
    );

    // Unvet sample_pkg on syncA only.
    let (st_a, resp_a) = post_json(
        &svc,
        "/v2/package-vetting/update",
        json!({
            "synchronizerId": sync_a,
            "changes": [{
                "operation": {
                    "Unvet": {
                        "value": { "packages": [{ "packageId": sample_pkg }] }
                    }
                }
            }]
        }),
    );
    assert_eq!(st_a, 200, "{resp_a}");
    assert_eq!(resp_a["newVettedPackages"]["synchronizerId"], json!(sync_a));

    // Unvet tree_pkg on syncB only: MUST compute from syncB's topology and NOT revoke sample_pkg on syncB!
    let (st_b, resp_b) = post_json(
        &svc,
        "/v2/package-vetting/update",
        json!({
            "synchronizerId": sync_b,
            "changes": [{
                "operation": {
                    "Unvet": {
                        "value": { "packages": [{ "packageId": tree_pkg }] }
                    }
                }
            }]
        }),
    );
    assert_eq!(st_b, 200, "{resp_b}");
    assert_eq!(resp_b["newVettedPackages"]["synchronizerId"], json!(sync_b));

    let (st_list, list) = post_json(&svc, "/v2/package-vetting/list", json!({}));
    assert_eq!(st_list, 200, "{list}");
    let ids_a = vetted_ids_for_sync(&list, &sync_a);
    let ids_b = vetted_ids_for_sync(&list, &sync_b);
    assert!(
        !ids_a.contains(&sample_pkg) && ids_a.contains(&tree_pkg),
        "syncA should keep tree_pkg and drop sample_pkg: {ids_a:?}"
    );
    assert!(
        ids_b.contains(&sample_pkg) && !ids_b.contains(&tree_pkg),
        "syncB must keep sample_pkg (no cross-contamination from syncA) and drop tree_pkg: {ids_b:?}"
    );

    // Creating AssetHolding on primary synchronizer syncA is refused because sample_pkg was unvetted on syncA.
    let refused = svc
        .json_create(
            std::slice::from_ref(&alice),
            CreateRequest {
                template_id: TemplateId::asset_holding(),
                payload: json!({
                    "bank": alice,
                    "owner": alice,
                    "auditor": alice,
                    "assetSymbol": "USD",
                    "amount": "5.0"
                }),
                meta: None,
            },
        )
        .expect_err("syncA unvetted sample_pkg must be refused");
    assert!(
        refused
            .to_string()
            .contains("PACKAGE_NOT_VETTED_BY_RECIPIENTS"),
        "{refused}"
    );
}

/// U-61-R2-F3: unvetting BOTH a boot DAR and a dynamically uploaded DAR via `/v2/package-vetting/update`
/// survives a full JSON API + protocol `Node` restart (`restore_admin_in` + `set_committer`):
/// `/v2/package-vetting/list` and protocol enforcement stay unvetted, and updating another package
/// afterwards does NOT resurrect either revoked package.
#[test]
fn json_api_protocol_restart_preserves_unvetted_boot_and_dynamic_dars() {
    let state_dir =
        std::env::temp_dir().join(format!("json-api-vet-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_dir);
    let url = synchronizer_named("restartsnc");
    let sample_pkg = lf_archive::parse_dar_file(sample_dar())
        .unwrap()
        .main_package_id;
    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;
    let ext_bytes = std::fs::read(ext_fetch_dar()).unwrap();
    let ext_pkg = lf_archive::parse_dar_file(ext_fetch_dar())
        .unwrap()
        .main_package_id;

    // --- Run 1: boot with sample-contract.dar, upload tree-view.dar, unvet BOTH ---
    let (alice, real_sync_id, serial_before_restart) = {
        let node = Node::connect_in(&url, "p-restart-vet", &sample_dar(), Some(&state_dir))
            .expect("join synchronizer with persistent state_dir");
        let sync_id = canton_participant::multi_node::logical(node.physical_synchronizer_id());
        let service = Arc::new(ExecutionService::new());
        service.load_dar(&sample_dar()).expect("load boot DAR");
        let committer = Arc::new(NodeCommitter::new(
            node,
            "sample-contract",
            Duration::from_secs(30),
        ));
        committer.keep_updates_in(&service);
        service.set_committer(Arc::clone(&committer) as Arc<_>);

        let alice = service.protocol_party("alice").unwrap().unwrap();
        let up = post(&service, "/v2/packages", tree_bytes);
        assert_eq!(up.status, 200, "{}", String::from_utf8_lossy(&up.body));

        let (st_unvet, unvet_body) = post_json(
            &service,
            "/v2/package-vetting/update",
            json!({
                "changes": [{
                    "operation": {
                        "Unvet": {
                            "value": {
                                "packages": [
                                    { "packageId": sample_pkg },
                                    { "packageId": tree_pkg }
                                ]
                            }
                        }
                    }
                }]
            }),
        );
        assert_eq!(st_unvet, 200, "{unvet_body}");
        let serial = unvet_body["newVettedPackages"]["topologySerial"]
            .as_u64()
            .expect("serial");
        // Stop Run 1's background reader cleanly before Run 2 reopens the same state directory.
        service.clear_committer();
        drop(service);
        drop(
            Arc::try_unwrap(committer)
                .ok()
                .expect("Run 1 committer cleanly released")
                .into_node(),
        );
        (alice, sync_id, serial)
    };

    // --- Run 2: restart protocol Node + ExecutionService + restore_admin_in + set_committer ---
    let node2 = Node::connect_in(&url, "p-restart-vet", &sample_dar(), Some(&state_dir))
        .expect("reopen persistent participant");
    assert!(
        !node2.has_vetted(&sample_pkg),
        "boot package must stay unvetted on node restart"
    );
    assert!(
        !node2.has_vetted(&tree_pkg),
        "dynamic DAR package must stay unvetted on node restart"
    );
    let service2 = Arc::new(ExecutionService::new());
    service2.load_dar(&sample_dar()).expect("load boot DAR");
    let committer2 = Arc::new(NodeCommitter::new(
        node2,
        "sample-contract",
        Duration::from_secs(30),
    ));
    let (restored_dars, _) = committer2
        .restore_admin_in(&service2)
        .expect("restore_admin_in Run 2");
    assert_eq!(
        restored_dars, 1,
        "tree-view.dar from dars.journal must be restored into engine/package store"
    );
    committer2.keep_updates_in(&service2);
    service2.set_committer(Arc::clone(&committer2) as Arc<_>);

    // /v2/package-vetting/list reflects authoritative topology: neither sample_pkg nor tree_pkg is vetted,
    // and topologySerial has NOT advanced across restart.
    let (st_list, list_after) = post_json(&service2, "/v2/package-vetting/list", json!({}));
    assert_eq!(st_list, 200, "{list_after}");
    let ids_after = vetted_ids_for_sync(&list_after, &real_sync_id);
    assert!(
        !ids_after.contains(&sample_pkg),
        "U-61-R2-F3: boot package must NOT be vetted in /v2/package-vetting/list after restart: {list_after}"
    );
    assert!(
        !ids_after.contains(&tree_pkg),
        "U-61-R2-F3: dynamic DAR must NOT be re-vetted by restore_admin_in after restart: {list_after}"
    );
    assert_eq!(
        list_after["vettedPackages"][0]["topologySerial"].as_u64(),
        Some(serial_before_restart),
        "restart must preserve topologySerial without re-vetting: {list_after}"
    );

    // Protocol submission refuses both revoked packages after restart.
    let refused_boot = service2
        .json_create(
            std::slice::from_ref(&alice),
            CreateRequest {
                template_id: TemplateId::asset_holding(),
                payload: json!({
                    "bank": alice,
                    "owner": alice,
                    "auditor": alice,
                    "assetSymbol": "USD",
                    "amount": "1.0"
                }),
                meta: None,
            },
        )
        .expect_err("revoked boot DAR must remain refused after JSON API restart");
    assert!(
        refused_boot
            .to_string()
            .contains("PACKAGE_NOT_VETTED_BY_RECIPIENTS"),
        "{refused_boot}"
    );
    let refused_dyn = service2
        .json_create(
            std::slice::from_ref(&alice),
            CreateRequest {
                template_id: TemplateId::new(&tree_pkg, "Tree", "Held"),
                payload: json!({ "r": alice, "a": alice }),
                meta: None,
            },
        )
        .expect_err("revoked dynamic DAR must remain refused after JSON API restart");
    assert!(
        refused_dyn
            .to_string()
            .contains("PACKAGE_NOT_VETTED_BY_RECIPIENTS"),
        "{refused_dyn}"
    );

    // Uploading and updating another DAR after restart MUST NOT resurrect sample_pkg or tree_pkg.
    let up_ext = post(&service2, "/v2/packages", ext_bytes);
    assert_eq!(
        up_ext.status,
        200,
        "{}",
        String::from_utf8_lossy(&up_ext.body)
    );
    let (st_unvet_ext, unvet_ext) = post_json(
        &service2,
        "/v2/package-vetting/update",
        json!({
            "changes": [{
                "operation": {
                    "Unvet": {
                        "value": { "packages": [{ "packageId": ext_pkg }] }
                    }
                }
            }]
        }),
    );
    assert_eq!(st_unvet_ext, 200, "{unvet_ext}");
    let (st_list2, list_final) = post_json(&service2, "/v2/package-vetting/list", json!({}));
    assert_eq!(st_list2, 200, "{list_final}");
    let ids_final = vetted_ids_for_sync(&list_final, &real_sync_id);
    assert!(
        !ids_final.contains(&sample_pkg)
            && !ids_final.contains(&tree_pkg)
            && !ids_final.contains(&ext_pkg),
        "updating another package after restart must NOT resurrect revoked boot/dynamic packages: {list_final}"
    );
    service2.clear_committer();
    drop(service2);
    drop(
        Arc::try_unwrap(committer2)
            .ok()
            .expect("Run 2 committer cleanly released")
            .into_node(),
    );
    let _ = std::fs::remove_dir_all(&state_dir);
}

/// Multi-synchronizer Admin `UploadDar` & `VetDar` and HTTP `POST /v2/packages` single-synchronizer
/// autodetect (`GrpcPackageService.scala:170-225`, `CantonSyncService.scala:825-882`):
/// - Omitting `synchronizer_id` on 2 connected syncs rejects with `PACKAGE_SERVICE_CANNOT_AUTODETECT_SYNCHRONIZER`.
/// - Unknown `synchronizer_id` rejects with `PACKAGE_SERVICE_NOT_CONNECTED_TO_SYNCHRONIZER`.
/// - Explicit `Some(syncA)` vets ONLY on `syncA` (leaving `syncB` unvetted), and `Some(syncB)`
///   vets ONLY on `syncB` (leaving `syncA` unvetted).
#[test]
fn multi_sync_admin_upload_and_vet_dar_target_single_synchronizer() {
    let url_a = synchronizer_named("admSyncA");
    let url_b = synchronizer_named("admSyncB");
    let multi = MultiNode::connect_in(&[&url_a, &url_b], "p-multi-adm-vet", &sample_dar(), None)
        .expect("join both synchronizers");
    let mut nodes = multi.nodes.into_iter();
    let (a, b) = (nodes.next().unwrap(), nodes.next().unwrap());
    let sync_a = canton_participant::multi_node::logical(a.physical_synchronizer_id());
    let sync_b = canton_participant::multi_node::logical(b.physical_synchronizer_id());

    let svc = Arc::new(ExecutionService::new());
    svc.load_dar(&sample_dar()).expect("load boot DAR");
    let committer = Arc::new(NodeCommitter::new_multi(
        vec![("admSyncA".into(), a), ("admSyncB".into(), b)],
        "sample-contract",
        Duration::from_secs(30),
    ));
    committer
        .show_remote_transactions_in(Arc::clone(&svc))
        .expect("show remote transactions");
    svc.set_committer(committer);

    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;
    let ext_bytes = std::fs::read(ext_fetch_dar()).unwrap();
    let ext_pkg = lf_archive::parse_dar_file(ext_fetch_dar())
        .unwrap()
        .main_package_id;

    // 1. admin_upload_dars(..., vet_all=true, None, ...) on 2 syncs MUST fail closed.
    let err_ambig = admin_upload_dars(
        &svc,
        &[UploadDarItem {
            bytes: &tree_bytes,
            description: Some("tree-ambig"),
            expected_main_package_id: Some(&tree_pkg),
        }],
        true,
        None,
        false,
    )
    .expect_err("admin_upload_dars(vet_all=true, None) on 2 syncs must fail");
    assert_eq!(err_ambig.0, 9);
    assert!(
        err_ambig
            .1
            .contains("PACKAGE_SERVICE_CANNOT_AUTODETECT_SYNCHRONIZER"),
        "{err_ambig:?}"
    );

    // 2. Unknown synchronizer on admin_upload_dars and POST /v2/packages MUST fail closed.
    let unknown_sync =
        "unknown::1220bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let err_unknown_admin = admin_upload_dars(
        &svc,
        &[UploadDarItem {
            bytes: &tree_bytes,
            description: Some("tree-unknown"),
            expected_main_package_id: Some(&tree_pkg),
        }],
        true,
        Some(unknown_sync),
        false,
    )
    .expect_err("unknown synchronizer must fail");
    assert_eq!(err_unknown_admin.0, 9);
    assert!(
        err_unknown_admin
            .1
            .contains("PACKAGE_SERVICE_NOT_CONNECTED_TO_SYNCHRONIZER"),
        "{err_unknown_admin:?}"
    );
    let http_unknown = post_with_query(
        &svc,
        "/v2/packages",
        HashMap::from([("synchronizerId".to_string(), unknown_sync.to_string())]),
        tree_bytes.clone(),
    );
    assert_eq!(http_unknown.status, 400);
    let http_unknown_json: serde_json::Value = serde_json::from_slice(&http_unknown.body).unwrap();
    assert_eq!(
        http_unknown_json["code"],
        json!("PACKAGE_SERVICE_NOT_CONNECTED_TO_SYNCHRONIZER"),
        "{http_unknown_json}"
    );

    // 3. admin_upload_dars(..., vet_all=true, Some(syncA), ...) vets ONLY on syncA (NOT syncB).
    admin_upload_dars(
        &svc,
        &[UploadDarItem {
            bytes: &tree_bytes,
            description: Some("tree-sync-a"),
            expected_main_package_id: Some(&tree_pkg),
        }],
        true,
        Some(&sync_a),
        false,
    )
    .expect("admin_upload_dars targeting syncA must succeed");
    let (st1, list1) = post_json(&svc, "/v2/package-vetting/list", json!({}));
    assert_eq!(st1, 200, "{list1}");
    assert!(
        vetted_ids_for_sync(&list1, &sync_a).contains(&tree_pkg),
        "tree_pkg must be vetted on syncA: {list1}"
    );
    assert!(
        !vetted_ids_for_sync(&list1, &sync_b).contains(&tree_pkg),
        "tree_pkg must NOT be vetted on syncB: {list1}"
    );

    // 4. Upload ext-fetch.dar via HTTP `?vetAllPackages=false` on 2 syncs without synchronizerId
    //    succeeds without vetting on either synchronizer.
    let unvet_http = post_with_query(
        &svc,
        "/v2/packages",
        HashMap::from([("vetAllPackages".to_string(), "false".to_string())]),
        ext_bytes,
    );
    assert_eq!(
        unvet_http.status,
        200,
        "POST /v2/packages?vetAllPackages=false must succeed on 2 syncs: {}",
        String::from_utf8_lossy(&unvet_http.body)
    );
    let (st2, list2) = post_json(&svc, "/v2/package-vetting/list", json!({}));
    assert_eq!(st2, 200, "{list2}");
    assert!(!vetted_ids_for_sync(&list2, &sync_a).contains(&ext_pkg));
    assert!(!vetted_ids_for_sync(&list2, &sync_b).contains(&ext_pkg));

    // 5. admin_vet_dar(..., None) on 2 syncs MUST fail closed; Some(syncB) vets ONLY on syncB!
    let err_vet_none =
        admin_vet_dar(&svc, &ext_pkg, None).expect_err("admin_vet_dar(None) on 2 syncs must fail");
    assert_eq!(err_vet_none.0, 9);
    assert!(
        err_vet_none
            .1
            .contains("PACKAGE_SERVICE_CANNOT_AUTODETECT_SYNCHRONIZER"),
        "{err_vet_none:?}"
    );
    admin_vet_dar(&svc, &ext_pkg, Some(&sync_b)).expect("admin_vet_dar(Some(syncB)) must succeed");
    let (st3, list3) = post_json(&svc, "/v2/package-vetting/list", json!({}));
    assert_eq!(st3, 200, "{list3}");
    assert!(
        !vetted_ids_for_sync(&list3, &sync_a).contains(&ext_pkg),
        "ext_pkg must NOT be vetted on syncA when admin_vet_dar targets syncB: {list3}"
    );
    assert!(
        vetted_ids_for_sync(&list3, &sync_b).contains(&ext_pkg),
        "ext_pkg must be vetted on syncB: {list3}"
    );

    // 6. U-61-R4-F5: admin_remove_package(..., force=false) MUST reject a package that is vetted
    //    ONLY on secondary syncB even when no DAR references it and primary mirror has vetted=false.
    admin_remove_dar(&svc, &ext_pkg).expect("remove ext DAR reference");
    let mut sync_b_entries: Vec<ProtocolVettedPackage> = svc
        .protocol_vetted_state(Some(&sync_b))
        .expect("protocol mode")
        .expect("syncB vetted state")
        .packages;
    sync_b_entries.push(ProtocolVettedPackage {
        package_id: ext_pkg.clone(),
        valid_from_micros: None,
        valid_until_micros: None,
    });
    svc.sync_vetted_entries(Some(&sync_b), &sync_b_entries)
        .expect("vet ext_pkg on syncB topology only");
    let err_rm_pkg = admin_remove_package(&svc, &ext_pkg, false)
        .expect_err("package vetted only on syncB must not be removed without force");
    assert_eq!(err_rm_pkg.0, 9, "{err_rm_pkg:?}");
    assert!(
        err_rm_pkg.1.contains("PACKAGE_OR_DAR_REMOVAL_ERROR")
            && err_rm_pkg.1.contains("currently vetted"),
        "U-61-R4-F5: expected currently-vetted removal rejection, got {err_rm_pkg:?}"
    );
}

/// U-61-R4-F2: uploading a DAR with `?vetAllPackages=false` (HTTP) or `vet_all_packages=false`
/// (Admin) MUST load the DAR into all backing protocol nodes' engines so a subsequent
/// `POST /v2/package-vetting/update (Vet)` immediately allows protocol `Create` execution without
/// restarting the participant.
#[test]
fn upload_unvetted_dar_then_vet_via_update_enables_protocol_create_without_restart() {
    let url = synchronizer_named("unvetflow");
    let alpha = participant(&url, "alpha-unvet-flow");
    let alice = alpha.protocol_party("alice").unwrap().unwrap();

    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;

    // 1. Upload tree-view.dar via HTTP with `?vetAllPackages=false`.
    let up = post_with_query(
        &alpha,
        "/v2/packages",
        HashMap::from([("vetAllPackages".to_string(), "false".to_string())]),
        tree_bytes,
    );
    assert_eq!(
        up.status,
        200,
        "POST /v2/packages?vetAllPackages=false failed: {}",
        String::from_utf8_lossy(&up.body)
    );

    // Negative control: creating Tree:Held before vetting MUST be rejected by topology.
    let before_vet = post_json(
        &alpha,
        "/v2/commands/submit-and-wait",
        json!({
            "commands": [{
                "CreateCommand": {
                    "templateId": format!("{tree_pkg}:Tree:Held"),
                    "createArguments": { "r": alice, "a": alice }
                }
            }],
            "commandId": "create-before-vet",
            "actAs": [alice]
        }),
    );
    assert_ne!(
        before_vet.0, 200,
        "unvetted package create must be rejected before vetting: {before_vet:?}"
    );
    assert!(
        before_vet
            .1
            .to_string()
            .contains("PACKAGE_NOT_VETTED_BY_RECIPIENTS"),
        "expected PACKAGE_NOT_VETTED_BY_RECIPIENTS, got: {before_vet:?}"
    );

    // 2. Vet tree_pkg via POST /v2/package-vetting/update (Vet).
    let (st_vet, vet_body) = post_json(
        &alpha,
        "/v2/package-vetting/update",
        json!({
            "changes": [{
                "operation": {
                    "Vet": {
                        "value": { "packages": [{ "packageId": tree_pkg }] }
                    }
                }
            }]
        }),
    );
    assert_eq!(st_vet, 200, "vetting_update Vet failed: {vet_body}");

    // 3. Positive control: Create Tree:Held via POST /v2/commands/submit-and-wait succeeds (HTTP 200)
    //    immediately WITHOUT restarting the participant!
    let (st_create, create_body) = post_json(
        &alpha,
        "/v2/commands/submit-and-wait",
        json!({
            "commands": [{
                "CreateCommand": {
                    "templateId": format!("{tree_pkg}:Tree:Held"),
                    "createArguments": { "r": alice, "a": alice }
                }
            }],
            "commandId": "create-after-vet-no-restart",
            "actAs": [alice]
        }),
    );
    assert_eq!(
        st_create, 200,
        "U-61-R4-F2: Create after ?vetAllPackages=false + vetting_update(Vet) must return HTTP 200 without restart: {create_body}"
    );

    // 4. Same check for Admin `admin_upload_dars(..., vet_all_packages=false, ...)`.
    let ext_bytes = std::fs::read(ext_fetch_dar()).unwrap();
    let ext_pkg = lf_archive::parse_dar_file(ext_fetch_dar())
        .unwrap()
        .main_package_id;
    admin_upload_dars(
        &alpha,
        &[UploadDarItem {
            bytes: &ext_bytes,
            description: Some("admin-unvetted-ext"),
            expected_main_package_id: Some(&ext_pkg),
        }],
        false,
        None,
        false,
    )
    .expect("admin_upload_dars(vet_all=false) must succeed");
    let (st_vet_ext, vet_ext_body) = post_json(
        &alpha,
        "/v2/package-vetting/update",
        json!({
            "changes": [{
                "operation": {
                    "Vet": {
                        "value": { "packages": [{ "packageId": ext_pkg }] }
                    }
                }
            }]
        }),
    );
    assert_eq!(
        st_vet_ext, 200,
        "vetting_update Vet ext_pkg failed: {vet_ext_body}"
    );
    let (st_ext_create, ext_create_body) = post_json(
        &alpha,
        "/v2/commands/submit-and-wait",
        json!({
            "commands": [{
                "CreateCommand": {
                    "templateId": format!("{ext_pkg}:ExtFetch:Book"),
                    "createArguments": { "owner": alice, "watcher": alice, "title": "ok" }
                }
            }],
            "commandId": "create-ext-after-admin-unvet-upload",
            "actAs": [alice]
        }),
    );
    assert_eq!(
        st_ext_create, 200,
        "U-61-R4-F2: Create after admin_upload_dars(vet_all=false) + vetting_update(Vet) must return HTTP 200 without restart: {ext_create_body}"
    );
}

/// U-64: `admin_remove_dar` atomically persists deletion to `dars.journal`, re-uploading the same
/// DAR never appends duplicate lines, and restarting via `restore_admin_in` does NOT resurrect the
/// removed DAR or its exclusive packages while keeping unrelated uploaded DARs intact.
#[test]
fn u64_admin_remove_dar_persists_deletion_across_restart_and_deduplicates_journal() {
    let state_dir = std::env::temp_dir().join(format!(
        "u64-remove-dar-restart-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&state_dir);
    let url = synchronizer_named("u64rmsync");

    let sample_archive = lf_archive::parse_dar_file(sample_dar()).unwrap();
    let sample_pkg = sample_archive.main_package_id;
    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_archive = lf_archive::parse_dar_file(tree_dar()).unwrap();
    let tree_pkg = tree_archive.main_package_id;
    let ext_bytes = std::fs::read(ext_fetch_dar()).unwrap();
    let ext_archive = lf_archive::parse_dar_file(ext_fetch_dar()).unwrap();
    let ext_pkg = ext_archive.main_package_id;

    let sample_ids: std::collections::BTreeSet<String> = sample_archive
        .dalfs
        .iter()
        .map(|d| d.package_id.clone())
        .collect();
    let ext_ids: std::collections::BTreeSet<String> = ext_archive
        .dalfs
        .iter()
        .map(|d| d.package_id.clone())
        .collect();
    let tree_exclusive: Vec<String> = tree_archive
        .dalfs
        .iter()
        .map(|d| d.package_id.clone())
        .filter(|id| !sample_ids.contains(id) && !ext_ids.contains(id))
        .collect();
    assert!(
        tree_exclusive.contains(&tree_pkg),
        "tree main package must be exclusive to tree-view.dar"
    );

    let journal_path = state_dir.join("dars.journal");
    let journal_line_count = || {
        std::fs::read_to_string(&journal_path)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count()
    };

    // --- Run 1: upload tree-view.dar (HTTP) & ext-fetch.dar (Admin), re-upload both, remove tree ---
    let real_sync_id = {
        let node = Node::connect_in(&url, "p-u64-rm", &sample_dar(), Some(&state_dir))
            .expect("join synchronizer with persistent state_dir");
        let sync_id = canton_participant::multi_node::logical(node.physical_synchronizer_id());
        let service = Arc::new(ExecutionService::new());
        service.load_dar(&sample_dar()).expect("load boot DAR");
        let committer = Arc::new(NodeCommitter::new(
            node,
            "sample-contract",
            Duration::from_secs(30),
        ));
        committer.keep_updates_in(&service);
        service.set_committer(Arc::clone(&committer) as Arc<_>);

        let up_tree = post(&service, "/v2/packages", tree_bytes.clone());
        assert_eq!(
            up_tree.status,
            200,
            "{}",
            String::from_utf8_lossy(&up_tree.body)
        );
        admin_upload_dars(
            &service,
            &[UploadDarItem {
                bytes: &ext_bytes,
                description: Some("ext-u64"),
                expected_main_package_id: Some(&ext_pkg),
            }],
            true,
            None,
            true,
        )
        .expect("admin upload ext-fetch.dar");
        assert_eq!(
            journal_line_count(),
            2,
            "dars.journal must have 2 lines after uploading tree + ext"
        );

        // Re-uploading the same DARs via HTTP and Admin must NOT append duplicate lines.
        let re_http = post(&service, "/v2/packages", tree_bytes);
        assert_eq!(
            re_http.status,
            200,
            "{}",
            String::from_utf8_lossy(&re_http.body)
        );
        admin_upload_dars(
            &service,
            &[UploadDarItem {
                bytes: &ext_bytes,
                description: Some("ext-u64-again"),
                expected_main_package_id: Some(&ext_pkg),
            }],
            true,
            None,
            true,
        )
        .expect("re-upload ext-fetch.dar");
        assert_eq!(
            journal_line_count(),
            2,
            "U-64: re-uploading existing DARs must not duplicate lines in dars.journal"
        );
        // Medium #2: re-uploading ext-fetch.dar with a new description keeps the FIRST description.
        assert_eq!(
            admin_get_dar(&service, &ext_pkg).unwrap().3,
            "ext-u64",
            "Medium #2: first-wins description must survive re-upload"
        );

        // Remove tree-view.dar: dars.journal must immediately rewrite to omit tree_pkg.
        admin_remove_dar(&service, &tree_pkg).expect("admin_remove_dar(tree_pkg)");
        assert_eq!(
            journal_line_count(),
            1,
            "U-64: admin_remove_dar must atomically rewrite dars.journal omitting removed DAR"
        );
        assert_eq!(
            admin_get_dar(&service, &tree_pkg).expect_err("tree gone").0,
            5
        );

        service.clear_committer();
        drop(service);
        let run1_node = Arc::try_unwrap(committer)
            .ok()
            .expect("Run 1 committer released")
            .into_node();
        // Small #2: admin_remove_dar immediately unloads exclusive packages from protocol Node
        // engines before restart!
        assert!(
            !run1_node.runtime.engine.world.has_package(&tree_pkg),
            "Small #2: admin_remove_dar must unload tree_pkg from protocol Node engine without restart"
        );
        assert!(run1_node.runtime.engine.world.has_package(&ext_pkg));
        drop(run1_node);
        sync_id
    };

    // --- Run 2: restart and verify tree_pkg + exclusives did NOT resurrect, while ext_pkg + description survived ---
    {
        let node2 = Node::connect_in(&url, "p-u64-rm", &sample_dar(), Some(&state_dir))
            .expect("reopen participant after RemoveDar");
        let service2 = Arc::new(ExecutionService::new());
        service2.load_dar(&sample_dar()).expect("load boot DAR");
        let committer2 = Arc::new(NodeCommitter::new(
            node2,
            "sample-contract",
            Duration::from_secs(30),
        ));
        let (restored_dars, _) = committer2
            .restore_admin_in(&service2)
            .expect("restore_admin_in Run 2");
        assert_eq!(
            restored_dars, 1,
            "U-64: restart must restore ONLY remaining ext-fetch.dar, not removed tree-view.dar"
        );
        // Medium #2: persisted DAR description survives restart in GetDar AND ListDars!
        assert_eq!(
            admin_get_dar(&service2, &ext_pkg).unwrap().3,
            "ext-u64",
            "Medium #2: DAR description must survive restart via dars.journal"
        );
        let restored_ext_desc = service2
            .loaded_dar_descriptions()
            .into_iter()
            .find(|(m, _, _, _)| m == &ext_pkg)
            .expect("ext listed")
            .3;
        assert_eq!(
            restored_ext_desc, "ext-u64",
            "Medium #2: ListDars description must survive restart"
        );
        committer2.keep_updates_in(&service2);
        service2.set_committer(Arc::clone(&committer2) as Arc<_>);

        let pkgs_resp = get(&service2, "/v2/packages");
        assert_eq!(pkgs_resp.status, 200);
        let pkgs_json: serde_json::Value = serde_json::from_slice(&pkgs_resp.body).unwrap();
        let pkg_ids: Vec<&str> = pkgs_json["packageIds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        for gone in &tree_exclusive {
            assert!(
                !pkg_ids.contains(&gone.as_str()),
                "U-64: removed exclusive package {gone} resurrected in GET /v2/packages: {pkg_ids:?}"
            );
            assert_eq!(
                get(&service2, &format!("/v2/packages/{gone}")).status,
                404,
                "U-64: removed exclusive package {gone} payload resurrected"
            );
            let status_json: serde_json::Value = serde_json::from_slice(
                &get(&service2, &format!("/v2/packages/{gone}/status")).body,
            )
            .unwrap();
            assert_eq!(
                status_json["packageStatus"],
                json!("PACKAGE_STATUS_UNSPECIFIED")
            );
        }
        assert!(pkg_ids.contains(&sample_pkg.as_str()));
        assert!(pkg_ids.contains(&ext_pkg.as_str()));

        assert_eq!(
            admin_get_dar(&service2, &tree_pkg)
                .expect_err("removed DAR must stay absent from GetDar after restart")
                .0,
            5
        );
        assert!(admin_get_dar(&service2, &ext_pkg).is_ok());

        let dar_mains: Vec<String> = service2
            .loaded_dar_descriptions()
            .into_iter()
            .map(|(m, _, _, _)| m)
            .collect();
        assert!(!dar_mains.contains(&tree_pkg), "ListDars: {dar_mains:?}");
        assert!(dar_mains.contains(&ext_pkg), "ListDars: {dar_mains:?}");
        assert!(
            service2.with_world(&tree_pkg, |_| ()).is_none(),
            "U-64: removed DAR must NOT be loaded in evaluation engine after restart"
        );
        assert!(service2.with_world(&ext_pkg, |_| ()).is_some());

        let (st_list, list_json) = post_json(&service2, "/v2/package-vetting/list", json!({}));
        assert_eq!(st_list, 200, "{list_json}");
        let vetted = vetted_ids_for_sync(&list_json, &real_sync_id);
        assert!(!vetted.contains(&tree_pkg));
        assert!(vetted.contains(&ext_pkg));

        // Remove the last external DAR (ext_pkg): dars.journal becomes empty.
        admin_remove_dar(&service2, &ext_pkg).expect("admin_remove_dar(ext_pkg)");
        assert_eq!(
            journal_line_count(),
            0,
            "U-64: removing final uploaded DAR must leave dars.journal empty"
        );

        service2.clear_committer();
        drop(service2);
        drop(
            Arc::try_unwrap(committer2)
                .ok()
                .expect("Run 2 committer released")
                .into_node(),
        );
    }

    // --- Run 3: restart with empty dars.journal -> 0 external DARs restored ---
    {
        let node3 = Node::connect_in(&url, "p-u64-rm", &sample_dar(), Some(&state_dir))
            .expect("reopen participant after removing all dynamic DARs");
        let service3 = Arc::new(ExecutionService::new());
        service3.load_dar(&sample_dar()).expect("load boot DAR");
        let committer3 = Arc::new(NodeCommitter::new(
            node3,
            "sample-contract",
            Duration::from_secs(30),
        ));
        let (restored_dars, _) = committer3
            .restore_admin_in(&service3)
            .expect("restore_admin_in Run 3");
        assert_eq!(restored_dars, 0);
        assert_eq!(
            admin_get_dar(&service3, &tree_pkg)
                .expect_err("tree gone")
                .0,
            5
        );
        assert_eq!(
            admin_get_dar(&service3, &ext_pkg).expect_err("ext gone").0,
            5
        );
        assert!(service3.with_world(&tree_pkg, |_| ()).is_none());
        assert!(service3.with_world(&ext_pkg, |_| ()).is_none());

        service3.clear_committer();
        drop(service3);
        drop(
            Arc::try_unwrap(committer3)
                .ok()
                .expect("Run 3 committer released")
                .into_node(),
        );
    }

    let _ = std::fs::remove_dir_all(&state_dir);
}

/// U-64: Multi-DAR `admin_upload_dars` persists all external DARs to `dars.journal` and vets all
/// packages across the batch in ONE single topology transaction (single `topologySerial` bump).
#[test]
fn u64_multi_dar_admin_upload_vets_all_packages_in_single_serial_bump() {
    let state_dir = std::env::temp_dir().join(format!(
        "u64-multi-dar-batch-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&state_dir);
    let url = synchronizer_named("u64batchsync");

    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;
    let ext_bytes = std::fs::read(ext_fetch_dar()).unwrap();
    let ext_pkg = lf_archive::parse_dar_file(ext_fetch_dar())
        .unwrap()
        .main_package_id;

    let node = Node::connect_in(&url, "p-u64-batch", &sample_dar(), Some(&state_dir))
        .expect("join synchronizer");
    let sync_id = canton_participant::multi_node::logical(node.physical_synchronizer_id());
    let service = Arc::new(ExecutionService::new());
    service.load_dar(&sample_dar()).expect("load boot DAR");
    let committer = Arc::new(NodeCommitter::new(
        node,
        "sample-contract",
        Duration::from_secs(30),
    ));
    committer.keep_updates_in(&service);
    service.set_committer(Arc::clone(&committer) as Arc<_>);
    let alice = service.protocol_party("alice").unwrap().unwrap();

    let (st_before, list_before) = post_json(&service, "/v2/package-vetting/list", json!({}));
    assert_eq!(st_before, 200, "{list_before}");
    let serial_before = list_before["vettedPackages"][0]["topologySerial"]
        .as_u64()
        .expect("serial before");

    let dar_ids = admin_upload_dars(
        &service,
        &[
            UploadDarItem {
                bytes: &tree_bytes,
                description: Some("batch-tree"),
                expected_main_package_id: Some(&tree_pkg),
            },
            UploadDarItem {
                bytes: &ext_bytes,
                description: Some("batch-ext"),
                expected_main_package_id: Some(&ext_pkg),
            },
        ],
        true,
        None,
        true,
    )
    .expect("multi-DAR admin_upload_dars must succeed");
    assert_eq!(dar_ids, vec![tree_pkg.clone(), ext_pkg.clone()]);

    let (st_after, list_after) = post_json(&service, "/v2/package-vetting/list", json!({}));
    assert_eq!(st_after, 200, "{list_after}");
    let serial_after = list_after["vettedPackages"][0]["topologySerial"]
        .as_u64()
        .expect("serial after");
    assert_eq!(
        serial_after,
        serial_before + 1,
        "U-64: multi-DAR batch upload must vet all packages in ONE topology transaction (single serial bump): {list_after}"
    );
    let vetted = vetted_ids_for_sync(&list_after, &sync_id);
    assert!(vetted.contains(&tree_pkg));
    assert!(vetted.contains(&ext_pkg));

    let journal_lines = std::fs::read_to_string(state_dir.join("dars.journal"))
        .expect("dars.journal written")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    assert_eq!(
        journal_lines, 2,
        "dars.journal must contain both batch DARs"
    );

    // Both uploaded DAR templates execute immediately on the protocol node.
    service
        .json_create(
            std::slice::from_ref(&alice),
            CreateRequest {
                template_id: TemplateId::new(&tree_pkg, "Tree", "Held"),
                payload: json!({ "r": alice, "a": alice }),
                meta: None,
            },
        )
        .expect("Tree:Held create must succeed after batch upload");
    service
        .json_create(
            std::slice::from_ref(&alice),
            CreateRequest {
                template_id: TemplateId::new(&ext_pkg, "ExtFetch", "Book"),
                payload: json!({ "owner": alice, "watcher": alice, "title": "batch-ok" }),
                meta: None,
            },
        )
        .expect("ExtFetch:Book create must succeed after batch upload");

    service.clear_committer();
    drop(service);
    drop(
        Arc::try_unwrap(committer)
            .ok()
            .expect("committer released")
            .into_node(),
    );
    let _ = std::fs::remove_dir_all(&state_dir);
}

fn stoppable_synchronizer_named(
    name: &str,
) -> (
    String,
    Arc<tokio::sync::Notify>,
    std::thread::JoinHandle<()>,
) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let config = canton_sequencer_server::new_synchronizer_with_groups(name, "vs1", 1);
    let shutdown = Arc::new(tokio::sync::Notify::new());
    let shutdown_task = Arc::clone(&shutdown);
    let handle = std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(canton_sequencer_server::serve_with(
                address,
                config,
                canton_sequencer_server::ServeOptions {
                    shutdown: Some(shutdown_task),
                    ..Default::default()
                },
            ))
            .unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::net::TcpStream::connect(address).is_err() {
        assert!(
            Instant::now() < deadline,
            "stoppable synchronizer did not bind"
        );
        std::thread::yield_now();
    }
    (format!("http://{address}"), shutdown, handle)
}

/// U-64-R1-F2: End-to-end negative control on real `Node` + `FileStore` + `NodeJournalStore`:
/// when `dars.journal` cannot be read (invalid UTF-8 on disk), BOTH upload paths and
/// `admin_remove_dar` MUST fail closed (HTTP 500 / gRPC 13) without silently treating the read
/// error as empty or overwriting/wiping the existing `dars.journal` file.
#[test]
fn u64_r1_f2_node_journal_store_read_error_fails_closed_without_wiping_journal() {
    let state_dir = std::env::temp_dir().join(format!(
        "u64-f2-journal-read-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&state_dir);
    let (url, shutdown, server_handle) = stoppable_synchronizer_named("u64f2sync");

    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;
    let ext_bytes = std::fs::read(ext_fetch_dar()).unwrap();
    let ext_pkg = lf_archive::parse_dar_file(ext_fetch_dar())
        .unwrap()
        .main_package_id;

    let node = Node::connect_in(&url, "p-u64-f2", &sample_dar(), Some(&state_dir))
        .expect("join synchronizer with FileStore");
    let service = Arc::new(ExecutionService::new());
    service.load_dar(&sample_dar()).expect("load boot DAR");
    let committer = Arc::new(NodeCommitter::new(
        node,
        "sample-contract",
        Duration::from_secs(30),
    ));
    committer.keep_updates_in(&service);
    service.set_committer(Arc::clone(&committer) as Arc<_>);

    // Upload baseline tree-view.dar so dars.journal exists on disk.
    assert_eq!(post(&service, "/v2/packages", tree_bytes).status, 200);
    let journal_path = state_dir.join("dars.journal");
    assert!(journal_path.exists());

    // Corrupt dars.journal on disk with invalid UTF-8 bytes so FileStore::read returns Err.
    let sentinel_bytes = b"\xff\xfe\xfd\x80invalid-utf8-journal";
    std::fs::write(&journal_path, sentinel_bytes).expect("write invalid UTF-8 sentinel");

    // 1. HTTP POST /v2/packages must fail closed with HTTP 500 without touching dars.journal.
    let http_err = post(&service, "/v2/packages", ext_bytes.clone());
    assert_eq!(
        http_err.status,
        500,
        "U-64-R1-F2: unreadable dars.journal must fail HTTP upload with 500: {}",
        String::from_utf8_lossy(&http_err.body)
    );
    assert_eq!(
        admin_get_dar(&service, &ext_pkg).expect_err("ext absent").0,
        5
    );
    assert_eq!(
        std::fs::read(&journal_path).unwrap(),
        sentinel_bytes,
        "U-64-R1-F2: failed HTTP upload must NEVER overwrite unreadable dars.journal"
    );

    // 2. Admin admin_upload_dars must fail closed with gRPC 13 without touching dars.journal.
    let admin_up_err = admin_upload_dars(
        &service,
        &[UploadDarItem {
            bytes: &ext_bytes,
            description: Some("f2-ext"),
            expected_main_package_id: Some(&ext_pkg),
        }],
        true,
        None,
        true,
    )
    .expect_err("unreadable dars.journal must fail admin upload");
    assert_eq!(admin_up_err.0, 13, "unexpected err: {admin_up_err:?}");
    assert_eq!(
        admin_get_dar(&service, &ext_pkg).expect_err("ext absent").0,
        5
    );
    assert_eq!(
        std::fs::read(&journal_path).unwrap(),
        sentinel_bytes,
        "U-64-R1-F2: failed admin upload must NEVER overwrite unreadable dars.journal"
    );

    // 3. Admin admin_remove_dar must fail closed with gRPC 13 and keep tree_pkg in loaded_dars.
    let rm_err = admin_remove_dar(&service, &tree_pkg)
        .expect_err("unreadable dars.journal must fail admin_remove_dar");
    assert_eq!(rm_err.0, 13, "unexpected err: {rm_err:?}");
    assert!(
        admin_get_dar(&service, &tree_pkg).is_ok(),
        "U-64-R1-F2: failed admin_remove_dar must preserve tree_pkg in loaded_dars"
    );
    assert_eq!(
        std::fs::read(&journal_path).unwrap(),
        sentinel_bytes,
        "U-64-R1-F2: failed admin_remove_dar must NEVER overwrite unreadable dars.journal"
    );

    service.clear_committer();
    drop(service);
    drop(
        Arc::try_unwrap(committer)
            .ok()
            .expect("committer released")
            .into_node(),
    );
    shutdown.notify_waiters();
    server_handle.join().expect("shutdown synchronizer");
    let _ = std::fs::remove_dir_all(&state_dir);
}

/// U-66 (Canton 3.7.2 `PackageService.scala:561-588`): When topology vetting broadcast fails on a
/// real protocol `Node` (synchronizer unavailable), BOTH `POST /v2/packages` and multi-DAR
/// `admin_upload_dars` return the vetting error while KEEPING the stored DARs in `dars.journal`,
/// `loaded_dars`, `GET /v2/packages` (`vetted = false`), and `node.runtime.engine.world`.
/// After restart (`restore_admin_in`), the DARs survive with descriptions preserved and can be
/// vetted immediately via `POST /v2/package-vetting/update`.
#[test]
fn u66_vet_failure_keeps_stored_dars_across_engine_journal_restart_and_later_vetting() {
    let state_dir = std::env::temp_dir().join(format!(
        "u66-vet-fail-keep-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&state_dir);
    let (url, shutdown, server_handle) = stoppable_synchronizer_named("u66f4sync");

    let sample_pkg = lf_archive::parse_dar_file(sample_dar())
        .unwrap()
        .main_package_id;
    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;
    let ext_bytes = std::fs::read(ext_fetch_dar()).unwrap();
    let ext_pkg = lf_archive::parse_dar_file(ext_fetch_dar())
        .unwrap()
        .main_package_id;

    let node = Node::connect_in(&url, "p-u66-vet-fail", &sample_dar(), Some(&state_dir))
        .expect("join synchronizer");
    let service = Arc::new(ExecutionService::new());
    service.load_dar(&sample_dar()).expect("load boot DAR");
    let committer = Arc::new(NodeCommitter::new(
        node,
        "sample-contract",
        Duration::from_secs(3),
    ));
    committer.keep_updates_in(&service);
    service.set_committer(Arc::clone(&committer) as Arc<_>);

    // Stop the synchronizer cleanly so topology vetting broadcast fails deterministically.
    shutdown.notify_waiters();
    server_handle.join().expect("stop synchronizer cleanly");

    // 1. Single-DAR HTTP POST /v2/packages fails vetting BUT keeps tree_pkg stored (unvetted).
    let http_fail = post(&service, "/v2/packages", tree_bytes.clone());
    assert_ne!(
        http_fail.status,
        200,
        "HTTP upload against stopped synchronizer must fail vetting: {}",
        String::from_utf8_lossy(&http_fail.body)
    );
    assert!(
        admin_get_dar(&service, &tree_pkg).is_ok(),
        "U-66: tree_pkg must remain in loaded_dars after HTTP vet failure"
    );
    let pkgs_http: serde_json::Value =
        serde_json::from_slice(&get(&service, "/v2/packages").body).unwrap();
    assert!(
        pkgs_http["packageIds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == &json!(tree_pkg)),
        "U-66: stored unvetted tree_pkg must appear in GET /v2/packages: {pkgs_http}"
    );
    let journal_after_http =
        std::fs::read_to_string(state_dir.join("dars.journal")).unwrap_or_default();
    assert_eq!(
        journal_after_http
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count(),
        1,
        "U-66: dars.journal must keep tree_pkg after HTTP vet failure"
    );

    // 2. Multi-DAR admin_upload_dars([tree, ext]) fails vetting BUT keeps BOTH stored (unvetted).
    let batch_fail = admin_upload_dars(
        &service,
        &[
            UploadDarItem {
                bytes: &tree_bytes,
                description: Some("u66-tree-ignored-dup"),
                expected_main_package_id: Some(&tree_pkg),
            },
            UploadDarItem {
                bytes: &ext_bytes,
                description: Some("u66-ext-desc"),
                expected_main_package_id: Some(&ext_pkg),
            },
        ],
        true,
        None,
        true,
    );
    assert!(
        batch_fail.is_err(),
        "multi-DAR upload against stopped synchronizer must fail vetting"
    );
    assert!(admin_get_dar(&service, &tree_pkg).is_ok());
    assert_eq!(admin_get_dar(&service, &ext_pkg).unwrap().3, "u66-ext-desc");
    let journal_after_batch =
        std::fs::read_to_string(state_dir.join("dars.journal")).unwrap_or_default();
    assert_eq!(
        journal_after_batch
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count(),
        2,
        "U-66: dars.journal must retain both tree_pkg and ext_pkg after batch vet failure"
    );

    // Verify neither tree_pkg nor ext_pkg was vetted in topology while BOTH remain in Node engine!
    let (st_list, list_json) = post_json(&service, "/v2/package-vetting/list", json!({}));
    assert_eq!(st_list, 200);
    let sync_id = list_json["vettedPackages"][0]["synchronizerId"]
        .as_str()
        .unwrap()
        .to_string();
    let vetted = vetted_ids_for_sync(&list_json, &sync_id);
    assert!(!vetted.contains(&tree_pkg));
    assert!(!vetted.contains(&ext_pkg));

    service.clear_committer();
    drop(service);
    let node = Arc::try_unwrap(committer)
        .ok()
        .expect("committer released")
        .into_node();
    assert!(node.runtime.engine.world.has_package(&sample_pkg));
    assert!(
        node.runtime.engine.world.has_package(&tree_pkg),
        "U-66: tree_pkg must remain in Node engine World after vetting failure"
    );
    assert!(
        node.runtime.engine.world.has_package(&ext_pkg),
        "U-66: ext_pkg must remain in Node engine World after vetting failure"
    );
    drop(node);

    // 3. Restart on a persistent live synchronizer (`state_dir_live`) where Run 1 fails vetting,
    //    Run 2 restarts via `restore_admin_in` against the SAME synchronizer, verifies BOTH DARs
    //    (and persisted description) survive unvetted, then vets & executes them immediately!
    let _ = std::fs::remove_dir_all(&state_dir);
    let state_dir_live = std::env::temp_dir().join(format!(
        "u66-vet-fail-restart-live-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&state_dir_live);
    let live_url = synchronizer_named("u66recover");
    {
        use ledger_json_api::service::{
            ApiError, ProtocolCommitter, ProtocolVettedState, TransactionCommit,
        };

        struct RejectVettingCommitter(Arc<NodeCommitter>);

        impl ProtocolCommitter for RejectVettingCommitter {
            fn commit(&self, commit: &TransactionCommit) -> Result<(), ApiError> {
                self.0.commit(commit)
            }
            fn synchronizers(&self) -> Vec<(String, String)> {
                self.0.synchronizers()
            }
            fn participant_id(&self) -> Option<String> {
                self.0.participant_id()
            }
            fn load_loaded_dar(&self, loaded: &lf_archive::LoadedDar) -> Result<(), ApiError> {
                self.0.load_loaded_dar(loaded)
            }
            fn vet_loaded_dar_on(
                &self,
                _synchronizer_id: Option<&str>,
                _loaded: &lf_archive::LoadedDar,
            ) -> Result<(), ApiError> {
                Err(ApiError::SynchronizerRejected {
                    code: "TOPOLOGY_VETTING_REJECTED".into(),
                    cause: "simulated HTTP vetting rejection".into(),
                    grpc_code: 9,
                    http_status: 400,
                    category: 9,
                    details: None,
                })
            }
            fn sync_vetted_entries(
                &self,
                _synchronizer_id: Option<&str>,
                _entries: &[ProtocolVettedPackage],
            ) -> Result<Option<String>, ApiError> {
                Err(ApiError::SynchronizerRejected {
                    code: "TOPOLOGY_VETTING_REJECTED".into(),
                    cause: "simulated batch vetting rejection".into(),
                    grpc_code: 9,
                    http_status: 400,
                    category: 9,
                    details: None,
                })
            }
            fn vetted_state_for(
                &self,
                synchronizer_id: Option<&str>,
            ) -> Option<Result<ProtocolVettedState, ApiError>> {
                self.0.vetted_state_for(synchronizer_id)
            }
            fn all_vetted_states(&self) -> Vec<ProtocolVettedState> {
                self.0.all_vetted_states()
            }
        }

        let node_live = Node::connect_in(
            &live_url,
            "p-u66-live-restart",
            &sample_dar(),
            Some(&state_dir_live),
        )
        .expect("join live synchronizer");
        let svc_live = Arc::new(ExecutionService::new());
        svc_live.load_dar(&sample_dar()).expect("load boot DAR");
        let inner = Arc::new(NodeCommitter::new(
            node_live,
            "sample-contract",
            Duration::from_secs(30),
        ));
        inner.keep_updates_in(&svc_live);
        svc_live.set_committer(Arc::new(RejectVettingCommitter(Arc::clone(&inner))));

        assert_eq!(
            post(&svc_live, "/v2/packages", tree_bytes.clone()).status,
            400
        );
        assert!(admin_upload_dars(
            &svc_live,
            &[
                UploadDarItem {
                    bytes: &tree_bytes,
                    description: Some("u66-tree-dup-ignored"),
                    expected_main_package_id: Some(&tree_pkg),
                },
                UploadDarItem {
                    bytes: &ext_bytes,
                    description: Some("u66-ext-desc"),
                    expected_main_package_id: Some(&ext_pkg),
                },
            ],
            true,
            None,
            true,
        )
        .is_err());

        svc_live.clear_committer();
        drop(svc_live);
        drop(
            Arc::try_unwrap(inner)
                .ok()
                .expect("live Run 1 committer released")
                .into_node(),
        );
    }

    let node2 = Node::connect_in(
        &live_url,
        "p-u66-live-restart",
        &sample_dar(),
        Some(&state_dir_live),
    )
    .expect("reconnect to same live synchronizer with preserved dars.journal");
    let service2 = Arc::new(ExecutionService::new());
    service2.load_dar(&sample_dar()).expect("load boot DAR");
    let committer2 = Arc::new(NodeCommitter::new(
        node2,
        "sample-contract",
        Duration::from_secs(30),
    ));
    let (restored, _) = committer2
        .restore_admin_in(&service2)
        .expect("restore_admin_in must restore both DARs after prior vet failure");
    assert_eq!(restored, 2);
    assert_eq!(
        admin_get_dar(&service2, &ext_pkg).unwrap().3,
        "u66-ext-desc",
        "Medium #2 + U-66: persisted DAR description survives vet failure + restart"
    );
    committer2.keep_updates_in(&service2);
    service2.set_committer(Arc::clone(&committer2) as Arc<_>);
    let alice = service2.protocol_party("alice").unwrap().unwrap();

    // Negative control: before vetting, creating Tree:Held is rejected by topology.
    assert!(
        service2
            .json_create(
                std::slice::from_ref(&alice),
                CreateRequest {
                    template_id: TemplateId::new(&tree_pkg, "Tree", "Held"),
                    payload: json!({ "r": alice, "a": alice }),
                    meta: None,
                },
            )
            .is_err(),
        "U-66: stored DARs after vet failure + restart must remain unvetted until vetted"
    );

    let (st_vet, vet_resp) = post_json(
        &service2,
        "/v2/package-vetting/update",
        json!({
            "changes": [{
                "operation": {
                    "Vet": {
                        "value": {
                            "packages": [
                                { "packageId": tree_pkg },
                                { "packageId": ext_pkg }
                            ]
                        }
                    }
                }
            }]
        }),
    );
    assert_eq!(
        st_vet, 200,
        "subsequent Vet after restart must succeed: {vet_resp}"
    );
    service2
        .json_create(
            std::slice::from_ref(&alice),
            CreateRequest {
                template_id: TemplateId::new(&tree_pkg, "Tree", "Held"),
                payload: json!({ "r": alice, "a": alice }),
                meta: None,
            },
        )
        .expect("U-66: stored tree DAR must be immediately executable once vetted after restart");
    service2
        .json_create(
            std::slice::from_ref(&alice),
            CreateRequest {
                template_id: TemplateId::new(&ext_pkg, "ExtFetch", "Book"),
                payload: json!({ "owner": alice, "watcher": alice, "title": "u66-ok" }),
                meta: None,
            },
        )
        .expect("U-66: stored ext DAR must be immediately executable once vetted after restart");

    service2.clear_committer();
    drop(service2);
    drop(
        Arc::try_unwrap(committer2)
            .ok()
            .expect("committer2 released")
            .into_node(),
    );
    let _ = std::fs::remove_dir_all(&state_dir_live);
}

/// U-66 (timeout-then-sequenced-commit simulation): vetting broadcast returns `Err` (timeout)
/// AFTER the synchronizer actually sequenced and applied the `VettedPackages` topology transaction.
/// Because storage was committed BEFORE vetting and NOT rolled back on vetting error, the node can
/// STILL interpret and execute contracts of the package BOTH immediately AND after restart!
#[test]
fn u66_timeout_after_sequenced_vetting_keeps_dar_interpretable_immediately_and_after_restart() {
    use ledger_json_api::service::{
        ApiError, ProtocolCommitter, ProtocolVettedState, TransactionCommit,
    };

    struct TimeoutAfterSequencedCommitter(Arc<NodeCommitter>);

    impl ProtocolCommitter for TimeoutAfterSequencedCommitter {
        fn commit(&self, commit: &TransactionCommit) -> Result<(), ApiError> {
            self.0.commit(commit)
        }
        fn allocate_contract_id(
            &self,
            new: &lf_eval::engine::NewContract<'_>,
            session: &mut Option<u64>,
        ) -> Option<String> {
            self.0.allocate_contract_id(new, session)
        }
        fn allocate_party(&self, hint: &str) -> Option<Result<String, ApiError>> {
            self.0.allocate_party(hint)
        }
        fn synchronizers(&self) -> Vec<(String, String)> {
            self.0.synchronizers()
        }
        fn participant_id(&self) -> Option<String> {
            self.0.participant_id()
        }
        fn load_loaded_dar(&self, loaded: &lf_archive::LoadedDar) -> Result<(), ApiError> {
            self.0.load_loaded_dar(loaded)
        }
        fn vet_loaded_dar_on(
            &self,
            synchronizer_id: Option<&str>,
            loaded: &lf_archive::LoadedDar,
        ) -> Result<(), ApiError> {
            // Topology ACTUALLY accepts and sequences the vetting transaction...
            self.0.vet_loaded_dar_on(synchronizer_id, loaded)?;
            // ...but client wait reports timeout Err!
            Err(ApiError::SynchronizerRejected {
                code: "REQUEST_TIME_OUT".into(),
                cause: "simulated client timeout after sequencer accepted vetting".into(),
                grpc_code: 4,
                http_status: 504,
                category: 3,
                details: None,
            })
        }
        fn vetted_state_for(
            &self,
            synchronizer_id: Option<&str>,
        ) -> Option<Result<ProtocolVettedState, ApiError>> {
            self.0.vetted_state_for(synchronizer_id)
        }
        fn all_vetted_states(&self) -> Vec<ProtocolVettedState> {
            self.0.all_vetted_states()
        }
        fn command_recorded(&self) {
            self.0.command_recorded();
        }
        fn command_recorded_for(&self, command_id: &str) {
            self.0.command_recorded_for(command_id);
        }
    }

    let state_dir = std::env::temp_dir().join(format!(
        "u66-timeout-seq-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&state_dir);
    let url = synchronizer_named("u66timeoutsync");

    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;

    // --- Run 1: upload returns 504 timeout AFTER sequencer committed vetting -> create SUCCEEDS immediately ---
    let alice = {
        let node = Node::connect_in(&url, "p-u66-timeout", &sample_dar(), Some(&state_dir))
            .expect("join synchronizer");
        let service = Arc::new(ExecutionService::new());
        service.load_dar(&sample_dar()).expect("load boot DAR");
        let inner = Arc::new(NodeCommitter::new(
            node,
            "sample-contract",
            Duration::from_secs(30),
        ));
        inner.keep_updates_in(&service);
        service.set_committer(Arc::new(TimeoutAfterSequencedCommitter(Arc::clone(&inner))));
        let alice = service.protocol_party("alice").unwrap().unwrap();

        let resp = post(&service, "/v2/packages", tree_bytes);
        assert_eq!(
            resp.status,
            504,
            "simulated timeout must return 504: {}",
            String::from_utf8_lossy(&resp.body)
        );
        // Because U-66 kept the DAR in dars.journal, ExecutionService, and Node engine,
        // the contract executes IMMEDIATELY without error!
        service
            .json_create(
                std::slice::from_ref(&alice),
                CreateRequest {
                    template_id: TemplateId::new(&tree_pkg, "Tree", "Held"),
                    payload: json!({ "r": alice, "a": alice }),
                    meta: None,
                },
            )
            .expect("U-66: package must remain interpretable immediately after vetting timeout");

        service.clear_committer();
        drop(service);
        drop(
            Arc::try_unwrap(inner)
                .ok()
                .expect("inner committer released")
                .into_node(),
        );
        alice
    };

    // --- Run 2: restart via restore_admin_in -> DAR restored from dars.journal, create STILL succeeds! ---
    {
        let node2 = Node::connect_in(&url, "p-u66-timeout", &sample_dar(), Some(&state_dir))
            .expect("reopen participant after timeout-committed vetting");
        assert!(
            node2.has_vetted(&tree_pkg),
            "topology still has tree_pkg vetted after restart"
        );
        let service2 = Arc::new(ExecutionService::new());
        service2.load_dar(&sample_dar()).expect("load boot DAR");
        let committer2 = Arc::new(NodeCommitter::new(
            node2,
            "sample-contract",
            Duration::from_secs(30),
        ));
        let (restored, _) = committer2
            .restore_admin_in(&service2)
            .expect("restore_admin_in must restore tree_pkg from dars.journal");
        assert_eq!(restored, 1);
        committer2.keep_updates_in(&service2);
        service2.set_committer(Arc::clone(&committer2) as Arc<_>);

        service2
            .json_create(
                std::slice::from_ref(&alice),
                CreateRequest {
                    template_id: TemplateId::new(&tree_pkg, "Tree", "Held"),
                    payload: json!({ "r": alice, "a": alice }),
                    meta: None,
                },
            )
            .expect(
                "U-66: package must remain interpretable after restart following vetting timeout",
            );

        service2.clear_committer();
        drop(service2);
        drop(
            Arc::try_unwrap(committer2)
                .ok()
                .expect("committer2 released")
                .into_node(),
        );
    }
    let _ = std::fs::remove_dir_all(&state_dir);
}

/// Small #1 + Medium #1: `NodeCommitter::restore_admin_in` MUST fail closed (`Err`) when
/// `StateStore::read("dars.journal")` fails (unreadable UTF-8 on disk) OR when `dars.journal`
/// contains a corrupt base64 line, rather than silently starting with 0 restored DARs.
#[test]
fn small1_restore_admin_in_fails_closed_on_unreadable_or_corrupt_dars_journal() {
    let state_dir = std::env::temp_dir().join(format!(
        "small1-restore-fail-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&state_dir);
    let url = synchronizer_named("small1sync");

    let node = Node::connect_in(&url, "p-small1", &sample_dar(), Some(&state_dir))
        .expect("join synchronizer");
    let service = Arc::new(ExecutionService::new());
    service.load_dar(&sample_dar()).expect("load boot DAR");
    let committer = Arc::new(NodeCommitter::new(
        node,
        "sample-contract",
        Duration::from_secs(30),
    ));

    // Case 1: unreadable UTF-8 in dars.journal -> FileStore::read returns Err -> restore_admin_in fails closed!
    let journal_path = state_dir.join("dars.journal");
    std::fs::write(&journal_path, b"\xff\xfe\xfd\x80unreadable-dars-journal").unwrap();
    let err_read = committer
        .restore_admin_in(&service)
        .expect_err("Small #1: unreadable dars.journal must fail restore_admin_in");
    assert!(
        err_read.contains("failed to read dars.journal"),
        "unexpected error: {err_read}"
    );

    // Case 2: corrupt base64 line in dars.journal -> decode_unique_journal_dars fails closed!
    std::fs::write(&journal_path, "not-valid-base64!!!\n").unwrap();
    let err_corrupt = committer
        .restore_admin_in(&service)
        .expect_err("Medium #1 + Small #1: corrupt dars.journal line must fail restore_admin_in");
    assert!(
        err_corrupt.contains("corrupt base64 DAR on line 1"),
        "unexpected error: {err_corrupt}"
    );

    // Case 3 (U-66-R1-F3): valid/empty dars.journal + corrupt JSON in admin.journal -> MUST fail
    // closed instead of silently returning Ok((_, false)) and wiping persisted admin state!
    std::fs::write(&journal_path, "").unwrap();
    let admin_journal_path = state_dir.join("admin.journal");
    std::fs::write(&admin_journal_path, "{corrupt-admin-json\n").unwrap();
    let err_admin_parse = committer
        .restore_admin_in(&service)
        .expect_err("U-66-R1-F3: corrupt admin.journal JSON must fail restore_admin_in");
    assert!(
        err_admin_parse.contains("failed to parse admin.journal"),
        "unexpected error: {err_admin_parse}"
    );

    // Case 4 (U-66-R1-F3): unreadable UTF-8 in admin.journal -> MUST fail closed!
    std::fs::write(&admin_journal_path, b"\xff\xfe\xfdunreadable-admin").unwrap();
    let err_admin_read = committer
        .restore_admin_in(&service)
        .expect_err("U-66-R1-F3: unreadable admin.journal must fail restore_admin_in");
    assert!(
        err_admin_read.contains("failed to read admin.journal"),
        "unexpected error: {err_admin_read}"
    );

    drop(service);
    drop(
        Arc::try_unwrap(committer)
            .ok()
            .expect("committer released")
            .into_node(),
    );
    let _ = std::fs::remove_dir_all(&state_dir);
}
