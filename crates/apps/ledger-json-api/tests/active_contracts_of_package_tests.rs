//! `v2_active_contracts_of_package`: what the Admin Ping responder polls instead of the whole ACS.
#![allow(clippy::unwrap_used, reason = "integration test")]

use ledger_json_api::{dispatch_request, ExecutionService, HttpRequest};
use serde_json::{json, Value};

fn post(svc: &ExecutionService, path: &str, body: Vec<u8>) -> Value {
    let resp = dispatch_request(
        svc,
        &HttpRequest {
            method: "POST".into(),
            path: path.into(),
            query_params: Default::default(),
            headers: Default::default(),
            body,
        },
    );
    assert_eq!(
        resp.status,
        200,
        "{path}: {}",
        String::from_utf8_lossy(&resp.body)
    );
    serde_json::from_slice(&resp.body).unwrap_or(Value::Null)
}

#[test]
fn only_the_active_contracts_of_the_asked_package_are_returned() {
    let svc = ExecutionService::new();
    let dar = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../contracts/target/sample-contract.dar"),
    )
    .unwrap();
    post(&svc, "/v2/dars", dar);
    let party = |hint: &str| {
        let body = json!({ "partyIdHint": hint }).to_string().into_bytes();
        post(&svc, "/v2/parties", body)["partyDetails"]["party"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let (bank, owner) = (party("bank"), party("owner"));
    let submit = |command_id: &str, command: Value| {
        let body = json!({
            "commandId": command_id,
            "userId": "u",
            "actAs": [bank, owner],
            "commands": [command],
        });
        post(
            &svc,
            "/v2/commands/submit-and-wait",
            body.to_string().into_bytes(),
        );
    };
    for n in 0..3 {
        submit(
            &format!("create-{n}"),
            json!({ "CreateCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "createArguments": {
                    "bank": bank, "owner": owner, "auditor": bank,
                    "assetSymbol": "USD", "amount": "1.0"
                }
            }}),
        );
    }
    let all = svc.v2_active_contracts();
    assert_eq!(all.len(), 3);
    let package_id = all[0].package_id.clone();
    let archived = all[1].contract_id.clone();
    submit(
        "archive",
        json!({ "ExerciseCommand": {
            "templateId": "#sample-contract:AssetHolding:AssetHolding",
            "contractId": archived,
            "choice": "Archive",
            "choiceArgument": {}
        }}),
    );

    let ids = |contracts: Vec<ledger_json_api::service::GenericContract>| {
        contracts
            .into_iter()
            .map(|c| c.contract_id)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ids(svc.v2_active_contracts_of_package(&package_id)),
        vec![all[0].contract_id.clone(), all[2].contract_id.clone()]
    );
    assert!(svc
        .v2_active_contracts_of_package("not-a-package")
        .is_empty());
}
