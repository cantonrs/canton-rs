//! M-018: a choice of one DAR fetches and exercises, through an interface, a contract whose template is implemented
//! in another DAR that the first one neither depends on nor carries (`tests/oracle/cross-dar`).
//!
//! Before M-018 the command was evaluated in the world of the consumer DAR alone and the fetch failed with
//! `CONTRACT_NOT_FOUND`; Canton resolves against every vetted package.

use std::path::{Path, PathBuf};

use ledger_json_api::service::ExecutionService;
use ledger_json_api::{dispatch_request, HttpRequest};
use serde_json::{json, Value as Json};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../../tests/oracle/cross-dar/{name}-1.0.0.dar"))
}

fn post(service: &ExecutionService, path: &str, body: Vec<u8>) -> (u16, Json) {
    let req = HttpRequest {
        method: "POST".into(),
        path: path.into(),
        query_params: Default::default(),
        headers: Default::default(),
        body,
    };
    let resp = dispatch_request(service, &req);
    (
        resp.status,
        serde_json::from_slice(&resp.body).unwrap_or(Json::Null),
    )
}

fn post_json(service: &ExecutionService, path: &str, body: &Json) -> (u16, Json) {
    post(service, path, serde_json::to_vec(body).expect("json body"))
}

fn upload(service: &ExecutionService, name: &str) {
    let (status, body) = post(
        service,
        "/v2/dars",
        std::fs::read(fixture(name)).expect("read fixture DAR"),
    );
    assert_eq!(status, 200, "upload {name}: {body}");
}

fn submit(service: &ExecutionService, owner: &str, command_id: &str, command: Json) -> (u16, Json) {
    post_json(
        service,
        "/v2/commands/submit-and-wait-for-transaction",
        &json!({
            "commands": {
                "commands": [command],
                "commandId": command_id,
                "actAs": [owner],
                "userId": "participant_admin"
            }
        }),
    )
}

fn created_cid(resp: &Json) -> String {
    resp["transaction"]["events"][0]["CreatedEvent"]["contractId"]
        .as_str()
        .expect("created contract id")
        .to_string()
}

#[test]
fn interface_fetch_and_exercise_resolve_an_implementation_from_another_dar() {
    let service = ExecutionService::new();
    upload(&service, "xdar-iface");
    upload(&service, "xdar-impl");
    upload(&service, "xdar-consumer");

    let (status, body) = post_json(
        &service,
        "/v2/parties",
        &json!({ "partyIdHint": "owner", "identityProviderId": "" }),
    );
    assert_eq!(status, 200, "allocate party: {body}");
    let owner = body["partyDetails"]["party"]
        .as_str()
        .expect("party")
        .to_string();

    let (st, coin) = submit(
        &service,
        &owner,
        "create-coin",
        json!({ "CreateCommand": {
            "templateId": "#xdar-impl:XDar.Coin:Coin",
            "createArguments": { "owner": owner, "label": "gold" }
        }}),
    );
    assert_eq!(st, 200, "create Coin: {coin}");
    let coin_cid = created_cid(&coin);

    let (st, inspector) = submit(
        &service,
        &owner,
        "create-inspector",
        json!({ "CreateCommand": {
            "templateId": "#xdar-consumer:XDar.Inspector:Inspector",
            "createArguments": { "owner": owner }
        }}),
    );
    assert_eq!(st, 200, "create Inspector: {inspector}");
    let inspector_cid = created_cid(&inspector);

    let (st, peek) = post_json(
        &service,
        "/v2/commands/submit-and-wait-for-transaction-tree",
        &json!({
            "commands": {
                "commands": [{ "ExerciseCommand": {
                    "templateId": "#xdar-consumer:XDar.Inspector:Inspector",
                    "contractId": inspector_cid,
                    "choice": "Inspector_Peek",
                    "choiceArgument": { "assetCid": coin_cid }
                }}],
                "commandId": "peek",
                "actAs": [owner],
                "userId": "participant_admin"
            }
        }),
    );
    assert_eq!(
        st, 200,
        "cross-DAR interface fetch and exercise must succeed: {peek}"
    );
    assert!(
        peek.to_string().contains("gold|coin:gold"),
        "Inspector_Peek must return the view label and the implementation's describe: {peek}"
    );
}
