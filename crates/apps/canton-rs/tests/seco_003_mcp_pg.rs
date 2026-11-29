//! PostgreSQL PQS read-only integration test for `S-ECO-003` (`ECO3-05`).
//!
//! Requires `CANTON_RS_PG_URL` pointing to a live PostgreSQL instance (panics if unset; zero silent skips).

#![cfg(feature = "pg-tests")]

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use canton_participant::pgconn::{connect as pg_connect, PgTarget};
use canton_participant::pqs_index::{PqsEvent, PqsStore, PqsUpdate};
use serde_json::{json, Value as Json};

fn bin() -> PathBuf {
    let mut path = std::env::current_exe().expect("current_exe");
    path.pop();
    if path.ends_with("deps") {
        path.pop();
    }
    path.join("canton-rs")
}

fn scope_pg_url(base_url: &str, schema: &str) -> String {
    let sep = if base_url.contains('?') { '&' } else { '?' };
    format!("{base_url}{sep}currentSchema={schema}")
}

#[test]
fn mcp_l2_eco3_05_pqs_readonly_active_and_exercises() {
    let base_pg_url = std::env::var("CANTON_RS_PG_URL")
        .expect("CANTON_RS_PG_URL must be set when running --features pg-tests");
    let schema = format!("seco003_mcp_pg_{}", std::process::id());

    let admin_target =
        PgTarget::from_url_or_jdbc(&base_pg_url, None, None, None).expect("parse CANTON_RS_PG_URL");
    let mut admin = pg_connect(&admin_target).expect("connect PG admin");
    admin
        .batch_execute(&format!(
            "DROP SCHEMA IF EXISTS \"{schema}\" CASCADE; CREATE SCHEMA \"{schema}\";"
        ))
        .expect("create isolated test schema");

    let scoped_url = scope_pg_url(&base_pg_url, &schema);
    let mut store = PqsStore::connect(&scoped_url).expect("init PQS schema");
    let seed = PqsUpdate {
        offset: 1,
        update_id: "u-mcp-1".to_string(),
        record_time: Some("2026-11-26T00:00:00Z".to_string()),
        events: vec![
            PqsEvent::Created(json!({
                "contractId": "00mcp-cid-1",
                "templateId": "pkg1:AssetHolding:AssetHolding",
                "offset": 1,
                "createArgument": { "symbol": "KRW_BOND", "amount": "500.0" },
                "signatories": ["Bank::1220test"],
                "observers": []
            })),
            PqsEvent::Exercised(
                1,
                json!({
                    "contractId": "00mcp-cid-1",
                    "templateId": "pkg1:AssetHolding:AssetHolding",
                    "offset": 1,
                    "nodeId": 1,
                    "choice": "Transfer",
                    "choiceArgument": { "newOwner": "Investor::1220test" },
                    "exerciseResult": { "newCid": "00mcp-cid-2" },
                    "actingParties": ["Bank::1220test"],
                    "consuming": false
                }),
            ),
        ],
    };
    store.ingest_update(&seed).expect("seed PQS update");

    let mut child = Command::new(bin())
        .args(["mcp", "--transport", "stdio", "--pqs-pg-url", &scoped_url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn canton-rs mcp stdio with pqs");

    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));

    let mut call = |id: u64, name: &str, arguments: Json| -> Json {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        });
        writeln!(stdin, "{req}").expect("write req");
        stdin.flush().expect("flush");
        let mut line = String::new();
        assert!(stdout.read_line(&mut line).expect("read resp") > 0);
        serde_json::from_str(line.trim()).expect("parse resp")
    };

    let active_resp = call(
        1,
        "pqs_query_active",
        json!({ "template": "AssetHolding:AssetHolding", "party": "Bank::1220test", "limit": 50 }),
    );
    assert_eq!(active_resp["result"]["isError"], false, "{active_resp}");
    let active_txt = active_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("active text");
    if !admin_target.password.is_empty() {
        assert!(!active_txt.contains(&admin_target.password));
    }
    let active_env: Json = serde_json::from_str(active_txt).expect("active envelope");
    assert_eq!(active_env["data"]["readOnlyTransaction"], true);
    assert_eq!(active_env["data"]["count"], 1);
    assert_eq!(
        active_env["data"]["contracts"][0]["contract_id"],
        "00mcp-cid-1"
    );

    let ex_resp = call(
        2,
        "pqs_query_exercises",
        json!({ "template": "AssetHolding:AssetHolding", "choice": "Transfer", "limit": 50 }),
    );
    assert_eq!(ex_resp["result"]["isError"], false, "{ex_resp}");
    let ex_env: Json = serde_json::from_str(
        ex_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("ex text"),
    )
    .expect("ex envelope");
    assert_eq!(ex_env["data"]["readOnlyTransaction"], true);
    assert_eq!(ex_env["data"]["count"], 1);
    assert_eq!(ex_env["data"]["exercises"][0]["choice"], "Transfer");

    drop(stdin);
    let st = child.wait().expect("wait mcp");
    assert!(st.success());

    let _ = admin.batch_execute(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE;"));
}
