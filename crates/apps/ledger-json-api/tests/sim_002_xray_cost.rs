//! S-SIM-002: X-Ray real envelope plain-byte measurement and S-SIM-001 traffic cost parity.
//!
//! Covers:
//! - `X-01` / `X-A1`: `prepare` `costEstimation.total` matches post-submit X-Ray `traffic_cost_bytes`
//!   under both `τ = ⊥` (exact `0 == 0`) and `τ ≠ ⊥` (exact with deterministic envelopes and within
//!   Canton 3.7.2 `C-A1` Zstd salt tolerance on live protocol submissions).
//! - `X-02` / `X-A2`: Protocol-mode 2-participant submission where X-Ray `sealed_envelope_bytes`
//!   equals the exact plain-byte sum `Σ w` of the actual sequenced confirmation-request batch
//!   verified against the sequencer's persisted journal record.
//! - `X-03` / `X-A3`: Zero cost-estimation calls when X-Ray is disabled (10+ submissions => delta 0),
//!   and 0 calls/records during `prepare` dry-runs even when X-Ray is enabled.
//! - `X-04` / `X-A4`: Zero leakage of contract arguments or secrets (`XRAY-SECRET-<rand>`) anywhere
//!   in `/_xray` output across creates, exercises, and rejected commits.
//! - Adversarial controls: consuming exercise creating 0 contracts (`σ_before` pre-commit measurement),
//!   multi-observer fanout monotonicity (`C-A6`), `free_confirmation_responses = true` (`C-A5`),
//!   empty/multi-root graceful fallback, and falsification of the legacy blob-length sum.
#![allow(clippy::unwrap_used, reason = "integration test")]

mod common;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use common::{call, dar_bytes, post};
use ledger_json_api::cost_estimation::{
    estimate_submission_cost, plain_envelope_bytes, response_cost, CostHints, Estimate,
    TrafficCostInputs,
};
use ledger_json_api::models::json_api::{CreateRequest, ExerciseRequest};
use ledger_json_api::models::ledger_api::TemplateId;
use ledger_json_api::service::{ApiError, ProtocolCommitter, TransactionCommit};
use ledger_json_api::ExecutionService;
use lf_eval::tx_model::TransactionTree as LfTransactionTree;
use serde_json::{json, Value};

fn setup_standalone() -> (ExecutionService, String, String) {
    let svc = ExecutionService::new();
    assert_eq!(call(&svc, "POST", "/v2/dars", dar_bytes()).0, 200);
    let (_, sync) = call(&svc, "GET", "/v2/state/connected-synchronizers", vec![]);
    let sync = sync["connectedSynchronizers"][0]["synchronizerId"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, alloc) = post(&svc, "/v2/parties", json!({ "partyIdHint": "sim002" }));
    assert_eq!(status, 200, "{alloc}");
    let party = alloc["partyDetails"]["party"].as_str().unwrap().to_string();
    (svc, sync, party)
}

fn set_xray(svc: &ExecutionService, active: bool) {
    let (status, body) = post(svc, "/_xray", json!({ "active": active }));
    assert_eq!(status, 200, "POST /_xray active={active}: {body}");
    assert_eq!(body["active"], json!(active));
}

fn get_xray_traces(svc: &ExecutionService) -> (String, Vec<Value>) {
    let raw = ledger_json_api::dispatch_request(
        svc,
        &ledger_json_api::HttpRequest {
            method: "GET".into(),
            path: "/_xray".into(),
            query_params: Default::default(),
            headers: Default::default(),
            body: Vec::new(),
        },
    );
    assert_eq!(raw.status, 200);
    let text = String::from_utf8(raw.body).unwrap();
    let parsed: Value = serde_json::from_str(&text).unwrap();
    let traces = parsed["traces"].as_array().cloned().unwrap_or_default();
    (text, traces)
}

fn create_cmd_body(
    sync: &str,
    party: &str,
    auditor: &str,
    cmd_id: &str,
    symbol: &str,
    amount: &str,
) -> Value {
    json!({
        "commandId": cmd_id,
        "userId": "sim002-user",
        "actAs": [party],
        "synchronizerId": sync,
        "packageIdSelectionPreference": [],
        "commands": [{
            "CreateCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "createArguments": {
                    "bank": party,
                    "owner": party,
                    "auditor": auditor,
                    "assetSymbol": symbol,
                    "amount": amount
                }
            }
        }]
    })
}

fn exercise_settle_body(sync: &str, party: &str, cid: &str, cmd_id: &str) -> Value {
    json!({
        "commandId": cmd_id,
        "userId": "sim002-user",
        "actAs": [party],
        "synchronizerId": sync,
        "packageIdSelectionPreference": [],
        "commands": [{
            "ExerciseCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "contractId": cid,
                "choice": "Settle",
                "choiceArgument": {}
            }
        }]
    })
}

/// Deterministic mock committer for standalone tests of `X-01`, `X-04`, `C-A5`, `C-A6`, and
/// rejection/multi-root adversarial paths.
struct MockCommitter {
    traffic: Mutex<Option<TrafficCostInputs>>,
    envelopes: Mutex<Option<Vec<(usize, usize)>>>,
    reject_cause: Mutex<Option<String>>,
}

impl MockCommitter {
    fn new(traffic: Option<TrafficCostInputs>, envelopes: Option<Vec<(usize, usize)>>) -> Self {
        Self {
            traffic: Mutex::new(traffic),
            envelopes: Mutex::new(envelopes),
            reject_cause: Mutex::new(None),
        }
    }
}

impl ProtocolCommitter for MockCommitter {
    fn commit(&self, _commit: &TransactionCommit) -> Result<(), ApiError> {
        if let Some(cause) = self.reject_cause.lock().unwrap().clone() {
            return Err(ApiError::SynchronizerRejected {
                code: "MOCK_REJECTED".into(),
                cause,
                grpc_code: 9,
                http_status: 400,
                category: 9,
                details: None,
            });
        }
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
}

/// `X-03` / `X-A3`: When X-Ray is disabled, 10+ submissions invoke the cost estimator 0 times;
/// `prepare` dry-runs invoke it 0 times even when X-Ray is enabled; enabling X-Ray counts every submit.
#[test]
fn x03_disabled_xray_runs_zero_cost_estimation_calls_and_prepare_dry_run_is_zero() {
    let (svc, sync, party) = setup_standalone();
    assert!(!svc.observability.is_wiretap_active());
    assert_eq!(svc.observability.xray_cost_estimation_calls(), 0);

    // 10+ submissions with X-Ray disabled (creates + consuming exercise).
    let mut last_cid = String::new();
    for i in 0..10 {
        let (st, resp) = post(
            &svc,
            "/v2/commands/submit-and-wait-for-transaction",
            json!({ "commands": create_cmd_body(&sync, &party, &party, &format!("off-{i}"), "USD", "10.0") }),
        );
        assert_eq!(st, 200, "disabled submit {i}: {resp}");
        last_cid = resp["transaction"]["events"][0]["CreatedEvent"]["contractId"]
            .as_str()
            .unwrap()
            .to_string();
    }
    let (st, resp) = post(
        &svc,
        "/v2/commands/submit-and-wait",
        exercise_settle_body(&sync, &party, &last_cid, "off-settle"),
    );
    assert_eq!(st, 200, "disabled settle: {resp}");
    assert_eq!(
        svc.observability.xray_cost_estimation_calls(),
        0,
        "X-03: disabled X-Ray must run 0 cost estimation calls over 11 submissions"
    );
    assert!(get_xray_traces(&svc).1.is_empty());

    // Enable X-Ray: prepare dry-runs must still emit 0 X-Ray records and 0 cost estimation calls.
    set_xray(&svc, true);
    for i in 0..5 {
        let (st, resp) = post(
            &svc,
            "/v2/interactive-submission/prepare",
            create_cmd_body(&sync, &party, &party, &format!("prep-{i}"), "USD", "5.0"),
        );
        assert_eq!(st, 200, "prepare {i}: {resp}");
    }
    assert_eq!(
        svc.observability.xray_cost_estimation_calls(),
        0,
        "dry_run_prepare_commands must never increment xray_cost_estimation_calls"
    );
    assert!(
        get_xray_traces(&svc).1.is_empty(),
        "dry_run_prepare_commands must emit 0 X-Ray records"
    );

    // Enabled submit: create + consuming exercise creating 0 contracts.
    let (st, resp) = post(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({ "commands": create_cmd_body(&sync, &party, &party, "on-create", "USD", "12.0") }),
    );
    assert_eq!(st, 200, "{resp}");
    let cid = resp["transaction"]["events"][0]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, resp) = post(
        &svc,
        "/v2/commands/submit-and-wait",
        exercise_settle_body(&sync, &party, &cid, "on-settle"),
    );
    assert_eq!(st, 200, "{resp}");
    assert_eq!(svc.observability.xray_cost_estimation_calls(), 2);

    let (_, traces) = get_xray_traces(&svc);
    assert_eq!(traces.len(), 2);
    for (idx, tr) in traces.iter().enumerate() {
        assert!(
            tr["sealed_envelope_bytes"].as_u64().unwrap() > 0,
            "trace {idx} (including consuming exercise with 0 created contracts) must have non-zero sealed_envelope_bytes: {tr}"
        );
        assert_eq!(
            tr["traffic_cost_bytes"].as_u64().unwrap(),
            0,
            "standalone mode (τ = ⊥) must report traffic_cost_bytes == 0 matching prepare: {tr}"
        );
        assert_eq!(tr["is_participant_estimate"], json!(true));
    }

    // Disable again and verify 10 more submissions produce delta == 0.
    set_xray(&svc, false);
    let before = svc.observability.xray_cost_estimation_calls();
    for i in 0..10 {
        let (st, resp) = post(
            &svc,
            "/v2/commands/submit-and-wait",
            create_cmd_body(
                &sync,
                &party,
                &party,
                &format!("off-again-{i}"),
                "USD",
                "1.0",
            ),
        );
        assert_eq!(st, 200, "{resp}");
    }
    assert_eq!(
        svc.observability.xray_cost_estimation_calls() - before,
        0,
        "X-03: re-disabled X-Ray must have 0 delta over 10 submissions"
    );
}

/// `X-04` / `X-A4`: Unique secret strings in create args, exercise args, eval rejection, and
/// synchronizer rejection causes must NEVER appear anywhere in `/_xray` JSON output.
#[test]
fn x04_zero_secret_leakage_across_create_exercise_and_rejected_commits() {
    let (svc, sync, party) = setup_standalone();
    set_xray(&svc, true);

    let secret = format!("XRAY-SECRET-{}", std::process::id());
    let (st, resp) = post(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({ "commands": create_cmd_body(&sync, &party, &party, "sec-create", &secret, "42.0") }),
    );
    assert_eq!(st, 200, "{resp}");
    let cid = resp["transaction"]["events"][0]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();

    // Consuming exercise on the contract carrying the secret.
    let (st, resp) = post(
        &svc,
        "/v2/commands/submit-and-wait",
        exercise_settle_body(&sync, &party, &cid, "sec-settle"),
    );
    assert_eq!(st, 200, "{resp}");

    // Rejected Daml ensure failure whose createArguments carry the secret.
    let (st, _) = post(
        &svc,
        "/v2/commands/submit-and-wait",
        create_cmd_body(&sync, &party, &party, "sec-ensure-fail", &secret, "-5.0"),
    );
    assert_ne!(st, 200);

    // Rejected protocol commit whose error cause echoes the secret: verdict must stay "rejected".
    let rejecting = Arc::new(MockCommitter::new(None, Some(vec![(512, 2)])));
    *rejecting.reject_cause.lock().unwrap() = Some(format!("rejected due to {secret}"));
    svc.set_committer(rejecting);
    let (st, _) = post(
        &svc,
        "/v2/commands/submit-and-wait",
        create_cmd_body(&sync, &party, &party, "sec-sync-reject", &secret, "9.0"),
    );
    assert_ne!(st, 200);

    let (raw_json, traces) = get_xray_traces(&svc);
    assert_eq!(traces.len(), 3, "expected create + settle + rejected trace");
    assert_eq!(traces[0]["verdict"], json!("approved"));
    assert_eq!(traces[1]["verdict"], json!("approved"));
    assert_eq!(traces[2]["verdict"], json!("rejected"));
    assert!(
        !raw_json.contains(&secret),
        "X-04 violation: secret leaked into /_xray output: {raw_json}"
    );
    assert!(
        !raw_json.contains("XRAY-SECRET"),
        "X-04 violation: secret prefix leaked into /_xray output: {raw_json}"
    );
}

/// `X-01` / `C-A5` / `C-A6` + adversarial empty/multi-root fallback + naive blob-sum falsification.
#[test]
fn x01_deterministic_tau_parity_fanout_free_responses_and_empty_commit_safety() {
    let (svc, sync, party) = setup_standalone();
    set_xray(&svc, true);

    let traffic_single = TrafficCostInputs {
        read_vs_write_scaling: 200,
        base_event_cost: 7,
        free_confirmation_responses: false,
        response: Some((120, 1)),
    };
    let mock = Arc::new(MockCommitter::new(
        Some(traffic_single.clone()),
        Some(vec![(1000, 1), (200, 2)]),
    ));
    svc.set_committer(Arc::clone(&mock) as Arc<dyn ProtocolCommitter>);

    // 1. Exact prepare == X-Ray total under deterministic mock envelopes.
    let body = create_cmd_body(&sync, &party, &party, "det-1", "USD", "100.0");
    let (st, prep) = post(&svc, "/v2/interactive-submission/prepare", body.clone());
    assert_eq!(st, 200, "{prep}");
    let prep_total = prep["costEstimation"]["totalTrafficCostEstimation"]
        .as_u64()
        .unwrap();
    let prep_resp = prep["costEstimation"]["confirmationResponseTrafficCostEstimation"]
        .as_u64()
        .unwrap();
    assert!(prep_total > 0);
    assert_eq!(prep_resp, response_cost(&traffic_single).unwrap());

    let (st, sub) = post(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({ "commands": body }),
    );
    assert_eq!(st, 200, "{sub}");
    let created_blob_len = sub["transaction"]["events"][0]["CreatedEvent"]["createdEventBlob"]
        .as_str()
        .unwrap_or("")
        .len() as u64;

    let (_, traces) = get_xray_traces(&svc);
    let tr1 = traces.last().unwrap();
    let xray_bytes_1 = tr1["sealed_envelope_bytes"].as_u64().unwrap();
    let xray_cost_1 = tr1["traffic_cost_bytes"].as_u64().unwrap();
    assert_eq!(xray_bytes_1, 1200, "exact plain envelope byte sum Σ w");
    assert_eq!(
        xray_cost_1, prep_total,
        "X-01: X-Ray traffic_cost_bytes must match prepare totalTrafficCostEstimation"
    );
    assert_ne!(
        xray_cost_1, created_blob_len,
        "falsifies legacy bug where traffic_cost_bytes equaled created_event_blob length"
    );

    // 2. Multi-observer fanout increases traffic_cost_bytes strictly monotonically (C-A6).
    *mock.envelopes.lock().unwrap() = Some(vec![(1000, 3), (200, 4)]);
    let (st, _) = post(
        &svc,
        "/v2/commands/submit-and-wait",
        create_cmd_body(&sync, &party, &party, "det-2", "USD", "100.0"),
    );
    assert_eq!(st, 200);
    let (_, traces) = get_xray_traces(&svc);
    let xray_cost_fanout = traces.last().unwrap()["traffic_cost_bytes"]
        .as_u64()
        .unwrap();
    assert!(
        xray_cost_fanout > xray_cost_1,
        "C-A6: multi-observer fanout ({xray_cost_fanout}) must strictly exceed single ({xray_cost_1})"
    );

    // 3. free_confirmation_responses = true zeroes response share (C-A5).
    let mut traffic_free = traffic_single;
    traffic_free.free_confirmation_responses = true;
    *mock.traffic.lock().unwrap() = Some(traffic_free);
    *mock.envelopes.lock().unwrap() = Some(vec![(1000, 1), (200, 2)]);
    let (st, _) = post(
        &svc,
        "/v2/commands/submit-and-wait",
        create_cmd_body(&sync, &party, &party, "det-3", "USD", "100.0"),
    );
    assert_eq!(st, 200);
    let (_, traces) = get_xray_traces(&svc);
    let xray_cost_free = traces.last().unwrap()["traffic_cost_bytes"]
        .as_u64()
        .unwrap();
    assert_eq!(
        xray_cost_free,
        xray_cost_1 - prep_resp,
        "C-A5: free_confirmation_responses = true must remove exact confirmation response cost"
    );

    // 4. Unsupported/multi-root shape (`priced_confirmation_request` returns None) and empty commit never panic.
    *mock.envelopes.lock().unwrap() = None;
    let empty_commit = TransactionCommit {
        consumed_cids: Vec::new(),
        archived_cids: Vec::new(),
        created_contracts: Vec::new(),
        legacy_archived_cids: Vec::new(),
        working_ledger: None,
        lf_tree: LfTransactionTree::new(),
        act_as_set: HashSet::new(),
        tx_tree_record: None,
        root_argument: None,
        engine_events: Vec::new(),
        engine_rolled_back: Vec::new(),
        engine_key_lookups: Vec::new(),
        root_by_key: false,
        root_package_id: None,
        disclosed_contracts: Vec::new(),
        history: None,
    };
    svc.commit_transaction(empty_commit).unwrap();
    let (_, traces) = get_xray_traces(&svc);
    let empty_tr = traces.last().unwrap();
    assert_eq!(empty_tr["sealed_envelope_bytes"].as_u64().unwrap(), 0);
    assert_eq!(empty_tr["traffic_cost_bytes"].as_u64().unwrap(), 0);

    // 5. Verify canonical helper parity directly.
    let envs = [(1000, 1), (200, 2)];
    assert_eq!(plain_envelope_bytes(&envs), 1200);
    let Estimate::Made(est) = estimate_submission_cost(
        Some(&CostHints::default()),
        mock.traffic.lock().unwrap().as_ref(),
        Some(&envs),
        "t".into(),
    ) else {
        panic!("expected Estimate::Made");
    };
    assert_eq!(est.total, xray_cost_free);

    // 6. V1 JSON API create + consuming exercise also work cleanly without panicking.
    let created = svc
        .json_create(
            std::slice::from_ref(&party),
            CreateRequest {
                template_id: TemplateId::asset_holding(),
                payload: json!({
                    "bank": party,
                    "owner": party,
                    "auditor": party,
                    "assetSymbol": "EUR",
                    "amount": "25.0"
                }),
                meta: None,
            },
        )
        .unwrap();
    svc.json_exercise(
        std::slice::from_ref(&party),
        ExerciseRequest {
            template_id: TemplateId::asset_holding(),
            contract_id: created.result.contract_id,
            choice: "Settle".into(),
            argument: json!({}),
            meta: None,
        },
    )
    .unwrap();
}

#[cfg(feature = "protocol")]
mod protocol_tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use canton_participant::node::Node;
    use canton_proto::com::digitalasset::canton::protocol::v30::TrafficControlParameters;
    use canton_sequencer_server::synchronizer_state::parameters_transaction;
    use ledger_json_api::protocol::NodeCommitter;

    fn dar() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/target/sample-contract.dar")
    }

    struct LiveSynchronizer {
        url: String,
        config: canton_sequencer_server::SynchronizerConfig,
        connect: canton_sequencer_server::ConnectService,
        rt_handle: tokio::runtime::Handle,
        _dir: tempfile::TempDir,
    }

    impl LiveSynchronizer {
        fn start() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            drop(listener);
            let config =
                canton_sequencer_server::new_synchronizer_with_groups("sim002sync", "s2", 1);
            let connect =
                canton_sequencer_server::ConnectService::open(config.clone(), Some(dir.path()))
                    .unwrap();
            let serve_config = config.clone();
            let serve_connect = connect.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let _ = tx.send(rt.handle().clone());
                rt.block_on(canton_sequencer_server::serve_connect(
                    address,
                    serve_config,
                    serve_connect,
                ))
                .unwrap();
            });
            let rt_handle = rx.recv().unwrap();
            for _ in 0..50 {
                if std::net::TcpStream::connect(address).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Self {
                url: format!("http://{address}"),
                config,
                connect,
                rt_handle,
                _dir: dir,
            }
        }

        fn set_traffic_control(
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
                max_base_traffic_amount: 10_000_000,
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

        fn journal_text(&self) -> String {
            std::fs::read_to_string(self._dir.path().join("journal")).unwrap_or_default()
        }
    }

    fn connect_participant(url: &str, name: &str) -> Arc<ExecutionService> {
        let node = Node::connect(url, name, &dar()).expect("participant joins synchronizer");
        let service = Arc::new(ExecutionService::new());
        service.load_dar(&dar()).expect("load DAR");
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

    fn eventually(what: &str, mut ok: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while !ok() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn parse_envelope_contents(field: &str) -> Vec<Vec<u8>> {
        if field == "-" || field.is_empty() {
            return Vec::new();
        }
        field
            .split(',')
            .filter_map(|item| {
                let mut parts = item.split('.');
                let _recipients = parts.next()?;
                let content_hex = parts.next()?;
                hex::decode(content_hex).ok()
            })
            .collect()
    }

    fn connected_sync_id(svc: &ExecutionService) -> String {
        let (st, resp) = call(svc, "GET", "/v2/state/connected-synchronizers", vec![]);
        assert_eq!(st, 200, "{resp}");
        resp["connectedSynchronizers"][0]["synchronizerId"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn assert_within_zstd_salt_bound(label: &str, actual: u64, expected: u64) {
        let diff = actual.abs_diff(expected);
        let bound = (expected / 100).max(20);
        assert!(
            diff <= bound,
            "{label}: actual={actual} vs expected={expected} (diff={diff} > bound={bound})"
        );
    }

    /// `X-02` / `X-A2`: Protocol-mode 2-participant submission where X-Ray `sealed_envelope_bytes`
    /// equals the EXACT plain-byte sum `Σ w` recorded in the sequencer's journal for that batch.
    #[test]
    fn x02_protocol_two_participant_sealed_envelope_bytes_matches_sequencer_journal_exactly() {
        let sync = LiveSynchronizer::start();
        let alpha = connect_participant(&sync.url, "alpha");
        let beta = connect_participant(&sync.url, "beta");
        let alice = alpha.protocol_party("alice").unwrap().unwrap();
        let bob = beta.protocol_party("bob").unwrap().unwrap();

        set_xray(&alpha, true);
        let lines_before = sync.journal_text().lines().count();

        let created = alpha
            .json_create(
                std::slice::from_ref(&alice),
                CreateRequest {
                    template_id: TemplateId::asset_holding(),
                    payload: json!({
                        "bank": alice,
                        "owner": alice,
                        "auditor": bob,
                        "assetSymbol": "USD",
                        "amount": "42.0"
                    }),
                    meta: None,
                },
            )
            .expect("2-participant create approved");
        let cid = created.result.contract_id;
        eventually("beta observes created contract", || {
            beta.get_active_contracts(&[])
                .unwrap()
                .active_contracts
                .iter()
                .any(|c| c.contract_id == cid)
        });

        let (_, traces) = get_xray_traces(&alpha);
        assert_eq!(traces.len(), 1);
        let tr = &traces[0];
        let xray_sealed = tr["sealed_envelope_bytes"].as_u64().unwrap();
        let xray_cost = tr["traffic_cost_bytes"].as_u64().unwrap();
        assert_eq!(xray_cost, 0, "τ = ⊥ must report traffic_cost_bytes == 0");
        assert_eq!(tr["is_participant_estimate"], json!(true));

        // Inspect the sequencer journal lines produced by this submission:
        // `H <ts> <sender> <envelopes>` records the complete submitted batch (InformeeMessage,
        // RootHashMessage, and EncryptedMultipleViewsMessage) as received by the sequencer, and
        // `E <member> <ts> ...` confirms delivery to both `alpha` and `beta`.
        let journal = sync.journal_text();
        let new_lines: Vec<&str> = journal.lines().skip(lines_before).collect();
        let (req_ts, batch_envs) = new_lines
            .iter()
            .find_map(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.first() == Some(&"H")
                    && parts.len() >= 4
                    && parts[2].starts_with("PAR::alpha::")
                {
                    let envs = parse_envelope_contents(parts[3]);
                    // Confirmation request batch has InformeeMessage + RootHashMessage + EncryptedView.
                    if envs.len() >= 3 {
                        return Some((parts[1].to_string(), envs));
                    }
                }
                None
            })
            .expect("sequencer H line for alpha confirmation request");

        let delivered_participants: BTreeSet<String> = new_lines
            .iter()
            .filter_map(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.first() == Some(&"E")
                    && parts.len() >= 7
                    && parts[2] == req_ts
                    && parts[1].starts_with("PAR::")
                {
                    Some(parts[1].to_string())
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(
            delivered_participants.len(),
            2,
            "both alpha and beta must receive sequenced envelopes at ts={req_ts}: {delivered_participants:?}"
        );
        let sequencer_plain_sum: u64 = batch_envs.iter().map(|c| c.len() as u64).sum();

        assert_eq!(
            xray_sealed, sequencer_plain_sum,
            "X-02 / X-A2: X-Ray sealed_envelope_bytes must equal exact sequencer batch plain envelope sum Σ w"
        );
        // Falsify naive blob-length sum.
        let blob_len = alpha
            .v2_contract(&cid)
            .map(|c| c.created_event_blob.len() as u64)
            .unwrap_or(0);
        assert_ne!(
            xray_sealed, blob_len,
            "sealed_envelope_bytes must not be the legacy created_event_blob length"
        );

        // Now verify exact `X-A2` match for a 2-participant consuming Exercise (`Settle`, 0 created
        // contracts) against the sequencer's persisted journal record for that exercise batch!
        let lines_before_exercise = sync.journal_text().lines().count();
        alpha
            .json_exercise(
                std::slice::from_ref(&alice),
                ExerciseRequest {
                    template_id: TemplateId::asset_holding(),
                    contract_id: cid.clone(),
                    choice: "Settle".into(),
                    argument: json!({}),
                    meta: None,
                },
            )
            .expect("2-participant consuming exercise approved");
        eventually("beta observes archived contract", || {
            beta.get_active_contracts(&[])
                .unwrap()
                .active_contracts
                .iter()
                .all(|c| c.contract_id != cid)
        });

        let (_, traces_after_ex) = get_xray_traces(&alpha);
        assert_eq!(traces_after_ex.len(), 2);
        let ex_tr = &traces_after_ex[1];
        let xray_ex_sealed = ex_tr["sealed_envelope_bytes"].as_u64().unwrap();
        let xray_ex_cost = ex_tr["traffic_cost_bytes"].as_u64().unwrap();
        assert!(
            xray_ex_sealed > 0,
            "consuming exercise with 0 created contracts must report non-zero sealed_envelope_bytes"
        );
        assert_eq!(xray_ex_cost, 0, "τ = ⊥ must report traffic_cost_bytes == 0");
        assert_eq!(ex_tr["is_participant_estimate"], json!(true));

        let ex_journal = sync.journal_text();
        let ex_lines: Vec<&str> = ex_journal.lines().skip(lines_before_exercise).collect();
        let (ex_ts, ex_batch_envs) = ex_lines
            .iter()
            .find_map(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.first() == Some(&"H")
                    && parts.len() >= 4
                    && parts[2].starts_with("PAR::alpha::")
                {
                    let envs = parse_envelope_contents(parts[3]);
                    if envs.len() >= 3 {
                        return Some((parts[1].to_string(), envs));
                    }
                }
                None
            })
            .expect("sequencer H line for alpha consuming exercise confirmation request");

        let ex_delivered: BTreeSet<String> = ex_lines
            .iter()
            .filter_map(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.first() == Some(&"E")
                    && parts.len() >= 7
                    && parts[2] == ex_ts
                    && parts[1].starts_with("PAR::")
                {
                    Some(parts[1].to_string())
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(
            ex_delivered.len(),
            2,
            "both alpha and beta must receive exercise envelopes at ts={ex_ts}: {ex_delivered:?}"
        );
        let sequencer_ex_plain_sum: u64 = ex_batch_envs.iter().map(|c| c.len() as u64).sum();
        assert_eq!(
            xray_ex_sealed, sequencer_ex_plain_sum,
            "X-02 / X-A2 (Exercise): X-Ray sealed_envelope_bytes must equal exact sequencer batch plain envelope sum Σ w"
        );
    }

    /// `X-01` + `C-A6` + `C-A5` + consuming exercise (`σ_before`) in real 2-participant protocol mode
    /// with live `TrafficControlParameters` enabled on the Rust synchronizer.
    #[test]
    fn x01_protocol_prepare_and_xray_match_under_tau_fanout_free_responses_and_consuming_exercise()
    {
        let sync = LiveSynchronizer::start();
        let alpha = connect_participant(&sync.url, "alpha");
        let beta = connect_participant(&sync.url, "beta");
        let alice = alpha.protocol_party("alice").unwrap().unwrap();
        let bob = beta.protocol_party("bob").unwrap().unwrap();
        let sync_id = connected_sync_id(&alpha);

        set_xray(&alpha, true);

        // Turn traffic control ON (scaling = 10000 so observer fanout delta is large and unmistakable).
        sync.set_traffic_control(10_000, 7, false);

        // Wait for alpha's topology tracker to observe the new TrafficControlParameters.
        let mut prep_single_total = 0u64;
        let single_cmd = create_cmd_body(&sync_id, &alice, &alice, "proto-single", "USD", "50.0");
        eventually("alpha observes traffic_control parameters", || {
            let (st, resp) = post(
                &alpha,
                "/v2/interactive-submission/prepare",
                single_cmd.clone(),
            );
            if st == 200 {
                let total = resp["costEstimation"]["totalTrafficCostEstimation"]
                    .as_u64()
                    .unwrap_or(0);
                if total > 0 {
                    prep_single_total = total;
                    return true;
                }
            }
            false
        });

        // 1. Single-participant create: prepare vs post-submit X-Ray.
        let (st, sub_single) = post(
            &alpha,
            "/v2/commands/submit-and-wait-for-transaction",
            json!({ "commands": single_cmd }),
        );
        assert_eq!(st, 200, "{sub_single}");
        let single_blob_len = sub_single["transaction"]["events"][0]["CreatedEvent"]
            ["createdEventBlob"]
            .as_str()
            .unwrap_or("")
            .len() as u64;
        let (_, traces) = get_xray_traces(&alpha);
        let tr_single = traces.last().unwrap();
        let xray_single_cost = tr_single["traffic_cost_bytes"].as_u64().unwrap();
        let xray_single_bytes = tr_single["sealed_envelope_bytes"].as_u64().unwrap();
        assert!(xray_single_cost > 0);
        assert!(xray_single_bytes > 0);
        assert_within_zstd_salt_bound("X-01 single", xray_single_cost, prep_single_total);
        assert_ne!(
            xray_single_cost, single_blob_len,
            "X-01 negative control: traffic_cost_bytes must not equal naive blob length"
        );

        // 2. 2-participant observer fanout (S-SIM-001 K-03 shape): prepare vs X-Ray + strict C-A6 monotonicity.
        let two_cmd = create_cmd_body(&sync_id, &alice, &bob, "proto-two", "USD", "50.0");
        let (st, prep_two) = post(
            &alpha,
            "/v2/interactive-submission/prepare",
            two_cmd.clone(),
        );
        assert_eq!(st, 200, "{prep_two}");
        let prep_two_total = prep_two["costEstimation"]["totalTrafficCostEstimation"]
            .as_u64()
            .unwrap();
        let (st, sub_two) = post(
            &alpha,
            "/v2/commands/submit-and-wait-for-transaction",
            json!({ "commands": two_cmd }),
        );
        assert_eq!(st, 200, "{sub_two}");
        let two_cid = sub_two["transaction"]["events"][0]["CreatedEvent"]["contractId"]
            .as_str()
            .unwrap()
            .to_string();
        let (_, traces) = get_xray_traces(&alpha);
        let tr_two = traces.last().unwrap();
        let xray_two_cost = tr_two["traffic_cost_bytes"].as_u64().unwrap();
        assert_within_zstd_salt_bound("X-01 2-participant", xray_two_cost, prep_two_total);
        assert!(
            xray_two_cost > xray_single_cost,
            "C-A6: 2-participant observer fanout ({xray_two_cost}) must strictly exceed 1-participant ({xray_single_cost})"
        );

        // 3. Consuming exercise creating 0 contracts (`σ_before` pre-commit trap!).
        let settle_cmd = exercise_settle_body(&sync_id, &alice, &two_cid, "proto-settle");
        let (st, prep_settle) = post(
            &alpha,
            "/v2/interactive-submission/prepare",
            settle_cmd.clone(),
        );
        assert_eq!(st, 200, "{prep_settle}");
        let prep_settle_total = prep_settle["costEstimation"]["totalTrafficCostEstimation"]
            .as_u64()
            .unwrap();
        assert!(prep_settle_total > 0);
        let (st, sub_settle) = post(&alpha, "/v2/commands/submit-and-wait", settle_cmd);
        assert_eq!(st, 200, "{sub_settle}");
        let (_, traces) = get_xray_traces(&alpha);
        let tr_settle = traces.last().unwrap();
        let xray_settle_bytes = tr_settle["sealed_envelope_bytes"].as_u64().unwrap();
        let xray_settle_cost = tr_settle["traffic_cost_bytes"].as_u64().unwrap();
        assert!(
            xray_settle_bytes > 0,
            "consuming exercise with 0 created contracts must have non-zero sealed_envelope_bytes"
        );
        assert!(
            xray_settle_cost > 0,
            "consuming exercise with τ ≠ ⊥ must have non-zero traffic_cost_bytes"
        );
        assert_within_zstd_salt_bound(
            "X-01 consuming exercise",
            xray_settle_cost,
            prep_settle_total,
        );

        // 4. free_confirmation_responses = true zeroes response share (C-A5).
        sync.set_traffic_control(10_000, 7, true);
        let free_cmd = create_cmd_body(&sync_id, &alice, &alice, "proto-free", "USD", "50.0");
        let mut prep_free_total = 0u64;
        eventually("alpha observes free_confirmation_responses = true", || {
            let (st, resp) = post(
                &alpha,
                "/v2/interactive-submission/prepare",
                free_cmd.clone(),
            );
            if st == 200 {
                let r =
                    resp["costEstimation"]["confirmationResponseTrafficCostEstimation"].as_u64();
                let t = resp["costEstimation"]["totalTrafficCostEstimation"]
                    .as_u64()
                    .unwrap_or(0);
                if r == Some(0) && t > 0 {
                    prep_free_total = t;
                    return true;
                }
            }
            false
        });
        let (st, sub_free) = post(&alpha, "/v2/commands/submit-and-wait", free_cmd);
        assert_eq!(st, 200, "{sub_free}");
        let (_, traces) = get_xray_traces(&alpha);
        let xray_free_cost = traces.last().unwrap()["traffic_cost_bytes"]
            .as_u64()
            .unwrap();
        assert_within_zstd_salt_bound("X-01 free responses", xray_free_cost, prep_free_total);
        assert!(
            xray_free_cost < xray_single_cost,
            "C-A5: free_confirmation_responses=true ({xray_free_cost}) must be strictly cheaper than paid ({xray_single_cost})"
        );
    }

    /// `X-03` & `X-04` in protocol mode: 10 disabled submissions => 0 calls; enabled secret create
    /// + exercise => 0 occurrences in `/_xray`.
    #[test]
    fn x03_and_x04_protocol_mode_disabled_zero_calls_and_secret_non_leakage() {
        let sync = LiveSynchronizer::start();
        let alpha = connect_participant(&sync.url, "alpha");
        let alice = alpha.protocol_party("alice").unwrap().unwrap();
        let sync_id = connected_sync_id(&alpha);

        assert!(!alpha.observability.is_wiretap_active());
        let before = alpha.observability.xray_cost_estimation_calls();
        for i in 0..10 {
            let (st, resp) = post(
                &alpha,
                "/v2/commands/submit-and-wait",
                create_cmd_body(
                    &sync_id,
                    &alice,
                    &alice,
                    &format!("proto-off-{i}"),
                    "USD",
                    "3.0",
                ),
            );
            assert_eq!(st, 200, "{resp}");
        }
        assert_eq!(
            alpha.observability.xray_cost_estimation_calls() - before,
            0,
            "X-03 protocol mode: 10 disabled submissions must incur 0 estimation calls"
        );

        set_xray(&alpha, true);
        let secret = format!("XRAY-SECRET-PROTO-{}", std::process::id());
        let (st, resp) = post(
            &alpha,
            "/v2/commands/submit-and-wait-for-transaction",
            json!({ "commands": create_cmd_body(&sync_id, &alice, &alice, "proto-sec", &secret, "8.0") }),
        );
        assert_eq!(st, 200, "{resp}");
        let cid = resp["transaction"]["events"][0]["CreatedEvent"]["contractId"]
            .as_str()
            .unwrap()
            .to_string();
        let (st, resp) = post(
            &alpha,
            "/v2/commands/submit-and-wait",
            exercise_settle_body(&sync_id, &alice, &cid, "proto-sec-settle"),
        );
        assert_eq!(st, 200, "{resp}");
        assert_eq!(alpha.observability.xray_cost_estimation_calls() - before, 2);

        let (raw_json, traces) = get_xray_traces(&alpha);
        assert_eq!(traces.len(), 2);
        assert!(
            !raw_json.contains(&secret),
            "X-04 protocol leak: {raw_json}"
        );
        assert!(
            !raw_json.contains("XRAY-SECRET"),
            "X-04 protocol prefix leak: {raw_json}"
        );
    }
}
