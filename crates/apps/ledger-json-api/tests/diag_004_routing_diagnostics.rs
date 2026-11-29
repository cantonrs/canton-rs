//! `S-DIAG-004` L2 integration and negative-control test suite for `POST /_diagnose/routing`.
//!
//! Covers:
//! - `DG4-01` + `INV-1` + `NC-DG4-01` + `NC-DG4-02`: live 3-participant sequencer topology (`bank` on p1 SUBMISSION,
//!   `beneficiary` on p2 SUBMISSION, `depositor` on p1 CONFIRMATION + p3 SUBMISSION) verifying official
//!   `/v2/commands/submit-and-wait` error is 1:1 unchanged while `POST /_diagnose/routing` decomposes
//!   `validSubmitters` vs `failingSubmitters`.
//! - `DG4-02` + `NC-DG4-03`: decentralized party (`threshold == 2`) yields `DECENTRALIZED_PARTY_CANNOT_SUBMIT`
//!   (gRPC 9, category 9) and `DECENTRALIZED_THRESHOLD_GT_1`, while mixing with another failure yields
//!   `NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT`.
//! - `DG4-03`: multi-synchronizer empty intersection (`syncA`: alice, `syncB`: bob) reports
//!   `NO_COMMON_SYNCHRONIZER_INTERSECTION` + per-party `admissibleSynchronizers` and respects
//!   `prescribedSynchronizerId`.
//! - `DG4-04`: unconverged `PartyToParticipant` proposal (live broadcast without counter-signature) reports
//!   `PENDING_TOPOLOGY_CONVERGENCE` with `pendingSerial` instead of collapsing to `UNKNOWN_PARTY`.
//! - `DG4-06` + `NC-DG4-04`: admin JWT auth gate (`401` unauthenticated, `403` non-admin user, `200` admin)
//!   with zero topology leak on denied requests.
//! - `INV-2`: strictly read-only across `ledger_end`, `updates`, `completions`, `dedup`, `FileStore` request log,
//!   and quiesced node state, with byte-for-byte deterministic JSON output.
#![allow(clippy::unwrap_used, reason = "integration test")]
#![cfg(feature = "protocol")]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use canton_participant::node::Node;
use canton_participant::routing::{CONFIRMATION, SUBMISSION};
use canton_participant::sequencer_connect::{AuthKey, SequencerConnect, Token};
use canton_participant::topology_wire::{self as tw, ParticipantIdentity, ALL_MEMBERS};
use ledger_json_api::auth::{sign_token, AuthConfig};
use ledger_json_api::protocol::NodeCommitter;
use ledger_json_api::service::{
    ApiError, ExecutionService, ProtocolCommitter, ProtocolRoutingView, TransactionCommit,
};
use ledger_json_api::{dispatch_request, HttpRequest};
use serde_json::{json, Value};

fn dar() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/target/sample-contract.dar")
}

struct LiveCluster {
    url: String,
    physical: String,
    sync_uid: String,
}

impl LiveCluster {
    fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address: SocketAddr = listener.local_addr().unwrap();
        drop(listener);
        let config = canton_sequencer_server::new_synchronizer_with_groups("diag4sync", "d4", 1);
        let served = config.clone();
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(canton_sequencer_server::serve(address, served))
                .unwrap();
        });
        for _ in 0..50 {
            if std::net::TcpStream::connect(address).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Self {
            url: format!("http://{address}"),
            physical: config.physical_synchronizer_id(),
            sync_uid: format!("{}::{}", config.name, config.namespace_fingerprint),
        }
    }

    fn open_participant(&self, name: &str) -> (Node, SequencerConnect, Token) {
        let identity = ParticipantIdentity::generate(name);
        let mut client = SequencerConnect::connect(&self.url).unwrap();
        client
            .register_onboarding(
                &identity.member(),
                &self.physical,
                identity.onboarding_transactions(&self.sync_uid),
            )
            .unwrap();
        let challenge = client.challenge(&identity.member(), &[37]).unwrap();
        let signature = identity
            .sequencer_auth_key
            .sign_bytes(&AuthKey::challenge_hash(&challenge.nonce, &self.physical).unwrap());
        let token = client
            .authenticate(&identity.member(), &challenge.nonce, signature)
            .unwrap();
        std::thread::sleep(Duration::from_millis(400));
        let setup = client
            .subscribe(
                &identity.member(),
                &self.physical,
                &token,
                Some(0),
                8,
                Duration::from_secs(5),
            )
            .unwrap();
        let cursor = canton_participant::sequencing_wire::decode_delivered(setup.last().unwrap())
            .unwrap()
            .timestamp_micros;
        let broadcast_client = SequencerConnect::connect(&self.url).unwrap();
        let node = Node::open(
            identity,
            client,
            token.clone(),
            &self.physical,
            &dar(),
            cursor,
        )
        .expect("open participant node");
        (node, broadcast_client, token)
    }

    fn broadcast_topology_tx(
        &self,
        sender: &ParticipantIdentity,
        client: &mut SequencerConnect,
        token: &Token,
        label: &str,
        tx: canton_proto::com::digitalasset::canton::protocol::v30::SignedTopologyTransaction,
    ) {
        let now_micros = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros() as i64;
        let request = canton_participant::sequencing_wire::submission_request_to_groups(
            &sender.member(),
            label,
            &[(
                vec![ALL_MEMBERS.to_string()],
                tw::topology_broadcast(&self.physical, &[tx]),
            )],
            now_micros + 60_000_000,
        );
        let signed = canton_participant::sequencing_wire::signed_submission_request(
            request,
            &sender.signing_key,
        );
        client
            .send_async(&sender.member(), &self.physical, token, signed)
            .expect("broadcast topology tx");
    }
}

fn post_json(
    svc: &ExecutionService,
    path: &str,
    body: Value,
    bearer: Option<&str>,
) -> (u16, Value, Vec<u8>) {
    let mut headers = std::collections::HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    if let Some(tok) = bearer {
        headers.insert("authorization".to_string(), format!("Bearer {tok}"));
    }
    let req = HttpRequest {
        method: "POST".into(),
        path: path.into(),
        query_params: Default::default(),
        headers,
        body: body.to_string().into_bytes(),
    };
    let resp = dispatch_request(svc, &req);
    let parsed: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
    (resp.status, parsed, resp.body)
}

fn wait_for_routing<F>(svc: &ExecutionService, body: Value, predicate: F) -> Value
where
    F: Fn(&Value) -> bool,
{
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut last = Value::Null;
    while std::time::Instant::now() < deadline {
        let (status, val, _) = post_json(svc, "/_diagnose/routing", body.clone(), None);
        if status == 200 && predicate(&val) {
            return val;
        }
        last = val;
        std::thread::sleep(Duration::from_millis(150));
    }
    panic!("timed out waiting for expected routing diagnosis; last={last}");
}

/// Static mock committer for multi-sync / threshold / pending edge-case L2 HTTP tests.
struct StaticRoutingCommitter {
    participant_id: String,
    views: Vec<ProtocolRoutingView>,
}

impl ProtocolCommitter for StaticRoutingCommitter {
    fn commit(&self, _commit: &TransactionCommit) -> Result<(), ApiError> {
        Err(ApiError::Ledger("read-only test committer".into()))
    }

    fn participant_id(&self) -> Option<String> {
        Some(self.participant_id.clone())
    }

    fn routing_views(&self) -> Option<Vec<ProtocolRoutingView>> {
        Some(self.views.clone())
    }
}

/// DG4-01, DG4-04, INV-1 (NC-DG4-01), NC-DG4-02, and INV-2 on a live 3-participant sequencer cluster.
#[test]
fn dg4_01_dg4_04_inv1_inv2_live_three_participant_cluster() {
    let cluster = LiveCluster::start();
    let (p1_node, _p1_bc, _p1_tok) = cluster.open_participant("p1");
    let (mut p2_node, _p2_bc, _p2_tok) = cluster.open_participant("p2");
    let (p3_node, mut p3_bc, p3_tok) = cluster.open_participant("p3");

    let p1_uid = p1_node.identity.uid();
    let p2_uid = p2_node.identity.uid();
    let p3_uid = p3_node.identity.uid();

    // p2 hosts `beneficiary` with SUBMISSION.
    let beneficiary = p2_node
        .host_party("beneficiary", Duration::from_secs(15))
        .expect("p2 hosts beneficiary");

    // p3 hosts `depositor` with SUBMISSION and p1 with CONFIRMATION (both signatures provided -> InForce).
    let depositor = p3_node.identity.party_id("depositor");
    let dep_proposal = p3_node.identity.shared_party_proposal("depositor", &p1_uid);
    let dep_p1_sig = p1_node
        .identity
        .namespace_key
        .sign_transaction(&dep_proposal.transaction);
    let mut dep_sigs = dep_proposal.signatures.clone();
    dep_sigs.push(dep_p1_sig);
    let dep_full = tw::signed(dep_proposal.transaction, dep_sigs);
    cluster.broadcast_topology_tx(&p3_node.identity, &mut p3_bc, &p3_tok, "dep-full", dep_full);

    // Attach p1 to ExecutionService with a durable FileLog to verify INV-2 (zero request-log writes).
    let tmp = tempfile::tempdir().unwrap();
    let log_path = tmp.path().join("requests.log");
    let svc = ExecutionService::new();
    svc.load_dar(&dar()).expect("load sample dar");
    svc.attach_store(Box::new(
        ledger_json_api::store::FileLog::open(&log_path).unwrap(),
    ))
    .unwrap();

    let committer = Arc::new(NodeCommitter::new(
        p1_node,
        "sample-contract",
        Duration::from_secs(20),
    ));
    svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    // p1 hosts `bank` with SUBMISSION via the live protocol committer.
    let bank = svc.protocol_party("bank").unwrap().unwrap();

    // Wait until p1's topology tracker has observed both `beneficiary` (on p2) and `depositor` (p1 CONFIRMATION + p3 SUBMISSION).
    let diag = wait_for_routing(
        &svc,
        json!({ "actAs": [&bank, &beneficiary, &depositor] }),
        |val| {
            let failing = val["routing"]["failingSubmitters"].as_array();
            failing.is_some_and(|arr| {
                arr.len() == 2
                    && arr.iter().any(|f| {
                        f["party"] == beneficiary && f["reason"] == "HOSTED_ON_OTHER_PARTICIPANT"
                    })
                    && arr.iter().any(|f| {
                        f["party"] == depositor && f["reason"] == "INSUFFICIENT_PERMISSION"
                    })
            })
        },
    );

    // DG4-01 assertions: exact JSON schema & NC-DG4-02 (valid `bank` never classified as failing).
    let r = &diag["routing"];
    assert_eq!(r["routable"], false);
    assert_eq!(
        r["officialErrorCode"],
        "NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT"
    );
    assert_eq!(r["officialGrpcCode"], 5);
    assert_eq!(r["officialErrorCategory"], 11);
    assert_eq!(r["localParticipantId"], format!("PAR::{p1_uid}"));
    assert_eq!(r["connectedSynchronizers"], json!([cluster.physical]));
    assert_eq!(r["commonAdmissibleSynchronizers"], json!([]));
    assert_eq!(r["validSubmitters"], json!([bank]));

    let failing = r["failingSubmitters"].as_array().unwrap();
    let ben_entry = failing
        .iter()
        .find(|f| f["party"] == beneficiary)
        .expect("beneficiary failing entry");
    assert_eq!(ben_entry["reason"], "HOSTED_ON_OTHER_PARTICIPANT");
    assert_eq!(ben_entry["localPermission"], Value::Null);
    assert_eq!(ben_entry["threshold"], 1);
    assert_eq!(
        ben_entry["hostedBy"],
        json!([{ "participantId": format!("PAR::{p2_uid}"), "permission": "SUBMISSION" }])
    );
    assert_eq!(ben_entry["synchronizerId"], cluster.physical);

    let dep_entry = failing
        .iter()
        .find(|f| f["party"] == depositor)
        .expect("depositor failing entry");
    assert_eq!(dep_entry["reason"], "INSUFFICIENT_PERMISSION");
    assert_eq!(dep_entry["localPermission"], "CONFIRMATION");
    assert_eq!(dep_entry["threshold"], 1);
    let dep_hosts = dep_entry["hostedBy"].as_array().unwrap();
    assert_eq!(dep_hosts.len(), 2);
    assert!(dep_hosts.contains(&json!({
        "participantId": format!("PAR::{p1_uid}"),
        "permission": "CONFIRMATION"
    })));
    assert!(dep_hosts.contains(&json!({
        "participantId": format!("PAR::{p3_uid}"),
        "permission": "SUBMISSION"
    })));
    assert!(!r["remediationHints"].as_array().unwrap().is_empty());

    // INV-1 / NC-DG4-01: official `/v2/commands/submit-and-wait` error must remain 1:1 Canton 3.7.2 unchanged!
    let (submit_status, submit_err, _) = post_json(
        &svc,
        "/v2/commands/submit-and-wait",
        json!({
            "commands": [{
                "CreateCommand": {
                    "templateId": "#sample-contract:AssetHolding:AssetHolding",
                    "createArguments": {
                        "bank": &bank,
                        "owner": &beneficiary,
                        "auditor": &depositor,
                        "assetSymbol": "USD",
                        "amount": "10.0"
                    }
                }
            }],
            "userId": "u-dg4",
            "commandId": "dg4-inv1-check",
            "actAs": [&bank, &beneficiary, &depositor]
        }),
        None,
    );
    assert_eq!(submit_status, 404, "{submit_err}");
    assert_eq!(
        submit_err["code"],
        "NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT"
    );
    assert_eq!(submit_err["grpcCodeValue"], 5);
    assert_eq!(submit_err["errorCategory"], 11);
    assert_eq!(
        submit_err["cause"],
        "Not connected to a synchronizer on which this participant can submit for all submitters"
    );
    assert!(
        submit_err.get("routing").is_none() && submit_err.get("failingSubmitters").is_none(),
        "official /v2 error must never be polluted with diagnostic fields: {submit_err}"
    );

    // DG4-04: broadcast an unconverged proposal for `joining` (signed only by p3, missing p1 counter-signature).
    let joining = p3_node.identity.party_id("joining");
    let joining_proposal = p3_node.identity.shared_party_proposal("joining", &p1_uid);
    cluster.broadcast_topology_tx(
        &p3_node.identity,
        &mut p3_bc,
        &p3_tok,
        "joining-proposal-only",
        joining_proposal,
    );

    let pending_diag = wait_for_routing(&svc, json!({ "actAs": [&bank, &joining] }), |val| {
        val["routing"]["failingSubmitters"]
            .as_array()
            .is_some_and(|arr| {
                arr.iter()
                    .any(|f| f["party"] == joining && f["reason"] == "PENDING_TOPOLOGY_CONVERGENCE")
            })
    });
    let pending_entry = pending_diag["routing"]["failingSubmitters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["party"] == joining)
        .unwrap();
    assert_eq!(pending_entry["reason"], "PENDING_TOPOLOGY_CONVERGENCE");
    assert_eq!(pending_entry["pendingSerial"], 1);
    assert_eq!(pending_diag["routing"]["validSubmitters"], json!([bank]));

    // INV-2: verify zero ledger/store mutations across 10 calls (including while quiesced) & byte determinism.
    let get_ledger_end = |s: &ExecutionService| -> u64 {
        let req = HttpRequest {
            method: "GET".into(),
            path: "/v2/state/ledger-end".into(),
            query_params: Default::default(),
            headers: Default::default(),
            body: Vec::new(),
        };
        let resp = dispatch_request(s, &req);
        assert_eq!(resp.status, 200);
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        v["offset"].as_u64().unwrap()
    };
    let ledger_end_before = get_ledger_end(&svc);
    let dedup_before = svc.v2_state().dedup_entry_count();
    let log_len_before = std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);

    svc.set_quiesced(true);
    let mut first_raw: Option<Vec<u8>> = None;
    for _ in 0..10 {
        let (st, _, raw) = post_json(
            &svc,
            "/_diagnose/routing",
            json!({ "actAs": [&bank, &beneficiary, &depositor] }),
            None,
        );
        assert_eq!(
            st, 200,
            "read-only diagnostics must succeed even while quiesced"
        );
        match &first_raw {
            None => first_raw = Some(raw),
            Some(expected) => assert_eq!(&raw, expected, "diagnostic JSON must be deterministic"),
        }
    }
    svc.set_quiesced(false);

    assert_eq!(get_ledger_end(&svc), ledger_end_before);
    assert_eq!(svc.v2_state().dedup_entry_count(), dedup_before);
    assert_eq!(
        std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0),
        log_len_before,
        "POST /_diagnose/routing must NEVER append to RequestStore log (INV-2)"
    );
}

/// DG4-02 & NC-DG4-03: decentralized party (threshold > 1) diagnosis and error-code precedence.
#[test]
fn dg4_02_decentralized_party_and_precedence() {
    let mut hosting = BTreeMap::new();
    hosting.insert(
        "own::1220a".to_string(),
        (1, vec![("p1::1220p1".to_string(), SUBMISSION)]),
    );
    hosting.insert(
        "decentralized::1220d".to_string(),
        (
            2,
            vec![
                ("p1::1220p1".to_string(), SUBMISSION),
                ("p2::1220p2".to_string(), CONFIRMATION),
            ],
        ),
    );
    hosting.insert(
        "remote::1220r".to_string(),
        (1, vec![("p2::1220p2".to_string(), SUBMISSION)]),
    );

    let svc = ExecutionService::new();
    svc.set_committer(Arc::new(StaticRoutingCommitter {
        participant_id: "p1::1220p1".to_string(),
        views: vec![ProtocolRoutingView {
            synchronizer_id: "syncA::1220s1::37-0".to_string(),
            hosting,
            pending_serials: BTreeMap::new(),
        }],
    }));

    // Decentralized party alone (+ valid party) -> DECENTRALIZED_PARTY_CANNOT_SUBMIT (9, 9).
    let (st, body, _) = post_json(
        &svc,
        "/_diagnose/routing",
        json!({ "actAs": ["own::1220a", "decentralized::1220d"] }),
        None,
    );
    assert_eq!(st, 200, "{body}");
    let r = &body["routing"];
    assert_eq!(r["routable"], false);
    assert_eq!(r["officialErrorCode"], "DECENTRALIZED_PARTY_CANNOT_SUBMIT");
    assert_eq!(r["officialGrpcCode"], 9);
    assert_eq!(r["officialErrorCategory"], 9);
    assert_eq!(r["validSubmitters"], json!(["own::1220a"]));
    assert_eq!(
        r["failingSubmitters"][0]["reason"],
        "DECENTRALIZED_THRESHOLD_GT_1"
    );
    assert_eq!(r["failingSubmitters"][0]["threshold"], 2);

    // Mixed decentralized + hosted elsewhere -> NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT (5, 11).
    let (st2, body2, _) = post_json(
        &svc,
        "/_diagnose/routing",
        json!({ "actAs": ["decentralized::1220d", "remote::1220r"] }),
        None,
    );
    assert_eq!(st2, 200, "{body2}");
    assert_eq!(
        body2["routing"]["officialErrorCode"],
        "NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT"
    );
    assert_eq!(body2["routing"]["officialGrpcCode"], 5);
    assert_eq!(body2["routing"]["officialErrorCategory"], 11);
}

/// DG4-03: multi-synchronizer empty intersection & `prescribedSynchronizerId` filtering.
#[test]
fn dg4_03_multi_synchronizer_intersection_and_prescribed_filter() {
    let mut sync_a_hosts = BTreeMap::new();
    sync_a_hosts.insert(
        "alice::1220a".to_string(),
        (1, vec![("p1::1220p1".to_string(), SUBMISSION)]),
    );
    let mut sync_b_hosts = BTreeMap::new();
    sync_b_hosts.insert(
        "bob::1220b".to_string(),
        (1, vec![("p1::1220p1".to_string(), SUBMISSION)]),
    );

    let svc = ExecutionService::new();
    svc.set_committer(Arc::new(StaticRoutingCommitter {
        participant_id: "p1::1220p1".to_string(),
        views: vec![
            ProtocolRoutingView {
                synchronizer_id: "syncB::1220sb::37-0".to_string(),
                hosting: sync_b_hosts,
                pending_serials: BTreeMap::new(),
            },
            ProtocolRoutingView {
                synchronizer_id: "syncA::1220sa::37-0".to_string(),
                hosting: sync_a_hosts,
                pending_serials: BTreeMap::new(),
            },
        ],
    }));

    // Empty intersection across syncA and syncB.
    let (st, body, _) = post_json(
        &svc,
        "/_diagnose/routing",
        json!({ "actAs": ["alice::1220a", "bob::1220b"] }),
        None,
    );
    assert_eq!(st, 200, "{body}");
    let r = &body["routing"];
    assert_eq!(r["routable"], false);
    assert_eq!(
        r["connectedSynchronizers"],
        json!(["syncA::1220sa::37-0", "syncB::1220sb::37-0"])
    );
    assert_eq!(r["commonAdmissibleSynchronizers"], json!([]));
    let failing = r["failingSubmitters"].as_array().unwrap();
    assert_eq!(failing.len(), 2);
    assert_eq!(failing[0]["party"], "alice::1220a");
    assert_eq!(failing[0]["reason"], "NO_COMMON_SYNCHRONIZER_INTERSECTION");
    assert_eq!(
        failing[0]["admissibleSynchronizers"],
        json!(["syncA::1220sa::37-0"])
    );
    assert_eq!(failing[1]["party"], "bob::1220b");
    assert_eq!(failing[1]["reason"], "NO_COMMON_SYNCHRONIZER_INTERSECTION");
    assert_eq!(
        failing[1]["admissibleSynchronizers"],
        json!(["syncB::1220sb::37-0"])
    );

    // Prescribed logical synchronizer ID selects matching physical synchronizer (`alice` routable on syncA).
    let (st_ok, body_ok, _) = post_json(
        &svc,
        "/_diagnose/routing",
        json!({
            "actAs": ["alice::1220a"],
            "prescribedSynchronizerId": "syncA::1220sa"
        }),
        None,
    );
    assert_eq!(st_ok, 200, "{body_ok}");
    assert_eq!(body_ok["routing"]["routable"], true);
    assert_eq!(
        body_ok["routing"]["commonAdmissibleSynchronizers"],
        json!(["syncA::1220sa::37-0"])
    );
}

/// DG4-06 & NC-DG4-04: admin JWT auth enforcement (401 unauthenticated, 403 non-admin, 200 admin)
/// and strict input validation (400 on empty `actAs`).
#[test]
fn dg4_06_admin_jwt_protection_and_input_validation() {
    let svc = ExecutionService::new();
    let mut cfg = AuthConfig::hmac("diag4-secret");
    cfg.max_lifetime_secs = i64::MAX / 4;
    svc.set_auth(cfg);

    let admin_tok = sign_token(
        "diag4-secret",
        &json!({ "sub": "participant_admin", "scope": "daml_ledger_api", "exp": 4102444800i64 }),
    );
    let user_tok = sign_token(
        "diag4-secret",
        &json!({ "sub": "regular-user", "scope": "daml_ledger_api", "exp": 4102444800i64 }),
    );

    // Provision non-admin user.
    let (st_user, user_resp, _) = post_json(
        &svc,
        "/v2/users",
        json!({ "user": { "id": "regular-user", "primaryParty": "" }, "rights": [] }),
        Some(&admin_tok),
    );
    assert_eq!(st_user, 200, "{user_resp}");

    // Allocate a local party via admin API so the non-protocol V2State has a real party.
    let (st_party, party_resp, _) = post_json(
        &svc,
        "/v2/parties",
        json!({ "partyIdHint": "secret-party" }),
        Some(&admin_tok),
    );
    assert_eq!(st_party, 200, "{party_resp}");
    let party_id = party_resp["partyDetails"]["party"]
        .as_str()
        .unwrap()
        .to_string();

    let payload = json!({ "actAs": [&party_id] });

    // Missing token -> 401 with zero topology details leaked.
    let (st_unauth, body_unauth, raw_unauth) =
        post_json(&svc, "/_diagnose/routing", payload.clone(), None);
    assert_eq!(st_unauth, 401, "{body_unauth}");
    assert_eq!(body_unauth["code"], "NA");
    let raw_unauth_str = String::from_utf8_lossy(&raw_unauth);
    assert!(!raw_unauth_str.contains(&party_id));
    assert!(!raw_unauth_str.contains("localParticipantId"));

    // Non-admin user token -> 403 with zero topology details leaked.
    let (st_forbid, body_forbid, raw_forbid) =
        post_json(&svc, "/_diagnose/routing", payload.clone(), Some(&user_tok));
    assert_eq!(st_forbid, 403, "{body_forbid}");
    assert_eq!(body_forbid["code"], "NA");
    let raw_forbid_str = String::from_utf8_lossy(&raw_forbid);
    assert!(!raw_forbid_str.contains(&party_id));
    assert!(!raw_forbid_str.contains("localParticipantId"));

    // Admin token -> 200 with routable: true.
    let (st_admin, body_admin, _) =
        post_json(&svc, "/_diagnose/routing", payload, Some(&admin_tok));
    assert_eq!(st_admin, 200, "{body_admin}");
    assert_eq!(body_admin["routing"]["routable"], true);
    assert_eq!(body_admin["routing"]["validSubmitters"], json!([party_id]));

    // Empty actAs -> 400 Bad Request (even for admin).
    let (st_empty, _, _) = post_json(
        &svc,
        "/_diagnose/routing",
        json!({ "actAs": [] }),
        Some(&admin_tok),
    );
    assert_eq!(st_empty, 400);
}
