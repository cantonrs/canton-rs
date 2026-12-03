//! U-75 (`M-021`) Slice C Part 2 integration tests:
//! - G2: `GetUpdates` / `/v2/updates` / `/v2/updates/flats` / `/v2/updates/update-by-offset` / WebSocket `/v2/updates/flats`
//!   emitting runtime `TopologyTransaction` updates (`Added`, `Changed`, `Revoked`, `Onboarding`, implicit `protocol_party`,
//!   implicit `PAR::` admin party, and remote participant authorizations) with synchronizer `recordTime == effectiveTime`
//!   and zero emissions for proposals / `Nominated` / `Freezing`.
//! - G9: `POST /v2/parties` completing only after runtime-indexed `(party, local_uid, Added)` (1 update, never 2).
//! - Crash/restart replay idempotency across `updates.journal` + `applied.journal`, fail-closed journal errors, and auth 403.
#![cfg(feature = "protocol")]
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::{BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use canton_participant::node::Node;
use canton_participant::sequencer_connect::{AuthKey, SequencerConnect, Token};
use canton_participant::sequencing_wire::{
    signed_submission_request, submission_request_to_groups,
};
use canton_participant::topology_wire::{self as tw, ParticipantIdentity};
use canton_proto::com::digitalasset::canton::protocol::v30::SignedTopologyTransaction;
use canton_proto::com::digitalasset::canton::protocol::v31::{
    party_to_participant::HostingParticipant, topology_mapping::Mapping, PartyToParticipant,
    TopologyMapping, TopologyTransaction,
};
use ledger_json_api::admin_state::{authorize_party_to_participant_spec, PartyAuthorizeSpec};
use ledger_json_api::auth::sign_token;
use ledger_json_api::http::start_test_server;
use ledger_json_api::protocol::NodeCommitter;
use ledger_json_api::service::ExecutionService;
use ledger_json_api::{dispatch_request, AuthConfig, HttpRequest};
use prost::Message as _;
use serde_json::{json, Value as Json};

fn dar() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/target/sample-contract.dar")
}

fn temp_dir(label: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "oltenrs_u75_topo_updates_{label}_{}_{}_{}",
        std::process::id(),
        seq,
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn synchronizer() -> (String, String, String) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let config = canton_sequencer_server::new_synchronizer_with_groups("testsync", "ts1", 1);
    let physical = config.physical_synchronizer_id();
    let sync_uid = format!("{}::{}", config.name, config.namespace_fingerprint);
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(canton_sequencer_server::serve(address, config))
            .unwrap();
    });
    for _ in 0..50 {
        if TcpStream::connect(address).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    (format!("http://{address}"), physical, sync_uid)
}

fn open_participant(
    url: &str,
    physical: &str,
    sync_uid: &str,
    name: &str,
) -> (Node, SequencerConnect, Token, String) {
    let identity = ParticipantIdentity::generate(name);
    let uid = identity.uid();
    let mut client = SequencerConnect::connect(url).unwrap();
    client
        .register_onboarding(
            &identity.member(),
            physical,
            identity.onboarding_transactions(sync_uid),
        )
        .unwrap();
    let challenge = client.challenge(&identity.member(), &[37]).unwrap();
    let signature = identity
        .sequencer_auth_key
        .sign_bytes(&AuthKey::challenge_hash(&challenge.nonce, physical).unwrap());
    let token = client
        .authenticate(&identity.member(), &challenge.nonce, signature)
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let setup = client
        .subscribe(
            &identity.member(),
            physical,
            &token,
            Some(0),
            8,
            Duration::from_secs(5),
        )
        .unwrap();
    let cursor = canton_participant::sequencing_wire::decode_delivered(setup.last().unwrap())
        .unwrap()
        .timestamp_micros;
    let broadcast_client = SequencerConnect::connect(url).unwrap();
    let node = Node::open(identity, client, token.clone(), physical, &dar(), cursor)
        .expect("open participant node");
    (node, broadcast_client, token, uid)
}

fn attach_service(node: Node) -> Arc<ExecutionService> {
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

fn call(
    svc: &ExecutionService,
    method: &str,
    path: &str,
    body: Option<Json>,
    bearer: Option<&str>,
) -> (u16, Json) {
    let mut headers = HashMap::new();
    if let Some(tok) = bearer {
        headers.insert("authorization".to_string(), format!("Bearer {tok}"));
    }
    let bytes = match body {
        Some(v) => {
            headers.insert("content-type".to_string(), "application/json".to_string());
            serde_json::to_vec(&v).unwrap()
        }
        None => Vec::new(),
    };
    let resp = dispatch_request(
        svc,
        &HttpRequest {
            method: method.to_string(),
            path: path.to_string(),
            query_params: HashMap::new(),
            headers,
            body: bytes,
        },
    );
    let parsed = serde_json::from_slice(&resp.body)
        .unwrap_or_else(|_| json!({ "_text": String::from_utf8_lossy(&resp.body) }));
    (resp.status, parsed)
}

fn query_topology_updates(
    svc: &ExecutionService,
    path: &str,
    begin_exclusive: u64,
    end_inclusive: Option<u64>,
    parties: Vec<&str>,
) -> Vec<Json> {
    let mut req = json!({
        "beginExclusive": begin_exclusive,
        "updateFormat": {
            "includeTopologyEvents": {
                "includeParticipantAuthorizationEvents": {
                    "parties": parties,
                }
            }
        }
    });
    if let Some(end) = end_inclusive {
        req["endInclusive"] = json!(end);
    }
    let (st, resp) = call(svc, "POST", path, Some(req), None);
    assert_eq!(st, 200, "{path} returned {st}: {resp}");
    resp.as_array()
        .unwrap()
        .iter()
        .filter_map(|u| u.pointer("/update/TopologyTransaction/value").cloned())
        .collect()
}

fn find_party_events<'a>(updates: &'a [Json], party: &str) -> Vec<(&'a Json, &'a Json)> {
    let mut out = Vec::new();
    for tx in updates {
        for ev in tx["events"].as_array().unwrap() {
            let map = ev["event"].as_object().unwrap();
            let (_, wrapper) = map.iter().next().unwrap();
            if wrapper["value"]["partyId"].as_str() == Some(party) {
                out.push((tx, ev));
            }
        }
    }
    out
}

fn eventually(what: &str, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !ok() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn send_ws_masked_text(stream: &mut TcpStream, msg: &str) {
    let payload = msg.as_bytes();
    let mut frame = vec![0x81u8];
    let len = payload.len();
    if len < 126 {
        frame.push(0x80 | (len as u8));
    } else {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    }
    let mask = [0x11u8, 0x22, 0x33, 0x44];
    frame.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    stream.write_all(&frame).unwrap();
    stream.flush().unwrap();
}

fn read_ws_frame(reader: &mut BufReader<TcpStream>) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 2];
    reader.read_exact(&mut hdr).unwrap();
    let opcode = hdr[0] & 0x0f;
    let len7 = (hdr[1] & 0x7f) as u64;
    let len = match len7 {
        126 => {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext).unwrap();
            u16::from_be_bytes(ext) as usize
        }
        127 => {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext).unwrap();
            u64::from_be_bytes(ext) as usize
        }
        n => n as usize,
    };
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).unwrap();
    }
    (opcode, payload)
}

fn signed_v31_ptp(
    operation: i32,
    serial: u32,
    party: &str,
    hosts: &[(&str, i32, i32)],
    signers: &[&ParticipantIdentity],
    proposal: bool,
) -> SignedTopologyTransaction {
    let tx = TopologyTransaction {
        operation,
        serial,
        mapping: Some(TopologyMapping {
            mapping: Some(Mapping::PartyToParticipant(PartyToParticipant {
                party: party.to_string(),
                threshold: 1,
                participants: hosts
                    .iter()
                    .map(|(uid, permission, state)| HostingParticipant {
                        participant_uid: (*uid).to_string(),
                        permission: *permission,
                        state: *state,
                    })
                    .collect(),
                party_signing_keys: None,
            })),
        }),
    };
    let mut raw = Vec::new();
    tx.encode(&mut raw).unwrap();
    let buf = tw::versioned(raw, tw::TOPOLOGY_TRANSACTION_VERSION);
    let sigs = signers
        .iter()
        .map(|s| s.namespace_key.sign_transaction(&buf))
        .collect();
    if proposal {
        tw::signed_proposal(buf, sigs)
    } else {
        tw::signed(buf, sigs)
    }
}

fn signed_submission_for_tx(
    sender_member: &str,
    signing_key: &tw::Ed25519Key,
    physical: &str,
    msg_id: &str,
    tx: SignedTopologyTransaction,
) -> Vec<u8> {
    let now_micros = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    signed_submission_request(
        submission_request_to_groups(
            sender_member,
            msg_id,
            &[(
                vec![tw::ALL_MEMBERS.to_string()],
                tw::topology_broadcast(physical, &[tx]),
            )],
            now_micros + 60_000_000,
        ),
        signing_key,
    )
}

#[test]
fn l1_two_participants_allocate_party_implicit_admin_and_remote_events() {
    let (url, physical, sync_uid) = synchronizer();
    let (alpha_node, _alpha_bc, _alpha_tok, _alpha_uid) =
        open_participant(&url, &physical, &sync_uid, "alpha");
    // Attach alpha BEFORE beta joins so alpha's live sequencer stream observes beta's onboarding (PAR::beta).
    let alpha = attach_service(alpha_node);

    let (beta_node, _beta_bc, _beta_tok, beta_uid) =
        open_participant(&url, &physical, &sync_uid, "beta");
    let beta = attach_service(beta_node);

    // 1. Implicit PAR:: admin party when beta joins must emit ParticipantAuthorizationAdded on alpha.
    eventually(
        "alpha did not emit PAR::beta admin party authorization update when beta joined",
        || {
            let ups = query_topology_updates(&alpha, "/v2/updates", 0, None, vec![]);
            !find_party_events(&ups, &beta_uid).is_empty()
        },
    );

    // 2. G9: beta allocates bob via POST /v2/parties -> beta MUST already have bob's single
    //    TopologyTransaction indexed the instant POST /v2/parties returns 200 (no polling).
    let beta_before = beta.v2_ledger_end();
    let (st, bob_resp) = call(
        &beta,
        "POST",
        "/v2/parties",
        Some(json!({ "partyIdHint": "bob" })),
        None,
    );
    assert_eq!(st, 200, "allocate bob: {bob_resp}");
    let bob = bob_resp["partyDetails"]["party"]
        .as_str()
        .unwrap()
        .to_string();
    let beta_after = beta.v2_ledger_end();
    assert!(
        beta_after > beta_before,
        "ledger_end must advance after AllocateParty completes"
    );

    let beta_bob_ups = query_topology_updates(
        &beta,
        "/v2/updates",
        beta_before,
        Some(beta_after),
        vec![&bob],
    );
    let beta_bob_events = find_party_events(&beta_bob_ups, &bob);
    assert_eq!(
        beta_bob_events.len(),
        1,
        "G9: POST /v2/parties must emit EXACTLY 1 TopologyTransaction event for {bob} (not 2): {beta_bob_ups:?}"
    );
    let (beta_bob_tx, beta_bob_ev) = beta_bob_events[0];
    let beta_added = &beta_bob_ev["event"]["ParticipantAuthorizationAdded"]["value"];
    assert_eq!(beta_added["partyId"], bob);
    assert_eq!(beta_added["participantId"], beta_uid);
    assert_eq!(
        beta_added["participantPermission"],
        "PARTICIPANT_PERMISSION_SUBMISSION"
    );
    let expected_record_time = beta_bob_tx["recordTime"].as_str().unwrap().to_string();
    assert!(!expected_record_time.is_empty());

    // 3. Remote participant alpha receives bob's ParticipantAuthorizationAdded in /v2/updates,
    //    /v2/updates/flats, and /v2/updates/update-by-offset with the exact same synchronizer recordTime!
    eventually(
        "alpha did not emit remote TopologyTransaction for bob",
        || {
            let ups = query_topology_updates(&alpha, "/v2/updates", 0, None, vec![&bob]);
            find_party_events(&ups, &bob).len() == 1
        },
    );
    let alpha_bob_ups = query_topology_updates(&alpha, "/v2/updates/flats", 0, None, vec![&bob]);
    let alpha_bob_events = find_party_events(&alpha_bob_ups, &bob);
    assert_eq!(alpha_bob_events.len(), 1);
    let (alpha_bob_tx, alpha_bob_ev) = alpha_bob_events[0];
    assert_eq!(
        alpha_bob_tx["recordTime"].as_str().unwrap(),
        expected_record_time,
        "alpha and beta must report identical synchronizer effective time as recordTime"
    );
    assert_eq!(
        alpha_bob_ev["event"]["ParticipantAuthorizationAdded"]["value"]["participantId"],
        beta_uid
    );
    let alpha_bob_offset = alpha_bob_tx["offset"].as_u64().unwrap();
    let (st_by_off, by_off) = call(
        &alpha,
        "POST",
        "/v2/updates/update-by-offset",
        Some(json!({
            "offset": alpha_bob_offset,
            "updateFormat": {
                "includeTopologyEvents": {
                    "includeParticipantAuthorizationEvents": { "parties": [&bob] }
                }
            }
        })),
        None,
    );
    assert_eq!(st_by_off, 200, "update-by-offset: {by_off}");
    assert_eq!(
        by_off["update"]["TopologyTransaction"]["value"]["recordTime"],
        expected_record_time
    );

    // 4. Implicit protocol_party (no HTTP /v2/parties call) emits ParticipantAuthorizationAdded on BOTH nodes.
    let charlie = alpha.protocol_party("charlie").unwrap().unwrap();
    eventually(
        "alpha and beta did not emit implicit protocol_party charlie update",
        || {
            let a = query_topology_updates(&alpha, "/v2/updates", 0, None, vec![&charlie]);
            let b = query_topology_updates(&beta, "/v2/updates", 0, None, vec![&charlie]);
            find_party_events(&a, &charlie).len() == 1 && find_party_events(&b, &charlie).len() == 1
        },
    );

    // 5. AdminService authorize_party_to_participant_spec in protocol mode must ALSO emit 1 (not 2).
    let (dave, _) = authorize_party_to_participant_spec(
        &beta,
        PartyAuthorizeSpec {
            party: "dave",
            participants: Vec::new(),
            threshold: 1,
            serial: 1,
            operation: 1,
            signed_by: Vec::new(),
            must_fully_authorize: false,
            apply_to_synchronizer: true,
            synchronizer_id: None,
        },
    )
    .expect("admin authorize dave");
    let beta_dave_ups = query_topology_updates(&beta, "/v2/updates", 0, None, vec![&dave]);
    assert_eq!(
        find_party_events(&beta_dave_ups, &dave).len(),
        1,
        "AdminService party authorization in protocol mode must emit exactly 1 TopologyTransaction: {beta_dave_ups:?}"
    );

    // 6. WebSocket /v2/updates/flats live-tail streams new runtime TopologyTransaction events.
    let (ws_port, ws_shutdown) = start_test_server(Arc::clone(&alpha));
    let mut ws = TcpStream::connect(("127.0.0.1", ws_port)).unwrap();
    ws.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(
        ws,
        "GET /v2/updates/flats HTTP/1.1\r\nHost: 127.0.0.1:{ws_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    .unwrap();
    let mut reader = BufReader::new(ws.try_clone().unwrap());
    let mut line = String::new();
    loop {
        line.clear();
        reader.read_line(&mut line).unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
    }
    let start_offset = alpha.v2_ledger_end();
    send_ws_masked_text(
        &mut ws,
        &json!({
            "beginExclusive": start_offset,
            "updateFormat": {
                "includeTopologyEvents": {
                    "includeParticipantAuthorizationEvents": { "parties": [] }
                }
            }
        })
        .to_string(),
    );
    let (st_eve, eve_resp) = call(
        &beta,
        "POST",
        "/v2/parties",
        Some(json!({ "partyIdHint": "eve-ws" })),
        None,
    );
    assert_eq!(st_eve, 200);
    let eve = eve_resp["partyDetails"]["party"]
        .as_str()
        .unwrap()
        .to_string();

    let mut got_eve = false;
    let ws_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < ws_deadline {
        let (op, payload) = read_ws_frame(&mut reader);
        if op == 1 {
            let msg: Json = serde_json::from_slice(&payload).unwrap();
            if let Some(tx) = msg.pointer("/update/TopologyTransaction/value") {
                if !find_party_events(std::slice::from_ref(tx), &eve).is_empty() {
                    got_eve = true;
                    break;
                }
            }
        }
    }
    ws_shutdown.store(true, Ordering::SeqCst);
    assert!(
        got_eve,
        "WebSocket /v2/updates/flats must stream runtime TopologyTransaction for {eve}"
    );
}

#[test]
fn l1_runtime_topology_transitions_changed_onboarding_revoked_and_proposal_exclusion() {
    let (url, physical, sync_uid) = synchronizer();
    let (alpha_node, mut alpha_bc, alpha_tok, alpha_uid) =
        open_participant(&url, &physical, &sync_uid, "alpha");
    let (beta_node, mut beta_bc, beta_tok, beta_uid) =
        open_participant(&url, &physical, &sync_uid, "beta");

    let alpha_member = alpha_node.identity.member();
    let beta_member = beta_node.identity.member();
    let trans_party = beta_node.identity.party_id("trans");
    let proposal_only_party = beta_node.identity.party_id("prop-only");
    let nonhost_party = beta_node.identity.party_id("nonhost");

    let unilateral_req = signed_submission_for_tx(
        &beta_member,
        &beta_node.identity.signing_key,
        &physical,
        "u75-unilateral-proposal",
        signed_v31_ptp(
            1,
            1,
            &proposal_only_party,
            &[(&beta_uid, 1, 4), (&alpha_uid, 2, 4)],
            &[&beta_node.identity],
            true,
        ),
    );
    let nominated_req = signed_submission_for_tx(
        &beta_member,
        &beta_node.identity.signing_key,
        &physical,
        "u75-nominated",
        signed_v31_ptp(
            1,
            1,
            &nonhost_party,
            &[(&beta_uid, 1, 1)],
            &[&beta_node.identity],
            false,
        ),
    );
    let freezing_req = signed_submission_for_tx(
        &beta_member,
        &beta_node.identity.signing_key,
        &physical,
        "u75-freezing",
        signed_v31_ptp(
            1,
            2,
            &nonhost_party,
            &[(&beta_uid, 1, 2)],
            &[&beta_node.identity],
            false,
        ),
    );
    let onboard_req = signed_submission_for_tx(
        &beta_member,
        &beta_node.identity.signing_key,
        &physical,
        "u75-onboarding",
        signed_v31_ptp(
            1,
            1,
            &trans_party,
            &[(&beta_uid, 1, 3)],
            &[&beta_node.identity],
            false,
        ),
    );
    let cleared_req = signed_submission_for_tx(
        &beta_member,
        &beta_node.identity.signing_key,
        &physical,
        "u75-clear-onboarding",
        signed_v31_ptp(
            1,
            2,
            &trans_party,
            &[(&beta_uid, 1, 4)],
            &[&beta_node.identity],
            false,
        ),
    );
    let changed_req = signed_submission_for_tx(
        &alpha_member,
        &alpha_node.identity.signing_key,
        &physical,
        "u75-changed-perm",
        signed_v31_ptp(
            1,
            3,
            &trans_party,
            &[(&beta_uid, 2, 4)],
            &[&beta_node.identity],
            false,
        ),
    );
    let revoked_req = signed_submission_for_tx(
        &beta_member,
        &beta_node.identity.signing_key,
        &physical,
        "u75-revoked",
        signed_v31_ptp(
            2,
            4,
            &trans_party,
            &[(&beta_uid, 2, 4)],
            &[&beta_node.identity],
            false,
        ),
    );

    let alpha = attach_service(alpha_node);
    let beta = attach_service(beta_node);

    // 1. Unilateral proposal (proposal=true, missing alpha signature) -> ZERO TopologyTransaction events.
    beta_bc
        .send_async(&beta_member, &physical, &beta_tok, unilateral_req)
        .unwrap();

    // 2. Nominated (state=1) and Freezing (state=2) -> !canHost -> ZERO TopologyTransaction events.
    beta_bc
        .send_async(&beta_member, &physical, &beta_tok, nominated_req)
        .unwrap();
    beta_bc
        .send_async(&beta_member, &physical, &beta_tok, freezing_req)
        .unwrap();

    // 3. Onboarding (state=3) -> ParticipantAuthorizationOnboarding
    beta_bc
        .send_async(&beta_member, &physical, &beta_tok, onboard_req)
        .unwrap();
    eventually("did not observe ParticipantAuthorizationOnboarding", || {
        let ups = query_topology_updates(&alpha, "/v2/updates", 0, None, vec![&trans_party]);
        find_party_events(&ups, &trans_party).iter().any(|(_, ev)| {
            ev.pointer("/event/ParticipantAuthorizationOnboarding/value/participantPermission")
                == Some(&json!("PARTICIPANT_PERMISSION_SUBMISSION"))
        })
    });

    // 4. Clear Onboarding -> Active (state=4) -> ParticipantAuthorizationAdded
    beta_bc
        .send_async(&beta_member, &physical, &beta_tok, cleared_req)
        .unwrap();
    eventually("did not observe Onboarding -> Added", || {
        let ups = query_topology_updates(&alpha, "/v2/updates", 0, None, vec![&trans_party]);
        find_party_events(&ups, &trans_party).iter().any(|(_, ev)| {
            ev.pointer("/event/ParticipantAuthorizationAdded/value/participantPermission")
                == Some(&json!("PARTICIPANT_PERMISSION_SUBMISSION"))
        })
    });

    // 5. Permission change (Submission=1 -> Confirmation=2) -> ParticipantAuthorizationChanged
    alpha_bc
        .send_async(&alpha_member, &physical, &alpha_tok, changed_req)
        .unwrap();
    eventually("did not observe ParticipantAuthorizationChanged", || {
        let ups = query_topology_updates(&beta, "/v2/updates", 0, None, vec![&trans_party]);
        find_party_events(&ups, &trans_party).iter().any(|(_, ev)| {
            ev.pointer("/event/ParticipantAuthorizationChanged/value/participantPermission")
                == Some(&json!("PARTICIPANT_PERMISSION_CONFIRMATION"))
        })
    });

    // 6. Revocation (operation=2 REMOVE) -> ParticipantAuthorizationRevoked
    beta_bc
        .send_async(&beta_member, &physical, &beta_tok, revoked_req)
        .unwrap();
    eventually("did not observe ParticipantAuthorizationRevoked", || {
        let ups = query_topology_updates(&alpha, "/v2/updates", 0, None, vec![&trans_party]);
        find_party_events(&ups, &trans_party).iter().any(|(_, ev)| {
            ev.pointer("/event/ParticipantAuthorizationRevoked/value/partyId")
                == Some(&json!(trans_party))
        })
    });

    // Verify proposal_only_party and nonhost_party emitted ZERO events on both nodes.
    let all_alpha = query_topology_updates(&alpha, "/v2/updates", 0, None, vec![]);
    let all_beta = query_topology_updates(&beta, "/v2/updates", 0, None, vec![]);
    assert!(
        find_party_events(&all_alpha, &proposal_only_party).is_empty()
            && find_party_events(&all_beta, &proposal_only_party).is_empty(),
        "unilateral proposal must emit ZERO TopologyTransaction events"
    );
    assert!(
        find_party_events(&all_alpha, &nonhost_party).is_empty()
            && find_party_events(&all_beta, &nonhost_party).is_empty(),
        "Nominated/Freezing hosting states must emit ZERO TopologyTransaction events"
    );

    // Filter with unknown party returns 0 updates.
    assert!(
        query_topology_updates(&alpha, "/v2/updates", 0, None, vec!["nobody::1220ff"]).is_empty()
    );
}

#[test]
fn l1_restart_unshown_topology_replay_is_idempotent_and_persists_across_restart() {
    let (url, _, _) = synchronizer();
    let dir = temp_dir("restart_topo");

    let alpha_node = Node::connect(&url, "alpha", &dar()).unwrap();
    let alpha = attach_service(alpha_node);

    let beta_node = Node::connect_in(&url, "beta", &dar(), Some(&dir)).unwrap();
    let beta = Arc::new(ExecutionService::new());
    beta.load_dar(&dar()).unwrap();
    let beta_committer = Arc::new(NodeCommitter::new_paused(
        beta_node,
        "sample-contract",
        Duration::from_secs(30),
    ));
    beta_committer.keep_updates_in(&beta);
    beta_committer
        .show_remote_transactions_in(Arc::clone(&beta))
        .unwrap();
    beta_committer.start_readers();
    beta.set_committer(Arc::clone(&beta_committer) as Arc<_>);

    let bob_resp = call(
        &beta,
        "POST",
        "/v2/parties",
        Some(json!({ "partyIdHint": "bob-initial" })),
        None,
    );
    assert_eq!(bob_resp.0, 200);
    let bob = bob_resp.1["partyDetails"]["party"]
        .as_str()
        .unwrap()
        .to_string();

    // Simulate a crash where `beta` processed `alpha`'s `dave` topology diff in `applied.journal`
    // (`T\t...`) while `updates.journal` failed to persist it (`on_topology` returned Err).
    beta.clear_committer();
    drop(beta);
    drop(beta_committer);

    let beta_node_crash = Node::connect_in(&url, "beta", &dar(), Some(&dir)).unwrap();
    let beta_crash = Arc::new(ExecutionService::new());
    beta_crash.load_dar(&dar()).unwrap();
    let beta_committer_crash = Arc::new(NodeCommitter::new_paused(
        beta_node_crash,
        "sample-contract",
        Duration::from_secs(30),
    ));
    beta_committer_crash.keep_updates_in(&beta_crash);
    // Force `updates.journal` writes to fail so `on_topology` keeps `dave` unshown in `applied.journal`.
    beta_crash.set_journal_sink_for_test(Arc::new(|key, _| {
        if key == "updates.journal" {
            Err("simulated crash before updates.journal write".to_string())
        } else {
            Ok(())
        }
    }));
    beta_committer_crash
        .show_remote_transactions_in(Arc::clone(&beta_crash))
        .unwrap();
    beta_committer_crash.start_readers();
    beta_crash.set_committer(Arc::clone(&beta_committer_crash) as Arc<_>);

    let (st_dave, dave_resp) = call(
        &alpha,
        "POST",
        "/v2/parties",
        Some(json!({ "partyIdHint": "crash-dave" })),
        None,
    );
    assert_eq!(st_dave, 200);
    let crash_dave = dave_resp["partyDetails"]["party"]
        .as_str()
        .unwrap()
        .to_string();

    let applied_path = dir.join("applied.journal");
    let crash_dave_hex = hex::encode(crash_dave.as_bytes());
    eventually(
        "beta applied.journal did not record unshown T entry for crash-dave",
        || {
            std::fs::read_to_string(&applied_path)
                .map(|t| t.contains(&crash_dave_hex))
                .unwrap_or(false)
        },
    );
    beta_crash.clear_committer();
    drop(beta_crash);
    drop(beta_committer_crash);

    // Restart beta cleanly from dir: `take_unshown_topology()` replays `crash-dave` from `applied.journal`
    // and persists it into `updates.journal`, while restoring `bob-initial` from `updates.journal`.
    let beta_node2 = Node::connect_in(&url, "beta", &dar(), Some(&dir)).unwrap();
    let beta2 = Arc::new(ExecutionService::new());
    beta2.load_dar(&dar()).unwrap();
    let beta_committer2 = Arc::new(NodeCommitter::new_paused(
        beta_node2,
        "sample-contract",
        Duration::from_secs(30),
    ));
    beta_committer2.keep_updates_in(&beta2);
    beta_committer2
        .show_remote_transactions_in(Arc::clone(&beta2))
        .unwrap();
    beta_committer2.start_readers();
    beta2.set_committer(Arc::clone(&beta_committer2) as Arc<_>);

    let ups_before_crash_sim = query_topology_updates(&beta2, "/v2/updates", 0, None, vec![]);
    assert_eq!(find_party_events(&ups_before_crash_sim, &bob).len(), 1);
    assert_eq!(
        find_party_events(&ups_before_crash_sim, &crash_dave).len(),
        1,
        "restarted beta must emit unshown crash-dave via take_unshown_topology()"
    );
    let seen_offsets: BTreeSet<u64> = ups_before_crash_sim
        .iter()
        .map(|tx| tx["offset"].as_u64().unwrap())
        .collect();

    beta2.clear_committer();
    drop(beta2);
    drop(beta_committer2);

    // Simulate a crash right after updates.journal wrote crash-dave's TopologyTransaction
    // but BEFORE applied.journal recorded `U\t<effective_at>` by removing the last `U\t` line.
    let applied_text = std::fs::read_to_string(&applied_path).unwrap();
    let mut lines: Vec<&str> = applied_text.lines().collect();
    let last_u_pos = lines
        .iter()
        .rposition(|l| l.starts_with("U\t"))
        .expect("applied.journal must contain U\\t record");
    lines.remove(last_u_pos);
    std::fs::write(&applied_path, format!("{}\n", lines.join("\n"))).unwrap();

    // Restart beta a third time: take_unshown_topology() replays that unshown tx,
    // deduplicates it against updates.journal without emitting a duplicate update, and marks U shown.
    let beta_node3 = Node::connect_in(&url, "beta", &dar(), Some(&dir)).unwrap();
    let beta3 = Arc::new(ExecutionService::new());
    beta3.load_dar(&dar()).unwrap();
    let beta_committer3 = Arc::new(NodeCommitter::new_paused(
        beta_node3,
        "sample-contract",
        Duration::from_secs(30),
    ));
    beta_committer3.keep_updates_in(&beta3);
    beta_committer3
        .show_remote_transactions_in(Arc::clone(&beta3))
        .unwrap();
    beta_committer3.start_readers();
    beta3.set_committer(Arc::clone(&beta_committer3) as Arc<_>);

    let ups_after = query_topology_updates(&beta3, "/v2/updates", 0, None, vec![]);
    assert_eq!(
        find_party_events(&ups_after, &crash_dave).len(),
        1,
        "idempotent replay must not emit duplicate TopologyTransaction for crash-dave: {ups_after:?}"
    );
    let after_offsets: BTreeSet<u64> = ups_after
        .iter()
        .map(|tx| tx["offset"].as_u64().unwrap())
        .collect();
    assert_eq!(after_offsets, seen_offsets);

    let applied_after = std::fs::read_to_string(&applied_path).unwrap();
    assert!(
        applied_after.lines().any(|l| l.starts_with("U\t")),
        "applied_topology_shown must mark the replayed entry shown after dedup"
    );

    beta3.clear_committer();
    drop(beta3);
    drop(beta_committer3);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn l0_topology_journal_failure_fails_closed_and_auth_rejects_unauthorized_tokens() {
    // 1. Fail-closed journal sink when on_topology runs: must NOT advance ledger_end.
    let (url, _, _) = synchronizer();
    let node = Node::connect(&url, "failclosed", &dar()).unwrap();
    let svc = Arc::new(ExecutionService::new());
    svc.load_dar(&dar()).unwrap();
    let fail_updates = Arc::new(AtomicBool::new(true));
    let fail_flag = Arc::clone(&fail_updates);
    svc.set_journal_sink_for_test(Arc::new(move |key, _| {
        if key == "updates.journal" && fail_flag.load(Ordering::SeqCst) {
            return Err("injected updates.journal write error".to_string());
        }
        Ok(())
    }));
    let committer = Arc::new(NodeCommitter::new(
        node,
        "sample-contract",
        Duration::from_secs(30),
    ));
    committer
        .show_remote_transactions_in(Arc::clone(&svc))
        .unwrap();
    svc.set_committer(Arc::clone(&committer) as Arc<_>);

    let end_before = svc.v2_ledger_end();
    assert!(
        svc.protocol_party("blocked").unwrap().is_ok(),
        "protocol_party succeeds on synchronizer"
    );
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(
        svc.v2_ledger_end(),
        end_before,
        "failing updates.journal must keep ledger_end unchanged and keep topology tx unshown"
    );

    // Recover journal sink: the kept unshown topology transaction is delivered on next reader tick.
    fail_updates.store(false, Ordering::SeqCst);
    let _ = committer;

    // 2. Auth negative control: unauthorized token gets 403 on includeTopologyEvents.
    let auth_svc = ExecutionService::new();
    let secret = "u75-topo-auth";
    auth_svc.set_auth(AuthConfig::hmac(secret));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let admin = sign_token(
        secret,
        &json!({ "sub": "participant_admin", "scope": "daml_ledger_api", "exp": now + 120 }),
    );
    let alice = call(
        &auth_svc,
        "POST",
        "/v2/parties",
        Some(json!({ "partyIdHint": "alice" })),
        Some(&admin),
    )
    .1["partyDetails"]["party"]
        .as_str()
        .unwrap()
        .to_string();
    let bob = call(
        &auth_svc,
        "POST",
        "/v2/parties",
        Some(json!({ "partyIdHint": "bob" })),
        Some(&admin),
    )
    .1["partyDetails"]["party"]
        .as_str()
        .unwrap()
        .to_string();
    let (st_u, _) = call(
        &auth_svc,
        "POST",
        "/v2/users",
        Some(json!({
            "user": { "id": "alice_only" },
            "rights": [{ "kind": { "CanReadAs": { "value": { "party": &alice } } } }]
        })),
        Some(&admin),
    );
    assert_eq!(st_u, 200);
    let alice_tok = sign_token(
        secret,
        &json!({ "sub": "alice_only", "scope": "daml_ledger_api", "exp": now + 120 }),
    );

    let (st_denied_bob, _) = call(
        &auth_svc,
        "POST",
        "/v2/updates",
        Some(json!({
            "beginExclusive": 0,
            "updateFormat": {
                "includeTopologyEvents": {
                    "includeParticipantAuthorizationEvents": { "parties": [&bob] }
                }
            }
        })),
        Some(&alice_tok),
    );
    assert_eq!(st_denied_bob, 403);

    let (st_denied_any, _) = call(
        &auth_svc,
        "POST",
        "/v2/updates",
        Some(json!({
            "beginExclusive": 0,
            "updateFormat": {
                "includeTopologyEvents": {
                    "includeParticipantAuthorizationEvents": { "parties": [] }
                }
            }
        })),
        Some(&alice_tok),
    );
    assert_eq!(st_denied_any, 403);

    let (st_ok, ok_body) = call(
        &auth_svc,
        "POST",
        "/v2/updates",
        Some(json!({
            "beginExclusive": 0,
            "updateFormat": {
                "includeTopologyEvents": {
                    "includeParticipantAuthorizationEvents": { "parties": [&alice] }
                }
            }
        })),
        Some(&alice_tok),
    );
    assert_eq!(st_ok, 200, "authorized party read failed: {ok_body}");
}
