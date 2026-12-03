//! U-75 (`M-021`) Slice A: L0 real-code unit tests & L1 in-process two-participant tests for
//! G1/G1b (remote & implicitly hosted parties), G6 (pagination & filter-party), G7 (IDP masking),
//! and G8 (UpdatePartyDetails / UpdatePartyIdentityProviderId target resolution).
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use ledger_json_api::service::{ApiError, ExecutionService, ProtocolCommitter, TransactionCommit};
use ledger_json_api::{dispatch_request, AuthConfig, HttpRequest};
use serde_json::{json, Value as Json};

type HostMap = BTreeMap<String, BTreeMap<String, Vec<(String, u8)>>>;

struct MockHostsCommitter {
    uid: String,
    hosts: Arc<RwLock<HostMap>>,
}

impl MockHostsCommitter {
    fn new(uid: &str, hosts: HostMap) -> Self {
        Self {
            uid: uid.to_string(),
            hosts: Arc::new(RwLock::new(hosts)),
        }
    }
}

impl ProtocolCommitter for MockHostsCommitter {
    fn commit(&self, _commit: &TransactionCommit) -> Result<(), ApiError> {
        Ok(())
    }

    fn participant_id(&self) -> Option<String> {
        Some(self.uid.clone())
    }

    fn known_party_hosts(&self) -> Option<HostMap> {
        Some(self.hosts.read().unwrap().clone())
    }
}

fn call(
    svc: &ExecutionService,
    method: &str,
    path: &str,
    query: &[(&str, &str)],
    body: Option<Json>,
) -> (u16, Json) {
    let mut query_params = HashMap::new();
    for (k, v) in query {
        query_params
            .entry((*k).to_string())
            .and_modify(|existing: &mut String| {
                existing.push('\x1f');
                existing.push_str(v);
            })
            .or_insert_with(|| (*v).to_string());
    }
    let mut headers = HashMap::new();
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
            query_params,
            headers,
            body: bytes,
        },
    );
    let parsed = serde_json::from_slice(&resp.body)
        .unwrap_or_else(|_| json!({ "_text": String::from_utf8_lossy(&resp.body) }));
    (resp.status, parsed)
}

#[test]
fn l0_tracker_merge_preserves_v2_parties_sorts_handles_observation_multisync_and_revocation() {
    let alpha_uid = "alpha::1220aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let beta_uid = "beta::1220bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let bob = "bob::1220bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let observer_party =
        "obs::1220cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let multisync_party =
        "multi::1220dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    let mut hosts = HostMap::new();
    hosts
        .entry(alpha_uid.to_string())
        .or_default()
        .insert("sync1".into(), vec![(alpha_uid.into(), 1)]);
    hosts
        .entry(beta_uid.to_string())
        .or_default()
        .insert("sync1".into(), vec![(beta_uid.into(), 1)]);
    hosts
        .entry(bob.to_string())
        .or_default()
        .insert("sync1".into(), vec![(beta_uid.into(), 1)]);
    hosts.entry(observer_party.to_string()).or_default().insert(
        "sync1".into(),
        vec![(beta_uid.into(), 1), (alpha_uid.into(), 3)],
    );
    let multi_map = hosts.entry(multisync_party.to_string()).or_default();
    multi_map.insert("sync1".into(), vec![(beta_uid.into(), 1)]);
    multi_map.insert("sync2".into(), vec![(alpha_uid.into(), 3)]);

    let committer = Arc::new(MockHostsCommitter::new(alpha_uid, hosts));
    let hosts_handle = Arc::clone(&committer.hosts);
    let svc = ExecutionService::new();
    svc.set_committer(committer);

    let (st, alloc) = call(
        &svc,
        "POST",
        "/v2/parties",
        &[],
        Some(json!({ "partyIdHint": "alice" })),
    );
    assert_eq!(st, 200);
    let alice = alloc["partyDetails"]["party"].as_str().unwrap().to_string();

    let (st, list) = call(&svc, "GET", "/v2/parties", &[], None);
    assert_eq!(st, 200);
    let details = list["partyDetails"].as_array().unwrap();
    let parties: Vec<&str> = details
        .iter()
        .map(|d| d["party"].as_str().unwrap())
        .collect();

    // Exact lexicographical sort (BTreeSet byte order).
    let mut expected = vec![
        alice.as_str(),
        alpha_uid,
        beta_uid,
        bob,
        multisync_party,
        observer_party,
    ];
    expected.sort();
    assert_eq!(parties, expected);

    let find = |p: &str| details.iter().find(|d| d["party"] == p).unwrap();
    assert_eq!(find(&alice)["isLocal"], true);
    assert_eq!(find(alpha_uid)["isLocal"], true);
    assert_eq!(find(beta_uid)["isLocal"], false);
    assert_eq!(find(bob)["isLocal"], false);
    // Observation permission AND multi-synchronizer hosting count as isLocal = true.
    assert_eq!(find(observer_party)["isLocal"], true);
    assert_eq!(find(multisync_party)["isLocal"], true);
    // Parties without a PartyRecord have empty resourceVersion.
    assert_eq!(find(bob)["localMetadata"]["resourceVersion"], "");
    assert_eq!(find(&alice)["localMetadata"]["resourceVersion"], "0");

    // V2State.parties must NOT contain remote parties (filtersForAnyParty must only expand local-assigned).
    let (st, acs) = call(
        &svc,
        "POST",
        "/v2/state/active-contracts",
        &[],
        Some(json!({
            "eventFormat": {
                "filtersForAnyParty": {
                    "cumulative": [{
                        "identifierFilter": { "WildcardFilter": { "value": { "includeCreatedEventBlob": false } } }
                    }]
                },
                "verbose": false
            },
            "activeAtOffset": 0
        })),
    );
    assert_eq!(
        st, 200,
        "wildcard query succeeds without remote party pollution: {acs}"
    );

    // Revoking bob removes it immediately from both GET /v2/parties and GET /v2/parties/{bob}.
    hosts_handle.write().unwrap().remove(bob);
    let (st, list2) = call(&svc, "GET", "/v2/parties", &[], None);
    assert_eq!(st, 200);
    assert!(!list2["partyDetails"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["party"] == bob));
    let (st, get_bob) = call(&svc, "GET", &format!("/v2/parties/{bob}"), &[], None);
    assert_eq!(st, 200);
    assert_eq!(get_bob["partyDetails"], json!([]));
}

#[cfg(feature = "protocol")]
#[test]
fn l0_canton_tracker_preserves_onboarding_and_observation_in_snapshots() {
    use canton_participant::topology_state::{decode, Tracker};
    use canton_participant::topology_wire as tw;
    use canton_proto::com::digitalasset::canton::crypto::v30::SigningKeyUsage;
    use canton_proto::com::digitalasset::canton::protocol::v31::party_to_participant::HostingParticipant;
    use canton_proto::com::digitalasset::canton::protocol::v31::{
        topology_mapping::Mapping, PartyToParticipant, TopologyTransaction,
    };
    use prost::Message;

    let root_p =
        tw::Ed25519Key::from_signing_key(ed25519_dalek::SigningKey::from_bytes(&[71u8; 32]));
    let root_a =
        tw::Ed25519Key::from_signing_key(ed25519_dalek::SigningKey::from_bytes(&[72u8; 32]));
    let alpha_uid = format!("alpha::{}", root_a.fingerprint);
    let party = format!("onb::{}", root_p.fingerprint);

    let root_tx = |k: &tw::Ed25519Key| {
        let d =
            tw::namespace_delegation(&k.fingerprint, k.public_key(&[SigningKeyUsage::Namespace]));
        tw::stored_form(&tw::signed(d.clone(), vec![k.sign_transaction(&d)]))
    };
    let cert_bytes = tw::synchronizer_trust_certificate(
        &alpha_uid,
        &format!("sync::{}", root_a.fingerprint),
        vec![],
    );
    let cert = tw::signed(
        cert_bytes.clone(),
        vec![root_a.sign_transaction(&cert_bytes)],
    );
    let ptp_raw = TopologyTransaction {
        operation: 1,
        serial: 1,
        mapping: Some(
            canton_proto::com::digitalasset::canton::protocol::v31::TopologyMapping {
                mapping: Some(Mapping::PartyToParticipant(PartyToParticipant {
                    party: party.clone(),
                    threshold: 1,
                    participants: vec![HostingParticipant {
                        participant_uid: alpha_uid.clone(),
                        permission: 3, // Observation
                        state: 3,      // HOSTING_STATE_ONBOARDING
                    }],
                    party_signing_keys: None,
                })),
            },
        ),
    }
    .encode_to_vec();
    let ptp_bytes = tw::versioned(ptp_raw, tw::TOPOLOGY_TRANSACTION_VERSION);
    let ptp_signed = tw::signed(
        ptp_bytes.clone(),
        vec![
            root_p.sign_transaction(&ptp_bytes),
            root_a.sign_transaction(&ptp_bytes),
        ],
    );
    let entries = decode(&[
        (0, root_tx(&root_p)),
        (0, root_tx(&root_a)),
        (0, tw::stored_form(&cert)),
        (0, tw::stored_form(&ptp_signed)),
    ])
    .unwrap();
    let tracker = Tracker::from_state(&entries, &format!("PAR::{alpha_uid}"));
    let snaps = tracker.all_party_hosting_snapshots();
    let snap = snaps
        .get(&party)
        .expect("onboarding party present in snapshot");
    assert_eq!(snap.hosts, vec![(alpha_uid, 3)]);
}

#[test]
fn l0_pagination_filter_party_and_get_parties_parity() {
    let svc = ExecutionService::new();
    for hint in ["aa-one", "aa-two", "bb-three"] {
        let (st, _) = call(
            &svc,
            "POST",
            "/v2/parties",
            &[],
            Some(json!({ "partyIdHint": hint })),
        );
        assert_eq!(st, 200);
    }
    // Total parties = 4 (3 allocated + 1 participant admin `rust::...`).
    // Exact full page (pageSize = 2): page 1 has 2 + token, page 2 has 2 + NON-EMPTY token, page 3 has 0 + "".
    let (st, p1) = call(&svc, "GET", "/v2/parties", &[("pageSize", "2")], None);
    assert_eq!(st, 200);
    assert_eq!(p1["partyDetails"].as_array().unwrap().len(), 2);
    let tok1 = p1["nextPageToken"].as_str().unwrap();
    assert!(!tok1.is_empty());

    let (st, p2) = call(
        &svc,
        "GET",
        "/v2/parties",
        &[("pageSize", "2"), ("pageToken", tok1)],
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(p2["partyDetails"].as_array().unwrap().len(), 2);
    let tok2 = p2["nextPageToken"].as_str().unwrap();
    assert!(
        !tok2.is_empty(),
        "exact full last page must emit nextPageToken (ApiPartyManagementService.scala:245-248)"
    );

    let (st, p3) = call(
        &svc,
        "GET",
        "/v2/parties",
        &[("pageSize", "2"), ("pageToken", tok2)],
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(p3["partyDetails"].as_array().unwrap().len(), 0);
    assert_eq!(p3["nextPageToken"], "");

    // pageSize=0 -> 10000 -> returns all 4 and nextPageToken="".
    let (st, p0) = call(&svc, "GET", "/v2/parties", &[("pageSize", "0")], None);
    assert_eq!(st, 200);
    assert_eq!(p0["partyDetails"].as_array().unwrap().len(), 4);
    assert_eq!(p0["nextPageToken"], "");

    // Negative / >10000 / non-integer pageSize errors.
    let (st, neg) = call(&svc, "GET", "/v2/parties", &[("pageSize", "-1")], None);
    assert_eq!(st, 400);
    assert_eq!(neg["code"], "INVALID_ARGUMENT");
    assert!(neg["cause"]
        .as_str()
        .unwrap()
        .contains("Page size must be non-negative"));

    let (st, over) = call(&svc, "GET", "/v2/parties", &[("pageSize", "10001")], None);
    assert_eq!(st, 400);
    assert_eq!(over["code"], "INVALID_ARGUMENT");
    assert!(over["cause"]
        .as_str()
        .unwrap()
        .contains("Page size must not exceed the server's maximum of 10000"));

    let (st, non_int) = call(&svc, "GET", "/v2/parties", &[("pageSize", "abc")], None);
    assert_eq!(st, 400);
    assert!(non_int["_text"].as_str().unwrap().contains("pageSize"));

    // Invalid pageToken -> 400 INVALID_ARGUMENT "Invalid page token".
    for bad_tok in ["!!", "AAAA", "CgA="] {
        let (st, err) = call(&svc, "GET", "/v2/parties", &[("pageToken", bad_tok)], None);
        assert_eq!(st, 400, "bad_tok={bad_tok}");
        assert_eq!(err["code"], "INVALID_ARGUMENT");
        assert!(err["cause"]
            .as_str()
            .unwrap()
            .contains("Invalid page token"));
    }

    // filter-party prefix filtering & validation.
    let (st, filtered) = call(&svc, "GET", "/v2/parties", &[("filter-party", "aa-")], None);
    assert_eq!(st, 200);
    let f_names: Vec<&str> = filtered["partyDetails"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["party"].as_str().unwrap())
        .collect();
    assert_eq!(f_names.len(), 2);
    assert!(f_names.iter().all(|p| p.starts_with("aa-")));

    let long_filter = "a".repeat(186);
    let (st, too_long) = call(
        &svc,
        "GET",
        "/v2/parties",
        &[("filter-party", &long_filter)],
        None,
    );
    assert_eq!(st, 400);
    assert_eq!(too_long["code"], "INVALID_FIELD");

    let (st, bad_char) = call(
        &svc,
        "GET",
        "/v2/parties",
        &[("filter-party", "bad!")],
        None,
    );
    assert_eq!(st, 400);
    assert_eq!(bad_char["code"], "INVALID_FIELD");

    // GET /v2/parties/{p}?parties=... deduplicates, omits unknown, rejects invalid party syntax.
    let p_aa1 = f_names[0];
    let p_aa2 = f_names[1];
    let (st, multi) = call(
        &svc,
        "GET",
        &format!("/v2/parties/{p_aa1}"),
        &[
            ("parties", p_aa2),
            ("parties", p_aa1),
            ("parties", "ghost::1220deadbeef"),
        ],
        None,
    );
    assert_eq!(st, 200);
    let got: Vec<&str> = multi["partyDetails"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["party"].as_str().unwrap())
        .collect();
    assert_eq!(got, vec![p_aa1, p_aa2]);

    let (st, bad_get) = call(&svc, "GET", "/v2/parties/bad!", &[], None);
    assert_eq!(st, 400);
    assert_eq!(bad_get["code"], "INVALID_ARGUMENT");
}

#[test]
fn l0_identity_provider_id_three_branch_masking_and_g8_targets() {
    let alpha_uid = "alpha::1220aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let beta_uid = "beta::1220bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let remote = "rem::1220bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let implicit_local =
        "imp::1220aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    let mut hosts = HostMap::new();
    hosts
        .entry(alpha_uid.into())
        .or_default()
        .insert("s1".into(), vec![(alpha_uid.into(), 1)]);
    hosts
        .entry(remote.into())
        .or_default()
        .insert("s1".into(), vec![(beta_uid.into(), 1)]);
    hosts
        .entry(implicit_local.into())
        .or_default()
        .insert("s1".into(), vec![(alpha_uid.into(), 3)]); // Observation local!

    let svc = ExecutionService::new();
    svc.set_committer(Arc::new(MockHostsCommitter::new(alpha_uid, hosts)));

    for id in ["idp-a", "idp-b"] {
        let (st, _) = call(
            &svc,
            "POST",
            "/v2/idps",
            &[],
            Some(json!({
                "identityProviderConfig": {
                    "identityProviderId": id,
                    "issuer": format!("https://{id}.example"),
                    "jwksUrl": format!("https://{id}.example/jwks"),
                    "isDeactivated": false
                }
            })),
        );
        assert_eq!(st, 200);
    }

    let (st, alloc) = call(
        &svc,
        "POST",
        "/v2/parties",
        &[],
        Some(json!({
            "partyIdHint": "alice",
            "identityProviderId": "idp-a",
            "localMetadata": { "annotations": { "env": "prod" } }
        })),
    );
    assert_eq!(st, 200);
    assert_eq!(alloc["partyDetails"]["identityProviderId"], "idp-a");
    let alice = alloc["partyDetails"]["party"].as_str().unwrap().to_string();

    // 3-branch masking on GET /v2/parties and GET /v2/parties/{p}:
    for (req_idp, exp_local, exp_rv, exp_idp, exp_ann) in [
        ("idp-a", true, "0", "idp-a", json!({"env": "prod"})),
        ("", true, "", "", json!({})),
        ("idp-b", false, "", "", json!({})),
    ] {
        let query: Vec<(&str, &str)> = if req_idp.is_empty() {
            vec![]
        } else {
            vec![("identity-provider-id", req_idp)]
        };
        let (st, list) = call(&svc, "GET", "/v2/parties", &query, None);
        assert_eq!(st, 200);
        let entry = list["partyDetails"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["party"] == alice)
            .unwrap();
        assert_eq!(entry["isLocal"], exp_local, "list idp={req_idp}");
        assert_eq!(entry["localMetadata"]["resourceVersion"], exp_rv);
        assert_eq!(entry["localMetadata"]["annotations"], exp_ann);
        assert_eq!(entry["identityProviderId"], exp_idp);

        let (st, single) = call(&svc, "GET", &format!("/v2/parties/{alice}"), &query, None);
        assert_eq!(st, 200);
        let d = &single["partyDetails"][0];
        assert_eq!(d["isLocal"], exp_local, "get idp={req_idp}");
        assert_eq!(d["localMetadata"]["resourceVersion"], exp_rv);
        assert_eq!(d["localMetadata"]["annotations"], exp_ann);
        assert_eq!(d["identityProviderId"], exp_idp);
    }

    // G8 negative control: remote party with no record rejects both UpdatePartyDetails & UpdatePartyIdentityProviderId.
    let (st, patch_rem) = call(
        &svc,
        "PATCH",
        &format!("/v2/parties/{remote}"),
        &[],
        Some(json!({
            "partyDetails": { "party": remote, "isLocal": false, "localMetadata": { "annotations": { "k": "v" } } },
            "updateMask": { "paths": ["local_metadata.annotations"] }
        })),
    );
    assert_eq!(
        patch_rem,
        json!({
            "code": "PARTY_NOT_FOUND",
            "cause": format!("Party: '{remote}' was not found when updating a party record"),
            "correlationId": null,
            "traceId": "0000000000000000",
            "context": { "category": "11", "definite_answer": "false", "participant": "rust", "tid": "0000000000000000" },
            "resources": [["PARTY", remote]],
            "errorCategory": 11,
            "grpcCodeValue": 5,
            "retryInfo": null,
            "definiteAnswer": null
        })
    );
    assert_eq!(st, 404);

    let (st, idp_rem) = call(
        &svc,
        "PATCH",
        &format!("/v2/parties/{remote}/identity-provider-id"),
        &[],
        Some(json!({ "sourceIdentityProviderId": "", "targetIdentityProviderId": "idp-a" })),
    );
    assert_eq!(st, 404);
    assert_eq!(idp_rem["code"], "PARTY_NOT_FOUND");

    // G8 positive: implicitly hosted local party (not in V2State.parties) creates record on PATCH & IDP update!
    let (st, bad_is_local) = call(
        &svc,
        "PATCH",
        &format!("/v2/parties/{implicit_local}"),
        &[],
        Some(json!({
            "partyDetails": { "party": implicit_local, "isLocal": false },
            "updateMask": { "paths": ["is_local"] }
        })),
    );
    assert_eq!(st, 400);
    assert_eq!(bad_is_local["code"], "INVALID_PARTY_DETAILS_UPDATE_REQUEST");

    let (st, patch_imp) = call(
        &svc,
        "PATCH",
        &format!("/v2/parties/{implicit_local}"),
        &[],
        Some(json!({
            "partyDetails": { "party": implicit_local, "isLocal": true, "localMetadata": { "annotations": { "role": "obs" } } },
            "updateMask": { "paths": ["local_metadata.annotations"] }
        })),
    );
    assert_eq!(st, 200);
    assert_eq!(patch_imp["partyDetails"]["isLocal"], true);
    assert_eq!(
        patch_imp["partyDetails"]["localMetadata"]["resourceVersion"],
        "0"
    );
    assert_eq!(
        patch_imp["partyDetails"]["localMetadata"]["annotations"]["role"],
        "obs"
    );

    let (st, idp_imp) = call(
        &svc,
        "PATCH",
        &format!("/v2/parties/{implicit_local}/identity-provider-id"),
        &[],
        Some(json!({ "sourceIdentityProviderId": "", "targetIdentityProviderId": "idp-a" })),
    );
    assert_eq!(st, 200);
    assert_eq!(idp_imp, json!({}));

    let (st, got_imp) = call(
        &svc,
        "GET",
        &format!("/v2/parties/{implicit_local}"),
        &[("identity-provider-id", "idp-a")],
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(got_imp["partyDetails"][0]["identityProviderId"], "idp-a");
    assert_eq!(
        got_imp["partyDetails"][0]["localMetadata"]["resourceVersion"],
        "1"
    );

    // Invalid identity-provider-id syntax returns INVALID_TOKEN (Canton 3.7.2 Authorizer parity).
    let (st, bad_idp) = call(
        &svc,
        "GET",
        "/v2/parties",
        &[("identity-provider-id", "bad!idp")],
        None,
    );
    assert_eq!(st, 400);
    assert_eq!(bad_idp["code"], "INVALID_TOKEN");
    assert!(
        bad_idp["cause"]
            .as_str()
            .unwrap()
            .contains("Invalid field identity_provider_id"),
        "unexpected cause: {bad_idp:?}"
    );
}

#[test]
fn l0_auth_negative_control_rejects_non_admin_for_list_parties() {
    let svc = ExecutionService::new();
    svc.set_auth(AuthConfig::hmac("secret"));
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 120;
    let tok = ledger_json_api::auth::sign_token(
        "secret",
        &json!({
            "sub": "nobody-admin",
            "scope": "daml_ledger_api",
            "exp": exp
        }),
    );
    let mut headers = HashMap::new();
    headers.insert("authorization".to_string(), format!("Bearer {tok}"));
    let resp = dispatch_request(
        &svc,
        &HttpRequest {
            method: "GET".into(),
            path: "/v2/parties".into(),
            query_params: Default::default(),
            headers,
            body: Vec::new(),
        },
    );
    assert_eq!(resp.status, 403);
}

#[cfg(feature = "protocol")]
mod l1_two_participants {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use canton_participant::node::Node;
    use canton_participant::sequencer_connect::{AuthKey, SequencerConnect, Token};
    use canton_participant::topology_wire::{self as tw, ParticipantIdentity};
    use ledger_json_api::protocol::NodeCommitter;
    use ledger_json_api::service::ExecutionService;
    use serde_json::json;

    use super::call;

    fn dar() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/target/sample-contract.dar")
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
            if std::net::TcpStream::connect(address).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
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

    fn eventually(what: &str, mut ok: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while !ok() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    #[test]
    fn l1_two_participants_remote_implicit_observation_and_revocation() {
        let (url, physical, sync_uid) = synchronizer();
        let (alpha_node, _alpha_bc, _alpha_tok, alpha_uid) =
            open_participant(&url, &physical, &sync_uid, "alpha");
        let (beta_node, mut beta_bc, beta_tok, beta_uid) =
            open_participant(&url, &physical, &sync_uid, "beta");

        let bob = beta_node.identity.party_id("bob");
        let beta_member = beta_node.identity.member();
        let now_micros = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros() as i64;

        // Pre-sign serial 2 (add alpha as Observation host) and serial 3 (REMOVE) using both namespace keys
        // before moving the Node instances into NodeCommitter.
        let obs_bytes = tw::party_to_participant_at_serial(
            &bob,
            &[(beta_uid.as_str(), 1), (alpha_uid.as_str(), 3)],
            1,
            2,
        );
        let obs_tx = tw::signed(
            obs_bytes.clone(),
            vec![
                beta_node
                    .identity
                    .namespace_key
                    .sign_transaction(&obs_bytes),
                alpha_node
                    .identity
                    .namespace_key
                    .sign_transaction(&obs_bytes),
            ],
        );
        let obs_req = canton_participant::sequencing_wire::signed_submission_request(
            canton_participant::sequencing_wire::submission_request_to_groups(
                &beta_member,
                "u75-obs-host",
                &[(
                    vec![tw::ALL_MEMBERS.to_string()],
                    tw::topology_broadcast(&physical, &[obs_tx]),
                )],
                now_micros + 60_000_000,
            ),
            &beta_node.identity.signing_key,
        );

        let remove_tx_proto =
            canton_proto::com::digitalasset::canton::protocol::v31::TopologyTransaction {
                operation: 2, // REMOVE
                serial: 3,
                mapping: Some(
                    canton_proto::com::digitalasset::canton::protocol::v31::TopologyMapping {
                        mapping: Some(
                            canton_proto::com::digitalasset::canton::protocol::v31::topology_mapping::Mapping::PartyToParticipant(
                                canton_proto::com::digitalasset::canton::protocol::v31::PartyToParticipant {
                                    party: bob.clone(),
                                    threshold: 1,
                                    participants: vec![
                                        canton_proto::com::digitalasset::canton::protocol::v31::party_to_participant::HostingParticipant {
                                            participant_uid: beta_uid.clone(),
                                            permission: 1,
                                            state: 4,
                                        },
                                        canton_proto::com::digitalasset::canton::protocol::v31::party_to_participant::HostingParticipant {
                                            participant_uid: alpha_uid.clone(),
                                            permission: 3,
                                            state: 4,
                                        },
                                    ],
                                    party_signing_keys: None,
                                },
                            ),
                        ),
                    },
                ),
            };
        let mut rm_raw = Vec::new();
        prost::Message::encode(&remove_tx_proto, &mut rm_raw).unwrap();
        let rm_buf = tw::versioned(rm_raw, tw::TOPOLOGY_TRANSACTION_VERSION);
        let rm_tx = tw::signed(
            rm_buf.clone(),
            vec![beta_node.identity.namespace_key.sign_transaction(&rm_buf)],
        );
        let rm_req = canton_participant::sequencing_wire::signed_submission_request(
            canton_participant::sequencing_wire::submission_request_to_groups(
                &beta_member,
                "u75-revoke-bob",
                &[(
                    vec![tw::ALL_MEMBERS.to_string()],
                    tw::topology_broadcast(&physical, &[rm_tx]),
                )],
                now_micros + 60_000_000,
            ),
            &beta_node.identity.signing_key,
        );

        let alpha = attach_service(alpha_node);
        let beta = attach_service(beta_node);

        // 1. beta allocates bob via POST /v2/parties -> alpha sees bob(isLocal=false) & beta admin(isLocal=false).
        let (st, bob_alloc) = call(
            &beta,
            "POST",
            "/v2/parties",
            &[],
            Some(json!({ "partyIdHint": "bob" })),
        );
        assert_eq!(st, 200);
        assert_eq!(bob_alloc["partyDetails"]["party"], bob);

        eventually(
            "alpha did not see beta's remote party bob or beta admin",
            || {
                let (st, resp) = call(&alpha, "GET", "/v2/parties", &[], None);
                if st != 200 {
                    return false;
                }
                let list = resp["partyDetails"].as_array().unwrap();
                let has_bob = list
                    .iter()
                    .any(|d| d["party"] == bob && d["isLocal"] == false);
                let has_beta_admin = list
                    .iter()
                    .any(|d| d["party"] == beta_uid && d["isLocal"] == false);
                let has_alpha_admin = list
                    .iter()
                    .any(|d| d["party"] == alpha_uid && d["isLocal"] == true);
                has_bob && has_beta_admin && has_alpha_admin
            },
        );

        let (st, get_bob) = call(&alpha, "GET", &format!("/v2/parties/{bob}"), &[], None);
        assert_eq!(st, 200);
        assert_eq!(get_bob["partyDetails"][0]["party"], bob);
        assert_eq!(get_bob["partyDetails"][0]["isLocal"], false);

        // Negative control (G8): alpha cannot update metadata of remote party bob.
        let (st, patch_rem) = call(
            &alpha,
            "PATCH",
            &format!("/v2/parties/{bob}"),
            &[],
            Some(json!({
                "partyDetails": { "party": bob, "isLocal": false, "localMetadata": { "annotations": { "x": "1" } } },
                "updateMask": { "paths": ["local_metadata.annotations"] }
            })),
        );
        assert_eq!(st, 404);
        assert_eq!(patch_rem["code"], "PARTY_NOT_FOUND");

        // 2. G1b + G8: beta hosts alice implicitly via protocol_party -> beta lists alice(isLocal=true) and updates it.
        let alice = beta.protocol_party("alice").unwrap().unwrap();
        let (st, beta_alice) = call(&beta, "GET", &format!("/v2/parties/{alice}"), &[], None);
        assert_eq!(st, 200);
        assert_eq!(beta_alice["partyDetails"][0]["isLocal"], true);
        assert_eq!(
            beta_alice["partyDetails"][0]["localMetadata"]["resourceVersion"],
            ""
        );

        let (st, patch_alice) = call(
            &beta,
            "PATCH",
            &format!("/v2/parties/{alice}"),
            &[],
            Some(json!({
                "partyDetails": { "party": alice, "isLocal": true, "localMetadata": { "annotations": { "kind": "implicit" } } },
                "updateMask": { "paths": ["local_metadata.annotations"] }
            })),
        );
        assert_eq!(st, 200);
        assert_eq!(
            patch_alice["partyDetails"]["localMetadata"]["resourceVersion"],
            "0"
        );

        // 3. beta adds alpha as Observation host for bob (serial 2) -> alpha sees bob(isLocal=true) and can G8 update.
        beta_bc
            .send_async(&beta_member, &physical, &beta_tok, obs_req)
            .unwrap();

        eventually(
            "alpha did not see bob become isLocal=true after Observation hosting",
            || {
                let (st, resp) = call(&alpha, "GET", &format!("/v2/parties/{bob}"), &[], None);
                st == 200
                    && resp["partyDetails"]
                        .as_array()
                        .is_some_and(|a| a.len() == 1 && a[0]["isLocal"] == true)
            },
        );

        let (st, patch_obs) = call(
            &alpha,
            "PATCH",
            &format!("/v2/parties/{bob}"),
            &[],
            Some(json!({
                "partyDetails": { "party": bob, "isLocal": true, "localMetadata": { "annotations": { "obs": "yes" } } },
                "updateMask": { "paths": ["local_metadata.annotations"] }
            })),
        );
        assert_eq!(st, 200);
        assert_eq!(patch_obs["partyDetails"]["isLocal"], true);

        // 4. beta revokes bob (PartyToParticipant REMOVE at serial 3) -> bob disappears from alpha.
        beta_bc
            .send_async(&beta_member, &physical, &beta_tok, rm_req)
            .unwrap();

        eventually("alpha still lists bob after revocation", || {
            let (st, resp) = call(&alpha, "GET", &format!("/v2/parties/{bob}"), &[], None);
            st == 200 && resp["partyDetails"] == json!([])
        });
        let (st, list_after) = call(&alpha, "GET", "/v2/parties", &[], None);
        assert_eq!(st, 200);
        assert!(!list_after["partyDetails"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["party"] == bob));
    }
}
