//! U-75 (`M-021`) Slice B: L0 real-code unit tests & L1 in-process two-participant protocol tests
//! for G3 (`ListVettedPackages`), G4 (`GetPreferredPackages` / `GetPreferredPackageVersion`),
//! and G5 (`GetConnectedSynchronizers`).
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use ledger_json_api::service::{
    ApiError, ExecutionService, ProtocolCommitter, ProtocolParticipantVettedState,
    ProtocolVettedPackage, TransactionCommit,
};
use ledger_json_api::{dispatch_request, HttpRequest};
use serde_json::{json, Value as Json};

type HostMap = BTreeMap<String, BTreeMap<String, Vec<(String, u8)>>>;

struct MockTopologyCommitter {
    uid: String,
    syncs: Vec<(String, String)>,
    hosts: Arc<RwLock<HostMap>>,
    vetted: Arc<RwLock<Vec<ProtocolParticipantVettedState>>>,
}

impl MockTopologyCommitter {
    fn new(
        uid: &str,
        syncs: Vec<(String, String)>,
        hosts: HostMap,
        vetted: Vec<ProtocolParticipantVettedState>,
    ) -> Self {
        Self {
            uid: uid.to_string(),
            syncs,
            hosts: Arc::new(RwLock::new(hosts)),
            vetted: Arc::new(RwLock::new(vetted)),
        }
    }
}

impl ProtocolCommitter for MockTopologyCommitter {
    fn commit(&self, _commit: &TransactionCommit) -> Result<(), ApiError> {
        Ok(())
    }

    fn participant_id(&self) -> Option<String> {
        Some(self.uid.clone())
    }

    fn synchronizers(&self) -> Vec<(String, String)> {
        self.syncs.clone()
    }

    fn protocol_connected_synchronizers(&self) -> Option<Vec<(String, String)>> {
        Some(self.syncs.clone())
    }

    fn known_party_hosts(&self) -> Option<HostMap> {
        Some(self.hosts.read().unwrap().clone())
    }

    fn known_vetted_packages(&self) -> Option<Vec<ProtocolParticipantVettedState>> {
        Some(self.vetted.read().unwrap().clone())
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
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

fn upload_dar_raw(svc: &ExecutionService, dar_bytes: Vec<u8>, vet: bool) -> (u16, Json) {
    let mut query_params = HashMap::new();
    query_params.insert("vetAllPackages".to_string(), vet.to_string());
    let resp = dispatch_request(
        svc,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v2/dars".to_string(),
            query_params,
            headers: HashMap::new(),
            body: dar_bytes,
        },
    );
    let parsed = serde_json::from_slice(&resp.body).unwrap_or(Json::Null);
    (resp.status, parsed)
}

#[test]
fn l0_g3_vetting_list_filters_multiple_participants_and_validity_windows() {
    let alpha_uid = "alpha::1220aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let beta_uid = "beta::1220bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let sync_a = "synca::12201111111111111111111111111111111111111111111111111111111111111111";
    let sync_b = "syncb::12202222222222222222222222222222222222222222222222222222222222222222";

    let svc = ExecutionService::new();
    let sample_dar =
        std::fs::read(repo_root().join("contracts/target/sample-contract.dar")).unwrap();
    let sample_id = lf_archive::parse_dar_bytes(&sample_dar)
        .unwrap()
        .main_package_id;

    let (st, _) = upload_dar_raw(&svc, sample_dar, false);
    assert_eq!(st, 200);

    let remote_only_id = "remoteonlypkg0000000000000000000000000000000000000000000000000000";
    let vetted = vec![
        ProtocolParticipantVettedState {
            synchronizer_id: sync_a.to_string(),
            participant_id: alpha_uid.to_string(),
            serial: 2,
            packages: vec![ProtocolVettedPackage {
                package_id: sample_id.clone(),
                valid_from_micros: Some(1_700_000_000_000_000),
                valid_until_micros: Some(1_800_000_000_000_000),
            }],
        },
        ProtocolParticipantVettedState {
            synchronizer_id: sync_a.to_string(),
            participant_id: beta_uid.to_string(),
            serial: 5,
            packages: vec![
                ProtocolVettedPackage {
                    package_id: sample_id.clone(),
                    valid_from_micros: None,
                    valid_until_micros: None,
                },
                ProtocolVettedPackage {
                    package_id: remote_only_id.to_string(),
                    valid_from_micros: None,
                    valid_until_micros: None,
                },
            ],
        },
        ProtocolParticipantVettedState {
            synchronizer_id: sync_b.to_string(),
            participant_id: beta_uid.to_string(),
            serial: 1,
            packages: vec![ProtocolVettedPackage {
                package_id: sample_id,
                valid_from_micros: None,
                valid_until_micros: None,
            }],
        },
    ];
    let committer = Arc::new(MockTopologyCommitter::new(
        alpha_uid,
        vec![
            ("syncA".into(), sync_a.into()),
            ("syncB".into(), sync_b.into()),
        ],
        HostMap::new(),
        vetted,
    ));
    svc.set_committer(committer);

    // 1. Unfiltered returns all 3 entries (both alpha and beta across sync_a and sync_b) with bounds.
    let (st, all) = call(
        &svc,
        "POST",
        "/v2/package-vetting/list",
        &[],
        Some(json!({})),
    );
    assert_eq!(st, 200);
    let list = all["vettedPackages"].as_array().unwrap();
    assert_eq!(list.len(), 3, "{all}");
    assert_eq!(list[0]["participantId"], alpha_uid);
    assert_eq!(list[0]["topologySerial"], 2);
    assert_eq!(
        list[0]["packages"][0]["validFromInclusive"],
        "2023-11-14T22:13:20Z"
    );
    assert_eq!(
        list[0]["packages"][0]["validUntilExclusive"],
        "2027-01-15T08:00:00Z"
    );

    // 2. topologyStateFilter.participantIds (with PAR:: prefix stripped) + synchronizerIds filter.
    let (st, filtered) = call(
        &svc,
        "POST",
        "/v2/package-vetting/list",
        &[],
        Some(json!({
            "topologyStateFilter": {
                "participantIds": [format!("PAR::{beta_uid}")],
                "synchronizerIds": [sync_a]
            }
        })),
    );
    assert_eq!(st, 200);
    let flist = filtered["vettedPackages"].as_array().unwrap();
    assert_eq!(flist.len(), 1, "{filtered}");
    assert_eq!(flist[0]["participantId"], beta_uid);
    assert_eq!(flist[0]["synchronizerId"], sync_a);
    assert_eq!(flist[0]["topologySerial"], 5);
    assert_eq!(flist[0]["packages"].as_array().unwrap().len(), 2);

    // 3. Legacy `topologyFilter` field name still accepted.
    let (st, legacy) = call(
        &svc,
        "POST",
        "/v2/package-vetting/list",
        &[],
        Some(json!({
            "topologyFilter": {
                "participantIds": [alpha_uid]
            }
        })),
    );
    assert_eq!(st, 200);
    assert_eq!(legacy["vettedPackages"].as_array().unwrap().len(), 1);
    assert_eq!(legacy["vettedPackages"][0]["participantId"], alpha_uid);
}

fn build_minimal_dar(name: &str, version: &str) -> (String, Vec<u8>) {
    use lf_archive::proto::daml_lf::{archive_payload, Archive, ArchivePayload, HashFunction};
    use lf_archive::proto::daml_lf_2 as lf2;
    use prost::Message;
    use sha2::{Digest, Sha256};

    let pkg = lf2::Package {
        interned_strings: vec![name.to_string(), version.to_string()],
        metadata: Some(lf2::PackageMetadata {
            name_interned_str: 0,
            version_interned_str: 1,
            upgraded_package_id: None,
        }),
        ..Default::default()
    };
    let payload = ArchivePayload {
        minor: "1".to_string(),
        patch: 0,
        sum: Some(archive_payload::Sum::DamlLf2(pkg.encode_to_vec())),
    };
    let payload_bytes = payload.encode_to_vec();
    let pkg_id = hex::encode(Sha256::digest(&payload_bytes));
    let archive = Archive {
        hash_function: HashFunction::Sha256 as i32,
        payload: payload_bytes,
        hash: pkg_id.clone(),
    };
    let dalf_bytes = archive.encode_to_vec();
    let dalf_name = format!("{name}-{version}-{pkg_id}.dalf");
    let manifest = format!(
        "Manifest-Version: 1.0\r\nMain-Dalf: {dalf_name}\r\nDalfs: {dalf_name}\r\nFormat: daml-lf\r\nEncryption: non-encrypted\r\n"
    );

    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }

    let entries: [(&str, &[u8]); 2] = [
        ("META-INF/MANIFEST.MF", manifest.as_bytes()),
        (&dalf_name, &dalf_bytes),
    ];
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (entry_name, data) in entries {
        let name_bytes = entry_name.as_bytes();
        let offset = out.len() as u32;
        let crc = crc32(data);
        let len = data.len() as u32;
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    (pkg_id, out)
}

#[test]
fn l0_g4_validity_windows_semantic_versions_and_error_cases() {
    let alpha_uid = "alpha::1220aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let beta_uid = "beta::1220bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let sync_a = "synca::12201111111111111111111111111111111111111111111111111111111111111111";
    let sync_b = "syncb::12202222222222222222222222222222222222222222222222222222222222222222";
    let alice = "alice::1220aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let bob = "bob::1220bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let carol = "carol::1220cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    let svc = ExecutionService::new();
    let v1_dar =
        std::fs::read(repo_root().join("contracts/fixtures/sdx006-v1/target/sdx006-pkg.dar"))
            .unwrap();
    let v2_dar =
        std::fs::read(repo_root().join("contracts/fixtures/sdx006-v2/target/sdx006-pkg.dar"))
            .unwrap();
    let v1_id = lf_archive::parse_dar_bytes(&v1_dar)
        .unwrap()
        .main_package_id;
    let v2_id = lf_archive::parse_dar_bytes(&v2_dar)
        .unwrap()
        .main_package_id;
    let (v10_id, v10_dar) = build_minimal_dar("sdx006-pkg", "10.0.0");
    assert_eq!(upload_dar_raw(&svc, v1_dar, false).0, 200);
    assert_eq!(upload_dar_raw(&svc, v2_dar, false).0, 200);
    assert_eq!(upload_dar_raw(&svc, v10_dar, false).0, 200);

    let mut hosts = HostMap::new();
    hosts
        .entry(alice.to_string())
        .or_default()
        .insert(sync_a.to_string(), vec![(alpha_uid.to_string(), 1)]);
    hosts
        .entry(bob.to_string())
        .or_default()
        .insert(sync_a.to_string(), vec![(beta_uid.to_string(), 2)]);
    hosts
        .entry(carol.to_string())
        .or_default()
        .insert(sync_b.to_string(), vec![(beta_uid.to_string(), 1)]);

    // On sync_a:
    // - v1 is always valid for both alpha and beta
    // - v2 is valid for beta only in [2030-01-01, 2031-01-01)
    // - v10 (10.0.0) is valid for both alpha and beta in [2035-01-01, 2036-01-01)
    let ts_2030 = 1_893_456_000_000_000_i64; // 2030-01-01T00:00:00Z
    let ts_2031 = 1_924_992_000_000_000_i64; // 2031-01-01T00:00:00Z
    let ts_2035 = 2_051_222_400_000_000_i64; // 2035-01-01T00:00:00Z
    let ts_2036 = 2_082_758_400_000_000_i64; // 2036-01-01T00:00:00Z

    let vetted = vec![
        ProtocolParticipantVettedState {
            synchronizer_id: sync_a.to_string(),
            participant_id: alpha_uid.to_string(),
            serial: 1,
            packages: vec![
                ProtocolVettedPackage {
                    package_id: v1_id.clone(),
                    valid_from_micros: None,
                    valid_until_micros: None,
                },
                ProtocolVettedPackage {
                    package_id: v2_id.clone(),
                    valid_from_micros: None,
                    valid_until_micros: None,
                },
                ProtocolVettedPackage {
                    package_id: v10_id.clone(),
                    valid_from_micros: Some(ts_2035),
                    valid_until_micros: Some(ts_2036),
                },
            ],
        },
        ProtocolParticipantVettedState {
            synchronizer_id: sync_a.to_string(),
            participant_id: beta_uid.to_string(),
            serial: 1,
            packages: vec![
                ProtocolVettedPackage {
                    package_id: v1_id.clone(),
                    valid_from_micros: None,
                    valid_until_micros: None,
                },
                ProtocolVettedPackage {
                    package_id: v2_id.clone(),
                    valid_from_micros: Some(ts_2030),
                    valid_until_micros: Some(ts_2031),
                },
                ProtocolVettedPackage {
                    package_id: v10_id.clone(),
                    valid_from_micros: Some(ts_2035),
                    valid_until_micros: Some(ts_2036),
                },
            ],
        },
    ];

    let committer = Arc::new(MockTopologyCommitter::new(
        alpha_uid,
        vec![
            ("syncA".into(), sync_a.into()),
            ("syncB".into(), sync_b.into()),
        ],
        hosts,
        vetted,
    ));
    svc.set_committer(committer);

    // At 2030-01-01T00:00:00Z (inclusive start): v2 is valid for both -> picks v2.
    let (st, res_2030) = call(
        &svc,
        "POST",
        "/v2/interactive-submission/preferred-packages",
        &[],
        Some(json!({
            "packageVettingRequirements": [{
                "packageName": "sdx006-pkg",
                "parties": [alice, bob]
            }],
            "vettingValidAt": "2030-01-01T00:00:00Z"
        })),
    );
    assert_eq!(st, 200, "{res_2030}");
    assert_eq!(res_2030["synchronizerId"], sync_a);
    assert_eq!(res_2030["packageReferences"][0]["packageId"], v2_id);

    // At 2031-01-01T00:00:00Z (exclusive end): v2 has expired on beta -> falls back to v1!
    let (st, res_2031) = call(
        &svc,
        "POST",
        "/v2/interactive-submission/preferred-packages",
        &[],
        Some(json!({
            "packageVettingRequirements": [{
                "packageName": "sdx006-pkg",
                "parties": [alice, bob]
            }],
            "vettingValidAt": "2031-01-01T00:00:00Z"
        })),
    );
    assert_eq!(st, 200, "{res_2031}");
    assert_eq!(res_2031["packageReferences"][0]["packageId"], v1_id);

    // At 2035-06-01T00:00:00Z: 10.0.0 > 1.0.0 (semantic comparison, not lexicographic "10" < "2").
    let (st, res_2035) = call(
        &svc,
        "POST",
        "/v2/interactive-submission/preferred-packages",
        &[],
        Some(json!({
            "packageVettingRequirements": [{
                "packageName": "sdx006-pkg",
                "parties": [alice, bob]
            }],
            "vettingValidAt": "2035-06-01T00:00:00Z"
        })),
    );
    assert_eq!(st, 200, "{res_2035}");
    assert_eq!(res_2035["packageReferences"][0]["packageId"], v10_id);
    assert_eq!(res_2035["packageReferences"][0]["packageVersion"], "10.0.0");

    // Invalid vettingValidAt timestamp -> 400 INVALID_FIELD.
    let (st, bad_ts) = call(
        &svc,
        "POST",
        "/v2/interactive-submission/preferred-packages",
        &[],
        Some(json!({
            "packageVettingRequirements": [{
                "packageName": "sdx006-pkg",
                "parties": [alice]
            }],
            "vettingValidAt": "not-a-timestamp"
        })),
    );
    assert_eq!(st, 400);
    assert_eq!(bad_ts["code"], "INVALID_FIELD");

    // Disconnected synchronizerId -> 400 INVALID_PRESCRIBED_SYNCHRONIZER_ID.
    let (st, bad_sync) = call(
        &svc,
        "POST",
        "/v2/interactive-submission/preferred-packages",
        &[],
        Some(json!({
            "packageVettingRequirements": [{
                "packageName": "sdx006-pkg",
                "parties": [alice]
            }],
            "synchronizerId": "unknownsync::1220dead"
        })),
    );
    assert_eq!(st, 400);
    assert_eq!(bad_sync["code"], "INVALID_PRESCRIBED_SYNCHRONIZER_ID");

    // Parties on disjoint synchronizers (alice on sync_a, carol on sync_b) -> 400 INFORMEES_NOT_ACTIVE.
    let (st, no_common_sync) = call(
        &svc,
        "POST",
        "/v2/interactive-submission/preferred-packages",
        &[],
        Some(json!({
            "packageVettingRequirements": [{
                "packageName": "sdx006-pkg",
                "parties": [alice, carol]
            }]
        })),
    );
    assert_eq!(st, 400, "{no_common_sync}");
    assert_eq!(no_common_sync["code"], "INFORMEES_NOT_ACTIVE");

    // Synchronizer prescribed where not all informees are active -> 400 INVALID_PRESCRIBED_SYNCHRONIZER_ID.
    let (st, wrong_sync) = call(
        &svc,
        "POST",
        "/v2/interactive-submission/preferred-packages",
        &[],
        Some(json!({
            "packageVettingRequirements": [{
                "packageName": "sdx006-pkg",
                "parties": [alice, bob]
            }],
            "synchronizerId": sync_b
        })),
    );
    assert_eq!(st, 400, "{wrong_sync}");
    assert_eq!(wrong_sync["code"], "INVALID_PRESCRIBED_SYNCHRONIZER_ID");
}

#[test]
fn l0_g5_connected_synchronizers_permissions_query_and_validation() {
    let alpha_uid = "alpha::1220aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let beta_uid = "beta::1220bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let sync_a = "synca::12201111111111111111111111111111111111111111111111111111111111111111";
    let sync_b = "syncb::12202222222222222222222222222222222222222222222222222222222222222222";
    let p_sub = "psub::12201111111111111111111111111111111111111111111111111111111111111111";
    let p_conf = "pconf::12202222222222222222222222222222222222222222222222222222222222222222";
    let p_obs = "pobs::12203333333333333333333333333333333333333333333333333333333333333333";
    let p_unhosted =
        "unhosted::12204444444444444444444444444444444444444444444444444444444444444444";

    let mut hosts = HostMap::new();
    hosts
        .entry(p_sub.to_string())
        .or_default()
        .insert(sync_a.to_string(), vec![(alpha_uid.to_string(), 1)]);
    hosts
        .entry(p_conf.to_string())
        .or_default()
        .insert(sync_a.to_string(), vec![(alpha_uid.to_string(), 2)]);
    hosts.entry(p_obs.to_string()).or_default().insert(
        sync_b.to_string(),
        vec![(alpha_uid.to_string(), 3), (beta_uid.to_string(), 1)],
    );

    let svc = ExecutionService::new();
    let committer = Arc::new(MockTopologyCommitter::new(
        alpha_uid,
        vec![
            ("syncA".into(), sync_a.into()),
            ("syncB".into(), sync_b.into()),
        ],
        hosts,
        Vec::new(),
    ));
    svc.set_committer(committer);

    // 1. Omitted `party`: ALL connected synchronizers with PARTICIPANT_PERMISSION_UNSPECIFIED.
    let (st, no_party) = call(&svc, "GET", "/v2/state/connected-synchronizers", &[], None);
    assert_eq!(st, 200);
    assert_eq!(
        no_party,
        json!({
            "connectedSynchronizers": [
                {
                    "synchronizerAlias": "syncA",
                    "synchronizerId": sync_a,
                    "permission": "PARTICIPANT_PERMISSION_UNSPECIFIED"
                },
                {
                    "synchronizerAlias": "syncB",
                    "synchronizerId": sync_b,
                    "permission": "PARTICIPANT_PERMISSION_UNSPECIFIED"
                }
            ]
        })
    );

    // 2. Hosted Submission / Confirmation / Observation permissions on exact synchronizer only.
    for (party, exp_alias, exp_sync, exp_perm) in [
        (p_sub, "syncA", sync_a, "PARTICIPANT_PERMISSION_SUBMISSION"),
        (
            p_conf,
            "syncA",
            sync_a,
            "PARTICIPANT_PERMISSION_CONFIRMATION",
        ),
        (p_obs, "syncB", sync_b, "PARTICIPANT_PERMISSION_OBSERVATION"),
    ] {
        let (st, resp) = call(
            &svc,
            "GET",
            "/v2/state/connected-synchronizers",
            &[("party", party)],
            None,
        );
        assert_eq!(st, 200);
        assert_eq!(
            resp,
            json!({
                "connectedSynchronizers": [{
                    "synchronizerAlias": exp_alias,
                    "synchronizerId": exp_sync,
                    "permission": exp_perm
                }]
            }),
            "party={party}"
        );
    }

    // 3. Unhosted party returns empty list.
    let (st, unhosted) = call(
        &svc,
        "GET",
        "/v2/state/connected-synchronizers",
        &[("party", p_unhosted)],
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(unhosted, json!({ "connectedSynchronizers": [] }));

    // 4. Remote participant-id query returns remote participant's permission (`SUBMISSION` on beta).
    let (st, remote_q) = call(
        &svc,
        "GET",
        "/v2/state/connected-synchronizers",
        &[("party", p_obs), ("participant-id", beta_uid)],
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(
        remote_q,
        json!({
            "connectedSynchronizers": [{
                "synchronizerAlias": "syncB",
                "synchronizerId": sync_b,
                "permission": "PARTICIPANT_PERMISSION_SUBMISSION"
            }]
        })
    );

    // Also accepts Tapir camelCase `participantId`.
    let (st, camel_q) = call(
        &svc,
        "GET",
        "/v2/state/connected-synchronizers",
        &[("party", p_obs), ("participantId", beta_uid)],
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(camel_q, remote_q);

    // 5. Malformed party or participant-id returns 400 INVALID_FIELD.
    let (st, bad_party) = call(
        &svc,
        "GET",
        "/v2/state/connected-synchronizers",
        &[("party", "bad!party")],
        None,
    );
    assert_eq!(st, 400);
    assert_eq!(bad_party["code"], "INVALID_FIELD");

    let (st, bad_pid) = call(
        &svc,
        "GET",
        "/v2/state/connected-synchronizers",
        &[("participant-id", "missing-namespace")],
        None,
    );
    assert_eq!(st, 400);
    assert_eq!(bad_pid["code"], "INVALID_FIELD");
}

#[test]
fn l0_tracker_all_vetted_package_windows_and_hosting_state_filtering() {
    use canton_participant::topology_state::{decode, Tracker};
    use canton_participant::topology_wire as tw;
    use canton_proto::com::digitalasset::canton::crypto::v30::SigningKeyUsage;
    use canton_proto::com::digitalasset::canton::protocol::v30::{
        vetted_packages::VettedPackage, VettedPackages,
    };
    use canton_proto::com::digitalasset::canton::protocol::v31::party_to_participant::HostingParticipant;
    use canton_proto::com::digitalasset::canton::protocol::v31::{
        topology_mapping::Mapping, PartyToParticipant, TopologyMapping, TopologyTransaction,
    };
    use prost::Message;

    let k_party =
        tw::Ed25519Key::from_signing_key(ed25519_dalek::SigningKey::from_bytes(&[81u8; 32]));
    let k_alpha =
        tw::Ed25519Key::from_signing_key(ed25519_dalek::SigningKey::from_bytes(&[82u8; 32]));
    let alpha_uid = format!("alpha::{}", k_alpha.fingerprint);
    let p_nom = format!("nom::{}", k_party.fingerprint);
    let p_frz = format!("frz::{}", k_party.fingerprint);
    let p_onb = format!("onb::{}", k_party.fingerprint);

    let root_tx = |k: &tw::Ed25519Key| {
        let d =
            tw::namespace_delegation(&k.fingerprint, k.public_key(&[SigningKeyUsage::Namespace]));
        tw::stored_form(&tw::signed(d.clone(), vec![k.sign_transaction(&d)]))
    };
    let cert_bytes = tw::synchronizer_trust_certificate(
        &alpha_uid,
        &format!("sync::{}", k_alpha.fingerprint),
        vec![],
    );
    let cert = tw::stored_form(&tw::signed(
        cert_bytes.clone(),
        vec![k_alpha.sign_transaction(&cert_bytes)],
    ));

    let make_ptp = |party: &str, state: i32| {
        let raw = TopologyTransaction {
            operation: 1,
            serial: 1,
            mapping: Some(TopologyMapping {
                mapping: Some(Mapping::PartyToParticipant(PartyToParticipant {
                    party: party.to_string(),
                    threshold: 1,
                    participants: vec![HostingParticipant {
                        participant_uid: alpha_uid.clone(),
                        permission: 2, // Confirmation
                        state,
                    }],
                    party_signing_keys: None,
                })),
            }),
        }
        .encode_to_vec();
        let bytes = tw::versioned(raw, tw::TOPOLOGY_TRANSACTION_VERSION);
        tw::stored_form(&tw::signed(
            bytes.clone(),
            vec![
                k_party.sign_transaction(&bytes),
                k_alpha.sign_transaction(&bytes),
            ],
        ))
    };

    let mut pkg_wire = Vec::new();
    pkg_wire.push(0x0a);
    pkg_wire.push(7);
    pkg_wire.extend_from_slice(b"pkg-win");
    // valid_from_inclusive = { seconds: 100 }
    pkg_wire.extend_from_slice(&[0x12, 0x02, 0x08, 100]);
    // valid_until_exclusive = { seconds: 200 } (200 = 0xc8, 0x01 in varint)
    pkg_wire.extend_from_slice(&[0x1a, 0x03, 0x08, 0xc8, 0x01]);
    let vetted_pkg = VettedPackage::decode(pkg_wire.as_slice()).unwrap();

    #[expect(
        deprecated,
        reason = "VettedPackages proto includes deprecated package_ids field alongside packages"
    )]
    let vet_raw = TopologyTransaction {
        operation: 1,
        serial: 7,
        mapping: Some(TopologyMapping {
            mapping: Some(Mapping::VettedPackages(VettedPackages {
                participant_uid: alpha_uid.clone(),
                package_ids: Vec::new(),
                packages: vec![vetted_pkg],
            })),
        }),
    }
    .encode_to_vec();
    let vet_bytes = tw::versioned(vet_raw, tw::TOPOLOGY_TRANSACTION_VERSION);
    let vet_stored = tw::stored_form(&tw::signed(
        vet_bytes.clone(),
        vec![k_alpha.sign_transaction(&vet_bytes)],
    ));

    let entries = decode(&[
        (0, root_tx(&k_party)),
        (0, root_tx(&k_alpha)),
        (0, cert),
        (0, make_ptp(&p_nom, 1)), // HOSTING_STATE_NOMINATED
        (0, make_ptp(&p_frz, 2)), // HOSTING_STATE_FREEZING
        (0, make_ptp(&p_onb, 3)), // HOSTING_STATE_ONBOARDING
        (0, vet_stored),
    ])
    .unwrap();

    let tracker = Tracker::from_state(&entries, &format!("PAR::{alpha_uid}"));
    let windows = tracker.all_vetted_package_windows();
    let (serial, pkgs) = windows.get(&alpha_uid).expect("alpha vetted packages");
    assert_eq!(*serial, 7);
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0].package_id, "pkg-win");
    assert_eq!(pkgs[0].valid_from_inclusive, Some(100_000_000));
    assert_eq!(pkgs[0].valid_until_exclusive, Some(200_000_000));

    // Nominated and Freezing do NOT actively host; Onboarding DOES actively host.
    assert!(tracker.hosts_of(&p_nom).is_none());
    assert!(tracker.hosts_of(&p_frz).is_none());
    let (_, onb_hosts) = tracker.hosts_of(&p_onb).expect("onboarding hosts party");
    assert_eq!(onb_hosts, vec![(alpha_uid, 2)]);
}

#[cfg(feature = "protocol")]
mod l1_two_participants {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use canton_participant::node::Node;
    use canton_participant::sequencer_connect::{AuthKey, SequencerConnect};
    use canton_participant::topology_wire::ParticipantIdentity;
    use ledger_json_api::protocol::NodeCommitter;
    use ledger_json_api::service::ExecutionService;
    use serde_json::json;

    use super::{call, repo_root, upload_dar_raw};

    fn sample_dar() -> PathBuf {
        repo_root().join("contracts/target/sample-contract.dar")
    }

    fn v1_dar_bytes() -> Vec<u8> {
        std::fs::read(repo_root().join("contracts/fixtures/sdx006-v1/target/sdx006-pkg.dar"))
            .unwrap()
    }

    fn v2_dar_bytes() -> Vec<u8> {
        std::fs::read(repo_root().join("contracts/fixtures/sdx006-v2/target/sdx006-pkg.dar"))
            .unwrap()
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

    fn open_participant(url: &str, physical: &str, sync_uid: &str, name: &str) -> (Node, String) {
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
        let node = Node::open(identity, client, token, physical, &sample_dar(), cursor)
            .expect("open participant node");
        (node, uid)
    }

    fn attach_service(node: Node) -> Arc<ExecutionService> {
        let service = Arc::new(ExecutionService::new());
        service.load_dar(&sample_dar()).expect("load DAR");
        let committer = Arc::new(
            NodeCommitter::new(node, "sample-contract", Duration::from_secs(30))
                .with_alias("testsync"),
        );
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
    fn l1_two_participants_vetting_list_preferred_packages_and_connected_synchronizers() {
        let (url, physical, sync_uid) = synchronizer();
        let (alpha_node, _alpha_uid) = open_participant(&url, &physical, &sync_uid, "alpha");
        let (beta_node, beta_uid) = open_participant(&url, &physical, &sync_uid, "beta");

        let alpha = attach_service(alpha_node);
        let beta = attach_service(beta_node);

        let alice = alpha.protocol_party("alice").unwrap().unwrap();
        let bob = beta.protocol_party("bob").unwrap().unwrap();

        let v1 = v1_dar_bytes();
        let v2 = v2_dar_bytes();
        let v1_id = lf_archive::parse_dar_bytes(&v1).unwrap().main_package_id;
        let v2_id = lf_archive::parse_dar_bytes(&v2).unwrap().main_package_id;

        // Upload + vet v1 and v2 on alpha; upload + vet ONLY v2 on beta.
        assert_eq!(upload_dar_raw(&alpha, v1, true).0, 200);
        assert_eq!(upload_dar_raw(&alpha, v2.clone(), true).0, 200);
        assert_eq!(upload_dar_raw(&beta, v2, true).0, 200);

        // G3: alpha's /v2/package-vetting/list discovers beta's vetted v2 and supports participantIds filter.
        eventually(
            "alpha did not observe beta's vetted v2 in /v2/package-vetting/list",
            || {
                let (st, resp) = call(
                    &alpha,
                    "POST",
                    "/v2/package-vetting/list",
                    &[],
                    Some(json!({
                        "topologyStateFilter": {
                            "participantIds": [beta_uid]
                        }
                    })),
                );
                if st != 200 {
                    return false;
                }
                let entries = resp["vettedPackages"].as_array().unwrap();
                entries.len() == 1
                    && entries[0]["participantId"] == beta_uid
                    && entries[0]["synchronizerId"] == sync_uid
                    && entries[0]["packages"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|p| p["packageId"] == v2_id)
            },
        );

        // G4: alpha queries preferred-packages with [alice, bob] -> succeeds with REAL synchronizerId and v2!
        eventually("alpha did not observe bob for preferred-packages", || {
            let (st, resp) = call(
                &alpha,
                "POST",
                "/v2/interactive-submission/preferred-packages",
                &[],
                Some(json!({
                    "packageVettingRequirements": [{
                        "packageName": "sdx006-pkg",
                        "parties": [alice, bob]
                    }]
                })),
            );
            st == 200
                && resp["synchronizerId"] == sync_uid
                && resp["packageReferences"][0]["packageId"] == v2_id
                && resp["packageReferences"][0]["packageVersion"] == "2.0.0"
        });

        // G4 preferred-package-version also resolves [alice, bob] to v2 on real synchronizerId.
        let (st, pref_ver) = call(
            &alpha,
            "GET",
            "/v2/interactive-submission/preferred-package-version",
            &[
                ("package-name", "sdx006-pkg"),
                ("parties", &format!("{alice},{bob}")),
            ],
            None,
        );
        assert_eq!(st, 200, "{pref_ver}");
        assert_eq!(pref_ver["packagePreference"]["synchronizerId"], sync_uid);
        assert_eq!(
            pref_ver["packagePreference"]["packageReference"]["packageId"],
            v2_id
        );

        // G4 negative control: unknown remote party still returns 404 UNKNOWN_INFORMEES.
        let (st, unk) = call(
            &alpha,
            "POST",
            "/v2/interactive-submission/preferred-packages",
            &[],
            Some(json!({
                "packageVettingRequirements": [{
                    "packageName": "sdx006-pkg",
                    "parties": ["nobody::1220deadbeef"]
                }]
            })),
        );
        assert_eq!(st, 404, "{unk}");
        assert_eq!(unk["code"], "UNKNOWN_INFORMEES");

        // G5: omitted party -> UNSPECIFIED; local alice -> SUBMISSION; remote bob on alpha -> [];
        // remote bob with participant-id=beta_uid -> SUBMISSION.
        let (st, cs_none) = call(
            &alpha,
            "GET",
            "/v2/state/connected-synchronizers",
            &[],
            None,
        );
        assert_eq!(st, 200);
        assert_eq!(
            cs_none["connectedSynchronizers"][0]["permission"],
            "PARTICIPANT_PERMISSION_UNSPECIFIED"
        );
        assert_eq!(
            cs_none["connectedSynchronizers"][0]["synchronizerId"],
            sync_uid
        );

        let (st, cs_alice) = call(
            &alpha,
            "GET",
            "/v2/state/connected-synchronizers",
            &[("party", &alice)],
            None,
        );
        assert_eq!(st, 200);
        assert_eq!(
            cs_alice["connectedSynchronizers"][0]["permission"],
            "PARTICIPANT_PERMISSION_SUBMISSION"
        );

        let (st, cs_bob_local) = call(
            &alpha,
            "GET",
            "/v2/state/connected-synchronizers",
            &[("party", &bob)],
            None,
        );
        assert_eq!(st, 200);
        assert_eq!(cs_bob_local["connectedSynchronizers"], json!([]));

        let (st, cs_bob_remote) = call(
            &alpha,
            "GET",
            "/v2/state/connected-synchronizers",
            &[("party", &bob), ("participant-id", &beta_uid)],
            None,
        );
        assert_eq!(st, 200);
        assert_eq!(
            cs_bob_remote["connectedSynchronizers"][0]["permission"],
            "PARTICIPANT_PERMISSION_SUBMISSION"
        );

        // Now beta unvets v2 -> alpha observes no common vetted version and fails with NO_PREFERRED_PACKAGES_FOUND!
        let (st, unvet_resp) = call(
            &beta,
            "POST",
            "/v2/package-vetting/update",
            &[],
            Some(json!({
                "synchronizerId": sync_uid,
                "changes": [{
                    "operation": {
                        "Unvet": {
                            "value": {
                                "packages": [{ "packageId": v2_id }]
                            }
                        }
                    }
                }]
            })),
        );
        assert_eq!(st, 200, "{unvet_resp}");
        assert_ne!(v1_id, v2_id);

        eventually(
            "alpha still succeeded preferred-packages after beta unvetted v2",
            || {
                let (st, err) = call(
                    &alpha,
                    "POST",
                    "/v2/interactive-submission/preferred-packages",
                    &[],
                    Some(json!({
                        "packageVettingRequirements": [{
                            "packageName": "sdx006-pkg",
                            "parties": [alice, bob]
                        }]
                    })),
                );
                st == 400 && err["code"] == "NO_PREFERRED_PACKAGES_FOUND"
            },
        );
    }
}
