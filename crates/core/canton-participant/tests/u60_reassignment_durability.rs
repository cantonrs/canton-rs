//! Integration tests for U-60-R2 reassignment durability, write-ahead crash recovery,
//! non-reassigning participant semantics, fail-closed journal loading, `RA` rejection/expiry
//! retries, and `SharedUnassignments` `Completed` dominance.
#![allow(clippy::unwrap_used, reason = "integration test")]
#![cfg(feature = "sequencer-grpc")]

use canton_participant::confirmation_wire::Outcome;
use canton_participant::multi_node::logical;
use canton_participant::participant_runtime::{Config, Runtime, SharedUnassignments, Step};
use canton_participant::reassignment_submit::{assignment, unassignment, Assignment, Unassignment};
use canton_participant::reassignment_wire::reassignment_id;
use canton_participant::sequencing_wire::Delivered;
use canton_participant::state_store::{FileStore, StateStore};
use canton_participant::submit::{build_create, Context, Create, Peer, Randomness, StoredContract};
use canton_participant::topology_wire::{
    mediator_synchronizer_state, owner_to_key_mapping, signed, stored_form, versioned,
    ParticipantIdentity,
};
use canton_participant::value_forms::forms;
use canton_participant::view_acs::Timeouts;
use canton_participant::view_conformance::Engine;
use canton_proto::com::digitalasset::canton::crypto::v30::{
    public_key::Key, PublicKey as ProtoPublicKey, SigningKeyUsage,
};
use canton_proto::com::digitalasset::canton::protocol::v30::{
    typed_signed_protocol_message_content::SomeSignedProtocolMessage, verdict::SomeVerdict,
    ConfirmationResultMessage, MediatorReject, SignedTopologyTransaction,
    TypedSignedProtocolMessageContent, Verdict,
};
use lf_eval::typed_json::Types;
use lf_eval::{Value, World};
use prost::Message;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const SYNC_A: &str = "synca::1220aa::37-0";
const SYNC_B: &str = "syncb::1220bb::37-0";
const NOW: i64 = 1_000_000_000_000;
const REQUEST: i64 = NOW + 5;

struct Counter(u64);
impl Randomness for Counter {
    fn fresh(&mut self, label: &str) -> [u8; 32] {
        self.0 += 1;
        canton_algo::hash::sha256_with_purpose(1, format!("{label}-{}", self.0).as_bytes())
    }
}

fn dar() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/target/sample-contract.dar")
}

fn raw_key(identity: &ParticipantIdentity) -> canton_algo::signing::PublicKey {
    canton_algo::member_signature::own_ed25519_key(&identity.signing_key.spki_der).unwrap()
}

fn unique_temp_dir(label: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "canton_rs_u60_r2_{label}_{}_{}_{}",
        std::process::id(),
        seq,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

type Addressed = (Vec<String>, Vec<u8>);

struct Built {
    me: ParticipantIdentity,
    erin: String,
    stored: StoredContract,
}

fn build_contract_for(owner: &ParticipantIdentity, seed: u64) -> (String, StoredContract) {
    let erin = owner.party_id("erin");
    let world = World::open(&dar()).unwrap();
    let types = Types::new(&world);
    let ty = types
        .template(world.main_package_id(), "AssetHolding:AssetHolding")
        .unwrap();
    let holding = Value::Record {
        tycon: Some("AssetHolding:AssetHolding".into()),
        fields: vec![
            ("bank".into(), Value::Party(erin.clone())),
            ("owner".into(), Value::Party(erin.clone())),
            ("auditor".into(), Value::Party(erin.clone())),
            ("assetSymbol".into(), Value::Text("USD".into())),
            (
                "amount".into(),
                Value::Numeric {
                    coeff: 1_005_000_000_000,
                    scale: 10,
                },
            ),
        ],
    };
    let (arg, hash_arg) = forms(&types, &ty, &holding).unwrap();
    let host = peer_of(owner);
    let built = build_create(
        &Context {
            identity: owner,
            synchronizer: SYNC_A,
            mediator_group: 0,
            user_id: "rust-user",
        },
        &Create {
            package_name: "sample-contract",
            package_id: world.main_package_id(),
            module: vec!["AssetHolding".into()],
            name: vec!["AssetHolding".into()],
            arg,
            hash_arg,
            signatories: vec![erin.clone()],
            stakeholders: vec![erin.clone()],
            hosts: vec![host],
            command_id: format!("cmd-{seed}"),
            key: None,
        },
        NOW,
        &mut Counter(seed),
    )
    .unwrap();
    let stored = StoredContract {
        contract_id_hex: built.contract_id_hex,
        instance: built.instance,
        package_id: world.main_package_id().to_string(),
        module: vec!["AssetHolding".into()],
        name: vec!["AssetHolding".into()],
        signatories: vec![erin.clone()],
        stakeholders: vec![erin.clone()],
    };
    (erin, stored)
}

fn build(me: ParticipantIdentity, seed: u64) -> Built {
    let (erin, stored) = build_contract_for(&me, seed);
    Built { me, erin, stored }
}

fn peer_of(id: &ParticipantIdentity) -> Peer {
    Peer {
        member: id.member(),
        encryption_spki: id.encryption_spki().to_vec(),
        fingerprint: id.encryption_fingerprint(),
    }
}

fn groups_with_member(groups: &[Vec<String>], member: &str) -> Option<Vec<String>> {
    let mut to: Vec<String> = groups
        .iter()
        .filter(|g| g.iter().any(|m| m == member))
        .flatten()
        .cloned()
        .collect();
    to.sort();
    to.dedup();
    (!to.is_empty()).then_some(to)
}

fn delivery(physical_sync: &str, envelopes: Vec<Addressed>, at: i64) -> Delivered {
    Delivered {
        timestamp_micros: at,
        previous_timestamp_micros: None,
        physical_synchronizer_id: physical_sync.into(),
        message_id: None,
        recipients: envelopes.iter().map(|(to, _)| to.clone()).collect(),
        envelope_signatures: envelopes.iter().map(|_| vec![]).collect(),
        envelopes: envelopes.into_iter().map(|(_, c)| c).collect(),
        signatures: vec![],
        error: None,
        event_bytes: vec![],
        timestamp_of_signing_key_micros: None,
    }
}

fn verdict_event(
    physical_sync: &str,
    member: &str,
    request_id: i64,
    root_hash: &[u8],
    mediator: &ParticipantIdentity,
    approve: bool,
    at: i64,
) -> Delivered {
    let verdict = if approve {
        SomeVerdict::Approve(())
    } else {
        SomeVerdict::MediatorReject(MediatorReject {
            reason: None,
            is_malformed: false,
        })
    };
    let message = ConfirmationResultMessage {
        physical_synchronizer_id: physical_sync.into(),
        view_type: 1,
        request_id,
        root_hash: root_hash.to_vec(),
        verdict: Some(Verdict {
            some_verdict: Some(verdict),
        }),
    };
    let typed = TypedSignedProtocolMessageContent {
        some_signed_protocol_message: Some(SomeSignedProtocolMessage::ConfirmationResult(
            versioned(message.encode_to_vec(), 30),
        )),
    };
    let content = versioned(typed.encode_to_vec(), 30);
    let mut hash = vec![0x12, 0x20];
    hash.extend_from_slice(&canton_algo::hash::sha256_with_purpose(38, &content));
    let mut event = delivery(physical_sync, vec![(vec![member.to_string()], content)], at);
    event.envelope_signatures = vec![vec![mediator.signing_key.sign_bytes(&hash)]];
    event
}

fn mediator_keys(mediator: &ParticipantIdentity) -> SignedTopologyTransaction {
    let bytes = owner_to_key_mapping(
        &format!("MED::{}", mediator.uid()),
        vec![ProtoPublicKey {
            key: Some(Key::SigningPublicKey(
                mediator
                    .signing_key
                    .public_key(&[SigningKeyUsage::Protocol]),
            )),
        }],
    );
    signed(bytes, vec![])
}

fn base_config(me: &ParticipantIdentity, physical_sync: &str) -> Config {
    Config {
        member: me.member(),
        encryption_fingerprint: me.encryption_fingerprint(),
        encryption_secret: *me.encryption_secret(),
        hosted_parties: Vec::new(),
        timeouts: Timeouts::default(),
        submitter_keys: Vec::new(),
        mediator_keys: Vec::new(),
        peer_encryption_keys: Default::default(),
        physical_synchronizer_id: physical_sync.to_string(),
        follow_topology: true,
        topology_change_delay_micros: 250_000,
    }
}

fn topology_entries(
    me: &ParticipantIdentity,
    physical_sync: &str,
    mediator: &ParticipantIdentity,
    extra: &[SignedTopologyTransaction],
) -> Vec<canton_participant::topology_state::Entry> {
    let logical_sync = logical(physical_sync);
    let mut transactions = me.onboarding_transactions(&logical_sync);
    let med_uid = mediator.uid();
    transactions.push(mediator_keys(mediator));
    transactions.push(signed(
        mediator_synchronizer_state(&logical_sync, 0, 1, &[med_uid.as_str()]),
        vec![],
    ));
    transactions.extend_from_slice(extra);
    let state: Vec<(i64, Vec<u8>)> = transactions.iter().map(|t| (0, stored_form(t))).collect();
    canton_participant::topology_state::decode(&state).unwrap()
}

fn open_following_with_store(
    me: &ParticipantIdentity,
    physical_sync: &str,
    mediator: &ParticipantIdentity,
    extra: &[SignedTopologyTransaction],
    store: Option<Arc<dyn StateStore>>,
) -> Result<Runtime, String> {
    let entries = topology_entries(me, physical_sync, mediator, extra);
    let mut rt = Runtime::open_in(
        base_config(me, physical_sync),
        Engine::load(&dar()).unwrap(),
        store,
        0,
    )?;
    rt.load_topology_state(&entries)?;
    rt.trust_own_submissions(raw_key(me), &me.uid());
    Ok(rt)
}

fn open_following_on_dir(
    me: &ParticipantIdentity,
    physical_sync: &str,
    mediator: &ParticipantIdentity,
    extra: &[SignedTopologyTransaction],
    dir: Option<&Path>,
) -> Runtime {
    let store = dir.map(|d| FileStore::new(d).unwrap() as Arc<dyn StateStore>);
    open_following_with_store(me, physical_sync, mediator, extra, store).unwrap()
}

fn outcome(step: &Step) -> Outcome {
    assert_eq!(
        step.to_send.len(),
        1,
        "expected one answer: {:?}",
        step.notes
    );
    step.to_send[0].decision().outcome.clone()
}

fn standard_extra(b: &Built) -> Vec<SignedTopologyTransaction> {
    vec![
        b.me.party_hosting_at_serial("erin", &[(&b.me.uid(), 1)], 1),
        b.me.vetting_transaction(std::slice::from_ref(&b.stored.package_id)),
    ]
}

fn make_unassign(
    b: &Built,
    reassigning: &[String],
    seed: u64,
    cmd: &str,
) -> (Vec<Addressed>, Vec<u8>) {
    let host = peer_of(&b.me);
    let built = unassignment(
        &b.me,
        &Unassignment {
            source: SYNC_A,
            target: SYNC_B,
            target_time_micros: NOW,
            instance: &b.stored.instance,
            current_counter: 0,
            submitter: &b.erin,
            command_id: cmd,
            user_id: "rust-user",
            reassigning_participant_uids: reassigning,
            recipients: std::slice::from_ref(&host),
            now_micros: NOW,
        },
        &mut Counter(seed),
    )
    .unwrap();
    let envs = built
        .envelopes
        .into_iter()
        .filter_map(|(groups, content)| {
            groups_with_member(&groups, &b.me.member()).map(|to| (to, content))
        })
        .collect();
    (envs, built.root_hash)
}

struct AssignSpec<'a> {
    submitter_id: &'a ParticipantIdentity,
    submitter_party: &'a str,
    stored: &'a StoredContract,
    unassign_ts: i64,
    rid: &'a str,
    reassigning: &'a [String],
    recipients: &'a [Peer],
    receiver_member: &'a str,
    seed: u64,
    cmd: &'a str,
}

fn make_assign(spec: &AssignSpec<'_>) -> (Vec<Addressed>, Vec<u8>) {
    let built = assignment(
        spec.submitter_id,
        &Assignment {
            source: SYNC_A,
            target: SYNC_B,
            unassignment_time_micros: spec.unassign_ts,
            reassignment_id: spec.rid,
            instance: &spec.stored.instance,
            counter: 1,
            submitter: spec.submitter_party,
            command_id: spec.cmd,
            user_id: "rust-user",
            reassigning_participant_uids: spec.reassigning,
            recipients: spec.recipients,
            now_micros: NOW,
        },
        &mut Counter(spec.seed),
    )
    .unwrap();
    let envs = built
        .envelopes
        .into_iter()
        .filter_map(|(groups, content)| {
            groups_with_member(&groups, spec.receiver_member).map(|to| (to, content))
        })
        .collect();
    (envs, built.root_hash)
}

fn make_self_assign(
    b: &Built,
    unassign_ts: i64,
    rid: &str,
    reassigning: &[String],
    seed: u64,
    cmd: &str,
) -> (Vec<Addressed>, Vec<u8>) {
    let host = peer_of(&b.me);
    make_assign(&AssignSpec {
        submitter_id: &b.me,
        submitter_party: &b.erin,
        stored: &b.stored,
        unassign_ts,
        rid,
        reassigning,
        recipients: std::slice::from_ref(&host),
        receiver_member: &b.me.member(),
        seed,
        cmd,
    })
}

/// Fault-injecting `StateStore` wrapper that fails a configured `(key, line_prefix)` append once
/// and logs the exact sequence of journal appends to prove write-ahead ordering.
struct FaultInjectStore {
    inner: Arc<FileStore>,
    fail_once: Mutex<Option<(String, String)>>,
    appends: Mutex<Vec<(String, String)>>,
}

impl FaultInjectStore {
    fn new(inner: Arc<FileStore>) -> Self {
        Self {
            inner,
            fail_once: Mutex::new(None),
            appends: Mutex::new(Vec::new()),
        }
    }

    fn arm_fail_once(&self, key: &str, line_prefix: &str) {
        *self.fail_once.lock().unwrap() = Some((key.to_string(), line_prefix.to_string()));
    }

    fn take_appends(&self) -> Vec<(String, String)> {
        std::mem::take(&mut *self.appends.lock().unwrap())
    }
}

impl StateStore for FaultInjectStore {
    fn read(&self, key: &str) -> Result<Option<String>, String> {
        self.inner.read(key)
    }

    fn write(&self, key: &str, text: &str) -> Result<(), String> {
        self.inner.write(key, text)
    }

    fn append(&self, key: &str, line: &str) -> Result<(), String> {
        self.appends
            .lock()
            .unwrap()
            .push((key.to_string(), line.to_string()));
        let mut guard = self.fail_once.lock().unwrap();
        let should_fail = guard
            .as_ref()
            .filter(|(target_key, prefix)| key == target_key && line.starts_with(prefix))
            .map(|(_, prefix)| format!("injected crash before {key} append {prefix}"));
        if let Some(msg) = should_fail {
            *guard = None;
            return Err(msg);
        }
        drop(guard);
        self.inner.append(key, line)
    }

    fn create_new(&self, key: &str, text: &str) -> Result<bool, String> {
        self.inner.create_new(key, text)
    }

    fn describe(&self) -> String {
        format!("fault-inject({})", self.inner.describe())
    }
}

fn run_approved_unassign(
    b: &Built,
    mediator: &ParticipantIdentity,
    rt_a: &mut Runtime,
    unassign_ts: i64,
    seed: u64,
) -> String {
    let reassigning = vec![b.me.uid()];
    let (u_envs, u_root) = make_unassign(b, &reassigning, seed, "unassign-ab");
    let s_u = rt_a.step(&delivery(SYNC_A, u_envs, unassign_ts)).unwrap();
    assert_eq!(outcome(&s_u), Outcome::Approve, "{:?}", s_u.notes);
    rt_a.step(&verdict_event(
        SYNC_A,
        &b.me.member(),
        unassign_ts,
        &u_root,
        mediator,
        true,
        unassign_ts + 10,
    ))
    .unwrap();
    reassignment_id(
        "synca::1220aa",
        "syncb::1220bb",
        unassign_ts,
        &[(&b.stored.contract_id_hex, 1)],
    )
}

/// U-60-R2-F1 (i): Restart between Phase 3 (`BX` in `ledger.journal` + `PA` in
/// `stored-unassignments.journal`) and Phase 7 `Approve` verdict preserves `PA` and marks
/// `Completed` upon approval.
#[test]
fn u60_r2_f1_phase3_to_phase7_restart_preserves_pending_assignment_and_completes() {
    let b = build(ParticipantIdentity::generate("u60-f1-p3p7"), 100);
    let mediator = ParticipantIdentity::generate("u60-f1-p3p7-m");
    let extra = standard_extra(&b);
    let base_dir = unique_temp_dir("f1_p3_p7");
    let dir_a = base_dir.join("sync-a");
    let dir_b = base_dir.join("sync-b");
    let reassigning = vec![b.me.uid()];
    let unassign_ts = REQUEST;
    let assign_ts = unassign_ts + 20;

    let (rid, assign_root) = {
        let shared = SharedUnassignments::default();
        let mut rt_a = open_following_on_dir(&b.me, SYNC_A, &mediator, &extra, Some(&dir_a));
        let mut rt_b = open_following_on_dir(&b.me, SYNC_B, &mediator, &extra, Some(&dir_b));
        rt_a.share_unassignments(shared.clone());
        rt_b.share_unassignments(shared);

        let rid = run_approved_unassign(&b, &mediator, &mut rt_a, unassign_ts, 110);
        assert!(rt_b.known_unassignment(&rid).is_some());

        let (a_envs, a_root) =
            make_self_assign(&b, unassign_ts, &rid, &reassigning, 120, "f1-p3p7-assign");
        let s_a = rt_b.step(&delivery(SYNC_B, a_envs, assign_ts)).unwrap();
        assert_eq!(outcome(&s_a), Outcome::Approve, "{:?}", s_a.notes);
        assert!(!rt_b.ledger.is_active(&b.stored.contract_id_hex));
        assert!(!rt_b.is_assignment_completed(&rid));
        (rid, a_root)
    };

    // Verify both journals durably hold the in-flight state before restart.
    let unassign_journal =
        std::fs::read_to_string(dir_b.join("stored-unassignments.journal")).unwrap();
    assert!(
        unassign_journal.contains(&format!("PA\t{assign_ts}\t{rid}\n")),
        "PA must be persisted after Phase 3, got: {unassign_journal:?}"
    );
    let ledger_journal = std::fs::read_to_string(dir_b.join("ledger.journal")).unwrap();
    assert!(
        ledger_journal.contains(&format!("BX\t{assign_ts}\t")),
        "BX must be persisted after Phase 3"
    );

    // Restart both runtimes before Phase 7 arrives.
    let shared = SharedUnassignments::default();
    let mut rt_a2 = open_following_on_dir(&b.me, SYNC_A, &mediator, &extra, Some(&dir_a));
    let mut rt_b2 = open_following_on_dir(&b.me, SYNC_B, &mediator, &extra, Some(&dir_b));
    rt_a2.share_unassignments(shared.clone());
    rt_b2.share_unassignments(shared);

    let step_v = rt_b2
        .step(&verdict_event(
            SYNC_B,
            &b.me.member(),
            assign_ts,
            &assign_root,
            &mediator,
            true,
            assign_ts + 10,
        ))
        .unwrap();
    assert_eq!(step_v.verdicts, vec![(assign_ts, true)]);
    assert!(rt_b2.ledger.is_active(&b.stored.contract_id_hex));
    assert!(
        rt_b2.is_assignment_completed(&rid),
        "Phase 7 approval after Phase 3->7 restart must mark Completed"
    );
    assert!(rt_b2.known_unassignment(&rid).is_none());

    // Replay must now be rejected with AssignmentCompleted.
    let (replay_envs, _) =
        make_self_assign(&b, unassign_ts, &rid, &reassigning, 130, "f1-p3p7-replay");
    let s_replay = rt_b2
        .step(&delivery(SYNC_B, replay_envs, assign_ts + 20))
        .unwrap();
    assert!(
        matches!(outcome(&s_replay), Outcome::Reject(ref why) if why.contains("AssignmentCompleted")),
        "replay must reject with AssignmentCompleted, got {:?}",
        outcome(&s_replay)
    );

    let _ = std::fs::remove_dir_all(&base_dir);
}

/// U-60-R2-F1 (ii): Phase 7 mid-crash AFTER `CA` (and `A` for unassignment) is written to
/// `stored-unassignments.journal` and BEFORE `ledger.resolve` writes `R` to `ledger.journal`.
/// On restart and verdict redelivery, both ACS and completion converge cleanly.
#[test]
fn u60_r2_f1_phase7_crash_after_ca_before_ledger_resolve_converges_on_redelivery() {
    let b = build(ParticipantIdentity::generate("u60-f1-p7mid"), 200);
    let mediator = ParticipantIdentity::generate("u60-f1-p7mid-m");
    let extra = standard_extra(&b);
    let base_dir = unique_temp_dir("f1_p7_mid");
    let dir_a = base_dir.join("sync-a");
    let dir_b = base_dir.join("sync-b");
    let reassigning = vec![b.me.uid()];
    let unassign_ts = REQUEST;
    let assign_ts = unassign_ts + 20;

    // 1. Also verify unassignment write-ahead (`A` written before `R` in ledger.journal).
    let (u_root, rid) = {
        let store_a = Arc::new(FaultInjectStore::new(FileStore::new(&dir_a).unwrap()));
        let mut rt_a = open_following_with_store(
            &b.me,
            SYNC_A,
            &mediator,
            &extra,
            Some(Arc::clone(&store_a) as Arc<dyn StateStore>),
        )
        .unwrap();
        let (u_envs, u_root) = make_unassign(&b, &reassigning, 210, "f1-p7-unassign");
        let s_u = rt_a.step(&delivery(SYNC_A, u_envs, unassign_ts)).unwrap();
        assert_eq!(outcome(&s_u), Outcome::Approve);
        store_a.take_appends();
        store_a.arm_fail_once("ledger.journal", &format!("R\t{unassign_ts}\t"));
        let err = rt_a
            .step(&verdict_event(
                SYNC_A,
                &b.me.member(),
                unassign_ts,
                &u_root,
                &mediator,
                true,
                unassign_ts + 10,
            ))
            .unwrap_err();
        assert!(err.contains("injected crash"), "unexpected err: {err}");
        let appends = store_a.take_appends();
        assert_eq!(
            appends[0],
            (
                "stored-unassignments.journal".to_string(),
                format!("A\t{unassign_ts}")
            ),
            "unassignment A must be written BEFORE ledger.resolve R: {appends:?}"
        );
        let rid = reassignment_id(
            "synca::1220aa",
            "syncb::1220bb",
            unassign_ts,
            &[(&b.stored.contract_id_hex, 1)],
        );
        (u_root, rid)
    };

    // Restart A after mid-Phase-7 crash, redeliver unassignment verdict, then run assignment with mid-Phase-7 crash on B.
    let assign_root = {
        let shared = SharedUnassignments::default();
        let mut rt_a = open_following_on_dir(&b.me, SYNC_A, &mediator, &extra, Some(&dir_a));
        let store_b = Arc::new(FaultInjectStore::new(FileStore::new(&dir_b).unwrap()));
        let mut rt_b = open_following_with_store(
            &b.me,
            SYNC_B,
            &mediator,
            &extra,
            Some(Arc::clone(&store_b) as Arc<dyn StateStore>),
        )
        .unwrap();
        rt_a.share_unassignments(shared.clone());
        rt_b.share_unassignments(shared);

        // Redeliver unassignment Approve verdict on A -> ledger finishes cleanly while stored unassignment is already present.
        let s_uv = rt_a
            .step(&verdict_event(
                SYNC_A,
                &b.me.member(),
                unassign_ts,
                &u_root,
                &mediator,
                true,
                unassign_ts + 10,
            ))
            .unwrap();
        assert_eq!(s_uv.verdicts, vec![(unassign_ts, true)]);
        assert!(rt_b.known_unassignment(&rid).is_some());

        // Phase 3 assignment on B.
        let (a_envs, a_root) =
            make_self_assign(&b, unassign_ts, &rid, &reassigning, 220, "f1-p7-assign");
        let s_a = rt_b.step(&delivery(SYNC_B, a_envs, assign_ts)).unwrap();
        assert_eq!(outcome(&s_a), Outcome::Approve);

        // Inject crash right before `ledger.resolve` writes `R\t{assign_ts}\t1`!
        store_b.take_appends();
        store_b.arm_fail_once("ledger.journal", &format!("R\t{assign_ts}\t"));
        let err = rt_b
            .step(&verdict_event(
                SYNC_B,
                &b.me.member(),
                assign_ts,
                &a_root,
                &mediator,
                true,
                assign_ts + 10,
            ))
            .unwrap_err();
        assert!(err.contains("injected crash"), "unexpected err: {err}");

        // Prove CA was appended BEFORE ledger.resolve attempted R.
        let appends = store_b.take_appends();
        assert_eq!(
            appends[0],
            (
                "stored-unassignments.journal".to_string(),
                format!("CA\t{assign_ts}")
            ),
            "CA must be written BEFORE ledger.resolve R: {appends:?}"
        );
        let ledger_disk = std::fs::read_to_string(dir_b.join("ledger.journal")).unwrap();
        assert!(
            ledger_disk.contains(&format!("BX\t{assign_ts}\t")),
            "BX must remain in ledger.journal"
        );
        assert!(
            !ledger_disk.contains(&format!("R\t{assign_ts}\t")),
            "R must NOT have been written to ledger.journal yet"
        );
        a_root
    };

    // Restart B cleanly after mid-Phase-7 crash: CA is already durable, BX is still in flight.
    let shared = SharedUnassignments::default();
    let mut rt_a2 = open_following_on_dir(&b.me, SYNC_A, &mediator, &extra, Some(&dir_a));
    let mut rt_b2 = open_following_on_dir(&b.me, SYNC_B, &mediator, &extra, Some(&dir_b));
    rt_a2.share_unassignments(shared.clone());
    rt_b2.share_unassignments(shared);

    assert!(
        rt_b2.is_assignment_completed(&rid),
        "CA must already be durable on restart"
    );
    assert!(
        !rt_b2.ledger.is_active(&b.stored.contract_id_hex),
        "contract is not active until verdict redelivery completes ledger.resolve"
    );

    // Redeliver the exact same Phase 7 Approve verdict -> converges 100%!
    let step_v = rt_b2
        .step(&verdict_event(
            SYNC_B,
            &b.me.member(),
            assign_ts,
            &assign_root,
            &mediator,
            true,
            assign_ts + 10,
        ))
        .unwrap();
    assert_eq!(step_v.verdicts, vec![(assign_ts, true)]);
    assert!(
        rt_b2.ledger.is_active(&b.stored.contract_id_hex),
        "verdict redelivery must activate contract in ACS"
    );
    assert!(
        rt_b2.is_assignment_completed(&rid),
        "verdict redelivery must keep Completed state"
    );

    let (replay_envs, _) =
        make_self_assign(&b, unassign_ts, &rid, &reassigning, 230, "f1-p7-replay");
    let s_replay = rt_b2
        .step(&delivery(SYNC_B, replay_envs, assign_ts + 20))
        .unwrap();
    assert!(
        matches!(outcome(&s_replay), Outcome::Reject(ref why) if why.contains("AssignmentCompleted")),
        "replay after mid-Phase-7 crash recovery must reject with AssignmentCompleted, got {:?}",
        outcome(&s_replay)
    );

    let _ = std::fs::remove_dir_all(&base_dir);
}

/// U-60-R2-F1 (iii): Phase 3 crash AFTER `PA` is written and BEFORE `BX` is written to
/// `ledger.journal`. On restart, stray verdicts do not falsely complete, Phase 3 redelivery is
/// idempotent (no duplicate `PA`), and Phase 7 converges cleanly. Also verifies startup
/// reconciliation of legacy split-brain journals (`PA` + `R\t...\t1`).
#[test]
fn u60_r2_f1_phase3_crash_after_pa_before_bx_converges_idempotently() {
    let b = build(ParticipantIdentity::generate("u60-f1-p3mid"), 300);
    let mediator = ParticipantIdentity::generate("u60-f1-p3mid-m");
    let extra = standard_extra(&b);
    let base_dir = unique_temp_dir("f1_p3_mid");
    let dir_a = base_dir.join("sync-a");
    let dir_b = base_dir.join("sync-b");
    let reassigning = vec![b.me.uid()];
    let unassign_ts = REQUEST;
    let assign_ts = unassign_ts + 20;

    let mut rt_a = open_following_on_dir(&b.me, SYNC_A, &mediator, &extra, Some(&dir_a));
    let rid = run_approved_unassign(&b, &mediator, &mut rt_a, unassign_ts, 310);

    let (a_envs, a_root) =
        make_self_assign(&b, unassign_ts, &rid, &reassigning, 320, "f1-p3-assign");

    // 1. Prove write-ahead order in Phase 3: PA is appended BEFORE BX, and clean Journal Err rolls back PA with RA.
    {
        let shared = SharedUnassignments::default();
        rt_a.share_unassignments(shared.clone());
        let store_b = Arc::new(FaultInjectStore::new(FileStore::new(&dir_b).unwrap()));
        let mut rt_b = open_following_with_store(
            &b.me,
            SYNC_B,
            &mediator,
            &extra,
            Some(Arc::clone(&store_b) as Arc<dyn StateStore>),
        )
        .unwrap();
        rt_b.share_unassignments(shared);

        store_b.arm_fail_once("ledger.journal", &format!("BX\t{assign_ts}\t"));
        let err = rt_b
            .step(&delivery(SYNC_B, a_envs.clone(), assign_ts))
            .unwrap_err();
        assert!(err.contains("injected crash"), "unexpected err: {err}");
        let appends = store_b.take_appends();
        assert_eq!(
            appends[0],
            (
                "stored-unassignments.journal".to_string(),
                format!("PA\t{assign_ts}\t{rid}")
            ),
            "PA must be written BEFORE BX: {appends:?}"
        );
        assert_eq!(
            appends[1].0, "ledger.journal",
            "second append must be BX to ledger.journal: {appends:?}"
        );
        assert_eq!(
            appends[2],
            (
                "stored-unassignments.journal".to_string(),
                format!("RA\t{assign_ts}")
            ),
            "clean ledger error must roll back PA with RA: {appends:?}"
        );
    }

    // 2. Simulate hard SIGKILL immediately after `PA` and before `BX` (no RA rollback ran).
    let dir_b_hard = base_dir.join("sync-b-hard");
    std::fs::create_dir_all(&dir_b_hard).unwrap();
    std::fs::write(
        dir_b_hard.join("stored-unassignments.journal"),
        format!("PA\t{assign_ts}\t{rid}\n"),
    )
    .unwrap();

    {
        let shared = SharedUnassignments::default();
        rt_a.share_unassignments(shared.clone());
        let mut rt_b = open_following_on_dir(&b.me, SYNC_B, &mediator, &extra, Some(&dir_b_hard));
        rt_b.share_unassignments(shared);

        // Negative control: a stray verdict when BX is NOT in ledger.journal must NOT mark Completed.
        let stray = rt_b
            .step(&verdict_event(
                SYNC_B,
                &b.me.member(),
                assign_ts,
                &a_root,
                &mediator,
                true,
                assign_ts + 5,
            ))
            .unwrap();
        assert!(stray.verdicts.is_empty());
        assert!(
            !rt_b.is_assignment_completed(&rid),
            "orphan pre-BX PA must not be completed by a verdict when ledger has no BX"
        );

        // Redeliver Phase 3 assignment event: idempotent (no duplicate PA appended!), writes BX.
        let s_a = rt_b.step(&delivery(SYNC_B, a_envs, assign_ts)).unwrap();
        assert_eq!(outcome(&s_a), Outcome::Approve, "{:?}", s_a.notes);
        let journal_after_p3 =
            std::fs::read_to_string(dir_b_hard.join("stored-unassignments.journal")).unwrap();
        let pa_count = journal_after_p3
            .lines()
            .filter(|l| *l == format!("PA\t{assign_ts}\t{rid}"))
            .count();
        assert_eq!(
            pa_count, 1,
            "redelivery of Phase 3 after PA-before-BX crash must not duplicate PA: {journal_after_p3:?}"
        );

        // Deliver Phase 7 Approve verdict -> converges cleanly!
        let s_v = rt_b
            .step(&verdict_event(
                SYNC_B,
                &b.me.member(),
                assign_ts,
                &a_root,
                &mediator,
                true,
                assign_ts + 10,
            ))
            .unwrap();
        assert_eq!(s_v.verdicts, vec![(assign_ts, true)]);
        assert!(rt_b.ledger.is_active(&b.stored.contract_id_hex));
        assert!(rt_b.is_assignment_completed(&rid));
    }

    // 3. Startup reconciliation of a legacy split-brain journal (`PA` still pending while `ledger.journal` already has `R\t...\t1`).
    let dir_legacy_split = base_dir.join("sync-b-legacy-split");
    std::fs::create_dir_all(&dir_legacy_split).unwrap();
    std::fs::write(
        dir_legacy_split.join("ledger.journal"),
        format!(
            "BX\t{assign_ts}\t\t{}=AssetHolding:AssetHolding\t{}\t{}\tA\t\t{}=1\nR\t{assign_ts}\t1\n",
            b.stored.contract_id_hex,
            assign_ts + 60_000_000,
            hex::encode(&b.stored.instance),
            b.stored.contract_id_hex,
        ),
    )
    .unwrap();
    std::fs::write(
        dir_legacy_split.join("stored-unassignments.journal"),
        format!("PA\t{assign_ts}\t{rid}\n"),
    )
    .unwrap();
    let rt_reconciled =
        open_following_on_dir(&b.me, SYNC_B, &mediator, &extra, Some(&dir_legacy_split));
    assert!(
        rt_reconciled.ledger.is_active(&b.stored.contract_id_hex),
        "reconciled ledger must keep contract active"
    );
    assert!(
        rt_reconciled.is_assignment_completed(&rid),
        "startup reconciliation must heal orphaned PA whose request is already approved in ledger.journal"
    );

    let _ = std::fs::remove_dir_all(&base_dir);
}

/// U-60-R2-F2:
/// (a) A non-reassigning (target-only) participant approving an assignment commits the contract to
///     ACS, has `is_assignment_completed == false`, and writes 0 `PA`/`CA`/`C` records to
///     `stored-unassignments.journal` (`AssignmentProcessingSteps.scala:644-688`,
///     `CommitSet.scala:227-241`, `AssignmentProcessingStepsTest.scala:1189-1209`).
/// (b) A reassigning participant that abstained (`UnassignmentDataNotFound`) in Phase 3 and then
///     receives mediator `Approve` in Phase 7 DOES record `Completed` and rejects replays with
///     `AssignmentCompleted`.
#[test]
fn u60_r2_f2_non_reassigning_participant_never_records_completion_while_abstaining_reassigning_does(
) {
    let p_reassigning = ParticipantIdentity::generate("u60-f2-reassign");
    let p_target_only = ParticipantIdentity::generate("u60-f2-target-only");
    let mediator = ParticipantIdentity::generate("u60-f2-m");
    let (erin, stored) = build_contract_for(&p_reassigning, 400);
    let base_dir = unique_temp_dir("f2_roles");
    let dir_target_only = base_dir.join("target-only");
    let dir_abstaining = base_dir.join("abstaining-reassigning");

    let unassign_ts = REQUEST;
    let assign_ts = unassign_ts + 20;
    let rid = reassignment_id(
        "synca::1220aa",
        "syncb::1220bb",
        unassign_ts,
        &[(&stored.contract_id_hex, 1)],
    );

    // (a) Non-reassigning (target-only) participant: p_target_only hosts stakeholder `erin`,
    // while `reassigning_participant_uids` names ONLY `p_reassigning`.
    let mut extra_target_only = p_reassigning.onboarding_transactions("syncb::1220bb");
    extra_target_only.push(p_reassigning.party_hosting_at_serial(
        "erin",
        &[(&p_reassigning.uid(), 1), (&p_target_only.uid(), 2)],
        1,
    ));
    extra_target_only
        .push(p_reassigning.vetting_transaction(std::slice::from_ref(&stored.package_id)));
    extra_target_only
        .push(p_target_only.vetting_transaction(std::slice::from_ref(&stored.package_id)));

    let recipients_a = [peer_of(&p_reassigning), peer_of(&p_target_only)];
    let reassigning_only_other = vec![p_reassigning.uid()];
    let (envs_target, root_target) = make_assign(&AssignSpec {
        submitter_id: &p_reassigning,
        submitter_party: &erin,
        stored: &stored,
        unassign_ts,
        rid: &rid,
        reassigning: &reassigning_only_other,
        recipients: &recipients_a,
        receiver_member: &p_target_only.member(),
        seed: 410,
        cmd: "f2-non-reassigning",
    });

    {
        let mut rt_target = open_following_on_dir(
            &p_target_only,
            SYNC_B,
            &mediator,
            &extra_target_only,
            Some(&dir_target_only),
        );
        let s_p3 = rt_target
            .step(&delivery(SYNC_B, envs_target, assign_ts))
            .unwrap();
        assert!(
            matches!(outcome(&s_p3), Outcome::Abstain(ref why) if why.contains("not a reassigning participant")),
            "target-only participant must abstain in Phase 3, got {:?}",
            outcome(&s_p3)
        );
        let s_p7 = rt_target
            .step(&verdict_event(
                SYNC_B,
                &p_target_only.member(),
                assign_ts,
                &root_target,
                &mediator,
                true,
                assign_ts + 10,
            ))
            .unwrap();
        assert_eq!(s_p7.verdicts, vec![(assign_ts, true)]);
        assert!(
            rt_target.ledger.is_active(&stored.contract_id_hex),
            "non-reassigning target-only participant must commit contract to ACS on Approve"
        );
        assert!(
            !rt_target.is_assignment_completed(&rid),
            "non-reassigning participant MUST NOT mark assignment Completed"
        );
    }

    let journal_path = dir_target_only.join("stored-unassignments.journal");
    if journal_path.exists() {
        let contents = std::fs::read_to_string(&journal_path).unwrap();
        let bad_lines: Vec<&str> = contents
            .lines()
            .filter(|l| l.starts_with("PA\t") || l.starts_with("CA\t") || l.starts_with("C\t"))
            .collect();
        assert!(
            bad_lines.is_empty(),
            "non-reassigning participant must write 0 PA/CA/C records, found: {bad_lines:?}"
        );
    }

    // Restart target-only participant to confirm Completed remains false across restart.
    let rt_target_restarted = open_following_on_dir(
        &p_target_only,
        SYNC_B,
        &mediator,
        &extra_target_only,
        Some(&dir_target_only),
    );
    assert!(rt_target_restarted
        .ledger
        .is_active(&stored.contract_id_hex));
    assert!(!rt_target_restarted.is_assignment_completed(&rid));

    // (b) Reassigning participant that abstained (`UnassignmentDataNotFound`) in Phase 3 and then
    // receives mediator `Approve` in Phase 7 DOES record `Completed` and rejects replays with
    // `AssignmentCompleted`.
    let extra_reassigning = vec![
        p_reassigning.party_hosting_at_serial("erin", &[(&p_reassigning.uid(), 1)], 1),
        p_reassigning.vetting_transaction(std::slice::from_ref(&stored.package_id)),
    ];
    let (envs_abstain, root_abstain) = make_assign(&AssignSpec {
        submitter_id: &p_reassigning,
        submitter_party: &erin,
        stored: &stored,
        unassign_ts,
        rid: &rid,
        reassigning: &reassigning_only_other,
        recipients: &[peer_of(&p_reassigning)],
        receiver_member: &p_reassigning.member(),
        seed: 420,
        cmd: "f2-reassigning-abstain",
    });

    {
        let mut rt_reassign = open_following_on_dir(
            &p_reassigning,
            SYNC_B,
            &mediator,
            &extra_reassigning,
            Some(&dir_abstaining),
        );
        // No stored unassignment -> reassigning participant abstains with UnassignmentDataNotFound.
        let s_p3 = rt_reassign
            .step(&delivery(SYNC_B, envs_abstain, assign_ts))
            .unwrap();
        assert!(
            matches!(outcome(&s_p3), Outcome::Abstain(ref why) if why.contains("UnassignmentDataNotFound")),
            "reassigning participant without stored unassignment must abstain with UnassignmentDataNotFound, got {:?}",
            outcome(&s_p3)
        );
        let s_p7 = rt_reassign
            .step(&verdict_event(
                SYNC_B,
                &p_reassigning.member(),
                assign_ts,
                &root_abstain,
                &mediator,
                true,
                assign_ts + 10,
            ))
            .unwrap();
        assert_eq!(s_p7.verdicts, vec![(assign_ts, true)]);
        assert!(rt_reassign.ledger.is_active(&stored.contract_id_hex));
        assert!(
            rt_reassign.is_assignment_completed(&rid),
            "reassigning participant that abstained in Phase 3 MUST record Completed on Approve"
        );

        let (replay_envs, _) = make_assign(&AssignSpec {
            submitter_id: &p_reassigning,
            submitter_party: &erin,
            stored: &stored,
            unassign_ts,
            rid: &rid,
            reassigning: &reassigning_only_other,
            recipients: &[peer_of(&p_reassigning)],
            receiver_member: &p_reassigning.member(),
            seed: 430,
            cmd: "f2-reassigning-replay",
        });
        let s_replay = rt_reassign
            .step(&delivery(SYNC_B, replay_envs, assign_ts + 20))
            .unwrap();
        assert!(
            matches!(outcome(&s_replay), Outcome::Reject(ref why) if why.contains("AssignmentCompleted")),
            "replay after abstain->Approve must reject with AssignmentCompleted, got {:?}",
            outcome(&s_replay)
        );
    }

    // Confirm Completed persists across restart.
    let rt_reassign_restarted = open_following_on_dir(
        &p_reassigning,
        SYNC_B,
        &mediator,
        &extra_reassigning,
        Some(&dir_abstaining),
    );
    assert!(rt_reassign_restarted.is_assignment_completed(&rid));

    let _ = std::fs::remove_dir_all(&base_dir);
}

/// U-60-R2-F3: `open_stored_unassignments` fails closed on ANY `\n`-terminated corrupt record
/// (invalid tag, wrong field count, invalid integer, empty id, corrupt JSON) without modifying the
/// journal file on disk, while cleanly recovering and truncating an unterminated trailing line.
#[test]
fn u60_r2_f3_stored_unassignments_journal_fails_closed_on_corrupt_lines_and_truncates_partial_tail()
{
    let me = ParticipantIdentity::generate("u60-f3");
    let base_dir = unique_temp_dir("f3_journal");

    let corrupt_cases = [
        ("empty_c_rid", "C\trid-valid\nC\t\n"),
        ("extra_c_field", "C\trid-valid\nC\trid-bad\textra\n"),
        ("unknown_tag", "C\trid-valid\nUNKNOWN\tpayload\n"),
        ("bad_pa_req_id", "C\trid-valid\nPA\tnot-a-number\trid-1\n"),
        ("bad_ca_req_id", "C\trid-valid\nCA\tnot-a-number\n"),
        ("bad_json_add", "C\trid-valid\n+\trid-1\t{broken-json\n"),
        ("empty_line", "C\trid-valid\n\n"),
    ];

    for (label, raw) in corrupt_cases {
        let dir = base_dir.join(label);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("stored-unassignments.journal");
        std::fs::write(&path, raw).unwrap();

        let opened = Runtime::open(
            base_config(&me, SYNC_B),
            Engine::load(&dar()).unwrap(),
            Some(&dir),
            0,
        );
        assert!(
            opened.is_err(),
            "corrupt complete journal ({label}) MUST return Err instead of silently dropping records"
        );
        let after_bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            after_bytes,
            raw.as_bytes(),
            "failed open ({label}) MUST NOT overwrite or modify stored-unassignments.journal"
        );
    }

    // Positive control: an unterminated trailing partial line (no trailing `\n`, mid-write crash)
    // recovers all prior valid records cleanly and truncates the incomplete tail.
    let partial_dir = base_dir.join("unterminated_tail");
    std::fs::create_dir_all(&partial_dir).unwrap();
    let partial_path = partial_dir.join("stored-unassignments.journal");
    std::fs::write(
        &partial_path,
        "C\trid-survives\nPA\t12345\ttruncated_without_newline",
    )
    .unwrap();

    let rt = Runtime::open(
        base_config(&me, SYNC_B),
        Engine::load(&dar()).unwrap(),
        Some(&partial_dir),
        0,
    )
    .expect("unterminated partial final line must recover prior valid records");
    assert!(
        rt.is_assignment_completed("rid-survives"),
        "valid record before incomplete tail must be preserved"
    );
    let truncated = std::fs::read_to_string(&partial_path).unwrap();
    assert_eq!(
        truncated, "C\trid-survives\n",
        "incomplete tail must be truncated on recovery"
    );

    let _ = std::fs::remove_dir_all(&base_dir);
}

/// U-60-R2-F6:
/// - Mediator `Reject` verdict (`RA`) removes `pending_assignments` without marking `Completed`, so
///   a subsequent retry of the same `reassignment_id` succeeds.
/// - Decision timeout `expire` (`RA` written ahead of `ledger.expire`) removes `pending_assignments`
///   without marking `Completed`, so a subsequent retry of the same `reassignment_id` succeeds.
/// - `SharedUnassignments::insert_unassigned` `Completed` dominance holds for a shared-only reader
///   when source joins `SharedUnassignments` after target.
#[test]
fn u60_r2_f6_ra_reject_and_expire_allow_retry_and_shared_completed_dominates_unassigned() {
    // Part A: Mediator Reject -> RA -> retry of same reassignment_id succeeds.
    {
        let b = build(ParticipantIdentity::generate("u60-f6-rej"), 500);
        let mediator = ParticipantIdentity::generate("u60-f6-rej-m");
        let extra = standard_extra(&b);
        let base_dir = unique_temp_dir("f6_reject");
        let dir_a = base_dir.join("sync-a");
        let dir_b = base_dir.join("sync-b");
        let reassigning = vec![b.me.uid()];
        let unassign_ts = REQUEST;
        let assign1_ts = unassign_ts + 20;
        let assign2_ts = unassign_ts + 50;

        let shared = SharedUnassignments::default();
        let mut rt_a = open_following_on_dir(&b.me, SYNC_A, &mediator, &extra, Some(&dir_a));
        let mut rt_b = open_following_on_dir(&b.me, SYNC_B, &mediator, &extra, Some(&dir_b));
        rt_a.share_unassignments(shared.clone());
        rt_b.share_unassignments(shared);

        let rid = run_approved_unassign(&b, &mediator, &mut rt_a, unassign_ts, 510);

        // First assignment attempt rejected by mediator -> RA written, NOT Completed.
        let (a1_envs, a1_root) =
            make_self_assign(&b, unassign_ts, &rid, &reassigning, 520, "f6-reject-try1");
        assert_eq!(
            outcome(&rt_b.step(&delivery(SYNC_B, a1_envs, assign1_ts)).unwrap()),
            Outcome::Approve
        );
        let s_rej = rt_b
            .step(&verdict_event(
                SYNC_B,
                &b.me.member(),
                assign1_ts,
                &a1_root,
                &mediator,
                false,
                assign1_ts + 10,
            ))
            .unwrap();
        assert_eq!(s_rej.verdicts, vec![(assign1_ts, false)]);
        assert!(!rt_b.ledger.is_active(&b.stored.contract_id_hex));
        assert!(
            !rt_b.is_assignment_completed(&rid),
            "rejected assignment (RA) must NOT mark Completed"
        );
        assert!(rt_b.known_unassignment(&rid).is_some());

        // Restart B to confirm RA persisted cleanly and did not mark Completed.
        drop(rt_b);
        let shared2 = SharedUnassignments::default();
        let mut rt_a2 = open_following_on_dir(&b.me, SYNC_A, &mediator, &extra, Some(&dir_a));
        let mut rt_b2 = open_following_on_dir(&b.me, SYNC_B, &mediator, &extra, Some(&dir_b));
        rt_a2.share_unassignments(shared2.clone());
        rt_b2.share_unassignments(shared2);
        assert!(!rt_b2.is_assignment_completed(&rid));

        // Retry the SAME reassignment_id -> succeeds and marks Completed!
        let (a2_envs, a2_root) =
            make_self_assign(&b, unassign_ts, &rid, &reassigning, 530, "f6-reject-try2");
        assert_eq!(
            outcome(&rt_b2.step(&delivery(SYNC_B, a2_envs, assign2_ts)).unwrap()),
            Outcome::Approve
        );
        let s_ok = rt_b2
            .step(&verdict_event(
                SYNC_B,
                &b.me.member(),
                assign2_ts,
                &a2_root,
                &mediator,
                true,
                assign2_ts + 10,
            ))
            .unwrap();
        assert_eq!(s_ok.verdicts, vec![(assign2_ts, true)]);
        assert!(rt_b2.ledger.is_active(&b.stored.contract_id_hex));
        assert!(rt_b2.is_assignment_completed(&rid));

        // Part C: Completed dominance observed by a fresh shared-only reader (empty local
        // completed_assignments) when target registers BEFORE source in SharedUnassignments.
        drop(rt_a2);
        drop(rt_b2);
        let shared3 = SharedUnassignments::default();
        let mut rt_b3 = open_following_on_dir(&b.me, SYNC_B, &mediator, &extra, Some(&dir_b));
        let mut rt_a3 = open_following_on_dir(&b.me, SYNC_A, &mediator, &extra, Some(&dir_a));
        let mut rt_b_shared_only = open_following_on_dir(&b.me, SYNC_B, &mediator, &extra, None);
        // Target marks Completed first; source then calls insert_unassigned; shared-only observer reads `shared3`.
        rt_b3.share_unassignments(shared3.clone());
        rt_a3.share_unassignments(shared3.clone());
        rt_b_shared_only.share_unassignments(shared3);
        assert!(
            rt_b_shared_only.is_assignment_completed(&rid),
            "SharedUnassignments Completed must dominate source insert_unassigned even for a shared-only reader"
        );
        assert!(
            rt_b_shared_only.known_unassignment(&rid).is_none(),
            "source insert_unassigned must not overwrite Completed in SharedUnassignments"
        );

        let _ = std::fs::remove_dir_all(&base_dir);
    }

    // Part B: Timeout expire -> RA written ahead of ledger.expire -> retry of same rid succeeds.
    {
        let b = build(ParticipantIdentity::generate("u60-f6-exp"), 600);
        let mediator = ParticipantIdentity::generate("u60-f6-exp-m");
        let extra = standard_extra(&b);
        let base_dir = unique_temp_dir("f6_expire");
        let dir_a = base_dir.join("sync-a");
        let dir_b = base_dir.join("sync-b");
        let reassigning = vec![b.me.uid()];
        let unassign_ts = REQUEST;
        let assign1_ts = unassign_ts + 20;

        let shared = SharedUnassignments::default();
        let mut rt_a = open_following_on_dir(&b.me, SYNC_A, &mediator, &extra, Some(&dir_a));
        let store_b = Arc::new(FaultInjectStore::new(FileStore::new(&dir_b).unwrap()));
        let mut rt_b = open_following_with_store(
            &b.me,
            SYNC_B,
            &mediator,
            &extra,
            Some(Arc::clone(&store_b) as Arc<dyn StateStore>),
        )
        .unwrap();
        rt_a.share_unassignments(shared.clone());
        rt_b.share_unassignments(shared);

        let rid = run_approved_unassign(&b, &mediator, &mut rt_a, unassign_ts, 610);

        let (a1_envs, _) =
            make_self_assign(&b, unassign_ts, &rid, &reassigning, 620, "f6-expire-try1");
        assert_eq!(
            outcome(&rt_b.step(&delivery(SYNC_B, a1_envs, assign1_ts)).unwrap()),
            Outcome::Approve
        );

        // Advance time past decision_time -> expire writes RA BEFORE ledger.expire writes R\t...\t0.
        let decision_time = rt_b.config.timeouts.decision_time(assign1_ts);
        store_b.take_appends();
        let s_exp = rt_b
            .step(&delivery(SYNC_B, Vec::new(), decision_time))
            .unwrap();
        assert_eq!(s_exp.expired, vec![assign1_ts]);
        let appends = store_b.take_appends();
        assert_eq!(
            appends[0],
            (
                "stored-unassignments.journal".to_string(),
                format!("RA\t{assign1_ts}")
            ),
            "expire must write RA BEFORE ledger.expire R: {appends:?}"
        );
        assert_eq!(
            appends[1],
            ("ledger.journal".to_string(), format!("R\t{assign1_ts}\t0")),
            "second append on expire must be ledger R reject: {appends:?}"
        );
        assert!(!rt_b.ledger.is_active(&b.stored.contract_id_hex));
        assert!(
            !rt_b.is_assignment_completed(&rid),
            "expired assignment (RA) must NOT mark Completed"
        );

        // Retry the SAME reassignment_id after expiry -> succeeds!
        let assign2_ts = decision_time + 10;
        let (a2_envs, a2_root) =
            make_self_assign(&b, unassign_ts, &rid, &reassigning, 630, "f6-expire-try2");
        assert_eq!(
            outcome(&rt_b.step(&delivery(SYNC_B, a2_envs, assign2_ts)).unwrap()),
            Outcome::Approve
        );
        let s_ok = rt_b
            .step(&verdict_event(
                SYNC_B,
                &b.me.member(),
                assign2_ts,
                &a2_root,
                &mediator,
                true,
                assign2_ts + 10,
            ))
            .unwrap();
        assert_eq!(s_ok.verdicts, vec![(assign2_ts, true)]);
        assert!(rt_b.ledger.is_active(&b.stored.contract_id_hex));
        assert!(rt_b.is_assignment_completed(&rid));

        let _ = std::fs::remove_dir_all(&base_dir);
    }
}

/// Verifies `FileStore::write` crash-durable atomic replacement across repeated journal
/// compactions and failure-path cleanup:
/// - No leftover `.tmp` file remains after compaction rewrites on restart.
/// - Repeated compactions preserve `completed_assignments` and replay protection.
/// - A write/sync failure before `rename` cleans up the sibling `.tmp` file and leaves the
///   existing `stored-unassignments.journal` intact for `Runtime::open`.
#[test]
fn u60_file_store_write_atomic_compaction_and_failure_cleanup() {
    use std::io::Write;

    let b = build(ParticipantIdentity::generate("u60-fs-write"), 700);
    let mediator = ParticipantIdentity::generate("u60-fs-write-m");
    let extra = standard_extra(&b);
    let base_dir = unique_temp_dir("file_store_write");
    let dir_a = base_dir.join("sync-a");
    let dir_b = base_dir.join("sync-b");
    let reassigning = vec![b.me.uid()];
    let unassign_ts = REQUEST;
    let assign_ts = unassign_ts + 20;

    let rid = {
        let shared = SharedUnassignments::default();
        let mut rt_a = open_following_on_dir(&b.me, SYNC_A, &mediator, &extra, Some(&dir_a));
        let mut rt_b = open_following_on_dir(&b.me, SYNC_B, &mediator, &extra, Some(&dir_b));
        rt_a.share_unassignments(shared.clone());
        rt_b.share_unassignments(shared);

        let rid = run_approved_unassign(&b, &mediator, &mut rt_a, unassign_ts, 710);
        let (a_envs, a_root) =
            make_self_assign(&b, unassign_ts, &rid, &reassigning, 720, "fs-write-assign");
        assert_eq!(
            outcome(&rt_b.step(&delivery(SYNC_B, a_envs, assign_ts)).unwrap()),
            Outcome::Approve
        );
        let s_v = rt_b
            .step(&verdict_event(
                SYNC_B,
                &b.me.member(),
                assign_ts,
                &a_root,
                &mediator,
                true,
                assign_ts + 10,
            ))
            .unwrap();
        assert_eq!(s_v.verdicts, vec![(assign_ts, true)]);
        assert!(rt_b.is_assignment_completed(&rid));
        rid
    };

    // Before restart, stored-unassignments.journal holds PA + CA (2 records for 1 live completion),
    // so the first restart triggers compaction via `FileStore::write`.
    let journal_path = dir_b.join("stored-unassignments.journal");
    let before_compact = std::fs::read_to_string(&journal_path).unwrap();
    assert!(
        before_compact.contains(&format!("PA\t{assign_ts}\t{rid}\n"))
            && before_compact.contains(&format!("CA\t{assign_ts}\n")),
        "expected uncompacted PA+CA records before restart, got: {before_compact:?}"
    );

    // Trigger compaction across repeated restarts and confirm exact compacted contents and zero `.tmp` files.
    for round in 0..3 {
        let rt_restarted = open_following_on_dir(&b.me, SYNC_B, &mediator, &extra, Some(&dir_b));
        assert!(
            rt_restarted.is_assignment_completed(&rid),
            "completed assignment must survive compaction round {round}"
        );
        assert!(
            rt_restarted.ledger.is_active(&b.stored.contract_id_hex),
            "active contract must survive compaction round {round}"
        );
        let compacted = std::fs::read_to_string(&journal_path).unwrap();
        assert_eq!(
            compacted,
            format!("C\t{rid}\n"),
            "journal must hold exact compacted completion record after round {round}"
        );
        let leftover_tmps: Vec<String> = std::fs::read_dir(&dir_b)
            .unwrap()
            .filter_map(|entry| {
                let name = entry.ok()?.file_name().to_string_lossy().into_owned();
                name.ends_with(".tmp").then_some(name)
            })
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "no leftover .tmp files may remain after compaction round {round}: {leftover_tmps:?}"
        );
    }

    // Negative control: a write/sync error during `FileStore::write_atomic_with` must clean up
    // its sibling `.tmp` file and leave the compacted journal untouched on disk.
    let store_b = FileStore::new(&dir_b).unwrap();
    let write_err = store_b
        .write_atomic_with("stored-unassignments.journal", |file| {
            file.write_all(b"C\tpartial-corrupt")?;
            Err(std::io::Error::other("injected sync_all failure"))
        })
        .unwrap_err();
    assert!(
        write_err.contains("injected sync_all failure"),
        "unexpected error: {write_err}"
    );
    let leftover_tmps: Vec<String> = std::fs::read_dir(&dir_b)
        .unwrap()
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().to_string_lossy().into_owned();
            name.ends_with(".tmp").then_some(name)
        })
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "failed atomic write must remove stale .tmp file: {leftover_tmps:?}"
    );
    assert_eq!(
        std::fs::read_to_string(&journal_path).unwrap(),
        format!("C\t{rid}\n"),
        "failed atomic write must preserve existing journal contents"
    );

    // Restart after the failed write and verify replay protection still holds.
    let mut rt_after_err = open_following_on_dir(&b.me, SYNC_B, &mediator, &extra, Some(&dir_b));
    assert!(rt_after_err.is_assignment_completed(&rid));
    let (replay_envs, _) =
        make_self_assign(&b, unassign_ts, &rid, &reassigning, 730, "fs-write-replay");
    let s_replay = rt_after_err
        .step(&delivery(SYNC_B, replay_envs, assign_ts + 30))
        .unwrap();
    assert!(
        matches!(outcome(&s_replay), Outcome::Reject(ref why) if why.contains("AssignmentCompleted")),
        "replay must still reject with AssignmentCompleted, got {:?}",
        outcome(&s_replay)
    );

    let _ = std::fs::remove_dir_all(&base_dir);
}

/// Verifies `FileStore::append` rolls back partial mid-line writes (`set_len(orig_len)`) on I/O
/// failure so a subsequent append produces a 100% valid journal parseable by `Runtime::open`
/// (`open_stored_unassignments` and `Ledger::open_in`), plus a negative control proving that an
/// un-rolled-back half-line followed by an append causes fail-closed `Runtime::open` rejection.
#[test]
fn u60_file_store_append_partial_write_rollback_preserves_runtime_open_validity() {
    use std::io::Write;

    let me = ParticipantIdentity::generate("u60-fs-append");
    let base_dir = unique_temp_dir("file_store_append_rollback");
    let dir_ok = base_dir.join("rollback-ok");
    let store = FileStore::new(&dir_ok).unwrap();

    // Seed valid records in both `stored-unassignments.journal` and `ledger.journal`.
    store
        .append("stored-unassignments.journal", "C\trid-before")
        .unwrap();
    store
        .append("ledger.journal", "I\tcid-before\tAssetHolding:AssetHolding")
        .unwrap();

    let unassign_path = dir_ok.join("stored-unassignments.journal");
    let ledger_path = dir_ok.join("ledger.journal");
    let unassign_orig_len = std::fs::metadata(&unassign_path).unwrap().len();
    let ledger_orig_len = std::fs::metadata(&ledger_path).unwrap().len();

    // Inject mid-line partial write failures on BOTH journals.
    let err_u = store
        .append_with("stored-unassignments.journal", |file| {
            file.write_all(b"PA\t12345\tpartial-without-newline")?;
            Err(std::io::Error::other("injected ENOSPC mid-line"))
        })
        .unwrap_err();
    assert!(err_u.contains("injected ENOSPC"), "unexpected err: {err_u}");
    assert_eq!(
        std::fs::metadata(&unassign_path).unwrap().len(),
        unassign_orig_len,
        "stored-unassignments.journal must truncate back to exact orig_len on error"
    );

    let err_l = store
        .append_with("ledger.journal", |file| {
            file.write_all(b"I\tcid-partial\tAssetHolding")?;
            Err(std::io::Error::other("injected ENOSPC mid-line"))
        })
        .unwrap_err();
    assert!(err_l.contains("injected ENOSPC"), "unexpected err: {err_l}");
    assert_eq!(
        std::fs::metadata(&ledger_path).unwrap().len(),
        ledger_orig_len,
        "ledger.journal must truncate back to exact orig_len on error"
    );

    // Subsequent valid appends must land on clean line boundaries.
    store
        .append("stored-unassignments.journal", "C\trid-after")
        .unwrap();
    store
        .append("ledger.journal", "I\tcid-after\tAssetHolding:AssetHolding")
        .unwrap();

    let rt = Runtime::open(
        base_config(&me, SYNC_B),
        Engine::load(&dar()).unwrap(),
        Some(&dir_ok),
        0,
    )
    .expect("Runtime::open must succeed cleanly after FileStore::append partial-write rollback");
    assert!(rt.is_assignment_completed("rid-before"));
    assert!(rt.is_assignment_completed("rid-after"));
    assert!(rt.ledger.is_active("cid-before"));
    assert!(rt.ledger.is_active("cid-after"));

    // Negative control: without rollback, a half-line left on disk concatenated with a subsequent
    // append creates a `\n`-terminated corrupt record that fail-closed `Runtime::open` rejects.
    let dir_corrupt = base_dir.join("without-rollback-neg");
    let store_corrupt = FileStore::new(&dir_corrupt).unwrap();
    std::fs::write(
        dir_corrupt.join("stored-unassignments.journal"),
        "C\trid-before\nPA\t12345\tpartial-without-newline",
    )
    .unwrap();
    store_corrupt
        .append("stored-unassignments.journal", "C\trid-after")
        .unwrap();
    let opened_corrupt = Runtime::open(
        base_config(&me, SYNC_B),
        Engine::load(&dar()).unwrap(),
        Some(&dir_corrupt),
        0,
    );
    assert!(
        opened_corrupt.is_err(),
        "negative control: un-rolled-back half-line followed by append must fail closed on Runtime::open"
    );

    let _ = std::fs::remove_dir_all(&base_dir);
}
