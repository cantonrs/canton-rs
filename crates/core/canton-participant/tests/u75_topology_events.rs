//! Integration tests for U-75 (`M-021`) Slice C Part 1:
//! G2 runtime effective-time topology diff (`all_party_can_host` + `apply_due_topology`),
//! `applied.journal` `T`/`U` outbox persistence & legacy `A`/`D` compatibility,
//! fail-closed storage error propagation, and `SharedNode::on_topology` / `host_party` wiring.
#![cfg(feature = "sequencer-grpc")]
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use canton_participant::node::{Node, RemoteTopologyTransaction, SharedNode, STORAGE_FAULT};
use canton_participant::participant_runtime::{
    Config, EffectivePartyAuthEvent, EffectivePartyAuthKind, EffectiveTopologyTransaction, Runtime,
};
use canton_participant::sequencer_connect::{SequencerConnect, Token};
use canton_participant::sequencing_wire::{
    compressed_batch_signed, signed_sequenced_event, Delivered,
};
use canton_participant::state_store::{FileStore, StateStore};
use canton_participant::topology_state::Tracker;
use canton_participant::topology_wire::{
    namespace_delegation, owner_to_key_mapping, signed, stored_form, topology_broadcast,
    unversioned, versioned, Ed25519Key, ParticipantIdentity, ALL_MEMBERS,
    TOPOLOGY_TRANSACTION_VERSION,
};
use canton_participant::view_acs::Timeouts;
use canton_participant::view_conformance::Engine;
use canton_proto::com::digitalasset::canton::crypto::v30::{
    public_key::Key as CryptoKeyKind, PublicKey as ProtoPublicKey, SigningKeyUsage,
};
use canton_proto::com::digitalasset::canton::protocol::v30::{
    SignedContent, SignedTopologyTransaction,
};
use canton_proto::com::digitalasset::canton::protocol::v31;
use canton_proto::com::digitalasset::canton::protocol::v32::{
    SequencedEvent, StaticSynchronizerParameters,
};
use canton_proto::com::digitalasset::canton::protocol::v33::SubmissionRequest;
use canton_proto::com::digitalasset::canton::sequencer::api::v30::sequencer_connect;
use canton_proto::com::digitalasset::canton::sequencer::api::v30::sequencer_connect::get_synchronizer_parameters_response::Parameters;
use canton_proto::com::digitalasset::canton::sequencer::api::v30::sequencer_connect_service_server::{
    SequencerConnectService, SequencerConnectServiceServer,
};
use canton_proto::com::digitalasset::canton::sequencer::api::v30::sequencer_service_server::{
    SequencerService, SequencerServiceServer,
};
use canton_proto::com::digitalasset::canton::sequencer::api::v30::{
    AcknowledgeSignedRequest, AcknowledgeSignedResponse, DownloadTopologyStateForInitHashRequest,
    DownloadTopologyStateForInitHashResponse, DownloadTopologyStateForInitRequest,
    DownloadTopologyStateForInitResponse, GetTimeRequest, GetTimeResponse,
    GetTrafficStateForMemberRequest, GetTrafficStateForMemberResponse, SendAsyncRequest,
    SendAsyncResponse, SubscriptionRequest, SubscriptionResponse,
};
use canton_proto::com::digitalasset::canton::topology::admin::v30::{
    topology_transactions, TopologyTransactions,
};
use prost::Message;
use tonic::{Request, Response, Status};

fn temp_dir(label: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "oltenrs_u75_topo_{label}_{}_{}_{}",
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

fn sample_engine() -> Engine {
    Engine::load(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../contracts/target/sample-contract.dar"),
    )
    .expect("load sample DAR")
}

fn runtime_config(me: &ParticipantIdentity) -> Config {
    Config {
        member: me.member(),
        encryption_fingerprint: me.encryption_fingerprint(),
        encryption_secret: *me.encryption_secret(),
        hosted_parties: Vec::new(),
        timeouts: Timeouts::default(),
        submitter_keys: Vec::new(),
        mediator_keys: Vec::new(),
        peer_encryption_keys: Default::default(),
        physical_synchronizer_id: "sync::1220aa::37-0".into(),
        follow_topology: true,
        topology_change_delay_micros: 250_000,
    }
}

fn empty_event(at: i64) -> Delivered {
    Delivered {
        timestamp_micros: at,
        previous_timestamp_micros: None,
        physical_synchronizer_id: "sync::1220aa::37-0".into(),
        message_id: None,
        envelopes: vec![],
        recipients: vec![],
        envelope_signatures: vec![],
        signatures: vec![],
        error: None,
        event_bytes: vec![],
        timestamp_of_signing_key_micros: None,
    }
}

fn broadcast_event(at: i64, txs: &[SignedTopologyTransaction]) -> Delivered {
    let mut ev = empty_event(at);
    ev.envelopes = vec![topology_broadcast("sync", txs)];
    ev.recipients = vec![vec![ALL_MEMBERS.to_string()]];
    ev
}

fn ptp_tx(
    party: &str,
    operation: i32,
    serial: u32,
    hosts: &[(&str, i32, i32)],
    signers: &[&ParticipantIdentity],
) -> SignedTopologyTransaction {
    let tx = v31::TopologyTransaction {
        operation,
        serial,
        mapping: Some(v31::TopologyMapping {
            mapping: Some(v31::topology_mapping::Mapping::PartyToParticipant(
                v31::PartyToParticipant {
                    party: party.to_string(),
                    threshold: 1,
                    participants: hosts
                        .iter()
                        .map(|(uid, permission, state)| {
                            v31::party_to_participant::HostingParticipant {
                                participant_uid: (*uid).to_string(),
                                permission: *permission,
                                state: *state,
                            }
                        })
                        .collect(),
                    party_signing_keys: None,
                },
            )),
        }),
    };
    let bytes = versioned(tx.encode_to_vec(), TOPOLOGY_TRANSACTION_VERSION);
    let sigs = signers
        .iter()
        .map(|id| id.namespace_key.sign_transaction(&bytes))
        .collect();
    signed(bytes, sigs)
}

fn initial_entries(me: &ParticipantIdentity) -> Vec<canton_participant::topology_state::Entry> {
    let state: Vec<(i64, Vec<u8>)> = me
        .onboarding_transactions("sync::1220aa")
        .iter()
        .map(|t| (0, stored_form(t)))
        .collect();
    canton_participant::topology_state::decode(&state).unwrap()
}

/// Returns `(NamespaceDelegation, OwnerToKeyMapping, SynchronizerTrustCertificate)` for `id`.
fn identity_onboarding_txs(id: &ParticipantIdentity) -> Vec<SignedTopologyTransaction> {
    id.onboarding_transactions("sync::1220aa")
}

/// Builds `(NamespaceDelegation, OwnerToKeyMapping)` for a sequencer `SEQ::seq1::<ns>` signing with `seq_key`.
fn sequencer_onboarding_txs(seq_key: &Ed25519Key) -> (String, Vec<SignedTopologyTransaction>) {
    let ns = seq_key.fingerprint.clone();
    let seq_uid = format!("seq1::{ns}");
    let seq_member = format!("SEQ::{seq_uid}");
    let nsd = namespace_delegation(&ns, seq_key.public_key(&[SigningKeyUsage::Namespace]));
    let nsd_signed = signed(nsd.clone(), vec![seq_key.sign_transaction(&nsd)]);
    let otk = owner_to_key_mapping(
        &seq_member,
        vec![ProtoPublicKey {
            key: Some(CryptoKeyKind::SigningPublicKey(seq_key.public_key(&[
                SigningKeyUsage::Protocol,
                SigningKeyUsage::SequencerAuthentication,
                SigningKeyUsage::ProofOfOwnership,
            ]))),
        }],
    );
    let otk_signed = signed(otk.clone(), vec![seq_key.sign_transaction(&otk)]);
    (seq_uid, vec![nsd_signed, otk_signed])
}

struct ToggleFailStore {
    inner: Arc<FileStore>,
    fail_append_on: Mutex<Option<&'static str>>,
}

impl ToggleFailStore {
    fn new(inner: Arc<FileStore>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            fail_append_on: Mutex::new(None),
        })
    }

    fn set_fail_append(&self, key: Option<&'static str>) {
        *self.fail_append_on.lock().unwrap() = key;
    }
}

impl StateStore for ToggleFailStore {
    fn read(&self, key: &str) -> Result<Option<String>, String> {
        self.inner.read(key)
    }

    fn write(&self, key: &str, text: &str) -> Result<(), String> {
        self.inner.write(key, text)
    }

    fn append(&self, key: &str, line: &str) -> Result<(), String> {
        if self
            .fail_append_on
            .lock()
            .unwrap()
            .is_some_and(|blocked| blocked == key)
        {
            return Err(format!("injected append failure on {key}"));
        }
        self.inner.append(key, line)
    }

    fn create_new(&self, key: &str, text: &str) -> Result<bool, String> {
        self.inner.create_new(key, text)
    }

    fn describe(&self) -> String {
        self.inner.describe()
    }
}

#[test]
fn tracker_all_party_can_host_includes_implicit_admin_and_filters_nominated_freezing() {
    let p1 = ParticipantIdentity::generate("p1");
    let p2 = ParticipantIdentity::generate("p2");
    let entries = initial_entries(&p1);
    let mut tracker =
        Tracker::for_synchronizer(&entries, &p1.member(), "sync::1220aa::37-0").unwrap();

    // Register p2's namespace + keys + trust cert so p2 can co-host.
    for tx in identity_onboarding_txs(&p2) {
        assert!(tracker.apply(&stored_form(&tx)).outcome.is_in_force());
    }

    let alice = p1.party_id("alice");
    // Host states: p1 Active(4, perm=1), p2 Freezing(2, perm=2).
    let mixed = ptp_tx(
        &alice,
        1,
        1,
        &[(&p1.uid(), 1, 4), (&p2.uid(), 2, 2)],
        &[&p1, &p2],
    );
    assert!(tracker.apply(&stored_form(&mixed)).outcome.is_in_force());

    let bob = p1.party_id("bob");
    let nominated_only = ptp_tx(&bob, 1, 1, &[(&p1.uid(), 1, 1)], &[&p1]);
    assert!(tracker
        .apply(&stored_form(&nominated_only))
        .outcome
        .is_in_force());

    let carol = p1.party_id("carol");
    let onboarding_p2 = ptp_tx(&carol, 1, 1, &[(&p2.uid(), 3, 3)], &[&p1, &p2]);
    assert!(tracker
        .apply(&stored_form(&onboarding_p2))
        .outcome
        .is_in_force());

    let snap = tracker.all_party_can_host();
    // Implicit PAR:: admin parties present with (Submission=1, is_onboarding=false) and bare UIDs.
    assert_eq!(
        snap.get(&p1.uid()),
        Some(&BTreeMap::from([(p1.uid(), (1, false))]))
    );
    assert_eq!(
        snap.get(&p2.uid()),
        Some(&BTreeMap::from([(p2.uid(), (1, false))]))
    );
    // Freezing p2 is filtered out, while Active p1 remains visible in all_party_can_host.
    assert_eq!(
        snap.get(&alice),
        Some(&BTreeMap::from([(p1.uid(), (1, false))]))
    );
    // Nominated-only party is omitted.
    assert!(!snap.contains_key(&bob));
    // Onboarding preserves permission and sets is_onboarding=true.
    assert_eq!(
        snap.get(&carol),
        Some(&BTreeMap::from([(p2.uid(), (3, true))]))
    );
}

#[test]
fn runtime_apply_due_topology_emits_exact_diffs_at_effective_time() {
    let p1 = ParticipantIdentity::generate("rt-p1");
    let p2 = ParticipantIdentity::generate("rt-p2");
    let entries = initial_entries(&p1);
    let mut rt = Runtime::open(runtime_config(&p1), sample_engine(), None, 0).unwrap();
    rt.load_topology_state(&entries).unwrap();

    // 1. Sequenced at t=1_000_000 (effective at 1_250_000): onboard p2's namespace + OTK + trust cert (implicit admin)
    //    and host `alice` as Onboarding(Observation=3) on p1, Nominated(1) on p2.
    let alice = p1.party_id("alice");
    let mut step1_txs = identity_onboarding_txs(&p2);
    let p2_otk = step1_txs[1].clone();
    let p2_cert = step1_txs[2].clone();
    step1_txs.push(ptp_tx(
        &alice,
        1,
        1,
        &[(&p1.uid(), 3, 3), (&p2.uid(), 2, 1)],
        &[&p1, &p2],
    ));

    let s = rt.step(&broadcast_event(1_000_000, &step1_txs)).unwrap();
    assert!(
        s.topology_effective.is_empty(),
        "not effective at sequencing time"
    );
    let s = rt.step(&empty_event(1_250_000)).unwrap();
    assert!(
        s.topology_effective.is_empty(),
        "must not fire before strictly past effective_time (at == effective_time)"
    );

    // Strictly after 1_250_000 -> emits implicit admin Added(1) for p2 AND Onboarding(3) for alice on p1 (p2 Nominated omitted!).
    let s = rt.step(&empty_event(1_250_001)).unwrap();
    assert_eq!(s.topology_effective.len(), 1);
    assert_eq!(s.topology_effective[0].effective_time_micros, 1_250_000);
    let mut expected_events = vec![
        EffectivePartyAuthEvent {
            party_id: alice.clone(),
            participant_id: p1.uid(),
            kind: EffectivePartyAuthKind::Onboarding(3),
        },
        EffectivePartyAuthEvent {
            party_id: p2.uid(),
            participant_id: p2.uid(),
            kind: EffectivePartyAuthKind::Added(1),
        },
    ];
    expected_events
        .sort_by(|a, b| (&a.party_id, &a.participant_id).cmp(&(&b.party_id, &b.participant_id)));
    assert_eq!(s.topology_effective[0].events, expected_events);

    // 2. Onboarding(3) -> Active(1) on p1 (must emit BOTH Added(1) AND ChangedTo(1)!),
    //    Nominated -> Freezing on p2 (must emit NOTHING!).
    let step2 = ptp_tx(
        &alice,
        1,
        2,
        &[(&p1.uid(), 1, 4), (&p2.uid(), 2, 2)],
        &[&p1, &p2],
    );
    rt.step(&broadcast_event(2_000_000, &[step2])).unwrap();
    let s = rt.step(&empty_event(2_250_001)).unwrap();
    assert_eq!(
        s.topology_effective,
        vec![EffectiveTopologyTransaction {
            effective_time_micros: 2_250_000,
            events: vec![
                EffectivePartyAuthEvent {
                    party_id: alice.clone(),
                    participant_id: p1.uid(),
                    kind: EffectivePartyAuthKind::Added(1),
                },
                EffectivePartyAuthEvent {
                    party_id: alice.clone(),
                    participant_id: p1.uid(),
                    kind: EffectivePartyAuthKind::ChangedTo(1),
                },
            ],
        }]
    );

    // 3. Freezing -> Active(2) on p2 (appears as Added(2)) AND permission change 1 -> 2 on p1 (ChangedTo(2)).
    let step3 = ptp_tx(
        &alice,
        1,
        3,
        &[(&p1.uid(), 2, 4), (&p2.uid(), 2, 4)],
        &[&p1, &p2],
    );
    rt.step(&broadcast_event(3_000_000, &[step3])).unwrap();
    let s = rt.step(&empty_event(3_250_001)).unwrap();
    let mut expected_step3 = vec![
        EffectivePartyAuthEvent {
            party_id: alice.clone(),
            participant_id: p1.uid(),
            kind: EffectivePartyAuthKind::ChangedTo(2),
        },
        EffectivePartyAuthEvent {
            party_id: alice.clone(),
            participant_id: p2.uid(),
            kind: EffectivePartyAuthKind::Added(2),
        },
    ];
    expected_step3
        .sort_by(|a, b| (&a.party_id, &a.participant_id).cmp(&(&b.party_id, &b.participant_id)));
    assert_eq!(s.topology_effective[0].events, expected_step3);

    // 4. Remove p2 from `alice` hosts while keeping p1 Active(2) -> emits Revoked for p2 ONLY.
    let step4 = ptp_tx(&alice, 1, 4, &[(&p1.uid(), 2, 4)], &[&p1, &p2]);
    rt.step(&broadcast_event(4_000_000, &[step4])).unwrap();
    let s = rt.step(&empty_event(4_250_001)).unwrap();
    assert_eq!(
        s.topology_effective,
        vec![EffectiveTopologyTransaction {
            effective_time_micros: 4_250_000,
            events: vec![EffectivePartyAuthEvent {
                party_id: alice.clone(),
                participant_id: p2.uid(),
                kind: EffectivePartyAuthKind::Revoked,
            }],
        }]
    );

    // 5. REMOVE PartyToParticipant for alice AND REMOVE SynchronizerTrustCertificate + OwnerToKeyMapping for p2 -> both Revoked!
    let rm_alice = ptp_tx(&alice, 2, 5, &[(&p1.uid(), 2, 4)], &[&p1]);
    let rm_tx = |orig: &SignedTopologyTransaction| {
        let (tx_inner, _) = unversioned(&orig.transaction).unwrap();
        let mut decoded = v31::TopologyTransaction::decode(tx_inner.as_slice()).unwrap();
        decoded.operation = 2; // REMOVE
        decoded.serial = 2;
        let inner_bytes = versioned(decoded.encode_to_vec(), TOPOLOGY_TRANSACTION_VERSION);
        signed(
            inner_bytes.clone(),
            vec![p2.namespace_key.sign_transaction(&inner_bytes)],
        )
    };
    let rm_p2_cert = rm_tx(&p2_cert);
    let rm_p2_otk = rm_tx(&p2_otk);
    rt.step(&broadcast_event(
        5_000_000,
        &[rm_alice, rm_p2_cert, rm_p2_otk],
    ))
    .unwrap();
    let s = rt.step(&empty_event(5_250_001)).unwrap();
    let mut expected_step5 = vec![
        EffectivePartyAuthEvent {
            party_id: alice,
            participant_id: p1.uid(),
            kind: EffectivePartyAuthKind::Revoked,
        },
        EffectivePartyAuthEvent {
            party_id: p2.uid(),
            participant_id: p2.uid(),
            kind: EffectivePartyAuthKind::Revoked,
        },
    ];
    expected_step5
        .sort_by(|a, b| (&a.party_id, &a.participant_id).cmp(&(&b.party_id, &b.participant_id)));
    assert_eq!(s.topology_effective[0].events, expected_step5);

    // 6. Multi-batch: two broadcasts at distinct timestamps both become due before `now=6_500_000`.
    let carol = p1.party_id("carol");
    let dave = p1.party_id("dave");
    rt.step(&broadcast_event(
        6_000_000,
        &[p1.party_hosting_transaction("carol")],
    ))
    .unwrap();
    rt.step(&broadcast_event(
        6_100_000,
        &[p1.party_hosting_transaction("dave")],
    ))
    .unwrap();
    let s = rt.step(&empty_event(6_500_000)).unwrap();
    assert_eq!(
        s.topology_effective,
        vec![
            EffectiveTopologyTransaction {
                effective_time_micros: 6_250_000,
                events: vec![EffectivePartyAuthEvent {
                    party_id: carol,
                    participant_id: p1.uid(),
                    kind: EffectivePartyAuthKind::Added(1),
                }],
            },
            EffectiveTopologyTransaction {
                effective_time_micros: 6_350_000,
                events: vec![EffectivePartyAuthEvent {
                    party_id: dave,
                    participant_id: p1.uid(),
                    kind: EffectivePartyAuthKind::Added(1),
                }],
            },
        ]
    );
}

#[test]
fn outbox_topology_journal_crash_replay_compaction_and_legacy_compat() {
    let dir = temp_dir("journal_replay");
    let me = ParticipantIdentity::generate("journal-topo");
    let entries = initial_entries(&me);
    let file_store = FileStore::new(&dir).unwrap();
    let store = ToggleFailStore::new(Arc::clone(&file_store));

    // Seed legacy A/D lines before opening Runtime.
    file_store
        .write(
            "applied.journal",
            "A\t10\t00cid-old\t\t-\t1220aa\t\nD\t10\nA\t11\t00cid-keep\t\t-\n",
        )
        .unwrap();

    let open_rt = |st: Arc<dyn StateStore>| {
        let mut rt = Runtime::open_in(runtime_config(&me), sample_engine(), Some(st), 0).unwrap();
        rt.keep_applied_until_shown();
        rt.load_topology_state(&entries).unwrap();
        rt
    };

    let mut rt = open_rt(Arc::clone(&store) as Arc<dyn StateStore>);
    // Legacy unshown A\t11 survived compaction while D\t10 compacted out A\t10.
    let unshown_a = rt.unshown_applied();
    assert_eq!(unshown_a.len(), 1);
    assert_eq!(unshown_a[0].request_id, 11);

    // Broadcast party hosting and step past effective time.
    let alice = me.party_id("alice");
    let tx = me.party_hosting_transaction("alice");
    rt.step(&broadcast_event(1_000_000, &[tx])).unwrap();
    let step = rt.step(&empty_event(1_250_001)).unwrap();
    assert_eq!(step.topology_effective.len(), 1);
    assert_eq!(rt.unshown_topology().len(), 1);
    assert_eq!(rt.unshown_topology()[0].effective_time_micros, 1_250_000);

    // Negative control: failing append on mark_topology_shown returns Err and keeps item unshown!
    store.set_fail_append(Some("applied.journal"));
    let err = rt
        .mark_topology_shown(1_250_000)
        .expect_err("append failure must propagate loudly");
    assert!(err.contains("injected append failure"), "{err}");
    assert_eq!(
        rt.unshown_topology().len(),
        1,
        "failed mark_topology_shown must keep entry unshown in memory"
    );
    store.set_fail_append(None);

    // Simulate crash with an unterminated trailing U\t125 line (which must NOT mark 1_250_000 shown!).
    drop(rt);
    let raw_journal = file_store.read("applied.journal").unwrap().unwrap();
    file_store
        .write("applied.journal", &format!("{raw_journal}U\t125"))
        .unwrap();

    // Reopen: historical topology.journal replay must NOT emit duplicate diffs, and unshown T\t1250000 replays cleanly.
    let mut rt2 = open_rt(Arc::clone(&store) as Arc<dyn StateStore>);
    assert!(rt2.config.hosted_parties.contains(&alice));
    let unshown_t = rt2.unshown_topology();
    assert_eq!(unshown_t.len(), 1);
    assert_eq!(unshown_t[0].effective_time_micros, 1_250_000);
    assert_eq!(
        unshown_t[0].events,
        vec![EffectivePartyAuthEvent {
            party_id: alice,
            participant_id: me.uid(),
            kind: EffectivePartyAuthKind::Added(1),
        }]
    );
    // Unshown A\t11 is ALSO preserved alongside T\t1250000!
    assert_eq!(rt2.unshown_applied().len(), 1);
    assert_eq!(rt2.unshown_applied()[0].request_id, 11);

    // Mark both shown and reopen: applied.journal compacts down to empty.
    rt2.mark_topology_shown(1_250_000).unwrap();
    rt2.applied_shown(11).unwrap();
    assert!(rt2.unshown_topology().is_empty());
    drop(rt2);

    let rt3 = open_rt(Arc::clone(&store) as Arc<dyn StateStore>);
    assert!(rt3.unshown_topology().is_empty());
    assert!(rt3.unshown_applied().is_empty());
    assert_eq!(
        file_store.read("applied.journal").unwrap().as_deref(),
        Some("")
    );

    // Negative control: keep_topology write failure fails step() loudly!
    let mut rt4 = open_rt(Arc::clone(&store) as Arc<dyn StateStore>);
    let bob_tx = me.party_hosting_transaction("bob");
    rt4.step(&broadcast_event(2_000_000, &[bob_tx])).unwrap();
    store.set_fail_append(Some("applied.journal"));
    let step_err = rt4
        .step(&empty_event(2_250_001))
        .expect_err("keep_topology journal write failure must fail step loudly");
    assert!(step_err.contains("injected append failure"), "{step_err}");
    store.set_fail_append(None);

    let _ = std::fs::remove_dir_all(&dir);
}

struct VecStream<T>(VecDeque<Result<T, Status>>);

impl<T: Unpin> tonic::codegen::tokio_stream::Stream for VecStream<T> {
    type Item = Result<T, Status>;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(self.0.pop_front())
    }
}

struct MockConnect {
    physical: String,
    sequencer_uid: String,
}

#[tonic::async_trait]
impl SequencerConnectService for MockConnect {
    async fn handshake(
        &self,
        _: Request<sequencer_connect::HandshakeRequest>,
    ) -> Result<Response<sequencer_connect::HandshakeResponse>, Status> {
        Ok(Response::new(sequencer_connect::HandshakeResponse {
            server_protocol_version: 37,
            value: Some(sequencer_connect::handshake_response::Value::Success(
                sequencer_connect::handshake_response::Success {},
            )),
        }))
    }

    async fn get_synchronizer_id(
        &self,
        _: Request<sequencer_connect::GetSynchronizerIdRequest>,
    ) -> Result<Response<sequencer_connect::GetSynchronizerIdResponse>, Status> {
        Ok(Response::new(
            sequencer_connect::GetSynchronizerIdResponse {
                physical_synchronizer_id: self.physical.clone(),
                sequencer_uid: self.sequencer_uid.clone(),
            },
        ))
    }

    async fn get_synchronizer_parameters(
        &self,
        _: Request<sequencer_connect::GetSynchronizerParametersRequest>,
    ) -> Result<Response<sequencer_connect::GetSynchronizerParametersResponse>, Status> {
        Ok(Response::new(
            sequencer_connect::GetSynchronizerParametersResponse {
                parameters: Some(Parameters::V32(StaticSynchronizerParameters::default())),
            },
        ))
    }

    async fn verify_active(
        &self,
        _: Request<sequencer_connect::VerifyActiveRequest>,
    ) -> Result<Response<sequencer_connect::VerifyActiveResponse>, Status> {
        Ok(Response::new(sequencer_connect::VerifyActiveResponse {
            value: Some(sequencer_connect::verify_active_response::Value::Success(
                sequencer_connect::verify_active_response::Success { is_active: true },
            )),
        }))
    }

    async fn register_onboarding_topology_transactions(
        &self,
        _: Request<sequencer_connect::RegisterOnboardingTopologyTransactionsRequest>,
    ) -> Result<Response<sequencer_connect::RegisterOnboardingTopologyTransactionsResponse>, Status>
    {
        Ok(Response::new(
            sequencer_connect::RegisterOnboardingTopologyTransactionsResponse {},
        ))
    }
}

struct TopologyMockSeq {
    physical: String,
    seq_key: Ed25519Key,
    init_txs: Vec<Vec<u8>>,
    sequencer_time: Mutex<i64>,
    prev_ts: Mutex<Option<i64>>,
    events: Mutex<Vec<(i64, Vec<u8>)>>,
}

#[tonic::async_trait]
impl SequencerService for TopologyMockSeq {
    async fn get_time(
        &self,
        _: Request<GetTimeRequest>,
    ) -> Result<Response<GetTimeResponse>, Status> {
        let t = *self.sequencer_time.lock().unwrap();
        Ok(Response::new(GetTimeResponse {
            sequencing_timestamp: Some(t),
        }))
    }

    async fn get_traffic_state_for_member(
        &self,
        _: Request<GetTrafficStateForMemberRequest>,
    ) -> Result<Response<GetTrafficStateForMemberResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn send_async(
        &self,
        req: Request<SendAsyncRequest>,
    ) -> Result<Response<SendAsyncResponse>, Status> {
        let (signed_bytes, _) = unversioned(&req.into_inner().signed_submission_request)
            .ok_or_else(|| Status::invalid_argument("unversioned signed submission"))?;
        let signed_content = SignedContent::decode(signed_bytes.as_slice())
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let content_bytes = signed_content
            .content
            .ok_or_else(|| Status::invalid_argument("missing content"))?;
        let (req_bytes, _) = unversioned(&content_bytes)
            .ok_or_else(|| Status::invalid_argument("unversioned submission request"))?;
        let sub = SubmissionRequest::decode(req_bytes.as_slice())
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let mut ts_guard = self.sequencer_time.lock().unwrap();
        *ts_guard += 100_000;
        let ts = *ts_guard;
        let prev = self.prev_ts.lock().unwrap().replace(ts);
        let se = SequencedEvent {
            previous_timestamp: prev,
            timestamp: ts,
            physical_synchronizer_id: self.physical.clone(),
            message_id: Some(sub.message_id),
            batch: sub.batch,
            deliver_error_reason: None,
            topology_timestamp: None,
            traffic_receipt: None,
        };
        let raw = signed_sequenced_event(&se, &self.seq_key);
        self.events.lock().unwrap().push((ts, raw));
        Ok(Response::new(SendAsyncResponse {}))
    }

    type SubscribeStream = VecStream<SubscriptionResponse>;

    async fn subscribe(
        &self,
        request: Request<SubscriptionRequest>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        let from = request.into_inner().timestamp;
        let items: VecDeque<_> = self
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|(ts, _)| from.is_none_or(|a| *ts >= a))
            .take(1)
            .map(|(_, bytes)| {
                Ok(SubscriptionResponse {
                    signed_sequenced_event: bytes.clone(),
                    trace_context: Some(Default::default()),
                })
            })
            .collect();
        Ok(Response::new(VecStream(items)))
    }

    async fn acknowledge_signed(
        &self,
        _: Request<AcknowledgeSignedRequest>,
    ) -> Result<Response<AcknowledgeSignedResponse>, Status> {
        Ok(Response::new(AcknowledgeSignedResponse {}))
    }

    type DownloadTopologyStateForInitStream = Pin<
        Box<
            dyn tonic::codegen::tokio_stream::Stream<
                    Item = Result<DownloadTopologyStateForInitResponse, Status>,
                > + Send,
        >,
    >;

    async fn download_topology_state_for_init(
        &self,
        _: Request<DownloadTopologyStateForInitRequest>,
    ) -> Result<Response<Self::DownloadTopologyStateForInitStream>, Status> {
        let items: VecDeque<_> = std::iter::once(Ok(DownloadTopologyStateForInitResponse {
            topology_transactions: Some(TopologyTransactions {
                items: self
                    .init_txs
                    .iter()
                    .map(|bytes| topology_transactions::Item {
                        valid_from: None,
                        transaction: bytes.clone(),
                        rejection_reason: None,
                        ..Default::default()
                    })
                    .collect(),
            }),
        }))
        .collect();
        Ok(Response::new(Box::pin(VecStream(items))))
    }

    async fn download_topology_state_for_init_hash(
        &self,
        _: Request<DownloadTopologyStateForInitHashRequest>,
    ) -> Result<Response<DownloadTopologyStateForInitHashResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
}

fn spawn_mock_sequencer(
    physical: &str,
    sequencer_uid: &str,
    init_txs: Vec<Vec<u8>>,
    seq_key: Ed25519Key,
) -> (String, Arc<TopologyMockSeq>) {
    let mock = Arc::new(TopologyMockSeq {
        physical: physical.to_string(),
        seq_key,
        init_txs,
        sequencer_time: Mutex::new(1_000_000_000),
        prev_ts: Mutex::new(None),
        events: Mutex::new(Vec::new()),
    });
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let svc = Arc::clone(&mock);
    let connect_svc = MockConnect {
        physical: physical.to_string(),
        sequencer_uid: sequencer_uid.to_string(),
    };
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(
                tonic::transport::Server::builder()
                    .add_service(SequencerConnectServiceServer::new(connect_svc))
                    .add_service(SequencerServiceServer::from_arc(svc))
                    .serve(addr),
            )
    });
    let url = format!("http://{addr}");
    for _ in 0..40 {
        if std::net::TcpStream::connect(addr).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    (url, mock)
}

#[test]
fn shared_node_host_party_and_on_topology_deliver_with_logical_sync_and_retry_on_err() {
    let dir = temp_dir("shared_node_topo");
    let file_store = FileStore::new(&dir).unwrap();
    let store = ToggleFailStore::new(Arc::clone(&file_store));
    let me = ParticipantIdentity::generate("shared-topo");
    let seq_key = Ed25519Key::from_seed([9u8; 32]);
    let physical = "sync::1220aa::37-0".to_string();

    let (seq_uid, seq_txs) = sequencer_onboarding_txs(&seq_key);
    let mut init_txs: Vec<Vec<u8>> = me
        .onboarding_transactions("sync::1220aa")
        .iter()
        .map(stored_form)
        .collect();
    init_txs.extend(seq_txs.iter().map(stored_form));
    let (url, mock) = spawn_mock_sequencer(&physical, &seq_uid, init_txs, seq_key);

    let open_node = || {
        let client = SequencerConnect::connect(&url).expect("connect mock sequencer");
        let token = Token {
            token: vec![1],
            expires_at_seconds: i64::MAX,
        };
        let identity = ParticipantIdentity::from_text(&me.to_text()).unwrap();
        Node::open_with_opt_dar(
            identity,
            client,
            token,
            &physical,
            None,
            0,
            Some(Arc::clone(&store) as Arc<dyn StateStore>),
        )
        .expect("open node")
    };

    let shared = Arc::new(SharedNode::new(open_node()));
    shared.hold_until_shown().unwrap();

    let delivered: Arc<Mutex<Vec<RemoteTopologyTransaction>>> = Arc::new(Mutex::new(Vec::new()));
    let fail_next = Arc::new(AtomicBool::new(true));
    let delivered_cb = Arc::clone(&delivered);
    let fail_cb = Arc::clone(&fail_next);
    shared.on_topology(Box::new(move |tx| {
        if fail_cb.swap(false, Ordering::SeqCst) {
            return Err("transient sink error".into());
        }
        delivered_cb.lock().unwrap().push(tx);
        Ok(())
    }));

    let reader = shared.start_reader();

    // 1. Trigger host_party("alice"): even when no subsequent sequenced event arrives, advancing
    //    sequencer_time past effective_at must emit the topology diff via poll_until's empty-events path.
    let alice = me.party_id("alice");
    let mock_clock = Arc::clone(&mock);
    let ticker = std::thread::spawn(move || {
        for _ in 0..80 {
            if !mock_clock.events.lock().unwrap().is_empty() {
                *mock_clock.sequencer_time.lock().unwrap() += 300_000;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });
    let hosted = shared
        .with(|n| n.host_party("alice", Duration::from_secs(5)))
        .unwrap()
        .expect("host_party alice");
    ticker.join().unwrap();
    assert_eq!(hosted, alice);

    // Wait briefly for reader thread to drain `topology_remote` and invoke `on_topology` (which fails once).
    for _ in 0..40 {
        if !fail_next.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    // Because the handler returned Err on the first call, outbox must STILL hold `alice` unshown!
    let unshown = shared.take_unshown_topology().unwrap();
    assert_eq!(unshown.len(), 1);
    assert_eq!(unshown[0].synchronizer_id, "sync::1220aa");
    assert_eq!(
        unshown[0].events,
        vec![EffectivePartyAuthEvent {
            party_id: alice.clone(),
            participant_id: me.uid(),
            kind: EffectivePartyAuthKind::Added(1),
        }]
    );

    // Test applied_topology_shown fail-closed storage fault propagation!
    store.set_fail_append(Some("applied.journal"));
    let err = shared
        .applied_topology_shown(unshown[0].effective_time_micros)
        .expect_err("applied_topology_shown must fail closed on journal write error");
    assert!(err.starts_with(STORAGE_FAULT), "{err}");
    assert!(
        shared.take_unshown_topology().is_err(),
        "sticky storage fault must fail closed on subsequent take_unshown_topology"
    );
    store.set_fail_append(None);

    // 2. Restart Node from disk (`open_node()`): historical `topology.journal` replay must NOT emit
    //    duplicate diffs, while `take_unshown_topology` returns the unshown `alice` diff until shown.
    drop(reader);
    drop(shared);

    let shared2 = Arc::new(SharedNode::new(open_node()));
    shared2.hold_until_shown().unwrap();
    let pre = shared2.take_unshown_topology().unwrap();
    assert_eq!(pre.len(), 1);
    assert_eq!(pre[0].synchronizer_id, "sync::1220aa");
    assert_eq!(
        pre[0].events,
        vec![EffectivePartyAuthEvent {
            party_id: alice,
            participant_id: me.uid(),
            kind: EffectivePartyAuthKind::Added(1),
        }]
    );
    shared2
        .applied_topology_shown(pre[0].effective_time_micros)
        .unwrap();
    assert!(shared2.take_unshown_topology().unwrap().is_empty());

    let delivered2: Arc<Mutex<Vec<RemoteTopologyTransaction>>> = Arc::new(Mutex::new(Vec::new()));
    let delivered2_cb = Arc::clone(&delivered2);
    shared2.on_topology(Box::new(move |tx| {
        delivered2_cb.lock().unwrap().push(tx);
        Ok(())
    }));
    let reader2 = shared2.start_reader();

    // Inject a bob broadcast + a later empty sequenced event into mock sequencer.
    let bob = me.party_id("bob");
    let bob_tx = me.party_hosting_transaction("bob");
    let seq_at = {
        let mut t = mock.sequencer_time.lock().unwrap();
        *t += 100_000;
        *t
    };
    let prev = mock.prev_ts.lock().unwrap().replace(seq_at);
    let bob_se = SequencedEvent {
        previous_timestamp: prev,
        timestamp: seq_at,
        physical_synchronizer_id: physical.clone(),
        message_id: None,
        batch: Some(compressed_batch_signed(&[(
            vec![ALL_MEMBERS.to_string()],
            topology_broadcast("sync", &[bob_tx]),
            vec![],
        )])),
        deliver_error_reason: None,
        topology_timestamp: None,
        traffic_receipt: None,
    };
    let after_at = seq_at + 250_001;
    let prev2 = mock.prev_ts.lock().unwrap().replace(after_at);
    let tick_se = SequencedEvent {
        previous_timestamp: prev2,
        timestamp: after_at,
        physical_synchronizer_id: physical,
        message_id: None,
        batch: None,
        deliver_error_reason: None,
        topology_timestamp: None,
        traffic_receipt: None,
    };
    {
        let mut q = mock.events.lock().unwrap();
        q.push((seq_at, signed_sequenced_event(&bob_se, &mock.seq_key)));
        q.push((after_at, signed_sequenced_event(&tick_se, &mock.seq_key)));
        *mock.sequencer_time.lock().unwrap() = after_at;
    }

    for _ in 0..80 {
        if !delivered2.lock().unwrap().is_empty()
            && shared2.take_unshown_topology().unwrap().is_empty()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(reader2);
    assert_eq!(
        shared2.sequencer_status(),
        Ok(()),
        "reader2 sequencer status"
    );
    let got = delivered2.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].synchronizer_id, "sync::1220aa");
    assert_eq!(got[0].effective_time_micros, seq_at + 250_000);
    assert_eq!(
        got[0].events,
        vec![EffectivePartyAuthEvent {
            party_id: bob,
            participant_id: me.uid(),
            kind: EffectivePartyAuthKind::Added(1),
        }]
    );
    assert!(
        shared2.take_unshown_topology().unwrap().is_empty(),
        "Ok(()) from on_topology must have marked effective_time shown in outbox"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
