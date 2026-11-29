//! The checks a receiving participant makes of a confirmation request beyond its content (internal review 4.3, bundle 1): the request's times
//! against its sequencing time, who authorized its root action, who signed it, and whether a verdict is about it. Requests are built by the
//! submitting code (`submit`) and handed to `Runtime::step`, as in `tests/submit.rs`; no sequencer or JVM is involved.
#![allow(clippy::unwrap_used, reason = "integration test helper")]
#![cfg(feature = "sequencer-grpc")]
use canton_participant::confirmation_wire::Outcome;
use canton_participant::participant_runtime::{Config, Runtime, Step};
use canton_participant::sequencing_wire::Delivered;
use canton_participant::submit::{build_create, Context, Create, Peer, Randomness, StoredContract};
use canton_participant::topology_wire::ParticipantIdentity;
use canton_participant::value_forms::forms;
use canton_participant::view_acs::Timeouts;
use canton_participant::view_conformance::Engine;
use canton_participant::view_tree::{build_transaction, Action, Transaction};
use lf_eval::typed_json::Types;
use lf_eval::{Value, World};
use std::path::Path;

/// A physical synchronizer id that parses (a runtime that follows the topology needs one).
const SYNC: &str = "sync::1220aa::37-0";
const NOW: i64 = 1_000_000_000_000;

struct Counter(u64);
impl Randomness for Counter {
    fn fresh(&mut self, label: &str) -> [u8; 32] {
        self.0 += 1;
        canton_algo::hash::sha256_with_purpose(1, format!("{label}-{}", self.0).as_bytes())
    }
}

fn dar() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/target/sample-contract.dar")
}

fn raw_key(identity: &ParticipantIdentity) -> canton_algo::signing::PublicKey {
    canton_algo::member_signature::own_ed25519_key(&identity.signing_key.spki_der).unwrap()
}

/// An envelope's recipients and content.
type Addressed = (Vec<String>, Vec<u8>);

/// A create of `AssetHolding` signed by erin (a party of `me`), submitted by `me` with ledger and preparation time `NOW`.
struct Built {
    me: ParticipantIdentity,
    erin: String,
    /// The envelopes addressed to `me`, each with the recipients the submitting code gave it.
    envelopes: Vec<Addressed>,
    root_hash: Vec<u8>,
    stored: StoredContract,
}

fn build(me: ParticipantIdentity) -> Built {
    build_for_group(me, 0)
}

/// Like [`build`], with the request naming mediator group `group`.
fn build_for_group(me: ParticipantIdentity, group: u32) -> Built {
    build_holding(me, group, None)
}

/// Like [`build_for_group`]; with `auditor` set, the holding's auditor is that party while the create still claims erin as its only
/// stakeholder (the engine computes the auditor as an observer, so the view does not conform).
fn build_holding(me: ParticipantIdentity, group: u32, auditor: Option<&str>) -> Built {
    let erin = me.party_id("erin");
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
            (
                "auditor".into(),
                Value::Party(auditor.map_or_else(|| erin.clone(), str::to_string)),
            ),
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
    let host = Peer {
        member: me.member(),
        encryption_spki: me.encryption_spki().to_vec(),
        fingerprint: me.encryption_fingerprint(),
    };
    let built = build_create(
        &Context {
            identity: &me,
            synchronizer: SYNC,
            mediator_group: group,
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
            command_id: "cmd-1".into(),
            key: None,
        },
        NOW,
        &mut Counter(0),
    )
    .unwrap();
    let envelopes = built
        .envelopes
        .iter()
        .filter(|(to, _)| to.contains(&me.member()))
        .cloned()
        .collect();
    let stored = StoredContract {
        contract_id_hex: built.contract_id_hex.clone(),
        instance: built.instance.clone(),
        package_id: world.main_package_id().to_string(),
        module: vec!["AssetHolding".into()],
        name: vec!["AssetHolding".into()],
        signatories: vec![erin.clone()],
        stakeholders: vec![erin.clone()],
    };
    Built {
        me,
        erin,
        envelopes,
        root_hash: built.root_hash,
        stored,
    }
}

/// A consuming `Settle` of the created contract by `actor`, submitted by `me` acting as `act_as`: the envelopes addressed to `me`.
fn settle(b: &Built, actor: &str, act_as: &[String]) -> Vec<Addressed> {
    settle_observed(b, actor, act_as, &[])
}

/// Like [`settle`], with the exercise claiming `choice_observers` (`Settle` has none).
fn settle_observed(
    b: &Built,
    actor: &str,
    act_as: &[String],
    choice_observers: &[String],
) -> Vec<Addressed> {
    request_of(
        b,
        Action::Exercise {
            contract: b.stored.clone(),
            choice: "Settle".into(),
            argument: Some(canton_participant::contract_wire::LfValue::Record(vec![])),
            consuming: true,
            actors: vec![actor.to_string()],
            choice_observers: choice_observers.to_vec(),
            children: vec![],
            interface_id: None,
        },
        act_as,
    )
}

/// A fetch of `contract` by erin, submitted by `me` acting as erin: the envelopes addressed to `me`.
fn fetch(b: &Built, contract: &StoredContract) -> Vec<Addressed> {
    request_of(
        b,
        Action::Fetch {
            contract: contract.clone(),
            actors: vec![b.erin.clone()],
            interface_id: None,
        },
        std::slice::from_ref(&b.erin),
    )
}

/// The one-node transaction `action`, submitted by `me` acting as `act_as`: the envelopes addressed to `me`.
fn request_of(b: &Built, action: Action, act_as: &[String]) -> Vec<Addressed> {
    let host = Peer {
        member: b.me.member(),
        encryption_spki: b.me.encryption_spki().to_vec(),
        fingerprint: b.me.encryption_fingerprint(),
    };
    let tx = Transaction {
        nodes: vec![action],
        roots: vec![0],
        keys: Vec::new(),
        temp_ids: Default::default(),
        package_preference: Default::default(),
        ledger_time: None,
    };
    let member = b.me.member();
    let built = build_transaction(
        &Context {
            identity: &b.me,
            synchronizer: SYNC,
            mediator_group: 0,
            user_id: "rust-user",
        },
        &tx,
        &[host],
        &|_: &str| [member.clone()].into(),
        act_as,
        "request",
        NOW,
        None,
        &mut Counter(100),
    )
    .unwrap();
    built
        .envelopes
        .into_iter()
        .filter(|(to, _)| to.contains(&b.me.member()))
        .collect()
}

fn delivered(b: &Built, at: i64) -> Delivered {
    delivery(b.envelopes.clone(), at)
}

fn delivery(envelopes: Vec<Addressed>, at: i64) -> Delivered {
    Delivered {
        timestamp_micros: at,
        previous_timestamp_micros: None,
        physical_synchronizer_id: SYNC.into(),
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

/// A runtime configured by hand (no topology followed) that hosts erin and trusts `me`'s signature.
fn configured(b: &Built) -> Runtime {
    let config = Config {
        member: b.me.member(),
        encryption_fingerprint: b.me.encryption_fingerprint(),
        encryption_secret: *b.me.encryption_secret(),
        hosted_parties: vec![b.erin.clone(), b.me.uid()],
        timeouts: Timeouts::default(),
        submitter_keys: vec![raw_key(&b.me)],
        mediator_keys: vec![],
        peer_encryption_keys: Default::default(),
        physical_synchronizer_id: SYNC.into(),
        follow_topology: false,
        topology_change_delay_micros: 250_000,
    };
    Runtime::open(config, Engine::load(&dar()).unwrap(), None, 0).unwrap()
}

/// A runtime that follows the topology `extra` adds to `me`'s onboarding (and trusts its own submissions, as `node.rs` does).
fn following(
    b: &Built,
    extra: &[canton_proto::com::digitalasset::canton::protocol::v30::SignedTopologyTransaction],
) -> Runtime {
    use canton_participant::topology_wire::stored_form;
    let mut transactions = b.me.onboarding_transactions("sync::1220aa");
    transactions.extend_from_slice(extra);
    let state: Vec<(i64, Vec<u8>)> = transactions.iter().map(|t| (0, stored_form(t))).collect();
    let entries = canton_participant::topology_state::decode(&state).unwrap();
    let mut rt = configured(b);
    rt.config.follow_topology = true;
    rt.config.hosted_parties = vec![];
    rt.config.submitter_keys = vec![];
    rt.load_topology_state(&entries).unwrap();
    rt.trust_own_submissions(raw_key(&b.me), &b.me.uid());
    rt
}

/// `me` hosts its party erin with `permission` (1 submission, 2 confirmation, 3 observation).
fn erin_hosted(
    b: &Built,
    permission: i32,
) -> canton_proto::com::digitalasset::canton::protocol::v30::SignedTopologyTransaction {
    b.me.party_hosting_at_serial("erin", &[(&b.me.uid(), permission)], 1)
}

/// `me` vets the sample package (what a request on the holding needs of every host of erin, U-62).
fn sample_vetted(
    b: &Built,
) -> canton_proto::com::digitalasset::canton::protocol::v30::SignedTopologyTransaction {
    b.me.vetting_transaction(std::slice::from_ref(&b.stored.package_id))
}

fn malformed_with(step: &Step, text: &str) -> bool {
    matches!(outcome(step), Outcome::Malformed(why) if why.contains(text))
}

/// The one decision of the one answer of `step`.
fn outcome(step: &Step) -> Outcome {
    assert_eq!(step.to_send.len(), 1, "one answer: {:?}", step.notes);
    step.to_send[0].decision().outcome.clone()
}

fn rejected_with(step: &Step, error_id: &str) -> bool {
    matches!(outcome(step), Outcome::Reject(why) if why.contains(error_id))
}

/// P-2: the ledger time may be at most `ledgerTimeRecordTimeTolerance` (60 s by default) away from the sequencing time.
#[test]
fn a_request_sequenced_too_long_after_its_ledger_time_is_rejected_and_locks_nothing() {
    let b = build(ParticipantIdentity::generate("late"));
    // the submitter itself answers this request malformed: it is sequenced after its max sequencing time (see the P-3 tests below)
    let mut rt = observing(&b);
    let step = rt.step(&delivered(&b, NOW + 60_000_001)).unwrap();
    assert!(
        rejected_with(&step, "LOCAL_VERDICT_LEDGER_TIME_OUT_OF_BOUND"),
        "{:?} {:?}",
        outcome(&step),
        step.notes
    );
    assert_eq!(rt.ledger.in_flight(), 0, "a refused request locks nothing");
}

#[test]
fn a_request_sequenced_too_long_before_its_ledger_time_is_rejected() {
    let b = build(ParticipantIdentity::generate("early"));
    let mut rt = configured(&b);
    let step = rt.step(&delivered(&b, NOW - 60_000_001)).unwrap();
    assert!(
        rejected_with(&step, "LOCAL_VERDICT_LEDGER_TIME_OUT_OF_BOUND"),
        "{:?}",
        outcome(&step)
    );
}

#[test]
fn a_request_sequenced_within_the_tolerance_is_approved() {
    let b = build(ParticipantIdentity::generate("in-time"));
    let mut rt = configured(&b);
    let step = rt.step(&delivered(&b, NOW + 60_000_000)).unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
    assert_eq!(rt.ledger.in_flight(), 1);
}

/// P-1: the authorizers of a top-level view's root action (an exercise's actors) must be among the submitting parties.
#[test]
fn an_exercise_whose_actor_is_not_a_submitting_party_is_malformed() {
    let b = build(ParticipantIdentity::generate("unauthorized"));
    let mut rt = configured(&b);
    rt.ledger
        .import(&b.stored.contract_id_hex, "AssetHolding:AssetHolding")
        .unwrap();
    let envelopes = settle(&b, &b.erin, &[b.me.uid()]);
    let step = rt.step(&delivery(envelopes, NOW + 5)).unwrap();
    assert!(
        malformed_with(&step, "Missing authorization"),
        "{:?} {:?}",
        outcome(&step),
        step.notes
    );
    assert_eq!(
        rt.ledger.in_flight(),
        0,
        "a malformed request locks nothing"
    );
}

#[test]
fn an_exercise_by_a_submitting_party_is_approved() {
    let b = build(ParticipantIdentity::generate("authorized"));
    let mut rt = configured(&b);
    rt.ledger
        .import(&b.stored.contract_id_hex, "AssetHolding:AssetHolding")
        .unwrap();
    let envelopes = settle(&b, &b.erin, std::slice::from_ref(&b.erin));
    let step = rt.step(&delivery(envelopes, NOW + 5)).unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
}

/// P-1: when the topology is followed, the submitting participant must host every submitting party with submission permission.
#[test]
fn a_submitting_participant_that_only_confirms_for_the_submitting_party_is_refused() {
    let b = build(ParticipantIdentity::generate("confirming"));
    let mut rt = following(&b, &[erin_hosted(&b, 2)]);
    assert!(
        rt.config.hosted_parties.contains(&b.erin),
        "erin is hosted to confirm"
    );
    let step = rt.step(&delivered(&b, NOW + 5)).unwrap();
    assert!(
        malformed_with(&step, "is not authorized to submit on behalf of"),
        "{:?} {:?}",
        outcome(&step),
        step.notes
    );
}

#[test]
fn a_submitting_participant_with_submission_permission_is_approved() {
    let b = build(ParticipantIdentity::generate("submitting"));
    let mut rt = following(&b, &[erin_hosted(&b, 1), sample_vetted(&b)]);
    let step = rt.step(&delivered(&b, NOW + 5)).unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
}

/// The envelopes with the view message's submitting participant signature replaced by `by`'s signature over the root hash.
fn signed_by(b: &Built, by: &ParticipantIdentity) -> Vec<Addressed> {
    use canton_participant::topology_wire::{unversioned, versioned};
    use canton_proto::com::digitalasset::canton::protocol::v32::{
        envelope_content::SomeEnvelopeContent, EnvelopeContent,
    };
    use prost::Message;
    b.envelopes
        .iter()
        .map(|(to, e)| {
            let Some((inner, version)) = unversioned(e) else {
                return (to.clone(), e.clone());
            };
            let Ok(mut content) = EnvelopeContent::decode(inner.as_slice()) else {
                return (to.clone(), e.clone());
            };
            match content.some_envelope_content.as_mut() {
                Some(SomeEnvelopeContent::EncryptedMultipleViewsMessage(m)) => {
                    m.submitting_participant_signature =
                        Some(by.signing_key.sign_bytes(&b.root_hash));
                    (to.clone(), versioned(content.encode_to_vec(), version))
                }
                _ => (to.clone(), e.clone()),
            }
        })
        .collect()
}

/// P-3: the signature over the root hash is the submitting participant's, the one the submitter metadata names; another participant's key,
/// even one the topology lists, does not do.
#[test]
fn a_request_signed_by_another_participant_than_the_submitting_one_is_malformed() {
    let b = build(ParticipantIdentity::generate("named"));
    let other = ParticipantIdentity::generate("other");
    let mut transactions = vec![erin_hosted(&b, 1)];
    transactions.extend(other.onboarding_transactions("sync::1220aa"));
    let mut rt = following(&b, &transactions);
    assert!(
        rt.config
            .submitter_keys
            .iter()
            .any(|k| k.id == other.signing_key.fingerprint),
        "the other participant's key is known"
    );
    let step = rt.step(&delivery(signed_by(&b, &other), NOW + 5)).unwrap();
    assert!(
        malformed_with(&step, "BadSignature"),
        "{:?} {:?}",
        outcome(&step),
        step.notes
    );
    assert_eq!(rt.ledger.in_flight(), 0);
}

#[test]
fn a_request_signed_by_the_submitting_participant_is_approved() {
    let b = build(ParticipantIdentity::generate("named-ok"));
    let other = ParticipantIdentity::generate("other-ok");
    let mut transactions = vec![erin_hosted(&b, 1), sample_vetted(&b)];
    transactions.extend(other.onboarding_transactions("sync::1220aa"));
    let mut rt = following(&b, &transactions);
    let step = rt.step(&delivery(signed_by(&b, &b.me), NOW + 5)).unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
}

/// Without the topology there is no telling whose key is whose: a runtime configured by hand trusts each key it is given for any submitter.
#[test]
fn a_runtime_configured_by_hand_keeps_trusting_every_key_it_was_given() {
    let b = build(ParticipantIdentity::generate("by-hand"));
    let other = ParticipantIdentity::generate("other-by-hand");
    let mut rt = configured(&b);
    rt.config.submitter_keys.push(raw_key(&other));
    let step = rt.step(&delivery(signed_by(&b, &other), NOW + 5)).unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
    let stranger = ParticipantIdentity::generate("stranger");
    let mut rt = configured(&b);
    let step = rt
        .step(&delivery(signed_by(&b, &stranger), NOW + 5))
        .unwrap();
    assert!(
        malformed_with(&step, "BadSignature"),
        "{:?}",
        outcome(&step)
    );
}

/// The content of a mediator's verdict envelope about `request_id` with `root_hash`, and the hash its signatures cover.
fn verdict_content(request_id: i64, root_hash: &[u8], approve: bool) -> (Vec<u8>, Vec<u8>) {
    use canton_participant::topology_wire::versioned;
    use canton_proto::com::digitalasset::canton::protocol::v30::{
        typed_signed_protocol_message_content::SomeSignedProtocolMessage, verdict::SomeVerdict,
        ConfirmationResultMessage, MediatorReject, TypedSignedProtocolMessageContent, Verdict,
    };
    use prost::Message;
    let verdict = if approve {
        SomeVerdict::Approve(())
    } else {
        SomeVerdict::MediatorReject(MediatorReject {
            reason: None,
            is_malformed: false,
        })
    };
    let message = ConfirmationResultMessage {
        physical_synchronizer_id: SYNC.into(),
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
    (content, hash)
}

/// The event that delivers a verdict on `request_id` with `root_hash`, signed by each of `signers`, sequenced at `at`.
fn verdict_event(
    b: &Built,
    request_id: i64,
    root_hash: &[u8],
    signers: &[&ParticipantIdentity],
    at: i64,
) -> Delivered {
    let (content, hash) = verdict_content(request_id, root_hash, true);
    let mut event = delivery(vec![(vec![b.me.member()], content)], at);
    event.envelope_signatures = vec![signers
        .iter()
        .map(|m| m.signing_key.sign_bytes(&hash))
        .collect()];
    event
}

/// A mediator's key mapping (`MED::<uid>`) and nothing else of it: the identity only lends its signing key.
fn mediator_keys(
    mediator: &ParticipantIdentity,
) -> canton_proto::com::digitalasset::canton::protocol::v30::SignedTopologyTransaction {
    use canton_participant::topology_wire::{owner_to_key_mapping, signed};
    use canton_proto::com::digitalasset::canton::crypto::v30::{
        public_key::Key, PublicKey, SigningKeyUsage,
    };
    let bytes = owner_to_key_mapping(
        &format!("MED::{}", mediator.uid()),
        vec![PublicKey {
            key: Some(Key::SigningPublicKey(
                mediator
                    .signing_key
                    .public_key(&[SigningKeyUsage::Protocol]),
            )),
        }],
    );
    signed(bytes, vec![])
}

fn mediator_group(
    group: u32,
    threshold: u32,
    active: &[&ParticipantIdentity],
) -> canton_proto::com::digitalasset::canton::protocol::v30::SignedTopologyTransaction {
    let uids: Vec<String> = active.iter().map(|m| m.uid()).collect();
    let refs: Vec<&str> = uids.iter().map(String::as_str).collect();
    canton_participant::topology_wire::signed(
        canton_participant::topology_wire::mediator_synchronizer_state(
            "sync::1220aa",
            group,
            threshold,
            &refs,
        ),
        vec![],
    )
}

const REQUEST: i64 = NOW + 5;

/// A configured runtime that approved the create and waits for its verdict, trusting `mediator`'s key.
fn approved_by_hand(b: &Built, mediator: &ParticipantIdentity) -> Runtime {
    let mut rt = configured(b);
    rt.config.mediator_keys = vec![raw_key(mediator)];
    let step = rt.step(&delivered(b, REQUEST)).unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
    rt
}

fn applied(step: &Step) -> bool {
    step.verdicts == vec![(REQUEST, true)]
}

/// P-5: a verdict is about the request whose root hash it names; one with another root hash changes nothing.
#[test]
fn a_verdict_with_another_root_hash_is_not_applied() {
    let b = build(ParticipantIdentity::generate("other-root"));
    let mediator = ParticipantIdentity::generate("mediator");
    let mut rt = approved_by_hand(&b, &mediator);
    let mut root = b.root_hash.clone();
    root[5] ^= 1;
    let step = rt
        .step(&verdict_event(
            &b,
            REQUEST,
            &root,
            &[&mediator],
            REQUEST + 10,
        ))
        .unwrap();
    assert!(!applied(&step), "{:?}", step.notes);
    assert!(
        step.notes.iter().any(|n| n.contains("root hash")),
        "{:?}",
        step.notes
    );
    assert_eq!(rt.ledger.in_flight(), 1, "still waiting for its verdict");
    let step = rt
        .step(&verdict_event(
            &b,
            REQUEST,
            &b.root_hash,
            &[&mediator],
            REQUEST + 20,
        ))
        .unwrap();
    assert!(
        applied(&step),
        "the right verdict still resolves it: {:?}",
        step.notes
    );
}

/// P-5: a verdict sequenced after the request's decision time comes too late; the request times out instead.
#[test]
fn a_verdict_after_the_decision_time_is_ignored_and_the_request_expires() {
    let b = build(ParticipantIdentity::generate("late-verdict"));
    let mediator = ParticipantIdentity::generate("mediator");
    let mut rt = approved_by_hand(&b, &mediator);
    let decision_time = Timeouts::default().decision_time(REQUEST);
    let step = rt
        .step(&verdict_event(
            &b,
            REQUEST,
            &b.root_hash,
            &[&mediator],
            decision_time + 1,
        ))
        .unwrap();
    assert!(!applied(&step), "{:?}", step.notes);
    assert_eq!(step.expired, vec![REQUEST], "{:?}", step.notes);
    assert!(step.applied.is_empty(), "nothing created");
}

#[test]
fn a_verdict_at_the_decision_time_is_applied() {
    let b = build(ParticipantIdentity::generate("on-time-verdict"));
    let mediator = ParticipantIdentity::generate("mediator");
    let mut rt = approved_by_hand(&b, &mediator);
    let decision_time = Timeouts::default().decision_time(REQUEST);
    let step = rt
        .step(&verdict_event(
            &b,
            REQUEST,
            &b.root_hash,
            &[&mediator],
            decision_time,
        ))
        .unwrap();
    assert!(applied(&step), "{:?}", step.notes);
    assert_eq!(step.applied.len(), 1);
}

/// P-5: a verdict that comes again after the request expired is set aside like the first late one (what the participant kept of the
/// request is gone by then).
#[test]
fn a_second_verdict_after_the_request_expired_is_set_aside_too() {
    let b = build(ParticipantIdentity::generate("late-twice"));
    let mediator = ParticipantIdentity::generate("mediator");
    let mut rt = approved_by_hand(&b, &mediator);
    let decision_time = Timeouts::default().decision_time(REQUEST);
    let late = |rt: &mut Runtime, at: i64| {
        rt.step(&verdict_event(&b, REQUEST, &b.root_hash, &[&mediator], at))
            .unwrap()
    };
    assert_eq!(late(&mut rt, decision_time + 1).expired, vec![REQUEST]);
    let again = late(&mut rt, decision_time + 2);
    assert!(
        again
            .notes
            .iter()
            .any(|n| n.contains("after the decision time")),
        "{:?}",
        again.notes
    );
    assert!(again.verdicts.is_empty() && again.applied.is_empty());
}

/// A runtime of `b` configured by hand that keeps its state in `dir` and trusts `mediator`'s key.
fn kept_in(b: &Built, mediator: &ParticipantIdentity, dir: &Path) -> Runtime {
    let mut config = configured(b).config;
    config.mediator_keys = vec![raw_key(mediator)];
    Runtime::open(config, Engine::load(&dar()).unwrap(), Some(dir), 0).unwrap()
}

fn state_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "canton-rs-request-validation-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// P-5: what a verdict is checked against survives a restart: a verdict with another root hash is still refused, the right one applied.
#[test]
fn a_restarted_participant_still_checks_the_verdict_against_the_request() {
    let b = build(ParticipantIdentity::generate("restart"));
    let mediator = ParticipantIdentity::generate("mediator");
    let dir = state_dir("restart");
    let mut rt = kept_in(&b, &mediator, &dir);
    let step = rt.step(&delivered(&b, REQUEST)).unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
    drop(rt);

    let mut rt = kept_in(&b, &mediator, &dir);
    let mut root = b.root_hash.clone();
    root[5] ^= 1;
    let step = rt
        .step(&verdict_event(
            &b,
            REQUEST,
            &root,
            &[&mediator],
            REQUEST + 10,
        ))
        .unwrap();
    assert!(!applied(&step), "{:?}", step.notes);
    assert!(
        step.notes.iter().any(|n| n.contains("root hash")),
        "{:?}",
        step.notes
    );
    let step = rt
        .step(&verdict_event(
            &b,
            REQUEST,
            &b.root_hash,
            &[&mediator],
            REQUEST + 20,
        ))
        .unwrap();
    assert!(applied(&step), "{:?}", step.notes);
    let _ = std::fs::remove_dir_all(&dir);
}

/// What is kept of a request does not outlive its decision time: after a restart the store holds only the requests still in flight.
#[test]
fn a_restart_drops_what_was_kept_of_the_requests_that_expired() {
    let b = build(ParticipantIdentity::generate("kept"));
    let mediator = ParticipantIdentity::generate("mediator");
    let dir = state_dir("kept");
    let journal = || std::fs::read_to_string(dir.join("requests.journal")).unwrap_or_default();

    let mut rt = kept_in(&b, &mediator, &dir);
    rt.step(&delivered(&b, REQUEST)).unwrap();
    drop(rt);
    drop(kept_in(&b, &mediator, &dir));
    assert_eq!(
        journal().lines().count(),
        1,
        "a request in flight is kept across a restart"
    );

    let mut rt = kept_in(&b, &mediator, &dir);
    let decision_time = Timeouts::default().decision_time(REQUEST);
    let step = rt.step(&delivery(vec![], decision_time + 1)).unwrap();
    assert_eq!(step.expired, vec![REQUEST], "{:?}", step.notes);
    drop(rt);
    drop(kept_in(&b, &mediator, &dir));
    assert_eq!(journal(), "", "an expired request is not kept");
    let _ = std::fs::remove_dir_all(&dir);
}

/// P-5: with the topology followed, the verdict is signed by the threshold of distinct active mediators of the group the request named.
#[test]
fn a_verdict_needs_the_threshold_of_the_requests_mediator_group() {
    let b = build(ParticipantIdentity::generate("group"));
    let (m1, m2, outsider) = (
        ParticipantIdentity::generate("m1"),
        ParticipantIdentity::generate("m2"),
        ParticipantIdentity::generate("m-other"),
    );
    let topology = [
        erin_hosted(&b, 1),
        mediator_keys(&m1),
        mediator_keys(&m2),
        mediator_keys(&outsider),
        mediator_group(0, 2, &[&m1, &m2]),
        mediator_group(1, 1, &[&outsider]),
        sample_vetted(&b),
    ];
    let mut rt = following(&b, &topology);
    let step = rt.step(&delivered(&b, REQUEST)).unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
    for (signers, why) in [
        (vec![&outsider], "a mediator of another group"),
        (vec![&m1], "one mediator of a group of threshold 2"),
        (vec![&m1, &m1], "the same mediator twice"),
    ] {
        let step = rt
            .step(&verdict_event(
                &b,
                REQUEST,
                &b.root_hash,
                &signers,
                REQUEST + 10,
            ))
            .unwrap();
        assert!(!applied(&step), "{why}: {:?}", step.notes);
        assert_eq!(rt.ledger.in_flight(), 1, "{why}");
    }
    let step = rt
        .step(&verdict_event(
            &b,
            REQUEST,
            &b.root_hash,
            &[&m1, &m2],
            REQUEST + 20,
        ))
        .unwrap();
    assert!(applied(&step), "{:?}", step.notes);
}

fn is_root_hash_message(content: &[u8]) -> bool {
    canton_participant::view_receive::root_hash_of_message(content).is_some()
}

/// The envelopes of `b` with the root hash message's recipients and content replaced by what `change` makes of them.
fn with_root_hash_message(
    b: &Built,
    change: impl Fn(&Addressed) -> Vec<Addressed>,
) -> Vec<Addressed> {
    b.envelopes
        .iter()
        .flat_map(|e| {
            if is_root_hash_message(&e.1) {
                change(e)
            } else {
                vec![e.clone()]
            }
        })
        .collect()
}

fn noted(step: &Step, text: &str) -> bool {
    step.notes.iter().any(|n| n.contains(text))
}

/// P-11: a root hash message counts only when it is sent to a mediator group; without one the views are no request.
#[test]
fn views_whose_root_hash_message_is_not_sent_to_a_mediator_are_not_answered() {
    let b = build(ParticipantIdentity::generate("no-mediator"));
    let mut rt = configured(&b);
    let envelopes = with_root_hash_message(&b, |(_, c)| vec![(vec![b.me.member()], c.clone())]);
    let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
    assert!(step.to_send.is_empty(), "{:?}", step.to_send);
    assert!(noted(&step, "not sent to a mediator"), "{:?}", step.notes);
    assert_eq!(rt.ledger.in_flight(), 0);

    let mut rt = configured(&b);
    let step = rt.step(&delivered(&b, REQUEST)).unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
}

/// P-11: two root hash messages to the mediator: the mediator refuses the request, so the participant drops it without an answer.
#[test]
fn a_request_with_two_root_hash_messages_is_dropped_without_an_answer() {
    let b = build(ParticipantIdentity::generate("two-hashes"));
    let mut rt = configured(&b);
    let envelopes = with_root_hash_message(&b, |e| vec![e.clone(), e.clone()]);
    let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
    assert!(step.to_send.is_empty(), "{:?}", step.to_send);
    assert!(
        noted(&step, "Multiple root hash messages"),
        "{:?}",
        step.notes
    );
    assert_eq!(rt.ledger.in_flight(), 0);
}

/// P-11: a root hash message of another view type than the views is answered as malformed, to the message's mediator group.
#[test]
fn views_of_another_type_than_the_root_hash_message_are_answered_as_malformed() {
    use canton_participant::confirmation_wire::root_hash_message_of_type;
    use canton_proto::com::digitalasset::canton::protocol::v30::ViewType;
    let b = build(ParticipantIdentity::generate("other-type"));
    let mut rt = configured(&b);
    let envelopes = with_root_hash_message(&b, |(to, _)| {
        vec![(
            to.clone(),
            root_hash_message_of_type(ViewType::Assignment, &b.root_hash, SYNC, NOW),
        )]
    });
    let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
    assert!(
        malformed_with(&step, "LOCAL_VERDICT_BAD_ROOT_HASH_MESSAGES"),
        "{:?} {:?}",
        outcome(&step),
        step.notes
    );
    assert_eq!(step.to_send[0].root_hash, b.root_hash);
    assert_eq!(step.to_send[0].mediator_group, 0);
    assert_eq!(rt.ledger.in_flight(), 0, "nothing is locked");
}

/// The view message of `b` relabelled with `view_type`.
fn view_of_type(
    b: &Built,
    view_type: canton_proto::com::digitalasset::canton::protocol::v30::ViewType,
) -> Addressed {
    use canton_participant::topology_wire::{unversioned, versioned};
    use canton_proto::com::digitalasset::canton::protocol::v32::{
        envelope_content::SomeEnvelopeContent, EnvelopeContent,
    };
    use prost::Message;
    b.envelopes
        .iter()
        .find_map(|(to, e)| {
            let (inner, version) = unversioned(e)?;
            let mut content = EnvelopeContent::decode(inner.as_slice()).ok()?;
            match content.some_envelope_content.as_mut() {
                Some(SomeEnvelopeContent::EncryptedMultipleViewsMessage(m)) => {
                    m.view_type = view_type as i32;
                    Some((to.clone(), versioned(content.encode_to_vec(), version)))
                }
                _ => None,
            }
        })
        .unwrap()
}

/// P-11: a view of another type next to the views of the message's type is set aside with an alarm; the request goes on.
#[test]
fn a_view_of_another_type_beside_the_request_is_set_aside() {
    use canton_proto::com::digitalasset::canton::protocol::v30::ViewType;
    let b = build(ParticipantIdentity::generate("extra-view"));
    let mut rt = configured(&b);
    let mut envelopes = b.envelopes.clone();
    envelopes.push(view_of_type(&b, ViewType::Assignment));
    let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
    assert!(noted(&step, "Expected view type"), "{:?}", step.notes);
}

/// P-11: a batch with both a request and a topology broadcast is dropped (every recipient of the request got the broadcast too).
#[test]
fn a_request_in_a_batch_with_a_topology_broadcast_is_dropped() {
    use canton_participant::topology_wire::{topology_broadcast, ALL_MEMBERS};
    let b = build(ParticipantIdentity::generate("with-topology"));
    let mut rt = configured(&b);
    let mut envelopes = b.envelopes;
    envelopes.push((vec![ALL_MEMBERS.into()], topology_broadcast(SYNC, &[])));
    let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
    assert!(step.to_send.is_empty(), "{:?}", step.to_send);
    assert!(step.topology_changed);
    assert!(
        noted(&step, "both a request and topology transaction"),
        "{:?}",
        step.notes
    );
    assert_eq!(rt.ledger.in_flight(), 0);
}

/// P-11: the views must declare the mediator group the root hash message goes to; otherwise the request is not processed.
#[test]
fn views_that_declare_another_mediator_than_the_root_hash_message_are_not_processed() {
    let b = build_for_group(ParticipantIdentity::generate("other-mediator"), 1);
    let mut rt = configured(&b);
    let envelopes = with_root_hash_message(&b, |(_, c)| {
        vec![(vec!["MGR::0".into(), b.me.member()], c.clone())]
    });
    let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
    assert!(step.to_send.is_empty(), "{:?}", step.to_send);
    assert!(noted(&step, "declared in views"), "{:?}", step.notes);
    assert_eq!(rt.ledger.in_flight(), 0);

    let mut rt = configured(&b);
    let step = rt.step(&delivered(&b, REQUEST)).unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
    assert_eq!(
        step.to_send[0].mediator_group, 1,
        "answered to the request's group"
    );
}

/// P-11: a root hash message with recipients of another shape only raises an alarm.
#[test]
fn a_root_hash_message_with_more_recipients_is_noted_and_processed() {
    let b = build(ParticipantIdentity::generate("wide-hash"));
    let mut rt = configured(&b);
    let envelopes = with_root_hash_message(&b, |(to, c)| {
        let mut to = to.clone();
        to.push("PAR::someone::1220ff".into());
        vec![(to, c.clone())]
    });
    let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
    assert!(noted(&step, "invalid recipient groups"), "{:?}", step.notes);
}

/// The verdict event approving or rejecting the request `b` at `REQUEST`, signed by `mediator`.
fn verdict_on(b: &Built, mediator: &ParticipantIdentity, approve: bool, at: i64) -> Delivered {
    let (content, hash) = verdict_content(REQUEST, &b.root_hash, approve);
    let mut event = delivery(vec![(vec![b.me.member()], content)], at);
    event.envelope_signatures = vec![vec![mediator.signing_key.sign_bytes(&hash)]];
    event
}

/// P-12: a request this participant rejected (here: sequenced too late) that the mediator approves is committed, as Canton does after its
/// warning; a rejecting verdict changes nothing.
#[test]
fn a_request_rejected_here_that_the_mediator_approves_is_committed() {
    let b = build(ParticipantIdentity::generate("overruled"));
    let mediator = ParticipantIdentity::generate("mediator");
    let late = REQUEST + 60_000_001;
    for approve in [true, false] {
        // not the submitter, which answers a request sequenced after its max sequencing time malformed (P-3)
        let mut rt = observing(&b);
        rt.config.mediator_keys = vec![raw_key(&mediator)];
        let step = rt.step(&delivered(&b, late)).unwrap();
        assert!(
            rejected_with(&step, "LOCAL_VERDICT_LEDGER_TIME_OUT_OF_BOUND"),
            "{:?}",
            outcome(&step)
        );
        assert_eq!(rt.ledger.in_flight(), 0, "a refused request locks nothing");
        let (content, hash) = verdict_content(late, &b.root_hash, approve);
        let mut event = delivery(vec![(vec![b.me.member()], content)], late + 10);
        event.envelope_signatures = vec![vec![mediator.signing_key.sign_bytes(&hash)]];
        let step = rt.step(&event).unwrap();
        assert_eq!(step.verdicts, vec![(late, approve)], "{:?}", step.notes);
        assert_eq!(
            rt.ledger.is_active(&b.stored.contract_id_hex),
            approve,
            "approved: {approve} {:?}",
            step.notes
        );
        assert_eq!(step.applied.len(), usize::from(approve));
        assert_eq!(
            noted(
                &step,
                "Mediator approved a request that has been locally rejected"
            ),
            approve,
            "{:?}",
            step.notes
        );
    }
}

/// P-12: a view that does not conform has no effects Canton trusts: an approving verdict commits nothing of it.
#[test]
fn a_view_that_does_not_conform_is_not_committed_when_the_mediator_approves() {
    let me = ParticipantIdentity::generate("nonconforming");
    let zed = me.party_id("zed");
    let b = build_holding(me, 0, Some(&zed));
    let mediator = ParticipantIdentity::generate("mediator");
    let mut rt = configured(&b);
    rt.config.mediator_keys = vec![raw_key(&mediator)];
    let step = rt.step(&delivered(&b, REQUEST)).unwrap();
    assert!(
        malformed_with(&step, "LOCAL_VERDICT_FAILED_MODEL_CONFORMANCE_CHECK"),
        "{:?}",
        outcome(&step)
    );
    assert!(
        !step.to_send[0].decision().view_position.is_empty(),
        "a malformed view is answered for its position"
    );
    let step = rt
        .step(&verdict_on(&b, &mediator, true, REQUEST + 10))
        .unwrap();
    assert!(step.applied.is_empty(), "{:?}", step.applied);
    assert!(!rt.ledger.is_active(&b.stored.contract_id_hex));
}

/// What a participant keeps of a request it rejected survives a restart: the approving verdict still commits it.
#[test]
fn a_request_rejected_here_is_committed_on_approval_after_a_restart() {
    let b = build(ParticipantIdentity::generate("overruled-restart"));
    let mediator = ParticipantIdentity::generate("mediator");
    let dir = state_dir("overruled");
    let late = REQUEST + 60_000_001;
    // not the submitter, which answers a request sequenced after its max sequencing time malformed (P-3)
    let observer = |dir: &Path| {
        let mut config = observing(&b).config;
        config.mediator_keys = vec![raw_key(&mediator)];
        Runtime::open(config, Engine::load(&dar()).unwrap(), Some(dir), 0).unwrap()
    };
    let mut rt = observer(&dir);
    let step = rt.step(&delivered(&b, late)).unwrap();
    assert!(matches!(outcome(&step), Outcome::Reject(_)));
    drop(rt);
    let mut rt = observer(&dir);
    let (content, hash) = verdict_content(late, &b.root_hash, true);
    let mut event = delivery(vec![(vec![b.me.member()], content)], late + 10);
    event.envelope_signatures = vec![vec![mediator.signing_key.sign_bytes(&hash)]];
    let step = rt.step(&event).unwrap();
    assert_eq!(step.verdicts, vec![(late, true)], "{:?}", step.notes);
    assert!(rt.ledger.is_active(&b.stored.contract_id_hex));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A runtime of `b` that knows the created holding as active (an import), trusting `mediator`.
fn holding_known(b: &Built, mediator: &ParticipantIdentity) -> Runtime {
    let mut rt = configured(b);
    rt.config.mediator_keys = vec![raw_key(mediator)];
    rt.ledger
        .import(&b.stored.contract_id_hex, "AssetHolding:AssetHolding")
        .unwrap();
    rt
}

/// P-4: a fetch of an active contract is approved and does not lock it: a request that consumes it may follow.
#[test]
fn a_fetch_of_an_active_contract_is_approved_without_locking_it() {
    let b = build(ParticipantIdentity::generate("fetch-active"));
    let mut rt = holding_known(&b, &ParticipantIdentity::generate("mediator"));
    let step = rt.step(&delivery(fetch(&b, &b.stored), REQUEST)).unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
    let step = rt
        .step(&delivery(
            settle(&b, &b.erin, std::slice::from_ref(&b.erin)),
            REQUEST + 1,
        ))
        .unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
}

/// P-4: a fetch of an archived contract is rejected.
#[test]
fn a_fetch_of_an_archived_contract_is_rejected() {
    let b = build(ParticipantIdentity::generate("fetch-archived"));
    let mut rt = holding_known(&b, &ParticipantIdentity::generate("mediator"));
    rt.ledger
        .begin(
            REQUEST - 1,
            canton_participant::view_acs::Effects {
                consumes: vec![b.stored.contract_id_hex.clone()],
                creates: vec![],
                instances: vec![],
                remote_events: vec![],
            },
        )
        .unwrap();
    rt.ledger.resolve(REQUEST - 1, true).unwrap();
    let step = rt.step(&delivery(fetch(&b, &b.stored), REQUEST)).unwrap();
    assert!(
        rejected_with(&step, "ArchivedContract"),
        "{:?} {:?}",
        outcome(&step),
        step.notes
    );
}

/// P-4: a fetch of a contract another request in flight consumes is rejected as locked.
#[test]
fn a_fetch_of_a_contract_another_request_consumes_is_rejected() {
    let b = build(ParticipantIdentity::generate("fetch-locked"));
    let mut rt = holding_known(&b, &ParticipantIdentity::generate("mediator"));
    let step = rt
        .step(&delivery(
            settle(&b, &b.erin, std::slice::from_ref(&b.erin)),
            REQUEST - 1,
        ))
        .unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
    let step = rt.step(&delivery(fetch(&b, &b.stored), REQUEST)).unwrap();
    assert!(
        rejected_with(&step, "LockedContract"),
        "{:?} {:?}",
        outcome(&step),
        step.notes
    );
}

/// P-4: a contract none of whose stakeholders this participant hosts is not checked for activeness (it need not know it).
#[test]
fn a_fetch_of_a_contract_of_no_hosted_stakeholder_is_not_checked() {
    let b = build(ParticipantIdentity::generate("fetch-foreign"));
    let mut rt = configured(&b);
    rt.config.hosted_parties = vec![b.me.uid()];
    let step = rt.step(&delivery(fetch(&b, &b.stored), REQUEST)).unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
    let mut rt = configured(&b);
    let step = rt.step(&delivery(fetch(&b, &b.stored), REQUEST)).unwrap();
    assert!(
        rejected_with(&step, "UnknownContract"),
        "hosted, the unknown contract is refused: {:?}",
        outcome(&step)
    );
}

/// `stored` with its contract id changed in the last byte (its instance then no longer authenticates the id).
fn forged(stored: &StoredContract) -> StoredContract {
    use canton_proto::com::digitalasset::daml::lf::transaction::{FatContractInstance, Versioned};
    use prost::Message;
    let mut versioned = Versioned::decode(stored.instance.as_slice()).unwrap();
    let mut fci = FatContractInstance::decode(versioned.payload.as_slice()).unwrap();
    let last = fci.contract_id.len() - 1;
    fci.contract_id[last] ^= 1;
    versioned.payload = fci.encode_to_vec();
    StoredContract {
        contract_id_hex: hex::encode(&fci.contract_id),
        instance: versioned.encode_to_vec(),
        ..stored.clone()
    }
}

/// P-4: the fetched contract's id must be the one its instance and salt give (`SerializableContractAuthenticator`).
#[test]
fn a_fetch_of_a_contract_whose_id_does_not_authenticate_is_malformed() {
    let b = build(ParticipantIdentity::generate("fetch-forged"));
    let fake = forged(&b.stored);
    let mut rt = configured(&b);
    rt.ledger
        .import(&fake.contract_id_hex, "AssetHolding:AssetHolding")
        .unwrap();
    let step = rt.step(&delivery(fetch(&b, &fake), REQUEST)).unwrap();
    // the reinterpretation authenticates the input contracts: a failure there is a failed model conformance check
    assert!(
        malformed_with(&step, "ContractIdDiffers"),
        "{:?} {:?}",
        outcome(&step),
        step.notes
    );
}

/// P-10: the informees of a view are exactly those its action gives: an exercise that claims a choice observer the choice does not have
/// informs a party it should not, and does not conform.
#[test]
fn an_exercise_with_an_informee_its_action_does_not_give_is_malformed() {
    let b = build(ParticipantIdentity::generate("extra-informee"));
    let zed = b.me.party_id("zed");
    let mut rt = holding_known(&b, &ParticipantIdentity::generate("mediator"));
    let envelopes = settle_observed(&b, &b.erin, std::slice::from_ref(&b.erin), &[zed]);
    let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
    assert!(
        malformed_with(&step, "InformeesDiffer"),
        "{:?} {:?}",
        outcome(&step),
        step.notes
    );
    let mut rt = holding_known(&b, &ParticipantIdentity::generate("mediator"));
    let envelopes = settle(&b, &b.erin, std::slice::from_ref(&b.erin));
    let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
}

fn chain_dar() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../contracts/fixtures/chain/target/nested-chain.dar")
}

/// `Chain.Inbox.Start` submitted by `me` for its owner, with `peer1` on `me` and `peer2` on another participant: the root view holds the
/// `Hop` create and the `Forward` exercise in its core, and the `Note` that `peer2` observes is a subview. The envelopes addressed to `me`,
/// the inbox and a runtime of `me` that knows it.
struct Chain {
    envelopes: Vec<Addressed>,
    runtime: Runtime,
}

fn chain(me: ParticipantIdentity) -> Chain {
    use canton_participant::view_tree::NewContract;
    let other = ParticipantIdentity::generate("chain-other");
    let (owner, peer1, peer2) = (
        me.party_id("owner"),
        me.party_id("peer1"),
        other.party_id("peer2"),
    );
    let world = World::open(&chain_dar()).unwrap();
    let types = Types::new(&world);
    let package = world.main_package_id().to_string();
    let record = |template: &str, fields: Vec<(&str, Value)>| {
        let ty = types.template(&package, template).unwrap();
        let value = Value::Record {
            tycon: Some(template.into()),
            fields: fields.into_iter().map(|(n, v)| (n.into(), v)).collect(),
        };
        forms(&types, &ty, &value).unwrap()
    };
    let peer_of = |id: &ParticipantIdentity| Peer {
        member: id.member(),
        encryption_spki: id.encryption_spki().to_vec(),
        fingerprint: id.encryption_fingerprint(),
    };
    let context = Context {
        identity: &me,
        synchronizer: SYNC,
        mediator_group: 0,
        user_id: "rust-user",
    };
    let (arg, hash_arg) = record("Chain:Inbox", vec![("owner", Value::Party(owner.clone()))]);
    let inbox = build_create(
        &context,
        &Create {
            package_name: "nested-chain",
            package_id: &package,
            module: vec!["Chain".into()],
            name: vec!["Inbox".into()],
            arg,
            hash_arg,
            signatories: vec![owner.clone()],
            stakeholders: vec![owner.clone()],
            hosts: vec![peer_of(&me)],
            command_id: "inbox".into(),
            key: None,
        },
        NOW,
        &mut Counter(0),
    )
    .unwrap();
    let new = |name: &str, signatories: Vec<String>, stakeholders: Vec<String>, fields| {
        let (arg, hash_arg) = record(&format!("Chain:{name}"), fields);
        NewContract {
            package_name: "nested-chain".into(),
            package_id: package.clone(),
            module: vec!["Chain".into()],
            name: vec![name.into()],
            arg,
            hash_arg,
            signatories,
            stakeholders,
            key: None,
        }
    };
    let msg = || Value::Text("hi".into());
    let parties = || {
        vec![
            ("owner", Value::Party(owner.clone())),
            ("peer1", Value::Party(peer1.clone())),
            ("peer2", Value::Party(peer2.clone())),
            ("msg", msg()),
        ]
    };
    let hop = new(
        "Hop",
        vec![owner.clone()],
        vec![owner.clone(), peer1.clone()],
        parties(),
    );
    let note = new(
        "Note",
        vec![owner.clone()],
        vec![owner.clone(), peer1.clone(), peer2.clone()],
        parties(),
    );
    let stored_inbox = StoredContract {
        contract_id_hex: inbox.contract_id_hex.clone(),
        instance: inbox.instance.clone(),
        package_id: package.clone(),
        module: vec!["Chain".into()],
        name: vec!["Inbox".into()],
        signatories: vec![owner.clone()],
        stakeholders: vec![owner.clone()],
    };
    use canton_participant::contract_wire::LfValue;
    let tx = Transaction {
        nodes: vec![
            Action::Exercise {
                contract: stored_inbox,
                choice: "Start".into(),
                argument: Some(LfValue::Record(vec![
                    LfValue::Party(peer1.clone()),
                    LfValue::Party(peer2.clone()),
                    LfValue::Text("hi".into()),
                ])),
                consuming: false,
                actors: vec![owner.clone()],
                choice_observers: vec![],
                children: vec![1, 2],
                interface_id: None,
            },
            Action::Create(hop),
            Action::Exercise {
                contract: StoredContract {
                    contract_id_hex: "#1".into(),
                    instance: Vec::new(),
                    package_id: package.clone(),
                    module: vec!["Chain".into()],
                    name: vec!["Hop".into()],
                    signatories: vec![owner.clone()],
                    stakeholders: vec![owner.clone(), peer1.clone()],
                },
                choice: "Forward".into(),
                argument: Some(LfValue::Record(vec![])),
                consuming: true,
                actors: vec![owner.clone()],
                choice_observers: vec![],
                children: vec![3],
                interface_id: None,
            },
            Action::Create(note),
        ],
        roots: vec![0],
        keys: Vec::new(),
        temp_ids: [("#1".to_string(), 1)].into_iter().collect(),
        package_preference: Default::default(),
        ledger_time: None,
    };
    let (me_member, other_member) = (me.member(), other.member());
    let peer2_hosted = peer2.clone();
    let built = build_transaction(
        &context,
        &tx,
        &[peer_of(&me), peer_of(&other)],
        &move |party: &str| {
            if party == peer2_hosted {
                [other_member.clone()].into()
            } else {
                [me_member.clone()].into()
            }
        },
        std::slice::from_ref(&owner),
        "start",
        NOW,
        None,
        &mut Counter(100),
    )
    .unwrap();
    let envelopes = built
        .envelopes
        .into_iter()
        .filter(|(to, _)| to.contains(&me.member()))
        .collect();
    let config = Config {
        member: me.member(),
        encryption_fingerprint: me.encryption_fingerprint(),
        encryption_secret: *me.encryption_secret(),
        hosted_parties: vec![owner, peer1, me.uid()],
        timeouts: Timeouts::default(),
        submitter_keys: vec![raw_key(&me)],
        mediator_keys: vec![],
        peer_encryption_keys: Default::default(),
        physical_synchronizer_id: SYNC.into(),
        follow_topology: false,
        topology_change_delay_micros: 250_000,
    };
    let mut runtime = Runtime::open(config, Engine::load(&chain_dar()).unwrap(), None, 0).unwrap();
    runtime
        .ledger
        .import(&inbox.contract_id_hex, "Chain:Inbox")
        .unwrap();
    Chain { envelopes, runtime }
}

/// P-10: a view with subviews and creates in its core: the discriminators are checked with the replay's positions, and the request the
/// submitting code built passes.
#[test]
fn a_view_with_a_subview_and_creates_in_its_core_is_approved() {
    let mut c = chain(ParticipantIdentity::generate("chain"));
    let step = c
        .runtime
        .step(&delivery(c.envelopes.clone(), REQUEST))
        .unwrap();
    assert_eq!(step.to_send.len(), 1, "{:?}", step.notes);
    let decisions = &step.to_send[0].decisions;
    assert!(
        decisions.len() >= 2,
        "the root view and its subview: {decisions:?}"
    );
    assert!(
        decisions.iter().all(|d| d.outcome == Outcome::Approve),
        "{decisions:?} {:?}",
        step.notes
    );
}

/// P-10: with the replay's positions, the discriminators of the creates in the core of a view **with subviews** are checked: the same root view
/// of the chain request fails with another preparation time.
#[test]
fn the_discriminators_of_a_view_with_subviews_are_checked() {
    use canton_participant::view_conformance::{
        check_discriminators_at, check_exercise_view_in_request, Nonconformance,
    };
    use canton_participant::view_receive::{
        check_views, decrypt_views, revealed_common_metadata, revealed_participant_metadata,
        root_hash_of_message,
    };
    let me = ParticipantIdentity::generate("chain-discriminators");
    let (fingerprint, secret) = (me.encryption_fingerprint(), *me.encryption_secret());
    let c = chain(me);
    let root_hash = c
        .envelopes
        .iter()
        .find_map(|(_, e)| root_hash_of_message(e))
        .unwrap();
    let mut revealed = Vec::new();
    let mut tree = None;
    for (_, e) in &c.envelopes {
        if let Ok(views) = decrypt_views(e, &fingerprint, &secret) {
            tree = views.view_trees[0].tree.clone();
            revealed.extend(check_views(&views, &root_hash, |_, _| true).unwrap());
        }
    }
    let tree = tree.unwrap();
    let root = revealed.iter().find(|v| v.position.len() == 1).unwrap();
    assert!(root.has_subviews, "the Note is a subview of the root");
    assert!(
        !root.participant_data.created_core.is_empty(),
        "the Hop is created in the root's core"
    );
    let subviews: Vec<_> = revealed.iter().filter(|v| v.position.len() > 1).collect();
    let common = revealed_common_metadata(&tree).unwrap();
    let (_, positions, _) =
        check_exercise_view_in_request(&c.runtime.engine, root, &subviews, &common).unwrap();
    let preparation = revealed_participant_metadata(&tree)
        .unwrap()
        .preparation_time;
    assert_eq!(
        check_discriminators_at(root, preparation, Some(&positions)),
        Ok(())
    );
    assert!(matches!(
        check_discriminators_at(root, preparation + 1, Some(&positions)),
        Err(Nonconformance::DiscriminatorDiffers { .. })
    ));
}

/// A runtime like [`configured`] that is not the submitting participant of `b`'s requests (its uid is another one).
fn observing(b: &Built) -> Runtime {
    let mut rt = configured(b);
    rt.config.member = "PAR::observer::1220bb".into();
    rt
}

/// P-3: the submitting participant answers a request with the root hash of one it already saw as malformed (`SubmissionTracker`).
#[test]
fn a_replay_of_an_own_request_is_answered_malformed_by_its_submitter() {
    let b = build(ParticipantIdentity::generate("replayed"));
    let mut rt = configured(&b);
    let first = rt.step(&delivered(&b, NOW + 5)).unwrap();
    assert_eq!(outcome(&first), Outcome::Approve, "{:?}", first.notes);
    let again = rt.step(&delivered(&b, NOW + 10)).unwrap();
    assert!(
        malformed_with(&again, "replayed"),
        "{:?} {:?}",
        outcome(&again),
        again.notes
    );
}

/// The replay check is the submitter's only: another participant judges the replay on its content (here its create conflicts).
#[test]
fn a_replay_is_not_answered_malformed_by_another_participant() {
    let b = build(ParticipantIdentity::generate("replay-seen"));
    let mut rt = observing(&b);
    let first = rt.step(&delivered(&b, NOW + 5)).unwrap();
    assert_eq!(outcome(&first), Outcome::Approve, "{:?}", first.notes);
    let again = rt.step(&delivered(&b, NOW + 10)).unwrap();
    assert!(
        matches!(outcome(&again), Outcome::Reject(_)),
        "{:?}",
        outcome(&again)
    );
}

/// P-3: an own request sequenced after its max sequencing time (60 s after `NOW`) is not timely: the submitter answers it malformed.
#[test]
fn an_own_request_sequenced_after_its_max_sequencing_time_is_malformed() {
    let b = build(ParticipantIdentity::generate("untimely"));
    let mut rt = configured(&b);
    let step = rt.step(&delivered(&b, NOW + 60_000_001)).unwrap();
    assert!(
        malformed_with(&step, "replayed"),
        "{:?} {:?}",
        outcome(&step),
        step.notes
    );
}

/// P-3: what makes a request fresh survives a restart: the replay is still refused, the request itself read again is not.
#[test]
fn a_replay_after_a_restart_is_still_detected() {
    let b = build(ParticipantIdentity::generate("replay-restart"));
    let mediator = ParticipantIdentity::generate("mediator");
    let dir = state_dir("replay-restart");
    let mut rt = kept_in(&b, &mediator, &dir);
    let first = rt.step(&delivered(&b, NOW + 5)).unwrap();
    assert_eq!(outcome(&first), Outcome::Approve, "{:?}", first.notes);
    drop(rt);
    let mut rt = kept_in(&b, &mediator, &dir);
    let again = rt.step(&delivered(&b, NOW + 10)).unwrap();
    assert!(
        malformed_with(&again, "replayed"),
        "{:?} {:?}",
        outcome(&again),
        again.notes
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The event of a mediator's timeout verdict (`MEDIATOR_SAYS_TX_TIMED_OUT`) on `b`'s request, signed by `mediator`, sequenced at `at`.
fn timeout_event(b: &Built, mediator: &ParticipantIdentity, at: i64) -> Delivered {
    use canton_participant::topology_wire::{unversioned, versioned};
    use canton_proto::com::digitalasset::canton::protocol::v30::{
        typed_signed_protocol_message_content::SomeSignedProtocolMessage, verdict::SomeVerdict,
        ConfirmationResultMessage, MediatorReject, TypedSignedProtocolMessageContent, Verdict,
    };
    use prost::Message;
    let (content, _) = verdict_content(REQUEST, &b.root_hash, false);
    let typed =
        TypedSignedProtocolMessageContent::decode(unversioned(&content).unwrap().0.as_slice())
            .unwrap();
    let Some(SomeSignedProtocolMessage::ConfirmationResult(bytes)) =
        typed.some_signed_protocol_message
    else {
        panic!("a confirmation result")
    };
    let mut message =
        ConfirmationResultMessage::decode(unversioned(&bytes).unwrap().0.as_slice()).unwrap();
    message.verdict = Some(Verdict {
        some_verdict: Some(SomeVerdict::MediatorReject(MediatorReject {
            reason: Some(canton_proto::google::rpc::Status {
                code: 9,
                message: "MEDIATOR_SAYS_TX_TIMED_OUT(2,0): Rejected transaction as the mediator did not receive sufficient confirmations within the expected timeframe.".into(),
                details: vec![],
            }),
            is_malformed: false,
        })),
    });
    let typed = TypedSignedProtocolMessageContent {
        some_signed_protocol_message: Some(SomeSignedProtocolMessage::ConfirmationResult(
            versioned(message.encode_to_vec(), 30),
        )),
    };
    let content = versioned(typed.encode_to_vec(), 30);
    let mut hash = vec![0x12, 0x20];
    hash.extend_from_slice(&canton_algo::hash::sha256_with_purpose(38, &content));
    let mut event = delivery(vec![(vec![b.me.member()], content)], at);
    event.envelope_signatures = vec![vec![mediator.signing_key.sign_bytes(&hash)]];
    event
}

/// P-5: a timeout verdict sequenced before the participant response deadline is set aside (`TimeoutResultTooEarly`); after it, it rejects.
#[test]
fn a_timeout_verdict_before_the_response_deadline_is_set_aside() {
    let b = build(ParticipantIdentity::generate("early-timeout"));
    let mediator = ParticipantIdentity::generate("mediator");
    let mut rt = approved_by_hand(&b, &mediator);
    let deadline = Timeouts::default().response_deadline(REQUEST);
    let early = rt.step(&timeout_event(&b, &mediator, deadline)).unwrap();
    assert!(early.verdicts.is_empty(), "{:?}", early.notes);
    assert!(
        early.notes.iter().any(|n| n.contains("response deadline")),
        "{:?}",
        early.notes
    );
    assert_eq!(rt.ledger.in_flight(), 1, "still waiting for its verdict");
    let late = rt
        .step(&timeout_event(&b, &mediator, deadline + 1))
        .unwrap();
    assert_eq!(late.verdicts, vec![(REQUEST, false)], "{:?}", late.notes);
}

/// U-57 (review R1-F1): an unassignment to two recipient participants carries ONE root hash message envelope addressed to two recipient
/// groups `{mediator group, participant}`, as the official request does (`UnassignmentProcessingSteps.scala:337`,
/// `Recipients.recipientGroups`), not one envelope per participant.
#[test]
fn an_unassignment_sends_one_root_hash_message_to_a_group_per_participant() {
    use canton_participant::reassignment_submit::{unassignment, Unassignment};
    let b = build(ParticipantIdentity::generate("u57-unassign"));
    let other = ParticipantIdentity::generate("u57-other");
    let peer_of = |p: &ParticipantIdentity| Peer {
        member: p.member(),
        encryption_spki: p.encryption_spki().to_vec(),
        fingerprint: p.encryption_fingerprint(),
    };
    let built = unassignment(
        &b.me,
        &Unassignment {
            source: SYNC,
            target: "sync2::1220cc::37-0",
            target_time_micros: NOW,
            instance: &b.stored.instance,
            current_counter: 0,
            submitter: &b.erin,
            command_id: "unassign-u57",
            user_id: "rust-user",
            reassigning_participant_uids: &[b.me.uid(), other.uid()],
            recipients: &[peer_of(&b.me), peer_of(&other)],
            now_micros: NOW,
        },
        &mut Counter(300),
    )
    .unwrap();
    let grouped: Vec<&Vec<Vec<String>>> = built
        .envelopes
        .iter()
        .map(|(groups, _)| groups)
        .filter(|groups| groups.len() > 1)
        .collect();
    assert_eq!(
        grouped,
        vec![&vec![
            vec!["MGR::0".to_string(), b.me.member()],
            vec!["MGR::0".to_string(), other.member()],
        ]],
        "one root hash message envelope, one group per recipient participant: {:?}",
        built.envelopes.iter().map(|(g, _)| g).collect::<Vec<_>>()
    );
    assert_eq!(
        built.envelopes.len(),
        3,
        "mediator message, view, root hash message"
    );
}

/// The envelopes addressed to `me` of an unassignment of `b`'s holding to another synchronizer, submitted by `me` for `submitter`.
fn unassignment_of(b: &Built, submitter: &str) -> Vec<Addressed> {
    use canton_participant::reassignment_submit::{unassignment, Unassignment};
    let host = Peer {
        member: b.me.member(),
        encryption_spki: b.me.encryption_spki().to_vec(),
        fingerprint: b.me.encryption_fingerprint(),
    };
    let built = unassignment(
        &b.me,
        &Unassignment {
            source: SYNC,
            target: "sync2::1220cc::37-0",
            target_time_micros: NOW,
            instance: &b.stored.instance,
            current_counter: 0,
            submitter,
            command_id: "unassign-1",
            user_id: "rust-user",
            reassigning_participant_uids: &[b.me.uid()],
            recipients: &[host],
            now_micros: NOW,
        },
        &mut Counter(300),
    )
    .unwrap();
    built
        .envelopes
        .into_iter()
        .filter_map(|(groups, content)| {
            groups_with_member(&groups, &b.me.member()).map(|to| (to, content))
        })
        .collect()
}

/// A runtime that knows `b`'s holding as active here.
fn holding_here(mut rt: Runtime, b: &Built) -> Runtime {
    rt.ledger
        .import(&b.stored.contract_id_hex, "AssetHolding:AssetHolding")
        .unwrap();
    rt
}

/// P-14: the submitter of a reassignment must be a stakeholder of its contracts (`ReassignmentValidation.checkSubmitter`).
#[test]
fn an_unassignment_whose_submitter_is_not_a_stakeholder_is_rejected() {
    let b = build(ParticipantIdentity::generate("unassign-submitter"));
    let mut rt = holding_here(configured(&b), &b);
    let step = rt
        .step(&delivery(unassignment_of(&b, &b.erin), REQUEST))
        .unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
    let zed = b.me.party_id("zed");
    let mut rt = holding_here(configured(&b), &b);
    let step = rt
        .step(&delivery(unassignment_of(&b, &zed), REQUEST))
        .unwrap();
    assert!(
        rejected_with(&step, "REASSIGNMENT_VALIDATION_FAILED"),
        "{:?} {:?}",
        outcome(&step),
        step.notes
    );
}

/// P-14: with the topology followed, the submitter is hosted on the submitting participant, which signs the request.
#[test]
fn an_unassignment_for_a_party_the_submitting_participant_does_not_host_is_rejected() {
    let b = build(ParticipantIdentity::generate("unassign-host"));
    // Host `erin` on another active participant (not `b.me`) so `RecipientsValidator` (`check_stakeholders_hosted`, FO-F5)
    // passes and `ReassignmentValidation.checkSubmitter` rejects because `b.me` does not host `erin`.
    let other = ParticipantIdentity::generate("unassign-other-host");
    let erin_on_other =
        b.me.party_hosting_at_serial("erin", &[(&other.uid(), 1)], 1);
    let other_vetted = other.vetting_transaction(std::slice::from_ref(&b.stored.package_id));
    let mut rt = holding_here(following(&b, &[erin_on_other, other_vetted]), &b);
    let step = rt
        .step(&delivery(unassignment_of(&b, &b.erin), REQUEST))
        .unwrap();
    assert!(
        rejected_with(&step, "is not hosted on"),
        "{:?} {:?}",
        outcome(&step),
        step.notes
    );
    let vetted =
        b.me.vetting_transaction(std::slice::from_ref(&b.stored.package_id));
    let mut rt = holding_here(following(&b, &[erin_hosted(&b, 3), vetted]), &b);
    let step = rt
        .step(&delivery(unassignment_of(&b, &b.erin), REQUEST))
        .unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
}

/// P-14: a reassignment whose common data names another mediator group than the root hash message's is not processed.
#[test]
fn an_unassignment_sent_to_another_mediator_group_is_not_processed() {
    let b = build(ParticipantIdentity::generate("unassign-mediator"));
    let envelopes: Vec<Addressed> = unassignment_of(&b, &b.erin)
        .into_iter()
        .map(|(to, c)| {
            if is_root_hash_message(&c) {
                (vec!["MGR::1".into(), b.me.member()], c)
            } else {
                (to, c)
            }
        })
        .collect();
    let mut rt = holding_here(configured(&b), &b);
    let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
    assert!(step.to_send.is_empty(), "{:?}", step.to_send);
    assert!(noted(&step, "declared in"), "{:?}", step.notes);
}

/// P-13: with the approved transactions kept until shown, one applied just before a crash (the cursor moved, whoever shows it did not record
/// it yet) is there again after the restart, its consumptions included; once shown it is not.
#[test]
fn an_applied_transaction_not_yet_shown_is_kept_across_a_restart() {
    let b = build(ParticipantIdentity::generate("outbox"));
    let mediator = ParticipantIdentity::generate("mediator");
    let dir = state_dir("outbox");
    let mut rt = kept_in(&b, &mediator, &dir);
    rt.keep_applied_until_shown();
    rt.step(&delivered(&b, REQUEST)).unwrap();
    let step = rt
        .step(&verdict_on(&b, &mediator, true, REQUEST + 10))
        .unwrap();
    assert_eq!(step.applied.len(), 1, "{:?}", step.notes);
    drop(rt);
    let mut rt = kept_in(&b, &mediator, &dir);
    let unshown = rt.unshown_applied();
    assert_eq!(unshown, step.applied, "kept across the restart");
    rt.applied_shown(REQUEST).unwrap();
    drop(rt);
    assert!(kept_in(&b, &mediator, &dir).unshown_applied().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

fn unassignment_with_reassigning(
    b: &Built,
    submitter: &str,
    reassigning: &[&str],
    instance: &[u8],
) -> Vec<Addressed> {
    use canton_participant::reassignment_submit::{unassignment, Unassignment};
    let host = Peer {
        member: b.me.member(),
        encryption_spki: b.me.encryption_spki().to_vec(),
        fingerprint: b.me.encryption_fingerprint(),
    };
    let reassigning: Vec<String> = reassigning.iter().map(|s| (*s).to_string()).collect();
    let built = unassignment(
        &b.me,
        &Unassignment {
            source: SYNC,
            target: "sync2::1220cc::37-0",
            target_time_micros: NOW,
            instance,
            current_counter: 0,
            submitter,
            command_id: "unassign-1",
            user_id: "rust-user",
            reassigning_participant_uids: &reassigning,
            recipients: &[host],
            now_micros: NOW,
        },
        &mut Counter(310),
    )
    .unwrap();
    built
        .envelopes
        .into_iter()
        .filter_map(|(groups, content)| {
            groups_with_member(&groups, &b.me.member()).map(|to| (to, content))
        })
        .collect()
}

/// P-14: a confirming participant that is not in `reassigning_participant_uids` responds `LocalAbstain`
/// instead of approving or rejecting (`ReassignmentProcessingSteps.responsesForWellformedPayloads`).
#[test]
fn a_non_reassigning_participant_abstains_on_reassignment() {
    let b = build(ParticipantIdentity::generate("unassign-abstain"));
    let other_uid = format!("other::{}", b.me.namespace());
    let envelopes = unassignment_with_reassigning(&b, &b.erin, &[&other_uid], &b.stored.instance);
    let vetted =
        b.me.vetting_transaction(std::slice::from_ref(&b.stored.package_id));
    let mut rt = holding_here(following(&b, &[erin_hosted(&b, 2), vetted]), &b);
    let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
    assert!(
        matches!(outcome(&step), Outcome::Abstain(_)),
        "expected LocalAbstain, got {:?} (notes: {:?})",
        outcome(&step),
        step.notes
    );
    let mut expected = vec![b.erin.clone(), b.me.uid()];
    expected.sort();
    assert_eq!(step.to_send[0].decision().confirming_parties, expected);
    assert!(rt.ledger.is_active(&b.stored.contract_id_hex));
}

/// P-14: if a participant's `VettedPackages` omits the contract's validation package, reassignment answers `Malformed` (`ModelConformance`).
#[test]
fn a_reassignment_with_an_unvetted_package_is_malformed() {
    let b = build(ParticipantIdentity::generate("unassign-vetting"));
    let unvetted = b.me.vetting_transaction(&["00".repeat(32)]);
    let mut rt = holding_here(following(&b, &[erin_hosted(&b, 3), unvetted]), &b);
    let step = rt
        .step(&delivery(unassignment_of(&b, &b.erin), REQUEST))
        .unwrap();
    assert!(
        malformed_with(&step, "PackageIdUnknownOrUnvetted"),
        "expected PackageIdUnknownOrUnvetted malformed, got {:?} {:?}",
        outcome(&step),
        step.notes
    );
    let vetted =
        b.me.vetting_transaction(std::slice::from_ref(&b.stored.package_id));
    let mut rt_ok = holding_here(following(&b, &[erin_hosted(&b, 3), vetted]), &b);
    let step_ok = rt_ok
        .step(&delivery(unassignment_of(&b, &b.erin), REQUEST))
        .unwrap();
    assert_eq!(outcome(&step_ok), Outcome::Approve, "{:?}", step_ok.notes);
}

/// P-14: a tampered contract instance inside a reassignment fails `authenticate_instance` -> `Malformed` (`ModelConformance`).
#[test]
fn a_reassignment_with_an_unauthentic_contract_is_malformed() {
    use canton_proto::com::digitalasset::daml::lf::transaction::{FatContractInstance, Versioned};
    use prost::Message;
    let b = build(ParticipantIdentity::generate("unassign-auth"));
    let mut ver = Versioned::decode(b.stored.instance.as_slice()).unwrap();
    let mut fci = FatContractInstance::decode(ver.payload.as_slice()).unwrap();
    let last = fci.contract_id.len() - 1;
    fci.contract_id[last] ^= 0xff;
    ver.payload = fci.encode_to_vec();
    let bad_instance = ver.encode_to_vec();
    let envelopes = unassignment_with_reassigning(&b, &b.erin, &[&b.me.uid()], &bad_instance);
    let mut rt = following(&b, &[erin_hosted(&b, 3)]);
    let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
    assert!(
        malformed_with(&step, "LOCAL_VERDICT_FAILED_MODEL_CONFORMANCE_CHECK"),
        "expected model conformance malformed, got {:?} {:?}",
        outcome(&step),
        step.notes
    );
}

/// P-14: an assignment matching a previously remembered unassignment succeeds, while a counter mismatch is rejected.
#[test]
fn an_assignment_mismatched_with_stored_unassignment_is_rejected() {
    use canton_participant::reassignment_receive::{StoredReassignedContract, StoredUnassignment};
    use canton_participant::reassignment_submit::{assignment, Assignment};
    use canton_participant::reassignment_wire::reassignment_id;
    let b = build(ParticipantIdentity::generate("assign-stored"));
    let source_logical = "src::1220bb";
    let target_logical = "sync::1220aa";
    let rid = reassignment_id(
        source_logical,
        target_logical,
        REQUEST - 10,
        &[(&b.stored.contract_id_hex, 1)],
    );
    let host = Peer {
        member: b.me.member(),
        encryption_spki: b.me.encryption_spki().to_vec(),
        fingerprint: b.me.encryption_fingerprint(),
    };
    let built = assignment(
        &b.me,
        &Assignment {
            source: "src::1220bb::37-0",
            target: SYNC,
            unassignment_time_micros: REQUEST - 10,
            reassignment_id: &rid,
            instance: &b.stored.instance,
            counter: 1,
            submitter: &b.erin,
            command_id: "assign-1",
            user_id: "rust-user",
            reassigning_participant_uids: &[b.me.uid()],
            recipients: &[host],
            now_micros: NOW,
        },
        &mut Counter(320),
    )
    .unwrap();
    let envelopes: Vec<Addressed> = built
        .envelopes
        .into_iter()
        .filter_map(|(groups, content)| {
            groups_with_member(&groups, &b.me.member()).map(|to| (to, content))
        })
        .collect();
    let stakeholders: std::collections::BTreeSet<String> = [b.erin.clone()].into_iter().collect();
    let reassigning: std::collections::BTreeSet<String> = [b.me.uid()].into_iter().collect();
    let vetted =
        b.me.vetting_transaction(std::slice::from_ref(&b.stored.package_id));

    let mut rt_bad = following(&b, &[erin_hosted(&b, 3), vetted.clone()]);
    rt_bad
        .remember_unassignment(
            rid.clone(),
            StoredUnassignment {
                target_synchronizer: "sync::1220aa".into(),
                contracts: vec![StoredReassignedContract {
                    contract_id: b.stored.contract_id_hex.clone(),
                    counter: 99,
                    source_validation_package_id: b.stored.package_id.clone(),
                    target_validation_package_id: b.stored.package_id.clone(),
                    instance: b.stored.instance.clone(),
                }],
                stakeholders: stakeholders.clone(),
                reassigning_participants: reassigning.clone(),
                unassignment_ts: REQUEST - 10,
            },
        )
        .unwrap();
    let step_bad = rt_bad.step(&delivery(envelopes.clone(), REQUEST)).unwrap();
    assert!(
        rejected_with(&step_bad, "REASSIGNMENT_VALIDATION_FAILED"),
        "expected stored unassignment mismatch rejection, got {:?} {:?}",
        outcome(&step_bad),
        step_bad.notes
    );

    let mut rt_ok = following(&b, &[erin_hosted(&b, 3), vetted]);
    rt_ok
        .remember_unassignment(
            rid,
            StoredUnassignment {
                target_synchronizer: "sync::1220aa".into(),
                contracts: vec![StoredReassignedContract {
                    contract_id: b.stored.contract_id_hex,
                    counter: 1,
                    source_validation_package_id: b.stored.package_id.clone(),
                    target_validation_package_id: b.stored.package_id,
                    instance: b.stored.instance,
                }],
                stakeholders,
                reassigning_participants: reassigning,
                unassignment_ts: REQUEST - 10,
            },
        )
        .unwrap();
    let step_ok = rt_ok.step(&delivery(envelopes, REQUEST)).unwrap();
    assert_eq!(outcome(&step_ok), Outcome::Approve, "{:?}", step_ok.notes);
}

/// P-10: under topology hosting (`hosts_of`), a parent exercise with a `NewView` subview yields `CoreInformees::Exact`
/// (containing `owner`, `peer1` + admin party, and excluding `peer2` in the subview), so adding `peer2` to parent informees fails.
#[test]
fn the_core_informees_of_a_view_with_subviews_are_exact_under_topology() {
    use canton_participant::view_conformance::{check_exercise_view_with_topology, Nonconformance};
    use canton_participant::view_informees::{check_informees, CoreInformees};
    use canton_participant::view_receive::{
        check_views, decrypt_views, revealed_common_metadata, revealed_submitter_metadata,
        root_hash_of_message,
    };
    let me = ParticipantIdentity::generate("chain-exact");
    let me_uid = me.uid();
    let (fingerprint, secret) = (me.encryption_fingerprint(), *me.encryption_secret());
    let c = chain(ParticipantIdentity::from_text(&me.to_text()).unwrap());
    let root_hash = c
        .envelopes
        .iter()
        .find_map(|(_, e)| root_hash_of_message(e))
        .unwrap();
    let mut revealed = Vec::new();
    let mut tree = None;
    for (_, env) in &c.envelopes {
        if let Ok(views) = decrypt_views(env, &fingerprint, &secret) {
            if let Some(t) = views.view_trees.first().and_then(|vt| vt.tree.as_ref()) {
                if revealed_submitter_metadata(t).is_ok() {
                    tree = Some(t.clone());
                }
            }
            revealed.extend(check_views(&views, &root_hash, |_, _| true).unwrap());
        }
    }
    let tree = tree.unwrap();
    let mut root = revealed
        .iter()
        .find(|v| v.position.len() == 1)
        .unwrap()
        .clone();
    let subviews: Vec<_> = revealed.iter().filter(|v| v.position.len() > 1).collect();
    let peer2 = subviews
        .iter()
        .flat_map(|v| &v.common_data.informees)
        .find(|p| p.starts_with("peer2::"))
        .unwrap()
        .clone();
    let common = revealed_common_metadata(&tree).unwrap();
    let submitter = revealed_submitter_metadata(&tree).unwrap();
    let peer2_party = peer2.clone();
    let me_uid_closure = me_uid;
    let hosts_of = |party: &str| -> Option<(u32, Vec<(String, i32)>)> {
        if party == peer2_party {
            Some((1, vec![("other::1220ff".to_string(), 1)]))
        } else {
            Some((1, vec![(me_uid_closure.clone(), 1)]))
        }
    };
    let (_, _, core) = check_exercise_view_with_topology(
        &c.runtime.engine,
        &root,
        &subviews,
        &common,
        Some(&submitter.submitting_participant_uid),
        Some(&hosts_of),
    )
    .unwrap();
    assert!(matches!(core, CoreInformees::Exact(_)), "{core:?}");
    check_informees(&root, &core, Some(&submitter.submitting_participant_uid)).unwrap();
    // Mutating root view informees to claim `peer2` (who belongs only to the subview) is refused under Exact.
    root.common_data.informees.push(peer2);
    let err =
        check_informees(&root, &core, Some(&submitter.submitting_participant_uid)).unwrap_err();
    assert!(matches!(err, Nonconformance::InformeesDiffer(_)), "{err:?}");
}

fn unassignment_built(
    b: &Built,
    source: &str,
    submitter: &str,
    reassigning: &[&str],
    instance: &[u8],
) -> (Vec<Addressed>, Vec<u8>) {
    use canton_participant::reassignment_submit::{unassignment, Unassignment};
    let host = Peer {
        member: b.me.member(),
        encryption_spki: b.me.encryption_spki().to_vec(),
        fingerprint: b.me.encryption_fingerprint(),
    };
    let reassigning: Vec<String> = reassigning.iter().map(|s| (*s).to_string()).collect();
    let built = unassignment(
        &b.me,
        &Unassignment {
            source,
            target: "sync2::1220cc::37-0",
            target_time_micros: NOW,
            instance,
            current_counter: 0,
            submitter,
            command_id: "unassign-r",
            user_id: "rust-user",
            reassigning_participant_uids: &reassigning,
            recipients: &[host],
            now_micros: NOW,
        },
        &mut Counter(410),
    )
    .unwrap();
    let envelopes = built
        .envelopes
        .into_iter()
        .filter_map(|(groups, content)| {
            groups_with_member(&groups, &b.me.member()).map(|to| (to, content))
        })
        .collect();
    (envelopes, built.root_hash)
}

#[test]
fn r2_non_reassigning_abstain_applies_approved_unassignment_without_storing() {
    let b = build(ParticipantIdentity::generate("r2-unassign"));
    let mediator = ParticipantIdentity::generate("r2-med-u");
    let other_uid = format!("other::{}", b.me.namespace());
    let (envelopes, root_hash) =
        unassignment_built(&b, SYNC, &b.erin, &[&other_uid], &b.stored.instance);

    let mut rt = holding_here(configured(&b), &b);
    rt.config.mediator_keys = vec![raw_key(&mediator)];
    let step = rt.step(&delivery(envelopes.clone(), REQUEST)).unwrap();
    assert!(
        matches!(outcome(&step), Outcome::Abstain(_)),
        "expected Abstain, got {:?}",
        outcome(&step)
    );
    let v_step = rt
        .step(&verdict_event(
            &b,
            REQUEST,
            &root_hash,
            &[&mediator],
            REQUEST + 10,
        ))
        .unwrap();
    assert!(
        v_step.unresolved_verdicts.is_empty(),
        "approved abstained unassignment must resolve in-flight entry: {:?}",
        v_step.notes
    );
    assert!(
        !rt.ledger.is_active(&b.stored.contract_id_hex),
        "approved non-reassigning unassignment must remove contract from active ACS"
    );
    assert_eq!(
        rt.ledger.unassigned_by(&b.stored.contract_id_hex),
        Some(REQUEST)
    );
    let rid = canton_participant::reassignment_wire::reassignment_id(
        "sync::1220aa",
        "sync2::1220cc",
        REQUEST,
        &[(&b.stored.contract_id_hex, 1)],
    );
    assert!(
        rt.stored_unassignment(&rid).is_none(),
        "non-reassigning participant must not write stored_unassignments on approved unassignment"
    );

    // Negative control: rejected abstained unassignment leaves contract active.
    let mut rt_rej = holding_here(configured(&b), &b);
    rt_rej.config.mediator_keys = vec![raw_key(&mediator)];
    let step_rej_req = rt_rej.step(&delivery(envelopes, REQUEST)).unwrap();
    assert!(matches!(outcome(&step_rej_req), Outcome::Abstain(_)));
    let (content, hash) = verdict_content(REQUEST, &root_hash, false);
    let mut rej_event = delivery(vec![(vec![b.me.member()], content)], REQUEST + 10);
    rej_event.envelope_signatures = vec![vec![mediator.signing_key.sign_bytes(&hash)]];
    rt_rej.step(&rej_event).unwrap();
    assert!(rt_rej.ledger.is_active(&b.stored.contract_id_hex));
    assert_eq!(rt_rej.ledger.unassigned_by(&b.stored.contract_id_hex), None);
}

#[test]
fn r2_non_reassigning_abstain_applies_approved_assignment() {
    use canton_participant::reassignment_submit::{assignment, Assignment};
    use canton_participant::reassignment_wire::reassignment_id;
    let b = build(ParticipantIdentity::generate("r2-assign"));
    let mediator = ParticipantIdentity::generate("r2-med-a");
    let other_uid = format!("other::{}", b.me.namespace());
    let rid = reassignment_id(
        "src::1220bb",
        "sync::1220aa",
        REQUEST - 10,
        &[(&b.stored.contract_id_hex, 1)],
    );
    let host = Peer {
        member: b.me.member(),
        encryption_spki: b.me.encryption_spki().to_vec(),
        fingerprint: b.me.encryption_fingerprint(),
    };
    let built = assignment(
        &b.me,
        &Assignment {
            source: "src::1220bb::37-0",
            target: SYNC,
            unassignment_time_micros: REQUEST - 10,
            reassignment_id: &rid,
            instance: &b.stored.instance,
            counter: 1,
            submitter: &b.erin,
            command_id: "r2-assign-1",
            user_id: "rust-user",
            reassigning_participant_uids: &[other_uid],
            recipients: &[host],
            now_micros: NOW,
        },
        &mut Counter(420),
    )
    .unwrap();
    let envelopes: Vec<Addressed> = built
        .envelopes
        .into_iter()
        .filter_map(|(groups, content)| {
            groups_with_member(&groups, &b.me.member()).map(|to| (to, content))
        })
        .collect();
    let mut rt = configured(&b);
    rt.config.mediator_keys = vec![raw_key(&mediator)];
    let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
    assert!(
        matches!(outcome(&step), Outcome::Abstain(_)),
        "expected Abstain, got {:?}",
        outcome(&step)
    );
    let v_step = rt
        .step(&verdict_event(
            &b,
            REQUEST,
            &built.root_hash,
            &[&mediator],
            REQUEST + 10,
        ))
        .unwrap();
    assert!(
        v_step.unresolved_verdicts.is_empty(),
        "approved abstained assignment must resolve: {:?}",
        v_step.notes
    );
    assert!(
        rt.ledger.is_active(&b.stored.contract_id_hex),
        "approved non-reassigning assignment must activate contract"
    );
    assert_eq!(rt.ledger.counter_of(&b.stored.contract_id_hex), 1);
}

#[test]
fn r2_non_reassigning_abstain_with_phase3_activeness_conflict_still_abstains_and_applies_on_approve(
) {
    let b = build(ParticipantIdentity::generate("r2-conflict"));
    let mediator = ParticipantIdentity::generate("r2-med-c");
    let other_uid = format!("other::{}", b.me.namespace());
    let (envelopes, root_hash) =
        unassignment_built(&b, SYNC, &b.erin, &[&other_uid], &b.stored.instance);

    let mut rt = holding_here(configured(&b), &b);
    rt.config.mediator_keys = vec![raw_key(&mediator)];
    rt.ledger
        .begin_until(
            REQUEST - 5,
            canton_participant::view_acs::Effects {
                consumes: vec![b.stored.contract_id_hex.clone()],
                creates: vec![],
                instances: vec![],
                remote_events: vec![],
            },
            REQUEST + 100,
        )
        .unwrap();
    let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
    assert!(
        matches!(outcome(&step), Outcome::Abstain(_)),
        "non-reassigning participant with Phase 3 activeness conflict must still abstain, got {:?}",
        outcome(&step)
    );
    assert!(rt.ledger.resolve(REQUEST - 5, false).unwrap());
    let v_step = rt
        .step(&verdict_event(
            &b,
            REQUEST,
            &root_hash,
            &[&mediator],
            REQUEST + 10,
        ))
        .unwrap();
    assert!(
        !rt.ledger.is_active(&b.stored.contract_id_hex),
        "approved request must commit despite Phase 3 activeness conflict ({:?})",
        v_step.notes
    );
    assert_eq!(
        rt.ledger.unassigned_by(&b.stored.contract_id_hex),
        Some(REQUEST)
    );
    let rid = canton_participant::reassignment_wire::reassignment_id(
        "sync::1220aa",
        "sync2::1220cc",
        REQUEST,
        &[(&b.stored.contract_id_hex, 1)],
    );
    assert!(
        rt.stored_unassignment(&rid).is_none(),
        "non-reassigning participant must not write stored_unassignments on approved unassignment"
    );
}

#[test]
fn r6a_pv36_skips_package_vetting_while_pv37_rejects() {
    let b = build(ParticipantIdentity::generate("r6a-pv"));
    let pv36 = "sync::1220aa::36-0";
    let unvetted = b.me.vetting_transaction(&["00".repeat(32)]);
    let (envelopes_pv36, _) =
        unassignment_built(&b, pv36, &b.erin, &[&b.me.uid()], &b.stored.instance);
    let mut rt_pv36 = holding_here(following(&b, &[erin_hosted(&b, 3), unvetted.clone()]), &b);
    rt_pv36.config.physical_synchronizer_id = pv36.into();
    let mut ev_pv36 = delivery(envelopes_pv36, REQUEST);
    ev_pv36.physical_synchronizer_id = pv36.into();
    let step_pv36 = rt_pv36.step(&ev_pv36).unwrap();
    assert_eq!(
        outcome(&step_pv36),
        Outcome::Approve,
        "PV 36 must skip reassignment package vetting, got {:?} ({:?})",
        outcome(&step_pv36),
        step_pv36.notes
    );

    let (envelopes_pv37, _) =
        unassignment_built(&b, SYNC, &b.erin, &[&b.me.uid()], &b.stored.instance);
    let mut rt_pv37 = holding_here(following(&b, &[erin_hosted(&b, 3), unvetted]), &b);
    let step_pv37 = rt_pv37.step(&delivery(envelopes_pv37, REQUEST)).unwrap();
    assert!(malformed_with(&step_pv37, "PackageIdUnknownOrUnvetted"));
}

#[test]
fn r6b_untracked_host_vetted_packages_is_rejected_on_pv37() {
    let b = build(ParticipantIdentity::generate("r6b-untracked"));
    let (envelopes, _) = unassignment_built(&b, SYNC, &b.erin, &[&b.me.uid()], &b.stored.instance);
    let mut rt = holding_here(following(&b, &[erin_hosted(&b, 3)]), &b);
    let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
    assert!(
        malformed_with(&step, "PackageIdUnknownOrUnvetted"),
        "missing VettedPackages mapping for host must fail closed on PV 37, got {:?} {:?}",
        outcome(&step),
        step.notes
    );
}

#[test]
fn r6c_contract_authenticated_against_validation_package_id() {
    use canton_participant::confirmation_wire::root_hash_message_of_type;
    use canton_participant::merkle_wire::Tree;
    use canton_participant::reassignment_wire::{
        unassignment_common_data, unassignment_view, view_tree, CommonParts, Reassigned, Submitter,
    };
    use canton_participant::view_message::encrypted_view_message_of_type;
    use canton_proto::com::digitalasset::canton::protocol::v30::ViewType;

    let b = build(ParticipantIdentity::generate("r6c-valpkg"));
    let root_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let v1_dar = root_dir.join("tests/oracle/upgrade/upg-1.0.0.dar");
    let v2_dar = root_dir.join("tests/oracle/upgrade/upg-2.0.0.dar");
    let v1_world = World::open(&v1_dar).unwrap();
    let v2_world = World::open(&v2_dar).unwrap();
    let v1_pkg = v1_world.main_package_id().to_string();
    let v2_pkg = v2_world.main_package_id().to_string();
    let v1_types = Types::new(&v1_world);
    let ty = v1_types.template(&v1_pkg, "Main:Account").unwrap();
    let acc = Value::Record {
        tycon: Some("Main:Account".into()),
        fields: vec![
            ("owner".into(), Value::Party(b.erin.clone())),
            ("balance".into(), Value::Int64(1)),
        ],
    };
    let (arg, hash_arg) = forms(&v1_types, &ty, &acc).unwrap();
    let host = Peer {
        member: b.me.member(),
        encryption_spki: b.me.encryption_spki().to_vec(),
        fingerprint: b.me.encryption_fingerprint(),
    };
    let created = build_create(
        &Context {
            identity: &b.me,
            synchronizer: SYNC,
            mediator_group: 0,
            user_id: "rust-user",
        },
        &Create {
            package_name: "upg",
            package_id: &v1_pkg,
            module: vec!["Main".into()],
            name: vec!["Account".into()],
            arg,
            hash_arg,
            signatories: vec![b.erin.clone()],
            stakeholders: vec![b.erin.clone()],
            hosts: vec![host],
            command_id: "create-acc".into(),
            key: None,
        },
        NOW,
        &mut Counter(430),
    )
    .unwrap();

    let make_envelopes = |val_pkg: &str| -> Vec<Addressed> {
        let mut rng = Counter(440);
        let common = unassignment_common_data(
            SYNC,
            &CommonParts {
                stakeholders: &[&b.erin],
                signatories: &[&b.erin],
                reassigning_participant_uids: &[&b.me.uid()],
                uuid: "00000000-0000-4000-8000-000000000001",
                mediator_group: 0,
                submitter: Submitter {
                    submitter: &b.erin,
                    submitting_participant_uid: &b.me.uid(),
                    command_id: "r6c-cmd",
                    submission_id: None,
                    user_id: "rust-user",
                    workflow_id: None,
                },
            },
            &rng.fresh("csalt"),
        );
        let view = unassignment_view(
            "sync2::1220cc::37-0",
            NOW,
            &[Reassigned {
                contract_id: &created.contract_id_hex,
                encoded: &created.instance,
                source_validation_package_id: val_pkg,
                target_validation_package_id: val_pkg,
                counter: 1,
            }],
            &rng.fresh("vsalt"),
        );
        let tree = view_tree(&common, &Tree::leaf(&view));
        let sig = b.me.signing_key.sign_bytes(&tree.root_hash);
        let enc = encrypted_view_message_of_type(
            ViewType::Unassignment,
            &tree.bytes(),
            &tree.view_hash,
            &rng.fresh("rnd")[..16].try_into().unwrap(),
            &rng.fresh("iv")[..12].try_into().unwrap(),
            &[canton_participant::view_message::Recipient {
                encryption_spki: b.me.encryption_spki(),
                fingerprint: &b.me.encryption_fingerprint(),
                ecies_iv: rng.fresh("eiv")[..16].try_into().unwrap(),
                ecies_ephemeral_scalar: rng.fresh("eeph"),
            }],
            SYNC,
            Some(sig),
        );
        let rhm = root_hash_message_of_type(ViewType::Unassignment, &tree.root_hash, SYNC, NOW);
        vec![
            (vec![b.me.member()], enc),
            (vec!["MGR::0".into(), b.me.member()], rhm),
        ]
    };

    let vetted =
        b.me.vetting_transaction(&[b.stored.package_id.clone(), v1_pkg, v2_pkg.clone()]);
    let mut rt_bad = following(&b, &[erin_hosted(&b, 3), vetted.clone()]);
    rt_bad.engine.add_dar(&v1_dar).unwrap();
    rt_bad.engine.add_dar(&v2_dar).unwrap();
    rt_bad
        .ledger
        .import(&created.contract_id_hex, "Main:Account")
        .unwrap();
    // Use `sample-contract` (which lacks `Main:Account`) as validation package id.
    let step_bad = rt_bad
        .step(&delivery(make_envelopes(&b.stored.package_id), REQUEST))
        .unwrap();
    assert!(
        malformed_with(&step_bad, "LOCAL_VERDICT_FAILED_MODEL_CONFORMANCE_CHECK"),
        "authenticating against non-matching validation_package_id must fail conformance, got {:?} {:?}",
        outcome(&step_bad),
        step_bad.notes
    );

    let mut rt_ok = following(&b, &[erin_hosted(&b, 3), vetted]);
    rt_ok.engine.add_dar(&v1_dar).unwrap();
    rt_ok.engine.add_dar(&v2_dar).unwrap();
    rt_ok
        .ledger
        .import(&created.contract_id_hex, "Main:Account")
        .unwrap();
    // Upgraded package `upg-2.0.0` validates the v1 contract via trailing Optional field rules.
    let step_ok = rt_ok
        .step(&delivery(make_envelopes(&v2_pkg), REQUEST))
        .unwrap();
    assert_eq!(
        outcome(&step_ok),
        Outcome::Approve,
        "upgraded validation_package_id must pass conformance: {:?}",
        step_ok.notes
    );
}

/// `me` vets the sample package from `from_micros` (inclusive) until `until_micros` (exclusive), at `serial`.
#[expect(
    deprecated,
    reason = "populates deprecated protobuf field VettedPackages::package_ids"
)]
fn vetted_window(
    b: &Built,
    serial: u32,
    from_micros: Option<i64>,
    until_micros: Option<i64>,
) -> canton_proto::com::digitalasset::canton::protocol::v30::SignedTopologyTransaction {
    use canton_participant::topology_wire::{signed, versioned, TOPOLOGY_TRANSACTION_VERSION};
    use canton_proto::com::digitalasset::canton::protocol::v30::vetted_packages::VettedPackage;
    use canton_proto::com::digitalasset::canton::protocol::v30::VettedPackages;
    use canton_proto::com::digitalasset::canton::protocol::v31;
    use prost::Message;
    let ts = |m: i64| prost_types::Timestamp {
        seconds: m.div_euclid(1_000_000),
        nanos: (m.rem_euclid(1_000_000) * 1_000) as i32,
    };
    let tx = v31::TopologyTransaction {
        operation: 1,
        serial,
        mapping: Some(v31::TopologyMapping {
            mapping: Some(v31::topology_mapping::Mapping::VettedPackages(
                VettedPackages {
                    participant_uid: b.me.uid(),
                    package_ids: Vec::new(),
                    packages: vec![VettedPackage {
                        package_id: b.stored.package_id.clone(),
                        valid_from_inclusive: from_micros.map(ts),
                        valid_until_exclusive: until_micros.map(ts),
                    }],
                },
            )),
        }),
    };
    let bytes = versioned(tx.encode_to_vec(), TOPOLOGY_TRANSACTION_VERSION);
    signed(
        bytes.clone(),
        vec![b.me.namespace_key.sign_transaction(&bytes)],
    )
}

#[test]
fn r6d_vetting_validity_window_enforced_at_request_time() {
    let b = build(ParticipantIdentity::generate("r6d-window"));
    let (envelopes, _) = unassignment_built(&b, SYNC, &b.erin, &[&b.me.uid()], &b.stored.instance);

    let future = vetted_window(&b, 1, Some(REQUEST + 60_000_000), None);
    let mut rt_future = holding_here(following(&b, &[erin_hosted(&b, 3), future]), &b);
    let step_future = rt_future
        .step(&delivery(envelopes.clone(), REQUEST))
        .unwrap();
    assert!(
        malformed_with(&step_future, "PackageIdUnknownOrUnvetted"),
        "future vetting window must be treated as unvetted at REQUEST, got {:?} {:?}",
        outcome(&step_future),
        step_future.notes
    );

    let expired = vetted_window(&b, 1, None, Some(REQUEST - 1_000_000));
    let mut rt_expired = holding_here(following(&b, &[erin_hosted(&b, 3), expired]), &b);
    let step_expired = rt_expired
        .step(&delivery(envelopes.clone(), REQUEST))
        .unwrap();
    assert!(
        malformed_with(&step_expired, "PackageIdUnknownOrUnvetted"),
        "expired vetting window must be treated as unvetted at REQUEST, got {:?} {:?}",
        outcome(&step_expired),
        step_expired.notes
    );

    let active = vetted_window(
        &b,
        1,
        Some(REQUEST - 10_000_000),
        Some(REQUEST + 10_000_000),
    );
    let mut rt_ok = holding_here(following(&b, &[erin_hosted(&b, 3), active]), &b);
    let step_ok = rt_ok.step(&delivery(envelopes, REQUEST)).unwrap();
    assert_eq!(outcome(&step_ok), Outcome::Approve, "{:?}", step_ok.notes);
}

#[test]
fn r6e_missing_stored_unassignment_abstains_for_reassigning_participant() {
    use canton_participant::reassignment_submit::{assignment, Assignment};
    use canton_participant::reassignment_wire::reassignment_id;
    let b = build(ParticipantIdentity::generate("r6e-missing"));
    let rid = reassignment_id(
        "src::1220bb",
        "sync::1220aa",
        REQUEST - 10,
        &[(&b.stored.contract_id_hex, 1)],
    );
    let host = Peer {
        member: b.me.member(),
        encryption_spki: b.me.encryption_spki().to_vec(),
        fingerprint: b.me.encryption_fingerprint(),
    };
    let built = assignment(
        &b.me,
        &Assignment {
            source: "src::1220bb::37-0",
            target: SYNC,
            unassignment_time_micros: REQUEST - 10,
            reassignment_id: &rid,
            instance: &b.stored.instance,
            counter: 1,
            submitter: &b.erin,
            command_id: "r6e-assign-missing",
            user_id: "rust-user",
            reassigning_participant_uids: &[b.me.uid()],
            recipients: &[host],
            now_micros: NOW,
        },
        &mut Counter(450),
    )
    .unwrap();
    let envelopes: Vec<Addressed> = built
        .envelopes
        .into_iter()
        .filter_map(|(groups, content)| {
            groups_with_member(&groups, &b.me.member()).map(|to| (to, content))
        })
        .collect();
    let vetted =
        b.me.vetting_transaction(std::slice::from_ref(&b.stored.package_id));
    let mut rt = following(&b, &[erin_hosted(&b, 3), vetted]);
    let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
    assert!(
        matches!(outcome(&step), Outcome::Abstain(_)),
        "missing StoredUnassignment for reassigning participant must Abstain, got {:?} {:?}",
        outcome(&step),
        step.notes
    );
}

#[test]
fn r6e_stored_unassignment_field_mismatches_rejected() {
    use canton_participant::reassignment_receive::{StoredReassignedContract, StoredUnassignment};
    use canton_participant::reassignment_submit::{assignment, Assignment};
    use canton_participant::reassignment_wire::reassignment_id;
    let b = build(ParticipantIdentity::generate("r6e-fields"));
    let rid = reassignment_id(
        "src::1220bb",
        "sync::1220aa",
        REQUEST - 10,
        &[(&b.stored.contract_id_hex, 1)],
    );
    let host = Peer {
        member: b.me.member(),
        encryption_spki: b.me.encryption_spki().to_vec(),
        fingerprint: b.me.encryption_fingerprint(),
    };
    let make_assign = |rid_arg: &str| {
        assignment(
            &b.me,
            &Assignment {
                source: "src::1220bb::37-0",
                target: SYNC,
                unassignment_time_micros: REQUEST - 10,
                reassignment_id: rid_arg,
                instance: &b.stored.instance,
                counter: 1,
                submitter: &b.erin,
                command_id: "r6e-fields",
                user_id: "rust-user",
                reassigning_participant_uids: &[b.me.uid()],
                recipients: std::slice::from_ref(&host),
                now_micros: NOW,
            },
            &mut Counter(460),
        )
        .unwrap()
        .envelopes
        .into_iter()
        .filter_map(|(groups, content)| {
            groups_with_member(&groups, &b.me.member()).map(|to| (to, content))
        })
        .collect::<Vec<Addressed>>()
    };
    let envelopes = make_assign(&rid);
    let vetted =
        b.me.vetting_transaction(std::slice::from_ref(&b.stored.package_id));
    let baseline = StoredUnassignment {
        target_synchronizer: "sync::1220aa".into(),
        contracts: vec![StoredReassignedContract {
            contract_id: b.stored.contract_id_hex.clone(),
            counter: 1,
            source_validation_package_id: b.stored.package_id.clone(),
            target_validation_package_id: b.stored.package_id.clone(),
            instance: b.stored.instance.clone(),
        }],
        stakeholders: [b.erin.clone()].into_iter().collect(),
        reassigning_participants: [b.me.uid()].into_iter().collect(),
        unassignment_ts: REQUEST - 10,
    };

    // 1. reassigning_participants mismatch
    let mut bad_reassigning = baseline.clone();
    bad_reassigning
        .reassigning_participants
        .insert(format!("extra::{}", b.me.namespace()));
    let mut rt1 = following(&b, &[erin_hosted(&b, 3), vetted.clone()]);
    rt1.remember_unassignment(rid.clone(), bad_reassigning)
        .unwrap();
    let s1 = rt1.step(&delivery(envelopes.clone(), REQUEST)).unwrap();
    assert!(
        rejected_with(&s1, "REASSIGNMENT_VALIDATION_FAILED"),
        "{:?}",
        outcome(&s1)
    );

    // 2. unassignment_ts mismatch
    let mut bad_ts = baseline.clone();
    bad_ts.unassignment_ts = REQUEST - 99;
    let mut rt2 = following(&b, &[erin_hosted(&b, 3), vetted.clone()]);
    rt2.remember_unassignment(rid.clone(), bad_ts).unwrap();
    let s2 = rt2.step(&delivery(envelopes.clone(), REQUEST)).unwrap();
    assert!(
        rejected_with(&s2, "REASSIGNMENT_VALIDATION_FAILED"),
        "{:?}",
        outcome(&s2)
    );

    // 3. validation_package_id / instance mismatch
    let mut bad_pkg = baseline.clone();
    bad_pkg.contracts[0].target_validation_package_id = "deadbeef".into();
    let mut rt3 = following(&b, &[erin_hosted(&b, 3), vetted.clone()]);
    rt3.remember_unassignment(rid.clone(), bad_pkg).unwrap();
    let s3 = rt3.step(&delivery(envelopes.clone(), REQUEST)).unwrap();
    assert!(
        rejected_with(&s3, "REASSIGNMENT_VALIDATION_FAILED"),
        "{:?}",
        outcome(&s3)
    );

    // 4. InconsistentReassignmentId
    let bad_rid = reassignment_id(
        "wrong::1220bb",
        "sync::1220aa",
        REQUEST - 10,
        &[(&b.stored.contract_id_hex, 1)],
    );
    let mut rt4 = following(&b, &[erin_hosted(&b, 3), vetted.clone()]);
    rt4.remember_unassignment(bad_rid.clone(), baseline.clone())
        .unwrap();
    let s4 = rt4.step(&delivery(make_assign(&bad_rid), REQUEST)).unwrap();
    assert!(
        rejected_with(&s4, "InconsistentReassignmentId"),
        "{:?}",
        outcome(&s4)
    );

    // U-60: the participant's runtime on the source synchronizer holds the unassignment (it saw it approved, whoever submitted it); its
    // runtime on the target synchronizer judges the assignment by it because the two share the participant's store. Without the
    // sharing the target runtime abstains (`UnassignmentDataNotFound`), as a participant that never saw the unassignment does.
    let mut rt_source = following(&b, &[erin_hosted(&b, 3), vetted.clone()]);
    rt_source
        .remember_unassignment(rid.clone(), baseline.clone())
        .unwrap();
    let mut rt_alone = following(&b, &[erin_hosted(&b, 3), vetted.clone()]);
    let s_alone = rt_alone
        .step(&delivery(envelopes.clone(), REQUEST))
        .unwrap();
    assert!(
        matches!(outcome(&s_alone), Outcome::Abstain(ref why) if why.contains("UnassignmentDataNotFound")),
        "{:?}",
        outcome(&s_alone)
    );
    let shared = canton_participant::participant_runtime::SharedUnassignments::default();
    let mut rt_target = following(&b, &[erin_hosted(&b, 3), vetted.clone()]);
    rt_target.share_unassignments(shared.clone());
    rt_source.share_unassignments(shared);
    let s_shared = rt_target
        .step(&delivery(envelopes.clone(), REQUEST))
        .unwrap();
    assert_eq!(outcome(&s_shared), Outcome::Approve, "{:?}", s_shared.notes);

    // Positive control: exact match approves.
    let mut rt_ok = following(&b, &[erin_hosted(&b, 3), vetted]);
    rt_ok.remember_unassignment(rid, baseline).unwrap();
    let s_ok = rt_ok.step(&delivery(envelopes, REQUEST)).unwrap();
    assert_eq!(outcome(&s_ok), Outcome::Approve, "{:?}", s_ok.notes);
}

fn assign_envelopes_for(
    b: &Built,
    submitter: &str,
    reassigning: &[&str],
    rid: &str,
    instance: &[u8],
) -> (Vec<Addressed>, Vec<u8>) {
    use canton_participant::reassignment_submit::{assignment, Assignment};
    let host = Peer {
        member: b.me.member(),
        encryption_spki: b.me.encryption_spki().to_vec(),
        fingerprint: b.me.encryption_fingerprint(),
    };
    let reassigning: Vec<String> = reassigning.iter().map(|s| (*s).to_string()).collect();
    let built = assignment(
        &b.me,
        &Assignment {
            source: "src::1220bb::37-0",
            target: SYNC,
            unassignment_time_micros: REQUEST - 10,
            reassignment_id: rid,
            instance,
            counter: 1,
            submitter,
            command_id: "r2-phase7-cmd",
            user_id: "rust-user",
            reassigning_participant_uids: &reassigning,
            recipients: &[host],
            now_micros: NOW,
        },
        &mut Counter(470),
    )
    .unwrap();
    let envelopes = built
        .envelopes
        .into_iter()
        .filter_map(|(groups, content)| {
            groups_with_member(&groups, &b.me.member()).map(|to| (to, content))
        })
        .collect();
    (envelopes, built.root_hash)
}

fn baseline_stored_unassignment(
    b: &Built,
) -> canton_participant::reassignment_receive::StoredUnassignment {
    use canton_participant::reassignment_receive::{StoredReassignedContract, StoredUnassignment};
    StoredUnassignment {
        target_synchronizer: "sync::1220aa".into(),
        contracts: vec![StoredReassignedContract {
            contract_id: b.stored.contract_id_hex.clone(),
            counter: 1,
            source_validation_package_id: b.stored.package_id.clone(),
            target_validation_package_id: b.stored.package_id.clone(),
            instance: b.stored.instance.clone(),
        }],
        stakeholders: [b.erin.clone()].into_iter().collect(),
        reassigning_participants: [b.me.uid()].into_iter().collect(),
        unassignment_ts: REQUEST - 10,
    }
}

/// R-2 Phase 7 (§3.2): submitterCheckFailure must prevent commit on Approve for BOTH reassigning
/// and non-reassigning participants (`ReassignmentProcessingSteps.checkPhase7Validations`).
#[test]
fn r2_phase7_submitter_failure_prevents_commit_for_reassigning_and_non_reassigning() {
    use canton_participant::reassignment_wire::reassignment_id;
    let b = build(ParticipantIdentity::generate("r2-p7-sub"));
    let mediator = ParticipantIdentity::generate("r2-p7-sub-m");
    let zed = b.me.party_id("zed");
    let other_uid = format!("other::{}", b.me.namespace());
    let rid = reassignment_id(
        "src::1220bb",
        "sync::1220aa",
        REQUEST - 10,
        &[(&b.stored.contract_id_hex, 1)],
    );
    let (envelopes, root_hash) =
        assign_envelopes_for(&b, &zed, &[&b.me.uid()], &rid, &b.stored.instance);
    let vetted =
        b.me.vetting_transaction(std::slice::from_ref(&b.stored.package_id));

    // (a) Reassigning participant: common checks valid except submitter (`zed` not stakeholder).
    let mut rt_r = following(
        &b,
        &[
            erin_hosted(&b, 1),
            b.me.party_hosting_at_serial("zed", &[(&b.me.uid(), 1)], 1),
            mediator_keys(&mediator),
            mediator_group(0, 1, &[&mediator]),
            vetted.clone(),
        ],
    );
    rt_r.remember_unassignment(rid.clone(), baseline_stored_unassignment(&b))
        .unwrap();
    let s_r = rt_r.step(&delivery(envelopes, REQUEST)).unwrap();
    assert!(
        rejected_with(&s_r, "REASSIGNMENT_VALIDATION_FAILED"),
        "{:?}",
        outcome(&s_r)
    );
    rt_r.step(&verdict_event(
        &b,
        REQUEST,
        &root_hash,
        &[&mediator],
        REQUEST + 10,
    ))
    .unwrap();
    assert!(
        !rt_r.ledger.is_active(&b.stored.contract_id_hex),
        "reassigning submitter failure must not commit on mediator Approve"
    );

    // (b) Non-reassigning participant: emits Abstain at Phase 3, must still NOT commit on Approve.
    let (envelopes_nr, root_hash_nr) =
        assign_envelopes_for(&b, &zed, &[&other_uid], &rid, &b.stored.instance);
    let mut rt_nr = following(
        &b,
        &[
            erin_hosted(&b, 1),
            b.me.party_hosting_at_serial("zed", &[(&b.me.uid(), 1)], 1),
            mediator_keys(&mediator),
            mediator_group(0, 1, &[&mediator]),
            vetted,
        ],
    );
    let s_nr = rt_nr.step(&delivery(envelopes_nr, REQUEST)).unwrap();
    assert!(matches!(outcome(&s_nr), Outcome::Abstain(_)));
    rt_nr
        .step(&verdict_event(
            &b,
            REQUEST,
            &root_hash_nr,
            &[&mediator],
            REQUEST + 10,
        ))
        .unwrap();
    assert!(
        !rt_nr.ledger.is_active(&b.stored.contract_id_hex),
        "non-reassigning participant with submitter check failure must not commit on mediator Approve"
    );
}

/// R-2 Phase 7 (§3.2): stored unassignment mismatch is a ReassigningParticipantValidation error
/// (not CommonValidation), so if the mediator approves anyway, Phase 7 commits it.
#[test]
fn r2_phase7_stored_unassignment_mismatch_still_commits_on_mediator_approve() {
    use canton_participant::reassignment_wire::reassignment_id;
    let b = build(ParticipantIdentity::generate("r2-p7-stored"));
    let mediator = ParticipantIdentity::generate("r2-p7-stored-m");
    let rid = reassignment_id(
        "src::1220bb",
        "sync::1220aa",
        REQUEST - 10,
        &[(&b.stored.contract_id_hex, 1)],
    );
    let (envelopes, root_hash) =
        assign_envelopes_for(&b, &b.erin, &[&b.me.uid()], &rid, &b.stored.instance);
    let vetted =
        b.me.vetting_transaction(std::slice::from_ref(&b.stored.package_id));
    let mut rt = following(
        &b,
        &[
            erin_hosted(&b, 1),
            mediator_keys(&mediator),
            mediator_group(0, 1, &[&mediator]),
            vetted,
        ],
    );
    let mut mismatched = baseline_stored_unassignment(&b);
    mismatched.unassignment_ts = REQUEST - 99;
    rt.remember_unassignment(rid, mismatched).unwrap();
    let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
    assert!(
        rejected_with(&step, "REASSIGNMENT_VALIDATION_FAILED"),
        "{:?}",
        outcome(&step)
    );
    rt.step(&verdict_event(
        &b,
        REQUEST,
        &root_hash,
        &[&mediator],
        REQUEST + 10,
    ))
    .unwrap();
    assert!(
        rt.ledger.is_active(&b.stored.contract_id_hex),
        "stored unassignment mismatch must still commit when mediator approves"
    );
}

/// R-2 Phase 3/7 (§3.2): for a reassigning participant with no StoredUnassignment, an activeness
/// conflict must yield LocalReject (outranking Abstain) and commit if Phase 7 passes & mediator approves.
#[test]
fn r2_reassigning_abstain_with_activeness_conflict_emits_local_reject_and_commits_on_approve() {
    use canton_participant::reassignment_wire::reassignment_id;
    let b = build(ParticipantIdentity::generate("r2-p3-act"));
    let mediator = ParticipantIdentity::generate("r2-p3-act-m");
    let rid = reassignment_id(
        "src::1220bb",
        "sync::1220aa",
        REQUEST - 10,
        &[(&b.stored.contract_id_hex, 1)],
    );
    let (envelopes, root_hash) =
        assign_envelopes_for(&b, &b.erin, &[&b.me.uid()], &rid, &b.stored.instance);
    let vetted =
        b.me.vetting_transaction(std::slice::from_ref(&b.stored.package_id));

    // Case (a): contract already active in ACS + missing StoredUnassignment -> LocalReject in Phase 3.
    let mut rt_active = holding_here(
        following(
            &b,
            &[
                erin_hosted(&b, 1),
                mediator_keys(&mediator),
                mediator_group(0, 1, &[&mediator]),
                vetted.clone(),
            ],
        ),
        &b,
    );
    let s_active = rt_active
        .step(&delivery(envelopes.clone(), REQUEST))
        .unwrap();
    assert!(
        matches!(outcome(&s_active), Outcome::Reject(_)),
        "reassigning active conflict must emit LocalReject over Abstain, got {:?}",
        outcome(&s_active)
    );

    // Case (b): contract locked by an earlier in-flight request (begin_reassignment conflict)
    // + missing StoredUnassignment -> Phase 3 emits LocalReject; once earlier request rejects,
    // mediator Approve still commits the assignment because Phase 7 common checks passed.
    let mut rt_locked = following(
        &b,
        &[
            erin_hosted(&b, 1),
            mediator_keys(&mediator),
            mediator_group(0, 1, &[&mediator]),
            vetted,
        ],
    );
    rt_locked
        .ledger
        .begin_until(
            REQUEST - 5,
            canton_participant::view_acs::Effects {
                consumes: vec![],
                creates: vec![(
                    b.stored.contract_id_hex.clone(),
                    "AssetHolding:AssetHolding".into(),
                )],
                instances: vec![b.stored.instance.clone()],
                remote_events: vec![],
            },
            REQUEST + 100,
        )
        .unwrap();
    let s_locked = rt_locked.step(&delivery(envelopes, REQUEST)).unwrap();
    assert!(
        matches!(outcome(&s_locked), Outcome::Reject(_)),
        "reassigning begin_reassignment conflict must override Abstain with LocalReject, got {:?}",
        outcome(&s_locked)
    );
    assert!(rt_locked.ledger.resolve(REQUEST - 5, false).unwrap());
    rt_locked
        .step(&verdict_event(
            &b,
            REQUEST,
            &root_hash,
            &[&mediator],
            REQUEST + 10,
        ))
        .unwrap();
    assert!(
        rt_locked.ledger.is_active(&b.stored.contract_id_hex),
        "valid Phase 7 assignment approved after earlier conflict clears must commit"
    );
}

/// R-2 (§3.2): deactivated mediator group at result time (threshold = 0, then REMOVE)
/// must not validate/commit Approve (`ensureMediatorActive`, `Member.scala:633`).
#[test]
fn r2_phase7_deactivated_mediator_at_result_time_prevents_commit() {
    use canton_participant::reassignment_submit::{assignment, Assignment};
    use canton_participant::reassignment_wire::reassignment_id;
    use canton_participant::topology_wire::{
        mediator_synchronizer_state, mediator_synchronizer_state_at, namespace_delegation, signed,
        stored_form, topology_broadcast, ALL_MEMBERS,
    };
    use canton_proto::com::digitalasset::canton::crypto::v30::SigningKeyUsage::Namespace;

    let b = build(ParticipantIdentity::generate("r2-med-deact"));
    let sync_root = ParticipantIdentity::generate("sync-root");
    let sync_uid = format!("sync::{}", sync_root.namespace());
    let sync_phys = format!("{sync_uid}::37-0");
    let m1 = ParticipantIdentity::generate("r2-med-d1");
    let root_delegation_bytes = namespace_delegation(
        sync_root.namespace(),
        sync_root.namespace_key.public_key(&[Namespace]),
    );
    let root_delegation = signed(
        root_delegation_bytes.clone(),
        vec![sync_root
            .namespace_key
            .sign_transaction(&root_delegation_bytes)],
    );
    let initial_group_bytes = mediator_synchronizer_state(&sync_uid, 0, 1, &[&m1.uid()]);
    let initial_group = signed(
        initial_group_bytes.clone(),
        vec![sync_root
            .namespace_key
            .sign_transaction(&initial_group_bytes)],
    );
    let vetted =
        b.me.vetting_transaction(std::slice::from_ref(&b.stored.package_id));

    let mut initial_txs = b.me.onboarding_transactions(&sync_uid);
    initial_txs.extend([
        root_delegation,
        erin_hosted(&b, 1),
        mediator_keys(&m1),
        initial_group,
        vetted,
    ]);
    let state: Vec<(i64, Vec<u8>)> = initial_txs.iter().map(|t| (0, stored_form(t))).collect();
    let entries = canton_participant::topology_state::decode(&state).unwrap();
    let mut rt = configured(&b);
    rt.config.physical_synchronizer_id = sync_phys.clone();
    rt.config.follow_topology = true;
    rt.config.hosted_parties = vec![];
    rt.config.submitter_keys = vec![];
    rt.load_topology_state(&entries).unwrap();
    rt.trust_own_submissions(raw_key(&b.me), &b.me.uid());

    let rid = reassignment_id(
        "src::1220bb",
        &sync_uid,
        REQUEST - 10,
        &[(&b.stored.contract_id_hex, 1)],
    );
    let host = Peer {
        member: b.me.member(),
        encryption_spki: b.me.encryption_spki().to_vec(),
        fingerprint: b.me.encryption_fingerprint(),
    };
    let built = assignment(
        &b.me,
        &Assignment {
            source: "src::1220bb::37-0",
            target: &sync_phys,
            unassignment_time_micros: REQUEST - 10,
            reassignment_id: &rid,
            instance: &b.stored.instance,
            counter: 1,
            submitter: &b.erin,
            command_id: "r2-med-deact-cmd",
            user_id: "rust-user",
            reassigning_participant_uids: &[b.me.uid()],
            recipients: &[host],
            now_micros: NOW,
        },
        &mut Counter(475),
    )
    .unwrap();
    let envelopes: Vec<Addressed> = built
        .envelopes
        .into_iter()
        .filter_map(|(groups, content)| {
            groups_with_member(&groups, &b.me.member()).map(|to| (to, content))
        })
        .collect();
    let mut stored = baseline_stored_unassignment(&b);
    stored.target_synchronizer = sync_uid.clone();
    rt.remember_unassignment(rid, stored).unwrap();
    let mut req_ev = delivery(envelopes, REQUEST);
    req_ev.physical_synchronizer_id = sync_phys.clone();
    let req_step = rt.step(&req_ev).unwrap();
    assert_eq!(outcome(&req_step), Outcome::Approve, "{:?}", req_step.notes);

    // Broadcast serial 2 mediator group with threshold = 0 (inactive per Member.scala:633: threshold >= 1).
    let deact_bytes = mediator_synchronizer_state_at(&sync_uid, 0, 0, &[m1.uid()], &[], 2);
    let deact_tx = signed(
        deact_bytes.clone(),
        vec![sync_root.namespace_key.sign_transaction(&deact_bytes)],
    );
    let bcast = topology_broadcast(&sync_phys, &[deact_tx]);
    let mut bcast_ev = delivery(vec![(vec![ALL_MEMBERS.into()], bcast)], REQUEST + 1);
    bcast_ev.physical_synchronizer_id = sync_phys.clone();
    rt.step(&bcast_ev).unwrap();

    let mut v_ev = verdict_event(&b, REQUEST, &built.root_hash, &[&m1], REQUEST + 300_000);
    v_ev.physical_synchronizer_id = sync_phys;
    let v_step = rt.step(&v_ev).unwrap();
    assert!(
        !rt.ledger.is_active(&b.stored.contract_id_hex),
        "deactivated mediator group (threshold=0) at result time must not commit Approve: {:?}",
        v_step.notes
    );
}

/// R-2 Phase 7 (§3.2): common validation failures (contract auth, vetting, reassignment-id) also refuse commit.
#[test]
fn r2_phase7_common_auth_vetting_rid_failures_prevent_commit() {
    use canton_participant::reassignment_wire::reassignment_id;
    use canton_proto::com::digitalasset::daml::lf::transaction::{FatContractInstance, Versioned};
    use prost::Message;

    let b = build(ParticipantIdentity::generate("r2-p7-common"));
    let mediator = ParticipantIdentity::generate("r2-p7-common-m");
    let rid = reassignment_id(
        "src::1220bb",
        "sync::1220aa",
        REQUEST - 10,
        &[(&b.stored.contract_id_hex, 1)],
    );
    let vetted =
        b.me.vetting_transaction(std::slice::from_ref(&b.stored.package_id));

    // 1. Contract authentication failure + Approve -> must not commit.
    let mut ver = Versioned::decode(b.stored.instance.as_slice()).unwrap();
    let mut fci = FatContractInstance::decode(ver.payload.as_slice()).unwrap();
    let last = fci.contract_id.len() - 1;
    fci.contract_id[last] ^= 0xff;
    ver.payload = fci.encode_to_vec();
    let (auth_env, auth_root) =
        assign_envelopes_for(&b, &b.erin, &[&b.me.uid()], &rid, &ver.encode_to_vec());
    let mut rt_auth = following(
        &b,
        &[
            erin_hosted(&b, 1),
            mediator_keys(&mediator),
            mediator_group(0, 1, &[&mediator]),
            vetted.clone(),
        ],
    );
    let _ = rt_auth.step(&delivery(auth_env, REQUEST)).unwrap();
    let _ = rt_auth
        .step(&verdict_event(
            &b,
            REQUEST,
            &auth_root,
            &[&mediator],
            REQUEST + 10,
        ))
        .unwrap();
    assert!(!rt_auth.ledger.is_active(&b.stored.contract_id_hex));

    // 2. Vetting failure + Approve -> must not commit.
    let unvetted = b.me.vetting_transaction(&["00".repeat(32)]);
    let (vet_env, vet_root) =
        assign_envelopes_for(&b, &b.erin, &[&b.me.uid()], &rid, &b.stored.instance);
    let mut rt_vet = following(
        &b,
        &[
            erin_hosted(&b, 1),
            mediator_keys(&mediator),
            mediator_group(0, 1, &[&mediator]),
            unvetted,
        ],
    );
    rt_vet
        .remember_unassignment(rid, baseline_stored_unassignment(&b))
        .unwrap();
    let _ = rt_vet.step(&delivery(vet_env, REQUEST)).unwrap();
    let _ = rt_vet
        .step(&verdict_event(
            &b,
            REQUEST,
            &vet_root,
            &[&mediator],
            REQUEST + 10,
        ))
        .unwrap();
    assert!(!rt_vet.ledger.is_active(&b.stored.contract_id_hex));

    // 3. InconsistentReassignmentId + Approve -> must not commit.
    let bad_rid = reassignment_id(
        "wrong::1220bb",
        "sync::1220aa",
        REQUEST - 10,
        &[(&b.stored.contract_id_hex, 1)],
    );
    let (rid_env, rid_root) =
        assign_envelopes_for(&b, &b.erin, &[&b.me.uid()], &bad_rid, &b.stored.instance);
    let mut rt_rid = following(
        &b,
        &[
            erin_hosted(&b, 1),
            mediator_keys(&mediator),
            mediator_group(0, 1, &[&mediator]),
            vetted,
        ],
    );
    rt_rid
        .remember_unassignment(bad_rid, baseline_stored_unassignment(&b))
        .unwrap();
    let _ = rt_rid.step(&delivery(rid_env, REQUEST)).unwrap();
    let _ = rt_rid
        .step(&verdict_event(
            &b,
            REQUEST,
            &rid_root,
            &[&mediator],
            REQUEST + 10,
        ))
        .unwrap();
    assert!(!rt_rid.ledger.is_active(&b.stored.contract_id_hex));
}

/// R-2 (§3.4): failing `keep_refused_reassignment` persistence on BOTH participant_runtime.rs:828
/// (begin_reassignment conflict) and :888 (Outcome::Reject phase7_valid) must return Err, hold
/// the sequencer cursor, and succeed on retry once storage recovers.
#[test]
fn r2_keep_refused_reassignment_persistence_error_propagates_and_holds_cursor() {
    use canton_participant::reassignment_wire::reassignment_id;
    use canton_participant::state_store::StateStore;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    struct FailingStore {
        files: Mutex<BTreeMap<String, String>>,
        fail_f: AtomicBool,
    }
    impl StateStore for FailingStore {
        fn read(&self, key: &str) -> Result<Option<String>, String> {
            Ok(self.files.lock().unwrap().get(key).cloned())
        }
        fn write(&self, key: &str, text: &str) -> Result<(), String> {
            self.files
                .lock()
                .unwrap()
                .insert(key.to_string(), text.to_string());
            Ok(())
        }
        fn append(&self, key: &str, line: &str) -> Result<(), String> {
            if self.fail_f.load(Ordering::SeqCst)
                && key == "ledger.journal"
                && (line.starts_with("F\t") || line.starts_with("FX\t"))
            {
                return Err("injected keep_refused_reassignment failure".into());
            }
            self.files
                .lock()
                .unwrap()
                .entry(key.to_string())
                .or_default()
                .push_str(&format!("{line}\n"));
            Ok(())
        }
        fn create_new(&self, key: &str, text: &str) -> Result<bool, String> {
            let mut g = self.files.lock().unwrap();
            if g.contains_key(key) {
                return Ok(false);
            }
            g.insert(key.to_string(), text.to_string());
            Ok(true)
        }
        fn describe(&self) -> String {
            "FailingStore".into()
        }
    }

    let b = build(ParticipantIdentity::generate("r2-keep-err"));
    let mediator = ParticipantIdentity::generate("r2-keep-err-m");
    let rid = reassignment_id(
        "src::1220bb",
        "sync::1220aa",
        REQUEST - 10,
        &[(&b.stored.contract_id_hex, 1)],
    );
    let (envelopes, _) =
        assign_envelopes_for(&b, &b.erin, &[&b.me.uid()], &rid, &b.stored.instance);
    let vetted =
        b.me.vetting_transaction(std::slice::from_ref(&b.stored.package_id));

    // Site 1 (line 888): stored unassignment mismatch (Outcome::Reject, phase7_valid=true) with F-line append failing.
    let store1 = Arc::new(FailingStore {
        files: Mutex::new(BTreeMap::new()),
        fail_f: AtomicBool::new(false),
    });
    let mut config1 = following(
        &b,
        &[
            erin_hosted(&b, 1),
            mediator_keys(&mediator),
            mediator_group(0, 1, &[&mediator]),
            vetted,
        ],
    )
    .config;
    config1.follow_topology = false;
    config1.hosted_parties = vec![b.erin.clone(), b.me.uid()];
    config1.submitter_keys = vec![raw_key(&b.me)];
    let mut rt1 = Runtime::open_in(
        config1,
        Engine::load(&dar()).unwrap(),
        Some(Arc::clone(&store1) as Arc<dyn StateStore>),
        0,
    )
    .unwrap();
    let mut bad_stored = baseline_stored_unassignment(&b);
    bad_stored.unassignment_ts = REQUEST - 99;
    rt1.remember_unassignment(rid, bad_stored).unwrap();
    store1.fail_f.store(true, Ordering::SeqCst);
    let err1 = rt1
        .step(&delivery(envelopes.clone(), REQUEST))
        .expect_err("line 888 keep_refused_reassignment failure must propagate Err");
    assert!(err1.contains("Journal"), "got: {err1}");
    assert_eq!(
        rt1.cursor(),
        0,
        "cursor must not advance when persistence fails"
    );
    store1.fail_f.store(false, Ordering::SeqCst);
    rt1.step(&delivery(envelopes.clone(), REQUEST))
        .expect("retry after storage recovery must succeed");
    assert_eq!(rt1.cursor(), REQUEST);

    // Site 2 (line 828): begin_reassignment activeness conflict with F-line append failing.
    let store2 = Arc::new(FailingStore {
        files: Mutex::new(BTreeMap::new()),
        fail_f: AtomicBool::new(false),
    });
    let mut config2 = configured(&b).config;
    config2.mediator_keys = vec![raw_key(&mediator)];
    let mut rt2 = Runtime::open_in(
        config2,
        Engine::load(&dar()).unwrap(),
        Some(Arc::clone(&store2) as Arc<dyn StateStore>),
        0,
    )
    .unwrap();
    rt2.ledger
        .begin_until(
            REQUEST - 5,
            canton_participant::view_acs::Effects {
                consumes: vec![],
                creates: vec![(
                    b.stored.contract_id_hex.clone(),
                    "AssetHolding:AssetHolding".into(),
                )],
                instances: vec![b.stored.instance],
                remote_events: vec![],
            },
            REQUEST + 100,
        )
        .unwrap();
    store2.fail_f.store(true, Ordering::SeqCst);
    let err2 = rt2
        .step(&delivery(envelopes.clone(), REQUEST))
        .expect_err("line 828 keep_refused_reassignment failure must propagate Err");
    assert!(err2.contains("Journal"), "got: {err2}");
    assert_eq!(
        rt2.cursor(),
        0,
        "cursor must not advance on line 828 failure"
    );
    store2.fail_f.store(false, Ordering::SeqCst);
    rt2.step(&delivery(envelopes, REQUEST))
        .expect("retry on line 828 after recovery must succeed");
    assert_eq!(rt2.cursor(), REQUEST);
}

#[test]
fn r16_unhosted_subview_party_triggers_informees_differ_not_at_most() {
    use canton_participant::view_conformance::{check_exercise_view_with_topology, Nonconformance};
    use canton_participant::view_informees::{check_informees, CoreInformees};
    use canton_participant::view_receive::{
        check_views, decrypt_views, revealed_common_metadata, revealed_submitter_metadata,
        root_hash_of_message,
    };
    let me = ParticipantIdentity::generate("r16-chain");
    let me_uid = me.uid();
    let (fingerprint, secret) = (me.encryption_fingerprint(), *me.encryption_secret());
    let c = chain(ParticipantIdentity::from_text(&me.to_text()).unwrap());
    let root_hash = c
        .envelopes
        .iter()
        .find_map(|(_, e)| root_hash_of_message(e))
        .unwrap();
    let mut revealed = Vec::new();
    let mut tree = None;
    for (_, env) in &c.envelopes {
        if let Ok(views) = decrypt_views(env, &fingerprint, &secret) {
            if let Some(t) = views.view_trees.first().and_then(|vt| vt.tree.as_ref()) {
                if revealed_submitter_metadata(t).is_ok() {
                    tree = Some(t.clone());
                }
            }
            revealed.extend(check_views(&views, &root_hash, |_, _| true).unwrap());
        }
    }
    let tree = tree.unwrap();
    let root = revealed.iter().find(|v| v.position.len() == 1).unwrap();
    let subviews: Vec<_> = revealed.iter().filter(|v| v.position.len() > 1).collect();
    let peer2 = subviews
        .iter()
        .flat_map(|v| &v.common_data.informees)
        .find(|p| p.starts_with("peer2::"))
        .unwrap()
        .clone();
    let common = revealed_common_metadata(&tree).unwrap();
    let submitter = revealed_submitter_metadata(&tree).unwrap();

    // Positive control: with `peer2` hosted on another participant, root excludes `peer2` and approves.
    let hosts_with_peer2 = |party: &str| -> Option<(u32, Vec<(String, i32)>)> {
        if party == peer2 {
            Some((1, vec![("other::1220ff".to_string(), 1)]))
        } else {
            Some((1, vec![(me_uid.clone(), 1)]))
        }
    };
    let (_, _, ok_core) = check_exercise_view_with_topology(
        &c.runtime.engine,
        root,
        &subviews,
        &common,
        Some(&submitter.submitting_participant_uid),
        Some(&hosts_with_peer2),
    )
    .unwrap();
    assert!(matches!(ok_core, CoreInformees::Exact(_)), "{ok_core:?}");
    check_informees(root, &ok_core, Some(&submitter.submitting_participant_uid)).unwrap();

    // Negative test (R-16): omitting `peer2`'s host yields Exact (not AtMost fallback), pulling `peer2` into root -> InformeesDiffer.
    let hosts_without_peer2 = |party: &str| -> Option<(u32, Vec<(String, i32)>)> {
        if party == peer2 {
            None
        } else {
            Some((1, vec![(me_uid.clone(), 1)]))
        }
    };
    let (_, _, core) = check_exercise_view_with_topology(
        &c.runtime.engine,
        root,
        &subviews,
        &common,
        Some(&submitter.submitting_participant_uid),
        Some(&hosts_without_peer2),
    )
    .unwrap();
    assert!(
        matches!(core, CoreInformees::Exact(_)),
        "expected Exact core informees even when subview party has empty/None hosts, got {core:?}"
    );
    let err =
        check_informees(root, &core, Some(&submitter.submitting_participant_uid)).unwrap_err();
    assert!(matches!(err, Nonconformance::InformeesDiffer(_)), "{err:?}");
}

/// R-15: wrong view signature must emit `LOCAL_VERDICT_MALFORMED_REQUEST` (keeping `"BadSignature"`).
#[test]
fn r15_bad_signature_emits_local_verdict_malformed_request() {
    let b = build(ParticipantIdentity::generate("r15-badsig"));
    let stranger = ParticipantIdentity::generate("r15-stranger");
    let mut rt = configured(&b);
    let step = rt
        .step(&delivery(signed_by(&b, &stranger), NOW + 5))
        .unwrap();
    assert!(
        matches!(
            outcome(&step),
            Outcome::Malformed(why)
                if why.starts_with("LOCAL_VERDICT_MALFORMED_REQUEST:") && why.contains("BadSignature")
        ),
        "expected LOCAL_VERDICT_MALFORMED_REQUEST for BadSignature, got {:?}",
        outcome(&step)
    );
}

/// R-15: recreating a committed contract must emit `Outcome::Malformed("LOCAL_VERDICT_CREATES_EXISTING_CONTRACTS: ...")`,
/// while recreating a contract still in flight (locked) emits `Outcome::Reject("LOCAL_VERDICT_LOCKED_CONTRACTS: ...")`.
#[test]
fn r15_recreate_committed_contract_emits_creates_existing_contracts_malformed() {
    let b = build(ParticipantIdentity::generate("r15-create-dup"));
    let mut rt = observing(&b);

    let first = rt.step(&delivered(&b, NOW + 5)).unwrap();
    assert_eq!(outcome(&first), Outcome::Approve, "{:?}", first.notes);

    // Unresolved in-flight duplicate create -> Locked (non-malformed Reject).
    let inflight_again = rt.step(&delivered(&b, NOW + 7)).unwrap();
    assert!(
        matches!(
            outcome(&inflight_again),
            Outcome::Reject(why) if why.starts_with("LOCAL_VERDICT_LOCKED_CONTRACTS:")
        ),
        "in-flight duplicate create must emit LOCAL_VERDICT_LOCKED_CONTRACTS Reject, got {:?}",
        outcome(&inflight_again)
    );
    assert!(rt.ledger.resolve(NOW + 7, false).unwrap());

    // Committed contract duplicate create -> CreatesExistingContracts (Malformed).
    assert!(rt.ledger.resolve(NOW + 5, true).unwrap());
    let committed_again = rt.step(&delivered(&b, NOW + 10)).unwrap();
    assert!(
        matches!(
            outcome(&committed_again),
            Outcome::Malformed(why) if why.starts_with("LOCAL_VERDICT_CREATES_EXISTING_CONTRACTS:")
        ),
        "committed duplicate create must emit LOCAL_VERDICT_CREATES_EXISTING_CONTRACTS Malformed, got {:?}",
        outcome(&committed_again)
    );
}

/// The recipients a sequencer writes on an envelope delivered to `member`: the members of every recipient group that contains it (the
/// groups of a root hash message to several participants), or `None` when no group does.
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

/// U-62: a confirming participant checks that every participant hosting a party that sees a node vets the node's package at the
/// request's ledger time, itself included (`ModelConformanceChecker.checkTxPackageVetting`); else the view is malformed
/// (`UnvettedPackages`) and nothing is locked.
#[test]
fn a_create_whose_package_its_own_host_does_not_vet_is_malformed() {
    let b = build(ParticipantIdentity::generate("u62-self"));
    let mut rt = following(&b, &[erin_hosted(&b, 1)]);
    let step = rt.step(&delivered(&b, REQUEST)).unwrap();
    let unvetted = format!(
        "UnvettedPackages(PAR::{} has not vetted {})",
        b.me.uid(),
        b.stored.package_id
    );
    assert!(
        malformed_with(&step, &unvetted),
        "{:?} {:?}",
        outcome(&step),
        step.notes
    );
    assert!(malformed_with(
        &step,
        "LOCAL_VERDICT_FAILED_MODEL_CONFORMANCE_CHECK"
    ));
    assert_eq!(
        rt.ledger.in_flight(),
        0,
        "a malformed request locks nothing"
    );
    // another package vetted does not do
    let other_package = b.me.vetting_transaction(&["00".repeat(32)]);
    let mut rt = following(&b, &[erin_hosted(&b, 1), other_package]);
    let step = rt.step(&delivered(&b, REQUEST)).unwrap();
    assert!(
        malformed_with(&step, "UnvettedPackages"),
        "{:?}",
        outcome(&step)
    );
}

#[test]
fn a_package_vetted_only_outside_the_ledger_time_counts_as_unvetted() {
    let b = build(ParticipantIdentity::generate("u62-window"));
    for (window, approved) in [
        (vetted_window(&b, 1, Some(NOW + 1), None), false),
        (vetted_window(&b, 1, None, Some(NOW)), false),
        (vetted_window(&b, 1, Some(NOW), Some(NOW + 1)), true),
    ] {
        let mut rt = following(&b, &[erin_hosted(&b, 1), window]);
        let step = rt.step(&delivered(&b, REQUEST)).unwrap();
        if approved {
            assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
        } else {
            assert!(
                malformed_with(&step, "UnvettedPackages"),
                "{:?}",
                outcome(&step)
            );
        }
    }
}

/// Every host of a witness counts, an observing one too: erin's second host has not vetted the package.
#[test]
fn a_co_host_of_the_party_that_does_not_vet_the_package_makes_the_view_malformed() {
    use canton_participant::topology_wire::{party_to_participant_hosted_by, signed};
    let b = build(ParticipantIdentity::generate("u62-cohost"));
    let other = ParticipantIdentity::generate("u62-cohost-other");
    let bytes = party_to_participant_hosted_by(&b.erin, &[(&b.me.uid(), 1), (&other.uid(), 3)]);
    let co_hosted = signed(
        bytes.clone(),
        vec![
            b.me.namespace_key.sign_transaction(&bytes),
            other.namespace_key.sign_transaction(&bytes),
        ],
    );
    let mut topology = other.onboarding_transactions("sync::1220aa");
    topology.extend([co_hosted, sample_vetted(&b)]);
    let mut rt = following(&b, &topology);
    let step = rt.step(&delivered(&b, REQUEST)).unwrap();
    let unvetted = format!("UnvettedPackages(PAR::{} has not vetted", other.uid());
    assert!(
        malformed_with(&step, &unvetted),
        "{:?} {:?}",
        outcome(&step),
        step.notes
    );
    topology.push(other.vetting_transaction(std::slice::from_ref(&b.stored.package_id)));
    let mut rt = following(&b, &topology);
    let step = rt.step(&delivered(&b, REQUEST)).unwrap();
    assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
}

/// An exercise is checked on the replayed nodes: the settle of a holding needs the sample package of erin's host.
#[test]
fn an_exercise_whose_package_its_host_does_not_vet_is_malformed() {
    let b = build(ParticipantIdentity::generate("u62-exercise"));
    for (topology, approved) in [
        (vec![erin_hosted(&b, 1)], false),
        (vec![erin_hosted(&b, 1), sample_vetted(&b)], true),
    ] {
        let mut rt = following(&b, &topology);
        rt.ledger
            .import(&b.stored.contract_id_hex, "AssetHolding:AssetHolding")
            .unwrap();
        let envelopes = settle(&b, &b.erin, std::slice::from_ref(&b.erin));
        let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
        if approved {
            assert_eq!(outcome(&step), Outcome::Approve, "{:?}", step.notes);
        } else {
            assert!(
                malformed_with(&step, "UnvettedPackages"),
                "{:?} {:?}",
                outcome(&step),
                step.notes
            );
        }
    }
}

/// Fail-closed audit A1: an empty `reassigning_participant_uids` list must NOT treat this participant as reassigning.
#[test]
fn fail_closed_a1_empty_reassigning_participants_abstains() {
    let b = build(ParticipantIdentity::generate("audit-a1"));
    let mut rt = holding_here(configured(&b), &b);
    let (envelopes, _) = unassignment_built(&b, SYNC, &b.erin, &[], &b.stored.instance);
    let step = rt.step(&delivery(envelopes, REQUEST)).unwrap();
    assert!(
        matches!(outcome(&step), Outcome::Abstain(ref why) if why.contains("not a reassigning participant")),
        "expected LocalAbstain for empty reassigning_participant_uids, got {:?} {:?}",
        outcome(&step),
        step.notes
    );
}

/// Fail-closed audit A6 (FO-F5): a reassignment whose submitter is hosted on the synchronizer, but another stakeholder has no
/// active hosts in topology, must be rejected as `Outcome::Malformed` (`LOCAL_VERDICT_MALFORMED_PAYLOAD: WrongRecipients`,
/// empty `confirming_parties`) for BOTH reassigning and non-reassigning participants (`RecipientsValidator.computeInactivePartyPositions`).
#[test]
fn fail_closed_a6_unhosted_non_submitter_stakeholder_on_reassignment_is_rejected() {
    use canton_participant::contract_id::HashValue;
    use canton_participant::contract_wire::LfValue;
    let b = build(ParticipantIdentity::generate("audit-a6"));
    let ghost = "ghost::1220deadbeef".to_string();
    let host = Peer {
        member: b.me.member(),
        encryption_spki: b.me.encryption_spki().to_vec(),
        fingerprint: b.me.encryption_fingerprint(),
    };
    let ctx = Context {
        identity: &b.me,
        synchronizer: SYNC,
        mediator_group: 0,
        user_id: "rust-user",
    };
    let created = build_create(
        &ctx,
        &Create {
            package_name: "sample-contract",
            package_id: &b.stored.package_id,
            module: vec!["AssetHolding".into()],
            name: vec!["AssetHolding".into()],
            arg: LfValue::Record(vec![
                LfValue::Party(b.erin.clone()),
                LfValue::Party(b.erin.clone()),
                LfValue::Party(ghost.clone()),
                LfValue::Text("USD".into()),
                LfValue::Numeric("100.0000000000".into()),
            ]),
            hash_arg: HashValue::Record {
                module: vec!["AssetHolding".into()],
                name: vec!["AssetHolding".into()],
                fields: vec![
                    ("bank".into(), HashValue::Party(b.erin.clone())),
                    ("owner".into(), HashValue::Party(b.erin.clone())),
                    ("auditor".into(), HashValue::Party(ghost)),
                    ("assetSymbol".into(), HashValue::Text("USD".into())),
                    ("amount".into(), HashValue::Numeric(1_000_000_000_000)),
                ],
            },
            signatories: vec![b.erin.clone()],
            stakeholders: vec![b.erin.clone(), "ghost::1220deadbeef".into()],
            hosts: vec![host],
            command_id: "cmd-a6".into(),
            key: None,
        },
        NOW,
        &mut Counter(91),
    )
    .expect("build create with ghost observer");

    // Test BOTH reassigning (self in reassigning_participant_uids) AND non-reassigning (empty list) participants!
    let me_uid = b.me.uid();
    for (idx, (role, reassigning)) in [
        ("reassigning", vec![me_uid.as_str()]),
        ("non-reassigning", vec![]),
    ]
    .into_iter()
    .enumerate()
    {
        let (envelopes, _) = unassignment_built(&b, SYNC, &b.erin, &reassigning, &created.instance);
        let mut rt = following(&b, &[erin_hosted(&b, 1), sample_vetted(&b)]);
        rt.ledger
            .import(&created.contract_id_hex, "AssetHolding:AssetHolding")
            .unwrap();
        let step = rt.step(&delivery(envelopes, REQUEST + idx as i64)).unwrap();
        assert!(
            malformed_with(&step, "WrongRecipients")
                && malformed_with(&step, "LOCAL_VERDICT_MALFORMED_PAYLOAD"),
            "{role}: expected Malformed(WrongRecipients), got {:?} {:?}",
            outcome(&step),
            step.notes
        );
        assert!(
            step.to_send[0].decision().confirming_parties.is_empty(),
            "{role}: Malformed WrongRecipients must have empty confirming_parties, got {:?}",
            step.to_send[0].decision().confirming_parties
        );
    }
}

/// Fail-closed audit Group B: a runtime configured with `follow_topology: true` whose topology state was never loaded must
/// return an explicit error on BOTH `Runtime::step` and `Runtime::receive` instead of silently falling back to manual-mode skips.
#[test]
fn fail_closed_group_b_follow_topology_without_loaded_tracker_returns_err() {
    let b = build(ParticipantIdentity::generate("audit-group-b"));
    let config = Config {
        member: b.me.member(),
        encryption_fingerprint: b.me.encryption_fingerprint(),
        encryption_secret: *b.me.encryption_secret(),
        hosted_parties: vec![b.erin.clone(), b.me.uid()],
        timeouts: Timeouts::default(),
        submitter_keys: vec![raw_key(&b.me)],
        mediator_keys: vec![],
        peer_encryption_keys: Default::default(),
        physical_synchronizer_id: SYNC.into(),
        follow_topology: true,
        topology_change_delay_micros: 250_000,
    };
    let engine = Engine::load(&dar()).unwrap();
    let mut rt = Runtime::open_in(config, engine, None, 0).unwrap();
    let err = rt
        .step(&delivered(&b, REQUEST))
        .expect_err("step with follow_topology=true without loaded topology must fail closed");
    assert!(
        err.contains("follow_topology=true"),
        "expected follow_topology=true error from step, got: {err}"
    );
    let recv_err = rt
        .receive(b"")
        .expect_err("receive with follow_topology=true without loaded topology must fail closed");
    assert!(
        format!("{recv_err:?}").contains("follow_topology=true"),
        "expected follow_topology=true error from receive, got: {recv_err:?}"
    );
}

/// UNRESOLVED U-21 (`FO-F1`, `FO-F2`, `FO-F3`, `FO-F6`): Canton 3.7.2 NUCK verification on the Rust confirming participant:
/// - Layer 1 (view-internal `ReplayContractLookup.otherContracts`): truncated exhaustive query omitting a `core_inputs` contract -> `Malformed(KeyDiffers)` (must fail if `l.missed_in_view` is bypassed).
/// - `FO-F1 (ii)` (`LedgerConsistencyIntegrationTest:919-940`): undisclosed active ACS contract NOT in `core_inputs` with empty exhaustive `QueryN` -> `Approve`.
/// - `FO-F1 (i)` (`ContractKeyIntegrationTest:237-256`): multi-root archive in root 0 then exhaustive `QueryN` in root 1 omitting archived contract -> `Approve`.
/// - `FO-F1 (iii)` (`NextGenInternalConsistencyChecker:58-80`): root 0 uses active keyed contract without consuming, root 1 exhaustive `QueryN` omits it -> `Malformed(InconsistentContractKey)`.
/// - `FO-F3 (c)` (`NextGenInternalConsistencyCheckerTest:79-90`): cross-view `resolved_keys` order mismatch -> `Malformed(InconsistentContractKey)`.
/// - `FO-F2` (`TransactionView:579-599`, `LedgerConsistencyIntegrationTest:942-958`): non-exhaustive `QueryN(1, "k")` resolving to a `core_inputs` contract with key `"other"` -> `Malformed`.
#[test]
fn u21_truncated_exhaustive_key_query_is_rejected_by_rust_receiver() {
    use canton_participant::contract_id::HashValue;
    use canton_participant::contract_wire::LfValue;
    use canton_participant::submit::NewKey;
    use canton_participant::view_tree::KeyUse;

    let qdar = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../contracts/fixtures/querynkey/target/querynkey-view.dar");
    let world = World::open(&qdar).unwrap();
    let pkg_id = world.main_package_id().to_string();
    let me = ParticipantIdentity::generate("u21-trunc");
    let erin = me.party_id("erin");
    let ctx = Context {
        identity: &me,
        synchronizer: SYNC,
        mediator_group: 0,
        user_id: "u21",
    };
    let host = Peer {
        member: me.member(),
        encryption_spki: me.encryption_spki().to_vec(),
        fingerprint: me.encryption_fingerprint(),
    };
    let make_item = |label: &str, note: &str, seed: u64| -> StoredContract {
        let key_val = LfValue::Record(vec![
            LfValue::Party(erin.clone()),
            LfValue::Text(label.into()),
        ]);
        let key_hash_val = HashValue::Record {
            module: vec!["DA".into(), "Types".into()],
            name: vec!["Tuple2".into()],
            fields: vec![
                ("_1".into(), HashValue::Party(erin.clone())),
                ("_2".into(), HashValue::Text(label.into())),
            ],
        };
        let built = build_create(
            &ctx,
            &Create {
                package_name: "querynkey-view",
                package_id: &pkg_id,
                module: vec!["QueryN".into()],
                name: vec!["Item".into()],
                arg: LfValue::Record(vec![
                    LfValue::Party(erin.clone()),
                    LfValue::Text(label.into()),
                    LfValue::Text(note.into()),
                ]),
                hash_arg: HashValue::Record {
                    module: vec!["QueryN".into()],
                    name: vec!["Item".into()],
                    fields: vec![
                        ("owner".into(), HashValue::Party(erin.clone())),
                        ("label".into(), HashValue::Text(label.into())),
                        ("note".into(), HashValue::Text(note.into())),
                    ],
                },
                signatories: vec![erin.clone()],
                stakeholders: vec![erin.clone()],
                hosts: vec![host.clone()],
                command_id: format!("create-{label}-{note}"),
                key: Some(NewKey {
                    value: key_val,
                    hash_value: key_hash_val,
                    maintainers: vec![erin.clone()],
                }),
            },
            NOW,
            &mut Counter(seed),
        )
        .expect("build Item create");
        StoredContract {
            contract_id_hex: built.contract_id_hex,
            instance: built.instance,
            package_id: pkg_id.clone(),
            module: vec!["QueryN".into()],
            name: vec!["Item".into()],
            signatories: vec![erin.clone()],
            stakeholders: vec![erin.clone()],
        }
    };
    let c1 = make_item("k", "a", 11);
    let c2 = make_item("k", "b", 12);
    let c_other = make_item("other", "x", 13);

    let open_rt = || {
        let config = Config {
            member: me.member(),
            encryption_fingerprint: me.encryption_fingerprint(),
            encryption_secret: *me.encryption_secret(),
            hosted_parties: vec![erin.clone(), me.uid()],
            timeouts: Timeouts::default(),
            submitter_keys: vec![raw_key(&me)],
            mediator_keys: vec![],
            peer_encryption_keys: Default::default(),
            physical_synchronizer_id: SYNC.into(),
            follow_topology: false,
            topology_change_delay_micros: 250_000,
        };
        let mut rt = Runtime::open(config, Engine::load(&qdar).unwrap(), None, 0).unwrap();
        for (idx, c) in [&c1, &c2, &c_other].iter().enumerate() {
            let req = REQUEST - 100 + idx as i64;
            rt.ledger
                .begin(
                    req,
                    canton_participant::view_acs::Effects {
                        consumes: Vec::new(),
                        creates: vec![(c.contract_id_hex.clone(), "QueryN:Item".into())],
                        instances: vec![c.instance.clone()],
                        remote_events: Vec::new(),
                    },
                )
                .unwrap();
            assert!(rt.ledger.resolve(req, true).unwrap());
        }
        rt
    };

    let make_key_use = |wanted: &str, stated: &[StoredContract]| KeyUse {
        package_name: "querynkey-view".into(),
        package_id: pkg_id.clone(),
        module: vec!["QueryN".into()],
        name: vec!["Item".into()],
        value: LfValue::Record(vec![
            LfValue::Party(erin.clone()),
            LfValue::Text(wanted.into()),
        ]),
        hash_value: HashValue::Record {
            module: vec!["DA".into(), "Types".into()],
            name: vec!["Tuple2".into()],
            fields: vec![
                ("_1".into(), HashValue::Party(erin.clone())),
                ("_2".into(), HashValue::Text(wanted.into())),
            ],
        },
        maintainers: vec![erin.clone()],
        contract_id: stated.first().map(|c| c.contract_id_hex.clone()),
    };

    let submit_tx = |rt: &mut Runtime, req_ts: i64, tx: Transaction| {
        let member = me.member();
        let built = build_transaction(
            &ctx,
            &tx,
            std::slice::from_ref(&host),
            &|_: &str| [member.clone()].into(),
            std::slice::from_ref(&erin),
            &format!("q-{req_ts}"),
            NOW,
            None,
            &mut Counter((req_ts % 200) as u64),
        )
        .expect("build QueryN transaction");
        let envelopes: Vec<Addressed> = built
            .envelopes
            .into_iter()
            .filter(|(to, _)| to.contains(&member))
            .collect();
        rt.step(&delivery(envelopes, req_ts)).unwrap()
    };

    let send_query = |rt: &mut Runtime,
                      req_ts: i64,
                      target: &StoredContract,
                      n: i64,
                      wanted: &str,
                      stated: Vec<StoredContract>| {
        let key_use = make_key_use(wanted, &stated);
        let tx = Transaction {
            nodes: vec![
                Action::Exercise {
                    contract: target.clone(),
                    choice: "QueryN".into(),
                    interface_id: None,
                    consuming: false,
                    actors: vec![erin.clone()],
                    choice_observers: Vec::new(),
                    argument: Some(LfValue::Record(vec![
                        LfValue::Int64(n),
                        LfValue::Text(wanted.into()),
                    ])),
                    children: vec![1],
                },
                Action::Lookup(key_use, stated),
            ],
            roots: vec![0],
            keys: Vec::new(),
            temp_ids: Default::default(),
            package_preference: Default::default(),
            ledger_time: None,
        };
        submit_tx(rt, req_ts, tx)
    };

    let mut rt = open_rt();

    // 1) Layer 1 (intra-view omission): exercising c1 (key "k") with n=10 but only stating [c2] omits c1 in core_inputs.
    //    With Layer 2 ACS global check removed (FO-F1), ONLY `l.missed_in_view` catches this!
    let step_l1 = send_query(&mut rt, REQUEST, &c1, 10, "k", vec![c2.clone()]);
    assert!(
        malformed_with(&step_l1, "KeyDiffers"),
        "Layer 1 truncated QueryN(10) omitting c1 must be malformed KeyDiffers, got {:?} {:?}",
        outcome(&step_l1),
        step_l1.notes
    );

    // 2) FO-F1 (ii): undisclosed active ACS contracts (c1, c2) NOT in core_inputs with empty exhaustive QueryN(10, "k") -> Approve
    //    (Canton 3.7.2 `LedgerConsistencyIntegrationTest.scala:919-940`).
    let step_undisclosed_empty = send_query(&mut rt, REQUEST + 1, &c_other, 10, "k", vec![]);
    assert_eq!(
        outcome(&step_undisclosed_empty),
        Outcome::Approve,
        "undisclosed active ACS contracts omitted from empty exhaustive QueryN must be approved per Canton 3.7.2: {:?}",
        step_undisclosed_empty.notes
    );

    // 3) Honest exhaustive QueryN(10) stating both [c2, c1] is approved.
    let step_ok_all = send_query(
        &mut rt,
        REQUEST + 2,
        &c_other,
        10,
        "k",
        vec![c2.clone(), c1.clone()],
    );
    assert_eq!(
        outcome(&step_ok_all),
        Outcome::Approve,
        "honest exhaustive QueryN(10) must be approved: {:?}",
        step_ok_all.notes
    );

    // 4) Honest non-exhaustive QueryN(1) stating [c2] (1 == limit) is approved even though c1 also has key "k".
    let step_ok_non_exh = send_query(&mut rt, REQUEST + 3, &c_other, 1, "k", vec![c2.clone()]);
    assert_eq!(
        outcome(&step_ok_non_exh),
        Outcome::Approve,
        "honest non-exhaustive QueryN(1) must be approved: {:?}",
        step_ok_non_exh.notes
    );

    // 5) FO-F2: non-exhaustive QueryN(1, "k") resolving to core_input c_other (which has key "other") -> Malformed!
    let step_wrong_key = send_query(
        &mut rt,
        REQUEST + 4,
        &c_other,
        1,
        "k",
        vec![c_other.clone()],
    );
    assert!(
        malformed_with(&step_wrong_key, "LOCAL_VERDICT_FAILED_MODEL_CONFORMANCE_CHECK"),
        "FO-F2 non-exhaustive QueryN(1, \"k\") resolving to contract with key \"other\" must be Malformed, got {:?} {:?}",
        outcome(&step_wrong_key),
        step_wrong_key.notes
    );

    // 6) FO-F1 (iii): cross-view inconsistency — root 0 uses active c1 (key "k") without consuming,
    //    root 1 exhaustive QueryN(10, "k") omits c1 -> Malformed(InconsistentContractKey)!
    let key_use_c2 = make_key_use("k", std::slice::from_ref(&c2));
    let tx_cross_inconsistent = Transaction {
        nodes: vec![
            Action::Fetch {
                contract: c1.clone(),
                actors: vec![erin.clone()],
                interface_id: None,
            },
            Action::Exercise {
                contract: c_other.clone(),
                choice: "QueryN".into(),
                interface_id: None,
                consuming: false,
                actors: vec![erin.clone()],
                choice_observers: Vec::new(),
                argument: Some(LfValue::Record(vec![
                    LfValue::Int64(10),
                    LfValue::Text("k".into()),
                ])),
                children: vec![2],
            },
            Action::Lookup(key_use_c2, vec![c2.clone()]),
        ],
        roots: vec![0, 1],
        keys: Vec::new(),
        temp_ids: Default::default(),
        package_preference: Default::default(),
        ledger_time: None,
    };
    let step_cross_bad = submit_tx(&mut rt, REQUEST + 5, tx_cross_inconsistent);
    assert!(
        malformed_with(&step_cross_bad, "InconsistentContractKey"),
        "FO-F1 cross-view inconsistency (root 0 fetches c1, root 1 exhaustive query omits c1) must be Malformed, got {:?} {:?}",
        outcome(&step_cross_bad),
        step_cross_bad.notes
    );

    // 7) FO-F3 (c): cross-view resolved_keys order mismatch — root 0 states [c2, c1], root 1 states [c1, c2] -> Malformed!
    let ku_21 = make_key_use("k", &[c2.clone(), c1.clone()]);
    let ku_12 = make_key_use("k", &[c1.clone(), c2.clone()]);
    let tx_order_bad = Transaction {
        nodes: vec![
            Action::Exercise {
                contract: c_other.clone(),
                choice: "QueryN".into(),
                interface_id: None,
                consuming: false,
                actors: vec![erin.clone()],
                choice_observers: Vec::new(),
                argument: Some(LfValue::Record(vec![
                    LfValue::Int64(10),
                    LfValue::Text("k".into()),
                ])),
                children: vec![1],
            },
            Action::Lookup(ku_21, vec![c2.clone(), c1.clone()]),
            Action::Exercise {
                contract: c_other.clone(),
                choice: "QueryN".into(),
                interface_id: None,
                consuming: false,
                actors: vec![erin.clone()],
                choice_observers: Vec::new(),
                argument: Some(LfValue::Record(vec![
                    LfValue::Int64(10),
                    LfValue::Text("k".into()),
                ])),
                children: vec![3],
            },
            Action::Lookup(ku_12, vec![c1.clone(), c2.clone()]),
        ],
        roots: vec![0, 2],
        keys: Vec::new(),
        temp_ids: Default::default(),
        package_preference: Default::default(),
        ledger_time: None,
    };
    let step_order_bad = submit_tx(&mut rt, REQUEST + 6, tx_order_bad);
    assert!(
        malformed_with(&step_order_bad, "InconsistentContractKey"),
        "FO-F3(c) cross-view order tampering ([c2,c1] vs [c1,c2]) must be Malformed, got {:?} {:?}",
        outcome(&step_order_bad),
        step_order_bad.notes
    );

    // 8) FO-F1 (i): multi-root archive-then-exhaustive-query -> Approve!
    //    Root 0 archives c1 (consuming Archive choice); Root 1 exhaustive QueryN(10, "k") returns [c2].
    let mut rt_archive = open_rt();
    let ku_c2_after_archive = make_key_use("k", std::slice::from_ref(&c2));
    let tx_archive_then_query = Transaction {
        nodes: vec![
            Action::Exercise {
                contract: c1,
                choice: "Archive".into(),
                interface_id: None,
                consuming: true,
                actors: vec![erin.clone()],
                choice_observers: Vec::new(),
                argument: Some(LfValue::Record(vec![])),
                children: vec![],
            },
            Action::Exercise {
                contract: c_other,
                choice: "QueryN".into(),
                interface_id: None,
                consuming: false,
                actors: vec![erin.clone()],
                choice_observers: Vec::new(),
                argument: Some(LfValue::Record(vec![
                    LfValue::Int64(10),
                    LfValue::Text("k".into()),
                ])),
                children: vec![2],
            },
            Action::Lookup(ku_c2_after_archive, vec![c2]),
        ],
        roots: vec![0, 1],
        keys: Vec::new(),
        temp_ids: Default::default(),
        package_preference: Default::default(),
        ledger_time: None,
    };
    let step_archive_ok = submit_tx(&mut rt_archive, REQUEST + 7, tx_archive_then_query);
    assert_eq!(
        outcome(&step_archive_ok),
        Outcome::Approve,
        "FO-F1 multi-root archive-then-exhaustive-query must be approved: {:?}",
        step_archive_ok.notes
    );
}

fn following_on_sync(
    b: &Built,
    physical_sync: &str,
    mediator: &ParticipantIdentity,
    extra: &[canton_proto::com::digitalasset::canton::protocol::v30::SignedTopologyTransaction],
    state_dir: Option<&std::path::Path>,
) -> Runtime {
    use canton_participant::multi_node::logical;
    use canton_participant::topology_wire::{mediator_synchronizer_state, signed, stored_form};
    let logical_sync = logical(physical_sync);
    let mut transactions = b.me.onboarding_transactions(&logical_sync);
    let med_uid = mediator.uid();
    transactions.push(mediator_keys(mediator));
    transactions.push(signed(
        mediator_synchronizer_state(&logical_sync, 0, 1, &[med_uid.as_str()]),
        vec![],
    ));
    transactions.extend_from_slice(extra);
    let state: Vec<(i64, Vec<u8>)> = transactions.iter().map(|t| (0, stored_form(t))).collect();
    let entries = canton_participant::topology_state::decode(&state).unwrap();
    let mut cfg = configured(b).config;
    cfg.physical_synchronizer_id = physical_sync.to_string();
    cfg.follow_topology = true;
    cfg.hosted_parties = vec![];
    cfg.submitter_keys = vec![];
    let mut rt = Runtime::open(cfg, Engine::load(&dar()).unwrap(), state_dir, 0).unwrap();
    rt.load_topology_state(&entries).unwrap();
    rt.trust_own_submissions(raw_key(&b.me), &b.me.uid());
    rt
}

/// U-60 C1: `SharedUnassignments` is partitioned by `(target_logical_id, reassignment_id)` matching Canton's
/// `ReassignmentCoordination.reassignmentStoreFor(target)`. With three synchronizers (A, B, C), an unassignment
/// A -> B approved on A is visible only to B (approves) and never to C (`UnassignmentDataNotFound` LocalAbstain).
/// Legacy journal records lacking `target_synchronizer` fail closed as `UnassignmentDataNotFound`.
#[test]
fn u60_c1_shared_unassignments_are_scoped_by_target_synchronizer_and_legacy_fails_closed() {
    use canton_participant::participant_runtime::SharedUnassignments;
    use canton_participant::reassignment_receive::{StoredReassignedContract, StoredUnassignment};
    use canton_participant::reassignment_submit::{
        assignment, unassignment, Assignment, Unassignment,
    };
    use canton_participant::reassignment_wire::reassignment_id;

    let sync_a = "synca::1220aa::37-0";
    let sync_b = "syncb::1220bb::37-0";
    let sync_c = "syncc::1220cc::37-0";
    let b = build(ParticipantIdentity::generate("u60-c1"));
    let mediator = ParticipantIdentity::generate("u60-c1-m");
    let extra = [erin_hosted(&b, 1), sample_vetted(&b)];
    let shared = SharedUnassignments::default();

    let mut rt_a = following_on_sync(&b, sync_a, &mediator, &extra, None);
    let mut rt_b = following_on_sync(&b, sync_b, &mediator, &extra, None);
    let mut rt_c = following_on_sync(&b, sync_c, &mediator, &extra, None);
    rt_a.share_unassignments(shared.clone());
    rt_b.share_unassignments(shared.clone());
    rt_c.share_unassignments(shared);

    let host = Peer {
        member: b.me.member(),
        encryption_spki: b.me.encryption_spki().to_vec(),
        fingerprint: b.me.encryption_fingerprint(),
    };
    let reassigning = vec![b.me.uid()];

    // Step 1: Real A -> B unassignment approved on rt_a (Phase 3 + Phase 7) populates target partition syncb::1220bb.
    let unassign_ts = REQUEST;
    let built_u = unassignment(
        &b.me,
        &Unassignment {
            source: sync_a,
            target: sync_b,
            target_time_micros: NOW,
            instance: &b.stored.instance,
            current_counter: 0,
            submitter: &b.erin,
            command_id: "u60-c1-unassign",
            user_id: "rust-user",
            reassigning_participant_uids: &reassigning,
            recipients: std::slice::from_ref(&host),
            now_micros: NOW,
        },
        &mut Counter(610),
    )
    .unwrap();
    let u_envelopes: Vec<Addressed> = built_u
        .envelopes
        .into_iter()
        .filter_map(|(groups, content)| {
            groups_with_member(&groups, &b.me.member()).map(|to| (to, content))
        })
        .collect();
    let s_u = rt_a.step(&delivery(u_envelopes, unassign_ts)).unwrap();
    assert_eq!(outcome(&s_u), Outcome::Approve, "{:?}", s_u.notes);
    rt_a.step(&verdict_event(
        &b,
        unassign_ts,
        &built_u.root_hash,
        &[&mediator],
        unassign_ts + 10,
    ))
    .unwrap();

    let rid_ab = reassignment_id(
        "synca::1220aa",
        "syncb::1220bb",
        unassign_ts,
        &[(&b.stored.contract_id_hex, 1)],
    );
    assert!(
        rt_b.known_unassignment(&rid_ab).is_some(),
        "target B must see A->B unassignment"
    );
    assert!(
        rt_c.known_unassignment(&rid_ab).is_none(),
        "non-target C must NOT see A->B unassignment"
    );

    // Step 2: Deliver an assignment on C whose rid matches check_reassignment_id for C, while storing an unassignment
    // under the same rid whose target_synchronizer is B (simulating cross-target lookup). C MUST abstain with
    // UnassignmentDataNotFound rather than approving.
    let rid_ac = reassignment_id(
        "synca::1220aa",
        "syncc::1220cc",
        unassign_ts,
        &[(&b.stored.contract_id_hex, 1)],
    );
    rt_a.remember_unassignment(
        rid_ac.clone(),
        StoredUnassignment {
            target_synchronizer: "syncb::1220bb".into(),
            contracts: vec![StoredReassignedContract {
                contract_id: b.stored.contract_id_hex.clone(),
                counter: 1,
                source_validation_package_id: b.stored.package_id.clone(),
                target_validation_package_id: b.stored.package_id.clone(),
                instance: b.stored.instance.clone(),
            }],
            stakeholders: [b.erin.clone()].into_iter().collect(),
            reassigning_participants: [b.me.uid()].into_iter().collect(),
            unassignment_ts: unassign_ts,
        },
    )
    .unwrap();
    let built_ac = assignment(
        &b.me,
        &Assignment {
            source: sync_a,
            target: sync_c,
            unassignment_time_micros: unassign_ts,
            reassignment_id: &rid_ac,
            instance: &b.stored.instance,
            counter: 1,
            submitter: &b.erin,
            command_id: "u60-c1-assign-c",
            user_id: "rust-user",
            reassigning_participant_uids: &reassigning,
            recipients: std::slice::from_ref(&host),
            now_micros: NOW,
        },
        &mut Counter(620),
    )
    .unwrap();
    let ac_envelopes: Vec<Addressed> = built_ac
        .envelopes
        .into_iter()
        .filter_map(|(groups, content)| {
            groups_with_member(&groups, &b.me.member()).map(|to| (to, content))
        })
        .collect();
    let s_c = rt_c
        .step(&delivery(ac_envelopes, unassign_ts + 20))
        .unwrap();
    assert!(
        matches!(outcome(&s_c), Outcome::Abstain(ref why) if why.contains("UnassignmentDataNotFound")),
        "C must abstain with UnassignmentDataNotFound for a B-targeted stored unassignment, got {:?} {:?}",
        outcome(&s_c),
        s_c.notes
    );

    // Step 3: Positive control — B receives the matching A -> B assignment and approves.
    let built_ab = assignment(
        &b.me,
        &Assignment {
            source: sync_a,
            target: sync_b,
            unassignment_time_micros: unassign_ts,
            reassignment_id: &rid_ab,
            instance: &b.stored.instance,
            counter: 1,
            submitter: &b.erin,
            command_id: "u60-c1-assign-b",
            user_id: "rust-user",
            reassigning_participant_uids: &reassigning,
            recipients: std::slice::from_ref(&host),
            now_micros: NOW,
        },
        &mut Counter(630),
    )
    .unwrap();
    let ab_envelopes: Vec<Addressed> = built_ab
        .envelopes
        .into_iter()
        .filter_map(|(groups, content)| {
            groups_with_member(&groups, &b.me.member()).map(|to| (to, content))
        })
        .collect();
    let s_b = rt_b
        .step(&delivery(ab_envelopes.clone(), unassign_ts + 20))
        .unwrap();
    assert_eq!(outcome(&s_b), Outcome::Approve, "{:?}", s_b.notes);

    // Step 4: Legacy pre-C1 journal record without `target_synchronizer` deserializes as empty and fails closed.
    let legacy_dir = std::env::temp_dir().join(format!(
        "canton_rs_u60_c1_legacy_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&legacy_dir);
    std::fs::create_dir_all(&legacy_dir).unwrap();
    let legacy_json = serde_json::json!({
        "contracts": [{
            "contract_id": b.stored.contract_id_hex,
            "counter": 1,
            "source_validation_package_id": b.stored.package_id,
            "target_validation_package_id": b.stored.package_id,
            "instance": b.stored.instance,
        }],
        "stakeholders": [b.erin],
        "reassigning_participants": [b.me.uid()],
        "unassignment_ts": unassign_ts,
    });
    std::fs::write(
        legacy_dir.join("stored-unassignments.journal"),
        format!("+\t{rid_ab}\t{legacy_json}\n"),
    )
    .unwrap();
    let mut rt_legacy = following_on_sync(&b, sync_b, &mediator, &extra, Some(&legacy_dir));
    assert!(
        rt_legacy.known_unassignment(&rid_ab).is_none(),
        "legacy record without target_synchronizer must fail closed"
    );
    let s_legacy = rt_legacy
        .step(&delivery(ab_envelopes, unassign_ts + 20))
        .unwrap();
    assert!(
        matches!(outcome(&s_legacy), Outcome::Abstain(ref why) if why.contains("UnassignmentDataNotFound")),
        "legacy journal without target_synchronizer must abstain, got {:?}",
        outcome(&s_legacy)
    );
    let _ = std::fs::remove_dir_all(&legacy_dir);
}

/// U-60 C3: Phase 7 approval of an assignment marks `(target_logical, reassignment_id)` completed, evicts the
/// stored unassignment payload, rejects any replay with `AssignmentCompleted` ("Cannot assign `…`: assignment
/// has been completed") even after the contract leaves to a third synchronizer, and survives restart regardless
/// of which runtime calls `share_unassignments` first.
#[test]
fn u60_c3_completed_assignment_refuses_replay_even_after_leaving_and_across_restart() {
    use canton_participant::participant_runtime::SharedUnassignments;
    use canton_participant::reassignment_submit::{
        assignment, unassignment, Assignment, Unassignment,
    };
    use canton_participant::reassignment_wire::reassignment_id;

    let sync_a = "synca::1220aa::37-0";
    let sync_b = "syncb::1220bb::37-0";
    let sync_c = "syncc::1220cc::37-0";
    let b = build(ParticipantIdentity::generate("u60-c3"));
    let mediator = ParticipantIdentity::generate("u60-c3-m");
    let extra = [erin_hosted(&b, 1), sample_vetted(&b)];

    let base_dir = std::env::temp_dir().join(format!(
        "canton_rs_u60_c3_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&base_dir);
    let dir_a = base_dir.join("sync-a");
    let dir_b = base_dir.join("sync-b");

    let host = Peer {
        member: b.me.member(),
        encryption_spki: b.me.encryption_spki().to_vec(),
        fingerprint: b.me.encryption_fingerprint(),
    };
    let reassigning = vec![b.me.uid()];
    let unassign_ts = REQUEST;
    let rid_ab = reassignment_id(
        "synca::1220aa",
        "syncb::1220bb",
        unassign_ts,
        &[(&b.stored.contract_id_hex, 1)],
    );

    let make_assign_ab = |seed: u64, cmd: &str| {
        let built = assignment(
            &b.me,
            &Assignment {
                source: sync_a,
                target: sync_b,
                unassignment_time_micros: unassign_ts,
                reassignment_id: &rid_ab,
                instance: &b.stored.instance,
                counter: 1,
                submitter: &b.erin,
                command_id: cmd,
                user_id: "rust-user",
                reassigning_participant_uids: &reassigning,
                recipients: std::slice::from_ref(&host),
                now_micros: NOW,
            },
            &mut Counter(seed),
        )
        .unwrap();
        let envs: Vec<Addressed> = built
            .envelopes
            .into_iter()
            .filter_map(|(groups, content)| {
                groups_with_member(&groups, &b.me.member()).map(|to| (to, content))
            })
            .collect();
        (envs, built.root_hash)
    };

    {
        let shared = SharedUnassignments::default();
        let mut rt_a = following_on_sync(&b, sync_a, &mediator, &extra, Some(&dir_a));
        let mut rt_b = following_on_sync(&b, sync_b, &mediator, &extra, Some(&dir_b));
        rt_a.share_unassignments(shared.clone());
        rt_b.share_unassignments(shared);

        // 1. Unassign A -> B on rt_a (Phase 3 + Phase 7 Approve).
        let built_u = unassignment(
            &b.me,
            &Unassignment {
                source: sync_a,
                target: sync_b,
                target_time_micros: NOW,
                instance: &b.stored.instance,
                current_counter: 0,
                submitter: &b.erin,
                command_id: "u60-c3-unassign-ab",
                user_id: "rust-user",
                reassigning_participant_uids: &reassigning,
                recipients: std::slice::from_ref(&host),
                now_micros: NOW,
            },
            &mut Counter(700),
        )
        .unwrap();
        let u_envs: Vec<Addressed> = built_u
            .envelopes
            .into_iter()
            .filter_map(|(groups, content)| {
                groups_with_member(&groups, &b.me.member()).map(|to| (to, content))
            })
            .collect();
        assert_eq!(
            outcome(&rt_a.step(&delivery(u_envs, unassign_ts)).unwrap()),
            Outcome::Approve
        );
        rt_a.step(&verdict_event(
            &b,
            unassign_ts,
            &built_u.root_hash,
            &[&mediator],
            unassign_ts + 10,
        ))
        .unwrap();
        assert!(rt_b.known_unassignment(&rid_ab).is_some());

        // 2. Assign A -> B on rt_b (Phase 3 + Phase 7 Approve).
        let assign_ts = unassign_ts + 20;
        let (a_envs, a_root) = make_assign_ab(710, "u60-c3-assign-ab");
        assert_eq!(
            outcome(&rt_b.step(&delivery(a_envs, assign_ts)).unwrap()),
            Outcome::Approve
        );
        rt_b.step(&verdict_event(
            &b,
            assign_ts,
            &a_root,
            &[&mediator],
            assign_ts + 10,
        ))
        .unwrap();
        assert!(rt_b.ledger.is_active(&b.stored.contract_id_hex));
        assert!(
            rt_b.known_unassignment(&rid_ab).is_none(),
            "completed assignment must evict stored unassignment payload"
        );
        assert!(rt_b.is_assignment_completed(&rid_ab));

        // 3. Replay while still active on B -> AssignmentCompleted.
        let (replay1_envs, _) = make_assign_ab(720, "u60-c3-replay-while-active");
        let s_r1 = rt_b.step(&delivery(replay1_envs, assign_ts + 20)).unwrap();
        assert!(
            matches!(
                outcome(&s_r1),
                Outcome::Reject(ref why)
                    if why.contains("AssignmentCompleted")
                        && why.contains("assignment has been completed")
            ),
            "replay while active must reject with AssignmentCompleted, got {:?}",
            outcome(&s_r1)
        );

        // 4. Unassign B -> C on rt_b (Phase 3 + Phase 7 Approve) so contract is NO LONGER active on B.
        let leave_ts = assign_ts + 30;
        let built_leave = unassignment(
            &b.me,
            &Unassignment {
                source: sync_b,
                target: sync_c,
                target_time_micros: NOW,
                instance: &b.stored.instance,
                current_counter: 1,
                submitter: &b.erin,
                command_id: "u60-c3-unassign-bc",
                user_id: "rust-user",
                reassigning_participant_uids: &reassigning,
                recipients: std::slice::from_ref(&host),
                now_micros: NOW,
            },
            &mut Counter(730),
        )
        .unwrap();
        let leave_envs: Vec<Addressed> = built_leave
            .envelopes
            .into_iter()
            .filter_map(|(groups, content)| {
                groups_with_member(&groups, &b.me.member()).map(|to| (to, content))
            })
            .collect();
        let s_leave = rt_b.step(&delivery(leave_envs, leave_ts)).unwrap();
        assert_eq!(outcome(&s_leave), Outcome::Approve, "{:?}", s_leave.notes);
        rt_b.step(&verdict_event(
            &b,
            leave_ts,
            &built_leave.root_hash,
            &[&mediator],
            leave_ts + 10,
        ))
        .unwrap();
        assert!(
            !rt_b.ledger.is_active(&b.stored.contract_id_hex),
            "contract must no longer be active on B after B->C unassignment"
        );

        // 5. Security-critical replay AFTER contract left B: activeness check does NOT fire; AssignmentCompleted MUST reject!
        let (replay2_envs, _) = make_assign_ab(740, "u60-c3-replay-after-leave");
        let s_r2 = rt_b.step(&delivery(replay2_envs, leave_ts + 20)).unwrap();
        assert!(
            matches!(
                outcome(&s_r2),
                Outcome::Reject(ref why)
                    if why.contains("AssignmentCompleted")
                        && why.contains("assignment has been completed")
            ),
            "replay after leaving B->C must reject with AssignmentCompleted, got {:?}",
            outcome(&s_r2)
        );
    }

    // 6. Restart durability in BOTH share_unassignments orders: B-then-A and A-then-B.
    for (idx, b_first) in [true, false].into_iter().enumerate() {
        let shared = SharedUnassignments::default();
        let mut rt_a2 = following_on_sync(&b, sync_a, &mediator, &extra, Some(&dir_a));
        let mut rt_b2 = following_on_sync(&b, sync_b, &mediator, &extra, Some(&dir_b));
        if b_first {
            rt_b2.share_unassignments(shared.clone());
            rt_a2.share_unassignments(shared);
        } else {
            rt_a2.share_unassignments(shared.clone());
            rt_b2.share_unassignments(shared);
        }
        assert!(
            rt_b2.is_assignment_completed(&rid_ab),
            "completion must survive restart (b_first={b_first})"
        );
        assert!(
            rt_b2.known_unassignment(&rid_ab).is_none(),
            "source journal must not resurrect completed unassignment (b_first={b_first})"
        );
        let (replay_envs, _) = make_assign_ab(750 + idx as u64, "u60-c3-replay-after-restart");
        let s_restart = rt_b2
            .step(&delivery(replay_envs, REQUEST + 100 + idx as i64 * 10))
            .unwrap();
        assert!(
            matches!(
                outcome(&s_restart),
                Outcome::Reject(ref why)
                    if why.contains("AssignmentCompleted")
                        && why.contains("assignment has been completed")
            ),
            "replay after restart (b_first={b_first}) must reject with AssignmentCompleted, got {:?}",
            outcome(&s_restart)
        );
    }

    let _ = std::fs::remove_dir_all(&base_dir);
}

/// FO-F4 (A2): wire-encoded `AssignmentCommonData` with empty `source_physical_synchronizer_id` or missing
/// `unassignment_ts` (`None`) fails wire deserialization (`read_tree`), returning `Outcome::Malformed` with empty
/// `confirming_parties` for BOTH reassigning and non-reassigning participants through `Runtime::step`.
#[test]
fn fail_closed_a2_wire_assignment_missing_source_or_unassignment_ts_is_malformed() {
    use canton_participant::confirmation_wire::root_hash_message_of_type;
    use canton_participant::merkle_wire::{inner_hash, wire_salt, Tree};
    use canton_participant::reassignment_wire::{assignment_view, Reassigned};
    use canton_participant::topology_wire::versioned;
    use canton_participant::view_message::encrypted_view_message_of_type;
    use canton_proto::com::digitalasset::canton::protocol::v30::{
        AssignmentCommonData, ReassignmentSubmitterMetadata, ReassignmentViewTree, Stakeholders,
        ViewType,
    };
    use prost::Message;

    let b = build(ParticipantIdentity::generate("audit-a2-wire"));
    let me_uid = b.me.uid();
    let valid_ts = Some(prost_types::Timestamp {
        seconds: NOW.div_euclid(1_000_000),
        nanos: (NOW.rem_euclid(1_000_000) * 1000) as i32,
    });
    let mut seq = 0i64;
    for (label, source_psid, ts) in [
        ("empty source_physical_synchronizer_id", "", valid_ts),
        (
            "invalid source_physical_synchronizer_id",
            "bad-psid",
            valid_ts,
        ),
        ("missing unassignment_ts", "sync-a::1220aa::37-0", None),
    ] {
        for (role, reassigning) in [
            ("reassigning", vec![me_uid.clone()]),
            ("non-reassigning", vec![]),
        ] {
            seq += 1;
            let mut rng = Counter(900 + seq as u64);
            let common_salt = rng.fresh("csalt");
            let common_proto = AssignmentCommonData {
                salt: Some(wire_salt(&common_salt)),
                source_physical_synchronizer_id: source_psid.to_string(),
                target_physical_synchronizer_id: SYNC.to_string(),
                unassignment_ts: ts,
                stakeholders: Some(Stakeholders {
                    all: vec![b.erin.clone()],
                    signatories: vec![b.erin.clone()],
                }),
                uuid: "00000000-0000-4000-8000-0000000000a2".into(),
                target_mediator_group: 0,
                submitter_metadata: Some(ReassignmentSubmitterMetadata {
                    submitter: b.erin.clone(),
                    submitting_participant_uid: me_uid.clone(),
                    command_id: format!("a2-{seq}"),
                    submission_id: String::new(),
                    user_id: "rust-user".into(),
                    workflow_id: String::new(),
                }),
                reassigning_participant_uids: reassigning,
            };
            let common_bytes = versioned(common_proto.encode_to_vec(), 30);
            let view_leaf = assignment_view(
                "00",
                &[Reassigned {
                    contract_id: &b.stored.contract_id_hex,
                    encoded: &b.stored.instance,
                    source_validation_package_id: &b.stored.package_id,
                    target_validation_package_id: &b.stored.package_id,
                    counter: 1,
                }],
                &rng.fresh("vsalt"),
            );
            let view_tree_node = Tree::leaf(&view_leaf);
            let common_hash = {
                let mut h = canton_algo::hash::PurposeHash::new(26);
                h.add_byte_string(&common_salt).unwrap();
                h.add_byte_string(&common_bytes).unwrap();
                let mut out = vec![0x12, 0x20];
                out.extend_from_slice(&h.finish().unwrap());
                out
            };
            let root_hash = inner_hash(&[&common_hash, &view_tree_node.hash]);
            let tree_proto = ReassignmentViewTree {
                common_data: common_bytes,
                participant_data: Some(view_tree_node.node),
            };
            let tree_bytes = versioned(tree_proto.encode_to_vec(), 30);
            let sig = b.me.signing_key.sign_bytes(&root_hash);
            let enc = encrypted_view_message_of_type(
                ViewType::Assignment,
                &tree_bytes,
                &view_tree_node.hash,
                &rng.fresh("rnd")[..16].try_into().unwrap(),
                &rng.fresh("iv")[..12].try_into().unwrap(),
                &[canton_participant::view_message::Recipient {
                    encryption_spki: b.me.encryption_spki(),
                    fingerprint: &b.me.encryption_fingerprint(),
                    ecies_iv: rng.fresh("eiv")[..16].try_into().unwrap(),
                    ecies_ephemeral_scalar: rng.fresh("eeph"),
                }],
                SYNC,
                Some(sig),
            );
            let rhm = root_hash_message_of_type(ViewType::Assignment, &root_hash, SYNC, NOW);
            let envelopes = vec![
                (vec![b.me.member()], enc),
                (vec![b.me.member(), "MGR::0".into()], rhm),
            ];
            let mut rt = configured(&b);
            let step = rt.step(&delivery(envelopes, REQUEST + seq)).unwrap();
            assert!(
                malformed_with(&step, "LOCAL_VERDICT_MALFORMED_PAYLOAD"),
                "{label} ({role}): expected Malformed, got {:?} {:?}",
                outcome(&step),
                step.notes
            );
            assert!(
                step.to_send[0].decision().confirming_parties.is_empty(),
                "{label} ({role}): Malformed must have empty confirming_parties, got {:?}",
                step.to_send[0].decision().confirming_parties
            );
        }
    }
}

/// FO-F6 (A7-1 & A7-2):
/// - A7-1: a Fetch view carrying a valid fetched input plus a corrupt non-consumed `core_input` must fail closed (`Outcome::Malformed`).
/// - A7-2: a Create view carrying non-empty `core_inputs` must fail closed (`Outcome::Malformed` containing `ActionDiffers`).
#[test]
fn fail_closed_a7_fetch_corrupt_core_input_and_create_nonempty_core_inputs_rejected() {
    use canton_participant::confirmation_wire::root_hash_message_of_type;
    use canton_participant::merkle_wire::{
        common_metadata, create_description, fetch_description, gen_transaction_tree, merkle_seq,
        participant_metadata, submitter_metadata, view_common_data, view_node,
        view_participant_data_of, QuorumSpec, Seq, SubmitterInfo, Tree,
    };
    use canton_participant::view_message::{encrypted_view_message_of_type, light_view_tree};
    use canton_proto::com::digitalasset::canton::protocol::v30::ViewType;

    let b = build(ParticipantIdentity::generate("audit-a7"));
    let me_uid = b.me.uid();
    let wrap_and_step = |rt: &mut Runtime,
                         vpd: canton_participant::merkle_wire::LeafNode,
                         req_ts: i64,
                         seed_base: u64| {
        let mut rng = Counter(seed_base);
        let submitter = submitter_metadata(
            &SubmitterInfo {
                act_as: vec![&b.erin],
                user_id: "rust-user",
                command_id: "a7-cmd",
                submitting_participant_uid: &me_uid,
                submission_id: None,
                dedup_duration: (60, 0),
                max_sequencing_time_micros: NOW + 60_000_000,
            },
            &rng.fresh("sub"),
        );
        let common = common_metadata(
            SYNC,
            0,
            &rng.fresh("com"),
            "00000000-0000-4000-8000-0000000000a7",
        );
        let participant = participant_metadata(NOW, NOW, None, &rng.fresh("pm"));
        let mut informees = vec![b.erin.as_str(), me_uid.as_str()];
        informees.sort();
        let quorum = QuorumSpec {
            confirmers: informees.iter().map(|p| (*p, 1)).collect(),
            threshold: informees.len() as i32,
        };
        let vcd = view_common_data(&informees, &[quorum], &rng.fresh("vcd"));
        let vn = view_node(&Tree::leaf(&vcd), &Tree::leaf(&vpd), &Seq::default());
        let root_views = merkle_seq(std::slice::from_ref(&vn));
        let tree = gen_transaction_tree(
            &Tree::leaf(&submitter),
            &Tree::leaf(&common),
            &Tree::leaf(&participant),
            &root_views,
        );
        let sig = b.me.signing_key.sign_bytes(&tree.root_hash);
        let enc = encrypted_view_message_of_type(
            ViewType::Transaction,
            &light_view_tree(&tree),
            &vn.hash,
            &rng.fresh("rnd")[..16].try_into().unwrap(),
            &rng.fresh("iv")[..12].try_into().unwrap(),
            &[canton_participant::view_message::Recipient {
                encryption_spki: b.me.encryption_spki(),
                fingerprint: &b.me.encryption_fingerprint(),
                ecies_iv: rng.fresh("eiv")[..16].try_into().unwrap(),
                ecies_ephemeral_scalar: rng.fresh("eeph"),
            }],
            SYNC,
            Some(sig),
        );
        let rhm = root_hash_message_of_type(ViewType::Transaction, &tree.root_hash, SYNC, NOW);
        let envelopes = vec![
            (vec![b.me.member()], enc),
            (vec![b.me.member(), "MGR::0".into()], rhm),
        ];
        rt.step(&delivery(envelopes, req_ts)).unwrap()
    };

    // A7-1: Fetch view with valid input contract + corrupt non-consumed extra core_input -> Malformed!
    let mut rt_fetch = holding_here(configured(&b), &b);
    let tmpl = format!("{}:AssetHolding:AssetHolding", b.stored.package_id);
    let corrupt_bytes = b"corrupt-non-consumed-core-input";
    let fetch_vpd = view_participant_data_of(
        &[(&b.stored.instance, false), (corrupt_bytes, false)],
        &[],
        Vec::new(),
        Vec::new(),
        fetch_description(&b.stored.contract_id_hex, &[&b.erin], &tmpl, None),
        &Counter(950).fresh("vpd-fetch"),
        false,
    );
    let step_fetch = wrap_and_step(&mut rt_fetch, fetch_vpd, REQUEST, 951);
    assert!(
        malformed_with(&step_fetch, "LOCAL_VERDICT_FAILED_MODEL_CONFORMANCE_CHECK"),
        "A7-1 Fetch view with corrupt non-consumed core_input must fail model conformance as Malformed, got {:?} {:?}",
        outcome(&step_fetch),
        step_fetch.notes
    );

    // A7-2: Create view with non-empty core_inputs -> Malformed(ActionDiffers)!
    let mut rt_create = configured(&b);
    let create_vpd = view_participant_data_of(
        &[(&b.stored.instance, false)],
        &[(&b.stored.instance, false)],
        Vec::new(),
        Vec::new(),
        create_description(&b.stored.contract_id_hex, &[9u8; 32]),
        &Counter(960).fresh("vpd-create"),
        false,
    );
    let step_create = wrap_and_step(&mut rt_create, create_vpd, REQUEST + 1, 961);
    assert!(
        malformed_with(&step_create, "ActionDiffers"),
        "A7-2 Create view with non-empty core_inputs must be Malformed(ActionDiffers), got {:?} {:?}",
        outcome(&step_create),
        step_create.notes
    );
}

/// U-21 (2a, 2b, 2c): end-to-end `Runtime::step` verification of:
/// - Root Fetch `by_key: true` (enforces cross-view key order that `by_key: false` misses; rejects keyless or unresolved `by_key`);
/// - Root Exercise `by_key: true` (enforces cross-view key order that `by_key: false` misses; rejects keyless or unresolved `by_key`);
/// - Rolled-back root views in `check_contract_state` (`[consume c, rollback(fetch c)]` -> `UsedAfterArchive`; positive control `[rollback(fetch c), consume c]` -> `Approve`);
/// - Rolled-back root views & caught `try` body (`Lookup:Driver.Try`) in `KeyStateMachine` and `check_contract_state`.
#[test]
fn u21_by_key_and_rolled_back_root_and_try_views_enforce_consistency() {
    use canton_participant::confirmation_wire::root_hash_message_of_type;
    use canton_participant::contract_id::{lf_contract_key_hash, HashValue};
    use canton_participant::contract_wire::LfValue;
    use canton_participant::merkle_wire::{
        common_metadata, exercise_description_with_by_key, fetch_description_with_by_key,
        gen_transaction_tree, merkle_seq, participant_metadata, submitter_metadata,
        view_common_data, view_node, view_participant_data_of, ExerciseSpec, LeafNode, QuorumSpec,
        Seq, SubmitterInfo, Tree,
    };
    use canton_participant::submit::NewKey;
    use canton_participant::view_message::{encrypted_view_message_of_type, light_view_tree};
    use canton_participant::view_tree::KeyUse;
    use canton_proto::com::digitalasset::canton::protocol::v30::ViewType;
    use canton_proto::com::digitalasset::canton::protocol::v31::{
        view_participant_data::KeyResolutionWithMaintainers, GlobalKey,
    };
    use canton_proto::com::digitalasset::daml::lf::{transaction::Versioned, value::Identifier};
    use prost::Message;

    let qdar = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../contracts/fixtures/querynkey/target/querynkey-view.dar");
    let qworld = World::open(&qdar).unwrap();
    let qpkg = qworld.main_package_id().to_string();
    let me = ParticipantIdentity::generate("u21-gaps");
    let erin = me.party_id("erin");
    let me_uid = me.uid();
    let ctx = Context {
        identity: &me,
        synchronizer: SYNC,
        mediator_group: 0,
        user_id: "u21-gaps",
    };
    let host = Peer {
        member: me.member(),
        encryption_spki: me.encryption_spki().to_vec(),
        fingerprint: me.encryption_fingerprint(),
    };
    let make_item = |label: &str, note: &str, seed: u64| -> StoredContract {
        let key_val = LfValue::Record(vec![
            LfValue::Party(erin.clone()),
            LfValue::Text(label.into()),
        ]);
        let key_hash_val = HashValue::Record {
            module: vec!["DA".into(), "Types".into()],
            name: vec!["Tuple2".into()],
            fields: vec![
                ("_1".into(), HashValue::Party(erin.clone())),
                ("_2".into(), HashValue::Text(label.into())),
            ],
        };
        let built = build_create(
            &ctx,
            &Create {
                package_name: "querynkey-view",
                package_id: &qpkg,
                module: vec!["QueryN".into()],
                name: vec!["Item".into()],
                arg: LfValue::Record(vec![
                    LfValue::Party(erin.clone()),
                    LfValue::Text(label.into()),
                    LfValue::Text(note.into()),
                ]),
                hash_arg: HashValue::Record {
                    module: vec!["QueryN".into()],
                    name: vec!["Item".into()],
                    fields: vec![
                        ("owner".into(), HashValue::Party(erin.clone())),
                        ("label".into(), HashValue::Text(label.into())),
                        ("note".into(), HashValue::Text(note.into())),
                    ],
                },
                signatories: vec![erin.clone()],
                stakeholders: vec![erin.clone()],
                hosts: vec![host.clone()],
                command_id: format!("create-{label}-{note}"),
                key: Some(NewKey {
                    value: key_val,
                    hash_value: key_hash_val,
                    maintainers: vec![erin.clone()],
                }),
            },
            NOW,
            &mut Counter(seed),
        )
        .expect("build Item create");
        StoredContract {
            contract_id_hex: built.contract_id_hex,
            instance: built.instance,
            package_id: qpkg.clone(),
            module: vec!["QueryN".into()],
            name: vec!["Item".into()],
            signatories: vec![erin.clone()],
            stakeholders: vec![erin.clone()],
        }
    };
    let c1 = make_item("k", "a", 21);
    let c2 = make_item("k", "b", 22);
    let c_other = make_item("other", "x", 23);

    let open_rt = || {
        let config = Config {
            member: me.member(),
            encryption_fingerprint: me.encryption_fingerprint(),
            encryption_secret: *me.encryption_secret(),
            hosted_parties: vec![erin.clone(), me_uid.clone()],
            timeouts: Timeouts::default(),
            submitter_keys: vec![raw_key(&me)],
            mediator_keys: vec![],
            peer_encryption_keys: Default::default(),
            physical_synchronizer_id: SYNC.into(),
            follow_topology: false,
            topology_change_delay_micros: 250_000,
        };
        let mut rt = Runtime::open(config, Engine::load(&qdar).unwrap(), None, 0).unwrap();
        for (idx, c) in [&c1, &c2, &c_other].iter().enumerate() {
            let req = REQUEST - 100 + idx as i64;
            rt.ledger
                .begin(
                    req,
                    canton_participant::view_acs::Effects {
                        consumes: Vec::new(),
                        creates: vec![(c.contract_id_hex.clone(), "QueryN:Item".into())],
                        instances: vec![c.instance.clone()],
                        remote_events: Vec::new(),
                    },
                )
                .unwrap();
            assert!(rt.ledger.resolve(req, true).unwrap());
        }
        rt
    };

    let make_key_use = |wanted: &str, target: Option<&StoredContract>| KeyUse {
        package_name: "querynkey-view".into(),
        package_id: qpkg.clone(),
        module: vec!["QueryN".into()],
        name: vec!["Item".into()],
        value: LfValue::Record(vec![
            LfValue::Party(erin.clone()),
            LfValue::Text(wanted.into()),
        ]),
        hash_value: HashValue::Record {
            module: vec!["DA".into(), "Types".into()],
            name: vec!["Tuple2".into()],
            fields: vec![
                ("_1".into(), HashValue::Party(erin.clone())),
                ("_2".into(), HashValue::Text(wanted.into())),
            ],
        },
        maintainers: vec![erin.clone()],
        contract_id: target.map(|c| c.contract_id_hex.clone()),
    };

    let resolved_entry = |wanted: &str, ids: &[&str]| {
        let key_val = LfValue::Record(vec![
            LfValue::Party(erin.clone()),
            LfValue::Text(wanted.into()),
        ]);
        let key_hash = lf_contract_key_hash(
            "querynkey-view",
            &["QueryN".into()],
            &["Item".into()],
            &HashValue::Record {
                module: vec!["DA".into(), "Types".into()],
                name: vec!["Tuple2".into()],
                fields: vec![
                    ("_1".into(), HashValue::Party(erin.clone())),
                    ("_2".into(), HashValue::Text(wanted.into())),
                ],
            },
        );
        KeyResolutionWithMaintainers {
            key: Some(GlobalKey {
                template_id: Identifier {
                    package_id: qpkg.clone(),
                    module_name: vec!["QueryN".into()],
                    name: vec!["Item".into()],
                }
                .encode_to_vec(),
                key: Versioned {
                    version: "2".into(),
                    payload: key_val.encode(),
                }
                .encode_to_vec(),
                package_name: "querynkey-view".into(),
                hash: key_hash.to_vec(),
            }),
            maintainers: vec![erin.clone()],
            contract_ids: ids.iter().map(|s| (*s).to_string()).collect(),
        }
    };

    let submit_tx = |rt: &mut Runtime, req_ts: i64, tx: Transaction| {
        let member = me.member();
        let built = build_transaction(
            &ctx,
            &tx,
            std::slice::from_ref(&host),
            &|_: &str| [member.clone()].into(),
            std::slice::from_ref(&erin),
            &format!("u21-gap-{req_ts}"),
            NOW,
            None,
            &mut Counter((req_ts % 500) as u64 + 10),
        )
        .expect("build transaction");
        let envelopes: Vec<Addressed> = built
            .envelopes
            .into_iter()
            .filter(|(to, _)| to.contains(&member))
            .collect();
        rt.step(&delivery(envelopes, req_ts)).unwrap()
    };

    // Helper: wrap one or more custom root ViewParticipantData leaves into a valid signed request.
    let step_custom_roots = |rt: &mut Runtime, vpds: Vec<LeafNode>, req_ts: i64, seed: u64| {
        let mut rng = Counter(seed);
        let submitter = submitter_metadata(
            &SubmitterInfo {
                act_as: vec![&erin],
                user_id: "u21-gaps",
                command_id: &format!("custom-{req_ts}"),
                submitting_participant_uid: &me_uid,
                submission_id: None,
                dedup_duration: (60, 0),
                max_sequencing_time_micros: NOW + 60_000_000,
            },
            &rng.fresh("sub"),
        );
        let common = common_metadata(
            SYNC,
            0,
            &rng.fresh("com"),
            &format!("00000000-0000-4000-8000-{req_ts:012x}"),
        );
        let participant = participant_metadata(NOW, NOW, None, &rng.fresh("pm"));
        let mut informees = vec![erin.as_str(), me_uid.as_str()];
        informees.sort();
        let quorum = QuorumSpec {
            confirmers: informees.iter().map(|p| (*p, 1)).collect(),
            threshold: informees.len() as i32,
        };
        let vnodes: Vec<Tree> = vpds
            .iter()
            .map(|vpd| {
                let vcd =
                    view_common_data(&informees, std::slice::from_ref(&quorum), &rng.fresh("vcd"));
                view_node(&Tree::leaf(&vcd), &Tree::leaf(vpd), &Seq::default())
            })
            .collect();
        let full_root_views = merkle_seq(&vnodes);
        let full_tree = gen_transaction_tree(
            &Tree::leaf(&submitter),
            &Tree::leaf(&common),
            &Tree::leaf(&participant),
            &full_root_views,
        );
        let sig = me.signing_key.sign_bytes(&full_tree.root_hash);
        let mut envelopes: Vec<Addressed> = Vec::new();
        for (idx, vn) in vnodes.iter().enumerate() {
            let masked: Vec<Tree> = vnodes
                .iter()
                .enumerate()
                .map(|(j, other)| {
                    if j == idx {
                        other.clone()
                    } else {
                        Tree::blinded(other.hash.clone())
                    }
                })
                .collect();
            let light_tree = gen_transaction_tree(
                &Tree::leaf(&submitter),
                &Tree::leaf(&common),
                &Tree::leaf(&participant),
                &merkle_seq(&masked),
            );
            assert_eq!(light_tree.root_hash, full_tree.root_hash);
            let enc = encrypted_view_message_of_type(
                ViewType::Transaction,
                &light_view_tree(&light_tree),
                &vn.hash,
                &rng.fresh("rnd")[..16].try_into().unwrap(),
                &rng.fresh("iv")[..12].try_into().unwrap(),
                &[canton_participant::view_message::Recipient {
                    encryption_spki: me.encryption_spki(),
                    fingerprint: &me.encryption_fingerprint(),
                    ecies_iv: rng.fresh("eiv")[..16].try_into().unwrap(),
                    ecies_ephemeral_scalar: rng.fresh("eeph"),
                }],
                SYNC,
                Some(sig.clone()),
            );
            envelopes.push((vec![me.member()], enc));
        }
        let rhm = root_hash_message_of_type(ViewType::Transaction, &full_tree.root_hash, SYNC, NOW);
        envelopes.push((vec![me.member(), "MGR::0".into()], rhm));
        rt.step(&delivery(envelopes, req_ts)).unwrap()
    };

    let item_tmpl = format!("{qpkg}:QueryN:Item");
    let query_arg = |n: i64, wanted: &str| {
        Versioned {
            version: "2".into(),
            payload: LfValue::Record(vec![LfValue::Int64(n), LfValue::Text(wanted.into())])
                .encode(),
        }
        .encode_to_vec()
    };
    let archive_arg = Versioned {
        version: "2".into(),
        payload: LfValue::Record(vec![]).encode(),
    }
    .encode_to_vec();

    // --- (2a-1) Root Fetch `by_key`: enforces cross-view key order that `by_key: false` misses ---
    let make_query_then_fetch = |target: &StoredContract, by_key: bool| Transaction {
        nodes: vec![
            Action::Exercise {
                contract: c_other.clone(),
                choice: "QueryN".into(),
                interface_id: None,
                consuming: false,
                actors: vec![erin.clone()],
                choice_observers: Vec::new(),
                argument: Some(LfValue::Record(vec![
                    LfValue::Int64(10),
                    LfValue::Text("k".into()),
                ])),
                children: vec![1],
            },
            Action::Lookup(make_key_use("k", Some(&c2)), vec![c2.clone(), c1.clone()]),
            Action::Fetch {
                contract: target.clone(),
                actors: vec![erin.clone()],
                interface_id: None,
            },
        ],
        roots: vec![0, 2],
        keys: if by_key {
            vec![(2, make_key_use("k", Some(target)))]
        } else {
            Vec::new()
        },
        temp_ids: Default::default(),
        package_preference: Default::default(),
        ledger_time: None,
    };
    // Negative: Root 0 queries [c2, c1], Root 1 fetches c1 by_key=true -> InconsistentContractKey!
    let mut rt = open_rt();
    let s_fetch_bk_bad = submit_tx(&mut rt, REQUEST, make_query_then_fetch(&c1, true));
    assert!(
        malformed_with(&s_fetch_bk_bad, "InconsistentContractKey"),
        "Root Fetch by_key=true on non-head c1 must fail InconsistentContractKey, got {:?} {:?}",
        outcome(&s_fetch_bk_bad),
        s_fetch_bk_bad.notes
    );
    // Contrast: same tx with by_key=false -> Approve!
    let s_fetch_id_ok = submit_tx(
        &mut open_rt(),
        REQUEST + 1,
        make_query_then_fetch(&c1, false),
    );
    assert_eq!(outcome(&s_fetch_id_ok), Outcome::Approve);
    // Positive: Root Fetch by_key=true on head c2 -> Approve!
    let s_fetch_bk_ok = submit_tx(
        &mut open_rt(),
        REQUEST + 2,
        make_query_then_fetch(&c2, true),
    );
    assert_eq!(outcome(&s_fetch_bk_ok), Outcome::Approve);
    // Negative: Root Fetch by_key=true missing resolved_keys -> KeyDiffers!
    let fetch_missing_rk = view_participant_data_of(
        &[(&c1.instance, false)],
        &[],
        Vec::new(),
        Vec::new(),
        fetch_description_with_by_key(&c1.contract_id_hex, &[&erin], &item_tmpl, None, true),
        &Counter(301).fresh("vpd"),
        false,
    );
    let s_fetch_no_rk = step_custom_roots(&mut open_rt(), vec![fetch_missing_rk], REQUEST + 3, 302);
    assert!(
        malformed_with(&s_fetch_no_rk, "KeyDiffers"),
        "Root Fetch by_key=true without resolved_keys must fail KeyDiffers, got {:?} {:?}",
        outcome(&s_fetch_no_rk),
        s_fetch_no_rk.notes
    );

    // --- (2a-2) Root Exercise `by_key`: enforces cross-view key order that `by_key: false` misses ---
    let make_query_then_ex = |target: &StoredContract, by_key: bool| Transaction {
        nodes: vec![
            Action::Exercise {
                contract: c_other.clone(),
                choice: "QueryN".into(),
                interface_id: None,
                consuming: false,
                actors: vec![erin.clone()],
                choice_observers: Vec::new(),
                argument: Some(LfValue::Record(vec![
                    LfValue::Int64(10),
                    LfValue::Text("k".into()),
                ])),
                children: vec![1],
            },
            Action::Lookup(make_key_use("k", Some(&c2)), vec![c2.clone(), c1.clone()]),
            Action::Exercise {
                contract: target.clone(),
                choice: "Archive".into(),
                interface_id: None,
                consuming: true,
                actors: vec![erin.clone()],
                choice_observers: Vec::new(),
                argument: Some(LfValue::Record(vec![])),
                children: vec![],
            },
        ],
        roots: vec![0, 2],
        keys: if by_key {
            vec![(2, make_key_use("k", Some(target)))]
        } else {
            Vec::new()
        },
        temp_ids: Default::default(),
        package_preference: Default::default(),
        ledger_time: None,
    };
    // Negative: Root 0 queries [c2, c1], Root 1 exercises c1 by_key=true -> InconsistentContractKey!
    let s_ex_bk_bad = submit_tx(&mut open_rt(), REQUEST + 4, make_query_then_ex(&c1, true));
    assert!(
        malformed_with(&s_ex_bk_bad, "InconsistentContractKey"),
        "Root Exercise by_key=true on non-head c1 must fail InconsistentContractKey, got {:?} {:?}",
        outcome(&s_ex_bk_bad),
        s_ex_bk_bad.notes
    );
    // Contrast: same tx with by_key=false -> Approve!
    let s_ex_id_ok = submit_tx(&mut open_rt(), REQUEST + 5, make_query_then_ex(&c1, false));
    assert_eq!(outcome(&s_ex_id_ok), Outcome::Approve);
    // Positive: Root Exercise by_key=true on head c2 -> Approve!
    let s_ex_bk_ok = submit_tx(&mut open_rt(), REQUEST + 6, make_query_then_ex(&c2, true));
    assert_eq!(outcome(&s_ex_bk_ok), Outcome::Approve);
    // Negative: Root Exercise by_key=true missing resolved_keys -> KeyDiffers!
    let ex_missing_rk = view_participant_data_of(
        &[(&c1.instance, true)],
        &[],
        Vec::new(),
        Vec::new(),
        exercise_description_with_by_key(
            &ExerciseSpec {
                contract_id_hex: &c1.contract_id_hex,
                template_id: &item_tmpl,
                choice: "Archive",
                chosen_value: &archive_arg,
                actors: &[&erin],
                node_seed: &[7u8; 32],
                interface_id: None,
                package_preference: &[],
            },
            true,
        ),
        &Counter(305).fresh("vpd"),
        false,
    );
    let s_ex_no_rk = step_custom_roots(&mut open_rt(), vec![ex_missing_rk], REQUEST + 7, 306);
    assert!(
        malformed_with(&s_ex_no_rk, "KeyDiffers"),
        "Root Exercise by_key=true without resolved_keys must fail KeyDiffers, got {:?} {:?}",
        outcome(&s_ex_no_rk),
        s_ex_no_rk.notes
    );

    // --- (2a-3) Keyless contract with `by_key: true` on Fetch AND Exercise -> KeyDiffers ---
    {
        let b = build(ParticipantIdentity::generate("u21-keyless-bk"));
        let b_uid = b.me.uid();
        let tmpl = format!("{}:AssetHolding:AssetHolding", b.stored.package_id);
        let step_single = |rt: &mut Runtime, vpd: LeafNode, req_ts: i64, seed: u64| {
            let mut rng = Counter(seed);
            let submitter = submitter_metadata(
                &SubmitterInfo {
                    act_as: vec![&b.erin],
                    user_id: "rust-user",
                    command_id: "keyless-bk",
                    submitting_participant_uid: &b_uid,
                    submission_id: None,
                    dedup_duration: (60, 0),
                    max_sequencing_time_micros: NOW + 60_000_000,
                },
                &rng.fresh("sub"),
            );
            let common = common_metadata(
                SYNC,
                0,
                &rng.fresh("com"),
                "00000000-0000-4000-8000-0000000000b1",
            );
            let participant = participant_metadata(NOW, NOW, None, &rng.fresh("pm"));
            let mut informees = vec![b.erin.as_str(), b_uid.as_str()];
            informees.sort();
            let quorum = QuorumSpec {
                confirmers: informees.iter().map(|p| (*p, 1)).collect(),
                threshold: informees.len() as i32,
            };
            let vcd = view_common_data(&informees, &[quorum], &rng.fresh("vcd"));
            let vn = view_node(&Tree::leaf(&vcd), &Tree::leaf(&vpd), &Seq::default());
            let tree = gen_transaction_tree(
                &Tree::leaf(&submitter),
                &Tree::leaf(&common),
                &Tree::leaf(&participant),
                &merkle_seq(std::slice::from_ref(&vn)),
            );
            let sig = b.me.signing_key.sign_bytes(&tree.root_hash);
            let enc = encrypted_view_message_of_type(
                ViewType::Transaction,
                &light_view_tree(&tree),
                &vn.hash,
                &rng.fresh("rnd")[..16].try_into().unwrap(),
                &rng.fresh("iv")[..12].try_into().unwrap(),
                &[canton_participant::view_message::Recipient {
                    encryption_spki: b.me.encryption_spki(),
                    fingerprint: &b.me.encryption_fingerprint(),
                    ecies_iv: rng.fresh("eiv")[..16].try_into().unwrap(),
                    ecies_ephemeral_scalar: rng.fresh("eeph"),
                }],
                SYNC,
                Some(sig),
            );
            let rhm = root_hash_message_of_type(ViewType::Transaction, &tree.root_hash, SYNC, NOW);
            rt.step(&delivery(
                vec![
                    (vec![b.me.member()], enc),
                    (vec![b.me.member(), "MGR::0".into()], rhm),
                ],
                req_ts,
            ))
            .unwrap()
        };
        let keyless_fetch = view_participant_data_of(
            &[(&b.stored.instance, false)],
            &[],
            Vec::new(),
            Vec::new(),
            fetch_description_with_by_key(&b.stored.contract_id_hex, &[&b.erin], &tmpl, None, true),
            &Counter(310).fresh("vpd"),
            false,
        );
        let s_kf = step_single(
            &mut holding_here(configured(&b), &b),
            keyless_fetch,
            REQUEST + 8,
            311,
        );
        assert!(
            malformed_with(&s_kf, "KeyDiffers"),
            "keyless Fetch by_key=true must fail KeyDiffers, got {:?} {:?}",
            outcome(&s_kf),
            s_kf.notes
        );
        let keyless_ex = view_participant_data_of(
            &[(&b.stored.instance, true)],
            &[],
            Vec::new(),
            Vec::new(),
            exercise_description_with_by_key(
                &ExerciseSpec {
                    contract_id_hex: &b.stored.contract_id_hex,
                    template_id: &tmpl,
                    choice: "Archive",
                    chosen_value: &Versioned {
                        version: "2.1".into(),
                        payload: LfValue::Record(vec![]).encode(),
                    }
                    .encode_to_vec(),
                    actors: &[&b.erin],
                    node_seed: &[8u8; 32],
                    interface_id: None,
                    package_preference: &[],
                },
                true,
            ),
            &Counter(312).fresh("vpd"),
            false,
        );
        let s_ke = step_single(
            &mut holding_here(configured(&b), &b),
            keyless_ex,
            REQUEST + 9,
            313,
        );
        assert!(
            malformed_with(&s_ke, "KeyDiffers"),
            "keyless Exercise by_key=true must fail KeyDiffers, got {:?} {:?}",
            outcome(&s_ke),
            s_ke.notes
        );
    }

    // --- (2b) Rolled-back root views in `check_contract_state` & `KeyStateMachine` ---
    let consume_c1_vpd = |seed: u64| {
        view_participant_data_of(
            &[(&c1.instance, true)],
            &[],
            Vec::new(),
            Vec::new(),
            exercise_description_with_by_key(
                &ExerciseSpec {
                    contract_id_hex: &c1.contract_id_hex,
                    template_id: &item_tmpl,
                    choice: "Archive",
                    chosen_value: &archive_arg,
                    actors: &[&erin],
                    node_seed: &[5u8; 32],
                    interface_id: None,
                    package_preference: &[],
                },
                false,
            ),
            &Counter(seed).fresh("vpd-consume"),
            false,
        )
    };
    let fetch_c1_vpd = |by_key: bool, rolled_back: bool, seed: u64| {
        let rk = if by_key {
            vec![resolved_entry("k", &[&c1.contract_id_hex])]
        } else {
            Vec::new()
        };
        view_participant_data_of(
            &[(&c1.instance, false)],
            &[],
            Vec::new(),
            rk,
            fetch_description_with_by_key(&c1.contract_id_hex, &[&erin], &item_tmpl, None, by_key),
            &Counter(seed).fresh("vpd-fetch"),
            rolled_back,
        )
    };
    let query_vpd = |stated: &[&StoredContract], rolled_back: bool, seed: u64| {
        let mut inputs: Vec<(&[u8], bool)> = vec![(&c_other.instance, false)];
        let mut ids: Vec<&str> = Vec::new();
        for c in stated {
            inputs.push((&c.instance, false));
            ids.push(&c.contract_id_hex);
        }
        view_participant_data_of(
            &inputs,
            &[],
            Vec::new(),
            vec![resolved_entry("k", &ids)],
            exercise_description_with_by_key(
                &ExerciseSpec {
                    contract_id_hex: &c_other.contract_id_hex,
                    template_id: &item_tmpl,
                    choice: "QueryN",
                    chosen_value: &query_arg(10, "k"),
                    actors: &[&erin],
                    node_seed: &[6u8; 32],
                    interface_id: None,
                    package_preference: &[],
                },
                false,
            ),
            &Counter(seed).fresh("vpd-query"),
            rolled_back,
        )
    };

    // 4a. [consume c1, rollback(fetch c1)] -> UsedAfterArchive!
    let s_rb_after_archive = step_custom_roots(
        &mut open_rt(),
        vec![consume_c1_vpd(320), fetch_c1_vpd(false, true, 321)],
        REQUEST + 10,
        322,
    );
    assert!(
        malformed_with(&s_rb_after_archive, "UsedAfterArchive"),
        "[consume c1, rollback(fetch c1)] must fail UsedAfterArchive, got {:?} {:?}",
        outcome(&s_rb_after_archive),
        s_rb_after_archive.notes
    );

    // 4b. Positive control: [rollback(fetch c1), consume c1] -> Approve!
    let s_rb_before_archive = step_custom_roots(
        &mut open_rt(),
        vec![fetch_c1_vpd(false, true, 323), consume_c1_vpd(324)],
        REQUEST + 11,
        325,
    );
    assert_eq!(
        outcome(&s_rb_before_archive),
        Outcome::Approve,
        "[rollback(fetch c1), consume c1] must approve: {:?}",
        s_rb_before_archive.notes
    );

    // 5a. [consume c1, rollback(query key returning [c1])] -> Malformed!
    let s_rb_query_archived = step_custom_roots(
        &mut open_rt(),
        vec![consume_c1_vpd(330), query_vpd(&[&c1], true, 331)],
        REQUEST + 12,
        332,
    );
    assert!(
        malformed_with(
            &s_rb_query_archived,
            "LOCAL_VERDICT_FAILED_MODEL_CONFORMANCE_CHECK"
        ),
        "[consume c1, rollback(QueryN returning [c1])] must fail conformance, got {:?} {:?}",
        outcome(&s_rb_query_archived),
        s_rb_query_archived.notes
    );

    // 5b. [fetch c1, rollback(exhaustive QueryN omitting c1)] -> KeyStateMachine rejects with InconsistentContractKey!
    let s_rb_key_omit = step_custom_roots(
        &mut open_rt(),
        vec![fetch_c1_vpd(false, false, 333), query_vpd(&[], true, 334)],
        REQUEST + 13,
        335,
    );
    assert!(
        malformed_with(&s_rb_key_omit, "InconsistentContractKey"),
        "[fetch c1, rollback(empty exhaustive QueryN)] must fail InconsistentContractKey, got {:?} {:?}",
        outcome(&s_rb_key_omit),
        s_rb_key_omit.notes
    );

    // 5c. [QueryN returning [c2, c1], rollback(Fetch c1 by_key=true)] -> KeyStateMachine rejects with InconsistentContractKey!
    let s_rb_fetch_bk = step_custom_roots(
        &mut open_rt(),
        vec![
            query_vpd(&[&c2, &c1], false, 336),
            fetch_c1_vpd(true, true, 337),
        ],
        REQUEST + 14,
        338,
    );
    assert!(
        malformed_with(&s_rb_fetch_bk, "InconsistentContractKey"),
        "[QueryN [c2,c1], rollback(Fetch c1 by_key=true)] must fail InconsistentContractKey, got {:?} {:?}",
        outcome(&s_rb_fetch_bk),
        s_rb_fetch_bk.notes
    );

    // 5d. Positive control: [consume c1, rollback(QueryN returning [c2])] -> Approve!
    let s_rb_query_ok = step_custom_roots(
        &mut open_rt(),
        vec![consume_c1_vpd(339), query_vpd(&[&c2], true, 340)],
        REQUEST + 15,
        341,
    );
    assert_eq!(
        outcome(&s_rb_query_ok),
        Outcome::Approve,
        "[consume c1, rollback(QueryN returning [c2])] must approve: {:?}",
        s_rb_query_ok.notes
    );

    // --- (2c) Caught `try` body (`Lookup:Driver.Try` in `lookup-view.dar`) ---
    {
        let ldar = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../contracts/fixtures/lookup/target/lookup-view.dar");
        let lworld = World::open(&ldar).unwrap();
        let lpkg = lworld.main_package_id().to_string();
        let lme = ParticipantIdentity::generate("u21-try");
        let lhost = Peer {
            member: lme.member(),
            encryption_spki: lme.encryption_spki().to_vec(),
            fingerprint: lme.encryption_fingerprint(),
        };
        let alice = lme.party_id("alice");
        let lctx = Context {
            identity: &lme,
            synchronizer: SYNC,
            mediator_group: 0,
            user_id: "u21-try",
        };
        let held_built = build_create(
            &lctx,
            &Create {
                package_name: "lookup-view",
                package_id: &lpkg,
                module: vec!["Lookup".into()],
                name: vec!["Held".into()],
                arg: LfValue::Record(vec![
                    LfValue::Party(alice.clone()),
                    LfValue::Party(alice.clone()),
                ]),
                hash_arg: HashValue::Record {
                    module: vec!["Lookup".into()],
                    name: vec!["Held".into()],
                    fields: vec![
                        ("r".into(), HashValue::Party(alice.clone())),
                        ("a".into(), HashValue::Party(alice.clone())),
                    ],
                },
                signatories: vec![alice.clone()],
                stakeholders: vec![alice.clone()],
                hosts: vec![lhost.clone()],
                command_id: "create-held".into(),
                key: None,
            },
            NOW,
            &mut Counter(350),
        )
        .unwrap();
        let held = StoredContract {
            contract_id_hex: held_built.contract_id_hex,
            instance: held_built.instance,
            package_id: lpkg.clone(),
            module: vec!["Lookup".into()],
            name: vec!["Held".into()],
            signatories: vec![alice.clone()],
            stakeholders: vec![alice.clone()],
        };
        let driver_built = build_create(
            &lctx,
            &Create {
                package_name: "lookup-view",
                package_id: &lpkg,
                module: vec!["Lookup".into()],
                name: vec!["Driver".into()],
                arg: LfValue::Record(vec![LfValue::Party(alice.clone())]),
                hash_arg: HashValue::Record {
                    module: vec!["Lookup".into()],
                    name: vec!["Driver".into()],
                    fields: vec![("a".into(), HashValue::Party(alice.clone()))],
                },
                signatories: vec![alice.clone()],
                stakeholders: vec![alice.clone()],
                hosts: vec![lhost.clone()],
                command_id: "create-driver".into(),
                key: None,
            },
            NOW,
            &mut Counter(351),
        )
        .unwrap();
        let driver = StoredContract {
            contract_id_hex: driver_built.contract_id_hex,
            instance: driver_built.instance,
            package_id: lpkg,
            module: vec!["Lookup".into()],
            name: vec!["Driver".into()],
            signatories: vec![alice.clone()],
            stakeholders: vec![alice.clone()],
        };
        let open_try_rt = || {
            let config = Config {
                member: lme.member(),
                encryption_fingerprint: lme.encryption_fingerprint(),
                encryption_secret: *lme.encryption_secret(),
                hosted_parties: vec![alice.clone(), lme.uid()],
                timeouts: Timeouts::default(),
                submitter_keys: vec![raw_key(&lme)],
                mediator_keys: vec![],
                peer_encryption_keys: Default::default(),
                physical_synchronizer_id: SYNC.into(),
                follow_topology: false,
                topology_change_delay_micros: 250_000,
            };
            let mut rt = Runtime::open(config, Engine::load(&ldar).unwrap(), None, 0).unwrap();
            for (idx, (c, tmpl)) in [(&held, "Lookup:Held"), (&driver, "Lookup:Driver")]
                .iter()
                .enumerate()
            {
                let req = REQUEST - 50 + idx as i64;
                rt.ledger
                    .begin(
                        req,
                        canton_participant::view_acs::Effects {
                            consumes: Vec::new(),
                            creates: vec![(c.contract_id_hex.clone(), (*tmpl).into())],
                            instances: vec![c.instance.clone()],
                            remote_events: Vec::new(),
                        },
                    )
                    .unwrap();
                assert!(rt.ledger.resolve(req, true).unwrap());
            }
            rt
        };
        let run_try_tx = |rt: &mut Runtime, req_ts: i64, consume_first: bool| {
            let tx = Transaction {
                nodes: vec![
                    Action::Exercise {
                        contract: held.clone(),
                        choice: "Archive".into(),
                        interface_id: None,
                        consuming: true,
                        actors: vec![alice.clone()],
                        choice_observers: Vec::new(),
                        argument: Some(LfValue::Record(vec![])),
                        children: vec![],
                    },
                    Action::Exercise {
                        contract: driver.clone(),
                        choice: "Try".into(),
                        interface_id: None,
                        consuming: false,
                        actors: vec![alice.clone()],
                        choice_observers: Vec::new(),
                        argument: Some(LfValue::Record(vec![LfValue::ContractId(
                            held.contract_id_hex.clone(),
                        )])),
                        children: vec![2],
                    },
                    Action::Rollback { children: vec![3] },
                    Action::Fetch {
                        contract: held.clone(),
                        actors: vec![alice.clone()],
                        interface_id: None,
                    },
                ],
                roots: if consume_first {
                    vec![0, 1]
                } else {
                    vec![1, 0]
                },
                keys: Vec::new(),
                temp_ids: Default::default(),
                package_preference: Default::default(),
                ledger_time: None,
            };
            let member = lme.member();
            let built = build_transaction(
                &lctx,
                &tx,
                std::slice::from_ref(&lhost),
                &|_: &str| [member.clone()].into(),
                std::slice::from_ref(&alice),
                &format!("try-{req_ts}"),
                NOW,
                None,
                &mut Counter(360 + (req_ts % 100) as u64),
            )
            .expect("build Driver.Try tx");
            let envelopes: Vec<Addressed> = built
                .envelopes
                .into_iter()
                .filter(|(to, _)| to.contains(&member))
                .collect();
            rt.step(&delivery(envelopes, req_ts)).unwrap()
        };
        // Negative: [Archive(held), Driver.Try(try { fetch held; throw Undo })] -> UsedAfterArchive!
        let s_try_bad = run_try_tx(&mut open_try_rt(), REQUEST + 16, true);
        assert!(
            malformed_with(&s_try_bad, "UsedAfterArchive"),
            "[consume held, Driver.Try(fetch held)] must fail UsedAfterArchive, got {:?} {:?}",
            outcome(&s_try_bad),
            s_try_bad.notes
        );
        // Positive control: [Driver.Try(try { fetch held; throw Undo }), Archive(held)] -> Approve!
        let s_try_ok = run_try_tx(&mut open_try_rt(), REQUEST + 17, false);
        assert_eq!(
            outcome(&s_try_ok),
            Outcome::Approve,
            "[Driver.Try(fetch held), consume held] must approve: {:?}",
            s_try_ok.notes
        );
    }

    // --- (2c-keyed) Caught `try` body executing `queryNByKey` / `fetchByKey` end-to-end through `Runtime::step` ---
    {
        use lf_archive::proto::daml_lf_2::{
            self, builtin_lit, def_data_type, expr, r#type, BuiltinCon, BuiltinType, DefDataType,
            DefTemplate, Expr, FieldWithType, InternedDottedName, Module, ModuleId, Package,
            PackageMetadata, SelfOrImportedPackageId, TemplateChoice, Type, TypeConId, Unit,
            VarWithType,
        };
        use std::collections::HashMap;

        let (mut strs, mut dns) = (Vec::<String>::new(), Vec::<InternedDottedName>::new());
        let mut s = |t: &str| -> i32 {
            strs.iter().position(|x| x == t).unwrap_or_else(|| {
                strs.push(t.into());
                strs.len() - 1
            }) as i32
        };
        let mut dn = |t: &str| -> i32 {
            let segs: Vec<i32> = t.split('.').map(&mut s).collect();
            dns.iter()
                .position(|d| d.segments_interned_str == segs)
                .unwrap_or_else(|| {
                    dns.push(InternedDottedName {
                        segments_interned_str: segs,
                    });
                    dns.len() - 1
                }) as i32
        };
        let ex = |sum: expr::Sum| Expr {
            sum: Some(sum),
            ..Default::default()
        };
        let upd = |sum: daml_lf_2::update::Sum| {
            ex(expr::Sum::Update(Box::new(daml_lf_2::Update {
                sum: Some(sum),
            })))
        };
        let tcon = |m: i32, n: i32| TypeConId {
            module: Some(ModuleId {
                package_id: Some(SelfOrImportedPackageId {
                    sum: Some(daml_lf_2::self_or_imported_package_id::Sum::SelfPackageId(
                        Unit {},
                    )),
                }),
                module_name_interned_dname: m,
            }),
            name_interned_dname: n,
        };
        let (m_dn, item_dn, err_dn, pkg_name_s, pkg_ver_s) = (
            dn("M"),
            dn("Item"),
            dn("Boom"),
            s("try-key-pkg"),
            s("0.0.1"),
        );
        let (this_s, owner_s, tag_s, arg_s, self_s, key_s, ex_s, r_s) = (
            s("this"),
            s("owner"),
            s("tag"),
            s("arg"),
            s("self"),
            s("key"),
            s("ex"),
            s("r"),
        );
        let (arch_s, try_q_s, try_f_s) = (s("Archive"), s("TryQuery"), s("TryFetchByKey"));
        let item_tc = tcon(m_dn, item_dn);
        let err_ty = Type {
            sum: Some(r#type::Sum::Con(r#type::Con {
                tycon: Some(tcon(m_dn, err_dn)),
                args: vec![],
            })),
        };
        let party_ty = Type {
            sum: Some(r#type::Sum::Builtin(r#type::Builtin {
                builtin: BuiltinType::Party as i32,
                args: vec![],
            })),
        };
        let text_ty = Type {
            sum: Some(r#type::Sum::Builtin(r#type::Builtin {
                builtin: BuiltinType::Text as i32,
                args: vec![],
            })),
        };
        let unit_ty = Type {
            sum: Some(r#type::Sum::Builtin(r#type::Builtin {
                builtin: BuiltinType::Unit as i32,
                args: vec![],
            })),
        };
        let owner_e = ex(expr::Sum::RecProj(Box::new(expr::RecProj {
            tycon: None,
            field_interned_str: owner_s,
            record: Some(Box::new(ex(expr::Sum::VarInternedStr(this_s)))),
        })));
        let list1 = |v: Expr| {
            ex(expr::Sum::Cons(Box::new(expr::Cons {
                r#type: None,
                front: vec![v],
                tail: Some(Box::new(ex(expr::Sum::Nil(expr::Nil { r#type: None })))),
            })))
        };
        let unit_e = ex(expr::Sum::BuiltinCon(BuiltinCon::ConUnit as i32));
        let app1 = |f: Expr, a: Expr| {
            ex(expr::Sum::App(Box::new(expr::App {
                fun: Some(Box::new(f)),
                args: vec![a],
            })))
        };
        let wrap_try = |op: Expr| {
            let body = upd(daml_lf_2::update::Sum::Block(Box::new(daml_lf_2::Block {
                bindings: vec![daml_lf_2::Binding {
                    binder: Some(VarWithType {
                        var_interned_str: r_s,
                        r#type: None,
                    }),
                    bound: Some(op),
                }],
                body: Some(Box::new(ex(expr::Sum::Throw(Box::new(expr::Throw {
                    return_type: None,
                    exception_type: Some(err_ty.clone()),
                    exception_expr: Some(Box::new(unit_e.clone())),
                }))))),
            })));
            upd(daml_lf_2::update::Sum::TryCatch(Box::new(
                daml_lf_2::update::TryCatch {
                    return_type: None,
                    try_expr: Some(Box::new(body)),
                    var_interned_str: ex_s,
                    catch_expr: Some(Box::new(ex(expr::Sum::OptionalSome(Box::new(
                        expr::OptionalSome {
                            r#type: None,
                            value: Some(Box::new(upd(daml_lf_2::update::Sum::Pure(Box::new(
                                daml_lf_2::Pure {
                                    r#type: None,
                                    expr: Some(Box::new(unit_e.clone())),
                                },
                            ))))),
                        },
                    ))))),
                },
            )))
        };
        let try_query_op = app1(
            app1(
                upd(daml_lf_2::update::Sum::QueryNByKey(
                    daml_lf_2::update::QueryNByKey {
                        template: Some(item_tc),
                    },
                )),
                ex(expr::Sum::BuiltinLit(daml_lf_2::BuiltinLit {
                    sum: Some(builtin_lit::Sum::Int64(10)),
                })),
            ),
            owner_e.clone(),
        );
        let try_fetch_op = app1(
            upd(daml_lf_2::update::Sum::FetchByKey(
                daml_lf_2::update::RetrieveByKey {
                    template: Some(item_tc),
                },
            )),
            owner_e.clone(),
        );
        let mk_choice = |name_s: i32, consuming: bool, body: Expr| TemplateChoice {
            name_interned_str: name_s,
            consuming,
            controllers: Some(list1(owner_e.clone())),
            arg_binder: Some(VarWithType {
                var_interned_str: arg_s,
                r#type: Some(unit_ty.clone()),
            }),
            ret_type: Some(unit_ty.clone()),
            self_binder_interned_str: self_s,
            update: Some(body),
            ..Default::default()
        };
        let tmpl = DefTemplate {
            tycon_interned_dname: item_dn,
            param_interned_str: this_s,
            precond: Some(ex(expr::Sum::BuiltinCon(BuiltinCon::ConTrue as i32))),
            signatories: Some(list1(owner_e.clone())),
            observers: Some(ex(expr::Sum::Nil(expr::Nil { r#type: None }))),
            choices: vec![
                mk_choice(
                    arch_s,
                    true,
                    upd(daml_lf_2::update::Sum::Pure(Box::new(daml_lf_2::Pure {
                        r#type: None,
                        expr: Some(Box::new(unit_e.clone())),
                    }))),
                ),
                mk_choice(try_q_s, false, wrap_try(try_query_op)),
                mk_choice(try_f_s, false, wrap_try(try_fetch_op)),
            ],
            key: Some(daml_lf_2::def_template::DefKey {
                r#type: Some(party_ty.clone()),
                key_expr: Some(owner_e),
                maintainers: Some(ex(expr::Sum::Abs(Box::new(expr::Abs {
                    param: vec![VarWithType {
                        var_interned_str: key_s,
                        r#type: Some(party_ty.clone()),
                    }],
                    body: Some(Box::new(list1(ex(expr::Sum::VarInternedStr(key_s))))),
                })))),
            }),
            ..Default::default()
        };
        let item_data = DefDataType {
            name_interned_dname: item_dn,
            data_cons: Some(def_data_type::DataCons::Record(def_data_type::Fields {
                fields: vec![
                    FieldWithType {
                        field_interned_str: owner_s,
                        r#type: Some(party_ty),
                    },
                    FieldWithType {
                        field_interned_str: tag_s,
                        r#type: Some(text_ty),
                    },
                ],
            })),
            ..Default::default()
        };
        let spkg = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let loaded = lf_archive::LoadedDar {
            archive: lf_archive::DarArchive {
                main_dalf_name: "try-key-pkg.dalf".into(),
                main_package_id: spkg.into(),
                lf_version: "2.3".into(),
                package_name: Some("try-key-pkg".into()),
                package_version: Some("0.0.1".into()),
                manifest_name: Some("try-key-pkg".into()),
                manifest_version: Some("0.0.1".into()),
                dalfs: vec![],
                modules: vec!["M".into()],
                module_surfaces: vec![],
            },
            packages: HashMap::from([(
                spkg.into(),
                Package {
                    modules: vec![Module {
                        name_interned_dname: m_dn,
                        data_types: vec![item_data],
                        templates: vec![tmpl],
                        ..Default::default()
                    }],
                    interned_strings: strs,
                    interned_dotted_names: dns,
                    metadata: Some(PackageMetadata {
                        name_interned_str: pkg_name_s,
                        version_interned_str: pkg_ver_s,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )]),
            package_versions: HashMap::from([(spkg.into(), "2.3".into())]),
            manifest_dalfs: vec!["try-key-pkg.dalf".into()],
        };
        let make_synth_item = |owner: &str, tag: &str, seed: u64| -> StoredContract {
            let built = build_create(
                &ctx,
                &Create {
                    package_name: "try-key-pkg",
                    package_id: spkg,
                    module: vec!["M".into()],
                    name: vec!["Item".into()],
                    arg: LfValue::Record(vec![
                        LfValue::Party(owner.into()),
                        LfValue::Text(tag.into()),
                    ]),
                    hash_arg: HashValue::Record {
                        module: vec!["M".into()],
                        name: vec!["Item".into()],
                        fields: vec![
                            ("owner".into(), HashValue::Party(owner.into())),
                            ("tag".into(), HashValue::Text(tag.into())),
                        ],
                    },
                    signatories: vec![owner.into()],
                    stakeholders: vec![owner.into()],
                    hosts: vec![host.clone()],
                    command_id: format!("synth-{tag}"),
                    key: Some(NewKey {
                        value: LfValue::Party(owner.into()),
                        hash_value: HashValue::Party(owner.into()),
                        maintainers: vec![owner.into()],
                    }),
                },
                NOW,
                &mut Counter(seed),
            )
            .unwrap();
            StoredContract {
                contract_id_hex: built.contract_id_hex,
                instance: built.instance,
                package_id: spkg.into(),
                module: vec!["M".into()],
                name: vec!["Item".into()],
                signatories: vec![owner.into()],
                stakeholders: vec![owner.into()],
            }
        };
        let sc1 = make_synth_item(&erin, "a", 370);
        let sc2 = make_synth_item(&erin, "b", 371);
        let synth_tmpl = format!("{spkg}:M:Item");
        let synth_unit_arg = Versioned {
            version: "2".into(),
            payload: LfValue::Unit.encode(),
        }
        .encode_to_vec();
        let synth_rk = |ids: &[&str]| {
            let key_hash = lf_contract_key_hash(
                "try-key-pkg",
                &["M".into()],
                &["Item".into()],
                &HashValue::Party(erin.clone()),
            );
            KeyResolutionWithMaintainers {
                key: Some(GlobalKey {
                    template_id: Identifier {
                        package_id: spkg.into(),
                        module_name: vec!["M".into()],
                        name: vec!["Item".into()],
                    }
                    .encode_to_vec(),
                    key: Versioned {
                        version: "2".into(),
                        payload: LfValue::Party(erin.clone()).encode(),
                    }
                    .encode_to_vec(),
                    package_name: "try-key-pkg".into(),
                    hash: key_hash.to_vec(),
                }),
                maintainers: vec![erin.clone()],
                contract_ids: ids.iter().map(|s| (*s).to_string()).collect(),
            }
        };
        let open_synth_rt = || {
            let mut eng = Engine::empty();
            eng.add_loaded_dar(&loaded);
            let config = Config {
                member: me.member(),
                encryption_fingerprint: me.encryption_fingerprint(),
                encryption_secret: *me.encryption_secret(),
                hosted_parties: vec![erin.clone(), me_uid.clone()],
                timeouts: Timeouts::default(),
                submitter_keys: vec![raw_key(&me)],
                mediator_keys: vec![],
                peer_encryption_keys: Default::default(),
                physical_synchronizer_id: SYNC.into(),
                follow_topology: false,
                topology_change_delay_micros: 250_000,
            };
            let mut rt = Runtime::open(config, eng, None, 0).unwrap();
            for (idx, c) in [&sc1, &sc2].iter().enumerate() {
                let req = REQUEST - 30 + idx as i64;
                rt.ledger
                    .begin(
                        req,
                        canton_participant::view_acs::Effects {
                            consumes: Vec::new(),
                            creates: vec![(c.contract_id_hex.clone(), "M:Item".into())],
                            instances: vec![c.instance.clone()],
                            remote_events: Vec::new(),
                        },
                    )
                    .unwrap();
                assert!(rt.ledger.resolve(req, true).unwrap());
            }
            rt
        };
        let mk_synth_vpd = |target: &StoredContract,
                            choice: &str,
                            consuming: bool,
                            extra_inputs: &[&StoredContract],
                            rk: Vec<KeyResolutionWithMaintainers>,
                            seed: u64| {
            let mut inputs: Vec<(&[u8], bool)> = vec![(&target.instance, consuming)];
            for extra in extra_inputs {
                inputs.push((&extra.instance, false));
            }
            view_participant_data_of(
                &inputs,
                &[],
                Vec::new(),
                rk,
                exercise_description_with_by_key(
                    &ExerciseSpec {
                        contract_id_hex: &target.contract_id_hex,
                        template_id: &synth_tmpl,
                        choice,
                        chosen_value: &synth_unit_arg,
                        actors: &[&erin],
                        node_seed: &[9u8; 32],
                        interface_id: None,
                        package_preference: &[],
                    },
                    false,
                ),
                &Counter(seed).fresh("vpd-synth"),
                false,
            )
        };
        // Negative 1: [Fetch(sc1), Exercise(sc2, TryQuery returning [sc2] omitting sc1)] -> KeyStateMachine catches caught `try` QueryNByKey!
        let fetch_sc1_vpd = view_participant_data_of(
            &[(&sc1.instance, false)],
            &[],
            Vec::new(),
            Vec::new(),
            fetch_description_with_by_key(&sc1.contract_id_hex, &[&erin], &synth_tmpl, None, false),
            &Counter(380).fresh("vpd-fsc1"),
            false,
        );
        let try_q_omit_sc1 = mk_synth_vpd(
            &sc2,
            "TryQuery",
            false,
            &[],
            vec![synth_rk(&[&sc2.contract_id_hex])],
            381,
        );
        let s_try_q_bad = step_custom_roots(
            &mut open_synth_rt(),
            vec![fetch_sc1_vpd, try_q_omit_sc1],
            REQUEST + 18,
            382,
        );
        assert!(
            malformed_with(&s_try_q_bad, "InconsistentContractKey"),
            "caught try QueryNByKey omitting active sc1 must fail InconsistentContractKey, got {:?} {:?}",
            outcome(&s_try_q_bad),
            s_try_q_bad.notes
        );
        // Negative 2: [TryQuery returning [sc2, sc1], TryFetchByKey returning [sc1] (non-head)] -> KeyStateMachine catches caught `try` FetchByKey!
        let try_q_both = mk_synth_vpd(
            &sc2,
            "TryQuery",
            false,
            &[&sc1],
            vec![synth_rk(&[&sc2.contract_id_hex, &sc1.contract_id_hex])],
            383,
        );
        let try_f_non_head = mk_synth_vpd(
            &sc1,
            "TryFetchByKey",
            false,
            &[],
            vec![synth_rk(&[&sc1.contract_id_hex])],
            384,
        );
        let s_try_f_bad = step_custom_roots(
            &mut open_synth_rt(),
            vec![try_q_both, try_f_non_head],
            REQUEST + 19,
            385,
        );
        assert!(
            malformed_with(&s_try_f_bad, "InconsistentContractKey"),
            "caught try FetchByKey resolving to non-head sc1 must fail InconsistentContractKey, got {:?} {:?}",
            outcome(&s_try_f_bad),
            s_try_f_bad.notes
        );
        // Positive control: [Archive(sc1), TryQuery returning [sc2]] -> Approve!
        let arch_sc1 = mk_synth_vpd(&sc1, "Archive", true, &[], Vec::new(), 386);
        let try_q_sc2 = mk_synth_vpd(
            &sc2,
            "TryQuery",
            false,
            &[],
            vec![synth_rk(&[&sc2.contract_id_hex])],
            387,
        );
        let s_try_q_ok = step_custom_roots(
            &mut open_synth_rt(),
            vec![arch_sc1, try_q_sc2],
            REQUEST + 20,
            388,
        );
        assert_eq!(
            outcome(&s_try_q_ok),
            Outcome::Approve,
            "[Archive(sc1), caught try QueryNByKey returning [sc2]] must approve: {:?}",
            s_try_q_ok.notes
        );
    }
}

/// U-21-R3-F1 & U-21-R3-F2 end-to-end security regression tests through `Runtime::step`:
/// - F1: Forged `GlobalKey.package_name` + matching forged hash on empty `resolved_keys` MUST fail
///   `KeyDiffers` instead of bypassing `KeyStateMachine`.
/// - F2: Effectful rolled-back views (`rolled_back=true` Create, `rolled_back=true` consuming Exercise,
///   and `[Root 0: rolled_back=true Archive(c1), Root 1: QueryN(10, "k")->[]]`) MUST fail `RolledBackEffect`,
///   while non-effectful rolled-back Fetch/Query views continue to `Approve`.
#[test]
fn u21_r3_forged_package_name_and_rolled_back_effects_rejected() {
    use canton_participant::confirmation_wire::root_hash_message_of_type;
    use canton_participant::contract_id::{lf_contract_key_hash, HashValue};
    use canton_participant::contract_wire::LfValue;
    use canton_participant::merkle_wire::{
        common_metadata, create_description, exercise_description_with_by_key,
        fetch_description_with_by_key, gen_transaction_tree, merkle_seq, participant_metadata,
        submitter_metadata, view_common_data, view_node, view_participant_data_of, ExerciseSpec,
        LeafNode, QuorumSpec, Seq, SubmitterInfo, Tree,
    };
    use canton_participant::submit::NewKey;
    use canton_participant::view_message::{encrypted_view_message_of_type, light_view_tree};
    use canton_proto::com::digitalasset::canton::protocol::v30::ViewType;
    use canton_proto::com::digitalasset::canton::protocol::v31::{
        view_participant_data::KeyResolutionWithMaintainers, GlobalKey,
    };
    use canton_proto::com::digitalasset::daml::lf::{transaction::Versioned, value::Identifier};
    use prost::Message;

    let qdar = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../contracts/fixtures/querynkey/target/querynkey-view.dar");
    let qworld = World::open(&qdar).unwrap();
    let qpkg = qworld.main_package_id().to_string();
    let me = ParticipantIdentity::generate("u21-r3");
    let erin = me.party_id("erin");
    let me_uid = me.uid();
    let ctx = Context {
        identity: &me,
        synchronizer: SYNC,
        mediator_group: 0,
        user_id: "u21-r3",
    };
    let host = Peer {
        member: me.member(),
        encryption_spki: me.encryption_spki().to_vec(),
        fingerprint: me.encryption_fingerprint(),
    };
    let make_item = |label: &str, note: &str, seed: u64| -> StoredContract {
        let key_val = LfValue::Record(vec![
            LfValue::Party(erin.clone()),
            LfValue::Text(label.into()),
        ]);
        let key_hash_val = HashValue::Record {
            module: vec!["DA".into(), "Types".into()],
            name: vec!["Tuple2".into()],
            fields: vec![
                ("_1".into(), HashValue::Party(erin.clone())),
                ("_2".into(), HashValue::Text(label.into())),
            ],
        };
        let built = build_create(
            &ctx,
            &Create {
                package_name: "querynkey-view",
                package_id: &qpkg,
                module: vec!["QueryN".into()],
                name: vec!["Item".into()],
                arg: LfValue::Record(vec![
                    LfValue::Party(erin.clone()),
                    LfValue::Text(label.into()),
                    LfValue::Text(note.into()),
                ]),
                hash_arg: HashValue::Record {
                    module: vec!["QueryN".into()],
                    name: vec!["Item".into()],
                    fields: vec![
                        ("owner".into(), HashValue::Party(erin.clone())),
                        ("label".into(), HashValue::Text(label.into())),
                        ("note".into(), HashValue::Text(note.into())),
                    ],
                },
                signatories: vec![erin.clone()],
                stakeholders: vec![erin.clone()],
                hosts: vec![host.clone()],
                command_id: format!("r3-create-{label}-{note}"),
                key: Some(NewKey {
                    value: key_val,
                    hash_value: key_hash_val,
                    maintainers: vec![erin.clone()],
                }),
            },
            NOW,
            &mut Counter(seed),
        )
        .expect("build Item create");
        StoredContract {
            contract_id_hex: built.contract_id_hex,
            instance: built.instance,
            package_id: qpkg.clone(),
            module: vec!["QueryN".into()],
            name: vec!["Item".into()],
            signatories: vec![erin.clone()],
            stakeholders: vec![erin.clone()],
        }
    };
    let c1 = make_item("k", "a", 401);
    let c_other = make_item("other", "x", 402);

    let open_rt = || {
        let config = Config {
            member: me.member(),
            encryption_fingerprint: me.encryption_fingerprint(),
            encryption_secret: *me.encryption_secret(),
            hosted_parties: vec![erin.clone(), me_uid.clone()],
            timeouts: Timeouts::default(),
            submitter_keys: vec![raw_key(&me)],
            mediator_keys: vec![],
            peer_encryption_keys: Default::default(),
            physical_synchronizer_id: SYNC.into(),
            follow_topology: false,
            topology_change_delay_micros: 250_000,
        };
        let mut rt = Runtime::open(config, Engine::load(&qdar).unwrap(), None, 0).unwrap();
        for (idx, c) in [&c1, &c_other].iter().enumerate() {
            let req = REQUEST - 100 + idx as i64;
            rt.ledger
                .begin(
                    req,
                    canton_participant::view_acs::Effects {
                        consumes: Vec::new(),
                        creates: vec![(c.contract_id_hex.clone(), "QueryN:Item".into())],
                        instances: vec![c.instance.clone()],
                        remote_events: Vec::new(),
                    },
                )
                .unwrap();
            assert!(rt.ledger.resolve(req, true).unwrap());
        }
        rt
    };

    let step_roots = |rt: &mut Runtime, vpds: Vec<LeafNode>, req_ts: i64, seed: u64| {
        let mut rng = Counter(seed);
        let submitter = submitter_metadata(
            &SubmitterInfo {
                act_as: vec![&erin],
                user_id: "u21-r3",
                command_id: &format!("r3-{req_ts}"),
                submitting_participant_uid: &me_uid,
                submission_id: None,
                dedup_duration: (60, 0),
                max_sequencing_time_micros: NOW + 60_000_000,
            },
            &rng.fresh("sub"),
        );
        let common = common_metadata(
            SYNC,
            0,
            &rng.fresh("com"),
            &format!("00000000-0000-4000-8000-{req_ts:012x}"),
        );
        let participant = participant_metadata(NOW, NOW, None, &rng.fresh("pm"));
        let mut informees = vec![erin.as_str(), me_uid.as_str()];
        informees.sort();
        let quorum = QuorumSpec {
            confirmers: informees.iter().map(|p| (*p, 1)).collect(),
            threshold: informees.len() as i32,
        };
        let vnodes: Vec<Tree> = vpds
            .iter()
            .map(|vpd| {
                let vcd =
                    view_common_data(&informees, std::slice::from_ref(&quorum), &rng.fresh("vcd"));
                view_node(&Tree::leaf(&vcd), &Tree::leaf(vpd), &Seq::default())
            })
            .collect();
        let full_root_views = merkle_seq(&vnodes);
        let full_tree = gen_transaction_tree(
            &Tree::leaf(&submitter),
            &Tree::leaf(&common),
            &Tree::leaf(&participant),
            &full_root_views,
        );
        let sig = me.signing_key.sign_bytes(&full_tree.root_hash);
        let mut envelopes: Vec<Addressed> = Vec::new();
        for (idx, vn) in vnodes.iter().enumerate() {
            let masked: Vec<Tree> = vnodes
                .iter()
                .enumerate()
                .map(|(j, other)| {
                    if j == idx {
                        other.clone()
                    } else {
                        Tree::blinded(other.hash.clone())
                    }
                })
                .collect();
            let light_tree = gen_transaction_tree(
                &Tree::leaf(&submitter),
                &Tree::leaf(&common),
                &Tree::leaf(&participant),
                &merkle_seq(&masked),
            );
            assert_eq!(light_tree.root_hash, full_tree.root_hash);
            let enc = encrypted_view_message_of_type(
                ViewType::Transaction,
                &light_view_tree(&light_tree),
                &vn.hash,
                &rng.fresh("rnd")[..16].try_into().unwrap(),
                &rng.fresh("iv")[..12].try_into().unwrap(),
                &[canton_participant::view_message::Recipient {
                    encryption_spki: me.encryption_spki(),
                    fingerprint: &me.encryption_fingerprint(),
                    ecies_iv: rng.fresh("eiv")[..16].try_into().unwrap(),
                    ecies_ephemeral_scalar: rng.fresh("eeph"),
                }],
                SYNC,
                Some(sig.clone()),
            );
            envelopes.push((vec![me.member()], enc));
        }
        let rhm = root_hash_message_of_type(ViewType::Transaction, &full_tree.root_hash, SYNC, NOW);
        envelopes.push((vec![me.member(), "MGR::0".into()], rhm));
        rt.step(&delivery(envelopes, req_ts)).unwrap()
    };

    let item_tmpl = format!("{qpkg}:QueryN:Item");
    let query_arg = Versioned {
        version: "2".into(),
        payload: LfValue::Record(vec![LfValue::Int64(10), LfValue::Text("k".into())]).encode(),
    }
    .encode_to_vec();
    let archive_arg = Versioned {
        version: "2".into(),
        payload: LfValue::Record(vec![]).encode(),
    }
    .encode_to_vec();

    let resolved_entry_with_pkg = |pkg_name: &str, ids: &[&str]| {
        let key_val = LfValue::Record(vec![
            LfValue::Party(erin.clone()),
            LfValue::Text("k".into()),
        ]);
        let key_hash = lf_contract_key_hash(
            pkg_name,
            &["QueryN".into()],
            &["Item".into()],
            &HashValue::Record {
                module: vec!["DA".into(), "Types".into()],
                name: vec!["Tuple2".into()],
                fields: vec![
                    ("_1".into(), HashValue::Party(erin.clone())),
                    ("_2".into(), HashValue::Text("k".into())),
                ],
            },
        );
        KeyResolutionWithMaintainers {
            key: Some(GlobalKey {
                template_id: Identifier {
                    package_id: qpkg.clone(),
                    module_name: vec!["QueryN".into()],
                    name: vec!["Item".into()],
                }
                .encode_to_vec(),
                key: Versioned {
                    version: "2".into(),
                    payload: key_val.encode(),
                }
                .encode_to_vec(),
                package_name: pkg_name.into(),
                hash: key_hash.to_vec(),
            }),
            maintainers: vec![erin.clone()],
            contract_ids: ids.iter().map(|s| (*s).to_string()).collect(),
        }
    };

    let fetch_c1_vpd = |rolled_back: bool, seed: u64| {
        view_participant_data_of(
            &[(&c1.instance, false)],
            &[],
            Vec::new(),
            Vec::new(),
            fetch_description_with_by_key(&c1.contract_id_hex, &[&erin], &item_tmpl, None, false),
            &Counter(seed).fresh("vpd-fetch"),
            rolled_back,
        )
    };
    let query_vpd = |pkg_name: &str, stated: &[&StoredContract], rolled_back: bool, seed: u64| {
        let mut inputs: Vec<(&[u8], bool)> = vec![(&c_other.instance, false)];
        let mut ids: Vec<&str> = Vec::new();
        for c in stated {
            inputs.push((&c.instance, false));
            ids.push(&c.contract_id_hex);
        }
        view_participant_data_of(
            &inputs,
            &[],
            Vec::new(),
            vec![resolved_entry_with_pkg(pkg_name, &ids)],
            exercise_description_with_by_key(
                &ExerciseSpec {
                    contract_id_hex: &c_other.contract_id_hex,
                    template_id: &item_tmpl,
                    choice: "QueryN",
                    chosen_value: &query_arg,
                    actors: &[&erin],
                    node_seed: &[6u8; 32],
                    interface_id: None,
                    package_preference: &[],
                },
                false,
            ),
            &Counter(seed).fresh("vpd-query"),
            rolled_back,
        )
    };
    let archive_c1_vpd = |consumed_flag: bool, rolled_back: bool, seed: u64| {
        view_participant_data_of(
            &[(&c1.instance, consumed_flag)],
            &[],
            Vec::new(),
            Vec::new(),
            exercise_description_with_by_key(
                &ExerciseSpec {
                    contract_id_hex: &c1.contract_id_hex,
                    template_id: &item_tmpl,
                    choice: "Archive",
                    chosen_value: &archive_arg,
                    actors: &[&erin],
                    node_seed: &[5u8; 32],
                    interface_id: None,
                    package_preference: &[],
                },
                false,
            ),
            &Counter(seed).fresh("vpd-arch"),
            rolled_back,
        )
    };

    let any_malformed_with = |step: &Step, text: &str| {
        assert_eq!(step.to_send.len(), 1, "one answer: {:?}", step.notes);
        step.to_send[0]
            .decisions
            .iter()
            .any(|d| matches!(&d.outcome, Outcome::Malformed(why) if why.contains(text)))
    };
    let all_approved = |step: &Step| {
        assert_eq!(step.to_send.len(), 1, "one answer: {:?}", step.notes);
        !step.to_send[0].decisions.is_empty()
            && step.to_send[0]
                .decisions
                .iter()
                .all(|d| d.outcome == Outcome::Approve)
    };

    // --- F1: Forged `package_name` + matching forged hash on empty `resolved_keys` -> KeyDiffers ---
    let s_f1_forged = step_roots(
        &mut open_rt(),
        vec![
            fetch_c1_vpd(false, 410),
            query_vpd("forged-pkg", &[], false, 411),
        ],
        REQUEST + 30,
        412,
    );
    assert!(
        any_malformed_with(&s_f1_forged, "KeyDiffers"),
        "forged GlobalKey.package_name on Root 1 must fail KeyDiffers, got {:?} {:?}",
        s_f1_forged.to_send[0].decisions,
        s_f1_forged.notes
    );
    assert!(
        !all_approved(&s_f1_forged),
        "forged GlobalKey.package_name request must not be approved across all views"
    );
    // Single-view forged package_name also fails KeyDiffers directly.
    let s_f1_single = step_roots(
        &mut open_rt(),
        vec![query_vpd("forged-pkg", &[], false, 409)],
        REQUEST + 29,
        408,
    );
    assert!(
        malformed_with(&s_f1_single, "KeyDiffers"),
        "single-view forged GlobalKey.package_name must fail KeyDiffers, got {:?} {:?}",
        outcome(&s_f1_single),
        s_f1_single.notes
    );
    // Contrast: authentic package_name with empty result fails KeyStateMachine (`InconsistentContractKey`).
    let s_f1_empty = step_roots(
        &mut open_rt(),
        vec![
            fetch_c1_vpd(false, 413),
            query_vpd("querynkey-view", &[], false, 414),
        ],
        REQUEST + 31,
        415,
    );
    assert!(
        malformed_with(&s_f1_empty, "InconsistentContractKey"),
        "authentic package_name omitting active c1 must fail InconsistentContractKey, got {:?} {:?}",
        outcome(&s_f1_empty),
        s_f1_empty.notes
    );
    // Positive control: authentic package_name with [c1] -> Approve across all views.
    let s_f1_ok = step_roots(
        &mut open_rt(),
        vec![
            fetch_c1_vpd(false, 416),
            query_vpd("querynkey-view", &[&c1], false, 417),
        ],
        REQUEST + 32,
        418,
    );
    assert!(
        all_approved(&s_f1_ok),
        "authentic package_name with [c1] must approve all views: {:?} {:?}",
        s_f1_ok.to_send[0].decisions,
        s_f1_ok.notes
    );

    // --- F2-a: `rolled_back = true` Create view -> RolledBackEffect ---
    let rb_create_vpd = view_participant_data_of(
        &[],
        &[(&c1.instance, false)],
        Vec::new(),
        Vec::new(),
        create_description(&c1.contract_id_hex, &[1u8; 32]),
        &Counter(420).fresh("vpd-rb-create"),
        true,
    );
    let s_f2_create = step_roots(&mut open_rt(), vec![rb_create_vpd], REQUEST + 33, 421);
    assert!(
        malformed_with(&s_f2_create, "RolledBackEffect"),
        "rolled_back=true Create view must fail RolledBackEffect, got {:?} {:?}",
        outcome(&s_f2_create),
        s_f2_create.notes
    );

    // --- F2-b: `rolled_back = true` consuming Exercise (`Archive(c1)`) -> RolledBackEffect ---
    for (idx, consumed_flag) in [true, false].iter().enumerate() {
        let s_f2_ex = step_roots(
            &mut open_rt(),
            vec![archive_c1_vpd(*consumed_flag, true, 422 + idx as u64)],
            REQUEST + 34 + idx as i64,
            425 + idx as u64,
        );
        assert!(
            malformed_with(&s_f2_ex, "RolledBackEffect"),
            "rolled_back=true Archive(c1) (consumed={consumed_flag}) must fail RolledBackEffect, got {:?} {:?}",
            outcome(&s_f2_ex),
            s_f2_ex.notes
        );
    }

    // --- F2-c: Exact U-21-R3-F2 bypass `[Root 0: rolled_back=true Archive(c1), Root 1: QueryN(10,"k")->[]]` ---
    let s_f2_attack = step_roots(
        &mut open_rt(),
        vec![
            archive_c1_vpd(true, true, 430),
            query_vpd("querynkey-view", &[], false, 431),
        ],
        REQUEST + 36,
        432,
    );
    assert!(
        any_malformed_with(&s_f2_attack, "RolledBackEffect"),
        "[rolled_back Archive(c1), empty QueryN] must fail RolledBackEffect, got {:?} {:?}",
        s_f2_attack.to_send[0].decisions,
        s_f2_attack.notes
    );
    assert!(
        !all_approved(&s_f2_attack),
        "[rolled_back Archive(c1), empty QueryN] must not approve across all views"
    );

    // --- F2-d: Positive controls — non-effectful rolled-back Fetch and non-consuming QueryN still Approve ---
    let s_f2_ok_fetch = step_roots(
        &mut open_rt(),
        vec![fetch_c1_vpd(true, 433)],
        REQUEST + 37,
        434,
    );
    assert!(
        all_approved(&s_f2_ok_fetch),
        "non-effectful rolled_back Fetch must approve: {:?} {:?}",
        s_f2_ok_fetch.to_send[0].decisions,
        s_f2_ok_fetch.notes
    );
    let s_f2_ok_query = step_roots(
        &mut open_rt(),
        vec![query_vpd("querynkey-view", &[&c1], true, 435)],
        REQUEST + 38,
        436,
    );
    assert!(
        all_approved(&s_f2_ok_query),
        "non-effectful rolled_back QueryN must approve: {:?} {:?}",
        s_f2_ok_query.to_send[0].decisions,
        s_f2_ok_query.notes
    );
}

/// U-65 end-to-end integration test through `Runtime::step`:
/// 1. Same Exercise view querying two templates with **distinct `package_name`s** (`u65-pkg-a`, `u65-pkg-b`)
///    sharing identical `Module:Template` (`M:Item`) and identical key value (`Party(erin)`) -> `Approve`
///    (both with distinct contract IDs and with empty results; fails `KeyDiffers` if `package_name` is
///    dropped from `check_resolved_keys_in_view::find` or if one entry is omitted).
/// 2. Cross-view `KeyStateMachine`: exhaustive empty query on `u65-pkg-b` does NOT conflict with fetching
///    `c_a` of `u65-pkg-a` (`Approve`), while fetching `c_b` of `u65-pkg-b` fails `InconsistentContractKey`.
/// 3. Package upgrade compatibility: `u65-pkg-a` v1 (`pkg_a_v1`) and v2 (`pkg_a_v2`, distinct `package_id`s
///    sharing `package_name = "u65-pkg-a"`) resolve to the SAME `GlobalKey` entry (`Approve`).
#[test]
fn u65_same_view_distinct_package_names_and_upgrade_global_key_conformance() {
    use canton_participant::confirmation_wire::root_hash_message_of_type;
    use canton_participant::contract_id::{lf_contract_key_hash, HashValue};
    use canton_participant::contract_wire::LfValue;
    use canton_participant::merkle_wire::{
        common_metadata, exercise_description_with_by_key, fetch_description_with_by_key,
        gen_transaction_tree, merkle_seq, participant_metadata, submitter_metadata,
        view_common_data, view_node, view_participant_data_of, ExerciseSpec, LeafNode, QuorumSpec,
        Seq, SubmitterInfo, Tree,
    };
    use canton_participant::submit::NewKey;
    use canton_participant::view_message::{encrypted_view_message_of_type, light_view_tree};
    use canton_proto::com::digitalasset::canton::protocol::v30::ViewType;
    use canton_proto::com::digitalasset::canton::protocol::v31::{
        view_participant_data::KeyResolutionWithMaintainers, GlobalKey,
    };
    use canton_proto::com::digitalasset::daml::lf::{transaction::Versioned, value::Identifier};
    use lf_archive::proto::daml_lf_2::{
        self, builtin_lit, def_data_type, expr, r#type, self_or_imported_package_id, BuiltinCon,
        BuiltinType, DefDataType, DefTemplate, Expr, FieldWithType, InternedDottedName, Module,
        ModuleId, Package, PackageMetadata, SelfOrImportedPackageId, TemplateChoice, Type,
        TypeConId, VarWithType,
    };
    use prost::Message;
    use std::collections::HashMap;

    let pkg_a_v1 = "a1".repeat(32);
    let pkg_b = "b1".repeat(32);
    let pkg_a_v2 = "a2".repeat(32);

    let build_synth_dar = |pkg_id: &str,
                           pkg_name: &str,
                           version: &str,
                           peer_pkg_id: Option<&str>| {
        let mut strs: Vec<String> = vec![
            "".into(),
            "M".into(),
            "Item".into(),
            "owner".into(),
            "tag".into(),
            "this".into(),
            "self".into(),
            "arg".into(),
            "key".into(),
            "r1".into(),
            "r2".into(),
            "QuerySelf".into(),
            "QueryBoth".into(),
            pkg_name.into(),
            version.into(),
        ];
        let peer_s = peer_pkg_id.map(|p| {
            let idx = strs.len() as i32;
            strs.push(p.into());
            idx
        });
        let dns = vec![
            InternedDottedName {
                segments_interned_str: vec![1],
            },
            InternedDottedName {
                segments_interned_str: vec![2],
            },
        ];
        let ex = |sum: expr::Sum| Expr {
            sum: Some(sum),
            ..Default::default()
        };
        let upd = |sum: daml_lf_2::update::Sum| {
            ex(expr::Sum::Update(Box::new(daml_lf_2::Update {
                sum: Some(sum),
            })))
        };
        let party_ty = Type {
            sum: Some(r#type::Sum::Builtin(r#type::Builtin {
                builtin: BuiltinType::Party as i32,
                args: vec![],
            })),
        };
        let text_ty = Type {
            sum: Some(r#type::Sum::Builtin(r#type::Builtin {
                builtin: BuiltinType::Text as i32,
                args: vec![],
            })),
        };
        let unit_ty = Type {
            sum: Some(r#type::Sum::Builtin(r#type::Builtin {
                builtin: BuiltinType::Unit as i32,
                args: vec![],
            })),
        };
        let owner_e = ex(expr::Sum::RecProj(Box::new(expr::RecProj {
            tycon: None,
            field_interned_str: 3,
            record: Some(Box::new(ex(expr::Sum::VarInternedStr(5)))),
        })));
        let list1 = |v: Expr| {
            ex(expr::Sum::Cons(Box::new(expr::Cons {
                r#type: None,
                front: vec![v],
                tail: Some(Box::new(ex(expr::Sum::Nil(expr::Nil { r#type: None })))),
            })))
        };
        let unit_e = ex(expr::Sum::BuiltinCon(BuiltinCon::ConUnit as i32));
        let app1 = |f: Expr, a: Expr| {
            ex(expr::Sum::App(Box::new(expr::App {
                fun: Some(Box::new(f)),
                args: vec![a],
            })))
        };
        let self_tc = TypeConId {
            module: Some(ModuleId {
                package_id: Some(SelfOrImportedPackageId {
                    sum: Some(self_or_imported_package_id::Sum::SelfPackageId(
                        daml_lf_2::Unit {},
                    )),
                }),
                module_name_interned_dname: 0,
            }),
            name_interned_dname: 1,
        };
        let q_expr = |tc: TypeConId| {
            app1(
                app1(
                    upd(daml_lf_2::update::Sum::QueryNByKey(
                        daml_lf_2::update::QueryNByKey { template: Some(tc) },
                    )),
                    ex(expr::Sum::BuiltinLit(daml_lf_2::BuiltinLit {
                        sum: Some(builtin_lit::Sum::Int64(5)),
                    })),
                ),
                owner_e.clone(),
            )
        };
        let mk_choice = |name_s: i32, body: Expr| TemplateChoice {
            name_interned_str: name_s,
            consuming: false,
            controllers: Some(list1(owner_e.clone())),
            arg_binder: Some(VarWithType {
                var_interned_str: 7,
                r#type: Some(unit_ty.clone()),
            }),
            ret_type: Some(unit_ty.clone()),
            self_binder_interned_str: 6,
            update: Some(body),
            ..Default::default()
        };
        let query_self_body = upd(daml_lf_2::update::Sum::Block(Box::new(daml_lf_2::Block {
            bindings: vec![daml_lf_2::Binding {
                binder: Some(VarWithType {
                    var_interned_str: 9,
                    r#type: None,
                }),
                bound: Some(q_expr(self_tc)),
            }],
            body: Some(Box::new(upd(daml_lf_2::update::Sum::Pure(Box::new(
                daml_lf_2::Pure {
                    r#type: None,
                    expr: Some(Box::new(unit_e.clone())),
                },
            ))))),
        })));
        let mut choices = vec![mk_choice(11, query_self_body)];
        if let Some(p_idx) = peer_s {
            let peer_tc = TypeConId {
                module: Some(ModuleId {
                    package_id: Some(SelfOrImportedPackageId {
                        sum: Some(
                            self_or_imported_package_id::Sum::ImportedPackageIdInternedStr(p_idx),
                        ),
                    }),
                    module_name_interned_dname: 0,
                }),
                name_interned_dname: 1,
            };
            let query_both_body = upd(daml_lf_2::update::Sum::Block(Box::new(daml_lf_2::Block {
                bindings: vec![
                    daml_lf_2::Binding {
                        binder: Some(VarWithType {
                            var_interned_str: 9,
                            r#type: None,
                        }),
                        bound: Some(q_expr(self_tc)),
                    },
                    daml_lf_2::Binding {
                        binder: Some(VarWithType {
                            var_interned_str: 10,
                            r#type: None,
                        }),
                        bound: Some(q_expr(peer_tc)),
                    },
                ],
                body: Some(Box::new(upd(daml_lf_2::update::Sum::Pure(Box::new(
                    daml_lf_2::Pure {
                        r#type: None,
                        expr: Some(Box::new(unit_e)),
                    },
                ))))),
            })));
            choices.push(mk_choice(12, query_both_body));
        }
        let tmpl = DefTemplate {
            tycon_interned_dname: 1,
            param_interned_str: 5,
            precond: Some(ex(expr::Sum::BuiltinCon(BuiltinCon::ConTrue as i32))),
            signatories: Some(list1(owner_e.clone())),
            observers: Some(ex(expr::Sum::Nil(expr::Nil { r#type: None }))),
            choices,
            key: Some(daml_lf_2::def_template::DefKey {
                r#type: Some(party_ty.clone()),
                key_expr: Some(owner_e),
                maintainers: Some(ex(expr::Sum::Abs(Box::new(expr::Abs {
                    param: vec![VarWithType {
                        var_interned_str: 8,
                        r#type: Some(party_ty.clone()),
                    }],
                    body: Some(Box::new(list1(ex(expr::Sum::VarInternedStr(8))))),
                })))),
            }),
            ..Default::default()
        };
        let item_data = DefDataType {
            name_interned_dname: 1,
            data_cons: Some(def_data_type::DataCons::Record(def_data_type::Fields {
                fields: vec![
                    FieldWithType {
                        field_interned_str: 3,
                        r#type: Some(party_ty),
                    },
                    FieldWithType {
                        field_interned_str: 4,
                        r#type: Some(text_ty),
                    },
                ],
            })),
            ..Default::default()
        };
        lf_archive::LoadedDar {
            archive: lf_archive::DarArchive {
                main_dalf_name: format!("{pkg_name}-{version}.dalf"),
                main_package_id: pkg_id.into(),
                lf_version: "2.3".into(),
                package_name: Some(pkg_name.into()),
                package_version: Some(version.into()),
                manifest_name: Some(pkg_name.into()),
                manifest_version: Some(version.into()),
                dalfs: vec![],
                modules: vec!["M".into()],
                module_surfaces: vec![],
            },
            packages: HashMap::from([(
                pkg_id.into(),
                Package {
                    modules: vec![Module {
                        name_interned_dname: 0,
                        data_types: vec![item_data],
                        templates: vec![tmpl],
                        ..Default::default()
                    }],
                    interned_strings: strs,
                    interned_dotted_names: dns,
                    metadata: Some(PackageMetadata {
                        name_interned_str: 13,
                        version_interned_str: 14,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )]),
            package_versions: HashMap::from([(pkg_id.into(), "2.3".into())]),
            manifest_dalfs: vec![format!("{pkg_name}-{version}.dalf")],
        }
    };

    let dar_a_v1 = build_synth_dar(&pkg_a_v1, "u65-pkg-a", "1.0.0", Some(&pkg_b));
    let dar_b = build_synth_dar(&pkg_b, "u65-pkg-b", "1.0.0", None);
    let dar_a_v2 = build_synth_dar(&pkg_a_v2, "u65-pkg-a", "2.0.0", None);

    let me = ParticipantIdentity::generate("u65");
    let erin = me.party_id("erin");
    let me_uid = me.uid();
    let ctx = Context {
        identity: &me,
        synchronizer: SYNC,
        mediator_group: 0,
        user_id: "u65",
    };
    let host = Peer {
        member: me.member(),
        encryption_spki: me.encryption_spki().to_vec(),
        fingerprint: me.encryption_fingerprint(),
    };
    let make_item = |pkg_id: &str, pkg_name: &str, tag: &str, seed: u64| -> StoredContract {
        let built = build_create(
            &ctx,
            &Create {
                package_name: pkg_name,
                package_id: pkg_id,
                module: vec!["M".into()],
                name: vec!["Item".into()],
                arg: LfValue::Record(vec![
                    LfValue::Party(erin.clone()),
                    LfValue::Text(tag.into()),
                ]),
                hash_arg: HashValue::Record {
                    module: vec!["M".into()],
                    name: vec!["Item".into()],
                    fields: vec![
                        ("owner".into(), HashValue::Party(erin.clone())),
                        ("tag".into(), HashValue::Text(tag.into())),
                    ],
                },
                signatories: vec![erin.clone()],
                stakeholders: vec![erin.clone()],
                hosts: vec![host.clone()],
                command_id: format!("u65-create-{pkg_name}-{tag}"),
                key: Some(NewKey {
                    value: LfValue::Party(erin.clone()),
                    hash_value: HashValue::Party(erin.clone()),
                    maintainers: vec![erin.clone()],
                }),
            },
            NOW,
            &mut Counter(seed),
        )
        .unwrap();
        StoredContract {
            contract_id_hex: built.contract_id_hex,
            instance: built.instance,
            package_id: pkg_id.into(),
            module: vec!["M".into()],
            name: vec!["Item".into()],
            signatories: vec![erin.clone()],
            stakeholders: vec![erin.clone()],
        }
    };
    let c_a = make_item(&pkg_a_v1, "u65-pkg-a", "a1", 501);
    let c_b = make_item(&pkg_b, "u65-pkg-b", "b1", 502);
    let c_a_v2 = make_item(&pkg_a_v2, "u65-pkg-a", "a2", 503);

    let open_rt = || {
        let mut eng = Engine::empty();
        eng.add_loaded_dar(&dar_a_v1);
        eng.add_loaded_dar(&dar_b);
        eng.add_loaded_dar(&dar_a_v2);
        let config = Config {
            member: me.member(),
            encryption_fingerprint: me.encryption_fingerprint(),
            encryption_secret: *me.encryption_secret(),
            hosted_parties: vec![erin.clone(), me_uid.clone()],
            timeouts: Timeouts::default(),
            submitter_keys: vec![raw_key(&me)],
            mediator_keys: vec![],
            peer_encryption_keys: Default::default(),
            physical_synchronizer_id: SYNC.into(),
            follow_topology: false,
            topology_change_delay_micros: 250_000,
        };
        let mut rt = Runtime::open(config, eng, None, 0).unwrap();
        for (idx, c) in [&c_a, &c_b, &c_a_v2].iter().enumerate() {
            let req = REQUEST - 50 + idx as i64;
            rt.ledger
                .begin(
                    req,
                    canton_participant::view_acs::Effects {
                        consumes: Vec::new(),
                        creates: vec![(c.contract_id_hex.clone(), "M:Item".into())],
                        instances: vec![c.instance.clone()],
                        remote_events: Vec::new(),
                    },
                )
                .unwrap();
            assert!(rt.ledger.resolve(req, true).unwrap());
        }
        rt
    };

    let step_roots = |rt: &mut Runtime, vpds: Vec<LeafNode>, req_ts: i64, seed: u64| {
        let mut rng = Counter(seed);
        let submitter = submitter_metadata(
            &SubmitterInfo {
                act_as: vec![&erin],
                user_id: "u65",
                command_id: &format!("u65-{req_ts}"),
                submitting_participant_uid: &me_uid,
                submission_id: None,
                dedup_duration: (60, 0),
                max_sequencing_time_micros: NOW + 60_000_000,
            },
            &rng.fresh("sub"),
        );
        let common = common_metadata(
            SYNC,
            0,
            &rng.fresh("com"),
            &format!("00000000-0000-4000-8000-{req_ts:012x}"),
        );
        let participant = participant_metadata(NOW, NOW, None, &rng.fresh("pm"));
        let mut informees = vec![erin.as_str(), me_uid.as_str()];
        informees.sort();
        let quorum = QuorumSpec {
            confirmers: informees.iter().map(|p| (*p, 1)).collect(),
            threshold: informees.len() as i32,
        };
        let vnodes: Vec<Tree> = vpds
            .iter()
            .map(|vpd| {
                let vcd =
                    view_common_data(&informees, std::slice::from_ref(&quorum), &rng.fresh("vcd"));
                view_node(&Tree::leaf(&vcd), &Tree::leaf(vpd), &Seq::default())
            })
            .collect();
        let full_tree = gen_transaction_tree(
            &Tree::leaf(&submitter),
            &Tree::leaf(&common),
            &Tree::leaf(&participant),
            &merkle_seq(&vnodes),
        );
        let sig = me.signing_key.sign_bytes(&full_tree.root_hash);
        let mut envelopes: Vec<Addressed> = Vec::new();
        for (idx, vn) in vnodes.iter().enumerate() {
            let masked: Vec<Tree> = vnodes
                .iter()
                .enumerate()
                .map(|(j, other)| {
                    if j == idx {
                        other.clone()
                    } else {
                        Tree::blinded(other.hash.clone())
                    }
                })
                .collect();
            let light_tree = gen_transaction_tree(
                &Tree::leaf(&submitter),
                &Tree::leaf(&common),
                &Tree::leaf(&participant),
                &merkle_seq(&masked),
            );
            let enc = encrypted_view_message_of_type(
                ViewType::Transaction,
                &light_view_tree(&light_tree),
                &vn.hash,
                &rng.fresh("rnd")[..16].try_into().unwrap(),
                &rng.fresh("iv")[..12].try_into().unwrap(),
                &[canton_participant::view_message::Recipient {
                    encryption_spki: me.encryption_spki(),
                    fingerprint: &me.encryption_fingerprint(),
                    ecies_iv: rng.fresh("eiv")[..16].try_into().unwrap(),
                    ecies_ephemeral_scalar: rng.fresh("eeph"),
                }],
                SYNC,
                Some(sig.clone()),
            );
            envelopes.push((vec![me.member()], enc));
        }
        let rhm = root_hash_message_of_type(ViewType::Transaction, &full_tree.root_hash, SYNC, NOW);
        envelopes.push((vec![me.member(), "MGR::0".into()], rhm));
        rt.step(&delivery(envelopes, req_ts)).unwrap()
    };

    let unit_arg = Versioned {
        version: "2".into(),
        payload: LfValue::Unit.encode(),
    }
    .encode_to_vec();
    let rk_of = |pkg_id: &str, pkg_name: &str, ids: &[&str]| KeyResolutionWithMaintainers {
        key: Some(GlobalKey {
            template_id: Identifier {
                package_id: pkg_id.into(),
                module_name: vec!["M".into()],
                name: vec!["Item".into()],
            }
            .encode_to_vec(),
            key: Versioned {
                version: "2".into(),
                payload: LfValue::Party(erin.clone()).encode(),
            }
            .encode_to_vec(),
            package_name: pkg_name.into(),
            hash: lf_contract_key_hash(
                pkg_name,
                &["M".into()],
                &["Item".into()],
                &HashValue::Party(erin.clone()),
            )
            .to_vec(),
        }),
        maintainers: vec![erin.clone()],
        contract_ids: ids.iter().map(|s| (*s).to_string()).collect(),
    };
    let ex_vpd = |target: &StoredContract,
                  choice: &str,
                  extras: &[&StoredContract],
                  rk: Vec<KeyResolutionWithMaintainers>,
                  seed: u64| {
        let mut inputs: Vec<(&[u8], bool)> = vec![(&target.instance, false)];
        for e in extras {
            inputs.push((&e.instance, false));
        }
        let tmpl = format!("{}:M:Item", target.package_id);
        view_participant_data_of(
            &inputs,
            &[],
            Vec::new(),
            rk,
            exercise_description_with_by_key(
                &ExerciseSpec {
                    contract_id_hex: &target.contract_id_hex,
                    template_id: &tmpl,
                    choice,
                    chosen_value: &unit_arg,
                    actors: &[&erin],
                    node_seed: &[7u8; 32],
                    interface_id: None,
                    package_preference: &[],
                },
                false,
            ),
            &Counter(seed).fresh("vpd-u65"),
            false,
        )
    };
    let fetch_vpd = |target: &StoredContract, seed: u64| {
        let tmpl = format!("{}:M:Item", target.package_id);
        view_participant_data_of(
            &[(&target.instance, false)],
            &[],
            Vec::new(),
            Vec::new(),
            fetch_description_with_by_key(&target.contract_id_hex, &[&erin], &tmpl, None, false),
            &Counter(seed).fresh("vpd-u65-fetch"),
            false,
        )
    };
    let all_approved = |step: &Step| {
        assert_eq!(step.to_send.len(), 1, "one answer: {:?}", step.notes);
        !step.to_send[0].decisions.is_empty()
            && step.to_send[0]
                .decisions
                .iter()
                .all(|d| d.outcome == Outcome::Approve)
    };

    // 1. Same view queries u65-pkg-a:M:Item (-> [c_a]) AND u65-pkg-b:M:Item (-> [c_b]) with identical key -> Approve!
    let s_both_ok = step_roots(
        &mut open_rt(),
        vec![ex_vpd(
            &c_a,
            "QueryBoth",
            &[&c_b],
            vec![
                rk_of(&pkg_a_v1, "u65-pkg-a", &[&c_a.contract_id_hex]),
                rk_of(&pkg_b, "u65-pkg-b", &[&c_b.contract_id_hex]),
            ],
            510,
        )],
        REQUEST + 40,
        511,
    );
    assert!(
        all_approved(&s_both_ok),
        "same view querying two distinct package_names with same template+key must approve: {:?} {:?}",
        s_both_ok.to_send[0].decisions,
        s_both_ok.notes
    );

    // 2. Negative control: omitting u65-pkg-b from resolved_keys -> Malformed(KeyDiffers).
    let s_missing_b = step_roots(
        &mut open_rt(),
        vec![ex_vpd(
            &c_a,
            "QueryBoth",
            &[],
            vec![rk_of(&pkg_a_v1, "u65-pkg-a", &[&c_a.contract_id_hex])],
            512,
        )],
        REQUEST + 41,
        513,
    );
    assert!(
        malformed_with(&s_missing_b, "KeyDiffers"),
        "omitting second package_name entry must fail KeyDiffers, got {:?} {:?}",
        outcome(&s_missing_b),
        s_missing_b.notes
    );

    // 3. Cross-view KeyStateMachine separation: exhaustive empty query on u65-pkg-b does NOT taint u65-pkg-a,
    //    but DOES reject fetching c_b of u65-pkg-b with InconsistentContractKey.
    let s_cross_ok = step_roots(
        &mut open_rt(),
        vec![
            ex_vpd(
                &c_a,
                "QueryBoth",
                &[],
                vec![
                    rk_of(&pkg_a_v1, "u65-pkg-a", &[&c_a.contract_id_hex]),
                    rk_of(&pkg_b, "u65-pkg-b", &[]),
                ],
                514,
            ),
            fetch_vpd(&c_a, 515),
        ],
        REQUEST + 42,
        516,
    );
    assert!(
        all_approved(&s_cross_ok),
        "empty exhaustive query on u65-pkg-b must not conflict with u65-pkg-a fetch: {:?} {:?}",
        s_cross_ok.to_send[0].decisions,
        s_cross_ok.notes
    );
    let s_cross_bad = step_roots(
        &mut open_rt(),
        vec![
            ex_vpd(
                &c_a,
                "QueryBoth",
                &[],
                vec![
                    rk_of(&pkg_a_v1, "u65-pkg-a", &[&c_a.contract_id_hex]),
                    rk_of(&pkg_b, "u65-pkg-b", &[]),
                ],
                517,
            ),
            fetch_vpd(&c_b, 518),
        ],
        REQUEST + 43,
        519,
    );
    assert!(
        malformed_with(&s_cross_bad, "InconsistentContractKey"),
        "empty exhaustive query on u65-pkg-b followed by fetching c_b must fail InconsistentContractKey, got {:?} {:?}",
        outcome(&s_cross_bad),
        s_cross_bad.notes
    );

    // 4. Package upgrade compatibility: exercising c_a_v2 (pkg_a_v2, package_name "u65-pkg-a") queries
    //    M:Item under pkg_a_v2 while resolved_keys encodes GlobalKey.template_id with pkg_a_v1 -> Approve!
    let s_upgrade_ok = step_roots(
        &mut open_rt(),
        vec![ex_vpd(
            &c_a_v2,
            "QuerySelf",
            &[&c_a],
            vec![rk_of(
                &pkg_a_v1,
                "u65-pkg-a",
                &[&c_a_v2.contract_id_hex, &c_a.contract_id_hex],
            )],
            520,
        )],
        REQUEST + 44,
        521,
    );
    assert!(
        all_approved(&s_upgrade_ok),
        "upgraded package_id sharing package_name must resolve to same GlobalKey entry: {:?} {:?}",
        s_upgrade_ok.to_send[0].decisions,
        s_upgrade_ok.notes
    );

    // 5. U-65-R1-F2 negative control: forged wire `fci.package_name = "spoofed-pkg"` (with matching
    //    key hash and Unicum under "spoofed-pkg") must NOT pass Root 0 Fetch-by-ID to split
    //    `KeyStateMachine` from Root 1's exhaustive empty `QuerySelf` under "u65-pkg-a".
    let c_spoofed = make_item(&pkg_a_v1, "spoofed-pkg", "spoof", 522);
    let mut rt_f2 = open_rt();
    let req_seed = REQUEST - 40;
    rt_f2
        .ledger
        .begin(
            req_seed,
            canton_participant::view_acs::Effects {
                consumes: Vec::new(),
                creates: vec![(c_spoofed.contract_id_hex.clone(), "M:Item".into())],
                instances: vec![c_spoofed.instance.clone()],
                remote_events: Vec::new(),
            },
        )
        .unwrap();
    assert!(rt_f2.ledger.resolve(req_seed, true).unwrap());
    let s_f2_spoof = step_roots(
        &mut rt_f2,
        vec![
            fetch_vpd(&c_spoofed, 523),
            ex_vpd(
                &c_a,
                "QuerySelf",
                &[],
                vec![rk_of(&pkg_a_v1, "u65-pkg-a", &[])],
                524,
            ),
        ],
        REQUEST + 45,
        525,
    );
    assert!(
        s_f2_spoof.to_send[0]
            .decisions
            .iter()
            .any(|d| matches!(&d.outcome, Outcome::Malformed(why) if why.contains("package_name"))),
        "forged fci.package_name on Root 0 Fetch must fail Malformed(package_name), got {:?} {:?}",
        s_f2_spoof.to_send[0].decisions,
        s_f2_spoof.notes
    );
    assert!(
        !all_approved(&s_f2_spoof),
        "forged fci.package_name request must not approve across all views"
    );

    // 6. U-65-R1-F3 negative controls:
    //    (a) Rolled-back non-consuming Exercise with forged non-root `core_inputs[1].consumed = true` -> RolledBackEffect.
    let rb_forged_nonroot_consumed = view_participant_data_of(
        &[(&c_a.instance, false), (&c_b.instance, true)],
        &[],
        Vec::new(),
        vec![rk_of(&pkg_a_v1, "u65-pkg-a", &[&c_a.contract_id_hex])],
        exercise_description_with_by_key(
            &ExerciseSpec {
                contract_id_hex: &c_a.contract_id_hex,
                template_id: &format!("{pkg_a_v1}:M:Item"),
                choice: "QuerySelf",
                chosen_value: &unit_arg,
                actors: &[&erin],
                node_seed: &[8u8; 32],
                interface_id: None,
                package_preference: &[],
            },
            false,
        ),
        &Counter(526).fresh("vpd-f3-nonroot"),
        true,
    );
    let s_f3_nonroot = step_roots(
        &mut open_rt(),
        vec![rb_forged_nonroot_consumed],
        REQUEST + 46,
        527,
    );
    assert!(
        malformed_with(&s_f3_nonroot, "RolledBackEffect"),
        "rolled_back Exercise with forged non-root consumed input must fail RolledBackEffect, got {:?} {:?}",
        outcome(&s_f3_nonroot),
        s_f3_nonroot.notes
    );

    //    (b) Rolled-back non-consuming Exercise with non-empty `created_in_subview_archived_in_core` -> RolledBackEffect.
    let rb_forged_archived_in_core = view_participant_data_of(
        &[(&c_a.instance, false)],
        &[],
        vec![c_b.contract_id_hex.clone()],
        vec![rk_of(&pkg_a_v1, "u65-pkg-a", &[&c_a.contract_id_hex])],
        exercise_description_with_by_key(
            &ExerciseSpec {
                contract_id_hex: &c_a.contract_id_hex,
                template_id: &format!("{pkg_a_v1}:M:Item"),
                choice: "QuerySelf",
                chosen_value: &unit_arg,
                actors: &[&erin],
                node_seed: &[8u8; 32],
                interface_id: None,
                package_preference: &[],
            },
            false,
        ),
        &Counter(528).fresh("vpd-f3-subview-arch"),
        true,
    );
    let s_f3_arch = step_roots(
        &mut open_rt(),
        vec![rb_forged_archived_in_core],
        REQUEST + 47,
        529,
    );
    assert!(
        malformed_with(&s_f3_arch, "RolledBackEffect"),
        "rolled_back Exercise with created_in_subview_archived_in_core must fail RolledBackEffect, got {:?} {:?}",
        outcome(&s_f3_arch),
        s_f3_arch.notes
    );

    //    (c) Fetch view with non-empty `created_in_subview_archived_in_core` -> ActionDiffers.
    let fetch_forged_archived = view_participant_data_of(
        &[(&c_a.instance, false)],
        &[],
        vec![c_b.contract_id_hex.clone()],
        Vec::new(),
        fetch_description_with_by_key(
            &c_a.contract_id_hex,
            &[&erin],
            &format!("{pkg_a_v1}:M:Item"),
            None,
            false,
        ),
        &Counter(530).fresh("vpd-f3-fetch-arch"),
        false,
    );
    let s_f3_fetch = step_roots(
        &mut open_rt(),
        vec![fetch_forged_archived],
        REQUEST + 48,
        531,
    );
    assert!(
        malformed_with(&s_f3_fetch, "ActionDiffers"),
        "Fetch view with created_in_subview_archived_in_core must fail ActionDiffers, got {:?} {:?}",
        outcome(&s_f3_fetch),
        s_f3_fetch.notes
    );
}
