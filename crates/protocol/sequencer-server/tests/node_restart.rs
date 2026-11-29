//! G11 / S-LOCAL-005: a participant that is restarted continues where it stopped. Its state directory holds the contract set, the cursor in the
//! sequencer's events, the topology it followed and the contracts it can exercise: after a restart it still knows the contracts it created
//! and the ones another participant created for it, can exercise its own, and catches up on what happened while it was down.
mod common;

use canton_participant::node::{Node, SharedNode, Verdict};
use canton_participant::sequencer_connect::{AuthKey, SequencerConnect};
use lf_eval::Value;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn dar() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/target/sample-contract.dar")
}

fn holding(bank: &str, owner: &str, auditor: &str, coeff: i128) -> Value {
    Value::Record {
        tycon: Some("AssetHolding:AssetHolding".into()),
        fields: vec![
            ("bank".into(), Value::Party(bank.into())),
            ("owner".into(), Value::Party(owner.into())),
            ("auditor".into(), Value::Party(auditor.into())),
            ("assetSymbol".into(), Value::Text("USD".into())),
            ("amount".into(), Value::Numeric { coeff, scale: 10 }),
        ],
    }
}

fn eventually(what: &str, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !ok() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_restarted_participant_keeps_its_contracts_and_catches_up() {
    let dir = std::env::temp_dir().join(format!("node-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (config, url) = common::start();
    let physical = config.physical_synchronizer_id();
    let mut m1 = common::join(&url, &config, "alpha");
    let mut m2 = common::join(&url, &config, "beta");
    let alice = common::host(&mut m1, &physical, "alice");
    let bob = common::host(&mut m2, &physical, "bob");
    let one = Node::open_in(
        m1.identity,
        m1.client,
        m1.token,
        &physical,
        &dar(),
        m1.cursor,
        Some(&dir),
    )
    .expect("the first participant opens with a state directory");
    let two = Node::open(
        m2.identity,
        m2.client,
        m2.token,
        &physical,
        &dar(),
        m2.cursor,
    )
    .expect("the second participant opens");
    let one = Arc::new(SharedNode::new(one));
    let two = Arc::new(SharedNode::new(two));
    let reader_one = one.start_reader();
    let _reader_two = two.start_reader();
    let timeout = Duration::from_secs(30);

    // alice's own contract, and one that bob's participant creates with alice as the observer
    let own = one
        .with(|n| {
            n.prepare_create(
                "sample-contract",
                "AssetHolding:AssetHolding",
                &holding(&alice, &alice, &alice, 100_000_000_000),
                "restart-own",
                None,
                &mut canton_participant::submit::Os,
            )
        })
        .unwrap()
        .unwrap();
    let own_id = own.built.contract_id_hex.clone();
    assert_eq!(
        one.submit_prepared(own, timeout).unwrap().0,
        Verdict::Approved
    );
    let from_bob = two
        .with(|n| {
            n.prepare_create(
                "sample-contract",
                "AssetHolding:AssetHolding",
                &holding(&bob, &bob, &alice, 200_000_000_000),
                "restart-remote",
                None,
                &mut canton_participant::submit::Os,
            )
        })
        .unwrap()
        .unwrap();
    let remote_id = from_bob.built.contract_id_hex.clone();
    assert_eq!(
        two.submit_prepared(from_bob, timeout).unwrap().0,
        Verdict::Approved
    );
    eventually("alice's participant never learned bob's contract", || {
        one.known_contracts()
            .iter()
            .any(|c| c.contract_id == remote_id)
    });

    // restart: stop reading, drop the node, keep only the identity (the keys), and open again from the same state directory
    drop(reader_one);
    let shared = Arc::try_unwrap(one)
        .ok()
        .expect("nobody else holds the first node");
    let node = shared.into_node();
    let identity = node.identity;
    // bob's participant creates another contract while the first one is down
    let while_down = two
        .with(|n| {
            n.prepare_create(
                "sample-contract",
                "AssetHolding:AssetHolding",
                &holding(&bob, &bob, &alice, 300_000_000_000),
                "restart-down",
                None,
                &mut canton_participant::submit::Os,
            )
        })
        .unwrap()
        .unwrap();
    let down_id = while_down.built.contract_id_hex.clone();
    assert_eq!(
        two.submit_prepared(while_down, timeout).unwrap().0,
        Verdict::Approved
    );
    let mut client = SequencerConnect::connect(&url).unwrap();
    let challenge = client.challenge(&identity.member(), &[37]).unwrap();
    let signature = identity
        .sequencer_auth_key
        .sign_bytes(&AuthKey::challenge_hash(&challenge.nonce, &physical).unwrap());
    let token = client
        .authenticate(&identity.member(), &challenge.nonce, signature)
        .unwrap();
    let again = Node::open_in(identity, client, token, &physical, &dar(), 0, Some(&dir))
        .expect("the participant opens again from its state directory");
    // what it kept
    let known: Vec<String> = again
        .known_contracts()
        .into_iter()
        .map(|c| c.contract_id)
        .collect();
    assert!(
        known.contains(&own_id),
        "its own contract survived: {known:?}"
    );
    assert!(
        known.contains(&remote_id),
        "the contract bob's participant created survived"
    );
    assert!(again.is_active(&own_id) && again.is_active(&remote_id));
    let again = Arc::new(SharedNode::new(again));
    let _reader = again.start_reader();
    // what happened while it was down is read from where it stopped
    eventually(
        "the participant never caught up on what happened while it was down",
        || {
            again
                .known_contracts()
                .iter()
                .any(|c| c.contract_id == down_id)
        },
    );
    // and it can exercise the contract it created before the restart
    let (verdict, notes) = again
        .submit_exercise(
            "sample-contract",
            &own_id,
            "Settle",
            &Value::Record {
                tycon: None,
                fields: vec![],
            },
            std::slice::from_ref(&alice),
            "restart-settle",
            None,
            &[],
            timeout,
        )
        .expect("the settle is judged");
    assert_eq!(verdict, Verdict::Approved, "{notes:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// State kept for one synchronizer is refused by a node of another one (its cursor is a time of the other's events).
#[test]
fn state_of_another_synchronizer_is_refused() {
    let dir = std::env::temp_dir().join(format!("node-other-sync-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (config, url) = common::start();
    let physical = config.physical_synchronizer_id();
    let m = common::join(&url, &config, "alpha");
    let store = canton_participant::state_store::FileStore::new(&dir).unwrap();
    canton_participant::state_store::StateStore::write(
        store.as_ref(),
        "synchronizer",
        "other::1220aa::37-0\n",
    )
    .unwrap();
    let error = Node::open_in(
        m.identity,
        m.client,
        m.token,
        &physical,
        &dar(),
        m.cursor,
        Some(&dir),
    )
    .err()
    .expect("refused");
    assert!(
        error.contains("belongs to the synchronizer other::1220aa::37-0"),
        "{error}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// U-61 review R1-F3 (C3) & U-61-R2-F4: when an operator partially revokes a boot package via
/// `sync_vetted_packages` (leaving at least one vetted package so `vetted_package_ids.is_empty()`
/// cannot mask the `vetted_serial_of` restart guard), restarting the node preserves the revocation
/// WITHOUT increasing `vetted_serial_of` AND uploading a different DAR afterwards does not
/// resurrect the revoked boot package.
#[test]
fn operator_unvetting_of_boot_package_survives_restart_and_subsequent_dar_upload() {
    let dir = std::env::temp_dir().join(format!("node-unvet-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (config, url) = common::start();
    let physical = config.physical_synchronizer_id();
    let mut m = common::join(&url, &config, "unvet-alpha");
    let alice = common::host(&mut m, &physical, "alice");
    let timeout = Duration::from_secs(20);

    let mut node = Node::open_in(
        m.identity,
        m.client,
        m.token,
        &physical,
        &dar(),
        m.cursor,
        Some(&dir),
    )
    .expect("node opens on first join");
    let sample_world = lf_eval::World::open(&dar()).expect("open sample dar");
    let sample_pkg = sample_world.main_package_id().to_string();
    let kept_boot_pkgs: Vec<String> = sample_world
        .package_ids()
        .into_iter()
        .filter(|id| id != &sample_pkg)
        .collect();
    assert!(
        !kept_boot_pkgs.is_empty(),
        "sample-contract.dar must carry dependency packages so partial unvetting keeps >= 1 vetted package"
    );
    let kept_pkg = kept_boot_pkgs[0].clone();
    let uid = node.identity.uid();
    assert!(
        node.has_vetted(&sample_pkg),
        "first join must vet boot package {sample_pkg}"
    );
    assert_eq!(
        node.runtime.vetted_serial_of(&uid),
        Some(1),
        "first join publishes boot vetting at serial 1"
    );

    // Operator partially unvets only the main boot package, leaving dependency packages vetted so
    // restarted `vetted_package_ids` is non-empty and exercises the `vetted_serial_of` restart guard.
    node.sync_vetted_packages(&kept_boot_pkgs, timeout)
        .expect("operator partial unvetting succeeds");
    assert!(
        !node.has_vetted(&sample_pkg),
        "boot main package must be unvetted after partial sync_vetted_packages"
    );
    assert!(
        node.has_vetted(&kept_pkg),
        "kept boot dependency package {kept_pkg} must remain vetted"
    );
    let serial_before_restart = node
        .runtime
        .vetted_serial_of(&uid)
        .expect("vetted serial before restart");
    assert_eq!(
        serial_before_restart, 2,
        "partial unvetting must advance topology vetting serial to 2"
    );
    let refused_before_restart = node
        .submit_create(
            "sample-contract",
            "AssetHolding:AssetHolding",
            &holding(&alice, &alice, &alice, 100_000_000_000),
            "unvet-before-restart",
            timeout,
        )
        .expect_err("unvetted boot package must be refused before restart");
    assert!(
        refused_before_restart.contains("PACKAGE_NOT_VETTED_BY_RECIPIENTS"),
        "{refused_before_restart}"
    );

    // Restart with the same identity and state directory.
    let identity = node.identity;
    let mut client = SequencerConnect::connect(&url).unwrap();
    let challenge = client.challenge(&identity.member(), &[37]).unwrap();
    let signature = identity
        .sequencer_auth_key
        .sign_bytes(&AuthKey::challenge_hash(&challenge.nonce, &physical).unwrap());
    let token = client
        .authenticate(&identity.member(), &challenge.nonce, signature)
        .unwrap();
    let mut restarted = Node::open_in(identity, client, token, &physical, &dar(), 0, Some(&dir))
        .expect("restarted node opens");

    assert!(
        !restarted.has_vetted(&sample_pkg),
        "U-61 C3: restarting must not re-vet operator-revoked boot package {sample_pkg}"
    );
    assert!(
        restarted.has_vetted(&kept_pkg),
        "kept boot dependency package {kept_pkg} must remain vetted after restart"
    );
    assert_eq!(
        restarted.runtime.vetted_serial_of(&uid),
        Some(serial_before_restart),
        "U-61-R2-F4: restart must not broadcast a redundant VettedPackages transaction or bump serial"
    );
    let refused_after_restart = restarted
        .submit_create(
            "sample-contract",
            "AssetHolding:AssetHolding",
            &holding(&alice, &alice, &alice, 100_000_000_000),
            "unvet-after-restart",
            timeout,
        )
        .expect_err("revoked boot package must remain refused after restart");
    assert!(
        refused_after_restart.contains("PACKAGE_NOT_VETTED_BY_RECIPIENTS"),
        "{refused_after_restart}"
    );

    // Uploading another DAR after restart must vet the new DAR without resurrecting the revoked boot main package.
    let other_dar = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../contracts/fixtures/extfetch/target/ext-fetch.dar");
    let other_pkg = lf_eval::World::open(&other_dar)
        .expect("open ext-fetch dar")
        .main_package_id()
        .to_string();
    restarted
        .upload_and_vet_dar(&other_dar, timeout)
        .expect("uploading another DAR succeeds");
    assert!(
        restarted.has_vetted(&other_pkg),
        "newly uploaded DAR main package {other_pkg} must be vetted"
    );
    assert!(
        restarted.has_vetted(&kept_pkg),
        "kept boot dependency package {kept_pkg} must still be vetted after uploading another DAR"
    );
    assert!(
        !restarted.has_vetted(&sample_pkg),
        "uploading another DAR after restart must not resurrect revoked boot package {sample_pkg}"
    );
    assert_eq!(
        restarted.runtime.vetted_serial_of(&uid),
        Some(serial_before_restart + 1),
        "uploading another DAR must advance topology vetting serial by exactly 1"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
