//! Integration tests for U-74 Slice 4 Part B (L7 State Transfer Parity & Per-Node Pending Quota):
//! 1. Target-epoch pinning on non-onboarding CatchUp start (preserving onboarding target raising),
//! 2. Up to 5-epoch parallel block-transfer prefetch (`e ..= min(limit, e + 4)`) with out-of-order verification & immediate settlement,
//! 3. Single-peer 4s (`BLOCK_TRANSFER_RETRY_INTERVAL`) timeout rotation via `peer_senders` + fallback when `peer_senders` is empty,
//! 4. Explicit empty `BlockResponse` on active/missing-earlier epochs & immediate receiver rotation on current/prefetched epochs without false skips,
//! 5. Per-sender quota on `Consensus::pending` (`FairBoundedQueue`-style cap preventing starvation by a noisy peer).
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::sync::Arc;
use std::time::{Duration, Instant};

use canton_bft_orderer::blacklist::PolicyState;
use canton_bft_orderer::consensus::{block_hash_of_evidence, commit_message, pre_prepare_message};
use canton_bft_orderer::snapshot::{
    BootstrapKind, NodeActiveAt, RawPolicyState, SequencerSnapshotAdditionalInfo,
};
use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::{
    v30 as bft, v31,
};
use canton_sequencer_server::bft_p2p::{
    block_transfer_request_of, Consensus, OutputRequest, StateTransferVersion,
};
use canton_sequencer_server::onboarding::{Registered, Registry};
use canton_sequencer_server::sequencer_identity::SequencerIdentity;
use canton_sequencer_server::snapshot::{ImplementationSpecificInfo, SequencerSnapshotData};
use canton_sequencer_server::synchronizer_state::{build_bft_genesis, TopologyStore};
use prost::Message as _;

#[derive(Debug)]
struct Peer {
    member: String,
    key: ed25519_dalek::SigningKey,
    fingerprint: String,
}

fn peer(name: &str, seed: u8) -> Peer {
    let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let fingerprint =
        canton_participant::topology_wire::fingerprint(&key.verifying_key().to_bytes());
    Peer {
        member: format!("SEQ::{name}::{fingerprint}"),
        key,
        fingerprint,
    }
}

fn make_registry(peers: &[&Peer]) -> Arc<Registry> {
    let registry = Arc::new(Registry::default());
    for p in peers {
        let raw = canton_algo::member_signature::own_ed25519_key(
            &canton_participant::topology_wire::Ed25519Key::from_signing_key(p.key.clone())
                .spki_der,
        )
        .unwrap();
        registry.insert(Registered {
            member: p.member.clone(),
            signing_keys: vec![raw.clone()],
            authentication_keys: vec![raw],
            encryption_keys: Vec::new(),
        });
    }
    registry
}

fn signed(by: &Peer, message: &bft::ConsensusMessage) -> bft::SignedMessage {
    let evidence = canton_bft_orderer::wire::wrap_versioned(30, &message.encode_to_vec());
    let signature = canton_bft_orderer::wire::sign_message(
        canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedConsensusMessage,
        &by.member,
        &evidence,
        &by.key,
        &by.fingerprint,
    )
    .unwrap();
    bft::SignedMessage {
        message: evidence,
        from: by.member.clone(),
        signature: Some(signature),
    }
}

fn epoch_boundary_pre_prepare(epoch: i64, start_block: i64, by: &Peer) -> bft::SignedMessage {
    let prev_last_commit = signed(
        by,
        &commit_message(
            epoch - 1,
            start_block - 1,
            0,
            &by.member,
            vec![0; 34],
            start_block * 1_000,
        ),
    );
    signed(
        by,
        &pre_prepare_message(
            epoch,
            start_block,
            0,
            &by.member,
            bft::OrderingBlock { proofs: vec![] },
            bft::CanonicalCommitSet {
                canonical_commits: vec![prev_last_commit],
            },
        ),
    )
}

fn make_epoch_certs(
    epoch: i64,
    start_block: i64,
    epoch_length: i64,
    leader: &Peer,
    signers: &[&Peer],
) -> Vec<bft::CommitCertificate> {
    (start_block..start_block + epoch_length)
        .map(|block| {
            let commits_prev = if block == start_block && epoch > 0 {
                vec![signed(
                    leader,
                    &commit_message(
                        epoch - 1,
                        start_block - 1,
                        0,
                        &leader.member,
                        vec![0; 34],
                        block * 1_000,
                    ),
                )]
            } else {
                vec![]
            };
            let pp = signed(
                leader,
                &pre_prepare_message(
                    epoch,
                    block,
                    0,
                    &leader.member,
                    bft::OrderingBlock { proofs: vec![] },
                    bft::CanonicalCommitSet {
                        canonical_commits: commits_prev,
                    },
                ),
            );
            let hash = block_hash_of_evidence(&pp.message).unwrap();
            let commits = signers
                .iter()
                .map(|s| {
                    signed(
                        s,
                        &commit_message(
                            epoch,
                            block,
                            0,
                            &s.member,
                            hash.clone(),
                            (block + 1) * 1_000,
                        ),
                    )
                })
                .collect();
            bft::CommitCertificate {
                pre_prepare: Some(pp),
                commits,
            }
        })
        .collect()
}

fn drain_block_requests(rx: &mut tokio::sync::mpsc::Receiver<bft::BftOrderingMessage>) -> Vec<i64> {
    use bft::bft_ordering_message_body::Message;
    let mut epochs = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        if let Some(Message::StateTransferMessage(signed)) = msg.body.and_then(|b| b.message) {
            if let Some((epoch, version)) = block_transfer_request_of(&signed) {
                assert_eq!(version, StateTransferVersion::V31);
                epochs.push(epoch);
            }
        }
    }
    epochs
}

fn setup_four_node_catchup(epoch_len: i64, trigger_epoch: i64) -> (Vec<Peer>, Consensus) {
    let a = peer("a", 1);
    let b = peer("b", 2);
    let c = peer("c", 3);
    let d = peer("d", 4);
    let registry = make_registry(&[&a, &b, &c, &d]);
    let mut nodes = vec![
        a.member.clone(),
        b.member.clone(),
        c.member.clone(),
        d.member.clone(),
    ];
    nodes.sort();
    let consensus = Consensus::new(
        a.member.clone(),
        [1; 32],
        a.fingerprint.clone(),
        Some(epoch_len),
        registry,
    );
    consensus.set_nodes(nodes);
    let trigger = epoch_boundary_pre_prepare(trigger_epoch, trigger_epoch * epoch_len, &b);
    consensus.on_message(trigger).unwrap();
    assert!(!consensus.is_started());
    (vec![a, b, c, d], consensus)
}

#[test]
fn l7_1_non_onboarding_catchup_pins_target_epoch_while_onboarding_still_raises() {
    let epoch_len = 4;
    let (peers, consensus) = setup_four_node_catchup(epoch_len, 2);
    let (a, b, c, d) = (&peers[0], &peers[1], &peers[2], &peers[3]);
    assert_eq!(consensus.catchup_target_epoch(), Some(2));

    // Mid-transfer higher-epoch PrePrepares MUST NOT slide non-onboarding target_epoch forward.
    consensus
        .on_message(epoch_boundary_pre_prepare(3, 12, b))
        .unwrap();
    consensus
        .on_message(epoch_boundary_pre_prepare(4, 16, c))
        .unwrap();
    assert_eq!(
        consensus.catchup_target_epoch(),
        Some(2),
        "non-onboarding CatchUp must keep target_epoch pinned at 2"
    );

    // Completing epochs 0 and 1 finishes CatchUp at pinned target_epoch 2.
    consensus
        .on_block_transfer_response(&b.member, make_epoch_certs(0, 0, epoch_len, b, &[a, b, c]))
        .unwrap();
    assert!(!consensus.is_started());
    consensus
        .on_block_transfer_response(&b.member, make_epoch_certs(1, 4, epoch_len, b, &[a, b, c]))
        .unwrap();
    assert!(
        consensus.is_started(),
        "CatchUp must complete at pinned target_epoch 2 rather than chasing epoch 4"
    );
    assert_eq!(consensus.ordering_topology().0, 2);

    // Contrast check: onboarding CatchUp preserves raising target_epoch on higher peer PrePrepare.
    let ids: Vec<SequencerIdentity> = (1..=4)
        .map(|i| SequencerIdentity::generate(&format!("seq{i}")))
        .collect();
    let id_refs: Vec<&SequencerIdentity> = ids.iter().collect();
    let (namespace, genesis_txs) = build_bft_genesis("rustsync", &id_refs, &[], &[], 4).unwrap();
    let id5 = SequencerIdentity::generate("seq5");
    let store = Arc::new(
        TopologyStore::from_genesis(
            &format!("rustsync::{namespace}"),
            0,
            &id5.member(),
            genesis_txs,
        )
        .unwrap(),
    );
    let reg_onboard = Arc::new(Registry::default());
    for m in store.registered_members() {
        reg_onboard.insert(m);
    }
    let dir = std::env::temp_dir().join(format!(
        "oltenrs-l7-onboard-pin-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let onboard_c = Consensus::new(
        id5.member(),
        id5.signing_key.seed(),
        id5.signing_key.fingerprint.clone(),
        Some(4),
        reg_onboard,
    );
    onboard_c.persist_to(&dir.join("bft.state")).unwrap();
    let mut p2_ep2 = PolicyState::first(
        &ids.iter()
            .map(SequencerIdentity::member)
            .collect::<Vec<_>>(),
        4,
    );
    p2_ep2.epoch_number = 2;
    p2_ep2.start_block = 8;
    let mut map5 = std::collections::BTreeMap::new();
    map5.insert(
        id5.member(),
        NodeActiveAt {
            timestamp: 200,
            start_epoch_number: Some(2),
            first_block_number_in_start_epoch: Some(8),
            start_epoch_topology_query_timestamp: Some(100),
            start_epoch_could_alter_ordering_topology: Some(false),
            previous_bft_time: Some(150),
            previous_epoch_topology_query_timestamp: Some(50),
            leader_selection_policy_state: Some(RawPolicyState::from(&p2_ep2)),
        },
    );
    let snap = SequencerSnapshotData {
        latest_timestamp: 150,
        last_block_height: 7,
        previous_timestamps: std::collections::BTreeMap::new(),
        status_now: 200,
        earliest_event_timestamp: 100,
        members: vec![],
        additional: Some(ImplementationSpecificInfo {
            implementation_name: "BlockSequencer".into(),
            info: SequencerSnapshotAdditionalInfo {
                node_active_at: map5,
            }
            .to_bytes(),
        }),
        in_flight_aggregations: vec![],
        traffic_purchased: vec![],
        traffic_consumed: vec![],
    };
    let kind = onboard_c.apply_onboarding_snapshot(&store, &snap).unwrap();
    assert!(matches!(kind, BootstrapKind::Onboarding { .. }));
    assert_eq!(onboard_c.catchup_target_epoch(), Some(2));
    let id1_peer = Peer {
        member: ids[0].member(),
        key: ed25519_dalek::SigningKey::from_bytes(&ids[0].signing_key.seed()),
        fingerprint: ids[0].signing_key.fingerprint.clone(),
    };
    onboard_c
        .on_message(epoch_boundary_pre_prepare(5, 20, &id1_peer))
        .unwrap();
    assert_eq!(
        onboard_c.catchup_target_epoch(),
        Some(5),
        "onboarding CatchUp must still raise target_epoch to peer epoch"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = d;
}

#[test]
fn l7_2_parallel_five_epoch_prefetch_buffers_out_of_order_and_settles_immediately() {
    let epoch_len = 4;
    let dir = std::env::temp_dir().join(format!(
        "oltenrs-l7-prefetch-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let a = peer("a", 1);
    let b = peer("b", 2);
    let c = peer("c", 3);
    let d = peer("d", 4);
    let registry = make_registry(&[&a, &b, &c, &d]);
    let mut nodes = vec![
        a.member.clone(),
        b.member.clone(),
        c.member.clone(),
        d.member.clone(),
    ];
    nodes.sort();
    let consensus = Consensus::new(
        a.member.clone(),
        [1; 32],
        a.fingerprint.clone(),
        Some(epoch_len),
        registry,
    );
    consensus.set_nodes(nodes);
    consensus.persist_to(&dir.join("bft.state")).unwrap();

    let delivered = Arc::new(std::sync::Mutex::new(Vec::<(i64, i64)>::new()));
    let delivered_sink = Arc::clone(&delivered);
    consensus.set_sink(Arc::new(move |req: OutputRequest| {
        let _ = req;
    }));
    consensus.set_block_end_sink(Arc::new(move |block, time, _| {
        delivered_sink.lock().unwrap().push((block, time));
        false
    }));

    let (tx_b, mut rx_b) = tokio::sync::mpsc::channel(32);
    let (tx_c, mut rx_c) = tokio::sync::mpsc::channel(32);
    let (tx_d, mut rx_d) = tokio::sync::mpsc::channel(32);
    consensus.register_peer(&b.member, tx_b);
    consensus.register_peer(&c.member, tx_c);
    consensus.register_peer(&d.member, tx_d);

    // Join at epoch 7 from epoch 0 -> requests 0, 1, 2, 3, 4 (5 epochs in flight!).
    consensus
        .on_message(epoch_boundary_pre_prepare(7, 7 * epoch_len, &b))
        .unwrap();
    let mut initial_epochs = drain_block_requests(&mut rx_b);
    initial_epochs.extend(drain_block_requests(&mut rx_c));
    initial_epochs.extend(drain_block_requests(&mut rx_d));
    initial_epochs.sort_unstable();
    assert_eq!(
        initial_epochs,
        vec![0, 1, 2, 3, 4],
        "must prefetch up to 5 epochs in flight (current 0 + future 1..=4)"
    );

    // Negative controls on prefetched responses:
    // (a) Forged / insufficient-quorum response for prefetched epoch 2 is dropped whole.
    consensus
        .on_block_transfer_response(&c.member, make_epoch_certs(2, 8, epoch_len, &c, &[&b, &c]))
        .unwrap();
    assert!(
        consensus.catchup_prefetched_epochs().is_empty(),
        "2 commits (below strong quorum 3 of 4) must not enter prefetched buffer"
    );
    // (b) Response for epoch 7 (target_epoch itself, outside accept window) is dropped.
    consensus
        .on_block_transfer_response(
            &c.member,
            make_epoch_certs(7, 28, epoch_len, &c, &[&a, &b, &c]),
        )
        .unwrap();
    assert!(consensus.catchup_prefetched_epochs().is_empty());

    // Deliver prefetched epochs 4, 2, 3, 1 out of order BEFORE epoch 0 arrives!
    for ep in [4, 2, 3, 1] {
        consensus
            .on_block_transfer_response(
                &c.member,
                make_epoch_certs(ep, ep * epoch_len, epoch_len, &c, &[&a, &b, &c]),
            )
            .unwrap();
    }
    assert_eq!(consensus.catchup_prefetched_epochs(), vec![1, 2, 3, 4]);
    assert!(!consensus.is_started());

    // Deliver epoch 0 -> epochs 0..=4 settle immediately without intermediate ticks,
    // persisting .certs files for 0..=4 and requesting 5 + prefetching 6!
    consensus
        .on_block_transfer_response(
            &b.member,
            make_epoch_certs(0, 0, epoch_len, &b, &[&a, &b, &c]),
        )
        .unwrap();
    assert!(!consensus.is_started(), "epochs 5 and 6 still remain");
    assert!(consensus.catchup_prefetched_epochs().is_empty());
    for ep in 0..=4 {
        assert!(
            dir.join("bft.epochs").join(format!("{ep}.certs")).is_file(),
            "settled epoch {ep} must be persisted for serving"
        );
    }
    let mut next_epochs = drain_block_requests(&mut rx_b);
    next_epochs.extend(drain_block_requests(&mut rx_c));
    next_epochs.extend(drain_block_requests(&mut rx_d));
    next_epochs.sort_unstable();
    assert_eq!(
        next_epochs,
        vec![5, 6],
        "after settling 0..=4, must immediately request 5 and prefetch 6 (capped at target - 1)"
    );

    // Complete 6 out-of-order, then 5 -> settles 5 and 6 immediately and joins epoch 7!
    consensus
        .on_block_transfer_response(
            &d.member,
            make_epoch_certs(6, 24, epoch_len, &d, &[&a, &b, &c]),
        )
        .unwrap();
    consensus
        .on_block_transfer_response(
            &b.member,
            make_epoch_certs(5, 20, epoch_len, &b, &[&a, &b, &c]),
        )
        .unwrap();
    assert!(
        consensus.is_started(),
        "must join epoch 7 once 5 and 6 settle"
    );
    assert_eq!(consensus.ordering_topology().0, 7);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn l7_3_single_peer_4s_timeout_rotation_and_empty_peer_senders_fallback() {
    let epoch_len = 4;
    let (peers, consensus) = setup_four_node_catchup(epoch_len, 1);
    let (_a, b, c, d) = (&peers[0], &peers[1], &peers[2], &peers[3]);

    // Case A: fallback when `peer_senders` is empty (`add_sender` only).
    let (fb_tx, mut fb_rx) = tokio::sync::mpsc::channel(8);
    consensus.add_sender(fb_tx);
    let t_fb = Instant::now();
    consensus.tick_at(t_fb).unwrap();
    assert_eq!(
        drain_block_requests(&mut fb_rx),
        vec![0],
        "isolated tests without peer_senders must fall back cleanly to senders"
    );

    // Case B: with `peer_senders` registered, each request goes to strictly 1 peer and rotates every 4s.
    let (tx_b, mut rx_b) = tokio::sync::mpsc::channel(16);
    let (tx_c, mut rx_c) = tokio::sync::mpsc::channel(16);
    let (tx_d, mut rx_d) = tokio::sync::mpsc::channel(16);
    consensus.register_peer(&b.member, tx_b);
    consensus.register_peer(&c.member, tx_c);
    consensus.register_peer(&d.member, tx_d);

    let t0 = t_fb + Duration::from_secs(4);
    consensus.tick_at(t0).unwrap();
    let counts_0 = [
        drain_block_requests(&mut rx_b).len(),
        drain_block_requests(&mut rx_c).len(),
        drain_block_requests(&mut rx_d).len(),
    ];
    assert_eq!(
        counts_0.iter().sum::<usize>(),
        1,
        "must query 1 peer at a time"
    );
    assert_eq!(
        drain_block_requests(&mut fb_rx).len(),
        0,
        "must not broadcast to senders when peer_senders is populated"
    );

    // Before 4s (e.g. 3.999s, strictly > 3s old cadence): NO retry sent!
    consensus
        .tick_at(t0 + Duration::from_millis(3_999))
        .unwrap();
    assert_eq!(drain_block_requests(&mut rx_b).len(), 0);
    assert_eq!(drain_block_requests(&mut rx_c).len(), 0);
    assert_eq!(drain_block_requests(&mut rx_d).len(), 0);

    // At 4s: rotates to the next single peer.
    consensus.tick_at(t0 + Duration::from_secs(4)).unwrap();
    let counts_1 = [
        drain_block_requests(&mut rx_b).len(),
        drain_block_requests(&mut rx_c).len(),
        drain_block_requests(&mut rx_d).len(),
    ];
    assert_eq!(counts_1.iter().sum::<usize>(), 1);
    assert_ne!(
        counts_0, counts_1,
        "4s timeout must rotate to a different peer"
    );

    // At 8s: rotates to the third peer.
    consensus.tick_at(t0 + Duration::from_secs(8)).unwrap();
    let counts_2 = [
        drain_block_requests(&mut rx_b).len(),
        drain_block_requests(&mut rx_c).len(),
        drain_block_requests(&mut rx_d).len(),
    ];
    assert_eq!(counts_2.iter().sum::<usize>(), 1);
    assert_ne!(counts_1, counts_2);
    assert_ne!(counts_0, counts_2);
}

#[test]
fn l7_4_explicit_empty_block_response_server_and_immediate_rotation() {
    // Part 1: Server sends explicit empty v31 BlockResponse for active and missing-earlier epochs (<= active_epoch),
    // while keeping future epochs (> active_epoch) silent.
    let a = peer("a", 1);
    let b = peer("b", 2);
    let c = peer("c", 3);
    let d = peer("d", 4);
    let registry = make_registry(&[&a, &b, &c, &d]);
    let mut nodes = vec![
        a.member.clone(),
        b.member.clone(),
        c.member.clone(),
        d.member.clone(),
    ];
    nodes.sort();
    let server = Consensus::new(
        a.member.clone(),
        [1; 32],
        a.fingerprint,
        Some(4),
        Arc::clone(&registry),
    );
    server.set_nodes(nodes.clone());
    let dir = std::env::temp_dir().join(format!(
        "oltenrs-l7-srv-empty-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    // Resume server at active_epoch = 2 without persisting epoch 1 certs (missing-earlier epoch).
    let mut pol2 = PolicyState::first(&nodes, 4);
    pol2.epoch_number = 2;
    pol2.start_block = 8;
    std::fs::write(dir.join("bft.policy"), pol2.to_text()).unwrap();
    server.persist_to(&dir.join("bft.state")).unwrap();
    server.start_genesis_or_resume().unwrap();

    let (tx_srv, mut rx_srv) = tokio::sync::mpsc::channel(8);
    server.register_peer(&b.member, tx_srv);
    assert!(
        server
            .on_block_transfer_request(&b.member, 1, StateTransferVersion::V31)
            .unwrap(),
        "active node missing earlier epoch 1 (<= active_epoch 2) must send explicit empty BlockResponse"
    );
    let msg = rx_srv.try_recv().expect("empty BlockResponse sent");
    let Some(bft::bft_ordering_message_body::Message::StateTransferMessage(signed_resp)) =
        msg.body.and_then(|body| body.message)
    else {
        panic!("expected StateTransferMessage");
    };
    let inner = canton_bft_orderer::wire::unwrap_versioned(&signed_resp.message, 31).unwrap();
    let v31_msg = v31::StateTransferMessage::decode(inner.as_slice()).unwrap();
    match v31_msg.message {
        Some(v31::state_transfer_message::Message::BlockResponse(r)) => {
            assert!(r.commit_certificates.is_empty());
        }
        other => panic!("expected empty v31 BlockResponse, got {other:?}"),
    }
    assert!(
        !server
            .on_block_transfer_request(&b.member, 3, StateTransferVersion::V31)
            .unwrap(),
        "future epoch 3 (> active_epoch 2) must remain silent"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // Part 2: Receiver rotates immediately on empty BlockResponse for BOTH current and prefetched epochs,
    // without skipping prefetched epochs on empty quorum!
    let (_peers, client) = setup_four_node_catchup(4, 3);
    let (tx_b, mut rx_b) = tokio::sync::mpsc::channel(16);
    let (tx_c, mut rx_c) = tokio::sync::mpsc::channel(16);
    let (tx_d, mut rx_d) = tokio::sync::mpsc::channel(16);
    client.register_peer(&b.member, tx_b);
    client.register_peer(&c.member, tx_c);
    client.register_peer(&d.member, tx_d);

    let t0 = Instant::now();
    client.tick_at(t0).unwrap();

    // Find which peer was asked for current epoch 0 and which for prefetched epoch 2.
    let reqs_b = drain_block_requests(&mut rx_b);
    let reqs_c = drain_block_requests(&mut rx_c);
    let reqs_d = drain_block_requests(&mut rx_d);
    let owner_of = |ep: i64| -> &Peer {
        if reqs_b.contains(&ep) {
            &b
        } else if reqs_c.contains(&ep) {
            &c
        } else if reqs_d.contains(&ep) {
            &d
        } else {
            panic!("epoch {ep} was not requested: b={reqs_b:?} c={reqs_c:?} d={reqs_d:?}")
        }
    };
    let ep0_peer = owner_of(0);
    let ep1_peer = owner_of(1);
    let ep2_peer = owner_of(2);

    // Fulfill ep1 from ep1_peer first if ep0_peer == ep2_peer so ep0_peer's in-flight queue is unambiguous.
    // With 3 peers and 3 epochs (0,1,2) staggered by cursor, all 3 peers are distinct!
    assert_ne!(ep0_peer.member, ep2_peer.member);
    assert_ne!(ep0_peer.member, ep1_peer.member);

    // Empty response from ep0_peer (1 < weak_quorum 2): must NOT skip epoch 0 and must immediately rotate to another peer!
    client.on_empty_transferred_epoch(&ep0_peer.member).unwrap();
    let rotated_0: Vec<(&Peer, Vec<i64>)> = [
        (&b, drain_block_requests(&mut rx_b)),
        (&c, drain_block_requests(&mut rx_c)),
        (&d, drain_block_requests(&mut rx_d)),
    ]
    .into_iter()
    .filter(|(_, eps)| !eps.is_empty())
    .collect();
    assert_eq!(
        rotated_0.len(),
        1,
        "empty below weak quorum must immediately rotate epoch 0 to 1 untried peer: {rotated_0:?}"
    );
    assert_eq!(rotated_0[0].1, vec![0]);
    assert_ne!(rotated_0[0].0.member, ep0_peer.member);

    // Empty responses from two distinct peers for prefetched epoch 2: must rotate immediately on first empty,
    // and MUST NOT skip prefetched epoch 2 even after weak quorum empties!
    client.on_empty_transferred_epoch(&ep2_peer.member).unwrap();
    let rotated_2: Vec<(&Peer, Vec<i64>)> = [
        (&b, drain_block_requests(&mut rx_b)),
        (&c, drain_block_requests(&mut rx_c)),
        (&d, drain_block_requests(&mut rx_d)),
    ]
    .into_iter()
    .filter(|(_, eps)| !eps.is_empty())
    .collect();
    assert_eq!(rotated_2.len(), 1);
    assert_eq!(rotated_2[0].1, vec![2]);
    assert_ne!(rotated_2[0].0.member, ep2_peer.member);
    let second_ep2_peer = rotated_2[0].0;
    client
        .on_empty_transferred_epoch(&second_ep2_peer.member)
        .unwrap();
    assert!(
        !client.is_started(),
        "empty quorum on prefetched epoch 2 must NEVER skip or terminate catchup"
    );
    assert_eq!(client.catchup_target_epoch(), Some(3));
}

#[test]
fn l7_5_pending_queue_enforces_per_node_quota_and_total_cap() {
    let a = peer("a", 1);
    let b = peer("b", 2);
    let c = peer("c", 3);
    let d = peer("d", 4);
    let registry = make_registry(&[&a, &b, &c, &d]);
    let mut nodes = vec![
        a.member.clone(),
        b.member.clone(),
        c.member.clone(),
        d.member.clone(),
    ];
    nodes.sort();
    let consensus = Consensus::new(a.member, [1; 32], a.fingerprint, Some(4), registry);
    consensus.set_nodes(nodes);

    // Trigger CatchUp so incoming PBFT messages queue into `self.pending`.
    consensus
        .on_message(epoch_boundary_pre_prepare(2, 8, &b))
        .unwrap();
    assert_eq!(consensus.pending_len(), 0);

    // Single noisy peer `b` floods > MAX_PENDING_PER_NODE commits: capped at MAX_PENDING_PER_NODE (256).
    for block in 0..(Consensus::MAX_PENDING_PER_NODE as i64 + 100) {
        let msg = signed(
            &b,
            &commit_message(2, block, 0, &b.member, vec![1; 34], block + 1),
        );
        consensus.on_message(msg).unwrap();
    }
    assert_eq!(
        consensus.pending_len(),
        Consensus::MAX_PENDING_PER_NODE,
        "single noisy sender must be capped at MAX_PENDING_PER_NODE"
    );

    // Honest peers `c` and `d` can still enqueue their messages without starvation.
    for honest in [&c, &d] {
        for block in 0..50 {
            let msg = signed(
                honest,
                &commit_message(2, block, 0, &honest.member, vec![2; 34], block + 1),
            );
            consensus.on_message(msg).unwrap();
        }
    }
    assert_eq!(
        consensus.pending_len(),
        Consensus::MAX_PENDING_PER_NODE + 100,
        "honest peers must not be starved by a noisy peer filling pending"
    );

    // Across many distinct senders, total pending capacity is capped cleanly at MAX_PENDING_TOTAL (4096).
    for sender_idx in 0..20usize {
        let p = peer(&format!("flood-{sender_idx}"), 20 + sender_idx as u8);
        for block in 0..Consensus::MAX_PENDING_PER_NODE as i64 {
            let msg = signed(
                &p,
                &commit_message(2, block, 0, &p.member, vec![3; 34], block + 1),
            );
            consensus.on_message(msg).unwrap();
        }
    }
    assert_eq!(
        consensus.pending_len(),
        Consensus::MAX_PENDING_TOTAL,
        "total pending queue must stay bounded at MAX_PENDING_TOTAL"
    );
}
