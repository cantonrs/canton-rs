use super::*;

#[test]
fn poisoned_nodes_mutex_recovers_topology_instead_of_dropping_peers() {
    let reg = Arc::new(Registry::default());
    let consensus = Consensus::new(
        "SEQ::self::1220aa".into(),
        [7u8; 32],
        "1220aa".into(),
        Some(10),
        reg,
    );
    consensus.set_nodes(vec![
        "SEQ::self::1220aa".into(),
        "SEQ::peer-b::1220bb".into(),
    ]);

    let nodes_arc = Arc::clone(&consensus.nodes);
    let res = std::thread::spawn(move || {
        let _g = nodes_arc.lock().expect("lock nodes to poison");
        panic!("simulated panic while holding Consensus::nodes mutex");
    })
    .join();
    assert!(res.is_err(), "spawning thread must panic to poison mutex");

    let (_epoch, ep_nodes, _leaders, _blacklisted) = consensus.ordering_topology();
    assert!(
        ep_nodes.iter().any(|n| n == "SEQ::peer-b::1220bb"),
        "ordering_topology must recover poisoned nodes mutex instead of dropping peer-b: {ep_nodes:?}"
    );
}

#[test]
fn poisoned_batches_mutex_recovers_stored_batch() {
    use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
        availability_message, bft_ordering_message_body::Message, Batch, BatchRequest,
        OrderingRequest,
    };
    use prost::Message as _;

    let reg = Arc::new(Registry::default());
    let consensus = Consensus::new(
        "SEQ::self::1220aa".into(),
        [7u8; 32],
        "1220aa".into(),
        Some(10),
        reg,
    );
    let batch_id = b"batch-poison-test".to_vec();
    let expected_batch = Batch {
        ordering_requests: vec![OrderingRequest {
            trace_context: String::new(),
            tag: "send".into(),
            message_id: "m1".into(),
            payload: b"payload".to_vec(),
            ordering_start_instant: None,
        }],
        epoch_number: 3,
    };
    {
        let mut bmap = lock_or_recover(&consensus.batches, "batches");
        bmap.insert(batch_id.clone(), expected_batch.clone());
    }

    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    consensus.register_peer("SEQ::peer-c::1220cc", tx);

    let res = std::thread::scope(|s| {
        s.spawn(|| {
            let _g = consensus.batches.lock().expect("lock batches to poison");
            panic!("simulated panic while holding Consensus::batches mutex");
        })
        .join()
    });
    assert!(
        res.is_err(),
        "spawning thread must panic to poison batches mutex"
    );

    consensus.on_batch_request(
        "SEQ::peer-c::1220cc",
        BatchRequest {
            batch_id: batch_id.clone(),
            epoch_number: 3,
        },
    );
    let msg = rx
        .try_recv()
        .expect("on_batch_request must recover poisoned batches mutex instead of dropping batch");
    let Some(Message::AvailabilityMessage(signed)) = msg.body.and_then(|b| b.message) else {
        panic!("expected AvailabilityMessage");
    };
    let inner = canton_bft_orderer::wire::unwrap_versioned(&signed.message, 30).expect("unwrap");
    let avail = canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::AvailabilityMessage::decode(inner.as_slice()).expect("decode avail");
    let Some(availability_message::Message::BatchResponse(resp)) = avail.message else {
        panic!("expected BatchResponse");
    };
    assert_eq!(resp.batch_id, batch_id);
    assert_eq!(resp.batch, Some(expected_batch));
}

#[test]
fn poisoned_node_lock_halts_tick_with_error() {
    let reg = Arc::new(Registry::default());
    let consensus = Consensus::new(
        "SEQ::self::1220aa".into(),
        [7u8; 32],
        "1220aa".into(),
        Some(10),
        reg,
    );
    consensus.set_nodes(vec![
        "SEQ::self::1220aa".into(),
        "SEQ::peer-b::1220bb".into(),
    ]);
    consensus
        .start_genesis_or_resume()
        .expect("start genesis node");
    assert!(consensus.is_started());

    std::thread::scope(|s| {
        let h = s.spawn(|| {
            let _g = consensus.node.lock().expect("lock node to poison");
            panic!("deliberate test poison of Consensus::node");
        });
        assert!(h.join().is_err());
    });
    assert!(consensus.node.is_poisoned());
    assert!(
        !consensus.is_started(),
        "poisoned node mutex must report not started"
    );

    let err = consensus
        .tick()
        .expect_err("poisoned node lock must halt tick() with error instead of recovering");
    assert!(
        err.contains("node") && err.contains("poisoned"),
        "expected poisoned node error message, got: {err}"
    );
}

/// A signed consensus message of `from` for a block, as a peer would send it (the signature is not checked on this path).
fn signed_consensus(
    epoch: i64,
    block: i64,
    from: &str,
    kind: canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::consensus_message::Message,
) -> SignedMessage {
    use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
        BlockMetadata, ConsensusMessage,
    };
    use prost::Message as _;
    let inner = ConsensusMessage {
        block_metadata: Some(BlockMetadata {
            epoch_number: epoch,
            block_number: block,
        }),
        view_number: 0,
        from: from.into(),
        message: Some(kind),
    };
    SignedMessage {
        message: canton_bft_orderer::wire::wrap_versioned(30, &inner.encode_to_vec()),
        from: from.into(),
        signature: None,
    }
}

fn commit_of(epoch: i64, block: i64, from: &str) -> SignedMessage {
    use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
        consensus_message::Message, Commit,
    };
    signed_consensus(
        epoch,
        block,
        from,
        Message::Commit(Commit {
            block_hash: vec![1; 32],
            local_timestamp: block,
        }),
    )
}

fn file_less_consensus() -> Consensus {
    Consensus::new(
        "SEQ::self::1220aa".into(),
        [7u8; 32],
        "1220aa".into(),
        Some(40),
        Arc::new(Registry::default()),
    )
}

/// Regression (2026-12-01, `da-hub-multi-sv` sv1..sv4 at 3.6 GiB): without an `ord_store` the PBFT cache was never pruned. Drives the real
/// `record_pbft_messages` + `after_events` path the way `on_message` and the node do, for 30 epochs of 40 blocks.
#[test]
fn recent_pbft_stays_bounded_without_ord_store() {
    let consensus = file_less_consensus();
    let senders = ["SEQ::a::1", "SEQ::b::2", "SEQ::c::3", "SEQ::d::4"];
    let (epochs, length) = (30i64, 40i64);
    let mut peak = 0usize;
    for epoch in 0..epochs {
        for offset in 0..length {
            let block = epoch * length + offset;
            let commits: Vec<SignedMessage> =
                senders.iter().map(|s| commit_of(epoch, block, s)).collect();
            consensus
                .record_pbft_messages(&commits, true, true)
                .expect("record");
            consensus
                .after_events(vec![canton_bft_orderer::node::Event::BlockOrdered {
                    epoch,
                    block,
                    empty: true,
                }])
                .expect("after_events");
            peak = peak.max(lock_or_recover(&consensus.recent_pbft, "recent_pbft").len());
        }
    }
    let kept = lock_or_recover(&consensus.recent_pbft, "recent_pbft").len();
    let total = usize::try_from(epochs * length).expect("fits");
    let window = usize::try_from(3 * length).expect("fits");
    assert!(
        peak <= window,
        "the PBFT cache must stay within three epochs ({window} blocks) without an ord_store: peak {peak}, kept {kept} of {total} blocks"
    );
}

#[test]
fn recent_pbft_window_keeps_previous_epoch_for_deduplication() {
    let mut cache = pbft_cache::RecentPbft::default();
    let old = commit_of(4, 170, "SEQ::a::1");
    let previous = commit_of(5, 210, "SEQ::a::1");
    let key_of = |m: &SignedMessage| pbft_discriminator(m).expect("consensus message");
    assert!(cache.insert(key_of(&old), &old));
    assert!(cache.insert(key_of(&previous), &previous));
    assert!(
        !cache.insert(key_of(&previous), &previous),
        "same sender and key is a duplicate"
    );
    cache.on_block_ordered(6);
    assert_eq!(cache.block(5, 210).len(), 1, "epoch before is kept");
    assert!(cache.block(4, 170).is_empty(), "two epochs back goes");
    assert!(
        !cache.insert(key_of(&previous), &previous),
        "a retransmission of the epoch before is still recognised as a duplicate"
    );
    // a later BlockOrdered of an older epoch never widens the window back
    cache.on_block_ordered(3);
    assert!(cache.block(4, 170).is_empty());
}

#[test]
fn recent_pbft_cap_evicts_far_future_epochs_and_keeps_window() {
    let mut cache = pbft_cache::RecentPbft::default();
    cache.on_block_ordered(10);
    let in_window = commit_of(10, 400, "SEQ::a::1");
    let key_of = |m: &SignedMessage| pbft_discriminator(m).expect("consensus message");
    cache.insert(key_of(&in_window), &in_window);
    // a node that stopped ordering at epoch 10 while peers send far later epochs
    for block in 0..i64::try_from(2 * pbft_cache::MAX_CACHED_BLOCKS).expect("fits") {
        let future = commit_of(50 + block / 40, 10_000 + block, "SEQ::b::2");
        cache.insert(key_of(&future), &future);
        cache.enforce_cap();
    }
    assert!(cache.len() <= pbft_cache::MAX_CACHED_BLOCKS);
    assert_eq!(
        cache.block(10, 400).len(),
        1,
        "the ordered window is never evicted by the cap"
    );
}

#[test]
fn recent_pbft_cap_before_any_ordering_drops_oldest() {
    let mut cache = pbft_cache::RecentPbft::default();
    let key_of = |m: &SignedMessage| pbft_discriminator(m).expect("consensus message");
    let n = i64::try_from(pbft_cache::MAX_CACHED_BLOCKS).expect("fits") + 10;
    for block in 0..n {
        let m = commit_of(block / 40, block, "SEQ::a::1");
        cache.insert(key_of(&m), &m);
        cache.enforce_cap();
    }
    assert_eq!(cache.len(), pbft_cache::MAX_CACHED_BLOCKS);
    assert!(cache.block(0, 0).is_empty(), "the oldest went");
    assert_eq!(
        cache.block((n - 1) / 40, n - 1).len(),
        1,
        "the newest stayed"
    );
}

/// A released block clears the retry timestamps of its batches (`OutputState::asked` grew by one entry per missing batch forever before).
#[test]
fn released_block_forgets_batch_retry_timestamps() {
    use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::Batch;
    let consensus = file_less_consensus();
    let id = b"late-batch".to_vec();
    consensus.lock_output().expect("output").waiting.push_back((
        0,
        0,
        1_000,
        false,
        "SEQ::a::1".into(),
        vec![canton_bft_orderer::node::BatchRef {
            id: id.clone(),
            epoch: 0,
            ackers: vec!["SEQ::a::1".into()],
        }],
    ));
    consensus.release_output().expect("release while missing");
    assert!(
        consensus
            .lock_output()
            .expect("output")
            .asked
            .contains_key(&id),
        "a missing batch is asked for"
    );
    lock_or_recover(&consensus.batches, "batches").insert(
        id,
        Batch {
            ordering_requests: Vec::new(),
            epoch_number: 0,
        },
    );
    consensus.release_output().expect("release once present");
    let output = consensus.lock_output().expect("output");
    assert!(output.waiting.is_empty(), "the block went out");
    assert!(
        output.asked.is_empty(),
        "the retry timestamp of an output batch must go: {:?}",
        output.asked.keys().collect::<Vec<_>>()
    );
}

#[test]
fn output_boundary_file_keeps_newest_lines_and_cuts_legacy_files() {
    let dir = std::env::temp_dir().join(format!(
        "bft-output-boundary-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("bft.output_boundary");
    // a legacy append-only file of 12,000 epochs
    let legacy: String = (0..12_000i64)
        .map(|e| format!("{} {}\n", e * 40 + 39, e * 1_000))
        .collect();
    std::fs::write(&path, legacy).expect("legacy");
    storage::append_output_boundary(&path, 480_039, 12_000_000).expect("append");
    let text = std::fs::read_to_string(&path).expect("read");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), storage::OUTPUT_BOUNDARY_KEEP);
    assert_eq!(lines.last().copied(), Some("480039 12000000"));
    assert_eq!(
        lines.first().copied(),
        Some(format!("{} {}", (12_000 - 63) * 40 + 39, (12_000 - 63) * 1_000).as_str()),
        "the newest legacy lines are kept, in order"
    );
    // a fresh file starts with one line
    let fresh = dir.join("fresh.output_boundary");
    storage::append_output_boundary(&fresh, 39, 5).expect("fresh");
    assert_eq!(std::fs::read_to_string(&fresh).expect("read"), "39 5\n");
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

fn four_node_consensus(me: &str) -> Consensus {
    let consensus = Consensus::new(
        me.into(),
        [7u8; 32],
        "1220aa".into(),
        Some(10),
        Arc::new(Registry::default()),
    );
    consensus.set_nodes(
        ["SEQ::a::1", "SEQ::b::2", "SEQ::c::3", "SEQ::d::4"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
    );
    consensus
}

/// U-71: a running node that a weak quorum of its peers (2 of 4) left two epochs behind stops its consensus and keeps the leader selection state of
/// its epoch to transfer from; one peer, or peers one epoch ahead, are not enough (negative controls).
#[test]
fn a_running_node_left_two_epochs_behind_by_a_weak_quorum_falls_back_to_catch_up() {
    let consensus = four_node_consensus("SEQ::a::1");
    consensus.start_genesis_or_resume().expect("start");
    assert!(consensus.is_started());
    consensus
        .observe_peer_epoch("SEQ::b::2", 1)
        .expect("observe");
    consensus
        .observe_peer_epoch("SEQ::c::3", 1)
        .expect("observe");
    assert!(
        consensus.is_started(),
        "one epoch ahead is not behind enough"
    );
    consensus
        .observe_peer_epoch("SEQ::b::2", 2)
        .expect("observe");
    assert!(
        consensus.is_started(),
        "one node two epochs ahead is not a weak quorum"
    );
    consensus
        .observe_peer_epoch("SEQ::a::1", 9)
        .expect("observe");
    consensus
        .observe_peer_epoch("SEQ::x::9", 9)
        .expect("observe");
    assert!(
        consensus.is_started(),
        "this node itself and strangers do not count"
    );
    consensus
        .observe_peer_epoch("SEQ::c::3", 2)
        .expect("observe");
    assert!(
        !consensus.is_started(),
        "two of four peers two epochs ahead: catch up"
    );
    let kept = lock_or_recover(&consensus.persisted_policy, "persisted_policy")
        .clone()
        .expect("the state to transfer from");
    assert_eq!(
        kept.epoch_number, 0,
        "the transfer starts at the epoch the node was in"
    );
}

fn certified(block: i64) -> Vec<u8> {
    use prost::Message as _;
    canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::CommitCertificate {
        pre_prepare: Some(commit_of(0, block, "SEQ::b::2")),
        commits: vec![commit_of(0, block, "SEQ::c::3")],
    }
    .encode_to_vec()
}

fn epoch_events(epoch: i64, blocks: std::ops::Range<i64>) -> Vec<canton_bft_orderer::node::Event> {
    let mut events = vec![canton_bft_orderer::node::Event::EpochStarted {
        epoch,
        start_block: blocks.start,
    }];
    for block in blocks {
        events.push(canton_bft_orderer::node::Event::BlockCertified {
            epoch,
            block,
            certificate: certified(block),
        });
    }
    events
}

fn state_transfer_answers(
    rx: &mut tokio::sync::mpsc::Receiver<BftOrderingMessage>,
) -> Vec<(i32, Vec<u8>)> {
    use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::bft_ordering_message_body::Message;
    let mut out = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        let Some(Message::StateTransferMessage(signed)) = msg.body.and_then(|b| b.message) else {
            panic!("expected a state transfer message");
        };
        assert_eq!(signed.from, "SEQ::a::1");
        assert!(signed.signature.is_some(), "the answer is signed");
        let version = if canton_bft_orderer::wire::unwrap_versioned(&signed.message, 31).is_ok() {
            31
        } else {
            30
        };
        let inner =
            canton_bft_orderer::wire::unwrap_versioned(&signed.message, version).expect("framed");
        out.push((version, inner));
    }
    out
}

/// U-71: a node with a state file keeps the certificates of each completed epoch and answers a `BlockTransferRequest` with them, framed as the
/// request was (v31: one list; v30: one per certificate). An epoch it has not completed gets no answer; one older than all it keeps an empty one.
#[test]
fn a_node_with_a_state_file_serves_completed_epochs_by_state_transfer() {
    use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::{v30, v31};
    use prost::Message as _;
    let dir = std::env::temp_dir().join(format!(
        "bft-st-server-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("dir");
    let consensus = four_node_consensus("SEQ::a::1");
    consensus.set_retained_epochs(2);
    consensus
        .persist_to(&dir.join("bft.state"))
        .expect("persist");
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    consensus.register_peer("SEQ::d::4", tx);

    consensus.keep_certified(&epoch_events(0, 0..10));
    assert!(
        !consensus
            .on_block_transfer_request("SEQ::d::4", 0, StateTransferVersion::V31)
            .expect("serve"),
        "an epoch in progress is not answered"
    );
    assert!(state_transfer_answers(&mut rx).is_empty());

    consensus.keep_certified(&epoch_events(1, 10..20));
    assert!(
        dir.join("bft.epochs").join("0.certs").exists(),
        "epoch 0 is kept on disk"
    );
    assert!(consensus
        .on_block_transfer_request("SEQ::d::4", 0, StateTransferVersion::V31)
        .expect("serve"));
    let answers = state_transfer_answers(&mut rx);
    assert_eq!(answers.len(), 1, "one v31 response");
    let (version, inner) = &answers[0];
    assert_eq!(*version, 31);
    let Some(v31::state_transfer_message::Message::BlockResponse(r)) =
        v31::StateTransferMessage::decode(inner.as_slice())
            .expect("v31")
            .message
    else {
        panic!("a block response");
    };
    let sent: Vec<Vec<u8>> = r
        .commit_certificates
        .iter()
        .map(|c| c.encode_to_vec())
        .collect();
    assert_eq!(
        sent,
        (0..10).map(certified).collect::<Vec<_>>(),
        "the certificates as ordered, in block order"
    );

    assert!(consensus
        .on_block_transfer_request("SEQ::d::4", 0, StateTransferVersion::V30)
        .expect("serve"));
    let answers = state_transfer_answers(&mut rx);
    assert_eq!(answers.len(), 10, "v30: one response per certificate");
    assert!(answers.iter().all(|(v, inner)| *v == 30
        && matches!(
            v30::StateTransferMessage::decode(inner.as_slice())
                .expect("v30")
                .message,
            Some(v30::state_transfer_message::Message::BlockResponse(
                v30::BlockTransferResponse {
                    commit_certificate: Some(_)
                }
            ))
        )));

    // retention 2: epochs 1 and 2 stay, 0 is pruned and answered empty
    consensus.keep_certified(&epoch_events(2, 20..30));
    consensus.keep_certified(&epoch_events(3, 30..40));
    assert!(consensus
        .on_block_transfer_request("SEQ::d::4", 0, StateTransferVersion::V31)
        .expect("serve"));
    let answers = state_transfer_answers(&mut rx);
    let Some(v31::state_transfer_message::Message::BlockResponse(r)) =
        v31::StateTransferMessage::decode(answers[0].1.as_slice())
            .expect("v31")
            .message
    else {
        panic!("a block response");
    };
    assert!(
        r.commit_certificates.is_empty(),
        "a pruned epoch is answered empty"
    );
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn a_block_transfer_request_is_recognised_in_both_framings() {
    use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::{v30, v31};
    use prost::Message as _;
    let framed = |version: i32, body: Vec<u8>| SignedMessage {
        message: canton_bft_orderer::wire::wrap_versioned(version, &body),
        from: "SEQ::d::4".into(),
        signature: None,
    };
    let v31_request = v31::StateTransferMessage {
        message: Some(v31::state_transfer_message::Message::BlockRequest(
            v30::BlockTransferRequest { epoch: 7 },
        )),
    };
    let v30_request = v30::StateTransferMessage {
        message: Some(v30::state_transfer_message::Message::BlockRequest(
            v30::BlockTransferRequest { epoch: 8 },
        )),
    };
    let v31_response = v31::StateTransferMessage {
        message: Some(v31::state_transfer_message::Message::BlockResponse(
            v30::RetransmissionResponse::default(),
        )),
    };
    assert_eq!(
        block_transfer_request_of(&framed(31, v31_request.encode_to_vec())),
        Some((7, StateTransferVersion::V31))
    );
    assert_eq!(
        block_transfer_request_of(&framed(30, v30_request.encode_to_vec())),
        Some((8, StateTransferVersion::V30))
    );
    assert_eq!(
        block_transfer_request_of(&framed(31, v31_response.encode_to_vec())),
        None
    );
}
