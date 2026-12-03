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

/// U-74 S2, building side through the real path: 40 queued requests make a batch of 32 (`maxRequestsInBatch`); 8 stay queued for the next one.
#[test]
fn a_batch_made_from_the_mempool_holds_at_most_32_requests() {
    let consensus = four_node_consensus("SEQ::a::1");
    consensus.start_genesis_or_resume().expect("start");
    for i in 0..40 {
        assert!(consensus.order_request("send", &format!("m{i}"), vec![i as u8; 8]));
    }
    consensus.disseminate().expect("disseminate");
    let sizes: Vec<usize> = lock_or_recover(&consensus.batches, "batches")
        .values()
        .map(|b| b.ordering_requests.len())
        .collect();
    assert_eq!(sizes, vec![32], "one batch of the official maximum");
    assert_eq!(lock_or_recover(&consensus.mempool, "mempool").len(), 8);
}

/// U-74 S2, receiving side through the real path: a peer's batch of 33 requests is not stored (or acked); one of 32 is.
#[test]
fn a_peer_batch_of_more_than_32_requests_is_not_stored() {
    use canton_bft_orderer::availability::{batch_id, Request};
    use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
        Batch, OrderingRequest, StoreRequest,
    };
    let consensus = four_node_consensus("SEQ::a::1");
    let store = |count: usize| {
        let requests: Vec<OrderingRequest> = (0..count)
            .map(|i| OrderingRequest {
                trace_context: String::new(),
                tag: "send".into(),
                message_id: format!("m{i}"),
                payload: vec![count as u8, i as u8],
                ordering_start_instant: None,
            })
            .collect();
        let for_hash: Vec<Request> = requests
            .iter()
            .map(|r| Request {
                tag: r.tag.clone(),
                payload: r.payload.clone(),
            })
            .collect();
        let id = batch_id(&for_hash, 0, crate::PROTOCOL_VERSION as u32).expect("id");
        consensus
            .on_store_request(
                "SEQ::b::2",
                StoreRequest {
                    batch_id: id.0.clone(),
                    batch: Some(Batch {
                        ordering_requests: requests,
                        epoch_number: 0,
                    }),
                },
            )
            .expect("store request");
        lock_or_recover(&consensus.batches, "batches").contains_key(&id.0)
    };
    assert!(!store(33), "33 requests are over the limit");
    assert!(store(32), "32 are within it");
}

/// A token this node's P2P authentication service gives `member` (challenge, then the signed answer), as a peer gets one when it authenticates back.
async fn token_for(
    auth: &crate::auth::Authentication,
    member: &str,
    key: &canton_participant::topology_wire::Ed25519Key,
    psid: &str,
) -> Vec<u8> {
    use canton_participant::sequencer_connect::AuthKey;
    use canton_proto::com::digitalasset::canton::sequencer::api::v30::sequencer_authentication::{
        AuthenticateRequest, ChallengeRequest,
    };
    use canton_proto::com::digitalasset::canton::sequencer::api::v30::sequencer_authentication_service_server::SequencerAuthenticationService;
    let nonce = auth
        .challenge(tonic::Request::new(ChallengeRequest {
            member: member.to_string(),
            ..Default::default()
        }))
        .await
        .expect("challenge")
        .into_inner()
        .nonce;
    let signature = key.sign_bytes(&AuthKey::challenge_hash(&nonce, psid).expect("hash"));
    auth.authenticate(tonic::Request::new(AuthenticateRequest {
        member: member.to_string(),
        nonce,
        signature: Some(signature),
    }))
    .await
    .expect("authenticate")
    .into_inner()
    .token
}

fn answer_headers(member: &str, token: &[u8]) -> tonic::metadata::MetadataMap {
    let mut headers = tonic::metadata::MetadataMap::new();
    headers.insert("memberid", member.parse().expect("ascii"));
    headers.insert_bin(
        "authtoken-bin",
        tonic::metadata::MetadataValue::from_bytes(token),
    );
    headers
}

/// U-74 S4 (`P2PCheckAuthenticationGrpcClientInterceptor`): the member that answers a stream this node opened is taken only when its token is one
/// this node's own authentication service gave that member, and it is a sequencer. A bare `memberid` header, another member's token, an unknown
/// token or a non-sequencer are refused (before the fix the `memberid` header was taken as it came).
#[tokio::test]
async fn the_answering_peer_of_a_stream_is_verified_by_its_token() {
    use crate::onboarding::Registered;
    use canton_participant::topology_wire::Ed25519Key;
    const PSID: &str = "da::1220aa::37-0";
    let registry = Arc::new(Registry::default());
    let mut keys = Vec::new();
    for (seed, kind) in [(11u8, "SEQ::b"), (12, "SEQ::c"), (13, "PAR::p")] {
        let key = Ed25519Key::from_seed([seed; 32]);
        let member = format!("{kind}::{}", key.fingerprint);
        let raw = canton_algo::member_signature::own_ed25519_key(&key.spki_der).expect("key");
        registry.insert(Registered {
            member: member.clone(),
            signing_keys: vec![raw.clone()],
            authentication_keys: vec![raw],
            encryption_keys: Vec::new(),
        });
        keys.push((member, key));
    }
    let auth = crate::auth::Authentication::new(PSID.to_string(), Arc::clone(&registry));
    let (b, b_key) = &keys[0];
    let (c, _) = &keys[1];
    let (p, p_key) = &keys[2];
    let b_token = token_for(&auth, b, b_key, PSID).await;

    assert_eq!(
        transport::verify_answering_peer(&auth, &answer_headers(b, &b_token)),
        Ok(b.clone())
    );
    assert!(
        transport::verify_answering_peer(&auth, &answer_headers(c, &b_token)).is_err(),
        "b's token does not make the answer c's"
    );
    assert!(
        transport::verify_answering_peer(&auth, &answer_headers(b, b"not a token")).is_err(),
        "a token this node never gave"
    );
    let mut bare = tonic::metadata::MetadataMap::new();
    bare.insert("memberid", b.parse().expect("ascii"));
    assert!(
        transport::verify_answering_peer(&auth, &bare).is_err(),
        "a member id without a token"
    );
    let p_token = token_for(&auth, p, p_key, PSID).await;
    assert!(
        transport::verify_answering_peer(&auth, &answer_headers(p, &p_token)).is_err(),
        "a participant is not a P2P peer"
    );
}

/// U-74 S4 (`P2PGrpcStreamingReceiver.validateNodeId`): a message whose `sentBy` is not the authenticated peer fails the stream.
#[test]
fn a_message_sent_as_another_node_does_not_match_the_authenticated_peer() {
    let message = |sent_by: &str| BftOrderingMessage {
        trace_context: String::new(),
        body: None,
        sent_by: sent_by.into(),
        sent_at: None,
    };
    assert!(transport::sent_by_matches(
        "SEQ::b::2",
        &message("SEQ::b::2")
    ));
    assert!(!transport::sent_by_matches(
        "SEQ::b::2",
        &message("SEQ::c::3")
    ));
    assert!(!transport::sent_by_matches("SEQ::b::2", &message("")));
}

/// U-74 S5 (store before send): a write of the state file that fails stops the node before anything is sent, and stays stopped: later messages are
/// neither sent nor stored, even once the file could be written again (recovery is a restart). Before the fix the error was discarded and the
/// message went out.
#[test]
fn a_failed_write_of_the_state_file_sends_nothing_and_stops_the_node() {
    let dir = std::env::temp_dir().join(format!(
        "bft-store-before-send-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("bft.state");
    let consensus = four_node_consensus("SEQ::a::1");
    consensus.persist_to(&path).expect("persist");
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    lock_or_recover(&consensus.senders, "senders").push(tx);

    // a working file: the message is written, then sent
    consensus
        .broadcast(vec![commit_of(0, 1, "SEQ::a::1")])
        .expect("stored and sent");
    assert!(rx.try_recv().is_ok(), "sent");
    assert_eq!(
        std::fs::read_to_string(&path)
            .expect("read")
            .lines()
            .count(),
        1
    );
    assert_eq!(consensus.storage_fault(), None);

    // the file can no longer be written: nothing is sent
    let read_only = std::fs::File::open(&path).expect("open read-only");
    lock_or_recover(&consensus.store, "store")
        .as_mut()
        .expect("state file")
        .1 = read_only;
    let err = consensus
        .broadcast(vec![commit_of(0, 2, "SEQ::a::1")])
        .expect_err("a failed write is not sent");
    assert!(err.contains("STORAGE_FAULT"), "{err}");
    assert!(rx.try_recv().is_err(), "nothing went out");
    assert!(consensus.storage_fault().is_some());

    // the fault stays: a writable file again does not resume sending, and received messages are not stored either
    let writable = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .expect("append");
    lock_or_recover(&consensus.store, "store")
        .as_mut()
        .expect("state file")
        .1 = writable;
    assert!(consensus
        .broadcast(vec![commit_of(0, 3, "SEQ::a::1")])
        .is_err());
    assert!(rx.try_recv().is_err());
    assert!(consensus
        .record_pbft_messages(&[commit_of(0, 4, "SEQ::b::2")], true, true)
        .is_err());
    assert_eq!(
        std::fs::read_to_string(&path)
            .expect("read")
            .lines()
            .count(),
        1,
        "nothing more was stored"
    );
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

/// U-74 S7 (`StateTransferBehavior.scala:372-402`): an empty block-transfer answer does not skip the epoch being fetched; with four nodes only empty
/// answers of a weak quorum (2) of distinct peers do. The same peer twice, this node itself or a stranger do not count. Before the fix one empty
/// answer skipped the epoch.
#[test]
fn one_empty_state_transfer_answer_does_not_skip_an_epoch() {
    let consensus = four_node_consensus("SEQ::a::1");
    let nodes: Vec<String> = ["SEQ::a::1", "SEQ::b::2", "SEQ::c::3", "SEQ::d::4"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let policy = canton_bft_orderer::blacklist::PolicyState::first(&nodes, 40);
    *consensus.lock_catchup().expect("catchup") = Some(state_transfer::CatchUp::new(
        policy,
        5,
        commit_of(5, 200, "SEQ::b::2"),
        None,
        false,
    ));
    let epoch_fetched = |c: &Consensus| {
        c.lock_catchup()
            .expect("catchup")
            .as_ref()
            .map(|c| c.policy.epoch_number)
    };
    consensus
        .on_empty_transferred_epoch("SEQ::b::2")
        .expect("empty");
    assert_eq!(
        epoch_fetched(&consensus),
        Some(0),
        "one peer's empty answer is not enough"
    );
    consensus
        .on_empty_transferred_epoch("SEQ::b::2")
        .expect("empty");
    consensus
        .on_empty_transferred_epoch("SEQ::a::1")
        .expect("empty");
    consensus
        .on_empty_transferred_epoch("SEQ::x::9")
        .expect("empty");
    assert_eq!(
        epoch_fetched(&consensus),
        Some(0),
        "the same peer, this node or a stranger add nothing"
    );
    consensus
        .on_empty_transferred_epoch("SEQ::c::3")
        .expect("empty");
    assert_eq!(
        epoch_fetched(&consensus),
        Some(1),
        "two distinct peers: taken as pruned"
    );
    consensus
        .on_empty_transferred_epoch("SEQ::d::4")
        .expect("empty");
    assert_eq!(
        epoch_fetched(&consensus),
        Some(1),
        "the count starts again for the next epoch"
    );
}

/// U-74 L7 (`StateTransferManager.storeBlock`): an epoch completed by state transfer is kept like one this node ordered, so a later requester can
/// get it from this node. Before the fix transferred certificates were dropped once output.
#[test]
fn an_epoch_got_by_state_transfer_is_kept_and_served() {
    use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v31;
    use prost::Message as _;
    let dir = std::env::temp_dir().join(format!(
        "bft-transferred-epoch-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("dir");
    let consensus = four_node_consensus("SEQ::a::1");
    consensus
        .persist_to(&dir.join("bft.state"))
        .expect("persist");
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    consensus.register_peer("SEQ::d::4", tx);
    assert!(!consensus
        .on_block_transfer_request("SEQ::d::4", 7, StateTransferVersion::V31)
        .expect("serve"));

    let certificates: std::collections::BTreeMap<i64, Vec<u8>> =
        (280..290).map(|b| (b, certified(b))).collect();
    consensus.keep_transferred_epoch(7, certificates);
    assert!(dir.join("bft.epochs").join("7.certs").exists());
    assert!(consensus
        .on_block_transfer_request("SEQ::d::4", 7, StateTransferVersion::V31)
        .expect("serve"));
    let answers = state_transfer_answers(&mut rx);
    let Some(v31::state_transfer_message::Message::BlockResponse(r)) =
        v31::StateTransferMessage::decode(answers[0].1.as_slice())
            .expect("v31")
            .message
    else {
        panic!("a block response");
    };
    assert_eq!(r.commit_certificates.len(), 10);
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

/// U-74 S9: the consensus runs on the dynamic sequencing parameters of the topology: at the head when the source is set, and an epoch's length is
/// its segment length times the nodes (unless configured). A payload that does not parse leaves the defaults, as the official provider does.
#[test]
fn the_consensus_takes_the_sequencing_parameters_of_its_topology() {
    use canton_bft_orderer::sequencing_parameters::SequencingParameters;
    use prost::Message as _;
    let params = SequencingParameters {
        segment_length: 3,
        max_requests_in_batch: 4,
        stricter_detection_of_requests_potentially_changing_ordering_topology: true,
        ..SequencingParameters::default()
    };
    let payload = canton_bft_orderer::wire::wrap_versioned(31, &params.to_proto().encode_to_vec());
    let consensus = Consensus::new(
        "SEQ::self::1220aa".into(),
        [7u8; 32],
        "1220aa".into(),
        None,
        Arc::new(Registry::default()),
    );
    assert_eq!(
        consensus.sequencing_parameters(),
        SequencingParameters::default()
    );
    assert_eq!(consensus.epoch_length_for(4), 40);
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&asked);
    consensus.set_ordering_topology_source(Arc::new(move |at| {
        seen.lock().unwrap().push(at);
        super::OrderingTopologyAt {
            sequencers: None,
            sequencing_parameters: Some(payload.clone()),
        }
    }));
    assert_eq!(*asked.lock().unwrap(), vec![i64::MAX], "the head state");
    assert_eq!(consensus.sequencing_parameters(), params);
    assert_eq!(
        consensus.epoch_length_for(4),
        12,
        "segment length 3 × 4 nodes"
    );
    let configured = Consensus::new(
        "SEQ::self::1220aa".into(),
        [7u8; 32],
        "1220aa".into(),
        Some(40),
        Arc::new(Registry::default()),
    );
    let bad = Arc::new(|_| super::OrderingTopologyAt {
        sequencers: None,
        sequencing_parameters: Some(b"not a payload".to_vec()),
    });
    configured.set_ordering_topology_source(bad);
    assert_eq!(
        configured.sequencing_parameters(),
        SequencingParameters::default()
    );
    assert_eq!(
        configured.epoch_length_for(4),
        40,
        "the configured length wins"
    );
}

#[test]
fn s10_peer_store_request_rejects_invalid_tag_expired_and_far_future_epochs() {
    use canton_bft_orderer::availability::{batch_id, Request};
    use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
        Batch, OrderingRequest, StoreRequest,
    };

    let consensus = four_node_consensus("SEQ::a::1");
    let (tx, mut rx) = tokio::sync::mpsc::channel(32);
    consensus.register_peer("SEQ::b::2", tx);

    let store_with = |c: &Consensus,
                      rx_chan: &mut tokio::sync::mpsc::Receiver<BftOrderingMessage>,
                      tag: &str,
                      epoch: i64,
                      marker: &[u8]| {
        let requests = vec![OrderingRequest {
            trace_context: String::new(),
            tag: tag.into(),
            message_id: format!("m-{epoch}-{tag}"),
            payload: marker.to_vec(),
            ordering_start_instant: None,
        }];
        let for_hash = vec![Request {
            tag: tag.into(),
            payload: marker.to_vec(),
        }];
        let id = batch_id(&for_hash, epoch, crate::PROTOCOL_VERSION as u32).expect("batch id");
        c.on_store_request(
            "SEQ::b::2",
            StoreRequest {
                batch_id: id.0.clone(),
                batch: Some(Batch {
                    ordering_requests: requests,
                    epoch_number: epoch,
                }),
            },
        )
        .expect("on_store_request");
        let stored = lock_or_recover(&c.batches, "batches").contains_key(&id.0);
        let acked = rx_chan.try_recv().is_ok();
        assert_eq!(stored, acked, "stored and acked must match");
        stored
    };

    // At initial last_known_epoch == 0, negative batch epoch is rejected.
    assert!(!store_with(&consensus, &mut rx, "send", -1, b"neg"));

    // Start consensus at epoch 600 so both expiry (600 - 500) and future (600 + 1000) boundaries are tested.
    *lock_critical(&consensus.persisted_epoch, "persisted_epoch").expect("persisted_epoch") =
        Some(crate::ord_store::OrdEpoch {
            epoch_number: 600,
            start_block_number: 24_000,
            epoch_length: 40,
            topology_ts: 0,
            in_progress: true,
        });
    consensus.start_genesis_or_resume().expect("start at 600");
    assert_eq!(consensus.last_known_epoch().expect("epoch"), 600);

    assert!(
        !store_with(&consensus, &mut rx, "bad", 600, b"bad-tag"),
        "invalid tag must be rejected"
    );
    assert!(
        store_with(&consensus, &mut rx, "acknowledge", 600, b"ack-tag"),
        "acknowledge tag must be accepted"
    );
    assert!(
        !store_with(&consensus, &mut rx, "send", 100, b"expired-500"),
        "epoch == current - 500 must be rejected"
    );
    assert!(
        store_with(&consensus, &mut rx, "send", 101, b"valid-499"),
        "epoch == current - 499 must be accepted"
    );
    assert!(
        !store_with(&consensus, &mut rx, "send", 1600, b"future-1000"),
        "epoch == current + 1000 must be rejected"
    );
    assert!(
        store_with(&consensus, &mut rx, "send", 1599, b"future-999"),
        "epoch == current + 999 must be accepted"
    );
}

#[test]
fn s10_unsolicited_batch_response_is_ignored_without_storing_or_persisting() {
    use canton_bft_orderer::availability::{batch_id, Request};
    use canton_bft_orderer::node::{BatchRef, Event};
    use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
        Batch, BatchResponse, OrderingRequest,
    };

    let dir = std::env::temp_dir().join(format!(
        "bft-s10b-unsolicited-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("dir");
    let state = dir.join("bft.state");
    let batches_file = state.with_extension("batches");

    let consensus = four_node_consensus("SEQ::a::1");
    consensus.persist_to(&state).expect("persist");
    let delivered = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let delivered_sink = Arc::clone(&delivered);
    consensus.set_sink(Arc::new(move |req: OutputRequest| {
        delivered_sink.lock().expect("sink").push(req.body);
    }));

    let payload = b"needed-only-after-block-output".to_vec();
    let id = batch_id(
        &[Request {
            tag: "send".into(),
            payload: payload.clone(),
        }],
        0,
        crate::PROTOCOL_VERSION as u32,
    )
    .expect("id");
    let batch = Batch {
        ordering_requests: vec![OrderingRequest {
            trace_context: String::new(),
            tag: "send".into(),
            message_id: "m1".into(),
            payload: payload.clone(),
            ordering_start_instant: None,
        }],
        epoch_number: 0,
    };

    // (1) Unsolicited BatchResponse while output.waiting is empty: not stored and not persisted.
    consensus
        .on_batch_response(BatchResponse {
            batch_id: id.0.clone(),
            batch: Some(batch.clone()),
        })
        .expect("unsolicited response ignored");
    assert!(
        !lock_or_recover(&consensus.batches, "batches").contains_key(&id.0),
        "unsolicited batch must not be inserted into self.batches"
    );
    assert!(
        !batches_file.exists(),
        "unsolicited batch must not write .batches file"
    );

    // (2) Block already covered by `restored_last_output_block` does not justify storing either.
    {
        let mut out = consensus.lock_output().expect("output");
        out.restored_last_output_block = Some(5);
        out.waiting.push_back((
            0,
            5,
            5_000,
            false,
            "SEQ::b::2".into(),
            vec![BatchRef {
                id: id.0.clone(),
                epoch: 0,
                ackers: vec!["SEQ::b::2".into()],
            }],
        ));
    }
    consensus
        .on_batch_response(BatchResponse {
            batch_id: id.0.clone(),
            batch: Some(batch.clone()),
        })
        .expect("restored block response ignored");
    assert!(!lock_or_recover(&consensus.batches, "batches").contains_key(&id.0));
    assert!(!batches_file.exists());

    // Drain already-restored block 5, then queue waiting block 6 needing `id.0`.
    consensus.release_output().expect("drain restored block 5");
    consensus
        .after_events(vec![Event::BlockOutput {
            epoch: 0,
            block: 6,
            bft_time_micros: 6_000,
            previous_known: true,
            is_last_in_epoch: false,
            batches: vec![BatchRef {
                id: id.0.clone(),
                epoch: 0,
                ackers: vec!["SEQ::b::2".into()],
            }],
            original_leader: "SEQ::b::2".into(),
            proposal_view: 0,
        }])
        .expect("queue waiting block 6");
    assert!(delivered.lock().expect("sink").is_empty());

    // (3) Now block 6 waits for `id.0`: BatchResponse stores, persists, and releases block 6.
    consensus
        .on_batch_response(BatchResponse {
            batch_id: id.0.clone(),
            batch: Some(batch),
        })
        .expect("needed batch stored");
    assert!(lock_or_recover(&consensus.batches, "batches").contains_key(&id.0));
    let persisted = std::fs::read_to_string(&batches_file).expect("read .batches");
    assert!(persisted.contains(&crate::persistence::hex(&id.0)));
    assert_eq!(*delivered.lock().expect("sink"), vec![payload]);
    assert!(consensus.lock_output().expect("output").waiting.is_empty());

    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn s11_dissemination_revalidates_acks_and_redisseminates_on_topology_change() {
    use crate::onboarding::Registered;
    use canton_bft_orderer::availability::{batch_id, sign_ack, BatchId, Request};
    use canton_participant::topology_wire::Ed25519Key;
    use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
        availability_message, bft_ordering_message_body::Message, AvailabilityAck, AvailabilityMessage,
        Batch, OrderingRequest, ProofOfAvailability, StoreResponse,
    };
    use prost::Message as _;

    struct NodeKey {
        member: String,
        seed: [u8; 32],
        key: Ed25519Key,
    }
    let mk_node = |name: &str, seed_byte: u8| -> NodeKey {
        let seed = [seed_byte; 32];
        let key = Ed25519Key::from_seed(seed);
        let member = format!("SEQ::{name}::{}", key.fingerprint);
        NodeKey { member, seed, key }
    };

    let nodes_info: Vec<NodeKey> = ["a", "b", "c", "d", "e", "f", "g"]
        .iter()
        .enumerate()
        .map(|(i, name)| mk_node(name, (i + 1) as u8))
        .collect();
    let outsider = mk_node("outsider", 99);
    let wrong_b_key = Ed25519Key::from_seed([88u8; 32]);

    let registry = Arc::new(Registry::default());
    for n in &nodes_info {
        let raw = canton_algo::member_signature::own_ed25519_key(&n.key.spki_der).expect("key");
        registry.insert(Registered {
            member: n.member.clone(),
            signing_keys: vec![raw.clone()],
            authentication_keys: vec![raw],
            encryption_keys: Vec::new(),
        });
    }

    let a = &nodes_info[0];
    let b = &nodes_info[1];
    let c = &nodes_info[2];
    let d = &nodes_info[3];
    let e = &nodes_info[4];
    let consensus = Consensus::new(
        a.member.clone(),
        a.seed,
        a.key.fingerprint.clone(),
        Some(10),
        Arc::clone(&registry),
    );
    consensus.set_nodes(nodes_info.iter().map(|n| n.member.clone()).collect());
    consensus.start_genesis_or_resume().expect("start genesis");

    let mut rxs = Vec::new();
    for peer in &nodes_info[1..] {
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        consensus.register_peer(&peer.member, tx);
        rxs.push((peer.member.clone(), rx));
    }

    assert!(consensus.order_request("send", "m1", b"s11-payload".to_vec()));
    consensus.disseminate().expect("disseminate");
    let batch_1_id = {
        let dmap = lock_critical(&consensus.disseminating, "disseminating").expect("disseminating");
        assert_eq!(dmap.len(), 1);
        dmap.keys().next().expect("batch id").clone()
    };
    let drain_store_requests =
        |rx: &mut tokio::sync::mpsc::Receiver<BftOrderingMessage>| -> Vec<Vec<u8>> {
            let mut ids = Vec::new();
            while let Ok(msg) = rx.try_recv() {
                let Some(Message::AvailabilityMessage(signed)) = msg.body.and_then(|b| b.message)
                else {
                    continue;
                };
                let inner =
                    canton_bft_orderer::wire::unwrap_versioned(&signed.message, 30).expect("v30");
                let avail = AvailabilityMessage::decode(inner.as_slice()).expect("avail");
                if let Some(availability_message::Message::StoreRequest(req)) = avail.message {
                    ids.push(req.batch_id);
                }
            }
            ids
        };
    for (_, rx) in &mut rxs {
        assert_eq!(drain_store_requests(rx), vec![batch_1_id.clone()]);
    }

    let mk_ack = |signer: &NodeKey, batch_bytes: &[u8], epoch: i64| {
        sign_ack(
            &BatchId(batch_bytes.to_vec()),
            epoch,
            &signer.member,
            &ed25519_dalek::SigningKey::from_bytes(&signer.seed),
            &signer.key.fingerprint,
        )
        .expect("sign ack")
    };

    // Reject StoreResponse from non-member.
    consensus
        .on_store_response(
            &outsider.member,
            StoreResponse {
                batch_id: batch_1_id.clone(),
                signature: Some(mk_ack(&outsider, &batch_1_id, 0)),
            },
        )
        .expect("non-member ignored");
    assert_eq!(
        lock_critical(&consensus.disseminating, "disseminating")
            .expect("d")
            .get(&batch_1_id)
            .expect("entry")
            .acks
            .len(),
        1
    );

    // Reject StoreResponse signed by a key whose `signed_by` does not match the node's key in Registry.
    let bad_key_sig = sign_ack(
        &BatchId(batch_1_id.clone()),
        0,
        &b.member,
        &ed25519_dalek::SigningKey::from_bytes(&[88u8; 32]),
        &wrong_b_key.fingerprint,
    )
    .expect("sign wrong key");
    consensus
        .on_store_response(
            &b.member,
            StoreResponse {
                batch_id: batch_1_id.clone(),
                signature: Some(bad_key_sig),
            },
        )
        .expect("wrong key ignored");
    assert_eq!(
        lock_critical(&consensus.disseminating, "disseminating")
            .expect("d")
            .get(&batch_1_id)
            .expect("entry")
            .acks
            .len(),
        1
    );

    // Member `d` acks (2 of weak=3 for 7 nodes: still disseminating).
    consensus
        .on_store_response(
            &d.member,
            StoreResponse {
                batch_id: batch_1_id.clone(),
                signature: Some(mk_ack(d, &batch_1_id, 0)),
            },
        )
        .expect("d ack");
    assert_eq!(
        lock_critical(&consensus.disseminating, "disseminating")
            .expect("d")
            .get(&batch_1_id)
            .expect("entry")
            .acks
            .len(),
        2
    );
    assert_eq!(
        lock_critical(&consensus.node, "node")
            .expect("node")
            .as_ref()
            .expect("started")
            .pending_proofs_len(),
        0
    );

    // Duplicate ack from `d` is ignored.
    consensus
        .on_store_response(
            &d.member,
            StoreResponse {
                batch_id: batch_1_id.clone(),
                signature: Some(mk_ack(d, &batch_1_id, 0)),
            },
        )
        .expect("duplicate d ack ignored");
    assert_eq!(
        lock_critical(&consensus.disseminating, "disseminating")
            .expect("d")
            .get(&batch_1_id)
            .expect("entry")
            .acks
            .len(),
        2
    );

    // `d` (along with `f`, `g`) leaves: remaining topology `[a, b, c, e]` has weak quorum 2.
    // `d`'s ack is stripped -> only `a`'s ack remains (1 < 2), and StoreRequest is re-sent to `b, c, e` (not `d`).
    consensus.set_nodes(vec![
        a.member.clone(),
        b.member.clone(),
        c.member.clone(),
        e.member.clone(),
    ]);
    {
        let dmap = lock_critical(&consensus.disseminating, "disseminating").expect("d");
        let entry = dmap.get(&batch_1_id).expect("still disseminating");
        assert!(!entry.acks.contains_key(&d.member), "d's ack was stripped");
        assert_eq!(entry.acks.len(), 1, "only a's ack remains");
    }
    assert_eq!(
        lock_critical(&consensus.node, "node")
            .expect("node")
            .as_ref()
            .expect("started")
            .pending_proofs_len(),
        0,
        "proof must not complete without a valid replacement ack"
    );
    for (peer_name, rx) in &mut rxs {
        let sent = drain_store_requests(rx);
        if [b.member.as_str(), c.member.as_str(), e.member.as_str()].contains(&peer_name.as_str()) {
            assert_eq!(
                sent,
                vec![batch_1_id.clone()],
                "active peer {peer_name} must receive re-sent StoreRequest"
            );
        } else {
            assert!(
                sent.is_empty(),
                "departed peer {peer_name} must not receive StoreRequest"
            );
        }
    }

    // Valid replacement ack from `b` reaches weak quorum (2) and completes the proof.
    consensus
        .on_store_response(
            &b.member,
            StoreResponse {
                batch_id: batch_1_id.clone(),
                signature: Some(mk_ack(b, &batch_1_id, 0)),
            },
        )
        .expect("b replacement ack");
    assert!(
        lock_critical(&consensus.disseminating, "disseminating")
            .expect("d")
            .is_empty(),
        "batch finished dissemination"
    );
    assert_eq!(
        lock_critical(&consensus.node, "node")
            .expect("node")
            .as_ref()
            .expect("started")
            .pending_proofs_len(),
        1
    );

    // Also test regressed proof re-insertion (`revalidate_dissemination` with regressed proof carrying `a` + departed `d`).
    let batch_2 = Batch {
        ordering_requests: vec![OrderingRequest {
            trace_context: String::new(),
            tag: "send".into(),
            message_id: "m2".into(),
            payload: b"s11-regressed".to_vec(),
            ordering_start_instant: None,
        }],
        epoch_number: 0,
    };
    let batch_2_id = batch_id(
        &[Request {
            tag: "send".into(),
            payload: b"s11-regressed".to_vec(),
        }],
        0,
        crate::PROTOCOL_VERSION as u32,
    )
    .expect("id2")
    .0;
    lock_or_recover(&consensus.batches, "batches").insert(batch_2_id.clone(), batch_2);
    let regressed_proof = ProofOfAvailability {
        batch_id: batch_2_id.clone(),
        acks: vec![
            AvailabilityAck {
                from: a.member.clone(),
                signature: Some(mk_ack(a, &batch_2_id, 0)),
            },
            AvailabilityAck {
                from: d.member.clone(),
                signature: Some(mk_ack(d, &batch_2_id, 0)),
            },
        ],
        epoch_number: 0,
    };
    consensus
        .revalidate_dissemination(vec![regressed_proof], 0)
        .expect("revalidate regressed proof");
    {
        let dmap = lock_critical(&consensus.disseminating, "disseminating").expect("d");
        let entry = dmap.get(&batch_2_id).expect("regressed batch re-inserted");
        assert_eq!(
            entry.acks.keys().cloned().collect::<Vec<_>>(),
            vec![a.member.clone()]
        );
    }
    for (peer_name, rx) in &mut rxs {
        let sent = drain_store_requests(rx);
        if [b.member.as_str(), c.member.as_str(), e.member.as_str()].contains(&peer_name.as_str()) {
            assert_eq!(sent, vec![batch_2_id.clone()]);
        } else {
            assert!(sent.is_empty());
        }
    }
    let c_ack = mk_ack(c, &batch_2_id, 0);
    consensus
        .on_store_response(
            &c.member,
            StoreResponse {
                batch_id: batch_2_id,
                signature: Some(c_ack),
            },
        )
        .expect("c replacement ack");
    assert_eq!(
        lock_critical(&consensus.node, "node")
            .expect("node")
            .as_ref()
            .expect("started")
            .pending_proofs_len(),
        2
    );
}
