//! Integration tests for U-74 Slice 6 Part B (`sequencer-server` Priority 3):
//! - Bounded `disseminating` pruning beyond batch validity window
//! - Chunked `RetransmissionResponse` (`MAX_CERTIFICATES_PER_RETRANSMISSION_RESPONSE = 10`)
//! - Pre-verify `RetransmissionRequest` per-peer rate limiting before Ed25519 signature check
//! - Targeted P2P broadcasts (excluding offboarded peers), `send_to_arbitrary_authenticated_peer`,
//!   per-workflow blacklist/filter, and oversized P2P message warnings
//! - Real atomic BFT metrics (`emitNonCompliance`, epochs, blocks, votes, view changes,
//!   retransmissions, state transfer, performance-gated samples) & `BftHealth` degradation
//! - Output backpressure epoch gating + `BlockStarted` batch pre-fetching
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use canton_bft_orderer::availability::{batch_id, sign_ack, Request};
use canton_bft_orderer::config::BftOrdererConfig;
use canton_bft_orderer::consensus::{consensus_evidence, pre_prepare_message};
use canton_bft_orderer::wire::{sign_message, wrap_versioned, AuthenticatedMessageType};
use canton_participant::topology_wire::Ed25519Key;
use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
    self as bft, availability_message, bft_ordering_message_body::Message, retransmission_message,
    AvailabilityAck, AvailabilityMessage, Batch, BatchRequest, BatchResponse, BftOrderingMessage,
    BftOrderingMessageBody, BlockStatus, CommitCertificate, ConsensusMessage, EpochStatus,
    OrderingRequest, ProofOfAvailability, RetransmissionMessage, SegmentInProgress, SegmentStatus,
    SignedMessage, StoreResponse,
};
use canton_sequencer_server::bft_p2p::{
    dispatch_p2p_message, handle_availability_signed_message, Consensus, NonComplianceType,
    MAX_CERTIFICATES_PER_RETRANSMISSION_RESPONSE, MAX_REQUEST_PAYLOAD_BYTES,
};
use canton_sequencer_server::onboarding::{Registered, Registry};
use prost::Message as _;

struct NodeId {
    member: String,
    seed: [u8; 32],
    key: ed25519_dalek::SigningKey,
    fingerprint: String,
}

fn make_id(name: &str, seed_byte: u8) -> NodeId {
    let seed = [seed_byte; 32];
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let fingerprint =
        canton_participant::topology_wire::fingerprint(&key.verifying_key().to_bytes());
    NodeId {
        member: format!("SEQ::{name}::{fingerprint}"),
        seed,
        key,
        fingerprint,
    }
}

fn make_cluster_ids(count: usize) -> (Vec<NodeId>, Arc<Registry>) {
    let mut ids: Vec<NodeId> = (0..count)
        .map(|i| make_id(&format!("n{i}"), (i + 1) as u8))
        .collect();
    ids.sort_by(|a, b| a.member.cmp(&b.member));
    let registry = Arc::new(Registry::default());
    for id in &ids {
        let raw = canton_algo::member_signature::own_ed25519_key(
            &Ed25519Key::from_signing_key(id.key.clone()).spki_der,
        )
        .unwrap();
        registry.insert(Registered {
            member: id.member.clone(),
            signing_keys: vec![raw.clone()],
            authentication_keys: vec![raw],
            encryption_keys: Vec::new(),
        });
    }
    (ids, registry)
}

fn signed_consensus(by: &NodeId, msg: &ConsensusMessage) -> SignedMessage {
    let evidence = consensus_evidence(msg);
    let sig = sign_message(
        AuthenticatedMessageType::BftSignedConsensusMessage,
        &by.member,
        &evidence,
        &by.key,
        &by.fingerprint,
    )
    .unwrap();
    SignedMessage {
        message: evidence,
        from: by.member.clone(),
        signature: Some(sig),
    }
}

fn signed_status(by: &NodeId, status: &EpochStatus) -> SignedMessage {
    let evidence = wrap_versioned(30, &status.encode_to_vec());
    let sig = sign_message(
        AuthenticatedMessageType::BftSignedRetransmissionMessage,
        &by.member,
        &evidence,
        &by.key,
        &by.fingerprint,
    )
    .unwrap();
    SignedMessage {
        message: evidence,
        from: by.member.clone(),
        signature: Some(sig),
    }
}

fn make_certified_block(
    ids: &[NodeId],
    epoch: i64,
    block: i64,
    leader_idx: usize,
) -> CommitCertificate {
    let pp = signed_consensus(
        &ids[leader_idx],
        &pre_prepare_message(
            epoch,
            block,
            0,
            &ids[leader_idx].member,
            bft::OrderingBlock { proofs: vec![] },
            bft::CanonicalCommitSet {
                canonical_commits: vec![],
            },
        ),
    );
    let hash = canton_bft_orderer::consensus::block_hash_of_evidence(&pp.message).unwrap();
    let commits = ids
        .iter()
        .take(3)
        .map(|voter| {
            signed_consensus(
                voter,
                &canton_bft_orderer::consensus::commit_message(
                    epoch,
                    block,
                    0,
                    &voter.member,
                    hash.clone(),
                    10_000 + block * 1_000,
                ),
            )
        })
        .collect();
    CommitCertificate {
        pre_prepare: Some(pp),
        commits,
    }
}

#[test]
fn disseminating_is_pruned_past_batch_validity_window() {
    let (ids, registry) = make_cluster_ids(4);
    let members: Vec<String> = ids.iter().map(|i| i.member.clone()).collect();
    let consensus = Consensus::new(
        ids[0].member.clone(),
        ids[0].seed,
        ids[0].fingerprint.clone(),
        Some(4),
        Arc::clone(&registry),
    );
    consensus.set_nodes(members);
    consensus.start_genesis_or_resume().unwrap();

    // Enqueue 1 request and disseminate at epoch 0 with no peers registered -> stays in `disseminating`.
    assert!(consensus.order_request("send", "m0", b"hello".to_vec()));
    consensus.disseminate_now().unwrap();

    // Pruning at epoch 100 keeps epoch 0 entry (still valid within 500 epochs).
    assert_eq!(consensus.prune_disseminating(100), 0);

    // Advancing past BATCH_VALIDITY_EPOCHS + 1 (e.g. epoch 502) prunes stale entry!
    let pruned = consensus.prune_disseminating(502);
    assert_eq!(pruned, 1);
    assert_eq!(consensus.metrics_snapshot().disseminating_pruned, 1);
}

#[test]
fn retransmission_response_chunks_commit_certificates_by_ten() {
    let (ids, registry) = make_cluster_ids(4);
    let members: Vec<String> = ids.iter().map(|i| i.member.clone()).collect();
    // 25 blocks in epoch 0.
    let responder = Consensus::new(
        ids[0].member.clone(),
        ids[0].seed,
        ids[0].fingerprint.clone(),
        Some(25),
        Arc::clone(&registry),
    );
    responder.set_nodes(members);
    responder.start_genesis_or_resume().unwrap();

    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    responder.register_peer(&ids[1].member, tx);

    // Order all 25 blocks in epoch 0 on responder (which advances responder into epoch 1 and saves
    // epoch 0 certificates in memory / completed epoch archive).
    for blk in 0..25 {
        let cert = make_certified_block(&ids, 0, blk, (blk as usize) % 4);
        responder.on_commit_certificate(cert).unwrap();
    }

    // Peer 1 requests all 25 certificates of epoch 0.
    let status = EpochStatus {
        epoch_number: 0,
        segments: (0..4)
            .map(|seg_idx| {
                let count = (0..25).filter(|b| (b % 4) == seg_idx).count();
                SegmentStatus {
                    status: Some(bft::segment_status::Status::InProgress(SegmentInProgress {
                        view_number: 0,
                        block_statuses: (0..count)
                            .map(|_| BlockStatus {
                                status: Some(bft::block_status::Status::InProgress(
                                    bft::BlockInProgress {
                                        pre_prepared: false,
                                        prepares_present: vec![false; 4],
                                        commits_present: vec![false; 4],
                                    },
                                )),
                            })
                            .collect(),
                    })),
                }
            })
            .collect(),
    };
    let req = signed_status(&ids[1], &status);
    let sent = responder
        .answer_retransmission_at(&req, Instant::now())
        .unwrap();
    assert_eq!(sent, 25);

    let mut chunk_sizes = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        if let Some(Message::RetransmissionMessage(RetransmissionMessage {
            message: Some(retransmission_message::Message::RetransmissionResponse(resp)),
        })) = msg.body.and_then(|b| b.message)
        {
            chunk_sizes.push(resp.commit_certificates.len());
        }
    }
    assert_eq!(MAX_CERTIFICATES_PER_RETRANSMISSION_RESPONSE, 10);
    assert_eq!(chunk_sizes, vec![10, 10, 5]);
    let snap = responder.metrics_snapshot();
    assert_eq!(snap.retransmission_responses_sent, 3);
    assert_eq!(snap.retransmission_certs_sent, 25);
}

#[test]
fn pre_verify_retransmission_rate_limit_blocks_signature_cpu_flood() {
    let (ids, registry) = make_cluster_ids(4);
    let consensus = Consensus::new(
        ids[0].member.clone(),
        ids[0].seed,
        ids[0].fingerprint.clone(),
        Some(4),
        Arc::clone(&registry),
    );
    consensus.set_nodes(ids.iter().map(|i| i.member.clone()).collect());
    consensus.start_genesis_or_resume().unwrap();

    // Bogus unsigned RetransmissionRequest from peer 1.
    let bogus = SignedMessage {
        message: wrap_versioned(
            30,
            &EpochStatus {
                epoch_number: 0,
                segments: vec![],
            }
            .encode_to_vec(),
        ),
        from: ids[1].member.clone(),
        signature: None,
    };

    let t0 = Instant::now();
    let verify_calls = Arc::new(AtomicUsize::new(0));
    let mut rate_limited = 0usize;
    // Burst allowance is 14 (max_burst = 6 * (1/3 + 2) = 14); send 25 instant floods.
    for _ in 0..25 {
        let vc = Arc::clone(&verify_calls);
        let ok = consensus.dispatch_retransmission_request_with_verifier(
            &ids[1].member,
            &bogus,
            t0,
            |s| {
                vc.fetch_add(1, Ordering::Relaxed);
                canton_sequencer_server::bft_p2p::verify_signed_message(
                    &registry,
                    AuthenticatedMessageType::BftSignedRetransmissionMessage,
                    s,
                )
            },
        );
        assert!(!ok);
        if verify_calls.load(Ordering::Relaxed) < 14 {
            continue;
        }
        rate_limited += 1;
    }
    assert!(rate_limited > 0);
    // Signature verifier was ONLY invoked for the initial burst (14), NEVER for the throttled 11!
    assert_eq!(verify_calls.load(Ordering::Relaxed), 14);
    let snap = consensus.metrics_snapshot();
    assert_eq!(snap.retransmission_requests_in, 25);
    assert_eq!(snap.retransmission_rate_limited, 11);
    assert_eq!(snap.noncompliant_consensus_invalid, 14);

    // Independent peer 2 still has full token bucket!
    let verify_calls_2 = Arc::new(AtomicUsize::new(0));
    let valid_from_2 = signed_status(
        &ids[2],
        &EpochStatus {
            epoch_number: 0,
            segments: vec![],
        },
    );
    let ok2 = consensus.dispatch_retransmission_request_with_verifier(
        &ids[2].member,
        &valid_from_2,
        t0,
        |s| {
            verify_calls_2.fetch_add(1, Ordering::Relaxed);
            canton_sequencer_server::bft_p2p::verify_signed_message(
                &registry,
                AuthenticatedMessageType::BftSignedRetransmissionMessage,
                s,
            )
        },
    );
    assert!(ok2);
    assert_eq!(verify_calls_2.load(Ordering::Relaxed), 1);
}

#[test]
fn targeted_broadcast_arbitrary_peer_workflow_filter_and_oversized_warning() {
    let (ids, registry) = make_cluster_ids(4);
    let consensus = Consensus::new(
        ids[0].member.clone(),
        ids[0].seed,
        ids[0].fingerprint.clone(),
        Some(4),
        Arc::clone(&registry),
    );
    // Active topology only includes nodes 0, 1, 2 (node 3 is offboarded/removed!).
    consensus.set_nodes(vec![
        ids[0].member.clone(),
        ids[1].member.clone(),
        ids[2].member.clone(),
    ]);
    let (tx1, mut rx1) = tokio::sync::mpsc::channel(32);
    let (tx2, mut rx2) = tokio::sync::mpsc::channel(32);
    let (tx3, mut rx3) = tokio::sync::mpsc::channel(32);
    consensus.register_peer(&ids[1].member, tx1);
    consensus.register_peer(&ids[2].member, tx2);
    consensus.register_peer(&ids[3].member, tx3);

    consensus.start_genesis_or_resume().unwrap();
    // Advance clock to trigger empty block proposal broadcast.
    std::thread::sleep(Duration::from_millis(520));
    consensus.tick().unwrap();

    assert!(
        rx1.try_recv().is_ok(),
        "active peer 1 must receive broadcast"
    );
    assert!(
        rx2.try_recv().is_ok(),
        "active peer 2 must receive broadcast"
    );
    assert!(
        rx3.try_recv().is_err(),
        "offboarded peer 3 must NOT receive consensus broadcast"
    );

    // send_to_arbitrary_authenticated_peer with workflow blacklist and filter hook:
    let candidates = vec![ids[1].member.clone(), ids[2].member.clone()];
    let dummy_msg = BftOrderingMessage {
        trace_context: String::new(),
        body: Some(BftOrderingMessageBody {
            message: Some(Message::ConnectionOpened(bft::ConnectionOpened {})),
        }),
        sent_by: ids[0].member.clone(),
        sent_at: None,
    };
    let t0 = Instant::now();
    // Mark peer 1 as failed in workflow "wf-1" -> must select peer 2.
    let chosen = consensus.send_to_arbitrary_authenticated_peer_at(
        &candidates,
        Some("wf-1"),
        &[ids[1].member.clone()],
        dummy_msg.clone(),
        t0,
    );
    assert_eq!(chosen.as_deref(), Some(ids[2].member.as_str()));
    assert!(rx2.try_recv().is_ok());

    // Outbound send filter hook blocks peer 2 in "wf-2".
    let blocked_peer = ids[2].member.clone();
    consensus.set_outbound_send_filter(Some(Arc::new(move |_wf, peer| peer != blocked_peer)));
    let chosen_filtered = consensus.send_to_arbitrary_authenticated_peer_at(
        &candidates,
        Some("wf-2"),
        &[],
        dummy_msg,
        t0,
    );
    assert_eq!(chosen_filtered.as_deref(), Some(ids[1].member.as_str()));
    consensus.set_outbound_send_filter(None);
    consensus.end_send_workflow("wf-1");

    // Oversized P2P message warning & metric (> 10 MiB MAX_REQUEST_PAYLOAD_BYTES).
    let oversized_payload = vec![0xABu8; MAX_REQUEST_PAYLOAD_BYTES + 128];
    let oversized_msg = BftOrderingMessage {
        trace_context: String::new(),
        body: Some(BftOrderingMessageBody {
            message: Some(Message::ConsensusMessage(SignedMessage {
                message: oversized_payload,
                from: ids[0].member.clone(),
                signature: None,
            })),
        }),
        sent_by: ids[0].member.clone(),
        sent_at: None,
    };
    let before_oversized = consensus.metrics_snapshot().oversized_messages_sent;
    let _ = consensus.send_to_arbitrary_authenticated_peer_at(
        &candidates,
        None,
        &[],
        oversized_msg,
        t0,
    );
    assert_eq!(
        consensus.metrics_snapshot().oversized_messages_sent,
        before_oversized + 1
    );
}

#[tokio::test]
async fn metrics_noncompliance_and_health_degradation() {
    let (ids, registry) = make_cluster_ids(4);
    let consensus = Arc::new(Consensus::new(
        ids[0].member.clone(),
        ids[0].seed,
        ids[0].fingerprint.clone(),
        Some(4),
        Arc::clone(&registry),
    ));
    consensus.set_nodes(ids.iter().map(|i| i.member.clone()).collect());
    assert!(consensus.is_healthy());
    assert!(!consensus.performance_metrics_enabled());

    // Invalid consensus signature increments ConsensusInvalidMessage non-compliance.
    let bad_consensus = BftOrderingMessage {
        trace_context: String::new(),
        body: Some(BftOrderingMessageBody {
            message: Some(Message::ConsensusMessage(SignedMessage {
                message: vec![1, 2, 3],
                from: ids[1].member.clone(),
                signature: None,
            })),
        }),
        sent_by: ids[1].member.clone(),
        sent_at: None,
    };
    dispatch_p2p_message(
        &registry,
        &Some(Arc::clone(&consensus)),
        "",
        "sync-1",
        bad_consensus,
    )
    .await;
    assert_eq!(
        consensus
            .non_compliance_count_for(&ids[1].member, NonComplianceType::ConsensusInvalidMessage),
        1
    );

    // Invalid availability signature increments AvailabilityInvalidMessage non-compliance.
    let bad_avail = SignedMessage {
        message: wrap_versioned(
            30,
            &AvailabilityMessage {
                message: Some(availability_message::Message::StoreResponse(
                    StoreResponse {
                        batch_id: vec![1; 32],
                        signature: None,
                    },
                )),
            }
            .encode_to_vec(),
        ),
        from: ids[2].member.clone(),
        signature: None,
    };
    assert!(
        !handle_availability_signed_message(&registry, &consensus, &ids[2].member, bad_avail,)
            .unwrap()
    );
    assert_eq!(
        consensus.non_compliance_count_for(
            &ids[2].member,
            NonComplianceType::AvailabilityInvalidMessage
        ),
        1
    );

    // Critical failure degrades BFT health!
    consensus.trip_health("critical consensus fault: disk full");
    assert!(!consensus.is_healthy());
    let status = consensus.health_status();
    assert!(!status.healthy);
    assert!(status
        .reason
        .as_deref()
        .is_some_and(|r| r.contains("disk full")));
}

#[test]
fn output_backpressure_and_block_started_batch_prefetch() {
    let (ids, registry) = make_cluster_ids(4);
    let members: Vec<String> = ids.iter().map(|i| i.member.clone()).collect();
    let cfg = BftOrdererConfig {
        output_backpressure_max_buffered_blocks: 2,
        output_backpressure_resume_blocks: 0,
        ..Default::default()
    };

    let consensus = Consensus::with_config(
        ids[0].member.clone(),
        ids[0].seed,
        ids[0].fingerprint.clone(),
        Some(8),
        Arc::clone(&registry),
        cfg,
    );
    consensus.set_nodes(members);
    consensus.set_ordering_topology_source(Arc::new(|_| {
        canton_sequencer_server::bft_p2p::OrderingTopologyAt::default()
    }));
    let (tx1, mut rx1) = tokio::sync::mpsc::channel(64);
    consensus.register_peer(&ids[1].member, tx1);
    consensus.start_genesis_or_resume().unwrap();

    // Order genesis blocks 0 and 1 (first blocks of segments 0 and 1, must be empty) so slot 1
    // blocks (blocks 5, 6, 7) have valid canonical commit sets.
    let cert_b1 = make_certified_block(&ids, 0, 1, 1);
    let b1_commits = cert_b1.commits.clone();
    consensus
        .on_commit_certificate(make_certified_block(&ids, 0, 0, 0))
        .unwrap();
    consensus.on_commit_certificate(cert_b1).unwrap();
    while rx1.try_recv().is_ok() {}

    // Build a batch from node 1 that node 0 does NOT have locally yet.
    let reqs = [Request {
        tag: "send".into(),
        payload: b"prefetch-payload".to_vec(),
    }];
    let bid = batch_id(&reqs, 0, canton_sequencer_server::PROTOCOL_VERSION as u32).unwrap();
    let acks: Vec<AvailabilityAck> = [0usize, 1usize]
        .iter()
        .map(|&idx| AvailabilityAck {
            from: ids[idx].member.clone(),
            signature: Some(
                sign_ack(
                    &bid,
                    0,
                    &ids[idx].member,
                    &ids[idx].key,
                    &ids[idx].fingerprint,
                )
                .unwrap(),
            ),
        })
        .collect();
    let proof = ProofOfAvailability {
        batch_id: bid.0.clone(),
        acks,
        epoch_number: 0,
    };
    let batch = Batch {
        ordering_requests: vec![OrderingRequest {
            trace_context: String::new(),
            tag: "send".into(),
            message_id: "m-prefetch".into(),
            payload: b"prefetch-payload".to_vec(),
            ordering_start_instant: None,
        }],
        epoch_number: 0,
    };

    // Node 1 proposes block 5 (slot 1 of segment 1) with `proof` -> node 0 receives PrePrepare
    // (via Event::BlockStarted) and IMMEDIATELY sends BatchRequest to peer 1 BEFORE block 5 is committed!
    let pp5 = signed_consensus(
        &ids[1],
        &pre_prepare_message(
            0,
            5,
            0,
            &ids[1].member,
            bft::OrderingBlock {
                proofs: vec![proof.clone()],
            },
            bft::CanonicalCommitSet {
                canonical_commits: b1_commits.clone(),
            },
        ),
    );
    consensus.on_message(pp5).unwrap();
    // Drain out any consensus Prepare and check that a BatchRequest for `bid.0` was already emitted!
    let mut saw_prefetch_request = false;
    while let Ok(msg) = rx1.try_recv() {
        if let Some(Message::AvailabilityMessage(signed_av)) = msg.body.and_then(|b| b.message) {
            if let Ok(inner) = canton_bft_orderer::wire::unwrap_versioned(&signed_av.message, 30) {
                if let Ok(AvailabilityMessage {
                    message:
                        Some(availability_message::Message::BatchRequest(BatchRequest {
                            batch_id, ..
                        })),
                }) = AvailabilityMessage::decode(inner.as_slice())
                {
                    if batch_id == bid.0 {
                        saw_prefetch_request = true;
                    }
                }
            }
        }
    }
    assert!(
        saw_prefetch_request,
        "Event::BlockStarted must pre-fetch missing batch before block ordering completes"
    );

    // Deliver BatchResponse early (before block 5 is even committed!).
    consensus
        .on_batch_response(BatchResponse {
            batch_id: bid.0,
            batch: Some(batch),
        })
        .unwrap();

    // Now test output backpressure: order blocks 2, 3, 4 (empty) and blocks 5, 6, 7 where 6 & 7
    // miss batches -> waiting.len() == 2 -> backpressure trips!
    let reqs2 = [Request {
        tag: "send".into(),
        payload: b"bp-payload-1".to_vec(),
    }];
    let bid2 = batch_id(&reqs2, 0, canton_sequencer_server::PROTOCOL_VERSION as u32).unwrap();
    let proof2 = ProofOfAvailability {
        batch_id: bid2.0.clone(),
        acks: [0usize, 1usize]
            .iter()
            .map(|&idx| AvailabilityAck {
                from: ids[idx].member.clone(),
                signature: Some(
                    sign_ack(
                        &bid2,
                        0,
                        &ids[idx].member,
                        &ids[idx].key,
                        &ids[idx].fingerprint,
                    )
                    .unwrap(),
                ),
            })
            .collect(),
        epoch_number: 0,
    };
    let reqs3 = [Request {
        tag: "send".into(),
        payload: b"bp-payload-2".to_vec(),
    }];
    let bid3 = batch_id(&reqs3, 0, canton_sequencer_server::PROTOCOL_VERSION as u32).unwrap();
    let proof3 = ProofOfAvailability {
        batch_id: bid3.0.clone(),
        acks: [0usize, 1usize]
            .iter()
            .map(|&idx| AvailabilityAck {
                from: ids[idx].member.clone(),
                signature: Some(
                    sign_ack(
                        &bid3,
                        0,
                        &ids[idx].member,
                        &ids[idx].key,
                        &ids[idx].fingerprint,
                    )
                    .unwrap(),
                ),
            })
            .collect(),
        epoch_number: 0,
    };
    let make_nonempty_cert = |block: i64,
                              leader_idx: usize,
                              p: ProofOfAvailability,
                              prev_commits: Vec<SignedMessage>| {
        let pp = signed_consensus(
            &ids[leader_idx],
            &pre_prepare_message(
                0,
                block,
                0,
                &ids[leader_idx].member,
                bft::OrderingBlock { proofs: vec![p] },
                bft::CanonicalCommitSet {
                    canonical_commits: prev_commits,
                },
            ),
        );
        let hash = canton_bft_orderer::consensus::block_hash_of_evidence(&pp.message).unwrap();
        let commits = ids
            .iter()
            .take(3)
            .map(|v| {
                signed_consensus(
                    v,
                    &canton_bft_orderer::consensus::commit_message(
                        0,
                        block,
                        0,
                        &v.member,
                        hash.clone(),
                        20_000 + block * 1_000,
                    ),
                )
            })
            .collect();
        CommitCertificate {
            pre_prepare: Some(pp),
            commits,
        }
    };

    let cert2 = make_certified_block(&ids, 0, 2, 2);
    let b2_commits = cert2.commits.clone();
    let cert3 = make_certified_block(&ids, 0, 3, 3);
    let b3_commits = cert3.commits.clone();
    consensus.on_commit_certificate(cert2).unwrap();
    consensus.on_commit_certificate(cert3).unwrap();
    consensus
        .on_commit_certificate(make_certified_block(&ids, 0, 4, 0))
        .unwrap();
    consensus
        .on_commit_certificate(make_nonempty_cert(5, 1, proof, b1_commits))
        .unwrap();
    consensus
        .on_commit_certificate(make_nonempty_cert(6, 2, proof2, b2_commits))
        .unwrap();
    consensus
        .on_commit_certificate(make_nonempty_cert(7, 3, proof3, b3_commits))
        .unwrap();

    // Tick at: backpressure must pause advancing to epoch 1!
    consensus.tick_at(Instant::now()).unwrap();
    assert!(consensus.is_output_backpressure_active());
    assert_eq!(consensus.ordering_topology().0, 0);
    let snap = consensus.metrics_snapshot();
    assert!(snap.output_backpressure_active);
    assert!(snap.output_backpressure_events >= 1);
    assert_eq!(snap.output_buffered_blocks, 2);

    // Deliver the remaining 2 missing batches -> output.waiting drains to 0 -> backpressure clears
    // and next tick advances to epoch 1!
    consensus
        .on_batch_response(BatchResponse {
            batch_id: bid2.0,
            batch: Some(Batch {
                ordering_requests: vec![OrderingRequest {
                    trace_context: String::new(),
                    tag: "send".into(),
                    message_id: "m-bp1".into(),
                    payload: b"bp-payload-1".to_vec(),
                    ordering_start_instant: None,
                }],
                epoch_number: 0,
            }),
        })
        .unwrap();
    consensus
        .on_batch_response(BatchResponse {
            batch_id: bid3.0,
            batch: Some(Batch {
                ordering_requests: vec![OrderingRequest {
                    trace_context: String::new(),
                    tag: "send".into(),
                    message_id: "m-bp2".into(),
                    payload: b"bp-payload-2".to_vec(),
                    ordering_start_instant: None,
                }],
                epoch_number: 0,
            }),
        })
        .unwrap();
    consensus.tick_at(Instant::now()).unwrap();
    assert!(!consensus.is_output_backpressure_active());
    assert_eq!(consensus.ordering_topology().0, 1);
}
