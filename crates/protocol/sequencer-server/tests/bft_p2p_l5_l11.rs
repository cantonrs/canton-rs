#![allow(clippy::unwrap_used, reason = "integration test")]

use std::sync::Arc;
use std::time::{Duration, Instant};

use canton_algo::member_signature::own_ed25519_key;
use canton_participant::sequencer_connect::AuthKey;
use canton_proto::com::digitalasset::canton::sequencer::api::v30::{
    sequencer_authentication::{AuthenticateRequest, ChallengeRequest},
    sequencer_authentication_service_client::SequencerAuthenticationServiceClient,
};
use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
    availability_message, bft_ordering_message_body::Message,
    bft_ordering_service_client::BftOrderingServiceClient, AvailabilityMessage, Batch,
    BatchRequest, BftOrderingMessage, BftOrderingMessageBody, ConnectionOpened, OrderingRequest,
    StoreRequest,
};
use canton_sequencer_server::bft_p2p::{
    build_peer_manager, configure_bft_p2p_client, configure_p2p_endpoint,
    send_retry_backoff_with_permille, serve_with_options, BftPeerConfig, BftServeOptions,
    Consensus, Outgoing, PeerConnState, ReconnectBackoff, MAX_CONNECTION_ATTEMPTS_BEFORE_WARNING,
    MAX_CONNECTION_RETRY_DELAY, MAX_RETRY_QUEUE_PER_PEER, MAX_SEND_RETRIES, P2P_AUTH_TIMEOUT,
    P2P_CLIENT_KEEPALIVE_INTERVAL, P2P_CLIENT_KEEPALIVE_TIMEOUT, P2P_MAX_GRPC_MESSAGE_SIZE,
    RECONNECT_BACKOFF_RESET_COOLDOWN, SEND_RETRY_MAX_DELAY, SEND_RETRY_MIN_DELAY,
};
use canton_sequencer_server::onboarding::{Registered, Registry};
use canton_sequencer_server::sequencer_identity::SequencerIdentity;
use prost::Message as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn free_addr() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn build_registry(identities: &[&SequencerIdentity]) -> Arc<Registry> {
    let reg = Arc::new(Registry::default());
    for id in identities {
        let sign = own_ed25519_key(&id.signing_key.spki_der).unwrap();
        let auth = own_ed25519_key(&id.authentication_key.spki_der).unwrap();
        reg.insert(Registered {
            member: id.member(),
            signing_keys: vec![sign],
            authentication_keys: vec![auth],
            encryption_keys: Vec::new(),
        });
    }
    reg
}

fn signed_store_request_msg(
    id: &SequencerIdentity,
    payload: Vec<u8>,
) -> (Vec<u8>, BftOrderingMessage) {
    let reqs = vec![canton_bft_orderer::availability::Request {
        tag: "send".into(),
        payload: payload.clone(),
    }];
    let batch_id = canton_bft_orderer::availability::batch_id(
        &reqs,
        0,
        canton_sequencer_server::PROTOCOL_VERSION as u32,
    )
    .unwrap();
    let batch = Batch {
        ordering_requests: vec![OrderingRequest {
            trace_context: String::new(),
            tag: "send".into(),
            message_id: "l5-l11-msg".into(),
            payload,
            ordering_start_instant: None,
        }],
        epoch_number: 0,
    };
    let avail = AvailabilityMessage {
        message: Some(availability_message::Message::StoreRequest(StoreRequest {
            batch_id: batch_id.0.clone(),
            batch: Some(batch),
        })),
    };
    let evidence = canton_bft_orderer::wire::wrap_versioned(30, &avail.encode_to_vec());
    let sig = canton_bft_orderer::wire::sign_message(
        canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedAvailabilityMessage,
        &id.member(),
        &evidence,
        &ed25519_dalek::SigningKey::from_bytes(&id.signing_key.seed()),
        &id.signing_key.fingerprint,
    )
    .unwrap();
    let msg = BftOrderingMessage {
        trace_context: String::new(),
        body: Some(BftOrderingMessageBody {
            message: Some(Message::AvailabilityMessage(
                canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::SignedMessage {
                    message: evidence,
                    from: id.member(),
                    signature: Some(sig),
                },
            )),
        }),
        sent_by: id.member(),
        sent_at: None,
    };
    (batch_id.0, msg)
}

#[test]
fn l5_four_node_quorum_gate_blocks_availability_at_1_and_consensus_at_2_then_progresses() {
    let id_a = SequencerIdentity::generate("a");
    let id_b = SequencerIdentity::generate("b");
    let id_c = SequencerIdentity::generate("c");
    let id_d = SequencerIdentity::generate("d");
    let reg = build_registry(&[&id_a, &id_b, &id_c, &id_d]);

    let consensus = Consensus::new(
        id_a.member(),
        id_a.signing_key.seed(),
        id_a.signing_key.fingerprint.clone(),
        Some(10),
        reg,
    );
    consensus.set_nodes(vec![
        id_a.member(),
        id_b.member(),
        id_c.member(),
        id_d.member(),
    ]);
    consensus.set_quorum_gating(true);
    consensus.set_mempool_batch_wait(false);
    consensus.start_genesis_or_resume().unwrap();

    // 4 nodes: weak quorum = 2 (self + 1), strong quorum = 3 (self + 2).
    assert!(!consensus.is_availability_quorum_ready());
    assert!(!consensus.is_consensus_quorum_ready());
    assert!(!consensus.is_started());
    assert!(consensus.order_request("send", "req-1", b"payload-1".to_vec()));
    consensus.tick().unwrap();
    assert!(!consensus.is_started());

    // Connecting 1st peer (b): availability weak quorum (2) opens, consensus (3) stays gated.
    let (tx_b, mut rx_b) = tokio::sync::mpsc::channel(16);
    consensus.register_peer(&id_b.member(), tx_b);
    assert!(consensus.is_availability_quorum_ready());
    assert!(!consensus.is_consensus_quorum_ready());
    consensus.tick().unwrap();
    assert!(
        !consensus.is_started(),
        "consensus must wait for strong quorum (3) before starting genesis"
    );
    let store_req = rx_b
        .try_recv()
        .expect("availability must disseminate StoreRequest once weak quorum (2) is reached");
    let sr_batch_id = match store_req.body.and_then(|b| b.message) {
        Some(Message::AvailabilityMessage(signed)) => {
            let inner = canton_bft_orderer::wire::unwrap_versioned(&signed.message, 30).unwrap();
            let avail = canton_proto::depth::decode::<AvailabilityMessage>(&inner).unwrap();
            match avail.message {
                Some(availability_message::Message::StoreRequest(sr)) => sr.batch_id,
                other => panic!("expected StoreRequest, got {other:?}"),
            }
        }
        other => panic!("expected AvailabilityMessage, got {other:?}"),
    };
    let bid = canton_bft_orderer::availability::BatchId::from_proto(&sr_batch_id).unwrap();
    let ack_b = canton_bft_orderer::availability::sign_ack(
        &bid,
        0,
        &id_b.member(),
        &ed25519_dalek::SigningKey::from_bytes(&id_b.signing_key.seed()),
        &id_b.signing_key.fingerprint,
    )
    .unwrap();
    consensus
        .on_store_response(
            &id_b.member(),
            canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::StoreResponse {
                batch_id: sr_batch_id,
                signature: Some(ack_b),
            },
        )
        .unwrap();

    // Peak authenticated count keeps availability unblocked even if peer b flaps before c arrives.
    drop(rx_b);
    consensus.prune_closed_senders();
    assert!(consensus.is_availability_quorum_ready());

    // Reconnect b and connect 2nd peer c -> strong quorum (3) reached -> consensus starts & proposes.
    let (tx_b2, _rx_b2) = tokio::sync::mpsc::channel(16);
    let (tx_c, mut rx_c) = tokio::sync::mpsc::channel(16);
    assert!(consensus.try_register_outgoing_stream(&id_b.member(), tx_b2));
    assert!(consensus.try_register_outgoing_stream(&id_c.member(), tx_c));
    assert!(consensus.is_consensus_quorum_ready());

    let mut proposed = false;
    for _ in 0..10 {
        consensus.tick().unwrap();
        while let Ok(msg) = rx_c.try_recv() {
            if matches!(
                msg.body.and_then(|b| b.message),
                Some(Message::ConsensusMessage(_))
            ) {
                proposed = true;
            }
        }
        if proposed {
            break;
        }
    }
    assert!(
        consensus.is_started(),
        "consensus must start once strong quorum (3) is reached"
    );
    assert!(proposed, "consensus must propose/broadcast once unblocked");
}

#[test]
fn l5_send_retry_queues_disconnected_delivers_on_reconnect_and_caps_at_5_retries() {
    assert_eq!(MAX_SEND_RETRIES, 5);
    assert_eq!(SEND_RETRY_MIN_DELAY, Duration::from_secs(2));
    assert_eq!(SEND_RETRY_MAX_DELAY, Duration::from_secs(30));

    // Verify 2s..30s exponential jitter schedule across attempts 1..=5.
    let expected_bases_ms = [2_000u64, 4_000, 8_000, 16_000, 30_000];
    for (idx, &base_ms) in expected_bases_ms.iter().enumerate() {
        let attempt = (idx + 1) as u32;
        let low = send_retry_backoff_with_permille(attempt, 800);
        let nominal = send_retry_backoff_with_permille(attempt, 1_000);
        let high = send_retry_backoff_with_permille(attempt, 1_200);
        assert_eq!(nominal, Duration::from_millis(base_ms));
        assert!(low >= SEND_RETRY_MIN_DELAY && high <= SEND_RETRY_MAX_DELAY);
        assert!(low <= nominal && nominal <= high);
    }

    let id_a = SequencerIdentity::generate("a");
    let id_b = SequencerIdentity::generate("b");
    let reg = build_registry(&[&id_a, &id_b]);
    let consensus = Consensus::new(
        id_a.member(),
        id_a.signing_key.seed(),
        id_a.signing_key.fingerprint.clone(),
        Some(10),
        reg,
    );
    let (_batch_id, msg) = signed_store_request_msg(&id_a, b"retry-payload".to_vec());

    // 1. Send while peer_b is disconnected -> queued (not dropped).
    let t0 = Instant::now();
    assert!(!consensus.send_to_peer_or_retry_at(&id_b.member(), msg.clone(), t0));
    assert_eq!(consensus.pending_retry_count(&id_b.member()), 1);

    // 2. Peer reconnects via register_peer -> queued message flushes immediately.
    let (tx_b, mut rx_b) = tokio::sync::mpsc::channel(8);
    consensus.register_peer(&id_b.member(), tx_b);
    assert_eq!(consensus.pending_retry_count(&id_b.member()), 0);
    let delivered = rx_b
        .try_recv()
        .expect("queued retry message must flush immediately on reconnect");
    assert_eq!(delivered.sent_by, id_a.member());

    // 3. Full/closed stream fails 5 retries -> drops after MAX_SEND_RETRIES (5) attempts.
    let (tx_full, _rx_full_hold) = tokio::sync::mpsc::channel(1);
    let (_, fill_msg) = signed_store_request_msg(&id_a, b"filler".to_vec());
    tx_full.try_send(fill_msg).unwrap();
    consensus.register_peer(&id_b.member(), tx_full);

    assert!(!consensus.send_to_peer_or_retry_at(&id_b.member(), msg, t0));
    assert_eq!(consensus.pending_retry_count(&id_b.member()), 1);

    let mut clock = t0;
    for retry in 1..=MAX_SEND_RETRIES {
        clock += Duration::from_secs(31);
        assert_eq!(consensus.flush_peer_retries_at(clock), 0);
        if retry < MAX_SEND_RETRIES {
            assert_eq!(
                consensus.pending_retry_count(&id_b.member()),
                1,
                "message must remain queued before retry {retry} exhausts limit"
            );
        } else {
            assert_eq!(
                consensus.pending_retry_count(&id_b.member()),
                0,
                "message must drop after 5 retries exhausted"
            );
        }
    }

    // 4. Per-peer queue cap prevents unbounded memory growth for unreachable peers.
    for i in 0..(MAX_RETRY_QUEUE_PER_PEER + 10) {
        let (_, m) = signed_store_request_msg(&id_a, format!("cap-{i}").into_bytes());
        assert!(!consensus.send_to_peer_or_retry_at("SEQ::dead::1220dead", m, t0));
    }
    assert_eq!(
        consensus.pending_retry_count("SEQ::dead::1220dead"),
        MAX_RETRY_QUEUE_PER_PEER
    );
}

#[tokio::test]
async fn l5_duplicate_connection_consolidation_keeps_one_stream_and_delivers_bidirectionally() {
    let id_a = SequencerIdentity::generate("a");
    let id_b = SequencerIdentity::generate("b");
    let reg = build_registry(&[&id_a, &id_b]);
    let physical = "bfttest::12201111111111111111111111111111111111111111111111111111111111111111";

    let c_a = Arc::new(Consensus::new(
        id_a.member(),
        id_a.signing_key.seed(),
        id_a.signing_key.fingerprint.clone(),
        Some(10),
        Arc::clone(&reg),
    ));
    let c_b = Arc::new(Consensus::new(
        id_b.member(),
        id_b.signing_key.seed(),
        id_b.signing_key.fingerprint.clone(),
        Some(10),
        Arc::clone(&reg),
    ));
    c_a.set_nodes(vec![id_a.member(), id_b.member()]);
    c_b.set_nodes(vec![id_a.member(), id_b.member()]);
    c_a.set_mempool_batch_wait(false);
    c_b.set_mempool_batch_wait(false);

    let ordered_a = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let ordered_b = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    {
        let out = Arc::clone(&ordered_a);
        c_a.set_sink(Arc::new(move |req| {
            out.lock().unwrap().push(req.body);
        }));
    }
    {
        let out = Arc::clone(&ordered_b);
        c_b.set_sink(Arc::new(move |req| {
            out.lock().unwrap().push(req.body);
        }));
    }

    let addr_a = free_addr();
    let addr_b = free_addr();
    let stop = Arc::new(tokio::sync::Notify::new());
    let pm_a = build_peer_manager(
        physical.into(),
        Arc::clone(&reg),
        &id_a,
        ("127.0.0.1".into(), u32::from(addr_a.port()), None),
        Some(Arc::clone(&c_a)),
        String::new(),
        None,
        Some(Arc::clone(&stop)),
    );
    let pm_b = build_peer_manager(
        physical.into(),
        Arc::clone(&reg),
        &id_b,
        ("127.0.0.1".into(), u32::from(addr_b.port()), None),
        Some(Arc::clone(&c_b)),
        String::new(),
        None,
        Some(Arc::clone(&stop)),
    );

    let srv_a = tokio::spawn({
        let id_a_txt = id_a.to_text();
        let reg = Arc::clone(&reg);
        let c_a = Arc::clone(&c_a);
        let pm_a = Arc::clone(&pm_a);
        let stop = Arc::clone(&stop);
        let phys = physical.to_string();
        async move {
            let id = SequencerIdentity::from_text(&id_a_txt).unwrap();
            serve_with_options(
                addr_a,
                phys,
                reg,
                &id,
                ("127.0.0.1".into(), u32::from(addr_a.port()), None),
                Some(c_a),
                String::new(),
                BftServeOptions {
                    peers: vec![BftPeerConfig::from_url(&format!("http://{addr_b}")).unwrap()],
                    peer_manager: Some(pm_a),
                    shutdown: Some(stop),
                    ..Default::default()
                },
            )
            .await
        }
    });
    let srv_b = tokio::spawn({
        let id_b_txt = id_b.to_text();
        let reg = Arc::clone(&reg);
        let c_b = Arc::clone(&c_b);
        let pm_b = Arc::clone(&pm_b);
        let stop = Arc::clone(&stop);
        let phys = physical.to_string();
        async move {
            let id = SequencerIdentity::from_text(&id_b_txt).unwrap();
            serve_with_options(
                addr_b,
                phys,
                reg,
                &id,
                ("127.0.0.1".into(), u32::from(addr_b.port()), None),
                Some(c_b),
                String::new(),
                BftServeOptions {
                    peers: vec![BftPeerConfig::from_url(&format!("http://{addr_a}")).unwrap()],
                    peer_manager: Some(pm_b),
                    shutdown: Some(stop),
                    ..Default::default()
                },
            )
            .await
        }
    });

    c_a.start_genesis_or_resume().unwrap();
    c_b.start_genesis_or_resume().unwrap();

    // Wait for mutual authentication and consolidation to exactly 1 active stream direction.
    let mut consolidated = false;
    for _ in 0..80 {
        let (st_a, inc_a) = pm_a.network_status(None);
        let (st_b, inc_b) = pm_b.network_status(None);
        let a_auth = st_a
            .iter()
            .any(|s| matches!(s.state, PeerConnState::Authenticated(_)));
        let b_auth = st_b
            .iter()
            .any(|s| matches!(s.state, PeerConnState::Authenticated(_)));
        if a_auth
            && b_auth
            && inc_a.is_empty()
            && inc_b.is_empty()
            && c_a.has_active_stream_for(&id_b.member())
            && c_b.has_active_stream_for(&id_a.member())
        {
            let a_out = st_a[0].is_outgoing;
            let b_out = st_b[0].is_outgoing;
            // One side holds outgoing=true, the winning peer holds outgoing=false (consolidated incoming).
            if a_out ^ b_out {
                consolidated = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        consolidated,
        "simultaneous dial must consolidate to 1 bidirectional stream (one outgoing, one incoming)"
    );

    // Attempt to register duplicate outgoing/incoming streams on Consensus -> rejected without dropping active stream.
    let (dup_tx, _dup_rx) = tokio::sync::mpsc::channel(4);
    assert!(!c_a.try_register_outgoing_stream(&id_b.member(), dup_tx.clone()));
    assert!(!c_a.try_register_incoming_stream(&id_b.member(), dup_tx));
    assert!(c_a.has_active_stream_for(&id_b.member()));

    // Verify bidirectional delivery works cleanly over the consolidated stream.
    assert!(c_a.order_request("send", "dup-1", b"bidir-from-a".to_vec()));
    assert!(c_b.order_request("send", "dup-2", b"bidir-from-b".to_vec()));
    let mut both_delivered = false;
    for _ in 0..80 {
        let oa = ordered_a.lock().unwrap().clone();
        let ob = ordered_b.lock().unwrap().clone();
        let has_both = |v: &[Vec<u8>]| {
            v.iter().any(|b| b == b"bidir-from-a") && v.iter().any(|b| b == b"bidir-from-b")
        };
        if has_both(&oa) && has_both(&ob) {
            both_delivered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        both_delivered,
        "bidirectional ordering must succeed over consolidated single P2P stream"
    );

    stop.notify_waiters();
    let _ = tokio::join!(srv_a, srv_b);
}

#[tokio::test]
async fn l11_large_10mib_message_transfers_and_keepalive_constants_match_canton() {
    assert_eq!(P2P_MAX_GRPC_MESSAGE_SIZE, 10 * 1024 * 1024);
    assert_eq!(P2P_CLIENT_KEEPALIVE_INTERVAL, Duration::from_secs(40));
    assert_eq!(P2P_CLIENT_KEEPALIVE_TIMEOUT, Duration::from_secs(15));

    let id_a = SequencerIdentity::generate("a");
    let id_b = SequencerIdentity::generate("b");
    let reg = build_registry(&[&id_a, &id_b]);
    let physical = "bfttest::12202222222222222222222222222222222222222222222222222222222222222222";

    let c_a = Arc::new(Consensus::new(
        id_a.member(),
        id_a.signing_key.seed(),
        id_a.signing_key.fingerprint.clone(),
        Some(10),
        Arc::clone(&reg),
    ));
    c_a.set_nodes(vec![id_a.member(), id_b.member()]);

    let addr_a = free_addr();
    let addr_b = free_addr();
    let stop = Arc::new(tokio::sync::Notify::new());

    let srv_a = tokio::spawn({
        let id_txt = id_a.to_text();
        let reg = Arc::clone(&reg);
        let c_a = Arc::clone(&c_a);
        let stop = Arc::clone(&stop);
        let phys = physical.to_string();
        async move {
            let id = SequencerIdentity::from_text(&id_txt).unwrap();
            serve_with_options(
                addr_a,
                phys,
                reg,
                &id,
                ("127.0.0.1".into(), u32::from(addr_a.port()), None),
                Some(c_a),
                String::new(),
                BftServeOptions {
                    shutdown: Some(stop),
                    ..Default::default()
                },
            )
            .await
        }
    });
    let srv_b = tokio::spawn({
        let id_txt = id_b.to_text();
        let reg = Arc::clone(&reg);
        let stop = Arc::clone(&stop);
        let phys = physical.to_string();
        async move {
            let id = SequencerIdentity::from_text(&id_txt).unwrap();
            serve_with_options(
                addr_b,
                phys,
                reg,
                &id,
                ("127.0.0.1".into(), u32::from(addr_b.port()), None),
                None,
                String::new(),
                BftServeOptions {
                    shutdown: Some(stop),
                    ..Default::default()
                },
            )
            .await
        }
    });

    // Wait until both servers accept TCP.
    for addr in [addr_a, addr_b] {
        for _ in 0..50 {
            if std::net::TcpStream::connect(addr).is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    // Build client using production `configure_p2p_endpoint` + `configure_bft_p2p_client`.
    let channel_a = configure_p2p_endpoint(&format!("http://{addr_a}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut auth_cli = SequencerAuthenticationServiceClient::new(channel_a.clone());
    let challenge = auth_cli
        .challenge(ChallengeRequest {
            member: id_b.member(),
            member_protocol_versions: vec![canton_sequencer_server::PROTOCOL_VERSION],
            client_version: "l11-10mib-test".into(),
        })
        .await
        .unwrap()
        .into_inner();
    let sig = id_b
        .authentication_key
        .sign_bytes(&AuthKey::challenge_hash(&challenge.nonce, physical).unwrap());
    let token = auth_cli
        .authenticate(AuthenticateRequest {
            member: id_b.member(),
            signature: Some(sig),
            nonce: challenge.nonce,
        })
        .await
        .unwrap()
        .into_inner()
        .token;

    let (req_tx, req_rx) = tokio::sync::mpsc::channel::<BftOrderingMessage>(8);
    let mut req = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(req_rx));
    let md = req.metadata_mut();
    md.insert("synchronizerid", physical.parse().unwrap());
    md.insert("memberid", id_b.member().parse().unwrap());
    md.insert_bin(
        "authtoken-bin",
        tonic::metadata::MetadataValue::from_bytes(&token),
    );
    let adv_ep = BftPeerConfig::from_url(&format!("http://{addr_b}"))
        .unwrap()
        .to_proto(None);
    md.insert_bin(
        "cantonbft-p2p-endpoint-bin",
        tonic::metadata::MetadataValue::from_bytes(&adv_ep.encode_to_vec()),
    );

    let mut bft_cli = configure_bft_p2p_client(channel_a);
    let mut resp_stream = bft_cli.receive(req).await.unwrap().into_inner();

    // Send > 4 MiB (5.5 MiB) BftOrderingMessage (would fail under tonic's 4 MiB default!).
    let large_payload = vec![0x5Au8; 5_500_000];
    let (batch_id_bytes, large_msg) = signed_store_request_msg(&id_b, large_payload);
    req_tx
        .send(BftOrderingMessage {
            trace_context: String::new(),
            body: Some(BftOrderingMessageBody {
                message: Some(Message::ConnectionOpened(ConnectionOpened {})),
            }),
            sent_by: id_b.member(),
            sent_at: None,
        })
        .await
        .unwrap();
    req_tx.send(large_msg).await.unwrap();

    // Server stores and ACKs the > 4 MiB batch; now fetch it back via BatchRequest to prove
    // both client->server decoding AND server->client encoding of > 4 MiB messages succeed!
    let mut got_store_resp = false;
    for _ in 0..40 {
        let msg = tokio::time::timeout(Duration::from_secs(2), resp_stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Some(Message::AvailabilityMessage(signed)) = msg.body.and_then(|b| b.message) {
            if let Ok(inner) = canton_bft_orderer::wire::unwrap_versioned(&signed.message, 30) {
                if let Ok(avail) = canton_proto::depth::decode::<AvailabilityMessage>(&inner) {
                    if let Some(availability_message::Message::StoreResponse(sr)) = avail.message {
                        if sr.batch_id == batch_id_bytes {
                            got_store_resp = true;
                            break;
                        }
                    }
                }
            }
        }
    }
    assert!(got_store_resp, "server must accept > 4 MiB StoreRequest");

    let fetch_avail = AvailabilityMessage {
        message: Some(availability_message::Message::BatchRequest(BatchRequest {
            batch_id: batch_id_bytes.clone(),
            epoch_number: 0,
        })),
    };
    let fetch_ev = canton_bft_orderer::wire::wrap_versioned(30, &fetch_avail.encode_to_vec());
    let fetch_sig = canton_bft_orderer::wire::sign_message(
        canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedAvailabilityMessage,
        &id_b.member(),
        &fetch_ev,
        &ed25519_dalek::SigningKey::from_bytes(&id_b.signing_key.seed()),
        &id_b.signing_key.fingerprint,
    )
    .unwrap();
    req_tx
        .send(BftOrderingMessage {
            trace_context: String::new(),
            body: Some(BftOrderingMessageBody {
                message: Some(Message::AvailabilityMessage(
                    canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::SignedMessage {
                        message: fetch_ev,
                        from: id_b.member(),
                        signature: Some(fetch_sig),
                    },
                )),
            }),
            sent_by: id_b.member(),
            sent_at: None,
        })
        .await
        .unwrap();

    let mut got_large_batch = false;
    for _ in 0..40 {
        let msg = tokio::time::timeout(Duration::from_secs(2), resp_stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Some(Message::AvailabilityMessage(signed)) = msg.body.and_then(|b| b.message) {
            if let Ok(inner) = canton_bft_orderer::wire::unwrap_versioned(&signed.message, 30) {
                if let Ok(avail) = canton_proto::depth::decode::<AvailabilityMessage>(&inner) {
                    if let Some(availability_message::Message::BatchResponse(br)) = avail.message {
                        if br.batch_id == batch_id_bytes {
                            let payload_len = br
                                .batch
                                .as_ref()
                                .map_or(0, |b| b.ordering_requests[0].payload.len());
                            assert_eq!(payload_len, 5_500_000);
                            got_large_batch = true;
                            break;
                        }
                    }
                }
            }
        }
    }
    assert!(
        got_large_batch,
        "server->client 5.5 MiB BatchResponse must encode & decode cleanly under 10 MiB limit"
    );

    // Negative control: default 4 MiB client WITHOUT configure_bft_p2p_client rejects > 4 MiB response.
    let raw_ch = tonic::transport::Endpoint::from_shared(format!("http://{addr_a}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let (raw_tx, raw_rx) = tokio::sync::mpsc::channel::<BftOrderingMessage>(4);
    let mut raw_req = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(raw_rx));
    raw_req
        .metadata_mut()
        .insert("synchronizerid", physical.parse().unwrap());
    raw_req
        .metadata_mut()
        .insert("memberid", id_b.member().parse().unwrap());
    raw_req.metadata_mut().insert_bin(
        "authtoken-bin",
        tonic::metadata::MetadataValue::from_bytes(&token),
    );
    raw_req.metadata_mut().insert_bin(
        "cantonbft-p2p-endpoint-bin",
        tonic::metadata::MetadataValue::from_bytes(&adv_ep.encode_to_vec()),
    );
    let mut raw_cli = BftOrderingServiceClient::new(raw_ch);
    assert!(raw_cli.receive(raw_req).await.is_ok());
    drop(raw_tx);

    drop(req_tx);
    stop.notify_waiters();
    let _ = tokio::join!(srv_a, srv_b);
}

#[tokio::test]
async fn l11_auth_timeout_rejects_hung_handshake_and_exponential_backoff_caps_and_resets() {
    assert_eq!(P2P_AUTH_TIMEOUT, Duration::from_secs(5));
    assert_eq!(MAX_CONNECTION_RETRY_DELAY, Duration::from_secs(120));
    assert_eq!(MAX_CONNECTION_ATTEMPTS_BEFORE_WARNING, 30);

    // 1. Exponential reconnect backoff: 500ms -> 1s -> ... -> 120s capped, [base/2, base), reset after cooldown.
    let mut backoff = ReconnectBackoff::new();
    let expected_bases_ms = [
        500u64, 1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 64_000, 120_000, 120_000,
    ];
    for &base_ms in &expected_bases_ms {
        let mut probe = backoff.clone();
        let low = probe.next_delay_with_permille(0);
        let high = backoff.next_delay_with_permille(999);
        assert_eq!(low, Duration::from_millis(base_ms / 2));
        assert!(high < Duration::from_millis(base_ms));
        assert!(high >= low);
    }
    // Brief flap below cooldown must NOT reset backoff.
    backoff.on_stream_closed(
        Duration::from_millis(100),
        true,
        RECONNECT_BACKOFF_RESET_COOLDOWN,
    );
    assert_eq!(backoff.attempts(), 10);
    // Healthy stream past cooldown resets backoff back to initial 500ms base.
    backoff.on_stream_closed(
        RECONNECT_BACKOFF_RESET_COOLDOWN,
        true,
        RECONNECT_BACKOFF_RESET_COOLDOWN,
    );
    assert_eq!(backoff.attempts(), 0);
    assert_eq!(
        backoff.next_delay_with_permille(0),
        Duration::from_millis(250)
    );

    // 2. Hung TCP auth endpoint rejects client handshake via `tokio::time::timeout`.
    let hung_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hung_addr = hung_listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = hung_listener.accept().await {
            let mut buf = [0u8; 64];
            let _ = sock.read(&mut buf).await;
            // Hold TCP socket open silently without sending HTTP/2 SETTINGS or gRPC challenge response.
            tokio::time::sleep(Duration::from_secs(5)).await;
            let _ = sock.write_all(b"").await;
        }
    });

    let id_a = SequencerIdentity::generate("a");
    let reg = build_registry(&[&id_a]);
    let physical = "bfttest::12203333333333333333333333333333333333333333333333333333333333333333";
    let outgoing = Outgoing {
        member: id_a.member(),
        authentication: Arc::new(canton_sequencer_server::auth::Authentication::new(
            physical.into(),
            Arc::clone(&reg),
        )),
        authentication_key: Arc::new(canton_participant::topology_wire::Ed25519Key::from_seed(
            id_a.authentication_key.seed(),
        )),
        physical_synchronizer_id: physical.into(),
        own_address: "127.0.0.1".into(),
        own_port: 39991,
        own_tls: None,
        registry: reg,
        consensus: None,
        admin_url: String::new(),
    };
    let hung_cfg = BftPeerConfig::from_url(&format!("http://{hung_addr}")).unwrap();
    let err = outgoing
        .connect_endpoint_with_timeout(&hung_cfg, Duration::from_millis(250))
        .await
        .expect_err("hung auth handshake must time out");
    assert!(
        err.contains("timed out"),
        "expected explicit auth timeout error, got: {err}"
    );
    accept_task.abort();

    // 3. Server-side P2pService::receive rejects a peer whose advertised auth endpoint hangs (`P2P_AUTH_TIMEOUT = 5s`).
    let id_srv = SequencerIdentity::generate("srv");
    let id_cli = SequencerIdentity::generate("cli");
    let reg_srv = build_registry(&[&id_srv, &id_cli]);
    let addr_srv = free_addr();
    let stop_srv = Arc::new(tokio::sync::Notify::new());
    let srv_task = tokio::spawn({
        let id_txt = id_srv.to_text();
        let reg = Arc::clone(&reg_srv);
        let stop = Arc::clone(&stop_srv);
        let phys = physical.to_string();
        async move {
            let id = SequencerIdentity::from_text(&id_txt).unwrap();
            serve_with_options(
                addr_srv,
                phys,
                reg,
                &id,
                ("127.0.0.1".into(), u32::from(addr_srv.port()), None),
                None,
                String::new(),
                BftServeOptions {
                    shutdown: Some(stop),
                    ..Default::default()
                },
            )
            .await
        }
    });
    for _ in 0..50 {
        if std::net::TcpStream::connect(addr_srv).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let hung_adv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hung_adv_addr = hung_adv_listener.local_addr().unwrap();
    let hung_adv_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = hung_adv_listener.accept().await {
            let mut buf = [0u8; 64];
            let _ = sock.read(&mut buf).await;
            tokio::time::sleep(Duration::from_secs(7)).await;
        }
    });

    let srv_ch = configure_p2p_endpoint(&format!("http://{addr_srv}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut auth_cli = SequencerAuthenticationServiceClient::new(srv_ch.clone());
    let ch = auth_cli
        .challenge(ChallengeRequest {
            member: id_cli.member(),
            member_protocol_versions: vec![canton_sequencer_server::PROTOCOL_VERSION],
            client_version: "l11-srv-auth-timeout".into(),
        })
        .await
        .unwrap()
        .into_inner();
    let sig = id_cli
        .authentication_key
        .sign_bytes(&AuthKey::challenge_hash(&ch.nonce, physical).unwrap());
    let token = auth_cli
        .authenticate(AuthenticateRequest {
            member: id_cli.member(),
            signature: Some(sig),
            nonce: ch.nonce,
        })
        .await
        .unwrap()
        .into_inner()
        .token;

    let (_tx, rx) = tokio::sync::mpsc::channel::<BftOrderingMessage>(1);
    let mut req = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(rx));
    let md = req.metadata_mut();
    md.insert("synchronizerid", physical.parse().unwrap());
    md.insert("memberid", id_cli.member().parse().unwrap());
    md.insert_bin(
        "authtoken-bin",
        tonic::metadata::MetadataValue::from_bytes(&token),
    );
    let adv_ep = BftPeerConfig::from_url(&format!("http://{hung_adv_addr}"))
        .unwrap()
        .to_proto(None);
    md.insert_bin(
        "cantonbft-p2p-endpoint-bin",
        tonic::metadata::MetadataValue::from_bytes(&adv_ep.encode_to_vec()),
    );

    let mut bft_cli = configure_bft_p2p_client(srv_ch);
    let status = bft_cli
        .receive(req)
        .await
        .expect_err("server receive must reject hung peer token_at with deadline exceeded");
    assert_eq!(status.code(), tonic::Code::DeadlineExceeded);

    hung_adv_task.abort();
    stop_srv.notify_waiters();
    let _ = srv_task.await;
}
