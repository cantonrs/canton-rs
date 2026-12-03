//! Integration tests for Stage B of U-74 L9b:
//! (a) `SequencerSnapshotAdditionalInfoProvider` wired through `AdminService` (`Snapshot` & `OnboardingStateV2`),
//! (b) 5th-node BFT onboarding from `OnboardingStateForSequencerV2` at `epoch >= 2` with real `CatchUp`,
//! (c) Restarting an onboarded node via `BootstrapKind::RegularStartup` without duplicating events,
//! (d) Negative controls and onboarding `CatchUp` safety guards.
#![allow(clippy::unwrap_used, reason = "integration test")]
mod common;

use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use canton_bft_orderer::blacklist::{BlacklistConfig, PolicyState, Status as BlacklistStatus};
use canton_bft_orderer::snapshot::{BootstrapKind, SequencerSnapshotAdditionalInfo};
use canton_participant::topology_wire as tw;
use canton_proto::com::digitalasset::canton::protocol::v30::{
    SignedTopologyTransaction, TopologyTransaction,
};
use canton_proto::com::digitalasset::canton::sequencer::admin::v30::{
    sequencer_administration_service_client::SequencerAdministrationServiceClient,
    snapshot_response, SnapshotRequest,
};
use canton_sequencer_server::bft_admin::{BftAdminService, BftPruningAdminService};
use canton_sequencer_server::bft_p2p::{
    build_peer_manager, serve_with_options, BftPeerConfig, BftServeOptions, Consensus,
    OrderingTopologyAt, OrderingTopologySource, OutputRequest, StateTransferVersion,
};
use canton_sequencer_server::onboarding::Registry;
use canton_sequencer_server::sequencer_identity::SequencerIdentity;
use canton_sequencer_server::snapshot::{
    decode_onboarding_state_v2_stream, decode_versioned_snapshot, fetch_onboarding_state_v2_from,
    ImplementationSpecificInfo, OnboardingSelector, SequencerSnapshotData,
};
use canton_sequencer_server::synchronizer_state::{
    build_bft_genesis, SynchronizerKeys, TopologyStore, BEGINNING_OF_TIME_MICROS,
};
use canton_sequencer_server::{serve_connect_with_bft_admin, ConnectService, SynchronizerConfig};
use prost::Message as _;
use tokio::sync::Notify;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "oltenrs-{prefix}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn free_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn ordering_topology_source(store: Arc<TopologyStore>) -> OrderingTopologySource {
    Arc::new(move |at| OrderingTopologyAt {
        sequencers: store.sequencer_group_at(at).map(|(_, active)| {
            active
                .into_iter()
                .map(|uid| format!("SEQ::{uid}"))
                .collect()
        }),
        sequencing_parameters: store.sequencing_parameters_at(at),
    })
}

fn build_sequencer_state_tx(
    synchronizer_uid: &str,
    serial: u32,
    active_uids: &[&str],
    signers: &[&SequencerIdentity],
) -> SignedTopologyTransaction {
    let raw = tw::sequencer_synchronizer_state(synchronizer_uid, 1, active_uids);
    let (data, version) = tw::unversioned(&raw).unwrap();
    let mut tx = TopologyTransaction::decode(data.as_slice()).unwrap();
    tx.serial = serial;
    let versioned = tw::versioned(tx.encode_to_vec(), version);
    let signatures = signers
        .iter()
        .map(|s| s.namespace_key.sign_transaction(&versioned))
        .collect();
    tw::signed(versioned, signatures)
}

fn keys_for(id: &SequencerIdentity) -> Arc<SynchronizerKeys> {
    Arc::new(SynchronizerKeys::for_sequencer(
        id.namespace_key.seed(),
        id.signing_key.seed(),
        id.authentication_key.seed(),
    ))
}

#[tokio::test]
async fn snapshot_additional_info_genesis_and_multi_epoch_with_blacklist_round_trips_over_grpc() {
    let ids: Vec<SequencerIdentity> = (1..=4)
        .map(|i| SequencerIdentity::generate(&format!("seq{i}")))
        .collect();
    let id_refs: Vec<&SequencerIdentity> = ids.iter().collect();
    let (namespace, genesis_txs) = build_bft_genesis("rustsync", &id_refs, &[], &[], 3).unwrap();

    // Case 1: Genesis epoch 0 snapshot via real AdminService + serve_connect_with_bft_admin.
    let dir0 = TempDir::new("u74-l9b-snap-gen");
    let config0 = SynchronizerConfig {
        name: "rustsync".into(),
        namespace_fingerprint: namespace.clone(),
        sequencer_name: ids[0].name.clone(),
        sequencer_fingerprint: ids[0].namespace().to_string(),
        keys: keys_for(&ids[0]),
        serial: 0,
    };
    let store0 = Arc::new(
        TopologyStore::from_genesis(
            &config0.synchronizer_uid(),
            0,
            &ids[0].member(),
            genesis_txs.clone(),
        )
        .unwrap(),
    );
    let registry0 = Arc::new(Registry::default());
    for m in store0.registered_members() {
        registry0.insert(m);
    }
    let connect0 = ConnectService::open_seeded(
        config0.clone(),
        Arc::clone(&store0),
        Arc::clone(&registry0),
        None,
        Some(&dir0.0),
    )
    .unwrap();
    let consensus0 = Arc::new(Consensus::new(
        ids[0].member(),
        ids[0].signing_key.seed(),
        ids[0].signing_key.fingerprint.clone(),
        Some(4),
        Arc::clone(&registry0),
    ));
    consensus0.set_nodes(ids.iter().map(SequencerIdentity::member).collect());
    consensus0.set_ordering_topology_source(ordering_topology_source(Arc::clone(&store0)));
    consensus0.persist_to(&dir0.0.join("bft.state")).unwrap();
    consensus0.start_genesis_or_resume().unwrap();

    let seq0 = connect0.sequencer();
    seq0.set_observer();
    seq0.set_self_member(&ids[0].member());
    seq0.apply_ordered_request(0, "noop", &[], 10_000_000);
    let _ = seq0.finish_ordered_block(0, 10_000_000, None);
    let stop0 = Arc::new(Notify::new());
    let pub0 = free_addr();
    let adm0 = free_addr();
    let pm0 = build_peer_manager(
        config0.physical_synchronizer_id(),
        Arc::clone(&registry0),
        &ids[0],
        ("127.0.0.1".into(), 31901, None),
        Some(Arc::clone(&consensus0)),
        String::new(),
        None,
        Some(Arc::clone(&stop0)),
    );
    let bft_admin0 = BftAdminService::new(pm0, Arc::clone(&consensus0));
    let bft_prune0 = BftPruningAdminService::new(None, Some(Arc::clone(&consensus0)));
    let srv_stop0 = Arc::clone(&stop0);
    let srv_cfg0 = config0.clone();
    tokio::spawn(async move {
        let _ = serve_connect_with_bft_admin(
            pub0,
            Some(adm0),
            srv_cfg0,
            connect0,
            Some(srv_stop0),
            Some((bft_admin0, bft_prune0)),
        )
        .await;
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    let adm0_url = format!("http://{adm0}");
    let channel0 = tonic::transport::Endpoint::from_shared(adm0_url.clone())
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client0 = SequencerAdministrationServiceClient::new(channel0);
    let snap_resp0 = client0
        .snapshot(SnapshotRequest {
            timestamp: Some(prost_types::Timestamp {
                seconds: 10,
                nanos: 0,
            }),
        })
        .await
        .unwrap()
        .into_inner();
    let snap_bytes = match snap_resp0.value {
        Some(snapshot_response::Value::VersionedSuccess(v)) => v.snapshot,
        other => panic!("expected VersionedSuccess snapshot, got {other:?}"),
    };
    let decoded_snap0 = decode_versioned_snapshot(&snap_bytes).unwrap();
    let add0 = decoded_snap0
        .additional
        .expect("BlockSequencer additional must be wired in serve_connect_with_bft_admin");
    assert_eq!(add0.implementation_name, "BlockSequencer");
    let decoded_add0 = SequencerSnapshotAdditionalInfo::from_bytes(&add0.info).unwrap();
    assert!(!decoded_add0.node_active_at.is_empty());
    let first_node_info = decoded_add0
        .node_active_at
        .get(&ids[0].member())
        .expect("seq1 in genesis node_active_at");
    assert_eq!(
        first_node_info.timestamp,
        BEGINNING_OF_TIME_MICROS.saturating_add(1)
    );
    assert_eq!(first_node_info.start_epoch_number, None);
    assert_eq!(first_node_info.previous_bft_time, None);
    stop0.notify_waiters();

    // Case 2: Multi-epoch (`epoch >= 2`) with non-empty blacklist + seq5 onboarding via OnboardingStateV2.
    let dir1 = TempDir::new("u74-l9b-snap-multi");
    let config1 = SynchronizerConfig {
        name: "rustsync".into(),
        namespace_fingerprint: namespace,
        sequencer_name: ids[0].name.clone(),
        sequencer_fingerprint: ids[0].namespace().to_string(),
        keys: keys_for(&ids[0]),
        serial: 0,
    };
    let store1 = Arc::new(
        TopologyStore::from_genesis(
            &config1.synchronizer_uid(),
            0,
            &ids[0].member(),
            genesis_txs,
        )
        .unwrap(),
    );
    let id5 = SequencerIdentity::generate("seq5");
    let mut active_with_5: Vec<String> = ids.iter().map(SequencerIdentity::uid).collect();
    active_with_5.push(id5.uid());
    let active_refs: Vec<&str> = active_with_5.iter().map(String::as_str).collect();
    let seq5_state_tx = build_sequencer_state_tx(
        &config1.synchronizer_uid(),
        2,
        &active_refs,
        &[&ids[0], &ids[1], &ids[2]],
    );
    let mut seq5_txs = id5.onboarding_transactions();
    seq5_txs.push(seq5_state_tx);
    let seq5_onboard_broadcast =
        tw::topology_broadcast(&config1.physical_synchronizer_id(), &seq5_txs);
    // Sequence seq5 onboarding at 2_000_000 (valid_from = 2_250_000 with 250ms topology delay).
    store1
        .accept_broadcast(&seq5_onboard_broadcast, 2_000_000)
        .unwrap();

    let registry1 = Arc::new(Registry::default());
    for m in store1.registered_members() {
        registry1.insert(m);
    }
    let connect1 = ConnectService::open_seeded(
        config1.clone(),
        Arc::clone(&store1),
        Arc::clone(&registry1),
        None,
        Some(&dir1.0),
    )
    .unwrap();

    let consensus1 = Arc::new(Consensus::new(
        ids[0].member(),
        ids[0].signing_key.seed(),
        ids[0].signing_key.fingerprint.clone(),
        Some(4),
        Arc::clone(&registry1),
    ));
    let members4: Vec<String> = ids.iter().map(SequencerIdentity::member).collect();
    consensus1.set_nodes(members4.clone());
    consensus1.set_ordering_topology_source(ordering_topology_source(Arc::clone(&store1)));
    let state_file1 = dir1.0.join("bft.state");
    consensus1.persist_to(&state_file1).unwrap();

    // Drive epochs 0, 1, 2 across blocks 0..11 with a non-empty blacklist in epoch 2!
    let mut policy0 = PolicyState::first(&members4, 4);
    policy0.config = BlacklistConfig::default();
    let ep1_blocks: Vec<(i64, i64)> = (0..4).map(|b| (b, 0)).collect();
    let policy1 = policy0.after_blocks(&members4, &ep1_blocks);
    let mut policy2 = policy1.after_blocks(&members4, &[(4, 0), (5, 0), (6, 0), (7, 0)]);
    policy2.blacklist.insert(
        ids[3].member(),
        BlacklistStatus::Blacklisted {
            failed_attempts_before: 1,
            epochs_left_until_new_trial: 2,
        },
    );
    policy2
        .blacklist
        .insert(ids[2].member(), BlacklistStatus::OnTrial(1));

    // Seed blocks 0..7 in epochs 0 and 1, then epoch 2 starting at block 8 after valid_from (2_250_000).
    let (tx_out, mut rx_out) = tokio::sync::mpsc::unbounded_channel::<OutputRequest>();
    consensus1.set_sink(Arc::new(move |req| {
        let _ = tx_out.send(req);
    }));
    // Emit epoch metadata & blocks directly using Consensus stateTransfer + output hooks so epochs 0,1,2 exist.
    consensus1
        .apply_onboarding_snapshot(
            &store1,
            &SequencerSnapshotData {
                latest_timestamp: 100,
                last_block_height: 0,
                previous_timestamps: BTreeMap::new(),
                status_now: 100,
                earliest_event_timestamp: 100,
                members: vec![],
                additional: None,
                in_flight_aggregations: vec![],
                traffic_purchased: vec![],
                traffic_consumed: vec![],
            },
        )
        .expect_err("snapshot without additional must fail cleanly");
    let _ = rx_out.try_recv();

    // Build real signed SnapshotAdditionalInfo via Consensus::sequencer_snapshot_additional_info after persisting meta lines:
    // Record epoch 0, 1, 2 via `persist_to` + `snapshot_meta` and restart with complete `.snapshot_meta`:
    drop(consensus1);

    let meta_path1 = state_file1.with_extension("snapshot_meta");
    let raw_p2 = canton_bft_orderer::snapshot::RawPolicyState::from(&policy2);
    let raw_p1 = canton_bft_orderer::snapshot::RawPolicyState::from(&policy1);
    let raw_p0 = canton_bft_orderer::snapshot::RawPolicyState::from(&policy0);
    let meta_text = format!(
        "E 0 0 4 {} 0\n\
         B 0 0 1000000\n\
         B 0 3 1500000\n\
         O 0 0\n\
         P 0 {}\n\
         E 1 4 4 1500001 0\n\
         B 1 4 1700000\n\
         B 1 7 2000000\n\
         O 1 1\n\
         P 1 {}\n\
         E 2 8 4 2250001 1\n\
         B 2 8 2250001\n\
         B 2 9 3000000\n\
         P 2 {}\n",
        BEGINNING_OF_TIME_MICROS.saturating_add(1),
        hex_encode(&raw_p0.encode()),
        hex_encode(&raw_p1.encode()),
        hex_encode(&raw_p2.encode()),
    );
    std::fs::write(&meta_path1, meta_text).unwrap();
    std::fs::write(state_file1.with_extension("policy"), policy2.to_text()).unwrap();
    std::fs::write(state_file1.with_extension("output"), "9 3000000\n").unwrap();
    std::fs::write(
        state_file1.with_extension("output_boundary"),
        "3 1500000\n7 2000000\n",
    )
    .unwrap();
    std::fs::write(state_file1.with_extension("output_epoch"), "1 true\n").unwrap();

    let consensus1 = Arc::new(Consensus::new(
        ids[0].member(),
        ids[0].signing_key.seed(),
        ids[0].signing_key.fingerprint.clone(),
        Some(4),
        Arc::clone(&registry1),
    ));
    consensus1.set_nodes(members4);
    consensus1.set_ordering_topology_source(ordering_topology_source(Arc::clone(&store1)));
    consensus1.persist_to(&state_file1).unwrap();
    consensus1.start_genesis_or_resume().unwrap();
    let seq1 = connect1.sequencer();
    seq1.set_observer();
    seq1.set_self_member(&ids[0].member());
    seq1.apply_ordered_request(9, "noop", &[], 3_000_000);
    let _ = seq1.finish_ordered_block(9, 3_000_000, None);

    let stop1 = Arc::new(Notify::new());
    let pub1 = free_addr();
    let adm1 = free_addr();
    let pm1 = build_peer_manager(
        config1.physical_synchronizer_id(),
        Arc::clone(&registry1),
        &ids[0],
        ("127.0.0.1".into(), 31902, None),
        Some(Arc::clone(&consensus1)),
        String::new(),
        None,
        Some(Arc::clone(&stop1)),
    );
    let bft_admin1 = BftAdminService::new(pm1, Arc::clone(&consensus1));
    let bft_prune1 = BftPruningAdminService::new(None, Some(Arc::clone(&consensus1)));
    let srv_stop1 = Arc::clone(&stop1);
    let srv_cfg1 = config1.clone();
    tokio::spawn(async move {
        let _ = serve_connect_with_bft_admin(
            pub1,
            Some(adm1),
            srv_cfg1,
            connect1,
            Some(srv_stop1),
            Some((bft_admin1, bft_prune1)),
        )
        .await;
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    let adm1_url = format!("http://{adm1}");
    let raw_v2 =
        fetch_onboarding_state_v2_from(&adm1_url, OnboardingSelector::SequencerUid(id5.uid()))
            .await
            .unwrap();
    let decoded_v2 = decode_onboarding_state_v2_stream(&raw_v2).unwrap();
    let add_multi = decoded_v2
        .snapshot
        .additional
        .as_ref()
        .expect("OnboardingStateV2 must include BFT additional info");
    assert_eq!(add_multi.implementation_name, "BlockSequencer");
    let info_multi = SequencerSnapshotAdditionalInfo::from_bytes(&add_multi.info).unwrap();
    let seq5_active = info_multi
        .node_active_at
        .get(&id5.member())
        .expect("seq5 must appear in node_active_at");
    assert_eq!(seq5_active.timestamp, 2_250_001);
    assert_eq!(seq5_active.start_epoch_number, Some(2));
    assert_eq!(seq5_active.first_block_number_in_start_epoch, Some(8));
    assert_eq!(seq5_active.previous_bft_time, Some(2_000_000));
    let pol5 = seq5_active
        .leader_selection_policy_state
        .as_ref()
        .expect("policy state");
    assert_eq!(
        pol5.blacklist.keys().cloned().collect::<Vec<_>>(),
        vec![ids[2].member(), ids[3].member()],
        "non-empty blacklist + trial must round-trip faithfully through OnboardingStateV2"
    );

    // Also query by explicit timestamp (2_900_000 <= 3_000_000 -> picks block 9 or 8 before 3_000_000).
    let raw_ts =
        fetch_onboarding_state_v2_from(&adm1_url, OnboardingSelector::TimestampMicros(2_900_000))
            .await
            .unwrap();
    let decoded_ts = decode_onboarding_state_v2_stream(&raw_ts).unwrap();
    assert!(decoded_ts.snapshot.additional.is_some());

    stop1.notify_waiters();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifth_node_onboards_at_epoch_ge_2_transfers_commits_and_restarts_regular_startup() {
    let ids: Vec<SequencerIdentity> = (1..=4)
        .map(|i| SequencerIdentity::generate(&format!("seq{i}")))
        .collect();
    let id_refs: Vec<&SequencerIdentity> = ids.iter().collect();
    let (namespace, genesis_txs) = build_bft_genesis("rustsync", &id_refs, &[], &[], 3).unwrap();
    let id5 = SequencerIdentity::generate("seq5");

    let dirs: Vec<TempDir> = (1..=4)
        .map(|i| TempDir::new(&format!("u74-l9b-n{i}")))
        .collect();
    let p2p_addrs: Vec<SocketAddr> = (0..4).map(|_| free_addr()).collect();
    let pub_addrs: Vec<SocketAddr> = (0..4).map(|_| free_addr()).collect();
    let adm_addr1 = free_addr();
    let stop_cluster = Arc::new(Notify::new());

    let mut peer_managers = Vec::new();
    let mut sequencers = Vec::new();
    let mut consensuses = Vec::new();
    let mut config1_opt = None;

    for i in 0..4 {
        let cfg = SynchronizerConfig {
            name: "rustsync".into(),
            namespace_fingerprint: namespace.clone(),
            sequencer_name: ids[i].name.clone(),
            sequencer_fingerprint: ids[i].namespace().to_string(),
            keys: keys_for(&ids[i]),
            serial: 0,
        };
        if i == 0 {
            config1_opt = Some(cfg.clone());
        }
        let store = Arc::new(
            TopologyStore::from_genesis(
                &cfg.synchronizer_uid(),
                0,
                &ids[i].member(),
                genesis_txs.clone(),
            )
            .unwrap(),
        );
        let reg = Arc::new(Registry::default());
        for m in store.registered_members() {
            reg.insert(m);
        }
        let connect = ConnectService::open_seeded(
            cfg.clone(),
            Arc::clone(&store),
            Arc::clone(&reg),
            None,
            Some(&dirs[i].0),
        )
        .unwrap();
        let seq = connect.sequencer();
        seq.set_observer();
        seq.set_self_member(&ids[i].member());

        let c = Arc::new(Consensus::new(
            ids[i].member(),
            ids[i].signing_key.seed(),
            ids[i].signing_key.fingerprint.clone(),
            Some(3),
            Arc::clone(&reg),
        ));
        c.set_nodes(ids.iter().map(SequencerIdentity::member).collect());
        c.set_ordering_topology_source(ordering_topology_source(seq.store()));
        c.persist_to(&dirs[i].0.join("bft.state")).unwrap();

        let applying = seq.clone();
        c.set_sink(Arc::new(move |req: OutputRequest| {
            applying.apply_ordered_request(req.block, &req.tag, &req.body, req.time_micros);
        }));
        let applying_end = seq.clone();
        c.set_block_end_sink(Arc::new(move |blk, ts, tick_at_least| {
            applying_end.finish_ordered_block(blk, ts, tick_at_least).1
        }));
        let orderer_c = Arc::clone(&c);
        seq.set_orderer(Arc::new(move |_member, bytes| {
            if let Some((_, msg_id)) = canton_sequencer_server::sequencing::read_submission(bytes) {
                orderer_c.order_request("send", &msg_id, bytes.to_vec());
            }
            Ok(())
        }));
        c.start_genesis_or_resume().unwrap();

        let ext_port = u32::from(p2p_addrs[i].port());
        let pm = build_peer_manager(
            cfg.physical_synchronizer_id(),
            Arc::clone(&reg),
            &ids[i],
            ("127.0.0.1".into(), ext_port, None),
            Some(Arc::clone(&c)),
            String::new(),
            None,
            Some(Arc::clone(&stop_cluster)),
        );
        let peer_cfgs: Vec<BftPeerConfig> = (0..4)
            .filter(|&j| j != i)
            .map(|j| BftPeerConfig::from_url(&format!("http://{}", p2p_addrs[j])).unwrap())
            .collect();

        if i == 0 {
            let bft_admin = BftAdminService::new(Arc::clone(&pm), Arc::clone(&c));
            let bft_prune = BftPruningAdminService::new(None, Some(Arc::clone(&c)));
            let s_stop = Arc::clone(&stop_cluster);
            let s_cfg = cfg.clone();
            let pub0 = pub_addrs[0];
            tokio::spawn(async move {
                let _ = serve_connect_with_bft_admin(
                    pub0,
                    Some(adm_addr1),
                    s_cfg,
                    connect,
                    Some(s_stop),
                    Some((bft_admin, bft_prune)),
                )
                .await;
            });
        } else {
            let s_stop = Arc::clone(&stop_cluster);
            let s_cfg = cfg.clone();
            let pub_i = pub_addrs[i];
            tokio::spawn(async move {
                let _ =
                    serve_connect_with_bft_admin(pub_i, None, s_cfg, connect, Some(s_stop), None)
                        .await;
            });
        }

        let p2p_addr = p2p_addrs[i];
        let phys = cfg.physical_synchronizer_id();
        let reg_p2p = Arc::clone(&reg);
        let id_p2p = SequencerIdentity::from_text(&ids[i].to_text()).unwrap();
        let c_p2p = Arc::clone(&c);
        let pm_p2p = Arc::clone(&pm);
        let stop_p2p = Arc::clone(&stop_cluster);
        tokio::spawn(async move {
            let _ = serve_with_options(
                p2p_addr,
                phys,
                reg_p2p,
                &id_p2p,
                ("127.0.0.1".into(), ext_port, None),
                Some(c_p2p),
                String::new(),
                BftServeOptions {
                    peers: peer_cfgs,
                    server_tls: None,
                    default_client_tls: None,
                    peer_manager: Some(pm_p2p),
                    ord_store: None,
                    shutdown: Some(stop_p2p),
                },
            )
            .await;
        });

        peer_managers.push(pm);
        sequencers.push(seq);
        consensuses.push(c);
    }

    let pub1_url = format!("http://{}", pub_addrs[0]);
    let adm1_url = format!("http://{adm_addr1}");
    let config1 = config1_opt.unwrap();

    // Wait for HTTP public APIs and drive submissions to advance cleanly to epoch >= 2.
    for _ in 0..50 {
        if std::net::TcpStream::connect(pub_addrs[0]).is_ok()
            && std::net::TcpStream::connect(adm_addr1).is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    let cfg_join = config1.clone();
    let url_join = pub1_url.clone();
    let mut client =
        tokio::task::spawn_blocking(move || common::join(&url_join, &cfg_join, "client"))
            .await
            .unwrap();
    let physical = config1.physical_synchronizer_id();
    let member_id = client.identity.member();
    let sync_uid = config1.synchronizer_uid();

    // Advance into epoch >= 2 (>= 6 blocks at epoch_length = 3).
    for idx in 0..8 {
        let mut c_clone = client;
        let phys_c = physical.clone();
        let m_c = member_id.clone();
        client = tokio::task::spawn_blocking(move || {
            let deadline = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_micros() as i64
                + 60_000_000;
            c_clone
                .send(
                    &phys_c,
                    &[(vec![m_c], format!("pre-{idx}").into_bytes())],
                    &format!("pre-{idx}"),
                    deadline,
                )
                .unwrap();
            c_clone
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
    }

    let wait_epoch = |min_epoch: i64| {
        let c0 = Arc::clone(&consensuses[0]);
        async move {
            for _ in 0..200 {
                if c0.latest_output_info().0 >= min_epoch {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
            false
        }
    };
    assert!(wait_epoch(2).await, "cluster did not reach epoch 2");

    // Onboard seq5 via BFT consensus broadcast!
    let mut active5: Vec<String> = ids.iter().map(SequencerIdentity::uid).collect();
    active5.push(id5.uid());
    let active5_refs: Vec<&str> = active5.iter().map(String::as_str).collect();
    let seq_state5 =
        build_sequencer_state_tx(&sync_uid, 2, &active5_refs, &[&ids[0], &ids[1], &ids[2]]);
    let mut onboard5_txs = id5.onboarding_transactions();
    onboard5_txs.push(seq_state5);
    sequencers[0]
        .order_topology_broadcast(&onboard5_txs)
        .await
        .unwrap();

    // Wait for seq5 to be effective in store & complete at least one more epoch so OnboardingStateV2
    // points to `start_epoch >= 2` while cluster continues into higher epoch(s)!
    let mut seq5_epoch = None;
    for extra in 0..16 {
        if let Some((_, valid_from)) = sequencers[0].store().first_sequencer_state_for(&id5.uid()) {
            let (ep, _blk, ts_opt) = consensuses[0].latest_output_info();
            if ts_opt.is_some_and(|t| t > valid_from + 300_000) && seq5_epoch.is_none() {
                seq5_epoch = Some(ep);
            }
        }
        if seq5_epoch.is_some_and(|e0| consensuses[0].latest_output_info().0 > e0) {
            break;
        }
        let mut c_clone = client;
        let phys_c = physical.clone();
        let m_c = member_id.clone();
        client = tokio::task::spawn_blocking(move || {
            let deadline = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_micros() as i64
                + 60_000_000;
            let _ = c_clone.send(
                &phys_c,
                &[(vec![m_c], format!("post-onboard-{extra}").into_bytes())],
                &format!("post-{extra}"),
                deadline,
            );
            c_clone
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Fetch OnboardingStateForSequencerV2 over real gRPC!
    let raw_onboard =
        fetch_onboarding_state_v2_from(&adm1_url, OnboardingSelector::SequencerUid(id5.uid()))
            .await
            .unwrap();
    let decoded = decode_onboarding_state_v2_stream(&raw_onboard).unwrap();
    let snap_last_block = decoded.snapshot.last_block_height as i64;
    let additional_bytes = decoded
        .snapshot
        .additional
        .as_ref()
        .expect("onboarding snapshot must include BFT additional info");
    assert_eq!(additional_bytes.implementation_name, "BlockSequencer");
    let decoded_add = SequencerSnapshotAdditionalInfo::from_bytes(&additional_bytes.info).unwrap();
    assert!(
        decoded_add
            .node_active_at
            .get(&id5.member())
            .and_then(|n| n.start_epoch_number)
            .is_some_and(|ep| ep >= 2),
        "seq5 onboarding start_epoch must be >= 2, got: {decoded_add:?}"
    );

    // Boot seq5 from decoded OnboardingStateForSequencerV2 inside its own runtime thread so
    // stopping cleanly releases every background task & state-dir flock before restart!
    let dir5 = TempDir::new("u74-l9b-n5");
    let cfg5 = SynchronizerConfig {
        name: "rustsync".into(),
        namespace_fingerprint: namespace.clone(),
        sequencer_name: id5.name.clone(),
        sequencer_fingerprint: id5.namespace().to_string(),
        keys: keys_for(&id5),
        serial: decoded.static_parameters_serial,
    };
    let state5_path = dir5.0.join("bft.state");
    let emitted5: Arc<Mutex<Vec<i64>>> = Arc::new(Mutex::new(Vec::new()));
    let c5_started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let p2p5 = free_addr();
    let ext5 = u32::from(p2p5.port());
    let stop5 = Arc::new(Notify::new());
    let peer5_cfgs: Vec<BftPeerConfig> = p2p_addrs
        .iter()
        .map(|a| BftPeerConfig::from_url(&format!("http://{a}")).unwrap())
        .collect();

    let dir5_t = dir5.0.clone();
    let cfg5_t = cfg5.clone();
    let id5_t = SequencerIdentity::from_text(&id5.to_text()).unwrap();
    let decoded_t = decoded.clone();
    let emitted5_t = Arc::clone(&emitted5);
    let c5_started_t = Arc::clone(&c5_started);
    let stop5_t = Arc::clone(&stop5);
    let peer5_cfgs_t = peer5_cfgs.clone();
    let state5_path_t = state5_path.clone();
    let thread5 = std::thread::spawn(move || {
        let rt5 = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        rt5.block_on(async move {
            let store5 = Arc::new(
                TopologyStore::from_onboarding_items(
                    &cfg5_t.synchronizer_uid(),
                    decoded_t.static_parameters_serial,
                    &id5_t.member(),
                    &decoded_t.topology_items,
                )
                .unwrap(),
            );
            let reg5 = Arc::new(Registry::default());
            for m in store5.registered_members() {
                reg5.insert(m);
            }
            let _connect5 = ConnectService::open_seeded(
                cfg5_t.clone(),
                Arc::clone(&store5),
                Arc::clone(&reg5),
                None,
                Some(&dir5_t),
            )
            .unwrap();
            let seq5 = _connect5.sequencer();
            seq5.set_observer();
            seq5.set_self_member(&id5_t.member());
            seq5.adopt_onboarding_snapshot(&decoded_t.snapshot, &id5_t.member())
                .unwrap();

            let c5 = Arc::new(Consensus::new(
                id5_t.member(),
                id5_t.signing_key.seed(),
                id5_t.signing_key.fingerprint.clone(),
                Some(3),
                Arc::clone(&reg5),
            ));
            c5.set_ordering_topology_source(ordering_topology_source(seq5.store()));
            c5.persist_to(&state5_path_t).unwrap();

            let applying5 = seq5.clone();
            let emitted5_sink = Arc::clone(&emitted5_t);
            c5.set_sink(Arc::new(move |req: OutputRequest| {
                emitted5_sink.lock().unwrap().push(req.block);
                applying5.apply_ordered_request(req.block, &req.tag, &req.body, req.time_micros);
            }));
            let applying5_end = seq5.clone();
            c5.set_block_end_sink(Arc::new(move |blk, ts, tick_at_least| {
                applying5_end.finish_ordered_block(blk, ts, tick_at_least).1
            }));

            let kind1 = c5
                .apply_onboarding_snapshot(&seq5.store(), &decoded_t.snapshot)
                .unwrap();
            assert!(
                matches!(kind1, BootstrapKind::Onboarding { .. }),
                "expected Onboarding, got {kind1:?}"
            );
            assert!(
                state5_path_t.with_extension("lower_bound").is_file(),
                ".lower_bound must be persisted on onboarding"
            );

            let pm5 = build_peer_manager(
                cfg5_t.physical_synchronizer_id(),
                Arc::clone(&reg5),
                &id5_t,
                ("127.0.0.1".into(), ext5, None),
                Some(Arc::clone(&c5)),
                String::new(),
                None,
                Some(Arc::clone(&stop5_t)),
            );
            let c5_poll = Arc::clone(&c5);
            let started_poll = Arc::clone(&c5_started_t);
            let stop_poll = Arc::clone(&stop5_t);
            tokio::spawn(async move {
                loop {
                    if c5_poll.is_started() {
                        started_poll.store(true, std::sync::atomic::Ordering::Release);
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                        _ = stop_poll.notified() => break,
                    }
                }
            });
            let _ = serve_with_options(
                p2p5,
                cfg5_t.physical_synchronizer_id(),
                reg5,
                &id5_t,
                ("127.0.0.1".into(), ext5, None),
                Some(c5),
                String::new(),
                BftServeOptions {
                    peers: peer5_cfgs_t,
                    server_tls: None,
                    default_client_tls: None,
                    peer_manager: Some(pm5),
                    ord_store: None,
                    shutdown: Some(stop5_t),
                },
            )
            .await;
        });
    });

    // Wait until seq5 P2P listener is up before adding endpoint on seq1..seq4.
    for _ in 0..50 {
        if std::net::TcpStream::connect(p2p5).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let seq5_cfg_for_peers = BftPeerConfig::from_url(&format!("http://{p2p5}")).unwrap();
    for pm in &peer_managers {
        let _ = pm.add_endpoint(seq5_cfg_for_peers.clone());
    }

    // Drive new cluster traffic while seq5 completes onboarding StateTransfer -> active consensus.
    let mut joined = false;
    for step in 0..120 {
        if c5_started.load(std::sync::atomic::Ordering::Acquire) {
            joined = true;
            if consensuses[0].latest_output_info().0 >= 3 && !emitted5.lock().unwrap().is_empty() {
                break;
            }
        }
        if step % 3 == 0 {
            let mut c_clone = client;
            let phys_c = physical.clone();
            let m_c = member_id.clone();
            client = tokio::task::spawn_blocking(move || {
                let deadline = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_micros() as i64
                    + 60_000_000;
                let _ = c_clone.send(
                    &phys_c,
                    &[(vec![m_c], format!("live-{step}").into_bytes())],
                    &format!("live-{step}"),
                    deadline,
                );
                c_clone
            })
            .await
            .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    assert!(
        joined,
        "seq5 did not transition out of onboarding CatchUp into active consensus"
    );

    // Emit one more block with seq5 active, then inspect delivered blocks.
    for extra in 0..4 {
        let mut c_clone = client;
        let phys_c = physical.clone();
        let m_c = member_id.clone();
        client = tokio::task::spawn_blocking(move || {
            let deadline = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_micros() as i64
                + 60_000_000;
            let _ = c_clone.send(
                &phys_c,
                &[(vec![m_c], format!("active-{extra}").into_bytes())],
                &format!("active-{extra}"),
                deadline,
            );
            c_clone
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    let blocks_before_restart = emitted5.lock().unwrap().clone();
    assert!(
        !blocks_before_restart.is_empty(),
        "seq5 must deliver at least one block after onboarding"
    );
    assert!(
        blocks_before_restart.iter().all(|&b| b > snap_last_block),
        "seq5 delivered duplicate/stale blocks <= snapshot height {snap_last_block}: {blocks_before_restart:?}"
    );
    let max_emitted_before_restart = *blocks_before_restart.iter().max().unwrap();

    // (c) Restart seq5 cleanly from its persisted state directory -> must resume via RegularStartup!
    for pm in &peer_managers {
        let _ = pm.remove_endpoint("127.0.0.1", u32::from(p2p5.port()), false);
    }
    stop5.notify_waiters();
    tokio::task::spawn_blocking(move || thread5.join().unwrap())
        .await
        .unwrap();

    let emitted5_restart: Arc<Mutex<Vec<i64>>> = Arc::new(Mutex::new(Vec::new()));
    let restart_ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let p2p5_r = free_addr();
    let ext5_r = u32::from(p2p5_r.port());
    let stop5_r = Arc::new(Notify::new());
    let dir5_r = dir5.0.clone();
    let cfg5_r = cfg5.clone();
    let id5_r = SequencerIdentity::from_text(&id5.to_text()).unwrap();
    let decoded_r = decoded.clone();
    let emitted5_r_t = Arc::clone(&emitted5_restart);
    let ready_r_t = Arc::clone(&restart_ready);
    let stop5_r_t = Arc::clone(&stop5_r);
    let state5_path_r = state5_path.clone();
    let thread5_r = std::thread::spawn(move || {
        let rt5_r = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        rt5_r.block_on(async move {
            let store5_restart = Arc::new(
                TopologyStore::from_onboarding_items(
                    &cfg5_r.synchronizer_uid(),
                    decoded_r.static_parameters_serial,
                    &id5_r.member(),
                    &decoded_r.topology_items,
                )
                .unwrap(),
            );
            let reg5_restart = Arc::new(Registry::default());
            for m in store5_restart.registered_members() {
                reg5_restart.insert(m);
            }
            let _connect5_restart = ConnectService::open_seeded(
                cfg5_r.clone(),
                Arc::clone(&store5_restart),
                Arc::clone(&reg5_restart),
                None,
                Some(&dir5_r),
            )
            .unwrap();
            let seq5_restart = _connect5_restart.sequencer();
            seq5_restart.set_observer();
            seq5_restart.set_self_member(&id5_r.member());

            let c5_restart = Arc::new(Consensus::new(
                id5_r.member(),
                id5_r.signing_key.seed(),
                id5_r.signing_key.fingerprint.clone(),
                Some(3),
                Arc::clone(&reg5_restart),
            ));
            c5_restart.set_ordering_topology_source(ordering_topology_source(seq5_restart.store()));
            c5_restart.persist_to(&state5_path_r).unwrap();
            let emitted5_r_sink = Arc::clone(&emitted5_r_t);
            let applying5_r = seq5_restart.clone();
            c5_restart.set_sink(Arc::new(move |req: OutputRequest| {
                emitted5_r_sink.lock().unwrap().push(req.block);
                applying5_r.apply_ordered_request(req.block, &req.tag, &req.body, req.time_micros);
            }));
            let applying5_r_end = seq5_restart.clone();
            c5_restart.set_block_end_sink(Arc::new(move |blk, ts, tick_at_least| {
                applying5_r_end
                    .finish_ordered_block(blk, ts, tick_at_least)
                    .1
            }));

            let kind_restart = c5_restart
                .apply_onboarding_snapshot(&seq5_restart.store(), &decoded_r.snapshot)
                .unwrap();
            assert_eq!(
                kind_restart,
                BootstrapKind::RegularStartup,
                "restarting an onboarded node with persisted epoch must use RegularStartup, not Onboarding"
            );
            c5_restart.start_genesis_or_resume().unwrap();
            assert!(
                c5_restart.is_started(),
                "restarted onboarded node must resume active consensus immediately"
            );
            ready_r_t.store(true, std::sync::atomic::Ordering::Release);

            let pm5_r = build_peer_manager(
                cfg5_r.physical_synchronizer_id(),
                Arc::clone(&reg5_restart),
                &id5_r,
                ("127.0.0.1".into(), ext5_r, None),
                Some(Arc::clone(&c5_restart)),
                String::new(),
                None,
                Some(Arc::clone(&stop5_r_t)),
            );
            let _ = serve_with_options(
                p2p5_r,
                cfg5_r.physical_synchronizer_id(),
                reg5_restart,
                &id5_r,
                ("127.0.0.1".into(), ext5_r, None),
                Some(c5_restart),
                String::new(),
                BftServeOptions {
                    peers: peer5_cfgs,
                    server_tls: None,
                    default_client_tls: None,
                    peer_manager: Some(pm5_r),
                    ord_store: None,
                    shutdown: Some(stop5_r_t),
                },
            )
            .await;
        });
    });

    for _ in 0..80 {
        if restart_ready.load(std::sync::atomic::Ordering::Acquire)
            && std::net::TcpStream::connect(p2p5_r).is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        restart_ready.load(std::sync::atomic::Ordering::Acquire),
        "restarted seq5 did not resume cleanly"
    );
    let seq5_r_cfg = BftPeerConfig::from_url(&format!("http://{p2p5_r}")).unwrap();
    for pm in &peer_managers {
        let _ = pm.add_endpoint(seq5_r_cfg.clone());
    }
    for extra in 0..3 {
        let mut c_clone = client;
        let phys_c = physical.clone();
        let m_c = member_id.clone();
        client = tokio::task::spawn_blocking(move || {
            let deadline = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_micros() as i64
                + 60_000_000;
            let _ = c_clone.send(
                &phys_c,
                &[(vec![m_c], format!("post-restart-{extra}").into_bytes())],
                &format!("post-restart-{extra}"),
                deadline,
            );
            c_clone
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    for step in 0..150 {
        if !emitted5_restart.lock().unwrap().is_empty() {
            break;
        }
        if step % 20 == 19 {
            let mut c_clone = client;
            let phys_c = physical.clone();
            let m_c = member_id.clone();
            client = tokio::task::spawn_blocking(move || {
                let deadline = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_micros() as i64
                    + 60_000_000;
                let _ = c_clone.send(
                    &phys_c,
                    &[(vec![m_c], format!("post-restart-ping-{step}").into_bytes())],
                    &format!("post-restart-ping-{step}"),
                    deadline,
                );
                c_clone
            })
            .await
            .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let blocks_after_restart = emitted5_restart.lock().unwrap().clone();
    assert!(
        !blocks_after_restart.is_empty(),
        "restarted seq5 did not deliver new blocks after RegularStartup resume"
    );
    assert!(
        blocks_after_restart
            .iter()
            .all(|&b| b > max_emitted_before_restart),
        "restart duplicated previously delivered blocks <= {max_emitted_before_restart}: {blocks_after_restart:?}"
    );

    stop5_r.notify_waiters();
    let _ = tokio::task::spawn_blocking(move || thread5_r.join()).await;
    tokio::task::spawn_blocking(move || drop(client))
        .await
        .unwrap();
    stop_cluster.notify_waiters();
}

#[test]
fn onboarding_snapshot_negative_controls_and_catchup_guards() {
    let ids: Vec<SequencerIdentity> = (1..=4)
        .map(|i| SequencerIdentity::generate(&format!("seq{i}")))
        .collect();
    let id_refs: Vec<&SequencerIdentity> = ids.iter().collect();
    let (namespace, genesis_txs) = build_bft_genesis("rustsync", &id_refs, &[], &[], 3).unwrap();
    let id5 = SequencerIdentity::generate("seq5");

    let cfg5 = SynchronizerConfig {
        name: "rustsync".into(),
        namespace_fingerprint: namespace,
        sequencer_name: id5.name.clone(),
        sequencer_fingerprint: id5.namespace().to_string(),
        keys: keys_for(&id5),
        serial: 0,
    };
    let store = Arc::new(
        TopologyStore::from_genesis(&cfg5.synchronizer_uid(), 0, &id5.member(), genesis_txs)
            .unwrap(),
    );
    let reg = Arc::new(Registry::default());
    for m in store.registered_members() {
        reg.insert(m);
    }

    let make_c = || {
        let dir = TempDir::new("u74-l9b-neg");
        let c = Consensus::new(
            id5.member(),
            id5.signing_key.seed(),
            id5.signing_key.fingerprint.clone(),
            Some(4),
            Arc::clone(&reg),
        );
        c.persist_to(&dir.0.join("bft.state")).unwrap();
        (c, dir)
    };

    let base_snap = SequencerSnapshotData {
        latest_timestamp: 5_000_000,
        last_block_height: 7,
        previous_timestamps: BTreeMap::new(),
        status_now: 5_000_000,
        earliest_event_timestamp: 1_000_000,
        members: vec![],
        additional: None,
        in_flight_aggregations: vec![],
        traffic_purchased: vec![],
        traffic_consumed: vec![],
    };

    // 1. Missing additional info fails loudly.
    let (c, _d) = make_c();
    let err = c
        .apply_onboarding_snapshot(&store, &base_snap)
        .expect_err("missing additional must fail");
    assert!(err.contains("additional"), "{err}");

    // 2. Wrong implementation_name fails loudly.
    let mut wrong_impl = base_snap.clone();
    wrong_impl.additional = Some(ImplementationSpecificInfo {
        implementation_name: "DatabaseSequencer".into(),
        info: vec![1, 2, 3],
    });
    let err = c
        .apply_onboarding_snapshot(&store, &wrong_impl)
        .expect_err("wrong implementation_name must fail");
    assert!(err.contains("BlockSequencer"), "{err}");

    // 3. Corrupt protobuf bytes fail loudly.
    let mut corrupt = base_snap.clone();
    corrupt.additional = Some(ImplementationSpecificInfo {
        implementation_name: "BlockSequencer".into(),
        info: vec![0xff, 0xff, 0xff],
    });
    assert!(c.apply_onboarding_snapshot(&store, &corrupt).is_err());

    // 4. Valid additional lacking `self.member` (node5 not active) fails loudly.
    let mut active_map = BTreeMap::new();
    active_map.insert(
        ids[0].member(),
        canton_bft_orderer::snapshot::NodeActiveAt {
            timestamp: 100,
            start_epoch_number: Some(1),
            first_block_number_in_start_epoch: Some(4),
            start_epoch_topology_query_timestamp: Some(100),
            start_epoch_could_alter_ordering_topology: Some(false),
            previous_bft_time: Some(50),
            previous_epoch_topology_query_timestamp: Some(1),
            leader_selection_policy_state: None,
        },
    );
    let valid_other = SequencerSnapshotAdditionalInfo {
        node_active_at: active_map,
    };
    let mut missing_self = base_snap;
    missing_self.additional = Some(ImplementationSpecificInfo {
        implementation_name: "BlockSequencer".into(),
        info: valid_other.to_bytes(),
    });
    let err = c
        .apply_onboarding_snapshot(&store, &missing_self)
        .expect_err("missing self in node_active_at must fail");
    assert!(
        err.contains("does not contain") || err.contains(&id5.member()),
        "{err}"
    );

    // 5. Conflicting pre-existing lower bound refuses overwrite.
    let dir_lb = TempDir::new("u74-l9b-lb");
    std::fs::write(dir_lb.0.join("bft.lower_bound"), "1 4\n").unwrap();
    let c_lb = Consensus::new(
        id5.member(),
        id5.signing_key.seed(),
        id5.signing_key.fingerprint.clone(),
        Some(4),
        Arc::clone(&reg),
    );
    c_lb.persist_to(&dir_lb.0.join("bft.state")).unwrap();

    let mut p2 = PolicyState::first(
        &[
            ids[0].member(),
            ids[1].member(),
            ids[2].member(),
            ids[3].member(),
        ],
        4,
    );
    p2.epoch_number = 2;
    p2.start_block = 8;
    let mut map5 = BTreeMap::new();
    map5.insert(
        id5.member(),
        canton_bft_orderer::snapshot::NodeActiveAt {
            timestamp: 200,
            start_epoch_number: Some(2),
            first_block_number_in_start_epoch: Some(8),
            start_epoch_topology_query_timestamp: Some(100),
            start_epoch_could_alter_ordering_topology: Some(false),
            previous_bft_time: Some(150),
            previous_epoch_topology_query_timestamp: Some(50),
            leader_selection_policy_state: Some(
                canton_bft_orderer::snapshot::RawPolicyState::from(&p2),
            ),
        },
    );
    let mut conflict_snap = missing_self;
    conflict_snap.additional = Some(ImplementationSpecificInfo {
        implementation_name: "BlockSequencer".into(),
        info: SequencerSnapshotAdditionalInfo {
            node_active_at: map5.clone(),
        }
        .to_bytes(),
    });
    let err_lb = c_lb
        .apply_onboarding_snapshot(&store, &conflict_snap)
        .expect_err("conflicting persisted lower bound must error");
    assert!(err_lb.contains("lower bound"), "{err_lb}");

    // 6. Active-epoch empty BlockResponse responder sends empty ONLY when `node` is active in `epoch`,
    //    NOT when `node` is `None` or in an earlier epoch, AND onboarding CatchUp ignores empty
    //    answers when member is absent from `epoch`'s topology (`!c.policy.nodes.contains(&self.member)`).
    let dir_catch = TempDir::new("u74-l9b-empty");
    let c_catch = Consensus::new(
        id5.member(),
        id5.signing_key.seed(),
        id5.signing_key.fingerprint.clone(),
        Some(4),
        Arc::clone(&reg),
    );
    c_catch.persist_to(&dir_catch.0.join("bft.state")).unwrap();
    let kind = c_catch
        .apply_onboarding_snapshot(&store, &conflict_snap)
        .unwrap();
    assert!(
        matches!(kind, BootstrapKind::Onboarding { .. }),
        "expected Onboarding, got {kind:?}"
    );

    // Peers in epoch 2 are seq1..seq4 (weak quorum = 2). Weak quorum empty answers while id5 is NOT
    // in epoch 2's nodes MUST NOT complete onboarding CatchUp nor skip epoch 2!
    c_catch
        .on_empty_transferred_epoch(&ids[0].member())
        .unwrap();
    c_catch
        .on_empty_transferred_epoch(&ids[1].member())
        .unwrap();
    assert!(
        !c_catch.is_started(),
        "empty weak quorum at epoch without self membership must not enter active consensus"
    );

    // Responder check on `ids[0]`: node=None -> returns Ok(false); active_epoch=0 -> epoch 0 sends empty Ok(true), epoch 1 returns Ok(false).
    let resp_node = Consensus::new(
        ids[0].member(),
        ids[0].signing_key.seed(),
        ids[0].signing_key.fingerprint.clone(),
        Some(4),
        Arc::clone(&reg),
    );
    resp_node.set_nodes(ids.iter().map(SequencerIdentity::member).collect());
    assert!(
        !resp_node
            .on_block_transfer_request(&id5.member(), 0, StateTransferVersion::V31)
            .unwrap(),
        "responder without active node must keep returning Ok(false)"
    );
    resp_node.start_genesis_or_resume().unwrap();
    let (tx_peer, mut rx_peer) = tokio::sync::mpsc::channel(4);
    resp_node.register_peer(&id5.member(), tx_peer);
    assert!(
        resp_node
            .on_block_transfer_request(&id5.member(), 0, StateTransferVersion::V31)
            .unwrap(),
        "responder with active node in epoch 0 must send empty BlockResponse for epoch 0"
    );
    assert!(rx_peer.try_recv().is_ok());
    assert!(
        !resp_node
            .on_block_transfer_request(&id5.member(), 1, StateTransferVersion::V31)
            .unwrap(),
        "responder in epoch 0 must keep returning Ok(false) for future epoch 1"
    );
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
