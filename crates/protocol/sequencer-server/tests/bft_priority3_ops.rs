#![allow(clippy::unwrap_used, reason = "integration test")]
//! Integration tests for U-74 Slice 6 Part A (Priority 3: Pruning Cron, `.batches` Storage Bounds,
//! File-Mode Pruning, Endpoint Auth/Persistence Config, and Admin RPC Accuracy).

use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use canton_proto::com::digitalasset::canton::admin::pruning::v30 as pruning_v30;
use canton_proto::com::digitalasset::canton::sequencer::admin::v30::{
    self as admin_v30, get_write_readiness_response::Readiness,
    sequencer_bft_administration_service_client::SequencerBftAdministrationServiceClient,
    sequencer_bft_pruning_administration_service_client::SequencerBftPruningAdministrationServiceClient,
};
use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30 as bft_v30;
use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v31 as bft_v31;
use canton_sequencer_server::bft_admin::{bft_cron, BftAdminService, BftPruningAdminService};
use canton_sequencer_server::bft_p2p::{build_peer_manager, Consensus};
use canton_sequencer_server::onboarding::Registry;
use canton_sequencer_server::sequencer_identity::SequencerIdentity;
use canton_sequencer_server::synchronizer_state::{
    build_bft_genesis, SynchronizerKeys, TopologyStore,
};
use canton_sequencer_server::{serve_connect_with_bft_admin, ConnectService, SynchronizerConfig};
use prost::Message as _;
use tokio::sync::Notify;
use tonic::transport::Channel;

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

fn setup_cluster(
    names: &[&str],
) -> Vec<(
    SequencerIdentity,
    SynchronizerConfig,
    Arc<Registry>,
    ConnectService,
)> {
    let mut ids = Vec::new();
    let mut owners = Vec::new();
    for &name in names {
        ids.push(SequencerIdentity::generate(name));
        owners.push(name.to_string());
    }
    let id_refs: Vec<&SequencerIdentity> = ids.iter().collect();
    let (namespace, txs) = build_bft_genesis("p3test", &id_refs, &[], &owners, 1).unwrap();
    ids.into_iter()
        .map(|id| {
            let keys = Arc::new(SynchronizerKeys::for_sequencer(
                id.namespace_key.seed(),
                id.signing_key.seed(),
                id.authentication_key.seed(),
            ));
            let cfg = SynchronizerConfig {
                name: "p3test".into(),
                namespace_fingerprint: namespace.clone(),
                sequencer_name: id.name.clone(),
                sequencer_fingerprint: id.namespace().to_string(),
                keys,
                serial: 0,
            };
            let store = Arc::new(
                TopologyStore::from_genesis(&cfg.synchronizer_uid(), 0, &id.member(), txs.clone())
                    .unwrap(),
            );
            let reg = Arc::new(Registry::default());
            for m in store.registered_members() {
                reg.insert(m);
            }
            let connect =
                ConnectService::open_seeded(cfg.clone(), store, Arc::clone(&reg), None, None)
                    .unwrap();
            (id, cfg, reg, connect)
        })
        .collect()
}

async fn connect_channel(addr: SocketAddr) -> Channel {
    let url = format!("http://{addr}");
    for _ in 0..40 {
        if let Ok(ch) = Channel::from_shared(url.clone()).unwrap().connect().await {
            return ch;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("admin server at {url} did not start in time");
}

#[tokio::test]
async fn pruning_cron_validation_and_set_cron_restart_scheduler() {
    let mut nodes = setup_cluster(&["s1"]);
    let (id1, cfg1, reg1, connect1) = nodes.remove(0);
    let consensus = Arc::new(Consensus::new(
        id1.member(),
        id1.signing_key.seed(),
        id1.signing_key.fingerprint.clone(),
        Some(4),
        Arc::clone(&reg1),
    ));
    let stop = Arc::new(Notify::new());
    let peer_mgr = build_peer_manager(
        cfg1.physical_synchronizer_id(),
        Arc::clone(&reg1),
        &id1,
        ("127.0.0.1".into(), 39991, None),
        Some(Arc::clone(&consensus)),
        String::new(),
        None,
        Some(Arc::clone(&stop)),
    );
    let bft_admin = BftAdminService::new(Arc::clone(&peer_mgr), Arc::clone(&consensus));

    let prune_calls = Arc::new(AtomicUsize::new(0));
    let fail_next = Arc::new(Mutex::new(true));
    let prune_calls_cb = Arc::clone(&prune_calls);
    let fail_next_cb = Arc::clone(&fail_next);
    let bft_pruning = BftPruningAdminService::new(None, Some(Arc::clone(&consensus)))
        .with_file_prune_callback(Arc::new(move |_, _| {
            prune_calls_cb.fetch_add(1, Ordering::SeqCst);
            let mut fail = fail_next_cb.lock().unwrap();
            if *fail {
                *fail = false;
                Err("injected transient prune failure".to_string())
            } else {
                Ok("ok".to_string())
            }
        }));

    let public_addr = free_addr();
    let admin_addr = free_addr();
    let srv_stop = Arc::clone(&stop);
    let pruning_handle = bft_pruning.clone();
    let srv_task = tokio::spawn(async move {
        serve_connect_with_bft_admin(
            public_addr,
            Some(admin_addr),
            cfg1,
            connect1,
            Some(srv_stop),
            Some((bft_admin, pruning_handle)),
        )
        .await
        .unwrap();
    });

    let ch = connect_channel(admin_addr).await;
    let mut client = SequencerBftPruningAdministrationServiceClient::new(ch);

    // Negative controls: invalid crons must be rejected with InvalidArgument (`CronTest.scala`).
    for bad_cron in [
        "not-a-cron",
        "* * * * *",
        "* * * * * * *",
        "* * * ? * ?",
        "* * * * * ? foo",
    ] {
        let err = client
            .set_bft_schedule(admin_v30::SetBftScheduleRequest {
                schedule: Some(admin_v30::BftOrdererPruningSchedule {
                    schedule: Some(pruning_v30::PruningSchedule {
                        cron: bad_cron.into(),
                        max_duration: Some(prost_types::Duration {
                            seconds: 1,
                            nanos: 0,
                        }),
                        retention: Some(prost_types::Duration {
                            seconds: 10,
                            nanos: 0,
                        }),
                    }),
                    min_blocks_to_keep: 5,
                }),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "cron={bad_cron}");
    }

    // Far-future cron ("0 0 0 1 1 ? 2099") with max_duration=1s must NOT fire every 1s.
    client
        .set_bft_schedule(admin_v30::SetBftScheduleRequest {
            schedule: Some(admin_v30::BftOrdererPruningSchedule {
                schedule: Some(pruning_v30::PruningSchedule {
                    cron: "0 0 0 1 1 ? 2099".into(),
                    max_duration: Some(prost_types::Duration {
                        seconds: 1,
                        nanos: 0,
                    }),
                    retention: Some(prost_types::Duration {
                        seconds: 10,
                        nanos: 0,
                    }),
                }),
                min_blocks_to_keep: 5,
            }),
        })
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        prune_calls.load(Ordering::SeqCst),
        0,
        "cron must not ignore schedule and fire every max_duration"
    );

    // Invalid SetCron must fail InvalidArgument and keep existing schedule intact.
    let err = client
        .set_cron(pruning_v30::SetCronRequest {
            cron: "* * * * * * *".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);

    // SetCron to every second ("* * * ? * *") must restart background scheduler immediately!
    client
        .set_cron(pruning_v30::SetCronRequest {
            cron: "* * * ? * *".into(),
        })
        .await
        .unwrap();

    let mut triggered = false;
    for _ in 0..40 {
        if prune_calls.load(Ordering::SeqCst) >= 2 && bft_pruning.scheduled_run_counts().1 >= 1 {
            triggered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        triggered,
        "SetCron should restart scheduler immediately and record fault + recovery (calls={}, counts={:?})",
        prune_calls.load(Ordering::SeqCst),
        bft_pruning.scheduled_run_counts()
    );
    assert!(
        bft_pruning
            .last_scheduled_error()
            .as_deref()
            .is_some_and(|e| e.contains("injected transient prune failure")),
        "scheduled prune error must be recorded rather than swallowed"
    );

    // start_persisted_schedule restarts cleanly when invoked.
    assert!(bft_pruning.start_persisted_schedule().unwrap());
    assert!(bft_cron::CronExpr::parse("* * * ? * *").is_ok());

    stop.notify_waiters();
    let _ = srv_task.await;
}

#[tokio::test]
async fn file_mode_bft_prune_and_batches_compaction_work_end_to_end() {
    let dir = TempDir::new("file-prune");
    let state_path = dir.0.join("bft.state");
    let epochs_dir = state_path.with_extension("epochs");
    std::fs::create_dir_all(&epochs_dir).unwrap();

    // Seed 4 epochs (0..=3) with 2 blocks each (0..=7) and timestamps 1_000_000..=8_000_000.
    let mut meta_lines = Vec::new();
    for ep in 0..=3i64 {
        meta_lines.push(format!("E {ep} {} 2 1000 0", ep * 2));
        for offset in 0..2i64 {
            let blk = ep * 2 + offset;
            let ts = (blk + 1) * 1_000_000;
            meta_lines.push(format!("B {ep} {blk} {ts}"));
        }
        meta_lines.push(format!("O {ep} 0"));
        // Seed dummy epoch cert files alongside bft.state.epochs so pruning deletes them.
        std::fs::write(epochs_dir.join(format!("{ep}.certs")), b"dummy").unwrap();
    }
    std::fs::write(
        state_path.with_extension("snapshot_meta"),
        meta_lines.join("\n") + "\n",
    )
    .unwrap();

    // Seed .batches with an expired batch from epoch 0 (when latest epoch >= 501) and an active batch from epoch 3.
    let batch0 = bft_v30::Batch {
        ordering_requests: vec![],
        epoch_number: 0,
    };
    let batch3 = bft_v30::Batch {
        ordering_requests: vec![],
        epoch_number: 3,
    };
    let batches_text = format!(
        "0102 {}\n0304 {}\n",
        canton_sequencer_server::persistence::hex(&batch0.encode_to_vec()),
        canton_sequencer_server::persistence::hex(&batch3.encode_to_vec()),
    );
    std::fs::write(state_path.with_extension("batches"), batches_text).unwrap();

    let mut nodes = setup_cluster(&["s1"]);
    let (id1, cfg1, reg1, connect1) = nodes.remove(0);
    let consensus = Arc::new(Consensus::new(
        id1.member(),
        id1.signing_key.seed(),
        id1.signing_key.fingerprint.clone(),
        Some(2),
        Arc::clone(&reg1),
    ));
    consensus.persist_to(&state_path).unwrap();

    let stop = Arc::new(Notify::new());
    let peer_mgr = build_peer_manager(
        cfg1.physical_synchronizer_id(),
        Arc::clone(&reg1),
        &id1,
        ("127.0.0.1".into(), 39992, None),
        Some(Arc::clone(&consensus)),
        String::new(),
        None,
        Some(Arc::clone(&stop)),
    );
    let bft_admin = BftAdminService::new(Arc::clone(&peer_mgr), Arc::clone(&consensus));
    let bft_pruning = BftPruningAdminService::new(None, Some(Arc::clone(&consensus)));

    let public_addr = free_addr();
    let admin_addr = free_addr();
    let srv_stop = Arc::clone(&stop);
    let srv_task = tokio::spawn(async move {
        serve_connect_with_bft_admin(
            public_addr,
            Some(admin_addr),
            cfg1,
            connect1,
            Some(srv_stop),
            Some((bft_admin, bft_pruning)),
        )
        .await
        .unwrap();
    });

    let ch = connect_channel(admin_addr).await;
    let mut client = SequencerBftPruningAdministrationServiceClient::new(ch);

    // Negative control: min_blocks_to_keep larger than total blocks refuses to prune.
    let noop_resp = client
        .bft_prune(admin_v30::BftPruneRequest {
            retention: Some(prost_types::Duration {
                seconds: 1,
                nanos: 0,
            }),
            min_blocks_to_keep: 100,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(noop_resp.message.contains("not enough blocks"));

    // Prune with retention=2s (latest_ts=8s -> cutoff=6s -> block 5 in epoch 2), min_blocks_to_keep=2 (7-2=5 -> epoch 2).
    let prune_resp = client
        .bft_prune(admin_v30::BftPruneRequest {
            retention: Some(prost_types::Duration {
                seconds: 2,
                nanos: 0,
            }),
            min_blocks_to_keep: 2,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        prune_resp
            .message
            .contains("Pruning at epoch 2 complete. EpochStore: pruned 2 epochs"),
        "unexpected prune message: {}",
        prune_resp.message
    );
    assert!(
        prune_resp
            .message
            .contains("OutputStore: pruned 2 epochs and 4 blocks"),
        "unexpected output summary: {}",
        prune_resp.message
    );

    // Epoch files 0.certs and 1.certs are deleted; 2.certs and 3.certs remain.
    assert!(!epochs_dir.join("0.certs").exists());
    assert!(!epochs_dir.join("1.certs").exists());
    assert!(epochs_dir.join("2.certs").exists());
    assert!(epochs_dir.join("3.certs").exists());

    // Lower bound persisted and reflected in BftPruningStatus.
    let st = client
        .bft_pruning_status(admin_v30::BftPruningStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(st.lower_bound_epoch, 2);
    assert_eq!(st.lower_bound_block, 4);
    assert_eq!(
        std::fs::read_to_string(state_path.with_extension("lower_bound"))
            .unwrap()
            .trim(),
        "2 4"
    );

    // Also test `.batches` compaction when prune_batches_before(2) or startup with epoch 600 runs.
    let pruned_batches = consensus.prune_batches_before(2).unwrap();
    assert_eq!(pruned_batches, 1);
    let compacted = std::fs::read_to_string(state_path.with_extension("batches")).unwrap();
    assert_eq!(compacted.lines().count(), 1);
    assert!(compacted.contains("0304 "));

    // Restart startup compaction: seed an expired epoch 0 batch alongside epoch 600 in snapshot_meta.
    let dir2 = TempDir::new("batches-startup");
    let state2 = dir2.0.join("bft.state");
    std::fs::write(
        state2.with_extension("snapshot_meta"),
        "E 600 1200 2 1000 0\n",
    )
    .unwrap();
    let batch600 = bft_v30::Batch {
        ordering_requests: vec![],
        epoch_number: 600,
    };
    std::fs::write(
        state2.with_extension("batches"),
        format!(
            "0102 {}\n0506 {}\n",
            canton_sequencer_server::persistence::hex(&batch0.encode_to_vec()),
            canton_sequencer_server::persistence::hex(&batch600.encode_to_vec()),
        ),
    )
    .unwrap();
    let c2 = Consensus::new(
        id1.member(),
        id1.signing_key.seed(),
        id1.signing_key.fingerprint,
        Some(2),
        Arc::clone(&reg1),
    );
    c2.persist_to(&state2).unwrap();
    let compacted2 = std::fs::read_to_string(state2.with_extension("batches")).unwrap();
    assert_eq!(compacted2.lines().count(), 1);
    assert!(compacted2.contains("0506 "));
    assert!(!compacted2.contains("0102 "));

    stop.notify_waiters();
    let _ = srv_task.await;
}

#[tokio::test]
async fn write_readiness_topology_and_peer_manager_auth_token_match_canton() {
    let mut nodes = setup_cluster(&["s1", "s2", "s3", "s4"]);
    let (id1, cfg1, reg1, connect1) = nodes.remove(0);
    let members: Vec<String> = reg1
        .members()
        .into_iter()
        .filter(|m| m.starts_with("SEQ::"))
        .collect();
    let consensus = Arc::new(Consensus::new(
        id1.member(),
        id1.signing_key.seed(),
        id1.signing_key.fingerprint.clone(),
        Some(10),
        Arc::clone(&reg1),
    ));
    consensus.set_nodes(members);
    consensus.start_genesis_or_resume().unwrap();

    let stop = Arc::new(Notify::new());
    let peer_mgr = build_peer_manager(
        cfg1.physical_synchronizer_id(),
        Arc::clone(&reg1),
        &id1,
        ("127.0.0.1".into(), 39993, None),
        Some(Arc::clone(&consensus)),
        String::new(),
        None,
        Some(Arc::clone(&stop)),
    );

    // auth_token bearer header attachment + overwrite_stored_endpoints flag.
    peer_mgr.set_overwrite_stored_endpoints(true);
    assert!(peer_mgr.overwrite_stored_endpoints());
    peer_mgr.set_auth_token(Some("canton-p2p-secret".into()));
    let mut req = tonic::Request::new(());
    peer_mgr.attach_auth_header(&mut req).unwrap();
    assert_eq!(
        req.metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok()),
        Some("Bearer canton-p2p-secret")
    );
    peer_mgr.set_auth_token(None);
    let mut req_no_auth = tonic::Request::new(());
    peer_mgr.attach_auth_header(&mut req_no_auth).unwrap();
    assert!(req_no_auth.metadata().get("authorization").is_none());

    let bft_admin = BftAdminService::new(Arc::clone(&peer_mgr), Arc::clone(&consensus));
    let bft_pruning = BftPruningAdminService::new(None, Some(Arc::clone(&consensus)));
    let public_addr = free_addr();
    let admin_addr = free_addr();
    let srv_stop = Arc::clone(&stop);
    let srv_task = tokio::spawn(async move {
        serve_connect_with_bft_admin(
            public_addr,
            Some(admin_addr),
            cfg1,
            connect1,
            Some(srv_stop),
            Some((bft_admin, bft_pruning)),
        )
        .await
        .unwrap();
    });

    let ch = connect_channel(admin_addr).await;
    let mut client = SequencerBftAdministrationServiceClient::new(ch);

    // 4 nodes: weak quorum = 2 (including self). 0 remote peers -> 1 < 2 -> P2pNotReady.
    let wr1 = client
        .get_write_readiness(admin_v30::GetWriteReadinessRequest {})
        .await
        .unwrap()
        .into_inner();
    match wr1.readiness.unwrap() {
        Readiness::P2pNotReady(nr) => {
            let p2p = nr.p2p.unwrap();
            assert_eq!(p2p.authenticated_peers_count, 1);
            assert_eq!(p2p.required_quorum, 2);
        }
        other => panic!("expected P2pNotReady, got {other:?}"),
    }

    // 1 remote peer authenticated -> 2 >= 2 -> Ready.
    peer_mgr.record_incoming("SEQ::s2::1220test".into());
    let wr2 = client
        .get_write_readiness(admin_v30::GetWriteReadinessRequest {})
        .await
        .unwrap()
        .into_inner();
    match wr2.readiness.unwrap() {
        Readiness::Ready(r) => {
            let p2p = r.p2p.unwrap();
            assert_eq!(p2p.authenticated_peers_count, 2);
            assert_eq!(p2p.required_quorum, 2);
        }
        other => panic!("expected Ready, got {other:?}"),
    }

    // GetOrderingTopology reports Canton 3.7.2 defaults (segment_length=10, max_requests_in_batch=32).
    let topo = client
        .get_ordering_topology(admin_v30::GetOrderingTopologyRequest {})
        .await
        .unwrap()
        .into_inner();
    let Some(
        admin_v30::get_ordering_topology_response::DynamicSequencingParameters::DynamicSequencingParametersPayload31(
            bft_v31::DynamicSequencingParametersPayload {
                segment_length,
                max_requests_in_batch,
                max_batches_per_proposal,
                pbft_view_change_timeout,
                ..
            },
        ),
    ) = topo.dynamic_sequencing_parameters
    else {
        panic!("expected DynamicSequencingParametersPayload31");
    };
    assert_eq!(segment_length, 10);
    assert_eq!(max_requests_in_batch, 32);
    assert_eq!(max_batches_per_proposal, 16);
    assert_eq!(pbft_view_change_timeout.unwrap().seconds, 10);

    stop.notify_waiters();
    let _ = srv_task.await;
}
