//! The sequencer's administration API, as far as the acceptance tests need it (G6, S-NET-038 part 5): traffic purchases and the traffic
//! control state.
//!
//! [CANTON-NOTE: SEMANTICS] Measured on the official 3.7.2 sandbox (traffic control is **off** in it; `ORACLE_TRAFFIC` lines of
//! `the_official_sequencer_answers_traffic_purchases_for_registered_and_unregistered_members`): **every** `SetTrafficPurchased` is refused with
//! `NOT_FOUND` `TRAFFIC_CONTROL_DISABLED(11,...)`: `TrafficControlDisabled`, whatever the member (registered or not) and whatever the serial
//! (a first one, a duplicate, a lower one). Nothing is credited, so there is no balance to double. The traffic state of a **registered**
//! member is all zeros with the time at the beginning of time, and an unregistered member is **not in the answer**.
//!
//! With traffic control **on** (the dynamic parameters' `traffic_control`, S-NET-038 part 13) a purchase sets the member's extra traffic and
//! the state is the member's real one (see [`crate::traffic`]); a member that is not registered yet may be sold traffic (pre-purchase,
//! protocol version 37).
use crate::onboarding::Registry;
use canton_proto::com::digitalasset::canton::protocol::v30::TrafficState;
use canton_proto::com::digitalasset::canton::sequencer::admin::v30::{
    onboarding_state_v2_request,
    sequencer_administration_service_server::SequencerAdministrationService, snapshot_response,
    DisableMemberRequest, DisableMemberResponse, GenerateAuthenticationTokenRequest,
    GenerateAuthenticationTokenResponse, GetLsuTrafficControlStateRequest,
    GetLsuTrafficControlStateResponse, GetThroughputCapRequest, GetThroughputCapResponse,
    OnboardingStateV2Request, OnboardingStateV2Response, PerformLsuSequencingTestRequest,
    PerformLsuSequencingTestResponse, PruningStatusRequest, PruningStatusResponse,
    SetLsuTrafficControlStateRequest, SetLsuTrafficControlStateResponse, SetThroughputCapRequest,
    SetThroughputCapResponse, SetTrafficPurchasedRequest, SetTrafficPurchasedResponse,
    SnapshotRequest, SnapshotResponse, TrafficControlStateRequest, TrafficControlStateResponse,
};
use std::sync::Arc;
use std::time::Duration;
use tonic::{Request, Response, Status};

/// Maximum time `OnboardingStateV2` waits for the local sequencer to reach the target reference effective time
/// (`GrpcSequencerAdministrationService.scala:268,340-374`).
const ONBOARDING_SNAPSHOT_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

pub struct AdminService {
    registry: Arc<Registry>,
    sequencer: crate::sequencing::Sequencer,
    config: Option<crate::SynchronizerConfig>,
    additional_info_provider: Option<crate::snapshot::AdditionalInfoProvider>,
}

impl AdminService {
    pub fn new(registry: Arc<Registry>, sequencer: crate::sequencing::Sequencer) -> Self {
        Self {
            registry,
            sequencer,
            config: None,
            additional_info_provider: None,
        }
    }

    /// Creates an [`AdminService`] configured for full `Snapshot` and `OnboardingStateV2` serving.
    pub fn with_snapshot_support(
        registry: Arc<Registry>,
        sequencer: crate::sequencing::Sequencer,
        config: crate::SynchronizerConfig,
        additional_info_provider: Option<crate::snapshot::AdditionalInfoProvider>,
    ) -> Self {
        Self {
            registry,
            sequencer,
            config: Some(config),
            additional_info_provider,
        }
    }

    /// Attaches an [`AdditionalInfoProvider`](crate::snapshot::AdditionalInfoProvider) for `Snapshot` / `OnboardingStateV2`.
    pub fn with_additional_info_provider(
        mut self,
        provider: crate::snapshot::AdditionalInfoProvider,
    ) -> Self {
        self.additional_info_provider = Some(provider);
        self
    }
}

fn snapshot_failure(reason: impl Into<String>) -> SnapshotResponse {
    SnapshotResponse {
        value: Some(snapshot_response::Value::Failure(
            snapshot_response::Failure {
                reason: reason.into(),
            },
        )),
    }
}

fn not_served<T>(what: &str) -> Result<Response<T>, Status> {
    Err(Status::unimplemented(format!(
        "{what} is not served by the Rust sequencer"
    )))
}

enum SnapshotBuildError {
    NotFound(String),
    FailedPrecondition(String),
    Internal(String),
}

impl SnapshotBuildError {
    fn into_message(self) -> String {
        match self {
            Self::NotFound(m) | Self::FailedPrecondition(m) | Self::Internal(m) => m,
        }
    }

    fn into_status(self) -> Status {
        match self {
            Self::NotFound(m) => Status::not_found(m),
            Self::FailedPrecondition(m) => Status::failed_precondition(m),
            Self::Internal(m) => Status::internal(m),
        }
    }
}

impl AdminService {
    async fn export_snapshot_with_provider(
        &self,
        timestamp: i64,
        wait_timeout: Duration,
    ) -> Result<crate::snapshot::SequencerSnapshotData, SnapshotBuildError> {
        let mut snap = self
            .sequencer
            .export_snapshot_at(timestamp, wait_timeout)
            .await
            .map_err(|e| {
                if e.starts_with("SnapshotNotFound") {
                    SnapshotBuildError::NotFound(e)
                } else {
                    SnapshotBuildError::FailedPrecondition(e)
                }
            })?;
        if let Some(provider) = &self.additional_info_provider {
            snap.additional = provider(snap.latest_timestamp)
                .await
                .map_err(SnapshotBuildError::Internal)?;
        }
        Ok(snap)
    }
}

#[tonic::async_trait]
impl SequencerAdministrationService for AdminService {
    async fn get_lsu_traffic_control_state(
        &self,
        _request: Request<GetLsuTrafficControlStateRequest>,
    ) -> Result<Response<GetLsuTrafficControlStateResponse>, Status> {
        not_served("the traffic state at an upgrade")
    }

    async fn set_lsu_traffic_control_state(
        &self,
        _request: Request<SetLsuTrafficControlStateRequest>,
    ) -> Result<Response<SetLsuTrafficControlStateResponse>, Status> {
        not_served("setting the traffic state at an upgrade")
    }

    async fn set_throughput_cap(
        &self,
        _request: Request<SetThroughputCapRequest>,
    ) -> Result<Response<SetThroughputCapResponse>, Status> {
        not_served("the throughput cap")
    }

    async fn get_throughput_cap(
        &self,
        _request: Request<GetThroughputCapRequest>,
    ) -> Result<Response<GetThroughputCapResponse>, Status> {
        not_served("the throughput cap")
    }

    async fn snapshot(
        &self,
        request: Request<SnapshotRequest>,
    ) -> Result<Response<SnapshotResponse>, Status> {
        // [CANTON-NOTE: SEMANTICS] `GrpcSequencerAdministrationService.scala:186-212`: fold invalid
        // or unavailable snapshot requests into `SnapshotResponse.Value.Failure(reason)` and return
        // `UntypedVersionedMessage(31, admin::v31::SequencerSnapshot)` inside `VersionedSuccess`.
        crate::diag::diag_eprintln!("RPC Snapshot");
        let Some(ts_proto) = request.into_inner().timestamp else {
            return Ok(Response::new(snapshot_failure(
                "The required field timestamp was not set.",
            )));
        };
        let timestamp = match crate::snapshot::timestamp_to_micros(&ts_proto) {
            Ok(ts) => ts,
            Err(e) => return Ok(Response::new(snapshot_failure(e))),
        };
        let snap = match self
            .export_snapshot_with_provider(timestamp, Duration::ZERO)
            .await
        {
            Ok(s) => s,
            Err(e) => return Ok(Response::new(snapshot_failure(e.into_message()))),
        };
        let bytes = crate::snapshot::encode_versioned_snapshot_v31(&snap);
        Ok(Response::new(SnapshotResponse {
            value: Some(snapshot_response::Value::VersionedSuccess(
                snapshot_response::VersionedSuccess { snapshot: bytes },
            )),
        }))
    }

    type OnboardingStateV2Stream = std::pin::Pin<
        Box<dyn tokio_stream::Stream<Item = Result<OnboardingStateV2Response, Status>> + Send>,
    >;

    async fn onboarding_state_v2(
        &self,
        request: Request<OnboardingStateV2Request>,
    ) -> Result<Response<Self::OnboardingStateV2Stream>, Status> {
        // [CANTON-NOTE: SEMANTICS] `GrpcSequencerAdministrationService.scala:214-384`: resolve either
        // `sequencer_uid`'s earliest `SequencerSynchronizerState.validFrom` or an explicit timestamp,
        // wait for a snapshot at or containing that time, and stream `OnboardingStateForSequencerV2`
        // frames in 2 MiB chunks.
        crate::diag::diag_eprintln!("RPC OnboardingStateV2");
        let store = self.sequencer.store();
        let reference_effective = match request.into_inner().request {
            Some(onboarding_state_v2_request::Request::SequencerUid(raw_uid)) => {
                let uid = crate::snapshot::normalize_sequencer_uid(&raw_uid)
                    .map_err(Status::invalid_argument)?;
                let Some((_sequenced, valid_from)) = store.first_sequencer_state_for(&uid) else {
                    return Err(Status::not_found(format!(
                        "missing SequencerSynchronizerState mapping for sequencer '{uid}'"
                    )));
                };
                valid_from
            }
            Some(onboarding_state_v2_request::Request::Timestamp(ts)) => {
                crate::snapshot::timestamp_to_micros(&ts)
                    .map_err(|e| Status::invalid_argument(format!("invalid timestamp: {e}")))?
            }
            None => {
                return Err(Status::invalid_argument(
                    "OnboardingStateV2Request missing sequencer_uid or timestamp",
                ));
            }
        };

        let snap = self
            .export_snapshot_with_provider(reference_effective, ONBOARDING_SNAPSHOT_WAIT_TIMEOUT)
            .await
            .map_err(SnapshotBuildError::into_status)?;

        let serial = self
            .config
            .as_ref()
            .map(|c| c.serial)
            .unwrap_or_else(|| store.current_serial());
        let static_params_versioned = crate::snapshot::encode_static_synchronizer_parameters_v32(
            &crate::static_parameters(serial),
        );
        let stored_txs = store.entries_up_to_sequenced(snap.latest_timestamp);
        let raw = crate::snapshot::encode_onboarding_state_v2_stream(
            &snap,
            &static_params_versioned,
            &stored_txs,
        );
        let chunks: Vec<Result<OnboardingStateV2Response, Status>> =
            crate::snapshot::chunk_bytes(&raw, crate::snapshot::ONBOARDING_STREAM_CHUNK_SIZE)
                .into_iter()
                .map(Ok)
                .collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(chunks))))
    }

    async fn disable_member(
        &self,
        _request: Request<DisableMemberRequest>,
    ) -> Result<Response<DisableMemberResponse>, Status> {
        not_served("disabling a member")
    }

    async fn generate_authentication_token(
        &self,
        _request: Request<GenerateAuthenticationTokenRequest>,
    ) -> Result<Response<GenerateAuthenticationTokenResponse>, Status> {
        not_served("generating an authentication token")
    }

    async fn perform_lsu_sequencing_test(
        &self,
        _request: Request<PerformLsuSequencingTestRequest>,
    ) -> Result<Response<PerformLsuSequencingTestResponse>, Status> {
        not_served("the upgrade sequencing test")
    }

    async fn pruning_status(
        &self,
        _request: Request<PruningStatusRequest>,
    ) -> Result<Response<PruningStatusResponse>, Status> {
        crate::diag::diag_eprintln!("RPC PruningStatus");
        Ok(Response::new(PruningStatusResponse {
            pruning_status: Some(self.sequencer.pruning_status()),
        }))
    }

    async fn traffic_control_state(
        &self,
        request: Request<TrafficControlStateRequest>,
    ) -> Result<Response<TrafficControlStateResponse>, Status> {
        crate::diag::diag_eprintln!("RPC TrafficControlState");
        let asked = request.into_inner().members;
        let members = self.registry.members();
        let wanted: Vec<String> = if asked.is_empty() {
            members
        } else {
            asked.into_iter().filter(|m| members.contains(m)).collect()
        };
        let beginning_of_time = crate::synchronizer_state::BEGINNING_OF_TIME_MICROS;
        Ok(Response::new(TrafficControlStateResponse {
            traffic_states: wanted
                .into_iter()
                .map(|m| {
                    let state = self.sequencer.traffic_state(&m);
                    (
                        m,
                        state.unwrap_or(TrafficState {
                            extra_traffic_purchased: 0,
                            extra_traffic_consumed: 0,
                            base_traffic_remainder: 0,
                            last_consumed_cost: 0,
                            timestamp: beginning_of_time,
                            serial: None,
                        }),
                    )
                })
                .collect(),
        }))
    }

    async fn set_traffic_purchased(
        &self,
        request: Request<SetTrafficPurchasedRequest>,
    ) -> Result<Response<SetTrafficPurchasedResponse>, Status> {
        let asked = request.into_inner();
        crate::diag::diag_eprintln!(
            "RPC SetTrafficPurchased member={} serial={}",
            asked.member,
            asked.serial
        );
        self.sequencer.purchase_traffic(
            &asked.member,
            asked.serial,
            asked.total_traffic_purchased.max(0) as u64,
        )?;
        Ok(Response::new(SetTrafficPurchasedResponse {}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::{
        decode_onboarding_state_v2_stream, decode_versioned_snapshot, fetch_onboarding_state_v2_from,
        micros_to_timestamp, AdditionalInfoProvider, ImplementationSpecificInfo,
        InitializationHandler, InitializationService, OnboardingSelector,
    };
    use crate::synchronizer_state::TopologyStore;
    use canton_proto::com::digitalasset::canton::sequencer::admin::v30::sequencer_administration_service_client::SequencerAdministrationServiceClient;
    use canton_proto::com::digitalasset::canton::sequencer::admin::v30::sequencer_administration_service_server::SequencerAdministrationServiceServer;
    use canton_proto::com::digitalasset::canton::sequencer::admin::v30::sequencer_initialization_service_client::SequencerInitializationServiceClient;
    use canton_proto::com::digitalasset::canton::sequencer::admin::v30::sequencer_initialization_service_server::SequencerInitializationServiceServer;
    use canton_proto::com::digitalasset::canton::sequencer::admin::v30::InitializeSequencerFromOnboardingStateV2Request;
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    #[tokio::test]
    async fn grpc_snapshot_and_onboarding_state_v2_round_trip_with_negative_controls() {
        let mut config = crate::new_synchronizer("sync", "seq1");
        config.serial = 2;
        let keys = Arc::clone(&config.keys);
        let store = Arc::new(TopologyStore::initial("sync", "seq1", "med1", &keys));
        let registry = Arc::new(Registry::default());
        let sequencer = crate::sequencing::Sequencer::new(
            config.physical_synchronizer_id(),
            Arc::clone(&keys),
            Arc::clone(&registry),
            Arc::clone(&store),
        );
        // Simulate BFT blocks up to current wall time so block height and completed_blocks are populated.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_micros() as i64;
        let mut params = canton_participant::topology_wire::default_dynamic_parameters();
        params.traffic_control = Some(
            canton_proto::com::digitalasset::canton::protocol::v30::TrafficControlParameters {
                max_base_traffic_amount: 1000,
                max_base_traffic_accumulation_duration: Some(prost_types::Duration {
                    seconds: 600,
                    nanos: 0,
                }),
                read_vs_write_scaling_factor: 200,
                set_balance_request_submission_window_size: Some(prost_types::Duration {
                    seconds: 120,
                    nanos: 0,
                }),
                enforce_rate_limiting: true,
                base_event_cost: Some(7),
                free_confirmation_responses: false,
            },
        );
        let param_tx = crate::synchronizer_state::parameters_transaction(
            &keys,
            &config.synchronizer_uid(),
            2,
            params,
        );
        store.append(&[param_tx], now.saturating_sub(2_000_000));

        sequencer.finish_ordered_block(7, now.saturating_sub(1_000_000), None);

        let alice = format!("PAR::alice::{}", config.sequencer_fingerprint);
        registry.insert(crate::onboarding::Registered {
            member: alice.clone(),
            signing_keys: Vec::new(),
            authentication_keys: Vec::new(),
            encryption_keys: Vec::new(),
        });
        sequencer
            .purchase_traffic(&alice, 1, 25_000)
            .expect("purchase traffic");

        let seq_uid = config.sequencer_uid();
        let (seq_tx_ts, valid_from_ts) = store
            .first_sequencer_state_for(&seq_uid)
            .expect("initial SequencerSynchronizerState present");
        let after_purchase = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_micros() as i64
            + 1;
        let query_ts = after_purchase.max(valid_from_ts);
        // Block 7 was strictly earlier (`now - 1s`), so block 8 (`query_ts + 5ms`) is the
        // earliest block containing `query_ts` and includes the traffic purchase above.
        sequencer.finish_ordered_block(8, query_ts + 5_000, None);
        let _ = seq_tx_ts;

        let provider: AdditionalInfoProvider = Arc::new(|ts| {
            Box::pin(async move {
                Ok(Some(ImplementationSpecificInfo {
                    implementation_name: "test-bft-orderer".to_string(),
                    info: ts.to_be_bytes().to_vec(),
                }))
            })
        });

        let admin = AdminService::with_snapshot_support(
            Arc::clone(&registry),
            sequencer.clone(),
            config.clone(),
            Some(provider),
        );

        let adopted_store: Arc<Mutex<Option<Arc<TopologyStore>>>> = Arc::new(Mutex::new(None));
        let adopted_store_cb = Arc::clone(&adopted_store);
        let sync_uid = config.synchronizer_uid();
        let target_self_member = "SEQ::seq2::12202222".to_string();
        let target_self_member_cb = target_self_member.clone();
        let init_registry = Arc::new(Registry::default());
        let init_keys = Arc::clone(&keys);
        let init_handler: InitializationHandler = Arc::new(move |decoded| {
            let adopted_store_cb = Arc::clone(&adopted_store_cb);
            let sync_uid = sync_uid.clone();
            let target_self_member_cb = target_self_member_cb.clone();
            let init_registry = Arc::clone(&init_registry);
            let init_keys = Arc::clone(&init_keys);
            Box::pin(async move {
                let imported = Arc::new(TopologyStore::from_onboarding_items(
                    &sync_uid,
                    decoded.static_parameters_serial,
                    &target_self_member_cb,
                    &decoded.topology_items,
                )?);
                let new_seq = crate::sequencing::Sequencer::new(
                    format!("{sync_uid}::37-{}", decoded.static_parameters_serial),
                    init_keys,
                    init_registry,
                    Arc::clone(&imported),
                );
                new_seq.adopt_onboarding_snapshot(&decoded.snapshot, &target_self_member_cb)?;
                *adopted_store_cb.lock().await = Some(imported);
                Ok(true)
            })
        });
        let init_svc = InitializationService::new(init_handler);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(SequencerAdministrationServiceServer::new(admin))
                .add_service(SequencerInitializationServiceServer::new(init_svc))
                .serve_with_incoming(incoming)
                .await;
        });

        let url = format!("http://{addr}");
        let channel = tonic::transport::Endpoint::from_shared(url.clone())
            .expect("endpoint uri")
            .connect()
            .await
            .expect("connect gRPC channel");
        let mut client = SequencerAdministrationServiceClient::new(channel.clone());

        // 1. Valid Snapshot RPC -> VersionedSuccess + additional info
        let snap_resp = client
            .snapshot(SnapshotRequest {
                timestamp: Some(micros_to_timestamp(query_ts)),
            })
            .await
            .expect("snapshot rpc")
            .into_inner();
        let snap_bytes = match snap_resp.value {
            Some(snapshot_response::Value::VersionedSuccess(v)) => v.snapshot,
            other => panic!("expected VersionedSuccess, got {other:?}"),
        };
        let decoded_snap = decode_versioned_snapshot(&snap_bytes).expect("decode snapshot");
        assert_eq!(decoded_snap.last_block_height, 8);
        assert!(
            decoded_snap
                .traffic_purchased
                .iter()
                .any(|t| t.member == alice && t.extra_traffic_purchased == 25_000),
            "expected alice traffic purchase in snapshot: {:?}",
            decoded_snap.traffic_purchased
        );
        assert_eq!(
            decoded_snap
                .additional
                .as_ref()
                .map(|a| a.implementation_name.as_str()),
            Some("test-bft-orderer")
        );

        // 2. Snapshot negative controls: missing timestamp & future timestamp fold into Failure
        let missing_ts_resp = client
            .snapshot(SnapshotRequest { timestamp: None })
            .await
            .expect("missing ts rpc")
            .into_inner();
        assert!(matches!(
            missing_ts_resp.value,
            Some(snapshot_response::Value::Failure(_))
        ));

        let future_ts_resp = client
            .snapshot(SnapshotRequest {
                timestamp: Some(micros_to_timestamp(query_ts + 60_000_000)),
            })
            .await
            .expect("future ts rpc")
            .into_inner();
        assert!(matches!(
            future_ts_resp.value,
            Some(snapshot_response::Value::Failure(_))
        ));

        // 3. OnboardingStateV2 via SequencerUid (bare and SEQ::-prefixed) + Timestamp
        let raw_by_uid =
            fetch_onboarding_state_v2_from(&url, OnboardingSelector::SequencerUid(seq_uid.clone()))
                .await
                .expect("fetch by uid");
        let parsed_by_uid = decode_onboarding_state_v2_stream(&raw_by_uid).expect("decode stream");
        assert_eq!(parsed_by_uid.static_parameters_serial, 2);
        assert_eq!(
            parsed_by_uid.static_parameters_protocol_version,
            crate::PROTOCOL_VERSION
        );
        assert!(!parsed_by_uid.topology_items.is_empty());

        let raw_prefixed = fetch_onboarding_state_v2_from(
            &url,
            OnboardingSelector::SequencerUid(format!("SEQ::{seq_uid}")),
        )
        .await
        .expect("fetch by SEQ::-prefixed uid");
        let parsed_prefixed =
            decode_onboarding_state_v2_stream(&raw_prefixed).expect("decode prefixed");
        assert_eq!(parsed_prefixed.snapshot, parsed_by_uid.snapshot);

        let raw_by_ts =
            fetch_onboarding_state_v2_from(&url, OnboardingSelector::TimestampMicros(query_ts))
                .await
                .expect("fetch by ts");
        let parsed_by_ts = decode_onboarding_state_v2_stream(&raw_by_ts).expect("decode ts stream");
        assert_eq!(parsed_by_ts.snapshot.last_block_height, 8);

        // 4. OnboardingStateV2 negative controls: unknown UID -> NOT_FOUND, malformed/PAR:: -> INVALID_ARGUMENT
        let not_found_err = client
            .onboarding_state_v2(OnboardingStateV2Request {
                request: Some(onboarding_state_v2_request::Request::SequencerUid(
                    "unknown::1220deadbeef".to_string(),
                )),
            })
            .await
            .expect_err("unknown uid must fail");
        assert_eq!(not_found_err.code(), tonic::Code::NotFound);

        let invalid_prefix_err = client
            .onboarding_state_v2(OnboardingStateV2Request {
                request: Some(onboarding_state_v2_request::Request::SequencerUid(
                    "PAR::alice::1220deadbeef".to_string(),
                )),
            })
            .await
            .expect_err("non-sequencer prefix must fail");
        assert_eq!(invalid_prefix_err.code(), tonic::Code::InvalidArgument);

        let empty_req_err = client
            .onboarding_state_v2(OnboardingStateV2Request { request: None })
            .await
            .expect_err("empty request must fail");
        assert_eq!(empty_req_err.code(), tonic::Code::InvalidArgument);

        // 5. Round-trip fetched onboarding stream into SequencerInitializationService over gRPC
        let mut init_client = SequencerInitializationServiceClient::new(channel);
        let outbound = tokio_stream::iter(
            crate::snapshot::chunk_bytes(
                &raw_by_uid,
                crate::snapshot::ONBOARDING_STREAM_CHUNK_SIZE,
            )
            .into_iter()
            .map(|c| InitializeSequencerFromOnboardingStateV2Request {
                onboarding_state: c.onboarding_state_for_sequencer,
            }),
        );
        let init_resp = init_client
            .initialize_sequencer_from_onboarding_state_v2(outbound)
            .await
            .expect("init rpc succeeds")
            .into_inner();
        assert!(init_resp.replicated);
        let adopted = adopted_store.lock().await.take().expect("store adopted");
        assert!(adopted.first_sequencer_state_for(&seq_uid).is_some());

        server_task.abort();
    }
}
