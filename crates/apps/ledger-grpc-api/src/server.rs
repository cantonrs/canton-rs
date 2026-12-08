//! The gRPC server: one dynamic service that answers every covered Ledger API v2 method from the descriptor set, by turning
//! the request into a JSON API request (`table`), running it on the shared `ExecutionService`, and turning the JSON API
//! answer into the response message or a gRPC status.
use std::{
    collections::HashMap,
    convert::Infallible,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use ledger_json_api::{
    admin_api_auth::AdminApiAuth, dispatch_request, ExecutionService, HttpRequest,
};
use prost_reflect::{
    DescriptorPool, DeserializeOptions, DynamicMessage, MessageDescriptor, MethodDescriptor,
    SerializeOptions,
};
use serde_json::Value as Json;
use tokio_stream::Stream;
use tonic::{
    server::{ClientStreamingService, Grpc, ServerStreamingService, UnaryService},
    Code, Request, Response, Status,
};

use crate::{
    convert::{canton_to_proto, proto_to_canton},
    dynamic::DynCodec,
    limits::GrpcLimits,
    table::{self, Body},
};

const PACKAGE: &str = "com.daml.ledger.api.v2.";

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type BoxStream = Pin<Box<dyn Stream<Item = Result<DynamicMessage, Status>> + Send>>;

/// The descriptor of the standard gRPC health service (`grpc.health.v1`, the proto of the official Canton jar), which a node's Admin API serves: the descriptor set
/// of the vendored Canton protos does not carry it.
pub fn health_descriptor() -> prost_reflect::prost_types::FileDescriptorProto {
    use prost_reflect::prost_types::{
        field_descriptor_proto::{Label, Type},
        DescriptorProto, EnumDescriptorProto, EnumValueDescriptorProto, FieldDescriptorProto,
        FileDescriptorProto, MethodDescriptorProto, ServiceDescriptorProto,
    };
    let field =
        |name: &str, number: i32, kind: Type, type_name: Option<&str>| FieldDescriptorProto {
            name: Some(name.into()),
            number: Some(number),
            label: Some(Label::Optional as i32),
            r#type: Some(kind as i32),
            type_name: type_name.map(String::from),
            json_name: Some(name.into()),
            ..Default::default()
        };
    let value = |name: &str, number: i32| EnumValueDescriptorProto {
        name: Some(name.into()),
        number: Some(number),
        ..Default::default()
    };
    let method = |name: &str, streaming: bool| MethodDescriptorProto {
        name: Some(name.into()),
        input_type: Some(".grpc.health.v1.HealthCheckRequest".into()),
        output_type: Some(".grpc.health.v1.HealthCheckResponse".into()),
        server_streaming: Some(streaming),
        ..Default::default()
    };
    FileDescriptorProto {
        name: Some("grpc/health/v1/health.proto".into()),
        package: Some("grpc.health.v1".into()),
        syntax: Some("proto3".into()),
        message_type: vec![
            DescriptorProto {
                name: Some("HealthCheckRequest".into()),
                field: vec![field("service", 1, Type::String, None)],
                ..Default::default()
            },
            DescriptorProto {
                name: Some("HealthCheckResponse".into()),
                field: vec![field(
                    "status",
                    1,
                    Type::Enum,
                    Some(".grpc.health.v1.HealthCheckResponse.ServingStatus"),
                )],
                enum_type: vec![EnumDescriptorProto {
                    name: Some("ServingStatus".into()),
                    value: vec![
                        value("UNKNOWN", 0),
                        value("SERVING", 1),
                        value("NOT_SERVING", 2),
                        value("SERVICE_UNKNOWN", 3),
                    ],
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        service: vec![ServiceDescriptorProto {
            name: Some("Health".into()),
            method: vec![method("Check", false), method("Watch", true)],
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// Builds the server's `DescriptorPool` from `canton_proto::FILE_DESCRIPTOR_SET`, augmented with:
/// - `grpc.health.v1.Health` (`health_descriptor()`), and
/// - legacy Canton 3.4/3.5 `InteractiveSubmissionService/GetPreferredPackageVersion` injected directly
///   into `interactive_submission_service.proto` so both dynamic dispatch AND gRPC Server Reflection
///   (`grpcurl`) expose `GetPreferredPackageVersion` on `InteractiveSubmissionService`.
pub fn build_descriptor_pool() -> DescriptorPool {
    use prost::Message as _;
    use prost_reflect::prost_types::{
        field_descriptor_proto::{Label, Type},
        DescriptorProto, FieldDescriptorProto, FileDescriptorSet, MethodDescriptorProto,
        OneofDescriptorProto,
    };

    let mut fds = FileDescriptorSet::decode(canton_proto::FILE_DESCRIPTOR_SET)
        .expect("canton_proto FILE_DESCRIPTOR_SET");

    let field = |name: &str,
                 json_name: &str,
                 number: i32,
                 label: Label,
                 kind: Type,
                 type_name: Option<&str>,
                 proto3_optional: bool| {
        FieldDescriptorProto {
            name: Some(name.into()),
            number: Some(number),
            label: Some(label as i32),
            r#type: Some(kind as i32),
            type_name: type_name.map(String::from),
            json_name: Some(json_name.into()),
            oneof_index: proto3_optional.then_some(0),
            proto3_optional: proto3_optional.then_some(true),
            ..Default::default()
        }
    };

    if let Some(file) = fds.file.iter_mut().find(|f| {
        f.name.as_deref()
            == Some("com/daml/ledger/api/v2/interactive/interactive_submission_service.proto")
    }) {
        let has_method = file.service.iter().any(|s| {
            s.name.as_deref() == Some("InteractiveSubmissionService")
                && s.method
                    .iter()
                    .any(|m| m.name.as_deref() == Some("GetPreferredPackageVersion"))
        });
        if !has_method {
            file.message_type.push(DescriptorProto {
                name: Some("GetPreferredPackageVersionRequest".into()),
                field: vec![
                    field(
                        "parties",
                        "parties",
                        1,
                        Label::Repeated,
                        Type::String,
                        None,
                        false,
                    ),
                    field(
                        "package_name",
                        "packageName",
                        2,
                        Label::Optional,
                        Type::String,
                        None,
                        false,
                    ),
                    field(
                        "synchronizer_id",
                        "synchronizerId",
                        3,
                        Label::Optional,
                        Type::String,
                        None,
                        false,
                    ),
                    field(
                        "vetting_valid_at",
                        "vettingValidAt",
                        4,
                        Label::Optional,
                        Type::Message,
                        Some(".google.protobuf.Timestamp"),
                        false,
                    ),
                ],
                ..Default::default()
            });
            file.message_type.push(DescriptorProto {
                name: Some("PackagePreference".into()),
                field: vec![
                    field(
                        "package_reference",
                        "packageReference",
                        1,
                        Label::Optional,
                        Type::Message,
                        Some(".com.daml.ledger.api.v2.PackageReference"),
                        false,
                    ),
                    field(
                        "synchronizer_id",
                        "synchronizerId",
                        2,
                        Label::Optional,
                        Type::String,
                        None,
                        false,
                    ),
                ],
                ..Default::default()
            });
            file.message_type.push(DescriptorProto {
                name: Some("GetPreferredPackageVersionResponse".into()),
                field: vec![field(
                    "package_preference",
                    "packagePreference",
                    1,
                    Label::Optional,
                    Type::Message,
                    Some(".com.daml.ledger.api.v2.interactive.PackagePreference"),
                    true,
                )],
                oneof_decl: vec![OneofDescriptorProto {
                    name: Some("_package_preference".into()),
                    ..Default::default()
                }],
                ..Default::default()
            });
            if let Some(svc) = file
                .service
                .iter_mut()
                .find(|s| s.name.as_deref() == Some("InteractiveSubmissionService"))
            {
                svc.method.push(MethodDescriptorProto {
                    name: Some("GetPreferredPackageVersion".into()),
                    input_type: Some(
                        ".com.daml.ledger.api.v2.interactive.GetPreferredPackageVersionRequest"
                            .into(),
                    ),
                    output_type: Some(
                        ".com.daml.ledger.api.v2.interactive.GetPreferredPackageVersionResponse"
                            .into(),
                    ),
                    ..Default::default()
                });
            }
        }
    }

    fds.file.push(health_descriptor());
    DescriptorPool::from_file_descriptor_set(fds).expect("augmented descriptor set")
}

/// Compatibility descriptor for legacy Canton 3.4/3.5 `InteractiveSubmissionService/GetPreferredPackageVersion`.
pub fn compat_preferred_package_version_method(pool: &DescriptorPool) -> Option<MethodDescriptor> {
    if let Some(m) = pool
        .get_service_by_name("com.daml.ledger.api.v2.interactive.InteractiveSubmissionService")
        .and_then(|s| {
            s.methods()
                .find(|m| m.name() == "GetPreferredPackageVersion")
        })
    {
        return Some(m);
    }
    static METHOD: std::sync::OnceLock<Option<MethodDescriptor>> = std::sync::OnceLock::new();
    METHOD
        .get_or_init(|| {
            build_descriptor_pool()
                .get_service_by_name(
                    "com.daml.ledger.api.v2.interactive.InteractiveSubmissionService",
                )?
                .methods()
                .find(|m| m.name() == "GetPreferredPackageVersion")
        })
        .clone()
}

/// Callback returning the live sequencer `TrafficState` for a connected `synchronizer_id`.
pub type TrafficStateProvider = Arc<
    dyn Fn(
            &str,
        ) -> Result<
            Option<canton_proto::com::digitalasset::canton::admin::participant::v30::TrafficState>,
            Status,
        > + Send
        + Sync,
>;

/// Pluggable and cached live sequencer `TrafficState` store backing `TrafficControlService`.
///
/// [CANTON-NOTE: DEFENSIVE] Never fabricates synthetic traffic balances (`200_000`/`0`/`None`):
/// when neither the live provider nor the cache holds a sequencer-reported snapshot for a
/// synchronizer, `TrafficControlState` fails closed with `Status::failed_precondition`.
#[derive(Default)]
pub struct TrafficControlState {
    cached: std::sync::RwLock<
        std::collections::BTreeMap<
            String,
            canton_proto::com::digitalasset::canton::admin::participant::v30::TrafficState,
        >,
    >,
    provider: std::sync::RwLock<Option<TrafficStateProvider>>,
}

impl std::fmt::Debug for TrafficControlState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let cached_len = self.cached.read().map(|g| g.len()).unwrap_or(0);
        let has_provider = self.provider.read().map(|g| g.is_some()).unwrap_or(false);
        f.debug_struct("TrafficControlState")
            .field("cached_synchronizers", &cached_len)
            .field("has_provider", &has_provider)
            .finish()
    }
}

impl TrafficControlState {
    /// Creates an empty traffic state store (fails closed until populated from live sequencer data).
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a pluggable live sequencer `TrafficState` provider callback.
    pub fn set_provider(&self, provider: TrafficStateProvider) -> Result<(), Status> {
        let mut guard = self
            .provider
            .write()
            .map_err(|_| Status::internal("traffic control provider lock poisoned"))?;
        *guard = Some(provider);
        Ok(())
    }

    /// Clears the registered live sequencer `TrafficState` provider callback.
    pub fn clear_provider(&self) -> Result<(), Status> {
        let mut guard = self
            .provider
            .write()
            .map_err(|_| Status::internal("traffic control provider lock poisoned"))?;
        *guard = None;
        Ok(())
    }

    /// Records a live sequencer-reported `TrafficState` snapshot for `synchronizer_id`.
    pub fn update_cached(
        &self,
        synchronizer_id: impl Into<String>,
        state: canton_proto::com::digitalasset::canton::admin::participant::v30::TrafficState,
    ) -> Result<(), Status> {
        let mut guard = self
            .cached
            .write()
            .map_err(|_| Status::internal("traffic control cache lock poisoned"))?;
        guard.insert(synchronizer_id.into(), state);
        Ok(())
    }

    /// Removes any cached `TrafficState` snapshot for `synchronizer_id`.
    pub fn clear_cached(&self, synchronizer_id: &str) -> Result<(), Status> {
        let mut guard = self
            .cached
            .write()
            .map_err(|_| Status::internal("traffic control cache lock poisoned"))?;
        guard.remove(synchronizer_id);
        Ok(())
    }

    /// Queries the live provider (if configured) and falls back to the cached sequencer snapshot.
    pub fn lookup(
        &self,
        synchronizer_id: &str,
    ) -> Result<
        Option<canton_proto::com::digitalasset::canton::admin::participant::v30::TrafficState>,
        Status,
    > {
        let provider = self
            .provider
            .read()
            .map_err(|_| Status::internal("traffic control provider lock poisoned"))?
            .clone();
        if let Some(provider_fn) = provider {
            if let Some(live) = provider_fn(synchronizer_id)? {
                if let Ok(mut cache) = self.cached.write() {
                    cache.insert(synchronizer_id.to_string(), live);
                }
                return Ok(Some(live));
            }
        }
        let guard = self
            .cached
            .read()
            .map_err(|_| Status::internal("traffic control cache lock poisoned"))?;
        Ok(guard.get(synchronizer_id).copied())
    }
}

/// Validates and handles `TrafficControlService/TrafficControlState` using an optional live
/// [`TrafficControlState`] store, failing closed when no live sequencer traffic state is available.
pub(crate) fn handle_traffic_control_with_state(
    ledger: &ExecutionService,
    traffic: Option<&TrafficControlState>,
    method: &MethodDescriptor,
    request: &DynamicMessage,
) -> Option<Result<Vec<DynamicMessage>, Status>> {
    use canton_proto::com::digitalasset::canton::admin::participant::v30 as p30;
    use prost::Message as _;

    if method.name() != "TrafficControlState" {
        return None;
    }
    Some((|| {
        let req = p30::TrafficControlStateRequest::decode(request.encode_to_vec().as_slice())
            .map_err(|e| Status::invalid_argument(format!("invalid request: {e}")))?;
        let trimmed = req.synchronizer_id.trim();
        if trimmed.is_empty() {
            return Err(Status::invalid_argument(
                "PROTO_DESERIALIZATION_ERROR: FieldNotSet(synchronizer_id)",
            ));
        }
        let Some((prefix, namespace)) = trimmed.split_once("::") else {
            return Err(Status::invalid_argument(format!(
                "PROTO_DESERIALIZATION_ERROR: invalid synchronizer_id `{trimmed}`: expected `<id>::<namespace>`"
            )));
        };
        if prefix.is_empty() || namespace.is_empty() {
            return Err(Status::invalid_argument(format!(
                "PROTO_DESERIALIZATION_ERROR: invalid synchronizer_id `{trimmed}`: empty identifier or namespace"
            )));
        }

        let connected_via_admin = ledger_json_api::admin_state::list_connected_syncs(ledger)
            .into_iter()
            .any(|s| s.synchronizer_id == trimmed || s.physical_synchronizer_id == trimmed);
        let connected_via_ledger = ledger
            .connected_synchronizers()
            .into_iter()
            .any(|(_, sid)| sid == trimmed);

        if !connected_via_admin && !connected_via_ledger {
            return Err(Status::not_found(format!(
                "SYNC_SERVICE_NOT_CONNECTED_TO_SYNCHRONIZER: not connected to synchronizer `{trimmed}`"
            )));
        }

        let live_state = match traffic {
            Some(store) => store.lookup(trimmed)?,
            None => None,
        };
        let Some(traffic_state) = live_state else {
            return Err(Status::failed_precondition(format!(
                "TRAFFIC_STATE_UNAVAILABLE: no live sequencer traffic state available for synchronizer `{trimmed}`"
            )));
        };

        let resp = p30::TrafficControlStateResponse {
            traffic_state: Some(traffic_state),
        };
        let dyn_resp = DynamicMessage::decode(method.output(), resp.encode_to_vec().as_slice())
            .map_err(|e| Status::internal(format!("response conversion: {e}")))?;
        Ok(vec![dyn_resp])
    })())
}

/// The shared state of the gRPC service.
pub struct State {
    pub ledger: Arc<ExecutionService>,
    pub pool: DescriptorPool,
    /// Which of the node's two gRPC endpoints this service answers on.
    pub listener: Listener,
    /// The participant's offset checkpoint cache (`crate::live::CheckpointCache`).
    pub(crate) checkpoints: crate::live::CheckpointCache,
    /// Per-server key vault backing `VaultService`.
    pub(crate) vault: Arc<crate::admin_api::VaultState>,
    /// Live sequencer traffic state provider/cache backing `TrafficControlService`.
    pub traffic_control: Arc<TrafficControlState>,
    /// Bounded global concurrency gate for Admin API calls across all connections.
    pub(crate) admin_concurrency: Arc<tokio::sync::Semaphore>,
    /// The transport limits of the listener.
    pub limits: GrpcLimits,
    /// The Admin API port's authentication (`admin-api.auth-services`); `None` takes every call, as Canton does without auth services.
    pub admin_auth: Option<AdminApiAuth>,
}

/// The gRPC endpoint of the node a service answers on. Both answer every service this server has; they differ in who may call the
/// Admin API services (see [`authorize_admin`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listener {
    /// The Ledger API port (`ledger-api` of a Canton configuration): what applications reach.
    LedgerApi,
    /// The Admin API port (`admin-api`): what the node's operator reaches.
    AdminApi,
}

#[derive(Clone)]
pub struct GrpcService {
    state: Arc<State>,
}

impl GrpcService {
    /// The service of the Ledger API port.
    pub fn new(ledger: Arc<ExecutionService>) -> Self {
        Self::on(ledger, Listener::LedgerApi)
    }

    /// The service of the Admin API port, open to every call (an `admin-api` without `auth-services`).
    pub fn for_admin_api(ledger: Arc<ExecutionService>) -> Self {
        Self::for_admin_api_with(ledger, None)
    }

    /// The service of the Admin API port with its authentication.
    pub fn for_admin_api_with(ledger: Arc<ExecutionService>, auth: Option<AdminApiAuth>) -> Self {
        Self::on_with(ledger, Listener::AdminApi, auth)
    }

    /// Constructs a service on `listener` with custom transport [`GrpcLimits`].
    pub fn with_limits(
        ledger: Arc<ExecutionService>,
        listener: Listener,
        admin_auth: Option<AdminApiAuth>,
        limits: GrpcLimits,
    ) -> Self {
        Self::with_traffic_control(
            ledger,
            listener,
            admin_auth,
            limits,
            Arc::new(TrafficControlState::new()),
        )
    }

    /// Constructs a service on `listener` with custom [`GrpcLimits`] and a live
    /// [`TrafficControlState`] store.
    pub fn with_traffic_control(
        ledger: Arc<ExecutionService>,
        listener: Listener,
        admin_auth: Option<AdminApiAuth>,
        limits: GrpcLimits,
        traffic_control: Arc<TrafficControlState>,
    ) -> Self {
        let pool = build_descriptor_pool();
        started_at();
        let admin_permits = limits.max_admin_in_flight_calls.max(1);
        Self {
            state: Arc::new(State {
                checkpoints: crate::live::CheckpointCache::new(ledger.v2_ledger_end()),
                vault: Arc::new(crate::admin_api::VaultState::for_participant(
                    &ledger.participant_id(),
                )),
                traffic_control,
                admin_concurrency: Arc::new(tokio::sync::Semaphore::new(admin_permits)),
                ledger,
                pool,
                listener,
                limits,
                admin_auth,
            }),
        }
    }

    /// Returns a handle to the service's [`TrafficControlState`] store.
    pub fn traffic_control(&self) -> Arc<TrafficControlState> {
        Arc::clone(&self.state.traffic_control)
    }

    fn on(ledger: Arc<ExecutionService>, listener: Listener) -> Self {
        Self::on_with(ledger, listener, None)
    }

    fn on_with(
        ledger: Arc<ExecutionService>,
        listener: Listener,
        admin_auth: Option<AdminApiAuth>,
    ) -> Self {
        Self::with_limits(ledger, listener, admin_auth, GrpcLimits::of(listener))
    }
}

/// The gRPC status for a failed command submission. The JSON API reports an unknown template from its own lookup
/// (`TEMPLATES_OR_INTERFACES_NOT_FOUND`, 404); the gRPC command preprocessor reports `COMMAND_PREPROCESSING_FAILED`
/// (INVALID_ARGUMENT) with `unknown template <id>` and `grpc-status-details-bin` (`ErrorInfo` + `RequestInfo`).
fn submit_status(http_status: u16, body: &[u8], submission_id: Option<&str>) -> Status {
    if let Ok(j) = serde_json::from_slice::<Json>(body) {
        if j["code"] == "TEMPLATES_OR_INTERFACES_NOT_FOUND" {
            if let Some(id) = j.pointer("/resources/0/1").and_then(Json::as_str) {
                let tid = j
                    .get("traceId")
                    .and_then(Json::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("0000000000000000");
                let corr: String = submission_id
                    .or_else(|| j.get("correlationId").and_then(Json::as_str))
                    .unwrap_or("00000000")
                    .chars()
                    .take(8)
                    .collect();
                let message =
                    format!("COMMAND_PREPROCESSING_FAILED(8,{corr}): unknown template {id}");
                let synth = serde_json::json!({
                    "code": "COMMAND_PREPROCESSING_FAILED",
                    "cause": format!("unknown template {id}"),
                    "correlationId": submission_id.or_else(|| j.get("correlationId").and_then(Json::as_str)),
                    "traceId": tid,
                    "context": {
                        "category": "8",
                        "definite_answer": "false",
                        "tid": tid,
                    },
                    "resources": j.get("resources").cloned().unwrap_or_else(|| serde_json::json!([])),
                    "errorCategory": 8,
                    "grpcCodeValue": i32::from(Code::InvalidArgument),
                });
                let details = crate::status_details::encode(
                    i32::from(Code::InvalidArgument),
                    &message,
                    &synth,
                    submission_id,
                );
                return Status::with_details(Code::InvalidArgument, message, details.into());
            }
        }
    }
    status_correlated(http_status, body, submission_id)
}

/// Validates that `ExecuteSubmission*` requests specify a non-`UNSPECIFIED` `hashing_scheme_version`,
/// returning a structured Canton gRPC `INVALID_ARGUMENT` (`INVALID_FIELD`) with `grpc-status-details-bin`
/// instead of letting the JSON API's Tapir body validator leak raw HTTP error text.
fn validate_execute_hashing_scheme(
    short: &str,
    proto_req: &Json,
    submission_id: Option<&str>,
) -> Result<(), Status> {
    if !matches!(
        short,
        "interactive.InteractiveSubmissionService/ExecuteSubmission"
            | "interactive.InteractiveSubmissionService/ExecuteSubmissionAndWait"
            | "interactive.InteractiveSubmissionService/ExecuteSubmissionAndWaitForTransaction"
    ) {
        return Ok(());
    }
    let missing_or_unspecified = match proto_req.get("hashingSchemeVersion") {
        None | Some(Json::Null) => true,
        Some(Json::Number(n)) => n.as_i64() == Some(0),
        Some(Json::String(s)) => {
            s.is_empty() || s == "0" || s == "HASHING_SCHEME_VERSION_UNSPECIFIED"
        }
        _ => false,
    };
    if !missing_or_unspecified {
        return Ok(());
    }
    let corr: String = submission_id
        .unwrap_or("00000000")
        .chars()
        .take(8)
        .collect();
    let cause = "The submitted command has a field with invalid value: Invalid field hashing_scheme_version: Hashing scheme version must be specified";
    let message = format!("INVALID_FIELD(8,{corr}): {cause}");
    let body = serde_json::json!({
        "code": "INVALID_FIELD",
        "cause": cause,
        "correlationId": submission_id,
        "traceId": "0000000000000000",
        "context": {
            "category": "8",
            "definite_answer": "false",
            "field_name": "hashing_scheme_version",
            "tid": "0000000000000000",
        },
        "resources": [],
        "errorCategory": 8,
        "grpcCodeValue": i32::from(Code::InvalidArgument),
    });
    let details = crate::status_details::encode(
        i32::from(Code::InvalidArgument),
        &message,
        &body,
        submission_id,
    );
    Err(Status::with_details(
        Code::InvalidArgument,
        message,
        details.into(),
    ))
}

/// The submission id a command, reassignment or execute request names: the correlation id of its errors in Canton
/// (`ApiCommandService.errorLoggingContext`: `ErrorLoggingContext.fromOption(.., request.commands.map(_.submissionId))`).
fn submission_id(req: &Json) -> Option<&str> {
    [
        "/commands/submissionId",
        "/reassignmentCommands/submissionId",
        "/submissionId",
    ]
    .iter()
    .find_map(|p| req.pointer(p).and_then(Json::as_str))
    .filter(|s| !s.is_empty())
}

fn http_status_to_grpc_code(http_status: u16) -> Code {
    match http_status {
        400 => Code::InvalidArgument,
        401 => Code::Unauthenticated,
        403 => Code::PermissionDenied,
        404 => Code::NotFound,
        409 => Code::AlreadyExists,
        429 => Code::ResourceExhausted,
        501 => Code::Unimplemented,
        503 => Code::Unavailable,
        504 => Code::DeadlineExceeded,
        500..=599 => Code::Internal,
        _ => Code::Unknown,
    }
}

/// The gRPC status Canton's error body maps to: the gRPC code, `CODE(category,correlation): cause` as the message
/// (Canton's own format), and the error's `google.rpc.Status` details.
pub fn status_of(http_status: u16, body: &[u8]) -> Status {
    status_correlated(http_status, body, None)
}

fn status_correlated(http_status: u16, body: &[u8], correlation_id: Option<&str>) -> Status {
    let fallback_code = http_status_to_grpc_code(http_status);
    let Ok(j) = serde_json::from_slice::<Json>(body) else {
        let code = if fallback_code == Code::Unknown {
            Code::InvalidArgument
        } else {
            fallback_code
        };
        return Status::new(code, String::from_utf8_lossy(body).into_owned());
    };
    let (Some(code), Some(cause)) = (
        j.get("code").and_then(Json::as_str),
        j.get("cause").and_then(Json::as_str),
    ) else {
        let msg = match &j {
            Json::String(s) => s.clone(),
            _ => j
                .get("cause")
                .or_else(|| j.get("message"))
                .or_else(|| j.get("error"))
                .and_then(Json::as_str)
                .map_or_else(|| format!("HTTP {http_status}: {j}"), String::from),
        };
        return Status::new(fallback_code, msg);
    };
    let grpc = j
        .get("grpcCodeValue")
        .and_then(Json::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .unwrap_or_else(|| i32::from(fallback_code));
    // authentication and permission failures are reported without a reason (measured): an opaque message naming the request
    let message = if code == "NA" {
        let id = j.get("correlationId").and_then(Json::as_str).unwrap_or("0");
        format!("An error occurred. Please contact the operator and inquire about the request {id} with tid {id}")
    } else {
        let category = j.get("errorCategory").and_then(Json::as_i64).unwrap_or(0);
        let corr: String = correlation_id
            .or_else(|| j.get("correlationId").and_then(Json::as_str))
            .or_else(|| j.get("traceId").and_then(Json::as_str))
            .unwrap_or("00000000")
            .chars()
            .take(8)
            .collect();
        format!("{code}({category},{corr}): {cause}")
    };
    let details = crate::status_details::encode(grpc, &message, &j, correlation_id);
    Status::with_details(Code::from_i32(grpc), message, details.into())
}

fn wants_verbose(v: &Json) -> bool {
    match v {
        Json::Object(m) => m
            .iter()
            .any(|(k, x)| (k == "verbose" && x == &Json::Bool(true)) || wants_verbose(x)),
        Json::Array(a) => a.iter().any(wants_verbose),
        _ => false,
    }
}

fn to_json(msg: &DynamicMessage) -> Json {
    let opts = SerializeOptions::new()
        .skip_default_fields(true)
        .stringify_64_bit_integers(false);
    msg.serialize_with_options(serde_json::value::Serializer, &opts)
        .unwrap_or(Json::Null)
}

pub(crate) fn from_json(desc: &MessageDescriptor, v: Json) -> Result<DynamicMessage, Status> {
    let opts = DeserializeOptions::new().deny_unknown_fields(false);
    DynamicMessage::deserialize_with_options(desc.clone(), v, &opts)
        .map_err(|e| Status::internal(format!("response conversion: {e}")))
}

/// The package prefix of every Canton Admin API service this server answers (participant, topology, health: `crate::admin_api`).
const ADMIN_PACKAGE: &str = "com.digitalasset.canton.";

/// The authentication of a call to an Admin API service; a call to any other service passes (the Ledger API authenticates its own
/// calls in `dispatch_request`, and `grpc.health.v1` is public).
///
/// [CANTON-NOTE: SEMANTICS] A Canton node authenticates its two ports separately (`ledger-api.auth-services` and
/// `admin-api.auth-services`), and serves the Admin API on the admin port only. Here both ports answer every service, so:
/// - on the **Ledger API port**, an Admin call needs the token of a participant administrator whenever the Ledger API has an auth
///   service: repair, package and topology calls are not reachable around the Ledger API's authentication;
/// - on the **Admin API port**, an Admin call is checked as the port's `admin-api.auth-services` say ([`AdminApiAuth`]); without them it
///   passes, as Canton's default `admin-api` passes it.
///
/// [CANTON-NOTE: LIMITATION] The Admin API port's TLS is not read, and `grpc.health.v1` stays public on it.
///
/// [CANTON-NOTE: INVARIANT] Every entry of the server that reaches `crate::admin_api` calls this first: `invoke` (unary and
/// server streaming), the `Ping` branch of [`Unary`] and [`ClientStreaming`]. The Admin handlers themselves take no token.
fn is_known_health_service(state: &State, service: &str) -> bool {
    service.is_empty()
        || service == crate::reflection::V1_SERVICE
        || service == crate::reflection::V1ALPHA_SERVICE
        || state.pool.get_service_by_name(service).is_some()
}

fn authorize_admin(
    state: &State,
    method: &MethodDescriptor,
    authorization: Option<&str>,
) -> Result<(), Status> {
    let svc = method.parent_service().full_name();
    // [CANTON-NOTE: SEMANTICS] `ApiInfoService/GetApiInfo` is an unauthenticated preflight RPC
    // on both Ledger API and Admin API ports (used by Canton 3.7.2 Console `remote-participants`
    // to detect port misconfigurations before authenticating).
    if svc == "com.digitalasset.canton.connection.v30.ApiInfoService" {
        return Ok(());
    }
    if !svc.starts_with(ADMIN_PACKAGE) {
        return Ok(());
    }
    if state.listener == Listener::AdminApi {
        return match &state.admin_auth {
            None => Ok(()),
            Some(auth) => auth
                .check(authorization)
                .map_err(|denied| status_of(denied.status, &denied.body)),
        };
    }
    match ledger_json_api::auth::check_admin(&state.ledger, authorization) {
        None => Ok(()),
        Some(denied) => Err(status_of(denied.status, &denied.body)),
    }
}

/// Runs one RPC: the response messages (one for a unary method, any number for a server-streaming one).
fn invoke(
    state: &State,
    method: &MethodDescriptor,
    request: &DynamicMessage,
    authorization: Option<String>,
    traceparent: Option<String>,
    otel_parent: Option<String>,
) -> Result<Vec<DynamicMessage>, Status> {
    authorize_admin(state, method, authorization.as_deref())?;
    // like Canton, the testing time service exists only on a static clock, and only on the Ledger API port
    if method.parent_service().full_name() == crate::time_grpc::SERVICE
        && state.listener == Listener::LedgerApi
        && ledger_json_api::clock::static_micros().is_some()
    {
        return crate::time_grpc::handle(&state.ledger, method, request, authorization.as_deref());
    }
    // [CANTON-NOTE: SEMANTICS] `com.digitalasset.canton.connection.v30.ApiInfoService/GetApiInfo`
    // returns `CantonGrpcUtil.ApiName` (`"ledger-api"` on Ledger API, `"admin-api"` on Admin API)
    // for official Canton 3.7.2 Console `remote-participants` preflight.
    if method.parent_service().full_name()
        == "com.digitalasset.canton.connection.v30.ApiInfoService"
        && method.name() == "GetApiInfo"
    {
        let api_name = match state.listener {
            Listener::LedgerApi => "ledger-api",
            Listener::AdminApi => "admin-api",
        };
        let out = serde_json::json!({ "name": api_name });
        return Ok(vec![from_json(&method.output(), out)?]);
    }
    let short = method
        .parent_service()
        .full_name()
        .trim_start_matches(PACKAGE)
        .to_string()
        + "/"
        + method.name();
    if method.is_server_streaming() {
        if let Some(res) = crate::admin_api::handle_admin_server_streaming(
            &state.ledger,
            method,
            request,
            started_at(),
        ) {
            return res;
        }
    } else if method.parent_service().full_name()
        == "com.digitalasset.canton.admin.participant.v30.TrafficControlService"
    {
        if let Some(res) = handle_traffic_control_with_state(
            &state.ledger,
            Some(&state.traffic_control),
            method,
            request,
        ) {
            return res;
        }
    } else if let Some(res) = crate::admin_api::handle_admin_unary(
        &state.ledger,
        &state.vault,
        method,
        request,
        started_at(),
        authorization.as_deref(),
    ) {
        return res;
    }
    // [CANTON-NOTE: SEMANTICS] `grpc.health.v1.Health/Check`: return `SERVING` for `""` and
    // registered services, and `NOT_FOUND` for unknown service names per the gRPC Health spec.
    if method.parent_service().full_name() == "grpc.health.v1.Health" && method.name() == "Check" {
        let svc = request
            .get_field_by_name("service")
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        if !is_known_health_service(state, &svc) {
            return Err(Status::not_found(format!("unknown service: {svc}")));
        }
        let out = serde_json::json!({ "status": "SERVING" });
        return Ok(vec![from_json(&method.output(), out)?]);
    }
    let proto_req = to_json(request);
    let canton_req = proto_to_canton(&method.input(), &proto_req);
    validate_execute_hashing_scheme(&short, &proto_req, submission_id(&canton_req))?;
    if short == "admin.PartyManagementService/GetParties" {
        return crate::party_grpc::get_parties(
            &state.ledger,
            method,
            &canton_req,
            authorization.as_deref(),
            traceparent.as_deref(),
            otel_parent.as_deref(),
        );
    }
    let plan = table::plan(&short, &canton_req, &proto_req).ok_or_else(|| {
        Status::unimplemented(format!("{short} is not implemented by this server"))
    })?;
    let query_params: HashMap<String, String> = plan.query.into_iter().collect();
    let mut headers = HashMap::with_capacity(5);
    headers.insert(
        ledger_json_api::observability::VIA_GRPC_HEADER.to_string(),
        "1".to_string(),
    );
    if let Some(a) = authorization {
        headers.insert("authorization".to_string(), a);
    }
    if let Some(t) = traceparent
        .as_deref()
        .and_then(ledger_json_api::trace_context::parse_traceparent)
    {
        headers.insert("traceparent".to_string(), t.canonical());
    }
    if let Some(parent) = otel_parent {
        headers.insert(
            ledger_json_api::trace_context::OTEL_PARENT_HEADER.to_string(),
            parent,
        );
    }
    let body = match plan.body {
        Body::None => Vec::new(),
        Body::Json(j) => {
            headers.insert("content-type".to_string(), "application/json".to_string());
            serde_json::to_vec(&j).unwrap_or_default()
        }
        Body::Bytes(b) => {
            headers.insert(
                "content-type".to_string(),
                "application/octet-stream".to_string(),
            );
            b
        }
    };
    let http = HttpRequest {
        method: plan.method.to_string(),
        path: plan.path,
        query_params,
        headers,
        body,
    };
    // values come back as `Value`/`Record` messages; labels and record ids only when the request asks for `verbose`
    let verbose = wants_verbose(&canton_req)
        || ((short == "CommandService/SubmitAndWaitForTransaction"
            || short
                == "interactive.InteractiveSubmissionService/ExecuteSubmissionAndWaitForTransaction")
            && canton_req.get("transactionFormat").is_none());
    let resp = ledger_json_api::v2_updates::with_unbounded_stream_list(|| {
        ledger_json_api::v2_commands::with_proto_values(verbose, || {
            dispatch_request(&state.ledger, &http)
        })
    });
    if resp.status >= 400 {
        return Err(
            if short.starts_with("CommandService/")
                || short.starts_with("CommandSubmissionService/")
                || short.starts_with("interactive.InteractiveSubmissionService/")
            {
                submit_status(resp.status, &resp.body, submission_id(&canton_req))
            } else {
                status_of(resp.status, &resp.body)
            },
        );
    }
    response_messages(method, &short, &resp.body, &resp.headers)
}

/// The response messages of the JSON API answer `body` to `short` (the method within its package).
pub(crate) fn response_messages(
    method: &MethodDescriptor,
    short: &str,
    body: &[u8],
    headers: &HashMap<String, String>,
) -> Result<Vec<DynamicMessage>, Status> {
    table::response_items(short, body, headers)
        .iter()
        .map(|item| from_json(&method.output(), canton_to_proto(&method.output(), item)))
        .collect()
}

/// When this process started serving (for the uptime of `ParticipantStatus`).
fn started_at() -> std::time::Instant {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    *START.get_or_init(std::time::Instant::now)
}

// [CANTON-NOTE: INVARIANT] Synchronous ledger/admin dispatch can enter `ProtocolCommitter` (which runs its own
// Tokio `current_thread` runtime via `block_on`) or synchronous `postgres::Client` sinks; always isolate off Tokio worker threads.
pub(crate) async fn invoke_blocking(
    state: Arc<State>,
    method: MethodDescriptor,
    request: DynamicMessage,
    authorization: Option<String>,
    traceparent: Option<String>,
) -> Result<Vec<DynamicMessage>, Status> {
    invoke_blocking_with_otel(state, method, request, authorization, traceparent, None).await
}

pub(crate) async fn invoke_blocking_with_otel(
    state: Arc<State>,
    method: MethodDescriptor,
    request: DynamicMessage,
    authorization: Option<String>,
    traceparent: Option<String>,
    otel_parent: Option<String>,
) -> Result<Vec<DynamicMessage>, Status> {
    tokio::task::spawn_blocking(move || {
        invoke(
            &state,
            &method,
            &request,
            authorization,
            traceparent,
            otel_parent,
        )
    })
    .await
    .map_err(|e| Status::internal(format!("gRPC blocking worker failed: {e}")))?
}

/// Per-call request metadata, tracing context, and start timestamp shared by Unary, ServerStreaming, and ClientStreaming.
struct CallMeta {
    name: String,
    peer: String,
    authorization: Option<String>,
    grpc_trace: crate::otel_layer::GrpcTraceContext,
    trace: Option<String>,
    started: std::time::Instant,
}

impl CallMeta {
    fn begin<T>(state: &State, method: &MethodDescriptor, request: &Request<T>) -> Self {
        let started = std::time::Instant::now();
        let authorization = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let otel_enabled = state.ledger.observability.is_otel_enabled();
        let grpc_trace = crate::otel_layer::extract_grpc_trace(request.metadata(), otel_enabled);
        let name = format!("{}/{}", method.parent_service().full_name(), method.name());
        let peer = format!(
            "grpc:/{}",
            request
                .remote_addr()
                .map_or_else(|| "unknown".to_string(), |a| a.to_string())
        );
        let trace =
            ledger_json_api::http::call_traceparent(grpc_trace.client_traceparent.as_deref());
        ledger_json_api::http::log_call(&name, &peer, trace.as_deref(), None);
        Self {
            name,
            peer,
            authorization,
            grpc_trace,
            trace,
            started,
        }
    }

    fn finish<T>(&self, state: &State, result: &Result<T, Status>) {
        finish_call(
            state,
            &self.name,
            &self.peer,
            self.trace.as_deref(),
            Some(&self.grpc_trace),
            result,
            self.started,
        );
    }
}

struct Unary {
    state: Arc<State>,
    method: MethodDescriptor,
}

impl UnaryService<DynamicMessage> for Unary {
    type Response = DynamicMessage;
    type Future = BoxFuture<Result<Response<DynamicMessage>, Status>>;

    fn call(&mut self, request: Request<DynamicMessage>) -> Self::Future {
        let (state, method) = (Arc::clone(&self.state), self.method.clone());
        Box::pin(async move {
            let meta = CallMeta::begin(&state, &method, &request);
            let items = if method.parent_service().full_name()
                == "com.digitalasset.canton.admin.participant.v30.PingService"
                && method.name() == "Ping"
            {
                match authorize_admin(&state, &method, meta.authorization.as_deref()) {
                    Ok(()) => {
                        crate::admin_api::handle_ping(&state.ledger, &method, request.get_ref())
                            .await
                            .map(|msg| vec![msg])
                    }
                    Err(denied) => Err(denied),
                }
            } else {
                invoke_blocking_with_otel(
                    Arc::clone(&state),
                    method,
                    request.into_inner(),
                    meta.authorization.clone(),
                    meta.grpc_trace.client_traceparent.clone(),
                    meta.grpc_trace.otel_parent_header(),
                )
                .await
            };
            meta.finish(&state, &items);
            let items = items?;
            items
                .into_iter()
                .next()
                .map(Response::new)
                .ok_or_else(|| Status::internal("no response"))
        })
    }
}

const MAX_GRPC_LOG_MESSAGE_BYTES: usize = 4096;

fn grpc_code_name(code: Code) -> &'static str {
    match code {
        Code::Ok => "OK",
        Code::Cancelled => "CANCELLED",
        Code::Unknown => "UNKNOWN",
        Code::InvalidArgument => "INVALID_ARGUMENT",
        Code::DeadlineExceeded => "DEADLINE_EXCEEDED",
        Code::NotFound => "NOT_FOUND",
        Code::AlreadyExists => "ALREADY_EXISTS",
        Code::PermissionDenied => "PERMISSION_DENIED",
        Code::ResourceExhausted => "RESOURCE_EXHAUSTED",
        Code::FailedPrecondition => "FAILED_PRECONDITION",
        Code::Aborted => "ABORTED",
        Code::OutOfRange => "OUT_OF_RANGE",
        Code::Unimplemented => "UNIMPLEMENTED",
        Code::Internal => "INTERNAL",
        Code::Unavailable => "UNAVAILABLE",
        Code::DataLoss => "DATA_LOSS",
        Code::Unauthenticated => "UNAUTHENTICATED",
    }
}

fn truncate_log_message(msg: &str, max_bytes: usize) -> std::borrow::Cow<'_, str> {
    if msg.len() <= max_bytes {
        return std::borrow::Cow::Borrowed(msg);
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !msg.is_char_boundary(end) {
        end -= 1;
    }
    std::borrow::Cow::Owned(format!("{}...", &msg[..end]))
}

fn is_command_rpc(name: &str) -> bool {
    name.starts_with("com.daml.ledger.api.v2.CommandService/")
        || name.starts_with("com.daml.ledger.api.v2.CommandSubmissionService/")
}

/// How the answer of a call ends in the request log: Canton's `sending response ` for an answer,
/// or `failed with CODE/message` for a refusal (plus `CommandSubmissionServiceImpl` rejection line
/// on failed command RPCs).
///
/// [CANTON-NOTE: SEMANTICS] Matches Canton 3.7.2 `GrpcRequestLoggingInterceptor.scala:218-234`:
/// `failed with {CODE}/{description}` when description is non-empty, `failed with {CODE}` otherwise.
fn finish_call<T>(
    state: &State,
    name: &str,
    peer: &str,
    trace: Option<&str>,
    grpc_trace: Option<&crate::otel_layer::GrpcTraceContext>,
    result: &Result<T, Status>,
    started: std::time::Instant,
) {
    if let Err(status) = result {
        if is_command_rpc(name) && !status.message().is_empty() {
            let truncated = truncate_log_message(status.message(), MAX_GRPC_LOG_MESSAGE_BYTES);
            ledger_json_api::http::log_command_rejection(trace, name, peer, &truncated);
        }
    }
    ledger_json_api::http::log_call(name, peer, trace, Some(&call_outcome(result)));
    let code = match result {
        Ok(_) => tonic::Code::Ok,
        Err(status) => status.code(),
    };
    state.ledger.observability.record_request(
        "grpc",
        name,
        u16::try_from(i32::from(code)).unwrap_or(2),
        started.elapsed(),
    );
    if let Some(ctx) = grpc_trace {
        crate::otel_layer::record_grpc_span(&state.ledger, ctx, name, code);
    }
}

fn call_outcome<T>(result: &Result<T, Status>) -> String {
    match result {
        Ok(_) => "sending response ".to_string(),
        Err(status) => {
            let code = grpc_code_name(status.code());
            let msg = status.message();
            if msg.is_empty() {
                format!("failed with {code}")
            } else {
                format!(
                    "failed with {code}/{}",
                    truncate_log_message(msg, MAX_GRPC_LOG_MESSAGE_BYTES)
                )
            }
        }
    }
}

struct Streaming {
    state: Arc<State>,
    method: MethodDescriptor,
}

impl ServerStreamingService<DynamicMessage> for Streaming {
    type Response = DynamicMessage;
    type ResponseStream = BoxStream;
    type Future = BoxFuture<Result<Response<BoxStream>, Status>>;

    fn call(&mut self, request: Request<DynamicMessage>) -> Self::Future {
        let (state, method) = (Arc::clone(&self.state), self.method.clone());
        Box::pin(async move {
            let meta = CallMeta::begin(&state, &method, &request);

            // [CANTON-NOTE: SEMANTICS] `grpc.health.v1.Health/Watch`: send initial status
            // (`SERVING` for `""` or registered services, `SERVICE_UNKNOWN` for unknown services)
            // and keep the stream open until the client disconnects.
            if method.parent_service().full_name() == "grpc.health.v1.Health"
                && method.name() == "Watch"
            {
                let svc = request
                    .get_ref()
                    .get_field_by_name("service")
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_default();
                let status_str = if is_known_health_service(&state, &svc) {
                    "SERVING"
                } else {
                    "SERVICE_UNKNOWN"
                };
                let initial = from_json(
                    &method.output(),
                    serde_json::json!({ "status": status_str }),
                );
                meta.finish(&state, &initial);
                let initial = initial?;
                let (tx, rx) = tokio::sync::mpsc::channel::<Result<DynamicMessage, Status>>(4);
                tokio::spawn(async move {
                    if tx.send(Ok(initial)).await.is_ok() {
                        tx.closed().await;
                    }
                });
                let stream: BoxStream = Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx));
                return Ok(Response::new(stream));
            }

            let is_get_updates = method.parent_service().full_name()
                == "com.daml.ledger.api.v2.UpdateService"
                && method.name() == "GetUpdates";
            let current_end = i64::try_from(state.ledger.v2_ledger_end()).unwrap_or(i64::MAX);
            let req_msg = request.get_ref();
            let begin_exclusive = req_msg
                .get_field_by_name("begin_exclusive")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let has_end = req_msg.has_field_by_name("end_inclusive");
            let end_val = has_end.then(|| {
                req_msg
                    .get_field_by_name("end_inclusive")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0)
            });
            let descending = req_msg
                .get_field_by_name("descending_order")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if method.parent_service().full_name()
                == "com.daml.ledger.api.v2.CommandCompletionService"
                && method.name() == "CompletionStream"
            {
                let request = request.into_inner();
                let initial = invoke_blocking_with_otel(
                    Arc::clone(&state),
                    method.clone(),
                    request.clone(),
                    meta.authorization.clone(),
                    meta.grpc_trace.client_traceparent.clone(),
                    meta.grpc_trace.otel_parent_header(),
                )
                .await;
                meta.finish(&state, &initial);
                let (tx, rx) = tokio::sync::mpsc::channel::<Result<DynamicMessage, Status>>(64);
                crate::live::tail_completions(
                    state,
                    method,
                    request,
                    meta.authorization,
                    initial?,
                    tx,
                );
                let stream: BoxStream = Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx));
                return Ok(Response::new(stream));
            }
            let live_tail = is_get_updates
                && !descending
                && begin_exclusive >= 0
                && begin_exclusive <= current_end
                && end_val.is_none_or(|e| e > current_end && e >= begin_exclusive);

            if !live_tail {
                let items = invoke_blocking_with_otel(
                    Arc::clone(&state),
                    method.clone(),
                    request.into_inner(),
                    meta.authorization.clone(),
                    meta.grpc_trace.client_traceparent.clone(),
                    meta.grpc_trace.otel_parent_header(),
                )
                .await;
                meta.finish(&state, &items);
                let items = items?;
                let stream: BoxStream = Box::pin(tokio_stream::iter(items.into_iter().map(Ok)));
                return Ok(Response::new(stream));
            }

            let mut init_req = req_msg.clone();
            init_req.set_field_by_name("end_inclusive", prost_reflect::Value::I64(current_end));
            let initial_items = invoke_blocking_with_otel(
                Arc::clone(&state),
                method.clone(),
                init_req,
                meta.authorization.clone(),
                meta.grpc_trace.client_traceparent.clone(),
                meta.grpc_trace.otel_parent_header(),
            )
            .await;
            meta.finish(&state, &initial_items);
            let initial_items = initial_items?;
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<DynamicMessage, Status>>(64);
            let base_req = request.into_inner();
            let authorization = meta.authorization;
            let mut auth = ledger_json_api::auth_stream::StreamAuthorization::capture(
                &state.ledger,
                authorization.as_deref(),
            );
            tokio::spawn(async move {
                for item in initial_items {
                    if !crate::live::send_checked(&tx, &auth, item).await {
                        return;
                    }
                }
                let mut cursor = current_end.max(begin_exclusive);
                loop {
                    if tx.is_closed()
                        || !crate::live::still_authorized(&tx, &mut auth, &state).await
                    {
                        break;
                    }
                    let now_end = i64::try_from(state.ledger.v2_ledger_end()).unwrap_or(i64::MAX);
                    if now_end > cursor {
                        let batch_end = end_val.map_or(now_end, |target| now_end.min(target));
                        let mut batch_req = base_req.clone();
                        batch_req.set_field_by_name(
                            "begin_exclusive",
                            prost_reflect::Value::I64(cursor),
                        );
                        batch_req.set_field_by_name(
                            "end_inclusive",
                            prost_reflect::Value::I64(batch_end),
                        );
                        match invoke_blocking(
                            Arc::clone(&state),
                            method.clone(),
                            batch_req,
                            authorization.clone(),
                            None,
                        )
                        .await
                        {
                            Ok(items) => {
                                for item in items {
                                    if !crate::live::send_checked(&tx, &auth, item).await {
                                        return;
                                    }
                                }
                                cursor = batch_end;
                            }
                            Err(status) => {
                                let status = crate::live::read_failure(&mut auth, &state, status);
                                let _ = tx.send(Err(status)).await;
                                return;
                            }
                        }
                    }
                    if end_val.is_some_and(|target| cursor >= target) {
                        break;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                        _ = tx.closed() => break,
                    }
                }
            });
            let stream: BoxStream = Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx));
            Ok(Response::new(stream))
        })
    }
}

struct ClientStreaming {
    state: Arc<State>,
    method: MethodDescriptor,
}

impl ClientStreamingService<DynamicMessage> for ClientStreaming {
    type Response = DynamicMessage;
    type Future = BoxFuture<Result<Response<DynamicMessage>, Status>>;

    fn call(&mut self, request: Request<tonic::Streaming<DynamicMessage>>) -> Self::Future {
        let (state, method) = (Arc::clone(&self.state), self.method.clone());
        Box::pin(async move {
            let meta = CallMeta::begin(&state, &method, &request);

            // before a frame of the stream is read: an unauthenticated caller does not get to upload
            let result: Result<DynamicMessage, Status> = if let Err(denied) =
                authorize_admin(&state, &method, meta.authorization.as_deref())
            {
                Err(denied)
            } else {
                let max_stream_bytes = state.limits.max_client_stream_bytes;
                let max_stream_frames = state.limits.max_client_stream_frames;
                let mut stream = request.into_inner();
                let mut frames = Vec::new();
                let mut total_bytes: usize = 0;
                let mut limit_err = None;
                while let Some(msg) = stream.message().await? {
                    if frames.len() >= max_stream_frames {
                        limit_err = Some(Status::resource_exhausted(format!(
                            "client stream exceeded maximum frame count ({max_stream_frames})"
                        )));
                        break;
                    }
                    total_bytes = total_bytes.saturating_add(prost::Message::encoded_len(&msg));
                    if total_bytes > max_stream_bytes {
                        limit_err = Some(Status::resource_exhausted(format!(
                            "client stream exceeded maximum total size ({max_stream_bytes} bytes)"
                        )));
                        break;
                    }
                    frames.push(msg);
                }
                if let Some(err) = limit_err {
                    Err(err)
                } else {
                    let ledger = Arc::clone(&state.ledger);
                    let worker_method = method.clone();
                    let service_name = meta.name.clone();
                    tokio::task::spawn_blocking(move || {
                        crate::admin_api::handle_admin_client_streaming(
                            &ledger,
                            &worker_method,
                            frames,
                        )
                    })
                    .await
                    .map_err(|e| {
                        Status::internal(format!("gRPC client-streaming worker failed: {e}"))
                    })?
                    .unwrap_or_else(|| {
                        Err(Status::unimplemented(format!(
                            "{service_name} is not implemented by this server"
                        )))
                    })
                }
            };
            meta.finish(&state, &result);
            result.map(Response::new)
        })
    }
}

impl tower::Service<http::Request<tonic::body::Body>> for GrpcService {
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
        let state = std::sync::Arc::clone(&self.state);
        Box::pin(async move {
            let path = req.uri().path().to_string();
            if crate::reflection::is_reflection_path(&path) {
                let response = crate::reflection::handle_reflection(
                    state.pool.clone(),
                    req,
                    state.limits.max_inbound_message_size,
                    state.limits.max_outbound_message_size,
                )
                .await;
                return Ok(response);
            }
            let method = path
                .strip_prefix('/')
                .and_then(|p| p.split_once('/'))
                .and_then(|(svc, m)| {
                    state
                        .pool
                        .get_service_by_name(svc)
                        .and_then(|s| s.methods().find(|x| x.name() == m))
                })
                .or_else(|| {
                    (path
                        == "/com.daml.ledger.api.v2.interactive.InteractiveSubmissionService/GetPreferredPackageVersion")
                        .then(|| compat_preferred_package_version_method(&state.pool))
                        .flatten()
                });
            let Some(method) = method else {
                return Ok(Status::unimplemented(format!("unknown method {path}")).into_http());
            };
            // [CANTON-NOTE: DEFENSIVE] Gate Admin API calls behind a bounded global semaphore
            // before decoding request bodies to prevent 64 MiB concurrent memory amplification.
            let _admin_permit = if method
                .parent_service()
                .full_name()
                .starts_with(ADMIN_PACKAGE)
            {
                match Arc::clone(&state.admin_concurrency).try_acquire_owned() {
                    Ok(permit) => Some(permit),
                    Err(_) => {
                        return Ok(Status::resource_exhausted(format!(
                            "Admin API in-flight concurrency limit ({}) exceeded",
                            state.limits.max_admin_in_flight_calls
                        ))
                        .into_http());
                    }
                }
            } else {
                None
            };
            let inbound_limit = state.limits.max_inbound_message_size;
            let outbound_limit = state.limits.max_outbound_message_size;
            let mut grpc = Grpc::new(DynCodec::new(method.input()))
                .max_decoding_message_size(inbound_limit)
                .max_encoding_message_size(outbound_limit);
            let response = if method.is_server_streaming() {
                grpc.server_streaming(Streaming { state, method }, req)
                    .await
            } else if method.is_client_streaming() {
                grpc.client_streaming(ClientStreaming { state, method }, req)
                    .await
            } else {
                grpc.unary(Unary { state, method }, req).await
            };
            Ok(crate::limits::as_resource_exhausted(
                response,
                inbound_limit,
            ))
        })
    }
}

/// TLS/mTLS server identity and optional client CA bundle for [`serve_tls`] / [`serve_listener_tls`].
#[derive(Clone, Debug, Default)]
pub struct TlsServerOptions {
    pub cert_pem: String,
    pub key_pem: String,
    pub client_ca_pem: Option<String>,
}

fn build_tls_config(tls: TlsServerOptions) -> tonic::transport::ServerTlsConfig {
    let mut cfg = tonic::transport::ServerTlsConfig::new().identity(
        tonic::transport::Identity::from_pem(tls.cert_pem, tls.key_pem),
    );
    if let Some(ca) = tls.client_ca_pem {
        cfg = cfg.client_ca_root(tonic::transport::Certificate::from_pem(ca));
    }
    cfg
}

/// Serves gRPC on `addr` until the process ends.
pub async fn serve(
    ledger: Arc<ExecutionService>,
    addr: SocketAddr,
) -> Result<(), tonic::transport::Error> {
    GrpcLimits::LEDGER_API
        .server()
        .serve(addr, GrpcService::new(ledger))
        .await
}

/// Serves the Admin API port on `addr` (see [`Listener::AdminApi`]) with its authentication.
pub async fn serve_admin(
    ledger: Arc<ExecutionService>,
    addr: SocketAddr,
    auth: Option<AdminApiAuth>,
) -> Result<(), tonic::transport::Error> {
    GrpcLimits::ADMIN_API
        .server()
        .serve(addr, GrpcService::for_admin_api_with(ledger, auth))
        .await
}

/// Serves gRPC over TLS (and optional mTLS when `tls.client_ca_pem` is set) on `addr`.
pub async fn serve_tls(
    ledger: Arc<ExecutionService>,
    addr: SocketAddr,
    tls: TlsServerOptions,
) -> Result<(), tonic::transport::Error> {
    GrpcLimits::LEDGER_API
        .server()
        .tls_config(build_tls_config(tls))?
        .serve(addr, GrpcService::new(ledger))
        .await
}

/// Serves gRPC on an already bound listener (tests bind port 0).
pub async fn serve_listener(
    ledger: Arc<ExecutionService>,
    listener: tokio::net::TcpListener,
) -> Result<(), tonic::transport::Error> {
    serve_listener_with_limits(ledger, listener, GrpcLimits::LEDGER_API).await
}

/// Serves gRPC on an already bound listener with custom [`GrpcLimits`].
pub async fn serve_listener_with_limits(
    ledger: Arc<ExecutionService>,
    listener: tokio::net::TcpListener,
    limits: GrpcLimits,
) -> Result<(), tonic::transport::Error> {
    if !ledger.admin_ports().contains_key("ledger") && !ledger.admin_ports().contains_key("admin") {
        if let Ok(a) = listener.local_addr() {
            ledger.set_admin_port("ledger", a.port());
        }
    }
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    limits
        .server()
        .serve_with_incoming(
            GrpcService::with_limits(ledger, Listener::LedgerApi, None, limits),
            incoming,
        )
        .await
}

/// Like [`serve_listener`], for the Admin API endpoint: eagerly loads and vets the built-in ping DAR and starts
/// the Ping Nanobot responder before serving requests.
pub async fn serve_admin_listener(
    ledger: Arc<ExecutionService>,
    listener: tokio::net::TcpListener,
) -> Result<(), Status> {
    serve_admin_listener_with(ledger, listener, None).await
}

/// [`serve_admin_listener`] with the port's authentication.
pub async fn serve_admin_listener_with(
    ledger: Arc<ExecutionService>,
    listener: tokio::net::TcpListener,
    auth: Option<AdminApiAuth>,
) -> Result<(), Status> {
    serve_admin_listener_with_limits(ledger, listener, auth, GrpcLimits::ADMIN_API).await
}

/// [`serve_admin_listener_with`] with custom [`GrpcLimits`].
pub async fn serve_admin_listener_with_limits(
    ledger: Arc<ExecutionService>,
    listener: tokio::net::TcpListener,
    auth: Option<AdminApiAuth>,
    limits: GrpcLimits,
) -> Result<(), Status> {
    serve_admin_listener_with_traffic_control(
        ledger,
        listener,
        auth,
        limits,
        Arc::new(TrafficControlState::new()),
    )
    .await
}

/// [`serve_admin_listener_with_limits`] with a shared live [`TrafficControlState`] store.
pub async fn serve_admin_listener_with_traffic_control(
    ledger: Arc<ExecutionService>,
    listener: tokio::net::TcpListener,
    auth: Option<AdminApiAuth>,
    limits: GrpcLimits,
    traffic_control: Arc<TrafficControlState>,
) -> Result<(), Status> {
    if let Ok(a) = listener.local_addr() {
        ledger.set_admin_port("admin", a.port());
    }
    let setup = Arc::clone(&ledger);
    tokio::task::spawn_blocking(move || crate::admin_api::ensure_ping_workflow(&setup))
        .await
        .map_err(|e| Status::internal(format!("admin setup task panicked: {e}")))??;
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    limits
        .server()
        .serve_with_incoming(
            GrpcService::with_traffic_control(
                ledger,
                Listener::AdminApi,
                auth,
                limits,
                traffic_control,
            ),
            incoming,
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))
}

/// Serves gRPC over TLS (and optional mTLS when `tls.client_ca_pem` is set) on an already bound listener.
pub async fn serve_listener_tls(
    ledger: Arc<ExecutionService>,
    listener: tokio::net::TcpListener,
    tls: TlsServerOptions,
) -> Result<(), tonic::transport::Error> {
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    GrpcLimits::LEDGER_API
        .server()
        .tls_config(build_tls_config(tls))?
        .serve_with_incoming(GrpcService::new(ledger), incoming)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grpc_code_name_formats_upper_snake_case() {
        assert_eq!(grpc_code_name(Code::Ok), "OK");
        assert_eq!(grpc_code_name(Code::InvalidArgument), "INVALID_ARGUMENT");
        assert_eq!(grpc_code_name(Code::NotFound), "NOT_FOUND");
        assert_eq!(
            grpc_code_name(Code::FailedPrecondition),
            "FAILED_PRECONDITION"
        );
        assert_eq!(grpc_code_name(Code::PermissionDenied), "PERMISSION_DENIED");
        assert_eq!(grpc_code_name(Code::Unauthenticated), "UNAUTHENTICATED");
        assert_eq!(grpc_code_name(Code::Internal), "INTERNAL");
    }

    #[test]
    fn truncate_log_message_preserves_short_and_truncates_utf8_cleanly() {
        let short = "DAML_FAILURE(9,abcd): quorum not met";
        let kept = truncate_log_message(short, 64);
        assert!(matches!(kept, std::borrow::Cow::Borrowed(_)));
        assert_eq!(kept, short);

        let multi = format!("prefix-{}-suffix", "€".repeat(10));
        let cut = truncate_log_message(&multi, 15);
        assert!(cut.len() <= 15);
        assert!(cut.ends_with("..."));
    }

    #[test]
    fn call_outcome_includes_code_and_message() {
        let ok: Result<(), Status> = Ok(());
        assert_eq!(call_outcome(&ok), "sending response ");

        let err: Result<(), Status> = Err(Status::failed_precondition(
            "DAML_FAILURE(9,f2922d88): quorum not met",
        ));
        assert_eq!(
            call_outcome(&err),
            "failed with FAILED_PRECONDITION/DAML_FAILURE(9,f2922d88): quorum not met"
        );

        let empty_msg: Result<(), Status> = Err(Status::not_found(""));
        assert_eq!(call_outcome(&empty_msg), "failed with NOT_FOUND");

        let huge = "x".repeat(MAX_GRPC_LOG_MESSAGE_BYTES + 200);
        let huge_err: Result<(), Status> = Err(Status::invalid_argument(huge));
        let out = call_outcome(&huge_err);
        assert!(out.starts_with("failed with INVALID_ARGUMENT/"));
        assert!(out.ends_with("..."));
        assert!(out.len() <= "failed with INVALID_ARGUMENT/".len() + MAX_GRPC_LOG_MESSAGE_BYTES);
    }

    #[test]
    fn is_command_rpc_matches_only_command_services() {
        assert!(is_command_rpc(
            "com.daml.ledger.api.v2.CommandService/SubmitAndWaitForTransaction"
        ));
        assert!(is_command_rpc(
            "com.daml.ledger.api.v2.CommandSubmissionService/Submit"
        ));
        assert!(!is_command_rpc(
            "com.daml.ledger.api.v2.StateService/GetActiveContracts"
        ));
    }
}
