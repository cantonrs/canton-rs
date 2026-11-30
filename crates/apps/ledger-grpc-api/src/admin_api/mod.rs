//! Participant Admin API gRPC handlers (`PackageService`, `PingService`, `SynchronizerConnectivityService`,
//! `StatusService`, `ParticipantStatusService`, `ParticipantInspectionService`, `ParticipantRepairService`,
//! `TrafficControlService`, `VaultService`, and Participant `TopologyManager{Read,Write}Service`).

mod connectivity;
mod inspection_repair;
mod packages;
mod ping_bong;
mod pruning;
#[cfg(test)]
mod tests;
mod topology_status;
mod traffic_control;
mod vault;

use std::sync::Arc;

use ledger_json_api::ExecutionService;
use prost::Message as _;
use prost_reflect::{DynamicMessage, MethodDescriptor};
use tonic::{Code, Status};

pub use connectivity::handle_connectivity_method;
pub use inspection_repair::{
    handle_repair_client_streaming, handle_repair_method, handle_repair_server_streaming,
};
pub use packages::handle_package_method;
pub use ping_bong::{ensure_ping_workflow, handle_ping, BUILTIN_PING_DAR};
pub use pruning::handle_pruning_method;
pub use topology_status::{
    handle_identity_method, handle_participant_status_method, handle_status_method,
    handle_status_server_streaming, handle_topology_read_method,
    handle_topology_read_server_streaming, handle_topology_write_client_streaming,
    handle_topology_write_method,
};
pub use traffic_control::handle_traffic_control_method;
pub use vault::{handle_vault_method, VaultState};

pub(crate) fn decode_typed<T: prost::Message + Default>(msg: &DynamicMessage) -> Result<T, Status> {
    T::decode(msg.encode_to_vec().as_slice())
        .map_err(|e| Status::invalid_argument(format!("invalid request: {e}")))
}

pub(crate) fn encode_typed<T: prost::Message>(
    method: &MethodDescriptor,
    msg: &T,
) -> Result<DynamicMessage, Status> {
    DynamicMessage::decode(method.output(), msg.encode_to_vec().as_slice())
        .map_err(|e| Status::internal(format!("response conversion: {e}")))
}

pub(crate) fn map_admin_err((code, msg): (i32, String)) -> Status {
    Status::new(Code::from_i32(code), msg)
}

/// Returns a stable process-boot `google.protobuf.Timestamp`.
///
/// [CANTON-NOTE: SEMANTICS] Canton 3.7.2 Console strictly validates required timestamp fields
/// (`PackageDescription.uploaded_at`, `TopologyTransactions.Item.{sequenced,valid_from}`,
/// `BaseResult.{sequenced,valid_from}`) and rejects `None` with `FieldNotSet(...)`.
/// Caching a single boot timestamp keeps read-only admin queries (`ListPackages`, `ListAll`)
/// deterministic across repeated calls.
pub(crate) fn boot_proto_timestamp() -> prost_reflect::prost_types::Timestamp {
    static BOOT_TS: std::sync::OnceLock<prost_reflect::prost_types::Timestamp> =
        std::sync::OnceLock::new();
    *BOOT_TS.get_or_init(|| {
        let dur = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        prost_reflect::prost_types::Timestamp {
            seconds: i64::try_from(dur.as_secs()).unwrap_or(i64::MAX),
            nanos: i32::try_from(dur.subsec_nanos()).unwrap_or(0),
        }
    })
}

/// Handles `com.digitalasset.canton.connection.v30.ApiInfoService/GetApiInfo`.
///
/// [CANTON-NOTE: SEMANTICS] Canton 3.7.2 Console `remote-participants` calls
/// `ApiInfoService/GetApiInfo` as an unauthenticated preflight and checks `name == "admin-api"`
/// on the Admin API port and `name == "ledger-api"` on the Ledger API port.
pub fn handle_api_info_method(
    method: &MethodDescriptor,
    request: &DynamicMessage,
    api_name: &str,
) -> Option<Result<Vec<DynamicMessage>, Status>> {
    use canton_proto::com::digitalasset::canton::connection::v30 as conn30;

    if method.name() != "GetApiInfo" {
        return None;
    }
    Some((|| {
        let _req: conn30::GetApiInfoRequest = decode_typed(request)?;
        Ok(vec![encode_typed(
            method,
            &conn30::GetApiInfoResponse {
                name: api_name.to_string(),
            },
        )?])
    })())
}

/// Dispatches unary Participant/Topology/Health/Crypto Admin gRPC methods.
pub fn handle_admin_unary(
    ledger: &Arc<ExecutionService>,
    vault: &VaultState,
    method: &MethodDescriptor,
    request: &DynamicMessage,
    started_at: std::time::Instant,
    authorization: Option<&str>,
) -> Option<Result<Vec<DynamicMessage>, Status>> {
    let svc = method.parent_service().full_name();
    match svc {
        "com.digitalasset.canton.connection.v30.ApiInfoService" => {
            handle_api_info_method(method, request, "admin-api")
        }
        "com.digitalasset.canton.admin.participant.v30.PackageService" => {
            handle_package_method(ledger, method, request)
        }
        "com.digitalasset.canton.admin.participant.v30.PruningService" => {
            handle_pruning_method(ledger, method, request, authorization)
        }
        "com.digitalasset.canton.admin.participant.v30.SynchronizerConnectivityService" => {
            handle_connectivity_method(ledger, method, request)
        }
        "com.digitalasset.canton.admin.participant.v30.TrafficControlService" => {
            handle_traffic_control_method(ledger, method, request)
        }
        "com.digitalasset.canton.crypto.admin.v30.VaultService" => {
            handle_vault_method(vault, method, request)
        }
        "com.digitalasset.canton.admin.participant.v30.ParticipantInspectionService"
        | "com.digitalasset.canton.admin.participant.v30.ParticipantRepairService" => {
            handle_repair_method(ledger, method, request)
        }
        "com.digitalasset.canton.topology.admin.v30.IdentityInitializationService" => {
            handle_identity_method(ledger, method, request)
        }
        "com.digitalasset.canton.admin.participant.v30.ParticipantStatusService" => {
            handle_participant_status_method(ledger, method, request, started_at)
        }
        "com.digitalasset.canton.admin.health.v30.StatusService" => {
            handle_status_method(ledger, method, request)
        }
        "com.digitalasset.canton.topology.admin.v30.TopologyManagerReadService" => {
            handle_topology_read_method(ledger, method, request)
        }
        "com.digitalasset.canton.topology.admin.v30.TopologyManagerWriteService" => {
            handle_topology_write_method(ledger, method, request)
        }
        _ => None,
    }
}

/// Dispatches server-streaming Participant/Topology/Health Admin gRPC methods.
pub fn handle_admin_server_streaming(
    ledger: &Arc<ExecutionService>,
    method: &MethodDescriptor,
    request: &DynamicMessage,
    started_at: std::time::Instant,
) -> Option<Result<Vec<DynamicMessage>, Status>> {
    match method.parent_service().full_name() {
        "com.digitalasset.canton.admin.health.v30.StatusService" => {
            handle_status_server_streaming(ledger, method, request, started_at)
        }
        "com.digitalasset.canton.admin.participant.v30.ParticipantRepairService" => {
            handle_repair_server_streaming(ledger, method, request)
        }
        "com.digitalasset.canton.topology.admin.v30.TopologyManagerReadService" => {
            handle_topology_read_server_streaming(ledger, method, request)
        }
        _ => None,
    }
}

/// Dispatches client-streaming Participant/Topology Admin gRPC methods (`ImportAcs`, `ImportTopologySnapshot*`).
pub fn handle_admin_client_streaming(
    ledger: &Arc<ExecutionService>,
    method: &MethodDescriptor,
    requests: Vec<DynamicMessage>,
) -> Option<Result<DynamicMessage, Status>> {
    match method.parent_service().full_name() {
        "com.digitalasset.canton.admin.participant.v30.ParticipantRepairService" => {
            handle_repair_client_streaming(ledger, method, requests)
        }
        "com.digitalasset.canton.topology.admin.v30.TopologyManagerWriteService" => {
            handle_topology_write_client_streaming(ledger, method, requests)
        }
        _ => None,
    }
}
