//! `com.digitalasset.canton.admin.participant.v30.TrafficControlService` gRPC handlers.
//!
//! [CANTON-NOTE: SEMANTICS] Mirrors Canton 3.7.2 `GrpcTrafficControlService.scala`:
//! - Validates `synchronizer_id` as a Canton `<id>::<namespace>` identifier (`INVALID_ARGUMENT` on
//!   empty or malformed input).
//! - Looks up the requested synchronizer in the participant's connected synchronizers and rejects
//!   unknown/unconnected synchronizer IDs with `Status::not_found`.
//! - Fails closed (`Status::failed_precondition`) when no live sequencer traffic state is available
//!   rather than fabricating static balances (`200_000`/`0`/`None`).

use ledger_json_api::ExecutionService;
use prost_reflect::{DynamicMessage, MethodDescriptor};
use tonic::Status;

/// Dispatches unary methods of `com.digitalasset.canton.admin.participant.v30.TrafficControlService`.
///
/// When called directly without a live [`crate::server::TrafficControlState`] provider/store,
/// this handler validates `synchronizer_id`, checks connected synchronizers, and fails closed
/// with `Status::failed_precondition`.
pub fn handle_traffic_control_method(
    ledger: &ExecutionService,
    method: &MethodDescriptor,
    request: &DynamicMessage,
) -> Option<Result<Vec<DynamicMessage>, Status>> {
    crate::server::handle_traffic_control_with_state(ledger, None, method, request)
}
