//! `com.daml.ledger.api.v2.testing.TimeService` of a ledger on a static clock.
//!
//! [CANTON-NOTE: SEMANTICS] Ported from Canton 3.7.2 `ApiTimeService` + `TimeServiceBackend.simple`: `SetTime` moves
//! the clock only from the time it currently shows and never backwards; `TimeServiceAuthorization` lets any
//! authenticated caller read it and only a participant administrator set it.

use std::collections::HashMap;

use ledger_json_api::{auth, clock, http::HttpRequest, ExecutionService};
use prost_reflect::{DynamicMessage, Kind, MethodDescriptor, ReflectMessage as _, Value as Field};
use tonic::Status;

use crate::server::status_of;

pub(crate) const SERVICE: &str = "com.daml.ledger.api.v2.testing.TimeService";

pub(crate) fn handle(
    ledger: &ExecutionService,
    method: &MethodDescriptor,
    request: &DynamicMessage,
    authorization: Option<&str>,
) -> Result<Vec<DynamicMessage>, Status> {
    let denied = match method.name() {
        "SetTime" => auth::check_admin(ledger, authorization),
        // reading the time asks for the same claim as reading the version
        _ => auth::check(ledger, &version_request(authorization)),
    };
    if let Some(response) = denied {
        return Err(status_of(response.status, &response.body));
    }
    let mut response = DynamicMessage::new(method.output());
    match method.name() {
        "GetTime" => {
            let now = clock::static_micros().ok_or_else(wall_clock)?;
            set_timestamp(&mut response, "current_time", now)?;
        }
        "SetTime" => {
            let current = timestamp(request, "current_time")?;
            let new = timestamp(request, "new_time")?;
            if new < current {
                return Err(invalid(format!(
                    "new_time [{}] is before current_time [{}]. Setting time backwards is not allowed.",
                    clock::instant_text(new),
                    clock::instant_text(current)
                )));
            }
            clock::set_static_micros(current, new).map_err(|actual| {
                invalid(format!(
                    "current_time mismatch. Provided: {}. Actual: {}",
                    clock::instant_text(current),
                    clock::instant_text(actual)
                ))
            })?;
        }
        other => return Err(Status::unimplemented(format!("{SERVICE}/{other}"))),
    }
    Ok(vec![response])
}

fn version_request(authorization: Option<&str>) -> HttpRequest {
    HttpRequest {
        method: "GET".into(),
        path: "/v2/version".into(),
        query_params: HashMap::new(),
        headers: authorization
            .map(|a| ("authorization".to_string(), a.to_string()))
            .into_iter()
            .collect(),
        body: Vec::new(),
    }
}

fn wall_clock() -> Status {
    Status::unimplemented("the ledger is on the wall clock")
}

fn invalid(reason: String) -> Status {
    Status::invalid_argument(format!(
        "INVALID_ARGUMENT(8,0): The submitted request has invalid arguments: {reason}"
    ))
}

/// `google.protobuf.Timestamp` of the request, in microseconds.
fn timestamp(request: &DynamicMessage, name: &str) -> Result<i64, Status> {
    if !request.has_field_by_name(name) {
        return Err(Status::invalid_argument(format!(
            "MISSING_FIELD(8,0): The submitted command is missing a mandatory field: {name}"
        )));
    }
    let value = request.get_field_by_name(name);
    let message = value
        .as_deref()
        .and_then(Field::as_message)
        .ok_or_else(|| invalid(format!("{name} is not a timestamp")))?;
    let part = |field: &str| message.get_field_by_name(field);
    let seconds = part("seconds").and_then(|v| v.as_i64()).unwrap_or(0);
    let nanos = part("nanos").and_then(|v| v.as_i32()).unwrap_or(0);
    seconds
        .checked_mul(1_000_000)
        .and_then(|micros| micros.checked_add(i64::from(nanos / 1_000)))
        .ok_or_else(|| invalid(format!("{name} is out of range")))
}

fn set_timestamp(response: &mut DynamicMessage, name: &str, micros: i64) -> Result<(), Status> {
    let Some(Kind::Message(descriptor)) = response
        .descriptor()
        .get_field_by_name(name)
        .map(|f| f.kind())
    else {
        return Err(Status::internal(format!("no timestamp field {name}")));
    };
    let mut value = DynamicMessage::new(descriptor);
    value.set_field_by_name("seconds", Field::I64(micros.div_euclid(1_000_000)));
    value.set_field_by_name(
        "nanos",
        Field::I32((micros.rem_euclid(1_000_000) * 1_000) as i32),
    );
    response.set_field_by_name(name, Field::Message(value));
    Ok(())
}
