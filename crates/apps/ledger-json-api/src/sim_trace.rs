//! `S-SIM-006` opt-in execution trace schema, request validation, and report conversion for
//! `POST /_simulate` (`"trace": true`).
//!
//! [CANTON-NOTE: INVARIANT] Zero-overhead and determinism guarantees (`TR-A1..TR-A5`, `A6`):
//! - Request field `"trace"` is strictly validated as boolean BEFORE incrementing
//!   `SIMULATE_INTERPRETATION_CALLS` (`SM-10`, `TR-04`).
//! - When `"trace"` is `false` or absent, `SimulationReport.trace` is `None` (omitted from wire
//!   JSON via `skip_serializing_if`) and [`trace_node_instrumentation_count`] sees `delta == 0`.
//! - All step counts and source coordinates use pure unsigned integers (`u64`/`u32`, zero floats).
//! - All struct fields are ordered alphabetically and serialized via `CanonicalJson` (`BTreeMap`).

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::simulate::SimulationError;

pub use lf_eval::trace_node_instrumentation_count;

/// 1-based Daml source location attached to trace nodes and failures (`TR-A4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceLocationJson {
    pub column: u32,
    pub line: u32,
    pub module: String,
}

/// Pure `u64` step accounting for one traced node (`TR-A2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceStepsJson {
    pub exclusive: u64,
    pub inclusive: u64,
}

/// Authorization outcome serialized as `"ok"` or `{ "missing": ["..."] }` (`TR-A3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TraceAuthorizationJson {
    Ok,
    Missing(Vec<String>),
}

/// One node in `SimulationTrace.nodes`, ordered in pre-order by `path` (`TR-A1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceNodeJson {
    pub actors: Vec<String>,
    pub authorization: TraceAuthorizationJson,
    pub authorizers: Vec<String>,
    pub choice: Option<String>,
    pub kind: String,
    pub ledger_event: bool,
    pub location: Option<TraceLocationJson>,
    pub path: Vec<usize>,
    pub steps: TraceStepsJson,
    pub template_id: String,
}

/// Failure pinpoint attached to rejected simulations when `"trace": true` (`TR-A3`, `TR-A4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceFailureJson {
    pub kind: String,
    pub location: Option<TraceLocationJson>,
    pub message: String,
    pub path: Vec<usize>,
}

/// Opt-in execution trace attached to `SimulationReport.trace` (`S-SIM-006`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationTrace {
    pub failure: Option<TraceFailureJson>,
    pub nodes: Vec<TraceNodeJson>,
}

/// Strictly validates the optional `"trace"` field of `POST /_simulate`.
///
/// - Absent -> `Ok(false)`
/// - Boolean -> `Ok(b)`
/// - Any non-boolean JSON value (string, number, object, array, null) -> `Err(...)` (HTTP `400`).
pub fn parse_trace_option(body: &Json) -> Result<bool, String> {
    let Some(raw) = body.get("trace") else {
        return Ok(false);
    };
    match raw {
        Json::Bool(b) => Ok(*b),
        _ => Err("Invalid value for: body (expected boolean at 'trace')".to_string()),
    }
}

/// Converts a raw [`lf_eval::ExecutionTrace`] and optional [`SimulationError`] into the canonical
/// [`SimulationTrace`] wire report.
pub fn build_simulation_trace(
    captured: lf_eval::ExecutionTrace,
    sim_error: Option<&SimulationError>,
) -> SimulationTrace {
    let nodes: Vec<TraceNodeJson> = captured
        .nodes
        .into_iter()
        .map(|node| TraceNodeJson {
            actors: node.actors,
            authorization: match node.authorization {
                lf_eval::TraceAuthorization::Ok => TraceAuthorizationJson::Ok,
                lf_eval::TraceAuthorization::Missing(missing) => {
                    TraceAuthorizationJson::Missing(missing)
                }
            },
            authorizers: node.authorizers,
            choice: node.choice,
            kind: node.kind.as_str().to_string(),
            ledger_event: node.ledger_event,
            location: node.location.map(convert_location),
            path: node.path,
            steps: TraceStepsJson {
                exclusive: node.steps.exclusive,
                inclusive: node.steps.inclusive,
            },
            template_id: node.template_id,
        })
        .collect();

    let failure = match (sim_error, captured.failure) {
        (None, _) => None,
        (Some(err), Some(engine_failure)) => Some(TraceFailureJson {
            kind: engine_failure.kind.as_str().to_string(),
            location: engine_failure.location.map(convert_location),
            message: if err.message.is_empty() {
                engine_failure.message
            } else {
                err.message.clone()
            },
            path: engine_failure.path,
        }),
        (Some(err), None) => Some(TraceFailureJson {
            kind: classify_simulation_error_kind(err).to_string(),
            location: None,
            message: err.message.clone(),
            path: Vec::new(),
        }),
    };

    SimulationTrace { failure, nodes }
}

fn convert_location(loc: lf_eval::TraceLocation) -> TraceLocationJson {
    TraceLocationJson {
        column: loc.column,
        line: loc.line,
        module: loc.module,
    }
}

fn classify_simulation_error_kind(err: &SimulationError) -> &'static str {
    match err.code.as_str() {
        "DAML_AUTHORIZATION_ERROR" => "authorization",
        "CONTRACT_NOT_FOUND"
        | "CONTRACT_NOT_ACTIVE"
        | "CONTRACT_KEY_NOT_FOUND"
        | "UNSUPPORTED_CONTRACT_ID" => "contract_not_found",
        "DAML_FAILURE" if err.message.contains("AssertionFailed") => "assert",
        "DAML_FAILURE" => "exception",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_trace_option_strictly_requires_boolean() {
        assert_eq!(parse_trace_option(&json!({})), Ok(false));
        assert_eq!(parse_trace_option(&json!({"trace": false})), Ok(false));
        assert_eq!(parse_trace_option(&json!({"trace": true})), Ok(true));
        assert!(parse_trace_option(&json!({"trace": "yes"})).is_err());
        assert!(parse_trace_option(&json!({"trace": 123})).is_err());
        assert!(parse_trace_option(&json!({"trace": {}})).is_err());
        assert!(parse_trace_option(&json!({"trace": []})).is_err());
        assert!(parse_trace_option(&json!({"trace": null})).is_err());
    }

    #[test]
    fn authorization_json_serializes_to_exact_wire_shape() {
        assert_eq!(
            serde_json::to_value(TraceAuthorizationJson::Ok).expect("serialize ok"),
            json!("ok")
        );
        assert_eq!(
            serde_json::to_value(TraceAuthorizationJson::Missing(vec!["Bob".into()]))
                .expect("serialize missing"),
            json!({ "missing": ["Bob"] })
        );
    }
}
