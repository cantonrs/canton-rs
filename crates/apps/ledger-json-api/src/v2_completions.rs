//! S-API-009: the completion reads of the JSON API v2 (`/v2/commands/completions`, `.../command-completions`,
//! `.../completion-by-hash`) and the asynchronous submit, checked against the Canton 3.7.2 sandbox by
//! `scripts/verify-json-api.sh`.
//!
//! [CANTON-NOTE: SEMANTICS] The HTTP completion endpoints are blocking reads: they answer with the array of what the
//! ledger holds after `beginExclusive`. `completions` (per user and parties) interleaves `OffsetCheckpoint` items the
//! participant emits on a timer; `command-completions` returns only completions. A completion shows the act-as parties
//! restricted to the requested parties.
use serde_json::{json, Value as Json};

use crate::http::{HttpRequest, HttpResponse};
use crate::service::ExecutionService;
use crate::v2_commands::{canton_error, Kind};

/// A completion of a submission (accepted with `status_code == 0`, or rejected by the synchronizer with non-zero `status_code` and empty `update_id`).
#[derive(Clone)]
pub(crate) struct Completion {
    pub(crate) offset: u64,
    pub(crate) update_id: String,
    pub(crate) command_id: String,
    pub(crate) user_id: String,
    pub(crate) submission_id: String,
    pub(crate) act_as: Vec<String>,
    pub(crate) record_time: String,
    /// Base64-encoded 32-byte `preparedTransactionHash` for externally signed interactive submissions.
    pub(crate) transaction_hash: Option<String>,
    pub(crate) status_code: i32,
    pub(crate) status_message: String,
    /// What the refusing participant's reason added (see `ApiError::SynchronizerRejected::details`): the status's `details` are built from it.
    pub(crate) refusal: Option<String>,
    /// What an official participant recorded of a completion of its history (`--official-pg-url`): shown instead of this service's own values.
    pub(crate) official: Option<Box<OfficialCompletionMeta>>,
    /// The W3C `traceparent` of the submission (see `trace_context`).
    pub(crate) trace_parent: Option<String>,
}

/// The values of a completion adopted from an official participant's database that the service does not make up itself.
#[derive(Clone)]
pub(crate) struct OfficialCompletionMeta {
    pub(crate) deduplication_period: Json,
    pub(crate) trace_parent: Option<String>,
    pub(crate) synchronizer_id: String,
    pub(crate) traffic_cost: i64,
    /// The `details` of the status, decoded from what the participant stored.
    pub(crate) details: Vec<Json>,
}

use crate::v2_commands::ctx_error;

fn completion_value_json(c: &Completion, act_as: Vec<&String>, synchronizer: &str) -> Json {
    json!({
        "commandId": c.command_id,
        "status": { "code": c.status_code, "message": c.status_message, "details": match &c.official {
            Some(o) => o.details.clone(),
            None => crate::v2_commands::refusal_status_details(c.refusal.as_deref(), &c.status_message),
        } },
        "updateId": c.update_id,
        "userId": c.user_id,
        "actAs": act_as,
        "submissionId": c.submission_id,
        "deduplicationPeriod": c.official.as_ref().map_or(json!({ "DeduplicationOffset": { "value": 0 } }), |o| o.deduplication_period.clone()),
        // [CANTON-NOTE: SEMANTICS] a completion of the official history shows the trace context the participant recorded
        "traceContext": crate::trace_context::json(
            c.official.as_ref().map(|o| o.trace_parent.as_deref()),
            c.trace_parent.as_deref(),
        ),
        "offset": c.offset,
        "synchronizerTime": { "synchronizerId": c.official.as_ref().map_or(synchronizer, |o| o.synchronizer_id.as_str()), "recordTime": c.record_time },
        "paidTrafficCost": c.official.as_ref().map_or(0, |o| o.traffic_cost),
        "transactionHash": c.transaction_hash
    })
}

fn completion_json(c: &Completion, act_as: Vec<&String>, synchronizer: &str) -> Json {
    json!({ "completionResponse": { "Completion": { "value": completion_value_json(c, act_as, synchronizer) } } })
}

fn offset_checkpoint(state: &crate::v2::V2State, offset: u64) -> Json {
    json!({ "completionResponse": { "OffsetCheckpoint": { "value": {
        "offset": offset,
        "synchronizerTimes": match state.official_checkpoint() {
            // [CANTON-NOTE: SEMANTICS] on an official database the checkpoint carries the record time each synchronizer has at the ledger end
            Some(times) => times.iter().map(|(id, time)| json!({ "synchronizerId": id, "recordTime": time })).collect::<Vec<_>>(),
            None => vec![json!({ "synchronizerId": state.synchronizer_id(), "recordTime": crate::v2_commands::now_rfc3339() })],
        }
    } } } })
}

/// A completion stream answer holding the `OffsetCheckpoint` at `offset` alone (what a live stream sends once it caught up).
pub fn offset_checkpoint_body(service: &ExecutionService, offset: u64) -> Vec<u8> {
    serde_json::to_vec(&json!([offset_checkpoint(service.v2_state(), offset)])).unwrap_or_default()
}

/// `with_user`: `completions` (needs a user id and parties); otherwise `command-completions`.
pub fn completions(service: &ExecutionService, req: &HttpRequest, with_user: bool) -> HttpResponse {
    let body: Json = serde_json::from_slice(&req.body).unwrap_or(Json::Null);
    let parties: Vec<String> = body
        .get("parties")
        .and_then(Json::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|p| p.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let user = body.get("userId").and_then(Json::as_str).unwrap_or("");
    if with_user {
        if parties.is_empty() {
            return canton_error(
                Kind::Ctx {
                    submission: false,
                    definite: true,
                    field: Some("parties"),
                    retry: None,
                },
                400,
                "MISSING_FIELD",
                "The submitted command is missing a mandatory field: parties".into(),
                8,
                3,
                json!([]),
            );
        }
        if user.is_empty() {
            return ctx_error(
                400,
                "INVALID_TOKEN",
                "The submitted request is missing a user-id: Cannot default user_id field because claims do not specify an user-id. Is authentication turned on?".into(),
                8,
                3,
                None,
                json!([]),
            );
        }
    }
    let begin = body
        .get("beginExclusive")
        .and_then(|b| b.as_u64().or_else(|| b.as_str()?.parse().ok()))
        .unwrap_or(0);
    let state = service.v2_state();
    let end = state.ledger_end.load(std::sync::atomic::Ordering::SeqCst);
    if begin > end {
        return ctx_error(
            400,
            "OFFSET_AFTER_LEDGER_END",
            format!("Begin offset ({begin}) is after ledger end ({end})"),
            12,
            11,
            Some("1 second"),
            json!([]),
        );
    }
    let pruned = state.pruned_up_to.load(std::sync::atomic::Ordering::SeqCst);
    if begin < pruned {
        return crate::v2_prune::pruned_error(
            format!(
                "Command completions request for offset range [{}, {end}] overlaps with pruned offset {pruned}",
                begin + 1
            ),
            pruned,
            None,
        );
    }
    let limit = match crate::v2_updates::parse_stream_list_limit(req) {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    let mut out: Vec<Json> = Vec::new();
    let official = state.official_checkpoint().is_some();
    // [CANTON-NOTE: SEMANTICS] Emit all historical `Completion` records at offsets `<= end`
    // BEFORE `OffsetCheckpoint(end)` so stream offsets are strictly non-decreasing (Canton 3.7.2
    // `CommandCompletionService/CompletionStream` & `/v2/commands/completions`).
    let checkpoint = (with_user && (begin == 0 || official)).then(|| offset_checkpoint(state, end));
    for c in state.completions().iter().filter(|c| c.offset > begin) {
        if with_user && c.user_id != user {
            continue;
        }
        let shown: Vec<&String> = c
            .act_as
            .iter()
            .filter(|p| parties.is_empty() || parties.contains(p))
            .collect();
        if shown.is_empty() {
            continue;
        }
        out.push(completion_json(c, shown, &state.synchronizer_id()));
    }
    out.extend(checkpoint);
    crate::v2_updates::finish_stream_list(service, limit, out)
}

/// `POST /v2/commands/completion-by-hash`: looks up an interactive completion by `transactionHash` (base64 of 32 bytes).
pub fn completion_by_hash(service: &ExecutionService, req: &HttpRequest) -> HttpResponse {
    let body: Json = serde_json::from_slice(&req.body).unwrap_or(Json::Null);
    let Some(hash) = body
        .get("transactionHash")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
    else {
        return ctx_error(
            400,
            "INVALID_ARGUMENT",
            "The submitted request has invalid arguments: Missing field: transaction_hash".into(),
            8,
            3,
            None,
            json!([]),
        );
    };
    let req_bytes = crate::v2::unbase64(hash).unwrap_or_default();
    let req_parties: Vec<String> = body
        .get("parties")
        .and_then(Json::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|p| p.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if !req_bytes.is_empty() {
        let pruned = service
            .v2_state()
            .pruned_up_to
            .load(std::sync::atomic::Ordering::SeqCst);
        let mut accepted: Option<Json> = None;
        let mut rejected: Vec<Json> = Vec::new();
        for c in service.v2_state().completions().into_iter().rev() {
            if c.offset <= pruned {
                continue;
            }
            let Some(ref stored_b64) = c.transaction_hash else {
                continue;
            };
            if crate::v2::unbase64(stored_b64).as_deref() != Some(req_bytes.as_slice()) {
                continue;
            }
            let shown: Vec<&String> = c
                .act_as
                .iter()
                .filter(|p| req_parties.is_empty() || req_parties.contains(p))
                .collect();
            if shown.is_empty() {
                continue;
            }
            let val = completion_value_json(&c, shown, &service.v2_state().synchronizer_id());
            if c.status_code == 0 {
                if accepted.is_none() {
                    accepted = Some(val);
                }
            } else {
                rejected.push(val);
            }
        }
        if accepted.is_some() || !rejected.is_empty() {
            return HttpResponse::json(
                200,
                &json!({
                    "acceptedCompletion": accepted,
                    "lastRejectedCompletions": rejected
                }),
            );
        }
    }
    // Canton echoes the hash as hex of its base64 decoding (measured)
    let shown: String = req_bytes.iter().map(|b| format!("{b:02x}")).collect();
    ctx_error(
        404,
        "COMPLETION_NOT_FOUND",
        "Completion not found, or not visible.".into(),
        11,
        5,
        None,
        json!([["TRANSACTION_HASH", shown]]),
    )
}

const DEFAULT_COMMAND_STATUS_LIMIT: usize = 100;
const MAX_COMMAND_STATUS_LIMIT: usize = 1000;

fn parse_command_state(v: Option<&Json>, query: Option<&str>) -> Option<u32> {
    if let Some(n) = v.and_then(Json::as_u64) {
        return u32::try_from(n).ok().filter(|s| *s <= 3);
    }
    let s = v.and_then(Json::as_str).or(query)?;
    match s {
        "" | "0" | "COMMAND_STATE_UNSPECIFIED" => Some(0),
        "1" | "COMMAND_STATE_PENDING" => Some(1),
        "2" | "COMMAND_STATE_SUCCEEDED" => Some(2),
        "3" | "COMMAND_STATE_FAILED" => Some(3),
        _ => None,
    }
}

fn command_updates_json(update: Option<&crate::v2_commands::StoredUpdate>) -> Json {
    let mut created = Vec::new();
    let mut archived = Vec::new();
    let mut exercised: u32 = 0;
    if let Some(u) = update {
        for ev in &u.events {
            let contract_json = json!({
                "templateId": ev.contract.template_id.to_string(),
                "contractId": ev.contract.contract_id,
                "contractKey": null,
            });
            if ev.created {
                created.push(contract_json);
            } else {
                if let Some(ref ex) = ev.exercise {
                    exercised = exercised.saturating_add(1);
                    if ex.consuming {
                        archived.push(contract_json);
                    }
                } else {
                    archived.push(contract_json);
                }
            }
        }
    }
    json!({
        "created": created,
        "archived": archived,
        "exercised": exercised,
        "fetched": 0,
        "lookedUpByKey": 0,
    })
}

/// `POST` / `GET /v2/commands/status`: returns in-memory `CommandStatus` records matching
/// `commandIdPrefix`, `state`, and `limit` (`CommandInspectionService/GetCommandStatus`).
///
/// [CANTON-NOTE: SEMANTICS] Mirrors Canton 3.7.2 `ApiCommandInspectionService.getCommandStatus`
/// (`ApiCommandInspectionService.scala:31-55`), `CommandInspectionServiceRequestValidator`
/// (`CommandInspectionServiceRequestValidator.scala:13-25`), and `CommandProgressTrackerImpl.findCommandStatus`
/// (`CommandProgressTrackerImpl.scala:290-315`): unspecified state returns `failed ++ pending ++ succeeded`
/// truncated to `limit` (default 100 when omitted or 0, capped at 1000).
pub fn command_status(service: &ExecutionService, req: &HttpRequest) -> HttpResponse {
    let body = if req.body.is_empty() {
        Json::Object(Default::default())
    } else {
        match serde_json::from_slice::<Json>(&req.body) {
            Ok(v) if v.is_object() => v,
            _ => return crate::v2_commands::bad_body("Invalid value for: body".to_string()),
        }
    };
    let prefix = body
        .get("commandIdPrefix")
        .or_else(|| body.get("command_id_prefix"))
        .and_then(Json::as_str)
        .or_else(|| {
            req.query_params
                .get("commandIdPrefix")
                .or_else(|| req.query_params.get("command_id_prefix"))
                .map(String::as_str)
        })
        .unwrap_or("");
    if !prefix.is_empty()
        && (prefix.len() > 255
            || !prefix
                .chars()
                .all(|c| c.is_ascii() && !c.is_ascii_control()))
    {
        return canton_error(
            Kind::Ctx {
                submission: false,
                definite: true,
                field: Some("command_id_prefix"),
                retry: None,
            },
            400,
            "INVALID_FIELD",
            format!(
                "The submitted command has a field with invalid value: Invalid field command_id_prefix: invalid CommandId \"{prefix}\""
            ),
            8,
            3,
            json!([]),
        );
    }
    let state_val = body.get("state");
    let state_query = req.query_params.get("state").map(String::as_str);
    let state_filter = if state_val.is_none() && state_query.is_none() {
        0
    } else {
        match parse_command_state(state_val, state_query) {
            Some(s) => s,
            None => {
                return canton_error(
                    Kind::Ctx {
                        submission: false,
                        definite: true,
                        field: Some("state"),
                        retry: None,
                    },
                    400,
                    "INVALID_FIELD",
                    "The submitted command has a field with invalid value: Invalid field state"
                        .into(),
                    8,
                    3,
                    json!([]),
                );
            }
        }
    };
    let raw_limit = body
        .get("limit")
        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
        .or_else(|| req.query_params.get("limit")?.parse().ok())
        .unwrap_or(0);
    let limit = if raw_limit == 0 {
        DEFAULT_COMMAND_STATUS_LIMIT
    } else {
        usize::try_from(raw_limit)
            .unwrap_or(MAX_COMMAND_STATUS_LIMIT)
            .min(MAX_COMMAND_STATUS_LIMIT)
    };

    let state = service.v2_state();
    let sync_id = state.synchronizer_id();
    let completions = state.completions();
    let updates = state.updates();
    let updates_by_offset: std::collections::BTreeMap<u64, &crate::v2_commands::StoredUpdate> =
        updates.iter().map(|u| (u.offset, u)).collect();

    let build_completed = |c: &Completion, state_name: &str| -> Json {
        let act_as: Vec<&String> = c.act_as.iter().collect();
        let sync = c
            .official
            .as_ref()
            .map_or(sync_id.as_str(), |o| o.synchronizer_id.as_str());
        let upd = (c.status_code == 0)
            .then(|| updates_by_offset.get(&c.offset).copied())
            .flatten();
        json!({
            "started": c.record_time,
            "completed": c.record_time,
            "completion": completion_value_json(c, act_as, &sync_id),
            "state": state_name,
            "commands": [],
            "requestStatistics": { "envelopes": 0, "requestSize": 0, "recipients": 0 },
            "updates": command_updates_json(upd),
            "synchronizerId": sync,
            "timings": [],
        })
    };

    let mut out: Vec<Json> = Vec::new();
    let want_failed = state_filter == 0 || state_filter == 3;
    let want_pending = state_filter == 0 || state_filter == 1;
    let want_succeeded = state_filter == 0 || state_filter == 2;

    if want_failed {
        for c in completions.iter().rev() {
            if out.len() >= limit {
                break;
            }
            if c.status_code != 0 && c.command_id.starts_with(prefix) {
                out.push(build_completed(c, "COMMAND_STATE_FAILED"));
            }
        }
    }
    if want_pending && out.len() < limit {
        let now = crate::v2_commands::now_rfc3339();
        if let Ok(in_flight) = state.in_flight.lock() {
            for (user_id, command_id, act_as) in in_flight.iter() {
                if out.len() >= limit {
                    break;
                }
                if !command_id.starts_with(prefix) {
                    continue;
                }
                out.push(json!({
                    "started": now,
                    "completed": null,
                    "completion": {
                        "commandId": command_id,
                        "status": null,
                        "updateId": "",
                        "userId": user_id,
                        "actAs": act_as,
                        "submissionId": "",
                        "deduplicationPeriod": { "DeduplicationOffset": { "value": 0 } },
                        "traceContext": { "traceparent": null, "tracestate": null },
                        "offset": 0,
                        "synchronizerTime": null,
                        "paidTrafficCost": 0,
                        "transactionHash": null,
                    },
                    "state": "COMMAND_STATE_PENDING",
                    "commands": [],
                    "requestStatistics": { "envelopes": 0, "requestSize": 0, "recipients": 0 },
                    "updates": command_updates_json(None),
                    "synchronizerId": "",
                    "timings": [],
                }));
            }
        }
    }
    if want_succeeded && out.len() < limit {
        for c in completions.iter().rev() {
            if out.len() >= limit {
                break;
            }
            if c.status_code == 0 && c.command_id.starts_with(prefix) {
                out.push(build_completed(c, "COMMAND_STATE_SUCCEEDED"));
            }
        }
    }
    HttpResponse::json(200, &json!({ "commandStatus": out }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_completion(offset: u64, command_id: &str, status_code: i32) -> Completion {
        Completion {
            offset,
            update_id: if status_code == 0 {
                format!("upd-{offset}")
            } else {
                String::new()
            },
            command_id: command_id.to_string(),
            user_id: "alice-user".to_string(),
            submission_id: format!("sub-{offset}"),
            act_as: vec!["Alice::1220abcd".to_string()],
            record_time: "2026-11-30T01:55:55.000000Z".to_string(),
            transaction_hash: None,
            status_code,
            status_message: if status_code == 0 {
                String::new()
            } else {
                "FAILED".to_string()
            },
            refusal: None,
            official: None,
            trace_parent: None,
        }
    }

    #[test]
    fn command_status_filters_by_prefix_state_and_limit() {
        let svc = ExecutionService::new();
        let state = svc.v2_state();
        state.record_completion(mk_completion(1, "pay-1", 0));
        state.record_completion(mk_completion(2, "pay-2", 9));
        state.record_completion(mk_completion(3, "other-1", 0));
        state.in_flight.lock().expect("in_flight").insert((
            "alice-user".to_string(),
            "pay-pending".to_string(),
            vec!["Alice::1220abcd".to_string()],
        ));

        // Negative: invalid commandIdPrefix (control char).
        let bad_prefix = HttpRequest {
            method: "POST".into(),
            path: "/v2/commands/status".into(),
            query_params: Default::default(),
            headers: Default::default(),
            body: serde_json::to_vec(&json!({ "commandIdPrefix": "bad\nline" })).expect("json"),
        };
        let r = crate::v2::route(&svc, &bad_prefix).expect("route");
        assert_eq!(r.status, 400);

        // Negative: invalid state.
        let bad_state = HttpRequest {
            method: "POST".into(),
            path: "/v2/commands/status".into(),
            query_params: Default::default(),
            headers: Default::default(),
            body: serde_json::to_vec(&json!({ "state": 99 })).expect("json"),
        };
        let r = crate::v2::route(&svc, &bad_state).expect("route");
        assert_eq!(r.status, 400);

        // Positive: prefix "pay-" with UNSPECIFIED (0) returns failed -> pending -> succeeded.
        let all_pay = HttpRequest {
            method: "POST".into(),
            path: "/v2/commands/status".into(),
            query_params: Default::default(),
            headers: Default::default(),
            body: serde_json::to_vec(&json!({
                "commandIdPrefix": "pay-",
                "state": 0,
                "limit": 10
            }))
            .expect("json"),
        };
        let r = crate::v2::route(&svc, &all_pay).expect("route");
        assert_eq!(r.status, 200);
        let body: Json = serde_json::from_slice(&r.body).expect("json");
        let list = body["commandStatus"].as_array().expect("commandStatus");
        assert_eq!(list.len(), 3);
        assert_eq!(list[0]["state"], "COMMAND_STATE_FAILED");
        assert_eq!(list[0]["completion"]["commandId"], "pay-2");
        assert_eq!(list[1]["state"], "COMMAND_STATE_PENDING");
        assert_eq!(list[1]["completion"]["commandId"], "pay-pending");
        assert_eq!(list[2]["state"], "COMMAND_STATE_SUCCEEDED");
        assert_eq!(list[2]["completion"]["commandId"], "pay-1");

        // Positive: filter by state=SUCCEEDED and limit=1 via GET query params.
        let mut qp = std::collections::HashMap::new();
        qp.insert("state".into(), "COMMAND_STATE_SUCCEEDED".into());
        qp.insert("limit".into(), "1".into());
        let get_req = HttpRequest {
            method: "GET".into(),
            path: "/v2/commands/status".into(),
            query_params: qp,
            headers: Default::default(),
            body: Vec::new(),
        };
        let r = crate::v2::route(&svc, &get_req).expect("route");
        assert_eq!(r.status, 200);
        let body: Json = serde_json::from_slice(&r.body).expect("json");
        let list = body["commandStatus"].as_array().expect("commandStatus");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["state"], "COMMAND_STATE_SUCCEEDED");
        assert_eq!(list[0]["completion"]["commandId"], "other-1");
    }
}
