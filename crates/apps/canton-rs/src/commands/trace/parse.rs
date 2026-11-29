//! Zero-payload Ledger API v2 / X-Ray parsers and strict preflight validators for `canton-rs trace` (`S-OPS-002`).
//!
//! [CANTON-NOTE: INVARIANT]
//! - Strictly deterministic: uses `BTreeMap` and `BTreeSet` everywhere (zero `HashMap`/`HashSet`).
//! - Zero `f32`/`f64` floats (`A6`).
//! - Zero-Payload: contract `createArgument`, `choiceArgument`, `exerciseResult`, and `payload`
//!   fields are ignored during parsing and never stored in memory.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value as Json;

use super::graph::{ParsedUpdate, RawEventKind, RawTraceEvent, XRayJoinSummary, MAX_HOPS_LIMIT};

/// Validates `--max-hops` (`1..=32`) before any network or database call (`NC-OPS2-05`).
pub fn validate_max_hops(max_hops: usize) -> Result<usize, String> {
    if max_hops == 0 {
        return Err(format!(
            "--max-hops must be between 1 and {MAX_HOPS_LIMIT}, got 0"
        ));
    }
    if max_hops > MAX_HOPS_LIMIT {
        return Err(format!(
            "--max-hops must be between 1 and {MAX_HOPS_LIMIT}, got {max_hops}"
        ));
    }
    Ok(max_hops)
}

/// Strictly validates a W3C 32-char lowercase hex `trace-id` that is not all zeros (`NC-OPS2-05`).
pub fn validate_trace_id(raw: &str) -> Result<String, String> {
    if raw.len() != 32 {
        return Err(format!(
            "invalid trace-id '{raw}': expected exactly 32 lowercase hex characters"
        ));
    }
    if !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(format!(
            "invalid trace-id '{raw}': must contain only lowercase hexadecimal characters [0-9a-f]"
        ));
    }
    if raw.bytes().all(|b| b == b'0') {
        return Err("invalid trace-id: all-zero trace-id is forbidden by W3C Trace Context".into());
    }
    Ok(raw.to_string())
}

/// Strictly extracts the 32-hex lowercase `trace-id` from a W3C `traceparent` header.
///
/// [CANTON-NOTE: SEMANTICS] Rejects uppercase hex, version `ff`, all-zero `trace-id`,
/// all-zero `parent-id`, leading/trailing whitespace, or extra hyphen-delimited segments.
pub fn extract_trace_id_from_traceparent(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.trim() != raw {
        return None;
    }
    let mut parts = raw.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let is_lower_hex = |s: &str| s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if version.len() != 2 || !is_lower_hex(version) || version == "ff" {
        return None;
    }
    if trace_id.len() != 32 || !is_lower_hex(trace_id) || trace_id.bytes().all(|b| b == b'0') {
        return None;
    }
    if parent_id.len() != 16 || !is_lower_hex(parent_id) || parent_id.bytes().all(|b| b == b'0') {
        return None;
    }
    if flags.len() != 2 || !is_lower_hex(flags) {
        return None;
    }
    Some(trace_id.to_string())
}

/// Checks whether `template_id` matches a user-provided template filter or suffix (`Module:Entity`).
pub fn matches_template_suffix(template_id: &str, suffix: &str) -> bool {
    let needle = suffix.trim().trim_start_matches('#');
    if needle.is_empty() {
        return true;
    }
    if template_id == needle {
        return true;
    }
    if let Some(prefix) = template_id.strip_suffix(needle) {
        return prefix.ends_with(':');
    }
    false
}

/// Filters a [`ParsedUpdate`] to retain only events visible to `party`.
pub fn filter_update_for_party(update: &ParsedUpdate, party: &str) -> Option<ParsedUpdate> {
    let visible_events: Vec<RawTraceEvent> = update
        .events
        .iter()
        .filter(|ev| ev.is_visible_to(party))
        .cloned()
        .collect();
    if visible_events.is_empty() {
        return None;
    }
    let visible_locals: BTreeSet<&str> = visible_events
        .iter()
        .map(|ev| ev.local_id.as_str())
        .collect();
    let root_event_ids: Vec<String> = update
        .root_event_ids
        .iter()
        .filter(|id| visible_locals.contains(id.as_str()))
        .cloned()
        .collect();
    Some(ParsedUpdate {
        update_id: update.update_id.clone(),
        offset: update.offset,
        root_hash: update.root_hash.clone(),
        traceparent: update.traceparent.clone(),
        root_event_ids,
        events: visible_events,
    })
}

/// Parses one Ledger API v2 update or transaction tree JSON object into a Zero-Payload [`ParsedUpdate`].
///
/// Supports:
/// - `{ "update": { "Transaction": { "value": { ... } } } }`
/// - `{ "transaction": { ... } }` / `{ "transactionTree": { ... } }`
/// - direct transaction object
/// - both `eventsById` (`CreatedTreeEvent` / `ExercisedTreeEvent` / `CreatedEvent` / `ExercisedEvent`)
///   and ordered `events` arrays (`CreatedEvent` / `ExercisedEvent` / `ArchivedEvent`).
pub fn parse_update_json(val: &Json) -> Option<ParsedUpdate> {
    let tx = unwrap_transaction_body(val)?;
    let update_id = tx
        .get("updateId")
        .or_else(|| tx.get("update_id"))
        .or_else(|| tx.get("transactionId"))
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let offset = parse_i64_field(tx.get("offset")).unwrap_or(0);
    let root_hash = tx
        .get("rootHash")
        .or_else(|| tx.get("root_hash"))
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let traceparent = extract_traceparent_field(tx);
    let record_time = tx
        .get("recordTime")
        .or_else(|| tx.get("record_time"))
        .and_then(Json::as_str)
        .map(String::from);
    let root_event_ids = string_list(tx.get("rootEventIds").or_else(|| tx.get("root_event_ids")));

    let mut events = Vec::new();
    let ctx = EventParseCtx {
        update_id: &update_id,
        offset,
        traceparent: traceparent.as_deref(),
        record_time: record_time.as_deref(),
    };

    if let Some(events_by_id) = tx
        .get("eventsById")
        .or_else(|| tx.get("events_by_id"))
        .and_then(Json::as_object)
    {
        // Sort keys in a BTreeMap so tree extraction order is 100% deterministic.
        let mut sorted: BTreeMap<String, &Json> = BTreeMap::new();
        for (k, v) in events_by_id {
            sorted.insert(k.clone(), v);
        }
        for (idx, (key, entry)) in sorted.into_iter().enumerate() {
            if let Some(ev) = parse_single_event(&ctx, entry, Some(&key), idx as u64) {
                events.push(ev);
            }
        }
    } else if let Some(arr) = tx.get("events").and_then(Json::as_array) {
        for (idx, entry) in arr.iter().enumerate() {
            if let Some(ev) = parse_single_event(&ctx, entry, None, idx as u64) {
                events.push(ev);
            }
        }
    }

    // Order events deterministically by `(node_id, local_id)` so nesting reconstruction is stable.
    events.sort_by(|a, b| {
        a.node_id
            .cmp(&b.node_id)
            .then_with(|| a.local_id.cmp(&b.local_id))
    });

    Some(ParsedUpdate {
        update_id,
        offset,
        root_hash,
        traceparent,
        root_event_ids,
        events,
    })
}

/// Parses Zero-Payload X-Ray records from `GET /_xray` (`{ "traces": [...] }`, `{ "records": [...] }`, or `[...]`).
pub fn parse_xray_records(val: &Json) -> Vec<XRayJoinSummary> {
    let items = if let Some(arr) = val.as_array() {
        arr
    } else if let Some(arr) = val.get("traces").and_then(Json::as_array) {
        arr
    } else if let Some(arr) = val.get("records").and_then(Json::as_array) {
        arr
    } else {
        return Vec::new();
    };

    let mut dedup: BTreeSet<XRayJoinSummary> = BTreeSet::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let root_hash = obj
            .get("root_hash")
            .or_else(|| obj.get("rootHash"))
            .and_then(Json::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let update_id = obj
            .get("update_id")
            .or_else(|| obj.get("updateId"))
            .and_then(Json::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let Some(root_hash) = root_hash.map(String::from).or_else(|| update_id.clone()) else {
            continue;
        };
        let blinded_view_count = obj
            .get("blinded_view_count")
            .or_else(|| obj.get("blindedViewCount"))
            .and_then(parse_u64_val)
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(0);
        let sealed_envelope_bytes = obj
            .get("sealed_envelope_bytes")
            .or_else(|| obj.get("sealedEnvelopeBytes"))
            .and_then(parse_u64_val)
            .unwrap_or(0);
        let daml_eval_us = obj
            .get("daml_eval_us")
            .or_else(|| obj.get("damlEvalUs"))
            .and_then(parse_u64_val)
            .unwrap_or(0);
        // [CANTON-NOTE: INVARIANT] Claim M-09: preserve `is_participant_estimate` verbatim,
        // defaulting to `true` when omitted so participant-local estimates are never presented as exact.
        let is_participant_estimate = obj
            .get("is_participant_estimate")
            .or_else(|| obj.get("isParticipantEstimate"))
            .and_then(Json::as_bool)
            .unwrap_or(true);
        let verdict = obj.get("verdict").and_then(Json::as_str).map(String::from);
        let submitter_participant = obj
            .get("submitter_participant")
            .or_else(|| obj.get("submitterParticipant"))
            .and_then(Json::as_str)
            .map(String::from);
        dedup.insert(XRayJoinSummary {
            root_hash,
            update_id,
            blinded_view_count,
            sealed_envelope_bytes,
            daml_eval_us,
            is_participant_estimate,
            verdict,
            submitter_participant,
        });
    }
    dedup.into_iter().collect()
}

fn unwrap_transaction_body(val: &Json) -> Option<&Json> {
    if let Some(inner) = val.pointer("/update/Transaction/value") {
        return Some(inner);
    }
    if let Some(inner) = val.pointer("/update/transaction/value") {
        return Some(inner);
    }
    if let Some(inner) = val.get("transaction").filter(|v| v.is_object()) {
        return Some(inner);
    }
    if let Some(inner) = val.get("transactionTree").filter(|v| v.is_object()) {
        return Some(inner);
    }
    if val.is_object()
        && (val.get("updateId").is_some()
            || val.get("update_id").is_some()
            || val.get("transactionId").is_some())
    {
        return Some(val);
    }
    None
}

fn extract_traceparent_field(tx: &Json) -> Option<String> {
    let raw = tx
        .pointer("/traceContext/traceparent")
        .or_else(|| tx.pointer("/traceContext/trace_parent"))
        .or_else(|| tx.pointer("/trace_context/traceparent"))
        .or_else(|| tx.get("traceparent"))
        .and_then(Json::as_str)?
        .trim();
    if extract_trace_id_from_traceparent(raw).is_some() {
        Some(raw.to_string())
    } else {
        None
    }
}

struct EventParseCtx<'a> {
    update_id: &'a str,
    offset: i64,
    traceparent: Option<&'a str>,
    record_time: Option<&'a str>,
}

fn parse_single_event(
    ctx: &EventParseCtx<'_>,
    entry: &Json,
    map_key: Option<&str>,
    fallback_node_id: u64,
) -> Option<RawTraceEvent> {
    let obj = entry.as_object()?;
    let (kind_tag, body_val) = if let Some(v) = obj.get("CreatedTreeEvent") {
        ("Create", v.get("value").unwrap_or(v))
    } else if let Some(v) = obj.get("ExercisedTreeEvent") {
        ("Exercise", v.get("value").unwrap_or(v))
    } else if let Some(v) = obj.get("CreatedEvent").or_else(|| obj.get("created")) {
        ("Create", v)
    } else if let Some(v) = obj.get("ExercisedEvent").or_else(|| obj.get("exercised")) {
        ("Exercise", v)
    } else {
        let v = obj.get("ArchivedEvent").or_else(|| obj.get("archived"))?;
        ("Archive", v)
    };
    let body = body_val.as_object()?;

    let node_id = body
        .get("nodeId")
        .or_else(|| body.get("node_id"))
        .and_then(parse_u64_val)
        .or_else(|| map_key.and_then(|k| k.parse::<u64>().ok()))
        .unwrap_or(fallback_node_id);

    let local_id = map_key
        .map(String::from)
        .or_else(|| {
            body.get("eventId")
                .or_else(|| body.get("event_id"))
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .unwrap_or_else(|| node_id.to_string());

    let last_descendant_node_id = body
        .get("lastDescendantNodeId")
        .or_else(|| body.get("last_descendant_node_id"))
        .and_then(parse_u64_val);

    let contract_id = body
        .get("contractId")
        .or_else(|| body.get("contract_id"))
        .and_then(Json::as_str)
        .unwrap_or_default()
        .to_string();

    let template_id = parse_template_id(body.get("templateId").or_else(|| body.get("template_id")));

    let kind = match kind_tag {
        "Create" => RawEventKind::Create,
        "Exercise" => {
            let choice = body
                .get("choice")
                .and_then(Json::as_str)
                .unwrap_or_default()
                .to_string();
            let consuming = body
                .get("consuming")
                .and_then(Json::as_bool)
                .unwrap_or(false);
            RawEventKind::Exercise { choice, consuming }
        }
        _ => RawEventKind::Archive,
    };

    let child_event_ids = string_list(
        body.get("childEventIds")
            .or_else(|| body.get("child_event_ids")),
    );

    Some(RawTraceEvent {
        local_id,
        node_id,
        last_descendant_node_id,
        update_id: ctx.update_id.to_string(),
        offset: ctx.offset,
        kind,
        contract_id,
        template_id,
        child_event_ids,
        witness_parties: string_set(
            body.get("witnessParties")
                .or_else(|| body.get("witness_parties")),
        ),
        signatories: string_set(body.get("signatories")),
        observers: string_set(body.get("observers")),
        acting_parties: string_set(
            body.get("actingParties")
                .or_else(|| body.get("acting_parties")),
        ),
        traceparent: ctx.traceparent.map(String::from),
        record_time: ctx.record_time.map(String::from),
    })
}

fn parse_template_id(val: Option<&Json>) -> String {
    let Some(v) = val else {
        return String::new();
    };
    if let Some(s) = v.as_str() {
        return s.to_string();
    }
    if let Some(obj) = v.as_object() {
        let pkg = obj
            .get("packageId")
            .and_then(Json::as_str)
            .unwrap_or_default();
        let module = obj
            .get("moduleName")
            .and_then(Json::as_str)
            .unwrap_or_default();
        let entity = obj
            .get("entityName")
            .and_then(Json::as_str)
            .unwrap_or_default();
        if !pkg.is_empty() || !module.is_empty() || !entity.is_empty() {
            return format!("{pkg}:{module}:{entity}");
        }
    }
    String::new()
}

fn parse_i64_field(val: Option<&Json>) -> Option<i64> {
    val.and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse::<i64>().ok()))
}

fn parse_u64_val(val: &Json) -> Option<u64> {
    val.as_u64().or_else(|| val.as_str()?.parse::<u64>().ok())
}

fn string_list(val: Option<&Json>) -> Vec<String> {
    val.and_then(Json::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    item.as_str()
                        .map(String::from)
                        .or_else(|| item.as_u64().map(|n| n.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn string_set(val: Option<&Json>) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(arr) = val.and_then(Json::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                if !s.is_empty() {
                    set.insert(s.to_string());
                }
            }
        }
    }
    set
}

#[cfg(test)]
mod tests {
    use super::{
        extract_trace_id_from_traceparent, matches_template_suffix, validate_max_hops,
        validate_trace_id,
    };

    #[test]
    fn validates_max_hops_and_trace_id_strictly() {
        assert!(validate_max_hops(0).is_err());
        assert!(validate_max_hops(33).is_err());
        assert_eq!(validate_max_hops(1).expect("1 valid"), 1);
        assert_eq!(validate_max_hops(32).expect("32 valid"), 32);

        let good = "0123456789abcdef0123456789abcdef";
        assert_eq!(validate_trace_id(good).expect("valid"), good);
        for bad in [
            "",
            "00000000000000000000000000000000",
            "0123456789ABCDEF0123456789abcdef",
            "0123456789abcdef",
            " 0123456789abcdef0123456789abcdef",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        ] {
            assert!(validate_trace_id(bad).is_err(), "must reject {bad:?}");
        }

        assert_eq!(
            extract_trace_id_from_traceparent(
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
            )
            .as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );
        for bad_tp in [
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "FF-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
        ] {
            assert!(
                extract_trace_id_from_traceparent(bad_tp).is_none(),
                "must reject traceparent {bad_tp:?}"
            );
        }

        assert!(matches_template_suffix(
            "pkg:Asset:Holding",
            "Asset:Holding"
        ));
        assert!(!matches_template_suffix(
            "pkg:Other:Holding",
            "Asset:Holding"
        ));
    }
}
