//! Shared pure helpers consolidated across `canton-rs` CLI command modules.

use std::collections::BTreeMap;

use ratatui_core::layout::{Constraint, Direction, Layout, Rect};
use serde_json::Value as Json;

/// Recursively sorts all JSON object keys in deterministic `BTreeMap` order (`A1`).
pub(crate) fn canonicalize_json(value: Json) -> Json {
    match value {
        Json::Object(map) => {
            let sorted: BTreeMap<String, Json> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_json(v)))
                .collect();
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Json::Object(out)
        }
        Json::Array(items) => Json::Array(items.into_iter().map(canonicalize_json).collect()),
        other => other,
    }
}

/// Parses a JSON value that may be encoded as either an integer or a decimal string into `u64`.
pub(crate) fn parse_u64_json(v: Option<&Json>) -> Option<u64> {
    v.and_then(|x| x.as_u64().or_else(|| x.as_str()?.parse::<u64>().ok()))
}

/// Normalizes a Ledger API v2 `templateId` (string or `{packageId, moduleName, entityName}` object).
pub(crate) fn canonical_template_id_or(val: Option<&Json>, fallback: &str) -> String {
    let Some(v) = val else {
        return fallback.to_string();
    };
    if let Some(s) = v.as_str() {
        return s.to_string();
    }
    if let Some(obj) = v.as_object() {
        let pkg = obj.get("packageId").and_then(Json::as_str).unwrap_or("");
        let m = obj.get("moduleName").and_then(Json::as_str).unwrap_or("");
        let e = obj.get("entityName").and_then(Json::as_str).unwrap_or("");
        return format!("{pkg}:{m}:{e}");
    }
    fallback.to_string()
}

/// Percent-encodes one URI path or query component per RFC 3986 unreserved characters.
pub(crate) fn percent_encode_rfc3986(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Returns a centered modal [`Rect`] with `percent_w`% width and `height` rows inside `area`.
pub(crate) fn centered_rect(percent_w: u16, height: u16, area: Rect) -> Rect {
    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Fill(1),
            Constraint::Length(height.min(area.height)),
            Constraint::Fill(1),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_w) / 2),
            Constraint::Percentage(percent_w),
            Constraint::Percentage((100 - percent_w) / 2),
        ])
        .split(v[1])[1]
}
