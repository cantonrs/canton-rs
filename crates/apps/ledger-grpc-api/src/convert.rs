//! JSON conversions between protobuf JSON (what `prost-reflect` reads and writes) and the JSON encoding of the Canton JSON
//! Ledger API, which differs in one way that matters here: a `oneof` member is written as `{"CaseName": {"value": ...}}`
//! (the capitalized JSON name of the field, wrapping the payload in `value`) instead of a plain field.
use prost::Message;
use prost_reflect::{
    DeserializeOptions, DynamicMessage, FieldDescriptor, Kind, MessageDescriptor, SerializeOptions,
};
use serde_json::{Map, Value as Json};

fn capitalize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    if let Some(first) = chars.next() {
        out.extend(first.to_uppercase());
        out.push_str(chars.as_str());
    }
    out
}

/// Zero-allocation check for `capitalize(json_name) == pascal`.
#[inline]
fn eq_capitalized(json_name: &str, pascal: &str) -> bool {
    let jb = json_name.as_bytes();
    let pb = pascal.as_bytes();
    if jb.is_empty() || pb.is_empty() {
        return jb.is_empty() && pb.is_empty();
    }
    if jb[0].is_ascii() && pb[0].is_ascii() {
        jb.len() == pb.len() && jb[0].to_ascii_uppercase() == pb[0] && jb[1..] == pb[1..]
    } else {
        capitalize(json_name) == pascal
    }
}

/// Zero-allocation check for `snake_to_camel(snake) == camel`.
#[inline]
fn eq_snake_as_camel(snake: &str, camel: &str) -> bool {
    if snake.is_ascii() && camel.is_ascii() {
        let mut ci = camel.bytes();
        let mut up = false;
        for b in snake.bytes() {
            if b == b'_' {
                up = true;
                continue;
            }
            let expected = if up {
                up = false;
                b.to_ascii_uppercase()
            } else {
                b
            };
            if ci.next() != Some(expected) {
                return false;
            }
        }
        return ci.next().is_none();
    }
    snake_to_camel(snake) == camel
}

fn snake_to_camel(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut up = false;
    for c in s.chars() {
        if c == '_' {
            up = true;
        } else if up {
            out.extend(c.to_uppercase());
            up = false;
        } else {
            out.push(c);
        }
    }
    out
}

fn camel_to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        if c.is_ascii_uppercase() {
            out.push('_');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// Applies `canton_to_proto` (`TO_PROTO = true`) or `proto_to_canton` (`TO_PROTO = false`) to the message-typed
/// parts of a field value (single, repeated or map values).
fn convert_field<const TO_PROTO: bool>(f: &FieldDescriptor, v: &Json) -> Json {
    let Kind::Message(md) = f.kind() else {
        return v.clone();
    };
    let full_name = md.full_name();
    if let Some(wkt) = full_name.strip_prefix("google.protobuf.") {
        return match wkt {
            "Duration" => match (TO_PROTO, v) {
                (true, Json::Object(o)) => {
                    let secs = o.get("seconds").and_then(Json::as_i64).unwrap_or(0);
                    let nanos = o.get("nanos").and_then(Json::as_i64).unwrap_or(0);
                    Json::String(if nanos == 0 {
                        format!("{secs}s")
                    } else {
                        format!("{secs}.{nanos:09}s")
                    })
                }
                (false, Json::String(s)) => {
                    if let Some((secs, nanos)) = crate::table::parse_proto_duration(s) {
                        serde_json::json!({ "seconds": secs, "nanos": nanos })
                    } else {
                        v.clone()
                    }
                }
                _ => v.clone(),
            },
            "FieldMask" => match (TO_PROTO, v) {
                (true, Json::Object(o)) => Json::String(
                    o.get("paths")
                        .and_then(Json::as_array)
                        .map(|a| {
                            let mut joined = String::new();
                            for p in a.iter().filter_map(Json::as_str) {
                                if !joined.is_empty() {
                                    joined.push(',');
                                }
                                joined.push_str(&snake_to_camel(p));
                            }
                            joined
                        })
                        .unwrap_or_default(),
                ),
                (false, Json::String(t)) => json_paths(t),
                _ => v.clone(),
            },
            "Any" => {
                // The JSON API prints a status detail as `{"typeUrl", "value" (base64), "valueDecoded", "unknownFields"}`;
                // protobuf JSON writes the message itself with an `@type` member.
                let one = |x: &Json| -> Json {
                    if TO_PROTO {
                        if let Json::Object(o) = x {
                            if let Some(type_url) = o.get("typeUrl") {
                                let mut message = match o.get("valueDecoded") {
                                    Some(Json::Object(m)) => m.clone(),
                                    _ => Map::new(),
                                };
                                message.remove("unknownFields");
                                message.insert("@type".into(), type_url.clone());
                                return Json::Object(message);
                            }
                        }
                    }
                    x.clone()
                };
                match v {
                    Json::Array(items) if f.is_list() => {
                        Json::Array(items.iter().map(one).collect())
                    }
                    other => one(other),
                }
            }
            _ => v.clone(),
        };
    }
    if full_name == "com.daml.ledger.api.v2.Identifier" {
        // [CANTON-NOTE: SEMANTICS] Canton JSON API encodes `Identifier` as `"pkg:module:entity"`
        // strings in BOTH requests (e.g. `TemplateFilter`, `InterfaceFilter`) and responses,
        // whereas protobuf uses `{packageId, moduleName, entityName}` messages.
        let convert_id = |x: &Json| -> Json {
            match (TO_PROTO, x) {
                (true, Json::String(s)) => {
                    let mut parts = s.splitn(3, ':');
                    if let (Some(pkg), Some(module), Some(entity)) =
                        (parts.next(), parts.next(), parts.next())
                    {
                        let mut m = Map::new();
                        m.insert("packageId".into(), Json::String(pkg.to_string()));
                        m.insert("moduleName".into(), Json::String(module.to_string()));
                        m.insert("entityName".into(), Json::String(entity.to_string()));
                        return Json::Object(m);
                    }
                    x.clone()
                }
                (false, Json::Object(o)) => {
                    let pkg = o.get("packageId").and_then(Json::as_str).unwrap_or("");
                    let module = o.get("moduleName").and_then(Json::as_str).unwrap_or("");
                    let entity = o.get("entityName").and_then(Json::as_str).unwrap_or("");
                    if pkg.is_empty() && module.is_empty() && entity.is_empty() {
                        Json::String(String::new())
                    } else {
                        Json::String(format!("{pkg}:{module}:{entity}"))
                    }
                }
                _ => x.clone(),
            }
        };
        return match v {
            Json::Array(items) if f.is_list() => {
                Json::Array(items.iter().map(convert_id).collect())
            }
            other => convert_id(other),
        };
    }
    if full_name == "com.daml.ledger.api.v2.interactive.PreparedTransaction" {
        // The JSON API carries `PreparedTransaction` as base64-encoded protobuf bytes, whereas gRPC
        // expects/returns the `PreparedTransaction` message itself.
        return match (TO_PROTO, v) {
            (true, Json::String(b64)) => {
                let bytes = crate::table::decode_base64_str(b64);
                let opts = SerializeOptions::new()
                    .skip_default_fields(true)
                    .stringify_64_bit_integers(false);
                DynamicMessage::decode(md, bytes.as_slice())
                    .ok()
                    .and_then(|msg| {
                        msg.serialize_with_options(serde_json::value::Serializer, &opts)
                            .ok()
                    })
                    .unwrap_or_else(|| v.clone())
            }
            (false, Json::Object(_)) => {
                let opts = DeserializeOptions::new().deny_unknown_fields(false);
                DynamicMessage::deserialize_with_options(md, v.clone(), &opts)
                    .map(|msg| Json::String(crate::table::encode_base64(&msg.encode_to_vec())))
                    .unwrap_or_else(|_| v.clone())
            }
            _ => v.clone(),
        };
    }
    if f.is_map() {
        let (Json::Object(entries), Some(value_field)) = (v, md.get_field_by_name("value")) else {
            return v.clone();
        };
        return Json::Object(
            entries
                .iter()
                .map(|(k, x)| (k.clone(), convert_field::<TO_PROTO>(&value_field, x)))
                .collect(),
        );
    }
    let convert_msg = |msg: &Json| {
        if TO_PROTO {
            canton_to_proto(&md, msg)
        } else {
            proto_to_canton(&md, msg)
        }
    };
    match v {
        Json::Array(items) if f.is_list() => Json::Array(items.iter().map(convert_msg).collect()),
        other => convert_msg(other),
    }
}

/// Defensive fallback converting a Canton-JSON Daml value (e.g., `CreatedEvent.contractKey`
/// encoded as `{"_1": "...", "_2": "GOLD"}` or a primitive) into protobuf-JSON `Value`.
///
/// [CANTON-NOTE: DEFENSIVE] When the JSON backend emits a proper protobuf-JSON `Value`
/// (`{"record": ...}`, `{"party": ...}`, `{"text": ...}`), `canton_to_proto` takes the normal
/// field path. This fallback prevents `prost-reflect` (`deny_unknown_fields(false)`) from
/// silently collapsing a Canton-JSON key into an empty `Value {}` (`sum = None`).
fn json_to_proto_value(v: &Json) -> Json {
    match v {
        Json::Null => serde_json::json!({ "optional": {} }),
        Json::Bool(b) => serde_json::json!({ "bool": b }),
        Json::Number(n) => {
            if n.is_i64() || n.is_u64() {
                serde_json::json!({ "int64": n.to_string() })
            } else {
                serde_json::json!({ "numeric": n.to_string() })
            }
        }
        Json::String(s) => serde_json::json!({ "text": s }),
        Json::Array(items) => serde_json::json!({
            "list": {
                "elements": items.iter().map(json_to_proto_value).collect::<Vec<_>>()
            }
        }),
        Json::Object(map) => {
            if map.is_empty() {
                return serde_json::json!({ "unit": {} });
            }
            let fields: Vec<Json> = map
                .iter()
                .map(|(label, val)| {
                    serde_json::json!({
                        "label": label,
                        "value": json_to_proto_value(val),
                    })
                })
                .collect();
            serde_json::json!({ "record": { "fields": fields } })
        }
    }
}

/// Canton JSON API encoding -> protobuf JSON.
///
/// A `oneof` named `kind` is a field `kind` holding `{"CaseName": {"value": payload}}`; protobuf JSON has the case as a field
/// of the message itself.
pub fn canton_to_proto(desc: &MessageDescriptor, v: &Json) -> Json {
    let full_name = desc.full_name();
    if full_name == "com.daml.ledger.api.v2.Value" {
        if v.is_null() {
            return Json::Null;
        }
        let is_proto_value = match v {
            Json::Object(obj) if obj.len() == 1 => obj
                .keys()
                .next()
                .is_some_and(|k| desc.get_field_by_json_name(k).is_some()),
            _ => false,
        };
        if !is_proto_value {
            return json_to_proto_value(v);
        }
    }
    let Json::Object(obj) = v else {
        return v.clone();
    };
    // the JSON API writes an `Event` as `{"CreatedEvent": {...}}` (no `event` field, no `value` wrapper)
    if full_name == "com.daml.ledger.api.v2.Event" {
        let mut out = Map::new();
        for (case, payload) in obj {
            let field = match case.as_str() {
                "CreatedEvent" => desc.get_field_by_json_name("created"),
                "ArchivedEvent" => desc.get_field_by_json_name("archived"),
                "ExercisedEvent" => desc.get_field_by_json_name("exercised"),
                _ => {
                    let trimmed = case.strip_suffix("Event").unwrap_or(case);
                    desc.fields()
                        .find(|f| eq_capitalized(f.json_name(), trimmed))
                }
            };
            if let Some(f) = field {
                out.insert(
                    f.json_name().to_string(),
                    convert_field::<true>(&f, payload),
                );
            }
        }
        return Json::Object(out);
    }
    // [CANTON-NOTE: SEMANTICS] The JSON API writes `ReassignmentEvent` as `{"JsUnassignedEvent": {"value": {...}}}`
    // or `{"JsAssignmentEvent": {...}}` (no `event` wrapper; `JsAssignmentEvent` has no `value` wrapper).
    if full_name == "com.daml.ledger.api.v2.ReassignmentEvent" {
        let mut out = Map::new();
        for (case, payload) in obj {
            let field_name = match case.as_str() {
                "JsUnassignedEvent" | "Unassigned" => Some("unassigned"),
                "JsAssignmentEvent" | "Assigned" => Some("assigned"),
                _ => None,
            };
            if let Some(name) = field_name {
                if let Some(f) = desc.get_field_by_json_name(name) {
                    let inner = payload.get("value").unwrap_or(payload);
                    out.insert(name.to_string(), convert_field::<true>(&f, inner));
                }
            }
        }
        if !out.is_empty() {
            return Json::Object(out);
        }
    }
    let mut out = Map::new();
    for (key, val) in obj {
        if let Some(f) = desc.get_field_by_json_name(key) {
            out.insert(key.clone(), convert_field::<true>(&f, val));
        } else if let Some(oneof) = desc
            .oneofs()
            .find(|o| !o.is_synthetic() && eq_snake_as_camel(o.name(), key))
        {
            if let Json::Object(case) = val {
                for (case_name, payload) in case {
                    let trimmed = case_name.strip_prefix("Js").unwrap_or(case_name);
                    if let Some(f) = oneof
                        .fields()
                        .find(|f| eq_capitalized(f.json_name(), trimmed))
                    {
                        let inner = payload.get("value").unwrap_or(payload);
                        out.insert(f.json_name().to_string(), convert_field::<true>(&f, inner));
                    }
                }
            }
        }
    }
    Json::Object(out)
}

/// Protobuf JSON -> Canton JSON API encoding.
pub fn proto_to_canton(desc: &MessageDescriptor, v: &Json) -> Json {
    let Json::Object(obj) = v else {
        return v.clone();
    };
    let mut out = Map::new();
    for (key, val) in obj {
        let Some(f) = desc.get_field_by_json_name(key) else {
            out.insert(key.clone(), val.clone());
            continue;
        };
        let converted = convert_field::<false>(&f, val);
        match f.containing_oneof().filter(|o| !o.is_synthetic()) {
            Some(oneof) => {
                let slot = out
                    .entry(snake_to_camel(oneof.name()))
                    .or_insert_with(|| Json::Object(Map::new()));
                if let Json::Object(m) = slot {
                    m.insert(
                        capitalize(key),
                        Json::Object(Map::from_iter([("value".to_string(), converted)])),
                    );
                }
            }
            None => {
                out.insert(key.clone(), converted);
            }
        }
    }
    Json::Object(out)
}

fn json_paths(text: &str) -> Json {
    Json::Object(Map::from_iter([(
        "paths".to_string(),
        Json::Array(
            text.split(',')
                .filter(|p| !p.is_empty())
                .map(|p| Json::String(camel_to_snake(p)))
                .collect(),
        ),
    )]))
}
