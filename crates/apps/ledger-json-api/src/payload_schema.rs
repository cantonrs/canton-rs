//! The JSON <-> value codec of a template payload or a choice argument, with a fall-back for the types the surface codec cannot show.
//!
//! [CANTON-NOTE: WHY] `lf_eval::codec::RecordSchema` reads the field types of a template from the package's *surface* (`ModuleSurface`),
//! which names a record or variant field only as an opaque type constructor, so a template with a record inside a record, a variant or a
//! `Map` (every template of the official Splice DARs: `DsoBootstrap`, `AmuletRules`, ...) fails with `UnsupportedType`. The typed codec
//! (`lf_eval::typed_json::Types`) resolves every type from the package itself. The surface codec stays the first choice, so what the
//! simulation tests measured against the JVM node (field order, error texts) does not change for the templates it already handles; only
//! the types it refuses are read and written by the typed codec.
//! [CANTON-NOTE: SEMANTICS] A payload the typed codec writes is the Ledger API JSON's contract encoding (`encode_ledger_api`: numerics as plain
//! decimals at their scale, `Time` as RFC 3339, `Map` as an array of pairs).
use std::sync::Arc;

use lf_eval::codec::{CodecError, RecordSchema};
use lf_eval::typed_json::{LfType, Types};
use lf_eval::Value;
use serde_json::Value as Json;

use crate::service::LfPackage;

/// A schema of one record type (a template payload or a choice argument) that reads and writes JSON.
pub struct PayloadSchema {
    surface: Option<RecordSchema>,
    typed: Option<(Arc<LfPackage>, LfType)>,
}

fn typed_error(e: String) -> CodecError {
    CodecError::Typed(e)
}

impl PayloadSchema {
    fn from_parts(
        surface: Result<RecordSchema, CodecError>,
        typed: Option<(Arc<LfPackage>, LfType)>,
    ) -> Result<Self, CodecError> {
        match (surface, typed) {
            (Ok(surface), typed) => Ok(Self {
                surface: Some(surface),
                typed,
            }),
            (Err(_), Some(typed)) => Ok(Self {
                surface: None,
                typed: Some(typed),
            }),
            (Err(e), None) => Err(e),
        }
    }

    /// The payload schema of `local_id` (`Module:Entity`) of the package `package_id` (a package `pkg` holds).
    pub fn template(
        pkg: &Arc<LfPackage>,
        package_id: &str,
        local_id: &str,
    ) -> Result<Self, CodecError> {
        let typed = Types::new(&pkg.world)
            .template(package_id, local_id)
            .ok()
            .map(|ty| (Arc::clone(pkg), ty));
        // [CANTON-NOTE: WHY] The surfaces are those of the DAR's main package: a template of another package of the DAR (an older version of the
        // same package, a dependency) may have other fields, so only the typed codec, which reads the package by its id, is right for it.
        let surface = if pkg.main_package_id == package_id {
            RecordSchema::template(&pkg.surfaces, local_id)
        } else {
            Err(CodecError::Typed(
                "the surface is that of another package".to_string(),
            ))
        };
        Self::from_parts(surface, typed)
    }

    /// The argument schema of `choice` of the template `local_id` of the package `package_id`.
    pub fn choice_arg(
        pkg: &Arc<LfPackage>,
        package_id: &str,
        local_id: &str,
        choice: &str,
    ) -> Result<Self, CodecError> {
        let typed = Types::new(&pkg.world)
            .choice(package_id, local_id, choice)
            .ok()
            .map(|c| (Arc::clone(pkg), c.argument));
        // [CANTON-NOTE: WHY] Only the DAR's main package owns `pkg.surfaces`; bundled dependency
        // packages must decode choice arguments via the id-addressed typed codec so identical
        // `Module:Template` / `Choice` names cannot collide across packages.
        let surface = if pkg.main_package_id == package_id {
            RecordSchema::choice_arg(&pkg.surfaces, local_id, choice)
        } else {
            Err(CodecError::Typed(
                "the surface is that of another package".to_string(),
            ))
        };
        Self::from_parts(surface, typed)
    }

    pub fn from_json(&self, json: &Json) -> Result<Value, CodecError> {
        let normalized = self
            .typed
            .as_ref()
            .map(|(pkg, ty)| normalize_numeric_json(&Types::new(&pkg.world), ty, json));
        let input = normalized.as_ref().unwrap_or(json);
        if let Some(surface) = &self.surface {
            match surface.from_json(input) {
                Err(CodecError::UnsupportedType { .. }) if self.typed.is_some() => {}
                other => return other,
            }
        }
        let (pkg, ty) = self
            .typed
            .as_ref()
            .ok_or_else(|| CodecError::Typed("no type information for the record".to_string()))?;
        Types::new(&pkg.world)
            .decode(ty, input)
            .map_err(typed_error)
    }

    pub fn to_json(&self, value: &Value) -> Result<Json, CodecError> {
        if let Some(surface) = &self.surface {
            match surface.to_json(value) {
                // [CANTON-NOTE: WHY] Any refusal, not only an unsupported type: the value may be of another version of the package than the
                // surface (a contract of an official database, whose template exists in several versions), which the surface reads with the
                // wrong fields. Writing a value out has no client-visible error text to keep, the typed codec reads the package by its id.
                Err(_) if self.typed.is_some() => {}
                other => return other,
            }
        }
        let (pkg, ty) = self
            .typed
            .as_ref()
            .ok_or_else(|| CodecError::Typed("no type information for the record".to_string()))?;
        Types::new(&pkg.world)
            .encode_ledger_api(ty, value)
            .map_err(typed_error)
    }
}

/// [CANTON-NOTE: SEMANTICS] Matches Canton 3.7.2 `SchemaProcessorsImpl.scala:251` (`removeTrailingNonesInRecords = true`) and
/// `JsonCodec.scala:66-68`: drops only trailing `None` record fields while preserving non-trailing `None` fields as `null`.
pub fn typed_only_contract_json(
    service: &crate::service::ExecutionService,
    template: &crate::models::ledger_api::TemplateId,
    value: &Value,
) -> Option<Json> {
    let pkg = service.v2_lf_package(&template.package_id)?;
    let local_id = format!("{}:{}", template.module_name, template.entity_name);
    let schema = PayloadSchema::template(&pkg, &template.package_id, &local_id).ok()?;
    if let Some(surface) = &schema.surface {
        if surface.to_json(value).is_ok() {
            return None;
        }
    }
    schema.typed_json(value)
}

impl PayloadSchema {
    fn typed_json(&self, value: &Value) -> Option<Json> {
        let (pkg, ty) = self.typed.as_ref()?;
        Types::new(&pkg.world).encode_ledger_api(ty, value).ok()
    }
}

/// Returns `true` for a plain base-10 decimal string (`-?digits(.digits)?`, no exponent/sign `+`).
fn is_plain_decimal_str(s: &str) -> bool {
    let body = s.strip_prefix('-').unwrap_or(s);
    if body.is_empty() {
        return false;
    }
    match body.split_once('.') {
        Some((int_part, frac_part)) => {
            !int_part.is_empty()
                && !frac_part.is_empty()
                && int_part.bytes().all(|b| b.is_ascii_digit())
                && frac_part.bytes().all(|b| b.is_ascii_digit())
        }
        None => body.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// Converts JSON numbers (`42` and `42.25`) at `LfType::Numeric` positions into exact decimal
/// strings using `serde_json::Number::to_string()` (zero `f32`/`f64`) so integers and decimals
/// decode consistently while still rejecting invalid forms (`1e2`, `NaN`, >10dp overflow).
fn normalize_numeric_json(types: &Types<'_>, ty: &LfType, val: &Json) -> Json {
    match (ty, val) {
        (LfType::Numeric(_), Json::Number(n)) => {
            let s = n.to_string();
            if is_plain_decimal_str(&s) {
                Json::String(s)
            } else {
                val.clone()
            }
        }
        (LfType::Optional(inner), Json::Null) => {
            let _ = inner;
            Json::Null
        }
        (LfType::Optional(inner), other) => normalize_numeric_json(types, inner, other),
        (LfType::List(inner), Json::Array(items)) => Json::Array(
            items
                .iter()
                .map(|x| normalize_numeric_json(types, inner, x))
                .collect(),
        ),
        (LfType::TextMap(inner), Json::Object(map)) => Json::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), normalize_numeric_json(types, inner, v)))
                .collect(),
        ),
        (LfType::GenMap(kty, vty), Json::Array(pairs)) => Json::Array(
            pairs
                .iter()
                .map(|pair| match pair.as_array() {
                    Some(arr) if arr.len() == 2 => Json::Array(vec![
                        normalize_numeric_json(types, kty, &arr[0]),
                        normalize_numeric_json(types, vty, &arr[1]),
                    ]),
                    _ => pair.clone(),
                })
                .collect(),
        ),
        (LfType::Con { .. }, Json::Object(map)) => {
            if let Ok(fields) = types.record_fields(ty) {
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    if let Some((_, fty)) = fields.iter().find(|(name, _)| name == k) {
                        out.insert(k.clone(), normalize_numeric_json(types, fty, v));
                    } else {
                        out.insert(k.clone(), v.clone());
                    }
                }
                return Json::Object(out);
            }
            if let Ok(cons) = types.constructors(ty) {
                if let (Some(tag), Some(v)) =
                    (map.get("tag").and_then(Json::as_str), map.get("value"))
                {
                    if let Some((_, cty)) = cons.iter().find(|(name, _)| name == tag) {
                        let mut out = map.clone();
                        out.insert("value".into(), normalize_numeric_json(types, cty, v));
                        return Json::Object(out);
                    }
                }
            }
            val.clone()
        }
        _ => val.clone(),
    }
}
