//! Package vetting and preference queries (`vetting_list`, `vetting_update`, `preferred_packages`).

use std::collections::BTreeMap;

use serde_json::{json, Map, Value as Json};

use crate::http::{HttpRequest, HttpResponse};
use crate::service::{ApiError, ExecutionService, ProtocolCommitter, ProtocolVettedPackage};
use crate::v2_commands::{canton_error, Kind, SYNCHRONIZER};

use super::{
    logical_sync_id, vetted_entry_json, vetted_json, vetted_packages_on, PackageRec, Packages,
};

type VettedBoundsMap = BTreeMap<String, (Option<String>, Option<String>)>;
type VettingDeltaMap = BTreeMap<String, (bool, Option<String>, Option<String>)>;

/// Formats a topology timestamp (microseconds since Unix epoch) as RFC 3339 matching Java
/// `Instant.toString` (omitting `.000000` on whole seconds).
fn format_vetting_timestamp(micros: i64) -> String {
    let text = crate::v2_commands::rfc3339_from_micros(micros);
    match text.strip_suffix(".000000Z") {
        Some(prefix) => format!("{prefix}Z"),
        None => text,
    }
}

/// Ensures every DAR loaded into `v2_state().loaded_dars` (e.g. boot `--dar` or restored DARs)
/// has its constituent DALF packages registered in `v2_state().packages` so metadata lookup and
/// vetting updates can resolve them.
pub(super) fn hydrate_loaded_dars_into_packages(service: &ExecutionService, default_vetted: bool) {
    let loaded_dars = service
        .v2_state()
        .loaded_dars
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if loaded_dars.is_empty() {
        return;
    }
    let missing_dars: Vec<_> = {
        let known = service
            .v2_state()
            .packages
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        loaded_dars
            .into_iter()
            .filter(|dar| dar.package_ids.iter().any(|id| !known.contains_key(id)))
            .collect()
    };
    if missing_dars.is_empty() {
        return;
    }
    for dar in missing_dars {
        let Ok(payloads) = lf_archive::dalf_payloads(&dar.bytes) else {
            continue;
        };
        let dalf_meta = lf_archive::parse_shared_dar(std::io::Cursor::new(dar.bytes.as_ref()))
            .ok()
            .map(|l| l.archive.dalfs)
            .unwrap_or_default();
        let mut known = service
            .v2_state()
            .packages
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for (id, payload) in payloads {
            if let Some(rec) = known.get_mut(&id) {
                if rec.payload.is_empty() {
                    rec.payload = payload;
                }
                continue;
            }
            let meta = dalf_meta.iter().find(|d| d.package_id == id);
            let (fallback_name, fallback_ver) =
                service.package_name_and_version(&id).unwrap_or_default();
            let name = meta
                .and_then(|d| d.package_name.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or(fallback_name);
            let version = meta
                .and_then(|d| d.package_version.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or(fallback_ver);
            known.insert(
                id,
                PackageRec {
                    payload,
                    name,
                    version,
                    known_since: crate::v2_commands::now_rfc3339(),
                    vetted: default_vetted,
                    valid_from: None,
                    valid_until: None,
                },
            );
        }
    }
}

/// Synchronizes `v2_state().packages[*].vetted`, validity windows, and `vetting_serial` from the
/// backing protocol committer's authoritative topology state on startup/attach (U-61-R2-F3).
pub(crate) fn sync_v2_packages_from_topology(
    service: &ExecutionService,
    committer: &dyn ProtocolCommitter,
) {
    let states = committer.all_vetted_states();
    let Some(primary) = states.first() else {
        return;
    };
    hydrate_loaded_dars_into_packages(service, false);
    if primary.serial == 0 && primary.packages.is_empty() {
        return;
    }
    let topo_map: VettedBoundsMap = primary
        .packages
        .iter()
        .map(|p| {
            (
                p.package_id.clone(),
                (
                    p.valid_from_micros.map(format_vetting_timestamp),
                    p.valid_until_micros.map(format_vetting_timestamp),
                ),
            )
        })
        .collect();
    let state = service.v2_state();
    let mut known = state.packages.lock().unwrap_or_else(|e| e.into_inner());
    for (id, rec) in known.iter_mut() {
        if let Some((vf, vu)) = topo_map.get(id) {
            rec.vetted = true;
            rec.valid_from = vf.clone();
            rec.valid_until = vu.clone();
        } else {
            rec.vetted = false;
            rec.valid_from = None;
            rec.valid_until = None;
        }
    }
    for (id, (vf, vu)) in &topo_map {
        if !known.contains_key(id) {
            let (name, version) = service.package_name_and_version(id).unwrap_or_default();
            known.insert(
                id.clone(),
                PackageRec {
                    payload: Vec::new(),
                    name,
                    version,
                    known_since: crate::v2_commands::now_rfc3339(),
                    vetted: true,
                    valid_from: vf.clone(),
                    valid_until: vu.clone(),
                },
            );
        }
    }
    drop(known);
    let mut serial_guard = state
        .vetting_serial
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *serial_guard = primary.serial;
}

/// `POST /v2/package-vetting/list`: the packages the participant has vetted on its synchronizer(s),
/// optionally filtered by synchronizer id, package id, or package-name prefix.
pub fn vetting_list(service: &ExecutionService, req: &HttpRequest) -> HttpResponse {
    let body: Json = serde_json::from_slice(&req.body).unwrap_or(Json::Null);
    let filter = body.get("packageMetadataFilter").unwrap_or(&Json::Null);
    let strings = |obj: &Json, key: &str| -> Vec<String> {
        obj.get(key)
            .and_then(Json::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    let (ids, prefixes) = (
        strings(filter, "packageIds"),
        strings(filter, "packageNamePrefixes"),
    );
    let topo_filter = body.get("topologyFilter").unwrap_or(&Json::Null);
    let sync_filter = strings(topo_filter, "synchronizerIds");

    let proto_states = service.protocol_all_vetted_states();
    if !proto_states.is_empty() {
        // [CANTON-NOTE: INVARIANT] Skip hydrating `loaded_dars` into `v2_state().packages` while a
        // concurrent DAR upload/removal holds `vetting_update_lock`, so uncommitted DARs can never
        // be copied into `v2_state().packages` and leak past rollback (U-64-R1-F3).
        if let Ok(_guard) = service.v2_state().vetting_update_lock.try_lock() {
            hydrate_loaded_dars_into_packages(service, false);
        }
        let known = service
            .v2_state()
            .packages
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let participant_id = service.v2_state().participant_id();
        let mut groups = Vec::new();
        for sync_state in proto_states {
            if !sync_filter.is_empty()
                && !sync_filter.iter().any(|wanted| {
                    wanted == &sync_state.synchronizer_id
                        || logical_sync_id(wanted) == logical_sync_id(&sync_state.synchronizer_id)
                })
            {
                continue;
            }
            let by_id: BTreeMap<String, (Option<String>, Option<String>)> = sync_state
                .packages
                .iter()
                .map(|p| {
                    (
                        p.package_id.clone(),
                        (
                            p.valid_from_micros.map(format_vetting_timestamp),
                            p.valid_until_micros.map(format_vetting_timestamp),
                        ),
                    )
                })
                .collect();
            let packages: Vec<Json> = by_id
                .iter()
                .filter(|(id, _)| {
                    let name = known.get(*id).map_or("", |r| r.name.as_str());
                    (ids.is_empty() || ids.contains(id))
                        && (prefixes.is_empty()
                            || prefixes.iter().any(|p| name.starts_with(p.as_str())))
                })
                .map(|(id, (vf, vu))| {
                    let (name, version) = known
                        .get(id)
                        .map(|r| (r.name.as_str(), r.version.as_str()))
                        .unwrap_or(("", ""));
                    vetted_entry_json(id, name, version, vf.as_deref(), vu.as_deref())
                })
                .collect();
            if !packages.is_empty() {
                groups.push(json!({
                    "packages": packages,
                    "participantId": participant_id,
                    "synchronizerId": sync_state.synchronizer_id,
                    "topologySerial": sync_state.serial
                }));
            }
        }
        return HttpResponse::json(
            200,
            &json!({ "vettedPackages": groups, "nextPageToken": "" }),
        );
    }

    let known = service
        .v2_state()
        .packages
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sync_id = service
        .connected_synchronizers()
        .into_iter()
        .next()
        .map_or_else(|| SYNCHRONIZER.to_string(), |(_, id)| id);
    if !sync_filter.is_empty()
        && !sync_filter.iter().any(|wanted| {
            wanted == &sync_id || logical_sync_id(wanted) == logical_sync_id(&sync_id)
        })
    {
        return HttpResponse::json(200, &json!({ "vettedPackages": [], "nextPageToken": "" }));
    }
    let packages: Vec<Json> = known
        .iter()
        .filter(|(id, rec)| {
            rec.vetted
                && (ids.is_empty() || ids.contains(id))
                && (prefixes.is_empty()
                    || prefixes.iter().any(|p| rec.name.starts_with(p.as_str())))
        })
        .map(|(id, rec)| vetted_json(id, rec))
        .collect();
    if packages.is_empty() {
        return HttpResponse::json(200, &json!({ "vettedPackages": [], "nextPageToken": "" }));
    }
    let serial = *service
        .v2_state()
        .vetting_serial
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    HttpResponse::json(
        200,
        &json!({
            "vettedPackages": [{
                "packages": packages,
                "participantId": service.v2_state().participant_id(),
                "synchronizerId": sync_id,
                "topologySerial": serial
            }],
            "nextPageToken": ""
        }),
    )
}

/// Registers DALF packages from an adopted official participant DAR into `v2_state().packages`
/// so `/v2/packages/{id}` and `/v2/package-vetting/list` expose pre-existing vetted packages.
#[cfg(feature = "protocol")]
pub(crate) fn adopt_dar_packages(
    service: &ExecutionService,
    info: &crate::service::DarPackageInfo,
    bytes: &[u8],
) {
    let Ok(payloads) = lf_archive::dalf_payloads(bytes) else {
        return;
    };
    let mut known = service
        .v2_state()
        .packages
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for (id, payload) in payloads {
        if known.contains_key(&id) {
            continue;
        }
        let meta = info.dalfs.iter().find(|d| d.package_id == id);
        known.insert(
            id,
            PackageRec {
                payload,
                name: meta
                    .and_then(|d| d.package_name.clone())
                    .unwrap_or_default(),
                version: meta
                    .and_then(|d| d.package_version.clone())
                    .unwrap_or_default(),
                known_since: crate::v2_commands::now_rfc3339(),
                vetted: true,
                valid_from: None,
                valid_until: None,
            },
        );
    }
}

/// A response whose `context` is exactly the given entries (the errors below each name their own keys).
fn error_with_context(
    status: u16,
    code: &str,
    cause: String,
    category: u64,
    grpc: u64,
    context: &[(&str, String)],
) -> HttpResponse {
    let mut ctx = Map::new();
    for (k, v) in context {
        ctx.insert((*k).to_string(), json!(v));
    }
    ctx.insert("participant".into(), json!("rust"));
    ctx.insert("category".into(), json!(category.to_string()));
    ctx.insert("tid".into(), json!("0000000000000000"));
    HttpResponse::json(
        status,
        &json!({
            "code": code,
            "cause": cause,
            "correlationId": null,
            "traceId": "0000000000000000",
            "context": ctx,
            "resources": [],
            "errorCategory": category,
            "grpcCodeValue": grpc,
            "retryInfo": null,
            "definiteAnswer": null
        }),
    )
}

/// The ids of the packages a vetting reference (`packageId`, or `packageName` and optionally `packageVersion`) names.
fn resolve(known: &Packages, reference: &Json) -> Result<Vec<String>, HttpResponse> {
    let text = |k: &str| reference.get(k).and_then(Json::as_str).unwrap_or("");
    let (id, name, version) = (
        text("packageId"),
        text("packageName"),
        text("packageVersion"),
    );
    let hits: Vec<String> = known
        .iter()
        .filter(|(pid, r)| {
            if id.is_empty() {
                r.name == name && (version.is_empty() || r.version == version)
            } else {
                pid.as_str() == id
            }
        })
        .map(|(pid, _)| pid.clone())
        .collect();
    if !hits.is_empty() {
        return Ok(hits);
    }
    let (reference, reason) = if id.is_empty() {
        (
            format!("package-name: '{name}'"),
            format!("No packages with package name {name}"),
        )
    } else {
        (
            format!("package-id: '{id}'"),
            format!("No packages with package ID {id}"),
        )
    };
    let resp = error_with_context(
        404,
        "UNRESOLVED_VETTING_REFERENCE",
        format!("The vetted package reference {reference} does not match any package in the package store. Reason: {reason}"),
        11,
        5,
        &[("reason", reason), ("reference", reference)],
    );
    Err(resp)
}

pub(super) fn api_error_response(err: &ApiError) -> HttpResponse {
    match err {
        ApiError::SynchronizerRejected {
            code,
            cause,
            grpc_code,
            http_status,
            category,
            ..
        } => error_with_context(
            *http_status,
            code,
            cause.clone(),
            *category,
            (*grpc_code).max(0) as u64,
            &[],
        ),
        other => error_with_context(
            409,
            "PACKAGE_VETTING_FAILED",
            format!("Failed to synchronize vetted packages with topology: {other}"),
            9,
            9,
            &[],
        ),
    }
}

/// Resolves the target synchronizer for non-protocol / mock committers per Canton 3.7.2
/// `CantonSyncService.autoDetectSynchronizer` (`CantonSyncService.scala:843-882`).
pub(super) fn resolve_mock_synchronizer(
    service: &ExecutionService,
    synchronizer_id: Option<&str>,
) -> Result<String, HttpResponse> {
    let connected = service.connected_synchronizers();
    if let Some(req) = synchronizer_id.filter(|s| !s.is_empty()) {
        let req_logical = logical_sync_id(req);
        if let Some((_, id)) = connected
            .iter()
            .find(|(_, id)| id == req || logical_sync_id(id) == req_logical)
        {
            return Ok(id.clone());
        }
        return Err(error_with_context(
            400,
            "PACKAGE_SERVICE_NOT_CONNECTED_TO_SYNCHRONIZER",
            format!(
                "Cannot upload a dar because the participant is not connected to synchronizer '{req}'."
            ),
            9,
            9,
            &[],
        ));
    }
    match connected.as_slice() {
        [(_, single)] => Ok(single.clone()),
        [] => Err(error_with_context(
            400,
            "PACKAGE_SERVICE_CANNOT_AUTODETECT_SYNCHRONIZER",
            "Cannot autodetect synchronizer: no synchronizers currently connected".into(),
            9,
            9,
            &[],
        )),
        many => {
            let names: Vec<&str> = many.iter().map(|(_, id)| id.as_str()).collect();
            Err(error_with_context(
                400,
                "PACKAGE_SERVICE_CANNOT_AUTODETECT_SYNCHRONIZER",
                format!(
                    "Cannot autodetect synchronizer: currently connected synchronizers {}",
                    names.join(", ")
                ),
                9,
                9,
                &[],
            ))
        }
    }
}

fn invalid_expected_serial(reason: impl Into<String>) -> HttpResponse {
    error_with_context(
        400,
        "PROTO_DESERIALIZATION_FAILURE",
        "Deserialization of protobuf message failed".into(),
        8,
        3,
        &[("reason", reason.into())],
    )
}

/// Checks `expectedTopologySerial` (`Prior`, `NoPrior`, or `Empty`/absent) against `serial`
/// (`0` = `None` / no prior mapping) per Canton 3.7.2 `PriorTopologySerial.fromProto`
/// (`ledger/api/package.scala:937-951`), `PackageOps.checkCurrentSerial` (`PackageOps.scala:391-418`),
/// `TopologyManagerError.SerialMismatch` (`TopologyManagerError.scala:278-289`), and
/// `JsPackageCodecs` (`JsPackageService.scala:309-326`, U-61-R4-F4).
fn check_expected_serial(body: &Json, serial: u64) -> Result<(), HttpResponse> {
    let Some(expected_obj_val) = body.get("expectedTopologySerial") else {
        return Ok(());
    };
    if expected_obj_val.is_null() {
        return Ok(());
    }
    let Some(expected_obj) = expected_obj_val.as_object() else {
        return Err(invalid_expected_serial(
            "InvalidType(expectedTopologySerial: expected object)",
        ));
    };
    let Some(serial_val) = expected_obj.get("serial") else {
        return Ok(());
    };
    if serial_val.is_null() {
        return Ok(());
    }
    let Some(serial_obj) = serial_val.as_object() else {
        return Err(invalid_expected_serial(
            "InvalidType(expectedTopologySerial.serial: expected object)",
        ));
    };
    if serial_obj.is_empty() {
        return Ok(());
    }
    if serial_obj.len() > 1 {
        return Err(invalid_expected_serial(
            "MultipleOneofVariants(expectedTopologySerial.serial)",
        ));
    }
    let Some((variant, payload)) = serial_obj.iter().next() else {
        return Ok(());
    };
    let actual = if serial == 0 {
        "None".to_string()
    } else {
        format!("Some({serial})")
    };
    match variant.as_str() {
        "Empty" => Ok(()),
        "NoPrior" => {
            if !payload.is_null() && !payload.is_object() {
                return Err(invalid_expected_serial(format!(
                    "InvalidType(expectedTopologySerial.serial.NoPrior: {payload})"
                )));
            }
            if serial > 0 {
                return Err(error_with_context(
                    400,
                    "TOPOLOGY_SERIAL_MISMATCH",
                    format!("The provided serial {actual} did not match the expected serial None."),
                    9,
                    9,
                    &[("expected", "None".to_string()), ("actual", actual)],
                ));
            }
            Ok(())
        }
        "Prior" => {
            let Some(prior_val) = payload.as_object().and_then(|o| o.get("value")) else {
                return Err(invalid_expected_serial(
                    "FieldNotSet(expectedTopologySerial.serial.Prior.value)",
                ));
            };
            let Some(expected) = prior_val
                .as_u64()
                .filter(|&v| v >= 1 && v <= u64::from(u32::MAX))
            else {
                return Err(invalid_expected_serial(format!(
                    "InvalidPositiveInt(expectedTopologySerial.serial.Prior.value: {prior_val})"
                )));
            };
            if serial == 0 || expected != serial {
                return Err(error_with_context(
                    400,
                    "TOPOLOGY_SERIAL_MISMATCH",
                    format!(
                        "The provided serial {actual} did not match the expected serial Some({expected})."
                    ),
                    9,
                    9,
                    &[("expected", format!("Some({expected})")), ("actual", actual)],
                ));
            }
            Ok(())
        }
        other => Err(invalid_expected_serial(format!(
            "UnknownOneofVariant(expectedTopologySerial.serial.{other})"
        ))),
    }
}

/// Parses an RFC 3339 timestamp (`Z` or `±HH:MM` offset, optional fractional seconds) into UTC
/// microseconds since Unix epoch without panicking on non-ASCII or malformed inputs.
fn parse_vetting_timestamp_micros(raw: &str) -> Option<i64> {
    if !raw.is_ascii() {
        return None;
    }
    if let Some(micros) = crate::admin_state::parse_rfc3339_micros(raw) {
        return Some(micros);
    }
    if raw.len() < 7 {
        return None;
    }
    let (prefix, tz) = raw.split_at(raw.len() - 6);
    let sign: i64 = match tz.as_bytes() {
        [b'+', ..] => 1,
        [b'-', ..] => -1,
        _ => return None,
    };
    let (tz_h, tz_m) = tz[1..].split_once(':')?;
    if tz_h.len() != 2 || tz_m.len() != 2 {
        return None;
    }
    let (h, m): (i64, i64) = (tz_h.parse().ok()?, tz_m.parse().ok()?);
    if !(0..=23).contains(&h) || !(0..=59).contains(&m) {
        return None;
    }
    let local_micros = crate::admin_state::parse_rfc3339_micros(&format!("{prefix}Z"))?;
    let offset_micros = sign * (h * 3600 + m * 60) * 1_000_000;
    local_micros.checked_sub(offset_micros)
}

/// Parses an optional RFC 3339 bound and returns `(micros, canonical_rfc3339)` normalized via
/// `format_vetting_timestamp` so equivalent representations (e.g. `.000000Z` vs `Z` vs `+00:00`)
/// compare equal without bumping `topologySerial` (U-61-R3-F2).
fn parse_optional_bound(value: &Json, field: &str) -> Result<Option<(i64, String)>, HttpResponse> {
    let Some(raw) = value
        .get(field)
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let Some(micros) = parse_vetting_timestamp_micros(raw) else {
        return Err(error_with_context(
            400,
            "PROTO_DESERIALIZATION_FAILURE",
            "Deserialization of protobuf message failed".into(),
            8,
            3,
            &[("reason", format!("InvalidTimestamp({field}: {raw})"))],
        ));
    };
    Ok(Some((micros, format_vetting_timestamp(micros))))
}

/// Converts vetted entries from `known` (excluding `exclude`) into `ProtocolVettedPackage` items
/// while preserving each package's validity bounds (`admin_unvet_dar`, `admin_remove_dar`).
pub(super) fn protocol_entries_from_known(
    known: &Packages,
    exclude: &std::collections::BTreeSet<String>,
) -> Vec<ProtocolVettedPackage> {
    known
        .iter()
        .filter(|(id, rec)| rec.vetted && !exclude.contains(*id))
        .map(|(id, rec)| ProtocolVettedPackage {
            package_id: id.clone(),
            valid_from_micros: rec
                .valid_from
                .as_deref()
                .and_then(parse_vetting_timestamp_micros),
            valid_until_micros: rec
                .valid_until
                .as_deref()
                .and_then(parse_vetting_timestamp_micros),
        })
        .collect()
}

/// Applies `changes` onto `current_entries`, returning `(next_entries, deltas)` where `deltas`
/// contains ONLY the package IDs explicitly targeted by `changes`.
fn apply_vetting_changes(
    body: &Json,
    known: &Packages,
    current_entries: &VettedBoundsMap,
) -> Result<(VettedBoundsMap, VettingDeltaMap), HttpResponse> {
    let mut next_entries = current_entries.clone();
    let mut deltas = BTreeMap::new();
    for change in body
        .get("changes")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
    {
        let Some(op) = change.get("operation").and_then(Json::as_object) else {
            return Err(error_with_context(
                400,
                "PROTO_DESERIALIZATION_FAILURE",
                "Deserialization of protobuf message failed".into(),
                8,
                3,
                &[("reason", "FieldNotSet(operation)".into())],
            ));
        };
        let (kind, value) = op
            .iter()
            .next()
            .map(|(k, v)| (k.as_str(), &v["value"]))
            .unwrap_or(("", &Json::Null));
        match kind {
            "Vet" | "Unvet" => {
                let vet = kind == "Vet";
                let valid_from_bound = if vet {
                    parse_optional_bound(value, "newValidFromInclusive")?
                } else {
                    None
                };
                let valid_until_bound = if vet {
                    parse_optional_bound(value, "newValidUntilExclusive")?
                } else {
                    None
                };
                // [CANTON-NOTE: SEMANTICS] Canton 3.7.2 `VettedPackages.create`
                // (`TopologyMapping.scala:1868-1884`, `PackageOps.scala:516-520`) rejects any
                // empty validity period (`validFromInclusive >= validUntilExclusive`) with
                // `TOPOLOGY_INVALID_MAPPING` (U-61-R3-F2).
                if let (Some((from_us, from_str)), Some((until_us, until_str))) =
                    (&valid_from_bound, &valid_until_bound)
                {
                    if from_us >= until_us {
                        return Err(error_with_context(
                            400,
                            "TOPOLOGY_INVALID_MAPPING",
                            format!(
                                "The topology transaction was rejected due to an invalid mapping: packages with empty validity period: validFromInclusive ({from_str}) >= validUntilExclusive ({until_str})"
                            ),
                            8,
                            3,
                            &[],
                        ));
                    }
                }
                let valid_from = valid_from_bound.map(|(_, s)| s);
                let valid_until = valid_until_bound.map(|(_, s)| s);
                for reference in value
                    .get("packages")
                    .and_then(Json::as_array)
                    .into_iter()
                    .flatten()
                {
                    let ids = resolve(known, reference)?;
                    for id in ids {
                        if vet {
                            next_entries
                                .insert(id.clone(), (valid_from.clone(), valid_until.clone()));
                            deltas.insert(id, (true, valid_from.clone(), valid_until.clone()));
                        } else {
                            next_entries.remove(&id);
                            deltas.insert(id, (false, None, None));
                        }
                    }
                }
            }
            _ => {
                return Err(error_with_context(
                    400,
                    "PROTO_DESERIALIZATION_FAILURE",
                    "Deserialization of protobuf message failed".into(),
                    8,
                    3,
                    &[("reason", "FieldNotSet(operation)".into())],
                ));
            }
        }
    }
    Ok((next_entries, deltas))
}

fn to_protocol_entries(entries: &VettedBoundsMap) -> Vec<ProtocolVettedPackage> {
    entries
        .iter()
        .map(|(id, (vf, vu))| ProtocolVettedPackage {
            package_id: id.clone(),
            valid_from_micros: vf
                .as_deref()
                .and_then(crate::admin_state::parse_rfc3339_micros),
            valid_until_micros: vu
                .as_deref()
                .and_then(crate::admin_state::parse_rfc3339_micros),
        })
        .collect()
}

fn apply_deltas_to_known(known: &mut Packages, deltas: &VettingDeltaMap) {
    for (id, (vet, vf, vu)) in deltas {
        if let Some(rec) = known.get_mut(id) {
            rec.vetted = *vet;
            rec.valid_from = vf.clone();
            rec.valid_until = vu.clone();
        }
    }
}

/// `POST /v2/package-vetting/update`: vets or unvets packages; the topology serial moves on when
/// the vetted set or validity bounds change.
///
/// [CANTON-NOTE: SEMANTICS] Serialized via `V2State::vetting_update_lock` (mirroring Canton 3.7.2
/// `PackageOpsImpl.vettingExecutionQueue`), enforces `CantonSyncService.autoDetectSynchronizer`,
/// reads per-synchronizer topology state when backed by a protocol node, and applies ONLY targeted
/// package deltas to `v2_state().packages` after network sync so concurrent DAR uploads are never
/// clobbered (U-61-R2-F1, U-61-R2-F2, U-61-R2-F5).
pub fn vetting_update(service: &ExecutionService, req: &HttpRequest) -> HttpResponse {
    let body: Json = serde_json::from_slice(&req.body).unwrap_or(Json::Null);
    let sync_id = body
        .get("synchronizerId")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty());
    let dry_run = body.get("dryRun").and_then(Json::as_bool).unwrap_or(false);
    let state = service.v2_state();
    let _update_guard = super::lock_vetting_update(service);

    // Protocol mode: resolve target synchronizer and read its authoritative topology vetting state.
    if let Some(topo_res) = service.protocol_vetted_state(sync_id) {
        let topo_state = match topo_res {
            Ok(s) => s,
            Err(err) => return api_error_response(&err),
        };
        hydrate_loaded_dars_into_packages(service, false);
        let serial = topo_state.serial;
        if let Err(resp) = check_expected_serial(&body, serial) {
            return resp;
        }
        let resolved_sync_id = topo_state.synchronizer_id;
        let current_entries: VettedBoundsMap = topo_state
            .packages
            .iter()
            .map(|p| {
                (
                    p.package_id.clone(),
                    (
                        p.valid_from_micros.map(format_vetting_timestamp),
                        p.valid_until_micros.map(format_vetting_timestamp),
                    ),
                )
            })
            .collect();
        let (past, new, next_entries, deltas, changed, new_serial) = {
            let known = state.packages.lock().unwrap_or_else(|e| e.into_inner());
            let (next_entries, deltas) =
                match apply_vetting_changes(&body, &known, &current_entries) {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
            let changed = next_entries != current_entries;
            let new_serial = if changed { serial + 1 } else { serial };
            // [CANTON-NOTE: SEMANTICS] Mirror Canton 3.7.2 `PackageOps.modifyVettedPackages`
            // (`PackageOps.scala:446-502`): when no prior `VettedPackages` mapping exists
            // (`serial == 0`), `pastVettedPackages` is `None` (`null` in JSON, U-61-R4-F9).
            let past = if serial == 0 {
                Json::Null
            } else {
                vetted_packages_on(service, &known, &current_entries, &resolved_sync_id, serial)
            };
            let new = vetted_packages_on(
                service,
                &known,
                &next_entries,
                &resolved_sync_id,
                new_serial,
            );
            (past, new, next_entries, deltas, changed, new_serial)
        };
        if changed && !dry_run {
            let proto_entries = to_protocol_entries(&next_entries);
            if let Err(err) = service.sync_vetted_entries(Some(&resolved_sync_id), &proto_entries) {
                return api_error_response(&err);
            }
            let is_primary = service
                .protocol_all_vetted_states()
                .first()
                .is_some_and(|s| s.synchronizer_id == resolved_sync_id);
            if is_primary {
                let mut known = state.packages.lock().unwrap_or_else(|e| e.into_inner());
                apply_deltas_to_known(&mut known, &deltas);
                drop(known);
                let mut serial_guard = state
                    .vetting_serial
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *serial_guard = (*serial_guard).max(new_serial);
            }
        }
        return HttpResponse::json(
            200,
            &json!({ "pastVettedPackages": past, "newVettedPackages": new }),
        );
    }

    // Non-protocol / mock committer mode.
    let resolved_sync_id = match resolve_mock_synchronizer(service, sync_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let (past, new, next_entries, deltas, changed, serial, new_serial) = {
        let known = state.packages.lock().unwrap_or_else(|e| e.into_inner());
        let serial_guard = state
            .vetting_serial
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let serial = *serial_guard;
        if let Err(resp) = check_expected_serial(&body, serial) {
            return resp;
        }
        let current_entries: VettedBoundsMap = known
            .iter()
            .filter(|(_, r)| r.vetted)
            .map(|(id, r)| (id.clone(), (r.valid_from.clone(), r.valid_until.clone())))
            .collect();
        let (next_entries, deltas) = match apply_vetting_changes(&body, &known, &current_entries) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        let changed = next_entries != current_entries;
        let new_serial = if changed { serial + 1 } else { serial };
        let past = if serial == 0 {
            Json::Null
        } else {
            vetted_packages_on(service, &known, &current_entries, &resolved_sync_id, serial)
        };
        let new = vetted_packages_on(
            service,
            &known,
            &next_entries,
            &resolved_sync_id,
            new_serial,
        );
        (past, new, next_entries, deltas, changed, serial, new_serial)
    };
    if changed && !dry_run {
        let proto_entries = to_protocol_entries(&next_entries);
        if let Err(err) = service.sync_vetted_entries(Some(&resolved_sync_id), &proto_entries) {
            return api_error_response(&err);
        }
        let mut known = state.packages.lock().unwrap_or_else(|e| e.into_inner());
        apply_deltas_to_known(&mut known, &deltas);
        drop(known);
        let mut serial_guard = state
            .vetting_serial
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if *serial_guard == serial {
            *serial_guard = new_serial;
        } else {
            *serial_guard += 1;
        }
    }
    HttpResponse::json(
        200,
        &json!({ "pastVettedPackages": past, "newVettedPackages": new }),
    )
}

fn missing(field: &str) -> HttpResponse {
    canton_error(
        Kind::Ctx {
            submission: false,
            definite: true,
            field: None,
            retry: None,
        },
        400,
        "MISSING_FIELD",
        format!("The submitted command is missing a mandatory field: {field}"),
        8,
        3,
        json!([]),
    )
    .with_field(field)
}

trait WithField {
    fn with_field(self, field: &str) -> Self;
}

impl WithField for HttpResponse {
    /// Adds `field_name` to the context of a `MISSING_FIELD` body.
    fn with_field(mut self, field: &str) -> Self {
        if let Ok(mut j) = serde_json::from_slice::<Json>(&self.body) {
            j["context"]["field_name"] = json!(field);
            self.body = j.to_string().into_bytes();
            self.headers
                .insert("Content-Length".into(), self.body.len().to_string());
        }
        self
    }
}

/// `POST /v2/interactive-submission/preferred-packages`: the highest vetted version of each requested package name.
pub fn preferred_packages(service: &ExecutionService, req: &HttpRequest) -> HttpResponse {
    let body: Json = serde_json::from_slice(&req.body).unwrap_or(Json::Null);
    let reqs: Vec<Json> = body
        .get("packageVettingRequirements")
        .and_then(Json::as_array)
        .cloned()
        .unwrap_or_default();
    if reqs.is_empty() {
        return missing("package_vetting_requirements/packageVettingRequirements");
    }
    for r in &reqs {
        if r.get("parties")
            .and_then(Json::as_array)
            .is_none_or(|p| p.is_empty())
        {
            return missing("parties");
        }
        if r.get("packageName")
            .and_then(Json::as_str)
            .is_none_or(str::is_empty)
        {
            return missing("package_name/packageName");
        }
    }
    if let Some(sync) = body
        .get("synchronizerId")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
    {
        if sync != SYNCHRONIZER {
            let reason = format!(
                "cannot resolve to physical synchronizer; ensure the node is connected to {sync}"
            );
            return error_with_context(
                400,
                "INVALID_PRESCRIBED_SYNCHRONIZER_ID",
                format!("Cannot submit transaction to prescribed synchronizer `{sync}` because: {reason}"),
                9,
                9,
                &[("reason", reason), ("synchronizerId", sync.to_string())],
            );
        }
    }
    let state = service.v2_state();
    let allocated = state
        .parties
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let unknown: Vec<String> = reqs
        .iter()
        .flat_map(|r| r["parties"].as_array().cloned().unwrap_or_default())
        .filter_map(|p| p.as_str().map(String::from))
        .filter(|p| !allocated.contains(p))
        .collect();
    if !unknown.is_empty() {
        return error_with_context(
            404,
            "UNKNOWN_INFORMEES",
            "The participant is not connected to any synchronizer where the given informees are known.".into(),
            11,
            5,
            &[
                ("unknownInformees", format!("Set({})", unknown.join(", "))),
                ("definite_answer", "false".into()),
            ],
        );
    }
    let known = state.packages.lock().unwrap_or_else(|e| e.into_inner());
    let names: Vec<String> = reqs
        .iter()
        .filter_map(|r| r["packageName"].as_str().map(String::from))
        .collect();
    let missing_names: Vec<&String> = names
        .iter()
        .filter(|n| !known.values().any(|r| &r.name == *n))
        .collect();
    if !missing_names.is_empty() {
        return canton_error(
            Kind::Ctx { submission: false, definite: true, field: None, retry: None },
            404,
            "PACKAGE_NAMES_NOT_FOUND",
            format!(
                "The following package names do not match upgradable packages uploaded on this participant: [{}].",
                missing_names.iter().map(|n| n.as_str()).collect::<Vec<_>>().join(", ")
            ),
            11,
            5,
            json!([]),
        );
    }
    let mut refs = Vec::new();
    for name in &names {
        let best = known
            .iter()
            .filter(|(_, r)| r.vetted && &r.name == name)
            .max_by(|a, b| a.1.version.cmp(&b.1.version));
        let Some((id, rec)) = best else {
            return canton_error(
                Kind::Ctx { submission: false, definite: true, field: None, retry: None },
                400,
                "NO_PREFERRED_PACKAGES_FOUND",
                format!("Failed to compute package preferences. Reason: No synchronizer satisfies the vetting requirements. Discarded synchronizers: List(({SYNCHRONIZER},No package with package-name '{name}' is consistently vetted by all hosting participants of the requested parties.))"),
                9,
                9,
                json!([]),
            );
        };
        refs.push(
            json!({ "packageId": id, "packageName": rec.name, "packageVersion": rec.version }),
        );
    }
    HttpResponse::json(
        200,
        &json!({ "synchronizerId": SYNCHRONIZER, "packageReferences": refs }),
    )
}

/// `GET` / `POST /v2/package-vetting`: lists vetted packages (`GET`) or updates vetting (`POST`).
pub fn vetting_root(service: &ExecutionService, req: &HttpRequest) -> HttpResponse {
    if req.method == "POST" {
        return vetting_update(service, req);
    }
    if req.body.is_empty() {
        let mut filter = Map::new();
        if let Some(pkgs) = req.query_params.get("packageIds") {
            let ids: Vec<&str> = pkgs
                .split(['\x1f', ','])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if !ids.is_empty() {
                filter.insert("packageIds".into(), json!(ids));
            }
        }
        let mut list_req = Map::new();
        if !filter.is_empty() {
            list_req.insert("packageMetadataFilter".into(), Json::Object(filter));
        }
        let mut cloned = req.clone();
        cloned.body =
            serde_json::to_vec(&Json::Object(list_req)).unwrap_or_else(|_| b"{}".to_vec());
        vetting_list(service, &cloned)
    } else {
        vetting_list(service, req)
    }
}

/// `GET` / `POST /v2/interactive-submission/preferred-package-version`.
pub fn preferred_package_version(service: &ExecutionService, req: &HttpRequest) -> HttpResponse {
    let body: Json = if req.body.is_empty() {
        Json::Null
    } else {
        serde_json::from_slice(&req.body).unwrap_or(Json::Null)
    };
    let package_name = req
        .query_params
        .get("package-name")
        .or_else(|| req.query_params.get("packageName"))
        .cloned()
        .or_else(|| {
            body.get("packageName")
                .and_then(Json::as_str)
                .map(String::from)
        })
        .unwrap_or_default();
    if package_name.is_empty() {
        return missing("package-name");
    }
    let sync_param = req
        .query_params
        .get("synchronizer-id")
        .or_else(|| req.query_params.get("synchronizerId"))
        .cloned()
        .or_else(|| {
            body.get("synchronizerId")
                .and_then(Json::as_str)
                .map(String::from)
        })
        .filter(|s| !s.is_empty());
    let state = service.v2_state();
    let active_sync = state.synchronizer_id();
    if let Some(ref sync) = sync_param {
        if sync != &active_sync && sync != SYNCHRONIZER {
            let reason = format!(
                "cannot resolve to physical synchronizer; ensure the node is connected to {sync}"
            );
            return error_with_context(
                400,
                "INVALID_PRESCRIBED_SYNCHRONIZER_ID",
                format!(
                    "Cannot submit transaction to prescribed synchronizer `{sync}` because: {reason}"
                ),
                9,
                9,
                &[("reason", reason), ("synchronizerId", sync.clone())],
            );
        }
    }
    let parties: Vec<String> = req
        .query_params
        .get("parties")
        .map(|raw| {
            raw.split(['\x1f', ','])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_else(|| {
            body.get("parties")
                .and_then(Json::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default()
        });
    if !parties.is_empty() {
        let allocated = state
            .parties
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let unknown: Vec<String> = parties
            .into_iter()
            .filter(|p| !allocated.contains(p))
            .collect();
        if !unknown.is_empty() {
            return error_with_context(
                404,
                "UNKNOWN_INFORMEES",
                "The participant is not connected to any synchronizer where the given informees are known.".into(),
                11,
                5,
                &[
                    ("unknownInformees", format!("Set({})", unknown.join(", "))),
                    ("definite_answer", "false".into()),
                ],
            );
        }
    }
    let known = state.packages.lock().unwrap_or_else(|e| e.into_inner());
    let best = known
        .iter()
        .filter(|(_, r)| r.vetted && r.name == package_name)
        .max_by(|a, b| a.1.version.cmp(&b.1.version));
    match best {
        Some((id, rec)) => HttpResponse::json(
            200,
            &json!({
                "packagePreference": {
                    "packageReference": {
                        "packageId": id,
                        "packageName": rec.name,
                        "packageVersion": rec.version
                    },
                    "synchronizerId": sync_param.unwrap_or(active_sync)
                }
            }),
        ),
        None => HttpResponse::json(200, &json!({})),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_proto_deser_err(body: &Json, serial: u64, label: &str) {
        let Err(err) = check_expected_serial(body, serial) else {
            panic!("{label}: expected PROTO_DESERIALIZATION_FAILURE");
        };
        assert_eq!(err.status, 400, "{label}");
        let parsed: Json = serde_json::from_slice(&err.body).expect("json body");
        assert_eq!(
            parsed["code"],
            json!("PROTO_DESERIALIZATION_FAILURE"),
            "{label}: {parsed}"
        );
        assert_eq!(parsed["errorCategory"], json!(8), "{label}: {parsed}");
        assert_eq!(parsed["grpcCodeValue"], json!(3), "{label}: {parsed}");
    }

    #[test]
    fn check_expected_serial_noprior_accepts_zero_and_rejects_nonzero() {
        for no_prior_val in [json!({}), Json::Null, json!({ "value": {} })] {
            let body = json!({
                "expectedTopologySerial": {
                    "serial": {
                        "NoPrior": no_prior_val
                    }
                }
            });
            assert!(
                check_expected_serial(&body, 0).is_ok(),
                "NoPrior must succeed when current serial is 0 (None)"
            );
            let err = check_expected_serial(&body, 3)
                .expect_err("NoPrior must reject when current serial > 0");
            assert_eq!(err.status, 400);
            let parsed: Json = serde_json::from_slice(&err.body).expect("json body");
            assert_eq!(parsed["code"], json!("TOPOLOGY_SERIAL_MISMATCH"));
            assert_eq!(
                parsed["cause"],
                json!("The provided serial Some(3) did not match the expected serial None.")
            );
            assert_eq!(parsed["context"]["expected"], json!("None"));
            assert_eq!(parsed["context"]["actual"], json!("Some(3)"));
        }
    }

    #[test]
    fn check_expected_serial_prior_checks_zero_and_mismatch() {
        let prior_one = json!({
            "expectedTopologySerial": {
                "serial": {
                    "Prior": { "value": 1 }
                }
            }
        });
        let err_zero = check_expected_serial(&prior_one, 0)
            .expect_err("Prior(1) must reject when current serial is 0 (None)");
        assert_eq!(err_zero.status, 400);
        let parsed_zero: Json = serde_json::from_slice(&err_zero.body).expect("json body");
        assert_eq!(parsed_zero["code"], json!("TOPOLOGY_SERIAL_MISMATCH"));
        assert_eq!(
            parsed_zero["cause"],
            json!("The provided serial None did not match the expected serial Some(1).")
        );
        assert_eq!(parsed_zero["context"]["expected"], json!("Some(1)"));
        assert_eq!(parsed_zero["context"]["actual"], json!("None"));

        assert!(check_expected_serial(&prior_one, 1).is_ok());

        let err_mismatch = check_expected_serial(&prior_one, 2)
            .expect_err("Prior(1) must reject when current serial is 2");
        assert_eq!(err_mismatch.status, 400);
        let parsed_mismatch: Json = serde_json::from_slice(&err_mismatch.body).expect("json body");
        assert_eq!(parsed_mismatch["code"], json!("TOPOLOGY_SERIAL_MISMATCH"));
        assert_eq!(
            parsed_mismatch["cause"],
            json!("The provided serial Some(2) did not match the expected serial Some(1).")
        );
        assert_eq!(parsed_mismatch["context"]["expected"], json!("Some(1)"));
        assert_eq!(parsed_mismatch["context"]["actual"], json!("Some(2)"));

        // Absent / null / Empty variants impose no CAS check (`PriorTopologySerial.Serial.Empty`).
        for noop in [
            json!({}),
            json!({ "expectedTopologySerial": null }),
            json!({ "expectedTopologySerial": {} }),
            json!({ "expectedTopologySerial": { "serial": null } }),
            json!({ "expectedTopologySerial": { "serial": {} } }),
            json!({ "expectedTopologySerial": { "serial": { "Empty": {} } } }),
        ] {
            assert!(check_expected_serial(&noop, 0).is_ok(), "{noop}");
            assert!(check_expected_serial(&noop, 4).is_ok(), "{noop}");
        }
    }

    #[test]
    fn check_expected_serial_rejects_invalid_and_unknown_variants_fail_closed() {
        let invalid_cases = [
            (
                "Prior(0)",
                json!({ "expectedTopologySerial": { "serial": { "Prior": { "value": 0 } } } }),
            ),
            (
                "Prior(-1)",
                json!({ "expectedTopologySerial": { "serial": { "Prior": { "value": -1 } } } }),
            ),
            (
                "Prior(> u32::MAX)",
                json!({ "expectedTopologySerial": { "serial": { "Prior": { "value": 4_294_967_296_u64 } } } }),
            ),
            (
                "Prior(string)",
                json!({ "expectedTopologySerial": { "serial": { "Prior": { "value": "1" } } } }),
            ),
            (
                "Prior(missing value)",
                json!({ "expectedTopologySerial": { "serial": { "Prior": {} } } }),
            ),
            (
                "Unknown variant",
                json!({ "expectedTopologySerial": { "serial": { "Unknown": {} } } }),
            ),
            (
                "Multiple oneof variants",
                json!({ "expectedTopologySerial": { "serial": { "NoPrior": {}, "Prior": { "value": 1 } } } }),
            ),
            (
                "Non-object expectedTopologySerial",
                json!({ "expectedTopologySerial": 123 }),
            ),
            (
                "Non-object serial",
                json!({ "expectedTopologySerial": { "serial": "NoPrior" } }),
            ),
            (
                "Invalid NoPrior payload",
                json!({ "expectedTopologySerial": { "serial": { "NoPrior": 42 } } }),
            ),
        ];
        for (label, body) in invalid_cases {
            assert_proto_deser_err(&body, 0, label);
            assert_proto_deser_err(&body, 1, label);
        }
    }
}
