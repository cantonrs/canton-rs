//! Package preference computation (`POST /v2/interactive-submission/preferred-packages` and
//! `GET`/`POST /v2/interactive-submission/preferred-package-version`).
//!
//! [CANTON-NOTE: SEMANTICS] Mirrors Canton 3.7.2:
//! - `PartyVettingMapComputation.scala:51-189`
//! - `PackagePreferenceBackend.scala:93-216, 265-614`
//! - `GetPreferredPackagesRequestValidator.scala:17-81`
//! - `ApiInteractiveSubmissionService.scala:151-205`
//!
//! Resolves party hosts across connected synchronizers via `ExecutionService::known_party_hosts()`
//! (including remote participants), intersects vetted packages of all hosting participants valid at
//! `vettingValidAt` (`valid_from_inclusive <= t < valid_until_exclusive`), and picks the highest
//! semantic version per requested `packageName` (falling back to `V2State` only in non-protocol
//! mode).

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use lf_archive::PackageVersion;
use serde_json::{json, Value as Json};

use crate::http::{HttpRequest, HttpResponse};
use crate::service::{ExecutionService, ProtocolParticipantVettedState};
use crate::v2_commands::{canton_error, Kind, SYNCHRONIZER};

use super::logical_sync_id;
use super::vetting::{
    error_with_context, hydrate_loaded_dars_into_packages, missing, parse_vetting_timestamp_micros,
};

type KnownPartyHosts = BTreeMap<String, BTreeMap<String, Vec<(String, u8)>>>;
type PackageMetaMap = BTreeMap<String, (String, String)>;

fn current_utc_micros() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
}

fn is_valid_at(valid_from: Option<i64>, valid_until: Option<i64>, at_micros: i64) -> bool {
    valid_from.is_none_or(|from| from <= at_micros)
        && valid_until.is_none_or(|until| at_micros < until)
}

fn invalid_prescribed_sync(sync: &str) -> HttpResponse {
    let reason =
        format!("cannot resolve to physical synchronizer; ensure the node is connected to {sync}");
    error_with_context(
        400,
        "INVALID_PRESCRIBED_SYNCHRONIZER_ID",
        format!("Cannot submit transaction to prescribed synchronizer `{sync}` because: {reason}"),
        9,
        9,
        &[("reason", reason), ("synchronizerId", sync.to_string())],
    )
}

fn invalid_field_error(field: &str, message: &str) -> HttpResponse {
    canton_error(
        Kind::Ctx {
            submission: false,
            definite: true,
            field: None,
            retry: None,
        },
        400,
        "INVALID_FIELD",
        format!("The submitted command has a field with invalid value: Invalid field {field}: {message}"),
        8,
        3,
        json!([]),
    )
}

fn unknown_informees_error(unknown: &[String]) -> HttpResponse {
    error_with_context(
        404,
        "UNKNOWN_INFORMEES",
        "The participant is not connected to any synchronizer where the given informees are known."
            .into(),
        11,
        5,
        &[
            ("unknownInformees", format!("Set({})", unknown.join(", "))),
            ("definite_answer", "false".into()),
        ],
    )
}

fn collect_package_metadata(service: &ExecutionService) -> PackageMetaMap {
    if let Ok(_guard) = service.v2_state().vetting_update_lock.try_lock() {
        hydrate_loaded_dars_into_packages(service, false);
    }
    let mut meta = PackageMetaMap::new();
    if let Ok(names) = service.package_names.read() {
        for (name, id, version) in names.iter() {
            if !name.is_empty() || !version.is_empty() {
                meta.insert(id.clone(), (name.clone(), version.clone()));
            }
        }
    }
    let known = service
        .v2_state()
        .packages
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for (id, rec) in known.iter() {
        if !rec.name.is_empty() || !rec.version.is_empty() {
            meta.entry(id.clone())
                .or_insert_with(|| (rec.name.clone(), rec.version.clone()));
        }
    }
    meta
}

fn connected_logical_synchronizers(service: &ExecutionService) -> Vec<String> {
    if let Some(syncs) = service.protocol_connected_synchronizers() {
        return syncs
            .into_iter()
            .map(|(_, id)| logical_sync_id(&id))
            .collect();
    }
    let syncs: Vec<String> = service
        .connected_synchronizers()
        .into_iter()
        .map(|(_, id)| logical_sync_id(&id))
        .collect();
    if syncs.is_empty() {
        vec![logical_sync_id(&service.v2_state().synchronizer_id())]
    } else {
        syncs
    }
}

fn resolve_prescribed_sync(
    connected: &[String],
    prescribed: Option<&str>,
) -> Result<Option<String>, HttpResponse> {
    let Some(target) = prescribed.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let target_logical = logical_sync_id(target);
    if let Some(found) = connected
        .iter()
        .find(|id| id.as_str() == target || logical_sync_id(id) == target_logical)
    {
        return Ok(Some(found.clone()));
    }
    Err(invalid_prescribed_sync(target))
}

fn parse_vetting_valid_at(raw: Option<&str>) -> Result<i64, HttpResponse> {
    let Some(text) = raw.filter(|s| !s.is_empty()) else {
        return Ok(current_utc_micros());
    };
    parse_vetting_timestamp_micros(text).ok_or_else(|| {
        invalid_field_error(
            "vetting_valid_at/vettingValidAt",
            &format!("Invalid timestamp `{text}`"),
        )
    })
}

/// Maps `logical_sync_id -> party -> BTreeSet<participant_uid>` restricted to `connected_syncs`.
fn hosts_by_sync(
    hosts: &KnownPartyHosts,
    connected_syncs: &[String],
) -> BTreeMap<String, BTreeMap<String, BTreeSet<String>>> {
    let mut by_sync: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    for sync_id in connected_syncs {
        by_sync.entry(sync_id.clone()).or_default();
    }
    for (party, sync_map) in hosts {
        for (raw_sync, participants) in sync_map {
            if participants.is_empty() {
                continue;
            }
            let logical = logical_sync_id(raw_sync);
            if let Some(party_map) = by_sync.get_mut(&logical) {
                let entry = party_map.entry(party.clone()).or_default();
                for (uid, _) in participants {
                    entry.insert(uid.strip_prefix("PAR::").unwrap_or(uid).to_string());
                }
            }
        }
    }
    by_sync
}

/// Maps `logical_sync_id -> participant_uid -> BTreeSet<package_id>` valid at `at_micros`.
fn vetted_ids_by_sync_and_participant(
    states: &[ProtocolParticipantVettedState],
    at_micros: i64,
) -> BTreeMap<String, BTreeMap<String, BTreeSet<String>>> {
    let mut out: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    for st in states {
        let sync = logical_sync_id(&st.synchronizer_id);
        let pid = st
            .participant_id
            .strip_prefix("PAR::")
            .unwrap_or(&st.participant_id)
            .to_string();
        let pkg_set = out.entry(sync).or_default().entry(pid).or_default();
        for p in &st.packages {
            if is_valid_at(p.valid_from_micros, p.valid_until_micros, at_micros) {
                pkg_set.insert(p.package_id.clone());
            }
        }
    }
    out
}

fn mock_vetted_ids(service: &ExecutionService, at_micros: i64) -> BTreeSet<String> {
    let known = service
        .v2_state()
        .packages
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    known
        .iter()
        .filter(|(_, rec)| {
            if !rec.vetted {
                return false;
            }
            let vf = rec
                .valid_from
                .as_deref()
                .and_then(parse_vetting_timestamp_micros);
            let vu = rec
                .valid_until
                .as_deref()
                .and_then(parse_vetting_timestamp_micros);
            is_valid_at(vf, vu, at_micros)
        })
        .map(|(id, _)| id.clone())
        .collect()
}

fn compare_pkg_candidates(
    (id_a, _, ver_a): &(String, String, String),
    (id_b, _, ver_b): &(String, String, String),
) -> std::cmp::Ordering {
    PackageVersion::parse(ver_a)
        .cmp(&PackageVersion::parse(ver_b))
        .then_with(|| ver_a.cmp(ver_b))
        .then_with(|| id_a.cmp(id_b))
}

fn select_best_for_name(
    pkg_ids: &BTreeSet<String>,
    pkg_meta: &PackageMetaMap,
    package_name: &str,
) -> Option<(String, String, String)> {
    pkg_ids
        .iter()
        .filter_map(|id| {
            let (name, ver) = pkg_meta.get(id)?;
            if name == package_name {
                Some((id.clone(), name.clone(), ver.clone()))
            } else {
                None
            }
        })
        .max_by(compare_pkg_candidates)
}

/// Computes `Some((chosen_sync_id, selected_refs))` or `Err(HttpResponse)` for a list of
/// `(package_name, parties)` requirements. Returns `Err` with Canton status/code on validation
/// or routing failure.
fn resolve_preferences(
    service: &ExecutionService,
    requirements: &[(String, BTreeSet<String>)],
    prescribed_sync: Option<&str>,
    at_micros: i64,
    check_unknown_pkg_names: bool,
) -> Result<(String, Vec<(String, String, String)>), HttpResponse> {
    let connected = connected_logical_synchronizers(service);
    if connected.is_empty() {
        return Err(error_with_context(
            400,
            "NOT_CONNECTED_TO_ANY_SYNCHRONIZER",
            "This participant is not connected to any synchronizer.".into(),
            9,
            9,
            &[],
        ));
    }
    let resolved_prescribed = resolve_prescribed_sync(&connected, prescribed_sync)?;

    let pkg_meta = collect_package_metadata(service);
    if check_unknown_pkg_names {
        let missing_names: Vec<&str> = requirements
            .iter()
            .map(|(name, _)| name.as_str())
            .filter(|name| !pkg_meta.values().any(|(known_name, _)| known_name == *name))
            .collect();
        if !missing_names.is_empty() {
            return Err(canton_error(
                Kind::Ctx {
                    submission: false,
                    definite: true,
                    field: None,
                    retry: None,
                },
                404,
                "PACKAGE_NAMES_NOT_FOUND",
                format!(
                    "The following package names do not match upgradable packages uploaded on this participant: [{}].",
                    missing_names.join(", ")
                ),
                11,
                5,
                json!([]),
            ));
        }
    }

    let all_informees: BTreeSet<String> = requirements
        .iter()
        .flat_map(|(_, ps)| ps.iter().cloned())
        .collect();

    let hosts_opt = service.known_party_hosts();
    let vetted_opt = service.protocol_known_vetted_packages();

    if let Some(hosts_map) = hosts_opt {
        let by_sync = hosts_by_sync(&hosts_map, &connected);
        let known_parties: BTreeSet<String> = by_sync
            .values()
            .flat_map(|party_map| party_map.keys().cloned())
            .collect();
        let unknown: Vec<String> = all_informees
            .iter()
            .filter(|p| !known_parties.contains(*p))
            .cloned()
            .collect();
        if !unknown.is_empty() {
            return Err(unknown_informees_error(&unknown));
        }

        let admissible_syncs: Vec<String> = connected
            .iter()
            .filter(|sync_id| {
                let Some(party_map) = by_sync.get(sync_id.as_str()) else {
                    return false;
                };
                all_informees.iter().all(|p| {
                    party_map
                        .get(p)
                        .is_some_and(|participants| !participants.is_empty())
                })
            })
            .cloned()
            .collect();
        if admissible_syncs.is_empty() {
            return Err(error_with_context(
                400,
                "INFORMEES_NOT_ACTIVE",
                "There is no common synchronizer where all informees are active".into(),
                9,
                9,
                &[],
            ));
        }
        let candidate_syncs: Vec<String> = match &resolved_prescribed {
            Some(target) => {
                if !admissible_syncs.contains(target) {
                    let others = admissible_syncs.join(", ");
                    return Err(error_with_context(
                        400,
                        "INVALID_PRESCRIBED_SYNCHRONIZER_ID",
                        format!(
                            "Not all informees are on the specified synchronizer: {target}, but on Set({others})"
                        ),
                        9,
                        9,
                        &[("synchronizerId", target.clone())],
                    ));
                }
                vec![target.clone()]
            }
            None => admissible_syncs,
        };

        let vetted_by_sync = vetted_opt
            .as_deref()
            .map(|states| vetted_ids_by_sync_and_participant(states, at_micros));
        let fallback_mock_vetted = if vetted_by_sync.is_none() {
            Some(mock_vetted_ids(service, at_micros))
        } else {
            None
        };

        let mut valid_candidates: Vec<(String, Vec<(String, String, String)>)> = Vec::new();
        let mut discarded: Vec<(String, String)> = Vec::new();

        for sync_id in candidate_syncs {
            let Some(party_map) = by_sync.get(&sync_id) else {
                continue;
            };
            let mut party_vetted: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for party in &all_informees {
                let Some(hosts) = party_map.get(party) else {
                    continue;
                };
                let mut intersection: Option<BTreeSet<String>> = None;
                for host_uid in hosts {
                    let host_pkgs = if let Some(ref by_sync_map) = vetted_by_sync {
                        by_sync_map
                            .get(&sync_id)
                            .and_then(|m| m.get(host_uid))
                            .cloned()
                            .unwrap_or_default()
                    } else {
                        fallback_mock_vetted.clone().unwrap_or_default()
                    };
                    intersection = Some(match intersection {
                        None => host_pkgs,
                        Some(acc) => acc.intersection(&host_pkgs).cloned().collect(),
                    });
                }
                party_vetted.insert(party.clone(), intersection.unwrap_or_default());
            }

            let mut selected = Vec::with_capacity(requirements.len());
            let mut failure_reason: Option<String> = None;
            for (pkg_name, req_parties) in requirements {
                let mut common_for_name: Option<BTreeSet<String>> = None;
                for party in req_parties {
                    let matching: BTreeSet<String> = party_vetted
                        .get(party)
                        .into_iter()
                        .flatten()
                        .filter(|id| pkg_meta.get(*id).is_some_and(|(n, _)| n == pkg_name))
                        .cloned()
                        .collect();
                    common_for_name = Some(match common_for_name {
                        None => matching,
                        Some(acc) => acc.intersection(&matching).cloned().collect(),
                    });
                }
                let common = common_for_name.unwrap_or_default();
                if let Some(best) = select_best_for_name(&common, &pkg_meta, pkg_name) {
                    selected.push(best);
                } else {
                    failure_reason = Some(format!(
                        "No package with package-name '{pkg_name}' is consistently vetted by all hosting participants of the requested parties."
                    ));
                    break;
                }
            }
            if let Some(reason) = failure_reason {
                discarded.push((sync_id, reason));
            } else {
                valid_candidates.push((sync_id, selected));
            }
        }

        // [CANTON-NOTE: SEMANTICS] `PackagePreferenceBackend.scala:172-178`: when multiple
        // synchronizers satisfy all vetting requirements, select the lexicographically smallest
        // synchronizer ID deterministically (`Ordering[PhysicalSynchronizerId].reverse`).
        if let Some(best) = valid_candidates.into_iter().min_by(|a, b| a.0.cmp(&b.0)) {
            return Ok(best);
        }
        let discarded_desc = discarded
            .iter()
            .map(|(s, r)| format!("({s},{r})"))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(canton_error(
            Kind::Ctx {
                submission: false,
                definite: true,
                field: None,
                retry: None,
            },
            400,
            "NO_PREFERRED_PACKAGES_FOUND",
            format!(
                "Failed to compute package preferences. Reason: No synchronizer satisfies the vetting requirements. Discarded synchronizers: List({discarded_desc})"
            ),
            9,
            9,
            json!([]),
        ));
    }

    // Non-protocol / mock fallback when `known_party_hosts()` is `None`.
    let state = service.v2_state();
    if !all_informees.is_empty() {
        let allocated = state
            .parties
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let unknown: Vec<String> = all_informees
            .iter()
            .filter(|p| !allocated.contains(*p))
            .cloned()
            .collect();
        if !unknown.is_empty() {
            return Err(unknown_informees_error(&unknown));
        }
    }
    let chosen_sync = resolved_prescribed.unwrap_or_else(|| {
        connected
            .first()
            .cloned()
            .unwrap_or_else(|| SYNCHRONIZER.to_string())
    });
    let vetted = mock_vetted_ids(service, at_micros);
    let mut selected = Vec::with_capacity(requirements.len());
    for (pkg_name, _) in requirements {
        let Some(best) = select_best_for_name(&vetted, &pkg_meta, pkg_name) else {
            return Err(canton_error(
                Kind::Ctx {
                    submission: false,
                    definite: true,
                    field: None,
                    retry: None,
                },
                400,
                "NO_PREFERRED_PACKAGES_FOUND",
                format!(
                    "Failed to compute package preferences. Reason: No synchronizer satisfies the vetting requirements. Discarded synchronizers: List(({chosen_sync},No package with package-name '{pkg_name}' is consistently vetted by all hosting participants of the requested parties.))"
                ),
                9,
                9,
                json!([]),
            ));
        };
        selected.push(best);
    }
    Ok((chosen_sync, selected))
}

/// `POST /v2/interactive-submission/preferred-packages`: the highest vetted version of each
/// requested package name across all hosting participants on a common connected synchronizer.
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
    let mut grouped: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    for r in &reqs {
        let Some(parties_arr) = r.get("parties").and_then(Json::as_array) else {
            return missing("parties");
        };
        let parties: Vec<String> = parties_arr
            .iter()
            .filter_map(Json::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if parties.is_empty() {
            return missing("parties");
        }
        let Some(pkg_name) = r
            .get("packageName")
            .and_then(Json::as_str)
            .filter(|s| !s.is_empty())
        else {
            return missing("package_name/packageName");
        };
        if !grouped.contains_key(pkg_name) {
            order.push(pkg_name.to_string());
        }
        grouped
            .entry(pkg_name.to_string())
            .or_default()
            .extend(parties);
    }
    let requirements: Vec<(String, BTreeSet<String>)> = order
        .into_iter()
        .map(|name| {
            let parties = grouped.remove(&name).unwrap_or_default();
            (name, parties)
        })
        .collect();
    let sync_param = body
        .get("synchronizerId")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty());
    let at_micros = match parse_vetting_valid_at(body.get("vettingValidAt").and_then(Json::as_str))
    {
        Ok(t) => t,
        Err(resp) => return resp,
    };

    match resolve_preferences(service, &requirements, sync_param, at_micros, true) {
        Ok((sync_id, selected)) => {
            let refs: Vec<Json> = selected
                .into_iter()
                .map(|(id, name, version)| {
                    json!({
                        "packageId": id,
                        "packageName": name,
                        "packageVersion": version
                    })
                })
                .collect();
            HttpResponse::json(
                200,
                &json!({ "synchronizerId": sync_id, "packageReferences": refs }),
            )
        }
        Err(resp) => resp,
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
    let valid_at_raw = req
        .query_params
        .get("vetting-valid-at")
        .or_else(|| req.query_params.get("vettingValidAt"))
        .map(String::as_str)
        .or_else(|| body.get("vettingValidAt").and_then(Json::as_str));
    let at_micros = match parse_vetting_valid_at(valid_at_raw) {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let parties: BTreeSet<String> = req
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
                        .filter_map(|x| x.as_str().filter(|s| !s.is_empty()).map(String::from))
                        .collect()
                })
                .unwrap_or_default()
        });

    let requirements = if parties.is_empty() && service.known_party_hosts().is_some() {
        // Deprecated Canton 3.3 behavior when `parties` is omitted: check local participant's own
        // admin party if hosted, else empty set checks local vetting.
        let local_uid = service.effective_participant_id();
        let mut s = BTreeSet::new();
        if !local_uid.is_empty() {
            s.insert(local_uid);
        }
        vec![(package_name, s)]
    } else {
        vec![(package_name, parties)]
    };

    match resolve_preferences(
        service,
        &requirements,
        sync_param.as_deref(),
        at_micros,
        false,
    ) {
        Ok((sync_id, selected)) => match selected.into_iter().next() {
            Some((id, name, version)) => HttpResponse::json(
                200,
                &json!({
                    "packagePreference": {
                        "packageReference": {
                            "packageId": id,
                            "packageName": name,
                            "packageVersion": version
                        },
                        "synchronizerId": sync_id
                    }
                }),
            ),
            None => HttpResponse::json(200, &json!({})),
        },
        Err(resp) if resp.status == 400 => {
            // Preserve deprecated endpoint behavior: return empty `{}` when no vetted version
            // satisfies the package preference, while keeping 400 `INVALID_PRESCRIBED_SYNCHRONIZER_ID`
            // and 400 `INVALID_FIELD`.
            let code = serde_json::from_slice::<Json>(&resp.body)
                .ok()
                .and_then(|j| j["code"].as_str().map(String::from))
                .unwrap_or_default();
            if code == "NO_PREFERRED_PACKAGES_FOUND" {
                HttpResponse::json(200, &json!({}))
            } else {
                resp
            }
        }
        Err(resp) => resp,
    }
}
