//! Admin API DAR upload, download, vetting and removal.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::service::{ApiError, ExecutionService, ProtocolVettedPackage};

use super::dars_journal::{self, JournalDarUpload};
use super::vetting::protocol_entries_from_known;
use super::{
    check_upgrades_batch_shared, is_valid_package_id, lock_vetting_update, logical_sync_id,
    mark_packages_vetted_after_sync, register_stored_packages, rollback_registered_packages,
    PackageRec, UploadDarItem, ADMIN_PING_PACKAGE_ID,
};

fn map_vet_api_error(
    err: ApiError,
    fallback_grpc: i32,
    fallback_code: &str,
    fallback_category: u64,
) -> (i32, String) {
    match err {
        ApiError::SynchronizerRejected {
            code,
            cause,
            grpc_code,
            category,
            ..
        } => (grpc_code, format!("{code}({category},00000000): {cause}")),
        ApiError::Internal(msg) => (13, format!("INTERNAL_ERROR(4,00000000): {msg}")),
        other => (
            fallback_grpc,
            format!("{fallback_code}({fallback_category},00000000): {other}"),
        ),
    }
}

pub(super) fn check_vetting_synchronizer(
    service: &ExecutionService,
    synchronizer_id: Option<&str>,
) -> Result<String, (i32, String)> {
    if let Some(proto_res) = service.protocol_vetted_state(synchronizer_id) {
        return proto_res
            .map(|state| state.synchronizer_id)
            .map_err(|err| map_vet_api_error(err, 9, "PACKAGE_VETTING_FAILED", 9));
    }
    let connected = service.connected_synchronizers();
    if let Some(req) = synchronizer_id.filter(|s| !s.is_empty()) {
        let req_logical = logical_sync_id(req);
        if let Some((_, id)) = connected
            .iter()
            .find(|(_, id)| id == req || logical_sync_id(id) == req_logical)
        {
            return Ok(id.clone());
        }
        return Err((
            9,
            format!(
                "PACKAGE_SERVICE_NOT_CONNECTED_TO_SYNCHRONIZER(9,00000000): Cannot upload a dar because the participant is not connected to synchronizer '{req}'."
            ),
        ));
    }
    match connected.as_slice() {
        [(_, single)] => Ok(single.clone()),
        [] => Err((
            9,
            "PACKAGE_SERVICE_CANNOT_AUTODETECT_SYNCHRONIZER(9,00000000): Cannot autodetect a synchronizer because no synchronizer is connected.".into(),
        )),
        _ => Err((
            9,
            "PACKAGE_SERVICE_CANNOT_AUTODETECT_SYNCHRONIZER(9,00000000): Cannot autodetect a synchronizer because multiple synchronizers are connected.".into(),
        )),
    }
}

struct StoredAdminDar {
    loaded: lf_archive::SharedLoadedDar,
    package_ids: Vec<String>,
    bytes: Arc<[u8]>,
}

fn notify_official_dar_sink(service: &ExecutionService, external_dars: &[Arc<[u8]>], vetted: bool) {
    if external_dars.is_empty() {
        return;
    }
    let dar_sink = service
        .v2_state()
        .official_dar_sink
        .lock()
        .ok()
        .and_then(|s| s.clone());
    if let Some(sink) = dar_sink {
        for bytes in external_dars {
            sink(bytes.as_ref(), vetted);
        }
    }
}

fn validate_and_store_single_admin_dar(
    service: &ExecutionService,
    item: &UploadDarItem<'_>,
    record_external: bool,
) -> Result<StoredAdminDar, (i32, String)> {
    if let Some(desc) = item.description {
        if desc.len() > 255 {
            return Err((
                3,
                format!(
                    "INVALID_DAR_FILE_NAME(8,00000000): Invalid DAR description length ({} > 255)",
                    desc.len()
                ),
            ));
        }
    }
    let (loaded, payloads) =
        lf_archive::parse_shared_dar_for_upload_with_payloads(std::io::Cursor::new(item.bytes))
            .map_err(|e| (3, format!("{}(8,00000000): {e}", e.node_code())))?;
    if let Err(e) =
        lf_archive::check_shared_dar_for_upload(&loaded, &std::collections::HashSet::new())
    {
        return Err((3, format!("{}(8,00000000): {e}", e.node_code())));
    }
    if let Some(expected) = item.expected_main_package_id.filter(|s| !s.is_empty()) {
        if loaded.archive.main_package_id != expected {
            return Err((
                3,
                format!(
                    "MAIN_PACKAGE_IN_DAR_DOES_NOT_MATCH_EXPECTED(8,00000000): The main package '{}' in the uploaded DAR does not match the expected main package '{}'.",
                    loaded.archive.main_package_id, expected
                ),
            ));
        }
    }
    if loaded.archive.main_package_id.len() != 64 {
        return Err((
            3,
            "INVALID_DAR(8,00000000): Dar file is corrupt".to_string(),
        ));
    }
    if let Err(e) = lf_eval::World::validate_shared_dar(&loaded) {
        return Err((3, format!("INVALID_DAR(8,00000000): {e}")));
    }

    let internal_err = |msg: String| (13, format!("INTERNAL_ERROR(4,00000000): {msg}"));
    // [CANTON-NOTE: SEMANTICS] Mirror Canton 3.7.2 `DbDamlPackageStore.insertOrUpdateDar`
    // (`DbDamlPackageStore.scala:313-314`, `on conflict (main_package_id) do nothing`): if a DAR
    // with this `main_package_id` is already stored, keep the FIRST uploaded DAR bytes, package
    // list, and description in `dars.journal` and `loaded_dars` (Medium #2).
    let existing_dar = service
        .v2_state()
        .loaded_dars
        .lock()
        .map_err(|_| internal_err("loaded_dars lock poisoned".into()))?
        .iter()
        .find(|d| d.main_package_id == loaded.archive.main_package_id)
        .cloned();

    if let Some(existing) = existing_dar {
        let effective_bytes: Arc<[u8]> = if existing.bytes.is_empty() {
            Arc::from(item.bytes)
        } else {
            Arc::clone(&existing.bytes)
        };
        // [CANTON-NOTE: INVARIANT] Parse stored DAR bytes BEFORE writing `dars.journal` so a
        // corrupt in-memory entry fails closed without mutating the journal (`U-66-R1-F5`).
        let (eff_loaded, eff_payloads) =
            if effective_bytes.as_ref() == item.bytes || existing.bytes.is_empty() {
                (loaded, payloads)
            } else {
                lf_archive::parse_shared_dar_with_payloads(
                    std::io::Cursor::new(effective_bytes.as_ref()),
                    lf_archive::DarLimits::default(),
                    false,
                )
                .map_err(|e| internal_err(format!("stored DAR bytes failed to parse: {e}")))?
            };
        let journal_guard = if record_external {
            dars_journal::persist_dars_for_upload(
                service,
                &[JournalDarUpload {
                    main_package_id: eff_loaded.archive.main_package_id.as_str(),
                    bytes: effective_bytes.as_ref(),
                    description: existing.description.as_str(),
                }],
            )
            .map_err(|e| {
                internal_err(format!(
                    "Failed to persist uploaded DAR to dars.journal: {e}"
                ))
            })?
        } else {
            dars_journal::DarJournalGuard::noop()
        };
        let mut package_ids: Vec<String> = eff_payloads.iter().map(|(id, _)| id.clone()).collect();
        for id in eff_loaded.packages.keys() {
            if !package_ids.contains(id) {
                package_ids.push(id.clone());
            }
        }
        let inserted_pkg_ids =
            match register_stored_packages(service, &eff_loaded.archive.dalfs, eff_payloads) {
                Ok(inserted) => inserted,
                Err(msg) => {
                    if let Err(rb_err) = journal_guard.rollback() {
                        return Err(internal_err(format!(
                            "{msg}; additionally failed to roll back dars.journal: {rb_err}"
                        )));
                    }
                    return Err(internal_err(msg));
                }
            };
        if let Err(e) = service.load_protocol_shared_dar(&eff_loaded) {
            rollback_registered_packages(service, &inserted_pkg_ids);
            let err = map_vet_api_error(e, 13, "INTERNAL_ERROR", 4);
            if let Err(rb_err) = journal_guard.rollback() {
                return Err(internal_err(format!(
                    "{}; additionally failed to roll back dars.journal: {rb_err}",
                    err.1
                )));
            }
            return Err(err);
        }
        journal_guard.commit();
        lf_eval::World::register_shared_dar_constructors(&eff_loaded);
        return Ok(StoredAdminDar {
            loaded: eff_loaded,
            package_ids,
            bytes: effective_bytes,
        });
    }

    // Capture in-memory DAR rollback state BEFORE writing `dars.journal` so a poisoned-lock
    // snapshot error aborts without touching `dars.journal` (U-64-R1-F8).
    let mut load_guard = service
        .begin_dar_load_rollback()
        .map_err(|e| map_vet_api_error(e, 13, "INTERNAL_ERROR", 4))?;
    let journal_guard = if record_external {
        dars_journal::persist_dars_for_upload(
            service,
            &[JournalDarUpload {
                main_package_id: loaded.archive.main_package_id.as_str(),
                bytes: item.bytes,
                description: item.description.unwrap_or(""),
            }],
        )
        .map_err(|e| {
            internal_err(format!(
                "Failed to persist uploaded DAR to dars.journal: {e}"
            ))
        })?
    } else {
        dars_journal::DarJournalGuard::noop()
    };
    let rollback_err = |load_guard,
                        journal_guard: dars_journal::DarJournalGuard<'_>,
                        err: (i32, String)|
     -> (i32, String) {
        drop(load_guard);
        if let Err(rb_err) = journal_guard.rollback() {
            return internal_err(format!(
                "{}; additionally failed to roll back dars.journal: {rb_err}",
                err.1
            ));
        }
        err
    };

    let item_bytes: Arc<[u8]> = Arc::from(item.bytes);
    let info = match service.load_shared_dar_tracked(
        Arc::clone(&item_bytes),
        &loaded,
        item.description,
        &mut load_guard,
    ) {
        Ok(info) => info,
        Err(e) => {
            return Err(rollback_err(
                load_guard,
                journal_guard,
                map_vet_api_error(e, 3, "INVALID_DAR", 8),
            ));
        }
    };
    let mut package_ids: Vec<String> = payloads.iter().map(|(id, _)| id.clone()).collect();
    for id in loaded.packages.keys() {
        if !package_ids.contains(id) {
            package_ids.push(id.clone());
        }
    }
    if let Err(msg) = register_stored_packages(service, &info.dalfs, payloads) {
        return Err(rollback_err(load_guard, journal_guard, internal_err(msg)));
    }
    if let Err(e) = service.load_protocol_shared_dar(&loaded) {
        return Err(rollback_err(
            load_guard,
            journal_guard,
            map_vet_api_error(e, 13, "INTERNAL_ERROR", 4),
        ));
    }
    // Storage phase succeeded for this DAR: commit BEFORE advancing to the next DAR or vetting (U-66)
    // and register constructors only after storage commit (`RT-003`).
    load_guard.commit();
    journal_guard.commit();
    lf_eval::World::register_shared_dar_constructors(&loaded);
    Ok(StoredAdminDar {
        loaded,
        package_ids,
        bytes: item_bytes,
    })
}

/// Uploads one or more DARs through the Admin `PackageService/UploadDar` path.
///
/// [CANTON-NOTE: SEMANTICS] Mirrors Canton 3.7.2 `PackageService.upload`
/// (`PackageService.scala:561-588`), `CantonSyncService.autoDetectSynchronizer`
/// (`CantonSyncService.scala:815-882`), `DbDamlPackageStore.insertOrUpdateDar`
/// (`DbDamlPackageStore.scala:313-314`), and `PackageOps.vetPackages` (`PackageOps.scala:208-233`):
/// 1. Validates target synchronizer upfront when `vet_all_packages == true`.
/// 2. Sequentially validates and stores each DAR (`dars.journal`, `loaded_dars`,
///    `v2_state().packages` with `vetted = false`, connected protocol nodes), rolling back ONLY
///    if that DAR's own storage phase fails; earlier DARs remain stored. Duplicate
///    `main_package_id` uploads keep the first stored DAR (`on conflict do nothing`).
/// 3. Once all DARs are stored, runs upgrade validation and issues ONE single topology vetting
///    operation (single serial bump, preserving bounds on unrelated packages). If vetting fails,
///    the stored DARs remain durably persisted and unvetted while returning the error (U-66).
pub fn admin_upload_dars(
    service: &ExecutionService,
    dars: &[UploadDarItem<'_>],
    vet_all_packages: bool,
    synchronizer_id: Option<&str>,
    record_external: bool,
) -> Result<Vec<String>, (i32, String)> {
    // [CANTON-NOTE: SEMANTICS] Serialize Admin DAR upload/vetting with `/v2/package-vetting/update`
    // and `/v2/packages` via `V2State::vetting_update_lock` (`PackageOps.scala:132-292,441`, U-61-R3-F1).
    let update_guard = lock_vetting_update(service);
    let (target_sync_id, proto_target_state) = if vet_all_packages {
        if let Some(proto_res) = service.protocol_vetted_state(synchronizer_id) {
            let state =
                proto_res.map_err(|err| map_vet_api_error(err, 9, "PACKAGE_VETTING_FAILED", 9))?;
            (Some(state.synchronizer_id.clone()), Some(state))
        } else {
            let resolved = check_vetting_synchronizer(service, synchronizer_id)?;
            (Some(resolved), None)
        }
    } else {
        (None, None)
    };
    if dars.is_empty() {
        return Ok(Vec::new());
    }

    let mut stored_dars = Vec::with_capacity(dars.len());
    let mut external_sink_bytes = Vec::new();
    for item in dars {
        match validate_and_store_single_admin_dar(service, item, record_external) {
            Ok(stored) => {
                if record_external {
                    external_sink_bytes.push(Arc::clone(&stored.bytes));
                }
                stored_dars.push(stored);
            }
            Err(err) => {
                drop(update_guard);
                notify_official_dar_sink(service, &external_sink_bytes, false);
                return Err(err);
            }
        }
    }

    let dar_ids: Vec<String> = stored_dars
        .iter()
        .map(|s| s.loaded.archive.main_package_id.clone())
        .collect();

    if vet_all_packages {
        let mut seen_mains = BTreeSet::new();
        let unique_stored: Vec<&StoredAdminDar> = stored_dars
            .iter()
            .filter(|s| seen_mains.insert(s.loaded.archive.main_package_id.as_str()))
            .collect();
        let loaded_refs: Vec<&lf_archive::SharedLoadedDar> =
            unique_stored.iter().map(|s| &s.loaded).collect();

        let vet_result: Result<(), (i32, String)> = (|| {
            if let Some(topo_state) = proto_target_state {
                let topo_ids: BTreeSet<String> = topo_state
                    .packages
                    .iter()
                    .map(|p| p.package_id.clone())
                    .collect();
                check_upgrades_batch_shared(service, &loaded_refs, Some(&topo_ids))
                    .map_err(|e| e.to_admin_err())?;
                let mut next_map: BTreeMap<String, (Option<i64>, Option<i64>)> = topo_state
                    .packages
                    .iter()
                    .map(|p| {
                        (
                            p.package_id.clone(),
                            (p.valid_from_micros, p.valid_until_micros),
                        )
                    })
                    .collect();
                for s in &unique_stored {
                    for id in &s.package_ids {
                        next_map.insert(id.clone(), (None, None));
                    }
                }
                let next_entries: Vec<ProtocolVettedPackage> = next_map
                    .into_iter()
                    .map(|(package_id, (valid_from_micros, valid_until_micros))| {
                        ProtocolVettedPackage {
                            package_id,
                            valid_from_micros,
                            valid_until_micros,
                        }
                    })
                    .collect();
                service
                    .sync_vetted_entries(Some(&topo_state.synchronizer_id), &next_entries)
                    .map_err(|e| map_vet_api_error(e, 3, "DAR_VALIDATION_ERROR", 8))?;
            } else {
                check_upgrades_batch_shared(service, &loaded_refs, None)
                    .map_err(|e| e.to_admin_err())?;
                if unique_stored.len() == 1 {
                    service
                        .vet_dar_on(synchronizer_id, unique_stored[0].bytes.as_ref())
                        .map_err(|e| map_vet_api_error(e, 3, "DAR_VALIDATION_ERROR", 8))?;
                } else {
                    // [CANTON-NOTE: SEMANTICS] Multi-DAR mock fallback vets ALL packages across
                    // stored DARs in ONE `sync_vetted_entries` call (single serial bump, preserving
                    // validity bounds on unrelated packages) instead of looping per DAR (U-66).
                    let empty = BTreeSet::new();
                    let mut next_map: BTreeMap<String, (Option<i64>, Option<i64>)> = {
                        let known = service.v2_state().packages.lock().map_err(|_| {
                            (
                                13,
                                "INTERNAL_ERROR(4,00000000): packages lock poisoned".to_string(),
                            )
                        })?;
                        protocol_entries_from_known(&known, &empty)
                            .into_iter()
                            .map(|p| (p.package_id, (p.valid_from_micros, p.valid_until_micros)))
                            .collect()
                    };
                    for s in &unique_stored {
                        for id in &s.package_ids {
                            next_map.insert(id.clone(), (None, None));
                        }
                    }
                    let next_entries: Vec<ProtocolVettedPackage> = next_map
                        .into_iter()
                        .map(|(package_id, (valid_from_micros, valid_until_micros))| {
                            ProtocolVettedPackage {
                                package_id,
                                valid_from_micros,
                                valid_until_micros,
                            }
                        })
                        .collect();
                    service
                        .sync_vetted_entries(target_sync_id.as_deref(), &next_entries)
                        .map_err(|e| map_vet_api_error(e, 3, "DAR_VALIDATION_ERROR", 8))?;
                }
            }
            Ok(())
        })();

        if let Err(err) = vet_result {
            drop(update_guard);
            notify_official_dar_sink(service, &external_sink_bytes, false);
            return Err(err);
        }

        let all_vetted_pkg_ids: Vec<String> = unique_stored
            .iter()
            .flat_map(|s| s.package_ids.iter().cloned())
            .collect();
        mark_packages_vetted_after_sync(service, &all_vetted_pkg_ids, target_sync_id.as_deref());
    }

    drop(update_guard);
    notify_official_dar_sink(service, &external_sink_bytes, vet_all_packages);
    Ok(dar_ids)
}

/// Loads `canton-builtin-admin-workflow-ping.dar` internally without requiring a connected synchronizer or polluting
/// `dars.journal`, marking its packages vetted in the Ledger API state so Admin `PingService/Ping` can create/exercise `Ping`.
pub fn load_builtin_ping_dar(
    service: &ExecutionService,
    bytes: &[u8],
) -> Result<(), (i32, String)> {
    let loaded = service
        .loaded_dar_descriptions()
        .into_iter()
        .any(|(main, _, _, _)| main == ADMIN_PING_PACKAGE_ID);
    if !loaded {
        admin_upload_dars(
            service,
            &[UploadDarItem {
                bytes,
                description: Some("canton-builtin-admin-workflow-ping"),
                expected_main_package_id: Some(ADMIN_PING_PACKAGE_ID),
            }],
            false,
            None,
            false,
        )?;
    }
    let dars = service
        .v2_state()
        .loaded_dars
        .lock()
        .map_err(|_| (13, "loaded_dars lock poisoned".to_string()))?
        .iter()
        .find(|d| d.main_package_id == ADMIN_PING_PACKAGE_ID)
        .map(|d| d.package_ids.clone())
        .unwrap_or_default();
    let mut known = service
        .v2_state()
        .packages
        .lock()
        .map_err(|_| (13, "packages lock poisoned".to_string()))?;
    if let Some(rec) = known.get_mut(ADMIN_PING_PACKAGE_ID) {
        rec.vetted = true;
    }
    for pkg in dars {
        if let Some(rec) = known.get_mut(&pkg) {
            rec.vetted = true;
        }
    }
    Ok(())
}

/// Looks up a loaded DAR by `main_package_id`, returning Canton's `DAR_NOT_FOUND` on miss.
pub(super) fn lookup_loaded_dar(
    service: &ExecutionService,
    main_package_id: &str,
    op_desc: &str,
) -> Result<crate::v2::LoadedDarEntry, (i32, String)> {
    let dars = service
        .v2_state()
        .loaded_dars
        .lock()
        .map_err(|_| (13, "loaded_dars lock poisoned".to_string()))?;
    dars.iter()
        .find(|d| d.main_package_id == main_package_id)
        .cloned()
        .ok_or_else(|| {
            (
                5,
                format!(
                    "DAR_NOT_FOUND(11,00000000): {op_desc} failed due to non-existent DAR archive with main package-id {main_package_id}"
                ),
            )
        })
}

/// Looks up a loaded DAR and returns both the matched entry and all remaining loaded DARs.
pub(super) fn lookup_loaded_dar_with_remaining(
    service: &ExecutionService,
    main_package_id: &str,
    op_desc: &str,
) -> Result<(crate::v2::LoadedDarEntry, Vec<crate::v2::LoadedDarEntry>), (i32, String)> {
    let dars = service
        .v2_state()
        .loaded_dars
        .lock()
        .map_err(|_| (13, "loaded_dars lock poisoned".to_string()))?;
    let Some(entry) = dars
        .iter()
        .find(|d| d.main_package_id == main_package_id)
        .cloned()
    else {
        return Err((
            5,
            format!(
                "DAR_NOT_FOUND(11,00000000): {op_desc} failed due to non-existent DAR archive with main package-id {main_package_id}"
            ),
        ));
    };
    let remaining = dars
        .iter()
        .filter(|d| d.main_package_id != main_package_id)
        .cloned()
        .collect();
    Ok((entry, remaining))
}

/// Returns `(bytes, name, version, description)` of a loaded DAR for Admin `PackageService/GetDar`.
pub fn admin_get_dar(
    service: &ExecutionService,
    main_package_id: &str,
) -> Result<(Vec<u8>, String, String, String), (i32, String)> {
    if !is_valid_package_id(main_package_id) {
        return Err((3, format!("Invalid DAR main package-id: {main_package_id}")));
    }
    let d = lookup_loaded_dar(service, main_package_id, "getDar operation")?;
    Ok((d.bytes.to_vec(), d.name, d.version, d.description))
}

/// Enables vetting for all packages belonging to `main_package_id` (`PackageService/VetDar`).
pub fn admin_vet_dar(
    service: &ExecutionService,
    main_package_id: &str,
    synchronizer_id: Option<&str>,
) -> Result<(), (i32, String)> {
    if !is_valid_package_id(main_package_id) {
        return Err((3, format!("Invalid DAR main package-id: {main_package_id}")));
    }
    let update_guard = lock_vetting_update(service);
    let target_sync_id = check_vetting_synchronizer(service, synchronizer_id)?;
    let entry = lookup_loaded_dar(service, main_package_id, "DAR archive vetting operation")?;
    service
        .vet_dar_on(synchronizer_id, &entry.bytes)
        .map_err(|e| map_vet_api_error(e, 9, "PACKAGE_VETTING_FAILED", 9))?;
    let proto_states = service.protocol_all_vetted_states();
    let vetted_on_primary = proto_states
        .first()
        .is_none_or(|primary| primary.synchronizer_id == target_sync_id);
    let payloads = lf_archive::dalf_payloads(&entry.bytes).unwrap_or_default();
    let payload_map: BTreeMap<String, Vec<u8>> = payloads.into_iter().collect();
    let mut known = service
        .v2_state()
        .packages
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut changed = false;
    for id in &entry.package_ids {
        if let Some(rec) = known.get_mut(id) {
            if vetted_on_primary
                && (!rec.vetted || rec.valid_from.is_some() || rec.valid_until.is_some())
            {
                rec.vetted = true;
                rec.valid_from = None;
                rec.valid_until = None;
                changed = true;
            }
        } else {
            let (name, version) = service.package_name_and_version(id).unwrap_or_default();
            known.insert(
                id.clone(),
                PackageRec {
                    payload: payload_map.get(id).cloned().unwrap_or_default(),
                    name,
                    version,
                    known_since: crate::v2_commands::now_rfc3339(),
                    vetted: vetted_on_primary,
                    valid_from: None,
                    valid_until: None,
                },
            );
            if vetted_on_primary {
                changed = true;
            }
        }
    }
    drop(known);
    if changed {
        let topo_serial = proto_states
            .into_iter()
            .next()
            .map(|s| s.serial)
            .filter(|&s| s > 0);
        let mut serial_guard = service
            .v2_state()
            .vetting_serial
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(s) = topo_serial {
            *serial_guard = s;
        } else {
            *serial_guard += 1;
        }
    }
    drop(update_guard);
    let dar_sink = service
        .v2_state()
        .official_dar_sink
        .lock()
        .ok()
        .and_then(|s| s.clone());
    if let Some(sink) = dar_sink {
        sink(&entry.bytes, true);
    }
    Ok(())
}

/// Removes a loaded DAR and its exclusive packages (`PackageService/RemoveDar`).
///
/// [CANTON-NOTE: SEMANTICS] Serialized via `V2State::vetting_update_lock`. Revokes vetting for
/// exclusive packages across connected synchronizers (preserving validity windows on unrelated
/// packages) BEFORE mutating `dars.journal`, local package/DAR registries, or protocol `Node`
/// engines (`PackageOps.scala:235-250`, U-61-R3-F1, U-61-R3-F4, Small #2).
/// [CANTON-NOTE: LIMITATION] Offline topology stores for disconnected synchronizers are not
/// persisted separately in `V2State`, so `PackageService.removeDarLf`'s cross-disconnected-sync
/// `checkNoVettedPackageEntry` check applies only to connected protocol synchronizers (Small #2).
pub fn admin_remove_dar(
    service: &ExecutionService,
    main_package_id: &str,
) -> Result<(), (i32, String)> {
    if !is_valid_package_id(main_package_id) {
        return Err((3, format!("Invalid DAR main package-id: {main_package_id}")));
    }
    let _update_guard = lock_vetting_update(service);
    let (entry, remaining) = lookup_loaded_dar_with_remaining(
        service,
        main_package_id,
        "DAR archive removal operation",
    )?;
    if main_package_id == ADMIN_PING_PACKAGE_ID {
        return Err((
            9,
            format!(
                "PACKAGE_OR_DAR_REMOVAL_ERROR(9,00000000): Removal of package {main_package_id} failed as packages needed for admin workflows cannot be removed."
            ),
        ));
    }
    let exclusive: BTreeSet<String> = entry
        .package_ids
        .iter()
        .filter(|id| !remaining.iter().any(|r| r.package_ids.contains(id)))
        .cloned()
        .collect();
    let sync_id = service.v2_state().synchronizer_id();
    // [CANTON-NOTE: INVARIANT] Fail closed (`INTERNAL`) on poisoned contract/ledger locks so a
    // lock poison can never bypass the active-contract DAR-in-use invariant check (S-QUAL-002).
    {
        let contracts = service
            .generic_contracts
            .read()
            .map_err(|_| (13, "generic_contracts lock poisoned".to_string()))?;
        for c in contracts.values().filter(|c| c.active) {
            let pkg = if c.package_id.is_empty() {
                &c.template_id.package_id
            } else {
                &c.package_id
            };
            if pkg == main_package_id || c.template_id.package_id == main_package_id {
                return Err((
                    9,
                    format!(
                        "PACKAGE_OR_DAR_REMOVAL_ERROR(9,00000000): The DAR {} cannot be removed because its main package {main_package_id} is in-use by contract {} on synchronizer {sync_id}.",
                        entry.main_package_id, c.contract_id
                    ),
                ));
            }
            if exclusive.contains(pkg) || exclusive.contains(&c.template_id.package_id) {
                let used = if exclusive.contains(pkg) {
                    pkg
                } else {
                    &c.template_id.package_id
                };
                return Err((
                    9,
                    format!(
                        "PACKAGE_OR_DAR_REMOVAL_ERROR(9,00000000): The DAR {} cannot be removed because it is the only DAR containing the used package {used}, but there are contracts using it.",
                        entry.main_package_id
                    ),
                ));
            }
        }
    }
    if main_package_id == lf_eval::ledger::PACKAGE_ID {
        let ledger = service
            .ledger
            .read()
            .map_err(|_| (13, "ledger lock poisoned".to_string()))?;
        if let Some((idx, _)) = ledger
            .contracts
            .iter()
            .enumerate()
            .find(|(_, c)| c.is_some())
        {
            return Err((
                9,
                format!(
                    "PACKAGE_OR_DAR_REMOVAL_ERROR(9,00000000): The DAR {} cannot be removed because its main package {main_package_id} is in-use by contract #{idx}:0 on synchronizer {sync_id}.",
                    entry.main_package_id
                ),
            ));
        }
    }

    // Sync topology revocation BEFORE mutating local DAR registries so a sync failure leaves all
    // local DAR/package/vetting state intact and validity windows on unrelated packages are kept.
    // [CANTON-NOTE: INVARIANT] Reflect already-committed primary/mock unvetting into local vetting
    // cache (`v2_state().packages` `vetted=false` and `vetting_serial`) IMMEDIATELY after
    // `sync_vetted_entries` commits and BEFORE `remove_dar_from_journal` (U-64-R1-F7). Keeping
    // the `PackageRec` entry itself and `loaded_dars` intact until `dars.journal` succeeds lets a
    // retry finish DAR deletion cleanly without reporting stale `vetted=true` or double-bumping
    // `vetting_serial` / re-calling `sync_vetted_entries` on retry.
    let reflect_local_unvet = |next_primary_serial: Option<u64>| {
        {
            let mut known = service
                .v2_state()
                .packages
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for id in &exclusive {
                if let Some(rec) = known.get_mut(id) {
                    rec.vetted = false;
                    rec.valid_from = None;
                    rec.valid_until = None;
                }
            }
        }
        let mut serial_guard = service
            .v2_state()
            .vetting_serial
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(next_serial) = next_primary_serial {
            *serial_guard = (*serial_guard).max(next_serial);
        } else {
            *serial_guard += 1;
        }
    };
    let proto_states = service.protocol_all_vetted_states();
    if !proto_states.is_empty() {
        let primary_sync_id = proto_states[0].synchronizer_id.clone();
        for sync_state in proto_states {
            let next_entries: Vec<ProtocolVettedPackage> = sync_state
                .packages
                .iter()
                .filter(|p| !exclusive.contains(&p.package_id))
                .cloned()
                .collect();
            if next_entries.len() != sync_state.packages.len() {
                service
                    .sync_vetted_entries(Some(&sync_state.synchronizer_id), &next_entries)
                    .map_err(|e| (9, format!("PACKAGE_VETTING_FAILED(9,00000000): {e}")))?;
                if sync_state.synchronizer_id == primary_sync_id {
                    reflect_local_unvet(Some(sync_state.serial + 1));
                }
            }
        }
    } else {
        let (unvetted_any, next_entries) = {
            let known = service
                .v2_state()
                .packages
                .lock()
                .map_err(|_| (13, "packages lock poisoned".to_string()))?;
            let any = exclusive
                .iter()
                .any(|id| known.get(id).is_some_and(|rec| rec.vetted));
            let entries = if any {
                protocol_entries_from_known(&known, &exclusive)
            } else {
                Vec::new()
            };
            (any, entries)
        };
        if unvetted_any {
            service
                .sync_vetted_entries(None, &next_entries)
                .map_err(|e| (9, format!("PACKAGE_VETTING_FAILED(9,00000000): {e}")))?;
            reflect_local_unvet(None);
        }
    }

    // [CANTON-NOTE: INVARIANT] Atomically rewrite `dars.journal` omitting `main_package_id` AFTER
    // revoking topology vetting (matching Canton `PackageService.scala:425-450`, so a removed DAR is
    // never still vetted) and BEFORE removing in-memory `loaded_dars`/`packages` entries so a
    // journal I/O failure fails closed (`INTERNAL`, code 13) and leaves local DAR state intact for
    // retry (U-64).
    dars_journal::remove_dar_from_journal(service, main_package_id).map_err(|e| {
        (
            13,
            format!(
                "INTERNAL_ERROR(4,00000000): Failed to update dars.journal during DAR removal: {e}"
            ),
        )
    })?;

    service
        .v2_state()
        .loaded_dars
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|d| d.main_package_id != main_package_id);
    service
        .lf_packages
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|p| p.main_package_id != main_package_id);
    *service.dar_blobs.write().unwrap_or_else(|e| e.into_inner()) =
        remaining.iter().map(|d| Arc::clone(&d.bytes)).collect();
    service
        .package_names
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|(_, id, _)| !exclusive.contains(id));
    service
        .v2_state()
        .known_packages
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|id| !exclusive.contains(id));
    {
        let mut known = service
            .v2_state()
            .packages
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for id in &exclusive {
            known.remove(id);
        }
    }
    let exclusive_ids: Vec<String> = exclusive.iter().cloned().collect();
    let fallback_main = remaining.last().map(|d| d.main_package_id.as_str());
    service.unload_protocol_packages(&exclusive_ids, fallback_main);
    {
        let mut info_lock = service.dar_info.write().unwrap_or_else(|e| e.into_inner());
        let replace_info = info_lock
            .as_ref()
            .is_some_and(|i| i.main_package_id == main_package_id);
        if replace_info {
            *info_lock = remaining.last().and_then(|last| {
                lf_archive::parse_shared_dar(std::io::Cursor::new(last.bytes.as_ref()))
                    .ok()
                    .map(|loaded| crate::DarPackageInfo {
                        main_package_id: loaded.archive.main_package_id,
                        package_name: loaded.archive.package_name,
                        package_version: loaded.archive.package_version,
                        lf_version: loaded.archive.lf_version,
                        modules: loaded.archive.modules,
                        dalfs: loaded.archive.dalfs,
                        module_surfaces: loaded.archive.module_surfaces,
                    })
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use super::*;
    use crate::v2::LoadedDarEntry;
    use crate::v2_packages::admin_remove_package;

    #[test]
    fn admin_remove_dar_fails_closed_when_generic_contracts_lock_poisoned() {
        let dar_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../contracts/target/sample-contract.dar");
        let dar_bytes = std::fs::read(&dar_path).expect("read sample-contract.dar");
        let main_pkg = lf_archive::parse_dar_file(&dar_path)
            .expect("parse sample-contract.dar")
            .main_package_id;

        let svc = Arc::new(ExecutionService::new());
        admin_upload_dars(
            &svc,
            &[UploadDarItem {
                bytes: &dar_bytes,
                description: Some("poison-test"),
                expected_main_package_id: Some(&main_pkg),
            }],
            false,
            None,
            false,
        )
        .expect("upload sample DAR");

        // Poison `service.generic_contracts` by panicking while holding a write guard.
        let svc_poison = Arc::clone(&svc);
        let join = std::thread::spawn(move || {
            let _guard = svc_poison
                .generic_contracts
                .write()
                .expect("acquire write guard before panic");
            panic!("intentional poison of generic_contracts");
        })
        .join();
        assert!(join.is_err(), "poisoning thread must panic");

        let err = admin_remove_dar(&svc, &main_pkg)
            .expect_err("admin_remove_dar must fail closed when generic_contracts is poisoned");
        assert_eq!(err.0, 13, "expected gRPC INTERNAL (13), got {err:?}");
        assert!(
            err.1.contains("generic_contracts lock poisoned"),
            "unexpected error message: {}",
            err.1
        );
        assert!(
            admin_get_dar(&svc, &main_pkg).is_ok(),
            "poisoned lock rejection must leave the DAR intact"
        );
    }

    #[test]
    fn admin_remove_dar_fails_closed_when_ledger_lock_poisoned() {
        let svc = Arc::new(ExecutionService::new());
        let legacy_pkg = lf_eval::ledger::PACKAGE_ID;
        svc.v2_state()
            .loaded_dars
            .lock()
            .expect("loaded_dars lock")
            .push(LoadedDarEntry {
                main_package_id: legacy_pkg.to_string(),
                name: "legacy-sample".to_string(),
                version: "1.0.0".to_string(),
                description: "legacy".to_string(),
                bytes: Arc::from([]),
                package_ids: vec![legacy_pkg.to_string()],
            });

        let svc_poison = Arc::clone(&svc);
        let join = std::thread::spawn(move || {
            let _guard = svc_poison
                .ledger
                .write()
                .expect("acquire ledger write guard before panic");
            panic!("intentional poison of ledger");
        })
        .join();
        assert!(join.is_err(), "poisoning thread must panic");

        let err = admin_remove_dar(&svc, legacy_pkg)
            .expect_err("admin_remove_dar must fail closed when ledger lock is poisoned");
        assert_eq!(err.0, 13, "expected gRPC INTERNAL (13), got {err:?}");
        assert!(
            err.1.contains("ledger lock poisoned"),
            "unexpected error message: {}",
            err.1
        );
        assert!(
            admin_get_dar(&svc, legacy_pkg).is_ok(),
            "poisoned ledger lock rejection must leave the DAR intact"
        );
    }

    #[test]
    fn admin_remove_package_fails_closed_when_generic_contracts_lock_poisoned() {
        let svc = Arc::new(ExecutionService::new());
        let pkg_id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        svc.v2_state()
            .packages
            .lock()
            .expect("packages lock")
            .insert(
                pkg_id.to_string(),
                PackageRec {
                    payload: vec![1, 2, 3],
                    name: "unreferenced".to_string(),
                    version: "1.0.0".to_string(),
                    known_since: String::new(),
                    vetted: false,
                    valid_from: None,
                    valid_until: None,
                },
            );

        let svc_poison = Arc::clone(&svc);
        let join = std::thread::spawn(move || {
            let _guard = svc_poison
                .generic_contracts
                .write()
                .expect("acquire generic_contracts write guard before panic");
            panic!("intentional poison of generic_contracts");
        })
        .join();
        assert!(join.is_err(), "poisoning thread must panic");

        let err = admin_remove_package(&svc, pkg_id, false)
            .expect_err("admin_remove_package must fail closed when generic_contracts is poisoned");
        assert_eq!(err.0, 13, "expected gRPC INTERNAL (13), got {err:?}");
        assert!(
            err.1.contains("generic_contracts lock poisoned"),
            "unexpected error message: {}",
            err.1
        );
        assert!(
            svc.v2_state()
                .packages
                .lock()
                .expect("packages lock")
                .contains_key(pkg_id),
            "poisoned lock rejection must leave the package intact"
        );
    }

    #[test]
    fn load_loaded_dar_failure_rolls_back_dars_journal_for_both_http_and_admin() {
        use std::collections::HashMap;
        use std::sync::Mutex;

        struct MemJournalStore(Mutex<BTreeMap<String, String>>);

        impl crate::v2::JournalStore for MemJournalStore {
            fn read(&self, key: &str) -> Result<Option<String>, String> {
                Ok(self.0.lock().expect("mem store lock").get(key).cloned())
            }

            fn write(&self, key: &str, text: &str) -> Result<(), String> {
                self.0
                    .lock()
                    .expect("mem store lock")
                    .insert(key.to_string(), text.to_string());
                Ok(())
            }
        }

        let sample_bytes = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../contracts/target/sample-contract.dar"),
        )
        .expect("read sample-contract.dar");
        let tree_bytes = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../contracts/fixtures/tree/target/tree-view.dar"),
        )
        .expect("read tree-view.dar");
        let tree_pkg = lf_archive::parse_dar_bytes(&tree_bytes)
            .expect("parse tree")
            .main_package_id;

        let store = Arc::new(MemJournalStore(Mutex::new(BTreeMap::new())));
        let svc = Arc::new(ExecutionService::new());
        svc.set_journal_store_for_test(Arc::clone(&store) as Arc<_>);

        // Upload baseline sample-contract.dar before poisoning `service.ledger`.
        admin_upload_dars(
            &svc,
            &[UploadDarItem {
                bytes: &sample_bytes,
                description: Some("baseline"),
                expected_main_package_id: None,
            }],
            false,
            None,
            true,
        )
        .expect("baseline upload");
        let pre_journal = store
            .0
            .lock()
            .expect("mem store")
            .get("dars.journal")
            .cloned()
            .expect("baseline dars.journal");

        // Poison `service.ledger` so `load_loaded_dar` fails AFTER `persist_dars_for_upload` writes.
        let svc_poison = Arc::clone(&svc);
        let join = std::thread::spawn(move || {
            let _guard = svc_poison
                .ledger
                .write()
                .expect("acquire ledger write guard");
            panic!("intentional poison of ledger for load_loaded_dar rollback test");
        })
        .join();
        assert!(join.is_err());

        // 1. Admin upload fails during `load_loaded_dar_tracked` with gRPC 13 INTERNAL_ERROR
        //    (U-64-R1-F6) and rolls back `dars.journal` + memory.
        let admin_err = admin_upload_dars(
            &svc,
            &[UploadDarItem {
                bytes: &tree_bytes,
                description: Some("must-rollback"),
                expected_main_package_id: Some(&tree_pkg),
            }],
            false,
            None,
            true,
        )
        .expect_err("poisoned ledger must fail load_loaded_dar");
        assert_eq!(
            admin_err.0, 13,
            "expected gRPC INTERNAL (13), got: {admin_err:?}"
        );
        assert!(
            admin_err.1.contains("INTERNAL_ERROR") && admin_err.1.contains("ledger lock poisoned"),
            "unexpected admin error message: {admin_err:?}"
        );
        assert_eq!(
            store.0.lock().expect("mem store").get("dars.journal"),
            Some(&pre_journal),
            "admin load_loaded_dar failure must roll back dars.journal to exact pre-call snapshot"
        );
        assert_eq!(
            admin_get_dar(&svc, &tree_pkg).expect_err("tree absent").0,
            5
        );

        // 2. HTTP POST /v2/packages fails during `load_loaded_dar_tracked` with HTTP 500
        //    INTERNAL_ERROR (U-64-R1-F6) and rolls back `dars.journal`.
        let http_resp = crate::v2_packages::upload(
            &svc,
            &crate::http::HttpRequest {
                method: "POST".into(),
                path: "/v2/packages".into(),
                query_params: HashMap::new(),
                headers: HashMap::new(),
                body: tree_bytes,
            },
            false,
        );
        assert_eq!(
            http_resp.status,
            500,
            "expected HTTP 500 INTERNAL_ERROR, got: {}",
            String::from_utf8_lossy(&http_resp.body)
        );
        let http_body = String::from_utf8_lossy(&http_resp.body);
        assert!(
            http_body.contains("INTERNAL_ERROR") && http_body.contains("ledger lock poisoned"),
            "unexpected HTTP error body: {http_body}"
        );
        assert_eq!(
            store.0.lock().expect("mem store").get("dars.journal"),
            Some(&pre_journal),
            "HTTP load_loaded_dar failure must roll back dars.journal to exact pre-call snapshot"
        );
        assert_eq!(
            admin_get_dar(&svc, &tree_pkg).expect_err("tree absent").0,
            5
        );
    }

    #[test]
    fn check_upgrades_batch_fails_closed_when_packages_lock_poisoned() {
        use std::collections::HashMap;

        let tree_bytes = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../contracts/fixtures/tree/target/tree-view.dar"),
        )
        .expect("read tree-view.dar");

        let svc = Arc::new(ExecutionService::new());
        let svc_poison = Arc::clone(&svc);
        let join = std::thread::spawn(move || {
            let _guard = svc_poison
                .v2_state()
                .packages
                .lock()
                .expect("acquire packages lock");
            panic!("intentional poison of packages for upgrade check fail-closed test");
        })
        .join();
        assert!(join.is_err());

        // 1. Admin upload with vet_all_packages=true fails closed with gRPC 13 INTERNAL_ERROR.
        let admin_err = admin_upload_dars(
            &svc,
            &[UploadDarItem {
                bytes: &tree_bytes,
                description: Some("poison-upgrade"),
                expected_main_package_id: None,
            }],
            true,
            None,
            false,
        )
        .expect_err("poisoned packages lock must fail admin upgrade check");
        assert_eq!(
            admin_err.0, 13,
            "expected gRPC INTERNAL (13), got: {admin_err:?}"
        );
        assert!(
            admin_err.1.contains("INTERNAL_ERROR")
                && admin_err.1.contains("packages lock poisoned"),
            "unexpected admin error: {admin_err:?}"
        );

        // 2. HTTP validate_only and upload both fail closed with HTTP 500 INTERNAL_ERROR.
        for validate_only in [true, false] {
            let resp = crate::v2_packages::upload(
                &svc,
                &crate::http::HttpRequest {
                    method: "POST".into(),
                    path: if validate_only {
                        "/v2/dars/validate".into()
                    } else {
                        "/v2/packages".into()
                    },
                    query_params: HashMap::new(),
                    headers: HashMap::new(),
                    body: tree_bytes.clone(),
                },
                validate_only,
            );
            assert_eq!(
                resp.status,
                500,
                "validate_only={validate_only}: {}",
                String::from_utf8_lossy(&resp.body)
            );
            let body = String::from_utf8_lossy(&resp.body);
            assert!(
                body.contains("INTERNAL_ERROR") && body.contains("packages lock poisoned"),
                "validate_only={validate_only}: {body}"
            );
        }
    }
}
