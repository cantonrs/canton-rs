//! Admin API inspection and removal of DARs and packages (contents, references, validation, unvetting).

use std::collections::{BTreeMap, BTreeSet};

use crate::service::{ExecutionService, ProtocolVettedPackage};

use super::admin_dars::check_vetting_synchronizer;
use super::vetting::protocol_entries_from_known;
use super::{
    check_upgrades_shared, is_valid_package_id, lock_vetting_update, ADMIN_PING_PACKAGE_ID,
};

/// Package summary entry returned by Admin DAR/Package inspection calls:
/// `(package_id, name, version, payload_size_bytes)`.
pub type AdminPackageSummary = (String, String, String, usize);

/// Contents of a loaded DAR returned by Admin `PackageService/GetDarContents`.
#[derive(Clone, Debug)]
pub struct AdminDarContents {
    pub main: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub packages: Vec<AdminPackageSummary>,
}

/// Contents of a loaded DALF package returned by Admin `PackageService/GetPackageContents`.
#[derive(Clone, Debug)]
pub struct AdminPackageContents {
    pub package_id: String,
    pub name: String,
    pub version: String,
    pub size: usize,
    pub modules: Vec<String>,
    pub is_utility_package: bool,
    pub language_version: String,
}

pub(super) fn find_dalf_archive_bytes(
    service: &ExecutionService,
    package_id: &str,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let dars = service
        .v2_state()
        .loaded_dars
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    for dar in &dars {
        if let Ok(entries) = lf_archive::dalf_entries(&dar.bytes) {
            if let Some((_, archive_bytes, payload)) =
                entries.into_iter().find(|(id, _, _)| id == package_id)
            {
                return Some((archive_bytes, payload));
            }
        }
    }
    None
}

/// Returns the packages inside a loaded DAR (`PackageService/GetDarContents`).
pub fn admin_get_dar_contents(
    service: &ExecutionService,
    main_package_id: &str,
) -> Result<AdminDarContents, (i32, String)> {
    if !is_valid_package_id(main_package_id) {
        return Err((3, format!("Invalid DAR main package-id: {main_package_id}")));
    }
    let entry = {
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
                        "DAR_NOT_FOUND(11,00000000): getDarContents operation failed due to non-existent DAR archive with main package-id {main_package_id}"
                    ),
                )
            })?
    };
    let known_sizes: BTreeMap<String, (String, String, usize)> = service
        .v2_state()
        .packages
        .lock()
        .map_err(|_| (13, "packages lock poisoned".to_string()))?
        .iter()
        .map(|(id, r)| {
            (
                id.clone(),
                (r.name.clone(), r.version.clone(), r.payload.len()),
            )
        })
        .collect();
    let dalf_sizes: BTreeMap<String, usize> = lf_archive::dalf_payloads(&entry.bytes)
        .unwrap_or_default()
        .into_iter()
        .map(|(id, p)| (id, p.len()))
        .collect();
    let packages = entry
        .package_ids
        .iter()
        .map(|id| {
            let (name, version) = known_sizes
                .get(id)
                .filter(|(n, _, _)| !n.is_empty())
                .map(|(n, v, _)| (n.clone(), v.clone()))
                .or_else(|| service.package_name_and_version(id))
                .unwrap_or_default();
            let size = known_sizes
                .get(id)
                .map(|(_, _, sz)| *sz)
                .filter(|&sz| sz > 0)
                .or_else(|| dalf_sizes.get(id).copied())
                .unwrap_or(0);
            (id.clone(), name, version, size)
        })
        .collect();
    Ok(AdminDarContents {
        main: entry.main_package_id,
        name: entry.name,
        version: entry.version,
        description: entry.description,
        packages,
    })
}

/// Returns decoded module list, utility flag, and LF version for `package_id` (`PackageService/GetPackageContents`).
pub fn admin_get_package_contents(
    service: &ExecutionService,
    package_id: &str,
) -> Result<AdminPackageContents, (i32, String)> {
    if !is_valid_package_id(package_id) {
        return Err((3, format!("Invalid package ID: {package_id}")));
    }
    let stored = service
        .v2_state()
        .packages
        .lock()
        .map_err(|_| (13, "packages lock poisoned".to_string()))?
        .get(package_id)
        .cloned();
    let found_dalf = find_dalf_archive_bytes(service, package_id);
    if stored.is_none() && found_dalf.is_none() {
        return Err((
            5,
            format!("PACKAGE_NOT_FOUND(11,00000000): Could not find package {package_id}"),
        ));
    }

    let (mut name, mut version) = stored
        .as_ref()
        .map(|r| (r.name.clone(), r.version.clone()))
        .unwrap_or_default();
    if name.is_empty() {
        if let Some((n, v)) = service.package_name_and_version(package_id) {
            name = n;
            version = v;
        }
    }
    let size = stored
        .as_ref()
        .map(|r| r.payload.len())
        .filter(|&n| n > 0)
        .or_else(|| found_dalf.as_ref().map(|(_, p)| p.len()))
        .unwrap_or(0);

    if let Some((archive_bytes, _)) = found_dalf {
        if let Ok(loaded) = lf_archive::load_dalf(&archive_bytes) {
            let decoded = lf_archive::decode_dalf(&archive_bytes).ok();
            let modules = decoded
                .as_ref()
                .map(|d| d.modules.clone())
                .unwrap_or_default();
            if name.is_empty() {
                if let Some(d) = decoded.as_ref() {
                    if let Some(n) = &d.package_name {
                        name = n.clone();
                    }
                    if let Some(v) = &d.package_version {
                        version = v.clone();
                    }
                }
            }
            let is_utility_package = loaded
                .package
                .modules
                .iter()
                .all(|m| m.templates.is_empty() && m.interfaces.is_empty());
            return Ok(AdminPackageContents {
                package_id: package_id.to_string(),
                name,
                version,
                size,
                modules,
                is_utility_package,
                language_version: loaded.lf_version,
            });
        }
    }

    // Fallback: inspect stored payload wrapped inside a `daml_lf.Archive` envelope.
    let (modules, language_version, is_utility_package) = stored
        .and_then(|rec| {
            use prost::Message as _;
            let env = lf_archive::proto::daml_lf::Archive {
                hash_function: lf_archive::proto::daml_lf::HashFunction::Sha256 as i32,
                hash: package_id.to_string(),
                payload: rec.payload,
            }
            .encode_to_vec();
            let loaded = lf_archive::load_dalf(&env).ok()?;
            let decoded = lf_archive::decode_dalf(&env).ok()?;
            let is_util = loaded
                .package
                .modules
                .iter()
                .all(|m| m.templates.is_empty() && m.interfaces.is_empty());
            Some((decoded.modules, loaded.lf_version, is_util))
        })
        .unwrap_or_else(|| (Vec::new(), "2.1".to_string(), true));

    Ok(AdminPackageContents {
        package_id: package_id.to_string(),
        name,
        version,
        size,
        modules,
        is_utility_package,
        language_version,
    })
}

/// Returns all loaded DAR descriptions referencing `package_id` (`PackageService/GetPackageReferences`).
pub fn admin_get_package_references(
    service: &ExecutionService,
    package_id: &str,
) -> Result<Vec<(String, String, String, String)>, (i32, String)> {
    if !is_valid_package_id(package_id) {
        return Err((3, format!("Invalid package ID: {package_id}")));
    }
    let dars = service
        .v2_state()
        .loaded_dars
        .lock()
        .map_err(|_| (13, "loaded_dars lock poisoned".to_string()))?;
    let refs = dars
        .iter()
        .filter(|d| {
            d.main_package_id == package_id || d.package_ids.iter().any(|p| p == package_id)
        })
        .map(|d| {
            (
                d.main_package_id.clone(),
                d.name.clone(),
                d.version.clone(),
                d.description.clone(),
            )
        })
        .collect();
    Ok(refs)
}

/// Validates DAR bytes without mutating participant package/DAR state (`PackageService/ValidateDar`).
pub fn admin_validate_dar(
    service: &ExecutionService,
    bytes: &[u8],
    synchronizer_id: Option<&str>,
) -> Result<String, (i32, String)> {
    if let Some(sync) = synchronizer_id.filter(|s| !s.is_empty()) {
        let _ = check_vetting_synchronizer(service, Some(sync))?;
    }
    let (loaded, _payloads) =
        lf_archive::parse_shared_dar_for_upload_with_payloads(std::io::Cursor::new(bytes))
            .map_err(|e| (3, format!("{}(8,00000000): {e}", e.node_code())))?;
    if let Err(e) =
        lf_archive::check_shared_dar_for_upload(&loaded, &std::collections::HashSet::new())
    {
        return Err((3, format!("{}(8,00000000): {e}", e.node_code())));
    }
    // [CANTON-NOTE: SEMANTICS] `GrpcPackageService.validateDar` (`GrpcPackageService.scala:77-92`)
    // delegates to `PackageService.validateDar`, so gRPC Admin `ValidateDar` runs the same upgrade check.
    if let Err(e) = check_upgrades_shared(service, &loaded) {
        return Err(e.to_admin_err());
    }
    Ok(loaded.archive.main_package_id)
}

/// Revokes vetting for all exclusive packages (and main package) of `main_package_id` (`PackageService/UnvetDar`).
///
/// [CANTON-NOTE: SEMANTICS] Serialized via `V2State::vetting_update_lock`, synchronizes topology
/// BEFORE mutating local state, and preserves validity bounds on unrelated packages
/// (`PackageOps.scala:235-250`, U-61-R3-F1, U-61-R3-F4).
pub fn admin_unvet_dar(
    service: &ExecutionService,
    main_package_id: &str,
    synchronizer_id: Option<&str>,
) -> Result<(), (i32, String)> {
    if !is_valid_package_id(main_package_id) {
        return Err((3, format!("Invalid DAR main package-id: {main_package_id}")));
    }
    let _update_guard = lock_vetting_update(service);
    let _ = check_vetting_synchronizer(service, synchronizer_id)?;
    let (entry, remaining) = {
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
                    "DAR_NOT_FOUND(11,00000000): DAR archive unvetting failed due to non-existent DAR archive with main package-id {main_package_id}"
                ),
            ));
        };
        let remaining: Vec<_> = dars
            .iter()
            .filter(|d| d.main_package_id != main_package_id)
            .cloned()
            .collect();
        (entry, remaining)
    };

    let unvet_targets: BTreeSet<String> = entry
        .package_ids
        .iter()
        .filter(|id| {
            *id == main_package_id || !remaining.iter().any(|r| r.package_ids.contains(id))
        })
        .cloned()
        .collect();

    if let Some(topo_res) = service.protocol_vetted_state(synchronizer_id) {
        let topo_state =
            topo_res.map_err(|e| (9, format!("PACKAGE_VETTING_FAILED(9,00000000): {e}")))?;
        let next_entries: Vec<ProtocolVettedPackage> = topo_state
            .packages
            .iter()
            .filter(|p| !unvet_targets.contains(&p.package_id))
            .cloned()
            .collect();
        if next_entries.len() != topo_state.packages.len() {
            service
                .sync_vetted_entries(Some(&topo_state.synchronizer_id), &next_entries)
                .map_err(|e| (9, format!("PACKAGE_VETTING_FAILED(9,00000000): {e}")))?;
            let is_primary = service
                .protocol_all_vetted_states()
                .first()
                .is_some_and(|s| s.synchronizer_id == topo_state.synchronizer_id);
            if is_primary {
                let mut known = service
                    .v2_state()
                    .packages
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for id in &unvet_targets {
                    if let Some(rec) = known.get_mut(id) {
                        rec.vetted = false;
                        rec.valid_from = None;
                        rec.valid_until = None;
                    }
                }
                drop(known);
                let mut serial_guard = service
                    .v2_state()
                    .vetting_serial
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *serial_guard = (*serial_guard).max(topo_state.serial + 1);
            }
        }
        return Ok(());
    }

    let (changed, next_entries) = {
        let known = service
            .v2_state()
            .packages
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let any = unvet_targets
            .iter()
            .any(|id| known.get(id).is_some_and(|rec| rec.vetted));
        let entries = if any {
            protocol_entries_from_known(&known, &unvet_targets)
        } else {
            Vec::new()
        };
        (any, entries)
    };
    if changed {
        service
            .sync_vetted_entries(synchronizer_id, &next_entries)
            .map_err(|e| (9, format!("PACKAGE_VETTING_FAILED(9,00000000): {e}")))?;
        let mut known = service
            .v2_state()
            .packages
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for id in &unvet_targets {
            if let Some(rec) = known.get_mut(id) {
                rec.vetted = false;
                rec.valid_from = None;
                rec.valid_until = None;
            }
        }
        drop(known);
        *service
            .v2_state()
            .vetting_serial
            .lock()
            .unwrap_or_else(|e| e.into_inner()) += 1;
    }
    Ok(())
}

/// Removes an individual unvetted, unused package (`PackageService/RemovePackage`).
///
/// [CANTON-NOTE: SEMANTICS] Serialized via `V2State::vetting_update_lock` and verifies vetting
/// status across ALL connected synchronizers (`protocol_all_vetted_states()`, matching Canton 3.7.2
/// `PackageService.scala:155-167`, `PackageOps.scala:55-66,178-206`, U-61-R4-F5).
pub fn admin_remove_package(
    service: &ExecutionService,
    package_id: &str,
    force: bool,
) -> Result<(), (i32, String)> {
    if !is_valid_package_id(package_id) {
        return Err((3, format!("Invalid package ID: {package_id}")));
    }
    let _update_guard = lock_vetting_update(service);
    let exists_in_pkgs = service
        .v2_state()
        .packages
        .lock()
        .map_err(|_| (13, "packages lock poisoned".to_string()))?
        .contains_key(package_id);
    let referenced_dars = admin_get_package_references(service, package_id)?;
    let vetted_in_protocol = service
        .protocol_all_vetted_states()
        .iter()
        .any(|state| state.packages.iter().any(|p| p.package_id == package_id));
    if !exists_in_pkgs && referenced_dars.is_empty() && !vetted_in_protocol {
        return Err((
            5,
            format!("PACKAGE_NOT_FOUND(11,00000000): Could not find package {package_id}"),
        ));
    }
    if package_id == ADMIN_PING_PACKAGE_ID {
        return Err((
            9,
            format!(
                "PACKAGE_OR_DAR_REMOVAL_ERROR(9,00000000): Removal of package {package_id} failed as packages needed for admin workflows cannot be removed."
            ),
        ));
    }
    if !force {
        if !referenced_dars.is_empty() {
            return Err((
                9,
                format!(
                    "PACKAGE_OR_DAR_REMOVAL_ERROR(9,00000000): Package {package_id} is still referenced by DAR {}.",
                    referenced_dars[0].0
                ),
            ));
        }
        // [CANTON-NOTE: INVARIANT] Fail closed (`INTERNAL`) on poisoned package/contract locks so
        // lock poison can never silently skip vetting or active-contract removal checks (S-QUAL-002).
        let is_vetted = service
            .v2_state()
            .packages
            .lock()
            .map_err(|_| (13, "packages lock poisoned".to_string()))?
            .get(package_id)
            .is_some_and(|r| r.vetted);
        if is_vetted || vetted_in_protocol {
            return Err((
                9,
                format!(
                    "PACKAGE_OR_DAR_REMOVAL_ERROR(9,00000000): Package {package_id} is currently vetted and cannot be removed without force."
                ),
            ));
        }
        {
            let contracts = service
                .generic_contracts
                .read()
                .map_err(|_| (13, "generic_contracts lock poisoned".to_string()))?;
            if let Some(c) = contracts.values().find(|c| {
                c.active && (c.package_id == package_id || c.template_id.package_id == package_id)
            }) {
                return Err((
                    9,
                    format!(
                        "PACKAGE_OR_DAR_REMOVAL_ERROR(9,00000000): Package {package_id} is in-use by contract {}.",
                        c.contract_id
                    ),
                ));
            }
        }
    }
    service
        .v2_state()
        .packages
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(package_id);
    service
        .v2_state()
        .known_packages
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|id| id != package_id);
    service
        .package_names
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|(_, id, _)| id != package_id);
    service
        .lf_packages
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|p| p.main_package_id != package_id);
    let fallback_main = service
        .v2_state()
        .loaded_dars
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .rev()
        .find(|d| d.main_package_id != package_id)
        .map(|d| d.main_package_id.clone());
    service.unload_protocol_packages(&[package_id.to_string()], fallback_main.as_deref());
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::service::{ApiError, ProtocolCommitter, ProtocolVettedState, TransactionCommit};
    use crate::v2_packages::PackageRec;

    struct TwoSyncSecondaryVettedCommitter {
        pkg_id: String,
    }

    impl ProtocolCommitter for TwoSyncSecondaryVettedCommitter {
        fn commit(&self, _commit: &TransactionCommit) -> Result<(), ApiError> {
            Ok(())
        }

        fn all_vetted_states(&self) -> Vec<ProtocolVettedState> {
            vec![
                ProtocolVettedState {
                    synchronizer_id:
                        "syncA::1220111111111111111111111111111111111111111111111111111111111111"
                            .to_string(),
                    serial: 1,
                    packages: Vec::new(),
                },
                ProtocolVettedState {
                    synchronizer_id:
                        "syncB::1220222222222222222222222222222222222222222222222222222222222222"
                            .to_string(),
                    serial: 1,
                    packages: vec![ProtocolVettedPackage {
                        package_id: self.pkg_id.clone(),
                        valid_from_micros: None,
                        valid_until_micros: None,
                    }],
                },
            ]
        }
    }

    #[test]
    fn admin_remove_package_rejects_package_vetted_only_on_secondary_sync() {
        let svc = Arc::new(ExecutionService::new());
        let pkg_id = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        svc.v2_state()
            .packages
            .lock()
            .expect("packages lock")
            .insert(
                pkg_id.to_string(),
                PackageRec {
                    payload: vec![1, 2, 3],
                    name: "secondary-only".to_string(),
                    version: "1.0.0".to_string(),
                    vetted: false,
                    valid_from: None,
                    valid_until: None,
                },
            );
        svc.set_committer(Arc::new(TwoSyncSecondaryVettedCommitter {
            pkg_id: pkg_id.to_string(),
        }));
        // Confirm primary mirror still has vetted = false (so only protocol_all_vetted_states catches it).
        assert!(
            !svc.v2_state()
                .packages
                .lock()
                .expect("packages lock")
                .get(pkg_id)
                .expect("package present")
                .vetted
        );

        let err = admin_remove_package(&svc, pkg_id, false)
            .expect_err("package vetted only on syncB must not be removed without force");
        assert_eq!(
            err.0, 9,
            "expected gRPC FailedPrecondition (9), got {err:?}"
        );
        assert!(
            err.1.contains("PACKAGE_OR_DAR_REMOVAL_ERROR") && err.1.contains("currently vetted"),
            "unexpected error: {}",
            err.1
        );
        assert!(
            svc.v2_state()
                .packages
                .lock()
                .expect("packages lock")
                .contains_key(pkg_id),
            "rejected admin_remove_package must leave package intact"
        );
    }
}
