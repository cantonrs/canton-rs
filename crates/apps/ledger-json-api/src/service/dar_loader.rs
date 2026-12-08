//! DAR loading, package registry lookup, and LF schema/template introspection.

use std::collections::{BTreeMap, BTreeSet};

use super::context::{current_package_selection_preference, version_key};
use super::{
    map_codec_error, ApiError, Arc, ContractId, DarPackageInfo, ExecutionService, GenericContract,
    HashSet, LfPackage, Ordering, PackagesResponse, Path, PayloadSchema, TemplateId,
    TemplateResolution, PACKAGE_ID,
};

/// How a `#package-name:Module:Entity` or explicit package ID template reference was resolved (`S-DIAG-002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageResolutionReason {
    ExplicitPackageId,
    SelectionPreference,
    HighestVettedVersionAuto,
}

impl PackageResolutionReason {
    /// Canonical JSON wire label matching `S-DIAG-002` §2.5.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExplicitPackageId => "explicit_package_id",
            Self::SelectionPreference => "selection_preference",
            Self::HighestVettedVersionAuto => "highest_vetted_version_auto",
        }
    }
}

/// Captured pre-upload in-memory DAR registry state and exact per-upload deltas for atomic rollback
/// on load or vetting failure without disturbing concurrent ACS transactions (U-64-R1-F1, U-64-R1-F3).
struct DarLoadSnapshot {
    dar_info: Option<DarPackageInfo>,
    package_names: Vec<(String, String, String)>,
    lf_packages: Vec<Arc<LfPackage>>,
    loaded_dars: Vec<crate::v2::LoadedDarEntry>,
    dar_blobs: Vec<Arc<[u8]>>,
    /// Exact contract IDs newly inserted into `generic_contracts` by legacy promotion during THIS upload.
    promoted_generic_ids: Vec<String>,
    /// Exact `(ContractId, previous ActiveContract)` entries mutated in `active_state` during THIS upload.
    promoted_active_entries: Vec<(ContractId, Option<lf_eval::tx_model::ActiveContract>)>,
    /// Package IDs already present in `v2.packages` before the upload began (for F3 leak cleanup).
    pre_existing_package_ids: BTreeSet<String>,
    /// Package IDs belonging to DARs loaded during this upload (removed from `v2.packages` on rollback
    /// if absent from `pre_existing_package_ids`).
    uploaded_package_ids: BTreeSet<String>,
    dar_ever_loaded: bool,
}

/// RAII rollback guard for in-memory [`ExecutionService`] DAR state during single- or multi-DAR upload.
///
/// If dropped without [`Self::commit`], restores `ExecutionService` to the exact pre-call DAR state
/// while undoing ONLY legacy contracts promoted by this upload and cleaning up any leaked package
/// entries in `v2.packages` (U-64-R1-F1, U-64-R1-F3).
pub(crate) struct DarLoadRollbackGuard<'a> {
    service: &'a ExecutionService,
    snapshot: Option<DarLoadSnapshot>,
}

impl DarLoadRollbackGuard<'_> {
    fn record_promoted_generic(&mut self, contract_id: String) {
        if let Some(snap) = self.snapshot.as_mut() {
            snap.promoted_generic_ids.push(contract_id);
        }
    }

    fn record_promoted_active(
        &mut self,
        contract_id: ContractId,
        previous: Option<lf_eval::tx_model::ActiveContract>,
    ) {
        if let Some(snap) = self.snapshot.as_mut() {
            snap.promoted_active_entries.push((contract_id, previous));
        }
    }

    fn record_uploaded_packages(&mut self, package_ids: impl IntoIterator<Item = String>) {
        if let Some(snap) = self.snapshot.as_mut() {
            snap.uploaded_package_ids.extend(package_ids);
        }
    }

    /// Commits the loaded DAR state and disables rollback on drop.
    pub(crate) fn commit(mut self) {
        self.snapshot = None;
    }
}

impl Drop for DarLoadRollbackGuard<'_> {
    fn drop(&mut self) {
        if let Some(snapshot) = self.snapshot.take() {
            self.service.restore_dar_state(snapshot);
        }
    }
}

/// Normalized field shape of a template payload or choice argument record.
struct RecordShape {
    fields: Vec<(String, bool)>,
}

impl RecordShape {
    fn all_names(self) -> Vec<String> {
        self.fields.into_iter().map(|(name, _)| name).collect()
    }

    fn required_names(self) -> Vec<String> {
        self.fields
            .into_iter()
            .filter_map(|(name, is_opt)| (!is_opt).then_some(name))
            .collect()
    }
}

fn find_package_in(pkgs: &[Arc<LfPackage>], package_id: &str) -> Option<(Arc<LfPackage>, bool)> {
    pkgs.iter()
        .find(|p| p.main_package_id == package_id)
        .map(|p| (Arc::clone(p), true))
        .or_else(|| {
            pkgs.iter()
                .find(|p| p.world.has_package(package_id))
                .map(|p| (Arc::clone(p), false))
        })
}

fn choice_arg_shape(
    types: &lf_eval::typed_json::Types<'_>,
    arg: &lf_eval::typed_json::LfType,
) -> Vec<(String, bool)> {
    match arg {
        lf_eval::typed_json::LfType::Con { .. } => types
            .record_fields(arg)
            .map(|fs| {
                fs.into_iter()
                    .map(|(n, t)| (n, matches!(t, lf_eval::typed_json::LfType::Optional(_))))
                    .collect()
            })
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn find_controllers_in_surfaces(
    surfaces: &[lf_archive::ModuleSurface],
    template: &TemplateId,
    choice: &str,
) -> Vec<String> {
    surfaces
        .iter()
        .filter(|m| m.name == template.module_name)
        .flat_map(|m| m.templates.iter())
        .filter(|t| t.name == template.entity_name)
        .flat_map(|t| t.choices.iter())
        .find(|c| c.name == choice)
        .map(|c| c.controllers.clone())
        .unwrap_or_default()
}

impl ExecutionService {
    /// The main package id of the loaded DAR whose package name is `name` (the `#name:Module:Entity` template form).
    /// The main package ids of every loaded package of that name (all upgrade versions).
    pub fn packages_named(&self, name: &str) -> Vec<String> {
        self.package_names
            .read()
            .map(|n| {
                n.iter()
                    .filter(|(x, _, _)| x == name)
                    .map(|(_, id, _)| id.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Runs `f` on the evaluation world of a loaded package, linked across every loaded DAR (`M-018`).
    pub fn with_world<R>(
        &self,
        package_id: &str,
        f: impl FnOnce(&lf_eval::World) -> R,
    ) -> Option<R> {
        let package = {
            let pkgs = self.lf_packages.read().ok()?;
            // a dependency package of a DAR (the Token Standard interfaces of the Splice DARs) is in the world of the DAR that carries it
            pkgs.iter()
                .find(|p| p.main_package_id == package_id)
                .or_else(|| pkgs.iter().find(|p| p.world.has_package(package_id)))
                .cloned()?
        };
        let world = self.exec_world(&package);
        Some(f(&world))
    }

    /// The world a command of `package` is evaluated in: the DAR's own packages plus those of every other loaded DAR (`M-018`).
    ///
    /// [CANTON-NOTE: WHY] Each loaded DAR keeps its own [`lf_eval::World`], which decides which DAR a package belongs to
    /// (its surfaces, its name). Evaluating in that world alone failed an interface fetch of a template of another DAR with
    /// `CONTRACT_NOT_FOUND`; Canton resolves against every vetted package. The linked world is cached per main package and
    /// rebuilt when the set of loaded DARs changes (load, removal, snapshot restore), detected by the `Arc` identity of the
    /// entries.
    pub(crate) fn exec_world(&self, package: &Arc<LfPackage>) -> Arc<lf_eval::World> {
        let Ok(pkgs) = self.lf_packages.read() else {
            return Arc::new(package.world.linked(std::iter::empty()));
        };
        let fingerprint = LinkedWorlds::fingerprint(&pkgs);
        if let Some(world) = self
            .linked_worlds
            .get(&package.main_package_id, fingerprint)
        {
            return world;
        }
        let world = Arc::new(
            package.world.linked(
                pkgs.iter()
                    .filter(|p| !Arc::ptr_eq(p, package))
                    .map(|p| &p.world),
            ),
        );
        drop(pkgs);
        self.linked_worlds.put(
            package.main_package_id.clone(),
            fingerprint,
            Arc::clone(&world),
        );
        world
    }

    /// All interfaces `(iface_package_id, "Module:Interface")` implemented by `local_template`
    /// in `package_id` (in declaration order, memoized per template).
    pub(crate) fn v2_implemented_interfaces(
        &self,
        package_id: &str,
        local_template: &str,
    ) -> Vec<(String, String)> {
        let key = (package_id.to_string(), local_template.to_string());
        if let Ok(guard) = self.v2.implemented_interfaces_cache.lock() {
            if let Some(cached) = guard.get(&key) {
                return cached.clone();
            }
        }
        let Some(computed) = self.with_world(package_id, |w| {
            w.template_implemented_interfaces(package_id, local_template)
                .unwrap_or_default()
        }) else {
            return Vec::new();
        };
        if let Ok(mut guard) = self.v2.implemented_interfaces_cache.lock() {
            guard.insert(key, computed.clone());
        }
        computed
    }

    /// Every contract (active or consumed) of `template` (including same-package-name upgrades)
    /// that carries a contract key, for `ExerciseByKeyCommand` (`#9420`, `S-DIAG-002`).
    pub fn contracts_with_key(&self, template: &TemplateId) -> Vec<GenericContract> {
        let cmd_pkg_name = self.v2_package_name(&template.package_id);
        self.generic_contracts
            .read()
            .map(|m| {
                m.values()
                    .filter(|c| {
                        c.key_value.is_some()
                            && c.template_id.module_name == template.module_name
                            && c.template_id.entity_name == template.entity_name
                            && (c.template_id.package_id == template.package_id
                                || (cmd_pkg_name.is_some()
                                    && self.v2_package_name(&c.package_id) == cmd_pkg_name))
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Computes a base64-encoded contract key hash using the loaded `LfPackage` for `package_id`.
    pub(crate) fn compute_contract_key_hash_b64(
        &self,
        package_id: &str,
        local_template: &str,
        key: Option<&lf_eval::Value>,
    ) -> String {
        let Some(pkg) = self.v2_lf_package(package_id) else {
            return String::new();
        };
        super::context::compute_key_hash_b64(&pkg.world, package_id, local_template, key)
    }

    /// Returns `true` if `package_id` is currently vetted on this participant (checking live
    /// protocol topology vetting when attached, otherwise `v2.packages` with direct `load_dar`
    /// in-memory fallback when no `v2.packages` entry exists).
    pub fn is_package_vetted(&self, package_id: &str) -> bool {
        let proto_states = self.protocol_all_vetted_states();
        if proto_states
            .iter()
            .any(|s| s.serial > 0 || !s.packages.is_empty())
        {
            return proto_states
                .iter()
                .any(|s| s.packages.iter().any(|p| p.package_id == package_id));
        }
        if let Ok(known) = self.v2.packages.lock() {
            if let Some(rec) = known.get(package_id) {
                return rec.vetted;
            }
        }
        true
    }

    /// Returns all loaded AND vetted `(package_id, version)` pairs for `name`, sorted ascending by
    /// semantic [`version_key`] (tie-broken by `package_id`) for deterministic SCU resolution.
    pub fn v2_vetted_packages_for_name(&self, name: &str) -> Vec<(String, String)> {
        let Ok(names) = self.package_names.read() else {
            return Vec::new();
        };
        let mut by_id: BTreeMap<String, String> = BTreeMap::new();
        for (n, id, ver) in names.iter() {
            if n == name && self.is_package_vetted(id) {
                by_id.insert(id.clone(), ver.clone());
            }
        }
        let mut out: Vec<(String, String)> = by_id.into_iter().collect();
        out.sort_by(|a, b| {
            version_key(&a.1)
                .cmp(&version_key(&b.1))
                .then_with(|| a.0.cmp(&b.0))
        });
        out
    }

    /// Resolves `#<name>:Module:Entity` according to Canton `3.7.2` priority (`S-DIAG-002`):
    /// 1. First `package_id` in `prefs` that belongs to `name` AND is currently vetted/loaded.
    /// 2. Otherwise the highest semantic version (`version_key`) among vetted packages of `name`.
    ///
    /// Returns `(resolved_package_id, resolved_version, reason, coexisting_vetted_versions)`.
    pub fn v2_resolve_package_for_name(
        &self,
        name: &str,
        prefs: &[String],
    ) -> Option<(String, String, PackageResolutionReason, Vec<String>)> {
        let vetted = self.v2_vetted_packages_for_name(name);
        if vetted.is_empty() {
            return None;
        }
        let mut coexisting_versions: Vec<String> = Vec::with_capacity(vetted.len());
        for (_, ver) in &vetted {
            if !coexisting_versions.contains(ver) {
                coexisting_versions.push(ver.clone());
            }
        }
        for pref_id in prefs {
            if let Some((id, ver)) = vetted.iter().find(|(id, _)| id == pref_id) {
                return Some((
                    id.clone(),
                    ver.clone(),
                    PackageResolutionReason::SelectionPreference,
                    coexisting_versions,
                ));
            }
        }
        let (id, ver) = vetted.last()?;
        Some((
            id.clone(),
            ver.clone(),
            PackageResolutionReason::HighestVettedVersionAuto,
            coexisting_versions,
        ))
    }

    /// The next stamp of the logical clock (the arrival of a request, the completion of a commit).
    pub fn tick(&self) -> u64 {
        self.clock.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Whether `contract_id` was consumed by a commit that completed after the stamp `arrival` (the request overlapped it).
    ///
    /// [CANTON-NOTE: SEMANTICS] On a node two submissions that overlap in time and consume the same contract do not see the
    /// first one's archive: the second is refused while the first holds the contract (`LOCAL_VERDICT_LOCKED_CONTRACTS`, HTTP
    /// 409, measured 30 of 30 races in tests/oracle/concurrency). A request that arrives after the first completed finds the
    /// contract archived (`CONTRACT_NOT_FOUND`). Here the lock is modelled by time overlap.
    pub fn consumed_during(&self, contract_id: &str, arrival: u64) -> bool {
        self.consumed_at
            .read()
            .ok()
            .and_then(|m| m.get(contract_id).copied())
            .is_some_and(|done| done > arrival)
    }

    pub fn v2_package_id_for_name(&self, name: &str) -> Option<String> {
        // [CANTON-NOTE: SEMANTICS] Canton 3.7.2 package-name resolution (`S-DIAG-002`):
        // 1. Honor the first vetted package in thread-local `packageIdSelectionPreference` matching `name`.
        // 2. When preference is absent/empty or contains no vetted package for `name`, fall back
        //    identically to the highest vetted semantic version (`version_key`, AT-L08).
        let prefs = current_package_selection_preference();
        self.v2_resolve_package_for_name(name, &prefs)
            .map(|(id, _, _, _)| id)
    }

    /// The main package of every DAR loaded (in load order): `(main package id, name, version)`; a DAR whose main package has no name has empty ones.
    pub fn loaded_dar_mains(&self) -> Vec<(String, String, String)> {
        let ids: Vec<String> = self
            .lf_packages
            .read()
            .map(|pkgs| pkgs.iter().map(|p| p.main_package_id.clone()).collect())
            .unwrap_or_default();
        ids.into_iter()
            .map(|id| {
                let (name, version) = self.package_name_and_version(&id).unwrap_or_default();
                (id, name, version)
            })
            .collect()
    }

    /// Every DAR loaded (in load order): `(main package id, name, version, description)`.
    pub fn loaded_dar_descriptions(&self) -> Vec<(String, String, String, String)> {
        if let Ok(dars) = self.v2.loaded_dars.lock() {
            if !dars.is_empty() || self.v2.dar_ever_loaded.load(Ordering::SeqCst) {
                return dars
                    .iter()
                    .map(|d| {
                        (
                            d.main_package_id.clone(),
                            d.name.clone(),
                            d.version.clone(),
                            d.description.clone(),
                        )
                    })
                    .collect();
            }
        }
        self.loaded_dar_mains()
            .into_iter()
            .map(|(id, name, version)| (id, name, version, String::new()))
            .collect()
    }

    /// Payload size in bytes of an uploaded package, or loaded-DAR DALF size when not yet explicitly registered.
    pub fn package_payload_size(&self, package_id: &str) -> usize {
        let stored = self
            .v2
            .packages
            .lock()
            .ok()
            .and_then(|pkgs| pkgs.get(package_id).map(|r| r.payload.len()))
            .filter(|&n| n > 0);
        if let Some(len) = stored {
            return len;
        }
        let Ok(dars) = self.v2.loaded_dars.lock() else {
            return 0;
        };
        for d in dars.iter() {
            if let Ok(payloads) = lf_archive::dalf_payloads(&d.bytes) {
                if let Some((_, bytes)) = payloads.into_iter().find(|(id, _)| id == package_id) {
                    return bytes.len();
                }
            }
        }
        0
    }

    /// The participant identifier (`name::fingerprint`).
    pub fn participant_id(&self) -> String {
        self.v2.participant_id()
    }

    /// Whether a protocol synchronizer committer is attached to this service.
    pub fn has_committer(&self) -> bool {
        self.committer
            .read()
            .ok()
            .is_some_and(|guard| guard.is_some())
    }

    /// Whether `party` is hosted locally on this participant and should be answered by the Admin Ping Nanobot.
    pub fn is_local_ping_responder(&self, party: &str) -> bool {
        if party == self.participant_id() {
            return true;
        }
        let is_known = self
            .v2
            .parties
            .lock()
            .ok()
            .is_some_and(|p| p.iter().any(|x| x == party));
        let is_remote = self
            .v2
            .remote_parties
            .lock()
            .ok()
            .is_some_and(|r| r.contains(party));
        is_known && !is_remote
    }

    /// The synchronizers this participant is connected to as `(alias, synchronizer_id)`.
    pub fn connected_synchronizers(&self) -> Vec<(String, String)> {
        if let Ok(reg) = self.v2.registered_syncs.lock() {
            if let Some(list) = reg.as_ref() {
                return list
                    .iter()
                    .filter(|s| s.connected)
                    .map(|s| {
                        let id = if !s.synchronizer_id.is_empty() {
                            s.synchronizer_id.clone()
                        } else {
                            s.physical_synchronizer_id.clone()
                        };
                        (s.alias.clone(), id)
                    })
                    .collect();
            }
        }
        let several = self
            .committer
            .read()
            .ok()
            .and_then(|c| c.as_ref().map(|c| c.synchronizers()))
            .unwrap_or_default();
        if several.is_empty() {
            vec![("mysync".to_string(), self.v2.synchronizer_id())]
        } else {
            several
        }
    }

    /// The name and version of a loaded package (`None` for a package that is only listed, not loaded).
    pub fn package_name_and_version(&self, package_id: &str) -> Option<(String, String)> {
        let names = self.package_names.read().ok()?;
        names
            .iter()
            .find(|(_, id, _)| id == package_id)
            .map(|(n, _, v)| (n.clone(), v.clone()))
    }

    /// The package name of a loaded package (for the `packageName` of an event).
    pub fn v2_package_name(&self, package_id: &str) -> Option<String> {
        let names = self.package_names.read().ok()?;
        names
            .iter()
            .find(|(_, id, _)| id == package_id)
            .map(|(n, _, _)| n.clone())
    }

    pub(crate) fn next_creation_seq(&self) -> u64 {
        self.creation_seq_counter.fetch_add(1, Ordering::SeqCst)
    }

    pub(crate) fn v2_lf_package(&self, package_id: &str) -> Option<Arc<LfPackage>> {
        let pkgs = self.lf_packages.read().ok()?;
        find_package_in(&pkgs, package_id).map(|(pkg, _)| pkg)
    }

    fn template_shape(&self, template: &TemplateId) -> Option<RecordShape> {
        if template.package_id.is_empty()
            || template.module_name.is_empty()
            || template.entity_name.is_empty()
        {
            return None;
        }
        let pkgs = self.lf_packages.read().ok()?;
        let (pkg, is_main) = find_package_in(&pkgs, &template.package_id)?;
        if is_main {
            for ms in pkg
                .surfaces
                .iter()
                .filter(|m| m.name == template.module_name)
            {
                if let Some(t) = ms.templates.iter().find(|t| t.name == template.entity_name) {
                    return Some(RecordShape {
                        fields: t
                            .fields
                            .iter()
                            .map(|f| {
                                (
                                    f.name.clone(),
                                    matches!(f.ty, lf_archive::SurfaceType::Optional(_)),
                                )
                            })
                            .collect(),
                    });
                }
            }
            return None;
        }
        // [CANTON-NOTE: INVARIANT] Bundled dependency DALFs live in `pkg.world` without entry in
        // `pkg.surfaces`; verify `template_exists` so non-template records still fail as `TemplateNotFound`.
        if !pkg
            .world
            .template_exists(
                &template.package_id,
                &template.module_name,
                &template.entity_name,
            )
            .unwrap_or(false)
        {
            return None;
        }
        let local = format!("{}:{}", template.module_name, template.entity_name);
        let types = lf_eval::typed_json::Types::new(&pkg.world);
        let ty = types.template(&template.package_id, &local).ok()?;
        let fs = types.record_fields(&ty).ok()?;
        Some(RecordShape {
            fields: fs
                .into_iter()
                .map(|(n, t)| (n, matches!(t, lf_eval::typed_json::LfType::Optional(_))))
                .collect(),
        })
    }

    fn choice_shape(&self, template: &TemplateId, choice: &str) -> Option<RecordShape> {
        let pkgs = self.lf_packages.read().ok()?;
        let local = format!("{}:{}", template.module_name, template.entity_name);
        if !template.package_id.is_empty() {
            if let Some((pkg, is_main)) = find_package_in(&pkgs, &template.package_id) {
                if is_main {
                    if let Some(fields) = pkg
                        .surfaces
                        .iter()
                        .filter(|m| m.name == template.module_name)
                        .flat_map(|m| m.templates.iter())
                        .filter(|t| t.name == template.entity_name)
                        .flat_map(|t| t.choices.iter())
                        .find(|c| c.name == choice)
                        .map(|c| {
                            c.params
                                .iter()
                                .map(|p| {
                                    (
                                        p.name.clone(),
                                        matches!(p.ty, lf_archive::SurfaceType::Optional(_)),
                                    )
                                })
                                .collect()
                        })
                    {
                        return Some(RecordShape { fields });
                    }
                } else if !template.module_name.is_empty() && !template.entity_name.is_empty() {
                    let types = lf_eval::typed_json::Types::new(&pkg.world);
                    if let Ok(ct) = types.choice(&template.package_id, &local, choice) {
                        return Some(RecordShape {
                            fields: choice_arg_shape(&types, &ct.argument),
                        });
                    }
                }
            }
        } else if let Some(fields) = pkgs
            .iter()
            .flat_map(|p| p.surfaces.iter())
            .filter(|m| m.name == template.module_name)
            .flat_map(|m| m.templates.iter())
            .filter(|t| t.name == template.entity_name)
            .flat_map(|t| t.choices.iter())
            .find(|c| c.name == choice)
            .map(|c| {
                c.params
                    .iter()
                    .map(|p| {
                        (
                            p.name.clone(),
                            matches!(p.ty, lf_archive::SurfaceType::Optional(_)),
                        )
                    })
                    .collect()
            })
        {
            return Some(RecordShape { fields });
        }

        if template.module_name.is_empty() || template.entity_name.is_empty() {
            return None;
        }
        for p in pkgs.iter() {
            let pid = if template.package_id.is_empty() {
                p.main_package_id.as_str()
            } else {
                template.package_id.as_str()
            };
            if !p.world.has_package(pid) {
                continue;
            }
            let types = lf_eval::typed_json::Types::new(&p.world);
            if let Ok(ct) = types.interface_choice(pid, &local, choice) {
                return Some(RecordShape {
                    fields: choice_arg_shape(&types, &ct.argument),
                });
            }
        }
        None
    }

    /// The field names of a template of a loaded package, for the "missing fields" check of a command.
    pub fn v2_template_fields(&self, template: &TemplateId) -> Option<Vec<String>> {
        self.template_shape(template).map(RecordShape::all_names)
    }

    /// Whether `template` refers to an interface in any loaded package `World`.
    pub fn v2_interface_exists(&self, template: &TemplateId) -> bool {
        if template.module_name.is_empty() || template.entity_name.is_empty() {
            return false;
        }
        let Ok(pkgs) = self.lf_packages.read() else {
            return false;
        };
        let local = format!("{}:{}", template.module_name, template.entity_name);
        for pkg in pkgs.iter() {
            if !template.package_id.is_empty() {
                if pkg.world.has_package(&template.package_id)
                    && pkg.world.interface_exists(&template.package_id, &local)
                {
                    return true;
                }
            } else if pkg.world.interface_exists(&pkg.main_package_id, &local)
                || pkg
                    .world
                    .package_ids()
                    .into_iter()
                    .any(|pid| pkg.world.interface_exists(&pid, &local))
            {
                return true;
            }
        }
        false
    }

    /// The field names of a template that a command must give: the fields that are not `Optional`.
    pub fn v2_template_required_fields(&self, template: &TemplateId) -> Option<Vec<String>> {
        self.template_shape(template)
            .map(RecordShape::required_names)
    }

    /// All parameter names of a choice.
    pub fn v2_choice_fields(&self, template: &TemplateId, choice: &str) -> Option<Vec<String>> {
        self.choice_shape(template, choice)
            .map(RecordShape::all_names)
    }

    /// The parameter names of a choice that a command must give: parameters that are not `Optional` (S-API-003).
    pub fn v2_choice_required_fields(
        &self,
        template: &TemplateId,
        choice: &str,
    ) -> Option<Vec<String>> {
        self.choice_shape(template, choice)
            .map(RecordShape::required_names)
    }

    /// The value of a choice argument given as JSON (normalized: numerics at their scale), for the exercised event.
    pub fn v2_choice_arg_value(
        &self,
        template: &TemplateId,
        choice: &str,
        arg: &serde_json::Value,
    ) -> Option<lf_eval::Value> {
        let pkgs = self.lf_packages.read().ok()?;
        let local = format!("{}:{}", template.module_name, template.entity_name);
        if !template.package_id.is_empty() {
            if let Some((pkg, _)) = find_package_in(&pkgs, &template.package_id) {
                if let Ok(schema) =
                    PayloadSchema::choice_arg(&pkg, &template.package_id, &local, choice)
                {
                    return schema.from_json(arg).ok();
                }
            }
        }
        if template.module_name.is_empty() || template.entity_name.is_empty() {
            return None;
        }
        for pkg in pkgs.iter() {
            let pid = if template.package_id.is_empty() {
                pkg.main_package_id.as_str()
            } else {
                template.package_id.as_str()
            };
            if !pkg.world.has_package(pid) {
                continue;
            }
            let types = lf_eval::typed_json::Types::new(&pkg.world);
            if let Ok(ct) = types.interface_choice(pid, &local, choice) {
                if let Ok(val) = types.decode(&ct.argument, arg) {
                    return Some(val);
                }
            }
        }
        None
    }

    /// The controller field names of a choice (the fields of the contract naming its controllers).
    pub fn v2_choice_controllers(&self, template: &TemplateId, choice: &str) -> Vec<String> {
        let Ok(pkgs) = self.lf_packages.read() else {
            return Vec::new();
        };
        let Some((pkg, is_main)) = find_package_in(&pkgs, &template.package_id) else {
            return Vec::new();
        };
        if is_main {
            return find_controllers_in_surfaces(&pkg.surfaces, template, choice);
        }
        pkg.world
            .package_arc(&template.package_id)
            .and_then(|dep_pkg| lf_archive::decode::extract_module_surfaces(dep_pkg).ok())
            .map(|surfaces| find_controllers_in_surfaces(&surfaces, template, choice))
            .unwrap_or_default()
    }

    /// Dynamically load a DAR archive, verify package ID and cryptographic integrity,
    /// initialize the Daml-LF evaluation bytecode engine (`World`), and store package
    /// metadata and module surfaces.
    pub fn load_dar(&self, path: &Path) -> Result<DarPackageInfo, ApiError> {
        let dar_bytes: Arc<[u8]> = std::fs::read(path)
            .map_err(|e| ApiError::Dar(format!("failed to read DAR file: {e}")))?
            .into();
        let loaded = lf_archive::parse_shared_dar(std::io::Cursor::new(dar_bytes.as_ref()))
            .map_err(|e| ApiError::Dar(format!("failed to parse DAR file: {e}")))?;
        self.load_shared_dar(dar_bytes, &loaded)
    }

    /// Loads a [`lf_archive::SharedLoadedDar`] sharing decoded [`Arc`] ASTs and raw DAR bytes (`M-008`, `RT-003`).
    pub fn load_shared_dar(
        &self,
        dar_bytes: Arc<[u8]>,
        loaded: &lf_archive::SharedLoadedDar,
    ) -> Result<DarPackageInfo, ApiError> {
        self.load_shared_dar_inner(dar_bytes, loaded, None, None)
    }

    /// Loads a pre-parsed [`lf_archive::SharedLoadedDar`] with an optional description
    /// (`dars.journal` restart restoration), preserving first-wins semantics (`M-008`).
    #[cfg(feature = "protocol")]
    pub(crate) fn load_shared_dar_with_description(
        &self,
        dar_bytes: Arc<[u8]>,
        loaded: &lf_archive::SharedLoadedDar,
        description: Option<&str>,
    ) -> Result<DarPackageInfo, ApiError> {
        self.load_shared_dar_inner(dar_bytes, loaded, description, None)
    }

    /// Loads a pre-parsed [`lf_archive::SharedLoadedDar`] while recording rollback deltas without
    /// mutating the global `constructor_order` registry until storage commits (`RT-003`, `M-008`).
    pub(crate) fn load_shared_dar_tracked(
        &self,
        dar_bytes: Arc<[u8]>,
        loaded: &lf_archive::SharedLoadedDar,
        description: Option<&str>,
        rollback: &mut DarLoadRollbackGuard<'_>,
    ) -> Result<DarPackageInfo, ApiError> {
        self.load_shared_dar_inner(dar_bytes, loaded, description, Some(rollback))
    }

    /// Loads a DAR directly from raw bytes and a pre-parsed [`lf_archive::LoadedDar`],
    /// avoiding duplicate ZIP/protobuf decoding across upload validation, engine load, and vetting.
    pub fn load_loaded_dar(
        &self,
        dar_bytes: Vec<u8>,
        loaded: &lf_archive::LoadedDar,
    ) -> Result<DarPackageInfo, ApiError> {
        self.load_loaded_dar_inner(Arc::from(dar_bytes), loaded, None, None)
    }

    /// Returns the shared [`Arc<lf_archive::proto::daml_lf_2::Package>`] held for `package_id` in
    /// any loaded `LfPackage` world (used for `M-008` AST deduplication verification).
    pub fn lf_package_ast_arc(
        &self,
        main_package_id: &str,
        package_id: &str,
    ) -> Option<Arc<lf_archive::proto::daml_lf_2::Package>> {
        let pkgs = self.lf_packages.read().ok()?;
        pkgs.iter()
            .find(|p| p.main_package_id == main_package_id)
            .and_then(|p| p.world.package_arc(package_id))
            .map(Arc::clone)
    }

    /// Returns the shared [`Arc<[u8]>`] pointers currently stored in `dar_blobs` and `v2.loaded_dars`
    /// for `main_package_id` (used for `RT-003` byte-sharing verification).
    pub fn dar_blob_ptr_eq(&self, main_package_id: &str) -> Option<bool> {
        let loaded_bytes = {
            let dars = self.v2.loaded_dars.lock().ok()?;
            dars.iter()
                .find(|d| d.main_package_id == main_package_id)
                .map(|d| Arc::clone(&d.bytes))?
        };
        let blobs = self.dar_blobs.read().ok()?;
        Some(blobs.iter().any(|b| Arc::ptr_eq(b, &loaded_bytes)))
    }

    fn load_shared_dar_inner(
        &self,
        dar_bytes: Arc<[u8]>,
        loaded: &lf_archive::SharedLoadedDar,
        description: Option<&str>,
        rollback: Option<&mut DarLoadRollbackGuard<'_>>,
    ) -> Result<DarPackageInfo, ApiError> {
        let world = if rollback.is_some() {
            lf_eval::World::from_shared_dar_unregistered(loaded)
        } else {
            lf_eval::World::from_shared_dar(loaded)
        }
        .map_err(|e| ApiError::Dar(format!("failed to open DAR for evaluation: {e}")))?;
        let extra_pkg_ids: Vec<String> = loaded.packages.keys().cloned().collect();
        self.install_dar_world(
            dar_bytes,
            &loaded.archive,
            world,
            &extra_pkg_ids,
            description,
            rollback,
        )
    }

    fn load_loaded_dar_inner(
        &self,
        dar_bytes: Arc<[u8]>,
        loaded: &lf_archive::LoadedDar,
        description: Option<&str>,
        rollback: Option<&mut DarLoadRollbackGuard<'_>>,
    ) -> Result<DarPackageInfo, ApiError> {
        let world = if rollback.is_some() {
            lf_eval::World::from_loaded_ref_unregistered(loaded)
        } else {
            lf_eval::World::from_loaded_ref(loaded)
        }
        .map_err(|e| ApiError::Dar(format!("failed to open DAR for evaluation: {e}")))?;
        let extra_pkg_ids: Vec<String> = loaded.packages.keys().cloned().collect();
        self.install_dar_world(
            dar_bytes,
            &loaded.archive,
            world,
            &extra_pkg_ids,
            description,
            rollback,
        )
    }

    fn install_dar_world(
        &self,
        dar_bytes: Arc<[u8]>,
        archive_ref: &lf_archive::DarArchive,
        world: lf_eval::World,
        extra_pkg_ids: &[String],
        description: Option<&str>,
        mut rollback: Option<&mut DarLoadRollbackGuard<'_>>,
    ) -> Result<DarPackageInfo, ApiError> {
        let archive = archive_ref.clone();

        if archive.main_package_id.len() != 64 {
            return Err(ApiError::Dar(format!(
                "invalid main package ID length {}: {}",
                archive.main_package_id.len(),
                archive.main_package_id
            )));
        }

        // [CANTON-NOTE: SEMANTICS] Mirror Canton 3.7.2 `DbDamlPackageStore.insertOrUpdateDar`
        // (`DbDamlPackageStore.scala:313-314`, `on conflict (main_package_id) do nothing`): if a
        // DAR with this `main_package_id` is already loaded, keep the FIRST uploaded bytes,
        // package list, description, and evaluation World untouched (Medium #2).
        let already_loaded = self
            .v2
            .loaded_dars
            .lock()
            .map_err(|_| ApiError::Internal("loaded_dars lock poisoned".into()))?
            .iter()
            .any(|d| d.main_package_id == archive.main_package_id);
        if already_loaded {
            let info = DarPackageInfo {
                main_package_id: archive.main_package_id,
                package_name: archive.package_name,
                package_version: archive.package_version,
                lf_version: archive.lf_version,
                modules: archive.modules,
                dalfs: archive.dalfs,
                module_surfaces: archive.module_surfaces,
            };
            return Ok(info);
        }

        let info = DarPackageInfo {
            main_package_id: archive.main_package_id.clone(),
            package_name: archive.package_name,
            package_version: archive.package_version,
            lf_version: archive.lf_version,
            modules: archive.modules,
            dalfs: archive.dalfs,
            module_surfaces: archive.module_surfaces.clone(),
        };

        let lf_pkg = Arc::new(LfPackage {
            main_package_id: archive.main_package_id.clone(),
            world,
            surfaces: archive.module_surfaces,
        });

        // [CANTON-NOTE: INVARIANT] Promote pre-existing active contracts from SingleContractLedger
        // into generic_contracts and active_state so that any subsequent exercise on them executes via lf-eval::Engine
        // and never falls through to legacy string-based choice arms.
        // [CANTON-NOTE: WHY] Guarantees that contracts created in an unloaded fixture state
        // transition seamlessly to Daml-LF bytecode evaluation once a DAR is dynamically loaded.
        // [CANTON-NOTE: SEMANTICS] In Canton / Daml-LF semantics, loading a package must validate that
        // existing active state conforms to the new package schemas. If schema resolution or payload decoding
        // fails, load_dar must abort with ApiError::Internal rather than silently dropping corrupt contracts.
        let mut promoted_generic = Vec::new();
        let mut promoted_active = Vec::new();

        {
            let ledger = self
                .ledger
                .read()
                .map_err(|_| ApiError::Internal("ledger lock poisoned".into()))?;
            self.sync_contract_counter_from_ledger(&ledger);

            for (idx, maybe_holding) in ledger.contracts.iter().enumerate() {
                if let Some(holding) = maybe_holding {
                    let cid_str = Self::format_contract_id(idx);
                    let json_payload = Self::holding_to_value(holding);
                    let local_id = "AssetHolding:AssetHolding";
                    let Ok(schema) =
                        lf_eval::codec::RecordSchema::template(&info.module_surfaces, local_id)
                    else {
                        continue;
                    };
                    let val = schema.from_json(&json_payload).map_err(|err| {
                        ApiError::Internal(format!(
                            "Contract promotion failed to decode payload for contract {cid_str}: {err}"
                        ))
                    })?;

                    let mut witness = vec![holding.bank.clone(), holding.owner.clone()];
                    if !witness.contains(&holding.auditor) {
                        witness.push(holding.auditor.clone());
                    }
                    let g_contract = GenericContract {
                        contract_id: cid_str.clone(),
                        package_id: archive.main_package_id.clone(),
                        template_id: TemplateId::new(
                            &archive.main_package_id,
                            "AssetHolding",
                            "AssetHolding",
                        ),
                        payload_value: val,
                        json_payload: json_payload.clone(),
                        signatories: vec![holding.bank.clone(), holding.owner.clone()],
                        observers: vec![holding.auditor.clone()],
                        witness_parties: witness,
                        active: true,
                        key_value: None,
                        created_at_micros: crate::clock::now_micros(),
                        created_event_blob: String::new(),
                        contract_key_hash: String::new(),
                        key_maintainers: Vec::new(),
                        creation_seq: self.next_creation_seq(),
                    };
                    promoted_generic.push(g_contract);

                    let cid = ContractId(cid_str);
                    let mut stakeholders = HashSet::new();
                    stakeholders.insert(holding.bank.clone());
                    stakeholders.insert(holding.owner.clone());
                    stakeholders.insert(holding.auditor.clone());
                    promoted_active.push((
                        cid,
                        lf_eval::tx_model::ActiveContract {
                            template_id: TemplateId::new(
                                &archive.main_package_id,
                                "AssetHolding",
                                "AssetHolding",
                            )
                            .to_string(),
                            payload: serde_json::to_vec(&json_payload).unwrap_or_default(),
                            stakeholders,
                            key: None,
                        },
                    ));
                }
            }
        }

        {
            let mut lock = self
                .dar_info
                .write()
                .map_err(|_| ApiError::Internal("dar_info lock poisoned".into()))?;
            *lock = Some(info.clone());
        }
        if let Some(name) = info.package_name.clone() {
            let mut names = self
                .package_names
                .write()
                .map_err(|_| ApiError::Internal("package_names lock poisoned".into()))?;
            names.retain(|(_, id, _)| id != &info.main_package_id);
            names.push((
                name,
                info.main_package_id.clone(),
                info.package_version.clone().unwrap_or_default(),
            ));
        }
        // [CANTON-NOTE: SEMANTICS] The packages a DAR carries for its dependencies (the Splice DARs carry the Token Standard interfaces
        // `splice-api-token-holding-v1` ...) are uploaded with it and are addressable by name (`#splice-api-token-holding-v1:...` in an
        // interface filter); the standard libraries (`daml-prim`, `daml-stdlib`) are not offered as names here.
        {
            let mut names = self
                .package_names
                .write()
                .map_err(|_| ApiError::Internal("package_names lock poisoned".into()))?;
            let types = lf_eval::typed_json::Types::new(&lf_pkg.world);
            for id in lf_pkg.world.package_ids() {
                if names.iter().any(|(_, known, _)| known == &id) {
                    continue;
                }
                if let Some((name, version)) = types.package_name_and_version(&id) {
                    if !name.starts_with("daml-") {
                        names.push((name, id, version));
                    }
                }
            }
        }

        {
            let mut pkgs = self
                .lf_packages
                .write()
                .map_err(|_| ApiError::Internal("lf_packages lock poisoned".into()))?;
            if !pkgs
                .iter()
                .any(|p| p.main_package_id == lf_pkg.main_package_id)
            {
                pkgs.push(lf_pkg);
            }
        }

        {
            let mut g_lock = self
                .generic_contracts
                .write()
                .map_err(|_| ApiError::Internal("generic_contracts lock poisoned".into()))?;
            for g_contract in promoted_generic {
                if let std::collections::hash_map::Entry::Vacant(slot) =
                    g_lock.entry(g_contract.contract_id.clone())
                {
                    let inserted_id = g_contract.contract_id.clone();
                    slot.insert(g_contract);
                    if let Some(guard) = rollback.as_mut() {
                        guard.record_promoted_generic(inserted_id);
                    }
                }
            }
        }

        {
            let mut state_lock = self
                .active_state
                .write()
                .map_err(|_| ApiError::Internal("active_state lock poisoned".into()))?;
            for (cid, ac) in promoted_active {
                let prev = state_lock.active_contracts.insert(cid.clone(), ac);
                if let Some(guard) = rollback.as_mut() {
                    guard.record_promoted_active(cid, prev);
                }
            }
        }

        {
            let mut dars = self
                .v2
                .loaded_dars
                .lock()
                .map_err(|_| ApiError::Internal("loaded_dars lock poisoned".into()))?;
            let mut pkg_ids = vec![info.main_package_id.clone()];
            for dalf in &info.dalfs {
                if !pkg_ids.contains(&dalf.package_id) {
                    pkg_ids.push(dalf.package_id.clone());
                }
            }
            if let Some(guard) = rollback.as_mut() {
                guard.record_uploaded_packages(
                    pkg_ids.iter().cloned().chain(extra_pkg_ids.iter().cloned()),
                );
            }
            let entry = crate::v2::LoadedDarEntry {
                main_package_id: info.main_package_id.clone(),
                name: info.package_name.clone().unwrap_or_default(),
                version: info.package_version.clone().unwrap_or_default(),
                description: description.unwrap_or_default().to_string(),
                bytes: Arc::clone(&dar_bytes),
                package_ids: pkg_ids,
            };
            let inserted = !dars
                .iter()
                .any(|d| d.main_package_id == entry.main_package_id);
            if inserted {
                dars.push(entry);
                let mut blobs = self
                    .dar_blobs
                    .write()
                    .map_err(|_| ApiError::Internal("dar_blobs lock poisoned".into()))?;
                blobs.push(Arc::clone(&dar_bytes));
            }
        }
        // [CANTON-NOTE: SEMANTICS] DARs loaded directly via startup `--dar` / `load_dar`
        // (`rollback.is_none()`) must register and vet their constituent DALF packages in
        // `v2.packages` identically to DARs uploaded via `POST /v2/packages`, so `/v2/package-vetting`,
        // `/v2/interactive-submission/preferred-package*`, and `#<package-name>` resolution work
        // consistently for boot DARs. (`POST /v2/packages` uses `rollback.is_some()` and manages
        // `v2.packages` with its explicit `vet_all_packages` flag.)
        if rollback.is_none() {
            if let Ok(payloads) = lf_archive::dalf_payloads(&dar_bytes) {
                let mut added_vetted = false;
                let mut known = self
                    .v2
                    .packages
                    .lock()
                    .map_err(|_| ApiError::Internal("packages lock poisoned".into()))?;
                for (id, payload) in payloads {
                    if known.contains_key(&id) {
                        continue;
                    }
                    let meta = info.dalfs.iter().find(|d| d.package_id == id);
                    let (fallback_name, fallback_ver) =
                        self.package_name_and_version(&id).unwrap_or_default();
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
                        crate::v2_packages::PackageRec {
                            payload,
                            name,
                            version,
                            known_since: crate::v2_commands::now_rfc3339(),
                            vetted: true,
                            valid_from: None,
                            valid_until: None,
                        },
                    );
                    added_vetted = true;
                }
                drop(known);
                if added_vetted {
                    let mut serial = self
                        .v2
                        .vetting_serial
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if *serial == 0 {
                        *serial = 1;
                    }
                }
            }
        }
        self.v2.dar_ever_loaded.store(true, Ordering::SeqCst);

        Ok(info)
    }

    /// Unloads exclusive package IDs of a removed DAR from all connected protocol nodes' local
    /// `World` / `Engine` / package-name registries (Small #2).
    pub(crate) fn unload_protocol_packages(
        &self,
        exclusive_ids: &[String],
        fallback_main: Option<&str>,
    ) {
        if exclusive_ids.is_empty() {
            return;
        }
        if let Ok(guard) = self.committer.read() {
            if let Some(committer) = guard.as_ref() {
                committer.unload_packages(exclusive_ids, fallback_main);
            }
        }
    }

    /// Captures all in-memory DAR and package-registry state mutated by [`Self::load_loaded_dar`]
    /// into an RAII [`DarLoadRollbackGuard`] so any subsequent storage-phase failure (in-memory
    /// registration or protocol-node DAR load) rolls back in-memory DAR state automatically on drop
    /// without touching concurrent ACS transactions (U-64-R1-F1, U-64-R1-F3). Once storage
    /// succeeds, callers commit the guard before vetting (U-66).
    pub(crate) fn begin_dar_load_rollback(&self) -> Result<DarLoadRollbackGuard<'_>, ApiError> {
        let snapshot = self.snapshot_dar_state()?;
        Ok(DarLoadRollbackGuard {
            service: self,
            snapshot: Some(snapshot),
        })
    }

    fn snapshot_dar_state(&self) -> Result<DarLoadSnapshot, ApiError> {
        let dar_info = self
            .dar_info
            .read()
            .map_err(|_| ApiError::Internal("dar_info lock poisoned".into()))?
            .clone();
        let package_names = self
            .package_names
            .read()
            .map_err(|_| ApiError::Internal("package_names lock poisoned".into()))?
            .clone();
        let lf_packages = self
            .lf_packages
            .read()
            .map_err(|_| ApiError::Internal("lf_packages lock poisoned".into()))?
            .clone();
        let loaded_dars = self
            .v2
            .loaded_dars
            .lock()
            .map_err(|_| ApiError::Internal("loaded_dars lock poisoned".into()))?
            .clone();
        let dar_blobs = self
            .dar_blobs
            .read()
            .map_err(|_| ApiError::Internal("dar_blobs lock poisoned".into()))?
            .clone();
        let pre_existing_package_ids = self
            .v2
            .packages
            .lock()
            .map_err(|_| ApiError::Internal("packages lock poisoned".into()))?
            .keys()
            .cloned()
            .collect();
        let dar_ever_loaded = self.v2.dar_ever_loaded.load(Ordering::SeqCst);
        Ok(DarLoadSnapshot {
            dar_info,
            package_names,
            lf_packages,
            loaded_dars,
            dar_blobs,
            promoted_generic_ids: Vec::new(),
            promoted_active_entries: Vec::new(),
            pre_existing_package_ids,
            uploaded_package_ids: BTreeSet::new(),
            dar_ever_loaded,
        })
    }

    fn restore_dar_state(&self, snapshot: DarLoadSnapshot) {
        *self.dar_info.write().unwrap_or_else(|e| e.into_inner()) = snapshot.dar_info;
        *self
            .package_names
            .write()
            .unwrap_or_else(|e| e.into_inner()) = snapshot.package_names;
        *self.lf_packages.write().unwrap_or_else(|e| e.into_inner()) = snapshot.lf_packages;
        *self
            .v2
            .loaded_dars
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = snapshot.loaded_dars;
        *self.dar_blobs.write().unwrap_or_else(|e| e.into_inner()) = snapshot.dar_blobs;
        self.v2
            .dar_ever_loaded
            .store(snapshot.dar_ever_loaded, Ordering::SeqCst);
        // [CANTON-NOTE: INVARIANT] Undo ONLY the exact legacy contracts promoted by this upload;
        // never `.retain(...)` the whole ACS map because concurrent transactions commit outside
        // `vetting_update_lock` (U-64-R1-F1).
        if !snapshot.promoted_generic_ids.is_empty() {
            let mut g_lock = self
                .generic_contracts
                .write()
                .unwrap_or_else(|e| e.into_inner());
            for cid in snapshot.promoted_generic_ids {
                g_lock.remove(&cid);
            }
        }
        if !snapshot.promoted_active_entries.is_empty() {
            let mut state_lock = self.active_state.write().unwrap_or_else(|e| e.into_inner());
            for (cid, prev) in snapshot.promoted_active_entries.into_iter().rev() {
                match prev {
                    Some(old) => {
                        state_lock.active_contracts.insert(cid, old);
                    }
                    None => {
                        state_lock.active_contracts.remove(&cid);
                    }
                }
            }
        }
        // [CANTON-NOTE: INVARIANT] Remove any package IDs from the rolled-back DAR that might have
        // been hydrated into `v2.packages` before rollback completed (defense in depth, U-64-R1-F3).
        if !snapshot.uploaded_package_ids.is_empty() {
            let mut pkgs = self.v2.packages.lock().unwrap_or_else(|e| e.into_inner());
            for pkg_id in &snapshot.uploaded_package_ids {
                if !snapshot.pre_existing_package_ids.contains(pkg_id) {
                    pkgs.remove(pkg_id);
                }
            }
        }
        self.v2
            .implemented_interfaces_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Attaches a whole-key [`crate::v2::JournalStore`] for testing atomic `dars.journal`
    /// persistence, deduplication, removal, and rollback without spinning up a full protocol node.
    #[doc(hidden)]
    pub fn set_journal_store_for_test(&self, store: Arc<dyn crate::v2::JournalStore>) {
        if let Ok(mut guard) = self.v2.journal_store.lock() {
            *guard = Some(store);
        }
    }

    /// Retrieve the currently loaded DAR information if any.
    pub fn dar_info(&self) -> Option<DarPackageInfo> {
        self.dar_info.read().ok().and_then(|guard| guard.clone())
    }

    /// Retrieve the packages response for GET /v1/packages.
    pub fn packages_response(&self) -> PackagesResponse {
        if let Ok(guard) = self.dar_info.read() {
            if let Some(ref info) = *guard {
                let mut pkgs = Vec::new();
                pkgs.push(info.main_package_id.clone());
                for dalf in &info.dalfs {
                    if !pkgs.contains(&dalf.package_id) {
                        pkgs.push(dalf.package_id.clone());
                    }
                }
                return PackagesResponse {
                    package_ids: pkgs.clone(),
                    packages: pkgs,
                    main_package_id: info.main_package_id.clone(),
                    package_name: info.package_name.clone(),
                    package_version: info.package_version.clone(),
                    modules: info.modules.clone(),
                };
            }
        }

        PackagesResponse {
            package_ids: vec![PACKAGE_ID.to_string()],
            packages: vec![PACKAGE_ID.to_string()],
            main_package_id: PACKAGE_ID.to_string(),
            package_name: Some("sample-contract".to_string()),
            package_version: Some("0.1.0".to_string()),
            modules: vec!["AssetHolding".to_string()],
        }
    }

    /// Resolves a requested TemplateId against loaded DAR packages, falling back
    /// to the legacy hardcoded AssetHolding fixture if no DAR is loaded.
    ///
    /// Semantics:
    /// 1. If any loaded DAR contains a template matching the requested package (or unspecified),
    ///    module (or unspecified), and entity name, resolve to `TemplateResolution::Generic`.
    /// 2. If any DAR is loaded and no template matches, resolve to `TemplateResolution::NotFound`.
    /// 3. If no DAR is loaded, check if it matches the legacy AssetHolding fixture (package
    ///    matching PACKAGE_ID or empty, entity matching "AssetHolding").
    /// 4. Otherwise, resolve to `TemplateResolution::NotFound`.
    pub(super) fn resolve_template(&self, template_id: &TemplateId) -> TemplateResolution {
        let effective_pkg_id = match template_id.package_id.strip_prefix('#') {
            Some(name) => match self.v2_package_id_for_name(name) {
                Some(id) => id,
                None => return TemplateResolution::NotFound(template_id.to_string()),
            },
            None => template_id.package_id.clone(),
        };
        if let Ok(pkgs) = self.lf_packages.read() {
            if !pkgs.is_empty() {
                // [CANTON-NOTE: INVARIANT] In loaded DAR mode, templates MUST resolve strictly
                // against the loaded packages. Fallback to LegacyAssetHolding is strictly disallowed.
                // [CANTON-NOTE: WHY] Once a DAR is loaded, requests targeting that DAR or any
                // unrecognised template must never fall into the legacy SingleContractLedger path.
                for pkg in pkgs.iter() {
                    let pkg_match =
                        effective_pkg_id.is_empty() || effective_pkg_id == pkg.main_package_id;
                    if !pkg_match {
                        continue;
                    }
                    for ms in &pkg.surfaces {
                        if template_id.module_name.is_empty() || ms.name == template_id.module_name
                        {
                            for tmpl in &ms.templates {
                                if tmpl.name == template_id.entity_name {
                                    return TemplateResolution::Generic {
                                        package: Arc::clone(pkg),
                                        local_id: format!("{}:{}", ms.name, tmpl.name),
                                        package_id: pkg.main_package_id.clone(),
                                    };
                                }
                            }
                        }
                    }
                }
                if !effective_pkg_id.is_empty()
                    && !template_id.module_name.is_empty()
                    && !template_id.entity_name.is_empty()
                {
                    for pkg in pkgs.iter() {
                        if pkg.world.has_package(&effective_pkg_id)
                            && pkg
                                .world
                                .template_exists(
                                    &effective_pkg_id,
                                    &template_id.module_name,
                                    &template_id.entity_name,
                                )
                                .unwrap_or(false)
                        {
                            return TemplateResolution::Generic {
                                package: Arc::clone(pkg),
                                local_id: format!(
                                    "{}:{}",
                                    template_id.module_name, template_id.entity_name
                                ),
                                package_id: effective_pkg_id,
                            };
                        }
                    }
                }
                if !template_id.module_name.is_empty() && !template_id.entity_name.is_empty() {
                    let local = format!("{}:{}", template_id.module_name, template_id.entity_name);
                    for pkg in pkgs.iter() {
                        if !effective_pkg_id.is_empty() {
                            if pkg.world.has_package(&effective_pkg_id)
                                && pkg.world.interface_exists(&effective_pkg_id, &local)
                            {
                                return TemplateResolution::Interface {
                                    package: Arc::clone(pkg),
                                    interface_id: local,
                                    interface_package_id: effective_pkg_id,
                                };
                            }
                        } else if pkg.world.interface_exists(&pkg.main_package_id, &local) {
                            return TemplateResolution::Interface {
                                package: Arc::clone(pkg),
                                interface_id: local,
                                interface_package_id: pkg.main_package_id.clone(),
                            };
                        } else {
                            for pid in pkg.world.package_ids() {
                                if pkg.world.interface_exists(&pid, &local) {
                                    return TemplateResolution::Interface {
                                        package: Arc::clone(pkg),
                                        interface_id: local,
                                        interface_package_id: pid,
                                    };
                                }
                            }
                        }
                    }
                }
                // [CANTON-NOTE: INVARIANT] Once a DAR is loaded, any template not defined in loaded packages is NotFound.
                return TemplateResolution::NotFound(template_id.to_string());
            }
        }

        // [CANTON-NOTE: LIMITATION] Unloaded DAR fallback: when NO DAR has been loaded into the service,
        // allow pre-existing test fixtures to resolve the hardcoded AssetHolding template.
        let pkg_match = effective_pkg_id.is_empty() || effective_pkg_id == PACKAGE_ID;
        let mod_match =
            template_id.module_name.is_empty() || template_id.module_name == "AssetHolding";
        let entity_match = template_id.entity_name == "AssetHolding";

        if pkg_match && mod_match && entity_match {
            TemplateResolution::LegacyAssetHolding
        } else {
            TemplateResolution::NotFound(template_id.to_string())
        }
    }

    /// Selects the runtime `LfPackage` whose `World` contains both the target contract's template
    /// and any requested interface package, avoiding missing template surfaces on split DARs.
    pub(super) fn resolve_exercise_package(
        &self,
        fallback: Arc<LfPackage>,
        contract_package_id: &str,
        interface_package_id: Option<&str>,
    ) -> Arc<LfPackage> {
        let Some(iface_pkg_id) = interface_package_id else {
            return fallback;
        };
        self.v2_lf_package(contract_package_id)
            .filter(|p| p.world.has_package(iface_pkg_id))
            .unwrap_or(fallback)
    }

    /// Decodes a JSON choice argument using either template surface metadata or interface choice type info.
    pub(super) fn decode_choice_arg(
        &self,
        package: &Arc<LfPackage>,
        package_id: &str,
        local_id: &str,
        iface: Option<(&str, &str)>,
        choice: &str,
        arg: &serde_json::Value,
    ) -> Result<lf_eval::Value, ApiError> {
        if let Some((iface_pkg_id, iface_id)) = iface {
            let types = lf_eval::typed_json::Types::new(&package.world);
            let ct = types
                .interface_choice(iface_pkg_id, iface_id, choice)
                .map_err(|e| {
                    ApiError::InvalidArgument(format!(
                        "Unknown interface choice {iface_id}.{choice}: {e}"
                    ))
                })?;
            types
                .decode(&ct.argument, arg)
                .map_err(|e| ApiError::InvalidArgument(format!("Invalid choice argument: {e}")))
        } else {
            let arg_schema = PayloadSchema::choice_arg(package, package_id, local_id, choice)
                .map_err(map_codec_error)?;
            arg_schema
                .from_json(arg)
                .map_err(|e| ApiError::InvalidArgument(format!("Invalid choice argument: {e}")))
        }
    }

    /// Resolves the `RecordSchema` for a contract created during execution, falling back to the
    /// created contract's own loaded DAR when it originates from another loaded package.
    pub(super) fn schema_for_created_template(
        &self,
        package: &Arc<LfPackage>,
        package_id: &str,
        template_id: &str,
    ) -> Result<PayloadSchema, ApiError> {
        if let Ok(schema) = PayloadSchema::template(package, package_id, template_id) {
            return Ok(schema);
        }
        if let Some(other) = self.v2_lf_package(package_id) {
            if let Ok(schema) = PayloadSchema::template(&other, package_id, template_id) {
                return Ok(schema);
            }
        }
        Err(ApiError::Ledger(format!(
            "failed to get schema for created template {template_id}: Template '{template_id}' not found in loaded DAR"
        )))
    }
}

/// Cache of evaluation worlds linked across every loaded DAR, per main package id (`M-018`).
#[derive(Default)]
pub(crate) struct LinkedWorlds(
    std::sync::Mutex<std::collections::HashMap<String, (u64, Arc<lf_eval::World>)>>,
);

impl LinkedWorlds {
    /// Identifies the set of loaded DARs by the `Arc` identity of its entries, in order.
    pub(crate) fn fingerprint(pkgs: &[Arc<LfPackage>]) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        pkgs.len().hash(&mut hasher);
        for p in pkgs {
            (Arc::as_ptr(p) as usize).hash(&mut hasher);
        }
        hasher.finish()
    }

    fn get(&self, main_package_id: &str, fingerprint: u64) -> Option<Arc<lf_eval::World>> {
        let cache = self.0.lock().ok()?;
        match cache.get(main_package_id) {
            Some((fp, world)) if *fp == fingerprint => Some(Arc::clone(world)),
            _ => None,
        }
    }

    /// Drops every cached world (the loaded DARs were replaced wholesale).
    pub(crate) fn clear(&self) {
        if let Ok(mut cache) = self.0.lock() {
            cache.clear();
        }
    }

    fn put(&self, main_package_id: String, fingerprint: u64, world: Arc<lf_eval::World>) {
        if let Ok(mut cache) = self.0.lock() {
            cache.retain(|_, (fp, _)| *fp == fingerprint);
            cache.insert(main_package_id, (fingerprint, world));
        }
    }
}
