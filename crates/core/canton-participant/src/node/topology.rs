use super::{register_loaded_dar_package_names, Node};
use crate::submit::{Os, Peer, Randomness};
use crate::topology_state::VettedPackageEntry;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, Instant};

type VettedEntryMap = BTreeMap<String, (Option<i64>, Option<i64>)>;

fn micros_to_timestamp(micros: i64) -> prost_types::Timestamp {
    let seconds = micros.div_euclid(1_000_000);
    let rem_micros = micros.rem_euclid(1_000_000);
    prost_types::Timestamp {
        seconds,
        nanos: (rem_micros * 1_000) as i32,
    }
}

fn canonical_vetted_map(entries: &[VettedPackageEntry]) -> VettedEntryMap {
    let mut map = BTreeMap::new();
    for entry in entries {
        map.insert(
            entry.package_id.clone(),
            (entry.valid_from_inclusive, entry.valid_until_exclusive),
        );
    }
    map
}

fn map_to_entries(map: &VettedEntryMap) -> Vec<VettedPackageEntry> {
    map.iter()
        .map(
            |(package_id, &(valid_from_inclusive, valid_until_exclusive))| VettedPackageEntry {
                package_id: package_id.clone(),
                valid_from_inclusive,
                valid_until_exclusive,
            },
        )
        .collect()
}

/// Validates that no vetted package entry carries an empty validity interval
/// (`valid_from_inclusive >= valid_until_exclusive`), matching Canton 3.7.2
/// `VettedPackages.create` (`TopologyMapping.scala:1868-1884`, U-61-R3-F2).
fn validate_vetted_entries(entries: &[VettedPackageEntry]) -> Result<(), String> {
    for entry in entries {
        if let (Some(from), Some(until)) = (entry.valid_from_inclusive, entry.valid_until_exclusive)
        {
            if from >= until {
                return Err(format!(
                    "TOPOLOGY_INVALID_MAPPING: packages with empty validity period: package {} has valid_from_inclusive ({from}) >= valid_until_exclusive ({until})",
                    entry.package_id
                ));
            }
        }
    }
    Ok(())
}

impl Node {
    pub(super) fn check_peers_vetted(
        &mut self,
        package_id: &str,
        peers: &[Peer],
        ledger_time_micros: i64,
    ) -> Result<(), String> {
        // [CANTON-NOTE: SEMANTICS] every participant that hosts an informee, this one included, must have the package vetted in the
        // topology snapshot at `ledger_time_micros` (`UsableSynchronizers.checkPackagesVetted`: `PackageUnknownTo(package, participant)`).
        // A participant without a `VettedPackages` mapping has vetted nothing, and a package this node merely holds is not vetted until
        // the topology says so (U-61, U-61-R1 F5).
        // a runtime configured by hand (`follow_topology: false`) follows no topology: there is nothing to judge vetting by;
        // a runtime configured with `follow_topology: true` whose topology was never loaded fails closed (Group B audit).
        if self.runtime.topology().is_none() {
            if self.runtime.config.follow_topology {
                return Err(
                    "topology tracking is enabled (follow_topology=true) but topology state has not been loaded"
                        .to_string(),
                );
            }
            return Ok(());
        }
        let unvetted = |this: &Self| -> Option<String> {
            for peer in peers {
                let uid = peer.member.strip_prefix("PAR::").unwrap_or(&peer.member);
                let ok = this
                    .runtime
                    .vetted_packages_of_at(uid, ledger_time_micros)
                    .is_some_and(|set| set.contains(package_id));
                if !ok {
                    return Some(uid.to_string());
                }
            }
            None
        };
        if unvetted(self).is_some() {
            if let Err(err) = self.poll_slice(Duration::from_millis(20)) {
                if err.starts_with(super::STORAGE_FAULT) {
                    return Err(err);
                }
            }
        }
        if let Some(uid) = unvetted(self) {
            return Err(format!(
                "PACKAGE_NOT_VETTED_BY_RECIPIENTS: participant {uid} has not vetted package {package_id}"
            ));
        }
        Ok(())
    }

    /// Returns this participant's active topology `VettedPackages` entries (including validity
    /// windows) as a canonical map, or `None` if no active `VettedPackages` mapping is in force.
    fn current_topology_vetted_map(&self) -> Option<VettedEntryMap> {
        let uid = self.identity.uid();
        self.runtime
            .topology()
            .and_then(|t| t.learned().vetted_package_windows.get(&uid).cloned())
            .map(|entries| canonical_vetted_map(&entries))
    }

    /// Returns this participant's currently active vetted package entries and latest topology
    /// serial as recorded by the synchronizer topology tracker (`None` if topology has never seen
    /// a `VettedPackages` mapping for this participant).
    pub fn topology_vetted_state(&self) -> Option<(Vec<VettedPackageEntry>, u32)> {
        let uid = self.identity.uid();
        let serial = self.runtime.vetted_serial_of(&uid)?;
        let entries = self
            .runtime
            .topology()
            .and_then(|t| t.learned().vetted_package_windows.get(&uid).cloned())
            .unwrap_or_default();
        Some((entries, serial))
    }

    /// Broadcasts `entries` as a signed `VettedPackages` topology transaction and waits until
    /// `self.runtime` reflects the exact entries (including validity bounds) at `>= next_serial`.
    ///
    /// [CANTON-NOTE: INVARIANT] Does NOT mutate `self.vetted_package_ids`; callers commit local
    /// state only after this broadcast succeeds (U-61-R2-F2).
    #[expect(
        deprecated,
        reason = "populates legacy/deprecated Canton protobuf VettedPackages.package_ids field for wire compatibility"
    )]
    pub(super) fn broadcast_vetted_entries(
        &mut self,
        entries: &[VettedPackageEntry],
        timeout: Duration,
    ) -> Result<(), String> {
        use canton_proto::com::digitalasset::canton::protocol::v30::vetted_packages::VettedPackage;
        use canton_proto::com::digitalasset::canton::protocol::v30::VettedPackages;
        use canton_proto::com::digitalasset::canton::protocol::v31;
        use prost::Message;

        let expected_map = canonical_vetted_map(entries);
        let canonical = map_to_entries(&expected_map);
        validate_vetted_entries(&canonical)?;
        let next_serial = self
            .runtime
            .vetted_serial_of(&self.identity.uid())
            .map_or(1, |s| s + 1);
        let tx = v31::TopologyTransaction {
            operation: 1,
            serial: next_serial,
            mapping: Some(v31::TopologyMapping {
                mapping: Some(v31::topology_mapping::Mapping::VettedPackages(
                    VettedPackages {
                        participant_uid: self.identity.uid(),
                        package_ids: Vec::new(),
                        packages: canonical
                            .iter()
                            .map(|entry| VettedPackage {
                                package_id: entry.package_id.clone(),
                                valid_from_inclusive: entry
                                    .valid_from_inclusive
                                    .map(micros_to_timestamp),
                                valid_until_exclusive: entry
                                    .valid_until_exclusive
                                    .map(micros_to_timestamp),
                            })
                            .collect(),
                    },
                )),
            }),
        };
        let tx_bytes = crate::topology_wire::versioned(
            tx.encode_to_vec(),
            crate::topology_wire::TOPOLOGY_TRANSACTION_VERSION,
        );
        let vetting = crate::topology_wire::signed(
            tx_bytes.clone(),
            vec![self.identity.namespace_key.sign_transaction(&tx_bytes)],
        );
        let max_sequencing_time = self.now()? + 60_000_000;
        let request = crate::sequencing_wire::submission_request_to_groups(
            &self.identity.member(),
            &format!("vetting-{}", hex::encode(&Os.fresh("vetting")[..6])),
            &[(
                vec![crate::topology_wire::ALL_MEMBERS.to_string()],
                crate::topology_wire::topology_broadcast(&self.physical, &[vetting]),
            )],
            max_sequencing_time,
        );
        self.client
            .send_async(
                &self.identity.member(),
                &self.physical,
                &self.token,
                self.runtime.pay(
                    crate::sequencing_wire::signed_submission_request(
                        request,
                        &self.identity.signing_key,
                    ),
                    &self.identity.signing_key,
                ),
            )
            .map_err(|e| e.to_string())?;
        let deadline = Instant::now() + timeout;
        while self
            .runtime
            .vetted_serial_of(&self.identity.uid())
            .is_none_or(|s| s < next_serial)
            || self.current_topology_vetted_map().as_ref() != Some(&expected_map)
        {
            if Instant::now() >= deadline {
                return Err(format!(
                    "the topology did not reflect vetted packages {:?} within {timeout:?}",
                    expected_map.keys().collect::<Vec<_>>()
                ));
            }
            self.poll_slice(Duration::from_millis(200))?;
        }
        Ok(())
    }

    /// Replaces the participant's vetted package set (with optional validity windows) and broadcasts
    /// the updated `VettedPackages` topology transaction. Local `self.vetted_package_ids` is
    /// updated only after the broadcast succeeds (U-61-R2-F2, U-61-R2-F5).
    pub fn sync_vetted_package_entries(
        &mut self,
        entries: &[VettedPackageEntry],
        timeout: Duration,
    ) -> Result<(), String> {
        validate_vetted_entries(entries)?;
        let next_map = canonical_vetted_map(entries);
        let next_ids: BTreeSet<String> = next_map.keys().cloned().collect();
        if self.current_topology_vetted_map().as_ref() == Some(&next_map) {
            self.vetted_package_ids = next_ids;
            return Ok(());
        }
        let canonical = map_to_entries(&next_map);
        self.broadcast_vetted_entries(&canonical, timeout)?;
        self.vetted_package_ids = next_ids;
        Ok(())
    }

    /// Replaces the participant's vetted package set (unbounded validity windows) and broadcasts
    /// the updated `VettedPackages` topology transaction.
    pub fn sync_vetted_packages(
        &mut self,
        vetted_ids: &[String],
        timeout: Duration,
    ) -> Result<(), String> {
        let entries: Vec<VettedPackageEntry> = vetted_ids
            .iter()
            .map(|id| VettedPackageEntry {
                package_id: id.clone(),
                valid_from_inclusive: None,
                valid_until_exclusive: None,
            })
            .collect();
        self.sync_vetted_package_entries(&entries, timeout)
    }

    /// Broadcasts boot `VettedPackages` only on first join when this participant has never published a `VettedPackages` mapping on this
    /// synchronizer (`vetted_serial_of == None`, `R-6b`, U-61 review R1-F3). A restart preserves operator unvetting/revocation.
    pub fn vet_loaded_packages(&mut self, timeout: Duration) -> Result<(), String> {
        // [CANTON-NOTE: SEMANTICS] A zero-DAR participant starts with an empty package store and
        // publishes `VettedPackages` once its first DAR is uploaded (matching Canton 3.7.2).
        if self.vetted_package_ids.is_empty() {
            return Ok(());
        }
        if self
            .runtime
            .vetted_serial_of(&self.identity.uid())
            .is_some()
        {
            return Ok(());
        }
        let entries: Vec<VettedPackageEntry> = self
            .vetted_package_ids
            .iter()
            .map(|id| VettedPackageEntry {
                package_id: id.clone(),
                valid_from_inclusive: None,
                valid_until_exclusive: None,
            })
            .collect();
        self.broadcast_vetted_entries(&entries, timeout)
    }

    /// Returns the stored summary of an approved unassignment targeting this node's synchronizer (`P-14`, U-60 C1/F4).
    pub fn stored_unassignment(
        &self,
        reassignment_id: &str,
    ) -> Option<crate::reassignment_receive::StoredUnassignment> {
        self.runtime.known_unassignment(reassignment_id)
    }

    /// Makes this node one of a participant's nodes that share `shared` (see [`crate::participant_runtime::SharedUnassignments`]).
    pub fn share_unassignments(&mut self, shared: crate::participant_runtime::SharedUnassignments) {
        self.runtime.share_unassignments(shared);
    }

    /// Records a stored unassignment from the source synchronizer node for cross-checking an assignment (`R-6e`).
    pub fn remember_stored_unassignment(
        &mut self,
        reassignment_id: String,
        unassignment: crate::reassignment_receive::StoredUnassignment,
    ) -> Result<(), String> {
        self.runtime
            .remember_unassignment(reassignment_id, unassignment)
    }

    /// Loads packages from `dar` into this participant's engine and broadcasts a signed `VettedPackages`
    /// topology transaction, waiting until the update is effective in topology state.
    pub fn upload_and_vet_dar(
        &mut self,
        dar: &Path,
        timeout: Duration,
    ) -> Result<Vec<String>, String> {
        let loaded = lf_archive::load_shared_dar_file(dar).map_err(|e| e.to_string())?;
        self.upload_and_vet_shared_dar(&loaded, timeout)
    }

    /// Returns this node's Daml-LF evaluation world (used to verify `M-008` `Arc<Package>` sharing).
    pub fn world(&self) -> &lf_eval::World {
        &self.world
    }
}

/// Undo token recording exact local DAR mutations applied by [`Node::load_loaded_dar_with_undo`]
/// or [`Node::load_shared_dar_with_undo`] (`world`, `runtime.engine`, delta `engine.surfaces`, and
/// `package_names_by_id`) for atomic storage-phase rollback on failure (U-64-R1-F4, Small #3, RT-003).
///
/// [CANTON-NOTE: INVARIANT] Uses unregistered world inserts so storage-stage rollback never leaks
/// entries into `lf-eval`'s process-global `constructor_order` registry (`RT-003`).
pub struct NodeDarUndo {
    world_prev_main: String,
    world_inserted_ids: Vec<String>,
    engine_prev_main: String,
    engine_inserted_ids: Vec<String>,
    /// Module names newly appended to `runtime.engine.surfaces` by this load.
    added_surface_modules: Vec<String>,
    /// `(module_name, template_name)` entries newly appended to pre-existing modules in
    /// `runtime.engine.surfaces` by this load.
    added_surface_templates: Vec<(String, String)>,
    prev_package_names: Vec<(String, Option<String>)>,
}

impl Node {
    /// Loads packages from a pre-parsed [`lf_archive::SharedLoadedDar`] sharing decoded
    /// [`std::sync::Arc`] ASTs across `Node.world` and `ViewConformance.world`, returning an undo
    /// token for atomic rollback without touching `constructor_order` (`M-008`, `RT-003`).
    pub fn load_shared_dar_with_undo(
        &mut self,
        loaded: &lf_archive::SharedLoadedDar,
    ) -> (Vec<String>, NodeDarUndo) {
        let prev_package_names = self.capture_prev_package_names(&loaded.archive);
        register_loaded_dar_package_names(&loaded.archive, &mut self.package_names_by_id);
        let (ids, world_prev_main, world_inserted_ids) =
            self.world.add_shared_dar_tracked_unregistered(loaded);
        let (_, engine_prev_main, engine_inserted_ids) = self
            .runtime
            .engine
            .world
            .add_shared_dar_tracked_unregistered(loaded);
        let (added_surface_modules, added_surface_templates) =
            self.merge_surfaces_tracked(&loaded.archive.module_surfaces);
        (
            ids,
            NodeDarUndo {
                world_prev_main,
                world_inserted_ids,
                engine_prev_main,
                engine_inserted_ids,
                added_surface_modules,
                added_surface_templates,
                prev_package_names,
            },
        )
    }

    /// Loads packages from a pre-parsed [`lf_archive::LoadedDar`] into this participant's engine,
    /// evaluation world, and package-name index, returning `(all_dar_package_ids, undo_token)` so
    /// storage-phase multi-node failures can roll back cleanly without replacing unrelated
    /// `engine.surfaces` entries (U-64-R1-F4, Small #3, RT-003).
    pub fn load_loaded_dar_with_undo(
        &mut self,
        loaded: &lf_archive::LoadedDar,
    ) -> (Vec<String>, NodeDarUndo) {
        let prev_package_names = self.capture_prev_package_names(&loaded.archive);
        register_loaded_dar_package_names(&loaded.archive, &mut self.package_names_by_id);
        let shared_pkgs: std::collections::BTreeMap<
            String,
            std::sync::Arc<lf_archive::proto::daml_lf_2::Package>,
        > = loaded
            .packages
            .iter()
            .map(|(id, pkg)| (id.clone(), std::sync::Arc::new(pkg.clone())))
            .collect();
        let (ids, world_prev_main, world_inserted_ids) = self
            .world
            .add_arc_packages_tracked_unregistered(&loaded.archive.main_package_id, &shared_pkgs);
        let (_, engine_prev_main, engine_inserted_ids) = self
            .runtime
            .engine
            .world
            .add_arc_packages_tracked_unregistered(&loaded.archive.main_package_id, &shared_pkgs);
        let (added_surface_modules, added_surface_templates) =
            self.merge_surfaces_tracked(&loaded.archive.module_surfaces);
        (
            ids,
            NodeDarUndo {
                world_prev_main,
                world_inserted_ids,
                engine_prev_main,
                engine_inserted_ids,
                added_surface_modules,
                added_surface_templates,
                prev_package_names,
            },
        )
    }

    fn capture_prev_package_names(
        &self,
        archive: &lf_archive::DarArchive,
    ) -> Vec<(String, Option<String>)> {
        let mut prev_package_names = Vec::new();
        if archive.package_name.is_some() {
            let main_id = &archive.main_package_id;
            prev_package_names.push((
                main_id.clone(),
                self.package_names_by_id.get(main_id).cloned(),
            ));
        }
        for dalf in &archive.dalfs {
            if dalf.package_name.is_some()
                && !prev_package_names
                    .iter()
                    .any(|(id, _)| id == &dalf.package_id)
            {
                prev_package_names.push((
                    dalf.package_id.clone(),
                    self.package_names_by_id.get(&dalf.package_id).cloned(),
                ));
            }
        }
        prev_package_names
    }

    fn merge_surfaces_tracked(
        &mut self,
        module_surfaces: &[lf_archive::ModuleSurface],
    ) -> (Vec<String>, Vec<(String, String)>) {
        let mut added_surface_modules = Vec::new();
        let mut added_surface_templates = Vec::new();
        for surface in module_surfaces {
            if let Some(existing) = self
                .runtime
                .engine
                .surfaces
                .iter_mut()
                .find(|s| s.name == surface.name)
            {
                for tmpl in &surface.templates {
                    if !existing.templates.iter().any(|t| t.name == tmpl.name) {
                        existing.templates.push(tmpl.clone());
                        added_surface_templates.push((surface.name.clone(), tmpl.name.clone()));
                    }
                }
            } else {
                self.runtime.engine.surfaces.push(surface.clone());
                added_surface_modules.push(surface.name.clone());
            }
        }
        (added_surface_modules, added_surface_templates)
    }

    /// Rolls back mutations previously applied by [`Self::load_loaded_dar_with_undo`] using exact
    /// surface deltas so unrelated modules/templates are never overwritten (U-64-R1-F4, Small #3).
    pub fn rollback_loaded_dar(&mut self, undo: NodeDarUndo) {
        self.world
            .rollback_loaded_dar(undo.world_prev_main, &undo.world_inserted_ids);
        self.runtime
            .engine
            .world
            .rollback_loaded_dar(undo.engine_prev_main, &undo.engine_inserted_ids);
        for (mod_name, tmpl_name) in undo.added_surface_templates.into_iter().rev() {
            if let Some(existing) = self
                .runtime
                .engine
                .surfaces
                .iter_mut()
                .find(|s| s.name == mod_name)
            {
                existing.templates.retain(|t| t.name != tmpl_name);
            }
        }
        if !undo.added_surface_modules.is_empty() {
            self.runtime
                .engine
                .surfaces
                .retain(|s| !undo.added_surface_modules.iter().any(|m| m == &s.name));
        }
        for (id, prev) in undo.prev_package_names.into_iter().rev() {
            match prev {
                Some(old) => {
                    self.package_names_by_id.insert(id, old);
                }
                None => {
                    self.package_names_by_id.remove(&id);
                }
            }
        }
    }

    /// Unloads exclusive packages of a removed DAR from `self.world`, `self.runtime.engine.world`,
    /// `self.package_names_by_id`, and `self.vetted_package_ids` so removed packages are no longer
    /// evaluable before restart (Small #2).
    ///
    /// [CANTON-NOTE: LIMITATION] `self.runtime.engine.surfaces` merges module surfaces by module
    /// name without per-package ownership metadata, so surface descriptors stay until restart;
    /// removing the packages from `world` and `runtime.engine.world` immediately blocks evaluation
    /// and conformance replay of removed packages.
    pub fn unload_packages(
        &mut self,
        exclusive_ids: &[String],
        fallback_main_package_id: Option<&str>,
    ) {
        if exclusive_ids.is_empty() {
            return;
        }
        // [CANTON-NOTE: INVARIANT] Validate `fallback_main_package_id` per-world so unloading a
        // package can never point `world.main_package_id` at a removed or absent package ID, nor
        // blank it while other packages remain loaded in that world (`U-66-R1-F4`).
        let resolve_next_main = |world: &lf_eval::World| -> String {
            let current = world.main_package_id();
            if !exclusive_ids.iter().any(|id| id == current) {
                return current.to_string();
            }
            if let Some(fb) = fallback_main_package_id {
                if !fb.is_empty()
                    && !exclusive_ids.iter().any(|id| id == fb)
                    && world.has_package(fb)
                {
                    return fb.to_string();
                }
            }
            world
                .package_ids()
                .into_iter()
                .find(|id| !exclusive_ids.iter().any(|ex| ex == id))
                .unwrap_or_default()
        };
        let next_world_main = resolve_next_main(&self.world);
        self.world
            .rollback_loaded_dar(next_world_main, exclusive_ids);
        let next_engine_main = resolve_next_main(&self.runtime.engine.world);
        self.runtime
            .engine
            .world
            .rollback_loaded_dar(next_engine_main, exclusive_ids);
        for id in exclusive_ids {
            self.package_names_by_id.remove(id);
            self.vetted_package_ids.remove(id);
        }
    }

    /// Loads packages from a pre-parsed [`lf_archive::LoadedDar`] into this participant's engine
    /// and evaluation world without mutating or broadcasting topology `VettedPackages` (U-61-R2-F3).
    pub fn load_loaded_dar_without_vetting(
        &mut self,
        loaded: &lf_archive::LoadedDar,
    ) -> Vec<String> {
        let ids = self.load_loaded_dar_with_undo(loaded).0;
        lf_eval::World::register_loaded_dar_constructors(loaded);
        ids
    }

    /// Loads packages from a pre-parsed [`lf_archive::SharedLoadedDar`] into this participant's
    /// engine and evaluation world without vetting, sharing [`std::sync::Arc`] ASTs (`M-008`).
    pub fn load_shared_dar_without_vetting(
        &mut self,
        loaded: &lf_archive::SharedLoadedDar,
    ) -> Vec<String> {
        let ids = self.load_shared_dar_with_undo(loaded).0;
        lf_eval::World::register_shared_dar_constructors(loaded);
        ids
    }

    /// Loads packages from a pre-parsed [`lf_archive::SharedLoadedDar`] and broadcasts a signed
    /// `VettedPackages` topology transaction if any package is not yet vetted (`M-008`).
    pub fn upload_and_vet_shared_dar(
        &mut self,
        loaded: &lf_archive::SharedLoadedDar,
        timeout: Duration,
    ) -> Result<Vec<String>, String> {
        let ids = self.load_shared_dar_without_vetting(loaded);
        self.vet_loaded_package_ids(ids, timeout)
    }

    /// Loads packages from a pre-parsed [`lf_archive::LoadedDar`] into this participant's engine
    /// and broadcasts a signed `VettedPackages` topology transaction if any package is not yet vetted.
    ///
    /// [CANTON-NOTE: SEMANTICS] Mirrors Canton 3.7.2 `PackageService.upload`
    /// (`PackageService.scala:561-588`) and `PackageOps.vetPackages` (`PackageOps.scala:223-228`):
    /// computes the updated vetting set from the current topology state (preserving validity
    /// windows on unrelated packages), commits `self.vetted_package_ids` only after broadcast
    /// succeeds (U-61-R2-F2, U-61-R2-F5), and **keeps** the loaded DAR in `world`, `runtime.engine`,
    /// and `package_names_by_id` if vetting broadcast fails or times out so a sequenced vetting
    /// transaction can never leave the node unable to interpret vetted packages (U-66).
    pub fn upload_and_vet_loaded_dar(
        &mut self,
        loaded: &lf_archive::LoadedDar,
        timeout: Duration,
    ) -> Result<Vec<String>, String> {
        let ids = self.load_loaded_dar_without_vetting(loaded);
        self.vet_loaded_package_ids(ids, timeout)
    }

    fn vet_loaded_package_ids(
        &mut self,
        ids: Vec<String>,
        timeout: Duration,
    ) -> Result<Vec<String>, String> {
        let uid = self.identity.uid();
        let mut next_map: VettedEntryMap = if self.runtime.vetted_serial_of(&uid).is_some() {
            self.current_topology_vetted_map().unwrap_or_default()
        } else {
            self.vetted_package_ids
                .iter()
                .map(|id| (id.clone(), (None, None)))
                .collect()
        };
        if self.runtime.vetted_serial_of(&uid).is_some()
            && ids.iter().all(|id| next_map.get(id) == Some(&(None, None)))
        {
            self.vetted_package_ids = next_map.keys().cloned().collect();
            return Ok(ids);
        }
        for id in &ids {
            next_map.insert(id.clone(), (None, None));
        }
        let entries = map_to_entries(&next_map);
        self.broadcast_vetted_entries(&entries, timeout)?;
        self.vetted_package_ids = next_map.keys().cloned().collect();
        Ok(ids)
    }
}

impl Node {
    /// Makes this node host the party `name` (its own party in this participant's namespace) and waits until the topology says so. Returns the
    /// party's id.
    pub fn host_party(&mut self, name: &str, timeout: Duration) -> Result<String, String> {
        let party = self.identity.party_id(name);
        if self.runtime.config.hosted_parties.contains(&party) {
            return Ok(party);
        }
        let hosting = self.identity.party_hosting_transaction(name);
        self.broadcast_topology(&format!("hosting-{name}"), hosting)?;
        self.wait_until_hosted(&party, timeout)?;
        Ok(party)
    }

    /// Makes this node host its party `name` **together with** the participant `other_uid` (this node with submission permission, the other
    /// with confirmation, threshold 1) and waits until the topology says so. Returns the party's id.
    ///
    /// [CANTON-NOTE: SEMANTICS] Adding a participant of another namespace needs that namespace's signature: the transaction is broadcast as a
    /// **proposal** signed by this node, `co_sign` is handed its hash (the other participant's operator authorizes it, e.g. with
    /// `topology.transactions.authorize` on the official console) and the synchronizer stores it once both signatures are in.
    pub fn host_shared_party(
        &mut self,
        name: &str,
        other_uid: &str,
        co_sign: &mut dyn FnMut(&[u8]),
        timeout: Duration,
    ) -> Result<String, String> {
        let party = self.identity.party_id(name);
        if self.runtime.config.hosted_parties.contains(&party) {
            return Ok(party);
        }
        let proposal = self.identity.shared_party_proposal(name, other_uid);
        let hash = crate::topology_wire::transaction_hash(&proposal.transaction);
        self.broadcast_topology(&format!("shared-{name}"), proposal)?;
        co_sign(&hash);
        self.wait_until_hosted(&party, timeout)?;
        Ok(party)
    }

    /// Changes the hosts of this node's party `name` to `hosts` (`(participant uid, permission)`: 1 submission, 2 confirmation, 3 observation),
    /// threshold 1, as the transaction after the one in force (`serial`), and waits until the topology names exactly those hosts. A host of
    /// another namespace co-signs through `co_sign` (see [`Node::host_shared_party`]).
    pub fn rehost_party(
        &mut self,
        name: &str,
        hosts: &[(&str, i32)],
        serial: u32,
        co_sign: &mut dyn FnMut(&[u8]),
        timeout: Duration,
    ) -> Result<String, String> {
        let party = self.identity.party_id(name);
        let bytes = crate::topology_wire::party_to_participant_at_serial(&party, hosts, 1, serial);
        let proposal = crate::topology_wire::signed_proposal(
            bytes.clone(),
            vec![self.identity.namespace_key.sign_transaction(&bytes)],
        );
        let hash = crate::topology_wire::transaction_hash(&proposal.transaction);
        self.broadcast_topology(&format!("rehost-{name}"), proposal)?;
        co_sign(&hash);
        let wanted: BTreeSet<String> = hosts.iter().map(|(uid, _)| format!("PAR::{uid}")).collect();
        let deadline = Instant::now() + timeout;
        loop {
            let now: BTreeSet<String> = self
                .runtime
                .hosts_of(&party)
                .into_iter()
                .map(|(member, _, _)| member)
                .collect();
            if now == wanted {
                return Ok(party);
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "the topology did not re-host {party} on {wanted:?} within {timeout:?} (now {now:?})"
                ));
            }
            self.poll_slice(Duration::from_millis(300))?;
        }
    }

    /// Sends a topology transaction to every member of the synchronizer.
    pub(super) fn broadcast_topology(
        &mut self,
        label: &str,
        transaction: canton_proto::com::digitalasset::canton::protocol::v30::SignedTopologyTransaction,
    ) -> Result<(), String> {
        // [CANTON-NOTE: SEMANTICS] The official sequencer refuses a maximum sequencing time past the timestamps it can represent: one minute ahead.
        let max_sequencing_time = self.now()? + 60_000_000;
        let request = crate::sequencing_wire::submission_request_to_groups(
            &self.identity.member(),
            &format!("{label}-{}", hex::encode(&Os.fresh("hosting")[..6])),
            &[(
                vec![crate::topology_wire::ALL_MEMBERS.to_string()],
                crate::topology_wire::topology_broadcast(&self.physical, &[transaction]),
            )],
            max_sequencing_time,
        );
        self.client
            .send_async(
                &self.identity.member(),
                &self.physical,
                &self.token,
                self.runtime.pay(
                    crate::sequencing_wire::signed_submission_request(
                        request,
                        &self.identity.signing_key,
                    ),
                    &self.identity.signing_key,
                ),
            )
            .map_err(|e| e.to_string())
    }

    /// Reads events until the topology says this node hosts `party`.
    pub(super) fn wait_until_hosted(
        &mut self,
        party: &str,
        timeout: Duration,
    ) -> Result<(), String> {
        let party = party.to_string();
        let deadline = Instant::now() + timeout;
        while !self.runtime.config.hosted_parties.contains(&party) {
            if Instant::now() >= deadline {
                return Err(format!(
                    "the topology did not say that this node hosts {party} within {timeout:?}"
                ));
            }
            // through `poll_slice`, not `Runtime::poll`: a verdict read here belongs to a request that is waiting
            self.poll_slice(Duration::from_millis(300))?;
        }
        Ok(())
    }

    /// The physical synchronizer id this node is connected to.
    pub fn physical_synchronizer_id(&self) -> &str {
        &self.physical
    }

    /// The participants (uids) that host one of `parties` here, by the topology this node follows (this node included when it hosts one).
    pub fn hosting_participants(&self, parties: &[String]) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for party in parties {
            if self.runtime.config.hosted_parties.contains(party) {
                out.insert(self.identity.uid());
            }
            for (member, _, _) in self.runtime.hosts_of(party) {
                out.insert(member.trim_start_matches("PAR::").to_string());
            }
        }
        out
    }

    /// Whether `party` is active on this node's synchronizer: some participant hosts it there.
    pub fn party_is_active(&self, party: &str) -> bool {
        self.runtime
            .config
            .hosted_parties
            .iter()
            .any(|p| p == party)
            || !self.runtime.hosts_of(party).is_empty()
    }

    /// This node's participant as a synchronizer member (`PAR::<name>::<fingerprint>`).
    pub fn identity_member(&self) -> String {
        self.identity.member()
    }

    /// Whether this node's participant has vetted `package_id` on its synchronizer, as the topology says (holding the package, or
    /// meaning to vet it, is not having vetted it: U-61).
    pub fn has_vetted(&self, package_id: &str) -> bool {
        self.runtime
            .vetted_packages_of(&self.identity.uid())
            .is_some_and(|set| set.contains(package_id))
    }

    /// Whether this node's participant has vetted `package_id` on its synchronizer at `at_micros`
    /// (`validFrom <= at_micros < validUntil`, `ReassignmentValidation.scala:247-264`, U-61-R2-F5).
    pub fn has_vetted_at(&self, package_id: &str, at_micros: i64) -> bool {
        self.runtime
            .vetted_packages_of_at(&self.identity.uid(), at_micros)
            .is_some_and(|set| set.contains(package_id))
    }
}

#[cfg(test)]
mod tests {
    use super::Node;
    use crate::node::{parse_dar_package_names, Board};
    use crate::participant_runtime::{Config, Runtime};
    use crate::sequencer_connect::{SequencerConnect, Token};
    use crate::sequencer_time::TimeKeeper;
    use crate::submit::Peer;
    use crate::topology_wire::ParticipantIdentity;
    use crate::view_acs::Timeouts;
    use crate::view_conformance::Engine;
    use lf_eval::World;
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;
    use std::time::{Duration, Instant};

    /// U-61 review R1-F2 (C2): `check_peers_vetted` checks this node itself against the topology snapshot rather than skipping self or
    /// trusting local `vetted_package_ids`. Reintroducing the old `if peer.member == this.identity.member() { continue; }` shortcut breaks
    /// this test even when boot vetting is otherwise published.
    #[test]
    fn check_peers_vetted_refuses_self_when_topology_has_no_vetted_packages_for_self() {
        let (mut node, main_pkg, self_peer) = make_unit_node("u61-c2-unit", &[]);
        let self_uid = node.identity.uid();
        assert!(
            node.runtime.topology().is_some(),
            "follow_topology=true runtime has a topology tracker"
        );
        assert!(
            !node.has_vetted(&main_pkg),
            "holding boot packages locally must not count as vetted before topology confirms it"
        );
        let refused = node
            .check_peers_vetted(&main_pkg, &[self_peer], 1_000_000)
            .expect_err("self without topology VettedPackages must be refused");
        assert!(
            refused.contains("PACKAGE_NOT_VETTED_BY_RECIPIENTS")
                && refused.contains(&self_uid)
                && refused.contains(&main_pkg),
            "expected PACKAGE_NOT_VETTED_BY_RECIPIENTS naming self uid ({self_uid}) and pkg ({main_pkg}), got: {refused}"
        );
    }

    fn make_unit_node_with_options(
        name: &str,
        follow_topology: bool,
        entries: Option<&[crate::topology_state::Entry]>,
    ) -> (Node, String, Peer) {
        let dar = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../contracts/target/sample-contract.dar");
        let identity = ParticipantIdentity::generate(name);
        let alice = format!("alice::{}", identity.namespace());
        let physical = "sync::1220aa::37-0".to_string();
        let engine = Engine::load(&dar).expect("load sample dar");
        let world = World::open(&dar).expect("open sample world");
        let boot_package_ids: BTreeSet<String> = world.package_ids().into_iter().collect();
        let main_pkg = world.main_package_id().to_string();
        let mut package_names_by_id = BTreeMap::new();
        parse_dar_package_names(&dar, &mut package_names_by_id).expect("parse package names");
        let config = Config {
            member: identity.member(),
            encryption_fingerprint: identity.encryption_fingerprint(),
            encryption_secret: *identity.encryption_secret(),
            hosted_parties: vec![alice],
            timeouts: Timeouts::default(),
            submitter_keys: Vec::new(),
            mediator_keys: Vec::new(),
            peer_encryption_keys: Default::default(),
            physical_synchronizer_id: physical.clone(),
            follow_topology,
            topology_change_delay_micros: 250_000,
        };
        let mut runtime = Runtime::open_in(config, engine, None, 0).expect("open runtime");
        if let Some(entries) = entries {
            runtime
                .load_topology_state(entries)
                .expect("load topology state");
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind dummy port");
        let port = listener.local_addr().expect("local addr").port();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let accept_thread = std::thread::spawn(move || {
            let stream = listener.accept().ok();
            let _ = done_rx.recv();
            drop(stream);
        });
        let client =
            SequencerConnect::connect(&format!("http://127.0.0.1:{port}")).expect("lazy connect");
        let _ = done_tx.send(());
        let _ = accept_thread.join();
        let token = Token {
            token: vec![1],
            expires_at_seconds: i64::MAX,
        };
        let self_peer = Peer {
            member: identity.member(),
            encryption_spki: Vec::new(),
            fingerprint: identity.encryption_fingerprint(),
        };
        let node = Node {
            runtime,
            last_notes: Vec::new(),
            identity,
            client,
            token,
            physical,
            mediator_group: 0,
            user_id: format!("u-{name}"),
            world,
            vetted_package_ids: boot_package_ids,
            package_names_by_id,
            contracts: BTreeMap::new(),
            unassigned: BTreeMap::new(),
            store: None,
            directory: BTreeMap::new(),
            board: std::sync::Arc::new(Board::default()),
            most_in_flight: 0,
            remote: Vec::new(),
            topology_remote: Vec::new(),
            late: Vec::new(),
            clock: TimeKeeper::new(Instant::now(), 0),
        };
        (node, main_pkg, self_peer)
    }

    fn make_unit_node(
        name: &str,
        entries: &[crate::topology_state::Entry],
    ) -> (Node, String, Peer) {
        make_unit_node_with_options(name, true, Some(entries))
    }

    fn signed_vetting_entry(
        identity: &ParticipantIdentity,
        operation: i32,
        serial: u32,
        packages: Vec<(String, Option<i64>, Option<i64>)>,
    ) -> crate::topology_state::Entry {
        use canton_proto::com::digitalasset::canton::protocol::v30::vetted_packages::VettedPackage;
        use canton_proto::com::digitalasset::canton::protocol::v30::VettedPackages;
        use canton_proto::com::digitalasset::canton::protocol::v31;
        use prost::Message;
        #[expect(
            deprecated,
            reason = "populates protobuf VettedPackages wire message for unit test"
        )]
        let tx = v31::TopologyTransaction {
            operation,
            serial,
            mapping: Some(v31::TopologyMapping {
                mapping: Some(v31::topology_mapping::Mapping::VettedPackages(
                    VettedPackages {
                        participant_uid: identity.uid(),
                        package_ids: Vec::new(),
                        packages: packages
                            .into_iter()
                            .map(|(package_id, from_s, until_s)| VettedPackage {
                                package_id,
                                valid_from_inclusive: from_s
                                    .map(|seconds| prost_types::Timestamp { seconds, nanos: 0 }),
                                valid_until_exclusive: until_s
                                    .map(|seconds| prost_types::Timestamp { seconds, nanos: 0 }),
                            })
                            .collect(),
                    },
                )),
            }),
        };
        let tx_bytes = crate::topology_wire::versioned(
            tx.encode_to_vec(),
            crate::topology_wire::TOPOLOGY_TRANSACTION_VERSION,
        );
        let signed = crate::topology_wire::signed(
            tx_bytes.clone(),
            vec![identity.namespace_key.sign_transaction(&tx_bytes)],
        );
        crate::topology_state::Entry {
            valid_from: 0,
            signed,
            tx,
        }
    }

    /// U-61 review R1-F5: sender-side `check_peers_vetted` enforces `validFrom <= ledger_time < validUntil`, matching receiver-side U-62.
    #[test]
    fn check_peers_vetted_enforces_validity_window_at_ledger_time() {
        let (mut node, main_pkg, self_peer) = make_unit_node("u61-f5", &[]);
        let entry = signed_vetting_entry(
            &node.identity,
            1,
            1,
            vec![(main_pkg.clone(), Some(100), Some(200))],
        );
        node.runtime
            .load_topology_state(&[entry])
            .expect("load windowed vetting");
        // Before valid_from (100s = 100_000_000us) -> refused
        assert!(node
            .check_peers_vetted(&main_pkg, std::slice::from_ref(&self_peer), 99_999_999)
            .is_err());
        assert!(!node.has_vetted_at(&main_pkg, 99_999_999));
        // Inside [100s, 200s) -> accepted
        assert_eq!(
            node.check_peers_vetted(&main_pkg, std::slice::from_ref(&self_peer), 100_000_000),
            Ok(())
        );
        assert!(node.has_vetted_at(&main_pkg, 100_000_000));
        assert_eq!(
            node.check_peers_vetted(&main_pkg, std::slice::from_ref(&self_peer), 199_999_999),
            Ok(())
        );
        assert!(node.has_vetted_at(&main_pkg, 199_999_999));
        // At/after valid_until (200s = 200_000_000us) -> refused
        assert!(node
            .check_peers_vetted(&main_pkg, std::slice::from_ref(&self_peer), 200_000_000)
            .is_err());
        assert!(!node.has_vetted_at(&main_pkg, 200_000_000));
    }

    /// U-61 review R1-F3 (C3): once a participant has published a `VettedPackages` mapping (including after a `REMOVE` operation where
    /// `vetted_packages_of` is `None`), `vet_loaded_packages` is a no-op and does not re-publish boot packages.
    #[test]
    fn vet_loaded_packages_is_a_noop_after_remove_mapping() {
        let (mut node, main_pkg, _) = make_unit_node("u61-c3-remove", &[]);
        let add = signed_vetting_entry(&node.identity, 1, 1, vec![(main_pkg.clone(), None, None)]);
        let remove = signed_vetting_entry(&node.identity, 2, 2, vec![(main_pkg, None, None)]);
        node.runtime
            .load_topology_state(&[add, remove])
            .expect("load add+remove vetting");
        assert_eq!(node.runtime.vetted_serial_of(&node.identity.uid()), Some(2));
        assert_eq!(node.runtime.vetted_packages_of(&node.identity.uid()), None);
        // Must return Ok(()) without attempting to contact the closed dummy sequencer.
        assert_eq!(node.vet_loaded_packages(Duration::from_millis(50)), Ok(()));
    }

    /// U-61-R2-F2: `Node::sync_vetted_packages` must not mutate `self.vetted_package_ids` when the
    /// topology broadcast fails.
    #[test]
    fn sync_vetted_packages_failure_leaves_vetted_package_ids_unchanged() {
        let (mut node, main_pkg, _) = make_unit_node("u61-f2-rollback", &[]);
        let before = node.vetted_package_ids.clone();
        assert!(before.contains(&main_pkg));
        let err = node
            .sync_vetted_packages(&["deadbeef".to_string()], Duration::from_millis(50))
            .expect_err("broadcast to closed dummy sequencer must fail");
        assert!(!err.is_empty());
        assert_eq!(
            node.vetted_package_ids, before,
            "failed sync_vetted_packages must leave local vetted_package_ids untouched"
        );
    }

    /// U-61-R2-F2: `upload_and_vet_loaded_dar` computes from topology state rather than a stale
    /// local `vetted_package_ids` and skips broadcast if the DAR's packages are already vetted in
    /// topology (updating `vetted_package_ids` to match topology without resurrecting unvetted pkgs).
    #[test]
    fn upload_and_vet_loaded_dar_uses_topology_state_over_stale_local_set() {
        let (mut node, main_pkg, _) = make_unit_node("u61-f2-topo-src", &[]);
        let dar = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../contracts/fixtures/extfetch/target/ext-fetch.dar");
        let loaded = lf_archive::load_dar_file(&dar).expect("load ext-fetch dar");
        let ext_ids: Vec<(String, Option<i64>, Option<i64>)> = loaded
            .archive
            .dalfs
            .iter()
            .map(|d| (d.package_id.clone(), None, None))
            .collect();
        // Topology has ext-fetch packages vetted, NOT sample-contract's main_pkg, while local
        // `vetted_package_ids` is stale and still holds sample-contract's boot packages.
        let entry = signed_vetting_entry(&node.identity, 1, 1, ext_ids);
        node.runtime
            .load_topology_state(&[entry])
            .expect("load ext-fetch vetting");
        assert!(node.vetted_package_ids.contains(&main_pkg));
        // Because ext-fetch packages are already vetted in topology, upload_and_vet_loaded_dar
        // returns Ok without broadcasting and reconciles local vetted_package_ids to topology.
        node.upload_and_vet_loaded_dar(&loaded, Duration::from_millis(50))
            .expect("already-vetted DAR should succeed without broadcast");
        assert!(
            !node.vetted_package_ids.contains(&main_pkg),
            "stale local boot package must not remain after reconciling with topology"
        );
        assert!(node
            .vetted_package_ids
            .contains(&loaded.archive.main_package_id));
    }

    /// Group B (`FO-F6`): when `follow_topology = true` and no topology tracker has been loaded yet,
    /// BOTH `Node::check_submitters` and `Node::check_peers_vetted` MUST fail closed (`Err`).
    #[test]
    fn group_b_node_guards_fail_closed_when_follow_topology_enabled_without_tracker() {
        let (mut node, main_pkg, self_peer) =
            make_unit_node_with_options("u61-group-b", true, None);
        assert!(
            node.runtime.topology().is_none(),
            "tracker must be None before load_topology_state"
        );
        let alice = format!("alice::{}", node.identity.namespace());

        let submitter_err = node
            .check_submitters(std::slice::from_ref(&alice))
            .expect_err(
                "check_submitters must fail closed when follow_topology=true without tracker",
            );
        assert!(
            submitter_err.contains("follow_topology=true"),
            "unexpected check_submitters error: {submitter_err}"
        );

        let vetting_err = node
            .check_peers_vetted(&main_pkg, std::slice::from_ref(&self_peer), 1_000_000)
            .expect_err(
                "check_peers_vetted must fail closed when follow_topology=true without tracker",
            );
        assert!(
            vetting_err.contains("follow_topology=true"),
            "unexpected check_peers_vetted error: {vetting_err}"
        );

        // Positive control: hand-configured node (`follow_topology = false`, tracker = None) allows both.
        let (mut manual_node, manual_pkg, manual_peer) =
            make_unit_node_with_options("u61-group-b-manual", false, None);
        assert!(manual_node.runtime.topology().is_none());
        let manual_alice = format!("alice::{}", manual_node.identity.namespace());
        assert_eq!(manual_node.check_submitters(&[manual_alice]), Ok(()));
        assert_eq!(
            manual_node.check_peers_vetted(&manual_pkg, &[manual_peer], 1_000_000),
            Ok(())
        );
    }

    /// U-61-R3-F2: `Node::broadcast_vetted_entries` and `Node::sync_vetted_package_entries` reject
    /// empty validity periods (`valid_from_inclusive >= valid_until_exclusive`) before network I/O
    /// or mutating `self.vetted_package_ids`, matching Canton 3.7.2 `VettedPackages.create`.
    #[test]
    fn broadcast_and_sync_vetted_entries_reject_empty_validity_interval() {
        let (mut node, main_pkg, _) = make_unit_node("u61-r3-f2-empty-interval", &[]);
        let before = node.vetted_package_ids.clone();

        let equal_bounds = vec![crate::topology_state::VettedPackageEntry {
            package_id: main_pkg.clone(),
            valid_from_inclusive: Some(1_000_000),
            valid_until_exclusive: Some(1_000_000),
        }];
        let err_eq_sync = node
            .sync_vetted_package_entries(&equal_bounds, Duration::from_millis(50))
            .expect_err("from == until must be rejected by sync_vetted_package_entries");
        assert!(
            err_eq_sync.contains("TOPOLOGY_INVALID_MAPPING")
                && err_eq_sync.contains("empty validity period"),
            "unexpected error: {err_eq_sync}"
        );
        let err_eq_bc = node
            .broadcast_vetted_entries(&equal_bounds, Duration::from_millis(50))
            .expect_err("from == until must be rejected by broadcast_vetted_entries");
        assert!(
            err_eq_bc.contains("TOPOLOGY_INVALID_MAPPING")
                && err_eq_bc.contains("empty validity period"),
            "unexpected error: {err_eq_bc}"
        );

        let inverted_bounds = vec![crate::topology_state::VettedPackageEntry {
            package_id: main_pkg,
            valid_from_inclusive: Some(2_000_000),
            valid_until_exclusive: Some(1_000_000),
        }];
        let err_inv = node
            .sync_vetted_package_entries(&inverted_bounds, Duration::from_millis(50))
            .expect_err("from > until must be rejected");
        assert!(
            err_inv.contains("TOPOLOGY_INVALID_MAPPING")
                && err_inv.contains("empty validity period"),
            "unexpected error: {err_inv}"
        );
        assert_eq!(
            node.vetted_package_ids, before,
            "rejected empty validity period must leave local vetted_package_ids untouched"
        );
    }

    /// U-66: when `upload_and_vet_loaded_dar` fails during `broadcast_vetted_entries`, `Node`
    /// keeps the stored DAR in `runtime.engine`, `world`, and `package_names_by_id` (matching
    /// Canton 3.7.2 `PackageService.upload` so a sequenced vetting tx never leaves the node unable
    /// to interpret the package), while leaving `vetted_package_ids` unchanged.
    #[test]
    fn upload_and_vet_loaded_dar_keeps_loaded_dar_in_engine_on_broadcast_failure() {
        let (mut node, sample_pkg, _) = make_unit_node("u66-keep-on-vet-fail", &[]);
        let tree_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../contracts/fixtures/tree/target/tree-view.dar");
        let tree_loaded = lf_archive::load_dar_file(&tree_path).expect("load tree-view.dar");
        let tree_pkg = tree_loaded.archive.main_package_id.clone();
        assert!(!node.runtime.engine.knows_package(&tree_pkg));
        assert!(!node.world.has_package(&tree_pkg));
        assert!(!node.package_names_by_id.contains_key(&tree_pkg));
        let vetted_before = node.vetted_package_ids.clone();

        // Unit node has no live sequencer behind `client`, so broadcast fails.
        let err = node
            .upload_and_vet_loaded_dar(&tree_loaded, Duration::from_millis(50))
            .expect_err("broadcast to closed unit sequencer must fail");
        assert!(!err.is_empty());

        // U-66: stored DAR MUST remain in runtime.engine, world, and package_names_by_id.
        assert!(
            node.runtime.engine.knows_package(&tree_pkg),
            "U-66: vetting failure must keep loaded DAR in runtime.engine"
        );
        assert!(
            node.world.has_package(&tree_pkg),
            "U-66: vetting failure must keep loaded DAR in node.world"
        );
        assert!(
            node.package_names_by_id.contains_key(&tree_pkg),
            "U-66: vetting failure must keep package name mapping"
        );
        assert_eq!(
            node.vetted_package_ids, vetted_before,
            "failed broadcast must NOT mark unconfirmed package vetted locally"
        );
        assert!(node.runtime.engine.knows_package(&sample_pkg));
        assert!(node.world.has_package(&sample_pkg));
    }

    /// U-64-R1-F4 + Small #3: `load_loaded_dar_with_undo` + `rollback_loaded_dar` rolls back ONLY
    /// the delta added by that storage-phase load (without clobbering unrelated surfaces added
    /// independently) and `unload_packages` (Small #2) cleanly removes exclusive packages.
    #[test]
    fn node_dar_undo_preserves_unrelated_surfaces_and_unload_packages_removes_exclusive_ids() {
        let (mut node, sample_pkg, _) = make_unit_node("u66-undo-and-unload", &[]);
        let tree_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../contracts/fixtures/tree/target/tree-view.dar");
        let tree_loaded = lf_archive::load_dar_file(&tree_path).expect("load tree-view.dar");
        let tree_pkg = tree_loaded.archive.main_package_id.clone();
        let surfaces_before = node.runtime.engine.surfaces.len();

        let (tree_ids, undo) = node.load_loaded_dar_with_undo(&tree_loaded);
        assert!(node.runtime.engine.knows_package(&tree_pkg));
        assert!(node.world.has_package(&tree_pkg));
        assert!(node.package_names_by_id.contains_key(&tree_pkg));
        assert!(node.runtime.engine.surfaces.len() > surfaces_before);

        // Simulate an unrelated surface module added concurrently; exact-delta rollback must preserve it.
        node.runtime
            .engine
            .surfaces
            .push(lf_archive::ModuleSurface {
                name: "ConcurrentUnrelatedModule".to_string(),
                templates: Vec::new(),
            });

        node.rollback_loaded_dar(undo);
        assert!(!node.runtime.engine.knows_package(&tree_pkg));
        assert!(!node.world.has_package(&tree_pkg));
        assert!(!node.package_names_by_id.contains_key(&tree_pkg));
        assert!(
            node.runtime
                .engine
                .surfaces
                .iter()
                .any(|s| s.name == "ConcurrentUnrelatedModule"),
            "Small #3: exact-delta NodeDarUndo must not wipe unrelated surfaces"
        );
        assert!(
            !node
                .runtime
                .engine
                .surfaces
                .iter()
                .any(|s| s.name == "Tree"),
            "rolled-back DAR module surface must be removed"
        );
        assert!(node.runtime.engine.knows_package(&sample_pkg));
        assert!(node.world.has_package(&sample_pkg));

        // Small #2: load tree again, then unload its exclusive packages immediately without restart.
        node.load_loaded_dar_without_vetting(&tree_loaded);
        assert!(node.world.has_package(&tree_pkg));
        assert!(node.runtime.engine.knows_package(&tree_pkg));
        let exclusive: Vec<String> = tree_ids.into_iter().filter(|id| id == &tree_pkg).collect();
        node.unload_packages(&exclusive, Some(&sample_pkg));
        assert!(!node.world.has_package(&tree_pkg));
        assert!(!node.runtime.engine.knows_package(&tree_pkg));
        assert!(!node.package_names_by_id.contains_key(&tree_pkg));
        assert!(node.world.has_package(&sample_pkg));
        assert!(node.runtime.engine.knows_package(&sample_pkg));

        // U-66-R1-F4: unloading the current `main_package_id` with a dangling fallback,
        // self-excluded fallback, or `None` MUST pick a deterministic remaining package present
        // in each world rather than leaving `main_package_id` dangling or blank; a valid
        // fallback present in the world is honored.
        node.load_loaded_dar_without_vetting(&tree_loaded);
        assert_eq!(node.world.main_package_id(), sample_pkg);
        assert_eq!(node.runtime.engine.world.main_package_id(), sample_pkg);

        // (a) Dangling fallback not in world -> falls back to deterministic remaining package.
        let dangling_fb = "f".repeat(64);
        node.unload_packages(std::slice::from_ref(&sample_pkg), Some(&dangling_fb));
        assert!(!node.world.has_package(&sample_pkg));
        assert_ne!(node.world.main_package_id(), dangling_fb);
        assert_ne!(node.world.main_package_id(), "");
        assert!(
            node.world.has_package(node.world.main_package_id()),
            "world.main_package_id must remain a loaded package after dangling fallback"
        );
        assert!(
            node.runtime
                .engine
                .world
                .has_package(node.runtime.engine.world.main_package_id()),
            "engine.world.main_package_id must remain a loaded package after dangling fallback"
        );

        // (b) `None` fallback while other packages remain -> non-empty loaded package.
        let cur_b = node.world.main_package_id().to_string();
        node.unload_packages(std::slice::from_ref(&cur_b), None);
        assert_ne!(node.world.main_package_id(), "");
        assert_ne!(node.world.main_package_id(), cur_b);
        assert!(node.world.has_package(node.world.main_package_id()));
        assert_ne!(node.runtime.engine.world.main_package_id(), "");
        assert!(node
            .runtime
            .engine
            .world
            .has_package(node.runtime.engine.world.main_package_id()));

        // (c) Self-excluded fallback (`fallback == removed`) -> picks another loaded package.
        let cur_c = node.world.main_package_id().to_string();
        node.unload_packages(std::slice::from_ref(&cur_c), Some(&cur_c));
        assert_ne!(node.world.main_package_id(), cur_c);
        assert!(node.world.has_package(node.world.main_package_id()));
        assert_ne!(node.runtime.engine.world.main_package_id(), cur_c);
        assert!(node
            .runtime
            .engine
            .world
            .has_package(node.runtime.engine.world.main_package_id()));

        // (d) Valid fallback present in world -> honored directly.
        node.load_loaded_dar_without_vetting(&tree_loaded);
        let cur_d = node.world.main_package_id().to_string();
        if cur_d != tree_pkg {
            node.unload_packages(std::slice::from_ref(&cur_d), Some(&tree_pkg));
            assert_eq!(node.world.main_package_id(), tree_pkg);
            assert_eq!(node.runtime.engine.world.main_package_id(), tree_pkg);
        }
    }

    /// U-64-R1-F2: `SharedNode::try_read_journal` and `write_journal` propagate underlying
    /// `StateStore` I/O errors and node mutex poisoning fail-closed instead of returning empty/Ok.
    #[test]
    fn shared_node_try_read_and_write_journal_propagate_store_and_poison_errors() {
        use std::sync::Arc;

        struct FailingStore;

        impl crate::state_store::StateStore for FailingStore {
            fn read(&self, _key: &str) -> Result<Option<String>, String> {
                Err("simulated store read EIO".into())
            }
            fn write(&self, _key: &str, _text: &str) -> Result<(), String> {
                Err("simulated store write ENOSPC".into())
            }
            fn append(&self, _key: &str, _line: &str) -> Result<(), String> {
                Err("simulated store append error".into())
            }
            fn create_new(&self, _key: &str, _text: &str) -> Result<bool, String> {
                Err("simulated store create_new error".into())
            }
            fn describe(&self) -> String {
                "failing-store".into()
            }
        }

        let (mut node, _, _) = make_unit_node("u64-f2-store", &[]);
        node.store = Some(Arc::new(FailingStore));
        let shared = Arc::new(crate::node::SharedNode::new(node));

        let read_err = shared
            .try_read_journal("dars.journal")
            .expect_err("try_read_journal must propagate StateStore::read errors");
        assert!(read_err.contains("simulated store read EIO"), "{read_err}");

        let write_err = shared
            .write_journal("dars.journal", "data\n")
            .expect_err("write_journal must propagate StateStore::write errors");
        assert!(
            write_err.contains("simulated store write ENOSPC"),
            "{write_err}"
        );

        // Poison the SharedNode mutex and confirm BOTH try_read_journal and write_journal fail closed.
        let shared_poison = Arc::clone(&shared);
        let join = std::thread::spawn(move || {
            let _ = shared_poison.with(|_| panic!("intentional node mutex poison"));
        })
        .join();
        assert!(join.is_err());

        let poison_read = shared
            .try_read_journal("dars.journal")
            .expect_err("poisoned node must fail try_read_journal");
        assert!(poison_read.contains("poisoned"), "{poison_read}");
        let poison_write = shared
            .write_journal("dars.journal", "data\n")
            .expect_err("poisoned node must fail write_journal");
        assert!(poison_write.contains("poisoned"), "{poison_write}");
    }
}
