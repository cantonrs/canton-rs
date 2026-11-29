use super::errors::{invalid_argument, map_submit_err, refuse, sync_rejected};
use super::{shorten_member, NodeCommitter};
use crate::service::ApiError;
use crate::v2_commands::shorten_id;
use canton_participant::node::{SharedNode, Verdict};

impl NodeCommitter {
    /// The participants hosting one of `parties` on both synchronizers (`ReassigningParticipantsComputation`).
    pub(super) fn reassigning(
        from: &SharedNode,
        to: &SharedNode,
        parties: &[String],
    ) -> Result<Vec<String>, ApiError> {
        let a = from
            .with(|n| n.hosting_participants(parties))
            .map_err(refuse)?;
        let b = to
            .with(|n| n.hosting_participants(parties))
            .map_err(refuse)?;
        Ok(a.intersection(&b).cloned().collect())
    }

    /// Persists removal of `reassignment_id` on `from` before updating local `unassigned` /
    /// `completed` maps, failing closed on poisoned locks or journal errors so in-memory state
    /// never diverges from `unassigned.journal` (U-67-R1-F2).
    pub(super) fn finish_assigned_unassignment(
        &self,
        from: &SharedNode,
        reassignment_id: &str,
    ) -> Result<(), ApiError> {
        if self.unassigned.is_poisoned() || self.completed.is_poisoned() {
            return Err(refuse("poisoned"));
        }
        from.forget_unassignment(reassignment_id).map_err(refuse)?;
        let mut unassigned = self.unassigned.lock().map_err(|_| refuse("poisoned"))?;
        let mut completed = self.completed.lock().map_err(|_| refuse("poisoned"))?;
        unassigned.remove(reassignment_id);
        completed.insert(reassignment_id.to_string());
        Ok(())
    }

    pub(super) fn reassign_command(
        &self,
        command: &crate::service::ReassignCommand,
    ) -> Result<crate::service::ReassignOutcome, ApiError> {
        use crate::service::{ReassignCommand, ReassignOutcome};
        use canton_participant::multi_node::logical;
        use canton_participant::reassignment_submit::contract_parties;
        match command {
            ReassignCommand::Unassign {
                contract_id,
                source,
                target,
                submitter,
                command_id,
            } => {
                let (from, to) = (self.node_of(source)?, self.node_of(target)?);
                let instance = from
                    .with(|n| n.instance_bytes(contract_id))
                    .map_err(refuse)?
                    .ok_or_else(|| {
                        invalid_argument(format!(
                            "Cannot unassign contract `ContractId({contract_id})` because it's not active"
                        ))
                    })?;
                let parties = contract_parties(&instance).map_err(refuse)?;
                // [CANTON-NOTE: SEMANTICS] What the target synchronizer lacks is refused before anything is sent, in the official words
                // (tests/oracle/reassignment/json-api-checks-hosting.jsonl, -vetting.jsonl): stakeholders that no participant hosts there, and a
                // package this participant has not vetted there.
                let inactive: std::collections::BTreeSet<&String> = parties
                    .stakeholders
                    .iter()
                    .filter(|p| !to.party_is_active(p))
                    .collect();
                if !inactive.is_empty() {
                    return Err(invalid_argument(format!(
                        "Submission failed because: The following stakeholders are not active on the target synchronizer: TreeSet({})",
                        inactive.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(", ")
                    )));
                }
                let (target_physical, target_time, target_vetted, member) = to
                    .with(|n| {
                        let now = n.current_time()?;
                        // [CANTON-NOTE: SEMANTICS] `ReassignmentValidation.scala:247-264` validates package
                        // vetting against the target synchronizer's timestamp (`validFrom <= ts < validUntil`, U-61-R2-F5).
                        let vetted = n.has_vetted_at(&parties.package_id, now);
                        Ok::<_, String>((
                            n.physical_synchronizer_id().to_string(),
                            now,
                            vetted,
                            n.identity_member(),
                        ))
                    })
                    .map_err(refuse)?
                    .map_err(refuse)?;
                if !target_vetted {
                    return Err(invalid_argument(format!(
                        "Submission failed because: Cannot unassign contracts `Set(ContractId({contract_id}))` on synchronizer `{}`: Participant {} has not vetted {}...",
                        shorten_id(&target_physical),
                        shorten_member(&member),
                        &parties.package_id[..parties.package_id.len().min(12)]
                    )));
                }
                let reassigning = Self::reassigning(from, to, &parties.stakeholders)?;
                let done = from
                    .with(|n| {
                        n.unassign(
                            contract_id,
                            &target_physical,
                            target_time,
                            submitter,
                            command_id,
                            &reassigning,
                            self.timeout,
                        )
                    })
                    .map_err(refuse)?
                    .map_err(map_submit_err)?;
                if done.verdict != Verdict::Approved {
                    let notes = from.with(|n| n.last_notes.clone()).unwrap_or_default();
                    return Err(sync_rejected("unassignment", &notes));
                }
                let source_physical = from
                    .with(|n| n.physical_synchronizer_id().to_string())
                    .map_err(refuse)?;
                let outcome = ReassignOutcome {
                    reassignment_id: done.reassignment_id.clone(),
                    contract_id: contract_id.clone(),
                    source: logical(&source_physical),
                    target: logical(&target_physical),
                    counter: done.counter,
                    record_time_micros: done.request_id.unwrap_or_default(),
                };
                self.unassigned
                    .lock()
                    .map_err(|_| refuse("poisoned"))?
                    .insert(
                        done.reassignment_id.clone(),
                        (done, source_physical, target_physical),
                    );
                Ok(outcome)
            }
            ReassignCommand::Assign {
                reassignment_id,
                source: _, // not compared: the stored unassignment names its own source
                target,
                submitter,
                command_id,
            } => {
                let to = self.node_of(target)?;
                // [CANTON-NOTE: SEMANTICS] The stored unassignment is looked up on the TARGET's side by its id: an id nobody unassigned, and an
                // id asked for on the wrong synchronizer (the directions swapped), are the same "unknown reassignment id"; one whose assignment
                // was approved is "reassignment already completed"; the source in the command is not compared
                // (tests/oracle/reassignment/json-api-checks-assign.jsonl).
                let cannot_find = |why: &str| {
                    invalid_argument(format!(
                        "Cannot find reassignment data for reassignment `ReassignmentId({reassignment_id})`: {why}"
                    ))
                };
                let stored = self
                    .unassigned
                    .lock()
                    .map_err(|_| refuse("poisoned"))?
                    .get(reassignment_id)
                    .cloned();
                let Some((done, source_physical, _)) = stored.filter(|(_, _, t)| {
                    logical(t)
                        == logical(
                            &to.with(|n| n.physical_synchronizer_id().to_string())
                                .unwrap_or_default(),
                        )
                }) else {
                    let completed = self
                        .completed
                        .lock()
                        .map_err(|_| refuse("poisoned"))?
                        .contains(reassignment_id);
                    return Err(cannot_find(if completed {
                        "reassignment already completed"
                    } else {
                        "unknown reassignment id"
                    }));
                };
                let from = self.node_of(&source_physical)?;
                let parties = contract_parties(&done.instance).map_err(refuse)?;
                let reassigning = Self::reassigning(from, to, &parties.stakeholders)?;
                // [CANTON-NOTE: SEMANTICS] R-6e / U-60 F4: `to` reads the participant's shared `SharedUnassignments` directly
                // (populated in Phase 7 of the unassignment on `from` and rehydrated across restarts by `MultiNode`); never synthesize
                // assign-time inputs as historical unassignment data (`AssignmentValidation.scala:74-105`).
                let assigned = to
                    .with(|n| {
                        n.assign(
                            &done,
                            &source_physical,
                            submitter,
                            command_id,
                            &reassigning,
                            self.timeout,
                        )
                    })
                    .map_err(refuse)?
                    .map_err(map_submit_err)?;
                if assigned.verdict != Verdict::Approved {
                    let notes = to.with(|n| n.last_notes.clone()).unwrap_or_default();
                    return Err(sync_rejected("assignment", &notes));
                }
                let target_physical = to
                    .with(|n| n.physical_synchronizer_id().to_string())
                    .map_err(refuse)?;
                self.finish_assigned_unassignment(from, reassignment_id)?;
                let contract_id =
                    canton_participant::reassignment_submit::contract_parties(&done.instance)
                        .map_err(refuse)?
                        .contract_id;
                Ok(ReassignOutcome {
                    reassignment_id: reassignment_id.clone(),
                    contract_id,
                    source: logical(&source_physical),
                    target: logical(&target_physical),
                    counter: assigned.counter,
                    record_time_micros: assigned.request_id.unwrap_or_default(),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::NodeCommitter;
    use crate::service::ApiError;
    use canton_participant::node::{Node, ReassignmentDone, Verdict};
    use canton_participant::state_store::{FileStore, StateStore};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    fn temp_dir(label: &str) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "canton_rs_proto_reassign_{label}_{}_{}_{}",
            std::process::id(),
            seq,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct ToggleUnassignedFailStore {
        inner: Arc<FileStore>,
        fail_unassigned_append: AtomicBool,
    }

    impl StateStore for ToggleUnassignedFailStore {
        fn read(&self, key: &str) -> Result<Option<String>, String> {
            self.inner.read(key)
        }

        fn write(&self, key: &str, text: &str) -> Result<(), String> {
            self.inner.write(key, text)
        }

        fn append(&self, key: &str, line: &str) -> Result<(), String> {
            if key == "unassigned.journal" && self.fail_unassigned_append.load(Ordering::SeqCst) {
                return Err("injected unassigned.journal append failure".to_string());
            }
            self.inner.append(key, line)
        }

        fn create_new(&self, key: &str, text: &str) -> Result<bool, String> {
            self.inner.create_new(key, text)
        }

        fn describe(&self) -> String {
            self.inner.describe()
        }
    }

    fn start_test_sequencer() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let config = canton_sequencer_server::new_synchronizer_with_groups("f2sync", "f2", 1);
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(canton_sequencer_server::serve(address, config))
                .unwrap();
        });
        for _ in 0..50 {
            if std::net::TcpStream::connect(address).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        format!("http://{address}")
    }

    #[test]
    fn u67_r1_f2_finish_assigned_unassignment_is_write_ahead_and_fails_closed_on_poison() {
        let dir = temp_dir("f2_write_ahead");
        let file_store = FileStore::new(&dir).unwrap();
        let rid = "rid-f2-1";
        let source_phys = "f2sync::1220aa::37-0";
        let target_phys = "syncb::1220bb::37-0";
        file_store
            .write(
                "unassigned.journal",
                &format!("+\t{rid}\t{source_phys}\t{target_phys}\t100\t1\tcafebabe\n"),
            )
            .unwrap();
        let store = Arc::new(ToggleUnassignedFailStore {
            inner: file_store,
            fail_unassigned_append: AtomicBool::new(true),
        });
        let url = start_test_sequencer();
        let node = Node::connect_with_opt_dar(
            &url,
            "f2-node",
            None,
            Some(Arc::clone(&store) as Arc<dyn StateStore>),
        )
        .expect("connect node");
        let committer = Arc::new(NodeCommitter::new(
            node,
            "sample-contract",
            Duration::from_secs(5),
        ));
        let done = ReassignmentDone {
            verdict: Verdict::Approved,
            request_id: Some(100),
            reassignment_id: rid.to_string(),
            counter: 1,
            instance: vec![0xca, 0xfe, 0xba, 0xbe],
        };
        committer.unassigned.lock().unwrap().insert(
            rid.to_string(),
            (
                done.clone(),
                source_phys.to_string(),
                target_phys.to_string(),
            ),
        );
        let from = Arc::clone(&committer.node);

        // 1. Failing `unassigned.journal` append must return `Err` WITHOUT mutating
        // `committer.unassigned`, `committer.completed`, or `from.pending_unassignments()`.
        let err = committer
            .finish_assigned_unassignment(&from, rid)
            .expect_err("failing forget_unassignment must propagate");
        assert!(
            matches!(err, ApiError::Ledger(ref m) if m.contains("injected unassigned.journal append failure")),
            "unexpected error: {err:?}"
        );
        assert!(
            committer.unassigned.lock().unwrap().contains_key(rid),
            "unassigned map must remain intact when forget_unassignment fails"
        );
        assert!(
            !committer.completed.lock().unwrap().contains(rid),
            "completed set must remain intact when forget_unassignment fails"
        );
        assert!(
            from.pending_unassignments()
                .iter()
                .any(|(d, _, _)| d.reassignment_id == rid),
            "from node must still hold pending unassignment on journal failure"
        );

        // 2. Once persistence succeeds, both `from` and `committer` commit cleanly.
        store.fail_unassigned_append.store(false, Ordering::SeqCst);
        committer
            .finish_assigned_unassignment(&from, rid)
            .expect("write-ahead forget must succeed once store recovers");
        assert!(!committer.unassigned.lock().unwrap().contains_key(rid));
        assert!(committer.completed.lock().unwrap().contains(rid));
        assert!(from.pending_unassignments().is_empty());

        // 3. Poisoned `completed` mutex must fail closed before mutating `unassigned`.
        let rid2 = "rid-f2-poison";
        committer.unassigned.lock().unwrap().insert(
            rid2.to_string(),
            (done, source_phys.to_string(), target_phys.to_string()),
        );
        let c_poison = Arc::clone(&committer);
        let _ = std::thread::spawn(move || {
            let _g = c_poison.completed.lock().unwrap();
            panic!("simulated completed lock poison");
        })
        .join();
        let err_poison = committer
            .finish_assigned_unassignment(&from, rid2)
            .expect_err("poisoned completed mutex must fail closed");
        assert!(
            matches!(err_poison, ApiError::Ledger(ref m) if m.contains("poisoned")),
            "expected poisoned error, got: {err_poison:?}"
        );
        assert!(
            committer.unassigned.lock().unwrap().contains_key(rid2),
            "unassigned map must remain untouched when completed lock is poisoned"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
