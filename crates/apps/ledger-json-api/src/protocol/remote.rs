use super::NodeCommitter;
use crate::service::{ExecutionService, RemoteApplied, RemoteCreated};
use canton_participant::node::SharedNode;
use std::sync::Mutex;

impl NodeCommitter {
    pub fn show_remote_transactions_in(
        &self,
        service: std::sync::Arc<ExecutionService>,
    ) -> Result<(), String> {
        // Hold a Weak reference so `on_remote` never creates a reference cycle preventing `into_node()`.
        let node = std::sync::Arc::downgrade(&self.node);
        let recorder = std::sync::Arc::clone(&self.recorder);
        // the fates of this service's own submissions that came after their wait, or after a restart, on every synchronizer
        for shared in self.all_nodes() {
            let late_service = std::sync::Arc::clone(&service);
            let late_node = std::sync::Arc::downgrade(shared);
            let late_recorder = std::sync::Arc::clone(&recorder);
            shared.on_late(Box::new(move |fate| {
                let applied = fate
                    .transaction
                    .clone()
                    .map(|tx| remote_applied(&late_node, &late_recorder, tx));
                crate::protocol_late::settle(&late_service, fate, applied)
            }));
        }
        // P-13: what the node applied before this service showed it (before a restart, or before this handler was set) is shown first.
        // [CANTON-NOTE: INVARIANT] Fail closed on `take_unshown` / `applied_shown` persistence
        // errors so startup aborts instead of silently dropping unshown transactions (U-67-R1-F3).
        let unshown = self
            .node
            .take_unshown()
            .map_err(|e| format!("the transactions not shown yet could not be read: {e}"))?;
        for tx in unshown {
            let request_id = tx.request_id;
            if let Err(e) = service.apply_remote(remote_applied(&node, &recorder, tx)) {
                crate::diag::diag_eprintln!(
                    "a transaction not shown before could not be shown: {e}"
                );
                continue;
            }
            self.node
                .applied_shown(request_id)
                .map_err(|e| format!("transaction {request_id} could not be marked shown: {e}"))?;
        }
        let remote_service = std::sync::Arc::clone(&service);
        self.node.on_remote(Box::new(move |tx| {
            let applied = remote_applied(&node, &recorder, tx);
            remote_service.apply_remote(applied).map_err(|e| {
                format!("a transaction of another participant could not be shown: {e}")
            })
        }));
        // [CANTON-NOTE: INVARIANT] Replay unshown effective topology diffs across EVERY
        // synchronizer node (`self.all_nodes()`) and fail closed on persistence errors before
        // installing live `on_topology` handlers (U-75 / M-021).
        for shared in self.all_nodes() {
            let unshown_topo = shared.take_unshown_topology().map_err(|e| {
                format!("the topology transactions not shown yet could not be read: {e}")
            })?;
            for tx in unshown_topo {
                let effective_at = tx.effective_time_micros;
                crate::v2_topology_events::record_effective_topology_transaction(&service, tx)
                    .map_err(|e| {
                        format!("a topology transaction not shown before could not be shown: {e}")
                    })?;
                shared.applied_topology_shown(effective_at).map_err(|e| {
                    format!("topology transaction at {effective_at} could not be marked shown: {e}")
                })?;
            }
            let topo_service = std::sync::Arc::clone(&service);
            shared.on_topology(Box::new(move |tx| {
                crate::v2_topology_events::record_effective_topology_transaction(&topo_service, tx)
                    .map(|_| ())
            }));
        }
        Ok(())
    }
}

/// Keeps what `node` applies, and the fates of its awaited submissions, until this service recorded them (P-13, see
/// `canton_participant::node::SharedNode::hold_until_shown`).
pub(super) fn hold_until_shown(node: &SharedNode) {
    if let Err(e) = node.hold_until_shown() {
        crate::diag::diag_eprintln!(
            "the participant does not keep what it applied until shown: {e}"
        );
    }
}

pub(super) fn open_remote_from_instance(
    node_ref: Option<&std::sync::Arc<SharedNode>>,
    bytes: &[u8],
    with_salt_and_blob: bool,
) -> Option<RemoteCreated> {
    if bytes.is_empty() {
        return None;
    }
    let c = node_ref?.open_instance_bytes(bytes)?;
    let salt_32 = if with_salt_and_blob {
        canton_participant::contract_wire::instance_facts(bytes)
            .ok()
            .and_then(|(auth, _)| {
                (auth.len() >= 32)
                    .then(|| auth[auth.len() - 32..].try_into().ok())
                    .flatten()
            })
    } else {
        None
    };
    Some(RemoteCreated {
        observers: c.stakeholders.difference(&c.signatories).cloned().collect(),
        signatories: c.signatories.into_iter().collect(),
        contract_id: c.contract_id,
        package_id: c.package_id,
        template: c.template,
        payload: c.arg,
        created_at_micros: c.created_at_micros,
        salt: salt_32,
        blob: with_salt_and_blob.then(|| bytes.to_vec()),
    })
}

/// A transaction the node read, as the service shows it: with the salts and creation times of what it created, written to the scan history
/// when one is recorded.
pub(super) fn remote_applied(
    node: &std::sync::Weak<SharedNode>,
    recorder: &std::sync::Arc<Mutex<Option<std::sync::Arc<crate::history::UpdateRecorder>>>>,
    tx: canton_participant::node::RemoteTransaction,
) -> RemoteApplied {
    let rec = recorder.lock().ok().and_then(|r| r.clone());
    let node_ref = node.upgrade();
    let created = tx
        .created
        .into_iter()
        .map(|c| {
            let facts = node_ref
                .as_ref()
                .and_then(|n| n.instance_bytes(&c.contract_id))
                .and_then(|bytes| canton_participant::contract_wire::instance_facts(&bytes).ok());
            let salt_32 = facts.as_ref().and_then(|(auth, _)| {
                (auth.len() >= 32)
                    .then(|| auth[auth.len() - 32..].try_into().ok())
                    .flatten()
            });
            if let (Some(ref recorder), Some((ref salt, created_at))) = (&rec, facts) {
                recorder.note_created_at(&c.contract_id, created_at);
                if let Err(e) = recorder.note_authentication(&c.contract_id, salt) {
                    crate::diag::diag_eprintln!(
                        "scan history: the salt of {} not recorded: {e}",
                        c.contract_id
                    );
                }
            }
            RemoteCreated {
                observers: c.stakeholders.difference(&c.signatories).cloned().collect(),
                signatories: c.signatories.into_iter().collect(),
                contract_id: c.contract_id,
                package_id: c.package_id,
                template: c.template,
                payload: c.arg,
                created_at_micros: c.created_at_micros,
                salt: salt_32,
                blob: None,
            }
        })
        .collect();
    let events = tx
        .events
        .into_iter()
        .map(|ev| match ev {
            canton_participant::view_acs::RemoteEvent::Fetch { depth, .. } => {
                crate::service::RemoteTxEvent::Fetch { depth }
            }
            canton_participant::view_acs::RemoteEvent::Create {
                depth,
                contract_id,
                instance,
            } => crate::service::RemoteTxEvent::Create {
                depth,
                contract_id,
                contract: open_remote_from_instance(node_ref.as_ref(), &instance, false)
                    .map(Box::new),
            },
            canton_participant::view_acs::RemoteEvent::Exercise(ex) => {
                crate::service::RemoteTxEvent::Exercise(Box::new(
                    crate::service::RemoteTxExercise {
                        depth: ex.depth,
                        contract_id: ex.contract_id,
                        contract: open_remote_from_instance(
                            node_ref.as_ref(),
                            &ex.input_instance,
                            false,
                        ),
                        choice: ex.choice,
                        consuming: ex.consuming,
                        actors: ex.actors,
                        observers: ex.observers,
                        interface_id: ex.interface_id,
                        argument: ex.argument,
                        result: ex.result,
                    },
                ))
            }
        })
        .collect();
    RemoteApplied {
        request_id: tx.request_id,
        created,
        consumed: tx.consumed,
        root_hash: (!tx.root_hash.is_empty()).then_some(tx.root_hash),
        events,
    }
}

#[cfg(test)]
mod tests {
    use super::NodeCommitter;
    use crate::service::ExecutionService;
    use canton_participant::node::{Node, STORAGE_FAULT};
    use canton_participant::state_store::{FileStore, StateStore};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    fn temp_dir(label: &str) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "oltenrs_proto_remote_{label}_{}_{}_{}",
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

    struct ToggleContractsFailStore {
        inner: Arc<FileStore>,
        fail_contracts_append: AtomicBool,
    }

    impl StateStore for ToggleContractsFailStore {
        fn read(&self, key: &str) -> Result<Option<String>, String> {
            self.inner.read(key)
        }

        fn write(&self, key: &str, text: &str) -> Result<(), String> {
            self.inner.write(key, text)
        }

        fn append(&self, key: &str, line: &str) -> Result<(), String> {
            if key == "contracts.journal" && self.fail_contracts_append.load(Ordering::SeqCst) {
                return Err("injected contracts.journal append failure".to_string());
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

    #[test]
    fn u67_r1_f3_show_remote_transactions_in_propagates_take_unshown_journal_failure() {
        let dir = temp_dir("f3_unshown_fail");
        let file_store = FileStore::new(&dir).unwrap();
        let pkg = "aa".repeat(32);
        file_store
            .write(
                "contracts.journal",
                &format!("+\t00cid-f3\tdeadbeef\t{pkg}\tM\tT\talice\talice\n"),
            )
            .unwrap();
        file_store
            .write("applied.journal", "A\t42\t00cid-f3\t\t-\t1220aa\t\n")
            .unwrap();

        let store = Arc::new(ToggleContractsFailStore {
            inner: file_store,
            fail_contracts_append: AtomicBool::new(false),
        });
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let config = canton_sequencer_server::new_synchronizer_with_groups("f3sync", "f3", 1);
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
        let url = format!("http://{address}");
        let node = Node::connect_with_opt_dar(
            &url,
            "f3-node",
            None,
            Some(Arc::clone(&store) as Arc<dyn StateStore>),
        )
        .expect("connect node");
        let committer = NodeCommitter::new(node, "sample-contract", Duration::from_secs(5));

        store.fail_contracts_append.store(true, Ordering::SeqCst);
        let err = committer
            .show_remote_transactions_in(Arc::new(ExecutionService::new()))
            .expect_err("show_remote_transactions_in must fail closed when take_unshown fails");
        assert!(
            err.contains("the transactions not shown yet could not be read")
                && err.contains(STORAGE_FAULT)
                && err.contains("injected contracts.journal append failure"),
            "unexpected error: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
