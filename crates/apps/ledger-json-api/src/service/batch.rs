//! The commands of one submission committed as one transaction (P-8): while a batch is open on a thread, each command's commit is kept
//! instead of being judged, the ids of the contracts are promised from the batch's plans, and the batch is judged once, after its last
//! command, by [`ExecutionService::finish_protocol_batch`]. A failure leaves the rollback of the submission (`v2_atomic`) to undo it all.
use super::{ApiError, Arc, ExecutionService, NewContract, ProtocolCommitter, TransactionCommit};

struct Batch {
    id: u64,
    commits: Vec<TransactionCommit>,
    /// The scan history of the commits, written once the batch is approved: `(input, update id, workflow id)`.
    history: Vec<(crate::history::HistoryInput, String, String)>,
    /// Participant-estimated X-Ray records queued while the batch waits for synchronizer verdict.
    xray: Vec<crate::observability::XRayNodeRecord>,
}

thread_local! {
    static BATCH: std::cell::RefCell<Option<Batch>> = const { std::cell::RefCell::new(None) };
    // [CANTON-NOTE: INVARIANT] Pins the synchronizer ledger timestamp from Phase 1 `lf_eval::Engine`
    // (`getTime`) through Phase 2 protocol plan allocation so Phase 3 conformance replay sees the exact same `now`.
    static COMMAND_LEDGER_TIME: std::cell::Cell<Option<i64>> = const { std::cell::Cell::new(None) };
}

/// Authoritative ledger timestamp pinned for the current command or batch on this thread, if any.
pub(crate) fn current_command_ledger_time() -> Option<i64> {
    COMMAND_LEDGER_TIME.with(|cell| cell.get())
}

/// RAII guard restoring the previous thread-local ledger timestamp when a command completes or unwinds.
pub(crate) struct LedgerTimeGuard {
    prev: Option<i64>,
}

impl Drop for LedgerTimeGuard {
    fn drop(&mut self) {
        COMMAND_LEDGER_TIME.with(|cell| cell.set(self.prev));
    }
}

/// An open batch; dropping it without [`ExecutionService::finish_protocol_batch`] abandons it.
pub(crate) struct BatchGuard {
    committer: Arc<dyn ProtocolCommitter>,
    id: u64,
    finished: bool,
    prev_ledger_time: Option<Option<i64>>,
}

impl Drop for BatchGuard {
    fn drop(&mut self) {
        if let Some(prev) = self.prev_ledger_time.take() {
            COMMAND_LEDGER_TIME.with(|cell| cell.set(prev));
        }
        if !self.finished {
            BATCH.with(|b| b.borrow_mut().take());
            self.committer.abort_transaction(self.id);
        }
    }
}

impl ExecutionService {
    /// Pins a single ledger timestamp across Phase 1 `Engine::set_time_micros` and Phase 2 protocol allocation.
    pub(crate) fn enter_command_ledger_time(&self) -> (i64, LedgerTimeGuard) {
        if let Some(pinned) = current_command_ledger_time() {
            return (pinned, LedgerTimeGuard { prev: Some(pinned) });
        }
        let ledger_time = self
            .committer
            .read()
            .ok()
            .and_then(|c| c.as_ref().and_then(|c| c.current_ledger_time()))
            .unwrap_or_else(crate::clock::now_micros);
        let prev = COMMAND_LEDGER_TIME.with(|cell| {
            let prev = cell.get();
            cell.set(Some(ledger_time));
            prev
        });
        (ledger_time, LedgerTimeGuard { prev })
    }

    /// Opens a batch for a submission whose commands make `roots` roots, when a committer judges them and there is more than one root.
    pub(crate) fn begin_protocol_batch(
        &self,
        roots: usize,
    ) -> Result<Option<BatchGuard>, ApiError> {
        if roots < 2 || super::is_v2_prepare_dry_run() {
            return Ok(None);
        }
        let Some(committer) = self.committer.read().ok().and_then(|c| c.clone()) else {
            return Ok(None);
        };
        let Some(id) = committer.begin_transaction(roots) else {
            return Ok(None);
        };
        let id = id?;
        let prev_ledger_time = committer.transaction_ledger_time(id).map(|batch_time| {
            COMMAND_LEDGER_TIME.with(|cell| {
                let prev = cell.get();
                cell.set(Some(batch_time));
                prev
            })
        });
        BATCH.with(|b| {
            *b.borrow_mut() = Some(Batch {
                id,
                commits: Vec::new(),
                history: Vec::new(),
                xray: Vec::new(),
            })
        });
        Ok(Some(BatchGuard {
            committer,
            id,
            finished: false,
            prev_ledger_time,
        }))
    }

    /// Judges the open batch as one transaction; on approval writes the scan history its commands kept back.
    pub(crate) fn finish_protocol_batch(&self, mut guard: BatchGuard) -> Result<(), ApiError> {
        let batch = BATCH
            .with(|b| b.borrow_mut().take())
            .ok_or_else(|| ApiError::Ledger("the batch of this submission is gone".into()))?;
        guard.finished = true;
        if let Err(err) = guard.committer.commit_transaction(batch.id, &batch.commits) {
            super::clear_protocol_update_id();
            return Err(err);
        }
        for record in batch.xray {
            self.observability.record_xray(record);
        }
        let recorder = self.recorder.read().ok().and_then(|r| r.clone());
        if let Some(recorder) = recorder {
            for (input, update_id, workflow_id) in &batch.history {
                if let Err(e) = recorder.record(input, update_id, workflow_id) {
                    crate::diag::diag_eprintln!("scan history: {update_id} not recorded: {e}");
                }
            }
        }
        Ok(())
    }
}

/// The id of a contract the engine creates: promised from the open batch's plan of the root the next commit makes, else as
/// [`ProtocolCommitter::allocate_contract_id`] gives it.
pub(super) fn allocate(
    committer: &dyn ProtocolCommitter,
    new: &NewContract<'_>,
    session: &mut Option<u64>,
) -> Option<String> {
    let open = BATCH.with(|b| b.borrow().as_ref().map(|b| (b.id, b.commits.len())));
    match open {
        Some((id, root)) => committer.allocate_in_transaction(id, root, new),
        None => committer.allocate_contract_id(new, session),
    }
}

/// Keeps `commit` in the open batch; `false` when no batch is open.
pub(super) fn keep(commit: &TransactionCommit) -> bool {
    BATCH.with(|b| match b.borrow_mut().as_mut() {
        Some(batch) => {
            batch.commits.push(commit.clone());
            true
        }
        None => false,
    })
}

/// Keeps a commit's scan history in the open batch; `false` when no batch is open.
pub(super) fn keep_history(
    input: &crate::history::HistoryInput,
    update_id: &str,
    workflow_id: &str,
) -> bool {
    BATCH.with(|b| match b.borrow_mut().as_mut() {
        Some(batch) => {
            batch.history.push((
                input.clone(),
                update_id.to_string(),
                workflow_id.to_string(),
            ));
            true
        }
        None => false,
    })
}

/// Defers an X-Ray record until the open batch receives synchronizer commit verdict; `false` when no batch is open.
pub(super) fn keep_xray(record: &crate::observability::XRayNodeRecord) -> bool {
    BATCH.with(|b| match b.borrow_mut().as_mut() {
        Some(batch) => {
            batch.xray.push(record.clone());
            true
        }
        None => false,
    })
}

#[cfg(test)]
mod tests {
    use super::{current_command_ledger_time, ExecutionService};
    use crate::service::{ApiError, ProtocolCommitter, TransactionCommit};
    use std::sync::Arc;

    struct FixedTimeCommitter {
        now: i64,
        tx_now: i64,
    }

    impl ProtocolCommitter for FixedTimeCommitter {
        fn commit(&self, _commit: &TransactionCommit) -> Result<(), ApiError> {
            Ok(())
        }

        fn begin_transaction(&self, _roots: usize) -> Option<Result<u64, ApiError>> {
            Some(Ok(7))
        }

        fn commit_transaction(
            &self,
            _transaction: u64,
            _commits: &[TransactionCommit],
        ) -> Result<(), ApiError> {
            Ok(())
        }

        fn current_ledger_time(&self) -> Option<i64> {
            Some(self.now)
        }

        fn transaction_ledger_time(&self, transaction: u64) -> Option<i64> {
            (transaction == 7).then_some(self.tx_now)
        }
    }

    #[test]
    fn enter_command_ledger_time_pins_and_restores_across_nested_and_batch_scopes() {
        assert_eq!(current_command_ledger_time(), None);
        let svc = ExecutionService::new();
        svc.set_committer(Arc::new(FixedTimeCommitter {
            now: 1_700_000_123_456,
            tx_now: 1_700_000_999_000,
        }));

        {
            let (outer, _outer_guard) = svc.enter_command_ledger_time();
            assert_eq!(outer, 1_700_000_123_456);
            assert_eq!(current_command_ledger_time(), Some(1_700_000_123_456));
            {
                let (inner, _inner_guard) = svc.enter_command_ledger_time();
                assert_eq!(inner, 1_700_000_123_456);
                assert_eq!(current_command_ledger_time(), Some(1_700_000_123_456));
            }
            assert_eq!(current_command_ledger_time(), Some(1_700_000_123_456));
        }
        assert_eq!(current_command_ledger_time(), None);

        let guard = svc
            .begin_protocol_batch(2)
            .expect("batch start")
            .expect("batch enabled");
        assert_eq!(current_command_ledger_time(), Some(1_700_000_999_000));
        let (in_batch, _in_batch_guard) = svc.enter_command_ledger_time();
        assert_eq!(in_batch, 1_700_000_999_000);
        svc.finish_protocol_batch(guard).expect("batch finish");
        assert_eq!(current_command_ledger_time(), None);
    }
}
