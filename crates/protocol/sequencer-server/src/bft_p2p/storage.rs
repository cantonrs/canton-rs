//! Persistence (`ord_*` PostgreSQL recovery and state-file journaling) for [`Consensus`].

use std::sync::Arc;

use super::{lock_critical, lock_or_recover, pbft_discriminator, Consensus, SignedMessage};

/// [CANTON-NOTE: WHY] How long a send waits for the `ord_*` worker to confirm the queued writes. Not an official knob: the official node's store writes
/// fail with the database (its pool times out) and the failure stops the node. Here a database that is gone keeps the worker reconnecting, so without
/// a bound the node would hang silently instead of reporting the fault (measured 2026-12-02: sv4 stopped at a block and `/readyz` stayed 200).
const ORD_WRITE_CONFIRM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

impl Consensus {
    /// Attaches a PostgreSQL `ord_*` store and loads any saved epochs, PBFT messages, batches, output markers, and leader policy state.
    pub fn persist_ord(&self, store: Arc<crate::ord_store::OrdStore>) -> Result<usize, String> {
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::Batch;
        use prost::Message as _;
        let mut nodes = self.nodes.lock().map_err(|e| e.to_string())?.clone();
        if !nodes.contains(&self.member) {
            nodes.push(self.member.clone());
        }
        let default_len = self.epoch_length_for(nodes.len());
        let recovery = store.load_recovery_state(nodes, default_len)?;
        {
            let mut bmap = self.batches.lock().map_err(|e| e.to_string())?;
            for (id, raw) in recovery.batches {
                if let Ok(batch) = Batch::decode(raw.as_slice()) {
                    bmap.insert(id, batch);
                }
            }
        }
        let mut earlier = Vec::new();
        for raw in recovery.pbft_messages {
            if let Ok(m) = SignedMessage::decode(raw.as_slice()) {
                earlier.push(m);
            }
        }
        let count = earlier.len();
        self.record_pbft_messages(&earlier, false, false)?;
        *self.replay.lock().map_err(|e| e.to_string())? = earlier;
        *self.persisted_epoch.lock().map_err(|e| e.to_string())? = recovery.latest_epoch.clone();
        if let Some(ep) = &recovery.latest_epoch {
            *self.saved_epoch_started.lock().map_err(|e| e.to_string())? = ep.epoch_number;
        }
        if let Some(ref policy) = recovery.leader_policy {
            *self.last_policy_epoch.lock().map_err(|e| e.to_string())? = policy.epoch_number;
            *self.persisted_policy.lock().map_err(|e| e.to_string())? = Some(policy.clone());
        }
        {
            let mut out = self.lock_output()?;
            if let Some(last) = &recovery.last_output_block {
                out.restored_last_output_block = Some(last.block_number);
                out.restored_last_bft_time = Some(last.bft_ts);
                out.latest_output = Some((last.epoch_number, last.block_number, last.bft_ts));
            }
            out.epoch_boundary_bft_time = recovery.epoch_boundary_bft_ts;
            if let Some((ep, alter)) = recovery.last_epoch_could_alter_topology {
                if recovery
                    .latest_epoch
                    .as_ref()
                    .is_none_or(|latest| latest.epoch_number == ep)
                {
                    out.current_epoch = Some(ep);
                    out.epoch_could_alter_topology = alter;
                }
            }
        }
        {
            let mut meta = self.lock_snapshot_meta()?;
            meta.lower_bound = recovery.lower_bound;
            if let Some(ep) = &recovery.latest_epoch {
                meta.epochs.insert(ep.epoch_number, ep.clone());
            }
            if let Some(last) = &recovery.last_output_block {
                meta.output_blocks.insert(last.block_number, last.clone());
            }
            if let Some(p) = &recovery.leader_policy {
                meta.leader_policies.insert(
                    p.epoch_number,
                    canton_bft_orderer::snapshot::RawPolicyState::from(p),
                );
            }
        }
        *self.ord_store.lock().map_err(|e| e.to_string())? = Some(store);
        Ok(count)
    }

    pub(super) fn record_pbft_messages(
        &self,
        messages: &[SignedMessage],
        write_to_db: bool,
        append_to_file: bool,
    ) -> Result<(), String> {
        use prost::Message as _;
        if write_to_db || append_to_file {
            self.check_storage()?;
        }
        let store = if write_to_db {
            lock_critical(&self.ord_store, "ord_store")?.clone()
        } else {
            None
        };
        let mut to_append = Vec::new();
        {
            let mut cache = lock_or_recover(&self.recent_pbft, "recent_pbft");
            for m in messages {
                let Some(key) = pbft_discriminator(m) else {
                    continue;
                };
                let (epoch, block, view, disc) = key;
                if cache.insert(key, m) {
                    if append_to_file {
                        to_append.push(m.clone());
                    }
                    if let Some(s) = &store {
                        s.save_pbft_in_progress(
                            block,
                            epoch,
                            view,
                            disc,
                            m.from.clone(),
                            m.encode_to_vec(),
                        );
                    }
                }
            }
            cache.enforce_cap();
        }
        if !to_append.is_empty() {
            self.append_messages_to_file(&to_append)?;
        }
        Ok(())
    }

    pub(super) fn save_batch_to_ord(
        &self,
        id: &[u8],
        epoch: i64,
        batch: &canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::Batch,
    ) -> Result<(), String> {
        use prost::Message as _;
        let encoded = batch.encode_to_vec();
        if let Some(store) = lock_critical(&self.ord_store, "ord_store")?.clone() {
            store.save_batch(id, epoch, encoded.clone());
        }
        {
            let has_file_store = lock_critical(&self.store, "store")?.is_some();
            if has_file_store {
                self.check_storage()?;
                let guard = lock_critical(&self.store, "store")?;
                if let Some((path, _, _)) = guard.as_ref() {
                    use std::io::Write as _;
                    let batches_path = path.with_extension("batches");
                    let mut file = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&batches_path)
                        .map_err(|e| {
                            self.storage_failed(format!(
                                "the batches file {}: {e}",
                                batches_path.display()
                            ))
                        })?;
                    writeln!(
                        file,
                        "{} {}",
                        crate::persistence::hex(id),
                        crate::persistence::hex(&encoded)
                    )
                    .and_then(|()| file.sync_data())
                    .map_err(|e| {
                        self.storage_failed(format!(
                            "the batches file {}: {e}",
                            batches_path.display()
                        ))
                    })?;
                }
            }
        }
        Ok(())
    }

    /// [CANTON-NOTE: PERSISTENCE] Keeps signed consensus messages in `path` (alongside `.batches`, `.output`, `.output_epoch`, and `.policy`) and puts back what an earlier run saved. A restarted
    /// node then knows both its own signed votes and peer commits/proposals so blocks already output are not re-emitted.
    pub fn persist_to(&self, path: &std::path::Path) -> Result<usize, String> {
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::Batch;
        use prost::Message as _;
        let mut earlier = Vec::new();
        if let Ok(text) = std::fs::read_to_string(path) {
            for line in text.lines() {
                if let Some(m) = crate::persistence::unhex(line.trim())
                    .and_then(|b| SignedMessage::decode(b.as_slice()).ok())
                {
                    earlier.push(m);
                }
            }
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let mut meta = super::onboarding_snapshot::SnapshotMeta::default();
        super::onboarding_snapshot::load_snapshot_meta_files(path, &mut meta)?;

        // [CANTON-NOTE: SEMANTICS] Bound `.batches` on startup by ignoring & compacting expired batches
        // older than `max(lower_bound - 500 + 1, latest_epoch - 500 + 1)` (`PruningModule.scala:186`).
        let lb_bound = meta
            .lower_bound
            .map(|(lb_ep, _)| availability_prune_bound(lb_ep))
            .unwrap_or(0);
        let latest_ep = meta.epochs.last_key_value().map(|(&e, _)| e).unwrap_or(0);
        let min_keep_epoch = lb_bound.max(availability_prune_bound(latest_ep)).max(0);
        let batches_path = path.with_extension("batches");
        if let Ok(text) = std::fs::read_to_string(&batches_path) {
            let mut kept = std::collections::BTreeMap::new();
            let mut total_parsed = 0usize;
            let mut expired_skipped = 0usize;
            for line in text.lines() {
                let Some((id_hex, batch_hex)) = line.split_once(' ') else {
                    continue;
                };
                if let (Some(id), Some(batch)) = (
                    crate::persistence::unhex(id_hex.trim()),
                    crate::persistence::unhex(batch_hex.trim())
                        .and_then(|b| Batch::decode(b.as_slice()).ok()),
                ) {
                    total_parsed += 1;
                    if batch.epoch_number < min_keep_epoch {
                        expired_skipped += 1;
                        continue;
                    }
                    kept.insert(id, batch);
                }
            }
            {
                let mut bmap = self.batches.lock().map_err(|e| e.to_string())?;
                for (id, batch) in &kept {
                    bmap.insert(id.clone(), batch.clone());
                }
            }
            if expired_skipped > 0 || total_parsed > kept.len() {
                rewrite_batches_file(&batches_path, &kept)?;
            }
        }
        let mut boundary_blocks = std::collections::BTreeMap::new();
        {
            let mut out = self.lock_output()?;
            if let Ok(text) = std::fs::read_to_string(path.with_extension("output")) {
                if let Some((block, ts)) = text
                    .trim()
                    .split_once(' ')
                    .and_then(|(b, t)| Some((b.parse::<i64>().ok()?, t.parse::<i64>().ok()?)))
                {
                    out.restored_last_output_block = Some(block);
                    out.restored_last_bft_time = Some(ts);
                    boundary_blocks.insert(block, ts);
                }
            }
            if let Ok(text) = std::fs::read_to_string(path.with_extension("output_boundary")) {
                for line in text.lines() {
                    if let Some((block, ts)) = line
                        .trim()
                        .split_once(' ')
                        .and_then(|(b, t)| Some((b.parse::<i64>().ok()?, t.parse::<i64>().ok()?)))
                    {
                        boundary_blocks.insert(block, ts);
                    }
                }
            }
            if let Ok(text) = std::fs::read_to_string(path.with_extension("output_epoch")) {
                if let Some((ep, alter)) = text
                    .trim()
                    .split_once(' ')
                    .and_then(|(e, a)| Some((e.parse::<i64>().ok()?, a.parse::<bool>().ok()?)))
                {
                    out.current_epoch = Some(ep);
                    out.epoch_could_alter_topology = alter;
                }
            }
        }
        if let Some((_, latest_ep)) = meta.epochs.last_key_value() {
            *self.persisted_epoch.lock().map_err(|e| e.to_string())? = Some(latest_ep.clone());
            *self.saved_epoch_started.lock().map_err(|e| e.to_string())? = latest_ep.epoch_number;
        }
        for (&block, &bft_ts) in &boundary_blocks {
            meta.output_blocks
                .entry(block)
                .or_insert(crate::ord_store::OrdOutputBlock {
                    epoch_number: 0,
                    block_number: block,
                    bft_ts,
                });
        }
        let policy_path = path.with_extension("policy");
        let mut loaded_policy = None;
        if let Ok(text) = std::fs::read_to_string(&policy_path) {
            loaded_policy = canton_bft_orderer::blacklist::PolicyState::from_text(&text);
        }
        if loaded_policy.is_none() {
            if let Some((&ep_num, raw)) = meta.leader_policies.last_key_value() {
                let nodes = lock_or_recover(&self.nodes, "nodes").clone();
                if !nodes.is_empty() {
                    let length = meta
                        .epochs
                        .get(&ep_num)
                        .map_or_else(|| self.epoch_length_for(nodes.len()), |e| e.epoch_length);
                    let cfg = self.sequencing_parameters().blacklist;
                    loaded_policy = Some(raw.to_policy_state(&nodes, length, cfg));
                }
            }
        }
        if let Some(p) = &loaded_policy {
            *self.last_policy_epoch.lock().map_err(|e| e.to_string())? = p.epoch_number;
            if p.start_block > 0 {
                let mut out = self.lock_output()?;
                if out.epoch_boundary_bft_time.is_none() {
                    out.epoch_boundary_bft_time = boundary_blocks
                        .get(&(p.start_block - 1))
                        .copied()
                        .or_else(|| {
                            meta.output_blocks
                                .get(&(p.start_block - 1))
                                .map(|b| b.bft_ts)
                        });
                }
            }
            meta.leader_policies
                .entry(p.epoch_number)
                .or_insert_with(|| canton_bft_orderer::snapshot::RawPolicyState::from(p));
        }
        *self.persisted_policy.lock().map_err(|e| e.to_string())? = loaded_policy;
        *self.lock_snapshot_meta()? = meta;
        *self.policy_file.lock().map_err(|e| e.to_string())? = Some(policy_path);
        let count = earlier.len();
        self.record_pbft_messages(&earlier, false, false)?;
        *self.replay.lock().map_err(|e| e.to_string())? = earlier;
        *self.store.lock().map_err(|e| e.to_string())? = Some((path.to_path_buf(), file, 0));
        self.open_epoch_files(path)?;
        Ok(count)
    }

    /// Makes what this node signed durable before it is sent: the state file is written and synced, and the `ord_*` writes queued so far (the
    /// messages received before, and these) are confirmed by the worker. On a failure nothing is sent and the node stops (see [`Self::storage_fault`]).
    ///
    /// [CANTON-NOTE: INVARIANT] Store before send (`IssSegmentModule.scala:658-716`, `PbftBlockState.scala:113-217`): a message that was sent is on
    /// disk, so a restart puts back exactly what peers saw and never signs something else for the same block (U-74 S5: write and sync errors used to
    /// be discarded, and the PostgreSQL writes were only queued when the message went out).
    pub(super) fn remember(&self, messages: &[SignedMessage]) -> Result<(), String> {
        self.check_storage()?;
        // nothing to send (most ticks): nothing to make durable, and no round trip to the database
        if messages.is_empty() {
            return Ok(());
        }
        self.append_messages_to_file(messages)?;
        self.record_pbft_messages(messages, true, false)?;
        self.confirm_ord_writes()
    }

    /// The storage failure that stopped this node, if any. It is not cleared: the operator fixes the storage and restarts the node, which puts back
    /// what is on disk (a line cut short by the failure was never sent and is skipped when read).
    pub fn storage_fault(&self) -> Option<String> {
        lock_or_recover(&self.storage_fault, "storage_fault").clone()
    }

    /// Sets the storage fault as a failed write would (for the callers that report it, e.g. `/readyz`).
    #[cfg(test)]
    pub(crate) fn inject_storage_fault_for_test(&self, what: &str) {
        let _ = self.storage_failed(what.to_string());
    }

    fn check_storage(&self) -> Result<(), String> {
        match self.storage_fault() {
            Some(fault) => Err(format!(
                "STORAGE_FAULT: consensus messages are no longer stored ({fault}); fix the storage and restart the node"
            )),
            None => Ok(()),
        }
    }

    fn storage_failed(&self, what: String) -> String {
        crate::diag::diag_eprintln!("CONSENSUS STORAGE_FAULT: {what}");
        let mut fault = lock_or_recover(&self.storage_fault, "storage_fault");
        if fault.is_none() {
            *fault = Some(what.clone());
        }
        format!("STORAGE_FAULT: {what}; fix the storage and restart the node")
    }

    /// Waits until the `ord_*` worker has applied every write queued before (they run in order) and reports its first failure since the last check.
    fn confirm_ord_writes(&self) -> Result<(), String> {
        let Some(store) = lock_critical(&self.ord_store, "ord_store")?.clone() else {
            return Ok(());
        };
        // the worker is a dedicated thread: on the multi-threaded runtime the wait moves this task's worker out of the way (`block_in_place`)
        let flushed = match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| store.flush_within(ORD_WRITE_CONFIRM_TIMEOUT))
            }
            _ => store.flush_within(ORD_WRITE_CONFIRM_TIMEOUT),
        };
        flushed.map_err(|e| self.storage_failed(format!("the ord_* database: {e}")))
    }

    fn append_messages_to_file(&self, messages: &[SignedMessage]) -> Result<(), String> {
        use prost::Message as _;
        use std::io::Write as _;
        let epoch_of = |m: &SignedMessage| -> i64 {
            canton_bft_orderer::wire::unwrap_versioned(&m.message, 30)
                .ok()
                .and_then(|inner| {
                    canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::ConsensusMessage::decode(inner.as_slice()).ok()
                })
                .and_then(|c| c.block_metadata)
                .map(|b| b.epoch_number)
                .unwrap_or(0)
        };
        let hex_of = |m: &SignedMessage| -> String {
            m.encode_to_vec()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        let mut guard = lock_critical(&self.store, "store")?;
        {
            if let Some((path, file, highest)) = guard.as_mut() {
                let mut newest = *highest;
                let mut written = Ok(());
                for m in messages {
                    newest = newest.max(epoch_of(m));
                    written = written.and_then(|()| writeln!(file, "{}", hex_of(m)));
                }
                if let Err(e) = written.and_then(|()| file.sync_data()) {
                    let at = path.display().to_string();
                    return Err(self.storage_failed(format!("the state file {at}: {e}")));
                }
                // [CANTON-NOTE: PERSISTENCE] A new epoch makes what was signed two epochs ago useless (a node never goes back to them): the file keeps the epoch before and this one
                if newest > *highest {
                    let first_time = *highest == 0;
                    *highest = newest;
                    if !first_time {
                        let keep_from = newest - 1;
                        if let Ok(text) = std::fs::read_to_string(&*path) {
                            let kept: Vec<&str> = text
                                .lines()
                                .filter(|line| {
                                    let bytes: Option<Vec<u8>> = (0..line.len() / 2)
                                        .map(|i| {
                                            u8::from_str_radix(line.get(2 * i..2 * i + 2)?, 16).ok()
                                        })
                                        .collect();
                                    bytes
                                        .and_then(|b| SignedMessage::decode(b.as_slice()).ok())
                                        .is_some_and(|m| epoch_of(&m) >= keep_from)
                                })
                                .collect();
                            let tmp = path.with_extension("tmp");
                            if std::fs::write(&tmp, kept.join("\n") + "\n").is_ok()
                                && std::fs::rename(&tmp, &*path).is_ok()
                            {
                                if let Ok(reopened) =
                                    std::fs::OpenOptions::new().append(true).open(&*path)
                                {
                                    *file = reopened;
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Removes batches whose `epoch_number < min_epoch` from memory and atomically compacts `.batches` on disk.
    pub fn prune_batches_before(&self, min_epoch: i64) -> Result<usize, String> {
        let store_guard = lock_critical(&self.store, "store")?;
        let state_path = store_guard.as_ref().map(|(p, _, _)| p.clone());
        let (pruned, kept_snapshot) = {
            let mut bmap = self.batches.lock().map_err(|e| e.to_string())?;
            let before = bmap.len();
            bmap.retain(|_, b| b.epoch_number >= min_epoch);
            let pruned = before.saturating_sub(bmap.len());
            {
                let mut quota = lock_or_recover(&self.store_quota, "store_quota");
                for ids in quota.values_mut() {
                    ids.retain(|id| bmap.contains_key(id));
                }
            }
            let snap = if state_path.is_some() {
                Some(bmap.clone())
            } else {
                None
            };
            (pruned, snap)
        };
        if let (Some(path), Some(kept)) = (state_path, kept_snapshot) {
            rewrite_batches_file(&path.with_extension("batches"), &kept)?;
        }
        Ok(pruned)
    }

    /// Returns pruning status for file/in-memory mode (`BftPruningStatusRequest`).
    pub fn file_pruning_status(&self) -> crate::ord_store::OrdPruningStatus {
        let (ep, blk, ts) = self.latest_output_info();
        let (lb_ep, lb_blk) = self
            .lock_snapshot_meta()
            .ok()
            .and_then(|m| m.lower_bound)
            .unwrap_or((0, 0));
        crate::ord_store::OrdPruningStatus {
            latest_block_epoch: ep,
            latest_block: blk,
            latest_block_ts_micros: ts,
            lower_bound_epoch: lb_ep,
            lower_bound_block: lb_blk,
        }
    }

    /// Performs Canton `PruningModule` pruning over file-backed / in-memory state (`EpochFiles`,
    /// `.batches`, and `SnapshotMeta` / `.lower_bound`), respecting `retention_micros` and
    /// `min_blocks_to_keep`.
    ///
    /// [CANTON-NOTE: SEMANTICS] Mirrors `PruningModule.scala:99-208` and `ord_store/pruning.rs::perform_prune`.
    pub fn prune_file_state(
        &self,
        retention_micros: i64,
        min_blocks_to_keep: i32,
    ) -> Result<String, String> {
        let state_path = lock_critical(&self.store, "store")?
            .as_ref()
            .map(|(p, _, _)| p.clone());
        let (prune_epoch, pruned_out_epochs, pruned_blocks, pruned_meta_epochs) = {
            let mut meta = self.lock_snapshot_meta()?;
            let Some((_, latest)) = meta.output_blocks.last_key_value() else {
                return Ok("No latest block information available to start pruning".into());
            };
            let latest_epoch = latest.epoch_number;
            let latest_block = latest.block_number;
            let latest_ts = latest.bft_ts;
            let cutoff_ts = latest_ts.saturating_sub(retention_micros);
            let min_keep_block = latest_block - i64::from(min_blocks_to_keep.max(0));

            let block1 = meta
                .output_blocks
                .values()
                .rev()
                .find(|b| b.bft_ts <= cutoff_ts)
                .map(|b| (b.epoch_number, b.block_number));
            let block2 = if min_keep_block >= 0 {
                meta.output_blocks
                    .get(&min_keep_block)
                    .map(|b| (b.epoch_number, b.block_number))
            } else {
                None
            };

            let prune_epoch = match (block1, block2) {
                (Some((ep1, _)), Some((ep2, _))) => ep1.min(ep2).min(latest_epoch),
                (Some(_), None) => {
                    return Ok(format!(
                        "Pruning can't be performed because there are not enough blocks to keep the minimum amount of blocks {min_blocks_to_keep}"
                    ));
                }
                (None, Some(_)) => {
                    return Ok(
                        "Pruning can't be performed because there are no blocks to be pruned outside the retention period"
                            .into(),
                    );
                }
                (None, None) => {
                    return Ok(format!(
                        "No pruning point found from latest block {latest_block}"
                    ));
                }
            };

            if let Some((prev, _)) = meta.lower_bound {
                if prune_epoch < prev {
                    return Err(format!(
                        "Failed to save new pruning lower bound: requested epoch {prune_epoch} < existing {prev}"
                    ));
                }
            }

            let lower_block = meta
                .output_blocks
                .values()
                .filter(|b| b.epoch_number >= prune_epoch)
                .map(|b| b.block_number)
                .min()
                .unwrap_or(0);
            let batch_cutoff = availability_prune_bound(prune_epoch);

            meta.lower_bound = Some((prune_epoch, lower_block));

            let blocks_before = meta.output_blocks.len();
            meta.output_blocks
                .retain(|_, b| b.epoch_number >= prune_epoch);
            let pruned_blocks = blocks_before.saturating_sub(meta.output_blocks.len());

            let out_epochs_before = meta.output_epochs.len();
            meta.output_epochs.retain(|&ep, _| ep >= prune_epoch);
            let pruned_out_epochs = out_epochs_before.saturating_sub(meta.output_epochs.len());

            let epochs_before = meta.epochs.len();
            meta.epochs.retain(|&ep, _| ep >= prune_epoch);
            let pruned_meta_epochs = epochs_before.saturating_sub(meta.epochs.len());

            meta.cert_completed.retain(|&ep, _| ep >= prune_epoch);
            meta.cert_pruned_below = Some(
                meta.cert_pruned_below
                    .map_or(prune_epoch, |p| p.max(prune_epoch)),
            );
            meta.leader_policies.retain(|&ep, _| ep >= batch_cutoff);

            if let Some(ref sp) = state_path {
                super::onboarding_snapshot::write_atomic_text(
                    &sp.with_extension("lower_bound"),
                    "lower_bound",
                    &format!("{prune_epoch} {lower_block}\n"),
                )?;
                super::onboarding_snapshot::rewrite_snapshot_meta_file(sp, &meta)?;
            }

            (
                prune_epoch,
                pruned_out_epochs,
                pruned_blocks,
                pruned_meta_epochs,
            )
        };

        let pruned_epoch_files = {
            let mut files = lock_or_recover(&self.epoch_files, "epoch_files");
            match files.as_mut() {
                Some(ef) => ef
                    .prune_before(prune_epoch)
                    .map_err(|e| format!("failed to prune epoch files: {e}"))?,
                None => 0,
            }
        };
        let pruned_epochs = pruned_epoch_files.max(pruned_meta_epochs);
        let batch_cutoff = availability_prune_bound(prune_epoch);
        let pruned_batches = self.prune_batches_before(batch_cutoff)?;

        Ok(format!(
            "Pruning at epoch {prune_epoch} complete. EpochStore: pruned {pruned_epochs} epochs, 0 pbft messages. OutputStore: pruned {pruned_out_epochs} epochs and {pruned_blocks} blocks. AvailabilityStore: pruned {pruned_batches} batches."
        ))
    }
}

fn availability_prune_bound(prune_epoch: i64) -> i64 {
    prune_epoch
        .saturating_sub(canton_bft_orderer::node::BATCH_VALIDITY_EPOCHS)
        .saturating_add(1)
}

fn rewrite_batches_file(
    batches_path: &std::path::Path,
    kept: &std::collections::BTreeMap<
        Vec<u8>,
        canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::Batch,
    >,
) -> Result<(), String> {
    use prost::Message as _;
    use std::io::Write as _;
    let tmp = batches_path.with_extension("batches.tmp");
    {
        let mut file =
            std::fs::File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        for (id, batch) in kept {
            let encoded = batch.encode_to_vec();
            writeln!(
                file,
                "{} {}",
                crate::persistence::hex(id),
                crate::persistence::hex(&encoded)
            )
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        }
        file.sync_data()
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
    }
    std::fs::rename(&tmp, batches_path).map_err(|e| format!("{}: {e}", batches_path.display()))
}

/// The epoch boundaries `.output_boundary` keeps (one `"{block} {bft_time_micros}"` line per epoch, the newest last).
pub(super) const OUTPUT_BOUNDARY_KEEP: usize = 64;

/// Appends the boundary of an epoch to `.output_boundary` and keeps only the newest [`OUTPUT_BOUNDARY_KEEP`] lines (written to a temporary file, then
/// renamed over it).
///
/// [CANTON-NOTE: INVARIANT] The only reader is `persist_to`, which needs the boundary just before the start block of the leader selection state in `.policy`;
/// that state is written once per epoch, so it names one of the newest boundaries. The file was append-only before (one line per epoch forever, read whole
/// at boot): a legacy file is cut to its newest lines on the first boundary written after the upgrade, and reads the same until then.
pub(super) fn append_output_boundary(
    path: &std::path::Path,
    block: i64,
    bft_time_micros: i64,
) -> std::io::Result<()> {
    let existing = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    let new_line = format!("{block} {bft_time_micros}");
    let mut lines: Vec<&str> = existing.lines().filter(|l| !l.trim().is_empty()).collect();
    lines.push(&new_line);
    let start = lines.len().saturating_sub(OUTPUT_BOUNDARY_KEEP);
    let tmp = path.with_extension("output_boundary.tmp");
    std::fs::write(&tmp, lines[start..].join("\n") + "\n")?;
    std::fs::rename(&tmp, path)
}
