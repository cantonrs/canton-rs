//! BFT onboarding snapshot metadata tracking, `SequencerSnapshotAdditionalInfo` provider,
//! `OnboardingStateForSequencerV2` bootstrap/StateTransfer wiring, and in-memory completed epoch
//! lookup across PostgreSQL (`OrdStore`), file (`.snapshot_meta`/`.lower_bound`), and memory modes (U-74 L9b).
//!
//! [CANTON-NOTE: SEMANTICS] Ported directly from Canton 3.7.2:
//! - `SequencerSnapshotAdditionalInfoProvider.scala:47-298`
//! - `BlockSequencer.scala:910-915` (raw `v30.BftSequencerSnapshotAdditionalInfo` under `"BlockSequencer"`)
//! - `BftBlockOrderer.scala:318-355, 888-911`
//! - `BootstrapDetector.scala:29-61` & `BlacklistLeaderSelectionInitializer.scala:83-101`
//! - `StateTransferBehavior.scala:324-459`

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use canton_bft_orderer::blacklist::PolicyState;
use canton_bft_orderer::snapshot::{
    BootstrapKind, NodeActiveAt, RawPolicyState, SequencerSnapshotAdditionalInfo,
    BOOTSTRAP_EPOCH_NUMBER,
};
use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30 as bft;
use prost::Message as _;

use crate::ord_store::{OrdEpoch, OrdOutputBlock, OrdOutputEpoch};
use crate::snapshot::{AdditionalInfoProvider, ImplementationSpecificInfo, SequencerSnapshotData};
use crate::synchronizer_state::{TopologyStore, BEGINNING_OF_TIME_MICROS};

use super::epoch_store::EpochLookup;
use super::state_transfer::{decode_consensus, CatchUp};
use super::{lock_critical, lock_or_recover, pbft_discriminator, Consensus, SignedMessage};

/// In-memory and file-backed mirror of historic `ord_*` epoch/block/policy metadata and in-memory
/// completed epoch certificates for state transfer and `SequencerSnapshotAdditionalInfoProvider`.
#[derive(Default)]
pub(super) struct SnapshotMeta {
    pub(super) epochs: BTreeMap<i64, OrdEpoch>,
    pub(super) output_blocks: BTreeMap<i64, OrdOutputBlock>,
    pub(super) output_epochs: BTreeMap<i64, bool>,
    pub(super) leader_policies: BTreeMap<i64, RawPolicyState>,
    pub(super) lower_bound: Option<(i64, i64)>,
    pub(super) pending_topology_ts: BTreeMap<i64, i64>,
    pub(super) cert_pending: BTreeMap<i64, BTreeMap<i64, Vec<u8>>>,
    pub(super) cert_starts: BTreeMap<i64, i64>,
    pub(super) cert_completed: BTreeMap<i64, Vec<bft::CommitCertificate>>,
    pub(super) cert_pruned_below: Option<i64>,
}

impl SnapshotMeta {
    pub(super) fn prune_historic(&mut self, retained_epochs: usize) {
        let keep = retained_epochs.max(1);
        while self.epochs.len() > keep {
            let Some((&oldest_epoch, _)) = self.epochs.first_key_value() else {
                break;
            };
            self.epochs.remove(&oldest_epoch);
            self.output_epochs.remove(&oldest_epoch);
            self.leader_policies.remove(&oldest_epoch);
        }
        if let Some((&oldest_epoch, oldest_ep)) = self.epochs.first_key_value() {
            let boundary_block = oldest_ep.start_block_number - 1;
            self.output_blocks
                .retain(|&blk, b| b.epoch_number >= oldest_epoch || blk == boundary_block);
        }
    }

    pub(super) fn record_cert_block(&mut self, epoch: i64, block: i64, certificate: Vec<u8>) {
        self.cert_pending
            .entry(epoch)
            .or_default()
            .insert(block, certificate);
        if let Some(&newest) = self.cert_pending.keys().next_back() {
            self.cert_pending
                .retain(|e, _| *e >= newest.saturating_sub(1));
        }
    }

    pub(super) fn record_cert_epoch_started(
        &mut self,
        epoch: i64,
        start_block: i64,
        retained: usize,
    ) {
        self.cert_starts.insert(epoch, start_block);
        let done: Vec<i64> = self.cert_pending.range(..epoch).map(|(e, _)| *e).collect();
        for e in done {
            let Some(blocks) = self.cert_pending.remove(&e) else {
                continue;
            };
            let expected = self
                .cert_starts
                .get(&e)
                .zip(self.cert_starts.get(&(e + 1)))
                .map(|(from, to)| (*from..*to).collect::<Vec<i64>>());
            if let Some(range) = expected {
                if range.iter().all(|b| blocks.contains_key(b)) && range.len() == blocks.len() {
                    let certs: Vec<bft::CommitCertificate> = blocks
                        .into_values()
                        .filter_map(|raw| bft::CommitCertificate::decode(raw.as_slice()).ok())
                        .collect();
                    if certs.len() == range.len() {
                        self.cert_completed.insert(e, certs);
                        self.enforce_cert_retention(retained);
                    }
                }
            }
        }
        self.cert_starts
            .retain(|e, _| *e >= epoch.saturating_sub(1));
    }

    pub(super) fn store_cert_complete(
        &mut self,
        epoch: i64,
        certificates: Vec<Vec<u8>>,
        retained: usize,
    ) {
        if self.cert_completed.contains_key(&epoch) || certificates.is_empty() {
            return;
        }
        let decoded: Vec<bft::CommitCertificate> = certificates
            .iter()
            .filter_map(|c| bft::CommitCertificate::decode(c.as_slice()).ok())
            .collect();
        if decoded.len() == certificates.len() {
            self.cert_completed.insert(epoch, decoded);
            self.enforce_cert_retention(retained);
        }
    }

    fn enforce_cert_retention(&mut self, retained: usize) {
        let keep = retained.max(1);
        while self.cert_completed.len() > keep {
            let Some(oldest) = self.cert_completed.keys().next().copied() else {
                break;
            };
            self.cert_completed.remove(&oldest);
            self.cert_pruned_below = Some(
                self.cert_pruned_below
                    .map_or(oldest + 1, |p| p.max(oldest + 1)),
            );
        }
    }

    pub(super) fn lookup_cert_epoch(&self, epoch: i64) -> EpochLookup {
        if let Some(certs) = self.cert_completed.get(&epoch) {
            return EpochLookup::Found(certs.clone());
        }
        if let Some(pruned_below) = self.cert_pruned_below {
            if epoch < pruned_below {
                return EpochLookup::Pruned;
            }
        }
        if let Some(&oldest) = self.cert_completed.keys().next() {
            if epoch < oldest {
                return EpochLookup::Pruned;
            }
        }
        EpochLookup::Unknown
    }
}

pub(super) fn write_atomic_text(path: &Path, suffix: &str, text: &str) -> Result<(), String> {
    let tmp = path.with_extension(format!("{suffix}.tmp"));
    std::fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

fn append_meta_line(state_path: &Path, line: &str) {
    use std::io::Write as _;
    let meta_path = state_path.with_extension("snapshot_meta");
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&meta_path)
    {
        Ok(mut f) => {
            if let Err(e) = writeln!(f, "{line}") {
                crate::diag::diag_eprintln!(
                    "SNAPSHOT-META could not write {}: {e}",
                    meta_path.display()
                );
            }
        }
        Err(e) => {
            crate::diag::diag_eprintln!(
                "SNAPSHOT-META could not open {}: {e}",
                meta_path.display()
            );
        }
    }
}

pub(super) fn rewrite_snapshot_meta_file(
    state_path: &Path,
    meta: &SnapshotMeta,
) -> Result<(), String> {
    let mut lines = Vec::new();
    for ep in meta.epochs.values() {
        let in_prog = i32::from(ep.in_progress);
        lines.push(format!(
            "E {} {} {} {} {}",
            ep.epoch_number, ep.start_block_number, ep.epoch_length, ep.topology_ts, in_prog
        ));
    }
    for blk in meta.output_blocks.values() {
        lines.push(format!(
            "B {} {} {}",
            blk.epoch_number, blk.block_number, blk.bft_ts
        ));
    }
    for (ep, alter) in &meta.output_epochs {
        lines.push(format!("O {ep} {}", i32::from(*alter)));
    }
    for (ep, raw) in &meta.leader_policies {
        lines.push(format!("P {ep} {}", crate::persistence::hex(&raw.encode())));
    }
    let body = if lines.is_empty() {
        String::new()
    } else {
        lines.join("\n") + "\n"
    };
    write_atomic_text(
        &state_path.with_extension("snapshot_meta"),
        "snapshot_meta",
        &body,
    )
}

pub(super) fn load_snapshot_meta_files(
    state_path: &Path,
    meta: &mut SnapshotMeta,
) -> Result<(), String> {
    let lb_path = state_path.with_extension("lower_bound");
    if let Ok(text) = std::fs::read_to_string(&lb_path) {
        if let Some((ep, blk)) = text
            .trim()
            .split_once(' ')
            .and_then(|(e, b)| Some((e.parse::<i64>().ok()?, b.parse::<i64>().ok()?)))
        {
            meta.lower_bound = Some((ep, blk));
        }
    }
    let meta_path = state_path.with_extension("snapshot_meta");
    let Ok(text) = std::fs::read_to_string(&meta_path) else {
        return Ok(());
    };
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.as_slice() {
            ["E", ep, start, len, ts, in_prog] => {
                if let (
                    Ok(epoch_number),
                    Ok(start_block_number),
                    Ok(epoch_length),
                    Ok(topology_ts),
                    Ok(ip),
                ) = (
                    ep.parse::<i64>(),
                    start.parse::<i64>(),
                    len.parse::<i64>(),
                    ts.parse::<i64>(),
                    in_prog.parse::<i32>(),
                ) {
                    meta.epochs.insert(
                        epoch_number,
                        OrdEpoch {
                            epoch_number,
                            start_block_number,
                            epoch_length,
                            topology_ts,
                            in_progress: ip != 0,
                        },
                    );
                }
            }
            ["B", ep, blk, ts] => {
                if let (Ok(epoch_number), Ok(block_number), Ok(bft_ts)) =
                    (ep.parse::<i64>(), blk.parse::<i64>(), ts.parse::<i64>())
                {
                    meta.output_blocks.insert(
                        block_number,
                        OrdOutputBlock {
                            epoch_number,
                            block_number,
                            bft_ts,
                        },
                    );
                }
            }
            ["O", ep, alter] => {
                if let (Ok(epoch_number), Ok(flag)) = (ep.parse::<i64>(), alter.parse::<i32>()) {
                    meta.output_epochs
                        .entry(epoch_number)
                        .and_modify(|v| *v |= flag != 0)
                        .or_insert(flag != 0);
                }
            }
            ["P", ep, hex_str] => {
                if let (Ok(epoch_number), Some(bytes)) =
                    (ep.parse::<i64>(), crate::persistence::unhex(hex_str))
                {
                    if let Ok(raw) = RawPolicyState::decode(&bytes) {
                        meta.leader_policies.insert(epoch_number, raw);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

impl Consensus {
    fn retained_epoch_limit(&self) -> usize {
        self.retained_epochs
            .load(std::sync::atomic::Ordering::Relaxed)
            .max(1)
    }

    fn state_file_path(&self) -> Result<Option<PathBuf>, String> {
        Ok(lock_critical(&self.store, "store")?
            .as_ref()
            .map(|(p, _, _)| p.clone()))
    }

    pub(super) fn is_onboarding_catchup(&self) -> bool {
        self.lock_catchup()
            .is_ok_and(|g| g.as_ref().is_some_and(|c| c.onboarding))
    }

    pub(super) fn record_pending_epoch_topology_ts(&self, epoch: i64, topology_ts: i64) {
        if let Ok(mut meta) = self.lock_snapshot_meta() {
            meta.pending_topology_ts.insert(epoch, topology_ts);
        }
    }

    pub(super) fn resolve_epoch_topology_ts(&self, epoch: i64) -> Result<i64, String> {
        {
            let mut meta = self.lock_snapshot_meta()?;
            if let Some(ts) = meta.pending_topology_ts.remove(&epoch) {
                return Ok(ts);
            }
            if let Some(ep) = meta.epochs.get(&epoch) {
                return Ok(ep.topology_ts);
            }
        }
        if epoch == 0 {
            return Ok(BEGINNING_OF_TIME_MICROS.saturating_add(1));
        }
        if let Some(ep) = lock_critical(&self.persisted_epoch, "persisted_epoch")?.as_ref() {
            if ep.epoch_number == epoch {
                return Ok(ep.topology_ts);
            }
        }
        Ok(self.now().1)
    }

    pub(super) fn record_epoch_started_meta(&self, epoch: OrdEpoch) -> Result<(), String> {
        let retained = self.retained_epoch_limit();
        let file_path = self.state_file_path()?;
        let mut meta = self.lock_snapshot_meta()?;
        let prev_count = meta.epochs.len();
        if epoch.epoch_number > 0 {
            if let Some(prev) = meta.epochs.get_mut(&(epoch.epoch_number - 1)) {
                prev.in_progress = false;
            }
        }
        meta.epochs.insert(epoch.epoch_number, epoch.clone());
        meta.prune_historic(retained);
        if let Some(path) = file_path {
            if prev_count >= retained || meta.epochs.len() >= retained {
                rewrite_snapshot_meta_file(&path, &meta)?;
            } else {
                if epoch.epoch_number > 0 {
                    if let Some(prev) = meta.epochs.get(&(epoch.epoch_number - 1)) {
                        append_meta_line(
                            &path,
                            &format!(
                                "E {} {} {} {} 0",
                                prev.epoch_number,
                                prev.start_block_number,
                                prev.epoch_length,
                                prev.topology_ts
                            ),
                        );
                    }
                }
                append_meta_line(
                    &path,
                    &format!(
                        "E {} {} {} {} {}",
                        epoch.epoch_number,
                        epoch.start_block_number,
                        epoch.epoch_length,
                        epoch.topology_ts,
                        i32::from(epoch.in_progress)
                    ),
                );
            }
        }
        Ok(())
    }

    pub(super) fn record_epoch_completed_meta(&self, epoch_number: i64) -> Result<(), String> {
        let file_path = self.state_file_path()?;
        let mut meta = self.lock_snapshot_meta()?;
        if let Some(ep) = meta.epochs.get_mut(&epoch_number) {
            ep.in_progress = false;
            if let Some(path) = file_path {
                append_meta_line(
                    &path,
                    &format!(
                        "E {} {} {} {} 0",
                        ep.epoch_number, ep.start_block_number, ep.epoch_length, ep.topology_ts
                    ),
                );
            }
        }
        Ok(())
    }

    pub(super) fn record_output_block_meta(
        &self,
        epoch: i64,
        block: i64,
        bft_ts: i64,
        record_epoch_alter: Option<bool>,
    ) -> Result<(), String> {
        let file_path = self.state_file_path()?;
        let mut meta = self.lock_snapshot_meta()?;
        meta.output_blocks.insert(
            block,
            OrdOutputBlock {
                epoch_number: epoch,
                block_number: block,
                bft_ts,
            },
        );
        if let Some(alter) = record_epoch_alter {
            meta.output_epochs
                .entry(epoch)
                .and_modify(|v| *v |= alter)
                .or_insert(alter);
        }
        if let Some(path) = file_path {
            append_meta_line(&path, &format!("B {epoch} {block} {bft_ts}"));
            if let Some(alter) = record_epoch_alter {
                append_meta_line(&path, &format!("O {epoch} {}", i32::from(alter)));
            }
        }
        Ok(())
    }

    pub(super) fn record_leader_policy_meta(&self, policy: &PolicyState) -> Result<(), String> {
        let raw = RawPolicyState::from(policy);
        let retained = self.retained_epoch_limit();
        let file_path = self.state_file_path()?;
        let mut meta = self.lock_snapshot_meta()?;
        meta.leader_policies
            .insert(policy.epoch_number, raw.clone());
        while meta.leader_policies.len() > retained {
            let Some(oldest) = meta.leader_policies.keys().next().copied() else {
                break;
            };
            meta.leader_policies.remove(&oldest);
        }
        if let Some(path) = file_path {
            append_meta_line(
                &path,
                &format!(
                    "P {} {}",
                    policy.epoch_number,
                    crate::persistence::hex(&raw.encode())
                ),
            );
        }
        Ok(())
    }

    fn save_onboarded_lower_bound(&self, epoch: i64, block: i64) -> Result<(), String> {
        if let Some(store) = lock_critical(&self.ord_store, "ord_store")?.clone() {
            store.save_onboarded_lower_bound(epoch, block)?;
        }
        if let Some(path) = self.state_file_path()? {
            let lb_path = path.with_extension("lower_bound");
            if let Ok(existing_text) = std::fs::read_to_string(&lb_path) {
                if let Some((e, b)) = existing_text
                    .trim()
                    .split_once(' ')
                    .and_then(|(e, b)| Some((e.parse::<i64>().ok()?, b.parse::<i64>().ok()?)))
                {
                    if (e, b) != (epoch, block) {
                        return Err(format!(
                            "The initial lower bound for this node has already been set to ({e}, {b}), so cannot set it to ({epoch}, {block})"
                        ));
                    }
                }
            }
            write_atomic_text(&lb_path, "lower_bound", &format!("{epoch} {block}\n"))?;
        }
        let mut meta = self.lock_snapshot_meta()?;
        if let Some((e, b)) = meta.lower_bound {
            if (e, b) != (epoch, block) {
                return Err(format!(
                    "The initial lower bound for this node has already been set to ({e}, {b}), so cannot set it to ({epoch}, {block})"
                ));
            }
        }
        meta.lower_bound = Some((epoch, block));
        Ok(())
    }

    fn insert_output_block_if_missing(
        &self,
        epoch: i64,
        block: i64,
        bft_ts: i64,
    ) -> Result<(), String> {
        if let Some(store) = lock_critical(&self.ord_store, "ord_store")?.clone() {
            store.insert_output_block_if_missing(epoch, block, bft_ts)?;
        }
        let file_path = self.state_file_path()?;
        if let Some(path) = &file_path {
            super::storage::append_output_boundary(
                &path.with_extension("output_boundary"),
                block,
                bft_ts,
            )
            .map_err(|e| format!("failed to persist onboarding boundary block {block}: {e}"))?;
        }
        let mut meta = self.lock_snapshot_meta()?;
        meta.output_blocks.entry(block).or_insert_with(|| {
            if let Some(path) = &file_path {
                append_meta_line(path, &format!("B {epoch} {block} {bft_ts}"));
            }
            OrdOutputBlock {
                epoch_number: epoch,
                block_number: block,
                bft_ts,
            }
        });
        Ok(())
    }

    fn query_epoch_info(&self, epoch: i64) -> Result<Option<OrdEpoch>, String> {
        if let Some(store) = lock_critical(&self.ord_store, "ord_store")?.clone() {
            return store.load_epoch_info(epoch);
        }
        Ok(self.lock_snapshot_meta()?.epochs.get(&epoch).cloned())
    }

    fn query_output_block_at_or_before(&self, ts: i64) -> Result<Option<OrdOutputBlock>, String> {
        if let Some(store) = lock_critical(&self.ord_store, "ord_store")?.clone() {
            return store.get_output_block_at_or_before(ts);
        }
        let meta = self.lock_snapshot_meta()?;
        Ok(meta
            .output_blocks
            .values()
            .filter(|b| b.bft_ts <= ts)
            .max_by_key(|b| (b.bft_ts, b.block_number))
            .cloned())
    }

    fn query_first_output_block_in_epoch(
        &self,
        epoch: i64,
    ) -> Result<Option<OrdOutputBlock>, String> {
        if let Some(store) = lock_critical(&self.ord_store, "ord_store")?.clone() {
            return store.get_first_output_block_in_epoch(epoch);
        }
        let meta = self.lock_snapshot_meta()?;
        Ok(meta
            .output_blocks
            .values()
            .filter(|b| b.epoch_number == epoch)
            .min_by_key(|b| b.block_number)
            .cloned())
    }

    fn query_last_output_block_in_epoch(
        &self,
        epoch: i64,
    ) -> Result<Option<OrdOutputBlock>, String> {
        if let Some(store) = lock_critical(&self.ord_store, "ord_store")?.clone() {
            return store.get_last_output_block_in_epoch(epoch);
        }
        let meta = self.lock_snapshot_meta()?;
        Ok(meta
            .output_blocks
            .values()
            .filter(|b| b.epoch_number == epoch)
            .max_by_key(|b| b.block_number)
            .cloned())
    }

    fn query_output_epoch(&self, epoch: i64) -> Result<Option<OrdOutputEpoch>, String> {
        if let Some(store) = lock_critical(&self.ord_store, "ord_store")?.clone() {
            return store.get_output_epoch(epoch);
        }
        let meta = self.lock_snapshot_meta()?;
        Ok(meta
            .output_epochs
            .get(&epoch)
            .map(|&could_alter_ordering_topology| OrdOutputEpoch {
                epoch_number: epoch,
                could_alter_ordering_topology,
            }))
    }

    fn query_leader_policy_for_epoch(&self, epoch: i64) -> Result<Option<RawPolicyState>, String> {
        if let Some(store) = lock_critical(&self.ord_store, "ord_store")?.clone() {
            return store.get_leader_policy_for_epoch(epoch);
        }
        Ok(self
            .lock_snapshot_meta()?
            .leader_policies
            .get(&epoch)
            .cloned())
    }

    fn latest_completed_epoch_persisted(&self) -> Result<i64, String> {
        if let Some(store) = lock_critical(&self.ord_store, "ord_store")?.clone() {
            if let Some(ep) = store.latest_completed_epoch()? {
                return Ok(ep);
            }
            return Ok(BOOTSTRAP_EPOCH_NUMBER);
        }
        {
            let meta = self.lock_snapshot_meta()?;
            if let Some(ep) = meta
                .epochs
                .values()
                .filter(|e| !e.in_progress)
                .map(|e| e.epoch_number)
                .max()
            {
                return Ok(ep);
            }
        }
        if let Some(ep) = lock_critical(&self.persisted_epoch, "persisted_epoch")?.as_ref() {
            if !ep.in_progress {
                return Ok(ep.epoch_number);
            }
            return Ok(BOOTSTRAP_EPOCH_NUMBER);
        }
        {
            let meta = self.lock_snapshot_meta()?;
            if let Some(ep) = meta
                .epochs
                .values()
                .filter(|e| !e.in_progress)
                .map(|e| e.epoch_number)
                .max()
            {
                return Ok(ep);
            }
            if !meta.epochs.is_empty() {
                return Ok(BOOTSTRAP_EPOCH_NUMBER);
            }
        }
        if let Some(p) = lock_critical(&self.persisted_policy, "persisted_policy")?.as_ref() {
            if p.epoch_number > 0 {
                return Ok(p.epoch_number - 1);
            }
        }
        Ok(BOOTSTRAP_EPOCH_NUMBER)
    }

    fn current_epoch_topology_ts(&self) -> Result<Option<i64>, String> {
        if let Some(ep) = lock_critical(&self.node, "node")?
            .as_ref()
            .map(|n| n.epoch_number())
        {
            if let Some(info) = self.query_epoch_info(ep)? {
                return Ok(Some(info.topology_ts));
            }
        }
        if let Some(c) = self.lock_catchup()?.as_ref() {
            if c.onboarding {
                return Ok(Some(c.topology_ts));
            }
        }
        if let Some(ep) = lock_critical(&self.persisted_epoch, "persisted_epoch")?.as_ref() {
            return Ok(Some(ep.topology_ts));
        }
        Ok(self
            .lock_snapshot_meta()?
            .epochs
            .last_key_value()
            .map(|(_, ep)| ep.topology_ts))
    }

    /// Computes Canton `BlockSequencer` `ImplementationSpecificInfo` (`BftSequencerSnapshotAdditionalInfo`)
    /// at `snapshot_ts` from historic epoch/block/leader-policy metadata and `TopologyStore`
    /// (`SequencerSnapshotAdditionalInfoProvider.scala:47-298`, `BlockSequencer.scala:910-915`).
    pub fn sequencer_snapshot_additional_info(
        &self,
        snapshot_ts: i64,
        store: &TopologyStore,
    ) -> Result<ImplementationSpecificInfo, String> {
        let snapshot_activation = snapshot_ts.saturating_add(1);
        let query_activation_ts = self
            .current_epoch_topology_ts()?
            .map_or(snapshot_activation, |epoch_ts| {
                epoch_ts.max(snapshot_activation)
            });
        let nodes_first_known = store
            .sequencers_first_known_at(query_activation_ts)
            .ok_or_else(|| {
                format!(
                    "Failed to retrieve sequencers first known info for snapshot at {snapshot_ts}"
                )
            })?;

        let mut node_active_at = BTreeMap::new();
        for (node_id, first_known_ts) in nodes_first_known {
            if first_known_ts > snapshot_activation {
                continue;
            }
            let active_at_block = self.query_output_block_at_or_before(first_known_ts)?;
            let active_at = match active_at_block.map(|b| b.epoch_number) {
                Some(epoch) => {
                    let epoch_info = self.query_epoch_info(epoch)?;
                    let epoch_meta = self.query_output_epoch(epoch)?;
                    let first_block = self.query_first_output_block_in_epoch(epoch)?;
                    let (last_block_prev, prev_epoch_info) = if epoch > 0 {
                        (
                            self.query_last_output_block_in_epoch(epoch - 1)?,
                            self.query_epoch_info(epoch - 1)?,
                        )
                    } else {
                        (None, None)
                    };
                    let leader_policy = self.query_leader_policy_for_epoch(epoch)?;
                    NodeActiveAt {
                        timestamp: first_known_ts,
                        start_epoch_number: epoch_info.as_ref().map(|e| e.epoch_number),
                        first_block_number_in_start_epoch: first_block.map(|b| b.block_number),
                        start_epoch_topology_query_timestamp: epoch_info
                            .as_ref()
                            .map(|e| e.topology_ts),
                        start_epoch_could_alter_ordering_topology: epoch_meta
                            .map(|m| m.could_alter_ordering_topology),
                        previous_bft_time: last_block_prev.map(|b| b.bft_ts),
                        previous_epoch_topology_query_timestamp: prev_epoch_info
                            .map(|e| e.topology_ts),
                        leader_selection_policy_state: leader_policy,
                    }
                }
                None => NodeActiveAt {
                    timestamp: first_known_ts,
                    start_epoch_number: None,
                    first_block_number_in_start_epoch: None,
                    start_epoch_topology_query_timestamp: None,
                    start_epoch_could_alter_ordering_topology: None,
                    previous_bft_time: None,
                    previous_epoch_topology_query_timestamp: None,
                    leader_selection_policy_state: None,
                },
            };
            node_active_at.insert(node_id, active_at);
        }

        let additional = SequencerSnapshotAdditionalInfo { node_active_at };
        Ok(ImplementationSpecificInfo {
            implementation_name: "BlockSequencer".to_string(),
            info: additional.to_bytes(),
        })
    }

    /// Builds an [`AdditionalInfoProvider`] callback backed by `self` and `store` for `AdminService`.
    pub fn additional_info_provider(
        self: &Arc<Self>,
        store: Arc<TopologyStore>,
    ) -> AdditionalInfoProvider {
        let consensus = Arc::clone(self);
        Arc::new(move |snapshot_ts: i64| {
            let consensus = Arc::clone(&consensus);
            let store = Arc::clone(&store);
            Box::pin(async move {
                let info = tokio::task::spawn_blocking(move || {
                    consensus.sequencer_snapshot_additional_info(snapshot_ts, &store)
                })
                .await
                .map_err(|e| format!("additional info provider task panicked: {e}"))??;
                Ok(Some(info))
            })
        })
    }

    /// Validates `snap.additional`, detects onboarding vs regular startup via [`detect_bootstrap`],
    /// persists onboarding lower bound + boundary block, and enters onboarding `CatchUp` when
    /// `BootstrapKind::Onboarding` is selected (`BootstrapDetector.scala`, `BftBlockOrderer.scala`).
    pub fn apply_onboarding_snapshot(
        &self,
        store: &TopologyStore,
        snap: &SequencerSnapshotData,
    ) -> Result<BootstrapKind, String> {
        let Some(additional) = &snap.additional else {
            return Err("SequencerSnapshot missing BlockSequencer additional info".to_string());
        };
        if additional.implementation_name != "BlockSequencer" {
            return Err(format!(
                "unsupported SequencerSnapshot implementation_name '{}' (expected 'BlockSequencer')",
                additional.implementation_name
            ));
        }
        let info = SequencerSnapshotAdditionalInfo::from_bytes(&additional.info)?;
        let latest_completed = self.latest_completed_epoch_persisted()?;

        if !canton_bft_orderer::snapshot::is_bootstrap_epoch(latest_completed) {
            let current_nodes = lock_or_recover(&self.nodes, "nodes").clone();
            let epoch_len = self.epoch_length_for(current_nodes.len().max(1));
            return canton_bft_orderer::snapshot::detect_bootstrap(
                &self.member,
                &current_nodes,
                epoch_len,
                latest_completed,
                Some(&info),
            );
        }

        let active_at = info.node_active_at.get(&self.member).ok_or_else(|| {
            format!(
                "New node {} not found in sequencer snapshot additional info",
                self.member
            )
        })?;
        let query_ts = active_at
            .start_epoch_topology_query_timestamp
            .ok_or_else(|| {
                "No starting epoch's topology query timestamp found for new node onboarding"
                    .to_string()
            })?;

        let (_, active_uids) = store.sequencer_group_at(query_ts).ok_or_else(|| {
            format!(
                "no active sequencer group in TopologyStore at start_epoch topology timestamp {query_ts}"
            )
        })?;
        let mut start_nodes: Vec<String> = active_uids
            .into_iter()
            .map(|uid| format!("SEQ::{uid}"))
            .collect();
        start_nodes.sort();
        start_nodes.dedup();
        if start_nodes.is_empty() {
            return Err(format!(
                "empty sequencer group in TopologyStore at start_epoch topology timestamp {query_ts}"
            ));
        }

        let params_payload = store.sequencing_parameters_at(query_ts);
        let (params, _) =
            canton_bft_orderer::sequencing_parameters::SequencingParameters::from_topology(
                params_payload.as_deref(),
            );
        let start_epoch_length = self
            .epoch_length
            .unwrap_or_else(|| params.epoch_length(start_nodes.len().max(1)));

        let kind = canton_bft_orderer::snapshot::detect_bootstrap(
            &self.member,
            &start_nodes,
            start_epoch_length,
            latest_completed,
            Some(&info),
        )?;

        let BootstrapKind::Onboarding {
            start_epoch,
            first_block,
            start_epoch_length,
            start_epoch_topology_query_timestamp,
            previous_bft_time,
            start_epoch_could_alter_ordering_topology,
            ..
        } = &kind
        else {
            return Ok(kind);
        };

        let policy = canton_bft_orderer::snapshot::onboarding_policy_state(
            &self.member,
            &info,
            &start_nodes,
            *start_epoch_length,
            params.blacklist,
        )?;
        if policy.epoch_number != *start_epoch {
            return Err(format!(
                "onboarding policy state epoch {} does not match start_epoch {}",
                policy.epoch_number, start_epoch
            ));
        }
        if policy.start_block != *first_block {
            return Err(format!(
                "onboarding policy state start_block {} does not match first_block {}",
                policy.start_block, first_block
            ));
        }

        // Populate missing sequencer keys from the onboarding TopologyStore so certificate verification succeeds.
        for reg in store.registered_members() {
            if reg.member.starts_with("SEQ::") && self.registry.get(&reg.member).is_none() {
                self.registry.insert(reg);
            }
        }

        self.save_onboarded_lower_bound(*start_epoch, *first_block)?;
        if *first_block > 0 {
            if let Some(prev_bft) = *previous_bft_time {
                self.insert_output_block_if_missing(*start_epoch - 1, *first_block - 1, prev_bft)?;
            }
        }

        *lock_or_recover(&self.sequencing_params, "sequencing_params") = params;
        *lock_or_recover(&self.nodes, "nodes") = start_nodes.clone();

        if let Some(ord) = lock_critical(&self.ord_store, "ord_store")?.clone() {
            ord.start_epoch(OrdEpoch {
                epoch_number: *start_epoch,
                start_block_number: *first_block,
                epoch_length: *start_epoch_length,
                topology_ts: *start_epoch_topology_query_timestamp,
                in_progress: true,
            });
            if *start_epoch_could_alter_ordering_topology {
                ord.save_output_epoch(*start_epoch, true);
            }
        }
        self.record_epoch_started_meta(OrdEpoch {
            epoch_number: *start_epoch,
            start_block_number: *first_block,
            epoch_length: *start_epoch_length,
            topology_ts: *start_epoch_topology_query_timestamp,
            in_progress: true,
        })?;
        self.record_leader_policy_meta(&policy)?;
        if *start_epoch_could_alter_ordering_topology {
            if let Some(path) = self.state_file_path()? {
                append_meta_line(&path, &format!("O {} 1", start_epoch));
            }
            self.lock_snapshot_meta()?
                .output_epochs
                .insert(*start_epoch, true);
        }
        self.save_policy(&policy)?;

        let snap_last_block = i64::try_from(snap.last_block_height).map_err(|_| {
            format!(
                "onboarding snapshot last_block_height {} exceeds i64::MAX",
                snap.last_block_height
            )
        })?;
        {
            let mut out = self.lock_output()?;
            out.current_epoch = Some(*start_epoch);
            out.epoch_could_alter_topology = *start_epoch_could_alter_ordering_topology;
            out.pending_next_epoch_topology = false;
            out.restored_last_output_block = Some(snap_last_block);
            out.restored_last_bft_time = Some(snap.latest_timestamp);
        }

        let boundary_is_before_block_zero = *first_block == 0 && previous_bft_time.is_none();
        *self.lock_catchup()? = Some(CatchUp::new_onboarding(
            policy,
            *start_epoch,
            *first_block,
            *start_epoch_topology_query_timestamp,
            *previous_bft_time,
            boundary_is_before_block_zero,
            Some(snap_last_block),
        ));
        self.request_epoch()?;
        Ok(kind)
    }

    pub(super) fn persist_transferred_epoch(
        &self,
        epoch: i64,
        start_block: i64,
        epoch_length: i64,
        topology_ts: i64,
        policy: &PolicyState,
    ) -> Result<(), String> {
        if let Some(ord) = lock_critical(&self.ord_store, "ord_store")?.clone() {
            ord.start_epoch(OrdEpoch {
                epoch_number: epoch,
                start_block_number: start_block,
                epoch_length,
                topology_ts,
                in_progress: true,
            });
            ord.save_leader_policy(policy);
            ord.complete_epoch(epoch);
        }
        self.record_epoch_started_meta(OrdEpoch {
            epoch_number: epoch,
            start_block_number: start_block,
            epoch_length,
            topology_ts,
            in_progress: false,
        })?;
        self.record_epoch_completed_meta(epoch)?;
        self.save_policy(policy)?;
        Ok(())
    }

    /// Advances an onboarding `CatchUp` from completed `done_epoch` to `done_epoch + 1` once output
    /// delivery has processed `done_epoch`'s blocks and updated `TopologyStore`.
    pub(super) fn advance_onboarding_catchup_epoch(
        &self,
        done_epoch: i64,
        done_length: i64,
        all_blocks: Vec<(i64, i64)>,
        fallback_last_block_time: i64,
        fallback_last_block_requests: usize,
    ) -> Result<bool, String> {
        let mut next_activation = {
            let mut pending = lock_or_recover(&self.pending_epoch_start, "pending_epoch_start");
            match *pending {
                Some((ep, act)) if ep == done_epoch => {
                    *pending = None;
                    act
                }
                _ => canton_bft_orderer::bft_time::epoch_end_bft_time(
                    fallback_last_block_time,
                    fallback_last_block_requests,
                )
                .saturating_add(1),
            }
        };

        let source =
            lock_or_recover(&self.sequencer_group_source, "sequencer_group_source").clone();
        let (next_nodes, next_length, next_params) = if let Some(source) = source {
            // Check whether output stage still waits for a missing batch of `done_epoch`.
            let waiting_for_epoch = self
                .lock_output()?
                .waiting
                .iter()
                .any(|(ep, ..)| *ep <= done_epoch);
            if waiting_for_epoch {
                let mut guard = self.lock_catchup()?;
                if let Some(c) = guard.as_mut() {
                    c.awaiting_output_topology = Some((
                        done_epoch,
                        done_length,
                        all_blocks,
                        fallback_last_block_time,
                        fallback_last_block_requests,
                    ));
                }
                return Ok(false);
            }
            if let Some((_, b_time)) = self
                .lock_output()?
                .latest_output
                .filter(|(ep, _, _)| *ep == done_epoch)
                .map(|(_, b, t)| (b, t))
            {
                next_activation = next_activation.max(b_time.saturating_add(1));
            }
            let at = source(next_activation);
            let params = self.adopt_sequencing_parameters(at.sequencing_parameters.as_deref());
            let mut nodes = at.sequencers.filter(|n| !n.is_empty()).unwrap_or_default();
            nodes.sort();
            nodes.dedup();
            (nodes, None, params)
        } else {
            let mut nodes = lock_or_recover(&self.nodes, "nodes").clone();
            nodes.sort();
            nodes.dedup();
            let params = self.sequencing_parameters();
            (nodes, None, params)
        };

        let next_epoch_to_request = {
            let mut guard = self.lock_catchup()?;
            let Some(c) = guard.as_mut() else {
                return Ok(false);
            };
            if c.policy.epoch_number != done_epoch {
                return Ok(false);
            }
            let resolved_nodes = if next_nodes.is_empty() {
                c.policy.nodes.clone()
            } else {
                next_nodes
            };
            let resolved_len =
                next_length.unwrap_or_else(|| self.epoch_length_for(resolved_nodes.len().max(1)));
            c.policy =
                c.policy
                    .after_blocks_with(&resolved_nodes, &all_blocks, next_params.blacklist);
            c.policy.epoch_length = resolved_len;
            c.start_block += done_length;
            c.policy.start_block = c.start_block;
            c.topology_ts = next_activation;
            c.collected.clear();
            c.voters.clear();
            c.empty_from.clear();
            c.settling_epoch = None;
            c.awaiting_output_topology = None;
            *lock_or_recover(&self.nodes, "nodes") = resolved_nodes;
            c.policy.epoch_number
        };

        let mut pending = lock_critical(&self.pending, "pending")?;
        pending.retain(|m| pbft_discriminator(m).is_some_and(|(e, ..)| e >= next_epoch_to_request));
        drop(pending);

        crate::diag::diag_eprintln!(
            "CONSENSUS onboarding state transfer: epoch {done_epoch} complete, advancing to epoch {next_epoch_to_request}"
        );
        Ok(true)
    }

    pub(super) fn try_resume_onboarding_after_batch(&self) -> Result<(), String> {
        let pending_info = {
            let guard = self.lock_catchup()?;
            guard
                .as_ref()
                .and_then(|c| c.awaiting_output_topology.clone())
        };
        let Some((done_epoch, done_length, all_blocks, fallback_time, fallback_reqs)) =
            pending_info
        else {
            return Ok(());
        };
        if self.advance_onboarding_catchup_epoch(
            done_epoch,
            done_length,
            all_blocks,
            fallback_time,
            fallback_reqs,
        )? {
            self.request_epoch()?;
        }
        Ok(())
    }

    /// Completes onboarding `CatchUp` when `c.policy.epoch_number >= c.target_epoch`,
    /// `c.policy.nodes` contains `self.member`, and a weak quorum of peers answered empty.
    pub(super) fn complete_onboarding_catchup(&self, mut c: CatchUp) -> Result<(), String> {
        let join_epoch = c.policy.epoch_number;
        let join_start_block = c.start_block;
        let join_length = c.policy.epoch_length;
        let join_topology_ts = c.topology_ts;
        let join_nodes = c.policy.nodes.clone();
        c.policy.start_block = join_start_block;

        *lock_or_recover(&self.nodes, "nodes") = join_nodes.clone();
        self.record_pending_epoch_topology_ts(join_epoch, join_topology_ts);

        let (ms, micros) = self.now();
        let (out, events, regressed) = {
            let mut guard = lock_critical(&self.node, "node")?;
            let mut node = self.build_node(
                &join_nodes,
                canton_bft_orderer::topology::EpochInfo {
                    number: join_epoch,
                    start_block_number: join_start_block,
                    length: join_length,
                },
                Some(c.policy.clone()),
                c.last_epoch_commits,
                c.last_epoch_bft_time,
                ms,
            );
            let pending_before = std::mem::take(&mut *lock_critical(&self.pending, "pending")?);
            let mut out = Vec::new();
            for old in pending_before {
                if pbft_discriminator(&old).is_some_and(|(e, ..)| e >= join_epoch) {
                    out.extend(node.on_message(old, ms, micros));
                }
            }
            self.save_policy(node.policy_state())?;
            let events = node.take_events();
            let regressed = node.take_regressed_proofs();
            *guard = Some(node);
            (out, events, regressed)
        };
        crate::diag::diag_eprintln!(
            "CONSENSUS onboarding complete: started active node in epoch {join_epoch} at block {join_start_block}, length {join_length}, nodes {}",
            join_nodes.len()
        );
        self.after_events_with_regressed(events, regressed)?;
        self.broadcast(out)
    }
}

pub(super) fn extract_commits_from_cert_bytes(raw: &[u8]) -> Vec<SignedMessage> {
    bft::CommitCertificate::decode(raw)
        .map(|cert| cert.commits)
        .unwrap_or_default()
}

pub(super) fn block_number_from_cert(cert: &bft::CommitCertificate) -> Option<i64> {
    let pp = cert.pre_prepare.as_ref()?;
    let msg = decode_consensus(pp)?;
    msg.block_metadata.map(|m| m.block_number)
}

pub(super) fn max_commit_quorum_from_certs(
    certs: &[bft::CommitCertificate],
    block_number: i64,
) -> Vec<SignedMessage> {
    certs
        .iter()
        .find(|cert| block_number_from_cert(cert) == Some(block_number))
        .map(|cert| cert.commits.clone())
        .unwrap_or_default()
}
