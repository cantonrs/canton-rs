use super::{Runtime, STORED_UNASSIGNMENTS_JOURNAL};
use crate::reassignment_receive::StoredUnassignment;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

/// State of a reassignment id within a target synchronizer's partition of the participant's reassignment store (U-60 C1/C3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ReassignmentEntry {
    /// Unassignment approved on the source synchronizer targeting this synchronizer; awaiting assignment completion.
    Unassigned(StoredUnassignment),
    /// Assignment completed on this target synchronizer; any replay must be rejected with `AssignmentCompleted`.
    Completed,
}

/// The approved unassignments and completed assignments of one participant, partitioned by target logical synchronizer id (U-60 C1/C3).
///
/// [CANTON-NOTE: SEMANTICS] The official `ReassignmentStore` belongs to the participant and is partitioned per target logical synchronizer
/// (`ReassignmentCoordination.scala:294-307`, `reassignmentStoreFor(targetPsid.map(_.logical))`): every reassigning participant writes the
/// unassignment data in phase 7 of the unassignment on the source synchronizer (`UnassignmentProcessingSteps`), its validation of the
/// assignment on the target synchronizer looks it up in that target's partition (`AssignmentValidation.scala:74-105`), and phase 7 of an
/// approved assignment marks the id completed so replays are rejected with `AssignmentCompleted`.
#[derive(Debug, Clone, Default)]
pub struct SharedUnassignments(Arc<Mutex<BTreeMap<(String, String), ReassignmentEntry>>>);

impl SharedUnassignments {
    // [CANTON-NOTE: DEFENSIVE] a poisoned lock is recovered: the map holds whole entries only (one insert or remove under the lock)
    fn insert_unassigned(
        &self,
        target_logical: String,
        reassignment_id: String,
        unassignment: StoredUnassignment,
    ) {
        // [CANTON-NOTE: INVARIANT] Legacy records with empty target_synchronizer never enter the shared map (fail-closed, U-60 C1).
        if target_logical.is_empty() {
            return;
        }
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (target_logical, reassignment_id);
        // [CANTON-NOTE: INVARIANT] `Completed` dominates `Unassigned`: on restart, source and target runtimes may join `SharedUnassignments`
        // in any order, and an already-completed assignment must never revert to `Unassigned`.
        if !matches!(map.get(&key), Some(ReassignmentEntry::Completed)) {
            map.insert(key, ReassignmentEntry::Unassigned(unassignment));
        }
    }

    fn mark_completed(&self, target_logical: String, reassignment_id: String) {
        if target_logical.is_empty() {
            return;
        }
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                (target_logical, reassignment_id),
                ReassignmentEntry::Completed,
            );
    }

    fn get(&self, target_logical: &str, reassignment_id: &str) -> Option<ReassignmentEntry> {
        if target_logical.is_empty() {
            return None;
        }
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(target_logical.to_string(), reassignment_id.to_string()))
            .cloned()
    }

    fn is_completed(&self, target_logical: &str, reassignment_id: &str) -> bool {
        if target_logical.is_empty() {
            return false;
        }
        matches!(
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&(target_logical.to_string(), reassignment_id.to_string())),
            Some(ReassignmentEntry::Completed)
        )
    }

    fn remove_unassigned(&self, target_logical: &str, reassignment_id: &str) {
        if target_logical.is_empty() {
            return;
        }
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (target_logical.to_string(), reassignment_id.to_string());
        if matches!(map.get(&key), Some(ReassignmentEntry::Unassigned(_))) {
            map.remove(&key);
        }
    }
}

#[derive(Default)]
pub(super) struct RestoredReassignments {
    pub(super) pending_unassignments: BTreeMap<i64, (String, StoredUnassignment)>,
    pub(super) stored_unassignments: BTreeMap<String, StoredUnassignment>,
    pub(super) pending_assignments: BTreeMap<i64, String>,
    pub(super) completed_assignments: BTreeSet<String>,
}

impl Runtime {
    fn own_logical_synchronizer(&self) -> String {
        crate::multi_node::logical(&self.config.physical_synchronizer_id)
    }

    /// Makes this runtime one of the runtimes of a participant that share `shared`: what it holds already (kept across a restart) is put
    /// there under each entry's target logical synchronizer, and from now on every unassignment and completed assignment it witnesses is.
    pub fn share_unassignments(&mut self, shared: SharedUnassignments) {
        for (reassignment_id, unassignment) in &self.stored_unassignments {
            if !unassignment.target_synchronizer.is_empty() {
                let target_logical = crate::multi_node::logical(&unassignment.target_synchronizer);
                shared.insert_unassigned(
                    target_logical,
                    reassignment_id.clone(),
                    unassignment.clone(),
                );
            }
        }
        let own_logical = self.own_logical_synchronizer();
        for reassignment_id in &self.completed_assignments {
            shared.mark_completed(own_logical.clone(), reassignment_id.clone());
        }
        self.shared_unassignments = Some(shared);
    }

    /// Holds an approved unassignment in memory, here and in the target synchronizer's partition of the participant's shared store.
    pub(super) fn hold_unassignment(
        &mut self,
        reassignment_id: String,
        unassignment: StoredUnassignment,
    ) {
        if let Some(shared) = &self.shared_unassignments {
            if !unassignment.target_synchronizer.is_empty() {
                let target_logical = crate::multi_node::logical(&unassignment.target_synchronizer);
                shared.insert_unassigned(
                    target_logical,
                    reassignment_id.clone(),
                    unassignment.clone(),
                );
            }
        }
        self.stored_unassignments
            .insert(reassignment_id, unassignment);
    }

    /// Records an in-flight unassignment awaiting its Phase 7 verdict (write-ahead before `ledger.begin_reassignment`, U-60-R2-F1).
    /// Idempotent when the identical `(request_time, reassignment_id, stored)` entry is already pending after a pre-`BX` crash.
    pub(super) fn record_pending_unassignment(
        &mut self,
        request_time: i64,
        reassignment_id: String,
        stored: StoredUnassignment,
    ) -> Result<(), String> {
        if self
            .pending_unassignments
            .get(&request_time)
            .is_some_and(|(existing_rid, existing)| {
                *existing_rid == reassignment_id && existing == &stored
            })
        {
            return Ok(());
        }
        if let Some(store) = &self.store {
            let json = serde_json::to_string(&stored)
                .map_err(|e| format!("encode pending stored unassignment: {e}"))?;
            store.append(
                STORED_UNASSIGNMENTS_JOURNAL,
                &format!("P\t{request_time}\t{reassignment_id}\t{json}"),
            )?;
        }
        self.pending_unassignments
            .insert(request_time, (reassignment_id, stored));
        Ok(())
    }

    /// Durably approves a pending unassignment (write-ahead before `ledger.resolve`, U-60-R2-F1), mutating memory only after the journal append succeeds.
    pub(super) fn approve_pending_unassignment(&mut self, request_time: i64) -> Result<(), String> {
        if !self.pending_unassignments.contains_key(&request_time) {
            return Ok(());
        }
        if let Some(store) = &self.store {
            store.append(STORED_UNASSIGNMENTS_JOURNAL, &format!("A\t{request_time}"))?;
        }
        if let Some((reassignment_id, stored)) = self.pending_unassignments.remove(&request_time) {
            self.hold_unassignment(reassignment_id, stored);
        }
        Ok(())
    }

    /// Durably discards a pending unassignment on rejection, expiry, or Phase 3 rollback (write-ahead, mutating memory only after the journal append succeeds).
    pub(super) fn discard_pending_unassignment(&mut self, request_time: i64) -> Result<(), String> {
        if !self.pending_unassignments.contains_key(&request_time) {
            return Ok(());
        }
        if let Some(store) = &self.store {
            store.append(STORED_UNASSIGNMENTS_JOURNAL, &format!("R\t{request_time}"))?;
        }
        self.pending_unassignments.remove(&request_time);
        Ok(())
    }

    /// Records an in-flight assignment awaiting its Phase 7 verdict so approval marks it completed (U-60 C3, write-ahead before `ledger`, U-60-R2-F1).
    /// Idempotent when the same `(request_time, reassignment_id)` is already pending after a crash before `ledger.begin_reassignment`/`keep_refused_reassignment`.
    pub(super) fn record_pending_assignment(
        &mut self,
        request_time: i64,
        reassignment_id: String,
    ) -> Result<(), String> {
        if self.pending_assignments.get(&request_time) == Some(&reassignment_id) {
            return Ok(());
        }
        if let Some(store) = &self.store {
            store.append(
                STORED_UNASSIGNMENTS_JOURNAL,
                &format!("PA\t{request_time}\t{reassignment_id}"),
            )?;
        }
        self.pending_assignments
            .insert(request_time, reassignment_id);
        Ok(())
    }

    /// Marks a pending assignment completed on this target synchronizer (write-ahead before `ledger.resolve`, U-60-R2-F1), evicting the
    /// stored unassignment payload from this runtime's memory and from [`SharedUnassignments`] (target side), and persisting completion
    /// across restarts (U-60 C3).
    ///
    /// [CANTON-NOTE: LIMITATION] The source synchronizer runtime's own `stored_unassignments` map and journal retain the unassignment
    /// payload until pruning is implemented (mirroring Canton's `ReassignmentStore` retention before pruning); `Completed` dominates
    /// `Unassigned` in [`SharedUnassignments`] so a restart never resurrects a completed entry.
    pub(super) fn complete_pending_assignment(&mut self, request_time: i64) -> Result<(), String> {
        if !self.pending_assignments.contains_key(&request_time) {
            return Ok(());
        }
        if let Some(store) = &self.store {
            store.append(STORED_UNASSIGNMENTS_JOURNAL, &format!("CA\t{request_time}"))?;
        }
        if let Some(reassignment_id) = self.pending_assignments.remove(&request_time) {
            self.stored_unassignments.remove(&reassignment_id);
            self.completed_assignments.insert(reassignment_id.clone());
            if let Some(shared) = &self.shared_unassignments {
                shared.mark_completed(self.own_logical_synchronizer(), reassignment_id);
            }
        }
        Ok(())
    }

    /// Durably discards a pending assignment on rejection, expiry, or Phase 3 rollback without marking `Completed` (write-ahead, mutating
    /// memory only after the journal append succeeds).
    pub(super) fn discard_pending_assignment(&mut self, request_time: i64) -> Result<(), String> {
        if !self.pending_assignments.contains_key(&request_time) {
            return Ok(());
        }
        if let Some(store) = &self.store {
            store.append(STORED_UNASSIGNMENTS_JOURNAL, &format!("RA\t{request_time}"))?;
        }
        self.pending_assignments.remove(&request_time);
        Ok(())
    }

    /// Target-synchronizer-scoped lookup of `reassignment_id` for this runtime (U-60 C1/C3).
    pub(super) fn lookup_reassignment_entry(
        &self,
        reassignment_id: &str,
    ) -> Option<ReassignmentEntry> {
        if self.completed_assignments.contains(reassignment_id) {
            return Some(ReassignmentEntry::Completed);
        }
        let own_logical = self.own_logical_synchronizer();
        let shared_entry = self
            .shared_unassignments
            .as_ref()
            .and_then(|shared| shared.get(&own_logical, reassignment_id));
        if matches!(shared_entry, Some(ReassignmentEntry::Completed)) {
            return shared_entry;
        }
        if let Some(u) = self.stored_unassignments.get(reassignment_id) {
            if !u.target_synchronizer.is_empty()
                && crate::multi_node::logical(&u.target_synchronizer) == own_logical
            {
                return Some(ReassignmentEntry::Unassigned(u.clone()));
            }
        }
        shared_entry
    }

    /// The approved unassignment `reassignment_id` targeting this runtime's synchronizer, if present and not yet completed (U-60 C1/C3/F4).
    pub fn known_unassignment(&self, reassignment_id: &str) -> Option<StoredUnassignment> {
        match self.lookup_reassignment_entry(reassignment_id) {
            Some(ReassignmentEntry::Unassigned(u)) => Some(u),
            Some(ReassignmentEntry::Completed) | None => None,
        }
    }

    /// Returns true if `reassignment_id` has already completed assignment on this runtime's synchronizer (U-60 C3).
    pub fn is_assignment_completed(&self, reassignment_id: &str) -> bool {
        if self.completed_assignments.contains(reassignment_id) {
            return true;
        }
        let own_logical = self.own_logical_synchronizer();
        self.shared_unassignments
            .as_ref()
            .is_some_and(|shared| shared.is_completed(&own_logical, reassignment_id))
    }

    /// Records an approved unassignment (for example in unit tests or explicit transfer) so a matching assignment is cross-checked (`P-14`).
    pub fn remember_unassignment(
        &mut self,
        reassignment_id: String,
        unassignment: StoredUnassignment,
    ) -> Result<(), String> {
        if let Some(store) = &self.store {
            let line = encode_stored_unassignment_add(&reassignment_id, &unassignment)?;
            store.append(STORED_UNASSIGNMENTS_JOURNAL, &line)?;
        }
        self.hold_unassignment(reassignment_id, unassignment);
        Ok(())
    }

    /// Removes a stored approved unassignment record durably from both store and memory without clearing completed-assignment markers.
    pub fn forget_stored_unassignment(&mut self, reassignment_id: &str) -> Result<(), String> {
        let target_logical = match self.stored_unassignments.get(reassignment_id) {
            Some(u) => {
                // [CANTON-NOTE: INVARIANT] Write-ahead: append tombstone before removing from memory so an I/O failure leaves state unchanged.
                if let Some(store) = &self.store {
                    store.append(
                        STORED_UNASSIGNMENTS_JOURNAL,
                        &format!("-\t{reassignment_id}"),
                    )?;
                }
                if !u.target_synchronizer.is_empty() {
                    crate::multi_node::logical(&u.target_synchronizer)
                } else {
                    self.own_logical_synchronizer()
                }
            }
            None => self.own_logical_synchronizer(),
        };
        self.stored_unassignments.remove(reassignment_id);
        if let Some(shared) = &self.shared_unassignments {
            shared.remove_unassigned(&target_logical, reassignment_id);
        }
        Ok(())
    }

    /// Returns the stored summary of an approved unassignment held directly by this runtime (irrespective of target synchronizer).
    pub fn stored_unassignment(&self, reassignment_id: &str) -> Option<&StoredUnassignment> {
        self.stored_unassignments.get(reassignment_id)
    }
}

fn encode_stored_unassignment_add(
    reassignment_id: &str,
    unassignment: &StoredUnassignment,
) -> Result<String, String> {
    let json = serde_json::to_string(unassignment)
        .map_err(|e| format!("encode stored unassignment: {e}"))?;
    Ok(format!("+\t{reassignment_id}\t{json}"))
}

fn parse_req(req: &str, raw_line: &str) -> Result<i64, String> {
    req.parse::<i64>().map_err(|_| {
        format!("{STORED_UNASSIGNMENTS_JOURNAL}: invalid request id {req:?} in record {raw_line:?}")
    })
}

/// Loads `stored-unassignments.journal` fail-closed (U-60-R2-F3).
///
/// [CANTON-NOTE: INVARIANT] Mirrors `Ledger::open_in`: only an unterminated trailing line (missing `\n`, indicating a mid-append crash)
/// may be ignored and truncated. Every `\n`-terminated record with a parse error, wrong field count, or unrecognized tag returns `Err`
/// immediately without modifying the journal file.
pub(super) fn open_stored_unassignments(
    store: &dyn crate::state_store::StateStore,
) -> Result<RestoredReassignments, String> {
    let journal = store
        .read(STORED_UNASSIGNMENTS_JOURNAL)?
        .unwrap_or_default();
    let mut restored = RestoredReassignments::default();
    let mut complete_records = 0usize;
    let mut has_incomplete_tail = false;
    for raw_line in journal.split_inclusive('\n') {
        if !raw_line.ends_with('\n') {
            has_incomplete_tail = true;
            break;
        }
        let line = raw_line.trim_end_matches('\n');
        let line = line.strip_suffix('\r').unwrap_or(line);
        let fields: Vec<&str> = line.split('\t').collect();
        match fields.as_slice() {
            ["P", req, rid, json] => {
                let req = parse_req(req, raw_line)?;
                if rid.is_empty() {
                    return Err(format!(
                        "{STORED_UNASSIGNMENTS_JOURNAL}: empty reassignment id in P record"
                    ));
                }
                let u: StoredUnassignment = serde_json::from_str(json).map_err(|e| {
                    format!(
                        "{STORED_UNASSIGNMENTS_JOURNAL}: invalid pending unassignment JSON: {e}"
                    )
                })?;
                restored
                    .pending_unassignments
                    .insert(req, ((*rid).to_string(), u));
            }
            ["A", req] => {
                let req = parse_req(req, raw_line)?;
                if let Some((rid, u)) = restored.pending_unassignments.remove(&req) {
                    restored.stored_unassignments.insert(rid, u);
                }
            }
            ["R", req] => {
                let req = parse_req(req, raw_line)?;
                restored.pending_unassignments.remove(&req);
            }
            ["+", rid, json] => {
                if rid.is_empty() {
                    return Err(format!(
                        "{STORED_UNASSIGNMENTS_JOURNAL}: empty reassignment id in + record"
                    ));
                }
                let u: StoredUnassignment = serde_json::from_str(json).map_err(|e| {
                    format!("{STORED_UNASSIGNMENTS_JOURNAL}: invalid stored unassignment JSON: {e}")
                })?;
                restored.stored_unassignments.insert((*rid).to_string(), u);
            }
            ["-", rid] => {
                if rid.is_empty() {
                    return Err(format!(
                        "{STORED_UNASSIGNMENTS_JOURNAL}: empty reassignment id in - record"
                    ));
                }
                restored.stored_unassignments.remove(*rid);
            }
            ["PA", req, rid] => {
                let req = parse_req(req, raw_line)?;
                if rid.is_empty() {
                    return Err(format!(
                        "{STORED_UNASSIGNMENTS_JOURNAL}: empty reassignment id in PA record"
                    ));
                }
                restored.pending_assignments.insert(req, (*rid).to_string());
            }
            ["CA", req] => {
                let req = parse_req(req, raw_line)?;
                if let Some(rid) = restored.pending_assignments.remove(&req) {
                    restored.stored_unassignments.remove(&rid);
                    restored.completed_assignments.insert(rid);
                }
            }
            ["RA", req] => {
                let req = parse_req(req, raw_line)?;
                restored.pending_assignments.remove(&req);
            }
            ["C", rid] => {
                if rid.is_empty() {
                    return Err(format!(
                        "{STORED_UNASSIGNMENTS_JOURNAL}: empty reassignment id in C record"
                    ));
                }
                restored.stored_unassignments.remove(*rid);
                restored.completed_assignments.insert((*rid).to_string());
            }
            _ => {
                return Err(format!(
                    "{STORED_UNASSIGNMENTS_JOURNAL}: unrecognized or malformed record: {raw_line:?}"
                ));
            }
        }
        complete_records += 1;
    }
    let live_count = restored.pending_unassignments.len()
        + restored.stored_unassignments.len()
        + restored.pending_assignments.len()
        + restored.completed_assignments.len();
    if has_incomplete_tail || live_count < complete_records {
        let mut kept = String::new();
        for (req, (rid, u)) in &restored.pending_unassignments {
            let json = serde_json::to_string(u)
                .map_err(|e| format!("encode pending stored unassignment: {e}"))?;
            kept.push_str(&format!("P\t{req}\t{rid}\t{json}\n"));
        }
        for (rid, u) in &restored.stored_unassignments {
            let line = encode_stored_unassignment_add(rid, u)?;
            kept.push_str(&line);
            kept.push('\n');
        }
        for (req, rid) in &restored.pending_assignments {
            kept.push_str(&format!("PA\t{req}\t{rid}\n"));
        }
        for rid in &restored.completed_assignments {
            kept.push_str(&format!("C\t{rid}\n"));
        }
        store.write(STORED_UNASSIGNMENTS_JOURNAL, &kept)?;
    }
    Ok(restored)
}

/// Reconciles restored pending reassignments against `ledger.journal` on startup (U-60-R2-F1).
///
/// [CANTON-NOTE: INVARIANT] Returns the exact `decision_time` of every pending reassignment that is currently in-flight (`BX`/`FX`)
/// in `ledger.journal`, so `verdict` and `expire` write `CA`/`RA`/`A`/`R` ahead of `ledger.resolve`/`ledger.expire`. If any orphaned
/// `PA` or `P` record is already decided (`R`) in `ledger.journal` (e.g. from a legacy pre-write-ahead journal), it is reconciled
/// durably here before event processing resumes.
pub(super) fn reconcile_with_ledger_journal(
    store: &dyn crate::state_store::StateStore,
    restored: &mut RestoredReassignments,
) -> Result<BTreeMap<i64, i64>, String> {
    if restored.pending_unassignments.is_empty() && restored.pending_assignments.is_empty() {
        return Ok(BTreeMap::new());
    }
    let Some(ledger_text) = store.read("ledger.journal")? else {
        return Ok(BTreeMap::new());
    };
    let mut in_flight: BTreeMap<i64, i64> = BTreeMap::new();
    let mut decided: BTreeMap<i64, bool> = BTreeMap::new();
    for raw_line in ledger_text.split_inclusive('\n') {
        if !raw_line.ends_with('\n') {
            break;
        }
        let fields: Vec<&str> = raw_line.trim_end_matches('\n').split('\t').collect();
        match fields.as_slice() {
            ["B", req, _, _, ..] if fields.len() <= 6 => {
                if let Ok(req) = req.parse::<i64>() {
                    let dt = fields
                        .get(4)
                        .and_then(|t| t.parse::<i64>().ok())
                        .unwrap_or(i64::MAX);
                    in_flight.insert(req, dt);
                }
            }
            ["BX", req, _, _, decision_time, _, _, _, _] => {
                if let Ok(req) = req.parse::<i64>() {
                    in_flight.insert(req, decision_time.parse().unwrap_or(i64::MAX));
                }
            }
            ["F", req, _, _, decision_time, ..] if fields.len() <= 6 => {
                if let Ok(req) = req.parse::<i64>() {
                    in_flight
                        .entry(req)
                        .or_insert_with(|| decision_time.parse().unwrap_or(i64::MAX));
                }
            }
            ["FX", req, _, _, decision_time, _, _, _, _] => {
                if let Ok(req) = req.parse::<i64>() {
                    in_flight
                        .entry(req)
                        .or_insert_with(|| decision_time.parse().unwrap_or(i64::MAX));
                }
            }
            ["R", req, approved] => {
                if let Ok(req) = req.parse::<i64>() {
                    in_flight.remove(&req);
                    decided.insert(req, *approved == "1");
                }
            }
            _ => {}
        }
    }

    let decided_unassignments: Vec<(i64, bool)> = restored
        .pending_unassignments
        .keys()
        .filter_map(|req| decided.get(req).map(|&approved| (*req, approved)))
        .collect();
    for (req, approved) in decided_unassignments {
        let tag = if approved { "A" } else { "R" };
        store.append(STORED_UNASSIGNMENTS_JOURNAL, &format!("{tag}\t{req}"))?;
        if let Some((rid, u)) = restored.pending_unassignments.remove(&req) {
            if approved {
                restored.stored_unassignments.insert(rid, u);
            }
        }
    }

    let decided_assignments: Vec<(i64, bool)> = restored
        .pending_assignments
        .keys()
        .filter_map(|req| decided.get(req).map(|&approved| (*req, approved)))
        .collect();
    for (req, approved) in decided_assignments {
        let tag = if approved { "CA" } else { "RA" };
        store.append(STORED_UNASSIGNMENTS_JOURNAL, &format!("{tag}\t{req}"))?;
        if let Some(rid) = restored.pending_assignments.remove(&req) {
            if approved {
                restored.stored_unassignments.remove(&rid);
                restored.completed_assignments.insert(rid);
            }
        }
    }

    let mut deadlines = BTreeMap::new();
    for req in restored
        .pending_unassignments
        .keys()
        .chain(restored.pending_assignments.keys())
    {
        if let Some(&dt) = in_flight.get(req) {
            deadlines.insert(*req, dt);
        }
    }
    Ok(deadlines)
}

#[cfg(test)]
mod tests {
    use super::{ReassignmentEntry, SharedUnassignments};
    use crate::reassignment_receive::StoredUnassignment;

    fn sample_stored(target: &str) -> StoredUnassignment {
        StoredUnassignment {
            target_synchronizer: target.to_string(),
            contracts: Vec::new(),
            stakeholders: ["alice::1220aa".to_string()].into_iter().collect(),
            reassigning_participants: ["p1::1220aa".to_string()].into_iter().collect(),
            unassignment_ts: 100,
        }
    }

    /// U-60-R2-F6: directly verify `SharedUnassignments::insert_unassigned` preserves `Completed` dominance
    /// over `Unassigned` so mutating the dominance guard fails immediately.
    #[test]
    fn shared_unassignments_completed_dominates_insert_unassigned() {
        let shared = SharedUnassignments::default();
        let target = "syncb::1220bb";
        let rid = "rid-dominance-1";

        shared.mark_completed(target.to_string(), rid.to_string());
        shared.insert_unassigned(target.to_string(), rid.to_string(), sample_stored(target));

        assert_eq!(
            shared.get(target, rid),
            Some(ReassignmentEntry::Completed),
            "Completed must dominate subsequent insert_unassigned in SharedUnassignments"
        );
        assert!(shared.is_completed(target, rid));

        // Negative control: a different reassignment id in the same partition still stores Unassigned.
        let other_rid = "rid-dominance-2";
        shared.insert_unassigned(
            target.to_string(),
            other_rid.to_string(),
            sample_stored(target),
        );
        assert!(matches!(
            shared.get(target, other_rid),
            Some(ReassignmentEntry::Unassigned(_))
        ));
        assert!(!shared.is_completed(target, other_rid));
    }
}
