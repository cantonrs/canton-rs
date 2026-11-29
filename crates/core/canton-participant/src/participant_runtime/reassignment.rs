use super::{submitter_keys, unassignments, Runtime, Step};
use crate::confirmation_wire::Outcome;
use crate::reassignment_receive::{
    decide_with_phase7, effects, other_mediator, ReassignmentContext, ReassignmentLookup, Received,
    StoredReassignedContract, StoredUnassignment,
};
use crate::reassignment_wire::{reassignment_id, Kind};
use crate::root_hash_messages::Good;
use crate::sequenced_event_validation::verifies_at;
use crate::view_acs::Conflict;
use crate::view_validation::HostsOf;
use canton_proto::com::digitalasset::canton::crypto::v30::Signature;
use std::collections::BTreeSet;

impl Runtime {
    /// Answers an unassignment or assignment request (see `reassignment_receive`): decides, writes pending reassignment store entries
    /// ahead of ledger locking (`U-60-R2-F1`), locks what an approval changes, and records the request as answered before the answer is sent.
    pub(super) fn reassignment_request(
        &mut self,
        request_time: i64,
        request: &Good,
        received: &Result<Received, String>,
        step: &mut Step,
    ) -> Result<(), String> {
        if self.ledger.knows_request(request_time) {
            step.notes
                .push(format!("the request {request_time} is already answered"));
            return Ok(());
        }
        if let Some(why) = other_mediator(received, request.mediator_group) {
            step.notes.push(format!(
                "the request {request_time} is not processed: {why}"
            ));
            let (root_hash, group) = (&request.root_hash, request.mediator_group);
            return self.record_answer(request_time, root_hash, group, Vec::new(), step);
        }
        let uid = self.config.member.trim_start_matches("PAR::").to_string();
        let keys = submitter_keys(
            self.tracker.as_ref(),
            &self.config.submitter_keys,
            self.own_signing_key.as_ref().map(|key| (uid.as_str(), key)),
            received
                .as_ref()
                .ok()
                .map(|r| r.common.submitting_participant_uid.as_str()),
        );
        let physical = self.config.physical_synchronizer_id.clone();
        let verify =
            move |s: &Signature, root: &[u8]| verifies_at(&keys, s, root, &physical, request_time);
        let tracker_ref = self.tracker.as_ref();
        let hosts_of = tracker_ref.map(|tracker| move |party: &str| tracker.hosts_of(party));
        let vetted_of = tracker_ref.map(|tracker| {
            move |participant_uid: &str| {
                tracker.vetted_packages_of_participant_at(participant_uid, request_time)
            }
        });
        let lookup_entry = received
            .as_ref()
            .ok()
            .filter(|r| r.common.kind == Kind::Assignment)
            .and_then(|r| r.reassignment_id.as_deref())
            .and_then(|id| self.lookup_reassignment_entry(id));
        let reassignment_lookup = match &lookup_entry {
            Some(unassignments::ReassignmentEntry::Unassigned(u)) => ReassignmentLookup::Stored(u),
            Some(unassignments::ReassignmentEntry::Completed) => ReassignmentLookup::Completed,
            None => ReassignmentLookup::Missing,
        };
        let ctx = ReassignmentContext {
            own_uid: Some(&uid),
            engine: Some(&self.engine),
            hosts_of: hosts_of.as_ref().map(|f| f as &HostsOf),
            vetted_of: vetted_of
                .as_ref()
                .map(|f| f as &dyn Fn(&str) -> Option<BTreeSet<String>>),
            reassignment_lookup,
        };
        let decide_outcome = decide_with_phase7(
            received,
            &request.root_hash,
            &self.config.physical_synchronizer_id,
            &self.config.hosted_parties,
            &verify,
            &self.ledger,
            &ctx,
        );
        let mut decision = decide_outcome.decision;
        let decision_time = self.config.timeouts.decision_time(request_time);
        // [CANTON-NOTE: SEMANTICS] `ReassignmentProcessingSteps.scala:530-564`: run Phase 3 locking whenever Phase 7 preconditions
        // hold (`phase7_valid`), keeping `LocalAbstain` for non-reassigning participants even on activeness conflicts and applying the
        // commit set on an approving mediator verdict.
        if decide_outcome.phase7_valid {
            if let Ok(r) = received {
                self.begin_phase3_reassignment(
                    request_time,
                    decision_time,
                    r,
                    decide_outcome.is_reassigning,
                    &mut decision,
                    step,
                )?;
            }
        }
        step.notes.push(format!(
            "reassignment request {request_time}: {:?} for {:?}",
            decision.outcome, decision.confirming_parties
        ));
        let decisions = if decision.confirming_parties.is_empty()
            && !matches!(decision.outcome, Outcome::Malformed(_))
        {
            Vec::new()
        } else {
            vec![decision]
        };
        self.record_answer(
            request_time,
            &request.root_hash,
            request.mediator_group,
            decisions,
            step,
        )
    }

    /// Executes Phase 3 write-ahead persistence (`PA`/`P`) and ledger locking (`BX`/`FX`) for a `phase7_valid` reassignment.
    fn begin_phase3_reassignment(
        &mut self,
        request_time: i64,
        decision_time: i64,
        r: &Received,
        is_reassigning: bool,
        decision: &mut crate::view_decision::Decision,
        step: &mut Step,
    ) -> Result<(), String> {
        let (leaving, arriving, counters) = effects(r, &self.ledger);
        // [CANTON-NOTE: SEMANTICS] `AssignmentProcessingSteps.scala:644-688`, `CommitSet.scala:227-241`,
        // `AssignmentProcessingStepsTest.scala:1189-1209`: only reassigning participants record completion in the reassignment store
        // (including reassigning participants that abstained with `UnassignmentDataNotFound` in Phase 3); non-reassigning (target-only)
        // participants commit the contract to ACS without writing `PA`/`CA`/`Completed` (U-60-R2-F2).
        // [CANTON-NOTE: INVARIANT] Write-ahead ordering (U-60-R2-F1): write `PA` (or `P`) to `stored-unassignments.journal` BEFORE
        // `ledger.begin_reassignment`/`keep_refused_reassignment` (`BX`/`FX`), so a crash between journals leaves `ledger.knows_request == false`
        // and redelivery converges idempotently without skipping `PA`/`P`.
        let mut recorded_pa = false;
        let mut recorded_pu = false;
        if is_reassigning
            && r.common.kind == Kind::Assignment
            && !matches!(decision.outcome, Outcome::Malformed(_))
        {
            if let Some(rid) = &r.reassignment_id {
                self.record_pending_assignment(request_time, rid.clone())?;
                recorded_pa = true;
            }
        }
        if is_reassigning
            && r.common.kind == Kind::Unassignment
            && matches!(decision.outcome, Outcome::Approve)
        {
            if let Some(target) = &r.target {
                let (rid, stored) = build_stored_unassignment(request_time, r, target);
                self.record_pending_unassignment(request_time, rid, stored)?;
                recorded_pu = true;
            }
        }

        match &decision.outcome {
            Outcome::Approve | Outcome::Abstain(_) => {
                if let Err(conflict) = self.ledger.begin_reassignment(
                    request_time,
                    r.common.kind,
                    leaving.clone(),
                    arriving.clone(),
                    counters.clone(),
                    decision_time,
                ) {
                    if matches!(conflict, Conflict::Journal(_)) {
                        if recorded_pa {
                            let _ = self.discard_pending_assignment(request_time);
                        }
                        if recorded_pu {
                            let _ = self.discard_pending_unassignment(request_time);
                        }
                        return Err(format!("the reassignment cannot be begun: {conflict:?}"));
                    }
                    if recorded_pu {
                        self.discard_pending_unassignment(request_time)?;
                        recorded_pu = false;
                    }
                    if is_reassigning {
                        decision.outcome = Outcome::Reject(format!("{conflict:?}"));
                    }
                    step.notes.push(format!(
                        "reassignment request {request_time} activeness conflict: {conflict:?}"
                    ));
                    if let Err(c) = self.ledger.keep_refused_reassignment(
                        request_time,
                        r.common.kind,
                        leaving,
                        arriving,
                        counters,
                        decision_time,
                    ) {
                        if recorded_pa {
                            let _ = self.discard_pending_assignment(request_time);
                        }
                        return Err(format!("the reassignment cannot be kept: {c:?}"));
                    }
                }
            }
            Outcome::Reject(_) => {
                if let Err(c) = self.ledger.keep_refused_reassignment(
                    request_time,
                    r.common.kind,
                    leaving,
                    arriving,
                    counters,
                    decision_time,
                ) {
                    if recorded_pa {
                        let _ = self.discard_pending_assignment(request_time);
                    }
                    return Err(format!("the reassignment cannot be kept: {c:?}"));
                }
            }
            Outcome::Malformed(_) => {}
        }

        if recorded_pa || recorded_pu {
            self.pending_reassignment_deadlines
                .insert(request_time, decision_time);
        }
        Ok(())
    }

    /// Resolves any pending reassignment store record (`A`/`R`, `CA`/`RA`) ahead of `ledger.resolve` (U-60-R2-F1).
    ///
    /// [CANTON-NOTE: INVARIANT] Runs only when `request_id` is tracked as in-flight in `ledger` (`pending_reassignment_deadlines`),
    /// so an orphaned pre-`BX` `PA`/`P` record is never falsely finalized by a stray verdict. If a crash occurs after this journal append
    /// and before `ledger.resolve`, the cursor stays behind the verdict event; on restart, `stored-unassignments.journal` already reflects
    /// the decision while `ledger` still holds `BX`/`FX`, and verdict redelivery completes `ledger.resolve` cleanly.
    pub(super) fn resolve_pending_reassignment_before_ledger(
        &mut self,
        request_id: i64,
        approved: bool,
    ) -> Result<(), String> {
        if !self
            .pending_reassignment_deadlines
            .contains_key(&request_id)
        {
            return Ok(());
        }
        if self.pending_unassignments.contains_key(&request_id) {
            if approved {
                self.approve_pending_unassignment(request_id)?;
            } else {
                self.discard_pending_unassignment(request_id)?;
            }
        }
        if self.pending_assignments.contains_key(&request_id) {
            if approved {
                self.complete_pending_assignment(request_id)?;
            } else {
                self.discard_pending_assignment(request_id)?;
            }
        }
        self.pending_reassignment_deadlines.remove(&request_id);
        Ok(())
    }

    /// Discards pending reassignment store records (`R`/`RA`) whose decision time has passed ahead of `ledger.expire` (U-60-R2-F1).
    pub(super) fn expire_pending_reassignments_before_ledger(
        &mut self,
        now: i64,
    ) -> Result<(), String> {
        let due: Vec<i64> = self
            .pending_reassignment_deadlines
            .iter()
            .filter(|(_, decision_time)| **decision_time <= now)
            .map(|(req, _)| *req)
            .collect();
        for req in due {
            if self.pending_unassignments.contains_key(&req) {
                self.discard_pending_unassignment(req)?;
            }
            if self.pending_assignments.contains_key(&req) {
                self.discard_pending_assignment(req)?;
            }
            self.pending_reassignment_deadlines.remove(&req);
        }
        Ok(())
    }

    /// Defense-in-depth cleanup for any request expired by `ledger.expire` that was not tracked in `pending_reassignment_deadlines`.
    pub(super) fn cleanup_expired_pending_reassignments(
        &mut self,
        expired_ids: &[i64],
    ) -> Result<(), String> {
        for &expired_id in expired_ids {
            self.discard_pending_unassignment(expired_id)?;
            self.discard_pending_assignment(expired_id)?;
            self.pending_reassignment_deadlines.remove(&expired_id);
        }
        Ok(())
    }
}

fn build_stored_unassignment(
    request_time: i64,
    r: &Received,
    target: &str,
) -> (String, StoredUnassignment) {
    let source_logical = crate::multi_node::logical(&r.common.synchronizer);
    let target_logical = crate::multi_node::logical(target);
    let pairs: Vec<(&str, i64)> = r
        .contracts
        .iter()
        .map(|c| (c.contract_id.as_str(), c.counter))
        .collect();
    let rid = reassignment_id(&source_logical, &target_logical, request_time, &pairs);
    let stored = StoredUnassignment {
        target_synchronizer: target_logical,
        contracts: r
            .contracts
            .iter()
            .map(|c| StoredReassignedContract {
                contract_id: c.contract_id.clone(),
                counter: c.counter,
                source_validation_package_id: c.source_validation_package_id.clone(),
                target_validation_package_id: c.target_validation_package_id.clone(),
                instance: c.instance.clone(),
            })
            .collect(),
        stakeholders: r.common.stakeholders.iter().cloned().collect(),
        reassigning_participants: r
            .common
            .reassigning_participant_uids
            .iter()
            .cloned()
            .collect(),
        unassignment_ts: request_time,
    };
    (rid, stored)
}
