//! Cross-view NUCK internal consistency checking (`NextGenInternalConsistencyChecker.scala`,
//! `ContractStateMachine.scala`, `TransactionProcessingSteps.scala:902-907`).
//!
//! [CANTON-NOTE: SEMANTICS] Validates contract creation/archive ordering (`check_contract_state`) and
//! hosted-key consistency (`KeyStateMachine`) across all root-of-revealed views of a confirmation
//! request in pre-order (including rolled-back root views and subviews) without consulting ACS.

use super::{view_preorder_key, Checked, Participant};
use crate::view_conformance::KeyAction;
use crate::view_receive::RevealedView;
use crate::view_validation::is_root_of_revealed;
use std::collections::{BTreeMap, BTreeSet};

/// Cross-view NUCK internal consistency check (`TransactionProcessingSteps.scala:902-907`,
/// `ModelConformanceChecker.scala:248-250`, `NextGenInternalConsistencyChecker.scala:26-80`,
/// `ContractStateMachine.scala:250-686`, FO-F1): verifies contract creation/archive ordering and
/// hosted-key consistency across ALL root-of-revealed views of one request in pre-order, including
/// rolled-back root views.
pub(super) fn check_internal_consistency(
    participant: &Participant,
    checked: &[Checked],
    revealed: &[RevealedView],
) -> Result<(), String> {
    let mut roots: Vec<&Checked> = checked
        .iter()
        .filter(|c| is_root_of_revealed(c.view, revealed))
        .collect();
    roots.sort_by_cached_key(|c| view_preorder_key(&c.view.position));
    if roots.is_empty() {
        return Ok(());
    }
    check_contract_state(&roots, revealed)?;
    let mut key_maintainers: BTreeMap<Vec<u8>, BTreeSet<String>> = BTreeMap::new();
    for root in &roots {
        if let Some(trace) = &root.key_trace {
            for (hash, maintainers) in &trace.maintainers {
                match key_maintainers.get(hash) {
                    Some(prev) if prev != maintainers => {
                        return Err(format!(
                            "InconsistentKeyMaintainers: key {} has conflicting maintainers {prev:?} vs {maintainers:?}",
                            hex::encode(hash)
                        ));
                    }
                    None => {
                        key_maintainers.insert(hash.clone(), maintainers.clone());
                    }
                    _ => {}
                }
            }
        }
    }
    let is_hosted_here = |party: &str| {
        participant.hosted_parties.iter().any(|p| p == party)
            || participant.hosts_of.is_some_and(|hosts_of| {
                hosts_of(party)
                    .is_some_and(|(_, hosts)| hosts.iter().any(|(uid, _)| uid == participant.uid))
            })
    };
    let hosted_keys: BTreeSet<Vec<u8>> = key_maintainers
        .iter()
        .filter(|(_, maintainers)| maintainers.iter().any(|m| is_hosted_here(m)))
        .map(|(hash, _)| hash.clone())
        .collect();
    if hosted_keys.is_empty() {
        return Ok(());
    }
    let mut csm = KeyStateMachine::default();
    for root in &roots {
        let Some(trace) = &root.key_trace else {
            continue;
        };
        for action in &trace.actions {
            match action {
                KeyAction::Create {
                    contract_id,
                    key_hash: Some(key),
                } if hosted_keys.contains(key) => {
                    csm.visit_create(contract_id, key)?;
                }
                KeyAction::Fetch {
                    contract_id,
                    key_hash: Some(key),
                    by_key,
                } if hosted_keys.contains(key) => {
                    csm.visit_fetch(contract_id, key, *by_key)?;
                }
                KeyAction::Exercise {
                    contract_id,
                    key_hash: Some(key),
                    by_key,
                    consuming,
                } if hosted_keys.contains(key) => {
                    csm.visit_exercise(contract_id, key, *by_key, *consuming)?;
                }
                KeyAction::QueryByKey {
                    key_hash,
                    result,
                    exhaustive,
                } if hosted_keys.contains(key_hash) => {
                    csm.visit_query_by_key(key_hash, result, *exhaustive)?;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// `NextGenInternalConsistencyChecker.checkContractState` (`NextGenInternalConsistencyChecker.scala:38-56`,
/// `TransactionView.scala:260-337`): no root view (including rolled-back root views and subviews) may create
/// a contract already referenced by an earlier root view, nor reference a contract consumed by an earlier
/// root view.
///
/// [CANTON-NOTE: SEMANTICS] In Canton 3.7.2 (PV >= 35), `NextGenTransactionTreeFactory.scala:811-818,923-927`
/// and `RollbackContext.scala:33-35` forbid effectful rollbacks (`RolledBackEffect`), so every valid
/// rolled-back view or subview already carries `consumed = false` and empty `created_core` (hence
/// `TransactionView.scala:260-337` does not need a separate `!rolledBack` filter on `consumed`). On the
/// protocol path `view_decision::decide_all_envelopes` only calls `check_internal_consistency` after every
/// revealed view passes per-view model conformance (`check_one`), which rejects any malformed rolled-back
/// view/subview with creations or consumptions via `RolledBackEffect` (`view_conformance.rs:239`,
/// `exercise.rs:743`) or Fetch effect rejection (`exercise.rs:1128`). Guarding `consumed` with
/// `!is_rolled_back` here yields identical verdicts on all PV35+ requests while preserving defensive
/// rollback isolation for standalone calls.
fn check_contract_state(roots: &[&Checked], revealed: &[RevealedView]) -> Result<(), String> {
    let mut prev_referenced: BTreeSet<String> = BTreeSet::new();
    let mut prev_consumed: BTreeSet<String> = BTreeSet::new();
    for root in roots {
        let subtree = std::iter::once(root.view).chain(revealed.iter().filter(|sv| {
            sv.position.len() > root.view.position.len()
                && sv.position.ends_with(&root.view.position)
        }));
        let mut created: BTreeSet<String> = BTreeSet::new();
        let mut raw_inputs: BTreeSet<String> = BTreeSet::new();
        let mut consumed: BTreeSet<String> = BTreeSet::new();
        for v in subtree {
            let is_rolled_back =
                root.view.participant_data.rolled_back || v.participant_data.rolled_back;
            for c in &v.participant_data.created_core {
                let (cid, _) = crate::view_acs::contract_of(&c.contract)
                    .ok_or_else(|| "a created contract does not decode".to_string())?;
                if !is_rolled_back && c.consumed_in_core {
                    consumed.insert(cid.clone());
                }
                created.insert(cid);
            }
            for i in &v.participant_data.core_inputs {
                let (cid, _) = crate::view_acs::contract_of(&i.contract)
                    .ok_or_else(|| "an input contract does not decode".to_string())?;
                if !is_rolled_back && i.consumed {
                    consumed.insert(cid.clone());
                }
                raw_inputs.insert(cid);
            }
            if !is_rolled_back {
                for cid in &v.participant_data.created_in_subview_archived_in_core {
                    consumed.insert(cid.clone());
                }
            }
        }
        for cid in &created {
            if prev_referenced.contains(cid) {
                return Err(format!("UsedBeforeCreation: {cid}"));
            }
        }
        let referenced: BTreeSet<String> = created.union(&raw_inputs).cloned().collect();
        for cid in &referenced {
            if prev_consumed.contains(cid) {
                return Err(format!("UsedAfterArchive: {cid}"));
            }
        }
        prev_referenced.extend(referenced);
        prev_consumed.extend(consumed);
    }
    Ok(())
}

/// Per-key state tracked by [`KeyStateMachine`] (`ContractStateMachine.scala:226-459`).
#[derive(Debug, Default)]
struct KeyInputState {
    /// External contract IDs already observed via `QueryByKey`/`byKey`, in exact order.
    queried_by_key: Vec<String>,
    /// External contract IDs with this key observed only by ID so far.
    only_queried_by_id: BTreeSet<String>,
    /// Whether an exhaustive query has concluded the external key list (`NeedKeyProgression.Finished`).
    finished: bool,
}

/// NUCK contract-key state machine (`ContractStateMachine.scala:226-686`), validating cross-view key consistency
/// across all hosted keys of a request without reading participant ACS.
#[derive(Debug, Default)]
struct KeyStateMachine {
    local_contracts: BTreeSet<String>,
    input_contracts: BTreeSet<String>,
    consumed: BTreeSet<String>,
    /// Locally created contracts per key, newest first (`cid +: localKeys[key]`).
    local_keys: BTreeMap<Vec<u8>, Vec<String>>,
    key_inputs: BTreeMap<Vec<u8>, KeyInputState>,
}

impl KeyStateMachine {
    fn known_contract(&self, cid: &str) -> bool {
        self.local_contracts.contains(cid) || self.input_contracts.contains(cid)
    }

    fn visit_create(&mut self, cid: &str, key: &[u8]) -> Result<(), String> {
        if self.known_contract(cid) {
            return Err(format!("DuplicateContractId: {cid}"));
        }
        self.local_contracts.insert(cid.to_string());
        self.local_keys
            .entry(key.to_vec())
            .or_default()
            .insert(0, cid.to_string());
        Ok(())
    }

    fn visit_fetch_by_id(&mut self, cid: &str, key: &[u8]) -> Result<(), String> {
        if self.known_contract(cid) {
            if self.consumed.contains(cid) {
                return Err(format!("AlreadyConsumed: {cid}"));
            }
            return Ok(());
        }
        let ki = self.key_inputs.entry(key.to_vec()).or_default();
        if ki.finished {
            return Err(format!(
                "InconsistentContractKey: key {} was exhaustively queried before contract {cid} was used by id",
                hex::encode(key)
            ));
        }
        self.input_contracts.insert(cid.to_string());
        ki.only_queried_by_id.insert(cid.to_string());
        Ok(())
    }

    fn visit_query_by_key(
        &mut self,
        key: &[u8],
        result: &[String],
        exhaustive: bool,
    ) -> Result<(), String> {
        if result.is_empty() && !exhaustive {
            return Err(format!(
                "InconsistentContractKey: non-exhaustive empty query for key {}",
                hex::encode(key)
            ));
        }
        let n = if exhaustive {
            result.len() + 1
        } else {
            result.len()
        };
        let mut acc: Vec<String> = Vec::with_capacity(n);
        if let Some(locals) = self.local_keys.get(key) {
            for cid in locals {
                if !self.consumed.contains(cid) {
                    acc.push(cid.clone());
                    if acc.len() == n {
                        break;
                    }
                }
            }
        }
        if acc.len() < n {
            if let Some(ki) = self.key_inputs.get(key) {
                for cid in &ki.queried_by_key {
                    if !self.consumed.contains(cid) {
                        acc.push(cid.clone());
                        if acc.len() == n {
                            break;
                        }
                    }
                }
            }
        }
        if acc.len() < n {
            let ki = self.key_inputs.entry(key.to_vec()).or_default();
            if ki.finished {
                if !ki.only_queried_by_id.is_empty() {
                    return Err(format!(
                        "InconsistentContractKey: key {} has unqueried by-id contracts after exhaustive query",
                        hex::encode(key)
                    ));
                }
            } else {
                let mut candidates: Vec<String> = result
                    .iter()
                    .filter(|cid| !self.local_contracts.contains(*cid))
                    .cloned()
                    .collect();
                if exhaustive {
                    candidates.extend(ki.only_queried_by_id.iter().cloned());
                    ki.finished = true;
                }
                for head in candidates {
                    if acc.len() == n {
                        break;
                    }
                    if self.local_contracts.contains(&head) {
                        return Err(format!("DuplicateContractId: {head}"));
                    }
                    if self.input_contracts.contains(&head)
                        && !ki.only_queried_by_id.contains(&head)
                    {
                        continue;
                    }
                    self.input_contracts.insert(head.clone());
                    ki.queried_by_key.push(head.clone());
                    ki.only_queried_by_id.remove(&head);
                    if !self.consumed.contains(&head) {
                        acc.push(head);
                    }
                }
                if acc.len() < n {
                    if ki.finished {
                        if !ki.only_queried_by_id.is_empty() {
                            return Err(format!(
                                "InconsistentContractKey: key {} omitted by-id contracts {:?}",
                                hex::encode(key),
                                ki.only_queried_by_id
                            ));
                        }
                    } else {
                        return Err(format!(
                            "InconsistentContractKey: non-exhaustive query for key {} had insufficient candidates",
                            hex::encode(key)
                        ));
                    }
                }
            }
        }
        let computed_exhaustive = acc.len() < n;
        if acc != result || computed_exhaustive != exhaustive {
            return Err(format!(
                "InconsistentContractKey: key {} expected {:?} (exhaustive={computed_exhaustive}), got {:?} (exhaustive={exhaustive})",
                hex::encode(key),
                acc,
                result
            ));
        }
        Ok(())
    }

    fn visit_fetch(&mut self, cid: &str, key: &[u8], by_key: bool) -> Result<(), String> {
        if by_key {
            self.visit_query_by_key(key, &[cid.to_string()], false)
        } else {
            self.visit_fetch_by_id(cid, key)
        }
    }

    fn visit_exercise(
        &mut self,
        cid: &str,
        key: &[u8],
        by_key: bool,
        consuming: bool,
    ) -> Result<(), String> {
        self.visit_fetch(cid, key, by_key)?;
        if consuming {
            self.consumed.insert(cid.to_string());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::view_acs::Effects;
    use crate::view_conformance::{Engine, ViewKeyTrace};
    use crate::view_validation::TimeTolerances;
    use canton_proto::com::digitalasset::canton::crypto::v30::Signature;
    use canton_proto::com::digitalasset::canton::protocol::v30::{InputContract, ViewCommonData};
    use canton_proto::com::digitalasset::canton::protocol::v32::ViewParticipantData;

    fn dummy_participant<'a>(
        engine: &'a Engine,
        hosted_parties: &'a [String],
        verify: &'a dyn Fn(Option<&str>, &Signature, &[u8]) -> bool,
    ) -> Participant<'a> {
        Participant {
            encryption_fingerprint: "fp",
            encryption_secret: &[0u8; 32],
            engine,
            hosted_parties,
            verify_submitter: verify,
            time_tolerances: TimeTolerances::default(),
            uid: "p1::1220aa",
            hosts_of: None,
            party_keys: None,
            vetted_at: None,
        }
    }

    /// FO-F1: `KeyStateMachine` mirrors Canton 3.7.2 `ContractStateMachine` across views of a single request.
    #[test]
    fn key_state_machine_enforces_canton_nuck_consistency() {
        let k = vec![7u8; 32];

        // 1. Archive c1 in view 0, then exhaustive empty query in view 1 -> Ok.
        let mut csm = KeyStateMachine::default();
        csm.visit_exercise("c1", &k, false, true).unwrap();
        csm.visit_query_by_key(&k, &[], true).unwrap();

        // 2. Non-consuming use of c1 in view 0, then exhaustive query omitting c1 in view 1 -> Err.
        let mut csm = KeyStateMachine::default();
        csm.visit_fetch("c1", &k, false).unwrap();
        let err = csm
            .visit_query_by_key(&k, &["c2".into()], true)
            .unwrap_err();
        assert!(err.contains("InconsistentContractKey"), "{err}");

        // 3. Exhaustive empty query in view 0, then using c1 by id in view 1 -> Err.
        let mut csm = KeyStateMachine::default();
        csm.visit_query_by_key(&k, &[], true).unwrap();
        let err = csm.visit_fetch("c1", &k, false).unwrap_err();
        assert!(err.contains("InconsistentContractKey"), "{err}");

        // 4. Order mismatch across queries -> Err.
        let mut csm = KeyStateMachine::default();
        csm.visit_query_by_key(&k, &["c1".into(), "c2".into()], false)
            .unwrap();
        let err = csm
            .visit_query_by_key(&k, &["c2".into(), "c1".into()], false)
            .unwrap_err();
        assert!(err.contains("InconsistentContractKey"), "{err}");

        // 5. Create local c_new in view 0, then query returning [c_old, c_new] (wrong order) -> Err.
        let mut csm = KeyStateMachine::default();
        csm.visit_create("c_new", &k).unwrap();
        let err = csm
            .visit_query_by_key(&k, &["c_old".into(), "c_new".into()], true)
            .unwrap_err();
        assert!(err.contains("InconsistentContractKey"), "{err}");
    }

    fn encoded_dummy_contract(cid_hex: &str) -> Vec<u8> {
        use canton_proto::com::digitalasset::daml::lf::transaction::{
            FatContractInstance, Versioned,
        };
        use canton_proto::com::digitalasset::daml::lf::value::Identifier;
        use prost::Message;
        let fci = FatContractInstance {
            contract_id: hex::decode(cid_hex).unwrap(),
            template_id: Some(Identifier {
                package_id: "pkg".into(),
                module_name: vec!["M".into()],
                name: vec!["T".into()],
            }),
            ..Default::default()
        };
        Versioned {
            version: "2".into(),
            payload: fci.encode_to_vec(),
        }
        .encode_to_vec()
    }

    fn make_view(
        position: Vec<Vec<bool>>,
        inputs: Vec<(Vec<u8>, bool)>,
        rolled_back: bool,
    ) -> RevealedView {
        RevealedView {
            position,
            view_hash: vec![0; 32],
            common_data: ViewCommonData::default(),
            participant_data: ViewParticipantData {
                core_inputs: inputs
                    .into_iter()
                    .map(|(contract, consumed)| InputContract { contract, consumed })
                    .collect(),
                rolled_back,
                ..Default::default()
            },
            has_subviews: false,
        }
    }

    fn make_checked<'v>(
        view: &'v RevealedView,
        hosted: &[String],
        key_trace: Option<ViewKeyTrace>,
    ) -> Checked<'v> {
        Checked {
            view,
            confirming: hosted.to_vec(),
            conforming: Ok(Effects::default()),
            key_trace,
            verdict: Ok(()),
        }
    }

    /// U-21 (2b): rolled-back root views and rolled-back subviews participate in `check_contract_state`
    /// (`[consume c, rollback(fetch c)]` -> `UsedAfterArchive`; `[rollback(fetch c), consume c]` -> `Ok`;
    /// consumption inside a rolled-back view/subview is excluded from `prev_consumed` per `TransactionView.consumed`).
    #[test]
    fn internal_consistency_checks_rolled_back_root_views_and_subviews() {
        let engine = Engine::empty();
        let hosted = vec!["alice::1220aa".to_string()];
        let verify = |_: Option<&str>, _: &Signature, _: &[u8]| true;
        let participant = dummy_participant(&engine, &hosted, &verify);
        let c1 = encoded_dummy_contract(&"00".repeat(34));
        let c2 = encoded_dummy_contract(&"01".repeat(34));
        let run = |views: &[RevealedView]| {
            let checked: Vec<Checked> = views
                .iter()
                .map(|v| make_checked(v, &hosted, None))
                .collect();
            check_internal_consistency(&participant, &checked, views)
        };

        // 1. [consume c1, rollback(fetch c1)] as root views -> UsedAfterArchive!
        let err = run(&[
            make_view(vec![vec![false]], vec![(c1.clone(), true)], false),
            make_view(vec![vec![true]], vec![(c1.clone(), false)], true),
        ])
        .unwrap_err();
        assert!(err.contains("UsedAfterArchive"), "{err}");

        // 2. Positive control: [rollback(fetch c1), consume c1] -> Ok!
        assert!(run(&[
            make_view(vec![vec![false]], vec![(c1.clone(), false)], true),
            make_view(vec![vec![true]], vec![(c1.clone(), true)], false),
        ])
        .is_ok());

        // 3. TransactionView.consumed: consumption inside a rolled-back view must NOT populate prev_consumed.
        assert!(run(&[
            make_view(vec![vec![false]], vec![(c1.clone(), true)], true),
            make_view(vec![vec![true]], vec![(c1.clone(), false)], false),
        ])
        .is_ok());

        // 4. [consume c1, parent_view(rolled_back_subview(fetch c1))] -> UsedAfterArchive!
        let err = run(&[
            make_view(vec![vec![false]], vec![(c1.clone(), true)], false),
            make_view(vec![vec![true]], vec![(c2, false)], false),
            make_view(vec![vec![], vec![true]], vec![(c1, false)], true),
        ])
        .unwrap_err();
        assert!(err.contains("UsedAfterArchive"), "{err}");
    }

    /// U-21 (2a, 2b, 2c): `KeyStateMachine` in `check_internal_consistency` inspects rolled-back root views,
    /// caught `try` body key actions, and `by_key` flags on root Fetch / root Exercise actions.
    #[test]
    fn internal_consistency_key_state_machine_enforces_rolled_back_and_by_key_actions() {
        let engine = Engine::empty();
        let hosted = vec!["alice::1220aa".to_string()];
        let verify = |_: Option<&str>, _: &Signature, _: &[u8]| true;
        let participant = dummy_participant(&engine, &hosted, &verify);
        let key_hash = vec![9u8; 32];
        let maintainers: BTreeMap<Vec<u8>, BTreeSet<String>> =
            [(key_hash.clone(), [hosted[0].clone()].into())].into();
        let trace = |actions: Vec<KeyAction>| {
            Some(ViewKeyTrace {
                maintainers: maintainers.clone(),
                actions,
            })
        };

        // 1. [consume c1, rollback(QueryByKey returning [c1])] -> InconsistentContractKey!
        let v0 = make_view(vec![vec![false]], vec![], false);
        let v1 = make_view(vec![vec![true]], vec![], true);
        let revealed = vec![v0.clone(), v1.clone()];
        let checked = vec![
            make_checked(
                &v0,
                &hosted,
                trace(vec![KeyAction::Exercise {
                    contract_id: "c1".into(),
                    key_hash: Some(key_hash.clone()),
                    by_key: false,
                    consuming: true,
                }]),
            ),
            make_checked(
                &v1,
                &hosted,
                trace(vec![KeyAction::QueryByKey {
                    key_hash: key_hash.clone(),
                    result: vec!["c1".into()],
                    exhaustive: false,
                }]),
            ),
        ];
        let err = check_internal_consistency(&participant, &checked, &revealed).unwrap_err();
        assert!(err.contains("InconsistentContractKey"), "{err}");

        // 2. Root Fetch / Root Exercise `by_key: true` rejects inconsistency that `by_key: false` misses.
        for (is_exercise, by_key) in [(false, true), (false, false), (true, true), (true, false)] {
            let v0 = make_view(vec![vec![false]], vec![], false);
            let v1 = make_view(vec![vec![true]], vec![], false);
            let revealed = vec![v0.clone(), v1.clone()];
            let action = if is_exercise {
                KeyAction::Exercise {
                    contract_id: "c1".into(),
                    key_hash: Some(key_hash.clone()),
                    by_key,
                    consuming: false,
                }
            } else {
                KeyAction::Fetch {
                    contract_id: "c1".into(),
                    key_hash: Some(key_hash.clone()),
                    by_key,
                }
            };
            let checked = vec![
                make_checked(
                    &v0,
                    &hosted,
                    trace(vec![KeyAction::QueryByKey {
                        key_hash: key_hash.clone(),
                        result: vec!["c2".into(), "c1".into()],
                        exhaustive: true,
                    }]),
                ),
                make_checked(&v1, &hosted, trace(vec![action])),
            ];
            let res = check_internal_consistency(&participant, &checked, &revealed);
            if by_key {
                assert!(res.unwrap_err().contains("InconsistentContractKey"));
            } else {
                assert!(res.is_ok(), "{res:?}");
            }
        }
    }
}
