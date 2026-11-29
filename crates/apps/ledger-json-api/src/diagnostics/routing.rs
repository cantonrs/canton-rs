//! `POST /_diagnose/routing` — strictly read-only multi-party routing diagnostics (`S-DIAG-004`).
//!
//! [CANTON-NOTE: INVARIANT] This endpoint is read-only (`INV-2`): it never advances `ledger_end`,
//! never appends to `updates`/`completions`/`dedup`/request-log stores, and never mutates topology
//! state. Official `/v2/commands/*` error formats remain 1:1 unchanged (`INV-1`).

use serde_json::{json, Value};

use crate::http::{HttpRequest, HttpResponse};
use crate::service::ExecutionService;

/// Request payload for `POST /_diagnose/routing`.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingDiagnoseRequest {
    #[serde(default)]
    pub act_as: Vec<String>,
    #[serde(default)]
    pub read_as: Vec<String>,
    #[serde(default)]
    pub informees: Vec<String>,
    #[serde(default)]
    pub prescribed_synchronizer_id: Option<String>,
}

/// Handles `POST /_diagnose/routing` after admin JWT admission (`DG4-06`).
pub fn handle_http(service: &ExecutionService, req: &HttpRequest) -> HttpResponse {
    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => return HttpResponse::error_json(400, "Invalid UTF-8 body"),
    };
    let parsed: RoutingDiagnoseRequest = match serde_json::from_str(body_str) {
        Ok(r) => r,
        Err(err) => return HttpResponse::error_json(400, format!("Malformed JSON: {err}")),
    };
    let has_submitter = parsed.act_as.iter().any(|p| !p.trim().is_empty());
    if !has_submitter {
        return HttpResponse::error_json(400, "actAs must contain at least one non-empty party");
    }
    let body = diagnose_service_routing(service, &parsed);
    HttpResponse::json(200, &body)
}

/// Evaluates routing diagnostics against `service` without mutating any ledger or topology state.
pub fn diagnose_service_routing(service: &ExecutionService, req: &RoutingDiagnoseRequest) -> Value {
    let act_as: Vec<String> = req
        .act_as
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let read_as: Vec<String> = req
        .read_as
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let informees: Vec<String> = req
        .informees
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let prescribed = req
        .prescribed_synchronizer_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (local_participant_id, raw_views) = service.routing_views();
    evaluate_views(
        &act_as,
        &read_as,
        &informees,
        prescribed,
        &local_participant_id,
        &raw_views,
    )
}

#[cfg(feature = "protocol")]
fn evaluate_views(
    act_as: &[String],
    read_as: &[String],
    informees: &[String],
    prescribed: Option<&str>,
    local_participant_id: &str,
    raw_views: &[crate::service::ProtocolRoutingView],
) -> Value {
    let views: Vec<canton_participant::routing::SynchronizerRoutingView> = raw_views
        .iter()
        .map(|v| canton_participant::routing::SynchronizerRoutingView {
            synchronizer_id: v.synchronizer_id.clone(),
            hosting: v.hosting.clone(),
            pending_serials: v.pending_serials.clone(),
            external_parties: std::collections::BTreeSet::new(),
        })
        .collect();
    let diagnosis = canton_participant::routing::diagnose_submitters_multi_sync(
        act_as,
        read_as,
        informees,
        prescribed,
        local_participant_id,
        &views,
    );
    json!({ "routing": diagnosis })
}

#[cfg(not(feature = "protocol"))]
fn evaluate_views(
    act_as: &[String],
    read_as: &[String],
    informees: &[String],
    prescribed: Option<&str>,
    local_participant_id: &str,
    raw_views: &[crate::service::ProtocolRoutingView],
) -> Value {
    use std::collections::{BTreeMap, BTreeSet};

    const SUBMISSION: i32 = 1;
    const CONFIRMATION: i32 = 2;
    const OBSERVATION: i32 = 3;

    fn strip_par(s: &str) -> &str {
        s.strip_prefix("PAR::").unwrap_or(s)
    }

    fn fmt_par(s: &str) -> String {
        let uid = strip_par(s);
        if uid.is_empty() {
            String::new()
        } else {
            format!("PAR::{uid}")
        }
    }

    fn perm_label(p: i32) -> &'static str {
        match p {
            SUBMISSION => "SUBMISSION",
            CONFIRMATION => "CONFIRMATION",
            OBSERVATION => "OBSERVATION",
            _ => "UNSPECIFIED",
        }
    }

    fn logical_id(sync: &str) -> &str {
        match sync.rsplit_once("::") {
            Some((prefix, tail)) if tail.contains('-') => prefix,
            _ => sync,
        }
    }

    let me_uid = strip_par(local_participant_id);
    let me_member = fmt_par(me_uid);

    let mut ordered: BTreeMap<String, &crate::service::ProtocolRoutingView> = BTreeMap::new();
    for v in raw_views {
        ordered.insert(v.synchronizer_id.clone(), v);
    }
    let connected_synchronizers: Vec<String> = ordered.keys().cloned().collect();
    let candidates: Vec<&crate::service::ProtocolRoutingView> = match prescribed {
        Some(target) => ordered
            .values()
            .copied()
            .filter(|v| {
                v.synchronizer_id == target || logical_id(&v.synchronizer_id) == logical_id(target)
            })
            .collect(),
        None => ordered.values().copied().collect(),
    };

    let submitters: BTreeSet<&str> = act_as.iter().map(String::as_str).collect();
    let extra_readers: BTreeSet<&str> = read_as
        .iter()
        .map(String::as_str)
        .filter(|s| !submitters.contains(*s))
        .collect();
    let extra_informees: BTreeSet<&str> = informees
        .iter()
        .map(String::as_str)
        .filter(|s| !submitters.contains(*s) && !extra_readers.contains(*s))
        .collect();

    #[derive(Clone)]
    struct Eval {
        reason: &'static str,
        ok: bool,
        local_perm: Option<&'static str>,
        threshold: Option<u32>,
        hosted_by: Vec<Value>,
        sync_id: String,
        pending_serial: Option<u32>,
        rank: u8,
    }

    let build_hosts = |hosts: &[(String, i32)]| -> Vec<Value> {
        let mut dedup: BTreeMap<String, i32> = BTreeMap::new();
        for (uid, perm) in hosts {
            let member = fmt_par(uid);
            dedup
                .entry(member)
                .and_modify(|cur| {
                    if *perm > 0 && (*cur <= 0 || *perm < *cur) {
                        *cur = *perm;
                    }
                })
                .or_insert(*perm);
        }
        dedup
            .into_iter()
            .map(|(participant_id, perm)| {
                json!({ "participantId": participant_id, "permission": perm_label(perm) })
            })
            .collect()
    };

    let eval_submitter = |party: &str, v: &crate::service::ProtocolRoutingView| -> Eval {
        let pending = v.pending_serials.get(party).copied();
        let hosting = v.hosting.get(party).filter(|(_, h)| !h.is_empty());
        let Some((threshold, hosts)) = hosting else {
            return Eval {
                reason: if pending.is_some() {
                    "PENDING_TOPOLOGY_CONVERGENCE"
                } else {
                    "UNKNOWN_PARTY"
                },
                ok: false,
                local_perm: None,
                threshold: None,
                hosted_by: Vec::new(),
                sync_id: v.synchronizer_id.clone(),
                pending_serial: pending,
                rank: if pending.is_some() { 4 } else { 1 },
            };
        };
        let mine = hosts
            .iter()
            .find(|(uid, _)| strip_par(uid) == me_uid)
            .map(|(_, perm)| *perm);
        let hosted_by = build_hosts(hosts);
        let local_perm = mine.map(perm_label);
        match mine {
            None if pending.is_some() => Eval {
                reason: "PENDING_TOPOLOGY_CONVERGENCE",
                ok: false,
                local_perm,
                threshold: Some(*threshold),
                hosted_by,
                sync_id: v.synchronizer_id.clone(),
                pending_serial: pending,
                rank: 4,
            },
            None => Eval {
                reason: "HOSTED_ON_OTHER_PARTICIPANT",
                ok: false,
                local_perm,
                threshold: Some(*threshold),
                hosted_by,
                sync_id: v.synchronizer_id.clone(),
                pending_serial: None,
                rank: 2,
            },
            Some(_) if *threshold > 1 && hosts.iter().any(|(_, p)| *p == SUBMISSION) => Eval {
                reason: "DECENTRALIZED_THRESHOLD_GT_1",
                ok: false,
                local_perm,
                threshold: Some(*threshold),
                hosted_by,
                sync_id: v.synchronizer_id.clone(),
                pending_serial: None,
                rank: 5,
            },
            Some(perm) if perm != SUBMISSION => Eval {
                reason: if pending.is_some() {
                    "PENDING_TOPOLOGY_CONVERGENCE"
                } else {
                    "INSUFFICIENT_PERMISSION"
                },
                ok: false,
                local_perm,
                threshold: Some(*threshold),
                hosted_by,
                sync_id: v.synchronizer_id.clone(),
                pending_serial: pending,
                rank: if pending.is_some() { 4 } else { 3 },
            },
            Some(_) => Eval {
                reason: "OK_LOCAL_SUBMISSION",
                ok: true,
                local_perm,
                threshold: Some(*threshold),
                hosted_by,
                sync_id: v.synchronizer_id.clone(),
                pending_serial: None,
                rank: 0,
            },
        }
    };

    let eval_reader = |party: &str, v: &crate::service::ProtocolRoutingView| -> Eval {
        let pending = v.pending_serials.get(party).copied();
        let hosting = v.hosting.get(party).filter(|(_, h)| !h.is_empty());
        let Some((threshold, hosts)) = hosting else {
            return Eval {
                reason: if pending.is_some() {
                    "PENDING_TOPOLOGY_CONVERGENCE"
                } else {
                    "UNKNOWN_PARTY"
                },
                ok: false,
                local_perm: None,
                threshold: None,
                hosted_by: Vec::new(),
                sync_id: v.synchronizer_id.clone(),
                pending_serial: pending,
                rank: if pending.is_some() { 4 } else { 1 },
            };
        };
        let mine = hosts
            .iter()
            .find(|(uid, _)| strip_par(uid) == me_uid)
            .map(|(_, perm)| *perm);
        let ok = mine.is_some_and(|p| matches!(p, SUBMISSION | CONFIRMATION | OBSERVATION));
        Eval {
            reason: if ok {
                "OK_LOCAL_SUBMISSION"
            } else if pending.is_some() {
                "PENDING_TOPOLOGY_CONVERGENCE"
            } else if mine.is_some() {
                "INSUFFICIENT_PERMISSION"
            } else {
                "HOSTED_ON_OTHER_PARTICIPANT"
            },
            ok,
            local_perm: mine.map(perm_label),
            threshold: Some(*threshold),
            hosted_by: build_hosts(hosts),
            sync_id: v.synchronizer_id.clone(),
            pending_serial: (!ok).then_some(pending).flatten(),
            rank: if ok { 0 } else { 2 },
        }
    };

    let eval_informee = |party: &str, v: &crate::service::ProtocolRoutingView| -> Eval {
        let pending = v.pending_serials.get(party).copied();
        let hosting = v.hosting.get(party).filter(|(_, h)| !h.is_empty());
        let Some((threshold, hosts)) = hosting else {
            return Eval {
                reason: if pending.is_some() {
                    "PENDING_TOPOLOGY_CONVERGENCE"
                } else {
                    "UNKNOWN_PARTY"
                },
                ok: false,
                local_perm: None,
                threshold: None,
                hosted_by: Vec::new(),
                sync_id: v.synchronizer_id.clone(),
                pending_serial: pending,
                rank: if pending.is_some() { 4 } else { 1 },
            };
        };
        let mine = hosts
            .iter()
            .find(|(uid, _)| strip_par(uid) == me_uid)
            .map(|(_, perm)| *perm);
        Eval {
            reason: "OK_LOCAL_SUBMISSION",
            ok: true,
            local_perm: mine.map(perm_label),
            threshold: Some(*threshold),
            hosted_by: build_hosts(hosts),
            sync_id: v.synchronizer_id.clone(),
            pending_serial: None,
            rank: 0,
        }
    };

    let mut sub_evals: BTreeMap<&str, Vec<Eval>> = BTreeMap::new();
    for &p in &submitters {
        sub_evals.insert(p, candidates.iter().map(|v| eval_submitter(p, v)).collect());
    }
    let mut read_evals: BTreeMap<&str, Vec<Eval>> = BTreeMap::new();
    for &p in &extra_readers {
        read_evals.insert(p, candidates.iter().map(|v| eval_reader(p, v)).collect());
    }
    let mut inf_evals: BTreeMap<&str, Vec<Eval>> = BTreeMap::new();
    for &p in &extra_informees {
        inf_evals.insert(p, candidates.iter().map(|v| eval_informee(p, v)).collect());
    }

    let mut common = Vec::new();
    for (idx, v) in candidates.iter().enumerate() {
        let ok = sub_evals
            .values()
            .chain(read_evals.values())
            .chain(inf_evals.values())
            .all(|ev| ev.get(idx).is_some_and(|e| e.ok));
        if ok {
            common.push(v.synchronizer_id.clone());
        }
    }

    if !common.is_empty() {
        return json!({
            "routing": {
                "routable": true,
                "officialErrorCode": null,
                "officialGrpcCode": null,
                "officialErrorCategory": null,
                "localParticipantId": me_member,
                "connectedSynchronizers": connected_synchronizers,
                "commonAdmissibleSynchronizers": common,
                "validSubmitters": submitters.into_iter().collect::<Vec<_>>(),
                "failingSubmitters": [],
                "remediationHints": []
            }
        });
    }

    let all_individual = !candidates.is_empty()
        && sub_evals
            .values()
            .chain(read_evals.values())
            .chain(inf_evals.values())
            .all(|ev| ev.iter().any(|e| e.ok));

    let mut valid_submitters: Vec<String> = Vec::new();
    let mut failing_submitters: Vec<Value> = Vec::new();
    let mut reason_set: BTreeSet<&'static str> = BTreeSet::new();

    if all_individual {
        for (&party, evs) in &sub_evals {
            let adm: Vec<String> = evs
                .iter()
                .filter(|e| e.ok)
                .map(|e| e.sync_id.clone())
                .collect();
            if adm.len() == candidates.len() {
                valid_submitters.push(party.to_string());
            } else {
                reason_set.insert("NO_COMMON_SYNCHRONIZER_INTERSECTION");
                let rep = evs.iter().find(|e| e.ok).or_else(|| evs.first());
                failing_submitters.push(json!({
                    "party": party,
                    "reason": "NO_COMMON_SYNCHRONIZER_INTERSECTION",
                    "localPermission": rep.and_then(|e| e.local_perm),
                    "threshold": rep.and_then(|e| e.threshold),
                    "hostedBy": rep.map(|e| e.hosted_by.clone()).unwrap_or_default(),
                    "synchronizerId": adm.first(),
                    "admissibleSynchronizers": adm,
                }));
            }
        }
        for (&party, evs) in read_evals.iter().chain(inf_evals.iter()) {
            let adm: Vec<String> = evs
                .iter()
                .filter(|e| e.ok)
                .map(|e| e.sync_id.clone())
                .collect();
            if adm.len() < candidates.len() {
                reason_set.insert("NO_COMMON_SYNCHRONIZER_INTERSECTION");
                let rep = evs.iter().find(|e| e.ok).or_else(|| evs.first());
                failing_submitters.push(json!({
                    "party": party,
                    "reason": "NO_COMMON_SYNCHRONIZER_INTERSECTION",
                    "localPermission": rep.and_then(|e| e.local_perm),
                    "threshold": rep.and_then(|e| e.threshold),
                    "hostedBy": rep.map(|e| e.hosted_by.clone()).unwrap_or_default(),
                    "synchronizerId": adm.first(),
                    "admissibleSynchronizers": adm,
                }));
            }
        }
    } else {
        let mut push_best = |party: &str, evs: &[Eval]| {
            if let Some(best) = evs.iter().filter(|e| !e.ok).max_by_key(|e| e.rank) {
                reason_set.insert(best.reason);
                let mut obj = serde_json::Map::new();
                obj.insert("party".into(), json!(party));
                obj.insert("reason".into(), json!(best.reason));
                obj.insert("localPermission".into(), json!(best.local_perm));
                obj.insert("threshold".into(), json!(best.threshold));
                obj.insert("hostedBy".into(), json!(best.hosted_by));
                obj.insert("synchronizerId".into(), json!(best.sync_id));
                if let Some(serial) = best.pending_serial {
                    obj.insert("pendingSerial".into(), json!(serial));
                }
                failing_submitters.push(Value::Object(obj));
            } else {
                reason_set.insert("UNKNOWN_PARTY");
                failing_submitters.push(json!({
                    "party": party,
                    "reason": "UNKNOWN_PARTY",
                    "localPermission": null,
                    "threshold": null,
                    "hostedBy": [],
                    "synchronizerId": prescribed,
                }));
            }
        };
        for (&party, evs) in &sub_evals {
            if evs.iter().any(|e| e.ok) {
                valid_submitters.push(party.to_string());
            } else {
                push_best(party, evs);
            }
        }
        for (&party, evs) in read_evals.iter().chain(inf_evals.iter()) {
            if !evs.iter().any(|e| e.ok) {
                push_best(party, evs);
            }
        }
    }

    let decentralized_only = !candidates.is_empty()
        && candidates.iter().enumerate().any(|(idx, _)| {
            let mut saw_dec = false;
            let subs_ok = sub_evals.values().all(|ev| {
                ev.get(idx).is_some_and(|e| {
                    if e.reason == "DECENTRALIZED_THRESHOLD_GT_1" {
                        saw_dec = true;
                        true
                    } else {
                        e.ok
                    }
                })
            });
            let others_ok = read_evals
                .values()
                .chain(inf_evals.values())
                .all(|ev| ev.get(idx).is_some_and(|e| e.ok));
            saw_dec && subs_ok && others_ok
        });

    let (code, grpc, cat) = if decentralized_only {
        ("DECENTRALIZED_PARTY_CANNOT_SUBMIT", 9, 9)
    } else {
        ("NO_SYNCHRONIZER_ON_WHICH_ALL_SUBMITTERS_CAN_SUBMIT", 5, 11)
    };

    let mut hints = Vec::new();
    if let Some(target) = prescribed.filter(|_| candidates.is_empty()) {
        hints.push(format!(
            "Prescribed synchronizer '{target}' is not among the participant's connected synchronizers; connect to it or omit prescribedSynchronizerId."
        ));
    }
    if reason_set.contains("HOSTED_ON_OTHER_PARTICIPANT")
        || reason_set.contains("INSUFFICIENT_PERMISSION")
    {
        hints.push(
            "Submit from a participant with SUBMISSION permission for all actAs parties, use Interactive Submission for external/multi-hosted parties, or demote non-authorizing signatories to observers."
                .to_string(),
        );
    }
    if reason_set.contains("DECENTRALIZED_THRESHOLD_GT_1") {
        hints.push(
            "Decentralized parties (threshold > 1) cannot submit via local submission; use Interactive Submission (prepare/execute) with external signatures."
                .to_string(),
        );
    }
    if reason_set.contains("PENDING_TOPOLOGY_CONVERGENCE") {
        hints.push(
            "Wait for pending PartyToParticipant topology proposals to collect required co-signatures and converge across all participants before submitting."
                .to_string(),
        );
    }
    if reason_set.contains("UNKNOWN_PARTY") {
        hints.push(
            "Allocate or onboard unknown actAs parties on a connected synchronizer before submitting."
                .to_string(),
        );
    }
    if reason_set.contains("NO_COMMON_SYNCHRONIZER_INTERSECTION") {
        hints.push(
            "Host all actAs (and informee) parties on at least one common connected synchronizer so a single synchronizer can route the submission."
                .to_string(),
        );
    }

    json!({
        "routing": {
            "routable": false,
            "officialErrorCode": code,
            "officialGrpcCode": grpc,
            "officialErrorCategory": cat,
            "localParticipantId": me_member,
            "connectedSynchronizers": connected_synchronizers,
            "commonAdmissibleSynchronizers": common,
            "validSubmitters": valid_submitters,
            "failingSubmitters": failing_submitters,
            "remediationHints": hints
        }
    })
}
