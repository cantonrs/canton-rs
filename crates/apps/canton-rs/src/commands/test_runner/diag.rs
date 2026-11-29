//! Deterministic IDE-ledger contention & exposure diagnostics aggregation for
//! `canton-rs test --diagnose` (`S-DIAG-001`, `DG1-05`, `INV-2`, `TE-A2`).
//!
//! [CANTON-NOTE: INVARIANT]
//! - IDE-ledger honesty (`DG1-05`, `INV-2`): `diagnostics.traffic` is strictly
//!   `{ "trafficControl": "unavailable-in-ide-ledger" }` with ZERO fabricated numeric cost fields.
//!   `uniqueRecipientParticipants` is omitted because IDE-ledger mode has no participant topology.
//! - Per-script CID isolation (`TE-A2`, `F6`): independent scripts each start from a fresh
//!   `ScriptHost::new(&world)` (`submissions = 0`) and may generate identical IDE contract IDs for
//!   unrelated contracts. Contention hotspots are therefore computed strictly per script (tagged
//!   with `"script": <Module:Name>`) and never merged across unrelated scripts.
//! - Determinism (`INV-3`): all aggregation uses `BTreeMap`/`BTreeSet` keyed by sorted script,
//!   contract, key, and party names so `-j 1` vs `-j 8` and `--shuffle-seed` produce byte-identical
//!   `diagnostics` JSON.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value as Json;

use crate::commands::script::ScriptIdeDiagnostics;
use crate::commands::simulate_diag::{
    ContentionDiagnostics, ContentionHotspot, ExposureDiagnostics, ExposureWarning,
    ExposureWarningDetail, SimulationDiagnostics, TrafficDiagnostics,
};

/// Returns `true` when a template entity name matches a singleton/shared mutable state pattern
/// (`Registry`, `Rules`, `Counter`, `Singleton`, `GlobalState`), where consuming exercises create
/// direct contention bottlenecks (`S-DIAG-001` §2.2).
fn is_singleton_hotspot_template(template_id: &str) -> bool {
    let entity = template_id.rsplit(':').next().unwrap_or(template_id);
    let lower = entity.to_ascii_lowercase();
    lower.contains("registry")
        || lower.contains("rules")
        || lower.contains("counter")
        || lower.contains("singleton")
        || lower.contains("globalstate")
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

/// Aggregates per-script isolated IDE-ledger telemetry into a deterministic [`SimulationDiagnostics`]
/// payload for `canton-rs test --diagnose` (`DG1-05`).
pub fn aggregate_ide_diagnostics(
    per_script: &BTreeMap<String, ScriptIdeDiagnostics>,
    max_observers: u64,
) -> SimulationDiagnostics {
    let mut hotspots: Vec<ContentionHotspot> = Vec::new();
    let mut all_signatories: BTreeSet<String> = BTreeSet::new();
    let mut all_observers: BTreeSet<String> = BTreeSet::new();
    let mut all_choice_observers: BTreeSet<String> = BTreeSet::new();
    let mut all_principals: BTreeSet<String> = BTreeSet::new();
    let mut all_informees: BTreeSet<String> = BTreeSet::new();
    let mut exposure_warnings: Vec<ExposureWarning> = Vec::new();

    for (script_name, sdiag) in per_script {
        for (cid, contract) in &sdiag.contracts {
            // 1. Contention checks strictly scoped to this isolated script (`F6`).
            if contract.consuming_count >= 2
                || (contract.consuming_count >= 1
                    && is_singleton_hotspot_template(&contract.template_id))
            {
                let mut extra = BTreeMap::new();
                extra.insert("script".to_string(), Json::String(script_name.clone()));
                hotspots.push(ContentionHotspot {
                    access_kind: "consuming".to_string(),
                    code: "CONSUMING_HOTSPOT".to_string(),
                    contract_id: cid.clone(),
                    mitigation: "Split mutable state into per-party UTXO holdings or make read-only rules non-consuming.".to_string(),
                    reference_count: contract.consuming_count,
                    severity: "HIGH".to_string(),
                    template_id: contract.template_id.clone(),
                    extra,
                });
            }

            let read_count = contract
                .fetch_count
                .saturating_add(contract.non_consuming_count);
            if contract.consuming_count >= 1 && read_count >= 1 {
                let access_kind = if contract.fetch_count >= 1 {
                    "fetch"
                } else {
                    "non-consuming"
                };
                let mut extra = BTreeMap::new();
                extra.insert("script".to_string(), Json::String(script_name.clone()));
                hotspots.push(ContentionHotspot {
                    access_kind: access_kind.to_string(),
                    code: "SHARED_DISCLOSED_OR_FETCH_MUTATION".to_string(),
                    contract_id: cid.clone(),
                    mitigation: "Separate read-only fetched reference contracts from mutable consumed contracts to avoid active-contract lock conflicts.".to_string(),
                    reference_count: contract.consuming_count.saturating_add(read_count),
                    severity: "MEDIUM".to_string(),
                    template_id: contract.template_id.clone(),
                    extra,
                });
            }

            // 2. Exposure sets & per-contract wide observer check (`--max-observers N`).
            all_signatories.extend(contract.signatories.iter().cloned());
            all_observers.extend(contract.observers.iter().cloned());
            all_choice_observers.extend(contract.choice_observers.iter().cloned());
            all_principals.extend(contract.signatories.iter().cloned());
            all_principals.extend(contract.actors.iter().cloned());
            all_informees.extend(contract.signatories.iter().cloned());
            all_informees.extend(contract.observers.iter().cloned());
            all_informees.extend(contract.choice_observers.iter().cloned());
            all_informees.extend(contract.actors.iter().cloned());

            let contract_observers: BTreeSet<&str> = contract
                .observers
                .iter()
                .chain(contract.choice_observers.iter())
                .map(String::as_str)
                .collect();
            let obs_count = contract_observers.len() as u64;
            if obs_count >= max_observers {
                let mut extra = BTreeMap::new();
                extra.insert("script".to_string(), Json::String(script_name.clone()));
                exposure_warnings.push(ExposureWarning::Structured(ExposureWarningDetail {
                    code: "WIDE_OBSERVER_EXPOSURE".to_string(),
                    contract_id: Some(cid.clone()),
                    message: format!(
                        "Script {script_name} contract {} ({cid}) exposes to {obs_count} observer(s) (>= maxObservers={max_observers}).",
                        contract.template_id
                    ),
                    observer_count: Some(obs_count),
                    severity: "MEDIUM".to_string(),
                    template_id: Some(contract.template_id.clone()),
                    threshold: Some(max_observers),
                    extra,
                }));
            }
        }

        // 3. Intra-script contract key contention (`KEY_CONTENTION`).
        for key_access in sdiag.key_accesses.values() {
            if key_access.access_count >= 2 {
                let mut extra = BTreeMap::new();
                extra.insert(
                    "contractKey".to_string(),
                    Json::String(key_access.key_repr.clone()),
                );
                extra.insert("script".to_string(), Json::String(script_name.clone()));
                hotspots.push(ContentionHotspot {
                    access_kind: "key-lookup".to_string(),
                    code: "KEY_CONTENTION".to_string(),
                    contract_id: key_access.sample_contract_id.clone(),
                    mitigation: "Shard contract keys by party/bucket or replace repeated ExerciseByKey/Create mutations with UTXO contract IDs.".to_string(),
                    reference_count: key_access.access_count,
                    severity: "HIGH".to_string(),
                    template_id: key_access.template_id.clone(),
                    extra,
                });
            }
        }
    }

    let max_rank = hotspots
        .iter()
        .map(|h| severity_rank(&h.severity))
        .max()
        .unwrap_or(0);
    let risk_level = match max_rank {
        3 => "HIGH",
        2 => "MEDIUM",
        1 => "LOW",
        _ => "NONE",
    }
    .to_string();

    let observer_only_parties: Vec<String> = all_observers
        .iter()
        .chain(all_choice_observers.iter())
        .filter(|p| !all_principals.contains(*p))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    SimulationDiagnostics {
        contention: Some(ContentionDiagnostics {
            hotspots,
            risk_level,
            extra: BTreeMap::new(),
        }),
        exposure: Some(ExposureDiagnostics {
            choice_observers: all_choice_observers.into_iter().collect(),
            informees: all_informees.iter().cloned().collect(),
            observer_only_parties,
            observers: all_observers.into_iter().collect(),
            participant_fanout: None,
            signatories: all_signatories.into_iter().collect(),
            unique_informee_parties: all_informees.len() as u64,
            unique_recipient_participants: None,
            warnings: exposure_warnings,
            extra: BTreeMap::new(),
        }),
        routing: None,
        scu: None,
        traffic: Some(TrafficDiagnostics::unavailable_in_ide_ledger()),
        extra: BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::json;

    use super::aggregate_ide_diagnostics;
    use crate::commands::script::{ScriptContractDiag, ScriptIdeDiagnostics, ScriptKeyAccessDiag};
    use crate::commands::simulate_diag::ExposureWarning;

    #[test]
    fn unrelated_scripts_with_identical_ide_cids_never_collide_into_fake_hotspots() {
        let mut s1 = ScriptIdeDiagnostics::default();
        s1.contracts.insert(
            "00samecid".to_string(),
            ScriptContractDiag {
                contract_id: "00samecid".to_string(),
                template_id: "Scripts:Note".to_string(),
                signatories: BTreeSet::from(["alice-1".to_string()]),
                created_count: 1,
                consuming_count: 1,
                ..ScriptContractDiag::default()
            },
        );
        let mut s2 = ScriptIdeDiagnostics::default();
        s2.contracts.insert(
            "00samecid".to_string(),
            ScriptContractDiag {
                contract_id: "00samecid".to_string(),
                template_id: "Scripts:Note".to_string(),
                signatories: BTreeSet::from(["alice-1".to_string()]),
                created_count: 1,
                consuming_count: 1,
                ..ScriptContractDiag::default()
            },
        );

        let mut per_script = BTreeMap::new();
        per_script.insert("Scripts:a".to_string(), s1);
        per_script.insert("Scripts:b".to_string(), s2);

        let diag = aggregate_ide_diagnostics(&per_script, 5);
        assert_eq!(
            serde_json::to_value(&diag.traffic).unwrap(),
            json!({ "trafficControl": "unavailable-in-ide-ledger" })
        );
        let contention = diag.contention.expect("contention present");
        assert_eq!(contention.risk_level, "NONE");
        assert!(contention.hotspots.is_empty());
    }

    #[test]
    fn detects_key_contention_fetch_mutation_singleton_and_wide_observer_exposure() {
        let mut s = ScriptIdeDiagnostics::default();
        s.contracts.insert(
            "00reg".to_string(),
            ScriptContractDiag {
                contract_id: "00reg".to_string(),
                template_id: "App:RegistryState".to_string(),
                signatories: BTreeSet::from(["admin".to_string()]),
                observers: BTreeSet::from(["obs1".to_string(), "obs2".to_string()]),
                created_count: 1,
                consuming_count: 1,
                fetch_count: 1,
                ..ScriptContractDiag::default()
            },
        );
        s.key_accesses.insert(
            ("App:Keyed".to_string(), "\"k1\"".to_string()),
            ScriptKeyAccessDiag {
                template_id: "App:Keyed".to_string(),
                key_repr: "\"k1\"".to_string(),
                sample_contract_id: "00k1".to_string(),
                access_count: 2,
            },
        );

        let mut per_script = BTreeMap::new();
        per_script.insert("App:testHotspot".to_string(), s);

        let diag = aggregate_ide_diagnostics(&per_script, 2);
        let contention = diag.contention.expect("contention");
        assert_eq!(contention.risk_level, "HIGH");
        let codes: Vec<&str> = contention
            .hotspots
            .iter()
            .map(|h| h.code.as_str())
            .collect();
        assert!(codes.contains(&"CONSUMING_HOTSPOT"), "{codes:?}");
        assert!(
            codes.contains(&"SHARED_DISCLOSED_OR_FETCH_MUTATION"),
            "{codes:?}"
        );
        assert!(codes.contains(&"KEY_CONTENTION"), "{codes:?}");

        let exposure = diag.exposure.expect("exposure");
        assert_eq!(exposure.unique_informee_parties, 3);
        assert_eq!(exposure.unique_recipient_participants, None);
        assert_eq!(
            exposure.observer_only_parties,
            vec!["obs1".to_string(), "obs2".to_string()]
        );
        assert_eq!(exposure.warnings.len(), 1);
        match &exposure.warnings[0] {
            ExposureWarning::Structured(w) => {
                assert_eq!(w.code, "WIDE_OBSERVER_EXPOSURE");
                assert_eq!(w.observer_count, Some(2));
                assert_eq!(w.threshold, Some(2));
            }
            other => panic!("expected structured warning, got {other:?}"),
        }
    }
}
