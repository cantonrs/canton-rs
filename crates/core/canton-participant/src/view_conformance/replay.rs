//! Replay of a created contract's create node from its stated instance.

use std::collections::BTreeSet;

use canton_proto::com::digitalasset::daml::lf::transaction::FatContractInstance;
use lf_eval::Value;

use crate::contract_id::{lf_contract_key_hash, HashValue};

use super::{
    hash_value, segments, stated_signatories, stated_stakeholders, unversioned_fat, Engine,
    Nonconformance,
};

/// A contract instance whose template, arguments, `ensure`, signatories and stakeholders the engine has replayed.
pub(super) struct Replayed {
    pub(super) fci: FatContractInstance,
    /// The arguments in the typed form the contract hash takes.
    pub(super) hash_arg: HashValue,
    /// The package of the template: a transaction may use several packages of the DAR (Splice's do).
    pub(super) package_id: String,
    pub(super) module: String,
    pub(super) name: String,
    pub(super) template_id: String,
    pub(super) arg: Value,
    pub(super) signatories: BTreeSet<String>,
    pub(super) stakeholders: BTreeSet<String>,
    /// The key the engine derives from the arguments (with its maintainers), if the template has one.
    pub(super) key: Option<(Value, Vec<String>)>,
    /// Recomputed 32-byte `GlobalKey` hash derived from `key` (`RT-034`).
    pub(super) key_hash: Option<[u8; 32]>,
}

/// Decodes a contract instance and has the engine reproduce what it states: the template (in `validation_package_id` if given, else the
/// contract's creation package), the arguments, the `ensure` clause, and the signatories and stakeholders from the arguments.
///
/// `[CANTON-NOTE: SEMANTICS]` `ReassignmentValidation.scala` (`authenticateContractsAgainstSource/Target`) validates contract instances
/// against the request's explicit validation package id rather than only the contract's creation template package.
pub(super) fn replay_contract(
    engine: &Engine,
    contract_bytes: &[u8],
) -> Result<Replayed, Nonconformance> {
    replay_contract_in(engine, contract_bytes, None)
}

pub(super) fn replay_contract_in(
    engine: &Engine,
    contract_bytes: &[u8],
    validation_package_id: Option<&str>,
) -> Result<Replayed, Nonconformance> {
    let (data, _) = unversioned_fat(contract_bytes)?;
    let fci = canton_proto::depth::decode::<FatContractInstance>(data.as_slice())
        .map_err(|e| Nonconformance::Malformed(e.to_string()))?;
    let template = fci
        .template_id
        .as_ref()
        .ok_or_else(|| Nonconformance::Malformed("a contract without a template".into()))?;
    let eval_pkg = validation_package_id
        .filter(|p| !p.is_empty())
        .unwrap_or(&template.package_id);
    let types = lf_eval::typed_json::Types::new(&engine.world);
    if !types.knows_package(eval_pkg) {
        return Err(Nonconformance::UnknownPackage(eval_pkg.to_string()));
    }
    let expected_pkg_name = types.package_name(eval_pkg).map_err(|_| {
        Nonconformance::Malformed(format!("package {eval_pkg} has no package_name metadata"))
    })?;
    if expected_pkg_name.is_empty() {
        return Err(Nonconformance::Malformed(format!(
            "package {eval_pkg} has empty package_name metadata"
        )));
    }
    // [CANTON-NOTE: SEMANTICS] `FatContractInstance.package_name` must match the authoritative
    // `PackageMetadata.name` of the validated package (`lf-eval/src/fat_contract.rs:774-775`,
    // `U-65-R1-F2`): accepting a spoofed wire `fci.package_name` would let a Create/Fetch view
    // record `KeyAction` under `hash("spoofed")` while `resolved_keys` hashes `"real-pkg"`,
    // splitting cross-view `KeyStateMachine` consistency.
    if fci.package_name != expected_pkg_name {
        return Err(Nonconformance::Malformed(format!(
            "contract package_name {:?} does not match package {eval_pkg} metadata {expected_pkg_name:?}",
            fci.package_name
        )));
    }
    let package_id = eval_pkg.to_string();
    let (module, name) = (template.module_name.join("."), template.name.join("."));
    let template_id = format!("{module}:{name}");
    let template_type = types
        .template(eval_pkg, &template_id)
        .map_err(|_| Nonconformance::UnknownTemplate(template_id.clone()))?;
    let arg = types
        .from_wire(&template_type, &fci.create_arg)
        .map_err(Nonconformance::ArgumentsDoNotDecode)?;
    let hash_arg = crate::value_forms::hash_form(&types, &template_type, &arg)
        .map_err(Nonconformance::EngineError)?;
    // the engine's replay: the `ensure` clause, then the signatories and the observers
    match engine
        .world
        .eval_template_precond_in(eval_pkg, &module, &name, &arg)
    {
        Ok(true) => {}
        Ok(false) => return Err(Nonconformance::EnsureFalse),
        // [CANTON-NOTE: SEMANTICS] damlc compiles `ensure` so that a false precondition *throws* `PreconditionFailed` rather than
        // returning `False`; that exception is the engine's way to say the `ensure` clause does not hold.
        Err(e) if e.to_string().contains("PreconditionFailed") => {
            return Err(Nonconformance::EnsureFalse)
        }
        Err(e) => return Err(Nonconformance::EngineError(e.to_string())),
    }
    let eval = |r: Result<Vec<String>, lf_eval::EvalError>| {
        r.map(|v| v.into_iter().collect::<BTreeSet<_>>())
            .map_err(|e| Nonconformance::EngineError(e.to_string()))
    };
    let signatories = eval(
        engine
            .world
            .eval_template_signatories_in(eval_pkg, &module, &name, &arg),
    )?;
    let observers = eval(
        engine
            .world
            .eval_template_observers_in(eval_pkg, &module, &name, &arg),
    )?;
    let stated_signatories = stated_signatories(&fci);
    if signatories != stated_signatories {
        return Err(Nonconformance::SignatoriesDiffer {
            computed: signatories.into_iter().collect(),
            stated: stated_signatories.into_iter().collect(),
        });
    }
    let stated_stakeholders = stated_stakeholders(&fci);
    let computed_stakeholders: BTreeSet<String> = signatories.union(&observers).cloned().collect();
    if computed_stakeholders != stated_stakeholders {
        return Err(Nonconformance::StakeholdersDiffer {
            computed: computed_stakeholders.into_iter().collect(),
            stated: stated_stakeholders.into_iter().collect(),
        });
    }
    // the key: a template with a key states one (with its maintainers), a template without does not
    let computed_key = engine
        .world
        .eval_template_key_in(eval_pkg, &module, &name, &arg)
        .map_err(|e| Nonconformance::EngineError(e.to_string()))?;
    let recomputed_key_hash = match (&computed_key, &fci.contract_key_with_maintainers) {
        (None, None) => None,
        (Some((key, computed)), Some(stated)) => {
            let computed: BTreeSet<&String> = computed.iter().collect();
            let stated_maintainers: BTreeSet<&String> = stated.maintainers.iter().collect();
            if computed != stated_maintainers {
                return Err(Nonconformance::KeyDiffers(format!(
                    "the maintainers are {stated_maintainers:?}, the template gives {computed:?}"
                )));
            }
            // the stated key hash is the hash of the key the engine derives from the arguments
            let recomputed = lf_contract_key_hash(
                &fci.package_name,
                &segments(&module),
                &segments(&name),
                &hash_value(key)?,
            );
            if stated.hash != recomputed {
                return Err(Nonconformance::KeyDiffers(
                    "the contract states a key hash that is not the hash of its key".into(),
                ));
            }
            Some(recomputed)
        }
        (Some(_), None) => {
            return Err(Nonconformance::KeyDiffers(
                "the template has a key and the contract states none".into(),
            ))
        }
        (None, Some(_)) => {
            return Err(Nonconformance::KeyDiffers(
                "the contract states a key and the template has none".into(),
            ))
        }
    };
    Ok(Replayed {
        fci,
        hash_arg,
        package_id,
        module,
        name,
        template_id,
        arg,
        signatories: stated_signatories,
        stakeholders: stated_stakeholders,
        key: computed_key,
        key_hash: recomputed_key_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract_wire::{authentication_data, ContractInstance, ContractKey, LfValue};

    /// U-65-R1-F2: `replay_contract` must reject a contract whose wire `fci.package_name` does not
    /// match the authoritative `PackageMetadata.name` of its package, even when its stated key hash
    /// was computed over that spoofed `package_name`.
    #[test]
    fn replay_contract_rejects_spoofed_fci_package_name_f2() {
        let dar = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../contracts/fixtures/keyed/target/keyed-vault.dar");
        let engine = Engine::load(&dar).unwrap();
        let pkg_id = engine.world.main_package_id().to_string();
        let owner = "erin::1220abcd";
        let key_hash_val = HashValue::Record {
            module: vec!["DA".into(), "Types".into()],
            name: vec!["Tuple2".into()],
            fields: vec![
                ("_1".into(), HashValue::Party(owner.into())),
                ("_2".into(), HashValue::Text("entry".into())),
            ],
        };
        let build_bytes = |pkg_name: &str| {
            let key_hash = lf_contract_key_hash(
                pkg_name,
                &["Keyed".into()],
                &["Registry".into()],
                &key_hash_val,
            );
            let sigs: BTreeSet<String> = [owner.to_string()].into();
            ContractInstance {
                contract_id: vec![0x00; 68],
                package_name: pkg_name.into(),
                package_id: pkg_id.clone(),
                module: vec!["Keyed".into()],
                name: vec!["Registry".into()],
                arg: LfValue::Record(vec![
                    LfValue::Party(owner.into()),
                    LfValue::Text("entry".into()),
                    LfValue::Text("hello".into()),
                ]),
                created_at_micros: 1_000,
                signatories: sigs.clone(),
                stakeholders: sigs,
                authentication_data: authentication_data(&[0x11; 32]),
                key: Some(ContractKey {
                    value: LfValue::Record(vec![
                        LfValue::Party(owner.into()),
                        LfValue::Text("entry".into()),
                    ]),
                    maintainers: vec![owner.into()],
                    hash: key_hash,
                }),
            }
            .encode()
        };

        // Positive control: authentic package_name "keyed-vault" replays cleanly.
        assert!(replay_contract(&engine, &build_bytes("keyed-vault")).is_ok());

        // Negative control: spoofed fci.package_name with matching forged key hash -> Malformed!
        let err = replay_contract(&engine, &build_bytes("spoofed-pkg")).err();
        assert!(
            matches!(err, Some(Nonconformance::Malformed(ref m)) if m.contains("package_name")),
            "expected Malformed mentioning package_name, got {err:?}"
        );
    }
}
