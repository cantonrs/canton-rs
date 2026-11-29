//! Contract key conformance checks (`check_resolved_keys`, `check_resolved_keys_in_view`) and
//! per-view key trace types (`KeyAction`, `ViewKeyTrace`) for Canton 3.7.2 NUCK validation (U-21).

use std::collections::{BTreeMap, BTreeSet};

use canton_proto::com::digitalasset::canton::protocol::v31::view_participant_data::KeyResolutionWithMaintainers;
use canton_proto::com::digitalasset::daml::lf::transaction::{FatContractInstance, Versioned};
use canton_proto::com::digitalasset::daml::lf::value::Identifier;
use lf_eval::Value;
use prost::Message;

use crate::contract_id::lf_contract_key_hash;

use super::{hash_value, segments, Engine, Nonconformance};

/// A key and its maintainers as the engine derives them (`package_name` + `template_id` `Module:Name`).
pub struct EngineKey {
    pub package_name: String,
    pub template_id: String,
    pub key: Value,
    pub maintainers: BTreeSet<String>,
}

/// Authenticated key identity for an external input contract of a view: `Some((package_name, template_id, key_hash))`
/// for a keyed contract, `None` for a keyless contract (`TransactionView.scala:579-599`).
pub(crate) type InputKeyMap = BTreeMap<String, Option<(String, String, Vec<u8>)>>;

/// Context for checking a view's `resolved_keys` against replayed lookups and view contracts (`FO-F2`, `FO-F3`).
pub(crate) struct ResolvedKeyContext<'a> {
    pub required: &'a [EngineKey],
    pub allowed: &'a [EngineKey],
    /// Contract IDs (both synthetic replay IDs and real IDs) created within this view, excluded from `resolved_keys`
    /// (`NextGenTransactionTreeFactory.scala:363-366`).
    pub created_ids: &'a BTreeSet<String>,
    /// External input contracts of the view mapped to their authenticated key info (`TransactionView.scala:579-599`).
    pub input_keys: Option<&'a InputKeyMap>,
}

/// One action recorded during view conformance for cross-view NUCK consistency (`NextGenInternalConsistencyChecker.scala:58-80`,
/// `ContractStateMachine.scala:286-395`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyAction {
    Create {
        contract_id: String,
        key_hash: Option<Vec<u8>>,
    },
    Fetch {
        contract_id: String,
        key_hash: Option<Vec<u8>>,
        by_key: bool,
    },
    Exercise {
        contract_id: String,
        key_hash: Option<Vec<u8>>,
        by_key: bool,
        consuming: bool,
    },
    QueryByKey {
        key_hash: Vec<u8>,
        result: Vec<String>,
        exhaustive: bool,
    },
}

/// Per-view NUCK key trace produced by model conformance for cross-view internal consistency checking (`view_decision`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ViewKeyTrace {
    /// Key hash -> maintainers for every key touched in this view.
    pub maintainers: BTreeMap<Vec<u8>, BTreeSet<String>>,
    /// Keyed actions in pre-order execution sequence.
    pub actions: Vec<KeyAction>,
}

/// One entry of a view's `resolved_keys` after decoding (preserving stated `contract_ids` order, `FO-F3(c)`).
struct ResolvedKeyEntry {
    template_id: String,
    key_payload: Vec<u8>,
    maintainers: BTreeSet<String>,
    contract_ids: Vec<String>,
    package_name: String,
    hash: Vec<u8>,
    package_id: String,
}

/// The key a contract states about itself: its hash and its maintainers.
pub(super) type StatedKey = ([u8; 32], Vec<String>);

/// Checks the **resolved keys** of a view against what the replay did.
///
/// [CANTON-NOTE: SEMANTICS] Measured on views p1 made (U-21, `contracts-keyed`) and aligned with Canton 3.7.2
/// (`NextGenTransactionTreeFactory.scala:356-369`, `TransactionView.scala:579-599`):
/// - every key lookup the replay made has an entry with the same template and key, valid key hash, and the template's maintainers;
/// - an exhaustive key lookup (`contract_ids.len() < limit`) must not omit any active contract in the view's inputs or local creates;
/// - `resolved_keys` contract IDs are verified in exact order against the cumulative external (non-view-created) contracts observed
///   across all lookups for that key in the view, supporting same-view create-then-query and multiple queries with different limits;
/// - every keyed contract the view creates (`required`) has an entry with its maintainers and empty `contract_ids` when unqueried;
/// - an input contract key only used by id (`allowed`) is optional, and when listed must carry exact maintainers and empty `contract_ids`;
/// - an entry nothing in the view uses (no lookup, no created contract, no input contract with that key) is refused.
///
/// [CANTON-NOTE: LIMITATION] A key of an input contract that is only exercised by id is allowed but not required.
pub fn check_resolved_keys(
    engine: &Engine,
    resolved: &[KeyResolutionWithMaintainers],
    lookups: &[lf_eval::engine::KeyLookup],
    required: &[EngineKey],
    allowed: &[EngineKey],
) -> Result<(), Nonconformance> {
    let empty_created = BTreeSet::new();
    check_resolved_keys_in_view(
        engine,
        resolved,
        lookups,
        &ResolvedKeyContext {
            required,
            allowed,
            created_ids: &empty_created,
            input_keys: None,
        },
    )
    .map(|_| ())
}

fn is_ordered_subsequence(sub: &[String], full: &[String]) -> bool {
    let mut full_iter = full.iter();
    sub.iter()
        .all(|id| full_iter.any(|candidate| candidate == id))
}

/// Like [`check_resolved_keys`], with view-created exclusions (`FO-F3(a)`), per-entry contract key verification (`FO-F2`),
/// cumulative multi-limit & order verification (`FO-F3(b)(c)`), and strict validation of unqueried `required`/`allowed`
/// entries (`U-21-R2-F1`), returning `key_hash -> maintainers`.
pub(crate) fn check_resolved_keys_in_view(
    engine: &Engine,
    resolved: &[KeyResolutionWithMaintainers],
    lookups: &[lf_eval::engine::KeyLookup],
    ctx: &ResolvedKeyContext<'_>,
) -> Result<BTreeMap<Vec<u8>, BTreeSet<String>>, Nonconformance> {
    let differs = |what: String| Nonconformance::KeyDiffers(what);
    let types = lf_eval::typed_json::Types::new(&engine.world);
    let mut entries: Vec<ResolvedKeyEntry> = Vec::new();
    let mut seen_hashes: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut seen_keys: BTreeSet<(String, String, Vec<u8>)> = BTreeSet::new();
    for r in resolved {
        let key = r
            .key
            .as_ref()
            .ok_or_else(|| Nonconformance::Malformed("a resolved key without a key".into()))?;
        let id = Identifier::decode(key.template_id.as_slice())
            .map_err(|e| Nonconformance::Malformed(e.to_string()))?;
        if !engine.world.has_package(&id.package_id) {
            return Err(Nonconformance::UnknownPackage(id.package_id));
        }
        // [CANTON-NOTE: SEMANTICS] `ModelConformanceChecker.scala:442-463`, `NextGenTransactionTreeFactory.scala:358-369,450-459`:
        // `GlobalKey.package_name` must match the actual package metadata name of `template_id.package_id` (U-21-R3-F1);
        // accepting a forged wire `package_name` would let an empty `resolved_keys` entry hash under a spoofed
        // package name and bypass `KeyStateMachine` cross-view consistency.
        let expected_pkg_name = types
            .package_name(&id.package_id)
            .ok()
            .filter(|n| !n.is_empty())
            .ok_or_else(|| {
                Nonconformance::Malformed(format!(
                    "package {} has no package_name metadata",
                    id.package_id
                ))
            })?;
        if key.package_name != expected_pkg_name {
            return Err(differs(format!(
                "the view states package_name {:?} for a key of {}, expected {expected_pkg_name:?}",
                key.package_name, id.package_id
            )));
        }
        let versioned = Versioned::decode(key.key.as_slice())
            .map_err(|e| Nonconformance::Malformed(e.to_string()))?;
        let template_id = format!("{}:{}", id.module_name.join("."), id.name.join("."));
        if (!key.hash.is_empty() && !seen_hashes.insert(key.hash.clone()))
            || !seen_keys.insert((
                key.package_name.clone(),
                template_id.clone(),
                versioned.payload.clone(),
            ))
        {
            return Err(differs(format!(
                "the view states duplicate resolved_keys entries for {template_id}"
            )));
        }
        if let Some(inputs) = ctx.input_keys {
            // [CANTON-NOTE: SEMANTICS] `TransactionView.scala:579-599`: every contract id listed in
            // `resolved_keys` must be an external input contract whose contract instance key matches this GlobalKey.
            for cid in &r.contract_ids {
                match inputs.get(cid) {
                    None => {
                        return Err(differs(format!(
                            "Failed to find key resolution contract: {cid}"
                        )));
                    }
                    Some(Some((pkg_name, tmpl, key_hash)))
                        if *pkg_name == key.package_name
                            && *tmpl == template_id
                            && *key_hash == key.hash => {}
                    Some(_) => {
                        return Err(differs(format!(
                            "Contract {cid} resolved for key of {template_id} does not have a matching key in the contract instance"
                        )));
                    }
                }
            }
        }
        entries.push(ResolvedKeyEntry {
            template_id,
            key_payload: versioned.payload,
            maintainers: r.maintainers.iter().cloned().collect(),
            contract_ids: r.contract_ids.clone(),
            package_name: key.package_name.clone(),
            hash: key.hash.clone(),
            package_id: id.package_id,
        });
    }
    let payload = |v: &Value| v.to_lf_value().encode_to_vec();
    // [CANTON-NOTE: SEMANTICS] `ContractStateMachine.scala:579-616`, `GlobalKey`: contract key identity is
    // `(package_name, template_id, key_payload)` (U-65). Including `package_name` keeps distinct packages with
    // identical `Module:Template` and key value separate while matching upgrades sharing one `package_name`.
    let find = |pkg_name: &str, template: &str, key: &Value| {
        let bytes = payload(key);
        entries.iter().position(|e| {
            e.package_name == pkg_name && e.template_id == template && e.key_payload == bytes
        })
    };
    let mut used = vec![false; entries.len()];
    let mut lookup_used = vec![false; entries.len()];
    let mut observed_by_entry: Vec<Vec<String>> = vec![Vec::new(); entries.len()];
    let hash_matches = |i: usize, template: &str, key: &Value| -> Result<(), Nonconformance> {
        let (module, name) = template
            .split_once(':')
            .ok_or_else(|| Nonconformance::Malformed(template.to_string()))?;
        let recomputed = lf_contract_key_hash(
            &entries[i].package_name,
            &segments(module),
            &segments(name),
            &hash_value(key)?,
        );
        if entries[i].hash != recomputed {
            return Err(Nonconformance::KeyDiffers(format!(
                "the view states a key hash for a key of {template} that is not the hash of that key"
            )));
        }
        Ok(())
    };
    for l in lookups {
        let i = find(&l.package_name, &l.template_id, &l.key).ok_or_else(|| {
            differs(format!(
                "the replay looked up a key of {}:{} that the view does not resolve",
                l.package_name, l.template_id
            ))
        })?;
        used[i] = true;
        lookup_used[i] = true;
        hash_matches(i, &l.template_id, &l.key)?;
        if !l.missed_in_view.is_empty() {
            return Err(differs(format!(
                "the view's exhaustive key query of {} omitted active contract(s) {:?}",
                l.template_id, l.missed_in_view
            )));
        }
        // [CANTON-NOTE: SEMANTICS] `NextGenTransactionTreeFactory.scala:363-366`: contracts created within the
        // same view are excluded from `resolved_keys`; external contract IDs accumulate in first-seen order
        // across all queries for the same key (even when queries use different limits, `ContractKeyIntegrationTest:259-278`).
        let external_ids: Vec<String> = l
            .contract_ids
            .iter()
            .filter(|cid| !ctx.created_ids.contains(*cid))
            .cloned()
            .collect();
        if !is_ordered_subsequence(&external_ids, &entries[i].contract_ids) {
            return Err(differs(format!(
                "the view resolves a key of {} to {:?}, the replay observed {:?}",
                l.template_id, entries[i].contract_ids, external_ids
            )));
        }
        for cid in external_ids {
            if !observed_by_entry[i].contains(&cid) {
                observed_by_entry[i].push(cid);
            }
        }
        let (module, name) = l
            .template_id
            .split_once(':')
            .ok_or_else(|| Nonconformance::Malformed(l.template_id.clone()))?;
        let maintainers: BTreeSet<String> = engine
            .world
            .eval_key_maintainers_in(&entries[i].package_id, module, name, &l.key)
            .map_err(|e| Nonconformance::EngineError(e.to_string()))?
            .into_iter()
            .collect();
        if entries[i].maintainers != maintainers {
            return Err(differs(format!(
                "the view gives the maintainers {:?} for a key of {}, the template gives {maintainers:?}",
                entries[i].maintainers, l.template_id
            )));
        }
    }
    for (i, entry) in entries.iter().enumerate() {
        if lookup_used[i] && entry.contract_ids != observed_by_entry[i] {
            return Err(differs(format!(
                "the view resolves a key of {} to {:?}, the replay observed {:?}",
                entry.template_id, entry.contract_ids, observed_by_entry[i]
            )));
        }
    }
    for k in ctx.required {
        let i = find(&k.package_name, &k.template_id, &k.key).ok_or_else(|| {
            differs(format!(
                "the view creates a {}:{} with a key and does not resolve that key",
                k.package_name, k.template_id
            ))
        })?;
        used[i] = true;
        hash_matches(i, &k.template_id, &k.key)?;
        if entries[i].maintainers != k.maintainers {
            return Err(differs(format!(
                "the view gives the maintainers {:?} for a key of {}, the contract has {:?}",
                entries[i].maintainers, k.template_id, k.maintainers
            )));
        }
        if !lookup_used[i] && !entries[i].contract_ids.is_empty() {
            return Err(differs(format!(
                "the view resolves an unqueried key of {} to non-empty contract_ids {:?}",
                k.template_id, entries[i].contract_ids
            )));
        }
    }
    for k in ctx.allowed {
        if let Some(i) = find(&k.package_name, &k.template_id, &k.key) {
            used[i] = true;
            hash_matches(i, &k.template_id, &k.key)?;
            // [CANTON-NOTE: SEMANTICS] `NextGenTransactionTreeFactory.scala:450-459` + `LfTransactionUtil.queriedContractIds`:
            // an input contract accessed only by ID (`!lookup_used`) still commits to the contract's exact maintainers
            // and yields empty `contract_ids` in `resolved_keys` (U-21-R2-F1).
            if entries[i].maintainers != k.maintainers {
                return Err(differs(format!(
                    "the view gives the maintainers {:?} for a key of {}, the contract has {:?}",
                    entries[i].maintainers, k.template_id, k.maintainers
                )));
            }
            if !lookup_used[i] && !entries[i].contract_ids.is_empty() {
                return Err(differs(format!(
                    "the view resolves an unqueried key of {} to non-empty contract_ids {:?}",
                    k.template_id, entries[i].contract_ids
                )));
            }
        }
    }
    if let Some(i) = used.iter().position(|u| !u) {
        return Err(differs(format!(
            "the view resolves a key of {} that nothing in it uses",
            entries[i].template_id
        )));
    }
    Ok(entries
        .into_iter()
        .map(|e| (e.hash, e.maintainers))
        .collect())
}

/// The signatories a contract instance states: `non_maintainer_signatories` plus the maintainers of its key.
///
/// [CANTON-NOTE: SEMANTICS] Measured on a contract with a key that p1 created (U-21, `contracts-keyed`): the instance splits its
/// signatories into the ones that are not key maintainers (`non_maintainer_signatories`, empty when every signatory maintains the
/// key) and the maintainers (`contract_key_with_maintainers.maintainers`); a maintainer is always a signatory. Reading only the first
/// list makes every keyed contract look like it has no signatory.
pub(crate) fn stated_signatories(fci: &FatContractInstance) -> BTreeSet<String> {
    fci.non_maintainer_signatories
        .iter()
        .chain(
            fci.contract_key_with_maintainers
                .iter()
                .flat_map(|k| k.maintainers.iter()),
        )
        .cloned()
        .collect()
}

/// The stakeholders a contract instance states: its signatories and the non-signatory stakeholders.
pub(crate) fn stated_stakeholders(fci: &FatContractInstance) -> BTreeSet<String> {
    stated_signatories(fci)
        .into_iter()
        .chain(fci.non_signatory_stakeholders.iter().cloned())
        .collect()
}

/// Extracts the stated 32-byte key hash and sorted maintainers from `fci`, and when
/// `expected_hash` is provided (`RT-034`), verifies that the stated hash matches the recomputed
/// `GlobalKey` hash derived from the replayed contract key value.
pub(super) fn verified_stated_key(
    fci: &FatContractInstance,
    expected_hash: Option<[u8; 32]>,
) -> Result<Option<StatedKey>, Nonconformance> {
    let stated = stated_key(fci)?;
    match (&stated, expected_hash) {
        (Some((hash, _)), Some(expected)) if *hash != expected => {
            return Err(Nonconformance::KeyDiffers(
                "stated contract key hash does not match recomputed GlobalKey hash".into(),
            ));
        }
        (Some(_), None) => {
            return Err(Nonconformance::KeyDiffers(
                "contract states a key hash but replayed template has no key".into(),
            ));
        }
        (None, Some(_)) => {
            return Err(Nonconformance::KeyDiffers(
                "replayed template has a key but contract states none".into(),
            ));
        }
        _ => {}
    }
    Ok(stated)
}

/// The key hash and the (sorted) maintainers the instance states, if it has a key.
pub(super) fn stated_key(fci: &FatContractInstance) -> Result<Option<StatedKey>, Nonconformance> {
    let Some(k) = &fci.contract_key_with_maintainers else {
        return Ok(None);
    };
    let hash: [u8; 32] = k.hash.as_slice().try_into().map_err(|_| {
        Nonconformance::Malformed(format!("a contract key hash of {} bytes", k.hash.len()))
    })?;
    let mut maintainers = k.maintainers.clone();
    maintainers.sort();
    Ok(Some((hash, maintainers)))
}

/// The view's key resolutions as the replay engine takes them: `package_name`, template `Module:Name`, encoded key,
/// contract ids in the stated order (entries of the same key from several views are merged, keeping the first order seen).
/// An entry that does not decode is left out: the replay then finds nothing for that key and the comparison of resolved keys reports it.
pub(super) fn view_key_resolutions<'a>(
    entries: impl Iterator<Item = &'a KeyResolutionWithMaintainers>,
) -> Vec<lf_eval::engine::ViewKeyResolution> {
    let mut out: Vec<lf_eval::engine::ViewKeyResolution> = Vec::new();
    for r in entries {
        let Some(key) = r.key.as_ref() else {
            continue;
        };
        let (Ok(id), Ok(versioned)) = (
            Identifier::decode(key.template_id.as_slice()),
            Versioned::decode(key.key.as_slice()),
        ) else {
            continue;
        };
        let template = format!("{}:{}", id.module_name.join("."), id.name.join("."));
        match out.iter_mut().find(|(pn, t, k, _)| {
            *pn == key.package_name && *t == template && *k == versioned.payload
        }) {
            Some((_, _, _, ids)) => {
                for cid in &r.contract_ids {
                    if !ids.contains(cid) {
                        ids.push(cid.clone());
                    }
                }
            }
            None => out.push((
                key.package_name.clone(),
                template,
                versioned.payload,
                r.contract_ids.clone(),
            )),
        }
    }
    out
}

#[cfg(test)]
mod key_tests {
    use super::*;
    use canton_proto::com::digitalasset::daml::lf::transaction::KeyWithMaintainers;

    fn keyed(
        non_maintainers: &[&str],
        maintainers: &[&str],
        observers: &[&str],
    ) -> FatContractInstance {
        FatContractInstance {
            non_maintainer_signatories: non_maintainers.iter().map(|s| s.to_string()).collect(),
            non_signatory_stakeholders: observers.iter().map(|s| s.to_string()).collect(),
            contract_key_with_maintainers: Some(KeyWithMaintainers {
                key: vec![],
                maintainers: maintainers.iter().map(|s| s.to_string()).collect(),
                hash: vec![7; 32],
            }),
            ..Default::default()
        }
    }

    #[test]
    fn the_signatories_of_a_keyed_contract_include_the_key_maintainers() {
        let fci = keyed(&["b"], &["a"], &["c"]);
        assert_eq!(
            stated_signatories(&fci),
            ["a", "b"].map(String::from).into()
        );
        assert_eq!(
            stated_stakeholders(&fci),
            ["a", "b", "c"].map(String::from).into()
        );
        // when every signatory maintains the key there is no non-maintainer signatory at all
        let all = keyed(&[], &["a"], &[]);
        assert_eq!(stated_signatories(&all), ["a"].map(String::from).into());
    }

    #[test]
    fn a_contract_without_a_key_states_only_its_non_maintainer_signatories() {
        let fci = FatContractInstance {
            non_maintainer_signatories: vec!["a".into()],
            ..Default::default()
        };
        assert_eq!(stated_signatories(&fci), ["a"].map(String::from).into());
        assert_eq!(stated_key(&fci).unwrap(), None);
    }

    #[test]
    fn the_stated_key_is_the_hash_and_the_sorted_maintainers_and_a_short_hash_is_refused() {
        let fci = keyed(&[], &["b", "a"], &[]);
        assert_eq!(
            stated_key(&fci).unwrap(),
            Some(([7u8; 32], vec!["a".to_string(), "b".to_string()]))
        );
        let mut short = keyed(&[], &["a"], &[]);
        short.contract_key_with_maintainers.as_mut().unwrap().hash = vec![1, 2, 3];
        assert!(matches!(
            stated_key(&short),
            Err(Nonconformance::Malformed(_))
        ));
    }
}

#[cfg(test)]
mod resolved_key_tests {
    use super::*;
    use canton_proto::com::digitalasset::canton::protocol::v31::GlobalKey;
    use lf_eval::engine::KeyLookup;

    const OWNER: &str = "erin::1220abcd";

    fn engine() -> Engine {
        Engine::load(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../contracts/fixtures/keyed/target/keyed-vault.dar"),
        )
        .unwrap()
    }

    fn key(name: &str) -> Value {
        Value::Record {
            tycon: Some("DA.Types:Tuple2".into()),
            fields: vec![
                ("_1".into(), Value::Party(OWNER.into())),
                ("_2".into(), Value::Text(name.into())),
            ],
        }
    }

    /// An entry as p1 writes it (measured: the template id as `Identifier` bytes, the key as a `Versioned` value).
    fn entry(
        e: &Engine,
        name: &str,
        maintainers: &[&str],
        ids: &[&str],
    ) -> KeyResolutionWithMaintainers {
        KeyResolutionWithMaintainers {
            key: Some(GlobalKey {
                template_id: Identifier {
                    package_id: e.world.main_package_id().to_string(),
                    module_name: vec!["Keyed".into()],
                    name: vec!["Registry".into()],
                }
                .encode_to_vec(),
                key: Versioned {
                    version: "2".into(),
                    payload: key(name).to_lf_value().encode_to_vec(),
                }
                .encode_to_vec(),
                package_name: "keyed-vault".into(),
                hash: lf_contract_key_hash(
                    "keyed-vault",
                    &["Keyed".into()],
                    &["Registry".into()],
                    &hash_value(&key(name)).unwrap(),
                )
                .to_vec(),
            }),
            maintainers: maintainers.iter().map(|s| s.to_string()).collect(),
            contract_ids: ids.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn lookup(name: &str, ids: &[&str]) -> KeyLookup {
        KeyLookup {
            package_name: "keyed-vault".into(),
            template_id: "Keyed:Registry".into(),
            key: key(name),
            contract_ids: ids.iter().map(|s| s.to_string()).collect(),
            limit: ids.len().max(1),
            missed_in_view: Vec::new(),
        }
    }

    fn created(name: &str) -> EngineKey {
        EngineKey {
            package_name: "keyed-vault".into(),
            template_id: "Keyed:Registry".into(),
            key: key(name),
            maintainers: [OWNER.to_string()].into(),
        }
    }

    #[test]
    fn a_view_that_reads_a_contract_by_key_resolves_the_key_to_that_contract() {
        let e = engine();
        let ok = [entry(&e, "entry", &[OWNER], &["00aa"])];
        assert_eq!(
            check_resolved_keys(&e, &ok, &[lookup("entry", &["00aa"])], &[], &[]),
            Ok(())
        );
        // another contract id, other maintainers, a missing entry and a surplus entry are each refused
        let wrong_id = [entry(&e, "entry", &[OWNER], &["00bb"])];
        assert!(matches!(
            check_resolved_keys(&e, &wrong_id, &[lookup("entry", &["00aa"])], &[], &[]),
            Err(Nonconformance::KeyDiffers(_))
        ));
        let wrong_maintainers = [entry(&e, "entry", &["bob::1220"], &["00aa"])];
        assert!(matches!(
            check_resolved_keys(
                &e,
                &wrong_maintainers,
                &[lookup("entry", &["00aa"])],
                &[],
                &[]
            ),
            Err(Nonconformance::KeyDiffers(_))
        ));
        assert!(matches!(
            check_resolved_keys(&e, &[], &[lookup("entry", &["00aa"])], &[], &[]),
            Err(Nonconformance::KeyDiffers(_))
        ));
        let surplus = [
            entry(&e, "entry", &[OWNER], &["00aa"]),
            entry(&e, "other", &[OWNER], &[]),
        ];
        assert!(matches!(
            check_resolved_keys(&e, &surplus, &[lookup("entry", &["00aa"])], &[], &[]),
            Err(Nonconformance::KeyDiffers(_))
        ));
    }

    /// The replay really does look the key up: `ReadByKey` on an engine that holds the entry makes exactly one key lookup, and the
    /// check accepts the entry p1 would write for it (so the real-node test passes through this check, not past it).
    #[test]
    fn the_replay_of_a_read_by_key_records_the_lookup_the_view_has_to_resolve() {
        let e = engine();
        let package = e.world.main_package_id().to_string();
        let payload = Value::Record {
            tycon: Some("Keyed:Registry".into()),
            fields: vec![
                ("owner".into(), Value::Party(OWNER.into())),
                ("name".into(), Value::Text("entry".into())),
                ("payload".into(), Value::Text("hello".into())),
            ],
        };
        let mut replay = lf_eval::engine::Engine::new(&e.world);
        replay
            .import_contract(lf_eval::engine::Contract {
                contract_id: "00aa".into(),
                package_id: package,
                template_id: "Keyed:Registry".into(),
                payload,
                signatories: vec![OWNER.into()],
                observers: vec![],
                active: true,
                key: None,
            })
            .unwrap();
        let arg = Value::Record {
            tycon: None,
            fields: vec![("wanted".into(), key("entry"))],
        };
        replay
            .exercise_as(&[OWNER], "00aa", "ReadByKey", &arg)
            .unwrap();
        assert_eq!(replay.key_lookups(), &[lookup("entry", &["00aa"])]);
        let resolved = [entry(&e, "entry", &[OWNER], &["00aa"])];
        assert_eq!(
            check_resolved_keys(&e, &resolved, replay.key_lookups(), &[], &[]),
            Ok(())
        );
    }

    #[test]
    fn a_key_hash_that_is_not_the_hash_of_the_key_is_refused() {
        let e = engine();
        let mut bad = entry(&e, "entry", &[OWNER], &["00aa"]);
        bad.key.as_mut().unwrap().hash = vec![0; 32];
        assert!(matches!(
            check_resolved_keys(&e, &[bad], &[lookup("entry", &["00aa"])], &[], &[]),
            Err(Nonconformance::KeyDiffers(_))
        ));
    }

    #[test]
    fn a_view_that_creates_a_keyed_contract_resolves_its_key_with_the_maintainers() {
        let e = engine();
        let free = [entry(&e, "entry", &[OWNER], &[])];
        assert_eq!(
            check_resolved_keys(&e, &free, &[], &[created("entry")], &[]),
            Ok(())
        );
        // the key of the contract is not resolved at all
        assert!(matches!(
            check_resolved_keys(&e, &[], &[], &[created("entry")], &[]),
            Err(Nonconformance::KeyDiffers(_))
        ));
        // the key of an input contract that is only exercised by id may be listed (allowed) or left out
        let input = [EngineKey {
            package_name: "keyed-vault".into(),
            template_id: "Keyed:Registry".into(),
            key: key("entry"),
            maintainers: [OWNER.to_string()].into(),
        }];
        assert_eq!(check_resolved_keys(&e, &free, &[], &[], &input), Ok(()));
        assert_eq!(check_resolved_keys(&e, &[], &[], &[], &input), Ok(()));
    }

    /// U-21-R2-F1: an unqueried `allowed` (or `required`) entry must carry the contract's exact maintainers
    /// and empty `contract_ids`; forged maintainers or non-empty `contract_ids` are rejected with `KeyDiffers`.
    #[test]
    fn allowed_entry_rejects_forged_maintainers_and_non_empty_contract_ids() {
        let e = engine();
        let allowed = [created("entry")];

        // Positive control: matching maintainers and empty contract_ids -> Ok.
        let valid = [entry(&e, "entry", &[OWNER], &[])];
        assert_eq!(check_resolved_keys(&e, &valid, &[], &[], &allowed), Ok(()));

        // Negative 1: forged maintainers on an allowed entry -> KeyDiffers.
        let forged_maintainers = [entry(&e, "entry", &["mallory::1220"], &[])];
        assert!(matches!(
            check_resolved_keys(&e, &forged_maintainers, &[], &[], &allowed),
            Err(Nonconformance::KeyDiffers(ref m)) if m.contains("maintainers")
        ));

        // Negative 2: non-empty contract_ids on an unqueried allowed entry -> KeyDiffers.
        let non_empty_cids = [entry(&e, "entry", &[OWNER], &["00aa"])];
        assert!(matches!(
            check_resolved_keys(&e, &non_empty_cids, &[], &[], &allowed),
            Err(Nonconformance::KeyDiffers(ref m)) if m.contains("unqueried")
        ));

        // Negative 3: non-empty contract_ids on an unqueried required entry -> KeyDiffers.
        assert!(matches!(
            check_resolved_keys(&e, &non_empty_cids, &[], &allowed, &[]),
            Err(Nonconformance::KeyDiffers(ref m)) if m.contains("unqueried")
        ));
    }

    fn lookup_n(name: &str, ids: &[&str], limit: usize) -> KeyLookup {
        KeyLookup {
            package_name: "keyed-vault".into(),
            template_id: "Keyed:Registry".into(),
            key: key(name),
            contract_ids: ids.iter().map(|s| s.to_string()).collect(),
            limit,
            missed_in_view: Vec::new(),
        }
    }

    /// FO-F3(a): contracts created in the same view are excluded from `resolved_keys` (`NextGenTransactionTreeFactory.scala:363-366`).
    #[test]
    fn same_view_create_then_query_excludes_created_contract_from_resolved_keys() {
        let e = engine();
        let h = entry(&e, "entry", &[OWNER], &[]).key.unwrap().hash;
        let inputs: InputKeyMap = [(
            "00aa".into(),
            Some(("keyed-vault".into(), "Keyed:Registry".into(), h)),
        )]
        .into_iter()
        .collect();
        let created_ids: BTreeSet<String> = ["#1".into()].into_iter().collect();
        let req = [created("entry")];
        let ctx = ResolvedKeyContext {
            required: &req,
            allowed: &[],
            created_ids: &created_ids,
            input_keys: Some(&inputs),
        };
        let lk_both = lookup_n("entry", &["#1", "00aa"], 5);
        assert!(check_resolved_keys_in_view(
            &e,
            &[entry(&e, "entry", &[OWNER], &["00aa"])],
            std::slice::from_ref(&lk_both),
            &ctx,
        )
        .is_ok());
        assert!(check_resolved_keys_in_view(
            &e,
            &[entry(&e, "entry", &[OWNER], &[])],
            &[lookup_n("entry", &["#1"], 5)],
            &ctx,
        )
        .is_ok());
        // Negative control: resolved_keys illegally includes locally created contract "#1".
        assert!(matches!(
            check_resolved_keys_in_view(
                &e,
                &[entry(&e, "entry", &[OWNER], &["#1", "00aa"])],
                &[lk_both],
                &ctx,
            ),
            Err(Nonconformance::KeyDiffers(_))
        ));
    }

    /// FO-F3(b): multiple `QueryByKey` lookups with different limits in the same view (`ContractKeyIntegrationTest:259-278`).
    #[test]
    fn multiple_queries_with_different_limits_in_same_view_are_accepted() {
        let e = engine();
        let lk_small = lookup_n("entry", &["00aa"], 1);
        let lk_large = lookup_n("entry", &["00aa", "00bb", "00cc"], 5);
        let resolved = [entry(&e, "entry", &[OWNER], &["00aa", "00bb", "00cc"])];
        assert_eq!(
            check_resolved_keys(&e, &resolved, &[lk_small.clone(), lk_large], &[], &[]),
            Ok(())
        );
        assert!(matches!(
            check_resolved_keys(
                &e,
                &[entry(&e, "entry", &[OWNER], &["00aa", "00bb"])],
                &[lk_small],
                &[],
                &[],
            ),
            Err(Nonconformance::KeyDiffers(_))
        ));
    }

    /// FO-F3(c): `resolved_keys` contract ID order is enforced (tampering order fails with `KeyDiffers`).
    #[test]
    fn resolved_keys_order_tampering_is_rejected() {
        let e = engine();
        let lk = lookup("entry", &["00aa", "00bb"]);
        let ok = [entry(&e, "entry", &[OWNER], &["00aa", "00bb"])];
        assert_eq!(
            check_resolved_keys(&e, &ok, std::slice::from_ref(&lk), &[], &[]),
            Ok(())
        );
        let reversed = [entry(&e, "entry", &[OWNER], &["00bb", "00aa"])];
        assert!(matches!(
            check_resolved_keys(&e, &reversed, &[lk], &[], &[]),
            Err(Nonconformance::KeyDiffers(_))
        ));
    }

    /// FO-F2: `check_resolved_keys_in_view` rejects a `resolved_keys` entry pointing to an input contract with a different key.
    #[test]
    fn resolved_keys_contract_with_wrong_key_is_rejected() {
        let e = engine();
        let other_h = entry(&e, "other", &[OWNER], &[]).key.unwrap().hash;
        let inputs: InputKeyMap = [(
            "00cc".into(),
            Some(("keyed-vault".into(), "Keyed:Registry".into(), other_h)),
        )]
        .into_iter()
        .collect();
        let err = check_resolved_keys_in_view(
            &e,
            &[entry(&e, "entry", &[OWNER], &["00cc"])],
            &[lookup("entry", &["00cc"])],
            &ResolvedKeyContext {
                required: &[],
                allowed: &[],
                created_ids: &BTreeSet::new(),
                input_keys: Some(&inputs),
            },
        )
        .unwrap_err();
        assert!(matches!(err, Nonconformance::KeyDiffers(ref m) if m.contains("matching key")));
    }

    /// U-21-R3-F1: an empty `resolved_keys` entry with a forged `package_name` (and a matching forged hash
    /// computed over that forged `package_name`) must be rejected with `KeyDiffers` instead of bypassing
    /// cross-view `KeyStateMachine` consistency.
    #[test]
    fn forged_package_name_with_matching_hash_is_rejected_f1() {
        let e = engine();
        let mut forged = entry(&e, "entry", &[OWNER], &[]);
        let gk = forged.key.as_mut().unwrap();
        gk.package_name = "forged-pkg".into();
        gk.hash = lf_contract_key_hash(
            "forged-pkg",
            &["Keyed".into()],
            &["Registry".into()],
            &hash_value(&key("entry")).unwrap(),
        )
        .to_vec();
        let err =
            check_resolved_keys(&e, &[forged], &[lookup_n("entry", &[], 5)], &[], &[]).unwrap_err();
        assert!(
            matches!(err, Nonconformance::KeyDiffers(ref m) if m.contains("package_name")),
            "expected KeyDiffers mentioning package_name, got {err:?}"
        );
    }

    fn synth_keyed_dar(pkg_id: &str, pkg_name: &str, version: &str) -> lf_archive::LoadedDar {
        use lf_archive::proto::daml_lf_2::{
            self, def_data_type, expr, r#type, BuiltinCon, BuiltinType, DefDataType, DefTemplate,
            Expr, FieldWithType, InternedDottedName, Module, Package, PackageMetadata, Type,
            VarWithType,
        };
        let strs: Vec<String> = vec![
            "".into(),
            "M".into(),
            "Item".into(),
            "owner".into(),
            "this".into(),
            "key".into(),
            pkg_name.into(),
            version.into(),
        ];
        let dns = vec![
            InternedDottedName {
                segments_interned_str: vec![1],
            },
            InternedDottedName {
                segments_interned_str: vec![2],
            },
        ];
        let ex = |sum: expr::Sum| Expr {
            sum: Some(sum),
            ..Default::default()
        };
        let party_ty = Type {
            sum: Some(r#type::Sum::Builtin(r#type::Builtin {
                builtin: BuiltinType::Party as i32,
                args: vec![],
            })),
        };
        let owner_e = ex(expr::Sum::RecProj(Box::new(expr::RecProj {
            tycon: None,
            field_interned_str: 3,
            record: Some(Box::new(ex(expr::Sum::VarInternedStr(4)))),
        })));
        let list1 = |v: Expr| {
            ex(expr::Sum::Cons(Box::new(expr::Cons {
                r#type: None,
                front: vec![v],
                tail: Some(Box::new(ex(expr::Sum::Nil(expr::Nil { r#type: None })))),
            })))
        };
        let tmpl = DefTemplate {
            tycon_interned_dname: 1,
            param_interned_str: 4,
            precond: Some(ex(expr::Sum::BuiltinCon(BuiltinCon::ConTrue as i32))),
            signatories: Some(list1(owner_e.clone())),
            observers: Some(ex(expr::Sum::Nil(expr::Nil { r#type: None }))),
            key: Some(daml_lf_2::def_template::DefKey {
                r#type: Some(party_ty.clone()),
                key_expr: Some(owner_e),
                maintainers: Some(ex(expr::Sum::Abs(Box::new(expr::Abs {
                    param: vec![VarWithType {
                        var_interned_str: 5,
                        r#type: Some(party_ty.clone()),
                    }],
                    body: Some(Box::new(list1(ex(expr::Sum::VarInternedStr(5))))),
                })))),
            }),
            ..Default::default()
        };
        let item_data = DefDataType {
            name_interned_dname: 1,
            data_cons: Some(def_data_type::DataCons::Record(def_data_type::Fields {
                fields: vec![FieldWithType {
                    field_interned_str: 3,
                    r#type: Some(party_ty),
                }],
            })),
            ..Default::default()
        };
        lf_archive::LoadedDar {
            archive: lf_archive::DarArchive {
                main_dalf_name: format!("{pkg_name}.dalf"),
                main_package_id: pkg_id.into(),
                lf_version: "2.3".into(),
                package_name: Some(pkg_name.into()),
                package_version: Some(version.into()),
                manifest_name: Some(pkg_name.into()),
                manifest_version: Some(version.into()),
                dalfs: vec![],
                modules: vec!["M".into()],
                module_surfaces: vec![],
            },
            packages: std::collections::HashMap::from([(
                pkg_id.into(),
                Package {
                    modules: vec![Module {
                        name_interned_dname: 0,
                        data_types: vec![item_data],
                        templates: vec![tmpl],
                        ..Default::default()
                    }],
                    interned_strings: strs,
                    interned_dotted_names: dns,
                    metadata: Some(PackageMetadata {
                        name_interned_str: 6,
                        version_interned_str: 7,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )]),
            package_versions: std::collections::HashMap::from([(pkg_id.into(), "2.3".into())]),
            manifest_dalfs: vec![format!("{pkg_name}.dalf")],
        }
    }

    fn custom_entry(
        pkg_id: &str,
        pkg_name: &str,
        module: &str,
        entity: &str,
        key_val: &Value,
        maintainers: &[&str],
        ids: &[&str],
    ) -> KeyResolutionWithMaintainers {
        KeyResolutionWithMaintainers {
            key: Some(GlobalKey {
                template_id: Identifier {
                    package_id: pkg_id.into(),
                    module_name: vec![module.into()],
                    name: vec![entity.into()],
                }
                .encode_to_vec(),
                key: Versioned {
                    version: "2".into(),
                    payload: key_val.to_lf_value().encode_to_vec(),
                }
                .encode_to_vec(),
                package_name: pkg_name.into(),
                hash: lf_contract_key_hash(
                    pkg_name,
                    &[module.into()],
                    &[entity.into()],
                    &hash_value(key_val).unwrap(),
                )
                .to_vec(),
            }),
            maintainers: maintainers.iter().map(|s| s.to_string()).collect(),
            contract_ids: ids.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// U-65 (a): a single view querying two templates with distinct `package_name`s sharing
    /// identical `Module:Template` and key value must be approved (and fail `KeyDiffers` if
    /// `find` omits `package_name` matching or if one `package_name` is missing).
    #[test]
    fn same_view_queries_distinct_package_names_with_same_template_and_key_u65() {
        let pkg_a = "11".repeat(32);
        let pkg_b = "22".repeat(32);
        let mut e = Engine::empty();
        e.add_loaded_dar(&synth_keyed_dar(&pkg_a, "pkg-alpha", "1.0.0"));
        e.add_loaded_dar(&synth_keyed_dar(&pkg_b, "pkg-beta", "1.0.0"));
        let k = Value::Party(OWNER.into());

        // Distinct contract IDs across pkg-alpha and pkg-beta.
        let resolved = [
            custom_entry(&pkg_a, "pkg-alpha", "M", "Item", &k, &[OWNER], &["00aa"]),
            custom_entry(&pkg_b, "pkg-beta", "M", "Item", &k, &[OWNER], &["00bb"]),
        ];
        let lookups = [
            KeyLookup {
                package_name: "pkg-alpha".into(),
                template_id: "M:Item".into(),
                key: k.clone(),
                contract_ids: vec!["00aa".into()],
                limit: 5,
                missed_in_view: Vec::new(),
            },
            KeyLookup {
                package_name: "pkg-beta".into(),
                template_id: "M:Item".into(),
                key: k.clone(),
                contract_ids: vec!["00bb".into()],
                limit: 5,
                missed_in_view: Vec::new(),
            },
        ];
        assert_eq!(
            check_resolved_keys(&e, &resolved, &lookups, &[], &[]),
            Ok(())
        );

        // Even when both queries return empty contract_ids, both distinct package_names are matched.
        let resolved_empty = [
            custom_entry(&pkg_a, "pkg-alpha", "M", "Item", &k, &[OWNER], &[]),
            custom_entry(&pkg_b, "pkg-beta", "M", "Item", &k, &[OWNER], &[]),
        ];
        let lookups_empty = [
            KeyLookup {
                package_name: "pkg-alpha".into(),
                template_id: "M:Item".into(),
                key: k.clone(),
                contract_ids: vec![],
                limit: 5,
                missed_in_view: Vec::new(),
            },
            KeyLookup {
                package_name: "pkg-beta".into(),
                template_id: "M:Item".into(),
                key: k,
                contract_ids: vec![],
                limit: 5,
                missed_in_view: Vec::new(),
            },
        ];
        assert_eq!(
            check_resolved_keys(&e, &resolved_empty, &lookups_empty, &[], &[]),
            Ok(())
        );

        // Negative control: lookup for pkg-beta fails when only pkg-alpha is resolved.
        assert!(matches!(
            check_resolved_keys(&e, &resolved[..1], &lookups, &[], &[]),
            Err(Nonconformance::KeyDiffers(_))
        ));
    }

    /// U-65 (b): `required` and `allowed` (`EngineKey`) from distinct `package_name`s sharing
    /// `Module:Template` + key value are matched strictly by `package_name`.
    #[test]
    fn same_view_required_and_allowed_engine_keys_distinguish_package_name_u65() {
        let pkg_a = "11".repeat(32);
        let pkg_b = "22".repeat(32);
        let mut e = Engine::empty();
        e.add_loaded_dar(&synth_keyed_dar(&pkg_a, "pkg-alpha", "1.0.0"));
        e.add_loaded_dar(&synth_keyed_dar(&pkg_b, "pkg-beta", "1.0.0"));
        let k = Value::Party(OWNER.into());
        let resolved = [
            custom_entry(&pkg_a, "pkg-alpha", "M", "Item", &k, &[OWNER], &[]),
            custom_entry(&pkg_b, "pkg-beta", "M", "Item", &k, &[OWNER], &[]),
        ];
        let ek = |pkg_name: &str| EngineKey {
            package_name: pkg_name.into(),
            template_id: "M:Item".into(),
            key: k.clone(),
            maintainers: [OWNER.to_string()].into(),
        };

        // Positive controls: both required and both allowed approve.
        assert_eq!(
            check_resolved_keys(&e, &resolved, &[], &[ek("pkg-alpha"), ek("pkg-beta")], &[]),
            Ok(())
        );
        assert_eq!(
            check_resolved_keys(&e, &resolved, &[], &[], &[ek("pkg-alpha"), ek("pkg-beta")]),
            Ok(())
        );

        // Negative control (required): missing pkg-beta must NOT falsely match pkg-alpha's entry.
        assert!(matches!(
            check_resolved_keys(
                &e,
                &resolved[..1],
                &[],
                &[ek("pkg-alpha"), ek("pkg-beta")],
                &[]
            ),
            Err(Nonconformance::KeyDiffers(_))
        ));

        // Negative control (allowed): only pkg-alpha allowed cannot authorize a resolved pkg-beta entry.
        assert!(matches!(
            check_resolved_keys(&e, &resolved[1..], &[], &[], &[ek("pkg-alpha")]),
            Err(Nonconformance::KeyDiffers(_))
        ));
    }

    /// U-65 (c): upgraded `package_id`s sharing one `package_name` (`sdx006-v1` and `sdx006-v2`
    /// -> `"sdx006-pkg"`) resolve to the SAME `GlobalKey` entry (Canton `GlobalKey` semantics).
    #[test]
    fn package_upgrade_same_package_name_shares_global_key_entry_u65() {
        let base =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/fixtures");
        let dar_v1 = base.join("sdx006-v1/target/sdx006-pkg.dar");
        let dar_v2 = base.join("sdx006-v2/target/sdx006-pkg.dar");
        let mut e = Engine::load(&dar_v1).unwrap();
        let pkg_v1 = e.world.main_package_id().to_string();
        let loaded_v2 = lf_archive::load_dar_file(&dar_v2).unwrap();
        let pkg_v2 = loaded_v2.archive.main_package_id.clone();
        assert_ne!(pkg_v1, pkg_v2);
        e.add_loaded_dar(&loaded_v2);

        let k = key("t1");
        let entry_v1 = custom_entry(
            &pkg_v1,
            "sdx006-pkg",
            "Main",
            "Vault",
            &k,
            &[OWNER],
            &["00aa"],
        );
        let entry_v2 = custom_entry(
            &pkg_v2,
            "sdx006-pkg",
            "Main",
            "Vault",
            &k,
            &[OWNER],
            &["00aa"],
        );
        assert_eq!(
            entry_v1.key.as_ref().unwrap().hash,
            entry_v2.key.as_ref().unwrap().hash,
            "Canton GlobalKey hash commits to package_name, not package_id"
        );
        let lk = KeyLookup {
            package_name: "sdx006-pkg".into(),
            template_id: "Main:Vault".into(),
            key: k.clone(),
            contract_ids: vec!["00aa".into()],
            limit: 2,
            missed_in_view: Vec::new(),
        };
        let ek = EngineKey {
            package_name: "sdx006-pkg".into(),
            template_id: "Main:Vault".into(),
            key: k,
            maintainers: [OWNER.to_string()].into(),
        };

        // Both v1-tagged and v2-tagged GlobalKey entries match lookup & EngineKey sharing "sdx006-pkg".
        assert_eq!(
            check_resolved_keys(
                &e,
                std::slice::from_ref(&entry_v1),
                std::slice::from_ref(&lk),
                std::slice::from_ref(&ek),
                &[]
            ),
            Ok(())
        );
        assert_eq!(
            check_resolved_keys(
                &e,
                std::slice::from_ref(&entry_v2),
                std::slice::from_ref(&lk),
                std::slice::from_ref(&ek),
                &[]
            ),
            Ok(())
        );

        // Negative control: listing both v1 and v2 entries for the same GlobalKey is a duplicate key.
        assert!(matches!(
            check_resolved_keys(&e, &[entry_v1, entry_v2], &[lk], &[], &[]),
            Err(Nonconformance::KeyDiffers(ref m)) if m.contains("duplicate")
        ));
    }
}
