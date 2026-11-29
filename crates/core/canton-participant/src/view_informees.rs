//! The informees of a view against the ones its action gives (internal review P-10; part of Canton's model conformance check).
//!
//! [CANTON-NOTE: SEMANTICS] `ModelConformanceChecker.checkView` rebuilds each view from the reinterpreted transaction and requires it to
//! equal the received one, so a view that names an informee its action does not give is refused. The conformance check
//! (`view_conformance`) replays the action; this module compares what the replay gives with what the view says.
use crate::view_conformance::{
    stated_signatories, stated_stakeholders, unversioned_fat, Nonconformance,
};
use crate::view_receive::RevealedView;
use crate::view_validation::HostsOf;
use canton_proto::com::digitalasset::canton::protocol::v31::view_participant_data::KeyResolutionWithMaintainers;
use canton_proto::com::digitalasset::daml::lf::transaction::{FatContractInstance, Versioned};
use canton_proto::com::digitalasset::daml::lf::value::Identifier;
use lf_eval::engine::EngineEvent;
use prost::Message;
use std::collections::{BTreeMap, BTreeSet};

/// Context for deriving the informees of a replayed exercise view (`replayed_core_informees`).
#[derive(Default)]
pub(crate) struct InformeeContext<'a> {
    pub has_subviews: bool,
    /// Admin party (`submitting_participant_uid`) when decomposing a root view; `None` for a subview.
    pub root_admin: Option<&'a str>,
    pub hosts_of: Option<&'a HostsOf<'a>>,
    pub resolved_keys: &'a [KeyResolutionWithMaintainers],
}

/// The informees the nodes of a view's core give (`Node.informeesOfNode` and the confirming parties of each node), as far as the replay tells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreInformees {
    /// The core is the whole replayed subtree: these are its informees.
    Exact(BTreeSet<String>),
    /// The view has subviews, whose nodes the replay does not tell from the core's: the core's informees are among these.
    AtMost(BTreeSet<String>),
    /// The replay leaves out nodes (a rollback, a key lookup): no bound is known.
    Unknown,
}

/// Checks that a view's informees are the ones its core gives, plus the submitting participant's admin party (`admin`) for a root view.
///
/// [CANTON-NOTE: SEMANTICS] `ModelConformanceChecker.checkView` rebuilds the view from the reinterpreted transaction and requires it to equal
/// the received one; the informees of a view are those of the nodes of its core (`TransactionViewDecompositionFactory`: a subview's informees
/// stay in the subview), and a root node's confirming parties include the admin party. An informee no node gives is refused.
///
/// [CANTON-NOTE: LIMITATION] For a view with subviews, exact core decomposition requires `hosts_of` and no rollbacks or key lookups;
/// otherwise the replayed union (`AtMost`) or `Unknown` is checked.
pub fn check_informees(
    view: &RevealedView,
    core: &CoreInformees,
    admin: Option<&str>,
) -> Result<(), Nonconformance> {
    let stated: BTreeSet<String> = view.common_data.informees.iter().cloned().collect();
    let with_admin = |set: &BTreeSet<String>| {
        let mut set = set.clone();
        set.extend(admin.map(str::to_string));
        set
    };
    match core {
        CoreInformees::Exact(given) if stated != with_admin(given) => {
            Err(Nonconformance::InformeesDiffer(format!(
                "the view says {stated:?}, the action gives {:?}",
                with_admin(given)
            )))
        }
        CoreInformees::AtMost(bound) => match stated.difference(&with_admin(bound)).next() {
            Some(extra) => Err(Nonconformance::InformeesDiffer(format!(
                "{extra} is an informee of the view but of no node of its action"
            ))),
            None => Ok(()),
        },
        // [CANTON-NOTE: DEFENSIVE] Reached only for unsupported action descriptions (rejected earlier in `check_one`),
        // missing/undecodable `resolved_keys` entries (rejected earlier in `check_resolved_keys`), or if the replay
        // lacks a node's contract (Daml 3.x forbids `EffectfulRollback` creates inside `try`, `ContractStateMachine.scala:469-486`).
        CoreInformees::Unknown => Ok(()),
        CoreInformees::Exact(_) => Ok(()),
    }
}

/// The informees of a create or a fetch view's one node, from the contract it carries (authenticated by [`check_view`] or [`check_fetch_view`]):
/// a create's stakeholders, a fetch's signatories and actors.
pub fn single_node_informees(view: &RevealedView) -> Result<CoreInformees, Nonconformance> {
    use canton_proto::com::digitalasset::canton::protocol::v31::action_description::Description;
    let contract_of = |bytes: &[u8]| -> Result<FatContractInstance, Nonconformance> {
        let (data, _) = unversioned_fat(bytes)?;
        FatContractInstance::decode(data.as_slice())
            .map_err(|e| Nonconformance::Malformed(e.to_string()))
    };
    let data = &view.participant_data;
    match data
        .action_description
        .as_ref()
        .and_then(|a| a.description.as_ref())
    {
        Some(Description::Create(_)) => {
            let mut out = BTreeSet::new();
            for created in &data.created_core {
                out.extend(stated_stakeholders(&contract_of(&created.contract)?));
            }
            Ok(CoreInformees::Exact(out))
        }
        Some(Description::Fetch(fetch)) => {
            let mut out: BTreeSet<String> = fetch.actors.iter().cloned().collect();
            for input in &data.core_inputs {
                out.extend(stated_signatories(&contract_of(&input.contract)?));
            }
            Ok(CoreInformees::Exact(out))
        }
        _ => Ok(CoreInformees::Unknown),
    }
}

pub(crate) fn event_depth(event: &EngineEvent) -> usize {
    match event {
        EngineEvent::Create { depth, .. }
        | EngineEvent::Fetch { depth, .. }
        | EngineEvent::Exercise { depth, .. } => *depth,
    }
}

fn event_tree(events: &[EngineEvent]) -> Vec<Vec<usize>> {
    let mut children = vec![Vec::new(); events.len()];
    let mut open_exercises: Vec<usize> = Vec::new();
    for (idx, event) in events.iter().enumerate() {
        let depth = event_depth(event);
        if let Some(parent_depth) = depth.checked_sub(1) {
            if let Some(&parent) = open_exercises.get(parent_depth) {
                children[parent].push(idx);
            }
        }
        if matches!(event, EngineEvent::Exercise { .. }) {
            if open_exercises.len() <= depth {
                open_exercises.resize(depth + 1, idx);
            }
            open_exercises[depth] = idx;
        }
    }
    children
}

pub(crate) fn node_informees(
    replay: &lf_eval::engine::Engine,
    event: &EngineEvent,
) -> Option<BTreeSet<String>> {
    let (id, consuming, parties): (&str, bool, Vec<String>) = match event {
        EngineEvent::Create { contract_id, .. } => (contract_id, true, Vec::new()),
        EngineEvent::Exercise {
            contract_id,
            consuming,
            actors,
            observers,
            ..
        } => (
            contract_id,
            *consuming,
            actors.iter().chain(observers).cloned().collect(),
        ),
        EngineEvent::Fetch {
            contract_id,
            authorizers,
            ..
        } => (contract_id, false, authorizers.clone()),
    };
    let contract = replay.contract(id)?;
    let mut out = BTreeSet::new();
    out.extend(contract.signatories.iter().cloned());
    if consuming {
        out.extend(contract.observers.iter().cloned());
    }
    out.extend(parties);
    Some(out)
}

fn lookup_maintainers(
    resolved_keys: &[KeyResolutionWithMaintainers],
    lookups: &[lf_eval::engine::KeyLookup],
) -> Option<BTreeSet<String>> {
    // [CANTON-NOTE: SEMANTICS] Match `GlobalKey` by `(package_name, template_id, key_payload)` (U-65)
    // so distinct packages sharing `Module:Template` and key value resolve their own maintainers.
    let mut decoded: Vec<(&str, String, Vec<u8>, &[String])> = Vec::new();
    for r in resolved_keys {
        let key = r.key.as_ref()?;
        let id = Identifier::decode(key.template_id.as_slice()).ok()?;
        let versioned = Versioned::decode(key.key.as_slice()).ok()?;
        let template = format!("{}:{}", id.module_name.join("."), id.name.join("."));
        decoded.push((
            &key.package_name,
            template,
            versioned.payload,
            &r.maintainers,
        ));
    }
    let mut out = BTreeSet::new();
    for kl in lookups {
        let payload = kl.key.to_lf_value().encode_to_vec();
        let (_, _, _, maintainers) = decoded.iter().find(|(pn, t, p, _)| {
            *pn == kl.package_name && *t == kl.template_id && *p == payload
        })?;
        out.extend(maintainers.iter().cloned());
    }
    Some(out)
}

/// `[CANTON-NOTE: SEMANTICS]` `TransactionViewDecompositionFactory.scala:131, 402-413`: resolve hosted participant UIDs for each
/// informee (unhosted informees map to an empty participant set instead of failing open with `AtMost`).
fn hosting_participants(
    informees: &BTreeSet<String>,
    hosts_of: &HostsOf<'_>,
    root_admin: Option<&str>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for party in informees {
        if let Some((_, hosts)) = hosts_of(party) {
            if !hosts.is_empty() {
                out.extend(hosts.into_iter().map(|(uid, _)| uid));
                continue;
            }
        }
        if root_admin == Some(party.as_str()) {
            out.insert(party.clone());
        }
    }
    out
}

/// The informees of the view's own core (Canton `TransactionViewDecompositionFactory` when `hosts_of` is given and no rollbacks/key lookups
/// occurred) or the full upper bound across replayed nodes.
pub(crate) fn replayed_core_informees(
    replay: &lf_eval::engine::Engine,
    ctx: &InformeeContext<'_>,
) -> CoreInformees {
    let events = replay.events();
    let mut per_node = Vec::with_capacity(events.len());
    let mut all_informees = BTreeSet::new();
    for event in events {
        let Some(informees) = node_informees(replay, event) else {
            return CoreInformees::Unknown;
        };
        all_informees.extend(informees.iter().cloned());
        per_node.push(informees);
    }
    if !replay.key_lookups().is_empty() {
        let Some(maintainers) = lookup_maintainers(ctx.resolved_keys, replay.key_lookups()) else {
            return CoreInformees::Unknown;
        };
        all_informees.extend(maintainers);
    }
    if !replay.rolled_back().is_empty() {
        for group in replay.rolled_back() {
            for event in &group.events {
                let Some(informees) = node_informees(replay, event) else {
                    return CoreInformees::Unknown;
                };
                all_informees.extend(informees);
            }
        }
        return CoreInformees::AtMost(all_informees);
    }
    if !ctx.has_subviews {
        return CoreInformees::Exact(all_informees);
    }
    if !replay.key_lookups().is_empty() {
        return CoreInformees::AtMost(all_informees);
    }
    let Some(hosts) = ctx.hosts_of else {
        return CoreInformees::AtMost(all_informees);
    };
    if per_node.is_empty() {
        return CoreInformees::Exact(BTreeSet::new());
    }
    let children = event_tree(events);
    let nodes: Vec<crate::view_tree::DecompNode> = per_node
        .iter()
        .enumerate()
        .map(|(i, informees)| {
            let participants = if i == 0 {
                let mut root_with_admin = informees.clone();
                if let Some(admin) = ctx.root_admin {
                    root_with_admin.insert(admin.to_string());
                }
                hosting_participants(&root_with_admin, hosts, ctx.root_admin)
            } else {
                hosting_participants(informees, hosts, None)
            };
            crate::view_tree::DecompNode {
                informees: informees.clone(),
                participants,
                children: children[i].clone(),
                is_rollback: false,
            }
        })
        .collect();
    CoreInformees::Exact(crate::view_tree::core_informees_of_root(&nodes, 0))
}

/// Read-only partition of transaction recipient participants into submitting, confirming, and
/// observer-only roles (`S-DIAG-001`).
///
/// [CANTON-NOTE: SEMANTICS] Per Canton 3.7.2 (`TrafficCostEstimator.scala:432-479` and
/// `TransactionConfirmationResponsesFactory`), only the submitting participant (whose admin party
/// confirms the root view) and participants hosting at least one confirming party with `SUBMISSION`
/// (`1`) or `CONFIRMATION` (`2`) permission send confirmation responses. Participants that only host
/// non-confirming informees (observers / choice observers) or hold `OBSERVATION` (`3`) permission
/// only never send a confirmation response and pay `0` response traffic.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParticipantRolePartition {
    /// Submitting participant in normalized `PAR::<uid>` form.
    pub submitting_participant: String,
    /// Non-submitting participants that host >= 1 confirming party with `SUBMISSION`/`CONFIRMATION`.
    pub confirming_participants: BTreeSet<String>,
    /// Non-submitting, non-confirming participants that host >= 1 informee party.
    pub observer_only_participants: BTreeSet<String>,
    /// Confirming parties grouped by normalized `PAR::<uid>` host (for response sizing).
    pub confirmers_by_participant: BTreeMap<String, BTreeSet<String>>,
}

/// Classifies participants hosting `informee_parties` and `confirming_parties` into disjoint
/// submitting, confirming, and observer-only sets (`S-DIAG-001`).
///
/// [CANTON-NOTE: INVARIANT] Output sets are strictly disjoint:
/// - `submitting_participant` never appears in `confirming_participants` or `observer_only_participants`.
/// - A participant hosting both a confirming party and an observer party appears ONLY in
///   `submitting_participant` or `confirming_participants`, never in `observer_only_participants`.
pub fn partition_participant_roles(
    submitting_participant: &str,
    informee_parties: &BTreeSet<String>,
    confirming_parties: &BTreeSet<String>,
    hosting: &BTreeMap<String, (u32, Vec<(String, i32)>)>,
) -> ParticipantRolePartition {
    let submitting = crate::routing::format_participant_member(submitting_participant);
    let mut confirming_participants = BTreeSet::new();
    let mut observer_only_participants = BTreeSet::new();
    let mut confirmers_by_participant: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for party in confirming_parties {
        let Some((_, hosts)) = hosting.get(party) else {
            continue;
        };
        for (host, perm) in hosts {
            let member = crate::routing::format_participant_member(host);
            if member.is_empty() {
                continue;
            }
            if *perm == crate::routing::SUBMISSION || *perm == crate::routing::CONFIRMATION {
                confirmers_by_participant
                    .entry(member.clone())
                    .or_default()
                    .insert(party.clone());
                if member != submitting {
                    confirming_participants.insert(member);
                }
            }
        }
    }

    for party in informee_parties {
        let Some((_, hosts)) = hosting.get(party) else {
            continue;
        };
        for (host, _perm) in hosts {
            let member = crate::routing::format_participant_member(host);
            if member.is_empty()
                || member == submitting
                || confirming_participants.contains(&member)
            {
                continue;
            }
            observer_only_participants.insert(member);
        }
    }

    ParticipantRolePartition {
        submitting_participant: submitting,
        confirming_participants,
        observer_only_participants,
        confirmers_by_participant,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_tree_attaches_children_to_nearest_open_exercise() {
        let dummy_val = lf_eval::Value::Unit;
        let events = vec![
            EngineEvent::Exercise {
                contract_id: "root".into(),
                choice: "Start".into(),
                consuming: false,
                actors: vec!["alice".into()],
                depth: 0,
                argument: dummy_val.clone(),
                result: None,
                interface_id: None,
                observers: vec![],
            },
            EngineEvent::Create {
                contract_id: "hop".into(),
                template_id: "T".into(),
                depth: 1,
            },
            EngineEvent::Exercise {
                contract_id: "hop".into(),
                choice: "Forward".into(),
                consuming: true,
                actors: vec!["alice".into()],
                depth: 1,
                argument: dummy_val,
                result: None,
                interface_id: None,
                observers: vec![],
            },
            EngineEvent::Create {
                contract_id: "note".into(),
                template_id: "N".into(),
                depth: 2,
            },
        ];
        let tree = event_tree(&events);
        assert_eq!(tree[0], vec![1, 2]);
        assert!(tree[1].is_empty());
        assert_eq!(tree[2], vec![3]);
        assert!(tree[3].is_empty());
    }

    #[test]
    fn lookup_maintainers_extracts_maintainers_of_resolved_key_lookups() {
        let key_val = lf_eval::Value::Party("bank".into());
        let resolved = KeyResolutionWithMaintainers {
            key: Some(
                canton_proto::com::digitalasset::canton::protocol::v31::GlobalKey {
                    template_id: Identifier {
                        package_id: "pkg".into(),
                        module_name: vec!["Mod".into()],
                        name: vec!["Keyed".into()],
                    }
                    .encode_to_vec(),
                    key: Versioned {
                        version: "1".to_string(),
                        payload: key_val.to_lf_value().encode_to_vec(),
                    }
                    .encode_to_vec(),
                    hash: vec![1; 32],
                    package_name: "p".into(),
                },
            ),
            maintainers: vec!["bank::1220aa".into()],
            contract_ids: vec![],
        };
        let lookups = vec![lf_eval::engine::KeyLookup {
            package_name: "p".into(),
            template_id: "Mod:Keyed".into(),
            key: key_val,
            contract_ids: vec![],
            limit: 1,
            missed_in_view: Vec::new(),
        }];
        let got = lookup_maintainers(&[resolved], &lookups).unwrap();
        assert_eq!(got, ["bank::1220aa".to_string()].into_iter().collect());
    }

    /// U-65: `lookup_maintainers` must disambiguate `resolved_keys` by `package_name` when two
    /// packages share identical `Module:Template` and key value but have different maintainers.
    #[test]
    fn lookup_maintainers_disambiguates_same_template_and_key_by_package_name_u65() {
        let key_val = lf_eval::Value::Party("shared::1220".into());
        let mk_resolved = |pkg_id: &str, pkg_name: &str, maintainer: &str, hash_byte: u8| {
            KeyResolutionWithMaintainers {
                key: Some(
                    canton_proto::com::digitalasset::canton::protocol::v31::GlobalKey {
                        template_id: Identifier {
                            package_id: pkg_id.into(),
                            module_name: vec!["Mod".into()],
                            name: vec!["Keyed".into()],
                        }
                        .encode_to_vec(),
                        key: Versioned {
                            version: "2".to_string(),
                            payload: key_val.to_lf_value().encode_to_vec(),
                        }
                        .encode_to_vec(),
                        hash: vec![hash_byte; 32],
                        package_name: pkg_name.into(),
                    },
                ),
                maintainers: vec![maintainer.into()],
                contract_ids: vec![],
            }
        };
        let resolved = [
            mk_resolved("pkg-a-id", "pkg-a", "alice::1220aa", 1),
            mk_resolved("pkg-b-id", "pkg-b", "bob::1220bb", 2),
        ];
        let lk_a = lf_eval::engine::KeyLookup {
            package_name: "pkg-a".into(),
            template_id: "Mod:Keyed".into(),
            key: key_val.clone(),
            contract_ids: vec![],
            limit: 1,
            missed_in_view: Vec::new(),
        };
        let lk_b = lf_eval::engine::KeyLookup {
            package_name: "pkg-b".into(),
            template_id: "Mod:Keyed".into(),
            key: key_val.clone(),
            contract_ids: vec![],
            limit: 1,
            missed_in_view: Vec::new(),
        };
        let lk_unknown = lf_eval::engine::KeyLookup {
            package_name: "pkg-c".into(),
            template_id: "Mod:Keyed".into(),
            key: key_val,
            contract_ids: vec![],
            limit: 1,
            missed_in_view: Vec::new(),
        };

        // Querying only pkg-b returns bob (NOT pkg-a's alice).
        assert_eq!(
            lookup_maintainers(&resolved, std::slice::from_ref(&lk_b)),
            Some(["bob::1220bb".to_string()].into_iter().collect())
        );
        // Querying both pkg-a and pkg-b returns both maintainers.
        assert_eq!(
            lookup_maintainers(&resolved, &[lk_a, lk_b]),
            ["alice::1220aa".to_string(), "bob::1220bb".to_string()]
                .into_iter()
                .collect::<BTreeSet<_>>()
                .into()
        );
        // Querying an unresolved package_name returns None.
        assert_eq!(lookup_maintainers(&resolved, &[lk_unknown]), None);
    }

    /// FO-F6 (A4): a single-view exercise with a key lookup (`!has_subviews && rolled_back.is_empty()`) must return
    /// `CoreInformees::Exact` so omitting an informee fails `check_informees` with `InformeesDiffer` (catches `M-A4-atmost-fallback`).
    #[test]
    fn key_lookup_exercise_without_subviews_uses_exact_informees_a4() {
        use canton_proto::com::digitalasset::canton::protocol::v30::ViewCommonData;
        use canton_proto::com::digitalasset::canton::protocol::v31::GlobalKey;
        use canton_proto::com::digitalasset::canton::protocol::v32::ViewParticipantData;
        let dar = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../contracts/fixtures/keyed/target/keyed-vault.dar");
        let world = lf_eval::World::open(&dar).unwrap();
        let pkg = world.main_package_id().to_string();
        let owner = "erin::1220abcd";
        let admin = "p1::1220admin";
        let key_val = lf_eval::Value::Record {
            tycon: Some("DA.Types:Tuple2".into()),
            fields: vec![
                ("_1".into(), lf_eval::Value::Party(owner.into())),
                ("_2".into(), lf_eval::Value::Text("entry".into())),
            ],
        };
        let mut replay = lf_eval::engine::Engine::new(&world);
        replay
            .import_contract(lf_eval::engine::Contract {
                contract_id: "00aa".into(),
                package_id: pkg.clone(),
                template_id: "Keyed:Registry".into(),
                payload: lf_eval::Value::Record {
                    tycon: Some("Keyed:Registry".into()),
                    fields: vec![
                        ("owner".into(), lf_eval::Value::Party(owner.into())),
                        ("name".into(), lf_eval::Value::Text("entry".into())),
                        ("payload".into(), lf_eval::Value::Text("hello".into())),
                    ],
                },
                signatories: vec![owner.into()],
                observers: vec![],
                active: true,
                key: None,
            })
            .unwrap();
        let arg = lf_eval::Value::Record {
            tycon: None,
            fields: vec![("wanted".into(), key_val.clone())],
        };
        replay
            .exercise_as(&[owner], "00aa", "ReadByKey", &arg)
            .unwrap();
        assert!(!replay.key_lookups().is_empty());

        let resolved = KeyResolutionWithMaintainers {
            key: Some(GlobalKey {
                template_id: Identifier {
                    package_id: pkg,
                    module_name: vec!["Keyed".into()],
                    name: vec!["Registry".into()],
                }
                .encode_to_vec(),
                key: Versioned {
                    version: "2".into(),
                    payload: key_val.to_lf_value().encode_to_vec(),
                }
                .encode_to_vec(),
                hash: vec![1; 32],
                package_name: "keyed-vault".into(),
            }),
            maintainers: vec![owner.into()],
            contract_ids: vec!["00aa".into()],
        };
        let core = replayed_core_informees(
            &replay,
            &InformeeContext {
                has_subviews: false,
                root_admin: Some(admin),
                hosts_of: None,
                resolved_keys: &[resolved],
            },
        );
        assert_eq!(
            core,
            CoreInformees::Exact(BTreeSet::from([owner.to_string()])),
            "key-lookup view with no subviews must yield CoreInformees::Exact, not AtMost"
        );

        let make_view = |informees: Vec<String>| RevealedView {
            position: vec![vec![]],
            view_hash: vec![0; 32],
            common_data: ViewCommonData {
                informees,
                ..Default::default()
            },
            participant_data: ViewParticipantData::default(),
            has_subviews: false,
        };
        // Positive control: full informees (owner + root admin) pass.
        assert_eq!(
            check_informees(
                &make_view(vec![owner.into(), admin.into()]),
                &core,
                Some(admin)
            ),
            Ok(())
        );
        // Negative control: omitting 1 informee (owner) MUST be rejected with InformeesDiffer.
        let omitted = check_informees(&make_view(vec![admin.into()]), &core, Some(admin));
        assert!(
            matches!(omitted, Err(Nonconformance::InformeesDiffer(_))),
            "omitting an informee from a single-view key-lookup exercise must fail InformeesDiffer, got {omitted:?}"
        );
    }

    #[test]
    fn partition_participant_roles_keeps_sets_disjoint_and_respects_permissions() {
        let informees: BTreeSet<String> = ["alice", "bob", "charlie", "dave"]
            .into_iter()
            .map(String::from)
            .collect();
        let confirming: BTreeSet<String> = ["alice", "bob", "dave"]
            .into_iter()
            .map(String::from)
            .collect();
        let mut hosting: BTreeMap<String, (u32, Vec<(String, i32)>)> = BTreeMap::new();
        hosting.insert("alice".into(), (1, vec![("p1::ns".into(), 1)]));
        // p2 hosts signatory bob (CONFIRMATION) AND observer charlie -> confirming ONLY
        hosting.insert("bob".into(), (1, vec![("p2::ns".into(), 2)]));
        hosting.insert(
            "charlie".into(),
            (1, vec![("p2::ns".into(), 3), ("p3::ns".into(), 1)]),
        );
        // p4 hosts signatory dave with OBSERVATION-only permission -> observer-only!
        hosting.insert("dave".into(), (1, vec![("p4::ns".into(), 3)]));

        let part = partition_participant_roles("p1::ns", &informees, &confirming, &hosting);
        assert_eq!(part.submitting_participant, "PAR::p1::ns");
        assert_eq!(
            part.confirming_participants,
            BTreeSet::from(["PAR::p2::ns".to_string()])
        );
        assert_eq!(
            part.observer_only_participants,
            BTreeSet::from(["PAR::p3::ns".to_string(), "PAR::p4::ns".to_string()])
        );
        assert!(!part.confirming_participants.contains("PAR::p1::ns"));
        assert!(!part.observer_only_participants.contains("PAR::p1::ns"));
        assert!(!part.observer_only_participants.contains("PAR::p2::ns"));
    }
}
