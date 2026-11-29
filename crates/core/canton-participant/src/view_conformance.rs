//! The model conformance a receiving participant runs on a created contract (G5 5.6h, S-NET-016): it replays the `create` in
//! its own engine (`lf-eval`) instead of trusting the sender.
//!
//! [CANTON-NOTE: SEMANTICS] For a view whose core creates a contract, the receiving participant has to be convinced that the
//! contract is one the template *really* produces:
//! - the **template exists** in a package it has (the id names a package of the DAR it loaded) and the arguments decode against
//!   the template's record type;
//! - the **`ensure` clause** holds for the arguments;
//! - the **signatories and observers** the template computes from the arguments are exactly the ones the contract states (the
//!   stakeholders are the signatories and the observers);
//! - the **contract id** is the one derived from the contract (`UnicumGenerator`: the contract salt in the authentication data, the
//!   creation time, the metadata and the LF contract hash of the arguments), and the **contract salt** itself is the one the view's
//!   position, the transaction's uuid, the synchronizer and the mediator group give.
//!
//! [CANTON-NOTE: LIMITATION] Create, exercise (with subviews) and fetch views are checked field by field, not by comparing the view
//! with one rebuilt from the replay (`ModelConformanceChecker`: `view == reconstructedView`); what each check leaves out is stated on
//! it (`check_resolved_keys`, `check_discriminators`, `check_quorums`, `stated_key`, `check_fetch_view`). Not checked here or by the
//! caller (`view_decision::check_one`): that the submitter may act as the authorizers (`AuthorizationValidator`) and that the ledger
//! time and preparation time are within the synchronizer's tolerances of the sequencing time (`TimeValidator`).
use crate::contract_id::{
    contract_id_suffix, contract_salt, derive_contract_discriminator, derive_node_seed,
    lf_contract_hash, unicum, HashValue, KeyInputs, SaltInputs, UnicumInputs,
};
use crate::topology_wire::unversioned;
use crate::view_receive::RevealedView;
use canton_proto::com::digitalasset::canton::protocol::v30::{
    CommonMetadata, ContractAuthenticationData,
};
use canton_proto::com::digitalasset::daml::lf::transaction::{FatContractInstance, Versioned};
use lf_archive::ModuleSurface;
use lf_eval::codec::RecordSchema;
use lf_eval::{Value, World};

use std::collections::BTreeSet;

mod exercise;
mod keys;
mod replay;

pub use exercise::{
    check_exercise_view, check_exercise_view_in_request, check_exercise_view_placed,
    check_exercise_view_placed_with_subviews, check_exercise_view_with_topology, check_fetch_view,
    ConformingExercise,
};
pub(crate) use exercise::{check_exercise_view_with_events, check_fetch_view_with_trace};
pub use keys::{check_resolved_keys, EngineKey};
pub(crate) use keys::{
    check_resolved_keys_in_view, stated_signatories, stated_stakeholders, InputKeyMap, KeyAction,
    ResolvedKeyContext, ViewKeyTrace,
};

use exercise::authenticate_stored;
use keys::view_key_resolutions;
use replay::{replay_contract, replay_contract_in, Replayed};

/// The packages and surfaces of a DAR, which is what this participant's engine knows.
pub struct Engine {
    pub world: World,
    pub surfaces: Vec<ModuleSurface>,
    /// The ledger time (microseconds) of the request being checked: a replayed choice that reads the time gets this
    /// (`Engine::set_time_micros`). Set by the caller before it checks the views of a request.
    ledger_time: std::cell::Cell<i64>,
}

impl Engine {
    /// The ledger time the replays of the next views read (see the field).
    pub fn set_ledger_time(&self, micros: i64) {
        self.ledger_time.set(micros);
    }

    /// Creates an empty conformance engine with no loaded DARs (for zero-DAR participant boot).
    pub fn empty() -> Self {
        Engine {
            ledger_time: std::cell::Cell::new(0),
            world: World::empty(),
            surfaces: Vec::new(),
        }
    }

    pub fn load(dar: &std::path::Path) -> Result<Self, String> {
        let shared = lf_archive::load_shared_dar_file(dar).map_err(|e| e.to_string())?;
        Self::from_shared_dar(&shared)
    }

    /// Builds a conformance engine from a pre-parsed [`lf_archive::SharedLoadedDar`], sharing
    /// decoded [`std::sync::Arc`] package ASTs without re-parsing the archive (`M-008`).
    pub fn from_shared_dar(loaded: &lf_archive::SharedLoadedDar) -> Result<Self, String> {
        Ok(Engine {
            ledger_time: std::cell::Cell::new(0),
            world: World::from_shared_dar(loaded).map_err(|e| e.to_string())?,
            surfaces: loaded.archive.module_surfaces.clone(),
        })
    }

    /// Loads additional packages and module surfaces from a [`lf_archive::SharedLoadedDar`],
    /// sharing decoded [`std::sync::Arc`] package ASTs (`M-008`).
    pub fn add_shared_dar(&mut self, loaded: &lf_archive::SharedLoadedDar) -> Vec<String> {
        let ids = self.world.add_shared_dar(loaded);
        self.merge_surfaces(&loaded.archive.module_surfaces);
        ids
    }

    /// Loads additional packages and module surfaces from a pre-parsed [`lf_archive::LoadedDar`].
    pub fn add_loaded_dar(&mut self, loaded: &lf_archive::LoadedDar) -> Vec<String> {
        let ids = self.world.add_loaded_dar(loaded);
        self.merge_surfaces(&loaded.archive.module_surfaces);
        ids
    }

    fn merge_surfaces(&mut self, module_surfaces: &[ModuleSurface]) {
        for surface in module_surfaces {
            if let Some(existing) = self.surfaces.iter_mut().find(|s| s.name == surface.name) {
                for tmpl in &surface.templates {
                    if !existing.templates.iter().any(|t| t.name == tmpl.name) {
                        existing.templates.push(tmpl.clone());
                    }
                }
            } else {
                self.surfaces.push(surface.clone());
            }
        }
    }

    /// Loads additional packages and module surfaces from `dar` into this participant's engine.
    pub fn add_dar(&mut self, dar: &std::path::Path) -> Result<Vec<String>, String> {
        let loaded = lf_archive::load_shared_dar_file(dar).map_err(|e| e.to_string())?;
        Ok(self.add_shared_dar(&loaded))
    }

    /// Whether `package_id` is loaded in this participant's DAR store (`BaseTopologySnapshot.scala:145-150`).
    pub fn knows_package(&self, package_id: &str) -> bool {
        lf_eval::typed_json::Types::new(&self.world).knows_package(package_id)
    }
}

/// Why a created contract is not accepted.
#[derive(Debug, PartialEq, Eq)]
pub enum Nonconformance {
    Malformed(String),
    UnknownPackage(String),
    UnknownTemplate(String),
    ArgumentsDoNotDecode(String),
    EnsureFalse,
    EngineError(String),
    SignatoriesDiffer {
        computed: Vec<String>,
        stated: Vec<String>,
    },
    StakeholdersDiffer {
        computed: Vec<String>,
        stated: Vec<String>,
    },
    ContractSaltDiffers,
    ContractIdDiffers,
    /// The contract's key (its presence or its maintainers) is not the one the template and the arguments give.
    KeyDiffers(String),
    /// The view's quorums are not the ones its action and contracts give.
    QuorumsDiffer(String),
    /// The discriminator in a created contract's id is not the one its node seed, the preparation time and its stakeholders give.
    DiscriminatorDiffers {
        contract_id: String,
    },
    Unsupported(String),
    UnknownChoice(String),
    ActorsDiffer {
        computed: Vec<String>,
        stated: Vec<String>,
    },
    /// The view describes an action the engine does not reproduce.
    ActionDiffers(String),
    /// The view's informees are not the ones its action gives.
    InformeesDiffer(String),
}

/// `Module:Entity` split into the dotted-name segments LF hashes.
fn segments(dotted: &str) -> Vec<String> {
    dotted.split('.').map(str::to_string).collect()
}

/// A labelled engine value in the form the contract hash takes.
fn hash_value(value: &Value) -> Result<HashValue, Nonconformance> {
    let unsupported = |what: &str| {
        Nonconformance::EngineError(format!("a value this participant cannot hash yet: {what}"))
    };
    Ok(match value {
        Value::Party(p) => HashValue::Party(p.clone()),
        Value::Text(t) => HashValue::Text(t.clone()),
        Value::Bool(b) => HashValue::Bool(*b),
        Value::Int64(i) => HashValue::Int64(*i),
        Value::Unit => HashValue::Unit,
        Value::Numeric { coeff, scale } => {
            // the hash covers the unscaled integer of a number at the scale of its type; `Numeric 10` is the one used here
            if *scale != 10 {
                return Err(unsupported("a numeric of a scale other than 10"));
            }
            HashValue::Numeric(*coeff)
        }
        Value::Optional(None) => HashValue::Optional(None),
        Value::Optional(Some(v)) => HashValue::Optional(Some(Box::new(hash_value(v)?))),
        Value::Record { tycon, fields } => {
            let (module, name) = tycon
                .as_deref()
                .and_then(|t| t.split_once(':'))
                .ok_or_else(|| unsupported("a record without a type name"))?;
            HashValue::Record {
                module: segments(module),
                name: segments(name),
                fields: fields
                    .iter()
                    .map(|(label, v)| Ok((label.clone(), hash_value(v)?)))
                    .collect::<Result<_, Nonconformance>>()?,
            }
        }
        _ => return Err(unsupported("a list, variant, enum or closure")),
    })
}

/// The contract ids this participant derived and checked, for the caller's log.
#[derive(Debug, PartialEq, Eq)]
pub struct Conforming {
    pub contract_id: String,
    pub template: String,
}

/// Replays the creation of every contract in the core of `view`.
///
/// `common_metadata` is the revealed common metadata of the tree (the uuid, the synchronizer and the mediator group the contract
/// salt depends on).
pub fn check_view(
    engine: &Engine,
    view: &RevealedView,
    common_metadata: &CommonMetadata,
) -> Result<Vec<Conforming>, Nonconformance> {
    check_create_view_with_trace(engine, view, common_metadata).map(|(accepted, _)| accepted)
}

/// Like [`check_view`], also returning the view's [`ViewKeyTrace`] for cross-view NUCK consistency checking.
pub(crate) fn check_create_view_with_trace(
    engine: &Engine,
    view: &RevealedView,
    common_metadata: &CommonMetadata,
) -> Result<(Vec<Conforming>, ViewKeyTrace), Nonconformance> {
    use canton_proto::com::digitalasset::canton::protocol::v31::action_description::Description;
    let desc = view
        .participant_data
        .action_description
        .as_ref()
        .and_then(|a| a.description.as_ref());
    // [CANTON-NOTE: SEMANTICS] `ModelConformanceChecker.scala:442-463`, `ViewParticipantData.scala:239-263`,
    // `NextGenTransactionTreeFactory.scala:811-818,923-927`, `RollbackContext.scala:33-35`:
    // reconstructing a Create root action yields empty `core_inputs` and is effectful (`RolledBackEffect` if
    // `rolled_back == true`), whereas callers of public `check_view` may pass an Exercise view carrying both
    // `core_inputs` and `created_core` to authenticate its created contracts.
    if matches!(desc, Some(Description::Create(_))) {
        if view.participant_data.rolled_back {
            return Err(Nonconformance::ActionDiffers(
                "RolledBackEffect: a create view cannot be rolled back".into(),
            ));
        }
        if !view.participant_data.core_inputs.is_empty() {
            return Err(Nonconformance::ActionDiffers(
                "a create view has input contracts".into(),
            ));
        }
    }
    let mut accepted = Vec::new();
    let vpd_salt = view
        .participant_data
        .salt
        .as_ref()
        .map(|s| s.salt.clone())
        .unwrap_or_default();
    let types = lf_eval::typed_json::Types::new(&engine.world);
    let mut created_keys: Vec<EngineKey> = Vec::new();
    let mut created_ids: BTreeSet<String> = BTreeSet::new();
    let mut key_trace = ViewKeyTrace::default();
    for (index, created) in view.participant_data.created_core.iter().enumerate() {
        let replayed = replay_contract(engine, &created.contract)?;
        let cid = hex::encode(&replayed.fci.contract_id);
        created_ids.insert(cid.clone());
        let key_hash = if let Some((key, maintainers)) = &replayed.key {
            let package_name = types.package_name(&replayed.package_id).map_err(|_| {
                Nonconformance::Malformed(format!(
                    "package {} has no package_name metadata",
                    replayed.package_id
                ))
            })?;
            let maintainers_set: BTreeSet<String> = maintainers.iter().cloned().collect();
            created_keys.push(EngineKey {
                package_name,
                template_id: replayed.template_id.clone(),
                key: key.clone(),
                maintainers: maintainers_set.clone(),
            });
            replayed
                .fci
                .contract_key_with_maintainers
                .as_ref()
                .map(|k| {
                    key_trace
                        .maintainers
                        .insert(k.hash.clone(), maintainers_set);
                    k.hash.clone()
                })
        } else {
            None
        };
        authenticate_created(&replayed, &vpd_salt, index, view, common_metadata)?;
        // the informees of the view cover the stakeholders of the contract it creates
        let informees: BTreeSet<&String> = view.common_data.informees.iter().collect();
        if !replayed.stakeholders.iter().all(|s| informees.contains(s)) {
            return Err(Nonconformance::ActionDiffers(
                "not every stakeholder of the created contract is an informee of the view".into(),
            ));
        }
        key_trace.actions.push(KeyAction::Create {
            contract_id: cid.clone(),
            key_hash,
        });
        accepted.push(Conforming {
            contract_id: cid,
            template: replayed.template_id,
        });
    }
    if !matches!(desc, Some(Description::Exercise(_) | Description::Fetch(_))) {
        let empty_inputs = InputKeyMap::new();
        let resolved_maintainers = check_resolved_keys_in_view(
            engine,
            &view.participant_data.resolved_keys,
            &[],
            &ResolvedKeyContext {
                required: &created_keys,
                allowed: &[],
                created_ids: &created_ids,
                input_keys: Some(&empty_inputs),
            },
        )?;
        key_trace.maintainers.extend(resolved_maintainers);
    }
    Ok((accepted, key_trace))
}

/// Checks that the id of a contract created in `view` is the one its contract salt and its contents give: the salt is re-derived
/// from the view (its participant data salt, the index of the create in the view, the view's position, the transaction's uuid, the
/// synchronizer and the mediator group) and must be the one in the authentication data; the unicum of that salt and the contract
/// must be the suffix of the id.
fn authenticate_created(
    replayed: &Replayed,
    vpd_salt: &[u8],
    index: usize,
    view: &RevealedView,
    common_metadata: &CommonMetadata,
) -> Result<(), Nonconformance> {
    let fci = &replayed.fci;
    let template = fci
        .template_id
        .as_ref()
        .ok_or_else(|| Nonconformance::Malformed("created contract missing template_id".into()))?;
    let (auth_data, _) = unversioned(&fci.authentication_data)
        .ok_or_else(|| Nonconformance::Malformed("unversioned authentication data".into()))?;
    let stated_salt =
        canton_proto::depth::decode::<ContractAuthenticationData>(auth_data.as_slice())
            .ok()
            .and_then(|a| a.contract_salt)
            .map(|s| s.salt)
            .ok_or_else(|| {
                Nonconformance::Malformed("authentication data without a salt".into())
            })?;
    let derived_salt = contract_salt(&SaltInputs {
        view_participant_data_salt: vpd_salt,
        create_index: index as i32,
        view_position: &view.position,
        transaction_uuid: &common_metadata.uuid,
        synchronizer_id: &common_metadata.physical_synchronizer_id,
        mediator: &format!("MGR::{}", common_metadata.mediator_group),
    });
    if stated_salt != derived_salt {
        return Err(Nonconformance::ContractSaltDiffers);
    }
    let contract_hash = lf_contract_hash(
        &fci.package_name,
        &segments(&template.module_name.join(".")),
        &segments(&template.name.join(".")),
        &replayed.hash_arg,
    );
    let signatory_list: Vec<String> = replayed.signatories.iter().cloned().collect();
    let stakeholder_list: Vec<String> = replayed.stakeholders.iter().cloned().collect();
    let stated_key = keys::verified_stated_key(fci, replayed.key_hash)?;
    let derived_unicum = unicum(
        &derived_salt,
        &UnicumInputs {
            created_at_micros: fci.created_at,
            signatories: &signatory_list,
            stakeholders: &stakeholder_list,
            key: stated_key.as_ref().map(|(h, m)| KeyInputs {
                hash: h,
                maintainers: m,
            }),
            contract_hash: &contract_hash,
        },
    );
    // the contract id is `00` ++ discriminator (32 bytes) ++ suffix; the suffix is what the unicum determines
    let id = &fci.contract_id;
    if id.len() < 33 || id[33..] != contract_id_suffix(&derived_unicum)[..] {
        return Err(Nonconformance::ContractIdDiffers);
    }
    Ok(())
}

/// Checks the **discriminator** of every contract the view creates in its core (`00 ++ discriminator ++ suffix`).
///
/// [CANTON-NOTE: SEMANTICS] The discriminator is `HMAC(node seed, preparation time ++ stakeholders)` of the *create node*. The seed
/// of a root create is in its action description; the seeds of the creates **inside an exercise** are derived from the
/// exercise's seed by the index of the child (`deriveNodeSeed(parent, index)`). Without this check a participant accepts an id
/// whose discriminator is unrelated to the transaction, and two transactions could then produce ids that collide.
///
/// [CANTON-NOTE: LIMITATION] A view with **subviews** is not checked here for the creates under an exercise: the child index counts the
/// nodes that are not in this view, and the view alone does not say how many precede a create. [`check_discriminators_at`] with the
/// positions of a replay checks them.
pub fn check_discriminators(
    view: &RevealedView,
    preparation_time_micros: i64,
) -> Result<(), Nonconformance> {
    check_discriminators_at(view, preparation_time_micros, None)
}

/// Like [`check_discriminators`], for a view whose creates may sit anywhere in its tree: `positions[i]` is the position of the `i`-th create of
/// the core (what [`check_exercise_view_placed`] reports from the engine's replay). The seed of a create is the exercise's seed derived once
/// per level of its position (`lf_eval::NodePaths`: every node among the siblings, fetches included, takes a child index). `None` means every
/// create is a direct child numbered by its place among the core's creates.
///
/// [CANTON-NOTE: SEMANTICS] The positions come from replaying the exercise, never from the view: the view does not state them, and a
/// sender that could name them could name the seeds it likes.
pub fn check_discriminators_at(
    view: &RevealedView,
    preparation_time_micros: i64,
    positions: Option<&[Vec<usize>]>,
) -> Result<(), Nonconformance> {
    use canton_proto::com::digitalasset::canton::protocol::v31::action_description::Description;
    let seed_of = |bytes: &[u8]| -> Result<[u8; 32], Nonconformance> {
        bytes
            .try_into()
            .map_err(|_| Nonconformance::Malformed("a node seed of the wrong size".into()))
    };
    let data = &view.participant_data;
    let (root_seed, creates_are_children) = match data
        .action_description
        .as_ref()
        .and_then(|a| a.description.as_ref())
    {
        Some(Description::Create(c)) => (seed_of(&c.node_seed)?, false),
        Some(Description::Exercise(e)) => {
            // without the replay's positions a create's child index cannot be told from the view: the subviews take indices too
            if view.has_subviews && positions.is_none() {
                return Ok(());
            }
            (seed_of(&e.node_seed)?, true)
        }
        _ => return Ok(()),
    };
    for (index, created) in data.created_core.iter().enumerate() {
        let (bytes, _) = unversioned_fat(&created.contract)?;
        let fci = canton_proto::depth::decode::<FatContractInstance>(bytes.as_slice())
            .map_err(|e| Nonconformance::Malformed(e.to_string()))?;
        let stakeholders: Vec<String> = stated_stakeholders(&fci).into_iter().collect();
        let seed = match (creates_are_children, positions) {
            (false, _) => root_seed,
            (true, None) => derive_node_seed(&root_seed, index as i32),
            (true, Some(positions)) => positions
                .get(index)
                .ok_or_else(|| Nonconformance::Malformed("a create without a position".into()))?
                .iter()
                .fold(root_seed, |seed, child| {
                    derive_node_seed(&seed, *child as i32)
                }),
        };
        let expected = derive_contract_discriminator(&seed, preparation_time_micros, &stakeholders);
        let id = &fci.contract_id;
        if id.len() < 33 || id[1..33] != expected[..] {
            return Err(Nonconformance::DiscriminatorDiffers {
                contract_id: hex::encode(id),
            });
        }
    }
    Ok(())
}

/// Checks the **quorums** of a root view's common data: who must confirm it.
///
/// [CANTON-NOTE: SEMANTICS] Measured on views p1 made (create, `Settle`, `Transfer`) and accepted from this participant:
/// - a root **create**: one quorum, the signatories of the created contract and the submitting participant's admin party;
/// - a root **exercise**: a first quorum of the actors, the signatories of the **consumed** input contracts and the admin party, and, if
///   the view creates contracts or reads (fetches) others, a **second quorum of the created contracts' signatories and of the
///   signatories of the contracts it only reads** (no admin party);
/// - a **nested** view (a subview; `admin_party` is `None`) has **no admin party**: measured on a child `Touch` of a consumed `Held` that
///   `erin` signs, exercised by `alice` (the controller of the parent): one quorum {alice (actor), erin (signatory of the consumed input)},
///   threshold 2. Only the submitting participant's admin party is missing; the rest is the rule of a root exercise. The admin party is
///   known from the submitter metadata, which a subview's recipient does not see (blinded).
/// - every member has weight 1 and a quorum's threshold is the number of its members. The informees list is sorted, and a
///   quorum names its members by index into it.
pub fn check_quorums(view: &RevealedView, admin_party: Option<&str>) -> Result<(), Nonconformance> {
    use canton_proto::com::digitalasset::canton::protocol::v31::action_description::Description;
    let differs = |what: String| Nonconformance::QuorumsDiffer(what);
    let signatories_of = |bytes: &[u8]| -> Result<BTreeSet<String>, Nonconformance> {
        let (data, _) = unversioned_fat(bytes)?;
        let fci = canton_proto::depth::decode::<FatContractInstance>(data.as_slice())
            .map_err(|e| Nonconformance::Malformed(e.to_string()))?;
        Ok(stated_signatories(&fci))
    };
    let data = &view.participant_data;
    let mut created = BTreeSet::new();
    for c in &data.created_core {
        created.extend(signatories_of(&c.contract)?);
    }
    let mut expected: Vec<BTreeSet<String>> = Vec::new();
    match data
        .action_description
        .as_ref()
        .and_then(|a| a.description.as_ref())
    {
        Some(Description::Create(_)) => {
            let mut q = created;
            if let Some(admin) = admin_party {
                q.insert(admin.to_string());
            }
            expected.push(q);
        }
        Some(Description::Exercise(e)) => {
            // [CANTON-NOTE: SEMANTICS] Measured (G8 P0, a nested exercise and a tree with a fetch, a nested create and a create, all in one
            // view, against the official participant): the first quorum is the actors, the signatories of the exercised input when it is
            // **consumed**, and the admin party. Every other node of the view gives a quorum of its own (a create the signatories of the
            // contract, a nested exercise its actors and the signatories of what it consumes, a fetch its acting parties), equal ones are one,
            // and the second and later quorums are ordered by their members.
            //
            // [CANTON-NOTE: LIMITATION] The view does not name the actors of a nested exercise or the acting parties of a fetch, so those
            // quorums are not derived here. What is checked: the first quorum exactly, the quorum of each created contract's signatories, that
            // no other quorum names a party the view's contracts and actors do not, and that every signatory of a core input confirms somewhere.
            let mut q: BTreeSet<String> = e.actors.iter().cloned().collect();
            let mut pool: BTreeSet<String> = q.clone();
            let mut input_signatories = BTreeSet::new();
            for i in &data.core_inputs {
                let (bytes, _) = unversioned_fat(&i.contract)?;
                let fci = canton_proto::depth::decode::<FatContractInstance>(bytes.as_slice())
                    .map_err(|e| Nonconformance::Malformed(e.to_string()))?;
                let is_exercised = hex::encode(&fci.contract_id) == e.input_contract_id;
                let signatories = signatories_of(&i.contract)?;
                if is_exercised {
                    q.extend(signatories.iter().cloned());
                }
                pool.extend(signatories.iter().cloned());
                input_signatories.extend(signatories);
            }
            let mut required: BTreeSet<BTreeSet<String>> = BTreeSet::new();
            for c in &data.created_core {
                let signatories = signatories_of(&c.contract)?;
                pool.extend(signatories.iter().cloned());
                required.insert(signatories);
            }
            if let Some(admin) = admin_party {
                q.insert(admin.to_string());
            }
            let _ = created;
            let stated = stated_quorums(view)?;
            let Some((first, others)) = stated.split_first() else {
                return Err(differs("a view without quorums".into()));
            };
            if *first != q {
                return Err(differs(format!(
                    "the first quorum is {first:?}, the action gives {q:?}"
                )));
            }
            let others_set: BTreeSet<&BTreeSet<String>> = others.iter().collect();
            if others_set.len() != others.len() {
                return Err(differs("a quorum is stated twice".into()));
            }
            // a created contract whose signatories are the first quorum's members adds no quorum (measured: p1's subview `Touch` with a `Receipt`
            // signed by its actor and the signatory it consumes has the one quorum)
            if let Some(missing) = required
                .iter()
                .find(|r| **r != q && !others_set.contains(r))
            {
                return Err(differs(format!(
                    "no quorum of the signatories {missing:?} of a created contract (the view says {others:?})"
                )));
            }
            if let Some(stranger) = others.iter().find(|o| o.iter().any(|p| !pool.contains(p))) {
                return Err(differs(format!(
                    "a quorum {stranger:?} names a party no contract or actor of the view gives"
                )));
            }
            let confirming: BTreeSet<&String> = stated.iter().flatten().collect();
            if let Some(unconfirmed) = input_signatories.iter().find(|p| !confirming.contains(p)) {
                return Err(differs(format!(
                    "{unconfirmed} signs a contract the view uses but is in no quorum"
                )));
            }
            return Ok(());
        }
        Some(Description::Fetch(f)) => {
            // [CANTON-NOTE: SEMANTICS] RT-034: Validate Fetch view confirmation quorums against
            // Canton `ConfirmationPolicy` (`f.actors ∪ fetched_contract.signatories`, plus
            // `admin_party` for root Fetch views) instead of accepting arbitrary quorums.
            let mut q: BTreeSet<String> = f.actors.iter().cloned().collect();
            let mut found_fetched = false;
            for i in &data.core_inputs {
                let (bytes, _) = unversioned_fat(&i.contract)?;
                let fci = canton_proto::depth::decode::<FatContractInstance>(bytes.as_slice())
                    .map_err(|e| Nonconformance::Malformed(e.to_string()))?;
                if hex::encode(&fci.contract_id) == f.input_contract_id {
                    found_fetched = true;
                }
                q.extend(stated_signatories(&fci));
            }
            if !found_fetched {
                return Err(Nonconformance::Malformed(
                    "the fetched contract is not among the view's inputs".into(),
                ));
            }
            if let Some(admin) = admin_party {
                q.insert(admin.to_string());
            }
            expected.push(q);
        }
        _ => return Ok(()),
    }
    let stated = stated_quorums(view)?;
    if stated != expected {
        return Err(differs(format!(
            "the view says {stated:?}, the action gives {expected:?}"
        )));
    }
    Ok(())
}

/// The quorums a view's common data states, as sets of party ids (each member weight 1, the threshold the number of members).
fn stated_quorums(view: &RevealedView) -> Result<Vec<BTreeSet<String>>, Nonconformance> {
    let differs = |what: String| Nonconformance::QuorumsDiffer(what);
    let informees = &view.common_data.informees;
    let mut stated: Vec<BTreeSet<String>> = Vec::new();
    for q in &view.common_data.quorums {
        let mut members = BTreeSet::new();
        for m in &q.party_index_and_weight {
            if m.weight != 1 {
                return Err(differs(format!("a member with weight {}", m.weight)));
            }
            let party = informees
                .get(m.index as usize)
                .ok_or_else(|| differs("a member that is not an informee".into()))?;
            members.insert(party.clone());
        }
        if q.threshold as usize != members.len() {
            return Err(differs(format!(
                "a threshold of {} for {} members",
                q.threshold,
                members.len()
            )));
        }
        stated.push(members);
    }
    Ok(stated)
}

/// The versioned wrapper of a contract instance and the payload inside.
pub(crate) fn unversioned_fat(bytes: &[u8]) -> Result<(Vec<u8>, String), Nonconformance> {
    let v = canton_proto::depth::decode::<Versioned>(bytes)
        .map_err(|e| Nonconformance::Malformed(e.to_string()))?;
    Ok((v.payload, v.version))
}

/// A serialized contract instance read for display: what a participant shows its parties about a contract another participant created.
#[derive(Debug, Clone)]
pub struct OpenedContract {
    pub contract_id: String,
    pub package_id: String,
    /// `Module:Name`.
    pub template: String,
    pub arg: Value,
    pub signatories: BTreeSet<String>,
    pub stakeholders: BTreeSet<String>,
    pub created_at_micros: i64,
}

/// Reads a serialized contract instance (the versioned bytes a view carries) without replaying it: the view was validated when the request
/// was confirmed, so this only decodes.
pub fn open_instance(engine: &Engine, contract_bytes: &[u8]) -> Result<OpenedContract, String> {
    let (data, _) = unversioned_fat(contract_bytes).map_err(|e| format!("{e:?}"))?;
    let fci = canton_proto::depth::decode::<FatContractInstance>(data.as_slice())
        .map_err(|e| e.to_string())?;
    let template = fci
        .template_id
        .as_ref()
        .ok_or("a contract without a template")?;
    let template_id = format!(
        "{}:{}",
        template.module_name.join("."),
        template.name.join(".")
    );
    // [CANTON-NOTE: WHY] The surface codec names a record, variant or enum field only as an opaque type constructor, so a template with such a
    // field (an enum is common: the official participants' own contracts have them) cannot be read by it. The typed codec resolves every type
    // from the packages, so it reads what the surface codec refuses; the surface codec stays first so what it handles reads as before.
    let surface = RecordSchema::template(&engine.surfaces, &template_id)
        .ok()
        .and_then(|schema| schema.decode(&fci.create_arg).ok());
    let arg = match surface {
        Some(arg) => arg,
        None => {
            let types = lf_eval::typed_json::Types::new(&engine.world);
            let ty = types
                .template(&template.package_id, &template_id)
                .map_err(|e| {
                    format!("the template {template_id} is not in the loaded package: {e}")
                })?;
            types.from_wire(&ty, &fci.create_arg)?
        }
    };
    Ok(OpenedContract {
        contract_id: hex::encode(&fci.contract_id),
        package_id: template.package_id.clone(),
        template: template_id,
        arg,
        signatories: stated_signatories(&fci),
        stakeholders: stated_stakeholders(&fci),
        created_at_micros: fci.created_at,
    })
}

/// Why a contract is not imported.
#[derive(Debug, PartialEq, Eq)]
pub enum ImportError {
    /// The instance is not authentic (the engine does not reproduce it, or its id is not the unicum of its contents).
    NotAuthentic(Nonconformance),
    /// The contract set refuses it (already known, journal failure).
    Refused(crate::view_acs::Conflict),
}

/// Imports a contract the participant has not seen created (an ACS snapshot of a party it began to host): the serialized contract
/// instance is **authenticated first** (see [`authenticate_stored`]: the engine reproduces it and its id is the unicum of its stored
/// salt and contents), so an exporter cannot make the participant believe in a contract the template would not produce. Returns the id.
pub fn import_contract(
    engine: &Engine,
    ledger: &mut crate::view_acs::Ledger,
    contract_bytes: &[u8],
) -> Result<String, ImportError> {
    let (id, template_id) =
        authenticate_instance(engine, contract_bytes).map_err(ImportError::NotAuthentic)?;
    ledger
        .import(&id, &template_id)
        .map_err(ImportError::Refused)?;
    Ok(id)
}

/// Authenticates a serialized contract instance as [`import_contract`] does, without importing it: its id (hex) and template.
pub fn authenticate_instance(
    engine: &Engine,
    contract_bytes: &[u8],
) -> Result<(String, String), Nonconformance> {
    authenticate_instance_with_package(engine, contract_bytes, None)
}

/// Like [`authenticate_instance`], validating against `validation_package_id` when specified
/// (`ReassignmentValidation.scala` `authenticateContractsAgainstSource`/`Target`).
pub fn authenticate_instance_with_package(
    engine: &Engine,
    contract_bytes: &[u8],
    validation_package_id: Option<&str>,
) -> Result<(String, String), Nonconformance> {
    let replayed = replay_contract_in(engine, contract_bytes, validation_package_id)?;
    authenticate_stored(&replayed)?;
    Ok((hex::encode(&replayed.fci.contract_id), replayed.template_id))
}

#[cfg(test)]
mod view_tests {
    use super::*;
    use crate::contract_wire::{authentication_data, ContractInstance};
    use crate::merkle_wire::wire_salt;
    use canton_proto::com::digitalasset::canton::protocol::v30::{
        action_description::{CreateActionDescription, ExerciseActionDescription},
        InputContract, ViewCommonData,
    };
    use canton_proto::com::digitalasset::canton::protocol::v31::{
        action_description::Description, ActionDescription, CreatedContract,
    };
    use canton_proto::com::digitalasset::canton::protocol::v32::ViewParticipantData;

    fn sample_engine() -> Engine {
        Engine::load(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../contracts/target/sample-contract.dar"),
        )
        .unwrap()
    }

    /// FO-F6 (A7-2): a Create view with non-empty `core_inputs` must be rejected with `ActionDiffers`
    /// (catches `M-A7-create-core-inputs`).
    #[test]
    fn create_view_with_non_empty_core_inputs_is_rejected_a7_2() {
        let view = RevealedView {
            position: vec![vec![]],
            view_hash: vec![0; 32],
            common_data: ViewCommonData::default(),
            participant_data: ViewParticipantData {
                core_inputs: vec![InputContract {
                    contract: vec![1, 2, 3],
                    consumed: false,
                }],
                action_description: Some(ActionDescription {
                    description: Some(Description::Create(CreateActionDescription {
                        contract_id: String::new(),
                        node_seed: vec![0; 32],
                    })),
                }),
                ..Default::default()
            },
            has_subviews: false,
        };
        let err = check_view(&sample_engine(), &view, &CommonMetadata::default()).unwrap_err();
        assert!(
            matches!(err, Nonconformance::ActionDiffers(ref m) if m.contains("input contracts"))
        );
    }

    /// Positive regression for `sequencer_connect` (`Transfer` / `Chain:Forward`): calling `check_view` on an
    /// `Exercise` view with non-empty `core_inputs` and a valid `created_core` contract authenticates the created
    /// contract and returns `Ok`.
    #[test]
    fn check_view_accepts_exercise_view_with_core_inputs_and_created_core() {
        let engine = sample_engine();
        let pkg_id = engine.world.main_package_id().to_string();
        let owner = "erin::1220abcd";
        let sync_id = "sync::1220aa::37-0";
        let uuid = "00000000-0000-4000-8000-0000000000e1";
        let vpd_salt = [0x42u8; 32];
        let node_seed = [0x11u8; 32];
        let position = vec![vec![]];
        let created_at = 1_700_000_000_000_000i64;
        let common = CommonMetadata {
            physical_synchronizer_id: sync_id.to_string(),
            mediator_group: 0,
            uuid: uuid.to_string(),
            ..Default::default()
        };
        let types = lf_eval::typed_json::Types::new(&engine.world);
        let ty = types
            .template(&pkg_id, "AssetHolding:AssetHolding")
            .unwrap();
        let holding = Value::Record {
            tycon: Some("AssetHolding:AssetHolding".into()),
            fields: vec![
                ("bank".into(), Value::Party(owner.into())),
                ("owner".into(), Value::Party(owner.into())),
                ("auditor".into(), Value::Party(owner.into())),
                ("assetSymbol".into(), Value::Text("USD".into())),
                (
                    "amount".into(),
                    Value::Numeric {
                        coeff: 1_005_000_000_000,
                        scale: 10,
                    },
                ),
            ],
        };
        let (arg, hash_arg) = crate::value_forms::forms(&types, &ty, &holding).unwrap();
        let derived_salt = contract_salt(&SaltInputs {
            view_participant_data_salt: &vpd_salt,
            create_index: 0,
            view_position: &position,
            transaction_uuid: uuid,
            synchronizer_id: sync_id,
            mediator: "MGR::0",
        });
        let contract_hash = lf_contract_hash(
            "sample-contract",
            &["AssetHolding".into()],
            &["AssetHolding".into()],
            &hash_arg,
        );
        let sigs = vec![owner.to_string()];
        let derived_unicum = unicum(
            &derived_salt,
            &UnicumInputs {
                created_at_micros: created_at,
                signatories: &sigs,
                stakeholders: &sigs,
                key: None,
                contract_hash: &contract_hash,
            },
        );
        let disc = derive_contract_discriminator(&node_seed, created_at, &sigs);
        let mut cid = vec![0x00u8];
        cid.extend_from_slice(&disc);
        cid.extend_from_slice(&contract_id_suffix(&derived_unicum));
        let sig_set: BTreeSet<String> = sigs.iter().cloned().collect();
        let created_bytes = ContractInstance {
            contract_id: cid.clone(),
            package_name: "sample-contract".into(),
            package_id: pkg_id.clone(),
            module: vec!["AssetHolding".into()],
            name: vec!["AssetHolding".into()],
            arg,
            created_at_micros: created_at,
            signatories: sig_set.clone(),
            stakeholders: sig_set,
            authentication_data: authentication_data(&derived_salt),
            key: None,
        }
        .encode();
        let view = RevealedView {
            position,
            view_hash: vec![0; 32],
            common_data: ViewCommonData {
                informees: vec![owner.to_string()],
                ..Default::default()
            },
            participant_data: ViewParticipantData {
                salt: Some(wire_salt(&vpd_salt)),
                core_inputs: vec![InputContract {
                    contract: created_bytes.clone(),
                    consumed: true,
                }],
                created_core: vec![CreatedContract {
                    contract: created_bytes,
                    consumed_in_core: false,
                }],
                action_description: Some(ActionDescription {
                    description: Some(Description::Exercise(ExerciseActionDescription {
                        input_contract_id: hex::encode(&cid),
                        choice: "Transfer".into(),
                        template_id: format!("{pkg_id}:AssetHolding:AssetHolding"),
                        actors: vec![owner.to_string()],
                        node_seed: node_seed.to_vec(),
                        ..Default::default()
                    })),
                }),
                ..Default::default()
            },
            has_subviews: false,
        };
        let accepted = check_view(&engine, &view, &common).expect(
            "check_view must authenticate created_core on an Exercise view with core_inputs",
        );
        assert_eq!(accepted.len(), 1);
        assert_eq!(accepted[0].contract_id, hex::encode(&cid));
        assert_eq!(accepted[0].template, "AssetHolding:AssetHolding");
    }

    /// U-21-R3-F2: a Create view with `rolled_back == true` must be rejected with `RolledBackEffect`
    /// (`NextGenTransactionTreeFactory.scala:811-818,923-927`, `RollbackContext.scala:33-35`).
    #[test]
    fn rolled_back_create_view_is_rejected_with_rolled_back_effect() {
        let view = RevealedView {
            position: vec![vec![]],
            view_hash: vec![0; 32],
            common_data: ViewCommonData::default(),
            participant_data: ViewParticipantData {
                rolled_back: true,
                action_description: Some(ActionDescription {
                    description: Some(Description::Create(CreateActionDescription {
                        contract_id: String::new(),
                        node_seed: vec![0; 32],
                    })),
                }),
                ..Default::default()
            },
            has_subviews: false,
        };
        let err = check_view(&sample_engine(), &view, &CommonMetadata::default()).unwrap_err();
        assert!(
            matches!(err, Nonconformance::ActionDiffers(ref m) if m.contains("RolledBackEffect")),
            "expected RolledBackEffect, got {err:?}"
        );
    }
}
