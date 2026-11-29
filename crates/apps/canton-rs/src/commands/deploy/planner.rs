//! Deterministic idempotent deployment planner (`canton-rs.deploy-plan/1`) for `canton-rs deploy` (`S-ECO-002`).
//!
//! [CANTON-NOTE: INVARIANT] Pure plan computation over read-only [`ParticipantRemoteState`] snapshots
//! produced by [`super::remote`]. All serialized maps use [`BTreeMap`] for deterministic JSON output.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};

use crate::commands::dar::inspect::load_dar_verified_bytes;
use crate::commands::exit_code::{exit_with_message, EXIT_MISMATCH, EXIT_PREFLIGHT};

use super::builder::ValidatedDar;
use super::manifest::{resolve_entity_participant, DeployLock, DeployProfile, ResolvedParticipant};
#[cfg(test)]
pub use super::remote::VettedPackageInfo;
pub use super::remote::{fetch_all_participant_states, ParticipantRemoteState};
pub(crate) use super::remote::{participant_has_vetted_package_with_token, percent_encode_segment};

/// Versioned schema identifier emitted by `canton-rs deploy --dry-run --format json` and `deploy status`.
pub const DEPLOY_PLAN_SCHEMA: &str = "canton-rs.deploy-plan/1";

/// Stage kind in [`PlanStep`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PlanStepKind {
    Dar,
    Party,
    User,
    Rights,
    Script,
}

impl PlanStepKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dar => "dar",
            Self::Party => "party",
            Self::User => "user",
            Self::Rights => "rights",
            Self::Script => "script",
        }
    }
}

/// Idempotent diff action in [`PlanStep`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PlanAction {
    Create,
    Skip,
    Update,
}

impl PlanAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Skip => "skip",
            Self::Update => "update",
        }
    }
}

/// One planned or executed step in [`DeployPlan`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanStep {
    pub kind: PlanStepKind,
    pub target: String,
    pub action: PlanAction,
    pub reason: String,
}

/// Deterministic `canton-rs.deploy-plan/1` output document (`BTreeMap`-ordered).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployPlan {
    pub schema: String,
    pub profile: String,
    pub dry_run: bool,
    pub steps: Vec<PlanStep>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub resolved_parties: BTreeMap<String, BTreeMap<String, String>>,
}

/// Canonical Ledger API v2 user right used for idempotent set-difference reconciliation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CanonicalRight {
    CanActAs(String),
    CanReadAs(String),
    ParticipantAdmin,
}

impl CanonicalRight {
    /// Serializes the right into Canton JSON Ledger API v2 wire format (`{ "kind": { ... } }`).
    pub fn to_wire_json(&self) -> Json {
        match self {
            Self::CanActAs(party) => {
                json!({ "kind": { "CanActAs": { "value": { "party": party } } } })
            }
            Self::CanReadAs(party) => {
                json!({ "kind": { "CanReadAs": { "value": { "party": party } } } })
            }
            Self::ParticipantAdmin => json!({ "kind": { "ParticipantAdmin": { "value": {} } } }),
        }
    }

    /// Parses one entry from `GET /v2/users/{id}/rights`.
    pub fn from_wire_json(item: &Json) -> Option<Self> {
        let kind_obj = item.get("kind")?.as_object()?;
        let (kind_name, body) = kind_obj.iter().next()?;
        match kind_name.as_str() {
            "CanActAs" => Some(Self::CanActAs(
                body.pointer("/value/party")?.as_str()?.to_string(),
            )),
            "CanReadAs" => Some(Self::CanReadAs(
                body.pointer("/value/party")?.as_str()?.to_string(),
            )),
            "ParticipantAdmin" => Some(Self::ParticipantAdmin),
            _ => None,
        }
    }

    /// Concise display label for plan reasons.
    pub fn short_label(&self) -> String {
        match self {
            Self::CanActAs(p) => format!("CanActAs({p})"),
            Self::CanReadAs(p) => format!("CanReadAs({p})"),
            Self::ParticipantAdmin => "ParticipantAdmin".to_string(),
        }
    }
}

/// Planned DAR upload operation (Stage 3).
#[derive(Clone, Debug)]
pub struct PlannedDarOp {
    pub participant: String,
    pub dar_index: usize,
    pub should_upload: bool,
}

/// Planned party allocation operation (Stage 4a).
#[derive(Clone, Debug)]
pub struct PlannedPartyOp {
    pub participant: String,
    pub hint: String,
    pub annotations: BTreeMap<String, String>,
    pub existing_party_id: Option<String>,
}

/// Planned user creation or rights grant operation (Stage 4b).
#[derive(Clone, Debug)]
pub struct PlannedUserOp {
    pub participant: String,
    pub user_id: String,
    pub create_user: bool,
    pub primary_party_ref: Option<String>,
    pub act_as_refs: Vec<String>,
    pub read_as_refs: Vec<String>,
    pub participant_admin: bool,
    pub existing_rights: BTreeSet<CanonicalRight>,
    pub needs_rights_update: bool,
}

/// Planned Daml Script invocation (Stage 5).
#[derive(Clone, Debug)]
pub struct PlannedScriptOp {
    pub participant: String,
    pub dar_path: PathBuf,
    pub dar_sha256: String,
    pub script_name: String,
    pub user_id: String,
    pub run_once_key: Option<String>,
    pub should_execute: bool,
}

/// Combined output of the planner: user-facing [`DeployPlan`] plus internal operations for [`super::executor`].
#[derive(Clone, Debug)]
pub struct PlannedDeployment {
    pub plan: DeployPlan,
    pub dar_ops: Vec<PlannedDarOp>,
    pub party_ops: Vec<PlannedPartyOp>,
    pub user_ops: Vec<PlannedUserOp>,
    pub script_ops: Vec<PlannedScriptOp>,
    /// Pre-resolved `participant -> (hint -> full_party_id)` for parties that already exist.
    pub resolved_parties: BTreeMap<String, BTreeMap<String, String>>,
    /// Remote known parties per participant (used by executor for non-declared party refs).
    pub remote_parties: BTreeMap<String, BTreeSet<String>>,
}

/// Options controlling plan generation.
pub struct PlanBuildOptions<'a> {
    pub profile_name: &'a str,
    pub base_dir: &'a Path,
    pub dry_run: bool,
    pub skip_scripts: bool,
    pub re_run_scripts: bool,
    pub frozen_lockfile: bool,
    pub default_init_script: Option<&'a str>,
}

/// Computes the deterministic 5-stage idempotent deployment plan from manifest, remote state, and lock file.
pub fn build_deploy_plan(
    profile: &DeployProfile,
    participants: &BTreeMap<String, ResolvedParticipant>,
    dars: &[ValidatedDar],
    remote_states: &BTreeMap<String, ParticipantRemoteState>,
    lock: &DeployLock,
    opts: &PlanBuildOptions<'_>,
) -> Result<PlannedDeployment, String> {
    let mut steps: Vec<PlanStep> = Vec::new();
    let mut dar_ops: Vec<PlannedDarOp> = Vec::new();
    let mut party_ops: Vec<PlannedPartyOp> = Vec::new();
    let mut user_ops: Vec<PlannedUserOp> = Vec::new();
    let mut script_ops: Vec<PlannedScriptOp> = Vec::new();
    let mut resolved_parties: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut pending_party_hints: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut remote_parties: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (p_name, st) in remote_states {
        remote_parties.insert(p_name.clone(), st.parties.clone());
    }

    // Stage 3: DAR upload & vetting plan (participants in BTreeMap order).
    for p_name in participants.keys() {
        let remote = remote_states.get(p_name).ok_or_else(|| {
            format!("internal error: missing inspected state for participant '{p_name}'")
        })?;
        for (dar_index, dar) in dars.iter().enumerate() {
            let main_pkg = dar.main_package_id();
            let target = format!("{p_name}:{}", dar.display_label());
            if remote.has_vetted_package(main_pkg) {
                steps.push(PlanStep {
                    kind: PlanStepKind::Dar,
                    target,
                    action: PlanAction::Skip,
                    reason: format!("already vetted ({main_pkg})"),
                });
                dar_ops.push(PlannedDarOp {
                    participant: p_name.clone(),
                    dar_index,
                    should_upload: false,
                });
            } else {
                steps.push(PlanStep {
                    kind: PlanStepKind::Dar,
                    target,
                    action: PlanAction::Create,
                    reason: format!("upload and vet DAR ({main_pkg})"),
                });
                dar_ops.push(PlannedDarOp {
                    participant: p_name.clone(),
                    dar_index,
                    should_upload: true,
                });
            }
        }
    }

    // Stage 4a: Party reconciliation (rejecting ambiguous multi-match hints with EXIT_PREFLIGHT=2).
    for party in &profile.parties {
        let p_name = resolve_entity_participant(
            party.participant.as_deref(),
            participants,
            &format!("party '{}'", party.hint),
        )?;
        let remote = remote_states.get(&p_name).ok_or_else(|| {
            format!("internal error: missing inspected state for participant '{p_name}'")
        })?;
        let locked_id = lock
            .parties
            .get(&p_name)
            .and_then(|m| m.get(&party.hint))
            .map(String::as_str);

        let matched = match_existing_party(
            &p_name,
            &party.hint,
            party.party_id.as_deref(),
            locked_id,
            &remote.parties,
        )?;

        let target = format!("{p_name}:{}", party.hint);
        match matched {
            Some(full_id) => {
                resolved_parties
                    .entry(p_name.clone())
                    .or_default()
                    .insert(party.hint.clone(), full_id.clone());
                steps.push(PlanStep {
                    kind: PlanStepKind::Party,
                    target,
                    action: PlanAction::Skip,
                    reason: format!("already allocated ({full_id})"),
                });
                party_ops.push(PlannedPartyOp {
                    participant: p_name,
                    hint: party.hint.clone(),
                    annotations: party.annotations.clone(),
                    existing_party_id: Some(full_id),
                });
            }
            None => {
                pending_party_hints
                    .entry(p_name.clone())
                    .or_default()
                    .insert(party.hint.clone());
                steps.push(PlanStep {
                    kind: PlanStepKind::Party,
                    target,
                    action: PlanAction::Create,
                    reason: format!("allocate party hint '{}'", party.hint),
                });
                party_ops.push(PlannedPartyOp {
                    participant: p_name,
                    hint: party.hint.clone(),
                    annotations: party.annotations.clone(),
                    existing_party_id: None,
                });
            }
        }
    }

    // Stage 4b: User & rights reconciliation.
    for user in &profile.users {
        let p_name = resolve_entity_participant(
            user.participant.as_deref(),
            participants,
            &format!("user '{}'", user.id),
        )?;
        let remote = remote_states.get(&p_name).ok_or_else(|| {
            format!("internal error: missing inspected state for participant '{p_name}'")
        })?;
        let p_resolved = resolved_parties.get(&p_name);
        let p_pending = pending_party_hints.get(&p_name);
        let p_locked = lock.parties.get(&p_name);

        if let Some(ref primary) = user.primary_party {
            let _ = resolve_party_reference_for_plan(
                &p_name,
                primary,
                p_resolved,
                p_pending,
                p_locked,
                &remote.parties,
                &format!("user '{}'.primary_party", user.id),
            )?;
        }

        let mut desired_rights = BTreeSet::new();
        for r in &user.act_as {
            let resolved = resolve_party_reference_for_plan(
                &p_name,
                r,
                p_resolved,
                p_pending,
                p_locked,
                &remote.parties,
                &format!("user '{}'.act_as", user.id),
            )?;
            desired_rights.insert(CanonicalRight::CanActAs(resolved));
        }
        for r in &user.read_as {
            let resolved = resolve_party_reference_for_plan(
                &p_name,
                r,
                p_resolved,
                p_pending,
                p_locked,
                &remote.parties,
                &format!("user '{}'.read_as", user.id),
            )?;
            desired_rights.insert(CanonicalRight::CanReadAs(resolved));
        }
        if user.participant_admin {
            desired_rights.insert(CanonicalRight::ParticipantAdmin);
        }

        let target = format!("{p_name}:{}", user.id);
        match remote.users.get(&user.id).and_then(Option::as_ref) {
            None => {
                steps.push(PlanStep {
                    kind: PlanStepKind::User,
                    target,
                    action: PlanAction::Create,
                    reason: format!("create user with {} right(s)", desired_rights.len()),
                });
                user_ops.push(PlannedUserOp {
                    participant: p_name,
                    user_id: user.id.clone(),
                    create_user: true,
                    primary_party_ref: user.primary_party.clone(),
                    act_as_refs: user.act_as.clone(),
                    read_as_refs: user.read_as.clone(),
                    participant_admin: user.participant_admin,
                    existing_rights: BTreeSet::new(),
                    needs_rights_update: false,
                });
            }
            Some(existing_rights) => {
                steps.push(PlanStep {
                    kind: PlanStepKind::User,
                    target: target.clone(),
                    action: PlanAction::Skip,
                    reason: "user already exists".to_string(),
                });
                let missing: Vec<&CanonicalRight> =
                    desired_rights.difference(existing_rights).collect();
                if missing.is_empty() {
                    steps.push(PlanStep {
                        kind: PlanStepKind::Rights,
                        target,
                        action: PlanAction::Skip,
                        reason: "all desired rights already granted".to_string(),
                    });
                    user_ops.push(PlannedUserOp {
                        participant: p_name,
                        user_id: user.id.clone(),
                        create_user: false,
                        primary_party_ref: user.primary_party.clone(),
                        act_as_refs: user.act_as.clone(),
                        read_as_refs: user.read_as.clone(),
                        participant_admin: user.participant_admin,
                        existing_rights: existing_rights.clone(),
                        needs_rights_update: false,
                    });
                } else {
                    let labels: Vec<String> = missing.iter().map(|r| r.short_label()).collect();
                    steps.push(PlanStep {
                        kind: PlanStepKind::Rights,
                        target,
                        action: PlanAction::Update,
                        reason: format!(
                            "grant {} missing right(s): {}",
                            missing.len(),
                            labels.join(", ")
                        ),
                    });
                    user_ops.push(PlannedUserOp {
                        participant: p_name,
                        user_id: user.id.clone(),
                        create_user: false,
                        primary_party_ref: user.primary_party.clone(),
                        act_as_refs: user.act_as.clone(),
                        read_as_refs: user.read_as.clone(),
                        participant_admin: user.participant_admin,
                        existing_rights: existing_rights.clone(),
                        needs_rights_update: true,
                    });
                }
            }
        }
    }

    // Stage 5: Init script execution plan.
    for (idx, script) in profile.scripts.iter().enumerate() {
        let p_name = resolve_entity_participant(
            script.participant.as_deref(),
            participants,
            &format!("scripts[{idx}]"),
        )?;
        let script_name = script
            .script_name
            .as_deref()
            .or(opts.default_init_script)
            .ok_or_else(|| {
                exit_with_message(
                    EXIT_PREFLIGHT,
                    format!(
                        "scripts[{idx}] is missing 'script_name' and daml.yaml has no 'init-script'"
                    ),
                )
            })?
            .to_string();
        if !script_name.contains(':') {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("scripts[{idx}] script_name '{script_name}' must be 'Module:Function'"),
            ));
        }

        let (dar_path, dar_sha256) = resolve_script_dar(&script.dar, opts.base_dir, dars)?;
        if opts.frozen_lockfile {
            if let Some(ref key) = script.run_once_key {
                if let Some(recorded) = lock.executed_scripts.get(key) {
                    if !recorded.dar_sha256.is_empty() && recorded.dar_sha256 != dar_sha256 {
                        return Err(exit_with_message(
                            EXIT_MISMATCH,
                            format!(
                                "script DAR for run_once_key '{key}' sha256 mismatch under --frozen-lockfile: locked {}, got {dar_sha256}",
                                recorded.dar_sha256
                            ),
                        ));
                    }
                }
            }
        }
        let target = format!("{p_name}:{script_name}");

        let (action, reason, should_execute) = if opts.skip_scripts {
            (
                PlanAction::Skip,
                "skipped by --skip-scripts".to_string(),
                false,
            )
        } else if let Some(ref key) = script.run_once_key {
            if !opts.re_run_scripts && lock.executed_scripts.contains_key(key) {
                (
                    PlanAction::Skip,
                    format!("already executed (run_once_key={key})"),
                    false,
                )
            } else if opts.re_run_scripts && lock.executed_scripts.contains_key(key) {
                (
                    PlanAction::Create,
                    format!("re-run script via --re-run-scripts (run_once_key={key})"),
                    true,
                )
            } else {
                (
                    PlanAction::Create,
                    format!("run script as '{}' (run_once_key={key})", script.user_id),
                    true,
                )
            }
        } else {
            (
                PlanAction::Create,
                format!("run script as '{}'", script.user_id),
                true,
            )
        };

        steps.push(PlanStep {
            kind: PlanStepKind::Script,
            target,
            action,
            reason,
        });
        script_ops.push(PlannedScriptOp {
            participant: p_name,
            dar_path,
            dar_sha256,
            script_name,
            user_id: script.user_id.clone(),
            run_once_key: script.run_once_key.clone(),
            should_execute,
        });
    }

    let plan = DeployPlan {
        schema: DEPLOY_PLAN_SCHEMA.to_string(),
        profile: opts.profile_name.to_string(),
        dry_run: opts.dry_run,
        steps,
        resolved_parties: resolved_parties.clone(),
    };

    Ok(PlannedDeployment {
        plan,
        dar_ops,
        party_ops,
        user_ops,
        script_ops,
        resolved_parties,
        remote_parties,
    })
}

/// Resolves an existing party match or returns `None` when allocation is required.
///
/// [CANTON-NOTE: INVARIANT] Ambiguous multi-match party hints MUST NOT be guessed; they fail closed
/// with `EXIT_PREFLIGHT (2)` unless disambiguated by an explicit `party_id` or lock file entry.
pub fn match_existing_party(
    participant: &str,
    hint: &str,
    explicit_party_id: Option<&str>,
    locked_party_id: Option<&str>,
    remote_parties: &BTreeSet<String>,
) -> Result<Option<String>, String> {
    if let Some(explicit) = explicit_party_id {
        if remote_parties.contains(explicit) {
            return Ok(Some(explicit.to_string()));
        }
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "explicit party_id '{explicit}' for hint '{hint}' does not exist on participant '{participant}'"
            ),
        ));
    }

    if let Some(locked) = locked_party_id {
        if remote_parties.contains(locked) {
            return Ok(Some(locked.to_string()));
        }
    }

    let prefix = format!("{hint}::");
    let matches: Vec<&String> = remote_parties
        .iter()
        .filter(|p| p.as_str() == hint || p.starts_with(&prefix))
        .collect();

    match matches.as_slice() {
        [] => Ok(None),
        [single] => Ok(Some((*single).clone())),
        many => {
            let joined: Vec<&str> = many.iter().map(|s| s.as_str()).collect();
            Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "ambiguous party hint '{hint}' on participant '{participant}': matched {} parties ({}); set explicit 'party_id' in canton-deploy.yaml",
                    many.len(),
                    joined.join(", ")
                ),
            ))
        }
    }
}

fn resolve_party_reference_for_plan(
    participant: &str,
    reference: &str,
    resolved: Option<&BTreeMap<String, String>>,
    pending: Option<&BTreeSet<String>>,
    locked: Option<&BTreeMap<String, String>>,
    remote_parties: &BTreeSet<String>,
    context: &str,
) -> Result<String, String> {
    if let Some(id) = resolved.and_then(|m| m.get(reference)) {
        return Ok(id.clone());
    }
    if pending.is_some_and(|set| set.contains(reference)) {
        return Ok(format!("<pending:{reference}>"));
    }
    if reference.contains("::") {
        return Ok(reference.to_string());
    }
    let locked_id = locked.and_then(|m| m.get(reference)).map(String::as_str);
    match match_existing_party(participant, reference, None, locked_id, remote_parties)? {
        Some(id) => Ok(id),
        None => Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "{context} references unknown party '{reference}' on participant '{participant}' (declare it under 'parties:' or pass a full partyId)"
            ),
        )),
    }
}

fn resolve_script_dar(
    dar_ref: &str,
    base_dir: &Path,
    dars: &[ValidatedDar],
) -> Result<(PathBuf, String), String> {
    if dar_ref == "main" {
        let main = dars
            .iter()
            .find(|d| d.is_main)
            .or_else(|| dars.first())
            .ok_or_else(|| {
                exit_with_message(
                    EXIT_PREFLIGHT,
                    "script references 'dar: main' but no project DAR was resolved",
                )
            })?;
        return Ok((main.path.clone(), main.sha256.clone()));
    }
    if crate::commands::dar::source::looks_like_remote_source(dar_ref) {
        let parsed = crate::commands::dar::source::DarSource::parse(dar_ref)?;
        let canonical = parsed.canonical_key();
        if let Some(found) = dars
            .iter()
            .find(|d| d.remote_source.as_deref() == Some(canonical.as_str()))
        {
            // [CANTON-NOTE: INVARIANT] RT-011: enforce any `#sha256=` integrity pin declared on
            // `scripts[].dar` against the resolved project DAR digest (`EXIT_MISMATCH = 3`).
            if let Some(pin) = parsed.pinned_sha256() {
                if found.sha256 != pin {
                    return Err(exit_with_message(
                        EXIT_MISMATCH,
                        format!(
                            "script DAR '{dar_ref}' #sha256={pin} does not match resolved project DAR sha256={}",
                            found.sha256
                        ),
                    ));
                }
            }
            return Ok((found.path.clone(), found.sha256.clone()));
        }
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("script DAR '{dar_ref}' was not resolved in project.dars"),
        ));
    }
    let candidate = {
        let p = Path::new(dar_ref);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            base_dir.join(p)
        }
    };
    if let Some(found) = dars.iter().find(|d| d.path == candidate) {
        return Ok((found.path.clone(), found.sha256.clone()));
    }
    if !candidate.is_file() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("script DAR '{}' does not exist", candidate.display()),
        ));
    }
    // [CANTON-NOTE: INVARIANT] RT-011: local `scripts[].dar` outside `project.dars` MUST pass
    // single-read `load_dar_verified_bytes` (`R-A1`: DALF package_id == sha256(payload)) before
    // Stage 5 script execution (`EXIT_MISMATCH = 3` on tamper).
    let bytes = std::fs::read(&candidate).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("cannot read script DAR '{}': {e}", candidate.display()),
        )
    })?;
    let _loaded = load_dar_verified_bytes(&bytes, &candidate.display().to_string())?;
    let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&bytes));
    Ok((candidate, sha))
}

/// Renders [`DeployPlan`] as deterministic pretty JSON (`canton-rs.deploy-plan/1`).
pub fn render_plan_json(plan: &DeployPlan) -> Result<String, String> {
    serde_json::to_string_pretty(plan)
        .map_err(|e| format!("failed to serialize deploy plan JSON: {e}"))
}

/// Renders [`DeployPlan`] as human-readable aligned text.
pub fn render_plan_text(plan: &DeployPlan) -> String {
    let mut out = String::new();
    let mode = if plan.dry_run { "dry-run" } else { "apply" };
    let _ = writeln!(
        out,
        "canton-rs deploy (schema={}, profile={}, mode={mode})",
        plan.schema, plan.profile
    );
    if plan.steps.is_empty() {
        let _ = writeln!(out, "  (no steps planned)");
    } else {
        for step in &plan.steps {
            let _ = writeln!(
                out,
                "  [{:<6}] {:<6} {:<32} {}",
                step.action.as_str(),
                step.kind.as_str(),
                step.target,
                step.reason
            );
        }
    }
    out.trim_end().to_string()
}
