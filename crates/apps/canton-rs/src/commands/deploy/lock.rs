//! Lock file persistence (`.canton-deploy/<profile>.lock.json`) and participant endpoint/auth
//! resolution for `canton-rs deploy` (`S-ECO-002`).
//!
//! [CANTON-NOTE: INVARIANT] Lock files are written atomically with `0600` permissions and NEVER
//! persist Bearer tokens, `dev-jwt.key` bytes, or other secrets (`Axiom E4`). All maps use
//! [`BTreeMap`] for deterministic JSON output (`Axiom E5`).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::commands::exit_code::{exit_with_message, EXIT_PREFLIGHT};
use crate::commands::supervisor::creds::{resolve_cli_auth, CliAuthTarget, ExplicitTokenArgs};
use crate::commands::supervisor::query::EndpointTarget;
use crate::commands::supervisor::registry::resolve_target_state_dir;
use crate::commands::supervisor::status::collect_daemon_status;

use super::manifest::{
    parse_deploy_http_url, validate_party_hint, validate_profile_name, validate_user_id,
    DeployProfile, DeployTokenSource,
};

/// Versioned schema identifier persisted inside `.canton-deploy/<profile>.lock.json`.
pub const DEPLOY_LOCK_SCHEMA: &str = "canton-rs.deploy-lock/1";
/// Lock directory name created alongside `canton-deploy.yaml`.
pub const DEPLOY_LOCK_DIR: &str = ".canton-deploy";

/// Runtime connection target for one participant in a deployment profile.
#[derive(Clone, Debug)]
pub struct ResolvedParticipant {
    pub name: String,
    pub endpoint: EndpointTarget,
    pub token: Option<String>,
    pub is_dev_auto_signed: bool,
    pub daemon_instance: Option<String>,
    pub daemon_state_dir: Option<PathBuf>,
}

/// Executed script provenance stored inside `.canton-deploy/<profile>.lock.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutedScriptRecord {
    pub script_name: String,
    pub participant: String,
    pub dar_sha256: String,
    pub executed_at_unix_secs: u64,
}

/// Content-addressed provenance for one remote DAR pinned in `.canton-deploy/<profile>.lock.json` (`S-DAR-003`).
///
/// [CANTON-NOTE: INVARIANT] NEVER stores `GITHUB_TOKEN`, `GH_TOKEN`, `CANTON_RS_OCI_TOKEN`, or any
/// Bearer credential (`R6`, `NC-DAR3-2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockedRemoteDar {
    pub resolved_url: String,
    pub sha256: String,
    pub main_package_id: String,
}

/// Persistent idempotency state stored in `.canton-deploy/<profile>.lock.json` (ZERO secrets).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployLock {
    pub schema: String,
    pub profile: String,
    /// `participant_name -> (party_hint -> full_party_id)`.
    #[serde(default)]
    pub parties: BTreeMap<String, BTreeMap<String, String>>,
    /// `participant_name -> (main_package_id -> dar_sha256)`.
    #[serde(default)]
    pub packages: BTreeMap<String, BTreeMap<String, String>>,
    /// `run_once_key -> ExecutedScriptRecord`.
    #[serde(default)]
    pub executed_scripts: BTreeMap<String, ExecutedScriptRecord>,
    /// `canonical_remote_source -> LockedRemoteDar` (`S-DAR-003`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub remote_dars: BTreeMap<String, LockedRemoteDar>,
}

impl DeployLock {
    pub fn empty(profile: &str) -> Self {
        Self {
            schema: DEPLOY_LOCK_SCHEMA.to_string(),
            profile: profile.to_string(),
            parties: BTreeMap::new(),
            packages: BTreeMap::new(),
            executed_scripts: BTreeMap::new(),
            remote_dars: BTreeMap::new(),
        }
    }
}

/// Resolves target participants and Bearer auth tokens for `profile` (`BTreeMap`-ordered).
pub fn resolve_profile_participants(
    profile: &DeployProfile,
) -> Result<BTreeMap<String, ResolvedParticipant>, String> {
    let mut participants: BTreeMap<String, ResolvedParticipant> = BTreeMap::new();

    if profile.daemon_instance.is_some() || profile.state_dir.is_some() {
        let dir = resolve_target_state_dir(
            profile.daemon_instance.as_deref(),
            profile.state_dir.as_deref(),
        )
        .map_err(|e| exit_with_message(EXIT_PREFLIGHT, e))?;
        let report = collect_daemon_status(&dir).map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "cannot inspect daemon endpoints under '{}': {e}",
                    dir.display()
                ),
            )
        })?;
        for (label, ep) in &report.endpoints {
            let Some(name) = label
                .strip_suffix(".json")
                .or_else(|| label.strip_suffix("_json"))
            else {
                continue;
            };
            let target = parse_deploy_http_url(&ep.url)?;
            let auth = resolve_cli_auth(&CliAuthTarget {
                url: None,
                name: profile.daemon_instance.as_deref(),
                state_dir: profile.state_dir.as_deref(),
                participant: Some(name),
                target_host: &target.host,
                target_base_url: &target.base_url,
                explicit: ExplicitTokenArgs::default(),
            })?;
            participants.insert(
                name.to_string(),
                ResolvedParticipant {
                    name: name.to_string(),
                    endpoint: target,
                    token: auth.as_ref().map(|a| a.token.clone()),
                    is_dev_auto_signed: auth.as_ref().is_some_and(|a| a.is_dev_auto_signed),
                    daemon_instance: profile.daemon_instance.clone(),
                    daemon_state_dir: profile.state_dir.clone(),
                },
            );
        }
    }

    for decl in &profile.participants {
        let target = parse_deploy_http_url(&decl.json_api_url)?;
        let explicit = match &decl.token {
            Some(DeployTokenSource::Env(var)) => ExplicitTokenArgs {
                token_env: Some(var.as_str()),
                token_file: None,
            },
            Some(DeployTokenSource::File(path)) => ExplicitTokenArgs {
                token_env: None,
                token_file: Some(path.as_path()),
            },
            None => ExplicitTokenArgs::default(),
        };
        let auth = resolve_cli_auth(&CliAuthTarget {
            url: Some(&decl.json_api_url),
            name: profile.daemon_instance.as_deref(),
            state_dir: profile.state_dir.as_deref(),
            participant: Some(&decl.name),
            target_host: &target.host,
            target_base_url: &target.base_url,
            explicit,
        })?;
        participants.insert(
            decl.name.clone(),
            ResolvedParticipant {
                name: decl.name.clone(),
                endpoint: target,
                token: auth.as_ref().map(|a| a.token.clone()),
                is_dev_auto_signed: auth.as_ref().is_some_and(|a| a.is_dev_auto_signed),
                daemon_instance: profile.daemon_instance.clone(),
                daemon_state_dir: profile.state_dir.clone(),
            },
        );
    }

    if participants.is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "deployment profile resolved zero participant endpoints (configure 'daemon_instance' or 'participants:')",
        ));
    }

    Ok(participants)
}

/// Resolves the target participant name for an entity (`party`, `user`, or `script`).
pub fn resolve_entity_participant(
    explicit: Option<&str>,
    participants: &BTreeMap<String, ResolvedParticipant>,
    context: &str,
) -> Result<String, String> {
    if let Some(name) = explicit {
        if participants.contains_key(name) {
            return Ok(name.to_string());
        }
        let known: Vec<&str> = participants.keys().map(String::as_str).collect();
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "{context} references unknown participant '{name}' (available: {})",
                known.join(", ")
            ),
        ));
    }
    if participants.len() == 1 {
        if let Some(only) = participants.keys().next() {
            return Ok(only.clone());
        }
    }
    Err(exit_with_message(
        EXIT_PREFLIGHT,
        format!(
            "{context} must specify 'participant' when profile has {} participants",
            participants.len()
        ),
    ))
}

/// Validates party hints, user IDs, and participant references up front before remote mutations (`NC-E2-4`).
pub fn validate_profile_config(
    profile: &DeployProfile,
    participants: &BTreeMap<String, ResolvedParticipant>,
) -> Result<(), String> {
    for party in &profile.parties {
        validate_party_hint(&party.hint)?;
        if let Some(ref pid) = party.party_id {
            validate_party_hint(pid)?;
        }
        resolve_entity_participant(
            party.participant.as_deref(),
            participants,
            &format!("party '{}'", party.hint),
        )?;
    }
    for user in &profile.users {
        validate_user_id(&user.id)?;
        resolve_entity_participant(
            user.participant.as_deref(),
            participants,
            &format!("user '{}'", user.id),
        )?;
    }
    for (idx, script) in profile.scripts.iter().enumerate() {
        validate_user_id(&script.user_id)?;
        resolve_entity_participant(
            script.participant.as_deref(),
            participants,
            &format!("scripts[{idx}]"),
        )?;
        if let Some(ref name) = script.script_name {
            if !name.contains(':') {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    format!(
                        "scripts[{idx}].script_name '{name}' must have 'Module:Function' format"
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Returns `<base_dir>/.canton-deploy/<profile>.lock.json`.
pub fn lock_file_path(base_dir: &Path, profile: &str) -> Result<PathBuf, String> {
    validate_profile_name(profile)?;
    Ok(base_dir
        .join(DEPLOY_LOCK_DIR)
        .join(format!("{profile}.lock.json")))
}

/// Loads `.canton-deploy/<profile>.lock.json` if present, or returns an empty [`DeployLock`].
pub fn load_deploy_lock(path: &Path, profile: &str) -> Result<DeployLock, String> {
    if let Some(parent) = path.parent() {
        if fs::symlink_metadata(parent).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "refusing to follow symlink deploy lock directory '{}'",
                    parent.display()
                ),
            ));
        }
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "refusing to follow symlink deploy lock file '{}'",
                    path.display()
                ),
            ));
        }
        Ok(meta) if meta.file_type().is_file() => {}
        Ok(_) => {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "deploy lock path '{}' is not a regular file",
                    path.display()
                ),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(DeployLock::empty(profile));
        }
        Err(e) => {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("cannot inspect deploy lock file '{}': {e}", path.display()),
            ));
        }
    }
    let raw = fs::read_to_string(path).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("cannot read deploy lock file '{}': {e}", path.display()),
        )
    })?;
    let lock: DeployLock = serde_json::from_str(&raw).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("corrupt deploy lock file '{}': {e}", path.display()),
        )
    })?;
    if lock.schema != DEPLOY_LOCK_SCHEMA {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "unsupported deploy lock schema '{}' in '{}' (expected '{DEPLOY_LOCK_SCHEMA}')",
                lock.schema,
                path.display()
            ),
        ));
    }
    Ok(lock)
}

/// Atomically persists `.canton-deploy/<profile>.lock.json` with `0600` permissions (ZERO secrets).
pub fn save_deploy_lock(path: &Path, lock: &DeployLock) -> Result<(), String> {
    let payload = serde_json::to_vec_pretty(lock)
        .map_err(|e| format!("failed to serialize deploy lock: {e}"))?;
    write_private_atomic(path, &payload)
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("missing parent directory for {}", path.display()))?;
    // [CANTON-NOTE: INVARIANT] RT-008: refuse symlink lock directories and open temporary files
    // with `OsRng` random suffix + `create_new(true)` (`O_CREAT | O_EXCL`) so a pre-planted
    // symlink at a predictable `.tmp.<pid>` path can never be followed or overwritten.
    if fs::symlink_metadata(parent).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "refusing to write deploy lock inside symlink directory '{}'",
                parent.display()
            ),
        ));
    }
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "refusing to overwrite symlink deploy lock file '{}'",
                path.display()
            ),
        ));
    }
    fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    let mut nonce = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let tmp = parent.join(format!(
        ".{}.tmp.{}.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("deploy-lock"),
        std::process::id(),
        hex::encode(nonce)
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("open {}: {e}", tmp.display()))?;
    if let Err(e) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write {}: {e}", tmp.display()));
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {}: {e}", tmp.display(), path.display())
    })
}
