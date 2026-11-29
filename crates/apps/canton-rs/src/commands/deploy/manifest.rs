//! Declarative manifest (`canton-deploy.yaml`), `daml.yaml`, lock file, and participant endpoint/auth
//! resolution for `canton-rs deploy` (`S-ECO-002`).
//!
//! [CANTON-NOTE: INVARIANT] All map fields use [`BTreeMap`] for deterministic iteration and JSON
//! serialization (`Axiom E5`). Lock files (`.canton-deploy/<profile>.lock.json`) are written with
//! `0600` permissions and NEVER store Bearer tokens, secrets, or `dev-jwt.key` contents (`Axiom E4`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use yaml_rust2::{Yaml, YamlLoader};

use crate::commands::exit_code::{exit_with_message, EXIT_PREFLIGHT};
use crate::commands::supervisor::manifest::{expand_env_vars, load_dotenv};
use crate::commands::supervisor::query::{parse_http_url, EndpointTarget};

#[cfg(test)]
pub use super::lock::DEPLOY_LOCK_SCHEMA;
pub use super::lock::{
    load_deploy_lock, lock_file_path, resolve_entity_participant, resolve_profile_participants,
    save_deploy_lock, validate_profile_config, DeployLock, ExecutedScriptRecord, LockedRemoteDar,
    ResolvedParticipant,
};

/// Versioned schema identifier required at the root of `canton-deploy.yaml`.
pub const DEPLOY_MANIFEST_SCHEMA: &str = "canton-rs.deploy/1";

/// External build tool selection under `project.builder`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum BuilderMode {
    #[default]
    Auto,
    Dpm,
    Damlc,
    None,
}

impl BuilderMode {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "dpm" => Ok(Self::Dpm),
            "damlc" => Ok(Self::Damlc),
            "none" => Ok(Self::None),
            other => Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("unsupported project.builder '{other}' (expected auto|dpm|damlc|none)"),
            )),
        }
    }
}

/// `project:` block inside `canton-deploy.yaml`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ProjectSpec {
    pub daml_yaml: Option<PathBuf>,
    pub builder: BuilderMode,
    pub dars: Vec<PathBuf>,
}

/// Token configuration on an explicit participant entry (`token_env` or `token_file`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeployTokenSource {
    Env(String),
    File(PathBuf),
}

/// Explicit participant endpoint declaration under `profiles.<name>.participants`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParticipantDecl {
    pub name: String,
    pub json_api_url: String,
    pub token: Option<DeployTokenSource>,
}

/// Declarative party allocation entry under `profiles.<name>.parties`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartyDecl {
    pub hint: String,
    pub party_id: Option<String>,
    pub participant: Option<String>,
    pub annotations: BTreeMap<String, String>,
}

/// Declarative user & rights entry under `profiles.<name>.users`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserDecl {
    pub id: String,
    pub participant: Option<String>,
    pub primary_party: Option<String>,
    pub act_as: Vec<String>,
    pub read_as: Vec<String>,
    pub participant_admin: bool,
}

/// Declarative init script entry under `profiles.<name>.scripts`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptDecl {
    pub dar: String,
    pub script_name: Option<String>,
    pub participant: Option<String>,
    pub user_id: String,
    pub run_once_key: Option<String>,
}

/// One deployment target profile under `profiles.<name>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeployProfile {
    pub daemon_instance: Option<String>,
    pub state_dir: Option<PathBuf>,
    pub participants: Vec<ParticipantDecl>,
    pub upgrade_check: bool,
    pub parties: Vec<PartyDecl>,
    pub users: Vec<UserDecl>,
    pub scripts: Vec<ScriptDecl>,
}

/// Parsed `canton-deploy.yaml` manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeployManifest {
    pub schema: String,
    pub base_dir: PathBuf,
    pub project: ProjectSpec,
    pub profiles: BTreeMap<String, DeployProfile>,
}

impl DeployManifest {
    /// Looks up `name` in `profiles`, returning `EXIT_PREFLIGHT (2)` if missing (`NC-E2-2`).
    pub fn profile(&self, name: &str) -> Result<&DeployProfile, String> {
        validate_profile_name(name)?;
        self.profiles.get(name).ok_or_else(|| {
            let available: Vec<&str> = self.profiles.keys().map(String::as_str).collect();
            exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "deployment profile '{name}' not found in manifest (available: {})",
                    if available.is_empty() {
                        "<none>".to_string()
                    } else {
                        available.join(", ")
                    }
                ),
            )
        })
    }
}

/// Minimal metadata extracted from a Canton 3 `daml.yaml` project file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DamlProjectMeta {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    pub init_script: Option<String>,
    pub sdk_version: Option<String>,
    pub project_dir: PathBuf,
}

impl DamlProjectMeta {
    /// Standard `dpm build` / `damlc build` output DAR path (`.daml/dist/<name>-<version>.dar`).
    pub fn dist_dar_path(&self) -> PathBuf {
        self.project_dir
            .join(".daml")
            .join("dist")
            .join(format!("{}-{}.dar", self.name, self.version))
    }
}

/// Validates that a profile name is safe to use as a filename component under `.canton-deploy/`.
pub fn validate_profile_name(profile: &str) -> Result<(), String> {
    let trimmed = profile.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
    {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "invalid deployment profile name '{profile}': only [a-zA-Z0-9._-] without '..' is permitted"
            ),
        ));
    }
    Ok(())
}

/// Validates a Canton Daml-LF party identifier or hint (`NC-E2-4`).
///
/// [CANTON-NOTE: SEMANTICS] Matches `ledger-json-api/src/v2.rs::invalid_party_char`: Daml-LF
/// party identifiers allow only ASCII letters, digits, `:`, `-`, `_`, and space.
pub fn validate_party_hint(hint: &str) -> Result<(), String> {
    let trimmed = hint.trim();
    if trimmed.is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "partyIdHint cannot be empty",
        ));
    }
    if let Some(bad) = trimmed
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_' | ' ')))
    {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "invalid partyIdHint '{hint}': contains forbidden character '{bad}' (0x{:x}); allowed characters are [a-zA-Z0-9: _-]",
                bad as u32
            ),
        ));
    }
    Ok(())
}

/// Validates a Canton Ledger API user ID (`ledger-json-api/src/v2_users.rs::valid_user_id`).
pub fn validate_user_id(id: &str) -> Result<(), String> {
    let len = id.chars().count();
    let ok = (1..=128).contains(&len)
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "@^$.!`-#+'~_|:()".contains(c));
    if !ok {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "invalid user id '{id}': must be 1..=128 characters matching [a-zA-Z0-9@^$.!`\\-#+'~_|:()]"
            ),
        ));
    }
    Ok(())
}

/// Parses a participant JSON Ledger API URL, returning an actionable error for `https://`.
///
/// [CANTON-NOTE: LIMITATION] `json_http.rs` speaks plain HTTP/1.1 only; configuring an `https://`
/// endpoint fails fast with `EXIT_PREFLIGHT (2)` and guidance to use an `http://` URL or local TLS proxy.
pub fn parse_deploy_http_url(raw: &str) -> Result<EndpointTarget, String> {
    let trimmed = raw.trim();
    if trimmed.to_ascii_lowercase().starts_with("https://") {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "HTTPS Ledger API endpoint '{trimmed}' is not supported by plain HTTP/1.1 client (json_http); configure an 'http://' URL or connect through a local TLS-terminating proxy/tunnel"
            ),
        ));
    }
    parse_http_url(trimmed)
}

/// Reads `.env`, expands `${VAR:-default}`, and parses `canton-deploy.yaml` from disk.
pub fn load_deploy_manifest(path: &Path) -> Result<DeployManifest, String> {
    let raw = fs::read_to_string(path).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("cannot read deploy manifest '{}': {e}", path.display()),
        )
    })?;
    let base_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let dotenv = load_dotenv(base_dir);
    parse_deploy_manifest_str(&raw, base_dir, &dotenv)
}

/// Expands environment variables and parses a `canton-deploy.yaml` document string.
pub fn parse_deploy_manifest_str(
    raw: &str,
    base_dir: &Path,
    dotenv: &BTreeMap<String, String>,
) -> Result<DeployManifest, String> {
    let expanded =
        expand_env_vars(raw, dotenv).map_err(|e| exit_with_message(EXIT_PREFLIGHT, e))?;
    let docs = YamlLoader::load_from_str(&expanded).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("invalid YAML syntax in deploy manifest: {e}"),
        )
    })?;
    let doc = docs.first().ok_or_else(|| {
        exit_with_message(EXIT_PREFLIGHT, "deploy manifest YAML document is empty")
    })?;
    if !matches!(doc, Yaml::Hash(_)) {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "deploy manifest root must be a YAML mapping",
        ));
    }

    let schema = yaml_str(doc, "schema").ok_or_else(|| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("missing required 'schema' field (expected '{DEPLOY_MANIFEST_SCHEMA}')"),
        )
    })?;
    if schema != DEPLOY_MANIFEST_SCHEMA {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "unsupported deploy manifest schema '{schema}' (expected '{DEPLOY_MANIFEST_SCHEMA}')"
            ),
        ));
    }

    let project = parse_project_spec(&doc["project"], base_dir)?;
    let profiles = parse_profiles_map(&doc["profiles"], base_dir)?;

    Ok(DeployManifest {
        schema,
        base_dir: base_dir.to_path_buf(),
        project,
        profiles,
    })
}

fn parse_project_spec(yaml: &Yaml, base_dir: &Path) -> Result<ProjectSpec, String> {
    if yaml.is_badvalue() || yaml.is_null() {
        return Ok(ProjectSpec::default());
    }
    if !matches!(yaml, Yaml::Hash(_)) {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "'project' must be a YAML mapping",
        ));
    }
    let daml_yaml = yaml_str(yaml, "daml_yaml")
        .map(|p| resolve_rel_confined(base_dir, &p, "project.daml_yaml"))
        .transpose()?;
    let builder = match yaml_str(yaml, "builder") {
        Some(raw) => BuilderMode::parse(&raw)?,
        None => BuilderMode::Auto,
    };
    let mut dars = Vec::new();
    for p in yaml_string_list(yaml, "dars", "project.dars")? {
        // [CANTON-NOTE: INVARIANT] Preserve remote DAR specifiers (`https://`, `gh:`, etc.)
        // verbatim without joining `base_dir` or normalizing `//` slashes.
        if crate::commands::dar::source::looks_like_remote_source(&p) {
            dars.push(PathBuf::from(p));
        } else {
            dars.push(resolve_rel_confined(base_dir, &p, "project.dars")?);
        }
    }
    Ok(ProjectSpec {
        daml_yaml,
        builder,
        dars,
    })
}

fn parse_profiles_map(
    yaml: &Yaml,
    base_dir: &Path,
) -> Result<BTreeMap<String, DeployProfile>, String> {
    if yaml.is_badvalue() || yaml.is_null() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "deploy manifest must define at least one profile under 'profiles:'",
        ));
    }
    let Some(map) = yaml.as_hash() else {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "'profiles' must be a YAML mapping of <profile_name>: { ... }",
        ));
    };
    let mut profiles = BTreeMap::new();
    for (k, v) in map {
        let name = k
            .as_str()
            .ok_or_else(|| {
                exit_with_message(EXIT_PREFLIGHT, "profile key in 'profiles' must be a string")
            })?
            .to_string();
        validate_profile_name(&name)?;
        if !matches!(v, Yaml::Hash(_)) {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("profile '{name}' must be a YAML mapping"),
            ));
        }
        let daemon_instance = yaml_str(v, "daemon_instance");
        let state_dir = yaml_str(v, "state_dir")
            .map(|p| resolve_rel_confined(base_dir, &p, &format!("profiles.{name}.state_dir")))
            .transpose()?;
        let participants = parse_participants(&v["participants"], base_dir, &name)?;
        let upgrade_check = yaml_bool(v, "upgrade_check").unwrap_or(true);
        let parties = parse_parties(&v["parties"], &name)?;
        let users = parse_users(&v["users"], &name)?;
        let scripts = parse_scripts(&v["scripts"], &name)?;
        profiles.insert(
            name,
            DeployProfile {
                daemon_instance,
                state_dir,
                participants,
                upgrade_check,
                parties,
                users,
                scripts,
            },
        );
    }
    if profiles.is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "deploy manifest must define at least one profile under 'profiles:'",
        ));
    }
    Ok(profiles)
}

fn parse_participants(
    yaml: &Yaml,
    base_dir: &Path,
    profile_name: &str,
) -> Result<Vec<ParticipantDecl>, String> {
    if yaml.is_badvalue() || yaml.is_null() {
        return Ok(Vec::new());
    }
    let Some(items) = yaml.as_vec() else {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("profiles.{profile_name}.participants must be a list"),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let name = yaml_str(item, "name").ok_or_else(|| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("profiles.{profile_name}.participants[{idx}] is missing 'name'"),
            )
        })?;
        let json_api_url = yaml_str(item, "json_api_url").ok_or_else(|| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "profiles.{profile_name}.participants[{idx}] ('{name}') is missing 'json_api_url'"
                ),
            )
        })?;
        let token = match (yaml_str(item, "token_env"), yaml_str(item, "token_file")) {
            (Some(_), Some(_)) => {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    format!(
                        "participant '{name}' in profile '{profile_name}': specify either 'token_env' or 'token_file', not both"
                    ),
                ));
            }
            (Some(var), None) => Some(DeployTokenSource::Env(var)),
            (None, Some(path)) => Some(DeployTokenSource::File(resolve_rel_confined(
                base_dir,
                &path,
                &format!("profiles.{profile_name}.participants[{idx}].token_file"),
            )?)),
            (None, None) => None,
        };
        out.push(ParticipantDecl {
            name,
            json_api_url,
            token,
        });
    }
    Ok(out)
}

fn parse_parties(yaml: &Yaml, profile_name: &str) -> Result<Vec<PartyDecl>, String> {
    if yaml.is_badvalue() || yaml.is_null() {
        return Ok(Vec::new());
    }
    let Some(items) = yaml.as_vec() else {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("profiles.{profile_name}.parties must be a list"),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let hint = yaml_str(item, "hint").ok_or_else(|| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("profiles.{profile_name}.parties[{idx}] is missing 'hint'"),
            )
        })?;
        let party_id = yaml_str(item, "party_id");
        let participant = yaml_str(item, "participant");
        let annotations = parse_string_map(
            &item["annotations"],
            &format!("profiles.{profile_name}.parties[{idx}].annotations"),
        )?;
        out.push(PartyDecl {
            hint,
            party_id,
            participant,
            annotations,
        });
    }
    Ok(out)
}

fn parse_users(yaml: &Yaml, profile_name: &str) -> Result<Vec<UserDecl>, String> {
    if yaml.is_badvalue() || yaml.is_null() {
        return Ok(Vec::new());
    }
    let Some(items) = yaml.as_vec() else {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("profiles.{profile_name}.users must be a list"),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let id = yaml_str(item, "id").ok_or_else(|| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("profiles.{profile_name}.users[{idx}] is missing 'id'"),
            )
        })?;
        let participant = yaml_str(item, "participant");
        let primary_party = yaml_str(item, "primary_party");
        let act_as = yaml_string_list(
            item,
            "act_as",
            &format!("profiles.{profile_name}.users[{idx}].act_as"),
        )?;
        let read_as = yaml_string_list(
            item,
            "read_as",
            &format!("profiles.{profile_name}.users[{idx}].read_as"),
        )?;
        let participant_admin = yaml_bool(item, "participant_admin").unwrap_or(false);
        out.push(UserDecl {
            id,
            participant,
            primary_party,
            act_as,
            read_as,
            participant_admin,
        });
    }
    Ok(out)
}

fn parse_scripts(yaml: &Yaml, profile_name: &str) -> Result<Vec<ScriptDecl>, String> {
    if yaml.is_badvalue() || yaml.is_null() {
        return Ok(Vec::new());
    }
    let Some(items) = yaml.as_vec() else {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("profiles.{profile_name}.scripts must be a list"),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let dar = yaml_str(item, "dar").unwrap_or_else(|| "main".to_string());
        let script_name = yaml_str(item, "script_name");
        let participant = yaml_str(item, "participant");
        let user_id = yaml_str(item, "user_id").unwrap_or_else(|| "participant_admin".to_string());
        let run_once_key = yaml_str(item, "run_once_key");
        if let Some(ref key) = run_once_key {
            if key.trim().is_empty() {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    format!("profiles.{profile_name}.scripts[{idx}].run_once_key cannot be empty"),
                ));
            }
        }
        out.push(ScriptDecl {
            dar,
            script_name,
            participant,
            user_id,
            run_once_key,
        });
    }
    Ok(out)
}

/// Parses a Canton 3 `daml.yaml` project file (`name`, `version`, `source`, `init-script`, `sdk-version`).
pub fn parse_daml_yaml(path: &Path) -> Result<DamlProjectMeta, String> {
    let raw = fs::read_to_string(path).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("cannot read daml.yaml '{}': {e}", path.display()),
        )
    })?;
    let project_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    parse_daml_yaml_str(&raw, &project_dir)
}

/// Parses raw `daml.yaml` YAML text.
pub fn parse_daml_yaml_str(raw: &str, project_dir: &Path) -> Result<DamlProjectMeta, String> {
    let docs = YamlLoader::load_from_str(raw).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("invalid YAML syntax in daml.yaml: {e}"),
        )
    })?;
    let doc = docs
        .first()
        .ok_or_else(|| exit_with_message(EXIT_PREFLIGHT, "daml.yaml is empty"))?;
    if !matches!(doc, Yaml::Hash(_)) {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "daml.yaml root must be a YAML mapping",
        ));
    }
    let name = yaml_str(doc, "name").ok_or_else(|| {
        exit_with_message(EXIT_PREFLIGHT, "daml.yaml is missing required field 'name'")
    })?;
    let version = yaml_str(doc, "version").ok_or_else(|| {
        exit_with_message(
            EXIT_PREFLIGHT,
            "daml.yaml is missing required field 'version'",
        )
    })?;
    // [CANTON-NOTE: INVARIANT] RT-018: strictly validate `daml.yaml` `name` and `version` so
    // `dist_dar_path` cannot traverse outside `.daml/dist/` and `render_init_manifest` cannot
    // inject YAML keys via embedded newlines.
    validate_daml_package_name(&name)?;
    validate_daml_package_version(&version)?;
    let init_script = yaml_str(doc, "init-script");
    if let Some(ref s) = init_script {
        if s.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "daml.yaml 'init-script' must not contain CR/LF/NUL characters",
            ));
        }
    }
    Ok(DamlProjectMeta {
        name,
        version,
        source: yaml_str(doc, "source"),
        init_script,
        sdk_version: yaml_str(doc, "sdk-version"),
        project_dir: project_dir.to_path_buf(),
    })
}

/// Validates a `daml.yaml` package name (`[a-zA-Z0-9_-]{1,128}`, zero path separators or newlines, `RT-018`).
pub fn validate_daml_package_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "invalid daml.yaml package name '{name}': only [a-zA-Z0-9_-] (1..=128 chars) is permitted"
            ),
        ));
    }
    Ok(())
}

/// Validates a `daml.yaml` version (`[0-9]+(\.[0-9]+)*`, zero path separators or newlines, `RT-018`).
pub fn validate_daml_package_version(version: &str) -> Result<(), String> {
    let valid = !version.is_empty()
        && version.len() <= 64
        && version
            .split('.')
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()));
    if !valid {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "invalid daml.yaml version '{version}': expected dot-separated numeric SemVer (e.g. 1.0.0)"
            ),
        ));
    }
    Ok(())
}

/// Renders a starter `canton-deploy.yaml` manifest, optionally pre-populated from `daml.yaml` (`ECO2-01`).
pub fn render_init_manifest(daml: Option<(&Path, &DamlProjectMeta)>) -> String {
    let mut out = String::new();
    out.push_str("# Declarative deployment manifest for `canton-rs deploy` (S-ECO-002)\n");
    out.push_str(&format!("schema: {DEPLOY_MANIFEST_SCHEMA}\n\n"));
    out.push_str("project:\n");
    if let Some((daml_path, meta)) = daml {
        out.push_str(&format!(
            "  # Seeded from {} v{}\n",
            sanitize_yaml_comment(&meta.name),
            sanitize_yaml_comment(&meta.version),
        ));
        out.push_str(&format!(
            "  daml_yaml: \"{}\"\n",
            escape_yaml_double_quoted(&daml_path.display().to_string())
        ));
        out.push_str("  builder: auto\n");
    } else {
        out.push_str("  builder: none\n");
        out.push_str("  dars:\n");
        out.push_str("    - ./contracts/target/sample-contract.dar\n");
    }
    out.push_str("\nprofiles:\n");
    out.push_str("  localnet:\n");
    out.push_str("    daemon_instance: dev\n");
    out.push_str("    upgrade_check: true\n");
    out.push_str("    parties:\n");
    out.push_str("      - hint: Issuer\n");
    out.push_str("        participant: p1\n");
    out.push_str("        annotations:\n");
    out.push_str("          role: issuer\n");
    out.push_str("      - hint: Investor\n");
    out.push_str("        participant: p1\n");
    out.push_str("    users:\n");
    out.push_str("      - id: app_backend\n");
    out.push_str("        participant: p1\n");
    out.push_str("        primary_party: Issuer\n");
    out.push_str("        act_as: [Issuer, Investor]\n");
    out.push_str("        read_as: [Investor]\n");
    out.push_str("        participant_admin: false\n");
    if let Some((_, meta)) = daml {
        if let Some(ref init_script) = meta.init_script {
            out.push_str("    scripts:\n");
            out.push_str("      - dar: main\n");
            out.push_str(&format!(
                "        script_name: \"{}\"\n",
                escape_yaml_double_quoted(init_script)
            ));
            out.push_str("        participant: p1\n");
            out.push_str("        user_id: app_backend\n");
            out.push_str("        run_once_key: init-v1\n");
        }
    }
    out
}

fn sanitize_yaml_comment(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

fn escape_yaml_double_quoted(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
        .replace('\t', "\\t")
}

/// Resolves a manifest-configured path while blocking relative `..` escapes above `base_dir`
/// and forbidden control characters (`RT-018`).
fn resolve_rel_confined(base_dir: &Path, raw: &str, field: &str) -> Result<PathBuf, String> {
    if raw.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("{field} path '{raw}' contains forbidden CR/LF/NUL characters"),
        ));
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        return Ok(normalize_lexical_path(p));
    }
    // Track lexical depth relative to `base_dir` to reject `..` traversal above project root.
    let mut depth: isize = 0;
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(exit_with_message(
                        EXIT_PREFLIGHT,
                        format!(
                            "{field} relative path '{raw}' traverses outside project directory"
                        ),
                    ));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Ok(normalize_lexical_path(p));
            }
        }
    }
    Ok(normalize_lexical_path(&base_dir.join(p)))
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        if matches!(comp, Component::CurDir) && !out.as_os_str().is_empty() {
            continue;
        }
        out.push(comp.as_os_str());
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn yaml_str(doc: &Yaml, key: &str) -> Option<String> {
    let v = &doc[key];
    if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    } else {
        v.as_i64().map(|n| n.to_string())
    }
}

fn yaml_bool(doc: &Yaml, key: &str) -> Option<bool> {
    doc[key].as_bool()
}

fn yaml_string_list(doc: &Yaml, key: &str, context: &str) -> Result<Vec<String>, String> {
    let arr = &doc[key];
    if arr.is_badvalue() || arr.is_null() {
        return Ok(Vec::new());
    }
    let Some(items) = arr.as_vec() else {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("'{context}' must be a YAML list"),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let s = item.as_str().ok_or_else(|| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("'{context}[{idx}]' must be a string"),
            )
        })?;
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    Ok(out)
}

fn parse_string_map(yaml: &Yaml, context: &str) -> Result<BTreeMap<String, String>, String> {
    if yaml.is_badvalue() || yaml.is_null() {
        return Ok(BTreeMap::new());
    }
    let Some(hash) = yaml.as_hash() else {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("'{context}' must be a YAML mapping"),
        ));
    };
    let mut out = BTreeMap::new();
    for (k, v) in hash {
        let ks = k.as_str().ok_or_else(|| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("keys in '{context}' must be strings"),
            )
        })?;
        let vs = if let Some(s) = v.as_str() {
            s.to_string()
        } else if let Some(n) = v.as_i64() {
            n.to_string()
        } else if let Some(b) = v.as_bool() {
            b.to_string()
        } else {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("value for '{context}.{ks}' must be a string, integer, or boolean"),
            ));
        };
        out.insert(ks.to_string(), vs);
    }
    Ok(out)
}
