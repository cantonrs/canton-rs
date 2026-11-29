//! Deterministic canonical JSON hashing, secret fingerprinting, DAR metadata extraction,
//! TTL validation, and `0600` file/audit persistence for `S-OPS-001` (`daemon plan` / `daemon apply`).
//!
//! [CANTON-NOTE: INVARIANT] `plan_hash` is computed as
//! `SHA-256("canton-rs-plan/v1\0" || canonical_json)` where every object's keys are sorted
//! lexicographically via `BTreeMap` and all non-deterministic fields (`created_at_unix_secs`,
//! `expires_at_unix_secs`, temp directory prefixes, PIDs, hostnames) are excluded.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{Cursor, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

use super::diff::{CanonicalServiceSpec, CanonicalStackState};
use super::PlanGateError;
use crate::commands::supervisor::manifest::{load_dotenv, normalize_lexical_path};
use crate::commands::supervisor::{
    mask_secret_url, sanitize_argv, DaemonServiceSpec, DaemonSpec, NodeRole, StorageSpec,
    TokenSource,
};

/// Domain separation prefix (including literal NUL byte) for `S-OPS-001` `plan_hash` v1.
pub const PLAN_HASH_DOMAIN_PREFIX: &[u8] = b"canton-rs-plan/v1\0";

/// Default TTL for generated `plan.json` files (15 minutes).
pub const DEFAULT_PLAN_TTL_SECS: u64 = 900;

/// Deterministic content fingerprint and optional Daml-LF metadata for one DAR file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DarFingerprint {
    pub file_name: String,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub main_package_id: Option<String>,
    #[serde(default)]
    pub package_name: Option<String>,
    #[serde(default)]
    pub package_version: Option<String>,
}

/// Computes lowercase 64-hex SHA-256 over arbitrary bytes.
pub fn sha256_bytes_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Returns `"sha256:<64-lowercase-hex>"` over UTF-8 input so secret values are never stored in
/// plaintext while still participating in TOCTOU drift detection.
pub fn sha256_prefixed(input: &str) -> String {
    format!("sha256:{}", sha256_bytes_hex(input.as_bytes()))
}

/// Computes `"sha256:<64-lowercase-hex>"` for a file on disk without following symlinks.
pub fn sha256_file_prefixed(path: &Path) -> Result<String, PlanGateError> {
    let bytes = read_regular_file(path)?;
    Ok(format!("sha256:{}", sha256_bytes_hex(&bytes)))
}

/// Reads a regular (non-symlink) file on disk.
pub fn read_regular_file(path: &Path) -> Result<Vec<u8>, PlanGateError> {
    let meta = fs::symlink_metadata(path).map_err(|e| PlanGateError::Io {
        path: path.display().to_string(),
        detail: e.to_string(),
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PlanGateError::Io {
            path: path.display().to_string(),
            detail: "refusing non-regular file or symlink".to_string(),
        });
    }
    fs::read(path).map_err(|e| PlanGateError::Io {
        path: path.display().to_string(),
        detail: e.to_string(),
    })
}

/// Extracts content SHA-256 and Daml-LF package metadata from a DAR file on disk.
pub fn fingerprint_dar_file(path: &Path) -> Result<DarFingerprint, PlanGateError> {
    let bytes = read_regular_file(path)?;
    let sha256 = sha256_bytes_hex(&bytes);
    let size_bytes = bytes.len() as u64;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown.dar")
        .to_string();

    let (main_package_id, package_name, package_version) =
        match lf_archive::parse_loaded_dar_allow_dev(Cursor::new(&bytes)) {
            Ok(loaded) => {
                let pkg_name = loaded
                    .archive
                    .package_name
                    .clone()
                    .or_else(|| loaded.archive.manifest_name.clone());
                let pkg_ver = loaded
                    .archive
                    .package_version
                    .clone()
                    .or_else(|| loaded.archive.manifest_version.clone());
                (Some(loaded.archive.main_package_id), pkg_name, pkg_ver)
            }
            Err(_) => (None, None, None),
        };

    Ok(DarFingerprint {
        file_name,
        sha256,
        size_bytes,
        main_package_id,
        package_name,
        package_version,
    })
}

/// Redacts credentials inside URLs (including `jdbc:postgresql://...`, `@`-containing passwords
/// via `rsplit_once('@')`, sensitive query params `password`/`pass`/`passwd`/`secret`/`token`/
/// `api_key`/`apikey`, and libpq `key=value` tokens) so plaintext secrets never leak (`AC-2`).
pub fn redact_secret_url(input: &str) -> String {
    let mut out = if let Some(scheme_pos) = input.find("://") {
        let scheme_end = scheme_pos + 3;
        let scheme_prefix = &input[..scheme_end];
        let rest = &input[scheme_end..];
        // Separate `#fragment` and `?query` before parsing authority so `@` inside query/path
        // never confuses userinfo redaction.
        let (before_frag, frag) = match rest.split_once('#') {
            Some((b, f)) => (b, Some(f)),
            None => (rest, None),
        };
        let (before_query, query) = match before_frag.split_once('?') {
            Some((b, q)) => (b, Some(q)),
            None => (before_frag, None),
        };
        let (authority, path_tail) = match before_query.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (before_query, None),
        };
        let redacted_authority = match authority.rsplit_once('@') {
            Some((userinfo, hostport)) => match userinfo.split_once(':') {
                Some((user, _secret)) => format!("{user}:****@{hostport}"),
                None => authority.to_string(),
            },
            None => authority.to_string(),
        };
        let mut rebuilt = format!("{scheme_prefix}{redacted_authority}");
        if let Some(p) = path_tail {
            rebuilt.push('/');
            rebuilt.push_str(p);
        }
        if let Some(q) = query {
            rebuilt.push('?');
            rebuilt.push_str(&redact_query_string(q));
        }
        if let Some(f) = frag {
            rebuilt.push('#');
            rebuilt.push_str(f);
        }
        rebuilt
    } else {
        mask_secret_url(input)
    };

    // Also redact libpq whitespace-separated sensitive `key=value` tokens if present.
    if !out.contains("://") && out.contains('=') {
        out = redact_kv_tokens(&out);
    }
    out
}

fn is_sensitive_param_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "password"
            | "pass"
            | "passwd"
            | "pwd"
            | "secret"
            | "token"
            | "access_token"
            | "auth"
            | "api_key"
            | "apikey"
            | "jwt"
            | "credential"
            | "key"
    ) || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("api_key")
        || lower.contains("apikey")
}

fn redact_query_string(query: &str) -> String {
    query
        .split('&')
        .map(|part| {
            if let Some((k, _)) = part.split_once('=') {
                if is_sensitive_param_name(k) {
                    return format!("{k}=****");
                }
            }
            part.to_string()
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn redact_kv_tokens(input: &str) -> String {
    input
        .split_whitespace()
        .map(|part| {
            if let Some((k, _)) = part.split_once('=') {
                if is_sensitive_param_name(k) {
                    return format!("{k}=****");
                }
            }
            part.to_string()
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Strictly validates a `--plan-hash` argument: exactly 64 lowercase ASCII hex chars `[0-9a-f]{64}`.
///
/// [CANTON-NOTE: SEMANTICS] Rejects uppercase `A-F`, `sha256:`/`0x` prefixes, leading/trailing
/// whitespace, and non-64 lengths so operator copy-paste errors fail loudly before any side effect.
pub fn validate_plan_hash_format(raw: &str) -> Result<(), PlanGateError> {
    if raw.len() != 64 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(PlanGateError::MalformedPlanHash {
            provided: redact_secret_url(raw),
        });
    }
    Ok(())
}

/// Computes `expires_at_unix_secs` from `created_at_unix_secs` and `ttl_secs` with overflow safety.
///
/// [CANTON-NOTE: DEFENSIVE] Rejects `ttl_secs == 0` so zero TTL is never treated as infinite, and
/// uses `saturating_add` so `ttl_secs = u64::MAX` cannot panic.
pub fn compute_expires_at(created_at_unix_secs: u64, ttl_secs: u64) -> Result<u64, PlanGateError> {
    if ttl_secs == 0 {
        return Err(PlanGateError::InvalidTtl(ttl_secs));
    }
    Ok(created_at_unix_secs.saturating_add(ttl_secs))
}

/// Verifies `plan.json` TTL window against `now_unix_secs`.
///
/// [CANTON-NOTE: INVARIANT] Fails closed when `expires_at <= created_at` (crafted or zero-TTL plan)
/// or when `now_unix_secs >= expires_at_unix_secs`.
pub fn verify_plan_ttl(
    created_at_unix_secs: u64,
    expires_at_unix_secs: u64,
    now_unix_secs: u64,
) -> Result<(), PlanGateError> {
    if expires_at_unix_secs <= created_at_unix_secs || now_unix_secs >= expires_at_unix_secs {
        return Err(PlanGateError::PlanExpired {
            created_at_unix_secs,
            expires_at_unix_secs,
            now_unix_secs,
        });
    }
    Ok(())
}

/// Recursively converts any `serde_json::Value` into canonical compact JSON bytes with
/// lexicographically sorted object keys (`BTreeMap`) at every nesting level.
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, PlanGateError> {
    let val =
        serde_json::to_value(value).map_err(|e| PlanGateError::Serialization(e.to_string()))?;
    let mut out = Vec::with_capacity(512);
    write_canonical_json(&val, &mut out)?;
    Ok(out)
}

fn write_canonical_json(val: &Json, out: &mut Vec<u8>) -> Result<(), PlanGateError> {
    match val {
        Json::Null => out.extend_from_slice(b"null"),
        Json::Bool(true) => out.extend_from_slice(b"true"),
        Json::Bool(false) => out.extend_from_slice(b"false"),
        Json::Number(n) => {
            let encoded = serde_json::to_string(n)
                .map_err(|e| PlanGateError::Serialization(e.to_string()))?;
            out.extend_from_slice(encoded.as_bytes());
        }
        Json::String(s) => {
            let encoded = serde_json::to_string(s)
                .map_err(|e| PlanGateError::Serialization(e.to_string()))?;
            out.extend_from_slice(encoded.as_bytes());
        }
        Json::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out)?;
            }
            out.push(b']');
        }
        Json::Object(map) => {
            let sorted: BTreeMap<&str, &Json> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            out.push(b'{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                let key_enc = serde_json::to_string(k)
                    .map_err(|e| PlanGateError::Serialization(e.to_string()))?;
                out.extend_from_slice(key_enc.as_bytes());
                out.push(b':');
                write_canonical_json(v, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// Computes `SHA-256("canton-rs-plan/v1\0" || canonical_json)` as 64 lowercase hex characters.
pub fn compute_plan_hash<T: Serialize>(payload: &T) -> Result<String, PlanGateError> {
    let canonical = canonical_json_bytes(payload)?;
    let mut hasher = Sha256::new();
    hasher.update(PLAN_HASH_DOMAIN_PREFIX);
    hasher.update(&canonical);
    Ok(hex::encode(hasher.finalize()))
}

/// Collects `${VAR}` and `${VAR:-default}` variable names referenced in raw YAML text.
pub fn extract_yaml_env_refs(raw_yaml: &str) -> BTreeSet<String> {
    let mut vars = BTreeSet::new();
    let mut rest = raw_yaml;
    while let Some(start) = rest.find("${") {
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            break;
        };
        let expr = &after[..end];
        let var_name = expr.split_once(":-").map_or(expr, |(k, _)| k).trim();
        if !var_name.is_empty() {
            vars.insert(var_name.to_string());
        }
        rest = &after[end + 1..];
    }
    vars
}

/// Produces a deterministic `BTreeMap<String, String>` where every env value (from `.env` and
/// referenced process environment variables) is masked as `"sha256:<64-hex>"` — never plaintext.
pub fn mask_env_digests(
    dotenv: &BTreeMap<String, String>,
    referenced_vars: &BTreeSet<String>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in dotenv {
        out.insert(k.clone(), sha256_prefixed(v));
    }
    for var in referenced_vars {
        if let Ok(val) = std::env::var(var) {
            if !val.is_empty() {
                out.insert(var.clone(), sha256_prefixed(&val));
            }
        }
    }
    out
}

/// Masks every per-service environment entry into `"sha256:<64-hex>"`.
pub fn mask_service_env_digests(env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    env.iter()
        .map(|(k, v)| (k.clone(), sha256_prefixed(v)))
        .collect()
}

/// Replaces temporary/absolute directory prefixes (`state_dir`, `manifest_dir`) inside an argv slice
/// so canonical plan hashes do not depend on host temp directory paths.
pub fn normalize_argv_paths(
    argv: &[String],
    state_dir: &Path,
    manifest_dir: Option<&Path>,
) -> Vec<String> {
    let state_prefix = state_dir.display().to_string();
    let manifest_prefix = manifest_dir.map(|p| p.display().to_string());
    argv.iter()
        .map(|arg| {
            let mut s = arg.clone();
            if !state_prefix.is_empty() && state_prefix != "." && s.contains(&state_prefix) {
                s = s.replace(&state_prefix, "<state_dir>");
            }
            if let Some(ref mp) = manifest_prefix {
                if !mp.is_empty() && mp != "." && s.contains(mp.as_str()) {
                    s = s.replace(mp.as_str(), "<manifest_dir>");
                }
            }
            s
        })
        .collect()
}

/// Atomically writes `bytes` to `path` with mode `0600` (`0700` newly created parent dirs).
pub fn write_plan_file_0600(path: &Path, bytes: &[u8]) -> Result<(), PlanGateError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(PlanGateError::Io {
                path: path.display().to_string(),
                detail: "refusing to overwrite symlinked plan file".to_string(),
            });
        }
    }
    crate::commands::supervisor::snapshot::atomic_write_0600(path, bytes).map_err(|detail| {
        PlanGateError::Io {
            path: path.display().to_string(),
            detail,
        }
    })
}

/// Appends one JSONL audit line to `path` enforcing mode `0600` (`0700` for new parent dirs).
///
/// [CANTON-NOTE: INVARIANT] Never silently swallows I/O errors; refuses symlink targets.
pub fn append_audit_line_0600(path: &Path, json_line: &str) -> Result<(), PlanGateError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(PlanGateError::AuditLog(format!(
                "refusing to write symlinked audit log {}",
                path.display()
            )));
        }
    }
    let parent = path.parent().ok_or_else(|| {
        PlanGateError::AuditLog(format!("missing parent directory for {}", path.display()))
    })?;
    if !parent.exists() {
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder
            .create(parent)
            .map_err(|e| PlanGateError::AuditLog(format!("create {}: {e}", parent.display())))?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts
        .open(path)
        .map_err(|e| PlanGateError::AuditLog(format!("open {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| PlanGateError::AuditLog(format!("chmod 0600 {}: {e}", path.display())))?;
    }
    file.write_all(json_line.as_bytes())
        .and_then(|_| file.write_all(b"\n"))
        .and_then(|_| file.sync_all())
        .map_err(|e| PlanGateError::AuditLog(format!("write {}: {e}", path.display())))?;
    Ok(())
}

/// Probes writability of `dir` (creating it `0700` if absent) before stopping/quiescing live nodes.
///
/// [CANTON-NOTE: DEFENSIVE] Creating and unlinking a private probe file guarantees read-only backup
/// directories fail BEFORE any `/_quiesce/pause` or service shutdown occurs (`NC-OPS1-04`).
pub fn verify_backup_dir_writable(dir: &Path) -> Result<(), PlanGateError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(PlanGateError::SnapshotFailed(format!(
                    "pre-apply backup path {} is not a regular directory",
                    dir.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(0o700);
            builder.create(dir).map_err(|err| {
                PlanGateError::SnapshotFailed(format!(
                    "cannot create pre-apply backup directory {}: {err}",
                    dir.display()
                ))
            })?;
        }
        Err(e) => {
            return Err(PlanGateError::SnapshotFailed(format!(
                "cannot stat pre-apply backup directory {}: {e}",
                dir.display()
            )));
        }
    }

    let probe = dir.join(format!(".canton-plan-write-probe.{}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let create_res = opts.open(&probe);
    match create_res {
        Ok(mut f) => {
            let write_res = f.write_all(b"ok");
            drop(f);
            let _ = fs::remove_file(&probe);
            write_res.map_err(|e| {
                PlanGateError::SnapshotFailed(format!(
                    "pre-apply backup directory {} is not writable: {e}",
                    dir.display()
                ))
            })
        }
        Err(e) => Err(PlanGateError::SnapshotFailed(format!(
            "pre-apply backup directory {} is not writable: {e}",
            dir.display()
        ))),
    }
}

/// Returns the current OS operator UID string (`"uid:<euid>"` on Unix).
pub fn current_operator_uid() -> String {
    #[cfg(unix)]
    {
        // SAFETY: `libc::geteuid` is a thread-safe POSIX syscall taking no pointers or invariants.
        let uid = unsafe { libc::geteuid() };
        format!("uid:{uid}")
    }
    #[cfg(not(unix))]
    {
        std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "unknown".to_string())
    }
}

/// Computes a host-independent logical key for a DAR path (relative to manifest dir when inside it).
pub(super) fn dar_logical_key(path: &Path, manifest_dir: Option<&Path>) -> String {
    let norm = normalize_lexical_path(path);
    if let Some(mdir) = manifest_dir {
        let norm_dir = normalize_lexical_path(mdir);
        if let Ok(rel) = norm.strip_prefix(&norm_dir) {
            let s = rel.display().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    norm.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("dar")
        .to_string()
}

/// Lists regular `*.dar` files in `dir` in deterministic sorted order.
pub(super) fn collect_dar_files_from_dir(dir: &Path) -> Result<Vec<PathBuf>, PlanGateError> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let rd = fs::read_dir(dir).map_err(|e| PlanGateError::Io {
        path: dir.display().to_string(),
        detail: e.to_string(),
    })?;
    for entry in rd {
        let entry = entry.map_err(|e| PlanGateError::Io {
            path: dir.display().to_string(),
            detail: e.to_string(),
        })?;
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("dar") {
            let meta = fs::symlink_metadata(&p).map_err(|e| PlanGateError::Io {
                path: p.display().to_string(),
                detail: e.to_string(),
            })?;
            if meta.is_file() {
                out.push(p);
            }
        }
    }
    out.sort();
    Ok(out)
}

fn fingerprint_token_source(tok: Option<&TokenSource>) -> Option<String> {
    match tok? {
        TokenSource::Env(var) => {
            let val = std::env::var(var).unwrap_or_default();
            Some(sha256_prefixed(&format!("env:{var}:{val}")))
        }
        TokenSource::File(path) => {
            let content = fs::read_to_string(path).unwrap_or_default();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("token");
            Some(sha256_prefixed(&format!("file:{name}:{}", content.trim())))
        }
        TokenSource::DevJwt { .. } => Some("dev_jwt".to_string()),
    }
}

fn canonicalize_service(
    svc: &DaemonServiceSpec,
    root_state_dir: &Path,
    manifest_dir: Option<&Path>,
    cli_dar: Option<&Path>,
    dar_paths_out: &mut BTreeMap<String, PathBuf>,
) -> Result<CanonicalServiceSpec, PlanGateError> {
    let (storage_kind, pg_schema, storage_url_masked, storage_url_digest) = match &svc.storage {
        StorageSpec::Files => ("files".to_string(), None, None, None),
        StorageSpec::Memory => ("memory".to_string(), None, None, None),
        StorageSpec::Postgres { url, name } => (
            "postgres".to_string(),
            name.clone(),
            Some(redact_secret_url(url)),
            Some(sha256_prefixed(url)),
        ),
    };

    let mut dar_digests = BTreeMap::new();
    let mut candidate_dars = svc.dars.clone();
    if let Some(dir) = &svc.dar_dir {
        candidate_dars.extend(collect_dar_files_from_dir(dir)?);
    }
    if svc.role == NodeRole::Participant {
        if let Some(extra) = cli_dar {
            candidate_dars.push(extra.to_path_buf());
        }
    }
    for dar_path in candidate_dars {
        if !dar_path.exists() {
            return Err(PlanGateError::Resolution(format!(
                "DAR file not found for service '{}': {}",
                svc.name,
                dar_path.display()
            )));
        }
        let key = dar_logical_key(&dar_path, manifest_dir);
        let fp = fingerprint_dar_file(&dar_path)?;
        dar_paths_out.insert(key.clone(), dar_path);
        dar_digests.insert(key, fp);
    }

    let auth_cert_sha256 = svc
        .argv
        .windows(2)
        .find_map(|w| (w[0] == "--auth-cert").then(|| PathBuf::from(&w[1])))
        .and_then(|p| sha256_file_prefixed(&p).ok());

    let normalized_raw_argv = normalize_argv_paths(&svc.argv, root_state_dir, manifest_dir);
    let sanitized_argv: Vec<String> = sanitize_argv(&normalized_raw_argv)
        .into_iter()
        .map(|arg| redact_secret_url(&arg))
        .collect();
    let argv_digest = sha256_prefixed(&normalized_raw_argv.join("\0"));

    Ok(CanonicalServiceSpec {
        name: svc.name.clone(),
        role: svc.role.as_str().to_string(),
        ports: svc.ports.clone(),
        bind_host: svc
            .bind_host
            .clone()
            .unwrap_or_else(|| "127.0.0.1".to_string()),
        restart: svc.restart.as_str().to_string(),
        depends_on: svc.depends_on.iter().cloned().collect(),
        synchronizer_domain: svc.synchronizer_domain.clone(),
        also_synchronizers: svc.also_synchronizers.iter().cloned().collect(),
        storage_kind,
        pg_schema,
        storage_url_masked,
        storage_url_digest,
        auth_mode: svc.auth_mode.clone(),
        auth_cert_sha256,
        token_digest: fingerprint_token_source(svc.token.as_ref()),
        same_identity: svc.same_identity,
        official_write: svc.official_write,
        xray: svc.xray_override.unwrap_or(svc.xray_url.is_some()),
        group: svc.group.clone(),
        profiles: svc.profiles.iter().cloned().collect(),
        dar_digests,
        env_digests: mask_service_env_digests(&svc.env),
        sanitized_argv,
        argv_digest,
    })
}

/// Options controlling [`canonicalize_stack`].
pub(super) struct CanonicalizeStackOpts<'a> {
    pub(super) cli_pg_url: Option<&'a str>,
    pub(super) pg_schema: Option<&'a str>,
    pub(super) cli_dar: Option<&'a Path>,
    pub(super) extra_dar_files: &'a [PathBuf],
    pub(super) cli_token_env: Option<&'a str>,
    pub(super) cli_token_file: Option<&'a Path>,
    pub(super) strict_missing_dars: bool,
}

/// Computes `"sha256:<64-hex>"` for CLI `--token-env` or `--token-file` without exposing plaintext.
pub(super) fn fingerprint_cli_token(
    token_env: Option<&str>,
    token_file: Option<&Path>,
) -> Option<String> {
    if let Some(var) = token_env {
        let val = std::env::var(var).unwrap_or_default();
        return Some(sha256_prefixed(&format!("cli-env:{var}:{val}")));
    }
    if let Some(path) = token_file {
        let content = fs::read_to_string(path).unwrap_or_default();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("token");
        return Some(sha256_prefixed(&format!(
            "cli-file:{name}:{}",
            content.trim()
        )));
    }
    None
}

/// Converts a resolved [`DaemonSpec`] into a secret-free, deterministic [`CanonicalStackState`].
pub(super) fn canonicalize_stack(
    spec: &DaemonSpec,
    opts: &CanonicalizeStackOpts<'_>,
) -> Result<(CanonicalStackState, BTreeMap<String, PathBuf>), PlanGateError> {
    let manifest_dir = spec
        .manifest_path
        .as_deref()
        .and_then(Path::parent)
        .filter(|p| !p.as_os_str().is_empty());

    let mut manifest_sha256 = None;
    let mut masked_env_digests = BTreeMap::new();
    if let Some(mp) = spec.manifest_path.as_deref() {
        if mp.is_file() {
            let raw_bytes = read_regular_file(mp)?;
            manifest_sha256 = Some(format!("sha256:{}", sha256_bytes_hex(&raw_bytes)));
            let raw_str = String::from_utf8_lossy(&raw_bytes);
            let refs = extract_yaml_env_refs(&raw_str);
            let base_dir = manifest_dir.unwrap_or_else(|| Path::new("."));
            let dotenv = load_dotenv(base_dir);
            masked_env_digests = mask_env_digests(&dotenv, &refs);
        }
    }
    let canton_conf_sha256 = spec
        .canton_conf
        .as_deref()
        .filter(|p| p.is_file())
        .map(sha256_file_prefixed)
        .transpose()?;
    let bootstrap_sha256 = spec
        .bootstrap
        .as_deref()
        .filter(|p| p.is_file())
        .map(sha256_file_prefixed)
        .transpose()?;

    let mut services = BTreeMap::new();
    let mut dars = BTreeMap::new();
    let mut dar_paths = BTreeMap::new();

    for svc in &spec.services {
        let canon_svc = match canonicalize_service(
            svc,
            &spec.state_dir,
            manifest_dir,
            opts.cli_dar,
            &mut dar_paths,
        ) {
            Ok(s) => s,
            Err(err) if !opts.strict_missing_dars => {
                let mut cloned = svc.clone();
                cloned.dars.retain(|p| p.exists());
                cloned.dar_dir = cloned.dar_dir.filter(|d| d.is_dir());
                canonicalize_service(&cloned, &spec.state_dir, manifest_dir, None, &mut dar_paths)
                    .map_err(|_| err)?
            }
            Err(err) => return Err(err),
        };
        for (k, fp) in &canon_svc.dar_digests {
            dars.insert(k.clone(), fp.clone());
        }
        services.insert(svc.name.clone(), canon_svc);
    }

    for dar_path in opts.extra_dar_files {
        if !dar_path.exists() {
            if opts.strict_missing_dars {
                return Err(PlanGateError::Resolution(format!(
                    "DAR file not found: {}",
                    dar_path.display()
                )));
            }
            continue;
        }
        let key = dar_logical_key(dar_path, manifest_dir);
        let fp = fingerprint_dar_file(dar_path)?;
        dar_paths.insert(key.clone(), dar_path.clone());
        dars.insert(key, fp);
    }

    let pg_url_masked = opts.cli_pg_url.map(redact_secret_url);
    let pg_url_digest = opts.cli_pg_url.map(sha256_prefixed);
    let cli_token_digest = fingerprint_cli_token(opts.cli_token_env, opts.cli_token_file);

    let stack = CanonicalStackState {
        stack_name: spec.name.clone(),
        synchronizer: spec.synchronizer.clone(),
        logging_level: spec.logging.level.as_str().to_string(),
        logging_diagnostics: format!("{:?}", spec.logging.diagnostics).to_ascii_lowercase(),
        suppress_idle_polls: spec.logging.suppress_idle_polls,
        log_encoder: spec.log_encoder.clone(),
        log_max_bytes: spec.log_max_bytes,
        log_max_files: spec.log_max_files,
        metrics_port: spec.metrics_port,
        metrics_bind: spec.metrics_bind.clone(),
        xray: spec.xray,
        trace_rate_limit_per_sec: spec.trace_rate_limit_per_sec,
        observability: spec.observability,
        dev_auth: spec.dev_auth,
        same_identity: spec.same_identity,
        official_write: spec.official_write,
        strict_config: spec.strict_config,
        manifest_sha256,
        canton_conf_sha256,
        bootstrap_sha256,
        pg_url_masked,
        pg_url_digest,
        pg_schema: opts.pg_schema.map(String::from),
        cli_token_digest,
        masked_env_digests,
        dars,
        services,
    };
    Ok((stack, dar_paths))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        compute_expires_at, extract_yaml_env_refs, mask_env_digests, redact_secret_url,
        validate_plan_hash_format, verify_plan_ttl,
    };

    #[test]
    fn redact_secret_url_masks_jdbc_query_params_and_at_in_password() {
        let jdbc = "jdbc:postgresql://127.0.0.1:5432/canton?user=canton&password=JdbcSecretPw_9999";
        let m_jdbc = redact_secret_url(jdbc);
        assert!(!m_jdbc.contains("JdbcSecretPw_9999"), "m_jdbc={m_jdbc}");
        assert_eq!(
            m_jdbc,
            "jdbc:postgresql://127.0.0.1:5432/canton?user=canton&password=****"
        );

        let at_pw = "postgres://canton:p@ssword_AtLeak_8888@127.0.0.1:5432/canton";
        let m_at = redact_secret_url(at_pw);
        assert!(!m_at.contains("AtLeak_8888"), "m_at={m_at}");
        assert!(!m_at.contains("ssword"), "m_at={m_at}");
        assert_eq!(m_at, "postgres://canton:****@127.0.0.1:5432/canton");

        let q_pw =
            "postgres://canton@127.0.0.1:5432/canton?password=QuerySecret_7777&api_key=KeySecret_1&TOKEN=TokSecret_2";
        let m_q = redact_secret_url(q_pw);
        assert!(!m_q.contains("QuerySecret_7777"), "m_q={m_q}");
        assert!(!m_q.contains("KeySecret_1"), "m_q={m_q}");
        assert!(!m_q.contains("TokSecret_2"), "m_q={m_q}");
        assert_eq!(
            m_q,
            "postgres://canton@127.0.0.1:5432/canton?password=****&api_key=****&TOKEN=****"
        );
    }

    #[test]
    fn plan_hash_format_validation_is_strict_64_lowercase_hex() {
        let valid = "a".repeat(64);
        assert!(validate_plan_hash_format(&valid).is_ok());
        assert!(validate_plan_hash_format(&"A".repeat(64)).is_err());
        assert!(validate_plan_hash_format(&format!("sha256:{}", "a".repeat(64))).is_err());
        assert!(validate_plan_hash_format(&format!("0x{}", "a".repeat(62))).is_err());
        assert!(validate_plan_hash_format(&"a".repeat(63)).is_err());
        assert!(validate_plan_hash_format(&"a".repeat(65)).is_err());
        assert!(validate_plan_hash_format(&format!(" {}", "a".repeat(63))).is_err());
        assert!(validate_plan_hash_format(&format!("{} ", "a".repeat(64))).is_err());
    }

    #[test]
    fn ttl_boundary_and_overflow_checks_fail_closed() {
        assert!(compute_expires_at(1_000, 0).is_err());
        assert_eq!(
            compute_expires_at(1_000, u64::MAX).expect("saturating"),
            u64::MAX
        );
        assert!(verify_plan_ttl(1_000, 1_900, 1_899).is_ok());
        assert!(verify_plan_ttl(1_000, 1_900, 1_900).is_err());
        assert!(verify_plan_ttl(1_000, 1_900, 1_901).is_err());
        assert!(verify_plan_ttl(2_000, 1_500, 1_000).is_err());
        assert!(verify_plan_ttl(2_000, 2_000, 1_000).is_err());
    }

    #[test]
    fn env_secret_masking_never_exposes_plaintext_and_catches_rotation() {
        let mut dotenv1 = BTreeMap::new();
        dotenv1.insert("DB_PASSWORD".to_string(), "super-secret-v1".to_string());
        let mut dotenv2 = BTreeMap::new();
        dotenv2.insert("DB_PASSWORD".to_string(), "super-secret-v2".to_string());

        let refs = extract_yaml_env_refs("url: postgres://u:${DB_PASSWORD}@localhost/db");
        assert!(refs.contains("DB_PASSWORD"));

        let m1 = mask_env_digests(&dotenv1, &refs);
        let m2 = mask_env_digests(&dotenv2, &refs);
        let v1 = m1.get("DB_PASSWORD").expect("masked v1");
        let v2 = m2.get("DB_PASSWORD").expect("masked v2");
        assert!(v1.starts_with("sha256:"));
        assert!(!v1.contains("super-secret"));
        assert_ne!(v1, v2, "secret rotation must change digest");
    }
}
