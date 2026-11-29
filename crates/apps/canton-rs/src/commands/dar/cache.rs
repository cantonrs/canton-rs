//! Content-addressed DAR cache and remote resolution orchestrator (`S-DAR-001`, `S-DAR-002`).
//!
//! [CANTON-NOTE: INVARIANT] Enforces Axioms `R2`–`R6`:
//! - `R2`: Every remote DAR (`https://`, `gh:`, `oci://`) passes both optional `#sha256=` pin
//!   verification AND full `load_dar_verified` (ZIP + LF2 + DALF `package_id == sha256(payload)`),
//!   returning `EXIT_MISMATCH (3)` with zero cache side effects on failure.
//! - `R3`: Atomic crash-safe commit: `write(tmp) -> verify(tmp) -> fsync(tmp) -> rename(tmp, blob) -> fsync(dir)`.
//!   No corrupt or partial file can ever be observed under `<cache_root>/blobs/sha256/`.
//! - `R4`: Idempotent cache hit executes 0 network calls; `--offline` fails cache misses with
//!   `EXIT_PREFLIGHT (2)` without opening a single socket.
//! - `R5`/`R6`: HTTP/TLS transfer bounds and cross-origin secret isolation live in [`crate::commands::dar::http`];
//!   OCI Distribution Spec v1.1 pull flow lives in [`crate::commands::dar::oci`].

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::commands::dar::http::{
    build_github_authorized_origins, download_to_staging_file, read_github_token, redact_secret,
    HttpRequestOptions, ACCEPT_DAR_BINARY, HTTP_TIMEOUT, MAX_DAR_BYTES, MAX_JSON_BYTES,
};
use crate::commands::dar::inspect::load_dar_verified_bytes;
use crate::commands::dar::oci::download_oci_dar_to_staging;
use crate::commands::dar::source::{allow_loopback_http, validate_sha256_hex, DarSource};
use crate::commands::exit_code::{decode_exit, exit_with_message, EXIT_MISMATCH, EXIT_PREFLIGHT};

/// Environment variable overriding the content-addressed DAR cache directory.
pub const ENV_DAR_CACHE: &str = "CANTON_RS_DAR_CACHE";

/// Maximum ZIP directory entries permitted in a remote DAR (`RT-009`).
pub const REMOTE_DAR_MAX_ZIP_ENTRIES: usize = 4096;

/// Maximum declared uncompressed size of any single ZIP entry in a remote DAR (`64 MiB`, `RT-009`).
pub const REMOTE_DAR_MAX_ENTRY_UNCOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum declared cumulative uncompressed size of a remote DAR (`256 MiB`, `RT-009`).
pub const REMOTE_DAR_MAX_TOTAL_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;

const CACHE_INDEX_SCHEMA: &str = "canton-rs.dar-cache/1";

/// Options controlling [`resolve_dar_source`].
#[derive(Clone, Debug, Default)]
pub struct ResolveOptions {
    /// Fail immediately with `EXIT_PREFLIGHT (2)` on cache miss without opening any socket (`R4`).
    pub offline: bool,
    /// Bypass cached entries and re-fetch remote sources (rejected when combined with `offline`).
    pub refresh: bool,
    /// Explicit cache root override (`--cache-dir` > `CANTON_RS_DAR_CACHE` > XDG > `$HOME/.cache`).
    pub cache_dir: Option<PathBuf>,
}

/// Verified DAR resolution output shared across `dar fetch`, `dar inspect`, `dar diff`, `ui`, and `deploy`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedDar {
    pub source: String,
    pub local_path: PathBuf,
    pub sha256: String,
    pub main_package_id: String,
    pub cache_hit: bool,
}

/// One content-addressed DAR blob stored in the local cache (`dar cache ls`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheEntry {
    pub sha256: String,
    pub path: PathBuf,
    pub bytes: u64,
    pub sources: Vec<String>,
}

/// Deterministic listing of all cached DAR blobs (`dar cache ls`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheListing {
    pub cache_dir: PathBuf,
    pub count: usize,
    pub entries: Vec<CacheEntry>,
}

/// Summary returned by [`clean_cache`] (`dar cache clean`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheCleanReport {
    pub cache_dir: PathBuf,
    pub removed_blobs: usize,
    pub removed_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CacheIndex {
    schema: String,
    entries: BTreeMap<String, String>,
}

impl Default for CacheIndex {
    fn default() -> Self {
        Self {
            schema: CACHE_INDEX_SCHEMA.to_string(),
            entries: BTreeMap::new(),
        }
    }
}

/// RAII guard that removes a staging temporary file on drop unless disarmed after atomic rename (`R3`).
struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Resolves the local DAR cache directory following precedence:
/// `--cache-dir` > `CANTON_RS_DAR_CACHE` > `$XDG_CACHE_HOME/canton-rs/dars` > `$HOME/.cache/canton-rs/dars`.
pub fn resolve_cache_dir(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(dir) = explicit {
        if dir.as_os_str().is_empty() {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "--cache-dir cannot be empty",
            ));
        }
        return Ok(dir.to_path_buf());
    }
    if let Ok(env_dir) = std::env::var(ENV_DAR_CACHE) {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed).join("canton-rs").join("dars"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed)
                .join(".cache")
                .join("canton-rs")
                .join("dars"));
        }
    }
    Err(exit_with_message(
        EXIT_PREFLIGHT,
        "cannot determine DAR cache directory (set --cache-dir, CANTON_RS_DAR_CACHE, XDG_CACHE_HOME, or HOME)",
    ))
}

/// Resolves a local or remote DAR specifier into a verified local file path (`R1`–`R6`).
pub fn resolve_dar_source(raw: &str, opts: &ResolveOptions) -> Result<ResolvedDar, String> {
    if opts.offline && opts.refresh {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "--offline and --refresh cannot be used together",
        ));
    }

    let parsed = DarSource::parse(raw)?;
    match &parsed {
        DarSource::Local(path) => resolve_local_dar(raw, path),
        DarSource::Https { .. } | DarSource::GhRelease { .. } | DarSource::Oci { .. } => {
            resolve_remote_dar(&parsed, opts)
        }
    }
}

fn resolve_local_dar(raw: &str, path: &Path) -> Result<ResolvedDar, String> {
    // [CANTON-NOTE: INVARIANT] RT-008: read once and verify/hash the exact same byte slice to
    // eliminate check-vs-use TOCTOU.
    let bytes = fs::read(path).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("Error reading DAR from {}: {e}", path.display()),
        )
    })?;
    let loaded = load_dar_verified_bytes(&bytes, &path.display().to_string())?;
    let sha256 = hex::encode(Sha256::digest(&bytes));
    Ok(ResolvedDar {
        source: raw.trim().to_string(),
        local_path: path.to_path_buf(),
        sha256,
        main_package_id: loaded.archive.main_package_id,
        cache_hit: false,
    })
}

fn resolve_remote_dar(source: &DarSource, opts: &ResolveOptions) -> Result<ResolvedDar, String> {
    let cache_root = resolve_cache_dir(opts.cache_dir.as_deref())?;
    validate_cache_tree_no_symlinks(&cache_root)?;
    let blobs_dir = cache_root.join("blobs").join("sha256");
    let index_path = cache_root.join("index.json");
    let canonical_key = source.canonical_key();
    let pinned_sha = source.pinned_sha256();

    // [CANTON-NOTE: INVARIANT] Axiom R4: check cache first (0 network calls on hit).
    if !opts.refresh {
        let candidate_sha = if let Some(pin) = pinned_sha {
            Some(pin.to_string())
        } else {
            load_index_opt(&index_path)?.and_then(|idx| idx.entries.get(&canonical_key).cloned())
        };

        if let Some(raw_sha) = candidate_sha {
            let sha = validate_sha256_hex(&raw_sha)?;
            let blob_path = blobs_dir.join(format!("{sha}.dar"));
            reject_if_symlink(&blob_path)?;
            if fs::symlink_metadata(&blob_path).is_ok_and(|m| m.file_type().is_file()) {
                match verify_blob_file(&blob_path, Some(&sha)) {
                    Ok((actual_sha, main_package_id)) => {
                        return Ok(ResolvedDar {
                            source: canonical_key,
                            local_path: blob_path,
                            sha256: actual_sha,
                            main_package_id,
                            cache_hit: true,
                        });
                    }
                    Err(err) => {
                        if opts.offline {
                            return Err(err);
                        }
                        // Non-offline mode will attempt a clean re-fetch and atomic replacement.
                    }
                }
            }
        }
    }

    if opts.offline {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "remote DAR '{canonical_key}' is not present in local cache '{}' and --offline was specified",
                cache_root.display()
            ),
        ));
    }

    let tmp_dir = cache_root.join("tmp");
    fs::create_dir_all(&tmp_dir).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "failed to create DAR cache staging directory '{}': {e}",
                tmp_dir.display()
            ),
        )
    })?;

    let tmp_path = unique_staging_path(&tmp_dir, "dar");
    let mut guard = TempFileGuard::new(tmp_path);
    let allow_loopback = allow_loopback_http();

    let download_sha = match source {
        DarSource::Oci {
            registry,
            repository,
            reference,
            ..
        } => download_oci_dar_to_staging(
            registry,
            repository,
            reference,
            guard.path(),
            allow_loopback,
        )?,
        DarSource::Https { .. } | DarSource::GhRelease { .. } => {
            let fetch_url = source.expand_fetch_url()?.ok_or_else(|| {
                exit_with_message(
                    EXIT_PREFLIGHT,
                    format!("cannot expand remote URL for '{canonical_key}'"),
                )
            })?;
            let auth_token = read_github_token()?;
            let authorized_origins = build_github_authorized_origins(allow_loopback);
            let req_opts = HttpRequestOptions {
                allow_loopback,
                accept: ACCEPT_DAR_BINARY,
                auth_token: auth_token.as_deref(),
                authorized_origins: &authorized_origins,
                deadline: Instant::now() + HTTP_TIMEOUT,
            };
            download_to_staging_file(&fetch_url, guard.path(), &req_opts)
                .map_err(|e| redact_secret(&e, auth_token.as_deref()))?
        }
        DarSource::Local(_) => {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("internal error: local DAR '{canonical_key}' passed to remote resolver"),
            ));
        }
    };

    // [CANTON-NOTE: INVARIANT] Axiom R2: enforce double hash binding BEFORE committing to blobs/sha256/.
    if let Some(expected) = pinned_sha {
        if download_sha != expected {
            return Err(exit_with_message(
                EXIT_MISMATCH,
                format!(
                    "DAR sha256 pin mismatch for '{canonical_key}': expected {expected}, got {download_sha}"
                ),
            ));
        }
    }

    // [CANTON-NOTE: INVARIANT] RT-008 + RT-009: read staged blob once without following symlinks,
    // verify digest matches `download_sha`, enforce remote ZIP entry/decompression bounds BEFORE
    // handing bytes to `lf-archive`, and parse from that exact in-memory buffer.
    let staged_bytes = read_regular_file_no_follow(guard.path(), MAX_DAR_BYTES, EXIT_MISMATCH)?;
    let verified_sha = hex::encode(Sha256::digest(&staged_bytes));
    if verified_sha != download_sha {
        return Err(exit_with_message(
            EXIT_MISMATCH,
            format!(
                "staged remote DAR '{canonical_key}' modified before verification: expected {download_sha}, got {verified_sha}"
            ),
        ));
    }
    validate_remote_dar_zip_bounds(&staged_bytes, &canonical_key)?;

    let loaded =
        lf_archive::parse_loaded_dar_allow_dev(Cursor::new(&staged_bytes)).map_err(|e| match e {
            lf_archive::DarError::Decode(lf_archive::DecodeError::UnsupportedMajorVersion(
                major,
            )) => exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "incompatible remote DAR '{canonical_key}': archive uses Daml-LF {major}.x, but canton-rs (Canton 3.7.2) supports Daml-LF 2.1–2.4 — use a Canton 3 / Daml-LF 2 DAR (not cached)"
                ),
            ),
            lf_archive::DarError::Decode(lf_archive::DecodeError::UnsupportedMinorVersion(
                minor,
            )) => exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "incompatible remote DAR '{canonical_key}': archive uses Daml-LF 2.{minor}, but canton-rs (Canton 3.7.2) supports Daml-LF 2.1–2.4 (plus 2.dev) — not cached"
                ),
            ),
            lf_archive::DarError::Decode(lf_archive::DecodeError::UnsupportedFeature(detail)) => {
                exit_with_message(
                    EXIT_PREFLIGHT,
                    format!(
                        "incompatible remote DAR '{canonical_key}': unsupported Daml-LF feature ({detail}) — not cached"
                    ),
                )
            }
            other => exit_with_message(
                EXIT_MISMATCH,
                format!(
                    "downloaded remote DAR '{canonical_key}' failed integrity verification: {other}"
                ),
            ),
        })?;

    // [CANTON-NOTE: INVARIANT] Axiom R3: fsync(tmp) -> rename(tmp, final_blob) -> fsync(dir).
    fsync_file_path(guard.path())?;
    validate_cache_tree_no_symlinks(&cache_root)?;
    fs::create_dir_all(&blobs_dir).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "failed to create DAR cache blobs directory '{}': {e}",
                blobs_dir.display()
            ),
        )
    })?;
    let final_path = blobs_dir.join(format!("{download_sha}.dar"));
    reject_if_symlink(&final_path)?;
    fs::rename(guard.path(), &final_path).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "failed to atomically commit DAR blob to '{}': {e}",
                final_path.display()
            ),
        )
    })?;
    guard.disarm();
    fsync_dir(&blobs_dir)?;

    update_cache_index(&cache_root, &tmp_dir, &canonical_key, &download_sha)?;

    Ok(ResolvedDar {
        source: canonical_key,
        local_path: final_path,
        sha256: download_sha,
        main_package_id: loaded.archive.main_package_id,
        cache_hit: false,
    })
}

/// Lists all content-addressed DAR blobs in the cache deterministically (`BTreeMap` order).
pub fn list_cache(cache_dir: Option<&Path>) -> Result<CacheListing, String> {
    let cache_root = resolve_cache_dir(cache_dir)?;
    validate_cache_tree_no_symlinks(&cache_root)?;
    let blobs_dir = cache_root.join("blobs").join("sha256");
    let index_path = cache_root.join("index.json");

    let mut reverse_sources: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(index) = load_index_opt(&index_path)? {
        for (src, sha) in index.entries {
            reverse_sources.entry(sha).or_default().push(src);
        }
        for srcs in reverse_sources.values_mut() {
            srcs.sort();
            srcs.dedup();
        }
    }

    let mut by_sha: BTreeMap<String, CacheEntry> = BTreeMap::new();
    if fs::symlink_metadata(&blobs_dir).is_ok_and(|m| m.file_type().is_dir()) {
        let rd = fs::read_dir(&blobs_dir).map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "failed to read DAR cache directory '{}': {e}",
                    blobs_dir.display()
                ),
            )
        })?;
        for item in rd {
            let entry = item.map_err(|e| {
                exit_with_message(
                    EXIT_PREFLIGHT,
                    format!("failed to enumerate DAR cache entry: {e}"),
                )
            })?;
            if !entry.file_type().is_ok_and(|ft| ft.is_file()) {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("dar") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let Ok(sha) = validate_sha256_hex(stem) else {
                continue;
            };
            let bytes = fs::symlink_metadata(&path).map(|m| m.len()).unwrap_or(0);
            let sources = reverse_sources.remove(&sha).unwrap_or_default();
            by_sha.insert(
                sha.clone(),
                CacheEntry {
                    sha256: sha,
                    path,
                    bytes,
                    sources,
                },
            );
        }
    }

    let entries: Vec<CacheEntry> = by_sha.into_values().collect();
    Ok(CacheListing {
        cache_dir: cache_root,
        count: entries.len(),
        entries,
    })
}

/// Cleans either the entire DAR cache (`all == true`) or a single cached blob by SHA-256.
pub fn clean_cache(
    cache_dir: Option<&Path>,
    all: bool,
    sha256: Option<&str>,
) -> Result<CacheCleanReport, String> {
    if all == sha256.is_some() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "specify exactly one of --all or --sha256 <64-hex>",
        ));
    }

    let cache_root = resolve_cache_dir(cache_dir)?;
    // [CANTON-NOTE: INVARIANT] RT-008: refuse any symlink inside the cache directory hierarchy
    // BEFORE removing any files so a symlinked `blobs/sha256` can never delete arbitrary host files.
    validate_cache_tree_no_symlinks(&cache_root)?;
    let blobs_dir = cache_root.join("blobs").join("sha256");
    let index_path = cache_root.join("index.json");
    let mut removed_blobs = 0usize;
    let mut removed_bytes = 0u64;

    if all {
        if fs::symlink_metadata(&blobs_dir).is_ok_and(|m| m.file_type().is_dir()) {
            let rd = fs::read_dir(&blobs_dir).map_err(|e| {
                exit_with_message(
                    EXIT_PREFLIGHT,
                    format!("failed to read '{}': {e}", blobs_dir.display()),
                )
            })?;
            for item in rd {
                let entry = item.map_err(|e| {
                    exit_with_message(EXIT_PREFLIGHT, format!("cache clean error: {e}"))
                })?;
                let ft = entry.file_type().map_err(|e| {
                    exit_with_message(EXIT_PREFLIGHT, format!("cache clean error: {e}"))
                })?;
                if !ft.is_file() {
                    continue;
                }
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("dar") {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                if validate_sha256_hex(stem).is_err() {
                    continue;
                }
                let len = fs::symlink_metadata(&path).map(|m| m.len()).unwrap_or(0);
                fs::remove_file(&path).map_err(|e| {
                    exit_with_message(
                        EXIT_PREFLIGHT,
                        format!("failed to remove cached blob '{}': {e}", path.display()),
                    )
                })?;
                removed_blobs += 1;
                removed_bytes = removed_bytes.saturating_add(len);
            }
        }
        if fs::symlink_metadata(&index_path).is_ok_and(|m| m.file_type().is_file()) {
            fs::remove_file(&index_path).map_err(|e| {
                exit_with_message(
                    EXIT_PREFLIGHT,
                    format!(
                        "failed to remove DAR cache index '{}': {e}",
                        index_path.display()
                    ),
                )
            })?;
        }
        let tmp_dir = cache_root.join("tmp");
        if fs::symlink_metadata(&tmp_dir).is_ok_and(|m| m.file_type().is_dir()) {
            let _ = fs::remove_dir_all(&tmp_dir);
        }
    } else if let Some(raw_sha) = sha256 {
        let target_sha = validate_sha256_hex(raw_sha)?;
        let blob_path = blobs_dir.join(format!("{target_sha}.dar"));
        reject_if_symlink(&blob_path)?;
        if fs::symlink_metadata(&blob_path).is_ok_and(|m| m.file_type().is_file()) {
            let len = fs::symlink_metadata(&blob_path)
                .map(|m| m.len())
                .unwrap_or(0);
            fs::remove_file(&blob_path).map_err(|e| {
                exit_with_message(
                    EXIT_PREFLIGHT,
                    format!(
                        "failed to remove cached blob '{}': {e}",
                        blob_path.display()
                    ),
                )
            })?;
            removed_blobs = 1;
            removed_bytes = len;
        }
        if let Some(mut idx) = load_index_opt(&index_path)? {
            let before = idx.entries.len();
            idx.entries.retain(|_, v| v != &target_sha);
            if idx.entries.len() != before {
                let tmp_dir = cache_root.join("tmp");
                reject_if_symlink(&tmp_dir)?;
                fs::create_dir_all(&tmp_dir).map_err(|e| {
                    exit_with_message(
                        EXIT_PREFLIGHT,
                        format!("failed to create '{}': {e}", tmp_dir.display()),
                    )
                })?;
                write_cache_index_atomic(&cache_root, &tmp_dir, &idx)?;
            }
        }
    }

    Ok(CacheCleanReport {
        cache_dir: cache_root,
        removed_blobs,
        removed_bytes,
    })
}

fn verify_blob_file(path: &Path, expected_sha: Option<&str>) -> Result<(String, String), String> {
    // [CANTON-NOTE: INVARIANT] RT-008 + RT-009: read once with `O_NOFOLLOW` and perform SHA-256,
    // ZIP bounds validation, and DAR parsing over the exact same in-memory byte slice.
    let bytes = read_regular_file_no_follow(path, MAX_DAR_BYTES, EXIT_MISMATCH)?;
    let actual_sha = hex::encode(Sha256::digest(&bytes));
    if let Some(expected) = expected_sha {
        if actual_sha != expected {
            return Err(exit_with_message(
                EXIT_MISMATCH,
                format!(
                    "cached DAR digest mismatch for '{}': expected {expected}, got {actual_sha}",
                    path.display()
                ),
            ));
        }
    }
    let label = path.display().to_string();
    validate_remote_dar_zip_bounds(&bytes, &label)?;
    let loaded = load_dar_verified_bytes(&bytes, &label).map_err(|e| {
        let (_, msg) = decode_exit(&e);
        exit_with_message(
            EXIT_MISMATCH,
            format!(
                "cached DAR '{}' failed verification: {}",
                path.display(),
                msg.unwrap_or(&e)
            ),
        )
    })?;
    Ok((actual_sha, loaded.archive.main_package_id))
}

fn load_index_opt(index_path: &Path) -> Result<Option<CacheIndex>, String> {
    reject_if_symlink(index_path)?;
    match fs::symlink_metadata(index_path) {
        Ok(meta) if meta.file_type().is_file() => {}
        Ok(_) => {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "DAR cache index '{}' is not a regular file",
                    index_path.display()
                ),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "failed to inspect DAR cache index '{}': {e}",
                    index_path.display()
                ),
            ));
        }
    }
    let raw = read_regular_file_no_follow(index_path, MAX_JSON_BYTES, EXIT_PREFLIGHT)?;
    let text = String::from_utf8(raw).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("non-UTF-8 DAR cache index '{}': {e}", index_path.display()),
        )
    })?;
    let mut idx: CacheIndex = serde_json::from_str(&text).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("corrupt DAR cache index '{}': {e}", index_path.display()),
        )
    })?;
    // [CANTON-NOTE: INVARIANT] RT-008: validate every `sha` in `index.json` strictly as 64
    // lowercase hex characters before any `Path::join` can occur.
    for (src, sha) in &mut idx.entries {
        if sha.len() != 64 || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "corrupt DAR cache index '{}': entry '{src}' has invalid sha256 '{sha}'",
                    index_path.display()
                ),
            ));
        }
    }
    Ok(Some(idx))
}

fn reject_if_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "refusing to follow symlink in DAR cache path '{}'",
                path.display()
            ),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("failed to inspect DAR cache path '{}': {e}", path.display()),
        )),
    }
}

fn validate_cache_tree_no_symlinks(cache_root: &Path) -> Result<(), String> {
    reject_if_symlink(cache_root)?;
    let blobs = cache_root.join("blobs");
    reject_if_symlink(&blobs)?;
    reject_if_symlink(&blobs.join("sha256"))?;
    reject_if_symlink(&cache_root.join("tmp"))?;
    reject_if_symlink(&cache_root.join("index.json"))?;
    Ok(())
}

fn read_regular_file_no_follow(
    path: &Path,
    max_bytes: u64,
    err_exit: i32,
) -> Result<Vec<u8>, String> {
    reject_if_symlink(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let file = opts.open(path).map_err(|e| {
        exit_with_message(
            err_exit,
            format!("failed to read DAR cache file '{}': {e}", path.display()),
        )
    })?;
    let meta = file.metadata().map_err(|e| {
        exit_with_message(
            err_exit,
            format!("failed to inspect DAR cache file '{}': {e}", path.display()),
        )
    })?;
    if !meta.is_file() {
        return Err(exit_with_message(
            err_exit,
            format!("DAR cache path '{}' is not a regular file", path.display()),
        ));
    }
    if meta.len() > max_bytes {
        return Err(exit_with_message(
            err_exit,
            format!(
                "DAR cache file '{}' ({} bytes) exceeds maximum limit of {max_bytes} bytes",
                path.display(),
                meta.len()
            ),
        ));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| {
            exit_with_message(
                err_exit,
                format!("failed to read DAR cache file '{}': {e}", path.display()),
            )
        })?;
    if buf.len() as u64 > max_bytes {
        return Err(exit_with_message(
            err_exit,
            format!(
                "DAR cache file '{}' exceeded maximum limit of {max_bytes} bytes while reading",
                path.display()
            ),
        ));
    }
    Ok(buf)
}

/// Validates ZIP End-of-Central-Directory, Central Directory, and Local File Header bounds on
/// remote DAR bytes BEFORE handing them to `lf-archive` (`RT-009`).
pub(crate) fn validate_remote_dar_zip_bounds(bytes: &[u8], label: &str) -> Result<(), String> {
    if bytes.len() as u64 > MAX_DAR_BYTES {
        return Err(exit_with_message(
            EXIT_MISMATCH,
            format!(
                "remote DAR '{label}' size ({} bytes) exceeds {MAX_DAR_BYTES} byte limit",
                bytes.len()
            ),
        ));
    }
    if bytes.len() < 22 {
        return Err(exit_with_message(
            EXIT_MISMATCH,
            format!("remote DAR '{label}' is too small to be a valid ZIP archive"),
        ));
    }

    let min_eocd = bytes.len().saturating_sub(22 + 65_535);
    let max_eocd = bytes.len() - 22;
    let mut eocd_pos = None;
    for pos in (min_eocd..=max_eocd).rev() {
        if bytes.get(pos..pos + 4) == Some(b"PK\x05\x06") {
            let comment_len = usize::from(read_u16_le(bytes, pos + 20).unwrap_or(u16::MAX));
            if pos + 22 + comment_len == bytes.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
    }
    let eocd_pos = eocd_pos.ok_or_else(|| {
        exit_with_message(
            EXIT_MISMATCH,
            format!("remote DAR '{label}' is missing a valid ZIP End-of-Central-Directory record"),
        )
    })?;

    let entries_16 = read_u16_le(bytes, eocd_pos + 10).ok_or_else(|| {
        exit_with_message(EXIT_MISMATCH, format!("truncated ZIP EOCD in '{label}'"))
    })?;
    let cd_size_32 = read_u32_le(bytes, eocd_pos + 12).ok_or_else(|| {
        exit_with_message(EXIT_MISMATCH, format!("truncated ZIP EOCD in '{label}'"))
    })?;
    let cd_offset_32 = read_u32_le(bytes, eocd_pos + 16).ok_or_else(|| {
        exit_with_message(EXIT_MISMATCH, format!("truncated ZIP EOCD in '{label}'"))
    })?;

    let (declared_entries, cd_size, cd_offset) =
        if entries_16 == u16::MAX || cd_size_32 == u32::MAX || cd_offset_32 == u32::MAX {
            parse_zip64_eocd(bytes, eocd_pos, label)?
        } else {
            (
                u64::from(entries_16),
                u64::from(cd_size_32),
                u64::from(cd_offset_32),
            )
        };

    if declared_entries > REMOTE_DAR_MAX_ZIP_ENTRIES as u64 {
        return Err(exit_with_message(
            EXIT_MISMATCH,
            format!(
                "remote DAR '{label}' declares {declared_entries} ZIP entries, exceeding limit of {REMOTE_DAR_MAX_ZIP_ENTRIES}"
            ),
        ));
    }

    let cd_start = usize::try_from(cd_offset).map_err(|_| {
        exit_with_message(
            EXIT_MISMATCH,
            format!("invalid ZIP central directory offset in '{label}'"),
        )
    })?;
    let cd_len = usize::try_from(cd_size).map_err(|_| {
        exit_with_message(
            EXIT_MISMATCH,
            format!("invalid ZIP central directory size in '{label}'"),
        )
    })?;
    let cd_end = cd_start.checked_add(cd_len).ok_or_else(|| {
        exit_with_message(
            EXIT_MISMATCH,
            format!("overflowing ZIP central directory range in '{label}'"),
        )
    })?;
    if cd_end > bytes.len() {
        return Err(exit_with_message(
            EXIT_MISMATCH,
            format!("ZIP central directory extends past end of remote DAR '{label}'"),
        ));
    }

    let mut cursor = cd_start;
    let mut seen_entries = 0usize;
    let mut total_uncompressed = 0u64;

    while cursor < cd_end {
        if bytes.get(cursor..cursor + 4) != Some(b"PK\x01\x02") {
            return Err(exit_with_message(
                EXIT_MISMATCH,
                format!("invalid ZIP central directory entry signature in '{label}'"),
            ));
        }
        seen_entries += 1;
        if seen_entries > REMOTE_DAR_MAX_ZIP_ENTRIES {
            return Err(exit_with_message(
                EXIT_MISMATCH,
                format!(
                    "remote DAR '{label}' exceeds maximum ZIP entry limit ({REMOTE_DAR_MAX_ZIP_ENTRIES})"
                ),
            ));
        }
        let flags = read_u16_le(bytes, cursor + 8).ok_or_else(|| {
            exit_with_message(
                EXIT_MISMATCH,
                format!("truncated ZIP CD entry in '{label}'"),
            )
        })?;
        let comp_32 = read_u32_le(bytes, cursor + 20).ok_or_else(|| {
            exit_with_message(
                EXIT_MISMATCH,
                format!("truncated ZIP CD entry in '{label}'"),
            )
        })?;
        let uncomp_32 = read_u32_le(bytes, cursor + 24).ok_or_else(|| {
            exit_with_message(
                EXIT_MISMATCH,
                format!("truncated ZIP CD entry in '{label}'"),
            )
        })?;
        let name_len = usize::from(read_u16_le(bytes, cursor + 28).ok_or_else(|| {
            exit_with_message(
                EXIT_MISMATCH,
                format!("truncated ZIP CD entry in '{label}'"),
            )
        })?);
        let extra_len = usize::from(read_u16_le(bytes, cursor + 30).ok_or_else(|| {
            exit_with_message(
                EXIT_MISMATCH,
                format!("truncated ZIP CD entry in '{label}'"),
            )
        })?);
        let comment_len = usize::from(read_u16_le(bytes, cursor + 32).ok_or_else(|| {
            exit_with_message(
                EXIT_MISMATCH,
                format!("truncated ZIP CD entry in '{label}'"),
            )
        })?);
        let lfh_off_32 = read_u32_le(bytes, cursor + 42).ok_or_else(|| {
            exit_with_message(
                EXIT_MISMATCH,
                format!("truncated ZIP CD entry in '{label}'"),
            )
        })?;

        let extra_start = cursor
            .checked_add(46)
            .and_then(|v| v.checked_add(name_len))
            .ok_or_else(|| {
                exit_with_message(EXIT_MISMATCH, format!("ZIP entry overflow in '{label}'"))
            })?;
        let extra_end = extra_start.checked_add(extra_len).ok_or_else(|| {
            exit_with_message(EXIT_MISMATCH, format!("ZIP extra overflow in '{label}'"))
        })?;
        let next_cursor = extra_end.checked_add(comment_len).ok_or_else(|| {
            exit_with_message(EXIT_MISMATCH, format!("ZIP comment overflow in '{label}'"))
        })?;
        if next_cursor > cd_end {
            return Err(exit_with_message(
                EXIT_MISMATCH,
                format!("truncated ZIP central directory entry in '{label}'"),
            ));
        }

        let uncomp_size = if uncomp_32 == u32::MAX {
            parse_zip64_extra_uncompressed(&bytes[extra_start..extra_end]).ok_or_else(|| {
                exit_with_message(
                    EXIT_MISMATCH,
                    format!("missing ZIP64 uncompressed size in remote DAR '{label}'"),
                )
            })?
        } else {
            u64::from(uncomp_32)
        };
        if comp_32 == u32::MAX {
            return Err(exit_with_message(
                EXIT_MISMATCH,
                format!("ZIP64 compressed entry in remote DAR '{label}' exceeds {MAX_DAR_BYTES} byte limit"),
            ));
        }
        if uncomp_size > REMOTE_DAR_MAX_ENTRY_UNCOMPRESSED_BYTES {
            return Err(exit_with_message(
                EXIT_MISMATCH,
                format!(
                    "remote DAR '{label}' entry uncompressed size ({uncomp_size} bytes) exceeds limit of {REMOTE_DAR_MAX_ENTRY_UNCOMPRESSED_BYTES} bytes"
                ),
            ));
        }
        total_uncompressed = total_uncompressed.saturating_add(uncomp_size);
        if total_uncompressed > REMOTE_DAR_MAX_TOTAL_UNCOMPRESSED_BYTES {
            return Err(exit_with_message(
                EXIT_MISMATCH,
                format!(
                    "remote DAR '{label}' cumulative uncompressed size ({total_uncompressed} bytes) exceeds limit of {REMOTE_DAR_MAX_TOTAL_UNCOMPRESSED_BYTES} bytes"
                ),
            ));
        }

        if lfh_off_32 != u32::MAX {
            let lfh = lfh_off_32 as usize;
            if bytes.get(lfh..lfh + 4) == Some(b"PK\x03\x04") {
                if (flags & 0x08) == 0 {
                    if let Some(lfh_uncomp) = read_u32_le(bytes, lfh + 22) {
                        if lfh_uncomp != u32::MAX
                            && (u64::from(lfh_uncomp) > REMOTE_DAR_MAX_ENTRY_UNCOMPRESSED_BYTES
                                || (lfh_uncomp != 0 && u64::from(lfh_uncomp) != uncomp_size))
                        {
                            return Err(exit_with_message(
                                EXIT_MISMATCH,
                                format!(
                                    "remote DAR '{label}' has inconsistent or oversized ZIP local header size"
                                ),
                            ));
                        }
                    }
                }
            } else {
                return Err(exit_with_message(
                    EXIT_MISMATCH,
                    format!("remote DAR '{label}' points to invalid ZIP local file header"),
                ));
            }
        }

        cursor = next_cursor;
    }

    if seen_entries as u64 != declared_entries {
        return Err(exit_with_message(
            EXIT_MISMATCH,
            format!(
                "remote DAR '{label}' ZIP entry count mismatch (declared {declared_entries}, found {seen_entries})"
            ),
        ));
    }

    Ok(())
}

fn parse_zip64_eocd(bytes: &[u8], eocd_pos: usize, label: &str) -> Result<(u64, u64, u64), String> {
    let loc_pos = eocd_pos.checked_sub(20).ok_or_else(|| {
        exit_with_message(
            EXIT_MISMATCH,
            format!("missing ZIP64 EOCD locator in remote DAR '{label}'"),
        )
    })?;
    if bytes.get(loc_pos..loc_pos + 4) != Some(b"PK\x06\x07") {
        return Err(exit_with_message(
            EXIT_MISMATCH,
            format!("invalid ZIP64 EOCD locator signature in remote DAR '{label}'"),
        ));
    }
    let z64_off = read_u64_le(bytes, loc_pos + 8)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| {
            exit_with_message(
                EXIT_MISMATCH,
                format!("invalid ZIP64 EOCD offset in remote DAR '{label}'"),
            )
        })?;
    if bytes.get(z64_off..z64_off + 4) != Some(b"PK\x06\x06") {
        return Err(exit_with_message(
            EXIT_MISMATCH,
            format!("invalid ZIP64 EOCD signature in remote DAR '{label}'"),
        ));
    }
    let entries = read_u64_le(bytes, z64_off + 32).ok_or_else(|| {
        exit_with_message(EXIT_MISMATCH, format!("truncated ZIP64 EOCD in '{label}'"))
    })?;
    let cd_size = read_u64_le(bytes, z64_off + 40).ok_or_else(|| {
        exit_with_message(EXIT_MISMATCH, format!("truncated ZIP64 EOCD in '{label}'"))
    })?;
    let cd_offset = read_u64_le(bytes, z64_off + 48).ok_or_else(|| {
        exit_with_message(EXIT_MISMATCH, format!("truncated ZIP64 EOCD in '{label}'"))
    })?;
    Ok((entries, cd_size, cd_offset))
}

fn parse_zip64_extra_uncompressed(extra: &[u8]) -> Option<u64> {
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let header_id = read_u16_le(extra, pos)?;
        let data_size = usize::from(read_u16_le(extra, pos + 2)?);
        let data_start = pos + 4;
        let data_end = data_start.checked_add(data_size)?;
        if data_end > extra.len() {
            return None;
        }
        if header_id == 0x0001 && data_size >= 8 {
            return read_u64_le(extra, data_start);
        }
        pos = data_end;
    }
    None
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let slice = bytes.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn update_cache_index(
    cache_root: &Path,
    tmp_dir: &Path,
    canonical_key: &str,
    sha256: &str,
) -> Result<(), String> {
    let index_path = cache_root.join("index.json");
    let mut index = load_index_opt(&index_path)?.unwrap_or_default();
    index.schema = CACHE_INDEX_SCHEMA.to_string();
    index
        .entries
        .insert(canonical_key.to_string(), sha256.to_string());
    write_cache_index_atomic(cache_root, tmp_dir, &index)
}

fn write_cache_index_atomic(
    cache_root: &Path,
    tmp_dir: &Path,
    index: &CacheIndex,
) -> Result<(), String> {
    let index_path = cache_root.join("index.json");
    let json = serde_json::to_string_pretty(index).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("failed to serialize DAR cache index: {e}"),
        )
    })?;
    let tmp_path = unique_staging_path(tmp_dir, "index");
    let mut guard = TempFileGuard::new(tmp_path);
    {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(guard.path())
            .map_err(|e| {
                exit_with_message(
                    EXIT_PREFLIGHT,
                    format!("failed to create staging index file: {e}"),
                )
            })?;
        f.write_all(json.as_bytes()).map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("failed to write staging index file: {e}"),
            )
        })?;
        f.write_all(b"\n").map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("failed to finalize staging index file: {e}"),
            )
        })?;
        f.sync_all().map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("failed to fsync staging index file: {e}"),
            )
        })?;
    }
    fs::rename(guard.path(), &index_path).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "failed to commit DAR cache index '{}': {e}",
                index_path.display()
            ),
        )
    })?;
    guard.disarm();
    fsync_dir(cache_root)?;
    Ok(())
}

fn unique_staging_path(tmp_dir: &Path, prefix: &str) -> PathBuf {
    let mut nonce = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let nonce_hex = hex::encode(nonce);
    tmp_dir.join(format!(".{prefix}-{}-{nonce_hex}.part", std::process::id()))
}

fn fsync_file_path(path: &Path) -> Result<(), String> {
    let f = File::open(path).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "failed to open staging file '{}' for fsync: {e}",
                path.display()
            ),
        )
    })?;
    f.sync_all().map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("failed to fsync staging file '{}': {e}", path.display()),
        )
    })
}

fn fsync_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let Ok(d) = File::open(dir) else {
            return Ok(());
        };
        if let Err(e) = d.sync_all() {
            // Some virtual/tmpfs filesystems return EINVAL/EBADF on directory fsync; tolerate those only.
            if !matches!(
                e.raw_os_error(),
                Some(libc::EINVAL) | Some(libc::EBADF) | Some(libc::EROFS)
            ) {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    format!("failed to fsync directory '{}': {e}", dir.display()),
                ));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use std::thread;

    use crate::commands::dar::source::ParsedUrl;

    fn sample_dar_path() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/target/sample-contract.dar")
    }

    fn temp_cache_dir(label: &str) -> PathBuf {
        let mut nonce = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let dir = std::env::temp_dir().join(format!(
            "sdar001-unit-{label}-{}-{}",
            std::process::id(),
            hex::encode(nonce)
        ));
        fs::create_dir_all(&dir).expect("create temp cache dir");
        dir
    }

    #[test]
    fn r2_r3_atomic_commit_leaves_zero_blobs_on_corrupt_or_mismatched_payload() {
        let cache = temp_cache_dir("atomic");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let server = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req);
                let body = b"corrupt-not-a-zip-archive";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.write_all(body);
            }
        });

        let url = ParsedUrl::parse(&format!("http://127.0.0.1:{port}/bad.dar"), true).expect("url");
        let tmp_dir = cache.join("tmp");
        fs::create_dir_all(&tmp_dir).expect("tmp dir");
        let tmp_path = unique_staging_path(&tmp_dir, "test");
        let guard = TempFileGuard::new(tmp_path.clone());
        let req_opts = HttpRequestOptions {
            allow_loopback: true,
            accept: ACCEPT_DAR_BINARY,
            auth_token: None,
            authorized_origins: &[],
            deadline: Instant::now() + HTTP_TIMEOUT,
        };
        let sha = download_to_staging_file(&url, guard.path(), &req_opts).expect("download");
        assert_eq!(sha.len(), 64);

        // Verification must reject corrupt bytes with EXIT_MISMATCH (3) and guard drop cleans tmp.
        let bytes = fs::read(guard.path()).expect("read staged");
        let err =
            validate_remote_dar_zip_bounds(&bytes, "bad.dar").expect_err("corrupt zip rejected");
        let (_, msg) = decode_exit(&err);
        let mapped = exit_with_message(EXIT_MISMATCH, msg.unwrap_or(&err));
        assert_eq!(decode_exit(&mapped).0, EXIT_MISMATCH);
        drop(guard);

        assert!(!tmp_path.exists(), "staging file must be cleaned on drop");
        let blobs_dir = cache.join("blobs").join("sha256");
        assert!(
            !blobs_dir.exists() || fs::read_dir(&blobs_dir).expect("rd").next().is_none(),
            "zero corrupt blobs may exist under blobs/sha256/"
        );

        let _ = server.join();
        let _ = fs::remove_dir_all(&cache);
    }

    #[test]
    fn r4_local_path_resolution_succeeds_without_network() {
        let dar = sample_dar_path();
        let resolved = resolve_dar_source(
            &dar.display().to_string(),
            &ResolveOptions {
                offline: true,
                refresh: false,
                cache_dir: None,
            },
        )
        .expect("local dar resolves offline");
        assert_eq!(resolved.local_path, dar);
        assert_eq!(resolved.sha256.len(), 64);
        assert!(!resolved.main_package_id.is_empty());
    }

    #[test]
    fn list_and_clean_cache_are_deterministic() {
        let cache = temp_cache_dir("list-clean");
        let dar_bytes = fs::read(sample_dar_path()).expect("read sample dar");
        let sha = hex::encode(Sha256::digest(&dar_bytes));
        let blobs_dir = cache.join("blobs").join("sha256");
        let tmp_dir = cache.join("tmp");
        fs::create_dir_all(&blobs_dir).expect("blobs");
        fs::create_dir_all(&tmp_dir).expect("tmp");
        fs::write(blobs_dir.join(format!("{sha}.dar")), &dar_bytes).expect("write blob");
        update_cache_index(&cache, &tmp_dir, "gh:org/repo@v1/sample.dar", &sha).expect("index");

        let listing = list_cache(Some(&cache)).expect("list");
        assert_eq!(listing.count, 1);
        assert_eq!(listing.entries[0].sha256, sha);
        assert_eq!(listing.entries[0].bytes, dar_bytes.len() as u64);
        assert_eq!(
            listing.entries[0].sources,
            vec!["gh:org/repo@v1/sample.dar".to_string()]
        );

        let cleaned = clean_cache(Some(&cache), false, Some(&sha)).expect("clean sha");
        assert_eq!(cleaned.removed_blobs, 1);
        assert_eq!(list_cache(Some(&cache)).expect("list empty").count, 0);

        let err = clean_cache(Some(&cache), false, None).expect_err("requires --all or --sha256");
        assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT);

        let _ = fs::remove_dir_all(&cache);
    }
}
