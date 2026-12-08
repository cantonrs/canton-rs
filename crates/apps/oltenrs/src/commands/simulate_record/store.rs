//! Atomic `.simrun/1` bundle storage, strict `SHA256SUMS` verification, and index-free directory
//! scanning (`S-SIM-011`, `RR-01`, `RR-02`, `RR-07`, `RR-08`, `RR-A2`, `RR-A7`).
//!
//! [CANTON-NOTE: INVARIANT]
//! - Write path stages into `<parent>/.tmp-<pid>-<rand>.simrun/`, writes every file with `0600` +
//!   `sync_all()`, writes sorted `BTreeMap` `SHA256SUMS`, sets `0700` on the staging dir, `sync_all()`s
//!   the staging dir, atomically `rename()`s to `<parent>/<id>.simrun`, and `sync_all()`s `<parent>`.
//! - Read/verify path checks `symlink_metadata` on the bundle directory and every child entry,
//!   rejects symlinks, subdirectories, path traversal, uppercase/malformed digests, duplicates,
//!   missing listed files, and extra unlisted files with [`SimRunError::Integrity`] (`exit 3`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::commands::simulate::{canonicalize_json, render_report_json, SimulationReport};

/// Canonical `.simrun` bundle format version (`S-SIM-011`).
pub const SIMRUN_FORMAT_VERSION: &str = "simrun/1";
/// Environment variable test hook adding a fixed delay (ms) between staged file writes (`RR-07`).
#[cfg_attr(
    not(any(debug_assertions, test)),
    allow(dead_code, reason = "used in debug builds and unit tests")
)]
pub const TEST_STAGE_DELAY_ENV: &str = "OLTENRS_SIMRUN_TEST_STAGE_DELAY_MS";

pub const MANIFEST_FILE: &str = "manifest.json";
pub const INPUT_FILE: &str = "input.json";
pub const STEPS_FILE: &str = "steps.jsonl";
pub const REPORT_FILE: &str = "report.json";
pub const TRACE_FILE: &str = "trace.json";
pub const VISIBILITY_FILE: &str = "visibility.json";
pub const SHA256SUMS_FILE: &str = "SHA256SUMS";

/// Maximum file size read while verifying a `.simrun` bundle (64 MiB).
const MAX_BUNDLE_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Domain error type for `.simrun/1` storage and verification.
#[derive(Debug, Error)]
pub enum SimRunError {
    #[error("simrun integrity error: {0}")]
    Integrity(String),
    #[error("simrun preflight error: {0}")]
    Preflight(String),
    #[error("simrun I/O error: {0}")]
    Io(String),
}

/// Whether contract payload values were redacted or included in the recorded bundle (`RR-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PayloadMode {
    Redacted,
    Included,
}

/// Base ledger state reference captured in `manifest.json` (`S-SIM-011`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BaseStateRef {
    Instance {
        #[serde(rename = "acsDigest")]
        acs_digest: String,
        instance: String,
        #[serde(rename = "ledgerEnd")]
        ledger_end: u64,
    },
    Snapshot {
        snapshot: String,
    },
}

impl BaseStateRef {
    /// Compact human-readable summary for `simulate list`.
    pub fn summary(&self) -> String {
        match self {
            Self::Instance {
                instance,
                ledger_end,
                acs_digest,
            } => {
                let short: String = acs_digest.chars().take(8).collect();
                format!("instance:{instance}@{ledger_end}#{short}")
            }
            Self::Snapshot { snapshot } => {
                let short: String = snapshot.chars().take(12).collect();
                format!("snapshot:{short}")
            }
        }
    }
}

/// Manifest metadata persisted as `manifest.json` inside every `.simrun/1` bundle.
///
/// Field declaration order is alphabetical in camelCase so canonical serialization is deterministic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimRunManifest {
    pub base_state: BaseStateRef,
    pub oltenrs_commit: String,
    pub created_at: String,
    #[serde(default)]
    pub dar_sha256: Vec<String>,
    pub format_version: String,
    #[serde(default)]
    pub hints: Option<Json>,
    pub mode: String,
    #[serde(default)]
    pub party_mapping: BTreeMap<String, String>,
    pub payload: PayloadMode,
    #[serde(default)]
    pub traffic_params: Option<Json>,
}

/// Optional companion files (`S-SIM-006` `trace.json`, `S-SIM-007` `visibility.json`, `S-SIM-009` `steps.jsonl`).
#[derive(Clone, Debug, Default)]
pub struct SimRunExtras {
    pub trace: Option<Json>,
    pub visibility: Option<Json>,
    pub steps: Option<Vec<Json>>,
}

/// Inputs required to atomically write a new `.simrun/1` execution bundle.
#[derive(Clone, Debug)]
pub struct WriteBundleSpec {
    pub parent_dir: PathBuf,
    pub input_hash_hex: String,
    pub manifest: SimRunManifest,
    pub input: Json,
    pub report: SimulationReport,
    pub extras: SimRunExtras,
}

/// Verified, fully loaded `.simrun/1` bundle.
#[derive(Clone, Debug)]
pub struct VerifiedSimRun {
    pub id: String,
    pub path: PathBuf,
    pub manifest: SimRunManifest,
    pub input: Json,
    pub steps: Option<Vec<Json>>,
    pub report: SimulationReport,
    pub trace: Option<Json>,
    pub visibility: Option<Json>,
    #[expect(
        dead_code,
        reason = "verified SHA256SUMS digest map exposed for S-SIM-012 / callers"
    )]
    pub checksums: BTreeMap<String, String>,
}

/// Summary row returned by `oltenrs simulate list` (`S-SIM-011`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimRunListEntry {
    pub base_state: BaseStateRef,
    pub created_at: String,
    pub id: String,
    pub outcome: String,
    pub payload: PayloadMode,
    pub total_cost: Option<u64>,
}

/// Computes lowercase 64-hex SHA-256 of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Converts Unix seconds into `(year, month, day, hour, minute, second)` in UTC using pure integer
/// arithmetic (Howard Hinnant's civil-from-days algorithm, zero floats).
pub fn unix_secs_to_utc_parts(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = (rem / 3_600) as u32;
    let minute = ((rem % 3_600) / 60) as u32;
    let second = (rem % 60) as u32;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32, hour, minute, second)
}

/// Returns `(rfc3339_utc, compact_utc)` timestamps for the current wall clock.
pub fn now_utc_timestamps() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (y, m, d, hh, mm, ss) = unix_secs_to_utc_parts(secs);
    let rfc3339 = format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z");
    let compact = format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z");
    (rfc3339, compact)
}

fn canonical_pretty_bytes(value: &Json) -> Result<Vec<u8>, SimRunError> {
    let canonical = canonicalize_json(value.clone());
    let mut s = serde_json::to_string_pretty(&canonical)
        .map_err(|e| SimRunError::Io(format!("serialize canonical json: {e}")))?;
    s.push('\n');
    Ok(s.into_bytes())
}

/// Hard upper bound (ms) for the debug-only staged write delay hook (`RT-041`).
const MAX_TEST_STAGE_DELAY_MS: u64 = 10_000;

#[cfg_attr(
    not(any(debug_assertions, test)),
    allow(dead_code, reason = "used in debug builds and unit tests")
)]
fn parse_test_stage_delay_ms(raw: &str) -> Option<u64> {
    let ms = raw.trim().parse::<u64>().ok()?;
    (ms > 0).then(|| ms.min(MAX_TEST_STAGE_DELAY_MS))
}

#[cfg(debug_assertions)]
fn test_stage_delay() -> Option<Duration> {
    let raw = std::env::var(TEST_STAGE_DELAY_ENV).ok()?;
    parse_test_stage_delay_ms(&raw).map(Duration::from_millis)
}

#[cfg(not(debug_assertions))]
fn test_stage_delay() -> Option<Duration> {
    None
}

/// Returns `true` for OS-managed root symlinks on macOS (`/tmp -> /private/tmp`, `/var -> /private/var`).
fn is_os_root_symlink(path: &Path) -> bool {
    path == Path::new("/tmp") || path == Path::new("/var") || path == Path::new("/etc")
}

/// Rejects any symlinked ancestor directory of `norm` (ignoring macOS OS root symlinks `/tmp`,
/// `/var`, `/etc`) (`RT-044`).
pub(crate) fn reject_symlink_ancestors(norm: &Path) -> Result<(), SimRunError> {
    for ancestor in norm.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty()
            || ancestor.parent().is_none()
            || is_os_root_symlink(ancestor)
        {
            continue;
        }
        if fs::symlink_metadata(ancestor).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(SimRunError::Preflight(format!(
                "refusing simruns directory inside symlinked ancestor {}",
                ancestor.display()
            )));
        }
    }
    Ok(())
}

/// Strips trailing path separators and trailing `.` segments while preserving root `/` so
/// POSIX `fs::symlink_metadata` never dereferences a trailing-slash symlink (`sym/` or `sym/.`).
pub fn strip_trailing_separators(path: &Path) -> PathBuf {
    path.components().collect()
}

pub(crate) fn ensure_parent_dir(dir: &Path) -> Result<PathBuf, SimRunError> {
    let norm = strip_trailing_separators(dir);
    reject_symlink_ancestors(&norm)?;
    match fs::symlink_metadata(&norm) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SimRunError::Preflight(format!(
                    "refusing symlinked simruns directory {}",
                    norm.display()
                )));
            }
            if !meta.is_dir() {
                return Err(SimRunError::Preflight(format!(
                    "simruns path {} is not a directory",
                    norm.display()
                )));
            }
            Ok(norm)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(0o700);
            builder
                .create(&norm)
                .map_err(|err| SimRunError::Io(format!("create {}: {err}", norm.display())))?;
            #[cfg(unix)]
            fs::set_permissions(&norm, fs::Permissions::from_mode(0o700))
                .map_err(|err| SimRunError::Io(format!("chmod 0700 {}: {err}", norm.display())))?;
            Ok(norm)
        }
        Err(e) => Err(SimRunError::Io(format!("stat {}: {e}", norm.display()))),
    }
}

fn write_strict_file(path: &Path, bytes: &[u8]) -> Result<(), SimRunError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts
        .open(path)
        .map_err(|e| SimRunError::Io(format!("create {}: {e}", path.display())))?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| SimRunError::Io(format!("chmod 0600 {}: {e}", path.display())))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| SimRunError::Io(format!("write/fsync {}: {e}", path.display())))?;
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), SimRunError> {
    let handle = File::open(dir)
        .map_err(|e| SimRunError::Io(format!("open dir {} for fsync: {e}", dir.display())))?;
    handle
        .sync_all()
        .map_err(|e| SimRunError::Io(format!("fsync dir {}: {e}", dir.display())))?;
    Ok(())
}

fn random_hex_8() -> String {
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn choose_unique_target(
    parent: &Path,
    compact_ts: &str,
    input_hash_8: &str,
) -> Result<(String, PathBuf), SimRunError> {
    let base_id = format!("{compact_ts}-{input_hash_8}");
    let base_path = parent.join(format!("{base_id}.simrun"));
    if fs::symlink_metadata(&base_path).is_err() {
        return Ok((base_id, base_path));
    }
    for seq in 1u64..=10_000 {
        let id = format!("{compact_ts}-{input_hash_8}-{seq}");
        let candidate = parent.join(format!("{id}.simrun"));
        if fs::symlink_metadata(&candidate).is_err() {
            return Ok((id, candidate));
        }
    }
    Err(SimRunError::Io(format!(
        "exhausted unique simrun directory names under {}",
        parent.display()
    )))
}

/// Atomically writes a complete `.simrun/1` bundle with `0700` dir / `0600` file perms and
/// returns `(run_id, final_bundle_path)`.
pub fn write_simrun_bundle(
    spec: &WriteBundleSpec,
    compact_ts: &str,
) -> Result<(String, PathBuf), SimRunError> {
    let parent_dir = ensure_parent_dir(&spec.parent_dir)?;

    let hash8: String = spec.input_hash_hex.chars().take(8).collect();
    if hash8.len() != 8
        || !hash8
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(SimRunError::Preflight(format!(
            "invalid input hash prefix '{hash8}'"
        )));
    }

    let manifest_val = serde_json::to_value(&spec.manifest)
        .map_err(|e| SimRunError::Io(format!("serialize manifest: {e}")))?;
    let manifest_bytes = canonical_pretty_bytes(&manifest_val)?;
    let input_bytes = canonical_pretty_bytes(&spec.input)?;
    let mut report_str = render_report_json(&spec.report).map_err(SimRunError::Io)?;
    report_str.push('\n');
    let report_bytes = report_str.into_bytes();

    // Assemble bundle files in deterministic BTreeMap order.
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    files.insert(MANIFEST_FILE.to_string(), manifest_bytes);
    files.insert(INPUT_FILE.to_string(), input_bytes);
    files.insert(REPORT_FILE.to_string(), report_bytes);
    if let Some(ref steps) = spec.extras.steps {
        if !steps.is_empty() {
            let mut steps_buf = String::new();
            for step in steps {
                let canonical = canonicalize_json(step.clone());
                let line = serde_json::to_string(&canonical)
                    .map_err(|e| SimRunError::Io(format!("serialize {STEPS_FILE}: {e}")))?;
                steps_buf.push_str(&line);
                steps_buf.push('\n');
            }
            files.insert(STEPS_FILE.to_string(), steps_buf.into_bytes());
        }
    }
    if let Some(ref trace) = spec.extras.trace {
        files.insert(TRACE_FILE.to_string(), canonical_pretty_bytes(trace)?);
    }
    if let Some(ref vis) = spec.extras.visibility {
        files.insert(VISIBILITY_FILE.to_string(), canonical_pretty_bytes(vis)?);
    }

    let staging_name = format!(".tmp-{}-{}.simrun", std::process::id(), random_hex_8());
    let staging_dir = parent_dir.join(&staging_name);
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(&staging_dir).map_err(|e| {
        SimRunError::Io(format!("create staging dir {}: {e}", staging_dir.display()))
    })?;
    #[cfg(unix)]
    if let Err(e) = fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o700)) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(SimRunError::Io(format!(
            "chmod 0700 staging dir {}: {e}",
            staging_dir.display()
        )));
    }

    let delay = test_stage_delay();
    let write_res: Result<(), SimRunError> = (|| {
        let mut checksums = BTreeMap::new();
        for (name, bytes) in &files {
            write_strict_file(&staging_dir.join(name), bytes)?;
            checksums.insert(name.clone(), sha256_hex(bytes));
            if let Some(d) = delay {
                std::thread::sleep(d);
            }
        }

        let mut sums_text = String::new();
        for (name, digest) in &checksums {
            sums_text.push_str(digest);
            sums_text.push_str("  ");
            sums_text.push_str(name);
            sums_text.push('\n');
        }
        write_strict_file(&staging_dir.join(SHA256SUMS_FILE), sums_text.as_bytes())?;
        if let Some(d) = delay {
            std::thread::sleep(d);
        }

        #[cfg(unix)]
        fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            SimRunError::Io(format!(
                "chmod 0700 staging dir {}: {e}",
                staging_dir.display()
            ))
        })?;
        sync_dir(&staging_dir)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    let (run_id, final_dir) = choose_unique_target(&parent_dir, compact_ts, &hash8)?;
    if let Err(e) = fs::rename(&staging_dir, &final_dir) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(SimRunError::Io(format!(
            "atomic rename {} -> {}: {e}",
            staging_dir.display(),
            final_dir.display()
        )));
    }
    sync_dir(&parent_dir)?;

    Ok((run_id, final_dir))
}

fn is_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates that a `SHA256SUMS` filename is a single plain file name with zero path traversal.
fn validate_bundle_filename(name: &str) -> Result<(), SimRunError> {
    if name.is_empty()
        || name.trim() != name
        || name == "."
        || name == ".."
        || name == SHA256SUMS_FILE
        || name.contains('/')
        || name.contains('\\')
        || name.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(SimRunError::Integrity(format!(
            "forbidden filename '{name}' in {SHA256SUMS_FILE}"
        )));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(SimRunError::Integrity(format!(
            "invalid path component '{name}' in {SHA256SUMS_FILE}"
        ))),
    }
}

/// Parses `SHA256SUMS` strictly: lowercase 64-hex digests, exact two-space separator, unique safe filenames.
pub fn parse_sha256sums(content: &str) -> Result<BTreeMap<String, String>, SimRunError> {
    if content.is_empty() {
        return Err(SimRunError::Integrity(format!(
            "{SHA256SUMS_FILE} is empty"
        )));
    }
    if content.contains('\r') || !content.ends_with('\n') {
        return Err(SimRunError::Integrity(format!(
            "{SHA256SUMS_FILE} must use LF line endings and end with a trailing newline"
        )));
    }
    let mut out = BTreeMap::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if raw_line.is_empty() {
            return Err(SimRunError::Integrity(format!(
                "unexpected blank line {line_no} in {SHA256SUMS_FILE}"
            )));
        }
        let Some((digest, filename)) = raw_line.split_once("  ") else {
            return Err(SimRunError::Integrity(format!(
                "malformed line {line_no} in {SHA256SUMS_FILE}: expected '<64-lower-hex>  <filename>'"
            )));
        };
        if !is_lower_sha256_hex(digest) {
            return Err(SimRunError::Integrity(format!(
                "invalid lowercase SHA-256 digest on line {line_no} of {SHA256SUMS_FILE}"
            )));
        }
        validate_bundle_filename(filename)?;
        if out
            .insert(filename.to_string(), digest.to_string())
            .is_some()
        {
            return Err(SimRunError::Integrity(format!(
                "duplicate entry '{filename}' in {SHA256SUMS_FILE}"
            )));
        }
    }
    if out.is_empty() {
        return Err(SimRunError::Integrity(format!(
            "{SHA256SUMS_FILE} is empty"
        )));
    }
    Ok(out)
}

fn read_regular_file_bounded(path: &Path) -> Result<Vec<u8>, SimRunError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| SimRunError::Integrity(format!("cannot stat {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(SimRunError::Integrity(format!(
            "refusing symlinked file {}",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(SimRunError::Integrity(format!(
            "expected regular file at {}",
            path.display()
        )));
    }
    if meta.len() > MAX_BUNDLE_FILE_BYTES {
        return Err(SimRunError::Integrity(format!(
            "file {} exceeds {MAX_BUNDLE_FILE_BYTES} byte limit",
            path.display()
        )));
    }
    fs::read(path)
        .map_err(|e| SimRunError::Integrity(format!("cannot read {}: {e}", path.display())))
}

/// Strictly verifies a `.simrun/1` directory against `SHA256SUMS` and loads all bundle contents.
///
/// [CANTON-NOTE: INVARIANT] Rejects symlinks, subdirectories, extra unlisted files, missing listed
/// files, duplicate `SHA256SUMS` lines, uppercase/malformed digests, path traversal, hash
/// mismatches, and invalid schema with [`SimRunError::Integrity`] (`EXIT_MISMATCH = 3`).
pub fn load_and_verify_simrun(bundle_dir: &Path) -> Result<VerifiedSimRun, SimRunError> {
    let bundle_dir = strip_trailing_separators(bundle_dir);
    let dir_meta = fs::symlink_metadata(&bundle_dir).map_err(|e| {
        SimRunError::Integrity(format!(
            "cannot stat simrun bundle {}: {e}",
            bundle_dir.display()
        ))
    })?;
    if dir_meta.file_type().is_symlink() {
        return Err(SimRunError::Integrity(format!(
            "refusing symlinked simrun bundle {}",
            bundle_dir.display()
        )));
    }
    if !dir_meta.is_dir() {
        return Err(SimRunError::Integrity(format!(
            "simrun bundle {} is not a directory",
            bundle_dir.display()
        )));
    }

    let sums_bytes = read_regular_file_bounded(&bundle_dir.join(SHA256SUMS_FILE))?;
    let sums_str = std::str::from_utf8(&sums_bytes).map_err(|e| {
        SimRunError::Integrity(format!("{SHA256SUMS_FILE} is not valid UTF-8: {e}"))
    })?;
    let checksums = parse_sha256sums(sums_str)?;

    for required in [MANIFEST_FILE, INPUT_FILE, REPORT_FILE] {
        if !checksums.contains_key(required) {
            return Err(SimRunError::Integrity(format!(
                "{SHA256SUMS_FILE} is missing required entry '{required}'"
            )));
        }
    }

    // Enumerate actual directory entries and reject symlinks, subdirs, or extra unlisted files.
    let mut actual_files = BTreeSet::new();
    let entries = fs::read_dir(&bundle_dir).map_err(|e| {
        SimRunError::Integrity(format!(
            "cannot list simrun bundle {}: {e}",
            bundle_dir.display()
        ))
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            SimRunError::Integrity(format!(
                "cannot read directory entry in {}: {e}",
                bundle_dir.display()
            ))
        })?;
        let entry_path = entry.path();
        let meta = fs::symlink_metadata(&entry_path).map_err(|e| {
            SimRunError::Integrity(format!("cannot stat {}: {e}", entry_path.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(SimRunError::Integrity(format!(
                "refusing symlink inside simrun bundle: {}",
                entry_path.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(SimRunError::Integrity(format!(
                "unexpected non-regular entry inside simrun bundle: {}",
                entry_path.display()
            )));
        }
        let name = entry
            .file_name()
            .to_str()
            .ok_or_else(|| {
                SimRunError::Integrity(format!(
                    "non-UTF-8 filename inside simrun bundle {}",
                    bundle_dir.display()
                ))
            })?
            .to_string();
        if name != SHA256SUMS_FILE {
            actual_files.insert(name);
        }
    }

    let listed_files: BTreeSet<String> = checksums.keys().cloned().collect();
    if let Some(extra) = actual_files.difference(&listed_files).next() {
        return Err(SimRunError::Integrity(format!(
            "unlisted extra file '{extra}' in simrun bundle {}",
            bundle_dir.display()
        )));
    }
    if let Some(missing) = listed_files.difference(&actual_files).next() {
        return Err(SimRunError::Integrity(format!(
            "listed file '{missing}' is missing from simrun bundle {}",
            bundle_dir.display()
        )));
    }

    // Verify every listed file's SHA-256 digest and cache raw bytes.
    let mut raw_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (filename, expected_digest) in &checksums {
        let bytes = read_regular_file_bounded(&bundle_dir.join(filename))?;
        let actual_digest = sha256_hex(&bytes);
        if actual_digest != *expected_digest {
            return Err(SimRunError::Integrity(format!(
                "SHA-256 mismatch for '{filename}': expected {expected_digest}, got {actual_digest}"
            )));
        }
        raw_files.insert(filename.clone(), bytes);
    }

    let manifest_bytes = raw_files
        .get(MANIFEST_FILE)
        .ok_or_else(|| SimRunError::Integrity(format!("missing {MANIFEST_FILE}")))?;
    let manifest: SimRunManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|e| SimRunError::Integrity(format!("invalid {MANIFEST_FILE}: {e}")))?;
    if manifest.format_version != SIMRUN_FORMAT_VERSION {
        // [CANTON-NOTE: SEMANTICS] Per S-SIM-011 README:857, an integrity-valid bundle carrying an
        // unsupported `formatVersion` exits with code 2 (`EXIT_PREFLIGHT`), not corruption (3).
        return Err(SimRunError::Preflight(format!(
            "unsupported simrun formatVersion '{}': expected '{SIMRUN_FORMAT_VERSION}'",
            manifest.format_version
        )));
    }

    let input_bytes = raw_files
        .get(INPUT_FILE)
        .ok_or_else(|| SimRunError::Integrity(format!("missing {INPUT_FILE}")))?;
    let input: Json = serde_json::from_slice(input_bytes)
        .map_err(|e| SimRunError::Integrity(format!("invalid {INPUT_FILE}: {e}")))?;
    if !input.is_object() {
        return Err(SimRunError::Integrity(format!(
            "{INPUT_FILE} must be a JSON object"
        )));
    }

    let report_bytes = raw_files
        .get(REPORT_FILE)
        .ok_or_else(|| SimRunError::Integrity(format!("missing {REPORT_FILE}")))?;
    let report: SimulationReport = serde_json::from_slice(report_bytes)
        .map_err(|e| SimRunError::Integrity(format!("invalid {REPORT_FILE}: {e}")))?;

    let steps = match raw_files.get(STEPS_FILE) {
        Some(bytes) => {
            let text = std::str::from_utf8(bytes).map_err(|e| {
                SimRunError::Integrity(format!("{STEPS_FILE} is not valid UTF-8: {e}"))
            })?;
            let mut parsed_steps = Vec::new();
            for (idx, raw_line) in text.lines().enumerate() {
                let trimmed = raw_line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let val: Json = serde_json::from_str(trimmed).map_err(|e| {
                    SimRunError::Integrity(format!(
                        "invalid JSON on line {} of {STEPS_FILE}: {e}",
                        idx + 1
                    ))
                })?;
                if !val.is_object() {
                    return Err(SimRunError::Integrity(format!(
                        "line {} of {STEPS_FILE} must be a JSON object",
                        idx + 1
                    )));
                }
                parsed_steps.push(val);
            }
            Some(parsed_steps)
        }
        None => None,
    };

    let trace = match raw_files.get(TRACE_FILE) {
        Some(bytes) => Some(
            serde_json::from_slice(bytes)
                .map_err(|e| SimRunError::Integrity(format!("invalid {TRACE_FILE}: {e}")))?,
        ),
        None => None,
    };
    let visibility = match raw_files.get(VISIBILITY_FILE) {
        Some(bytes) => Some(
            serde_json::from_slice(bytes)
                .map_err(|e| SimRunError::Integrity(format!("invalid {VISIBILITY_FILE}: {e}")))?,
        ),
        None => None,
    };

    let dir_name = bundle_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");
    let id = dir_name
        .strip_suffix(".simrun")
        .unwrap_or(dir_name)
        .to_string();

    Ok(VerifiedSimRun {
        id,
        path: bundle_dir,
        manifest,
        input,
        steps,
        report,
        trace,
        visibility,
        checksums,
    })
}

/// Scans `dir` without an index file, ignoring `.tmp*`, symlinks, and invalid directories,
/// returning verified `.simrun/1` entries sorted deterministically by `(created_at, id)`.
pub fn list_simruns(dir: &Path) -> Result<Vec<SimRunListEntry>, SimRunError> {
    let dir = strip_trailing_separators(dir);
    match fs::symlink_metadata(&dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SimRunError::Preflight(format!(
                    "refusing symlinked simruns directory {}",
                    dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(SimRunError::Preflight(format!(
                    "simruns path {} is not a directory",
                    dir.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(SimRunError::Io(format!(
                "cannot stat simruns dir {}: {e}",
                dir.display()
            )));
        }
    }

    let mut rows = Vec::new();
    let entries = fs::read_dir(&dir)
        .map_err(|e| SimRunError::Io(format!("cannot read simruns dir {}: {e}", dir.display())))?;
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let Some(name) = entry.file_name().to_str().map(String::from) else {
            continue;
        };
        if name.starts_with('.') || !name.ends_with(".simrun") {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        // Only surface complete, integrity-verified `.simrun/1` bundles (`RR-07`, `RR-A7`).
        let Ok(verified) = load_and_verify_simrun(&path) else {
            continue;
        };
        rows.push(SimRunListEntry {
            base_state: verified.manifest.base_state,
            created_at: verified.manifest.created_at,
            id: verified.id,
            outcome: verified.report.outcome.display_label().to_lowercase(),
            payload: verified.manifest.payload,
            total_cost: verified.report.cost.map(|c| c.total),
        });
    }

    rows.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{parse_sha256sums, strip_trailing_separators, unix_secs_to_utc_parts};

    #[test]
    fn strip_trailing_separators_preserves_root_and_strips_slash_and_dot() {
        assert_eq!(
            strip_trailing_separators(Path::new("/")),
            PathBuf::from("/")
        );
        assert_eq!(
            strip_trailing_separators(Path::new("///")),
            PathBuf::from("/")
        );
        assert_eq!(
            strip_trailing_separators(Path::new(".")),
            PathBuf::from(".")
        );
        assert_eq!(
            strip_trailing_separators(Path::new("sym.simrun/")),
            PathBuf::from("sym.simrun")
        );
        assert_eq!(
            strip_trailing_separators(Path::new("sym.simrun///")),
            PathBuf::from("sym.simrun")
        );
        assert_eq!(
            strip_trailing_separators(Path::new("/tmp/runs/.")),
            PathBuf::from("/tmp/runs")
        );
    }

    #[test]
    fn utc_parts_matches_known_epoch_and_leap_dates() {
        assert_eq!(unix_secs_to_utc_parts(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(
            unix_secs_to_utc_parts(1_709_251_199),
            (2024, 2, 29, 23, 59, 59)
        );
        assert_eq!(
            unix_secs_to_utc_parts(1_795_824_000),
            (2026, 11, 28, 0, 0, 0)
        );
    }

    #[test]
    fn parse_sha256sums_rejects_uppercase_duplicates_and_traversal() {
        let valid_hash = "a".repeat(64);
        let ok =
            parse_sha256sums(&format!("{valid_hash}  manifest.json\n")).expect("valid sha256sums");
        assert_eq!(ok.get("manifest.json"), Some(&valid_hash));

        // Uppercase hex rejected
        let upper = "A".repeat(64);
        assert!(parse_sha256sums(&format!("{upper}  manifest.json\n")).is_err());

        // Duplicate entry rejected
        assert!(parse_sha256sums(&format!(
            "{valid_hash}  manifest.json\n{valid_hash}  manifest.json\n"
        ))
        .is_err());

        // Path traversal rejected
        for bad in [
            "../secret",
            "/etc/passwd",
            "sub/file.json",
            "a\\b",
            "SHA256SUMS",
            "..",
            ".",
        ] {
            assert!(
                parse_sha256sums(&format!("{valid_hash}  {bad}\n")).is_err(),
                "expected rejection for '{bad}'"
            );
        }
    }

    #[test]
    fn rt041_store_test_stage_delay_clamps_to_max() {
        use super::{parse_test_stage_delay_ms, MAX_TEST_STAGE_DELAY_MS};

        assert_eq!(parse_test_stage_delay_ms("0"), None);
        assert_eq!(parse_test_stage_delay_ms("bad"), None);
        assert_eq!(parse_test_stage_delay_ms("150"), Some(150));
        assert_eq!(
            parse_test_stage_delay_ms("999999999"),
            Some(MAX_TEST_STAGE_DELAY_MS)
        );
    }

    #[cfg(unix)]
    #[test]
    fn rt044_ensure_parent_dir_rejects_symlink_ancestor() {
        use std::fs;
        use std::os::unix::fs::symlink;

        use super::{ensure_parent_dir, SimRunError};

        let base = std::env::temp_dir().join(format!(
            "crs-rt044-store-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let real_dir = base.join("real_parent");
        fs::create_dir_all(&real_dir).expect("mkdir");
        let sym_parent = base.join("sym_parent");
        symlink(&real_dir, &sym_parent).expect("symlink");

        let target = sym_parent.join("new_simruns");
        let err = ensure_parent_dir(&target).expect_err("must reject symlink ancestor");
        assert!(
            matches!(err, SimRunError::Preflight(_)),
            "expected Preflight error, got: {err}"
        );
        assert!(
            !real_dir.join("new_simruns").exists(),
            "must not create directory through symlinked ancestor"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
