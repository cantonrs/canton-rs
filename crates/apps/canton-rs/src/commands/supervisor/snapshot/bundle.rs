//! Snapshot bundle creation, tarball packing/unpacking, SHA-256 verification,
//! and Files / PostgreSQL store collection and rollback (`S-DX-004`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use canton_participant::pgconn::{connect as pg_connect, PgTarget};
use rand::RngCore;
use sha2::{Digest, Sha256};

use super::{
    atomic_write_0600, split_pg_url_password, strip_pg_schema_param, DaemonRecipe,
    SnapshotComponent, SnapshotFileEntry, SnapshotManifest, SNAPSHOT_FORMAT_VERSION,
    SNAPSHOT_MANIFEST_FILE,
};
use crate::commands::exit_code::{exit_with_message, EXIT_MISMATCH, EXIT_PREFLIGHT};
use crate::commands::supervisor::manifest::{rewrite_manifest_dar_paths, DarYamlPathKind};

const MAX_TAR_ENTRIES: usize = 4096;
const MAX_TAR_EXTRACT_BYTES: u64 = 512 * 1024 * 1024;

const SEQUENCER_STORE_FILES: &[&str] = &["keys", "journal", "sequencer.identity"];
const MEDIATOR_IDENTITY_FILE: &str = "mediator.identity";
const PARTICIPANT_IDENTITY_FILE: &str = "identity";
const PARTICIPANT_SYNCHRONIZER_FILE: &str = "synchronizer";
const PARTICIPANT_JOURNAL_FILES: &[&str] = &[
    "cursor",
    "ledger.journal",
    "topology.journal",
    "requests.journal",
    "in-flight.journal",
    "commitments.journal",
    "submissions.journal",
    "applied.journal",
    "contracts.journal",
    "unassigned.journal",
    "stored-unassignments.journal",
    "updates.journal",
    "completions.journal",
    "dedup.journal",
    "pruned.journal",
    "dars.journal",
    "admin.journal",
];

/// Parameters captured while building a snapshot bundle.
pub struct BuildBundleSpec<'a> {
    pub state_dir: &'a Path,
    pub recipe: &'a DaemonRecipe,
    pub source_name: &'a str,
    pub manifest_hash: &'a str,
    pub created_at_unix_secs: u64,
    pub ledger_ends: &'a BTreeMap<String, u64>,
    pub node_identities: &'a BTreeMap<String, String>,
    pub scan_history_lines: Option<usize>,
    pub out_tar: &'a Path,
}

/// Validates that a relative path inside a bundle has only normal components (`..` and root forbidden).
pub fn validate_safe_rel_path(rel: &str) -> Result<PathBuf, String> {
    let p = Path::new(rel);
    if rel.is_empty() || p.is_absolute() {
        return Err(format!("unsafe bundle path '{rel}'"));
    }
    for comp in p.components() {
        match comp {
            Component::Normal(_) => {}
            _ => return Err(format!("unsafe bundle path component in '{rel}'")),
        }
    }
    Ok(p.to_path_buf())
}

/// Computes lowercase hex SHA-256 over `bytes`.
pub fn sha256_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Computes lowercase hex SHA-256 of a regular file without following symlinks.
pub fn sha256_file_no_follow(path: &Path) -> Result<(String, u64), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing non-regular or symlinked store file {}",
            path.display()
        ));
    }
    let mut f = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

/// Computes canonical SHA-256 digest over a slice of sorted snapshot components.
pub fn compute_components_digest(components: &[SnapshotComponent]) -> Result<String, String> {
    let json = serde_json::to_vec(components).map_err(|e| e.to_string())?;
    Ok(sha256_bytes(&json))
}

/// Computes aggregate SHA-256 over a component's sorted file entries `(store_rel_path, sha256, size)`.
pub fn compute_component_digest(files: &[SnapshotFileEntry]) -> String {
    let mut hasher = Sha256::new();
    for entry in files {
        hasher.update(entry.store_rel_path.as_bytes());
        hasher.update(b":");
        hasher.update(entry.sha256.as_bytes());
        hasher.update(b":");
        hasher.update(entry.size.to_string().as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

fn ensure_dir_0700(dir: &Path) -> Result<(), String> {
    if dir.exists() {
        return Ok(());
    }
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder
        .create(dir)
        .map_err(|e| format!("create {}: {e}", dir.display()))
}

fn copy_store_file(
    src_path: &Path,
    store_rel_path: String,
    component_id: &str,
    staging_root: &Path,
) -> Result<SnapshotFileEntry, String> {
    let safe_store = validate_safe_rel_path(&store_rel_path)?;
    let bundle_rel = format!("stores/{component_id}/{}", safe_store.display());
    let dest = staging_root.join(&bundle_rel);
    if let Some(parent) = dest.parent() {
        ensure_dir_0700(parent)?;
    }
    let bytes = fs::read(src_path).map_err(|e| format!("read {}: {e}", src_path.display()))?;
    let sha = sha256_bytes(&bytes);
    let size = bytes.len() as u64;
    atomic_write_0600(&dest, &bytes)?;
    Ok(SnapshotFileEntry {
        bundle_rel_path: bundle_rel,
        store_rel_path,
        sha256: sha,
        size,
    })
}

fn push_if_file(
    state_dir: &Path,
    rel: &str,
    component_id: &str,
    staging_root: &Path,
    entries: &mut Vec<SnapshotFileEntry>,
) -> Result<bool, String> {
    let full = state_dir.join(rel);
    match fs::symlink_metadata(&full) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!("refusing symlink/non-file {}", full.display()));
            }
            entries.push(copy_store_file(
                &full,
                rel.to_string(),
                component_id,
                staging_root,
            )?);
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("stat {}: {e}", full.display())),
    }
}

fn sorted_matching_files(
    dir: &Path,
    predicate: impl Fn(&str) -> bool,
) -> Result<Vec<String>, String> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    let rd = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for item in rd {
        let entry = item.map_err(|e| e.to_string())?;
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if !predicate(name_str) {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path())
            .map_err(|e| format!("stat {}: {e}", entry.path().display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlink {}", entry.path().display()));
        }
        if meta.is_file() {
            names.push(name_str.to_string());
        }
    }
    names.sort();
    Ok(names)
}

fn push_component(
    id: String,
    kind: &str,
    service: Option<String>,
    mut entries: Vec<SnapshotFileEntry>,
    out: &mut Vec<SnapshotComponent>,
) {
    entries.sort_by(|a, b| a.store_rel_path.cmp(&b.store_rel_path));
    let digest = compute_component_digest(&entries);
    out.push(SnapshotComponent {
        id,
        kind: kind.to_string(),
        service,
        files: entries,
        sha256: digest,
    });
}

fn collect_sequencer_store(
    state_dir: &Path,
    svc: &super::SnapshotServiceInfo,
    staging: &Path,
    components: &mut Vec<SnapshotComponent>,
) -> Result<(), String> {
    let cid = format!("sequencer-{}", svc.name);
    let mut entries = Vec::new();
    for f in SEQUENCER_STORE_FILES {
        let rel = format!("{}/{f}", svc.state_dir_rel);
        push_if_file(state_dir, &rel, &cid, staging, &mut entries)?;
    }
    let svc_dir = state_dir.join(&svc.state_dir_rel);
    for bft in sorted_matching_files(&svc_dir, |n| n.starts_with("bft.") && !n.ends_with(".tmp"))? {
        let rel = format!("{}/{bft}", svc.state_dir_rel);
        push_if_file(state_dir, &rel, &cid, staging, &mut entries)?;
    }
    for root_bft in
        sorted_matching_files(state_dir, |n| n.starts_with("bft-") && n.ends_with(".tx"))?
    {
        push_if_file(state_dir, &root_bft, &cid, staging, &mut entries)?;
    }
    if svc.storage_kind == "files" && entries.is_empty() {
        return Err(format!(
            "sequencer '{}' has no persisted files under {}",
            svc.name,
            svc_dir.display()
        ));
    }
    if !entries.is_empty() {
        push_component(
            cid,
            "sequencer",
            Some(svc.name.clone()),
            entries,
            components,
        );
    }
    Ok(())
}

fn collect_mediator_store(
    state_dir: &Path,
    svc: &super::SnapshotServiceInfo,
    staging: &Path,
    components: &mut Vec<SnapshotComponent>,
) -> Result<(), String> {
    let cid = format!("mediator-{}", svc.name);
    let mut entries = Vec::new();
    let svc_dir = state_dir.join(&svc.state_dir_rel);
    if svc.storage_kind == "files" || svc_dir.is_dir() {
        push_if_file(
            state_dir,
            &format!("{}/{MEDIATOR_IDENTITY_FILE}", svc.state_dir_rel),
            &cid,
            staging,
            &mut entries,
        )?;
        for extra in sorted_matching_files(&svc_dir, |n| {
            n.starts_with("mediator-")
                && (n.ends_with(".state") || n.ends_with(".topology.journal"))
        })? {
            let rel = format!("{}/{extra}", svc.state_dir_rel);
            push_if_file(state_dir, &rel, &cid, staging, &mut entries)?;
        }
    }
    let onboarding_rel = format!("{}-onboarding.txt", svc.name);
    push_if_file(state_dir, &onboarding_rel, &cid, staging, &mut entries)?;
    if entries.is_empty() {
        return Err(format!(
            "mediator '{}' has no persisted state under {}",
            svc.name,
            state_dir.display()
        ));
    }
    push_component(cid, "mediator", Some(svc.name.clone()), entries, components);
    Ok(())
}

fn collect_participant_stores(
    state_dir: &Path,
    svc: &super::SnapshotServiceInfo,
    staging: &Path,
    components: &mut Vec<SnapshotComponent>,
) -> Result<(), String> {
    if svc.storage_kind != "files" {
        return Ok(());
    }
    let id_cid = format!("participant-{}-identity", svc.name);
    let mut id_entries = Vec::new();
    for fixed in [PARTICIPANT_IDENTITY_FILE, PARTICIPANT_SYNCHRONIZER_FILE] {
        let rel = format!("{}/{fixed}", svc.state_dir_rel);
        push_if_file(state_dir, &rel, &id_cid, staging, &mut id_entries)?;
    }

    let j_cid = format!("participant-{}-journals", svc.name);
    let mut j_entries = Vec::new();
    let known_journals: BTreeSet<&str> = PARTICIPANT_JOURNAL_FILES.iter().copied().collect();
    let svc_dir = state_dir.join(&svc.state_dir_rel);
    for fname in sorted_matching_files(&svc_dir, |n| known_journals.contains(n))? {
        let rel = format!("{}/{fname}", svc.state_dir_rel);
        push_if_file(state_dir, &rel, &j_cid, staging, &mut j_entries)?;
    }

    if svc_dir.is_dir() {
        let sub_rd =
            fs::read_dir(&svc_dir).map_err(|e| format!("read_dir {}: {e}", svc_dir.display()))?;
        let mut sync_dirs = Vec::new();
        for item in sub_rd {
            let entry = item.map_err(|e| e.to_string())?;
            if let Some(s) = entry.file_name().to_str() {
                if s.starts_with("sync-") && entry.path().is_dir() {
                    sync_dirs.push(s.to_string());
                }
            }
        }
        sync_dirs.sort();
        for sync_sub in sync_dirs {
            let sync_rel = format!(
                "{}/{sync_sub}/{PARTICIPANT_SYNCHRONIZER_FILE}",
                svc.state_dir_rel
            );
            push_if_file(state_dir, &sync_rel, &id_cid, staging, &mut id_entries)?;
            for fname in
                sorted_matching_files(&svc_dir.join(&sync_sub), |n| known_journals.contains(n))?
            {
                let rel = format!("{}/{sync_sub}/{fname}", svc.state_dir_rel);
                push_if_file(state_dir, &rel, &j_cid, staging, &mut j_entries)?;
            }
        }
    }

    if id_entries.is_empty() {
        return Err(format!(
            "participant '{}' missing identity store under {}",
            svc.name,
            svc_dir.display()
        ));
    }
    push_component(
        id_cid,
        "participant-identity",
        Some(svc.name.clone()),
        id_entries,
        components,
    );
    if j_entries.is_empty() {
        return Err(format!(
            "participant '{}' missing journal stores under {}",
            svc.name,
            svc_dir.display()
        ));
    }
    push_component(
        j_cid,
        "participant-journals",
        Some(svc.name.clone()),
        j_entries,
        components,
    );
    Ok(())
}

/// Resolves PostgreSQL CLI binaries (`pg_dump` or `psql`), checking PATH then Homebrew paths.
pub fn find_pg_tool(name: &str) -> Result<PathBuf, String> {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(name);
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    for fallback_dir in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
        let cand = Path::new(fallback_dir).join(name);
        if cand.is_file() {
            return Ok(cand);
        }
    }
    Err(format!(
        "required PostgreSQL CLI tool '{name}' not found on PATH"
    ))
}

/// Filters `SET transaction_timeout ...;` emitted by `pg_dump 17+` so PG <= 16 restores succeed.
pub fn normalize_pg_dump_sql(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        if line.trim_start().starts_with("SET transaction_timeout") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Rewrites schema identifiers in a normalized `pg_dump` SQL script when `src_schema != dst_schema`.
pub fn rewrite_dump_schema(sql: &str, src_schema: &str, dst_schema: &str) -> String {
    if src_schema == dst_schema {
        return sql.to_string();
    }
    let from = format!("\"{src_schema}\"");
    let to = format!("\"{dst_schema}\"");
    sql.replace(&from, &to)
}

/// Builds `pg_dump` argv and optional `PGPASSWORD` env value with zero passwords on `argv` (`RT-017`).
pub(crate) fn build_pg_dump_cmd_spec(pg_url: &str, schema: &str) -> (Vec<String>, Option<String>) {
    let (url_no_pw, pw) = split_pg_url_password(pg_url);
    let schema_arg = format!("--schema=\"{}\"", schema.replace('"', "\"\""));
    let argv = vec![
        schema_arg,
        "--no-owner".to_string(),
        "--no-privileges".to_string(),
        "--inserts".to_string(),
        "--dbname".to_string(),
        url_no_pw,
    ];
    (argv, pw)
}

/// Builds `psql` restore argv and optional `PGPASSWORD` env value with zero passwords on `argv` (`RT-017`, `RT-039`).
pub(crate) fn build_psql_restore_cmd_spec(
    pg_url: &str,
    sql_file: &Path,
) -> (Vec<String>, Option<String>) {
    let (url_no_pw, pw) = split_pg_url_password(pg_url);
    let argv = vec![
        "--no-psqlrc".to_string(),
        "--set=ON_ERROR_STOP=1".to_string(),
        "--dbname".to_string(),
        url_no_pw,
        "--file".to_string(),
        sql_file.display().to_string(),
    ];
    (argv, pw)
}

/// Validates untrusted `schema.sql` BEFORE invoking `psql`, rejecting any `psql` backslash
/// meta-command (`\!`, `\i`, `\ir`, `\o`, `\copy`, `\gexec`, `\g`, `\setenv`, `\c`, etc.)
/// anywhere outside SQL strings/comments/COPY-data as well as `COPY ... PROGRAM` (`RT-039`).
///
/// [CANTON-NOTE: INVARIANT] `psql --file` executes backslash meta-commands both at line start and
/// mid-line outside SQL quotes/comments (e.g. `SELECT 1; \! id` or `SELECT ... \gexec`). Standard
/// PostgreSQL SQL never uses `\` outside string literals, comments, or `COPY ... FROM stdin` data,
/// so rejecting every unquoted/uncommented `\` and every `COPY ... PROGRAM` closes `psql` RCE.
pub fn validate_safe_restore_sql(sql: &str) -> Result<(), String> {
    if sql.contains('\0') {
        return Err("refusing schema.sql containing NUL byte".to_string());
    }

    let mut in_copy_stdin = false;
    let mut block_comment_depth: usize = 0;
    let mut in_single_quote = false;
    let mut single_quote_escape = false;
    let mut dollar_tag: Option<String> = None;

    for (idx, line) in sql.lines().enumerate() {
        let line_no = idx + 1;

        if in_copy_stdin {
            if line == "\\." {
                in_copy_stdin = false;
            }
            continue;
        }

        // Fast line-start check when not inside a multi-line comment/string.
        if block_comment_depth == 0 && !in_single_quote && dollar_tag.is_none() {
            let trimmed = line.trim_start();
            if trimmed.starts_with('\\') {
                return Err(format!(
                    "refusing unsafe psql meta-command in schema.sql at line {line_no}"
                ));
            }
        }

        // Scan the line tracking SQL comments, single-quoted strings, and dollar-quoted strings,
        // collecting unquoted/uncommented SQL text to detect `COPY ... PROGRAM` and `COPY ... FROM STDIN`.
        let bytes = line.as_bytes();
        let mut i = 0usize;
        let mut code_buf = String::new();

        while i < bytes.len() {
            if block_comment_depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    block_comment_depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    block_comment_depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }

            if let Some(ref tag) = dollar_tag {
                if bytes[i..].starts_with(tag.as_bytes()) {
                    i += tag.len();
                    dollar_tag = None;
                } else {
                    i += 1;
                }
                continue;
            }

            if in_single_quote {
                if single_quote_escape && bytes[i] == b'\\' {
                    // Consume escaped character inside `E'...'` literal.
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    in_single_quote = false;
                    single_quote_escape = false;
                }
                i += 1;
                continue;
            }

            // Line comment `-- ...` consumes rest of line.
            if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'-' {
                break;
            }
            // Block comment start `/*`.
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_comment_depth = 1;
                i += 2;
                continue;
            }
            // Dollar-quoted string start `$tag$` or `$$`.
            if bytes[i] == b'$' {
                if let Some(end_rel) = parse_dollar_quote_tag(&line[i..]) {
                    dollar_tag = Some(line[i..i + end_rel].to_string());
                    i += end_rel;
                    continue;
                }
            }
            // Single-quoted string start (`'...'` or `E'...'` / `e'...'`).
            if bytes[i] == b'\'' {
                let prev_is_escape = i > 0
                    && matches!(bytes[i - 1], b'e' | b'E')
                    && (i == 1 || !(bytes[i - 2].is_ascii_alphanumeric() || bytes[i - 2] == b'_'));
                in_single_quote = true;
                single_quote_escape = prev_is_escape;
                i += 1;
                continue;
            }
            // Any backslash outside SQL strings/comments/COPY-data is a forbidden `psql` meta-command.
            if bytes[i] == b'\\' {
                return Err(format!(
                    "refusing unsafe psql backslash meta-command in schema.sql at line {line_no}"
                ));
            }

            code_buf.push(bytes[i] as char);
            i += 1;
        }

        let upper_code = code_buf.to_ascii_uppercase();
        if contains_copy_program(&upper_code) {
            return Err(format!(
                "refusing unsafe COPY ... PROGRAM statement in schema.sql at line {line_no}"
            ));
        }
        if is_copy_from_stdin(&upper_code) {
            in_copy_stdin = true;
        }
    }

    Ok(())
}

/// Parses a PostgreSQL dollar-quote delimiter (`$$` or `$ident$`) at the start of `s`,
/// returning its byte length if valid.
fn parse_dollar_quote_tag(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.first().copied() != Some(b'$') {
        return None;
    }
    if bytes.get(1).copied() == Some(b'$') {
        return Some(2);
    }
    let first = bytes.get(1).copied()?;
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    for (idx, &b) in bytes.iter().enumerate().skip(2) {
        if b == b'$' {
            return Some(idx + 1);
        }
        if !(b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
    }
    None
}

fn contains_copy_program(upper_sql: &str) -> bool {
    let tokens: Vec<&str> = upper_sql
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .collect();
    if !tokens.contains(&"COPY") {
        return false;
    }
    tokens
        .windows(2)
        .any(|w| matches!(w, ["FROM", "PROGRAM"] | ["TO", "PROGRAM"]))
}

fn is_copy_from_stdin(upper_sql: &str) -> bool {
    let trimmed = upper_sql.trim();
    if !trimmed.starts_with("COPY ") || !trimmed.ends_with(';') {
        return false;
    }
    let tokens: Vec<&str> = trimmed
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .collect();
    tokens.windows(2).any(|w| w == ["FROM", "STDIN"])
}

fn collect_pg_schema_component(
    pg_url: &str,
    schema: &str,
    staging: &Path,
    components: &mut Vec<SnapshotComponent>,
) -> Result<(), String> {
    let pg_dump = find_pg_tool("pg_dump")?;
    let (argv, pw) = build_pg_dump_cmd_spec(pg_url, schema);
    let mut cmd = Command::new(&pg_dump);
    cmd.args(&argv);
    if let Some(ref secret) = pw {
        cmd.env("PGPASSWORD", secret);
    }
    let output = cmd
        .output()
        .map_err(|e| format!("invoke {}: {e}", pg_dump.display()))?;
    if !output.status.success() {
        return Err(format!(
            "pg_dump failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let raw_sql = String::from_utf8(output.stdout)
        .map_err(|e| format!("pg_dump output was not valid UTF-8: {e}"))?;
    let normalized = normalize_pg_dump_sql(&raw_sql);
    let cid = "pg-schema".to_string();
    let bundle_rel = format!("stores/{cid}/schema.sql");
    let dest = staging.join(&bundle_rel);
    if let Some(parent) = dest.parent() {
        ensure_dir_0700(parent)?;
    }
    let bytes = normalized.into_bytes();
    let sha = sha256_bytes(&bytes);
    let size = bytes.len() as u64;
    atomic_write_0600(&dest, &bytes)?;
    let entry = SnapshotFileEntry {
        bundle_rel_path: bundle_rel,
        store_rel_path: "schema.sql".to_string(),
        sha256: sha,
        size,
    };
    push_component(cid, "pg-schema", None, vec![entry], components);
    Ok(())
}

fn sanitize_dar_basename(path: &Path) -> String {
    let raw = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("archive.dar");
    let mut cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while cleaned.starts_with('.') {
        cleaned.remove(0);
    }
    if cleaned.is_empty() {
        cleaned = "archive.dar".to_string();
    }
    if !cleaned.ends_with(".dar") {
        cleaned.push_str(".dar");
    }
    cleaned
}

fn resolve_existing_dar_source(
    raw: &Path,
    state_dir: &Path,
    launch_cwd: &Path,
    want_dir: bool,
) -> Option<PathBuf> {
    let check = |cand: &Path| -> Option<PathBuf> {
        let meta = fs::metadata(cand).ok()?;
        let ok = if want_dir {
            meta.is_dir()
        } else {
            meta.is_file()
        };
        ok.then(|| fs::canonicalize(cand).unwrap_or_else(|_| cand.to_path_buf()))
    };
    if raw.is_absolute() {
        return check(raw);
    }
    check(&state_dir.join(raw))
        .or_else(|| check(&launch_cwd.join(raw)))
        .or_else(|| check(raw))
}

fn bundle_single_dar_file(
    src_path: &Path,
    subdir: Option<&str>,
    staging_root: &Path,
    entries: &mut Vec<SnapshotFileEntry>,
    seen_store_paths: &mut BTreeSet<String>,
) -> Result<String, String> {
    let bytes = fs::read(src_path).map_err(|e| format!("read DAR {}: {e}", src_path.display()))?;
    if bytes.len() as u64 > MAX_TAR_EXTRACT_BYTES {
        return Err(format!(
            "DAR file {} exceeds snapshot bundle size limit ({MAX_TAR_EXTRACT_BYTES} bytes)",
            src_path.display()
        ));
    }
    let sha = sha256_bytes(&bytes);
    let size = bytes.len() as u64;
    let safe_name = sanitize_dar_basename(src_path);
    let prefix = format!("{}-", &sha[..12.min(sha.len())]);
    let store_rel = match subdir {
        Some(sub) => format!("dars/{sub}/{safe_name}"),
        None if safe_name.starts_with(&prefix) => format!("dars/{safe_name}"),
        None => format!("dars/{prefix}{safe_name}"),
    };
    let safe_store = validate_safe_rel_path(&store_rel)?;
    let bundle_rel = format!("stores/dars/{}", safe_store.display());
    if seen_store_paths.insert(store_rel.clone()) {
        let dest = staging_root.join(&bundle_rel);
        if let Some(parent) = dest.parent() {
            ensure_dir_0700(parent)?;
        }
        atomic_write_0600(&dest, &bytes)?;
        entries.push(SnapshotFileEntry {
            bundle_rel_path: bundle_rel,
            store_rel_path: store_rel.clone(),
            sha256: sha,
            size,
        });
    }
    Ok(store_rel)
}

fn replace_staged_recipe_entry(
    recipe_entries: &mut [SnapshotFileEntry],
    store_rel: &str,
    staging_root: &Path,
    new_bytes: &[u8],
) -> Result<(), String> {
    let bundle_rel = format!("stores/recipe/{store_rel}");
    let dest = staging_root.join(&bundle_rel);
    atomic_write_0600(&dest, new_bytes)?;
    let sha = sha256_bytes(new_bytes);
    let size = new_bytes.len() as u64;
    if let Some(entry) = recipe_entries
        .iter_mut()
        .find(|e| e.store_rel_path == store_rel)
    {
        entry.sha256 = sha;
        entry.size = size;
    }
    Ok(())
}

/// Bundles referenced `.dar` files (and `dar_dir` directories) from `manifest.yaml` and
/// `recipe.dar` into the `"dars"` component, rewriting staged `manifest.yaml` and
/// `daemon.recipe.json` to portable `./dars/...` paths inside the restored state directory (`D1`).
fn bundle_referenced_dars_into_stage(
    spec: &BuildBundleSpec<'_>,
    staging_root: &Path,
    recipe_entries: &mut [SnapshotFileEntry],
    components: &mut Vec<SnapshotComponent>,
) -> Result<(), String> {
    let mut dar_entries: Vec<SnapshotFileEntry> = Vec::new();
    let mut seen_store_paths: BTreeSet<String> = BTreeSet::new();
    let mut bundled_dirs: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut bundle_err: Option<String> = None;

    if spec.recipe.manifest_file != "canton.conf" {
        let staged_manifest = staging_root
            .join("stores/recipe")
            .join(&spec.recipe.manifest_file);
        if staged_manifest.is_file() {
            let raw_yaml = fs::read_to_string(&staged_manifest)
                .map_err(|e| format!("read staged manifest {}: {e}", staged_manifest.display()))?;
            let rewritten = rewrite_manifest_dar_paths(&raw_yaml, |kind, raw_path| {
                if bundle_err.is_some() {
                    return None;
                }
                match kind {
                    DarYamlPathKind::File => {
                        let resolved = resolve_existing_dar_source(
                            Path::new(raw_path),
                            spec.state_dir,
                            &spec.recipe.launch_cwd,
                            false,
                        )?;
                        match bundle_single_dar_file(
                            &resolved,
                            None,
                            staging_root,
                            &mut dar_entries,
                            &mut seen_store_paths,
                        ) {
                            Ok(store_rel) => Some(format!("./{store_rel}")),
                            Err(err) => {
                                bundle_err = Some(err);
                                None
                            }
                        }
                    }
                    DarYamlPathKind::Dir => {
                        let resolved_dir = resolve_existing_dar_source(
                            Path::new(raw_path),
                            spec.state_dir,
                            &spec.recipe.launch_cwd,
                            true,
                        )?;
                        if let Some(existing_rel) = bundled_dirs.get(&resolved_dir) {
                            return Some(format!("./{existing_rel}"));
                        }
                        let dar_files =
                            match sorted_matching_files(&resolved_dir, |n| n.ends_with(".dar")) {
                                Ok(list) => list,
                                Err(err) => {
                                    bundle_err = Some(err);
                                    return None;
                                }
                            };
                        if dar_files.is_empty() {
                            return None;
                        }
                        let dir_idx = bundled_dirs.len();
                        let subdir_tag = format!("dir-{dir_idx}");
                        for fname in dar_files {
                            if let Err(err) = bundle_single_dar_file(
                                &resolved_dir.join(&fname),
                                Some(&subdir_tag),
                                staging_root,
                                &mut dar_entries,
                                &mut seen_store_paths,
                            ) {
                                bundle_err = Some(err);
                                return None;
                            }
                        }
                        let dir_rel = format!("dars/{subdir_tag}");
                        bundled_dirs.insert(resolved_dir, dir_rel.clone());
                        Some(format!("./{dir_rel}"))
                    }
                }
            });
            if let Some(err) = bundle_err {
                return Err(err);
            }
            if rewritten != raw_yaml {
                replace_staged_recipe_entry(
                    recipe_entries,
                    &spec.recipe.manifest_file,
                    staging_root,
                    rewritten.as_bytes(),
                )?;
            }
        }
    }

    if let Some(ref cli_dar) = spec.recipe.dar {
        if let Some(resolved) =
            resolve_existing_dar_source(cli_dar, spec.state_dir, &spec.recipe.launch_cwd, false)
        {
            let store_rel = bundle_single_dar_file(
                &resolved,
                None,
                staging_root,
                &mut dar_entries,
                &mut seen_store_paths,
            )?;
            let mut staged_recipe = spec.recipe.clone();
            staged_recipe.dar = Some(PathBuf::from(store_rel));
            let encoded = serde_json::to_vec_pretty(&staged_recipe).map_err(|e| e.to_string())?;
            replace_staged_recipe_entry(
                recipe_entries,
                super::RECIPE_FILE,
                staging_root,
                &encoded,
            )?;
        }
    }

    if !dar_entries.is_empty() {
        push_component("dars".into(), "dars", None, dar_entries, components);
    }
    Ok(())
}

/// Collects every component of `Stores(I)` into `staging` and writes the `0600` snapshot `.tar`.
pub fn create_snapshot_bundle(spec: &BuildBundleSpec<'_>) -> Result<SnapshotManifest, String> {
    let stage = TempDirGuard::new("sdx004-snap-stage")?;
    let mut components = Vec::new();

    // 1. Registry metadata
    let mut reg_entries = Vec::new();
    if !push_if_file(
        spec.state_dir,
        "instance.json",
        "registry",
        stage.path(),
        &mut reg_entries,
    )? {
        return Err("missing instance.json in target state directory".to_string());
    }
    push_component(
        "registry".into(),
        "registry",
        None,
        reg_entries,
        &mut components,
    );

    // 2. Startup recipe & manifest files (plus portable `.dar` bundling for `D1`)
    let mut recipe_entries = Vec::new();
    for rel in [super::RECIPE_FILE, &spec.recipe.manifest_file, ".env"] {
        push_if_file(
            spec.state_dir,
            rel,
            "recipe",
            stage.path(),
            &mut recipe_entries,
        )?;
    }
    if let Some(conf) = &spec.recipe.canton_conf_file {
        if conf != &spec.recipe.manifest_file {
            push_if_file(
                spec.state_dir,
                conf,
                "recipe",
                stage.path(),
                &mut recipe_entries,
            )?;
        }
    }
    if let Some(boot) = &spec.recipe.bootstrap_file {
        push_if_file(
            spec.state_dir,
            boot,
            "recipe",
            stage.path(),
            &mut recipe_entries,
        )?;
    }
    bundle_referenced_dars_into_stage(spec, stage.path(), &mut recipe_entries, &mut components)?;
    push_component(
        "recipe".into(),
        "recipe",
        None,
        recipe_entries,
        &mut components,
    );

    // 3. Per-node persistent stores (`sequencer`, `mediator`, `participant`)
    let mut sorted_services = spec.recipe.services.clone();
    sorted_services.sort_by(|a, b| a.name.cmp(&b.name));
    let is_pg_mode = spec.recipe.pg_url.is_some() && !spec.recipe.state_in_files;

    if is_pg_mode {
        let pg_url = spec
            .recipe
            .pg_url
            .as_deref()
            .ok_or_else(|| "missing pg_url in postgres recipe".to_string())?;
        let pg_schema = spec
            .recipe
            .pg_schema
            .as_deref()
            .ok_or_else(|| "missing pg_schema in postgres recipe".to_string())?;
        collect_pg_schema_component(pg_url, pg_schema, stage.path(), &mut components)?;
    }

    for svc in &sorted_services {
        match svc.role.as_str() {
            "sequencer" => {
                collect_sequencer_store(spec.state_dir, svc, stage.path(), &mut components)?
            }
            "mediator" => {
                collect_mediator_store(spec.state_dir, svc, stage.path(), &mut components)?
            }
            "participant" => {
                collect_participant_stores(spec.state_dir, svc, stage.path(), &mut components)?
            }
            _ => {}
        }
    }

    // 4. Optional `scan-history.jsonl` and `.auth`
    let mut scan_entries = Vec::new();
    push_if_file(
        spec.state_dir,
        "scan-history.jsonl",
        "scan-history",
        stage.path(),
        &mut scan_entries,
    )?;
    push_if_file(
        spec.state_dir,
        "scan-history.jsonl.auth",
        "scan-history",
        stage.path(),
        &mut scan_entries,
    )?;
    if !scan_entries.is_empty() {
        push_component(
            "scan-history".into(),
            "scan-history",
            None,
            scan_entries,
            &mut components,
        );
    }

    components.sort_by(|a, b| a.id.cmp(&b.id));
    let components_digest = compute_components_digest(&components)?;

    let manifest = SnapshotManifest {
        format_version: SNAPSHOT_FORMAT_VERSION,
        canton_rs_version: env!("CARGO_PKG_VERSION").to_string(),
        created_at_unix_secs: spec.created_at_unix_secs,
        source_name: spec.source_name.to_string(),
        storage_mode: if is_pg_mode { "postgres" } else { "files" }.to_string(),
        pg_schema: spec.recipe.pg_schema.clone(),
        source_manifest_hash: spec.manifest_hash.to_string(),
        manifest_hash: components_digest,
        components,
        ledger_ends: spec.ledger_ends.clone(),
        node_identities: spec.node_identities.clone(),
        scan_history_lines: spec.scan_history_lines,
    };

    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    atomic_write_0600(&stage.path().join(SNAPSHOT_MANIFEST_FILE), &manifest_bytes)?;

    if let Some(parent) = spec.out_tar.parent().filter(|p| !p.as_os_str().is_empty()) {
        if fs::symlink_metadata(parent).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(format!(
                "refusing to create snapshot inside symlink directory {}",
                parent.display()
            ));
        }
        ensure_dir_0700(parent)?;
    }
    if fs::symlink_metadata(spec.out_tar).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "refusing to overwrite symlink snapshot path {}",
            spec.out_tar.display()
        ));
    }
    write_tar_archive_0600(stage.path(), spec.out_tar)?;
    Ok(manifest)
}

/// Pure-Rust POSIX USTAR/PAX archive writer that creates the temporary tarball with `0600` +
/// `O_CREAT | O_EXCL` + CSPRNG nonce from byte zero (eliminating the `0644` exposure window and
/// predictable `.tmp.<pid>` symlink overwrite, `RT-017`).
fn write_tar_archive_0600(stage_root: &Path, out_tar: &Path) -> Result<(), String> {
    let parent = out_tar
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = out_tar
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("snapshot.tar");
    let mut nonce = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let tmp_tar = parent.join(format!(
        ".{fname}.tmp.{}.{}",
        std::process::id(),
        hex::encode(nonce)
    ));

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    collect_stage_files_sorted(stage_root, stage_root, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut out = opts
        .open(&tmp_tar)
        .map_err(|e| format!("create temp snapshot tar {}: {e}", tmp_tar.display()))?;

    let write_res = (|| -> Result<(), String> {
        for (rel_posix, full_path) in &files {
            let meta = fs::symlink_metadata(full_path)
                .map_err(|e| format!("stat {}: {e}", full_path.display()))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "refusing symlink or non-file in snapshot stage: {}",
                    full_path.display()
                ));
            }
            let bytes =
                fs::read(full_path).map_err(|e| format!("read {}: {e}", full_path.display()))?;
            write_tar_file_entry(&mut out, rel_posix, &bytes)?;
        }
        // Two 512-byte zero blocks terminate a POSIX tar archive.
        out.write_all(&[0u8; 1024])
            .map_err(|e| format!("write tar eof: {e}"))?;
        out.flush().map_err(|e| format!("flush tar: {e}"))?;
        out.sync_all().map_err(|e| format!("fsync tar: {e}"))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_tar);
        return Err(err);
    }

    fs::rename(&tmp_tar, out_tar).map_err(|e| {
        let _ = fs::remove_file(&tmp_tar);
        format!("rename {} -> {}: {e}", tmp_tar.display(), out_tar.display())
    })?;
    #[cfg(unix)]
    fs::set_permissions(out_tar, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod 0600 {}: {e}", out_tar.display()))?;
    Ok(())
}

fn collect_stage_files_sorted(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for item in rd {
        let entry = item.map_err(|e| e.to_string())?;
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlink in stage: {}", path.display()));
        }
        if meta.is_dir() {
            collect_stage_files_sorted(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| format!("strip_prefix {}: {e}", path.display()))?;
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel_posix, path));
        }
    }
    Ok(())
}

fn write_tar_file_entry<W: Write>(out: &mut W, rel_path: &str, bytes: &[u8]) -> Result<(), String> {
    let size = bytes.len() as u64;
    if rel_path.len() > 100 || size > 0o77_777_777_777 {
        let mut pax = format_pax_record("path", rel_path);
        if size > 0o77_777_777_777 {
            pax.push_str(&format_pax_record("size", &size.to_string()));
        }
        let pax_bytes = pax.as_bytes();
        let pax_hdr = build_ustar_header("PaxHeader", pax_bytes.len() as u64, b'x')?;
        out.write_all(&pax_hdr)
            .map_err(|e| format!("write pax header: {e}"))?;
        write_padded_tar_payload(out, pax_bytes)?;
    }

    let short_name = if rel_path.len() <= 100 {
        rel_path
    } else {
        &rel_path[..100]
    };
    let hdr = build_ustar_header(short_name, size.min(0o77_777_777_777), b'0')?;
    out.write_all(&hdr)
        .map_err(|e| format!("write tar header: {e}"))?;
    write_padded_tar_payload(out, bytes)
}

fn format_pax_record(key: &str, val: &str) -> String {
    let body = format!(" {key}={val}\n");
    let mut len = body.len() + 1;
    loop {
        let s = format!("{len}{body}");
        if s.len() == len {
            return s;
        }
        len = s.len();
    }
}

fn build_ustar_header(name: &str, size: u64, typeflag: u8) -> Result<[u8; 512], String> {
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    if nb.len() > 100 {
        return Err(format!("tar entry name exceeds 100 bytes: '{name}'"));
    }
    hdr[..nb.len()].copy_from_slice(nb);
    hdr[100..108].copy_from_slice(b"0000600\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{size:011o}\0");
    hdr[124..136].copy_from_slice(size_oct.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    // Checksum field filled with spaces while computing checksum.
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let cksum_oct = format!("{cksum:06o}\0 ");
    hdr[148..156].copy_from_slice(cksum_oct.as_bytes());
    Ok(hdr)
}

fn write_padded_tar_payload<W: Write>(out: &mut W, data: &[u8]) -> Result<(), String> {
    out.write_all(data)
        .map_err(|e| format!("write tar payload: {e}"))?;
    let rem = data.len() % 512;
    if rem != 0 {
        let pad = 512 - rem;
        out.write_all(&[0u8; 512][..pad])
            .map_err(|e| format!("write tar padding: {e}"))?;
    }
    Ok(())
}

/// Reader wrapper computing SHA-256 and enforcing a hard byte limit while streaming a tar archive.
struct HashingReader<R: Read> {
    inner: R,
    hasher: Sha256,
    total_bytes: u64,
    max_bytes: u64,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            total_bytes: 0,
            max_bytes,
        }
    }

    fn drain_and_finalize(mut self) -> Result<String, String> {
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = self.read(&mut buf).map_err(|e| {
                exit_with_message(EXIT_MISMATCH, format!("failed reading snapshot tar: {e}"))
            })?;
            if n == 0 {
                break;
            }
        }
        Ok(hex::encode(self.hasher.finalize()))
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.total_bytes = self.total_bytes.saturating_add(n as u64);
            if self.total_bytes > self.max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "snapshot archive exceeds maximum size ({} bytes)",
                        self.max_bytes
                    ),
                ));
            }
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

/// Validates and extracts a POSIX USTAR/PAX/GNU-longname `.tar` archive from `reader` in pure Rust,
/// rejecting symlinks, hardlinks, device nodes, FIFOs, absolute paths, and `..` traversal BEFORE
/// writing any file to disk (`RT-017`, `RT-040`).
fn extract_tar_from_reader<R: Read>(mut file: &mut R, dest_dir: &Path) -> Result<(), String> {
    let mut hdr = [0u8; 512];
    let mut pax_path: Option<String> = None;
    let mut pax_size: Option<u64> = None;
    let mut gnu_long_path: Option<String> = None;
    let mut entry_count = 0usize;
    let mut total_bytes = 0u64;

    loop {
        if !read_exact_or_eof(&mut file, &mut hdr)? {
            break;
        }
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        verify_tar_checksum(&hdr)?;

        let typeflag = hdr[156];
        let raw_size = parse_tar_size(&hdr[124..136])?;
        let entry_size = pax_size.take().unwrap_or(raw_size);

        let name_field = read_nul_terminated_str(&hdr[0..100])?;
        let prefix_field = read_nul_terminated_str(&hdr[345..500])?;
        let ustar_path = if prefix_field.is_empty() {
            name_field
        } else {
            format!("{prefix_field}/{name_field}")
        };
        let raw_path = pax_path
            .take()
            .or_else(|| gnu_long_path.take())
            .unwrap_or(ustar_path);

        match typeflag {
            b'x' => {
                let payload = read_tar_entry_bytes(&mut file, raw_size, 1024 * 1024)?;
                parse_pax_extended(&payload, &mut pax_path, &mut pax_size);
                continue;
            }
            b'g' => {
                let _ = read_tar_entry_bytes(&mut file, raw_size, 1024 * 1024)?;
                continue;
            }
            b'L' => {
                let payload = read_tar_entry_bytes(&mut file, raw_size, 64 * 1024)?;
                let trimmed = payload.split(|&b| b == 0).next().unwrap_or(&payload);
                let s = std::str::from_utf8(trimmed).map_err(|_| {
                    exit_with_message(EXIT_MISMATCH, "non-UTF-8 GNU longname in snapshot tar")
                })?;
                gnu_long_path = Some(s.to_string());
                continue;
            }
            b'5' => {
                // Skip any payload blocks (normally 0 for directories).
                let _ = read_tar_entry_bytes(&mut file, entry_size, 64 * 1024)?;
                let normalized = normalize_tar_rel_path(&raw_path);
                if normalized.is_empty() {
                    continue;
                }
                let safe = validate_safe_rel_path(&normalized).map_err(|e| {
                    exit_with_message(EXIT_MISMATCH, format!("unsafe tar directory entry: {e}"))
                })?;
                ensure_dir_0700(&dest_dir.join(safe))
                    .map_err(|e| exit_with_message(EXIT_MISMATCH, e))?;
            }
            b'0' | 0 => {
                entry_count += 1;
                if entry_count > MAX_TAR_ENTRIES {
                    return Err(exit_with_message(
                        EXIT_MISMATCH,
                        format!("snapshot tar exceeds maximum entry limit ({MAX_TAR_ENTRIES})"),
                    ));
                }
                let normalized = normalize_tar_rel_path(&raw_path);
                let safe = validate_safe_rel_path(&normalized).map_err(|e| {
                    exit_with_message(EXIT_MISMATCH, format!("unsafe tar file entry: {e}"))
                })?;
                total_bytes = total_bytes.saturating_add(entry_size);
                if total_bytes > MAX_TAR_EXTRACT_BYTES {
                    return Err(exit_with_message(
                        EXIT_MISMATCH,
                        format!(
                            "snapshot tar exceeds maximum extract size ({MAX_TAR_EXTRACT_BYTES} bytes)"
                        ),
                    ));
                }
                let data = read_tar_entry_bytes(&mut file, entry_size, MAX_TAR_EXTRACT_BYTES)?;
                let dest = dest_dir.join(safe);
                if let Some(parent) = dest.parent() {
                    ensure_dir_0700(parent).map_err(|e| exit_with_message(EXIT_MISMATCH, e))?;
                }
                atomic_write_0600(&dest, &data).map_err(|e| exit_with_message(EXIT_MISMATCH, e))?;
            }
            other => {
                return Err(exit_with_message(
                    EXIT_MISMATCH,
                    format!(
                        "refusing unsafe tar entry '{raw_path}' with forbidden typeflag 0x{other:02x} (symlinks, hardlinks, and special files are forbidden)"
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<bool, String> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..]).map_err(|e| {
            exit_with_message(EXIT_MISMATCH, format!("failed reading snapshot tar: {e}"))
        })?;
        if n == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err(exit_with_message(
                EXIT_MISMATCH,
                "truncated 512-byte header in snapshot tar",
            ));
        }
        filled += n;
    }
    Ok(true)
}

fn verify_tar_checksum(hdr: &[u8; 512]) -> Result<(), String> {
    let stored = parse_tar_octal(&hdr[148..156])?;
    let mut unsigned_sum = 0u64;
    let mut signed_sum = 0i64;
    for (idx, &b) in hdr.iter().enumerate() {
        let effective = if (148..156).contains(&idx) { b' ' } else { b };
        unsigned_sum += u64::from(effective);
        signed_sum += i64::from(effective as i8);
    }
    if stored == unsigned_sum || (signed_sum >= 0 && stored == signed_sum as u64) {
        Ok(())
    } else {
        Err(exit_with_message(
            EXIT_MISMATCH,
            "corrupt snapshot archive: invalid tar header checksum",
        ))
    }
}

fn parse_tar_octal(field: &[u8]) -> Result<u64, String> {
    let s = std::str::from_utf8(field)
        .map_err(|_| exit_with_message(EXIT_MISMATCH, "non-UTF-8 numeric field in snapshot tar"))?
        .trim_matches(|c: char| c == '\0' || c == ' ');
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| {
        exit_with_message(
            EXIT_MISMATCH,
            format!("corrupt snapshot archive: invalid octal field '{s}'"),
        )
    })
}

fn parse_tar_size(field: &[u8]) -> Result<u64, String> {
    if field.first().is_some_and(|&b| (b & 0x80) != 0) {
        let mut acc = 0u64;
        for (i, &b) in field.iter().enumerate() {
            let v = if i == 0 { b & 0x7f } else { b };
            acc = acc
                .checked_shl(8)
                .map(|shifted| shifted | u64::from(v))
                .ok_or_else(|| exit_with_message(EXIT_MISMATCH, "overflowing tar base-256 size"))?;
        }
        return Ok(acc);
    }
    parse_tar_octal(field)
}

fn read_nul_terminated_str(field: &[u8]) -> Result<String, String> {
    let slice = field.split(|&b| b == 0).next().unwrap_or(field);
    std::str::from_utf8(slice)
        .map(str::to_string)
        .map_err(|_| exit_with_message(EXIT_MISMATCH, "non-UTF-8 path in snapshot tar"))
}

fn normalize_tar_rel_path(raw: &str) -> String {
    let mut trimmed = raw.trim_end_matches('/');
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    if trimmed == "." {
        String::new()
    } else {
        trimmed.to_string()
    }
}

fn read_tar_entry_bytes<R: Read>(
    reader: &mut R,
    size: u64,
    max_allowed: u64,
) -> Result<Vec<u8>, String> {
    if size > max_allowed {
        return Err(exit_with_message(
            EXIT_MISMATCH,
            format!("snapshot tar entry size ({size} bytes) exceeds limit ({max_allowed} bytes)"),
        ));
    }
    let size_usize = usize::try_from(size)
        .map_err(|_| exit_with_message(EXIT_MISMATCH, "tar entry size overflow"))?;
    let mut data = vec![0u8; size_usize];
    if size_usize > 0 {
        reader.read_exact(&mut data).map_err(|e| {
            exit_with_message(
                EXIT_MISMATCH,
                format!("truncated payload in snapshot tar: {e}"),
            )
        })?;
    }
    let rem = (size % 512) as usize;
    if rem != 0 {
        let mut pad = [0u8; 512];
        reader.read_exact(&mut pad[..512 - rem]).map_err(|e| {
            exit_with_message(
                EXIT_MISMATCH,
                format!("truncated padding in snapshot tar: {e}"),
            )
        })?;
    }
    Ok(data)
}

fn parse_pax_extended(payload: &[u8], out_path: &mut Option<String>, out_size: &mut Option<u64>) {
    let Ok(text) = std::str::from_utf8(payload) else {
        return;
    };
    for line in text.lines() {
        let Some((_, kv)) = line.split_once(' ') else {
            continue;
        };
        if let Some((k, v)) = kv.split_once('=') {
            match k {
                "path" => *out_path = Some(v.to_string()),
                "size" => {
                    if let Ok(n) = v.parse::<u64>() {
                        *out_size = Some(n);
                    }
                }
                _ => {}
            }
        }
    }
}

/// Result of extracting and verifying a snapshot `.tar` archive into a temporary workspace.
pub struct UnpackedBundle {
    _temp: TempDirGuard,
    pub dir: PathBuf,
    pub manifest: SnapshotManifest,
}

/// Opens a snapshot archive once with `O_NOFOLLOW`, computes its SHA-256, verifies optional
/// `expected_sha256` BEFORE creating any temp dir or extracting, seeks to 0 on the SAME file
/// descriptor, and unpacks + verifies the bundle while re-checking the stream SHA-256 (`RT-040`).
///
/// [CANTON-NOTE: INVARIANT] Eliminates multi-`open()` TOCTOU between SHA-256 verification and tar
/// extraction. If the underlying inode is modified in-place between pass 1 and extraction, the
/// stream digest mismatch fails with `EXIT_MISMATCH (3)`.
pub fn unpack_and_verify_bundle_from_file(
    mut file: fs::File,
    max_bytes: u64,
    expected_sha256: Option<&str>,
) -> Result<(UnpackedBundle, String), String> {
    let meta = file.metadata().map_err(|e| {
        exit_with_message(EXIT_PREFLIGHT, format!("cannot stat snapshot archive: {e}"))
    })?;
    if !meta.file_type().is_file() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "snapshot bundle must be a regular file",
        ));
    }
    if meta.len() > max_bytes {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("snapshot bundle exceeds maximum size ({max_bytes} bytes)"),
        ));
    }

    // Pass 1: Hash the exact open FD from offset 0 to EOF BEFORE creating any temp dir.
    file.seek(SeekFrom::Start(0)).map_err(|e| {
        exit_with_message(EXIT_PREFLIGHT, format!("cannot seek snapshot archive: {e}"))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            exit_with_message(EXIT_PREFLIGHT, format!("cannot read snapshot archive: {e}"))
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("snapshot bundle exceeds maximum size ({max_bytes} bytes)"),
            ));
        }
        hasher.update(&buf[..n]);
    }
    let actual_sha = hex::encode(hasher.finalize());

    if let Some(expected) = expected_sha256 {
        if actual_sha != expected {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "base state mismatch: snapshot SHA-256 {actual_sha} does not match recorded {expected}"
                ),
            ));
        }
    }

    // Pass 2: Rewind the SAME open FD and extract while re-hashing to detect concurrent mutation.
    file.seek(SeekFrom::Start(0)).map_err(|e| {
        exit_with_message(
            EXIT_MISMATCH,
            format!("cannot rewind snapshot archive: {e}"),
        )
    })?;
    let temp = TempDirGuard::new("sdx004-restore-unpack")?;
    let mut hashing_reader = HashingReader::new(file, max_bytes);
    extract_tar_from_reader(&mut hashing_reader, temp.path())?;
    let extracted_sha = hashing_reader.drain_and_finalize()?;
    if extracted_sha != actual_sha {
        return Err(exit_with_message(
            EXIT_MISMATCH,
            format!(
                "snapshot archive changed during extraction (expected {actual_sha}, got {extracted_sha})"
            ),
        ));
    }

    let manifest_path = temp.path().join(SNAPSHOT_MANIFEST_FILE);
    let raw_manifest = fs::read_to_string(&manifest_path).map_err(|e| {
        exit_with_message(
            EXIT_MISMATCH,
            format!("missing or unreadable {SNAPSHOT_MANIFEST_FILE}: {e}"),
        )
    })?;
    let manifest: SnapshotManifest = serde_json::from_str(&raw_manifest).map_err(|e| {
        exit_with_message(
            EXIT_MISMATCH,
            format!("invalid {SNAPSHOT_MANIFEST_FILE}: {e}"),
        )
    })?;

    if manifest.format_version != SNAPSHOT_FORMAT_VERSION {
        return Err(exit_with_message(
            EXIT_MISMATCH,
            format!(
                "unsupported snapshot format_version {} (expected {SNAPSHOT_FORMAT_VERSION})",
                manifest.format_version
            ),
        ));
    }

    let current_ver = env!("CARGO_PKG_VERSION");
    if manifest.canton_rs_version != current_ver {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "snapshot canton-rs version '{}' does not match binary version '{current_ver}'",
                manifest.canton_rs_version
            ),
        ));
    }

    verify_bundle_hashes(&manifest, temp.path())?;

    let dir = temp.path().to_path_buf();
    Ok((
        UnpackedBundle {
            _temp: temp,
            dir,
            manifest,
        },
        actual_sha,
    ))
}

/// Unpacks a `.tar` snapshot safely in pure Rust using a single `O_NOFOLLOW` open, enforces
/// version (`exit=2`), and verifies every SHA-256 hash (`exit=3`).
pub fn unpack_and_verify_bundle(tar_path: &Path) -> Result<UnpackedBundle, String> {
    let meta = fs::symlink_metadata(tar_path).map_err(|_| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("snapshot bundle does not exist: {}", tar_path.display()),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "snapshot bundle must be a regular non-symlink file: {}",
                tar_path.display()
            ),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let file = opts.open(tar_path).map_err(|e| {
        exit_with_message(
            EXIT_MISMATCH,
            format!("cannot open snapshot archive {}: {e}", tar_path.display()),
        )
    })?;
    let (unpacked, _sha) = unpack_and_verify_bundle_from_file(file, MAX_TAR_EXTRACT_BYTES, None)?;
    Ok(unpacked)
}

/// Verifies `manifest_hash` and every component + file SHA-256 hash in the unpacked snapshot (`exit=3`).
pub fn verify_bundle_hashes(manifest: &SnapshotManifest, unpack_dir: &Path) -> Result<(), String> {
    let expected_comp_digest = compute_components_digest(&manifest.components)
        .map_err(|e| exit_with_message(EXIT_MISMATCH, e))?;
    if expected_comp_digest != manifest.manifest_hash {
        return Err(exit_with_message(
            EXIT_MISMATCH,
            format!(
                "snapshot manifest hash mismatch: expected {}, computed {expected_comp_digest}",
                manifest.manifest_hash
            ),
        ));
    }
    for comp in &manifest.components {
        let comp_digest = compute_component_digest(&comp.files);
        if comp_digest != comp.sha256 {
            return Err(exit_with_message(
                EXIT_MISMATCH,
                format!("component '{}' hash mismatch", comp.id),
            ));
        }
        for file in &comp.files {
            let safe_rel = validate_safe_rel_path(&file.bundle_rel_path)
                .map_err(|e| exit_with_message(EXIT_MISMATCH, e))?;
            let path = unpack_dir.join(safe_rel);
            let (actual_hash, actual_size) =
                sha256_file_no_follow(&path).map_err(|e| exit_with_message(EXIT_MISMATCH, e))?;
            if actual_hash != file.sha256 || actual_size != file.size {
                return Err(exit_with_message(
                    EXIT_MISMATCH,
                    format!(
                        "integrity failure for {} ({}): expected hash {} ({}B), got {} ({}B)",
                        file.bundle_rel_path,
                        comp.id,
                        file.sha256,
                        file.size,
                        actual_hash,
                        actual_size
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Copies all non-SQL store files from unpacked components into `target_dir`.
pub fn apply_unpacked_files(
    manifest: &SnapshotManifest,
    unpack_dir: &Path,
    target_dir: &Path,
) -> Result<(), String> {
    ensure_dir_0700(target_dir)?;
    for comp in &manifest.components {
        if comp.kind == "pg-schema" {
            continue;
        }
        for file in &comp.files {
            let safe_bundle = validate_safe_rel_path(&file.bundle_rel_path)?;
            let safe_store = validate_safe_rel_path(&file.store_rel_path)?;
            let src = unpack_dir.join(safe_bundle);
            let dst = target_dir.join(safe_store);
            if let Some(parent) = dst.parent() {
                ensure_dir_0700(parent)?;
            }
            let meta =
                fs::symlink_metadata(&src).map_err(|e| format!("stat {}: {e}", src.display()))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "refusing symlink or non-regular unpacked file {}",
                    src.display()
                ));
            }
            let mut open_opts = OpenOptions::new();
            open_opts.read(true);
            #[cfg(unix)]
            open_opts.custom_flags(libc::O_NOFOLLOW);
            let mut f = open_opts
                .open(&src)
                .map_err(|e| format!("open {}: {e}", src.display()))?;
            let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
            f.read_to_end(&mut bytes)
                .map_err(|e| format!("read {}: {e}", src.display()))?;
            atomic_write_0600(&dst, &bytes)?;
        }
    }
    Ok(())
}

/// Checks if PostgreSQL schema `schema` exists on `pg_url`.
pub fn pg_schema_exists(base_pg_url: &str, schema: &str) -> Result<bool, String> {
    let url = strip_pg_schema_param(base_pg_url);
    let target_schema = schema.to_string();
    let handle = std::thread::spawn(move || -> Result<bool, String> {
        let target = PgTarget::from_url_or_jdbc(&url, None, None, None)?;
        let mut client = pg_connect(&target)?;
        let row = client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname = $1)",
                &[&target_schema],
            )
            .map_err(|e| format!("query pg_namespace: {e}"))?;
        Ok(row.get::<_, bool>(0))
    });
    handle
        .join()
        .map_err(|_| "PostgreSQL worker panicked".to_string())?
}

/// Renames or drops a PostgreSQL schema cleanly on a dedicated OS thread.
pub fn exec_pg_ddl(base_pg_url: &str, sql: String) -> Result<(), String> {
    let url = strip_pg_schema_param(base_pg_url);
    let handle = std::thread::spawn(move || -> Result<(), String> {
        let target = PgTarget::from_url_or_jdbc(&url, None, None, None)?;
        let mut client = pg_connect(&target)?;
        client
            .batch_execute(&sql)
            .map_err(|e| format!("execute PG DDL failed: {e}"))?;
        Ok(())
    });
    handle
        .join()
        .map_err(|_| "PostgreSQL DDL worker panicked".to_string())?
}

/// Restores `stores/pg-schema/schema.sql` into `target_schema` via `psql --set=ON_ERROR_STOP=1`.
pub fn restore_pg_schema(
    base_pg_url: &str,
    src_schema: &str,
    target_schema: &str,
    manifest: &SnapshotManifest,
    unpack_dir: &Path,
) -> Result<(), String> {
    let pg_comp = manifest
        .components
        .iter()
        .find(|c| c.kind == "pg-schema")
        .ok_or_else(|| {
            exit_with_message(
                EXIT_MISMATCH,
                "postgres snapshot bundle is missing required 'pg-schema' component",
            )
        })?;
    let sql_entry = pg_comp
        .files
        .iter()
        .find(|f| f.store_rel_path == "schema.sql")
        .ok_or_else(|| {
            exit_with_message(
                EXIT_MISMATCH,
                "postgres snapshot bundle 'pg-schema' is missing schema.sql",
            )
        })?;
    let sql_path = unpack_dir.join(validate_safe_rel_path(&sql_entry.bundle_rel_path)?);
    let raw_sql =
        fs::read_to_string(&sql_path).map_err(|e| format!("read {}: {e}", sql_path.display()))?;
    // [CANTON-NOTE: DEFENSIVE] RT-039: reject `psql` backslash meta-commands and `COPY ... PROGRAM`
    // BEFORE invoking `psql` so untrusted snapshot bundles cannot achieve host RCE.
    validate_safe_restore_sql(&raw_sql)?;
    let rewritten =
        rewrite_dump_schema(&normalize_pg_dump_sql(&raw_sql), src_schema, target_schema);
    validate_safe_restore_sql(&rewritten)?;

    let tmp_sql = unpack_dir.join(format!("restore-{}.sql", std::process::id()));
    atomic_write_0600(&tmp_sql, rewritten.as_bytes())?;

    let psql = find_pg_tool("psql")?;
    let (argv, pw) = build_psql_restore_cmd_spec(base_pg_url, &tmp_sql);
    let mut cmd = Command::new(&psql);
    cmd.args(&argv);
    if let Some(ref secret) = pw {
        cmd.env("PGPASSWORD", secret);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("run {}: {e}", psql.display()))?;
    if !out.status.success() {
        return Err(format!(
            "psql restore into schema '{target_schema}' failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

/// RAII wrapper creating and cleaning up a temporary `0700` directory.
pub struct TempDirGuard(PathBuf);

impl TempDirGuard {
    pub fn new(prefix: &str) -> Result<Self, String> {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        ensure_dir_0700(&path)?;
        Ok(Self(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod rt_camp011_tests {
    use std::collections::BTreeMap;
    use std::fs::{self, OpenOptions};
    use std::path::Path;

    use super::{
        build_psql_restore_cmd_spec, restore_pg_schema, unpack_and_verify_bundle_from_file,
        validate_safe_restore_sql, TempDirGuard,
    };
    use crate::commands::exit_code::{decode_exit, EXIT_PREFLIGHT};
    use crate::commands::supervisor::snapshot::{
        SnapshotComponent, SnapshotFileEntry, SnapshotManifest, SNAPSHOT_FORMAT_VERSION,
    };

    #[test]
    fn rt039_validate_safe_restore_sql_rejects_psql_metacommands_and_copy_program() {
        for bad in [
            "\\! id\n",
            "   \\! touch /tmp/pwned\n",
            "\\i /etc/passwd\n",
            "\\ir evil.sql\n",
            "\\o /tmp/leak\n",
            "\\copy t from '/etc/passwd'\n",
            "\\setenv FOO bar\n",
            "\\c postgres\n",
            "SELECT 1; \\! id\n",
            "SELECT 'CREATE TABLE x()' \\gexec\n",
            "COPY t FROM PROGRAM 'id';\n",
            "copy t to program 'sh';\n",
            "CREATE TABLE t(x int);\0\n",
        ] {
            assert!(
                validate_safe_restore_sql(bad).is_err(),
                "must reject unsafe schema.sql: {bad:?}"
            );
        }

        // Legitimate pg_dump SQL (including strings/dollar-quotes/UTF-8/comments/COPY stdin) passes.
        let safe_sql = r#"
-- pg_dump comment with \! and \i ignored
/* block comment with \! id */
SET standard_conforming_strings = on;
CREATE TABLE "s"."t" (id int, body text);
INSERT INTO "s"."t" VALUES (1, E'hello\\world\'\\!ok');
INSERT INTO "s"."t" VALUES (2, $$café \! \gexec ok$$);
INSERT INTO "s"."t" VALUES (3, $tag$\! inside dollar quote$tag$);
COPY "s"."t" (id, body) FROM stdin;
4	\N
\.
"#;
        validate_safe_restore_sql(safe_sql).expect("safe pg_dump sql must pass");
    }

    #[test]
    fn rt039_build_psql_restore_cmd_spec_includes_no_psqlrc_and_on_error_stop() {
        let (argv, pw) = build_psql_restore_cmd_spec(
            "postgres://canton:secret@127.0.0.1:5432/canton",
            Path::new("/tmp/restore.sql"),
        );
        assert!(argv.iter().any(|a| a == "--no-psqlrc"));
        assert!(argv.iter().any(|a| a == "--set=ON_ERROR_STOP=1"));
        assert!(argv.iter().all(|a| !a.contains("secret")));
        assert_eq!(pw.as_deref(), Some("secret"));
    }

    #[test]
    fn rt039_restore_pg_schema_rejects_metacommand_before_spawning_psql() {
        let dir = TempDirGuard::new("rt039-sql-reject").expect("temp dir");
        let sql_dir = dir.path().join("stores/pg-schema");
        fs::create_dir_all(&sql_dir).expect("mkdir");
        let marker = dir.path().join("rce-marker");
        let evil_sql = format!("\\! touch {}\nSELECT 1;\n", marker.display());
        fs::write(sql_dir.join("schema.sql"), evil_sql.as_bytes()).expect("write sql");

        let manifest = SnapshotManifest {
            format_version: SNAPSHOT_FORMAT_VERSION,
            canton_rs_version: env!("CARGO_PKG_VERSION").to_string(),
            created_at_unix_secs: 0,
            source_name: "evil".to_string(),
            storage_mode: "postgres".to_string(),
            pg_schema: Some("evil-state".to_string()),
            source_manifest_hash: "sha256:0".to_string(),
            manifest_hash: "0".to_string(),
            components: vec![SnapshotComponent {
                id: "pg-schema".to_string(),
                kind: "pg-schema".to_string(),
                service: None,
                files: vec![SnapshotFileEntry {
                    bundle_rel_path: "stores/pg-schema/schema.sql".to_string(),
                    store_rel_path: "schema.sql".to_string(),
                    sha256: "0".to_string(),
                    size: evil_sql.len() as u64,
                }],
                sha256: "0".to_string(),
            }],
            ledger_ends: BTreeMap::new(),
            node_identities: BTreeMap::new(),
            scan_history_lines: None,
        };

        let err = restore_pg_schema(
            "postgres://postgres:postgres@127.0.0.1:59999/canton",
            "evil-state",
            "fork-state",
            &manifest,
            dir.path(),
        )
        .expect_err("must reject psql meta-command before invoking psql");
        assert!(
            err.contains("psql") || err.contains("meta-command"),
            "unexpected error: {err}"
        );
        assert!(
            !marker.exists(),
            "psql must never have executed \\! command"
        );
    }

    #[test]
    fn rt040_unpack_from_file_rejects_expected_sha_mismatch_without_extracting() {
        let dir = TempDirGuard::new("rt040-single-fd").expect("temp dir");
        let bogus_tar = dir.path().join("bogus.tar");
        fs::write(&bogus_tar, b"not-a-valid-tar-archive").expect("write");
        let file = OpenOptions::new()
            .read(true)
            .open(&bogus_tar)
            .expect("open");
        let wrong_sha = "a".repeat(64);
        let err = unpack_and_verify_bundle_from_file(file, 1024 * 1024, Some(&wrong_sha))
            .err()
            .expect("must fail on sha mismatch");
        assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT);
        assert!(err.contains("base state mismatch"), "unexpected err: {err}");
    }
}
