//! Strict file preflight validation, `--steps <file.jsonl>` parsing, and sequential step
//! submission against an ephemeral snapshot fork (`S-SIM-009`, `F-04`, `F-A4`).
//!
//! [CANTON-NOTE: INVARIANT] Every input path (`--from-snapshot`, `--steps`) has trailing
//! separators stripped and is rejected via `symlink_metadata` + `O_NOFOLLOW` BEFORE creating any
//! temporary directory or spawning any fork process (`EXIT_PREFLIGHT = 2`).

use std::fs::{self, OpenOptions};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde_json::{json, Value as Json};
use sha2::{Digest, Sha256};

use crate::commands::exit_code::{exit_with_message, EXIT_INTERNAL, EXIT_PREFLIGHT};
use crate::commands::json_http;
use crate::commands::simulate::{ensure_exit_code, scrub_and_truncate};
use crate::commands::simulate_record::store::strip_trailing_separators;
use crate::commands::supervisor::query::EndpointTarget;

/// Maximum `--steps` JSONL file size (64 MiB, matching `--commands`).
pub const MAX_STEPS_INPUT_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum snapshot `.tar` size accepted for hashing/forking (512 MiB, matching `MAX_TAR_EXTRACT_BYTES`).
pub const MAX_SNAPSHOT_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// Returns `true` for OS-managed root symlinks on macOS (`/tmp -> /private/tmp`, `/var -> /private/var`).
fn is_os_root_symlink(path: &Path) -> bool {
    path == Path::new("/tmp") || path == Path::new("/var") || path == Path::new("/etc")
}

/// Validates that `raw_path` names a regular, non-symlink file (rejecting trailing-slash symlinks,
/// symlinked parent directories, directories, special files, missing paths, and oversized files)
/// with `EXIT_PREFLIGHT (2)`.
pub fn validate_regular_input_file(
    raw_path: &Path,
    flag_label: &str,
    max_bytes: u64,
) -> Result<PathBuf, String> {
    if raw_path.as_os_str().is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("{flag_label} path must not be empty"),
        ));
    }
    let norm = strip_trailing_separators(raw_path);
    if norm.as_os_str().is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("{flag_label} path must not be empty"),
        ));
    }

    // [CANTON-NOTE: DEFENSIVE] Reject any symlinked parent or ancestor directory (ignoring macOS
    // OS root symlinks `/tmp`, `/var`, `/etc`) so `sym_dir/nested/snap.tar` fails preflight cleanly
    // before any disk or process work.
    for ancestor in norm.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty()
            || ancestor.parent().is_none()
            || is_os_root_symlink(ancestor)
        {
            continue;
        }
        if fs::symlink_metadata(ancestor).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "refusing {flag_label} inside symlinked directory {}",
                    ancestor.display()
                ),
            ));
        }
    }

    let meta = fs::symlink_metadata(&norm).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("cannot access {flag_label} '{}': {e}", norm.display()),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("refusing symlink for {flag_label}: {}", norm.display()),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "{flag_label} '{}' must be a regular file (not a directory or special file)",
                norm.display()
            ),
        ));
    }
    if meta.len() > max_bytes {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "{flag_label} '{}' exceeds maximum size ({max_bytes} bytes)",
                norm.display()
            ),
        ));
    }
    Ok(norm)
}

fn open_regular_no_follow(path: &Path, flag_label: &str) -> Result<fs::File, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    opts.open(path).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("cannot open {flag_label} '{}': {e}", path.display()),
        )
    })
}

/// Validates `raw_path` and opens it once with `O_NOFOLLOW`, verifying via `fstat` that the open
/// descriptor is a regular file within `max_bytes` (`RT-040`).
pub fn open_regular_input_file_strict(
    raw_path: &Path,
    flag_label: &str,
    max_bytes: u64,
) -> Result<(PathBuf, fs::File), String> {
    let norm = validate_regular_input_file(raw_path, flag_label, max_bytes)?;
    let file = open_regular_no_follow(&norm, flag_label)?;
    let meta = file.metadata().map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("cannot stat open {flag_label} '{}': {e}", norm.display()),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "{flag_label} '{}' must be a regular file (not a directory or special file)",
                norm.display()
            ),
        ));
    }
    if meta.len() > max_bytes {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "{flag_label} '{}' exceeds maximum size ({max_bytes} bytes)",
                norm.display()
            ),
        ));
    }
    Ok((norm, file))
}

/// Validates `raw_path` and computes its lowercase 64-hex SHA-256 read-only without following symlinks.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "used by unit tests and snapshot helpers")
)]
pub fn sha256_regular_file_strict(
    raw_path: &Path,
    flag_label: &str,
    max_bytes: u64,
) -> Result<(PathBuf, String), String> {
    let (norm, mut file) = open_regular_input_file_strict(raw_path, flag_label, max_bytes)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("cannot read {flag_label} '{}': {e}", norm.display()),
            )
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "{flag_label} '{}' exceeds maximum size ({max_bytes} bytes)",
                    norm.display()
                ),
            ));
        }
        hasher.update(&buf[..n]);
    }
    Ok((norm, hex::encode(hasher.finalize())))
}

/// Parses `--steps` JSONL bytes, enforcing that every non-empty line is a valid JSON object.
pub fn parse_steps_jsonl_bytes(bytes: &[u8], source_label: &str) -> Result<Vec<Json>, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("--steps {source_label} is not valid UTF-8: {e}"),
        )
    })?;
    let mut steps = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line_no = idx + 1;
        let val: Json = serde_json::from_str(trimmed).map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("invalid JSON on line {line_no} of --steps {source_label}: {e}"),
            )
        })?;
        if !val.is_object() {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("line {line_no} of --steps {source_label} must be a JSON object"),
            ));
        }
        steps.push(val);
    }
    Ok(steps)
}

/// Validates and loads `--steps <FILE.JSONL>` strictly before creating any temporary directory.
pub fn load_steps_jsonl(raw_path: &Path) -> Result<Vec<Json>, String> {
    let norm = validate_regular_input_file(raw_path, "--steps", MAX_STEPS_INPUT_BYTES)?;
    let file = open_regular_no_follow(&norm, "--steps")?;
    let mut bytes = Vec::new();
    file.take(MAX_STEPS_INPUT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!("cannot read --steps '{}': {e}", norm.display()),
            )
        })?;
    if bytes.len() as u64 > MAX_STEPS_INPUT_BYTES {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "--steps '{}' exceeds maximum size ({MAX_STEPS_INPUT_BYTES} bytes)",
                norm.display()
            ),
        ));
    }
    parse_steps_jsonl_bytes(&bytes, &format!("'{}'", norm.display()))
}

/// Normalizes a step JSON object for `POST /v2/commands/submit-and-wait-for-transaction`.
///
/// [CANTON-NOTE: SEMANTICS] Accepts both wrapped `{"commands": { "commands": [...], ... }}`
/// (`SubmitAndWaitForTransactionRequest`) and flat `{"commands": [...], "actAs": [...]}`
/// (`JsCommands`, matching `--commands` payloads) so users can share step fixtures naturally.
pub fn normalize_step_submit_body(step: &Json) -> Json {
    if step.get("commands").is_some_and(Json::is_array) {
        json!({ "commands": step })
    } else {
        step.clone()
    }
}

/// Submits each step in `steps` sequentially via `POST /v2/commands/submit-and-wait-for-transaction`
/// against the ephemeral fork (`F-A4`, `F-04`), checking `check_abort` before every step.
pub fn submit_steps_sequentially(
    ep: &EndpointTarget,
    token: Option<&str>,
    steps: &[Json],
    check_abort: impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    for (idx, step) in steps.iter().enumerate() {
        check_abort()?;
        let step_no = idx + 1;
        let body = normalize_step_submit_body(step);
        let (status, resp) = json_http::call_json_with_token(
            &ep.host,
            ep.port,
            "POST",
            "/v2/commands/submit-and-wait-for-transaction",
            Some(&body),
            token,
        )
        .map_err(|e| {
            if let Err(sig_err) = check_abort() {
                return sig_err;
            }
            ensure_exit_code(
                format!(
                    "step {step_no}/{} POST {}/v2/commands/submit-and-wait-for-transaction failed: {e}",
                    steps.len(),
                    ep.base_url
                ),
                EXIT_INTERNAL,
                token,
            )
        })?;
        check_abort()?;
        if status != 200 {
            let cause = scrub_and_truncate(&json_http::error_cause(&resp), token);
            let exit_code = if status == 400 {
                EXIT_PREFLIGHT
            } else {
                EXIT_INTERNAL
            };
            return Err(ensure_exit_code(
                format!(
                    "step {step_no}/{} submission failed (HTTP {status}): {cause}",
                    steps.len()
                ),
                exit_code,
                token,
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    use serde_json::json;

    use super::{
        load_steps_jsonl, normalize_step_submit_body, parse_steps_jsonl_bytes,
        sha256_regular_file_strict, validate_regular_input_file, MAX_SNAPSHOT_FILE_BYTES,
    };
    use crate::commands::exit_code::{decode_exit, EXIT_PREFLIGHT};

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crs-simfork-steps-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn parse_steps_jsonl_accepts_objects_and_rejects_bad_lines() {
        let ok = parse_steps_jsonl_bytes(
            b"\n{\"commands\":[]}\n  \n{\"commands\":{\"commands\":[]}}\n",
            "steps.jsonl",
        )
        .expect("valid jsonl");
        assert_eq!(ok.len(), 2);

        for bad in [
            b"{\"ok\":true}\n[1,2,3]\n".as_slice(),
            b"{\"ok\":true}\nnot-json\n",
            b"\"scalar\"\n",
            b"123\n",
        ] {
            let err = parse_steps_jsonl_bytes(bad, "bad.jsonl").expect_err("must reject");
            let (code, _) = decode_exit(&err);
            assert_eq!(code, EXIT_PREFLIGHT);
        }
    }

    #[test]
    fn normalize_step_wraps_flat_commands_and_preserves_wrapped() {
        let flat = json!({ "commands": [{ "CreateCommand": {} }], "actAs": ["alice"] });
        let wrapped = normalize_step_submit_body(&flat);
        assert_eq!(wrapped["commands"]["actAs"], json!(["alice"]));

        let already = json!({ "commands": { "commands": [], "actAs": ["alice"] } });
        assert_eq!(normalize_step_submit_body(&already), already);
    }

    #[test]
    fn validate_regular_file_rejects_missing_dir_and_symlinks() {
        let dir = temp_dir("symlinks");
        let real_file = dir.join("snap.tar");
        fs::write(&real_file, b"payload").expect("write");

        let (norm, digest) =
            sha256_regular_file_strict(&real_file, "--from-snapshot", MAX_SNAPSHOT_FILE_BYTES)
                .expect("valid file");
        assert_eq!(norm, real_file);
        assert_eq!(digest.len(), 64);

        // Missing file -> EXIT_PREFLIGHT
        let err = validate_regular_input_file(
            &dir.join("missing.tar"),
            "--from-snapshot",
            MAX_SNAPSHOT_FILE_BYTES,
        )
        .expect_err("missing");
        assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT);

        // Directory -> EXIT_PREFLIGHT
        let err = validate_regular_input_file(&dir, "--from-snapshot", MAX_SNAPSHOT_FILE_BYTES)
            .expect_err("dir");
        assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT);

        #[cfg(unix)]
        {
            let sym_file = dir.join("sym.tar");
            symlink(&real_file, &sym_file).expect("symlink file");
            for suffix in ["", "/", "/."] {
                let cand = PathBuf::from(format!("{}{suffix}", sym_file.display()));
                let err =
                    validate_regular_input_file(&cand, "--from-snapshot", MAX_SNAPSHOT_FILE_BYTES)
                        .expect_err("symlink");
                assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT);
            }

            let sub = dir.join("real_sub");
            let nested = sub.join("nested");
            fs::create_dir_all(&nested).expect("nested");
            let sub_steps = sub.join("steps.jsonl");
            let nested_steps = nested.join("steps.jsonl");
            fs::write(&sub_steps, "{\"commands\":[]}\n").expect("write steps");
            fs::write(&nested_steps, "{\"commands\":[]}\n").expect("write nested steps");
            let sym_sub = dir.join("sym_sub");
            symlink(&sub, &sym_sub).expect("symlink dir");
            let err = load_steps_jsonl(&sym_sub.join("steps.jsonl")).expect_err("symlink parent");
            assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT);
            let err_anc = load_steps_jsonl(&sym_sub.join("nested").join("steps.jsonl"))
                .expect_err("symlink ancestor");
            assert_eq!(decode_exit(&err_anc).0, EXIT_PREFLIGHT);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
