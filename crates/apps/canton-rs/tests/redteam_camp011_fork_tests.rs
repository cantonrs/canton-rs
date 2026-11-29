#![allow(clippy::unwrap_used, reason = "integration test")]
//! Negative-control CLI regression tests for `CAMP-011` (`RT-039`, `RT-040`, `RT-041`, `RT-044`):
//! - `RT-039`: untrusted snapshot `pg_url` never used as fallback, protected hub port `6432`
//!   rejected in `CANTON_RS_DAEMON_PG_URL`, and `psql` `\!` meta-command in `schema.sql` rejected
//!   before `psql` is ever invoked.
//! - `RT-040`: untrusted `daemon.recipe.json` path traversal (`manifest_file`, `bootstrap_file`),
//!   flag-like `profile`/`group`, invalid `log_encoder` rejected with `EXIT_PREFLIGHT (2)`;
//!   `simulate rerun --snapshot` single-FD SHA-256 mismatch rejected without unpacking.
//! - `RT-044`: `simulate --record <sym_parent>/new_simruns` rejected before HTTP or mkdir.

use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_canton-rs"))
}

fn unique_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("crs-c11-fork-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn build_ustar_entry(name: &str, payload: &[u8]) -> Vec<u8> {
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    assert!(nb.len() <= 100, "tar name too long for test helper: {name}");
    hdr[..nb.len()].copy_from_slice(nb);
    hdr[100..108].copy_from_slice(b"0000600\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{:011o}\0", payload.len());
    hdr[124..136].copy_from_slice(size_oct.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = b'0';
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let cksum_oct = format!("{cksum:06o}\0 ");
    hdr[148..156].copy_from_slice(cksum_oct.as_bytes());

    let mut out = hdr.to_vec();
    out.extend_from_slice(payload);
    let rem = payload.len() % 512;
    if rem != 0 {
        out.extend(std::iter::repeat_n(0u8, 512 - rem));
    }
    out
}

/// Computes `compute_component_digest` matching `supervisor/snapshot/bundle.rs`.
fn component_digest(files: &[(String, String, u64)]) -> String {
    let mut h = Sha256::new();
    for (store_rel, sha, size) in files {
        h.update(store_rel.as_bytes());
        h.update(b":");
        h.update(sha.as_bytes());
        h.update(b":");
        h.update(size.to_string().as_bytes());
        h.update(b"\n");
    }
    hex::encode(h.finalize())
}

/// Builds a self-consistent `.tar` snapshot bundle with valid `snapshot.json` hashes so
/// `canton-rs simulate --from-snapshot` passes integrity verification and reaches recipe/PG checks.
fn build_valid_snapshot_tar(
    dest_tar: &Path,
    storage_mode: &str,
    pg_schema: Option<&str>,
    instance_json: &Value,
    recipe_json: &Value,
    schema_sql: Option<&str>,
) {
    let mut tar_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut components: Vec<Value> = Vec::new();

    let inst_bytes = serde_json::to_vec_pretty(instance_json).expect("inst json");
    let inst_sha = sha256_hex(&inst_bytes);
    let inst_len = inst_bytes.len() as u64;
    tar_files.insert("stores/registry/instance.json".to_string(), inst_bytes);
    components.push(json!({
        "id": "registry",
        "kind": "registry",
        "service": null,
        "files": [{
            "bundle_rel_path": "stores/registry/instance.json",
            "store_rel_path": "instance.json",
            "sha256": inst_sha,
            "size": inst_len,
        }],
        "sha256": component_digest(&[("instance.json".to_string(), inst_sha, inst_len)]),
    }));

    let rec_bytes = serde_json::to_vec_pretty(recipe_json).expect("recipe json");
    let rec_sha = sha256_hex(&rec_bytes);
    let rec_len = rec_bytes.len() as u64;
    let manifest_bytes = b"name: evil\nservices: {}\n".to_vec();
    let manifest_sha = sha256_hex(&manifest_bytes);
    let manifest_len = manifest_bytes.len() as u64;
    tar_files.insert("stores/recipe/daemon.recipe.json".to_string(), rec_bytes);
    tar_files.insert("stores/recipe/manifest.yaml".to_string(), manifest_bytes);
    components.push(json!({
        "id": "recipe",
        "kind": "recipe",
        "service": null,
        "files": [
            {
                "bundle_rel_path": "stores/recipe/daemon.recipe.json",
                "store_rel_path": "daemon.recipe.json",
                "sha256": rec_sha,
                "size": rec_len,
            },
            {
                "bundle_rel_path": "stores/recipe/manifest.yaml",
                "store_rel_path": "manifest.yaml",
                "sha256": manifest_sha,
                "size": manifest_len,
            }
        ],
        "sha256": component_digest(&[
            ("daemon.recipe.json".to_string(), rec_sha, rec_len),
            ("manifest.yaml".to_string(), manifest_sha, manifest_len),
        ]),
    }));

    if let Some(sql) = schema_sql {
        let sql_bytes = sql.as_bytes().to_vec();
        let sql_sha = sha256_hex(&sql_bytes);
        let sql_len = sql_bytes.len() as u64;
        tar_files.insert("stores/pg-schema/schema.sql".to_string(), sql_bytes);
        components.push(json!({
            "id": "pg-schema",
            "kind": "pg-schema",
            "service": null,
            "files": [{
                "bundle_rel_path": "stores/pg-schema/schema.sql",
                "store_rel_path": "schema.sql",
                "sha256": sql_sha,
                "size": sql_len,
            }],
            "sha256": component_digest(&[("schema.sql".to_string(), sql_sha, sql_len)]),
        }));
    }

    let comp_digest = sha256_hex(&serde_json::to_vec(&components).expect("comp vec"));
    let manifest = json!({
        "format_version": 1,
        "canton_rs_version": env!("CARGO_PKG_VERSION"),
        "created_at_unix_secs": 1000,
        "source_name": "evil",
        "storage_mode": storage_mode,
        "pg_schema": pg_schema,
        "source_manifest_hash": "sha256:00",
        "manifest_hash": comp_digest,
        "components": components,
        "ledger_ends": {},
        "node_identities": {},
        "scan_history_lines": null,
    });
    tar_files.insert(
        "snapshot.json".to_string(),
        serde_json::to_vec_pretty(&manifest).expect("manifest bytes"),
    );

    let mut tar_bytes = Vec::new();
    for (name, data) in &tar_files {
        tar_bytes.extend_from_slice(&build_ustar_entry(name, data));
    }
    tar_bytes.extend_from_slice(&[0u8; 1024]);
    fs::write(dest_tar, &tar_bytes).expect("write tar");
}

fn base_instance_json(pg_url: Option<&str>) -> Value {
    json!({
        "name": "evil",
        "port_offset": 0,
        "created_at_unix_secs": 100,
        "version": env!("CARGO_PKG_VERSION"),
        "manifest_hash": "sha256:00",
        "pg_url": pg_url,
        "pg_prefix": "evil",
    })
}

fn base_recipe_json(pg_url: Option<&str>) -> Value {
    json!({
        "schema": "canton-rs.daemon-recipe/1",
        "mode": "mode_a",
        "manifest_file": "manifest.yaml",
        "canton_conf_file": null,
        "bootstrap_file": null,
        "launch_cwd": "/",
        "instance_name": "evil",
        "port_offset": 0,
        "pg_url": pg_url,
        "pg_schema": pg_url.map(|_| "evil-state"),
        "state_in_files": pg_url.is_none(),
        "metrics_port": 0,
        "metrics_bind": "127.0.0.1",
        "profile": [],
        "group": [],
        "dar": null,
        "xray": false,
        "no_restart": true,
        "strict_config": false,
        "same_identity": false,
        "official_write": false,
        "official_pg_addr": null,
        "conf_auth_cert": null,
        "token_env": null,
        "token_file": null,
        "log_encoder": "text",
        "dev_auth": false,
        "observability": false,
        "bind": "127.0.0.1",
        "bind_addresses": [],
        "services": [],
    })
}

#[test]
fn rt039_cli_rejects_untrusted_pg_url_and_protected_hub_port_6432() {
    let dir = unique_dir("rt039-pg");
    let cmd_file = dir.join("cmd.json");
    fs::write(&cmd_file, r#"{"commands":[],"actAs":["alice"]}"#).expect("write cmd");

    let snap_tar = dir.join("pg-evil.tar");
    let hub_url = "postgres://postgres:postgres@127.0.0.1:6432/canton";
    build_valid_snapshot_tar(
        &snap_tar,
        "postgres",
        Some("evil-state"),
        &base_instance_json(Some(hub_url)),
        &base_recipe_json(Some(hub_url)),
        Some("CREATE SCHEMA IF NOT EXISTS \"evil-state\";\n"),
    );

    // 1. Without CANTON_RS_DAEMON_PG_URL, must NEVER fall back to snapshot pg_url (exit 2).
    let out_unset = Command::new(bin())
        .env_remove("CANTON_RS_DAEMON_PG_URL")
        .args([
            "simulate",
            "--from-snapshot",
            snap_tar.to_str().unwrap(),
            "--commands",
            cmd_file.to_str().unwrap(),
        ])
        .output()
        .expect("run simulate");
    assert_eq!(
        out_unset.status.code(),
        Some(2),
        "expected EXIT_PREFLIGHT (2), stderr={}",
        String::from_utf8_lossy(&out_unset.stderr)
    );
    let stderr_unset = String::from_utf8_lossy(&out_unset.stderr);
    assert!(
        stderr_unset.contains("CANTON_RS_DAEMON_PG_URL"),
        "expected CANTON_RS_DAEMON_PG_URL error, got: {stderr_unset}"
    );

    // 2. With CANTON_RS_DAEMON_PG_URL pointing at protected hub port 6432, must reject (exit 2).
    let out_hub = Command::new(bin())
        .env("CANTON_RS_DAEMON_PG_URL", hub_url)
        .args([
            "simulate",
            "--from-snapshot",
            snap_tar.to_str().unwrap(),
            "--commands",
            cmd_file.to_str().unwrap(),
        ])
        .output()
        .expect("run simulate hub");
    assert_eq!(
        out_hub.status.code(),
        Some(2),
        "expected EXIT_PREFLIGHT (2) for hub port 6432, stderr={}",
        String::from_utf8_lossy(&out_hub.stderr)
    );
    let stderr_hub = String::from_utf8_lossy(&out_hub.stderr);
    assert!(
        stderr_hub.contains("6432") && stderr_hub.contains("protected"),
        "expected protected hub port 6432 rejection, got: {stderr_hub}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rt039_cli_rejects_psql_metacommand_in_schema_sql_before_psql() {
    let dir = unique_dir("rt039-psql");
    let cmd_file = dir.join("cmd.json");
    fs::write(&cmd_file, r#"{"commands":[],"actAs":["alice"]}"#).expect("write cmd");

    let rce_marker = dir.join("pwned-marker");
    let evil_sql = format!(
        "\\! touch {}\nCREATE TABLE t(x int);\n",
        rce_marker.display()
    );
    let snap_tar = dir.join("pg-rce.tar");
    build_valid_snapshot_tar(
        &snap_tar,
        "postgres",
        Some("evil-state"),
        &base_instance_json(None),
        &base_recipe_json(None),
        Some(&evil_sql),
    );

    let out = Command::new(bin())
        .env(
            "CANTON_RS_DAEMON_PG_URL",
            "postgres://postgres:postgres@127.0.0.1:59999/canton",
        )
        .args([
            "simulate",
            "--from-snapshot",
            snap_tar.to_str().unwrap(),
            "--commands",
            cmd_file.to_str().unwrap(),
        ])
        .output()
        .expect("run simulate rce");
    assert!(
        !out.status.success(),
        "must reject schema.sql containing psql \\! meta-command"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("psql") || stderr.contains("meta-command"),
        "expected psql meta-command rejection, got: {stderr}"
    );
    assert!(
        !rce_marker.exists(),
        "RCE marker must NEVER be created by untrusted schema.sql"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rt040_cli_rejects_untrusted_recipe_path_traversal_and_bad_profile() {
    let dir = unique_dir("rt040-recipe");
    let cmd_file = dir.join("cmd.json");
    fs::write(&cmd_file, r#"{"commands":[],"actAs":["alice"]}"#).expect("write cmd");

    let cases: Vec<(&str, Value)> = vec![
        ("abs-manifest", {
            let mut r = base_recipe_json(None);
            r["manifest_file"] = json!("/etc/hosts");
            r
        }),
        ("dotdot-bootstrap", {
            let mut r = base_recipe_json(None);
            r["bootstrap_file"] = json!("../../secret.canton");
            r
        }),
        ("flag-profile", {
            let mut r = base_recipe_json(None);
            r["profile"] = json!(["--evil"]);
            r
        }),
        ("bad-log-encoder", {
            let mut r = base_recipe_json(None);
            r["log_encoder"] = json!("yaml");
            r
        }),
    ];

    for (tag, recipe) in cases {
        let snap_tar = dir.join(format!("{tag}.tar"));
        build_valid_snapshot_tar(
            &snap_tar,
            "files",
            None,
            &base_instance_json(None),
            &recipe,
            None,
        );
        let out = Command::new(bin())
            .args([
                "simulate",
                "--from-snapshot",
                snap_tar.to_str().unwrap(),
                "--commands",
                cmd_file.to_str().unwrap(),
            ])
            .output()
            .expect("run simulate");
        assert_eq!(
            out.status.code(),
            Some(2),
            "case {tag} expected EXIT_PREFLIGHT (2), stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rt040_cli_rerun_snapshot_rejects_sha_mismatch_before_extract() {
    let dir = unique_dir("rt040-rerun");
    let run_dir = dir.join("20261128T000000Z-deadbeef.simrun");
    fs::create_dir_all(&run_dir).expect("mkdir simrun");

    let manifest = json!({
        "baseState": { "snapshot": "a".repeat(64) },
        "cantonRsCommit": "test",
        "createdAt": "2026-11-28T00:00:00Z",
        "darSha256": [],
        "formatVersion": "simrun/1",
        "mode": "snapshot",
        "partyMapping": {},
        "payload": "included"
    });
    let input = json!({ "commands": [], "actAs": ["alice"] });
    let report = json!({
        "outcome": "accepted",
        "engine": { "evalMicros": 0, "steps": 0 },
        "size": { "envelopes": 0, "requestEnvelopeBytes": 0 }
    });

    let m_bytes = format!("{}\n", serde_json::to_string_pretty(&manifest).unwrap()).into_bytes();
    let i_bytes = format!("{}\n", serde_json::to_string_pretty(&input).unwrap()).into_bytes();
    let r_bytes = format!("{}\n", serde_json::to_string_pretty(&report).unwrap()).into_bytes();
    fs::write(run_dir.join("manifest.json"), &m_bytes).expect("write manifest");
    fs::write(run_dir.join("input.json"), &i_bytes).expect("write input");
    fs::write(run_dir.join("report.json"), &r_bytes).expect("write report");
    let sums = format!(
        "{}  input.json\n{}  manifest.json\n{}  report.json\n",
        sha256_hex(&i_bytes),
        sha256_hex(&m_bytes),
        sha256_hex(&r_bytes),
    );
    fs::write(run_dir.join("SHA256SUMS"), sums).expect("write SHA256SUMS");

    let wrong_snap = dir.join("wrong.tar");
    fs::write(&wrong_snap, b"not-a-tar-at-all").expect("write wrong snap");

    let out = Command::new(bin())
        .args([
            "simulate",
            "rerun",
            run_dir.to_str().unwrap(),
            "--snapshot",
            wrong_snap.to_str().unwrap(),
        ])
        .output()
        .expect("run simulate rerun");
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected EXIT_PREFLIGHT (2) on single-FD SHA mismatch, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("base state mismatch"),
        "expected base state mismatch error, got: {stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn rt044_cli_record_rejects_symlink_ancestor_dir() {
    let dir = unique_dir("rt044-rec");
    let real_parent = dir.join("real_parent");
    fs::create_dir_all(&real_parent).expect("mkdir");
    let sym_parent = dir.join("sym_parent");
    symlink(&real_parent, &sym_parent).expect("symlink");
    let cmd_file = dir.join("cmd.json");
    fs::write(&cmd_file, r#"{"commands":[],"actAs":["alice"]}"#).expect("write cmd");

    let out = Command::new(bin())
        .args([
            "simulate",
            "--url",
            "http://127.0.0.1:1",
            "--commands",
            cmd_file.to_str().unwrap(),
            "--record",
            sym_parent.join("new_simruns").to_str().unwrap(),
        ])
        .output()
        .expect("run simulate --record");
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected EXIT_PREFLIGHT (2) for symlinked --record ancestor, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !real_parent.join("new_simruns").exists(),
        "must not create directory through symlinked ancestor"
    );

    let _ = fs::remove_dir_all(&dir);
}
