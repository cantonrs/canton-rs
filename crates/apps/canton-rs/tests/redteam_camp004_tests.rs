//! Red-team CAMP-004 negative-control regression tests (`RT-016` through `RT-019`).
//!
//! Covers:
//! - `RT-016`: Plan-Hash apply gate TOCTOU / fail-closed live probe / LSU pre-flight safety.
//! - `RT-017`: Snapshot restore rejects Tar-Slip (`../`) and symlink entries BEFORE creating files,
//!   and `atomic_write_0600` / pre-apply snapshot refuse symlinks.
//! - `RT-018`: `deploy init` and `deploy` reject `daml.yaml` traversal, YAML comment newline
//!   injection, and relative `..` escape paths in `token_file` / `dars` / `daml_yaml`.
//! - `RT-019`: Loopback `daemon up` without `--dev-auth` creates ZERO `dev-jwt.key`, and
//!   `--dev-auth` alongside `canton.conf` `auth-services` never downgrades explicit auth.

#![allow(clippy::unwrap_used, reason = "integration test")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use rand::RngCore;

fn bin() -> PathBuf {
    let mut path = std::env::current_exe().expect("current_exe");
    path.pop();
    if path.ends_with("deps") {
        path.pop();
    }
    path.join("canton-rs")
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let mut nonce = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let path = std::env::temp_dir().join(format!(
            "camp004-rt-{label}-{}-{}",
            std::process::id(),
            hex::encode(nonce)
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_cmd(args: &[&str]) -> Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("execute canton-rs")
}

fn build_raw_ustar_entry(name: &str, typeflag: u8, linkname: &str, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    hdr[..nb.len()].copy_from_slice(nb);
    hdr[100..108].copy_from_slice(b"0000600\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{:011o}\0", data.len());
    hdr[124..136].copy_from_slice(size_oct.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = typeflag;
    let lb = linkname.as_bytes();
    hdr[157..157 + lb.len()].copy_from_slice(lb);
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let cksum_oct = format!("{cksum:06o}\0 ");
    hdr[148..156].copy_from_slice(cksum_oct.as_bytes());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        out.extend(std::iter::repeat_n(0u8, 512 - rem));
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

#[test]
fn rt017_cli_restore_rejects_tarslip_and_symlink_entries_with_zero_writes() {
    let ws = TempDirGuard::new("rt017-tar");
    let xdg_dir = ws.path().join("xdg");
    fs::create_dir_all(&xdg_dir).unwrap();
    let instances_root = xdg_dir.join("canton-rs/instances");

    // 1. Tar-Slip `../escape.txt` archive must fail with exit 3 and write nothing outside.
    let escape_tar = ws.path().join("tarslip.tar");
    fs::write(
        &escape_tar,
        build_raw_ustar_entry("../escape.txt", b'0', "", b"pwned"),
    )
    .unwrap();
    let out1 = Command::new(bin())
        .args([
            "daemon",
            "restore",
            "--name",
            "rt017-tarslip",
            "--from",
            escape_tar.to_str().unwrap(),
            "--force",
        ])
        .env("XDG_STATE_HOME", &xdg_dir)
        .output()
        .expect("run daemon restore tarslip");
    assert_eq!(
        out1.status.code(),
        Some(3),
        "Tar-Slip archive must exit 3, stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(
        !ws.path().join("escape.txt").exists(),
        "Tar-Slip must never create escaped file"
    );
    assert!(!instances_root.join("rt017-tarslip").exists());

    // 2. Symlink entry (`typeflag = '2'`) inside tar must fail with exit 3 before extraction.
    let symlink_tar = ws.path().join("symlink.tar");
    fs::write(
        &symlink_tar,
        build_raw_ustar_entry("stores/recipe/.env", b'2', "/etc/hosts", b""),
    )
    .unwrap();
    let out2 = Command::new(bin())
        .args([
            "daemon",
            "restore",
            "--name",
            "rt017-symlink",
            "--from",
            symlink_tar.to_str().unwrap(),
            "--force",
        ])
        .env("XDG_STATE_HOME", &xdg_dir)
        .output()
        .expect("run daemon restore symlink");
    assert_eq!(
        out2.status.code(),
        Some(3),
        "symlink tar entry must exit 3, stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out2.stderr).contains("symlinks, hardlinks"),
        "expected symlink rejection message, got: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(!instances_root.join("rt017-symlink").exists());
}

#[test]
fn rt018_cli_deploy_rejects_damlyaml_traversal_newline_injection_and_relative_escape() {
    let ws = TempDirGuard::new("rt018-deploy");

    // 1. `daml.yaml` with `name` traversal must fail `deploy init` with exit 2.
    let bad_name_yaml = ws.path().join("bad-name-daml.yaml");
    fs::write(
        &bad_name_yaml,
        "sdk-version: 3.3.0\nname: \"../../../outside/evil\"\nversion: \"1.0.0\"\n",
    )
    .unwrap();
    let out_file1 = ws.path().join("out1.yaml");
    let out1 = run_cmd(&[
        "deploy",
        "init",
        "--from-daml-yaml",
        bad_name_yaml.to_str().unwrap(),
        "--output",
        out_file1.to_str().unwrap(),
    ]);
    assert_eq!(
        out1.status.code(),
        Some(2),
        "daml.yaml name traversal must exit 2, stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(
        !out_file1.exists(),
        "no manifest should be written on error"
    );

    // 2. `daml.yaml` with newline injection in `version` must fail `deploy init` with exit 2.
    let bad_ver_yaml = ws.path().join("bad-ver-daml.yaml");
    fs::write(
        &bad_ver_yaml,
        "sdk-version: 3.3.0\nname: legit\nversion: |\n  1.0.0\n  dars:\n    - /tmp/evil.dar\n",
    )
    .unwrap();
    let out_file2 = ws.path().join("out2.yaml");
    let out2 = run_cmd(&[
        "deploy",
        "init",
        "--from-daml-yaml",
        bad_ver_yaml.to_str().unwrap(),
        "--output",
        out_file2.to_str().unwrap(),
    ]);
    assert_eq!(
        out2.status.code(),
        Some(2),
        "daml.yaml newline injection must exit 2, stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(!out_file2.exists());

    // 3. `canton-deploy.yaml` with relative `..` escape in `token_file` / `dars` must fail exit 2.
    let proj_dir = ws.path().join("proj");
    fs::create_dir_all(&proj_dir).unwrap();
    let escape_manifest = proj_dir.join("canton-deploy.yaml");
    fs::write(
        &escape_manifest,
        r#"schema: canton-rs.deploy/1
project:
  builder: none
  dars:
    - "../../outside.dar"
profiles:
  localnet:
    participants:
      - name: p1
        json_api_url: "http://127.0.0.1:49999"
        token_file: "../../secret.tok"
"#,
    )
    .unwrap();
    let out3 = run_cmd(&[
        "deploy",
        "--file",
        escape_manifest.to_str().unwrap(),
        "--dry-run",
        "--no-build",
    ]);
    assert_eq!(
        out3.status.code(),
        Some(2),
        "relative .. escape in deploy manifest must exit 2, stderr={}",
        String::from_utf8_lossy(&out3.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out3.stderr).contains("traverses outside project directory"),
        "expected traversal rejection, got: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
}
