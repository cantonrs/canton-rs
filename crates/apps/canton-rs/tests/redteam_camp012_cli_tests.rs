//! CAMP-012 Group C negative-control regression tests for CLI hardening:
//! - `RT-057` (`TLS-01`): `--sequencer-ca-cert` rejects symlinks, non-regular files (directories/FIFOs),
//!   and oversized (> 1 MiB) files without hanging or OOM.
//! - `RT-058` (`ADV-10`): `--admin-port` on non-loopback hosts (`0.0.0.0`, `::`, LAN IPs) without
//!   Admin API auth fails closed at startup; CLI auth flags propagate into `AdminApiAuth`.
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "canton-camp012-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn canton_rs_bin() -> &'static str {
    env!("CARGO_BIN_EXE_canton-rs")
}

#[test]
fn rt057_participant_run_rejects_oversized_ca_cert() {
    let dir = TempDir::new("oversized");
    let ca_path = dir.path().join("oversized-ca.pem");
    let oversized = vec![b'X'; (ledger_json_api::cli::MAX_CA_CERT_BYTES as usize) + 64];
    std::fs::write(&ca_path, &oversized).expect("write oversized file");

    let output = Command::new(canton_rs_bin())
        .args([
            "participant",
            "run",
            "--sequencer",
            "https://127.0.0.1:15501",
            "--sequencer-ca-cert",
            ca_path.to_str().unwrap(),
        ])
        .output()
        .expect("run canton-rs");

    assert!(
        !output.status.success(),
        "oversized --sequencer-ca-cert must fail closed"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("exceeds maximum allowed size"),
        "expected size-limit rejection, got stderr: {stderr}"
    );
}

#[test]
fn rt057_participant_run_rejects_directory_as_ca_cert() {
    let dir = TempDir::new("dir");

    let output = Command::new(canton_rs_bin())
        .args([
            "participant",
            "run",
            "--sequencer",
            "https://127.0.0.1:15501",
            "--sequencer-ca-cert",
            dir.path().to_str().unwrap(),
        ])
        .output()
        .expect("run canton-rs");

    assert!(
        !output.status.success(),
        "directory --sequencer-ca-cert must fail closed"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("must be a regular file"),
        "expected regular-file rejection, got stderr: {stderr}"
    );
}

#[cfg(unix)]
#[test]
fn rt057_participant_run_rejects_symlink_ca_cert() {
    let dir = TempDir::new("symlink");
    let target = dir.path().join("real-ca.pem");
    std::fs::write(
        &target,
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    )
    .expect("write pem");
    let link = dir.path().join("ca-symlink.pem");
    std::os::unix::fs::symlink(&target, &link).expect("create symlink");

    let output = Command::new(canton_rs_bin())
        .args([
            "participant",
            "run",
            "--sequencer",
            "https://127.0.0.1:15501",
            "--sequencer-ca-cert",
            link.to_str().unwrap(),
        ])
        .output()
        .expect("run canton-rs");

    assert!(
        !output.status.success(),
        "symlink --sequencer-ca-cert must fail closed"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("symlinks are not allowed"),
        "expected symlink rejection, got stderr: {stderr}"
    );
}

#[cfg(unix)]
#[test]
fn rt057_participant_run_rejects_fifo_without_hanging() {
    let dir = TempDir::new("fifo");
    let fifo = dir.path().join("ca.fifo");
    let mkfifo = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("invoke mkfifo");
    assert!(mkfifo.success(), "mkfifo must succeed");

    let output = Command::new(canton_rs_bin())
        .args([
            "participant",
            "run",
            "--sequencer",
            "https://127.0.0.1:15501",
            "--sequencer-ca-cert",
            fifo.to_str().unwrap(),
        ])
        .output()
        .expect("run canton-rs");

    assert!(
        !output.status.success(),
        "FIFO --sequencer-ca-cert must fail closed without hanging"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("must be a regular file"),
        "expected non-regular-file rejection for FIFO, got stderr: {stderr}"
    );
}

#[test]
fn rt058_participant_run_admin_port_fails_closed_on_non_loopback_without_auth() {
    for host in ["0.0.0.0", "::", "192.0.2.10"] {
        let output = Command::new(canton_rs_bin())
            .args([
                "participant",
                "run",
                "--sequencer",
                "http://127.0.0.1:15501",
                "--host",
                host,
                "--admin-port",
                "15012",
            ])
            .output()
            .expect("run canton-rs participant run");

        assert!(
            !output.status.success(),
            "participant run --host {host} --admin-port without auth must fail closed"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("refusing to expose unauthenticated Admin API"),
            "expected fail-closed Admin API error for host {host}, got stderr: {stderr}"
        );
    }
}

#[test]
fn rt058_json_api_admin_port_fails_closed_on_non_loopback_without_auth() {
    for host in ["0.0.0.0", "::", "10.0.0.7"] {
        let output = Command::new(canton_rs_bin())
            .args(["json-api", "--host", host, "--admin-port", "15012"])
            .output()
            .expect("run canton-rs json-api");

        assert!(
            !output.status.success(),
            "json-api --host {host} --admin-port without auth must fail closed"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("refusing to expose unauthenticated Admin API"),
            "expected fail-closed Admin API error for host {host}, got stderr: {stderr}"
        );
    }
}

#[test]
fn rt058_json_api_rejects_empty_admin_token() {
    let output = Command::new(canton_rs_bin())
        .args([
            "json-api",
            "--host",
            "0.0.0.0",
            "--admin-port",
            "15012",
            "--admin-token",
            "   ",
        ])
        .output()
        .expect("run canton-rs json-api");

    assert!(
        !output.status.success(),
        "empty --admin-token must be rejected"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--admin-token must not be empty"),
        "expected empty --admin-token error, got stderr: {stderr}"
    );
}
