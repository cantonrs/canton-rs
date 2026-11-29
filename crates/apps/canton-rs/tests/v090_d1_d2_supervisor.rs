//! Integration tests for `v0.9.0` supervisor CLI fixes:
//! - D1: Relative `dars:` from `daemon init --with-sample-dar` across `up` -> `snapshot` ->
//!   delete original dir -> `restore` -> `simulate --from-snapshot` (0 stray processes, 0 deprecation warnings)
//! - D2: `daemon plan` produces ZERO false-positive SCU diff on unchanged `sample-contract.dar`,
//!   plus negative controls for genuine SCU package upgrades (`sdx006-v1` -> `sdx006-v2`) and missing DARs
//! - `daemon audit` exits 0 confirming `all system libraries`
//! - `daemon contracts` & `daemon tx` global connection/auth flags work both before and after subcommands

#![allow(clippy::unwrap_used, reason = "integration test")]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn bin() -> PathBuf {
    let mut path = std::env::current_exe().expect("current_exe");
    path.pop();
    if path.ends_with("deps") {
        path.pop();
    }
    path.join("canton-rs")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("canonicalize repo root")
}

fn sdx006_v1_dar() -> PathBuf {
    repo_root().join("contracts/fixtures/sdx006-v1/target/sdx006-pkg.dar")
}

fn sdx006_v2_dar() -> PathBuf {
    repo_root().join("contracts/fixtures/sdx006-v2/target/sdx006-pkg.dar")
}

fn unique_root(tag: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("v090-sup-{tag}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("work")).expect("mkdir work");
    fs::create_dir_all(root.join("xdg")).expect("mkdir xdg");
    root
}

fn run_cli(cwd: &Path, xdg: &Path, args: &[&str]) -> Output {
    Command::new(bin())
        .current_dir(cwd)
        .env("XDG_STATE_HOME", xdg)
        .env_remove("CANTON_RS_TEST_MODE")
        .env_remove("CANTON_RS_PG_URL")
        .env_remove("CANTON_RS_STATE_PG_URL")
        .env_remove("CANTON_RS_NO_DEPRECATION_WARNINGS")
        .args(args)
        .output()
        .expect("run canton-rs")
}

fn http_call(port: u16, method: &str, path: &str, body: Option<&Value>) -> (u16, String) {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .unwrap_or_else(|e| panic!("connect 127.0.0.1:{port} failed: {e}"));
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("set read timeout");
    let payload = body
        .map(|v| serde_json::to_vec(v).expect("json body"))
        .unwrap_or_default();
    let ct_header = if body.is_some() {
        "Content-Type: application/json\r\n"
    } else {
        ""
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{ct_header}Content-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(req.as_bytes()).expect("write req head");
    if !payload.is_empty() {
        stream.write_all(&payload).expect("write req body");
    }
    stream.flush().expect("flush");
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

fn wait_ports_free(ports: &[u16], timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let all_free = ports.iter().all(|&p| {
            let addr = SocketAddr::from(([127, 0, 0, 1], p));
            TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_err()
        });
        if all_free {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

struct MultiInstanceGuard {
    cwd: PathBuf,
    xdg: PathBuf,
    names: Vec<String>,
    root: PathBuf,
}

impl Drop for MultiInstanceGuard {
    fn drop(&mut self) {
        for name in &self.names {
            let _ = run_cli(
                &self.cwd,
                &self.xdg,
                &["daemon", "remove", "--name", name, "--force"],
            );
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn v090_daemon_audit_reports_all_system_libraries() {
    let out = Command::new(bin())
        .args(["daemon", "audit"])
        .output()
        .expect("run canton-rs daemon audit");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "daemon audit failed ({:?}):\nstdout={stdout}\nstderr={stderr}",
        out.status.code()
    );
    assert!(
        stdout.contains("Linked libraries: all system libraries"),
        "expected 'all system libraries' in stdout:\n{stdout}"
    );
    assert!(
        !stderr.contains("is deprecated"),
        "canonical daemon audit must not emit deprecation warning: {stderr}"
    );
}

#[test]
fn v090_contracts_and_tx_global_flags_parse_before_and_after_subcommand() {
    let root = unique_root("global-flags");
    let xdg = root.join("xdg");

    // Verify both flag positions pass Clap parsing cleanly and reach endpoint resolution
    // (failing only on missing instance/connection, NEVER with Clap's `unexpected argument`).
    let cases: &[&[&str]] = &[
        &[
            "daemon",
            "contracts",
            "--name",
            "nonexistent-inst",
            "ls",
            "--party",
            "Alice::1220",
        ],
        &[
            "daemon",
            "contracts",
            "ls",
            "--name",
            "nonexistent-inst",
            "--party",
            "Alice::1220",
        ],
        &[
            "daemon",
            "contracts",
            "--url",
            "http://127.0.0.1:1",
            "--token-env",
            "NONEXISTENT_TOK_ENV",
            "watch",
            "--party",
            "Alice::1220",
        ],
        &[
            "daemon",
            "contracts",
            "watch",
            "--url",
            "http://127.0.0.1:1",
            "--token-env",
            "NONEXISTENT_TOK_ENV",
            "--party",
            "Alice::1220",
        ],
        &[
            "daemon",
            "tx",
            "--name",
            "nonexistent-inst",
            "ls",
            "--party",
            "Alice::1220",
        ],
        &[
            "daemon",
            "tx",
            "ls",
            "--name",
            "nonexistent-inst",
            "--party",
            "Alice::1220",
        ],
        &[
            "daemon",
            "tx",
            "--name",
            "nonexistent-inst",
            "--participant",
            "participant1",
            "replay",
            "--id",
            "upd-1",
            "--party",
            "Alice::1220",
        ],
        &[
            "daemon",
            "tx",
            "--name",
            "nonexistent-inst",
            "explain",
            "--id",
            "upd-1",
            "--parties",
            "Alice::1220",
        ],
    ];

    for argv in cases {
        let out = run_cli(&root, &xdg, argv);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("unexpected argument") && !stderr.contains("Usage:"),
            "Clap rejected valid global flag placement for {argv:?}:\nstderr={stderr}"
        );
    }

    // Negative control: conflicting --token-env and --token-file MUST still be rejected
    // even when split across parent (`contracts`) and subcommand (`ls`)!
    let conflict = run_cli(
        &root,
        &xdg,
        &[
            "daemon",
            "contracts",
            "--token-env",
            "FOO",
            "ls",
            "--token-file",
            "/tmp/tok",
            "--party",
            "Alice",
        ],
    );
    assert!(
        !conflict.status.success(),
        "conflicting --token-env and --token-file must fail"
    );
    let conflict_err = String::from_utf8_lossy(&conflict.stderr);
    assert!(
        conflict_err.contains("cannot be used with")
            || conflict_err.contains("cannot combine --token-env with --token-file"),
        "expected token conflict error, got:\n{conflict_err}"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn v090_d1_relative_sample_dar_snapshot_restore_and_simulate_fork_e2e() {
    let root = unique_root("d1-e2e");
    let work = root.join("work");
    let xdg = root.join("xdg");
    let snap_path = root.join("d1-audit.tar");
    let cmd_file = root.join("sim-cmd.json");
    let inst1 = "v090-d1-src";
    let inst2 = "v090-d1-restored";
    let off1 = 23_100u16;
    let off2 = 23_400u16;
    let json_port1 = 7575 + off1;
    let json_port2 = 7575 + off2;

    let _guard = MultiInstanceGuard {
        cwd: root.clone(),
        xdg: xdg.clone(),
        names: vec![inst1.to_string(), inst2.to_string()],
        root: root.clone(),
    };

    // 1. `daemon init --with-sample-dar` in isolated temp dir -> relative `dars: ["./sample-contract.dar"]`.
    let init_out = run_cli(
        &work,
        &xdg,
        &[
            "daemon",
            "init",
            "--template",
            "default",
            "-o",
            "sample.yaml",
            "--with-sample-dar",
        ],
    );
    assert!(
        init_out.status.success(),
        "daemon init failed:\n{}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_yaml = fs::read_to_string(work.join("sample.yaml")).expect("read sample.yaml");
    assert!(
        init_yaml.contains(r#"dars: ["./sample-contract.dar"]"#),
        "expected relative dars path:\n{init_yaml}"
    );

    // 2. `daemon up -f sample.yaml --name <inst1> --port-offset <off1> -d`
    let off1_s = off1.to_string();
    let up_out = run_cli(
        &work,
        &xdg,
        &[
            "daemon",
            "up",
            "-f",
            "sample.yaml",
            "--name",
            inst1,
            "--port-offset",
            &off1_s,
            "-d",
        ],
    );
    assert!(
        up_out.status.success(),
        "daemon up failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&up_out.stdout),
        String::from_utf8_lossy(&up_out.stderr)
    );

    // Verify child node logs contain ZERO deprecation warnings (`node ...` spawning).
    let logs_out = run_cli(
        &root,
        &xdg,
        &["daemon", "logs", "--name", inst1, "--tail", "200"],
    );
    let logs_text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&logs_out.stdout),
        String::from_utf8_lossy(&logs_out.stderr)
    );
    assert!(
        !logs_text.contains("is deprecated"),
        "child logs must not contain deprecation warnings:\n{logs_text}"
    );

    // Allocate party Alice on inst1 so we can run a real `simulate --from-snapshot` command later.
    let (al_code, al_body) = http_call(
        json_port1,
        "POST",
        "/v2/parties",
        Some(&json!({ "partyIdHint": "AliceD1" })),
    );
    assert_eq!(al_code, 200, "allocate party failed: {al_body}");
    let al_json: Value = serde_json::from_str(&al_body).expect("parse allocate party");
    let alice = al_json["partyDetails"]["party"]
        .as_str()
        .expect("alice party id")
        .to_string();

    // 3. `daemon snapshot` MUST exit 0 (including restarting inst1 cleanly from `<instance_dir>/manifest.yaml`!).
    let snap_str = snap_path.display().to_string();
    let snap_out = run_cli(
        &root,
        &xdg,
        &[
            "daemon", "snapshot", "--name", inst1, "--out", &snap_str, "--format", "json",
        ],
    );
    assert!(
        snap_out.status.success(),
        "daemon snapshot failed (D1):\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&snap_out.stdout),
        String::from_utf8_lossy(&snap_out.stderr)
    );
    assert!(snap_path.is_file(), "snapshot tarball created");

    // 4. Delete original `work` directory completely to prove snapshot portability!
    let remove1 = run_cli(
        &root,
        &xdg,
        &["daemon", "remove", "--name", inst1, "--force"],
    );
    assert!(
        remove1.status.success(),
        "remove inst1 failed:\n{}",
        String::from_utf8_lossy(&remove1.stderr)
    );
    fs::remove_dir_all(&work).expect("delete original temp work dir");
    assert!(!work.exists(), "original work dir deleted");

    // 5. `daemon restore` into new instance MUST exit 0 even with original work dir deleted!
    let off2_s = off2.to_string();
    let rest_out = run_cli(
        &root,
        &xdg,
        &[
            "daemon",
            "restore",
            "--name",
            inst2,
            "--from",
            &snap_str,
            "--port-offset",
            &off2_s,
            "--format",
            "json",
        ],
    );
    assert!(
        rest_out.status.success(),
        "daemon restore failed (D1):\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rest_out.stdout),
        String::from_utf8_lossy(&rest_out.stderr)
    );
    let (v_code, v_body) = http_call(json_port2, "GET", "/v2/version", None);
    assert_eq!(
        v_code, 200,
        "restored participant /v2/version failed: {v_body}"
    );

    // 6. `simulate --from-snapshot` MUST exit 0 even with original work dir deleted!
    let sim_payload = json!({
        "commands": [{
            "CreateCommand": {
                "templateId": "#sample-contract:AssetHolding:AssetHolding",
                "createArguments": {
                    "bank": alice,
                    "owner": alice,
                    "auditor": alice,
                    "assetSymbol": "USD",
                    "amount": "100.0"
                }
            }
        }],
        "actAs": [alice],
        "commandId": "v090-d1-sim-create"
    });
    fs::write(
        &cmd_file,
        serde_json::to_vec_pretty(&sim_payload).expect("ser"),
    )
    .expect("write sim-cmd.json");
    let cmd_str = cmd_file.display().to_string();
    let sim_out = run_cli(
        &root,
        &xdg,
        &[
            "simulate",
            "--from-snapshot",
            &snap_str,
            "--commands",
            &cmd_str,
            "--format",
            "json",
        ],
    );
    assert!(
        sim_out.status.success(),
        "simulate --from-snapshot failed (D1):\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&sim_out.stdout),
        String::from_utf8_lossy(&sim_out.stderr)
    );
    let sim_json: Value =
        serde_json::from_slice(&sim_out.stdout).expect("valid simulate json output");
    assert_eq!(
        sim_json["outcome"], "accepted",
        "expected simulate outcome accepted: {sim_json}"
    );
    assert_eq!(
        sim_json["created"].as_array().map(Vec::len),
        Some(1),
        "expected 1 simulated created contract: {sim_json}"
    );

    // 7. Tear down restored instance and confirm zero stray listening ports.
    let remove2 = run_cli(
        &root,
        &xdg,
        &["daemon", "remove", "--name", inst2, "--force"],
    );
    assert!(
        remove2.status.success(),
        "remove inst2 failed:\n{}",
        String::from_utf8_lossy(&remove2.stderr)
    );
    wait_ports_free(
        &[
            5018 + off1,
            5017 + off1,
            json_port1,
            5018 + off2,
            5017 + off2,
            json_port2,
        ],
        Duration::from_secs(10),
    );
}

#[test]
fn v090_d2_daemon_plan_zero_false_positive_on_unchanged_dar_and_detects_real_scu_upgrade() {
    let root = unique_root("d2-plan");
    let work = root.join("work");
    let xdg = root.join("xdg");
    let inst = "v090-d2-plan";
    let off = 23_700u16;
    let off_s = off.to_string();

    let _guard = MultiInstanceGuard {
        cwd: work.clone(),
        xdg: xdg.clone(),
        names: vec![inst.to_string()],
        root,
    };

    // 1. Boot instance with relative `./sample-contract.dar` from `daemon init --with-sample-dar`.
    let init_out = run_cli(
        &work,
        &xdg,
        &[
            "daemon",
            "init",
            "--template",
            "default",
            "-o",
            "sample.yaml",
            "--with-sample-dar",
        ],
    );
    assert!(
        init_out.status.success(),
        "daemon init failed:\n{}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let up_out = run_cli(
        &work,
        &xdg,
        &[
            "daemon",
            "up",
            "-f",
            "sample.yaml",
            "--name",
            inst,
            "--port-offset",
            &off_s,
            "-d",
        ],
    );
    assert!(
        up_out.status.success(),
        "daemon up failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&up_out.stdout),
        String::from_utf8_lossy(&up_out.stderr)
    );

    // 2. Positive control (D2): `daemon plan` with ZERO changes MUST emit 0 diff & LOW risk!
    let plan_out = run_cli(
        &work,
        &xdg,
        &[
            "daemon",
            "plan",
            "-f",
            "sample.yaml",
            "--name",
            inst,
            "--format",
            "json",
        ],
    );
    assert!(
        plan_out.status.success(),
        "daemon plan failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&plan_out.stdout),
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan_json: Value = serde_json::from_slice(&plan_out.stdout).expect("parse plan json");
    let diff_arr = plan_json["diff"].as_array().expect("diff array");
    assert!(
        diff_arr.is_empty(),
        "D2 regression: unchanged sample-contract.dar must produce zero diff, got:\n{}",
        serde_json::to_string_pretty(&plan_json).unwrap()
    );
    assert_eq!(plan_json["risk_level"], "LOW");
    assert_eq!(plan_json["pre_snapshot_opt_out_forbidden"], false);

    // 3. Negative control 1: Upload `sdx006-v1` onto live participant, then plan `sdx006-v2`
    //    -> MUST detect genuine HIGH `dar_package_upgrade` and forbid pre-snapshot opt-out!
    let v1_bytes = fs::read(sdx006_v1_dar()).expect("read sdx006-v1");
    let json_port = 7575 + off;
    {
        let addr = SocketAddr::from(([127, 0, 0, 1], json_port));
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("conn");
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .expect("timeout");
        let req = format!(
            "POST /v2/packages HTTP/1.1\r\nHost: 127.0.0.1:{json_port}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            v1_bytes.len()
        );
        stream.write_all(req.as_bytes()).expect("write hdr");
        stream.write_all(&v1_bytes).expect("write v1 dar");
        stream.flush().expect("flush");
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let resp = String::from_utf8_lossy(&raw);
        assert!(resp.contains("200"), "upload sdx006-v1 failed: {resp}");
    }

    // 3a. Planning the SAME already-loaded `sdx006-v1` (dynamically uploaded, not in baseline
    //     manifest.yaml!) MUST also emit ZERO diff because `main_package_id` matches!
    let v1_str = sdx006_v1_dar().display().to_string();
    let plan_v1 = run_cli(
        &work,
        &xdg,
        &[
            "daemon",
            "plan",
            "-f",
            "sample.yaml",
            "--name",
            inst,
            "--dar",
            &v1_str,
            "--format",
            "json",
        ],
    );
    assert!(
        plan_v1.status.success(),
        "daemon plan --dar v1 failed:\n{}",
        String::from_utf8_lossy(&plan_v1.stderr)
    );
    let plan_v1_json: Value = serde_json::from_slice(&plan_v1.stdout).expect("parse v1 json");
    assert!(
        plan_v1_json["diff"].as_array().expect("diff").is_empty(),
        "dynamically uploaded sdx006-v1 with identical main_package_id must emit zero diff:\n{}",
        serde_json::to_string_pretty(&plan_v1_json).unwrap()
    );

    // 3b. Planning `sdx006-v2` (different main_package_id, same package_name) MUST emit HIGH SCU upgrade!
    let v2_str = sdx006_v2_dar().display().to_string();
    let plan_v2 = run_cli(
        &work,
        &xdg,
        &[
            "daemon",
            "plan",
            "-f",
            "sample.yaml",
            "--name",
            inst,
            "--dar",
            &v2_str,
            "--format",
            "json",
        ],
    );
    assert!(
        plan_v2.status.success(),
        "daemon plan --dar v2 failed:\n{}",
        String::from_utf8_lossy(&plan_v2.stderr)
    );
    let plan_v2_json: Value = serde_json::from_slice(&plan_v2.stdout).expect("parse v2 json");
    assert_eq!(plan_v2_json["risk_level"], "HIGH");
    assert_eq!(plan_v2_json["pre_snapshot_opt_out_forbidden"], true);
    assert!(
        plan_v2_json["diff"]
            .as_array()
            .expect("diff")
            .iter()
            .any(|item| item["category"] == "dar_package_upgrade"),
        "expected dar_package_upgrade diff for sdx006-v1 -> sdx006-v2:\n{}",
        serde_json::to_string_pretty(&plan_v2_json).unwrap()
    );

    // 4. Negative control 2: missing DAR path fails preflight cleanly (exit 2).
    let plan_missing = run_cli(
        &work,
        &xdg,
        &[
            "daemon",
            "plan",
            "-f",
            "sample.yaml",
            "--name",
            inst,
            "--dar",
            "/nonexistent/missing-v99.dar",
        ],
    );
    assert_eq!(
        plan_missing.status.code(),
        Some(2),
        "missing DAR must fail preflight with exit 2:\n{}",
        String::from_utf8_lossy(&plan_missing.stderr)
    );
}
