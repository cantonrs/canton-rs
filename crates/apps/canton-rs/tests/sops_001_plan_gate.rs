//! Integration & adversarial tests for `S-OPS-001` (Terraform-style Plan-Hash Apply Gate &
//! Automatic Pre-Apply Snapshot Guard: `OPS1-01..03`, `NC-OPS1-01..05`).
//!
//! Uses isolated ephemeral port ranges (`47400+`) and temporary `XDG_STATE_HOME` directories,
//! never touching live hub ports (`3080, 3901, 6432, 6501, 6502`) or `contracts/target/sample-contract.dar`.

#![allow(clippy::unwrap_used, reason = "integration test")]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

static LIVE_TEST_LOCK: Mutex<()> = Mutex::new(());
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

const LIVE_OFFSETS: [u16; 5] = [0, 1, 2, 100, 300];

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

fn sample_dar() -> PathBuf {
    repo_root().join("contracts/target/sample-contract.dar")
}

fn confirm_dar() -> PathBuf {
    repo_root().join("contracts/fixtures/confirm/target/confirm-subview.dar")
}

fn sdx006_v1_dar() -> PathBuf {
    repo_root().join("contracts/fixtures/sdx006-v1/target/sdx006-pkg.dar")
}

fn sdx006_v2_dar() -> PathBuf {
    repo_root().join("contracts/fixtures/sdx006-v2/target/sdx006-pkg.dar")
}

fn unique_temp_dir(tag: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("sops001-{tag}-{}-{seq}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn choose_clean_base_port() -> u16 {
    for candidate in [47400u16, 48400, 49400] {
        let busy = LIVE_OFFSETS
            .iter()
            .any(|d| TcpListener::bind(("127.0.0.1", candidate + d)).is_err());
        if !busy {
            return candidate;
        }
    }
    47400
}

fn wait_ports_free(base_port: u16, within: Duration) {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        let all_free = LIVE_OFFSETS.iter().all(|d| {
            let addr: SocketAddr = format!("127.0.0.1:{}", base_port + d)
                .parse()
                .expect("valid loopback addr");
            TcpStream::connect_timeout(&addr, Duration::from_millis(40)).is_err()
        });
        if all_free {
            return;
        }
        std::thread::sleep(Duration::from_millis(80));
    }
}

fn http_call(base_url: &str, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
    let stripped = base_url.strip_prefix("http://").expect("http url");
    let (host, port_s) = stripped.rsplit_once(':').expect("host:port");
    let port: u16 = port_s.parse().expect("port");
    let addr: SocketAddr = format!("{host}:{port}").parse().expect("addr");
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let payload = body
        .map(|v| serde_json::to_vec(v).expect("json body"))
        .unwrap_or_default();
    let ctype = if body.is_some() {
        "Content-Type: application/json\r\n"
    } else {
        ""
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\n{ctype}Content-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(req.as_bytes()).expect("write header");
    if !payload.is_empty() {
        stream.write_all(&payload).expect("write body");
    }
    let _ = stream.flush();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read resp");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header split");
    let head = String::from_utf8_lossy(&raw[..split]);
    let code: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .expect("status code");
    let body_json = serde_json::from_slice(&raw[split + 4..]).unwrap_or(Value::Null);
    (code, body_json)
}

fn write_single_participant_manifest(
    dir: &Path,
    name: &str,
    base_port: u16,
    dars: &[&Path],
    extra_header: &str,
) -> PathBuf {
    fs::create_dir_all(dir).expect("mkdir manifest dir");
    let manifest_path = dir.join("canton-daemon.yaml");
    let dars_yaml = format!(
        "[{}]",
        dars.iter()
            .map(|p| format!("\"{}\"", p.display()))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let s_pub = base_port;
    let s_adm = base_port + 1;
    let m_adm = base_port + 2;
    let p1_json = base_port + 100;
    let metrics = base_port + 300;
    let yaml = format!(
        "name: {name}
synchronizer: sops001-sync
state_dir: ./canton-rs-state
metrics_port: {metrics}
{extra_header}services:
  s1:
    role: sequencer
    ports: [\"{s_pub}:public\", \"{s_adm}:metrics\"]
    restart: unless-stopped
  m1:
    role: mediator
    ports: [\"{m_adm}:admin\"]
    depends_on: [s1]
    restart: unless-stopped
  p1:
    role: participant
    ports: [\"{p1_json}:json-api\"]
    dars: {dars_yaml}
    depends_on: [s1, m1]
    restart: unless-stopped
"
    );
    fs::write(&manifest_path, yaml).expect("write manifest");
    manifest_path
}

struct LiveStackGuard {
    root: PathBuf,
    xdg: PathBuf,
    base_port: u16,
    name: String,
    backup_dir_to_unprotect: Option<PathBuf>,
}

impl LiveStackGuard {
    fn new(tag: &str, name: &str) -> Self {
        let root = unique_temp_dir(tag);
        let xdg = root.join("xdg");
        fs::create_dir_all(&xdg).expect("mkdir xdg");
        let base_port = choose_clean_base_port();
        wait_ports_free(base_port, Duration::from_secs(10));
        Self {
            root,
            xdg,
            base_port,
            name: name.to_string(),
            backup_dir_to_unprotect: None,
        }
    }

    fn state_dir(&self) -> PathBuf {
        self.xdg.join("canton-rs/instances").join(&self.name)
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(bin());
        c.env("XDG_STATE_HOME", &self.xdg)
            .args(args)
            .stdin(Stdio::null());
        c
    }

    fn run_checked(&self, args: &[&str]) -> Output {
        let out = self.cmd(args).output().expect("spawn canton-rs");
        assert!(
            out.status.success(),
            "canton-rs {:?} failed ({}):\nstdout:\n{}\nstderr:\n{}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn start(&self, manifest: &Path) -> String {
        self.run_checked(&[
            "daemon",
            "up",
            "--name",
            &self.name,
            "-f",
            manifest.to_str().expect("manifest str"),
            "--state-in-files",
            "-d",
        ]);
        self.wait_ready()
    }

    fn wait_ready(&self) -> String {
        let deadline = Instant::now() + Duration::from_secs(90);
        while Instant::now() < deadline {
            let out = self
                .cmd(&["daemon", "status", "--name", &self.name, "--format", "json"])
                .output()
                .expect("status");
            if out.status.success() {
                if let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) {
                    let eps = &v["endpoints"];
                    if ["s1.public", "s1.metrics", "m1.admin", "p1.json"]
                        .iter()
                        .all(|k| eps[k]["state"] == "up")
                    {
                        return eps["p1.json"]["url"]
                            .as_str()
                            .expect("p1.json url")
                            .to_string();
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        panic!("instance '{}' did not become ready", self.name);
    }
}

impl Drop for LiveStackGuard {
    fn drop(&mut self) {
        if let Some(ref bd) = self.backup_dir_to_unprotect {
            #[cfg(unix)]
            {
                let _ = fs::set_permissions(bd, fs::Permissions::from_mode(0o700));
            }
        }
        let _ = self
            .cmd(&[
                "daemon",
                "down",
                "--name",
                &self.name,
                "--timeout-secs",
                "10",
            ])
            .output();
        wait_ports_free(self.base_port, Duration::from_secs(10));
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn flip_first_hex_char(hash: &str) -> String {
    let mut chars: Vec<char> = hash.chars().collect();
    chars[0] = if chars[0] == 'a' { 'b' } else { 'a' };
    chars.into_iter().collect()
}

/// `OPS1-01`: 2x `daemon plan` (>=1s apart) produces bit-exact identical `plan_hash`, touches 0
/// files in `state_dir`, masks all secrets as `sha256:<digest>`, and writes `--out` with mode `0600`.
#[test]
fn ops1_01_deterministic_plan_hash_zero_side_effects_and_secret_masking() {
    let root = unique_temp_dir("ops1-01");
    let work = root.join("work");
    fs::create_dir_all(&work).expect("mkdir work");
    let state_dir = root.join("untouched-state");
    assert!(!state_dir.exists());

    let db_secret = "UltraSecretPgPass_98765!";
    let jwt_secret = "TopSecretJwtBearer_54321!";
    fs::write(
        work.join(".env"),
        format!("DB_PASS={db_secret}\nJWT_SECRET={jwt_secret}\n"),
    )
    .expect("write .env");

    let sample = sample_dar();
    let yaml = format!(
        "name: ops1-det
synchronizer: det-sync
state_dir: ./canton-rs-state
metrics_port: 47990
services:
  s1:
    role: sequencer
    ports: [\"47900:public\", \"47901:metrics\"]
  p1:
    role: participant
    ports: [\"47910:json-api\"]
    dars: [\"{}\"]
    depends_on: [s1]
    storage:
      type: postgres
      url: \"postgres://canton:${{DB_PASS}}@127.0.0.1:5432/canton\"
    env:
      MY_API_TOKEN: \"${{JWT_SECRET}}\"
",
        sample.display()
    );
    let manifest = work.join("canton-daemon.yaml");
    fs::write(&manifest, yaml).expect("write manifest");

    let plan1_path = root.join("plan1.json");
    let plan2_path = root.join("plan2.json");

    let run_plan = |out_path: &Path| -> Value {
        let out = Command::new(bin())
            .args([
                "daemon",
                "plan",
                "-f",
                manifest.to_str().unwrap(),
                "--state-dir",
                state_dir.to_str().unwrap(),
                "--ttl-secs",
                "600",
                "--out",
                out_path.to_str().unwrap(),
                "--format",
                "json",
            ])
            .output()
            .expect("daemon plan");
        assert!(
            out.status.success(),
            "daemon plan failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout_str = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout_str.contains(db_secret) && !stdout_str.contains(jwt_secret),
            "plaintext secret leaked to stdout!"
        );
        serde_json::from_str(&stdout_str).expect("plan json")
    };

    let p1 = run_plan(&plan1_path);
    // Sleep >1s so created_at_unix_secs / expires_at_unix_secs advance while plan_hash stays identical.
    std::thread::sleep(Duration::from_millis(1100));
    let p2 = run_plan(&plan2_path);

    let h1 = p1["plan_hash"].as_str().expect("h1");
    let h2 = p2["plan_hash"].as_str().expect("h2");
    assert_eq!(h1.len(), 64);
    assert_eq!(
        h1, h2,
        "plan_hash must be bit-exact deterministic across runs"
    );
    assert_ne!(
        p1["created_at_unix_secs"].as_u64(),
        p2["created_at_unix_secs"].as_u64(),
        "timestamps must advance without altering plan_hash"
    );

    // Zero side effects in state_dir!
    assert!(
        !state_dir.exists(),
        "daemon plan must NOT create or mutate state_dir"
    );

    // Secret masking & 0600 permissions on plan.json
    let plan1_raw = fs::read_to_string(&plan1_path).expect("read plan1.json");
    assert!(
        !plan1_raw.contains(db_secret),
        "DB password leaked in plan.json"
    );
    assert!(
        !plan1_raw.contains(jwt_secret),
        "JWT secret leaked in plan.json"
    );
    assert!(
        plan1_raw.contains("sha256:"),
        "masked env digests must use sha256:<digest>"
    );
    #[cfg(unix)]
    {
        let mode = fs::metadata(&plan1_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "plan.json must have mode 0600");
    }

    // Verify `--ttl-secs 0` rejected (`EXIT_PREFLIGHT = 2`) and `--ttl-secs u64::MAX` safe.
    let zero_ttl = Command::new(bin())
        .args([
            "daemon",
            "plan",
            "-f",
            manifest.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--ttl-secs",
            "0",
        ])
        .output()
        .expect("zero ttl");
    assert_eq!(zero_ttl.status.code(), Some(2));

    let max_ttl = Command::new(bin())
        .args([
            "daemon",
            "plan",
            "-f",
            manifest.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--ttl-secs",
            &u64::MAX.to_string(),
            "--format",
            "json",
        ])
        .output()
        .expect("max ttl");
    assert!(
        max_ttl.status.success(),
        "u64::MAX ttl must saturate without panic"
    );

    let _ = fs::remove_dir_all(&root);
}

/// `OPS1-03` + `NC-OPS1-01` + `NC-OPS1-02` + `NC-OPS1-03` + `NC-OPS1-05` (offline / fast CLI suite):
/// All 4 risk levels, strict `--plan-hash` validation, TOCTOU YAML/DAR/env drift, TTL expiry,
/// LSU blocked pre-flight, and `--no-pre-snapshot-i-understand-risk` refusal on LSU & DAR SCU!
#[test]
fn ops1_03_risk_tiers_and_negative_controls_nc_01_02_03_05() {
    let root = unique_temp_dir("ops1-03-nc");
    let state_dir = root.join("state");
    fs::create_dir_all(&state_dir).expect("mkdir state");

    // Seed baseline recipe + manifest (with sdx006-v1 DAR).
    let work = root.join("work");
    fs::create_dir_all(&work).expect("mkdir work");
    let v1_copy = work.join("app.dar");
    fs::copy(sdx006_v1_dar(), &v1_copy).expect("copy v1 dar");
    fs::write(work.join(".env"), "APP_SECRET=alpha-secret-1\n").expect("write .env");

    let base_yaml = format!(
        "name: ops1-risk
synchronizer: risk-sync
state_dir: ./canton-rs-state
metrics_port: 47800
logging:
  level: info
services:
  s1:
    role: sequencer
    ports: [\"47700:public\", \"47701:metrics\"]
  p1:
    role: participant
    ports: [\"47710:json-api\"]
    dars: [\"{}\"]
    depends_on: [s1]
    env:
      APP_SECRET: \"${{APP_SECRET}}\"
",
        v1_copy.display()
    );
    let manifest_path = work.join("canton-daemon.yaml");
    fs::write(&manifest_path, &base_yaml).expect("write target manifest");
    fs::write(state_dir.join("manifest.yaml"), &base_yaml).expect("write baseline manifest");
    fs::write(state_dir.join(".env"), "APP_SECRET=alpha-secret-1\n").expect("write baseline .env");

    let recipe = json!({
        "schema": "canton-rs.daemon-recipe/1",
        "mode": "mode_a",
        "manifest_file": "manifest.yaml",
        "launch_cwd": work.display().to_string(),
        "instance_name": "ops1-risk",
        "port_offset": 0,
        "state_in_files": true,
        "metrics_bind": "127.0.0.1",
        "log_encoder": "text",
        "bind": "127.0.0.1",
        "services": [
            {"name": "s1", "role": "sequencer", "state_dir_rel": "s1", "storage_kind": "files", "synchronizer": "risk-sync"},
            {"name": "p1", "role": "participant", "state_dir_rel": "p1", "storage_kind": "files", "synchronizer": "risk-sync"}
        ]
    });
    fs::write(
        state_dir.join("daemon.recipe.json"),
        serde_json::to_vec_pretty(&recipe).unwrap(),
    )
    .expect("write recipe");

    // 1. LOW risk: logging.level info -> debug
    let low_yaml = base_yaml.replace("level: info", "level: debug");
    fs::write(&manifest_path, &low_yaml).expect("write low yaml");
    let low_plan_file = root.join("low-plan.json");
    let low_out = Command::new(bin())
        .args([
            "daemon",
            "plan",
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--out",
            low_plan_file.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("low plan");
    assert!(low_out.status.success());
    let low_doc: Value = serde_json::from_slice(&low_out.stdout).expect("low json");
    assert_eq!(low_doc["risk_level"].as_str(), Some("LOW"));
    let low_hash = low_doc["plan_hash"].as_str().expect("low hash").to_string();

    // NC-OPS1-01: 1-char altered valid 64-hex hash -> EXIT_MISMATCH (3)
    let altered_hash = flip_first_hex_char(&low_hash);
    let nc01 = Command::new(bin())
        .args([
            "daemon",
            "apply",
            "--plan-hash",
            &altered_hash,
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
        ])
        .output()
        .expect("nc01");
    assert_eq!(
        nc01.status.code(),
        Some(3),
        "1-char altered hash must exit 3"
    );
    assert!(!state_dir.join("pre-apply-backups").exists());
    assert!(!state_dir.join("plan-audit.jsonl").exists());

    // Malformed --plan-hash (uppercase, prefix, wrong length, whitespace) -> EXIT_PREFLIGHT (2)
    for bad in [
        low_hash.to_ascii_uppercase(),
        format!("sha256:{low_hash}"),
        format!("0x{}", &low_hash[..62]),
        low_hash[..63].to_string(),
        format!("{low_hash}0"),
        format!(" {low_hash}"),
    ] {
        let res = Command::new(bin())
            .args([
                "daemon",
                "apply",
                "--plan-hash",
                &bad,
                "-f",
                manifest_path.to_str().unwrap(),
                "--state-dir",
                state_dir.to_str().unwrap(),
            ])
            .output()
            .expect("malformed hash");
        assert_eq!(
            res.status.code(),
            Some(2),
            "malformed hash '{bad}' must exit 2"
        );
    }

    // NC-OPS1-03: expired plan.json -> PlanExpired (EXIT_MISMATCH = 3)
    let mut expired_doc = low_doc.clone();
    expired_doc["created_at_unix_secs"] = json!(1_000);
    expired_doc["expires_at_unix_secs"] = json!(1_001);
    let expired_path = root.join("expired-plan.json");
    fs::write(
        &expired_path,
        serde_json::to_vec_pretty(&expired_doc).unwrap(),
    )
    .unwrap();
    let nc03 = Command::new(bin())
        .args([
            "daemon",
            "apply",
            "--plan-hash",
            &low_hash,
            "--plan-file",
            expired_path.to_str().unwrap(),
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
        ])
        .output()
        .expect("nc03");
    assert_eq!(nc03.status.code(), Some(3), "expired plan must exit 3");
    assert!(
        String::from_utf8_lossy(&nc03.stderr).contains("PlanExpired"),
        "stderr={}",
        String::from_utf8_lossy(&nc03.stderr)
    );

    // Crafted expires_at < created_at also rejected
    let mut crafted_doc = low_doc.clone();
    crafted_doc["created_at_unix_secs"] = json!(9_999_999_999u64);
    crafted_doc["expires_at_unix_secs"] = json!(9_999_999_000u64);
    let crafted_path = root.join("crafted-plan.json");
    fs::write(
        &crafted_path,
        serde_json::to_vec_pretty(&crafted_doc).unwrap(),
    )
    .unwrap();
    let crafted_res = Command::new(bin())
        .args([
            "daemon",
            "apply",
            "--plan-hash",
            &low_hash,
            "--plan-file",
            crafted_path.to_str().unwrap(),
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
        ])
        .output()
        .expect("crafted ttl");
    assert_eq!(crafted_res.status.code(), Some(3));

    // Cross-file hash substitution rejected
    let mut wrong_file_doc = low_doc.clone();
    wrong_file_doc["plan_hash"] = json!(flip_first_hex_char(&low_hash));
    let wrong_file_path = root.join("wrong-hash-plan.json");
    fs::write(
        &wrong_file_path,
        serde_json::to_vec_pretty(&wrong_file_doc).unwrap(),
    )
    .unwrap();
    let wrong_file_res = Command::new(bin())
        .args([
            "daemon",
            "apply",
            "--plan-hash",
            &low_hash,
            "--plan-file",
            wrong_file_path.to_str().unwrap(),
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
        ])
        .output()
        .expect("wrong file hash");
    assert_eq!(wrong_file_res.status.code(), Some(3));

    // BLOCKER-1 regression: tampered `canonical` payload inside --plan-file with valid plan_hash & TTL MUST exit 3!
    let mut tampered_doc = low_doc;
    tampered_doc["canonical"]["target"]["logging_level"] = json!("TAMPERED_EVIL_LEVEL");
    tampered_doc["canonical"]["lsu_target_pv"] = json!(999);
    tampered_doc["diff"] = json!([]);
    let tampered_path = root.join("tampered-canonical-plan.json");
    fs::write(
        &tampered_path,
        serde_json::to_vec_pretty(&tampered_doc).unwrap(),
    )
    .unwrap();
    let tampered_res = Command::new(bin())
        .args([
            "daemon",
            "apply",
            "--plan-hash",
            &low_hash,
            "--plan-file",
            tampered_path.to_str().unwrap(),
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
        ])
        .output()
        .expect("tampered canonical plan");
    assert_eq!(
        tampered_res.status.code(),
        Some(3),
        "tampered --plan-file canonical payload must exit 3; stderr={}",
        String::from_utf8_lossy(&tampered_res.stderr)
    );
    assert!(!state_dir.join("plan-audit.jsonl").exists());

    // NC-OPS1-02 (YAML 1-byte TOCTOU drift): append 1 comment byte to manifest -> exit 3
    fs::write(&manifest_path, format!("{low_yaml}#\n")).expect("mutate 1 byte yaml");
    let nc02_yaml = Command::new(bin())
        .args([
            "daemon",
            "apply",
            "--plan-hash",
            &low_hash,
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
        ])
        .output()
        .expect("nc02 yaml");
    assert_eq!(nc02_yaml.status.code(), Some(3), "YAML drift must exit 3");
    assert!(!state_dir.join("plan-audit.jsonl").exists());

    // Restore low_yaml and test .env secret rotation TOCTOU drift -> exit 3
    fs::write(&manifest_path, &low_yaml).expect("restore low yaml");
    fs::write(work.join(".env"), "APP_SECRET=alpha-secret-2\n").expect("rotate secret");
    let nc02_env = Command::new(bin())
        .args([
            "daemon",
            "apply",
            "--plan-hash",
            &low_hash,
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
        ])
        .output()
        .expect("nc02 env");
    assert_eq!(
        nc02_env.status.code(),
        Some(3),
        ".env rotation drift must exit 3"
    );

    // Restore .env and test DAR 1-byte TOCTOU drift -> exit 3
    fs::write(work.join(".env"), "APP_SECRET=alpha-secret-1\n").expect("restore .env");
    let mut dar_bytes = fs::read(&v1_copy).expect("read v1");
    dar_bytes.push(0x00);
    fs::write(&v1_copy, &dar_bytes).expect("mutate 1 byte dar");
    let nc02_dar = Command::new(bin())
        .args([
            "daemon",
            "apply",
            "--plan-hash",
            &low_hash,
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
        ])
        .output()
        .expect("nc02 dar");
    assert_eq!(
        nc02_dar.status.code(),
        Some(3),
        "DAR 1-byte drift must exit 3"
    );
    fs::copy(sdx006_v1_dar(), &v1_copy).expect("restore clean v1 dar");

    // 2. MEDIUM risk: brand-new DAR added (`confirm-subview.dar`)
    fs::write(&manifest_path, &base_yaml).expect("restore base yaml");
    let med_out = Command::new(bin())
        .args([
            "daemon",
            "plan",
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--dar",
            confirm_dar().to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("med plan");
    assert!(med_out.status.success());
    let med_doc: Value = serde_json::from_slice(&med_out.stdout).expect("med json");
    assert_eq!(med_doc["risk_level"].as_str(), Some("MEDIUM"));

    // 3. HIGH risk: same-package-name DAR upgrade (sdx006-v1 -> sdx006-v2 SCU) + opt-out refused!
    let v2_copy = work.join("app-v2.dar");
    fs::copy(sdx006_v2_dar(), &v2_copy).expect("copy v2 dar");
    let high_out = Command::new(bin())
        .args([
            "daemon",
            "plan",
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--dar",
            v2_copy.to_str().unwrap(),
            "--log-level",
            "debug",
            "--format",
            "json",
        ])
        .output()
        .expect("high plan");
    assert!(high_out.status.success());
    let high_doc: Value = serde_json::from_slice(&high_out.stdout).expect("high json");
    assert_eq!(high_doc["risk_level"].as_str(), Some("HIGH"));
    assert_eq!(
        high_doc["pre_snapshot_opt_out_forbidden"].as_bool(),
        Some(true)
    );
    let high_hash = high_doc["plan_hash"].as_str().expect("high hash");

    // Refusing `--no-pre-snapshot-i-understand-risk` on HIGH DAR SCU upgrade (even mixed with LOW)!
    let refuse_scu_optout = Command::new(bin())
        .args([
            "daemon",
            "apply",
            "--plan-hash",
            high_hash,
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--dar",
            v2_copy.to_str().unwrap(),
            "--log-level",
            "debug",
            "--no-pre-snapshot-i-understand-risk",
        ])
        .output()
        .expect("refuse scu optout");
    assert!(!refuse_scu_optout.status.success());
    assert!(
        String::from_utf8_lossy(&refuse_scu_optout.stderr)
            .contains("no-pre-snapshot-i-understand-risk"),
        "stderr={}",
        String::from_utf8_lossy(&refuse_scu_optout.stderr)
    );

    // 4. CRITICAL risk + NC-OPS1-05: LSU missing serial -> BLOCKED & apply refused!
    let lsu_missing_serial_env = r#"{"synchronizer_id":"risk-sync::1220aa","current_protocol_version":37,"topology_serial_head":null,"pending_topology_txs":0}"#;
    let lsu_plan_1 = Command::new(bin())
        .env("CANTON_RS_LSU_PREFLIGHT_JSON", lsu_missing_serial_env)
        .args([
            "daemon",
            "plan",
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--lsu-target-pv",
            "38",
            "--format",
            "json",
        ])
        .output()
        .expect("lsu plan missing serial");
    assert!(lsu_plan_1.status.success());
    let lsu_doc_1: Value = serde_json::from_slice(&lsu_plan_1.stdout).expect("lsu1 json");
    assert_eq!(lsu_doc_1["risk_level"].as_str(), Some("CRITICAL"));
    assert_eq!(lsu_doc_1["blocked"].as_bool(), Some(true));
    let lsu_hash_1 = lsu_doc_1["plan_hash"].as_str().expect("lsu hash 1");

    let lsu_apply_1 = Command::new(bin())
        .env("CANTON_RS_LSU_PREFLIGHT_JSON", lsu_missing_serial_env)
        .args([
            "daemon",
            "apply",
            "--plan-hash",
            lsu_hash_1,
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--lsu-target-pv",
            "38",
            "--no-pre-snapshot-i-understand-risk",
        ])
        .output()
        .expect("lsu apply blocked");
    assert_eq!(lsu_apply_1.status.code(), Some(3));
    assert!(
        String::from_utf8_lossy(&lsu_apply_1.stderr).contains("BLOCKED"),
        "stderr={}",
        String::from_utf8_lossy(&lsu_apply_1.stderr)
    );

    // LSU excessive pending_topology_txs -> BLOCKED & apply refused!
    let lsu_pending_env = r#"{"synchronizer_id":"risk-sync::1220aa::37-4","current_protocol_version":37,"topology_serial_head":4,"pending_topology_txs":250}"#;
    let lsu_plan_2 = Command::new(bin())
        .env("CANTON_RS_LSU_PREFLIGHT_JSON", lsu_pending_env)
        .args([
            "daemon",
            "plan",
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--lsu-target-pv",
            "38",
            "--format",
            "json",
        ])
        .output()
        .expect("lsu plan pending");
    assert!(lsu_plan_2.status.success());
    let lsu_doc_2: Value = serde_json::from_slice(&lsu_plan_2.stdout).expect("lsu2 json");
    assert_eq!(lsu_doc_2["blocked"].as_bool(), Some(true));
    assert!(lsu_doc_2["block_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r
            .as_str()
            .unwrap_or("")
            .contains("TOPOLOGY_TOO_MANY_PENDING_TOPOLOGY_TRANSACTIONS")));
    let lsu_hash_2 = lsu_doc_2["plan_hash"].as_str().expect("lsu hash 2");

    let lsu_apply_2 = Command::new(bin())
        .env("CANTON_RS_LSU_PREFLIGHT_JSON", lsu_pending_env)
        .args([
            "daemon",
            "apply",
            "--plan-hash",
            lsu_hash_2,
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--lsu-target-pv",
            "38",
        ])
        .output()
        .expect("lsu apply pending blocked");
    assert_eq!(lsu_apply_2.status.code(), Some(3));

    // Clean LSU pre-flight still refuses `--no-pre-snapshot-i-understand-risk`!
    let lsu_clean_env = r#"{"synchronizer_id":"risk-sync::1220aa::37-4","current_protocol_version":37,"topology_serial_head":4,"pending_topology_txs":0}"#;
    let lsu_plan_3 = Command::new(bin())
        .env("CANTON_RS_LSU_PREFLIGHT_JSON", lsu_clean_env)
        .args([
            "daemon",
            "plan",
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--lsu-target-pv",
            "38",
            "--format",
            "json",
        ])
        .output()
        .expect("lsu plan clean");
    let lsu_doc_3: Value = serde_json::from_slice(&lsu_plan_3.stdout).expect("lsu3 json");
    assert_eq!(lsu_doc_3["blocked"].as_bool(), Some(false));
    let lsu_hash_3 = lsu_doc_3["plan_hash"].as_str().expect("lsu hash 3");

    let lsu_optout_refused = Command::new(bin())
        .env("CANTON_RS_LSU_PREFLIGHT_JSON", lsu_clean_env)
        .args([
            "daemon",
            "apply",
            "--plan-hash",
            lsu_hash_3,
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--lsu-target-pv",
            "38",
            "--no-pre-snapshot-i-understand-risk",
        ])
        .output()
        .expect("lsu optout refused");
    assert!(!lsu_optout_refused.status.success());

    // Fail-closed LSU pre-flight when cluster is stopped & no override env is set!
    let lsu_probe_fail = Command::new(bin())
        .env_remove("CANTON_RS_LSU_PREFLIGHT_JSON")
        .args([
            "daemon",
            "plan",
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--lsu-target-pv",
            "38",
            "--format",
            "json",
        ])
        .output()
        .expect("lsu probe fail-closed");
    assert!(lsu_probe_fail.status.success());
    let lsu_pf_doc: Value = serde_json::from_slice(&lsu_probe_fail.stdout).expect("lsu pf json");
    assert_eq!(lsu_pf_doc["blocked"].as_bool(), Some(true));

    // Also verify port change -> HIGH and storage mode files->postgres -> CRITICAL!
    let port_yaml = base_yaml.replace("47710:json-api", "47711:json-api");
    fs::write(&manifest_path, &port_yaml).expect("write port yaml");
    let port_out = Command::new(bin())
        .args([
            "daemon",
            "plan",
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("port plan");
    assert!(port_out.status.success());
    let port_doc: Value = serde_json::from_slice(&port_out.stdout).expect("port json");
    assert_eq!(port_doc["risk_level"].as_str(), Some("HIGH"));

    let pg_yaml = format!(
        "{base_yaml}    storage:\n      type: postgres\n      url: \"postgres://u:TopSecretPgPw@127.0.0.1:5432/canton\"\n"
    );
    fs::write(&manifest_path, &pg_yaml).expect("write pg yaml");
    let pg_out = Command::new(bin())
        .args([
            "daemon",
            "plan",
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("pg plan");
    assert!(pg_out.status.success());
    let pg_stdout = String::from_utf8_lossy(&pg_out.stdout);
    assert!(!pg_stdout.contains("TopSecretPgPw"), "PG password leaked!");
    let pg_doc: Value = serde_json::from_str(&pg_stdout).expect("pg json");
    assert_eq!(pg_doc["risk_level"].as_str(), Some("CRITICAL"));

    // BLOCKER-2 regression: jdbc:?password=, p@ss@host, and postgres://...?password= MUST NOT leak!
    for (label, secret_url, secret_token) in [
        (
            "jdbc",
            "jdbc:postgresql://127.0.0.1:5432/canton?user=canton&password=JdbcSecretPw_9999",
            "JdbcSecretPw_9999",
        ),
        (
            "at-in-pw",
            "postgres://canton:p@ssword_AtLeak_8888@127.0.0.1:5432/canton",
            "AtLeak_8888",
        ),
        (
            "query-pw",
            "postgres://canton@127.0.0.1:5432/canton?password=QuerySecret_7777",
            "QuerySecret_7777",
        ),
    ] {
        let u_yaml =
            format!("{base_yaml}    storage:\n      type: postgres\n      url: \"{secret_url}\"\n");
        fs::write(&manifest_path, &u_yaml).expect("write secret url yaml");
        let out_file = root.join(format!("plan-{label}.json"));
        let res = Command::new(bin())
            .args([
                "daemon",
                "plan",
                "-f",
                manifest_path.to_str().unwrap(),
                "--state-dir",
                state_dir.to_str().unwrap(),
                "--pg-url",
                secret_url,
                "--out",
                out_file.to_str().unwrap(),
                "--format",
                "json",
            ])
            .output()
            .expect("plan secret url");
        assert!(res.status.success(), "{label} plan failed");
        let stdout_s = String::from_utf8_lossy(&res.stdout);
        let file_s = fs::read_to_string(&out_file).expect("read plan file");
        assert!(!stdout_s.contains(secret_token), "{label} leaked to stdout");
        assert!(
            !file_s.contains(secret_token),
            "{label} leaked to plan.json"
        );
    }

    // BLOCKER-4 regression:
    // (a) Unchanged manifest with recipe dev_auth=true, xray=true, observability=true, log_encoder="json" -> 0 spurious diff!
    fs::write(&manifest_path, &base_yaml).expect("restore base yaml");
    let rich_recipe = json!({
        "schema": "canton-rs.daemon-recipe/1",
        "mode": "mode_a",
        "manifest_file": "manifest.yaml",
        "launch_cwd": work.display().to_string(),
        "instance_name": "ops1-risk",
        "port_offset": 0,
        "state_in_files": true,
        "metrics_bind": "127.0.0.1",
        "log_encoder": "json",
        "dev_auth": true,
        "xray": true,
        "observability": true,
        "bind": "127.0.0.1",
        "services": [
            {"name": "s1", "role": "sequencer", "state_dir_rel": "s1", "storage_kind": "files", "synchronizer": "risk-sync"},
            {"name": "p1", "role": "participant", "state_dir_rel": "p1", "storage_kind": "files", "synchronizer": "risk-sync"}
        ]
    });
    fs::write(
        state_dir.join("daemon.recipe.json"),
        serde_json::to_vec_pretty(&rich_recipe).unwrap(),
    )
    .expect("write rich recipe");
    let zero_drift_out = Command::new(bin())
        .args([
            "daemon",
            "plan",
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("zero drift rich recipe");
    assert!(zero_drift_out.status.success());
    let zero_doc: Value = serde_json::from_slice(&zero_drift_out.stdout).expect("zero drift json");
    assert_eq!(
        zero_doc["diff"].as_array().unwrap().len(),
        0,
        "unchanged manifest with dev_auth/xray/observability/log_encoder recipe must have 0 drift: {}",
        zero_doc["diff"]
    );

    // (b) Rotating CLI `--token-env` secret value in Mode A MUST change plan_hash without leaking plaintext!
    let tok_plan_1 = Command::new(bin())
        .env("OPS1_CLI_BEARER", "BearerSecretVal_Alpha_111")
        .args([
            "daemon",
            "plan",
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--token-env",
            "OPS1_CLI_BEARER",
            "--format",
            "json",
        ])
        .output()
        .expect("tok plan 1");
    assert!(tok_plan_1.status.success());
    let tok_s1 = String::from_utf8_lossy(&tok_plan_1.stdout);
    assert!(!tok_s1.contains("BearerSecretVal_Alpha_111"));
    let tok_v1: Value = serde_json::from_str(&tok_s1).unwrap();

    let tok_plan_2 = Command::new(bin())
        .env("OPS1_CLI_BEARER", "BearerSecretVal_Beta_222")
        .args([
            "daemon",
            "plan",
            "-f",
            manifest_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--token-env",
            "OPS1_CLI_BEARER",
            "--format",
            "json",
        ])
        .output()
        .expect("tok plan 2");
    assert!(tok_plan_2.status.success());
    let tok_s2 = String::from_utf8_lossy(&tok_plan_2.stdout);
    assert!(!tok_s2.contains("BearerSecretVal_Beta_222"));
    let tok_v2: Value = serde_json::from_str(&tok_s2).unwrap();
    assert_ne!(
        tok_v1["plan_hash"].as_str(),
        tok_v2["plan_hash"].as_str(),
        "rotating CLI --token-env secret value must change plan_hash"
    );

    let _ = fs::remove_dir_all(&root);
}

/// `OPS1-02` + `NC-OPS1-02 (live state drift)` + `NC-OPS1-04 (read-only backup dir)`:
/// Full live file-mode LocalNet on isolated ports (`47400+`):
/// - `plan` -> live ledger state drift rejects apply (`NC-OPS1-02`)
/// - read-only `pre-apply-backups` aborts apply with 0 mutations and live cluster healthy (`NC-OPS1-04`)
/// - writable `pre-apply-backups` -> `apply --plan-hash` auto-creates `0600` pre-apply snapshot,
///   uploads new DAR, passes `/readyz`, writes `0600` `plan-audit.jsonl`, and roundtrips `daemon restore`!
#[test]
fn ops1_02_live_plan_apply_snapshot_audit_restore_and_nc_04() {
    let _lock = LIVE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut g = LiveStackGuard::new("ops1-02", "ops1-live");
    let work = g.root.join("work");
    let sample = sample_dar();
    let confirm = confirm_dar();

    let manifest =
        write_single_participant_manifest(&work, "ops1-live", g.base_port, &[sample.as_path()], "");
    let p1_url = g.start(&manifest);

    // Allocate a party so we have real live state.
    let (p_code, p_resp) = http_call(
        &p1_url,
        "POST",
        "/v2/parties",
        Some(&json!({"partyIdHint": "OpsAlice"})),
    );
    assert_eq!(p_code, 200, "allocate party failed: {p_resp}");
    let alice = p_resp["partyDetails"]["party"]
        .as_str()
        .expect("alice party")
        .to_string();

    let (pkgs_code, pkgs_before) = http_call(&p1_url, "GET", "/v2/packages", None);
    assert_eq!(pkgs_code, 200);
    let pkgs_before_count = pkgs_before["packageIds"].as_array().unwrap().len();

    // Update target manifest to add `confirm-subview.dar`.
    let updated_manifest = write_single_participant_manifest(
        &work,
        "ops1-live",
        g.base_port,
        &[sample.as_path(), confirm.as_path()],
        "",
    );

    // BLOCKER-3 live regression: `--lsu-target-pv 38` against live cluster whose sequencer `/status`
    // omits `pending_topology_txs` MUST fail closed (`blocked: true`), never fabricating `0`!
    let live_lsu_out = g
        .cmd(&[
            "daemon",
            "plan",
            "--name",
            "ops1-live",
            "-f",
            manifest.to_str().unwrap(),
            "--lsu-target-pv",
            "38",
            "--format",
            "json",
        ])
        .env_remove("CANTON_RS_LSU_PREFLIGHT_JSON")
        .output()
        .expect("live lsu plan");
    assert!(live_lsu_out.status.success());
    let live_lsu_doc: Value = serde_json::from_slice(&live_lsu_out.stdout).expect("live lsu json");
    assert_eq!(
        live_lsu_doc["blocked"].as_bool(),
        Some(true),
        "live LSU without sequencer pending_topology_txs must fail closed: {live_lsu_doc}"
    );
    assert!(
        live_lsu_doc["lsu_preflight"]["pending_topology_txs"].is_null(),
        "pending_topology_txs must stay null when omitted by sequencer /status"
    );

    // Step A: Plan -> mutate live ledger_end (create contract) -> apply must fail with TOCTOU drift!
    let drift_plan_out = g.run_checked(&[
        "daemon",
        "plan",
        "--name",
        "ops1-live",
        "-f",
        updated_manifest.to_str().unwrap(),
        "--format",
        "json",
    ]);
    let drift_doc: Value = serde_json::from_slice(&drift_plan_out.stdout).expect("drift plan json");
    assert_eq!(drift_doc["risk_level"].as_str(), Some("MEDIUM"));
    let stale_hash = drift_doc["plan_hash"].as_str().expect("stale hash");

    // Submit a real command to advance live `ledger_end`!
    let create_req = json!({
        "commands": {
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
            "commandId": "ops1-drift-create",
            "actAs": [alice],
            "userId": "participant_admin"
        }
    });
    let (c_code, c_resp) = http_call(
        &p1_url,
        "POST",
        "/v2/commands/submit-and-wait-for-transaction",
        Some(&create_req),
    );
    assert_eq!(c_code, 200, "create holding failed ({c_code}): {c_resp}");

    let live_drift_apply = g
        .cmd(&[
            "daemon",
            "apply",
            "--plan-hash",
            stale_hash,
            "--name",
            "ops1-live",
            "-f",
            updated_manifest.to_str().unwrap(),
        ])
        .output()
        .expect("live drift apply");
    assert_eq!(
        live_drift_apply.status.code(),
        Some(3),
        "live ledger_end drift must reject apply with EXIT_MISMATCH=3"
    );

    // Step B: Re-plan against current live state.
    let plan_file = g.root.join("live-plan.json");
    let plan_out = g.run_checked(&[
        "daemon",
        "plan",
        "--name",
        "ops1-live",
        "-f",
        updated_manifest.to_str().unwrap(),
        "--out",
        plan_file.to_str().unwrap(),
        "--format",
        "json",
    ]);
    let plan_doc: Value = serde_json::from_slice(&plan_out.stdout).expect("live plan json");
    let live_hash = plan_doc["plan_hash"].as_str().expect("live hash");
    assert_ne!(live_hash, stale_hash);

    // Step C (`NC-OPS1-04`): Make `<state_dir>/pre-apply-backups` read-only (`0500`) -> apply aborts,
    // 0 DARs uploaded, 0 partial `.tar` files left, live cluster stays healthy & unquiesced!
    let backup_dir = g.state_dir().join("pre-apply-backups");
    fs::create_dir_all(&backup_dir).expect("mkdir pre-apply-backups");
    #[cfg(unix)]
    {
        fs::set_permissions(&backup_dir, fs::Permissions::from_mode(0o500))
            .expect("chmod 0500 backup_dir");
        g.backup_dir_to_unprotect = Some(backup_dir.clone());
    }
    let nc04_out = g
        .cmd(&[
            "daemon",
            "apply",
            "--plan-hash",
            live_hash,
            "--plan-file",
            plan_file.to_str().unwrap(),
            "--name",
            "ops1-live",
            "-f",
            updated_manifest.to_str().unwrap(),
        ])
        .output()
        .expect("nc04 apply");
    assert_eq!(
        nc04_out.status.code(),
        Some(3),
        "read-only pre-apply-backups must abort with exit 3; stderr={}",
        String::from_utf8_lossy(&nc04_out.stderr)
    );
    // 0 partial `.tar` files left
    assert_eq!(
        fs::read_dir(&backup_dir).unwrap().count(),
        0,
        "read-only backup dir must contain 0 partial files"
    );
    // 0 mutations applied & live instance still healthy & not quiesced!
    let (ready_code, _) = http_call(&p1_url, "GET", "/readyz", None);
    assert_eq!(
        ready_code, 200,
        "live participant must stay ready after NC-OPS1-04"
    );
    let (q_code, q_body) = http_call(&p1_url, "GET", "/_quiesce", None);
    assert_eq!(q_code, 200);
    assert_eq!(q_body["quiesced"].as_bool(), Some(false));
    let (_, pkgs_after_nc04) = http_call(&p1_url, "GET", "/v2/packages", None);
    assert_eq!(
        pkgs_after_nc04["packageIds"].as_array().unwrap().len(),
        pkgs_before_count,
        "0 DARs may be uploaded after failed pre-apply snapshot"
    );

    // Step D (`OPS1-02`): Restore `0700` on `pre-apply-backups` and run clean `daemon apply`!
    #[cfg(unix)]
    {
        fs::set_permissions(&backup_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 backup_dir");
        g.backup_dir_to_unprotect = None;
    }

    let apply_out = g.run_checked(&[
        "daemon",
        "apply",
        "--plan-hash",
        live_hash,
        "--plan-file",
        plan_file.to_str().unwrap(),
        "--name",
        "ops1-live",
        "-f",
        updated_manifest.to_str().unwrap(),
        "--format",
        "json",
    ]);
    let apply_report: Value = serde_json::from_slice(&apply_out.stdout).expect("apply report json");
    assert_eq!(apply_report["outcome"].as_str(), Some("applied"));
    assert_eq!(apply_report["plan_hash"].as_str(), Some(live_hash));
    assert_eq!(apply_report["risk_level"].as_str(), Some("MEDIUM"));

    // Verify automatic pre-apply snapshot exists, has mode 0600, and matches reported SHA-256!
    let snap_path = PathBuf::from(
        apply_report["pre_snapshot_path"]
            .as_str()
            .expect("pre_snapshot_path"),
    );
    assert!(snap_path.is_file(), "pre-apply snapshot must exist");
    let reported_sha = apply_report["pre_snapshot_sha256"]
        .as_str()
        .expect("pre_snapshot_sha256");
    let actual_sha = hex::encode(Sha256::digest(fs::read(&snap_path).unwrap()));
    assert_eq!(reported_sha, actual_sha);
    #[cfg(unix)]
    {
        let snap_mode = fs::metadata(&snap_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(snap_mode, 0o600, "pre-apply snapshot must have mode 0600");
    }

    // Verify `plan-audit.jsonl` exists with mode 0600 and accurate fields!
    let audit_path = g.state_dir().join("plan-audit.jsonl");
    assert!(audit_path.is_file());
    #[cfg(unix)]
    {
        let audit_mode = fs::metadata(&audit_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(audit_mode, 0o600, "plan-audit.jsonl must have mode 0600");
    }
    let audit_lines: Vec<String> = fs::read_to_string(&audit_path)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(audit_lines.len(), 1);
    let audit_entry: Value = serde_json::from_str(&audit_lines[0]).expect("audit entry json");
    assert_eq!(audit_entry["plan_hash"].as_str(), Some(live_hash));
    assert_eq!(audit_entry["risk_level"].as_str(), Some("MEDIUM"));
    assert_eq!(
        audit_entry["pre_snapshot_sha256"].as_str(),
        Some(reported_sha)
    );
    assert_eq!(audit_entry["outcome"].as_str(), Some("applied"));
    assert!(audit_entry["operator_uid"].as_str().is_some());

    // Verify new DAR is live & `/readyz` is HTTP 200!
    let p1_after = g.wait_ready();
    let (ready2, _) = http_call(&p1_after, "GET", "/readyz", None);
    assert_eq!(ready2, 200);
    let (_, pkgs_after_apply) = http_call(&p1_after, "GET", "/v2/packages", None);
    let pkgs_after_count = pkgs_after_apply["packageIds"].as_array().unwrap().len();
    assert!(
        pkgs_after_count > pkgs_before_count,
        "new DAR must be uploaded on participant ({pkgs_after_count} <= {pkgs_before_count})"
    );

    // Step E (`OPS1-02` restore roundtrip): restore directly using the exact pre-apply snapshot path!
    g.run_checked(&[
        "daemon",
        "restore",
        "--name",
        "ops1-live",
        "--from",
        snap_path.to_str().unwrap(),
        "--force",
        "--format",
        "json",
    ]);
    let p1_restored = g.wait_ready();
    let (ready3, _) = http_call(&p1_restored, "GET", "/readyz", None);
    assert_eq!(ready3, 200);
    let (_, pkgs_restored) = http_call(&p1_restored, "GET", "/v2/packages", None);
    assert_eq!(
        pkgs_restored["packageIds"].as_array().unwrap().len(),
        pkgs_before_count,
        "daemon restore from pre-apply snapshot must roll back uploaded DAR cleanly"
    );
}
