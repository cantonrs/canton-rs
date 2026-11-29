//! L2 live integration tests for `S-ECO-002` (`canton-rs deploy`):
//! - `ECO2-01`: `canton-rs deploy init --from-daml-yaml` generates valid `canton-deploy.yaml`
//! - `ECO2-02`: 1st `canton-rs deploy --profile localnet --no-build` against live daemon uploads/vets
//!   DARs, allocates parties, creates user + rights, and executes init script
//! - `ECO2-03`: 2nd identical `canton-rs deploy` is 100% idempotent (all `skip`, zero ledger/party/rights delta)
//! - `ECO2-04`: `--dry-run --format json` emits deterministic `canton-rs.deploy-plan/1` with zero mutations
//! - `ECO2-05`: `--dev-auth` loopback daemon completes all stages via `creds.rs` auto-token and `token_env`
//! - `NC-E2-1`: missing DAR (`exit=2`) and tampered DAR hash mismatch (`exit=3`) leave participant unchanged
//! - `NC-E2-2`: unknown `--profile` and unset `${MISSING_SECRET}` fail with `exit=2`
//! - `NC-E2-3`: incompatible DAR upgrade (`NOT_VALID_UPGRADE_PACKAGE`) blocked before upload (`exit=2`)
//! - `NC-E2-4`: forbidden `partyIdHint` (`Bad@Party`) and unauthorized Bearer token fail cleanly with zero token leaks
//! - `NC-E2-5`: `--dry-run` and `deploy status` issue zero write HTTP calls to spy server

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use prost::Message as _;
use serde_json::{json, Value as Json};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
const PROTECTED_HUB_PORTS: [u16; 5] = [3080, 3901, 6432, 6501, 6502];

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_canton-rs"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("canonicalize repo root")
}

fn sample_dar() -> PathBuf {
    let p = repo_root().join("contracts/target/sample-contract.dar");
    assert!(p.is_file(), "sample-contract.dar must exist");
    p
}

fn script_host_dar() -> PathBuf {
    let p = repo_root().join("tests/oracle/script-host/script-host.dar");
    assert!(p.is_file(), "script-host.dar must exist");
    p
}

fn upg_dar(name: &str) -> PathBuf {
    let p = repo_root().join("tests/oracle/upgrade").join(name);
    assert!(p.is_file(), "upgrade fixture {name} must exist");
    p
}

fn sdx006_dar(variant: &str) -> PathBuf {
    let p = repo_root()
        .join("contracts/fixtures")
        .join(variant)
        .join("target/sdx006-pkg.dar");
    assert!(p.is_file(), "sdx006 fixture {variant} must exist");
    p
}

fn unique_root(tag: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let root =
        std::env::temp_dir().join(format!("seco002-deploy-{tag}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("xdg")).expect("mkdir xdg");
    root
}

/// Allocates `count` distinct ephemeral loopback ports outside `PROTECTED_HUB_PORTS`.
fn alloc_ephemeral_ports(count: usize) -> Vec<u16> {
    let mut listeners = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
    let mut seen = BTreeSet::new();
    while ports.len() < count {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = l.local_addr().expect("local_addr").port();
        if PROTECTED_HUB_PORTS.contains(&port) || !seen.insert(port) {
            continue;
        }
        ports.push(port);
        listeners.push(l);
    }
    drop(listeners);
    ports
}

fn write_daemon_manifest(dir: &Path, name: &str, ports: &[u16]) -> PathBuf {
    fs::create_dir_all(dir).expect("mkdir daemon manifest dir");
    let manifest_path = dir.join("canton-daemon.yaml");
    let s_pub = ports[0];
    let s_adm = ports[1];
    let m_adm = ports[2];
    let p1_json = ports[3];
    let metrics_port = ports[4];
    let yaml = format!(
        "name: {name}
synchronizer: seco002-sync
state_dir: ./unused-state
metrics_port: {metrics_port}
services:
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
    depends_on: [s1, m1]
    restart: unless-stopped
"
    );
    fs::write(&manifest_path, yaml).expect("write daemon manifest");
    manifest_path
}

fn run_cli(xdg_state_home: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .env("XDG_STATE_HOME", xdg_state_home)
        .env("CANTON_RS_DETACH_TIMEOUT_SECS", "90");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output()
        .unwrap_or_else(|e| panic!("failed to run canton-rs {:?}: {e}", args))
}

fn http_json(port: u16, method: &str, path: &str, token: Option<&str>) -> (u16, Json) {
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("socket addr");
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json\r\n{auth}Connection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).expect("write request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header split");
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("status code");
    let body = serde_json::from_slice(&raw[split + 4..]).unwrap_or(Json::Null);
    (status, body)
}

fn wait_ready(port: u16, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
        if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let req = format!(
                "GET /readyz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            );
            if stream.write_all(req.as_bytes()).is_ok() {
                let mut buf = [0u8; 256];
                if let Ok(n) = stream.read(&mut buf) {
                    if String::from_utf8_lossy(&buf[..n]).contains("200") {
                        return;
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("participant on port {port} did not become ready within {timeout:?}");
}

struct DaemonGuard {
    root: PathBuf,
    xdg: PathBuf,
    name: String,
    ports: Vec<u16>,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = Command::new(bin())
            .args([
                "daemon",
                "down",
                "--name",
                &self.name,
                "--timeout-secs",
                "5",
            ])
            .env("XDG_STATE_HOME", &self.xdg)
            .output();
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            let busy = self.ports.iter().any(|p| {
                let addr: SocketAddr = format!("127.0.0.1:{p}").parse().expect("addr");
                TcpStream::connect_timeout(&addr, Duration::from_millis(30)).is_ok()
            });
            if !busy {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn build_tampered_dar(path: &Path) {
    fn crc32_ieee(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }

    let archive = lf_archive::proto::daml_lf::Archive {
        hash_function: lf_archive::proto::daml_lf::HashFunction::Sha256 as i32,
        hash: "11".repeat(32),
        payload: b"tampered-dalf-content".to_vec(),
    };
    let dalf = archive.encode_to_vec();
    let manifest =
        b"Manifest-Version: 1.0\nMain-Dalf: main.dalf\nDalfs: main.dalf\nFormat: daml-lf\n";
    let entries: &[(&str, &[u8])] = &[("META-INF/MANIFEST.MF", manifest), ("main.dalf", &dalf)];
    let mut out = Vec::new();
    let mut central = Vec::new();
    for &(name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32_ieee(data);
        let len = data.len() as u32;
        let nb = name.as_bytes();
        let nlen = nb.len() as u16;
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&nlen.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(nb);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    fs::write(path, out).expect("write tampered dar");
}

#[test]
fn deploy_eco2_01_init_and_preflight_negative_controls() {
    let root = unique_root("init-nc");
    let xdg = root.join("xdg");
    let sample_daml = repo_root().join("contracts/daml.yaml");
    assert!(sample_daml.is_file(), "contracts/daml.yaml must exist");
    let out_manifest = root.join("canton-deploy.yaml");

    // ECO2-01: `canton-rs deploy init --from-daml-yaml` generates valid manifest
    let out = run_cli(
        &xdg,
        &[
            "deploy",
            "init",
            "--from-daml-yaml",
            &sample_daml.display().to_string(),
            "--output",
            &out_manifest.display().to_string(),
        ],
        &[],
    );
    assert!(
        out.status.success(),
        "deploy init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let content = fs::read_to_string(&out_manifest).expect("read generated manifest");
    assert!(content.contains("schema: canton-rs.deploy/1"));
    assert!(content.contains("sample-contract"));

    // Refuses overwrite without --force (exit 2)
    let no_force = run_cli(
        &xdg,
        &[
            "deploy",
            "init",
            "--output",
            &out_manifest.display().to_string(),
        ],
        &[],
    );
    assert_eq!(no_force.status.code(), Some(2));

    // Overwrites cleanly with --force
    let forced = run_cli(
        &xdg,
        &[
            "deploy",
            "init",
            "--output",
            &out_manifest.display().to_string(),
            "--force",
        ],
        &[],
    );
    assert!(forced.status.success());

    // NC-E2-2: unknown profile -> exit 2
    let unknown_prof = run_cli(
        &xdg,
        &[
            "deploy",
            "--profile",
            "unknown",
            "--file",
            &out_manifest.display().to_string(),
            "--no-build",
        ],
        &[],
    );
    assert_eq!(unknown_prof.status.code(), Some(2));

    // NC-E2-2: unset ${MISSING_SECRET} -> exit 2
    let missing_env_file = root.join("missing-env.yaml");
    fs::write(
        &missing_env_file,
        "schema: canton-rs.deploy/1\nproject:\n  builder: none\n  dars: [\"./a.dar\"]\nprofiles:\n  localnet:\n    participants:\n      - name: p1\n        json_api_url: \"${MISSING_SECRET}\"\n",
    )
    .expect("write missing env manifest");
    let missing_env = run_cli(
        &xdg,
        &[
            "deploy",
            "--file",
            &missing_env_file.display().to_string(),
            "--no-build",
        ],
        &[],
    );
    assert_eq!(missing_env.status.code(), Some(2));

    // https:// rejected with exit 2 and actionable guidance
    let https_file = root.join("https.yaml");
    fs::write(
        &https_file,
        format!(
            "schema: canton-rs.deploy/1\nproject:\n  builder: none\n  dars: [\"{}\"]\nprofiles:\n  localnet:\n    participants:\n      - name: p1\n        json_api_url: \"https://devnet.example.com:443\"\n",
            sample_dar().display()
        ),
    )
    .expect("write https manifest");
    let https_out = run_cli(
        &xdg,
        &[
            "deploy",
            "--file",
            &https_file.display().to_string(),
            "--no-build",
        ],
        &[],
    );
    assert_eq!(https_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&https_out.stderr).contains("HTTPS"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn deploy_eco2_02_03_04_and_nc_e2_1_3_4_live_daemon_pipeline() {
    let root = unique_root("live-open");
    let xdg = root.join("xdg");
    let ports = alloc_ephemeral_ports(5);
    let p1_port = ports[3];
    let inst_name = "eco2-open";
    let daemon_yaml = write_daemon_manifest(&root.join("daemon"), inst_name, &ports);

    let up = run_cli(
        &xdg,
        &[
            "daemon",
            "up",
            "--name",
            inst_name,
            "-f",
            &daemon_yaml.display().to_string(),
            "--state-in-files",
            "-d",
        ],
        &[],
    );
    let _guard = DaemonGuard {
        root: root.clone(),
        xdg: xdg.clone(),
        name: inst_name.to_string(),
        ports,
    };
    assert!(
        up.status.success(),
        "daemon up failed: stdout={} stderr={}",
        String::from_utf8_lossy(&up.stdout),
        String::from_utf8_lossy(&up.stderr)
    );
    wait_ready(p1_port, Duration::from_secs(30));

    let project_dir = root.join("project");
    fs::create_dir_all(&project_dir).expect("mkdir project");
    let deploy_yaml = project_dir.join("canton-deploy.yaml");
    fs::write(
        &deploy_yaml,
        format!(
            r#"schema: canton-rs.deploy/1
project:
  builder: none
  dars:
    - "{sample}"
    - "{script_dar}"
profiles:
  localnet:
    daemon_instance: "{inst_name}"
    upgrade_check: true
    parties:
      - hint: Issuer
        participant: p1
        annotations:
          role: issuer
      - hint: Investor
        participant: p1
    users:
      - id: app_backend
        participant: p1
        primary_party: Issuer
        act_as: [Issuer, Investor]
        read_as: [Investor]
        participant_admin: false
    scripts:
      - dar: "{script_dar}"
        script_name: Scripts:createThenQuery
        participant: p1
        user_id: participant_admin
        run_once_key: init-v1
"#,
            sample = sample_dar().display(),
            script_dar = script_host_dar().display(),
        ),
    )
    .expect("write deploy yaml");

    let (_, initial_pkgs) = http_json(p1_port, "GET", "/v2/packages", None);
    let (_, initial_parties) = http_json(p1_port, "GET", "/v2/parties", None);
    let (_, initial_end) = http_json(p1_port, "GET", "/v2/state/ledger-end", None);

    // ECO2-04: --dry-run --format json is deterministic and mutates nothing
    let dry1 = run_cli(
        &xdg,
        &[
            "deploy",
            "--profile",
            "localnet",
            "--file",
            &deploy_yaml.display().to_string(),
            "--dry-run",
            "--no-build",
            "--format",
            "json",
        ],
        &[],
    );
    assert!(
        dry1.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry1.stderr)
    );
    let dry2 = run_cli(
        &xdg,
        &[
            "deploy",
            "--profile",
            "localnet",
            "--file",
            &deploy_yaml.display().to_string(),
            "--dry-run",
            "--no-build",
            "--format",
            "json",
        ],
        &[],
    );
    assert!(dry2.status.success());
    assert_eq!(
        dry1.stdout, dry2.stdout,
        "dry-run JSON must be deterministic"
    );
    let dry_json: Json = serde_json::from_slice(&dry1.stdout).expect("parse dry-run json");
    assert_eq!(dry_json["schema"], "canton-rs.deploy-plan/1");
    assert_eq!(dry_json["dryRun"], true);
    assert!(!project_dir
        .join(".canton-deploy/localnet.lock.json")
        .exists());
    assert_eq!(
        http_json(p1_port, "GET", "/v2/packages", None).1,
        initial_pkgs
    );
    assert_eq!(
        http_json(p1_port, "GET", "/v2/parties", None).1,
        initial_parties
    );
    assert_eq!(
        http_json(p1_port, "GET", "/v2/state/ledger-end", None).1,
        initial_end
    );

    // NC-E2-1: missing DAR (exit=2) and tampered DAR (exit=3) leave participant packages untouched
    let missing_dar_yaml = project_dir.join("missing-dar.yaml");
    fs::write(
        &missing_dar_yaml,
        format!(
            "schema: canton-rs.deploy/1\nproject:\n  builder: none\n  dars: [\"./no-such.dar\"]\nprofiles:\n  localnet:\n    daemon_instance: \"{inst_name}\"\n"
        ),
    )
    .expect("write missing dar yaml");
    let miss_out = run_cli(
        &xdg,
        &[
            "deploy",
            "--file",
            &missing_dar_yaml.display().to_string(),
            "--no-build",
        ],
        &[],
    );
    assert_eq!(miss_out.status.code(), Some(2));

    let tampered_dar = project_dir.join("tampered.dar");
    build_tampered_dar(&tampered_dar);
    let tampered_yaml = project_dir.join("tampered-dar.yaml");
    fs::write(
        &tampered_yaml,
        format!(
            "schema: canton-rs.deploy/1\nproject:\n  builder: none\n  dars: [\"{}\"]\nprofiles:\n  localnet:\n    daemon_instance: \"{inst_name}\"\n",
            tampered_dar.display()
        ),
    )
    .expect("write tampered yaml");
    let tamper_out = run_cli(
        &xdg,
        &[
            "deploy",
            "--file",
            &tampered_yaml.display().to_string(),
            "--no-build",
        ],
        &[],
    );
    assert_eq!(
        tamper_out.status.code(),
        Some(3),
        "tampered DAR must exit 3, stderr={}",
        String::from_utf8_lossy(&tamper_out.stderr)
    );
    assert_eq!(
        http_json(p1_port, "GET", "/v2/packages", None).1,
        initial_pkgs
    );

    // NC-E2-4: invalid partyIdHint `Bad@Party` rejected with exit=2
    let bad_party_yaml = project_dir.join("bad-party.yaml");
    fs::write(
        &bad_party_yaml,
        format!(
            "schema: canton-rs.deploy/1\nproject:\n  builder: none\n  dars: [\"{}\"]\nprofiles:\n  localnet:\n    daemon_instance: \"{inst_name}\"\n    parties:\n      - hint: \"Bad@Party\"\n        participant: p1\n",
            sample_dar().display()
        ),
    )
    .expect("write bad party yaml");
    let bad_party_out = run_cli(
        &xdg,
        &[
            "deploy",
            "--file",
            &bad_party_yaml.display().to_string(),
            "--no-build",
        ],
        &[],
    );
    assert_eq!(bad_party_out.status.code(), Some(2));
    assert_eq!(
        http_json(p1_port, "GET", "/v2/parties", None).1,
        initial_parties
    );

    // ECO2-02: 1st full apply
    let run1 = run_cli(
        &xdg,
        &[
            "deploy",
            "--profile",
            "localnet",
            "--file",
            &deploy_yaml.display().to_string(),
            "--no-build",
            "--format",
            "json",
        ],
        &[],
    );
    assert!(
        run1.status.success(),
        "1st deploy failed: stdout={} stderr={}",
        String::from_utf8_lossy(&run1.stdout),
        String::from_utf8_lossy(&run1.stderr)
    );
    let run1_json: Json = serde_json::from_slice(&run1.stdout).expect("parse run1 json");
    assert_eq!(run1_json["dryRun"], false);
    assert!(
        run1_json["steps"]
            .as_array()
            .expect("steps")
            .iter()
            .all(|s| s["action"] == "create"),
        "all steps on fresh participant should be create: {run1_json}"
    );

    let end_after_1 = http_json(p1_port, "GET", "/v2/state/ledger-end", None).1["offset"]
        .as_u64()
        .expect("ledger end u64");
    assert!(end_after_1 > 0, "init script should advance ledger_end");
    let parties_after_1 = http_json(p1_port, "GET", "/v2/parties", None).1["partyDetails"]
        .as_array()
        .expect("parties array")
        .len();
    let rights_after_1 = http_json(p1_port, "GET", "/v2/users/app_backend/rights", None).1
        ["rights"]
        .as_array()
        .expect("rights array")
        .len();
    assert_eq!(rights_after_1, 3, "expected 2 act_as + 1 read_as rights");

    let lock_path = project_dir.join(".canton-deploy/localnet.lock.json");
    assert!(lock_path.is_file(), "lock file must exist after apply");

    // ECO2-03: 2nd identical apply must be 100% no-op (`skip`) with zero state mutation
    let run2 = run_cli(
        &xdg,
        &[
            "deploy",
            "--profile",
            "localnet",
            "--file",
            &deploy_yaml.display().to_string(),
            "--no-build",
            "--format",
            "json",
        ],
        &[],
    );
    assert!(
        run2.status.success(),
        "2nd deploy failed: stderr={}",
        String::from_utf8_lossy(&run2.stderr)
    );
    let run2_json: Json = serde_json::from_slice(&run2.stdout).expect("parse run2 json");
    assert!(
        run2_json["steps"]
            .as_array()
            .expect("steps")
            .iter()
            .all(|s| s["action"] == "skip"),
        "expected every step skipped on 2nd run: {run2_json}"
    );
    assert_eq!(
        http_json(p1_port, "GET", "/v2/state/ledger-end", None).1["offset"].as_u64(),
        Some(end_after_1),
        "ledger_end must not change on idempotent 2nd deploy"
    );
    assert_eq!(
        http_json(p1_port, "GET", "/v2/parties", None).1["partyDetails"]
            .as_array()
            .expect("parties")
            .len(),
        parties_after_1
    );
    assert_eq!(
        http_json(p1_port, "GET", "/v2/users/app_backend/rights", None).1["rights"]
            .as_array()
            .expect("rights")
            .len(),
        rights_after_1
    );

    // `deploy status --format json` also reports all steps as skipped
    let status_out = run_cli(
        &xdg,
        &[
            "deploy",
            "status",
            "--profile",
            "localnet",
            "--file",
            &deploy_yaml.display().to_string(),
            "--format",
            "json",
        ],
        &[],
    );
    assert!(status_out.status.success());
    let status_json: Json = serde_json::from_slice(&status_out.stdout).expect("parse status json");
    assert!(status_json["steps"]
        .as_array()
        .expect("steps")
        .iter()
        .all(|s| s["action"] == "skip"));

    // Valid upgrade via deploy: upg-1.0.0 -> upg-2.0.0
    let upg_dir = root.join("upg");
    fs::create_dir_all(&upg_dir).expect("mkdir upg");
    let upg1_yaml = upg_dir.join("upg1.yaml");
    fs::write(
        &upg1_yaml,
        format!(
            "schema: canton-rs.deploy/1\nproject:\n  builder: none\n  dars: [\"{}\"]\nprofiles:\n  localnet:\n    daemon_instance: \"{inst_name}\"\n    upgrade_check: true\n",
            upg_dar("upg-1.0.0.dar").display()
        ),
    )
    .expect("write upg1");
    let upg1_out = run_cli(
        &xdg,
        &[
            "deploy",
            "--file",
            &upg1_yaml.display().to_string(),
            "--no-build",
        ],
        &[],
    );
    assert!(
        upg1_out.status.success(),
        "upg-1.0.0 deploy failed: {}",
        String::from_utf8_lossy(&upg1_out.stderr)
    );
    let upg2_yaml = upg_dir.join("upg2.yaml");
    fs::write(
        &upg2_yaml,
        format!(
            "schema: canton-rs.deploy/1\nproject:\n  builder: none\n  dars: [\"{}\"]\nprofiles:\n  localnet:\n    daemon_instance: \"{inst_name}\"\n    upgrade_check: true\n",
            upg_dar("upg-2.0.0.dar").display()
        ),
    )
    .expect("write upg2");
    let upg2_out = run_cli(
        &xdg,
        &[
            "deploy",
            "--file",
            &upg2_yaml.display().to_string(),
            "--no-build",
        ],
        &[],
    );
    assert!(
        upg2_out.status.success(),
        "upg-2.0.0 deploy failed: {}",
        String::from_utf8_lossy(&upg2_out.stderr)
    );

    // NC-E2-3: deploy sdx006-v1, then attempt incompatible sdx006-v3-dropfield -> blocked BEFORE upload
    let v1_yaml = upg_dir.join("v1.yaml");
    fs::write(
        &v1_yaml,
        format!(
            "schema: canton-rs.deploy/1\nproject:\n  builder: none\n  dars: [\"{}\"]\nprofiles:\n  localnet:\n    daemon_instance: \"{inst_name}\"\n    upgrade_check: true\n",
            sdx006_dar("sdx006-v1").display()
        ),
    )
    .expect("write v1");
    let v1_out = run_cli(
        &xdg,
        &[
            "deploy",
            "--file",
            &v1_yaml.display().to_string(),
            "--no-build",
        ],
        &[],
    );
    assert!(
        v1_out.status.success(),
        "sdx006-v1 deploy failed: {}",
        String::from_utf8_lossy(&v1_out.stderr)
    );
    let pkgs_before_bad_upg = http_json(p1_port, "GET", "/v2/packages", None).1;

    let v3_yaml = upg_dir.join("v3.yaml");
    fs::write(
        &v3_yaml,
        format!(
            "schema: canton-rs.deploy/1\nproject:\n  builder: none\n  dars: [\"{}\"]\nprofiles:\n  localnet:\n    daemon_instance: \"{inst_name}\"\n    upgrade_check: true\n",
            sdx006_dar("sdx006-v3-dropfield").display()
        ),
    )
    .expect("write v3");
    let v3_out = run_cli(
        &xdg,
        &[
            "deploy",
            "--file",
            &v3_yaml.display().to_string(),
            "--no-build",
        ],
        &[],
    );
    assert_eq!(
        v3_out.status.code(),
        Some(2),
        "incompatible upgrade must exit 2, stderr={}",
        String::from_utf8_lossy(&v3_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&v3_out.stderr).contains("NOT_VALID_UPGRADE_PACKAGE"),
        "expected NOT_VALID_UPGRADE_PACKAGE, got: {}",
        String::from_utf8_lossy(&v3_out.stderr)
    );
    assert_eq!(
        http_json(p1_port, "GET", "/v2/packages", None).1,
        pkgs_before_bad_upg,
        "participant packages must remain unchanged after blocked upgrade"
    );
}

#[test]
fn deploy_eco2_05_and_nc_e2_4_dev_auth_daemon_pipeline() {
    let root = unique_root("live-devauth");
    let xdg = root.join("xdg");
    let ports = alloc_ephemeral_ports(5);
    let p1_port = ports[3];
    let inst_name = "eco2-auth";
    let daemon_yaml = write_daemon_manifest(&root.join("daemon"), inst_name, &ports);

    let up = run_cli(
        &xdg,
        &[
            "daemon",
            "up",
            "--name",
            inst_name,
            "-f",
            &daemon_yaml.display().to_string(),
            "--state-in-files",
            "--dev-auth",
            "-d",
        ],
        &[],
    );
    let _guard = DaemonGuard {
        root: root.clone(),
        xdg: xdg.clone(),
        name: inst_name.to_string(),
        ports,
    };
    assert!(
        up.status.success(),
        "dev-auth daemon up failed: stdout={} stderr={}",
        String::from_utf8_lossy(&up.stdout),
        String::from_utf8_lossy(&up.stderr)
    );
    wait_ready(p1_port, Duration::from_secs(30));

    let project_dir = root.join("project");
    fs::create_dir_all(&project_dir).expect("mkdir project");

    // NC-E2-4: unauthorized Bearer token must fail explicitly with zero plaintext token in output/lock
    let bad_token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJub2JvZHkiLCJleHAiOjk5OTk5OTk5OTl9.invalid-token-sentinel-773311";
    let bad_auth_yaml = project_dir.join("bad-auth.yaml");
    fs::write(
        &bad_auth_yaml,
        format!(
            r#"schema: canton-rs.deploy/1
project:
  builder: none
  dars: ["{sample}"]
profiles:
  localnet:
    participants:
      - name: p1
        json_api_url: "http://127.0.0.1:{p1_port}"
        token_env: CANTON_DEPLOY_TEST_BAD_TOKEN
    parties:
      - hint: Issuer
        participant: p1
"#,
            sample = sample_dar().display()
        ),
    )
    .expect("write bad auth yaml");
    let bad_out = run_cli(
        &xdg,
        &[
            "deploy",
            "--file",
            &bad_auth_yaml.display().to_string(),
            "--no-build",
        ],
        &[("CANTON_DEPLOY_TEST_BAD_TOKEN", bad_token)],
    );
    assert!(
        !bad_out.status.success(),
        "unauthorized bearer token must fail"
    );
    let bad_stdout = String::from_utf8_lossy(&bad_out.stdout);
    let bad_stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(!bad_stdout.contains(bad_token), "token leaked to stdout");
    assert!(!bad_stderr.contains(bad_token), "token leaked to stderr");
    assert!(
        bad_stderr.contains("401") || bad_stderr.contains("403"),
        "expected HTTP 401/403 error, got: {bad_stderr}"
    );
    assert!(
        !project_dir
            .join(".canton-deploy/localnet.lock.json")
            .exists(),
        "failed auth must not create lock file"
    );

    // ECO2-05 (Part A): automatic loopback creds.rs dev-auth token across all 5 stages
    let auto_yaml = project_dir.join("canton-deploy.yaml");
    fs::write(
        &auto_yaml,
        format!(
            r#"schema: canton-rs.deploy/1
project:
  builder: none
  dars:
    - "{sample}"
    - "{script_dar}"
profiles:
  localnet:
    daemon_instance: "{inst_name}"
    upgrade_check: true
    parties:
      - hint: Issuer
        participant: p1
      - hint: Investor
        participant: p1
    users:
      - id: app_backend
        participant: p1
        primary_party: Issuer
        act_as: [Issuer, Investor]
        read_as: [Investor]
        participant_admin: true
    scripts:
      - dar: "{script_dar}"
        script_name: Scripts:oneParty
        participant: p1
        user_id: app_backend
        run_once_key: init-auth-v1
"#,
            sample = sample_dar().display(),
            script_dar = script_host_dar().display(),
        ),
    )
    .expect("write auto dev-auth yaml");

    let run1 = run_cli(
        &xdg,
        &[
            "deploy",
            "--file",
            &auto_yaml.display().to_string(),
            "--no-build",
            "--format",
            "json",
        ],
        &[],
    );
    assert!(
        run1.status.success(),
        "dev-auth deploy run1 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&run1.stdout),
        String::from_utf8_lossy(&run1.stderr)
    );

    // Verify lock file exists, has 0600 permissions on Unix, and stores ZERO JWT/dev-jwt.key secrets
    let lock_path = project_dir.join(".canton-deploy/localnet.lock.json");
    let lock_raw = fs::read_to_string(&lock_path).expect("read lock file");
    let dev_key = fs::read_to_string(
        xdg.join("canton-rs/instances")
            .join(inst_name)
            .join("dev-jwt.key"),
    )
    .expect("read dev-jwt.key");
    let dev_key_trimmed = dev_key.trim();
    assert!(!lock_raw.contains("eyJ"), "lock file must not contain JWTs");
    assert!(
        !lock_raw.contains(dev_key_trimmed),
        "lock file must not contain dev-jwt.key"
    );
    #[cfg(unix)]
    {
        let mode = fs::metadata(&lock_path)
            .expect("lock metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "lock file must be 0600");
    }

    // ECO2-05 (Part B): explicit `token_env` obtained via `daemon creds` passes cleanly & idempotently
    let creds_out = run_cli(
        &xdg,
        &[
            "daemon",
            "creds",
            "--name",
            inst_name,
            "--user",
            "participant_admin",
            "--format",
            "json",
        ],
        &[],
    );
    assert!(creds_out.status.success(), "daemon creds failed");
    let creds_json: Json = serde_json::from_slice(&creds_out.stdout).expect("parse creds json");
    let valid_token = creds_json["token"].as_str().expect("token string");

    let explicit_yaml = project_dir.join("explicit-token.yaml");
    fs::write(
        &explicit_yaml,
        format!(
            r#"schema: canton-rs.deploy/1
project:
  builder: none
  dars:
    - "{sample}"
    - "{script_dar}"
profiles:
  localnet:
    participants:
      - name: p1
        json_api_url: "http://127.0.0.1:{p1_port}"
        token_env: CANTON_DEPLOY_TEST_VALID_TOKEN
    upgrade_check: true
    parties:
      - hint: Issuer
        participant: p1
      - hint: Investor
        participant: p1
    users:
      - id: app_backend
        participant: p1
        primary_party: Issuer
        act_as: [Issuer, Investor]
        read_as: [Investor]
        participant_admin: true
    scripts:
      - dar: "{script_dar}"
        script_name: Scripts:pureScript
        participant: p1
        user_id: participant_admin
        run_once_key: init-token-env-v1
"#,
            sample = sample_dar().display(),
            script_dar = script_host_dar().display(),
        ),
    )
    .expect("write explicit token yaml");

    let run_tok = run_cli(
        &xdg,
        &[
            "deploy",
            "--file",
            &explicit_yaml.display().to_string(),
            "--no-build",
            "--format",
            "json",
        ],
        &[("CANTON_DEPLOY_TEST_VALID_TOKEN", valid_token)],
    );
    assert!(
        run_tok.status.success(),
        "token_env deploy failed: stdout={} stderr={}",
        String::from_utf8_lossy(&run_tok.stdout),
        String::from_utf8_lossy(&run_tok.stderr)
    );
    let lock_after_tok = fs::read_to_string(&lock_path).expect("read lock after token_env");
    assert!(
        !lock_after_tok.contains(valid_token),
        "explicit token_env value must never appear in lock file"
    );
}

fn read_spy_http_request(stream: &mut TcpStream) -> (String, String) {
    let mut raw = Vec::new();
    let mut tmp = [0u8; 1024];
    let mut header_end = None;
    let mut content_len = 0usize;
    while let Ok(n) = stream.read(&mut tmp) {
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
        if header_end.is_none() {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let head = String::from_utf8_lossy(&raw[..pos]);
                for line in head.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
        }
        if let Some(end) = header_end {
            if raw.len() >= end + content_len {
                break;
            }
        }
    }
    let text = String::from_utf8_lossy(&raw);
    let mut parts = text.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    (method, path)
}

#[test]
fn deploy_nc_e2_5_dry_run_and_status_send_zero_writes_to_spy_server() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind spy server");
    let port = listener.local_addr().expect("addr").port();
    let requests: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let reqs_srv = Arc::clone(&requests);

    // 4 read-only requests for `--dry-run` + 4 read-only requests for `deploy status` = 8 total.
    let srv = thread::spawn(move || {
        for _ in 0..8 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let (method, path) = read_spy_http_request(&mut stream);
            reqs_srv
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((method.clone(), path.clone()));

            let (status_line, body): (&str, Json) = match (method.as_str(), path.as_str()) {
                ("GET", "/v2/packages") => ("200 OK", json!({ "packageIds": [] })),
                ("POST", "/v2/package-vetting/list") => ("200 OK", json!({ "vettedPackages": [] })),
                ("GET", "/v2/parties") => {
                    ("200 OK", json!({ "partyDetails": [], "nextPageToken": "" }))
                }
                ("GET", "/v2/users/app_backend") => (
                    "404 Not Found",
                    json!({ "code": "USER_NOT_FOUND", "cause": "missing" }),
                ),
                _ => (
                    "500 Internal Server Error",
                    json!({ "code": "WRITE_FORBIDDEN", "cause": path }),
                ),
            };
            let payload = body.to_string();
            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    });

    let root = unique_root("dry-spy");
    let xdg = root.join("xdg");
    let yaml_path = root.join("canton-deploy.yaml");
    fs::write(
        &yaml_path,
        format!(
            r#"schema: canton-rs.deploy/1
project:
  builder: none
  dars: ["{}"]
profiles:
  localnet:
    participants:
      - name: p1
        json_api_url: "http://127.0.0.1:{port}"
    parties:
      - hint: Issuer
        participant: p1
    users:
      - id: app_backend
        participant: p1
        primary_party: Issuer
        act_as: [Issuer]
"#,
            sample_dar().display()
        ),
    )
    .expect("write spy deploy yaml");

    let dry_out = run_cli(
        &xdg,
        &[
            "deploy",
            "--file",
            &yaml_path.display().to_string(),
            "--dry-run",
            "--no-build",
            "--format",
            "json",
        ],
        &[],
    );
    assert!(
        dry_out.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );

    let status_out = run_cli(
        &xdg,
        &[
            "deploy",
            "status",
            "--file",
            &yaml_path.display().to_string(),
            "--format",
            "json",
        ],
        &[],
    );
    assert!(
        status_out.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    assert_eq!(dry_out.stdout, status_out.stdout);
    assert!(!root.join(".canton-deploy/localnet.lock.json").exists());
    assert!(srv.join().is_ok());

    let seen = requests.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert_eq!(seen.len(), 8);
    for (method, path) in &seen {
        assert!(
            method == "GET" || (method == "POST" && path == "/v2/package-vetting/list"),
            "unexpected non-read request during dry-run/status: {method} {path}"
        );
    }

    let _ = fs::remove_dir_all(&root);
}
