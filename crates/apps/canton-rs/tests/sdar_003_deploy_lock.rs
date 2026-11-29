//! L2 black-box integration & negative-control tests for `S-DAR-003`
//! (`canton-rs deploy` remote DAR lockfile pinning, `--offline`, `--frozen-lockfile`, and zero-secret lock hygiene).
//!
//! Covers:
//! - `DAR3-01`: Remote `gh:` DAR in `canton-deploy.yaml` -> `deploy --dry-run --format json` (no lock write)
//!   -> `deploy` applies & writes `remoteDars` (`resolvedUrl`, `sha256`, `mainPackageId`) to `lock.json`
//!   -> stop mock server -> `deploy --offline --frozen-lockfile` succeeds idempotently (0 writes, 0 network calls).
//! - `NC-DAR3-1`: Missing remote lock entry under `--frozen-lockfile` -> `exit 3` (`EXIT_MISMATCH`), 0 ledger changes;
//!   swapped remote bytes (valid different DAR AND tampered bytes) under `--frozen-lockfile --refresh` and cleared-cache
//!   `--frozen-lockfile` -> `exit 3`, 0 ledger changes, 0 cache pollution; non-frozen drift emits stderr warning while
//!   keeping `--format json` stdout strictly valid JSON.
//! - `NC-DAR3-2`: `GITHUB_TOKEN` and `GH_TOKEN` never appear in `lock.json`, `--dry-run --format json` plan,
//!   cache `index.json`, stdout, or stderr (on both success and error paths).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::Value as Json;
use sha2::{Digest, Sha256};

const EXIT_MISMATCH: i32 = 3;
const SAMPLE_DAR_EXPECTED_BYTES: u64 = 258_649;
const PROTECTED_HUB_PORTS: [u16; 5] = [3080, 3901, 6432, 6501, 6502];

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
    let meta = fs::metadata(&p).expect("stat sample-contract.dar");
    assert_eq!(
        meta.len(),
        SAMPLE_DAR_EXPECTED_BYTES,
        "pinned fixture contracts/target/sample-contract.dar must remain 258,649 bytes"
    );
    p
}

fn script_host_dar() -> PathBuf {
    let p = repo_root().join("tests/oracle/script-host/script-host.dar");
    assert!(p.is_file(), "script-host.dar must exist");
    p
}

fn upg1_dar() -> PathBuf {
    let p = repo_root().join("tests/oracle/upgrade/upg-1.0.0.dar");
    assert!(p.is_file(), "upg-1.0.0.dar must exist");
    p
}

fn unique_root(tag: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let root =
        std::env::temp_dir().join(format!("sdar003-deploy-{tag}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("xdg")).expect("mkdir xdg");
    root
}

fn bind_ephemeral_loopback_listener() -> (TcpListener, u16) {
    loop {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        let port = listener.local_addr().expect("listener local_addr").port();
        if !PROTECTED_HUB_PORTS.contains(&port) {
            return (listener, port);
        }
    }
}

fn alloc_ephemeral_ports(count: usize) -> Vec<u16> {
    let mut listeners = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
    let mut seen = BTreeSet::new();
    while ports.len() < count {
        let (l, port) = bind_ephemeral_loopback_listener();
        if !seen.insert(port) {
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
synchronizer: sdar003-sync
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

fn run_cli(
    xdg_state_home: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    remove_env: &[&str],
) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .env("XDG_STATE_HOME", xdg_state_home)
        .env("CANTON_RS_DETACH_TIMEOUT_SECS", "90");
    for k in remove_env {
        cmd.env_remove(k);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output()
        .unwrap_or_else(|e| panic!("failed to run canton-rs {:?}: {e}", args))
}

fn http_json(port: u16, method: &str, path: &str) -> (u16, Json) {
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("socket addr");
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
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

fn start_ephemeral_daemon(tag: &str, inst_name: &str) -> (DaemonGuard, u16) {
    let root = unique_root(tag);
    let xdg = root.join("xdg");
    let ports = alloc_ephemeral_ports(5);
    let p1_port = ports[3];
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
        &[],
    );
    let guard = DaemonGuard {
        root,
        xdg,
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
    (guard, p1_port)
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    path: String,
    headers: BTreeMap<String, String>,
}

struct MockDarServer {
    port: u16,
    stop_flag: Arc<AtomicBool>,
    request_count: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    payload: Arc<Mutex<Option<Vec<u8>>>>,
    thread: Option<JoinHandle<()>>,
}

impl MockDarServer {
    fn start(expected_path: &'static str, initial_bytes: Vec<u8>) -> Self {
        let (listener, port) = bind_ephemeral_loopback_listener();
        listener
            .set_nonblocking(true)
            .expect("set mock listener nonblocking");

        let stop_flag = Arc::new(AtomicBool::new(false));
        let request_count = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let payload = Arc::new(Mutex::new(Some(initial_bytes)));

        let thread_stop = Arc::clone(&stop_flag);
        let thread_count = Arc::clone(&request_count);
        let thread_reqs = Arc::clone(&requests);
        let thread_payload = Arc::clone(&payload);

        let handle = thread::spawn(move || {
            while !thread_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        thread_count.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        if let Some(req) = read_http_request(&mut stream) {
                            thread_reqs
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push(req.clone());
                            let body_opt = if req.path == expected_path {
                                thread_payload
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .clone()
                            } else {
                                None
                            };
                            match body_opt {
                                Some(body) => {
                                    let head = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        body.len()
                                    );
                                    let _ = stream.write_all(head.as_bytes());
                                    let _ = stream.write_all(&body);
                                }
                                None => {
                                    let msg = b"not found";
                                    let head = format!(
                                        "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        msg.len()
                                    );
                                    let _ = stream.write_all(head.as_bytes());
                                    let _ = stream.write_all(msg);
                                }
                            }
                            let _ = stream.flush();
                            let _ = stream.shutdown(std::net::Shutdown::Both);
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            port,
            stop_flag,
            request_count,
            requests,
            payload,
            thread: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn request_count(&self) -> usize {
        self.request_count.load(Ordering::SeqCst)
    }

    fn recorded_requests(&self) -> Vec<RecordedRequest> {
        self.requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn set_bytes(&self, bytes: Option<Vec<u8>>) {
        *self.payload.lock().unwrap_or_else(|e| e.into_inner()) = bytes;
    }

    fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for MockDarServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn read_http_request(stream: &mut TcpStream) -> Option<RecordedRequest> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
        match stream.read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return None,
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let path = request_line.split_whitespace().nth(1)?.to_string();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Some(RecordedRequest { path, headers })
}

fn count_cached_blobs(cache_dir: &Path) -> usize {
    let blobs_dir = cache_dir.join("blobs").join("sha256");
    if !blobs_dir.is_dir() {
        return 0;
    }
    fs::read_dir(blobs_dir)
        .expect("read blobs dir")
        .filter_map(Result::ok)
        .filter(|e| e.path().is_file())
        .count()
}

#[test]
fn deploy_sdar3_01_remote_lock_pin_and_offline_frozen_idempotent() {
    let (guard, p1_port) = start_ephemeral_daemon("dar3-01", "sdar3-01");
    let sample_path = sample_dar();
    let sample_bytes = fs::read(&sample_path).expect("read sample-contract.dar");
    let sample_sha = hex::encode(Sha256::digest(&sample_bytes));
    let sample_pkg_id = lf_archive::load_dar_file_allow_dev(&sample_path)
        .expect("load sample dar")
        .archive
        .main_package_id;

    let mut mock = MockDarServer::start(
        "/org/repo/releases/download/v1.0.0/sample-contract.dar",
        sample_bytes,
    );
    let cache_dir = guard.root.join("dar-cache");
    let project_dir = guard.root.join("project");
    fs::create_dir_all(&project_dir).expect("mkdir project");

    let remote_spec = "gh:org/repo@v1.0.0/sample-contract.dar";
    let deploy_yaml = project_dir.join("canton-deploy.yaml");
    fs::write(
        &deploy_yaml,
        format!(
            r#"schema: canton-rs.deploy/1
project:
  builder: none
  dars:
    - "{remote_spec}"
profiles:
  localnet:
    daemon_instance: "sdar3-01"
    upgrade_check: true
    parties:
      - hint: Issuer
        participant: p1
    users:
      - id: app_backend
        participant: p1
        primary_party: Issuer
        act_as: [Issuer]
"#
        ),
    )
    .expect("write deploy manifest");

    let base_url = mock.base_url();
    let online_env = [
        ("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1"),
        ("CANTON_RS_GH_BASE_URL", base_url.as_str()),
    ];
    let deploy_yaml_str = deploy_yaml.display().to_string();
    let cache_dir_str = cache_dir.display().to_string();

    // 1. `--dry-run --format json` resolves remote DAR without mutating ledger or creating lock.json
    let (_, initial_pkgs) = http_json(p1_port, "GET", "/v2/packages");
    let dry = run_cli(
        &guard.xdg,
        &[
            "deploy",
            "--profile",
            "localnet",
            "--file",
            &deploy_yaml_str,
            "--dry-run",
            "--no-build",
            "--cache-dir",
            &cache_dir_str,
            "--format",
            "json",
        ],
        &online_env,
        &["GITHUB_TOKEN", "GH_TOKEN"],
    );
    assert!(
        dry.status.success(),
        "dry-run failed: stderr={}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: Json = serde_json::from_slice(&dry.stdout).expect("parse dry-run json");
    assert_eq!(dry_json["dryRun"], true);
    let lock_path = project_dir.join(".canton-deploy/localnet.lock.json");
    assert!(!lock_path.exists(), "--dry-run must never write lock.json");
    assert_eq!(
        http_json(p1_port, "GET", "/v2/packages").1,
        initial_pkgs,
        "--dry-run must not upload packages"
    );
    assert_eq!(mock.request_count(), 1, "expected 1 remote DAR fetch");

    // 2. Real `deploy` applies cleanly and writes `remoteDars` to `lock.json` (0600 perms)
    let apply = run_cli(
        &guard.xdg,
        &[
            "deploy",
            "--profile",
            "localnet",
            "--file",
            &deploy_yaml_str,
            "--no-build",
            "--cache-dir",
            &cache_dir_str,
            "--format",
            "json",
        ],
        &online_env,
        &["GITHUB_TOKEN", "GH_TOKEN"],
    );
    assert!(
        apply.status.success(),
        "apply failed: stdout={} stderr={}",
        String::from_utf8_lossy(&apply.stdout),
        String::from_utf8_lossy(&apply.stderr)
    );
    let apply_json: Json = serde_json::from_slice(&apply.stdout).expect("parse apply json");
    assert_eq!(apply_json["dryRun"], false);
    assert!(
        apply_json["steps"]
            .as_array()
            .expect("steps")
            .iter()
            .all(|s| s["action"] == "create"),
        "expected all create steps on fresh apply: {apply_json}"
    );
    assert!(lock_path.is_file(), "lock.json must exist after apply");
    #[cfg(unix)]
    {
        let mode = fs::metadata(&lock_path)
            .expect("stat lock")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "lock.json must be 0600");
    }

    let lock_raw = fs::read_to_string(&lock_path).expect("read lock.json");
    let lock_json: Json = serde_json::from_str(&lock_raw).expect("parse lock.json");
    let locked_remote = &lock_json["remoteDars"][remote_spec];
    assert_eq!(
        locked_remote["resolvedUrl"],
        format!("{base_url}/org/repo/releases/download/v1.0.0/sample-contract.dar")
    );
    assert_eq!(locked_remote["sha256"], sample_sha);
    assert_eq!(locked_remote["mainPackageId"], sample_pkg_id);

    // 3. Stop mock server completely and snapshot participant state
    mock.stop();
    let count_after_stop = mock.request_count();
    let (_, pkgs_after_apply) = http_json(p1_port, "GET", "/v2/packages");
    let (_, parties_after_apply) = http_json(p1_port, "GET", "/v2/parties");
    let (_, end_after_apply) = http_json(p1_port, "GET", "/v2/state/ledger-end");

    // 4. `deploy --offline --frozen-lockfile` succeeds idempotently with 0 writes & 0 network calls
    //    even without CANTON_RS_GH_BASE_URL / CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP!
    let offline_apply = run_cli(
        &guard.xdg,
        &[
            "deploy",
            "--profile",
            "localnet",
            "--file",
            &deploy_yaml_str,
            "--offline",
            "--frozen-lockfile",
            "--no-build",
            "--cache-dir",
            &cache_dir_str,
            "--format",
            "json",
        ],
        &[],
        &[
            "CANTON_RS_GH_BASE_URL",
            "CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP",
            "GITHUB_TOKEN",
            "GH_TOKEN",
        ],
    );
    assert!(
        offline_apply.status.success(),
        "offline frozen apply failed: stdout={} stderr={}",
        String::from_utf8_lossy(&offline_apply.stdout),
        String::from_utf8_lossy(&offline_apply.stderr)
    );
    let offline_json: Json =
        serde_json::from_slice(&offline_apply.stdout).expect("parse offline json");
    assert!(
        offline_json["steps"]
            .as_array()
            .expect("steps")
            .iter()
            .all(|s| s["action"] == "skip"),
        "expected all steps skipped on idempotent offline frozen deploy: {offline_json}"
    );
    assert_eq!(mock.request_count(), count_after_stop);
    assert_eq!(
        http_json(p1_port, "GET", "/v2/packages").1,
        pkgs_after_apply
    );
    assert_eq!(
        http_json(p1_port, "GET", "/v2/parties").1,
        parties_after_apply
    );
    assert_eq!(
        http_json(p1_port, "GET", "/v2/state/ledger-end").1,
        end_after_apply
    );
    assert_eq!(
        fs::read_to_string(&lock_path).expect("re-read lock.json"),
        lock_raw,
        "idempotent offline frozen deploy must preserve lock.json verbatim"
    );

    // 5. `deploy status --offline --frozen-lockfile --format json` also succeeds cleanly
    let status_out = run_cli(
        &guard.xdg,
        &[
            "deploy",
            "status",
            "--profile",
            "localnet",
            "--file",
            &deploy_yaml_str,
            "--offline",
            "--frozen-lockfile",
            "--cache-dir",
            &cache_dir_str,
            "--format",
            "json",
        ],
        &[],
        &["CANTON_RS_GH_BASE_URL", "CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP"],
    );
    assert!(
        status_out.status.success(),
        "deploy status offline frozen failed: stderr={}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json: Json = serde_json::from_slice(&status_out.stdout).expect("parse status json");
    assert!(status_json["steps"]
        .as_array()
        .expect("steps")
        .iter()
        .all(|s| s["action"] == "skip"));
}

#[test]
fn deploy_nc_dar3_1_frozen_lockfile_rejects_remote_drift_and_missing_lock_entry() {
    let (guard, p1_port) = start_ephemeral_daemon("nc-dar3-1", "sdar3-nc1");
    let sample_bytes = fs::read(sample_dar()).expect("read sample-contract.dar");
    let alt_dar_bytes = fs::read(script_host_dar()).expect("read script-host.dar");
    let upg1_bytes = fs::read(upg1_dar()).expect("read upg-1.0.0.dar");
    assert_ne!(sample_bytes, alt_dar_bytes);

    let mock = MockDarServer::start("/org/repo/releases/download/v1.0.0/app.dar", sample_bytes);
    let cache_dir = guard.root.join("dar-cache");
    let project_dir = guard.root.join("project");
    fs::create_dir_all(&project_dir).expect("mkdir project");

    let remote_spec = "gh:org/repo@v1.0.0/app.dar";
    let deploy_yaml = project_dir.join("canton-deploy.yaml");
    fs::write(
        &deploy_yaml,
        format!(
            r#"schema: canton-rs.deploy/1
project:
  builder: none
  dars:
    - "{remote_spec}"
profiles:
  localnet:
    daemon_instance: "sdar3-nc1"
    upgrade_check: true
    parties:
      - hint: Issuer
        participant: p1
"#
        ),
    )
    .expect("write deploy yaml");

    let base_url = mock.base_url();
    let online_env = [
        ("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1"),
        ("CANTON_RS_GH_BASE_URL", base_url.as_str()),
    ];
    let deploy_yaml_str = deploy_yaml.display().to_string();
    let cache_dir_str = cache_dir.display().to_string();

    let (_, initial_pkgs) = http_json(p1_port, "GET", "/v2/packages");
    let (_, initial_parties) = http_json(p1_port, "GET", "/v2/parties");

    // A. Missing lock entry under `--frozen-lockfile` -> exit 3 BEFORE any network call or ledger write
    let missing_lock = run_cli(
        &guard.xdg,
        &[
            "deploy",
            "--profile",
            "localnet",
            "--file",
            &deploy_yaml_str,
            "--frozen-lockfile",
            "--no-build",
            "--cache-dir",
            &cache_dir_str,
        ],
        &online_env,
        &[],
    );
    assert_eq!(
        missing_lock.status.code(),
        Some(EXIT_MISMATCH),
        "missing lock entry under --frozen-lockfile must exit 3, stderr={}",
        String::from_utf8_lossy(&missing_lock.stderr)
    );
    assert_eq!(
        mock.request_count(),
        0,
        "missing lock entry under --frozen-lockfile must not hit network"
    );
    assert_eq!(http_json(p1_port, "GET", "/v2/packages").1, initial_pkgs);
    assert_eq!(http_json(p1_port, "GET", "/v2/parties").1, initial_parties);

    // B. Initial normal deploy pins `sample-contract.dar` into `lock.json`
    let first_apply = run_cli(
        &guard.xdg,
        &[
            "deploy",
            "--profile",
            "localnet",
            "--file",
            &deploy_yaml_str,
            "--no-build",
            "--cache-dir",
            &cache_dir_str,
        ],
        &online_env,
        &[],
    );
    assert!(
        first_apply.status.success(),
        "initial deploy failed: stderr={}",
        String::from_utf8_lossy(&first_apply.stderr)
    );
    let lock_path = project_dir.join(".canton-deploy/localnet.lock.json");
    let lock_before = fs::read_to_string(&lock_path).expect("read lock after first apply");
    let (_, pkgs_after_first) = http_json(p1_port, "GET", "/v2/packages");
    let (_, parties_after_first) = http_json(p1_port, "GET", "/v2/parties");
    let (_, end_after_first) = http_json(p1_port, "GET", "/v2/state/ledger-end");

    // C. Swap remote server bytes to a DIFFERENT valid DAR and run `--frozen-lockfile --refresh` -> exit 3
    mock.set_bytes(Some(alt_dar_bytes));
    let drifted_refresh = run_cli(
        &guard.xdg,
        &[
            "deploy",
            "--profile",
            "localnet",
            "--file",
            &deploy_yaml_str,
            "--frozen-lockfile",
            "--refresh",
            "--no-build",
            "--cache-dir",
            &cache_dir_str,
        ],
        &online_env,
        &[],
    );
    assert_eq!(
        drifted_refresh.status.code(),
        Some(EXIT_MISMATCH),
        "drifted remote DAR under --frozen-lockfile --refresh must exit 3, stderr={}",
        String::from_utf8_lossy(&drifted_refresh.stderr)
    );
    assert_eq!(
        http_json(p1_port, "GET", "/v2/packages").1,
        pkgs_after_first
    );
    assert_eq!(
        http_json(p1_port, "GET", "/v2/parties").1,
        parties_after_first
    );
    assert_eq!(
        http_json(p1_port, "GET", "/v2/state/ledger-end").1,
        end_after_first
    );
    assert_eq!(fs::read_to_string(&lock_path).expect("lock"), lock_before);

    // D. Fresh cleared cache + `--frozen-lockfile` (without `--refresh`) -> exit 3 and 0 cached blobs
    let fresh_cache = guard.root.join("fresh-cache");
    let fresh_cache_str = fresh_cache.display().to_string();
    let drifted_cold = run_cli(
        &guard.xdg,
        &[
            "deploy",
            "--profile",
            "localnet",
            "--file",
            &deploy_yaml_str,
            "--frozen-lockfile",
            "--no-build",
            "--cache-dir",
            &fresh_cache_str,
        ],
        &online_env,
        &[],
    );
    assert_eq!(
        drifted_cold.status.code(),
        Some(EXIT_MISMATCH),
        "cold cache drifted remote DAR under --frozen-lockfile must exit 3, stderr={}",
        String::from_utf8_lossy(&drifted_cold.stderr)
    );
    assert_eq!(
        count_cached_blobs(&fresh_cache),
        0,
        "mismatched remote DAR must not pollute cache blobs"
    );
    assert_eq!(
        http_json(p1_port, "GET", "/v2/packages").1,
        pkgs_after_first
    );

    // E. Swap remote server bytes to tampered/corrupt bytes + `--frozen-lockfile --refresh` -> exit 3
    mock.set_bytes(Some(b"not-a-valid-dar-zip-payload".to_vec()));
    let tampered_frozen = run_cli(
        &guard.xdg,
        &[
            "deploy",
            "--profile",
            "localnet",
            "--file",
            &deploy_yaml_str,
            "--frozen-lockfile",
            "--refresh",
            "--no-build",
            "--cache-dir",
            &fresh_cache_str,
        ],
        &online_env,
        &[],
    );
    assert_eq!(
        tampered_frozen.status.code(),
        Some(EXIT_MISMATCH),
        "tampered remote bytes under --frozen-lockfile must exit 3, stderr={}",
        String::from_utf8_lossy(&tampered_frozen.stderr)
    );
    assert_eq!(count_cached_blobs(&fresh_cache), 0);

    // F. Non-frozen `--dry-run --refresh --format json` emits stderr drift warning & keeps JSON stdout clean
    mock.set_bytes(Some(upg1_bytes));
    let non_frozen = run_cli(
        &guard.xdg,
        &[
            "deploy",
            "--profile",
            "localnet",
            "--file",
            &deploy_yaml_str,
            "--dry-run",
            "--refresh",
            "--no-build",
            "--cache-dir",
            &cache_dir_str,
            "--format",
            "json",
        ],
        &online_env,
        &[],
    );
    assert!(
        non_frozen.status.success(),
        "non-frozen drift dry-run failed: stderr={}",
        String::from_utf8_lossy(&non_frozen.stderr)
    );
    let stderr_text = String::from_utf8_lossy(&non_frozen.stderr);
    assert!(
        stderr_text.contains("drifted from lock"),
        "expected drift warning on stderr, got: {stderr_text}"
    );
    let plan_json: Json = serde_json::from_slice(&non_frozen.stdout)
        .expect("stdout must remain strictly valid JSON when drift warning is emitted");
    assert_eq!(plan_json["schema"], "canton-rs.deploy-plan/1");
    assert_eq!(
        fs::read_to_string(&lock_path).expect("lock after dry-run"),
        lock_before,
        "--dry-run must not mutate lock.json on drift"
    );
}

#[test]
fn deploy_nc_dar3_2_github_token_never_leaks_in_lock_plan_stdout_or_stderr() {
    let (guard, _p1_port) = start_ephemeral_daemon("nc-dar3-2", "sdar3-nc2");
    let sample_bytes = fs::read(sample_dar()).expect("read sample-contract.dar");
    let mock = MockDarServer::start(
        "/org/private-repo/releases/download/v1.0.0/sample-contract.dar",
        sample_bytes,
    );
    let cache_dir = guard.root.join("dar-cache");
    let project_dir = guard.root.join("project");
    fs::create_dir_all(&project_dir).expect("mkdir project");

    let deploy_yaml = project_dir.join("canton-deploy.yaml");
    fs::write(
        &deploy_yaml,
        r#"schema: canton-rs.deploy/1
project:
  builder: none
  dars:
    - "gh:org/private-repo@v1.0.0/sample-contract.dar"
profiles:
  localnet:
    daemon_instance: "sdar3-nc2"
    parties:
      - hint: Issuer
        participant: p1
"#,
    )
    .expect("write deploy yaml");

    let secret_github = "super-secret-deploy-token-999";
    let secret_gh = "super-secret-gh-token-888";
    let base_url = mock.base_url();
    let env_with_secrets = [
        ("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1"),
        ("CANTON_RS_GH_BASE_URL", base_url.as_str()),
        ("GITHUB_TOKEN", secret_github),
        ("GH_TOKEN", secret_gh),
    ];
    let deploy_yaml_str = deploy_yaml.display().to_string();
    let cache_dir_str = cache_dir.display().to_string();

    // 1. `--dry-run --format json` with GITHUB_TOKEN + GH_TOKEN set
    let dry = run_cli(
        &guard.xdg,
        &[
            "deploy",
            "--profile",
            "localnet",
            "--file",
            &deploy_yaml_str,
            "--dry-run",
            "--no-build",
            "--cache-dir",
            &cache_dir_str,
            "--format",
            "json",
        ],
        &env_with_secrets,
        &[],
    );
    assert!(
        dry.status.success(),
        "dry-run failed: stderr={}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_stdout = String::from_utf8_lossy(&dry.stdout);
    let dry_stderr = String::from_utf8_lossy(&dry.stderr);
    let _: Json = serde_json::from_str(&dry_stdout).expect("valid dry-run plan json");
    for secret in [secret_github, secret_gh] {
        assert!(
            !dry_stdout.contains(secret),
            "secret leaked in dry-run stdout"
        );
        assert!(
            !dry_stderr.contains(secret),
            "secret leaked in dry-run stderr"
        );
    }
    // Verify authorized loopback GitHub origin actually received the Bearer token (so test isn't vacuous)
    let reqs = mock.recorded_requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(
        reqs[0].headers.get("authorization").map(String::as_str),
        Some("Bearer super-secret-deploy-token-999")
    );

    // 2. Real `deploy` with secrets set -> lock.json, cache index.json, stdout, stderr have 0 leaks
    let apply = run_cli(
        &guard.xdg,
        &[
            "deploy",
            "--profile",
            "localnet",
            "--file",
            &deploy_yaml_str,
            "--no-build",
            "--cache-dir",
            &cache_dir_str,
            "--format",
            "json",
        ],
        &env_with_secrets,
        &[],
    );
    assert!(
        apply.status.success(),
        "apply failed: stderr={}",
        String::from_utf8_lossy(&apply.stderr)
    );
    let apply_stdout = String::from_utf8_lossy(&apply.stdout);
    let apply_stderr = String::from_utf8_lossy(&apply.stderr);
    let lock_path = project_dir.join(".canton-deploy/localnet.lock.json");
    let lock_raw = fs::read_to_string(&lock_path).expect("read lock.json");
    let index_raw = fs::read_to_string(cache_dir.join("index.json")).expect("read cache index");
    for secret in [secret_github, secret_gh] {
        assert!(
            !apply_stdout.contains(secret),
            "secret leaked in apply stdout"
        );
        assert!(
            !apply_stderr.contains(secret),
            "secret leaked in apply stderr"
        );
        assert!(!lock_raw.contains(secret), "secret leaked in lock.json");
        assert!(
            !index_raw.contains(secret),
            "secret leaked in cache index.json"
        );
    }

    // 3. Error path (404 remote DAR) with secrets set -> 0 leaks in stdout/stderr
    let bad_yaml = project_dir.join("missing-remote.yaml");
    fs::write(
        &bad_yaml,
        r#"schema: canton-rs.deploy/1
project:
  builder: none
  dars:
    - "gh:org/private-repo@v1.0.0/does-not-exist.dar"
profiles:
  localnet:
    daemon_instance: "sdar3-nc2"
"#,
    )
    .expect("write bad yaml");
    let err_out = run_cli(
        &guard.xdg,
        &[
            "deploy",
            "--profile",
            "localnet",
            "--file",
            &bad_yaml.display().to_string(),
            "--no-build",
            "--cache-dir",
            &cache_dir_str,
        ],
        &env_with_secrets,
        &[],
    );
    assert!(!err_out.status.success(), "missing remote DAR must fail");
    let err_stdout = String::from_utf8_lossy(&err_out.stdout);
    let err_stderr = String::from_utf8_lossy(&err_out.stderr);
    for secret in [secret_github, secret_gh] {
        assert!(
            !err_stdout.contains(secret),
            "secret leaked in error stdout"
        );
        assert!(
            !err_stderr.contains(secret),
            "secret leaked in error stderr"
        );
    }
}
