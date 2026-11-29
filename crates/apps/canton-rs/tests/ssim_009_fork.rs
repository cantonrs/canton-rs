#![allow(clippy::unwrap_used, reason = "integration test")]
//! E2E CLI integration tests for `S-SIM-009` (`simulate --from-snapshot S [--steps F]` and
//! snapshot-based `simulate rerun --snapshot`): preflight (`exit 2`), `F-01`/`F-A2`, `F-02`/`F-A1`
//! (with neg-ctrl 1), `F-03`/`F-A3` (`r = 30` incl. real `SIGINT`/`SIGTERM`, neg-ctrl 2),
//! `F-04`/`F-A4` 3-step `--steps`, `.simrun/1` `RR-03`/`RR-06`, `--dev-auth`, and token scrubbing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

static FORK_TEST_LOCK: Mutex<()> = Mutex::new(());
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

const PROTECTED_HUB_PORTS: [u16; 5] = [3080, 3901, 6432, 6501, 6502];
const ASSET_TEMPLATE: &str = "#sample-contract:AssetHolding:AssetHolding";
const BASE_OFFSETS: [u16; 5] = [0, 1, 2, 100, 300];

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_canton-rs"))
}

fn sample_dar() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../contracts/target/sample-contract.dar")
        .canonicalize()
        .expect("canonicalize sample dar")
}

fn sha256_file(path: &Path) -> String {
    let bytes = fs::read(path).expect("read file for sha256");
    hex::encode(Sha256::digest(&bytes))
}

fn unique_temp_dir(tag: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("crs-sim9-{tag}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir temp dir");
    dir
}

fn list_ephemeral_temp_dirs() -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    if let Ok(rd) = fs::read_dir(std::env::temp_dir()) {
        for entry in rd.flatten() {
            let Some(name) = entry.file_name().to_str().map(String::from) else {
                continue;
            };
            if name.starts_with("canton-rs-simfork-") || name.starts_with("sdx004-restore-unpack-")
            {
                out.insert(entry.path());
            }
        }
    }
    out
}

/// Lists listening TCP ports owned by `canton-rs` processes (avoiding unrelated OS ephemeral ports).
fn list_canton_rs_listening_ports(base_port: u16) -> BTreeSet<u16> {
    let mut ports = BTreeSet::new();
    #[cfg(target_os = "macos")]
    {
        let _ = base_port;
        let bin_path = if Path::new("/usr/sbin/lsof").is_file() {
            "/usr/sbin/lsof"
        } else {
            "lsof"
        };
        if let Ok(out) = Command::new(bin_path)
            .args(["-nP", "-iTCP", "-sTCP:LISTEN"])
            .output()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if !line.starts_with("canton-rs") {
                    continue;
                }
                if let Some(before) = line.trim_end().strip_suffix(" (LISTEN)") {
                    if let Some(ep) = before.split_whitespace().last() {
                        if let Some((_, p)) = ep.rsplit_once(':') {
                            if let Ok(port) = p.parse::<u16>() {
                                ports.insert(port);
                            }
                        }
                    }
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let mut expected = BTreeSet::new();
        for k in 0u16..=15 {
            if let Some(off) = k.checked_mul(1000) {
                for d in BASE_OFFSETS {
                    if let Some(p) = base_port.checked_add(off).and_then(|v| v.checked_add(d)) {
                        expected.insert(p);
                    }
                }
            }
        }
        for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
            if let Ok(raw) = fs::read_to_string(path) {
                for line in raw.lines().skip(1) {
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.len() >= 4 && cols[3] == "0A" {
                        if let Some((_, hex_port)) = cols[1].split_once(':') {
                            if let Ok(p) = u16::from_str_radix(hex_port, 16) {
                                if expected.contains(&p) {
                                    ports.insert(p);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    ports
}

/// Counts live `canton-rs` processes whose command line references `canton-rs-simfork-`.
fn list_simfork_processes() -> Vec<String> {
    let Ok(out) = Command::new("ps").args(["-eo", "pid,args"]).output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .filter(|line| line.contains("canton-rs-simfork-"))
        .map(str::trim)
        .map(String::from)
        .collect()
}

fn choose_clean_base_port() -> u16 {
    for candidate in [48_000u16, 50_000, 52_000, 54_000] {
        let busy = [0u16, 1000, 2000].iter().any(|off| {
            BASE_OFFSETS.iter().any(|d| {
                let p = candidate + off + d;
                PROTECTED_HUB_PORTS.contains(&p) || TcpListener::bind(("127.0.0.1", p)).is_err()
            })
        });
        if !busy {
            return candidate;
        }
    }
    48_000
}

fn write_single_participant_manifest(dir: &Path, name: &str, base_port: u16) -> PathBuf {
    fs::create_dir_all(dir).expect("mkdir manifest dir");
    let manifest_path = dir.join("canton-daemon.yaml");
    let dar = sample_dar();
    let s_pub = base_port;
    let s_adm = base_port + 1;
    let m_adm = base_port + 2;
    let p1_json = base_port + 100;
    let metrics = base_port + 300;
    let yaml = format!(
        "name: {name}
synchronizer: sim9-sync
state_dir: ./canton-rs-state
metrics_port: {metrics}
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
    dars: [\"{}\"]
    depends_on: [s1, m1]
    restart: unless-stopped
",
        dar.display()
    );
    fs::write(&manifest_path, yaml).expect("write manifest");
    manifest_path
}

fn http_json(
    base_url: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    token: Option<&str>,
) -> (u16, Value) {
    let stripped = base_url.strip_prefix("http://").expect("http url");
    let addr: SocketAddr = stripped.parse().expect("socket addr");
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("timeout");
    let payload = body.map(|b| b.to_string()).unwrap_or_default();
    let auth_hdr = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {stripped}\r\nContent-Type: application/json\r\nAccept: application/json\r\n{auth_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).expect("write http");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read http");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http headers");
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status code");
    let body_bytes = &raw[split + 4..];
    let json = if body_bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(body_bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(body_bytes).to_string()))
    };
    (status, json)
}

fn allocate_party(p1_url: &str, hint: &str, token: Option<&str>) -> String {
    let (code, resp) = http_json(
        p1_url,
        "POST",
        "/v2/parties",
        Some(&json!({ "partyIdHint": hint })),
        token,
    );
    assert_eq!(code, 200, "allocate party {hint} failed ({code}): {resp}");
    resp["partyDetails"]["party"]
        .as_str()
        .expect("allocated party id")
        .to_string()
}

fn make_create_holding_payload(
    command_id: &str,
    bank: &str,
    owner: &str,
    auditor: &str,
    symbol: &str,
    amount: &str,
) -> Value {
    json!({
        "commands": [{
            "CreateCommand": {
                "templateId": ASSET_TEMPLATE,
                "createArguments": {
                    "bank": bank,
                    "owner": owner,
                    "auditor": auditor,
                    "assetSymbol": symbol,
                    "amount": amount
                }
            }
        }],
        "commandId": command_id,
        "actAs": [bank],
        "userId": "participant_admin"
    })
}

fn make_settle_holding_payload(command_id: &str, bank: &str, cid: &str) -> Value {
    json!({
        "commands": [{
            "ExerciseCommand": {
                "templateId": ASSET_TEMPLATE,
                "contractId": cid,
                "choice": "Settle",
                "choiceArgument": {}
            }
        }],
        "commandId": command_id,
        "actAs": [bank],
        "userId": "participant_admin"
    })
}

fn submit_holding(
    p1_url: &str,
    command_id: &str,
    bank: &str,
    owner: &str,
    auditor: &str,
    amount: &str,
    token: Option<&str>,
) -> String {
    let body = json!({
        "commands": make_create_holding_payload(command_id, bank, owner, auditor, "USD", amount)
    });
    let (code, resp) = http_json(
        p1_url,
        "POST",
        "/v2/commands/submit-and-wait-for-transaction",
        Some(&body),
        token,
    );
    assert_eq!(code, 200, "submit {command_id} failed ({code}): {resp}");
    resp["transaction"]["events"]
        .as_array()
        .expect("events")
        .iter()
        .find_map(|e| {
            e.pointer("/CreatedEvent/contractId")
                .and_then(Value::as_str)
        })
        .expect("created cid")
        .to_string()
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ObservableState {
    ledger_end: u64,
    acs_cids: BTreeSet<String>,
    parties: BTreeSet<String>,
}

fn capture_obs(p1_url: &str, party: &str, token: Option<&str>) -> ObservableState {
    let (le_code, le_resp) = http_json(p1_url, "GET", "/v2/state/ledger-end", None, token);
    assert_eq!(le_code, 200, "ledger-end failed: {le_resp}");
    let ledger_end = le_resp["offset"].as_u64().expect("offset");

    let acs_req = json!({
        "eventFormat": {
            "filtersByParty": {
                party: {
                    "cumulative": [{
                        "identifierFilter": {
                            "WildcardFilter": { "value": { "includeCreatedEventBlob": false } }
                        }
                    }]
                }
            },
            "verbose": false
        },
        "activeAtOffset": ledger_end
    });
    let (acs_code, acs_resp) = http_json(
        p1_url,
        "POST",
        "/v2/state/active-contracts",
        Some(&acs_req),
        token,
    );
    assert_eq!(acs_code, 200, "acs failed: {acs_resp}");
    let mut acs_cids = BTreeSet::new();
    if let Some(arr) = acs_resp.as_array() {
        for item in arr {
            if let Some(cid) = item
                .pointer("/contractEntry/JsActiveContract/createdEvent/contractId")
                .and_then(Value::as_str)
            {
                acs_cids.insert(cid.to_string());
            }
        }
    }

    let (p_code, p_resp) = http_json(p1_url, "GET", "/v2/parties", None, token);
    assert_eq!(p_code, 200, "parties failed: {p_resp}");
    let mut parties = BTreeSet::new();
    if let Some(arr) = p_resp["partyDetails"].as_array() {
        for item in arr {
            if let Some(p) = item["party"].as_str() {
                parties.insert(p.to_string());
            }
        }
    }
    ObservableState {
        ledger_end,
        acs_cids,
        parties,
    }
}

/// Normalizes a `SimulationReport` JSON value for `F-A2`/`F-A4` equivalence comparison by stripping
/// volatile timing fields (`evalMicros`, `estimationTimestamp`, `timestamp`) and alpha-renaming
/// ephemeral created contract IDs (`#cid0`, ...).
fn normalize_report_json(report: &Value) -> Value {
    let mut ephemeral = BTreeSet::new();
    if let Some(arr) = report["created"].as_array() {
        for item in arr {
            if let Some(cid) = item["contractId"].as_str() {
                ephemeral.insert(cid.to_string());
            }
        }
    }
    let mut mapping = BTreeMap::new();
    normalize_val(report, &ephemeral, &mut mapping)
}

/// Asserts `F-A2`/`F-A4` semantic equivalence between two `SimulationReport` JSON values: exact
/// equality on every normalized field while tolerating `<= 32` bytes of `OsRng` Merkle view-salt
/// Zstd compression jitter solely on `size.requestEnvelopeBytes` and `L1.observed` (same verdict).
fn assert_reports_equivalent(lhs: &Value, rhs: &Value, context: &str) {
    let mut a = normalize_report_json(lhs);
    let mut b = normalize_report_json(rhs);
    let a_bytes = a["size"]["requestEnvelopeBytes"].as_u64().unwrap_or(0);
    let b_bytes = b["size"]["requestEnvelopeBytes"].as_u64().unwrap_or(0);
    assert!(
        a_bytes.abs_diff(b_bytes) <= 32 && (a_bytes == 0) == (b_bytes == 0),
        "{context}: requestEnvelopeBytes diverged beyond Zstd salt jitter: {a_bytes} vs {b_bytes}"
    );
    a["size"]["requestEnvelopeBytes"] = json!(0);
    b["size"]["requestEnvelopeBytes"] = json!(0);
    if let (Some(al), Some(bl)) = (a["limits"].as_array_mut(), b["limits"].as_array_mut()) {
        for (ea, eb) in al.iter_mut().zip(bl.iter_mut()) {
            if ea["id"] == "L1" && eb["id"] == "L1" {
                let oa = ea["observed"].as_u64().unwrap_or(0);
                let ob = eb["observed"].as_u64().unwrap_or(0);
                assert!(
                    oa.abs_diff(ob) <= 32 && (oa == 0) == (ob == 0),
                    "{context}: L1 observed diverged beyond Zstd salt jitter: {oa} vs {ob}"
                );
                ea["observed"] = json!(0);
                eb["observed"] = json!(0);
            }
        }
    }
    assert_eq!(a, b, "{context}: normalized reports diverged");
}

fn normalize_val(
    val: &Value,
    ephemeral: &BTreeSet<String>,
    mapping: &mut BTreeMap<String, String>,
) -> Value {
    match val {
        Value::String(s) => {
            if ephemeral.contains(s) || s.starts_with("#sim-") {
                let next_idx = mapping.len();
                let renamed = mapping
                    .entry(s.clone())
                    .or_insert_with(|| format!("#cid{next_idx}"))
                    .clone();
                Value::String(renamed)
            } else {
                Value::String(s.clone())
            }
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|v| normalize_val(v, ephemeral, mapping))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            for (k, v) in sorted {
                if matches!(
                    k.as_str(),
                    "evalMicros" | "estimationTimestamp" | "timestamp"
                ) {
                    continue;
                }
                out.insert(k.clone(), normalize_val(v, ephemeral, mapping));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

struct ForkTestHarness {
    root: PathBuf,
    xdg: PathBuf,
    base_port: u16,
    names: Vec<String>,
}

impl ForkTestHarness {
    fn new(tag: &str) -> Self {
        let root = unique_temp_dir(tag);
        let xdg = root.join("xdg");
        fs::create_dir_all(&xdg).expect("mkdir xdg");
        let base_port = choose_clean_base_port();
        Self {
            root,
            xdg,
            base_port,
            names: Vec::new(),
        }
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

    fn start_stack(&mut self, name: &str, dev_auth: bool) -> String {
        let work = self.root.join(format!("work-{name}"));
        let manifest = write_single_participant_manifest(&work, name, self.base_port);
        if !self.names.iter().any(|n| n == name) {
            self.names.push(name.to_string());
        }
        let mut args = vec![
            "daemon",
            "up",
            "--name",
            name,
            "-f",
            manifest.to_str().expect("manifest str"),
            "--state-in-files",
            "-d",
        ];
        if dev_auth {
            args.push("--dev-auth");
        }
        self.run_checked(&args);
        self.wait_ready(name)
    }

    fn wait_ready(&self, name: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(120);
        while Instant::now() < deadline {
            let out = self
                .cmd(&["daemon", "status", "--name", name, "--format", "json"])
                .output()
                .expect("daemon status");
            if out.status.success() {
                if let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) {
                    let eps = &v["endpoints"];
                    let required = ["s1.public", "s1.metrics", "m1.admin", "p1.json"];
                    if required.iter().all(|k| eps[k]["state"] == "up") {
                        return eps["p1.json"]["url"].as_str().expect("p1 url").to_string();
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        panic!("instance '{name}' did not become ready within 120s");
    }

    fn snapshot(&self, name: &str, out_tar: &Path) -> String {
        self.run_checked(&[
            "daemon",
            "snapshot",
            "--name",
            name,
            "--out",
            out_tar.to_str().expect("out_tar"),
            "--format",
            "json",
        ]);
        self.wait_ready(name);
        sha256_file(out_tar)
    }

    fn write_text(&self, rel: &str, text: &str) -> PathBuf {
        let p = self.root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(&p, text).expect("write file");
        p
    }

    fn write_json(&self, rel: &str, val: &Value) -> PathBuf {
        self.write_text(rel, &serde_json::to_string_pretty(val).expect("ser"))
    }

    fn write_jsonl(&self, rel: &str, lines: &[Value]) -> PathBuf {
        let body: String = lines
            .iter()
            .map(|v| format!("{}\n", serde_json::to_string(v).expect("ser line")))
            .collect();
        self.write_text(rel, &body)
    }
}

impl Drop for ForkTestHarness {
    fn drop(&mut self) {
        for name in &self.names {
            let _ = self
                .cmd(&["daemon", "remove", "--name", name, "--force"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn find_single_simrun_dir(parent: &Path) -> PathBuf {
    let mut dirs: Vec<PathBuf> = fs::read_dir(parent)
        .expect("read simruns dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.ends_with(".simrun"))
        })
        .collect();
    dirs.sort();
    assert_eq!(
        dirs.len(),
        1,
        "expected 1 .simrun dir in {}, got {dirs:?}",
        parent.display()
    );
    dirs.remove(0)
}

/// Builds a minimal valid POSIX USTAR `.tar` containing a single `snapshot.json` entry so we can
/// test unsupported `format_version` (`exit 2`) without spinning up a full cluster.
fn write_single_entry_tar(out_path: &Path, entry_name: &str, content: &[u8]) {
    let mut hdr = [0u8; 512];
    let nb = entry_name.as_bytes();
    hdr[..nb.len()].copy_from_slice(nb);
    hdr[100..108].copy_from_slice(b"0000600\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{:011o}\0", content.len());
    hdr[124..136].copy_from_slice(size_oct.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = b'0';
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let cksum_oct = format!("{cksum:06o}\0 ");
    hdr[148..156].copy_from_slice(cksum_oct.as_bytes());

    let mut out = Vec::new();
    out.extend_from_slice(&hdr);
    out.extend_from_slice(content);
    let rem = content.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
    out.resize(out.len() + 1024, 0);
    fs::write(out_path, out).expect("write synthetic tar");
}

#[test]
fn preflight_rejections_and_corrupt_snapshot_leave_zero_temp_dirs() {
    let _lock = FORK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let ws = unique_temp_dir("preflight");
    let cmd_file = ws.join("cmd.json");
    fs::write(&cmd_file, r#"{"commands":[]}"#).unwrap();
    let fake_snap = ws.join("dummy.tar");
    fs::write(&fake_snap, b"not-a-valid-tar-payload").unwrap();
    let steps_ok = ws.join("steps.jsonl");
    fs::write(&steps_ok, "{\"commands\":[]}\n").unwrap();
    let steps_bad = ws.join("steps-bad.jsonl");
    fs::write(&steps_bad, "{\"commands\":[]}\n[1,2,3]\n").unwrap();
    let bad_cmd = ws.join("bad-cmd.json");
    fs::write(&bad_cmd, "[]").unwrap();

    let before_temps = list_ephemeral_temp_dirs();
    let run_code = |args: &[&str]| -> i32 {
        Command::new(bin())
            .args(args)
            .output()
            .expect("spawn")
            .status
            .code()
            .unwrap_or(-1)
    };

    let snap_s = fake_snap.to_str().unwrap();
    let cmd_s = cmd_file.to_str().unwrap();
    let steps_ok_s = steps_ok.to_str().unwrap();
    let steps_bad_s = steps_bad.to_str().unwrap();

    let ws_s = ws.to_str().unwrap();
    let missing_s = ws.join("missing.tar");
    let missing_str = missing_s.to_str().unwrap();
    let bad_cmd_s = bad_cmd.to_str().unwrap();
    let preflight_cases: Vec<Vec<&str>> = vec![
        vec![
            "simulate",
            "--from-snapshot",
            snap_s,
            "--name",
            "a",
            "--commands",
            cmd_s,
        ],
        vec![
            "simulate",
            "--from-snapshot",
            snap_s,
            "--state-dir",
            ws_s,
            "--commands",
            cmd_s,
        ],
        vec![
            "simulate",
            "--from-snapshot",
            snap_s,
            "--url",
            "http://127.0.0.1:7575",
            "--commands",
            cmd_s,
        ],
        vec![
            "simulate",
            "--url",
            "http://127.0.0.1:7575",
            "--commands",
            cmd_s,
            "--steps",
            steps_ok_s,
        ],
        vec![
            "simulate",
            "--from-snapshot",
            snap_s,
            "--commands",
            cmd_s,
            "--record",
        ],
        vec![
            "simulate",
            "--from-snapshot",
            missing_str,
            "--commands",
            cmd_s,
        ],
        vec!["simulate", "--from-snapshot", ws_s, "--commands", cmd_s],
        vec![
            "simulate",
            "--from-snapshot",
            snap_s,
            "--commands",
            bad_cmd_s,
        ],
        vec![
            "simulate",
            "--from-snapshot",
            snap_s,
            "--commands",
            cmd_s,
            "--steps",
            steps_bad_s,
        ],
    ];
    for case in &preflight_cases {
        assert_eq!(run_code(case), 2, "preflight case must exit 2: {case:?}");
    }

    // Symlink / trailing-slash / symlinked-parent rejection -> exit 2
    #[cfg(unix)]
    {
        let sym_snap = ws.join("sym.tar");
        symlink(&fake_snap, &sym_snap).unwrap();
        for suffix in ["", "/", "/."] {
            let arg = format!("{}{suffix}", sym_snap.display());
            assert_eq!(
                run_code(&["simulate", "--from-snapshot", &arg, "--commands", cmd_s]),
                2,
                "symlink snapshot '{arg}' must exit 2"
            );
        }

        let real_sub = ws.join("real_sub");
        fs::create_dir_all(&real_sub).unwrap();
        fs::write(real_sub.join("s.tar"), b"abc").unwrap();
        fs::write(real_sub.join("st.jsonl"), "{\"commands\":[]}\n").unwrap();
        let sym_sub = ws.join("sym_sub");
        symlink(&real_sub, &sym_sub).unwrap();
        assert_eq!(
            run_code(&[
                "simulate",
                "--from-snapshot",
                sym_sub.join("s.tar").to_str().unwrap(),
                "--commands",
                cmd_s
            ]),
            2
        );
        assert_eq!(
            run_code(&[
                "simulate",
                "--from-snapshot",
                snap_s,
                "--commands",
                cmd_s,
                "--steps",
                sym_sub.join("st.jsonl").to_str().unwrap()
            ]),
            2
        );
    }

    // Corrupt/tampered tar -> exit 3 (0 temp dirs left)
    assert_eq!(
        run_code(&["simulate", "--from-snapshot", snap_s, "--commands", cmd_s]),
        3
    );

    // Unsupported format_version -> exit 2 (0 temp dirs left)
    let bad_ver_tar = ws.join("bad-ver.tar");
    let bad_manifest = json!({
        "format_version": 99,
        "canton_rs_version": env!("CARGO_PKG_VERSION"),
        "created_at_unix_secs": 0,
        "source_name": "orig",
        "storage_mode": "files",
        "source_manifest_hash": "none",
        "manifest_hash": "0",
        "components": [],
        "ledger_ends": {},
        "node_identities": {}
    });
    write_single_entry_tar(
        &bad_ver_tar,
        "snapshot.json",
        serde_json::to_string(&bad_manifest).unwrap().as_bytes(),
    );
    assert_eq!(
        run_code(&[
            "simulate",
            "--from-snapshot",
            bad_ver_tar.to_str().unwrap(),
            "--commands",
            cmd_s
        ]),
        2
    );

    assert_eq!(
        list_ephemeral_temp_dirs(),
        before_temps,
        "preflight/corrupt/bad-version paths must leave 0 temp dirs"
    );
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn f01_f02_equivalence_immutability_and_snapshot_simrun_rerun() {
    let _lock = FORK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut h = ForkTestHarness::new("f01-f02");
    let p1_url = h.start_stack("orig", false);
    let alice = allocate_party(&p1_url, "Alice", None);
    let bob = allocate_party(&p1_url, "Bob", None);

    // Seed 20 contracts as specified in F-01.
    let mut seeded_cids = Vec::new();
    for i in 0..20 {
        let cid = submit_holding(
            &p1_url,
            &format!("seed-{i}"),
            &alice,
            &alice,
            &bob,
            &format!("{}.0", i + 1),
            None,
        );
        seeded_cids.push(cid);
    }

    let snap_path = h.root.join("state20.tar");
    let snap_sha_before = h.snapshot("orig", &snap_path);
    let obs_before = capture_obs(&p1_url, &alice, None);
    assert_eq!(obs_before.acs_cids.len(), 20);

    // SM-02 command: exercise Settle on one seeded contract + create new holding (or Settle one).
    let sm02_payload = make_settle_holding_payload("sim-settle-0", &alice, &seeded_cids[0]);
    let sm02_file = h.write_json("sm02.json", &sm02_payload);

    // Simulate directly on original running instance `orig`.
    let orig_out = h.run_checked(&[
        "simulate",
        "--name",
        "orig",
        "--commands",
        sm02_file.to_str().unwrap(),
        "--format",
        "json",
    ]);
    let orig_report: Value = serde_json::from_slice(&orig_out.stdout).expect("orig report json");
    assert_eq!(orig_report["outcome"], "accepted");

    let temps_before = list_ephemeral_temp_dirs();

    // F-01: Simulate on ephemeral fork of `S` while `orig` is STILL running!
    let fork_out = h.run_checked(&[
        "simulate",
        "--from-snapshot",
        snap_path.to_str().unwrap(),
        "--commands",
        sm02_file.to_str().unwrap(),
        "--format",
        "json",
    ]);
    // Verify zero stdout pollution (stdout parses strictly as JSON SimulationReport).
    let fork_report: Value = serde_json::from_slice(&fork_out.stdout)
        .expect("fork --format json stdout must be pure valid JSON");
    assert_reports_equivalent(&fork_report, &orig_report, "F-01 / F-A2");

    // F-02: Original `h(S)` and live `obs(orig)` are 100% unchanged.
    let snap_sha_after = sha256_file(&snap_path);
    let obs_after = capture_obs(&p1_url, &alice, None);
    assert_eq!(snap_sha_after, snap_sha_before, "F-02: h(S) changed!");
    assert_eq!(obs_after, obs_before, "F-02: obs(I) changed!");
    assert_eq!(list_ephemeral_temp_dirs(), temps_before);

    // Snapshot `.simrun/1` default redaction (`RR-06`) + refusal on rerun (`exit 2`).
    let secret = "SIMRUN-SECRET-FORK-987654321";
    let secret_payload =
        make_create_holding_payload("secret-cmd", &alice, &alice, &bob, secret, "42.0");
    let secret_file = h.write_json("secret-cmd.json", &secret_payload);
    let redacted_runs = h.root.join("simruns-redacted");
    h.run_checked(&[
        "simulate",
        "--from-snapshot",
        snap_path.to_str().unwrap(),
        "--commands",
        secret_file.to_str().unwrap(),
        "--record",
        redacted_runs.to_str().unwrap(),
    ]);
    let redacted_bundle = find_single_simrun_dir(&redacted_runs);
    let redacted_manifest: Value =
        serde_json::from_str(&fs::read_to_string(redacted_bundle.join("manifest.json")).unwrap())
            .unwrap();
    assert_eq!(redacted_manifest["baseState"]["snapshot"], snap_sha_before);
    assert_eq!(redacted_manifest["payload"], "redacted");
    // Verify 0 occurrences of secret contract payload in any file (`RR-06`).
    for entry in fs::read_dir(&redacted_bundle).unwrap().flatten() {
        let text = fs::read_to_string(entry.path()).unwrap();
        assert!(
            !text.contains(secret),
            "RR-06 leaked secret payload in {}",
            entry.path().display()
        );
    }
    let rerun_redacted = h
        .cmd(&[
            "simulate",
            "rerun",
            redacted_bundle.to_str().unwrap(),
            "--snapshot",
            snap_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(rerun_redacted.status.code(), Some(2));

    // Snapshot `.simrun/1` with `--include-payload` + `RR-03` 2x `rerun --snapshot` + mismatch `exit 2`.
    let inc_runs = h.root.join("simruns-included");
    h.run_checked(&[
        "simulate",
        "--from-snapshot",
        snap_path.to_str().unwrap(),
        "--commands",
        sm02_file.to_str().unwrap(),
        "--record",
        inc_runs.to_str().unwrap(),
        "--include-payload",
        "--format",
        "json",
    ]);
    let inc_bundle = find_single_simrun_dir(&inc_runs);

    // Missing `--snapshot` -> exit 2
    assert_eq!(
        h.cmd(&["simulate", "rerun", inc_bundle.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    // Mismatched snapshot SHA-256 -> exit 2, 0 temp dirs created
    let wrong_snap = h.root.join("wrong.tar");
    fs::write(&wrong_snap, b"different-bytes").unwrap();
    let temps_pre_mismatch = list_ephemeral_temp_dirs();
    let mismatch_out = h
        .cmd(&[
            "simulate",
            "rerun",
            inc_bundle.to_str().unwrap(),
            "--snapshot",
            wrong_snap.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(mismatch_out.status.code(), Some(2));
    assert_eq!(list_ephemeral_temp_dirs(), temps_pre_mismatch);

    // RR-03: 2x snapshot rerun -> both `Same` (`exit 0`).
    for round in 1..=2 {
        let rr_out = h.run_checked(&[
            "simulate",
            "rerun",
            inc_bundle.to_str().unwrap(),
            "--snapshot",
            snap_path.to_str().unwrap(),
            "--format",
            "json",
        ]);
        let rr_doc: Value = serde_json::from_slice(&rr_out.stdout).expect("rerun json");
        assert_eq!(rr_doc["status"], "same", "RR-03 round {round} must be same");
        assert_eq!(rr_doc["diffs"].as_array().unwrap().len(), 0);
    }

    // Negative Control 1 (F-02): mutating `orig` MUST make `capture_obs` detect drift.
    let _ = submit_holding(
        &p1_url,
        "neg-ctrl-drift",
        &alice,
        &alice,
        &bob,
        "99.0",
        None,
    );
    let obs_mutated = capture_obs(&p1_url, &alice, None);
    assert_ne!(
        obs_mutated, obs_before,
        "negative control 1: obs comparator must detect original-instance mutation"
    );
}

#[test]
fn f04_three_step_jsonl_application_and_steps_simrun_rerun() {
    let _lock = FORK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut h = ForkTestHarness::new("f04");
    let p1_url = h.start_stack("orig", false);
    let alice = allocate_party(&p1_url, "Alice", None);
    let bob = allocate_party(&p1_url, "Bob", None);

    let cid0 = submit_holding(&p1_url, "base-0", &alice, &alice, &bob, "10.0", None);
    let cid1 = submit_holding(&p1_url, "base-1", &alice, &alice, &bob, "20.0", None);

    let snap_path = h.root.join("f04-base.tar");
    let snap_sha = h.snapshot("orig", &snap_path);
    let obs_orig_before = capture_obs(&p1_url, &alice, None);

    // 3-step JSONL: step 1 creates holding, step 2 creates holding with secret symbol, step 3 archives cid0.
    let step_secret = "SIMRUN-SECRET-STEP-555123";
    let steps = vec![
        make_create_holding_payload("step-1", &alice, &alice, &bob, "USD", "100.0"),
        make_create_holding_payload("step-2", &alice, &alice, &bob, step_secret, "200.0"),
        make_settle_holding_payload("step-3", &alice, &cid0),
    ];
    let steps_file = h.write_jsonl("steps.jsonl", &steps);

    // Final command 1: exercising `cid0` (archived in step 3) MUST be rejected (`exit 3`)!
    let stale_cmd = h.write_json(
        "stale-cid0.json",
        &make_settle_holding_payload("sim-stale", &alice, &cid0),
    );
    let rej_out = h
        .cmd(&[
            "simulate",
            "--from-snapshot",
            snap_path.to_str().unwrap(),
            "--steps",
            steps_file.to_str().unwrap(),
            "--commands",
            stale_cmd.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        rej_out.status.code(),
        Some(3),
        "exercising contract archived in step 3 must reject (exit 3), stderr={}",
        String::from_utf8_lossy(&rej_out.stderr)
    );
    let rej_doc: Value = serde_json::from_slice(&rej_out.stdout).expect("rejected json");
    assert_eq!(rej_doc["outcome"], "rejected");

    // Final command 2: exercising `cid1` (still active after 3 steps) MUST succeed (`exit 0`)
    // AND match a reference restored copy where the exact same 3 steps were applied!
    let valid_cmd = h.write_json(
        "valid-cid1.json",
        &make_settle_holding_payload("sim-valid", &alice, &cid1),
    );
    let runs_redacted = h.root.join("steps-runs-redacted");
    let fork_ok = h.run_checked(&[
        "simulate",
        "--from-snapshot",
        snap_path.to_str().unwrap(),
        "--steps",
        steps_file.to_str().unwrap(),
        "--commands",
        valid_cmd.to_str().unwrap(),
        "--record",
        runs_redacted.to_str().unwrap(),
        "--format",
        "json",
    ]);
    let fork_report: Value = serde_json::from_slice(&fork_ok.stdout).expect("fork ok json");
    assert_eq!(fork_report["outcome"], "accepted");

    // Verify `steps.jsonl` recorded + redacted (`RR-06`) + SHA256SUMS tamper check (`exit 3`).
    let red_bundle = find_single_simrun_dir(&runs_redacted);
    assert!(red_bundle.join("steps.jsonl").is_file());
    let sums_text = fs::read_to_string(red_bundle.join("SHA256SUMS")).unwrap();
    assert!(sums_text.contains("  steps.jsonl\n"));
    for entry in fs::read_dir(&red_bundle).unwrap().flatten() {
        let text = fs::read_to_string(entry.path()).unwrap();
        assert!(
            !text.contains(step_secret),
            "steps.jsonl redaction leaked secret in {}",
            entry.path().display()
        );
    }
    // Tamper 1 byte in `steps.jsonl` -> `simulate show` exits 3!
    let tampered_copy = h.root.join("tampered-steps.simrun");
    fs::create_dir_all(&tampered_copy).unwrap();
    for entry in fs::read_dir(&red_bundle).unwrap().flatten() {
        fs::copy(entry.path(), tampered_copy.join(entry.file_name())).unwrap();
    }
    let mut s_bytes = fs::read(tampered_copy.join("steps.jsonl")).unwrap();
    s_bytes.push(b' ');
    fs::write(tampered_copy.join("steps.jsonl"), s_bytes).unwrap();
    assert_eq!(
        h.cmd(&["simulate", "show", tampered_copy.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .code(),
        Some(3)
    );

    // Record with `--include-payload` and verify `simulate rerun --snapshot` replays `steps.jsonl`!
    let runs_inc = h.root.join("steps-runs-inc");
    h.run_checked(&[
        "simulate",
        "--from-snapshot",
        snap_path.to_str().unwrap(),
        "--steps",
        steps_file.to_str().unwrap(),
        "--commands",
        valid_cmd.to_str().unwrap(),
        "--record",
        runs_inc.to_str().unwrap(),
        "--include-payload",
        "--format",
        "json",
    ]);
    let inc_bundle = find_single_simrun_dir(&runs_inc);
    let rerun_out = h.run_checked(&[
        "simulate",
        "rerun",
        inc_bundle.to_str().unwrap(),
        "--snapshot",
        snap_path.to_str().unwrap(),
        "--format",
        "json",
    ]);
    let rerun_doc: Value = serde_json::from_slice(&rerun_out.stdout).expect("rerun steps json");
    assert_eq!(rerun_doc["status"], "same");
    assert_eq!(rerun_doc["diffs"].as_array().unwrap().len(), 0);

    // F-A4 reference comparison: restore snapshot into a test copy `refcopy`, submit the same 3
    // steps, and simulate `valid_cmd` -> must match `fork_report` after normalization!
    h.names.push("refcopy".to_string());
    h.run_checked(&[
        "daemon",
        "restore",
        "--name",
        "refcopy",
        "--from",
        snap_path.to_str().unwrap(),
    ]);
    let ref_url = h.wait_ready("refcopy");
    for step in &steps {
        let body = json!({ "commands": step });
        let (code, resp) = http_json(
            &ref_url,
            "POST",
            "/v2/commands/submit-and-wait-for-transaction",
            Some(&body),
            None,
        );
        assert_eq!(code, 200, "ref step failed ({code}): {resp}");
    }
    let ref_out = h.run_checked(&[
        "simulate",
        "--name",
        "refcopy",
        "--commands",
        valid_cmd.to_str().unwrap(),
        "--format",
        "json",
    ]);
    let ref_report: Value = serde_json::from_slice(&ref_out.stdout).expect("ref report json");
    assert_reports_equivalent(&fork_report, &ref_report, "F-04 / F-A4");

    // Original instance and snapshot file remained untouched throughout F-04.
    assert_eq!(sha256_file(&snap_path), snap_sha);
    assert_eq!(capture_obs(&p1_url, &alice, None), obs_orig_before);
}

#[test]
fn f03_cleanup_30_iterations_normal_rejected_failed_and_sigint() {
    let _lock = FORK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut h = ForkTestHarness::new("f03-r30");
    let p1_url = h.start_stack("orig", false);
    let alice = allocate_party(&p1_url, "Alice", None);
    let bob = allocate_party(&p1_url, "Bob", None);
    let cid0 = submit_holding(&p1_url, "f03-base", &alice, &alice, &bob, "10.0", None);

    let snap_path = h.root.join("f03.tar");
    let snap_sha = h.snapshot("orig", &snap_path);
    let obs_before = capture_obs(&p1_url, &alice, None);

    let ok_cmd = h.write_json(
        "ok.json",
        &make_create_holding_payload("f03-ok", &alice, &alice, &bob, "USD", "1.0"),
    );
    // Unauthorized actAs (Bob is observer, not issuer) -> rejected (`exit 3`).
    let rej_cmd = h.write_json(
        "rej.json",
        &make_settle_holding_payload("f03-rej", &bob, &cid0),
    );
    // Failing step (invalid contract ID in step 1 -> step submission fails).
    let fail_steps = h.write_jsonl(
        "fail-steps.jsonl",
        &[make_settle_holding_payload(
            "bad-step",
            &alice,
            "00deadbeef0000000000000000000000000000000000000000000000000000000000",
        )],
    );
    let corrupt_snap = h.root.join("corrupt.tar");
    let mut corrupt_bytes = fs::read(&snap_path).unwrap();
    let mid = corrupt_bytes.len() / 2;
    corrupt_bytes[mid] ^= 0xff;
    fs::write(&corrupt_snap, &corrupt_bytes).unwrap();

    // Negative Control 2: prove our temp-dir leak checker detects an uncleaned temp dir!
    let base_temps = list_ephemeral_temp_dirs();
    let fake_leak =
        std::env::temp_dir().join(format!("canton-rs-simfork-negctrl-{}", std::process::id()));
    fs::create_dir_all(&fake_leak).unwrap();
    assert!(
        list_ephemeral_temp_dirs().len() > base_temps.len(),
        "negative control 2: leak checker must detect uncleaned temp dir"
    );
    fs::remove_dir_all(&fake_leak).unwrap();
    assert_eq!(list_ephemeral_temp_dirs(), base_temps);

    let base_ports = list_canton_rs_listening_ports(h.base_port);

    let snap_s = snap_path.to_str().unwrap();
    let ok_s = ok_cmd.to_str().unwrap();
    let rej_s = rej_cmd.to_str().unwrap();
    let fail_s = fail_steps.to_str().unwrap();
    let corrupt_s = corrupt_snap.to_str().unwrap();

    // Execute r = 30 iterations across all 4 exit paths:
    //  0..8 normal (0), 8..16 rejected (3), 16..20 failing steps, 20..23 corrupt (3), 23..30 SIGINT/SIGTERM.
    for iter in 0..30usize {
        match iter {
            0..8 => {
                let out = h
                    .cmd(&[
                        "simulate",
                        "--from-snapshot",
                        snap_s,
                        "--commands",
                        ok_s,
                        "--format",
                        "json",
                    ])
                    .output()
                    .unwrap();
                assert_eq!(
                    out.status.code(),
                    Some(0),
                    "F-03 normal iter {iter}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            8..16 => {
                let out = h
                    .cmd(&[
                        "simulate",
                        "--from-snapshot",
                        snap_s,
                        "--commands",
                        rej_s,
                        "--format",
                        "json",
                    ])
                    .output()
                    .unwrap();
                assert_eq!(
                    out.status.code(),
                    Some(3),
                    "F-03 rejected iter {iter}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            16..20 => {
                let out = h
                    .cmd(&[
                        "simulate",
                        "--from-snapshot",
                        snap_s,
                        "--steps",
                        fail_s,
                        "--commands",
                        ok_s,
                    ])
                    .output()
                    .unwrap();
                assert!(
                    !out.status.success(),
                    "F-03 failing-step iter {iter} must fail"
                );
            }
            20..23 => {
                let out = h
                    .cmd(&["simulate", "--from-snapshot", corrupt_s, "--commands", ok_s])
                    .output()
                    .unwrap();
                assert_eq!(
                    out.status.code(),
                    Some(3),
                    "F-03 corrupt-restore iter {iter} must exit 3"
                );
            }
            _ => {
                let delay_ms = [50, 150, 350, 600, 900, 250, 700][iter - 23];
                let mut child = h
                    .cmd(&["simulate", "--from-snapshot", snap_s, "--commands", ok_s])
                    .env("CANTON_RS_SIMFORK_TEST_STAGE_DELAY_MS", "200")
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("spawn for signal test");
                std::thread::sleep(Duration::from_millis(delay_ms));
                #[cfg(unix)]
                {
                    let sig = if iter < 28 {
                        libc::SIGINT
                    } else {
                        libc::SIGTERM
                    };
                    // SAFETY: delivers SIGINT/SIGTERM to our own spawned test child PID.
                    unsafe {
                        let _ = libc::kill(child.id() as i32, sig);
                    }
                }
                assert!(
                    !child.wait().expect("wait signaled child").success(),
                    "F-03 signal iter {iter} must fail"
                );
            }
        }
        assert_eq!(
            list_ephemeral_temp_dirs(),
            base_temps,
            "F-03 iter {iter} leaked temp dir"
        );
        let procs = list_simfork_processes();
        assert!(
            procs.is_empty(),
            "F-03 iter {iter} leaked process(es): {procs:?}"
        );
        let leaked_ports: BTreeSet<u16> = list_canton_rs_listening_ports(h.base_port)
            .difference(&base_ports)
            .copied()
            .collect();
        assert!(
            leaked_ports.is_empty(),
            "F-03 iter {iter} leaked port(s): {leaked_ports:?}"
        );
    }

    // Original instance & snapshot remain 100% immutable after all 30 runs.
    assert_eq!(sha256_file(&snap_path), snap_sha);
    assert_eq!(capture_obs(&p1_url, &alice, None), obs_before);
}

#[test]
fn dev_auth_snapshot_fork_and_token_scrubbing() {
    let _lock = FORK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut h = ForkTestHarness::new("dev-auth");
    let p1_url = h.start_stack("authed", true);

    // Fetch dev-auth token for `authed` to seed a party and contract.
    let creds_out = h.run_checked(&["daemon", "creds", "--name", "authed", "--format", "json"]);
    let creds_json: Value = serde_json::from_slice(&creds_out.stdout).expect("creds json");
    let admin_tok = creds_json["token"].as_str().expect("token").to_string();

    let alice = allocate_party(&p1_url, "AliceAuth", Some(&admin_tok));
    let bob = allocate_party(&p1_url, "BobAuth", Some(&admin_tok));
    // Grant CanActAs(AliceAuth) on `authed` BEFORE snapshot so the snapshot's admin.journal
    // faithfully carries party authorization into the ephemeral fork (`RT-021`, `F-A2`).
    let grant_req = json!({
        "userId": "participant_admin",
        "rights": [{ "kind": { "CanActAs": { "value": { "party": alice } } } }],
        "identityProviderId": ""
    });
    let (grant_code, grant_resp) = http_json(
        &p1_url,
        "POST",
        "/v2/users/participant_admin/rights",
        Some(&grant_req),
        Some(&admin_tok),
    );
    assert_eq!(
        grant_code, 200,
        "grant rights failed ({grant_code}): {grant_resp}"
    );

    let snap_path = h.root.join("authed.tar");
    let _ = h.snapshot("authed", &snap_path);

    let cmd_file = h.write_json(
        "auth-cmd.json",
        &make_create_holding_payload("auth-sim-1", &alice, &alice, &bob, "USD", "5.0"),
    );

    // Forking a `--dev-auth` snapshot automatically resolves the ephemeral fork's dev-auth token!
    let out = h.run_checked(&[
        "simulate",
        "--from-snapshot",
        snap_path.to_str().unwrap(),
        "--commands",
        cmd_file.to_str().unwrap(),
        "--format",
        "json",
    ]);
    let report: Value = serde_json::from_slice(&out.stdout).expect("dev-auth fork json");
    assert_eq!(report["outcome"], "accepted");

    // Token scrubbing: passing an explicit bogus secret token via `--token-env` that fails 401
    // MUST scrub the secret token from stderr (`****`).
    let secret_tok = "SIM9-SUPER-SECRET-JWT-TOKEN-999111222";
    let bad_out = h
        .cmd(&[
            "simulate",
            "--from-snapshot",
            snap_path.to_str().unwrap(),
            "--commands",
            cmd_file.to_str().unwrap(),
            "--token-env",
            "SIM9_TEST_BOGUS_TOKEN",
        ])
        .env("SIM9_TEST_BOGUS_TOKEN", secret_tok)
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    let stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        !stderr.contains(secret_tok),
        "secret token leaked into stderr: {stderr}"
    );
}
