//! L2 black-box integration and negative-control tests for `S-DAR-001`
//! (common remote DAR resolver `https://` / `gh:` and content-addressed local cache).
//!
//! Covers:
//! - `DAR1-01`: Local `.dar` path `dar inspect` with zero network calls (`R8`).
//! - `DAR1-02`: Remote `dar fetch` (cache miss -> `blobs/sha256/<hex>.dar`) -> stop mock server ->
//!   `dar fetch --offline` (`cacheHit: true`), `dar cache ls`, `dar cache clean --all` (`R2`, `R3`, `R4`).
//! - `DAR1-03`: `gh:org/repo@v1.0.0/sample-contract.dar#sha256=<hex>` expansion + `dar inspect` (`R1`, `R2`).
//! - `DAR1-04`: `canton-rs ui --dar <remote-url>` serves `/api/v1/packages/{id}/inspect` from verified
//!   local cache while preserving strict `CSP: default-src 'self'` and Zero-CDN (`R7`).
//! - `NC-DAR1-1`: Non-HTTPS URLs and `gh:` path traversal -> `EXIT_PREFLIGHT (2)`, 0 network requests (`R1`).
//! - `NC-DAR1-2`: Wrong `#sha256=` pin, corrupt ZIP bytes, and tampered DALF hash -> `EXIT_MISMATCH (3)`,
//!   0 files left in cache `blobs/sha256/` (`R2`, `R3`).
//! - `NC-DAR1-3`: Redirect loop (>5 hops), oversized `Content-Length` (>64 MiB), oversized stream
//!   (>64 MiB), and redirect downgrade to non-loopback `http://` -> `EXIT_PREFLIGHT (2)`, 0 cache files (`R5`).
//! - `NC-DAR1-4`: `GITHUB_TOKEN` sent to authorized origin only, stripped on cross-origin 302 redirect,
//!   and 0 occurrences leaked in stdout, stderr, or cache metadata (`R6`).
//! - `NC-DAR1-5`: Uncached remote URL with `--offline` -> `EXIT_PREFLIGHT (2)`, 0 network requests (`R4`).

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use lf_archive::proto::daml_lf::{Archive, HashFunction};
use prost::Message as _;
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

const EXIT_PREFLIGHT: i32 = 2;
const EXIT_MISMATCH: i32 = 3;
const SAMPLE_DAR_EXPECTED_BYTES: u64 = 258_649;
const MAX_DAR_BYTES: usize = 64 * 1024 * 1024;
const PROTECTED_HUB_PORTS: [u16; 5] = [3080, 3901, 6432, 6501, 6502];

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

fn sample_dar_path() -> PathBuf {
    repo_root().join("contracts/target/sample-contract.dar")
}

struct SampleDarFixture {
    path: PathBuf,
    bytes: Vec<u8>,
    sha256: String,
    main_package_id: String,
}

fn load_sample_dar_fixture() -> SampleDarFixture {
    let path = sample_dar_path();
    let meta = std::fs::metadata(&path).expect("stat sample-contract.dar");
    assert_eq!(
        meta.len(),
        SAMPLE_DAR_EXPECTED_BYTES,
        "pinned fixture contracts/target/sample-contract.dar must remain 258,649 bytes"
    );
    let bytes = std::fs::read(&path).expect("read sample-contract.dar");
    let sha256 = hex::encode(Sha256::digest(&bytes));
    let loaded = lf_archive::load_dar_file_allow_dev(&path).expect("load sample-contract.dar");
    SampleDarFixture {
        path,
        bytes,
        sha256,
        main_package_id: loaded.archive.main_package_id,
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("sdar001-{tag}-{}-{seq}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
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

fn alloc_free_port() -> u16 {
    let (_listener, port) = bind_ephemeral_loopback_listener();
    port
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
}

enum MockResponse {
    Bytes {
        status: u16,
        reason: &'static str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    OversizedStream {
        declared_content_length: Option<u64>,
        total_bytes: usize,
    },
}

impl MockResponse {
    fn ok_dar(body: Vec<u8>) -> Self {
        Self::Bytes {
            status: 200,
            reason: "OK",
            headers: vec![(
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            )],
            body,
        }
    }

    fn redirect(location: String) -> Self {
        Self::Bytes {
            status: 302,
            reason: "Found",
            headers: vec![("Location".to_string(), location)],
            body: Vec::new(),
        }
    }

    fn not_found() -> Self {
        Self::Bytes {
            status: 404,
            reason: "Not Found",
            headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
            body: b"not found".to_vec(),
        }
    }
}

type MockHandler = Arc<dyn Fn(&RecordedRequest) -> MockResponse + Send + Sync>;

/// Deterministic loopback HTTP/1.1 test server that records all incoming requests and can be
/// stopped synchronously to verify offline / cache-hit zero-network guarantees (`R4`).
struct MockHttpServer {
    port: u16,
    stop_flag: Arc<AtomicBool>,
    request_count: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    thread: Option<JoinHandle<()>>,
}

impl MockHttpServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&RecordedRequest) -> MockResponse + Send + Sync + 'static,
    {
        let (listener, port) = bind_ephemeral_loopback_listener();
        listener
            .set_nonblocking(true)
            .expect("set mock listener nonblocking");

        let stop_flag = Arc::new(AtomicBool::new(false));
        let request_count = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let handler: MockHandler = Arc::new(handler);

        let thread_stop = Arc::clone(&stop_flag);
        let thread_count = Arc::clone(&request_count);
        let thread_reqs = Arc::clone(&requests);

        let handle = thread::spawn(move || {
            while !thread_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _addr)) => {
                        thread_count.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        if let Some(req) = read_http_request(&mut stream) {
                            thread_reqs
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push(req.clone());
                            let resp = handler(&req);
                            write_mock_response(&mut stream, resp, &thread_stop);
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
            thread: Some(handle),
        }
    }

    fn port(&self) -> u16 {
        self.port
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

    fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for MockHttpServer {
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
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Some(RecordedRequest {
        method,
        path,
        headers,
    })
}

fn write_mock_response(stream: &mut TcpStream, resp: MockResponse, stop_flag: &AtomicBool) {
    match resp {
        MockResponse::Bytes {
            status,
            reason,
            headers,
            body,
        } => {
            let mut head = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (k, v) in headers {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            head.push_str("\r\n");
            let _ = stream.write_all(head.as_bytes());
            if !body.is_empty() {
                let _ = stream.write_all(&body);
            }
            let _ = stream.flush();
        }
        MockResponse::OversizedStream {
            declared_content_length,
            total_bytes,
        } => {
            let mut head = String::from(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n",
            );
            if let Some(len) = declared_content_length {
                head.push_str(&format!("Content-Length: {len}\r\n"));
            }
            head.push_str("\r\n");
            if stream.write_all(head.as_bytes()).is_err() {
                return;
            }
            let chunk = [0u8; 64 * 1024];
            let mut written = 0usize;
            while written < total_bytes && !stop_flag.load(Ordering::Acquire) {
                let to_write = (total_bytes - written).min(chunk.len());
                if stream.write_all(&chunk[..to_write]).is_err() {
                    break;
                }
                written += to_write;
            }
            let _ = stream.flush();
        }
    }
}

fn raw_http_get(port: u16, path: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect ui tcp");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set ui read timeout");
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).expect("write ui http");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read ui http");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

fn clean_command() -> Command {
    let mut cmd = Command::new(bin());
    // [CANTON-NOTE: DEFENSIVE] Clear ambient DAR/GitHub env vars so host configuration never leaks
    // into isolated black-box tests.
    cmd.env_remove("CANTON_RS_DAR_CACHE")
        .env_remove("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP")
        .env_remove("CANTON_RS_GH_BASE_URL")
        .env_remove("GITHUB_TOKEN")
        .env_remove("GH_TOKEN")
        .stdin(Stdio::null());
    cmd
}

fn run_cmd(cmd: &mut Command) -> Output {
    cmd.output().expect("spawn canton-rs subprocess")
}

fn count_blob_entries(cache_dir: &Path) -> usize {
    let blobs_dir = cache_dir.join("blobs").join("sha256");
    match std::fs::read_dir(&blobs_dir) {
        Ok(entries) => entries.filter_map(Result::ok).count(),
        Err(err) if err.kind() == ErrorKind::NotFound => 0,
        Err(err) => panic!("failed to read {}: {err}", blobs_dir.display()),
    }
}

fn collect_non_dar_files(root: &Path, out: &mut Vec<PathBuf>) {
    let entries = match std::fs::read_dir(root) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return,
        Err(err) => panic!("failed to read {}: {err}", root.display()),
    };
    for entry in entries.filter_map(Result::ok) {
        let p = entry.path();
        if p.is_dir() {
            collect_non_dar_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) != Some("dar") {
            out.push(p);
        }
    }
}

fn json_has_asset_holding_module(inspection: &Json) -> bool {
    inspection["packages"].as_array().is_some_and(|pkgs| {
        pkgs.iter().any(|pkg| {
            pkg["modules"].as_array().is_some_and(|mods| {
                mods.iter().any(|m| {
                    m["name"] == "AssetHolding"
                        && m["templates"]
                            .as_array()
                            .is_some_and(|ts| ts.iter().any(|t| t["name"] == "AssetHolding"))
                })
            })
        })
    })
}

fn wait_for_ui_ready(child: &mut Child, port: u16) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("poll ui child") {
            let mut stderr = String::new();
            if let Some(mut err_pipe) = child.stderr.take() {
                let _ = err_pipe.read_to_string(&mut stderr);
            }
            panic!(
                "canton-rs ui exited prematurely ({status}) before binding port {port}:\n{stderr}"
            );
        }
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("canton-rs ui on port {port} did not become ready within 10s");
}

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

fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for &(name, data) in entries {
        let offset = u32::try_from(out.len()).expect("zip offset u32");
        let crc = crc32_ieee(data);
        let len = u32::try_from(data.len()).expect("zip entry len u32");
        let nb = name.as_bytes();
        let nlen = u16::try_from(nb.len()).expect("zip name len u16");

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
    let cd_offset = u32::try_from(out.len()).expect("cd offset u32");
    let cd_size = u32::try_from(central.len()).expect("cd size u32");
    let count = u16::try_from(entries.len()).expect("zip entry count u16");
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn build_tampered_dalf_dar() -> Vec<u8> {
    let archive = Archive {
        hash_function: HashFunction::Sha256 as i32,
        hash: "00".repeat(32),
        payload: b"tampered-dalf-payload-bytes".to_vec(),
    };
    let dalf = archive.encode_to_vec();
    let manifest =
        b"Manifest-Version: 1.0\nMain-Dalf: main.dalf\nDalfs: main.dalf\nFormat: daml-lf\n";
    build_stored_zip(&[("META-INF/MANIFEST.MF", manifest), ("main.dalf", &dalf)])
}

#[test]
fn dar1_01_local_path_inspect_zero_network() {
    let fixture = load_sample_dar_fixture();
    let cache = TempDirGuard::new("dar1-01");

    let out = run_cmd(clean_command().args([
        "dar",
        "inspect",
        fixture.path.to_str().expect("sample dar utf-8 path"),
        "--offline",
        "--cache-dir",
        cache.path().to_str().expect("cache dir utf-8"),
        "--format",
        "json",
    ]));
    assert!(
        out.status.success(),
        "DAR1-01 local dar inspect failed ({}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed: Json = serde_json::from_slice(&out.stdout).expect("parse dar inspect json");
    assert_eq!(parsed["mainPackageId"], fixture.main_package_id);
    assert!(
        json_has_asset_holding_module(&parsed),
        "DAR1-01 missing AssetHolding module/template in inspect output: {parsed}"
    );
    assert_eq!(
        count_blob_entries(cache.path()),
        0,
        "DAR1-01 local path inspect must not populate remote blob cache"
    );
    assert_eq!(
        std::fs::metadata(&fixture.path)
            .expect("stat sample dar after inspect")
            .len(),
        SAMPLE_DAR_EXPECTED_BYTES
    );
}

#[test]
fn dar1_02_remote_fetch_offline_cache_hit_and_cache_ls_clean() {
    let fixture = load_sample_dar_fixture();
    let cache = TempDirGuard::new("dar1-02");
    let dar_bytes = Arc::new(fixture.bytes.clone());

    let mut server = MockHttpServer::start(move |req| {
        if req.method == "GET" && req.path == "/releases/sample-contract.dar" {
            MockResponse::ok_dar(dar_bytes.as_ref().clone())
        } else {
            MockResponse::not_found()
        }
    });

    let remote_url = format!("{}/releases/sample-contract.dar", server.base_url());
    let cache_str = cache.path().to_str().expect("cache path utf-8");

    // 1. First fetch: cache miss -> downloads, verifies, and commits to blobs/sha256/<hex>.dar.
    let first = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .args([
                "dar",
                "fetch",
                &remote_url,
                "--cache-dir",
                cache_str,
                "--format",
                "json",
            ]),
    );
    assert!(
        first.status.success(),
        "DAR1-02 first dar fetch failed ({}):\nstdout: {}\nstderr: {}",
        first.status,
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    let first_json: Json = serde_json::from_slice(&first.stdout).expect("parse first fetch json");
    assert_eq!(
        first_json["cacheHit"], false,
        "first fetch must be cache miss: {first_json}"
    );
    assert_eq!(first_json["sha256"], fixture.sha256);
    assert_eq!(first_json["mainPackageId"], fixture.main_package_id);
    assert!(
        first_json["source"].as_str().is_some_and(|s| !s.is_empty()),
        "fetch JSON missing source: {first_json}"
    );

    let first_local_path = first_json["localPath"].as_str().expect("localPath string");
    let expected_blob = cache
        .path()
        .join("blobs")
        .join("sha256")
        .join(format!("{}.dar", fixture.sha256));
    assert!(
        expected_blob.is_file(),
        "DAR1-02 expected blob at {}",
        expected_blob.display()
    );
    assert_eq!(
        Path::new(first_local_path)
            .canonicalize()
            .expect("canonicalize localPath"),
        expected_blob
            .canonicalize()
            .expect("canonicalize expected blob"),
        "DAR1-02 localPath must resolve to blobs/sha256/<hex>.dar"
    );
    assert_eq!(
        server.request_count(),
        1,
        "DAR1-02 first fetch should make exactly 1 HTTP request"
    );

    // 2. Stop mock server completely before offline cache-hit fetch.
    let dead_port = server.port();
    server.stop();
    assert!(
        TcpStream::connect(("127.0.0.1", dead_port)).is_err(),
        "mock server port {dead_port} must be closed after stop()"
    );

    let second = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .args([
                "dar",
                "fetch",
                &remote_url,
                "--offline",
                "--cache-dir",
                cache_str,
                "--format",
                "json",
            ]),
    );
    assert!(
        second.status.success(),
        "DAR1-02 second dar fetch --offline failed ({}):\nstdout: {}\nstderr: {}",
        second.status,
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );
    let second_json: Json =
        serde_json::from_slice(&second.stdout).expect("parse second fetch json");
    assert_eq!(
        second_json["cacheHit"], true,
        "DAR1-02 second fetch must be cache hit: {second_json}"
    );
    assert_eq!(second_json["sha256"], fixture.sha256);
    assert_eq!(second_json["mainPackageId"], fixture.main_package_id);
    assert_eq!(second_json["localPath"], first_json["localPath"]);

    // 3. `dar cache ls --format json` reports the single cached blob deterministically.
    let ls_before = run_cmd(clean_command().args([
        "dar",
        "cache",
        "ls",
        "--cache-dir",
        cache_str,
        "--format",
        "json",
    ]));
    assert!(
        ls_before.status.success(),
        "DAR1-02 dar cache ls failed ({}):\nstderr: {}",
        ls_before.status,
        String::from_utf8_lossy(&ls_before.stderr)
    );
    let ls_json: Json = serde_json::from_slice(&ls_before.stdout).expect("parse cache ls json");
    assert!(
        ls_json["cacheDir"].as_str().is_some_and(|s| !s.is_empty()),
        "cache ls missing cacheDir: {ls_json}"
    );
    assert_eq!(ls_json["count"], 1, "cache ls expected count=1: {ls_json}");
    let entries = ls_json["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["sha256"], fixture.sha256);
    assert_eq!(entries[0]["bytes"], SAMPLE_DAR_EXPECTED_BYTES);
    assert!(
        Path::new(entries[0]["path"].as_str().expect("entry path")).is_file(),
        "cache ls entry path must exist on disk: {ls_json}"
    );
    assert!(
        entries[0]["sources"]
            .as_array()
            .is_some_and(|srcs| !srcs.is_empty()),
        "cache ls entry must include recorded source(s): {ls_json}"
    );

    // 4. `dar cache clean --all` empties cache blobs and index.
    let clean =
        run_cmd(clean_command().args(["dar", "cache", "clean", "--cache-dir", cache_str, "--all"]));
    assert!(
        clean.status.success(),
        "DAR1-02 dar cache clean --all failed ({}):\nstderr: {}",
        clean.status,
        String::from_utf8_lossy(&clean.stderr)
    );
    assert_eq!(
        count_blob_entries(cache.path()),
        0,
        "DAR1-02 cache blobs/sha256 must be empty after clean --all"
    );

    let ls_after = run_cmd(clean_command().args([
        "dar",
        "cache",
        "ls",
        "--cache-dir",
        cache_str,
        "--format",
        "json",
    ]));
    assert!(ls_after.status.success(), "cache ls after clean failed");
    let ls_after_json: Json =
        serde_json::from_slice(&ls_after.stdout).expect("parse cache ls after clean");
    assert_eq!(
        ls_after_json["count"], 0,
        "cache ls after clean: {ls_after_json}"
    );
    assert!(
        ls_after_json["entries"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "cache entries must be empty after clean --all: {ls_after_json}"
    );
}

#[test]
fn dar1_03_gh_shorthand_with_sha256_pin_and_inspect() {
    let fixture = load_sample_dar_fixture();
    let cache = TempDirGuard::new("dar1-03");
    let dar_bytes = Arc::new(fixture.bytes.clone());

    let expected_path = "/org/repo/releases/download/v1.0.0/sample-contract.dar";
    let mut server = MockHttpServer::start(move |req| {
        if req.method == "GET" && req.path == expected_path {
            MockResponse::ok_dar(dar_bytes.as_ref().clone())
        } else {
            MockResponse::not_found()
        }
    });

    let gh_source = format!(
        "gh:org/repo@v1.0.0/sample-contract.dar#sha256={}",
        fixture.sha256
    );
    let base_url = server.base_url();

    let fetch_out = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .env("CANTON_RS_GH_BASE_URL", &base_url)
            .env("CANTON_RS_DAR_CACHE", cache.path())
            .args(["dar", "fetch", &gh_source, "--format", "json"]),
    );
    assert!(
        fetch_out.status.success(),
        "DAR1-03 gh: dar fetch failed ({}):\nstdout: {}\nstderr: {}",
        fetch_out.status,
        String::from_utf8_lossy(&fetch_out.stdout),
        String::from_utf8_lossy(&fetch_out.stderr)
    );

    let fetch_json: Json = serde_json::from_slice(&fetch_out.stdout).expect("parse gh fetch json");
    assert_eq!(fetch_json["cacheHit"], false);
    assert_eq!(fetch_json["sha256"], fixture.sha256);
    assert_eq!(fetch_json["mainPackageId"], fixture.main_package_id);

    let reqs = server.recorded_requests();
    assert_eq!(
        reqs.len(),
        1,
        "expected 1 request to mock GH server: {reqs:?}"
    );
    assert_eq!(reqs[0].path, expected_path);

    // Stop server so `dar inspect --offline` proves cache-backed decoding of AssetHolding.
    server.stop();

    let inspect_out = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .env("CANTON_RS_GH_BASE_URL", &base_url)
            .env("CANTON_RS_DAR_CACHE", cache.path())
            .args([
                "dar",
                "inspect",
                &gh_source,
                "--offline",
                "--format",
                "json",
            ]),
    );
    assert!(
        inspect_out.status.success(),
        "DAR1-03 gh: dar inspect failed ({}):\nstdout: {}\nstderr: {}",
        inspect_out.status,
        String::from_utf8_lossy(&inspect_out.stdout),
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    let inspect_json: Json =
        serde_json::from_slice(&inspect_out.stdout).expect("parse gh inspect json");
    assert_eq!(inspect_json["mainPackageId"], fixture.main_package_id);
    assert!(
        json_has_asset_holding_module(&inspect_json),
        "DAR1-03 dar inspect missing AssetHolding module/template: {inspect_json}"
    );
}

#[test]
fn dar1_04_ui_remote_dar_serves_local_cache_and_preserves_csp() {
    let fixture = load_sample_dar_fixture();
    let cache = TempDirGuard::new("dar1-04-cache");
    let xdg = TempDirGuard::new("dar1-04-xdg");
    let dar_bytes = Arc::new(fixture.bytes.clone());

    let mut server = MockHttpServer::start(move |req| {
        if req.method == "GET" && req.path == "/ui/sample-contract.dar" {
            MockResponse::ok_dar(dar_bytes.as_ref().clone())
        } else {
            MockResponse::not_found()
        }
    });
    let remote_url = format!("{}/ui/sample-contract.dar", server.base_url());
    let ui_port = alloc_free_port();

    let mut ui_child = ChildGuard(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .env("CANTON_RS_DAR_CACHE", cache.path())
            .env("XDG_STATE_HOME", xdg.path())
            .args([
                "ui",
                "--bind",
                "127.0.0.1",
                "--port",
                &ui_port.to_string(),
                "--dar",
                &remote_url,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn canton-rs ui --dar <remote>"),
    );

    wait_for_ui_ready(&mut ui_child.0, ui_port);

    // Remote resolution must have happened strictly during CLI startup; stop mock server now.
    assert_eq!(
        server.request_count(),
        1,
        "DAR1-04 expected exactly 1 remote DAR fetch during ui startup"
    );
    server.stop();

    let expected_blob = cache
        .path()
        .join("blobs")
        .join("sha256")
        .join(format!("{}.dar", fixture.sha256));
    assert!(
        expected_blob.is_file(),
        "DAR1-04 ui startup must store verified DAR in local cache {}",
        expected_blob.display()
    );

    // R7: Zero-CDN and strict CSP preserved across all embedded static UI assets.
    for asset_path in ["/", "/assets/app.js", "/assets/style.css"] {
        let (st, head, body) = raw_http_get(ui_port, asset_path);
        assert_eq!(st, 200, "DAR1-04 GET {asset_path} failed: {head}");
        assert!(
            head.contains("Content-Security-Policy: default-src 'self'"),
            "DAR1-04 missing strict CSP on {asset_path}:\n{head}"
        );
        assert!(head.contains("X-Content-Type-Options: nosniff"));
        assert!(head.contains("Referrer-Policy: no-referrer"));
        let lower = body.to_ascii_lowercase();
        assert!(
            !lower.contains("http://"),
            "R7 violation: http:// in {asset_path}"
        );
        assert!(
            !lower.contains("https://"),
            "R7 violation: https:// in {asset_path}"
        );
    }

    // Package inspect endpoint serves the pre-verified cached DAR with source == "local-dar".
    let inspect_path = format!("/api/v1/packages/{}/inspect", fixture.main_package_id);
    let (st, head, body) = raw_http_get(ui_port, &inspect_path);
    assert_eq!(
        st, 200,
        "DAR1-04 GET {inspect_path} failed (status {st}): {body}"
    );
    assert!(
        head.contains("Content-Security-Policy: default-src 'self'"),
        "DAR1-04 missing strict CSP on {inspect_path}:\n{head}"
    );
    let parsed: Json = serde_json::from_str(&body).expect("parse ui package inspect json");
    assert_eq!(
        parsed["data"]["source"], "local-dar",
        "DAR1-04 expected source=local-dar: {parsed}"
    );
    assert_eq!(
        parsed["data"]["package"]["packageId"], fixture.main_package_id,
        "DAR1-04 packageId mismatch: {parsed}"
    );
    assert!(
        parsed["data"]["package"]["modules"]
            .as_array()
            .is_some_and(|mods| {
                mods.iter().any(|m| {
                    m["name"] == "AssetHolding"
                        && m["templates"]
                            .as_array()
                            .is_some_and(|ts| ts.iter().any(|t| t["name"] == "AssetHolding"))
                })
            }),
        "DAR1-04 AssetHolding module/template missing from UI inspect: {parsed}"
    );

    #[cfg(unix)]
    {
        let pid = ui_child.0.id();
        // SAFETY: Sending SIGINT to our own spawned test child process via its valid PID.
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGINT) };
        assert_eq!(rc, 0, "failed to send SIGINT to canton-rs ui");
        let exit_status = ui_child.0.wait().expect("wait canton-rs ui after SIGINT");
        assert!(
            exit_status.success(),
            "DAR1-04 canton-rs ui must exit 0 on SIGINT, got {exit_status}"
        );
    }
}

#[test]
fn nc_dar1_1_rejects_non_https_and_path_traversal() {
    let cache = TempDirGuard::new("nc-dar1-1");
    let canary = MockHttpServer::start(|_| MockResponse::not_found());
    let base_url = canary.base_url();

    // Even with loopback HTTP opt-in enabled, non-loopback HTTP and malformed/traversal gh: sources
    // MUST fail immediately with EXIT_PREFLIGHT (2) and 0 network requests.
    let invalid_sources = [
        "http://example.com/a.dar",
        "gh:../evil@v1/a.dar",
        "gh:owner/repo@v1/../../a.dar",
        "gh:owner\\evil/repo@v1/a.dar",
        "gh:owner/repo@/a.dar",
        "gh:owner/repo@v1/",
    ];

    for bad in invalid_sources {
        let out = run_cmd(
            clean_command()
                .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
                .env("CANTON_RS_GH_BASE_URL", &base_url)
                .env("CANTON_RS_DAR_CACHE", cache.path())
                .args(["dar", "fetch", bad, "--format", "json"]),
        );
        assert_eq!(
            out.status.code(),
            Some(EXIT_PREFLIGHT),
            "NC-DAR1-1 expected exit 2 for '{bad}', got {:?}\nstdout: {}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            canary.request_count(),
            0,
            "NC-DAR1-1 '{bad}' must not perform any network request"
        );
        assert_eq!(
            count_blob_entries(cache.path()),
            0,
            "NC-DAR1-1 '{bad}' must leave 0 files in cache"
        );
    }

    // Without CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP=1, even loopback http:// MUST be rejected with exit 2.
    let loopback_url = format!("{}/a.dar", canary.base_url());
    let out = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_CACHE", cache.path())
            .args(["dar", "fetch", &loopback_url, "--format", "json"]),
    );
    assert_eq!(
        out.status.code(),
        Some(EXIT_PREFLIGHT),
        "NC-DAR1-1 loopback http without opt-in must exit 2, got {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(canary.request_count(), 0);
    assert_eq!(count_blob_entries(cache.path()), 0);
}

#[test]
fn nc_dar1_2_rejects_sha256_mismatch_and_corrupt_dar() {
    let fixture = load_sample_dar_fixture();
    let good_bytes = Arc::new(fixture.bytes);
    let tampered_dar = Arc::new(build_tampered_dalf_dar());

    let server = MockHttpServer::start(move |req| match req.path.as_str() {
        "/good.dar" => MockResponse::ok_dar(good_bytes.as_ref().clone()),
        "/corrupt-zip.dar" => MockResponse::ok_dar(b"not-a-valid-zip-dar-archive".to_vec()),
        "/tampered-dalf.dar" => MockResponse::ok_dar(tampered_dar.as_ref().clone()),
        _ => MockResponse::not_found(),
    });

    // Sub-case A: Valid DAR bytes with wrong `#sha256=` pin -> exit 3, 0 cache blobs.
    let cache_pin = TempDirGuard::new("nc-dar1-2-pin");
    let bad_pin_url = format!("{}/good.dar#sha256={}", server.base_url(), "00".repeat(32));
    let out_pin = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .env("CANTON_RS_DAR_CACHE", cache_pin.path())
            .args(["dar", "fetch", &bad_pin_url, "--format", "json"]),
    );
    assert_eq!(
        out_pin.status.code(),
        Some(EXIT_MISMATCH),
        "NC-DAR1-2 wrong #sha256= must exit 3, got {:?}\nstderr: {}",
        out_pin.status.code(),
        String::from_utf8_lossy(&out_pin.stderr)
    );
    assert_eq!(
        count_blob_entries(cache_pin.path()),
        0,
        "NC-DAR1-2 wrong #sha256= must leave 0 files in blobs/sha256/"
    );

    // Sub-case B: Corrupt non-ZIP bytes -> exit 3, 0 cache blobs.
    let cache_zip = TempDirGuard::new("nc-dar1-2-zip");
    let corrupt_zip_url = format!("{}/corrupt-zip.dar", server.base_url());
    let out_zip = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .env("CANTON_RS_DAR_CACHE", cache_zip.path())
            .args(["dar", "fetch", &corrupt_zip_url, "--format", "json"]),
    );
    assert_eq!(
        out_zip.status.code(),
        Some(EXIT_MISMATCH),
        "NC-DAR1-2 corrupt ZIP bytes must exit 3, got {:?}\nstderr: {}",
        out_zip.status.code(),
        String::from_utf8_lossy(&out_zip.stderr)
    );
    assert_eq!(
        count_blob_entries(cache_zip.path()),
        0,
        "NC-DAR1-2 corrupt ZIP must leave 0 files in blobs/sha256/"
    );

    // Sub-case C: Valid ZIP containing tampered DALF whose embedded hash != SHA-256(payload) -> exit 3.
    let cache_dalf = TempDirGuard::new("nc-dar1-2-dalf");
    let tampered_dalf_url = format!("{}/tampered-dalf.dar", server.base_url());
    let out_dalf = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .env("CANTON_RS_DAR_CACHE", cache_dalf.path())
            .args(["dar", "fetch", &tampered_dalf_url, "--format", "json"]),
    );
    assert_eq!(
        out_dalf.status.code(),
        Some(EXIT_MISMATCH),
        "NC-DAR1-2 tampered DALF hash must exit 3, got {:?}\nstderr: {}",
        out_dalf.status.code(),
        String::from_utf8_lossy(&out_dalf.stderr)
    );
    assert_eq!(
        count_blob_entries(cache_dalf.path()),
        0,
        "NC-DAR1-2 tampered DALF must leave 0 files in blobs/sha256/"
    );
}

#[test]
fn nc_dar1_3_rejects_redirect_loop_oversized_and_downgrade() {
    // Sub-case A: Redirect loop (>5 hops).
    let loop_port_holder: Arc<Mutex<u16>> = Arc::new(Mutex::new(0));
    let loop_port_ref = Arc::clone(&loop_port_holder);
    let loop_server = MockHttpServer::start(move |req| {
        let port = *loop_port_ref.lock().unwrap_or_else(|e| e.into_inner());
        let next_hop = req
            .path
            .strip_prefix("/hop/")
            .and_then(|s| s.parse::<u32>().ok())
            .map_or(1, |n| n + 1);
        MockResponse::redirect(format!("http://127.0.0.1:{port}/hop/{next_hop}"))
    });
    *loop_port_holder.lock().unwrap_or_else(|e| e.into_inner()) = loop_server.port();

    let cache_loop = TempDirGuard::new("nc-dar1-3-loop");
    let loop_url = format!("{}/hop/0", loop_server.base_url());
    let out_loop = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .env("CANTON_RS_DAR_CACHE", cache_loop.path())
            .args(["dar", "fetch", &loop_url, "--format", "json"]),
    );
    assert_eq!(
        out_loop.status.code(),
        Some(EXIT_PREFLIGHT),
        "NC-DAR1-3 redirect loop (>5 hops) must exit 2, got {:?}\nstderr: {}",
        out_loop.status.code(),
        String::from_utf8_lossy(&out_loop.stderr)
    );
    assert!(
        loop_server.request_count() <= 6,
        "NC-DAR1-3 redirect loop must stop at <= 5 redirects (<= 6 requests), saw {}",
        loop_server.request_count()
    );
    assert_eq!(count_blob_entries(cache_loop.path()), 0);

    // Sub-case B & C & D: Oversized Content-Length (>64 MiB), oversized streamed response (>64 MiB),
    // and redirect downgrade to non-loopback HTTP.
    let transfer_server = MockHttpServer::start(|req| match req.path.as_str() {
        "/huge-cl.dar" => MockResponse::OversizedStream {
            declared_content_length: Some((MAX_DAR_BYTES as u64) + 1),
            total_bytes: MAX_DAR_BYTES + 1024 * 1024,
        },
        "/huge-stream.dar" => MockResponse::OversizedStream {
            declared_content_length: None,
            total_bytes: MAX_DAR_BYTES + 1024 * 1024,
        },
        "/downgrade.dar" => MockResponse::redirect("http://example.com/downgrade.dar".to_string()),
        _ => MockResponse::not_found(),
    });

    for (tag, suffix) in [
        ("nc-dar1-3-huge-cl", "/huge-cl.dar"),
        ("nc-dar1-3-huge-stream", "/huge-stream.dar"),
        ("nc-dar1-3-downgrade", "/downgrade.dar"),
    ] {
        let cache = TempDirGuard::new(tag);
        let url = format!("{}{suffix}", transfer_server.base_url());
        let out = run_cmd(
            clean_command()
                .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
                .env("CANTON_RS_DAR_CACHE", cache.path())
                .args(["dar", "fetch", &url, "--format", "json"]),
        );
        assert_eq!(
            out.status.code(),
            Some(EXIT_PREFLIGHT),
            "NC-DAR1-3 ({suffix}) must exit 2, got {:?}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            count_blob_entries(cache.path()),
            0,
            "NC-DAR1-3 ({suffix}) must leave 0 files in cache"
        );
    }
}

#[test]
fn nc_dar1_4_strips_github_token_on_cross_origin_redirect_and_never_leaks() {
    let fixture = load_sample_dar_fixture();
    let cache = TempDirGuard::new("nc-dar1-4");
    let secret_token = "super-secret-sdar-token-999";
    let dar_bytes = Arc::new(fixture.bytes);

    // Server B simulates the cross-origin signed object store (e.g. objects.githubusercontent.com).
    let server_b = MockHttpServer::start(move |req| match req.path.as_str() {
        "/objects/sample-contract.dar" => MockResponse::ok_dar(dar_bytes.as_ref().clone()),
        _ => MockResponse::not_found(),
    });
    let server_b_base = server_b.base_url();

    // Server A simulates github.com (authorized origin matching CANTON_RS_GH_BASE_URL) and returns
    // 302 redirects to Server B (different port => cross-origin).
    let server_a = MockHttpServer::start(move |req| match req.path.as_str() {
        "/org/repo/releases/download/v1.0.0/sample-contract.dar" => {
            MockResponse::redirect(format!("{server_b_base}/objects/sample-contract.dar"))
        }
        "/org/repo/releases/download/v1.0.0/missing.dar" => {
            MockResponse::redirect(format!("{server_b_base}/objects/missing.dar"))
        }
        _ => MockResponse::not_found(),
    });

    let out = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .env("CANTON_RS_GH_BASE_URL", server_a.base_url())
            .env("CANTON_RS_DAR_CACHE", cache.path())
            .env("GITHUB_TOKEN", secret_token)
            .args([
                "dar",
                "fetch",
                "gh:org/repo@v1.0.0/sample-contract.dar",
                "--format",
                "json",
            ]),
    );
    assert!(
        out.status.success(),
        "NC-DAR1-4 redirected gh: fetch failed ({}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let reqs_a = server_a.recorded_requests();
    let reqs_b = server_b.recorded_requests();
    assert_eq!(
        reqs_a.len(),
        1,
        "expected 1 request to Server A: {reqs_a:?}"
    );
    assert_eq!(
        reqs_b.len(),
        1,
        "expected 1 request to Server B: {reqs_b:?}"
    );

    assert_eq!(
        reqs_a[0].headers.get("authorization").map(String::as_str),
        Some("Bearer super-secret-sdar-token-999"),
        "NC-DAR1-4 Server A (authorized GH base origin) must receive Bearer token"
    );
    assert!(
        !reqs_b[0].headers.contains_key("authorization"),
        "NC-DAR1-4 VIOLATION: Server B (cross-origin redirect target) received Authorization header: {:?}",
        reqs_b[0].headers
    );

    let stdout_str = String::from_utf8_lossy(&out.stdout);
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout_str.contains(secret_token),
        "NC-DAR1-4 VIOLATION: GITHUB_TOKEN leaked in stdout"
    );
    assert!(
        !stderr_str.contains(secret_token),
        "NC-DAR1-4 VIOLATION: GITHUB_TOKEN leaked in stderr"
    );

    // Inspect index.json and any other non-DAR metadata files under the cache directory.
    let mut meta_files = Vec::new();
    collect_non_dar_files(cache.path(), &mut meta_files);
    for meta_path in &meta_files {
        let content = std::fs::read_to_string(meta_path).unwrap_or_default();
        assert!(
            !content.contains(secret_token),
            "NC-DAR1-4 VIOLATION: GITHUB_TOKEN leaked in cache file {}",
            meta_path.display()
        );
    }

    // Error path: 404 on Server B must also never send Authorization to Server B or leak token.
    let err_out = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .env("CANTON_RS_GH_BASE_URL", server_a.base_url())
            .env("CANTON_RS_DAR_CACHE", cache.path())
            .env("GITHUB_TOKEN", secret_token)
            .args([
                "dar",
                "fetch",
                "gh:org/repo@v1.0.0/missing.dar",
                "--format",
                "json",
            ]),
    );
    assert!(
        !err_out.status.success(),
        "NC-DAR1-4 missing.dar 404 must fail"
    );
    let reqs_b_after = server_b.recorded_requests();
    assert_eq!(reqs_b_after.len(), 2);
    assert!(
        !reqs_b_after[1].headers.contains_key("authorization"),
        "NC-DAR1-4 error redirect leaked Authorization header to Server B"
    );
    assert!(
        !String::from_utf8_lossy(&err_out.stdout).contains(secret_token),
        "NC-DAR1-4 error stdout leaked GITHUB_TOKEN"
    );
    assert!(
        !String::from_utf8_lossy(&err_out.stderr).contains(secret_token),
        "NC-DAR1-4 error stderr leaked GITHUB_TOKEN"
    );
}

#[test]
fn nc_dar1_5_offline_cache_miss_exits_2_with_zero_requests() {
    let fixture = load_sample_dar_fixture();
    let cache = TempDirGuard::new("nc-dar1-5");
    let dar_bytes = Arc::new(fixture.bytes);

    let server = MockHttpServer::start(move |_| MockResponse::ok_dar(dar_bytes.as_ref().clone()));
    let remote_url = format!("{}/offline-miss.dar", server.base_url());

    let fetch_out = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .env("CANTON_RS_DAR_CACHE", cache.path())
            .args(["dar", "fetch", &remote_url, "--offline", "--format", "json"]),
    );
    assert_eq!(
        fetch_out.status.code(),
        Some(EXIT_PREFLIGHT),
        "NC-DAR1-5 dar fetch --offline miss must exit 2, got {:?}\nstderr: {}",
        fetch_out.status.code(),
        String::from_utf8_lossy(&fetch_out.stderr)
    );
    assert_eq!(
        server.request_count(),
        0,
        "NC-DAR1-5 dar fetch --offline miss must make 0 network requests"
    );

    let inspect_out = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .env("CANTON_RS_DAR_CACHE", cache.path())
            .args([
                "dar",
                "inspect",
                &remote_url,
                "--offline",
                "--format",
                "json",
            ]),
    );
    assert_eq!(
        inspect_out.status.code(),
        Some(EXIT_PREFLIGHT),
        "NC-DAR1-5 dar inspect --offline miss must exit 2, got {:?}\nstderr: {}",
        inspect_out.status.code(),
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    assert_eq!(
        server.request_count(),
        0,
        "NC-DAR1-5 dar inspect --offline miss must make 0 network requests"
    );
    assert_eq!(count_blob_entries(cache.path()), 0);
}
