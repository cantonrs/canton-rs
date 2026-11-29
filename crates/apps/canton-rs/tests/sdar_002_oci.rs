//! L2 black-box integration and negative-control tests for `S-DAR-002`
//! (OCI Distribution Spec v1.1 `oci://` DAR resolver, Daml 3 `dpm` compatible).
//!
//! Covers:
//! - `DAR2-01`: `oci://127.0.0.1:<port>/org/sample:v1.0.0` with Bearer `401 -> WWW-Authenticate ->
//!   token -> manifest -> blob` flow (plus cross-origin CDN redirect stripping `Authorization` and
//!   `@sha256:<digest>` manifest pin), `dar fetch` (`cacheHit: false`), `dar cache ls`, stop mock
//!   server -> `dar fetch --offline` (`cacheHit: true`) + `dar inspect --offline` decoding `AssetHolding`.
//! - `NC-DAR2-1`: Manifest digest mismatch (`@sha256:<wrong>`) AND blob digest mismatch ->
//!   `EXIT_MISMATCH (3)`, 0 files left in `blobs/sha256/`.
//! - `NC-DAR2-2`: Unsupported layer `mediaType` (`application/vnd.unknown.blob`) AND multi-layer
//!   ambiguous manifest -> `EXIT_PREFLIGHT (2)`, 0 files left in `blobs/sha256/`.
//! - `NC-DAR2-3`: `R1`/`R6` negative controls (path traversal, userinfo `@`, `GITHUB_TOKEN` never
//!   leaked to loopback OCI registry/realm or output/cache metadata).

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde_json::{json, Value as Json};
use sha2::{Digest, Sha256};

const EXIT_PREFLIGHT: i32 = 2;
const EXIT_MISMATCH: i32 = 3;
const SAMPLE_DAR_EXPECTED_BYTES: u64 = 258_649;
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

struct SampleDarFixture {
    bytes: Vec<u8>,
    sha256: String,
    main_package_id: String,
}

fn load_sample_dar_fixture() -> SampleDarFixture {
    let path = repo_root().join("contracts/target/sample-contract.dar");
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
        let path = std::env::temp_dir().join(format!("sdar002-{tag}-{}-{seq}", std::process::id()));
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

fn bind_ephemeral_loopback_listener() -> (TcpListener, u16) {
    loop {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        let port = listener.local_addr().expect("listener local_addr").port();
        if !PROTECTED_HUB_PORTS.contains(&port) {
            return (listener, port);
        }
    }
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
}

struct MockResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl MockResponse {
    fn json(status: u16, reason: &'static str, content_type: &str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason,
            headers: vec![("Content-Type".to_string(), content_type.to_string())],
            body,
        }
    }

    fn bytes(status: u16, reason: &'static str, content_type: &str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason,
            headers: vec![("Content-Type".to_string(), content_type.to_string())],
            body,
        }
    }

    fn unauthorized_bearer(realm: &str, service: &str, scope: &str) -> Self {
        Self {
            status: 401,
            reason: "Unauthorized",
            headers: vec![(
                "WWW-Authenticate".to_string(),
                format!(r#"Bearer realm="{realm}",service="{service}",scope="{scope}""#),
            )],
            body: br#"{"errors":[{"code":"UNAUTHORIZED"}]}"#.to_vec(),
        }
    }

    fn redirect(location: String) -> Self {
        Self {
            status: 302,
            reason: "Found",
            headers: vec![("Location".to_string(), location)],
            body: Vec::new(),
        }
    }

    fn not_found() -> Self {
        Self {
            status: 404,
            reason: "Not Found",
            headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
            body: b"not found".to_vec(),
        }
    }
}

type MockHandler = Arc<dyn Fn(&RecordedRequest) -> MockResponse + Send + Sync>;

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
                            write_mock_response(&mut stream, resp);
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

fn write_mock_response(stream: &mut TcpStream, resp: MockResponse) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        resp.reason,
        resp.body.len()
    );
    for (k, v) in resp.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    if !resp.body.is_empty() {
        let _ = stream.write_all(&resp.body);
    }
    let _ = stream.flush();
}

fn clean_command() -> Command {
    let mut cmd = Command::new(bin());
    cmd.env_remove("CANTON_RS_DAR_CACHE")
        .env_remove("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP")
        .env_remove("CANTON_RS_GH_BASE_URL")
        .env_remove("CANTON_RS_OCI_TOKEN")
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

fn build_dar_manifest_bytes(
    layer_media_type: &str,
    layer_sha256: &str,
    layer_size: u64,
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
            "size": 2
        },
        "layers": [
            {
                "mediaType": layer_media_type,
                "digest": format!("sha256:{layer_sha256}"),
                "size": layer_size,
                "annotations": {
                    "org.opencontainers.image.title": "sample-contract.dar"
                }
            }
        ]
    }))
    .expect("serialize oci manifest")
}

#[test]
fn dar2_01_oci_bearer_flow_cache_hit_offline_and_inspect() {
    let fixture = load_sample_dar_fixture();
    let cache = TempDirGuard::new("dar2-01");
    let dar_bytes = Arc::new(fixture.bytes.clone());
    let dar_sha = fixture.sha256.clone();

    let manifest_bytes = Arc::new(build_dar_manifest_bytes(
        "application/vnd.daml.dar",
        &dar_sha,
        dar_bytes.len() as u64,
    ));
    let manifest_sha = hex::encode(Sha256::digest(manifest_bytes.as_ref()));
    let expected_token = "ephemeral-oci-bearer-token-01";
    let expected_auth_hdr = format!("Bearer {expected_token}");

    // Separate CDN/blob storage server to prove R6 strips Authorization on 302 blob redirect.
    let cdn_dar = Arc::clone(&dar_bytes);
    let cdn_path = format!("/cdn/blobs/{dar_sha}.dar");
    let cdn_path_for_srv = cdn_path.clone();
    let mut cdn_server = MockHttpServer::start(move |req| {
        if req.method == "GET" && req.path == cdn_path_for_srv {
            MockResponse::bytes(
                200,
                "OK",
                "application/octet-stream",
                cdn_dar.as_ref().clone(),
            )
        } else {
            MockResponse::not_found()
        }
    });
    let cdn_blob_url = format!("{}{cdn_path}", cdn_server.base_url());

    // Separate Bearer auth server (realm).
    let mut auth_server = MockHttpServer::start(move |req| {
        if req.method == "GET" && req.path.starts_with("/token?") {
            let body = serde_json::to_vec(&json!({ "token": expected_token }))
                .expect("serialize token json");
            MockResponse::json(200, "OK", "application/json", body)
        } else {
            MockResponse::not_found()
        }
    });
    let realm_url = format!("{}/token", auth_server.base_url());

    let manifest_for_srv = Arc::clone(&manifest_bytes);
    let expected_manifest_path = "/v2/org/sample/manifests/v1.0.0".to_string();
    let expected_digest_manifest_path = format!("/v2/org/sample/manifests/sha256:{manifest_sha}");
    let expected_blob_path = format!("/v2/org/sample/blobs/sha256:{dar_sha}");
    let auth_hdr_for_srv = expected_auth_hdr;

    let mut registry = MockHttpServer::start(move |req| {
        if req.path == expected_manifest_path || req.path == expected_digest_manifest_path {
            if req.headers.get("authorization").map(String::as_str)
                != Some(auth_hdr_for_srv.as_str())
            {
                return MockResponse::unauthorized_bearer(
                    &realm_url,
                    "mock-registry",
                    "repository:org/sample:pull",
                );
            }
            let accept = req.headers.get("accept").map(String::as_str).unwrap_or("");
            assert!(
                accept.contains("application/vnd.oci.image.manifest.v1+json"),
                "OCI manifest request must advertise OCI manifest Accept header, got '{accept}'"
            );
            return MockResponse::json(
                200,
                "OK",
                "application/vnd.oci.image.manifest.v1+json",
                manifest_for_srv.as_ref().clone(),
            );
        }
        if req.path == expected_blob_path {
            if req.headers.get("authorization").map(String::as_str)
                != Some(auth_hdr_for_srv.as_str())
            {
                return MockResponse::unauthorized_bearer(
                    &realm_url,
                    "mock-registry",
                    "repository:org/sample:pull",
                );
            }
            return MockResponse::redirect(cdn_blob_url.clone());
        }
        MockResponse::not_found()
    });

    let oci_ref = format!("oci://127.0.0.1:{}/org/sample:v1.0.0", registry.port());
    let cache_str = cache.path().to_str().expect("cache dir utf-8");

    // 1. First `dar fetch` executes 401 -> token exchange -> manifest -> 302 blob -> verify -> cache.
    let first = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .args([
                "dar",
                "fetch",
                &oci_ref,
                "--cache-dir",
                cache_str,
                "--format",
                "json",
            ]),
    );
    assert!(
        first.status.success(),
        "DAR2-01 first oci dar fetch failed ({}):\nstdout: {}\nstderr: {}",
        first.status,
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    let first_json: Json = serde_json::from_slice(&first.stdout).expect("parse oci fetch json");
    assert_eq!(first_json["cacheHit"], false);
    assert_eq!(first_json["sha256"], fixture.sha256);
    assert_eq!(first_json["mainPackageId"], fixture.main_package_id);
    assert_eq!(first_json["source"], oci_ref);

    // Verify full Bearer flow occurred and R6 stripped Authorization on cross-origin CDN redirect.
    assert_eq!(
        auth_server.request_count(),
        1,
        "expected exactly 1 Bearer token exchange request"
    );
    assert_eq!(
        registry.request_count(),
        3,
        "expected 3 registry requests (401 manifest + authed manifest + authed blob)"
    );
    let cdn_reqs = cdn_server.recorded_requests();
    assert_eq!(cdn_reqs.len(), 1, "expected 1 CDN blob request");
    assert!(
        !cdn_reqs[0].headers.contains_key("authorization"),
        "R6 VIOLATION: CDN redirect target received Authorization header: {:?}",
        cdn_reqs[0].headers
    );
    assert!(
        !String::from_utf8_lossy(&first.stdout).contains(expected_token)
            && !String::from_utf8_lossy(&first.stderr).contains(expected_token),
        "R6 VIOLATION: exchanged OCI bearer token leaked in CLI output"
    );

    // 2. Also verify `dar fetch` with `@sha256:<manifest_sha>` succeeds against the registry.
    let oci_digest_ref = format!(
        "oci://127.0.0.1:{}/org/sample:v1.0.0@sha256:{manifest_sha}",
        registry.port()
    );
    let digest_fetch = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .args([
                "dar",
                "fetch",
                &oci_digest_ref,
                "--cache-dir",
                cache_str,
                "--format",
                "json",
            ]),
    );
    assert!(
        digest_fetch.status.success(),
        "DAR2-01 digest-pinned oci fetch failed ({}):\nstderr: {}",
        digest_fetch.status,
        String::from_utf8_lossy(&digest_fetch.stderr)
    );
    let digest_json: Json =
        serde_json::from_slice(&digest_fetch.stdout).expect("parse digest fetch json");
    assert_eq!(digest_json["sha256"], fixture.sha256);

    // 3. `dar cache ls` deterministically lists the cached blob and OCI source(s).
    let ls_out = run_cmd(clean_command().args([
        "dar",
        "cache",
        "ls",
        "--cache-dir",
        cache_str,
        "--format",
        "json",
    ]));
    assert!(ls_out.status.success(), "DAR2-01 dar cache ls failed");
    let ls_json: Json = serde_json::from_slice(&ls_out.stdout).expect("parse cache ls json");
    assert_eq!(
        ls_json["count"], 1,
        "expected 1 deduplicated blob: {ls_json}"
    );
    assert_eq!(ls_json["entries"][0]["sha256"], fixture.sha256);
    assert_eq!(ls_json["entries"][0]["bytes"], SAMPLE_DAR_EXPECTED_BYTES);

    // 4. Stop all mock servers and verify `--offline` fetch + `dar inspect --offline`.
    let dead_port = registry.port();
    registry.stop();
    auth_server.stop();
    cdn_server.stop();
    assert!(
        TcpStream::connect(("127.0.0.1", dead_port)).is_err(),
        "mock registry port {dead_port} must be closed"
    );

    let offline_fetch = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .args([
                "dar",
                "fetch",
                &oci_ref,
                "--offline",
                "--cache-dir",
                cache_str,
                "--format",
                "json",
            ]),
    );
    assert!(
        offline_fetch.status.success(),
        "DAR2-01 offline oci fetch failed ({}):\nstderr: {}",
        offline_fetch.status,
        String::from_utf8_lossy(&offline_fetch.stderr)
    );
    let offline_json: Json =
        serde_json::from_slice(&offline_fetch.stdout).expect("parse offline fetch json");
    assert_eq!(offline_json["cacheHit"], true);
    assert_eq!(offline_json["sha256"], fixture.sha256);
    assert_eq!(offline_json["localPath"], first_json["localPath"]);

    let inspect_out = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .args([
                "dar",
                "inspect",
                &oci_ref,
                "--offline",
                "--cache-dir",
                cache_str,
                "--format",
                "json",
            ]),
    );
    assert!(
        inspect_out.status.success(),
        "DAR2-01 offline oci inspect failed ({}):\nstderr: {}",
        inspect_out.status,
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    let inspect_json: Json =
        serde_json::from_slice(&inspect_out.stdout).expect("parse oci inspect json");
    assert_eq!(inspect_json["mainPackageId"], fixture.main_package_id);
    assert!(
        json_has_asset_holding_module(&inspect_json),
        "DAR2-01 dar inspect missing AssetHolding: {inspect_json}"
    );
}

#[test]
fn nc_dar2_1_rejects_manifest_and_blob_digest_mismatch_with_exit_3() {
    let fixture = load_sample_dar_fixture();
    let good_sha = fixture.sha256.clone();
    let manifest_bytes = Arc::new(build_dar_manifest_bytes(
        "application/vnd.daml.dar",
        &good_sha,
        fixture.bytes.len() as u64,
    ));

    let wrong_manifest_digest = "00".repeat(32);
    let expected_wrong_manifest_path =
        format!("/v2/org/sample/manifests/sha256:{wrong_manifest_digest}");
    let expected_blob_mismatch_manifest_path = "/v2/org/sample/manifests/bad-blob".to_string();
    let expected_blob_path = format!("/v2/org/sample/blobs/sha256:{good_sha}");

    let manifest_for_srv = Arc::clone(&manifest_bytes);
    let server = MockHttpServer::start(move |req| {
        if req.path == expected_wrong_manifest_path
            || req.path == expected_blob_mismatch_manifest_path
        {
            return MockResponse::json(
                200,
                "OK",
                "application/vnd.oci.image.manifest.v1+json",
                manifest_for_srv.as_ref().clone(),
            );
        }
        if req.path == expected_blob_path {
            // Tampered blob bytes that do NOT match declared layer digest.
            return MockResponse::bytes(
                200,
                "OK",
                "application/octet-stream",
                b"tampered-oci-blob-payload".to_vec(),
            );
        }
        MockResponse::not_found()
    });

    // Sub-case A: Manifest digest mismatch (`@sha256:<wrong>`) -> exit 3, 0 blobs cached.
    let cache_manifest = TempDirGuard::new("nc-dar2-1-manifest");
    let bad_manifest_ref = format!(
        "oci://127.0.0.1:{}/org/sample@sha256:{wrong_manifest_digest}",
        server.port()
    );
    let out_manifest = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .env("CANTON_RS_DAR_CACHE", cache_manifest.path())
            .args(["dar", "fetch", &bad_manifest_ref, "--format", "json"]),
    );
    assert_eq!(
        out_manifest.status.code(),
        Some(EXIT_MISMATCH),
        "NC-DAR2-1 manifest digest mismatch must exit 3, got {:?}\nstderr: {}",
        out_manifest.status.code(),
        String::from_utf8_lossy(&out_manifest.stderr)
    );
    assert_eq!(
        count_blob_entries(cache_manifest.path()),
        0,
        "NC-DAR2-1 manifest digest mismatch must leave 0 files in blobs/sha256/"
    );

    // Sub-case B: Blob digest mismatch -> exit 3, 0 blobs cached.
    let cache_blob = TempDirGuard::new("nc-dar2-1-blob");
    let bad_blob_ref = format!("oci://127.0.0.1:{}/org/sample:bad-blob", server.port());
    let out_blob = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .env("CANTON_RS_DAR_CACHE", cache_blob.path())
            .args(["dar", "fetch", &bad_blob_ref, "--format", "json"]),
    );
    assert_eq!(
        out_blob.status.code(),
        Some(EXIT_MISMATCH),
        "NC-DAR2-1 blob digest mismatch must exit 3, got {:?}\nstderr: {}",
        out_blob.status.code(),
        String::from_utf8_lossy(&out_blob.stderr)
    );
    assert_eq!(
        count_blob_entries(cache_blob.path()),
        0,
        "NC-DAR2-1 blob digest mismatch must leave 0 files in blobs/sha256/"
    );
}

#[test]
fn nc_dar2_2_rejects_unsupported_media_type_and_ambiguous_multi_layer_manifest() {
    let fake_digest_a = "aa".repeat(32);
    let fake_digest_b = "bb".repeat(32);

    let unknown_manifest = Arc::new(
        serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "layers": [
                {
                    "mediaType": "application/vnd.unknown.blob",
                    "digest": format!("sha256:{fake_digest_a}"),
                    "size": 128
                }
            ]
        }))
        .expect("serialize unknown manifest"),
    );

    let ambiguous_manifest = Arc::new(
        serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "layers": [
                {
                    "mediaType": "application/vnd.daml.dar",
                    "digest": format!("sha256:{fake_digest_a}"),
                    "size": 128
                },
                {
                    "mediaType": "application/octet-stream",
                    "digest": format!("sha256:{fake_digest_b}"),
                    "size": 256
                }
            ]
        }))
        .expect("serialize ambiguous manifest"),
    );

    let u_for_srv = Arc::clone(&unknown_manifest);
    let a_for_srv = Arc::clone(&ambiguous_manifest);
    let server = MockHttpServer::start(move |req| match req.path.as_str() {
        "/v2/org/sample/manifests/unknown-mt" => MockResponse::json(
            200,
            "OK",
            "application/vnd.oci.image.manifest.v1+json",
            u_for_srv.as_ref().clone(),
        ),
        "/v2/org/sample/manifests/multi-layer" => MockResponse::json(
            200,
            "OK",
            "application/vnd.oci.image.manifest.v1+json",
            a_for_srv.as_ref().clone(),
        ),
        _ => MockResponse::not_found(),
    });

    for (tag, label) in [
        ("unknown-mt", "unsupported layer mediaType"),
        ("multi-layer", "ambiguous multi-layer manifest"),
    ] {
        let cache = TempDirGuard::new(&format!("nc-dar2-2-{tag}"));
        let oci_ref = format!("oci://127.0.0.1:{}/org/sample:{tag}", server.port());
        let out = run_cmd(
            clean_command()
                .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
                .env("CANTON_RS_DAR_CACHE", cache.path())
                .args(["dar", "fetch", &oci_ref, "--format", "json"]),
        );
        assert_eq!(
            out.status.code(),
            Some(EXIT_PREFLIGHT),
            "NC-DAR2-2 ({label}) must exit 2, got {:?}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            count_blob_entries(cache.path()),
            0,
            "NC-DAR2-2 ({label}) must leave 0 files in blobs/sha256/"
        );
    }
}

#[test]
fn nc_dar2_3_never_leaks_github_token_to_non_github_oci_registry_or_realm() {
    let fixture = load_sample_dar_fixture();
    let cache = TempDirGuard::new("nc-dar2-3");
    let dar_bytes = Arc::new(fixture.bytes.clone());
    let dar_sha = fixture.sha256;
    let manifest_bytes = Arc::new(build_dar_manifest_bytes(
        "application/vnd.daml.dar",
        &dar_sha,
        dar_bytes.len() as u64,
    ));

    let secret_gh_token = "test_gh_token_must_never_touch_oci_999";
    let exchanged_token = "loopback-oci-token-777";
    let expected_auth_hdr = format!("Bearer {exchanged_token}");

    let auth_server = MockHttpServer::start(move |req| {
        if req.method == "GET" && req.path.starts_with("/token?") {
            let body = serde_json::to_vec(&json!({ "token": exchanged_token }))
                .expect("serialize token json");
            MockResponse::json(200, "OK", "application/json", body)
        } else {
            MockResponse::not_found()
        }
    });
    let realm_url = format!("{}/token", auth_server.base_url());

    let manifest_for_srv = Arc::clone(&manifest_bytes);
    let blob_for_srv = Arc::clone(&dar_bytes);
    let blob_path = format!("/v2/org/sample/blobs/sha256:{dar_sha}");
    let registry = MockHttpServer::start(move |req| {
        if req.path == "/v2/org/sample/manifests/v1.0.0" {
            if req.headers.get("authorization").map(String::as_str)
                != Some(expected_auth_hdr.as_str())
            {
                return MockResponse::unauthorized_bearer(
                    &realm_url,
                    "mock-registry",
                    "repository:org/sample:pull",
                );
            }
            return MockResponse::json(
                200,
                "OK",
                "application/vnd.oci.image.manifest.v1+json",
                manifest_for_srv.as_ref().clone(),
            );
        }
        if req.path == blob_path {
            return MockResponse::bytes(
                200,
                "OK",
                "application/octet-stream",
                blob_for_srv.as_ref().clone(),
            );
        }
        MockResponse::not_found()
    });

    let oci_ref = format!("oci://127.0.0.1:{}/org/sample:v1.0.0", registry.port());
    let out = run_cmd(
        clean_command()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .env("CANTON_RS_DAR_CACHE", cache.path())
            .env("GITHUB_TOKEN", secret_gh_token)
            .args(["dar", "fetch", &oci_ref, "--format", "json"]),
    );
    assert!(
        out.status.success(),
        "NC-DAR2-3 fetch failed ({}):\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );

    // Neither registry nor token realm may ever receive GITHUB_TOKEN.
    for req in registry.recorded_requests() {
        let auth = req
            .headers
            .get("authorization")
            .map(String::as_str)
            .unwrap_or("");
        assert!(
            !auth.contains(secret_gh_token),
            "R6 VIOLATION: GITHUB_TOKEN leaked to non-GitHub OCI registry: {req:?}"
        );
    }
    for req in auth_server.recorded_requests() {
        let auth = req
            .headers
            .get("authorization")
            .map(String::as_str)
            .unwrap_or("");
        assert!(
            !auth.contains(secret_gh_token),
            "R6 VIOLATION: GITHUB_TOKEN leaked to non-GitHub OCI auth realm: {req:?}"
        );
    }
    assert!(!String::from_utf8_lossy(&out.stdout).contains(secret_gh_token));
    assert!(!String::from_utf8_lossy(&out.stderr).contains(secret_gh_token));
}
