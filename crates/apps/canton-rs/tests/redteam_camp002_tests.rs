//! Red-team CAMP-002 negative-control regression tests (`RT-007` through `RT-011`).
//!
//! Verifies end-to-end defenses against:
//! - `RT-007`: IP-level SSRF (private/loopback/link-local/metadata/IPv4-mapped IPv6) and OCI realm pivot.
//! - `RT-008`: DAR cache symlink following (`dar cache clean --all`) and `index.json` traversal `sha`.
//! - `RT-009`: Remote DAR ZIP entry-count and uncompressed-size bomb amplification before cache commit.
//! - `RT-010`: `CANTON_RS_OCI_TOKEN` host-scope enforcement via `CANTON_RS_OCI_REGISTRY`.
//! - `RT-011`: `deploy` `scripts[].dar` remote `#sha256=` pin verification and local `R-A1` DALF check.

#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use prost::Message;
use rand::RngCore;
use serde_json::json;
use sha2::{Digest, Sha256};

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
        .expect("repo root")
}

fn sample_dar_path() -> PathBuf {
    repo_root().join("contracts/target/sample-contract.dar")
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let mut nonce = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let path = std::env::temp_dir().join(format!(
            "camp002-rt-{label}-{}-{}",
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

fn clean_cmd() -> Command {
    let mut cmd = Command::new(bin());
    cmd.env_remove("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP")
        .env_remove("CANTON_RS_GH_BASE_URL")
        .env_remove("CANTON_RS_DAR_CACHE")
        .env_remove("CANTON_RS_OCI_TOKEN")
        .env_remove("CANTON_RS_OCI_REGISTRY")
        .env_remove("GITHUB_TOKEN")
        .env_remove("GH_TOKEN");
    cmd
}

#[derive(Clone, Debug)]
struct RecordedReq {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
}

struct MockResp {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

struct MockServer {
    port: u16,
    stop: Arc<AtomicBool>,
    recorded: Arc<Mutex<Vec<RecordedReq>>>,
    hits: Arc<AtomicUsize>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&RecordedReq) -> MockResp + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let port = listener.local_addr().expect("local addr").port();
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let hits = Arc::new(AtomicUsize::new(0));

        let stop_bg = Arc::clone(&stop);
        let rec_bg = Arc::clone(&recorded);
        let hits_bg = Arc::clone(&hits);
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        if let Some(req) = read_http_req(&mut stream) {
                            hits_bg.fetch_add(1, Ordering::SeqCst);
                            rec_bg
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push(req.clone());
                            let resp = handler(&req);
                            let mut head = format!(
                                "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                                resp.status,
                                resp.reason,
                                resp.body.len()
                            );
                            for (k, v) in &resp.headers {
                                head.push_str(&format!("{k}: {v}\r\n"));
                            }
                            head.push_str("\r\n");
                            let _ = stream.write_all(head.as_bytes());
                            let _ = stream.write_all(&resp.body);
                            let _ = stream.flush();
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            port,
            stop,
            recorded,
            hits,
            handle: Some(handle),
        }
    }

    fn port(&self) -> u16 {
        self.port
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn requests(&self) -> Vec<RecordedReq> {
        self.recorded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_http_req(stream: &mut std::net::TcpStream) -> Option<RecordedReq> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 64 * 1024 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Some(RecordedReq {
        method,
        path,
        headers,
    })
}

fn run_output(cmd: &mut Command) -> Output {
    cmd.output().expect("execute canton-rs")
}

fn crc32(data: &[u8]) -> u32 {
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

/// Builds a minimal stored ZIP archive with optional overridden declared uncompressed size per entry.
fn build_synthetic_zip(entries: &[(&str, &[u8], Option<u32>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data, declared_uncomp_override) in entries {
        let offset = out.len() as u32;
        let name_bytes = name.as_bytes();
        let checksum = crc32(data);
        let comp_len = data.len() as u32;
        let uncomp_len = declared_uncomp_override.unwrap_or(comp_len);

        // Local file header
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&checksum.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory header
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&checksum.to_le_bytes());
        central.extend_from_slice(&comp_len.to_le_bytes());
        central.extend_from_slice(&uncomp_len.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&central);

    // End of Central Directory
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn rt007_cli_blocks_ssrf_ips_and_oci_realm_pivot() {
    let cache = TempDirGuard::new("rt007");

    // 1. Direct HTTPS to metadata, private, loopback (without allow flag), and IPv4-mapped IPv6.
    let loopback_sink = MockServer::start(|_| MockResp {
        status: 200,
        reason: "OK",
        headers: vec![],
        body: b"should-never-connect".to_vec(),
    });
    let blocked_urls = [
        "https://169.254.169.254/latest/meta-data/sample.dar".to_string(),
        "https://10.0.0.1/internal.dar".to_string(),
        "https://[::ffff:7f00:1]:443/mapped.dar".to_string(),
        "https://[::ffff:a9fe:a9fe]:443/mapped-meta.dar".to_string(),
        format!("https://127.0.0.1:{}/local.dar", loopback_sink.port()),
    ];
    for url in &blocked_urls {
        let out = run_output(clean_cmd().args([
            "dar",
            "fetch",
            url,
            "--cache-dir",
            cache.path().to_str().unwrap(),
        ]));
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for SSRF target {url}, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("forbidden private/loopback/link-local"),
            "expected SSRF rejection message for {url}, got: {stderr}"
        );
    }
    assert_eq!(
        loopback_sink.hits(),
        0,
        "loopback target must receive 0 TCP connections when allow_loopback is disabled"
    );

    // 2. OCI 401 WWW-Authenticate realm pointing to cloud metadata IP is blocked before connect.
    let oci_evil = MockServer::start(|_| MockResp {
        status: 401,
        reason: "Unauthorized",
        headers: vec![(
            "WWW-Authenticate".to_string(),
            r#"Bearer realm="https://169.254.169.254/token",service="evil""#.to_string(),
        )],
        body: vec![],
    });
    let oci_ref = format!("oci://127.0.0.1:{}/org/pkg:v1", oci_evil.port());
    let out = run_output(
        clean_cmd()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .args([
                "dar",
                "fetch",
                &oci_ref,
                "--cache-dir",
                cache.path().to_str().unwrap(),
            ]),
    );
    assert_eq!(
        out.status.code(),
        Some(2),
        "OCI metadata realm pivot must exit 2, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("forbidden private/loopback/link-local"),
        "expected SSRF block on OCI realm pivot, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(unix)]
#[test]
fn rt008_cli_clean_cache_refuses_symlinks_preserves_non_dar_and_blocks_bad_index_sha() {
    use std::os::unix::fs::symlink;

    // 1. Symlinked blobs/sha256 must fail with exit 2 and delete 0 victim files.
    let ws = TempDirGuard::new("rt008-sym");
    let victim_dir = ws.path().join("victim");
    fs::create_dir_all(&victim_dir).unwrap();
    let victim_note = victim_dir.join("keep.txt");
    let victim_dar = victim_dir.join(format!("{}.dar", "a".repeat(64)));
    fs::write(&victim_note, "precious").unwrap();
    fs::write(&victim_dar, "precious-dar").unwrap();

    let cache_sym = ws.path().join("cache-sym");
    fs::create_dir_all(cache_sym.join("blobs")).unwrap();
    symlink(&victim_dir, cache_sym.join("blobs/sha256")).unwrap();

    let out = run_output(clean_cmd().args([
        "dar",
        "cache",
        "clean",
        "--all",
        "--cache-dir",
        cache_sym.path_or_str(),
    ]));
    assert_eq!(
        out.status.code(),
        Some(2),
        "symlinked blobs/sha256 must fail exit 2, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(victim_note.is_file(), "victim non-dar file must survive");
    assert!(victim_dar.is_file(), "victim dar file must survive");

    // 2. Real blobs/sha256 directory: clean --all removes ONLY 64-hex `.dar` files.
    let cache_real = ws.path().join("cache-real");
    let blobs_dir = cache_real.join("blobs/sha256");
    fs::create_dir_all(&blobs_dir).unwrap();
    let valid_blob = blobs_dir.join(format!("{}.dar", "b".repeat(64)));
    let non_dar = blobs_dir.join("README.txt");
    let non_sha_dar = blobs_dir.join("not-a-sha.dar");
    fs::write(&valid_blob, b"blob").unwrap();
    fs::write(&non_dar, b"keep-me").unwrap();
    fs::write(&non_sha_dar, b"keep-me-too").unwrap();

    let out_clean = run_output(clean_cmd().args([
        "dar",
        "cache",
        "clean",
        "--all",
        "--cache-dir",
        cache_real.to_str().unwrap(),
    ]));
    assert!(
        out_clean.status.success(),
        "real cache clean failed: {}",
        String::from_utf8_lossy(&out_clean.stderr)
    );
    assert!(!valid_blob.exists(), "valid 64-hex .dar must be removed");
    assert!(non_dar.is_file(), "non-dar file must NOT be deleted");
    assert!(non_sha_dar.is_file(), "non-64-hex .dar must NOT be deleted");

    // 3. Tampered index.json with path traversal `sha` must fail exit 2 before Path::join.
    let cache_idx = ws.path().join("cache-idx");
    fs::create_dir_all(cache_idx.join("blobs/sha256")).unwrap();
    fs::write(
        cache_idx.join("index.json"),
        serde_json::to_string_pretty(&json!({
            "schema": "canton-rs.dar-cache/1",
            "entries": {
                "https://example.com/pkg.dar": "../../outside"
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let out_idx = run_output(clean_cmd().args([
        "dar",
        "fetch",
        "https://example.com/pkg.dar",
        "--offline",
        "--cache-dir",
        cache_idx.to_str().unwrap(),
    ]));
    assert_eq!(
        out_idx.status.code(),
        Some(2),
        "corrupt traversal index.json must exit 2, stderr={}",
        String::from_utf8_lossy(&out_idx.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_idx.stderr).contains("invalid sha256"),
        "expected invalid sha256 error, got: {}",
        String::from_utf8_lossy(&out_idx.stderr)
    );
}

trait PathExtStr {
    fn path_or_str(&self) -> &str;
}

impl PathExtStr for PathBuf {
    fn path_or_str(&self) -> &str {
        self.to_str().unwrap()
    }
}

#[test]
fn rt009_cli_rejects_remote_zip_entry_count_and_uncompressed_size_bombs_with_zero_cached_files() {
    let cache = TempDirGuard::new("rt009");

    // 1. Entry count bomb: 4097 tiny entries (> REMOTE_DAR_MAX_ZIP_ENTRIES = 4096).
    let names: Vec<String> = (0..4097).map(|i| format!("e{i}.txt")).collect();
    let entry_refs: Vec<(&str, &[u8], Option<u32>)> = names
        .iter()
        .map(|n| (n.as_str(), b"x" as &[u8], None))
        .collect();
    let many_entries_zip = Arc::new(build_synthetic_zip(&entry_refs));

    // 2. Uncompressed size bomb: single entry claiming 65 MiB (> 64 MiB per-entry cap).
    let huge_entry_zip = Arc::new(build_synthetic_zip(&[(
        "META-INF/MANIFEST.MF",
        b"Manifest-Version: 1.0\n",
        Some(65 * 1024 * 1024),
    )]));

    let many_clone = Arc::clone(&many_entries_zip);
    let huge_clone = Arc::clone(&huge_entry_zip);
    let server = MockServer::start(move |req| match req.path.as_str() {
        "/many-entries.dar" => MockResp {
            status: 200,
            reason: "OK",
            headers: vec![(
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            )],
            body: many_clone.as_ref().clone(),
        },
        "/huge-entry.dar" => MockResp {
            status: 200,
            reason: "OK",
            headers: vec![(
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            )],
            body: huge_clone.as_ref().clone(),
        },
        _ => MockResp {
            status: 404,
            reason: "Not Found",
            headers: vec![],
            body: vec![],
        },
    });

    for (path, expected_substr) in [
        ("/many-entries.dar", "ZIP entries"),
        ("/huge-entry.dar", "uncompressed size"),
    ] {
        let url = format!("http://127.0.0.1:{}{path}", server.port());
        let out = run_output(
            clean_cmd()
                .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
                .args([
                    "dar",
                    "fetch",
                    &url,
                    "--cache-dir",
                    cache.path().to_str().unwrap(),
                ]),
        );
        assert_eq!(
            out.status.code(),
            Some(3),
            "expected exit 3 for {path}, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_substr),
            "expected '{expected_substr}' in stderr for {path}, got: {stderr}"
        );
    }

    // Zero files left in blobs/sha256 or tmp.
    let blobs_dir = cache.path().join("blobs/sha256");
    if blobs_dir.exists() {
        assert_eq!(fs::read_dir(&blobs_dir).unwrap().count(), 0);
    }
    let tmp_dir = cache.path().join("tmp");
    if tmp_dir.exists() {
        assert_eq!(fs::read_dir(&tmp_dir).unwrap().count(), 0);
    }
}

#[test]
fn rt010_cli_oci_token_is_strictly_scoped_by_registry_allowlist() {
    let dar_bytes = Arc::new(fs::read(sample_dar_path()).expect("read sample dar"));
    let dar_sha = hex::encode(Sha256::digest(dar_bytes.as_ref()));
    let manifest_bytes = Arc::new(
        serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "layers": [{
                "mediaType": "application/vnd.daml.dar",
                "digest": format!("sha256:{dar_sha}"),
                "size": dar_bytes.len()
            }]
        }))
        .unwrap(),
    );

    let secret = "oci-private-token-rt010-secret-999";
    let expected_auth = format!("Bearer {secret}");

    // Trusted registry A requires Bearer secret.
    let m_a = Arc::clone(&manifest_bytes);
    let b_a = Arc::clone(&dar_bytes);
    let blob_path_a = format!("/v2/org/sample/blobs/sha256:{dar_sha}");
    let auth_a = expected_auth.clone();
    let reg_a = MockServer::start(move |req| {
        if req.headers.get("authorization").map(String::as_str) != Some(auth_a.as_str()) {
            return MockResp {
                status: 401,
                reason: "Unauthorized",
                headers: vec![],
                body: vec![],
            };
        }
        if req.path == "/v2/org/sample/manifests/v1" {
            MockResp {
                status: 200,
                reason: "OK",
                headers: vec![(
                    "Content-Type".to_string(),
                    "application/vnd.oci.image.manifest.v1+json".to_string(),
                )],
                body: m_a.as_ref().clone(),
            }
        } else if req.path == blob_path_a {
            MockResp {
                status: 200,
                reason: "OK",
                headers: vec![(
                    "Content-Type".to_string(),
                    "application/octet-stream".to_string(),
                )],
                body: b_a.as_ref().clone(),
            }
        } else {
            MockResp {
                status: 404,
                reason: "Not Found",
                headers: vec![],
                body: vec![],
            }
        }
    });

    // Untrusted registry B serves anonymously and records whether any Authorization header arrives.
    let m_b = Arc::clone(&manifest_bytes);
    let b_b = Arc::clone(&dar_bytes);
    let blob_path_b = format!("/v2/org/sample/blobs/sha256:{dar_sha}");
    let reg_b = MockServer::start(move |req| {
        if req.path == "/v2/org/sample/manifests/v1" {
            MockResp {
                status: 200,
                reason: "OK",
                headers: vec![(
                    "Content-Type".to_string(),
                    "application/vnd.oci.image.manifest.v1+json".to_string(),
                )],
                body: m_b.as_ref().clone(),
            }
        } else if req.path == blob_path_b {
            MockResp {
                status: 200,
                reason: "OK",
                headers: vec![(
                    "Content-Type".to_string(),
                    "application/octet-stream".to_string(),
                )],
                body: b_b.as_ref().clone(),
            }
        } else {
            MockResp {
                status: 404,
                reason: "Not Found",
                headers: vec![],
                body: vec![],
            }
        }
    });

    // 1. Without CANTON_RS_OCI_REGISTRY (fail-closed): reg_b must receive 0 Authorization headers.
    let cache1 = TempDirGuard::new("rt010-unset");
    let oci_b = format!("oci://127.0.0.1:{}/org/sample:v1", reg_b.port());
    let out1 = run_output(
        clean_cmd()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .env("CANTON_RS_OCI_TOKEN", secret)
            .args([
                "dar",
                "fetch",
                &oci_b,
                "--cache-dir",
                cache1.path().to_str().unwrap(),
            ]),
    );
    assert!(
        out1.status.success(),
        "anonymous pull from reg_b failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    for req in reg_b.requests() {
        assert!(
            !req.headers.contains_key("authorization"),
            "RT-010 VIOLATION: OCI token leaked to reg_b when CANTON_RS_OCI_REGISTRY unset: {req:?}"
        );
    }

    // 2. Scoped to reg_a: pull from reg_b must STILL receive 0 Authorization headers.
    let cache2 = TempDirGuard::new("rt010-other");
    let scope_a = format!("127.0.0.1:{}", reg_a.port());
    let out2 = run_output(
        clean_cmd()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .env("CANTON_RS_OCI_TOKEN", secret)
            .env("CANTON_RS_OCI_REGISTRY", &scope_a)
            .args([
                "dar",
                "fetch",
                &oci_b,
                "--cache-dir",
                cache2.path().to_str().unwrap(),
            ]),
    );
    assert!(
        out2.status.success(),
        "scoped pull from reg_b failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    for req in reg_b.requests() {
        assert!(
            !req.headers.contains_key("authorization"),
            "RT-010 VIOLATION: OCI token scoped to reg_a leaked to reg_b: {req:?}"
        );
    }

    // 3. Positive control: pull from reg_a with matching CANTON_RS_OCI_REGISTRY succeeds with token.
    let cache3 = TempDirGuard::new("rt010-match");
    let oci_a = format!("oci://127.0.0.1:{}/org/sample:v1", reg_a.port());
    let out3 = run_output(
        clean_cmd()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .env("CANTON_RS_OCI_TOKEN", secret)
            .env("CANTON_RS_OCI_REGISTRY", &scope_a)
            .args([
                "dar",
                "fetch",
                &oci_a,
                "--cache-dir",
                cache3.path().to_str().unwrap(),
            ]),
    );
    assert!(
        out3.status.success(),
        "authorized pull from reg_a must succeed: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    assert!(
        reg_a
            .requests()
            .iter()
            .any(|r| r.headers.get("authorization").map(String::as_str)
                == Some(expected_auth.as_str())),
        "reg_a must receive authorized Bearer token"
    );
}

#[test]
fn rt011_cli_deploy_script_dar_enforces_remote_pin_and_local_r_a1_verification() {
    let ws = TempDirGuard::new("rt011");
    let cache = TempDirGuard::new("rt011-cache");
    let dar_bytes = Arc::new(fs::read(sample_dar_path()).expect("read sample dar"));

    // Mock remote DAR host serving valid sample-contract.dar.
    let dar_clone = Arc::clone(&dar_bytes);
    let dar_server = MockServer::start(move |req| {
        if req.path == "/sample.dar" {
            MockResp {
                status: 200,
                reason: "OK",
                headers: vec![(
                    "Content-Type".to_string(),
                    "application/octet-stream".to_string(),
                )],
                body: dar_clone.as_ref().clone(),
            }
        } else {
            MockResp {
                status: 404,
                reason: "Not Found",
                headers: vec![],
                body: vec![],
            }
        }
    });

    // Minimal read-only mock participant JSON API for `deploy --dry-run`.
    let participant = MockServer::start(|req| match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/v2/package-vetting/list") => MockResp {
            status: 200,
            reason: "OK",
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: br#"{"vettedPackages":[]}"#.to_vec(),
        },
        ("GET", "/v2/packages") => MockResp {
            status: 200,
            reason: "OK",
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: br#"{"packageIds":[]}"#.to_vec(),
        },
        ("GET", "/v2/parties") => MockResp {
            status: 200,
            reason: "OK",
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: br#"{"partyDetails":[]}"#.to_vec(),
        },
        ("GET", "/v2/users") => MockResp {
            status: 200,
            reason: "OK",
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: br#"{"users":[]}"#.to_vec(),
        },
        _ => MockResp {
            status: 404,
            reason: "Not Found",
            headers: vec![],
            body: vec![],
        },
    });

    // Case 1: Remote `scripts[0].dar` has a mismatched `#sha256=` pin -> must fail with exit 3.
    let remote_url = format!("http://127.0.0.1:{}/sample.dar", dar_server.port());
    let wrong_pin = "0".repeat(64);
    let manifest_pin = ws.path().join("pin-mismatch.yaml");
    fs::write(
        &manifest_pin,
        format!(
            r#"schema: canton-rs.deploy/1
project:
  builder: none
  dars:
    - "{remote_url}"
profiles:
  localnet:
    upgrade_check: false
    participants:
      - name: p1
        json_api_url: "http://127.0.0.1:{}"
    scripts:
      - dar: "{remote_url}#sha256={wrong_pin}"
        script_name: "Main:setup"
        user_id: "participant_admin"
"#,
            participant.port()
        ),
    )
    .unwrap();

    let out_pin = run_output(
        clean_cmd()
            .env("CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP", "1")
            .args([
                "deploy",
                "--file",
                manifest_pin.to_str().unwrap(),
                "--profile",
                "localnet",
                "--dry-run",
                "--no-build",
                "--cache-dir",
                cache.path().to_str().unwrap(),
            ]),
    );
    assert_eq!(
        out_pin.status.code(),
        Some(3),
        "mismatched remote script #sha256 pin must exit 3, stderr={}",
        String::from_utf8_lossy(&out_pin.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_pin.stderr).contains("does not match resolved project DAR"),
        "expected script pin mismatch error, got: {}",
        String::from_utf8_lossy(&out_pin.stderr)
    );

    // Case 2: Separate local `scripts[0].dar` with tampered DALF package hash -> must fail exit 3 (`R-A1`).
    let archive = lf_archive::proto::daml_lf::Archive {
        hash_function: lf_archive::proto::daml_lf::HashFunction::Sha256 as i32,
        hash: "00".repeat(32),
        payload: b"tampered-script-dalf-payload".to_vec(),
    };
    let dalf = archive.encode_to_vec();
    let mf = b"Manifest-Version: 1.0\nMain-Dalf: main.dalf\nDalfs: main.dalf\nFormat: daml-lf\n";
    let tampered_dar_path = ws.path().join("tampered-script.dar");
    fs::write(
        &tampered_dar_path,
        build_synthetic_zip(&[
            ("META-INF/MANIFEST.MF", mf, None),
            ("main.dalf", &dalf, None),
        ]),
    )
    .unwrap();

    let manifest_local = ws.path().join("tampered-local-script.yaml");
    fs::write(
        &manifest_local,
        format!(
            r#"schema: canton-rs.deploy/1
project:
  builder: none
  dars:
    - "{}"
profiles:
  localnet:
    upgrade_check: false
    participants:
      - name: p1
        json_api_url: "http://127.0.0.1:{}"
    scripts:
      - dar: "{}"
        script_name: "Main:setup"
        user_id: "participant_admin"
"#,
            sample_dar_path().display(),
            participant.port(),
            tampered_dar_path.display(),
        ),
    )
    .unwrap();

    let out_local = run_output(clean_cmd().args([
        "deploy",
        "--file",
        manifest_local.to_str().unwrap(),
        "--profile",
        "localnet",
        "--dry-run",
        "--no-build",
    ]));
    assert_eq!(
        out_local.status.code(),
        Some(3),
        "tampered local script DAR must fail with exit 3, stderr={}",
        String::from_utf8_lossy(&out_local.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_local.stderr).contains("DAR package id hash mismatch"),
        "expected R-A1 DALF hash mismatch error, got: {}",
        String::from_utf8_lossy(&out_local.stderr)
    );
}
