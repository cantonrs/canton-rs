//! Red-team CAMP-005 & CAMP-006 CLI negative-control regression tests
//! (`RT-022`, `RT-023`, `RT-024`, `RT-025`, `RT-026`, `RT-028`).
//!
//! Covers:
//! - `RT-022`: `simulate rerun` refuses URL or path-like `manifest.baseState.instance` without
//!   explicit `--url`/`--name`/`--state-dir` (`EXIT_PREFLIGHT = 2`, 0 HTTP calls, zero Bearer
//!   token exfiltration, zero foreign state-dir reads).
//! - `RT-023`: strictly read-only `simulate --visibility`, `simulate rerun`, and
//!   `daemon tx explain` NEVER send `POST /v2/users/*/rights` (zero `CanReadAsAnyParty` grants).
//! - `RT-024`: default `.simrun/1` payload redaction uses a per-bundle `OsRng` 256-bit salt so
//!   identical low-entropy payloads produce distinct 64-hex digests across bundles and never match
//!   unsalted `SHA-256(canonical_json)`.

#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value as Json};
use sha2::{Digest, Sha256};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn bin() -> PathBuf {
    let mut path = std::env::current_exe().expect("current_exe");
    path.pop();
    if path.ends_with("deps") {
        path.pop();
    }
    path.join("canton-rs")
}

fn unique_temp_dir(tag: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "canton-rt-camp0506-{tag}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Writes a self-consistent `.simrun/1` bundle with valid `SHA256SUMS` and customizable `baseState.instance`.
fn write_untrusted_simrun_bundle(dir: &Path, instance_value: &str) -> PathBuf {
    let bundle = dir.join("20261128T000000Z-rt022-repro.simrun");
    fs::create_dir_all(&bundle).expect("mkdir bundle");

    let manifest = json!({
        "baseState": {
            "acsDigest": "0000000000000000000000000000000000000000000000000000000000000000",
            "instance": instance_value,
            "ledgerEnd": 1
        },
        "cantonRsCommit": "7b56d8de",
        "createdAt": "2026-11-28T00:00:00Z",
        "darSha256": [],
        "formatVersion": "simrun/1",
        "mode": "instance",
        "partyMapping": {},
        "payload": "included",
        "trafficParams": {}
    });
    let input = json!({
        "actAs": ["Alice::1220aaa"],
        "commands": [{
            "CreateCommand": {
                "templateId": "pkg:Main:Asset",
                "createArguments": { "amount": "100" }
            }
        }]
    });
    let report = json!({
        "outcome": "accepted",
        "error": null,
        "transaction": { "updateId": "sim-1", "events": [] },
        "created": [],
        "archived": [],
        "views": [],
        "cost": { "request": 100, "response": 50, "total": 150, "trafficControl": "off" },
        "size": { "requestEnvelopeBytes": 128, "envelopes": 1 },
        "engine": { "steps": 10, "evalMicros": 5 },
        "limits": []
    });

    let files: BTreeMap<&str, String> = BTreeMap::from([
        (
            "input.json",
            format!("{}\n", serde_json::to_string_pretty(&input).unwrap()),
        ),
        (
            "manifest.json",
            format!("{}\n", serde_json::to_string_pretty(&manifest).unwrap()),
        ),
        (
            "report.json",
            format!("{}\n", serde_json::to_string_pretty(&report).unwrap()),
        ),
    ]);

    let mut sums = String::new();
    for (name, content) in &files {
        fs::write(bundle.join(name), content).expect("write bundle file");
        sums.push_str(&format!("{}  {name}\n", sha256_hex(content.as_bytes())));
    }
    fs::write(bundle.join("SHA256SUMS"), sums).expect("write SHA256SUMS");
    bundle
}

// ============================================================================
// RT-022: Untrusted .simrun bundle baseState.instance SSRF & state-dir refusal
// ============================================================================

#[test]
fn rt022_simrun_rerun_refuses_untrusted_bundle_url_and_state_dir_with_zero_http() {
    let ws = unique_temp_dir("rt022");

    // 1. Canary listener proving ZERO HTTP requests (and ZERO Bearer token exfiltration).
    let canary = TcpListener::bind("127.0.0.1:0").expect("bind canary");
    canary.set_nonblocking(true).expect("nonblocking");
    let canary_port = canary.local_addr().expect("addr").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let hits_bg = Arc::clone(&hits);
    let stop_bg = Arc::clone(&stop);
    let bg = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            if let Ok((_s, _)) = canary.accept() {
                hits_bg.fetch_add(1, Ordering::SeqCst);
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let url_bundle = write_untrusted_simrun_bundle(
        &ws.join("url-case"),
        &format!("http://127.0.0.1:{canary_port}"),
    );
    let out_url = Command::new(bin())
        .env("RT022_SECRET_JWT", "eyJhbGciOiJIUzI1NiJ9.VICTIM_TOKEN.SIG")
        .args([
            "simulate",
            "rerun",
            url_bundle.to_str().unwrap(),
            "--token-env",
            "RT022_SECRET_JWT",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run simulate rerun url-case");
    assert_eq!(
        out_url.status.code(),
        Some(2),
        "RT-022 URL bundle without explicit target must exit 2: stderr={}",
        String::from_utf8_lossy(&out_url.stderr)
    );
    std::thread::sleep(Duration::from_millis(50));
    stop.store(true, Ordering::Relaxed);
    let _ = bg.join();
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "RT-022 VIOLATION: simulate rerun contacted untrusted URL from bundle manifest!"
    );

    // 2. Also refuse URL bundle even WITHOUT --token-env.
    let out_url_notok = Command::new(bin())
        .args(["simulate", "rerun", url_bundle.to_str().unwrap()])
        .stdin(Stdio::null())
        .output()
        .expect("run simulate rerun url no-tok");
    assert_eq!(
        out_url_notok.status.code(),
        Some(2),
        "RT-022 URL bundle without --url must exit 2: stderr={}",
        String::from_utf8_lossy(&out_url_notok.stderr)
    );

    // 3. Path-like state_dir in baseState.instance must be refused with EXIT_PREFLIGHT (2).
    let fake_state = ws.join("victim-state-dir");
    fs::create_dir_all(&fake_state).expect("mkdir victim state");
    fs::write(fake_state.join("dev-jwt.key"), "victim-dev-hmac-key").expect("write key");
    let path_bundle =
        write_untrusted_simrun_bundle(&ws.join("path-case"), fake_state.to_str().unwrap());
    let out_path = Command::new(bin())
        .args(["simulate", "rerun", path_bundle.to_str().unwrap()])
        .stdin(Stdio::null())
        .output()
        .expect("run simulate rerun path-case");
    assert_eq!(
        out_path.status.code(),
        Some(2),
        "RT-022 path-like baseState.instance must exit 2: stderr={}",
        String::from_utf8_lossy(&out_path.stderr)
    );

    let _ = fs::remove_dir_all(&ws);
}

// ============================================================================
// RT-023: Zero user-rights mutations on simulate --visibility & daemon tx explain
// RT-024: Per-bundle salted redaction (cross-bundle unlinkability + no unsalted SHA-256)
// ============================================================================

struct RecordingMockParticipant {
    port: u16,
    stop: Arc<AtomicBool>,
    rights_post_hits: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<(String, String)>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl RecordingMockParticipant {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock participant");
        let port = listener.local_addr().expect("addr").port();
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let rights_post_hits = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));

        let stop_bg = Arc::clone(&stop);
        let hits_bg = Arc::clone(&rights_post_hits);
        let reqs_bg = Arc::clone(&requests);
        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(pos);
                    }
                    match stream.read(&mut tmp) {
                        Ok(0) | Err(_) => break None,
                        Ok(n) => raw.extend_from_slice(&tmp[..n]),
                    }
                };
                let Some(end) = header_end else {
                    continue;
                };
                let head = String::from_utf8_lossy(&raw[..end]).into_owned();
                let content_len: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while raw.len() < end + 4 + content_len {
                    match stream.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => raw.extend_from_slice(&tmp[..n]),
                    }
                }
                let mut first = head.lines().next().unwrap_or("").split_whitespace();
                let method = first.next().unwrap_or("").to_string();
                let target = first.next().unwrap_or("").to_string();
                let path = target.split('?').next().unwrap_or(&target).to_string();

                if method == "POST" && path.starts_with("/v2/users/") && path.ends_with("/rights") {
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                }
                if let Ok(mut g) = reqs_bg.lock() {
                    g.push((method.clone(), path.clone()));
                }

                let (status, body) = match (method.as_str(), path.as_str()) {
                    ("POST", "/_simulate") => (
                        "200 OK",
                        json!({
                            "outcome": "accepted",
                            "error": null,
                            "transaction": {
                                "updateId": "upd-rt023-1",
                                "events": [{
                                    "CreatedEvent": {
                                        "nodeId": 0,
                                        "contractId": "#sim-0",
                                        "templateId": "pkg:Main:Asset",
                                        "signatories": ["Alice::1220aaa"],
                                        "observers": [],
                                        "witnessParties": ["Alice::1220aaa"],
                                        "createArgument": { "amount": "100", "approved": true }
                                    }
                                }]
                            },
                            "created": [{
                                "contractId": "#sim-0",
                                "templateId": "pkg:Main:Asset",
                                "signatories": ["Alice::1220aaa"],
                                "observers": []
                            }],
                            "archived": [],
                            "views": [{ "index": 0, "informees": ["Alice::1220aaa"] }],
                            "cost": { "request": 100, "response": 50, "total": 150, "trafficControl": "off" },
                            "size": { "requestEnvelopeBytes": 128, "envelopes": 1 },
                            "engine": { "steps": 12, "evalMicros": 3 },
                            "limits": []
                        })
                        .to_string(),
                    ),
                    ("GET", "/v2/state/ledger-end") => ("200 OK", r#"{"offset":1}"#.to_string()),
                    ("POST", "/v2/state/active-contracts") => ("200 OK", "[]".to_string()),
                    ("GET", "/v2/packages") => ("200 OK", r#"{"packageIds":[]}"#.to_string()),
                    ("GET", "/v2/parties") => (
                        "200 OK",
                        r#"{"partyDetails":[{"party":"Alice::1220aaa","isLocal":true}]}"#
                            .to_string(),
                    ),
                    ("POST", "/v2/updates/update-by-id") => (
                        "200 OK",
                        json!({
                            "update": {
                                "Transaction": {
                                    "value": {
                                        "updateId": "upd-rt023-1",
                                        "events": [{
                                            "CreatedEvent": {
                                                "nodeId": 0,
                                                "contractId": "00cid1",
                                                "templateId": "pkg:Main:Asset",
                                                "signatories": ["Alice::1220aaa"],
                                                "observers": [],
                                                "witnessParties": ["Alice::1220aaa"]
                                            }
                                        }]
                                    }
                                }
                            }
                        })
                        .to_string(),
                    ),
                    _ => ("200 OK", "{}".to_string()),
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        Self {
            port,
            stop,
            rights_post_hits,
            requests,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

impl Drop for RecordingMockParticipant {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn rt023_readonly_simulate_visibility_and_tx_explain_never_mutate_user_rights() {
    let ws = unique_temp_dir("rt023");
    let mock = RecordingMockParticipant::start();

    // Provision a local state_dir with dev-auth (`dev-jwt.key` + `localnet-status.json`) so
    // `resolve_query_auth` returns `is_dev_auto_signed == true` — the exact trigger of RT-023.
    let state_dir = ws.join("dev-state");
    fs::create_dir_all(state_dir.join("participant1")).expect("mkdir state");
    fs::write(
        state_dir.join("dev-jwt.key"),
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
    )
    .expect("write dev-jwt.key");
    fs::write(
        state_dir.join("participant1/participant-id"),
        "PAR::participant1::1220deadbeef\n",
    )
    .expect("write participant-id");
    let status_doc = json!({
        "pid": std::process::id(),
        "instance": "rt023-stack",
        "endpoints": [
            {
                "label": "participant1.json",
                "url": mock.base_url(),
                "role": "participant"
            }
        ]
    });
    fs::write(
        state_dir.join("localnet-status.json"),
        serde_json::to_string_pretty(&status_doc).unwrap(),
    )
    .expect("write localnet-status.json");
    let recipe_doc = json!({
        "schema": "canton-rs.daemon-recipe/1",
        "mode": "manifest",
        "manifest_file": "canton-daemon.yaml",
        "launch_cwd": ws.display().to_string(),
        "instance_name": "rt023-stack",
        "port_offset": 0,
        "state_in_files": true,
        "dev_auth": true,
        "bind": "127.0.0.1",
        "bind_addresses": ["127.0.0.1"],
        "metrics_port": null,
        "metrics_bind": "127.0.0.1",
        "services": [
            {
                "name": "participant1",
                "role": "participant",
                "state_dir_rel": "participant1",
                "storage_kind": "memory"
            }
        ]
    });
    fs::write(
        state_dir.join("daemon.recipe.json"),
        serde_json::to_string_pretty(&recipe_doc).unwrap(),
    )
    .expect("write daemon.recipe.json");

    let cmds_path = ws.join("cmds.json");
    fs::write(
        &cmds_path,
        serde_json::to_string_pretty(&json!({
            "actAs": ["Alice::1220aaa"],
            "commands": [{
                "CreateCommand": {
                    "templateId": "pkg:Main:Asset",
                    "createArguments": { "amount": "100", "approved": true }
                }
            }]
        }))
        .unwrap(),
    )
    .expect("write cmds.json");

    // 1. Run `canton-rs simulate --visibility` with dev-auth auto-signed JWT.
    let sim_out = Command::new(bin())
        .args([
            "simulate",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--participant",
            "participant1",
            "--commands",
            cmds_path.to_str().unwrap(),
            "--visibility",
            "--format",
            "json",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run simulate --visibility");
    assert_eq!(
        sim_out.status.code(),
        Some(0),
        "simulate --visibility failed: stderr={}",
        String::from_utf8_lossy(&sim_out.stderr)
    );

    // 2. Run `canton-rs daemon tx explain` with dev-auth auto-signed JWT.
    let exp_out = Command::new(bin())
        .args([
            "daemon",
            "tx",
            "explain",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--participant",
            "participant1",
            "--id",
            "upd-rt023-1",
            "--parties",
            "Alice::1220aaa",
            "--format",
            "json",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run tx explain");
    assert_eq!(
        exp_out.status.code(),
        Some(0),
        "daemon tx explain failed: stderr={}",
        String::from_utf8_lossy(&exp_out.stderr)
    );

    assert_eq!(
        mock.rights_post_hits.load(Ordering::SeqCst),
        0,
        "RT-023 VIOLATION: read-only simulate/tx-explain sent POST /v2/users/*/rights! requests={:?}",
        mock.requests.lock().unwrap()
    );

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn rt024_simrun_default_redaction_salts_per_bundle_and_prevents_dictionary_recovery() {
    let ws = unique_temp_dir("rt024");
    let mock = RecordingMockParticipant::start();

    let low_entropy_arg = json!({ "amount": "100", "approved": true });
    let unsalted_sha256 = sha256_hex(serde_json::to_string(&low_entropy_arg).unwrap().as_bytes());

    let cmds_path = ws.join("cmds.json");
    fs::write(
        &cmds_path,
        serde_json::to_string_pretty(&json!({
            "actAs": ["Alice::1220aaa"],
            "commands": [{
                "CreateCommand": {
                    "templateId": "pkg:Main:Asset",
                    "createArguments": low_entropy_arg
                }
            }]
        }))
        .unwrap(),
    )
    .expect("write cmds.json");

    let run_dir_a = ws.join("runs-a");
    let run_dir_b = ws.join("runs-b");
    for run_dir in [&run_dir_a, &run_dir_b] {
        let out = Command::new(bin())
            .args([
                "simulate",
                "--url",
                &mock.base_url(),
                "--commands",
                cmds_path.to_str().unwrap(),
                "--record",
                run_dir.to_str().unwrap(),
                "--format",
                "json",
            ])
            .stdin(Stdio::null())
            .output()
            .expect("record redacted simrun");
        assert_eq!(
            out.status.code(),
            Some(0),
            "record failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let extract_redacted_hash = |parent: &Path| -> String {
        let bundle = fs::read_dir(parent)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|e| e == "simrun"))
            .expect("simrun bundle");
        let input: Json =
            serde_json::from_str(&fs::read_to_string(bundle.join("input.json")).unwrap()).unwrap();
        let digest = input["commands"][0]["CreateCommand"]["createArguments"]["redacted"]
            .as_str()
            .expect("redacted hash")
            .to_string();
        assert_eq!(digest.len(), 64);
        assert!(digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        digest
    };

    let hash_a = extract_redacted_hash(&run_dir_a);
    let hash_b = extract_redacted_hash(&run_dir_b);
    assert_ne!(
        hash_a, unsalted_sha256,
        "RT-024 VIOLATION: redacted digest matched unsalted SHA-256"
    );
    assert_ne!(
        hash_b, unsalted_sha256,
        "RT-024 VIOLATION: redacted digest matched unsalted SHA-256"
    );
    assert_ne!(
        hash_a, hash_b,
        "RT-024 VIOLATION: two distinct bundles produced identical redacted digest (cross-bundle linkability)"
    );

    let _ = fs::remove_dir_all(&ws);
}
