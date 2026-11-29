//! L0 + L2 integration tests for `S-DIAG-003`:
//! - `canton-rs token preapproval create|lookup|cancel` (Amulet + `da-registry-local`)
//! - `canton-rs token preset up|status|reset` idempotency (`reused: true`, `DG3-05`)
//! - `da-registry-local` `USDX`/`BONDX` DvP allocation + settle flow (`DG3-04`)
//! - `direct` vs `offer` preapproval switching (`DG3-02`, `DG3-03`)
//! - `verify-oz-daml-interop.sh` missing-arg / corrupt SHA-256 rejection (`NC-DG3-04`, `DG3-06`).

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use sha2::{Digest, Sha256};

type BalanceTable = BTreeMap<(String, String), (String, String)>;

static PORT_SEQ: AtomicU16 = AtomicU16::new(0);

fn bin() -> PathBuf {
    if let Ok(p) = std::env::var("CARGO_BIN_EXE_canton-rs") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return pb;
        }
    }
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../target/debug/canton-rs")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("canonicalize repo root")
}

/// Resolves a DAR under `references/splice/daml/dars/` from either the current checkout or main git worktree.
fn resolve_splice_dar(filename: &str) -> PathBuf {
    let rel = format!("references/splice/daml/dars/{filename}");
    let root = repo_root();
    let direct = root.join(&rel);
    if direct.is_file() {
        return direct;
    }
    let dot_git = root.join(".git");
    if dot_git.is_file() {
        if let Ok(content) = fs::read_to_string(&dot_git) {
            if let Some(gitdir_raw) = content
                .lines()
                .find_map(|l| l.trim().strip_prefix("gitdir:"))
            {
                let gitdir = PathBuf::from(gitdir_raw.trim());
                let resolved = if gitdir.is_absolute() {
                    gitdir
                } else {
                    root.join(gitdir)
                };
                if let Some(main_root) = resolved
                    .parent()
                    .and_then(Path::parent)
                    .and_then(Path::parent)
                {
                    let candidate = main_root.join(&rel);
                    if candidate.is_file() {
                        return candidate;
                    }
                }
            }
        }
    }
    panic!(
        "missing Splice DAR '{}' (checked {} and main worktree)",
        filename,
        direct.display()
    );
}

fn boot_dar() -> PathBuf {
    let dar = repo_root().join("contracts/target/sample-contract.dar");
    assert!(dar.is_file(), "missing boot DAR at {}", dar.display());
    dar
}

fn sha256_file(path: &Path) -> String {
    let bytes = fs::read(path).expect("read file for sha256");
    hex::encode(Sha256::digest(&bytes))
}

fn choose_clean_ports() -> (u16, u16, u16, u16, u16) {
    let pid_base = (std::process::id() % 300) as u16 * 10;
    for attempt in 0..200u16 {
        let idx = PORT_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = 38000 + ((pid_base + idx * 10 + attempt * 10) % 6000);
        let ports = (base, base + 1, base + 2, base + 3, base + 4);
        let all_free = [ports.0, ports.1, ports.2, ports.3, ports.4]
            .into_iter()
            .all(|p| TcpListener::bind(("127.0.0.1", p)).is_ok());
        if all_free {
            return ports;
        }
    }
    panic!("unable to find 5 free consecutive ports in 38000..=44000");
}

struct PresetHarness {
    name: String,
    work_dir: PathBuf,
    xdg_state_home: PathBuf,
}

impl PresetHarness {
    fn start(tag: &str) -> Self {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = format!("sdiag003-{tag}-{}-{uniq}", std::process::id());
        let work_dir = std::env::temp_dir().join(&name);
        let xdg_state_home = work_dir.join("xdg");
        let state_dir = work_dir.join("state");
        fs::create_dir_all(&xdg_state_home).expect("mkdir xdg");
        fs::create_dir_all(&state_dir).expect("mkdir state");

        let (pub_p, adm_p, med_p, http_p, met_p) = choose_clean_ports();
        let manifest_path = work_dir.join("manifest.yaml");
        let boot_dar_path = boot_dar();
        let yaml = format!(
            "name: {name}\nsynchronizer: sync-{tag}\nstate_dir: {}\nmetrics_port: {met_p}\nservices:\n  s1:\n    role: sequencer\n    ports: [\"{pub_p}:public\", \"{adm_p}:admin\"]\n    restart: no\n  m1:\n    role: mediator\n    ports: [\"{med_p}:admin\"]\n    depends_on: [s1]\n    restart: no\n  p1:\n    role: participant\n    ports: [\"{http_p}:json-api\"]\n    dars: [\"{}\"]\n    depends_on: [s1, m1]\n    restart: no\n",
            state_dir.display(),
            boot_dar_path.display()
        );
        fs::write(&manifest_path, yaml).expect("write manifest");

        let up = Command::new(bin())
            .env("XDG_STATE_HOME", &xdg_state_home)
            .args([
                "daemon",
                "up",
                "--name",
                &name,
                "-f",
                &manifest_path.to_string_lossy(),
                "--state-in-files",
                "--port-offset",
                "0",
                "--dev-auth",
                "-d",
            ])
            .output()
            .expect("spawn daemon up");
        assert!(
            up.status.success(),
            "daemon up failed: stdout={}\nstderr={}",
            String::from_utf8_lossy(&up.stdout),
            String::from_utf8_lossy(&up.stderr)
        );
        wait_readyz("127.0.0.1", http_p);

        Self {
            name,
            work_dir,
            xdg_state_home,
        }
    }

    fn run_raw(&self, args: &[&str]) -> Output {
        Command::new(bin())
            .env("XDG_STATE_HOME", &self.xdg_state_home)
            .args(args)
            .output()
            .expect("execute canton-rs")
    }

    fn token_json(&self, args: &[&str]) -> Value {
        let mut full = Vec::with_capacity(args.len() + 4);
        full.push("token");
        full.extend_from_slice(args);
        full.extend(["--name", &self.name, "--format", "json"]);
        let out = self.run_raw(&full);
        assert!(
            out.status.success(),
            "canton-rs {} failed (exit={:?}):\nstdout={}\nstderr={}",
            full.join(" "),
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "invalid json output for `{}`: {e}\nstdout={}",
                full.join(" "),
                String::from_utf8_lossy(&out.stdout)
            )
        })
    }

    fn balances_map(&self) -> (BalanceTable, BTreeMap<String, String>) {
        let out = self.token_json(&["balances"]);
        let mut bal = BTreeMap::new();
        if let Some(arr) = out["balances"].as_array() {
            for r in arr {
                let p = r["party"].as_str().expect("party").to_string();
                let inst = r["instrument"].as_str().expect("instrument").to_string();
                let avail = r["available"].as_str().expect("avail").to_string();
                let locked = r["locked"].as_str().expect("locked").to_string();
                bal.insert((p, inst), (avail, locked));
            }
        }
        let mut supplies = BTreeMap::new();
        if let Some(arr) = out["supplies"].as_array() {
            for r in arr {
                let inst = r["instrument"].as_str().expect("inst").to_string();
                let sup = r["supply"].as_str().expect("supply").to_string();
                supplies.insert(inst, sup);
            }
        }
        (bal, supplies)
    }

    fn assert_party_bal(
        &self,
        party: &str,
        instrument: &str,
        expected_avail: &str,
        expected_locked: &str,
    ) {
        let (bal, _) = self.balances_map();
        let actual = bal
            .get(&(party.to_string(), instrument.to_string()))
            .cloned()
            .unwrap_or_else(|| ("0.0".to_string(), "0.0".to_string()));
        assert_eq!(
            (actual.0.as_str(), actual.1.as_str()),
            (expected_avail, expected_locked),
            "balance mismatch for {party} ({instrument}): got {actual:?}"
        );
    }

    fn assert_supply(&self, instrument: &str, expected_supply: &str) {
        let (_, supplies) = self.balances_map();
        let actual = supplies
            .get(instrument)
            .cloned()
            .unwrap_or_else(|| "0.0".to_string());
        assert_eq!(actual, expected_supply, "supply mismatch for {instrument}");
    }
}

impl Drop for PresetHarness {
    fn drop(&mut self) {
        let _ = Command::new(bin())
            .env("XDG_STATE_HOME", &self.xdg_state_home)
            .args(["daemon", "remove", "--name", &self.name, "--force"])
            .output();
        let _ = fs::remove_dir_all(&self.work_dir);
    }
}

fn wait_readyz(host: &str, port: u16) {
    for _ in 0..80 {
        if let Ok(mut s) = TcpStream::connect((host, port)) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let req =
                format!("GET /readyz HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
            if s.write_all(req.as_bytes()).is_ok() {
                let mut buf = String::new();
                let _ = s.read_to_string(&mut buf);
                if buf.starts_with("HTTP/1.1 200") || buf.starts_with("HTTP/1.0 200") {
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    panic!("endpoint http://{host}:{port}/readyz did not return 200");
}

#[test]
fn l0_preset_up_fails_closed_exit_2_on_invalid_profile_or_missing_oz_dar_dir() {
    let invalid = Command::new(bin())
        .args(["token", "preset", "up", "--profile", "not-a-profile"])
        .output()
        .expect("run invalid profile");
    assert_eq!(
        invalid.status.code(),
        Some(2),
        "invalid profile must exit 2: stderr={}",
        String::from_utf8_lossy(&invalid.stderr)
    );

    let oz_no_dir = Command::new(bin())
        .args(["token", "preset", "up", "--profile", "oz-cip112"])
        .output()
        .expect("run oz without dar-dir");
    assert_eq!(
        oz_no_dir.status.code(),
        Some(2),
        "oz-cip112 without --dar-dir must exit 2: stderr={}",
        String::from_utf8_lossy(&oz_no_dir.stderr)
    );

    let empty_dir = std::env::temp_dir().join(format!("sdiag003-empty-{}", std::process::id()));
    let _ = fs::remove_dir_all(&empty_dir);
    fs::create_dir_all(&empty_dir).expect("mkdir empty dir");
    let oz_empty = Command::new(bin())
        .args([
            "token",
            "preset",
            "up",
            "--profile",
            "oz-cip112",
            "--dar-dir",
            &empty_dir.to_string_lossy(),
        ])
        .output()
        .expect("run oz empty dar-dir");
    let _ = fs::remove_dir_all(&empty_dir);
    assert_eq!(
        oz_empty.status.code(),
        Some(2),
        "oz-cip112 with empty --dar-dir must exit 2: stderr={}",
        String::from_utf8_lossy(&oz_empty.stderr)
    );
}

#[test]
fn l2_da_registry_local_idempotency_dvp_and_reset() {
    let h = PresetHarness::start("da-dvp");
    let dar = resolve_splice_dar("splice-test-token-v2-1.0.2.dar");
    let dar_dir = dar
        .parent()
        .expect("dar parent")
        .to_string_lossy()
        .to_string();
    let sha_before = sha256_file(&dar);

    // 1st preset up creates RegistryAdmin, alice/bob/carol, TokenRules, USDX/BONDX, bob preapproval.
    let up1 = h.token_json(&[
        "preset",
        "up",
        "--profile",
        "da-registry-local",
        "--parties",
        "alice,bob,carol",
        "--dar-dir",
        &dar_dir,
    ]);
    assert_eq!(up1["profile"], "da-registry-local");
    assert_eq!(up1["reused"], false);
    assert_eq!(up1["instruments"], serde_json::json!(["USDX", "BONDX"]));
    let admin = up1["admin_party"].as_str().expect("admin party");
    let alice = up1["parties"]["alice"].as_str().expect("alice");
    let bob = up1["parties"]["bob"].as_str().expect("bob");
    let rules_cid_1 = up1["rules_cid"].as_str().expect("rules_cid");

    // 2nd preset up MUST be idempotent (`reused: true`, zero duplicate TokenRules or mints, DG3-05).
    let up2 = h.token_json(&[
        "preset",
        "up",
        "--profile",
        "da-registry-local",
        "--parties",
        "alice,bob,carol",
        "--dar-dir",
        &dar_dir,
    ]);
    assert_eq!(
        up2["reused"], true,
        "repeat preset up must report reused=true (DG3-05)"
    );
    assert_eq!(up2["rules_cid"], rules_cid_1);
    assert_eq!(up2["parties"]["alice"], alice);
    assert_eq!(up2["parties"]["bob"], bob);
    h.assert_party_bal(alice, "USDX", "1000.0", "0.0");
    h.assert_party_bal(bob, "BONDX", "500.0", "0.0");

    // Preset status reports active preset and active preapproval.
    let status = h.token_json(&["preset", "status"]);
    assert_eq!(status["active"], true);
    assert_eq!(status["profile"], "da-registry-local");
    assert_eq!(
        status["preapprovals"]
            .as_array()
            .expect("preapprovals")
            .len(),
        1
    );

    // DvP allocation + settle USDX 25.0 (alice->bob) vs BONDX 10.0 (bob->alice) (DG3-04).
    let a1 = h.token_json(&[
        "allocation",
        "create",
        "--settlement-id",
        "dg3-dvp-1",
        "--executor",
        admin,
        "--authorizer",
        alice,
        "--admin",
        admin,
        "--leg",
        &format!("leg1:sender:{bob}:USDX:25.0"),
        "--leg",
        &format!("leg2:receiver:{bob}:BONDX:10.0"),
    ]);
    let a2 = h.token_json(&[
        "allocation",
        "create",
        "--settlement-id",
        "dg3-dvp-1",
        "--executor",
        admin,
        "--authorizer",
        bob,
        "--admin",
        admin,
        "--leg",
        &format!("leg1:receiver:{alice}:USDX:25.0"),
        "--leg",
        &format!("leg2:sender:{alice}:BONDX:10.0"),
    ]);
    let a1_cid = a1["allocation_cid"].as_str().expect("a1 cid");
    let a2_cid = a2["allocation_cid"].as_str().expect("a2 cid");
    h.token_json(&[
        "settle",
        "dg3-dvp-1",
        "--executor",
        admin,
        "--admin",
        admin,
        "--alloc",
        a1_cid,
        "--alloc",
        a2_cid,
    ]);

    h.assert_party_bal(alice, "USDX", "975.0", "0.0");
    h.assert_party_bal(alice, "BONDX", "10.0", "0.0");
    h.assert_party_bal(bob, "USDX", "25.0", "0.0");
    h.assert_party_bal(bob, "BONDX", "490.0", "0.0");
    h.assert_supply("USDX", "1000.0");
    h.assert_supply("BONDX", "500.0");

    // Reset clears local preset & preapproval state cleanly.
    let reset = h.token_json(&["preset", "reset"]);
    assert_eq!(reset["reset"], true);
    assert_eq!(reset["previous_profile"], "da-registry-local");
    let status_after = h.token_json(&["preset", "status"]);
    assert_eq!(status_after["active"], false);

    // DAR bytes untouched (INV-4).
    assert_eq!(
        sha256_file(&dar),
        sha_before,
        "DAR bytes must remain immutable (INV-4)"
    );
}

#[test]
fn l2_da_registry_preapproval_direct_vs_offer_and_cancel() {
    let h = PresetHarness::start("da-pre");
    let dar = resolve_splice_dar("splice-test-token-v2-1.0.2.dar");
    let dar_dir = dar
        .parent()
        .expect("dar parent")
        .to_string_lossy()
        .to_string();

    let up = h.token_json(&[
        "preset",
        "up",
        "--profile",
        "da-registry-local",
        "--parties",
        "alice,bob,carol",
        "--dar-dir",
        &dar_dir,
    ]);
    let admin = up["admin_party"].as_str().expect("admin");
    let alice = up["parties"]["alice"].as_str().expect("alice");
    let bob = up["parties"]["bob"].as_str().expect("bob");
    let carol = up["parties"]["carol"].as_str().expect("carol");

    // Bob is preapproved -> lookup succeeds, transfer runs direct 1-step (DG3-02).
    let lk_bob = h.token_json(&["preapproval", "lookup", "--receiver", bob]);
    assert_eq!(lk_bob["active"], true);
    assert_eq!(lk_bob["transfer_kind"], "direct");
    let xfer_direct = h.token_json(&["transfer", "USDX", alice, bob, "10.0", "--admin", admin]);
    assert_eq!(xfer_direct["transfer_kind"], "direct");
    assert_eq!(xfer_direct["preapproved"], true);
    assert!(xfer_direct["instruction_cid"].is_null());
    h.assert_party_bal(alice, "USDX", "990.0", "0.0");
    h.assert_party_bal(bob, "USDX", "10.0", "0.0");

    // Carol is NOT preapproved -> lookup fails with 404, transfer creates 2-step offer.
    let lk_carol = h.run_raw(&[
        "token",
        "preapproval",
        "lookup",
        "--receiver",
        carol,
        "--name",
        &h.name,
    ]);
    assert!(!lk_carol.status.success());
    assert!(
        String::from_utf8_lossy(&lk_carol.stderr).contains("404"),
        "absent lookup must report 404: {}",
        String::from_utf8_lossy(&lk_carol.stderr)
    );
    let xfer_carol = h.token_json(&["transfer", "USDX", alice, carol, "15.0", "--admin", admin]);
    assert_eq!(xfer_carol["transfer_kind"], "offer");
    assert_eq!(xfer_carol["preapproved"], false);
    let carol_cid = xfer_carol["instruction_cid"]
        .as_str()
        .expect("offer instruction cid");
    h.assert_party_bal(alice, "USDX", "975.0", "15.0");
    h.token_json(&[
        "transfer", "accept", carol_cid, "--actor", carol, "--admin", admin,
    ]);
    h.assert_party_bal(carol, "USDX", "15.0", "0.0");

    // Cancel bob's preapproval -> lookup 404, transfer switches back to 2-step offer (DG3-03).
    let cancelled = h.token_json(&["preapproval", "cancel", "--receiver", bob]);
    assert_eq!(cancelled["cancelled"], true);
    assert_eq!(cancelled["transfer_kind"], "offer");
    let lk_after = h.run_raw(&[
        "token",
        "preapproval",
        "lookup",
        "--receiver",
        bob,
        "--name",
        &h.name,
    ]);
    assert!(!lk_after.status.success());
    assert!(String::from_utf8_lossy(&lk_after.stderr).contains("404"));

    let xfer_offer = h.token_json(&["transfer", "USDX", alice, bob, "5.0", "--admin", admin]);
    assert_eq!(xfer_offer["transfer_kind"], "offer");
    assert_eq!(xfer_offer["preapproved"], false);
    let offer_cid = xfer_offer["instruction_cid"]
        .as_str()
        .expect("post-cancel offer cid");
    h.token_json(&[
        "transfer", "accept", offer_cid, "--actor", bob, "--admin", admin,
    ]);
    h.assert_party_bal(bob, "USDX", "15.0", "0.0");

    // Re-create preapproval for carol and verify lookup succeeds again.
    let created = h.token_json(&[
        "preapproval",
        "create",
        "--receiver",
        carol,
        "--provider",
        admin,
        "--expires-secs",
        "3600",
    ]);
    assert_eq!(created["transfer_kind"], "direct");
    let lk_carol2 = h.token_json(&["preapproval", "lookup", "--receiver", carol]);
    assert_eq!(lk_carol2["active"], true);
    assert_eq!(lk_carol2["transfer_kind"], "direct");
}

#[test]
fn l2_amulet_preapproval_preset_direct_vs_offer_and_cancel() {
    let h = PresetHarness::start("am-pre");
    let dar = resolve_splice_dar("splice-amulet-0.1.25.dar");
    let dar_dir = dar
        .parent()
        .expect("dar parent")
        .to_string_lossy()
        .to_string();
    let sha_before = sha256_file(&dar);

    let up1 = h.token_json(&[
        "preset",
        "up",
        "--profile",
        "amulet-preapproval",
        "--parties",
        "alice,bob,carol",
        "--dar-dir",
        &dar_dir,
    ]);
    assert_eq!(up1["profile"], "amulet-preapproval");
    assert_eq!(up1["reused"], false);
    let dso = up1["admin_party"].as_str().expect("dso");
    let alice = up1["parties"]["alice"].as_str().expect("alice");
    let bob = up1["parties"]["bob"].as_str().expect("bob");

    // Repeated preset up is idempotent (`reused: true`, DG3-05).
    let up2 = h.token_json(&[
        "preset",
        "up",
        "--profile",
        "amulet-preapproval",
        "--parties",
        "alice,bob,carol",
        "--dar-dir",
        &dar_dir,
    ]);
    assert_eq!(up2["reused"], true);

    // On-ledger TransferPreapproval for bob -> direct 1-step transfer without TransferInstruction (DG3-02).
    let lk = h.token_json(&["preapproval", "lookup", "--receiver", bob]);
    assert_eq!(lk["backend"], "amulet");
    assert_eq!(lk["active"], true);
    assert_eq!(lk["transfer_kind"], "direct");

    let xfer_direct = h.token_json(&["transfer", "Amulet", alice, bob, "10.0", "--admin", dso]);
    assert_eq!(xfer_direct["transfer_kind"], "direct");
    assert_eq!(xfer_direct["preapproved"], true);
    assert!(
        xfer_direct["instruction_cid"].is_null(),
        "Amulet direct transfer must not create a TransferInstruction: {xfer_direct}"
    );
    h.assert_party_bal(alice, "Amulet", "90.0", "0.0");
    h.assert_party_bal(bob, "Amulet", "10.0", "0.0");

    // Cancel bob's on-ledger TransferPreapproval -> lookup 404 + transfer falls back to 2-step offer (DG3-03).
    let cancelled = h.token_json(&["preapproval", "cancel", "--receiver", bob]);
    assert_eq!(cancelled["backend"], "amulet");
    assert_eq!(cancelled["cancelled"], true);

    let lk_after = h.run_raw(&[
        "token",
        "preapproval",
        "lookup",
        "--receiver",
        bob,
        "--name",
        &h.name,
    ]);
    assert!(!lk_after.status.success());
    assert!(String::from_utf8_lossy(&lk_after.stderr).contains("404"));

    let xfer_offer = h.token_json(&["transfer", "Amulet", alice, bob, "5.0", "--admin", dso]);
    assert_eq!(xfer_offer["transfer_kind"], "offer");
    assert_eq!(xfer_offer["preapproved"], false);
    let instr_cid = xfer_offer["instruction_cid"]
        .as_str()
        .expect("Amulet offer instruction cid");
    h.token_json(&[
        "transfer", "accept", instr_cid, "--actor", bob, "--admin", dso,
    ]);
    h.assert_party_bal(alice, "Amulet", "85.0", "0.0");
    h.assert_party_bal(bob, "Amulet", "15.0", "0.0");

    assert_eq!(
        sha256_file(&dar),
        sha_before,
        "Amulet DAR bytes mutated (INV-4)"
    );
}

#[test]
fn nc_dg3_04_verify_oz_daml_interop_rejects_missing_and_corrupt_sha256() {
    let script = repo_root().join("scripts/verify-oz-daml-interop.sh");
    assert!(script.is_file(), "missing {}", script.display());

    // 1. Missing required --fixture-dir / --oz-repo must fail closed with exit 2 (no silent skip).
    let no_args = Command::new("bash")
        .arg(&script)
        .output()
        .expect("run verify-oz-daml-interop without args");
    assert_eq!(
        no_args.status.code(),
        Some(2),
        "expected exit 2 without args: stderr={}",
        String::from_utf8_lossy(&no_args.stderr)
    );

    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp = std::env::temp_dir().join(format!("sdiag003-oz-nc-{}-{uniq}", std::process::id()));
    fs::create_dir_all(&tmp).expect("mkdir oz fixture tmp");
    let dar_copy = tmp.join("sample-contract.dar");
    fs::copy(boot_dar(), &dar_copy).expect("copy fixture dar");

    // 2. Missing SHA256SUMS must exit 2.
    let no_sums = Command::new("bash")
        .args([
            &script.to_string_lossy(),
            "--fixture-dir",
            &tmp.to_string_lossy(),
            "--bin",
            &bin().to_string_lossy(),
        ])
        .output()
        .expect("run without SHA256SUMS");
    assert_eq!(
        no_sums.status.code(),
        Some(2),
        "missing SHA256SUMS must exit 2: stderr={}",
        String::from_utf8_lossy(&no_sums.stderr)
    );

    // 3. Corrupt SHA256SUMS must exit 3 (NC-DG3-04).
    let bad_sum = format!("{}  sample-contract.dar\n", "0".repeat(64));
    fs::write(tmp.join("SHA256SUMS"), bad_sum).expect("write corrupt SHA256SUMS");
    let corrupt = Command::new("bash")
        .args([
            &script.to_string_lossy(),
            "--fixture-dir",
            &tmp.to_string_lossy(),
            "--bin",
            &bin().to_string_lossy(),
        ])
        .output()
        .expect("run with corrupt SHA256SUMS");
    assert!(
        matches!(corrupt.status.code(), Some(2) | Some(3)),
        "corrupt SHA256SUMS must fail closed with exit 2 or 3 (NC-DG3-04), got {:?}: stderr={}",
        corrupt.status.code(),
        String::from_utf8_lossy(&corrupt.stderr)
    );

    // 4. Valid SHA256SUMS runs offline fixture-dir verification end-to-end (DG3-06).
    let good_sum = format!("{}  sample-contract.dar\n", sha256_file(&dar_copy));
    fs::write(tmp.join("SHA256SUMS"), good_sum).expect("write valid SHA256SUMS");
    let ok = Command::new("bash")
        .args([
            &script.to_string_lossy(),
            "--fixture-dir",
            &tmp.to_string_lossy(),
            "--bin",
            &bin().to_string_lossy(),
        ])
        .output()
        .expect("run with valid SHA256SUMS");
    let _ = fs::remove_dir_all(&tmp);
    assert!(
        ok.status.success(),
        "valid offline fixture-dir interop failed (exit={:?}):\nstdout={}\nstderr={}",
        ok.status.code(),
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );
}
