//! L0 unit tests and mock-server verification for `canton-rs deploy` (`S-ECO-002`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use clap::Parser;
use prost::Message as _;
use serde_json::{json, Value as Json};

use crate::commands::exit_code::{decode_exit, EXIT_MISMATCH, EXIT_PREFLIGHT};
use crate::commands::supervisor::query::EndpointTarget;

use super::builder::{
    load_and_validate_dars, resolve_and_build_dars, BuilderRunner, DarBuildOptions, ResolvedDarSpec,
};
use super::manifest::{
    load_deploy_lock, lock_file_path, parse_daml_yaml_str, parse_deploy_http_url,
    parse_deploy_manifest_str, render_init_manifest, save_deploy_lock, validate_party_hint,
    BuilderMode, DeployLock, ExecutedScriptRecord, LockedRemoteDar, ProjectSpec,
    ResolvedParticipant, DEPLOY_LOCK_SCHEMA, DEPLOY_MANIFEST_SCHEMA,
};
use super::planner::{
    build_deploy_plan, fetch_all_participant_states, match_existing_party, render_plan_json,
    CanonicalRight, ParticipantRemoteState, PlanAction, PlanBuildOptions, PlanStepKind,
    VettedPackageInfo, DEPLOY_PLAN_SCHEMA,
};
use super::{sanitize_secrets, DeployAction, DeployArgs, DeployFormatArg};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Parser, Debug)]
struct TestDeployCli {
    #[command(flatten)]
    deploy: DeployArgs,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("canonicalize repo root")
}

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "canton-deploy-unit-{tag}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn sample_dar_path() -> PathBuf {
    let p = repo_root().join("contracts/target/sample-contract.dar");
    assert!(p.is_file(), "sample-contract.dar must exist");
    p
}

fn script_host_dar_path() -> PathBuf {
    let p = repo_root().join("tests/oracle/script-host/script-host.dar");
    assert!(p.is_file(), "script-host.dar must exist");
    p
}

struct MockBuilder {
    available: BTreeSet<String>,
    calls: Mutex<Vec<(String, PathBuf)>>,
    create_dist_dar: Option<PathBuf>,
    fail_tool: Option<String>,
}

impl MockBuilder {
    fn new(tools: &[&str]) -> Self {
        Self {
            available: tools.iter().map(|s| (*s).to_string()).collect(),
            calls: Mutex::new(Vec::new()),
            create_dist_dar: None,
            fail_tool: None,
        }
    }
}

impl BuilderRunner for MockBuilder {
    fn tool_available(&self, tool: &str) -> bool {
        self.available.contains(tool)
    }

    fn run_build(&self, tool: &str, work_dir: &Path) -> Result<(), String> {
        self.calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((tool.to_string(), work_dir.to_path_buf()));
        if self.fail_tool.as_deref() == Some(tool) {
            return Err(crate::commands::exit_code::exit_with_message(
                EXIT_PREFLIGHT,
                format!("simulated '{tool} build' failure"),
            ));
        }
        if let Some(ref dist_path) = self.create_dist_dar {
            if let Some(parent) = dist_path.parent() {
                fs::create_dir_all(parent).expect("mkdir dist");
            }
            fs::copy(sample_dar_path(), dist_path).expect("copy sample dar as built output");
        }
        Ok(())
    }
}

#[test]
fn deploy_cli_parses_init_apply_and_status_forms() {
    let apply = TestDeployCli::try_parse_from([
        "deploy",
        "--profile",
        "devnet",
        "--file",
        "custom.yaml",
        "--dry-run",
        "--no-build",
        "--skip-scripts",
        "--re-run-scripts",
        "--offline",
        "--frozen-lockfile",
        "--refresh",
        "--cache-dir",
        "/tmp/dar-cache",
        "--format",
        "json",
    ])
    .expect("parse apply");
    assert!(apply.deploy.action.is_none());
    assert_eq!(apply.deploy.profile, "devnet");
    assert_eq!(apply.deploy.file, PathBuf::from("custom.yaml"));
    assert!(apply.deploy.dry_run);
    assert!(apply.deploy.no_build);
    assert!(apply.deploy.skip_scripts);
    assert!(apply.deploy.re_run_scripts);
    assert!(apply.deploy.offline);
    assert!(apply.deploy.frozen_lockfile);
    assert!(apply.deploy.refresh);
    assert_eq!(
        apply.deploy.cache_dir,
        Some(PathBuf::from("/tmp/dar-cache"))
    );
    assert_eq!(apply.deploy.format, DeployFormatArg::Json);

    let init = TestDeployCli::try_parse_from([
        "deploy",
        "init",
        "--from-daml-yaml",
        "contracts/daml.yaml",
        "--output",
        "out.yaml",
        "--force",
    ])
    .expect("parse init");
    match init.deploy.action {
        Some(DeployAction::Init(a)) => {
            assert_eq!(a.from_daml_yaml, Some(PathBuf::from("contracts/daml.yaml")));
            assert_eq!(a.output, PathBuf::from("out.yaml"));
            assert!(a.force);
        }
        other => panic!("expected Init action, got {other:?}"),
    }

    let status = TestDeployCli::try_parse_from([
        "deploy",
        "status",
        "--profile",
        "localnet",
        "--file",
        "canton-deploy.yaml",
        "--offline",
        "--frozen-lockfile",
        "--cache-dir",
        "/tmp/dar-cache",
        "--format",
        "json",
    ])
    .expect("parse status");
    match status.deploy.action {
        Some(DeployAction::Status(s)) => {
            assert_eq!(s.profile, "localnet");
            assert!(s.offline);
            assert!(s.frozen_lockfile);
            assert_eq!(s.cache_dir, Some(PathBuf::from("/tmp/dar-cache")));
            assert_eq!(s.format, DeployFormatArg::Json);
        }
        other => panic!("expected Status action, got {other:?}"),
    }
}

#[test]
fn deploy_eco2_01_init_manifest_roundtrips_with_daml_yaml() {
    let daml_raw = r#"
sdk-version: 3.7.1
name: sample-contract
version: 0.1.0
source: daml
init-script: Main:setup
"#;
    let meta = parse_daml_yaml_str(daml_raw, Path::new("contracts")).expect("parse daml.yaml");
    assert_eq!(meta.name, "sample-contract");
    assert_eq!(meta.version, "0.1.0");
    assert_eq!(meta.init_script.as_deref(), Some("Main:setup"));
    assert_eq!(
        meta.dist_dar_path(),
        PathBuf::from("contracts/.daml/dist/sample-contract-0.1.0.dar")
    );

    let rendered = render_init_manifest(Some((Path::new("./contracts/daml.yaml"), &meta)));
    let parsed = parse_deploy_manifest_str(&rendered, Path::new("."), &BTreeMap::new())
        .expect("generated init manifest must parse cleanly");
    assert_eq!(parsed.schema, DEPLOY_MANIFEST_SCHEMA);
    assert_eq!(parsed.project.builder, BuilderMode::Auto);
    let profile = parsed.profile("localnet").expect("localnet profile");
    assert_eq!(profile.daemon_instance.as_deref(), Some("dev"));
    assert_eq!(profile.parties.len(), 2);
    assert_eq!(profile.users.len(), 1);
    assert_eq!(profile.scripts.len(), 1);
    assert_eq!(
        profile.scripts[0].script_name.as_deref(),
        Some("Main:setup")
    );
}

#[test]
fn deploy_nc_e2_2_rejects_missing_env_unknown_profile_bad_schema_and_https_url() {
    let raw_missing_env = r#"
schema: canton-rs.deploy/1
project:
  builder: none
  dars: ["./a.dar"]
profiles:
  localnet:
    participants:
      - name: p1
        json_api_url: "${MISSING_DEPLOY_SECRET_XYZ}"
"#;
    let err = parse_deploy_manifest_str(raw_missing_env, Path::new("."), &BTreeMap::new())
        .expect_err("missing env var must fail");
    assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT, "err={err}");

    let raw_with_default = r#"
schema: canton-rs.deploy/1
project:
  builder: none
  dars: ["./a.dar"]
profiles:
  localnet:
    participants:
      - name: p1
        json_api_url: "${CANTON_DEPLOY_TEST_URL:-http://127.0.0.1:47100}"
"#;
    let parsed = parse_deploy_manifest_str(raw_with_default, Path::new("."), &BTreeMap::new())
        .expect("default env expansion");
    assert_eq!(
        parsed.profile("localnet").expect("localnet").participants[0].json_api_url,
        "http://127.0.0.1:47100"
    );
    let unknown_err = parsed
        .profile("unknown")
        .expect_err("unknown profile must fail");
    assert_eq!(decode_exit(&unknown_err).0, EXIT_PREFLIGHT);

    let bad_schema = r#"
schema: canton-rs.deploy/99
profiles:
  localnet:
    daemon_instance: dev
"#;
    let schema_err = parse_deploy_manifest_str(bad_schema, Path::new("."), &BTreeMap::new())
        .expect_err("bad schema must fail");
    assert_eq!(decode_exit(&schema_err).0, EXIT_PREFLIGHT);

    let https_err = parse_deploy_http_url("https://devnet.example.com:443")
        .expect_err("https must be rejected with actionable error");
    assert_eq!(decode_exit(&https_err).0, EXIT_PREFLIGHT);
    assert!(
        https_err.contains("HTTPS") && https_err.contains("http://"),
        "expected actionable https guidance, got: {https_err}"
    );
}

#[test]
fn deploy_builder_supports_auto_dpm_damlc_none_and_offline_no_build() {
    let dir = temp_dir("builder");
    let daml_yaml = dir.join("daml.yaml");
    fs::write(&daml_yaml, "name: demo\nversion: 1.0.0\nsource: daml\n").expect("write daml.yaml");
    let dist_dar = dir.join(".daml/dist/demo-1.0.0.dar");

    let empty_lock = DeployLock::empty("localnet");
    let build_opts = DarBuildOptions::default();
    let no_build_opts = DarBuildOptions {
        no_build: true,
        ..DarBuildOptions::default()
    };

    // 1. auto picks dpm first
    let mut runner = MockBuilder::new(&["dpm", "damlc"]);
    runner.create_dist_dar = Some(dist_dar.clone());
    let project = ProjectSpec {
        daml_yaml: Some(daml_yaml.clone()),
        builder: BuilderMode::Auto,
        dars: Vec::new(),
    };
    let out = resolve_and_build_dars(&project, &dir, &build_opts, &empty_lock, &runner)
        .expect("auto -> dpm");
    assert_eq!(out.dars.len(), 1);
    assert!(out.dars[0].built);
    assert_eq!(
        runner.calls.lock().expect("lock")[0].0,
        "dpm",
        "auto should prefer dpm"
    );

    // 2. --no-build consumes prebuilt DAR without invoking any tool
    let runner_no_build = MockBuilder::new(&["dpm", "damlc"]);
    let out2 = resolve_and_build_dars(
        &project,
        &dir,
        &no_build_opts,
        &empty_lock,
        &runner_no_build,
    )
    .expect("no-build reuses");
    assert!(runner_no_build.calls.lock().expect("lock").is_empty());
    assert!(!out2.dars[0].built);

    // 3. offline auto (neither dpm nor damlc on PATH) succeeds when prebuilt DAR exists
    let offline_runner = MockBuilder::new(&[]);
    let out3 = resolve_and_build_dars(&project, &dir, &build_opts, &empty_lock, &offline_runner)
        .expect("offline prebuilt");
    assert_eq!(out3.dars[0].path, dist_dar);

    // 4. explicit builder: dpm fails with EXIT_PREFLIGHT when dpm is missing
    let explicit_dpm = ProjectSpec {
        daml_yaml: Some(daml_yaml),
        builder: BuilderMode::Dpm,
        dars: Vec::new(),
    };
    let err = resolve_and_build_dars(
        &explicit_dpm,
        &dir,
        &build_opts,
        &empty_lock,
        &offline_runner,
    )
    .expect_err("missing dpm must fail");
    assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT);

    // 5. builder: none with explicit project.dars succeeds offline
    let prebuilt_only = ProjectSpec {
        daml_yaml: None,
        builder: BuilderMode::None,
        dars: vec![sample_dar_path()],
    };
    let out5 = resolve_and_build_dars(
        &prebuilt_only,
        &dir,
        &build_opts,
        &empty_lock,
        &offline_runner,
    )
    .expect("builder none");
    assert_eq!(out5.dars.len(), 1);
    assert!(out5.dars[0].is_main);

    let _ = fs::remove_dir_all(&dir);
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
    out
}

#[test]
fn deploy_nc_e2_1_and_nc_e2_3_validate_tampered_missing_and_incompatible_upgrade_dars() {
    let dir = temp_dir("dar-validate");

    // Missing DAR -> EXIT_PREFLIGHT (2)
    let missing_err = load_and_validate_dars(&[ResolvedDarSpec {
        is_main: true,
        path: dir.join("does-not-exist.dar"),
        built: false,
        remote_source: None,
        expected_sha256: None,
    }])
    .err()
    .expect("missing DAR must fail");
    assert_eq!(decode_exit(&missing_err).0, EXIT_PREFLIGHT);

    // Tampered DALF hash -> EXIT_MISMATCH (3)
    let archive = lf_archive::proto::daml_lf::Archive {
        hash_function: lf_archive::proto::daml_lf::HashFunction::Sha256 as i32,
        hash: "00".repeat(32),
        payload: b"tampered-payload-bytes".to_vec(),
    };
    let dalf = archive.encode_to_vec();
    let manifest =
        b"Manifest-Version: 1.0\nMain-Dalf: main.dalf\nDalfs: main.dalf\nFormat: daml-lf\n";
    let zip = build_stored_zip(&[("META-INF/MANIFEST.MF", manifest), ("main.dalf", &dalf)]);
    let tampered_path = dir.join("tampered.dar");
    fs::write(&tampered_path, zip).expect("write tampered dar");
    let tamper_err = load_and_validate_dars(&[ResolvedDarSpec {
        is_main: true,
        path: tampered_path,
        built: false,
        remote_source: None,
        expected_sha256: None,
    }])
    .err()
    .expect("tampered DAR must fail");
    assert_eq!(
        decode_exit(&tamper_err).0,
        EXIT_MISMATCH,
        "err={tamper_err}"
    );

    // Valid upgrade pair upg-1.0.0 + upg-2.0.0 passes
    let upg1 = repo_root().join("tests/oracle/upgrade/upg-1.0.0.dar");
    let upg2 = repo_root().join("tests/oracle/upgrade/upg-2.0.0.dar");
    assert!(
        upg1.is_file() && upg2.is_file(),
        "upgrade fixtures must exist"
    );
    load_and_validate_dars(&[
        ResolvedDarSpec {
            is_main: true,
            path: upg1,
            built: false,
            remote_source: None,
            expected_sha256: None,
        },
        ResolvedDarSpec {
            is_main: false,
            path: upg2,
            built: false,
            remote_source: None,
            expected_sha256: None,
        },
    ])
    .expect("valid upgrade pair must pass");

    // Incompatible upgrade pair sdx006-v1 + sdx006-v3-dropfield -> EXIT_PREFLIGHT (2) with NOT_VALID_UPGRADE_PACKAGE
    let v1 = repo_root().join("contracts/fixtures/sdx006-v1/target/sdx006-pkg.dar");
    let v3 = repo_root().join("contracts/fixtures/sdx006-v3-dropfield/target/sdx006-pkg.dar");
    assert!(
        v1.is_file() && v3.is_file(),
        "sdx006 upgrade fixtures must exist"
    );
    let upg_err = load_and_validate_dars(&[
        ResolvedDarSpec {
            is_main: true,
            path: v1,
            built: false,
            remote_source: None,
            expected_sha256: None,
        },
        ResolvedDarSpec {
            is_main: false,
            path: v3,
            built: false,
            remote_source: None,
            expected_sha256: None,
        },
    ])
    .err()
    .expect("incompatible upgrade must be blocked");
    assert_eq!(decode_exit(&upg_err).0, EXIT_PREFLIGHT, "err={upg_err}");
    assert!(
        upg_err.contains("NOT_VALID_UPGRADE_PACKAGE"),
        "expected NOT_VALID_UPGRADE_PACKAGE, got: {upg_err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn deploy_party_hint_validation_and_ambiguous_multi_match_rejection() {
    // NC-E2-4: forbidden character '@' in partyIdHint
    let bad_err = validate_party_hint("Bad@Party").expect_err("Bad@Party must fail");
    assert_eq!(decode_exit(&bad_err).0, EXIT_PREFLIGHT);
    assert!(bad_err.contains("Bad@Party"));

    validate_party_hint("Issuer").expect("valid hint");
    validate_party_hint("Issuer_1-test").expect("valid hint with _ and -");

    let mut remote = BTreeSet::new();
    remote.insert("Issuer::1220aaaa".to_string());
    remote.insert("Issuer::1220bbbb".to_string());

    // Ambiguous multi-match without lock or explicit party_id -> EXIT_PREFLIGHT (2)
    let ambig = match_existing_party("p1", "Issuer", None, None, &remote)
        .expect_err("ambiguous hint must fail");
    assert_eq!(decode_exit(&ambig).0, EXIT_PREFLIGHT);
    assert!(ambig.contains("ambiguous party hint"));

    // Lock file disambiguates multi-match cleanly
    let via_lock = match_existing_party("p1", "Issuer", None, Some("Issuer::1220bbbb"), &remote)
        .expect("lock disambiguates");
    assert_eq!(via_lock.as_deref(), Some("Issuer::1220bbbb"));

    // Explicit party_id disambiguates multi-match cleanly
    let via_explicit =
        match_existing_party("p1", "Issuer", Some("Issuer::1220aaaa"), None, &remote)
            .expect("explicit party_id disambiguates");
    assert_eq!(via_explicit.as_deref(), Some("Issuer::1220aaaa"));
}

#[test]
fn deploy_planner_is_deterministic_idempotent_and_lock_contains_no_secrets() {
    let dir = temp_dir("planner");
    let raw = format!(
        r#"
schema: canton-rs.deploy/1
project:
  builder: none
  dars:
    - "{}"
profiles:
  localnet:
    participants:
      - name: p1
        json_api_url: "http://127.0.0.1:47100"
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
        participant_admin: false
    scripts:
      - dar: "{}"
        script_name: Scripts:pureScript
        participant: p1
        user_id: app_backend
        run_once_key: init-v1
"#,
        sample_dar_path().display(),
        script_host_dar_path().display()
    );
    let manifest = parse_deploy_manifest_str(&raw, &dir, &BTreeMap::new()).expect("parse manifest");
    let profile = manifest.profile("localnet").expect("localnet");
    let dars = load_and_validate_dars(&[ResolvedDarSpec {
        is_main: true,
        path: sample_dar_path(),
        built: false,
        remote_source: None,
        expected_sha256: None,
    }])
    .expect("load dar");

    let mut participants = BTreeMap::new();
    participants.insert(
        "p1".to_string(),
        ResolvedParticipant {
            name: "p1".to_string(),
            endpoint: EndpointTarget {
                host: "127.0.0.1".to_string(),
                port: 47100,
                base_url: "http://127.0.0.1:47100".to_string(),
            },
            token: Some("super-secret-jwt-token-do-not-leak".to_string()),
            is_dev_auto_signed: false,
            daemon_instance: None,
            daemon_state_dir: None,
        },
    );

    // Run 1: empty remote state -> all create
    let mut remote_empty = BTreeMap::new();
    remote_empty.insert("p1".to_string(), ParticipantRemoteState::default());
    let empty_lock = DeployLock::empty("localnet");
    let opts = PlanBuildOptions {
        profile_name: "localnet",
        base_dir: &dir,
        dry_run: true,
        skip_scripts: false,
        re_run_scripts: false,
        frozen_lockfile: false,
        default_init_script: None,
    };
    let plan1_a = build_deploy_plan(
        profile,
        &participants,
        &dars,
        &remote_empty,
        &empty_lock,
        &opts,
    )
    .expect("plan 1a");
    let plan1_b = build_deploy_plan(
        profile,
        &participants,
        &dars,
        &remote_empty,
        &empty_lock,
        &opts,
    )
    .expect("plan 1b");
    let json_a = render_plan_json(&plan1_a.plan).expect("json a");
    let json_b = render_plan_json(&plan1_b.plan).expect("json b");
    assert_eq!(
        json_a, json_b,
        "plan JSON must be byte-for-byte deterministic"
    );
    assert_eq!(plan1_a.plan.schema, DEPLOY_PLAN_SCHEMA);
    assert!(plan1_a.plan.dry_run);
    assert!(plan1_a
        .plan
        .steps
        .iter()
        .all(|s| s.action == PlanAction::Create));
    assert!(!json_a.contains("super-secret-jwt-token-do-not-leak"));

    // Run 2: populated remote state + lock -> all skip
    let main_pkg = dars[0].main_package_id().to_string();
    let mut state_synced = ParticipantRemoteState::default();
    state_synced.uploaded_packages.insert(main_pkg.clone());
    state_synced.vetted_packages.insert(
        main_pkg.clone(),
        VettedPackageInfo {
            package_id: main_pkg,
            package_name: "sample-contract".to_string(),
            package_version: "0.1.0".to_string(),
        },
    );
    state_synced.parties.insert("Issuer::1220fp".to_string());
    state_synced.parties.insert("Investor::1220fp".to_string());
    let mut existing_rights = BTreeSet::new();
    existing_rights.insert(CanonicalRight::CanActAs("Issuer::1220fp".to_string()));
    existing_rights.insert(CanonicalRight::CanActAs("Investor::1220fp".to_string()));
    existing_rights.insert(CanonicalRight::CanReadAs("Investor::1220fp".to_string()));
    state_synced
        .users
        .insert("app_backend".to_string(), Some(existing_rights));

    let mut remote_synced = BTreeMap::new();
    remote_synced.insert("p1".to_string(), state_synced);

    let mut lock = DeployLock::empty("localnet");
    lock.parties
        .entry("p1".to_string())
        .or_default()
        .insert("Issuer".to_string(), "Issuer::1220fp".to_string());
    lock.parties
        .entry("p1".to_string())
        .or_default()
        .insert("Investor".to_string(), "Investor::1220fp".to_string());
    lock.executed_scripts.insert(
        "init-v1".to_string(),
        ExecutedScriptRecord {
            script_name: "Scripts:pureScript".to_string(),
            participant: "p1".to_string(),
            dar_sha256: "abc".to_string(),
            executed_at_unix_secs: 1_700_000_000,
        },
    );

    let lp = lock_file_path(&dir, "localnet").expect("lock path");
    save_deploy_lock(&lp, &lock).expect("save lock");
    let raw_lock = fs::read_to_string(&lp).expect("read lock");
    assert!(!raw_lock.contains("super-secret-jwt-token-do-not-leak"));
    let reloaded = load_deploy_lock(&lp, "localnet").expect("reload lock");
    assert_eq!(reloaded.schema, DEPLOY_LOCK_SCHEMA);
    assert_eq!(reloaded, lock);

    let plan2 = build_deploy_plan(
        profile,
        &participants,
        &dars,
        &remote_synced,
        &reloaded,
        &opts,
    )
    .expect("plan 2");
    assert!(
        plan2
            .plan
            .steps
            .iter()
            .all(|s| s.action == PlanAction::Skip),
        "expected all steps skipped on synced state: {:?}",
        plan2.plan.steps
    );

    // Run 3: --re-run-scripts forces only the script step to Create
    let opts_rerun = PlanBuildOptions {
        re_run_scripts: true,
        ..opts
    };
    let plan3 = build_deploy_plan(
        profile,
        &participants,
        &dars,
        &remote_synced,
        &reloaded,
        &opts_rerun,
    )
    .expect("plan 3");
    let script_step = plan3
        .plan
        .steps
        .iter()
        .find(|s| s.kind == PlanStepKind::Script)
        .expect("script step");
    assert_eq!(script_step.action, PlanAction::Create);

    // Sanitizer test (NC-E2-4)
    let redacted = sanitize_secrets(
        "auth failed with super-secret-jwt-token-do-not-leak",
        &["super-secret-jwt-token-do-not-leak".to_string()],
    );
    assert!(!redacted.contains("super-secret-jwt-token-do-not-leak"));
    assert!(redacted.contains("[REDACTED]"));

    let _ = fs::remove_dir_all(&dir);
}

fn is_ledger_write_request(method: &str, path: &str) -> bool {
    let clean = path.split('?').next().unwrap_or(path).trim_end_matches('/');
    match method {
        "POST" => {
            clean.starts_with("/v2/commands/submit")
                || clean == "/v2/commands/async/submit"
                || clean == "/v2/commands/async/submit-reassignment"
                || clean.starts_with("/v2/interactive-submission/execute")
                || clean == "/v2/dars"
                || clean == "/v2/packages"
                || clean == "/v2/package-vetting/update"
                || clean == "/v2/admin/prune"
                || clean == "/v2/parties"
                || clean == "/v2/parties/external/allocate"
                || clean == "/v2/users"
                || (clean.starts_with("/v2/users/") && clean.ends_with("/rights"))
                || clean == "/v2/idps"
        }
        "PATCH" | "DELETE" => {
            clean.starts_with("/v2/parties/")
                || clean.starts_with("/v2/users/")
                || clean.starts_with("/v2/idps/")
        }
        _ => false,
    }
}

fn read_spy_request(stream: &mut std::net::TcpStream) -> (String, String) {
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
    let req = String::from_utf8_lossy(&raw);
    let mut first_line = req.lines().next().unwrap_or("").split_whitespace();
    let method = first_line.next().unwrap_or("").to_string();
    let path = first_line.next().unwrap_or("").to_string();
    (method, path)
}

#[test]
fn deploy_nc_e2_5_dry_run_issues_zero_write_http_requests() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind spy listener");
    let port = listener.local_addr().expect("local addr").port();
    let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_srv = Arc::clone(&seen);

    let handle = thread::spawn(move || {
        // Expect 4 read-only calls: GET /v2/packages, POST /v2/package-vetting/list,
        // GET /v2/parties, GET /v2/users/app_backend
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let (method, path) = read_spy_request(&mut stream);
            seen_srv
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
                    json!({ "code": "USER_NOT_FOUND", "cause": "not found" }),
                ),
                _ => (
                    "500 Internal Server Error",
                    json!({ "code": "UNEXPECTED", "cause": path }),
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

    let dir = temp_dir("dry-run-spy");
    let raw = format!(
        r#"
schema: canton-rs.deploy/1
project:
  builder: none
  dars:
    - "{}"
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
        sample_dar_path().display()
    );
    let manifest = parse_deploy_manifest_str(&raw, &dir, &BTreeMap::new()).expect("parse");
    let profile = manifest.profile("localnet").expect("profile");
    let dars = load_and_validate_dars(&[ResolvedDarSpec {
        is_main: true,
        path: sample_dar_path(),
        built: false,
        remote_source: None,
        expected_sha256: None,
    }])
    .expect("load dar");

    let mut participants = BTreeMap::new();
    participants.insert(
        "p1".to_string(),
        ResolvedParticipant {
            name: "p1".to_string(),
            endpoint: EndpointTarget {
                host: "127.0.0.1".to_string(),
                port,
                base_url: format!("http://127.0.0.1:{port}"),
            },
            token: None,
            is_dev_auto_signed: false,
            daemon_instance: None,
            daemon_state_dir: None,
        },
    );

    let remote_states =
        fetch_all_participant_states(profile, &participants, &dars, true).expect("inspect");
    let lock = DeployLock::empty("localnet");
    let opts = PlanBuildOptions {
        profile_name: "localnet",
        base_dir: &dir,
        dry_run: true,
        skip_scripts: false,
        re_run_scripts: false,
        frozen_lockfile: false,
        default_init_script: None,
    };
    let planned = build_deploy_plan(profile, &participants, &dars, &remote_states, &lock, &opts)
        .expect("build plan");
    assert_eq!(planned.plan.steps.len(), 3);
    assert!(handle.join().is_ok());

    let recorded = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert_eq!(recorded.len(), 4);
    for (method, path) in &recorded {
        assert!(
            !is_ledger_write_request(method, path),
            "dry-run issued forbidden write request: {method} {path}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn deploy_dechunk_handles_valid_and_oversized_hex_chunk_headers_without_panic() {
    use super::remote::dechunk_bytes;

    // Normal multi-chunk payload with chunk extension
    let valid = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    assert_eq!(dechunk_bytes(valid), b"hello world");

    // Oversized usize::MAX hex chunk header must not overflow or panic
    let max_hex = format!("{:x}\r\nabc\r\n0\r\n\r\n", usize::MAX);
    assert!(dechunk_bytes(max_hex.as_bytes()).is_empty());

    // Valid chunk followed by overflowing second chunk header preserves first chunk and stops cleanly
    let mixed = format!("3\r\nabc\r\n{:x}\r\nxyz\r\n", usize::MAX - 1);
    assert_eq!(dechunk_bytes(mixed.as_bytes()), b"abc");
}

#[test]
fn deploy_lock_remote_dars_is_backwards_compatible_and_deterministic() {
    let dir = temp_dir("lock-remote-compat");
    let lp = lock_file_path(&dir, "localnet").expect("lock path");
    fs::create_dir_all(lp.parent().expect("parent")).expect("mkdir lock dir");

    // Legacy lock.json without `remoteDars` field must deserialize cleanly
    let legacy = json!({
        "schema": DEPLOY_LOCK_SCHEMA,
        "profile": "localnet",
        "parties": { "p1": { "Issuer": "Issuer::1220abcd" } },
        "packages": {},
        "executedScripts": {}
    });
    fs::write(&lp, serde_json::to_vec_pretty(&legacy).expect("ser")).expect("write legacy");
    let loaded = load_deploy_lock(&lp, "localnet").expect("load legacy lock");
    assert!(loaded.remote_dars.is_empty());
    let reserialized = serde_json::to_string(&loaded).expect("reserialize");
    assert!(
        !reserialized.contains("remoteDars"),
        "empty remoteDars must be skipped on serialization"
    );

    // Populated `remoteDars` serializes in deterministic BTreeMap order with camelCase keys
    let mut populated = loaded;
    populated.remote_dars.insert(
        "gh:z-org/repo@v2.0.0/b.dar".to_string(),
        LockedRemoteDar {
            resolved_url: "https://github.com/z-org/repo/releases/download/v2.0.0/b.dar"
                .to_string(),
            sha256: "b".repeat(64),
            main_package_id: "pkg_b".to_string(),
        },
    );
    populated.remote_dars.insert(
        "gh:a-org/repo@v1.0.0/a.dar".to_string(),
        LockedRemoteDar {
            resolved_url: "https://github.com/a-org/repo/releases/download/v1.0.0/a.dar"
                .to_string(),
            sha256: "a".repeat(64),
            main_package_id: "pkg_a".to_string(),
        },
    );
    save_deploy_lock(&lp, &populated).expect("save populated lock");
    let raw = fs::read_to_string(&lp).expect("read populated lock");
    let pos_a = raw.find("gh:a-org/repo@v1.0.0/a.dar").expect("a key");
    let pos_b = raw.find("gh:z-org/repo@v2.0.0/b.dar").expect("b key");
    assert!(pos_a < pos_b, "remoteDars must be deterministically sorted");
    assert!(raw.contains("\"resolvedUrl\""));
    assert!(raw.contains("\"mainPackageId\""));
    let reloaded = load_deploy_lock(&lp, "localnet").expect("reload populated");
    assert_eq!(reloaded, populated);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn deploy_remote_dar_frozen_lockfile_and_offline_cache_resolution() {
    use sha2::{Digest, Sha256};

    let dir = temp_dir("remote-frozen");
    let cache_dir = dir.join("cache");
    let blobs_dir = cache_dir.join("blobs").join("sha256");
    fs::create_dir_all(&blobs_dir).expect("mkdir blobs");

    let sample_bytes = fs::read(sample_dar_path()).expect("read sample dar");
    let sample_sha = hex::encode(Sha256::digest(&sample_bytes));
    let sample_pkg = lf_archive::load_dar_file_allow_dev(sample_dar_path())
        .expect("load sample")
        .archive
        .main_package_id;
    let blob_path = blobs_dir.join(format!("{sample_sha}.dar"));
    fs::write(&blob_path, &sample_bytes).expect("seed blob");

    let remote_spec = "gh:org/repo@v1.0.0/sample-contract.dar";
    let project = ProjectSpec {
        daml_yaml: None,
        builder: BuilderMode::None,
        dars: vec![PathBuf::from(remote_spec)],
    };
    let runner = MockBuilder::new(&[]);

    // 1. Missing lock entry under --frozen-lockfile -> EXIT_MISMATCH (3)
    let frozen_opts = DarBuildOptions {
        no_build: true,
        offline: true,
        frozen_lockfile: true,
        refresh: false,
        cache_dir: Some(cache_dir.clone()),
    };
    let empty_lock = DeployLock::empty("localnet");
    let err_missing = resolve_and_build_dars(&project, &dir, &frozen_opts, &empty_lock, &runner)
        .expect_err("missing lock entry must fail under --frozen-lockfile");
    assert_eq!(decode_exit(&err_missing).0, EXIT_MISMATCH);

    // 2. Populated lock resolves deterministically from blobs/sha256/<sha>.dar even WITHOUT index.json
    let mut lock = DeployLock::empty("localnet");
    lock.remote_dars.insert(
        remote_spec.to_string(),
        LockedRemoteDar {
            resolved_url:
                "http://127.0.0.1:41234/org/repo/releases/download/v1.0.0/sample-contract.dar"
                    .to_string(),
            sha256: sample_sha,
            main_package_id: sample_pkg,
        },
    );
    let out = resolve_and_build_dars(&project, &dir, &frozen_opts, &lock, &runner)
        .expect("offline frozen lock resolution from seeded blob");
    assert_eq!(out.dars.len(), 1);
    assert_eq!(out.dars[0].path, blob_path);
    assert_eq!(out.dars[0].remote_source.as_deref(), Some(remote_spec));
    assert!(out.warnings.is_empty());
    assert_eq!(
        out.remote_dars.get(remote_spec).expect("remote entry"),
        lock.remote_dars.get(remote_spec).expect("locked entry")
    );

    // 3. Inline #sha256= conflicting with locked sha256 -> EXIT_MISMATCH (3)
    let conflict_project = ProjectSpec {
        daml_yaml: None,
        builder: BuilderMode::None,
        dars: vec![PathBuf::from(format!(
            "{remote_spec}#sha256={}",
            "f".repeat(64)
        ))],
    };
    let err_conflict =
        resolve_and_build_dars(&conflict_project, &dir, &frozen_opts, &lock, &runner)
            .expect_err("conflicting inline pin must fail with EXIT_MISMATCH");
    assert_eq!(decode_exit(&err_conflict).0, EXIT_MISMATCH);

    // 4. --offline + --refresh rejected with EXIT_PREFLIGHT (2)
    let bad_combo = DarBuildOptions {
        no_build: true,
        offline: true,
        frozen_lockfile: false,
        refresh: true,
        cache_dir: Some(cache_dir),
    };
    let err_combo = resolve_and_build_dars(&project, &dir, &bad_combo, &lock, &runner)
        .expect_err("offline + refresh must fail");
    assert_eq!(decode_exit(&err_combo).0, EXIT_PREFLIGHT);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn rt008_save_deploy_lock_refuses_symlink_dir_and_ignores_planted_tmp_symlink() {
    use std::os::unix::fs::symlink;

    let dir = temp_dir("rt008-lock");
    let victim = dir.join("victim.txt");
    fs::write(&victim, "DO-NOT-OVERWRITE").expect("write victim");

    // 1. Pre-planted predictable `.tmp.<pid>` symlink must never be followed/overwritten.
    let lock_dir = dir.join(".canton-deploy");
    fs::create_dir_all(&lock_dir).expect("create lock dir");
    let predictable_tmp = lock_dir.join(format!(".localnet.lock.json.tmp.{}", std::process::id()));
    symlink(&victim, &predictable_tmp).expect("plant tmp symlink");

    let lock_path = lock_dir.join("localnet.lock.json");
    let lock = DeployLock::empty("localnet");
    save_deploy_lock(&lock_path, &lock).expect("save lock with random create_new temp file");
    assert_eq!(
        fs::read_to_string(&victim).expect("read victim"),
        "DO-NOT-OVERWRITE",
        "planted tmp symlink target must never be modified"
    );

    // 2. Symlinked `.canton-deploy` directory must be rejected by both save and load.
    let external_dir = dir.join("external");
    fs::create_dir_all(&external_dir).expect("create external");
    let symlink_lock_dir = dir.join("sym-lock-dir");
    symlink(&external_dir, &symlink_lock_dir).expect("symlink lock dir");
    let bad_lock_path = symlink_lock_dir.join("localnet.lock.json");

    let save_err =
        save_deploy_lock(&bad_lock_path, &lock).expect_err("save inside symlink dir must fail");
    assert_eq!(decode_exit(&save_err).0, EXIT_PREFLIGHT);
    let load_err = load_deploy_lock(&bad_lock_path, "localnet")
        .expect_err("load inside symlink dir must fail");
    assert_eq!(decode_exit(&load_err).0, EXIT_PREFLIGHT);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rt008_stage2_rejects_dar_digest_drift_after_stage1() {
    let dir = temp_dir("rt008-toctou");
    let dar_copy = dir.join("sample.dar");
    fs::copy(sample_dar_path(), &dar_copy).expect("copy sample dar");

    let err = load_and_validate_dars(&[ResolvedDarSpec {
        is_main: true,
        path: dar_copy,
        built: false,
        remote_source: Some("https://example.com/sample.dar".to_string()),
        expected_sha256: Some("0".repeat(64)),
    }])
    .err()
    .expect("mismatched expected_sha256 must fail with EXIT_MISMATCH");
    assert_eq!(decode_exit(&err).0, EXIT_MISMATCH, "err={err}");

    let _ = fs::remove_dir_all(&dir);
}
