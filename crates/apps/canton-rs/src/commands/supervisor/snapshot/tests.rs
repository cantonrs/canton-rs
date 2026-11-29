//! Unit tests for `S-DX-004` snapshot URL scoping, SQL normalization, bundle creation,
//! `0600` file permissions, hash tamper rejection (`exit=3`), and version check (`exit=2`).

use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use super::super::super::exit_code::{decode_exit, EXIT_MISMATCH, EXIT_PREFLIGHT};
use super::super::registry::{write_instance_record, InstanceRecord};
use super::bundle::{
    build_pg_dump_cmd_spec, build_psql_restore_cmd_spec, create_snapshot_bundle,
    normalize_pg_dump_sql, rewrite_dump_schema, unpack_and_verify_bundle, BuildBundleSpec,
    TempDirGuard,
};
use super::{
    atomic_write_0600, scope_pg_url, split_pg_url_password, strip_pg_schema_param, DaemonRecipe,
    SnapshotManifest, SnapshotServiceInfo, RECIPE_FILE, SNAPSHOT_MANIFEST_FILE,
};

fn seed_file_instance(root: &Path) -> DaemonRecipe {
    let rec = InstanceRecord {
        name: "inst-a".to_string(),
        port_offset: 0,
        created_at_unix_secs: 100,
        version: env!("CARGO_PKG_VERSION").to_string(),
        manifest_hash: "sha256:abc".to_string(),
        pg_url: None,
        pg_prefix: Some("inst-a".to_string()),
    };
    write_instance_record(root, &rec).expect("write instance");
    atomic_write_0600(&root.join("manifest.yaml"), b"name: inst-a\nservices: {}\n")
        .expect("write manifest");

    // Seed Stores(I): sequencer, mediator, participant p1 (excluding transient lock / *.tmp / logs)
    atomic_write_0600(&root.join("s1/keys"), b"seq-keys-v1").expect("seq keys");
    atomic_write_0600(&root.join("s1/journal"), b"seq-journal-v1").expect("seq journal");
    atomic_write_0600(&root.join("s1/lock"), b"lock").expect("seq lock");
    atomic_write_0600(&root.join("m1/mediator.identity"), b"med-id-v1").expect("med id");
    atomic_write_0600(&root.join("m1/mediator-0.state"), b"med-state").expect("med state");
    atomic_write_0600(&root.join("m1/mediator-0.topology.journal"), b"med-topo").expect("med topo");
    atomic_write_0600(&root.join("m1-onboarding.txt"), b"onboard").expect("med onboard");
    atomic_write_0600(&root.join("p1/identity"), b"p1-id").expect("p1 id");
    atomic_write_0600(&root.join("p1/synchronizer"), b"sync-1").expect("p1 sync");
    atomic_write_0600(&root.join("p1/updates.journal"), b"upd-1\n").expect("p1 upd");
    atomic_write_0600(&root.join("p1/ledger.journal"), b"led-1\n").expect("p1 led");
    atomic_write_0600(&root.join("p1/cursor"), b"5\n").expect("p1 cur");
    atomic_write_0600(&root.join("p1/dars.journal"), b"").expect("p1 dars");
    atomic_write_0600(&root.join("logs/p1.log"), b"ignored-log").expect("log");

    let recipe = DaemonRecipe {
        schema: "canton-rs.daemon-recipe/1".to_string(),
        mode: "mode_a".to_string(),
        manifest_file: "manifest.yaml".to_string(),
        canton_conf_file: None,
        bootstrap_file: None,
        launch_cwd: root.to_path_buf(),
        instance_name: "inst-a".to_string(),
        port_offset: 0,
        pg_url: None,
        pg_schema: None,
        state_in_files: true,
        metrics_port: None,
        metrics_bind: "127.0.0.1".to_string(),
        profile: Vec::new(),
        group: Vec::new(),
        dar: None,
        xray: false,
        no_restart: false,
        strict_config: false,
        same_identity: false,
        official_write: false,
        official_pg_addr: None,
        conf_auth_cert: None,
        token_env: None,
        token_file: None,
        log_encoder: "text".to_string(),
        dev_auth: false,
        observability: false,
        bind: "127.0.0.1".to_string(),
        bind_addresses: vec!["127.0.0.1".to_string()],
        services: vec![
            SnapshotServiceInfo {
                name: "s1".to_string(),
                role: "sequencer".to_string(),
                state_dir_rel: "s1".to_string(),
                storage_kind: "files".to_string(),
                state_name: None,
                has_bft_group: false,
                synchronizer: "sync".to_string(),
            },
            SnapshotServiceInfo {
                name: "m1".to_string(),
                role: "mediator".to_string(),
                state_dir_rel: "m1".to_string(),
                storage_kind: "files".to_string(),
                state_name: None,
                has_bft_group: false,
                synchronizer: "sync".to_string(),
            },
            SnapshotServiceInfo {
                name: "p1".to_string(),
                role: "participant".to_string(),
                state_dir_rel: "p1".to_string(),
                storage_kind: "files".to_string(),
                state_name: None,
                has_bft_group: false,
                synchronizer: "sync".to_string(),
            },
        ],
    };
    let rb = serde_json::to_vec_pretty(&recipe).expect("serialize recipe");
    atomic_write_0600(&root.join("daemon.recipe.json"), &rb).expect("write recipe");
    recipe
}

#[test]
fn pg_url_scoping_and_sql_normalization() {
    assert_eq!(
        scope_pg_url("postgres://u:p@127.0.0.1:5432/canton", "inst-a-state"),
        "postgres://u:p@127.0.0.1:5432/canton?currentSchema=inst-a-state"
    );
    assert_eq!(
        scope_pg_url(
            "postgres://u:p@127.0.0.1:5432/canton?sslmode=disable&currentSchema=old",
            "inst-b-state"
        ),
        "postgres://u:p@127.0.0.1:5432/canton?sslmode=disable&currentSchema=inst-b-state"
    );
    assert_eq!(
        strip_pg_schema_param(
            "jdbc:postgresql://127.0.0.1:5432/canton?currentSchema=foo&sslmode=disable"
        ),
        "postgres://127.0.0.1:5432/canton?sslmode=disable"
    );
    assert_eq!(
        strip_pg_schema_param("postgres://127.0.0.1:5432/canton?currentSchema=foo"),
        "postgres://127.0.0.1:5432/canton"
    );

    let normalized = normalize_pg_dump_sql(
        "SET statement_timeout = 0;\nSET transaction_timeout = 0;\nCREATE SCHEMA \"inst-a-state\";\n",
    );
    assert!(!normalized.contains("transaction_timeout"));
    let rewritten = rewrite_dump_schema(&normalized, "inst-a-state", "inst-b-state");
    assert!(rewritten.contains("CREATE SCHEMA \"inst-b-state\";"));
}

#[test]
fn snapshot_bundle_permissions_hash_tamper_and_version_check() {
    let dir = TempDirGuard::new("sdx004-unit").expect("temp dir");
    let inst_dir = dir.path().join("inst-a");
    let recipe = seed_file_instance(&inst_dir);
    let out_tar = dir.path().join("snap.tar");

    let mut ends = BTreeMap::new();
    ends.insert("p1".to_string(), 5);
    let mut ids = BTreeMap::new();
    ids.insert("p1".to_string(), "p1::1220aa".to_string());

    let manifest = create_snapshot_bundle(&BuildBundleSpec {
        state_dir: &inst_dir,
        recipe: &recipe,
        source_name: "inst-a",
        manifest_hash: "sha256:abc",
        created_at_unix_secs: 200,
        ledger_ends: &ends,
        node_identities: &ids,
        scan_history_lines: None,
        out_tar: &out_tar,
    })
    .expect("create snapshot bundle");

    // Verify transient lock/logs excluded and expected Stores(I) present.
    let comp_ids: Vec<&str> = manifest.components.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(
        comp_ids,
        vec![
            "mediator-m1",
            "participant-p1-identity",
            "participant-p1-journals",
            "recipe",
            "registry",
            "sequencer-s1",
        ]
    );
    for c in &manifest.components {
        for f in &c.files {
            assert!(!f.store_rel_path.ends_with("/lock"));
            assert!(!f.store_rel_path.starts_with("logs/"));
        }
    }

    #[cfg(unix)]
    {
        let mode = fs::metadata(&out_tar)
            .expect("tar meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "bundle tarball must be 0600, got {mode:o}");
    }

    // Valid bundle unpacks cleanly.
    assert!(unpack_and_verify_bundle(&out_tar).is_ok());

    // Tamper 1 byte in a stored file -> exit = 3 (EXIT_MISMATCH).
    let work_tamper = dir.path().join("work-tamper");
    fs::create_dir_all(&work_tamper).expect("mkdir tamper");
    assert!(Command::new("tar")
        .arg("-xf")
        .arg(&out_tar)
        .arg("-C")
        .arg(&work_tamper)
        .status()
        .expect("untar")
        .success());
    let upd_path = work_tamper.join("stores/participant-p1-journals/p1/updates.journal");
    fs::write(&upd_path, b"upd-X\n").expect("tamper byte");
    let tampered_tar = dir.path().join("tampered.tar");
    assert!(Command::new("tar")
        .arg("-cf")
        .arg(&tampered_tar)
        .arg("-C")
        .arg(&work_tamper)
        .arg(".")
        .status()
        .expect("retar")
        .success());
    let err_tamper = unpack_and_verify_bundle(&tampered_tar)
        .err()
        .expect("tamper fail");
    assert_eq!(decode_exit(&err_tamper).0, EXIT_MISMATCH);

    // Bump canton_rs_version in snapshot.json -> exit = 2 (EXIT_PREFLIGHT).
    let work_ver = dir.path().join("work-ver");
    fs::create_dir_all(&work_ver).expect("mkdir ver");
    assert!(Command::new("tar")
        .arg("-xf")
        .arg(&out_tar)
        .arg("-C")
        .arg(&work_ver)
        .status()
        .expect("untar")
        .success());
    let mpath = work_ver.join(SNAPSHOT_MANIFEST_FILE);
    let mut mf: SnapshotManifest =
        serde_json::from_slice(&fs::read(&mpath).expect("read manifest")).expect("parse manifest");
    mf.canton_rs_version = "99.99.99".to_string();
    fs::write(&mpath, serde_json::to_vec_pretty(&mf).expect("ser")).expect("write manifest");
    let ver_tar = dir.path().join("ver-mismatch.tar");
    assert!(Command::new("tar")
        .arg("-cf")
        .arg(&ver_tar)
        .arg("-C")
        .arg(&work_ver)
        .arg(".")
        .status()
        .expect("retar ver")
        .success());
    let err_ver = unpack_and_verify_bundle(&ver_tar).err().expect("ver fail");
    assert_eq!(decode_exit(&err_ver).0, EXIT_PREFLIGHT);
}

#[test]
fn quiesce_attach_participant_tokens_auto_signs_loopback_and_respects_explicit_and_non_loopback() {
    use super::super::creds::{ensure_dev_jwt_key, ExplicitTokenArgs, PARTICIPANT_ID_FILE};
    use super::super::query::EndpointTarget;
    use super::quiesce::{attach_participant_tokens, ControlNode, ControlRole};

    let dir = TempDirGuard::new("m002-quiesce-auth").expect("temp dir");
    let inst_dir = dir.path().join("inst-a");
    let mut recipe = seed_file_instance(&inst_dir);
    let _ = ensure_dev_jwt_key(&inst_dir).expect("dev-jwt.key");
    fs::write(
        inst_dir.join("p1").join(PARTICIPANT_ID_FILE),
        "PAR::p1::1220dddddddddddddddddddddddddddddddd\n",
    )
    .expect("write pid");

    let mk_nodes = |p_host: &str| {
        vec![
            ControlNode {
                name: "s1".to_string(),
                role: ControlRole::Sequencer,
                target: EndpointTarget {
                    host: "127.0.0.1".to_string(),
                    port: 5018,
                    base_url: "http://127.0.0.1:5018".to_string(),
                },
                token: None,
            },
            ControlNode {
                name: "p1".to_string(),
                role: ControlRole::Participant,
                target: EndpointTarget {
                    host: p_host.to_string(),
                    port: 7575,
                    base_url: format!("http://{p_host}:7575"),
                },
                token: None,
            },
        ]
    };

    // 0. RT-019: When recipe.dev_auth is false, auto-signing NEVER occurs even if a stale
    // dev-jwt.key exists on disk.
    let mut disabled_nodes = mk_nodes("127.0.0.1");
    attach_participant_tokens(
        &inst_dir,
        &mut disabled_nodes,
        &ExplicitTokenArgs::default(),
    )
    .expect("attach with dev_auth=false");
    assert!(disabled_nodes[1].token.is_none());

    // Enable dev_auth in daemon.recipe.json for remaining loopback checks.
    recipe.dev_auth = true;
    let rb = serde_json::to_vec_pretty(&recipe).expect("serialize dev_auth recipe");
    atomic_write_0600(&inst_dir.join(RECIPE_FILE), &rb).expect("rewrite recipe");

    // 1. Loopback participant gets auto-signed token when dev_auth=true; sequencer stays untokened.
    let mut loopback_nodes = mk_nodes("127.0.0.1");
    attach_participant_tokens(
        &inst_dir,
        &mut loopback_nodes,
        &ExplicitTokenArgs::default(),
    )
    .expect("attach loopback");
    assert!(loopback_nodes[0].token.is_none());
    assert!(loopback_nodes[1].token.is_some());

    // 2. Non-loopback participant NEVER gets auto-signed.
    let mut remote_nodes = mk_nodes("192.168.1.99");
    attach_participant_tokens(&inst_dir, &mut remote_nodes, &ExplicitTokenArgs::default())
        .expect("attach remote");
    assert!(remote_nodes[1].token.is_none());

    // 3. Explicit --token-file overrides auto-signing.
    let tok_file = dir.path().join("snap.tok");
    fs::write(&tok_file, "explicit-snap-token\n").expect("write snap tok");
    let mut explicit_nodes = mk_nodes("127.0.0.1");
    attach_participant_tokens(
        &inst_dir,
        &mut explicit_nodes,
        &ExplicitTokenArgs {
            token_env: None,
            token_file: Some(&tok_file),
        },
    )
    .expect("attach explicit");
    assert!(explicit_nodes[0].token.is_none());
    assert_eq!(
        explicit_nodes[1].token.as_deref(),
        Some("explicit-snap-token")
    );
}

#[cfg(unix)]
#[test]
fn rt017_atomic_write_0600_rejects_symlinks_and_ignores_planted_pid_tmp() {
    use std::os::unix::fs::symlink;

    let dir = TempDirGuard::new("rt017-atomic-write").expect("temp dir");
    let victim = dir.path().join("victim.txt");
    fs::write(&victim, b"untouched").expect("write victim");

    // Direct symlink target must be refused.
    let link_target = dir.path().join("target.txt");
    symlink(&victim, &link_target).expect("symlink target");
    let err = atomic_write_0600(&link_target, b"pwned").expect_err("must reject symlink target");
    assert!(err.contains("symlink"), "unexpected error: {err}");
    assert_eq!(fs::read(&victim).expect("read victim"), b"untouched");

    // Pre-planted predictable `.tmp.<pid>` symlink must not be followed (uses OsRng + O_EXCL).
    let normal = dir.path().join("secret.bin");
    let predictable_tmp = dir
        .path()
        .join(format!(".secret.bin.tmp.{}", std::process::id()));
    symlink(&victim, &predictable_tmp).expect("plant predictable tmp symlink");
    atomic_write_0600(&normal, b"fresh-secret").expect("atomic write with random tmp");
    assert_eq!(fs::read(&normal).expect("read normal"), b"fresh-secret");
    assert_eq!(fs::read(&victim).expect("victim untouched"), b"untouched");
    let mode = fs::metadata(&normal).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

fn build_raw_ustar_entry(name: &str, typeflag: u8, linkname: &str, payload: &[u8]) -> Vec<u8> {
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    hdr[..nb.len()].copy_from_slice(nb);
    hdr[100..108].copy_from_slice(b"0000600\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{:011o}\0", payload.len());
    hdr[124..136].copy_from_slice(size_oct.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = typeflag;
    let lb = linkname.as_bytes();
    hdr[157..157 + lb.len()].copy_from_slice(lb);
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let cksum_oct = format!("{cksum:06o}\0 ");
    hdr[148..156].copy_from_slice(cksum_oct.as_bytes());

    let mut out = hdr.to_vec();
    out.extend_from_slice(payload);
    let rem = payload.len() % 512;
    if rem != 0 {
        out.extend(std::iter::repeat_n(0u8, 512 - rem));
    }
    out
}

#[test]
fn rt017_unpack_rejects_tarslip_and_symlink_entries_before_writes() {
    let dir = TempDirGuard::new("rt017-tarslip").expect("temp dir");

    // 1. Tar-Slip (`../escaped.txt`) must be rejected with EXIT_MISMATCH.
    let mut slip_bytes = build_raw_ustar_entry("../escaped.txt", b'0', "", b"escape");
    slip_bytes.extend_from_slice(&[0u8; 1024]);
    let slip_tar = dir.path().join("slip.tar");
    fs::write(&slip_tar, &slip_bytes).expect("write slip tar");
    let err = unpack_and_verify_bundle(&slip_tar)
        .err()
        .expect("tarslip must fail");
    assert_eq!(decode_exit(&err).0, EXIT_MISMATCH);
    assert!(
        !dir.path().join("escaped.txt").exists(),
        "tarslip must never create files outside temp dir"
    );

    // 2. Symlink entry inside tar must be rejected with EXIT_MISMATCH.
    let mut link_bytes = build_raw_ustar_entry("evil-link", b'2', "/etc/passwd", b"");
    link_bytes.extend_from_slice(&[0u8; 1024]);
    let link_tar = dir.path().join("symlink.tar");
    fs::write(&link_tar, &link_bytes).expect("write symlink tar");
    let err_link = unpack_and_verify_bundle(&link_tar)
        .err()
        .expect("symlink tar must fail");
    assert_eq!(decode_exit(&err_link).0, EXIT_MISMATCH);
}

#[test]
fn rt017_pg_dump_and_psql_cmd_specs_strip_password_from_argv_to_env() {
    let url = "postgres://canton:SuperSecret%21%4042@127.0.0.1:5432/canton?sslmode=disable&currentSchema=old";
    let (clean_url, pw) = split_pg_url_password(url);
    assert_eq!(
        clean_url,
        "postgres://canton@127.0.0.1:5432/canton?sslmode=disable"
    );
    assert_eq!(pw.as_deref(), Some("SuperSecret!@42"));

    let (dump_argv, dump_pw) = build_pg_dump_cmd_spec(url, "inst-a");
    assert!(
        dump_argv.iter().all(|a| !a.contains("SuperSecret")),
        "pg_dump argv must not leak password: {dump_argv:?}"
    );
    assert_eq!(dump_pw.as_deref(), Some("SuperSecret!@42"));

    let (psql_argv, psql_pw) = build_psql_restore_cmd_spec(url, Path::new("/tmp/restore.sql"));
    assert!(
        psql_argv.iter().all(|a| !a.contains("SuperSecret")),
        "psql argv must not leak password: {psql_argv:?}"
    );
    assert_eq!(psql_pw.as_deref(), Some("SuperSecret!@42"));

    let (q_url, q_pw) = split_pg_url_password(
        "postgres://canton@127.0.0.1:5432/canton?password=QueryPass99&sslmode=require",
    );
    assert_eq!(
        q_url,
        "postgres://canton@127.0.0.1:5432/canton?sslmode=require"
    );
    assert_eq!(q_pw.as_deref(), Some("QueryPass99"));
}

#[test]
fn d1_snapshot_bundles_referenced_dars_and_rewrites_manifest_for_portability() {
    let dir = TempDirGuard::new("d1-portable-dar").expect("temp dir");
    let inst_dir = dir.path().join("inst-a");
    let external_dir = dir.path().join("external-work");
    fs::create_dir_all(&external_dir).expect("mkdir external");
    let ext_dar = external_dir.join("sample-contract.dar");
    fs::write(&ext_dar, super::super::manifest::EMBEDDED_SAMPLE_DAR).expect("write dar");

    let recipe = seed_file_instance(&inst_dir);
    let manifest_yaml = format!(
        "name: inst-a\nservices:\n  p1:\n    role: participant\n    dars: [\"{}\"]\n",
        ext_dar.display()
    );
    atomic_write_0600(&inst_dir.join("manifest.yaml"), manifest_yaml.as_bytes())
        .expect("write manifest");

    let out_tar = dir.path().join("portable.tar");
    let manifest = create_snapshot_bundle(&BuildBundleSpec {
        state_dir: &inst_dir,
        recipe: &recipe,
        source_name: "inst-a",
        manifest_hash: "sha256:abc",
        created_at_unix_secs: 200,
        ledger_ends: &BTreeMap::new(),
        node_identities: &BTreeMap::new(),
        scan_history_lines: None,
        out_tar: &out_tar,
    })
    .expect("create snapshot with bundled DAR");

    assert!(
        manifest.components.iter().any(|c| c.id == "dars"),
        "expected bundled 'dars' component: {:?}",
        manifest.components
    );

    // Delete original external directory completely before unpacking!
    fs::remove_dir_all(&external_dir).expect("delete original work dir");

    let unpacked = unpack_and_verify_bundle(&out_tar).expect("unpack verified bundle");
    let restored_dir = dir.path().join("restored");
    super::bundle::apply_unpacked_files(&unpacked.manifest, &unpacked.dir, &restored_dir)
        .expect("apply unpacked files");

    let restored_yaml = fs::read_to_string(restored_dir.join("manifest.yaml")).expect("read yaml");
    assert!(
        restored_yaml.contains("./dars/") && restored_yaml.contains("sample-contract.dar"),
        "restored manifest.yaml must point to bundled ./dars/... path:\n{restored_yaml}"
    );
    assert!(
        !restored_yaml.contains("external-work"),
        "restored manifest.yaml must not depend on deleted external dir:\n{restored_yaml}"
    );
    let dars_entries: Vec<_> = fs::read_dir(restored_dir.join("dars"))
        .expect("read restored dars dir")
        .filter_map(Result::ok)
        .collect();
    assert_eq!(dars_entries.len(), 1);
    assert_eq!(
        fs::read(dars_entries[0].path()).expect("read restored dar"),
        super::super::manifest::EMBEDDED_SAMPLE_DAR
    );
}
