#![allow(clippy::unwrap_used, reason = "integration test")]

use std::path::PathBuf;
use std::process::{Command, Output};

fn bin_path() -> PathBuf {
    let mut path = std::env::current_exe().unwrap();
    path.pop();
    if path.ends_with("deps") {
        path.pop();
    }
    path.push("canton-rs");
    path
}

fn sample_dar_path() -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../contracts/target/sample-contract.dar")
        .to_string_lossy()
        .into_owned()
}

fn run_cli(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(bin_path());
    cmd.args(args);
    cmd.env_remove("CANTON_RS_NO_DEPRECATION_WARNINGS");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("failed to execute canton-rs binary")
}

#[test]
fn top_level_help_has_3_groups_13_canonical_commands_zero_internal_tags_and_no_hidden_aliases() {
    let out = run_cli(&["--help"], &[]);
    assert!(out.status.success(), "canton-rs --help failed");
    let stdout = String::from_utf8_lossy(&out.stdout);

    for group in [
        "Develop & Verify:",
        "Cluster & Token:",
        "Domain Namespaces:",
    ] {
        assert!(stdout.contains(group), "missing group {group}:\n{stdout}");
    }

    let expected_canonical = [
        "test", "simulate", "deploy", "ui", "mcp", "trace", "console", "daemon", "token", "node",
        "dar", "splice", "db",
    ];
    let listed: Vec<&str> = stdout
        .lines()
        .take_while(|line| *line != "Options:")
        .filter_map(|line| {
            let rest = line.strip_prefix("  ")?;
            if rest.starts_with(' ') {
                return None;
            }
            let first = rest.split_whitespace().next()?;
            if first.starts_with('-') {
                None
            } else {
                Some(first)
            }
        })
        .collect();
    assert_eq!(
        listed, expected_canonical,
        "unexpected --help list:\n{stdout}"
    );

    for hidden in [
        "participant",
        "sequencer",
        "mediator",
        "json-api",
        "ledger-api",
        "dpm",
        "script",
        "scan",
        "pqs",
        "localnet",
    ] {
        assert!(
            !listed.contains(&hidden),
            "hidden alias '{hidden}' appeared in top-level --help:\n{stdout}"
        );
    }

    for tag in [
        "Stage ", "G8", "G11", "U-47", "S-DX-", "S-ECO-", "S-SIM-", "S-OPS-", "S-DAR-", "S-DIAG-",
    ] {
        assert!(
            !stdout.contains(tag),
            "internal tag '{tag}' leaked into --help:\n{stdout}"
        );
    }
}

#[test]
fn all_13_canonical_paths_and_domain_namespaces_render_clean_help() {
    let paths: &[&[&str]] = &[
        &["test", "--help"],
        &["simulate", "--help"],
        &["deploy", "--help"],
        &["ui", "--help"],
        &["mcp", "--help"],
        &["trace", "--help"],
        &["console", "--help"],
        &["daemon", "--help"],
        &["token", "--help"],
        &["node", "--help"],
        &["node", "participant", "--help"],
        &["node", "sequencer", "--help"],
        &["node", "mediator", "--help"],
        &["node", "json-api", "--help"],
        &["node", "ledger-api", "--help"],
        &["dar", "--help"],
        &["dar", "inspect", "--help"],
        &["dar", "diff", "--help"],
        &["dar", "check-upgrade", "--help"],
        &["dar", "fetch", "--help"],
        &["dar", "cache", "--help"],
        &["dar", "validate", "--help"],
        &["dar", "validate-dar", "--help"],
        &["dar", "codegen", "--help"],
        &["dar", "fuzz", "--help"],
        &["dar", "audit-pack", "--help"],
        &["dar", "audit-pack", "verify", "--help"],
        &["dar", "packages", "--help"],
        &["dar", "tui", "--help"],
        &["dar", "top", "--help"],
        &["dar", "version", "--help"],
        &["dar", "script", "--help"],
        &["splice", "--help"],
        &["splice", "scan", "--help"],
        &["splice", "scan", "serve", "--help"],
        &["db", "--help"],
        &["db", "pqs", "--help"],
        &["db", "pqs", "sync", "--help"],
        &["db", "verify-archive", "--help"],
    ];

    for args in paths {
        let out = run_cli(args, &[]);
        assert!(
            out.status.success(),
            "failed {:?}: stderr={}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("Usage:"),
            "missing Usage: in {:?}:\n{stdout}",
            args
        );
        assert!(
            !stdout.contains("Develop & Verify:"),
            "subcommand {:?} leaked top-level template:\n{stdout}",
            args
        );
    }
}

#[test]
fn dar_canonical_commands_match_legacy_dpm_stdout_and_exit_code() {
    let dar = sample_dar_path();

    let dar_ver = run_cli(&["dar", "version"], &[]);
    let dpm_ver = run_cli(&["dpm", "version"], &[]);
    assert!(dar_ver.status.success());
    assert!(dpm_ver.status.success());
    assert_eq!(dar_ver.stdout, dpm_ver.stdout);
    let dpm_stderr = String::from_utf8_lossy(&dpm_ver.stderr);
    assert!(
        dpm_stderr.contains(
            "warning: 'canton-rs dpm' is deprecated; use 'canton-rs dar version' instead."
        ),
        "unexpected dpm version stderr: {dpm_stderr}"
    );
    assert!(
        !String::from_utf8_lossy(&dpm_ver.stdout).contains("deprecated"),
        "deprecation warning must never pollute stdout"
    );

    let dar_val = run_cli(&["dar", "validate", &dar], &[]);
    let dar_val_alias = run_cli(&["dar", "validate-dar", &dar], &[]);
    let dpm_val = run_cli(&["dpm", "validate-dar", &dar], &[]);
    assert_eq!(dar_val.status.code(), dpm_val.status.code());
    assert_eq!(dar_val.stdout, dpm_val.stdout);
    assert_eq!(dar_val.stdout, dar_val_alias.stdout);
    let dpm_val_stderr = String::from_utf8_lossy(&dpm_val.stderr);
    assert!(
        dpm_val_stderr.contains("canton-rs dar validate"),
        "dpm validate-dar should suggest dar validate: {dpm_val_stderr}"
    );

    let dar_cg = run_cli(&["dar", "codegen", &dar, "--lang", "json"], &[]);
    let dpm_cg = run_cli(&["dpm", "codegen", &dar, "--lang", "json"], &[]);
    assert!(dar_cg.status.success());
    assert!(dpm_cg.status.success());
    assert_eq!(dar_cg.stdout, dpm_cg.stdout);

    // `dar inspect <DAR>` preserves existing S-DX-006 behavior (text + JSON).
    let dar_inspect = run_cli(&["dar", "inspect", &dar, "--format", "json"], &[]);
    assert!(
        dar_inspect.status.success(),
        "dar inspect failed: {}",
        String::from_utf8_lossy(&dar_inspect.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&dar_inspect.stdout).expect("dar inspect json");
    assert!(parsed.get("mainPackageId").is_some());
}

#[test]
fn all_10_hidden_aliases_emit_stderr_warning_zero_stdout_pollution_and_respect_suppression() {
    let cases: &[(&[&str], &str, &str)] = &[
        (
            &["participant"],
            "participant",
            "canton-rs node participant",
        ),
        (
            &["sequencer", "status", "--host", "127.0.0.1", "--port", "1"],
            "sequencer",
            "canton-rs node sequencer",
        ),
        (&["mediator"], "mediator", "canton-rs node mediator"),
        (
            &[
                "json-api",
                "--host",
                "127.0.0.1",
                "--port",
                "0",
                "--dar",
                "/nonexistent-v090-test.dar",
            ],
            "json-api",
            "canton-rs node json-api",
        ),
        (
            &["ledger-api", "--host", "999.999.999.999", "--port", "0"],
            "ledger-api",
            "canton-rs node ledger-api",
        ),
        (&["dpm", "version"], "dpm", "canton-rs dar version"),
        (
            &[
                "script",
                "--dar",
                "/nonexistent-v090-test.dar",
                "--script-name",
                "Main:test",
                "--ide-ledger",
            ],
            "script",
            "canton-rs dar script",
        ),
        (
            &[
                "scan",
                "serve",
                "--history",
                "/nonexistent-v090-history.jsonl",
                "--host",
                "999.999.999.999",
                "--port",
                "0",
            ],
            "scan",
            "canton-rs splice scan",
        ),
        (
            &["pqs", "status", "--pg-url", "invalid://not-a-pg-url"],
            "pqs",
            "canton-rs db pqs",
        ),
        (&["localnet"], "localnet", "canton-rs daemon"),
        (&["localnet", "audit"], "localnet", "canton-rs daemon audit"),
    ];

    for (args, legacy, canonical) in cases {
        let expected_line =
            format!("warning: 'canton-rs {legacy}' is deprecated; use '{canonical}' instead.");

        let out = run_cli(args, &[]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains("is deprecated"),
            "stdout polluted for {:?}:\n{stdout}",
            args
        );
        let warning_lines: Vec<&str> = stderr
            .lines()
            .filter(|l| l.contains("is deprecated"))
            .collect();
        assert_eq!(
            warning_lines,
            vec![expected_line.as_str()],
            "expected exactly 1 deprecation warning line on stderr for {:?}, got stderr:\n{stderr}",
            args
        );

        let suppressed_1 = run_cli(args, &[("CANTON_RS_NO_DEPRECATION_WARNINGS", "1")]);
        let stderr_1 = String::from_utf8_lossy(&suppressed_1.stderr);
        assert!(
            !stderr_1.contains("is deprecated"),
            "CANTON_RS_NO_DEPRECATION_WARNINGS=1 failed to suppress warning for {:?}:\n{stderr_1}",
            args
        );

        let suppressed_true = run_cli(args, &[("CANTON_RS_NO_DEPRECATION_WARNINGS", "true")]);
        let stderr_true = String::from_utf8_lossy(&suppressed_true.stderr);
        assert!(
            !stderr_true.contains("is deprecated"),
            "CANTON_RS_NO_DEPRECATION_WARNINGS=true failed to suppress warning for {:?}:\n{stderr_true}",
            args
        );
    }
}

#[test]
fn db_pqs_sync_supports_url_alias_and_token_env_and_enforces_conflicts() {
    let help = run_cli(&["db", "pqs", "sync", "--help"], &[]);
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("--token-env"), "{help_text}");
    assert!(help_text.contains("--json-api-url"), "{help_text}");

    // `--url` alias + `--token-env` parses cleanly (reaches execution, not Clap arg error).
    let parsed_ok = run_cli(
        &[
            "db",
            "pqs",
            "sync",
            "--url",
            "http://127.0.0.1:7575",
            "--pg-url",
            "invalid://pg",
            "--token-env",
            "CANTON_TEST_MISSING_PQS_TOKEN_ENV",
        ],
        &[],
    );
    let stderr = String::from_utf8_lossy(&parsed_ok.stderr);
    assert!(
        !stderr.contains("unexpected argument"),
        "--url / --token-env should parse without Clap rejection: {stderr}"
    );

    // Conflict between `--token` and `--token-env` is rejected by Clap.
    let conflict = run_cli(
        &[
            "db",
            "pqs",
            "sync",
            "--url",
            "http://127.0.0.1:7575",
            "--pg-url",
            "postgres://u:p@127.0.0.1:5432/pqs",
            "--token",
            "abc",
            "--token-env",
            "SOME_VAR",
        ],
        &[],
    );
    assert!(!conflict.status.success());
    let conflict_err = String::from_utf8_lossy(&conflict.stderr);
    assert!(
        conflict_err.contains("cannot be used with"),
        "expected Clap conflict error: {conflict_err}"
    );
}

#[test]
fn signer_key_flags_are_symmetric_across_db_and_dar_audit_pack() {
    let db_help = run_cli(&["db", "verify-archive", "--help"], &[]);
    assert!(db_help.status.success());
    assert!(String::from_utf8_lossy(&db_help.stdout).contains("--expected-signer-hex"));

    let dar_help = run_cli(&["dar", "audit-pack", "verify", "--help"], &[]);
    assert!(dar_help.status.success());
    assert!(String::from_utf8_lossy(&dar_help.stdout).contains("--expected-signer-hex"));

    let dpm_help = run_cli(&["dpm", "audit-pack", "verify", "--help"], &[]);
    assert!(dpm_help.status.success());
    assert!(String::from_utf8_lossy(&dpm_help.stdout).contains("--expected-signer-hex"));

    let fake_key = "0".repeat(64);
    for args in [
        vec![
            "db",
            "verify-archive",
            "--archive-dir",
            "/nonexistent-v090-archive",
            "--expected-signer-hex",
            &fake_key,
        ],
        vec![
            "db",
            "verify-archive",
            "--archive-dir",
            "/nonexistent-v090-archive",
            "--expected-signer-key-hex",
            &fake_key,
        ],
        vec![
            "dar",
            "audit-pack",
            "verify",
            "/nonexistent-v090.audit-pack",
            "--expected-signer-hex",
            &fake_key,
        ],
        vec![
            "dar",
            "audit-pack",
            "verify",
            "/nonexistent-v090.audit-pack",
            "--expected-signer-key-hex",
            &fake_key,
        ],
    ] {
        let out = run_cli(&args, &[]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("unexpected argument"),
            "flag {:?} was rejected by Clap:\n{stderr}",
            args
        );
    }
}

#[test]
fn token_global_connection_flags_work_before_and_after_subcommands() {
    let cases: &[&[&str]] = &[
        &["token", "--url", "http://127.0.0.1:1", "balances"],
        &["token", "balances", "--url", "http://127.0.0.1:1"],
        &[
            "token",
            "--url",
            "http://127.0.0.1:1",
            "--token-env",
            "CANTON_TEST_MISSING_TOKEN_ENV",
            "balances",
        ],
        &[
            "token",
            "balances",
            "--url",
            "http://127.0.0.1:1",
            "--token-env",
            "CANTON_TEST_MISSING_TOKEN_ENV",
        ],
        &[
            "token",
            "--url",
            "http://127.0.0.1:1",
            "--format",
            "json",
            "preset",
            "status",
        ],
        &[
            "token",
            "preset",
            "status",
            "--url",
            "http://127.0.0.1:1",
            "--format",
            "json",
        ],
        &[
            "token",
            "--url",
            "http://127.0.0.1:1",
            "preapproval",
            "lookup",
            "--receiver",
            "bob",
        ],
        &[
            "token",
            "preapproval",
            "lookup",
            "--receiver",
            "bob",
            "--url",
            "http://127.0.0.1:1",
        ],
    ];

    for args in cases {
        let out = run_cli(args, &[]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("unexpected argument"),
            "token global flag placement {:?} failed Clap parsing:\n{stderr}",
            args
        );
    }

    // Missing `--token-env` fails closed with exit code 2 (preflight) in both positions.
    for args in [
        &[
            "token",
            "--url",
            "http://127.0.0.1:1",
            "--token-env",
            "CANTON_TEST_MISSING_TOKEN_ENV",
            "balances",
        ][..],
        &[
            "token",
            "balances",
            "--url",
            "http://127.0.0.1:1",
            "--token-env",
            "CANTON_TEST_MISSING_TOKEN_ENV",
        ][..],
    ] {
        let out = run_cli(args, &[]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected preflight exit code 2 for {:?}, stderr={}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
