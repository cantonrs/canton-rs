//! Unified Canton & Daml Ecosystem Single Executable Binary (`canton-rs`).

use clap::{Parser, Subcommand};

mod commands;
mod runtime_audit;

use commands::console::{execute_console, ConsoleArgs};
use commands::dar::{execute_dar, DarArgs};
use commands::db::{execute_db, DbArgs};
use commands::dpm::{execute_dpm, DpmArgs};
use commands::localnet::{execute_localnet, LocalnetAction, LocalnetArgs};
use commands::mediator::{execute_mediator, MediatorArgs};
use commands::node::{execute_json_api, execute_ledger_api, execute_node, NodeArgs};
use commands::participant::{execute_participant, ParticipantArgs};
use commands::pqs::{execute_pqs, PqsArgs};
use commands::scan::{execute_scan, ScanArgs};
use commands::script::{execute_script, ScriptArgs};
use commands::sequencer::{execute_sequencer, SequencerArgs};
use commands::splice::{execute_splice, SpliceArgs};

/// Custom top-level `--help` layout grouping the 13 canonical commands into 3 sections while
/// keeping every subcommand's own `--help` generated normally by `clap`.
const TOP_LEVEL_HELP_TEMPLATE: &str = "\
{about-with-newline}
{usage-heading} {usage}

Develop & Verify:
  test      Run Daml Script test suites in parallel isolated ledgers
  simulate  Dry-run transaction simulation, cost estimation, and limit pre-check
  deploy    Declarative idempotent project deployment
  ui        Embedded local Participant web viewer
  mcp       Read-only Model Context Protocol (MCP) server over stdio or HTTP
  trace     Multi-hop transaction and view graph tracer
  console   Interactive Canton administration console REPL and DSL evaluator

Cluster & Token:
  daemon    Manage multi-node Canton clusters from canton.conf or manifest
  token     CIP-0112 Token Standard V2 CLI (faucet, mint, transfer, DvP, presets)

Domain Namespaces:
  node      Standalone node services (participant, sequencer, mediator, json-api, ledger-api)
  dar       DAR inspection, diff, upgrade checks, validation, codegen, fuzzing, and scripts
  splice    Native Splice services (SV, Validator, Wallet, Scan)
  db        PostgreSQL storage migrations, takeover, cold archive, replay, and PQS

Options:
{options}";

#[derive(Parser, Debug)]
#[command(
    name = "oltenrs",
    author = "oltenrs Contributors",
    version,
    about = "Unified Pure-Rust Runtime & CLI for Canton Network & Daml",
    long_about = "Single binary pure-Rust runtime for Canton Network distributed ledger, node services, DAR tooling, Splice services, PostgreSQL storage, and CIP-0112 Token Standard.",
    help_template = TOP_LEVEL_HELP_TEMPLATE
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    // ── Develop & Verify ──────────────────────────────────────────────────────
    /// Parallel isolated Daml Script test runner.
    Test(Box<commands::test_runner::TestArgs>),

    /// Dry-run transaction simulation, cost estimation, and synchronizer limit pre-check.
    Simulate(Box<commands::simulate::SimulateArgs>),

    /// One-command declarative idempotent project deployment.
    Deploy(Box<commands::deploy::DeployArgs>),

    /// Zero-Docker, zero-NPM embedded local Participant web viewer.
    Ui(Box<commands::ui::UiArgs>),

    /// Read-only Model Context Protocol (MCP) server over stdio or Streamable HTTP.
    Mcp(Box<commands::mcp::McpArgs>),

    /// Multi-hop transaction and view graph tracer.
    Trace(Box<commands::trace::TraceArgs>),

    /// Interactive Canton administration console REPL and DSL evaluator.
    Console(ConsoleArgs),

    // ── Cluster & Token ───────────────────────────────────────────────────────
    /// Manage multi-node Canton clusters from canton.conf or declarative manifests.
    Daemon(Box<commands::daemon::DaemonArgs>),

    /// CIP-0112 Token Standard V2 CLI.
    Token(Box<commands::token::TokenArgs>),

    // ── Domain Namespaces ─────────────────────────────────────────────────────
    /// Standalone Canton node and Ledger API services (`participant`, `sequencer`, `mediator`, `json-api`, `ledger-api`).
    Node(NodeArgs),

    /// DAR inspection, diff, upgrade checks, validation, codegen, fuzzing, audit-pack, and Daml scripts.
    Dar(DarArgs),

    /// Native Splice Service Host (SV, Validator, Wallet, Scan) & DAR execution.
    Splice(SpliceArgs),

    /// PostgreSQL Storage Engine, Flyway checksum/history compatibility, DB takeover, cold archive, replay, and PQS.
    Db(DbArgs),

    // ── Hidden Deprecated Aliases (100% backward compatible until v1.0.0) ────
    /// Deprecated alias for `canton-rs node participant`.
    #[command(hide = true)]
    Participant(ParticipantArgs),

    /// Deprecated alias for `canton-rs node sequencer`.
    #[command(hide = true)]
    Sequencer(SequencerArgs),

    /// Deprecated alias for `canton-rs node mediator`.
    #[command(hide = true)]
    Mediator(MediatorArgs),

    /// Deprecated alias for `canton-rs node json-api`.
    #[command(hide = true)]
    JsonApi(Box<ledger_json_api::cli::ServeArgs>),

    /// Deprecated alias for `canton-rs node ledger-api`.
    #[command(hide = true)]
    LedgerApi(ledger_grpc_api::cli::ServeArgs),

    /// Deprecated alias for `canton-rs dar <subcommand>`.
    #[command(hide = true)]
    Dpm(DpmArgs),

    /// Deprecated alias for `canton-rs dar script`.
    #[command(hide = true)]
    Script(ScriptArgs),

    /// Deprecated alias for `canton-rs splice scan`.
    #[command(hide = true)]
    Scan(ScanArgs),

    /// Deprecated alias for `canton-rs db pqs`.
    #[command(hide = true)]
    Pqs(PqsArgs),

    /// Deprecated alias for `canton-rs daemon` (or `canton-rs daemon audit`).
    #[command(hide = true)]
    Localnet(LocalnetArgs),
}

fn deprecation_warnings_suppressed() -> bool {
    [
        "OLTENRS_NO_DEPRECATION_WARNINGS",
        "CANTON_RS_NO_DEPRECATION_WARNINGS",
    ]
    .iter()
    .any(|key| {
        std::env::var(key).ok().is_some_and(|v| {
            let trimmed = v.trim();
            trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
        })
    })
}

/// Emits a single deprecation notice to `stderr` (never `stdout`) unless suppressed via
/// `OLTENRS_NO_DEPRECATION_WARNINGS=1|true` (or legacy `CANTON_RS_NO_DEPRECATION_WARNINGS`).
fn emit_deprecation_warning(legacy_cmd: &str, canonical_cmd: &str) {
    if !deprecation_warnings_suppressed() {
        eprintln!("warning: 'oltenrs {legacy_cmd}' is deprecated; use '{canonical_cmd}' instead.");
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::Test(args) => commands::test_runner::execute_test(*args),
        Commands::Simulate(args) => commands::simulate::execute_simulate(*args),
        Commands::Deploy(args) => commands::deploy::execute_deploy(*args),
        Commands::Ui(args) => commands::ui::execute_ui(*args),
        Commands::Mcp(args) => commands::mcp::execute_mcp(*args),
        Commands::Trace(args) => commands::trace::execute_trace(*args),
        Commands::Console(args) => execute_console(args),
        Commands::Daemon(args) => commands::daemon::run(&args),
        Commands::Token(args) => commands::token::execute_token(*args),
        Commands::Node(args) => execute_node(args),
        Commands::Dar(args) => execute_dar(args),
        Commands::Splice(args) => execute_splice(args),
        Commands::Db(args) => execute_db(args),
        Commands::Participant(args) => {
            emit_deprecation_warning("participant", "oltenrs node participant");
            execute_participant(args)
        }
        Commands::Sequencer(args) => {
            emit_deprecation_warning("sequencer", "oltenrs node sequencer");
            execute_sequencer(args)
        }
        Commands::Mediator(args) => {
            emit_deprecation_warning("mediator", "oltenrs node mediator");
            execute_mediator(args)
        }
        Commands::JsonApi(args) => {
            emit_deprecation_warning("json-api", "oltenrs node json-api");
            execute_json_api(*args)
        }
        Commands::LedgerApi(args) => {
            emit_deprecation_warning("ledger-api", "oltenrs node ledger-api");
            execute_ledger_api(args)
        }
        Commands::Dpm(args) => {
            emit_deprecation_warning("dpm", args.action.deprecation_replacement());
            execute_dpm(args)
        }
        Commands::Script(args) => {
            emit_deprecation_warning("script", "oltenrs dar script");
            execute_script(args)
        }
        Commands::Scan(args) => {
            emit_deprecation_warning("scan", "oltenrs splice scan");
            execute_scan(args)
        }
        Commands::Pqs(args) => {
            emit_deprecation_warning("pqs", "oltenrs db pqs");
            execute_pqs(args)
        }
        Commands::Localnet(args) => {
            let replacement = if matches!(args.action, Some(LocalnetAction::Audit(_))) {
                "oltenrs daemon audit"
            } else {
                "oltenrs daemon"
            };
            emit_deprecation_warning("localnet", replacement);
            execute_localnet(args)
        }
    };

    if let Err(e) = result {
        let (code, msg) = commands::exit_code::decode_exit(&e);
        if let Some(m) = msg {
            eprintln!("Error executing command: {m}");
        }
        std::process::exit(code);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    const CANONICAL_COMMANDS: [&str; 13] = [
        "test", "simulate", "deploy", "ui", "mcp", "trace", "console", "daemon", "token", "node",
        "dar", "splice", "db",
    ];

    const HIDDEN_ALIASES: [&str; 10] = [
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
    ];

    #[test]
    fn clap_command_tree_passes_debug_assert() {
        Cli::command().debug_assert();
    }

    #[test]
    fn top_level_help_lists_13_canonical_commands_in_3_groups_without_internal_tags_or_aliases() {
        let mut cmd = Cli::command();

        let visible: Vec<String> = cmd
            .get_subcommands()
            .filter(|sub| !sub.is_hide_set())
            .map(|sub| sub.get_name().to_string())
            .collect();
        let expected_visible: Vec<String> = CANONICAL_COMMANDS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        assert_eq!(visible, expected_visible);

        for alias in HIDDEN_ALIASES {
            let sub = cmd
                .find_subcommand(alias)
                .unwrap_or_else(|| panic!("hidden alias '{alias}' must exist on Commands"));
            assert!(
                sub.is_hide_set(),
                "deprecated alias '{alias}' must have hide = true"
            );
        }

        for help in [
            cmd.render_help().to_string(),
            cmd.render_long_help().to_string(),
        ] {
            for heading in [
                "Develop & Verify:",
                "Cluster & Token:",
                "Domain Namespaces:",
            ] {
                assert!(
                    help.contains(heading),
                    "missing group heading {heading}:\n{help}"
                );
            }

            let command_entries: Vec<&str> = help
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
                command_entries,
                CANONICAL_COMMANDS.to_vec(),
                "rendered --help must list exact 13 canonical commands in 3 groups:\n{help}"
            );

            for alias in HIDDEN_ALIASES {
                assert!(
                    !command_entries.contains(&alias),
                    "hidden alias '{alias}' must not appear as a top-level command in --help:\n{help}"
                );
            }

            for forbidden in [
                "Stage ", "G8", "G11", "U-47", "S-DX-", "S-ECO-", "S-SIM-", "S-OPS-", "S-DAR-",
                "S-DIAG-",
            ] {
                assert!(
                    !help.contains(forbidden),
                    "internal tracking tag '{forbidden}' leaked into --help:\n{help}"
                );
            }
        }
    }

    #[test]
    fn subcommand_help_renders_normally_for_every_canonical_command() {
        let mut cmd = Cli::command();
        for name in CANONICAL_COMMANDS {
            let sub = cmd
                .find_subcommand_mut(name)
                .unwrap_or_else(|| panic!("missing canonical subcommand '{name}'"));
            let rendered = sub.render_help().to_string();
            assert!(
                !rendered.contains("Develop & Verify:"),
                "subcommand '{name}' --help must not inherit top-level help template:\n{rendered}"
            );
            assert!(
                rendered.contains("Usage:"),
                "subcommand '{name}' --help missing Usage:\n{rendered}"
            );
        }
    }
}
