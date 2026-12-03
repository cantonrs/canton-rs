//! Standalone Canton node services namespace (`oltenrs node`).
//!
//! Groups standalone node and Ledger API server roles (`participant`, `sequencer`, `mediator`,
//! `json-api`, `ledger-api`) under one cohesive domain namespace while delegating to the exact
//! same execution logic as the legacy top-level commands.

use std::sync::Arc;

use clap::{Args, Subcommand};

use super::mediator::{execute_mediator, MediatorArgs};
use super::participant::{execute_participant, ParticipantArgs};
use super::sequencer::{execute_sequencer, SequencerArgs};

/// Top-level arguments for `oltenrs node`.
#[derive(Args, Debug)]
pub struct NodeArgs {
    #[command(subcommand)]
    pub action: NodeAction,
}

/// Standalone node service subcommands under `oltenrs node`.
#[derive(Subcommand, Debug)]
pub enum NodeAction {
    /// Run or inspect a standalone Canton Participant node.
    Participant(ParticipantArgs),
    /// Run or manage a standalone Canton Sequencer node and protocol transport.
    Sequencer(SequencerArgs),
    /// Run or manage a standalone Canton Mediator node and view consensus.
    Mediator(MediatorArgs),
    /// Serve the Ledger API v2 JSON/HTTP server (with optional gRPC and Admin API hooks).
    JsonApi(Box<ledger_json_api::cli::ServeArgs>),
    /// Serve the Ledger API v2 gRPC server.
    LedgerApi(ledger_grpc_api::cli::ServeArgs),
}

/// A sink that writes each line to stderr: how this binary shows what its library crates report
/// (they print nothing themselves).
fn stderr_sink() -> ledger_json_api::cli::BannerSink {
    ledger_json_api::cli::BannerSink(Arc::new(|line| eprintln!("{line}")))
}

/// Executes `oltenrs node json-api` (and the legacy `oltenrs json-api` alias) with linked
/// gRPC Ledger API and Admin API background server hooks.
pub fn execute_json_api(mut args: ledger_json_api::cli::ServeArgs) -> Result<(), String> {
    // [CANTON-NOTE: WHY] `--with-grpc` / `--grpc-port` / `--with-admin-api` / `--admin-port`
    // link the gRPC Ledger and Admin API servers directly inside this unified executable so
    // `ledger-json-api` remains decoupled from `ledger-grpc-api`.
    args.grpc_server = Some(ledger_json_api::cli::GrpcServer(Arc::new(
        |service, host, port| {
            ledger_grpc_api::cli::serve_in_background(service, host, port, stderr_sink())
        },
    )));
    args.admin_server = Some(ledger_json_api::cli::AdminServer(Arc::new(
        |service, host, port, auth| {
            ledger_grpc_api::cli::serve_admin_in_background(
                service,
                host,
                port,
                auth,
                stderr_sink(),
            )
        },
    )));
    args.on_banner = Some(ledger_json_api::cli::BannerSink(Arc::new(|line| {
        println!("{line}");
    })));
    args.on_warning = Some(ledger_json_api::cli::BannerSink(Arc::new(|line| {
        eprintln!("{line}");
    })));
    args.runtime_label = Some(format!("oltenrs v{}", env!("CARGO_PKG_VERSION")));
    ledger_json_api::cli::serve(args)
}

/// Executes `oltenrs node ledger-api` (and the legacy `oltenrs ledger-api` alias).
pub fn execute_ledger_api(args: ledger_grpc_api::cli::ServeArgs) -> Result<(), String> {
    ledger_grpc_api::cli::serve(args, &|line| println!("{line}"))
}

/// Dispatches `oltenrs node <subcommand>`.
pub fn execute_node(args: NodeArgs) -> Result<(), String> {
    match args.action {
        NodeAction::Participant(p_args) => execute_participant(p_args),
        NodeAction::Sequencer(s_args) => execute_sequencer(s_args),
        NodeAction::Mediator(m_args) => execute_mediator(m_args),
        NodeAction::JsonApi(j_args) => execute_json_api(*j_args),
        NodeAction::LedgerApi(l_args) => execute_ledger_api(l_args),
    }
}
