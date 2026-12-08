//! Participant node CLI subcommand implementation (Stage 08 / Stage 15).
//!
//! [CANTON-NOTE: WHY] The in-memory `participant reassign` command is gone (S-NET-040): reassignment is done by the real protocol
//! (`reassignment_wire`, `reassignment_receive`, `reassignment_submit`), checked by `scripts/verify-rust-reassignment.sh`.

use std::path::Path;

use clap::{Args, Subcommand};

#[derive(Args, Debug)]
pub struct ParticipantArgs {
    #[command(subcommand)]
    pub action: Option<ParticipantAction>,

    /// Path to node configuration file.
    #[arg(short, long)]
    pub config: Option<String>,

    /// Path to Daml DAR archive to pre-load.
    #[arg(long)]
    pub dar: Option<String>,

    /// Bind port for Ledger API.
    #[arg(short, long, default_value_t = 5011)]
    pub port: u16,
}

#[derive(Subcommand, Debug)]
pub enum ParticipantAction {
    /// Start and run the Canton Participant node.
    Run(Box<ParticipantRunArgs>),
    /// Query status, loaded packages, and connected synchronizer domains of the Participant node.
    Status(ParticipantStatusArgs),
}

#[derive(Args, Debug)]
pub struct ParticipantRunArgs {
    /// Participant identifier.
    #[arg(long, default_value = "participant1")]
    pub participant_id: String,

    /// Primary synchronizer domain identifier.
    #[arg(long, default_value = "da::default")]
    pub domain_id: String,

    /// Bind host for Ledger API / gRPC / Admin API listeners.
    #[arg(short = 'H', long, default_value = "127.0.0.1")]
    pub host: String,

    /// Bind port for Ledger API.
    #[arg(short, long, default_value_t = 5011)]
    pub port: u16,

    /// Optional DAR archive to load on startup.
    #[arg(long)]
    pub dar: Option<String>,

    /// Join the synchronizer whose sequencer is at this URL and serve the Ledger API (JSON API v2 over HTTP) on `--port` with this participant
    /// behind it: every transaction is judged by the protocol (views, sequencer, mediator) before it is applied. `--dar` is optional; DARs may
    /// also be uploaded at runtime via `POST /v2/packages`.
    #[arg(long)]
    pub sequencer: Option<String>,

    /// More synchronizers for the same participant, each `<alias>=<sequencer url>` (repeatable; reassignment between them, S-NET-040).
    #[arg(long = "also-sequencer", value_name = "ALIAS=URL")]
    pub also_sequencer: Vec<String>,

    /// The alias of the synchronizer of `--sequencer` when `--also-sequencer` is used.
    #[arg(long, default_value = "sync0")]
    pub sequencer_alias: String,

    /// Custom PEM CA certificate file to verify the `--sequencer` TLS server certificate (requires an `https://` sequencer URL).
    #[arg(long, requires = "sequencer")]
    pub sequencer_ca_cert: Option<std::path::PathBuf>,

    /// Optional SNI / certificate domain override for `--sequencer` TLS verification (defaults to the `--sequencer` URL host when `--sequencer-ca-cert` is set).
    #[arg(long, requires = "sequencer")]
    pub sequencer_tls_domain: Option<String>,

    /// Also serve the Ledger API v2 gRPC server on this port alongside the HTTP JSON API.
    #[arg(long)]
    pub grpc_port: Option<u16>,

    /// Also serve the participant Admin API (gRPC) on this port alongside the HTTP JSON API.
    #[arg(long)]
    pub admin_port: Option<u16>,

    /// Fixed bearer token protecting the participant Admin API (`--admin-port`; prefer `OLTENRS_ADMIN_TOKEN`).
    #[arg(long, env = "OLTENRS_ADMIN_TOKEN", hide_env_values = true)]
    pub admin_token: Option<String>,

    /// Require JWT bearer tokens signed with this HMAC-SHA256 secret (propagated to Ledger API and Admin API).
    #[arg(long, group = "participant_jwt_auth")]
    pub jwt_hmac_secret: Option<String>,

    /// Read the HMAC-SHA256 secret from a private file (propagated to Ledger API and Admin API).
    #[arg(
        long,
        group = "participant_jwt_auth",
        conflicts_with_all = ["jwt_hmac_secret", "auth_cert"]
    )]
    pub jwt_hmac_secret_file: Option<std::path::PathBuf>,

    /// Require RS256 bearer tokens checked against this PEM certificate (propagated to Ledger API and Admin API).
    #[arg(
        long,
        group = "participant_jwt_auth",
        conflicts_with = "jwt_hmac_secret"
    )]
    pub auth_cert: Option<std::path::PathBuf>,

    /// Expected JWT `aud` claim when JWT auth flags are configured.
    #[arg(long, requires = "participant_jwt_auth")]
    pub jwt_audience: Option<String>,

    /// The package name of the DAR (what a contract's hash is computed with), for `--sequencer`;
    /// defaults to the loaded DAR's package name.
    #[arg(long)]
    pub package_name: Option<String>,

    /// With `--sequencer`: keep the participant in this directory (its identity, contracts and where it stopped reading); started again with the
    /// same directory it is the same participant and continues.
    #[arg(long, conflicts_with = "state_pg_url")]
    pub state_dir: Option<std::path::PathBuf>,

    /// With `--sequencer`: keep the participant in PostgreSQL instead (a libpq-style URL; prefer the environment variable `OLTENRS_STATE_PG_URL`).
    #[arg(long, env = "OLTENRS_STATE_PG_URL")]
    pub state_pg_url: Option<String>,

    /// The name of the participant's state inside the database (default: `--participant-id`).
    #[arg(long)]
    pub state_name: Option<String>,

    /// Writes every transaction this participant commits to this file as a scan update item (`oltenrs scan serve --history <file>`).
    #[arg(long)]
    pub scan_history: Option<std::path::PathBuf>,

    /// Optional JSONL output sink for in-process `CantonExEx` post-commit execution extension notifications.
    #[arg(long)]
    pub exex_jsonl: Option<std::path::PathBuf>,

    /// Optional repeatable party filter scoping `--exex-jsonl` exclusively to authorized stakeholder events.
    #[arg(long = "exex-party")]
    pub exex_parties: Vec<String>,

    /// Redact contract payload arguments in `--exex-jsonl` (`ZeroPayloadMetadata` mode).
    #[arg(long, default_value_t = false)]
    pub exex_zero_payload: bool,
}

#[derive(Args, Debug)]
pub struct ParticipantStatusArgs {
    #[arg(short, long, default_value_t = 5011)]
    pub port: u16,

    #[arg(long, default_value = "participant1")]
    pub participant_id: String,
}

pub fn execute_participant(args: ParticipantArgs) -> Result<(), String> {
    match args.action {
        None => {
            println!("Canton Participant Node (Stage 08/11/15)");
            println!("Ledger API Port: {}", args.port);
            if let Some(dar) = &args.dar {
                let archive = lf_archive::parse_dar_file(Path::new(dar))
                    .map_err(|e| format!("Failed to load DAR '{dar}': {e}"))?;
                println!("Pre-loading DAR: {}", dar);
                println!("Main Package ID: {}", archive.main_package_id);
                println!("DALF Count:      {}", archive.dalfs.len());
            }
            println!("Nothing is running: `participant run --sequencer <url> [--dar <dar>]` starts a participant.");
            Ok(())
        }
        Some(ParticipantAction::Run(run_args)) if run_args.sequencer.is_some() => {
            if run_args.admin_port.is_some() {
                let has_cli_admin_auth = run_args
                    .admin_token
                    .as_deref()
                    .is_some_and(|t| !t.trim().is_empty())
                    || run_args.jwt_hmac_secret.is_some()
                    || run_args.jwt_hmac_secret_file.is_some()
                    || run_args.auth_cert.is_some();
                ledger_json_api::cli::validate_admin_bind_policy(
                    &run_args.host,
                    has_cli_admin_auth,
                )?;
            }
            // [CANTON-NOTE: SEMANTICS] A participant that serves: it registers with the synchronizer, hosts the parties its clients allocate and
            // answers the Ledger API until the process is stopped. `--dar` is optional (M-001): without it, the participant starts with an empty
            // package store and accepts later DAR uploads via `/v2/packages`.
            ledger_json_api::cli::serve(ledger_json_api::cli::ServeArgs {
                static_time: false,
                host: run_args.host.clone(),
                port: run_args.port,
                jwt_hmac_secret: run_args.jwt_hmac_secret.clone(),
                jwt_hmac_secret_file: run_args.jwt_hmac_secret_file.clone(),
                auth_cert: run_args.auth_cert.clone(),
                jwt_audience: run_args.jwt_audience.clone(),
                jwt_audience_self: false,
                participant_id_file: None,
                jwt_max_lifetime_seconds: None,
                traffic_enforcement: false,
                http_list_max_elements_limit: None,
                official_pg_url: None,
                canton_conf: None,
                conf_participant: None,
                official_pg_addr: None,
                conf_port: false,
                conf_port_offset: 0,
                conf_auth_cert: None,
                dar: run_args.dar.as_ref().map(std::path::PathBuf::from),
                store: None,
                pg_url: None,
                max_dedup_seconds: None,
                ledger: "default".into(),
                snapshot_every: 0,
                sequencer: run_args.sequencer.clone(),
                also_sequencer: run_args.also_sequencer.clone(),
                sequencer_alias: run_args.sequencer_alias.clone(),
                sequencer_ca_cert: run_args.sequencer_ca_cert.clone(),
                sequencer_tls_domain: run_args.sequencer_tls_domain.clone(),
                participant_name: run_args.participant_id.clone(),
                package_name: run_args.package_name.clone(),
                state_dir: run_args.state_dir.clone(),
                state_pg_url: run_args.state_pg_url.clone(),
                state_name: run_args.state_name.clone(),
                scan_history: run_args.scan_history.clone(),
                scan_synchronizer_id: "oltenrs::synchronizer".into(),
                official_write: false,
                official_topology_url: Vec::new(),
                log_encoder: ledger_json_api::canton_log::LogEncoder::Text,
                host_adopted_parties: false,
                grpc_port: run_args.grpc_port,
                with_grpc: false,
                admin_port: run_args.admin_port,
                admin_token: run_args.admin_token.clone(),
                with_admin_api: false,
                grpc_server: Some(ledger_json_api::cli::GrpcServer(std::sync::Arc::new(
                    |service, host, port| {
                        ledger_grpc_api::cli::serve_in_background(
                            service,
                            host,
                            port,
                            ledger_json_api::cli::BannerSink(std::sync::Arc::new(|line| {
                                eprintln!("{line}")
                            })),
                        )
                    },
                ))),
                admin_server: Some(ledger_json_api::cli::AdminServer(std::sync::Arc::new(
                    |service, host, port, auth| {
                        ledger_grpc_api::cli::serve_admin_in_background(
                            service,
                            host,
                            port,
                            auth,
                            ledger_json_api::cli::BannerSink(std::sync::Arc::new(|line| {
                                eprintln!("{line}")
                            })),
                        )
                    },
                ))),
                exex_jsonl: run_args.exex_jsonl.clone(),
                exex_parties: run_args.exex_parties.clone(),
                exex_zero_payload: run_args.exex_zero_payload,
                exex_from_offset: None,
                xray: false,
                otel_endpoint: None,
                otel_sample_ratio_bps: ledger_json_api::otel::DEFAULT_SAMPLE_RATIO_BPS,
                otel_max_queue_size: ledger_json_api::otel::DEFAULT_MAX_QUEUE_SIZE,
                on_banner: Some(ledger_json_api::cli::BannerSink(std::sync::Arc::new(
                    |line| println!("{line}"),
                ))),
                on_warning: Some(ledger_json_api::cli::BannerSink(std::sync::Arc::new(
                    |line| eprintln!("{line}"),
                ))),
                runtime_label: Some(format!("oltenrs v{}", env!("CARGO_PKG_VERSION"))),
            })
        }
        // [CANTON-NOTE: WHY] A participant is one that joined a synchronizer. The earlier `run` without `--sequencer` made a key from the
        // participant's name (an in-memory model), printed an "ONLINE (Ready)" banner and exited without serving anything.
        Some(ParticipantAction::Run(_)) => Err(
            "participant run needs --sequencer <url>: the participant joins that synchronizer and serves the Ledger API"
                .into(),
        ),
        Some(ParticipantAction::Status(status_args)) => {
            let (host, port) = ("127.0.0.1", status_args.port);
            // `/v2/version` is answered without a token
            let (status, _) = super::json_http::call_json(host, port, "GET", "/v2/version", None)
                .map_err(|e| format!("no participant answers at {host}:{port}: {e}"))?;
            if status != 200 {
                return Err(format!("the participant at {host}:{port} answered {status}"));
            }
            println!("Participant Node Status: ONLINE");
            println!("Ledger API Port:         {port}");
            // what the participant itself reports; one that asks for a token answers neither without it, and nothing is made up for it
            match super::json_http::call_json(host, port, "GET", "/v2/parties/participant-id", None) {
                Ok((200, body)) => println!(
                    "Participant ID:          {}",
                    body["participantId"].as_str().unwrap_or_default()
                ),
                _ => println!("Participant ID:          (not reported without a token)"),
            }
            match super::json_http::call_json(
                host,
                port,
                "GET",
                "/v2/state/connected-synchronizers",
                None,
            ) {
                Ok((200, body)) => {
                    let connected: Vec<&str> = body["connectedSynchronizers"]
                        .as_array()
                        .map(|list| {
                            list.iter()
                                .filter_map(|s| s["synchronizerId"].as_str())
                                .collect()
                        })
                        .unwrap_or_default();
                    println!("Connected Synchronizers: [{}]", connected.join(", "));
                }
                _ => println!("Connected Synchronizers: (not reported without a token)"),
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{execute_participant, ParticipantAction, ParticipantArgs};
    use clap::Parser;
    use std::path::Path;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        participant: ParticipantArgs,
    }

    #[test]
    fn parse_participant_run_custom_ca_tls_and_ports() {
        let parsed = TestCli::try_parse_from([
            "participant",
            "run",
            "--sequencer",
            "https://localhost:15501",
            "--sequencer-ca-cert",
            "/tmp/ca.pem",
            "--sequencer-tls-domain",
            "localhost",
            "--port",
            "15605",
            "--grpc-port",
            "15606",
            "--admin-port",
            "15607",
        ])
        .expect("parse participant run with TLS and gRPC/admin ports");

        let Some(ParticipantAction::Run(run)) = parsed.participant.action else {
            panic!("expected ParticipantAction::Run");
        };
        assert_eq!(run.sequencer.as_deref(), Some("https://localhost:15501"));
        assert_eq!(
            run.sequencer_ca_cert.as_deref(),
            Some(Path::new("/tmp/ca.pem"))
        );
        assert_eq!(run.sequencer_tls_domain.as_deref(), Some("localhost"));
        assert_eq!(run.port, 15605);
        assert_eq!(run.grpc_port, Some(15606));
        assert_eq!(run.admin_port, Some(15607));
    }

    #[test]
    fn parse_participant_run_rejects_ca_cert_without_sequencer() {
        let err =
            TestCli::try_parse_from(["participant", "run", "--sequencer-ca-cert", "/tmp/ca.pem"])
                .err()
                .expect("clap must reject --sequencer-ca-cert without --sequencer");
        assert!(
            err.to_string().contains("--sequencer"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn execute_participant_rejects_missing_ca_cert_before_binding() {
        let parsed = TestCli::try_parse_from([
            "participant",
            "run",
            "--sequencer",
            "https://localhost:15501",
            "--sequencer-ca-cert",
            "/nonexistent/oltenrs-missing-ca.pem",
            "--port",
            "0",
        ])
        .expect("parse participant run");

        let err = execute_participant(parsed.participant)
            .expect_err("missing CA cert must fail loudly upfront");
        assert!(
            err.contains("cannot read --sequencer-ca-cert"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn execute_participant_rejects_http_sequencer_with_ca_cert_before_binding() {
        let dir =
            std::env::temp_dir().join(format!("oltenrs-cli-wiring-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let ca_path = dir.join("ca.pem");
        std::fs::write(
            &ca_path,
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .expect("write dummy ca");

        let parsed = TestCli::try_parse_from([
            "participant",
            "run",
            "--sequencer",
            "http://localhost:15501",
            "--sequencer-ca-cert",
            ca_path.to_str().expect("utf8 path"),
            "--port",
            "0",
        ])
        .expect("parse participant run");

        let err = execute_participant(parsed.participant)
            .expect_err("http:// sequencer with --sequencer-ca-cert must fail loudly upfront");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            err.contains("requires an https://"),
            "unexpected error: {err}"
        );
    }
}
