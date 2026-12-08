use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use crate::http::run_server;
use crate::service::ExecutionService;

/// How long a command waits for its fate before the caller is answered `REQUEST_TIME_OUT`: the command service's default tracking timeout
/// (`CommandServiceConfig.DefaultDefaultTrackingTimeout`, 5 minutes). The command stays in flight after it.
#[cfg(feature = "protocol")]
const COMMAND_TRACKING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// Maximum size (1 MiB) allowed when reading a PEM CA certificate file from CLI flags (`RT-057`).
pub const MAX_CA_CERT_BYTES: u64 = 1024 * 1024;

/// The options of the JSON API server (the same for `ledger-json-api` and `oltenrs json-api`).
#[cfg(feature = "protocol")]
const STATIC_TIME_CONFLICTS: [&str; 5] = [
    "store",
    "pg_url",
    "official_pg_url",
    "canton_conf",
    "sequencer",
];
#[cfg(not(feature = "protocol"))]
const STATIC_TIME_CONFLICTS: [&str; 2] = ["store", "pg_url"];

#[derive(clap::Args, Debug)]
pub struct ServeArgs {
    /// Bind address
    #[arg(short = 'H', long, default_value = "127.0.0.1")]
    pub host: String,

    /// Bind port
    #[arg(short, long, default_value_t = 7575)]
    pub port: u16,

    /// Require JWT bearer tokens signed with this HMAC-SHA256 secret (the `unsafe-jwt-hmac-256` auth service)
    #[arg(long, group = "jwt_auth")]
    pub jwt_hmac_secret: Option<String>,

    /// Read the HMAC-SHA256 secret from a private file (`0600`) so the secret never appears in `argv` or logs (`S-DX-007`)
    #[arg(long, group = "jwt_auth", conflicts_with_all = ["jwt_hmac_secret", "auth_cert"])]
    pub jwt_hmac_secret_file: Option<std::path::PathBuf>,

    /// Start on the database of an official Canton 3.7.2 participant (a libpq or JDBC PostgreSQL URL; prefer `OLTENRS_OFFICIAL_PG_URL`, the URL holds
    /// a password): the parties of its topology and their metadata are read, read-only, and are this API's parties, so `GET /v2/parties` lists what the
    /// official participant lists (U-47). Nothing is written to that database.
    #[cfg(feature = "protocol")]
    #[arg(
        long,
        env = "OLTENRS_OFFICIAL_PG_URL",
        hide_env_values = true,
        hide = true
    )]
    pub official_pg_url: Option<String>,

    /// A Canton configuration file (`canton.conf`, HOCON) of the Canton (JVM) participant this API runs beside: its storage block names the
    /// database the API reads its parties, contracts and history from, and its `http-ledger-api` port is the port with
    /// `--conf-port`. Environment substitutions (`${NAME}`) are read from the environment; what the reader does not know (`include`) is an error.
    #[cfg(feature = "protocol")]
    #[arg(long, env = "OLTENRS_CANTON_CONF")]
    pub canton_conf: Option<std::path::PathBuf>,

    /// With `--canton-conf`: the participant of the file (default: the only one).
    #[cfg(feature = "protocol")]
    #[arg(long, requires = "canton_conf")]
    pub conf_participant: Option<String>,

    /// With `--canton-conf`: reach the configured database at this `host:port` instead of the configured one (the configuration names the database as
    /// the node's container sees it, `hub-postgres:5432`; from the host it is published elsewhere).
    #[cfg(feature = "protocol")]
    #[arg(long, requires = "canton_conf", hide = true)]
    pub official_pg_addr: Option<String>,

    /// With `--canton-conf`: the certificate file of its `jwt-rs-256-crt` auth service on this host (the configuration names it as the node's container
    /// sees it, `/hub/auth/jwt.crt`). Without the option the configured path is tried; a configuration with that service and no readable certificate
    /// is an error, never an open server.
    #[cfg(feature = "protocol")]
    #[arg(long, requires = "canton_conf")]
    pub conf_auth_cert: Option<std::path::PathBuf>,

    /// With `--canton-conf`: listen on the configured `http-ledger-api` port instead of `--port`.
    #[cfg(feature = "protocol")]
    #[arg(long, requires = "canton_conf")]
    pub conf_port: bool,

    /// With `--conf-port` and `--with-grpc`: added to the configured ports (the Ledger API's and the JSON API's), so a Rust node can run beside the node of
    /// the configuration it was taken from.
    #[arg(long, default_value_t = 0)]
    #[cfg_attr(feature = "protocol", arg(requires = "canton_conf"))]
    pub conf_port_offset: u16,

    /// Require RS256 bearer tokens checked against this certificate (PEM), the `jwt-rs-256-crt` auth service without a Canton configuration
    /// (what the supervisor passes for a manifest's `auth_cert`). An unreadable certificate is an error, never an open server.
    #[arg(long, group = "jwt_auth", conflicts_with = "jwt_hmac_secret")]
    pub auth_cert: Option<std::path::PathBuf>,

    /// With `--jwt-hmac-secret`, `--jwt-hmac-secret-file`, or `--auth-cert`: the audience a token has to name in `aud` (the official LocalNet's `target-audience`, audience-based tokens such as
    /// the Wallet SDK's `self_signed` ones); without it tokens are scope-based (`daml_ledger_api`).
    #[arg(long, requires = "jwt_auth")]
    pub jwt_audience: Option<String>,

    /// Bind `aud` requirement dynamically to this participant's finalized `participantId` (`S-DX-007` dev auth).
    #[arg(long, requires = "jwt_auth", conflicts_with = "jwt_audience")]
    pub jwt_audience_self: bool,

    /// Internal path where the participant writes its finalized `participantId` after synchronizer/store setup.
    #[arg(long, hide = true)]
    pub participant_id_file: Option<std::path::PathBuf>,

    /// With `--jwt-hmac-secret` or `--auth-cert`: the longest remaining lifetime a token may have, in seconds (Canton's `max-token-life`; the sandbox this was measured
    /// on allows 300, the official LocalNet's `unsafe` auth has no limit and the Wallet SDK's self-signed tokens last an hour).
    #[arg(long, requires = "jwt_auth")]
    pub jwt_max_lifetime_seconds: Option<i64>,

    /// Enable `/v2/traffic/*` enforcement routes (disabled by default in sandbox mode to match Canton 3.7.2).
    #[arg(long)]
    pub traffic_enforcement: bool,

    /// Maximum elements returned by HTTP blocking list endpoints (`413 JSON_API_MAXIMUM_LIST_ELEMENTS_NUMBER_REACHED` when exceeded; overrides `http-list-max-elements-limit` from `--canton-conf`).
    #[arg(long)]
    pub http_list_max_elements_limit: Option<usize>,

    /// Optional path to DAR file to load at startup
    #[arg(long)]
    pub dar: Option<PathBuf>,

    /// Keep the ledger (parties, users, packages, commands) in this request-log file and rebuild it from there on start
    #[arg(long)]
    pub store: Option<PathBuf>,

    /// Keep the ledger in PostgreSQL instead (a libpq-style URL; prefer the environment variable, a command line is visible to
    /// other users of the machine)
    #[arg(long, env = "OLTENRS_PG_URL", conflicts_with = "store")]
    pub pg_url: Option<String>,

    /// Run the ledger on a static clock that starts at the epoch and moves only through the gRPC `TimeService`
    /// (`daml sandbox --static-time`). A request log replays at recorded instants, an official database carries its own
    /// record times and a synchronizer keeps its own time, so none of them goes with it.
    #[arg(long, conflicts_with_all = STATIC_TIME_CONFLICTS)]
    pub static_time: bool,

    /// The maximum deduplication duration in seconds: an offset younger than this cannot be pruned (Canton's default: 168 hours)
    #[arg(long)]
    pub max_dedup_seconds: Option<u64>,

    /// The name of the ledger inside the database (one writer per name)
    #[arg(long, default_value = "default")]
    pub ledger: String,

    /// Save a checkpoint snapshot every N logged requests (`0` disables auto-checkpointing; `OLTENRS_SNAPSHOT_EVERY`)
    #[arg(long, env = "OLTENRS_SNAPSHOT_EVERY", default_value_t = 0)]
    pub snapshot_every: u64,

    /// Put a Rust participant behind the API: register with the synchronizer whose sequencer is at this URL and let it judge every
    /// transaction (views, sequencer, mediator) before it is applied. Requires the `protocol` feature (`--dar` is optional; DARs may
    /// also be uploaded at runtime via `POST /v2/packages`).
    #[cfg(feature = "protocol")]
    #[arg(long)]
    pub sequencer: Option<String>,

    /// More synchronizers for the same participant, each `<alias>=<sequencer url>` (repeatable): one identity, a connection per
    /// synchronizer, and `submit-and-wait-for-reassignment` between them (S-NET-040). The synchronizer of `--sequencer` is `--sequencer-alias`
    /// and takes the transactions. Not with `--state-pg-url`.
    #[cfg(feature = "protocol")]
    #[arg(long = "also-sequencer", value_name = "ALIAS=URL")]
    pub also_sequencer: Vec<String>,

    /// The alias of the synchronizer of `--sequencer` when `--also-sequencer` is used
    #[cfg(feature = "protocol")]
    #[arg(long, default_value = "sync0")]
    pub sequencer_alias: String,

    /// Custom PEM CA certificate file to verify the `--sequencer` TLS server certificate (requires an `https://` sequencer URL).
    #[cfg(feature = "protocol")]
    #[arg(long, requires = "sequencer")]
    pub sequencer_ca_cert: Option<PathBuf>,

    /// Optional SNI / certificate domain override for `--sequencer` TLS verification (defaults to the `--sequencer` URL host when `--sequencer-ca-cert` is set).
    #[cfg(feature = "protocol")]
    #[arg(long, requires = "sequencer")]
    pub sequencer_tls_domain: Option<String>,

    /// The name of the participant started by `--sequencer`
    #[cfg(feature = "protocol")]
    #[arg(long, default_value = "participant")]
    pub participant_name: String,

    /// The package name of the DAR (what a contract's hash is computed with) when `--sequencer` is used;
    /// defaults to the loaded DAR's package name (`sample-contract` if unavailable).
    #[cfg(feature = "protocol")]
    #[arg(long)]
    pub package_name: Option<String>,

    /// Keep the participant started by `--sequencer` in this directory: its identity (keys), the contracts it can exercise, where it stopped
    /// reading and the topology it followed. Started again with the same directory it is the same participant and continues.
    #[cfg(feature = "protocol")]
    #[arg(long, conflicts_with = "state_pg_url")]
    pub state_dir: Option<PathBuf>,

    /// Keep the participant in PostgreSQL instead of a directory (a libpq-style URL; prefer the environment variable, a command line is visible
    /// to other users of the machine). One participant of a name runs at a time.
    #[cfg(feature = "protocol")]
    #[arg(long, env = "OLTENRS_STATE_PG_URL")]
    pub state_pg_url: Option<String>,

    /// The name of the participant's state inside the database (default: the participant's name).
    #[cfg(feature = "protocol")]
    #[arg(long)]
    pub state_name: Option<String>,

    /// Writes every transaction this API commits to this file as a scan update item, one JSON object per line
    /// (`oltenrs scan serve --history <file>` answers from it).
    #[arg(long)]
    pub scan_history: Option<PathBuf>,

    /// The synchronizer id the scan history states for its updates.
    #[arg(long, default_value = "oltenrs::synchronizer")]
    pub scan_synchronizer_id: String,

    /// Stream privacy-scoped in-process `CantonExEx` post-commit notifications to this JSONL file without external gRPC polling.
    #[arg(long)]
    pub exex_jsonl: Option<PathBuf>,

    /// Restrict `--exex-jsonl` to events visible to these stakeholder/witness parties (repeatable; omit for participant-wide visibility).
    #[arg(long = "exex-party")]
    pub exex_parties: Vec<String>,

    /// Redact all contract create arguments in `--exex-jsonl` (`ZeroPayloadMetadata` or `PartiesZeroPayload` when paired with `--exex-party`).
    #[arg(long)]
    pub exex_zero_payload: bool,

    /// With `--exex-jsonl`: replay stored/adopted ledger updates from this inclusive offset before live streaming.
    #[arg(long, requires = "exex_jsonl")]
    pub exex_from_offset: Option<u64>,

    /// Enable Zero-Payload Protocol X-Ray trace capture (`GET /_xray`; off by default for zero hot-path overhead).
    #[arg(long)]
    pub xray: bool,

    /// OTLP/HTTP collector endpoint URL for OpenTelemetry trace export (e.g. `http://127.0.0.1:4318`; unset = zero-overhead no-op).
    #[arg(long, env = "OTEL_EXPORTER_OTLP_ENDPOINT")]
    pub otel_endpoint: Option<String>,

    /// Deterministic trace sampling ratio in integer basis points (`0..=10000`, default `10000` = 100%; error spans always sampled).
    #[arg(
        long,
        env = "OLTENRS_OTEL_SAMPLE_RATIO_BPS",
        default_value_t = crate::otel::DEFAULT_SAMPLE_RATIO_BPS
    )]
    pub otel_sample_ratio_bps: u32,

    /// Maximum bounded span queue size for async OTLP batch export (default `2048`; excess spans drop without blocking).
    #[arg(
        long,
        env = "OLTENRS_OTEL_MAX_QUEUE_SIZE",
        default_value_t = crate::otel::DEFAULT_MAX_QUEUE_SIZE
    )]
    pub otel_max_queue_size: usize,

    /// Write what the Ledger API's administration changes (users with their rights and annotations, party records, identity providers, uploaded DARs) to the
    /// official tables of the database `--official-pg-url` / `--canton-conf` names, so the official participant or another Rust one started on it finds
    /// them. Without this the database is only read (U-47).
    #[arg(long, hide = true)]
    pub official_write: bool,

    /// With `--official-write`: also write the topology transaction of every party this participant starts to host into the topology store of these databases (a
    /// libpq URL each; the daemon gives those of the synchronizer's sequencer and mediator, whose topology the official participant's requests are judged by).
    /// `OLTENRS_OFFICIAL_TOPOLOGY_URLS` (one URL per line) keeps the passwords out of the command line.
    #[arg(
        long,
        hide = true,
        env = "OLTENRS_OFFICIAL_TOPOLOGY_URLS",
        hide_env_values = true,
        value_delimiter = '\n'
    )]
    pub official_topology_url: Vec<String>,

    /// How the server writes its request log: `text` (none, the default), or `plain` / `json`, the two encoders of a Canton node's log (see `canton_log`).
    #[arg(long, value_enum, default_value = "text")]
    pub log_encoder: crate::canton_log::LogEncoder,

    /// With a participant that has the identity of the database's participant (`daemon --same-identity`): host on the synchronizer joined every party of the
    /// database that its participant hosts (the parties of its namespace, `isLocal`), so their contracts can be exercised there. An internal option.
    #[arg(long, hide = true)]
    pub host_adopted_parties: bool,

    /// Also serve the gRPC Ledger API of this same service (the same ledger, parties, users and committer) on this port. With `--canton-conf` and
    /// `--conf-port` the configured `ledger-api` port is the default.
    #[arg(long)]
    pub grpc_port: Option<u16>,

    /// Also serve the participant's Admin API on this port (see `--with-admin-api`).
    #[arg(long)]
    pub admin_port: Option<u16>,

    /// Fixed bearer token protecting the participant Admin API (`--admin-port` / `--with-admin-api`; prefer `OLTENRS_ADMIN_TOKEN`).
    #[arg(long, env = "OLTENRS_ADMIN_TOKEN", hide_env_values = true)]
    pub admin_token: Option<String>,

    /// Serve the participant's Admin API on the `admin-api` port of `--canton-conf`. [CANTON-NOTE: LIMITATION] The services of
    /// `ledger-grpc-api/src/admin_api` are answered (packages, ping, connectivity, status, inspection and repair, pruning, part of the
    /// topology manager); the others answer `UNIMPLEMENTED`. The port authenticates as the configuration's `admin-api.auth-services` and
    /// `admin-token-config` say (without auth services it takes every call, as Canton does); its TLS is not read. On the Ledger API port
    /// the same Admin services need an administrator's token when an auth service is on.
    #[arg(long)]
    #[cfg_attr(feature = "protocol", arg(requires = "canton_conf"))]
    pub with_admin_api: bool,

    /// Serve the gRPC Ledger API on the `ledger-api` port of `--canton-conf` (see `--grpc-port`).
    #[arg(long)]
    #[cfg_attr(feature = "protocol", arg(requires = "canton_conf"))]
    pub with_grpc: bool,

    /// What serves the gRPC Ledger API for the service when `--grpc-port` or `--with-grpc` is given: set by the program that links the gRPC server
    /// (`oltenrs`), not an option.
    #[arg(skip)]
    pub grpc_server: Option<GrpcServer>,

    /// What serves the Admin API (`--admin-port` / `--with-admin-api`), with the authentication of the configuration's `admin-api`.
    #[arg(skip)]
    pub admin_server: Option<AdminServer>,

    /// Optional CLI banner sink so binaries emit user-facing startup lines without `diag_println!` gating or raw library `println!`.
    #[arg(skip)]
    pub on_banner: Option<BannerSink>,

    /// Optional warning sink so binaries surface non-fatal startup warnings even when diagnostic logs are quiet (`4.8`).
    #[arg(skip)]
    pub on_warning: Option<BannerSink>,

    /// Optional binary brand/version label displayed in the startup banner (wired by `oltenrs`).
    #[arg(skip)]
    pub runtime_label: Option<String>,
}

/// Sink for user-facing CLI startup banner lines (wired by binary entrypoints).
#[derive(Clone)]
pub struct BannerSink(pub Arc<dyn Fn(&str) + Send + Sync>);

impl std::fmt::Debug for BannerSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BannerSink")
    }
}

fn emit_banner(sink: &Option<BannerSink>, line: impl std::fmt::Display) {
    let text = line.to_string();
    if let Some(sink) = sink {
        (sink.0)(&text);
    } else {
        crate::diag::diag_println!("{text}");
    }
}

#[cfg(feature = "protocol")]
fn emit_warning(sink: &Option<BannerSink>, line: impl std::fmt::Display) {
    let text = line.to_string();
    if let Some(sink) = sink {
        (sink.0)(&text);
    } else {
        crate::diag::diag_eprintln!("{text}");
    }
}

/// Starts the Admin API for a service on `host:port` in the background, with the port's authentication (see [`ServeArgs::admin_server`]).
#[derive(Clone)]
pub struct AdminServer(
    pub  Arc<
        dyn Fn(
                Arc<ExecutionService>,
                &str,
                u16,
                Option<crate::admin_api_auth::AdminApiAuth>,
            ) -> Result<(), String>
            + Send
            + Sync,
    >,
);

impl std::fmt::Debug for AdminServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdminServer")
    }
}

/// Starts the gRPC Ledger API for a service on `host:port` in the background (see [`ServeArgs::grpc_server`]).
#[derive(Clone)]
pub struct GrpcServer(
    pub Arc<dyn Fn(Arc<ExecutionService>, &str, u16) -> Result<(), String> + Send + Sync>,
);

impl std::fmt::Debug for GrpcServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GrpcServer")
    }
}

/// Serves the JSON API (and the Ledger API v2 over HTTP) until the process is stopped.
pub fn serve(args: ServeArgs) -> Result<(), String> {
    if args.static_time {
        crate::clock::use_static_time();
    }
    #[cfg(feature = "protocol")]
    let conf = match &args.canton_conf {
        Some(path) => Some(crate::canton_conf::read(
            path,
            args.conf_participant.as_deref(),
            args.official_pg_addr.as_deref(),
            args.conf_auth_cert.as_deref(),
        )?),
        None => None,
    };
    #[cfg(feature = "protocol")]
    let port = match (&conf, args.conf_port) {
        (Some(c), true) => {
            c.http_port.ok_or(
                "--conf-port: the participant of the configuration has no http-ledger-api port",
            )? + args.conf_port_offset
        }
        _ => args.port,
    };
    #[cfg(not(feature = "protocol"))]
    let port = args.port;
    let pending_hmac_file_secret = if let Some(ref key_path) = args.jwt_hmac_secret_file {
        if args.jwt_audience_self && !crate::auth::is_loopback_host(&args.host) {
            return Err(format!(
                "refusing dev HS256 JWT authentication on non-loopback host '{}'",
                args.host
            ));
        }
        let raw = std::fs::read_to_string(key_path).map_err(|e| {
            format!(
                "cannot read --jwt-hmac-secret-file {}: {e}",
                key_path.display()
            )
        })?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            return Err(format!(
                "empty secret in --jwt-hmac-secret-file {}",
                key_path.display()
            ));
        }
        Some(trimmed)
    } else {
        None
    };
    #[cfg(feature = "protocol")]
    let sequencer_transport = match &args.sequencer {
        Some(url) => {
            if !args.also_sequencer.is_empty()
                && (args.sequencer_ca_cert.is_some() || args.sequencer_tls_domain.is_some())
            {
                return Err(
                    "--sequencer-ca-cert and --sequencer-tls-domain are not yet supported with --also-sequencer"
                        .to_string(),
                );
            }
            Some(build_sequencer_transport_config(
                url,
                args.sequencer_ca_cert.as_deref(),
                args.sequencer_tls_domain.as_deref(),
            )?)
        }
        None => {
            if args.sequencer_ca_cert.is_some() || args.sequencer_tls_domain.is_some() {
                return Err(
                    "--sequencer-ca-cert and --sequencer-tls-domain require --sequencer <url>"
                        .to_string(),
                );
            }
            None
        }
    };
    let admin_token = match args.admin_token.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err("--admin-token must not be empty".to_string());
            }
            Some(trimmed.to_string())
        }
        None => None,
    };
    #[cfg(feature = "protocol")]
    let early_admin_port_enabled = args.admin_port.is_some()
        || (args.with_admin_api && conf.as_ref().is_some_and(|c| c.admin_port.is_some()));
    #[cfg(not(feature = "protocol"))]
    let early_admin_port_enabled = args.admin_port.is_some();
    if early_admin_port_enabled {
        #[cfg(feature = "protocol")]
        let conf_has_admin_auth = conf.as_ref().is_some_and(|c| c.admin_auth.is_some());
        #[cfg(not(feature = "protocol"))]
        let conf_has_admin_auth = false;
        let has_cli_admin_auth = args.jwt_hmac_secret.is_some()
            || pending_hmac_file_secret.is_some()
            || args.auth_cert.is_some()
            || admin_token.is_some();
        validate_admin_bind_policy(&args.host, conf_has_admin_auth || has_cli_admin_auth)?;
    }
    let addr = format!("{}:{port}", args.host);
    let listener = TcpListener::bind(&addr).map_err(|e| format!("cannot listen on {addr}: {e}"))?;

    let runtime_label = args
        .runtime_label
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("oltenrs");
    emit_banner(
        &args.on_banner,
        "============================================================",
    );
    emit_banner(
        &args.on_banner,
        format_args!(" Daml Ledger API & JSON API Server ({runtime_label} · Canton v3.7.2)"),
    );
    emit_banner(
        &args.on_banner,
        format_args!(" Listening on: http://{}", addr),
    );
    emit_banner(
        &args.on_banner,
        "------------------------------------------------------------",
    );
    emit_banner(&args.on_banner, " Supported Endpoints:");
    emit_banner(&args.on_banner, "   GET  /livez, /readyz");
    emit_banner(&args.on_banner, "   GET  /v1/version");
    emit_banner(&args.on_banner, "   GET  /v1/packages");
    emit_banner(&args.on_banner, "   POST /v1/create");
    emit_banner(&args.on_banner, "   POST /v1/exercise");
    emit_banner(&args.on_banner, "   GET  /v1/contracts");
    emit_banner(&args.on_banner, "   POST /v1/query");
    emit_banner(&args.on_banner, "   POST /v1/command/submit-and-wait");
    emit_banner(
        &args.on_banner,
        "============================================================",
    );

    let service = Arc::new(ExecutionService::try_new()?);
    let recorder = args.scan_history.as_ref().map(|path| {
        Arc::new(crate::history::UpdateRecorder::new(
            path,
            &args.scan_synchronizer_id,
            0,
        ))
    });
    if let Some(recorder) = &recorder {
        service.set_update_recorder(Arc::clone(recorder));
    }
    if let Some(secs) = args.max_dedup_seconds {
        service.set_max_dedup(std::time::Duration::from_secs(secs));
    }
    if args.snapshot_every > 0 {
        service.set_snapshot_every(args.snapshot_every);
    }
    if args.xray {
        service.observability.set_wiretap_active(true);
    }
    let otel_cfg = crate::otel::OtelConfig {
        otel_endpoint: args.otel_endpoint.clone(),
        sample_ratio_bps: args.otel_sample_ratio_bps,
        max_queue_size: args.otel_max_queue_size,
        ..crate::otel::OtelConfig::default()
    };
    service
        .observability
        .configure_otel(otel_cfg)
        .map_err(|e| format!("Invalid OpenTelemetry configuration: {e}"))?;
    if let Some(ref endpoint) = args.otel_endpoint {
        emit_banner(
            &args.on_banner,
            format_args!(
                " OTLP/HTTP tracing: on ({endpoint}, sample={}bps, queue={})",
                args.otel_sample_ratio_bps, args.otel_max_queue_size
            ),
        );
    }
    #[cfg(feature = "protocol")]
    let official_target = match (&args.official_pg_url, &conf) {
        (Some(url), _) => Some(
            canton_participant::pgconn::PgTarget::from_url_or_jdbc(url, None, None, None)
                .map_err(|e| format!("Cannot read --official-pg-url: {e}"))?,
        ),
        (None, Some(c)) => c.database.clone(),
        (None, None) => None,
    };
    #[cfg(feature = "protocol")]
    let mut official_write_targets: Option<(
        canton_participant::pgconn::PgTarget,
        Vec<canton_participant::pgconn::PgTarget>,
    )> = None;
    #[cfg(feature = "protocol")]
    let official_adopted = match official_target {
        Some(target) => {
            let populated = crate::official::has_official_database(&target)?;
            let adopted = if populated {
                Some(crate::official::adopt_official_database(&service, &target)?)
            } else if args.official_write {
                if !crate::official::has_official_schema(&target)? {
                    return Err(
                        "The official database has no Canton participant schema (lapi_parameters missing): run oltenrs db migrate --role participant first"
                            .into(),
                    );
                }
                None
            } else if args.official_pg_url.is_some() {
                // Keep read-only `--official-pg-url` failing loudly when `lapi_parameters` is unpopulated.
                Some(crate::official::adopt_official_database(&service, &target)?)
            } else {
                None
            };
            if args.official_write {
                let peers = args
                    .official_topology_url
                    .iter()
                    .map(|u| {
                        canton_participant::pgconn::PgTarget::from_url_or_jdbc(u, None, None, None)
                            .map_err(|e| format!("Cannot read --official-topology-url: {e}"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                official_write_targets = Some((target, peers));
            }
            adopted
        }
        None if args.official_write => return Err(
            "--official-write needs the database to write to: --official-pg-url or --canton-conf"
                .into(),
        ),
        None => None,
    };

    #[cfg(feature = "protocol")]
    let conf_has_auth = conf.as_ref().is_some_and(|c| c.auth.is_some());
    #[cfg(not(feature = "protocol"))]
    let conf_has_auth = false;
    validate_auth_flag_conflicts(
        conf_has_auth,
        args.jwt_hmac_secret.is_some(),
        args.jwt_hmac_secret_file.is_some() || pending_hmac_file_secret.is_some(),
        args.auth_cert.is_some(),
    )?;

    #[cfg(feature = "protocol")]
    if let Some(ref c) = conf {
        if c.traffic_enforcement {
            service.set_traffic_enforcement(true);
        }
        if let Some(limit) = c.http_list_max_elements_limit {
            service.set_http_list_max_elements_limit(Some(limit));
        }
        if let Some(wait_ms) = c.http_list_wait_time_ms {
            service.set_http_list_wait_time_ms(Some(wait_ms));
        }
        if let Some(auth) = c.auth.clone() {
            service.set_auth(auth);
            emit_banner(
                &args.on_banner,
                format_args!(" JWT authentication: on ({})", c.auth_services.join(", ")),
            );
        }
    }
    if args.traffic_enforcement {
        service.set_traffic_enforcement(true);
    }
    if let Some(limit) = args.http_list_max_elements_limit {
        service.set_http_list_max_elements_limit(Some(limit));
    }

    let mut deferred_self_auth: Option<(crate::AuthConfig, &'static str)> = None;
    let mut cli_jwt_auth: Option<crate::AuthConfig> = None;
    if let Some(secret) = &args.jwt_hmac_secret {
        let mut config = crate::AuthConfig::hmac(secret);
        if let Some(seconds) = args.jwt_max_lifetime_seconds {
            config.max_lifetime_secs = seconds;
        }
        if args.jwt_audience_self {
            deferred_self_auth = Some((config, " JWT authentication: on (HMAC-SHA256)"));
        } else {
            let final_cfg = match &args.jwt_audience {
                Some(audience) => config.with_audience(audience),
                None => config,
            };
            cli_jwt_auth = Some(final_cfg.clone());
            service.set_auth(final_cfg);
            emit_banner(&args.on_banner, " JWT authentication: on (HMAC-SHA256)");
        }
    }
    if let Some(cert) = &args.auth_cert {
        let pem = std::fs::read_to_string(cert)
            .map_err(|e| format!("cannot read --auth-cert {}: {e}", cert.display()))?;
        let mut config = crate::AuthConfig::rs256_certificate(&pem)?;
        if let Some(seconds) = args.jwt_max_lifetime_seconds {
            config.max_lifetime_secs = seconds;
        }
        if args.jwt_audience_self {
            deferred_self_auth = Some((config, " JWT authentication: on (jwt-rs-256-crt)"));
        } else {
            let final_cfg = match &args.jwt_audience {
                Some(audience) => config.with_audience(audience),
                None => config,
            };
            cli_jwt_auth = Some(final_cfg.clone());
            service.set_auth(final_cfg);
            emit_banner(&args.on_banner, " JWT authentication: on (jwt-rs-256-crt)");
        }
    }

    #[cfg(feature = "protocol")]
    let mut loaded_dar_package_name: Option<String> = None;
    if let Some(ref dar_path) = args.dar {
        match service.load_dar(dar_path) {
            Ok(info) => {
                #[cfg(feature = "protocol")]
                {
                    loaded_dar_package_name = info.package_name.clone();
                }
                emit_banner(
                    &args.on_banner,
                    format_args!(
                        " Loaded DAR: {} (main package: {})",
                        dar_path.display(),
                        info.main_package_id
                    ),
                );
                if let Some(ref name) = info.package_name {
                    emit_banner(
                        &args.on_banner,
                        format_args!(
                            " Package: {} (v{})",
                            name,
                            info.package_version.as_deref().unwrap_or("unknown")
                        ),
                    );
                }
                emit_banner(
                    &args.on_banner,
                    format_args!(" Total packages in DAR: {}", info.dalfs.len()),
                );
            }
            Err(e) => {
                return Err(format!(
                    "Failed to load DAR from {}: {}",
                    dar_path.display(),
                    e
                ));
            }
        }
    }

    #[cfg(feature = "protocol")]
    if let Some(url) = &args.sequencer {
        let effective_package_name = args
            .package_name
            .clone()
            .or(loaded_dar_package_name)
            .unwrap_or_else(|| "sample-contract".to_string());
        // [CANTON-NOTE: SEMANTICS] `--dar` is optional when joining a synchronizer (M-001): a participant
        // without a boot DAR starts with an empty package store and accepts later DAR uploads via `/v2/packages`.
        let dar_path = args.dar.as_deref();
        let store: Option<Arc<dyn canton_participant::state_store::StateStore>> =
            if let Some(dir) = &args.state_dir {
                Some(
                    canton_participant::state_store::FileStore::new(dir)
                        .map_err(|e| format!("Cannot open the state directory: {e}"))?,
                )
            } else if let Some(pg) = &args.state_pg_url {
                let name = args.state_name.as_deref().unwrap_or(&args.participant_name);
                Some(
                    canton_participant::state_store::PgStore::connect(pg, name).map_err(|e| {
                        format!("Cannot open the participant's state in PostgreSQL: {e}")
                    })?,
                )
            } else {
                None
            };
        if let Some(store) = &store {
            emit_banner(
                &args.on_banner,
                format_args!(" State: {}", store.describe()),
            );
        }
        let committer = if args.also_sequencer.is_empty() {
            let node = canton_participant::node::Node::connect_with_opt_dar_and_transport(
                url,
                &args.participant_name,
                dar_path,
                store,
                sequencer_transport,
            )
            .map_err(|e| format!("Cannot join the synchronizer at {url}: {e}"))?;
            emit_banner(
                &args.on_banner,
                format_args!(
                    " Participant: {} on the synchronizer at {url}",
                    node.identity.member()
                ),
            );
            let committer = crate::protocol::NodeCommitter::new_paused(
                node,
                &effective_package_name,
                std::time::Duration::from_secs(30),
            )
            .with_tracking_timeout(COMMAND_TRACKING_TIMEOUT);
            // an alias given with a single `--sequencer` names that synchronizer (the default stays unnamed)
            Arc::new(if args.sequencer_alias == "sync0" {
                committer
            } else {
                committer.with_alias(&args.sequencer_alias)
            })
        } else {
            // the nodes keep their state themselves: under the directory (`sync-<i>`, and the shared identity), or in PostgreSQL under
            // the state names `<name>` (identity) and `<name>-sync-<i>`
            drop(store);
            let mut aliases = vec![args.sequencer_alias.clone()];
            let mut urls = vec![url.as_str()];
            for entry in &args.also_sequencer {
                let (alias, other) = entry
                    .split_once('=')
                    .ok_or_else(|| format!("--also-sequencer takes <alias>=<url>, not {entry}"))?;
                aliases.push(alias.to_string());
                urls.push(other);
            }
            let multi = if let Some(pg) = &args.state_pg_url {
                let name = args.state_name.as_deref().unwrap_or(&args.participant_name);
                let open = |state_name: &str| {
                    canton_participant::state_store::PgStore::connect(pg, state_name)
                        .map(|s| s as Arc<dyn canton_participant::state_store::StateStore>)
                        .map_err(|e| {
                            format!("Cannot open the participant's state {state_name:?} in PostgreSQL: {e}")
                        })
                };
                canton_participant::multi_node::MultiNode::connect_with_opt_dar(
                    &urls,
                    &args.participant_name,
                    dar_path,
                    Some(open(name)?),
                    |i| open(&format!("{name}-sync-{i}")).map(Some),
                )
            } else {
                canton_participant::multi_node::MultiNode::connect_in_opt_dar(
                    &urls,
                    &args.participant_name,
                    dar_path,
                    args.state_dir.as_deref(),
                )
            }
            .map_err(|e| format!("Cannot join the synchronizers {urls:?}: {e}"))?;
            emit_banner(
                &args.on_banner,
                format_args!(
                    " Participant: {} on {} synchronizers {aliases:?}",
                    multi.nodes[0].identity.member(),
                    multi.nodes.len()
                ),
            );
            Arc::new(
                crate::protocol::NodeCommitter::new_multi_paused(
                    aliases.into_iter().zip(multi.nodes).collect(),
                    &effective_package_name,
                    std::time::Duration::from_secs(30),
                )
                .with_tracking_timeout(COMMAND_TRACKING_TIMEOUT),
            )
        };
        // the updates and completions of this service are on the synchronizer it joined
        if let Some((_, id)) = crate::service::ProtocolCommitter::synchronizers(&*committer).first()
        {
            service.v2_state().set_synchronizer(id);
        }
        if !service
            .v2_state()
            .official_parties
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            if let Some(uid) = crate::service::ProtocolCommitter::participant_id(&*committer) {
                service.v2_state().set_participant_id(&uid);
            }
        }
        if args.host_adopted_parties {
            let state = service.v2_state();
            let own = state.participant_id();
            let namespace = own
                .split_once("::")
                .map(|(_, n)| n.to_string())
                .unwrap_or_default();
            let remote = state
                .remote_parties
                .lock()
                .map(|r| r.clone())
                .unwrap_or_default();
            let parties = state.parties.lock().map(|p| p.clone()).unwrap_or_default();
            let (mut hosted, mut failed) = (0, 0);
            for party in parties {
                let Some((hint, ns)) = party.split_once("::") else {
                    continue;
                };
                if party == own || remote.contains(&party) || ns != namespace {
                    continue;
                }
                match crate::service::ProtocolCommitter::allocate_party(&*committer, hint) {
                    Some(Ok(id)) if id == party => hosted += 1,
                    other => {
                        failed += 1;
                        emit_warning(
                            &args.on_warning,
                            format_args!(" Cannot host {party} on the synchronizer: {other:?}"),
                        );
                    }
                }
            }
            emit_banner(
                &args.on_banner,
                format_args!(
                    " Hosted {hosted} party(ies) of the database on the synchronizer ({failed} failed)"
                ),
            );
        }
        // Restore uploaded DARs and administration state FIRST so dynamically uploaded templates
        // are known to `Node` before hydrating persisted contracts.
        let (dars, admin) = committer
            .restore_admin_in(&service)
            .map_err(|e| format!("Cannot restore the participant's administration state: {e}"))?;
        if dars > 0 || admin {
            emit_banner(
                &args.on_banner,
                format_args!(" Restored {dars} uploaded DAR(s) and the administration state from the participant's state"),
            );
        }
        let pre_hydrate_ledger_end = service
            .v2_state()
            .ledger_end
            .load(std::sync::atomic::Ordering::SeqCst);
        // the contracts the participant kept are in this API's ACS from the first call
        match committer.show_known_contracts_in(&service) {
            Ok(0) => {}
            Ok(n) => emit_banner(
                &args.on_banner,
                format_args!(" Restored {n} contract(s) from the participant's state directory"),
            ),
            Err(e) => return Err(format!("Cannot restore the participant's contracts: {e}")),
        }
        // what the official database holds can be exercised on this participant's synchronizer: its packages are vetted there, its contracts held
        if let Some(adopted) = &official_adopted {
            let (vetted, held, problems) =
                committer.adopt_official(&adopted.dars, &adopted.instances);
            emit_banner(
                &args.on_banner,
                format_args!(
                    " Official database: {vetted} DARs vetted on the synchronizer, {held} contracts the participant can exercise, {} problems",
                    problems.len()
                ),
            );
            for p in problems.iter().take(3) {
                emit_warning(&args.on_warning, format_args!(" Official database: {p}"));
            }
        }
        service
            .v2_state()
            .ledger_end
            .store(pre_hydrate_ledger_end, std::sync::atomic::Ordering::SeqCst);
        // and the updates it committed before are in the update stream, the offsets going on where they stopped
        let kept = committer.keep_updates_in(&service);
        if kept > 0 {
            emit_banner(
                &args.on_banner,
                format_args!(" Restored {kept} update(s) from the participant's state directory"),
            );
        }
        // what other participants get approved for this participant's parties is shown AFTER journals and ledger_end are restored
        committer
            .show_remote_transactions_in(Arc::clone(&service))
            .map_err(|e| format!("Cannot replay unshown participant transactions: {e}"))?;
        // [CANTON-NOTE: INVARIANT] Start background sequencer reader(s) only AFTER admin/contracts/updates
        // hydration and `on_remote`/`on_late` handler installation so offline catch-up never races with
        // startup restore (`RT-059` / `ADV-18`).
        committer.start_readers();
        if let Some(recorder) = &recorder {
            committer.record_salts_in(Arc::clone(recorder));
        }
        let official_synchronizer = match official_write_targets.take() {
            Some((target, peers)) => {
                crate::official::enable_official_writes(&service, &target, &peers)?
            }
            None => None,
        };
        service.set_committer(committer);
        // with `--official-write` the API names the synchronizer of the official database (see `enable_official_writes`), after the committer's own
        if let Some(id) = &official_synchronizer {
            service.v2_state().set_synchronizer(id);
        }
    }
    #[cfg(feature = "protocol")]
    if let Some((target, peers)) = official_write_targets.take() {
        if let Some(id) = crate::official::enable_official_writes(&service, &target, &peers)? {
            service.v2_state().set_synchronizer(&id);
        }
    }

    let store: Option<(String, Box<dyn crate::store::RequestLog>)> = if let Some(path) = &args.store
    {
        let log = crate::store::FileLog::open(path)
            .map_err(|e| format!("Cannot open the store {}: {e}", path.display()))?;
        Some((path.display().to_string(), Box::new(log)))
    } else if let Some(url) = &args.pg_url {
        let log = crate::store_pg::PgLog::connect(url, &args.ledger)
            .map_err(|e| format!("Cannot open the PostgreSQL ledger {:?}: {e}", args.ledger))?;
        Some((
            format!("postgresql ledger {:?}", args.ledger),
            Box::new(log),
        ))
    } else {
        None
    };
    if let Some((name, log)) = store {
        match service.attach_store(log) {
            Ok(report) => emit_banner(
                &args.on_banner,
                format_args!(
                    " Store: {name} ({} requests replayed in {:.2} s)",
                    report.replayed,
                    report.micros as f64 / 1e6
                ),
            ),
            Err(e) => {
                return Err(format!("Cannot start from the store {name}: {e}"));
            }
        }
    }
    let final_participant_id = service.v2_state().participant_id();
    if let Some(ref pid_file) = args.participant_id_file {
        write_participant_id_file(pid_file, &final_participant_id)?;
    }
    if let Some(secret) = pending_hmac_file_secret {
        let mut config = crate::AuthConfig::hmac(&secret);
        config.max_lifetime_secs = args
            .jwt_max_lifetime_seconds
            .unwrap_or(if args.jwt_audience_self { 86_400 } else { 300 });
        let final_cfg = if args.jwt_audience_self {
            config.with_audience(&final_participant_id)
        } else if let Some(ref audience) = args.jwt_audience {
            config.with_audience(audience)
        } else {
            config
        };
        cli_jwt_auth = Some(final_cfg.clone());
        service.set_auth(final_cfg);
        let msg = if args.jwt_audience_self {
            " JWT authentication: on (dev HS256, loopback-only)"
        } else {
            " JWT authentication: on (HMAC-SHA256 file)"
        };
        emit_banner(&args.on_banner, msg);
    } else if let Some((cfg, msg)) = deferred_self_auth {
        let final_cfg = cfg.with_audience(&final_participant_id);
        cli_jwt_auth = Some(final_cfg.clone());
        service.set_auth(final_cfg);
        emit_banner(&args.on_banner, msg);
    }

    if let Some(exex_path) = &args.exex_jsonl {
        let scope = match (args.exex_zero_payload, args.exex_parties.is_empty()) {
            (true, false) => crate::exex::ExExPartyScope::PartiesZeroPayload(
                args.exex_parties.iter().cloned().collect(),
            ),
            (true, true) => crate::exex::ExExPartyScope::ZeroPayloadMetadata,
            (false, false) => {
                crate::exex::ExExPartyScope::Parties(args.exex_parties.iter().cloned().collect())
            }
            (false, true) => crate::exex::ExExPartyScope::AllParticipantVisible,
        };
        let state = service.v2_state();
        service.exex().register_jsonl_file_sink_with_backfill(
            "cli-jsonl-exex",
            scope,
            exex_path,
            1024,
            args.exex_from_offset,
            state,
        )?;
    }

    // the gRPC Ledger API of the same service, beside the HTTP one
    #[cfg(feature = "protocol")]
    let grpc_port = args.grpc_port.or_else(|| {
        conf.as_ref()
            .filter(|_| args.with_grpc)
            .and_then(|c| c.ledger_port)
            .map(|p| p + args.conf_port_offset)
    });
    #[cfg(not(feature = "protocol"))]
    let grpc_port = args.grpc_port;
    if let Some(grpc_port) = grpc_port {
        let server = args
            .grpc_server
            .as_ref()
            .ok_or("this program has no gRPC Ledger API server to start (--grpc-port)")?;
        (server.0)(Arc::clone(&service), &args.host, grpc_port)?;
        emit_banner(
            &args.on_banner,
            format_args!(" Ledger API v2 gRPC on {}:{grpc_port}", args.host),
        );
    } else if args.with_grpc {
        return Err(
            "--with-grpc: the participant of the configuration has no ledger-api port".into(),
        );
    }

    // the Admin API: the same dynamic service answers the one method of it that this program has (the Ledger API methods answer there as well)
    #[cfg(feature = "protocol")]
    let admin_port = args.admin_port.or_else(|| {
        conf.as_ref()
            .filter(|_| args.with_admin_api)
            .and_then(|c| c.admin_port)
            .map(|p| p + args.conf_port_offset)
    });
    #[cfg(not(feature = "protocol"))]
    let admin_port = args.admin_port;
    if let Some(admin_port) = admin_port {
        let server = args
            .admin_server
            .as_ref()
            .ok_or("this program has no gRPC server to start the Admin API with (--admin-port)")?;
        #[cfg(feature = "protocol")]
        let conf_admin_auth = conf.as_ref().and_then(|c| c.admin_auth.clone());
        #[cfg(not(feature = "protocol"))]
        let conf_admin_auth = None;
        let admin_auth =
            resolve_cli_admin_auth(conf_admin_auth, cli_jwt_auth, admin_token.as_deref())?;
        validate_admin_bind_policy(&args.host, admin_auth.is_some())?;
        (server.0)(Arc::clone(&service), &args.host, admin_port, admin_auth)?;
        emit_banner(
            &args.on_banner,
            format_args!(
                " Admin API (GetId, PackageService, PingService) on {}:{admin_port}",
                args.host
            ),
        );
    } else if args.with_admin_api {
        return Err(
            "--with-admin-api: the participant of the configuration has no admin-api port".into(),
        );
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    stop_on_signals(&shutdown)?;

    #[cfg(feature = "protocol")]
    let node = args.participant_name.clone();
    #[cfg(not(feature = "protocol"))]
    let node = "participant".to_string();
    crate::http::set_request_log(args.log_encoder, format!("participant={node}"));
    let served = run_server(Arc::clone(&service), listener, shutdown).map_err(|e| e.to_string());
    let _ = service.observability.shutdown_otel();
    served
}

/// Enforces fail-closed Admin API bind policy (`RT-058` / `ADV-10`).
///
/// [CANTON-NOTE: DEFENSIVE] Exposing `--admin-port` on a non-loopback interface (`0.0.0.0`, `::`,
/// or any non-loopback IP/hostname) without Admin API authentication leaves privileged services
/// (`VaultService`, `PackageService`, `ParticipantRepairService`, `TopologyManagerWriteService`)
/// reachable without credentials. Loopback binds (`127.0.0.1`, `::1`, `localhost`) remain allowed
/// without auth for local development ergonomics.
pub fn validate_admin_bind_policy(host: &str, has_admin_auth: bool) -> Result<(), String> {
    if !has_admin_auth && !crate::auth::is_loopback_host(host) {
        return Err(format!(
            "refusing to expose unauthenticated Admin API (--admin-port) on non-loopback host '{host}': configure admin authentication (--admin-token, CLI JWT auth, or --canton-conf admin-api.auth-services) or bind to loopback (127.0.0.1 / ::1 / localhost)"
        ));
    }
    Ok(())
}

/// Resolves effective [`crate::admin_api_auth::AdminApiAuth`] from `--canton-conf` and CLI auth flags (`RT-058`).
///
/// [CANTON-NOTE: SEMANTICS] `--canton-conf` `admin-api` auth configuration takes precedence when
/// present (with conflict rejection if `--admin-token` is also supplied). Otherwise, CLI JWT auth
/// (`--jwt-hmac-secret`, `--jwt-hmac-secret-file`, `--auth-cert`) and/or `--admin-token` are
/// propagated into `AdminApiAuth` so the Admin API port never silently stays unauthenticated when
/// CLI authentication is configured.
pub fn resolve_cli_admin_auth(
    conf_admin_auth: Option<crate::admin_api_auth::AdminApiAuth>,
    cli_jwt_auth: Option<crate::AuthConfig>,
    admin_token: Option<&str>,
) -> Result<Option<crate::admin_api_auth::AdminApiAuth>, String> {
    let trimmed_token = match admin_token {
        Some(raw) => {
            let t = raw.trim();
            if t.is_empty() {
                return Err("--admin-token must not be empty".to_string());
            }
            Some(t.to_string())
        }
        None => None,
    };
    if let Some(conf_auth) = conf_admin_auth {
        if trimmed_token.is_some() {
            return Err(
                "conflicting Admin API authentication: --canton-conf already configures admin-api auth; refusing to combine with --admin-token"
                    .to_string(),
            );
        }
        return Ok(Some(conf_auth));
    }
    if cli_jwt_auth.is_none() && trimmed_token.is_none() {
        return Ok(None);
    }
    let services = cli_jwt_auth
        .into_iter()
        .map(|verifier| crate::admin_api_auth::AdminAuthService {
            verifier,
            privileged: true,
        })
        .collect();
    Ok(Some(crate::admin_api_auth::AdminApiAuth {
        services,
        fixed_admin_token: trimmed_token,
        admin_claim: true,
    }))
}

/// Reads a UTF-8 regular file with symlink/special-file rejection and a strict byte cap (`RT-057` / `TLS-01`).
///
/// [CANTON-NOTE: DEFENSIVE] Rejects symlinks, FIFOs, device nodes, and directories via
/// `symlink_metadata` + post-open `File::metadata`, and caps reads with `Read::take(max_bytes + 1)`
/// so oversized or special files cannot trigger OOM or startup hangs.
pub fn read_bounded_regular_file(
    path: &std::path::Path,
    flag_name: &str,
    max_bytes: u64,
) -> Result<String, String> {
    use std::io::Read as _;

    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot read {flag_name} {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing {flag_name} {}: symlinks are not allowed",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "refusing {flag_name} {}: must be a regular file",
            path.display()
        ));
    }
    let file = std::fs::File::open(path)
        .map_err(|e| format!("cannot read {flag_name} {}: {e}", path.display()))?;
    let open_meta = file
        .metadata()
        .map_err(|e| format!("cannot read {flag_name} {}: {e}", path.display()))?;
    if !open_meta.file_type().is_file() {
        return Err(format!(
            "refusing {flag_name} {}: must be a regular file",
            path.display()
        ));
    }
    if open_meta.len() > max_bytes {
        return Err(format!(
            "refusing {flag_name} {}: file size {} exceeds maximum allowed size of {max_bytes} bytes",
            path.display(),
            open_meta.len()
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {flag_name} {}: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "refusing {flag_name} {}: file exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| {
        format!(
            "cannot read {flag_name} {}: invalid UTF-8: {e}",
            path.display()
        )
    })
}

/// Rejects conflicting JWT authentication configurations (`RT-019`).
///
/// [CANTON-NOTE: DEFENSIVE] When `--canton-conf` already configures `auth-services` (e.g., RS256 /
/// JWKS), CLI HMAC or certificate flags (`--jwt-hmac-secret`, `--jwt-hmac-secret-file`,
/// `--auth-cert`, or `--dev-auth`) MUST fail closed instead of silently overwriting or downgrading
/// the configured verifier. Likewise, combining `--auth-cert` with HMAC flags is rejected.
pub fn validate_auth_flag_conflicts(
    conf_has_auth: bool,
    has_jwt_hmac_secret: bool,
    has_jwt_hmac_secret_file: bool,
    has_auth_cert: bool,
) -> Result<(), String> {
    if conf_has_auth && (has_jwt_hmac_secret || has_jwt_hmac_secret_file || has_auth_cert) {
        return Err(
            "conflicting JWT authentication configuration: --canton-conf already configures auth-services; refusing to overwrite or downgrade it with CLI auth flags (--jwt-hmac-secret / --jwt-hmac-secret-file / --auth-cert / --dev-auth)"
                .to_string(),
        );
    }
    if has_auth_cert && (has_jwt_hmac_secret || has_jwt_hmac_secret_file) {
        return Err(
            "conflicting JWT authentication configuration: --auth-cert (RS256) cannot be combined with HMAC flags (--jwt-hmac-secret / --jwt-hmac-secret-file)"
                .to_string(),
        );
    }
    Ok(())
}

/// Sets `shutdown` on SIGTERM or SIGINT: the server stops accepting and lets the requests in flight finish (see `run_server`).
///
/// [CANTON-NOTE: SEMANTICS] A Canton node shuts down on these signals and drains within `ProcessingTimeouts.shutdownProcessing` (internal
/// review A-14). A second signal while the first is being handled ends the process at once, so an operator can still force it.
fn stop_on_signals(shutdown: &Arc<AtomicBool>) -> Result<(), String> {
    use signal_hook::consts::{SIGINT, SIGTERM};
    for signal in [SIGTERM, SIGINT] {
        // registered first: a second signal arrives with `shutdown` already set and exits with the signal's conventional status
        signal_hook::flag::register_conditional_shutdown(
            signal,
            128 + signal,
            Arc::clone(shutdown),
        )
        .map_err(|e| format!("cannot install the handler of signal {signal}: {e}"))?;
        signal_hook::flag::register(signal, Arc::clone(shutdown))
            .map_err(|e| format!("cannot install the handler of signal {signal}: {e}"))?;
    }
    Ok(())
}

fn write_participant_id_file(path: &std::path::Path, participant_id: &str) -> Result<(), String> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create parent dir for {}: {e}", path.display()))?;
    }
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("participant-id");
    let tmp = path.with_file_name(format!(".{fname}.tmp.{}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("cannot open {}: {e}", tmp.display()))?;
    file.write_all(format!("{participant_id}\n").as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("cannot install {}: {e}", path.display())
    })
}

/// Derives the scheme and host component from an `http://` or `https://` sequencer URL.
#[cfg(feature = "protocol")]
fn extract_url_host(url: &str) -> Result<(&str, String), String> {
    let (scheme, rest) = url.split_once("://").ok_or_else(|| {
        format!("invalid --sequencer URL '{url}': must include an http:// or https:// scheme")
    })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        let Some((ipv6, _)) = bracketed.split_once(']') else {
            return Err(format!(
                "invalid --sequencer URL '{url}': unterminated IPv6 host bracket"
            ));
        };
        ipv6
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let host = host.trim();
    if host.is_empty() {
        return Err(format!("invalid --sequencer URL '{url}': missing host"));
    }
    Ok((scheme, host.to_string()))
}

/// Builds and validates [`canton_participant::sequencer_connect::SequencerTransportConfig`] from CLI flags.
///
/// [CANTON-NOTE: DEFENSIVE] Validates custom CA readability, scheme compatibility (`https://` required
/// for `--sequencer-ca-cert` / `--sequencer-tls-domain`), and TLS domain derivation upfront before
/// binding the HTTP listener or initiating a sequencer handshake.
#[cfg(feature = "protocol")]
pub fn build_sequencer_transport_config(
    sequencer_url: &str,
    ca_cert_path: Option<&std::path::Path>,
    tls_domain: Option<&str>,
) -> Result<canton_participant::sequencer_connect::SequencerTransportConfig, String> {
    use canton_participant::sequencer_connect::{SequencerTlsConfig, SequencerTransportConfig};

    let (scheme, derived_host) = extract_url_host(sequencer_url)?;
    let is_https = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        return Err(format!(
            "unsupported --sequencer URL scheme '{scheme}' in '{sequencer_url}' (expected http:// or https://)"
        ));
    };

    let explicit_domain = match tls_domain {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err("--sequencer-tls-domain must not be empty".to_string());
            }
            Some(trimmed.to_string())
        }
        None => None,
    };

    let tls = if let Some(path) = ca_cert_path {
        if !is_https {
            return Err(format!(
                "--sequencer-ca-cert requires an https:// --sequencer URL (got '{sequencer_url}')"
            ));
        }
        let ca_pem = read_bounded_regular_file(path, "--sequencer-ca-cert", MAX_CA_CERT_BYTES)?;
        if ca_pem.trim().is_empty() {
            return Err(format!(
                "empty CA certificate in --sequencer-ca-cert {}",
                path.display()
            ));
        }
        let domain = explicit_domain.unwrap_or(derived_host);
        SequencerTlsConfig::CustomCa {
            ca_pem,
            domain,
            client_identity: None,
        }
    } else if let Some(domain) = explicit_domain {
        if !is_https {
            return Err(format!(
                "--sequencer-tls-domain requires an https:// --sequencer URL (got '{sequencer_url}')"
            ));
        }
        SequencerTlsConfig::PublicRoots {
            domain: Some(domain),
        }
    } else {
        SequencerTlsConfig::Auto
    };

    let config = SequencerTransportConfig {
        tls,
        ..SequencerTransportConfig::default()
    };
    config
        .validate()
        .map_err(|e| format!("invalid sequencer transport configuration: {e}"))?;
    Ok(config)
}

#[cfg(all(test, feature = "protocol"))]
mod tests {
    use super::{build_sequencer_transport_config, ServeArgs};
    use canton_participant::sequencer_connect::SequencerTlsConfig;
    use clap::Parser;
    use std::path::Path;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        serve: ServeArgs,
    }

    #[test]
    fn parse_sequencer_tls_flags() {
        let parsed = TestCli::try_parse_from([
            "ledger-json-api",
            "--sequencer",
            "https://localhost:15501",
            "--sequencer-ca-cert",
            "/tmp/ca.pem",
            "--sequencer-tls-domain",
            "sequencer.local",
        ])
        .expect("parse ServeArgs with sequencer TLS flags");
        assert_eq!(
            parsed.serve.sequencer.as_deref(),
            Some("https://localhost:15501")
        );
        assert_eq!(
            parsed.serve.sequencer_ca_cert.as_deref(),
            Some(Path::new("/tmp/ca.pem"))
        );
        assert_eq!(
            parsed.serve.sequencer_tls_domain.as_deref(),
            Some("sequencer.local")
        );
    }

    #[test]
    fn parse_rejects_sequencer_ca_cert_without_sequencer() {
        let err =
            TestCli::try_parse_from(["ledger-json-api", "--sequencer-ca-cert", "/tmp/ca.pem"])
                .err()
                .expect("clap must reject --sequencer-ca-cert without --sequencer");
        assert!(
            err.to_string().contains("--sequencer"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn build_transport_config_derives_domain_from_https_url() {
        let tmp = tempfile::NamedTempFile::new().expect("create temp ca file");
        std::fs::write(
            tmp.path(),
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .expect("write ca pem");

        let cfg =
            build_sequencer_transport_config("https://localhost:15501", Some(tmp.path()), None)
                .expect("valid custom CA config with derived domain");

        match cfg.tls {
            SequencerTlsConfig::CustomCa {
                ca_pem,
                domain,
                client_identity,
            } => {
                assert!(ca_pem.contains("BEGIN CERTIFICATE"));
                assert_eq!(domain, "localhost");
                assert!(client_identity.is_none());
            }
            other => panic!("expected CustomCa, got {other:?}"),
        }
    }

    #[test]
    fn build_transport_config_uses_explicit_domain_override() {
        let tmp = tempfile::NamedTempFile::new().expect("create temp ca file");
        std::fs::write(
            tmp.path(),
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .expect("write ca pem");

        let cfg = build_sequencer_transport_config(
            "https://127.0.0.1:15501",
            Some(tmp.path()),
            Some("sequencer.devnet.local"),
        )
        .expect("valid custom CA config with explicit domain");

        match cfg.tls {
            SequencerTlsConfig::CustomCa { domain, .. } => {
                assert_eq!(domain, "sequencer.devnet.local");
            }
            other => panic!("expected CustomCa, got {other:?}"),
        }
    }

    #[test]
    fn build_transport_config_rejects_missing_ca_file() {
        let missing = Path::new("/nonexistent/oltenrs-missing-ca.pem");
        let err = build_sequencer_transport_config(
            "https://localhost:15501",
            Some(missing),
            Some("localhost"),
        )
        .expect_err("missing CA file must fail loudly");
        assert!(
            err.contains("cannot read --sequencer-ca-cert"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn build_transport_config_rejects_http_with_ca_cert() {
        let tmp = tempfile::NamedTempFile::new().expect("create temp ca file");
        std::fs::write(
            tmp.path(),
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .expect("write ca pem");

        let err =
            build_sequencer_transport_config("http://localhost:15501", Some(tmp.path()), None)
                .expect_err("http:// with --sequencer-ca-cert must fail loudly");
        assert!(
            err.contains("requires an https://"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn build_transport_config_rejects_missing_host_when_deriving_domain() {
        let tmp = tempfile::NamedTempFile::new().expect("create temp ca file");
        std::fs::write(
            tmp.path(),
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .expect("write ca pem");

        let err = build_sequencer_transport_config("https://:15501", Some(tmp.path()), None)
            .expect_err("missing host must fail loudly");
        assert!(err.contains("missing host"), "unexpected error: {err}");
    }

    #[test]
    fn build_transport_config_public_roots_domain_override_rejects_http() {
        let err =
            build_sequencer_transport_config("http://localhost:15501", None, Some("localhost"))
                .expect_err("http:// with --sequencer-tls-domain must fail loudly");
        assert!(
            err.contains("requires an https://"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn build_transport_config_auto_for_default_flags() {
        let cfg = build_sequencer_transport_config("https://sequencer.example:443", None, None)
            .expect("default https config");
        assert_eq!(cfg.tls, SequencerTlsConfig::Auto);
    }

    #[test]
    fn build_transport_config_rejects_oversized_ca_cert() {
        let tmp = tempfile::NamedTempFile::new().expect("create temp ca file");
        let oversized = vec![b'A'; (super::MAX_CA_CERT_BYTES as usize) + 1];
        std::fs::write(tmp.path(), &oversized).expect("write oversized ca file");

        let err =
            build_sequencer_transport_config("https://localhost:15501", Some(tmp.path()), None)
                .expect_err("oversized CA cert must be rejected");
        assert!(
            err.contains("exceeds maximum allowed size"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn build_transport_config_rejects_directory_as_ca_cert() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let err =
            build_sequencer_transport_config("https://localhost:15501", Some(dir.path()), None)
                .expect_err("directory CA cert must be rejected");
        assert!(
            err.contains("must be a regular file"),
            "unexpected error: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn build_transport_config_rejects_symlink_ca_cert() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let target = dir.path().join("real-ca.pem");
        std::fs::write(
            &target,
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .expect("write target pem");
        let link = dir.path().join("link-ca.pem");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");

        let err = build_sequencer_transport_config("https://localhost:15501", Some(&link), None)
            .expect_err("symlink CA cert must be rejected");
        assert!(
            err.contains("symlinks are not allowed"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn validate_admin_bind_policy_fails_closed_on_non_loopback() {
        for host in ["0.0.0.0", "::", "10.0.0.5", "192.168.1.10", "example.com"] {
            let err = super::validate_admin_bind_policy(host, false)
                .expect_err("non-loopback without auth must fail closed");
            assert!(
                err.contains("refusing to expose unauthenticated Admin API"),
                "unexpected error for {host}: {err}"
            );
            super::validate_admin_bind_policy(host, true)
                .expect("non-loopback with admin auth must be allowed");
        }
        for host in ["127.0.0.1", "::1", "[::1]", "localhost", "127.0.0.42"] {
            super::validate_admin_bind_policy(host, false)
                .expect("loopback without auth must remain allowed for local dev");
        }
    }

    #[test]
    fn resolve_cli_admin_auth_propagates_cli_jwt_and_admin_token() {
        assert!(super::resolve_cli_admin_auth(None, None, None)
            .expect("no auth")
            .is_none());
        let err = super::resolve_cli_admin_auth(None, None, Some("   "))
            .err()
            .expect("empty --admin-token must fail");
        assert!(err.contains("--admin-token"), "unexpected error: {err}");

        let auth = super::resolve_cli_admin_auth(
            None,
            Some(crate::AuthConfig::hmac("secret")),
            Some("fixed-admin"),
        )
        .expect("cli auth resolved")
        .expect("AdminApiAuth present");
        assert_eq!(auth.services.len(), 1);
        assert!(auth.services[0].privileged);
        assert_eq!(auth.fixed_admin_token.as_deref(), Some("fixed-admin"));
        assert!(auth.admin_claim);
        assert!(auth.check(Some("Bearer fixed-admin")).is_ok());
        assert!(auth.check(None).is_err());
    }
}
