//! BFT sequencer onboarding CLI (`sequencer onboarding-state`, `--onboarding-state`, `--onboard-from`)
//! and idempotent `.onboarded` marker / state-cache helpers (U-74 L9b).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use canton_bft_orderer::snapshot::BootstrapKind;
use canton_participant::state_store::StateStore;
use canton_sequencer_server::bft_p2p::{Consensus, OutputRequest};
use canton_sequencer_server::onboarding::Registry;
use canton_sequencer_server::ord_store::OrdStore;
use canton_sequencer_server::sequencer_identity::SequencerIdentity;
use canton_sequencer_server::sequencing::Sequencer;
use canton_sequencer_server::snapshot::{
    decode_onboarding_state_v2_stream, fetch_onboarding_state_v2_from, DecodedOnboardingStateV2,
    OnboardingSelector, SequencerSnapshotData, TopologyItem,
};
use canton_sequencer_server::synchronizer_state::{SynchronizerKeys, TopologyStore};
use canton_sequencer_server::{
    serve_connect_with_bft_admin_services, BftAdminServices, ConnectService, SynchronizerConfig,
};

const ONBOARDING_CACHE_KEY: &str = "onboarding_state_hex";
const ONBOARDED_MARKER_KEY: &str = "onboarded";

/// Download an `OnboardingStateForSequencerV2` snapshot stream from an existing sequencer's admin API.
#[derive(Debug, clap::Args)]
pub struct SequencerOnboardingStateArgs {
    /// Existing sequencer admin gRPC URL (e.g. `http://127.0.0.1:5002`).
    #[arg(long)]
    pub admin_url: String,
    /// Target onboarding sequencer UID (`SEQ::<name>::<namespace>` or `<name>::<namespace>`).
    #[arg(long, conflicts_with = "timestamp_micros")]
    pub sequencer_uid: Option<String>,
    /// Snapshot timestamp in microseconds since Unix epoch (alternative to `--sequencer-uid`).
    #[arg(long, conflicts_with = "sequencer_uid")]
    pub timestamp_micros: Option<i64>,
    /// Output file path for the raw `OnboardingStateForSequencerV2` stream bytes.
    #[arg(long)]
    pub out: PathBuf,
}

/// Source selected on `run-bft` or `bft-peer` for snapshot-based onboarding.
#[derive(Debug, Clone)]
pub enum OnboardingSource {
    File(PathBuf),
    AdminUrl(String),
}

pub fn resolve_source(
    onboarding_state: Option<&PathBuf>,
    onboard_from: Option<&str>,
) -> Result<Option<OnboardingSource>, String> {
    match (onboarding_state, onboard_from) {
        (Some(path), None) => Ok(Some(OnboardingSource::File(path.clone()))),
        (None, Some(url)) => Ok(Some(OnboardingSource::AdminUrl(url.to_string()))),
        (None, None) => Ok(None),
        (Some(_), Some(_)) => {
            Err("--onboarding-state and --onboard-from cannot be used together".into())
        }
    }
}

pub fn run_onboarding_state(args: SequencerOnboardingStateArgs) -> Result<(), String> {
    let selector = match (&args.sequencer_uid, args.timestamp_micros) {
        (Some(uid), None) => OnboardingSelector::SequencerUid(uid.clone()),
        (None, Some(ts)) => OnboardingSelector::TimestampMicros(ts),
        (None, None) => {
            return Err("either --sequencer-uid or --timestamp-micros is required".into());
        }
        (Some(_), Some(_)) => {
            return Err("--sequencer-uid and --timestamp-micros cannot both be set".into());
        }
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {e}"))?;
    let bytes = runtime.block_on(fetch_onboarding_state_v2_from(&args.admin_url, selector))?;
    let decoded = decode_onboarding_state_v2_stream(&bytes)?;
    write_atomic_bytes(&args.out, &bytes)?;

    println!(
        "ONBOARDING-STATE saved {} byte(s) to {} (topology_items={}, last_block_height={}, latest_timestamp={}, serial={})",
        bytes.len(),
        args.out.display(),
        decoded.topology_items.len(),
        decoded.snapshot.last_block_height,
        decoded.snapshot.latest_timestamp,
        decoded.static_parameters_serial,
    );
    Ok(())
}

pub fn marker_path_for_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(".onboarded")
}

pub fn cache_path_for_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(".onboarding_state.bin")
}

pub fn state_file_marker_path(state_file: Option<&Path>) -> Option<PathBuf> {
    state_file.map(|p| p.with_extension("onboarded"))
}

pub fn state_file_cache_path(state_file: Option<&Path>) -> Option<PathBuf> {
    state_file.map(|p| p.with_extension("onboarding_state.bin"))
}

/// Returns `true` when this node has already adopted an onboarding snapshot or already persisted
/// consensus progress (`OrdStore` lower bound / epoch or marker file / `StateStore` key).
pub fn has_onboarded_marker(
    file_marker: Option<&Path>,
    pg_store: Option<&dyn StateStore>,
    ord_store: Option<&OrdStore>,
) -> Result<bool, String> {
    if file_marker.is_some_and(Path::is_file) {
        return Ok(true);
    }
    if let Some(store) = pg_store {
        if store.read(ONBOARDED_MARKER_KEY)?.is_some() {
            return Ok(true);
        }
    }
    if let Some(ord) = ord_store {
        if ord.get_lower_bound()?.is_some() {
            return Ok(true);
        }
        if ord.latest_completed_epoch()?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn write_onboarded_marker(
    file_marker: Option<&Path>,
    pg_store: Option<&dyn StateStore>,
    snap: &SequencerSnapshotData,
) -> Result<(), String> {
    let body = format!(
        "last_block_height={}\nlatest_timestamp={}\n",
        snap.last_block_height, snap.latest_timestamp
    );
    if let Some(path) = file_marker {
        write_atomic_bytes(path, body.as_bytes())?;
    }
    if let Some(store) = pg_store {
        store.write(ONBOARDED_MARKER_KEY, &body)?;
    }
    Ok(())
}

/// Loads `OnboardingStateForSequencerV2` from `--onboarding-state`, local cache on restart, or
/// `--onboard-from` gRPC admin API (persisting a local/PG cache for offline restarts).
pub async fn load_or_fetch_onboarding_state(
    source: &OnboardingSource,
    cache_file: Option<&Path>,
    file_marker: Option<&Path>,
    pg_store: Option<&dyn StateStore>,
    self_uid: &str,
) -> Result<DecodedOnboardingStateV2, String> {
    let bytes = match source {
        OnboardingSource::File(path) => {
            std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?
        }
        OnboardingSource::AdminUrl(url) => {
            let already_marked = file_marker.is_some_and(Path::is_file)
                || pg_store
                    .map(|s| s.read(ONBOARDED_MARKER_KEY))
                    .transpose()?
                    .flatten()
                    .is_some();
            if already_marked {
                if let Some(cached) = read_cached_onboarding_bytes(cache_file, pg_store)? {
                    return decode_onboarding_state_v2_stream(&cached);
                }
            }
            let fetched = fetch_onboarding_state_v2_from(
                url,
                OnboardingSelector::SequencerUid(self_uid.to_string()),
            )
            .await?;
            write_cached_onboarding_bytes(cache_file, pg_store, &fetched)?;
            fetched
        }
    };
    decode_onboarding_state_v2_stream(&bytes)
}

fn read_cached_onboarding_bytes(
    cache_file: Option<&Path>,
    pg_store: Option<&dyn StateStore>,
) -> Result<Option<Vec<u8>>, String> {
    if let Some(path) = cache_file {
        if path.is_file() {
            let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
            if !bytes.is_empty() {
                return Ok(Some(bytes));
            }
        }
    }
    if let Some(store) = pg_store {
        if let Some(hex_text) = store.read(ONBOARDING_CACHE_KEY)? {
            let decoded = hex::decode(hex_text.trim())
                .map_err(|e| format!("corrupt {ONBOARDING_CACHE_KEY} cache: {e}"))?;
            if !decoded.is_empty() {
                return Ok(Some(decoded));
            }
        }
    }
    Ok(None)
}

fn write_cached_onboarding_bytes(
    cache_file: Option<&Path>,
    pg_store: Option<&dyn StateStore>,
    bytes: &[u8],
) -> Result<(), String> {
    if let Some(path) = cache_file {
        write_atomic_bytes(path, bytes)?;
    }
    if let Some(store) = pg_store {
        store.write(ONBOARDING_CACHE_KEY, &hex::encode(bytes))?;
    }
    Ok(())
}

/// Resolves the synchronizer namespace fingerprint from explicit `--namespace`/`--namespace-file`
/// or by inspecting the decoded onboarding topology items.
pub fn resolve_synchronizer_namespace(
    explicit_ns: Option<&str>,
    explicit_ns_file: Option<&Path>,
    expected_name: &str,
    items: &[TopologyItem],
) -> Result<String, String> {
    match (explicit_ns, explicit_ns_file) {
        (Some(ns), _) => {
            let trimmed = ns.trim();
            if trimmed.is_empty() {
                return Err("synchronizer namespace cannot be empty".into());
            }
            Ok(trimmed.to_string())
        }
        (None, Some(path)) => {
            let text =
                std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Err("synchronizer namespace cannot be empty".into());
            }
            Ok(trimmed.to_string())
        }
        (None, None) => {
            let uid = TopologyStore::extract_synchronizer_uid_from_items(items)?;
            let (name, ns) = uid.split_once("::").ok_or_else(|| {
                format!("unexpected synchronizer_id format in onboarding state: {uid}")
            })?;
            if name != expected_name {
                return Err(format!(
                    "onboarding state is for synchronizer '{name}', expected '{expected_name}'"
                ));
            }
            if ns.is_empty() {
                return Err(format!(
                    "empty namespace in onboarding state synchronizer_id: {uid}"
                ));
            }
            Ok(ns.to_string())
        }
    }
}

/// Inputs for [`finalize_onboarded_consensus`].
pub struct OnboardingFinalizeCtx<'a> {
    pub consensus: &'a Arc<Consensus>,
    pub sequencer: &'a Sequencer,
    pub store: &'a TopologyStore,
    pub identity: &'a SequencerIdentity,
    pub decoded: &'a DecodedOnboardingStateV2,
    pub file_marker: Option<&'a Path>,
    pub pg_store: Option<&'a dyn StateStore>,
    pub ord_store: Option<&'a OrdStore>,
}

/// Adopts the onboarding snapshot once (guarded by the idempotent marker / `OrdStore` recovery),
/// applies BFT `SequencerSnapshotAdditionalInfo` + state transfer, persists the marker, and
/// starts active consensus immediately on `BootstrapKind::RegularStartup`.
pub fn finalize_onboarded_consensus(ctx: OnboardingFinalizeCtx<'_>) -> Result<(), String> {
    let ordering = Arc::clone(ctx.consensus);
    ctx.sequencer
        .set_orderer(Arc::new(move |_member: &str, bytes: &[u8]| {
            if let Some((_, message_id)) =
                canton_sequencer_server::sequencing::read_submission(bytes)
            {
                super::mempool(&ordering, &message_id, bytes)?;
            }
            Ok(())
        }));
    let already_onboarded = has_onboarded_marker(ctx.file_marker, ctx.pg_store, ctx.ord_store)?;
    if !already_onboarded {
        ctx.sequencer
            .adopt_onboarding_snapshot(&ctx.decoded.snapshot, &ctx.identity.member())?;
    }
    if let Some(ts) = ctx.consensus.restored_last_bft_time() {
        ctx.sequencer.advance_bft_time_to(ts);
    }
    let kind = ctx
        .consensus
        .apply_onboarding_snapshot(ctx.store, &ctx.decoded.snapshot)?;
    if !already_onboarded {
        write_onboarded_marker(ctx.file_marker, ctx.pg_store, &ctx.decoded.snapshot)?;
    }
    if kind == BootstrapKind::RegularStartup {
        ctx.consensus.start_genesis_or_resume()?;
    }
    Ok(())
}

/// Initializes an onboarded `bft-peer` sequencer + consensus stack from `OnboardingStateForSequencerV2`.
pub async fn setup_bft_peer_onboarding(
    args: &super::SequencerBftPeerArgs,
    physical: &str,
    identity: &SequencerIdentity,
    peer_registry: &Arc<Registry>,
    epoch_length: Option<i64>,
    view_change_timeout_ms: Option<u64>,
    source: &OnboardingSource,
) -> Result<(Option<Arc<Consensus>>, Option<Arc<OrdStore>>), String> {
    let marker = state_file_marker_path(args.state_file.as_deref());
    let cache = state_file_cache_path(args.state_file.as_deref());
    let decoded = load_or_fetch_onboarding_state(
        source,
        cache.as_deref(),
        marker.as_deref(),
        None,
        &identity.member(),
    )
    .await?;
    let keys = Arc::new(SynchronizerKeys::for_sequencer(
        identity.namespace_key.seed(),
        identity.signing_key.seed(),
        identity.authentication_key.seed(),
    ));
    let store = Arc::new(TopologyStore::from_onboarding_items(
        physical,
        decoded.static_parameters_serial,
        &identity.member(),
        &decoded.topology_items,
    )?);
    let members = Registry::default();
    for member in store.registered_members() {
        members.insert(member);
    }
    for m in peer_registry.members() {
        if let Some(r) = peer_registry.get(&m) {
            members.insert(r);
        }
    }
    let members = Arc::new(members);
    let sequencer = Sequencer::new(
        physical.to_string(),
        Arc::clone(&keys),
        Arc::clone(&members),
        Arc::clone(&store),
    );
    sequencer.set_observer();
    sequencer.set_self_member(&identity.member());

    let mut c = Consensus::new(
        identity.member(),
        identity.signing_key.seed(),
        identity.signing_key.fingerprint.clone(),
        epoch_length,
        Arc::clone(peer_registry),
    );
    if let Some(millis) = view_change_timeout_ms {
        c.set_view_change_timeout_ms(millis);
    }
    c.set_nodes(peer_registry.members());
    c.set_quorum_gating(true);
    c.set_ordering_topology_source(super::ordering_topology_source(sequencer.store()));
    let mut ord_store: Option<Arc<OrdStore>> = None;
    if let Some(url) = &args.ord_pg_url {
        let ord = Arc::new(OrdStore::connect(url)?);
        let n = c.persist_ord(Arc::clone(&ord))?;
        eprintln!("CONSENSUS ord_* database: {n} earlier message(s)");
        ord_store = Some(ord);
    } else if let Some(path) = &args.state_file {
        if let Some(epochs) = args.retained_epochs {
            c.set_retained_epochs(epochs);
        }
        let n = c.persist_to(path)?;
        eprintln!(
            "CONSENSUS state file {}: {n} earlier message(s)",
            path.display()
        );
    }
    let applying = sequencer.clone();
    c.set_sink(Arc::new(move |request: OutputRequest| {
        applying.apply_ordered_request(
            request.block,
            &request.tag,
            &request.body,
            request.time_micros,
        );
    }));
    let applying_end = sequencer.clone();
    c.set_block_end_sink(Arc::new(
        move |block: i64, base_block_time: i64, tick_at_least: Option<i64>| {
            let (ticked, pending) =
                applying_end.finish_ordered_block(block, base_block_time, tick_at_least);
            if let Some((scope, ts)) = ticked {
                eprintln!("TOPOLOGY-TICK block {block} scope {scope} ts {ts}");
            }
            pending
        },
    ));
    let c = Arc::new(c);
    finalize_onboarded_consensus(OnboardingFinalizeCtx {
        consensus: &c,
        sequencer: &sequencer,
        store: &store,
        identity,
        decoded: &decoded,
        file_marker: marker.as_deref(),
        pg_store: None,
        ord_store: ord_store.as_deref(),
    })?;

    if let Some(address) = &args.public_api {
        let parts: Vec<&str> = physical.split("::").collect();
        let config = SynchronizerConfig {
            name: parts.first().copied().unwrap_or("da").to_string(),
            namespace_fingerprint: parts.get(1).copied().unwrap_or_default().to_string(),
            sequencer_name: identity.name.clone(),
            sequencer_fingerprint: identity.namespace_key.fingerprint.clone(),
            keys,
            serial: decoded.static_parameters_serial,
        };
        let connect = ConnectService::from_parts(config.clone(), members, store, sequencer.clone());
        let addr: SocketAddr = address.parse().map_err(|e| format!("--public-api: {e}"))?;
        let provider = c.additional_info_provider(sequencer.store());
        eprintln!("SEQUENCING public API on {addr}");
        tokio::spawn(async move {
            if let Err(e) = serve_connect_with_bft_admin_services(
                addr,
                None,
                config,
                connect,
                None,
                BftAdminServices {
                    bft_admin: None,
                    additional_info_provider: Some(provider),
                    initialization_service: None,
                },
            )
            .await
            {
                eprintln!("SEQUENCING public API stopped: {e}");
            }
        });
    }
    Ok((Some(c), ord_store))
}

fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
    }
    let tmp = path.with_file_name(format!(
        ".{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("onboarding")
    ));
    std::fs::write(&tmp, bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(subcommand)]
        action: super::super::SequencerAction,
    }

    fn temp_dir(label: &str) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "oltenrs_seq_onboarding_{label}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn cli_parses_onboarding_state_and_run_bft_and_bft_peer_flags() {
        let parsed = TestCli::try_parse_from([
            "sequencer",
            "onboarding-state",
            "--admin-url",
            "http://127.0.0.1:5002",
            "--sequencer-uid",
            "SEQ::seq5::1220abc",
            "--out",
            "/tmp/onboard.bin",
        ])
        .expect("parse onboarding-state by uid");
        assert!(matches!(
            parsed.action,
            super::super::SequencerAction::OnboardingState(_)
        ));

        let parsed_ts = TestCli::try_parse_from([
            "sequencer",
            "onboarding-state",
            "--admin-url",
            "http://127.0.0.1:5002",
            "--timestamp-micros",
            "123456789",
            "--out",
            "/tmp/onboard.bin",
        ])
        .expect("parse onboarding-state by ts");
        assert!(matches!(
            parsed_ts.action,
            super::super::SequencerAction::OnboardingState(_)
        ));

        // Conflicting --sequencer-uid and --timestamp-micros must fail CLI parsing.
        assert!(TestCli::try_parse_from([
            "sequencer",
            "onboarding-state",
            "--admin-url",
            "http://127.0.0.1:5002",
            "--sequencer-uid",
            "SEQ::seq5::1220abc",
            "--timestamp-micros",
            "123",
            "--out",
            "/tmp/onboard.bin",
        ])
        .is_err());

        // run-bft with --onboarding-state without --genesis-file or --namespace parses cleanly.
        let run_bft = TestCli::try_parse_from([
            "sequencer",
            "run-bft",
            "--name",
            "seq5",
            "--synchronizer",
            "rustsync",
            "--onboarding-state",
            "/tmp/onboard.bin",
            "--public-bind",
            "127.0.0.1:10018",
            "--p2p-bind",
            "127.0.0.1:31018",
            "--external",
            "127.0.0.1:31018",
        ])
        .expect("parse run-bft with --onboarding-state");
        assert!(matches!(
            run_bft.action,
            super::super::SequencerAction::RunBft(_)
        ));

        // Conflicting --genesis-file and --onboarding-state must be rejected by clap.
        assert!(TestCli::try_parse_from([
            "sequencer",
            "run-bft",
            "--name",
            "seq5",
            "--synchronizer",
            "rustsync",
            "--genesis-file",
            "/tmp/genesis.tx",
            "--onboarding-state",
            "/tmp/onboard.bin",
            "--public-bind",
            "127.0.0.1:10018",
            "--p2p-bind",
            "127.0.0.1:31018",
            "--external",
            "127.0.0.1:31018",
        ])
        .is_err());

        // bft-peer accepts --onboard-from and preserves legacy --join.
        assert!(TestCli::try_parse_from([
            "sequencer",
            "bft-peer",
            "--sequencer-url",
            "http://127.0.0.1:5001",
            "--admin-url",
            "http://127.0.0.1:5002",
            "--identity",
            "/tmp/id.txt",
            "--onboard-from",
            "http://127.0.0.1:5002",
        ])
        .is_ok());
        assert!(TestCli::try_parse_from([
            "sequencer",
            "bft-peer",
            "--sequencer-url",
            "http://127.0.0.1:5001",
            "--admin-url",
            "http://127.0.0.1:5002",
            "--identity",
            "/tmp/id.txt",
            "--join",
        ])
        .is_ok());
        assert!(TestCli::try_parse_from([
            "sequencer",
            "bft-peer",
            "--sequencer-url",
            "http://127.0.0.1:5001",
            "--admin-url",
            "http://127.0.0.1:5002",
            "--identity",
            "/tmp/id.txt",
            "--join",
            "--onboarding-state",
            "/tmp/onboard.bin",
        ])
        .is_err());
    }

    #[test]
    fn onboarded_marker_is_idempotent_across_restarts() {
        let dir = temp_dir("marker");
        let marker = marker_path_for_dir(&dir);
        assert!(!has_onboarded_marker(Some(&marker), None, None).expect("check unset"));
        let snap = SequencerSnapshotData {
            latest_timestamp: 42_000_000,
            last_block_height: 19,
            previous_timestamps: BTreeMap::new(),
            status_now: 42_000_000,
            earliest_event_timestamp: 1_000_000,
            members: Vec::new(),
            additional: None,
            in_flight_aggregations: Vec::new(),
            traffic_purchased: Vec::new(),
            traffic_consumed: Vec::new(),
        };
        write_onboarded_marker(Some(&marker), None, &snap).expect("write marker");
        assert!(has_onboarded_marker(Some(&marker), None, None).expect("check set"));
        let content = std::fs::read_to_string(&marker).expect("read marker");
        assert!(content.contains("last_block_height=19"));
        assert!(content.contains("latest_timestamp=42000000"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_onboarding_state_rejects_missing_selector() {
        let args = SequencerOnboardingStateArgs {
            admin_url: "http://127.0.0.1:5002".into(),
            sequencer_uid: None,
            timestamp_micros: None,
            out: PathBuf::from("/tmp/unused.bin"),
        };
        let err = run_onboarding_state(args).expect_err("must require selector");
        assert!(err.contains("sequencer-uid") || err.contains("timestamp-micros"));
    }
}
