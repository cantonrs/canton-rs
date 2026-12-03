//! TLS configuration, dynamic BFT P2P peer endpoint management, and connection health tracking.

use std::sync::Arc;

use canton_proto::com::digitalasset::canton::sequencer::admin::v30::PeerEndpoint;
use rand::Rng;

use super::p2p_retry::{
    ReconnectBackoff, MAX_CONNECTION_ATTEMPTS_BEFORE_WARNING, RECONNECT_BACKOFF_RESET_COOLDOWN,
};
use super::transport::{Outgoing, OutgoingConnectResult};
use super::{lock_or_recover, Consensus};

/// Server-side TLS / mutual-TLS configuration for the BFT P2P gRPC listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BftServerTls {
    pub cert_pem: String,
    pub key_pem: String,
    pub client_ca_pem: Option<String>,
}

/// Client-side TLS / mutual-TLS settings used when dialing a BFT peer's P2P gRPC endpoint.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BftClientTls {
    pub custom_server_trust_pem: Option<Vec<u8>>,
    pub client_cert_chain_pem: Option<Vec<u8>>,
    pub client_private_key_file: Option<String>,
}

/// Configured BFT P2P peer endpoint (`http://` plain-text or `https://` TLS).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BftPeerConfig {
    pub address: String,
    pub port: u32,
    pub tls: Option<BftClientTls>,
}

impl BftPeerConfig {
    pub fn from_url(url: &str) -> Result<Self, String> {
        let (is_tls, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(format!(
                "BFT peer URL must start with http:// or https://: {url}"
            ));
        };
        let host_port = rest.split('/').next().unwrap_or(rest);
        let (addr, port_str) = host_port
            .rsplit_once(':')
            .ok_or_else(|| format!("BFT peer URL missing port: {url}"))?;
        let port: u32 = port_str
            .parse()
            .map_err(|_| format!("invalid port in BFT peer URL: {url}"))?;
        Ok(Self {
            address: addr
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string(),
            port,
            tls: is_tls.then(BftClientTls::default),
        })
    }

    pub fn url(&self) -> String {
        let scheme = if self.tls.is_some() { "https" } else { "http" };
        if self.address.contains(':') {
            format!("{scheme}://[{}]:{}", self.address, self.port)
        } else {
            format!("{scheme}://{}:{}", self.address, self.port)
        }
    }

    pub fn endpoint_id(&self) -> (String, u32, bool) {
        (self.address.clone(), self.port, self.tls.is_some())
    }

    pub fn to_proto_security(
        &self,
    ) -> canton_proto::com::digitalasset::canton::sequencer::admin::v30::peer_endpoint::Security
    {
        use canton_proto::com::digitalasset::canton::sequencer::admin::v30 as admin_v30;
        match &self.tls {
            None => {
                admin_v30::peer_endpoint::Security::PlainText(admin_v30::PlainTextPeerEndpoint {})
            }
            Some(t) => admin_v30::peer_endpoint::Security::Tls(admin_v30::TlsPeerEndpoint {
                custom_server_trust_certificate: t.custom_server_trust_pem.clone(),
                client_certificate: match (&t.client_cert_chain_pem, &t.client_private_key_file) {
                    (Some(chain), Some(key_file)) => Some(admin_v30::TlsClientCertificate {
                        certificate_chain: chain.clone(),
                        private_key_file: key_file.clone(),
                    }),
                    _ => None,
                },
            }),
        }
    }

    pub fn to_proto(&self, sequencer_id: Option<String>) -> PeerEndpoint {
        PeerEndpoint {
            address: self.address.clone(),
            port: self.port,
            security: Some(self.to_proto_security()),
            sequencer_id,
        }
    }

    pub fn from_proto(ep: &PeerEndpoint) -> Result<Self, String> {
        use canton_proto::com::digitalasset::canton::sequencer::admin::v30::peer_endpoint::Security;
        if ep.port == 0 || ep.port > u32::from(u16::MAX) {
            return Err(format!("invalid endpoint port: {}", ep.port));
        }
        if ep.address.is_empty() {
            return Err("endpoint address cannot be empty".into());
        }
        let tls = match &ep.security {
            Some(Security::PlainText(_)) | None => None,
            Some(Security::Tls(t)) => Some(BftClientTls {
                custom_server_trust_pem: t.custom_server_trust_certificate.clone(),
                client_cert_chain_pem: t
                    .client_certificate
                    .as_ref()
                    .map(|c| c.certificate_chain.clone()),
                client_private_key_file: t
                    .client_certificate
                    .as_ref()
                    .map(|c| c.private_key_file.clone()),
            }),
        };
        Ok(Self {
            address: ep.address.clone(),
            port: ep.port,
            tls,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerConnState {
    Disconnected,
    Unauthenticated,
    Authenticated(String),
}

#[derive(Clone, Debug)]
pub struct PeerEndpointStatusView {
    pub address: String,
    pub port: u32,
    pub tls: bool,
    pub is_outgoing: bool,
    pub state: PeerConnState,
    pub description: Option<String>,
}

struct ManagedPeer {
    config: BftPeerConfig,
    state: PeerConnState,
    is_outgoing: bool,
    associated_member: Option<String>,
    persisted_node_id: Option<String>,
    description: Option<String>,
    shutdown: Arc<tokio::sync::Notify>,
    incoming_wake: Arc<tokio::sync::Notify>,
    active_cancel: Option<Arc<tokio::sync::Notify>>,
}

struct ActiveIncoming {
    closed_rx: tokio::sync::watch::Receiver<bool>,
}

/// Manages outgoing BFT P2P peer connections, health states, incoming authenticated peers, and optional `ord_p2p_endpoints` persistence.
pub struct BftPeerManager {
    outgoing: Arc<Outgoing>,
    consensus: Option<Arc<Consensus>>,
    ord_store: Option<Arc<crate::ord_store::OrdStore>>,
    endpoints: std::sync::Mutex<std::collections::BTreeMap<(String, u32, bool), ManagedPeer>>,
    incoming_members: std::sync::Mutex<std::collections::BTreeSet<String>>,
    incoming_streams: std::sync::Mutex<std::collections::BTreeMap<String, ActiveIncoming>>,
    overwrite_stored_endpoints: std::sync::atomic::AtomicBool,
    auth_token: std::sync::Mutex<Option<String>>,
    global_shutdown: Option<Arc<tokio::sync::Notify>>,
}

impl BftPeerManager {
    /// The storage failure that stopped this node's consensus, if any (`/readyz` reports it, U-74 S5).
    pub fn consensus_storage_fault(&self) -> Option<String> {
        self.consensus.as_ref().and_then(|c| c.storage_fault())
    }

    /// The authentication service this node's P2P endpoint serves, shared with the check of the peers' answers.
    pub fn authentication(&self) -> Arc<crate::auth::Authentication> {
        Arc::clone(&self.outgoing.authentication)
    }

    pub fn new(
        outgoing: Arc<Outgoing>,
        consensus: Option<Arc<Consensus>>,
        ord_store: Option<Arc<crate::ord_store::OrdStore>>,
        global_shutdown: Option<Arc<tokio::sync::Notify>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            outgoing,
            consensus,
            ord_store,
            endpoints: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            incoming_members: std::sync::Mutex::new(std::collections::BTreeSet::new()),
            incoming_streams: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            overwrite_stored_endpoints: std::sync::atomic::AtomicBool::new(false),
            auth_token: std::sync::Mutex::new(None),
            global_shutdown,
        })
    }

    /// Configures whether startup should replace stored `ord_p2p_endpoints` with config endpoints
    /// (`BftBlockOrdererConfig.P2PNetworkConfig.overwriteStoredEndpoints`).
    pub fn set_overwrite_stored_endpoints(&self, overwrite: bool) {
        self.overwrite_stored_endpoints
            .store(overwrite, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn overwrite_stored_endpoints(&self) -> bool {
        self.overwrite_stored_endpoints
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Configures the optional bearer auth token (`endpoint-authentication.auth-token`) attached
    /// to outbound requests when set.
    pub fn set_auth_token(&self, token: Option<String>) {
        let normalized = token.filter(|t| !t.trim().is_empty());
        *lock_or_recover(&self.auth_token, "auth_token") = normalized;
    }

    pub fn auth_token(&self) -> Option<String> {
        lock_or_recover(&self.auth_token, "auth_token").clone()
    }

    /// Attaches `authorization: Bearer <token>` metadata to `request` when `auth_token` is configured.
    pub fn attach_auth_header<T>(&self, request: &mut tonic::Request<T>) -> Result<(), String> {
        let Some(token) = self.auth_token() else {
            return Ok(());
        };
        let header_val = format!("Bearer {token}");
        let meta_val: tonic::metadata::MetadataValue<tonic::metadata::Ascii> =
            header_val
                .parse()
                .map_err(|e| format!("invalid auth_token metadata header: {e}"))?;
        request.metadata_mut().insert("authorization", meta_val);
        Ok(())
    }

    /// Synchronizes initial configured peer endpoints with `ord_p2p_endpoints` (`BftBlockOrderer.scala:448-480`).
    ///
    /// [CANTON-NOTE: SEMANTICS] When `overwrite` is true, existing stored endpoints are cleared and
    /// replaced with `peers`. When `overwrite` is false, `peers` are persisted only if the store is
    /// empty; otherwise the previously stored endpoints are returned so removed peers stay removed.
    pub fn sync_initial_endpoints(
        &self,
        peers: Vec<BftPeerConfig>,
        overwrite: bool,
    ) -> Result<Vec<(BftPeerConfig, Option<String>)>, String> {
        let Some(store) = &self.ord_store else {
            return Ok(peers.into_iter().map(|c| (c, None)).collect());
        };
        let existing = if overwrite {
            store.clear_endpoints()?;
            Vec::new()
        } else {
            store.list_endpoints()?
        };
        if existing.is_empty() {
            for cfg in &peers {
                let ord_ep = to_ord_endpoint(cfg, None)?;
                store.add_endpoint(ord_ep)?;
            }
            Ok(peers.into_iter().map(|c| (c, None)).collect())
        } else {
            Ok(existing.into_iter().filter_map(from_ord_endpoint).collect())
        }
    }

    pub fn spawn_initial(
        self: &Arc<Self>,
        peers: Vec<BftPeerConfig>,
        initial_delay: std::time::Duration,
    ) {
        let overwrite = self.overwrite_stored_endpoints();
        let initial = match self.sync_initial_endpoints(peers.clone(), overwrite) {
            Ok(list) => list,
            Err(err) => {
                crate::diag::diag_eprintln!(
                    "BFT_P2P failed to sync initial endpoints with ord_store: {err}"
                );
                peers.into_iter().map(|c| (c, None)).collect()
            }
        };
        for (cfg, persisted_node_id) in initial {
            if let Err(err) =
                self.add_endpoint_with_state(cfg, initial_delay, false, persisted_node_id)
            {
                crate::diag::diag_eprintln!("BFT_P2P failed to spawn initial endpoint: {err}");
            }
        }
    }

    pub fn add_endpoint(self: &Arc<Self>, config: BftPeerConfig) -> Result<bool, String> {
        self.add_endpoint_with_state(config, std::time::Duration::ZERO, true, None)
    }

    fn add_endpoint_with_state(
        self: &Arc<Self>,
        config: BftPeerConfig,
        initial_delay: std::time::Duration,
        persist: bool,
        persisted_node_id: Option<String>,
    ) -> Result<bool, String> {
        let key = config.endpoint_id();
        {
            let guard = self.endpoints.lock().map_err(|e| e.to_string())?;
            if guard.contains_key(&key) {
                return Ok(false);
            }
        }
        // [CANTON-NOTE: INVARIANT] Persist to `ord_p2p_endpoints` BEFORE mutating active in-memory
        // peer state (`P2PNetworkOutModule.scala:557-576`) and propagate persistence errors.
        if persist {
            if let Some(store) = &self.ord_store {
                let ord_ep = to_ord_endpoint(&config, persisted_node_id.clone())?;
                store.add_endpoint(ord_ep)?;
            }
        }
        let peer_shutdown = Arc::new(tokio::sync::Notify::new());
        let incoming_wake = Arc::new(tokio::sync::Notify::new());
        {
            let mut guard = self.endpoints.lock().map_err(|e| e.to_string())?;
            if guard.contains_key(&key) {
                return Ok(false);
            }
            guard.insert(
                key.clone(),
                ManagedPeer {
                    config: config.clone(),
                    state: PeerConnState::Disconnected,
                    is_outgoing: true,
                    associated_member: None,
                    persisted_node_id,
                    description: None,
                    shutdown: Arc::clone(&peer_shutdown),
                    incoming_wake: Arc::clone(&incoming_wake),
                    active_cancel: None,
                },
            );
        }
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            if !initial_delay.is_zero() {
                let jitter_ms = rand::thread_rng().gen_range(0..=100);
                let delay = initial_delay + std::time::Duration::from_millis(jitter_ms);
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    _ = peer_shutdown.notified() => return,
                }
            }
            let mut backoff = ReconnectBackoff::new();
            loop {
                let associated_member = {
                    let guard = lock_or_recover(&mgr.endpoints, "endpoints");
                    match guard.get(&key) {
                        None => break,
                        Some(p) => p.associated_member.clone(),
                    }
                };
                if let Some(member) = &associated_member {
                    if let Some(mut closed_rx) = mgr.active_incoming_watch(member) {
                        if let Some(p) = lock_or_recover(&mgr.endpoints, "endpoints").get_mut(&key)
                        {
                            p.state = PeerConnState::Authenticated(member.clone());
                            p.is_outgoing = false;
                            p.description = None;
                        }
                        backoff.reset();
                        let wait_global = async {
                            match &mgr.global_shutdown {
                                Some(s) => s.notified().await,
                                None => std::future::pending::<()>().await,
                            }
                        };
                        tokio::select! {
                            _ = closed_rx.wait_for(|&closed| closed) => {}
                            _ = peer_shutdown.notified() => break,
                            _ = wait_global => break,
                        }
                        if let Some(p) = lock_or_recover(&mgr.endpoints, "endpoints").get_mut(&key)
                        {
                            p.state = PeerConnState::Disconnected;
                        }
                        continue;
                    }
                }
                let conn_cancel = Arc::new(tokio::sync::Notify::new());
                if let Some(p) = lock_or_recover(&mgr.endpoints, "endpoints").get_mut(&key) {
                    p.state = PeerConnState::Unauthenticated;
                    p.is_outgoing = true;
                    p.active_cancel = Some(Arc::clone(&conn_cancel));
                }
                match mgr
                    .outgoing
                    .connect_endpoint_consolidated(&config, Some(Arc::clone(&conn_cancel)))
                    .await
                {
                    Ok(OutgoingConnectResult::Connected {
                        sender,
                        peer_member,
                        closed,
                    }) => {
                        let connected_at = std::time::Instant::now();
                        if let Some(c) = &mgr.consensus {
                            c.add_sender(sender.clone());
                        }
                        if let Some(p) = lock_or_recover(&mgr.endpoints, "endpoints").get_mut(&key)
                        {
                            p.state = PeerConnState::Authenticated(peer_member.clone());
                            p.is_outgoing = true;
                            p.associated_member = Some(peer_member.clone());
                            p.persisted_node_id = Some(peer_member.clone());
                            p.description = None;
                        }
                        if let Some(store) = &mgr.ord_store {
                            if let Ok(port_i32) = i32::try_from(key.1) {
                                if let Err(err) = store.set_endpoint_node_id(
                                    key.0.clone(),
                                    port_i32,
                                    key.2,
                                    Some(peer_member.clone()),
                                ) {
                                    crate::diag::diag_eprintln!(
                                        "BFT_P2P failed to persist endpoint node_id for {}:{}: {err}",
                                        key.0,
                                        key.1
                                    );
                                }
                            }
                        }
                        let _keep = sender;
                        let wait_global = async {
                            match &mgr.global_shutdown {
                                Some(s) => s.notified().await,
                                None => std::future::pending::<()>().await,
                            }
                        };
                        tokio::select! {
                            _ = closed => {}
                            _ = peer_shutdown.notified() => {
                                conn_cancel.notify_waiters();
                                break;
                            }
                            _ = wait_global => {
                                conn_cancel.notify_waiters();
                                if let Some(c) = &mgr.consensus {
                                    c.clear_senders();
                                }
                                break;
                            }
                        }
                        backoff.on_stream_closed(
                            connected_at.elapsed(),
                            true,
                            RECONNECT_BACKOFF_RESET_COOLDOWN,
                        );
                        if let Some(p) = lock_or_recover(&mgr.endpoints, "endpoints").get_mut(&key)
                        {
                            p.state = PeerConnState::Disconnected;
                            p.active_cancel = None;
                        }
                        let delay = backoff.next_delay();
                        let wait_global = async {
                            match &mgr.global_shutdown {
                                Some(s) => s.notified().await,
                                None => std::future::pending::<()>().await,
                            }
                        };
                        tokio::select! {
                            _ = tokio::time::sleep(delay) => {}
                            _ = incoming_wake.notified() => {}
                            _ = peer_shutdown.notified() => break,
                            _ = wait_global => break,
                        }
                    }
                    Ok(OutgoingConnectResult::DuplicateExisting(peer_member)) => {
                        if let Some(p) = lock_or_recover(&mgr.endpoints, "endpoints").get_mut(&key)
                        {
                            p.associated_member = Some(peer_member.clone());
                            p.state = PeerConnState::Authenticated(peer_member.clone());
                            p.is_outgoing = false;
                            p.description = None;
                            p.active_cancel = None;
                        }
                        backoff.reset();
                        if mgr.active_incoming_watch(&peer_member).is_none() {
                            tokio::select! {
                                _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
                                _ = peer_shutdown.notified() => break,
                            }
                        }
                    }
                    Err(e) => {
                        if let Some(p) = lock_or_recover(&mgr.endpoints, "endpoints").get_mut(&key)
                        {
                            p.active_cancel = None;
                        }
                        if let Some(member) = lock_or_recover(&mgr.endpoints, "endpoints")
                            .get(&key)
                            .and_then(|p| p.associated_member.clone())
                        {
                            if mgr.active_incoming_watch(&member).is_some() {
                                backoff.reset();
                                continue;
                            }
                        }
                        let delay = backoff.next_delay();
                        if backoff.attempts() > MAX_CONNECTION_ATTEMPTS_BEFORE_WARNING {
                            crate::diag::diag_eprintln!(
                                "P2P WARN cannot connect to {} (attempt {}, retry in {delay:?}): {e}",
                                config.url(),
                                backoff.attempts()
                            );
                        } else {
                            crate::diag::diag_eprintln!(
                                "P2P cannot connect to {} (attempt {}, retry in {delay:?}): {e}",
                                config.url(),
                                backoff.attempts()
                            );
                        }
                        if let Some(p) = lock_or_recover(&mgr.endpoints, "endpoints").get_mut(&key)
                        {
                            p.state = PeerConnState::Disconnected;
                            p.description = Some(e);
                        }
                        let wait_global = async {
                            match &mgr.global_shutdown {
                                Some(s) => s.notified().await,
                                None => std::future::pending::<()>().await,
                            }
                        };
                        tokio::select! {
                            _ = tokio::time::sleep(delay) => {}
                            _ = incoming_wake.notified() => {}
                            _ = peer_shutdown.notified() => break,
                            _ = wait_global => break,
                        }
                    }
                }
            }
        });
        Ok(true)
    }

    pub fn remove_endpoint(&self, address: &str, port: u32, tls: bool) -> Result<bool, String> {
        // [CANTON-NOTE: INVARIANT] Persist removal to `ord_p2p_endpoints` BEFORE mutating in-memory
        // peer state (`P2PNetworkOutModule.scala:578-599`) so failed DB writes do not diverge from
        // runtime state and removed peers do not return after restart.
        let db_removed = if let Some(store) = &self.ord_store {
            let port_i32 = i32::try_from(port).map_err(|_| format!("invalid port: {port}"))?;
            store.remove_endpoint(address.to_string(), port_i32, tls)?
        } else {
            false
        };
        let key = (address.to_string(), port, tls);
        let removed = {
            let mut guard = self.endpoints.lock().map_err(|e| e.to_string())?;
            guard.remove(&key)
        };
        if let Some(peer) = removed {
            peer.shutdown.notify_waiters();
            Ok(true)
        } else {
            Ok(db_removed)
        }
    }

    pub fn list_configured_endpoints(&self) -> Vec<(BftPeerConfig, Option<String>)> {
        lock_or_recover(&self.endpoints, "endpoints")
            .values()
            .map(|p| {
                let id = match &p.state {
                    PeerConnState::Authenticated(m) => Some(m.clone()),
                    _ => p.persisted_node_id.clone(),
                };
                (p.config.clone(), id)
            })
            .collect()
    }

    pub fn network_status(
        &self,
        filter: Option<&[(String, u32, bool)]>,
    ) -> (Vec<PeerEndpointStatusView>, Vec<String>) {
        let mut known_auth = std::collections::BTreeSet::new();
        let mut views = Vec::new();
        {
            let guard = lock_or_recover(&self.endpoints, "endpoints");
            for (k, p) in &*guard {
                if let PeerConnState::Authenticated(m) = &p.state {
                    known_auth.insert(m.clone());
                }
                if filter.is_none_or(|f| f.is_empty() || f.contains(k)) {
                    views.push(PeerEndpointStatusView {
                        address: k.0.clone(),
                        port: k.1,
                        tls: k.2,
                        is_outgoing: p.is_outgoing,
                        state: p.state.clone(),
                        description: p.description.clone(),
                    });
                }
            }
        }
        let incoming = if filter.is_none_or(|f| f.is_empty()) {
            lock_or_recover(&self.incoming_members, "incoming_members")
                .iter()
                .filter(|id| !known_auth.contains(*id))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        (views, incoming)
    }

    pub fn authenticated_peers_count(&self) -> usize {
        let mut set = std::collections::BTreeSet::new();
        for p in lock_or_recover(&self.endpoints, "endpoints").values() {
            if let PeerConnState::Authenticated(m) = &p.state {
                set.insert(m.clone());
            }
        }
        for m in &*lock_or_recover(&self.incoming_members, "incoming_members") {
            set.insert(m.clone());
        }
        set.len()
    }

    pub fn record_incoming(&self, member: String) {
        lock_or_recover(&self.incoming_members, "incoming_members").insert(member);
    }

    pub fn remove_incoming(&self, member: &str) {
        lock_or_recover(&self.incoming_members, "incoming_members").remove(member);
    }

    pub(super) fn has_active_incoming_for(&self, member: &str) -> bool {
        lock_or_recover(&self.incoming_streams, "incoming_streams")
            .get(member)
            .is_some_and(|a| !*a.closed_rx.borrow())
    }

    fn active_incoming_watch(&self, member: &str) -> Option<tokio::sync::watch::Receiver<bool>> {
        lock_or_recover(&self.incoming_streams, "incoming_streams")
            .get(member)
            .filter(|a| !*a.closed_rx.borrow())
            .map(|a| a.closed_rx.clone())
    }

    /// Associates an authenticated incoming stream with `member` (and its advertised `endpoint_key` if
    /// configured), cancelling any redundant in-progress outgoing dial (`P2PGrpcConnectionManager.scala:164-187`).
    pub(super) fn on_incoming_authenticated(
        &self,
        member: &str,
        endpoint_key: Option<(String, u32, bool)>,
        closed_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        self.record_incoming(member.to_string());
        lock_or_recover(&self.incoming_streams, "incoming_streams")
            .insert(member.to_string(), ActiveIncoming { closed_rx });
        let mut guard = lock_or_recover(&self.endpoints, "endpoints");
        if let Some(ep_key) = &endpoint_key {
            if let Some(peer) = guard.get_mut(ep_key) {
                peer.associated_member = Some(member.to_string());
                peer.state = PeerConnState::Authenticated(member.to_string());
                peer.is_outgoing = false;
                peer.description = None;
                if let Some(cancel) = peer.active_cancel.take() {
                    cancel.notify_waiters();
                }
                peer.incoming_wake.notify_one();
            }
        }
        for (k, peer) in guard.iter_mut() {
            if endpoint_key.as_ref() != Some(k) && peer.associated_member.as_deref() == Some(member)
            {
                peer.state = PeerConnState::Authenticated(member.to_string());
                peer.is_outgoing = false;
                peer.description = None;
                if let Some(cancel) = peer.active_cancel.take() {
                    cancel.notify_waiters();
                }
                peer.incoming_wake.notify_one();
            }
        }
    }

    /// Cleans up incoming stream tracking on EOF and wakes any configured endpoint loop so it
    /// seamlessly re-dials if still configured (`P2PNetworkOutModule.scala:850-865`).
    pub(super) fn on_incoming_disconnected(
        &self,
        member: &str,
        closed_tx: &tokio::sync::watch::Sender<bool>,
    ) {
        self.remove_incoming(member);
        {
            let mut inc = lock_or_recover(&self.incoming_streams, "incoming_streams");
            let matches_current = inc
                .get(member)
                .is_some_and(|a| a.closed_rx.same_channel(&closed_tx.subscribe()));
            if matches_current {
                inc.remove(member);
            }
        }
        let mut guard = lock_or_recover(&self.endpoints, "endpoints");
        for peer in guard.values_mut() {
            if peer.associated_member.as_deref() == Some(member) && !peer.is_outgoing {
                peer.state = PeerConnState::Disconnected;
                peer.incoming_wake.notify_one();
            }
        }
    }
}

fn to_ord_endpoint(
    config: &BftPeerConfig,
    node_id: Option<String>,
) -> Result<crate::ord_store::OrdP2pEndpoint, String> {
    let port = i32::try_from(config.port).map_err(|_| format!("invalid port: {}", config.port))?;
    Ok(crate::ord_store::OrdP2pEndpoint {
        address: config.address.clone(),
        port,
        transport_security: config.tls.is_some(),
        custom_server_trust_certificates: config
            .tls
            .as_ref()
            .and_then(|t| t.custom_server_trust_pem.clone()),
        client_certificate_chain: config
            .tls
            .as_ref()
            .and_then(|t| t.client_cert_chain_pem.clone()),
        client_private_key_file: config
            .tls
            .as_ref()
            .and_then(|t| t.client_private_key_file.clone()),
        node_id,
    })
}

fn from_ord_endpoint(
    ep: crate::ord_store::OrdP2pEndpoint,
) -> Option<(BftPeerConfig, Option<String>)> {
    let port = u32::try_from(ep.port).ok()?;
    let tls = ep.transport_security.then_some(BftClientTls {
        custom_server_trust_pem: ep.custom_server_trust_certificates,
        client_cert_chain_pem: ep.client_certificate_chain,
        client_private_key_file: ep.client_private_key_file,
    });
    Some((
        BftPeerConfig {
            address: ep.address,
            port,
            tls,
        },
        ep.node_id,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_peer_manager_with_closed_store() -> Arc<BftPeerManager> {
        let registry = Arc::new(crate::onboarding::Registry::default());
        let id = crate::sequencer_identity::SequencerIdentity::generate("test-seq");
        let auth_key = Arc::new(canton_participant::topology_wire::Ed25519Key::from_seed(
            id.authentication_key.seed(),
        ));
        let authentication = Arc::new(crate::auth::Authentication::new(
            "sync::ns::37-0".into(),
            Arc::clone(&registry),
        ));
        let outgoing = Arc::new(Outgoing {
            member: id.member(),
            authentication,
            authentication_key: auth_key,
            physical_synchronizer_id: "sync::ns::37-0".into(),
            own_address: "127.0.0.1".into(),
            own_port: 31000,
            own_tls: None,
            registry,
            consensus: None,
            admin_url: String::new(),
        });
        let closed_store = Arc::new(crate::ord_store::OrdStore::closed_for_test());
        BftPeerManager::new(outgoing, None, Some(closed_store), None)
    }

    #[tokio::test]
    async fn add_and_remove_endpoint_propagate_store_errors_without_mutating_memory() {
        let mgr = test_peer_manager_with_closed_store();
        let ep = BftPeerConfig::from_url("http://127.0.0.1:31001").expect("url");

        // add_endpoint must fail when store fails, leaving in-memory endpoints empty.
        let add_err = mgr
            .add_endpoint(ep.clone())
            .expect_err("closed store must fail add_endpoint");
        assert!(add_err.contains("closed"), "{add_err}");
        assert!(mgr.list_configured_endpoints().is_empty());

        // Non-persisted endpoint added in memory; remove_endpoint must fail on closed store
        // BEFORE removing it from memory.
        assert!(mgr
            .add_endpoint_with_state(ep.clone(), std::time::Duration::from_secs(60), false, None)
            .expect("in-memory insert"));
        assert_eq!(mgr.list_configured_endpoints().len(), 1);

        let rem_err = mgr
            .remove_endpoint("127.0.0.1", 31001, false)
            .expect_err("closed store must fail remove_endpoint");
        assert!(rem_err.contains("closed"), "{rem_err}");
        assert_eq!(
            mgr.list_configured_endpoints().len(),
            1,
            "in-memory peer must remain intact when store removal fails"
        );

        let sync_err = mgr
            .sync_initial_endpoints(vec![ep], true)
            .expect_err("closed store must fail sync_initial_endpoints");
        assert!(sync_err.contains("closed"), "{sync_err}");
    }
}
