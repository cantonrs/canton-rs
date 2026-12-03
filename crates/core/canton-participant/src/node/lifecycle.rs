use super::{
    contract_line, parse_dar_package_names, replay_contracts_with_len,
    replay_unassignments_with_len, split_qualified, stored_from, unassignment_line, Board,
    LateFate, Node, ReassignmentDone, CONTRACTS_JOURNAL, UNASSIGNED_JOURNAL,
};
use crate::participant_runtime::{Config, Runtime};
use crate::sequencer_connect::{
    ReconnectPolicy, SequencerConnect, SequencerTransportConfig, Token,
    SUPPORTED_SEQUENCER_PROTOCOL_VERSIONS,
};
use crate::state_store::{FileStore, StateStore};
use crate::submit::{Context, Peer, StoredContract};
use crate::topology_wire::{Ed25519Key, ParticipantIdentity};
use crate::view_acs::Timeouts;
use crate::view_conformance::{open_instance, Engine, OpenedContract};
use lf_eval::World;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long a joining node waits for its boot packages' vetting to take effect in the topology it follows.
const BOOT_VETTING_TIMEOUT: Duration = Duration::from_secs(30);

/// Loads `contracts.journal` and atomically truncates any unterminated trailing line left by a
/// crash or failed append rollback before further appends can concatenate onto it (U-67).
pub(super) fn open_contracts_journal(
    store: &dyn StateStore,
) -> Result<BTreeMap<String, StoredContract>, String> {
    let text = store.read(CONTRACTS_JOURNAL)?.unwrap_or_default();
    let (contracts, good) = replay_contracts_with_len(&text);
    if good < text.len() {
        // [CANTON-NOTE: INVARIANT] Mirrors `view_acs::Ledger::open_in`: cut the incomplete tail
        // atomically before any subsequent `append` lands on the same line and hides a `-\t<cid>`
        // or `+\t...` record.
        store.write(CONTRACTS_JOURNAL, &text[..good])?;
    }
    Ok(contracts)
}

/// Loads `unassigned.journal` and atomically truncates any unterminated trailing line left by a
/// crash or failed append rollback before further appends can concatenate onto it (U-67).
pub(super) fn open_unassigned_journal(
    store: &dyn StateStore,
) -> Result<BTreeMap<String, (ReassignmentDone, String, String)>, String> {
    let text = store.read(UNASSIGNED_JOURNAL)?.unwrap_or_default();
    let (unassigned, good) = replay_unassignments_with_len(&text);
    if good < text.len() {
        // [CANTON-NOTE: INVARIANT] Mirrors `view_acs::Ledger::open_in`: cut the incomplete tail
        // atomically before any subsequent `append` lands on the same line and hides a `-\t<rid>`
        // or `+\t...` record.
        store.write(UNASSIGNED_JOURNAL, &text[..good])?;
    }
    Ok(unassigned)
}

impl Node {
    /// A node that continues from `start_cursor` (the sequencing time after which it reads events) on the synchronizer `physical`, running the
    /// package of `dar`. The topology is downloaded and followed.
    pub fn open(
        identity: ParticipantIdentity,
        client: SequencerConnect,
        token: Token,
        physical: &str,
        dar: &Path,
        start_cursor: i64,
    ) -> Result<Self, String> {
        Self::open_in(identity, client, token, physical, dar, start_cursor, None)
    }

    /// Like [`Node::open`], with the node's state kept in `state_dir` when given (see [`Node::open_with`]).
    #[allow(
        clippy::too_many_arguments,
        reason = "wire builders and state handlers pass explicit field arguments directly"
    )]
    pub fn open_in(
        identity: ParticipantIdentity,
        client: SequencerConnect,
        token: Token,
        physical: &str,
        dar: &Path,
        start_cursor: i64,
        state_dir: Option<&Path>,
    ) -> Result<Self, String> {
        let store = match state_dir {
            Some(dir) => Some(FileStore::new(dir)? as Arc<dyn StateStore>),
            None => None,
        };
        Self::open_with(identity, client, token, physical, dar, start_cursor, store)
    }

    /// Like [`Node::open`], with the node's state kept in `store` when given (a directory or a database): the runtime's contract set, the cursor in
    /// the sequencer's events and the topology it followed (`Runtime::open_in`), and the contracts this node can exercise. A store that holds state
    /// continues where that state stopped (`start_cursor` is then not used).
    #[allow(
        clippy::too_many_arguments,
        reason = "wire builders and state handlers pass explicit field arguments directly"
    )]
    pub fn open_with(
        identity: ParticipantIdentity,
        client: SequencerConnect,
        token: Token,
        physical: &str,
        dar: &Path,
        start_cursor: i64,
        store: Option<Arc<dyn StateStore>>,
    ) -> Result<Self, String> {
        Self::open_with_opt_dar(
            identity,
            client,
            token,
            physical,
            Some(dar),
            start_cursor,
            store,
        )
    }

    /// Like [`Node::open_with`], allowing `dar` to be `None` so a participant can join a synchronizer
    /// with an empty package store and accept DAR uploads dynamically (`M-001`).
    #[allow(
        clippy::too_many_arguments,
        reason = "wire builders and state handlers pass explicit field arguments directly"
    )]
    pub fn open_with_opt_dar(
        identity: ParticipantIdentity,
        client: SequencerConnect,
        token: Token,
        physical: &str,
        dar: Option<&Path>,
        start_cursor: i64,
        store: Option<Arc<dyn StateStore>>,
    ) -> Result<Self, String> {
        let config = Config {
            member: identity.member(),
            encryption_fingerprint: identity.encryption_fingerprint(),
            encryption_secret: *identity.encryption_secret(),
            hosted_parties: Vec::new(),
            timeouts: Timeouts::default(),
            submitter_keys: Vec::new(),
            mediator_keys: Vec::new(),
            peer_encryption_keys: Default::default(),
            physical_synchronizer_id: physical.to_string(),
            follow_topology: true,
            topology_change_delay_micros: 250_000,
        };
        let (engine, world, boot_package_ids, package_names_by_id) = match dar {
            Some(dar_path) => {
                let engine = Engine::load(dar_path)?;
                let world = World::open(dar_path).map_err(|e| e.to_string())?;
                let boot_package_ids: BTreeSet<String> = world.package_ids().into_iter().collect();
                let mut package_names_by_id = BTreeMap::new();
                parse_dar_package_names(dar_path, &mut package_names_by_id)?;
                (engine, world, boot_package_ids, package_names_by_id)
            }
            None => (
                Engine::empty(),
                World::empty(),
                BTreeSet::new(),
                BTreeMap::new(),
            ),
        };
        // [CANTON-NOTE: SEMANTICS] The state is the state **of one synchronizer**: its cursor is a time of that synchronizer's events and its
        // contracts are the ones it judged. State kept for another synchronizer is refused rather than mixed with this one's.
        if let Some(store) = &store {
            match store.read("synchronizer")?.map(|t| t.trim().to_string()) {
                Some(kept) if kept != physical => {
                    return Err(format!(
                        "the state in the {} belongs to the synchronizer {kept}, not {physical}",
                        store.describe()
                    ))
                }
                Some(_) => {}
                None => store.write("synchronizer", &format!("{physical}\n"))?,
            }
        }
        // a sequencer that restarted keeps no tokens: the node authenticates again by itself when its token is refused
        let mut client = client;
        let auth_seed = identity.sequencer_auth_key.seed();
        client.set_reauth(
            &identity.member(),
            physical,
            Box::new(move |hash| Ed25519Key::from_seed(auth_seed).sign_bytes(hash)),
        );
        if client.reconnect_policy().is_none() {
            client.set_reconnect_policy(ReconnectPolicy::default());
        }
        let mut runtime = Runtime::open_in(config, engine, store.clone(), start_cursor)?;
        runtime.trust_own_submissions(
            canton_algo::member_signature::own_ed25519_key(&identity.signing_key.spki_der)
                .map_err(|e| format!("the signing key is not an Ed25519 key: {e:?}"))?,
            &identity.uid(),
        );
        let mut node = Node {
            runtime,
            last_notes: Vec::new(),
            identity,
            client,
            token,
            physical: physical.to_string(),
            mediator_group: 0,
            user_id: "rust-user".to_string(),
            world,
            vetted_package_ids: boot_package_ids,
            package_names_by_id,
            contracts: BTreeMap::new(),
            unassigned: BTreeMap::new(),
            store: None,
            directory: BTreeMap::new(),
            board: Arc::new(Board::default()),
            most_in_flight: 0,
            remote: Vec::new(),
            topology_remote: Vec::new(),
            late: Vec::new(),
            clock: crate::sequencer_time::TimeKeeper::new(Instant::now(), start_cursor),
        };
        if let Some(store) = store {
            node.contracts = open_contracts_journal(store.as_ref())?;
            node.unassigned = open_unassigned_journal(store.as_ref())?;
            node.store = Some(store);
            node.reconcile_contracts()?;
        }
        node.clock = crate::sequencer_time::TimeKeeper::new(Instant::now(), node.runtime.cursor());
        // [CANTON-NOTE: SEMANTICS] The fates decided before a restart and not handed over yet are handed over now: nobody waits for them.
        // [CANTON-NOTE: SEMANTICS] P-13: an approval whose transaction was applied and not shown before the restart is handed over with it.
        let mut unshown: BTreeMap<i64, crate::view_acs::Applied> = node
            .runtime
            .unshown_applied()
            .into_iter()
            .map(|a| (a.request_id, a))
            .collect();
        for settled in node.runtime.in_flight.settled_unawaited() {
            let transaction = settled
                .request_id
                .and_then(|r| unshown.remove(&r))
                .map(|a| node.show(a))
                .transpose()?;
            node.late.push(LateFate {
                settled,
                transaction,
            });
        }
        node.runtime.load_topology(&mut node.client, &node.token)?;
        // [CANTON-NOTE: SEMANTICS] Once this participant has published a `VettedPackages` mapping on this synchronizer
        // (`vetted_serial_of.is_some()`, including after a `REMOVE` where `vetted_packages_of` is `None`), topology state is
        // authoritative across restarts (U-61 review R1-F3). Replacing `vetted_package_ids` rather than unioning with
        // `boot_package_ids` ensures operator unvetting survives restart AND later `upload_and_vet_loaded_dar` calls.
        if node
            .runtime
            .vetted_serial_of(&node.identity.uid())
            .is_some()
        {
            node.vetted_package_ids = node
                .runtime
                .vetted_packages_of(&node.identity.uid())
                .unwrap_or_default();
        }
        // [CANTON-NOTE: INVARIANT] A node opening on a synchronizer for the first time (`vetted_serial_of == None`) publishes the
        // packages it was started with (U-61). Holding a package is not vetting it: every participant judges a request by the
        // `VettedPackages` the topology holds for its informee participants (`UsableSynchronizers.checkPackagesVetted`,
        // `ModelConformanceChecker`: `UnvettedPackages`). A restart never alters operator-managed vetting (U-61 C3).
        // [CANTON-NOTE: LIMITATION] Unlike official Canton, `Node::open_with` waits up to `BOOT_VETTING_TIMEOUT` for the first-join
        // vetting transaction to become effective in topology state and returns `Err` on timeout (fail-closed).
        if node.runtime.topology().is_some() {
            node.vet_loaded_packages(BOOT_VETTING_TIMEOUT)?;
        }
        Ok(node)
    }

    /// Adds a contract this node can exercise (and keeps it durably before updating memory, when the node has a state store).
    pub(super) fn remember(&mut self, stored: StoredContract) -> Result<(), String> {
        if let Some(store) = &self.store {
            store
                .append(CONTRACTS_JOURNAL, &contract_line(&stored))
                .map_err(|e| self.board.note_storage_fault(&e))?;
        }
        self.contracts
            .insert(stored.contract_id_hex.clone(), stored);
        Ok(())
    }

    /// Makes a contract that was created elsewhere (on an official participant's database: `--official-pg-url`) one this node can exercise. It is not written
    /// to the node's journal: the official database is read again at every start.
    ///
    /// [CANTON-NOTE: SEMANTICS] The node judges a view that exercises the contract by the instance it holds, with the salt the contract was created with, so
    /// the contract id's authentication (`Unicum`) is checked as for any contract; the synchronizer never saw its creation, which a Canton synchronizer
    /// does not need to (a contract can arrive by an assignment).
    pub fn adopt_instance(&mut self, instance: &[u8]) -> Result<(), String> {
        let opened = open_instance(&self.runtime.engine, instance)?;
        self.contracts
            .entry(opened.contract_id.clone())
            .or_insert_with(|| stored_from(&opened, instance));
        Ok(())
    }

    /// Keeps an approved unassignment until its assignment is approved (and across a restart of the node), failing closed without mutating memory if persistence fails.
    pub(super) fn remember_unassignment(
        &mut self,
        done: &ReassignmentDone,
        target: &str,
    ) -> Result<(), String> {
        if let Some(store) = &self.store {
            store
                .append(
                    UNASSIGNED_JOURNAL,
                    &unassignment_line(done, &self.physical, target),
                )
                .map_err(|e| self.board.note_storage_fault(&e))?;
        }
        self.unassigned.insert(
            done.reassignment_id.clone(),
            (done.clone(), self.physical.clone(), target.to_string()),
        );
        Ok(())
    }

    /// The assignment of `reassignment_id` was approved on the target: the unassignment is no longer pending.
    /// Persists the removal line before mutating in-memory state so journal errors fail closed.
    pub fn forget_unassignment(&mut self, reassignment_id: &str) -> Result<(), String> {
        if self.unassigned.contains_key(reassignment_id) {
            if let Some(store) = &self.store {
                store
                    .append(UNASSIGNED_JOURNAL, &format!("-\t{reassignment_id}"))
                    .map_err(|e| self.board.note_storage_fault(&e))?;
            }
            self.unassigned.remove(reassignment_id);
        }
        Ok(())
    }

    /// The unassignments this node submitted that no assignment has completed (kept across a restart): each with this node's synchronizer (the
    /// source) and the synchronizer it was unassigned to (the target).
    pub fn pending_unassignments(&self) -> Vec<(ReassignmentDone, String, String)> {
        self.unassigned.values().cloned().collect()
    }

    /// Drops a contract that was consumed, persisting the removal line before mutating in-memory state so journal errors fail closed.
    pub(super) fn forget(&mut self, id: &str) -> Result<(), String> {
        if self.contracts.contains_key(id) {
            if let Some(store) = &self.store {
                store
                    .append(CONTRACTS_JOURNAL, &format!("-\t{id}"))
                    .map_err(|e| self.board.note_storage_fault(&e))?;
            }
            self.contracts.remove(id);
        }
        Ok(())
    }

    /// The serialized instance of a contract this node created or was told of (as its views carry it), by hex contract id.
    pub fn instance_bytes(&self, contract_id_hex: &str) -> Option<Vec<u8>> {
        self.contracts
            .get(contract_id_hex)
            .map(|c| c.instance.clone())
    }

    /// The contracts this node knows to be active, read for display: what a service rebuilds its view from after a restart.
    pub fn known_contracts(&self) -> Vec<OpenedContract> {
        self.contracts
            .values()
            .filter_map(|c| open_instance(&self.runtime.engine, &c.instance).ok())
            .collect()
    }

    /// A node with new keys named `name` that registers with the synchronizer behind the sequencer at `url`, authenticates, waits for its
    /// registration to be broadcast and opens from there. The synchronizer's uid is the physical id without its protocol suffix.
    pub fn connect(url: &str, name: &str, dar: &Path) -> Result<Self, String> {
        Self::connect_in(url, name, dar, None)
    }

    /// Like [`Node::connect`], with the node's state kept in `state_dir` (see [`Node::open_in`]).
    ///
    /// [CANTON-NOTE: SEMANTICS] The identity is kept in `state_dir/identity`: a process that is started again with the same directory is the **same
    /// participant**: it authenticates with its old keys (the synchronizer already knows it, so it does not register again) and continues from
    /// the state the directory holds. A directory without an identity starts a new participant.
    pub fn connect_in(
        url: &str,
        name: &str,
        dar: &Path,
        state_dir: Option<&Path>,
    ) -> Result<Self, String> {
        let store = match state_dir {
            Some(dir) => Some(FileStore::new(dir)? as Arc<dyn StateStore>),
            None => None,
        };
        Self::connect_with(url, name, dar, store)
    }

    /// Like [`Node::connect`], with the node's state (and its identity) kept in `store`, a directory or a database.
    pub fn connect_with(
        url: &str,
        name: &str,
        dar: &Path,
        store: Option<Arc<dyn StateStore>>,
    ) -> Result<Self, String> {
        Self::connect_with_opt_dar(url, name, Some(dar), store)
    }

    /// Like [`Node::connect_with`], allowing `dar` to be `None` for zero-DAR participant boot (`M-001`).
    pub fn connect_with_opt_dar(
        url: &str,
        name: &str,
        dar: Option<&Path>,
        store: Option<Arc<dyn StateStore>>,
    ) -> Result<Self, String> {
        Self::connect_with_opt_dar_and_transport(url, name, dar, store, None)
    }

    /// Like [`Node::connect_with_opt_dar`], using an explicit [`SequencerTransportConfig`] for custom-CA TLS,
    /// SNI domain override, HTTP/2 keepalive, or message size limits (`S-DEVNET-001`).
    pub fn connect_with_opt_dar_and_transport(
        url: &str,
        name: &str,
        dar: Option<&Path>,
        store: Option<Arc<dyn StateStore>>,
        transport: Option<SequencerTransportConfig>,
    ) -> Result<Self, String> {
        let (identity, restored) = match &store {
            Some(store) => {
                let kept = store
                    .read("identity")?
                    .and_then(|t| ParticipantIdentity::from_text(&t));
                match kept {
                    Some(identity) => (identity, true),
                    None => {
                        let identity = ParticipantIdentity::generate(name);
                        if !store.create_new("identity", &identity.to_text())? {
                            return Err(format!(
                                "the identity kept in the {} is damaged",
                                store.describe()
                            ));
                        }
                        (identity, false)
                    }
                }
            }
            None => (ParticipantIdentity::generate(name), false),
        };
        Self::connect_as_opt_dar_and_transport(identity, restored, url, dar, store, transport)
    }

    /// Joins the synchronizer at `url` as `identity` (`restored`: the identity was a member before, it may already be registered there) and
    /// opens a node with its state in `store`. One identity can join several synchronizers, one node each ([`crate::multi_node`]).
    pub fn connect_as(
        identity: ParticipantIdentity,
        restored: bool,
        url: &str,
        dar: &Path,
        store: Option<Arc<dyn StateStore>>,
    ) -> Result<Self, String> {
        Self::connect_as_opt_dar(identity, restored, url, Some(dar), store)
    }

    /// Like [`Node::connect_as`], allowing `dar` to be `None` for zero-DAR participant boot (`M-001`).
    pub fn connect_as_opt_dar(
        identity: ParticipantIdentity,
        restored: bool,
        url: &str,
        dar: Option<&Path>,
        store: Option<Arc<dyn StateStore>>,
    ) -> Result<Self, String> {
        Self::connect_as_opt_dar_and_transport(identity, restored, url, dar, store, None)
    }

    /// Like [`Node::connect_as_opt_dar`], using an explicit [`SequencerTransportConfig`] (`S-DEVNET-001`).
    pub fn connect_as_opt_dar_and_transport(
        identity: ParticipantIdentity,
        restored: bool,
        url: &str,
        dar: Option<&Path>,
        store: Option<Arc<dyn StateStore>>,
        transport: Option<SequencerTransportConfig>,
    ) -> Result<Self, String> {
        use crate::sequencer_connect::AuthKey;
        let mut client = match transport {
            Some(cfg) => SequencerConnect::connect_with_config(url, cfg),
            None => SequencerConnect::connect(url),
        }
        .map_err(|e| e.to_string())?;
        let synchronizer = client.synchronizer_id().map_err(|e| e.to_string())?;
        // the crypto handshake comes before the participant tells the synchronizer who it is (`GrpcSynchronizerRegistry`)
        let required = client.required_schemes().map_err(|e| e.to_string())?;
        crate::crypto_handshake::validate(&required)?;
        let physical = synchronizer.physical_synchronizer_id;
        let uid = physical
            .rsplit_once("::")
            .map(|(uid, _)| uid.to_string())
            .ok_or_else(|| format!("not a physical synchronizer id: {physical}"))?;
        // an identity that was kept is a member already; a synchronizer that does not know it (a new one) is told who it is
        let known = restored
            && client
                .challenge(&identity.member(), SUPPORTED_SEQUENCER_PROTOCOL_VERSIONS)
                .is_ok();
        if !known {
            client
                .register_onboarding(
                    &identity.member(),
                    &physical,
                    identity.onboarding_transactions(&uid),
                )
                .map_err(|e| e.to_string())?;
        }
        // [CANTON-NOTE: SEMANTICS] The registration is processed by the synchronizer after the call returns: until then the sequencer answers a
        // challenge with "access is disabled". The official synchronizer needs a moment (measured: the tests of `sequencer_connect.rs` ask for
        // the challenge again every half second for up to 30 seconds); the Rust one is instant.
        let mut challenge = None;
        let mut last = String::new();
        for _ in 0..60 {
            match client.challenge(&identity.member(), SUPPORTED_SEQUENCER_PROTOCOL_VERSIONS) {
                Ok(c) => {
                    challenge = Some(c);
                    break;
                }
                Err(e) => {
                    last = e.to_string();
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
        }
        let challenge =
            challenge.ok_or_else(|| format!("the member never became a member: {last}"))?;
        let signature = identity.sequencer_auth_key.sign_bytes(
            &AuthKey::challenge_hash(&challenge.nonce, &physical)
                .map_err(|e| format!("the challenge hash: {e:?}"))?,
        );
        let token = client
            .authenticate(&identity.member(), &challenge.nonce, signature)
            .map_err(|e| e.to_string())?;
        // [CANTON-NOTE: SEMANTICS] The node reads on from the sequencer's current time: the official sequencer cannot serve a subscription from at or
        // before the member's registration (`EventsUnavailableForTimestamp`, measured), so the registration's own events are not read; what
        // they changed is in the topology state the node downloads when it opens.
        let cursor = client
            .sequencer_time(&identity.member(), &physical, Some(&token))
            .map_err(|e| e.to_string())?
            .unwrap_or(-1);
        Node::open_with_opt_dar(identity, client, token, &physical, dar, cursor, store)
    }

    /// Configures the automatic sequencer reconnection/backoff policy on this node's client (`S-DEVNET-005`).
    pub fn set_reconnect_policy(&mut self, policy: ReconnectPolicy) {
        self.client.set_reconnect_policy(policy);
    }

    /// The participant that hosts `party` when it is not this one (its member id and encryption key).
    pub fn add_peer(&mut self, party: &str, peer: Peer) {
        self.directory.insert(party.to_string(), peer);
    }

    /// The parties this node hosts, as the topology says.
    pub fn hosted(&self) -> &[String] {
        &self.runtime.config.hosted_parties
    }

    /// Whether this node's view of the ledger has the contract active.
    pub fn is_active(&self, contract_id_hex: &str) -> bool {
        self.runtime.ledger.is_active(contract_id_hex)
    }

    pub(super) fn me(&self) -> Peer {
        Peer {
            member: self.identity.member(),
            encryption_spki: self.identity.encryption_spki().to_vec(),
            fingerprint: self.identity.encryption_fingerprint(),
        }
    }

    /// The participants that must receive a request about `parties`: the node itself for those it hosts, the directory for the rest.
    /// The participants that host `party`, with their encryption keys (the submitter itself for a party it hosts).
    pub(super) fn peers_of_party(&self, party: &String) -> Result<Vec<Peer>, String> {
        let me = self.identity.member();
        let mut found: Vec<Peer> = if self.runtime.config.hosted_parties.contains(party) {
            vec![self.me()]
        } else if let Some(peer) = self.directory.get(party) {
            vec![peer.clone()]
        } else {
            Vec::new()
        };
        // [CANTON-NOTE: SEMANTICS] The participants that host a party are found in the topology the node follows, with their encryption
        // keys. Every host receives the request, whatever its permission, because an observing participant has to learn the contract as
        // well. That holds for a party this node hosts **together with another participant** too: a view's recipients are every active
        // participant of its informees (`Witnesses.toRecipients` → `activeParticipantsOfParties`; `RecipientsValidator` checks the same),
        // so the co-host receives the view and confirms its share of the party (S-G11-001: p1 confirms JSON API transactions this way).
        for (member, _, key) in self.runtime.hosts_of(party) {
            if member == me || found.iter().any(|p| p.member == member) {
                continue;
            }
            if let Some(k) = key {
                found.push(Peer {
                    member,
                    encryption_spki: k.spki,
                    fingerprint: k.fingerprint,
                });
            }
        }
        if found.is_empty() {
            return Err(format!("no participant is known to host {party}"));
        }
        Ok(found)
    }

    /// Refuses to submit for `act_as` unless this participant may ([`crate::routing::check_submitters`]).
    ///
    /// [CANTON-NOTE: LIMITATION] A node that follows no topology (configured by hand) does not know the hosting and lets it through.
    /// Canton leaves the parties that signed externally out of this check (`TransactionRoutingProcessor`: `actAs` minus the external
    /// signatures' parties); a node sends no external authorization, so a party hosted here without submission permission is refused.
    pub(super) fn check_submitters(&self, act_as: &[String]) -> Result<(), String> {
        match self.runtime.topology() {
            Some(tracker) => crate::routing::check_submitters(act_as, &self.identity.uid(), &|p| {
                tracker.hosts_of(p)
            }),
            None if self.runtime.config.follow_topology => Err(
                "topology tracking is enabled (follow_topology=true) but topology state has not been loaded"
                    .to_string(),
            ),
            None => Ok(()),
        }
    }

    pub(super) fn hosts_of(&self, parties: &[String]) -> Result<Vec<Peer>, String> {
        let mut hosts: Vec<Peer> = Vec::new();
        for party in parties {
            for peer in self.peers_of_party(party)? {
                if !hosts.iter().any(|h| h.member == peer.member) {
                    hosts.push(peer);
                }
            }
        }
        // the submitter always receives its own request: its admin party has to confirm it
        if !hosts.iter().any(|h| h.member == self.identity.member()) {
            hosts.push(self.me());
        }
        Ok(hosts)
    }

    pub(super) fn context(&self) -> Context<'_> {
        Context {
            identity: &self.identity,
            synchronizer: &self.physical,
            mediator_group: self.mediator_group,
            user_id: &self.user_id,
        }
    }

    pub(super) fn now(&mut self) -> Result<i64, String> {
        // During BFT epoch 0 blocks 0..N-1 (before any canonical commit set carries a wall-clock timestamp), wait briefly for wall-clock BFT time so `max_sequencing_time` is valid.
        for _ in 0..200 {
            if let Some(t) = self
                .client
                .sequencer_time(&self.identity.member(), &self.physical, Some(&self.token))
                .map_err(|e| e.to_string())?
            {
                if t >= 1_000_000_000 {
                    return Ok(t);
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err("the sequencer reports no wall-clock time".to_string())
    }

    /// The sequencer's current time (microseconds).
    pub fn current_time(&mut self) -> Result<i64, String> {
        self.now()
    }

    /// Queries the sequencer read-only for this participant member's live traffic state at `at_micros`
    /// (`GetTrafficStateForMember`, `S-SIM-004` `L2`).
    pub fn member_traffic_state(
        &mut self,
        at_micros: i64,
    ) -> Result<crate::sequencer_connect::TrafficFigures, String> {
        let member = self.identity.member();
        self.client
            .traffic_state(&member, &self.physical, &self.token, &member, at_micros)
            .map_err(|e| e.to_string())
    }

    /// Sends the requests built from now on to mediator group `group` (0 unless set).
    pub fn use_mediator_group(&mut self, group: u32) {
        self.mediator_group = group;
    }

    /// Returns the known package name for `package_id` (populated from boot and uploaded DARs).
    pub fn package_name_of(&self, package_id: &str) -> Option<&str> {
        self.package_names_by_id.get(package_id).map(String::as_str)
    }

    pub(super) fn resolve_template<'a>(
        &self,
        template: &'a str,
    ) -> Result<(String, &'a str, &'a str), String> {
        let (hint, module, name) = split_qualified(template)?;
        let package_id = match hint {
            Some(pkg) => {
                if !self.world.has_package(pkg) {
                    return Err(format!("unknown package id {pkg}"));
                }
                pkg.to_string()
            }
            None => self
                .world
                .template_package(None, module, name)
                .ok_or_else(|| format!("unknown template {module}:{name}"))?,
        };
        Ok((package_id, module, name))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        contract_line, replay_contracts_with_len, replay_unassignments_with_len, unassignment_line,
        Board, Node, ReassignmentDone, SharedNode, Verdict, CONTRACTS_JOURNAL, UNASSIGNED_JOURNAL,
    };
    use super::{open_contracts_journal, open_unassigned_journal};
    use crate::participant_runtime::{Config, Runtime};
    use crate::sequencer_connect::{SequencerConnect, Token};
    use crate::sequencer_time::TimeKeeper;
    use crate::state_store::{FileStore, StateStore};
    use crate::submit::StoredContract;
    use crate::topology_wire::ParticipantIdentity;
    use crate::view_acs::{Applied, Timeouts};
    use crate::view_conformance::Engine;
    use lf_eval::World;
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    fn temp_dir(label: &str) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "oltenrs_lifecycle_{label}_{}_{}_{}",
            std::process::id(),
            seq,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_contract(id: &str) -> StoredContract {
        StoredContract {
            contract_id_hex: id.to_string(),
            instance: vec![0xde, 0xad, 0xbe, 0xef],
            package_id: "aa".repeat(32),
            module: vec!["AssetHolding".to_string()],
            name: vec!["AssetHolding".to_string()],
            signatories: vec!["alice::1220aa".to_string()],
            stakeholders: vec!["alice::1220aa".to_string(), "bob::1220bb".to_string()],
        }
    }

    fn sample_unassignment(rid: &str, request_id: i64, counter: i64) -> ReassignmentDone {
        ReassignmentDone {
            verdict: Verdict::Approved,
            request_id: Some(request_id),
            reassignment_id: rid.to_string(),
            counter,
            instance: vec![0xca, 0xfe, 0xba, 0xbe],
        }
    }

    struct ToggleFailStore {
        inner: Arc<FileStore>,
        fail_appends: AtomicBool,
    }

    impl ToggleFailStore {
        fn new(inner: Arc<FileStore>, fail_appends: bool) -> Arc<Self> {
            Arc::new(Self {
                inner,
                fail_appends: AtomicBool::new(fail_appends),
            })
        }

        fn set_fail_appends(&self, fail: bool) {
            self.fail_appends.store(fail, Ordering::SeqCst);
        }
    }

    impl StateStore for ToggleFailStore {
        fn read(&self, key: &str) -> Result<Option<String>, String> {
            self.inner.read(key)
        }

        fn write(&self, key: &str, text: &str) -> Result<(), String> {
            self.inner.write(key, text)
        }

        fn append(&self, key: &str, line: &str) -> Result<(), String> {
            if self.fail_appends.load(Ordering::SeqCst) {
                return Err(format!(
                    "append refused for poisoned key {key:?}: injected journal append failure"
                ));
            }
            self.inner.append(key, line)
        }

        fn create_new(&self, key: &str, text: &str) -> Result<bool, String> {
            self.inner.create_new(key, text)
        }

        fn describe(&self) -> String {
            self.inner.describe()
        }
    }

    fn test_node(store: Arc<dyn StateStore>) -> Node {
        let identity = ParticipantIdentity::generate("u67-unit");
        let physical = "synca::1220aa::37-0".to_string();
        let config = Config {
            member: identity.member(),
            encryption_fingerprint: identity.encryption_fingerprint(),
            encryption_secret: *identity.encryption_secret(),
            hosted_parties: Vec::new(),
            timeouts: Timeouts::default(),
            submitter_keys: Vec::new(),
            mediator_keys: Vec::new(),
            peer_encryption_keys: Default::default(),
            physical_synchronizer_id: physical.clone(),
            follow_topology: false,
            topology_change_delay_micros: 250_000,
        };
        let runtime = Runtime::open_in(config, Engine::empty(), None, 0).expect("open runtime");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind dummy port");
        let port = listener.local_addr().expect("local addr").port();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming().flatten() {
                held.push(stream);
            }
        });
        let client =
            SequencerConnect::connect(&format!("http://127.0.0.1:{port}")).expect("lazy connect");
        Node {
            runtime,
            last_notes: Vec::new(),
            identity,
            client,
            token: Token {
                token: vec![1],
                expires_at_seconds: i64::MAX,
            },
            physical,
            mediator_group: 0,
            user_id: "u67-user".to_string(),
            world: World::empty(),
            vetted_package_ids: BTreeSet::new(),
            package_names_by_id: BTreeMap::new(),
            contracts: BTreeMap::new(),
            unassigned: BTreeMap::new(),
            store: Some(store),
            directory: BTreeMap::new(),
            board: Arc::new(Board::default()),
            most_in_flight: 0,
            remote: Vec::new(),
            topology_remote: Vec::new(),
            late: Vec::new(),
            clock: TimeKeeper::new(Instant::now(), 0),
        }
    }

    #[test]
    fn u67_contracts_journal_open_truncates_partial_tail_so_subsequent_archive_persists() {
        let dir = temp_dir("u67_contracts_tail");
        let store = FileStore::new(&dir).unwrap();
        let c1 = sample_contract("00cid1");
        let c2 = sample_contract("00cid2");
        let valid_prefix = format!("{}\n{}\n", contract_line(&c1), contract_line(&c2));
        let crashed = format!("{valid_prefix}+\ttruncated-without-newline");
        std::fs::write(dir.join(CONTRACTS_JOURNAL), &crashed).unwrap();

        let opened = open_contracts_journal(store.as_ref()).expect("open contracts journal");
        assert!(opened.contains_key("00cid1"));
        assert!(opened.contains_key("00cid2"));
        assert_eq!(
            store.read(CONTRACTS_JOURNAL).unwrap().as_deref(),
            Some(valid_prefix.as_str()),
            "open_contracts_journal must atomically truncate the incomplete trailing line"
        );

        // Attach to a real Node, archive `00cid1`, and verify a fresh re-open keeps `00cid1` archived.
        let mut node = test_node(Arc::clone(&store) as Arc<dyn StateStore>);
        node.contracts = opened;
        node.forget("00cid1").expect("forget c1");

        let reopened_store = FileStore::new(&dir).unwrap();
        let reopened =
            open_contracts_journal(reopened_store.as_ref()).expect("re-open contracts journal");
        assert!(
            !reopened.contains_key("00cid1"),
            "00cid1 must stay archived and never resurrect after tail-truncated recovery"
        );
        assert!(
            reopened.contains_key("00cid2"),
            "valid record 00cid2 must survive tail truncation and subsequent delete"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn u67_unassigned_journal_open_truncates_partial_tail_so_subsequent_remove_persists() {
        let dir = temp_dir("u67_unassigned_tail");
        let store = FileStore::new(&dir).unwrap();
        let u1 = sample_unassignment("rid-1", 100, 1);
        let u2 = sample_unassignment("rid-2", 200, 2);
        let source = "synca::1220aa::37-0";
        let target = "syncb::1220bb::37-0";
        let valid_prefix = format!(
            "{}\n{}\n",
            unassignment_line(&u1, source, target),
            unassignment_line(&u2, source, target)
        );
        let crashed = format!("{valid_prefix}+\ttruncated-rid-without-newline");
        std::fs::write(dir.join(UNASSIGNED_JOURNAL), &crashed).unwrap();

        let opened = open_unassigned_journal(store.as_ref()).expect("open unassigned journal");
        assert!(opened.contains_key("rid-1"));
        assert!(opened.contains_key("rid-2"));
        assert_eq!(
            store.read(UNASSIGNED_JOURNAL).unwrap().as_deref(),
            Some(valid_prefix.as_str()),
            "open_unassigned_journal must atomically truncate the incomplete trailing line"
        );

        let mut node = test_node(Arc::clone(&store) as Arc<dyn StateStore>);
        node.unassigned = opened;
        node.forget_unassignment("rid-1").expect("forget rid-1");

        let reopened_store = FileStore::new(&dir).unwrap();
        let reopened =
            open_unassigned_journal(reopened_store.as_ref()).expect("re-open unassigned journal");
        assert!(
            !reopened.contains_key("rid-1"),
            "rid-1 must stay removed and never resurrect after tail-truncated recovery"
        );
        assert!(
            reopened.contains_key("rid-2"),
            "valid record rid-2 must survive tail truncation and subsequent remove"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn u67_negative_control_without_open_truncation_append_concatenates_and_resurrects() {
        let dir = temp_dir("u67_neg_control");
        let store = FileStore::new(&dir).unwrap();

        // Contracts negative control: without open-time truncation, `-\t00cid1` glues onto the
        // partial tail, turns into an unrecognized line ignored by replay, and resurrects `00cid1`.
        let c1 = sample_contract("00cid1");
        std::fs::write(
            dir.join(CONTRACTS_JOURNAL),
            format!("{}\n+\ttruncated-without-newline", contract_line(&c1)),
        )
        .unwrap();
        store.append(CONTRACTS_JOURNAL, "-\t00cid1").unwrap();
        let raw_contracts = store.read(CONTRACTS_JOURNAL).unwrap().unwrap();
        let (replayed_contracts, _) = replay_contracts_with_len(&raw_contracts);
        assert!(
            replayed_contracts.contains_key("00cid1"),
            "negative control: without open-time truncation, concatenated delete is ignored and 00cid1 resurrects"
        );

        // Unassigned negative control: same resurrection without open-time truncation.
        let u1 = sample_unassignment("rid-1", 100, 1);
        std::fs::write(
            dir.join(UNASSIGNED_JOURNAL),
            format!(
                "{}\n+\ttruncated-rid-without-newline",
                unassignment_line(&u1, "synca::1220aa::37-0", "syncb::1220bb::37-0")
            ),
        )
        .unwrap();
        store.append(UNASSIGNED_JOURNAL, "-\trid-1").unwrap();
        let raw_unassigned = store.read(UNASSIGNED_JOURNAL).unwrap().unwrap();
        let (replayed_unassigned, _) = replay_unassignments_with_len(&raw_unassigned);
        assert!(
            replayed_unassigned.contains_key("rid-1"),
            "negative control: without open-time truncation, concatenated delete is ignored and rid-1 resurrects"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn u67_lifecycle_journal_append_errors_fail_closed_without_mutating_memory() {
        let dir = temp_dir("u67_fail_closed_append");
        let file_store = FileStore::new(&dir).unwrap();
        let store = ToggleFailStore::new(Arc::clone(&file_store), true);
        let mut node = test_node(Arc::clone(&store) as Arc<dyn StateStore>);
        let c1 = sample_contract("00cid1");
        let c2 = sample_contract("00cid2");
        let u1 = sample_unassignment("rid-1", 100, 1);
        let target = "syncb::1220bb::37-0";

        // 1. Failing `contracts.journal` append refuses `remember` without mutating `node.contracts`.
        let err = node.remember(c1.clone()).unwrap_err();
        assert!(err.contains("poisoned key"), "{err}");
        assert!(
            !node.contracts.contains_key("00cid1"),
            "failed remember must not mutate in-memory contracts"
        );

        // 2. Failing `unassigned.journal` append refuses `remember_unassignment` without mutating memory.
        let err = node.remember_unassignment(&u1, target).unwrap_err();
        assert!(err.contains("poisoned key"), "{err}");
        assert!(
            !node.unassigned.contains_key("rid-1"),
            "failed remember_unassignment must not mutate in-memory unassigned map"
        );

        // 3. Allow initial persists to succeed so we can test failing deletes/callers.
        store.set_fail_appends(false);
        node.remember(c1).unwrap();
        node.remember_unassignment(&u1, target).unwrap();
        assert!(node.contracts.contains_key("00cid1"));
        assert!(node.unassigned.contains_key("rid-1"));

        // 4. Failing `contracts.journal` append refuses `forget`, `apply_exercise`, and `show`
        // without dropping `00cid1` from memory.
        store.set_fail_appends(true);
        let err = node.forget("00cid1").unwrap_err();
        assert!(err.contains("poisoned key"), "{err}");
        assert!(
            node.contracts.contains_key("00cid1"),
            "failed forget must not remove contract from memory"
        );

        let err = node.apply_exercise("00cid1", true, vec![c2]).unwrap_err();
        assert!(err.contains("poisoned key"), "{err}");
        assert!(node.contracts.contains_key("00cid1"));
        assert!(!node.contracts.contains_key("00cid2"));

        let err = node
            .show(Applied {
                request_id: 42,
                consumed: vec!["00cid1".to_string()],
                created: Vec::new(),
                reassignment: None,
                root_hash: Vec::new(),
                remote_events: Vec::new(),
            })
            .unwrap_err();
        assert!(err.contains("poisoned key"), "{err}");
        assert!(node.contracts.contains_key("00cid1"));

        // 5. Failing `unassigned.journal` append refuses `forget_unassignment` on both `Node` and `SharedNode`.
        let err = node.forget_unassignment("rid-1").unwrap_err();
        assert!(err.contains("poisoned key"), "{err}");
        assert!(
            node.unassigned.contains_key("rid-1"),
            "failed forget_unassignment must not remove pending unassignment from memory"
        );

        let shared = SharedNode::new(node);
        let err = shared.forget_unassignment("rid-1").unwrap_err();
        assert!(err.contains("poisoned key"), "{err}");
        assert_eq!(shared.pending_unassignments().len(), 1);

        // 6. Once appends recover, `SharedNode::forget_unassignment` persists and clears memory.
        store.set_fail_appends(false);
        shared.forget_unassignment("rid-1").unwrap();
        assert!(shared.pending_unassignments().is_empty());
        let reopened = open_unassigned_journal(file_store.as_ref()).unwrap();
        assert!(reopened.is_empty());

        // 7. Real `FileStore` I/O failure (`EISDIR` on `contracts.journal`) also fails closed.
        let real_err_dir = temp_dir("u67_real_filestore_err");
        std::fs::create_dir(real_err_dir.join(CONTRACTS_JOURNAL)).unwrap();
        let real_store = FileStore::new(&real_err_dir).unwrap();
        let mut real_node = test_node(real_store as Arc<dyn StateStore>);
        assert!(
            real_node.remember(sample_contract("00cid-eisdir")).is_err(),
            "real FileStore append failure must propagate instead of being swallowed"
        );
        assert!(
            !real_node.contracts.contains_key("00cid-eisdir"),
            "real FileStore append failure must not mutate node.contracts"
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&real_err_dir);
    }

    #[test]
    fn u67_r1_f5_open_truncates_first_line_tail_and_multibyte_utf8_byte_offsets() {
        let dir = temp_dir("u67_good_zero_and_utf8");
        let store = FileStore::new(&dir).unwrap();

        // 1. Truncated first line (`good == 0`, zero newlines) truncates to empty cleanly so the
        // next record lands on line 1 instead of concatenating onto the partial fragment.
        std::fs::write(dir.join(CONTRACTS_JOURNAL), "+\tpartial-first-line-no-nl").unwrap();
        let opened = open_contracts_journal(store.as_ref()).expect("open good==0 contracts");
        assert!(opened.is_empty());
        assert_eq!(store.read(CONTRACTS_JOURNAL).unwrap().as_deref(), Some(""));
        let c1 = sample_contract("00cid-after-zero");
        store
            .append(CONTRACTS_JOURNAL, &contract_line(&c1))
            .unwrap();
        let reopened = open_contracts_journal(store.as_ref()).expect("reopen after good==0");
        assert!(reopened.contains_key("00cid-after-zero"));

        std::fs::write(dir.join(UNASSIGNED_JOURNAL), "+\tpartial-rid-first-line").unwrap();
        let opened_u = open_unassigned_journal(store.as_ref()).expect("open good==0 unassigned");
        assert!(opened_u.is_empty());
        assert_eq!(store.read(UNASSIGNED_JOURNAL).unwrap().as_deref(), Some(""));

        // 2. Multi-byte UTF-8 characters before an incomplete tail: byte length `good` must slice
        // cleanly at the exact `\n` byte boundary (never char count) and preserve the valid line.
        let mut utf8_contract = sample_contract("00cid-한글-€");
        utf8_contract.signatories = vec!["영희::1220aa".to_string()];
        utf8_contract.stakeholders = vec!["영희::1220aa".to_string(), "철수::1220bb".to_string()];
        let valid_utf8_prefix = format!("{}\n", contract_line(&utf8_contract));
        assert!(
            valid_utf8_prefix.len() > valid_utf8_prefix.chars().count(),
            "test fixture must contain multi-byte UTF-8"
        );
        std::fs::write(
            dir.join(CONTRACTS_JOURNAL),
            format!("{valid_utf8_prefix}+\t잘린-끝-줄"),
        )
        .unwrap();
        let opened_utf8 = open_contracts_journal(store.as_ref()).expect("open utf8 contracts");
        assert!(opened_utf8.contains_key("00cid-한글-€"));
        assert_eq!(
            store.read(CONTRACTS_JOURNAL).unwrap().as_deref(),
            Some(valid_utf8_prefix.as_str())
        );
        store.append(CONTRACTS_JOURNAL, "-\t00cid-한글-€").unwrap();
        assert!(
            !open_contracts_journal(store.as_ref())
                .unwrap()
                .contains_key("00cid-한글-€"),
            "archive after UTF-8 tail truncation must persist cleanly"
        );

        let utf8_unassigned = sample_unassignment("rid-한글-€", 777, 3);
        let valid_utf8_u = format!(
            "{}\n",
            unassignment_line(
                &utf8_unassigned,
                "동기화A::1220aa::37-0",
                "동기화B::1220bb::37-0"
            )
        );
        std::fs::write(
            dir.join(UNASSIGNED_JOURNAL),
            format!("{valid_utf8_u}+\t잘린-재할당"),
        )
        .unwrap();
        let opened_utf8_u = open_unassigned_journal(store.as_ref()).expect("open utf8 unassigned");
        assert!(opened_utf8_u.contains_key("rid-한글-€"));
        assert_eq!(
            store.read(UNASSIGNED_JOURNAL).unwrap().as_deref(),
            Some(valid_utf8_u.as_str())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
