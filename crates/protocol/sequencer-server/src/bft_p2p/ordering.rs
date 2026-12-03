//! Consensus state machine dispatch, retransmission, state transfer coordination, and ticks for [`Consensus`].

use std::sync::Arc;

use super::state_transfer::CatchUp;
use super::{lock_critical, lock_or_recover, pbft_discriminator, Consensus, SignedMessage};
use crate::onboarding::Registry;

impl Consensus {
    /// A peer's status of the epoch (`EpochStatus`, its retransmission request): a node that has not started answers with a status of its own that says it has
    /// nothing, and the peer then sends it what it has of the epoch (the proposals, prepares and commits), the proposal among them, from which the node learns
    /// where the epoch started. A status of the same epoch is answered once a second at most.
    pub fn on_status(&self, signed: &SignedMessage) {
        self.on_status_inner(signed, true);
    }

    pub(super) fn on_status_pre_rate_limited(&self, signed: &SignedMessage) {
        self.on_status_inner(signed, false);
    }

    fn on_status_inner(&self, signed: &SignedMessage, enforce_rate_limit: bool) {
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
            block_status, segment_status, BlockInProgress, BlockStatus, EpochStatus, SegmentInProgress, SegmentStatus,
        };
        // a running node answers with the certificates the peer lacks (U-71); one that has not started asks for the same in turn
        if self.is_started() {
            let res = if enforce_rate_limit {
                self.answer_retransmission(signed)
            } else {
                self.answer_retransmission_pre_rate_limited(signed)
            };
            if let Err(err) = res {
                self.health.trip(&err);
                crate::diag::diag_eprintln!(
                    "RETRANSMISSION halted on poisoned state answering {}: {err}",
                    signed.from
                );
            }
            return;
        }
        let Some(theirs) = canton_bft_orderer::wire::unwrap_versioned(&signed.message, 30)
            .ok()
            .and_then(|inner| canton_proto::depth::decode::<EpochStatus>(inner.as_slice()).ok())
        else {
            return;
        };
        let now = std::time::Instant::now();
        {
            let mut last = lock_or_recover(&self.last_status, "last_status");
            if last.is_some_and(|t| now.duration_since(t) < std::time::Duration::from_secs(1)) {
                return;
            }
            *last = Some(now);
        }
        let nodes = lock_or_recover(&self.nodes, "nodes").len();
        // the same shape as theirs (a segment per leader, a status per slot), with nothing present
        let segments = theirs
            .segments
            .iter()
            .map(|segment| {
                let slots = match &segment.status {
                    Some(segment_status::Status::InProgress(p)) => p.block_statuses.len(),
                    Some(segment_status::Status::InViewChange(v)) => v.are_blocks_complete.len(),
                    _ => 0,
                };
                // a segment the peer has completed has nothing the peer could still send for blocks in progress: it is left out of the request as complete
                if slots == 0 {
                    return SegmentStatus {
                        status: Some(segment_status::Status::Complete(())),
                    };
                }
                SegmentStatus {
                    status: Some(segment_status::Status::InProgress(SegmentInProgress {
                        view_number: 0,
                        block_statuses: (0..slots)
                            .map(|_| BlockStatus {
                                status: Some(block_status::Status::InProgress(BlockInProgress {
                                    pre_prepared: false,
                                    prepares_present: vec![false; nodes],
                                    commits_present: vec![false; nodes],
                                })),
                            })
                            .collect(),
                    })),
                }
            })
            .collect();
        let status = EpochStatus {
            epoch_number: theirs.epoch_number,
            segments,
        };
        let mut sorted_nodes = lock_or_recover(&self.nodes, "nodes").clone();
        if !sorted_nodes.contains(&self.member) {
            sorted_nodes.push(self.member.clone());
        }
        sorted_nodes.sort();
        sorted_nodes.dedup();
        self.send_status_to_peer(status, &sorted_nodes, Some(&signed.from));
        self.metrics.record_retransmission_request_out(1);
    }

    /// Where the consensus finds a node's key by its fingerprint: the sequencers' keys in the topology, and this node's own.
    pub(super) fn key_lookup(&self) -> canton_bft_orderer::node::KeyLookup {
        let registry = std::sync::Arc::clone(&self.registry);
        // [CANTON-NOTE: OWN KEY] The registry was read from the topology before this node was onboarded: its own key is not in it, but the acks this node
        // signed are in the proposals it votes on (the batches it stored), so it knows its own key and fingerprint.
        let own_member = self.member.clone();
        let own_fingerprint = self.fingerprint.clone();
        let own_key = canton_algo::member_signature::own_ed25519_key(
            &canton_participant::topology_wire::Ed25519Key::from_seed(self.signing_seed).spki_der,
        )
        .ok();
        Box::new(move |from, fingerprint| {
            if from == own_member && fingerprint == own_fingerprint {
                return own_key.clone();
            }
            registry
                .get(from)
                .and_then(|r| r.signing_keys.iter().find(|k| k.id == fingerprint).cloned())
        })
    }

    pub(super) fn build_node(
        &self,
        nodes: &[String],
        info: canton_bft_orderer::topology::EpochInfo,
        policy: Option<canton_bft_orderer::blacklist::PolicyState>,
        last_commits: Vec<SignedMessage>,
        last_bft_time: Option<i64>,
        ms: u64,
    ) -> canton_bft_orderer::node::ConsensusNode {
        let config = self.config();
        let mut node = canton_bft_orderer::node::ConsensusNode::with_config(
            &self.member,
            nodes,
            info,
            canton_bft_orderer::node::Signer {
                key: ed25519_dalek::SigningKey::from_bytes(&self.signing_seed),
                fingerprint: self.fingerprint.clone(),
            },
            self.key_lookup(),
            ms,
            policy,
            config,
        );
        node.restore_epoch_boundary(last_commits, last_bft_time);
        if let Some(millis) = self.view_change_timeout_ms {
            node.set_view_change_timeout(millis, ms);
        }
        // with this node's sequencer topology the next epoch waits for the output and runs on the topology at the epoch's end (`epoch_topology`)
        if self.defers_epoch_start() {
            node.defer_epoch_start();
        }
        node.set_sequencing_parameters(self.sequencing_parameters());
        // [CANTON-NOTE: LIMITATION] Without a sequencer topology (a node that only observes peers) the next epoch runs on the sequencers the
        // synchronizer has now (`refresh_topology`), which differs from the official snapshot at the epoch's end only while a change is pending.
        let current = Arc::clone(&self.nodes);
        let epoch_length = self.epoch_length;
        let params = self.sequencing_parameters();
        node.set_topology_source(Box::new(move |_epoch| {
            let nodes = lock_or_recover(&current, "nodes").clone();
            let length = epoch_length.unwrap_or_else(|| params.epoch_length(nodes.len().max(1)));
            Some(canton_bft_orderer::node::EpochTopology {
                nodes,
                length,
                params: None,
            })
        }));
        self.drain_pending_startup_proofs(&mut node);
        node
    }

    /// The sequencers of the synchronizer as its topology names them now, with their keys: the next epoch runs on them, and their messages are
    /// checked with these keys.
    pub fn refresh_topology(&self, sequencers: &Registry) {
        let members = sequencers.members();
        if members.is_empty() {
            return;
        }
        let mut keys_changed = false;
        for member in &members {
            if let Some(registered) = sequencers.get(member) {
                if self.registry.get(member).as_ref() != Some(&registered) {
                    keys_changed = true;
                }
                self.registry.insert(registered);
            }
        }
        let nodes_changed = self.set_nodes_inner(members);
        if nodes_changed || keys_changed {
            self.revalidate_if_active("refresh_topology");
        }
    }

    /// Returns the BFT timestamp of the last block previously emitted before restart.
    pub fn restored_last_bft_time(&self) -> Option<i64> {
        self.lock_output()
            .ok()
            .and_then(|o| o.restored_last_bft_time)
    }

    /// Starts consensus immediately at genesis (epoch 0) or resumes directly from recovered `ord_*` / state-file epoch state without waiting for an external peer.
    pub fn start_genesis_or_resume(&self) -> Result<(), String> {
        if self.quorum_gating_enabled()
            && self.is_genesis_startup()?
            && !self.is_consensus_quorum_ready()
        {
            self.mark_deferred_genesis_start();
            let nodes_len = lock_or_recover(&self.nodes, "nodes").len().max(1);
            let strong = canton_bft_orderer::topology::strong_quorum_size(nodes_len);
            let auth = self.authenticated_peers_in_topology_including_self();
            crate::diag::diag_eprintln!(
                "BFT_P2P consensus genesis gated: authenticated={auth} < strong_quorum={strong} (nodes={nodes_len}); deferring epoch 0 start"
            );
            return Ok(());
        }
        let (ms, micros) = self.now();
        let (events, out, regressed) = {
            let mut guard = lock_critical(&self.node, "node")?;
            if guard.is_some() {
                return Ok(());
            }
            let saved_epoch = lock_critical(&self.persisted_epoch, "persisted_epoch")?.clone();
            let saved_policy = lock_critical(&self.persisted_policy, "persisted_policy")?.clone();
            let target_epoch_num = saved_epoch
                .as_ref()
                .map(|ep| ep.epoch_number)
                .or_else(|| saved_policy.as_ref().map(|p| p.epoch_number))
                .unwrap_or(0);
            let mut nodes = saved_policy
                .as_ref()
                .filter(|p| p.epoch_number == target_epoch_num && !p.nodes.is_empty())
                .map(|p| p.nodes.clone())
                .unwrap_or_else(|| {
                    let mut n = lock_or_recover(&self.nodes, "nodes").clone();
                    if !n.contains(&self.member) {
                        n.push(self.member.clone());
                    }
                    n
                });
            nodes.sort();
            nodes.dedup();
            *lock_or_recover(&self.nodes, "nodes") = nodes.clone();
            let default_len = self.epoch_length_for(nodes.len());
            let info = if let Some(ep) = saved_epoch {
                canton_bft_orderer::topology::EpochInfo {
                    number: ep.epoch_number,
                    start_block_number: ep.start_block_number,
                    length: ep.epoch_length.max(1),
                }
            } else if let Some(p) = &saved_policy {
                canton_bft_orderer::topology::EpochInfo {
                    number: p.epoch_number,
                    start_block_number: p.start_block,
                    length: p.epoch_length.max(1),
                }
            } else {
                canton_bft_orderer::topology::EpochInfo {
                    number: 0,
                    start_block_number: 0,
                    length: default_len,
                }
            };
            if info.number == 0 {
                self.record_pending_epoch_topology_ts(
                    0,
                    crate::synchronizer_state::BEGINNING_OF_TIME_MICROS.saturating_add(1),
                );
            }
            let signed_before = std::mem::take(&mut *lock_critical(&self.replay, "replay")?);
            let mut prev_commits: Vec<SignedMessage> = if info.number > 0 {
                let prev_epoch = info.number - 1;
                let prev_last_block = info.start_block_number - 1;
                let strong = canton_bft_orderer::topology::strong_quorum_size(nodes.len());
                let mut by_view: std::collections::BTreeMap<i64, Vec<SignedMessage>> =
                    std::collections::BTreeMap::new();
                for m in &signed_before {
                    if let Some((e, b, v, d)) = pbft_discriminator(m) {
                        if e == prev_epoch && b == prev_last_block && d == 2 {
                            by_view.entry(v).or_default().push(m.clone());
                        }
                    }
                }
                by_view
                    .into_values()
                    .rfind(|v| v.len() >= strong)
                    .map(|v| v.into_iter().take(strong).collect())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            if info.number > 0 && prev_commits.is_empty() {
                if let Ok(super::epoch_store::EpochLookup::Found(certs)) =
                    self.lookup_epoch(info.number - 1)
                {
                    prev_commits = super::onboarding_snapshot::max_commit_quorum_from_certs(
                        &certs,
                        info.start_block_number - 1,
                    );
                }
            }
            let last_bft_time = if info.number > 0 {
                self.lock_output()?.epoch_boundary_bft_time
            } else {
                None
            };
            let mut node = self.build_node(
                &nodes,
                info,
                saved_policy.filter(|p| p.epoch_number == info.number),
                prev_commits,
                last_bft_time,
                ms,
            );
            let signed_before = std::mem::take(&mut *lock_critical(&self.replay, "replay")?);
            let replay_count = Self::replay_saved_messages(
                &mut node,
                signed_before,
                Some(info.number),
                ms,
                micros,
            );
            if replay_count > 0 {
                crate::diag::diag_eprintln!(
                    "CONSENSUS resumed epoch {} at block {} with {} saved message(s)",
                    info.number,
                    info.start_block_number,
                    replay_count
                );
            } else {
                crate::diag::diag_eprintln!(
                    "CONSENSUS started genesis epoch {} at block {}, length {}, nodes {}",
                    info.number,
                    info.start_block_number,
                    info.length,
                    nodes.len()
                );
            }
            self.save_policy(node.policy_state())?;
            let pending_before = std::mem::take(&mut *lock_critical(&self.pending, "pending")?);
            let mut out = Vec::new();
            for old in pending_before {
                out.extend(node.on_message(old, ms, micros));
            }
            let events = node.take_events();
            let regressed = node.take_regressed_proofs();
            *guard = Some(node);
            (events, out, regressed)
        };
        self.after_events_with_regressed(events, regressed)?;
        self.broadcast(out)
    }

    /// Replays persisted PBFT messages (`Prepare`/`Commit` before `PrePrepare`) without minting
    /// new mid-replay proposals (`ConsensusNode::replay_message`). Returns the count replayed.
    fn replay_saved_messages(
        node: &mut canton_bft_orderer::node::ConsensusNode,
        mut saved: Vec<SignedMessage>,
        min_epoch: Option<i64>,
        ms: u64,
        micros: i64,
    ) -> usize {
        let replay_order = |m: &SignedMessage| match pbft_discriminator(m) {
            Some((e, b, v, 1)) => (e, b, v, 0i16),
            Some((e, b, v, 2)) => (e, b, v, 1i16),
            Some((e, b, v, 0)) => (e, b, v, 2i16),
            Some((e, b, v, d)) => (e, b, v, d + 10),
            None => (0, 0, 0, i16::MAX),
        };
        saved.sort_by_key(replay_order);
        let mut count = 0usize;
        for mine in saved {
            if min_epoch.is_none_or(|min_e| {
                pbft_discriminator(&mine).is_some_and(|(e, _, _, _)| e >= min_e)
            }) {
                node.replay_message(mine, ms, micros);
                count += 1;
            }
        }
        count
    }

    /// The epoch a `PrePrepare` is in and where it started, from the commits its leader carries: those of the last block of the epoch before.
    fn epoch_of(signed: &SignedMessage) -> Option<(i64, i64)> {
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
            consensus_message::Message, ConsensusMessage,
        };
        let decode = |m: &SignedMessage| {
            canton_bft_orderer::wire::unwrap_versioned(&m.message, 30)
                .ok()
                .and_then(|inner| {
                    canton_proto::depth::decode::<ConsensusMessage>(inner.as_slice()).ok()
                })
        };
        let pp = decode(signed)?;
        let epoch = pp.block_metadata?.epoch_number;
        let Some(Message::PrePrepare(body)) = pp.message else {
            return None;
        };
        let commit = body
            .bft_time_canonical_commit_set?
            .canonical_commits
            .first()
            .cloned()?;
        let meta = decode(&commit)?.block_metadata?;
        (meta.epoch_number == epoch - 1).then_some((epoch, meta.block_number + 1))
    }

    /// A consensus message of a peer (its signature checked).
    pub fn on_message(&self, signed: SignedMessage) -> Result<(), String> {
        if std::env::var_os("BFT_P2P_TRACE").is_some() {
            crate::diag::diag_eprintln!("CONSENSUS received a message of {}", signed.from);
        }
        self.metrics.record_consensus_vote_received();
        self.record_pbft_messages(std::slice::from_ref(&signed), true, true)?;
        let (ms, micros) = self.now();
        let (out, events, regressed) = {
            let mut guard = lock_critical(&self.node, "node")?;
            if guard.is_none() {
                // a state transfer in progress: everything waits for it
                {
                    let mut catchup = self.lock_catchup()?;
                    if let Some(c) = catchup.as_mut() {
                        if let Some((peer_epoch, _)) = Self::epoch_of(&signed) {
                            c.maybe_raise_onboarding_target(peer_epoch);
                        }
                        drop(catchup);
                        let node_count = lock_or_recover(&self.nodes, "nodes").len();
                        let mut pending = lock_critical(&self.pending, "pending")?;
                        super::state_transfer::enqueue_pending_bounded(
                            &mut pending,
                            signed,
                            node_count,
                        );
                        return Ok(());
                    }
                }
                let Some((epoch, start)) = Self::epoch_of(&signed) else {
                    // [CANTON-NOTE: RETRANSMISSION] only the first block of a segment names the last block of the epoch before: keep the others for later
                    let node_count = lock_or_recover(&self.nodes, "nodes").len();
                    let mut pending = lock_critical(&self.pending, "pending")?;
                    super::state_transfer::enqueue_pending_bounded(
                        &mut pending,
                        signed,
                        node_count,
                    );
                    return Ok(());
                };
                let nodes = lock_or_recover(&self.nodes, "nodes").clone();
                let length = self.epoch_length_for(nodes.len());
                // [CANTON-NOTE: STATE-TRANSFER] The state this node kept is for an earlier epoch than the one it joins (or this is a fresh join at epoch > 0 with no persisted policy):
                // fetch the epochs between from peers to rebuild leader selection state (U-52).
                let kept = lock_critical(&self.persisted_policy, "persisted_policy")?.clone();
                // [CANTON-NOTE: STATE-TRANSFER] A transfer that ended before the epoch the peers are in now (they moved on while it ran, U-71) goes on
                // from the state it reached instead of joining that epoch with the leader selection state of an earlier one.
                let behind_result = {
                    let mut ready = self.lock_ready_policy()?;
                    if ready.as_ref().is_some_and(|p| p.epoch_number < epoch) {
                        ready.take()
                    } else {
                        None
                    }
                };
                let no_result_yet = self.lock_ready_policy()?.is_none();
                let transfer_from = behind_result.or_else(|| {
                    kept.clone()
                        .filter(|p| p.epoch_number < epoch && no_result_yet)
                        .or_else(|| {
                            (kept.is_none() && epoch > 0 && no_result_yet).then(|| {
                                canton_bft_orderer::blacklist::PolicyState::first(&nodes, length)
                            })
                        })
                });
                if let Some(base_policy) = transfer_from {
                    crate::diag::diag_eprintln!(
                            "CONSENSUS state transfer: this node's state is for epoch {}, the peers are in epoch {epoch}",
                            base_policy.epoch_number
                        );
                    // the last block the sequencer got: in this run if any, else before the restart
                    let output_after = {
                        let o = self.lock_output()?;
                        o.latest_output
                            .map(|(_, block, time)| (block, time))
                            .or(o.restored_last_output_block.zip(o.restored_last_bft_time))
                    };
                    let pre_onboarding = self
                        .joined_without_initial_membership
                        .load(std::sync::atomic::Ordering::Relaxed)
                        && kept.is_none()
                        && lock_critical(&self.persisted_epoch, "persisted_epoch")?.is_none()
                        && output_after.is_none()
                        && !self.defers_epoch_start();
                    *self.lock_catchup()? = Some(CatchUp::new(
                        base_policy,
                        epoch,
                        signed,
                        output_after,
                        pre_onboarding,
                    ));
                    drop(guard);
                    self.metrics.record_state_transfer_request_out();
                    self.request_epoch()?;
                    return Ok(());
                }
                let policy = self
                    .lock_ready_policy()?
                    .take()
                    .or_else(|| kept.filter(|p| p.epoch_number == epoch));
                crate::diag::diag_eprintln!(
                    "CONSENSUS joining epoch {epoch} at block {start}, length {length}, nodes {}",
                    nodes.len()
                );
                let node = self.build_node(
                    &nodes,
                    canton_bft_orderer::topology::EpochInfo {
                        number: epoch,
                        start_block_number: start,
                        length,
                    },
                    policy,
                    Vec::new(),
                    None,
                    ms,
                );
                *guard = Some(node);
            }
            let Some(n) = guard.as_mut() else {
                return Ok(());
            };
            let mut out = Vec::new();
            // what this node signed before it was restarted comes back first (its own proposals and votes of the epoch)
            let signed_before = std::mem::take(&mut *lock_critical(&self.replay, "replay")?);
            if !signed_before.is_empty() {
                crate::diag::diag_eprintln!(
                    "CONSENSUS puts back {} message(s) this node signed before",
                    signed_before.len()
                );
                Self::replay_saved_messages(n, signed_before, None, ms, micros);
            }
            let earlier = std::mem::take(&mut *lock_critical(&self.pending, "pending")?);
            for old in earlier {
                out.extend(n.on_message(old, ms, micros));
            }
            out.extend(n.on_message(signed, ms, micros));
            self.save_policy(n.policy_state())?;
            (out, n.take_events(), n.take_regressed_proofs())
        };
        self.after_events_with_regressed(events, regressed)?;
        self.broadcast(out)
    }

    /// The length of an epoch of `nodes` nodes when no length is configured (ten blocks per node); `None` when one is.
    pub(super) fn epoch_length_of(&self, nodes: usize) -> Option<i64> {
        // [CANTON-NOTE: LIMITATION] a past epoch's segment length is taken to be the current parameters' (its own topology is not known here)
        self.epoch_length
            .is_none()
            .then(|| self.sequencing_parameters().epoch_length(nodes))
    }

    /// Blocks of an epoch a peer transferred (`(block, view of its proposal)`, their certificates checked by the caller): when the epoch is complete, the leader
    /// selection state moves to the next epoch; at the epoch the node joins the transfer is done and the node starts with that state.
    pub fn on_transferred_blocks(
        &self,
        epoch: i64,
        blocks: Vec<(i64, i64)>,
        voters: &std::collections::BTreeSet<String>,
    ) -> Result<(), String> {
        use super::state_transfer::TransferAction;
        let nodes = lock_or_recover(&self.nodes, "nodes").clone();
        let action = {
            let mut guard = self.lock_catchup()?;
            let Some(c) = guard.as_mut() else {
                return Ok(());
            };
            if epoch != c.policy.epoch_number || c.settling_epoch.is_some() {
                return Ok(());
            }
            for (block, view) in blocks {
                c.collected.insert(block, view);
            }
            c.voters.extend(voters.iter().cloned());
            if !c.onboarding {
                // [CANTON-NOTE: SEMANTICS] An epoch has ten blocks for each node of **its** ordering topology (measured on the official nodes: 20 with two
                // sequencers, 30 once a third is in). A past epoch's topology is not this node's current one (a node that joins is not in the epochs
                // before): it is taken from the epoch's own certificates, as the nodes whose verified commits they carry. A configured epoch length
                // stays what it is.
                // [CANTON-NOTE: LIMITATION] A node of that topology that committed no block of the epoch is not counted, so an epoch through which a
                // node was down is taken to be shorter than it was. The official node gets the topology of an epoch from its onboarding snapshot.
                if let Some(length) = self
                    .epoch_length_of(c.voters.len())
                    .filter(|_| self.epoch_length.is_none() && !c.voters.is_empty())
                {
                    c.policy.nodes = c.voters.iter().cloned().collect();
                    c.policy.epoch_length = length;
                }
            }
            if (c.collected.len() as i64) < c.policy.epoch_length {
                crate::diag::diag_eprintln!(
                    "CONSENSUS state transfer: {} of the {} blocks of epoch {epoch}",
                    c.collected.len(),
                    c.policy.epoch_length
                );
                return Ok(());
            }
            if c.onboarding {
                let all_blocks: Vec<(i64, i64)> =
                    c.collected.iter().map(|(b, v)| (*b, *v)).collect();
                let (fallback_time, fallback_reqs) = c.onboarding_epoch_tail_info();
                let last_block = c.start_block + c.policy.epoch_length - 1;
                if let Some(last_raw) = c.certificates.get(&last_block) {
                    c.last_epoch_commits =
                        super::onboarding_snapshot::extract_commits_from_cert_bytes(last_raw);
                }
                let output = c.take_output(epoch);
                c.last_epoch_bft_time = Some(output.last().map_or(fallback_time, |b| b.2));
                let certificates = std::mem::take(&mut c.certificates);
                let epoch_policy = c.policy.clone();
                let epoch_topology_ts = c.topology_ts;
                let epoch_start_block = c.start_block;
                let epoch_length = c.policy.epoch_length;
                c.collected.clear();
                c.voters.clear();
                c.empty_from.clear();
                c.settling_epoch = Some(epoch);
                TransferAction::Onboarding {
                    epoch_policy,
                    epoch_topology_ts,
                    epoch_start_block,
                    epoch_length,
                    all_blocks,
                    output,
                    certificates,
                    fallback_time,
                    fallback_reqs,
                }
            } else {
                let all: Vec<(i64, i64)> = c.collected.iter().map(|(b, v)| (*b, *v)).collect();
                let output = c.take_output(epoch);
                let certificates = std::mem::take(&mut c.certificates);
                let (done, again) = self.finish_or_advance_catchup(&nodes, &all, &mut guard);
                TransferAction::Legacy {
                    output,
                    certificates,
                    again,
                    done: done.map(Box::new),
                }
            }
        };
        match action {
            TransferAction::Legacy {
                output,
                certificates,
                again,
                done,
            } => {
                self.metrics.record_state_transfer_epoch_completed();
                self.keep_transferred_epoch(epoch, certificates);
                self.output_transferred(output)?;
                self.finish_legacy_catchup(again, done, &nodes)?;
            }
            TransferAction::Onboarding {
                epoch_policy,
                epoch_topology_ts,
                epoch_start_block,
                epoch_length,
                all_blocks,
                output,
                certificates,
                fallback_time,
                fallback_reqs,
            } => {
                self.metrics.record_state_transfer_epoch_completed();
                self.persist_transferred_epoch(
                    epoch,
                    epoch_start_block,
                    epoch_length,
                    epoch_topology_ts,
                    &epoch_policy,
                )?;
                self.keep_transferred_epoch(epoch, certificates);
                // Output blocks BEFORE advancing topology so Sequencer advances TopologyStore through `done_epoch`.
                self.output_transferred(output)?;
                if self.advance_onboarding_catchup_epoch(
                    epoch,
                    epoch_length,
                    all_blocks,
                    fallback_time,
                    fallback_reqs,
                )? && self.settle_ready_prefetched_onboarding()?
                {
                    self.metrics.record_state_transfer_request_out();
                    self.request_epoch()?;
                }
            }
        }
        Ok(())
    }

    /// A peer's `BlockTransferResponse`: the commit certificates of the current epoch or a prefetched epoch within the window
    /// (`StateTransferManager.scala`). Every certificate has to be of that single epoch and hold like a live one
    /// (`StateTransferMessageValidator.validateBlockTransferResponse`, `verifyCommitCertificateSignatures`); a response with one that does not is dropped whole.
    pub fn on_block_transfer_response(
        &self,
        sent_by: &str,
        certificates: Vec<canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::CommitCertificate>,
    ) -> Result<(), String> {
        use super::state_transfer::{decode_consensus, PrefetchedEpoch};
        let Some(first_cert) = certificates.first() else {
            return Ok(());
        };
        let Some(resp_epoch) = first_cert
            .pre_prepare
            .as_ref()
            .and_then(decode_consensus)
            .and_then(|p| p.block_metadata.map(|m| m.epoch_number))
        else {
            crate::diag::diag_eprintln!(
                "P2P {sent_by}: a block transfer response with an undecodable pre-prepare, dropped"
            );
            return Ok(());
        };
        let Some((
            current_epoch,
            accept_max_epoch,
            pre_onboarding,
            onboarding,
            start_block,
            epoch_length,
            policy_nodes,
            settling,
        )) = self.lock_catchup()?.as_ref().map(|c| {
            (
                c.policy.epoch_number,
                c.accept_max_epoch(),
                c.pre_onboarding,
                c.onboarding,
                c.start_block,
                c.policy.epoch_length,
                c.policy.nodes.clone(),
                c.settling_epoch.is_some(),
            )
        })
        else {
            return Ok(());
        };
        if resp_epoch < current_epoch || resp_epoch > accept_max_epoch {
            return Ok(());
        }
        if resp_epoch == current_epoch && settling {
            return Ok(());
        }
        let nodes = lock_or_recover(&self.nodes, "nodes").clone();
        // [CANTON-NOTE: SEMANTICS] `StateTransferMessageValidator.scala:135-165`, `OrderingTopology.scala:158-165`:
        // require the full epoch membership's strong quorum (`ceil(2n/3)` for `n >= 4`, e.g., 4 for `n = 5`).
        // Pre-onboarding fresh joins before L9b (`bft-oracle.sh join` / `bft_fresh_join`) transfer epochs
        // from before `self.member` was onboarded, so they count strong quorum among peers other than
        // `self.member` and reject any forged votes under `self.member`.
        let epoch_nodes = self.resolve_epoch_nodes(&nodes, pre_onboarding, &policy_nodes);
        let onboarding_bounds =
            (resp_epoch == current_epoch && onboarding).then_some((start_block, epoch_length));
        let Some((parts, strong_quorum)) = self.verify_transfer_certificates(
            sent_by,
            resp_epoch,
            &epoch_nodes,
            onboarding_bounds,
            certificates,
        ) else {
            return Ok(());
        };
        if resp_epoch == current_epoch {
            if let Some(c) = self.lock_catchup()?.as_mut() {
                if c.policy.epoch_number != current_epoch || c.settling_epoch.is_some() {
                    return Ok(());
                }
                c.clear_in_flight_epoch(sent_by, resp_epoch);
                for (block, pre_prepare, encoded) in parts.proposals {
                    c.keep_proposal(block, pre_prepare);
                    c.certificates.entry(block).or_insert(encoded);
                }
            }
            crate::diag::diag_eprintln!(
                "P2P {sent_by}: {} transferred certificate(s) of epoch {resp_epoch} hold (a strong quorum is {strong_quorum})",
                parts.blocks.len(),
            );
            return self.on_transferred_blocks(resp_epoch, parts.blocks, &parts.voters);
        }
        if let Some(c) = self.lock_catchup()?.as_mut() {
            if resp_epoch <= c.policy.epoch_number || resp_epoch > c.accept_max_epoch() {
                return Ok(());
            }
            c.clear_in_flight_epoch(sent_by, resp_epoch);
            let blocks_len = parts.blocks.len();
            let pref = c
                .prefetched
                .entry(resp_epoch)
                .or_insert_with(|| PrefetchedEpoch::new_for(resp_epoch));
            if pref.verified_nodes.is_empty() {
                pref.verified_nodes = epoch_nodes;
            }
            for (block, view) in parts.blocks {
                pref.collected.insert(block, view);
            }
            pref.voters.extend(parts.voters);
            for (block, pre_prepare, encoded) in parts.proposals {
                pref.proposals.insert(block, pre_prepare);
                pref.certificates.entry(block).or_insert(encoded);
            }
            crate::diag::diag_eprintln!(
                "P2P {sent_by}: buffered {blocks_len} prefetched certificate(s) of epoch {resp_epoch} ({} total)",
                pref.collected.len()
            );
        }
        Ok(())
    }

    /// A peer (`from`, the signer of the response) answered an in-flight block transfer request with nothing.
    ///
    /// [CANTON-NOTE: SEMANTICS] `StateTransferBehavior.scala:372-402`: an empty answer means "nothing to transfer"; for prefetched epochs or below
    /// weak quorum on the current epoch, the node records `from` as empty for that epoch and immediately rotates to an untried peer rather than stalling
    /// for 4s. Under non-onboarding catch-up on the current epoch, once a weak quorum (`f + 1`) of distinct peers answer empty it is taken as pruned.
    pub fn on_empty_transferred_epoch(&self, from: &str) -> Result<(), String> {
        let nodes = lock_or_recover(&self.nodes, "nodes").clone();
        let mut finished_onboarding: Option<CatchUp> = None;
        let mut rotate_epoch: Option<i64> = None;
        let (done, again) = {
            let mut guard = self.lock_catchup()?;
            let Some(c) = guard.as_mut() else {
                return Ok(());
            };
            let target_ep = c
                .take_in_flight_for_empty(from)
                .unwrap_or(c.policy.epoch_number);
            if target_ep > c.policy.epoch_number {
                if let Some(pref) = c.prefetched.get_mut(&target_ep) {
                    if from != self.member {
                        pref.empty_from.insert(from.to_string());
                    }
                    rotate_epoch = Some(target_ep);
                }
                (None, false)
            } else if c.onboarding {
                if c.settling_epoch.is_some() {
                    return Ok(());
                }
                let weak = canton_bft_orderer::topology::weak_quorum_size(c.policy.nodes.len());
                if from != self.member && c.policy.nodes.iter().any(|n| n == from) {
                    c.empty_from.insert(from.to_string());
                }
                if c.empty_from.len() < weak {
                    crate::diag::diag_eprintln!(
                        "CONSENSUS onboarding state transfer: {from} has nothing of epoch {} ({} of {weak}); rotating peer",
                        c.policy.epoch_number,
                        c.empty_from.len()
                    );
                    rotate_epoch = Some(c.policy.epoch_number);
                    (None, false)
                } else if c.policy.epoch_number >= c.target_epoch
                    && c.policy.nodes.iter().any(|n| n == &self.member)
                {
                    finished_onboarding = guard.take();
                    (None, false)
                } else {
                    crate::diag::diag_eprintln!(
                        "CONSENSUS onboarding state transfer: weak quorum answered empty at epoch {} (target {}, member_in_epoch={}); retaining epoch rather than skipping",
                        c.policy.epoch_number,
                        c.target_epoch,
                        c.policy.nodes.iter().any(|n| n == &self.member)
                    );
                    c.empty_from.clear();
                    (None, false)
                }
            } else {
                let weak = canton_bft_orderer::topology::weak_quorum_size(nodes.len());
                if from != self.member && nodes.iter().any(|n| n == from) {
                    c.empty_from.insert(from.to_string());
                }
                if c.empty_from.len() < weak {
                    crate::diag::diag_eprintln!(
                        "CONSENSUS state transfer: {from} has nothing of epoch {} ({} of the {weak} empty answers that make it pruned); rotating peer",
                        c.policy.epoch_number,
                        c.empty_from.len()
                    );
                    rotate_epoch = Some(c.policy.epoch_number);
                    (None, false)
                } else {
                    crate::diag::diag_eprintln!(
                        "CONSENSUS state transfer: {} peers have nothing of epoch {}: taken as pruned, skipped without output",
                        c.empty_from.len(),
                        c.policy.epoch_number
                    );
                    self.finish_or_advance_catchup(&nodes, &[], &mut guard)
                }
            }
        };
        if let Some(c) = finished_onboarding {
            self.complete_onboarding_catchup(c)?;
            return Ok(());
        }
        if let Some(ep) = rotate_epoch {
            self.rotate_epoch_immediately_if_untried(ep)?;
            return Ok(());
        }
        self.finish_legacy_catchup(again, done.map(Box::new), &nodes)?;
        Ok(())
    }

    /// Writes the leader selection state once for each epoch (state file `.policy`, `.snapshot_meta`, and/or `ord_leader_selection_state`).
    pub(super) fn save_policy(
        &self,
        policy: &canton_bft_orderer::blacklist::PolicyState,
    ) -> Result<(), String> {
        let mut last = lock_critical(&self.last_policy_epoch, "last_policy_epoch")?;
        if *last == policy.epoch_number {
            return Ok(());
        }
        let path = lock_critical(&self.policy_file, "policy_file")?.clone();
        if let Some(path) = path {
            let tmp = path.with_extension("policy.tmp");
            let _ =
                std::fs::write(&tmp, policy.to_text()).and_then(|()| std::fs::rename(&tmp, &path));
        }
        let ord_store = lock_critical(&self.ord_store, "ord_store")?.clone();
        if let Some(store) = ord_store {
            store.save_leader_policy(policy);
        }
        self.record_leader_policy_meta(policy)?;
        *last = policy.epoch_number;
        Ok(())
    }

    /// A commit certificate of a peer's retransmission (a strong quorum of commits for a proposal): the block is ordered without this node's own votes. The node
    /// verifies the certificate (signatures, senders, hash, quorum); its messages are recorded only once it is taken. Returns why it was not taken.
    pub fn on_commit_certificate(
        &self,
        cert: canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::CommitCertificate,
    ) -> Result<(), String> {
        let messages: Vec<SignedMessage> = cert
            .pre_prepare
            .iter()
            .chain(&cert.commits)
            .cloned()
            .collect();
        let (ms, micros) = self.now();
        let (out, events, regressed) = {
            let mut guard = lock_critical(&self.node, "node")?;
            match guard.as_mut() {
                Some(n) => {
                    let res = n.on_commit_certificate(cert, ms, micros)?;
                    self.save_policy(n.policy_state())?;
                    (res, n.take_events(), n.take_regressed_proofs())
                }
                None => return Err("the consensus has not started".into()),
            }
        };
        // before the events: a block ordered by the certificate saves its messages from what is recorded
        self.record_pbft_messages(&messages, true, true)?;
        self.after_events_with_regressed(events, regressed)?;
        self.broadcast(out)
    }

    /// The clock: a leader whose time has come proposes, and periodic status retransmissions run under the L8 cadence.
    pub fn tick(&self) -> Result<(), String> {
        self.tick_at(std::time::Instant::now())
    }

    /// Same as [`Self::tick`] with an explicit monotonic timestamp for deterministic cadence testing.
    pub fn tick_at(&self, now: std::time::Instant) -> Result<(), String> {
        let backpressure = self.update_output_backpressure()?;
        if !backpressure {
            self.start_pending_epoch()?;
        }
        self.prune_closed_senders();
        self.flush_peer_retries_at(now);
        let gating = self.quorum_gating_enabled();
        if !gating || self.is_availability_quorum_ready() {
            if let Ok(ep) = self.last_known_epoch() {
                self.prune_disseminating(ep);
            }
            if self.is_started() {
                self.disseminate()?;
            } else if gating {
                self.disseminate_pre_consensus(now)?;
            }
        }
        if gating
            && !self.is_started()
            && self.is_consensus_quorum_ready()
            && self.take_deferred_genesis_start()
        {
            self.start_genesis_or_resume()?;
        }
        if gating && !self.is_consensus_quorum_ready() && self.is_genesis_startup()? {
            self.metrics.record_state_transfer_request_out();
            self.request_epoch_at(now)?;
            return Ok(());
        }
        let (ms, micros) = self.now();
        let (out, events, regressed) = {
            let mut guard =
                lock_critical(&self.node, "node").inspect_err(|e| self.health.trip(e))?;
            match guard.as_mut() {
                Some(n) => {
                    n.set_output_backpressure(backpressure);
                    let mut out =
                        if !backpressure && !self.defers_epoch_start() && n.awaiting_next_epoch() {
                            n.start_next_epoch(None, None, ms, micros)
                        } else {
                            Vec::new()
                        };
                    out.extend(n.tick(ms, micros));
                    self.save_policy(n.policy_state())?;
                    (out, n.take_events(), n.take_regressed_proofs())
                }
                None => {
                    drop(guard);
                    // A state transfer whose request went unanswered for `BLOCK_TRANSFER_RETRY_INTERVAL` (4s)
                    // rotates to the next round-robin peer (`StateTransferManager.scala`).
                    self.metrics.record_state_transfer_request_out();
                    self.request_epoch_at(now)?;
                    return Ok(());
                }
            }
        };
        self.after_events_with_regressed_at(events, regressed, now)?;
        self.broadcast(out)?;
        // [CANTON-NOTE: RETRANSMISSION] `RetransmissionsManager`: a started node asks one round-robin peer
        // for what it lacks (`3s` normal, `500ms` once its own segment completes, immediate at epoch start).
        self.maybe_send_periodic_status(now)
    }
}

pub(super) fn report(events: Vec<canton_bft_orderer::node::Event>) {
    for e in events {
        match e {
            canton_bft_orderer::node::Event::BlockOrdered {
                epoch,
                block,
                empty,
            } => {
                crate::diag::diag_eprintln!(
                    "CONSENSUS ordered block {block} of epoch {epoch}{}",
                    if empty { " (empty)" } else { "" }
                )
            }
            canton_bft_orderer::node::Event::BlockOutput {
                epoch,
                block,
                bft_time_micros,
                previous_known,
                batches,
                ..
            } => crate::diag::diag_eprintln!(
                "OUTPUT block {block} epoch {epoch} bft_time_micros {bft_time_micros} previous_known {previous_known} batches {}",
                batches.len()
            ),
            canton_bft_orderer::node::Event::EpochStarted { epoch, start_block } => {
                crate::diag::diag_eprintln!("CONSENSUS epoch {epoch} started at block {start_block}")
            }
            canton_bft_orderer::node::Event::ViewChangeStarted {
                epoch,
                first_block,
                view,
                leader,
            } => crate::diag::diag_eprintln!(
                "CONSENSUS segment starting at block {first_block} of epoch {epoch} moves to view {view}, led by {leader}"
            ),
            canton_bft_orderer::node::Event::ViewChangeCompleted {
                epoch,
                first_block,
                view,
            } => crate::diag::diag_eprintln!(
                "CONSENSUS view change of the segment starting at block {first_block} of epoch {epoch} completed in view {view}"
            ),
            canton_bft_orderer::node::Event::RequestMissingPrePrepare {
                epoch,
                block,
                nodes_with_pre_prepare,
            } => crate::diag::diag_eprintln!(
                "CONSENSUS requesting missing pre-prepare for block {block} of epoch {epoch} from {} peer(s)",
                nodes_with_pre_prepare.len()
            ),
            canton_bft_orderer::node::Event::Dropped(why) => crate::diag::diag_eprintln!("CONSENSUS dropped: {why}"),
            canton_bft_orderer::node::Event::BlockCertified { .. }
            | canton_bft_orderer::node::Event::BlockStarted { .. } => {}
            canton_bft_orderer::node::Event::OffBoarded { epoch } => crate::diag::diag_eprintln!(
                "CONSENSUS this node is not in the ordering topology of epoch {epoch}: it no longer takes part in consensus"
            ),
        }
    }
}
