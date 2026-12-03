//! The ordering topology of the next epoch, read when the output has the epoch's last block (U-74 S6): `OutputModule.fetchNewEpochTopologyIfNeeded`
//! asks the topology for the snapshot at the epoch's end BFT time plus one microsecond (`CantonOrderingTopologyProvider.getOrderingTopologyAt`), and
//! consensus starts the epoch with it (`NewEpochMembership`), or not at all when this node is no longer in it (`startNewEpochUnlessOffboarded`).
//!
//! [CANTON-NOTE: SEMANTICS] The output gives the blocks to this node's sequencer in order and synchronously, so once the epoch's last block is out the
//! sequencer's topology store holds every transaction sequenced up to the epoch's end; a change is in force at `sequenced + topologyChangeDelay`,
//! so the snapshot at `end + 1µs` is the official one (the official node waits for its topology processor to reach that time, `awaitMaxTimestamp`).

use std::sync::Arc;

use super::{lock_critical, lock_or_recover, Consensus};

/// What the synchronizer's topology has in force at a time (microseconds) for the orderer: the active sequencers (`SEQ::name::namespace`) of its
/// `SequencerSynchronizerState` (`None`: there is none, the current nodes are kept), and the payload of its `DynamicSequencingParametersState`
/// (`None`: the defaults).
#[derive(Clone, Debug, Default)]
pub struct OrderingTopologyAt {
    pub sequencers: Option<Vec<String>>,
    pub sequencing_parameters: Option<Vec<u8>>,
}

/// Where the orderer reads [`OrderingTopologyAt`] (`OrderingTopologyProvider.getOrderingTopologyAt`); `i64::MAX` asks for the head state.
pub type OrderingTopologySource = Arc<dyn Fn(i64) -> OrderingTopologyAt + Send + Sync>;

impl Consensus {
    /// Where the next epochs' ordering topology comes from: this node's sequencer topology at the end of each epoch. From then on an epoch starts
    /// only once the output has its predecessor's last block (set before the consensus starts).
    pub fn set_ordering_topology_source(&self, source: OrderingTopologySource) {
        // the parameters of the epoch the node starts in: the head state (the official node reads the start epoch's snapshot)
        let head = source(i64::MAX);
        self.adopt_sequencing_parameters(head.sequencing_parameters.as_deref());
        *lock_or_recover(&self.sequencer_group_source, "sequencer_group_source") = Some(source);
    }

    /// The parameters of a `DynamicSequencingParametersState` payload become the current ones (the defaults when there is none or it does not parse,
    /// as `CantonOrderingTopologyProvider` warns and does).
    pub(super) fn adopt_sequencing_parameters(
        &self,
        payload: Option<&[u8]>,
    ) -> canton_bft_orderer::sequencing_parameters::SequencingParameters {
        let (params, why) =
            canton_bft_orderer::sequencing_parameters::SequencingParameters::from_topology(payload);
        if let Some(why) = why {
            crate::diag::diag_eprintln!(
                "CONSENSUS the dynamic sequencing parameters do not parse, the defaults apply: {why}"
            );
        }
        *lock_or_recover(&self.sequencing_params, "sequencing_params") = params;
        params
    }

    /// The sequencing parameters of the current epoch (U-74 S9).
    pub fn sequencing_parameters(
        &self,
    ) -> canton_bft_orderer::sequencing_parameters::SequencingParameters {
        *lock_or_recover(&self.sequencing_params, "sequencing_params")
    }

    /// The length of an epoch of `nodes` nodes: the configured one, or the parameters' segment length times the nodes (`SegmentLength.epochLength`).
    pub(super) fn epoch_length_for(&self, nodes: usize) -> i64 {
        self.epoch_length
            .unwrap_or_else(|| self.sequencing_parameters().epoch_length(nodes.max(1)))
    }

    pub(super) fn defers_epoch_start(&self) -> bool {
        lock_or_recover(&self.sequencer_group_source, "sequencer_group_source").is_some()
    }

    /// The output has the last block of `epoch` (BFT time `block_time`, `requests` requests): the next epoch's topology is the one at the epoch's end
    /// BFT time plus one microsecond (`BftTime.epochEndBftTime`, `TopologyActivationTime(epochEndBftTime.immediateSuccessor)`).
    pub(super) fn note_epoch_output_end(&self, epoch: i64, block_time: i64, requests: usize) {
        if !self.defers_epoch_start() {
            return;
        }
        let activation = canton_bft_orderer::bft_time::epoch_end_bft_time(block_time, requests)
            .saturating_add(1);
        *lock_or_recover(&self.pending_epoch_start, "pending_epoch_start") =
            Some((epoch, activation));
    }

    /// Starts the epoch after the one whose end the output reached, once consensus has ordered all of its blocks and waits for it.
    pub(super) fn start_pending_epoch(&self) -> Result<(), String> {
        let Some((epoch, activation)) =
            *lock_or_recover(&self.pending_epoch_start, "pending_epoch_start")
        else {
            return Ok(());
        };
        let source =
            lock_or_recover(&self.sequencer_group_source, "sequencer_group_source").clone();
        let Some(source) = source else {
            return Ok(());
        };
        let (ms, micros) = self.now();
        let (out, events, regressed) = {
            let mut guard = lock_critical(&self.node, "node")?;
            let Some(node) = guard.as_mut() else {
                // a state transfer or a restart in progress: the epoch a node starts is decided where it joins
                *lock_or_recover(&self.pending_epoch_start, "pending_epoch_start") = None;
                return Ok(());
            };
            if node.epoch_number() != epoch {
                *lock_or_recover(&self.pending_epoch_start, "pending_epoch_start") = None;
                return Ok(());
            }
            if !node.awaiting_next_epoch() {
                // the output got ahead of consensus: it starts once every block of the epoch is ordered
                return Ok(());
            }
            *lock_or_recover(&self.pending_epoch_start, "pending_epoch_start") = None;
            let at = source(activation);
            let params = self.adopt_sequencing_parameters(at.sequencing_parameters.as_deref());
            // no sequencer group in force: the current nodes run the next epoch, on the parameters in force
            let mut nodes = at
                .sequencers
                .filter(|nodes| !nodes.is_empty())
                .unwrap_or_else(|| node.policy_state().nodes.clone());
            nodes.sort();
            nodes.dedup();
            let length = self.epoch_length_for(nodes.len());
            let topology = Some(canton_bft_orderer::node::EpochTopology {
                nodes,
                length,
                params: Some(params),
            });
            if let Some(t) = &topology {
                crate::diag::diag_eprintln!(
                    "CONSENSUS epoch {} runs on the topology at {activation}: {} node(s), length {}",
                    epoch + 1,
                    t.nodes.len(),
                    t.length
                );
                // the consensus' view of the membership follows (catch-up detection, state transfer quorums)
                *lock_or_recover(&self.nodes, "nodes") = t.nodes.clone();
            }
            let keys = self.key_lookup_pinned();
            self.record_pending_epoch_topology_ts(epoch + 1, activation);
            let out = node.start_next_epoch(topology, Some(keys), ms, micros);
            self.save_policy(node.policy_state())?;
            let regressed = node.take_regressed_proofs();
            (out, node.take_events(), regressed)
        };
        self.after_events_with_regressed(events, regressed)?;
        self.broadcast(out)
    }

    /// The keys the epoch's messages are verified with, fixed when it starts (`CantonCryptoProvider(snapshot)`): the sequencers' keys as this node's
    /// registry has them now, and this node's own.
    ///
    /// [CANTON-NOTE: LIMITATION] The official provider reads the keys of the topology snapshot at the epoch's start; the registry takes a key change
    /// when it is sequenced, up to `topologyChangeDelay` (250 ms) before it is in force. The keys stay fixed for the whole epoch either way.
    fn key_lookup_pinned(&self) -> canton_bft_orderer::node::KeyLookup {
        let snapshot: std::collections::BTreeMap<String, Vec<canton_algo::signing::PublicKey>> =
            self.registry
                .members()
                .into_iter()
                .filter_map(|m| self.registry.get(&m).map(|r| (m, r.signing_keys)))
                .collect();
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
            snapshot
                .get(from)
                .and_then(|keys| keys.iter().find(|k| k.id == fingerprint).cloned())
        })
    }
}
