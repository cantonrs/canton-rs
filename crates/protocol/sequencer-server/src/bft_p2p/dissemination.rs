//! Mempool, batch availability dissemination, and ordered output delivery for [`Consensus`].

use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::BftOrderingMessage;

use super::ordering::report;
use super::{
    lock_critical, lock_or_recover, pbft_discriminator, BlockEndSink, Consensus, Dissemination,
    OutputRequest, OutputSink, SignedMessage,
};

impl Consensus {
    /// The view change timeout the official nodes were configured with (`view-change-timeout-override`).
    pub fn set_view_change_timeout_ms(&mut self, millis: u64) {
        self.view_change_timeout_ms = Some(millis);
    }

    fn ack_signing_key(
        &self,
        from: &str,
        signed_by: &str,
        own_key: Option<&canton_algo::signing::PublicKey>,
    ) -> Option<canton_algo::signing::PublicKey> {
        if let Some(key) = own_key {
            if from == self.member && signed_by == self.fingerprint {
                return Some(key.clone());
            }
        }
        self.registry
            .get(from)
            .and_then(|r| r.signing_keys.into_iter().find(|k| k.id == signed_by))
    }

    /// A peer's `StoreResponse`: its ack of one of this node's batches, checked against the current
    /// ordering membership and the exact key matching `signature.signed_by` (`DisseminationStatus.scala:136`).
    pub fn on_store_response(
        &self,
        from: &str,
        response: canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::StoreResponse,
    ) -> Result<(), String> {
        use canton_bft_orderer::availability::{verify_ack, BatchId};
        let Some(signature) = response.signature else {
            return Ok(());
        };
        if !lock_or_recover(&self.nodes, "nodes")
            .iter()
            .any(|n| n == from)
        {
            crate::diag::diag_eprintln!(
                "AVAILABILITY ignoring ack from {from}: not in current ordering topology"
            );
            return Ok(());
        }
        let epoch = {
            let d = lock_critical(&self.disseminating, "disseminating")?;
            let Some(entry) = d.get(&response.batch_id) else {
                return Ok(());
            };
            if entry.acks.contains_key(from) {
                return Ok(());
            }
            entry.epoch
        };
        let verified = BatchId::from_proto(&response.batch_id)
            .ok()
            .zip(self.ack_signing_key(from, &signature.signed_by, None))
            .is_some_and(|(batch_id, key)| {
                verify_ack(&batch_id, epoch, from, &signature, &key).is_ok()
            });
        if !verified {
            crate::diag::diag_eprintln!("AVAILABILITY an ack of {from} that does not verify");
            return Ok(());
        }
        // [CANTON-NOTE: SEMANTICS] `AvailabilityModule.scala:371-373`, `DisseminationStatus.scala:129-136`:
        // re-check membership after signature verification in case a topology change removed `from` concurrently.
        if !lock_or_recover(&self.nodes, "nodes")
            .iter()
            .any(|n| n == from)
        {
            return Ok(());
        }
        if let Some(entry) =
            lock_critical(&self.disseminating, "disseminating")?.get_mut(&response.batch_id)
        {
            entry.acks.entry(from.to_string()).or_insert(signature);
        }
        self.finish_dissemination(&response.batch_id)
    }

    /// Prunes expired `self.disseminating` entries beyond the batch validity window
    /// (`AvailabilityModule.scala:574-587`) so `disseminating` remains strictly bounded.
    pub fn prune_disseminating(&self, current_epoch: i64) -> usize {
        use canton_bft_orderer::verify::{batch_still_valid, BATCH_VALIDITY_EPOCHS};
        let min_retained = current_epoch.saturating_sub(BATCH_VALIDITY_EPOCHS + 1);
        let Ok(mut d) = lock_critical(&self.disseminating, "disseminating") else {
            return 0;
        };
        let before = d.len();
        d.retain(|_, entry| {
            entry.epoch >= min_retained && batch_still_valid(entry.epoch, current_epoch)
        });
        let removed = before.saturating_sub(d.len());
        self.metrics.record_disseminating_pruned(removed as u64);
        removed
    }

    /// Revalidates in-flight batch disseminations and any proofs returned from consensus after a
    /// topology change or epoch transition (`DisseminationStatus.scala:78-107`,
    /// `AvailabilityModule.scala:821-901`).
    ///
    /// [CANTON-NOTE: INVARIANT] Accepts `current_epoch` by value so callers never hold `self.node`
    /// across `revalidate_dissemination`, avoiding lock-order deadlocks with `finish_dissemination`.
    pub(super) fn revalidate_dissemination(
        &self,
        regressed: Vec<canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::ProofOfAvailability>,
        current_epoch: i64,
    ) -> Result<(), String> {
        use canton_bft_orderer::availability::{sign_ack, verify_ack, BatchId};
        use canton_bft_orderer::verify::batch_still_valid;
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
            availability_message, AvailabilityMessage, StoreRequest,
        };
        if regressed.is_empty() && lock_critical(&self.disseminating, "disseminating")?.is_empty() {
            return Ok(());
        }
        let active_nodes = lock_or_recover(&self.nodes, "nodes").clone();
        let self_in_topology = active_nodes.iter().any(|n| n == &self.member);
        let weak = canton_bft_orderer::topology::weak_quorum_size(active_nodes.len().max(1));
        let own_signing_key = ed25519_dalek::SigningKey::from_bytes(&self.signing_seed);
        let own_key = canton_algo::member_signature::own_ed25519_key(
            &canton_participant::topology_wire::Ed25519Key::from_seed(self.signing_seed).spki_der,
        )
        .ok();
        let is_valid_ack =
            |batch_id_bytes: &[u8],
             epoch: i64,
             from: &str,
             sig: &canton_proto::com::digitalasset::canton::crypto::v30::Signature|
             -> bool {
                if !active_nodes.iter().any(|n| n == from) {
                    return false;
                }
                let Ok(batch_id) = BatchId::from_proto(batch_id_bytes) else {
                    return false;
                };
                let Some(key) = self.ack_signing_key(from, &sig.signed_by, own_key.as_ref()) else {
                    return false;
                };
                verify_ack(&batch_id, epoch, from, sig, &key).is_ok()
            };

        let regressed_entries = if regressed.is_empty() {
            Vec::new()
        } else {
            let present_batches: std::collections::BTreeSet<Vec<u8>> = {
                let stored = lock_or_recover(&self.batches, "batches");
                regressed
                    .iter()
                    .filter(|p| stored.contains_key(&p.batch_id))
                    .map(|p| p.batch_id.clone())
                    .collect()
            };
            regressed
                .into_iter()
                .filter(|p| {
                    present_batches.contains(&p.batch_id)
                        && batch_still_valid(p.epoch_number, current_epoch)
                })
                .map(|p| {
                    let mut acks = std::collections::BTreeMap::new();
                    for ack in p.acks {
                        if let Some(sig) = ack.signature {
                            if !acks.contains_key(&ack.from)
                                && is_valid_ack(&p.batch_id, p.epoch_number, &ack.from, &sig)
                            {
                                acks.insert(ack.from, sig);
                            }
                        }
                    }
                    (p.batch_id, p.epoch_number, acks)
                })
                .collect()
        };

        let mut ready_ids = Vec::new();
        let mut need_send: Vec<(Vec<u8>, Vec<String>)> = Vec::new();
        let now = std::time::Instant::now();
        {
            let mut d = lock_critical(&self.disseminating, "disseminating")?;
            for (batch_id, epoch, acks) in regressed_entries {
                let entry = d.entry(batch_id).or_insert_with(|| Dissemination {
                    epoch,
                    acks: std::collections::BTreeMap::new(),
                    proof_queued: false,
                    sent_to: std::collections::BTreeMap::new(),
                });
                for (from, sig) in acks {
                    entry.acks.entry(from).or_insert(sig);
                }
            }
            d.retain(|_, entry| batch_still_valid(entry.epoch, current_epoch));
            for (id, entry) in d.iter_mut() {
                entry
                    .acks
                    .retain(|from, sig| is_valid_ack(id, entry.epoch, from, sig));
                if self_in_topology && !entry.acks.contains_key(&self.member) {
                    if let Ok(batch_id) = BatchId::from_proto(id) {
                        if let Ok(ack) = sign_ack(
                            &batch_id,
                            entry.epoch,
                            &self.member,
                            &own_signing_key,
                            &self.fingerprint,
                        ) {
                            entry.acks.insert(self.member.clone(), ack);
                        }
                    }
                }
                if entry.proof_queued {
                    continue;
                }
                if entry.acks.len() >= weak {
                    ready_ids.push(id.clone());
                } else {
                    let missing_peers: Vec<String> = active_nodes
                        .iter()
                        .filter(|peer| *peer != &self.member && !entry.acks.contains_key(*peer))
                        .cloned()
                        .collect();
                    if !missing_peers.is_empty() {
                        for peer in &missing_peers {
                            entry.sent_to.insert(peer.clone(), now);
                        }
                        need_send.push((id.clone(), missing_peers));
                    }
                }
            }
        }

        for id in ready_ids {
            self.finish_dissemination(&id)?;
        }
        if !need_send.is_empty() {
            let to_send: Vec<_> = {
                let stored = lock_or_recover(&self.batches, "batches");
                need_send
                    .into_iter()
                    .filter_map(|(id, peers)| {
                        stored.get(&id).cloned().map(|batch| (id, batch, peers))
                    })
                    .collect()
            };
            for (id, batch, peers) in to_send {
                for peer in peers {
                    self.send_availability(
                        &peer,
                        AvailabilityMessage {
                            message: Some(availability_message::Message::StoreRequest(
                                StoreRequest {
                                    batch_id: id.clone(),
                                    batch: Some(batch.clone()),
                                },
                            )),
                        },
                    );
                }
            }
        }
        Ok(())
    }

    /// When a batch has acks from at least a weak quorum of the nodes, its proof of availability goes to the consensus (the node proposes it in its next block).
    pub(super) fn finish_dissemination(&self, id: &[u8]) -> Result<(), String> {
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{AvailabilityAck, ProofOfAvailability};
        let weak = canton_bft_orderer::topology::weak_quorum_size(
            lock_or_recover(&self.nodes, "nodes").len().max(1),
        );
        let proof = {
            let mut d = lock_critical(&self.disseminating, "disseminating")?;
            let Some(entry) = d.get_mut(id) else {
                return Ok(());
            };
            if entry.proof_queued || entry.acks.len() < weak {
                return Ok(());
            }
            entry.proof_queued = true;
            let proof = ProofOfAvailability {
                batch_id: id.to_vec(),
                acks: entry
                    .acks
                    .iter()
                    .map(|(from, signature)| AvailabilityAck {
                        from: from.clone(),
                        signature: Some(signature.clone()),
                    })
                    .collect(),
                epoch_number: entry.epoch,
            };
            // the acks are done: later ones are ignored
            d.remove(id);
            proof
        };
        self.metrics.record_batch_disseminated();
        if let Some(n) = lock_critical(&self.node, "node")?.as_mut() {
            if let Err(full) = n.queue_proof(proof) {
                crate::diag::diag_eprintln!(
                    "AVAILABILITY consensus proof queue full ({}/{}): backpressure active",
                    full.queued,
                    full.limit
                );
                return Ok(());
            }
            crate::diag::diag_eprintln!(
                "AVAILABILITY a batch is available: its proof waits for this node's next block"
            );
        } else if self.quorum_gating_enabled() {
            self.push_pending_startup_proof(proof);
        }
        Ok(())
    }

    /// Gives the requests of the decided blocks to a sequencer.
    pub fn set_sink(&self, sink: OutputSink) {
        *lock_or_recover(&self.sink, "sink") = Some(sink);
    }

    /// Registers a callback invoked after all requests of each decided block are handed to [`OutputSink`].
    pub fn set_block_end_sink(&self, sink: BlockEndSink) {
        *lock_or_recover(&self.block_end_sink, "block_end_sink") = Some(sink);
    }

    /// Test convenience wrapper for processing node events with no regressed availability proofs.
    #[cfg(test)]
    pub(super) fn after_events(
        &self,
        events: Vec<canton_bft_orderer::node::Event>,
    ) -> Result<(), String> {
        self.after_events_with_regressed(events, Vec::new())
    }

    /// What the node reported: printed, persisted to `ord_*` when attached, and the blocks that
    /// left the orderer go to the output stage, revalidating in-flight availability dissemination on
    /// epoch transitions.
    ///
    /// [CANTON-NOTE: WHY] Accepts `regressed` proofs separately from `self.node` so callers capture
    /// `node.take_regressed_proofs()` while holding `self.node`, release `self.node`, and then pass
    /// them here without lock-order deadlock.
    pub(super) fn after_events_with_regressed(
        &self,
        events: Vec<canton_bft_orderer::node::Event>,
        regressed: Vec<canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::ProofOfAvailability>,
    ) -> Result<(), String> {
        self.after_events_with_regressed_at(events, regressed, std::time::Instant::now())
    }

    pub(super) fn after_events_with_regressed_at(
        &self,
        events: Vec<canton_bft_orderer::node::Event>,
        regressed: Vec<canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::ProofOfAvailability>,
        now: std::time::Instant,
    ) -> Result<(), String> {
        use prost::Message as _;
        let mut latest_block_bft_time: Option<i64> = None;
        {
            let mut output = self.lock_output()?;
            for e in &events {
                if let canton_bft_orderer::node::Event::BlockOutput {
                    epoch,
                    block,
                    bft_time_micros,
                    is_last_in_epoch,
                    batches,
                    original_leader,
                    ..
                } = e
                {
                    latest_block_bft_time = Some(
                        latest_block_bft_time
                            .map_or(*bft_time_micros, |prev| prev.max(*bft_time_micros)),
                    );
                    output.waiting.push_back((
                        *epoch,
                        *block,
                        *bft_time_micros,
                        *is_last_in_epoch,
                        original_leader.clone(),
                        batches.clone(),
                    ));
                }
            }
        }
        if let Some(ts) = latest_block_bft_time {
            self.update_latest_sequencing_time(ts);
        }
        let bp = self.update_output_backpressure()?;
        if let Ok(mut guard) = lock_critical(&self.node, "node") {
            if let Some(n) = guard.as_mut() {
                n.set_output_backpressure(bp);
            }
        }
        let ord_store = lock_critical(&self.ord_store, "ord_store")?.clone();
        let nodes_count = lock_or_recover(&self.nodes, "nodes").len().max(1) as i64;
        let epoch_length = self.epoch_length_for(nodes_count as usize);
        for e in &events {
            match e {
                canton_bft_orderer::node::Event::EpochStarted { epoch, start_block } => {
                    let write_epoch = {
                        let mut s =
                            lock_critical(&self.saved_epoch_started, "saved_epoch_started")?;
                        if *epoch > *s {
                            *s = *epoch;
                            true
                        } else {
                            false
                        }
                    };
                    if write_epoch {
                        let topology_ts = self.resolve_epoch_topology_ts(*epoch)?;
                        let started = crate::ord_store::OrdEpoch {
                            epoch_number: *epoch,
                            start_block_number: *start_block,
                            epoch_length,
                            topology_ts,
                            in_progress: true,
                        };
                        self.record_epoch_started_meta(started.clone())?;
                        if let Some(store) = ord_store.as_ref() {
                            if *epoch > 0 {
                                store.complete_epoch(*epoch - 1);
                            }
                            store.start_epoch(started);
                        }
                    }
                }
                canton_bft_orderer::node::Event::BlockOrdered { epoch, block, .. } => {
                    if let Some(store) = ord_store.as_ref() {
                        let cache = lock_or_recover(&self.recent_pbft, "recent_pbft");
                        for m in cache.block(*epoch, *block) {
                            if let Some((_, _, _, disc)) = pbft_discriminator(m) {
                                if matches!(disc, 0 | 2) {
                                    store.save_pbft_completed(
                                        *block,
                                        *epoch,
                                        disc,
                                        m.from.clone(),
                                        m.encode_to_vec(),
                                    );
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        self.keep_certified(&events);
        let mut started_epoch: Option<i64> = None;
        let mut epoch_started = false;
        let mut has_block_ordered = false;
        let mut missing_pre_prepare_requests: Vec<(i64, i64, Vec<String>)> = Vec::new();
        let mut early_fetch_requests: Vec<(i64, Vec<canton_bft_orderer::node::BatchRef>)> =
            Vec::new();
        let mut ordered_batch_ids: Vec<Vec<u8>> = Vec::new();
        // after the promotion above, and whatever the persistence backend (see `pbft_cache::RecentPbft`)
        for e in &events {
            match e {
                canton_bft_orderer::node::Event::BlockOrdered { epoch, empty, .. } => {
                    lock_or_recover(&self.recent_pbft, "recent_pbft").on_block_ordered(*epoch);
                    self.metrics.record_block_ordered(*empty);
                    has_block_ordered = true;
                }
                canton_bft_orderer::node::Event::BlockOutput { batches, .. } => {
                    for b in batches {
                        ordered_batch_ids.push(b.id.clone());
                    }
                }
                canton_bft_orderer::node::Event::BlockStarted { block, batches, .. } => {
                    early_fetch_requests.push((*block, batches.clone()));
                }
                canton_bft_orderer::node::Event::EpochStarted { epoch, .. } => {
                    started_epoch = Some(started_epoch.map_or(*epoch, |prev| prev.max(*epoch)));
                    self.metrics.record_epoch_started();
                    epoch_started = true;
                }
                canton_bft_orderer::node::Event::OffBoarded { epoch } => {
                    started_epoch = Some(started_epoch.map_or(*epoch, |prev| prev.max(*epoch)));
                }
                canton_bft_orderer::node::Event::ViewChangeStarted { .. } => {
                    self.metrics.record_view_change_started();
                }
                canton_bft_orderer::node::Event::ViewChangeCompleted { .. } => {
                    self.metrics.record_view_change_completed();
                }
                canton_bft_orderer::node::Event::RequestMissingPrePrepare {
                    epoch,
                    block,
                    nodes_with_pre_prepare,
                } => {
                    missing_pre_prepare_requests.push((
                        *epoch,
                        *block,
                        nodes_with_pre_prepare.clone(),
                    ));
                }
                _ => {}
            }
        }
        if !ordered_batch_ids.is_empty() {
            if let Ok(mut d) = lock_critical(&self.disseminating, "disseminating") {
                for id in &ordered_batch_ids {
                    d.remove(id);
                }
            }
        }
        report(events);
        self.sync_retransmission_cadence(epoch_started, has_block_ordered, now)?;
        for (epoch, block, peers) in missing_pre_prepare_requests {
            self.send_missing_pre_prepare_request(epoch, block, &peers)?;
        }
        for (block, batches) in early_fetch_requests {
            self.prefetch_block_batches(block, &batches, now)?;
        }
        if started_epoch.is_some() || !regressed.is_empty() {
            let epoch = match started_epoch {
                Some(ep) => ep,
                None => self.last_known_epoch()?,
            };
            self.prune_disseminating(epoch);
            self.revalidate_dissemination(regressed, epoch)?;
        }
        self.release_output_at(now)
    }

    /// Lets the blocks out in the order of their numbers once every batch they name is here; missing
    /// batches are fetched from up to 2 random remaining ackers with 200ms+jitter timeout, falling
    /// back to all connected peers when ackers are exhausted or during state transfer
    /// (`AvailabilityModule.scala:1236-1305, 1593-1687`).
    pub fn release_output(&self) -> Result<(), String> {
        self.release_output_at(std::time::Instant::now())
    }

    /// Same as [`Self::release_output`] with an explicit monotonic timestamp for deterministic fetch timeout tests.
    pub fn release_output_at(&self, now: std::time::Instant) -> Result<(), String> {
        // [CANTON-NOTE: INVARIANT] One thread at a time takes the front block, hands it to the sequencer and marks it output (U-74 L9a): two
        // threads that both saw the same front gave that block twice and dropped the next, and raced on the mark's temporary file. Nothing
        // called from here lets blocks out again, so waiting for the holder cannot deadlock; it holds no state, so a poisoned lock is taken.
        let _releasing = self
            .output_release
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            let front = self.lock_output()?.waiting.front().cloned();
            let Some((epoch, block, block_time, is_last_in_epoch, leader, batches)) = front else {
                // [CANTON-NOTE: DEFENSIVE] its only failure is a poisoned output lock: propagated like every other output step, not dropped
                self.update_output_backpressure()?;
                return Ok(());
            };
            let mut requests = 0usize;
            let mut missing = Vec::new();
            {
                let stored = lock_or_recover(&self.batches, "batches");
                for b in &batches {
                    match stored.get(&b.id) {
                        Some(batch) => requests += batch.ordering_requests.len(),
                        None => missing.push(b.clone()),
                    }
                }
            }
            let already_restored = self
                .lock_output()?
                .restored_last_output_block
                .is_some_and(|last| block <= last);
            if !missing.is_empty() && !already_restored {
                self.fetch_missing_batches(block, missing, now)?;
                self.update_output_backpressure()?;
                return Ok(());
            }
            if is_last_in_epoch {
                self.note_epoch_output_end(epoch, block_time, requests);
            }
            {
                let mut o = self.lock_output()?;
                o.waiting.pop_front();
                // [CANTON-NOTE: DEFENSIVE] The block is out: its batches will not be asked for again, so their retry timestamps go (they were never removed before).
                for b in &batches {
                    o.asked.remove(&b.id);
                }
                let stale_blocks: Vec<i64> = o
                    .early_fetch_blocks
                    .keys()
                    .copied()
                    .filter(|k| *k <= block)
                    .collect();
                let mut stale_ids = Vec::new();
                for stale_block in stale_blocks {
                    if let Some(ids) = o.early_fetch_blocks.remove(&stale_block) {
                        stale_ids.extend(ids);
                    }
                }
                for id in stale_ids {
                    let still_needed = o
                        .waiting
                        .iter()
                        .any(|(_, _, _, _, _, wb)| wb.iter().any(|b| b.id == id));
                    if !still_needed {
                        o.asked.remove(&id);
                    }
                }
            }
            // the block's batches are ordered: they no longer count against the quota of the peers that had them stored
            {
                let mut quota = lock_or_recover(&self.store_quota, "store_quota");
                for ids in quota.values_mut() {
                    for b in &batches {
                        ids.remove(&b.id);
                    }
                }
            }
            // the requests of the block in order (the batches in the order of the proofs, the requests in a batch in order): each gets the block's BFT time plus its
            // index in the block, a microsecond apart (`OutputModule.blockDataToOrderedRequests`, `BftTime.requestBftTime`); the tag says what the body is
            let mut to_sink: Vec<OutputRequest> = Vec::new();
            let mut block_alters_topology = false;
            let mut block_latest_topo_ts: Option<i64> = None;
            {
                let stored = lock_or_recover(&self.batches, "batches");
                // [CANTON-NOTE: SEMANTICS] The `send` requests of a block are a microsecond apart from the block's time on: the k-th `send` gets the block time plus k.
                // An acknowledgement does not take a slot: measured against the official nodes (a block of `[acknowledge, send]` gives the send the block's time itself,
                // not one microsecond more), the source of that rule is not found yet (`OutputModule.blockDataToOrderedRequests` counts every request).
                // (for the study of the order the official nodes give the batches of a block: for each batch in the order of the proofs its id, its epoch, its number
                // of requests and the nodes that acked it)
                crate::diag::diag_eprintln!(
                    "OUTPUT-BATCHES block {block} leader {} {}",
                    leader.split("::").nth(1).unwrap_or(""),
                    batches
                        .iter()
                        .map(|b| format!(
                            "{}:e{}:n{}:a{}",
                            b.id.iter()
                                .take(6)
                                .map(|x| format!("{x:02x}"))
                                .collect::<String>(),
                            b.epoch,
                            stored.get(&b.id).map_or(0, |x| x.ordering_requests.len()),
                            b.ackers
                                .join("+")
                                .replace("SEQ::", "")
                                .split('+')
                                .map(|n| n.split("::").next().unwrap_or("").to_string())
                                .collect::<Vec<_>>()
                                .join(",")
                        ))
                        .collect::<Vec<_>>()
                        .join(" ")
                );
                // [CANTON-NOTE: SEMANTICS] `BlockReorderer.reordered` (it runs before the timestamps are fixed): the events of a block are sorted by (priority of their
                // request type, index in the block) -- verdicts 0, confirmation responses 1, confirmation requests 2, commitments 3, topology transactions 4, time
                // proofs 5, top-ups 6, acknowledgements 7 -- and then they get the block's time plus 0, 1, 2... in the **sorted** order. That is why an acknowledgement takes
                // no slot a send could have (it is last) and why a mediator's verdict is numbered before the participants' requests of the same block.
                let mut events: Vec<(u8, usize, usize, &str, &Vec<u8>)> = Vec::new();
                let mut index = 0usize;
                for (batch_position, b) in batches.iter().enumerate() {
                    let Some(batch) = stored.get(&b.id) else {
                        continue;
                    };
                    for r in &batch.ordering_requests {
                        let priority = match r.tag.as_str() {
                            "send" => {
                                crate::sequencing::submission_priority(&r.payload).unwrap_or(0)
                            }
                            _ => 7,
                        };
                        events.push((priority, index, batch_position, r.tag.as_str(), &r.payload));
                        index += 1;
                    }
                }
                events.sort_by_key(|e| (e.0, e.1));
                for (slot, (_, index, batch_position, tag, payload)) in
                    events.into_iter().enumerate()
                {
                    let time = canton_bft_orderer::bft_time::request_bft_time(block_time, slot);
                    if tag == "send"
                        && crate::sequencing::may_change_ordering_topology(
                            payload,
                            self.sequencing_parameters()
                                .stricter_detection_of_requests_potentially_changing_ordering_topology,
                        )
                    {
                        block_alters_topology = true;
                        block_latest_topo_ts = Some(time);
                    }
                    match (tag, crate::sequencing::read_submission(payload)) {
                        ("send", Some((sender, id))) => {
                            crate::diag::diag_eprintln!("OUTPUT-REQUEST block {block} index {index} time_micros {time} send {sender} id {id} batch {batch_position}");
                        }
                        _ => {
                            crate::diag::diag_eprintln!("OUTPUT-REQUEST block {block} index {index} time_micros {time} {tag} batch {batch_position}");
                        }
                    }
                    to_sink.push(OutputRequest {
                        block,
                        time_micros: time,
                        tag: tag.to_string(),
                        body: payload.clone(),
                        orderer: leader.clone(),
                    });
                }
            }
            let (already_output, epoch_could_alter, tick_topology, tick_at_least) = {
                let mut o = self.lock_output()?;
                let already = o
                    .restored_last_output_block
                    .is_some_and(|last| block <= last);
                if o.current_epoch != Some(epoch) {
                    o.epoch_could_alter_topology = o.pending_next_epoch_topology;
                    o.current_epoch = Some(epoch);
                }
                if block_alters_topology {
                    o.epoch_could_alter_topology = true;
                }
                if let Some(ts) = block_latest_topo_ts {
                    o.latest_topology_tx_ts = Some(ts);
                }
                let could_alter = o.epoch_could_alter_topology;
                let tick_topology = is_last_in_epoch && could_alter;
                let tick_at_least = tick_topology.then(|| {
                    canton_bft_orderer::bft_time::epoch_end_bft_time(block_time, requests)
                });
                if !already {
                    o.latest_output = Some((epoch, block, block_time));
                }
                (already, could_alter, tick_topology, tick_at_least)
            };
            if !already_output {
                self.update_latest_sequencing_time(block_time);
                self.metrics.record_block_output();
                self.metrics
                    .record_performance_sample(self.performance_metrics_enabled(), requests as u64);
            }
            crate::diag::diag_eprintln!(
                "OUTPUT-READY block {block} epoch {epoch} requests {requests} is_last_in_epoch {is_last_in_epoch} could_alter_topology {epoch_could_alter} tick_topology {tick_topology}"
            );
            if !already_output {
                // the sequencer, if this node has one, takes the requests in the order of the block (the locks above are let go: it may take its time)
                let sink = lock_or_recover(&self.sink, "sink").clone();
                if let Some(sink) = sink {
                    for request in to_sink {
                        sink(request);
                    }
                }
                let end_sink = lock_or_recover(&self.block_end_sink, "block_end_sink").clone();
                let has_pending = match end_sink {
                    Some(end_sink) => end_sink(block, block_time, tick_at_least),
                    None => match tick_at_least {
                        Some(epoch_end) => {
                            let out = self.lock_output()?;
                            out.latest_topology_tx_ts.is_some_and(|tx| {
                                tx + crate::synchronizer_state::TOPOLOGY_CHANGE_DELAY_MICROS
                                    > epoch_end
                            })
                        }
                        None => false,
                    },
                };
                if is_last_in_epoch {
                    self.lock_output()?.pending_next_epoch_topology =
                        if tick_topology { has_pending } else { false };
                }
                // [CANTON-NOTE: INVARIANT] The block is marked output only once the sequencer took it (U-74 L9a): a restart before the mark gives it
                // again and the sequencer skips what it took (`Sequencer::apply_ordered_request`); marked first, a stop in between lost it.
                self.record_output_mark(
                    epoch,
                    block,
                    block_time,
                    is_last_in_epoch,
                    block_alters_topology,
                    epoch_could_alter,
                )?;
            } else if is_last_in_epoch {
                self.lock_output()?.pending_next_epoch_topology = false;
            }
        }
    }

    /// Marks `block` output: in the PostgreSQL `ord_*` store or in the state files (`.output`, the epoch boundary, `.output_epoch`). A file
    /// that is not written is said, not hidden: the next start then gives the block again, which the sequencer skips.
    fn record_output_mark(
        &self,
        epoch: i64,
        block: i64,
        block_time: i64,
        is_last_in_epoch: bool,
        block_alters_topology: bool,
        epoch_could_alter: bool,
    ) -> Result<(), String> {
        let ord_store = lock_critical(&self.ord_store, "ord_store")?.clone();
        if let Some(store) = ord_store {
            store.save_output_block(epoch, block, block_time);
            if is_last_in_epoch || block_alters_topology {
                store.save_output_epoch(epoch, epoch_could_alter);
            }
        }
        self.record_output_block_meta(
            epoch,
            block,
            block_time,
            (is_last_in_epoch || block_alters_topology).then_some(epoch_could_alter),
        )?;
        let store_path = lock_critical(&self.store, "store")?
            .as_ref()
            .map(|(p, _, _)| p.clone());
        let Some(path) = store_path else {
            return Ok(());
        };
        let replace = |extension: &str, text: String| {
            let tmp = path.with_extension(format!("{extension}.tmp"));
            let result = std::fs::write(&tmp, text)
                .and_then(|()| std::fs::rename(&tmp, path.with_extension(extension)));
            if let Err(e) = result {
                crate::diag::diag_eprintln!(
                    "OUTPUT could not record .{extension} for block {block}: {e}"
                );
            }
        };
        replace("output", format!("{block} {block_time}\n"));
        if is_last_in_epoch {
            if let Err(e) = super::storage::append_output_boundary(
                &path.with_extension("output_boundary"),
                block,
                block_time,
            ) {
                crate::diag::diag_eprintln!(
                    "OUTPUT could not record the boundary of block {block}: {e}"
                );
            }
        }
        if is_last_in_epoch || block_alters_topology {
            replace("output_epoch", format!("{epoch} {epoch_could_alter}\n"));
        }
        Ok(())
    }

    /// The latest epoch known to this node for availability validation (`AvailabilityModule.lastKnownEpochNumber`).
    pub(super) fn last_known_epoch(&self) -> Result<i64, String> {
        if let Some(epoch) = lock_critical(&self.node, "node")?
            .as_ref()
            .map(|n| n.epoch_number())
        {
            return Ok(epoch);
        }
        if let Some(epoch) = self.lock_catchup()?.as_ref().map(|c| c.policy.epoch_number) {
            return Ok(epoch);
        }
        if let Some(epoch) = lock_critical(&self.persisted_epoch, "persisted_epoch")?
            .as_ref()
            .map(|e| e.epoch_number)
        {
            return Ok(epoch);
        }
        if let Some(epoch) = lock_critical(&self.persisted_policy, "persisted_policy")?
            .as_ref()
            .map(|p| p.epoch_number)
        {
            return Ok(epoch);
        }
        Ok(0)
    }

    /// A `BatchResponse` of a peer: ignored if already stored or no un-restored waiting block needs
    /// it (`AvailabilityModule.scala:1391-1453`, `handleRemoteBatchDataFetched`); otherwise checked
    /// against its hash, stored, persisted, and output moves on.
    pub fn on_batch_response(
        &self,
        response: canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::BatchResponse,
    ) -> Result<(), String> {
        use canton_bft_orderer::availability::{batch_id, BatchId, Request as BatchRequest};
        let Some(batch) = response.batch else {
            return Ok(());
        };
        if lock_or_recover(&self.batches, "batches").contains_key(&response.batch_id) {
            return Ok(());
        }
        // [CANTON-NOTE: SEMANTICS] `AvailabilityModule.scala:1400-1452`: drop unsolicited batch
        // responses before hashing or persisting so peers cannot bypass dissemination quotas.
        let needed = {
            let out = self.lock_output()?;
            let last_restored = out.restored_last_output_block;
            out.asked.contains_key(&response.batch_id)
                || out.waiting.iter().any(|(_, block, _, _, _, batches)| {
                    last_restored.is_none_or(|last| *block > last)
                        && batches.iter().any(|b| b.id == response.batch_id)
                })
        };
        if !needed {
            crate::diag::diag_eprintln!(
                "OUTPUT received batch {} that nobody needs, ignoring",
                crate::persistence::hex(&response.batch_id)
            );
            return Ok(());
        }
        let requests: Vec<BatchRequest> = batch
            .ordering_requests
            .iter()
            .map(|r| BatchRequest {
                tag: r.tag.clone(),
                payload: r.payload.clone(),
            })
            .collect();
        let Ok(computed) = batch_id(
            &requests,
            batch.epoch_number,
            crate::PROTOCOL_VERSION as u32,
        ) else {
            return Ok(());
        };
        if BatchId::from_proto(&response.batch_id).ok().as_ref() != Some(&computed) {
            crate::diag::diag_eprintln!(
                "OUTPUT a batch response whose id does not match its content"
            );
            return Ok(());
        }
        lock_or_recover(&self.batches, "batches").insert(computed.0.clone(), batch.clone());
        self.lock_output()?.asked.remove(&computed.0);
        self.save_batch_to_ord(&computed.0, batch.epoch_number, &batch)?;
        self.release_output()?;
        self.try_resume_onboarding_after_batch()
    }

    /// Remembers the stream to a peer, by the identity the peer gave in its answer headers,
    /// flushes queued retries, and re-disseminates any pending unacknowledged batches to it.
    pub fn register_peer(
        &self,
        member: &str,
        sender: tokio::sync::mpsc::Sender<BftOrderingMessage>,
    ) {
        {
            let mut peers = lock_or_recover(&self.peer_senders, "peer_senders");
            peers.retain(|_, s| !s.is_closed());
            peers.insert(member.to_string(), sender);
        }
        let now = std::time::Instant::now();
        self.refresh_quorum_gates();
        self.flush_peer_retries_for(member, now);
        self.redisseminate_to_peer(member, now);
    }

    /// Records an authenticated peer connected over an incoming P2P stream.
    pub fn record_incoming_peer(&self, member: &str) {
        lock_or_recover(&self.incoming_peers, "incoming_peers").insert(member.to_string());
        self.refresh_quorum_gates();
    }

    /// Removes an incoming P2P stream peer on disconnect.
    pub fn remove_incoming_peer(&self, member: &str) {
        lock_or_recover(&self.incoming_peers, "incoming_peers").remove(member);
    }

    /// Registers the response stream sender for an incoming `BftOrderingService::Receive`
    /// connection, falling back to it whenever no live outgoing stream exists for `member`.
    pub fn register_incoming_stream(
        &self,
        member: &str,
        sender: tokio::sync::mpsc::Sender<BftOrderingMessage>,
    ) {
        {
            let mut inc = lock_or_recover(&self.incoming_senders, "incoming_senders");
            inc.retain(|_, s| !s.is_closed());
            inc.insert(member.to_string(), sender.clone());
        }
        let promoted = {
            let mut peers = lock_or_recover(&self.peer_senders, "peer_senders");
            peers.retain(|_, s| !s.is_closed());
            if let std::collections::btree_map::Entry::Vacant(e) = peers.entry(member.to_string()) {
                e.insert(sender.clone());
                true
            } else {
                false
            }
        };
        if promoted {
            let now = std::time::Instant::now();
            self.add_sender(sender);
            self.refresh_quorum_gates();
            self.flush_peer_retries_for(member, now);
            self.redisseminate_to_peer(member, now);
        }
    }

    /// Hook called when a peer completes its P2P handshake (`ConnectionOpened`), re-disseminating
    /// any pending batches it has not yet acknowledged.
    pub fn on_peer_connected(&self, member: &str) {
        self.redisseminate_to_peer(member, std::time::Instant::now());
    }

    /// A `StoreRequest` of a peer (its signature checked by the caller): the node checks the batch id, stores the batch and answers with its signed ack
    /// (`AvailabilityModule.handleRemoteProtocolMessage`, `StoreRequest`). The answer goes to the peer that asked.
    pub fn on_store_request(
        &self,
        from: &str,
        request: canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::StoreRequest,
    ) -> Result<(), String> {
        use canton_bft_orderer::availability::{batch_id, sign_ack, BatchId, Request as BatchRequest};
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
            availability_message, bft_ordering_message_body::Message, AvailabilityMessage, BftOrderingMessageBody, StoreResponse,
        };
        use prost::Message as _;
        let Some(batch) = request.batch else {
            return Ok(());
        };
        let requests: Vec<BatchRequest> = batch
            .ordering_requests
            .iter()
            .map(|r| BatchRequest {
                tag: r.tag.clone(),
                payload: r.payload.clone(),
            })
            .collect();
        let Ok(computed) = batch_id(
            &requests,
            batch.epoch_number,
            crate::PROTOCOL_VERSION as u32,
        ) else {
            return Ok(());
        };
        // a batch whose id is not the hash of its content is refused (`BatchId` check of the official module)
        if BatchId::from_proto(&request.batch_id).ok().as_ref() != Some(&computed) {
            crate::diag::diag_eprintln!(
                "AVAILABILITY a store request of {from} whose batch id does not match its content"
            );
            return Ok(());
        }
        // [CANTON-NOTE: SEMANTICS] `AvailabilityModule.validateRemotelyDisseminatedBatch`: checks request count,
        // per-request size, valid tags, and batch epoch validity against `last_known_epoch`.
        let last_known_epoch = self.last_known_epoch()?;
        if let Some(why) = super::batch_limits::remote_batch_violation(
            &batch,
            self.sequencing_parameters().max_requests_in_batch,
            last_known_epoch,
        ) {
            crate::diag::diag_eprintln!("AVAILABILITY a batch of {from} is not stored: {why}");
            return Ok(());
        }
        let max_non_ordered = self.config().availability_max_non_ordered_batches_per_node;
        let epoch = batch.epoch_number;
        {
            let mut quota = lock_or_recover(&self.store_quota, "store_quota");
            let held = quota.entry(from.to_string()).or_default();
            if !held.contains(&computed.0) && held.len() >= max_non_ordered {
                crate::diag::diag_eprintln!(
                    "AVAILABILITY a batch of {from} is not stored: it has {max_non_ordered} unordered batches here"
                );
                return Ok(());
            }
            held.insert(computed.0.clone());
        }
        lock_or_recover(&self.batches, "batches").insert(computed.0.clone(), batch.clone());
        self.save_batch_to_ord(&computed.0, epoch, &batch)?;
        let Ok(ack) = sign_ack(
            &computed,
            epoch,
            &self.member,
            &ed25519_dalek::SigningKey::from_bytes(&self.signing_seed),
            &self.fingerprint,
        ) else {
            return Ok(());
        };
        let body = AvailabilityMessage {
            message: Some(availability_message::Message::StoreResponse(
                StoreResponse {
                    batch_id: computed.0,
                    signature: Some(ack),
                },
            )),
        };
        let evidence = canton_bft_orderer::wire::wrap_versioned(30, &body.encode_to_vec());
        let Ok(signature) = canton_bft_orderer::wire::sign_message(
            canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedAvailabilityMessage,
            &self.member,
            &evidence,
            &ed25519_dalek::SigningKey::from_bytes(&self.signing_seed),
            &self.fingerprint,
        ) else {
            return Ok(());
        };
        let signed = SignedMessage {
            message: evidence,
            from: self.member.clone(),
            signature: Some(signature),
        };
        let message = BftOrderingMessage {
            trace_context: String::new(),
            body: Some(BftOrderingMessageBody {
                message: Some(Message::AvailabilityMessage(signed)),
            }),
            sent_by: self.member.clone(),
            sent_at: None,
        };
        if self.send_to_peer_or_retry(from, message) {
            crate::diag::diag_eprintln!("AVAILABILITY stored a batch for {from} and acked it");
        } else {
            crate::diag::diag_eprintln!(
                "AVAILABILITY stored a batch for {from}; queued StoreResponse for retry"
            );
        }
        Ok(())
    }

    /// Signs an availability message and sends it to one peer, queuing into the bounded retry
    /// queue if the stream is temporarily disconnected or full (`PekkoP2PGrpcNetworking.scala:319-351`).
    pub(super) fn send_availability(
        &self,
        to: &str,
        body: canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::AvailabilityMessage,
    ) -> bool {
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
            bft_ordering_message_body::Message, BftOrderingMessageBody,
        };
        use prost::Message as _;
        let evidence = canton_bft_orderer::wire::wrap_versioned(30, &body.encode_to_vec());
        let Ok(signature) = canton_bft_orderer::wire::sign_message(
            canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedAvailabilityMessage,
            &self.member,
            &evidence,
            &ed25519_dalek::SigningKey::from_bytes(&self.signing_seed),
            &self.fingerprint,
        ) else {
            return false;
        };
        let signed = SignedMessage {
            message: evidence,
            from: self.member.clone(),
            signature: Some(signature),
        };
        let message = BftOrderingMessage {
            trace_context: String::new(),
            body: Some(BftOrderingMessageBody {
                message: Some(Message::AvailabilityMessage(signed)),
            }),
            sent_by: self.member.clone(),
            sent_at: None,
        };
        super::metrics::check_oversized_p2p_message(
            &message,
            super::MAX_REQUEST_PAYLOAD_BYTES,
            false,
            &self.metrics,
        );
        self.send_to_peer_or_retry(to, message)
    }

    /// A `BatchRequest` of a peer (its output module fetches the batches of an ordered block from the nodes that acked them): the stored batch goes back
    /// (`AvailabilityModule`, `BatchRequest` → `BatchResponse`). A node that acked a batch has to serve it.
    pub fn on_batch_request(
        &self,
        from: &str,
        request: canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::BatchRequest,
    ) {
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
            availability_message, AvailabilityMessage, BatchResponse,
        };
        let batch = lock_or_recover(&self.batches, "batches")
            .get(&request.batch_id)
            .cloned();
        let Some(batch) = batch else {
            crate::diag::diag_eprintln!(
                "AVAILABILITY {from} asked for a batch this node does not have"
            );
            return;
        };
        let sent = self.send_availability(
            from,
            AvailabilityMessage {
                message: Some(availability_message::Message::BatchResponse(
                    BatchResponse {
                        batch_id: request.batch_id,
                        batch: Some(batch),
                    },
                )),
            },
        );
        crate::diag::diag_eprintln!("AVAILABILITY served a batch to {from}: {sent}");
    }

    pub fn is_started(&self) -> bool {
        self.node.lock().is_ok_and(|g| g.is_some())
    }

    pub(super) fn set_nodes_inner(&self, mut nodes: Vec<String>) -> bool {
        if self.is_onboarding_catchup() {
            return false;
        }
        if !nodes.is_empty()
            && !self
                .initial_nodes_recorded
                .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            self.joined_without_initial_membership.store(
                !nodes.contains(&self.member),
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        if !nodes.contains(&self.member) {
            nodes.push(self.member.clone());
        }
        nodes.sort();
        nodes.dedup();
        let mut guard = lock_or_recover(&self.nodes, "nodes");
        let mut prev = guard.clone();
        prev.sort();
        prev.dedup();
        let changed = prev != nodes;
        *guard = nodes;
        changed
    }

    pub(super) fn revalidate_if_active(&self, context: &str) {
        if !lock_critical(&self.disseminating, "disseminating").is_ok_and(|g| g.is_empty()) {
            match self
                .last_known_epoch()
                .and_then(|ep| self.revalidate_dissemination(Vec::new(), ep))
            {
                Ok(()) => {}
                Err(err) => crate::diag::diag_eprintln!(
                    "AVAILABILITY {context} dissemination revalidation failed: {err}"
                ),
            }
        }
    }

    pub fn set_nodes(&self, nodes: Vec<String>) {
        if self.set_nodes_inner(nodes) {
            self.refresh_quorum_gates();
            self.revalidate_if_active("set_nodes");
        } else {
            self.refresh_quorum_gates();
        }
    }

    pub(super) fn now(&self) -> (u64, i64) {
        let micros = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_micros() as i64);
        (self.started.elapsed().as_millis() as u64, micros)
    }

    pub fn add_sender(&self, sender: tokio::sync::mpsc::Sender<BftOrderingMessage>) {
        let mut s = lock_or_recover(&self.senders, "senders");
        s.retain(|x| !x.is_closed());
        if !s.iter().any(|existing| existing.same_channel(&sender)) {
            s.push(sender);
        }
    }

    /// Sends consensus messages to active ordering topology peers in `peer_senders`
    /// (excluding offboarded/removed peers; falls back to `senders` only when `peer_senders` is empty).
    pub(super) fn broadcast(&self, messages: Vec<SignedMessage>) -> Result<(), String> {
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
            bft_ordering_message_body::Message, BftOrderingMessageBody,
        };
        if !messages.is_empty() {
            self.metrics
                .record_consensus_votes_sent(messages.len() as u64);
        }
        let active_nodes = self.ordering_topology().1;
        let peer_targets: Vec<tokio::sync::mpsc::Sender<BftOrderingMessage>> = {
            let mut peers = lock_or_recover(&self.peer_senders, "peer_senders");
            peers.retain(|_, s| !s.is_closed());
            if !peers.is_empty() {
                peers
                    .iter()
                    .filter(|(id, _)| *id != &self.member && active_nodes.iter().any(|n| n == *id))
                    .map(|(_, tx)| tx.clone())
                    .collect()
            } else {
                lock_or_recover(&self.senders, "senders")
                    .iter()
                    .filter(|x| !x.is_closed())
                    .cloned()
                    .collect()
            }
        };
        if !messages.is_empty() && std::env::var_os("BFT_P2P_TRACE").is_some() {
            crate::diag::diag_eprintln!(
                "CONSENSUS sends {} message(s) to {} peer(s)",
                messages.len(),
                peer_targets.len()
            );
        }
        // what was signed is written before it is sent: a restart never signs another thing for the same block
        self.remember(&messages)?;
        for signed in messages {
            let wire_msg = BftOrderingMessage {
                trace_context: String::new(),
                body: Some(BftOrderingMessageBody {
                    message: Some(Message::ConsensusMessage(signed)),
                }),
                sent_by: self.member.clone(),
                sent_at: None,
            };
            super::metrics::check_oversized_p2p_message(
                &wire_msg,
                super::MAX_REQUEST_PAYLOAD_BYTES,
                true,
                &self.metrics,
            );
            for sender in &peer_targets {
                if sender.try_send(wire_msg.clone()).is_err() {
                    self.metrics.record_p2p_send_dropped();
                }
            }
        }
        Ok(())
    }
}
