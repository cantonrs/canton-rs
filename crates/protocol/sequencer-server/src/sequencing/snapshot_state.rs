//! Sequencer snapshot export and onboarding snapshot adoption (`SequencerStore.scala:1168-1226`,
//! `BlockSequencer.scala:876-966`, `BlockSequencerFactory.scala:139-171`, `SequencerNode.scala:528-546`) (U-74 L9b).
//!
//! [CANTON-NOTE: SEMANTICS] Pre-onboarding/pruned previous event timestamps are persisted in the journal as
//! `M <member> <prev_ts>` lines and restored into `member_previous_timestamps` (`SequencerStore.updatePrunedPreviousEventTimestamps`):
//! - On onboarding adoption, entries for members other than `self_member` (`SequencerStore.scala:1216-1219`) are stored and journaled.
//! - Every post-onboarding event creation path (`submit`, `emit_tick_to`, `broadcast`, `tick`, `deliver`) falls back to
//!   `member_previous_timestamp(&member)` when `log` is empty, preserving the per-member `previous_timestamp` chain.
//! - Journal compaction deduplicates `M` lines keeping the latest and drops `M <member>` once an `E <member>` line exists.
//! - Legacy journals without `M` lines replay with empty `member_previous_timestamps`.

use super::{advance_clock_to, wall_micros, Sequencer, LAST};
use crate::snapshot::{
    ImplementationSpecificInfo, SequencerSnapshotData, SnapshotAggregation, SnapshotMemberStatus,
};
use canton_participant::topology_state::iso_utc;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Encodes a journal line recording a pre-onboarding `previous_timestamp` for `member`.
pub(crate) fn member_prev_ts_line(member: &str, prev_ts: i64) -> String {
    format!("M {member} {prev_ts}")
}

/// Decodes an `M <member> <prev_ts>` journal line.
pub(crate) fn decode_member_prev_ts_line(line: &str) -> Option<(String, i64)> {
    let mut parts = line.strip_prefix("M ")?.split(' ');
    let member = parts.next()?;
    if member.is_empty() {
        return None;
    }
    let ts: i64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((member.to_string(), ts))
}

impl Sequencer {
    /// Latest finalized BFT block height tracked by this sequencer (`0` in non-BFT mode before any block).
    pub fn block_height(&self) -> u64 {
        self.inner.latest_block_height.load(Ordering::SeqCst)
    }

    /// Updates the tracked block height from a replayed `O <block>` journal line.
    pub fn note_replayed_block_height(&self, block: i64) {
        if let Ok(h) = u64::try_from(block) {
            self.inner
                .latest_block_height
                .fetch_max(h, Ordering::SeqCst);
        }
    }

    pub(super) fn record_completed_block(&self, height: u64, last_ts: i64) {
        self.inner
            .latest_block_height
            .fetch_max(height, Ordering::SeqCst);
        let mut blocks = self
            .inner
            .completed_blocks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        blocks.insert(last_ts, height);
    }

    /// Returns the adopted/pruned `previous_timestamp` fallback for `member`, if any.
    pub fn member_previous_timestamp(&self, member: &str) -> Option<i64> {
        self.inner
            .member_previous_timestamps
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(member)
            .copied()
    }

    /// Restores a journaled `M <member> <prev_ts>` entry without re-journaling.
    pub fn restore_member_previous_timestamp(&self, member: String, ts: i64) {
        self.inner
            .member_previous_timestamps
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(member, ts);
    }

    pub(super) fn member_registered_timestamp(&self, member: &str) -> Option<i64> {
        self.inner
            .member_registered_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(member)
            .copied()
    }

    pub(super) fn lower_bound_micros(&self) -> Option<i64> {
        *self
            .inner
            .lower_bound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn advance_lower_bound_on_prune(&self, at: i64) {
        {
            let mut lb = self
                .inner
                .lower_bound
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if lb.is_some_and(|existing| at > existing) {
                *lb = Some(at);
            }
        }
        let mut blocks = self
            .inner
            .completed_blocks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        blocks.retain(|&last_ts, _| last_ts >= at);
    }

    /// Resolves `(resolved_timestamp, block_height)` once the sequencer has reached `timestamp`,
    /// waiting up to `max_block_wait_timeout` when non-zero.
    async fn resolve_snapshot_point(
        &self,
        timestamp: i64,
        max_block_wait_timeout: Duration,
    ) -> Result<(i64, u64), String> {
        let deadline = Instant::now() + max_block_wait_timeout;
        loop {
            let notified = self.inner.news.notified();
            if let Some(found) = self.try_resolve_snapshot_point(timestamp)? {
                return Ok(found);
            }
            let now = Instant::now();
            if max_block_wait_timeout.is_zero() || now >= deadline {
                return Err(format!(
                    "SnapshotNotFound: sequencer has not reached timestamp {} ({timestamp})",
                    iso_utc(timestamp)
                ));
            }
            let wait_for = (deadline - now).min(Duration::from_millis(25));
            tokio::select! {
                () = notified => {}
                () = tokio::time::sleep(wait_for) => {}
            }
        }
    }

    fn try_resolve_snapshot_point(&self, timestamp: i64) -> Result<Option<(i64, u64)>, String> {
        let block_match = {
            let blocks = self
                .inner
                .completed_blocks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if blocks.is_empty() {
                None
            } else {
                // [CANTON-NOTE: SEMANTICS] `InMemorySequencerBlockStore.readStateForBlockContainingTimestamp`:
                // return the earliest completed block whose `last_ts >= timestamp`.
                Some(
                    blocks
                        .range(timestamp..)
                        .next()
                        .map(|(&last_ts, &height)| (last_ts, height)),
                )
            }
        };
        if let Some(found) = block_match {
            return match found {
                Some(pair) => {
                    self.check_snapshot_lower_bound(pair.0)?;
                    Ok(Some(pair))
                }
                None => Ok(None),
            };
        }
        let current = if self.is_observer() {
            let Some(ts) = self.current_time() else {
                return Ok(None);
            };
            ts
        } else {
            wall_micros().max(LAST.load(Ordering::SeqCst))
        };
        if timestamp > current {
            return Ok(None);
        }
        self.check_snapshot_lower_bound(timestamp)?;
        Ok(Some((timestamp, self.block_height())))
    }

    fn check_snapshot_lower_bound(&self, snapshot_ts: i64) -> Result<(), String> {
        if let Some(lb) = self.lower_bound_micros() {
            if snapshot_ts < lb {
                return Err(format!(
                    "Snapshot for {} is before lower bound {}",
                    iso_utc(snapshot_ts),
                    iso_utc(lb)
                ));
            }
        }
        Ok(())
    }

    /// Exports a consistent [`SequencerSnapshotData`] at or containing `timestamp`
    /// (`BlockSequencer.scala:898-966`, `InMemorySequencerStore.scala:524-561`).
    pub async fn export_snapshot_at(
        &self,
        timestamp: i64,
        max_block_wait_timeout: Duration,
    ) -> Result<SequencerSnapshotData, String> {
        let (resolved_ts, last_block_height) = self
            .resolve_snapshot_point(timestamp, max_block_wait_timeout)
            .await?;

        let acks = self
            .inner
            .acks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let member_reg_at = self
            .inner
            .member_registered_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let prev_ts_map = self
            .inner
            .member_previous_timestamps
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let adopted_disabled = self
            .inner
            .adopted_disabled
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let adopted_onboarding = self
            .inner
            .adopted_onboarding
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();

        let registered = self.inner.registry.members();
        let registered_set: BTreeSet<String> = registered.iter().cloned().collect();
        let traffic_purchased = self.inner.traffic.snapshot_purchased(resolved_ts);
        let traffic_consumed = self.inner.traffic.snapshot_consumed(resolved_ts);
        let in_flight_aggregations = self
            .inner
            .aggregations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot_at(resolved_ts);

        let (members, previous_timestamps, earliest_event_timestamp) = {
            let events = self
                .inner
                .events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut status_by_member: BTreeMap<String, SnapshotMemberStatus> = BTreeMap::new();
            for member in &registered {
                let first_ev = events
                    .get(member)
                    .and_then(|log| log.first().map(|e| e.timestamp));
                if let Some(&explicit_reg) = member_reg_at.get(member) {
                    if explicit_reg > resolved_ts {
                        status_by_member.insert(
                            member.clone(),
                            SnapshotMemberStatus::Onboarding(member.clone()),
                        );
                        continue;
                    }
                    status_by_member.insert(
                        member.clone(),
                        SnapshotMemberStatus::Active {
                            member: member.clone(),
                            registered_at: explicit_reg,
                            last_acknowledged: acks.get(member).copied(),
                        },
                    );
                } else {
                    let registered_at = first_ev.unwrap_or(resolved_ts).min(resolved_ts);
                    status_by_member.insert(
                        member.clone(),
                        SnapshotMemberStatus::Active {
                            member: member.clone(),
                            registered_at,
                            last_acknowledged: acks.get(member).copied(),
                        },
                    );
                }
            }

            let mut disabled_candidates: BTreeSet<String> = adopted_disabled.clone();
            for m in events.keys().chain(acks.keys()).chain(prev_ts_map.keys()) {
                if self.inner.registry.is_disabled(m) {
                    disabled_candidates.insert(m.clone());
                }
            }
            for member in disabled_candidates {
                if registered_set.contains(&member) {
                    continue;
                }
                let reg_at = member_reg_at.get(&member).copied().or_else(|| {
                    events
                        .get(&member)
                        .and_then(|log| log.first().map(|e| e.timestamp))
                });
                if reg_at.is_some_and(|r| r > resolved_ts) {
                    status_by_member
                        .insert(member.clone(), SnapshotMemberStatus::Onboarding(member));
                    continue;
                }
                status_by_member.insert(
                    member.clone(),
                    SnapshotMemberStatus::Disabled {
                        member: member.clone(),
                        registered_at: reg_at,
                        last_acknowledged: acks.get(&member).copied(),
                    },
                );
            }

            for member in adopted_onboarding
                .iter()
                .chain(traffic_purchased.iter().map(|tp| &tp.member))
            {
                status_by_member
                    .entry(member.clone())
                    .or_insert_with(|| SnapshotMemberStatus::Onboarding(member.clone()));
            }

            let mut prev_candidates: BTreeSet<String> = registered_set.clone();
            prev_candidates.extend(prev_ts_map.keys().cloned());
            prev_candidates.extend(events.keys().cloned());

            let mut previous_timestamps = BTreeMap::new();
            for member in prev_candidates {
                if !registered_set.contains(&member)
                    && (self.inner.registry.is_disabled(&member)
                        || adopted_disabled.contains(&member))
                {
                    continue;
                }
                let last_le = events.get(&member).and_then(|log| {
                    log.iter()
                        .rev()
                        .find(|e| e.timestamp <= resolved_ts)
                        .map(|e| e.timestamp)
                });
                let prev = last_le.or_else(|| {
                    prev_ts_map
                        .get(&member)
                        .copied()
                        .filter(|&ts| ts <= resolved_ts)
                });
                previous_timestamps.insert(member, prev);
            }

            let first_ev = events
                .values()
                .filter_map(|log| log.first().map(|e| e.timestamp))
                .min();
            let earliest_event_timestamp = match (self.lower_bound_micros(), first_ev) {
                (Some(lb), Some(fe)) => lb.min(fe),
                (Some(lb), None) => lb,
                (None, Some(fe)) => fe,
                (None, None) => resolved_ts,
            };

            (
                status_by_member.into_values().collect(),
                previous_timestamps,
                earliest_event_timestamp,
            )
        };

        Ok(SequencerSnapshotData {
            latest_timestamp: resolved_ts,
            last_block_height,
            previous_timestamps,
            status_now: resolved_ts,
            earliest_event_timestamp,
            members,
            additional: None,
            in_flight_aggregations,
            traffic_purchased,
            traffic_consumed,
        })
    }

    /// Exports a snapshot and attaches optional [`ImplementationSpecificInfo`] from `additional`.
    pub async fn export_snapshot_with_additional(
        &self,
        timestamp: i64,
        max_block_wait_timeout: Duration,
        additional: Option<ImplementationSpecificInfo>,
    ) -> Result<SequencerSnapshotData, String> {
        let mut data = self
            .export_snapshot_at(timestamp, max_block_wait_timeout)
            .await?;
        data.additional = additional;
        Ok(data)
    }

    /// Adopts an onboarding [`SequencerSnapshotData`] into this sequencer's runtime state and journal
    /// (`SequencerStore.scala:1182-1226`, `BlockSequencerFactory.scala:139-171`).
    ///
    /// [CANTON-NOTE: INVARIANT] All journal writes (`O`, `K`, `M`, `G`, `T`, `P`) propagate I/O errors
    /// strictly (`Err`) and fail closed if the journal is faulted; zero silent swallowing.
    pub fn adopt_onboarding_snapshot(
        &self,
        snapshot: &SequencerSnapshotData,
        self_member: &str,
    ) -> Result<(), String> {
        if let Some(fault) = self.journal_fault() {
            return Err(format!(
                "sequencer journal unavailable (fail-closed): {fault}"
            ));
        }
        let mut journal_lines: Vec<String> = Vec::new();
        let block_height_i64 = i64::try_from(snapshot.last_block_height).ok();
        // [CANTON-NOTE: SEMANTICS] A `BlockSequencer` snapshot taken at block 0 (`snapshot.additional.is_some()`)
        // represents an already-finalized genesis block height 0, whereas non-BFT snapshots use `last_block_height = 0`
        // as an uninitialized sentinel (`BlockSequencer.scala:952`).
        let taken_h =
            block_height_i64.filter(|&h| h > 0 || (h == 0 && snapshot.additional.is_some()));
        if let Some(h) = taken_h {
            journal_lines.push(super::ordered_recovery::taken_line(h));
        }

        let mut reg_updates: Vec<(String, i64)> = Vec::new();
        let mut ack_updates: Vec<(String, i64)> = Vec::new();
        let mut disabled_updates: Vec<String> = Vec::new();
        let mut onboarding_updates: Vec<String> = Vec::new();
        for status in &snapshot.members {
            match status {
                SnapshotMemberStatus::Onboarding(member) => {
                    onboarding_updates.push(member.clone());
                }
                SnapshotMemberStatus::Active {
                    member,
                    registered_at,
                    last_acknowledged,
                } => {
                    reg_updates.push((member.clone(), *registered_at));
                    if let Some(ack) = last_acknowledged {
                        ack_updates.push((member.clone(), *ack));
                        journal_lines.push(format!("K {member} {ack}"));
                    }
                }
                SnapshotMemberStatus::Disabled {
                    member,
                    registered_at,
                    last_acknowledged,
                } => {
                    disabled_updates.push(member.clone());
                    if let Some(reg) = registered_at {
                        reg_updates.push((member.clone(), *reg));
                    }
                    if let Some(ack) = last_acknowledged {
                        ack_updates.push((member.clone(), *ack));
                        journal_lines.push(format!("K {member} {ack}"));
                    }
                }
            }
        }

        // [CANTON-NOTE: SEMANTICS] `SequencerStore.scala:1216-1219`: ignore previous_timestamp for `self_member`.
        let mut prev_updates: Vec<(String, i64)> = Vec::new();
        for (member, ts_opt) in &snapshot.previous_timestamps {
            if member == self_member {
                continue;
            }
            if let Some(ts) = ts_opt {
                prev_updates.push((member.clone(), *ts));
                journal_lines.push(member_prev_ts_line(member, *ts));
            }
        }

        let agg_lines = {
            let mut aggs = self
                .inner
                .aggregations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            aggs.restore_snapshot(&snapshot.in_flight_aggregations, |agg| {
                Self::inferred_delivered_at(&self.inner.store, snapshot.latest_timestamp, agg)
            })?
        };
        journal_lines.extend(agg_lines);

        let traffic_lines = self
            .inner
            .traffic
            .restore_snapshot_entries(&snapshot.traffic_purchased, &snapshot.traffic_consumed);
        journal_lines.extend(traffic_lines);

        if let Some(journal) = self.inner.journal.get() {
            for line in &journal_lines {
                journal.write(line).map_err(|e| {
                    format!("failed to persist onboarding snapshot line '{line}': {e}")
                })?;
            }
        }

        // Apply remaining in-memory state once durable writes succeed.
        advance_clock_to(snapshot.latest_timestamp);
        self.advance_bft_time_to(snapshot.latest_timestamp);
        {
            let epsilon = crate::synchronizer_state::TOPOLOGY_CHANGE_DELAY_MICROS;
            let pending_topo_ts = self
                .inner
                .store
                .snapshot()
                .iter()
                .filter(|e| {
                    e.sequenced_micros <= snapshot.latest_timestamp
                        && e.sequenced_micros.saturating_add(epsilon) > snapshot.latest_timestamp
                })
                .map(|e| e.sequenced_micros)
                .max();
            if let Some(pending_ts) = pending_topo_ts {
                let mut bt = self
                    .inner
                    .block_ticks
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                bt.latest_pending_topology_tx_ts = Some(pending_ts);
                bt.latest_topology_tx_ts = Some(pending_ts);
            }
        }
        if block_height_i64.is_some() {
            self.record_completed_block(snapshot.last_block_height, snapshot.latest_timestamp);
        }
        if let Some(h) = taken_h {
            self.restore_taken_block(h);
        }
        {
            let mut lb = self
                .inner
                .lower_bound
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *lb = Some(snapshot.latest_timestamp);
        }
        {
            let mut reg_map = self
                .inner
                .member_registered_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (member, ts) in reg_updates {
                reg_map.insert(member, ts);
            }
        }
        {
            let mut disabled = self
                .inner
                .adopted_disabled
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for m in disabled_updates {
                self.inner.registry.disable(&m);
                disabled.insert(m);
            }
        }
        {
            let mut onboarding = self
                .inner
                .adopted_onboarding
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for m in onboarding_updates {
                onboarding.insert(m);
            }
        }
        for (member, ack) in ack_updates {
            self.restore_ack(member, ack);
        }
        {
            let mut prev_map = self
                .inner
                .member_previous_timestamps
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (member, ts) in prev_updates {
                prev_map.insert(member, ts);
            }
        }
        self.inner.news.notify_waiters();
        Ok(())
    }

    fn inferred_delivered_at(
        store: &crate::synchronizer_state::TopologyStore,
        snapshot_ts: i64,
        agg: &SnapshotAggregation,
    ) -> Option<i64> {
        let max_sender_ts = agg
            .aggregated_senders
            .iter()
            .map(|s| s.sequencing_timestamp)
            .max()?;
        if agg.aggregation_rule.eligible_members.is_empty() {
            return Some(max_sender_ts);
        }
        let first_sender = agg.aggregated_senders.first()?;
        let at = max_sender_ts.min(snapshot_ts);
        let mediator_groups = store.mediator_groups_at(at);
        let seq_group_raw = store.sequencer_group_at(at);
        let seq_group =
            seq_group_raw
                .as_ref()
                .map(|(threshold, active)| crate::aggregation::Group {
                    threshold: *threshold,
                    active: active.as_slice(),
                });
        let topology = crate::aggregation::RuleTopology {
            mediator_groups: &mediator_groups,
            sequencer_group: seq_group,
        };
        let threshold =
            crate::aggregation::threshold(&agg.aggregation_rule, &first_sender.sender, &topology)
                .ok()?;
        (agg.aggregated_senders.len() >= threshold).then_some(max_sender_ts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::onboarding::{Registered, Registry};
    use crate::persistence::Journal;
    use crate::sequencing::Sequencer;
    use crate::snapshot::{
        SnapshotAggregationSender, SnapshotTrafficConsumed, SnapshotTrafficPurchased,
    };
    use crate::synchronizer_state::{SynchronizerKeys, TopologyStore};
    use crate::ConnectService;
    use canton_participant::sequencing_wire as sw;
    use canton_participant::topology_wire as tw;
    use canton_proto::com::digitalasset::canton::protocol::v30::AggregationRule;
    use std::sync::Arc;
    use tokio_stream::StreamExt as _;

    fn temp_dir(prefix: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()))
    }

    fn setup_connect(
        dir: &std::path::Path,
        extra_member: Option<(&str, &tw::Ed25519Key)>,
    ) -> ConnectService {
        let config = crate::new_synchronizer("snapsync", "seq1");
        let store = Arc::new(TopologyStore::initial(
            &config.name,
            &config.sequencer_name,
            "rm1",
            &config.keys,
        ));
        let registry = Arc::new(Registry::default());
        if let Some((member, key)) = extra_member {
            let own = canton_algo::member_signature::own_ed25519_key(&key.spki_der).unwrap();
            registry.insert(Registered {
                member: member.to_string(),
                signing_keys: vec![own.clone()],
                authentication_keys: vec![own],
                encryption_keys: Vec::new(),
            });
        }
        ConnectService::open_seeded(config, store, registry, None, Some(dir)).unwrap()
    }

    #[tokio::test]
    async fn member_previous_timestamp_four_part_lifecycle_and_legacy_replay() {
        let dir = temp_dir("u74-l9b-lifecycle");
        let alice_key = tw::Ed25519Key::from_seed([41; 32]);
        let alice = format!("PAR::alice::{}", alice_key.fingerprint);
        let bob_key = tw::Ed25519Key::from_seed([42; 32]);
        let bob = format!("PAR::bob::{}", bob_key.fingerprint);

        // 1. Trigger: adopt snapshot with previous_timestamps for alice, bob, and self_member.
        let (self_member, snap_ts) = {
            let service = setup_connect(&dir, Some((&alice, &alice_key)));
            let bob_own =
                canton_algo::member_signature::own_ed25519_key(&bob_key.spki_der).unwrap();
            service.registry().insert(Registered {
                member: bob.clone(),
                signing_keys: vec![bob_own.clone()],
                authentication_keys: vec![bob_own],
                encryption_keys: Vec::new(),
            });
            let self_member = format!("SEQ::{}", service.store().synchronizer_uid());
            let snap_ts = super::super::wall_micros().max(1_000_000_000) + 10_000;
            let snap = SequencerSnapshotData {
                latest_timestamp: snap_ts,
                last_block_height: 7,
                previous_timestamps: BTreeMap::from([
                    (alice.clone(), Some(snap_ts - 500)),
                    (bob.clone(), Some(snap_ts - 200)),
                    (self_member.clone(), Some(snap_ts - 100)),
                ]),
                status_now: snap_ts,
                earliest_event_timestamp: snap_ts - 1_000,
                members: vec![
                    SnapshotMemberStatus::Active {
                        member: alice.clone(),
                        registered_at: snap_ts - 1_000,
                        last_acknowledged: Some(snap_ts - 500),
                    },
                    SnapshotMemberStatus::Active {
                        member: bob.clone(),
                        registered_at: snap_ts - 1_000,
                        last_acknowledged: None,
                    },
                ],
                additional: None,
                in_flight_aggregations: Vec::new(),
                traffic_purchased: Vec::new(),
                traffic_consumed: Vec::new(),
            };
            service
                .sequencer()
                .adopt_onboarding_snapshot(&snap, &self_member)
                .expect("adopt snapshot");
            assert_eq!(
                service.sequencer().member_previous_timestamp(&self_member),
                None,
                "self_member previous timestamp must be ignored per SequencerStore.scala:1217"
            );
            assert_eq!(
                service.sequencer().member_previous_timestamp(&alice),
                Some(snap_ts - 500)
            );
            assert_eq!(
                service.sequencer().member_previous_timestamp(&bob),
                Some(snap_ts - 200)
            );
            assert_eq!(service.sequencer().block_height(), 7);
            (self_member, snap_ts)
        };

        // 2. Restart & replay journal: M lines restore member_previous_timestamps and first sequenced event uses it.
        {
            let service = setup_connect(&dir, Some((&alice, &alice_key)));
            let bob_own =
                canton_algo::member_signature::own_ed25519_key(&bob_key.spki_der).unwrap();
            service.registry().insert(Registered {
                member: bob.clone(),
                signing_keys: vec![bob_own.clone()],
                authentication_keys: vec![bob_own],
                encryption_keys: Vec::new(),
            });
            assert_eq!(
                service.sequencer().member_previous_timestamp(&alice),
                Some(snap_ts - 500)
            );
            assert_eq!(service.sequencer().block_height(), 7);

            // Export snapshot before any new event for bob: previous_timestamps preserves pre-onboarding fallback.
            let exported_before = service
                .sequencer()
                .export_snapshot_at(snap_ts, Duration::ZERO)
                .await
                .expect("export snapshot at snap_ts");
            assert_eq!(
                exported_before.previous_timestamps.get(&alice),
                Some(&Some(snap_ts - 500))
            );
            assert_eq!(
                exported_before.previous_timestamps.get(&bob),
                Some(&Some(snap_ts - 200))
            );

            // Sequence first post-onboarding event for alice only (bob still has no E event).
            let plain = sw::submission_request(
                &alice,
                "post-onboard-1",
                &[(alice.clone(), b"hello".to_vec())],
                snap_ts + 60_000_000,
            );
            let signed = sw::signed_submission_request(plain, &alice_key);
            service
                .sequencer()
                .submit(&alice, &signed)
                .expect("submit alice");

            let mut sub = service.sequencer().subscribe(alice.clone(), None);
            let first_resp = tokio::time::timeout(Duration::from_secs(1), sub.next())
                .await
                .expect("timeout")
                .expect("event")
                .expect("ok");
            let decoded = sw::decode_delivered(&first_resp.signed_sequenced_event).unwrap();
            assert_eq!(
                decoded.previous_timestamp_micros,
                Some(snap_ts - 500),
                "first event after onboarding must carry pre-onboarding previous_timestamp"
            );

            // 3. Recovery / compaction: drops M for alice (who now has E), keeps M for bob (no E).
            service.sequencer().compact_running();
            let journal_text = std::fs::read_to_string(dir.join("journal")).unwrap();
            assert!(
                !journal_text
                    .lines()
                    .any(|l| l.starts_with(&format!("M {alice} "))),
                "M line for alice must be dropped once E exists"
            );
            assert!(
                journal_text
                    .lines()
                    .any(|l| l.starts_with(&format!("M {bob} "))),
                "M line for bob must stay while no E exists"
            );
            let _ = self_member;
        }

        // Verify compact_with deduplicates multiple M lines when no E exists.
        let compacted = Sequencer::compact_with(
            &[
                format!("M {bob} 10"),
                format!("M {bob} 20"),
                format!("M {alice} 30"),
                format!("E {alice} 40 - - - - -"),
            ],
            &BTreeMap::new(),
            None,
            100,
        );
        assert_eq!(
            compacted,
            vec![format!("M {bob} 20"), format!("E {alice} 40 - - - - -"),]
        );

        // 4. Legacy journal compatibility: journal without M lines replays cleanly.
        let legacy_dir = temp_dir("u74-l9b-legacy");
        let _ = std::fs::create_dir_all(&legacy_dir);
        std::fs::write(legacy_dir.join("journal"), "S 0\n").unwrap();
        let legacy_service = setup_connect(&legacy_dir, Some((&alice, &alice_key)));
        assert_eq!(
            legacy_service.sequencer().member_previous_timestamp(&alice),
            None
        );

        // Negative control: journal write failure during adoption propagates Err (no silent swallowing).
        let fault_dir = temp_dir("u74-l9b-fault");
        let (journal, _) = Journal::open(&fault_dir).unwrap();
        journal.inject_fault_for_test("simulated disk full");
        let keys = Arc::new(SynchronizerKeys::generate());
        let store = Arc::new(TopologyStore::initial("sync", "seq", "med", &keys));
        let fault_seq = Sequencer::new(
            format!("sync::{}::37-0", keys.synchronizer_namespace()),
            keys,
            Arc::new(Registry::default()),
            store,
        );
        fault_seq.attach(journal);
        let err = fault_seq
            .adopt_onboarding_snapshot(
                &SequencerSnapshotData {
                    latest_timestamp: 1_000,
                    last_block_height: 2,
                    previous_timestamps: BTreeMap::from([(alice, Some(900))]),
                    status_now: 1_000,
                    earliest_event_timestamp: 1_000,
                    members: Vec::new(),
                    additional: None,
                    in_flight_aggregations: Vec::new(),
                    traffic_purchased: Vec::new(),
                    traffic_consumed: Vec::new(),
                },
                "SEQ::other::1220ff",
            )
            .unwrap_err();
        assert!(err.contains("fail-closed"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&legacy_dir);
        let _ = std::fs::remove_dir_all(&fault_dir);
    }

    #[tokio::test]
    async fn snapshot_export_and_adopt_preserves_aggregations_and_traffic() {
        let keys = Arc::new(SynchronizerKeys::generate());
        let store = Arc::new(TopologyStore::initial("sync", "seq", "med", &keys));
        let registry = Arc::new(Registry::default());
        let seq = Sequencer::new(
            format!("sync::{}::37-0", keys.synchronizer_namespace()),
            keys,
            registry,
            store,
        );
        let alice = "PAR::alice::1220aa".to_string();
        let mut agg_id = vec![0x12, 0x20];
        agg_id.extend_from_slice(&[0x55; 32]);
        let snap_ts = super::super::wall_micros().max(1_000_000_000);
        let input = SequencerSnapshotData {
            latest_timestamp: snap_ts,
            last_block_height: 15,
            previous_timestamps: BTreeMap::from([(alice.clone(), Some(snap_ts - 10))]),
            status_now: snap_ts,
            earliest_event_timestamp: snap_ts,
            members: vec![SnapshotMemberStatus::Onboarding(alice.clone())],
            additional: None,
            in_flight_aggregations: vec![SnapshotAggregation {
                aggregation_id: agg_id.clone(),
                aggregation_rule: AggregationRule {
                    eligible_members: vec!["MGR::0".to_string()],
                    threshold: 0,
                },
                max_sequencing_time: snap_ts + 60_000_000,
                aggregated_senders: vec![SnapshotAggregationSender {
                    sender: "MED::m1::122011".to_string(),
                    sequencing_timestamp: snap_ts - 5,
                    signatures_by_envelope: vec![vec![]],
                }],
            }],
            traffic_purchased: vec![SnapshotTrafficPurchased {
                member: alice.clone(),
                serial: 3,
                extra_traffic_purchased: 99_000,
                sequencing_timestamp: snap_ts - 50,
            }],
            traffic_consumed: vec![SnapshotTrafficConsumed {
                member: alice.clone(),
                extra_traffic_consumed: 120,
                base_traffic_remainder: 880,
                last_consumed_cost: 50,
                sequencing_timestamp: snap_ts - 5,
            }],
        };
        seq.adopt_onboarding_snapshot(&input, "SEQ::seq::1220ff")
            .expect("adopt");
        let exported = seq
            .export_snapshot_at(snap_ts, Duration::ZERO)
            .await
            .expect("export");
        assert_eq!(exported.last_block_height, 15);
        assert_eq!(
            exported.in_flight_aggregations,
            input.in_flight_aggregations
        );
        assert_eq!(exported.traffic_purchased, input.traffic_purchased);
        assert_eq!(exported.traffic_consumed, input.traffic_consumed);
        assert_eq!(
            exported.previous_timestamps.get(&alice),
            Some(&Some(snap_ts - 10))
        );
    }

    #[tokio::test]
    async fn adopt_block_zero_distinguishes_bft_additional_info_from_non_bft() {
        let dir_bft = temp_dir("u74-l9b-bft-block0");
        let dir_non_bft = temp_dir("u74-l9b-non-bft-block0");

        let service_bft = setup_connect(&dir_bft, None);
        let self_member = format!("SEQ::{}", service_bft.store().synchronizer_uid());
        let snap_ts = super::super::wall_micros().max(1_000_000_000);
        let bft_snap = SequencerSnapshotData {
            latest_timestamp: snap_ts,
            last_block_height: 0,
            previous_timestamps: BTreeMap::new(),
            status_now: snap_ts,
            earliest_event_timestamp: snap_ts,
            members: Vec::new(),
            additional: Some(ImplementationSpecificInfo {
                implementation_name: "BlockSequencer".to_string(),
                info: vec![],
            }),
            in_flight_aggregations: Vec::new(),
            traffic_purchased: Vec::new(),
            traffic_consumed: Vec::new(),
        };
        service_bft
            .sequencer()
            .adopt_onboarding_snapshot(&bft_snap, &self_member)
            .expect("adopt bft block 0");
        let journal_bft = std::fs::read_to_string(dir_bft.join("journal")).expect("journal");
        assert!(
            journal_bft.lines().any(|l| l == "O 0"),
            "BFT snapshot at block 0 must journal 'O 0', got: {journal_bft}"
        );
        assert!(
            !service_bft.sequencer().takes_ordered_request(0, snap_ts),
            "BFT block 0 must be marked taken"
        );
        assert!(service_bft.sequencer().takes_ordered_request(1, snap_ts));

        let service_non_bft = setup_connect(&dir_non_bft, None);
        let mut non_bft_snap = bft_snap;
        non_bft_snap.additional = None;
        service_non_bft
            .sequencer()
            .adopt_onboarding_snapshot(&non_bft_snap, &self_member)
            .expect("adopt non-bft block 0");
        let journal_non_bft =
            std::fs::read_to_string(dir_non_bft.join("journal")).unwrap_or_default();
        assert!(
            !journal_non_bft.lines().any(|l| l == "O 0"),
            "non-BFT snapshot at block 0 must not journal 'O 0'"
        );
        assert!(service_non_bft
            .sequencer()
            .takes_ordered_request(0, snap_ts));

        let _ = std::fs::remove_dir_all(&dir_bft);
        let _ = std::fs::remove_dir_all(&dir_non_bft);
    }
}
