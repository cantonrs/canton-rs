//! Historic topology queries and onboarding snapshot import for [`TopologyStore`] (U-74 L9b).
//!
//! [CANTON-NOTE: SEMANTICS] Ported directly from Canton 3.7.2:
//! - `InMemoryTopologyStore.scala:512-532` (`findFirstSequencerStateForSequencer`: earliest non-proposal
//!   `ADD_REPLACE` `SequencerSynchronizerState` by `(serial, validFrom)` naming the sequencer in `active ++ observers`)
//! - `WriteThroughCacheTopologySnapshot.scala:156-170`, `CantonOrderingTopologyProvider.scala:253-287`,
//!   and `TopologyActivationTime.scala:24-25` (`sequencers_first_known_at`: active sequencers mapped to
//!   `valid_from_micros.saturating_add(1)`)
//! - `InMemoryTopologyStore.scala:578-597` & `TopologyStore.scala:248-255` (`entries_up_to_sequenced`)

use super::{Inner, Parties, StoredTransaction, TopologyStore, BEGINNING_OF_TIME_MICROS};
use crate::snapshot::{
    micros_to_timestamp, timestamp_to_micros, wrap_versioned, STORED_TOPOLOGY_TX_PROTO_V30,
};
use canton_participant::topology_state::{decode, Entry, MediatorGroup, Tracker};
use canton_participant::topology_wire as tw;
use canton_participant::view_acs::Timeouts;
use canton_proto::com::digitalasset::canton::protocol::v30::DynamicSynchronizerParameters;
use canton_proto::com::digitalasset::canton::protocol::v31::topology_mapping::Mapping;
use canton_proto::com::digitalasset::canton::topology::admin::v30::topology_transactions::Item as TopologyItem;
use prost::Message;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

const ADD_REPLACE: i32 = 1;
const REMOVE: i32 = 2;

fn mapping_of(entry: &Entry) -> Option<&Mapping> {
    entry.tx.mapping.as_ref()?.mapping.as_ref()
}

fn timeouts_from_params(p: &DynamicSynchronizerParameters) -> Option<Timeouts> {
    let micros = |d: &Option<prost_types::Duration>| {
        d.as_ref().map(|d| {
            d.seconds
                .saturating_mul(1_000_000)
                .saturating_add(i64::from(d.nanos) / 1_000)
        })
    };
    Some(Timeouts {
        confirmation_response_micros: micros(&p.confirmation_response_timeout)?,
        mediator_reaction_micros: micros(&p.mediator_reaction_timeout)?,
    })
}

impl TopologyStore {
    /// Physical synchronizer serial configured on this store's tracker (`0` if unset).
    pub fn current_serial(&self) -> u32 {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .tracker
            .current_psid()
            .map_or(0, |p| p.serial)
    }

    /// Earliest non-proposal `ADD_REPLACE` `SequencerSynchronizerState` naming `sequencer_uid` in `active` or `observers`:
    /// `(sequenced_micros, valid_from_micros)` (`InMemoryTopologyStore.scala:512-532`).
    pub fn first_sequencer_state_for(&self, sequencer_uid: &str) -> Option<(i64, i64)> {
        let uid = sequencer_uid.strip_prefix("SEQ::").unwrap_or(sequencer_uid);
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut best: Option<(u32, i64, i64)> = None;
        for e in &inner.entries {
            if e.signed.proposal {
                continue;
            }
            let Ok(entries) = decode(&[(e.valid_from_micros, tw::stored_form(&e.signed))]) else {
                continue;
            };
            let Some(entry) = entries.first() else {
                continue;
            };
            if entry.tx.operation != ADD_REPLACE {
                continue;
            }
            let Some(Mapping::SequencerSynchronizerState(s)) = mapping_of(entry) else {
                continue;
            };
            if !s.active.iter().chain(&s.observers).any(|u| u == uid) {
                continue;
            }
            let replace = best.is_none_or(|(best_serial, _, best_valid)| {
                (entry.tx.serial, e.valid_from_micros) < (best_serial, best_valid)
            });
            if replace {
                best = Some((entry.tx.serial, e.sequenced_micros, e.valid_from_micros));
            }
        }
        best.map(|(_, seq, valid)| (seq, valid))
    }

    /// Active sequencers at `at_activation_micros` mapped from `SEQ::<uid>` to their first-known
    /// activation timestamp (`valid_from_micros.saturating_add(1)`)
    /// (`CantonOrderingTopologyProvider.scala:253-287`, `TopologyActivationTime.scala:24-25`).
    pub fn sequencers_first_known_at(
        &self,
        at_activation_micros: i64,
    ) -> Option<BTreeMap<String, i64>> {
        let (_, active) = self.sequencer_group_at(at_activation_micros)?;
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut states: Vec<(i64, u32, Vec<String>)> = Vec::new();
        for e in &inner.entries {
            // [CANTON-NOTE: SEMANTICS] `TopologyActivationTime` (`TopologyActivationTime.scala:21-22`):
            // a topology snapshot at `at_activation_micros` includes changes with effective time strictly `< at_activation_micros`
            // (matching `sequencer_group_at`, `synchronizer_state.rs:1128`), plus genesis entries at `BEGINNING_OF_TIME_MICROS`.
            let visible = e.valid_from_micros < at_activation_micros
                || e.valid_from_micros == BEGINNING_OF_TIME_MICROS;
            if e.signed.proposal || !visible {
                continue;
            }
            let Ok(entries) = decode(&[(e.valid_from_micros, tw::stored_form(&e.signed))]) else {
                continue;
            };
            let Some(entry) = entries.first() else {
                continue;
            };
            if entry.tx.operation != ADD_REPLACE {
                continue;
            }
            if let Some(Mapping::SequencerSynchronizerState(s)) = mapping_of(entry) {
                let all: Vec<String> = s.active.iter().chain(&s.observers).cloned().collect();
                states.push((e.valid_from_micros, entry.tx.serial, all));
            }
        }
        states.sort_by_key(|(valid_from, serial, _)| (*valid_from, *serial));
        let mut out = BTreeMap::new();
        for uid in active {
            if let Some((valid_from, _, _)) = states
                .iter()
                .find(|(_, _, all)| all.iter().any(|u| u == &uid))
            {
                out.insert(format!("SEQ::{uid}"), valid_from.saturating_add(1));
            }
        }
        Some(out)
    }

    /// Encodes all stored transactions with `sequenced_micros <= as_of_inclusive` as
    /// `UntypedVersionedMessage(30, topology::admin::v30::topology_transactions::Item)`
    /// (`TopologyStore.scala:248-255`, `InMemoryTopologyStore.scala:578-597`).
    pub fn entries_up_to_sequenced(&self, as_of_inclusive: i64) -> Vec<Vec<u8>> {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner
            .entries
            .iter()
            .filter(|e| e.sequenced_micros <= as_of_inclusive)
            .map(|e| {
                let item = TopologyItem {
                    sequenced: Some(micros_to_timestamp(e.sequenced_micros)),
                    valid_from: Some(micros_to_timestamp(e.valid_from_micros)),
                    valid_until: None,
                    transaction: tw::stored_form(&e.signed),
                    rejection_reason: None,
                };
                wrap_versioned(item.encode_to_vec(), STORED_TOPOLOGY_TX_PROTO_V30).encode_to_vec()
            })
            .collect()
    }

    /// Extracts the logical synchronizer id (`<name>::<namespace>`) from decoded onboarding
    /// topology transactions (`SequencerSynchronizerState`, `MediatorSynchronizerState`, etc.).
    pub fn extract_synchronizer_uid_from_items(items: &[TopologyItem]) -> Result<String, String> {
        let mut decode_input = Vec::with_capacity(items.len());
        for item in items {
            if item.rejection_reason.is_some() {
                continue;
            }
            let valid_from_micros = item
                .valid_from
                .as_ref()
                .map(timestamp_to_micros)
                .transpose()?
                .unwrap_or(0);
            decode_input.push((valid_from_micros, item.transaction.clone()));
        }
        let decoded = decode(&decode_input)?;
        for entry in &decoded {
            let uid = match mapping_of(entry) {
                Some(Mapping::SequencerSynchronizerState(s)) => &s.synchronizer_id,
                Some(Mapping::MediatorSynchronizerState(m)) => &m.synchronizer_id,
                Some(Mapping::SequencingDynamicParametersState(s)) => &s.synchronizer_id,
                Some(Mapping::SynchronizerParametersState(s)) => &s.synchronizer_id,
                Some(Mapping::SynchronizerTrustCertificate(c)) => &c.synchronizer_id,
                _ => continue,
            };
            if !uid.is_empty() {
                return Ok(uid.clone());
            }
        }
        Err("onboarding topology items contain no synchronizer_id mapping".to_string())
    }

    /// Reconstructs a [`TopologyStore`] from `OnboardingStateForSequencerV2` topology items,
    /// preserving exact `(sequenced_micros, valid_from_micros)` timestamps and rebuilding historic
    /// parameter/hosting/mediator slices chronologically across every `valid_from_micros`.
    pub fn from_onboarding_items(
        synchronizer_uid: &str,
        serial: u32,
        self_member: &str,
        items: &[TopologyItem],
    ) -> Result<Self, String> {
        let mut accepted_rows: Vec<(i64, i64, Vec<u8>)> = Vec::with_capacity(items.len());
        for item in items {
            if item.rejection_reason.is_some() {
                continue;
            }
            let seq_ts = item.sequenced.as_ref().ok_or_else(|| {
                "onboarding topology item missing sequenced timestamp".to_string()
            })?;
            let valid_ts = item.valid_from.as_ref().ok_or_else(|| {
                "onboarding topology item missing valid_from timestamp".to_string()
            })?;
            let sequenced_micros = timestamp_to_micros(seq_ts)?;
            let valid_from_micros = timestamp_to_micros(valid_ts)?;
            accepted_rows.push((
                sequenced_micros,
                valid_from_micros,
                item.transaction.clone(),
            ));
        }

        let decode_input: Vec<(i64, Vec<u8>)> = accepted_rows
            .iter()
            .map(|(_, valid_from, stored)| (*valid_from, stored.clone()))
            .collect();
        let decoded = decode(&decode_input)?;

        let mut tracker = Tracker::from_state(&decoded, self_member);
        tracker.set_current_psid(canton_participant::topology_state::Psid {
            logical: synchronizer_uid.to_string(),
            serial,
            protocol_version: crate::PROTOCOL_VERSION,
        });
        tracker.set_crypto_specs(Self::default_crypto_specs_for(serial, true));

        let entries: Vec<StoredTransaction> = decoded
            .iter()
            .zip(accepted_rows)
            .map(
                |(entry, (sequenced_micros, valid_from_micros, _))| StoredTransaction {
                    signed: entry.signed.clone(),
                    sequenced_micros,
                    valid_from_micros,
                },
            )
            .collect();

        let (hosting, timeouts, max_request_sizes, traffic, mediator_groups) =
            rebuild_historic_slices(&decoded, &tracker);

        Ok(Self {
            inner: Mutex::new(Inner {
                entries,
                tracker,
                hosting,
                timeouts,
                max_request_sizes,
                traffic,
                mediator_groups,
            }),
            journal: std::sync::OnceLock::new(),
            observed_mediator_groups: std::sync::OnceLock::new(),
        })
    }
}

type HistoricSlices = (
    BTreeMap<String, Vec<(i64, Option<Parties>)>>,
    Vec<(i64, Timeouts)>,
    Vec<(i64, u32)>,
    Vec<(i64, Option<crate::traffic::TrafficParams>)>,
    Vec<(i64, BTreeMap<u32, MediatorGroup>)>,
);

fn rebuild_historic_slices(decoded: &[Entry], tracker: &Tracker) -> HistoricSlices {
    let mut by_valid_from: BTreeMap<i64, Vec<&Entry>> = BTreeMap::new();
    for entry in decoded {
        if !entry.signed.proposal {
            by_valid_from
                .entry(entry.valid_from)
                .or_default()
                .push(entry);
        }
    }

    let mut params_state: Option<(u32, Option<DynamicSynchronizerParameters>)> = None;
    let mut med_state: BTreeMap<u32, (u32, Option<MediatorGroup>)> = BTreeMap::new();
    let mut party_state: BTreeMap<String, (u32, Option<Parties>)> = BTreeMap::new();

    let mut hosting: BTreeMap<String, Vec<(i64, Option<Parties>)>> = BTreeMap::new();
    let mut timeouts: Vec<(i64, Timeouts)> = Vec::new();
    let mut max_request_sizes: Vec<(i64, u32)> = Vec::new();
    let mut traffic: Vec<(i64, Option<crate::traffic::TrafficParams>)> = Vec::new();
    let mut mediator_groups: Vec<(i64, BTreeMap<u32, MediatorGroup>)> = Vec::new();

    for (valid_from, batch) in by_valid_from {
        let mut sorted_batch = batch;
        sorted_batch.sort_by_key(|e| e.tx.serial);

        let mut touched_parties: BTreeSet<String> = BTreeSet::new();
        for entry in sorted_batch {
            let serial = entry.tx.serial;
            let is_remove = entry.tx.operation == REMOVE;
            match mapping_of(entry) {
                Some(Mapping::SynchronizerParametersState(p)) => {
                    if params_state
                        .as_ref()
                        .is_none_or(|(prev_s, _)| serial >= *prev_s)
                    {
                        params_state = Some((
                            serial,
                            (!is_remove).then_some(p.synchronizer_parameters).flatten(),
                        ));
                    }
                }
                Some(Mapping::MediatorSynchronizerState(m)) => {
                    if med_state
                        .get(&m.group)
                        .is_none_or(|(prev_s, _)| serial >= *prev_s)
                    {
                        let group = (!is_remove).then(|| MediatorGroup {
                            serial,
                            threshold: m.threshold,
                            active: m.active.clone(),
                            observers: m.observers.clone(),
                        });
                        med_state.insert(m.group, (serial, group));
                    }
                }
                Some(Mapping::PartyToParticipant(p))
                    if party_state
                        .get(&p.party)
                        .is_none_or(|(prev_s, _)| serial >= *prev_s) =>
                {
                    let parties = (!is_remove).then(|| {
                        (
                            p.threshold.max(1),
                            p.participants
                                .iter()
                                .map(|h| (h.participant_uid.clone(), h.permission))
                                .collect(),
                        )
                    });
                    party_state.insert(p.party.clone(), (serial, parties));
                    touched_parties.insert(p.party.clone());
                }
                _ => {}
            }
        }

        if let Some((_, Some(params))) = &params_state {
            if let Some(t) = timeouts_from_params(params) {
                if timeouts.last().map(|(_, prev)| prev) != Some(&t) {
                    timeouts.push((valid_from, t));
                }
            }
            if max_request_sizes.last().map(|(_, s)| *s) != Some(params.max_request_size) {
                max_request_sizes.push((valid_from, params.max_request_size));
            }
            let tc = params
                .traffic_control
                .as_ref()
                .map(crate::traffic::TrafficParams::from_proto);
            if traffic.last().map_or(tc.is_some(), |(_, prev)| *prev != tc) {
                traffic.push((valid_from, tc));
            }
        } else if params_state.as_ref().is_some_and(|(_, p)| p.is_none())
            && traffic.last().is_some_and(|(_, prev)| prev.is_some())
        {
            traffic.push((valid_from, None));
        }

        let current_groups: BTreeMap<u32, MediatorGroup> = med_state
            .iter()
            .filter_map(|(&idx, (_, g))| g.as_ref().map(|group| (idx, group.clone())))
            .collect();
        if !current_groups.is_empty()
            && mediator_groups.last().map(|(_, prev)| prev) != Some(&current_groups)
        {
            mediator_groups.push((valid_from, current_groups));
        }

        for party in touched_parties {
            if let Some((_, value)) = party_state.get(&party) {
                let list = hosting.entry(party).or_default();
                if list.last().map(|(_, prev)| prev) != Some(value) {
                    list.push((valid_from, value.clone()));
                }
            }
        }
    }

    if mediator_groups.is_empty() {
        mediator_groups.push((BEGINNING_OF_TIME_MICROS, tracker.mediator_groups().clone()));
    }

    (
        hosting,
        timeouts,
        max_request_sizes,
        traffic,
        mediator_groups,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::{decode_versioned_snapshot, unwrap_versioned};
    use crate::synchronizer_state::{SynchronizerKeys, TOPOLOGY_CHANGE_DELAY_MICROS};

    fn store_with_keys() -> (TopologyStore, SynchronizerKeys) {
        let keys = SynchronizerKeys::generate();
        (TopologyStore::initial("sync", "seq1", "rm1", &keys), keys)
    }

    fn sequencer_state_broadcast(
        keys: &SynchronizerKeys,
        serial: u32,
        active: &[&str],
        observers: &[&str],
    ) -> Vec<u8> {
        let sync_uid = format!("sync::{}", keys.synchronizer_namespace());
        let bytes = super::super::transaction_of(
            Mapping::SequencerSynchronizerState(
                canton_proto::com::digitalasset::canton::protocol::v30::SequencerSynchronizerState {
                    synchronizer_id: sync_uid,
                    threshold: 1,
                    active: active.iter().map(|s| s.to_string()).collect(),
                    observers: observers.iter().map(|s| s.to_string()).collect(),
                },
            ),
            serial,
        );
        let signed = super::super::signed_by_owners(keys, bytes);
        tw::topology_broadcast("sync", &[signed])
    }

    fn params_broadcast(
        keys: &SynchronizerKeys,
        serial: u32,
        timeout_secs: i64,
        max_request_size: u32,
        with_traffic: bool,
    ) -> Vec<u8> {
        use canton_proto::com::digitalasset::canton::protocol::v30::TrafficControlParameters;
        let sync_uid = format!("sync::{}", keys.synchronizer_namespace());
        let mut p = tw::default_dynamic_parameters();
        p.confirmation_response_timeout = Some(prost_types::Duration {
            seconds: timeout_secs,
            nanos: 0,
        });
        p.max_request_size = max_request_size;
        if with_traffic {
            p.traffic_control = Some(TrafficControlParameters {
                max_base_traffic_amount: 1000,
                max_base_traffic_accumulation_duration: Some(prost_types::Duration {
                    seconds: 600,
                    nanos: 0,
                }),
                read_vs_write_scaling_factor: 200,
                set_balance_request_submission_window_size: Some(prost_types::Duration {
                    seconds: 120,
                    nanos: 0,
                }),
                enforce_rate_limiting: true,
                base_event_cost: Some(7),
                free_confirmation_responses: false,
            });
        }
        let signed = super::super::parameters_transaction(keys, &sync_uid, serial, p);
        tw::topology_broadcast("sync", &[signed])
    }

    #[test]
    fn historic_queries_and_from_onboarding_items_preserve_exact_timeline() {
        let (store, keys) = store_with_keys();
        let sync_uid = format!("sync::{}", keys.synchronizer_namespace());
        let seq1_uid = format!("seq1::{}", keys.namespace.fingerprint);
        let seq2_id = crate::sequencer_identity::SequencerIdentity::generate("seq2");
        let seq2_uid = seq2_id.uid();

        // Genesis seq1 is at BEGINNING_OF_TIME_MICROS.
        assert_eq!(
            store.first_sequencer_state_for(&seq1_uid),
            Some((BEGINNING_OF_TIME_MICROS, BEGINNING_OF_TIME_MICROS))
        );
        assert_eq!(store.first_sequencer_state_for(&seq2_uid), None);

        // Parameter change at sequenced = 1_000_000 (effective = 1_250_000).
        let o_param = store
            .accept_broadcast(&params_broadcast(&keys, 2, 12, 2_000_000, true), 1_000_000)
            .unwrap();
        assert!(o_param[0].is_in_force(), "{o_param:?}");

        // Onboard seq2 as observer at sequenced = 2_000_000 (effective = 2_250_000),
        // then promote seq2 to active at sequenced = 3_000_000 (effective = 3_250_000).
        let seq2_onboarding = tw::topology_broadcast("sync", &seq2_id.onboarding_transactions());
        let o_id = store.accept_broadcast(&seq2_onboarding, 1_500_000).unwrap();
        assert!(o_id.iter().all(|o| o.is_in_force()), "{o_id:?}");

        let o_obs = store
            .accept_broadcast(
                &sequencer_state_broadcast(&keys, 2, &[&seq1_uid], &[&seq2_uid]),
                2_000_000,
            )
            .unwrap();
        assert!(o_obs[0].is_in_force(), "{o_obs:?}");
        let o_act = store
            .accept_broadcast(
                &sequencer_state_broadcast(&keys, 3, &[&seq1_uid, &seq2_uid], &[]),
                3_000_000,
            )
            .unwrap();
        assert!(o_act[0].is_in_force(), "{o_act:?}");

        // First SequencerSynchronizerState naming seq2 (in active or observers) is serial 2 at 2_000_000!
        assert_eq!(
            store.first_sequencer_state_for(&seq2_uid),
            Some((2_000_000, 2_000_000 + TOPOLOGY_CHANGE_DELAY_MICROS))
        );
        assert_eq!(
            store.first_sequencer_state_for(&format!("SEQ::{seq2_uid}")),
            Some((2_000_000, 2_000_000 + TOPOLOGY_CHANGE_DELAY_MICROS))
        );

        // sequencers_first_known_at uses exclusive `< at_activation_micros` (matching sequencer_group_at):
        // at exact `valid_from = 3_250_000`, seq2 is NOT yet visible; at `3_250_001` (`fromEffectiveTime`), it IS.
        let at_exact = store
            .sequencers_first_known_at(3_250_000)
            .expect("sequencers_first_known_at at exact valid_from");
        assert!(!at_exact.contains_key(&format!("SEQ::{seq2_uid}")));

        let first_known = store
            .sequencers_first_known_at(3_250_001)
            .expect("sequencers_first_known_at");
        assert_eq!(
            first_known.get(&format!("SEQ::{seq1_uid}")),
            Some(&(BEGINNING_OF_TIME_MICROS + 1))
        );
        assert_eq!(
            first_known.get(&format!("SEQ::{seq2_uid}")),
            Some(&(2_000_000 + TOPOLOGY_CHANGE_DELAY_MICROS + 1))
        );

        // Export up to 2_500_000 (excludes serial 3 at 3_000_000) and reconstruct onboarding store.
        let raw_items = store.entries_up_to_sequenced(2_500_000);
        let decoded_items: Vec<TopologyItem> = raw_items
            .iter()
            .map(|b| {
                let (v, inner) = unwrap_versioned(b).unwrap();
                assert_eq!(v, STORED_TOPOLOGY_TX_PROTO_V30);
                canton_proto::depth::decode::<TopologyItem>(&inner).unwrap()
            })
            .collect();
        let onboarded = TopologyStore::from_onboarding_items(
            &sync_uid,
            0,
            &format!("SEQ::{seq2_uid}"),
            &decoded_items,
        )
        .expect("from_onboarding_items");

        // Verify historical parameter slices work at timestamps before AND after 1_250_000!
        assert_eq!(
            onboarded
                .timeouts_at(1_250_000)
                .confirmation_response_micros,
            30_000_000
        );
        assert_eq!(
            onboarded
                .timeouts_at(1_250_001)
                .confirmation_response_micros,
            12_000_000
        );
        assert_eq!(onboarded.max_request_size_at(1_250_000), 10_485_760);
        assert_eq!(onboarded.max_request_size_at(1_250_001), 2_000_000);
        assert!(onboarded.traffic_at(1_250_000).is_none());
        assert!(onboarded.traffic_at(1_250_001).is_some());

        // Serial 3 (sequenced at 3_000_000) was NOT included in entries_up_to_sequenced(2_500_000).
        let (thresh, active_at_2500) = onboarded.sequencer_group_at(2_500_000).unwrap();
        assert_eq!(thresh, 1);
        assert_eq!(active_at_2500, vec![seq1_uid]);

        let _ = decode_versioned_snapshot;
    }
}
