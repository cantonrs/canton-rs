//! The recent signed PBFT messages of a [`super::Consensus`], by `(epoch, block)`: they deduplicate what is journaled and let `BlockOrdered` promote a
//! block's `PrePrepare` and `Commit`s into `ord_pbft_messages_completed`.

use std::collections::BTreeMap;

use super::{pbft_discriminator, SignedMessage};

/// `(epoch_number, block_number, view_number, discriminator)` of a signed consensus message ([`pbft_discriminator`]).
pub(super) type PbftKey = (i64, i64, i64, i16);

/// [CANTON-NOTE: DEFENSIVE] The blocks kept at most before entries outside the ordered window are evicted. Normal traffic stays well below it (the window is
/// three epochs, `3 * 10 * nodes` blocks by default); it only bounds a node that stops ordering while its peers keep sending (catch-up, a stall).
pub(super) const MAX_CACHED_BLOCKS: usize = 1_024;

/// [CANTON-NOTE: INVARIANT] Entries are kept for the epochs `ordered - 1 ..= ordered + 1` of the newest epoch a block was ordered in, whatever the
/// persistence backend: the same horizon as the state file (`append_messages_to_file` keeps the epoch before and the current one) plus the next epoch,
/// whose proposals may arrive before this node orders its first block in it. A node never goes back to an older epoch.
///
/// [CANTON-NOTE: WHY] The pruning once lived inside the `ord_store` branch of `after_events`, so a node with a state file and no PostgreSQL (`run-bft
/// --state-dir`) never pruned: about 7.5 KB of heap per block, 3.6 GiB after 20 hours of empty blocks (2026-12-01, `da-hub-multi-sv` sv1..sv4).
#[derive(Default)]
pub(super) struct RecentPbft {
    by_block: BTreeMap<(i64, i64), Vec<SignedMessage>>,
    ordered_epoch: Option<i64>,
}

impl RecentPbft {
    /// Keeps `message` unless the same sender already sent a message with the same key. Returns whether it was new.
    pub(super) fn insert(&mut self, key: PbftKey, message: &SignedMessage) -> bool {
        let (epoch, block, _, _) = key;
        let entry = self.by_block.entry((epoch, block)).or_default();
        let duplicate = entry.iter().any(|existing| {
            existing.from == message.from && pbft_discriminator(existing) == Some(key)
        });
        if duplicate {
            return false;
        }
        entry.push(message.clone());
        true
    }

    /// The messages kept for a block.
    pub(super) fn block(&self, epoch: i64, block: i64) -> &[SignedMessage] {
        self.by_block
            .get(&(epoch, block))
            .map_or(&[], Vec::as_slice)
    }

    /// A block of `epoch` was ordered: what lies outside the window around the newest ordered epoch goes.
    pub(super) fn on_block_ordered(&mut self, epoch: i64) {
        let newest = self.ordered_epoch.map_or(epoch, |e| e.max(epoch));
        self.ordered_epoch = Some(newest);
        let window = Self::window(newest);
        self.by_block.retain(|(e, _), _| window.contains(e));
    }

    /// Evicts beyond [`MAX_CACHED_BLOCKS`]: first the furthest future epochs above the window, then the oldest below it. Before any block is ordered
    /// the oldest go. The window itself is never cut.
    pub(super) fn enforce_cap(&mut self) {
        while self.by_block.len() > MAX_CACHED_BLOCKS {
            let evicted = match self.ordered_epoch {
                None => self.by_block.pop_first(),
                Some(ordered) => {
                    let window = Self::window(ordered);
                    let above = self
                        .by_block
                        .last_key_value()
                        .is_some_and(|((e, _), _)| *e > *window.end());
                    let below = self
                        .by_block
                        .first_key_value()
                        .is_some_and(|((e, _), _)| *e < *window.start());
                    if above {
                        self.by_block.pop_last()
                    } else if below {
                        self.by_block.pop_first()
                    } else {
                        None
                    }
                }
            };
            if evicted.is_none() {
                return;
            }
        }
    }

    /// The blocks kept.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.by_block.len()
    }

    fn window(ordered: i64) -> std::ops::RangeInclusive<i64> {
        ordered.saturating_sub(1)..=ordered.saturating_add(1)
    }
}
