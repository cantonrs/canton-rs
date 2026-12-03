//! Where the sequencer is in the blocks the BFT orderer hands it, across a restart (U-74 L9a): the journal says which block it last took whole
//! (`O <block>`), and a block it was taking when it stopped is known by the events it journaled after that line.
//!
//! [CANTON-NOTE: SEMANTICS] The official output module hands the sequencer the blocks again from a point it is sure of (the lowest of the last
//! acknowledged, stored and leader-selection blocks, `OutputModule.scala:277-560`), and the sequencer reads from its own block height on, so a
//! block is never taken twice nor lost. Here the orderer marks a block output only once the sequencer took it, and gives the blocks after
//! the mark again after a restart; the sequencer skips what it already took:
//! - a block up to the last `O` line is skipped whole (its requests, its tick); a block that made nothing (no request, no tick) writes no line,
//!   and one given again after the last line is told by the times of the events journaled since,
//! - in the block it was taking, a request whose time is not after the latest event journaled since that line was taken (an ordered request's
//!   events have its time, and the times only grow), and its tick was made if such an event is later than every request of the block.
//!
//! [CANTON-NOTE: LIMITATION] A request's events go to the journal one line per recipient: a stop between two of them leaves the others out,
//! as for any submission this journal records (it is not framed per request). A journal with an `O` line does not replay in a version before
//! this one.

use super::Sequencer;

/// What the replay of the journal says of the ordered blocks, and the block being taken now.
#[derive(Debug, Default)]
pub(super) struct OrderedRecovery {
    /// The block of the last `O` line: every request and the tick of it and of the blocks before it were taken.
    last_taken_block: Option<i64>,
    /// The latest time of the events journaled after the last `O` line (in a journal without one, of all its events).
    replayed_after: Option<i64>,
    /// The times of those events, and whether one of them is an error (the request was refused): a request taken before the restart still
    /// moves the block's chunk clock when it is skipped, as it did when it was taken.
    replayed_times: std::collections::BTreeMap<i64, bool>,
    /// The block whose requests come now, and the latest time among them.
    current: Option<(i64, i64)>,
}

/// What [`Sequencer::finish_ordered_block`] does with the end of a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BlockEnd {
    /// A block it had not taken: its tick is made and it is journaled as taken.
    Fresh,
    /// A block it took before the restart, up to its tick: nothing is made again (the state of the ticks follows it all the same).
    AlreadyTaken,
}

/// The journal line that says block `block` was taken whole.
pub(crate) fn taken_line(block: i64) -> String {
    format!("O {block}")
}

/// The block of an `O` line.
pub(crate) fn decode_taken_line(line: &str) -> Option<i64> {
    line.strip_prefix("O ")?.trim().parse().ok()
}

impl Sequencer {
    fn ordered_recovery(&self) -> std::sync::MutexGuard<'_, OrderedRecovery> {
        self.inner
            .ordered_recovery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Replays an `O` line: the events before it belong to blocks taken whole.
    pub(crate) fn restore_taken_block(&self, block: i64) {
        let mut r = self.ordered_recovery();
        r.last_taken_block = Some(r.last_taken_block.map_or(block, |b| b.max(block)));
        r.replayed_after = None;
        r.replayed_times.clear();
    }

    /// Replays the time of a journaled event, and whether it is an error.
    pub(super) fn note_replayed_event(&self, timestamp: i64, refused: bool) {
        let mut r = self.ordered_recovery();
        r.replayed_after = Some(r.replayed_after.map_or(timestamp, |t| t.max(timestamp)));
        *r.replayed_times.entry(timestamp).or_default() |= refused;
    }

    /// Whether a request of `block` the orderer gives at time `at` is to be taken: `false` for one the sequencer took before a restart.
    pub fn takes_ordered_request(&self, block: i64, at: i64) -> bool {
        let mut r = self.ordered_recovery();
        r.current = Some(match r.current {
            Some((b, high)) if b == block => (b, high.max(at)),
            _ => (block, at),
        });
        if r.last_taken_block.is_some_and(|last| block <= last) {
            return false;
        }
        !r.replayed_after.is_some_and(|replayed| at <= replayed)
    }

    /// A request of `block` the orderer decided (`tag` `send` or `acknowledge`, at time `at`): taken unless it was before a restart.
    pub fn apply_ordered_request(&self, block: i64, tag: &str, body: &[u8], at: i64) {
        if !self.takes_ordered_request(block, at) {
            crate::diag::diag_eprintln!(
                "ORDERING block {block}: the {tag} at {at} was taken before the restart"
            );
            if tag == "send" {
                self.retrace_taken_send(body, at);
            }
            return;
        }
        match tag {
            "send" => {
                if let Some((sender, _)) = super::read_submission(body) {
                    self.apply_ordered_at(&sender, body, at);
                }
            }
            "acknowledge" => self.apply_ordered_acknowledgement(body),
            _ => {}
        }
    }

    /// A send taken before the restart moves the block's chunk clock as it did then, so the block's tick comes at the same time: if its events
    /// are in the journal and none is an error.
    ///
    /// [CANTON-NOTE: LIMITATION] A contribution to an aggregation that was still waiting gets a receipt and moved nothing; skipped, it is
    /// taken for a delivered one (the journal does not tell them apart), which can put a tick of that block one microsecond later.
    fn retrace_taken_send(&self, body: &[u8], at: i64) {
        let delivered = self.ordered_recovery().replayed_times.get(&at) == Some(&false);
        if !delivered {
            return;
        }
        let max_size = self.inner.store.max_request_size_at(at);
        if let Ok(submission) = crate::submission::Submission::parse(body, max_size) {
            self.note_sequenced_chunk(at, submission.sends_to_all());
        }
    }

    /// What the end of `block` (BFT time `base_block_time`) is: a block taken whole before a restart, or one to finish now.
    pub(super) fn block_end(&self, block: i64, base_block_time: i64) -> BlockEnd {
        let r = self.ordered_recovery();
        if r.last_taken_block.is_some_and(|last| block <= last) {
            return BlockEnd::AlreadyTaken;
        }
        let requests_until = match r.current {
            Some((b, high)) if b == block => high,
            _ => base_block_time - 1,
        };
        // an event journaled after every request of the block is its tick
        if r.replayed_after
            .is_some_and(|replayed| replayed > requests_until)
        {
            return BlockEnd::AlreadyTaken;
        }
        BlockEnd::Fresh
    }

    /// Whether the orderer gave requests of `block` (taken or not).
    pub(super) fn had_ordered_requests(&self, block: i64) -> bool {
        self.ordered_recovery()
            .current
            .is_some_and(|(b, _)| b == block)
    }

    /// Journals that `block` was taken whole; from here on the events replayed before belong to taken blocks.
    pub(super) fn record_taken_block(&self, block: i64) {
        if let Some(journal) = self.inner.journal.get() {
            if let Err(err) = journal.write(&taken_line(block)) {
                // the journal is faulted from here on (fail-closed): the submissions are refused and `/readyz` says so
                crate::diag::diag_eprintln!(
                    "JOURNAL write failed for the end of block {block}: {err}"
                );
                return;
            }
        }
        let mut r = self.ordered_recovery();
        r.last_taken_block = Some(r.last_taken_block.map_or(block, |b| b.max(block)));
        r.replayed_after = None;
        r.replayed_times.clear();
    }
}
