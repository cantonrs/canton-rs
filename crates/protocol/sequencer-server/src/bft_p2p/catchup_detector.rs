//! When a running node is so far behind its peers that it has to leave consensus and catch up by state transfer (U-71).
//!
//! [CANTON-NOTE: SEMANTICS] `DefaultCatchupDetector` (`consensus/iss/statetransfer/CatchupDetector.scala:54-158`): the node keeps the highest epoch
//! number each other node of its membership was seen in (from that node's own PBFT messages and its retransmission requests,
//! `IssConsensusModule.scala:403-413, 474-479`). When at least a weak quorum (`f + 1`) of them are known, the lowest of the `f + 1` highest is an
//! epoch at least `f + 1` nodes reached; if it is two or more epochs after the node's own (`MinimumEpochDeltaToTriggerCatchUp = 2`), the node
//! switches to catch-up (`startCatchupIfNeeded`, `IssConsensusModule.scala:902-940`) only when an update raised a node's epoch.

use std::collections::BTreeMap;

use super::{lock_critical, lock_or_recover, Consensus};

/// `DefaultCatchupDetector.MinimumEpochDeltaToTriggerCatchUp`.
pub(super) const MIN_EPOCH_DELTA_TO_CATCH_UP: i64 = 2;

/// The highest epoch each other node of the membership was seen in (`latestKnownNodeEpochs`).
#[derive(Default)]
pub(super) struct PeerEpochs {
    latest: BTreeMap<String, i64>,
}

impl PeerEpochs {
    /// Notes that `node` was seen in `epoch` (`updateLatestKnownNodeEpoch`). Only the other nodes of `members` count. Returns whether the node's known
    /// epoch went up.
    pub(super) fn update(&mut self, node: &str, epoch: i64, members: &[String], me: &str) -> bool {
        if node == me || !members.iter().any(|m| m == node) {
            return false;
        }
        match self.latest.get_mut(node) {
            Some(known) if *known >= epoch => false,
            Some(known) => {
                *known = epoch;
                true
            }
            None => {
                self.latest.insert(node.to_string(), epoch);
                true
            }
        }
    }

    /// The epoch to catch up to when the node is in `local_epoch` (`shouldCatchUpTo`): one before the highest epoch a weak quorum of the other nodes of
    /// `members` reached (that one may be in progress), when it is at least [`MIN_EPOCH_DELTA_TO_CATCH_UP`] epochs ahead; `None` otherwise.
    pub(super) fn should_catch_up_to(
        &self,
        local_epoch: i64,
        members: &[String],
        me: &str,
    ) -> Option<i64> {
        let weak_quorum = canton_bft_orderer::topology::weak_quorum_size(members.len());
        // `updateMembership` drops the nodes that left: only the current other nodes are counted
        let mut known: Vec<i64> = self
            .latest
            .iter()
            .filter(|(node, _)| node.as_str() != me && members.iter().any(|m| m == *node))
            .map(|(_, epoch)| *epoch)
            .collect();
        if known.len() < weak_quorum {
            return None;
        }
        known.sort_unstable();
        let reached = *known.get(known.len() - weak_quorum)?;
        (reached >= local_epoch.saturating_add(MIN_EPOCH_DELTA_TO_CATCH_UP)).then(|| reached - 1)
    }
}

/// The epoch a retransmission request says its sender is in (`EpochStatus.epoch_number`).
pub(super) fn status_epoch_of(signed: &super::SignedMessage) -> Option<i64> {
    use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::EpochStatus;
    let inner = canton_bft_orderer::wire::unwrap_versioned(&signed.message, 30).ok()?;
    canton_proto::depth::decode::<EpochStatus>(inner.as_slice())
        .ok()
        .map(|s| s.epoch_number)
}

impl Consensus {
    /// A peer was seen in `epoch`: by a PBFT message it sent itself, or by the epoch of its retransmission request. A running node that a weak quorum
    /// of its peers left two or more epochs behind stops its consensus and catches up by state transfer.
    pub fn observe_peer_epoch(&self, from: &str, epoch: i64) -> Result<(), String> {
        let members = lock_or_recover(&self.nodes, "nodes").clone();
        let target = {
            let mut peers = lock_or_recover(&self.peer_epochs, "peer_epochs");
            if !peers.update(from, epoch, &members, &self.member) {
                return Ok(());
            }
            let guard = lock_critical(&self.node, "node")?;
            let Some(node) = guard.as_ref() else {
                // a node that has not started finds the epoch to join and the epochs to transfer from the first proposal it sees (`on_message`)
                return Ok(());
            };
            match peers.should_catch_up_to(node.epoch_number(), &members, &self.member) {
                Some(target) => (node.epoch_number(), target),
                None => return Ok(()),
            }
        };
        self.fall_back_to_catch_up(target.0, target.1)
    }

    /// Stops the running consensus so the node joins again the way a restarted node does: the leader selection state of the epoch it was in is the
    /// state to transfer from, and the blocks after the last one its sequencer got go to the output once transferred.
    ///
    /// [CANTON-NOTE: SEMANTICS] The official node starts the transfer at once (`startStateTransfer(currentEpochNumber, Catchup)`) and transfers up to
    /// at least the detector's target. This node needs a proposal of the epoch it joins to learn where that epoch starts, so the transfer starts with
    /// the first such proposal a peer sends (every epoch has one per leader) and goes up to its epoch; a node that is still behind afterwards is caught
    /// by this detector again.
    /// [CANTON-NOTE: LIMITATION] There is no equivalent of the official guards against switching while an epoch is closing or a new one is being stored
    /// (`epochState.isClosing`, `storingNewEpoch`): this node's epoch change is synchronous, so it cannot be observed half done here.
    fn fall_back_to_catch_up(&self, local_epoch: i64, target: i64) -> Result<(), String> {
        let policy = {
            let mut guard = lock_critical(&self.node, "node")?;
            let Some(node) = guard.take() else {
                return Ok(());
            };
            node.policy_state().clone()
        };
        crate::diag::diag_eprintln!(
            "CONSENSUS catch-up: a weak quorum of the peers reached epoch {} while this node is in epoch {local_epoch}: it stops and transfers the epochs from {local_epoch}",
            target + 1
        );
        *lock_critical(&self.persisted_policy, "persisted_policy")? = Some(policy);
        *self.lock_ready_policy()? = None;
        *self.lock_catchup()? = None;
        lock_critical(&self.pending, "pending")?.clear();
        lock_critical(&self.replay, "replay")?.clear();
        let mut out = self.lock_output()?;
        // the blocks this node already handed to its sequencer stay handed: the transfer outputs only the ones after
        if let Some((_, block, time)) = out.latest_output {
            out.restored_last_output_block = Some(block);
            out.restored_last_bft_time = Some(time);
        }
        // the blocks waiting for their batches are transferred again with the epoch they are in
        out.waiting.clear();
        out.asked.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn members() -> Vec<String> {
        ["me", "a", "b", "c"]
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    #[test]
    fn weak_quorum_two_epochs_ahead_triggers_with_target_one_before() {
        let m = members();
        let mut p = PeerEpochs::default();
        assert!(p.update("a", 12, &m, "me"));
        assert_eq!(
            p.should_catch_up_to(10, &m, "me"),
            None,
            "one node is not a weak quorum (2 of 4)"
        );
        assert!(p.update("b", 12, &m, "me"));
        assert_eq!(p.should_catch_up_to(10, &m, "me"), Some(11));
    }

    #[test]
    fn one_epoch_ahead_does_not_trigger() {
        let m = members();
        let mut p = PeerEpochs::default();
        p.update("a", 11, &m, "me");
        p.update("b", 11, &m, "me");
        p.update("c", 11, &m, "me");
        assert_eq!(p.should_catch_up_to(10, &m, "me"), None);
    }

    #[test]
    fn the_target_is_what_a_weak_quorum_reached_not_the_fastest_node() {
        let m = members();
        let mut p = PeerEpochs::default();
        p.update("a", 50, &m, "me");
        p.update("b", 13, &m, "me");
        p.update("c", 10, &m, "me");
        // sorted 10, 13, 50: the lowest of the two highest is 13
        assert_eq!(p.should_catch_up_to(10, &m, "me"), Some(12));
    }

    #[test]
    fn only_raises_and_only_other_members_count() {
        let m = members();
        let mut p = PeerEpochs::default();
        assert!(p.update("a", 12, &m, "me"));
        assert!(
            !p.update("a", 11, &m, "me"),
            "a lower epoch is not an update"
        );
        assert!(
            !p.update("a", 12, &m, "me"),
            "the same epoch is not an update"
        );
        assert!(
            !p.update("me", 99, &m, "me"),
            "this node itself is not counted"
        );
        assert!(
            !p.update("stranger", 99, &m, "me"),
            "a node outside the membership is not counted"
        );
        // a node that left the membership no longer counts
        p.update("b", 12, &m, "me");
        let without_b: Vec<String> = ["me", "a", "c"].iter().map(|s| s.to_string()).collect();
        assert_eq!(
            p.should_catch_up_to(10, &without_b, "me"),
            Some(11),
            "weak quorum of 3 is 1"
        );
        let without_a_b: Vec<String> = ["me", "c", "d", "e"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(p.should_catch_up_to(10, &without_a_b, "me"), None);
    }
}
