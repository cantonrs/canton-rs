//! A running node answers a peer's retransmission request (U-71): the commit certificates of the blocks the peer's status reports as not complete,
//! of this node's epoch from the consensus, of an earlier epoch from the completed epochs it keeps (`RetransmissionsManager.handleMessage`).

use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30 as bft;

use super::epoch_store::EpochLookup;
use super::{lock_critical, lock_or_recover, BftOrderingMessage, Consensus, SignedMessage};

/// [CANTON-NOTE: DEFENSIVE] At most one answer per peer in this interval (the official node rate-limits retransmission requests per node,
/// `RetransmissionRequestPeriod` plus a burst): a peer asks about once a second, and an answer can carry an epoch's certificates.
const MIN_ANSWER_INTERVAL: std::time::Duration = std::time::Duration::from_millis(900);

impl Consensus {
    /// A peer's retransmission request, its signature checked by the caller. Returns how many certificates went back.
    pub(super) fn answer_retransmission(&self, signed: &SignedMessage) -> Result<usize, String> {
        let Some(status) = canton_bft_orderer::wire::unwrap_versioned(&signed.message, 30)
            .ok()
            .and_then(|inner| {
                canton_proto::depth::decode::<bft::EpochStatus>(inner.as_slice()).ok()
            })
        else {
            return Ok(0);
        };
        {
            let now = std::time::Instant::now();
            let mut last = lock_or_recover(&self.retransmitted_to, "retransmitted_to");
            if last
                .get(&signed.from)
                .is_some_and(|t| now.duration_since(*t) < MIN_ANSWER_INTERVAL)
            {
                return Ok(0);
            }
            last.insert(signed.from.clone(), now);
        }
        let current = {
            let guard = lock_critical(&self.node, "node")?;
            match guard.as_ref() {
                Some(node) if node.epoch_number() == status.epoch_number => {
                    Some(node.certificates_missing_from(&status))
                }
                Some(node) if node.epoch_number() < status.epoch_number => return Ok(0),
                Some(_) => None,
                None => return Ok(0),
            }
        };
        let certificates = match current {
            Some(certs) => certs,
            // `PreviousEpochsRetransmissionsTracker`: an earlier epoch this node completed
            None => match self.lookup_epoch(status.epoch_number) {
                Ok(EpochLookup::Found(all)) => {
                    canton_bft_orderer::node::past_certificates_missing_from(&status, &all)
                }
                Ok(_) => Vec::new(),
                Err(err) => {
                    crate::diag::diag_eprintln!(
                        "RETRANSMISSION epoch {} of {} cannot be read: {err}",
                        status.epoch_number,
                        signed.from
                    );
                    Vec::new()
                }
            },
        };
        if certificates.is_empty() {
            return Ok(0);
        }
        let count = certificates.len();
        let sender = lock_or_recover(&self.peer_senders, "peer_senders")
            .get(&signed.from)
            .cloned();
        let Some(sender) = sender else {
            return Ok(0);
        };
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
            bft_ordering_message_body::Message, retransmission_message, BftOrderingMessageBody, RetransmissionMessage,
        };
        let message = BftOrderingMessage {
            trace_context: String::new(),
            body: Some(BftOrderingMessageBody {
                message: Some(Message::RetransmissionMessage(RetransmissionMessage {
                    message: Some(retransmission_message::Message::RetransmissionResponse(
                        bft::RetransmissionResponse {
                            commit_certificates: certificates,
                        },
                    )),
                })),
            }),
            sent_by: self.member.clone(),
            sent_at: None,
        };
        if sender.try_send(message).is_err() {
            return Ok(0);
        }
        crate::diag::diag_eprintln!(
            "RETRANSMISSION sends {count} commit certificate(s) of epoch {} to {}",
            status.epoch_number,
            signed.from
        );
        Ok(count)
    }
}
