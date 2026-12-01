//! The serving side of state transfer (U-71): a node keeps the commit certificates of the epochs it completed and answers a peer's
//! `BlockTransferRequest` with them (`StateTransferMessageSender.sendBlockTransferResponses`).

use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::{
    v30 as bft, v31,
};
use prost::Message as _;

use super::epoch_store::{certificates_from_messages, EpochFiles, EpochLookup};
use super::{lock_critical, lock_or_recover, BftOrderingMessage, Consensus, SignedMessage};

/// How a requester's `StateTransferMessage` was framed: the answer is framed the same way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateTransferVersion {
    /// Protocol version 37 and later: one response carries a list of commit certificates (`v31.StateTransferMessage.block_response`).
    V31,
    /// Before: one response per commit certificate (`v30.BlockTransferResponse`).
    V30,
}

impl Consensus {
    /// Keeps the commit certificates of ordered blocks and writes an epoch out once the next one starts (state file mode only; with PostgreSQL the
    /// promoted messages in `ord_pbft_messages_completed` serve).
    pub(super) fn keep_certified(&self, events: &[canton_bft_orderer::node::Event]) {
        let mut guard = lock_or_recover(&self.epoch_files, "epoch_files");
        let Some(files) = guard.as_mut() else {
            return;
        };
        for e in events {
            match e {
                canton_bft_orderer::node::Event::BlockCertified {
                    epoch,
                    block,
                    certificate,
                } => files.record(*epoch, *block, certificate.clone()),
                canton_bft_orderer::node::Event::EpochStarted { epoch, start_block } => {
                    match files.epoch_started(*epoch, *start_block) {
                        Ok(notes) => {
                            for note in notes {
                                crate::diag::diag_eprintln!("STATE-TRANSFER {note}");
                            }
                        }
                        // [CANTON-NOTE: DEFENSIVE] A failed write only means this node cannot serve that epoch: a requester asks every peer.
                        Err(err) => crate::diag::diag_eprintln!(
                            "STATE-TRANSFER could not keep the epochs before {epoch}: {err}"
                        ),
                    }
                }
                _ => {}
            }
        }
    }

    /// Opens the directory the completed epochs of a state file are kept in (`<state file>.epochs`).
    pub(super) fn open_epoch_files(&self, state_file: &std::path::Path) -> Result<(), String> {
        let dir = state_file.with_extension("epochs");
        let retained = self
            .retained_epochs
            .load(std::sync::atomic::Ordering::Relaxed);
        let files =
            EpochFiles::open(&dir, retained).map_err(|e| format!("{}: {e}", dir.display()))?;
        *lock_or_recover(&self.epoch_files, "epoch_files") = Some(files);
        Ok(())
    }

    /// How many completed epochs a node with a state file keeps for state transfer; set before [`Consensus::persist_to`].
    pub fn set_retained_epochs(&self, epochs: usize) {
        self.retained_epochs
            .store(epochs.max(1), std::sync::atomic::Ordering::Relaxed);
    }

    /// What this node has of `epoch`, from its epoch files or its `ord_*` database.
    pub(super) fn lookup_epoch(&self, epoch: i64) -> Result<EpochLookup, String> {
        if let Some(store) = lock_critical(&self.ord_store, "ord_store")?.clone() {
            let completed = store.load_completed_epoch(epoch)?;
            return Ok(
                if completed.latest_completed.is_some_and(|l| epoch <= l)
                    && !completed.messages.is_empty()
                {
                    EpochLookup::Found(certificates_from_messages(completed.messages))
                } else if completed.oldest.is_some_and(|o| epoch < o) {
                    EpochLookup::Pruned
                } else {
                    EpochLookup::Unknown
                },
            );
        }
        match lock_or_recover(&self.epoch_files, "epoch_files").as_ref() {
            Some(files) => files.lookup(epoch),
            None => Ok(EpochLookup::Unknown),
        }
    }

    /// A peer's `BlockTransferRequest` for `epoch` (its signature checked by the caller): the commit certificates of that epoch go back to it.
    ///
    /// [CANTON-NOTE: SEMANTICS] `sendBlockTransferResponses` (`StateTransferMessageSender.scala:78-159`): the certificates of the epoch's blocks in one
    /// response (PV >= 37, no window configured) or one response per certificate (PV < 37); an empty response when there is nothing to transfer.
    /// [CANTON-NOTE: WHY] The official node also answers empty when it has not completed the epoch itself. A Rust requester asks every peer at once and
    /// takes an empty answer as "skip this epoch" (`on_empty_transferred_epoch`), so this node answers empty only for an epoch older than everything it
    /// keeps (pruned, as the official answer means), and stays silent for one it does not have yet: a peer that has it answers.
    /// Returns whether an answer was sent.
    pub fn on_block_transfer_request(
        &self,
        from: &str,
        epoch: i64,
        version: StateTransferVersion,
    ) -> Result<bool, String> {
        let certificates = match self.lookup_epoch(epoch) {
            Ok(EpochLookup::Found(certs)) => certs,
            Ok(EpochLookup::Pruned) => Vec::new(),
            Ok(EpochLookup::Unknown) => {
                crate::diag::diag_eprintln!(
                    "STATE-TRANSFER {from} asked for epoch {epoch}, which this node has not completed: no answer"
                );
                return Ok(false);
            }
            Err(err) => {
                crate::diag::diag_eprintln!(
                    "STATE-TRANSFER {from} asked for epoch {epoch}, which this node cannot read: {err}"
                );
                return Ok(false);
            }
        };
        crate::diag::diag_eprintln!(
            "STATE-TRANSFER sends {} commit certificate(s) of epoch {epoch} to {from}",
            certificates.len()
        );
        let bodies: Vec<(i32, Vec<u8>)> = match version {
            StateTransferVersion::V31 => vec![(
                31,
                v31::StateTransferMessage {
                    message: Some(v31::state_transfer_message::Message::BlockResponse(
                        bft::RetransmissionResponse {
                            commit_certificates: certificates,
                        },
                    )),
                }
                .encode_to_vec(),
            )],
            StateTransferVersion::V30 if certificates.is_empty() => vec![(
                30,
                bft::StateTransferMessage {
                    message: Some(bft::state_transfer_message::Message::BlockResponse(
                        bft::BlockTransferResponse {
                            commit_certificate: None,
                        },
                    )),
                }
                .encode_to_vec(),
            )],
            StateTransferVersion::V30 => certificates
                .into_iter()
                .map(|c| {
                    (
                        30,
                        bft::StateTransferMessage {
                            message: Some(bft::state_transfer_message::Message::BlockResponse(
                                bft::BlockTransferResponse {
                                    commit_certificate: Some(c),
                                },
                            )),
                        }
                        .encode_to_vec(),
                    )
                })
                .collect(),
        };
        let mut sent = false;
        for (wire_version, body) in bodies {
            sent |= self.send_state_transfer(from, wire_version, &body);
        }
        Ok(sent)
    }

    fn send_state_transfer(&self, to: &str, wire_version: i32, body: &[u8]) -> bool {
        use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::{
            bft_ordering_message_body::Message, BftOrderingMessageBody,
        };
        let evidence = canton_bft_orderer::wire::wrap_versioned(wire_version, body);
        let Ok(signature) = canton_bft_orderer::wire::sign_message(
            canton_bft_orderer::wire::AuthenticatedMessageType::BftSignedStateTransferMessage,
            &self.member,
            &evidence,
            &ed25519_dalek::SigningKey::from_bytes(&self.signing_seed),
            &self.fingerprint,
        ) else {
            return false;
        };
        let message = BftOrderingMessage {
            trace_context: String::new(),
            body: Some(BftOrderingMessageBody {
                message: Some(Message::StateTransferMessage(SignedMessage {
                    message: evidence,
                    from: self.member.clone(),
                    signature: Some(signature),
                })),
            }),
            sent_by: self.member.clone(),
            sent_at: None,
        };
        let sender = lock_or_recover(&self.peer_senders, "peer_senders")
            .get(to)
            .cloned();
        match sender {
            Some(s) => s.try_send(message).is_ok(),
            None => {
                crate::diag::diag_eprintln!("STATE-TRANSFER no stream to {to} to answer on");
                false
            }
        }
    }
}

/// The epoch a `StateTransferMessage` asks for, and how it was framed; `None` for a response or a message that does not decode.
pub fn block_transfer_request_of(signed: &SignedMessage) -> Option<(i64, StateTransferVersion)> {
    if let Ok(inner) = canton_bft_orderer::wire::unwrap_versioned(&signed.message, 31) {
        if let Ok(v31::StateTransferMessage {
            message: Some(v31::state_transfer_message::Message::BlockRequest(r)),
        }) = canton_proto::depth::decode::<v31::StateTransferMessage>(inner.as_slice())
        {
            return Some((r.epoch, StateTransferVersion::V31));
        }
        return None;
    }
    let inner = canton_bft_orderer::wire::unwrap_versioned(&signed.message, 30).ok()?;
    match canton_proto::depth::decode::<bft::StateTransferMessage>(inner.as_slice()).ok()? {
        bft::StateTransferMessage {
            message: Some(bft::state_transfer_message::Message::BlockRequest(r)),
        } => Some((r.epoch, StateTransferVersion::V30)),
        _ => None,
    }
}
