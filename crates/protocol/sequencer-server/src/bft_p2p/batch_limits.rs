//! How many requests, and how many bytes of them, a batch may hold (U-74 S2): the same rule when this node makes a batch (`MempoolState.dequeueForBatch`)
//! and when it is asked to store a peer's (`AvailabilityModule.validateRemotelyDisseminatedBatch`).
//!
//! [CANTON-NOTE: LIMITATION] The official node reads both limits from the ordering topology. The request count comes from the epoch's
//! `SequencingParameters.maxRequestsInBatch` (U-74 S9); the byte budget is still the default of the synchronizer's `maxRequestSize`.

use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::Batch;

/// `SequencingParameters.DefaultMaxRequestsInBatch` (`SequencingParameters.scala:183`).
pub const MAX_REQUESTS_IN_BATCH: usize = 32;

/// `DynamicSynchronizerParameters.defaultMaxRequestSize` (`SynchronizerParameters.scala:839`): the topology's `maxRequestPayloadBytes`, the most one
/// request's payload may have and, when a batch is made, the most all of its requests' payloads may have together.
pub const MAX_REQUEST_PAYLOAD_BYTES: usize = 10 * 1024 * 1024;

/// A request waiting in the mempool: `(tag, message id, payload)`.
pub(super) type MempoolEntry = (String, String, Vec<u8>);

/// Takes the requests of the next batch from the front of `queue` (`dequeueForBatch`): at most `max_requests`, their payloads together at most
/// `max_combined_bytes`. A request that alone is over the budget is dropped wherever it is (it could never be batched); the first one that does not
/// fit what is left of the budget stops the batch and stays queued. Returns the batch's requests and how many were dropped.
pub(super) fn dequeue_for_batch(
    queue: &mut Vec<MempoolEntry>,
    max_requests: usize,
    max_combined_bytes: usize,
) -> (Vec<MempoolEntry>, usize) {
    let mut remaining = max_combined_bytes;
    let mut taken = 0usize;
    let mut consumed = 0usize;
    for (_, _, payload) in queue.iter() {
        if taken >= max_requests {
            break;
        }
        let size = payload.len();
        if size > max_combined_bytes {
            consumed += 1;
            continue;
        }
        if size > remaining {
            break;
        }
        remaining -= size;
        taken += 1;
        consumed += 1;
    }
    let mut dropped = 0usize;
    let batch = queue
        .drain(..consumed)
        .filter(|(_, _, payload)| {
            let keep = payload.len() <= max_combined_bytes;
            if !keep {
                dropped += 1;
            }
            keep
        })
        .collect();
    (batch, dropped)
}

/// Why a peer's batch is not stored (`AvailabilityModule.validateRemotelyDisseminatedBatch`): request count,
/// per-request payload size, valid request tags (`"send"` | `"acknowledge"`), and batch epoch window
/// `(last_known_epoch - 500, last_known_epoch + 1000)` (`None` when valid).
///
/// [CANTON-NOTE: SEMANTICS] Source: `AvailabilityModule.scala:1781-1863`, `OrderingRequest.scala:67-68`,
/// `BlockFormat.scala:65-66`. Uses strict inequalities (`epoch > last_known - 500` and
/// `epoch < last_known + 1000`) plus `epoch >= 0` for non-negative Canton `EpochNumber`.
pub(super) fn remote_batch_violation(
    batch: &Batch,
    max_requests: usize,
    last_known_epoch: i64,
) -> Option<String> {
    let count = batch.ordering_requests.len();
    if count > max_requests {
        return Some(format!(
            "it has {count} requests, more than the {max_requests} allowed"
        ));
    }
    if let Some(r) = batch
        .ordering_requests
        .iter()
        .find(|r| r.payload.len() > MAX_REQUEST_PAYLOAD_BYTES)
    {
        return Some(format!(
            "a request of {} bytes is over the {MAX_REQUEST_PAYLOAD_BYTES} bytes allowed",
            r.payload.len()
        ));
    }
    if let Some(r) = batch
        .ordering_requests
        .iter()
        .find(|r| !matches!(r.tag.as_str(), "send" | "acknowledge"))
    {
        return Some(format!("a request has invalid tag {:?}", r.tag));
    }
    let validity = i128::from(canton_bft_orderer::node::BATCH_VALIDITY_EPOCHS);
    let batch_epoch = i128::from(batch.epoch_number);
    let known_epoch = i128::from(last_known_epoch);
    if batch.epoch_number < 0 || batch_epoch <= known_epoch - validity {
        return Some(format!(
            "batch epoch {} is expired relative to last known epoch {last_known_epoch}",
            batch.epoch_number
        ));
    }
    if batch_epoch >= known_epoch + validity * 2 {
        return Some(format!(
            "batch epoch {} is too far in the future relative to last known epoch {last_known_epoch}",
            batch.epoch_number
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30::OrderingRequest;

    fn entry(i: usize, size: usize) -> MempoolEntry {
        ("send".into(), format!("m{i}"), vec![0u8; size])
    }

    fn ids(entries: &[MempoolEntry]) -> Vec<String> {
        entries.iter().map(|(_, id, _)| id.clone()).collect()
    }

    #[test]
    fn a_batch_takes_at_most_32_requests_and_leaves_the_rest_queued() {
        let mut queue: Vec<MempoolEntry> = (0..50).map(|i| entry(i, 10)).collect();
        let (batch, dropped) =
            dequeue_for_batch(&mut queue, MAX_REQUESTS_IN_BATCH, MAX_REQUEST_PAYLOAD_BYTES);
        assert_eq!(batch.len(), 32, "the official default, not 50");
        assert_eq!(dropped, 0);
        assert_eq!(queue.len(), 18);
        assert_eq!(ids(&batch)[0], "m0");
        assert_eq!(ids(&queue)[0], "m32", "the queue keeps its order");
    }

    #[test]
    fn the_byte_budget_stops_the_batch_and_an_oversized_request_is_dropped() {
        // budget 100: 40 + 40 fit, the next 30 does not fit what is left (20) and stays first in the queue
        let mut queue = vec![entry(0, 40), entry(1, 40), entry(2, 30), entry(3, 5)];
        let (batch, dropped) = dequeue_for_batch(&mut queue, 32, 100);
        assert_eq!(ids(&batch), vec!["m0", "m1"]);
        assert_eq!(dropped, 0);
        assert_eq!(ids(&queue), vec!["m2", "m3"]);
        // a request over the whole budget can never be batched: dropped, the ones around it are taken
        let mut queue = vec![entry(0, 10), entry(1, 101), entry(2, 10)];
        let (batch, dropped) = dequeue_for_batch(&mut queue, 32, 100);
        assert_eq!(ids(&batch), vec!["m0", "m2"]);
        assert_eq!(dropped, 1);
        assert!(queue.is_empty());
    }

    fn batch_of_with(count: usize, size: usize, tag: &str, epoch_number: i64) -> Batch {
        Batch {
            ordering_requests: (0..count)
                .map(|i| OrderingRequest {
                    trace_context: String::new(),
                    tag: tag.into(),
                    message_id: format!("m{i}"),
                    payload: vec![0u8; size],
                    ordering_start_instant: None,
                })
                .collect(),
            epoch_number,
        }
    }

    fn batch_of(count: usize, size: usize) -> Batch {
        batch_of_with(count, size, "send", 0)
    }

    #[test]
    fn a_peer_batch_over_the_limits_is_refused() {
        assert_eq!(
            remote_batch_violation(&batch_of(32, 10), MAX_REQUESTS_IN_BATCH, 0),
            None,
            "32 requests are allowed"
        );
        assert!(
            remote_batch_violation(&batch_of(33, 10), MAX_REQUESTS_IN_BATCH, 0).is_some(),
            "33 are not"
        );
        assert_eq!(
            remote_batch_violation(
                &batch_of(1, MAX_REQUEST_PAYLOAD_BYTES),
                MAX_REQUESTS_IN_BATCH,
                0
            ),
            None
        );
        assert!(remote_batch_violation(
            &batch_of(1, MAX_REQUEST_PAYLOAD_BYTES + 1),
            MAX_REQUESTS_IN_BATCH,
            0
        )
        .is_some());
        // the epoch's `maxRequestsInBatch` from the topology (U-74 S9)
        assert_eq!(remote_batch_violation(&batch_of(4, 10), 4, 0), None);
        assert!(remote_batch_violation(&batch_of(5, 10), 4, 0).is_some());
    }

    #[test]
    fn a_peer_batch_checks_tags_expiry_and_future_epoch_bounds() {
        assert_eq!(
            remote_batch_violation(&batch_of_with(1, 8, "acknowledge", 0), 32, 0),
            None,
            "acknowledge tag is valid"
        );
        assert!(
            remote_batch_violation(&batch_of_with(1, 8, "bad", 0), 32, 0).is_some(),
            "invalid tag must be rejected"
        );
        assert!(
            remote_batch_violation(&batch_of_with(1, 8, "batch", 0), 32, 0).is_some(),
            "BlockFormat.BatchTag is not an OrderingRequest valid tag"
        );
        assert!(
            remote_batch_violation(&batch_of_with(1, 8, "send", -1), 32, 0).is_some(),
            "negative batch epoch must be rejected"
        );
        // Expiry boundary at last_known_epoch = 600 (validity = 500): <= 100 rejected, 101 accepted.
        assert!(
            remote_batch_violation(&batch_of_with(1, 8, "send", 100), 32, 600).is_some(),
            "epoch == last_known - 500 is expired"
        );
        assert_eq!(
            remote_batch_violation(&batch_of_with(1, 8, "send", 101), 32, 600),
            None,
            "epoch == last_known - 499 is still valid"
        );
        // Future boundary at last_known_epoch = 600 (2 * validity = 1000): >= 1600 rejected, 1599 accepted.
        assert!(
            remote_batch_violation(&batch_of_with(1, 8, "send", 1600), 32, 600).is_some(),
            "epoch == last_known + 1000 is too far in the future"
        );
        assert_eq!(
            remote_batch_violation(&batch_of_with(1, 8, "send", 1599), 32, 600),
            None,
            "epoch == last_known + 999 is accepted"
        );
    }
}
