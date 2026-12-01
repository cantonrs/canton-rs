//! The PBFT messages of a completed epoch, read back from `ord_pbft_messages_completed` to answer a peer's state transfer (U-71).

use postgres::Client;

/// What the database has of one epoch: the promoted messages `(block, SignedMessage bytes)`, the oldest epoch any are kept for, and the latest
/// epoch that is complete (`ord_epochs.in_progress = false`).
#[derive(Debug, Default)]
pub struct CompletedEpoch {
    pub messages: Vec<(i64, Vec<u8>)>,
    pub oldest: Option<i64>,
    pub latest_completed: Option<i64>,
}

pub(super) fn read_completed_epoch(
    client: &mut Client,
    epoch: i64,
) -> Result<CompletedEpoch, String> {
    let messages = client
        .query(
            "SELECT block_number, message FROM ord_pbft_messages_completed WHERE epoch_number = $1 \
             ORDER BY block_number, discriminator, from_sequencer_id",
            &[&epoch],
        )
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|r| (r.get::<_, i64>(0), r.get::<_, Vec<u8>>(1)))
        .collect();
    let oldest = client
        .query_one(
            "SELECT MIN(epoch_number) FROM ord_pbft_messages_completed",
            &[],
        )
        .map_err(|e| e.to_string())?
        .get::<_, Option<i64>>(0);
    let latest_completed = client
        .query_one(
            "SELECT MAX(epoch_number) FROM ord_epochs WHERE NOT in_progress",
            &[],
        )
        .map_err(|e| e.to_string())?
        .get::<_, Option<i64>>(0);
    Ok(CompletedEpoch {
        messages,
        oldest,
        latest_completed,
    })
}
