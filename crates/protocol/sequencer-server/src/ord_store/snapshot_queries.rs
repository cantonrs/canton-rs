//! Historic BFT metadata queries and onboarding lower-bound persistence for [`OrdStore`] (U-74 L9b).
//!
//! [CANTON-NOTE: SEMANTICS] Ported directly from Canton 3.7.2:
//! - `DbOutputMetadataStore.scala:101-299, 475-526` (`insertBlockIfMissing`, `getEpoch`, `getLatestBlockAtOrBefore`,
//!   `getFirstBlockInEpoch`, `getLastBlockInEpoch`, `getLeaderSelectionPolicyState`, `saveOnboardedNodeLowerBound`)
//! - `DbEpochStore.scala` (`loadEpochInfo`)

use std::collections::BTreeSet;
use std::sync::mpsc;

use canton_bft_orderer::snapshot::RawPolicyState;
use postgres::Client;

use super::{
    ensure_epoch_partitions, send_sync_reply, Cmd, OrdEpoch, OrdOutputBlock, OrdStore, PgTarget,
};

/// Output metadata record for an epoch (`OutputMetadataStore.OutputEpochMetadata`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrdOutputEpoch {
    pub epoch_number: i64,
    pub could_alter_ordering_topology: bool,
}

pub(super) enum SnapshotCmd {
    LoadEpochInfo {
        epoch: i64,
        reply: mpsc::SyncSender<Result<Option<OrdEpoch>, String>>,
    },
    GetOutputBlockAtOrBefore {
        ts: i64,
        reply: mpsc::SyncSender<Result<Option<OrdOutputBlock>, String>>,
    },
    GetFirstOutputBlockInEpoch {
        epoch: i64,
        reply: mpsc::SyncSender<Result<Option<OrdOutputBlock>, String>>,
    },
    GetLastOutputBlockInEpoch {
        epoch: i64,
        reply: mpsc::SyncSender<Result<Option<OrdOutputBlock>, String>>,
    },
    GetOutputEpoch {
        epoch: i64,
        reply: mpsc::SyncSender<Result<Option<OrdOutputEpoch>, String>>,
    },
    GetLeaderPolicyForEpoch {
        epoch: i64,
        reply: mpsc::SyncSender<Result<Option<RawPolicyState>, String>>,
    },
    SaveOnboardedLowerBound {
        epoch: i64,
        block: i64,
        reply: mpsc::SyncSender<Result<(), String>>,
    },
    InsertOutputBlockIfMissing {
        epoch: i64,
        block: i64,
        bft_ts: i64,
        reply: mpsc::SyncSender<Result<(), String>>,
    },
    GetLowerBound(mpsc::SyncSender<Result<Option<(i64, i64)>, String>>),
    LatestCompletedEpoch(mpsc::SyncSender<Result<Option<i64>, String>>),
}

impl OrdStore {
    /// Loads epoch metadata from `ord_epochs` for `epoch`.
    pub fn load_epoch_info(&self, epoch: i64) -> Result<Option<OrdEpoch>, String> {
        self.sync_call("load epoch info", |reply| {
            Cmd::Snapshot(SnapshotCmd::LoadEpochInfo { epoch, reply })
        })
    }

    /// Returns the latest output block in `ord_metadata_output_blocks` with `bft_ts <= ts`
    /// (`DbOutputMetadataStore.scala:244-260`).
    pub fn get_output_block_at_or_before(&self, ts: i64) -> Result<Option<OrdOutputBlock>, String> {
        self.sync_call("get output block at or before", |reply| {
            Cmd::Snapshot(SnapshotCmd::GetOutputBlockAtOrBefore { ts, reply })
        })
    }

    /// Returns the first output block recorded for `epoch` (`DbOutputMetadataStore.scala:262-267`).
    pub fn get_first_output_block_in_epoch(
        &self,
        epoch: i64,
    ) -> Result<Option<OrdOutputBlock>, String> {
        self.sync_call("get first output block in epoch", |reply| {
            Cmd::Snapshot(SnapshotCmd::GetFirstOutputBlockInEpoch { epoch, reply })
        })
    }

    /// Returns the last output block recorded for `epoch` (`DbOutputMetadataStore.scala:269-274`).
    pub fn get_last_output_block_in_epoch(
        &self,
        epoch: i64,
    ) -> Result<Option<OrdOutputBlock>, String> {
        self.sync_call("get last output block in epoch", |reply| {
            Cmd::Snapshot(SnapshotCmd::GetLastOutputBlockInEpoch { epoch, reply })
        })
    }

    /// Loads `ord_metadata_output_epochs` metadata for `epoch` (`DbOutputMetadataStore.scala:196-211`).
    pub fn get_output_epoch(&self, epoch: i64) -> Result<Option<OrdOutputEpoch>, String> {
        self.sync_call("get output epoch", |reply| {
            Cmd::Snapshot(SnapshotCmd::GetOutputEpoch { epoch, reply })
        })
    }

    /// Loads and decodes historic `RawPolicyState` from `ord_leader_selection_state` for `epoch`
    /// (`DbOutputMetadataStore.scala:475-494`).
    pub fn get_leader_policy_for_epoch(
        &self,
        epoch: i64,
    ) -> Result<Option<RawPolicyState>, String> {
        self.sync_call("get leader policy for epoch", |reply| {
            Cmd::Snapshot(SnapshotCmd::GetLeaderPolicyForEpoch { epoch, reply })
        })
    }

    /// Persists the onboarding lower bound `(epoch, block)` into `ord_output_lower_bound` idempotently,
    /// failing if a different lower bound already exists (`DbOutputMetadataStore.scala:496-526`).
    pub fn save_onboarded_lower_bound(&self, epoch: i64, block: i64) -> Result<(), String> {
        self.sync_call("save onboarded lower bound", |reply| {
            Cmd::Snapshot(SnapshotCmd::SaveOnboardedLowerBound {
                epoch,
                block,
                reply,
            })
        })
    }

    /// Inserts a boundary/output block `(epoch, block, bft_ts)` if absent
    /// (`DbOutputMetadataStore.scala:101-140`).
    pub fn insert_output_block_if_missing(
        &self,
        epoch: i64,
        block: i64,
        bft_ts: i64,
    ) -> Result<(), String> {
        self.sync_call("insert output block if missing", |reply| {
            Cmd::Snapshot(SnapshotCmd::InsertOutputBlockIfMissing {
                epoch,
                block,
                bft_ts,
                reply,
            })
        })
    }

    /// Reads the persisted `(epoch_number, block_number)` row from `ord_output_lower_bound`, if any.
    pub fn get_lower_bound(&self) -> Result<Option<(i64, i64)>, String> {
        self.sync_call("get lower bound", |reply| {
            Cmd::Snapshot(SnapshotCmd::GetLowerBound(reply))
        })
    }

    /// Returns the highest completed (`NOT in_progress`) epoch number in `ord_epochs`, if any.
    pub fn latest_completed_epoch(&self) -> Result<Option<i64>, String> {
        self.sync_call("latest completed epoch", |reply| {
            Cmd::Snapshot(SnapshotCmd::LatestCompletedEpoch(reply))
        })
    }
}

pub(super) fn handle_snapshot_cmd(
    target: &PgTarget,
    client: &mut Client,
    has_partition_fn: bool,
    ensured_epochs: &mut BTreeSet<i64>,
    cmd: SnapshotCmd,
) -> Result<(), String> {
    match cmd {
        SnapshotCmd::LoadEpochInfo { epoch, reply } => {
            send_sync_reply(target, client, reply, |c| db_load_epoch_info(c, epoch))
        }
        SnapshotCmd::GetOutputBlockAtOrBefore { ts, reply } => {
            send_sync_reply(target, client, reply, |c| {
                db_get_output_block_at_or_before(c, ts)
            })
        }
        SnapshotCmd::GetFirstOutputBlockInEpoch { epoch, reply } => {
            send_sync_reply(target, client, reply, |c| {
                db_get_single_block_in_epoch(c, epoch, true)
            })
        }
        SnapshotCmd::GetLastOutputBlockInEpoch { epoch, reply } => {
            send_sync_reply(target, client, reply, |c| {
                db_get_single_block_in_epoch(c, epoch, false)
            })
        }
        SnapshotCmd::GetOutputEpoch { epoch, reply } => {
            send_sync_reply(target, client, reply, |c| db_get_output_epoch(c, epoch))
        }
        SnapshotCmd::GetLeaderPolicyForEpoch { epoch, reply } => {
            send_sync_reply(target, client, reply, |c| db_get_leader_policy(c, epoch))
        }
        SnapshotCmd::SaveOnboardedLowerBound {
            epoch,
            block,
            reply,
        } => send_sync_reply(target, client, reply, |c| {
            db_save_onboarded_lower_bound(c, epoch, block)
        }),
        SnapshotCmd::InsertOutputBlockIfMissing {
            epoch,
            block,
            bft_ts,
            reply,
        } => {
            ensure_epoch_partitions(client, has_partition_fn, ensured_epochs, epoch)?;
            send_sync_reply(target, client, reply, |c| {
                db_insert_output_block_if_missing(c, epoch, block, bft_ts)
            })
        }
        SnapshotCmd::GetLowerBound(reply) => send_sync_reply(target, client, reply, db_lower_bound),
        SnapshotCmd::LatestCompletedEpoch(reply) => {
            send_sync_reply(target, client, reply, db_latest_completed_epoch)
        }
    }
}

fn map_output_block(row: postgres::Row) -> OrdOutputBlock {
    OrdOutputBlock {
        epoch_number: row.get(0),
        block_number: row.get(1),
        bft_ts: row.get(2),
    }
}

fn db_load_epoch_info(client: &mut Client, epoch: i64) -> Result<Option<OrdEpoch>, String> {
    let row = client
        .query_opt(
            "SELECT epoch_number, start_block_number, epoch_length, topology_ts, in_progress \
             FROM ord_epochs WHERE epoch_number = $1",
            &[&epoch],
        )
        .map_err(|e| e.to_string())?;
    Ok(row.map(|r| OrdEpoch {
        epoch_number: r.get(0),
        start_block_number: r.get(1),
        epoch_length: r.get(2),
        topology_ts: r.get(3),
        in_progress: r.get(4),
    }))
}

fn db_get_output_block_at_or_before(
    client: &mut Client,
    ts: i64,
) -> Result<Option<OrdOutputBlock>, String> {
    let row = client
        .query_opt(
            "SELECT epoch_number, block_number, bft_ts \
             FROM ord_metadata_output_blocks \
             WHERE bft_ts <= $1 \
             ORDER BY bft_ts DESC, block_number DESC LIMIT 1",
            &[&ts],
        )
        .map_err(|e| e.to_string())?;
    Ok(row.map(map_output_block))
}

fn db_get_single_block_in_epoch(
    client: &mut Client,
    epoch: i64,
    ascending: bool,
) -> Result<Option<OrdOutputBlock>, String> {
    let sql = if ascending {
        "SELECT epoch_number, block_number, bft_ts FROM ord_metadata_output_blocks \
         WHERE epoch_number = $1 ORDER BY block_number ASC LIMIT 1"
    } else {
        "SELECT epoch_number, block_number, bft_ts FROM ord_metadata_output_blocks \
         WHERE epoch_number = $1 ORDER BY block_number DESC LIMIT 1"
    };
    let row = client
        .query_opt(sql, &[&epoch])
        .map_err(|e| e.to_string())?;
    Ok(row.map(map_output_block))
}

fn db_get_output_epoch(client: &mut Client, epoch: i64) -> Result<Option<OrdOutputEpoch>, String> {
    let row = client
        .query_opt(
            "SELECT epoch_number, could_alter_ordering_topology \
             FROM ord_metadata_output_epochs WHERE epoch_number = $1",
            &[&epoch],
        )
        .map_err(|e| e.to_string())?;
    Ok(row.map(|r| OrdOutputEpoch {
        epoch_number: r.get(0),
        could_alter_ordering_topology: r.get(1),
    }))
}

fn db_get_leader_policy(client: &mut Client, epoch: i64) -> Result<Option<RawPolicyState>, String> {
    let row = client
        .query_opt(
            "SELECT state FROM ord_leader_selection_state WHERE epoch_number = $1",
            &[&epoch],
        )
        .map_err(|e| e.to_string())?;
    row.map(|r| {
        let bytes: Vec<u8> = r.get(0);
        RawPolicyState::decode(&bytes)
    })
    .transpose()
}

fn db_save_onboarded_lower_bound(
    client: &mut Client,
    epoch: i64,
    block: i64,
) -> Result<(), String> {
    let mut tx = client.transaction().map_err(|e| e.to_string())?;
    let existing = tx
        .query_opt(
            "SELECT epoch_number, block_number FROM ord_output_lower_bound LIMIT 1",
            &[],
        )
        .map_err(|e| e.to_string())?
        .map(|r| (r.get::<_, i64>(0), r.get::<_, i64>(1)));
    match existing {
        Some((e, b)) if e == epoch && b == block => {
            tx.commit().map_err(|e| e.to_string())?;
            Ok(())
        }
        Some((e, b)) => Err(format!(
            "The initial lower bound for this node has already been set to ({e}, {b}), so cannot set it to ({epoch}, {block})"
        )),
        None => {
            tx.execute(
                "INSERT INTO ord_output_lower_bound (single_row_lock, epoch_number, block_number) \
                 VALUES ('X', $1, $2)",
                &[&epoch, &block],
            )
            .map_err(|e| e.to_string())?;
            tx.commit().map_err(|e| e.to_string())?;
            Ok(())
        }
    }
}

fn db_insert_output_block_if_missing(
    client: &mut Client,
    epoch: i64,
    block: i64,
    bft_ts: i64,
) -> Result<(), String> {
    client
        .execute(
            "INSERT INTO ord_metadata_output_blocks (epoch_number, block_number, bft_ts) \
             VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            &[&epoch, &block, &bft_ts],
        )
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub(super) fn db_lower_bound(client: &mut Client) -> Result<Option<(i64, i64)>, String> {
    let row = client
        .query_opt(
            "SELECT epoch_number, block_number FROM ord_output_lower_bound LIMIT 1",
            &[],
        )
        .map_err(|e| e.to_string())?;
    Ok(row.map(|r| (r.get(0), r.get(1))))
}

pub(super) fn db_latest_completed_epoch(client: &mut Client) -> Result<Option<i64>, String> {
    let row = client
        .query_one(
            "SELECT MAX(epoch_number) FROM ord_epochs WHERE NOT in_progress",
            &[],
        )
        .map_err(|e| e.to_string())?;
    Ok(row.get(0))
}
