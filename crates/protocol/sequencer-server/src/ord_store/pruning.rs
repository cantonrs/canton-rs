//! Schema initialization/migration (`V1_1` + `V5_2` indexes & autovacuum), BFT orderer pruning,
//! pruning schedule persistence, and P2P endpoint persistence for [`super::OrdStore`].
//!
//! [CANTON-NOTE: SEMANTICS] Source: `V1_1__initial.sql:833-1010`, `V5_2__dabft_partitioning.sql:32-96`,
//! and `PruningModule.scala:99-208`.

use postgres::Client;

use super::{OrdP2pEndpoint, OrdPruningSchedule, OrdPruningStatus};

/// Canonical PostgreSQL DDL for `ord_*` tables, `PRIMARY KEY (epoch_number, id)` on
/// `ord_availability_batch` (with idempotent migration from legacy `PRIMARY KEY (id)`),
/// Canton pruning/timestamp indexes, and `autovacuum_enabled` table storage parameters.
pub(super) const ENSURE_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS ord_epochs (
    epoch_number bigint NOT NULL PRIMARY KEY,
    start_block_number bigint NOT NULL,
    epoch_length bigint NOT NULL,
    topology_ts bigint NOT NULL,
    in_progress bool NOT NULL
);
CREATE TABLE IF NOT EXISTS ord_availability_batch (
    id varchar COLLATE "C" NOT NULL,
    batch bytea NOT NULL,
    epoch_number bigint NOT NULL,
    PRIMARY KEY (epoch_number, id)
);
DO $$
DECLARE
    pk_name text;
    pk_def text;
BEGIN
    SELECT c.conname, pg_get_constraintdef(c.oid)
    INTO pk_name, pk_def
    FROM pg_constraint c
    JOIN pg_class t ON t.oid = c.conrelid
    JOIN pg_namespace n ON n.oid = t.relnamespace
    WHERE t.relname = 'ord_availability_batch'
      AND n.nspname = current_schema()
      AND c.contype = 'p';
    IF pk_name IS NOT NULL AND pk_def = 'PRIMARY KEY (id)' THEN
        EXECUTE format('ALTER TABLE ord_availability_batch DROP CONSTRAINT %I', pk_name);
        ALTER TABLE ord_availability_batch ADD PRIMARY KEY (epoch_number, id);
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_ord_availability_batch_prune
    ON ord_availability_batch(epoch_number);
CREATE TABLE IF NOT EXISTS ord_pbft_messages_in_progress (
    block_number bigint NOT NULL,
    epoch_number bigint NOT NULL,
    view_number bigint NOT NULL,
    message bytea NOT NULL,
    discriminator smallint NOT NULL,
    from_sequencer_id varchar COLLATE "C" NOT NULL,
    PRIMARY KEY (block_number, view_number, from_sequencer_id, discriminator)
);
CREATE INDEX IF NOT EXISTS idx_ord_pbft_messages_in_progress_prune
    ON ord_pbft_messages_in_progress(epoch_number);
CREATE TABLE IF NOT EXISTS ord_pbft_messages_completed (
    block_number bigint NOT NULL,
    epoch_number bigint NOT NULL,
    message bytea NOT NULL,
    discriminator smallint NOT NULL,
    from_sequencer_id varchar COLLATE "C" NOT NULL,
    PRIMARY KEY (block_number, epoch_number, from_sequencer_id, discriminator)
);
CREATE INDEX IF NOT EXISTS idx_ord_pbft_messages_completed_prune
    ON ord_pbft_messages_completed(epoch_number);
CREATE TABLE IF NOT EXISTS ord_metadata_output_blocks (
    epoch_number bigint NOT NULL,
    block_number bigint NOT NULL PRIMARY KEY,
    bft_ts bigint NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ord_metadata_output_blocks_prune
    ON ord_metadata_output_blocks(epoch_number);
CREATE INDEX IF NOT EXISTS idx_ord_metadata_output_blocks_bft_ts
    ON ord_metadata_output_blocks(bft_ts);
CREATE INDEX IF NOT EXISTS idx_ord_metadata_output_blocks_block_number
    ON ord_metadata_output_blocks(block_number);
CREATE TABLE IF NOT EXISTS ord_metadata_output_epochs (
    epoch_number bigint NOT NULL PRIMARY KEY,
    could_alter_ordering_topology bool NOT NULL
);
CREATE TABLE IF NOT EXISTS ord_leader_selection_state (
    epoch_number bigint NOT NULL PRIMARY KEY,
    state bytea NOT NULL
);
CREATE TABLE IF NOT EXISTS ord_output_lower_bound (
    single_row_lock char(1) NOT NULL DEFAULT 'X' PRIMARY KEY CHECK (single_row_lock = 'X'),
    epoch_number bigint NOT NULL,
    block_number bigint NOT NULL
);
CREATE TABLE IF NOT EXISTS ord_pruning_schedules (
    lock char(1) NOT NULL DEFAULT 'X' PRIMARY KEY CHECK (lock = 'X'),
    cron varchar COLLATE "C" NOT NULL,
    max_duration bigint NOT NULL,
    retention bigint NOT NULL,
    min_blocks_to_keep integer NOT NULL
);
CREATE TABLE IF NOT EXISTS ord_p2p_endpoints (
    address varchar COLLATE "C" NOT NULL,
    port integer NOT NULL,
    transport_security bool NOT NULL,
    custom_server_trust_certificates bytea NULL,
    client_certificate_chain bytea NULL,
    client_private_key_file varchar COLLATE "C" NULL,
    PRIMARY KEY (address, port, transport_security)
);
ALTER TABLE ord_p2p_endpoints
    ADD COLUMN IF NOT EXISTS node_id varchar COLLATE "C" DEFAULT NULL;
CREATE TABLE IF NOT EXISTS ord_partition_size_history (
    epoch_number bigint NOT NULL PRIMARY KEY,
    partition_number bigint NOT NULL,
    partition_size integer NOT NULL
);
INSERT INTO ord_partition_size_history (epoch_number, partition_number, partition_size)
VALUES (0, 0, 10)
ON CONFLICT (epoch_number) DO NOTHING;
DO $$
DECLARE
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'ord_epochs',
        'ord_availability_batch',
        'ord_pbft_messages_completed',
        'ord_metadata_output_blocks',
        'ord_metadata_output_epochs'
    ]
    LOOP
        IF EXISTS (
            SELECT 1
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = current_schema()
              AND c.relname = tbl
              AND c.relkind = 'r'
        ) THEN
            EXECUTE format(
                'ALTER TABLE %I SET (
                    autovacuum_enabled = true,
                    autovacuum_vacuum_scale_factor = 0.0,
                    autovacuum_vacuum_threshold = 10000,
                    autovacuum_vacuum_cost_limit = 2000,
                    autovacuum_vacuum_cost_delay = 5,
                    autovacuum_vacuum_insert_scale_factor = 0.0,
                    autovacuum_vacuum_insert_threshold = 100000
                )',
                tbl
            );
        END IF;
    END LOOP;
END $$;
"#;

pub(super) fn ensure_schema(client: &mut Client) -> Result<(), String> {
    client
        .batch_execute(ENSURE_SCHEMA_SQL)
        .map_err(|e| format!("failed to ensure ord_* tables: {e}"))
}

pub(super) fn read_pruning_status(client: &mut Client) -> Result<OrdPruningStatus, String> {
    let mut status = OrdPruningStatus::default();
    if let Some(r) = client
        .query_opt(
            "SELECT epoch_number, block_number, bft_ts FROM ord_metadata_output_blocks \
             ORDER BY block_number DESC LIMIT 1",
            &[],
        )
        .map_err(|e| e.to_string())?
    {
        status.latest_block_epoch = r.get(0);
        status.latest_block = r.get(1);
        status.latest_block_ts_micros = Some(r.get(2));
    }
    if let Some(r) = client
        .query_opt(
            "SELECT epoch_number, block_number FROM ord_output_lower_bound LIMIT 1",
            &[],
        )
        .map_err(|e| e.to_string())?
    {
        status.lower_bound_epoch = r.get(0);
        status.lower_bound_block = r.get(1);
    }
    Ok(status)
}

/// The epoch below which stored availability batches go when the orderer is pruned at `prune_epoch` (`PruningModule.scala:186`):
/// `prune_epoch - BatchValidityDurationEpochs + 1`.
///
/// [CANTON-NOTE: SEMANTICS] A batch stays valid for a proposal while its epoch is above `epoch - 500` (`batch_still_valid`), so the batches of the last
/// 499 epochs before the prune point must stay. U-74 S3: this used `prune_epoch - 1`, deleting batches that blocks could still name.
pub(super) fn availability_prune_bound(prune_epoch: i64) -> i64 {
    prune_epoch
        .saturating_sub(canton_bft_orderer::node::BATCH_VALIDITY_EPOCHS)
        .saturating_add(1)
}

pub(super) fn perform_prune(
    client: &mut Client,
    retention_micros: i64,
    min_blocks_to_keep: i32,
) -> Result<String, String> {
    let Some(latest) = client
        .query_opt(
            "SELECT epoch_number, block_number, bft_ts FROM ord_metadata_output_blocks \
             ORDER BY block_number DESC LIMIT 1",
            &[],
        )
        .map_err(|e| e.to_string())?
    else {
        return Ok("No latest block information available to start pruning".into());
    };
    let latest_epoch: i64 = latest.get(0);
    let latest_block: i64 = latest.get(1);
    let latest_ts: i64 = latest.get(2);
    let cutoff_ts = latest_ts.saturating_sub(retention_micros);
    let min_keep_block = latest_block - i64::from(min_blocks_to_keep.max(0));

    let block1 = client
        .query_opt(
            "SELECT epoch_number, block_number FROM ord_metadata_output_blocks \
             WHERE bft_ts <= $1 ORDER BY block_number DESC LIMIT 1",
            &[&cutoff_ts],
        )
        .map_err(|e| e.to_string())?
        .map(|r| (r.get::<_, i64>(0), r.get::<_, i64>(1)));

    let block2 = if min_keep_block >= 0 {
        client
            .query_opt(
                "SELECT epoch_number, block_number FROM ord_metadata_output_blocks \
                 WHERE block_number = $1",
                &[&min_keep_block],
            )
            .map_err(|e| e.to_string())?
            .map(|r| (r.get::<_, i64>(0), r.get::<_, i64>(1)))
    } else {
        None
    };

    let prune_epoch = match (block1, block2) {
        (Some((ep1, _)), Some((ep2, _))) => ep1.min(ep2).min(latest_epoch),
        (Some(_), None) => {
            return Ok(format!(
                "Pruning can't be performed because there are not enough blocks to keep the minimum amount of blocks {min_blocks_to_keep}"
            ));
        }
        (None, Some(_)) => {
            return Ok(
                "Pruning can't be performed because there are no blocks to be pruned outside the retention period"
                    .into(),
            );
        }
        (None, None) => {
            return Ok(format!(
                "No pruning point found from latest block {latest_block}"
            ));
        }
    };

    let existing_lower = client
        .query_opt(
            "SELECT epoch_number FROM ord_output_lower_bound LIMIT 1",
            &[],
        )
        .map_err(|e| e.to_string())?
        .map(|r| r.get::<_, i64>(0));

    if let Some(prev) = existing_lower {
        if prune_epoch < prev {
            return Err(format!(
                "Failed to save new pruning lower bound: requested epoch {prune_epoch} < existing {prev}"
            ));
        }
    }

    let lower_block: i64 = client
        .query_one(
            "SELECT COALESCE(MIN(block_number), 0) FROM ord_metadata_output_blocks WHERE epoch_number >= $1",
            &[&prune_epoch],
        )
        .map_err(|e| e.to_string())?
        .get(0);

    let batch_cutoff = availability_prune_bound(prune_epoch);
    let mut tx = client.transaction().map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO ord_output_lower_bound (single_row_lock, epoch_number, block_number) \
         VALUES ('X', $1, $2) \
         ON CONFLICT (single_row_lock) DO UPDATE \
         SET epoch_number = EXCLUDED.epoch_number, block_number = EXCLUDED.block_number",
        &[&prune_epoch, &lower_block],
    )
    .map_err(|e| e.to_string())?;

    let pruned_blocks = tx
        .execute(
            "DELETE FROM ord_metadata_output_blocks WHERE epoch_number < $1",
            &[&prune_epoch],
        )
        .map_err(|e| e.to_string())?;
    let pruned_out_epochs = tx
        .execute(
            "DELETE FROM ord_metadata_output_epochs WHERE epoch_number < $1",
            &[&prune_epoch],
        )
        .map_err(|e| e.to_string())?;
    let pruned_epochs = tx
        .execute(
            "DELETE FROM ord_epochs WHERE epoch_number < $1",
            &[&prune_epoch],
        )
        .map_err(|e| e.to_string())?;
    let pruned_pbft = tx
        .execute(
            "DELETE FROM ord_pbft_messages_completed WHERE epoch_number < $1",
            &[&prune_epoch],
        )
        .map_err(|e| e.to_string())?;
    tx.execute(
        "DELETE FROM ord_pbft_messages_in_progress WHERE epoch_number < $1",
        &[&prune_epoch],
    )
    .map_err(|e| e.to_string())?;
    let pruned_batches = tx
        .execute(
            "DELETE FROM ord_availability_batch WHERE epoch_number < $1",
            &[&batch_cutoff],
        )
        .map_err(|e| e.to_string())?;
    tx.execute(
        "DELETE FROM ord_leader_selection_state WHERE epoch_number < $1",
        &[&batch_cutoff],
    )
    .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;

    Ok(format!(
        "Pruning at epoch {prune_epoch} complete. EpochStore: pruned {pruned_epochs} epochs, {pruned_pbft} pbft messages. OutputStore: pruned {pruned_out_epochs} epochs and {pruned_blocks} blocks. AvailabilityStore: pruned {pruned_batches} batches."
    ))
}

pub(super) fn db_set_bft_schedule(
    client: &mut Client,
    s: &OrdPruningSchedule,
) -> Result<(), String> {
    client
        .execute(
            "INSERT INTO ord_pruning_schedules (lock, cron, max_duration, retention, min_blocks_to_keep) \
             VALUES ('X', $1, $2, $3, $4) \
             ON CONFLICT (lock) DO UPDATE SET \
             cron = EXCLUDED.cron, \
             max_duration = EXCLUDED.max_duration, \
             retention = EXCLUDED.retention, \
             min_blocks_to_keep = EXCLUDED.min_blocks_to_keep",
            &[
                &s.cron,
                &s.max_duration_secs,
                &s.retention_secs,
                &s.min_blocks_to_keep,
            ],
        )
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub(super) fn db_get_bft_schedule(
    client: &mut Client,
) -> Result<Option<OrdPruningSchedule>, String> {
    let row = client
        .query_opt(
            "SELECT cron, max_duration, retention, min_blocks_to_keep FROM ord_pruning_schedules WHERE lock = 'X'",
            &[],
        )
        .map_err(|e| e.to_string())?;
    Ok(row.map(|r| OrdPruningSchedule {
        cron: r.get(0),
        max_duration_secs: r.get(1),
        retention_secs: r.get(2),
        min_blocks_to_keep: r.get(3),
    }))
}

pub(super) fn db_clear_schedule(client: &mut Client) -> Result<(), String> {
    client
        .execute("DELETE FROM ord_pruning_schedules WHERE lock = 'X'", &[])
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub(super) fn db_update_cron(client: &mut Client, cron: &str) -> Result<(), String> {
    let updated = client
        .execute(
            "UPDATE ord_pruning_schedules SET cron = $1 WHERE lock = 'X'",
            &[&cron],
        )
        .map_err(|e| e.to_string())?;
    if updated == 0 {
        return Err("No pruning schedule configured".into());
    }
    Ok(())
}

pub(super) fn db_update_schedule_i64(
    client: &mut Client,
    col: &str,
    secs: i64,
) -> Result<(), String> {
    let sql = match col {
        "max_duration" => "UPDATE ord_pruning_schedules SET max_duration = $1 WHERE lock = 'X'",
        "retention" => "UPDATE ord_pruning_schedules SET retention = $1 WHERE lock = 'X'",
        _ => return Err(format!("unknown schedule column: {col}")),
    };
    let updated = client.execute(sql, &[&secs]).map_err(|e| e.to_string())?;
    if updated == 0 {
        return Err("No pruning schedule configured".into());
    }
    Ok(())
}

pub(super) fn db_update_min_blocks(
    client: &mut Client,
    min_blocks_to_keep: i32,
) -> Result<(), String> {
    let updated = client
        .execute(
            "UPDATE ord_pruning_schedules SET min_blocks_to_keep = $1 WHERE lock = 'X'",
            &[&min_blocks_to_keep],
        )
        .map_err(|e| e.to_string())?;
    if updated == 0 {
        return Err("No pruning schedule configured".into());
    }
    Ok(())
}

pub(super) fn db_add_endpoint(client: &mut Client, ep: &OrdP2pEndpoint) -> Result<bool, String> {
    let rows = client
        .execute(
            "INSERT INTO ord_p2p_endpoints \
             (address, port, transport_security, custom_server_trust_certificates, client_certificate_chain, client_private_key_file, node_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (address, port, transport_security) DO NOTHING",
            &[
                &ep.address,
                &ep.port,
                &ep.transport_security,
                &ep.custom_server_trust_certificates,
                &ep.client_certificate_chain,
                &ep.client_private_key_file,
                &ep.node_id,
            ],
        )
        .map_err(|e| e.to_string())?;
    Ok(rows > 0)
}

pub(super) fn db_remove_endpoint(
    client: &mut Client,
    address: &str,
    port: i32,
    transport_security: bool,
) -> Result<bool, String> {
    let rows = client
        .execute(
            "DELETE FROM ord_p2p_endpoints WHERE address = $1 AND port = $2 AND transport_security = $3",
            &[&address, &port, &transport_security],
        )
        .map_err(|e| e.to_string())?;
    Ok(rows > 0)
}

pub(super) fn db_clear_endpoints(client: &mut Client) -> Result<(), String> {
    client
        .execute("DELETE FROM ord_p2p_endpoints", &[])
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub(super) fn db_set_endpoint_node_id(
    client: &mut Client,
    address: &str,
    port: i32,
    transport_security: bool,
    node_id: Option<&str>,
) -> Result<(), String> {
    client
        .execute(
            "UPDATE ord_p2p_endpoints SET node_id = $4 \
             WHERE address = $1 AND port = $2 AND transport_security = $3",
            &[&address, &port, &transport_security, &node_id],
        )
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub(super) fn db_list_endpoints(client: &mut Client) -> Result<Vec<OrdP2pEndpoint>, String> {
    let mut out = Vec::new();
    for r in client
        .query(
            "SELECT address, port, transport_security, custom_server_trust_certificates, client_certificate_chain, client_private_key_file, node_id \
             FROM ord_p2p_endpoints ORDER BY address ASC, port ASC, transport_security ASC",
            &[],
        )
        .map_err(|e| e.to_string())?
    {
        out.push(OrdP2pEndpoint {
            address: r.get(0),
            port: r.get(1),
            transport_security: r.get(2),
            custom_server_trust_certificates: r.get(3),
            client_certificate_chain: r.get(4),
            client_private_key_file: r.get(5),
            node_id: r.get(6),
        });
    }
    Ok(out)
}
