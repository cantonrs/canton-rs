//! The commit certificates of the epochs a node completed, kept so it can answer a peer's state transfer (`EpochStore.loadCompleteBlocks`, U-71).
//!
//! With a state file (`persist_to`) they are kept in a directory next to it, one file per completed epoch, each written whole to a temporary file
//! and renamed over (so a crash leaves either the old file or the new one) and checked by a SHA-256 of its contents when read. With PostgreSQL
//! (`persist_ord`) they are read from `ord_pbft_messages_completed` instead ([`certificates_from_messages`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use canton_proto::com::digitalasset::canton::synchronizer::sequencing::sequencer::bftordering::v30 as bft;
use prost::Message as _;
use sha2::Digest as _;

/// [CANTON-NOTE: LIMITATION] How many completed epochs a node with a state file keeps for state transfer. The official node keeps them until it is
/// pruned (`EpochStore`, retention in days). At the default empty-block pace (an epoch of 40 blocks every ~6 s, ~100 KB) this is about an hour and
/// ~60 MB: a peer that stayed behind longer gets the older epochs as pruned (an empty answer) and skips them without output (U-52).
pub(super) const DEFAULT_RETAINED_EPOCHS: usize = 600;

const MAGIC: &[u8; 8] = b"CRSEPC01";
const SUFFIX: &str = "certs";

/// What a node has of an epoch a peer asks for.
#[derive(Debug, PartialEq)]
pub(super) enum EpochLookup {
    /// The commit certificates of the epoch's blocks, in block order.
    Found(Vec<bft::CommitCertificate>),
    /// The epoch is older than every epoch kept: it will never be found here (the answer is empty, as the official node's for a pruned epoch).
    Pruned,
    /// Not completed here (yet), or not readable: another peer may have it.
    Unknown,
}

/// The completed epochs kept in a directory, and the certificates of the epochs in progress.
pub(super) struct EpochFiles {
    dir: PathBuf,
    retained: usize,
    /// The certificates of the epochs not completed yet, by epoch and block.
    pending: BTreeMap<i64, BTreeMap<i64, Vec<u8>>>,
    /// Where each epoch this node started began (`EpochStarted`): the length of an epoch is where the next one starts.
    starts: BTreeMap<i64, i64>,
    /// The epochs on disk.
    completed: BTreeSet<i64>,
    /// Exclusive upper bound of explicitly pruned epochs (`epoch < pruned_below` reports `EpochLookup::Pruned`).
    pruned_below: Option<i64>,
}

impl EpochFiles {
    /// Opens (or creates) the directory and lists the epochs in it; temporary files a crash left are removed.
    pub(super) fn open(dir: &Path, retained: usize) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let mut completed = BTreeSet::new();
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.ends_with(".tmp") {
                std::fs::remove_file(&path)?;
                continue;
            }
            if let Some(epoch) = name
                .strip_suffix(&format!(".{SUFFIX}"))
                .and_then(|e| e.parse::<i64>().ok())
            {
                completed.insert(epoch);
            }
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            retained: retained.max(1),
            pending: BTreeMap::new(),
            starts: BTreeMap::new(),
            completed,
            pruned_below: None,
        })
    }

    /// Deletes completed epoch certificate files strictly older than `min_epoch` and records
    /// `pruned_below` so lookups for pruned epochs continue returning `EpochLookup::Pruned`.
    pub(super) fn prune_before(&mut self, min_epoch: i64) -> std::io::Result<usize> {
        self.pruned_below = Some(self.pruned_below.map_or(min_epoch, |p| p.max(min_epoch)));
        let to_remove: Vec<i64> = self.completed.range(..min_epoch).copied().collect();
        let mut pruned = 0usize;
        for epoch in to_remove {
            match std::fs::remove_file(self.path_of(epoch)) {
                Ok(()) => pruned += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            self.completed.remove(&epoch);
        }
        self.pending.retain(|e, _| *e >= min_epoch);
        self.starts.retain(|e, _| *e >= min_epoch);
        Ok(pruned)
    }

    /// The certificate a block of `epoch` was ordered with.
    pub(super) fn record(&mut self, epoch: i64, block: i64, certificate: Vec<u8>) {
        self.pending
            .entry(epoch)
            .or_default()
            .insert(block, certificate);
        // a node only goes forward: what is two epochs behind the newest one in progress will not complete here
        if let Some(&newest) = self.pending.keys().next_back() {
            self.pending.retain(|e, _| *e >= newest.saturating_sub(1));
        }
    }

    /// `epoch` started at `start_block`: every epoch before it is complete. Each one whose blocks are all here is written; one this node joined
    /// part way through (its start or some of its blocks unknown) is not.
    pub(super) fn epoch_started(
        &mut self,
        epoch: i64,
        start_block: i64,
    ) -> std::io::Result<Vec<String>> {
        self.starts.insert(epoch, start_block);
        let mut notes = Vec::new();
        let done: Vec<i64> = self.pending.range(..epoch).map(|(e, _)| *e).collect();
        for e in done {
            let Some(blocks) = self.pending.remove(&e) else {
                continue;
            };
            let expected = self
                .starts
                .get(&e)
                .zip(self.starts.get(&(e + 1)))
                .map(|(from, to)| (*from..*to).collect::<Vec<i64>>());
            match expected {
                Some(range) if range.iter().all(|b| blocks.contains_key(b)) && range.len() == blocks.len() => {
                    self.write(e, blocks.into_values().collect())?;
                }
                _ => notes.push(format!(
                    "epoch {e} is not kept for state transfer: {} of its blocks are here and its bounds are {}",
                    blocks.len(),
                    if self.starts.contains_key(&e) { "known" } else { "not known" }
                )),
            }
        }
        self.starts.retain(|e, _| *e >= epoch.saturating_sub(1));
        Ok(notes)
    }

    /// Keeps a whole epoch this node got by state transfer (its certificates in block order), as one it ordered itself.
    pub(super) fn store_complete(
        &mut self,
        epoch: i64,
        certificates: Vec<Vec<u8>>,
    ) -> std::io::Result<()> {
        if self.completed.contains(&epoch) || certificates.is_empty() {
            return Ok(());
        }
        self.write(epoch, certificates)
    }

    fn path_of(&self, epoch: i64) -> PathBuf {
        self.dir.join(format!("{epoch}.{SUFFIX}"))
    }

    fn write(&mut self, epoch: i64, certificates: Vec<Vec<u8>>) -> std::io::Result<()> {
        let decoded: Vec<bft::CommitCertificate> = certificates
            .iter()
            .filter_map(|c| bft::CommitCertificate::decode(c.as_slice()).ok())
            .collect();
        if decoded.len() != certificates.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("a certificate of epoch {epoch} does not decode"),
            ));
        }
        let payload = bft::RetransmissionResponse {
            commit_certificates: decoded,
        }
        .encode_to_vec();
        let mut bytes = Vec::with_capacity(MAGIC.len() + 32 + payload.len());
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&sha2::Sha256::digest(&payload));
        bytes.extend_from_slice(&payload);
        let path = self.path_of(epoch);
        let tmp = path.with_extension(format!("{SUFFIX}.tmp"));
        {
            use std::io::Write as _;
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_data()?;
        }
        std::fs::rename(&tmp, &path)?;
        self.completed.insert(epoch);
        while self.completed.len() > self.retained {
            let Some(oldest) = self.completed.pop_first() else {
                break;
            };
            match std::fs::remove_file(self.path_of(oldest)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// What this node has of `epoch` (`loadCompleteBlocks(epoch, epoch)`).
    pub(super) fn lookup(&self, epoch: i64) -> Result<EpochLookup, String> {
        if !self.completed.contains(&epoch) {
            if self.pruned_below.is_some_and(|p| epoch < p) {
                return Ok(EpochLookup::Pruned);
            }
            return Ok(match self.completed.first() {
                Some(oldest) if epoch < *oldest => EpochLookup::Pruned,
                _ => EpochLookup::Unknown,
            });
        }
        let path = self.path_of(epoch);
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let (magic, rest) = bytes.split_at_checked(MAGIC.len()).ok_or("too short")?;
        let (digest, payload) = rest.split_at_checked(32).ok_or("too short")?;
        if magic != MAGIC {
            return Err(format!("{}: not an epoch file", path.display()));
        }
        if sha2::Sha256::digest(payload).as_slice() != digest {
            return Err(format!("{}: checksum mismatch", path.display()));
        }
        let response = bft::RetransmissionResponse::decode(payload)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(EpochLookup::Found(response.commit_certificates))
    }
}

/// The commit certificates of the blocks of an epoch from the PBFT messages promoted to `ord_pbft_messages_completed` (`(block, message)`): per block
/// the proposal of the highest view, and the commits of that view naming the hash most of them name. A block without a proposal or commits is left out.
///
/// [CANTON-NOTE: WHY] The table keeps every `PrePrepare` and `Commit` this node saw for an ordered block (not the exact quorum it ordered with), so the
/// certificate is rebuilt: the requester verifies it like a live one (`verify_certificate`) and drops a response with one that does not hold.
pub(super) fn certificates_from_messages(
    messages: Vec<(i64, Vec<u8>)>,
) -> Vec<bft::CommitCertificate> {
    let mut by_block: BTreeMap<i64, Vec<bft::SignedMessage>> = BTreeMap::new();
    for (block, raw) in messages {
        if let Ok(m) = bft::SignedMessage::decode(raw.as_slice()) {
            by_block.entry(block).or_default().push(m);
        }
    }
    let decode = |m: &bft::SignedMessage| {
        canton_bft_orderer::wire::unwrap_versioned(&m.message, 30)
            .ok()
            .and_then(|inner| {
                canton_proto::depth::decode::<bft::ConsensusMessage>(inner.as_slice()).ok()
            })
    };
    let mut out = Vec::new();
    for (_, messages) in by_block {
        let mut proposal: Option<(i64, bft::SignedMessage)> = None;
        let mut commits: BTreeMap<(i64, Vec<u8>), BTreeMap<String, bft::SignedMessage>> =
            BTreeMap::new();
        for m in messages {
            let Some(c) = decode(&m) else {
                continue;
            };
            match c.message {
                Some(bft::consensus_message::Message::PrePrepare(_)) => {
                    if proposal.as_ref().is_none_or(|(v, _)| c.view_number > *v) {
                        proposal = Some((c.view_number, m));
                    }
                }
                Some(bft::consensus_message::Message::Commit(commit)) => {
                    commits
                        .entry((c.view_number, commit.block_hash))
                        .or_default()
                        .insert(m.from.clone(), m);
                }
                _ => {}
            }
        }
        let Some((view, pre_prepare)) = proposal else {
            continue;
        };
        let best = commits
            .into_iter()
            .filter(|((v, _), _)| *v == view)
            .max_by_key(|(_, senders)| senders.len());
        let Some((_, senders)) = best else {
            continue;
        };
        out.push(bft::CommitCertificate {
            pre_prepare: Some(pre_prepare),
            commits: senders.into_values().collect(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "bft-epoch-store-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ))
    }

    fn cert(block: i64) -> Vec<u8> {
        bft::CommitCertificate {
            pre_prepare: Some(bft::SignedMessage {
                message: block.to_le_bytes().to_vec(),
                from: "SEQ::a::1".into(),
                signature: None,
            }),
            commits: Vec::new(),
        }
        .encode_to_vec()
    }

    fn found_blocks(lookup: EpochLookup) -> Vec<i64> {
        match lookup {
            EpochLookup::Found(certs) => certs
                .iter()
                .map(|c| {
                    let bytes = c.pre_prepare.as_ref().expect("pp").message.clone();
                    i64::from_le_bytes(bytes.try_into().expect("8 bytes"))
                })
                .collect(),
            other => panic!("expected Found, got {other:?}"),
        }
    }

    #[test]
    fn a_complete_epoch_is_written_read_back_and_survives_reopen() {
        let dir = temp_dir("roundtrip");
        let mut store = EpochFiles::open(&dir, 10).expect("open");
        store.epoch_started(5, 200).expect("start 5");
        for b in 200..204 {
            store.record(5, b, cert(b));
        }
        assert_eq!(
            store.lookup(5).expect("lookup"),
            EpochLookup::Unknown,
            "not complete yet"
        );
        store.epoch_started(6, 204).expect("start 6");
        assert_eq!(
            found_blocks(store.lookup(5).expect("lookup")),
            vec![200, 201, 202, 203]
        );
        let reopened = EpochFiles::open(&dir, 10).expect("reopen");
        assert_eq!(
            found_blocks(reopened.lookup(5).expect("lookup")),
            vec![200, 201, 202, 203]
        );
        assert_eq!(
            reopened.lookup(4).expect("lookup"),
            EpochLookup::Pruned,
            "older than every kept epoch"
        );
        assert_eq!(
            reopened.lookup(6).expect("lookup"),
            EpochLookup::Unknown,
            "not completed here"
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn an_epoch_joined_part_way_is_not_kept() {
        let dir = temp_dir("partial");
        let mut store = EpochFiles::open(&dir, 10).expect("open");
        // the node came in during epoch 5: it never saw it start
        store.record(5, 202, cert(202));
        store.record(5, 203, cert(203));
        let notes = store.epoch_started(6, 204).expect("start 6");
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert_eq!(store.lookup(5).expect("lookup"), EpochLookup::Unknown);
        // a block missing from an epoch whose bounds are known
        store.record(6, 204, cert(204));
        store.epoch_started(7, 206).expect("start 7");
        assert_eq!(store.lookup(6).expect("lookup"), EpochLookup::Unknown);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn retention_drops_the_oldest_epochs_which_then_read_as_pruned() {
        let dir = temp_dir("retention");
        let mut store = EpochFiles::open(&dir, 3).expect("open");
        for e in 0..6i64 {
            store.epoch_started(e, e * 2).expect("start");
            store.record(e, e * 2, cert(e * 2));
            store.record(e, e * 2 + 1, cert(e * 2 + 1));
        }
        store.epoch_started(6, 12).expect("start 6");
        assert_eq!(store.lookup(2).expect("lookup"), EpochLookup::Pruned);
        assert_eq!(found_blocks(store.lookup(3).expect("lookup")), vec![6, 7]);
        assert_eq!(found_blocks(store.lookup(5).expect("lookup")), vec![10, 11]);
        let files = std::fs::read_dir(&dir).expect("dir").count();
        assert_eq!(files, 3);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    fn consensus(
        block: i64,
        view: i64,
        from: &str,
        body: bft::consensus_message::Message,
    ) -> Vec<u8> {
        let inner = bft::ConsensusMessage {
            block_metadata: Some(bft::BlockMetadata {
                epoch_number: 0,
                block_number: block,
            }),
            view_number: view,
            from: from.into(),
            message: Some(body),
        };
        bft::SignedMessage {
            message: canton_bft_orderer::wire::wrap_versioned(30, &inner.encode_to_vec()),
            from: from.into(),
            signature: None,
        }
        .encode_to_vec()
    }

    fn commit(block: i64, view: i64, from: &str, hash: u8) -> Vec<u8> {
        consensus(
            block,
            view,
            from,
            bft::consensus_message::Message::Commit(bft::Commit {
                block_hash: vec![hash; 32],
                local_timestamp: 0,
            }),
        )
    }

    fn proposal(block: i64, view: i64, from: &str) -> Vec<u8> {
        consensus(
            block,
            view,
            from,
            bft::consensus_message::Message::PrePrepare(bft::PrePrepare::default()),
        )
    }

    /// PostgreSQL keeps every proposal and commit seen for an ordered block: the certificate takes the proposal of the highest view and that view's
    /// commits for the hash most of them name; a block without commits of that view is left out.
    #[test]
    fn certificates_are_rebuilt_from_promoted_messages() {
        let rows = vec![
            (1, proposal(1, 0, "a")),
            (1, commit(1, 0, "b", 9)),
            (1, proposal(1, 1, "b")),
            (1, commit(1, 1, "a", 7)),
            (1, commit(1, 1, "b", 7)),
            (1, commit(1, 1, "c", 7)),
            (1, commit(1, 1, "d", 8)),
            (2, proposal(2, 0, "c")),
            (3, commit(3, 0, "a", 1)),
        ];
        let certs = certificates_from_messages(rows);
        assert_eq!(
            certs.len(),
            1,
            "block 2 has no commits and block 3 no proposal"
        );
        let cert = &certs[0];
        let view_of = |m: &bft::SignedMessage| {
            canton_bft_orderer::wire::unwrap_versioned(&m.message, 30)
                .ok()
                .and_then(|i| bft::ConsensusMessage::decode(i.as_slice()).ok())
                .map(|c| c.view_number)
        };
        assert_eq!(cert.pre_prepare.as_ref().and_then(view_of), Some(1));
        let senders: Vec<&str> = cert.commits.iter().map(|m| m.from.as_str()).collect();
        assert_eq!(senders, vec!["a", "b", "c"]);
    }

    #[test]
    fn a_corrupted_file_is_an_error_not_a_wrong_answer() {
        let dir = temp_dir("corrupt");
        let mut store = EpochFiles::open(&dir, 10).expect("open");
        store.epoch_started(1, 2).expect("start");
        store.record(1, 2, cert(2));
        store.epoch_started(2, 3).expect("start");
        let path = dir.join("1.certs");
        let mut bytes = std::fs::read(&path).expect("read");
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        std::fs::write(&path, bytes).expect("write");
        let err = store.lookup(1).expect_err("checksum");
        assert!(err.contains("checksum"), "{err}");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn prune_before_removes_epoch_files_and_marks_epochs_pruned() {
        let dir = temp_dir("prune-before");
        let mut store = EpochFiles::open(&dir, 10).expect("open");
        for e in 0..4i64 {
            store.epoch_started(e, e).expect("start");
            store.record(e, e, cert(e));
        }
        store.epoch_started(4, 4).expect("start 4");
        let pruned = store.prune_before(2).expect("prune");
        assert_eq!(pruned, 2);
        assert_eq!(store.lookup(0).expect("lookup 0"), EpochLookup::Pruned);
        assert_eq!(store.lookup(1).expect("lookup 1"), EpochLookup::Pruned);
        assert_eq!(found_blocks(store.lookup(2).expect("lookup 2")), vec![2]);
        assert_eq!(store.prune_before(4).expect("prune all"), 2);
        assert_eq!(store.lookup(3).expect("lookup 3"), EpochLookup::Pruned);
        assert_eq!(store.lookup(4).expect("lookup 4"), EpochLookup::Unknown);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
