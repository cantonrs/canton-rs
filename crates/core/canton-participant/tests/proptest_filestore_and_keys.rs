//! Property-based tests for `FileStore` crash durability (U-60, U-67, U-68) and
//! Canton 3.7.2 NUCK contract-key consistency across multi-`package_name` create,
//! archive, lookup, and rollback sequences (U-21, U-65).
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

use canton_participant::contract_id::{lf_contract_key_hash, HashValue};
use canton_participant::state_store::{FileStore, StateStore};
use proptest::prelude::*;
use tempfile::TempDir;

// ---------------------------------------------------------------------------
// Part (a): FileStore write / append / truncate-at-arbitrary-byte / reopen
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum JournalOp {
    Add { id: u8, tag: u16 },
    Remove { id: u8 },
    CompactWrite,
    CrashTruncateAndReopen { cut_percent: u8 },
}

fn journal_op_strategy() -> impl Strategy<Value = JournalOp> {
    prop_oneof![
        4 => (0u8..8, any::<u16>()).prop_map(|(id, tag)| JournalOp::Add { id, tag }),
        3 => (0u8..8).prop_map(|id| JournalOp::Remove { id }),
        1 => Just(JournalOp::CompactWrite),
        2 => (0u8..=100).prop_map(|cut_percent| JournalOp::CrashTruncateAndReopen { cut_percent }),
    ]
}

/// Reference replay of a `+`/`-` journal (matching `contracts.journal` / `unassigned.journal`).
/// Returns `(active_map, archived_ids_seen, good_prefix_byte_len)`.
fn replay_plus_minus_journal(text: &str) -> (BTreeMap<u8, u16>, BTreeSet<u8>, usize) {
    let mut active: BTreeMap<u8, u16> = BTreeMap::new();
    let mut archived_last: BTreeSet<u8> = BTreeSet::new();
    let mut good = 0usize;
    for line in text.split_inclusive('\n') {
        if !line.ends_with('\n') {
            break;
        }
        let trimmed = line.trim_end_matches('\n');
        let parts: Vec<&str> = trimmed.split('\t').collect();
        match parts.as_slice() {
            ["+", id_s, tag_s] => {
                let id: u8 = id_s.parse().unwrap();
                let tag: u16 = tag_s.parse().unwrap();
                active.insert(id, tag);
                archived_last.remove(&id);
            }
            ["-", id_s] => {
                let id: u8 = id_s.parse().unwrap();
                active.remove(&id);
                archived_last.insert(id);
            }
            other => panic!("unexpected journal line in clean replay: {other:?}"),
        }
        good += line.len();
    }
    (active, archived_last, good)
}

/// Truncate `path` to an arbitrary byte offset (clamped to a valid UTF-8 boundary so `FileStore::read`
/// returns `Ok(Some(str))`, as ASCII journals always split on valid UTF-8 boundaries).
fn truncate_file_at_percent(path: &Path, cut_percent: u8) {
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    let target = (bytes.len() * usize::from(cut_percent)) / 100;
    // Clamp down to UTF-8 char boundary.
    let mut cut = target.min(bytes.len());
    while cut > 0 && std::str::from_utf8(&bytes[..cut]).is_err() {
        cut -= 1;
    }
    let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    file.set_len(cut as u64).unwrap();
    file.sync_all().unwrap();
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// U-60 / U-67: Arbitrary sequences of `+`/`-` appends, atomic compactions, arbitrary-byte
    /// crash truncations, and reopens with U-67 tail-truncation MUST NEVER resurrect a `-`
    /// archived entry whose complete line survived the truncation, and subsequent appends MUST
    /// always land on clean newline boundaries.
    #[test]
    fn filestore_arbitrary_write_append_truncate_reopen_never_resurrects_archived(
        ops in prop::collection::vec(journal_op_strategy(), 1..40),
        post_remove_id in 0u8..8,
    ) {
        let dir = TempDir::new().unwrap();
        let key = "contracts.journal";
        let mut store = FileStore::new(dir.path()).unwrap();
        let mut model_active: BTreeMap<u8, u16> = BTreeMap::new();

        for op in ops {
            match op {
                JournalOp::Add { id, tag } => {
                    store.append(key, &format!("+\t{id}\t{tag}")).unwrap();
                    model_active.insert(id, tag);
                }
                JournalOp::Remove { id } => {
                    store.append(key, &format!("-\t{id}")).unwrap();
                    model_active.remove(&id);
                }
                JournalOp::CompactWrite => {
                    let mut compacted = String::new();
                    for (id, tag) in &model_active {
                        compacted.push_str(&format!("+\t{id}\t{tag}\n"));
                    }
                    store.write(key, &compacted).unwrap();
                }
                JournalOp::CrashTruncateAndReopen { cut_percent } => {
                    let file_path = dir.path().join(key);
                    truncate_file_at_percent(&file_path, cut_percent);
                    // Reopen FileStore after simulated crash.
                    store = FileStore::new(dir.path()).unwrap();
                    let raw = store.read(key).unwrap().unwrap_or_default();
                    let (replayed, archived_last, good) = replay_plus_minus_journal(&raw);
                    if good < raw.len() {
                        // U-67: atomic tail truncation before any subsequent append.
                        store.write(key, &raw[..good]).unwrap();
                    }
                    // Update model to the exact committed prefix that survived the crash.
                    model_active = replayed;

                    // Verify none of the surviving `-` archived entries are active.
                    for archived_id in &archived_last {
                        prop_assert!(
                            !model_active.contains_key(archived_id),
                            "archived id {archived_id} resurrected after truncate/reopen"
                        );
                    }

                    // Verify on-disk contents end cleanly on a newline (or are empty).
                    let after_recover = store.read(key).unwrap().unwrap_or_default();
                    prop_assert!(
                        after_recover.is_empty() || after_recover.ends_with('\n'),
                        "recovered journal must end on newline boundary: {after_recover:?}"
                    );
                }
            }
        }

        // Final check: append a `-` removal after all operations, reopen, and verify it takes effect
        // and was never swallowed onto a partial tail.
        store.append(key, &format!("-\t{post_remove_id}")).unwrap();
        model_active.remove(&post_remove_id);

        let reopened = FileStore::new(dir.path()).unwrap();
        let final_raw = reopened.read(key).unwrap().unwrap_or_default();
        let (final_active, _, final_good) = replay_plus_minus_journal(&final_raw);
        prop_assert_eq!(final_good, final_raw.len(), "no trailing incomplete line expected");
        prop_assert_eq!(&final_active, &model_active);
        prop_assert!(!final_active.contains_key(&post_remove_id));
    }

    /// U-60 / U-67: When `FileStore::append_with` fails mid-record after writing partial bytes,
    /// rollback (`set_len(orig_len)` + `sync_data()`) MUST restore the exact pre-append bytes so
    /// subsequent appends never concatenate onto an unterminated fragment.
    #[test]
    fn filestore_append_with_error_rolls_back_partial_bytes(
        initial_lines in prop::collection::vec("[a-z0-9_]{1,24}", 0..12),
        partial_garbage in "[a-zA-Z0-9_\\t]{1,64}",
        followup_line in "[a-z0-9_]{1,24}",
    ) {
        let dir = TempDir::new().unwrap();
        let store = FileStore::new(dir.path()).unwrap();
        let key = "rollback.journal";

        for line in &initial_lines {
            store.append(key, line).unwrap();
        }
        let before = store.read(key).unwrap().unwrap_or_default();

        // Inject a mid-write I/O error after writing partial unterminated bytes.
        let err = store
            .append_with(key, |file| {
                file.write_all(partial_garbage.as_bytes())?;
                Err(std::io::Error::other("injected ENOSPC"))
            })
            .unwrap_err();
        prop_assert!(err.contains("injected ENOSPC"), "unexpected error: {err}");

        // File content must be restored byte-for-byte to `before`.
        let after_err = store.read(key).unwrap().unwrap_or_default();
        prop_assert_eq!(&after_err, &before);

        // Subsequent append must land on a clean newline boundary and survive reopen.
        store.append(key, &followup_line).unwrap();
        let reopened = FileStore::new(dir.path()).unwrap();
        let final_text = reopened.read(key).unwrap().unwrap();
        let expected = format!("{before}{followup_line}\n");
        prop_assert_eq!(final_text, expected);
    }

    /// U-60 / U-67: Failed `write_atomic_with` MUST leave the previous live file untouched and
    /// clean up its sibling `.tmp` file; a subsequent successful `write_atomic_with` MUST atomically
    /// replace the live file.
    #[test]
    fn filestore_write_atomic_with_preserves_old_on_failure_and_replaces_on_success(
        old_content in "[a-z0-9\\n]{0,128}",
        failed_prefix in "[a-z0-9]{1,64}",
        new_content in "[a-z0-9\\n]{0,128}",
    ) {
        let dir = TempDir::new().unwrap();
        let store = FileStore::new(dir.path()).unwrap();
        let key = "atomic.journal";

        store.write(key, &old_content).unwrap();

        let err = store
            .write_atomic_with(key, |file| {
                file.write_all(failed_prefix.as_bytes())?;
                Err(std::io::Error::other("injected write failure"))
            })
            .unwrap_err();
        prop_assert!(err.contains("injected write failure"));

        // Original content intact.
        let got_old = store.read(key).unwrap();
        prop_assert_eq!(got_old.as_deref(), Some(old_content.as_str()));

        // No lingering `.tmp` files left behind.
        let tmp_count = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        prop_assert_eq!(tmp_count, 0, "stale .tmp file lingered after failed write_atomic_with");

        // Recovery via successful atomic write replaces content cleanly.
        store
            .write_atomic_with(key, |file| {
                file.write_all(new_content.as_bytes())?;
                file.sync_all()
            })
            .unwrap();
        let reopened = FileStore::new(dir.path()).unwrap();
        let got_new = reopened.read(key).unwrap();
        prop_assert_eq!(got_new.as_deref(), Some(new_content.as_str()));
    }

    /// U-60: `create_new` is strictly write-once across arbitrary retries and reopens.
    #[test]
    fn filestore_create_new_is_strictly_write_once(
        first in "[a-z0-9\\n]{1,64}",
        retries in prop::collection::vec("[a-z0-9\\n]{1,64}", 1..8),
    ) {
        let dir = TempDir::new().unwrap();
        let store = FileStore::new(dir.path()).unwrap();
        let key = "identity.key";

        prop_assert!(store.create_new(key, &first).unwrap());
        for attempt in retries {
            let reopened = FileStore::new(dir.path()).unwrap();
            prop_assert!(!reopened.create_new(key, &attempt).unwrap());
            let got = reopened.read(key).unwrap();
            prop_assert_eq!(got.as_deref(), Some(first.as_str()));
        }
    }
}

#[cfg(unix)]
#[test]
fn filestore_refuses_atomic_write_over_symlink_destination() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let victim = dir.path().join("victim.txt");
    std::fs::write(&victim, "original-victim").unwrap();
    let link = dir.path().join("contracts.journal");
    symlink(&victim, &link).unwrap();

    let store = FileStore::new(dir.path()).unwrap();
    let err = store.write("contracts.journal", "overwritten").unwrap_err();
    assert!(
        err.contains("symlink"),
        "expected symlink refusal, got: {err}"
    );
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "original-victim");
}

// ---------------------------------------------------------------------------
// Part (a2): Real `Ledger::open_in` (`ledger.journal`) crash-truncation tests
// ---------------------------------------------------------------------------

#[cfg(feature = "sequencer-grpc")]
mod ledger_journal_proptests {
    use super::*;
    use canton_participant::view_acs::{Effects, Ledger};

    #[derive(Debug, Clone)]
    enum LedgerOp {
        Import(u8),
        ConsumeAndResolve { id: u8, approve: bool },
        MarkAnswered(u16),
        TruncateAndReopen(u8),
    }

    fn ledger_op_strategy() -> impl Strategy<Value = LedgerOp> {
        prop_oneof![
            3 => (0u8..6).prop_map(LedgerOp::Import),
            3 => (0u8..6, any::<bool>()).prop_map(|(id, approve)| LedgerOp::ConsumeAndResolve { id, approve }),
            2 => (1u16..50).prop_map(LedgerOp::MarkAnswered),
            2 => (0u8..=100).prop_map(LedgerOp::TruncateAndReopen),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        /// U-60 / U-67: `Ledger::open_in` over `FileStore` atomically cuts incomplete trailing
        /// records after arbitrary-byte truncation, never resurrects a contract whose approved
        /// archival (`R\t<req>\t1`) survived the cut, and supports clean appends afterwards.
        #[test]
        fn ledger_open_in_arbitrary_truncate_never_resurrects_archived_contracts(
            ops in prop::collection::vec(ledger_op_strategy(), 1..30),
        ) {
            let dir = TempDir::new().unwrap();
            let key = "ledger.journal";
            let mut store = FileStore::new(dir.path()).unwrap();
            let mut ledger = Ledger::open_in(std::sync::Arc::clone(&store) as _, key).unwrap();
            let mut next_req: i64 = 100;

            for op in ops {
                match op {
                    LedgerOp::Import(id) => {
                        let cid = format!("00{:064x}", id);
                        if !ledger.is_active(&cid) && ledger.archived_by(&cid).is_none() {
                            let _ = ledger.import(&cid, "M:T");
                        }
                    }
                    LedgerOp::ConsumeAndResolve { id, approve } => {
                        let cid = format!("00{:064x}", id);
                        if ledger.is_active(&cid) {
                            let req = next_req;
                            next_req += 1;
                            let effects = Effects {
                                consumes: vec![cid],
                                creates: Vec::new(),
                                instances: Vec::new(),
                                remote_events: Vec::new(),
                            };
                            if ledger.begin(req, effects).is_ok() {
                                let _ = ledger.resolve(req, approve);
                            }
                        }
                    }
                    LedgerOp::MarkAnswered(req) => {
                        let _ = ledger.mark_answered(i64::from(req));
                    }
                    LedgerOp::TruncateAndReopen(cut_percent) => {
                        let file_path = dir.path().join(key);
                        truncate_file_at_percent(&file_path, cut_percent);
                        store = FileStore::new(dir.path()).unwrap();
                        ledger = Ledger::open_in(std::sync::Arc::clone(&store) as _, key).unwrap();

                        // After open_in, any incomplete tail must have been cut off.
                        let text = store.read(key).unwrap().unwrap_or_default();
                        prop_assert!(
                            text.is_empty() || text.ends_with('\n'),
                            "Ledger::open_in must truncate trailing incomplete line: {text:?}"
                        );

                        // Invariant: no contract with `archived_by(cid).is_some()` may be active.
                        for id in 0u8..6 {
                            let cid = format!("00{:064x}", id);
                            if ledger.archived_by(&cid).is_some() {
                                prop_assert!(
                                    !ledger.is_active(&cid),
                                    "archived contract {cid} resurrected after truncate+reopen"
                                );
                            }
                        }
                    }
                }
            }

            // Final round-trip: a clean reopen must match active/archived sets identically.
            let active_before = ledger.active_ids();
            let archived_before: Vec<(String, Option<i64>)> = (0u8..6)
                .map(|id| {
                    let cid = format!("00{:064x}", id);
                    let arch = ledger.archived_by(&cid);
                    (cid, arch)
                })
                .collect();
            let reopened = Ledger::open_in(store as _, key).unwrap();
            prop_assert_eq!(reopened.active_ids(), active_before);
            for (cid, arch) in archived_before {
                prop_assert_eq!(reopened.archived_by(&cid), arch);
            }
        }

        /// U-67 / U-68: A `\n`-terminated corrupt line anywhere in `ledger.journal` MUST fail
        /// closed on `Ledger::open_in` rather than being silently skipped.
        #[test]
        fn ledger_open_in_fails_closed_on_newline_terminated_corrupt_line(
            corrupt_tag in "[a-z]{2,8}",
            corrupt_body in "[a-z0-9_]{1,16}",
        ) {
            let dir = TempDir::new().unwrap();
            let key = "ledger.journal";
            let store = FileStore::new(dir.path()).unwrap();
            let valid_cid = format!("00{:064x}", 1u8);
            store
                .write(
                    key,
                    &format!("I\t{valid_cid}\tM:T\n{corrupt_tag}\t{corrupt_body}\nP\t{valid_cid}\n"),
                )
                .unwrap();

            let err = Ledger::open_in(store as _, key)
                .expect_err("newline-terminated corrupt line must fail closed");
            prop_assert!(
                err.contains("not understood") || err.contains("request id"),
                "unexpected error: {err}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Part (b): NUCK KeyStateMachine & multi-`package_name` consistency (U-21, U-65)
// ---------------------------------------------------------------------------

/// Mirror of Canton 3.7.2 `ContractStateMachine` (`view_decision/consistency.rs::KeyStateMachine`),
/// keyed by `(package_name, key_hash)` so we can exhaustively property-test multi-`package_name`,
/// create / archive / fetch / query / rollback consistency invariants.
#[derive(Debug, Default, Clone)]
struct KeyInputStateModel {
    queried_by_key: Vec<String>,
    only_queried_by_id: BTreeSet<String>,
    finished: bool,
}

#[derive(Debug, Default, Clone)]
struct NuckKeyStateMachine {
    local_contracts: BTreeSet<String>,
    input_contracts: BTreeSet<String>,
    consumed: BTreeSet<String>,
    /// Locally created contracts per key hash, newest first (`cid +: local_keys[key]`).
    local_keys: BTreeMap<[u8; 32], Vec<String>>,
    key_inputs: BTreeMap<[u8; 32], KeyInputStateModel>,
}

impl NuckKeyStateMachine {
    fn known(&self, cid: &str) -> bool {
        self.local_contracts.contains(cid) || self.input_contracts.contains(cid)
    }

    fn visit_create(&mut self, cid: &str, key: [u8; 32]) -> Result<(), String> {
        if self.known(cid) {
            return Err(format!("DuplicateContractId: {cid}"));
        }
        self.local_contracts.insert(cid.to_string());
        self.local_keys
            .entry(key)
            .or_default()
            .insert(0, cid.to_string());
        Ok(())
    }

    fn visit_fetch_by_id(&mut self, cid: &str, key: [u8; 32]) -> Result<(), String> {
        if self.known(cid) {
            if self.consumed.contains(cid) {
                return Err(format!("AlreadyConsumed: {cid}"));
            }
            return Ok(());
        }
        let ki = self.key_inputs.entry(key).or_default();
        if ki.finished {
            return Err(format!(
                "InconsistentContractKey: exhausted before by-id {cid}"
            ));
        }
        self.input_contracts.insert(cid.to_string());
        ki.only_queried_by_id.insert(cid.to_string());
        Ok(())
    }

    fn visit_query_by_key(
        &mut self,
        key: [u8; 32],
        result: &[String],
        exhaustive: bool,
    ) -> Result<(), String> {
        if result.is_empty() && !exhaustive {
            return Err("InconsistentContractKey: non-exhaustive empty query".into());
        }
        let n = if exhaustive {
            result.len() + 1
        } else {
            result.len()
        };
        let mut acc: Vec<String> = Vec::with_capacity(n);
        if let Some(locals) = self.local_keys.get(&key) {
            for cid in locals {
                if !self.consumed.contains(cid) {
                    acc.push(cid.clone());
                    if acc.len() == n {
                        break;
                    }
                }
            }
        }
        if acc.len() < n {
            if let Some(ki) = self.key_inputs.get(&key) {
                for cid in &ki.queried_by_key {
                    if !self.consumed.contains(cid) {
                        acc.push(cid.clone());
                        if acc.len() == n {
                            break;
                        }
                    }
                }
            }
        }
        if acc.len() < n {
            let ki = self.key_inputs.entry(key).or_default();
            if ki.finished {
                if !ki.only_queried_by_id.is_empty() {
                    return Err("InconsistentContractKey: unqueried by-id after finished".into());
                }
            } else {
                let mut candidates: Vec<String> = result
                    .iter()
                    .filter(|cid| !self.local_contracts.contains(*cid))
                    .cloned()
                    .collect();
                if exhaustive {
                    candidates.extend(ki.only_queried_by_id.iter().cloned());
                    ki.finished = true;
                }
                for head in candidates {
                    if acc.len() == n {
                        break;
                    }
                    if self.local_contracts.contains(&head) {
                        return Err(format!("DuplicateContractId: {head}"));
                    }
                    if self.input_contracts.contains(&head)
                        && !ki.only_queried_by_id.contains(&head)
                    {
                        continue;
                    }
                    self.input_contracts.insert(head.clone());
                    ki.queried_by_key.push(head.clone());
                    ki.only_queried_by_id.remove(&head);
                    if !self.consumed.contains(&head) {
                        acc.push(head);
                    }
                }
                if acc.len() < n {
                    if ki.finished {
                        if !ki.only_queried_by_id.is_empty() {
                            return Err("InconsistentContractKey: omitted by-id contracts".into());
                        }
                    } else {
                        return Err("InconsistentContractKey: insufficient candidates".into());
                    }
                }
            }
        }
        let computed_exhaustive = acc.len() < n;
        if acc != result || computed_exhaustive != exhaustive {
            return Err(format!(
                "InconsistentContractKey: expected {acc:?} (exhaustive={computed_exhaustive}), got {result:?} (exhaustive={exhaustive})"
            ));
        }
        Ok(())
    }

    fn visit_exercise(
        &mut self,
        cid: &str,
        key: [u8; 32],
        by_key: bool,
        consuming: bool,
    ) -> Result<(), String> {
        if by_key {
            self.visit_query_by_key(key, &[cid.to_string()], false)?;
        } else {
            self.visit_fetch_by_id(cid, key)?;
        }
        if consuming {
            self.consumed.insert(cid.to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
enum KeyOp {
    Create {
        pkg: u8,
        key_val: i64,
    },
    FetchById {
        pkg: u8,
        key_val: i64,
        pick_idx: usize,
    },
    Archive {
        pkg: u8,
        key_val: i64,
        by_key: bool,
        pick_idx: usize,
    },
    Query {
        pkg: u8,
        key_val: i64,
        limit: usize,
    },
    RollbackReadOnly {
        pkg: u8,
        key_val: i64,
        limit: usize,
    },
}

fn key_op_strategy() -> impl Strategy<Value = KeyOp> {
    prop_oneof![
        3 => (0u8..3, 0i64..4).prop_map(|(pkg, key_val)| KeyOp::Create { pkg, key_val }),
        2 => (0u8..3, 0i64..4, 0usize..4).prop_map(|(pkg, key_val, pick_idx)| KeyOp::FetchById { pkg, key_val, pick_idx }),
        2 => (0u8..3, 0i64..4, any::<bool>(), 0usize..4).prop_map(|(pkg, key_val, by_key, pick_idx)| KeyOp::Archive { pkg, key_val, by_key, pick_idx }),
        3 => (0u8..3, 0i64..4, 1usize..5).prop_map(|(pkg, key_val, limit)| KeyOp::Query { pkg, key_val, limit }),
        2 => (0u8..3, 0i64..4, 1usize..5).prop_map(|(pkg, key_val, limit)| KeyOp::RollbackReadOnly { pkg, key_val, limit }),
    ]
}

fn key_hash_for(pkg_idx: u8, key_val: i64) -> [u8; 32] {
    let pkg_name = match pkg_idx {
        0 => "pkg-alpha",
        1 => "pkg-beta",
        _ => "pkg-gamma",
    };
    lf_contract_key_hash(
        pkg_name,
        &["Keys".to_string()],
        &["Keyed".to_string()],
        &HashValue::Int64(key_val),
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// U-65: `lf_contract_key_hash` is deterministic and strictly separates distinct `package_name`s
    /// even when `Module:Template` and key `HashValue` are identical.
    #[test]
    fn contract_key_hash_isolates_package_names_and_values(
        pkg_a in "[a-z][a-z0-9-]{1,12}",
        pkg_b in "[a-z][a-z0-9-]{1,12}",
        module in "[A-Z][a-zA-Z]{1,8}",
        name in "[A-Z][a-zA-Z]{1,8}",
        v1 in any::<i64>(),
        v2 in any::<i64>(),
    ) {
        let mod_slice = std::slice::from_ref(&module);
        let name_slice = std::slice::from_ref(&name);
        let h_a1 = lf_contract_key_hash(&pkg_a, mod_slice, name_slice, &HashValue::Int64(v1));
        let h_a1_again = lf_contract_key_hash(&pkg_a, mod_slice, name_slice, &HashValue::Int64(v1));
        prop_assert_eq!(h_a1, h_a1_again, "key hash must be deterministic");

        if pkg_a != pkg_b {
            let h_b1 = lf_contract_key_hash(&pkg_b, mod_slice, name_slice, &HashValue::Int64(v1));
            prop_assert_ne!(h_a1, h_b1, "distinct package_name must produce distinct key hash (U-65)");
        }
        if v1 != v2 {
            let h_a2 = lf_contract_key_hash(&pkg_a, mod_slice, name_slice, &HashValue::Int64(v2));
            prop_assert_ne!(h_a1, h_a2, "distinct key values must produce distinct key hash");
        }
    }

    /// U-21 / U-65: Across arbitrary multi-`package_name` sequences of local creates, external
    /// pre-existing contracts, by-ID and by-key fetches/archives, exhaustive/non-exhaustive queries,
    /// and non-effectful rollback blocks, the NUCK `KeyStateMachine` MUST accept every valid ledger
    /// trace, keep distinct `package_name`s completely isolated, and reject every tampered trace.
    #[test]
    fn nuck_key_state_machine_multi_package_consistency(
        // Pre-existing external contracts per (pkg, key_val): 0..=2 external contracts each.
        ext_counts in prop::collection::vec(0usize..=2, 12),
        ops in prop::collection::vec(key_op_strategy(), 1..40),
    ) {
        // Ground-truth ledger state: newest-first active list per key hash.
        let mut active_by_key: BTreeMap<[u8; 32], Vec<String>> = BTreeMap::new();
        let mut archived_by_key: BTreeMap<[u8; 32], Vec<String>> = BTreeMap::new();
        let mut next_cid = 0usize;

        for (idx, count) in ext_counts.into_iter().enumerate() {
            let pkg = (idx / 4) as u8;
            let key_val = (idx % 4) as i64;
            let kh = key_hash_for(pkg, key_val);
            let entry = active_by_key.entry(kh).or_default();
            for _ in 0..count {
                let cid = format!("ext-{next_cid}");
                next_cid += 1;
                entry.push(cid);
            }
        }

        let mut csm = NuckKeyStateMachine::default();

        for op in ops {
            match op {
                KeyOp::Create { pkg, key_val } => {
                    let kh = key_hash_for(pkg, key_val);
                    let cid = format!("loc-{next_cid}");
                    next_cid += 1;
                    // LIFO: newest local contract goes to front.
                    active_by_key.entry(kh).or_default().insert(0, cid.clone());
                    csm.visit_create(&cid, kh).unwrap();

                    // Negative control: creating the same cid again must fail with DuplicateContractId.
                    let mut fork = csm.clone();
                    let err = fork.visit_create(&cid, kh).unwrap_err();
                    prop_assert!(err.contains("DuplicateContractId"), "{err}");
                }
                KeyOp::FetchById { pkg, key_val, pick_idx } => {
                    let kh = key_hash_for(pkg, key_val);
                    if let Some(list) = active_by_key.get(&kh) {
                        if !list.is_empty() {
                            let cid = list[pick_idx % list.len()].clone();
                            csm.visit_fetch_by_id(&cid, kh).unwrap();
                        }
                    }
                    // Negative control: fetching any already-archived contract must fail.
                    if let Some(arch) = archived_by_key.get(&kh) {
                        if let Some(dead_cid) = arch.first() {
                            let mut fork = csm.clone();
                            let err = fork.visit_fetch_by_id(dead_cid, kh).unwrap_err();
                            prop_assert!(err.contains("AlreadyConsumed"), "{err}");
                        }
                    }
                }
                KeyOp::Archive { pkg, key_val, by_key, pick_idx } => {
                    let kh = key_hash_for(pkg, key_val);
                    if let Some(list) = active_by_key.get_mut(&kh) {
                        if !list.is_empty() {
                            // `by_key: true` always targets the head (most recent active contract).
                            let idx = if by_key { 0 } else { pick_idx % list.len() };
                            let cid = list.remove(idx);
                            csm.visit_exercise(&cid, kh, by_key, true).unwrap();
                            archived_by_key.entry(kh).or_default().push(cid.clone());

                            // Negative control: double-spend / archive-then-query-including-dead must fail.
                            let mut fork = csm.clone();
                            let err = fork
                                .visit_query_by_key(kh, &[cid], false)
                                .unwrap_err();
                            prop_assert!(err.contains("InconsistentContractKey"), "{err}");
                        }
                    }
                }
                KeyOp::Query { pkg, key_val, limit } | KeyOp::RollbackReadOnly { pkg, key_val, limit } => {
                    let kh = key_hash_for(pkg, key_val);
                    let list = active_by_key.entry(kh).or_default();
                    let result: Vec<String> = list.iter().take(limit).cloned().collect();
                    let exhaustive = result.len() < limit;

                    // Valid query (whether top-level or inside a caught rollback block) must succeed.
                    csm.visit_query_by_key(kh, &result, exhaustive).unwrap();

                    // Negative control 1: if exhaustive and non-empty, omitting the last active contract must fail.
                    if exhaustive && !result.is_empty() {
                        let mut fork = csm.clone();
                        let omitted = &result[..result.len() - 1];
                        let err = fork.visit_query_by_key(kh, omitted, true).unwrap_err();
                        prop_assert!(err.contains("InconsistentContractKey"), "{err}");
                    }

                    // Negative control 2: if >= 2 contracts returned, reversing their order must fail.
                    if result.len() >= 2 {
                        let mut fork = csm.clone();
                        let mut reversed = result.clone();
                        reversed.reverse();
                        let err = fork.visit_query_by_key(kh, &reversed, exhaustive).unwrap_err();
                        prop_assert!(err.contains("InconsistentContractKey"), "{err}");
                    }

                    // Negative control 3: after an exhaustive query, fetching a brand-new unknown
                    // external contract by ID under the same key must fail.
                    if exhaustive {
                        let mut fork = csm.clone();
                        let err = fork.visit_fetch_by_id("phantom-ext-cid", kh).unwrap_err();
                        prop_assert!(err.contains("InconsistentContractKey"), "{err}");
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Part (b2): Real `view_conformance::check_resolved_keys` U-21/U-65 proptests
// ---------------------------------------------------------------------------

#[cfg(feature = "sequencer-grpc")]
mod resolved_keys_proptests {
    use super::*;
    use canton_participant::view_conformance::{
        check_resolved_keys, Engine, EngineKey, Nonconformance,
    };
    use canton_proto::com::digitalasset::canton::protocol::v31::view_participant_data::KeyResolutionWithMaintainers;
    use canton_proto::com::digitalasset::canton::protocol::v31::GlobalKey;
    use canton_proto::com::digitalasset::daml::lf::transaction::Versioned;
    use canton_proto::com::digitalasset::daml::lf::value::Identifier;
    use lf_eval::engine::KeyLookup;
    use lf_eval::{Value, World};
    use prost::Message;
    use std::path::PathBuf;
    use std::sync::{Mutex, OnceLock};

    const OWNER: &str = "erin::1220abcd";

    struct SharedFixture {
        engine: Engine,
        package_id: String,
        package_name: String,
    }

    fn fixture() -> &'static Mutex<SharedFixture> {
        static FIXTURE: OnceLock<Mutex<SharedFixture>> = OnceLock::new();
        FIXTURE.get_or_init(|| {
            let dar = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../contracts/fixtures/keyed/target/keyed-vault.dar");
            let world = World::open(&dar).unwrap();
            let package_id = world.main_package_id().to_string();
            let types = lf_eval::typed_json::Types::new(&world);
            let package_name = types.package_name(&package_id).unwrap();
            let engine = Engine::load(&dar).unwrap();
            Mutex::new(SharedFixture {
                engine,
                package_id,
                package_name,
            })
        })
    }

    fn registry_key_value(name: &str) -> Value {
        Value::Record {
            tycon: Some("DA.Types:Tuple2".into()),
            fields: vec![
                ("_1".into(), Value::Party(OWNER.into())),
                ("_2".into(), Value::Text(name.into())),
            ],
        }
    }

    fn registry_key_hash_value(name: &str) -> HashValue {
        HashValue::Record {
            module: vec!["DA".into(), "Types".into()],
            name: vec!["Tuple2".into()],
            fields: vec![
                ("_1".into(), HashValue::Party(OWNER.into())),
                ("_2".into(), HashValue::Text(name.into())),
            ],
        }
    }

    fn make_resolved_entry(
        pkg_id: &str,
        pkg_name: &str,
        key_name: &str,
        maintainers: &[String],
        contract_ids: &[String],
    ) -> KeyResolutionWithMaintainers {
        let id = Identifier {
            package_id: pkg_id.to_string(),
            module_name: vec!["Keyed".to_string()],
            name: vec!["Registry".to_string()],
        };
        let key_val = registry_key_value(key_name);
        let versioned = Versioned {
            version: "2".to_string(),
            payload: key_val.to_lf_value().encode_to_vec(),
        };
        let hash = lf_contract_key_hash(
            pkg_name,
            &["Keyed".to_string()],
            &["Registry".to_string()],
            &registry_key_hash_value(key_name),
        );
        KeyResolutionWithMaintainers {
            key: Some(GlobalKey {
                template_id: id.encode_to_vec(),
                key: versioned.encode_to_vec(),
                hash: hash.to_vec(),
                package_name: pkg_name.to_string(),
            }),
            contract_ids: contract_ids.to_vec(),
            maintainers: maintainers.to_vec(),
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 48,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        /// U-21 / U-65: `check_resolved_keys` accepts well-formed key resolutions and fails closed
        /// on forged `GlobalKey.package_name` (U-21-R3-F1), duplicate entries, wrong maintainers,
        /// and reordered multi-contract resolutions (FO-F3(c)).
        #[test]
        fn check_resolved_keys_accepts_valid_and_rejects_forged_package_name_or_order(
            key_name in "[a-z0-9_-]{1,12}",
            cids in prop::collection::vec("[a-f0-9]{8}", 1..4),
            forged_pkg in "[a-z][a-z0-9-]{2,10}",
        ) {
            let fx = fixture().lock().unwrap();
            // Deduplicate generated cids while preserving order.
            let mut unique_cids = Vec::new();
            for cid in cids {
                if !unique_cids.contains(&cid) {
                    unique_cids.push(cid);
                }
            }
            let maintainers = vec![OWNER.to_string()];
            let key_val = registry_key_value(&key_name);
            let lookup = KeyLookup {
                package_name: fx.package_name.clone(),
                template_id: "Keyed:Registry".to_string(),
                key: key_val.clone(),
                contract_ids: unique_cids.clone(),
                limit: unique_cids.len(),
                missed_in_view: Vec::new(),
            };
            let allowed = vec![EngineKey {
                package_name: fx.package_name.clone(),
                template_id: "Keyed:Registry".to_string(),
                key: key_val,
                maintainers: maintainers.iter().cloned().collect(),
            }];

            // 1. Valid resolution passes.
            let valid = make_resolved_entry(
                &fx.package_id,
                &fx.package_name,
                &key_name,
                &maintainers,
                &unique_cids,
            );
            let lookup_slice = std::slice::from_ref(&lookup);
            prop_assert!(
                check_resolved_keys(&fx.engine, std::slice::from_ref(&valid), lookup_slice, &[], &allowed).is_ok()
            );

            // 2. Forged `GlobalKey.package_name` must be rejected (U-21-R3-F1 / U-65).
            if forged_pkg != fx.package_name {
                let forged = make_resolved_entry(
                    &fx.package_id,
                    &forged_pkg,
                    &key_name,
                    &maintainers,
                    &unique_cids,
                );
                let res = check_resolved_keys(&fx.engine, &[forged], lookup_slice, &[], &allowed);
                prop_assert!(matches!(res, Err(Nonconformance::KeyDiffers(_))), "got {res:?}");
            }

            // 3. Duplicate resolved_keys entry must be rejected.
            let dup = check_resolved_keys(
                &fx.engine,
                &[valid.clone(), valid],
                lookup_slice,
                &[],
                &allowed,
            );
            prop_assert!(matches!(dup, Err(Nonconformance::KeyDiffers(_))), "got {dup:?}");

            // 4. Wrong maintainer set must be rejected.
            let bad_maint = make_resolved_entry(
                &fx.package_id,
                &fx.package_name,
                &key_name,
                &["bob::1220bb".to_string()],
                &unique_cids,
            );
            let res_maint = check_resolved_keys(&fx.engine, &[bad_maint], lookup_slice, &[], &allowed);
            prop_assert!(matches!(res_maint, Err(Nonconformance::KeyDiffers(_))), "got {res_maint:?}");

            // 5. Reversed contract_ids order when len >= 2 must be rejected (FO-F3(c)).
            if unique_cids.len() >= 2 {
                let mut rev = unique_cids;
                rev.reverse();
                let bad_order = make_resolved_entry(
                    &fx.package_id,
                    &fx.package_name,
                    &key_name,
                    &maintainers,
                    &rev,
                );
                let res_order = check_resolved_keys(&fx.engine, &[bad_order], lookup_slice, &[], &allowed);
                prop_assert!(matches!(res_order, Err(Nonconformance::KeyDiffers(_))), "got {res_order:?}");
            }
        }
    }
}
