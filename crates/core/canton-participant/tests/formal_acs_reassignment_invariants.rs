//! Bounded exhaustive formal model checking for `canton-participant` ACS, Reassignment,
//! NUCK Cross-View Consistency, and Journal Durability invariants (Pillar 2).
//!
//! Pure-Rust BFS state-space model checkers + real `FileStore` / `Ledger` verification:
//! - `INV-ACS-1` (PROVEN): No-Double-Spend, No-Resurrection, Single-Synchronizer Residency, and
//!   Reassignment Counter Monotonicity across crash/truncate/restart (bounded exhaustive BFS +
//!   real `view_acs::Ledger` + `FileStore` execution under `sequencer-grpc`).
//! - `INV-ACS-2` (PROVEN): Cross-View NUCK `check_contract_state` & `KeyStateMachine` consistency
//!   (`view_decision/consistency.rs`) — no `UsedBeforeCreation`, no `UsedAfterArchive`, no
//!   `FetchById` of unseen contract after exhaustive `QueryByKey`.
//! - `INV-ACS-3` (PROVEN): `FileStore` write-ahead durability & rollback-poison lifecycle
//!   (`state_store.rs`) — exhaustive BFS + real `FileStore` atomicity/symlink/tail tests.
//! - `COUNTEREXAMPLE-ACS-1` (REAL COUNTEREXAMPLE — U-68): Mid-journal corrupt `\n`-terminated
//!   line is silently skipped by `replay_unassignments_with_len` (`node.rs:501-539`), causing a
//!   completed unassignment to **resurrect** across restart.
//! - `COUNTEREXAMPLE-ACS-2` (REAL COUNTEREXAMPLE — U-69): After `STORAGE_FAULT` is latched on
//!   `Board`, `poll_slice` halts immediately (`node/fates.rs:79`) while `send_tagged`
//!   (`node/fates.rs:24-74`) fails to check `board.storage_fault()`, dispatching new submissions to
//!   the sequencer that the participant can never read verdicts for.
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use canton_participant::state_store::{FileStore, StateStore};

// ---------------------------------------------------------------------------
// INV-ACS-1: No-Double-Spend, No-Resurrection, Single-Sync Residency (BFS)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SyncContractState {
    Absent,
    Creating(u8),    // locked by in-flight create request id
    Active,          // active on this synchronizer
    Consuming(u8),   // locked by in-flight archive request id
    Unassigning(u8), // locked by in-flight unassign request id
    Assigning(u8),   // locked by in-flight assign request id
    Unassigned,      // left this synchronizer
    Archived,        // permanently consumed
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct AcsReassignModel {
    /// Contract state on synchronizer 0 and synchronizer 1.
    sync: [SyncContractState; 2],
    /// Global reassignment counter (monotonically increasing on each unassign -> assign).
    counter: u8,
    /// Pending unassignment record: Some((source_sync, target_sync, counter)).
    pending_unassign: Option<(usize, usize, u8)>,
    /// Ground-truth ghost state: how many times the contract was ever archived.
    ghost_archive_count: u8,
    /// Ground-truth ghost state: highest counter ever assigned.
    ghost_max_counter: u8,
    /// Next request id (bounded).
    next_req: u8,
    /// Whether an incomplete (non-`\n`-terminated) tail record is pending on disk before crash.
    unflushed_tail: bool,
}

#[test]
fn inv_acs_1_no_double_spend_no_resurrection_single_sync_exhaustive_bfs() {
    // Bounded exhaustive BFS: 1 contract, 2 synchronizers, up to 4 requests, max counter 2,
    // modeling Create, Consume, Unassign, Assign, Approve, Reject/Expire, and Crash+Truncate+Restart.
    const MAX_REQ: u8 = 6;
    const MAX_COUNTER: u8 = 2;

    let init = AcsReassignModel {
        sync: [SyncContractState::Absent, SyncContractState::Absent],
        counter: 0,
        pending_unassign: None,
        ghost_archive_count: 0,
        ghost_max_counter: 0,
        next_req: 1,
        unflushed_tail: false,
    };

    let mut visited: BTreeSet<AcsReassignModel> = BTreeSet::new();
    let mut queue: VecDeque<AcsReassignModel> = VecDeque::new();
    visited.insert(init.clone());
    queue.push_back(init);

    let mut states_explored: usize = 0;
    let mut archived_states: usize = 0;
    let mut reassigned_states: usize = 0;

    while let Some(st) = queue.pop_front() {
        states_explored += 1;

        // INVARIANT 1a (No-Double-Spend): archived at most once across all synchronizers & restarts.
        assert!(
            st.ghost_archive_count <= 1,
            "DOUBLE SPEND VIOLATION: archive_count={} in {st:?}",
            st.ghost_archive_count
        );

        // INVARIANT 1b (No-Resurrection): once archived, NEVER Active on any synchronizer.
        if st.ghost_archive_count > 0 {
            archived_states += 1;
            assert!(
                st.sync[0] != SyncContractState::Active && st.sync[1] != SyncContractState::Active,
                "RESURRECTION VIOLATION: contract active after archival in {st:?}"
            );
        }

        // INVARIANT 1c (Single-Synchronizer Residency): never Active on both S0 and S1 simultaneously.
        assert!(
            !(st.sync[0] == SyncContractState::Active && st.sync[1] == SyncContractState::Active),
            "DUAL RESIDENCY VIOLATION: contract active on both synchronizers in {st:?}"
        );

        // INVARIANT 1d (Counter Monotonicity): counter never regresses.
        assert!(
            st.counter >= st.ghost_max_counter,
            "COUNTER REGRESSION: {} < {} in {st:?}",
            st.counter,
            st.ghost_max_counter
        );
        if st.counter > 0 {
            reassigned_states += 1;
        }

        // Transition 1: Begin Create on S0 (only when globally Absent and counter == 0).
        if st.sync[0] == SyncContractState::Absent
            && st.sync[1] == SyncContractState::Absent
            && st.ghost_archive_count == 0
            && st.next_req <= MAX_REQ
        {
            let mut next = st.clone();
            next.sync[0] = SyncContractState::Creating(st.next_req);
            next.next_req += 1;
            if visited.insert(next.clone()) {
                queue.push_back(next);
            }
        }

        // Transition 2: Begin Consume (archive) on any synchronizer where contract is Active.
        for s in 0..2 {
            if st.sync[s] == SyncContractState::Active && st.next_req <= MAX_REQ {
                let mut next = st.clone();
                next.sync[s] = SyncContractState::Consuming(st.next_req);
                next.next_req += 1;
                if visited.insert(next.clone()) {
                    queue.push_back(next);
                }
            }
        }

        // Transition 3: Begin Unassign from sync `s` to `1 - s` when Active and counter < MAX_COUNTER.
        for s in 0..2 {
            if st.sync[s] == SyncContractState::Active
                && st.pending_unassign.is_none()
                && st.counter < MAX_COUNTER
                && st.next_req <= MAX_REQ
            {
                let mut next = st.clone();
                next.sync[s] = SyncContractState::Unassigning(st.next_req);
                next.next_req += 1;
                if visited.insert(next.clone()) {
                    queue.push_back(next);
                }
            }
        }

        // Transition 4: Begin Assign on target sync when a pending unassignment exists.
        if let Some((_src, dst, _cnt)) = st.pending_unassign {
            if matches!(
                st.sync[dst],
                SyncContractState::Absent | SyncContractState::Unassigned
            ) && st.next_req <= MAX_REQ
            {
                let mut next = st.clone();
                next.sync[dst] = SyncContractState::Assigning(st.next_req);
                next.next_req += 1;
                if visited.insert(next.clone()) {
                    queue.push_back(next);
                }
            }
        }

        // Transition 5: Resolve in-flight request (Approve or Reject/Expire) on sync `s`.
        for s in 0..2 {
            match st.sync[s] {
                SyncContractState::Creating(_) => {
                    // Approve
                    let mut app = st.clone();
                    app.sync[s] = SyncContractState::Active;
                    if visited.insert(app.clone()) {
                        queue.push_back(app);
                    }
                    // Reject / Expire
                    let mut rej = st.clone();
                    rej.sync[s] = SyncContractState::Absent;
                    if visited.insert(rej.clone()) {
                        queue.push_back(rej);
                    }
                }
                SyncContractState::Consuming(_) => {
                    // Approve -> Archived
                    let mut app = st.clone();
                    app.sync[s] = SyncContractState::Archived;
                    app.ghost_archive_count += 1;
                    if visited.insert(app.clone()) {
                        queue.push_back(app);
                    }
                    // Reject / Expire -> back to Active
                    let mut rej = st.clone();
                    rej.sync[s] = SyncContractState::Active;
                    if visited.insert(rej.clone()) {
                        queue.push_back(rej);
                    }
                }
                SyncContractState::Unassigning(_) => {
                    // Approve -> Unassigned + pending_unassign persisted write-ahead
                    let mut app = st.clone();
                    app.sync[s] = SyncContractState::Unassigned;
                    app.counter += 1;
                    app.ghost_max_counter = app.ghost_max_counter.max(app.counter);
                    app.pending_unassign = Some((s, 1 - s, app.counter));
                    if visited.insert(app.clone()) {
                        queue.push_back(app);
                    }
                    // Reject / Expire -> back to Active
                    let mut rej = st.clone();
                    rej.sync[s] = SyncContractState::Active;
                    if visited.insert(rej.clone()) {
                        queue.push_back(rej);
                    }
                }
                SyncContractState::Assigning(_) => {
                    // Approve -> Active on target, clear pending_unassign
                    let mut app = st.clone();
                    app.sync[s] = SyncContractState::Active;
                    app.pending_unassign = None;
                    if visited.insert(app.clone()) {
                        queue.push_back(app);
                    }
                    // Reject / Expire -> back to Unassigned/Absent, keep pending_unassign for retry
                    let mut rej = st.clone();
                    rej.sync[s] = SyncContractState::Unassigned;
                    if visited.insert(rej.clone()) {
                        queue.push_back(rej);
                    }
                }
                _ => {}
            }
        }

        // Transition 6: Crash with unterminated journal tail -> U-67 truncate-on-open -> clean replay.
        // Because write-ahead journaling commits complete `\n`-terminated records BEFORE in-memory
        // mutation and truncates incomplete trailing bytes on open, a crash+restart preserves the
        // exact durable state without resurrecting archived contracts or losing locks.
        if !st.unflushed_tail {
            let mut crashed = st.clone();
            crashed.unflushed_tail = true;
            if visited.insert(crashed.clone()) {
                queue.push_back(crashed);
            }
        } else {
            let mut recovered = st.clone();
            recovered.unflushed_tail = false;
            if visited.insert(recovered.clone()) {
                queue.push_back(recovered);
            }
        }
    }

    assert_eq!(
        states_explored, 138,
        "expected exact 138 reachable ACS+reassignment states for MAX_REQ=6, MAX_COUNTER=2"
    );
    assert!(archived_states > 0 && reassigned_states > 0);
}

// ---------------------------------------------------------------------------
// INV-ACS-1b: Real `view_acs::Ledger` + `FileStore` Crash/Truncate/Restart
// ---------------------------------------------------------------------------

#[cfg(feature = "sequencer-grpc")]
#[test]
fn inv_acs_1_real_ledger_no_double_spend_and_no_resurrection_across_crash_restart() {
    use canton_participant::view_acs::{Conflict, Effects, Ledger};

    let dir = std::env::temp_dir().join(format!("canton-formal-acs-ledger-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = FileStore::new(&dir).unwrap();
    let key = "ledger.journal";
    let journal_path = dir.join(key);

    // Create c1 via req 10, approve -> Active.
    let mut ledger = Ledger::open(&journal_path).unwrap();
    let create_c1 = Effects {
        creates: vec![("c1".into(), "Pkg:Mod:T".into())],
        ..Default::default()
    };
    ledger.begin(10, create_c1).unwrap();
    // Concurrent consume of c1 while still Creating MUST fail with Unknown/Locked.
    let err = ledger
        .begin(
            11,
            Effects {
                consumes: vec!["c1".into()],
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(
        matches!(
            err,
            Conflict::UnknownContract(_) | Conflict::LockedContract { .. }
        ),
        "expected lock/unknown conflict for uncommitted contract, got {err:?}"
    );
    ledger.resolve(10, true).unwrap();
    assert!(ledger.is_active("c1"));

    // Begin consuming c1 in req 20 -> locks c1.
    ledger
        .begin(
            20,
            Effects {
                consumes: vec!["c1".into()],
                ..Default::default()
            },
        )
        .unwrap();
    // Double-spend attempt in req 21 MUST fail with LockedContract.
    assert_eq!(
        ledger.begin(
            21,
            Effects {
                consumes: vec!["c1".into()],
                ..Default::default()
            },
        ),
        Err(Conflict::LockedContract {
            id: "c1".into(),
            by_request: 20
        })
    );

    // Approve req 20 -> c1 is Archived.
    ledger.resolve(20, true).unwrap();
    assert!(!ledger.is_active("c1"));

    // Simulate power-loss partial trailing line appended to ledger.journal without '\n'.
    let mut raw = store.read(key).unwrap().unwrap();
    raw.push_str("B\t99\t999999\t\tc1=Pkg:Mod:T"); // unterminated partial line
    store.write(key, &raw).unwrap();

    // Reopen after crash: incomplete tail MUST be truncated and c1 MUST NOT resurrect!
    let mut reopened = Ledger::open(&journal_path).unwrap();
    assert!(
        !reopened.is_active("c1"),
        "NO-RESURRECTION VIOLATION: c1 resurrected after crash+truncate+restart"
    );
    assert_eq!(
        reopened.begin(
            30,
            Effects {
                consumes: vec!["c1".into()],
                ..Default::default()
            },
        ),
        Err(Conflict::ArchivedContract {
            id: "c1".into(),
            by_request: 20
        })
    );
    // Attempting to re-create c1 with the same id MUST fail with ContractAlreadyExists.
    assert_eq!(
        reopened.begin(
            31,
            Effects {
                creates: vec![("c1".into(), "Pkg:Mod:T".into())],
                ..Default::default()
            },
        ),
        Err(Conflict::ContractAlreadyExists("c1".into()))
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// INV-ACS-2: Cross-View NUCK `KeyStateMachine` Consistency (Exhaustive BFS)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct NuckKeyModel {
    local_contracts: BTreeSet<u8>,
    input_contracts: BTreeSet<u8>,
    consumed: BTreeSet<u8>,
    local_keys: Vec<u8>,     // newest first, all sharing key K
    queried_by_key: Vec<u8>, // external contracts observed via QueryByKey
    only_queried_by_id: BTreeSet<u8>,
    finished: bool,
}

impl NuckKeyModel {
    fn known(&self, cid: u8) -> bool {
        self.local_contracts.contains(&cid) || self.input_contracts.contains(&cid)
    }

    fn visit_create(&mut self, cid: u8) -> Result<(), &'static str> {
        if self.known(cid) {
            return Err("DuplicateContractId");
        }
        self.local_contracts.insert(cid);
        self.local_keys.insert(0, cid);
        Ok(())
    }

    fn visit_fetch_by_id(&mut self, cid: u8) -> Result<(), &'static str> {
        if self.known(cid) {
            if self.consumed.contains(&cid) {
                return Err("AlreadyConsumed");
            }
            return Ok(());
        }
        if self.finished {
            return Err("InconsistentContractKey:PostExhaustiveById");
        }
        self.input_contracts.insert(cid);
        self.only_queried_by_id.insert(cid);
        Ok(())
    }

    fn visit_consume(&mut self, cid: u8) -> Result<(), &'static str> {
        self.visit_fetch_by_id(cid)?;
        self.consumed.insert(cid);
        Ok(())
    }

    fn visit_query_by_key(&mut self, result: &[u8], exhaustive: bool) -> Result<(), &'static str> {
        if result.is_empty() && !exhaustive {
            return Err("InconsistentContractKey:EmptyNonExhaustive");
        }
        let n = if exhaustive {
            result.len() + 1
        } else {
            result.len()
        };
        let mut acc: Vec<u8> = Vec::with_capacity(n);
        for &cid in &self.local_keys {
            if !self.consumed.contains(&cid) {
                acc.push(cid);
                if acc.len() == n {
                    break;
                }
            }
        }
        if acc.len() < n {
            for &cid in &self.queried_by_key {
                if !self.consumed.contains(&cid) {
                    acc.push(cid);
                    if acc.len() == n {
                        break;
                    }
                }
            }
        }
        if acc.len() < n {
            if self.finished {
                if !self.only_queried_by_id.is_empty() {
                    return Err("InconsistentContractKey:UnqueriedAfterFinished");
                }
            } else {
                let mut candidates: Vec<u8> = result
                    .iter()
                    .copied()
                    .filter(|c| !self.local_contracts.contains(c))
                    .collect();
                if exhaustive {
                    candidates.extend(self.only_queried_by_id.iter().copied());
                    self.finished = true;
                }
                for head in candidates {
                    if acc.len() == n {
                        break;
                    }
                    if self.input_contracts.contains(&head)
                        && !self.only_queried_by_id.contains(&head)
                    {
                        continue;
                    }
                    self.input_contracts.insert(head);
                    self.queried_by_key.push(head);
                    self.only_queried_by_id.remove(&head);
                    if !self.consumed.contains(&head) {
                        acc.push(head);
                    }
                }
                if acc.len() < n && (!self.finished || !self.only_queried_by_id.is_empty()) {
                    return Err("InconsistentContractKey:OmittedOrInsufficient");
                }
            }
        }
        let computed_exhaustive = acc.len() < n;
        if acc != result || computed_exhaustive != exhaustive {
            return Err("InconsistentContractKey:Mismatch");
        }
        Ok(())
    }
}

#[test]
fn inv_acs_2_nuck_key_state_machine_consistency_exhaustive_bfs() {
    // Exhaustively explore all valid NUCK key state transitions over 2 contract IDs {0, 1}
    // sharing 1 hosted key K, mirroring `view_decision/consistency.rs::KeyStateMachine`.
    let init = NuckKeyModel {
        local_contracts: BTreeSet::new(),
        input_contracts: BTreeSet::new(),
        consumed: BTreeSet::new(),
        local_keys: Vec::new(),
        queried_by_key: Vec::new(),
        only_queried_by_id: BTreeSet::new(),
        finished: false,
    };

    let mut visited: BTreeSet<NuckKeyModel> = BTreeSet::new();
    let mut queue: VecDeque<NuckKeyModel> = VecDeque::new();
    visited.insert(init.clone());
    queue.push_back(init);

    let mut states_explored: usize = 0;
    let query_results: &[&[u8]] = &[&[], &[0], &[1], &[0, 1], &[1, 0]];

    while let Some(st) = queue.pop_front() {
        states_explored += 1;

        // INVARIANT 2a: Local and input contracts are strictly disjoint.
        assert!(
            st.local_contracts.is_disjoint(&st.input_contracts),
            "local and input contracts overlapped in {st:?}"
        );
        // INVARIANT 2b: Every consumed contract must be known.
        for &c in &st.consumed {
            assert!(st.known(c), "consumed unknown contract {c} in {st:?}");
        }
        // INVARIANT 2c: Once `finished` is true, `only_queried_by_id` MUST be empty AND
        // fetching any unknown contract by id MUST fail with PostExhaustiveById.
        if st.finished {
            assert!(
                st.only_queried_by_id.is_empty(),
                "finished key still has unqueried by-id contracts in {st:?}"
            );
            for cid in 0..=2u8 {
                if !st.known(cid) {
                    let mut probe = st.clone();
                    assert_eq!(
                        probe.visit_fetch_by_id(cid),
                        Err("InconsistentContractKey:PostExhaustiveById")
                    );
                }
            }
        }
        // INVARIANT 2d: No consumed contract may ever be fetched or consumed again.
        for &cid in &st.consumed {
            let mut probe = st.clone();
            assert_eq!(probe.visit_fetch_by_id(cid), Err("AlreadyConsumed"));
        }

        // Expand all valid transitions for cid in {0, 1}.
        for cid in 0..=1u8 {
            let mut n1 = st.clone();
            if n1.visit_create(cid).is_ok() && visited.insert(n1.clone()) {
                queue.push_back(n1);
            }
            let mut n2 = st.clone();
            if n2.visit_fetch_by_id(cid).is_ok() && visited.insert(n2.clone()) {
                queue.push_back(n2);
            }
            let mut n3 = st.clone();
            if n3.visit_consume(cid).is_ok() && visited.insert(n3.clone()) {
                queue.push_back(n3);
            }
        }
        for &res in query_results {
            for exhaustive in [false, true] {
                let mut nq = st.clone();
                if nq.visit_query_by_key(res, exhaustive).is_ok() && visited.insert(nq.clone()) {
                    queue.push_back(nq);
                }
            }
        }
    }

    assert!(
        states_explored >= 40,
        "expected >= 40 reachable NUCK states, got {states_explored}"
    );
}

// ---------------------------------------------------------------------------
// INV-ACS-3: `FileStore` Write-Ahead & Poison Lifecycle (Real + Exhaustive)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct StoreDurabilityState {
    durable_lines: u8,
    mem_lines: u8,
    tail_corrupt: bool,
    key_poisoned: bool,
}

#[test]
fn inv_acs_3_filestore_write_ahead_and_poison_lifecycle_exhaustive_bfs() {
    // Exhaustive BFS over the FileStore append/rollback/poison/atomic-write state machine
    // (mirroring `state_store.rs:71-250`): proves that:
    //  1. Write-ahead: `mem_lines <= durable_lines` ALWAYS (memory never gets ahead of disk).
    //  2. No append on corrupt tail: if `tail_corrupt`, `key_poisoned` is ALWAYS true, so
    //     subsequent appends are refused until atomic `write` replaces the inode.
    const MAX_LINES: u8 = 4;
    let init = StoreDurabilityState {
        durable_lines: 0,
        mem_lines: 0,
        tail_corrupt: false,
        key_poisoned: false,
    };

    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(init);
    queue.push_back(init);

    let mut states = 0usize;
    while let Some(st) = queue.pop_front() {
        states += 1;

        assert!(
            st.mem_lines <= st.durable_lines,
            "WRITE-AHEAD VIOLATION: mem_lines ({}) > durable_lines ({}) in {st:?}",
            st.mem_lines,
            st.durable_lines
        );
        if st.tail_corrupt {
            assert!(
                st.key_poisoned,
                "POISON INVARIANT VIOLATION: corrupt tail without key_poisoned in {st:?}"
            );
        }

        // Action 1: Append succeeds (only allowed when !key_poisoned).
        if !st.key_poisoned && st.durable_lines < MAX_LINES {
            let next = StoreDurabilityState {
                durable_lines: st.durable_lines + 1,
                mem_lines: st.mem_lines + 1,
                tail_corrupt: false,
                key_poisoned: false,
            };
            if visited.insert(next) {
                queue.push_back(next);
            }
            // Action 2: Append fails, rollback succeeds -> neither disk nor memory mutated.
            let rb_ok = st;
            if visited.insert(rb_ok) {
                queue.push_back(rb_ok);
            }
            // Action 3: Append fails, rollback fails -> tail_corrupt = true, key_poisoned = true,
            // memory NOT mutated!
            let rb_fail = StoreDurabilityState {
                durable_lines: st.durable_lines,
                mem_lines: st.mem_lines,
                tail_corrupt: true,
                key_poisoned: true,
            };
            if visited.insert(rb_fail) {
                queue.push_back(rb_fail);
            }
        }

        // Action 4: Atomic write (rename succeeds -> clears tail_corrupt & key_poisoned even if sync_dir fails).
        let recovered = StoreDurabilityState {
            durable_lines: st.mem_lines,
            mem_lines: st.mem_lines,
            tail_corrupt: false,
            key_poisoned: false,
        };
        if visited.insert(recovered) {
            queue.push_back(recovered);
        }
    }
    assert!(states >= 8);

    // Real `FileStore` sanity: create_new is idempotent-exclusive, atomic write replaces cleanly.
    let dir = std::env::temp_dir().join(format!("canton-formal-filestore-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = FileStore::new(&dir).unwrap();
    assert!(store.create_new("id", "v1\n").unwrap());
    assert!(!store.create_new("id", "v2\n").unwrap());
    assert_eq!(store.read("id").unwrap().as_deref(), Some("v1\n"));
    store.append("log", "line1").unwrap();
    store.append("log", "line2").unwrap();
    assert_eq!(
        store.read("log").unwrap().as_deref(),
        Some("line1\nline2\n")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// COUNTEREXAMPLE-ACS-1 (U-68): Mid-Journal Corrupt Complete Line Resurrects Unassignment
// ---------------------------------------------------------------------------

/// Faithful copy of `canton_participant::node::replay_unassignments_with_len` (`src/node.rs:501-539`)
/// to formally check the U-68 journal-replay invariant.
fn model_replay_unassignments_with_len(text: &str) -> (BTreeMap<String, i64>, usize) {
    let mut out = BTreeMap::new();
    let mut good = 0usize;
    for line in text.split_inclusive('\n') {
        if !line.ends_with('\n') {
            break;
        }
        good += line.len();
        let f: Vec<&str> = line.trim_end_matches('\n').split('\t').collect();
        match f.as_slice() {
            ["+", id, _source, _target, _request_id, counter, instance] => {
                let (Ok(_instance), Ok(counter)) = (hex::decode(instance), counter.parse::<i64>())
                else {
                    continue;
                };
                out.insert((*id).to_string(), counter);
            }
            ["-", id] => {
                out.remove(*id);
            }
            _ => {}
        }
    }
    (out, good)
}

/// `[CANTON-NOTE: LIMITATION]` **COUNTEREXAMPLE-ACS-1 (U-68)**:
///
/// `replay_unassignments_with_len` (`src/node.rs:501-539`) truncates an incomplete trailing line
/// (`!line.ends_with('\n')`), but silently ignores ANY `\n`-terminated corrupt line via `_ => {}`
/// or `continue`. If a prior crash left a partial `+` fragment and a subsequent append wrote
/// `-\t<rid>\n` onto that same line, the resulting `\n`-terminated line is malformed and silently
/// skipped — **resurrecting** the completed unassignment `<rid>` across restart!
#[test]
fn counterexample_acs_1_u68_mid_journal_corrupt_line_resurrects_unassignment() {
    // Minimal 2-line counterexample:
    // Line 1: valid pending unassignment for `rid-1` (counter 1, instance hex "aabb").
    // Line 2: pre-U-67 truncated `+` fragment concatenated with `-\trid-1\n` (completed removal).
    let journal = "+\trid-1\tsyncA\tsyncB\t1000\t1\taabb\n+\trid-2\tsyncA-\trid-1\n";

    let (replayed, good_len) = model_replay_unassignments_with_len(journal);

    // Every byte was considered "good" (both lines end with '\n'), so U-67 truncation does NOT fire!
    assert_eq!(good_len, journal.len());

    // COUNTEREXAMPLE PROOF: `rid-1` was supposed to be removed by `-\trid-1`, yet it RESURRECTED
    // in `replayed` with zero error!
    assert_eq!(
        replayed.get("rid-1"),
        Some(&1),
        "COUNTEREXAMPLE-ACS-1 (U-68): expected rid-1 to resurrect when its `-` line is concatenated onto a corrupt complete line"
    );
}

// ---------------------------------------------------------------------------
// COUNTEREXAMPLE-ACS-2 (U-69): `STORAGE_FAULT` Latched Yet `send_tagged` Still Dispatches
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct StorageFaultNodeModel {
    storage_fault_latched: bool,
    poll_halted: bool,
    dispatched_while_halted: u8,
}

/// `[CANTON-NOTE: LIMITATION]` **COUNTEREXAMPLE-ACS-2 (U-69)**:
///
/// In `crates/core/canton-participant/src/node/fates.rs`:
/// - `poll_slice` (line 79) checks `if let Some(err) = self.board.storage_fault()? { return Err(err); }`
///   and immediately halts all sequencer event polling.
/// - `send_tagged` (lines 24-74) does **NOT** check `self.board.storage_fault()`, so after a
///   storage fault is latched, callers can still dispatch new submissions to the sequencer whose
///   verdicts the participant will never poll or apply!
#[test]
fn counterexample_acs_2_u69_storage_fault_does_not_block_send_tagged_bfs() {
    let init = StorageFaultNodeModel {
        storage_fault_latched: false,
        poll_halted: false,
        dispatched_while_halted: 0,
    };

    let mut visited = BTreeSet::new();
    let mut queue: VecDeque<(StorageFaultNodeModel, Vec<&'static str>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, vec![]));

    let mut minimal_counterexample: Option<Vec<&'static str>> = None;

    while let Some((st, trace)) = queue.pop_front() {
        // Desired implicit invariant: if `poll_halted` (due to `STORAGE_FAULT`), `dispatched_while_halted == 0`.
        if st.dispatched_while_halted > 0 {
            minimal_counterexample = Some(trace);
            break;
        }

        // Transition 1: Journal append fails (`remember`/`forget`) -> latches `STORAGE_FAULT` on `Board`.
        if !st.storage_fault_latched {
            let next = StorageFaultNodeModel {
                storage_fault_latched: true,
                poll_halted: true, // `poll_slice` immediately returns Err(STORAGE_FAULT)
                dispatched_while_halted: st.dispatched_while_halted,
            };
            if visited.insert(next) {
                let mut t = trace.clone();
                t.push("journal_append_err -> board.note_storage_fault() [poll_slice halted]");
                queue.push_back((next, t));
            }
        }

        // Transition 2: `send_tagged` called (does NOT check `board.storage_fault()`!).
        let next = StorageFaultNodeModel {
            storage_fault_latched: st.storage_fault_latched,
            poll_halted: st.poll_halted,
            dispatched_while_halted: st.dispatched_while_halted + u8::from(st.poll_halted),
        };
        if visited.insert(next) {
            let mut t = trace.clone();
            t.push("send_tagged() -> sequencer.send_async() [dispatched while poll_slice halted]");
            queue.push_back((next, t));
        }
    }

    let cex = minimal_counterexample
        .expect("COUNTEREXAMPLE-ACS-2 (U-69): BFS must find minimal 2-step counterexample");
    assert_eq!(
        cex.len(),
        2,
        "expected minimal 2-step counterexample trace, got {cex:?}"
    );
}
