use super::{FileStore, FsOps, RealFsOps, StateStore};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

fn temp_dir(label: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "canton_rs_state_store_{label}_{}_{}_{}",
        std::process::id(),
        seq,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn tmp_files_in(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().to_string_lossy().into_owned();
            name.ends_with(".tmp").then_some(name)
        })
        .collect()
}

#[test]
fn file_store_temp_path_appends_tmp_suffix_without_replacing_extension() {
    let dir = temp_dir("temp_path_distinct");
    let journal = dir.join("foo.journal");
    let text = dir.join("foo.txt");
    let bare = dir.join("synchronizer");

    let assert_randomized_tmp = |path: &std::path::Path, prefix: &str| {
        let name = path.file_name().unwrap().to_string_lossy();
        assert!(
            name.starts_with(prefix) && name.ends_with(".tmp") && name.len() > prefix.len() + 4,
            "expected randomized {prefix}<pid>.<rand>.tmp, got {name}"
        );
    };
    let j1 = FileStore::temp_path(&journal);
    let j2 = FileStore::temp_path(&journal);
    assert_randomized_tmp(&j1, "foo.journal.");
    assert_randomized_tmp(&j2, "foo.journal.");
    assert_ne!(j1, j2, "RT-035: temp_path must be randomized per call");
    assert_randomized_tmp(&FileStore::temp_path(&text), "foo.txt.");
    assert_ne!(FileStore::temp_path(&journal), FileStore::temp_path(&text));
    assert_randomized_tmp(&FileStore::temp_path(&bare), "synchronizer.");

    // Verify `write_atomic_with` writes to sibling `<key>.<pid>.<rand>.tmp`, not `with_extension("tmp")` or static `<key>.tmp`.
    let store = FileStore::new(&dir).unwrap();
    store
        .write_atomic_with("foo.journal", |file| {
            let tmps = tmp_files_in(&dir);
            assert_eq!(tmps.len(), 1, "expected 1 active temp file, got {tmps:?}");
            assert!(
                tmps[0].starts_with("foo.journal.") && tmps[0].ends_with(".tmp"),
                "atomic write must use sibling <key>.<pid>.<rand>.tmp, got {}",
                tmps[0]
            );
            assert!(
                !dir.join("foo.tmp").exists(),
                "atomic write must not replace extension with .tmp"
            );
            assert!(
                !dir.join("foo.journal.tmp").exists(),
                "RT-035: atomic write must not use predictable <key>.tmp"
            );
            file.write_all(b"line\n")?;
            file.sync_all()
        })
        .unwrap();
    assert_eq!(
        store.read("foo.journal").unwrap().as_deref(),
        Some("line\n")
    );
    assert!(tmp_files_in(&dir).is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn file_store_write_atomicity_no_tmp_and_repeated_compactions() {
    let dir = temp_dir("write_atomic");
    let store = FileStore::new(&dir).unwrap();
    let key = "stored-unassignments.journal";

    let snapshots = [
        "PA\t10\trid-1\nCA\t10\n",
        "C\trid-1\n",
        "C\trid-1\nC\trid-2\nC\trid-3\n",
        "C\trid-2\n",
        "",
        "C\trid-final\n",
    ];

    for expected in snapshots {
        store.write(key, expected).unwrap();
        assert_eq!(store.read(key).unwrap().as_deref(), Some(expected));
        assert!(
            tmp_files_in(&dir).is_empty(),
            "no leftover .tmp file allowed after FileStore::write"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn file_store_write_failure_cleans_up_tmp_and_preserves_existing() {
    let dir = temp_dir("write_failure");
    let store = FileStore::new(&dir).unwrap();
    let key = "stored-unassignments.journal";

    // Failure on a brand-new key leaves neither the target nor a stale .tmp file.
    let err_new = store
        .write_atomic_with(key, |file| {
            file.write_all(b"C\tpartial")?;
            Err(std::io::Error::other("injected write error"))
        })
        .unwrap_err();
    assert!(err_new.contains("injected write error"), "{err_new}");
    assert_eq!(store.read(key).unwrap(), None);
    assert!(tmp_files_in(&dir).is_empty());

    // Failure while replacing an existing key preserves original contents and cleans up .tmp.
    store.write(key, "C\trid-keep\n").unwrap();
    let err_replace = store
        .write_atomic_with(key, |file| {
            file.write_all(b"C\tcorrupt-replacement")?;
            Err(std::io::Error::other("injected sync_all error"))
        })
        .unwrap_err();
    assert!(
        err_replace.contains("injected sync_all error"),
        "{err_replace}"
    );
    assert_eq!(store.read(key).unwrap().as_deref(), Some("C\trid-keep\n"));
    assert!(tmp_files_in(&dir).is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn file_store_append_partial_write_rolls_back_to_orig_len_and_recovers() {
    let dir = temp_dir("append_rollback");
    let store = FileStore::new(&dir).unwrap();
    let key = "stored-unassignments.journal";
    let path = dir.join(key);

    store.append(key, "C\trid-1").unwrap();
    let orig_len = std::fs::metadata(&path).unwrap().len();
    assert_eq!(orig_len, "C\trid-1\n".len() as u64);

    let err = store
        .append_with(key, |file| {
            file.write_all(b"PA\t12345\thalf-unterminated-line")?;
            // Prove partial bytes genuinely reached the file before rollback.
            assert!(file.metadata()?.len() > orig_len);
            Err(std::io::Error::other("injected ENOSPC mid-line"))
        })
        .unwrap_err();
    assert!(err.contains("injected ENOSPC"), "{err}");
    assert_eq!(
        std::fs::metadata(&path).unwrap().len(),
        orig_len,
        "failed append must truncate back to exact orig_len"
    );
    assert_eq!(store.read(key).unwrap().as_deref(), Some("C\trid-1\n"));

    // Subsequent append lands on a clean line boundary.
    store.append(key, "C\trid-2").unwrap();
    assert_eq!(
        store.read(key).unwrap().as_deref(),
        Some("C\trid-1\nC\trid-2\n")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn file_store_append_sync_failure_and_empty_file_rollback() {
    let dir = temp_dir("append_sync_and_empty");
    let store = FileStore::new(&dir).unwrap();

    // Case A: brand-new file (orig_len == 0) rolls back partial write to 0 bytes.
    let fresh_key = "fresh.journal";
    let fresh_path = dir.join(fresh_key);
    let err_fresh = store
        .append_with(fresh_key, |file| {
            file.write_all(b"half-first-line")?;
            assert!(file.metadata()?.len() > 0);
            Err(std::io::Error::other("injected disk full on new file"))
        })
        .unwrap_err();
    assert!(err_fresh.contains("injected disk full"), "{err_fresh}");
    assert_eq!(std::fs::metadata(&fresh_path).unwrap().len(), 0);
    store.append(fresh_key, "C\trid-first").unwrap();
    assert_eq!(
        store.read(fresh_key).unwrap().as_deref(),
        Some("C\trid-first\n")
    );

    // Case B: full newline-terminated write whose sync_data fails also rolls back so no
    // uncommitted ghost record persists on disk.
    let orig_len = std::fs::metadata(&fresh_path).unwrap().len();
    let err_sync = store
        .append_with(fresh_key, |file| {
            file.write_all(b"C\trid-unsynced\n")?;
            assert!(file.metadata()?.len() > orig_len);
            Err(std::io::Error::other("injected sync_data failure"))
        })
        .unwrap_err();
    assert!(err_sync.contains("injected sync_data"), "{err_sync}");
    assert_eq!(std::fs::metadata(&fresh_path).unwrap().len(), orig_len);
    assert_eq!(
        store.read(fresh_key).unwrap().as_deref(),
        Some("C\trid-first\n")
    );

    store.append(fresh_key, "C\trid-second").unwrap();
    assert_eq!(
        store.read(fresh_key).unwrap().as_deref(),
        Some("C\trid-first\nC\trid-second\n")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "sequencer-grpc")]
#[test]
fn file_store_append_rollback_keeps_ledger_open_in_valid() {
    use std::sync::Arc;

    let dir = temp_dir("append_ledger_open");
    let store = FileStore::new(&dir).unwrap();
    let key = "ledger.journal";
    let path = dir.join(key);

    store
        .append(key, "I\tcid-1\tAssetHolding:AssetHolding")
        .unwrap();
    let orig_len = std::fs::metadata(&path).unwrap().len();

    let err = store
        .append_with(key, |file| {
            file.write_all(b"B\tbad-req-partial")?;
            assert!(file.metadata()?.len() > orig_len);
            Err(std::io::Error::other("injected partial ledger append"))
        })
        .unwrap_err();
    assert!(err.contains("injected partial ledger append"), "{err}");
    assert_eq!(std::fs::metadata(&path).unwrap().len(), orig_len);

    store
        .append(key, "I\tcid-2\tAssetHolding:AssetHolding")
        .unwrap();

    let ledger = crate::view_acs::Ledger::open_in(Arc::clone(&store) as Arc<dyn StateStore>, key)
        .expect("Ledger::open_in must parse cleanly after append rollback");
    assert!(ledger.is_active("cid-1"));
    assert!(ledger.is_active("cid-2"));

    // Negative control: un-rolled-back partial line followed by append fails closed.
    let neg_dir = temp_dir("append_ledger_neg");
    let neg_store = FileStore::new(&neg_dir).unwrap();
    std::fs::write(
        neg_dir.join(key),
        "I\tcid-1\tAssetHolding:AssetHolding\nB\tbad-req-partial",
    )
    .unwrap();
    neg_store
        .append(key, "I\tcid-2\tAssetHolding:AssetHolding")
        .unwrap();
    let neg_open =
        crate::view_acs::Ledger::open_in(Arc::clone(&neg_store) as Arc<dyn StateStore>, key);
    assert!(
        neg_open.is_err(),
        "negative control: concatenated partial ledger line must fail closed"
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&neg_dir);
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FsEvent {
    WriteAll { path: PathBuf, len: usize },
    SyncAll(PathBuf),
    SyncData(PathBuf),
    SetLen { path: PathBuf, size: u64 },
    Rename { from: PathBuf, to: PathBuf },
    RemoveFile(PathBuf),
    SyncDir(PathBuf),
}

struct RecordingFsOps {
    events: std::sync::Mutex<Vec<FsEvent>>,
    fail_next_sync_dir: std::sync::Mutex<Option<String>>,
    fail_next_set_len: std::sync::Mutex<Option<String>>,
    fail_next_sync_data: std::sync::Mutex<Option<String>>,
    fail_next_rename: std::sync::Mutex<Option<String>>,
}

impl RecordingFsOps {
    fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            events: std::sync::Mutex::new(Vec::new()),
            fail_next_sync_dir: std::sync::Mutex::new(None),
            fail_next_set_len: std::sync::Mutex::new(None),
            fail_next_sync_data: std::sync::Mutex::new(None),
            fail_next_rename: std::sync::Mutex::new(None),
        })
    }

    fn take_events(&self) -> Vec<FsEvent> {
        std::mem::take(&mut *self.events.lock().unwrap())
    }

    fn arm_sync_dir_error(&self, msg: &str) {
        *self.fail_next_sync_dir.lock().unwrap() = Some(msg.to_string());
    }

    fn arm_set_len_error(&self, msg: &str) {
        *self.fail_next_set_len.lock().unwrap() = Some(msg.to_string());
    }

    fn arm_sync_data_error(&self, msg: &str) {
        *self.fail_next_sync_data.lock().unwrap() = Some(msg.to_string());
    }

    fn arm_rename_error(&self, msg: &str) {
        *self.fail_next_rename.lock().unwrap() = Some(msg.to_string());
    }
}

impl FsOps for RecordingFsOps {
    fn write_all(&self, path: &Path, file: &mut std::fs::File, buf: &[u8]) -> std::io::Result<()> {
        self.events.lock().unwrap().push(FsEvent::WriteAll {
            path: path.to_path_buf(),
            len: buf.len(),
        });
        RealFsOps.write_all(path, file, buf)
    }

    fn sync_all(&self, path: &Path, file: &std::fs::File) -> std::io::Result<()> {
        self.events
            .lock()
            .unwrap()
            .push(FsEvent::SyncAll(path.to_path_buf()));
        RealFsOps.sync_all(path, file)
    }

    fn sync_data(&self, path: &Path, file: &std::fs::File) -> std::io::Result<()> {
        self.events
            .lock()
            .unwrap()
            .push(FsEvent::SyncData(path.to_path_buf()));
        if let Some(msg) = self.fail_next_sync_data.lock().unwrap().take() {
            return Err(std::io::Error::other(msg));
        }
        RealFsOps.sync_data(path, file)
    }

    fn set_len(&self, path: &Path, file: &std::fs::File, size: u64) -> std::io::Result<()> {
        self.events.lock().unwrap().push(FsEvent::SetLen {
            path: path.to_path_buf(),
            size,
        });
        if let Some(msg) = self.fail_next_set_len.lock().unwrap().take() {
            return Err(std::io::Error::other(msg));
        }
        RealFsOps.set_len(path, file, size)
    }

    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        self.events.lock().unwrap().push(FsEvent::Rename {
            from: from.to_path_buf(),
            to: to.to_path_buf(),
        });
        if let Some(msg) = self.fail_next_rename.lock().unwrap().take() {
            return Err(std::io::Error::other(msg));
        }
        RealFsOps.rename(from, to)
    }

    fn remove_file(&self, path: &Path) -> std::io::Result<()> {
        self.events
            .lock()
            .unwrap()
            .push(FsEvent::RemoveFile(path.to_path_buf()));
        RealFsOps.remove_file(path)
    }

    fn sync_dir(&self, dir: &Path) -> std::io::Result<()> {
        self.events
            .lock()
            .unwrap()
            .push(FsEvent::SyncDir(dir.to_path_buf()));
        if let Some(msg) = self.fail_next_sync_dir.lock().unwrap().take() {
            return Err(std::io::Error::other(msg));
        }
        RealFsOps.sync_dir(dir)
    }
}

#[test]
fn file_store_write_and_append_enforce_exact_fsync_barriers_and_order() {
    let dir = temp_dir("fsync_barriers");
    let ops = RecordingFsOps::new();
    let store = FileStore::with_ops(&dir, std::sync::Arc::clone(&ops) as _).unwrap();

    // 1. `StateStore::write` must write `.tmp`, `sync_all` `.tmp` BEFORE `rename`, then
    // `sync_dir` parent AFTER `rename`.
    let write_key = "stored-unassignments.journal";
    let write_path = dir.join(write_key);
    let payload = "C\trid-1\n";
    store.write(write_key, payload).unwrap();
    let events = ops.take_events();
    let write_tmp = match events.first() {
        Some(FsEvent::WriteAll { path, .. }) => path.clone(),
        other => panic!("expected initial WriteAll event, got {other:?}"),
    };
    let tmp_name = write_tmp.file_name().unwrap().to_string_lossy();
    assert!(
        write_tmp.parent() == Some(dir.as_path())
            && tmp_name.starts_with("stored-unassignments.journal.")
            && tmp_name.ends_with(".tmp"),
        "expected randomized sibling temp path, got {write_tmp:?}"
    );
    assert_eq!(
        events,
        vec![
            FsEvent::WriteAll {
                path: write_tmp.clone(),
                len: payload.len(),
            },
            FsEvent::SyncAll(write_tmp.clone()),
            FsEvent::Rename {
                from: write_tmp,
                to: write_path,
            },
            FsEvent::SyncDir(dir.clone()),
        ],
        "FileStore::write must fsync temp file before rename and parent dir after rename"
    );
    assert_eq!(store.read(write_key).unwrap().as_deref(), Some(payload));

    // 2. First `StateStore::append` on a brand-new key must write, `sync_data`, then `sync_dir`.
    let append_key = "ledger.journal";
    let append_path = dir.join(append_key);
    let line1 = "I\tcid-1\tAssetHolding:AssetHolding";
    store.append(append_key, line1).unwrap();
    assert_eq!(
        ops.take_events(),
        vec![
            FsEvent::WriteAll {
                path: append_path.clone(),
                len: line1.len() + 1,
            },
            FsEvent::SyncData(append_path.clone()),
            FsEvent::SyncDir(dir.clone()),
        ],
        "first FileStore::append on a new key must sync_data and sync_dir"
    );

    // 3. Subsequent `StateStore::append` on a non-empty key must write and `sync_data`.
    let line2 = "I\tcid-2\tAssetHolding:AssetHolding";
    store.append(append_key, line2).unwrap();
    assert_eq!(
        ops.take_events(),
        vec![
            FsEvent::WriteAll {
                path: append_path.clone(),
                len: line2.len() + 1,
            },
            FsEvent::SyncData(append_path),
        ],
        "steady-state FileStore::append must sync_data"
    );

    // 4. Retry after failed first append on a brand-new (0-byte) key must still `sync_dir`.
    let retry_key = "retry-empty.journal";
    let retry_path = dir.join(retry_key);
    let err = store
        .append_with(retry_key, |file| {
            file.write_all(b"half")?;
            Err(std::io::Error::other("injected first-write fail"))
        })
        .unwrap_err();
    assert!(err.contains("injected first-write fail"), "{err}");
    assert_eq!(
        ops.take_events(),
        vec![
            FsEvent::SetLen {
                path: retry_path.clone(),
                size: 0,
            },
            FsEvent::SyncData(retry_path.clone()),
        ]
    );
    store.append(retry_key, "C\trid-retry").unwrap();
    assert_eq!(
        ops.take_events(),
        vec![
            FsEvent::WriteAll {
                path: retry_path.clone(),
                len: "C\trid-retry\n".len(),
            },
            FsEvent::SyncData(retry_path),
            FsEvent::SyncDir(dir.clone()),
        ],
        "append onto previously rolled-back 0-byte file must still sync_dir"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn file_store_write_post_rename_sync_dir_failure_preserves_live_path_and_reports_clarity() {
    let dir = temp_dir("post_rename_sync_dir_err");
    let ops = RecordingFsOps::new();
    let store = FileStore::with_ops(&dir, std::sync::Arc::clone(&ops) as _).unwrap();
    let key = "stored-unassignments.journal";
    let path = dir.join(key);

    store.write(key, "C\trid-old\n").unwrap();
    ops.take_events();

    // Poison `key` via a failed append rollback before testing post-rename `sync_dir` failure.
    ops.arm_set_len_error("injected pre-write set_len EIO");
    let poison_err = store
        .append_with(key, |file| {
            file.write_all(b"PA\t99\tunterminated")?;
            Err(std::io::Error::other("injected ENOSPC"))
        })
        .unwrap_err();
    assert!(poison_err.contains("poisoned"), "{poison_err}");
    assert!(
        store
            .append(key, "C\trid-blocked-while-poisoned")
            .unwrap_err()
            .contains("poisoned"),
        "poisoned key must refuse appends before atomic rename replaces it"
    );
    ops.take_events();

    // Run `write` where `rename(&tmp, &path)` succeeds and `sync_dir(parent)` fails.
    ops.arm_sync_dir_error("injected post-rename EIO");
    let err = store.write(key, "C\trid-new\n").unwrap_err();
    assert!(
        err.contains("completed on live path")
            && err.contains("parent directory fsync")
            && err.contains("injected post-rename EIO"),
        "post-rename sync_dir error must clarify live rename completed: {err}"
    );

    // Must NOT call remove_file on `&path` or `&tmp` after rename succeeded.
    let events = ops.take_events();
    let tmp = match events.first() {
        Some(FsEvent::WriteAll { path, .. }) => path.clone(),
        other => panic!("expected initial WriteAll event, got {other:?}"),
    };
    let tmp_name = tmp.file_name().unwrap().to_string_lossy();
    assert!(
        tmp.parent() == Some(dir.as_path())
            && tmp_name.starts_with("stored-unassignments.journal.")
            && tmp_name.ends_with(".tmp"),
        "expected randomized sibling temp path, got {tmp:?}"
    );
    assert_eq!(
        events,
        vec![
            FsEvent::WriteAll {
                path: tmp.clone(),
                len: "C\trid-new\n".len(),
            },
            FsEvent::SyncAll(tmp.clone()),
            FsEvent::Rename {
                from: tmp,
                to: path,
            },
            FsEvent::SyncDir(dir.clone()),
        ],
        "post-rename sync_dir failure must not unlink live path or tmp: {events:?}"
    );
    assert_eq!(
        store.read(key).unwrap().as_deref(),
        Some("C\trid-new\n"),
        "renamed file must remain intact on live path"
    );
    assert!(tmp_files_in(&dir).is_empty());

    // U-67 / Small Finding #4: because `rename` already atomically replaced `path` with a
    // `sync_all()`'d clean file, the stale append-tail poison MUST be cleared so subsequent
    // appends succeed instead of staying permanently wedged.
    store
        .append(key, "C\trid-after-rename")
        .expect("subsequent append must succeed once atomic rename replaced the live file");
    assert_eq!(
        store.read(key).unwrap().as_deref(),
        Some("C\trid-new\nC\trid-after-rename\n")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn file_store_append_rollback_failure_poisons_key_and_atomic_write_recovers() {
    let dir = temp_dir("rollback_poison");
    let ops = RecordingFsOps::new();
    let store = FileStore::with_ops(&dir, std::sync::Arc::clone(&ops) as _).unwrap();
    let key = "stored-unassignments.journal";
    let other_key = "ledger.journal";
    let path = dir.join(key);

    store.append(key, "C\trid-1").unwrap();
    store.append(other_key, "I\tcid-1\tT:T").unwrap();
    ops.take_events();

    // Inject a partial write failure whose `set_len(orig_len)` rollback ALSO fails.
    ops.arm_set_len_error("injected EIO on set_len");
    let err = store
        .append_with(key, |file| {
            file.write_all(b"PA\t123\tunterminated-tail")?;
            Err(std::io::Error::other("injected ENOSPC mid-line"))
        })
        .unwrap_err();
    assert!(
        err.contains("injected ENOSPC mid-line")
            && err.contains("injected EIO on set_len")
            && err.contains("poisoned"),
        "rollback failure error must report cause, set_len failure, and poison: {err}"
    );
    let rollback_events = ops.take_events();
    assert_eq!(
        rollback_events,
        vec![FsEvent::SetLen {
            path: path.clone(),
            size: "C\trid-1\n".len() as u64,
        }],
        "failed set_len must not sync_data the corrupt tail"
    );

    // Subsequent append on the poisoned key MUST fail closed before touching disk.
    let refused = store.append(key, "C\trid-2").unwrap_err();
    assert!(
        refused.contains("poisoned") && refused.contains("injected EIO on set_len"),
        "subsequent append on poisoned key must explain rollback failure: {refused}"
    );
    assert!(
        ops.take_events().is_empty(),
        "refused append on poisoned key must perform zero filesystem operations"
    );

    // Unrelated key in the same store remains unaffected.
    store.append(other_key, "I\tcid-2\tT:T").unwrap();
    assert_eq!(
        store.read(other_key).unwrap().as_deref(),
        Some("I\tcid-1\tT:T\nI\tcid-2\tT:T\n")
    );
    ops.take_events();

    // A failed pre-rename atomic write must NOT clear the poison.
    let failed_write = store
        .write_atomic_with(key, |_file| {
            Err(std::io::Error::other("injected write fail"))
        })
        .unwrap_err();
    assert!(
        failed_write.contains("injected write fail"),
        "{failed_write}"
    );
    assert!(
        store.append(key, "C\trid-still-blocked").is_err(),
        "failed atomic write must keep key poisoned"
    );
    ops.take_events();

    // A failed `rename` must clean up `.tmp` AND keep the key poisoned (live file still has tail).
    ops.arm_rename_error("injected rename EIO");
    let failed_rename = store.write(key, "C\trid-never-renamed\n").unwrap_err();
    assert!(
        failed_rename.contains("injected rename EIO"),
        "{failed_rename}"
    );
    assert!(tmp_files_in(&dir).is_empty());
    ops.take_events();
    assert!(
        store
            .append(key, "C\trid-still-blocked-after-rename-err")
            .unwrap_err()
            .contains("poisoned"),
        "failed rename must keep key poisoned"
    );
    assert!(
        ops.take_events().is_empty(),
        "refused append after failed rename must perform zero filesystem operations"
    );

    // A succeeding atomic write replaces the file cleanly and clears the poison.
    store.write(key, "C\trid-clean\n").unwrap();
    store.append(key, "C\trid-after-recovery").unwrap();
    assert_eq!(
        store.read(key).unwrap().as_deref(),
        Some("C\trid-clean\nC\trid-after-recovery\n")
    );
    assert!(path.exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn file_store_sync_dir_rollback_sync_data_and_mutex_poison_all_fail_closed() {
    let dir = temp_dir("rollback_poison_variants");
    let ops = RecordingFsOps::new();
    let store = FileStore::with_ops(&dir, std::sync::Arc::clone(&ops) as _).unwrap();

    // Case A: `sync_dir` fails on a brand-new key AND rollback `set_len` fails -> key poisoned.
    let key_a = "sync-dir-rollback.journal";
    ops.arm_sync_dir_error("injected dir fsync error");
    ops.arm_set_len_error("injected dir-rollback set_len error");
    let err_a = store.append(key_a, "C\trid-a1").unwrap_err();
    assert!(
        err_a.contains("injected dir fsync error")
            && err_a.contains("injected dir-rollback set_len error")
            && err_a.contains("poisoned"),
        "{err_a}"
    );
    ops.take_events();
    let refused_a = store.append(key_a, "C\trid-a2").unwrap_err();
    assert!(refused_a.contains("poisoned"), "{refused_a}");
    assert!(ops.take_events().is_empty());

    // Case B: `write_and_sync` fails, `set_len` succeeds, rollback `sync_data` fails -> poisoned.
    let key_b = "rollback-sync-data.journal";
    store.append(key_b, "C\trid-b1").unwrap();
    ops.take_events();
    ops.arm_sync_data_error("injected rollback sync_data error");
    let err_b = store
        .append_with(key_b, |file| {
            file.write_all(b"partial")?;
            Err(std::io::Error::other("injected write fail b"))
        })
        .unwrap_err();
    assert!(
        err_b.contains("injected write fail b")
            && err_b.contains("injected rollback sync_data error")
            && err_b.contains("poisoned"),
        "{err_b}"
    );
    ops.take_events();
    let refused_b = store.append(key_b, "C\trid-b2").unwrap_err();
    assert!(refused_b.contains("poisoned"), "{refused_b}");
    assert!(ops.take_events().is_empty());

    // Case C: Poisoned `poisoned_keys` mutex fails closed on both `append` and `write`.
    let store_clone = std::sync::Arc::clone(&store);
    let _ = std::thread::spawn(move || {
        let _guard = store_clone.poisoned_keys.lock().unwrap();
        panic!("simulated mutex poison");
    })
    .join();
    ops.take_events();
    let err_append = store.append("fresh-after-mutex-poison", "x").unwrap_err();
    assert!(err_append.contains("lock is poisoned"), "{err_append}");
    let err_write = store.write("fresh-after-mutex-poison", "x\n").unwrap_err();
    assert!(err_write.contains("lock is poisoned"), "{err_write}");
    assert!(
        ops.take_events().is_empty(),
        "mutex-poisoned store must fail closed before side effects"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
