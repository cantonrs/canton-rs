//! Where a node keeps what has to survive a restart (G11, S-LOCAL-006): its identity, the contract set journal, the topology journal, where it
//! stopped reading and the contracts it can exercise. The node asks a [`StateStore`] for four things and does not know whether the answer comes
//! from a directory or from a PostgreSQL database.
//!
//! [CANTON-NOTE: SEMANTICS] The unit is a **line of text** under a **key**: `append` adds one line durably (it has been written to disk, or the
//! database committed it, when it returns), `read` gives the lines back in the order they were appended, `write` replaces everything under the
//! key at once (a crash leaves the old content or the new one, never half of it), and `create_new` writes only if the key has nothing yet (an
//! identity is never overwritten). A file's incomplete last line (the process died while writing it) is the caller's to ignore: it has no
//! trailing newline in `read`'s text.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub trait StateStore: Send + Sync {
    /// The text under `key` (each appended line ends with a newline), or `None` when nothing was ever written there.
    fn read(&self, key: &str) -> Result<Option<String>, String>;
    /// Replaces everything under `key` with `text` (which holds whole lines).
    fn write(&self, key: &str, text: &str) -> Result<(), String>;
    /// Adds one line (without its newline) under `key`, durably.
    fn append(&self, key: &str, line: &str) -> Result<(), String>;
    /// Writes `text` under `key` only if there is nothing under it; `Ok(false)` when there was.
    fn create_new(&self, key: &str, text: &str) -> Result<bool, String>;
    /// Where this store keeps things, for messages.
    fn describe(&self) -> String;
}

/// Low-level file and directory durability operations used by [`FileStore`].
///
/// [CANTON-NOTE: WHY] Routing `FileStore`'s durability barriers (`write_all`, `sync_all`,
/// `sync_data`, `set_len`, `rename`, `remove_file`, `sync_dir`) through one private trait lets
/// unit tests observe exact call ordering and inject rollback or directory-fsync failures directly
/// through `StateStore::write` and `StateStore::append` without duplicating any production code
/// path, while non-test builds dispatch statically to `RealFsOps` with zero extra fields.
trait FsOps: Send + Sync {
    fn write_all(&self, _path: &Path, file: &mut std::fs::File, buf: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        file.write_all(buf)
    }

    fn sync_all(&self, _path: &Path, file: &std::fs::File) -> std::io::Result<()> {
        file.sync_all()
    }

    fn sync_data(&self, _path: &Path, file: &std::fs::File) -> std::io::Result<()> {
        file.sync_data()
    }

    fn set_len(&self, _path: &Path, file: &std::fs::File, size: u64) -> std::io::Result<()> {
        file.set_len(size)
    }

    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        std::fs::rename(from, to)
    }

    fn remove_file(&self, path: &Path) -> std::io::Result<()> {
        std::fs::remove_file(path)
    }

    fn sync_dir(&self, dir: &Path) -> std::io::Result<()> {
        sync_dir(dir)
    }
}

struct RealFsOps;

impl FsOps for RealFsOps {}

/// A directory: one file for each key.
///
/// [CANTON-NOTE: INVARIANT] Per-key rollback-failure poison (`poisoned_keys`) ensures fail-closed
/// durability: if `append_with` fails to truncate a partial write back to `orig_len` via `set_len`
/// (or fails to `sync_data` the rollback), every subsequent `append` on that key is refused before
/// touching disk so a new `\n`-terminated record can never concatenate onto an unterminated corrupt
/// tail. Recovery requires an atomic `write` whose temp-file `sync_all` and `rename` succeed: once
/// `rename(&tmp, &path)` replaces the inode with a clean `sync_all()`'d file, the append-tail
/// poison is cleared before parent-directory `sync_dir` (which still returns a durability `Err` if
/// `sync_dir` fails). If the poison-state mutex itself is poisoned, both `append` and `write` fail
/// closed before side effects.
pub struct FileStore {
    dir: PathBuf,
    poisoned_keys: Mutex<BTreeMap<String, String>>,
    #[cfg(test)]
    ops: Arc<dyn FsOps>,
}

impl FileStore {
    pub fn new(dir: &Path) -> Result<Arc<Self>, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Arc::new(Self {
            dir: dir.to_path_buf(),
            poisoned_keys: Mutex::new(BTreeMap::new()),
            #[cfg(test)]
            ops: Arc::new(RealFsOps),
        }))
    }

    #[cfg(test)]
    fn with_ops(dir: &Path, ops: Arc<dyn FsOps>) -> Result<Arc<Self>, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Arc::new(Self {
            dir: dir.to_path_buf(),
            poisoned_keys: Mutex::new(BTreeMap::new()),
            ops,
        }))
    }

    #[cfg(not(test))]
    fn fs_ops(&self) -> &'static RealFsOps {
        &RealFsOps
    }

    #[cfg(test)]
    fn fs_ops(&self) -> &dyn FsOps {
        self.ops.as_ref()
    }

    fn path(&self, key: &str) -> PathBuf {
        self.dir.join(key)
    }

    /// Randomized sibling temporary file path (`<key>.<pid>.<rand>.tmp`) used for atomic
    /// replacement of `path` (`RT-035`: eliminates predictable `<key>.tmp` symlink races).
    fn temp_path(path: &Path) -> PathBuf {
        let mut tmp = path.as_os_str().to_os_string();
        tmp.push(format!(".{}.{}.tmp", std::process::id(), random_hex_16()));
        PathBuf::from(tmp)
    }

    fn parent_dir<'a>(&'a self, path: &'a Path) -> &'a Path {
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(&self.dir)
    }

    fn ensure_append_allowed(&self, key: &str) -> Result<(), String> {
        let guard = self
            .poisoned_keys
            .lock()
            .map_err(|_| "FileStore poison-state lock is poisoned; refusing append".to_string())?;
        if let Some(reason) = guard.get(key) {
            return Err(format!(
                "append refused for poisoned key {key:?} (previous rollback failed: {reason}); recover via atomic write"
            ));
        }
        Ok(())
    }

    fn ensure_poison_lock_healthy(&self) -> Result<(), String> {
        let _guard = self
            .poisoned_keys
            .lock()
            .map_err(|_| "FileStore poison-state lock is poisoned; refusing write".to_string())?;
        Ok(())
    }

    fn record_poison(&self, key: &str, reason: String) {
        if let Ok(mut guard) = self.poisoned_keys.lock() {
            guard.insert(key.to_string(), reason);
        }
    }

    fn clear_poison(&self, key: &str) -> Result<(), String> {
        let mut guard = self
            .poisoned_keys
            .lock()
            .map_err(|_| "FileStore poison-state lock is poisoned".to_string())?;
        guard.remove(key);
        Ok(())
    }

    fn rollback_append(
        &self,
        key: &str,
        path: &Path,
        file: &std::fs::File,
        orig_len: u64,
        stage: &str,
        orig_err: std::io::Error,
    ) -> String {
        if let Err(truncate_err) = self.fs_ops().set_len(path, file, orig_len) {
            let reason = format!(
                "{stage} failed ({orig_err}); rollback set_len({orig_len}) failed ({truncate_err})"
            );
            self.record_poison(key, reason.clone());
            return format!("{reason}; key {key:?} poisoned against further appends");
        }
        if let Err(sync_err) = self.fs_ops().sync_data(path, file) {
            let reason = format!(
                "{stage} failed ({orig_err}); rollback sync_data after set_len({orig_len}) failed ({sync_err})"
            );
            self.record_poison(key, reason.clone());
            return format!("{reason}; key {key:?} poisoned against further appends");
        }
        orig_err.to_string()
    }

    /// Writes a replacement file to a sibling `.tmp` path via `write_and_sync`, atomically
    /// renames it over `key`, and fsyncs the parent directory.
    ///
    /// [CANTON-NOTE: INVARIANT] Crash durability of journal compaction
    /// (`stored-unassignments.journal`, `ledger.journal`) requires both `file.sync_all()` on the
    /// temporary file before `rename` and `sync_dir` on the parent directory after `rename`.
    /// Without temp-file `sync_all`, a power loss can commit the rename while the new inode's
    /// data blocks are still unwritten, leaving a zero-byte journal and wiping durable
    /// `completed_assignments` (defeating U-60 replay protection) or ACS entries. Without
    /// parent-directory `sync_all`, the directory entry swap itself is not crash-durable on
    /// return. Any failure before or during `rename` removes the sibling `.tmp` file best-effort
    /// so stale temporary files do not linger. Once `rename(&tmp, &path)` succeeds, the new inode
    /// is already live at `path` (and `tmp` no longer exists); we immediately clear any prior
    /// append-rollback poison for `key` because `path` now points to a freshly `sync_all()`'d clean
    /// file with no unterminated tail. If the subsequent `sync_dir` fails, we MUST NOT unlink
    /// `path` or `tmp`, and instead return an error explaining that the live rename completed while
    /// parent-directory durability `fsync` failed.
    #[doc(hidden)]
    pub fn write_atomic_with<F>(&self, key: &str, write_and_sync: F) -> Result<(), String>
    where
        F: FnOnce(&mut std::fs::File) -> std::io::Result<()>,
    {
        self.write_atomic_with_path(key, |_, file| write_and_sync(file))
    }

    fn write_atomic_with_path<F>(&self, key: &str, write_and_sync: F) -> Result<(), String>
    where
        F: FnOnce(&Path, &mut std::fs::File) -> std::io::Result<()>,
    {
        self.ensure_poison_lock_healthy()?;
        let path = self.path(key);
        // [CANTON-NOTE: DEFENSIVE] RT-035: Refuse writing over a pre-existing symlink at the
        // destination path, and create the sibling temp file with a randomized name,
        // `create_new(true)` (`O_CREAT | O_EXCL` never follows symlinks), and `0o600` mode.
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing atomic write over symlink destination {}",
                    path.display()
                ));
            }
        }
        let tmp = Self::temp_path(&path);
        let write_result: std::io::Result<()> = (|| {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp)?;
            write_and_sync(&tmp, &mut file)
        })();
        if let Err(e) = write_result {
            let _ = self.fs_ops().remove_file(&tmp);
            return Err(e.to_string());
        }
        if let Err(e) = self.fs_ops().rename(&tmp, &path) {
            let _ = self.fs_ops().remove_file(&tmp);
            return Err(e.to_string());
        }
        // [CANTON-NOTE: INVARIANT] U-67: once `rename(&tmp, &path)` succeeds, `path` already
        // points to a freshly `sync_all()`'d clean file with no unterminated tail; clear any prior
        // append-tail poison before `sync_dir(parent)` so a directory-fsync error still surfaces
        // durability uncertainty without leaving subsequent appends permanently wedged.
        self.clear_poison(key)?;
        let parent = self.parent_dir(&path);
        self.fs_ops().sync_dir(parent).map_err(|e| {
            format!(
                "atomic rename to {} completed on live path, but parent directory fsync ({}) failed; crash durability of directory entry is unconfirmed: {e}",
                path.display(),
                parent.display()
            )
        })
    }

    /// Appends one record to `key` via `write_and_sync`, rolling back any partial bytes on error.
    ///
    /// [CANTON-NOTE: INVARIANT] Fail-closed journal loaders (`open_stored_unassignments`,
    /// `Ledger::open_in`) reject any `\n`-terminated corrupt line on restart. If a mid-record
    /// write or `sync_data` error (such as `ENOSPC` or a transient I/O failure) left an
    /// unterminated fragment on disk while the process stayed alive, the next `append` would
    /// concatenate onto that fragment and terminate it with `\n`, producing a permanent corrupt
    /// line. Capturing `orig_len` before writing and truncating back via `set_len(orig_len)` +
    /// `sync_data()` on error guarantees clean line boundaries across recoverable I/O failures.
    /// If rollback itself fails (`set_len` or rollback `sync_data` returns an error), the key is
    /// poisoned so every subsequent `append` fails closed until an atomic `write` succeeds through
    /// `rename(&tmp, &path)`.
    #[doc(hidden)]
    pub fn append_with<F>(&self, key: &str, write_and_sync: F) -> Result<(), String>
    where
        F: FnOnce(&mut std::fs::File) -> std::io::Result<()>,
    {
        self.ensure_append_allowed(key)?;
        let path = self.path(key);
        let existed = path.exists();
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| e.to_string())?;
        let orig_len = file.metadata().map_err(|e| e.to_string())?.len();
        if let Err(e) = write_and_sync(&mut file) {
            return Err(self.rollback_append(key, &path, &file, orig_len, "append write/sync", e));
        }
        // [CANTON-NOTE: WHY] Sync the parent directory on first commit to a newly created OR
        // previously 0-byte file: if an earlier append on a brand-new key failed after
        // `OpenOptions::create(true)` and rolled back to 0 bytes, `path.exists()` is already true
        // on the retry, so checking `orig_len == 0` ensures the directory entry is still fsynced.
        if !existed || orig_len == 0 {
            if let Err(e) = self.fs_ops().sync_dir(self.parent_dir(&path)) {
                return Err(self.rollback_append(
                    key,
                    &path,
                    &file,
                    orig_len,
                    "parent directory fsync",
                    e,
                ));
            }
        }
        Ok(())
    }
}

/// Generates 16 random hex characters (64 bits) seeded once from OS entropy (`/dev/urandom` on
/// Unix) and mixed with a monotonic counter via SHA-256 so temp filenames and PG idempotency IDs
/// are unpredictable (`RT-035`) without opening `/dev/urandom` on every atomic write.
fn random_hex_16() -> String {
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::OnceLock;
    static SEED: OnceLock<[u8; 32]> = OnceLock::new();
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seed = SEED.get_or_init(|| {
        let mut buf = [0u8; 32];
        let mut got_os = false;
        #[cfg(unix)]
        {
            use std::io::Read;
            if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
                if f.read_exact(&mut buf).is_ok() {
                    got_os = true;
                }
            }
        }
        if !got_os {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let mut h = Sha256::new();
            h.update(std::process::id().to_le_bytes());
            h.update(now.to_le_bytes());
            buf.copy_from_slice(&h.finalize());
        }
        buf
    });
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h = Sha256::new();
    h.update(seed);
    h.update(std::process::id().to_le_bytes());
    h.update(seq.to_le_bytes());
    let digest = h.finalize();
    hex::encode(&digest[..8])
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

impl StateStore for FileStore {
    fn read(&self, key: &str) -> Result<Option<String>, String> {
        match std::fs::read_to_string(self.path(key)) {
            Ok(t) => Ok(Some(t)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    fn write(&self, key: &str, text: &str) -> Result<(), String> {
        self.write_atomic_with_path(key, |tmp, file| {
            self.fs_ops().write_all(tmp, file, text.as_bytes())?;
            self.fs_ops().sync_all(tmp, file)
        })
    }

    fn append(&self, key: &str, line: &str) -> Result<(), String> {
        let path = self.path(key);
        let mut buf = Vec::with_capacity(line.len() + 1);
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
        self.append_with(key, |file| {
            self.fs_ops().write_all(&path, file, &buf)?;
            self.fs_ops().sync_data(&path, file)
        })
    }

    fn create_new(&self, key: &str, text: &str) -> Result<bool, String> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        // the keys of an identity are private: readable by the owner only
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.path(key))
        {
            Ok(mut file) => {
                file.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
                file.sync_all().map_err(|e| e.to_string())?;
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e.to_string()),
        }
    }

    fn describe(&self) -> String {
        format!("directory {}", self.dir.display())
    }
}

#[cfg(feature = "postgres")]
pub use pg::PgStore;

#[cfg(feature = "postgres")]
mod pg {
    use super::StateStore;
    use postgres::Client;
    use std::sync::mpsc::{channel, Sender};
    use std::sync::{Arc, Mutex};

    /// What the connection's thread is asked to do, with where to send the answer.
    enum Op {
        Read(String, Sender<Result<Option<String>, String>>),
        Write(String, String, Sender<Result<(), String>>),
        Append(String, String, Sender<Result<(), String>>),
        CreateNew(String, String, Sender<Result<bool, String>>),
        Stop,
    }

    /// A PostgreSQL database: the lines of every key of one named node in the table `canton_rs_state` (name, key, sequence number, line).
    ///
    /// [CANTON-NOTE: SEMANTICS] One node of a name runs at a time: the store holds a **session advisory lock** on the name for as long as it
    /// lives, and a second process that opens the same name is refused (the database is one place, so two writers would interleave lines).
    /// The lock goes with the connection: a node that dies releases it.
    ///
    /// [CANTON-NOTE: WHY] The connection lives on a **thread of its own** and the store talks to it through a channel. The synchronous client
    /// runs a runtime of its own, and calling it from a thread that is already inside an asynchronous runtime (the sequencer's request handlers)
    /// panics; dropping it there panics too. A call waits for its answer, as a write to a file does.
    ///
    /// [CANTON-NOTE: LIMITATION] The connection is plain (no TLS); the node-wide `pgconn` settings of the official configuration are not read.
    pub struct PgStore {
        tx: Mutex<Sender<Op>>,
        handle: Mutex<Option<std::thread::JoinHandle<()>>>,
        target: String,
        name: String,
    }

    fn lock_key(name: &str) -> String {
        format!("canton_rs_state:{name}")
    }

    /// How long a call waits for the database to come back before it fails (`CANTON_RS_STATE_PG_RETRY_SECONDS`, 60 by default).
    ///
    /// [CANTON-NOTE: SEMANTICS] The official participant survives a 20-second outage of its database and answers again 12 to 14 seconds after the
    /// database is back (measured, `tests/oracle/db-failover`). A journal write cannot be dropped or answered later than the caller can wait,
    /// so a call **waits** for the connection, retrying with a growing pause, rather than failing at once.
    fn retry_policy() -> crate::pgconn::RetryPolicy {
        crate::pgconn::RetryPolicy::from_env()
    }

    /// Why a connection could not be made: invalid configuration (fail closed immediately),
    /// the name is taken (the lock is gone for good), or the database is not there (try again).
    enum ConnectFailure {
        InvalidConfig(String),
        Taken(String),
        Unreachable(String),
    }

    fn open_connection(url: &str, name: &str, lock: bool) -> Result<Client, ConnectFailure> {
        let unreachable = |e: String| ConnectFailure::Unreachable(e);
        // [CANTON-NOTE: DEFENSIVE] RT-035: Always parse the PostgreSQL URL via `PgTarget` so
        // `sslmode`/`sslrootcert` TLS requirements are honored; never fall back silently to
        // plaintext `Client::connect(url, NoTls)` on parse failure.
        let target =
            crate::pgconn::PgTarget::from_url_or_jdbc(url, None, None, None).map_err(|e| {
                ConnectFailure::InvalidConfig(format!(
                    "invalid PostgreSQL state-store URL (refusing plaintext NoTls fallback): {e}"
                ))
            })?;
        // Perform fresh per-attempt DNS resolution so RDS DNS flips are observed on every reconnect.
        let ips = crate::pgconn::resolve_fresh_hostaddrs(&target.host, target.port)
            .map_err(|e| unreachable(format!("cannot resolve the database: {e}")))?;
        let mut last_err = String::new();
        let mut connected = None;
        for ip in ips {
            let mut attempt = target.clone();
            attempt.hostaddr = Some(ip);
            match crate::pgconn::connect(&attempt) {
                Ok(c) => {
                    connected = Some(c);
                    break;
                }
                Err(e) => last_err = e,
            }
        }
        let mut client = connected
            .ok_or_else(|| unreachable(format!("cannot connect to the database: {last_err}")))?;
        client
            // [CANTON-NOTE: WHY] Two nodes that start together both find the table missing and both create it; the second fails on the
            // catalog's unique index. The creation runs under a lock of its own.
            // [CANTON-NOTE: INVARIANT] RT-035: `op_id` + partial unique index make retried
            // `Op::Append` inserts idempotent across post-commit TCP drops while preserving full
            // backwards compatibility with legacy rows (`op_id IS NULL`).
            .batch_execute(
                "BEGIN;
                 SELECT pg_advisory_xact_lock(hashtext('canton_rs_state:schema'));
                 CREATE TABLE IF NOT EXISTS canton_rs_state (
                     name text NOT NULL,
                     key text NOT NULL,
                     seq bigserial,
                     line text NOT NULL,
                     op_id text,
                     PRIMARY KEY (name, key, seq));
                 ALTER TABLE canton_rs_state ADD COLUMN IF NOT EXISTS op_id text;
                 CREATE UNIQUE INDEX IF NOT EXISTS canton_rs_state_op_id_uq
                     ON canton_rs_state (name, key, op_id) WHERE op_id IS NOT NULL;
                 COMMIT;",
            )
            .map_err(|e| unreachable(e.to_string()))?;
        // [CANTON-NOTE: INVARIANT] PostgreSQL advisory locks are database-wide, so qualifying the lock key
        // by `current_schema()` enforces single-writer exclusion within a schema while allowing isolated
        // instance schemas (`<name>-state`) to run concurrently on the same database.
        let held: bool = !lock
            || client
                .query_one(
                    "SELECT pg_try_advisory_lock(hashtext(COALESCE(current_schema(), 'public') || ':' || $1))",
                    &[&lock_key(name)],
                )
                .map_err(|e| unreachable(e.to_string()))?
                .get(0);
        if !held {
            return Err(ConnectFailure::Taken(format!(
                "another process holds the state {name:?} in this database: one node of a name runs at a time"
            )));
        }
        Ok(client)
    }

    /// The connection of a store and what it takes to keep it.
    struct Conn {
        client: Option<Client>,
        url: String,
        name: String,
        lock: bool,
        /// Set once the name was taken by another process while the connection was down: the state is not ours to write any more.
        lost: Option<String>,
    }

    impl Conn {
        /// A connection that is open, made again (with the name's lock taken again) if the database went away and came back.
        ///
        /// [CANTON-NOTE: SEMANTICS] The session lock goes with the connection, so after a reconnect it is taken again; a name another process
        /// took in between is **lost for good** (the official node treats a lock it cannot keep the same way): every later call fails with
        /// that reason instead of writing lines beside another node's.
        fn client(&mut self) -> Result<&mut Client, String> {
            if let Some(why) = &self.lost {
                return Err(why.clone());
            }
            if self.client.as_ref().is_some_and(|c| c.is_closed()) {
                self.client = None;
            }
            if self.client.is_none() {
                let policy = retry_policy();
                let deadline = std::time::Instant::now() + policy.max_elapsed;
                let mut pause = policy.initial_backoff;
                loop {
                    match open_connection(&self.url, &self.name, self.lock) {
                        Ok(client) => {
                            self.client = Some(client);
                            break;
                        }
                        Err(ConnectFailure::InvalidConfig(why)) => {
                            return Err(why);
                        }
                        Err(ConnectFailure::Taken(why)) => {
                            let why = format!("the state was taken by another process while the connection was down: {why}");
                            self.lost = Some(why.clone());
                            return Err(why);
                        }
                        Err(ConnectFailure::Unreachable(why)) => {
                            if std::time::Instant::now() >= deadline {
                                return Err(why);
                            }
                            let remaining =
                                deadline.saturating_duration_since(std::time::Instant::now());
                            std::thread::sleep(pause.min(remaining));
                            pause = policy.next_backoff(pause);
                        }
                    }
                }
            }
            Ok(self.client.as_mut().expect("connected above"))
        }

        /// Runs `f`, and again on a new connection when the connection went away under it.
        ///
        /// [CANTON-NOTE: LIMITATION] An `append` whose connection dies after the database committed it and before the answer arrived is run
        /// again and its line is there twice (at least once, not exactly once).
        fn with_retry<T>(
            &mut self,
            mut f: impl FnMut(&mut Client) -> Result<T, String>,
        ) -> Result<T, String> {
            let deadline = std::time::Instant::now() + retry_policy().max_elapsed;
            loop {
                let client = self.client()?;
                match f(client) {
                    Ok(v) => return Ok(v),
                    Err(e) => {
                        let gone = self.client.as_ref().is_none_or(|c| c.is_closed());
                        if !gone || std::time::Instant::now() >= deadline {
                            return Err(e);
                        }
                        self.client = None;
                    }
                }
            }
        }
    }

    fn run(conn: &mut Conn, op: Op) -> bool {
        let name = conn.name.clone();
        match op {
            Op::Read(key, reply) => {
                let _ = reply.send(conn.with_retry(|c| read(c, &name, &key)));
            }
            Op::Write(key, text, reply) => {
                let _ = reply.send(conn.with_retry(|c| write(c, &name, &key, &text)));
            }
            Op::Append(key, line, reply) => {
                // [CANTON-NOTE: INVARIANT] RT-035: Mint one idempotency `op_id` before the retry
                // loop so re-executing after a post-commit TCP drop hits `ON CONFLICT DO NOTHING`
                // instead of inserting a duplicate journal line.
                let op_id = format!("{}-{}", std::process::id(), super::random_hex_16());
                let _ = reply.send(conn.with_retry(|c| {
                    c.execute(
                        "INSERT INTO canton_rs_state (name, key, line, op_id) VALUES ($1, $2, $3, $4) \
                         ON CONFLICT (name, key, op_id) WHERE op_id IS NOT NULL DO NOTHING",
                        &[&name, &key, &line, &op_id],
                    )
                    .map(|_| ())
                    .map_err(|e| e.to_string())
                }));
            }
            Op::CreateNew(key, text, reply) => {
                let _ = reply.send(conn.with_retry(|c| create_new(c, &name, &key, &text)));
            }
            Op::Stop => return false,
        }
        true
    }

    fn read(client: &mut Client, name: &str, key: &str) -> Result<Option<String>, String> {
        let rows = client
            .query(
                "SELECT line FROM canton_rs_state WHERE name = $1 AND key = $2 ORDER BY seq",
                &[&name, &key],
            )
            .map_err(|e| e.to_string())?;
        if rows.is_empty() {
            return Ok(None);
        }
        let mut text = String::new();
        for row in rows {
            text.push_str(row.get::<_, &str>(0));
            text.push('\n');
        }
        Ok(Some(text))
    }

    fn write(client: &mut Client, name: &str, key: &str, text: &str) -> Result<(), String> {
        let mut tx = client.transaction().map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM canton_rs_state WHERE name = $1 AND key = $2",
            &[&name, &key],
        )
        .map_err(|e| e.to_string())?;
        for line in text.lines() {
            tx.execute(
                "INSERT INTO canton_rs_state (name, key, line) VALUES ($1, $2, $3)",
                &[&name, &key, &line],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())
    }

    fn create_new(client: &mut Client, name: &str, key: &str, text: &str) -> Result<bool, String> {
        let mut tx = client.transaction().map_err(|e| e.to_string())?;
        let exists: bool = tx
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM canton_rs_state WHERE name = $1 AND key = $2)",
                &[&name, &key],
            )
            .map_err(|e| e.to_string())?
            .get(0);
        if exists {
            return Ok(false);
        }
        for line in text.lines() {
            tx.execute(
                "INSERT INTO canton_rs_state (name, key, line) VALUES ($1, $2, $3)",
                &[&name, &key, &line],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(true)
    }

    impl PgStore {
        pub fn connect(url: &str, name: &str) -> Result<Arc<Self>, String> {
            Self::open(url, name, true)
        }

        /// Opens the state `name` **without** taking its lock: for reading what another node of the name keeps (the synchronizer's keys, which
        /// the mediator reads from the sequencer's state), never for writing it.
        pub fn connect_unlocked(url: &str, name: &str) -> Result<Arc<Self>, String> {
            Self::open(url, name, false)
        }

        fn open(url: &str, name: &str, lock: bool) -> Result<Arc<Self>, String> {
            let (tx, rx) = channel::<Op>();
            let (ready_tx, ready_rx) = channel::<Result<(), String>>();
            let (url_owned, name_owned) = (url.to_string(), name.to_string());
            let handle = std::thread::spawn(move || {
                // the first connection is made at once: a database that is not there when the node starts is the operator's to see
                match open_connection(&url_owned, &name_owned, lock) {
                    Err(
                        ConnectFailure::InvalidConfig(e)
                        | ConnectFailure::Taken(e)
                        | ConnectFailure::Unreachable(e),
                    ) => {
                        let _ = ready_tx.send(Err(e));
                    }
                    Ok(client) => {
                        let _ = ready_tx.send(Ok(()));
                        let mut conn = Conn {
                            client: Some(client),
                            url: url_owned,
                            name: name_owned,
                            lock,
                            lost: None,
                        };
                        while let Ok(op) = rx.recv() {
                            if !run(&mut conn, op) {
                                break;
                            }
                        }
                    }
                }
            });
            ready_rx
                .recv()
                .map_err(|_| "the database thread stopped".to_string())??;
            Ok(Arc::new(Self {
                tx: Mutex::new(tx),
                handle: Mutex::new(Some(handle)),
                target: url.rsplit('@').next().unwrap_or(url).to_string(),
                name: name.to_string(),
            }))
        }

        fn ask<T>(&self, make: impl FnOnce(Sender<Result<T, String>>) -> Op) -> Result<T, String> {
            let (reply_tx, reply_rx) = channel();
            self.tx
                .lock()
                .map_err(|_| "the database connection is poisoned".to_string())?
                .send(make(reply_tx))
                .map_err(|_| "the database thread stopped".to_string())?;
            reply_rx
                .recv()
                .map_err(|_| "the database thread stopped".to_string())?
        }
    }

    impl Drop for PgStore {
        fn drop(&mut self) {
            if let Ok(tx) = self.tx.lock() {
                let _ = tx.send(Op::Stop);
            }
            if let Ok(mut h) = self.handle.lock() {
                if let Some(h) = h.take() {
                    let _ = h.join();
                }
            }
        }
    }

    impl StateStore for PgStore {
        fn read(&self, key: &str) -> Result<Option<String>, String> {
            self.ask(|r| Op::Read(key.to_string(), r))
        }

        fn write(&self, key: &str, text: &str) -> Result<(), String> {
            self.ask(|r| Op::Write(key.to_string(), text.to_string(), r))
        }

        fn append(&self, key: &str, line: &str) -> Result<(), String> {
            self.ask(|r| Op::Append(key.to_string(), line.to_string(), r))
        }

        fn create_new(&self, key: &str, text: &str) -> Result<bool, String> {
            self.ask(|r| Op::CreateNew(key.to_string(), text.to_string(), r))
        }

        fn describe(&self) -> String {
            format!("database {} (state {:?})", self.target, self.name)
        }
    }
}

#[cfg(test)]
mod tests;
