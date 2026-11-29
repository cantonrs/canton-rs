//! Ephemeral snapshot-fork lifecycle guard, POSIX `SIGINT`/`SIGTERM` signal trap, and
//! non-overlapping non-hub port-offset allocator (`S-SIM-009`, `F-03`, `F-A3`).
//!
//! [CANTON-NOTE: INVARIANT]
//! - `SignalTrapGuard` installs a POSIX `sigaction` handler for `SIGINT` and `SIGTERM` that ONLY
//!   performs async-signal-safe operations (atomic signal recording + `libc::kill(-pgid, SIGTERM)`
//!   on the active ephemeral fork worker process group).
//! - `EphemeralForkGuard` tears down ALL ephemeral processes (`daemon down` -> `SIGTERM -pgid` ->
//!   `SIGKILL -pgid` -> `cleanup_stale_pids`), drops any ephemeral PostgreSQL schema, and deletes
//!   the entire `0700` temporary parent directory on EVERY exit path (normal, rejected, error, or
//!   signal interruption).

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rand::RngCore;

use crate::commands::exit_code::{exit_with_message, EXIT_PREFLIGHT};
use crate::commands::port_plan::port_window;
use crate::commands::supervisor::cli::{cmd_down_with_writer, DownArgs, UpArgs};
use crate::commands::supervisor::doctor::checks::{detect_listening_ports, PROTECTED_HUB_PORTS};
use crate::commands::supervisor::doctor::resolve_doctor_plan;
use crate::commands::supervisor::ipc::socket_path;
use crate::commands::supervisor::process::{
    cleanup_stale_pids, current_exe_path, is_pid_alive, PidManifest,
};
use crate::commands::supervisor::registry::{
    instances_dir, instances_root, is_instance_alive, read_instance_record,
};
use crate::commands::supervisor::snapshot::{bundle, DaemonRecipe};
use crate::commands::supervisor::{
    DEFAULT_LOG_MAX_BYTES, DEFAULT_LOG_MAX_FILES, DEFAULT_TRACE_RATE_LIMIT,
};

/// Non-zero signal number (`SIGINT` / `SIGTERM`) captured by [`SignalTrapGuard`].
static SIGNAL_RECEIVED: AtomicI32 = AtomicI32::new(0);

/// Maximum concurrent ephemeral fork process-group slots tracked by the async-signal-safe handler (`RT-041`).
const MAX_ACTIVE_FORK_SLOTS: usize = 16;

/// Positive process group IDs (`pgid`) of currently running ephemeral fork supervisor workers.
///
/// [CANTON-NOTE: INVARIANT] Fixed-size atomic array so `handle_termination_signal` remains 100%
/// lock-free and POSIX async-signal-safe while preventing concurrent forks from clobbering each
/// other's PGID (`RT-041`).
static ACTIVE_FORK_PGIDS: [AtomicI32; MAX_ACTIVE_FORK_SLOTS] =
    [const { AtomicI32::new(0) }; MAX_ACTIVE_FORK_SLOTS];

struct SignalTrapState {
    refcount: usize,
    #[cfg(unix)]
    prev_sigint: Option<libc::sigaction>,
    #[cfg(unix)]
    prev_sigterm: Option<libc::sigaction>,
}

impl SignalTrapState {
    const fn new() -> Self {
        Self {
            refcount: 0,
            #[cfg(unix)]
            prev_sigint: None,
            #[cfg(unix)]
            prev_sigterm: None,
        }
    }
}

static SIGNAL_TRAP_STATE: Mutex<SignalTrapState> = Mutex::new(SignalTrapState::new());

/// Claims a free atomic PGID slot for `pgid`, returning its slot index.
pub(crate) fn register_active_fork_pgid(pgid: i32) -> Option<usize> {
    if pgid <= 0 {
        return None;
    }
    for (idx, slot) in ACTIVE_FORK_PGIDS.iter().enumerate() {
        if slot
            .compare_exchange(0, pgid, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return Some(idx);
        }
    }
    None
}

/// Releases a previously claimed PGID slot without touching any other concurrent fork's slot.
pub(crate) fn unregister_active_fork_pgid(slot_idx: Option<usize>) {
    if let Some(idx) = slot_idx {
        if let Some(slot) = ACTIVE_FORK_PGIDS.get(idx) {
            slot.store(0, Ordering::SeqCst);
        }
    }
}

#[cfg(unix)]
extern "C" fn handle_termination_signal(sig: libc::c_int) {
    SIGNAL_RECEIVED.store(sig, Ordering::SeqCst);
    for slot in &ACTIVE_FORK_PGIDS {
        let pgid = slot.load(Ordering::SeqCst);
        if pgid > 0 {
            // SAFETY: `libc::kill` is POSIX async-signal-safe; `-pgid` targets only an ephemeral
            // fork process group spawned with `setpgid(0, 0)`.
            unsafe {
                let _ = libc::kill(-pgid, libc::SIGTERM);
            }
        }
    }
}

/// RAII POSIX `SIGINT`/`SIGTERM` trap that records termination signals and immediately signals all
/// active ephemeral fork worker process groups so blocking waits unwind into deterministic cleanup.
///
/// [CANTON-NOTE: INVARIANT] Reference-counted under `SIGNAL_TRAP_STATE` so nested or concurrent
/// `install()`/`drop()` calls never clobber saved `sigaction` dispositions or lose active PGIDs (`RT-041`).
pub struct SignalTrapGuard {
    _private: (),
}

impl SignalTrapGuard {
    /// Installs `SIGINT` and `SIGTERM` traps (without `SA_RESTART`) on first active guard.
    pub fn install() -> Self {
        let mut state = SIGNAL_TRAP_STATE.lock().unwrap_or_else(|e| e.into_inner());
        if state.refcount == 0 {
            SIGNAL_RECEIVED.store(0, Ordering::SeqCst);
            #[cfg(unix)]
            {
                state.prev_sigint = install_unix_signal(libc::SIGINT);
                state.prev_sigterm = install_unix_signal(libc::SIGTERM);
            }
        }
        state.refcount += 1;
        Self { _private: () }
    }
}

impl Drop for SignalTrapGuard {
    fn drop(&mut self) {
        let mut state = SIGNAL_TRAP_STATE.lock().unwrap_or_else(|e| e.into_inner());
        state.refcount = state.refcount.saturating_sub(1);
        if state.refcount == 0 {
            #[cfg(unix)]
            {
                if let Some(prev) = state.prev_sigint.take() {
                    restore_unix_signal(libc::SIGINT, &prev);
                }
                if let Some(prev) = state.prev_sigterm.take() {
                    restore_unix_signal(libc::SIGTERM, &prev);
                }
            }
        }
    }
}

#[cfg(unix)]
fn install_unix_signal(sig: libc::c_int) -> Option<libc::sigaction> {
    // SAFETY: zero-initializing a POD C struct (`libc::sigaction`) is always valid.
    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
    act.sa_sigaction = handle_termination_signal as *const () as usize;
    act.sa_flags = 0;
    // SAFETY: `sigemptyset` initializes `act.sa_mask` in place.
    unsafe {
        libc::sigemptyset(&mut act.sa_mask);
    }
    // SAFETY: zero-initializing `prev` before passing to `sigaction`.
    let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: `sigaction` registers our async-signal-safe handler and saves the previous action.
    let rc = unsafe { libc::sigaction(sig, &act, &mut prev) };
    (rc == 0).then_some(prev)
}

#[cfg(unix)]
fn restore_unix_signal(sig: libc::c_int, prev: &libc::sigaction) {
    // SAFETY: restores the previously saved `libc::sigaction` for `sig`.
    unsafe {
        let _ = libc::sigaction(sig, prev, std::ptr::null_mut());
    }
}

/// Returns `Some(sig)` if `SIGINT` or `SIGTERM` has been delivered to this process.
pub fn received_signal() -> Option<i32> {
    let sig = SIGNAL_RECEIVED.load(Ordering::SeqCst);
    (sig != 0).then_some(sig)
}

/// Returns `Err(exit 128 + sig)` if `SIGINT` or `SIGTERM` was received.
pub fn check_interrupted() -> Result<(), String> {
    if let Some(sig) = received_signal() {
        let name = if sig == libc::SIGINT {
            "SIGINT"
        } else if sig == libc::SIGTERM {
            "SIGTERM"
        } else {
            "signal"
        };
        return Err(exit_with_message(
            128 + sig,
            format!("interrupted by {name}; ephemeral snapshot fork cleaned up"),
        ));
    }
    Ok(())
}

/// Sends a Unix signal to an entire process group (`-pgid`).
#[cfg(unix)]
pub fn signal_process_group(pgid: u32, sig: libc::c_int) -> bool {
    let Ok(raw) = i32::try_from(pgid) else {
        return false;
    };
    if raw <= 0 {
        return false;
    }
    // SAFETY: `-raw` delivers `sig` to the ephemeral fork process group created via `setpgid(0, 0)`.
    unsafe { libc::kill(-raw, sig) == 0 }
}

#[cfg(not(unix))]
pub fn signal_process_group(_pgid: u32, _sig: i32) -> bool {
    false
}

/// RAII guard owning an isolated ephemeral snapshot fork workspace, worker process group, and
/// optional ephemeral PostgreSQL schema (`F-03`, `F-A3`).
pub struct EphemeralForkGuard {
    tmp_parent: PathBuf,
    fork_state_dir: PathBuf,
    fork_name: String,
    worker: Option<Child>,
    worker_pgid: Option<u32>,
    pgid_slot: Option<usize>,
    ephemeral_pg: Option<(String, String)>,
    cleaned: bool,
}

impl EphemeralForkGuard {
    /// Creates a unique `0700` temporary parent directory under `std::env::temp_dir()`.
    pub fn new() -> Result<Self, String> {
        let mut nonce = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let nonce_hex = hex::encode(nonce);
        let pid = std::process::id();
        let tmp_parent = std::env::temp_dir().join(format!("canton-rs-simfork-{pid}-{nonce_hex}"));

        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(&tmp_parent).map_err(|e| {
            format!(
                "create ephemeral fork temp dir {}: {e}",
                tmp_parent.display()
            )
        })?;
        #[cfg(unix)]
        fs::set_permissions(&tmp_parent, fs::Permissions::from_mode(0o700)).map_err(|e| {
            let _ = fs::remove_dir_all(&tmp_parent);
            format!("chmod 0700 {}: {e}", tmp_parent.display())
        })?;

        let fork_state_dir = tmp_parent.join("fork-state");
        let fork_name = format!("simfork-{pid}-{}", &nonce_hex[..8]);
        Ok(Self {
            tmp_parent,
            fork_state_dir,
            fork_name,
            worker: None,
            worker_pgid: None,
            pgid_slot: None,
            ephemeral_pg: None,
            cleaned: false,
        })
    }

    pub fn fork_state_dir(&self) -> &Path {
        &self.fork_state_dir
    }

    pub fn fork_name(&self) -> &str {
        &self.fork_name
    }

    /// Registers an ephemeral PostgreSQL schema so teardown always drops it (`CASCADE`).
    pub fn set_ephemeral_pg(&mut self, pg_url: String, schema: String) {
        self.ephemeral_pg = Some((pg_url, schema));
    }

    /// Registers the spawned supervisor worker child process (running in process group `pgid == pid`).
    pub fn attach_worker(&mut self, child: Child) {
        let pid = child.id();
        unregister_active_fork_pgid(self.pgid_slot.take());
        if let Ok(raw) = i32::try_from(pid) {
            self.pgid_slot = register_active_fork_pgid(raw);
        }
        self.worker_pgid = Some(pid);
        self.worker = Some(child);
    }

    /// Returns `Some(status_desc)` if the worker process has already exited unexpectedly.
    pub fn check_worker_exited(&mut self) -> Option<String> {
        let worker = self.worker.as_mut()?;
        match worker.try_wait() {
            Ok(Some(status)) => Some(status.to_string()),
            _ => None,
        }
    }

    /// Deterministically shuts down the ephemeral daemon + child process group, drops any
    /// ephemeral PG schema, and deletes the temporary directory tree. Idempotent.
    pub fn teardown(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;

        let interrupted = received_signal().is_some();

        // Step 1: Attempt graceful `daemon down` over IPC when not interrupted and socket exists.
        if !interrupted && self.fork_state_dir.is_dir() && is_instance_alive(&self.fork_state_dir) {
            let down = DownArgs {
                name: None,
                state_dir: Some(self.fork_state_dir.clone()),
                timeout_secs: 5,
                clean_files: false,
                verbose: false,
            };
            let mut sink = io::sink();
            let _ = cmd_down_with_writer(&down, &mut sink);
            self.wait_worker_exit(Duration::from_secs(3));
        }

        // Step 2: Signal the entire worker process group (`SIGTERM` -> grace -> `SIGKILL`).
        if let Some(pgid) = self.worker_pgid {
            let _ = signal_process_group(pgid, libc::SIGTERM);
            self.wait_worker_and_manifest_exit(Duration::from_millis(1500));

            let still_running = self
                .worker
                .as_mut()
                .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
                || self.any_manifest_pid_alive();
            if still_running {
                let _ = signal_process_group(pgid, libc::SIGKILL);
                if let Some(ref mut child) = self.worker {
                    let _ = child.kill();
                }
                self.wait_worker_and_manifest_exit(Duration::from_secs(2));
            }
        }

        if let Some(ref mut child) = self.worker {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.worker = None;
        unregister_active_fork_pgid(self.pgid_slot.take());
        self.worker_pgid = None;

        // Step 3: Belt-and-suspenders stale PID cleanup from `daemon.pids.json`.
        if self.fork_state_dir.is_dir() {
            if let Ok(exe) = current_exe_path() {
                let _ = cleanup_stale_pids(&self.fork_state_dir, &exe, Duration::from_secs(2));
            }
            let sock = socket_path(&self.fork_state_dir);
            let _ = fs::remove_file(sock);
        }

        // Step 4: Drop ephemeral PostgreSQL schema if Postgres snapshot mode was used.
        if let Some((ref pg_url, ref schema)) = self.ephemeral_pg {
            let drop_sql = format!(
                "DROP SCHEMA IF EXISTS \"{}\" CASCADE",
                schema.replace('"', "\"\"")
            );
            let _ = bundle::exec_pg_ddl(pg_url, drop_sql);
        }

        // Step 5: Remove the entire temporary parent directory tree (with brief retry for OS fd release).
        for _ in 0..10 {
            if !self.tmp_parent.exists() && fs::symlink_metadata(&self.tmp_parent).is_err() {
                break;
            }
            if fs::remove_dir_all(&self.tmp_parent).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn wait_worker_exit(&mut self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            match self.worker.as_mut() {
                Some(child) => match child.try_wait() {
                    Ok(Some(_)) | Err(_) => return,
                    Ok(None) => std::thread::sleep(Duration::from_millis(25)),
                },
                None => return,
            }
        }
    }

    fn any_manifest_pid_alive(&self) -> bool {
        if !self.fork_state_dir.is_dir() {
            return false;
        }
        let manifest = PidManifest::load(&self.fork_state_dir);
        manifest
            .entries
            .iter()
            .any(|e| e.pid != 0 && e.pid != std::process::id() && is_pid_alive(e.pid))
    }

    fn wait_worker_and_manifest_exit(&mut self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let worker_done = match self.worker.as_mut() {
                Some(child) => matches!(child.try_wait(), Ok(Some(_)) | Err(_)),
                None => true,
            };
            if worker_done && !self.any_manifest_pid_alive() {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for EphemeralForkGuard {
    fn drop(&mut self) {
        self.teardown();
    }
}

/// Builds a read-only [`UpArgs`] targeting the sanitized unpacked snapshot recipe for pure port-plan probing.
fn build_probe_up_args(recipe_dir: &Path, recipe: &DaemonRecipe, candidate_offset: u16) -> UpArgs {
    let (file, config) = if recipe.mode == "mode_b" && recipe.manifest_file == "canton.conf" {
        (None, Some(recipe_dir.join("canton.conf")))
    } else {
        (Some(recipe_dir.join(&recipe.manifest_file)), None)
    };
    let bootstrap = recipe
        .bootstrap_file
        .as_deref()
        .and_then(|b| bundle::validate_safe_rel_path(b).ok())
        .map(|rel| recipe_dir.join(rel))
        .filter(|p| {
            fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        });
    // [CANTON-NOTE: DEFENSIVE] RT-039 + RT-040: never forward untrusted snapshot `official_write`,
    // `official_pg_addr`, `conf_auth_cert`, `dar`, `token_env`, `token_file`, or non-loopback `bind`.
    UpArgs {
        file,
        config,
        bootstrap,
        detach: false,
        name: None,
        state_dir: Some(recipe_dir.to_path_buf()),
        official_pg_addr: None,
        conf_auth_cert: None,
        dar: None,
        state_in_files: recipe.state_in_files,
        port_offset: Some(candidate_offset),
        same_identity: recipe.same_identity,
        official_write: false,
        strict_config: recipe.strict_config,
        log_encoder: ledger_json_api::canton_log::LogEncoder::Text,
        log_level: None,
        log_diagnostics: None,
        suppress_idle_polls: None,
        no_restart: true,
        metrics_port: Some(0),
        metrics_bind: "127.0.0.1".to_string(),
        observability: false,
        dev_auth: recipe.dev_auth,
        bind: "127.0.0.1".to_string(),
        log_max_bytes: DEFAULT_LOG_MAX_BYTES,
        log_max_files: DEFAULT_LOG_MAX_FILES,
        xray: recipe.xray,
        trace_rate_limit: DEFAULT_TRACE_RATE_LIMIT,
        shadow_verify: false,
        shadow_jvm_url: None,
        profile: recipe.profile.clone(),
        group: recipe.group.clone(),
        token_env: None,
        token_file: None,
        pg_url: None,
        worker: false,
    }
}

/// Reads registered named instances' port offsets (best-effort) so ephemeral forks steer clear of them.
fn collect_registered_offsets(original_offset: u16) -> Vec<u16> {
    let mut used = vec![original_offset];
    if let Ok(root) = instances_root() {
        let parent = instances_dir(&root);
        if parent.is_dir() {
            if let Ok(entries) = fs::read_dir(&parent) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let Ok(meta) = fs::symlink_metadata(&path) else {
                        continue;
                    };
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        continue;
                    }
                    if let Ok(Some(rec)) = read_instance_record(&path) {
                        used.push(rec.port_offset);
                    }
                }
            }
        }
    }
    used
}

/// Verifies a list of shifted base ports has zero overflows, zero privileged ports, zero internal
/// duplicates, zero protected hub port overlaps, and zero busy host listeners.
pub fn validate_candidate_ports(
    ports: &[Option<u16>],
    listening_probe: impl Fn(&[u16]) -> BTreeSet<u16>,
) -> Option<Vec<u16>> {
    let mut resolved = Vec::with_capacity(ports.len());
    let mut seen = BTreeSet::new();
    for entry in ports {
        let p = (*entry)?;
        if p < 1024 || PROTECTED_HUB_PORTS.contains(&p) || !seen.insert(p) {
            return None;
        }
        resolved.push(p);
    }
    if !listening_probe(&resolved).is_empty() {
        return None;
    }
    Some(resolved)
}

/// Allocates a free ephemeral `port_offset` for `recipe` whose shifted service endpoints never
/// overlap protected hub ports (`{3080, 3901, 6432, 6501, 6502}`), active listeners, or
/// registered named instances (`F-A1`, `F-A3`).
pub fn select_ephemeral_port_offset(
    recipe_dir: &Path,
    recipe: &DaemonRecipe,
) -> Result<u16, String> {
    let window = port_window();
    let used_offsets = collect_registered_offsets(recipe.port_offset);

    let overlaps_used = |cand: u16| -> bool {
        let cand_end = cand.saturating_add(window);
        used_offsets.iter().any(|&u| {
            let u_end = u.saturating_add(window);
            cand < u_end && u < cand_end
        })
    };

    // Build ordered candidate list: non-overlapping multiples of `W`, then other multiples of `W`,
    // then finer increments (`200`), and finally `0` only if nothing else fits in `u16`.
    let mut preferred = Vec::new();
    let mut secondary = Vec::new();
    for k in 1u16..=60 {
        let Some(off) = k.checked_mul(window) else {
            break;
        };
        if overlaps_used(off) {
            secondary.push(off);
        } else {
            preferred.push(off);
        }
    }
    for fine in [200u16, 400, 600, 800, 1200, 1400, 1600, 1800] {
        secondary.push(fine);
    }

    let mut tried = BTreeSet::new();
    for candidate in preferred.into_iter().chain(secondary) {
        if !tried.insert(candidate) {
            continue;
        }
        let probe_args = build_probe_up_args(recipe_dir, recipe, candidate);
        let Ok(plan) = resolve_doctor_plan(&probe_args, None) else {
            continue;
        };
        let port_opts: Vec<Option<u16>> = plan.ports.iter().map(|e| e.resolved).collect();
        if validate_candidate_ports(&port_opts, detect_listening_ports).is_some() {
            return Ok(candidate);
        }
    }

    Err(exit_with_message(
        EXIT_PREFLIGHT,
        "unable to allocate a free non-hub port offset for ephemeral snapshot fork",
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;

    use super::{validate_candidate_ports, EphemeralForkGuard};
    use crate::commands::supervisor::doctor::checks::PROTECTED_HUB_PORTS;

    #[test]
    fn validate_candidate_ports_rejects_hub_ports_overflow_and_busy_listeners() {
        // Every protected hub port must be rejected.
        for hub in PROTECTED_HUB_PORTS {
            assert!(
                validate_candidate_ports(&[Some(43_000), Some(hub)], |_| BTreeSet::new()).is_none(),
                "must reject hub port {hub}"
            );
        }
        // Overflow (`None`), privileged (`< 1024`), duplicate, and busy listeners must fail.
        assert!(validate_candidate_ports(&[Some(43_000), None], |_| BTreeSet::new()).is_none());
        assert!(validate_candidate_ports(&[Some(80)], |_| BTreeSet::new()).is_none());
        assert!(
            validate_candidate_ports(&[Some(43_000), Some(43_000)], |_| BTreeSet::new()).is_none()
        );
        assert!(
            validate_candidate_ports(&[Some(43_000), Some(43_100)], |_| {
                BTreeSet::from([43_100])
            })
            .is_none()
        );

        // Clean ports pass.
        assert_eq!(
            validate_candidate_ports(&[Some(43_000), Some(43_100)], |_| BTreeSet::new()),
            Some(vec![43_000, 43_100])
        );
    }

    #[test]
    fn ephemeral_fork_guard_creates_0700_dir_and_removes_on_drop() {
        let dir_path = {
            let guard = EphemeralForkGuard::new().expect("create guard");
            let parent = guard
                .fork_state_dir()
                .parent()
                .expect("parent")
                .to_path_buf();
            assert!(parent.is_dir());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&parent).expect("stat").permissions().mode() & 0o777;
                assert_eq!(mode, 0o700);
            }
            fs::create_dir_all(guard.fork_state_dir()).expect("mk fork state");
            fs::write(guard.fork_state_dir().join("marker.txt"), b"x").expect("write");
            parent
        };
        assert!(
            !dir_path.exists(),
            "temp parent must be deleted when guard drops"
        );
    }

    #[test]
    fn rt041_signal_trap_guard_nested_and_pgid_slots_do_not_clobber() {
        use std::sync::atomic::Ordering;

        use super::{
            register_active_fork_pgid, unregister_active_fork_pgid, SignalTrapGuard,
            ACTIVE_FORK_PGIDS, SIGNAL_TRAP_STATE,
        };

        let g1 = SignalTrapGuard::install();
        let g2 = SignalTrapGuard::install();
        {
            let state = SIGNAL_TRAP_STATE.lock().unwrap_or_else(|e| e.into_inner());
            assert!(state.refcount >= 2);
        }

        let s1 = register_active_fork_pgid(41_001).expect("slot 1");
        let s2 = register_active_fork_pgid(41_002).expect("slot 2");
        assert_ne!(s1, s2);
        assert_eq!(ACTIVE_FORK_PGIDS[s1].load(Ordering::SeqCst), 41_001);
        assert_eq!(ACTIVE_FORK_PGIDS[s2].load(Ordering::SeqCst), 41_002);

        // Unregistering slot 1 must not clobber slot 2.
        unregister_active_fork_pgid(Some(s1));
        assert_eq!(ACTIVE_FORK_PGIDS[s1].load(Ordering::SeqCst), 0);
        assert_eq!(ACTIVE_FORK_PGIDS[s2].load(Ordering::SeqCst), 41_002);

        // Dropping g1 first keeps signal trap installed until g2 drops.
        drop(g1);
        {
            let state = SIGNAL_TRAP_STATE.lock().unwrap_or_else(|e| e.into_inner());
            assert!(state.refcount >= 1);
        }
        unregister_active_fork_pgid(Some(s2));
        drop(g2);
    }
}
