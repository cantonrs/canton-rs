//! U-61-R2-F2 & U-61-R3-F1/F2/F4 concurrency, CAS, validity-bounds, and admin vetting regression tests:
//! 1. Protocol-mode (`StatefulGateCommitter`) concurrent `POST /v2/packages` DAR upload and
//!    `POST /v2/package-vetting/update` serialize via `V2State::vetting_update_lock` so newly
//!    uploaded DARs are preserved in BOTH `v2_state().packages` AND topology `VettedPackages`
//!    (never silently unvetted by a stale `Replace` broadcast), and unvetted packages are never
//!    clobbered in either protocol or mock mode.
//! 2. Concurrent `POST /v2/package-vetting/update` racing against an in-flight `POST /v2/packages`
//!    with stale `expectedTopologySerial` fails with HTTP 400 `TOPOLOGY_SERIAL_MISMATCH`, while a
//!    non-CAS concurrent update observes the post-upload topology and preserves the uploaded DAR.
//! 3. Two concurrent `vetting_update` calls carrying the same `expectedTopologySerial` are serialized
//!    by `V2State::vetting_update_lock` so exactly one succeeds and one gets `TOPOLOGY_SERIAL_MISMATCH`.
//! 4. Failing topology sync leaves `v2_state().packages`, `loaded_dars`, and `vetting_serial` untouched
//!    across `vetting_update`, `admin_unvet_dar`, and `admin_remove_dar`, and successful Admin unvet /
//!    removal preserves validity bounds on unrelated packages.
//! 5. Equivalent RFC 3339 timestamps (e.g. `.000000Z` vs `Z` vs `+00:00`) normalize identically without
//!    bumping `topologySerial`, and empty intervals (`validFromInclusive >= validUntilExclusive`) are
//!    rejected with HTTP 400 `TOPOLOGY_INVALID_MAPPING`.
#![allow(clippy::unwrap_used, reason = "integration test helper")]

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use ledger_json_api::service::{
    ApiError, ExecutionService, ProtocolCommitter, ProtocolVettedPackage, ProtocolVettedState,
    TransactionCommit,
};
use ledger_json_api::v2_packages::{
    admin_get_dar, admin_remove_dar, admin_unvet_dar, admin_upload_dars, admin_vet_dar,
    UploadDarItem, VettingLockContentionWaiter,
};
use ledger_json_api::{dispatch_request, HttpRequest, HttpResponse};
use serde_json::json;

fn sample_dar() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/target/sample-contract.dar")
}

fn tree_dar() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../contracts/fixtures/tree/target/tree-view.dar")
}

fn ext_fetch_dar() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../contracts/fixtures/extfetch/target/ext-fetch.dar")
}

fn post(service: &ExecutionService, path: &str, body: Vec<u8>) -> HttpResponse {
    dispatch_request(
        service,
        &HttpRequest {
            method: "POST".into(),
            path: path.into(),
            query_params: HashMap::new(),
            headers: HashMap::new(),
            body,
        },
    )
}

fn get(service: &ExecutionService, path: &str) -> HttpResponse {
    dispatch_request(
        service,
        &HttpRequest {
            method: "GET".into(),
            path: path.into(),
            query_params: HashMap::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    )
}

/// Non-protocol mock committer that pauses the FIRST `sync_vetted_packages` call on a channel.
struct GateCommitter {
    entered_tx: Mutex<Option<mpsc::Sender<()>>>,
    release_rx: Mutex<Option<mpsc::Receiver<()>>>,
    fail_sync: AtomicBool,
    sync_calls: AtomicUsize,
}

impl GateCommitter {
    fn new() -> (Arc<Self>, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let committer = Arc::new(Self {
            entered_tx: Mutex::new(Some(entered_tx)),
            release_rx: Mutex::new(Some(release_rx)),
            fail_sync: AtomicBool::new(false),
            sync_calls: AtomicUsize::new(0),
        });
        (committer, entered_rx, release_tx)
    }
}

impl ProtocolCommitter for GateCommitter {
    fn commit(&self, _commit: &TransactionCommit) -> Result<(), ApiError> {
        Ok(())
    }

    fn sync_vetted_packages(
        &self,
        _synchronizer_id: Option<&str>,
        _vetted_pkg_ids: &[String],
    ) -> Result<(), ApiError> {
        self.sync_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(tx) = self.entered_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        if let Some(rx) = self.release_rx.lock().unwrap().take() {
            let _ = rx.recv_timeout(Duration::from_secs(10));
        }
        if self.fail_sync.load(Ordering::SeqCst) {
            return Err(ApiError::Ledger("simulated topology sync failure".into()));
        }
        Ok(())
    }
}

type VettedBoundsMap = BTreeMap<String, (Option<i64>, Option<i64>)>;

/// Stateful protocol-simulating committer that tracks authoritative topology `VettedPackages`
/// (with validity windows and monotonic `serial`) identically to `Node::upload_and_vet_loaded_dar`
/// and `Node::sync_vetted_package_entries` (`Replace` semantics without a node-side expected serial),
/// and can pause either `sync_vetted_entries` or a targeted `vet_loaded_dar` call.
struct StatefulGateCommitter {
    sync_id: String,
    topo: Mutex<(VettedBoundsMap, u64)>,
    sync_entered_tx: Mutex<Option<mpsc::Sender<()>>>,
    sync_release_rx: Mutex<Option<mpsc::Receiver<()>>>,
    vet_pause_on_call: AtomicUsize,
    vet_entered_tx: Mutex<Option<mpsc::Sender<()>>>,
    vet_release_rx: Mutex<Option<mpsc::Receiver<()>>>,
    load_pause_on_call: AtomicUsize,
    load_entered_tx: Mutex<Option<mpsc::Sender<()>>>,
    load_release_rx: Mutex<Option<mpsc::Receiver<()>>>,
    fail_load: AtomicBool,
    fail_sync: AtomicBool,
    sync_calls: AtomicUsize,
    vet_calls: AtomicUsize,
    load_calls: AtomicUsize,
}

impl StatefulGateCommitter {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            sync_id:
                "stateful-sync::1220111111111111111111111111111111111111111111111111111111111111"
                    .to_string(),
            topo: Mutex::new((BTreeMap::new(), 0)),
            sync_entered_tx: Mutex::new(None),
            sync_release_rx: Mutex::new(None),
            vet_pause_on_call: AtomicUsize::new(0),
            vet_entered_tx: Mutex::new(None),
            vet_release_rx: Mutex::new(None),
            load_pause_on_call: AtomicUsize::new(0),
            load_entered_tx: Mutex::new(None),
            load_release_rx: Mutex::new(None),
            fail_load: AtomicBool::new(false),
            fail_sync: AtomicBool::new(false),
            sync_calls: AtomicUsize::new(0),
            vet_calls: AtomicUsize::new(0),
            load_calls: AtomicUsize::new(0),
        })
    }

    fn arm_sync_gate(&self) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *self.sync_entered_tx.lock().unwrap() = Some(entered_tx);
        *self.sync_release_rx.lock().unwrap() = Some(release_rx);
        (entered_rx, release_tx)
    }

    fn arm_vet_gate_on_call(&self, call_num: usize) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *self.vet_entered_tx.lock().unwrap() = Some(entered_tx);
        *self.vet_release_rx.lock().unwrap() = Some(release_rx);
        self.vet_pause_on_call.store(call_num, Ordering::SeqCst);
        (entered_rx, release_tx)
    }

    fn arm_load_gate_on_call(&self, call_num: usize) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *self.load_entered_tx.lock().unwrap() = Some(entered_tx);
        *self.load_release_rx.lock().unwrap() = Some(release_rx);
        self.load_pause_on_call.store(call_num, Ordering::SeqCst);
        (entered_rx, release_tx)
    }

    fn topology_vetted_map(&self) -> (VettedBoundsMap, u64) {
        self.topo.lock().unwrap().clone()
    }

    fn apply_vet_ids(&self, ids: Vec<String>) -> Result<(), ApiError> {
        let call_num = self.vet_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if self.vet_pause_on_call.load(Ordering::SeqCst) == call_num {
            if let Some(tx) = self.vet_entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.vet_release_rx.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(10));
            }
        }
        if self.fail_sync.load(Ordering::SeqCst) {
            return Err(ApiError::Ledger("simulated vet failure".into()));
        }
        let mut topo = self.topo.lock().unwrap();
        let mut changed = false;
        for id in ids {
            if topo.0.get(&id) != Some(&(None, None)) {
                topo.0.insert(id, (None, None));
                changed = true;
            }
        }
        if changed || topo.1 == 0 {
            topo.1 += 1;
        }
        Ok(())
    }
}

impl ProtocolCommitter for StatefulGateCommitter {
    fn synchronizers(&self) -> Vec<(String, String)> {
        vec![("stateful-sync".to_string(), self.sync_id.clone())]
    }

    fn commit(&self, _commit: &TransactionCommit) -> Result<(), ApiError> {
        Ok(())
    }

    fn load_loaded_dar(&self, _loaded: &lf_archive::LoadedDar) -> Result<(), ApiError> {
        let call_num = self.load_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if self.load_pause_on_call.load(Ordering::SeqCst) == call_num {
            if let Some(tx) = self.load_entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.load_release_rx.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(10));
            }
        }
        if self.fail_load.load(Ordering::SeqCst) {
            return Err(ApiError::Ledger(
                "simulated protocol node load failure".into(),
            ));
        }
        Ok(())
    }

    fn vet_dar(&self, dar_bytes: &[u8]) -> Result<(), ApiError> {
        let loaded = lf_archive::parse_loaded_dar(std::io::Cursor::new(dar_bytes))
            .map_err(|e| ApiError::Dar(e.to_string()))?;
        let ids: Vec<String> = loaded
            .archive
            .dalfs
            .into_iter()
            .map(|d| d.package_id)
            .collect();
        self.apply_vet_ids(ids)
    }

    fn vet_loaded_dar(&self, loaded: &lf_archive::LoadedDar) -> Result<(), ApiError> {
        let ids: Vec<String> = loaded
            .archive
            .dalfs
            .iter()
            .map(|d| d.package_id.clone())
            .collect();
        self.apply_vet_ids(ids)
    }

    fn sync_vetted_entries(
        &self,
        _synchronizer_id: Option<&str>,
        entries: &[ProtocolVettedPackage],
    ) -> Result<Option<String>, ApiError> {
        self.sync_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(tx) = self.sync_entered_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        if let Some(rx) = self.sync_release_rx.lock().unwrap().take() {
            let _ = rx.recv_timeout(Duration::from_secs(10));
        }
        if self.fail_sync.load(Ordering::SeqCst) {
            return Err(ApiError::Ledger("simulated topology sync failure".into()));
        }
        let next: BTreeMap<String, (Option<i64>, Option<i64>)> = entries
            .iter()
            .map(|e| {
                (
                    e.package_id.clone(),
                    (e.valid_from_micros, e.valid_until_micros),
                )
            })
            .collect();
        let mut topo = self.topo.lock().unwrap();
        if topo.0 != next {
            topo.0 = next;
            topo.1 += 1;
        }
        Ok(Some(self.sync_id.clone()))
    }

    fn vetted_state_for(
        &self,
        _synchronizer_id: Option<&str>,
    ) -> Option<Result<ProtocolVettedState, ApiError>> {
        let topo = self.topo.lock().unwrap();
        Some(Ok(ProtocolVettedState {
            synchronizer_id: self.sync_id.clone(),
            serial: topo.1,
            packages: topo
                .0
                .iter()
                .map(|(id, &(vf, vu))| ProtocolVettedPackage {
                    package_id: id.clone(),
                    valid_from_micros: vf,
                    valid_until_micros: vu,
                })
                .collect(),
        }))
    }

    fn all_vetted_states(&self) -> Vec<ProtocolVettedState> {
        self.vetted_state_for(None)
            .and_then(Result::ok)
            .into_iter()
            .collect()
    }
}

#[test]
fn concurrent_dar_upload_during_vetting_update_is_preserved() {
    let sample_bytes = std::fs::read(sample_dar()).unwrap();
    let sample_pkg = lf_archive::parse_dar_file(sample_dar())
        .unwrap()
        .main_package_id;
    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;
    let ext_bytes = std::fs::read(ext_fetch_dar()).unwrap();
    let ext_pkg = lf_archive::parse_dar_file(ext_fetch_dar())
        .unwrap()
        .main_package_id;

    // 1. Protocol mode (StatefulGateCommitter): concurrent POST /v2/packages + vetting_update MUST
    //    serialize via vetting_update_lock so the uploaded DAR is preserved in BOTH topology
    //    VettedPackages AND v2_state().packages (U-61-R3-F1), AND pre-existing unvetted packages
    //    are never clobbered (U-61-R2-F2).
    {
        let svc = Arc::new(ExecutionService::new());
        let committer = StatefulGateCommitter::new();
        svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

        assert_eq!(post(&svc, "/v2/packages", sample_bytes.clone()).status, 200);
        // Load ext-fetch without vetting so an unvetted entry exists in v2_state().packages.
        admin_upload_dars(
            &svc,
            &[UploadDarItem {
                bytes: &ext_bytes,
                description: Some("unvetted-ext"),
                expected_main_package_id: Some(&ext_pkg),
            }],
            false,
            None,
            false,
        )
        .expect("unvetted DAR upload must succeed");
        assert_eq!(committer.vet_calls.load(Ordering::SeqCst), 1);

        let (entered_rx, release_tx) = committer.arm_sync_gate();

        // Thread 1 starts vetting_update (unvetting sample_pkg) and pauses inside sync_vetted_entries.
        let svc_t1 = Arc::clone(&svc);
        let sample_pkg_t1 = sample_pkg.clone();
        let t1 = std::thread::spawn(move || {
            post(
                &svc_t1,
                "/v2/package-vetting/update",
                json!({
                    "changes": [{
                        "operation": {
                            "Unvet": {
                                "value": { "packages": [{ "packageId": sample_pkg_t1 }] }
                            }
                        }
                    }]
                })
                .to_string()
                .into_bytes(),
            )
        });

        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("vetting_update must reach sync_vetted_entries");

        // Thread 2 concurrently uploads tree-view.dar via POST /v2/packages while Thread 1 holds
        // vetting_update_lock inside topology sync.
        let waiter = VettingLockContentionWaiter::watch(&svc);
        let svc_t2 = Arc::clone(&svc);
        let tree_bytes_t2 = tree_bytes.clone();
        let t2 = std::thread::spawn(move || post(&svc_t2, "/v2/packages", tree_bytes_t2));

        // Thread 2 must wait on vetting_update_lock rather than racing into topology while t1 is mid-sync.
        assert!(
            waiter.wait_for_waiters(1, Duration::from_secs(5)),
            "Thread 2 must contend on vetting_update_lock while Thread 1 is mid-sync"
        );
        assert_eq!(
            committer.vet_calls.load(Ordering::SeqCst),
            1,
            "U-61-R3-F1: concurrent POST /v2/packages must serialize on vetting_update_lock behind in-flight vetting_update"
        );

        // Release Thread 1 so both operations complete in serialized order.
        release_tx.send(()).unwrap();
        let update_resp = t1.join().unwrap();
        let upload_resp = t2.join().unwrap();
        assert_eq!(
            update_resp.status,
            200,
            "vetting_update failed: {}",
            String::from_utf8_lossy(&update_resp.body)
        );
        assert_eq!(
            upload_resp.status,
            200,
            "concurrent DAR upload failed: {}",
            String::from_utf8_lossy(&upload_resp.body)
        );

        // Verify topology VettedPackages (authoritative) AND /v2/package-vetting/list BOTH have
        // tree_pkg vetted and sample_pkg unvetted.
        let (topo_map, topo_serial) = committer.topology_vetted_map();
        assert!(
            !topo_map.contains_key(&sample_pkg),
            "sample_pkg must be unvetted in topology: {:?}",
            topo_map.keys().collect::<Vec<_>>()
        );
        assert!(
            topo_map.contains_key(&tree_pkg),
            "U-61-R3-F1: concurrently uploaded tree_pkg must remain vetted in topology (never silently unvetted by stale Replace): {:?}",
            topo_map.keys().collect::<Vec<_>>()
        );
        assert_eq!(
            topo_serial, 3,
            "serial must advance monotonically: 1 (sample) -> 2 (unvet) -> 3 (tree)"
        );

        let list_resp = post(&svc, "/v2/package-vetting/list", b"{}".to_vec());
        assert_eq!(list_resp.status, 200);
        let list_json: serde_json::Value = serde_json::from_slice(&list_resp.body).unwrap();
        let vetted_ids: Vec<&str> = list_json["vettedPackages"][0]["packages"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["packageId"].as_str())
            .collect();
        assert!(!vetted_ids.contains(&sample_pkg.as_str()));
        assert!(
            vetted_ids.contains(&tree_pkg.as_str()),
            "U-61-R2-F2/R3-F1: concurrently uploaded tree_pkg must remain vetted in list: {vetted_ids:?}"
        );
        assert_eq!(
            list_json["vettedPackages"][0]["topologySerial"].as_u64(),
            Some(topo_serial)
        );
        assert_eq!(
            get(&svc, &format!("/v2/packages/{tree_pkg}")).status,
            200,
            "concurrently uploaded package payload must remain stored"
        );
        assert_eq!(
            get(&svc, &format!("/v2/packages/{ext_pkg}")).status,
            200,
            "unvetted package payload must remain stored"
        );
        // dryRun Vet of ext_pkg resolves directly against v2_state().packages (not loaded_dars),
        // proving unvetted entries in v2_state().packages were never dropped by vetting_update.
        let ext_resolve = post(
            &svc,
            "/v2/package-vetting/update",
            json!({
                "dryRun": true,
                "changes": [{
                    "operation": {
                        "Vet": {
                            "value": { "packages": [{ "packageId": ext_pkg }] }
                        }
                    }
                }]
            })
            .to_string()
            .into_bytes(),
        );
        assert_eq!(
            ext_resolve.status,
            200,
            "unvetted package in v2_state().packages must not be clobbered by protocol vetting_update: {}",
            String::from_utf8_lossy(&ext_resolve.body)
        );
    }

    // 2. Mock-committer mode: verify delta-only update in the non-protocol branch never clobbers
    //    unrelated (unvetted) entries in v2_state().packages (U-61-R2-F2).
    {
        let svc = Arc::new(ExecutionService::new());
        let (committer, _entered_rx, release_tx) = GateCommitter::new();
        release_tx.send(()).unwrap();
        svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

        assert_eq!(post(&svc, "/v2/packages", sample_bytes).status, 200);
        admin_upload_dars(
            &svc,
            &[UploadDarItem {
                bytes: &tree_bytes,
                description: Some("mock-unvetted-tree"),
                expected_main_package_id: Some(&tree_pkg),
            }],
            false,
            None,
            false,
        )
        .unwrap();

        let update_resp = post(
            &svc,
            "/v2/package-vetting/update",
            json!({
                "changes": [{
                    "operation": {
                        "Unvet": {
                            "value": { "packages": [{ "packageId": sample_pkg }] }
                        }
                    }
                }]
            })
            .to_string()
            .into_bytes(),
        );
        assert_eq!(update_resp.status, 200);
        // Resolving tree_pkg via dryRun Vet checks v2_state().packages directly (returns 404
        // UNRESOLVED_VETTING_REFERENCE if vetting_update clobbered unrelated entries).
        let tree_resolve = post(
            &svc,
            "/v2/package-vetting/update",
            json!({
                "dryRun": true,
                "changes": [{
                    "operation": {
                        "Vet": {
                            "value": { "packages": [{ "packageId": tree_pkg }] }
                        }
                    }
                }]
            })
            .to_string()
            .into_bytes(),
        );
        assert_eq!(
            tree_resolve.status,
            200,
            "U-61-R2-F2: mock-branch vetting_update must apply deltas only and never drop unrelated packages: {}",
            String::from_utf8_lossy(&tree_resolve.body)
        );
    }
}

#[test]
fn concurrent_vetting_update_during_dar_upload_preserves_upload_and_enforces_cas() {
    let svc = Arc::new(ExecutionService::new());
    let committer = StatefulGateCommitter::new();
    svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    let sample_bytes = std::fs::read(sample_dar()).unwrap();
    let sample_pkg = lf_archive::parse_dar_file(sample_dar())
        .unwrap()
        .main_package_id;
    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;

    // Upload 1: sample-contract.dar (serial = 1).
    assert_eq!(post(&svc, "/v2/packages", sample_bytes).status, 200);
    let (_, serial_before) = committer.topology_vetted_map();
    assert_eq!(serial_before, 1);

    // Pause Upload 2 (tree-view.dar) inside vet_loaded_dar while it holds vetting_update_lock.
    let (vet_entered_rx, vet_release_tx) = committer.arm_vet_gate_on_call(2);
    let svc_upload = Arc::clone(&svc);
    let t_upload = std::thread::spawn(move || post(&svc_upload, "/v2/packages", tree_bytes));

    vet_entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("POST /v2/packages must reach vet_loaded_dar");

    // Racing CAS vetting_update carrying stale expectedTopologySerial = 1 MUST fail with 400
    // TOPOLOGY_SERIAL_MISMATCH once the upload completes and bumps topology serial to 2.
    let waiter = VettingLockContentionWaiter::watch(&svc);
    let svc_cas = Arc::clone(&svc);
    let sample_for_cas = sample_pkg.clone();
    let t_cas = std::thread::spawn(move || {
        post(
            &svc_cas,
            "/v2/package-vetting/update",
            json!({
                "expectedTopologySerial": { "serial": { "Prior": { "value": serial_before } } },
                "changes": [{
                    "operation": {
                        "Unvet": { "value": { "packages": [{ "packageId": sample_for_cas }] } }
                    }
                }]
            })
            .to_string()
            .into_bytes(),
        )
    });

    // Racing non-CAS vetting_update (unvetting sample_pkg) MUST run after upload completes, read
    // post-upload topology containing tree_pkg, and preserve tree_pkg in topology & v2_state.
    let svc_unvet = Arc::clone(&svc);
    let sample_for_unvet = sample_pkg.clone();
    let t_unvet = std::thread::spawn(move || {
        post(
            &svc_unvet,
            "/v2/package-vetting/update",
            json!({
                "changes": [{
                    "operation": {
                        "Unvet": { "value": { "packages": [{ "packageId": sample_for_unvet }] } }
                    }
                }]
            })
            .to_string()
            .into_bytes(),
        )
    });

    assert!(
        waiter.wait_for_waiters(2, Duration::from_secs(5)),
        "both racing vetting_update calls must contend on vetting_update_lock while DAR upload is in flight"
    );
    assert_eq!(
        committer.sync_calls.load(Ordering::SeqCst),
        0,
        "racing vetting_update calls must block on vetting_update_lock until DAR upload finishes"
    );

    vet_release_tx.send(()).unwrap();
    let r_upload = t_upload.join().unwrap();
    let r_cas = t_cas.join().unwrap();
    let r_unvet = t_unvet.join().unwrap();

    assert_eq!(
        r_upload.status,
        200,
        "upload must succeed: {}",
        String::from_utf8_lossy(&r_upload.body)
    );
    assert_eq!(
        r_cas.status,
        400,
        "stale expectedTopologySerial racing with DAR upload must return 400: {}",
        String::from_utf8_lossy(&r_cas.body)
    );
    let cas_body: serde_json::Value = serde_json::from_slice(&r_cas.body).unwrap();
    assert_eq!(
        cas_body["code"],
        json!("TOPOLOGY_SERIAL_MISMATCH"),
        "{cas_body}"
    );
    assert_eq!(
        r_unvet.status,
        200,
        "serialized non-CAS unvet must succeed: {}",
        String::from_utf8_lossy(&r_unvet.body)
    );

    let (topo_map, topo_serial) = committer.topology_vetted_map();
    assert!(!topo_map.contains_key(&sample_pkg));
    assert!(
        topo_map.contains_key(&tree_pkg),
        "tree_pkg must remain vetted in topology after serialized unvet of sample_pkg"
    );
    assert_eq!(topo_serial, 3);
}

#[test]
fn concurrent_vetting_updates_with_same_expected_serial_enforce_cas() {
    let svc = Arc::new(ExecutionService::new());
    let (committer, entered_rx, release_tx) = GateCommitter::new();
    svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    let sample_bytes = std::fs::read(sample_dar()).unwrap();
    let sample_pkg = lf_archive::parse_dar_file(sample_dar())
        .unwrap()
        .main_package_id;
    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;

    assert_eq!(post(&svc, "/v2/packages", sample_bytes).status, 200);
    assert_eq!(post(&svc, "/v2/packages", tree_bytes).status, 200);

    let list_resp = post(&svc, "/v2/package-vetting/list", b"{}".to_vec());
    let list_json: serde_json::Value = serde_json::from_slice(&list_resp.body).unwrap();
    let serial = list_json["vettedPackages"][0]["topologySerial"]
        .as_u64()
        .unwrap();

    let svc1 = Arc::clone(&svc);
    let pkg1 = sample_pkg;
    let t1 = std::thread::spawn(move || {
        post(
            &svc1,
            "/v2/package-vetting/update",
            json!({
                "expectedTopologySerial": { "serial": { "Prior": { "value": serial } } },
                "changes": [{
                    "operation": {
                        "Unvet": { "value": { "packages": [{ "packageId": pkg1 }] } }
                    }
                }]
            })
            .to_string()
            .into_bytes(),
        )
    });

    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("first vetting_update must reach sync");

    // Launch racing second vetting_update with the SAME expectedTopologySerial while first holds the lock.
    let waiter = VettingLockContentionWaiter::watch(&svc);
    let svc2 = Arc::clone(&svc);
    let pkg2 = tree_pkg;
    let t2 = std::thread::spawn(move || {
        post(
            &svc2,
            "/v2/package-vetting/update",
            json!({
                "expectedTopologySerial": { "serial": { "Prior": { "value": serial } } },
                "changes": [{
                    "operation": {
                        "Unvet": { "value": { "packages": [{ "packageId": pkg2 }] } }
                    }
                }]
            })
            .to_string()
            .into_bytes(),
        )
    });

    // Wait deterministically until t2 contends on vetting_update_lock before releasing t1.
    assert!(
        waiter.wait_for_waiters(1, Duration::from_secs(5)),
        "t2 must contend on vetting_update_lock while t1 holds it"
    );
    release_tx.send(()).unwrap();

    let r1 = t1.join().unwrap();
    let r2 = t2.join().unwrap();
    assert_eq!(
        r1.status,
        200,
        "first serialized update must succeed: {}",
        String::from_utf8_lossy(&r1.body)
    );
    assert_eq!(
        r2.status,
        400,
        "second racing update with stale expectedTopologySerial must fail: {}",
        String::from_utf8_lossy(&r2.body)
    );
    let body2: serde_json::Value = serde_json::from_slice(&r2.body).unwrap();
    assert_eq!(body2["code"], json!("TOPOLOGY_SERIAL_MISMATCH"), "{body2}");
    assert_eq!(
        committer.sync_calls.load(Ordering::SeqCst),
        1,
        "rejected CAS update must not invoke sync_vetted_packages"
    );
}

#[test]
fn failed_topology_sync_leaves_vetting_state_and_serial_unchanged() {
    let svc = Arc::new(ExecutionService::new());
    let (committer, _entered_rx, release_tx) = GateCommitter::new();
    committer.fail_sync.store(true, Ordering::SeqCst);
    release_tx.send(()).unwrap();
    svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    let sample_bytes = std::fs::read(sample_dar()).unwrap();
    let sample_pkg = lf_archive::parse_dar_file(sample_dar())
        .unwrap()
        .main_package_id;
    assert_eq!(post(&svc, "/v2/packages", sample_bytes).status, 200);

    let before_list: serde_json::Value =
        serde_json::from_slice(&post(&svc, "/v2/package-vetting/list", b"{}".to_vec()).body)
            .unwrap();
    let serial_before = before_list["vettedPackages"][0]["topologySerial"]
        .as_u64()
        .unwrap();

    let fail_resp = post(
        &svc,
        "/v2/package-vetting/update",
        json!({
            "changes": [{
                "operation": {
                    "Unvet": { "value": { "packages": [{ "packageId": sample_pkg }] } }
                }
            }]
        })
        .to_string()
        .into_bytes(),
    );
    assert_eq!(
        fail_resp.status,
        409,
        "{}",
        String::from_utf8_lossy(&fail_resp.body)
    );

    let after_list: serde_json::Value =
        serde_json::from_slice(&post(&svc, "/v2/package-vetting/list", b"{}".to_vec()).body)
            .unwrap();
    assert_eq!(
        after_list["vettedPackages"][0]["topologySerial"].as_u64(),
        Some(serial_before),
        "failed sync must not bump vetting_serial"
    );
    let vetted_ids: Vec<&str> = after_list["vettedPackages"][0]["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["packageId"].as_str())
        .collect();
    assert!(
        vetted_ids.contains(&sample_pkg.as_str()),
        "failed sync must keep sample_pkg vetted"
    );
}

#[test]
fn vetting_update_normalizes_rfc3339_timestamps_and_rejects_empty_validity_interval() {
    let sample_bytes = std::fs::read(sample_dar()).unwrap();
    let sample_pkg = lf_archive::parse_dar_file(sample_dar())
        .unwrap()
        .main_package_id;

    // Test BOTH protocol mode (StatefulGateCommitter) and non-protocol/mock mode.
    for use_protocol in [true, false] {
        let svc = Arc::new(ExecutionService::new());
        let proto = if use_protocol {
            let c = StatefulGateCommitter::new();
            svc.set_committer(Arc::clone(&c) as Arc<dyn ProtocolCommitter>);
            Some(c)
        } else {
            None
        };

        assert_eq!(post(&svc, "/v2/packages", sample_bytes.clone()).status, 200);

        // Set bounds using non-canonical RFC 3339 formats (.000000Z and +00:00).
        let set_resp = post(
            &svc,
            "/v2/package-vetting/update",
            json!({
                "changes": [{
                    "operation": {
                        "Vet": {
                            "value": {
                                "packages": [{ "packageId": sample_pkg }],
                                "newValidFromInclusive": "2099-01-01T00:00:00.000000Z",
                                "newValidUntilExclusive": "2100-01-01T00:00:00+00:00"
                            }
                        }
                    }
                }]
            })
            .to_string()
            .into_bytes(),
        );
        assert_eq!(
            set_resp.status,
            200,
            "mode={use_protocol}: {}",
            String::from_utf8_lossy(&set_resp.body)
        );
        let set_json: serde_json::Value = serde_json::from_slice(&set_resp.body).unwrap();
        let serial_after_set = set_json["newVettedPackages"]["topologySerial"]
            .as_u64()
            .unwrap();
        let set_entry = set_json["newVettedPackages"]["packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["packageId"] == json!(sample_pkg))
            .unwrap();
        assert_eq!(
            set_entry["validFromInclusive"],
            json!("2099-01-01T00:00:00Z"),
            "validFromInclusive must normalize via format_vetting_timestamp"
        );
        assert_eq!(
            set_entry["validUntilExclusive"],
            json!("2100-01-01T00:00:00Z"),
            "validUntilExclusive must normalize via format_vetting_timestamp"
        );
        let syncs_after_set = proto.as_ref().map(|c| c.sync_calls.load(Ordering::SeqCst));

        // Re-submit equivalent timestamps with different RFC 3339 spellings (Z, .000000Z, +01:00):
        // MUST be treated as no-op without bumping topologySerial or triggering topology sync!
        let noop_resp = post(
            &svc,
            "/v2/package-vetting/update",
            json!({
                "changes": [{
                    "operation": {
                        "Vet": {
                            "value": {
                                "packages": [{ "packageId": sample_pkg }],
                                "newValidFromInclusive": "2099-01-01T01:00:00+01:00",
                                "newValidUntilExclusive": "2100-01-01T00:00:00.000000Z"
                            }
                        }
                    }
                }]
            })
            .to_string()
            .into_bytes(),
        );
        assert_eq!(noop_resp.status, 200);
        let noop_json: serde_json::Value = serde_json::from_slice(&noop_resp.body).unwrap();
        assert_eq!(
            noop_json["newVettedPackages"]["topologySerial"].as_u64(),
            Some(serial_after_set),
            "mode={use_protocol}: equivalent RFC 3339 timestamps must NOT bump topologySerial: {noop_json}"
        );
        assert_eq!(
            proto.as_ref().map(|c| c.sync_calls.load(Ordering::SeqCst)),
            syncs_after_set,
            "equivalent RFC 3339 timestamps must NOT trigger redundant topology sync"
        );

        // Empty validity intervals (from == until AND from > until) MUST return HTTP 400
        // TOPOLOGY_INVALID_MAPPING without bumping serial or triggering sync.
        for (from, until) in [
            ("2099-01-01T00:00:00Z", "2099-01-01T00:00:00.000000Z"),
            ("2100-01-01T00:00:00Z", "2099-01-01T00:00:00Z"),
        ] {
            let bad_resp = post(
                &svc,
                "/v2/package-vetting/update",
                json!({
                    "changes": [{
                        "operation": {
                            "Vet": {
                                "value": {
                                    "packages": [{ "packageId": sample_pkg }],
                                    "newValidFromInclusive": from,
                                    "newValidUntilExclusive": until
                                }
                            }
                        }
                    }]
                })
                .to_string()
                .into_bytes(),
            );
            assert_eq!(
                bad_resp.status,
                400,
                "mode={use_protocol} ({from}..{until}) must fail with 400: {}",
                String::from_utf8_lossy(&bad_resp.body)
            );
            let bad_json: serde_json::Value = serde_json::from_slice(&bad_resp.body).unwrap();
            assert_eq!(
                bad_json["code"],
                json!("TOPOLOGY_INVALID_MAPPING"),
                "{bad_json}"
            );
        }
        assert_eq!(
            proto.as_ref().map(|c| c.sync_calls.load(Ordering::SeqCst)),
            syncs_after_set,
            "rejected empty validity intervals must not invoke topology sync"
        );
    }
}

#[test]
fn admin_unvet_and_remove_dar_preserve_bounds_and_rollback_on_sync_failure() {
    let svc = Arc::new(ExecutionService::new());
    let committer = StatefulGateCommitter::new();
    svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    let sample_bytes = std::fs::read(sample_dar()).unwrap();
    let sample_pkg = lf_archive::parse_dar_file(sample_dar())
        .unwrap()
        .main_package_id;
    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;

    admin_upload_dars(
        &svc,
        &[
            UploadDarItem {
                bytes: &sample_bytes,
                description: Some("sample"),
                expected_main_package_id: Some(&sample_pkg),
            },
            UploadDarItem {
                bytes: &tree_bytes,
                description: Some("tree"),
                expected_main_package_id: Some(&tree_pkg),
            },
        ],
        true,
        None,
        false,
    )
    .expect("admin upload of both DARs must succeed");

    // Put a validity window on sample_pkg so we can verify Admin unvet/remove preserve it.
    let win_resp = post(
        &svc,
        "/v2/package-vetting/update",
        json!({
            "changes": [{
                "operation": {
                    "Vet": {
                        "value": {
                            "packages": [{ "packageId": sample_pkg }],
                            "newValidFromInclusive": "2099-01-01T00:00:00Z",
                            "newValidUntilExclusive": "2100-01-01T00:00:00Z"
                        }
                    }
                }
            }]
        })
        .to_string()
        .into_bytes(),
    );
    assert_eq!(win_resp.status, 200);
    let (topo_before, serial_before) = committer.topology_vetted_map();
    let expected_sample_window = topo_before.get(&sample_pkg).copied().unwrap();
    assert!(expected_sample_window.0.is_some() && expected_sample_window.1.is_some());

    // Inject topology sync failure in protocol mode: BOTH admin_unvet_dar AND admin_remove_dar
    // MUST fail BEFORE mutating loaded_dars, packages, or topology serial (U-61-R3-F4).
    committer.fail_sync.store(true, Ordering::SeqCst);
    assert!(admin_unvet_dar(&svc, &tree_pkg, None).is_err());
    assert!(admin_remove_dar(&svc, &tree_pkg).is_err());
    assert!(
        admin_get_dar(&svc, &tree_pkg).is_ok(),
        "failed admin_remove_dar must not pre-remove DAR from loaded_dars"
    );
    assert_eq!(committer.topology_vetted_map().1, serial_before);

    // Clear sync failure: admin_unvet_dar unvets tree_pkg AND preserves sample_pkg's bounds!
    committer.fail_sync.store(false, Ordering::SeqCst);
    admin_unvet_dar(&svc, &tree_pkg, None).expect("admin_unvet_dar must succeed");
    let (topo_after_unvet, _) = committer.topology_vetted_map();
    assert!(!topo_after_unvet.contains_key(&tree_pkg));
    assert_eq!(
        topo_after_unvet.get(&sample_pkg).copied(),
        Some(expected_sample_window),
        "U-61-R3-F4: admin_unvet_dar must preserve validity windows on unrelated packages"
    );

    // Re-vet tree_pkg via admin_vet_dar, then remove it via admin_remove_dar: sample_pkg's
    // validity window MUST still be preserved in topology!
    admin_vet_dar(&svc, &tree_pkg, None).expect("admin_vet_dar must succeed");
    assert!(committer.topology_vetted_map().0.contains_key(&tree_pkg));
    admin_remove_dar(&svc, &tree_pkg).expect("admin_remove_dar must succeed");
    let (topo_after_remove, _) = committer.topology_vetted_map();
    assert!(!topo_after_remove.contains_key(&tree_pkg));
    assert_eq!(
        topo_after_remove.get(&sample_pkg).copied(),
        Some(expected_sample_window),
        "U-61-R3-F4: admin_remove_dar must preserve validity windows on unrelated packages"
    );
    assert!(
        admin_get_dar(&svc, &tree_pkg).is_err(),
        "removed DAR must be removed from loaded_dars after topology sync succeeds"
    );

    // Verify mock-mode rollback of v2_state().packages + vetting_serial directly via /v2/package-vetting/list!
    let mock_svc = Arc::new(ExecutionService::new());
    let (mock_committer, _entered_rx, release_tx) = GateCommitter::new();
    mock_committer.fail_sync.store(true, Ordering::SeqCst);
    release_tx.send(()).unwrap();
    mock_svc.set_committer(Arc::clone(&mock_committer) as Arc<dyn ProtocolCommitter>);
    admin_upload_dars(
        &mock_svc,
        &[UploadDarItem {
            bytes: &tree_bytes,
            description: Some("mock-tree"),
            expected_main_package_id: Some(&tree_pkg),
        }],
        true,
        None,
        false,
    )
    .expect("mock upload must succeed");
    let before_mock: serde_json::Value =
        serde_json::from_slice(&post(&mock_svc, "/v2/package-vetting/list", b"{}".to_vec()).body)
            .unwrap();
    let mock_serial_before = before_mock["vettedPackages"][0]["topologySerial"]
        .as_u64()
        .unwrap();

    assert!(admin_unvet_dar(&mock_svc, &tree_pkg, None).is_err());
    assert!(admin_remove_dar(&mock_svc, &tree_pkg).is_err());
    assert!(
        admin_get_dar(&mock_svc, &tree_pkg).is_ok(),
        "failed mock admin_remove_dar must preserve loaded_dars"
    );
    let after_mock: serde_json::Value =
        serde_json::from_slice(&post(&mock_svc, "/v2/package-vetting/list", b"{}".to_vec()).body)
            .unwrap();
    assert_eq!(
        after_mock["vettedPackages"][0]["topologySerial"].as_u64(),
        Some(mock_serial_before),
        "failed admin_unvet_dar / admin_remove_dar must NOT bump vetting_serial"
    );
    let mock_vetted_ids: Vec<&str> = after_mock["vettedPackages"][0]["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["packageId"].as_str())
        .collect();
    assert!(
        mock_vetted_ids.contains(&tree_pkg.as_str()),
        "failed admin_unvet_dar / admin_remove_dar must keep tree_pkg vetted in v2_state().packages"
    );
}

/// Verifies BOTH `POST /v2/packages` (`vet_loaded_dar_on`) and `admin_upload_dars` (`vet_dar_on`)
/// persist `dars.journal` on disk BEFORE executing topology vetting, and abort before vetting if
/// `dars.journal` persistence fails.
#[test]
fn dar_upload_persists_dars_journal_on_disk_before_vetting_executes() {
    use std::io::Write as _;

    struct JournalOrderCommitter {
        journal_path: PathBuf,
        observed_lines_at_vet_loaded: Mutex<Vec<usize>>,
        observed_lines_at_vet_dar: Mutex<Vec<usize>>,
    }

    impl ProtocolCommitter for JournalOrderCommitter {
        fn commit(&self, _commit: &TransactionCommit) -> Result<(), ApiError> {
            Ok(())
        }

        fn vet_loaded_dar_on(
            &self,
            _synchronizer_id: Option<&str>,
            _loaded: &lf_archive::LoadedDar,
        ) -> Result<(), ApiError> {
            let contents = std::fs::read_to_string(&self.journal_path).unwrap_or_default();
            let count = contents.lines().filter(|l| !l.trim().is_empty()).count();
            self.observed_lines_at_vet_loaded
                .lock()
                .unwrap()
                .push(count);
            Ok(())
        }

        fn vet_dar_on(
            &self,
            _synchronizer_id: Option<&str>,
            _dar_bytes: &[u8],
        ) -> Result<(), ApiError> {
            let contents = std::fs::read_to_string(&self.journal_path).unwrap_or_default();
            let count = contents.lines().filter(|l| !l.trim().is_empty()).count();
            self.observed_lines_at_vet_dar.lock().unwrap().push(count);
            Ok(())
        }
    }

    let tmp_dir = std::env::temp_dir().join(format!(
        "u61-dar-journal-order-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let journal_path = tmp_dir.join("dars.journal");

    let fail_journal = Arc::new(AtomicBool::new(false));
    let sink_path = journal_path.clone();
    let sink_fail = Arc::clone(&fail_journal);

    let svc = Arc::new(ExecutionService::new());
    svc.set_journal_sink_for_test(Arc::new(move |key, line| {
        if key == "dars.journal" {
            if sink_fail.load(Ordering::SeqCst) {
                return Err("injected dars.journal write failure".into());
            }
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&sink_path)
                .map_err(|e| e.to_string())?;
            writeln!(file, "{line}").map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
        }
        Ok(())
    }));

    let committer = Arc::new(JournalOrderCommitter {
        journal_path,
        observed_lines_at_vet_loaded: Mutex::new(Vec::new()),
        observed_lines_at_vet_dar: Mutex::new(Vec::new()),
    });
    svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    let sample_bytes = std::fs::read(sample_dar()).unwrap();
    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;
    let ext_bytes = std::fs::read(ext_fetch_dar()).unwrap();
    let ext_pkg = lf_archive::parse_dar_file(ext_fetch_dar())
        .unwrap()
        .main_package_id;

    // 1. POST /v2/packages MUST persist dars.journal on disk BEFORE vet_loaded_dar_on runs.
    let resp = post(&svc, "/v2/packages", sample_bytes);
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    assert_eq!(
        *committer.observed_lines_at_vet_loaded.lock().unwrap(),
        vec![1],
        "dars.journal must already contain line 1 on disk when vet_loaded_dar_on executes"
    );

    // 2. admin_upload_dars MUST persist dars.journal on disk BEFORE vet_dar_on runs.
    admin_upload_dars(
        &svc,
        &[UploadDarItem {
            bytes: &tree_bytes,
            description: Some("tree-order-check"),
            expected_main_package_id: Some(&tree_pkg),
        }],
        true,
        None,
        true,
    )
    .expect("admin_upload_dars must succeed");
    assert_eq!(
        *committer.observed_lines_at_vet_dar.lock().unwrap(),
        vec![2],
        "dars.journal must already contain line 2 on disk when vet_dar_on executes"
    );

    // 3. Negative control (U-61-R4-F3): when dars.journal write fails, NEITHER POST /v2/packages
    //    NOR admin_upload_dars may invoke vetting OR pollute in-memory DAR/package stores!
    fail_journal.store(true, Ordering::SeqCst);
    let fail_http = post(&svc, "/v2/packages", ext_bytes.clone());
    assert_eq!(
        fail_http.status,
        500,
        "failed dars.journal write must return 500: {}",
        String::from_utf8_lossy(&fail_http.body)
    );
    assert_eq!(
        committer.observed_lines_at_vet_loaded.lock().unwrap().len(),
        1,
        "vet_loaded_dar_on must not execute when dars.journal write fails"
    );
    assert_eq!(
        admin_get_dar(&svc, &ext_pkg)
            .expect_err("failed HTTP dars.journal write must not leave DAR in loaded_dars")
            .0,
        5
    );
    let pkgs_after_http_fail: serde_json::Value =
        serde_json::from_slice(&get(&svc, "/v2/packages").body).unwrap();
    assert!(
        !pkgs_after_http_fail["packageIds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id == &json!(ext_pkg)),
        "failed HTTP dars.journal write must not expose package in GET /v2/packages: {pkgs_after_http_fail}"
    );
    assert_eq!(
        get(&svc, &format!("/v2/packages/{ext_pkg}")).status,
        404,
        "failed HTTP dars.journal write must not expose package payload"
    );

    let fail_admin = admin_upload_dars(
        &svc,
        &[UploadDarItem {
            bytes: &ext_bytes,
            description: Some("ext-fail-journal"),
            expected_main_package_id: Some(&ext_pkg),
        }],
        true,
        None,
        true,
    );
    assert_eq!(
        fail_admin
            .expect_err("failed journal write must fail admin_upload_dars")
            .0,
        13
    );
    assert_eq!(
        committer.observed_lines_at_vet_dar.lock().unwrap().len(),
        1,
        "vet_dar_on must not execute when dars.journal write fails"
    );
    assert_eq!(
        admin_get_dar(&svc, &ext_pkg)
            .expect_err("failed admin dars.journal write must not leave DAR in loaded_dars")
            .0,
        5
    );
    let pkgs_after_admin_fail: serde_json::Value =
        serde_json::from_slice(&get(&svc, "/v2/packages").body).unwrap();
    assert!(
        !pkgs_after_admin_fail["packageIds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id == &json!(ext_pkg)),
        "failed admin dars.journal write must not expose package in GET /v2/packages: {pkgs_after_admin_fail}"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// Verifies `expectedTopologySerial.serial.NoPrior` and `Prior` semantics against a protocol-mode
/// committer at `serial == 0` (`None`) and `serial > 0` (`Some(n)`), matching Canton 3.7.2
/// `PackageOps.checkCurrentSerial` (`PackageOps.scala:391-418`).
#[test]
fn vetting_update_noprior_serial_accepted_at_zero_and_rejected_when_nonzero() {
    let svc = Arc::new(ExecutionService::new());
    let committer = StatefulGateCommitter::new();
    svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    let sample_bytes = std::fs::read(sample_dar()).unwrap();
    let sample_pkg = lf_archive::parse_dar_file(sample_dar())
        .unwrap()
        .main_package_id;

    // Load DAR without vetting so topology serial remains 0 (`None`) while package is resolvable.
    admin_upload_dars(
        &svc,
        &[UploadDarItem {
            bytes: &sample_bytes,
            description: Some("unvetted-for-noprior"),
            expected_main_package_id: Some(&sample_pkg),
        }],
        false,
        None,
        false,
    )
    .expect("unvetted upload");
    assert_eq!(committer.topology_vetted_map().1, 0);

    // Negative control (U-61-R4-F4): invalid/unknown `expectedTopologySerial` variants fail closed
    // with HTTP 400 `PROTO_DESERIALIZATION_FAILURE` (never silently bypassing CAS).
    for invalid_expected in [
        json!({ "serial": { "Prior": { "value": 0 } } }),
        json!({ "serial": { "Prior": { "value": -1 } } }),
        json!({ "serial": { "Unknown": {} } }),
    ] {
        let bad = post(
            &svc,
            "/v2/package-vetting/update",
            json!({
                "expectedTopologySerial": invalid_expected,
                "changes": [{
                    "operation": {
                        "Vet": { "value": { "packages": [{ "packageId": sample_pkg }] } }
                    }
                }]
            })
            .to_string()
            .into_bytes(),
        );
        assert_eq!(
            bad.status,
            400,
            "invalid expectedTopologySerial must fail with 400: {}",
            String::from_utf8_lossy(&bad.body)
        );
        let bad_body: serde_json::Value = serde_json::from_slice(&bad.body).unwrap();
        assert_eq!(bad_body["code"], json!("PROTO_DESERIALIZATION_FAILURE"));
        assert_eq!(bad_body["errorCategory"], json!(8));
        assert_eq!(bad_body["grpcCodeValue"], json!(3));
    }
    assert_eq!(committer.sync_calls.load(Ordering::SeqCst), 0);

    // Negative control: `Prior(1)` when current serial is 0 (`None`) MUST be rejected.
    let prior_at_zero = post(
        &svc,
        "/v2/package-vetting/update",
        json!({
            "expectedTopologySerial": { "serial": { "Prior": { "value": 1 } } },
            "changes": [{
                "operation": {
                    "Vet": { "value": { "packages": [{ "packageId": sample_pkg }] } }
                }
            }]
        })
        .to_string()
        .into_bytes(),
    );
    assert_eq!(
        prior_at_zero.status,
        400,
        "{}",
        String::from_utf8_lossy(&prior_at_zero.body)
    );
    let prior_body: serde_json::Value = serde_json::from_slice(&prior_at_zero.body).unwrap();
    assert_eq!(prior_body["code"], json!("TOPOLOGY_SERIAL_MISMATCH"));
    assert_eq!(prior_body["context"]["expected"], json!("Some(1)"));
    assert_eq!(prior_body["context"]["actual"], json!("None"));
    assert_eq!(committer.sync_calls.load(Ordering::SeqCst), 0);

    // Positive case: `NoPrior: {}` when current serial is 0 (`None`) MUST succeed, return
    // `pastVettedPackages: null` (U-61-R4-F9), and advance serial to 1.
    let ok_noprior = post(
        &svc,
        "/v2/package-vetting/update",
        json!({
            "expectedTopologySerial": { "serial": { "NoPrior": {} } },
            "changes": [{
                "operation": {
                    "Vet": { "value": { "packages": [{ "packageId": sample_pkg }] } }
                }
            }]
        })
        .to_string()
        .into_bytes(),
    );
    assert_eq!(
        ok_noprior.status,
        200,
        "NoPrior must succeed when current serial is 0: {}",
        String::from_utf8_lossy(&ok_noprior.body)
    );
    let ok_noprior_body: serde_json::Value = serde_json::from_slice(&ok_noprior.body).unwrap();
    assert!(
        ok_noprior_body["pastVettedPackages"].is_null(),
        "U-61-R4-F9: initial NoPrior update (serial 0) must return pastVettedPackages: null: {ok_noprior_body}"
    );
    assert_eq!(
        ok_noprior_body["newVettedPackages"]["topologySerial"],
        json!(1)
    );
    assert_eq!(committer.topology_vetted_map().1, 1);
    assert_eq!(committer.sync_calls.load(Ordering::SeqCst), 1);

    // Negative control: `NoPrior` (`{}` and `null`) when serial == 1 MUST fail with 400 TOPOLOGY_SERIAL_MISMATCH.
    for no_prior_val in [json!({}), serde_json::Value::Null] {
        let rej = post(
            &svc,
            "/v2/package-vetting/update",
            json!({
                "expectedTopologySerial": { "serial": { "NoPrior": no_prior_val } },
                "changes": [{
                    "operation": {
                        "Unvet": { "value": { "packages": [{ "packageId": sample_pkg }] } }
                    }
                }]
            })
            .to_string()
            .into_bytes(),
        );
        assert_eq!(
            rej.status,
            400,
            "NoPrior must fail when serial > 0: {}",
            String::from_utf8_lossy(&rej.body)
        );
        let body: serde_json::Value = serde_json::from_slice(&rej.body).unwrap();
        assert_eq!(body["code"], json!("TOPOLOGY_SERIAL_MISMATCH"));
        assert_eq!(
            body["cause"],
            json!("The provided serial Some(1) did not match the expected serial None.")
        );
        assert_eq!(body["context"]["expected"], json!("None"));
        assert_eq!(body["context"]["actual"], json!("Some(1)"));
    }
    assert_eq!(
        committer.sync_calls.load(Ordering::SeqCst),
        1,
        "rejected NoPrior updates must not invoke topology sync"
    );
}

/// Atomic file-backed [`ledger_json_api::v2::JournalStore`] test double with fault injection
/// and write counters (mirrors `FileStore::write` temp-file `fsync` + `rename`).
struct DiskJournalStore {
    dir: PathBuf,
    fail_read: AtomicBool,
    fail_write: AtomicBool,
    write_calls: AtomicUsize,
}

impl DiskJournalStore {
    fn new(tag: &str) -> Arc<Self> {
        let dir = std::env::temp_dir().join(format!(
            "u64-disk-journal-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Arc::new(Self {
            dir,
            fail_read: AtomicBool::new(false),
            fail_write: AtomicBool::new(false),
            write_calls: AtomicUsize::new(0),
        })
    }

    fn journal_path(&self) -> PathBuf {
        self.dir.join("dars.journal")
    }

    fn line_count(&self) -> usize {
        std::fs::read_to_string(self.journal_path())
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count()
    }

    fn decoded_main_ids(&self) -> Vec<String> {
        self.decoded_entries()
            .into_iter()
            .map(|(id, _)| id)
            .collect()
    }

    fn decoded_entries(&self) -> Vec<(String, String)> {
        let text = std::fs::read_to_string(self.journal_path()).unwrap_or_default();
        let mut out = Vec::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let mut parts = line.split('\t');
            let dar_b64 = parts.next().expect("dar column");
            let desc = match parts.next() {
                Some(desc_b64) => String::from_utf8(
                    unbase64_for_test(desc_b64).expect("valid base64 desc in dars.journal"),
                )
                .expect("valid UTF-8 desc"),
                None => String::new(),
            };
            let bytes = unbase64_for_test(dar_b64).expect("valid base64 line in dars.journal");
            let archive = lf_archive::parse_dar_bytes(&bytes).expect("valid DAR in dars.journal");
            out.push((archive.main_package_id, desc));
        }
        out
    }
}

impl Drop for DiskJournalStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl ledger_json_api::v2::JournalStore for DiskJournalStore {
    fn read(&self, key: &str) -> Result<Option<String>, String> {
        if self.fail_read.load(Ordering::SeqCst) {
            return Err("injected journal read failure".into());
        }
        match std::fs::read_to_string(self.dir.join(key)) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    fn write(&self, key: &str, text: &str) -> Result<(), String> {
        use std::io::Write as _;
        self.write_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_write.load(Ordering::SeqCst) {
            return Err("injected journal write failure".into());
        }
        let path = self.dir.join(key);
        let tmp = self.dir.join(format!("{key}.tmp"));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        file.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
    }
}

fn unbase64_for_test(s: &str) -> Option<Vec<u8>> {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0;
    for c in s.trim_end_matches('=').bytes() {
        let v = B64.iter().position(|b| *b == c)? as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// U-64: Re-uploading the same DAR via HTTP or Admin never creates duplicate lines in
/// `dars.journal`, and `admin_remove_dar` fails closed if rewriting `dars.journal` fails before
/// mutating in-memory DAR/package registries.
#[test]
fn u64_dars_journal_dedup_and_atomic_removal_fail_closed_on_write_error() {
    let svc = Arc::new(ExecutionService::new());
    let committer = StatefulGateCommitter::new();
    let store = DiskJournalStore::new("dedup-remove");
    svc.set_journal_store_for_test(Arc::clone(&store) as Arc<_>);
    svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    let sample_bytes = std::fs::read(sample_dar()).unwrap();
    let sample_pkg = lf_archive::parse_dar_file(sample_dar())
        .unwrap()
        .main_package_id;
    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;

    // Upload sample repeatedly via HTTP + Admin: dars.journal stays at 1 line, 1 disk write.
    assert_eq!(post(&svc, "/v2/packages", sample_bytes.clone()).status, 200);
    assert_eq!(store.line_count(), 1);
    assert_eq!(store.write_calls.load(Ordering::SeqCst), 1);

    assert_eq!(post(&svc, "/v2/packages", sample_bytes.clone()).status, 200);
    assert_eq!(post(&svc, "/v2/packages", sample_bytes.clone()).status, 200);
    admin_upload_dars(
        &svc,
        &[UploadDarItem {
            bytes: &sample_bytes,
            description: Some("sample-dup"),
            expected_main_package_id: Some(&sample_pkg),
        }],
        true,
        None,
        true,
    )
    .expect("idempotent admin re-upload");
    assert_eq!(
        store.line_count(),
        1,
        "U-64: repeated HTTP/Admin re-uploads must keep dars.journal at 1 line"
    );
    assert_eq!(
        store.write_calls.load(Ordering::SeqCst),
        1,
        "idempotent re-upload of identical DAR bytes should not rewrite dars.journal"
    );

    // Upload tree-view.dar -> 2 lines.
    assert_eq!(post(&svc, "/v2/packages", tree_bytes).status, 200);
    assert_eq!(
        store.decoded_main_ids(),
        vec![sample_pkg.clone(), tree_pkg.clone()]
    );

    // Inject dars.journal write failure during admin_remove_dar: MUST fail closed (code 13)
    // BEFORE mutating in-memory loaded_dars or packages.
    store.fail_write.store(true, Ordering::SeqCst);
    let err = admin_remove_dar(&svc, &tree_pkg)
        .expect_err("dars.journal write error must fail admin_remove_dar");
    assert_eq!(err.0, 13, "expected gRPC INTERNAL (13), got {err:?}");
    assert!(
        err.1.contains("dars.journal"),
        "error should mention dars.journal: {err:?}"
    );
    assert!(
        admin_get_dar(&svc, &tree_pkg).is_ok(),
        "failed dars.journal rewrite must leave DAR in loaded_dars for safe retry"
    );
    assert_eq!(
        store.decoded_main_ids(),
        vec![sample_pkg.clone(), tree_pkg.clone()],
        "failed atomic rewrite must keep previous dars.journal intact on disk"
    );

    // Clear write failure and retry admin_remove_dar: succeeds and omits tree_pkg cleanly.
    store.fail_write.store(false, Ordering::SeqCst);
    admin_remove_dar(&svc, &tree_pkg).expect("retry admin_remove_dar must succeed");
    assert_eq!(
        store.decoded_main_ids(),
        vec![sample_pkg],
        "U-64: dars.journal must omit removed tree_pkg while keeping sample_pkg"
    );
    assert_eq!(
        admin_get_dar(&svc, &tree_pkg).expect_err("tree removed").0,
        5
    );
    assert!(svc.with_world(&tree_pkg, |_| ()).is_none());
    let pkgs: serde_json::Value = serde_json::from_slice(&get(&svc, "/v2/packages").body).unwrap();
    assert!(
        !pkgs["packageIds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id == &json!(tree_pkg)),
        "removed tree_pkg must not appear in GET /v2/packages: {pkgs}"
    );

    // Negative control (U-61-R4-F3 on JournalStore path): when dars.journal write fails during
    // upload, NEITHER POST /v2/packages NOR admin_upload_dars may invoke vetting or pollute memory.
    let ext_bytes = std::fs::read(ext_fetch_dar()).unwrap();
    let ext_pkg = lf_archive::parse_dar_file(ext_fetch_dar())
        .unwrap()
        .main_package_id;
    let serial_before_fail = committer.topology_vetted_map().1;
    store.fail_write.store(true, Ordering::SeqCst);
    let fail_http = post(&svc, "/v2/packages", ext_bytes.clone());
    assert_eq!(fail_http.status, 500);
    assert_eq!(admin_get_dar(&svc, &ext_pkg).expect_err("ext absent").0, 5);
    let fail_admin = admin_upload_dars(
        &svc,
        &[UploadDarItem {
            bytes: &ext_bytes,
            description: Some("fail-store-write"),
            expected_main_package_id: Some(&ext_pkg),
        }],
        true,
        None,
        true,
    );
    assert_eq!(fail_admin.expect_err("admin journal write failure").0, 13);
    assert_eq!(admin_get_dar(&svc, &ext_pkg).expect_err("ext absent").0, 5);
    assert_eq!(
        committer.topology_vetted_map().1,
        serial_before_fail,
        "failed JournalStore write must abort BEFORE topology vetting"
    );
    store.fail_write.store(false, Ordering::SeqCst);
}

/// U-66 + U-61-R4-F3 (Canton 3.7.2 `PackageService.scala:561-588`): Both HTTP `POST /v2/packages`
/// and Admin `admin_upload_dars` persist `dars.journal` on disk BEFORE vetting executes (crash
/// safety), AND when topology vetting is rejected they KEEP the stored DARs unvetted in
/// `dars.journal`, `loaded_dars`, and `GET /v2/packages` so they can be vetted later via
/// `/v2/package-vetting/update`.
#[test]
fn u66_vetting_rejected_upload_keeps_stored_dars_both_http_and_admin() {
    struct ObservingRejectCommitter {
        sync_id: String,
        journal_path: PathBuf,
        fail_vet: AtomicBool,
        lines_seen_at_http_vet: Mutex<Vec<usize>>,
        lines_seen_at_batch_sync: Mutex<Vec<usize>>,
        topo: Mutex<(VettedBoundsMap, u64)>,
    }

    impl ProtocolCommitter for ObservingRejectCommitter {
        fn synchronizers(&self) -> Vec<(String, String)> {
            vec![("obs-sync".to_string(), self.sync_id.clone())]
        }

        fn commit(&self, _commit: &TransactionCommit) -> Result<(), ApiError> {
            Ok(())
        }

        fn vet_loaded_dar_on(
            &self,
            _synchronizer_id: Option<&str>,
            loaded: &lf_archive::LoadedDar,
        ) -> Result<(), ApiError> {
            let lines = std::fs::read_to_string(&self.journal_path)
                .unwrap_or_default()
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count();
            self.lines_seen_at_http_vet.lock().unwrap().push(lines);
            if self.fail_vet.load(Ordering::SeqCst) {
                return Err(ApiError::SynchronizerRejected {
                    code: "TOPOLOGY_REJECTED".into(),
                    cause: "simulated synchronizer vetting rejection".into(),
                    grpc_code: 9,
                    http_status: 400,
                    category: 9,
                    details: None,
                });
            }
            let mut topo = self.topo.lock().unwrap();
            for d in &loaded.archive.dalfs {
                topo.0.insert(d.package_id.clone(), (None, None));
            }
            topo.1 += 1;
            Ok(())
        }

        fn sync_vetted_entries(
            &self,
            _synchronizer_id: Option<&str>,
            entries: &[ProtocolVettedPackage],
        ) -> Result<Option<String>, ApiError> {
            let lines = std::fs::read_to_string(&self.journal_path)
                .unwrap_or_default()
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count();
            self.lines_seen_at_batch_sync.lock().unwrap().push(lines);
            if self.fail_vet.load(Ordering::SeqCst) {
                return Err(ApiError::SynchronizerRejected {
                    code: "TOPOLOGY_REJECTED".into(),
                    cause: "simulated batch synchronizer rejection".into(),
                    grpc_code: 9,
                    http_status: 400,
                    category: 9,
                    details: None,
                });
            }
            let next: VettedBoundsMap = entries
                .iter()
                .map(|e| {
                    (
                        e.package_id.clone(),
                        (e.valid_from_micros, e.valid_until_micros),
                    )
                })
                .collect();
            let mut topo = self.topo.lock().unwrap();
            if topo.0 != next {
                topo.0 = next;
                topo.1 += 1;
            }
            Ok(Some(self.sync_id.clone()))
        }

        fn vetted_state_for(
            &self,
            _synchronizer_id: Option<&str>,
        ) -> Option<Result<ProtocolVettedState, ApiError>> {
            let topo = self.topo.lock().unwrap();
            Some(Ok(ProtocolVettedState {
                synchronizer_id: self.sync_id.clone(),
                serial: topo.1,
                packages: topo
                    .0
                    .iter()
                    .map(|(id, &(vf, vu))| ProtocolVettedPackage {
                        package_id: id.clone(),
                        valid_from_micros: vf,
                        valid_until_micros: vu,
                    })
                    .collect(),
            }))
        }

        fn all_vetted_states(&self) -> Vec<ProtocolVettedState> {
            self.vetted_state_for(None)
                .and_then(Result::ok)
                .into_iter()
                .collect()
        }
    }

    let store = DiskJournalStore::new("rollback");
    let committer = Arc::new(ObservingRejectCommitter {
        sync_id: "obs-sync::1220111111111111111111111111111111111111111111111111111111111111"
            .to_string(),
        journal_path: store.journal_path(),
        fail_vet: AtomicBool::new(false),
        lines_seen_at_http_vet: Mutex::new(Vec::new()),
        lines_seen_at_batch_sync: Mutex::new(Vec::new()),
        topo: Mutex::new((BTreeMap::new(), 0)),
    });
    let svc = Arc::new(ExecutionService::new());
    svc.set_journal_store_for_test(Arc::clone(&store) as Arc<_>);
    svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    let sample_bytes = std::fs::read(sample_dar()).unwrap();
    let sample_pkg = lf_archive::parse_dar_file(sample_dar())
        .unwrap()
        .main_package_id;
    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;
    let ext_bytes = std::fs::read(ext_fetch_dar()).unwrap();
    let ext_pkg = lf_archive::parse_dar_file(ext_fetch_dar())
        .unwrap()
        .main_package_id;

    // Seed baseline DAR.
    assert_eq!(post(&svc, "/v2/packages", sample_bytes).status, 200);
    assert_eq!(store.decoded_main_ids(), vec![sample_pkg.clone()]);

    // 1. Rejected HTTP POST /v2/packages MUST persist before vet_loaded_dar_on (2 lines observed)
    //    AND keep the stored DAR unvetted in dars.journal, loaded_dars, and GET /v2/packages
    //    (Canton 3.7.2 PackageService.scala:561-588, U-66).
    committer.fail_vet.store(true, Ordering::SeqCst);
    let rej_http = post(&svc, "/v2/packages", tree_bytes.clone());
    assert_eq!(
        rej_http.status,
        400,
        "rejected HTTP upload must return 400: {}",
        String::from_utf8_lossy(&rej_http.body)
    );
    assert_eq!(
        *committer.lines_seen_at_http_vet.lock().unwrap(),
        vec![1, 2],
        "U-61-R4-F3: dars.journal must have 2 lines on disk BEFORE vet_loaded_dar_on runs"
    );
    assert_eq!(
        store.decoded_main_ids(),
        vec![sample_pkg.clone(), tree_pkg.clone()],
        "U-66: rejected HTTP vetting must KEEP stored DAR in dars.journal"
    );
    assert!(
        admin_get_dar(&svc, &tree_pkg).is_ok(),
        "U-66: rejected HTTP vetting must KEEP stored DAR in loaded_dars"
    );
    assert!(svc.with_world(&tree_pkg, |_| ()).is_some());
    assert_eq!(get(&svc, &format!("/v2/packages/{tree_pkg}")).status, 200);

    // 2. Rejected multi-DAR admin_upload_dars MUST persist both DARs BEFORE single
    //    sync_vetted_entries (3 lines observed) AND keep BOTH stored unvetted (U-66).
    let rej_admin = admin_upload_dars(
        &svc,
        &[
            UploadDarItem {
                bytes: &tree_bytes,
                description: Some("batch-tree-rej"),
                expected_main_package_id: Some(&tree_pkg),
            },
            UploadDarItem {
                bytes: &ext_bytes,
                description: Some("batch-ext-rej"),
                expected_main_package_id: Some(&ext_pkg),
            },
        ],
        true,
        None,
        true,
    )
    .expect_err("rejected batch vetting must fail");
    assert_eq!(rej_admin.0, 9);
    assert_eq!(
        *committer.lines_seen_at_batch_sync.lock().unwrap(),
        vec![3],
        "U-61-R4-F3 + U-66: all batch DARs must be on disk BEFORE single vetting broadcast runs"
    );
    assert_eq!(
        store.decoded_main_ids(),
        vec![sample_pkg, tree_pkg.clone(), ext_pkg.clone()],
        "U-66: rejected batch vetting must KEEP both stored DARs in dars.journal"
    );
    for kept in [&tree_pkg, &ext_pkg] {
        assert!(
            admin_get_dar(&svc, kept).is_ok(),
            "U-66: stored DAR {kept} must remain in loaded_dars after vetting failure"
        );
        assert!(svc.with_world(kept, |_| ()).is_some());
        assert_eq!(get(&svc, &format!("/v2/packages/{kept}")).status, 200);
    }
    assert_eq!(
        committer.topo.lock().unwrap().1,
        1,
        "rejected vetting must leave topology serial unchanged"
    );
    let list_unvetted: serde_json::Value =
        serde_json::from_slice(&post(&svc, "/v2/package-vetting/list", b"{}".to_vec()).body)
            .unwrap();
    let vetted_ids: Vec<&str> = list_unvetted["vettedPackages"][0]["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["packageId"].as_str())
        .collect();
    assert!(!vetted_ids.contains(&tree_pkg.as_str()));
    assert!(!vetted_ids.contains(&ext_pkg.as_str()));

    // 3. Once vetting recovers, stored unvetted DARs can be vetted immediately via /v2/package-vetting/update!
    committer.fail_vet.store(false, Ordering::SeqCst);
    let vet_after = post(
        &svc,
        "/v2/package-vetting/update",
        json!({
            "changes": [{
                "operation": {
                    "Vet": {
                        "value": {
                            "packages": [
                                { "packageId": tree_pkg },
                                { "packageId": ext_pkg }
                            ]
                        }
                    }
                }
            }]
        })
        .to_string()
        .into_bytes(),
    );
    assert_eq!(
        vet_after.status,
        200,
        "U-66: stored unvetted DARs must be vettable via /v2/package-vetting/update: {}",
        String::from_utf8_lossy(&vet_after.body)
    );
    assert!(committer.topo.lock().unwrap().0.contains_key(&tree_pkg));
    assert!(committer.topo.lock().unwrap().0.contains_key(&ext_pkg));
}

/// U-66 (Canton 3.7.2 `PackageService.scala:561-588`): Sequential multi-DAR `admin_upload_dars`:
/// - Validation/storage failure on the 2nd DAR leaves the 1st DAR stored (unvetted) and aborts
///   before vetting (zero serial bump).
/// - Happy-path multi-DAR stores both DARs and vets all packages in ONE topology serial bump
///   (both protocol mode AND mock fallback mode!), preserves validity bounds on unrelated packages,
///   and re-uploading is a no-op on both `dars.journal` and topology serial.
#[test]
fn u66_multi_dar_admin_upload_sequential_storage_single_serial_bump_both_modes() {
    let svc = Arc::new(ExecutionService::new());
    let committer = StatefulGateCommitter::new();
    let store = DiskJournalStore::new("multi-dar");
    svc.set_journal_store_for_test(Arc::clone(&store) as Arc<_>);
    svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    let sample_bytes = std::fs::read(sample_dar()).unwrap();
    let sample_pkg = lf_archive::parse_dar_file(sample_dar())
        .unwrap()
        .main_package_id;
    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;
    let ext_bytes = std::fs::read(ext_fetch_dar()).unwrap();
    let ext_pkg = lf_archive::parse_dar_file(ext_fetch_dar())
        .unwrap()
        .main_package_id;

    // Baseline: upload sample and set a validity window on sample_pkg (serial -> 2).
    assert_eq!(post(&svc, "/v2/packages", sample_bytes).status, 200);
    let win_resp = post(
        &svc,
        "/v2/package-vetting/update",
        json!({
            "changes": [{
                "operation": {
                    "Vet": {
                        "value": {
                            "packages": [{ "packageId": sample_pkg }],
                            "newValidFromInclusive": "2099-01-01T00:00:00Z",
                            "newValidUntilExclusive": "2100-01-01T00:00:00Z"
                        }
                    }
                }
            }]
        })
        .to_string()
        .into_bytes(),
    );
    assert_eq!(win_resp.status, 200);
    let (topo_before, serial_before) = committer.topology_vetted_map();
    let sample_window = topo_before.get(&sample_pkg).copied().unwrap();
    assert_eq!(serial_before, 2);

    // 1. Sequential storage (PackageService.scala:571-579): 1st DAR valid, 2nd DAR corrupt ->
    //    1st DAR REMAINS stored (unvetted) in dars.journal & loaded_dars; vetting does NOT run.
    let bad_corrupt = admin_upload_dars(
        &svc,
        &[
            UploadDarItem {
                bytes: &tree_bytes,
                description: Some("valid-first"),
                expected_main_package_id: Some(&tree_pkg),
            },
            UploadDarItem {
                bytes: b"not-a-dar",
                description: Some("corrupt-second"),
                expected_main_package_id: None,
            },
        ],
        true,
        None,
        true,
    )
    .expect_err("corrupt 2nd DAR must fail batch");
    assert_eq!(bad_corrupt.0, 3);
    assert_eq!(
        store.decoded_entries(),
        vec![
            (sample_pkg.clone(), String::new()),
            (tree_pkg.clone(), "valid-first".to_string()),
        ],
        "U-66: sequentialTraverse keeps 1st stored DAR when 2nd DAR fails validation"
    );
    assert!(admin_get_dar(&svc, &tree_pkg).is_ok());
    assert_eq!(committer.topology_vetted_map().1, serial_before);
    assert!(!committer.topology_vetted_map().0.contains_key(&tree_pkg));

    // 2. 2nd DAR mismatches expected_main_package_id -> 1st DAR (ext) remains stored unvetted;
    //    2nd DAR fails without vetting.
    let bad_expected = admin_upload_dars(
        &svc,
        &[
            UploadDarItem {
                bytes: &ext_bytes,
                description: Some("valid-ext-first"),
                expected_main_package_id: Some(&ext_pkg),
            },
            UploadDarItem {
                bytes: &tree_bytes,
                description: Some("wrong-expected"),
                expected_main_package_id: Some(&ext_pkg),
            },
        ],
        true,
        None,
        true,
    )
    .expect_err("wrong expected_main_package_id on 2nd DAR must fail batch");
    assert_eq!(bad_expected.0, 3);
    assert!(bad_expected
        .1
        .contains("MAIN_PACKAGE_IN_DAR_DOES_NOT_MATCH_EXPECTED"));
    assert!(admin_get_dar(&svc, &ext_pkg).is_ok());
    assert_eq!(committer.topology_vetted_map().1, serial_before);
    assert!(!committer.topology_vetted_map().0.contains_key(&ext_pkg));

    // Remove tree & ext, then verify 2b: DAR #1 stores cleanly while DAR #2 fails during
    // protocol-node `load_loaded_dar` storage -> DAR #2 rolls back cleanly from dars.journal,
    // loaded_dars, and GET /v2/packages while DAR #1 stays stored (unvetted) without vetting.
    admin_remove_dar(&svc, &tree_pkg).expect("clean tree");
    admin_remove_dar(&svc, &ext_pkg).expect("clean ext");
    {
        let fail_call = committer.load_calls.load(Ordering::SeqCst) + 2;
        let (entered_rx, release_tx) = committer.arm_load_gate_on_call(fail_call);
        let svc_bg = Arc::clone(&svc);
        let tree_bg = tree_bytes.clone();
        let ext_bg = ext_bytes.clone();
        let tree_id_bg = tree_pkg.clone();
        let ext_id_bg = ext_pkg.clone();
        let handle = std::thread::spawn(move || {
            admin_upload_dars(
                &svc_bg,
                &[
                    UploadDarItem {
                        bytes: &tree_bg,
                        description: Some("batch-tree-before-node-fail"),
                        expected_main_package_id: Some(&tree_id_bg),
                    },
                    UploadDarItem {
                        bytes: &ext_bg,
                        description: Some("batch-ext-node-fail"),
                        expected_main_package_id: Some(&ext_id_bg),
                    },
                ],
                true,
                None,
                true,
            )
        });
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("2nd DAR must reach protocol-node load_loaded_dar");
        assert_eq!(
            store.line_count(),
            3,
            "2nd DAR must be persisted in dars.journal before load_loaded_dar fails"
        );
        committer.fail_load.store(true, Ordering::SeqCst);
        release_tx.send(()).unwrap();
        let err = handle
            .join()
            .unwrap()
            .expect_err("2nd DAR load_loaded_dar failure must abort batch");
        committer.fail_load.store(false, Ordering::SeqCst);
        assert!(
            err.1.contains("simulated protocol node load failure"),
            "unexpected error: {err:?}"
        );
        assert_eq!(
            store.decoded_entries(),
            vec![
                (sample_pkg.clone(), String::new()),
                (tree_pkg.clone(), "batch-tree-before-node-fail".to_string()),
            ],
            "U-66 + F4: 2nd DAR storage failure must roll back 2nd DAR while keeping 1st DAR stored"
        );
        assert!(admin_get_dar(&svc, &tree_pkg).is_ok());
        assert!(admin_get_dar(&svc, &ext_pkg).is_err());
        assert_eq!(get(&svc, &format!("/v2/packages/{ext_pkg}")).status, 404);
        assert_eq!(committer.topology_vetted_map().1, serial_before);
        admin_remove_dar(&svc, &tree_pkg).expect("clean tree before happy-path batch");
    }

    // 3. Positive control (protocol mode): happy-path batch [tree, ext] -> both stored & vetted in
    //    ONE topology serial bump, preserving sample_pkg validity bounds.
    let dar_ids = admin_upload_dars(
        &svc,
        &[
            UploadDarItem {
                bytes: &tree_bytes,
                description: Some("batch-tree"),
                expected_main_package_id: Some(&tree_pkg),
            },
            UploadDarItem {
                bytes: &ext_bytes,
                description: Some("batch-ext"),
                expected_main_package_id: Some(&ext_pkg),
            },
        ],
        true,
        None,
        true,
    )
    .expect("happy-path multi-DAR batch must succeed");
    assert_eq!(dar_ids, vec![tree_pkg.clone(), ext_pkg.clone()]);
    assert_eq!(
        store.decoded_entries(),
        vec![
            (sample_pkg.clone(), String::new()),
            (tree_pkg.clone(), "batch-tree".to_string()),
            (ext_pkg.clone(), "batch-ext".to_string()),
        ]
    );
    let (topo_after, serial_after) = committer.topology_vetted_map();
    assert_eq!(
        serial_after,
        serial_before + 1,
        "U-66: multi-DAR batch must vet all packages in ONE topology serial bump"
    );
    assert!(topo_after.contains_key(&tree_pkg));
    assert!(topo_after.contains_key(&ext_pkg));
    assert_eq!(
        topo_after.get(&sample_pkg).copied(),
        Some(sample_window),
        "batch vetting must preserve validity windows on unrelated packages"
    );

    // Re-uploading the same batch is a no-op on both dars.journal and topology serial.
    let writes_after_batch = store.write_calls.load(Ordering::SeqCst);
    admin_upload_dars(
        &svc,
        &[
            UploadDarItem {
                bytes: &tree_bytes,
                description: Some("batch-tree-new-desc-ignored"),
                expected_main_package_id: Some(&tree_pkg),
            },
            UploadDarItem {
                bytes: &ext_bytes,
                description: Some("batch-ext-new-desc-ignored"),
                expected_main_package_id: Some(&ext_pkg),
            },
        ],
        true,
        None,
        true,
    )
    .expect("idempotent batch re-upload");
    assert_eq!(store.write_calls.load(Ordering::SeqCst), writes_after_batch);
    assert_eq!(store.line_count(), 3);
    assert_eq!(committer.topology_vetted_map().1, serial_after);
    assert_eq!(admin_get_dar(&svc, &tree_pkg).unwrap().3, "batch-tree");
    assert_eq!(admin_get_dar(&svc, &ext_pkg).unwrap().3, "batch-ext");

    // 4. Positive + negative control (mock fallback path without vetted_state_for):
    //    multi-DAR admin_upload_dars issues ONE sync_vetted_entries call (single serial bump),
    //    and keeps both DARs stored if mock vetting fails.
    {
        let mock_svc = Arc::new(ExecutionService::new());
        let (mock_committer, _entered_rx, release_tx) = GateCommitter::new();
        release_tx.send(()).unwrap();
        mock_svc.set_committer(Arc::clone(&mock_committer) as Arc<dyn ProtocolCommitter>);

        let list_pre: serde_json::Value = serde_json::from_slice(
            &post(&mock_svc, "/v2/package-vetting/list", b"{}".to_vec()).body,
        )
        .unwrap();
        assert_eq!(list_pre["vettedPackages"], json!([]));

        admin_upload_dars(
            &mock_svc,
            &[
                UploadDarItem {
                    bytes: &tree_bytes,
                    description: Some("mock-batch-tree"),
                    expected_main_package_id: Some(&tree_pkg),
                },
                UploadDarItem {
                    bytes: &ext_bytes,
                    description: Some("mock-batch-ext"),
                    expected_main_package_id: Some(&ext_pkg),
                },
            ],
            true,
            None,
            false,
        )
        .expect("multi-DAR mock fallback must succeed");
        assert_eq!(
            mock_committer.sync_calls.load(Ordering::SeqCst),
            1,
            "U-66: multi-DAR mock fallback must issue ONE single sync_vetted_entries call"
        );
        let list_post: serde_json::Value = serde_json::from_slice(
            &post(&mock_svc, "/v2/package-vetting/list", b"{}".to_vec()).body,
        )
        .unwrap();
        assert_eq!(
            list_post["vettedPackages"][0]["topologySerial"],
            json!(2),
            "U-66: multi-DAR mock fallback must bump vetting_serial ONCE (1 -> 2): {list_post}"
        );

        // Now fail mock vetting on a fresh service: BOTH DARs remain stored (unvetted).
        let mock_fail_svc = Arc::new(ExecutionService::new());
        let (fail_committer, _rx2, tx2) = GateCommitter::new();
        fail_committer.fail_sync.store(true, Ordering::SeqCst);
        tx2.send(()).unwrap();
        mock_fail_svc.set_committer(Arc::clone(&fail_committer) as Arc<dyn ProtocolCommitter>);
        assert!(admin_upload_dars(
            &mock_fail_svc,
            &[
                UploadDarItem {
                    bytes: &tree_bytes,
                    description: Some("mock-fail-tree"),
                    expected_main_package_id: Some(&tree_pkg),
                },
                UploadDarItem {
                    bytes: &ext_bytes,
                    description: Some("mock-fail-ext"),
                    expected_main_package_id: Some(&ext_pkg),
                },
            ],
            true,
            None,
            false,
        )
        .is_err());
        assert!(admin_get_dar(&mock_fail_svc, &tree_pkg).is_ok());
        assert!(admin_get_dar(&mock_fail_svc, &ext_pkg).is_ok());
        let list_fail: serde_json::Value = serde_json::from_slice(
            &post(&mock_fail_svc, "/v2/package-vetting/list", b"{}".to_vec()).body,
        )
        .unwrap();
        assert_eq!(list_fail["vettedPackages"], json!([]));
    }
}

/// U-64-R1-F1 (storage-stage rollback): Rolling back a DAR upload that fails during the storage
/// phase (`load_loaded_dar` protocol-node load failure) MUST NOT delete contracts created
/// concurrently on existing DARs while the upload was executing.
#[test]
fn u64_r1_f1_failed_dar_upload_rollback_preserves_concurrent_acs_contracts() {
    use ledger_json_api::models::json_api::{CreateRequest, ExerciseRequest};
    use ledger_json_api::models::ledger_api::TemplateId;

    let svc = Arc::new(ExecutionService::new());
    let committer = StatefulGateCommitter::new();
    let store = DiskJournalStore::new("f1-acs-preserve");
    svc.set_journal_store_for_test(Arc::clone(&store) as Arc<_>);
    svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    let sample_bytes = std::fs::read(sample_dar()).unwrap();
    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;

    // Upload baseline sample-contract.dar (load call #1).
    assert_eq!(post(&svc, "/v2/packages", sample_bytes).status, 200);

    // Pause the 2nd upload (tree-view.dar) inside protocol-node storage (`load_loaded_dar` #2)
    // AFTER `load_loaded_dar_tracked`.
    let (entered_rx, release_tx) = committer.arm_load_gate_on_call(2);
    let svc_up = Arc::clone(&svc);
    let tree_up = tree_bytes;
    let upload_handle = std::thread::spawn(move || post(&svc_up, "/v2/packages", tree_up));

    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("upload thread must reach load_loaded_dar");

    // While upload is paused holding vetting_update_lock, create a contract concurrently outside
    // vetting_update_lock (mutates BOTH generic_contracts and active_state).
    let created = svc
        .json_create(
            &["Bank".to_string(), "Alice".to_string()],
            CreateRequest {
                template_id: TemplateId::asset_holding(),
                payload: json!({
                    "bank": "Bank",
                    "owner": "Alice",
                    "auditor": "Auditor",
                    "assetSymbol": "USD",
                    "amount": "42.0"
                }),
                meta: None,
            },
        )
        .expect("concurrent json_create must succeed while DAR upload is storing");
    let concurrent_cid = created.result.contract_id;

    // Fail protocol-node storage so the DAR upload rolls back.
    committer.fail_load.store(true, Ordering::SeqCst);
    release_tx.send(()).expect("release upload thread");
    let up_resp = upload_handle.join().expect("join upload thread");
    assert_eq!(
        up_resp.status,
        400,
        "failed storage-stage upload must return 400: {}",
        String::from_utf8_lossy(&up_resp.body)
    );
    assert_eq!(
        admin_get_dar(&svc, &tree_pkg)
            .expect_err("tree_pkg must be rolled back on storage-stage failure")
            .0,
        5
    );

    // Verify the concurrently created contract STILL exists in generic_contracts (ACS)...
    let acs = svc
        .get_active_contracts(&["Alice".to_string()])
        .expect("get_active_contracts");
    assert!(
        acs.active_contracts
            .iter()
            .any(|c| c.contract_id == concurrent_cid),
        "U-64-R1-F1: rollback of failed DAR upload wiped concurrent contract {concurrent_cid} from generic_contracts!"
    );

    // ...AND is STILL live in active_state (can be exercised via lf-eval).
    svc.json_exercise(
        &["Bank".to_string()],
        ExerciseRequest {
            template_id: TemplateId::asset_holding(),
            contract_id: concurrent_cid,
            choice: "Settle".to_string(),
            argument: json!({}),
            meta: None,
        },
    )
    .expect("U-64-R1-F1: concurrent contract must remain live and exercisable in active_state after DAR rollback");
}

/// U-64-R1-F3 (storage-stage rollback): A concurrent `POST /v2/package-vetting/list` running while
/// an in-flight DAR upload is paused inside protocol-node storage MUST NOT hydrate the uncommitted
/// DAR into `v2_state().packages` or leave stale package metadata after storage rollback.
#[test]
fn u64_r1_f3_concurrent_vetting_list_during_rejected_upload_does_not_leak_packages() {
    let svc = Arc::new(ExecutionService::new());
    let committer = StatefulGateCommitter::new();
    let store = DiskJournalStore::new("f3-hydrate-leak");
    svc.set_journal_store_for_test(Arc::clone(&store) as Arc<_>);
    svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    let sample_bytes = std::fs::read(sample_dar()).unwrap();
    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;

    // Seed baseline sample-contract.dar (load call #1).
    assert_eq!(post(&svc, "/v2/packages", sample_bytes).status, 200);

    // Pause tree-view.dar upload inside protocol-node storage (`load_loaded_dar` #2).
    let (entered_rx, release_tx) = committer.arm_load_gate_on_call(2);
    let svc_up = Arc::clone(&svc);
    let upload_handle = std::thread::spawn(move || post(&svc_up, "/v2/packages", tree_bytes));

    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("upload thread must reach load_loaded_dar");

    // While upload holds vetting_update_lock, concurrently call /v2/package-vetting/list.
    // It MUST NOT block and MUST NOT leak tree_pkg past rollback!
    let list_resp = post(&svc, "/v2/package-vetting/list", b"{}".to_vec());
    assert_eq!(
        list_resp.status,
        200,
        "concurrent vetting_list must succeed: {}",
        String::from_utf8_lossy(&list_resp.body)
    );

    // Fail protocol-node storage so upload rolls back.
    committer.fail_load.store(true, Ordering::SeqCst);
    release_tx.send(()).expect("release upload");
    let up_resp = upload_handle.join().expect("join upload");
    assert_eq!(up_resp.status, 400);

    // Assert ZERO residual leakage of tree_pkg in GET /v2/packages, /{id}, /{id}/status, or dryRun Vet.
    let pkgs_json: serde_json::Value =
        serde_json::from_slice(&get(&svc, "/v2/packages").body).unwrap();
    assert!(
        !pkgs_json["packageIds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == &json!(tree_pkg)),
        "U-64-R1-F3: rolled-back DAR leaked into GET /v2/packages: {pkgs_json}"
    );
    assert_eq!(
        get(&svc, &format!("/v2/packages/{tree_pkg}")).status,
        404,
        "U-64-R1-F3: rolled-back DAR payload leaked into GET /v2/packages/{{id}}"
    );
    let status_json: serde_json::Value =
        serde_json::from_slice(&get(&svc, &format!("/v2/packages/{tree_pkg}/status")).body)
            .unwrap();
    assert_eq!(
        status_json["packageStatus"],
        json!("PACKAGE_STATUS_UNSPECIFIED")
    );
    let dry_run = post(
        &svc,
        "/v2/package-vetting/update",
        json!({
            "dryRun": true,
            "changes": [{
                "operation": {
                    "Vet": { "value": { "packages": [{ "packageId": tree_pkg }] } }
                }
            }]
        })
        .to_string()
        .into_bytes(),
    );
    assert_eq!(
        dry_run.status,
        404,
        "U-64-R1-F3: rolled-back DAR must not resolve in dryRun Vet: {}",
        String::from_utf8_lossy(&dry_run.body)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_run.body).unwrap();
    assert_eq!(dry_json["code"], json!("UNRESOLVED_VETTING_REFERENCE"));
}

/// U-64-R1-F5 (storage-stage rollback):
/// 1. When protocol-node storage (`load_loaded_dar`) fails AND rolling back `dars.journal` ALSO
///    fails, BOTH `POST /v2/packages` (HTTP 500 `INTERNAL_ERROR`) and `admin_upload_dars`
///    (gRPC 13 `INTERNAL_ERROR`) MUST escalate instead of swallowing the rollback failure.
/// 2. When only an append-only `journal_sink` is attached (no `JournalStore`), `admin_remove_dar`
///    MUST fail closed (gRPC 13) rather than silently succeeding without updating `dars.journal`.
#[test]
fn u64_r1_f5_journal_rollback_failure_escalates_and_append_only_sink_fails_remove() {
    struct FlipJournalFailCommitter {
        sync_id: String,
        store: Arc<DiskJournalStore>,
    }

    impl ProtocolCommitter for FlipJournalFailCommitter {
        fn synchronizers(&self) -> Vec<(String, String)> {
            vec![("f5-sync".to_string(), self.sync_id.clone())]
        }

        fn commit(&self, _commit: &TransactionCommit) -> Result<(), ApiError> {
            Ok(())
        }

        fn load_loaded_dar(&self, _loaded: &lf_archive::LoadedDar) -> Result<(), ApiError> {
            self.store.fail_write.store(true, Ordering::SeqCst);
            Err(ApiError::SynchronizerRejected {
                code: "STORAGE_LOAD_FAILED".into(),
                cause: "simulated protocol node load failure".into(),
                grpc_code: 9,
                http_status: 400,
                category: 9,
                details: None,
            })
        }

        fn vetted_state_for(
            &self,
            _synchronizer_id: Option<&str>,
        ) -> Option<Result<ProtocolVettedState, ApiError>> {
            Some(Ok(ProtocolVettedState {
                synchronizer_id: self.sync_id.clone(),
                serial: 1,
                packages: Vec::new(),
            }))
        }

        fn all_vetted_states(&self) -> Vec<ProtocolVettedState> {
            self.vetted_state_for(None)
                .and_then(Result::ok)
                .into_iter()
                .collect()
        }
    }

    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;
    let ext_bytes = std::fs::read(ext_fetch_dar()).unwrap();
    let ext_pkg = lf_archive::parse_dar_file(ext_fetch_dar())
        .unwrap()
        .main_package_id;

    let store = DiskJournalStore::new("f5-rollback-fail");
    let committer = Arc::new(FlipJournalFailCommitter {
        sync_id: "f5-sync::1220222222222222222222222222222222222222222222222222222222222222"
            .to_string(),
        store: Arc::clone(&store),
    });
    let svc = Arc::new(ExecutionService::new());
    svc.set_journal_store_for_test(Arc::clone(&store) as Arc<_>);
    svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    // 1a. HTTP POST /v2/packages: storage load fails (400) + journal rollback fails -> escalates to 500.
    let http_resp = post(&svc, "/v2/packages", tree_bytes.clone());
    assert_eq!(
        http_resp.status,
        500,
        "U-64-R1-F5: failed journal rollback must escalate HTTP upload to 500: {}",
        String::from_utf8_lossy(&http_resp.body)
    );
    let http_body = String::from_utf8_lossy(&http_resp.body);
    assert!(
        http_body.contains("INTERNAL_ERROR")
            && http_body.contains("failed to roll back dars.journal")
            && http_body.contains("simulated protocol node load failure"),
        "unexpected HTTP escalation body: {http_body}"
    );
    assert_eq!(
        admin_get_dar(&svc, &tree_pkg)
            .expect_err("memory still rolled back")
            .0,
        5
    );

    // 1b. Admin admin_upload_dars: storage load fails (gRPC 9) + journal rollback fails -> escalates to gRPC 13.
    store.fail_write.store(false, Ordering::SeqCst);
    let admin_err = admin_upload_dars(
        &svc,
        &[UploadDarItem {
            bytes: &ext_bytes,
            description: Some("f5-admin"),
            expected_main_package_id: Some(&ext_pkg),
        }],
        true,
        None,
        true,
    )
    .expect_err("failed admin rollback must error");
    assert_eq!(
        admin_err.0, 13,
        "U-64-R1-F5: failed journal rollback must escalate admin upload to gRPC 13: {admin_err:?}"
    );
    assert!(
        admin_err.1.contains("INTERNAL_ERROR")
            && admin_err.1.contains("failed to roll back dars.journal")
            && admin_err.1.contains("simulated protocol node load failure"),
        "unexpected admin escalation error: {admin_err:?}"
    );
    assert_eq!(
        admin_get_dar(&svc, &ext_pkg)
            .expect_err("memory still rolled back")
            .0,
        5
    );

    // 2. Append-only journal_sink without JournalStore: admin_remove_dar MUST fail closed (gRPC 13).
    let sink_svc = Arc::new(ExecutionService::new());
    sink_svc.set_journal_sink_for_test(Arc::new(|_key, _line| Ok(())));
    admin_upload_dars(
        &sink_svc,
        &[UploadDarItem {
            bytes: &tree_bytes,
            description: Some("append-only"),
            expected_main_package_id: Some(&tree_pkg),
        }],
        false,
        None,
        true,
    )
    .expect("upload with append-only sink");
    let rm_err = admin_remove_dar(&sink_svc, &tree_pkg)
        .expect_err("U-64-R1-F5: admin_remove_dar must fail closed on append-only journal_sink");
    assert_eq!(rm_err.0, 13, "expected gRPC INTERNAL (13), got {rm_err:?}");
    assert!(
        rm_err.1.contains("append-only journal_sink"),
        "unexpected error: {rm_err:?}"
    );
    assert!(
        admin_get_dar(&sink_svc, &tree_pkg).is_ok(),
        "fail-closed removal must preserve DAR in loaded_dars"
    );
}

/// U-64-R1-F7: If `admin_remove_dar` commits topology unvetting and THEN `dars.journal` rewrite
/// fails, local vetting state (`v2_state().packages` and `vetting_serial`) immediately reflects the
/// committed unvetting, and retrying `admin_remove_dar` finishes deletion without re-syncing
/// topology or double-bumping `vetting_serial` (verified in BOTH protocol and mock modes).
#[test]
fn u64_r1_f7_remove_dar_reflects_committed_unvet_before_journal_write_and_retries_cleanly() {
    let sample_bytes = std::fs::read(sample_dar()).unwrap();
    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;

    // 1. Protocol mode (`StatefulGateCommitter`).
    {
        let svc = Arc::new(ExecutionService::new());
        let committer = StatefulGateCommitter::new();
        let store = DiskJournalStore::new("f7-proto");
        svc.set_journal_store_for_test(Arc::clone(&store) as Arc<_>);
        svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

        assert_eq!(post(&svc, "/v2/packages", sample_bytes.clone()).status, 200);
        assert_eq!(post(&svc, "/v2/packages", tree_bytes.clone()).status, 200);
        let syncs_before = committer.sync_calls.load(Ordering::SeqCst);
        let list_before: serde_json::Value =
            serde_json::from_slice(&post(&svc, "/v2/package-vetting/list", b"{}".to_vec()).body)
                .unwrap();
        let serial_before = list_before["vettedPackages"][0]["topologySerial"]
            .as_u64()
            .unwrap();

        store.fail_write.store(true, Ordering::SeqCst);
        let err = admin_remove_dar(&svc, &tree_pkg).expect_err("journal write must fail");
        assert_eq!(err.0, 13);
        assert!(admin_get_dar(&svc, &tree_pkg).is_ok());
        assert_eq!(
            committer.sync_calls.load(Ordering::SeqCst),
            syncs_before + 1
        );

        let list_mid: serde_json::Value =
            serde_json::from_slice(&post(&svc, "/v2/package-vetting/list", b"{}".to_vec()).body)
                .unwrap();
        assert_eq!(
            list_mid["vettedPackages"][0]["topologySerial"].as_u64(),
            Some(serial_before + 1),
            "protocol mode: committed unvet must advance serial once"
        );
        let mid_ids: Vec<&str> = list_mid["vettedPackages"][0]["packages"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["packageId"].as_str())
            .collect();
        assert!(
            !mid_ids.contains(&tree_pkg.as_str()),
            "protocol mode: tree_pkg must already appear unvetted after committed sync"
        );

        store.fail_write.store(false, Ordering::SeqCst);
        admin_remove_dar(&svc, &tree_pkg).expect("retry admin_remove_dar must succeed");
        assert_eq!(
            committer.sync_calls.load(Ordering::SeqCst),
            syncs_before + 1,
            "protocol mode: retry must not invoke redundant topology sync"
        );
        let list_after: serde_json::Value =
            serde_json::from_slice(&post(&svc, "/v2/package-vetting/list", b"{}".to_vec()).body)
                .unwrap();
        assert_eq!(
            list_after["vettedPackages"][0]["topologySerial"].as_u64(),
            Some(serial_before + 1),
            "protocol mode: retry must not double-bump topologySerial"
        );
        assert_eq!(admin_get_dar(&svc, &tree_pkg).expect_err("removed").0, 5);
    }

    // 2. Mock mode (`GateCommitter` — no `protocol_all_vetted_states`, relies on `v2_state().packages`).
    {
        let svc = Arc::new(ExecutionService::new());
        let (committer, _entered_rx, release_tx) = GateCommitter::new();
        release_tx.send(()).unwrap();
        let store = DiskJournalStore::new("f7-mock");
        svc.set_journal_store_for_test(Arc::clone(&store) as Arc<_>);
        svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

        assert_eq!(post(&svc, "/v2/packages", sample_bytes).status, 200);
        assert_eq!(post(&svc, "/v2/packages", tree_bytes).status, 200);
        let syncs_before = committer.sync_calls.load(Ordering::SeqCst);
        let list_before: serde_json::Value =
            serde_json::from_slice(&post(&svc, "/v2/package-vetting/list", b"{}".to_vec()).body)
                .unwrap();
        let serial_before = list_before["vettedPackages"][0]["topologySerial"]
            .as_u64()
            .unwrap();

        store.fail_write.store(true, Ordering::SeqCst);
        let err = admin_remove_dar(&svc, &tree_pkg).expect_err("journal write must fail");
        assert_eq!(err.0, 13);
        assert!(admin_get_dar(&svc, &tree_pkg).is_ok());
        assert_eq!(
            committer.sync_calls.load(Ordering::SeqCst),
            syncs_before + 1
        );

        // Immediately after failed journal write, mock vetting_list MUST already show tree_pkg
        // unvetted and serial incremented ONCE (not stale vetted=true).
        let list_mid: serde_json::Value =
            serde_json::from_slice(&post(&svc, "/v2/package-vetting/list", b"{}".to_vec()).body)
                .unwrap();
        assert_eq!(
            list_mid["vettedPackages"][0]["topologySerial"].as_u64(),
            Some(serial_before + 1),
            "U-64-R1-F7: mock mode must immediately advance vetting_serial after committed sync"
        );
        let mid_ids: Vec<&str> = list_mid["vettedPackages"][0]["packages"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["packageId"].as_str())
            .collect();
        assert!(
            !mid_ids.contains(&tree_pkg.as_str()),
            "U-64-R1-F7: mock mode must immediately mark exclusive packages unvetted: {mid_ids:?}"
        );

        // Retry with write enabled: MUST NOT call sync_vetted_packages again or double-bump serial!
        store.fail_write.store(false, Ordering::SeqCst);
        admin_remove_dar(&svc, &tree_pkg).expect("retry mock admin_remove_dar must succeed");
        assert_eq!(
            committer.sync_calls.load(Ordering::SeqCst),
            syncs_before + 1,
            "U-64-R1-F7: retry in mock mode must NOT re-call sync_vetted_packages"
        );
        let list_after: serde_json::Value =
            serde_json::from_slice(&post(&svc, "/v2/package-vetting/list", b"{}".to_vec()).body)
                .unwrap();
        assert_eq!(
            list_after["vettedPackages"][0]["topologySerial"].as_u64(),
            Some(serial_before + 1),
            "U-64-R1-F7: retry in mock mode must NOT double-bump vetting_serial"
        );
        assert_eq!(admin_get_dar(&svc, &tree_pkg).expect_err("removed").0, 5);
    }
}

/// U-64-R1-F8: Passing duplicate DARs (`[tree, tree]`) within a single `admin_upload_dars` batch
/// returns both main package IDs in order while writing ONE deduplicated line to `dars.journal`
/// and issuing ONE topology vetting serial bump.
#[test]
fn u64_r1_f8_intra_batch_duplicate_dars_deduplicated_single_write_and_serial() {
    let svc = Arc::new(ExecutionService::new());
    let committer = StatefulGateCommitter::new();
    let store = DiskJournalStore::new("f8-intra-dup");
    svc.set_journal_store_for_test(Arc::clone(&store) as Arc<_>);
    svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;

    let ids = admin_upload_dars(
        &svc,
        &[
            UploadDarItem {
                bytes: &tree_bytes,
                description: Some("dup-1"),
                expected_main_package_id: Some(&tree_pkg),
            },
            UploadDarItem {
                bytes: &tree_bytes,
                description: Some("dup-2"),
                expected_main_package_id: Some(&tree_pkg),
            },
        ],
        true,
        None,
        true,
    )
    .expect("intra-batch duplicate DAR upload must succeed");
    assert_eq!(ids, vec![tree_pkg.clone(), tree_pkg.clone()]);
    assert_eq!(store.line_count(), 1);
    assert_eq!(store.write_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        store.decoded_entries(),
        vec![(tree_pkg.clone(), "dup-1".to_string())],
        "Medium #2: intra-batch duplicate must preserve FIRST entry description"
    );
    assert_eq!(admin_get_dar(&svc, &tree_pkg).unwrap().3, "dup-1");
    assert_eq!(committer.sync_calls.load(Ordering::SeqCst), 1);
    assert_eq!(committer.topology_vetted_map().1, 1);
}

/// Medium #1: A corrupt base64 or corrupt DAR line in `dars.journal` MUST fail closed (HTTP 500 /
/// gRPC 13) on unrelated uploads and removals without overwriting or dropping the corrupt line.
#[test]
fn medium1_corrupt_dars_journal_line_fails_closed_without_wiping_journal() {
    let svc = Arc::new(ExecutionService::new());
    let committer = StatefulGateCommitter::new();
    let store = DiskJournalStore::new("medium1-corrupt-line");
    svc.set_journal_store_for_test(Arc::clone(&store) as Arc<_>);
    svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    let sample_bytes = std::fs::read(sample_dar()).unwrap();
    let sample_pkg = lf_archive::parse_dar_file(sample_dar())
        .unwrap()
        .main_package_id;
    let tree_bytes = std::fs::read(tree_dar()).unwrap();
    let tree_pkg = lf_archive::parse_dar_file(tree_dar())
        .unwrap()
        .main_package_id;

    // Seed baseline sample DAR in memory + journal.
    assert_eq!(post(&svc, "/v2/packages", sample_bytes).status, 200);
    let good_journal = std::fs::read_to_string(store.journal_path()).unwrap();

    // Append a corrupt base64 line to dars.journal on disk.
    let corrupted = format!("{good_journal}corrupt-line-not-base64!!!\n");
    std::fs::write(store.journal_path(), &corrupted).unwrap();

    // 1. Unrelated HTTP POST /v2/packages MUST fail closed with 500 and NOT touch dars.journal.
    let http_err = post(&svc, "/v2/packages", tree_bytes.clone());
    assert_eq!(
        http_err.status,
        500,
        "Medium #1: corrupt dars.journal line must fail HTTP upload with 500: {}",
        String::from_utf8_lossy(&http_err.body)
    );
    assert_eq!(
        std::fs::read_to_string(store.journal_path()).unwrap(),
        corrupted,
        "Medium #1: failed HTTP upload must NEVER wipe corrupt dars.journal line"
    );
    assert_eq!(
        admin_get_dar(&svc, &tree_pkg).expect_err("tree absent").0,
        5
    );

    // 2. Unrelated Admin admin_upload_dars MUST fail closed with gRPC 13 and NOT touch dars.journal.
    let admin_err = admin_upload_dars(
        &svc,
        &[UploadDarItem {
            bytes: &tree_bytes,
            description: Some("must-fail-medium1"),
            expected_main_package_id: Some(&tree_pkg),
        }],
        true,
        None,
        true,
    )
    .expect_err("Medium #1: corrupt dars.journal line must fail admin upload");
    assert_eq!(admin_err.0, 13, "{admin_err:?}");
    assert_eq!(
        std::fs::read_to_string(store.journal_path()).unwrap(),
        corrupted
    );
    assert_eq!(
        admin_get_dar(&svc, &tree_pkg).expect_err("tree absent").0,
        5
    );

    // 3. Admin admin_remove_dar MUST fail closed with gRPC 13 and preserve both journal & loaded_dars.
    let rm_err = admin_remove_dar(&svc, &sample_pkg)
        .expect_err("Medium #1: corrupt dars.journal line must fail admin_remove_dar");
    assert_eq!(rm_err.0, 13, "{rm_err:?}");
    assert_eq!(
        std::fs::read_to_string(store.journal_path()).unwrap(),
        corrupted
    );
    assert!(admin_get_dar(&svc, &sample_pkg).is_ok());
}

/// Builds a distinct valid DAR ZIP containing the exact same DALF entries as `dar_bytes` plus a
/// harmless ZIP archive comment (so `repacked != dar_bytes` while `main_package_id` is identical).
fn append_zip_comment(dar_bytes: &[u8], comment: &[u8]) -> Vec<u8> {
    // End of Central Directory (EOCD) signature `PK\x05\x06` is the last 22 bytes when comment is empty.
    let eocd_pos = dar_bytes
        .windows(4)
        .rposition(|w| w == [0x50, 0x4b, 0x05, 0x06])
        .expect("EOCD header in DAR zip");
    assert_eq!(
        u16::from_le_bytes([dar_bytes[eocd_pos + 20], dar_bytes[eocd_pos + 21]]),
        0,
        "fixture DAR expected to have empty zip comment"
    );
    let mut out = dar_bytes.to_vec();
    let comment_len = u16::try_from(comment.len()).expect("u16 comment len");
    out[eocd_pos + 20..eocd_pos + 22].copy_from_slice(&comment_len.to_le_bytes());
    out.extend_from_slice(comment);
    out
}

/// Medium #2: Mirror Canton 3.7.2 `DbDamlPackageStore.insertOrUpdateDar` (`on conflict
/// (main_package_id) do nothing`): uploading a second DAR with the same `main_package_id` (even
/// with distinct bytes and a different description) MUST keep the FIRST uploaded DAR bytes,
/// package list, and description in `dars.journal`, `loaded_dars`, and `admin_get_dar`, while
/// STILL performing vetting when `vet_all_packages == true`.
#[test]
fn medium2_duplicate_main_package_id_keeps_first_dar_bytes_and_description_while_still_vetting() {
    let svc = Arc::new(ExecutionService::new());
    let committer = StatefulGateCommitter::new();
    let store = DiskJournalStore::new("medium2-first-wins");
    svc.set_journal_store_for_test(Arc::clone(&store) as Arc<_>);
    svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    let dar_first = std::fs::read(tree_dar()).unwrap();
    let dar_second = append_zip_comment(&dar_first, b"second-upload-variant-bytes");
    assert_ne!(dar_first, dar_second);
    let tree_pkg = lf_archive::parse_dar_bytes(&dar_first)
        .unwrap()
        .main_package_id;
    assert_eq!(
        lf_archive::parse_dar_bytes(&dar_second)
            .unwrap()
            .main_package_id,
        tree_pkg
    );

    // 1. Upload FIRST DAR unvetted with description "first-dar-desc".
    admin_upload_dars(
        &svc,
        &[UploadDarItem {
            bytes: &dar_first,
            description: Some("first-dar-desc"),
            expected_main_package_id: Some(&tree_pkg),
        }],
        false,
        None,
        true,
    )
    .expect("first upload must succeed");
    assert_eq!(store.write_calls.load(Ordering::SeqCst), 1);
    assert!(!committer.topology_vetted_map().0.contains_key(&tree_pkg));

    // 2. Upload SECOND DAR (distinct bytes + description "second-dar-desc") with vet_all_packages=true.
    admin_upload_dars(
        &svc,
        &[UploadDarItem {
            bytes: &dar_second,
            description: Some("second-dar-desc"),
            expected_main_package_id: Some(&tree_pkg),
        }],
        true,
        None,
        true,
    )
    .expect("second duplicate upload with vetting must succeed");

    // FIRST DAR bytes and description MUST win in loaded_dars, GetDar, ListDars, and dars.journal!
    let (got_bytes, _, _, got_desc) = admin_get_dar(&svc, &tree_pkg).expect("get dar");
    assert_eq!(
        got_bytes, dar_first,
        "Medium #2: GetDar must preserve FIRST uploaded DAR bytes (on conflict do nothing)"
    );
    assert_eq!(
        got_desc, "first-dar-desc",
        "Medium #2: GetDar must preserve FIRST uploaded DAR description"
    );
    let list_desc = svc
        .loaded_dar_descriptions()
        .into_iter()
        .find(|(id, _, _, _)| id == &tree_pkg)
        .expect("listed dar")
        .3;
    assert_eq!(list_desc, "first-dar-desc");
    assert_eq!(
        store.write_calls.load(Ordering::SeqCst),
        1,
        "Medium #2: duplicate upload must not overwrite dars.journal"
    );
    assert_eq!(
        store.decoded_entries(),
        vec![(tree_pkg.clone(), "first-dar-desc".to_string())]
    );

    // AND vetting MUST still have executed on the 2nd upload!
    assert!(
        committer.topology_vetted_map().0.contains_key(&tree_pkg),
        "Medium #2: duplicate upload with vet_all_packages=true must still vet the package"
    );
    assert_eq!(committer.topology_vetted_map().1, 1);
}
