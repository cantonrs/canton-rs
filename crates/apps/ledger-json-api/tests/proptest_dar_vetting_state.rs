//! Property-based tests for DAR storage, deduplication, vetting, removal, and restart
//! recovery checked against a Canton 3.7.2 reference model (`PackageService.scala:566-587` +
//! `DbDamlPackageStore.scala:313-314`, covering U-61, U-64, U-66).
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use ledger_json_api::service::{
    ApiError, ExecutionService, ProtocolCommitter, ProtocolVettedPackage, ProtocolVettedState,
    TransactionCommit,
};
use ledger_json_api::v2::JournalStore;
use ledger_json_api::v2_packages::{
    admin_get_dar, admin_remove_dar, admin_unvet_dar, admin_upload_dars, admin_vet_dar,
    UploadDarItem,
};
use proptest::prelude::*;

const SYNC_ID: &str = "proptest-sync::1220aa";

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    const TABLE: [i8; 128] = {
        let mut t = [-1i8; 128];
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut i = 0usize;
        while i < alphabet.len() {
            t[alphabet[i] as usize] = i as i8;
            i += 1;
        }
        t
    };
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".into());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let mut vals = [0u32; 4];
        let mut pad = 0usize;
        for (idx, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                pad += 1;
                vals[idx] = 0;
            } else if b < 128 && TABLE[b as usize] >= 0 {
                vals[idx] = TABLE[b as usize] as u32;
            } else {
                return Err(format!("invalid base64 byte {b}"));
            }
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push(((n >> 16) & 0xFF) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if pad < 1 {
            out.push((n & 0xFF) as u8);
        }
    }
    Ok(out)
}

struct DarFixture {
    bytes: Vec<u8>,
    main_package_id: String,
    package_ids: BTreeSet<String>,
}

fn dar_fixtures() -> &'static [DarFixture] {
    static FIXTURES: OnceLock<Vec<DarFixture>> = OnceLock::new();
    FIXTURES.get_or_init(|| {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let paths = [
            "contracts/target/sample-contract.dar",
            "contracts/fixtures/tree/target/tree-view.dar",
            "contracts/fixtures/extfetch/target/ext-fetch.dar",
            "contracts/fixtures/fetch/target/fetch-pact.dar",
        ];
        paths
            .iter()
            .map(|rel| {
                let bytes = std::fs::read(root.join(rel)).unwrap();
                let (loaded, _) = lf_archive::parse_shared_dar_for_upload_with_payloads(
                    std::io::Cursor::new(&bytes),
                )
                .unwrap();
                let package_ids: BTreeSet<String> = loaded.packages.keys().cloned().collect();
                DarFixture {
                    bytes,
                    main_package_id: loaded.archive.main_package_id,
                    package_ids,
                }
            })
            .collect()
    })
}

/// In-memory `JournalStore` with injectable write failure for U-64/U-66 crash/fault testing.
#[derive(Default)]
struct FaultyJournalStore {
    files: Mutex<BTreeMap<String, String>>,
    fail_writes: AtomicBool,
}

impl FaultyJournalStore {
    fn set_fail_writes(&self, fail: bool) {
        self.fail_writes.store(fail, Ordering::SeqCst);
    }

    fn raw_dars_journal(&self) -> String {
        self.files
            .lock()
            .unwrap()
            .get("dars.journal")
            .cloned()
            .unwrap_or_default()
    }
}

impl JournalStore for FaultyJournalStore {
    fn read(&self, key: &str) -> Result<Option<String>, String> {
        Ok(self.files.lock().unwrap().get(key).cloned())
    }

    fn write(&self, key: &str, text: &str) -> Result<(), String> {
        if self.fail_writes.load(Ordering::SeqCst) {
            return Err("injected journal write failure".to_string());
        }
        self.files
            .lock()
            .unwrap()
            .insert(key.to_string(), text.to_string());
        Ok(())
    }
}

/// Stateful mock `ProtocolCommitter` representing one connected synchronizer's authoritative
/// topology `VettedPackages` state with injectable vetting failure.
struct StatefulVettingCommitter {
    vetted: Mutex<Vec<ProtocolVettedPackage>>,
    serial: Mutex<u32>,
    fail_vet: AtomicBool,
}

impl StatefulVettingCommitter {
    fn new() -> Self {
        Self {
            vetted: Mutex::new(Vec::new()),
            serial: Mutex::new(0),
            fail_vet: AtomicBool::new(false),
        }
    }

    fn set_fail_vet(&self, fail: bool) {
        self.fail_vet.store(fail, Ordering::SeqCst);
    }

    fn vetted_ids(&self) -> BTreeSet<String> {
        self.vetted
            .lock()
            .unwrap()
            .iter()
            .map(|e| e.package_id.clone())
            .collect()
    }

    fn current_serial(&self) -> u32 {
        *self.serial.lock().unwrap()
    }
}

impl ProtocolCommitter for StatefulVettingCommitter {
    fn commit(&self, _commit: &TransactionCommit) -> Result<(), ApiError> {
        Ok(())
    }

    fn vet_dar_on(&self, _synchronizer_id: Option<&str>, dar_bytes: &[u8]) -> Result<(), ApiError> {
        if self.fail_vet.load(Ordering::SeqCst) {
            return Err(ApiError::SynchronizerRejected {
                code: "TOPOLOGY_VETTING_REJECTED".into(),
                cause: "injected vetting failure".into(),
                grpc_code: 9,
                http_status: 400,
                category: 9,
                details: None,
            });
        }
        let fx = dar_fixtures()
            .iter()
            .find(|f| f.bytes.as_slice() == dar_bytes)
            .expect("known fixture DAR");
        let mut guard = self.vetted.lock().unwrap();
        let mut serial = self.serial.lock().unwrap();
        let mut existing: BTreeSet<String> = guard.iter().map(|e| e.package_id.clone()).collect();
        let mut changed = false;
        for pid in &fx.package_ids {
            if existing.insert(pid.clone()) {
                guard.push(ProtocolVettedPackage {
                    package_id: pid.clone(),
                    valid_from_micros: None,
                    valid_until_micros: None,
                });
                changed = true;
            }
        }
        if changed {
            *serial += 1;
        }
        Ok(())
    }

    fn sync_vetted_entries(
        &self,
        _synchronizer_id: Option<&str>,
        entries: &[ProtocolVettedPackage],
    ) -> Result<Option<String>, ApiError> {
        if self.fail_vet.load(Ordering::SeqCst) {
            return Err(ApiError::SynchronizerRejected {
                code: "TOPOLOGY_VETTING_REJECTED".into(),
                cause: "injected vetting failure".into(),
                grpc_code: 9,
                http_status: 400,
                category: 9,
                details: None,
            });
        }
        let mut guard = self.vetted.lock().unwrap();
        let mut serial = self.serial.lock().unwrap();
        let old_ids: BTreeSet<&str> = guard.iter().map(|e| e.package_id.as_str()).collect();
        let new_ids: BTreeSet<&str> = entries.iter().map(|e| e.package_id.as_str()).collect();
        if old_ids != new_ids {
            *serial += 1;
            *guard = entries.to_vec();
        }
        Ok(Some(SYNC_ID.to_string()))
    }

    fn vetted_state_for(
        &self,
        _synchronizer_id: Option<&str>,
    ) -> Option<Result<ProtocolVettedState, ApiError>> {
        let packages = self.vetted.lock().unwrap().clone();
        let serial = u64::from(*self.serial.lock().unwrap());
        Some(Ok(ProtocolVettedState {
            synchronizer_id: SYNC_ID.to_string(),
            packages,
            serial,
        }))
    }

    fn all_vetted_states(&self) -> Vec<ProtocolVettedState> {
        let packages = self.vetted.lock().unwrap().clone();
        let serial = u64::from(*self.serial.lock().unwrap());
        vec![ProtocolVettedState {
            synchronizer_id: SYNC_ID.to_string(),
            packages,
            serial,
        }]
    }
}

/// Canton 3.7.2 reference model (`PackageService.scala:566-587` + `DbDamlPackageStore.scala:313-314`):
/// - `stored_dars`: ordered map of `main_package_id -> (description, package_ids)` with
///   first-write-wins (`on conflict (main_package_id) do nothing`).
/// - `vetted_packages`: authoritative set of vetted package IDs on the connected synchronizer.
#[derive(Default)]
struct CantonPackageModel {
    /// `main_package_id -> (first_description, package_ids)`
    stored_dars: BTreeMap<String, (String, BTreeSet<String>)>,
    vetted_packages: BTreeSet<String>,
}

impl CantonPackageModel {
    fn exclusive_packages_of(&self, main_id: &str) -> BTreeSet<String> {
        let Some((_, pkgs)) = self.stored_dars.get(main_id) else {
            return BTreeSet::new();
        };
        pkgs.iter()
            .filter(|pid| {
                !self
                    .stored_dars
                    .iter()
                    .any(|(other_main, (_, other_pkgs))| {
                        other_main != main_id && other_pkgs.contains(*pid)
                    })
            })
            .cloned()
            .collect()
    }
}

/// Rebuilds a fresh `ExecutionService` from `dars.journal` and the existing topology committer,
/// mirroring participant restart (`protocol.rs::replay_persisted_dars`).
fn restart_service(
    journal: Arc<FaultyJournalStore>,
    committer: Arc<StatefulVettingCommitter>,
) -> Arc<ExecutionService> {
    let svc = Arc::new(ExecutionService::new());
    svc.set_journal_store_for_test(Arc::clone(&journal) as Arc<dyn JournalStore>);
    svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    let raw = journal.raw_dars_journal();
    let mut decoded_items: Vec<(Vec<u8>, String)> = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (dar_b64, desc) = match trimmed.split_once('\t') {
            Some((b64, desc_b64)) => {
                let d = String::from_utf8(base64_decode(desc_b64).unwrap()).unwrap();
                (b64, d)
            }
            None => (trimmed, String::new()),
        };
        let bytes = base64_decode(dar_b64).unwrap();
        decoded_items.push((bytes, desc));
    }

    if !decoded_items.is_empty() {
        let items: Vec<UploadDarItem<'_>> = decoded_items
            .iter()
            .map(|(bytes, desc)| UploadDarItem {
                bytes: bytes.as_slice(),
                description: if desc.is_empty() {
                    None
                } else {
                    Some(desc.as_str())
                },
                expected_main_package_id: None,
            })
            .collect();
        // Storage-only replay on restart (`record_external = false`, `vet_all_packages = false`).
        admin_upload_dars(&svc, &items, false, None, false).unwrap();
    }
    svc
}

#[derive(Debug, Clone)]
enum DarOp {
    Upload {
        dar_idx: usize,
        desc_tag: u8,
        vet_all: bool,
        inject_vet_fail: bool,
        inject_journal_fail: bool,
    },
    Vet {
        dar_idx: usize,
        inject_vet_fail: bool,
    },
    Unvet {
        dar_idx: usize,
        inject_vet_fail: bool,
    },
    Remove {
        dar_idx: usize,
        inject_vet_fail: bool,
        inject_journal_fail: bool,
    },
    Restart,
}

fn dar_op_strategy() -> impl Strategy<Value = DarOp> {
    prop_oneof![
        4 => (0usize..4, 0u8..5, any::<bool>(), prop::bool::weighted(0.25), prop::bool::weighted(0.15))
            .prop_map(|(dar_idx, desc_tag, vet_all, inject_vet_fail, inject_journal_fail)| DarOp::Upload {
                dar_idx,
                desc_tag,
                vet_all,
                inject_vet_fail,
                inject_journal_fail,
            }),
        2 => (0usize..4, prop::bool::weighted(0.25))
            .prop_map(|(dar_idx, inject_vet_fail)| DarOp::Vet { dar_idx, inject_vet_fail }),
        2 => (0usize..4, prop::bool::weighted(0.25))
            .prop_map(|(dar_idx, inject_vet_fail)| DarOp::Unvet { dar_idx, inject_vet_fail }),
        3 => (0usize..4, prop::bool::weighted(0.25), prop::bool::weighted(0.15))
            .prop_map(|(dar_idx, inject_vet_fail, inject_journal_fail)| DarOp::Remove {
                dar_idx,
                inject_vet_fail,
                inject_journal_fail,
            }),
        2 => Just(DarOp::Restart),
    ]
}

/// Checks that `ExecutionService`, `dars.journal`, and `StatefulVettingCommitter` match the
/// Canton 3.7.2 `CantonPackageModel` on every single observable invariant.
fn assert_matches_model(
    svc: &ExecutionService,
    journal: &FaultyJournalStore,
    committer: &StatefulVettingCommitter,
    model: &CantonPackageModel,
    fixtures: &[DarFixture],
) -> Result<(), TestCaseError> {
    // 1. Every fixture DAR is present in `admin_get_dar` iff present in `model.stored_dars`.
    for fx in fixtures {
        let got = admin_get_dar(svc, &fx.main_package_id);
        let expected_present = model.stored_dars.contains_key(&fx.main_package_id);
        prop_assert_eq!(
            got.is_ok(),
            expected_present,
            "DAR {} presence mismatch: got={:?}, expected={}",
            fx.main_package_id,
            got.as_ref().map(|_| "Ok"),
            expected_present
        );
    }

    // 2. Authoritative topology vetted package set matches `model.vetted_packages`.
    prop_assert_eq!(committer.vetted_ids(), model.vetted_packages.clone());

    // 3. `dars.journal` has zero duplicate `main_package_id`s, exact membership matching
    //    `model.stored_dars`, and preserves first-uploaded description (`DbDamlPackageStore`).
    let raw = journal.raw_dars_journal();
    let mut seen_in_journal: BTreeMap<String, String> = BTreeMap::new();
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let (dar_b64, desc) = match line.split_once('\t') {
            Some((b64, d_b64)) => {
                let d = String::from_utf8(base64_decode(d_b64).unwrap()).unwrap();
                (b64, d)
            }
            None => (line, String::new()),
        };
        let bytes = base64_decode(dar_b64).unwrap();
        let main_id = fixtures
            .iter()
            .find(|fx| fx.bytes == bytes)
            .map(|fx| fx.main_package_id.clone())
            .unwrap_or_else(|| lf_archive::parse_dar_bytes(&bytes).unwrap().main_package_id);
        prop_assert!(
            seen_in_journal.insert(main_id.clone(), desc).is_none(),
            "duplicate main_package_id {main_id} in dars.journal (U-64 / DbDamlPackageStore violation)"
        );
    }
    let expected_ids: BTreeSet<String> = model.stored_dars.keys().cloned().collect();
    let actual_ids: BTreeSet<String> = seen_in_journal.keys().cloned().collect();
    prop_assert_eq!(
        actual_ids,
        expected_ids,
        "dars.journal membership drifted from model"
    );

    for (main_id, (expected_desc, _)) in &model.stored_dars {
        let actual_desc = seen_in_journal.get(main_id).unwrap();
        prop_assert_eq!(
            actual_desc,
            expected_desc,
            "first-uploaded description for {} was overwritten (DbDamlPackageStore violation)",
            main_id
        );
    }

    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 16,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// U-61 / U-64 / U-66: Arbitrary sequences of DAR upload (vet/unvet/duplicate/faulty),
    /// explicit vet, unvet, remove (with vet or journal faults), and participant restart MUST
    /// match the Canton 3.7.2 `PackageService.scala:566-587` + `DbDamlPackageStore.scala:313-314`
    /// reference model at every single step.
    #[test]
    fn dar_lifecycle_matches_canton_package_service_reference_model(
        ops in prop::collection::vec(dar_op_strategy(), 1..16),
    ) {
        let fixtures = dar_fixtures();
        let journal = Arc::new(FaultyJournalStore::default());
        let committer = Arc::new(StatefulVettingCommitter::new());
        let mut svc = Arc::new(ExecutionService::new());
        svc.set_journal_store_for_test(Arc::clone(&journal) as Arc<dyn JournalStore>);
        svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);
        let mut model = CantonPackageModel::default();

        for op in ops {
            match op {
                DarOp::Upload {
                    dar_idx,
                    desc_tag,
                    vet_all,
                    inject_vet_fail,
                    inject_journal_fail,
                } => {
                    let fx = &fixtures[dar_idx];
                    let desc = format!("desc-{desc_tag}");
                    let already_stored = model.stored_dars.contains_key(&fx.main_package_id);

                    journal.set_fail_writes(inject_journal_fail);
                    committer.set_fail_vet(inject_vet_fail);

                    let item = UploadDarItem {
                        bytes: fx.bytes.as_slice(),
                        description: Some(desc.as_str()),
                        expected_main_package_id: None,
                    };
                    let res = admin_upload_dars(&svc, &[item], vet_all, Some(SYNC_ID), true);

                    journal.set_fail_writes(false);
                    committer.set_fail_vet(false);

                    // Storage phase: if journal write fails and the DAR is NOT already stored,
                    // storage fails and rolls back (neither stored nor vetted).
                    if inject_journal_fail && !already_stored {
                        prop_assert!(res.is_err(), "expected journal write failure to abort new DAR upload");
                    } else {
                        // Storage phase succeeded (or duplicate fast-path hit).
                        // `DbDamlPackageStore`: first-uploaded description wins on conflict.
                        model
                            .stored_dars
                            .entry(fx.main_package_id.clone())
                            .or_insert_with(|| (desc, fx.package_ids.clone()));

                        if vet_all {
                            if inject_vet_fail {
                                // U-66 (`PackageService.scala:566-587`): vetting failure returns Err,
                                // but the DAR MUST REMAIN durably stored and unvetted!
                                prop_assert!(res.is_err(), "expected injected vet failure to return Err");
                            } else {
                                prop_assert!(res.is_ok(), "expected upload+vet to succeed: {res:?}");
                                model.vetted_packages.extend(fx.package_ids.iter().cloned());
                            }
                        } else {
                            prop_assert!(res.is_ok(), "expected storage-only upload to succeed: {res:?}");
                        }
                    }
                }
                DarOp::Vet { dar_idx, inject_vet_fail } => {
                    let fx = &fixtures[dar_idx];
                    let stored = model.stored_dars.contains_key(&fx.main_package_id);
                    committer.set_fail_vet(inject_vet_fail);
                    let res = admin_vet_dar(&svc, &fx.main_package_id, Some(SYNC_ID));
                    committer.set_fail_vet(false);

                    if !stored {
                        prop_assert!(res.is_err(), "vetting absent DAR must fail");
                    } else if inject_vet_fail {
                        prop_assert!(res.is_err(), "injected vet failure must return Err");
                    } else {
                        prop_assert!(res.is_ok(), "vetting stored DAR must succeed: {res:?}");
                        model.vetted_packages.extend(fx.package_ids.iter().cloned());
                    }
                }
                DarOp::Unvet { dar_idx, inject_vet_fail } => {
                    let fx = &fixtures[dar_idx];
                    let stored = model.stored_dars.contains_key(&fx.main_package_id);
                    let mut to_remove = model.exclusive_packages_of(&fx.main_package_id);
                    to_remove.insert(fx.main_package_id.clone());
                    let needs_topology_unvet =
                        stored && to_remove.iter().any(|pid| model.vetted_packages.contains(pid));
                    let serial_before = committer.current_serial();
                    committer.set_fail_vet(inject_vet_fail);
                    let res = admin_unvet_dar(&svc, &fx.main_package_id, Some(SYNC_ID));
                    committer.set_fail_vet(false);

                    if !stored {
                        prop_assert!(res.is_err(), "unvetting absent DAR must fail");
                    } else if needs_topology_unvet && inject_vet_fail {
                        prop_assert!(res.is_err(), "injected unvet failure must return Err");
                        prop_assert_eq!(committer.current_serial(), serial_before);
                    } else {
                        prop_assert!(res.is_ok(), "unvetting stored DAR must succeed: {res:?}");
                        // Canton `unvetDar`: revokes main package + exclusive packages.
                        for pid in to_remove {
                            model.vetted_packages.remove(&pid);
                        }
                    }
                }
                DarOp::Remove {
                    dar_idx,
                    inject_vet_fail,
                    inject_journal_fail,
                } => {
                    let fx = &fixtures[dar_idx];
                    let stored = model.stored_dars.contains_key(&fx.main_package_id);
                    let mut to_unvet = model.exclusive_packages_of(&fx.main_package_id);
                    to_unvet.insert(fx.main_package_id.clone());
                    let needs_topology_unvet =
                        stored && to_unvet.iter().any(|pid| model.vetted_packages.contains(pid));

                    journal.set_fail_writes(inject_journal_fail);
                    committer.set_fail_vet(inject_vet_fail);
                    let res = admin_remove_dar(&svc, &fx.main_package_id);
                    journal.set_fail_writes(false);
                    committer.set_fail_vet(false);

                    if !stored {
                        prop_assert_eq!(res.unwrap_err().0, 5, "removing absent DAR must return NOT_FOUND(5)");
                    } else if needs_topology_unvet && inject_vet_fail {
                        // Topology revocation failed -> DAR remains stored AND vetted.
                        prop_assert!(res.is_err(), "failed topology revocation must abort remove_dar");
                    } else {
                        // Topology revocation succeeded (or was unnecessary).
                        if needs_topology_unvet {
                            for pid in &to_unvet {
                                model.vetted_packages.remove(pid);
                            }
                        }
                        if inject_journal_fail {
                            // U-64-R1-F7: journal write failed after topology unvet -> DAR stays
                            // stored (now unvetted) so retry can finish deletion cleanly.
                            prop_assert!(res.is_err(), "journal write failure must abort remove_dar");
                        } else {
                            prop_assert!(res.is_ok(), "remove_dar must succeed: {res:?}");
                            model.stored_dars.remove(&fx.main_package_id);
                        }
                    }
                }
                DarOp::Restart => {
                    svc = restart_service(Arc::clone(&journal), Arc::clone(&committer));
                }
            }

            assert_matches_model(&svc, &journal, &committer, &model, fixtures)?;
        }
    }

    /// U-64 / Medium #1: Any corrupt line in `dars.journal` MUST fail closed on BOTH
    /// `admin_upload_dars` and `admin_remove_dar`, preserving existing journal bytes untouched.
    #[test]
    fn corrupt_dars_journal_line_fails_closed_without_wiping(
        corrupt_line in "[!@#$%^&*()]{4,24}",
        dar_idx in 0usize..4,
    ) {
        let fixtures = dar_fixtures();
        let fx = &fixtures[dar_idx];
        let journal = Arc::new(FaultyJournalStore::default());
        let committer = Arc::new(StatefulVettingCommitter::new());
        let svc = Arc::new(ExecutionService::new());
        svc.set_journal_store_for_test(Arc::clone(&journal) as Arc<dyn JournalStore>);
        svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

        // First upload a valid DAR.
        let item = UploadDarItem {
            bytes: fx.bytes.as_slice(),
            description: Some("valid-first"),
            expected_main_package_id: None,
        };
        admin_upload_dars(&svc, &[item], false, None, true).unwrap();
        let clean_journal = journal.raw_dars_journal();

        // Inject a corrupt line directly into the backing store.
        let corrupted = format!("{clean_journal}{corrupt_line}\n");
        journal.write("dars.journal", &corrupted).unwrap();

        // Attempting to upload another DAR must fail closed without wiping `dars.journal`.
        let other = &fixtures[(dar_idx + 1) % fixtures.len()];
        let upload_err = admin_upload_dars(
            &svc,
            &[UploadDarItem {
                bytes: other.bytes.as_slice(),
                description: Some("second"),
                expected_main_package_id: None,
            }],
            false,
            None,
            true,
        );
        prop_assert!(upload_err.is_err(), "upload must fail closed on corrupt dars.journal");
        prop_assert_eq!(&journal.raw_dars_journal(), &corrupted);

        // Attempting to remove the first DAR must also fail closed without wiping `dars.journal`.
        let remove_err = admin_remove_dar(&svc, &fx.main_package_id);
        prop_assert!(remove_err.is_err(), "remove must fail closed on corrupt dars.journal");
        prop_assert_eq!(journal.raw_dars_journal(), corrupted);
    }
}
