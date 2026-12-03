//! S-API-006: DAR upload and validation, package contents and status, and the vetted-packages list of the JSON API v2,
//! checked against the Canton 3.7.2 sandbox by `scripts/verify-json-api.sh`.
//!
//! [CANTON-NOTE: SEMANTICS] A package is served as the payload of its DALF envelope (the bytes whose SHA-256 is the
//! package id), with the id in the `Canton-Package-Hash` header. DAR uploads vet packages on a single target
//! synchronizer (explicit or autodetected, matching Canton 3.7.2 `CantonSyncService.autoDetectSynchronizer`), and
//! `/v2/package-vetting/{list,update}` reads and mutates per-synchronizer topology vetting state (including
//! validity windows and `topologySerial`), serialized via `V2State::vetting_update_lock`.
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock, TryLockError};

use serde_json::{json, Map, Value as Json};

use crate::http::{HttpRequest, HttpResponse};
use crate::service::{ApiError, ExecutionService};
use crate::v2_commands::{canton_error, Kind};

mod admin_dars;
mod admin_inspect;
mod dars_journal;
mod preferred;
mod vetting;

pub use admin_dars::{
    admin_get_dar, admin_remove_dar, admin_upload_dars, admin_vet_dar, load_builtin_ping_dar,
};
pub use admin_inspect::{
    admin_get_dar_contents, admin_get_package_contents, admin_get_package_references,
    admin_remove_package, admin_unvet_dar, admin_validate_dar, AdminDarContents,
    AdminPackageContents, AdminPackageSummary,
};
pub use preferred::{preferred_package_version, preferred_packages};
pub use vetting::{vetting_list, vetting_root, vetting_update};

use admin_inspect::find_dalf_archive_bytes;

#[cfg(feature = "protocol")]
pub(crate) use dars_journal::decode_unique_journal_dars;
#[cfg(feature = "protocol")]
pub(crate) use vetting::adopt_dar_packages;
pub(crate) use vetting::sync_v2_packages_from_topology;

static ACTIVE_CONTENTION_WATCHERS: AtomicUsize = AtomicUsize::new(0);

fn contention_registry() -> &'static (Mutex<BTreeMap<usize, usize>>, Condvar) {
    static REGISTRY: OnceLock<(Mutex<BTreeMap<usize, usize>>, Condvar)> = OnceLock::new();
    REGISTRY.get_or_init(|| (Mutex::new(BTreeMap::new()), Condvar::new()))
}

fn notify_vetting_lock_contended(service: &ExecutionService) {
    if ACTIVE_CONTENTION_WATCHERS.load(Ordering::Acquire) == 0 {
        return;
    }
    let key = std::ptr::from_ref(service.v2_state()) as usize;
    let (mu, cvar) = contention_registry();
    let mut map = mu.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(count) = map.get_mut(&key) {
        *count += 1;
        cvar.notify_all();
    }
}

/// Acquires `V2State::vetting_update_lock` (mirroring Canton 3.7.2
/// `PackageOpsImpl.vettingExecutionQueue`, `PackageOps.scala:132-292,441`) and notifies any active
/// test contention observer when the fast-path `try_lock` observes contention.
pub(crate) fn lock_vetting_update(service: &ExecutionService) -> MutexGuard<'_, ()> {
    let lock = &service.v2_state().vetting_update_lock;
    match lock.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::Poisoned(e)) => e.into_inner(),
        Err(TryLockError::WouldBlock) => {
            notify_vetting_lock_contended(service);
            lock.lock().unwrap_or_else(|e| e.into_inner())
        }
    }
}

/// Deterministic test observer that waits until `expected` concurrent callers have contended on
/// `V2State::vetting_update_lock` for a given [`ExecutionService`], avoiding fixed sleeps.
#[doc(hidden)]
pub struct VettingLockContentionWaiter {
    key: usize,
}

impl VettingLockContentionWaiter {
    pub fn watch(service: &ExecutionService) -> Self {
        let key = std::ptr::from_ref(service.v2_state()) as usize;
        let (mu, _) = contention_registry();
        let mut map = mu.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(key, 0);
        ACTIVE_CONTENTION_WATCHERS.fetch_add(1, Ordering::Release);
        Self { key }
    }

    pub fn wait_for_waiters(&self, expected: usize, timeout: std::time::Duration) -> bool {
        let (mu, cvar) = contention_registry();
        let deadline = std::time::Instant::now() + timeout;
        let mut map = mu.lock().unwrap_or_else(|e| e.into_inner());
        while map.get(&self.key).copied().unwrap_or(0) < expected {
            let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
                return false;
            };
            let (guard, result) = cvar
                .wait_timeout(map, remaining)
                .unwrap_or_else(|e| e.into_inner());
            map = guard;
            if result.timed_out() {
                break;
            }
        }
        map.get(&self.key).copied().unwrap_or(0) >= expected
    }
}

impl Drop for VettingLockContentionWaiter {
    fn drop(&mut self) {
        let (mu, _) = contention_registry();
        let mut map = mu.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&self.key);
        ACTIVE_CONTENTION_WATCHERS.fetch_sub(1, Ordering::Release);
    }
}

/// A package this participant knows: the payload it serves and the metadata of the vetting list.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct PackageRec {
    pub(crate) payload: Vec<u8>,
    pub(crate) name: String,
    pub(crate) version: String,
    /// RFC 3339 timestamp when this package became known to the participant (`PackageDetails.known_since`).
    #[serde(default)]
    pub(crate) known_since: String,
    /// Vetted on the participant's synchronizer, with the optional validity window (RFC 3339 texts).
    pub(crate) vetted: bool,
    pub(crate) valid_from: Option<String>,
    pub(crate) valid_until: Option<String>,
}

pub(crate) type Packages = BTreeMap<String, PackageRec>;

fn corrupt_dar(dar_name: &str) -> HttpResponse {
    // Canton reports any archive it cannot open this way (the same text for garbage and for an empty body, measured)
    let mut resp = canton_error(
        Kind::Request,
        400,
        "INVALID_DAR",
        "Dar file is corrupt".into(),
        8,
        3,
        json!([]),
    );
    // the context of this error is its own: participant, entries, category, tid, throwable
    if let Ok(mut body) = serde_json::from_slice::<Json>(&resp.body) {
        let mut ctx = Map::new();
        ctx.insert("participant".into(), json!("rust"));
        ctx.insert("entries".into(), json!("List()"));
        ctx.insert("category".into(), json!("8"));
        ctx.insert("tid".into(), json!("0000000000000000"));
        ctx.insert(
            "throwable".into(),
            json!(format!("com.digitalasset.daml.lf.archive.Error$InvalidZipEntry: Invalid zip entryName: META-INF/MANIFEST.MF, DAR: {dar_name}, content: [}}]")),
        );
        body["context"] = Json::Object(ctx);
        resp.body = body.to_string().into_bytes();
        resp.headers
            .insert("Content-Length".into(), resp.body.len().to_string());
    }
    resp
}

/// A refused upload: the node's code, cause text and context keys for that code (the values are ours).
fn upload_refused(e: &lf_archive::DarError, dar_name: &str) -> HttpResponse {
    let code = e.node_code();
    let why = e.to_string();
    let (cause, extra): (&str, Vec<(&str, Json)>) = match code {
        "INVALID_DAR" => return corrupt_dar(dar_name),
        "DAR_PARSE_ERROR" => (
            "Failed to parse the dar file content.",
            vec![("reason", json!(why))],
        ),
        "INVALID_ZIP_ENTRY" => (
            "Dar zip file is corrupt",
            vec![("entries", json!("List()")), ("throwable", json!(why))],
        ),
        "DAR_DEPENDENCIES_NOT_VALID" => (
            "The set of packages in the dar is not self-consistent and is missing dependencies or has extra dependencies",
            vec![
                ("extraDependencies", json!("Set()")),
                ("missingDependencies", json!(format!("Set({})", why.split_whitespace().nth(2).unwrap_or("")))),
                ("mainPackageId", json!("")),
            ],
        ),
        "ALLOWED_LANGUAGE_VERSIONS" => (
            "Disallowed language version in package: Expected version range is List(2.1, 2.2, 2.3, 2.4)",
            vec![
                ("allowedLanguageVersions", json!("List(2.1, 2.2, 2.3, 2.4)")),
                ("packageId", json!("")),
                ("languageVersion", json!(why)),
            ],
        ),
        _ => (
            "Package validation failed.",
            vec![("validationError", json!(why))],
        ),
    };
    let mut resp = canton_error(Kind::Request, 400, code, cause.into(), 8, 3, json!([]));
    if let Ok(mut body) = serde_json::from_slice::<Json>(&resp.body) {
        let mut ctx = Map::new();
        ctx.insert("participant".into(), json!("rust"));
        for (k, v) in extra {
            ctx.insert(k.into(), v);
        }
        ctx.insert("tid".into(), json!("0000000000000000"));
        ctx.insert("category".into(), json!("8"));
        body["context"] = Json::Object(ctx);
        resp.body = body.to_string().into_bytes();
        resp.headers
            .insert("Content-Length".into(), resp.body.len().to_string());
    }
    resp
}

/// Why an upload may not vet its packages: an upgrade check refused it, a package could not be
/// read for the check, or an internal lock was poisoned (U-64-R1-F8).
enum UpgradeRefusal {
    Check(lf_archive::UpgradeCheckError),
    Unreadable(String),
    Internal(String),
}

impl UpgradeRefusal {
    fn code(&self) -> &'static str {
        match self {
            Self::Check(e) => e.code(),
            Self::Unreadable(_) => "DAR_VALIDATION_ERROR",
            Self::Internal(_) => "INTERNAL_ERROR",
        }
    }

    fn to_http_response(&self) -> HttpResponse {
        match self {
            Self::Internal(msg) => canton_error(
                Kind::Request,
                500,
                "INTERNAL_ERROR",
                msg.clone(),
                4,
                13,
                json!([]),
            ),
            Self::Check(_) | Self::Unreadable(_) => canton_error(
                Kind::Request,
                400,
                self.code(),
                self.to_string(),
                8,
                3,
                json!([]),
            ),
        }
    }

    pub(super) fn to_admin_err(&self) -> (i32, String) {
        match self {
            Self::Internal(msg) => (13, format!("INTERNAL_ERROR(4,00000000): {msg}")),
            Self::Check(_) | Self::Unreadable(_) => {
                (3, format!("{}(8,00000000): {self}", self.code()))
            }
        }
    }
}

impl std::fmt::Display for UpgradeRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Check(e) => e.fmt(f),
            Self::Unreadable(why) | Self::Internal(why) => f.write_str(why),
        }
    }
}

/// The upgrade checks Canton runs when an upload vets one or more DARs (`PackageUpgradeValidator.validateUpgrade`):
/// each package name touched by `dars`, together with all packages in `dars` and the currently vetted packages
/// on the target synchronizer, must form a lineage of valid upgrades.
fn check_upgrades_batch_shared(
    service: &ExecutionService,
    dars: &[&lf_archive::SharedLoadedDar],
    topo_vetted_ids: Option<&std::collections::BTreeSet<String>>,
) -> Result<(), UpgradeRefusal> {
    if dars.is_empty() {
        return Ok(());
    }
    let unreadable =
        |e: lf_archive::typecheck::TypeError| UpgradeRefusal::Unreadable(e.to_string());
    let mut vetted = BTreeMap::new();
    for dar in dars {
        vetted.extend(lf_archive::PackageSignature::of_shared_dar(dar).map_err(unreadable)?);
    }
    let new: std::collections::BTreeSet<String> = vetted.keys().cloned().collect();
    let names: std::collections::BTreeSet<String> =
        vetted.values().map(|sig| sig.name.clone()).collect();
    let mut known = BTreeMap::new();
    let mut lineage_members = Vec::new();
    {
        // [CANTON-NOTE: INVARIANT] Fail closed (`INTERNAL_ERROR`) on poisoned `packages` lock so
        // upgrade validation can never proceed against corrupted package state (U-64-R1-F8).
        let packages = service
            .v2_state()
            .packages
            .lock()
            .map_err(|_| UpgradeRefusal::Internal("packages lock poisoned".into()))?;
        for (id, rec) in packages.iter() {
            if let Some(version) = lf_archive::PackageVersion::parse(&rec.version) {
                let meta = lf_archive::PackageMeta {
                    name: rec.name.clone(),
                    version,
                };
                known.insert(id.clone(), meta);
            }
            let is_vetted = topo_vetted_ids.map_or(rec.vetted, |ids| ids.contains(id));
            if is_vetted
                && names.contains(&rec.name)
                && !new.contains(id)
                && !rec.payload.is_empty()
            {
                lineage_members.push((id.clone(), rec.payload.clone()));
            }
        }
    }
    for (id, payload) in lineage_members {
        let loaded = lf_archive::load_dalf_payload(&id, &payload)
            .map_err(|e| UpgradeRefusal::Unreadable(e.to_string()))?;
        let sig =
            lf_archive::PackageSignature::from_package(&id, &loaded.package, &loaded.lf_version)
                .map_err(unreadable)?;
        vetted.insert(id, sig);
    }
    lf_archive::validate_upgrade(&new, &vetted, &known).map_err(UpgradeRefusal::Check)
}

/// Single-DAR convenience wrapper around [`check_upgrades_batch_shared`].
fn check_upgrades_shared(
    service: &ExecutionService,
    dar: &lf_archive::SharedLoadedDar,
) -> Result<(), UpgradeRefusal> {
    check_upgrades_batch_shared(service, &[dar], None)
}

/// `POST /v2/dars` and `POST /v2/packages` (upload) and `POST /v2/dars/validate` (`validate_only`: nothing is kept).
pub fn upload(service: &ExecutionService, req: &HttpRequest, validate_only: bool) -> HttpResponse {
    let dar_name = if validate_only {
        "defaultDarName"
    } else {
        "uploaded-via-ledger-api"
    };
    // [CANTON-NOTE: ORACLE] the node's answers to a DAR it does not accept (S-LF-014): `DAR_PARSE_ERROR` for a package that
    // does not decode, `ALLOWED_LANGUAGE_VERSIONS`, `INVALID_ZIP_ENTRY` for a manifest naming a missing file or no DALFs,
    // `DAR_DEPENDENCIES_NOT_VALID` for a package whose dependency is not in the DAR (the participant's earlier uploads do not
    // count: measured), `DAR_VALIDATION_ERROR` for a package that does not pass `lf_archive::typecheck` (U-11, S-LF-016), and
    // `INVALID_DAR` for an archive that cannot be opened.
    // [CANTON-NOTE: DEFENSIVE] Single-pass upload ZIP extraction under `DarLimits::upload()`
    // (`MAX_ZIP_ENTRIES`, 64 MiB/entry, 256 MiB total) backed by the SHA-256-verified AST cache (`RT-003`, `M-008`).
    let (loaded, payloads) = match lf_archive::parse_shared_dar_for_upload_with_payloads(
        std::io::Cursor::new(&req.body),
    ) {
        Ok(parsed) => parsed,
        Err(e) => return upload_refused(&e, dar_name),
    };
    if let Err(e) =
        lf_archive::check_shared_dar_for_upload(&loaded, &std::collections::HashSet::new())
    {
        return upload_refused(&e, dar_name);
    }
    if validate_only {
        // [CANTON-NOTE: SEMANTICS] `PackageService.validateDar` (`PackageService.scala:595-626`),
        // `PackageOps.scala:464, 487-499`, `ParticipantTopologyValidation.scala:45-89`,
        // `PackageUpgradeValidator.scala:66-170`, and `VettingIT.scala:939-963`: dry-run DAR
        // validation runs upgrade validation against currently vetted packages before returning 200.
        // [CANTON-NOTE: LIMITATION] `validateDamlPrimOrStdLib` (`DAML_PRIM_NOT_UTILITY_PACKAGE`),
        // PV <= 34 dependency vetting, and synchronizer auto-detection on HTTP `/v2/dars/validate`
        // are not modeled here.
        if let Err(e) = check_upgrades_shared(service, &loaded) {
            return e.to_http_response();
        }
        // Canton answers 200 with an empty body
        let mut resp = HttpResponse::json(200, &Json::Null);
        resp.body.clear();
        resp.headers.insert("Content-Length".into(), "0".into());
        return resp;
    }
    // [CANTON-NOTE: SEMANTICS] Mirror Canton 3.7.2 `JsPackageService.uploadDarEndpoint`
    // (`JsPackageService.scala:152-169,216-225`): optional `vetAllPackages` (default `true`)
    // and `synchronizerId` query parameters.
    let synchronizer_id = req
        .query_params
        .get("synchronizerId")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let vet_all_packages = match req.query_params.get("vetAllPackages").map(String::as_str) {
        None | Some("") => true,
        Some(raw) if raw.eq_ignore_ascii_case("true") => true,
        Some(raw) if raw.eq_ignore_ascii_case("false") => false,
        Some(raw) => {
            return canton_error(
                Kind::Request,
                400,
                "INVALID_ARGUMENT",
                format!("Invalid boolean query parameter vetAllPackages: '{raw}'"),
                8,
                3,
                json!([]),
            );
        }
    };
    // [CANTON-NOTE: SEMANTICS] Serialize DAR upload vetting with `/v2/package-vetting/update` and
    // Admin vetting mutators via `V2State::vetting_update_lock` (mirroring Canton 3.7.2
    // `PackageOpsImpl.vettingExecutionQueue`, `PackageOps.scala:132-292,441`, U-61-R3-F1).
    // Lock order invariant: ALWAYS acquire `vetting_update_lock` outermost, before `packages`,
    // `vetting_serial`, `loaded_dars`, or protocol node calls.
    let update_guard = lock_vetting_update(service);
    let (target_sync_id, topo_ids) = if vet_all_packages {
        // [CANTON-NOTE: SEMANTICS] Validate target synchronizer fail-closed BEFORE mutating local
        // DAR/package stores or `dars.journal` (`CantonSyncService.scala:815-882`).
        if let Some(topo_res) = service.protocol_vetted_state(synchronizer_id) {
            match topo_res {
                Ok(state) => {
                    let ids: std::collections::BTreeSet<String> = state
                        .packages
                        .iter()
                        .map(|p| p.package_id.clone())
                        .collect();
                    (Some(state.synchronizer_id), Some(ids))
                }
                Err(err) => return vetting::api_error_response(&err),
            }
        } else {
            match vetting::resolve_mock_synchronizer(service, synchronizer_id) {
                Ok(id) => (Some(id), None),
                Err(resp) => return resp,
            }
        }
    } else {
        (None, None)
    };
    // Dry structural pre-validation BEFORE persisting `dars.journal`: does not clone ASTs or leak
    // types into process-global `constructor_order` (`U-61-R4-F3`, `RT-003`).
    if loaded.archive.main_package_id.len() != 64
        || lf_eval::World::validate_shared_dar(&loaded).is_err()
    {
        return corrupt_dar(dar_name);
    }

    let internal_err =
        |msg: String| canton_error(Kind::Request, 500, "INTERNAL_ERROR", msg, 4, 13, json!([]));
    let map_proto_err = |err: &ApiError| match err {
        ApiError::SynchronizerRejected { .. } => vetting::api_error_response(err),
        ApiError::Internal(_) => internal_err(err.to_string()),
        _ => canton_error(
            Kind::Request,
            400,
            "DAR_VALIDATION_ERROR",
            err.to_string(),
            8,
            3,
            json!([]),
        ),
    };

    // [CANTON-NOTE: SEMANTICS] Mirror Canton 3.7.2 `PackageService.upload`
    // (`PackageService.scala:561-588`) and `DbDamlPackageStore.insertOrUpdateDar`
    // (`DbDamlPackageStore.scala:313-314`, `on conflict (main_package_id) do nothing`):
    // 1. Storage phase: persist to `dars.journal`, load into `loaded_dars` + `v2_state().packages`
    //    (with `vetted = false`) + connected protocol nodes, rolling back ONLY if the storage
    //    phase itself fails (U-64-R1-F1/F3/F4/F5/F6/F8). On duplicate `main_package_id`, keep the
    //    FIRST uploaded DAR bytes, package list, and description.
    // 2. Commit storage BEFORE topology vetting so a vetting rejection, timeout, or upgrade
    //    refusal NEVER deletes the stored DAR (U-66).
    let existing_dar = match service.v2_state().loaded_dars.lock() {
        Ok(dars) => dars
            .iter()
            .find(|d| d.main_package_id == loaded.archive.main_package_id)
            .cloned(),
        Err(_) => return internal_err("loaded_dars lock poisoned".into()),
    };

    let (effective_loaded, effective_pkg_ids, sink_bytes): (
        lf_archive::SharedLoadedDar,
        Vec<String>,
        std::sync::Arc<[u8]>,
    ) = if let Some(existing) = existing_dar {
        let effective_bytes: std::sync::Arc<[u8]> = if existing.bytes.is_empty() {
            std::sync::Arc::from(req.body.as_slice())
        } else {
            std::sync::Arc::clone(&existing.bytes)
        };
        // [CANTON-NOTE: INVARIANT] Parse stored DAR bytes BEFORE writing `dars.journal` so a
        // corrupt in-memory entry fails closed without mutating the journal (`U-66-R1-F5`).
        let (eff_loaded, eff_payloads) =
            if effective_bytes.as_ref() == req.body.as_slice() || existing.bytes.is_empty() {
                (loaded, payloads)
            } else {
                let Ok(parsed) = lf_archive::parse_shared_dar_with_payloads(
                    std::io::Cursor::new(effective_bytes.as_ref()),
                    lf_archive::DarLimits::default(),
                    false,
                ) else {
                    return internal_err("stored DAR bytes failed to parse".into());
                };
                parsed
            };
        let journal_guard = match dars_journal::persist_dars_for_upload(
            service,
            &[dars_journal::JournalDarUpload {
                main_package_id: eff_loaded.archive.main_package_id.as_str(),
                bytes: effective_bytes.as_ref(),
                description: existing.description.as_str(),
            }],
        ) {
            Ok(guard) => guard,
            Err(e) => {
                return internal_err(format!(
                    "Failed to persist uploaded DAR to dars.journal: {e}"
                ));
            }
        };
        let pkg_ids: Vec<String> = eff_payloads.iter().map(|(id, _)| id.clone()).collect();
        let inserted_pkg_ids =
            match register_stored_packages(service, &eff_loaded.archive.dalfs, eff_payloads) {
                Ok(inserted) => inserted,
                Err(msg) => {
                    if let Err(rb_err) = journal_guard.rollback() {
                        return internal_err(format!(
                            "{msg}; additionally failed to roll back dars.journal: {rb_err}"
                        ));
                    }
                    return internal_err(msg);
                }
            };
        if let Err(err) = service.load_protocol_shared_dar(&eff_loaded) {
            rollback_registered_packages(service, &inserted_pkg_ids);
            let resp = map_proto_err(&err);
            if let Err(rb_err) = journal_guard.rollback() {
                return internal_err(format!(
                    "{err}; additionally failed to roll back dars.journal: {rb_err}"
                ));
            }
            return resp;
        }
        journal_guard.commit();
        lf_eval::World::register_shared_dar_constructors(&eff_loaded);
        (eff_loaded, pkg_ids, effective_bytes)
    } else {
        // Capture in-memory DAR rollback state BEFORE writing `dars.journal` so a poisoned-lock
        // snapshot error aborts without touching `dars.journal` (U-64-R1-F8).
        let mut load_guard = match service.begin_dar_load_rollback() {
            Ok(guard) => guard,
            Err(err) => return internal_err(err.to_string()),
        };
        let journal_guard = match dars_journal::persist_dars_for_upload(
            service,
            &[dars_journal::JournalDarUpload {
                main_package_id: loaded.archive.main_package_id.as_str(),
                bytes: req.body.as_slice(),
                description: "",
            }],
        ) {
            Ok(guard) => guard,
            Err(e) => {
                return internal_err(format!(
                    "Failed to persist uploaded DAR to dars.journal: {e}"
                ));
            }
        };
        let rollback_http = |load_guard,
                             journal_guard: dars_journal::DarJournalGuard<'_>,
                             cause_summary: String,
                             orig_resp: HttpResponse|
         -> HttpResponse {
            drop(load_guard);
            if let Err(rb_err) = journal_guard.rollback() {
                return internal_err(format!(
                    "{cause_summary}; additionally failed to roll back dars.journal: {rb_err}"
                ));
            }
            orig_resp
        };
        let req_bytes: std::sync::Arc<[u8]> = std::sync::Arc::from(req.body.as_slice());
        let info = match service.load_shared_dar_tracked(
            std::sync::Arc::clone(&req_bytes),
            &loaded,
            None,
            &mut load_guard,
        ) {
            Ok(info) => info,
            Err(ApiError::Internal(msg)) => {
                let orig = internal_err(msg.clone());
                return rollback_http(load_guard, journal_guard, msg, orig);
            }
            Err(err) => {
                return rollback_http(
                    load_guard,
                    journal_guard,
                    err.to_string(),
                    corrupt_dar(dar_name),
                );
            }
        };
        let pkg_ids: Vec<String> = payloads.iter().map(|(id, _)| id.clone()).collect();
        if let Err(msg) = register_stored_packages(service, &info.dalfs, payloads) {
            let orig = internal_err(msg.clone());
            return rollback_http(load_guard, journal_guard, msg, orig);
        }
        if let Err(err) = service.load_protocol_shared_dar(&loaded) {
            let resp = map_proto_err(&err);
            return rollback_http(load_guard, journal_guard, err.to_string(), resp);
        }
        // Storage phase succeeded: commit BEFORE vetting (U-66) and register constructors only
        // after durable commit (`RT-003`).
        load_guard.commit();
        journal_guard.commit();
        lf_eval::World::register_shared_dar_constructors(&loaded);
        (loaded, pkg_ids, req_bytes)
    };

    let notify_official_sink = |vetted: bool| {
        let dar_sink = service
            .v2_state()
            .official_dar_sink
            .lock()
            .ok()
            .and_then(|s| s.clone());
        if let Some(sink) = dar_sink {
            sink(sink_bytes.as_ref(), vetted);
        }
    };

    // Vetting phase (after storage commit, matching Canton 3.7.2 `PackageService.scala:583-585`
    // and `ParticipantTopologyValidation.scala:82`): any upgrade refusal or topology failure
    // leaves the stored DAR intact (`vetted = false`) and returns the vetting error (U-66).
    if vet_all_packages {
        if let Err(e) =
            check_upgrades_batch_shared(service, &[&effective_loaded], topo_ids.as_ref())
        {
            drop(update_guard);
            notify_official_sink(false);
            return e.to_http_response();
        }
        if let Err(err) = service.vet_shared_dar_on(synchronizer_id, &effective_loaded) {
            drop(update_guard);
            notify_official_sink(false);
            return map_proto_err(&err);
        }
        mark_packages_vetted_after_sync(service, &effective_pkg_ids, target_sync_id.as_deref());
    }
    drop(update_guard);
    notify_official_sink(vet_all_packages);
    HttpResponse::json(200, &json!({}))
}

/// Registers stored DAR package payloads in `v2_state().packages` with `vetted = false` for new
/// entries, preserving existing `PackageRec` vetting status/bounds (filling empty payloads only).
/// Returns the list of newly inserted package IDs so storage-phase error paths can roll them back
/// (`U-66-R1-F5`).
pub(super) fn register_stored_packages(
    service: &ExecutionService,
    dalfs: &[lf_archive::DalfInfo],
    payloads: Vec<(String, Vec<u8>)>,
) -> Result<Vec<String>, String> {
    let mut known = service
        .v2_state()
        .packages
        .lock()
        .map_err(|_| "packages lock poisoned".to_string())?;
    let mut inserted = Vec::new();
    for (id, payload) in payloads {
        if let Some(rec) = known.get_mut(&id) {
            if rec.payload.is_empty() {
                rec.payload = payload;
            }
            continue;
        }
        let meta = dalfs.iter().find(|d| d.package_id == id);
        inserted.push(id.clone());
        known.insert(
            id,
            PackageRec {
                vetted: false,
                valid_from: None,
                valid_until: None,
                payload,
                known_since: crate::v2_commands::now_rfc3339(),
                name: meta
                    .and_then(|d| d.package_name.clone())
                    .unwrap_or_default(),
                version: meta
                    .and_then(|d| d.package_version.clone())
                    .unwrap_or_default(),
            },
        );
    }
    Ok(inserted)
}

/// Removes package IDs newly inserted by [`register_stored_packages`] when a subsequent storage
/// step (`load_protocol_dar`) fails in the duplicate-DAR upload branch (`U-66-R1-F5`).
pub(super) fn rollback_registered_packages(service: &ExecutionService, inserted_ids: &[String]) {
    if inserted_ids.is_empty() {
        return;
    }
    let mut known = service
        .v2_state()
        .packages
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for id in inserted_ids {
        known.remove(id);
    }
}

/// Marks `package_ids` vetted (unbounded) in `v2_state().packages` on the primary synchronizer
/// and updates `vetting_serial` after topology vetting succeeds.
pub(super) fn mark_packages_vetted_after_sync(
    service: &ExecutionService,
    package_ids: &[String],
    target_sync_id: Option<&str>,
) {
    let proto_states = service.protocol_all_vetted_states();
    let vetted_on_primary = if let Some(primary) = proto_states.first() {
        target_sync_id.is_none_or(|t| t == primary.synchronizer_id)
    } else {
        true
    };
    let mut known = service
        .v2_state()
        .packages
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut vetting_changed = false;
    for id in package_ids {
        if let Some(rec) = known.get_mut(id) {
            if vetted_on_primary
                && (!rec.vetted || rec.valid_from.is_some() || rec.valid_until.is_some())
            {
                rec.vetted = true;
                rec.valid_from = None;
                rec.valid_until = None;
                vetting_changed = true;
            }
        }
    }
    drop(known);
    if vetting_changed {
        let topo_serial = proto_states
            .into_iter()
            .next()
            .map(|s| s.serial)
            .filter(|&s| s > 0);
        let mut serial_guard = service
            .v2_state()
            .vetting_serial
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(s) = topo_serial {
            *serial_guard = s;
        } else {
            *serial_guard += 1;
        }
    }
}

/// Restores a journaled DAR (and its persisted description) into the service's local
/// package/engine stores without vetting it on topology, bumping `vetting_serial`, or re-writing
/// `dars.journal` (U-61-R2-F3, Medium #2).
#[cfg(feature = "protocol")]
pub(crate) fn restore_dar_without_vetting(
    service: &ExecutionService,
    bytes: std::sync::Arc<[u8]>,
    loaded: &lf_archive::SharedLoadedDar,
    description: &str,
) -> Result<(), String> {
    let payloads = lf_archive::dalf_payloads(bytes.as_ref()).map_err(|e| e.to_string())?;
    let desc_opt = (!description.is_empty()).then_some(description);
    let info = service
        .load_shared_dar_with_description(bytes, loaded, desc_opt)
        .map_err(|e| e.to_string())?;
    register_stored_packages(service, &info.dalfs, payloads).map(|_| ())
}

/// The main package ID of Canton's built-in admin ping workflow DAR (`canton-builtin-admin-workflow-ping.dar`).
pub const ADMIN_PING_PACKAGE_ID: &str =
    "de2cc2f90eb523414ff54e899951dadd8789a4c07e0f71f6d6c9eaf57d412a54";

/// One DAR entry passed to [`admin_upload_dars`].
pub struct UploadDarItem<'a> {
    pub bytes: &'a [u8],
    pub description: Option<&'a str>,
    pub expected_main_package_id: Option<&'a str>,
}

pub(crate) fn logical_sync_id(s: &str) -> String {
    match s.split_once("::") {
        Some((name, rest)) => match rest.split_once("::") {
            Some((fp, _)) => format!("{name}::{fp}"),
            None => s.to_string(),
        },
        None => s.to_string(),
    }
}

fn is_valid_package_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn package_not_found(id: &str) -> HttpResponse {
    let mut resp = canton_error(
        Kind::Request,
        404,
        "PACKAGE_NOT_FOUND",
        "Could not find package.".into(),
        11,
        5,
        json!([["PACKAGE", id]]),
    );
    if let Ok(mut body) = serde_json::from_slice::<Json>(&resp.body) {
        body["context"]["packageId"] = json!(format!("'{id}'"));
        resp.body = body.to_string().into_bytes();
        resp.headers
            .insert("Content-Length".into(), resp.body.len().to_string());
    }
    resp
}

/// `GET /v2/packages/{id}`: the package payload with the `Canton-Package-Hash` header.
pub fn get_package(service: &ExecutionService, id: &str) -> HttpResponse {
    let stored = service
        .v2_state()
        .packages
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(id)
        .map(|rec| rec.payload.clone())
        .filter(|p| !p.is_empty());
    let body = stored.or_else(|| find_dalf_archive_bytes(service, id).map(|(_, p)| p));
    let Some(body) = body else {
        return package_not_found(id);
    };
    let mut resp = HttpResponse::json(200, &Json::Null);
    resp.body = body;
    resp.headers
        .insert("Content-Type".into(), "application/octet-stream".into());
    resp.headers
        .insert("Content-Length".into(), resp.body.len().to_string());
    resp.headers
        .insert("Canton-Package-Hash".into(), id.to_string());
    resp
}

/// `GET /v2/packages/{id}/status`: an unknown id is not an error, it is `PACKAGE_STATUS_UNSPECIFIED`.
pub fn package_status(service: &ExecutionService, id: &str) -> HttpResponse {
    let in_pkgs = service
        .v2_state()
        .packages
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(id);
    let in_dars = in_pkgs || find_dalf_archive_bytes(service, id).is_some();
    let status = if in_dars {
        "PACKAGE_STATUS_REGISTERED"
    } else {
        "PACKAGE_STATUS_UNSPECIFIED"
    };
    HttpResponse::json(200, &json!({ "packageStatus": status }))
}

/// `GET /v2/packages/details`: returns `PackageDetails` for every known/uploaded Daml-LF package.
///
/// [CANTON-NOTE: SEMANTICS] Mirrors Canton 3.7.2 `ApiPackageManagementService.listKnownPackages`
/// (`ApiPackageManagementService.scala:57-78`): returns `packageId`, `packageSize` (DALF
/// `ArchivePayload` byte length), `knownSince` (RFC 3339 timestamp), `name`, and `version` in
/// deterministic `packageId` order.
pub fn list_known_packages(service: &ExecutionService) -> HttpResponse {
    vetting::hydrate_loaded_dars_into_packages(service, false);
    let fallback_ts = crate::v2_commands::now_rfc3339();
    let mut by_id: BTreeMap<String, Json> = BTreeMap::new();
    let Ok(known) = service.v2_state().packages.lock() else {
        return canton_error(
            Kind::Request,
            500,
            "INTERNAL_ERROR",
            "packages lock poisoned".to_string(),
            4,
            13,
            json!([]),
        );
    };
    for (id, rec) in known.iter() {
        let (name, version) = if rec.name.is_empty() && rec.version.is_empty() {
            service.package_name_and_version(id).unwrap_or_default()
        } else {
            (rec.name.clone(), rec.version.clone())
        };
        let known_since = if rec.known_since.is_empty() {
            fallback_ts.clone()
        } else {
            rec.known_since.clone()
        };
        by_id.insert(
            id.clone(),
            json!({
                "packageId": id,
                "packageSize": rec.payload.len() as u64,
                "knownSince": known_since,
                "name": name,
                "version": version,
            }),
        );
    }
    drop(known);
    for id in service.package_ids() {
        by_id.entry(id.clone()).or_insert_with(|| {
            let (name, version) = service.package_name_and_version(&id).unwrap_or_default();
            let size = find_dalf_archive_bytes(service, &id)
                .map(|(_, payload)| payload.len() as u64)
                .unwrap_or(0);
            json!({
                "packageId": id,
                "packageSize": size,
                "knownSince": fallback_ts,
                "name": name,
                "version": version,
            })
        });
    }
    let package_details: Vec<Json> = by_id.into_values().collect();
    HttpResponse::json(200, &json!({ "packageDetails": package_details }))
}

fn vetted_json(id: &str, rec: &PackageRec) -> Json {
    vetted_entry_json(
        id,
        &rec.name,
        &rec.version,
        rec.valid_from.as_deref(),
        rec.valid_until.as_deref(),
    )
}

fn vetted_entry_json(
    id: &str,
    name: &str,
    version: &str,
    valid_from: Option<&str>,
    valid_until: Option<&str>,
) -> Json {
    json!({
        "packageId": id,
        "validFromInclusive": valid_from,
        "validUntilExclusive": valid_until,
        "packageName": name,
        "packageVersion": version
    })
}

fn vetted_packages_on(
    service: &ExecutionService,
    known: &Packages,
    entries: &BTreeMap<String, (Option<String>, Option<String>)>,
    synchronizer_id: &str,
    serial: u64,
) -> Json {
    let packages: Vec<Json> = entries
        .iter()
        .map(|(id, (vf, vu))| {
            let (name, version) = known
                .get(id)
                .map(|r| (r.name.as_str(), r.version.as_str()))
                .unwrap_or(("", ""));
            vetted_entry_json(id, name, version, vf.as_deref(), vu.as_deref())
        })
        .collect();
    json!({
        "packages": packages,
        "participantId": service.v2_state().participant_id(),
        "synchronizerId": synchronizer_id,
        "topologySerial": serial
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::http::HttpRequest;
    use crate::service::{ApiError, ProtocolCommitter, TransactionCommit};
    use crate::v2::JournalStore;

    fn dar_path(rel: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .join(rel)
    }

    fn post_packages(service: &ExecutionService, path: &str, body: Vec<u8>) -> HttpResponse {
        let (clean_path, query) = path.split_once('?').unwrap_or((path, ""));
        let mut query_params = HashMap::new();
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            query_params.insert(k.to_string(), v.to_string());
        }
        upload(
            service,
            &HttpRequest {
                method: "POST".to_string(),
                path: clean_path.to_string(),
                query_params,
                headers: HashMap::new(),
                body,
            },
            false,
        )
    }

    struct ToggleCommitter {
        fail_load: AtomicBool,
        fail_vet: AtomicBool,
    }

    impl ProtocolCommitter for ToggleCommitter {
        fn commit(&self, _commit: &TransactionCommit) -> Result<(), ApiError> {
            Ok(())
        }
        fn load_loaded_dar(&self, _loaded: &lf_archive::LoadedDar) -> Result<(), ApiError> {
            if self.fail_load.load(Ordering::SeqCst) {
                return Err(ApiError::Ledger("simulated load_loaded_dar failure".into()));
            }
            Ok(())
        }
        fn vet_dar(&self, _dar_bytes: &[u8]) -> Result<(), ApiError> {
            if self.fail_vet.load(Ordering::SeqCst) {
                return Err(ApiError::SynchronizerRejected {
                    code: "TOPOLOGY_REJECTED".into(),
                    cause: "simulated vet rejection".into(),
                    grpc_code: 9,
                    http_status: 400,
                    category: 9,
                    details: None,
                });
            }
            Ok(())
        }
        fn vet_loaded_dar(&self, _loaded: &lf_archive::LoadedDar) -> Result<(), ApiError> {
            self.vet_dar(&[])
        }
        fn sync_vetted_entries(
            &self,
            _synchronizer_id: Option<&str>,
            _entries: &[crate::service::ProtocolVettedPackage],
        ) -> Result<Option<String>, ApiError> {
            self.vet_dar(&[])?;
            Ok(Some("mock-sync".to_string()))
        }
    }

    /// U-66-R1-F1: `official_dar_sink` receives `vetted = false` for unvetted uploads, failed
    /// vetting (HTTP & Admin), and partial-batch aborts before vetting, and `vetted = true` ONLY
    /// when vetting succeeds (vetted upload or `admin_vet_dar`).
    #[test]
    fn official_dar_sink_passes_vetted_flag_accurately_across_http_admin_and_vet_dar() {
        let sample_bytes = std::fs::read(dar_path("contracts/target/sample-contract.dar"))
            .expect("read sample dar");
        let sample_pkg = lf_archive::parse_dar_bytes(&sample_bytes)
            .expect("parse sample")
            .main_package_id;
        let tree_bytes = std::fs::read(dar_path("contracts/fixtures/tree/target/tree-view.dar"))
            .expect("read tree dar");
        let tree_pkg = lf_archive::parse_dar_bytes(&tree_bytes)
            .expect("parse tree")
            .main_package_id;

        let svc = Arc::new(ExecutionService::new());
        let committer = Arc::new(ToggleCommitter {
            fail_load: AtomicBool::new(false),
            fail_vet: AtomicBool::new(true),
        });
        svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);
        let calls: Arc<Mutex<Vec<(usize, bool)>>> = Arc::new(Mutex::new(Vec::new()));
        let calls_sink = Arc::clone(&calls);
        *svc.v2_state().official_dar_sink.lock().expect("lock sink") =
            Some(Arc::new(move |bytes: &[u8], vetted: bool| {
                calls_sink
                    .lock()
                    .expect("lock calls")
                    .push((bytes.len(), vetted));
            }));

        // 1. HTTP vetAllPackages=false -> stored unvetted -> sink receives vetted=false.
        let r_unvetted = post_packages(
            &svc,
            "/v2/packages?vetAllPackages=false",
            sample_bytes.clone(),
        );
        assert_eq!(r_unvetted.status, 200);
        assert_eq!(
            calls.lock().expect("calls").drain(..).collect::<Vec<_>>(),
            vec![(sample_bytes.len(), false)]
        );

        // 2. HTTP vetting rejection -> DAR kept unvetted -> sink receives vetted=false.
        let r_vet_fail = post_packages(&svc, "/v2/packages", tree_bytes.clone());
        assert_eq!(r_vet_fail.status, 400);
        assert_eq!(
            calls.lock().expect("calls").drain(..).collect::<Vec<_>>(),
            vec![(tree_bytes.len(), false)]
        );

        // 3. Admin vet_all_packages=false -> sink receives vetted=false.
        admin_upload_dars(
            &svc,
            &[UploadDarItem {
                bytes: &sample_bytes,
                description: Some("unvetted-admin"),
                expected_main_package_id: Some(&sample_pkg),
            }],
            false,
            None,
            true,
        )
        .expect("unvetted admin upload succeeds");
        assert_eq!(
            calls.lock().expect("calls").drain(..).collect::<Vec<_>>(),
            vec![(sample_bytes.len(), false)]
        );

        // 4. Admin partial-batch abort (DAR #1 stores, DAR #2 corrupt) -> sink receives vetted=false.
        assert!(admin_upload_dars(
            &svc,
            &[
                UploadDarItem {
                    bytes: &sample_bytes,
                    description: None,
                    expected_main_package_id: Some(&sample_pkg),
                },
                UploadDarItem {
                    bytes: b"not-a-dar",
                    description: None,
                    expected_main_package_id: None,
                },
            ],
            true,
            None,
            true,
        )
        .is_err());
        assert_eq!(
            calls.lock().expect("calls").drain(..).collect::<Vec<_>>(),
            vec![(sample_bytes.len(), false)]
        );

        // 5. Admin multi-DAR vetting failure -> sink receives vetted=false for BOTH DARs.
        assert!(admin_upload_dars(
            &svc,
            &[
                UploadDarItem {
                    bytes: &sample_bytes,
                    description: None,
                    expected_main_package_id: Some(&sample_pkg),
                },
                UploadDarItem {
                    bytes: &tree_bytes,
                    description: None,
                    expected_main_package_id: Some(&tree_pkg),
                },
            ],
            true,
            None,
            true,
        )
        .is_err());
        assert_eq!(
            calls.lock().expect("calls").drain(..).collect::<Vec<_>>(),
            vec![(sample_bytes.len(), false), (tree_bytes.len(), false)]
        );

        // 6. Vetting recovers: admin_vet_dar, HTTP vetted upload, and Admin vetted upload all
        //    report vetted=true!
        committer.fail_vet.store(false, Ordering::SeqCst);
        admin_vet_dar(&svc, &sample_pkg, None).expect("admin_vet_dar succeeds");
        assert_eq!(
            calls.lock().expect("calls").drain(..).collect::<Vec<_>>(),
            vec![(sample_bytes.len(), true)]
        );

        assert_eq!(
            post_packages(&svc, "/v2/packages", tree_bytes.clone()).status,
            200
        );
        assert_eq!(
            calls.lock().expect("calls").drain(..).collect::<Vec<_>>(),
            vec![(tree_bytes.len(), true)]
        );

        admin_upload_dars(
            &svc,
            &[UploadDarItem {
                bytes: &sample_bytes,
                description: None,
                expected_main_package_id: Some(&sample_pkg),
            }],
            true,
            None,
            true,
        )
        .expect("vetted admin upload succeeds");
        assert_eq!(
            calls.lock().expect("calls").drain(..).collect::<Vec<_>>(),
            vec![(sample_bytes.len(), true)]
        );
    }

    /// U-66-R1-F5: In the duplicate `existing_dar` branch (both HTTP and Admin), a storage-phase
    /// `load_protocol_dar` failure rolls back newly inserted `v2_state().packages` keys AND
    /// `dars.journal`, and corrupt stored DAR bytes fail BEFORE writing `dars.journal`.
    #[test]
    fn duplicate_existing_dar_storage_failure_rolls_back_packages_and_journal_without_leaks() {
        struct MemStore(Mutex<String>);
        impl JournalStore for MemStore {
            fn read(&self, _key: &str) -> Result<Option<String>, String> {
                let s = self.0.lock().expect("lock").clone();
                Ok((!s.is_empty()).then_some(s))
            }
            fn write(&self, _key: &str, text: &str) -> Result<(), String> {
                *self.0.lock().expect("lock") = text.to_string();
                Ok(())
            }
        }

        let sample_bytes = std::fs::read(dar_path("contracts/target/sample-contract.dar"))
            .expect("read sample dar");
        let sample_pkg = lf_archive::parse_dar_bytes(&sample_bytes)
            .expect("parse sample")
            .main_package_id;

        // 1. Existing DAR present in `loaded_dars` (e.g., boot-loaded) with NO entries yet in
        //    `v2_state().packages` and empty `dars.journal`. When `load_protocol_dar` fails,
        //    neither HTTP nor Admin may leak new `v2_state().packages` keys or `dars.journal`!
        let svc = Arc::new(ExecutionService::new());
        let store = Arc::new(MemStore(Mutex::new(String::new())));
        svc.set_journal_store_for_test(Arc::clone(&store) as Arc<dyn JournalStore>);
        let committer = Arc::new(ToggleCommitter {
            fail_load: AtomicBool::new(true),
            fail_vet: AtomicBool::new(false),
        });
        svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);
        svc.v2_state()
            .loaded_dars
            .lock()
            .expect("lock loaded_dars")
            .push(crate::v2::LoadedDarEntry {
                main_package_id: sample_pkg.clone(),
                name: String::new(),
                version: String::new(),
                bytes: Arc::from(sample_bytes.as_slice()),
                package_ids: vec![sample_pkg.clone()],
                description: "boot-dar".to_string(),
            });

        let http_resp = post_packages(&svc, "/v2/packages", sample_bytes.clone());
        assert_eq!(http_resp.status, 400);
        assert!(
            svc.v2_state().packages.lock().expect("packages").is_empty(),
            "U-66-R1-F5: HTTP duplicate load_protocol_dar failure must roll back inserted v2.packages"
        );
        assert!(
            store.0.lock().expect("store").is_empty(),
            "U-66-R1-F5: HTTP duplicate load_protocol_dar failure must roll back dars.journal"
        );

        let admin_err = admin_upload_dars(
            &svc,
            &[UploadDarItem {
                bytes: &sample_bytes,
                description: None,
                expected_main_package_id: Some(&sample_pkg),
            }],
            true,
            None,
            true,
        )
        .expect_err("Admin duplicate load_protocol_dar failure must fail");
        assert!(admin_err.1.contains("simulated load_loaded_dar failure"));
        assert!(
            svc.v2_state().packages.lock().expect("packages").is_empty(),
            "U-66-R1-F5: Admin duplicate load_protocol_dar failure must roll back inserted v2.packages"
        );
        assert!(
            store.0.lock().expect("store").is_empty(),
            "U-66-R1-F5: Admin duplicate load_protocol_dar failure must roll back dars.journal"
        );

        // 2. Corrupt bytes in `existing.bytes` must fail BEFORE writing `dars.journal`.
        svc.v2_state().loaded_dars.lock().expect("lock")[0].bytes =
            Arc::from(b"corrupt-stored-dar".as_slice());
        let http_corrupt = post_packages(&svc, "/v2/packages", sample_bytes.clone());
        assert_eq!(http_corrupt.status, 500);
        assert!(store.0.lock().expect("store").is_empty());

        let admin_corrupt = admin_upload_dars(
            &svc,
            &[UploadDarItem {
                bytes: &sample_bytes,
                description: None,
                expected_main_package_id: Some(&sample_pkg),
            }],
            true,
            None,
            true,
        )
        .expect_err("corrupt stored bytes must fail");
        assert_eq!(admin_corrupt.0, 13);
        assert!(store.0.lock().expect("store").is_empty());
    }

    #[test]
    fn list_known_packages_returns_uploaded_dar_details() {
        let svc = ExecutionService::new();
        let sample_bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../contracts/target/sample-contract.dar"),
        )
        .expect("read sample-contract.dar");
        let upload_resp = post_packages(&svc, "/v2/packages", sample_bytes);
        assert_eq!(upload_resp.status, 200);

        let req = HttpRequest {
            method: "GET".into(),
            path: "/v2/packages/details".into(),
            query_params: Default::default(),
            headers: Default::default(),
            body: Vec::new(),
        };
        let resp = crate::v2::route(&svc, &req).expect("route /v2/packages/details");
        assert_eq!(resp.status, 200);
        let body: Json = serde_json::from_slice(&resp.body).expect("json");
        let details = body["packageDetails"]
            .as_array()
            .expect("packageDetails array");
        assert!(!details.is_empty());
        let mut prev_id = "";
        for entry in details {
            let pkg_id = entry["packageId"].as_str().expect("packageId");
            assert!(pkg_id >= prev_id, "deterministic packageId order");
            prev_id = pkg_id;
            assert!(entry["packageSize"].as_u64().expect("packageSize") > 0);
            let known_since = entry["knownSince"].as_str().expect("knownSince");
            assert!(known_since.ends_with('Z'), "RFC3339 UTC timestamp");
            assert!(entry["name"].is_string());
            assert!(entry["version"].is_string());
        }
    }
}
