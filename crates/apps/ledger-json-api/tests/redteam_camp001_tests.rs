//! CAMP-001 Red-Team & Maintenance Regression Suite (`RT-003`, `RT-006`, `M-008`).
//!
//! Verifies:
//! 1. `M-008`: Shared `Arc<Package>` AST deduplication across multi-DAR loads, `ExecutionService`,
//!    `lf_eval::World`, and `canton_participant::view_conformance::Engine`, plus SHA-256-only cache
//!    poisoning negative controls.
//! 2. `RT-003`: `MAX_ZIP_ENTRIES` entry-count DoS rejection, tighter upload decompression ceiling
//!    (`UPLOAD_MAX_ENTRY_BYTES`), zero `constructor_order` registry leak on `validate_only` and
//!    storage-phase rollback, `Arc<[u8]>` byte sharing between `loaded_dars` and `dar_blobs`, and
//!    duplicate DAR upload journal short-circuiting with fail-closed external corruption detection.
//! 3. `RT-006`: RFC 9112 §6.3 strict `Content-Length` and `Transfer-Encoding` validation at the
//!    HTTP parser boundary (before handler dispatch).

#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::HashMap;
use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ledger_json_api::http::{dispatch_request, start_test_server, HttpRequest};
use ledger_json_api::service::{ApiError, ExecutionService, ProtocolCommitter, TransactionCommit};
use ledger_json_api::v2::JournalStore;
use lf_archive::proto::daml_lf::{archive_payload, Archive, ArchivePayload, HashFunction};
use lf_archive::proto::daml_lf_2::{
    def_data_type, DefDataType, InternedDottedName, Module, Package, PackageMetadata,
};
use prost::Message;

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Minimal pure-Rust Stored-ZIP builder (with optional declared uncompressed size override for
/// upload ceiling negative-control testing without external `zip` crate dependency).
fn build_stored_zip(entries: &[(&str, &[u8], Option<u32>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for &(name, data, declared_size_override) in entries {
        let local_offset = out.len() as u32;
        let name_bytes = name.as_bytes();
        let crc = crc32_ieee(data);
        let comp_len = data.len() as u32;
        let uncomp_len = declared_size_override.unwrap_or(comp_len);

        // Local file header
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method: Stored
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory file header
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0u16.to_le_bytes()); // flags
        central.extend_from_slice(&0u16.to_le_bytes()); // method: Stored
        central.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&comp_len.to_le_bytes());
        central.extend_from_slice(&uncomp_len.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&central);

    // End of central directory record
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn post_raw_dar(service: &ExecutionService, path: &str, body: Vec<u8>) -> u16 {
    let req = HttpRequest {
        method: "POST".to_string(),
        path: path.to_string(),
        query_params: HashMap::new(),
        headers: HashMap::new(),
        body,
    };
    dispatch_request(service, &req).status
}

/// Builds a minimal valid Daml-LF 2.1 DAR containing one module with one enum carrying unique
/// constructors (`ctors`), so tests can measure `constructor_order` growth deterministically.
fn build_synthetic_enum_dar(pkg_name: &str, ctors: &[&str]) -> (Vec<u8>, String) {
    let mut strings = vec![
        String::new(),        // 0
        pkg_name.to_string(), // 1
        "1.0.0".to_string(),  // 2
        "Mod".to_string(),    // 3
        "MyEnum".to_string(), // 4
    ];
    let mut ctor_indices = Vec::new();
    for ctor in ctors {
        ctor_indices.push(strings.len() as i32);
        strings.push((*ctor).to_string());
    }
    let dotted_names = vec![
        InternedDottedName {
            segments_interned_str: vec![3],
        },
        InternedDottedName {
            segments_interned_str: vec![4],
        },
    ];
    let pkg = Package {
        modules: vec![Module {
            name_interned_dname: 0,
            data_types: vec![DefDataType {
                name_interned_dname: 1,
                params: Vec::new(),
                serializable: true,
                location: None,
                data_cons: Some(def_data_type::DataCons::Enum(
                    def_data_type::EnumConstructors {
                        constructors_interned_str: ctor_indices,
                    },
                )),
            }],
            ..Default::default()
        }],
        interned_strings: strings,
        interned_dotted_names: dotted_names,
        metadata: Some(PackageMetadata {
            name_interned_str: 1,
            version_interned_str: 2,
            upgraded_package_id: None,
        }),
        ..Default::default()
    };
    let payload_msg = ArchivePayload {
        minor: "1".to_string(),
        sum: Some(archive_payload::Sum::DamlLf2(pkg.encode_to_vec())),
        ..Default::default()
    };
    let payload_bytes = payload_msg.encode_to_vec();
    let pkg_id = lf_archive::compute_sha256(&payload_bytes);
    let archive_msg = Archive {
        hash_function: HashFunction::Sha256 as i32,
        payload: payload_bytes,
        hash: pkg_id.clone(),
    };
    let dalf_bytes = archive_msg.encode_to_vec();
    let dalf_name = format!("{pkg_name}-{pkg_id}.dalf");
    let manifest = format!(
        "Manifest-Version: 1.0\r\nMain-Dalf: {dalf_name}\r\nDalfs: {dalf_name}\r\nFormat: daml-lf\r\nEncryption: non-encrypted\r\n"
    );

    let zip_buf = build_stored_zip(&[
        ("META-INF/MANIFEST.MF", manifest.as_bytes(), None),
        (&dalf_name, &dalf_bytes, None),
    ]);
    (zip_buf, pkg_id)
}

fn send_raw_http(port: u16, raw_request: &[u8]) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect test server");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .expect("set write timeout");
    stream.write_all(raw_request).expect("write raw request");
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    String::from_utf8_lossy(&resp).into_owned()
}

// =============================================================================
// M-008: Multi-DAR Arc<Package> AST Deduplication & Cache-Poisoning Controls
// =============================================================================

#[test]
fn m008_multi_dar_shares_single_arc_ast_across_service_world_and_conformance() {
    let sample_path = repo_root().join("contracts/target/sample-contract.dar");
    let tree_path = repo_root().join("contracts/fixtures/tree/target/tree-view.dar");
    assert!(sample_path.exists() && tree_path.exists());

    // Load 10 times (alternating distinct DARs that share daml-prim / daml-stdlib dependencies).
    let service = ExecutionService::new();
    let sample_info = service.load_dar(&sample_path).expect("load sample DAR");
    let tree_info = service.load_dar(&tree_path).expect("load tree DAR");

    let shared_dep_id = sample_info
        .dalfs
        .iter()
        .find(|d| {
            !d.is_main
                && tree_info
                    .dalfs
                    .iter()
                    .any(|td| td.package_id == d.package_id)
        })
        .expect("sample-contract and tree-view must share at least one daml-prim/stdlib dependency")
        .package_id
        .clone();

    let svc_sample_dep = service
        .lf_package_ast_arc(&sample_info.main_package_id, &shared_dep_id)
        .expect("sample world has shared dependency");
    let svc_tree_dep = service
        .lf_package_ast_arc(&tree_info.main_package_id, &shared_dep_id)
        .expect("tree world has shared dependency");
    assert!(
        Arc::ptr_eq(&svc_sample_dep, &svc_tree_dep),
        "M-008: ExecutionService DAR worlds must share the exact same Arc<Package> for {shared_dep_id}"
    );

    // Repeat 10 loads across standalone World and ViewConformance Engine instances.
    let mut worlds = Vec::with_capacity(10);
    let mut engines = Vec::with_capacity(10);
    for i in 0..10 {
        let p = if i % 2 == 0 { &sample_path } else { &tree_path };
        let w = lf_eval::World::open(p).expect("open World");
        let e = canton_participant::view_conformance::Engine::load(p)
            .expect("load view_conformance Engine");
        let w_arc = w.package_arc(&shared_dep_id).expect("world dep arc");
        let e_arc = e.world.package_arc(&shared_dep_id).expect("engine dep arc");
        assert!(
            Arc::ptr_eq(&svc_sample_dep, w_arc),
            "M-008: World #{i} must share Arc<Package> with ExecutionService"
        );
        assert!(
            Arc::ptr_eq(&svc_sample_dep, e_arc),
            "M-008: ViewConformance Engine #{i} must share Arc<Package> with ExecutionService"
        );
        worlds.push(w);
        engines.push(e);
    }
}

#[test]
fn m008_rt003_negative_control_unverified_and_tampered_packages_never_poison_cache() {
    let (dar_bytes, real_id) = build_synthetic_enum_dar("poison-ctrl", &["AlphaP", "BetaP"]);
    let payloads = lf_archive::dalf_payloads(&dar_bytes).expect("extract payloads");
    let (_, real_payload) = payloads
        .into_iter()
        .find(|(id, _)| id == &real_id)
        .expect("main payload");

    // 1. Tampered package_id passed to verified cache loader MUST fail with PackageIdMismatch and
    //    NEVER enter the verified cache.
    let fake_id = "f".repeat(64);
    let err = lf_archive::load_verified_dalf_payload_shared(&fake_id, &real_payload, false)
        .err()
        .expect("mismatched package_id must be rejected");
    assert!(
        matches!(err, lf_archive::DecodeError::PackageIdMismatch { .. }),
        "expected PackageIdMismatch, got {err:?}"
    );
    assert!(
        lf_archive::get_cached_verified_package(&fake_id).is_none(),
        "tampered package_id must never enter verified cache"
    );

    // 2. Unverified `load_dalf_payload` MUST NOT insert into the verified cache.
    let unverified_id = "e".repeat(64);
    let _loaded =
        lf_archive::load_dalf_payload(&unverified_id, &real_payload).expect("unverified decode");
    assert!(
        lf_archive::get_cached_verified_package(&unverified_id).is_none(),
        "RT-003: unverified load_dalf_payload must never populate verified shared cache"
    );

    // 3. Valid verified load DOES enter the cache while held alive, and reclaims once dropped.
    {
        let verified =
            lf_archive::load_verified_dalf_payload_shared(&real_id, &real_payload, false)
                .expect("verified decode");
        let cached = lf_archive::get_cached_verified_package(&real_id)
            .expect("verified package must be cached while live");
        assert!(Arc::ptr_eq(&verified.package, &cached));
    }
    assert!(
        lf_archive::get_cached_verified_package(&real_id).is_none(),
        "weak verified cache must reclaim package once last strong Arc drops"
    );
}

// =============================================================================
// RT-003: ZIP Entry-Count DoS, Upload Ceiling, Global Leak, and Duplicate Dedup
// =============================================================================

#[test]
fn rt003_rejects_zip_entry_count_dos_and_upload_decompression_bomb() {
    // 1. Entry-count bomb: MAX_ZIP_ENTRIES + 1 empty entries.
    let names: Vec<String> = (0..=lf_archive::MAX_ZIP_ENTRIES)
        .map(|i| format!("e{i}.txt"))
        .collect();
    let entry_specs: Vec<(&str, &[u8], Option<u32>)> =
        names.iter().map(|n| (n.as_str(), &[][..], None)).collect();
    let many_entries_zip = build_stored_zip(&entry_specs);
    let err = lf_archive::parse_loaded_dar(Cursor::new(&many_entries_zip))
        .err()
        .expect("parse_loaded_dar must reject > MAX_ZIP_ENTRIES");
    assert!(
        matches!(
            err,
            lf_archive::DarError::TooManyEntries {
                count,
                limit
            } if count == lf_archive::MAX_ZIP_ENTRIES + 1 && limit == lf_archive::MAX_ZIP_ENTRIES
        ),
        "expected TooManyEntries, got {err:?}"
    );
    let err_entries = lf_archive::dalf_entries(&many_entries_zip)
        .expect_err("dalf_entries must reject > MAX_ZIP_ENTRIES");
    assert!(matches!(
        err_entries,
        lf_archive::DarError::TooManyEntries { .. }
    ));

    let svc = ExecutionService::new();
    assert_eq!(
        post_raw_dar(&svc, "/v2/dars/validate", many_entries_zip),
        400,
        "HTTP /v2/dars/validate must reject ZIP entry-count DoS with 400"
    );

    // 2. Upload decompression ceiling: tiny ZIP declaring a 65 MiB uncompressed DALF entry
    //    (under 256 MiB local MAX_ENTRY_BYTES, exceeds 64 MiB UPLOAD_MAX_ENTRY_BYTES).
    let bomb_zip = build_stored_zip(&[
        (
            "META-INF/MANIFEST.MF",
            b"Manifest-Version: 1.0\r\nMain-Dalf: bomb.dalf\r\nDalfs: bomb.dalf\r\n",
            None,
        ),
        ("bomb.dalf", b"", Some(65 * 1024 * 1024)),
    ]);
    let upload_err = lf_archive::parse_shared_dar_for_upload_with_payloads(Cursor::new(&bomb_zip))
        .err()
        .expect("upload parser must reject 65 MiB entry");
    assert!(
        matches!(
            upload_err,
            lf_archive::DarError::EntryTooLarge { limit, .. }
                if limit == lf_archive::UPLOAD_MAX_ENTRY_BYTES
        ),
        "expected EntryTooLarge at UPLOAD_MAX_ENTRY_BYTES, got {upload_err:?}"
    );
    assert_eq!(
        post_raw_dar(&svc, "/v2/dars/validate", bomb_zip),
        400,
        "HTTP /v2/dars/validate must reject upload decompression bomb with 400"
    );
}

#[test]
fn rt003_validate_only_and_rolled_back_upload_do_not_leak_constructor_order() {
    struct FailingCommitter {
        fail_load: AtomicBool,
    }
    impl ProtocolCommitter for FailingCommitter {
        fn commit(&self, _commit: &TransactionCommit) -> Result<(), ApiError> {
            Ok(())
        }
        fn load_loaded_dar(&self, _loaded: &lf_archive::LoadedDar) -> Result<(), ApiError> {
            if self.fail_load.load(Ordering::SeqCst) {
                return Err(ApiError::Ledger(
                    "simulated protocol DAR load failure".into(),
                ));
            }
            Ok(())
        }
    }

    let (dar_bytes, main_pkg_id) = build_synthetic_enum_dar(
        "rt003-noleak",
        &["Rt003UniqueCtorA", "Rt003UniqueCtorB", "Rt003UniqueCtorC"],
    );
    let svc = ExecutionService::new();
    let committer = Arc::new(FailingCommitter {
        fail_load: AtomicBool::new(true),
    });
    svc.set_committer(Arc::clone(&committer) as Arc<dyn ProtocolCommitter>);

    let before_validate = lf_eval::World::constructor_order_type_count();

    // 1. `validate_only` (/v2/dars/validate) MUST NOT grow `constructor_order` or `dar_blobs`.
    let val_status = post_raw_dar(&svc, "/v2/dars/validate", dar_bytes.clone());
    assert_eq!(val_status, 200);
    assert_eq!(
        lf_eval::World::constructor_order_type_count(),
        before_validate,
        "RT-003: validate_only must not leak types into global constructor_order registry"
    );
    assert_eq!(svc.dar_blob_ptr_eq(&main_pkg_id), None);

    // 2. Storage-phase rollback MUST NOT grow `constructor_order` or `dar_blobs`.
    let rb_status = post_raw_dar(&svc, "/v2/packages", dar_bytes.clone());
    assert_eq!(rb_status, 400);
    assert_eq!(
        lf_eval::World::constructor_order_type_count(),
        before_validate,
        "RT-003: rolled-back upload must not leak types into global constructor_order registry"
    );
    assert_eq!(svc.dar_blob_ptr_eq(&main_pkg_id), None);

    // 3. Positive control: committed upload DOES register constructors AND shares Arc<[u8]> between
    //    `v2.loaded_dars` and `dar_blobs`.
    committer.fail_load.store(false, Ordering::SeqCst);
    let ok_status = post_raw_dar(&svc, "/v2/packages", dar_bytes);
    assert_eq!(ok_status, 200);
    assert!(
        lf_eval::World::constructor_order_type_count() > before_validate,
        "positive control: committed DAR upload should register its enum constructors"
    );
    assert_eq!(
        svc.dar_blob_ptr_eq(&main_pkg_id),
        Some(true),
        "RT-003: v2.loaded_dars and dar_blobs must share the same Arc<[u8]> allocation"
    );
}

#[test]
fn rt003_duplicate_dar_upload_short_circuits_journal_and_detects_external_corruption() {
    struct CountingStore {
        text: Mutex<String>,
        writes: AtomicUsize,
    }
    impl JournalStore for CountingStore {
        fn read(&self, _key: &str) -> Result<Option<String>, String> {
            let s = self.text.lock().unwrap().clone();
            Ok((!s.is_empty()).then_some(s))
        }
        fn write(&self, _key: &str, text: &str) -> Result<(), String> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            *self.text.lock().unwrap() = text.to_string();
            Ok(())
        }
    }

    let sample_bytes =
        std::fs::read(repo_root().join("contracts/target/sample-contract.dar")).unwrap();
    let sample_id = lf_archive::parse_dar_bytes(&sample_bytes)
        .unwrap()
        .main_package_id;

    let svc = ExecutionService::new();
    let store = Arc::new(CountingStore {
        text: Mutex::new(String::new()),
        writes: AtomicUsize::new(0),
    });
    svc.set_journal_store_for_test(Arc::clone(&store) as Arc<dyn JournalStore>);

    // Initial upload writes dars.journal once.
    assert_eq!(
        post_raw_dar(&svc, "/v2/packages", sample_bytes.clone()),
        200
    );
    assert_eq!(store.writes.load(Ordering::SeqCst), 1);
    assert_eq!(svc.dar_blob_ptr_eq(&sample_id), Some(true));

    // 25 duplicate uploads must NOT rewrite dars.journal and must keep Arc<[u8]> shared.
    for _ in 0..25 {
        assert_eq!(
            post_raw_dar(&svc, "/v2/packages", sample_bytes.clone()),
            200
        );
    }
    assert_eq!(
        store.writes.load(Ordering::SeqCst),
        1,
        "RT-003: duplicate DAR uploads must not rewrite dars.journal"
    );
    assert_eq!(svc.dar_blob_ptr_eq(&sample_id), Some(true));

    // Negative control: external corruption of dars.journal MUST invalidate SHA-256 fast-path and
    // fail closed with HTTP 500.
    store
        .text
        .lock()
        .unwrap()
        .push_str("corrupt-non-base64!!!\n");
    assert_eq!(
        post_raw_dar(&svc, "/v2/packages", sample_bytes),
        500,
        "external dars.journal corruption must bypass cache and fail closed"
    );
}

// =============================================================================
// RT-006: HTTP Content-Length & Transfer-Encoding Request Smuggling Defenses
// =============================================================================

fn party_count(service: &ExecutionService) -> usize {
    let req = HttpRequest {
        method: "GET".to_string(),
        path: "/v2/parties".to_string(),
        query_params: HashMap::new(),
        headers: HashMap::new(),
        body: Vec::new(),
    };
    let resp = dispatch_request(service, &req);
    assert_eq!(resp.status, 200);
    let json: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    json["partyDetails"].as_array().map_or(0, Vec::len)
}

#[test]
fn rt006_rejects_malformed_duplicate_content_length_and_transfer_encoding_before_handler() {
    let svc = Arc::new(ExecutionService::new());
    let (port, shutdown) = start_test_server(Arc::clone(&svc));
    let before_parties = party_count(&svc);

    let payload = r#"{"partyIdHint":"smuggled"}"#;

    let bad_400_cases: &[(&str, String)] = &[
        (
            "non-numeric Content-Length",
            format!(
                "POST /v2/parties HTTP/1.1\r\nHost: localhost\r\nContent-Length: abc\r\n\r\n{payload}"
            ),
        ),
        (
            "negative Content-Length",
            format!(
                "POST /v2/parties HTTP/1.1\r\nHost: localhost\r\nContent-Length: -1\r\n\r\n{payload}"
            ),
        ),
        (
            "signed positive Content-Length",
            "POST /v2/parties HTTP/1.1\r\nHost: localhost\r\nContent-Length: +5\r\n\r\nhello"
                .to_string(),
        ),
        (
            "overflow Content-Length",
            "POST /v2/parties HTTP/1.1\r\nHost: localhost\r\nContent-Length: 999999999999999999999999999999\r\n\r\n".to_string(),
        ),
        (
            "conflicting duplicate Content-Length",
            format!(
                "POST /v2/parties HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\nContent-Length: 20\r\n\r\n{payload}"
            ),
        ),
        (
            "valid then invalid duplicate Content-Length",
            format!(
                "POST /v2/parties HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\nContent-Length: invalid\r\n\r\n{payload}"
            ),
        ),
        (
            "Transfer-Encoding: chunked combined with Content-Length",
            "POST /v2/parties HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n".to_string(),
        ),
    ];

    for (label, raw) in bad_400_cases {
        let resp = send_raw_http(port, raw.as_bytes());
        assert!(
            resp.starts_with("HTTP/1.1 400 "),
            "RT-006 ({label}): expected 400 Bad Request, got: {resp:?}"
        );
    }

    // Unknown Transfer-Encoding (e.g. gzip) must still be rejected with 501 Not Implemented.
    let te_unknown =
        "POST /v2/parties HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip\r\n\r\n";
    let te_unknown_resp = send_raw_http(port, te_unknown.as_bytes());
    assert!(
        te_unknown_resp.starts_with("HTTP/1.1 501 "),
        "RT-006 (unknown Transfer-Encoding): expected 501, got: {te_unknown_resp:?}"
    );

    // Empty chunked body reaches /v2/parties and fails JSON decoding with 400 (never creates party).
    let te_only = "POST /v2/parties HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let te_resp = send_raw_http(port, te_only.as_bytes());
    assert!(
        te_resp.starts_with("HTTP/1.1 400 "),
        "RT-006 (empty chunked /v2/parties): expected 400, got: {te_resp:?}"
    );

    // None of the rejected requests may have reached the handler.
    assert_eq!(
        party_count(&svc),
        before_parties,
        "RT-006: malformed framing requests must never reach /v2/parties handler"
    );

    // Positive control: valid POST with exact Content-Length reaches the handler and succeeds.
    let valid = format!(
        "POST /v2/parties HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
        payload.len()
    );
    let ok_resp = send_raw_http(port, valid.as_bytes());
    assert!(
        ok_resp.starts_with("HTTP/1.1 200 "),
        "positive control valid request must succeed, got: {ok_resp:?}"
    );
    assert_eq!(party_count(&svc), before_parties + 1);

    // Positive control: Transfer-Encoding: identity (without Content-Length) is accepted.
    let identity_req =
        "GET /livez HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: identity\r\n\r\n";
    let id_resp = send_raw_http(port, identity_req.as_bytes());
    assert!(
        id_resp.starts_with("HTTP/1.1 200 "),
        "positive control Transfer-Encoding: identity must succeed, got: {id_resp:?}"
    );

    shutdown.store(true, Ordering::SeqCst);
}
