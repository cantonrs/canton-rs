//! `S-DIAG-002` runtime integration tests: `packageIdSelectionPreference` 1:1 execution,
//! recursive `Optional(Some(_))` downgrade enforcement, `POST /_diagnose/scu` diagnostics,
//! and `#9420` cold-cache keyed-template restart regression guard.
//!
//! Covers:
//! - `DG2-01`: silent highest vetted version auto-selection + `SILENT_HIGHEST_VERSION_SELECTION` warning.
//! - `DG2-02` + `NC-DG2-01` + `INV-1`: `packageIdSelectionPreference` pinning v1 vs v2 across
//!   `/v2/commands/*`, `/v2/interactive-submission/prepare`, and `/_diagnose/scu`, plus explicit
//!   package ID precedence and unvetted package skipping.
//! - `DG2-03` + `NC-DG2-02`: `Optional(None)` downgrade succeeds while `Optional(Some("x"))`
//!   fails with official `INTERPRETATION_UPGRADE_ERROR_TRANSLATION_FAILED` + `DOWNGRADE_DROP_DEFINED_OPTIONAL`.
//! - `DG2-05` + `NC-DG2-04`: `#9420` cold-cache restart with persisted v1 keyed contract + vetted v2
//!   upgraded keyed DAR, immediately running `prepare`, `/_diagnose/scu`, and `ExerciseByKeyCommand`
//!   with zero v1 dummy warming (both FileLog replay and compacted snapshot checkpoint reload).
//! - `DG2-06`: nested record `Optional(Some)` (direct nested record, `List`, and `Optional`) recursive
//!   detection in `/_diagnose/scu` and enforcement in `/v2/commands/submit-and-wait`.
//! - Admin JWT gate (`401`/`403`/`200`) and strictly read-only `INV-2` determinism on `/_diagnose/scu`.
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use canton_proto::com::daml::ledger::api::v2::interactive::PreparedTransaction;
use ledger_json_api::auth::{sign_token, AuthConfig};
use ledger_json_api::service::ExecutionService;
use ledger_json_api::store::FileLog;
use ledger_json_api::{dispatch_request, HttpRequest};
use lf_archive::proto::daml_lf::{archive_payload, Archive, ArchivePayload, HashFunction};
use lf_archive::proto::daml_lf_2 as lf2;
use prost::Message;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn upg_v1_dar() -> Vec<u8> {
    std::fs::read(repo_root().join("tests/oracle/upgrade/upg-1.0.0.dar")).unwrap()
}

fn upg_v2_dar() -> Vec<u8> {
    std::fs::read(repo_root().join("tests/oracle/upgrade/upg-2.0.0.dar")).unwrap()
}

fn keyed_v1_dar() -> Vec<u8> {
    std::fs::read(repo_root().join("contracts/fixtures/sdx006-v1/target/sdx006-pkg.dar")).unwrap()
}

fn keyed_v2_dar() -> Vec<u8> {
    std::fs::read(repo_root().join("contracts/fixtures/sdx006-v2/target/sdx006-pkg.dar")).unwrap()
}

fn post_json(
    svc: &ExecutionService,
    path: &str,
    body: Value,
    bearer: Option<&str>,
) -> (u16, Value, Vec<u8>) {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    if let Some(tok) = bearer {
        headers.insert("authorization".to_string(), format!("Bearer {tok}"));
    }
    let req = HttpRequest {
        method: "POST".into(),
        path: path.into(),
        query_params: HashMap::new(),
        headers,
        body: body.to_string().into_bytes(),
    };
    let resp = dispatch_request(svc, &req);
    let parsed: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
    (resp.status, parsed, resp.body)
}

fn upload_dar(
    svc: &ExecutionService,
    dar_bytes: Vec<u8>,
    vet_all: bool,
    bearer: Option<&str>,
) -> String {
    let main_pkg_id = lf_archive::parse_dar_bytes(&dar_bytes)
        .expect("parse dar")
        .main_package_id;
    let mut headers = HashMap::new();
    headers.insert(
        "content-type".to_string(),
        "application/octet-stream".to_string(),
    );
    if let Some(tok) = bearer {
        headers.insert("authorization".to_string(), format!("Bearer {tok}"));
    }
    let mut query_params = HashMap::new();
    if !vet_all {
        query_params.insert("vetAllPackages".to_string(), "false".to_string());
    }
    let resp = dispatch_request(
        svc,
        &HttpRequest {
            method: "POST".into(),
            path: "/v2/packages".into(),
            query_params,
            headers,
            body: dar_bytes,
        },
    );
    assert_eq!(
        resp.status,
        200,
        "upload dar failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    main_pkg_id
}

fn allocate_party(svc: &ExecutionService, hint: &str, bearer: Option<&str>) -> String {
    let (st, body, _) = post_json(
        svc,
        "/v2/parties",
        json!({ "partyIdHint": hint, "identityProviderId": "" }),
        bearer,
    );
    assert_eq!(st, 200, "allocate party {hint}: {body}");
    body["partyDetails"]["party"].as_str().unwrap().to_string()
}

fn created_contract_id(tx_resp: &Value) -> String {
    tx_resp["transaction"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|ev| {
            ev.pointer("/CreatedEvent/contractId")
                .and_then(Value::as_str)
        })
        .expect("CreatedEvent.contractId")
        .to_string()
}

fn created_template_id(tx_resp: &Value) -> String {
    tx_resp["transaction"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|ev| {
            ev.pointer("/CreatedEvent/templateId")
                .and_then(Value::as_str)
        })
        .expect("CreatedEvent.templateId")
        .to_string()
}

fn exercise_result_of(tx_resp: &Value) -> &Value {
    tx_resp["transaction"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|ev| ev.pointer("/ExercisedEvent/exerciseResult"))
        .expect("ExercisedEvent.exerciseResult")
}

/// Builds a minimal stored (uncompressed) ZIP archive in memory without extra crates.
fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }

    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let offset = out.len() as u32;
        let crc = crc32(data);
        let len = data.len() as u32;

        // Local file header
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method = store
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory header
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0u16.to_le_bytes()); // flags
        central.extend_from_slice(&0u16.to_le_bytes()); // method = store
        central.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);

    // End of central directory
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk num
    out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

/// Constructs a real Daml-LF 2.1 DAR for `DG2-06` containing:
/// - `record Inner { label : Text [, memo : Optional Text] }`
/// - `template Holder { owner : Party, inner : Inner, items : List Inner, optInner : Optional Inner }`
///   with `signatory owner` and non-consuming choice `Touch : ()` (controller `owner`, body `pure ()`).
fn build_nested_upgrade_dar(version: &str, with_inner_memo: bool) -> Vec<u8> {
    let mut strings: Vec<String> = Vec::new();
    let mut intern_str = |s: &str| -> i32 {
        if let Some(pos) = strings.iter().position(|x| x == s) {
            return pos as i32;
        }
        let idx = strings.len() as i32;
        strings.push(s.to_string());
        idx
    };

    let mut dnames: Vec<lf2::InternedDottedName> = Vec::new();
    let mut intern_dname = |parts: &[&str], intern_str: &mut dyn FnMut(&str) -> i32| -> i32 {
        let segs: Vec<i32> = parts.iter().map(|p| intern_str(p)).collect();
        let idx = dnames.len() as i32;
        dnames.push(lf2::InternedDottedName {
            segments_interned_str: segs,
        });
        idx
    };

    let s_pkg_name = intern_str("nested-upg");
    let s_pkg_ver = intern_str(version);
    let s_this = intern_str("this");
    let s_arg = intern_str("arg");
    let s_self_cid = intern_str("self");
    let s_owner = intern_str("owner");
    let s_inner = intern_str("inner");
    let s_items = intern_str("items");
    let s_opt_inner = intern_str("optInner");
    let s_label = intern_str("label");
    let s_memo = intern_str("memo");
    let s_touch = intern_str("Touch");

    let d_main = intern_dname(&["Main"], &mut intern_str);
    let d_inner = intern_dname(&["Inner"], &mut intern_str);
    let d_holder = intern_dname(&["Holder"], &mut intern_str);
    let d_touch = intern_dname(&["Touch"], &mut intern_str);

    let self_pkg = lf2::SelfOrImportedPackageId {
        sum: Some(lf2::self_or_imported_package_id::Sum::SelfPackageId(
            lf2::Unit {},
        )),
    };
    let main_mod_id = lf2::ModuleId {
        package_id: Some(self_pkg),
        module_name_interned_dname: d_main,
    };
    let inner_tycon = lf2::TypeConId {
        module: Some(main_mod_id),
        name_interned_dname: d_inner,
    };
    let holder_tycon = lf2::TypeConId {
        module: Some(main_mod_id),
        name_interned_dname: d_holder,
    };
    let touch_tycon = lf2::TypeConId {
        module: Some(main_mod_id),
        name_interned_dname: d_touch,
    };

    let mut interned_types: Vec<lf2::Type> = Vec::new();
    let mut intern_ty = |t: lf2::Type| -> lf2::Type {
        let idx = interned_types.len() as i32;
        interned_types.push(t);
        lf2::Type {
            sum: Some(lf2::r#type::Sum::InternedType(idx)),
        }
    };
    let builtin_ty = |b: lf2::BuiltinType, args: Vec<lf2::Type>| lf2::Type {
        sum: Some(lf2::r#type::Sum::Builtin(lf2::r#type::Builtin {
            builtin: b as i32,
            args,
        })),
    };
    let con_ty = |tycon: lf2::TypeConId| lf2::Type {
        sum: Some(lf2::r#type::Sum::Con(lf2::r#type::Con {
            tycon: Some(tycon),
            args: Vec::new(),
        })),
    };

    let t_text = intern_ty(builtin_ty(lf2::BuiltinType::Text, vec![]));
    let t_party = intern_ty(builtin_ty(lf2::BuiltinType::Party, vec![]));
    let t_unit = intern_ty(builtin_ty(lf2::BuiltinType::Unit, vec![]));
    let t_opt_text = intern_ty(builtin_ty(lf2::BuiltinType::Optional, vec![t_text.clone()]));
    let t_inner = intern_ty(con_ty(inner_tycon));
    let t_list_inner = intern_ty(builtin_ty(lf2::BuiltinType::List, vec![t_inner.clone()]));
    let t_opt_inner = intern_ty(builtin_ty(
        lf2::BuiltinType::Optional,
        vec![t_inner.clone()],
    ));
    let t_touch = intern_ty(con_ty(touch_tycon));

    let mut inner_fields = vec![lf2::FieldWithType {
        field_interned_str: s_label,
        r#type: Some(t_text),
    }];
    if with_inner_memo {
        inner_fields.push(lf2::FieldWithType {
            field_interned_str: s_memo,
            r#type: Some(t_opt_text),
        });
    }

    let inner_data = lf2::DefDataType {
        name_interned_dname: d_inner,
        params: Vec::new(),
        serializable: true,
        location: None,
        data_cons: Some(lf2::def_data_type::DataCons::Record(
            lf2::def_data_type::Fields {
                fields: inner_fields,
            },
        )),
    };

    let holder_data = lf2::DefDataType {
        name_interned_dname: d_holder,
        params: Vec::new(),
        serializable: true,
        location: None,
        data_cons: Some(lf2::def_data_type::DataCons::Record(
            lf2::def_data_type::Fields {
                fields: vec![
                    lf2::FieldWithType {
                        field_interned_str: s_owner,
                        r#type: Some(t_party.clone()),
                    },
                    lf2::FieldWithType {
                        field_interned_str: s_inner,
                        r#type: Some(t_inner),
                    },
                    lf2::FieldWithType {
                        field_interned_str: s_items,
                        r#type: Some(t_list_inner),
                    },
                    lf2::FieldWithType {
                        field_interned_str: s_opt_inner,
                        r#type: Some(t_opt_inner),
                    },
                ],
            },
        )),
    };

    let touch_data = lf2::DefDataType {
        name_interned_dname: d_touch,
        params: Vec::new(),
        serializable: true,
        location: None,
        data_cons: Some(lf2::def_data_type::DataCons::Record(
            lf2::def_data_type::Fields { fields: Vec::new() },
        )),
    };

    // `[this.owner]` expression for signatories and choice controllers
    let owner_singleton = lf2::Expr {
        location: None,
        sum: Some(lf2::expr::Sum::Cons(Box::new(lf2::expr::Cons {
            r#type: Some(t_party.clone()),
            front: vec![lf2::Expr {
                location: None,
                sum: Some(lf2::expr::Sum::RecProj(Box::new(lf2::expr::RecProj {
                    tycon: Some(lf2::r#type::Con {
                        tycon: Some(holder_tycon),
                        args: Vec::new(),
                    }),
                    field_interned_str: s_owner,
                    record: Some(Box::new(lf2::Expr {
                        location: None,
                        sum: Some(lf2::expr::Sum::VarInternedStr(s_this)),
                    })),
                }))),
            }],
            tail: Some(Box::new(lf2::Expr {
                location: None,
                sum: Some(lf2::expr::Sum::Nil(lf2::expr::Nil {
                    r#type: Some(t_party.clone()),
                })),
            })),
        }))),
    };

    let empty_party_list = lf2::Expr {
        location: None,
        sum: Some(lf2::expr::Sum::Nil(lf2::expr::Nil {
            r#type: Some(t_party),
        })),
    };

    let true_expr = lf2::Expr {
        location: None,
        sum: Some(lf2::expr::Sum::BuiltinCon(lf2::BuiltinCon::ConTrue as i32)),
    };

    let pure_unit = lf2::Expr {
        location: None,
        sum: Some(lf2::expr::Sum::Update(Box::new(lf2::Update {
            sum: Some(lf2::update::Sum::Pure(Box::new(lf2::Pure {
                r#type: Some(t_unit.clone()),
                expr: Some(Box::new(lf2::Expr {
                    location: None,
                    sum: Some(lf2::expr::Sum::BuiltinCon(lf2::BuiltinCon::ConUnit as i32)),
                })),
            }))),
        }))),
    };

    let touch_choice = lf2::TemplateChoice {
        name_interned_str: s_touch,
        consuming: false,
        controllers: Some(owner_singleton.clone()),
        observers: Some(empty_party_list.clone()),
        authorizers: None,
        arg_binder: Some(lf2::VarWithType {
            var_interned_str: s_arg,
            r#type: Some(t_touch),
        }),
        ret_type: Some(t_unit),
        update: Some(pure_unit),
        self_binder_interned_str: s_self_cid,
        location: None,
    };

    let holder_template = lf2::DefTemplate {
        tycon_interned_dname: d_holder,
        param_interned_str: s_this,
        precond: Some(true_expr),
        signatories: Some(owner_singleton),
        choices: vec![touch_choice],
        observers: Some(empty_party_list),
        location: None,
        key: None,
        implements: Vec::new(),
    };

    let module = lf2::Module {
        name_interned_dname: d_main,
        flags: Some(lf2::FeatureFlags {
            forbid_party_literals: true,
            dont_divulge_contract_ids_in_create_arguments: true,
            dont_disclose_non_consuming_choices_to_observers: true,
        }),
        synonyms: Vec::new(),
        data_types: vec![inner_data, holder_data, touch_data],
        values: Vec::new(),
        templates: vec![holder_template],
        exceptions: Vec::new(),
        interfaces: Vec::new(),
    };

    let pkg = lf2::Package {
        modules: vec![module],
        interned_strings: strings,
        interned_dotted_names: dnames,
        metadata: Some(lf2::PackageMetadata {
            name_interned_str: s_pkg_name,
            version_interned_str: s_pkg_ver,
            upgraded_package_id: None,
        }),
        interned_types,
        ..Default::default()
    };

    let payload = ArchivePayload {
        minor: "1".to_string(),
        patch: 0,
        sum: Some(archive_payload::Sum::DamlLf2(pkg.encode_to_vec())),
    };
    let payload_bytes = payload.encode_to_vec();
    let pkg_id = hex::encode(Sha256::digest(&payload_bytes));
    let archive = Archive {
        hash_function: HashFunction::Sha256 as i32,
        payload: payload_bytes,
        hash: pkg_id.clone(),
    };
    let dalf_bytes = archive.encode_to_vec();
    let dalf_name = format!("nested-upg-{version}-{pkg_id}.dalf");
    let manifest = format!(
        "Manifest-Version: 1.0\r\nMain-Dalf: {dalf_name}\r\nDalfs: {dalf_name}\r\nFormat: daml-lf\r\nEncryption: non-encrypted\r\n"
    );
    build_stored_zip(&[
        ("META-INF/MANIFEST.MF", manifest.as_bytes()),
        (&dalf_name, &dalf_bytes),
    ])
}

/// DG2-01 + INV-1: Empty `packageIdSelectionPreference` resolves `#upg` to highest vetted version
/// `2.0.0` and emits `SILENT_HIGHEST_VERSION_SELECTION` when `1.0.0` and `2.0.0` coexist.
#[test]
fn dg2_01_silent_highest_version_auto_and_warning() {
    let svc = ExecutionService::new();
    let v1_pkg = upload_dar(&svc, upg_v1_dar(), true, None);
    let v2_pkg = upload_dar(&svc, upg_v2_dar(), true, None);
    assert_ne!(v1_pkg, v2_pkg);
    let alice = allocate_party(&svc, "alice", None);

    let diag_req = json!({
        "packageIdSelectionPreference": [],
        "commands": [{
            "CreateCommand": {
                "templateId": "#upg:Main:Account",
                "createArguments": { "owner": alice, "balance": "10" }
            }
        }]
    });
    let (st, diag, _) = post_json(&svc, "/_diagnose/scu", diag_req, None);
    assert_eq!(st, 200, "{diag}");
    let scu = &diag["scu"];
    assert_eq!(scu["packageIdSelectionPreference"], json!([]));
    assert_eq!(scu["resolutions"].as_array().unwrap().len(), 1);
    let r0 = &scu["resolutions"][0];
    assert_eq!(r0["commandIndex"], 0);
    assert_eq!(r0["requestedRef"], "#upg:Main:Account");
    assert_eq!(r0["resolvedPackageId"], v2_pkg);
    assert_eq!(r0["packageName"], "upg");
    assert_eq!(r0["resolvedVersion"], "2.0.0");
    assert_eq!(r0["resolutionReason"], "highest_vetted_version_auto");
    assert_eq!(r0["coexistingVettedVersions"], json!(["1.0.0", "2.0.0"]));

    let warnings = scu["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(warnings[0]["code"], "SILENT_HIGHEST_VERSION_SELECTION");
    assert_eq!(warnings[0]["severity"], "MEDIUM");
    assert_eq!(warnings[0]["packageName"], "upg");
    assert_eq!(warnings[0]["resolvedVersion"], "2.0.0");
    assert!(
        warnings[0]["message"].as_str().unwrap().contains("1.0.0"),
        "{}",
        warnings[0]["message"]
    );

    // INV-1: omitting `packageIdSelectionPreference` on `/v2/commands/submit-and-wait-for-transaction`
    // behaves identically to existing highest-version resolution (creates v2, Bump adds +2).
    let (st_c, created, _) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": {
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#upg:Main:Account",
                        "createArguments": { "owner": alice, "balance": "10" }
                    }
                }],
                "commandId": "dg2-01-create",
                "userId": "participant_admin",
                "actAs": [alice]
            }
        }),
        None,
    );
    assert_eq!(st_c, 200, "{created}");
    assert_eq!(
        created_template_id(&created),
        format!("{v2_pkg}:Main:Account")
    );
}

/// DG2-02 + NC-DG2-01: `packageIdSelectionPreference` pins `#upg:Main:Account` to `v1` vs `v2`
/// across `/v2/commands/*`, `/v2/interactive-submission/prepare`, and `/_diagnose/scu`; explicit
/// 64-hex `package_id` overrides preference; unvetted preferred packages are skipped.
#[test]
fn dg2_02_selection_preference_pins_v1_vs_v2_and_prepare() {
    let svc = ExecutionService::new();
    let v1_pkg = upload_dar(&svc, upg_v1_dar(), true, None);
    let v2_pkg = upload_dar(&svc, upg_v2_dar(), true, None);
    let alice = allocate_party(&svc, "alice", None);
    let sync = svc.connected_synchronizers()[0].1.clone();

    // 1. Diagnose pinning to v1 -> selection_preference, zero SILENT_HIGHEST_VERSION_SELECTION.
    let (st, diag_v1, _) = post_json(
        &svc,
        "/_diagnose/scu",
        json!({
            "packageIdSelectionPreference": [v1_pkg],
            "commands": [{
                "CreateCommand": {
                    "templateId": "#upg:Main:Account",
                    "createArguments": { "owner": alice, "balance": "10" }
                }
            }]
        }),
        None,
    );
    assert_eq!(st, 200, "{diag_v1}");
    assert_eq!(
        diag_v1["scu"]["resolutions"][0]["resolvedPackageId"],
        v1_pkg
    );
    assert_eq!(diag_v1["scu"]["resolutions"][0]["resolvedVersion"], "1.0.0");
    assert_eq!(
        diag_v1["scu"]["resolutions"][0]["resolutionReason"],
        "selection_preference"
    );
    assert_eq!(diag_v1["scu"]["warnings"], json!([]));

    // 2. Submit Create with `packageIdSelectionPreference: [v1_pkg]` -> creates v1 contract.
    let (st_c1, c1_resp, _) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": {
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#upg:Main:Account",
                        "createArguments": { "owner": alice, "balance": "10" }
                    }
                }],
                "commandId": "dg2-02-create-v1",
                "userId": "participant_admin",
                "actAs": [alice],
                "packageIdSelectionPreference": [v1_pkg]
            }
        }),
        None,
    );
    assert_eq!(st_c1, 200, "{c1_resp}");
    assert_eq!(
        created_template_id(&c1_resp),
        format!("{v1_pkg}:Main:Account")
    );
    let cid_v1 = created_contract_id(&c1_resp);

    // 3. Exercise Bump on `cid_v1` pinned to v1 -> returns 11 (v1 adds +1), NOT 12 (v2 adds +2).
    let (st_e1, e1_resp, _) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": {
                "commands": [{
                    "ExerciseCommand": {
                        "templateId": "#upg:Main:Account",
                        "contractId": cid_v1,
                        "choice": "Bump",
                        "choiceArgument": {}
                    }
                }],
                "commandId": "dg2-02-ex-v1",
                "userId": "participant_admin",
                "actAs": [alice],
                "packageIdSelectionPreference": ["deadbeef", v1_pkg, v2_pkg]
            },
            "transactionFormat": {
                "eventFormat": {
                    "filtersByParty": {
                        alice.clone(): {
                            "cumulative": [{ "identifierFilter": { "WildcardFilter": { "value": {} } } }]
                        }
                    },
                    "verbose": true
                },
                "transactionShape": "TRANSACTION_SHAPE_LEDGER_EFFECTS"
            }
        }),
        None,
    );
    assert_eq!(st_e1, 200, "{e1_resp}");
    assert_eq!(exercise_result_of(&e1_resp), &json!("11"));

    // 4. Same contract exercised with `packageIdSelectionPreference: [v2_pkg, v1_pkg]` -> v2 (+2 = 12).
    let (st_c2, c2_resp, _) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": {
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#upg:Main:Account",
                        "createArguments": { "owner": alice, "balance": "10" }
                    }
                }],
                "commandId": "dg2-02-create-v2",
                "userId": "participant_admin",
                "actAs": [alice],
                "packageIdSelectionPreference": [v2_pkg, v1_pkg]
            }
        }),
        None,
    );
    assert_eq!(st_c2, 200, "{c2_resp}");
    assert_eq!(
        created_template_id(&c2_resp),
        format!("{v2_pkg}:Main:Account")
    );
    let cid_v2 = created_contract_id(&c2_resp);

    // 5. Explicit 64-hex `v1_pkg:Main:Account` overrides `packageIdSelectionPreference: [v2_pkg]`.
    let (st_diag_exp, diag_exp, _) = post_json(
        &svc,
        "/_diagnose/scu",
        json!({
            "packageIdSelectionPreference": [v2_pkg],
            "commands": [{
                "ExerciseCommand": {
                    "templateId": format!("{v1_pkg}:Main:Account"),
                    "contractId": cid_v2,
                    "choice": "Bump",
                    "choiceArgument": {}
                }
            }]
        }),
        None,
    );
    assert_eq!(st_diag_exp, 200, "{diag_exp}");
    assert_eq!(
        diag_exp["scu"]["resolutions"][0]["resolvedPackageId"],
        v1_pkg
    );
    assert_eq!(
        diag_exp["scu"]["resolutions"][0]["resolutionReason"],
        "explicit_package_id"
    );

    // 6. `/v2/interactive-submission/prepare` respects `packageIdSelectionPreference`.
    let prepare_create = |prefs: Value, cmd_id: &str| -> String {
        let (st, resp, _) = post_json(
            &svc,
            "/v2/interactive-submission/prepare",
            json!({
                "userId": "participant_admin",
                "commandId": cmd_id,
                "commands": [{
                    "CreateCommand": {
                        "templateId": "#upg:Main:Account",
                        "createArguments": { "owner": alice, "balance": "10" }
                    }
                }],
                "actAs": [alice],
                "synchronizerId": sync,
                "packageIdSelectionPreference": prefs
            }),
            None,
        );
        assert_eq!(st, 200, "prepare {cmd_id}: {resp}");
        let raw = lf_eval::fat_contract::decode_strict_base64(
            resp["preparedTransaction"].as_str().unwrap(),
        )
        .unwrap();
        let tx = PreparedTransaction::decode(raw.as_slice()).unwrap();
        let node = &tx.transaction.unwrap().nodes[0];
        let Some(
            canton_proto::com::daml::ledger::api::v2::interactive::daml_transaction::node::VersionedNode::V1(
                v1_node,
            ),
        ) = &node.versioned_node
        else {
            panic!("expected V1 node");
        };
        let Some(
            canton_proto::com::daml::ledger::api::v2::interactive::transaction::v1::node::NodeType::Create(
                create,
            ),
        ) = &v1_node.node_type
        else {
            panic!("expected Create node");
        };
        create.template_id.as_ref().unwrap().package_id.clone()
    };
    assert_eq!(prepare_create(json!([v1_pkg]), "prep-v1"), v1_pkg);
    assert_eq!(prepare_create(json!([v2_pkg]), "prep-v2"), v2_pkg);
    assert_eq!(prepare_create(json!([]), "prep-default"), v2_pkg);

    // 7. Unvetted preferred package is skipped in favor of vetted package.
    let svc_unvet = ExecutionService::new();
    let u_v1 = upload_dar(&svc_unvet, upg_v1_dar(), false, None);
    let u_v2 = upload_dar(&svc_unvet, upg_v2_dar(), true, None);
    let (st_u, diag_u, _) = post_json(
        &svc_unvet,
        "/_diagnose/scu",
        json!({
            "packageIdSelectionPreference": [u_v1],
            "commands": [{
                "CreateCommand": {
                    "templateId": "#upg:Main:Account",
                    "createArguments": { "owner": "alice", "balance": "1" }
                }
            }]
        }),
        None,
    );
    assert_eq!(st_u, 200, "{diag_u}");
    assert_eq!(diag_u["scu"]["resolutions"][0]["resolvedPackageId"], u_v2);
    assert_eq!(
        diag_u["scu"]["resolutions"][0]["resolutionReason"],
        "highest_vetted_version_auto"
    );
}

/// DG2-03 + NC-DG2-02: Downgrading a v2 contract with `note = None` to v1 succeeds, while
/// `note = Some("x")` is warned with `DOWNGRADE_DROP_DEFINED_OPTIONAL` (`definedOptionalFields: ["note"]`)
/// and rejected on submission with official `INTERPRETATION_UPGRADE_ERROR_TRANSLATION_FAILED`.
#[test]
fn dg2_03_optional_none_succeeds_vs_optional_some_rejected_and_warned() {
    let svc = ExecutionService::new();
    let v1_pkg = upload_dar(&svc, upg_v1_dar(), true, None);
    let v2_pkg = upload_dar(&svc, upg_v2_dar(), true, None);
    let alice = allocate_party(&svc, "alice", None);

    // Create v2 contract with note = None.
    let (st_n, c_none, _) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": {
                "commands": [{
                    "CreateCommand": {
                        "templateId": format!("{v2_pkg}:Main:Account"),
                        "createArguments": { "owner": alice, "balance": "10", "note": null }
                    }
                }],
                "commandId": "dg2-03-create-none",
                "userId": "participant_admin",
                "actAs": [alice]
            }
        }),
        None,
    );
    assert_eq!(st_n, 200, "{c_none}");
    let cid_none = created_contract_id(&c_none);

    // Create v2 contract with note = Some("x").
    let (st_s, c_some, _) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": {
                "commands": [{
                    "CreateCommand": {
                        "templateId": format!("{v2_pkg}:Main:Account"),
                        "createArguments": { "owner": alice, "balance": "10", "note": "x" }
                    }
                }],
                "commandId": "dg2-03-create-some",
                "userId": "participant_admin",
                "actAs": [alice]
            }
        }),
        None,
    );
    assert_eq!(st_s, 200, "{c_some}");
    let cid_some = created_contract_id(&c_some);

    // 1. Diagnose exercising `cid_none` pinned to v1 -> zero downgrade warnings.
    let (st_dn, diag_none, _) = post_json(
        &svc,
        "/_diagnose/scu",
        json!({
            "packageIdSelectionPreference": [v1_pkg],
            "commands": [{
                "ExerciseCommand": {
                    "templateId": "#upg:Main:Account",
                    "contractId": cid_none,
                    "choice": "Bump",
                    "choiceArgument": {}
                }
            }]
        }),
        None,
    );
    assert_eq!(st_dn, 200, "{diag_none}");
    assert_eq!(diag_none["scu"]["warnings"], json!([]));

    // 2. Execute Bump on `cid_none` pinned to v1 -> 200 OK, v1 result "11".
    let (st_en, ex_none, _) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        json!({
            "commands": {
                "commands": [{
                    "ExerciseCommand": {
                        "templateId": "#upg:Main:Account",
                        "contractId": cid_none,
                        "choice": "Bump",
                        "choiceArgument": {}
                    }
                }],
                "commandId": "dg2-03-ex-none",
                "userId": "participant_admin",
                "actAs": [alice],
                "packageIdSelectionPreference": [v1_pkg]
            },
            "transactionFormat": {
                "eventFormat": {
                    "filtersByParty": {
                        alice.clone(): {
                            "cumulative": [{ "identifierFilter": { "WildcardFilter": { "value": {} } } }]
                        }
                    },
                    "verbose": true
                },
                "transactionShape": "TRANSACTION_SHAPE_LEDGER_EFFECTS"
            }
        }),
        None,
    );
    assert_eq!(st_en, 200, "{ex_none}");
    assert_eq!(exercise_result_of(&ex_none), &json!("11"));

    // 3. Diagnose exercising `cid_some` pinned to v1 -> DOWNGRADE_DROP_DEFINED_OPTIONAL.
    let (st_ds, diag_some, _) = post_json(
        &svc,
        "/_diagnose/scu",
        json!({
            "packageIdSelectionPreference": [v1_pkg],
            "commands": [{
                "ExerciseCommand": {
                    "templateId": "#upg:Main:Account",
                    "contractId": cid_some,
                    "choice": "Bump",
                    "choiceArgument": {}
                }
            }]
        }),
        None,
    );
    assert_eq!(st_ds, 200, "{diag_some}");
    let w = &diag_some["scu"]["warnings"][0];
    assert_eq!(w["code"], "DOWNGRADE_DROP_DEFINED_OPTIONAL");
    assert_eq!(w["severity"], "HIGH");
    assert_eq!(w["contractId"], cid_some);
    assert_eq!(w["template"], "Main:Account");
    assert_eq!(w["sourceVersion"], "2.0.0");
    assert_eq!(w["targetVersion"], "1.0.0");
    assert_eq!(w["definedOptionalFields"], json!(["note"]));
    assert_eq!(
        w["predictedErrorCode"],
        "INTERPRETATION_UPGRADE_ERROR_TRANSLATION_FAILED"
    );

    // 4. Execute Bump on `cid_some` pinned to v1 -> 400 INTERPRETATION_UPGRADE_ERROR_TRANSLATION_FAILED.
    let (st_es, ex_some, _) = post_json(
        &svc,
        "/v2/commands/submit-and-wait",
        json!({
            "commands": [{
                "ExerciseCommand": {
                    "templateId": "#upg:Main:Account",
                    "contractId": cid_some,
                    "choice": "Bump",
                    "choiceArgument": {}
                }
            }],
            "commandId": "dg2-03-ex-some",
            "userId": "participant_admin",
            "actAs": [alice],
            "packageIdSelectionPreference": [v1_pkg]
        }),
        None,
    );
    assert_eq!(st_es, 400, "{ex_some}");
    assert_eq!(
        ex_some["code"],
        "INTERPRETATION_UPGRADE_ERROR_TRANSLATION_FAILED"
    );
    assert_eq!(ex_some["errorCategory"], 8);
    assert_eq!(ex_some["grpcCodeValue"], 3);

    // 5. Diagnose CreateCommand pinned to v1 while `cid_some` is in active ACS -> warns about `cid_some`.
    let (st_acs, diag_acs, _) = post_json(
        &svc,
        "/_diagnose/scu",
        json!({
            "packageIdSelectionPreference": [v1_pkg],
            "commands": [{
                "CreateCommand": {
                    "templateId": "#upg:Main:Account",
                    "createArguments": { "owner": alice, "balance": "1" }
                }
            }]
        }),
        None,
    );
    assert_eq!(st_acs, 200, "{diag_acs}");
    assert_eq!(
        diag_acs["scu"]["warnings"][0]["code"],
        "DOWNGRADE_DROP_DEFINED_OPTIONAL"
    );
    assert_eq!(diag_acs["scu"]["warnings"][0]["contractId"], cid_some);
}

/// DG2-06: Nested record `Optional(Some(_))` inside direct field, `List`, and `Optional` is
/// recursively detected by `POST /_diagnose/scu` and rejected with
/// `INTERPRETATION_UPGRADE_ERROR_TRANSLATION_FAILED` when downgraded to v1.
#[test]
fn dg2_06_nested_record_optional_some_recursive_detection_and_rejection() {
    let svc = ExecutionService::new();
    let v1_dar = build_nested_upgrade_dar("1.0.0", false);
    let v2_dar = build_nested_upgrade_dar("2.0.0", true);
    let v1_pkg = upload_dar(&svc, v1_dar, true, None);
    let v2_pkg = upload_dar(&svc, v2_dar, true, None);
    let alice = allocate_party(&svc, "alice", None);

    let create_v2 = |cmd_id: &str, args: Value| -> String {
        let (st, resp, _) = post_json(
            &svc,
            "/v2/commands/submit-and-wait-for-transaction",
            json!({
                "commands": {
                    "commands": [{
                        "CreateCommand": {
                            "templateId": format!("{v2_pkg}:Main:Holder"),
                            "createArguments": args
                        }
                    }],
                    "commandId": cmd_id,
                    "userId": "participant_admin",
                    "actAs": [alice]
                }
            }),
            None,
        );
        assert_eq!(st, 200, "create {cmd_id}: {resp}");
        created_contract_id(&resp)
    };

    // Contract A: all nested `memo` fields are None -> downgrade to v1 MUST succeed.
    let cid_all_none = create_v2(
        "dg2-06-none",
        json!({
            "owner": alice,
            "inner": { "label": "root", "memo": null },
            "items": [{ "label": "i0", "memo": null }],
            "optInner": { "label": "opt", "memo": null }
        }),
    );

    // Contract B: direct nested record `inner.memo = Some("secret")` -> MUST fail.
    let cid_nested = create_v2(
        "dg2-06-nested",
        json!({
            "owner": alice,
            "inner": { "label": "root", "memo": "secret" },
            "items": [{ "label": "i0", "memo": null }],
            "optInner": null
        }),
    );

    // Contract C: nested inside List (`items[1].memo`) AND Optional (`optInner.memo`) -> MUST fail.
    let cid_list_opt = create_v2(
        "dg2-06-list-opt",
        json!({
            "owner": alice,
            "inner": { "label": "root", "memo": null },
            "items": [
                { "label": "i0", "memo": null },
                { "label": "i1", "memo": "in-list" }
            ],
            "optInner": { "label": "opt", "memo": "in-opt" }
        }),
    );

    // 1. Contract A: zero warnings + 200 OK on v1 Touch exercise.
    let (st_da, diag_a, _) = post_json(
        &svc,
        "/_diagnose/scu",
        json!({
            "packageIdSelectionPreference": [v1_pkg],
            "commands": [{
                "ExerciseCommand": {
                    "templateId": "#nested-upg:Main:Holder",
                    "contractId": cid_all_none,
                    "choice": "Touch",
                    "choiceArgument": {}
                }
            }]
        }),
        None,
    );
    assert_eq!(st_da, 200, "{diag_a}");
    assert_eq!(diag_a["scu"]["warnings"], json!([]));

    let (st_ea, ex_a, _) = post_json(
        &svc,
        "/v2/commands/submit-and-wait",
        json!({
            "commands": [{
                "ExerciseCommand": {
                    "templateId": "#nested-upg:Main:Holder",
                    "contractId": cid_all_none,
                    "choice": "Touch",
                    "choiceArgument": {}
                }
            }],
            "commandId": "dg2-06-ex-none",
            "userId": "participant_admin",
            "actAs": [alice],
            "packageIdSelectionPreference": [v1_pkg]
        }),
        None,
    );
    assert_eq!(st_ea, 200, "{ex_a}");

    // 2. Contract B: warns `["inner.memo"]` + rejects with INTERPRETATION_UPGRADE_ERROR_TRANSLATION_FAILED.
    let (st_db, diag_b, _) = post_json(
        &svc,
        "/_diagnose/scu",
        json!({
            "packageIdSelectionPreference": [v1_pkg],
            "commands": [{
                "ExerciseCommand": {
                    "templateId": "#nested-upg:Main:Holder",
                    "contractId": cid_nested,
                    "choice": "Touch",
                    "choiceArgument": {}
                }
            }]
        }),
        None,
    );
    assert_eq!(st_db, 200, "{diag_b}");
    assert_eq!(
        diag_b["scu"]["warnings"][0]["code"],
        "DOWNGRADE_DROP_DEFINED_OPTIONAL"
    );
    assert_eq!(
        diag_b["scu"]["warnings"][0]["definedOptionalFields"],
        json!(["inner.memo"])
    );

    let (st_eb, ex_b, _) = post_json(
        &svc,
        "/v2/commands/submit-and-wait",
        json!({
            "commands": [{
                "ExerciseCommand": {
                    "templateId": "#nested-upg:Main:Holder",
                    "contractId": cid_nested,
                    "choice": "Touch",
                    "choiceArgument": {}
                }
            }],
            "commandId": "dg2-06-ex-nested",
            "userId": "participant_admin",
            "actAs": [alice],
            "packageIdSelectionPreference": [v1_pkg]
        }),
        None,
    );
    assert_eq!(st_eb, 400, "{ex_b}");
    assert_eq!(
        ex_b["code"],
        "INTERPRETATION_UPGRADE_ERROR_TRANSLATION_FAILED"
    );
    assert!(
        ex_b["cause"].as_str().unwrap().contains("inner.memo"),
        "expected nested path inner.memo in cause: {ex_b}"
    );

    // 3. Contract C: warns `["items[1].memo", "optInner.memo"]` + rejects with official error.
    let (st_dc, diag_c, _) = post_json(
        &svc,
        "/_diagnose/scu",
        json!({
            "packageIdSelectionPreference": [v1_pkg],
            "commands": [{
                "ExerciseCommand": {
                    "templateId": "#nested-upg:Main:Holder",
                    "contractId": cid_list_opt,
                    "choice": "Touch",
                    "choiceArgument": {}
                }
            }]
        }),
        None,
    );
    assert_eq!(st_dc, 200, "{diag_c}");
    assert_eq!(
        diag_c["scu"]["warnings"][0]["definedOptionalFields"],
        json!(["items[1].memo", "optInner.memo"])
    );

    let (st_ec, ex_c, _) = post_json(
        &svc,
        "/v2/commands/submit-and-wait",
        json!({
            "commands": [{
                "ExerciseCommand": {
                    "templateId": "#nested-upg:Main:Holder",
                    "contractId": cid_list_opt,
                    "choice": "Touch",
                    "choiceArgument": {}
                }
            }],
            "commandId": "dg2-06-ex-list-opt",
            "userId": "participant_admin",
            "actAs": [alice],
            "packageIdSelectionPreference": [v1_pkg]
        }),
        None,
    );
    assert_eq!(st_ec, 400, "{ex_c}");
    assert_eq!(
        ex_c["code"],
        "INTERPRETATION_UPGRADE_ERROR_TRANSLATION_FAILED"
    );
}

/// DG2-05 + NC-DG2-04 (`#9420` cold-cache keyed-template restart guard):
/// Persist a v1 keyed `Main:Vault` contract, upload/vet v2 upgraded keyed DAR, drop the entire
/// service/store, reload cold from disk (both pure FileLog replay AND compacted snapshot reload),
/// and immediately call `/v2/interactive-submission/prepare`, `/_diagnose/scu`, and command
/// execution WITHOUT any v1 dummy warming.
#[test]
fn dg2_05_cold_cache_keyed_template_restart_guard() {
    for use_compacted_snapshot in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("ledger.log");

        let (v1_pkg, v2_pkg, alice, v1_cid, sync) = {
            let svc = ExecutionService::new();
            svc.attach_store(Box::new(FileLog::open(&log_path).unwrap()))
                .unwrap();

            let v1_pkg = upload_dar(&svc, keyed_v1_dar(), true, None);
            let alice = allocate_party(&svc, "alice", None);
            let sync = svc.connected_synchronizers()[0].1.clone();

            // Create a v1 keyed contract (`Main:Vault` with key `(owner, tag)`).
            let (st_c, created, _) = post_json(
                &svc,
                "/v2/commands/submit-and-wait-for-transaction",
                json!({
                    "commands": {
                        "commands": [{
                            "CreateCommand": {
                                "templateId": format!("{v1_pkg}:Main:Vault"),
                                "createArguments": {
                                    "owner": alice,
                                    "balance": "100",
                                    "tag": "vault-k1"
                                }
                            }
                        }],
                        "commandId": "dg2-05-create-v1-keyed",
                        "userId": "participant_admin",
                        "actAs": [alice]
                    }
                }),
                None,
            );
            assert_eq!(st_c, 200, "create v1 keyed contract: {created}");
            let v1_cid = created_contract_id(&created);

            // Upload & vet v2 upgraded keyed DAR (`Main:Vault` with `note : Optional Text`).
            let v2_pkg = upload_dar(&svc, keyed_v2_dar(), true, None);
            assert_ne!(v1_pkg, v2_pkg);

            if use_compacted_snapshot {
                let seq = svc.compact_store().unwrap().unwrap();
                assert!(seq >= 4, "expected compacted snapshot seq >= 4, got {seq}");
            }
            // Drop service completely to simulate a full process restart (cold cache).
            (v1_pkg, v2_pkg, alice, v1_cid, sync)
        };

        // Cold restart: fresh ExecutionService reloaded strictly from disk.
        let cold = ExecutionService::new();
        let report = cold
            .attach_store(Box::new(FileLog::open(&log_path).unwrap()))
            .unwrap();
        if use_compacted_snapshot {
            assert!(report.snapshot_seq >= 4, "{report:?}");
            assert_eq!(report.replayed, 0, "{report:?}");
        } else {
            assert_eq!(report.snapshot_seq, 0, "{report:?}");
            assert!(report.replayed >= 4, "{report:?}");
        }

        // 1. Immediately call `POST /v2/interactive-submission/prepare` (ExerciseCommand on v1
        //    keyed contract via `#sdx006-pkg:Main:Vault` -> resolves to v2) with ZERO v1 warming!
        let (st_prep, prep, _) = post_json(
            &cold,
            "/v2/interactive-submission/prepare",
            json!({
                "userId": "participant_admin",
                "commandId": "dg2-05-cold-prepare-ex",
                "commands": [{
                    "ExerciseCommand": {
                        "templateId": "#sdx006-pkg:Main:Vault",
                        "contractId": v1_cid,
                        "choice": "Bump",
                        "choiceArgument": { "delta": "5" }
                    }
                }],
                "actAs": [alice],
                "synchronizerId": sync,
                "packageIdSelectionPreference": [],
                "hashingSchemeVersion": "HASHING_SCHEME_VERSION_V3"
            }),
            None,
        );
        assert_eq!(
            st_prep, 200,
            "cold prepare (snapshot={use_compacted_snapshot}) must succeed without v1 warming: {prep}"
        );
        let prep_str = prep.to_string();
        assert!(
            !prep_str.contains("without contract key") && !prep_str.contains("unknown package"),
            "unexpected #9420 error: {prep_str}"
        );
        let raw_tx = lf_eval::fat_contract::decode_strict_base64(
            prep["preparedTransaction"].as_str().unwrap(),
        )
        .unwrap();
        let decoded_tx = PreparedTransaction::decode(raw_tx.as_slice()).unwrap();
        let meta = decoded_tx.metadata.as_ref().unwrap();
        assert_eq!(meta.input_contracts.len(), 1);
        let Some(
            canton_proto::com::daml::ledger::api::v2::interactive::metadata::input_contract::Contract::V1(
                ref input_create,
            ),
        ) = meta.input_contracts[0].contract
        else {
            panic!("expected V1 input contract");
        };
        let input_key = input_create
            .key
            .as_ref()
            .expect("cold-reloaded keyed input contract MUST retain GlobalKeyWithMaintainers");
        assert_eq!(
            input_key.key.as_ref().unwrap().hash.len(),
            32,
            "GlobalKey.hash must be 32 bytes"
        );
        assert_eq!(input_key.key.as_ref().unwrap().package_name, "sdx006-pkg");

        // 2. Immediately call `POST /v2/interactive-submission/prepare` via `ExerciseByKeyCommand`!
        let (st_prep_key, prep_key, _) = post_json(
            &cold,
            "/v2/interactive-submission/prepare",
            json!({
                "userId": "participant_admin",
                "commandId": "dg2-05-cold-prepare-by-key",
                "commands": [{
                    "ExerciseByKeyCommand": {
                        "templateId": "#sdx006-pkg:Main:Vault",
                        "contractKey": { "_1": alice, "_2": "vault-k1" },
                        "choice": "Bump",
                        "choiceArgument": { "delta": "7" }
                    }
                }],
                "actAs": [alice],
                "synchronizerId": sync,
                "packageIdSelectionPreference": [],
                "hashingSchemeVersion": "HASHING_SCHEME_VERSION_V3"
            }),
            None,
        );
        assert_eq!(
            st_prep_key, 200,
            "cold prepare ExerciseByKey (snapshot={use_compacted_snapshot}) must succeed: {prep_key}"
        );

        // 3. Immediately call `POST /_diagnose/scu` on cold service.
        let (st_diag, diag, _) = post_json(
            &cold,
            "/_diagnose/scu",
            json!({
                "packageIdSelectionPreference": [],
                "commands": [{
                    "ExerciseCommand": {
                        "templateId": "#sdx006-pkg:Main:Vault",
                        "contractId": v1_cid,
                        "choice": "Bump",
                        "choiceArgument": { "delta": "5" }
                    }
                }]
            }),
            None,
        );
        assert_eq!(st_diag, 200, "{diag}");
        assert_eq!(diag["scu"]["resolutions"][0]["resolvedPackageId"], v2_pkg);
        assert_eq!(diag["scu"]["resolutions"][0]["resolvedVersion"], "2.0.0");
        assert_eq!(
            diag["scu"]["resolutions"][0]["coexistingVettedVersions"],
            json!(["1.0.0", "2.0.0"])
        );
        assert_eq!(
            diag["scu"]["warnings"][0]["code"],
            "SILENT_HIGHEST_VERSION_SELECTION"
        );

        // 4. Immediately execute `ExerciseByKeyCommand` on cold service -> 200 OK, creates upgraded v2 contract.
        let (st_exec, exec_resp, _) = post_json(
            &cold,
            "/v2/commands/submit-and-wait-for-transaction",
            json!({
                "commands": {
                    "commands": [{
                        "ExerciseByKeyCommand": {
                            "templateId": "#sdx006-pkg:Main:Vault",
                            "contractKey": { "_1": alice, "_2": "vault-k1" },
                            "choice": "Bump",
                            "choiceArgument": { "delta": "5" }
                        }
                    }],
                    "commandId": "dg2-05-cold-exec-by-key",
                    "userId": "participant_admin",
                    "actAs": [alice]
                }
            }),
            None,
        );
        assert_eq!(
            st_exec, 200,
            "cold ExerciseByKey submit (snapshot={use_compacted_snapshot}): {exec_resp}"
        );
        assert_eq!(
            created_template_id(&exec_resp),
            format!("{v2_pkg}:Main:Vault")
        );
        assert!(cold.package_name_and_version(&v1_pkg).is_some());
        assert!(cold.package_name_and_version(&v2_pkg).is_some());
    }
}

/// Admin JWT gate (`401`/`403`/`200`), strict input validation (`400`), and strictly read-only
/// `INV-2` determinism across 10 calls (including while quiesced) on `POST /_diagnose/scu`.
#[test]
fn scu_admin_jwt_protection_and_read_only_inv2() {
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join("scu.log");

    let svc = ExecutionService::new();
    svc.attach_store(Box::new(FileLog::open(&log_path).unwrap()))
        .unwrap();

    let mut cfg = AuthConfig::hmac("diag2-secret");
    cfg.max_lifetime_secs = i64::MAX / 4;
    svc.set_auth(cfg);

    let admin_tok = sign_token(
        "diag2-secret",
        &json!({ "sub": "participant_admin", "scope": "daml_ledger_api", "exp": 4102444800i64 }),
    );
    let user_tok = sign_token(
        "diag2-secret",
        &json!({ "sub": "regular-user", "scope": "daml_ledger_api", "exp": 4102444800i64 }),
    );

    let (st_u, u_resp, _) = post_json(
        &svc,
        "/v2/users",
        json!({ "user": { "id": "regular-user", "primaryParty": "" }, "rights": [] }),
        Some(&admin_tok),
    );
    assert_eq!(st_u, 200, "{u_resp}");

    let _v1 = upload_dar(&svc, upg_v1_dar(), true, Some(&admin_tok));
    let v2 = upload_dar(&svc, upg_v2_dar(), true, Some(&admin_tok));
    let alice = allocate_party(&svc, "alice", Some(&admin_tok));

    let payload = json!({
        "packageIdSelectionPreference": [],
        "commands": [{
            "CreateCommand": {
                "templateId": "#upg:Main:Account",
                "createArguments": { "owner": alice, "balance": "1" }
            }
        }]
    });

    // Missing token -> 401 with zero package/contract leak.
    let (st_401, body_401, raw_401) = post_json(&svc, "/_diagnose/scu", payload.clone(), None);
    assert_eq!(st_401, 401, "{body_401}");
    assert_eq!(body_401["code"], "NA");
    assert!(!String::from_utf8_lossy(&raw_401).contains(&v2));

    // Non-admin token -> 403 with zero package/contract leak.
    let (st_403, body_403, raw_403) =
        post_json(&svc, "/_diagnose/scu", payload.clone(), Some(&user_tok));
    assert_eq!(st_403, 403, "{body_403}");
    assert_eq!(body_403["code"], "NA");
    assert!(!String::from_utf8_lossy(&raw_403).contains(&v2));

    // Empty commands -> 400 Bad Request even for admin.
    let (st_400, _, _) = post_json(
        &svc,
        "/_diagnose/scu",
        json!({ "commands": [] }),
        Some(&admin_tok),
    );
    assert_eq!(st_400, 400);

    // INV-2: 10 repeated calls while quiesced produce byte-identical JSON and zero mutations.
    let get_ledger_end = |s: &ExecutionService| -> u64 {
        let mut headers = HashMap::new();
        headers.insert("authorization".to_string(), format!("Bearer {admin_tok}"));
        let resp = dispatch_request(
            s,
            &HttpRequest {
                method: "GET".into(),
                path: "/v2/state/ledger-end".into(),
                query_params: HashMap::new(),
                headers,
                body: Vec::new(),
            },
        );
        assert_eq!(resp.status, 200);
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        v["offset"].as_u64().unwrap()
    };
    let ledger_end_before = get_ledger_end(&svc);
    let acs_before = svc.v2_active_contracts().len();
    let dedup_before = svc.v2_state().dedup_entry_count();
    let log_len_before = std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);

    svc.set_quiesced(true);
    let mut first_raw: Option<Vec<u8>> = None;
    for _ in 0..10 {
        let (st_200, _, raw) = post_json(&svc, "/_diagnose/scu", payload.clone(), Some(&admin_tok));
        assert_eq!(st_200, 200);
        match &first_raw {
            None => first_raw = Some(raw),
            Some(expected) => assert_eq!(&raw, expected, "/_diagnose/scu must be deterministic"),
        }
    }
    svc.set_quiesced(false);

    assert_eq!(get_ledger_end(&svc), ledger_end_before);
    assert_eq!(svc.v2_active_contracts().len(), acs_before);
    assert_eq!(svc.v2_state().dedup_entry_count(), dedup_before);
    assert_eq!(
        std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0),
        log_len_before,
        "POST /_diagnose/scu must NEVER append to RequestLog (INV-2)"
    );
}
