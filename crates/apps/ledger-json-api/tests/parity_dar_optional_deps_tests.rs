//! Regression tests for Canton 3.7.2 parity on:
//! - omitted `Optional` choice parameters (template, `CreateAndExerciseCommand`, and interface choices)
//! - templates and choices inside bundled dependency DALFs (both `--dar`/`load_dar` and `POST /v2/packages`)
//! - `PayloadSchema::choice_arg` isolation between main-package surfaces and dependency packages.
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ledger_json_api::payload_schema::PayloadSchema;
use ledger_json_api::service::LfPackage;
use ledger_json_api::{dispatch_request, ExecutionService, HttpRequest};
use lf_archive::proto::daml_lf::{archive_payload, Archive, ArchivePayload, HashFunction};
use lf_archive::proto::daml_lf_2 as lf2;
use prost::Message as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn call(svc: &ExecutionService, method: &str, path: &str, body: Vec<u8>) -> (u16, Value) {
    let req = HttpRequest {
        method: method.into(),
        path: path.into(),
        query_params: HashMap::new(),
        headers: HashMap::new(),
        body,
    };
    let resp = dispatch_request(svc, &req);
    let json = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
    (resp.status, json)
}

fn post_json(svc: &ExecutionService, path: &str, body: &Value) -> (u16, Value) {
    call(svc, "POST", path, serde_json::to_vec(body).unwrap())
}

fn alloc_party(svc: &ExecutionService, hint: &str) -> String {
    let (status, body) = post_json(
        svc,
        "/v2/parties",
        &json!({ "partyIdHint": hint, "identityProviderId": "" }),
    );
    assert_eq!(status, 200, "allocate {hint}: {body}");
    body["partyDetails"]["party"].as_str().unwrap().to_string()
}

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

        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn encode_dalf(name: &str, pkg: &lf2::Package) -> (String, String, Vec<u8>) {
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
    let dalf_name = format!("{name}-1.0.0-{pkg_id}.dalf");
    (pkg_id, dalf_name, archive.encode_to_vec())
}

fn wrap_single_dalf_dar(name: &str, pkg: &lf2::Package) -> (String, Vec<u8>) {
    let (pkg_id, dalf_name, dalf_bytes) = encode_dalf(name, pkg);
    let manifest = format!(
        "Manifest-Version: 1.0\r\nMain-Dalf: {dalf_name}\r\nDalfs: {dalf_name}\r\nFormat: daml-lf\r\nEncryption: non-encrypted\r\n"
    );
    let dar = build_stored_zip(&[
        ("META-INF/MANIFEST.MF", manifest.as_bytes()),
        (&dalf_name, &dalf_bytes),
    ]);
    (pkg_id, dar)
}

/// Builds a valid LF 2.1 package with:
/// - `template Min:Box { owner : Party }` with non-consuming choice `Pick { a : Int64, b : Optional Text } : Int64`
/// - `interface Min:BoxIface` (view `BoxView { owner : Party }`) with non-consuming choice
///   `IfacePick { a : Int64, b : Optional Text } : Int64`, implemented by `Box`.
fn build_optional_choice_dar() -> (String, Vec<u8>) {
    let mut strings: Vec<String> = Vec::new();
    let mut s = |val: &str| -> i32 {
        if let Some(pos) = strings.iter().position(|x| x == val) {
            return pos as i32;
        }
        let idx = strings.len() as i32;
        strings.push(val.to_string());
        idx
    };

    let mut dnames: Vec<lf2::InternedDottedName> = Vec::new();
    let mut dname = |parts: &[&str], s: &mut dyn FnMut(&str) -> i32| -> i32 {
        let segs = parts.iter().map(|p| s(p)).collect();
        let idx = dnames.len() as i32;
        dnames.push(lf2::InternedDottedName {
            segments_interned_str: segs,
        });
        idx
    };

    let s_pkg_name = s("min-opt");
    let s_pkg_ver = s("1.0.0");
    let s_this = s("this");
    let s_arg = s("arg");
    let s_self_cid = s("self");
    let s_owner = s("owner");
    let s_a = s("a");
    let s_b = s("b");
    let s_pick = s("Pick");
    let s_iface_pick = s("IfacePick");

    let d_min = dname(&["Min"], &mut s);
    let d_box = dname(&["Box"], &mut s);
    let d_pick = dname(&["Pick"], &mut s);
    let d_box_view = dname(&["BoxView"], &mut s);
    let d_box_iface = dname(&["BoxIface"], &mut s);
    let d_iface_pick = dname(&["IfacePick"], &mut s);

    let self_pkg = lf2::SelfOrImportedPackageId {
        sum: Some(lf2::self_or_imported_package_id::Sum::SelfPackageId(
            lf2::Unit {},
        )),
    };
    let min_mod_id = lf2::ModuleId {
        package_id: Some(self_pkg),
        module_name_interned_dname: d_min,
    };
    let tycon_of = |name_dname: i32| lf2::TypeConId {
        module: Some(min_mod_id),
        name_interned_dname: name_dname,
    };
    let box_tycon = tycon_of(d_box);
    let pick_tycon = tycon_of(d_pick);
    let box_view_tycon = tycon_of(d_box_view);
    let box_iface_tycon = tycon_of(d_box_iface);
    let iface_pick_tycon = tycon_of(d_iface_pick);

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

    let t_party = intern_ty(builtin_ty(lf2::BuiltinType::Party, vec![]));
    let t_int64 = intern_ty(builtin_ty(lf2::BuiltinType::Int64, vec![]));
    let t_text = intern_ty(builtin_ty(lf2::BuiltinType::Text, vec![]));
    let t_opt_text = intern_ty(builtin_ty(lf2::BuiltinType::Optional, vec![t_text]));
    let t_pick = intern_ty(con_ty(pick_tycon));
    let t_box_view = intern_ty(con_ty(box_view_tycon));
    let t_iface_pick = intern_ty(con_ty(iface_pick_tycon));

    let choice_arg_record = |name_dname: i32| lf2::DefDataType {
        name_interned_dname: name_dname,
        params: Vec::new(),
        serializable: true,
        location: None,
        data_cons: Some(lf2::def_data_type::DataCons::Record(
            lf2::def_data_type::Fields {
                fields: vec![
                    lf2::FieldWithType {
                        field_interned_str: s_a,
                        r#type: Some(t_int64.clone()),
                    },
                    lf2::FieldWithType {
                        field_interned_str: s_b,
                        r#type: Some(t_opt_text.clone()),
                    },
                ],
            },
        )),
    };

    let party_record_data = |name_dname: i32| lf2::DefDataType {
        name_interned_dname: name_dname,
        params: Vec::new(),
        serializable: true,
        location: None,
        data_cons: Some(lf2::def_data_type::DataCons::Record(
            lf2::def_data_type::Fields {
                fields: vec![lf2::FieldWithType {
                    field_interned_str: s_owner,
                    r#type: Some(t_party.clone()),
                }],
            },
        )),
    };

    let box_iface_data = lf2::DefDataType {
        name_interned_dname: d_box_iface,
        params: Vec::new(),
        serializable: false,
        location: None,
        data_cons: Some(lf2::def_data_type::DataCons::Interface(lf2::Unit {})),
    };

    let this_owner = lf2::Expr {
        location: None,
        sum: Some(lf2::expr::Sum::RecProj(Box::new(lf2::expr::RecProj {
            tycon: Some(lf2::r#type::Con {
                tycon: Some(box_tycon),
                args: Vec::new(),
            }),
            field_interned_str: s_owner,
            record: Some(Box::new(lf2::Expr {
                location: None,
                sum: Some(lf2::expr::Sum::VarInternedStr(s_this)),
            })),
        }))),
    };

    let owner_singleton = lf2::Expr {
        location: None,
        sum: Some(lf2::expr::Sum::Cons(Box::new(lf2::expr::Cons {
            r#type: Some(t_party.clone()),
            front: vec![this_owner.clone()],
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
            r#type: Some(t_party.clone()),
        })),
    };

    let pure_arg_a = |arg_tycon: lf2::TypeConId| lf2::Expr {
        location: None,
        sum: Some(lf2::expr::Sum::Update(Box::new(lf2::Update {
            sum: Some(lf2::update::Sum::Pure(Box::new(lf2::Pure {
                r#type: Some(t_int64.clone()),
                expr: Some(Box::new(lf2::Expr {
                    location: None,
                    sum: Some(lf2::expr::Sum::RecProj(Box::new(lf2::expr::RecProj {
                        tycon: Some(lf2::r#type::Con {
                            tycon: Some(arg_tycon),
                            args: Vec::new(),
                        }),
                        field_interned_str: s_a,
                        record: Some(Box::new(lf2::Expr {
                            location: None,
                            sum: Some(lf2::expr::Sum::VarInternedStr(s_arg)),
                        })),
                    }))),
                })),
            }))),
        }))),
    };

    let pick_choice = lf2::TemplateChoice {
        name_interned_str: s_pick,
        consuming: false,
        controllers: Some(owner_singleton.clone()),
        observers: Some(empty_party_list.clone()),
        authorizers: None,
        arg_binder: Some(lf2::VarWithType {
            var_interned_str: s_arg,
            r#type: Some(t_pick),
        }),
        ret_type: Some(t_int64.clone()),
        update: Some(pure_arg_a(pick_tycon)),
        self_binder_interned_str: s_self_cid,
        location: None,
    };

    let iface_controllers = lf2::Expr {
        location: None,
        sum: Some(lf2::expr::Sum::SignatoryInterface(Box::new(
            lf2::expr::SignatoryInterface {
                interface: Some(box_iface_tycon),
                expr: Some(Box::new(lf2::Expr {
                    location: None,
                    sum: Some(lf2::expr::Sum::VarInternedStr(s_this)),
                })),
            },
        ))),
    };

    let iface_pick_choice = lf2::TemplateChoice {
        name_interned_str: s_iface_pick,
        consuming: false,
        controllers: Some(iface_controllers),
        observers: Some(empty_party_list.clone()),
        authorizers: None,
        arg_binder: Some(lf2::VarWithType {
            var_interned_str: s_arg,
            r#type: Some(t_iface_pick),
        }),
        ret_type: Some(t_int64.clone()),
        update: Some(pure_arg_a(iface_pick_tycon)),
        self_binder_interned_str: s_self_cid,
        location: None,
    };

    let box_iface = lf2::DefInterface {
        tycon_interned_dname: d_box_iface,
        param_interned_str: s_this,
        view: Some(t_box_view),
        requires: Vec::new(),
        methods: Vec::new(),
        choices: vec![iface_pick_choice],
        location: None,
    };

    let box_view_expr = lf2::Expr {
        location: None,
        sum: Some(lf2::expr::Sum::RecCon(lf2::expr::RecCon {
            tycon: Some(lf2::r#type::Con {
                tycon: Some(box_view_tycon),
                args: Vec::new(),
            }),
            fields: vec![lf2::FieldWithExpr {
                field_interned_str: s_owner,
                expr: Some(this_owner),
            }],
        })),
    };

    let box_template = lf2::DefTemplate {
        tycon_interned_dname: d_box,
        param_interned_str: s_this,
        precond: Some(lf2::Expr {
            location: None,
            sum: Some(lf2::expr::Sum::BuiltinCon(lf2::BuiltinCon::ConTrue as i32)),
        }),
        signatories: Some(owner_singleton),
        choices: vec![pick_choice],
        observers: Some(empty_party_list),
        location: None,
        key: None,
        implements: vec![lf2::def_template::Implements {
            interface: Some(box_iface_tycon),
            body: Some(lf2::InterfaceInstanceBody {
                view: Some(box_view_expr),
                methods: Vec::new(),
            }),
            location: None,
        }],
    };

    let module = lf2::Module {
        name_interned_dname: d_min,
        flags: Some(lf2::FeatureFlags {
            forbid_party_literals: true,
            dont_divulge_contract_ids_in_create_arguments: true,
            dont_disclose_non_consuming_choices_to_observers: true,
        }),
        synonyms: Vec::new(),
        data_types: vec![
            party_record_data(d_box),
            choice_arg_record(d_pick),
            party_record_data(d_box_view),
            box_iface_data,
            choice_arg_record(d_iface_pick),
        ],
        values: Vec::new(),
        templates: vec![box_template],
        exceptions: Vec::new(),
        interfaces: vec![box_iface],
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

    wrap_single_dalf_dar("min-opt", &pkg)
}

fn ledger_effects_format(party: &str) -> serde_json::Value {
    json!({
        "eventFormat": {
            "filtersByParty": {
                (party): {
                    "cumulative": [{
                        "identifierFilter": {
                            "WildcardFilter": {
                                "value": { "includeCreatedEventBlob": false }
                            }
                        }
                    }]
                }
            },
            "verbose": true
        },
        "transactionShape": "TRANSACTION_SHAPE_LEDGER_EFFECTS"
    })
}

#[test]
fn optional_choice_param_allows_omitted_and_null_while_rejecting_missing_required() {
    let svc = ExecutionService::new();
    let (pkg_id, dar) = build_optional_choice_dar();
    let (up_st, up_body) = call(&svc, "POST", "/v2/packages", dar);
    assert_eq!(up_st, 200, "upload min-opt: {up_body}");

    let owner = alloc_party(&svc, "Owner");
    let template_id = format!("{pkg_id}:Min:Box");

    let (st, create_resp) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        &json!({
            "commands": {
                "commands": [{
                    "CreateCommand": {
                        "templateId": template_id,
                        "createArguments": { "owner": owner }
                    }
                }],
                "commandId": "create-box",
                "actAs": [owner],
                "userId": "participant_admin"
            }
        }),
    );
    assert_eq!(st, 200, "create Box: {create_resp}");
    let cid = create_resp["transaction"]["events"][0]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Omitted Optional parameter (`b` omitted)
    let (st, ex_omitted) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        &json!({
            "commands": {
                "commands": [{
                    "ExerciseCommand": {
                        "templateId": template_id,
                        "contractId": cid,
                        "choice": "Pick",
                        "choiceArgument": { "a": "1" }
                    }
                }],
                "commandId": "pick-omitted",
                "actAs": [owner],
                "userId": "participant_admin"
            },
            "transactionFormat": ledger_effects_format(&owner)
        }),
    );
    assert_eq!(st, 200, "Pick omitted optional: {ex_omitted}");
    assert_eq!(
        ex_omitted["transaction"]["events"][0]["ExercisedEvent"]["exerciseResult"],
        json!("1")
    );

    // 2. Explicit `null` Optional parameter
    let (st, ex_null) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        &json!({
            "commands": {
                "commands": [{
                    "ExerciseCommand": {
                        "templateId": template_id,
                        "contractId": cid,
                        "choice": "Pick",
                        "choiceArgument": { "a": "2", "b": null }
                    }
                }],
                "commandId": "pick-null",
                "actAs": [owner],
                "userId": "participant_admin"
            },
            "transactionFormat": ledger_effects_format(&owner)
        }),
    );
    assert_eq!(st, 200, "Pick null optional: {ex_null}");
    assert_eq!(
        ex_null["transaction"]["events"][0]["ExercisedEvent"]["exerciseResult"],
        json!("2")
    );

    // 3. Explicit Some value
    let (st, ex_some) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        &json!({
            "commands": {
                "commands": [{
                    "ExerciseCommand": {
                        "templateId": template_id,
                        "contractId": cid,
                        "choice": "Pick",
                        "choiceArgument": { "a": "3", "b": "x" }
                    }
                }],
                "commandId": "pick-some",
                "actAs": [owner],
                "userId": "participant_admin"
            },
            "transactionFormat": ledger_effects_format(&owner)
        }),
    );
    assert_eq!(st, 200, "Pick some optional: {ex_some}");
    assert_eq!(
        ex_some["transaction"]["events"][0]["ExercisedEvent"]["exerciseResult"],
        json!("3")
    );

    // 4. CreateAndExerciseCommand with omitted Optional choice parameter
    let (st, cae_resp) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        &json!({
            "commands": {
                "commands": [{
                    "CreateAndExerciseCommand": {
                        "templateId": template_id,
                        "createArguments": { "owner": owner },
                        "choice": "Pick",
                        "choiceArgument": { "a": "4" }
                    }
                }],
                "commandId": "cae-omitted",
                "actAs": [owner],
                "userId": "participant_admin"
            },
            "transactionFormat": ledger_effects_format(&owner)
        }),
    );
    assert_eq!(st, 200, "CreateAndExercise omitted optional: {cae_resp}");
    assert_eq!(
        cae_resp["transaction"]["events"][1]["ExercisedEvent"]["exerciseResult"],
        json!("4")
    );

    // 5. Negative control: missing required parameter `a` still rejected
    let (st, missing_req) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        &json!({
            "commands": {
                "commands": [{
                    "ExerciseCommand": {
                        "templateId": template_id,
                        "contractId": cid,
                        "choice": "Pick",
                        "choiceArgument": { "b": "x" }
                    }
                }],
                "commandId": "pick-missing-req",
                "actAs": [owner],
                "userId": "participant_admin"
            }
        }),
    );
    assert_eq!(st, 400, "missing required field: {missing_req}");
    assert_eq!(missing_req["code"], "COMMAND_PREPROCESSING_FAILED");
    assert_eq!(missing_req["cause"], "Missing non-optional fields: Set(a)");
}

#[test]
fn interface_choice_with_omitted_optional_param_succeeds() {
    let svc = ExecutionService::new();
    let (pkg_id, dar) = build_optional_choice_dar();
    let (up_st, _) = call(&svc, "POST", "/v2/packages", dar);
    assert_eq!(up_st, 200);

    let owner = alloc_party(&svc, "Owner");
    let template_id = format!("{pkg_id}:Min:Box");
    let iface_id = format!("{pkg_id}:Min:BoxIface");

    let (st, create_resp) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        &json!({
            "commands": {
                "commands": [{
                    "CreateCommand": {
                        "templateId": template_id,
                        "createArguments": { "owner": owner }
                    }
                }],
                "commandId": "create-box-iface",
                "actAs": [owner],
                "userId": "participant_admin"
            }
        }),
    );
    assert_eq!(st, 200, "create Box: {create_resp}");
    let cid = create_resp["transaction"]["events"][0]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();

    // Positive control: omitted Optional `b` on interface choice
    let (st, ex_resp) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        &json!({
            "commands": {
                "commands": [{
                    "ExerciseCommand": {
                        "templateId": iface_id,
                        "contractId": cid,
                        "choice": "IfacePick",
                        "choiceArgument": { "a": "7" }
                    }
                }],
                "commandId": "iface-pick-omitted",
                "actAs": [owner],
                "userId": "participant_admin"
            },
            "transactionFormat": ledger_effects_format(&owner)
        }),
    );
    assert_eq!(st, 200, "IfacePick omitted optional: {ex_resp}");
    assert_eq!(
        ex_resp["transaction"]["events"][0]["ExercisedEvent"]["exerciseResult"],
        json!("7")
    );

    // Negative control: missing required `a` on interface choice
    let (st, bad_resp) = post_json(
        &svc,
        "/v2/commands/submit-and-wait-for-transaction",
        &json!({
            "commands": {
                "commands": [{
                    "ExerciseCommand": {
                        "templateId": iface_id,
                        "contractId": cid,
                        "choice": "IfacePick",
                        "choiceArgument": {}
                    }
                }],
                "commandId": "iface-pick-missing",
                "actAs": [owner],
                "userId": "participant_admin"
            }
        }),
    );
    assert_eq!(st, 400, "IfacePick missing required: {bad_resp}");
    assert_eq!(bad_resp["code"], "COMMAND_PREPROCESSING_FAILED");
    assert_eq!(bad_resp["cause"], "Missing non-optional fields: Set(a)");
}

fn verify_bundled_dependency_template_operations(svc: &ExecutionService, dep_pkg_id: &str) {
    let bank = alloc_party(svc, "Bank");
    let owner = alloc_party(svc, "Owner");
    let auditor = alloc_party(svc, "Auditor");
    let dep_template = format!("{dep_pkg_id}:AssetHolding:AssetHolding");

    // 1. CreateCommand on template defined in bundled dependency DALF
    let (st, create_resp) = post_json(
        svc,
        "/v2/commands/submit-and-wait-for-transaction",
        &json!({
            "commands": {
                "commands": [{
                    "CreateCommand": {
                        "templateId": dep_template,
                        "createArguments": {
                            "bank": bank,
                            "owner": owner,
                            "auditor": auditor,
                            "assetSymbol": "USD",
                            "amount": "100.0"
                        }
                    }
                }],
                "commandId": "create-dep-holding",
                "actAs": [bank, owner],
                "userId": "participant_admin"
            }
        }),
    );
    assert_eq!(st, 200, "create dependency template: {create_resp}");
    let cid = create_resp["transaction"]["events"][0]["CreatedEvent"]["contractId"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. ExerciseCommand (`SplitTransfer`) on template defined in bundled dependency DALF
    let (st, ex_resp) = post_json(
        svc,
        "/v2/commands/submit-and-wait-for-transaction",
        &json!({
            "commands": {
                "commands": [{
                    "ExerciseCommand": {
                        "templateId": dep_template,
                        "contractId": cid,
                        "choice": "SplitTransfer",
                        "choiceArgument": {
                            "recipient": bank,
                            "transferAmount": "40.0"
                        }
                    }
                }],
                "commandId": "exercise-dep-holding",
                "actAs": [owner],
                "userId": "participant_admin"
            }
        }),
    );
    assert_eq!(st, 200, "exercise dependency template: {ex_resp}");

    // 3. Negative control: unknown field on bundled dependency template rejected as Unexpected fields
    let (st, bad_field) = post_json(
        svc,
        "/v2/commands/submit-and-wait-for-transaction",
        &json!({
            "commands": {
                "commands": [{
                    "CreateCommand": {
                        "templateId": dep_template,
                        "createArguments": {
                            "bank": bank,
                            "owner": owner,
                            "auditor": auditor,
                            "assetSymbol": "USD",
                            "amount": "10.0",
                            "bogus": "nope"
                        }
                    }
                }],
                "commandId": "create-dep-unexpected",
                "actAs": [bank, owner],
                "userId": "participant_admin"
            }
        }),
    );
    assert_eq!(st, 400, "unexpected field on dep template: {bad_field}");
    assert_eq!(bad_field["code"], "INVALID_ARGUMENT");
    assert!(
        bad_field["cause"]
            .as_str()
            .unwrap()
            .contains("Unexpected fields: bogus"),
        "expected Unexpected fields error, got: {bad_field}"
    );
}

#[test]
fn bundled_dependency_dalf_templates_work_via_upload_and_reject_non_templates() {
    let root = repo_root();
    let tx_dar_path = root.join("tests/oracle/tx-corpus/tx-corpus.dar");
    let sample_dar =
        lf_archive::parse_dar_file(root.join("contracts/target/sample-contract.dar")).unwrap();

    // Upload only `tx-corpus.dar` (which bundles `sample-contract` as a dependency DALF)
    let svc = ExecutionService::new();
    let (up_st, up_body) = call(
        &svc,
        "POST",
        "/v2/packages",
        std::fs::read(tx_dar_path).unwrap(),
    );
    assert_eq!(up_st, 200, "upload tx-corpus: {up_body}");
    verify_bundled_dependency_template_operations(&svc, &sample_dar.main_package_id);

    // Non-template record in a bundled dependency DALF (`xdar-iface:XDar.Asset:AssetView`) must fail as TemplateNotFound
    let consumer_dar_path = root.join("tests/oracle/cross-dar/xdar-consumer-1.0.0.dar");
    let iface_dar =
        lf_archive::parse_dar_file(root.join("tests/oracle/cross-dar/xdar-iface-1.0.0.dar"))
            .unwrap();
    let svc2 = ExecutionService::new();
    let (up2, up2_body) = call(
        &svc2,
        "POST",
        "/v2/packages",
        std::fs::read(consumer_dar_path).unwrap(),
    );
    assert_eq!(up2, 200, "upload xdar-consumer: {up2_body}");
    let owner = alloc_party(&svc2, "Owner");
    let (st, non_tmpl) = post_json(
        &svc2,
        "/v2/commands/submit-and-wait-for-transaction",
        &json!({
            "commands": {
                "commands": [{
                    "CreateCommand": {
                        "templateId": format!("{}:XDar.Asset:AssetView", iface_dar.main_package_id),
                        "createArguments": { "owner": owner, "label": "x" }
                    }
                }],
                "commandId": "create-non-template-record",
                "actAs": [owner],
                "userId": "participant_admin"
            }
        }),
    );
    assert_eq!(st, 404, "non-template record in dep DALF: {non_tmpl}");
    assert_eq!(non_tmpl["code"], "TEMPLATES_OR_INTERFACES_NOT_FOUND");
}

#[test]
fn load_dar_boot_path_exposes_bundled_dependency_dalf_templates() {
    let root = repo_root();
    let tx_dar_path = root.join("tests/oracle/tx-corpus/tx-corpus.dar");
    let sample_dar =
        lf_archive::parse_dar_file(root.join("contracts/target/sample-contract.dar")).unwrap();

    let svc = ExecutionService::new();
    svc.load_dar(&tx_dar_path)
        .expect("boot load_dar of tx-corpus.dar");
    verify_bundled_dependency_template_operations(&svc, &sample_dar.main_package_id);
}

#[test]
fn payload_schema_choice_arg_does_not_collide_with_main_surface() {
    let build_single = |pkg_name: &str, field_name: &str, field_ty: lf2::BuiltinType| {
        let mut strings = Vec::new();
        let mut s = |val: &str| -> i32 {
            if let Some(pos) = strings.iter().position(|x| x == val) {
                return pos as i32;
            }
            let idx = strings.len() as i32;
            strings.push(val.to_string());
            idx
        };
        let s_pkg = s(pkg_name);
        let s_ver = s("1.0.0");
        let s_mod = s("Main");
        let s_dup = s("Dup");
        let s_act = s("Act");
        let s_owner = s("owner");
        let s_field = s(field_name);
        let s_this = s("this");
        let s_arg = s("arg");
        let s_self = s("self");

        let dnames = vec![
            lf2::InternedDottedName {
                segments_interned_str: vec![s_mod],
            },
            lf2::InternedDottedName {
                segments_interned_str: vec![s_dup],
            },
            lf2::InternedDottedName {
                segments_interned_str: vec![s_act],
            },
        ];

        let self_pkg = lf2::SelfOrImportedPackageId {
            sum: Some(lf2::self_or_imported_package_id::Sum::SelfPackageId(
                lf2::Unit {},
            )),
        };
        let mod_id = lf2::ModuleId {
            package_id: Some(self_pkg),
            module_name_interned_dname: 0,
        };
        let dup_tc = lf2::TypeConId {
            module: Some(mod_id),
            name_interned_dname: 1,
        };
        let act_tc = lf2::TypeConId {
            module: Some(mod_id),
            name_interned_dname: 2,
        };

        let t_party = lf2::Type {
            sum: Some(lf2::r#type::Sum::InternedType(0)),
        };
        let t_field = lf2::Type {
            sum: Some(lf2::r#type::Sum::InternedType(1)),
        };
        let t_unit = lf2::Type {
            sum: Some(lf2::r#type::Sum::InternedType(2)),
        };
        let t_act = lf2::Type {
            sum: Some(lf2::r#type::Sum::InternedType(3)),
        };
        let interned_types = vec![
            lf2::Type {
                sum: Some(lf2::r#type::Sum::Builtin(lf2::r#type::Builtin {
                    builtin: lf2::BuiltinType::Party as i32,
                    args: vec![],
                })),
            },
            lf2::Type {
                sum: Some(lf2::r#type::Sum::Builtin(lf2::r#type::Builtin {
                    builtin: field_ty as i32,
                    args: vec![],
                })),
            },
            lf2::Type {
                sum: Some(lf2::r#type::Sum::Builtin(lf2::r#type::Builtin {
                    builtin: lf2::BuiltinType::Unit as i32,
                    args: vec![],
                })),
            },
            lf2::Type {
                sum: Some(lf2::r#type::Sum::Con(lf2::r#type::Con {
                    tycon: Some(act_tc),
                    args: vec![],
                })),
            },
        ];

        let owner_list = lf2::Expr {
            location: None,
            sum: Some(lf2::expr::Sum::Cons(Box::new(lf2::expr::Cons {
                r#type: Some(t_party.clone()),
                front: vec![lf2::Expr {
                    location: None,
                    sum: Some(lf2::expr::Sum::RecProj(Box::new(lf2::expr::RecProj {
                        tycon: Some(lf2::r#type::Con {
                            tycon: Some(dup_tc),
                            args: vec![],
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

        let pkg = lf2::Package {
            modules: vec![lf2::Module {
                name_interned_dname: 0,
                data_types: vec![
                    lf2::DefDataType {
                        name_interned_dname: 1,
                        serializable: true,
                        data_cons: Some(lf2::def_data_type::DataCons::Record(
                            lf2::def_data_type::Fields {
                                fields: vec![lf2::FieldWithType {
                                    field_interned_str: s_owner,
                                    r#type: Some(t_party),
                                }],
                            },
                        )),
                        ..Default::default()
                    },
                    lf2::DefDataType {
                        name_interned_dname: 2,
                        serializable: true,
                        data_cons: Some(lf2::def_data_type::DataCons::Record(
                            lf2::def_data_type::Fields {
                                fields: vec![lf2::FieldWithType {
                                    field_interned_str: s_field,
                                    r#type: Some(t_field),
                                }],
                            },
                        )),
                        ..Default::default()
                    },
                ],
                templates: vec![lf2::DefTemplate {
                    tycon_interned_dname: 1,
                    param_interned_str: s_this,
                    precond: Some(lf2::Expr {
                        location: None,
                        sum: Some(lf2::expr::Sum::BuiltinCon(lf2::BuiltinCon::ConTrue as i32)),
                    }),
                    signatories: Some(owner_list.clone()),
                    observers: None,
                    choices: vec![lf2::TemplateChoice {
                        name_interned_str: s_act,
                        consuming: false,
                        controllers: Some(owner_list),
                        observers: None,
                        authorizers: None,
                        arg_binder: Some(lf2::VarWithType {
                            var_interned_str: s_arg,
                            r#type: Some(t_act),
                        }),
                        ret_type: Some(t_unit.clone()),
                        update: Some(lf2::Expr {
                            location: None,
                            sum: Some(lf2::expr::Sum::Update(Box::new(lf2::Update {
                                sum: Some(lf2::update::Sum::Pure(Box::new(lf2::Pure {
                                    r#type: Some(t_unit),
                                    expr: Some(Box::new(lf2::Expr {
                                        location: None,
                                        sum: Some(lf2::expr::Sum::BuiltinCon(
                                            lf2::BuiltinCon::ConUnit as i32,
                                        )),
                                    })),
                                }))),
                            }))),
                        }),
                        self_binder_interned_str: s_self,
                        location: None,
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            interned_strings: strings,
            interned_dotted_names: dnames,
            metadata: Some(lf2::PackageMetadata {
                name_interned_str: s_pkg,
                version_interned_str: s_ver,
                upgraded_package_id: None,
            }),
            interned_types,
            ..Default::default()
        };
        encode_dalf(pkg_name, &pkg)
    };

    let (main_id, main_name, main_dalf) =
        build_single("main-pkg", "onlyMain", lf2::BuiltinType::Text);
    let (dep_id, dep_name, dep_dalf) = build_single("dep-pkg", "onlyDep", lf2::BuiltinType::Int64);

    let manifest = format!(
        "Manifest-Version: 1.0\r\nMain-Dalf: {main_name}\r\nDalfs: {main_name} {dep_name}\r\nFormat: daml-lf\r\nEncryption: non-encrypted\r\n"
    );
    let dar_bytes = build_stored_zip(&[
        ("META-INF/MANIFEST.MF", manifest.as_bytes()),
        (&main_name, &main_dalf),
        (&dep_name, &dep_dalf),
    ]);
    let loaded = lf_archive::parse_shared_dar(std::io::Cursor::new(&dar_bytes)).unwrap();
    let world = lf_eval::World::from_shared_dar(&loaded).unwrap();
    let lf_pkg = Arc::new(LfPackage {
        main_package_id: main_id,
        world,
        surfaces: loaded.archive.module_surfaces,
    });

    let schema = PayloadSchema::choice_arg(&lf_pkg, &dep_id, "Main:Dup", "Act").unwrap();
    let ok_val = schema.from_json(&json!({ "onlyDep": "42" })).unwrap();
    assert!(matches!(ok_val, lf_eval::Value::Record { .. }));
    assert!(
        schema.from_json(&json!({ "onlyMain": "hi" })).is_err(),
        "dependency choice schema must not read main-package surfaces"
    );
}
