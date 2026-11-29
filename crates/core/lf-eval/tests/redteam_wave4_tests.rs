//! Wave 4 Red-Team negative-control tests for `lf-eval` (`RT-031`, `RT-032`).
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use lf_archive::proto::daml_lf_2::{
    self, expr, r#type, BuiltinCon, BuiltinFunction, BuiltinType, DefValue, Expr,
    InternedDottedName, Module, Package, PackageMetadata, Type, VarWithType,
};
use lf_eval::engine::{Contract, Engine, MAX_TRY_DEPTH};
use lf_eval::list::List;
use lf_eval::{value_contains_nul, BigNumericValue, EvalError, UpdateHost, Value, World};

/// `NC-RT031-3`: 100,000-level nested `Value::Optional` and `Value::List` MUST complete both
/// `value_contains_nul` and `drop(val)` without native stack overflow.
#[test]
fn nc_rt031_3_deep_value_nul_check_and_iterative_drop_safe() {
    const DEPTH: usize = 100_000;

    // 1. 100,000-level nested Optional (clean + NUL leaf)
    let mut clean = Value::Text("ok".to_string());
    let mut with_nul = Value::Text("bad\0text".to_string());
    for _ in 0..DEPTH {
        clean = Value::Optional(Some(Box::new(clean)));
        with_nul = Value::Optional(Some(Box::new(with_nul)));
    }
    assert!(!value_contains_nul(&clean));
    assert!(value_contains_nul(&with_nul));
    // Direct drop without manual dismantle MUST NOT stack-overflow!
    drop(clean);
    drop(with_nul);

    // 2. 100,000-element singly linked List
    let mut list = List::new();
    for i in 0..DEPTH {
        list = List::cons(Value::Int64(i as i64), list);
    }
    let list_val = Value::List(list);
    assert!(!value_contains_nul(&list_val));
    drop(list_val);
}

fn minimal_world_with_val(name: &str, body: Expr) -> World {
    let mut strings = vec![
        String::new(), // 0
        "M".into(),    // 1
        name.into(),   // 2
        "pkg".into(),  // 3
        "1.0".into(),  // 4
        "x".into(),    // 5
        "n".into(),    // 6
        "s".into(),    // 7
        "f".into(),    // 8
    ];
    let mut intern = |s: &str| -> i32 {
        if let Some(pos) = strings.iter().position(|x| x == s) {
            return pos as i32;
        }
        strings.push(s.to_string());
        (strings.len() - 1) as i32
    };
    let m_idx = intern("M");
    let val_idx = intern(name);
    let pkg = Package {
        interned_strings: strings,
        interned_dotted_names: vec![
            InternedDottedName {
                segments_interned_str: vec![m_idx],
            },
            InternedDottedName {
                segments_interned_str: vec![val_idx],
            },
        ],
        metadata: Some(PackageMetadata {
            name_interned_str: 3,
            version_interned_str: 4,
            upgraded_package_id: None,
        }),
        modules: vec![Module {
            name_interned_dname: 0,
            values: vec![DefValue {
                name_with_type: Some(daml_lf_2::def_value::NameWithType {
                    name_interned_dname: 1,
                    r#type: Some(Type {
                        sum: Some(r#type::Sum::Builtin(r#type::Builtin {
                            builtin: BuiltinType::Unit as i32,
                            args: Vec::new(),
                        })),
                    }),
                }),
                expr: Some(body),
                location: None,
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut packages = BTreeMap::new();
    packages.insert("testpkg".to_string(), Arc::new(pkg));
    let mut world = World::empty();
    world.add_arc_packages_tracked_unregistered("testpkg", &packages);
    world
}

fn e_var(idx: i32) -> Expr {
    Expr {
        location: None,
        sum: Some(expr::Sum::VarInternedStr(idx)),
    }
}

fn e_builtin(b: BuiltinFunction) -> Expr {
    Expr {
        location: None,
        sum: Some(expr::Sum::Builtin(b as i32)),
    }
}

fn e_app(fun: Expr, args: Vec<Expr>) -> Expr {
    Expr {
        location: None,
        sum: Some(expr::Sum::App(Box::new(expr::App {
            fun: Some(Box::new(fun)),
            args,
        }))),
    }
}

fn e_int(n: i64) -> Expr {
    Expr {
        location: None,
        sum: Some(expr::Sum::BuiltinLit(daml_lf_2::BuiltinLit {
            sum: Some(daml_lf_2::builtin_lit::Sum::Int64(n)),
        })),
    }
}

fn e_text(idx: i32) -> Expr {
    Expr {
        location: None,
        sum: Some(expr::Sum::BuiltinLit(daml_lf_2::BuiltinLit {
            sum: Some(daml_lf_2::builtin_lit::Sum::TextInternedStr(idx)),
        })),
    }
}

/// `NC-RT032-1`: Exponential `APPEND_TEXT` doubling (`s = s <> s` x 30 -> >1 GiB in <100 steps)
/// MUST fail cleanly before OOM when hitting `MAX_TEXT_BYTES` (16 MiB).
#[test]
fn nc_rt032_1_exponential_append_text_halted_before_oom() {
    // let s = "M" (1 byte); repeat 30 times: let s = APPEND_TEXT s s
    let mut body = e_var(7);
    for _ in 0..30 {
        body = Expr {
            location: None,
            sum: Some(expr::Sum::Let(Box::new(daml_lf_2::Block {
                bindings: vec![daml_lf_2::Binding {
                    binder: Some(VarWithType {
                        var_interned_str: 7, // "s"
                        r#type: None,
                    }),
                    bound: Some(e_app(
                        e_builtin(BuiltinFunction::AppendText),
                        vec![e_var(7), e_var(7)],
                    )),
                }],
                body: Some(Box::new(body)),
            }))),
        };
    }
    let root = Expr {
        location: None,
        sum: Some(expr::Sum::Let(Box::new(daml_lf_2::Block {
            bindings: vec![daml_lf_2::Binding {
                binder: Some(VarWithType {
                    var_interned_str: 7, // "s"
                    r#type: None,
                }),
                bound: Some(e_text(1)), // "M"
            }],
            body: Some(Box::new(body)),
        }))),
    };
    let world = minimal_world_with_val("bomb", root);
    let err = world
        .eval("M", "bomb", &[])
        .expect_err("30x doubling APPEND_TEXT must be rejected before OOM");
    assert!(
        matches!(err, EvalError::Host(ref msg) if msg.contains("APPEND_TEXT") && msg.contains("exceeds maximum")),
        "expected APPEND_TEXT length limit error, got: {err:?}"
    );
}

/// `NC-RT032-2`: `MAX_TRY_DEPTH + 1` nested `try` frames MUST be rejected cleanly, and 1,000
/// sequential `begin_try`/`abort_try` cycles over a 1,000-contract ACS MUST execute in O(try)
/// without cloning the ACS.
#[test]
fn nc_rt032_2_try_depth_cap_and_o1_checkpoint_cost() {
    let dar = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../contracts/target/sample-contract.dar");
    let world = World::open(&dar).expect("open sample-contract.dar");
    let pkg_id = world.main_package_id().to_string();
    let mut engine = Engine::new(&world);
    for i in 0..1_000usize {
        engine
            .import_contract(Contract {
                contract_id: format!("cid-{i:04}"),
                package_id: pkg_id.clone(),
                template_id: "AssetHolding:AssetHolding".into(),
                payload: Value::Text("payload-padding-for-acs-clone-cost-check".repeat(8)),
                signatories: vec!["alice".into()],
                observers: vec!["bob".into()],
                active: true,
                key: None,
            })
            .expect("import");
    }

    // 1. Nesting up to MAX_TRY_DEPTH succeeds; MAX_TRY_DEPTH + 1 is rejected.
    let mut cps = Vec::with_capacity(MAX_TRY_DEPTH);
    for _ in 0..MAX_TRY_DEPTH {
        cps.push(engine.begin_try().expect("within MAX_TRY_DEPTH"));
    }
    let err = engine
        .begin_try()
        .expect_err("exceeding MAX_TRY_DEPTH must fail");
    assert!(
        matches!(err, EvalError::Host(ref m) if m.contains("try nesting exceeded")),
        "unexpected error: {err:?}"
    );
    while let Some(cp) = cps.pop() {
        engine.abort_try(cp).expect("abort try");
    }

    // 2. 1,000 sequential try/abort cycles over 1,000 contracts run in O(1) per try (<200ms).
    let started = Instant::now();
    for _ in 0..1_000 {
        let cp = engine.begin_try().expect("begin try");
        engine.abort_try(cp).expect("abort try");
    }
    assert!(
        started.elapsed().as_secs() < 2,
        "1,000 try/abort cycles over 1,000-contract ACS took {:?}",
        started.elapsed()
    );
}

/// `NC-RT032-3`: Repeated extreme-scale `DIV_BIGNUMERIC` (`scale = -32767` vs `+32768`) MUST
/// charge weighted steps and hit `EvalError::StepLimit` promptly instead of bypassing `STEP_LIMIT`.
#[test]
fn nc_rt032_3_weighted_bignumeric_div_hits_step_limit_quickly() {
    // Build a recursive function `loop(n, x, y)` that invokes valid high-scale
    // `DIV_BIGNUMERIC 25000 0 x y` (x = 10^15000, y = 3 -> valid 40,000-digit quotient)
    // inside a 1,000-iteration loop. Each call charges ~6,875 weighted steps so the loop
    // hits STEP_LIMIT = 5_000_000 around iteration ~727 instead of running all 1,000 times.
    let x_big = BigNumericValue::from_numeric(1, 0)
        .unwrap()
        .shift_right(-15_000)
        .unwrap();
    let y_big = BigNumericValue::from_numeric(3, 0).unwrap();

    // Build a recursive countdown via `Val("loop")`:
    // \n -> \x -> \y -> case (EQUAL n 0) of True -> x | False -> let _ = DIV_BIGNUMERIC 25000 0 x y in loop (SUB_INT64 n 1) x y
    let call_div = e_app(
        e_builtin(BuiltinFunction::DivBignumeric),
        vec![e_int(25_000), e_int(0), e_var(5), e_var(7)],
    );
    let rec_call = e_app(
        Expr {
            location: None,
            sum: Some(expr::Sum::Val(daml_lf_2::ValueId {
                module: Some(daml_lf_2::ModuleId {
                    package_id: Some(daml_lf_2::SelfOrImportedPackageId {
                        sum: Some(daml_lf_2::self_or_imported_package_id::Sum::SelfPackageId(
                            daml_lf_2::Unit {},
                        )),
                    }),
                    module_name_interned_dname: 0,
                }),
                name_interned_dname: 1,
            })),
        },
        vec![
            e_app(
                e_builtin(BuiltinFunction::SubInt64),
                vec![e_var(6), e_int(1)],
            ),
            e_var(5),
            e_var(7),
        ],
    );
    let step_body = Expr {
        location: None,
        sum: Some(expr::Sum::Let(Box::new(daml_lf_2::Block {
            bindings: vec![daml_lf_2::Binding {
                binder: Some(VarWithType {
                    var_interned_str: 8,
                    r#type: None,
                }),
                bound: Some(call_div),
            }],
            body: Some(Box::new(rec_call)),
        }))),
    };
    let case_expr = Expr {
        location: None,
        sum: Some(expr::Sum::Case(Box::new(daml_lf_2::Case {
            scrut: Some(Box::new(e_app(
                e_builtin(BuiltinFunction::Equal),
                vec![e_var(6), e_int(0)],
            ))),
            alts: vec![
                daml_lf_2::CaseAlt {
                    sum: Some(daml_lf_2::case_alt::Sum::BuiltinCon(
                        BuiltinCon::ConTrue as i32,
                    )),
                    body: Some(e_var(5)),
                },
                daml_lf_2::CaseAlt {
                    sum: Some(daml_lf_2::case_alt::Sum::Default(daml_lf_2::Unit {})),
                    body: Some(step_body),
                },
            ],
        }))),
    };
    let lambda = Expr {
        location: None,
        sum: Some(expr::Sum::Abs(Box::new(expr::Abs {
            param: vec![
                VarWithType {
                    var_interned_str: 6, // n
                    r#type: None,
                },
                VarWithType {
                    var_interned_str: 5, // x
                    r#type: None,
                },
                VarWithType {
                    var_interned_str: 7, // y
                    r#type: None,
                },
            ],
            body: Some(Box::new(case_expr)),
        }))),
    };

    let world = minimal_world_with_val("loop", lambda);
    let started = Instant::now();
    let err = world
        .eval(
            "M",
            "loop",
            &[
                Value::Int64(1_000),
                Value::BigNumeric(x_big),
                Value::BigNumeric(y_big),
            ],
        )
        .expect_err("extreme-scale DIV_BIGNUMERIC loop must hit StepLimit via weighted steps");
    assert!(
        matches!(err, EvalError::StepLimit(_)),
        "expected EvalError::StepLimit, got: {err:?}"
    );
    assert!(
        started.elapsed().as_secs() < 5,
        "weighted BigNumeric StepLimit took too long: {:?}",
        started.elapsed()
    );
}
