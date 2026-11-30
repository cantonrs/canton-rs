#![allow(clippy::unwrap_used, reason = "integration benchmark")]

use std::hint::black_box;
use std::time::{Duration, Instant};

use canton_algo::hash::{multihash_sha256_hex, PurposeHash};
use canton_algo::prepared_hash::hash_prepared_transaction;
use canton_proto::com::daml::ledger::api::v2::{
    self as lapi,
    interactive::{
        daml_transaction::{self, node::VersionedNode, NodeSeed},
        metadata::{self, input_contract, SubmitterInfo},
        transaction::v1::{self, node::NodeType},
        DamlTransaction, HashingSchemeVersion, Metadata, PreparedTransaction,
    },
};

fn measure_median(name: &str, iters: u64, mut f: impl FnMut()) {
    #[cfg(debug_assertions)]
    let iters = (iters / 200).max(10);
    for _ in 0..(iters / 10).max(1) {
        f();
    }
    let mut samples = Vec::with_capacity(5);
    for _ in 0..5 {
        let start = Instant::now();
        for _ in 0..iters {
            f();
        }
        samples.push(start.elapsed());
    }
    samples.sort();
    let median: Duration = samples[samples.len() / 2];
    let ns_per_op = median.as_nanos() as f64 / iters as f64;
    let ops_per_sec = 1e9 / ns_per_op;
    println!(
        "BENCH {name:<44} | iters={iters:<8} | median={ns_per_op:>9.2} ns/op | {ops_per_sec:>12.0} ops/s"
    );
}

fn lapi_val(sum: lapi::value::Sum) -> lapi::Value {
    lapi::Value { sum: Some(sum) }
}

fn sample_prepared_tx() -> PreparedTransaction {
    let alice = format!("alice::1220{}", "aa".repeat(32));
    let bob = format!("bob::1220{}", "bb".repeat(32));
    let dso = format!("DSO::1220{}", "dd".repeat(32));
    let cid_root = format!("00{}", "11".repeat(32));
    let cid_child1 = format!("00{}", "22".repeat(32));
    let cid_child2 = format!("00{}", "33".repeat(32));

    let template_id = lapi::Identifier {
        package_id: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        module_name: "Splice.Amulet.Transfer".to_string(),
        entity_name: "AmuletHolding".to_string(),
    };

    let make_record = |owner: &str, amount: &str| {
        lapi_val(lapi::value::Sum::Record(lapi::Record {
            record_id: Some(template_id.clone()),
            fields: vec![
                lapi::RecordField {
                    label: "dso".to_string(),
                    value: Some(lapi_val(lapi::value::Sum::Party(dso.clone()))),
                },
                lapi::RecordField {
                    label: "owner".to_string(),
                    value: Some(lapi_val(lapi::value::Sum::Party(owner.to_string()))),
                },
                lapi::RecordField {
                    label: "amount".to_string(),
                    value: Some(lapi_val(lapi::value::Sum::Numeric(amount.to_string()))),
                },
                lapi::RecordField {
                    label: "round".to_string(),
                    value: Some(lapi_val(lapi::value::Sum::Int64(4200))),
                },
                lapi::RecordField {
                    label: "meta".to_string(),
                    value: Some(lapi_val(lapi::value::Sum::TextMap(lapi::TextMap {
                        entries: vec![
                            lapi::text_map::Entry {
                                key: "reason".to_string(),
                                value: Some(lapi_val(lapi::value::Sum::Text(
                                    "settlement".to_string(),
                                ))),
                            },
                            lapi::text_map::Entry {
                                key: "batch".to_string(),
                                value: Some(lapi_val(lapi::value::Sum::Text("b-001".to_string()))),
                            },
                            lapi::text_map::Entry {
                                key: "asset".to_string(),
                                value: Some(lapi_val(lapi::value::Sum::Text("CC".to_string()))),
                            },
                        ],
                    }))),
                },
            ],
        }))
    };

    let create_node_1 = v1::Create {
        lf_version: "2.1".to_string(),
        contract_id: cid_child1.clone(),
        package_name: "splice-amulet".to_string(),
        template_id: Some(template_id.clone()),
        argument: Some(make_record(&bob, "1250.5000000000")),
        signatories: vec![dso.clone(), bob.clone()],
        stakeholders: vec![dso.clone(), bob.clone(), alice.clone()],
        key: None,
    };

    let create_node_2 = v1::Create {
        lf_version: "2.1".to_string(),
        contract_id: cid_child2,
        package_name: "splice-amulet".to_string(),
        template_id: Some(template_id.clone()),
        argument: Some(make_record(&alice, "749.5000000000")),
        signatories: vec![dso.clone(), alice.clone()],
        stakeholders: vec![dso.clone(), alice.clone()],
        key: None,
    };

    let exercise_root = v1::Exercise {
        lf_version: "2.1".to_string(),
        contract_id: cid_root.clone(),
        package_name: "splice-amulet".to_string(),
        template_id: Some(template_id.clone()),
        signatories: vec![dso.clone(), alice.clone()],
        stakeholders: vec![dso.clone(), alice.clone()],
        acting_parties: vec![alice.clone()],
        interface_id: None,
        choice_id: "Amulet_Transfer".to_string(),
        chosen_value: Some(make_record(&bob, "1250.5000000000")),
        consuming: true,
        children: vec!["1".to_string(), "2".to_string()],
        exercise_result: Some(lapi_val(lapi::value::Sum::ContractId(cid_child1))),
        choice_observers: vec![bob.clone()],
        by_key: false,
        key: None,
        external_call_results: Vec::new(),
    };

    let input_create = v1::Create {
        lf_version: "2.1".to_string(),
        contract_id: cid_root,
        package_name: "splice-amulet".to_string(),
        template_id: Some(template_id.clone()),
        argument: Some(make_record(&alice, "2000.0000000000")),
        signatories: vec![dso.clone(), alice.clone()],
        stakeholders: vec![dso.clone(), alice.clone()],
        key: None,
    };

    PreparedTransaction {
        transaction: Some(DamlTransaction {
            version: "2.1".to_string(),
            roots: vec!["0".to_string()],
            nodes: vec![
                daml_transaction::Node {
                    node_id: "0".to_string(),
                    versioned_node: Some(VersionedNode::V1(v1::Node {
                        node_type: Some(NodeType::Exercise(exercise_root)),
                    })),
                },
                daml_transaction::Node {
                    node_id: "1".to_string(),
                    versioned_node: Some(VersionedNode::V1(v1::Node {
                        node_type: Some(NodeType::Create(create_node_1)),
                    })),
                },
                daml_transaction::Node {
                    node_id: "2".to_string(),
                    versioned_node: Some(VersionedNode::V1(v1::Node {
                        node_type: Some(NodeType::Create(create_node_2)),
                    })),
                },
            ],
            node_seeds: vec![
                NodeSeed {
                    node_id: 0,
                    seed: vec![0x10; 32],
                },
                NodeSeed {
                    node_id: 1,
                    seed: vec![0x20; 32],
                },
                NodeSeed {
                    node_id: 2,
                    seed: vec![0x30; 32],
                },
            ],
        }),
        metadata: Some(Metadata {
            submitter_info: Some(SubmitterInfo {
                act_as: vec![alice],
                command_id: "cmd-bench-0001".to_string(),
            }),
            synchronizer_id: format!("global-domain::1220{}", "ff".repeat(32)),
            mediator_group: 0,
            transaction_uuid: "00000000-0000-0000-0000-000000000001".to_string(),
            preparation_time: 1_732_900_000_000_000,
            input_contracts: vec![metadata::InputContract {
                created_at: 1_732_800_000_000_000,
                event_blob: Vec::new(),
                contract: Some(input_contract::Contract::V1(input_create)),
            }],
            min_ledger_effective_time: Some(1_732_900_000_000_000),
            max_ledger_effective_time: Some(1_732_900_060_000_000),
            max_record_time: Some(1_732_900_120_000_000),
            ..Metadata::default()
        }),
    }
}

#[test]
fn bench_canton_algo_hashing_hotpaths() {
    let parties_owned: Vec<String> = (0..32)
        .map(|i| format!("party-{i:02}::1220{:064x}", i * 97 + 13))
        .collect();
    let parties: Vec<&str> = parties_owned.iter().map(String::as_str).collect();

    let mut verify_h = PurposeHash::new(29);
    verify_h.add_string_set(&parties).unwrap();
    let digest = verify_h.finish().unwrap();
    let multi = multihash_sha256_hex(&digest);
    assert_eq!(multi.len(), 68);
    assert!(multi.starts_with("1220"));

    measure_median(
        "canton_algo::PurposeHash::add_string_set(32)",
        50_000,
        || {
            let mut h = PurposeHash::new(29);
            h.add_string_set(black_box(&parties)).unwrap();
            let d = h.finish().unwrap();
            black_box(d);
        },
    );

    measure_median("canton_algo::multihash_sha256_hex", 500_000, || {
        let s = multihash_sha256_hex(black_box(&digest));
        black_box(s);
    });

    let prepared = sample_prepared_tx();
    let h_v2 = hash_prepared_transaction(&prepared, HashingSchemeVersion::V2).unwrap();
    let h_v3 = hash_prepared_transaction(&prepared, HashingSchemeVersion::V3).unwrap();
    assert_ne!(h_v2, h_v3);

    measure_median("canton_algo::hash_prepared_tx(V2)", 20_000, || {
        let h = hash_prepared_transaction(black_box(&prepared), HashingSchemeVersion::V2).unwrap();
        black_box(h);
    });

    measure_median("canton_algo::hash_prepared_tx(V3)", 20_000, || {
        let h = hash_prepared_transaction(black_box(&prepared), HashingSchemeVersion::V3).unwrap();
        black_box(h);
    });
}
