//! Wave 4 Red-Team negative-control tests for `canton-participant` (`RT-031`, `RT-034`, `RT-035`).
#![allow(clippy::unwrap_used, reason = "integration test")]

use canton_participant::state_store::{FileStore, StateStore};

struct TempDirGuard(std::path::PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("canton-rt-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `NC-RT035-2`: `FileStore::write` MUST NOT overwrite a target file through a pre-existing
/// `<key>.tmp` symlink or a symlink at `<key>` itself.
#[test]
fn nc_rt035_2_filestore_refuses_symlink_tmp_and_symlink_target() {
    let dir = TempDirGuard::new("rt035");
    let victim = dir.path().join("victim.txt");
    std::fs::write(&victim, "UNTOUCHED").unwrap();

    // 1. Pre-planted predictable `<key>.tmp` symlink MUST NOT be followed (temp name is randomized + create_new).
    #[cfg(unix)]
    std::os::unix::fs::symlink(&victim, dir.path().join("journal.tmp")).unwrap();

    let store = FileStore::new(dir.path()).unwrap();
    store.write("journal", "safe-line\n").unwrap();
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "UNTOUCHED");
    assert_eq!(
        store.read("journal").unwrap().as_deref(),
        Some("safe-line\n")
    );

    // 2. Pre-planted symlink at the destination `<key>` itself MUST be refused fail-closed.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&victim, dir.path().join("linked_key")).unwrap();
        let err = store
            .write("linked_key", "overwrite-attempt\n")
            .expect_err("write over symlink destination must fail closed");
        assert!(err.contains("symlink"), "unexpected error: {err}");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "UNTOUCHED");
    }
}

/// `NC-RT035-3`: `PgStore::connect` MUST fail closed immediately on an unparseable PostgreSQL URL
/// instead of silently falling back to plaintext `NoTls`.
#[cfg(feature = "postgres")]
#[test]
fn nc_rt035_3_pgstore_rejects_unparseable_url_without_notls_fallback() {
    let started = std::time::Instant::now();
    let err = canton_participant::state_store::PgStore::connect(
        "not-a-valid-pg-url sslmode=verify-full",
        "rt035-test",
    )
    .err()
    .expect("invalid PG URL must fail closed without NoTls fallback");
    assert!(
        err.contains("refusing plaintext NoTls fallback"),
        "unexpected error: {err}"
    );
    assert!(
        started.elapsed().as_secs() < 5,
        "InvalidConfig must fail immediately without 60s retry loop"
    );
}

#[cfg(feature = "sequencer-grpc")]
mod protocol_wave4_tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use canton_participant::contract_id::{
        contract_id_suffix, contract_salt, derive_contract_discriminator, lf_contract_hash, unicum,
        KeyInputs, SaltInputs, UnicumInputs,
    };
    use canton_participant::contract_wire::{
        authentication_data, instance_facts, ContractInstance, ContractKey, LfValue,
    };
    use canton_participant::merkle_wire::{fetch_description, wire_salt};
    use canton_participant::topology_wire::versioned;
    use canton_participant::view_conformance::{
        check_fetch_view, check_quorums, check_view, Engine, Nonconformance,
    };
    use canton_participant::view_receive::{
        recompute_root_hash, ReceiveError, RevealedView, MAX_MERKLE_DEPTH,
    };
    use canton_proto::com::digitalasset::canton::protocol::v30::{
        blindable_node::BlindedOrNot, BlindableNode, CommonMetadata, GenTransactionTree,
        InputContract, MerkleSeq, MerkleSeqElement, ParticipantMetadata, PartyIndexAndWeight,
        Quorum, ViewCommonData,
    };
    use canton_proto::com::digitalasset::canton::protocol::v31::{
        action_description::Description, ActionDescription, CreatedContract,
    };
    use canton_proto::com::digitalasset::canton::protocol::v32::{
        SubmitterMetadata, ViewParticipantData,
    };
    use lf_eval::Value;
    use prost::Message;

    fn start_group_bomb(depth: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(depth * 2);
        out.resize(depth, 0x0b);
        out.resize(depth * 2, 0x0c);
        out
    }

    fn unblinded_node(payload: Vec<u8>) -> BlindableNode {
        BlindableNode {
            blinded_or_not: Some(BlindedOrNot::Unblinded(versioned(payload, 30))),
        }
    }

    fn sample_engine() -> Engine {
        Engine::load(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../contracts/target/sample-contract.dar"),
        )
        .unwrap()
    }

    fn keyed_engine() -> Engine {
        Engine::load(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../contracts/fixtures/keyed/target/keyed-vault.dar"),
        )
        .unwrap()
    }

    /// `NC-RT031-1`: 10,000-level `StartGroup` bombs rejected safely by `contract_wire::instance_facts`
    /// and `view_receive::recompute_root_hash` without stack overflow.
    #[test]
    fn nc_rt031_1_start_group_bomb_rejected_in_contract_wire_and_view_receive() {
        let bomb = start_group_bomb(10_000);
        let err = instance_facts(&bomb).expect_err("contract_wire must reject StartGroup bomb");
        assert!(
            err.contains("recursion limit"),
            "expected recursion limit error, got: {err}"
        );

        let tree = GenTransactionTree {
            submitter_metadata: Some(unblinded_node(bomb)),
            common_metadata: Some(unblinded_node(CommonMetadata::default().encode_to_vec())),
            participant_metadata: Some(unblinded_node(
                ParticipantMetadata::default().encode_to_vec(),
            )),
            root_views: None,
        };
        let tree_err =
            recompute_root_hash(&tree).expect_err("view_receive must reject StartGroup bomb");
        assert!(
            matches!(tree_err, ReceiveError::Malformed(ref m) if m.contains("recursion limit")),
            "expected Malformed(recursion limit), got: {tree_err:?}"
        );
    }

    /// `NC-RT031-2`: 500-level nested `BlindableNode::Unblinded(MerkleSeqElement)` chain MUST be
    /// rejected with `Err(ReceiveError::Malformed)` at `MAX_MERKLE_DEPTH`.
    #[test]
    fn nc_rt031_2_deep_unblinded_merkle_chain_rejected() {
        let mut node = BlindableNode {
            blinded_or_not: Some(BlindedOrNot::BlindedHash(vec![0u8; 32])),
        };
        for _ in 0..(MAX_MERKLE_DEPTH + 100) {
            let elem = MerkleSeqElement {
                first: Some(node),
                second: None,
                data: None,
            };
            node = unblinded_node(elem.encode_to_vec());
        }
        let tree = GenTransactionTree {
            submitter_metadata: Some(unblinded_node(SubmitterMetadata::default().encode_to_vec())),
            common_metadata: Some(unblinded_node(CommonMetadata::default().encode_to_vec())),
            participant_metadata: Some(unblinded_node(
                ParticipantMetadata::default().encode_to_vec(),
            )),
            root_views: Some(MerkleSeq {
                root_or_empty: Some(node),
            }),
        };
        let err = recompute_root_hash(&tree).expect_err("deep MerkleSeqElement chain must fail");
        assert!(
            matches!(err, ReceiveError::Malformed(ref m) if m.contains("maximum depth")),
            "expected maximum depth Malformed error, got: {err:?}"
        );
    }

    fn build_valid_holding_contract(engine: &Engine, owner: &str) -> (String, Vec<u8>) {
        let pkg_id = engine.world.main_package_id().to_string();
        let types = lf_eval::typed_json::Types::new(&engine.world);
        let ty = types
            .template(&pkg_id, "AssetHolding:AssetHolding")
            .unwrap();
        let holding = Value::Record {
            tycon: Some("AssetHolding:AssetHolding".into()),
            fields: vec![
                ("bank".into(), Value::Party(owner.into())),
                ("owner".into(), Value::Party(owner.into())),
                ("auditor".into(), Value::Party(owner.into())),
                ("assetSymbol".into(), Value::Text("USD".into())),
                (
                    "amount".into(),
                    Value::Numeric {
                        coeff: 1_000_000_000_000,
                        scale: 10,
                    },
                ),
            ],
        };
        let (arg, hash_arg) =
            canton_participant::value_forms::forms(&types, &ty, &holding).unwrap();
        let salt = [0x33u8; 32];
        let created_at = 1_700_000_000_000_000i64;
        let contract_hash = lf_contract_hash(
            "sample-contract",
            &["AssetHolding".into()],
            &["AssetHolding".into()],
            &hash_arg,
        );
        let sigs = vec![owner.to_string()];
        let derived_unicum = unicum(
            &salt,
            &UnicumInputs {
                created_at_micros: created_at,
                signatories: &sigs,
                stakeholders: &sigs,
                key: None,
                contract_hash: &contract_hash,
            },
        );
        let disc = derive_contract_discriminator(&[0x11u8; 32], created_at, &sigs);
        let mut cid = vec![0x00u8];
        cid.extend_from_slice(&disc);
        cid.extend_from_slice(&contract_id_suffix(&derived_unicum));
        let cid_hex = hex::encode(&cid);
        let instance = ContractInstance {
            contract_id: cid,
            package_name: "sample-contract".into(),
            package_id: pkg_id,
            module: vec!["AssetHolding".into()],
            name: vec!["AssetHolding".into()],
            arg,
            signatories: BTreeSet::from([owner.to_string()]),
            stakeholders: BTreeSet::from([owner.to_string()]),
            created_at_micros: created_at,
            authentication_data: authentication_data(&salt),
            key: None,
        };
        (cid_hex, instance.encode())
    }

    /// `NC-RT034-1` + `NC-RT034-2`: Tampered Fetch view quorums MUST be rejected with
    /// `Nonconformance::QuorumsDiffer`, and a Fetch view declaring a different `Module:Entity`
    /// under the same `package_id` MUST be rejected with `Nonconformance::ActionDiffers`.
    #[test]
    fn nc_rt034_1_and_2_fetch_quorum_and_exact_template_enforced() {
        let engine = sample_engine();
        let pkg_id = engine.world.main_package_id().to_string();
        let owner = "alice::1220abcd";
        let (cid_hex, contract_bytes) = build_valid_holding_contract(&engine, owner);

        // 1. Tampered Fetch view with empty quorums -> QuorumsDiffer!
        let mut fetch_view = RevealedView {
            position: vec![vec![]],
            view_hash: vec![0; 32],
            common_data: ViewCommonData {
                informees: vec![owner.to_string()],
                quorums: vec![],
                salt: Some(wire_salt(&[1u8; 32])),
            },
            participant_data: ViewParticipantData {
                core_inputs: vec![InputContract {
                    contract: contract_bytes,
                    consumed: false,
                }],
                action_description: Some(ActionDescription {
                    description: Some(fetch_description(
                        &cid_hex,
                        &[owner],
                        &format!("{pkg_id}:AssetHolding:AssetHolding"),
                        None,
                    )),
                }),
                salt: Some(wire_salt(&[2u8; 32])),
                ..Default::default()
            },
            has_subviews: false,
        };
        let err = check_quorums(&fetch_view, None).expect_err("empty Fetch quorum must fail");
        assert!(
            matches!(err, Nonconformance::QuorumsDiffer(_)),
            "expected QuorumsDiffer, got: {err:?}"
        );

        // Valid Fetch quorum (owner with weight 1, threshold 1) passes!
        fetch_view.common_data.quorums = vec![Quorum {
            party_index_and_weight: vec![PartyIndexAndWeight {
                index: 0,
                weight: 1,
            }],
            threshold: 1,
        }];
        check_quorums(&fetch_view, None).expect("valid Fetch quorum must pass");
        check_fetch_view(&engine, &fetch_view).expect("valid Fetch template must pass");

        // 2. Fetch view with same package_id prefix but wrong Module:Entity -> ActionDiffers!
        fetch_view.participant_data.action_description = Some(ActionDescription {
            description: Some(fetch_description(
                &cid_hex,
                &[owner],
                &format!("{pkg_id}:WrongModule:WrongTemplate"),
                None,
            )),
        });
        let tpl_err = check_fetch_view(&engine, &fetch_view)
            .expect_err("mismatched Fetch Module:Entity under same package_id must fail");
        assert!(
            matches!(tpl_err, Nonconformance::ActionDiffers(_)),
            "expected ActionDiffers, got: {tpl_err:?}"
        );
    }

    /// `NC-RT034-3`: A created contract carrying a fabricated 32-byte key hash (even with a
    /// matching Unicum/ContractId computed over that fabricated hash) MUST be rejected with
    /// `Nonconformance::KeyDiffers`, while the authentic recomputed key hash passes.
    #[test]
    fn nc_rt034_3_fabricated_key_hash_rejected_with_key_differs() {
        let engine = keyed_engine();
        let pkg_id = engine.world.main_package_id().to_string();
        let owner = "erin::1220abcd";
        let sync_id = "sync::1220aa::37-0";
        let uuid = "00000000-0000-4000-8000-0000000000f4";
        let vpd_salt = [0x55u8; 32];
        let position = vec![vec![]];
        let created_at = 1_700_000_000_000_000i64;
        let common = CommonMetadata {
            physical_synchronizer_id: sync_id.to_string(),
            mediator_group: 0,
            uuid: uuid.to_string(),
            ..Default::default()
        };
        let types = lf_eval::typed_json::Types::new(&engine.world);
        let ty = types.template(&pkg_id, "Keyed:Registry").unwrap();
        let reg_val = Value::Record {
            tycon: Some("Keyed:Registry".into()),
            fields: vec![
                ("owner".into(), Value::Party(owner.into())),
                ("name".into(), Value::Text("real-key".into())),
                ("payload".into(), Value::Text("body".into())),
            ],
        };
        let (arg, hash_arg) =
            canton_participant::value_forms::forms(&types, &ty, &reg_val).unwrap();
        let derived_salt = contract_salt(&SaltInputs {
            view_participant_data_salt: &vpd_salt,
            create_index: 0,
            view_position: &position,
            transaction_uuid: uuid,
            synchronizer_id: sync_id,
            mediator: "MGR::0",
        });
        let contract_hash = lf_contract_hash(
            "keyed-vault",
            &["Keyed".into()],
            &["Registry".into()],
            &hash_arg,
        );
        let sigs = vec![owner.to_string()];

        let real_key_hash = canton_participant::contract_id::lf_contract_key_hash(
            "keyed-vault",
            &["Keyed".into()],
            &["Registry".into()],
            &canton_participant::contract_id::HashValue::Record {
                module: vec!["DA".into(), "Types".into()],
                name: vec!["Tuple2".into()],
                fields: vec![
                    (
                        "_1".into(),
                        canton_participant::contract_id::HashValue::Party(owner.into()),
                    ),
                    (
                        "_2".into(),
                        canton_participant::contract_id::HashValue::Text("real-key".into()),
                    ),
                ],
            },
        );
        let key_value = Value::Record {
            tycon: Some("DA.Types:Tuple2".into()),
            fields: vec![
                ("_1".into(), Value::Party(owner.into())),
                ("_2".into(), Value::Text("real-key".into())),
            ],
        };
        let resolved_key_entry =
            canton_proto::com::digitalasset::canton::protocol::v31::view_participant_data::KeyResolutionWithMaintainers {
                key: Some(canton_proto::com::digitalasset::canton::protocol::v31::GlobalKey {
                    template_id: canton_proto::com::digitalasset::daml::lf::value::Identifier {
                        package_id: pkg_id.clone(),
                        module_name: vec!["Keyed".into()],
                        name: vec!["Registry".into()],
                    }
                    .encode_to_vec(),
                    key: canton_proto::com::digitalasset::daml::lf::transaction::Versioned {
                        version: "2".into(),
                        payload: key_value.to_lf_value().encode_to_vec(),
                    }
                    .encode_to_vec(),
                    package_name: "keyed-vault".into(),
                    hash: real_key_hash.to_vec(),
                }),
                maintainers: vec![owner.to_string()],
                contract_ids: Vec::new(),
            };

        let build_view = |key_hash: [u8; 32]| -> RevealedView {
            let derived_unicum = unicum(
                &derived_salt,
                &UnicumInputs {
                    created_at_micros: created_at,
                    signatories: &sigs,
                    stakeholders: &sigs,
                    key: Some(KeyInputs {
                        hash: &key_hash,
                        maintainers: &sigs,
                    }),
                    contract_hash: &contract_hash,
                },
            );
            let disc = derive_contract_discriminator(&[0x22u8; 32], created_at, &sigs);
            let mut cid = vec![0x00u8];
            cid.extend_from_slice(&disc);
            cid.extend_from_slice(&contract_id_suffix(&derived_unicum));
            let cid_hex = hex::encode(&cid);
            let instance = ContractInstance {
                contract_id: cid,
                package_name: "keyed-vault".into(),
                package_id: pkg_id.clone(),
                module: vec!["Keyed".into()],
                name: vec!["Registry".into()],
                arg: arg.clone(),
                signatories: BTreeSet::from([owner.to_string()]),
                stakeholders: BTreeSet::from([owner.to_string()]),
                created_at_micros: created_at,
                authentication_data: authentication_data(&derived_salt),
                key: Some(ContractKey {
                    value: LfValue::Record(vec![
                        LfValue::Party(owner.into()),
                        LfValue::Text("real-key".into()),
                    ]),
                    hash: key_hash,
                    maintainers: vec![owner.to_string()],
                }),
            };

            RevealedView {
                position: position.clone(),
                view_hash: vec![0; 32],
                common_data: ViewCommonData {
                    informees: vec![owner.to_string()],
                    quorums: vec![Quorum {
                        party_index_and_weight: vec![PartyIndexAndWeight {
                            index: 0,
                            weight: 1,
                        }],
                        threshold: 1,
                    }],
                    salt: Some(wire_salt(&[1u8; 32])),
                },
                participant_data: ViewParticipantData {
                    created_core: vec![CreatedContract {
                        contract: instance.encode(),
                        consumed_in_core: false,
                    }],
                    resolved_keys: vec![resolved_key_entry.clone()],
                    action_description: Some(ActionDescription {
                        description: Some(Description::Create(
                            canton_proto::com::digitalasset::canton::protocol::v30::action_description::CreateActionDescription {
                                contract_id: cid_hex,
                                node_seed: vec![0x22u8; 32],
                            },
                        )),
                    }),
                    salt: Some(wire_salt(&vpd_salt)),
                    ..Default::default()
                },
                has_subviews: false,
            }
        };

        // 1. Positive control: authentic recomputed key hash passes conformance.
        check_view(&engine, &build_view(real_key_hash), &common)
            .expect("authentic recomputed key hash must pass conformance");

        // 2. Negative control: fabricated 32-byte key hash (even with matching Unicum/ContractId)
        // MUST be rejected by `verified_stated_key` with `Nonconformance::KeyDiffers`.
        let err = check_view(&engine, &build_view([0xdeu8; 32]), &common)
            .expect_err("fabricated key hash must fail conformance");
        assert!(
            matches!(err, Nonconformance::KeyDiffers(ref m) if m.contains("key hash")),
            "expected KeyDiffers mentioning key hash, got: {err:?}"
        );
    }
}
