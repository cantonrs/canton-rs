#![allow(clippy::unwrap_used, reason = "integration benchmark")]

use std::hint::black_box;
use std::time::{Duration, Instant};

use canton_participant::contract_id::{
    contract_salt, derive_contract_discriminator, derive_transaction_seed, lf_contract_hash,
    unicum, HashValue, SaltInputs, UnicumInputs,
};
use canton_participant::lthash::{commitment_digest, digest_element, ordered_pair, LtHash16};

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

#[test]
fn bench_participant_lthash_hotpath() {
    let party_a = format!("alice::1220{}", "aa".repeat(32));
    let party_b = format!("bob::1220{}", "bb".repeat(32));
    let cid = format!("00{}ca121220{}", "11".repeat(32), "22".repeat(32));

    assert_eq!(
        ordered_pair(&party_b, &party_a),
        (party_a.as_str(), party_b.as_str())
    );

    measure_median("participant::lthash::ordered_pair", 500_000, || {
        let p = ordered_pair(black_box(&party_b), black_box(&party_a));
        black_box(p);
    });

    let elem = digest_element(&cid, 0, &party_a, &party_b);
    assert!(!elem.is_empty());

    measure_median("participant::lthash::digest_element", 500_000, || {
        let e = digest_element(
            black_box(&cid),
            black_box(0),
            black_box(&party_a),
            black_box(&party_b),
        );
        black_box(e);
    });

    let mut acc = LtHash16::empty();
    acc.add(&elem);
    let commit = commitment_digest(&acc);
    assert_eq!(commit.len(), 34);

    measure_median("participant::lthash::LtHash16::add", 50_000, || {
        let mut h = LtHash16::empty();
        h.add(black_box(&elem));
        black_box(h);
    });

    measure_median("participant::lthash::commitment_digest", 100_000, || {
        let d = commitment_digest(black_box(&acc));
        black_box(d);
    });
}

#[test]
fn bench_participant_contract_id_hotpath() {
    let vpd_salt = [0x42u8; 32];
    let submission_seed = [0x11u8; 32];
    let node_seed = [0x22u8; 32];
    let view_pos = vec![vec![true, false, true], vec![false, true]];
    let sync_id = format!("global-domain::1220{}", "ff".repeat(32));
    let participant_id = format!("PAR::participant1::1220{}", "ee".repeat(32));
    let parties = vec![
        format!("DSO::1220{}", "dd".repeat(32)),
        format!("alice::1220{}", "aa".repeat(32)),
        format!("bob::1220{}", "bb".repeat(32)),
    ];

    let salt_inputs = SaltInputs {
        view_participant_data_salt: &vpd_salt,
        create_index: 3,
        view_position: &view_pos,
        transaction_uuid: "00000000-0000-0000-0000-0000000000aa",
        synchronizer_id: &sync_id,
        mediator: "MGR::0",
    };

    let salt = contract_salt(&salt_inputs);
    let tx_seed = derive_transaction_seed(&submission_seed, &participant_id, 1_732_900_000_000_000);
    let disc = derive_contract_discriminator(&node_seed, 1_732_900_000_000_000, &parties);
    assert_ne!(salt, tx_seed);
    assert_ne!(salt, disc);

    measure_median("participant::contract_id::contract_salt", 100_000, || {
        let s = contract_salt(black_box(&salt_inputs));
        black_box(s);
    });

    measure_median("participant::contract_id::derive_tx_seed", 100_000, || {
        let s = derive_transaction_seed(
            black_box(&submission_seed),
            black_box(&participant_id),
            black_box(1_732_900_000_000_000),
        );
        black_box(s);
    });

    measure_median(
        "participant::contract_id::derive_discriminator",
        100_000,
        || {
            let d = derive_contract_discriminator(
                black_box(&node_seed),
                black_box(1_732_900_000_000_000),
                black_box(&parties),
            );
            black_box(d);
        },
    );

    let record = HashValue::Record {
        module: vec!["Splice".to_string(), "Amulet".to_string()],
        name: vec!["Amulet".to_string()],
        fields: vec![
            ("dso".to_string(), HashValue::Party(parties[0].clone())),
            ("owner".to_string(), HashValue::Party(parties[1].clone())),
            (
                "amount".to_string(),
                HashValue::Numeric(125_000_000_000_000),
            ),
            ("rate".to_string(), HashValue::Numeric(-50_000)),
            ("round".to_string(), HashValue::Int64(4200)),
            ("memo".to_string(), HashValue::Optional(None)),
        ],
    };

    let template_module = vec!["Splice".to_string(), "Amulet".to_string()];
    let template_name = vec!["Amulet".to_string()];
    let chash = lf_contract_hash("splice-amulet", &template_module, &template_name, &record);
    let sigs = vec![parties[0].clone(), parties[1].clone()];
    let uni = unicum(
        &salt,
        &UnicumInputs {
            created_at_micros: 1_732_900_000_500_000,
            signatories: &sigs,
            stakeholders: &parties,
            key: None,
            contract_hash: &chash,
        },
    );
    assert_ne!(uni, chash);

    measure_median(
        "participant::contract_id::lf_contract_hash",
        100_000,
        || {
            let h = lf_contract_hash(
                black_box("splice-amulet"),
                black_box(&template_module),
                black_box(&template_name),
                black_box(&record),
            );
            black_box(h);
        },
    );

    measure_median("participant::contract_id::unicum", 100_000, || {
        let u = unicum(
            black_box(&salt),
            black_box(&UnicumInputs {
                created_at_micros: 1_732_900_000_500_000,
                signatories: &sigs,
                stakeholders: &parties,
                key: None,
                contract_hash: &chash,
            }),
        );
        black_box(u);
    });
}
