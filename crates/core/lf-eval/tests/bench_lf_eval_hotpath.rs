#![allow(clippy::unwrap_used, reason = "integration benchmark")]

use std::hint::black_box;
use std::time::{Duration, Instant};

use lf_eval::typed_json::{
    format_numeric, format_timestamp, format_timestamp_micros, format_timestamp_trimmed,
};
use lf_eval::{compare_values, parse_numeric, render_numeric, values_equal, CtorRank, List, Value};

fn measure_median(name: &str, iters: u64, mut f: impl FnMut()) {
    #[cfg(debug_assertions)]
    let iters = (iters / 200).max(10);
    // Warmup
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

fn sample_record(amount: i128, tag: &str) -> Value {
    Value::Record {
        tycon: Some("Splice.Amulet:Amulet".to_string()),
        fields: vec![
            (
                "dso".to_string(),
                Value::Party(
                    "DSO::1220aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        .to_string(),
                ),
            ),
            (
                "owner".to_string(),
                Value::Party(
                    "alice::1220bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                        .to_string(),
                ),
            ),
            (
                "amount".to_string(),
                Value::Record {
                    tycon: Some("Splice.Fees:ExpiringAmount".to_string()),
                    fields: vec![
                        (
                            "initialAmount".to_string(),
                            Value::Numeric {
                                coeff: amount,
                                scale: 10,
                            },
                        ),
                        ("createdAt".to_string(), Value::Int64(12345)),
                        (
                            "ratePerRound".to_string(),
                            Value::Numeric {
                                coeff: 10_000,
                                scale: 10,
                            },
                        ),
                    ],
                },
            ),
            (
                "memo".to_string(),
                Value::Optional(Some(Box::new(Value::Text(tag.to_string())))),
            ),
            (
                "tags".to_string(),
                Value::List(List::from(vec![
                    Value::Text("alpha".to_string()),
                    Value::Text("beta".to_string()),
                    Value::Text("gamma".to_string()),
                    Value::Text(tag.to_string()),
                ])),
            ),
            (
                "status".to_string(),
                Value::Enum {
                    tycon: Some("Main:Status".to_string()),
                    constructor: "Active".to_string(),
                    rank: CtorRank::known(0),
                },
            ),
        ],
    }
}

#[test]
fn bench_lf_eval_value_order_and_equality() {
    let int_a = Value::Int64(1_000_000_007);
    let int_b = Value::Int64(1_000_000_009);
    let num_a = Value::Numeric {
        coeff: 123_456_789_012_345,
        scale: 10,
    };
    let num_b = Value::Numeric {
        coeff: 123_456_789_012_346,
        scale: 10,
    };
    let party_a = Value::Party(
        "alice::1220aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
    );
    let party_b = Value::Party(
        "bob::1220bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
    );

    assert_eq!(
        compare_values(&int_a, &int_b).unwrap(),
        std::cmp::Ordering::Less
    );
    assert_eq!(
        compare_values(&num_a, &num_b).unwrap(),
        std::cmp::Ordering::Less
    );
    assert!(values_equal(&int_a, &int_a).unwrap());
    assert!(!values_equal(&party_a, &party_b).unwrap());

    measure_median("lf_eval::compare_values(scalars)", 500_000, || {
        let r1 = compare_values(black_box(&int_a), black_box(&int_b)).unwrap();
        let r2 = compare_values(black_box(&num_a), black_box(&num_b)).unwrap();
        let r3 = compare_values(black_box(&party_a), black_box(&party_b)).unwrap();
        black_box((r1, r2, r3));
    });

    measure_median("lf_eval::values_equal(scalars)", 500_000, || {
        let r1 = values_equal(black_box(&int_a), black_box(&int_a)).unwrap();
        let r2 = values_equal(black_box(&num_a), black_box(&num_b)).unwrap();
        let r3 = values_equal(black_box(&party_a), black_box(&party_a)).unwrap();
        black_box((r1, r2, r3));
    });

    let rec_a = sample_record(500_000_000_000, "tx-0001");
    let rec_b = sample_record(500_000_000_000, "tx-0002");
    let rec_eq = sample_record(500_000_000_000, "tx-0001");

    assert_eq!(
        compare_values(&rec_a, &rec_b).unwrap(),
        std::cmp::Ordering::Less
    );
    assert!(values_equal(&rec_a, &rec_eq).unwrap());

    measure_median("lf_eval::compare_values(nested_record)", 100_000, || {
        let r = compare_values(black_box(&rec_a), black_box(&rec_b)).unwrap();
        black_box(r);
    });

    measure_median("lf_eval::values_equal(nested_record)", 100_000, || {
        let r = values_equal(black_box(&rec_a), black_box(&rec_eq)).unwrap();
        black_box(r);
    });

    let list_16 = Value::List(List::from((0..16).map(Value::Int64).collect::<Vec<_>>()));
    let list_17 = Value::List(List::from((0..17).map(Value::Int64).collect::<Vec<_>>()));
    assert!(!values_equal(&list_16, &list_17).unwrap());

    measure_median("lf_eval::values_equal(list_len_mismatch)", 500_000, || {
        let r = values_equal(black_box(&list_16), black_box(&list_17)).unwrap();
        black_box(r);
    });
}

#[test]
fn bench_lf_eval_numeric_and_timestamp_codecs() {
    let numeric_inputs = [
        "1234567890.1234567890",
        "-0.0000004200",
        "0.0000000000",
        "999999999999999999.0000000001",
    ];
    let parsed: Vec<(i128, u8)> = numeric_inputs
        .iter()
        .map(|s| parse_numeric(s).unwrap())
        .collect();
    assert_eq!(
        render_numeric(parsed[0].0, parsed[0].1),
        "1234567890.1234567890"
    );
    assert_eq!(render_numeric(parsed[1].0, parsed[1].1), "-0.0000004200");

    measure_median("lf_eval::parse_numeric(4x)", 200_000, || {
        for s in &numeric_inputs {
            black_box(parse_numeric(black_box(s)).unwrap());
        }
    });

    measure_median("lf_eval::render_numeric(4x)", 200_000, || {
        for &(c, sc) in &parsed {
            black_box(render_numeric(black_box(c), black_box(sc)));
        }
    });

    measure_median("lf_eval::typed_json::format_numeric(4x)", 200_000, || {
        for &(c, sc) in &parsed {
            black_box(format_numeric(black_box(c), black_box(sc)));
        }
    });

    let ts_samples = [
        1_732_900_000_000_000i64,
        1_732_900_000_123_000i64,
        1_732_900_000_539_370i64,
    ];
    assert_eq!(format_timestamp(ts_samples[0]), "2024-11-29T17:06:40Z");
    assert_eq!(
        format_timestamp_micros(ts_samples[1]),
        "2024-11-29T17:06:40.123000Z"
    );
    assert_eq!(
        format_timestamp_trimmed(ts_samples[2]),
        "2024-11-29T17:06:40.53937Z"
    );

    measure_median("lf_eval::typed_json::format_timestamp(3x)", 200_000, || {
        for &ts in &ts_samples {
            black_box(format_timestamp(black_box(ts)));
            black_box(format_timestamp_micros(black_box(ts)));
            black_box(format_timestamp_trimmed(black_box(ts)));
        }
    });
}
