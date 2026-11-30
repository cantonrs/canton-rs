//! Property-based tests for `Numeric` / `BigNumeric` arithmetic (U-10) and `Value` total
//! ordering, structural equality, and rendering determinism (U-6, U-10).
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::cmp::Ordering;

use lf_eval::{
    compare_values, div_numeric, mul_numeric, parse_numeric, render, render_numeric, rescale,
    values_equal, BigNumericValue, BuiltinError, CtorRank, EvalError, List, RoundingMode, Value,
};
use num_bigint::BigInt;
use proptest::prelude::*;

/// Maximum magnitude of a Daml `Numeric` (`10^38 - 1`).
const MAX_NUMERIC_ABS: i128 = 99_999_999_999_999_999_999_999_999_999_999_999_999;

fn bignumeric_strategy() -> impl Strategy<Value = BigNumericValue> {
    (-10_000_000_000i128..=10_000_000_000i128, -20i64..=20i64).prop_map(|(coeff, scale)| {
        BigNumericValue::from_scaled(BigInt::from(coeff), scale).unwrap()
    })
}

fn nonzero_bignumeric_strategy() -> impl Strategy<Value = BigNumericValue> {
    bignumeric_strategy().prop_filter("non-zero BigNumeric", |v| !v.is_zero())
}

/// Strategy for values of a fixed Daml type shape so every pair drawn from the same
/// `ValueKind` is mutually comparable under `compare_values` and `values_equal`.
#[derive(Debug, Clone, Copy)]
enum ValueKind {
    Int64,
    Text,
    Party,
    Bool,
    NumericScale4,
    BigNumeric,
    OptionalInt,
    ListInt,
    RecordPair,
    VariantAbc,
    EnumAbc,
    MapTextInt,
}

fn value_kind_strategy() -> impl Strategy<Value = ValueKind> {
    prop_oneof![
        Just(ValueKind::Int64),
        Just(ValueKind::Text),
        Just(ValueKind::Party),
        Just(ValueKind::Bool),
        Just(ValueKind::NumericScale4),
        Just(ValueKind::BigNumeric),
        Just(ValueKind::OptionalInt),
        Just(ValueKind::ListInt),
        Just(ValueKind::RecordPair),
        Just(ValueKind::VariantAbc),
        Just(ValueKind::EnumAbc),
        Just(ValueKind::MapTextInt),
    ]
}

fn value_of_kind(kind: ValueKind) -> BoxedStrategy<Value> {
    match kind {
        ValueKind::Int64 => any::<i64>().prop_map(Value::Int64).boxed(),
        ValueKind::Text => "[a-zA-Z0-9_ ]{0,16}".prop_map(Value::Text).boxed(),
        ValueKind::Party => "[a-z]{1,8}::1220[0-9a-f]{4}".prop_map(Value::Party).boxed(),
        ValueKind::Bool => any::<bool>().prop_map(Value::Bool).boxed(),
        ValueKind::NumericScale4 => (-1_000_000_000i128..=1_000_000_000i128)
            .prop_map(|coeff| Value::Numeric { coeff, scale: 4 })
            .boxed(),
        ValueKind::BigNumeric => bignumeric_strategy().prop_map(Value::BigNumeric).boxed(),
        ValueKind::OptionalInt => prop::option::of(any::<i64>())
            .prop_map(|opt| Value::Optional(opt.map(|n| Box::new(Value::Int64(n)))))
            .boxed(),
        ValueKind::ListInt => prop::collection::vec(any::<i64>(), 0..8)
            .prop_map(|xs| {
                Value::List(List::from(
                    xs.into_iter().map(Value::Int64).collect::<Vec<_>>(),
                ))
            })
            .boxed(),
        ValueKind::RecordPair => (any::<i64>(), "[a-z]{0,8}")
            .prop_map(|(n, s)| Value::Record {
                tycon: Some("M:Pair".into()),
                fields: vec![("a".into(), Value::Int64(n)), ("b".into(), Value::Text(s))],
            })
            .boxed(),
        ValueKind::VariantAbc => (0u32..3, any::<i64>())
            .prop_map(|(rank, n)| {
                let ctor = match rank {
                    0 => "Alpha",
                    1 => "Beta",
                    _ => "Gamma",
                };
                Value::Variant {
                    tycon: Some("M:V".into()),
                    constructor: ctor.into(),
                    rank: CtorRank::known(rank),
                    value: Box::new(Value::Int64(n)),
                }
            })
            .boxed(),
        ValueKind::EnumAbc => (0u32..3)
            .prop_map(|rank| {
                let ctor = match rank {
                    0 => "E0",
                    1 => "E1",
                    _ => "E2",
                };
                Value::Enum {
                    tycon: Some("M:E".into()),
                    constructor: ctor.into(),
                    rank: CtorRank::known(rank),
                }
            })
            .boxed(),
        ValueKind::MapTextInt => prop::collection::btree_map("[a-z]{1,6}", any::<i64>(), 0..6)
            .prop_map(|map| {
                Value::Map(
                    map.into_iter()
                        .map(|(k, v)| (Value::Text(k), Value::Int64(v)))
                        .collect(),
                )
            })
            .boxed(),
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 128,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// U-10: `BigNumericValue` normalization strips trailing zeros, canonicalizes zero to `(0, 0)`,
    /// round-trips signed LE bytes, and produces deterministic plain/unscaled decimal strings.
    #[test]
    fn bignumeric_normalization_and_byte_roundtrip(
        coeff in -10_000_000_000i128..=10_000_000_000i128,
        scale in -200i64..=200i64,
        extra_zeros in 0u32..=8u32,
    ) {
        let v = BigNumericValue::from_scaled(BigInt::from(coeff), scale).unwrap();
        if coeff == 0 {
            prop_assert!(v.is_zero());
            prop_assert_eq!(v.scale, 0);
            prop_assert_eq!(v.to_plain_string(), "0");
            prop_assert_eq!(v.to_unscaled_string(), "0.0");
        } else {
            prop_assert!(!v.is_zero());
            prop_assert_ne!(&v.coeff % 10u8, BigInt::ZERO, "trailing zeros must be stripped");
            prop_assert!(v.scale <= 32_768);
            prop_assert!(v.precision() - v.scale() <= 32_768);
            prop_assert!(v.to_unscaled_string().contains('.'));
        }

        // Scaling both numerator and scale by 10^extra_zeros yields identical normalized BigNumeric.
        let scaled_coeff = BigInt::from(coeff) * BigInt::from(10u8).pow(extra_zeros);
        let v_scaled = BigNumericValue::from_scaled(scaled_coeff, scale + i64::from(extra_zeros)).unwrap();
        prop_assert_eq!(&v, &v_scaled);
        prop_assert_eq!(v.cmp_value(&v_scaled), Ordering::Equal);

        // Signed little-endian byte roundtrip.
        let (bytes, s) = v.to_signed_bytes_le();
        let decoded = BigNumericValue::from_signed_bytes_le(&bytes, s).unwrap();
        prop_assert_eq!(decoded, v);
    }

    /// U-10: `BigNumericValue` satisfies commutative ring axioms, shift roundtrip, and total order
    /// compatibility with subtraction.
    #[test]
    fn bignumeric_ring_and_order_axioms(
        a in bignumeric_strategy(),
        b in bignumeric_strategy(),
        c in bignumeric_strategy(),
        shift in -20i64..=20i64,
    ) {
        let zero = BigNumericValue::zero();
        let one = BigNumericValue::from_scaled(BigInt::from(1), 0).unwrap();

        // Commutativity
        prop_assert_eq!(a.add(&b).unwrap(), b.add(&a).unwrap());
        prop_assert_eq!(a.mul(&b).unwrap(), b.mul(&a).unwrap());

        // Associativity
        prop_assert_eq!(
            a.add(&b).unwrap().add(&c).unwrap(),
            a.add(&b.add(&c).unwrap()).unwrap()
        );
        prop_assert_eq!(
            a.mul(&b).unwrap().mul(&c).unwrap(),
            a.mul(&b.mul(&c).unwrap()).unwrap()
        );

        // Identities and additive inverse
        prop_assert_eq!(&a.add(&zero).unwrap(), &a);
        prop_assert_eq!(&a.sub(&a).unwrap(), &zero);
        prop_assert_eq!(&a.add(&b).unwrap().sub(&b).unwrap(), &a);
        prop_assert_eq!(&a.mul(&zero).unwrap(), &zero);
        prop_assert_eq!(&a.mul(&one).unwrap(), &a);

        // Distributivity
        prop_assert_eq!(
            a.mul(&b.add(&c).unwrap()).unwrap(),
            a.mul(&b).unwrap().add(&a.mul(&c).unwrap()).unwrap()
        );

        // Shift roundtrip
        let shifted = a.shift_right(shift).unwrap();
        prop_assert_eq!(&shifted.shift_right(-shift).unwrap(), &a);

        // Order axioms + subtraction compatibility
        prop_assert_eq!(a.cmp_value(&a), Ordering::Equal);
        prop_assert_eq!(a.cmp_value(&b), b.cmp_value(&a).reverse());
        prop_assert_eq!(a.cmp_value(&b), a.sub(&b).unwrap().cmp_value(&zero));
    }

    /// U-10: `BigNumericValue::div` enforces division-by-zero rejection, exact inverse under
    /// `ROUND_UNNECESSARY` (rm=7), and exact rounding-mode ordering inequalities across all signs.
    #[test]
    fn bignumeric_div_rounding_modes_and_exact_inverses(
        a in bignumeric_strategy(),
        b in nonzero_bignumeric_strategy(),
        target_scale in -10i64..=10i64,
    ) {
        let zero = BigNumericValue::zero();
        // Division by zero always fails with EvalError::Arithmetic.
        prop_assert!(matches!(a.div(&zero, target_scale, 6), Err(EvalError::Arithmetic(_))));
        // Invalid rounding mode or out-of-range scale fails.
        prop_assert!(matches!(a.div(&b, target_scale, 8), Err(EvalError::Arithmetic(_))));
        prop_assert!(matches!(a.div(&b, 40_000, 6), Err(EvalError::Arithmetic(_))));

        // Exact inverse: (a * b) / b == a under ROUND_UNNECESSARY (rm=7) at a's scale.
        let prod = a.mul(&b).unwrap();
        let exact = prod.div(&b, a.scale(), 7).unwrap();
        prop_assert_eq!(&exact, &a);

        // Evaluate all 7 rounding modes (0=UP, 1=DOWN, 2=CEILING, 3=FLOOR, 4=HALF_UP, 5=HALF_DOWN, 6=HALF_EVEN).
        let r_up = a.div(&b, target_scale, 0).unwrap();
        let r_down = a.div(&b, target_scale, 1).unwrap();
        let r_ceil = a.div(&b, target_scale, 2).unwrap();
        let r_floor = a.div(&b, target_scale, 3).unwrap();
        let r_half_up = a.div(&b, target_scale, 4).unwrap();
        let r_half_down = a.div(&b, target_scale, 5).unwrap();
        let r_half_even = a.div(&b, target_scale, 6).unwrap();

        // Universal: FLOOR <= {DOWN, HALF_DOWN, HALF_EVEN, HALF_UP, UP} <= CEILING.
        for r in [&r_down, &r_half_down, &r_half_even, &r_half_up, &r_up] {
            prop_assert!(r_floor.cmp_value(r) != Ordering::Greater);
            prop_assert!(r.cmp_value(&r_ceil) != Ordering::Greater);
        }

        // Sign-specific monotonicity:
        let non_negative = (a.coeff >= BigInt::ZERO && b.coeff > BigInt::ZERO)
            || (a.coeff <= BigInt::ZERO && b.coeff < BigInt::ZERO);
        if non_negative {
            prop_assert_eq!(&r_floor, &r_down);
            prop_assert_eq!(&r_ceil, &r_up);
            prop_assert!(r_down.cmp_value(&r_half_down) != Ordering::Greater);
            prop_assert!(r_half_down.cmp_value(&r_half_even) != Ordering::Greater);
            prop_assert!(r_half_even.cmp_value(&r_half_up) != Ordering::Greater);
            prop_assert!(r_half_up.cmp_value(&r_up) != Ordering::Greater);
        } else {
            prop_assert_eq!(&r_floor, &r_up);
            prop_assert_eq!(&r_ceil, &r_down);
            prop_assert!(r_up.cmp_value(&r_half_up) != Ordering::Greater);
            prop_assert!(r_half_up.cmp_value(&r_half_even) != Ordering::Greater);
            prop_assert!(r_half_even.cmp_value(&r_half_down) != Ordering::Greater);
            prop_assert!(r_half_down.cmp_value(&r_down) != Ordering::Greater);
        }

        // ROUND_UNNECESSARY (rm=7) succeeds iff r_floor == r_ceil (exact at target_scale).
        let exact_res = a.div(&b, target_scale, 7);
        if r_floor == r_ceil {
            let q = exact_res.unwrap();
            prop_assert_eq!(q.mul(&b).unwrap(), a);
        } else {
            prop_assert!(matches!(exact_res, Err(EvalError::Arithmetic(_))));
        }
    }

    /// U-10: `Numeric` render/parse roundtrip, `BigNumericValue` conversion roundtrip, and
    /// cross-consistency between `mul_numeric`/`div_numeric`/`rescale` and `BigNumericValue`.
    #[test]
    fn numeric_parse_render_and_bignumeric_cross_check(
        c1 in -1_000_000_000i128..=1_000_000_000i128,
        s1 in 0u8..=10u8,
        c2 in -1_000_000_000i128..=1_000_000_000i128,
        s2 in 0u8..=10u8,
        target_scale in 0u8..=10u8,
    ) {
        // Render -> parse roundtrip for arbitrary Numeric.
        let rendered = render_numeric(c1, s1);
        let parsed = parse_numeric(&rendered).unwrap();
        prop_assert_eq!(parsed, (c1, s1));

        // Numeric <-> BigNumeric roundtrip.
        let bn1 = BigNumericValue::from_numeric(c1, s1).unwrap();
        prop_assert_eq!(bn1.to_numeric(s1).unwrap(), c1);

        // Rescale up then down by exact factor preserves value.
        if s1 <= 10 {
            let up = rescale(c1, s1, s1 + 4, RoundingMode::HalfEven).unwrap();
            let back = rescale(up, s1 + 4, s1, RoundingMode::HalfEven).unwrap();
            prop_assert_eq!(back, c1);
        }

        // Cross-check `mul_numeric(..., HalfEven)` against `BigNumericValue::mul` + `div(1, target_scale, 6)`.
        let bn2 = BigNumericValue::from_numeric(c2, s2).unwrap();
        let one = BigNumericValue::from_scaled(BigInt::from(1), 0).unwrap();
        if let Ok(mul_res) = mul_numeric(c1, s1, c2, s2, target_scale, RoundingMode::HalfEven) {
            if mul_res.abs() <= MAX_NUMERIC_ABS {
                let bn_mul = bn1
                    .mul(&bn2)
                    .unwrap()
                    .div(&one, i64::from(target_scale), 6)
                    .unwrap()
                    .to_numeric(target_scale)
                    .unwrap();
                prop_assert_eq!(mul_res, bn_mul);
            }
        }

        // Cross-check `div_numeric(..., HalfEven)` against `BigNumericValue::div(..., rm=6)`.
        if c2 == 0 {
            prop_assert_eq!(
                div_numeric(c1, s1, 0, s2, target_scale, RoundingMode::HalfEven),
                Err(BuiltinError::DivisionByZero)
            );
        } else if let Ok(div_res) = div_numeric(c1, s1, c2, s2, target_scale, RoundingMode::HalfEven) {
            if div_res.abs() <= MAX_NUMERIC_ABS {
                let bn_div = bn1
                    .div(&bn2, i64::from(target_scale), 6)
                    .unwrap()
                    .to_numeric(target_scale)
                    .unwrap();
                prop_assert_eq!(div_res, bn_div);
            }
        }
    }

    /// U-6 / U-10: `compare_values` and `values_equal` form a strict, deterministic total order
    /// across all comparable Daml `Value` kinds (reflexive, antisymmetric, transitive, consistent
    /// with `values_equal`, deterministic `render`).
    #[test]
    fn value_total_order_equality_and_render_determinism(
        (a, b, c) in value_kind_strategy().prop_flat_map(|k| (value_of_kind(k), value_of_kind(k), value_of_kind(k))),
    ) {
        // Reflexivity
        prop_assert_eq!(compare_values(&a, &a).unwrap(), Ordering::Equal);
        prop_assert!(values_equal(&a, &a).unwrap());

        // Antisymmetry
        let ab = compare_values(&a, &b).unwrap();
        let ba = compare_values(&b, &a).unwrap();
        prop_assert_eq!(ab, ba.reverse());

        // Equality consistency
        prop_assert_eq!(values_equal(&a, &b).unwrap(), ab == Ordering::Equal);
        prop_assert_eq!(values_equal(&b, &a).unwrap(), ab == Ordering::Equal);

        // Transitivity
        let bc = compare_values(&b, &c).unwrap();
        let ac = compare_values(&a, &c).unwrap();
        if ab != Ordering::Greater && bc != Ordering::Greater {
            prop_assert!(ac != Ordering::Greater, "transitivity violated: a<=b and b<=c but a>c");
        }
        if ab != Ordering::Less && bc != Ordering::Less {
            prop_assert!(ac != Ordering::Less, "transitivity violated: a>=b and b>=c but a<c");
        }

        // Determinism of `render` for every value shape `render` supports.
        if let Ok(ra) = render(&a) {
            prop_assert_eq!(&ra, &render(&a).unwrap());
            if ab == Ordering::Equal && !matches!(a, Value::Numeric { .. }) {
                // Equal normalized values render identically.
                prop_assert_eq!(ra, render(&b).unwrap());
            }
        }
    }

    /// U-10: `compare_values` rejects comparing `Value::Numeric` of different scales (never
    /// comparing raw unscaled coefficients across scales), and `values_equal` ignores `CtorRank`
    /// when constructor names match.
    #[test]
    fn numeric_scale_mismatch_rejected_and_ctor_rank_ignored_for_eq(
        c1 in -1_000_000i128..=1_000_000i128,
        c2 in -1_000_000i128..=1_000_000i128,
        s1 in 0u8..=10u8,
        s2 in 0u8..=10u8,
        rank in 0u32..5u32,
    ) {
        if s1 != s2 {
            let v1 = Value::Numeric { coeff: c1, scale: s1 };
            let v2 = Value::Numeric { coeff: c2, scale: s2 };
            prop_assert!(compare_values(&v1, &v2).is_err(), "cross-scale Numeric comparison must fail");
        }

        let ranked = Value::Enum {
            tycon: Some("M:E".into()),
            constructor: "Same".into(),
            rank: CtorRank::known(rank),
        };
        let unranked = Value::Enum {
            tycon: Some("M:E".into()),
            constructor: "Same".into(),
            rank: CtorRank(None),
        };
        prop_assert!(values_equal(&ranked, &unranked).unwrap());
        prop_assert_eq!(compare_values(&ranked, &unranked).unwrap(), Ordering::Equal);
    }
}
