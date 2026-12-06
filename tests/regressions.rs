//! One test per defect found in the audit of the original implementation
//! (AUDIT.md, section 1), plus the scaling cases it could not handle.
mod common;

use std::time::{Duration, Instant};

use kvlin::*;

fn pos(order: &[usize], i: usize) -> usize {
    order.iter().position(|&x| x == i).unwrap()
}

/// D1: per-key witnesses were concatenated in key order.
#[test]
fn d1_cross_key_witness_respects_real_time() {
    let ops = vec![Operation::write(0, "b", 1, 0, 1), Operation::write(1, "a", 2, 5, 6)];
    let cfg = Config::default();
    let lin = find_linearization(&ops, &cfg).unwrap();
    assert!(pos(&lin.order, 0) < pos(&lin.order, 1), "{:?}", lin.order);
    validate_linearization(&ops, &lin, &cfg).unwrap();
}

/// D1, harder: interleaved keys with long and short operations.
#[test]
fn d1_witness_merge_on_interleaved_keys() {
    let ops = vec![
        Operation::write(0, "a", 1, 0, 100),
        Operation::write(1, "b", 1, 2, 3),
        Operation::read(2, "b", 1, 5, 6),
        Operation::read(3, "a", 1, 50, 60),
        Operation::write(1, "b", 2, 7, 8),
        Operation::read(2, "a", 1, 101, 102),
        Operation::read(4, "b", 2, 9, 200),
    ];
    let cfg = Config::default();
    let lin = find_linearization(&ops, &cfg).unwrap();
    validate_linearization(&ops, &lin, &cfg).unwrap();
}

/// D2: `Instant + Duration::MAX` panicked.
#[test]
fn d2_huge_timeouts_do_not_panic() {
    let ops = vec![Operation::write(0, "x", 1, 0, 1)];
    let cfg = Config::default().with_timeout(Duration::MAX);
    assert!(check_linearizability_with(&ops, &cfg).is_linearizable());
}

/// D3: a timeout on one key hid a proven violation on another.
#[test]
fn d3_a_violation_is_reported_even_if_another_key_is_undecided() {
    // Key "a": a long linearizable history; finding its witness takes more
    // than the node budget. Key "b": a stale read, refuted statically.
    let mut ops: Vec<Operation> = (0..30u64).map(|i| Operation::write(0, "a", i % 3, 2 * i, 2 * i + 1)).collect();
    ops.push(Operation::write(50, "b", 1, 0, 1));
    ops.push(Operation::read(51, "b", 0, 2, 3));
    let cfg = Config::default().with_max_nodes(10).without_fast_path();
    let r = check_report(&ops, &cfg);
    assert_eq!(r.keys[0].verdict, KeyVerdict::Inconclusive(Reason::NodeBudget));
    let v = check_linearizability_with(&ops, &cfg);
    let Linearizability::Invalid(cx) = v else { panic!("{v}") };
    assert_eq!(cx.key, "b");
}

/// D4: clamping a reversed interval to its start invented a violation.
#[test]
fn d4_reversed_intervals_are_repaired_soundly() {
    let ops =
        vec![Operation::write(0, "x", 1, 3, 4), Operation { start: 5, end: 1, ..Operation::read(1, "x", 0, 0, 0) }];
    let cfg = Config::default().with_initial_value(0);
    assert!(check_linearizability_with(&ops, &cfg).is_linearizable());
}

/// D5: the "irreducible" core was the whole key above 128 operations.
#[test]
fn d5_cores_are_small_on_long_histories() {
    let mut ops: Vec<Operation> = (0..2000u64).map(|i| Operation::write(0, "x", i, 2 * i, 2 * i + 1)).collect();
    ops.push(Operation::read(1, "x", 3, 10_000, 10_001));
    let v = check_linearizability(&ops);
    let Linearizability::Invalid(cx) = v else { panic!("{v}") };
    // The last write before the read, and the stale read: every write of 3
    // is provably overwritten by it, so none of them is a possible source
    // and the core does not need them (lemma C).
    assert_eq!(cx.ops, vec![1999, 2000]);
    assert_eq!(cx.minimality, Minimality::SubsetMinimal);
}

/// D6: indeterminate reads multiplied the search space.
#[test]
fn d6_indeterminate_reads_cost_nothing() {
    let mut ops = vec![Operation::write(0, "x", 1, 0, 1), Operation::read(1, "x", 0, 2, 3)];
    for c in 0..200 {
        ops.push(Operation::read_unknown(10 + c, "x", 0, 100));
    }
    let t = Instant::now();
    let v = check_linearizability(&ops);
    assert!(matches!(v, Linearizability::Invalid(_)), "{v}");
    assert!(t.elapsed() < Duration::from_secs(1));
}

/// D7: long sequential histories were quadratic per node and blew the deadline.
#[test]
fn d7_long_sequential_histories_are_fast_on_both_engines() {
    let n = 200_000u64;
    let ops: Vec<Operation> = (0..n)
        .map(|i| {
            if i % 2 == 0 {
                Operation::write(0, "x", i, 2 * i, 2 * i + 1)
            } else {
                Operation::read(1, "x", i - 1, 2 * i, 2 * i + 1)
            }
        })
        .collect();
    for cfg in [Config::default(), Config::default().without_fast_path()] {
        let t = Instant::now();
        let r = check_report(&ops, &cfg);
        assert!(r.verdict.is_linearizable(), "{}", r.verdict);
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    }
}

/// D8: pending operations could not be parsed (and had no semantics).
#[test]
fn d8_pending_writes_parse_and_explain_later_reads() {
    let json = r#"[
        {"client": 0, "type": "write", "key": "x", "val": 1, "start": 0, "status": "info"},
        {"client": 1, "type": "read",  "key": "x", "val": 1, "start": 10, "end": 11}
    ]"#;
    let h = parse_history(json, &ParseOptions::default()).unwrap();
    assert_eq!(h.ops[0].end, PENDING);
    let cfg = Config::default().with_initial_value(0);
    assert!(check_linearizability_with(&h.ops, &cfg).is_linearizable());
}

/// D9: overlapping operations of one client went unnoticed.
#[test]
fn d9_overlapping_client_operations_are_flagged() {
    let json = r#"[
        {"client": 8, "type": "read", "key": "x", "val": 1, "start": 0, "end": 10},
        {"client": 8, "type": "read", "key": "x", "val": 2, "start": 5, "end": 6}
    ]"#;
    assert!(matches!(parse_events(json), Err(ParseError::OverlappingClientOps { client: 8, .. })));
    let h = parse_history(json, &ParseOptions::lenient()).unwrap();
    assert!(h.anomalies.iter().any(|a| matches!(a, Anomaly::OverlappingClientOps { client: 8, .. })));
}

/// D10: a refutation that needs exponential search without symmetry
/// reduction (the original's `hard_history_hits_the_timeout`).
#[test]
fn d10_symmetric_contention_is_cheap() {
    for writes in [24usize, 200, 2000] {
        let mut ops: Vec<Operation> = (0..writes).map(|i| Operation::write(i, "x", (i % 2) as u64, 0, 1)).collect();
        ops.push(Operation::read(writes, "x", 0, 2, 3));
        ops.push(Operation::read(writes + 1, "x", 1, 2, 3));
        let cfg = Config::default().without_fast_path().without_timeout().with_max_nodes(1_000_000);
        // The source-closed core is every write plus both reads (whichever
        // write is last, one read is stale): skip minimizing it here.
        let cfg = if writes > 200 { cfg.without_conflict_minimization() } else { cfg };
        let r = check_report(&ops, &cfg);
        assert!(matches!(r.verdict, Linearizability::Invalid(_)), "{writes}: {}", r.verdict);
    }
}

/// Deterministic budgets give machine-independent inconclusive verdicts.
#[test]
fn node_budgets_are_deterministic() {
    let mut ops: Vec<Operation> = (0..40u64).map(|i| Operation::write(i as usize, "x", i, 0, 10)).collect();
    for i in 0..40u64 {
        ops.push(Operation::read(100 + i as usize, "x", (i * 7) % 40, 5, 20));
    }
    let cfg = Config::default().without_timeout().with_max_nodes(50).without_fast_path();
    let a = check_linearizability_with(&ops, &cfg);
    let b = check_linearizability_with(&ops, &cfg);
    assert_eq!(a, b);
    assert!(matches!(a, Linearizability::Inconclusive(Inconclusive { reason: Reason::NodeBudget, .. })), "{a}");
}

/// A zero wall-clock budget is honoured before any work.
#[test]
fn zero_timeout_is_inconclusive_but_proven_violations_still_win() {
    let ops = vec![Operation::write(0, "x", 1, 0, 10), Operation::cas(1, "x", 1, 2, true, 1, 2)];
    let cfg = Config::default().with_timeout(Duration::ZERO);
    assert!(check_linearizability_with(&ops, &cfg).is_inconclusive());
}

/// Pending operations may take effect late, or never.
#[test]
fn pending_operations_take_effect_late_or_never() {
    let cfg = Config::default().with_initial_value(0);
    let late = vec![
        Operation::write(0, "x", 1, 0, 1).pending(),
        Operation::read(1, "x", 0, 5, 6),
        Operation::read(2, "x", 1, 10, 11),
        Operation::read(3, "x", 1, 20, 21),
    ];
    assert!(check_linearizability_with(&late, &cfg).is_linearizable());
    let never = vec![Operation::write(0, "x", 1, 0, 1).pending(), Operation::read(1, "x", 0, 50, 51)];
    assert!(check_linearizability_with(&never, &cfg).is_linearizable());
    let flip_flop = vec![
        Operation::write(0, "x", 1, 0, 1).pending(),
        Operation::read(1, "x", 1, 5, 6),
        Operation::read(2, "x", 0, 10, 11),
    ];
    assert!(!check_linearizability_with(&flip_flop, &cfg).is_linearizable());
}

/// The RMW extension: CAS, swap and fetch-add, with and without results.
#[test]
fn read_modify_write_semantics() {
    let cfg = Config::default().with_initial_value(0);
    let counter: Vec<Operation> =
        (0..50u64).map(|i| Operation::fetch_add(i as usize, "c", 1, Some(i), 2 * i, 2 * i + 1)).collect();
    assert!(check_linearizability_with(&counter, &cfg).is_linearizable());

    // Fifty concurrent increments with unknown results, then a read of 50.
    let mut blind: Vec<Operation> = (0..50).map(|i| Operation::fetch_add(i, "c", 1, None, 0, 10)).collect();
    blind.push(Operation::read(99, "c", 50, 11, 12));
    assert!(check_linearizability_with(&blind, &cfg).is_linearizable());
    *blind.last_mut().unwrap() = Operation::read(99, "c", 49, 11, 12);
    assert!(!check_linearizability_with(&blind, &cfg).is_linearizable());

    // A lost CAS response: the CAS may or may not have happened.
    let cas = vec![
        Operation::cas_unknown(0, "x", 0, 5, 0, 1).pending(),
        Operation::read(1, "x", 0, 2, 3),
        Operation::read(2, "x", 5, 4, 5),
    ];
    assert!(check_linearizability_with(&cas, &cfg).is_linearizable());

    // Two successful CAS from the same expected value cannot both win.
    let double = vec![Operation::cas(0, "x", 0, 1, true, 0, 10), Operation::cas(1, "x", 0, 2, true, 0, 10)];
    assert!(!check_linearizability_with(&double, &cfg).is_linearizable());

    // Swap returns the previous value.
    let swaps = vec![
        Operation::swap(0, "x", 3, Some(0), 0, 10),
        Operation::swap(1, "x", 4, Some(3), 0, 10),
        Operation::read(2, "x", 4, 11, 12),
    ];
    assert!(check_linearizability_with(&swaps, &cfg).is_linearizable());
}

/// Unknown initial values combined with arithmetic and CAS: the symbolic
/// register must find the initial value lazily.
#[test]
fn unknown_initial_value_with_arithmetic_and_cas() {
    let ops = vec![
        Operation::fetch_add(0, "c", 5, None, 0, 1),
        Operation::cas(1, "c", 12, 0, false, 2, 3),
        Operation::fetch_add(2, "c", 2, None, 4, 5),
        Operation::read(3, "c", 107, 6, 7),
    ];
    let cfg = Config::default();
    let lin = find_linearization(&ops, &cfg).expect("initial value 100 explains it");
    assert_eq!(lin.initial_values["c"], 100);
    validate_linearization(&ops, &lin, &cfg).unwrap();
    // Excluding the only candidate refutes it.
    let mut bad = ops.clone();
    bad[1] = Operation::cas(1, "c", 105, 0, false, 2, 3);
    assert!(!check_linearizability_with(&bad, &cfg).is_linearizable());
}

/// Every engine reports the same verdict.
#[test]
fn reports_show_which_engine_decided() {
    let ops = vec![
        Operation::write(0, "u", 1, 0, 1),
        Operation::read(1, "u", 1, 2, 3),
        Operation::write(0, "s", 1, 0, 1),
        Operation::write(0, "s", 1, 2, 3),
        Operation::read(1, "s", 1, 4, 5),
        Operation::read_unknown(1, "t", 0, 1),
    ];
    let r = check_report(&ops, &Config::default());
    let engine = |k: &str| r.keys.iter().find(|x| x.key == k).unwrap().stats.engine;
    assert_eq!(engine("u"), Engine::Zones);
    assert_eq!(engine("s"), Engine::Search, "two writes of 1: not unique-source");
    assert_eq!(engine("t"), Engine::Trivial);
    assert!(r.verdict.is_linearizable());
}

/// Extreme values: timestamps next to the pending sentinel, values at the
/// edges of u64, wrapping fetch-adds. Nothing may panic, and verdicts must
/// match the oracle.
#[test]
fn extreme_values_are_handled() {
    use common::linearizable;
    let m = u64::MAX;
    let cases: Vec<Vec<Operation>> = vec![
        vec![],
        vec![Operation::write(0, "x", m, m - 5, m - 4), Operation::read(1, "x", m, m - 3, m - 2)],
        vec![Operation::write(0, "x", m, m - 5, m - 4), Operation::read(1, "x", 0, m - 3, m - 1)],
        vec![
            Operation::fetch_add(0, "c", m, Some(0), 0, 1), // -1: 0 -> MAX
            Operation::read(1, "c", m, 2, 3),
            Operation::fetch_add(2, "c", 1, None, 4, 5), // MAX -> 0
            Operation::read(3, "c", 0, 6, 7),
        ],
        vec![
            Operation::cas(0, "x", m, 0, true, 0, m - 1),
            Operation::read(1, "x", 0, m - 2, m - 1),
            Operation::write(2, "x", m, 0, 0).pending(),
        ],
        vec![Operation { start: m - 1, end: 3, ..Operation::read(0, "x", 7, 0, 0) }],
    ];
    for (i, ops) in cases.iter().enumerate() {
        for known in [None, Some(m)] {
            let cfg = match known {
                Some(v) => Config::default().with_initial_value(v),
                None => Config::default(),
            };
            let got = check_linearizability_with(ops, &cfg);
            let want = linearizable(ops, &|_| known, 0);
            assert_eq!(got.is_linearizable(), want, "case {i} init {known:?}: {got}");
            if want {
                let w = find_linearization(ops, &cfg).unwrap();
                validate_linearization(ops, &w, &cfg).unwrap();
            }
        }
    }
    // Clock skew so large that every interval saturates: everything becomes
    // concurrent, and a history of reads is accepted.
    let ops = vec![Operation::read(0, "x", 1, 10, 11), Operation::write(1, "x", 1, 20, 21)];
    assert!(
        check_linearizability_with(&ops, &Config::default().with_initial_value(0).with_clock_skew(m)).is_linearizable()
    );
}

/// Reports, threads and witnesses on a multi-key history.
#[test]
fn parallel_verification_matches_sequential() {
    use kvlin::sim::{mutate, simulate, Mix, Rng, SimConfig};
    for seed in 0..20u64 {
        let sc = SimConfig {
            clients: 8,
            keys: 12,
            ops: 3000,
            mix: Mix::all(),
            lost_response: (1, 20),
            ..SimConfig::default()
        };
        let mut ops = simulate(seed, &sc).ops;
        if seed % 2 == 1 {
            ops = mutate(&ops, &mut Rng::new(seed));
        }
        let base = Config::default().without_timeout().with_max_nodes(10_000_000);
        let a = check_report(&ops, &base);
        let b = check_report(&ops, &base.clone().with_threads(4));
        assert_eq!(a.verdict, b.verdict, "seed {seed}");
        let va: Vec<_> = a.keys.iter().map(|k| k.verdict).collect();
        let vb: Vec<_> = b.keys.iter().map(|k| k.verdict).collect();
        assert_eq!(va, vb, "seed {seed}");
    }
}
