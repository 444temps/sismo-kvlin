//! Target A of kvlin 1.1 (AUDIT.md, sections 4.13 to 4.17 and 9.4): one
//! register under writes, CAS, swaps and fetch-adds, one response in four
//! lost, 5 000 operations.
//!
//! kvlin 1.0 leaves every test of this file undecided: the six workload
//! seeds exhaust the 1 GB state budget (they are linearizable, but the
//! search drowns in states that differ only by which pending writers were
//! spent), and the planted violations need an exhaustive refutation of
//! everything before them. Budgets here are deterministic (node counts, the
//! default memory budget, no wall clock).
mod common;

use kvlin::sim::{mutate, simulate, Mix, Rng, SimConfig};
use kvlin::*;

/// The workload of section 9.3, with 1 to 3 mutations, as in `probe.rs`.
fn mutated_full_mix(seed: u64) -> Vec<Operation> {
    let sc = SimConfig {
        clients: 16,
        ops: 5000,
        values: 4,
        mix: Mix::all(),
        lost_response: (1, 4),
        max_latency: 50,
        ..Default::default()
    };
    let mut rng = Rng::new(seed);
    let mut ops = simulate(seed, &sc).ops;
    for _ in 0..(1 + seed % 3) {
        ops = mutate(&ops, &mut rng);
    }
    ops
}

fn full_mix(seed: u64) -> Vec<Operation> {
    let sc = SimConfig {
        clients: 16,
        ops: 5000,
        values: 4,
        mix: Mix::all(),
        lost_response: (1, 4),
        max_latency: 50,
        ..Default::default()
    };
    simulate(seed, &sc).ops
}

const F: u64 = 1 << 40;
const G: u64 = (1 << 40) + 1000;

fn last_time(ops: &[Operation]) -> u64 {
    ops.iter().map(|o| if o.is_pending() { o.start } else { o.end }).max().unwrap()
}

/// A violation that no operation of the workload can repair: `F` and `G`
/// are fresh, and the increments of the workload cannot reach them.
fn planted(seed: u64, family: &str) -> Vec<Operation> {
    let mut ops = full_mix(seed);
    let k = "k0";
    match family {
        // After everything: two CAS from `F` both succeed, one `F` written.
        "tail" => {
            let t = last_time(&ops);
            ops.push(Operation::write(900, k, F, t + 10, t + 11));
            ops.push(Operation::cas(901, k, F, F + 1, true, t + 20, t + 30));
            ops.push(Operation::cas(902, k, F, F + 2, true, t + 20, t + 30));
        }
        // The same, in the middle of the history, under full contention.
        "mid" => {
            let t = last_time(&ops) / 2;
            ops.push(Operation::write(900, k, F, t, t + 1));
            ops.push(Operation::cas(901, k, F, F + 1, true, t + 2, t + 9));
            ops.push(Operation::cas(902, k, F, F + 2, true, t + 3, t + 8));
        }
        // A stale read in the middle: write F, then G, then read F.
        "stale" => {
            let t = last_time(&ops) / 2;
            ops.push(Operation::write(900, k, F, t, t + 1));
            ops.push(Operation::write(901, k, G, t + 2, t + 3));
            ops.push(Operation::read(902, k, F, t + 4, t + 5));
        }
        // Linearizable: the second CAS fails.
        "lin" => {
            let t = last_time(&ops);
            ops.push(Operation::write(900, k, F, t + 10, t + 11));
            ops.push(Operation::cas(901, k, F, F + 1, true, t + 20, t + 30));
            ops.push(Operation::cas(902, k, F, F + 2, false, t + 20, t + 30));
        }
        other => panic!("{other}"),
    }
    ops
}

fn cfg() -> Config {
    Config::default().with_initial_value(0).without_timeout().with_max_nodes(50_000_000)
}

/// The seeds that kvlin 1.0 leaves inconclusive (memory budget) on this
/// machine and in AUDIT.md 9.3 are linearizable: decided, with a witness
/// that the independent validators accept.
#[test]
fn previously_inconclusive_full_mix_seeds_are_decided() {
    for seed in [1u64, 8, 10, 16, 53, 54] {
        let ops = mutated_full_mix(seed);
        let c = cfg().without_conflict_minimization();
        let r = check_report(&ops, &c);
        assert!(r.verdict.is_linearizable(), "seed {seed}: {}", r.verdict);
        let lin = find_linearization(&ops, &c).expect("witness");
        validate_linearization(&ops, &lin, &c).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        common::witness_ok(&ops, &lin.order, &lin.initial_values, 0).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
    }
}

/// Violations planted in 5 000-operation histories are refuted, wherever
/// they are, and the counterexample holds the planted operations.
#[test]
fn planted_full_mix_violations_are_refuted() {
    for family in ["tail", "mid", "stale"] {
        for seed in 0..4u64 {
            let ops = planted(seed, family);
            let n = ops.len();
            let r = check_report(&ops, &cfg().without_conflict_minimization());
            assert!(matches!(r.verdict, Linearizability::Invalid(_)), "{family} seed {seed}: {}", r.verdict);
            assert_eq!(r.keys[0].verdict, KeyVerdict::Invalid);
            if seed == 0 {
                // Minimized: source-closed, and blames the planted operations
                // that contradict each other (for `stale`, `write(G)` already
                // separates the read from every source, so `write(F)` is not
                // needed).
                let Linearizability::Invalid(cx) = check_linearizability_with(&ops, &cfg()) else { panic!() };
                for planted in [n - 2, n - 1] {
                    assert!(cx.ops.contains(&planted), "{family}: core {:?} misses {planted}", cx.ops);
                }
                let key_ops: Vec<usize> = (0..n).collect();
                assert_eq!(common::down(&ops, &key_ops, &cx.ops), cx.ops, "{family}: core not source-closed");
            }
        }
    }
}

/// The linearizable variant is accepted, with a valid witness.
#[test]
fn full_mix_linearizable_variant_is_accepted() {
    for seed in 0..4u64 {
        let ops = planted(seed, "lin");
        let c = cfg();
        assert!(check_linearizability_with(&ops, &c).is_linearizable(), "seed {seed}");
        let lin = find_linearization(&ops, &c).expect("witness");
        validate_linearization(&ops, &lin, &c).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
    }
}

/// Dominance pruning and local refutation keep budgets deterministic: same
/// input, same verdict, same number of nodes and states.
#[test]
fn local_refutation_and_dominance_are_deterministic() {
    for ops in [planted(1, "mid"), mutated_full_mix(10)] {
        let c = cfg().without_conflict_minimization();
        let a = check_report(&ops, &c);
        let b = check_report(&ops, &c);
        assert_eq!(a.verdict, b.verdict);
        assert_eq!(a.keys[0].stats.search, b.keys[0].stats.search);
        // A node budget too small to decide gives the same inconclusive
        // verdict every time.
        let tight = c.clone().with_max_nodes(70_000);
        let x = check_linearizability_with(&ops, &tight);
        assert_eq!(x, check_linearizability_with(&ops, &tight));
    }
}

/// Lemma A works modulo 2^64: from `u64::MAX - 1`, two lost increments of
/// 1 and 2 can reach 0 and 1 by wrapping around, and the read of 1 is
/// linearizable; the read of 2 is not (no base reaches it).
#[test]
fn arithmetic_reach_wraps_around() {
    let m = u64::MAX;
    let mut ops = vec![
        Operation::write(0, "c", m - 1, 0, 1),
        Operation::fetch_add(1, "c", 1, None, 2, 3).pending(),
        Operation::fetch_add(2, "c", 2, None, 2, 3).pending(),
        Operation::read(3, "c", 1, 10, 11),
    ];
    for c in [Config::default(), Config::default().with_initial_value(5)] {
        assert!(check_linearizability_with(&ops, &c).is_linearizable());
        let lin = find_linearization(&ops, &c).unwrap();
        validate_linearization(&ops, &lin, &c).unwrap();
    }
    ops[3] = Operation::read(3, "c", 2, 10, 11);
    assert!(matches!(check_linearizability_with(&ops, &Config::default()), Linearizability::Invalid(_)));
}
