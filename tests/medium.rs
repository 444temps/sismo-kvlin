//! Medium-size histories against a second, independent engine, plus
//! linearizable-by-construction histories (with lost responses and clock
//! skew) whose witnesses must validate.
mod common;

use common::*;
use kvlin::sim::{mutate, simulate, Mix, Rng, SimConfig};
use kvlin::*;

fn cfg() -> Config {
    Config::default().without_timeout().with_max_nodes(50_000_000).with_minimize(Minimize::OneMinimal)
}

#[test]
fn medium_histories_agree_with_the_reference_engine() {
    let mut lin = 0;
    let mut invalid = 0;
    for seed in 0..400u64 {
        let sc = SimConfig {
            clients: 3 + (seed % 3) as usize,
            keys: 1 + (seed % 3) as usize,
            ops: 20 + (seed % 40) as usize,
            values: 3 + seed % 4,
            unique_writes: seed % 4 == 0,
            mix: if seed % 2 == 0 { Mix::read_write() } else { Mix::all() },
            max_latency: 8,
            max_think: 4,
            lost_response: (1, 15),
            unrecorded: (1, 10),
            clock_skew: 0,
            initial: 0,
        };
        let sim = simulate(seed, &sc);
        let fa = sim.ops.iter().filter(|o| matches!(o.op, Op::FetchAdd { observed: None, .. })).count();
        if fa > 8 {
            continue;
        }
        let mut rng = Rng::new(seed.wrapping_mul(0x9e37_79b9));
        let candidates = [sim.ops.clone(), mutate(&sim.ops, &mut rng), mutate(&mutate(&sim.ops, &mut rng), &mut rng)];
        for (variant, ops) in candidates.iter().enumerate() {
            for known in [None, Some(0u64)] {
                let c = match known {
                    Some(v) => cfg().with_initial_value(v),
                    None => cfg(),
                };
                let want = reference_linearizable(ops, &|_| known, 0);
                let got = check_linearizability_with(ops, &c);
                assert!(!got.is_inconclusive(), "seed {seed} variant {variant}: {got}");
                assert_eq!(got.is_linearizable(), want, "seed {seed} variant {variant} init {known:?}: engine {got}");
                let got_slow = check_linearizability_with(ops, &c.clone().without_fast_path());
                assert_eq!(got_slow.is_linearizable(), want, "seed {seed} variant {variant}: search path {got_slow}");
                let pure = c.clone().without_fast_path().without_static_checks();
                let got_pure = check_linearizability_with(ops, &pure);
                assert_eq!(got_pure.is_linearizable(), want, "seed {seed} variant {variant}: pure search {got_pure}");
                if want {
                    lin += 1;
                    let w = find_linearization(ops, &c).expect("witness");
                    validate_linearization(ops, &w, &c).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
                } else {
                    invalid += 1;
                    let Linearizability::Invalid(cx) = got else { unreachable!() };
                    let core: Vec<Operation> = cx.ops.iter().map(|&i| ops[i].clone()).collect();
                    assert!(!reference_linearizable(&core, &|_| known, 0), "seed {seed}: core is linearizable");
                }
            }
        }
    }
    println!("linearizable {lin} / invalid {invalid}");
    assert!(lin > 300 && invalid > 300, "{lin} / {invalid}");
}

#[test]
fn simulated_histories_are_linearizable_with_valid_witnesses() {
    for seed in 0..300u64 {
        let sc = SimConfig {
            clients: 2 + (seed % 8) as usize,
            keys: 1 + (seed % 4) as usize,
            ops: 50 + (seed % 150) as usize,
            values: 2 + seed % 6,
            unique_writes: seed % 3 == 0,
            mix: if seed % 2 == 0 { Mix::read_write() } else { Mix::all() },
            max_latency: 12,
            max_think: 5,
            lost_response: (1, 12),
            unrecorded: (1, 8),
            clock_skew: if seed % 5 == 0 { 3 } else { 0 },
            initial: 7,
        };
        let sim = simulate(seed, &sc);
        let c = Config::default()
            .without_timeout()
            .with_max_nodes(20_000_000)
            .with_clock_skew(sc.clock_skew)
            .with_initial_value(7);
        // The true execution is a valid linearization...
        validate_linearization(&sim.ops, &sim.witness(), &c)
            .unwrap_or_else(|e| panic!("seed {seed}: truth rejected: {e}"));
        // ...so the checker must accept, and its own witness must validate.
        let v = check_linearizability_with(&sim.ops, &c);
        assert!(v.is_linearizable(), "seed {seed}: {v}");
        let w = find_linearization(&sim.ops, &c).expect("witness");
        validate_linearization(&sim.ops, &w, &c).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        // Unknown initial values are weaker: still linearizable.
        let cu = c.clone().with_unknown_initial_value();
        let w = find_linearization(&sim.ops, &cu).expect("witness (unknown init)");
        validate_linearization(&sim.ops, &w, &cu).unwrap_or_else(|e| panic!("seed {seed} unknown init: {e}"));
    }
}
