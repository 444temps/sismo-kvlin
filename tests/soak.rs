//! Long-running version of the differential suite (`cargo test -- --ignored`).
mod common;

use common::*;
use kvlin::sim::{mutate, simulate, Mix, Rng, SimConfig};

#[test]
#[ignore = "soak: minutes"]
fn soak_random_histories() {
    let mut rng = Rng::new(0xC0FF_EE00_D15E_A5E5);
    let mut t = Tally { lin: 0, invalid: 0 };
    for round in 0..60_000u32 {
        let n = 1 + (round as usize % 11);
        let keys = 1 + rng.below(3);
        let span = 3 + rng.below(16);
        let values = 2 + rng.below(4);
        let ops = random_history(&mut rng, n, keys, span, values, round % 3 == 0);
        check_one(&ops, None, &mut t, &format!("soak#{round}"));
        check_one(&ops, Some(1), &mut t, &format!("soak#{round}/known"));
    }
    for seed in 0..20_000u64 {
        let cfg = SimConfig {
            clients: 2 + (seed % 4) as usize,
            keys: 1 + (seed % 3) as usize,
            ops: 4 + (seed % 9) as usize,
            values: 2 + seed % 3,
            unique_writes: seed % 4 == 0,
            mix: if seed % 2 == 0 { Mix::read_write() } else { Mix::all() },
            max_latency: 6,
            max_think: 3,
            lost_response: (1, 6),
            unrecorded: (1, 5),
            clock_skew: 0,
            initial: 0,
        };
        let sim = simulate(seed, &cfg);
        let mut r = Rng::new(seed);
        let m = mutate(&sim.ops, &mut r);
        check_one(&m, None, &mut t, &format!("soak-mut#{seed}"));
        check_one(&m, Some(0), &mut t, &format!("soak-mut#{seed}/known"));
    }
    println!("linearizable {} / invalid {}", t.lin, t.invalid);
}
