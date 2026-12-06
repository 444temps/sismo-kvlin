//! The engine against the exhaustive oracle, on many small histories.
mod common;

use common::*;
use kvlin::sim::{mutate, simulate, Mix, Rng, SimConfig};
use kvlin::*;

#[test]
fn random_small_histories_agree_with_the_oracle() {
    let mut rng = Rng::new(0x5eed_1234_abcd_0001);
    let mut t = Tally { lin: 0, invalid: 0 };
    for round in 0..4000u32 {
        let n = 1 + (round as usize % 8);
        let keys = 1 + rng.below(2);
        let span = 3 + rng.below(12);
        let values = 2 + rng.below(3);
        let arith = round % 4 == 0;
        let ops = random_history(&mut rng, n, keys, span, values, arith);
        check_one(&ops, None, &mut t, &format!("random#{round}"));
        check_one(&ops, Some(0), &mut t, &format!("random#{round}/known"));
    }
    println!("linearizable {} / invalid {}", t.lin, t.invalid);
    assert!(t.lin > 800 && t.invalid > 800, "{} / {}", t.lin, t.invalid);
}

#[test]
fn simulated_and_mutated_histories_agree_with_the_oracle() {
    let mut t = Tally { lin: 0, invalid: 0 };
    for seed in 0..1500u64 {
        let mix = if seed % 3 == 0 { Mix::read_write() } else { Mix::all() };
        let cfg = SimConfig {
            clients: 2 + (seed % 3) as usize,
            keys: 1 + (seed % 2) as usize,
            ops: 4 + (seed % 7) as usize,
            values: 3,
            unique_writes: seed % 5 == 0,
            mix,
            max_latency: 6,
            max_think: 3,
            lost_response: (1, 8),
            unrecorded: (1, 6),
            clock_skew: 0,
            initial: 0,
        };
        let sim = simulate(seed, &cfg);
        let fa = sim.ops.iter().filter(|o| matches!(o.op, Op::FetchAdd { observed: None, .. })).count();
        if fa > 10 {
            continue;
        }
        check_one(&sim.ops, None, &mut t, &format!("sim#{seed}"));
        check_one(&sim.ops, Some(0), &mut t, &format!("sim#{seed}/known"));
        let mut rng = Rng::new(seed ^ 0xdead_beef);
        let mutated = mutate(&sim.ops, &mut rng);
        check_one(&mutated, None, &mut t, &format!("mut#{seed}"));
        check_one(&mutated, Some(0), &mut t, &format!("mut#{seed}/known"));
    }
    println!("linearizable {} / invalid {}", t.lin, t.invalid);
    assert!(t.lin > 500 && t.invalid > 300, "{} / {}", t.lin, t.invalid);
}

/// Lemma C: on registers with only equality observations and definite
/// writes, a source-closed refuted core stays refuted whatever is added back.
#[test]
fn closed_cores_are_monotone() {
    let mut rng = Rng::new(0xC0DE);
    let mut checked = 0;
    for round in 0..3000u32 {
        let n = 3 + (round as usize % 7);
        let ops: Vec<Operation> = (0..n)
            .map(|_| {
                let s = rng.below(12);
                let e = s + rng.below(5);
                let v = rng.below(3);
                let op = match rng.below(4) {
                    0 | 1 => Op::Read { observed: Some(v) },
                    2 => Op::Write { value: v },
                    _ => Op::Cas { expected: v, new: rng.below(3), outcome: Some(true) },
                };
                Operation::new(rng.below(3) as usize, "x", op, s, e)
            })
            .collect();
        for known in [None, Some(0u64)] {
            let init = |_: &str| known;
            if linearizable(&ops, &init, 0) {
                continue;
            }
            let cfg = match known {
                Some(v) => deterministic().with_initial_value(v),
                None => deterministic(),
            };
            let Linearizability::Invalid(cx) = check_linearizability_with(&ops, &cfg) else { panic!("round {round}") };
            let rest: Vec<usize> = (0..n).filter(|i| !cx.ops.contains(i)).collect();
            for mask in 0u32..(1 << rest.len()) {
                let mut t: Vec<usize> = cx.ops.clone();
                t.extend((0..rest.len()).filter(|b| mask & (1 << b) != 0).map(|b| rest[b]));
                let sub: Vec<Operation> = t.iter().map(|&i| ops[i].clone()).collect();
                assert!(
                    !linearizable(&sub, &init, 0),
                    "round {round}: superset {t:?} of core {:?} is linearizable\n{}",
                    cx.ops,
                    fmt_ops(&ops)
                );
            }
            checked += 1;
        }
    }
    assert!(checked > 500, "{checked}");
}

/// Histories rich in pending writers of every kind (lost writes, CAS, swaps
/// and fetch-adds), against the oracle: exercises the chains of pending
/// writers, dominance between states, lemmas Q and A and the free symbolic
/// content (AUDIT.md, sections 4.13 to 4.15). Several pending writers share
/// a signature, so chains are longer than one.
#[test]
fn pending_writer_heavy_histories_agree_with_the_oracle() {
    let mut rng = Rng::new(0x5eed_0dd5_0001);
    let mut t = Tally { lin: 0, invalid: 0 };
    for round in 0..3000u32 {
        let n = 2 + (round as usize % 9);
        let keys = 1 + rng.below(2);
        let key_names = ["x", "y"];
        let ops: Vec<Operation> = (0..n)
            .map(|c| {
                let rng = &mut rng;
                let key = key_names[rng.below(keys) as usize];
                let s = rng.below(10);
                let e = s + rng.below(4);
                let v = |rng: &mut Rng| rng.below(3);
                let obs = |rng: &mut Rng| if rng.chance(1, 6) { None } else { Some(rng.below(4)) };
                let pending = rng.chance(2, 5);
                let op = if pending {
                    // A lost response: the outcome was never observed.
                    match rng.below(4) {
                        0 => Op::Write { value: v(rng) },
                        1 => Op::Cas { expected: v(rng), new: v(rng), outcome: None },
                        2 => Op::Swap { new: v(rng), observed: None },
                        _ => Op::FetchAdd { delta: 1 + rng.below(2), observed: None },
                    }
                } else {
                    match rng.below(6) {
                        0 | 1 => Op::Read { observed: obs(rng) },
                        2 => Op::Write { value: v(rng) },
                        3 => Op::Cas {
                            expected: v(rng),
                            new: v(rng),
                            outcome: [Some(true), Some(false)][rng.below(2) as usize],
                        },
                        4 => Op::Swap { new: v(rng), observed: obs(rng) },
                        _ => Op::FetchAdd { delta: 1 + rng.below(2), observed: obs(rng) },
                    }
                };
                let o = Operation::new(c, key, op, s, e);
                if pending {
                    o.pending()
                } else {
                    o
                }
            })
            .collect();
        check_one(&ops, None, &mut t, &format!("pending#{round}"));
        check_one(&ops, Some(0), &mut t, &format!("pending#{round}/known"));
    }
    println!("linearizable {} / invalid {}", t.lin, t.invalid);
    assert!(t.lin > 1500 && t.invalid > 800, "{} / {}", t.lin, t.invalid);
}
