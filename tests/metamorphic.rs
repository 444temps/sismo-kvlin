//! Metamorphic properties: transformations whose effect on the verdict is
//! known in advance, checked on simulated and mutated histories far larger
//! than the exhaustive oracle can handle.
use kvlin::sim::{mutate, simulate, Mix, Rng, SimConfig};
use kvlin::*;

fn cfg() -> Config {
    Config::default().without_timeout().with_max_nodes(20_000_000).without_conflict_minimization()
}

/// `Some(true/false)` when decided.
fn verdict(ops: &[Operation], c: &Config) -> Option<bool> {
    match check_linearizability_with(ops, c) {
        Linearizability::Linearizable => Some(true),
        Linearizability::Invalid(_) => Some(false),
        Linearizability::Inconclusive(_) => None,
    }
}

fn corpus() -> Vec<(u64, Vec<Operation>, bool)> {
    let mut out = Vec::new();
    for seed in 0..120u64 {
        let arith = seed % 3 == 0;
        let sc = SimConfig {
            clients: 3 + (seed % 5) as usize,
            keys: 1 + (seed % 3) as usize,
            ops: 30 + (seed % 60) as usize,
            values: 3 + seed % 3,
            unique_writes: seed % 4 == 1,
            mix: if arith { Mix::all() } else { Mix { fetch_add: 0, ..Mix::all() } },
            max_latency: 10,
            max_think: 4,
            lost_response: (1, 15),
            unrecorded: (1, 10),
            clock_skew: 0,
            initial: 0,
        };
        let sim = simulate(seed, &sc);
        let mut rng = Rng::new(seed ^ 0xabcdef);
        out.push((seed, sim.ops.clone(), arith));
        out.push((seed, mutate(&sim.ops, &mut rng), arith));
    }
    out
}

#[test]
fn input_order_does_not_matter() {
    for (seed, ops, _) in corpus() {
        let Some(base) = verdict(&ops, &cfg()) else { continue };
        let mut rng = Rng::new(seed);
        let mut perm: Vec<usize> = (0..ops.len()).collect();
        for i in (1..perm.len()).rev() {
            perm.swap(i, rng.below(i as u64 + 1) as usize);
        }
        let shuffled: Vec<Operation> = perm.iter().map(|&i| ops[i].clone()).collect();
        assert_eq!(verdict(&shuffled, &cfg()), Some(base), "seed {seed}");
    }
}

#[test]
fn renaming_values_does_not_matter() {
    let rename = |v: u64| v.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(17); // a bijection
    for (seed, ops, arith) in corpus() {
        if arith {
            continue; // arithmetic does not commute with renaming
        }
        let c = cfg().with_initial_value(0);
        let Some(base) = verdict(&ops, &c) else { continue };
        let renamed: Vec<Operation> = ops
            .iter()
            .map(|o| {
                let op = match o.op {
                    Op::Read { observed } => Op::Read { observed: observed.map(rename) },
                    Op::Write { value } => Op::Write { value: rename(value) },
                    Op::Cas { expected, new, outcome } => {
                        Op::Cas { expected: rename(expected), new: rename(new), outcome }
                    }
                    Op::Swap { new, observed } => Op::Swap { new: rename(new), observed: observed.map(rename) },
                    Op::FetchAdd { .. } => unreachable!(),
                };
                Operation { op, ..o.clone() }
            })
            .collect();
        assert_eq!(verdict(&renamed, &cfg().with_initial_value(rename(0))), Some(base), "seed {seed}");
    }
}

#[test]
fn indeterminate_reads_and_affine_time_do_not_matter() {
    for (seed, ops, _) in corpus() {
        let Some(base) = verdict(&ops, &cfg()) else { continue };
        let mut rng = Rng::new(seed);
        let mut more = ops.clone();
        for _ in 0..20 {
            let s = rng.below(400);
            more.push(Operation::read_unknown(999, format!("k{}", rng.below(3)), s, s + rng.below(50)));
        }
        assert_eq!(verdict(&more, &cfg()), Some(base), "seed {seed}: indeterminate reads");
        let stretched: Vec<Operation> = ops
            .iter()
            .map(|o| Operation {
                start: 3 * o.start + 7,
                end: if o.is_pending() { PENDING } else { 3 * o.end + 7 },
                ..o.clone()
            })
            .collect();
        assert_eq!(verdict(&stretched, &cfg()), Some(base), "seed {seed}: affine time");
    }
}

#[test]
fn weakening_preserves_linearizability_and_strengthening_preserves_violations() {
    for (seed, ops, _) in corpus() {
        let Some(base) = verdict(&ops, &cfg()) else { continue };
        let mut rng = Rng::new(seed ^ 1);
        if base {
            // Wider intervals, lost responses and forgotten results are weaker.
            let weaker: Vec<Operation> = ops
                .iter()
                .map(|o| {
                    let mut w = o.clone();
                    w.start = w.start.saturating_sub(rng.below(3));
                    if !w.is_pending() {
                        w.end += rng.below(3);
                    }
                    if rng.chance(1, 10) {
                        w = w.pending();
                        w.op = match w.op {
                            Op::Read { .. } => Op::Read { observed: None },
                            Op::Cas { expected, new, .. } => Op::Cas { expected, new, outcome: None },
                            Op::Swap { new, .. } => Op::Swap { new, observed: None },
                            Op::FetchAdd { delta, .. } => Op::FetchAdd { delta, observed: None },
                            other => other,
                        };
                    }
                    w
                })
                .collect();
            assert_eq!(verdict(&weaker, &cfg()), Some(true), "seed {seed}: weakening broke a linearizable history");
        } else {
            // Narrower intervals only add real-time constraints.
            let stronger: Vec<Operation> = ops
                .iter()
                .map(|o| {
                    let mut s = o.clone();
                    if !s.is_pending() && s.end > s.start {
                        s.start += rng.below(s.end - s.start + 1);
                    }
                    s
                })
                .collect();
            assert_eq!(verdict(&stronger, &cfg()), Some(false), "seed {seed}: narrowing fixed a violation");
        }
    }
}

#[test]
fn disjoint_histories_combine_by_conjunction() {
    let c = corpus();
    for pair in c.windows(2) {
        let (a, b) = (&pair[0].1, &pair[1].1);
        let (Some(va), Some(vb)) = (verdict(a, &cfg()), verdict(b, &cfg())) else { continue };
        let mut both = a.clone();
        both.extend(b.iter().map(|o| Operation { key: format!("other-{}", o.key), ..o.clone() }));
        assert_eq!(verdict(&both, &cfg()), Some(va && vb));
        if va && vb {
            let w = find_linearization(&both, &cfg()).unwrap();
            validate_linearization(&both, &w, &cfg()).unwrap();
        }
    }
}

/// Lemma A reasons on differences modulo 2^64: translating every value of
/// an arithmetic register by a constant (wrapping, here across 2^64) and
/// the initial value with it changes nothing.
#[test]
fn translating_values_of_arithmetic_registers_does_not_matter() {
    let shift = |v: u64| v.wrapping_add(u64::MAX - 2);
    let mut checked = 0;
    for (seed, ops, arith) in corpus() {
        if !arith {
            continue;
        }
        let Some(base) = verdict(&ops, &cfg().with_initial_value(0)) else { continue };
        let moved: Vec<Operation> = ops
            .iter()
            .map(|o| {
                let op = match o.op {
                    Op::Read { observed } => Op::Read { observed: observed.map(shift) },
                    Op::Write { value } => Op::Write { value: shift(value) },
                    Op::Cas { expected, new, outcome } => {
                        Op::Cas { expected: shift(expected), new: shift(new), outcome }
                    }
                    Op::Swap { new, observed } => Op::Swap { new: shift(new), observed: observed.map(shift) },
                    Op::FetchAdd { delta, observed } => Op::FetchAdd { delta, observed: observed.map(shift) },
                };
                Operation { op, ..o.clone() }
            })
            .collect();
        assert_eq!(verdict(&moved, &cfg().with_initial_value(shift(0))), Some(base), "seed {seed}");
        checked += 1;
    }
    assert!(checked > 50, "{checked}");
}

/// Pending writers only add possibilities (they may take effect late or
/// never): adding some keeps a linearizable history linearizable, and
/// removing a history's own pending writers keeps a violation.
#[test]
fn pending_writers_only_add_possibilities() {
    let (mut added, mut removed) = (0, 0);
    for (seed, ops, arith) in corpus() {
        let Some(base) = verdict(&ops, &cfg()) else { continue };
        let mut rng = Rng::new(seed ^ 0x9e9d);
        if base {
            let mut more = ops.clone();
            let end = ops.iter().filter(|o| !o.is_pending()).map(|o| o.end).max().unwrap_or(0);
            for c in 0..12 {
                let key = ops[rng.below(ops.len() as u64) as usize].key.clone();
                let v = rng.below(6);
                let op = match rng.below(if arith { 4 } else { 3 }) {
                    0 => Op::Write { value: v },
                    1 => Op::Cas { expected: rng.below(6), new: v, outcome: None },
                    2 => Op::Swap { new: v, observed: None },
                    _ => Op::FetchAdd { delta: 1 + rng.below(3), observed: None },
                };
                more.push(Operation::new(5000 + c, key, op, rng.below(end + 1), 0).pending());
            }
            assert_eq!(verdict(&more, &cfg()), Some(true), "seed {seed}: pending writers broke a history");
            added += 1;
        } else {
            let fewer: Vec<Operation> = ops.iter().filter(|o| !o.is_pending()).cloned().collect();
            assert_eq!(verdict(&fewer, &cfg()), Some(false), "seed {seed}: removing pending writers fixed a violation");
            removed += 1;
        }
    }
    assert!(added > 30 && removed > 30, "{added} / {removed}");
}

/// Locality in time (theorem F): operations that all start after every
/// response of a violating history cannot repair it, even on the same
/// registers and even if its pending writers take effect among them (the
/// simulator never records what a lost operation observed).
#[test]
fn a_later_suffix_does_not_repair_a_violation() {
    let c = corpus();
    let mut checked = 0;
    for pair in c.windows(2) {
        let (seed, ops, _) = &pair[0];
        let Some(false) = verdict(ops, &cfg()) else { continue };
        let after = ops.iter().map(|o| if o.is_pending() { o.start } else { o.end }).max().unwrap_or(0) + 10;
        let mut longer = ops.clone();
        longer.extend(pair[1].1.iter().map(|o| Operation {
            start: o.start + after,
            end: if o.is_pending() { PENDING } else { o.end + after },
            ..o.clone()
        }));
        assert_eq!(verdict(&longer, &cfg()), Some(false), "seed {seed}: a later suffix repaired a violation");
        checked += 1;
    }
    assert!(checked > 30, "{checked}");
}
