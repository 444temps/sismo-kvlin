//! Independent test oracle: exhaustive search over permutations, written
//! without any of the library's engine code (own semantics, own interval
//! repair, own handling of unknown initial values by enumeration).
#![allow(dead_code)]

use std::collections::{BTreeMap, HashSet};

use kvlin::sim::Rng;
use kvlin::*;

/// Reference register semantics, re-implemented here on purpose.
pub fn step(op: &Op, c: u64) -> Option<u64> {
    match *op {
        Op::Read { observed } => match observed {
            None => Some(c),
            Some(v) => {
                if v == c {
                    Some(c)
                } else {
                    None
                }
            }
        },
        Op::Write { value } => Some(value),
        Op::Cas { expected, new, outcome } => match outcome {
            Some(true) => {
                if c == expected {
                    Some(new)
                } else {
                    None
                }
            }
            Some(false) => {
                if c != expected {
                    Some(c)
                } else {
                    None
                }
            }
            None => Some(if c == expected { new } else { c }),
        },
        Op::Swap { new, observed } => match observed {
            Some(o) if o != c => None,
            _ => Some(new),
        },
        Op::FetchAdd { delta, observed } => match observed {
            Some(o) if o != c => None,
            _ => Some(c.wrapping_add(delta)),
        },
    }
}

pub fn interval(op: &Operation, skew: u64) -> (u64, u64) {
    let (mut s, mut e) = (op.start, op.end);
    if e != PENDING && e < s {
        std::mem::swap(&mut s, &mut e);
    }
    let s = s.saturating_sub(skew);
    let e = if e == PENDING { PENDING } else { e.saturating_add(skew) };
    (s, e)
}

pub const FRESH: u64 = 0x5EED_0000_0000;

/// Initial values worth trying for one key: every value compared against,
/// shifted back by every sub-multiset sum of unobserved fetch-add deltas,
/// plus one value that equals nothing.
pub fn candidates(ops: &[&Operation]) -> Vec<u64> {
    let mut compared = Vec::new();
    let mut deltas = Vec::new();
    for o in ops {
        match o.op {
            Op::Read { observed: Some(v) } => compared.push(v),
            Op::Cas { expected, .. } => compared.push(expected),
            Op::Swap { observed: Some(v), .. } => compared.push(v),
            Op::FetchAdd { observed: Some(v), .. } => compared.push(v),
            Op::FetchAdd { delta, observed: None } => deltas.push(delta),
            _ => {}
        }
    }
    assert!(deltas.len() <= 12, "too many unobserved fetch-adds for the oracle");
    let mut sums = vec![0u64];
    for d in deltas {
        let more: Vec<u64> = sums.iter().map(|s| s.wrapping_add(d)).collect();
        sums.extend(more);
    }
    let mut out = vec![FRESH];
    for &m in &compared {
        for &s in &sums {
            out.push(m.wrapping_sub(s));
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Is the history linearizable? `init(key)` gives known initial values.
pub fn linearizable(ops: &[Operation], init: &dyn Fn(&str) -> Option<u64>, skew: u64) -> bool {
    assert!(ops.len() <= 20, "oracle is exponential");
    let mut keys: Vec<String> = ops.iter().map(|o| o.key.clone()).collect();
    keys.sort();
    keys.dedup();
    let key_ix: Vec<usize> = ops.iter().map(|o| keys.binary_search(&o.key).unwrap()).collect();
    let cands: Vec<Vec<u64>> = keys
        .iter()
        .map(|k| match init(k) {
            Some(v) => vec![v],
            None => {
                let mine: Vec<&Operation> = ops.iter().filter(|o| &o.key == k).collect();
                candidates(&mine)
            }
        })
        .collect();
    let iv: Vec<(u64, u64)> = ops.iter().map(|o| interval(o, skew)).collect();
    let mut choice = vec![0usize; keys.len()];
    loop {
        let contents: Vec<u64> = choice.iter().enumerate().map(|(k, &c)| cands[k][c]).collect();
        let mut refuted = HashSet::new();
        if dfs(ops, &key_ix, &iv, 0, &mut contents.clone(), &mut refuted) {
            return true;
        }
        // next assignment
        let mut k = 0;
        loop {
            if k == keys.len() {
                return false;
            }
            choice[k] += 1;
            if choice[k] < cands[k].len() {
                break;
            }
            choice[k] = 0;
            k += 1;
        }
    }
}

fn dfs(
    ops: &[Operation],
    key_ix: &[usize],
    iv: &[(u64, u64)],
    done: u32,
    contents: &mut Vec<u64>,
    refuted: &mut HashSet<(u32, Vec<u64>)>,
) -> bool {
    let n = ops.len();
    if done.count_ones() as usize == n {
        return true;
    }
    if refuted.contains(&(done, contents.clone())) {
        return false;
    }
    for i in 0..n {
        if done & (1 << i) != 0 {
            continue;
        }
        // Every operation that responded before `i` started must be placed.
        let blocked = (0..n).any(|j| j != i && done & (1 << j) == 0 && iv[j].1 < iv[i].0);
        if blocked {
            continue;
        }
        let k = key_ix[i];
        if let Some(next) = step(&ops[i].op, contents[k]) {
            let saved = contents[k];
            contents[k] = next;
            if dfs(ops, key_ix, iv, done | (1 << i), contents, refuted) {
                return true;
            }
            contents[k] = saved;
        }
    }
    refuted.insert((done, contents.clone()));
    false
}

/// Independent witness check.
pub fn witness_ok(ops: &[Operation], order: &[usize], init: &BTreeMap<String, u64>, skew: u64) -> Result<(), String> {
    if order.len() != ops.len() {
        return Err(format!("length {} != {}", order.len(), ops.len()));
    }
    let mut seen = vec![false; ops.len()];
    for &i in order {
        if i >= ops.len() || seen[i] {
            return Err(format!("not a permutation at {i}"));
        }
        seen[i] = true;
    }
    for a in 0..order.len() {
        for b in a + 1..order.len() {
            let (x, y) = (order[a], order[b]);
            if interval(&ops[y], skew).1 < interval(&ops[x], skew).0 {
                return Err(format!("real time: {y} precedes {x} but is placed after it"));
            }
        }
    }
    let mut content: BTreeMap<String, u64> = BTreeMap::new();
    for &i in order {
        let k = &ops[i].key;
        let c = match content.get(k) {
            Some(&c) => c,
            None => *init.get(k).ok_or(format!("no initial value for {k}"))?,
        };
        match step(&ops[i].op, c) {
            Some(n) => {
                content.insert(k.clone(), n);
            }
            None => return Err(format!("op {i} ({}) illegal on content {c}", ops[i])),
        }
    }
    Ok(())
}

/// Small random histories with every operation kind, pending operations,
/// reversed intervals and several keys.
pub fn random_history(rng: &mut Rng, n: usize, keys: u64, span: u64, values: u64, arith: bool) -> Vec<Operation> {
    let key_names = ["x", "y", "z"];
    (0..n)
        .map(|_| {
            let key = key_names[rng.below(keys) as usize];
            let start = rng.below(span);
            let mut end = start + rng.below(5);
            let mut s = start;
            if rng.chance(1, 25) {
                std::mem::swap(&mut s, &mut end); // reversed interval
            }
            let v = |rng: &mut Rng| rng.below(values);
            let obs = |rng: &mut Rng| if rng.chance(1, 5) { None } else { Some(rng.below(values)) };
            let kinds = if arith { 6 } else { 5 };
            let op = match rng.below(kinds) {
                0 | 1 => Op::Read { observed: obs(rng) },
                2 => Op::Write { value: v(rng) },
                3 => {
                    let outcome = match rng.below(3) {
                        0 => Some(true),
                        1 => Some(false),
                        _ => None,
                    };
                    Op::Cas { expected: v(rng), new: v(rng), outcome }
                }
                4 => Op::Swap { new: v(rng), observed: obs(rng) },
                _ => Op::FetchAdd { delta: 1 + rng.below(2), observed: obs(rng) },
            };
            let mut o = Operation::new(rng.below(4) as usize, key, op, s, end);
            if rng.chance(1, 10) {
                o = o.pending();
            }
            o
        })
        .collect()
}

/// A second, simpler engine for medium histories: per-key Wing & Gong search
/// with memoization on (placed set, content), concrete values, and
/// enumeration of candidate initial values. Up to 128 operations per key.
pub fn reference_linearizable(ops: &[Operation], init: &dyn Fn(&str) -> Option<u64>, skew: u64) -> bool {
    let mut by_key: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, o) in ops.iter().enumerate() {
        by_key.entry(o.key.as_str()).or_default().push(i);
    }
    by_key.iter().all(|(k, idxs)| {
        assert!(idxs.len() <= 128, "reference engine handles at most 128 ops per key");
        let mine: Vec<&Operation> = idxs.iter().map(|&i| &ops[i]).collect();
        let iv: Vec<(u64, u64)> = mine.iter().map(|o| interval(o, skew)).collect();
        let n = mine.len();
        // preds[i]: mask of operations that must precede i.
        let preds: Vec<u128> =
            (0..n).map(|i| (0..n).filter(|&j| j != i && iv[j].1 < iv[i].0).fold(0u128, |m, j| m | (1 << j))).collect();
        let cands = match init(k) {
            Some(v) => vec![v],
            None => candidates(&mine),
        };
        let full: u128 = if n == 128 { u128::MAX } else { (1u128 << n) - 1 };
        cands.iter().any(|&c0| {
            let mut refuted: HashSet<(u128, u64)> = HashSet::new();
            let mut stack: Vec<(u128, u64, usize)> = vec![(0, c0, 0)];
            while let Some(&mut (done, c, ref mut next)) = stack.last_mut() {
                if done == full {
                    return true;
                }
                let mut advanced = false;
                while *next < n {
                    let i = *next;
                    *next += 1;
                    if done & (1 << i) != 0 || preds[i] & !done != 0 {
                        continue;
                    }
                    if let Some(c2) = step(&mine[i].op, c) {
                        let d2 = done | (1 << i);
                        if !refuted.contains(&(d2, c2)) {
                            stack.push((d2, c2, 0));
                            advanced = true;
                            break;
                        }
                    }
                }
                if !advanced {
                    let (d, c, _) = stack.pop().unwrap();
                    refuted.insert((d, c));
                }
            }
            false
        })
    })
}

/// Independent re-implementation of source closure (see `minimize.rs`):
/// the value an equality observation requires, and the values an operation
/// may install.
pub fn observed_value(o: &Operation) -> Option<u64> {
    match o.op {
        Op::Read { observed } => observed,
        Op::Cas { expected, outcome: Some(true), .. } => Some(expected),
        Op::Swap { observed, .. } => observed,
        Op::FetchAdd { observed, .. } => observed,
        _ => None,
    }
}

pub fn fmt_ops(ops: &[Operation]) -> String {
    ops.iter().enumerate().map(|(i, o)| format!("  {i}: {o}\n")).collect()
}

pub enum Produces {
    Nothing,
    Value(u64),
    Anything,
}

pub fn produces(o: &Operation) -> Produces {
    match o.op {
        Op::Write { value } => Produces::Value(value),
        Op::Cas { expected, new, outcome: Some(true) | None } if new != expected => Produces::Value(new),
        Op::Swap { new, observed } if observed != Some(new) => Produces::Value(new),
        Op::FetchAdd { delta, observed: Some(o) } if delta != 0 => Produces::Value(o.wrapping_add(delta)),
        Op::FetchAdd { delta, observed: None } if delta != 0 => Produces::Anything,
        _ => Produces::Nothing,
    }
}

/// Value installed whatever the content was (definite writers).
/// (Operations that leave the value they require in place behave as reads.)
pub fn definite_post(o: &Operation) -> Option<u64> {
    match o.op {
        Op::Write { value } => Some(value),
        Op::Cas { expected, new, outcome: Some(true) } if new != expected => Some(new),
        Op::Swap { new, observed } if observed != Some(new) => Some(new),
        Op::FetchAdd { delta, observed: Some(x) } if delta != 0 => Some(x.wrapping_add(delta)),
        _ => None,
    }
}

/// Dependencies of observation `r` within `all` (indices into `ops`): every
/// producer of the observed value that may precede `r` and responds no
/// earlier than the start of the latest-starting definite overwrite of
/// another value that responds before `r` starts (smallest index on ties);
/// and that overwrite, when some producer that may precede `r` responds
/// before it starts.
pub fn sources(ops: &[Operation], all: &[usize], r: usize) -> Vec<usize> {
    let Some(v) = observed_value(&ops[r]) else { return Vec::new() };
    let (rs, re) = interval(&ops[r], 0);
    let sep = all
        .iter()
        .copied()
        .filter(|&o| interval(&ops[o], 0).1 < rs && definite_post(&ops[o]).is_some_and(|x| x != v))
        .max_by_key(|&o| (interval(&ops[o], 0).0, std::cmp::Reverse(o)));
    let clobber = sep.map_or(0, |o| interval(&ops[o], 0).0);
    let may_produce: Vec<usize> = all
        .iter()
        .copied()
        .filter(|&q| {
            q != r
                && interval(&ops[q], 0).0 <= re
                && match produces(&ops[q]) {
                    Produces::Value(x) => x == v,
                    Produces::Anything => true,
                    Produces::Nothing => false,
                }
        })
        .collect();
    let mut out: Vec<usize> = may_produce.iter().copied().filter(|&q| interval(&ops[q], 0).1 >= clobber).collect();
    if may_produce.iter().any(|&q| interval(&ops[q], 0).1 < clobber) {
        out.extend(sep);
    }
    out
}

/// Largest source-closed subset of `s`, sources taken from `all`.
pub fn down(ops: &[Operation], all: &[usize], s: &[usize]) -> Vec<usize> {
    let mut set: Vec<usize> = s.to_vec();
    loop {
        let before = set.len();
        let snapshot = set.clone();
        set.retain(|&r| sources(ops, all, r).iter().all(|q| snapshot.contains(q)));
        if set.len() == before {
            set.sort_unstable();
            return set;
        }
    }
}

// ---------------------------------------------------------------------------
// Engine-versus-oracle harness
// ---------------------------------------------------------------------------

pub fn deterministic() -> Config {
    Config::default().without_timeout().with_max_nodes(5_000_000).with_minimize(Minimize::SubsetMinimal { max_ops: 10 })
}

pub struct Tally {
    pub lin: u32,
    pub invalid: u32,
}

pub fn check_one(ops: &[Operation], known: Option<u64>, tally: &mut Tally, label: &str) {
    let base = match known {
        Some(v) => deterministic().with_initial_value(v),
        None => deterministic(),
    };
    let init = |_: &str| known;
    let want = linearizable(ops, &init, 0);
    let variants = [
        ("default", base.clone()),
        ("no-fast-path", base.clone().without_fast_path()),
        ("search-only", base.clone().without_fast_path().without_static_checks()),
        ("threads", base.clone().with_threads(2)),
    ];
    for (name, cfg) in &variants {
        let got = check_linearizability_with(ops, cfg);
        assert!(!got.is_inconclusive(), "{label}/{name}: inconclusive {got} on\n{}", fmt_ops(ops));
        assert_eq!(
            got.is_linearizable(),
            want,
            "{label}/{name}: engine {got}, oracle {want}, init {known:?}\n{}",
            fmt_ops(ops)
        );
        if want {
            let lin = find_linearization(ops, cfg).unwrap_or_else(|| panic!("{label}/{name}: no witness"));
            validate_linearization(ops, &lin, cfg)
                .unwrap_or_else(|e| panic!("{label}/{name}: {e}\n{lin:?}\n{}", fmt_ops(ops)));
            let mut init_map: BTreeMap<String, u64> = lin.initial_values.clone();
            if let Some(v) = known {
                for o in ops {
                    init_map.insert(o.key.clone(), v);
                }
            }
            witness_ok(ops, &lin.order, &init_map, 0)
                .unwrap_or_else(|e| panic!("{label}/{name}: oracle rejects witness: {e}\n{lin:?}\n{}", fmt_ops(ops)));
        } else if *name == "default" {
            let Linearizability::Invalid(cx) = &got else { unreachable!() };
            let pick = |idx: &[usize]| idx.iter().map(|&i| ops[i].clone()).collect::<Vec<Operation>>();
            let core = pick(&cx.ops);
            assert!(core.iter().all(|o| o.key == cx.key));
            assert!(!linearizable(&core, &init, 0), "{label}: core {cx:?} is linearizable\n{}", fmt_ops(ops));
            // Source-closed with respect to the whole key.
            let key_ops: Vec<usize> = (0..ops.len()).filter(|&i| ops[i].key == cx.key).collect();
            assert_eq!(
                down(ops, &key_ops, &cx.ops),
                cx.ops,
                "{label}: core {cx:?} is not source-closed\n{}",
                fmt_ops(ops)
            );
            if cx.minimality >= Minimality::OneMinimal {
                for drop in 0..cx.ops.len() {
                    let mut smaller = cx.ops.clone();
                    smaller.remove(drop);
                    let closed = down(ops, &key_ops, &smaller);
                    assert!(
                        linearizable(&pick(&closed), &init, 0),
                        "{label}: core {cx:?} not 1-minimal (drop {drop})\n{}",
                        fmt_ops(ops)
                    );
                }
            }
            if cx.minimality == Minimality::SubsetMinimal {
                let m = cx.ops.len();
                for mask in 1u32..(1 << m) - 1 {
                    let sub: Vec<usize> = (0..m).filter(|b| mask & (1 << b) != 0).map(|b| cx.ops[b]).collect();
                    if down(ops, &key_ops, &sub) == sub {
                        assert!(
                            linearizable(&pick(&sub), &init, 0),
                            "{label}: core {cx:?} has a refuted closed proper subset\n{}",
                            fmt_ops(ops)
                        );
                    }
                }
            }
        }
    }
    if want {
        tally.lin += 1
    } else {
        tally.invalid += 1
    }
}
