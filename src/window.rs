//! Local refutation by window relaxation (AUDIT.md, section 4.16).
//!
//! A violation is usually local, but an exhaustive refutation must enumerate
//! every way of reaching it: under contention that is every linearization
//! of everything before it. The relaxation forgets the rest of the history
//! soundly. Pick a set `S` of mandatory operations (a window of the start
//! order). In any linearization `L` of the key, consider the stretch from
//! the first to the last operation of `S`. Whatever else lies in that
//! stretch is an operation `a` that can sit between two operations of `S`
//! (`e(a) >= min s(S)` and `s(a) <= max e(S)`), and the register holds
//! *some* value when the stretch begins. So the stretch is a linearization of
//! the relaxed problem `R(S)`:
//!
//! * the operations of `S`, unchanged;
//! * every other operation that can sit inside the stretch, turned into a
//!   pending writer (optional, response time `∞`): a write stays a write, a
//!   successful or undecided CAS becomes a CAS that fires or never happens,
//!   a fetch-add stays an addition; observations outside `S` are dropped;
//! * an unknown initial value (or, for a window that starts with the first
//!   operation, the real one, and every operation that can precede the last
//!   operation of `S`).
//!
//! If `R(S)` is not linearizable, neither is the key, and neither is any set
//! of operations between `S` and the key: `S` is a *monotone* core (theorem
//! F). `R(S)` keeps the real-time constraints that matter locally and gives
//! the search a problem whose size does not grow with the history.

use std::collections::HashMap;

use crate::model::PENDING;
use crate::prep::{Init, KeyProblem, SOp, Sig, Val};

/// The mandatory operations with local indices in `lo..hi`.
pub(crate) fn mandatory_in(p: &KeyProblem, lo: usize, hi: usize) -> Vec<usize> {
    (lo..hi.min(p.ops.len())).filter(|&i| !p.ops[i].optional).collect()
}

/// Local indices of the operations that may sit inside the stretch of any
/// of `windows` (a superset, in start order): what [`relax`] needs to look
/// at, computed once for a round of attempts.
pub(crate) fn candidates(p: &KeyProblem, windows: &[&[usize]]) -> Vec<usize> {
    let used = windows.iter().filter(|w| !w.is_empty());
    let first = used.clone().flat_map(|w| w.iter()).map(|&i| p.ops[i].start).min();
    let last = used.clone().flat_map(|w| w.iter()).map(|&i| p.ops[i].end).max();
    let (Some(first), Some(last)) = (first, last) else { return Vec::new() };
    let prefix = used.clone().any(|w| w[0] == 0);
    let hi = p.ops.partition_point(|o| o.start <= last);
    (0..hi).filter(|&i| prefix || p.ops[i].end >= first).collect()
}

/// The relaxation of `p` for the window `window` (local indices of
/// mandatory operations, ascending), and that window as input indices
/// (ascending). Only the operations `among` (local indices in start order)
/// are looked at: they must include every operation that may sit inside the
/// window's stretch (all of them, or [`candidates`]). `None` when the window
/// is empty.
pub(crate) fn relax(
    p: &KeyProblem,
    window: &[usize],
    among: impl IntoIterator<Item = usize>,
) -> Option<(KeyProblem, Vec<usize>)> {
    if window.is_empty() {
        return None;
    }
    debug_assert!(window.windows(2).all(|w| w[0] < w[1]) && window.iter().all(|&i| !p.ops[i].optional));
    let in_window = |i: usize| window.binary_search(&i).is_ok();
    let first = window.iter().map(|&i| p.ops[i].start).min().expect("non-empty");
    let last = window.iter().map(|&i| p.ops[i].end).max().expect("non-empty");
    // A window that holds the first operation of the key relaxes the prefix
    // ending with its last operation: the register then starts from the
    // real initial value.
    let prefix = window[0] == 0;

    let mut sig_ids: HashMap<Sig, u32> = HashMap::new();
    let mut sigs: Vec<Sig> = Vec::new();
    let mut intern = |s: Sig| {
        *sig_ids.entry(s).or_insert_with(|| {
            sigs.push(s);
            (sigs.len() - 1) as u32
        })
    };
    let mut ops: Vec<SOp> = Vec::new();
    for i in among {
        let o = &p.ops[i];
        let sig = p.sigs[o.sig as usize];
        if in_window(i) {
            ops.push(SOp { sig: intern(sig), ..*o });
            continue;
        }
        let inside = o.start <= last && (prefix || o.end >= first);
        if !inside {
            continue;
        }
        let relaxed = match sig {
            Sig::Read(_) | Sig::CasFail(_) => continue,
            Sig::Write(v) => Sig::Write(v),
            Sig::CasOk(e, n) | Sig::CasUnknown(e, n) => Sig::CasOk(e, n),
            Sig::Add(d) => Sig::Add(d),
        };
        ops.push(SOp { sig: intern(relaxed), end: PENDING, optional: true, ..*o });
    }
    ops.sort_by_key(|o| (o.start, o.end, o.gidx));
    let (init, init_val) = if prefix { (p.init, p.init_val) } else { (Init::Unknown, Val::Other) };
    let problem = KeyProblem {
        ops,
        sigs,
        dropped: Vec::new(),
        elided: Vec::new(),
        arithmetic: p.arithmetic,
        init,
        init_val,
        compared: p.compared.clone(),
    };
    let mut core: Vec<usize> = window.iter().map(|&i| p.ops[i].gidx).collect();
    core.sort_unstable();
    Some((problem, core))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Operation;

    #[test]
    fn relaxation_keeps_the_window_and_frees_the_rest() {
        let ops = vec![
            Operation::write(0, "x", 1, 0, 2),                     // before the window, touches it
            Operation::read(1, "x", 1, 1, 3),                      // observation outside: dropped
            Operation::write(2, "x", 5, 10, 11),                   // window
            Operation::cas(3, "x", 5, 6, true, 12, 13),            // window
            Operation::fetch_add(4, "x", 2, None, 0, 1),           // ends before the window: gone
            Operation::cas_unknown(5, "x", 6, 7, 12, 20),          // inside: optional CAS
            Operation::write(6, "x", 9, 30, 31),                   // after the window: gone
            Operation::fetch_add(7, "x", 1, None, 5, 6).pending(), // pending: kept
        ];
        let idxs: Vec<usize> = (0..ops.len()).collect();
        let p = KeyProblem::build(&ops, &idxs, Init::Known(0), 0);
        let lo = p.ops.iter().position(|o| o.gidx == 2).unwrap();
        let hi = p.ops.iter().position(|o| o.gidx == 3).unwrap() + 1;
        let (r, core) = relax(&p, &mandatory_in(&p, lo, hi), 0..p.ops.len()).unwrap();
        assert_eq!(core, vec![2, 3]);
        assert_eq!(r.init, Init::Unknown);
        let kept: Vec<(usize, bool)> = r.ops.iter().map(|o| (o.gidx, o.optional)).collect();
        assert!(kept.contains(&(2, false)) && kept.contains(&(3, false)));
        assert!(kept.contains(&(5, true)) && kept.contains(&(7, true)));
        assert!(!kept.iter().any(|&(g, _)| g == 1 || g == 4 || g == 6 || g == 0));
        assert!(r.ops.iter().filter(|o| o.optional).all(|o| o.end == PENDING));
        assert!(r.ops.windows(2).all(|w| (w[0].start, w[0].end, w[0].gidx) <= (w[1].start, w[1].end, w[1].gidx)));
    }

    // -- An exhaustive oracle, independent of the engine --------------------

    use crate::model::Op;
    use crate::search::{decide, decide_scheduled, Limits, Outcome};
    use crate::sim::Rng;
    use std::collections::HashSet;

    fn interval(o: &Operation) -> (u64, u64) {
        if o.end == PENDING {
            (o.start, PENDING)
        } else {
            (o.start.min(o.end), o.start.max(o.end))
        }
    }

    /// Initial values worth trying: every compared value shifted back by
    /// every sum of unknown fetch-add deltas, and one value equal to nothing.
    fn candidates(ops: &[&Operation]) -> Vec<u64> {
        let mut compared = Vec::new();
        let mut sums = vec![0u64];
        for o in ops {
            match o.op {
                Op::Read { observed: Some(v) } | Op::Swap { observed: Some(v), .. } => compared.push(v),
                Op::FetchAdd { observed: Some(v), .. } => compared.push(v),
                Op::Cas { expected, .. } => compared.push(expected),
                Op::FetchAdd { delta, observed: None } => {
                    let more: Vec<u64> = sums.iter().map(|s| s.wrapping_add(delta)).collect();
                    sums.extend(more);
                }
                _ => {}
            }
        }
        let mut out = vec![0x5EED_0000_0000];
        for &c in &compared {
            out.extend(sums.iter().map(|s| c.wrapping_sub(*s)));
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Is the single-register history `ops` linearizable?
    fn oracle(ops: &[&Operation], init: Option<u64>) -> bool {
        fn dfs(ops: &[&Operation], iv: &[(u64, u64)], done: u32, c: u64, dead: &mut HashSet<(u32, u64)>) -> bool {
            if done.count_ones() as usize == ops.len() {
                return true;
            }
            if dead.contains(&(done, c)) {
                return false;
            }
            for i in 0..ops.len() {
                if done & (1 << i) != 0 {
                    continue;
                }
                if (0..ops.len()).any(|j| done & (1 << j) == 0 && j != i && iv[j].1 < iv[i].0) {
                    continue;
                }
                if let Some(next) = ops[i].op.apply(c) {
                    if dfs(ops, iv, done | (1 << i), next, dead) {
                        return true;
                    }
                }
            }
            dead.insert((done, c));
            false
        }
        let iv: Vec<(u64, u64)> = ops.iter().map(|o| interval(o)).collect();
        let starts = match init {
            Some(v) => vec![v],
            None => candidates(ops),
        };
        starts.into_iter().any(|c| dfs(ops, &iv, 0, c, &mut HashSet::new()))
    }

    fn random_history(rng: &mut Rng, n: usize) -> Vec<Operation> {
        (0..n)
            .map(|c| {
                let s = rng.below(14);
                let e = s + rng.below(5);
                let v = |rng: &mut Rng| rng.below(3);
                let obs = |rng: &mut Rng| if rng.chance(1, 4) { None } else { Some(rng.below(4)) };
                let op = match rng.below(7) {
                    0 | 1 => Op::Read { observed: obs(rng) },
                    2 => Op::Write { value: v(rng) },
                    3 => {
                        let outcome = [Some(true), Some(false), None][rng.below(3) as usize];
                        Op::Cas { expected: v(rng), new: v(rng), outcome }
                    }
                    4 => Op::Swap { new: v(rng), observed: obs(rng) },
                    _ => Op::FetchAdd { delta: 1 + rng.below(2), observed: obs(rng) },
                };
                let o = Operation::new(c, "x", op, s, e);
                if rng.chance(1, 4) {
                    o.pending()
                } else {
                    o
                }
            })
            .collect()
    }

    fn big() -> Limits {
        Limits { deadline: None, max_nodes: u64::MAX, max_memory: 1 << 30 }
    }

    /// Theorem F, checked exhaustively: whenever the relaxation of a window
    /// is refuted, the history, and every set of its operations that
    /// contains the window, is not linearizable.
    #[test]
    fn refuted_windows_are_monotone_cores() {
        let mut rng = Rng::new(0xF00D_0001);
        let (mut refuted, mut tried) = (0, 0);
        for round in 0..4000u32 {
            let n = 2 + (round as usize % 8);
            let ops = random_history(&mut rng, n);
            let all: Vec<usize> = (0..n).collect();
            let known = if round % 2 == 0 { Some(0) } else { None };
            let init = known.map_or(Init::Unknown, Init::Known);
            let p = KeyProblem::build(&ops, &all, init, 0);
            let mandatory: Vec<usize> = (0..p.ops.len()).filter(|&i| !p.ops[i].optional).collect();
            let whole = oracle(&ops.iter().collect::<Vec<_>>(), known);
            for mask in 1u32..(1 << mandatory.len().min(5)) {
                let window: Vec<usize> =
                    (0..mandatory.len()).filter(|b| mask & (1 << b) != 0).map(|b| mandatory[b]).collect();
                let Some((r, core)) = relax(&p, &window, 0..p.ops.len()) else { continue };
                tried += 1;
                let (out, _) = decide(&r, &big());
                if !matches!(out, Outcome::Refuted(_)) {
                    continue;
                }
                refuted += 1;
                assert!(!whole, "round {round}: window {core:?} refuted, history linearizable\n{ops:#?}");
                // Every superset of the core inside the history.
                let rest: Vec<usize> = all.iter().copied().filter(|g| !core.contains(g)).collect();
                for extra in 0u32..(1 << rest.len()) {
                    let sub: Vec<&Operation> = all
                        .iter()
                        .filter(|g| {
                            core.contains(g) || rest.iter().position(|r| r == *g).is_some_and(|b| extra & (1 << b) != 0)
                        })
                        .map(|&g| &ops[g])
                        .collect();
                    assert!(!oracle(&sub, known), "round {round}: superset of core {core:?} is linearizable\n{ops:#?}");
                }
            }
        }
        println!("{refuted} of {tried} windows refuted; every superset of each checked");
        assert!(refuted > 1000 && refuted < tried, "refuted {refuted} of {tried}");
    }

    /// The search paused at every milestone (1, 2, 4, ... nodes), trying
    /// local refutations each time, decides like the oracle; a window it
    /// reports is refuted on its own.
    #[test]
    fn paused_searches_with_local_refutation_agree_with_the_oracle() {
        let mut rng = Rng::new(0xF00D_0002);
        let (mut lin, mut local) = (0, 0);
        for round in 0..3000u32 {
            let n = 2 + (round as usize % 9);
            let ops = random_history(&mut rng, n);
            let all: Vec<usize> = (0..n).collect();
            let known = if round % 3 == 0 { None } else { Some(1) };
            let init = known.map_or(Init::Unknown, Init::Known);
            let p = KeyProblem::build(&ops, &all, init, 0);
            if p.ops.is_empty() {
                continue;
            }
            let want = oracle(&ops.iter().collect::<Vec<_>>(), known);
            let (out, _) = decide_scheduled(&p, &big(), 1, Some(1 << 12));
            match out {
                Outcome::Found { .. } => {
                    assert!(want, "round {round}: found a witness for a non-linearizable history\n{ops:#?}");
                    lin += 1;
                }
                Outcome::Refuted(core) => {
                    assert!(!want, "round {round}: refuted a linearizable history\n{ops:#?}");
                    if let Some(core) = core {
                        local += 1;
                        let sub: Vec<&Operation> = core.iter().map(|&g| &ops[g]).collect();
                        assert!(!oracle(&sub, known), "round {round}: reported window {core:?} is linearizable");
                    }
                }
                Outcome::Exhausted(e) => panic!("round {round}: {e:?}"),
            }
        }
        println!("{lin} linearizable, {local} refuted by a local window");
        assert!(lin > 500 && local > 200, "linearizable {lin}, refuted locally {local}");
    }

    /// Operations kvlin drops or elides, as `KeyStats` documents them:
    /// indeterminate reads and operations of unknown outcome that change
    /// nothing (dropped); and, on a key without fetch-add of unknown result,
    /// failed compare-and-set or compare-and-set of unknown outcome, pending
    /// writes of a value no operation compares against (elided).
    fn irrelevant(ops: &[Operation]) -> Vec<bool> {
        let dropped = |o: &Operation| {
            matches!(o.op, Op::Read { observed: None } | Op::FetchAdd { delta: 0, observed: None })
                || matches!(o.op, Op::Cas { expected, new, outcome: None } if expected == new)
        };
        let compared: Vec<u64> = ops
            .iter()
            .filter(|o| !dropped(o))
            .filter_map(|o| match o.op {
                Op::Read { observed: Some(v) } | Op::Cas { expected: v, .. } => Some(v),
                Op::Swap { observed: Some(v), .. } | Op::FetchAdd { observed: Some(v), .. } => Some(v),
                _ => None,
            })
            .collect();
        let elidable = !ops.iter().any(|o| match o.op {
            Op::FetchAdd { delta, observed: None } => delta != 0,
            Op::Cas { outcome: Some(false), .. } => true,
            Op::Cas { expected, new, outcome: None } => expected != new,
            _ => false,
        });
        ops.iter()
            .map(|o| {
                let written = match o.op {
                    Op::Write { value } | Op::Swap { new: value, observed: None } => Some(value),
                    _ => None,
                };
                dropped(o)
                    || (elidable && o.end == PENDING && written.is_some_and(|v| !compared.contains(&v)))
            })
            .collect()
    }

    /// The key's first operation as the documentation of `LocalCore` means
    /// it: the earliest invoked (then earliest response, then input order)
    /// among those kvlin neither drops nor elides.
    fn first_that_matters(ops: &[Operation]) -> Option<usize> {
        let skip = irrelevant(ops);
        (0..ops.len()).filter(|&i| !skip[i]).min_by_key(|&i| (interval(&ops[i]).0, interval(&ops[i]).1, i))
    }

    /// The writers the documentation of `LocalCore` says the window `s`
    /// (input indices) relaxes, recomputed from that text alone: every
    /// operation outside `s` that may change the register (not a read, not
    /// a failed compare-and-set, not an operation that leaves the value it
    /// requires in place) and that kvlin neither drops nor elides, invoked
    /// no later than the last response of `s` and, unless `s` holds the
    /// first operation, responding (or pending) no earlier than the first
    /// invocation of `s`.
    fn documented_relaxed(ops: &[Operation], s: &[usize]) -> Vec<usize> {
        let prefix = first_that_matters(ops).is_some_and(|f| s.contains(&f));
        let lo = s.iter().map(|&i| interval(&ops[i]).0).min().expect("non-empty");
        let hi = s.iter().map(|&i| interval(&ops[i]).1).max().expect("non-empty");
        let writer = |o: &Operation| match o.op {
            Op::Read { .. } => false,
            Op::Write { .. } => true,
            Op::Cas { expected, new, outcome } => outcome != Some(false) && expected != new,
            Op::Swap { new, observed } => observed != Some(new),
            Op::FetchAdd { delta, .. } => delta != 0,
        };
        let skip = irrelevant(ops);
        (0..ops.len())
            .filter(|&i| {
                let (st, en) = interval(&ops[i]);
                !s.contains(&i) && !skip[i] && writer(&ops[i]) && st <= hi && (prefix || en >= lo)
            })
            .collect()
    }

    /// The history the documentation of `LocalCore` describes: the window as
    /// is, and each relaxed writer pending, installing its value only if the
    /// register holds the value it requires.
    fn documented_relaxation(ops: &[Operation], s: &[usize], relaxed: &[usize]) -> Vec<Operation> {
        let mut out: Vec<Operation> = s.iter().map(|&i| ops[i].clone()).collect();
        for &i in relaxed {
            let o = &ops[i];
            let op = match o.op {
                Op::Write { value } => Op::Write { value },
                Op::Cas { expected, new, .. } => Op::Cas { expected, new, outcome: None },
                Op::Swap { new, observed: None } => Op::Write { value: new },
                Op::Swap { new, observed: Some(e) } => Op::Cas { expected: e, new, outcome: None },
                Op::FetchAdd { delta, observed: Some(e) } => {
                    Op::Cas { expected: e, new: e.wrapping_add(delta), outcome: None }
                }
                Op::FetchAdd { delta, observed: None } => Op::FetchAdd { delta, observed: None },
                Op::Read { .. } => unreachable!("reads are never relaxed"),
            };
            out.push(Operation::new(o.client_id, &o.key, op, o.start, o.end).pending());
        }
        out
    }

    /// What a reported `LocalCore` claims, checked with the exhaustive
    /// oracle against its documentation: the relaxed set is the documented
    /// one; the window with those writers relaxed is not linearizable, from
    /// the stated initial content or from any; neither is the window alone;
    /// and a 1-minimal window stops being refuted when any one of its
    /// operations is relaxed in turn.
    #[test]
    fn local_cores_state_what_they_prove() {
        use crate::check::{local_core, Config, LocalMinimality};
        let mut rng = Rng::new(0xF00D_0003);
        let (mut cores, mut one_minimal, mut sizes) = (0, 0, [0u32; 8]);
        for round in 0..3000u32 {
            let n = 2 + (round as usize % 9);
            let ops = random_history(&mut rng, n);
            let all: Vec<usize> = (0..n).collect();
            let known = if round % 3 == 0 { None } else { Some(1) };
            let init = known.map_or(Init::Unknown, Init::Known);
            let p = KeyProblem::build(&ops, &all, init, 0);
            if p.ops.is_empty() {
                continue;
            }
            let (Outcome::Refuted(Some(window)), _) = decide_scheduled(&p, &big(), 1, Some(1 << 12)) else { continue };
            let lc = local_core(&p, &window, &Config::default(), None);
            cores += 1;
            sizes[lc.ops.len().min(7)] += 1;
            assert_eq!(lc.relaxed, documented_relaxed(&ops, &lc.ops), "round {round}: relaxed set of {lc:?}\n{ops:#?}");
            let holds_first = |s: &[usize]| first_that_matters(&ops).is_some_and(|f| s.contains(&f));
            assert_eq!(lc.initial, if holds_first(&lc.ops) { known } else { None }, "round {round}: {lc:?}");
            let stated = documented_relaxation(&ops, &lc.ops, &lc.relaxed);
            let refs: Vec<&Operation> = stated.iter().collect();
            assert!(!oracle(&refs, lc.initial), "round {round}: {lc:?} explainable as documented\n{ops:#?}");
            let alone: Vec<&Operation> = lc.ops.iter().map(|&i| &ops[i]).collect();
            assert!(!oracle(&alone, known), "round {round}: window {:?} linearizable alone\n{ops:#?}", lc.ops);
            if lc.minimality == LocalMinimality::OneMinimal {
                one_minimal += 1;
                for x in 0..lc.ops.len() {
                    let mut smaller = lc.ops.clone();
                    smaller.remove(x);
                    if smaller.is_empty() {
                        continue;
                    }
                    let relaxed = documented_relaxed(&ops, &smaller);
                    let stated = documented_relaxation(&ops, &smaller, &relaxed);
                    let refs: Vec<&Operation> = stated.iter().collect();
                    let start = if holds_first(&smaller) { known } else { None };
                    assert!(
                        oracle(&refs, start),
                        "round {round}: {lc:?} not 1-minimal, {smaller:?} still refuted\n{ops:#?}"
                    );
                }
            }
        }
        println!("{cores} local cores ({one_minimal} 1-minimal), by size {sizes:?}");
        assert!(cores > 200 && one_minimal > 150, "{cores} cores, {one_minimal} 1-minimal");
    }
}
