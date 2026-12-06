//! Counterexample extraction.
//!
//! Deleting operations from a history is not neutral: delete the write a
//! read observed, and the read becomes "impossible" on its own. A minimizer
//! that is allowed to do that collapses most violations into a single read
//! of a value that, in the subset, nobody wrote: formally non-linearizable,
//! and useless. Counterexamples are therefore restricted to **source-closed**
//! sets: an equality observation (read, successful CAS, RMW with a known
//! result) of value `v` may only be kept together with *every* operation of
//! the history that could have produced `v` before it responded (and, on
//! arithmetic registers, every fetch-add that could precede it). Removing an
//! operation from a closed set means removing it and then every observation
//! that lost a possible source, recursively (`down`).
//!
//! Over closed sets, three levels of minimality are certified:
//!
//! * **1-minimal** (irreducible): the set is not linearizable, and the
//!   largest closed subset left after removing any single operation is
//!   linearizable. Every claim is backed by an exact decision. Reached with
//!   Zeller's ddmin followed by a certification pass.
//! * **subset-minimal**: every proper closed subset is linearizable.
//!   Linearizability is not monotone, so this is strictly stronger.
//!   Certified by enumerating subsets by increasing size, which also yields
//!   a minimum-cardinality closed conflict within the 1-minimal core.
//! * **unminimized**: the budget ran out; the set is still a verified
//!   conflict, just not certified small.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use crate::check::{decide_key, Config, Evidence, KeyOutcome, Minimality, Minimize};
use crate::model::{repaired_interval, Operation};
use crate::prep::{Init, KeyProblem, Sig, Val};
use crate::search::Limits;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    Lin,
    NonLin,
    Unknown,
}

/// Who may have produced what an observation saw.
///
/// The dependencies of an observation `r` of value `v` are: every producer
/// of `v` (or fetch-add, on arithmetic registers) that may precede `r` and
/// responds no earlier than `C_r`, the latest start of a definite overwrite
/// (installing something other than `v`) that responds before `r` starts;
/// plus that overwrite itself when it rules out some earlier producer (one
/// that may precede `r` but responds before `C_r`). This keeps cores local
/// in long histories that reuse values, and is exactly what lemma C needs
/// (AUDIT.md, section 5.2): an overwrite that rules out nothing is not
/// needed, and requiring it would drag its own sources into the core.
struct Sources {
    deps: HashMap<usize, Vec<usize>>,
}

impl Sources {
    fn new(ops: &[Operation], key_ops: &[usize], init: Init, skew: u64) -> Sources {
        let p = KeyProblem::build(ops, key_ops, init, skew);
        let n = p.ops.len();
        let mut producers: HashMap<u64, Vec<usize>> = HashMap::new(); // local, start order
        let mut adds: Vec<usize> = Vec::new();
        // Definite writers by end: (end, start, input index, installed value).
        let mut writers: Vec<(u64, u64, usize, Val)> = Vec::new();
        for i in 0..n {
            let so = &p.ops[i];
            match p.sig(i) {
                Sig::Write(Val::V(v)) | Sig::CasOk(_, Val::V(v)) | Sig::CasUnknown(_, Val::V(v)) => {
                    producers.entry(v).or_default().push(i)
                }
                Sig::Add(_) => adds.push(i),
                _ => {}
            }
            if let (Some(post), false) = (p.sig(i).definite_post(), so.optional) {
                writers.push((so.end, so.start, so.gidx, post));
            }
        }
        writers.sort_unstable();
        let mut deps = HashMap::new();
        // Observations in start order; writers swept by end. Keep the two
        // latest-starting writers with distinct installed values, ties broken
        // by the smallest input index.
        type Top = Option<(u64, std::cmp::Reverse<usize>, Val)>;
        let (mut top1, mut top2): (Top, Top) = (None, None);
        let mut wp = 0;
        for r in 0..n {
            let so = &p.ops[r];
            // A pending operation whose outcome is unknown observed nothing.
            let (Some(v), false) = (p.sig(r).required(), so.optional) else { continue };
            while wp < writers.len() && writers[wp].0 < so.start {
                let (_, ws, wg, val) = writers[wp];
                let cand = (ws, std::cmp::Reverse(wg), val);
                match top1 {
                    Some(t1) if t1.2 == val => {
                        if (cand.0, cand.1) > (t1.0, t1.1) {
                            top1 = Some(cand);
                        }
                    }
                    Some(t1) if (cand.0, cand.1) > (t1.0, t1.1) => {
                        top2 = top1;
                        top1 = Some(cand);
                    }
                    Some(_) => {
                        if top2.map_or(true, |t2| (cand.0, cand.1) > (t2.0, t2.1)) {
                            top2 = Some(cand);
                        }
                    }
                    None => top1 = Some(cand),
                }
                wp += 1;
            }
            let sep = match top1 {
                Some(t) if t.2 != Val::V(v) => Some(t),
                _ => top2,
            };
            let clobber = sep.map_or(0, |t| t.0);
            let mut d: Vec<usize> = Vec::new();
            let mut ruled_out = false;
            for &q in producers.get(&v).map_or(&[][..], |l| &l[..]).iter().chain(&adds) {
                if q != r && p.ops[q].start <= so.end {
                    if p.ops[q].end >= clobber {
                        d.push(p.ops[q].gidx);
                    } else {
                        ruled_out = true;
                    }
                }
            }
            if ruled_out {
                d.extend(sep.map(|t| t.1 .0));
            }
            deps.insert(so.gidx, d);
        }
        Sources { deps }
    }

    /// The largest source-closed subset of `s`.
    fn down(&self, s: &[usize]) -> Vec<usize> {
        let mut set: HashSet<usize> = s.iter().copied().collect();
        loop {
            let orphaned: Vec<usize> = set
                .iter()
                .copied()
                .filter(|r| self.deps.get(r).is_some_and(|d| d.iter().any(|q| !set.contains(q))))
                .collect();
            if orphaned.is_empty() {
                break;
            }
            for r in orphaned {
                set.remove(&r);
            }
        }
        let mut out: Vec<usize> = set.into_iter().collect();
        out.sort_unstable();
        out
    }

    /// The smallest source-closed superset of `s`.
    fn up(&self, s: &[usize]) -> Vec<usize> {
        let mut set: HashSet<usize> = s.iter().copied().collect();
        let mut work: Vec<usize> = s.to_vec();
        while let Some(r) = work.pop() {
            for &q in self.deps.get(&r).map_or(&[][..], |d| &d[..]) {
                if set.insert(q) {
                    work.push(q);
                }
            }
        }
        let mut out: Vec<usize> = set.into_iter().collect();
        out.sort_unstable();
        out
    }
}

struct Tester<'a> {
    ops: &'a [Operation],
    init: Init,
    cfg: &'a Config,
    limits: Limits,
    sources: Sources,
    cache: HashMap<Vec<usize>, Decision>,
    /// A refuted window (theorem F, sorted): every set that contains it is
    /// refuted, with no need to decide it.
    monotone: Option<Vec<usize>>,
}

/// Is the sorted slice `small` contained in the sorted slice `big`?
fn contains_sorted(big: &[usize], small: &[usize]) -> bool {
    let mut it = big.iter();
    small.iter().all(|x| it.by_ref().any(|y| y == x))
}

impl Tester<'_> {
    /// The minimization budget is spent (DEF-12): every loop below stops,
    /// and the conflict already proven is reported as it stands.
    fn expired(&self) -> bool {
        self.limits.deadline.is_some_and(|d| Instant::now() >= d)
    }

    /// Decides the closed set `subset` (sorted), with memoization.
    fn decide(&mut self, subset: &[usize]) -> Decision {
        if subset.is_empty() {
            return Decision::Lin;
        }
        if self.monotone.as_deref().is_some_and(|m| contains_sorted(subset, m)) {
            return Decision::NonLin;
        }
        if let Some(&d) = self.cache.get(subset) {
            return d;
        }
        if self.limits.deadline.is_some_and(|d| Instant::now() >= d) {
            return Decision::Unknown;
        }
        let d = match decide_key(self.ops, subset, self.init, self.cfg, &self.limits).outcome {
            KeyOutcome::Linearizable { .. } => Decision::Lin,
            KeyOutcome::Refuted { .. } => Decision::NonLin,
            KeyOutcome::Inconclusive(_) => Decision::Unknown,
        };
        self.cache.insert(subset.to_vec(), d);
        d
    }

    /// Closes `subset` downwards and decides it. Returns the closed set.
    fn test(&mut self, subset: &[usize]) -> (Vec<usize>, Decision) {
        if self.expired() {
            return (subset.to_vec(), Decision::Unknown);
        }
        let closed = self.sources.down(subset);
        let d = self.decide(&closed);
        (closed, d)
    }
}

/// Shrinks the refuted set `core` (input indices, one key, source-closed).
pub(crate) fn minimize(
    ops: &[Operation],
    core: Vec<usize>,
    evidence: Option<Evidence>,
    init: Init,
    cfg: &Config,
    deadline: Option<Instant>,
) -> (Vec<usize>, Minimality) {
    let max_exhaustive = match cfg.minimize {
        Minimize::Off => return (sorted(core), Minimality::Unminimized),
        Minimize::OneMinimal => 0,
        Minimize::SubsetMinimal { max_ops } => max_ops,
    };
    let limits = Limits { deadline, max_nodes: cfg.max_nodes.unwrap_or(u64::MAX), max_memory: cfg.max_memory_bytes };
    let sources = Sources::new(ops, &core, init, cfg.clock_skew);
    let (evidence, monotone) = match evidence {
        Some(Evidence::Refuted(ev)) => (Some(ev), None),
        Some(Evidence::Monotone(mut ev)) => {
            ev.sort_unstable();
            (Some(ev.clone()), Some(ev))
        }
        None => (None, None),
    };
    let mut t = Tester { ops, init, cfg, limits, sources, cache: HashMap::new(), monotone };

    // A polynomial refutation names a small conflicting set; its upward
    // closure is still refuted (lemmas G and Z' survive adding sources),
    // which is checked anyway before using it. A refuted window needs no
    // check: every superset of it is refuted (theorem F).
    let start = match evidence {
        Some(ev) => {
            let closed = t.sources.up(&ev);
            match t.decide(&closed) {
                Decision::NonLin => closed,
                _ => shrink_window(core, ops, &mut t),
            }
        }
        None => shrink_window(core, ops, &mut t),
    };
    let mut c = ddmin(start, &mut t);
    if !certify_one_minimal(&mut c, &mut t) {
        return (c, Minimality::Unminimized);
    }
    if c.len() <= max_exhaustive {
        if let Some(smaller) = exhaustive_minimum(&c, &mut t) {
            return (smaller, Minimality::SubsetMinimal);
        }
    }
    (c, Minimality::OneMinimal)
}

fn sorted(mut v: Vec<usize>) -> Vec<usize> {
    v.sort_unstable();
    v
}

/// Narrows a long refuted set to a time window: the shortest prefix (by
/// invocation time) whose closure is still refuted, then the shortest
/// suffix of that. Every candidate is decided exactly, so non-monotonicity
/// only makes the result less small, never wrong.
fn shrink_window(c: Vec<usize>, ops: &[Operation], t: &mut Tester<'_>) -> Vec<usize> {
    if c.len() <= 32 {
        return c;
    }
    let skew = t.cfg.clock_skew;
    let mut by_time = c.clone();
    by_time.sort_by_key(|&i| (repaired_interval(&ops[i], skew).0, i));
    let mut best = c;
    let (mut lo, mut hi) = (1usize, by_time.len());
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match t.test(&by_time[..mid]) {
            (closed, Decision::NonLin) => {
                best = closed;
                hi = mid;
            }
            _ => lo = mid + 1,
        }
    }
    by_time.truncate(hi);
    let (mut lo, mut hi) = (0usize, by_time.len().saturating_sub(1));
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        match t.test(&by_time[mid..]) {
            (closed, Decision::NonLin) => {
                best = closed;
                lo = mid;
            }
            _ => hi = mid - 1,
        }
    }
    best
}

/// Zeller & Hildebrandt's ddmin over closed sets. Invariant: `c` is closed
/// and refuted.
fn ddmin(mut c: Vec<usize>, t: &mut Tester<'_>) -> Vec<usize> {
    let mut n = 2usize;
    while c.len() >= 2 && !t.expired() {
        let chunks = split(&c, n);
        let mut reduced = false;
        for chunk in &chunks {
            if let (closed, Decision::NonLin) = t.test(chunk) {
                c = closed;
                n = 2;
                reduced = true;
                break;
            }
        }
        if !reduced && chunks.len() > 2 {
            for i in 0..chunks.len() {
                let complement: Vec<usize> =
                    chunks.iter().enumerate().filter(|(j, _)| *j != i).flat_map(|(_, ch)| ch.iter().copied()).collect();
                if let (closed, Decision::NonLin) = t.test(&complement) {
                    c = closed;
                    n = (n - 1).max(2);
                    reduced = true;
                    break;
                }
            }
        }
        if !reduced {
            if n >= c.len() {
                break;
            }
            n = (2 * n).min(c.len());
        }
    }
    c
}

fn split(c: &[usize], n: usize) -> Vec<Vec<usize>> {
    let n = n.min(c.len()).max(1);
    let mut out = Vec::with_capacity(n);
    let mut start = 0;
    for i in 0..n {
        let end = start + (c.len() - start) / (n - i);
        out.push(c[start..end].to_vec());
        start = end;
    }
    out
}

/// Removes single operations (with their dependent observations) while the
/// set stays refuted, then proves that every such removal is linearizable.
/// True iff that was proven.
fn certify_one_minimal(c: &mut Vec<usize>, t: &mut Tester<'_>) -> bool {
    let mut i = 0;
    let mut proven = true;
    while i < c.len() {
        if t.expired() {
            return false;
        }
        let mut trial = c.clone();
        trial.remove(i);
        match t.test(&trial) {
            (closed, Decision::NonLin) => {
                *c = closed;
                i = 0;
                proven = true;
            }
            (_, Decision::Lin) => i += 1,
            (_, Decision::Unknown) => {
                proven = false;
                i += 1;
            }
        }
    }
    proven
}

/// The smallest refuted closed subset of `c`, or `None` if the budget ran
/// out first. When `c` itself is returned, every proper closed subset was
/// shown linearizable.
fn exhaustive_minimum(c: &[usize], t: &mut Tester<'_>) -> Option<Vec<usize>> {
    let len = c.len();
    let mut seen: HashSet<Vec<usize>> = HashSet::new();
    for size in 1..len {
        let mut idx: Vec<usize> = (0..size).collect();
        loop {
            if t.expired() {
                return None;
            }
            let subset: Vec<usize> = idx.iter().map(|&i| c[i]).collect();
            let closed = t.sources.down(&subset);
            // Closing can only shrink a subset; a smaller closed set was
            // already met at its own size.
            if closed.len() == size && seen.insert(closed.clone()) {
                match t.decide(&closed) {
                    Decision::NonLin => return Some(closed),
                    Decision::Unknown => return None,
                    Decision::Lin => {}
                }
            }
            // Next combination in lexicographic order: bump the rightmost
            // position that is not at its maximum.
            let mut j = size;
            let mut found = false;
            while j > 0 {
                j -= 1;
                if idx[j] < j + len - size {
                    found = true;
                    break;
                }
            }
            if !found {
                break;
            }
            idx[j] += 1;
            for l in j + 1..size {
                idx[l] = idx[l - 1] + 1;
            }
        }
    }
    Some(c.to_vec())
}

#[cfg(test)]
mod tests {
    use super::split;

    #[test]
    fn split_covers_everything_in_order() {
        let c: Vec<usize> = (0..10).collect();
        for n in 1..=12 {
            let parts = split(&c, n);
            assert!(parts.iter().all(|p| !p.is_empty()));
            assert_eq!(parts.concat(), c);
        }
    }
}
