//! Static refutations in O(n log n), run before the exponential search.
//!
//! Both checks are necessary conditions for linearizability, so a hit is a
//! proof of violation; a miss proves nothing. They target exactly the shapes
//! that make the search explode under contention: a conflict between a few
//! operations hidden among many independent ones.
//!
//! * **Gap agreement** (AUDIT.md, lemma G): call *changer* any operation that
//!   may modify the register. Two reads whose intervals both fit in a stretch
//!   of time that no changer interval touches see the same content in every
//!   linearization, since each changer precedes both or follows both. So the
//!   reads of one gap must agree, must not contradict a failed CAS of the
//!   same gap, and in the first gap must match a known initial value.
//! * **Unique-source blocks** (AUDIT.md, lemma Z'): when a value has a single
//!   possible source (one producing operation, and no way for the initial
//!   value to serve its reads), its source and its reads form a block that
//!   occupies a contiguous stretch of every linearization, whatever the rest
//!   of the history looks like. Two blocks that must each precede the other
//!   (a 2-cycle of `f(A) < s(B)`) refute the history.

use std::collections::HashMap;

use crate::prep::{Init, KeyProblem, Sig, Val};

/// Time on an extended axis; -1 is "before everything".
pub(crate) type T = i128;

/// A pair `a != b` with `f[a] < s[b]` and `f[b] < s[a]`, if any. Blocks are
/// given as `(f, s)`: smallest end, largest start. O(k log k).
pub(crate) fn two_cycle(blocks: &[(T, T)]) -> Option<(usize, usize)> {
    let k = blocks.len();
    let mut by_f: Vec<usize> = (0..k).collect();
    by_f.sort_by_key(|&b| (blocks[b].0, b));
    let fs: Vec<T> = by_f.iter().map(|&b| blocks[b].0).collect();
    let none = (T::MIN, usize::MAX);
    let mut top: Vec<[(T, usize); 2]> = Vec::with_capacity(k + 1);
    let mut cur = [none, none];
    top.push(cur);
    for &b in &by_f {
        let s = blocks[b].1;
        if s > cur[0].0 {
            cur[1] = cur[0];
            cur[0] = (s, b);
        } else if s > cur[1].0 {
            cur[1] = (s, b);
        }
        top.push(cur);
    }
    (0..k).find_map(|b| {
        let best = top[fs.partition_point(|&f| f < blocks[b].1)];
        let other = if best[0].1 == b { best[1] } else { best[0] };
        (other.1 != usize::MAX && other.0 > blocks[b].0).then_some((other.1, b))
    })
}

/// When a static check proves the key non-linearizable, a small set of
/// operations (local indices) that is non-linearizable on its own.
pub(crate) fn refutes(p: &KeyProblem) -> Option<Vec<usize>> {
    gap_agreement(p).or_else(|| unique_source_cycle(p))
}

fn is_changer(s: Sig) -> bool {
    matches!(s, Sig::Write(_) | Sig::CasOk(..) | Sig::CasUnknown(..) | Sig::Add(_))
}

#[derive(Default)]
struct Gap {
    /// First read of the gap: (operation, value).
    read: Option<(usize, u64)>,
    /// Failed CAS of the gap: (operation, expected value).
    avoided: Vec<(usize, u64)>,
}

fn gap_agreement(p: &KeyProblem) -> Option<Vec<usize>> {
    let n = p.ops.len();
    // Covered integer times: union of changer intervals, merged when adjacent.
    let mut covered: Vec<(u64, u64)> = Vec::new();
    for i in 0..n {
        if is_changer(p.sig(i)) {
            let (s, e) = (p.ops[i].start, p.ops[i].end);
            match covered.last_mut() {
                // ops are sorted by start
                Some(last) if s <= last.1.saturating_add(1) => last.1 = last.1.max(e),
                _ => covered.push((s, e)),
            }
        }
    }
    let mut gaps: HashMap<usize, Gap> = HashMap::new();
    for i in 0..n {
        let sig = p.sig(i);
        if !matches!(sig, Sig::Read(_) | Sig::CasFail(_)) {
            continue;
        }
        let (s, e) = (p.ops[i].start, p.ops[i].end);
        let k = covered.partition_point(|&(_, b)| b < s);
        if k < covered.len() && covered[k].0 <= e {
            continue; // touches a changer: not inside a gap
        }
        let gap = gaps.entry(k).or_default();
        match sig {
            Sig::Read(v) => match gap.read {
                // Two reads of one gap see the same content.
                Some((r, w)) if w != v => return Some(vec![r, i]),
                Some(_) => {}
                None => gap.read = Some((i, v)),
            },
            Sig::CasFail(x) => gap.avoided.push((i, x)),
            _ => unreachable!(),
        }
    }
    let mut keys: Vec<usize> = gaps.keys().copied().collect();
    keys.sort_unstable();
    for k in keys {
        let gap = &gaps[&k];
        // In the first gap, nothing has modified the register yet.
        let initial = match p.init {
            Init::Known(_) if k == 0 => Some(p.init_val),
            _ => None,
        };
        if let (Some((r, v)), Some(c)) = (gap.read, initial) {
            if c != Val::V(v) {
                return Some(vec![r]);
            }
        }
        let held = gap.read.map(|(_, v)| Val::V(v)).or(initial);
        if let Some(Val::V(c)) = held {
            if let Some(&(cf, _)) = gap.avoided.iter().find(|&&(_, x)| x == c) {
                let mut ev = vec![cf];
                ev.extend(gap.read.map(|(r, _)| r));
                return Some(ev);
            }
        }
    }
    None
}

/// A block: its single source (none for the initial value), and the
/// operations achieving its smallest end and largest start.
struct Block {
    ops: [Option<usize>; 3],
}

fn unique_source_cycle(p: &KeyProblem) -> Option<Vec<usize>> {
    if p.arithmetic {
        return None;
    }
    let n = p.ops.len();
    let st = |i: usize| p.ops[i].start as T;
    let en = |i: usize| p.ops[i].end as T;
    // Earliest response among definite writers: a read can be served by the
    // initial value only if it may come before every definite writer.
    let first_writer = (0..n).filter(|&i| p.sig(i).definite_post().is_some()).min_by_key(|&i| (en(i), i));
    let first_writer_end = first_writer.map_or(T::MAX, en);
    let with_first = |mut ev: Vec<usize>| {
        ev.extend(first_writer);
        ev.sort_unstable();
        ev.dedup();
        Some(ev)
    };

    let mut producers: HashMap<u64, Vec<usize>> = HashMap::new();
    let mut reads: HashMap<u64, Vec<usize>> = HashMap::new();
    for i in 0..n {
        match p.sig(i) {
            // A successful CAS produces its new value; the value it requires
            // is not part of that value's block.
            Sig::Write(Val::V(v)) | Sig::CasUnknown(_, Val::V(v)) | Sig::CasOk(_, Val::V(v)) => {
                producers.entry(v).or_default().push(i)
            }
            Sig::Read(v) => reads.entry(v).or_default().push(i),
            _ => {}
        }
    }
    let mut extents: Vec<(T, T)> = Vec::new();
    let mut blocks: Vec<Block> = Vec::new();
    let mut values: Vec<u64> = reads.keys().copied().collect();
    values.sort_unstable();
    for v in values {
        let rs = &reads[&v];
        let initial_may_serve = match p.init {
            Init::Known(_) => p.init_val == Val::V(v),
            Init::Unknown => true,
        } && rs.iter().any(|&r| st(r) <= first_writer_end);
        let prods = producers.get(&v).map_or(&[][..], |x| &x[..]);
        let (source, f0, s0) = match (prods.len(), initial_may_serve) {
            // Nothing can produce the value read.
            (0, false) => return with_first(vec![rs[0]]),
            (1, false) => {
                let w = prods[0];
                if let Some(&r) = rs.iter().find(|&&r| en(r) < st(w)) {
                    // A read answered before its only source began.
                    return with_first(vec![w, r]);
                }
                (Some(w), en(w), st(w))
            }
            (0, true) => (None, -1, -1),
            _ => continue,
        };
        let f_op = rs.iter().copied().min_by_key(|&r| en(r)).expect("a value with reads");
        let s_op = rs.iter().copied().max_by_key(|&r| st(r)).expect("a value with reads");
        extents.push((f0.min(en(f_op)), s0.max(st(s_op))));
        blocks.push(Block { ops: [source, Some(f_op), Some(s_op)] });
    }
    let (a, b) = two_cycle(&extents)?;
    let ev: Vec<usize> = blocks[a].ops.iter().chain(&blocks[b].ops).flatten().copied().collect();
    with_first(ev)
}
