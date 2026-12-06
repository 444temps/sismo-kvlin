//! Polynomial decision for registers whose reads have a unique possible
//! source (Gibbons & Korach, "Testing shared memories", SIAM J. Comput. 1997).
//!
//! When every observed value is installed by at most one operation, each read
//! is bound to its dictating write and a linearization is a sequence of
//! *blocks* (a write followed by its reads). Block `A` must precede block `B`
//! iff some operation of `A` ends before some operation of `B` starts, i.e.
//! iff `f(A) < s(B)` with `f` the smallest end and `s` the largest start of a
//! block. That relation is acyclic iff it has no 2-cycle (AUDIT.md, lemma Z),
//! and a 2-cycle is found in O(k log k) with sorted prefix maxima. The order
//! itself comes from a heap-driven topological sort.
//!
//! The procedure is exact when the source of every read is forced. With an
//! unrecorded initial value that no read pins down, the initial value could
//! coincide with a written value and give a read a second possible source; in
//! that case a success is still a valid linearization (it uses a fresh initial
//! value) but a failure proves nothing, and the caller falls back to search.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

use crate::prep::{Init, KeyProblem, Sig, Val};

pub(crate) enum ZoneOutcome {
    /// Local indices in linearization order, and the initial value used when
    /// it was unrecorded.
    Linearizable { order: Vec<u32>, initial: Option<u64> },
    /// Refuted, with a small set of local indices that is refuted on its own.
    Refuted(Vec<usize>),
    /// The procedure does not apply, or cannot conclude (accept-only mode).
    Undecided,
}

use crate::precheck::T;

struct Block {
    writer: Option<u32>,
    reads: Vec<u32>,
    f: T,
    s: T,
}

pub(crate) fn decide(p: &KeyProblem) -> ZoneOutcome {
    let n = p.ops.len();
    let mut writer_of: HashMap<u64, u32> = HashMap::new();
    let mut others: Vec<u32> = Vec::new();
    let mut reads_of: HashMap<u64, Vec<u32>> = HashMap::new();
    for i in 0..n {
        match p.sig(i) {
            Sig::Write(Val::V(v)) => {
                if writer_of.insert(v, i as u32).is_some() {
                    return ZoneOutcome::Undecided; // two possible sources
                }
            }
            Sig::Write(Val::Other) => others.push(i as u32),
            Sig::Read(v) => reads_of.entry(v).or_default().push(i as u32),
            _ => return ZoneOutcome::Undecided,
        }
    }

    // Which value does the initial "virtual write" install? With an
    // unrecorded initial value pinned by an orphan read, that read goes into
    // every counterexample, so the pin survives in the subset.
    let mut accept_only = false;
    let mut pin: Option<usize> = None;
    let virtual_value: Option<u64> = match p.init {
        Init::Known(c) => {
            if p.init_val == Val::V(c) && writer_of.contains_key(&c) {
                return ZoneOutcome::Undecided; // initial value written again
            }
            match p.init_val {
                Val::V(c) => Some(c),
                Val::Other => None,
            }
        }
        Init::Unknown => {
            let mut orphan: Vec<u64> = reads_of.keys().filter(|v| !writer_of.contains_key(v)).copied().collect();
            orphan.sort_unstable();
            match orphan.len() {
                0 => {
                    accept_only = true;
                    None
                }
                1 => {
                    pin = Some(reads_of[&orphan[0]][0] as usize);
                    Some(orphan[0])
                }
                // Two values that nobody wrote: both must be the initial one.
                _ => {
                    let a = reads_of[&orphan[0]][0] as usize;
                    let b = reads_of[&orphan[1]][0] as usize;
                    return ZoneOutcome::Refuted(vec![a, b]);
                }
            }
        }
    };
    let initial_used = match p.init {
        Init::Known(_) => None,
        Init::Unknown => Some(virtual_value.unwrap_or_else(|| p.fresh_value())),
    };
    let fail = |mut ev: Vec<usize>| {
        if accept_only {
            return ZoneOutcome::Undecided;
        }
        ev.extend(pin);
        ev.sort_unstable();
        ev.dedup();
        ZoneOutcome::Refuted(ev)
    };

    let st = |i: u32| p.ops[i as usize].start as T;
    let en = |i: u32| p.ops[i as usize].end as T;

    let mut blocks: Vec<Block> = Vec::with_capacity(writer_of.len() + others.len() + 1);
    let mut values: Vec<u64> = writer_of.keys().copied().collect();
    values.sort_unstable();
    for v in values {
        let w = writer_of[&v];
        let reads = reads_of.remove(&v).unwrap_or_default();
        let (ws, we) = (st(w), en(w));
        let mut f = we;
        let mut s = ws;
        for &r in &reads {
            if en(r) < ws {
                // The read responded before its only source began.
                return fail(vec![w as usize, r as usize]);
            }
            f = f.min(en(r));
            s = s.max(st(r));
        }
        blocks.push(Block { writer: Some(w), reads, f, s });
    }
    for w in others {
        blocks.push(Block { writer: Some(w), reads: Vec::new(), f: en(w), s: st(w) });
    }
    if let Some(v) = virtual_value {
        let reads = reads_of.remove(&v).unwrap_or_default();
        let mut f: T = -1;
        let mut s: T = -1;
        for &r in &reads {
            f = f.min(en(r));
            s = s.max(st(r));
        }
        blocks.push(Block { writer: None, reads, f, s });
    }
    if let Some(rs) = reads_of.values().next() {
        // Some read observed a value that nothing can produce.
        return fail(vec![rs[0] as usize]);
    }

    let extents: Vec<(T, T)> = blocks.iter().map(|b| (b.f, b.s)).collect();
    if let Some((a, b)) = crate::precheck::two_cycle(&extents) {
        let mut ev = Vec::new();
        for blk in [&blocks[a], &blocks[b]] {
            ev.extend(blk.writer.map(|w| w as usize));
            if let Some(&r) = blk.reads.iter().min_by_key(|&&r| en(r)) {
                ev.push(r as usize);
            }
            if let Some(&r) = blk.reads.iter().max_by_key(|&&r| st(r)) {
                ev.push(r as usize);
            }
        }
        return fail(ev);
    }
    match topological_order(&blocks) {
        Some(order) => ZoneOutcome::Linearizable { order, initial: initial_used },
        None => fail((0..n).collect()),
    }
}

/// Kahn's algorithm on the implicit block order: `B` can come next iff its
/// largest start is no later than the smallest end of every other remaining
/// block. Only two candidates ever need testing (smallest `s`, smallest `f`).
fn topological_order(blocks: &[Block]) -> Option<Vec<u32>> {
    let k = blocks.len();
    let mut removed = vec![false; k];
    let mut by_s: BinaryHeap<Reverse<(T, usize)>> = (0..k).map(|b| Reverse((blocks[b].s, b))).collect();
    let mut by_f: BinaryHeap<Reverse<(T, usize)>> = (0..k).map(|b| Reverse((blocks[b].f, b))).collect();
    let mut order: Vec<u32> = Vec::new();
    for _ in 0..k {
        let clean = |h: &mut BinaryHeap<Reverse<(T, usize)>>, removed: &[bool]| {
            while let Some(&Reverse((_, b))) = h.peek() {
                if removed[b] {
                    h.pop();
                } else {
                    break;
                }
            }
        };
        clean(&mut by_s, &removed);
        clean(&mut by_f, &removed);
        let Reverse((f1, x1)) = *by_f.peek()?;
        // Second smallest f among remaining blocks.
        let top = by_f.pop().expect("peeked");
        clean(&mut by_f, &removed);
        let f2 = by_f.peek().map_or(T::MAX, |&Reverse((f, _))| f);
        by_f.push(top);
        let bound = |b: usize| if b == x1 { f2 } else { f1 };
        let Reverse((s1, b1)) = *by_s.peek()?;
        let pick = if s1 <= bound(b1) {
            b1
        } else if b1 != x1 && blocks[x1].s <= bound(x1) {
            x1
        } else {
            return None; // a cycle; excluded by `two_cycle`
        };
        removed[pick] = true;
        let blk = &blocks[pick];
        if let Some(w) = blk.writer {
            order.push(w);
        }
        let mut reads = blk.reads.clone();
        reads.sort_unstable(); // local indices are in start order
        order.extend(reads);
    }
    Some(order)
}
