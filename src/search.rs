//! Exact decision procedure for one key: a depth-first search over
//! linearizations (Wing & Gong) with memoization of explored states (Lowe),
//! made tractable under contention by
//!
//! * a **real-time frontier** computed in O(1): with operations sorted by
//!   start, the operations whose real-time predecessors are all placed are
//!   exactly the unplaced ones that start no later than `m`, the smallest
//!   response time among unplaced operations. That set is a prefix of the
//!   start order, so readiness needs no predecessor lists at all;
//! * a **compressed state key**: every placed short mandatory operation lies
//!   in a window of `T` positions after the first unplaced one, so a state is
//!   `(window offset, content, window bits, long-op bits)`, a few words
//!   regardless of history length;
//! * **symmetry reduction**: operations with the same transition and the same
//!   real-time successors are interchangeable; only start order is explored;
//! * **eager placement of pure observations** (a partial-order reduction): an
//!   enabled read or failed CAS whose predecessors are placed is placed at
//!   once, without branching;
//! * **observation-driven placement of pending writers**: an operation whose
//!   response never came is placed only right before an operation that
//!   observes the register, or not at all, and only while some mandatory
//!   observer is ready to end the run of pending writers (lemma Q);
//! * **dominance between states** (AUDIT.md, section 4.13): pending writers
//!   of one signature form a chain, so the pending writers spent so far are a
//!   vector of counters. A state that spent no more of each chain than a
//!   state already explored, with the same mandatory operations placed and
//!   the same content, can complete whenever the explored one can: the memo
//!   keeps an antichain of minimal vectors per group and prunes every
//!   dominated state, not just exact repetitions;
//! * the **source prune**: an unplaced equality observation of `v` while the
//!   register holds something else needs an unplaced producer of `v` that is
//!   not separated from it by a definite overwrite in real time;
//! * **earliest-deadline move ordering**, with priority to operations that
//!   install a value some ready read is waiting for;
//! * **local refutation** (AUDIT.md, sections 4.16 and 4.18): when the
//!   search stalls, it pauses at deterministic node milestones and tries to
//!   refute small windows, each relaxed into an independent problem
//!   (`window::relax`): around the observation the source prune cut on most
//!   since the last pause, around observations that no producer can serve,
//!   and around the deepest point it reached. A refuted window is a proof
//!   for the whole key; the choice of windows is only a heuristic.
//!
//! The candidate moves of every frame live in one shared stack that is
//! truncated on backtrack: once warm, exploring a node allocates nothing.
//! Soundness and completeness arguments are in AUDIT.md.

use std::collections::HashMap;
use std::time::Instant;

use crate::bits;
use crate::domain::{step_targets, Content, Domain, Kind, DISABLED};
use crate::memo::{max_width, DomMemo, Memo, States};
use crate::model::PENDING;
use crate::prep::{Init, KeyProblem, Sig, Val};
use crate::window;

const NONE: u32 = u32::MAX;
/// High bit of a candidate: take the second branch of the transition.
const ALT: u32 = 1 << 31;
/// How far past the ready frontier the source prune looks.
const LOOKAHEAD: usize = 64;
/// Source scans longer than this leave the observation unpruned (sound).
const SOURCE_SCAN: usize = 4096;
/// Header bit of the state key: the next operation must observe (keys
/// without pending writers only; otherwise the obligation is a lane of the
/// dominance vector).
const OBLIGATION: u64 = 1 << 31;
/// First node milestone at which a stalled search tries local refutations
/// (at least this many nodes, and at least `PAUSE_PER_OP` per operation);
/// later milestones double. Searches that end before it pay nothing.
const FIRST_PAUSE: u64 = 1 << 17;
const PAUSE_PER_OP: u64 = 16;
/// At a milestone `P`, local refutations may spend `P / WINDOW_SHARE` nodes:
/// in total, at most a sixteenth of what the main search spent.
const WINDOW_SHARE: u64 = 32;
/// Window widths tried around a center, in operations.
const WINDOWS: [usize; 6] = [4, 8, 16, 32, 64, 128];
/// Unserved observations tried per round of local refutations.
const UNSERVED_PER_ROUND: usize = 4;

/// A resource the search ran out of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Exhausted {
    Time,
    Nodes,
    Memory,
    StateTooLarge,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub deadline: Option<Instant>,
    pub max_nodes: u64,
    pub max_memory: usize,
}

#[derive(Debug)]
pub(crate) enum Outcome {
    /// A linearization (indices into `KeyProblem::ops`, every operation
    /// included) and, when the initial value was unrecorded, a concrete
    /// initial value that explains it.
    Found {
        order: Vec<u32>,
        initial: Option<u64>,
    },
    /// Not linearizable; when a local refutation proved it, the window that
    /// was refuted (input indices): a monotone core.
    Refuted(Option<Vec<usize>>),
    Exhausted(Exhausted),
}

/// Work done by one search.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SearchStats {
    /// Transitions tried, including those of local refutations.
    pub nodes: u64,
    /// Among `nodes`, those spent searching the relaxations of windows
    /// (local refutations, AUDIT.md 4.16 and 4.18); the rest is the main
    /// search.
    pub window_nodes: u64,
    /// States held by the state table. With pending writers, the table
    /// keeps only the states no other dominates (AUDIT.md, section 4.13).
    pub states: u64,
    /// Bytes held by the state table.
    pub memo_bytes: u64,
    /// Width of the state window, in operations.
    pub window: u32,
    /// Mandatory operations tracked outside the window (pending writers are
    /// tracked by one counter per chain).
    pub long_ops: u32,
}

/// Chains of pending writers (AUDIT.md, section 4.13). All pending writers
/// of one signature are comparable for the symmetry order of proposition S
/// (no successors, predecessors growing with the start), so they are placed
/// in start order and the placed ones are a prefix of their chain: a counter.
struct Chains {
    /// `ops[start[r]..start[r + 1]]`: the members of chain `r`, in order.
    ops: Vec<u32>,
    start: Vec<u32>,
    /// Chain of each operation (`NONE` for mandatory ones).
    of: Vec<u32>,
    /// Counter lane of chain `r`: word and bit offset in the packed vector.
    word: Vec<u32>,
    shift: Vec<u32>,
    /// Guard bit of every lane, per word (see `memo::dominated_by`).
    guards: Vec<u64>,
}

/// Lane of the observation obligation: bit 0 of word 0, guard bit 1.
const OB_BIT: u64 = 1;

impl Chains {
    fn build(optional: &[bool], sig: &[u32]) -> Chains {
        let n = optional.len();
        let mut by_sig: HashMap<u32, u32> = HashMap::new();
        let mut members: Vec<Vec<u32>> = Vec::new();
        let mut of = vec![NONE; n];
        // Operations are in start order, which is chain order.
        for i in 0..n {
            if optional[i] {
                let r = *by_sig.entry(sig[i]).or_insert_with(|| {
                    members.push(Vec::new());
                    (members.len() - 1) as u32
                });
                of[i] = r;
                members[r as usize].push(i as u32);
            }
        }
        let mut ops = Vec::with_capacity(members.iter().map(Vec::len).sum());
        let mut start = Vec::with_capacity(members.len() + 1);
        let mut word = Vec::with_capacity(members.len());
        let mut shift = Vec::with_capacity(members.len());
        // Word 0 starts with the obligation lane (value bit 0, guard bit 1).
        let mut guards: Vec<u64> = vec![0b10];
        let mut used = 2u32;
        for m in &members {
            start.push(ops.len() as u32);
            ops.extend_from_slice(m);
            // A counter in 0..=len needs `bits` value bits, plus its guard.
            let bits = 64 - (m.len() as u64).leading_zeros();
            let lane = bits + 1;
            if used + lane > 64 {
                guards.push(0);
                used = 0;
            }
            let w = guards.len() - 1;
            word.push(w as u32);
            shift.push(used);
            guards[w] |= 1u64 << (used + bits);
            used += lane;
        }
        start.push(ops.len() as u32);
        Chains { ops, start, of, word, shift, guards }
    }

    fn len(&self) -> usize {
        self.word.len()
    }

    fn words(&self) -> usize {
        self.guards.len()
    }
}

/// Everything that does not change during the search.
struct Static {
    n: usize,
    mandatory: usize,
    st: Vec<u64>,
    en: Vec<u64>,
    sig: Vec<u32>,
    optional: Vec<bool>,
    pure: Vec<bool>,
    observes: Vec<bool>,
    class_prev: Vec<u32>,
    by_end: Vec<u32>,
    end_rank: Vec<u32>,
    horizon: Vec<u32>,
    /// Operations that the window scan skips: long mandatory operations and
    /// pending writers (which live in chains).
    skip_mask: Vec<u64>,
    long_list: Vec<u32>,
    long_slot: Vec<u32>,
    win_words: usize,
    long_words: usize,
    chains: Chains,
    req_mask: Vec<u64>,
    req_val: Vec<u64>,
    /// Per observation: its producer list, how many producers start no
    /// later than it ends, and the earliest response a source may have (the
    /// latest start of a definite overwrite that must separate an earlier
    /// source from it; 0 when there is none).
    req_prod: Vec<u32>,
    req_hi: Vec<u32>,
    req_clobber: Vec<u64>,
    /// Per observation: the definite overwrite whose start is `req_clobber`
    /// (`NONE` when there is none).
    req_sep: Vec<u32>,
    /// Per observation: how many `Add` operations start no later than it
    /// ends (a prefix of `adds`).
    req_adds: Vec<u32>,
    prod_lists: Vec<Vec<u32>>,
    prod_index: HashMap<u64, u32>,
    /// `Add` operations in start order, and their deltas.
    adds: Vec<u32>,
    add_delta: Vec<u64>,
    /// `add_prefix[j]`: sum of the deltas of `adds[..j]` (exact, no wrap).
    add_prefix: Vec<u128>,
    /// Distinct values installed by some producer, sorted, with their list.
    prod_vals: Vec<(u64, u32)>,
    /// Monotone counter: every operation that may change the register adds
    /// a positive amount, and no sum overflows. Then the content never
    /// decreases, and never exceeds itself plus the unplaced increments.
    monotone: bool,
    /// Per operation, the amount it adds on a monotone counter (0 for pure
    /// observations).
    increment: Vec<u64>,
    total_increment: u64,
}

/// Number of entries of the sorted slice that are `<= x`.
fn count_le(sorted: &[u64], x: u64) -> usize {
    sorted.partition_point(|&s| s <= x)
}

impl Static {
    fn build(p: &KeyProblem) -> Result<Static, Exhausted> {
        let n = p.ops.len();
        assert!(n < (1 << 30), "too many operations on a single key");
        let st: Vec<u64> = p.ops.iter().map(|o| o.start).collect();
        let en: Vec<u64> = p.ops.iter().map(|o| o.end).collect();
        let sig: Vec<u32> = p.ops.iter().map(|o| o.sig).collect();
        let optional: Vec<bool> = p.ops.iter().map(|o| o.optional).collect();
        let mandatory = optional.iter().filter(|&&o| !o).count();
        let pure: Vec<bool> = p.sigs.iter().map(|s| s.is_pure()).collect();
        let observes: Vec<bool> = p.sigs.iter().map(|s| s.observes()).collect();

        let mut by_end: Vec<u32> = (0..n as u32).collect();
        by_end.sort_by_key(|&i| (en[i as usize], i));
        let mut end_rank = vec![0u32; n];
        for (r, &i) in by_end.iter().enumerate() {
            end_rank[i as usize] = r as u32;
        }
        let mut horizon: Vec<u32> = by_end.iter().map(|&i| count_le(&st, en[i as usize]) as u32).collect();
        horizon.push(n as u32);

        let chains = Chains::build(&optional, &sig);

        // Window width: every placed short mandatory operation sits within
        // `span(k)` positions of the first unplaced short mandatory operation
        // `k`. Pending writers are tracked by their chains, not here.
        let spans: Vec<usize> = (0..n).map(|i| count_le(&st, en[i]) - i).collect();
        let mut sorted_spans: Vec<usize> = (0..n).filter(|&i| !optional[i]).map(|i| spans[i]).collect();
        sorted_spans.sort_unstable();
        let n_mand = sorted_spans.len();
        let vec_words = if chains.len() > 0 { chains.words() } else { 0 };
        let mut best: Option<(usize, usize)> = None; // (cost, win_words)
        for w in 1..max_width() {
            let t = 64 * w;
            let n_long = n_mand - sorted_spans.partition_point(|&s| s <= t);
            let kw = 1 + w + bits::words_for(n_long);
            if kw <= max_width() {
                let cost = (kw + vec_words) * 64 + n_long;
                if best.map_or(true, |b| cost < b.0) {
                    best = Some((cost, w));
                }
            }
            if n_long == 0 {
                break;
            }
        }
        let (_, win_words) = best.ok_or(Exhausted::StateTooLarge)?;
        let t = 64 * win_words;
        let nw = bits::words_for(n);
        let mut skip_mask = vec![0u64; nw];
        let mut long_list = Vec::new();
        let mut long_slot = vec![NONE; n];
        for i in 0..n {
            if optional[i] {
                bits::set(&mut skip_mask, i);
            } else if spans[i] > t {
                bits::set(&mut skip_mask, i);
                long_slot[i] = long_list.len() as u32;
                long_list.push(i as u32);
            }
        }
        let long_words = bits::words_for(long_list.len());

        // Symmetry: two operations with the same transition and optionality
        // can be exchanged whenever one dominates the other in real time
        // (no more predecessors, no fewer successors). Any chain cover of
        // that dominance order may be imposed as a placement order; a
        // patience sort builds a minimum one (AUDIT.md, proposition S).
        let mut sorted_en = en.clone();
        sorted_en.sort_unstable();
        let preds: Vec<usize> = (0..n).map(|i| sorted_en.partition_point(|&e| e < st[i])).collect();
        let succs: Vec<usize> = (0..n).map(|i| n - count_le(&st, en[i])).collect();
        let mut groups: HashMap<(u32, bool), Vec<u32>> = HashMap::new();
        for i in 0..n {
            groups.entry((sig[i], optional[i])).or_default().push(i as u32);
        }
        let mut class_prev = vec![NONE; n];
        for members in groups.values_mut() {
            members.sort_by_key(|&i| (preds[i as usize], std::cmp::Reverse(succs[i as usize]), i));
            // tails: (successor count of the chain's last member, member),
            // sorted by successor count.
            let mut tails: Vec<(usize, u32)> = Vec::new();
            for &i in members.iter() {
                let sc = succs[i as usize];
                let j = tails.partition_point(|&(t, _)| t < sc);
                if j < tails.len() {
                    class_prev[i as usize] = tails[j].1;
                    tails[j] = (sc, i);
                } else {
                    tails.push((sc, i));
                }
            }
        }
        // The chain cover of the pending writers of one signature is the
        // single chain in start order (they have no successors).
        debug_assert!((0..chains.len()).all(|r| {
            let members = &chains.ops[chains.start[r] as usize..chains.start[r + 1] as usize];
            members
                .iter()
                .enumerate()
                .all(|(j, &i)| class_prev[i as usize] == if j == 0 { NONE } else { members[j - 1] })
        }));

        // Source prune data.
        let sig_of = |i: usize| p.sigs[sig[i] as usize];
        let mut req_mask = vec![0u64; nw];
        let mut req_val = vec![0u64; n];
        let mut prod_index: HashMap<u64, u32> = HashMap::new();
        let mut prod_lists: Vec<Vec<u32>> = Vec::new();
        let mut adds: Vec<u32> = Vec::new();
        let mut add_delta = vec![0u64; n];
        let mut writers: Vec<(u64, u64, Val, u32)> = Vec::new(); // (end, start, post, op)
        for i in 0..n {
            let s = sig_of(i);
            // Optional operations never have to be placed, so they are never
            // observations that must stay satisfiable.
            if let (Some(v), false) = (s.required(), optional[i]) {
                bits::set(&mut req_mask, i);
                req_val[i] = v;
            }
            match s {
                Sig::Write(Val::V(v)) | Sig::CasOk(_, Val::V(v)) | Sig::CasUnknown(_, Val::V(v)) => {
                    let id = *prod_index.entry(v).or_insert_with(|| {
                        prod_lists.push(Vec::new());
                        (prod_lists.len() - 1) as u32
                    });
                    prod_lists[id as usize].push(i as u32);
                }
                Sig::Add(d) => {
                    adds.push(i as u32);
                    add_delta[i] = d;
                }
                _ => {}
            }
            // Optional writers may never take effect, so they never
            // separate a source from its observation.
            if let (Some(post), false) = (s.definite_post(), optional[i]) {
                writers.push((en[i], st[i], post, i as u32));
            }
        }
        writers.sort_unstable();
        let mut prod_vals: Vec<(u64, u32)> = prod_index.iter().map(|(&v, &l)| (v, l)).collect();
        prod_vals.sort_unstable();
        let mut add_prefix: Vec<u128> = Vec::with_capacity(adds.len() + 1);
        add_prefix.push(0);
        for &a in &adds {
            add_prefix.push(add_prefix[add_prefix.len() - 1] + add_delta[a as usize] as u128);
        }
        prod_lists.push(Vec::new()); // for values nobody produces
        let empty_list = (prod_lists.len() - 1) as u32;

        let mut req_prod = vec![empty_list; n];
        let mut req_hi = vec![0u32; n];
        let mut req_clobber = vec![0u64; n];
        let mut req_sep = vec![NONE; n];
        let mut req_adds = vec![0u32; n];
        // (start, installed value, op)
        let mut top1: Option<(u64, Val, u32)> = None;
        let mut top2: Option<(u64, Val, u32)> = None;
        let mut wp = 0;
        for r in 0..n {
            if !bits::get(&req_mask, r) {
                continue;
            }
            // Top two definite overwrites by start, with distinct installed
            // values, among those that respond before `r` starts.
            while wp < writers.len() && writers[wp].0 < st[r] {
                let (_, s, val, w) = writers[wp];
                match top1 {
                    Some((s1, v1, _)) if v1 == val => {
                        if s > s1 {
                            top1 = Some((s, v1, w));
                        }
                    }
                    Some(t1) if s > t1.0 => {
                        top2 = Some(t1);
                        top1 = Some((s, val, w));
                    }
                    Some(_) => {
                        if top2.map_or(true, |(s2, _, _)| s > s2) {
                            top2 = Some((s, val, w));
                        }
                    }
                    None => top1 = Some((s, val, w)),
                }
                wp += 1;
            }
            let v = req_val[r];
            let sep = match top1 {
                Some(t1) if t1.1 != Val::V(v) => Some(t1),
                _ => top2,
            };
            let clobber = sep.map(|t| t.0);
            req_sep[r] = sep.map_or(NONE, |t| t.2);
            req_adds[r] = adds.partition_point(|&a| st[a as usize] <= en[r]) as u32;
            let list = prod_index.get(&v).copied().unwrap_or(empty_list);
            req_prod[r] = list;
            req_hi[r] = prod_lists[list as usize].partition_point(|&q| st[q as usize] <= en[r]) as u32;
            // A source responding before the separating overwrite starts is
            // overwritten before `r`: it needs `end >= clobber`.
            req_clobber[r] = clobber.unwrap_or(0);
        }

        // Monotone counters (AUDIT.md, lemma M).
        let mut increment = vec![0u64; n];
        let mut monotone = p.arithmetic && matches!(p.init, Init::Known(_));
        let mut total: u128 = 0;
        for (i, inc) in increment.iter_mut().enumerate() {
            let d = match sig_of(i) {
                Sig::Add(d) => Some(d),
                Sig::CasOk(e, Val::V(nv)) if nv > e => Some(nv - e),
                Sig::Read(_) | Sig::CasFail(_) => Some(0),
                _ => None,
            };
            match d {
                Some(d) if d < (1 << 63) && (d > 0 || sig_of(i).is_pure()) => {
                    *inc = d;
                    total += d as u128;
                }
                _ => monotone = false,
            }
        }
        let start_value = match (p.init, p.init_val) {
            (Init::Known(_), Val::V(c)) => c as u128,
            _ => 0,
        };
        if start_value + total > u64::MAX as u128 {
            monotone = false;
        }
        let total_increment = if monotone { total as u64 } else { 0 };
        if !monotone {
            // Not tracked: avoids overflow on keys where the sum is meaningless.
            increment.iter_mut().for_each(|x| *x = 0);
        }

        Ok(Static {
            n,
            mandatory,
            st,
            en,
            sig,
            optional,
            pure,
            observes,
            class_prev,
            by_end,
            end_rank,
            horizon,
            skip_mask,
            long_list,
            long_slot,
            win_words,
            long_words,
            chains,
            req_mask,
            req_val,
            req_prod,
            req_hi,
            req_clobber,
            req_sep,
            req_adds,
            prod_lists,
            prod_index,
            adds,
            add_delta,
            add_prefix,
            prod_vals,
            monotone,
            increment,
            total_increment,
        })
    }
}

impl Static {
    /// Observations that no producer can serve (AUDIT.md, section 4.18): a
    /// definite overwrite of another value responds before the observation
    /// starts, every producer of the value responds before that overwrite
    /// starts, and no fetch-add can precede the observation. In start order.
    ///
    /// This is only a filter: each one is tried as the window
    /// `{overwrite, observation}` and refuted (or not) by the search, like
    /// any other window (theorem F). Producer lists longer than
    /// `SOURCE_SCAN` are not scanned (the observation is then left out).
    fn unserved(&self) -> Vec<usize> {
        (0..self.n)
            .filter(|&r| {
                if !bits::get(&self.req_mask, r) || self.req_sep[r] == NONE || self.req_adds[r] != 0 {
                    return false;
                }
                let list = &self.prod_lists[self.req_prod[r] as usize][..self.req_hi[r] as usize];
                list.len() <= SOURCE_SCAN
                    && !list.iter().any(|&q| q as usize != r && self.en[q as usize] >= self.req_clobber[r])
            })
            .collect()
    }

    /// The window `{separating overwrite, r}` (just `{r}` without one).
    fn separation_window(&self, r: usize) -> Vec<usize> {
        match self.req_sep[r] {
            NONE => vec![r],
            w => {
                let mut v = vec![w as usize, r];
                v.sort_unstable();
                v
            }
        }
    }
}

/// What a frame must restore when it is popped.
#[derive(Debug, Clone, Copy)]
struct Saved {
    content: u32,
    k: u32,
    e0: u32,
    obligation: bool,
}

#[derive(Debug, Clone, Copy)]
struct Frame {
    /// The operation placed to reach this frame (`NONE` at the root).
    op: u32,
    saved: Saved,
    /// This frame's candidates are `cands[first..last]`, tried from `next`.
    first: u32,
    next: u32,
    last: u32,
}

/// The search over one key.
pub(crate) struct Search {
    s: Static,
    dom: Domain,
    done: Vec<u64>,
    pend_end: Vec<u64>,
    long_done: Vec<u64>,
    /// Per chain of pending writers: how many are placed.
    chain_pos: Vec<u32>,
    /// The dominance vector: the obligation lane and the chain counters,
    /// packed with guard bits (empty when there is no pending writer).
    packed: Vec<u64>,
    content: u32,
    /// The previous move was an optional writer: the next must observe.
    obligation: bool,
    /// First unplaced short mandatory operation, in start order.
    k: u32,
    /// End rank of the first unplaced operation, in end order.
    e0: u32,
    placed_mandatory: usize,
    /// Sum of the increments placed so far (monotone counters).
    placed_increment: u64,
    /// Sum of the deltas of the `Add` operations placed so far.
    placed_adds: u128,
    frames: Vec<Frame>,
    cands: Vec<u32>,
    // Scratch buffers, reused at every node.
    ready: Vec<u32>,
    waiting: Vec<u64>,
    ranked: Vec<(u8, u64, u32)>,
    memo: States,
    key: Vec<u64>,
    nodes: u64,
    /// Nodes spent in the relaxations of windows.
    window_nodes: u64,
    /// The root frame has been pushed (the search can be resumed).
    started: bool,
    /// Largest value `k` has taken: how far the search ever got.
    deepest: u32,
    /// Per observation (local index): branches the source prune cut on it
    /// since the last round of local refutations.
    cuts: Vec<u32>,
}

impl Search {
    fn new(p: &KeyProblem) -> Result<Search, Exhausted> {
        let s = Static::build(p)?;
        let n = s.n;
        let nw = bits::words_for(n);
        let key_words = 1 + s.win_words + s.long_words;
        let memo = if s.chains.len() == 0 {
            States::Exact(Memo::for_width(key_words).ok_or(Exhausted::StateTooLarge)?)
        } else {
            let guards = s.chains.guards.clone().into_boxed_slice();
            States::Dominance(DomMemo::for_width(key_words, guards).ok_or(Exhausted::StateTooLarge)?)
        };
        let packed = if s.chains.len() == 0 { Vec::new() } else { vec![0u64; s.chains.words()] };
        let mut dom = Domain::new(&p.sigs);
        let content = match p.init {
            Init::Known(_) => dom.intern(Content::Val(p.init_val)),
            Init::Unknown => dom.intern(Content::Sym { off: 0, excl: Box::new([]) }),
        };
        let mut pend_end = vec![0u64; nw];
        for i in 0..n {
            bits::set(&mut pend_end, i);
        }
        let mut search = Search {
            dom,
            done: vec![0u64; nw],
            pend_end,
            long_done: vec![0u64; s.long_words],
            chain_pos: vec![0; s.chains.len()],
            packed,
            content,
            obligation: false,
            k: 0,
            e0: 0,
            placed_mandatory: 0,
            placed_increment: 0,
            placed_adds: 0,
            frames: Vec::with_capacity(n + 1),
            cands: Vec::with_capacity(2 * n + 64),
            ready: Vec::new(),
            waiting: Vec::new(),
            ranked: Vec::new(),
            memo,
            key: vec![0u64; key_words],
            nodes: 0,
            window_nodes: 0,
            started: false,
            deepest: 0,
            cuts: vec![0; n],
            s,
        };
        search.k = bits::next_clear2(&search.done, &search.s.skip_mask, 0, n).unwrap_or(n) as u32;
        Ok(search)
    }

    fn stats(&self) -> SearchStats {
        SearchStats {
            nodes: self.nodes,
            window_nodes: self.window_nodes,
            states: self.memo.len() as u64,
            memo_bytes: self.memo.bytes() as u64,
            window: (64 * self.s.win_words) as u32,
            long_ops: self.s.long_list.len() as u32,
        }
    }

    /// `m` (smallest response time among unplaced operations) and the ready
    /// horizon (number of operations that start no later than `m`).
    #[inline]
    fn frontier(&self) -> (u64, usize) {
        let e0 = self.e0 as usize;
        if e0 < self.s.n {
            (self.s.en[self.s.by_end[e0] as usize], self.s.horizon[e0] as usize)
        } else {
            (PENDING, self.s.n)
        }
    }

    #[inline]
    fn allowed(&self, i: usize) -> bool {
        let p = self.s.class_prev[i];
        (p == NONE || bits::get(&self.done, p as usize))
            && (!self.obligation || self.s.observes[self.s.sig[i] as usize])
    }

    #[inline]
    fn set_obligation(&mut self, ob: bool) {
        self.obligation = ob;
        if let Some(w) = self.packed.first_mut() {
            *w = (*w & !OB_BIT) | u64::from(ob);
        }
    }

    #[inline]
    fn place(&mut self, i: usize, c: u32) {
        let n = self.s.n;
        debug_assert!(!bits::get(&self.done, i));
        debug_assert!(
            self.s.optional[i] || self.s.long_slot[i] != NONE || i < self.k as usize + 64 * self.s.win_words,
            "window invariant"
        );
        bits::set(&mut self.done, i);
        let r = self.s.end_rank[i] as usize;
        bits::clear(&mut self.pend_end, r);
        let slot = self.s.long_slot[i];
        if slot != NONE {
            bits::set(&mut self.long_done, slot as usize);
        }
        self.content = c;
        self.set_obligation(self.s.optional[i]);
        self.placed_increment += self.s.increment[i];
        self.placed_adds += self.s.add_delta[i] as u128;
        let chain = self.s.chains.of[i];
        if chain == NONE {
            self.placed_mandatory += 1;
        } else {
            let ch = chain as usize;
            debug_assert_eq!(self.s.chains.ops[(self.s.chains.start[ch] + self.chain_pos[ch]) as usize] as usize, i);
            self.chain_pos[ch] += 1;
            self.packed[self.s.chains.word[ch] as usize] += 1u64 << self.s.chains.shift[ch];
        }
        if i == self.k as usize {
            self.k = bits::next_clear2(&self.done, &self.s.skip_mask, i + 1, n).unwrap_or(n) as u32;
            self.deepest = self.deepest.max(self.k);
        }
        if r == self.e0 as usize {
            self.e0 = bits::next_set_masked(&self.pend_end, None, r + 1, n).unwrap_or(n) as u32;
        }
    }

    #[inline]
    fn unplace(&mut self, i: usize, saved: Saved) {
        bits::clear(&mut self.done, i);
        bits::set(&mut self.pend_end, self.s.end_rank[i] as usize);
        let slot = self.s.long_slot[i];
        if slot != NONE {
            bits::clear(&mut self.long_done, slot as usize);
        }
        let chain = self.s.chains.of[i];
        if chain == NONE {
            self.placed_mandatory -= 1;
        } else {
            let ch = chain as usize;
            self.chain_pos[ch] -= 1;
            self.packed[self.s.chains.word[ch] as usize] -= 1u64 << self.s.chains.shift[ch];
        }
        self.placed_increment -= self.s.increment[i];
        self.placed_adds -= self.s.add_delta[i] as u128;
        self.content = saved.content;
        self.set_obligation(saved.obligation);
        self.k = saved.k;
        self.e0 = saved.e0;
    }

    fn saved(&self) -> Saved {
        Saved { content: self.content, k: self.k, e0: self.e0, obligation: self.obligation }
    }

    /// Writes the compressed key of the current state into `self.key` (the
    /// group key, when the key has pending writers; `self.packed` is then
    /// the rest of the state).
    #[inline]
    fn state_key(&mut self) {
        let k = self.k as usize;
        let flag = if self.obligation && self.packed.is_empty() { OBLIGATION } else { 0 };
        self.key[0] = ((self.k as u64) << 32) | flag | self.content as u64;
        for w in 0..self.s.win_words {
            let pos = k + 64 * w;
            self.key[1 + w] = bits::extract(&self.done, pos) & !bits::extract(&self.s.skip_mask, pos);
        }
        let base = 1 + self.s.win_words;
        self.key[base..base + self.s.long_words].copy_from_slice(&self.long_done);
    }

    /// Is the unplaced observation `r` still satisfiable from here?
    #[inline]
    fn observation_alive(&self, r: usize, held: Option<u64>) -> bool {
        let want = self.s.req_val[r];
        if self.s.monotone {
            if let Some(c) = held {
                // The counter never goes down, and can rise at most by what
                // is still unplaced.
                let headroom = self.s.total_increment - self.placed_increment;
                if want < c || want - c > headroom {
                    return false;
                }
            }
        }
        if held == Some(want) {
            return true;
        }
        let clobber = self.s.req_clobber[r];
        if self.producer_left(self.s.req_prod[r], self.s.req_hi[r] as usize, clobber, r) {
            return true;
        }
        // An `Add` may also have produced the value. With two or more
        // unplaced candidates, the value must still be within reach of a
        // base (lemma A). With exactly one, `a`, it is a source only if it
        // is not overwritten before `r` and the content just before it,
        // `want - delta`, is either held now or installed by an unplaced
        // producer (no other `Add` can come in between).
        let mut single: Option<usize> = None;
        for (scanned, &a) in self.s.adds[..self.s.req_adds[r] as usize].iter().rev().enumerate() {
            let a = a as usize;
            if scanned >= SOURCE_SCAN {
                return self.within_reach(r, want, held);
            }
            if !bits::get(&self.done, a) {
                if single.is_some() {
                    return self.within_reach(r, want, held);
                }
                single = Some(a);
            }
        }
        let Some(a) = single else { return false };
        if self.s.en[a] < clobber {
            return false;
        }
        let pre = want.wrapping_sub(self.s.add_delta[a]);
        if held == Some(pre) {
            return true;
        }
        match self.s.prod_index.get(&pre) {
            Some(&list) => {
                let hi = self.s.prod_lists[list as usize].partition_point(|&q| self.s.st[q as usize] <= self.s.en[r]);
                self.producer_left(list, hi, 0, r)
            }
            None => false,
        }
    }

    /// Lemma A (AUDIT.md, section 4.14): the content `r` sees is the last
    /// non-`Add` modifier's value (or the content held now) plus a sum of
    /// unplaced deltas, so `want` is within reach only if
    /// `(want - base) mod 2^64 <= D` for such a base, where `D` bounds the
    /// unplaced deltas that may come before `r`. Valid for any deltas.
    fn within_reach(&self, r: usize, want: u64, held: Option<u64>) -> bool {
        let unplaced = self.s.add_prefix[self.s.adds.len()] - self.placed_adds;
        let d = unplaced.min(self.s.add_prefix[self.s.req_adds[r] as usize]);
        if d >= 1u128 << 64 {
            return true;
        }
        let d = d as u64;
        let Some(c) = held else { return true };
        if want.wrapping_sub(c) <= d {
            return true;
        }
        // Bases: values `v` with `want - v (mod 2^64) <= d`, i.e. the
        // cyclic interval `[want - d, want]`.
        let lo = want.wrapping_sub(d);
        let ranges = if lo <= want { [(lo, want), (1, 0)] } else { [(0, want), (lo, u64::MAX)] };
        let mut scanned = 0;
        for (a, b) in ranges {
            if a > b {
                continue;
            }
            let from = self.s.prod_vals.partition_point(|&(v, _)| v < a);
            for &(v, list) in &self.s.prod_vals[from..] {
                if v > b {
                    break;
                }
                scanned += 1;
                if scanned > SOURCE_SCAN {
                    return true;
                }
                let members = &self.s.prod_lists[list as usize];
                let hi = members.partition_point(|&q| self.s.st[q as usize] <= self.s.en[r]);
                if self.producer_left(list, hi, 0, r) {
                    return true;
                }
            }
        }
        false
    }

    /// Is some producer in `prod_lists[list][..hi]`, other than `r`, still
    /// unplaced and responding no earlier than `clobber`?
    #[inline]
    fn producer_left(&self, list: u32, hi: usize, clobber: u64, r: usize) -> bool {
        let list = &self.s.prod_lists[list as usize];
        // Latest starters first: they are the most likely to be unplaced.
        for (scanned, &q) in list[..hi].iter().rev().enumerate() {
            if scanned >= SOURCE_SCAN {
                return true;
            }
            let q = q as usize;
            if q != r && self.s.en[q] >= clobber && !bits::get(&self.done, q) {
                return true;
            }
        }
        false
    }

    /// The source prune, over the observations near the frontier.
    fn prune_ok(&self) -> bool {
        self.prune_blocker().is_none()
    }

    /// The observation the source prune cut on most since the cuts were last
    /// cleared (the smallest index among ties), if it cut at all.
    fn top_blocker(&self) -> Option<usize> {
        let (r, &c) = self.cuts.iter().enumerate().rev().max_by_key(|(_, &c)| c)?;
        (c > 0).then_some(r)
    }

    /// The first observation near the frontier that the source prune shows
    /// unsatisfiable from the current state, if any.
    fn prune_blocker(&self) -> Option<usize> {
        let held = match self.dom.kind(self.content) {
            Kind::Sym => return None,
            Kind::Value => Some(self.dom.value(self.content)),
            Kind::Other => None,
        };
        let n = self.s.n;
        let (_, fr) = self.frontier();
        let hi = n.min(fr + LOOKAHEAD);
        let mut i = self.k as usize;
        while let Some(r) = bits::next_set_masked(&self.s.req_mask, Some(&self.done), i, hi) {
            if !self.observation_alive(r, held) {
                return Some(r);
            }
            i = r + 1;
        }
        for &r in &self.s.long_list {
            let r = r as usize;
            if bits::get(&self.s.req_mask, r)
                && !bits::get(&self.done, r)
                && !(r >= self.k as usize && r < hi)
                && !self.observation_alive(r, held)
            {
                return Some(r);
            }
        }
        None
    }

    /// The unplaced operations that may go next (real time, symmetry and the
    /// observation obligation permitting): short mandatory ones in start
    /// order, then long mandatory ones, then the heads of the chains of
    /// pending writers.
    fn collect_ready(&self, out: &mut Vec<u32>) {
        let (m, fr) = self.frontier();
        let mut pos = self.k as usize;
        // Is some mandatory observer ready? (lemma Q)
        let mut observer = false;
        while let Some(i) = bits::next_clear2(&self.done, &self.s.skip_mask, pos, fr) {
            if self.allowed(i) {
                out.push(i as u32);
                observer |= self.s.observes[self.s.sig[i] as usize];
            }
            pos = i + 1;
        }
        for &i in &self.s.long_list {
            let iu = i as usize;
            if !bits::get(&self.done, iu) && self.s.st[iu] <= m && self.allowed(iu) {
                out.push(i);
                observer |= self.s.observes[self.s.sig[iu] as usize];
            }
        }
        // A run of pending writers must end with a mandatory observer, and
        // pending writers change neither `m` nor any mandatory operation's
        // readiness: without a ready observer now, no run can start or go on.
        // On a symbolic content that excludes nothing, a run is never needed:
        // choosing the initial value reaches whatever content it would.
        if observer && !self.dom.is_free(self.content) {
            let ch = &self.s.chains;
            for r in 0..ch.len() {
                let at = ch.start[r] + self.chain_pos[r];
                if at < ch.start[r + 1] {
                    let i = ch.ops[at as usize] as usize;
                    if self.s.st[i] <= m && (!self.obligation || self.s.observes[self.s.sig[i] as usize]) {
                        out.push(i as u32);
                    }
                }
            }
        }
    }

    /// Pushes the current state's candidate moves on `cands`, best first.
    fn generate(&mut self) {
        let mut ready = std::mem::take(&mut self.ready);
        ready.clear();
        self.collect_ready(&mut ready);
        let concrete = self.dom.kind(self.content) != Kind::Sym;

        // A pure observation that is enabled now is placed without branching.
        if concrete {
            for &i in &ready {
                let sg = self.s.sig[i as usize];
                if self.s.pure[sg as usize] && self.dom.step(self.content, sg) != DISABLED {
                    self.cands.push(i);
                    self.ready = ready;
                    return;
                }
            }
        }

        // Values that a ready but disabled observation is waiting for.
        self.waiting.clear();
        if concrete {
            for &i in &ready {
                let i = i as usize;
                if bits::get(&self.s.req_mask, i) {
                    self.waiting.push(self.s.req_val[i]);
                }
            }
        }
        self.ranked.clear();
        for &i in &ready {
            let iu = i as usize;
            let (a, b) = step_targets(self.dom.step(self.content, self.s.sig[iu]));
            for (alt, target) in [(0u32, a), (ALT, b)] {
                let Some(t) = target else { continue };
                let feeds =
                    t != self.content && self.dom.kind(t) == Kind::Value && self.waiting.contains(&self.dom.value(t));
                // Mandatory operations first (an optional one can always be
                // left out), then those that feed a waiting observation,
                // then earliest deadline.
                let rank = 2 * u8::from(self.s.optional[iu]) + u8::from(!feeds);
                self.ranked.push((rank, self.s.en[iu], i | alt));
            }
        }
        self.ranked.sort_unstable();
        self.cands.extend(self.ranked.iter().map(|&(_, _, c)| c));
        self.ready = ready;
    }

    fn push_frame(&mut self, op: u32, saved: Saved) {
        let first = self.cands.len() as u32;
        self.generate();
        let last = self.cands.len() as u32;
        self.frames.push(Frame { op, saved, first, next: first, last });
    }

    fn found(&self) -> Outcome {
        let mut order: Vec<u32> = self.frames[1..].iter().map(|f| f.op).collect();
        let mut path: Vec<u32> = self.frames[1..].iter().map(|f| f.saved.content).collect();
        path.push(self.content);
        let sigs: Vec<u32> = order.iter().map(|&i| self.s.sig[i as usize]).collect();
        let initial = self.dom.witness_initial(&path, &sigs);
        // Optional writers left out take effect after everything else, which
        // is indistinguishable from never.
        order.extend((0..self.s.n as u32).filter(|&i| !bits::get(&self.done, i as usize)));
        Outcome::Found { order, initial }
    }

    /// Runs until an outcome, or returns `None` once `self.nodes` reaches
    /// `pause_at` (the search can then be resumed where it stopped).
    fn run(&mut self, limits: &Limits, pause_at: u64) -> Option<Outcome> {
        if !self.started {
            if limits.deadline.is_some_and(|d| Instant::now() >= d) {
                return Some(Outcome::Exhausted(Exhausted::Time));
            }
            if !self.prune_ok() {
                return Some(Outcome::Refuted(None));
            }
            let root = self.saved();
            self.push_frame(NONE, root);
            self.started = true;
        }

        loop {
            if self.placed_mandatory == self.s.mandatory {
                return Some(self.found());
            }
            if self.nodes >= pause_at {
                return None;
            }
            let top = self.frames.len() - 1;
            let f = self.frames[top];
            if f.next < f.last {
                self.frames[top].next += 1;
                let cand = self.cands[f.next as usize];
                let i = (cand & !ALT) as usize;
                let (a, b) = step_targets(self.dom.step(self.content, self.s.sig[i]));
                let c = if cand & ALT != 0 { b } else { a }.expect("candidates are enabled");
                self.nodes += 1;
                if self.nodes >= limits.max_nodes {
                    return Some(Outcome::Exhausted(Exhausted::Nodes));
                }
                if self.nodes & 1023 == 0 && limits.deadline.is_some_and(|d| Instant::now() >= d) {
                    return Some(Outcome::Exhausted(Exhausted::Time));
                }
                let saved = self.saved();
                self.place(i, c);
                self.state_key();
                let fresh = match self.memo.insert(&self.key, &self.packed, limits.max_memory) {
                    Ok(fresh) => fresh,
                    Err(_) => return Some(Outcome::Exhausted(Exhausted::Memory)),
                };
                let alive = fresh
                    && match self.prune_blocker() {
                        None => true,
                        Some(r) => {
                            self.cuts[r] = self.cuts[r].saturating_add(1);
                            false
                        }
                    };
                if alive {
                    self.push_frame(i as u32, saved);
                } else {
                    self.unplace(i, saved);
                }
            } else {
                let f = self.frames.pop().expect("the stack is never empty here");
                self.cands.truncate(f.first as usize);
                if f.op == NONE {
                    return Some(Outcome::Refuted(None));
                }
                self.unplace(f.op as usize, f.saved);
            }
        }
    }
}

/// Decides one key with the search engine.
///
/// The search pauses at node milestones `P0, 2 P0, 4 P0, ...`; at each pause
/// that finds it still undecided, windows of growing width around the
/// deepest point reached are relaxed and searched with a share of the
/// nodes spent so far (AUDIT.md, section 4.16). Everything is counted in
/// nodes, so the schedule, and the verdict, are deterministic.
pub(crate) fn decide(p: &KeyProblem, limits: &Limits) -> (Outcome, SearchStats) {
    decide_scheduled(p, limits, FIRST_PAUSE.max(PAUSE_PER_OP.saturating_mul(p.ops.len() as u64)), None)
}

/// [`decide`] with the first milestone at `first_pause` nodes and, when
/// given, a fixed node budget for every round of local refutations (by
/// default a round at milestone `P` gets `P / WINDOW_SHARE`).
pub(crate) fn decide_scheduled(
    p: &KeyProblem,
    limits: &Limits,
    first_pause: u64,
    round_budget: Option<u64>,
) -> (Outcome, SearchStats) {
    let mut s = match Search::new(p) {
        Ok(s) => s,
        Err(e) => return (Outcome::Exhausted(e), SearchStats::default()),
    };
    let mut pause = first_pause.max(1);
    let mut settled: Vec<Vec<usize>> = Vec::new();
    // Computed at the first pause: searches that end before it pay nothing.
    let mut unserved: Option<Vec<usize>> = None;
    #[cfg(feature = "trace")]
    trace_start(p, &s);
    loop {
        if let Some(out) = s.run(limits, pause) {
            #[cfg(feature = "trace")]
            trace_end(&s, &out);
            return (out, s.stats());
        }
        #[cfg(feature = "trace")]
        trace_pause(p, &s, pause);
        let budget = round_budget.unwrap_or(pause / WINDOW_SHARE);
        let unserved = unserved.get_or_insert_with(|| s.s.unserved());
        if let Some(core) = refute_locally(p, &mut s, limits, budget, &mut settled, unserved) {
            #[cfg(feature = "trace")]
            crate::trace::emit(format!(r#"{{"ev":"end","outcome":"refuted-locally","nodes":{}}}"#, s.nodes));
            return (Outcome::Refuted(Some(core)), s.stats());
        }
        pause = pause.saturating_mul(2);
    }
}

/// Decides the relaxation of `window` (local indices of mandatory
/// operations, ascending) exactly, with the plain search (no local
/// refutation inside): `Some(true)` when it is refuted, `Some(false)` when it
/// is linearizable, `None` when the budget ran out.
pub(crate) fn window_refuted(p: &KeyProblem, window: &[usize], limits: &Limits) -> Option<bool> {
    let Some((relaxed, _)) = window::relax(p, window, 0..p.ops.len()) else { return Some(false) };
    let mut s = Search::new(&relaxed).ok()?;
    match s.run(limits, u64::MAX).expect("never paused") {
        Outcome::Refuted(_) => Some(true),
        Outcome::Found { .. } => Some(false),
        Outcome::Exhausted(_) => None,
    }
}

/// Tries to refute windows chosen from what the paused search `s` saw,
/// within `budget` nodes (charged to `s`). Returns the refuted window, if
/// any.
///
/// The source prune cuts every branch as soon as an unsatisfiable
/// observation comes within `LOOKAHEAD` operations of the frontier, so the
/// search never gets closer to it than that, and windows around the deepest
/// point miss it (AUDIT.md, section 4.18). The attempts therefore start with
/// the observation the prune cut on most since the last pause, and with
/// observations that no producer can serve (`unserved`, a few per round):
/// each as `{separating overwrite, observation}`, then the blocker inside
/// contiguous windows. Then come windows around the deepest point.
///
/// A local violation is usually cheapest to refute in a small window that
/// holds it (refutability is *not* monotone in the window: a relaxed
/// operation forgets its response time, see AUDIT.md, section 4.16), so
/// around a center the attempts go from small to large: the narrowest
/// contiguous window, then every set of two or three mandatory operations
/// among the next one, then wider and wider contiguous windows. Each
/// attempt gets a slice of the budget; one that runs out of nodes is tried
/// again at the next milestone, with twice the budget. `settled` lists the
/// windows whose relaxation was shown linearizable: they can never refute
/// and are skipped from then on.
fn refute_locally(
    p: &KeyProblem,
    s: &mut Search,
    limits: &Limits,
    budget: u64,
    settled: &mut Vec<Vec<usize>>,
    unserved: &[usize],
) -> Option<Vec<usize>> {
    let n = p.ops.len();
    let center = (s.deepest as usize).min(n.saturating_sub(1));
    // Mostly before the center: what blocks it was placed earlier.
    let around = |c: usize, w: usize| {
        let lo = (c + 1).saturating_sub(w - w / 4);
        window::mandatory_in(p, lo, (lo + w).min(n))
    };
    let mut attempts: Vec<(Vec<usize>, u64)> = Vec::new();
    let blocker = s.top_blocker();
    s.cuts.fill(0);
    let mut anchors: Vec<usize> = blocker.into_iter().collect();
    anchors.extend(
        unserved
            .iter()
            .copied()
            .filter(|&r| Some(r) != blocker && !settled.contains(&s.s.separation_window(r)))
            .take(UNSERVED_PER_ROUND),
    );
    for &r in &anchors {
        attempts.push((s.s.separation_window(r), budget / 8));
    }
    if let Some(b) = blocker {
        for &w in &WINDOWS {
            attempts.push((around(b, w), budget / 8));
        }
    }
    attempts.push((around(center, WINDOWS[0]), budget / 8));
    let near = around(center, WINDOWS[1]);
    for a in 0..near.len() {
        for b in a + 1..near.len() {
            attempts.push((vec![near[a], near[b]], budget / 64));
            for c in b + 1..near.len() {
                attempts.push((vec![near[a], near[b], near[c]], budget / 64));
            }
        }
    }
    for &w in &WINDOWS[1..] {
        attempts.push((around(center, w), budget / 8));
    }
    let mut left = budget.min(limits.max_nodes.saturating_sub(s.nodes));
    let windows: Vec<&[usize]> = attempts.iter().map(|(w, _)| w.as_slice()).collect();
    // Operations that may enter any of this round's relaxations: one scan.
    let among = window::candidates(p, &windows);
    let mut seen: Vec<&[usize]> = Vec::new();
    #[cfg(feature = "trace")]
    let mut tally = RoundTally::new(p, center, budget, attempts.len(), among.len());
    for (win, cap) in &attempts {
        if win.is_empty() || seen.contains(&win.as_slice()) || settled.contains(win) {
            #[cfg(feature = "trace")]
            {
                tally.skipped += 1;
            }
            continue;
        }
        seen.push(win);
        if left <= 1 {
            #[cfg(feature = "trace")]
            tally.finish("budget");
            return None;
        }
        let Some((relaxed, core)) = window::relax(p, win, among.iter().copied()) else { continue };
        let sub = Limits {
            deadline: limits.deadline,
            max_nodes: (*cap).clamp(1, left),
            max_memory: limits.max_memory.saturating_sub(s.memo.bytes()),
        };
        let (out, stats) = match Search::new(&relaxed) {
            Ok(mut w) => {
                let out = w.run(&sub, u64::MAX).expect("never paused");
                (out, w.stats())
            }
            Err(e) => (Outcome::Exhausted(e), SearchStats::default()),
        };
        s.nodes += stats.nodes;
        s.window_nodes += stats.nodes;
        left = left.saturating_sub(stats.nodes);
        #[cfg(feature = "trace")]
        tally.attempt(&core, *cap, stats.nodes, &out);
        match out {
            Outcome::Refuted(_) => {
                #[cfg(feature = "trace")]
                tally.finish("refuted");
                return Some(core);
            }
            Outcome::Found { .. } | Outcome::Exhausted(Exhausted::StateTooLarge) => settled.push(win.clone()),
            Outcome::Exhausted(Exhausted::Time) => {
                #[cfg(feature = "trace")]
                tally.finish("time");
                return None;
            }
            Outcome::Exhausted(_) => {}
        }
    }
    #[cfg(feature = "trace")]
    tally.finish("exhausted-attempts");
    None
}

#[cfg(feature = "trace")]
fn outcome_name(out: &Outcome) -> &'static str {
    match out {
        Outcome::Found { .. } => "found",
        Outcome::Refuted(_) => "refuted",
        Outcome::Exhausted(Exhausted::Time) => "time",
        Outcome::Exhausted(Exhausted::Nodes) => "nodes",
        Outcome::Exhausted(Exhausted::Memory) => "memory",
        Outcome::Exhausted(Exhausted::StateTooLarge) => "state-too-large",
    }
}

/// Local position (search order) of each watched input index on this key.
#[cfg(feature = "trace")]
fn watched_local(p: &KeyProblem) -> Vec<(usize, usize)> {
    let w = crate::trace::watched();
    p.ops.iter().enumerate().filter(|(_, o)| w.contains(&o.gidx)).map(|(i, o)| (o.gidx, i)).collect()
}

#[cfg(feature = "trace")]
fn trace_start(p: &KeyProblem, s: &Search) {
    let w: Vec<String> = watched_local(p)
        .iter()
        .map(|&(g, i)| {
            format!(
                r#"{{"gidx":{g},"local":{i},"start":{},"end":{},"optional":{},"required":{},"clobber":{},"producers_before_end":{}}}"#,
                p.ops[i].start,
                if p.ops[i].end == PENDING { -1i128 } else { p.ops[i].end as i128 },
                p.ops[i].optional,
                bits::get(&s.s.req_mask, i),
                s.s.req_clobber[i],
                s.s.req_hi[i]
            )
        })
        .collect();
    crate::trace::emit(format!(
        r#"{{"ev":"start","n":{},"mandatory":{},"chains":{},"win_words":{},"long_ops":{},"init_known":{},"watched":[{}]}}"#,
        s.s.n,
        s.s.mandatory,
        s.s.chains.len(),
        s.s.win_words,
        s.s.long_list.len(),
        matches!(p.init, Init::Known(_)),
        w.join(",")
    ));
}

#[cfg(feature = "trace")]
fn trace_pause(p: &KeyProblem, s: &Search, pause: u64) {
    let mut top: Vec<(u64, usize)> =
        s.cuts.iter().enumerate().filter(|(_, &c)| c > 0).map(|(r, &c)| (c as u64, r)).collect();
    top.sort_unstable_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let cuts: u64 = top.iter().map(|t| t.0).sum();
    let top: Vec<String> = top
        .iter()
        .take(5)
        .map(|&(c, r)| format!(r#"{{"gidx":{},"local":{r},"cuts":{c}}}"#, p.ops[r].gidx))
        .collect();
    let d = (s.deepest as usize).min(s.s.n.saturating_sub(1));
    let watched: Vec<String> = watched_local(p)
        .iter()
        .map(|&(g, i)| format!(r#"{{"gidx":{g},"placed":{}}}"#, bits::get(&s.done, i)))
        .collect();
    crate::trace::emit(format!(
        r#"{{"ev":"pause","pause":{pause},"nodes":{},"states":{},"memo_bytes":{},"deepest":{},"deepest_gidx":{},"deepest_start":{},"k":{},"frames":{},"prune_cuts":{cuts},"top_blockers":[{}],"watched":[{}]}}"#,
        s.nodes,
        s.memo.len(),
        s.memo.bytes(),
        s.deepest,
        p.ops[d].gidx,
        p.ops[d].start,
        s.k,
        s.frames.len(),
        top.join(","),
        watched.join(",")
    ));
}

#[cfg(feature = "trace")]
fn trace_end(s: &Search, out: &Outcome) {
    crate::trace::emit(format!(
        r#"{{"ev":"end","outcome":"{}","nodes":{},"deepest":{}}}"#,
        outcome_name(out),
        s.nodes,
        s.deepest
    ));
}

/// One round of local refutations, summarized: every contiguous window and
/// every attempt that holds a watched operation is listed.
#[cfg(feature = "trace")]
struct RoundTally {
    head: String,
    watched: Vec<usize>,
    attempts: Vec<String>,
    by_outcome: HashMap<&'static str, (u64, u64)>,
    skipped: u64,
}

#[cfg(feature = "trace")]
impl RoundTally {
    fn new(p: &KeyProblem, center: usize, budget: u64, planned: usize, among: usize) -> RoundTally {
        let head = format!(
            r#""center":{center},"center_gidx":{},"center_start":{},"budget":{budget},"planned":{planned},"among":{among}"#,
            p.ops.get(center).map_or(0, |o| o.gidx),
            p.ops.get(center).map_or(0, |o| o.start)
        );
        RoundTally { head, watched: crate::trace::watched(), attempts: Vec::new(), by_outcome: HashMap::new(), skipped: 0 }
    }

    fn attempt(&mut self, core: &[usize], cap: u64, nodes: u64, out: &Outcome) {
        let name = outcome_name(out);
        let e = self.by_outcome.entry(name).or_insert((0, 0));
        e.0 += 1;
        e.1 += nodes;
        let holds: Vec<usize> = core.iter().copied().filter(|g| self.watched.contains(g)).collect();
        if core.len() > 3 || !holds.is_empty() {
            self.attempts.push(format!(
                r#"{{"window":{},"holds_watched":{},"cap":{cap},"nodes":{nodes},"outcome":"{name}"}}"#,
                crate::trace::list(core),
                crate::trace::list(&holds)
            ));
        }
    }

    fn finish(&self, why: &str) {
        let mut tally: Vec<String> =
            self.by_outcome.iter().map(|(k, (c, n))| format!(r#""{k}":{{"attempts":{c},"nodes":{n}}}"#)).collect();
        tally.sort();
        crate::trace::emit(format!(
            r#"{{"ev":"round",{},"stopped":"{why}","skipped":{},"tally":{{{}}},"attempts":[{}]}}"#,
            self.head,
            self.skipped,
            tally.join(","),
            self.attempts.join(",")
        ));
    }
}
