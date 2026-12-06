//! The set of explored search states.
//!
//! A state key is a handful of `u64` words (see `search::Search::state_key`).
//! Keys live inline in fixed-size arrays `[u64; N]`, with `N` chosen once per
//! search from a small set of widths, so probing compares a stack-sized array
//! and never touches the allocator. The table is open-addressed with linear
//! probing and a separate 32-bit tag array (a zero tag marks an empty slot),
//! and it stores the full key: a hit is an exact match, never a fingerprint
//! collision, which matters because a false hit would turn into a false
//! refutation.
//!
//! Keys whose history has pending writers use a second table, [`DomMemo`],
//! that answers a stronger question: is the new state *dominated* by a stored
//! one (AUDIT.md, section 4.13)? A state is split into a *group* key (the
//! mandatory operations placed and the register content) and a *vector* of
//! small counters packed into words (how many pending writers of each
//! signature were spent, and the observation obligation). Within a group,
//! only an antichain of minimal vectors is kept: a stored vector `≤` the new
//! one (componentwise) refutes the new state, and stored vectors `≥` the new
//! one are released to a free list. The componentwise comparison of a whole
//! word of counters is one subtraction (SWAR): each counter lane carries a
//! guard bit above its value, so `((b | G) - a) & G == G` holds iff every
//! lane of `a` is at most the matching lane of `b`.

/// Why the table refused to grow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MemoFull;

pub(crate) struct Table<const N: usize> {
    keys: Vec<[u64; N]>,
    tags: Vec<u32>,
    len: usize,
    mask: usize,
}

const INITIAL_SLOTS: usize = 1 << 10;

#[inline]
pub(crate) fn hash_words(words: &[u64]) -> u64 {
    // Multiply-rotate accumulation followed by the MurmurHash3 finalizer.
    let mut h: u64 = 0x9e37_79b9_7f4a_7c15;
    for &w in words {
        h = (h.rotate_left(23) ^ w).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^ (h >> 33)
}

impl<const N: usize> Table<N> {
    fn new() -> Self {
        Table { keys: vec![[0; N]; INITIAL_SLOTS], tags: vec![0; INITIAL_SLOTS], len: 0, mask: INITIAL_SLOTS - 1 }
    }

    fn slot_bytes() -> usize {
        N * 8 + 4
    }

    fn bytes(&self) -> usize {
        self.tags.len() * Self::slot_bytes()
    }

    /// Inserts `key`; `Ok(true)` if it was absent.
    #[inline]
    fn insert(&mut self, key: &[u64; N], max_bytes: usize) -> Result<bool, MemoFull> {
        if (self.len + 1) * 8 > self.tags.len() * 5 {
            self.grow(max_bytes)?;
        }
        let h = hash_words(key);
        let tag = ((h >> 32) as u32) | 1;
        let mut i = (h as usize) & self.mask;
        loop {
            let t = self.tags[i];
            if t == 0 {
                self.tags[i] = tag;
                self.keys[i] = *key;
                self.len += 1;
                return Ok(true);
            }
            if t == tag && self.keys[i] == *key {
                return Ok(false);
            }
            i = (i + 1) & self.mask;
        }
    }

    fn grow(&mut self, max_bytes: usize) -> Result<(), MemoFull> {
        let slots = self.tags.len() * 2;
        if slots.saturating_mul(Self::slot_bytes()) > max_bytes {
            return Err(MemoFull);
        }
        let old_keys = std::mem::replace(&mut self.keys, vec![[0; N]; slots]);
        let old_tags = std::mem::replace(&mut self.tags, vec![0; slots]);
        self.mask = slots - 1;
        for (k, t) in old_keys.iter().zip(old_tags) {
            if t == 0 {
                continue;
            }
            let mut i = (hash_words(k) as usize) & self.mask;
            while self.tags[i] != 0 {
                i = (i + 1) & self.mask;
            }
            self.tags[i] = t;
            self.keys[i] = *k;
        }
        Ok(())
    }
}

/// End of a node list.
const NIL: u32 = u32::MAX;
/// Nodes reserved when the pool is first used.
const INITIAL_NODES: usize = 1 << 10;

/// `a ≤ b` lane by lane, for vectors packed with guard bits `g` (every lane
/// value below its guard bit, guard bits clear in `a` and `b`).
#[inline]
pub(crate) fn dominated_by(a: &[u64], b: &[u64], g: &[u64]) -> bool {
    a.iter().zip(b).zip(g).all(|((&a, &b), &g)| ((b | g).wrapping_sub(a)) & g == g)
}

/// Group table: open addressing on the group key, each slot heading a linked
/// list of vectors (an antichain) that live in a pool of fixed-size nodes.
///
/// Memory layout: `keys`/`tags`/`heads` are parallel slot arrays
/// (`8N + 8` bytes per slot); node `j` is `vecs[j*nv .. (j+1)*nv]` plus the
/// link `next[j]`. Released nodes go to a free list and are reused first, so
/// the pool only grows when the total antichain size does.
pub(crate) struct DomTable<const N: usize> {
    keys: Vec<[u64; N]>,
    tags: Vec<u32>,
    heads: Vec<u32>,
    groups: usize,
    mask: usize,
    nv: usize,
    guards: Box<[u64]>,
    vecs: Vec<u64>,
    next: Vec<u32>,
    /// Logical capacity of the node pool (what memory accounting charges).
    node_cap: usize,
    free: u32,
    live: usize,
}

impl<const N: usize> DomTable<N> {
    fn new(guards: Box<[u64]>) -> Self {
        DomTable {
            keys: vec![[0; N]; INITIAL_SLOTS],
            tags: vec![0; INITIAL_SLOTS],
            heads: vec![NIL; INITIAL_SLOTS],
            groups: 0,
            mask: INITIAL_SLOTS - 1,
            nv: guards.len(),
            guards,
            vecs: Vec::new(),
            next: Vec::new(),
            node_cap: 0,
            free: NIL,
            live: 0,
        }
    }

    fn slot_bytes() -> usize {
        N * 8 + 8
    }

    fn node_bytes(&self) -> usize {
        self.nv * 8 + 4
    }

    fn bytes(&self) -> usize {
        self.tags.len() * Self::slot_bytes() + self.node_cap * self.node_bytes()
    }

    /// A node holding `v`, from the free list or the pool.
    #[inline]
    fn alloc(&mut self, v: &[u64], max_bytes: usize) -> Result<u32, MemoFull> {
        let nv = self.nv;
        if self.free != NIL {
            let j = self.free;
            self.free = self.next[j as usize];
            self.vecs[j as usize * nv..(j as usize + 1) * nv].copy_from_slice(v);
            self.live += 1;
            return Ok(j);
        }
        let j = self.next.len();
        if j == self.node_cap {
            let cap = (2 * self.node_cap).max(INITIAL_NODES);
            let bytes = self.tags.len() * Self::slot_bytes() + cap.saturating_mul(self.node_bytes());
            if bytes > max_bytes || cap >= NIL as usize {
                return Err(MemoFull);
            }
            self.vecs.reserve_exact(cap * nv - self.vecs.len());
            self.next.reserve_exact(cap - self.next.len());
            self.node_cap = cap;
        }
        self.vecs.extend_from_slice(v);
        self.next.push(NIL);
        self.live += 1;
        Ok(j as u32)
    }

    /// Records the state `(key, v)`. `Ok(true)` if no stored state of the
    /// group dominates it (it is then stored, and the stored states it
    /// dominates are released); `Ok(false)` if one does.
    #[inline]
    fn insert(&mut self, key: &[u64; N], v: &[u64], max_bytes: usize) -> Result<bool, MemoFull> {
        debug_assert_eq!(v.len(), self.nv);
        if (self.groups + 1) * 8 > self.tags.len() * 5 {
            self.grow(max_bytes)?;
        }
        let h = hash_words(key);
        let tag = ((h >> 32) as u32) | 1;
        let mut i = (h as usize) & self.mask;
        loop {
            let t = self.tags[i];
            if t == 0 {
                let node = self.alloc(v, max_bytes)?;
                // A recycled node still carries its free-list link.
                self.next[node as usize] = NIL;
                self.tags[i] = tag;
                self.keys[i] = *key;
                self.heads[i] = node;
                self.groups += 1;
                return Ok(true);
            }
            if t == tag && self.keys[i] == *key {
                break;
            }
            i = (i + 1) & self.mask;
        }
        let nv = self.nv;
        let mut prev = NIL;
        let mut cur = self.heads[i];
        while cur != NIL {
            let c = cur as usize;
            let after = self.next[c];
            let stored = &self.vecs[c * nv..(c + 1) * nv];
            if dominated_by(stored, v, &self.guards) {
                return Ok(false);
            }
            if dominated_by(v, stored, &self.guards) {
                // The new state dominates this one: release it. Anything it
                // would have pruned, the new state prunes too.
                if prev == NIL {
                    self.heads[i] = after;
                } else {
                    self.next[prev as usize] = after;
                }
                self.next[c] = self.free;
                self.free = cur;
                self.live -= 1;
            } else {
                prev = cur;
            }
            cur = after;
        }
        let node = self.alloc(v, max_bytes)?;
        self.next[node as usize] = self.heads[i];
        self.heads[i] = node;
        Ok(true)
    }

    fn grow(&mut self, max_bytes: usize) -> Result<(), MemoFull> {
        let slots = self.tags.len() * 2;
        if slots.saturating_mul(Self::slot_bytes()).saturating_add(self.node_cap * self.node_bytes()) > max_bytes {
            return Err(MemoFull);
        }
        let old_keys = std::mem::replace(&mut self.keys, vec![[0; N]; slots]);
        let old_tags = std::mem::replace(&mut self.tags, vec![0; slots]);
        let old_heads = std::mem::replace(&mut self.heads, vec![NIL; slots]);
        self.mask = slots - 1;
        for ((k, t), hd) in old_keys.iter().zip(old_tags).zip(old_heads) {
            if t == 0 {
                continue;
            }
            let mut i = (hash_words(k) as usize) & self.mask;
            while self.tags[i] != 0 {
                i = (i + 1) & self.mask;
            }
            self.tags[i] = t;
            self.keys[i] = *k;
            self.heads[i] = hd;
        }
        Ok(())
    }
}

macro_rules! memo_widths {
    ($($variant:ident = $n:literal),*) => {
        /// A [`Table`] of the narrowest width that fits the key.
        pub(crate) enum Memo { $($variant(Table<$n>)),* }

        /// A [`DomTable`] of the narrowest width that fits the group key.
        pub(crate) enum DomMemo { $($variant(DomTable<$n>)),* }

        /// Widths available, in words.
        pub(crate) const WIDTHS: &[usize] = &[$($n),*];

        impl Memo {
            /// A table for keys of `words` words, or `None` when no width fits.
            pub(crate) fn for_width(words: usize) -> Option<Memo> {
                $(if words <= $n { return Some(Memo::$variant(Table::new())); })*
                None
            }

            /// Inserts the key (zero-padded to the table width).
            #[inline]
            pub(crate) fn insert(&mut self, key: &[u64], max_bytes: usize) -> Result<bool, MemoFull> {
                match self {
                    $(Memo::$variant(t) => {
                        let mut k = [0u64; $n];
                        k[..key.len()].copy_from_slice(key);
                        t.insert(&k, max_bytes)
                    })*
                }
            }

            pub(crate) fn len(&self) -> usize {
                match self { $(Memo::$variant(t) => t.len),* }
            }

            pub(crate) fn bytes(&self) -> usize {
                match self { $(Memo::$variant(t) => t.bytes()),* }
            }
        }

        impl DomMemo {
            /// A table for group keys of `words` words and vectors with the
            /// given guard words, or `None` when no width fits.
            pub(crate) fn for_width(words: usize, guards: Box<[u64]>) -> Option<DomMemo> {
                $(if words <= $n { return Some(DomMemo::$variant(DomTable::new(guards))); })*
                None
            }

            /// Inserts `(key, v)` unless a stored state of the group dominates it.
            #[inline]
            pub(crate) fn insert(&mut self, key: &[u64], v: &[u64], max_bytes: usize) -> Result<bool, MemoFull> {
                match self {
                    $(DomMemo::$variant(t) => {
                        let mut k = [0u64; $n];
                        k[..key.len()].copy_from_slice(key);
                        t.insert(&k, v, max_bytes)
                    })*
                }
            }

            /// Stored states (the antichains' total size).
            pub(crate) fn len(&self) -> usize {
                match self { $(DomMemo::$variant(t) => t.live),* }
            }

            pub(crate) fn bytes(&self) -> usize {
                match self { $(DomMemo::$variant(t) => t.bytes()),* }
            }
        }
    };
}

memo_widths!(
    W2 = 2,
    W3 = 3,
    W4 = 4,
    W6 = 6,
    W8 = 8,
    W12 = 12,
    W16 = 16,
    W24 = 24,
    W32 = 32,
    W64 = 64,
    W128 = 128,
    W256 = 256
);

/// The widest key the engine can memoize, in words.
pub(crate) fn max_width() -> usize {
    *WIDTHS.last().expect("at least one width")
}

/// The state table of one search: exact membership when the key has no
/// pending writers, dominance otherwise.
pub(crate) enum States {
    Exact(Memo),
    Dominance(DomMemo),
}

impl States {
    /// Records a state; `Ok(true)` when it must be explored.
    #[inline]
    pub(crate) fn insert(&mut self, key: &[u64], v: &[u64], max_bytes: usize) -> Result<bool, MemoFull> {
        match self {
            States::Exact(m) => m.insert(key, max_bytes),
            States::Dominance(m) => m.insert(key, v, max_bytes),
        }
    }

    pub(crate) fn len(&self) -> usize {
        match self {
            States::Exact(m) => m.len(),
            States::Dominance(m) => m.len(),
        }
    }

    pub(crate) fn bytes(&self) -> usize {
        match self {
            States::Exact(m) => m.bytes(),
            States::Dominance(m) => m.bytes(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_membership_and_growth() {
        let mut m = Memo::for_width(3).unwrap();
        for i in 0..10_000u64 {
            assert_eq!(m.insert(&[i, i ^ 7, 0], usize::MAX), Ok(true));
        }
        for i in 0..10_000u64 {
            assert_eq!(m.insert(&[i, i ^ 7, 0], usize::MAX), Ok(false));
            assert_eq!(m.insert(&[i, i ^ 7, 1], usize::MAX), Ok(true));
        }
        assert_eq!(m.len(), 20_000);
    }

    #[test]
    fn the_all_zero_key_is_storable() {
        let mut m = Memo::for_width(2).unwrap();
        assert_eq!(m.insert(&[0, 0], usize::MAX), Ok(true));
        assert_eq!(m.insert(&[0, 0], usize::MAX), Ok(false));
    }

    #[test]
    fn memory_cap_is_enforced() {
        let mut m = Memo::for_width(2).unwrap();
        let cap = m.bytes();
        let mut refused = false;
        for i in 0..100_000u64 {
            if m.insert(&[i, 1], cap).is_err() {
                refused = true;
                break;
            }
        }
        assert!(refused);
    }

    /// Lanes of 7 value bits and a guard bit, eight per word.
    fn guards(words: usize) -> Box<[u64]> {
        vec![0x8080_8080_8080_8080u64; words].into_boxed_slice()
    }

    fn pack(lanes: &[u64]) -> Vec<u64> {
        let mut out = vec![0u64; lanes.len().div_ceil(8)];
        for (j, &x) in lanes.iter().enumerate() {
            assert!(x < 128);
            out[j / 8] |= x << (8 * (j % 8));
        }
        out
    }

    #[test]
    fn swar_comparison_matches_lanewise_comparison() {
        let g = guards(2);
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut rnd = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..20_000 {
            let a: Vec<u64> = (0..16).map(|_| rnd() % 128).collect();
            let b: Vec<u64> = (0..16).map(|j| if rnd() % 3 == 0 { a[j] } else { rnd() % 128 }).collect();
            let want = a.iter().zip(&b).all(|(p, q)| p <= q);
            assert_eq!(dominated_by(&pack(&a), &pack(&b), &g), want, "{a:?} {b:?}");
        }
    }

    #[test]
    fn antichains_keep_only_minimal_vectors() {
        let mut m = DomMemo::for_width(2, guards(1)).unwrap();
        let key = [7u64, 9];
        assert_eq!(m.insert(&key, &pack(&[2, 2]), usize::MAX), Ok(true));
        // Dominated (componentwise larger or equal): refused.
        assert_eq!(m.insert(&key, &pack(&[2, 2]), usize::MAX), Ok(false));
        assert_eq!(m.insert(&key, &pack(&[3, 2]), usize::MAX), Ok(false));
        // Incomparable: kept.
        assert_eq!(m.insert(&key, &pack(&[1, 5]), usize::MAX), Ok(true));
        assert_eq!(m.len(), 2);
        // Dominates both: replaces them.
        assert_eq!(m.insert(&key, &pack(&[1, 2]), usize::MAX), Ok(true));
        assert_eq!(m.len(), 1);
        assert_eq!(m.insert(&key, &pack(&[1, 5]), usize::MAX), Ok(false));
        // Other groups are independent.
        assert_eq!(m.insert(&[7, 8], &pack(&[9, 9]), usize::MAX), Ok(true));
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn antichains_agree_with_a_naive_model() {
        // Random insertions; the table must answer exactly like the list of
        // every vector accepted so far. Groups keep being created while older
        // groups release nodes, so recycled nodes start new groups too.
        let mut m = DomMemo::for_width(3, guards(1)).unwrap();
        let mut model: std::collections::HashMap<u64, Vec<Vec<u64>>> = std::collections::HashMap::new();
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for step in 0..60_000u64 {
            let group = step / 40 + rnd() % 4;
            let v: Vec<u64> = (0..4).map(|_| rnd() % 6).collect();
            let accepted = model.entry(group).or_default();
            let want = !accepted.iter().any(|w| w.iter().zip(&v).all(|(a, b)| a <= b));
            if want {
                accepted.push(v.clone());
            }
            assert_eq!(m.insert(&[group, 1, 2], &pack(&v), usize::MAX), Ok(want), "step {step}");
        }
        // Live nodes are exactly the minimal elements of the model.
        let minimal: usize = model
            .values()
            .map(|vs| {
                vs.iter().filter(|v| !vs.iter().any(|w| w != *v && w.iter().zip(v.iter()).all(|(a, b)| a <= b))).count()
            })
            .sum();
        assert_eq!(m.len(), minimal);
    }

    #[test]
    fn dominance_memory_cap_is_enforced() {
        let mut m = DomMemo::for_width(2, guards(1)).unwrap();
        let cap = m.bytes() + 3000 * 12;
        let mut refused = false;
        for i in 0..100_000u64 {
            if m.insert(&[i, 1], &pack(&[1]), cap).is_err() {
                refused = true;
                break;
            }
        }
        assert!(refused);
        assert!(m.bytes() <= cap);
    }
}
