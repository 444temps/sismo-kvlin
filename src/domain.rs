//! Register contents as the search sees them, interned to dense `u32` ids,
//! with a lazily filled transition table `(content, signature) -> step`.
//!
//! A content is either a concrete (possibly abstracted) value, or a symbolic
//! one: `⊥ + off` where `⊥` is the unrecorded initial value, known to differ
//! from every value in `excl`. Binding happens at the first equality
//! observation, so the initial value is chosen lazily and exactly: a path is
//! accepted iff some concrete initial value makes it legal.

use std::collections::HashMap;

use crate::prep::{Sig, Val};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Content {
    Val(Val),
    Sym { off: u64, excl: Box<[u64]> },
}

/// Encoded transition result.
pub(crate) type Step = u64;
pub(crate) const DISABLED: Step = 0;
const TAG_TO: u64 = 1;
const TAG_BRANCH: u64 = 2;
const ID_BITS: u32 = 31;
const ID_MASK: u64 = (1 << ID_BITS) - 1;

#[inline]
pub(crate) fn step_targets(s: Step) -> (Option<u32>, Option<u32>) {
    match s & 3 {
        TAG_TO => (Some(((s >> 2) & ID_MASK) as u32), None),
        TAG_BRANCH => (Some(((s >> 2) & ID_MASK) as u32), Some(((s >> (2 + ID_BITS)) & ID_MASK) as u32)),
        _ => (None, None),
    }
}

/// What kind of content an id denotes, for the hot path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Concrete value `vals[id]`.
    Value,
    /// Concrete, but never compared against: equal to no observed value.
    Other,
    /// Symbolic: depends on the unrecorded initial value.
    Sym,
}

pub(crate) struct Domain {
    contents: Vec<Content>,
    index: HashMap<Content, u32>,
    kinds: Vec<Kind>,
    /// Symbolic contents that exclude nothing yet (`⊥ + off`, `excl` empty).
    free: Vec<bool>,
    vals: Vec<u64>,
    sigs: Vec<Sig>,
    /// Per signature: shape code, compared value, and the interned content it
    /// installs (when it installs a constant). With these, every transition
    /// from a concrete content is computed with one comparison and no lookup.
    sig_code: Vec<u8>,
    sig_arg: Vec<u64>,
    sig_target: Vec<u32>,
    /// Transitions that need interning (symbolic contents, arithmetic).
    cache: HashMap<u64, Step>,
}

const C_WRITE: u8 = 0;
const C_READ: u8 = 1;
const C_CASOK: u8 = 2;
const C_CASFAIL: u8 = 3;
const C_CASUNK: u8 = 4;
const C_ADD: u8 = 5;

impl Domain {
    pub(crate) fn new(sigs: &[Sig]) -> Domain {
        let mut d = Domain {
            contents: Vec::new(),
            index: HashMap::new(),
            kinds: Vec::new(),
            free: Vec::new(),
            vals: Vec::new(),
            sigs: sigs.to_vec(),
            sig_code: Vec::with_capacity(sigs.len()),
            sig_arg: Vec::with_capacity(sigs.len()),
            sig_target: Vec::with_capacity(sigs.len()),
            cache: HashMap::new(),
        };
        for &sig in sigs {
            let (code, arg, target) = match sig {
                Sig::Write(n) => (C_WRITE, 0, Some(n)),
                Sig::Read(v) => (C_READ, v, None),
                Sig::CasOk(e, n) => (C_CASOK, e, Some(n)),
                Sig::CasFail(e) => (C_CASFAIL, e, None),
                Sig::CasUnknown(e, n) => (C_CASUNK, e, Some(n)),
                Sig::Add(delta) => (C_ADD, delta, None),
            };
            let t = target.map_or(u32::MAX, |n| d.intern(Content::Val(n)));
            d.sig_code.push(code);
            d.sig_arg.push(arg);
            d.sig_target.push(t);
        }
        d
    }

    pub(crate) fn intern(&mut self, c: Content) -> u32 {
        if let Some(&id) = self.index.get(&c) {
            return id;
        }
        let id = self.contents.len() as u32;
        assert!((id as u64) < ID_MASK, "too many distinct register contents");
        let (kind, val) = match &c {
            Content::Val(Val::V(v)) => (Kind::Value, *v),
            Content::Val(Val::Other) => (Kind::Other, 0),
            Content::Sym { .. } => (Kind::Sym, 0),
        };
        self.kinds.push(kind);
        self.free.push(matches!(&c, Content::Sym { excl, .. } if excl.is_empty()));
        self.vals.push(val);
        self.index.insert(c.clone(), id);
        self.contents.push(c);
        id
    }

    #[inline]
    pub(crate) fn kind(&self, c: u32) -> Kind {
        self.kinds[c as usize]
    }

    /// A symbolic content `⊥ + off` with no exclusion: any value is still a
    /// possible initial value.
    #[inline]
    pub(crate) fn is_free(&self, c: u32) -> bool {
        self.free[c as usize]
    }

    /// The concrete value of a `Kind::Value` content.
    #[inline]
    pub(crate) fn value(&self, c: u32) -> u64 {
        self.vals[c as usize]
    }

    pub(crate) fn content(&self, c: u32) -> &Content {
        &self.contents[c as usize]
    }

    /// The transition of signature `s` from content `c`.
    #[inline]
    pub(crate) fn step(&mut self, c: u32, s: u32) -> Step {
        let (ci, si) = (c as usize, s as usize);
        let kind = self.kinds[ci];
        let code = self.sig_code[si];
        if kind != Kind::Sym && code != C_ADD {
            let to = |id: u32| TAG_TO | ((id as u64) << 2);
            let eq = kind == Kind::Value && self.vals[ci] == self.sig_arg[si];
            return match code {
                C_WRITE => to(self.sig_target[si]),
                C_READ if eq => to(c),
                C_CASOK if eq => to(self.sig_target[si]),
                C_CASFAIL if !eq => to(c),
                C_CASUNK if eq => to(self.sig_target[si]),
                C_CASUNK => to(c),
                _ => DISABLED,
            };
        }
        let slot = ((c as u64) << 32) | s as u64;
        if let Some(&cached) = self.cache.get(&slot) {
            return cached;
        }
        let computed = self.compute(c, s);
        self.cache.insert(slot, computed);
        computed
    }

    fn to(&mut self, c: Content) -> Step {
        let id = self.intern(c) as u64;
        TAG_TO | (id << 2)
    }

    fn compute(&mut self, c: u32, s: u32) -> Step {
        let sig = self.sigs[s as usize];
        match self.contents[c as usize].clone() {
            Content::Val(x) => {
                let eq = |v: u64| x == Val::V(v);
                match sig {
                    Sig::Write(n) => self.to(Content::Val(n)),
                    Sig::Read(v) if eq(v) => TAG_TO | ((c as u64) << 2),
                    Sig::Read(_) => DISABLED,
                    Sig::CasOk(e, n) if eq(e) => self.to(Content::Val(n)),
                    Sig::CasOk(..) => DISABLED,
                    Sig::CasFail(e) if !eq(e) => TAG_TO | ((c as u64) << 2),
                    Sig::CasFail(_) => DISABLED,
                    Sig::CasUnknown(e, n) if eq(e) => self.to(Content::Val(n)),
                    Sig::CasUnknown(..) => TAG_TO | ((c as u64) << 2),
                    Sig::Add(d) => match x {
                        Val::V(v) => self.to(Content::Val(Val::V(v.wrapping_add(d)))),
                        // Abstraction is disabled on arithmetic keys.
                        Val::Other => unreachable!("arithmetic on an abstracted value"),
                    },
                }
            }
            Content::Sym { off, excl } => {
                // Binding ⊥ := v - off is legal unless excluded earlier.
                let can_bind = |v: u64| excl.binary_search(&v.wrapping_sub(off)).is_err();
                let with_excl = |v: u64| {
                    let b = v.wrapping_sub(off);
                    let mut e: Vec<u64> = excl.to_vec();
                    if let Err(pos) = e.binary_search(&b) {
                        e.insert(pos, b);
                    }
                    Content::Sym { off, excl: e.into_boxed_slice() }
                };
                match sig {
                    Sig::Write(n) => self.to(Content::Val(n)),
                    Sig::Read(v) if can_bind(v) => self.to(Content::Val(Val::V(v))),
                    Sig::Read(_) => DISABLED,
                    Sig::CasOk(e, n) if can_bind(e) => self.to(Content::Val(n)),
                    Sig::CasOk(..) => DISABLED,
                    Sig::CasFail(e) => {
                        let next = with_excl(e);
                        self.to(next)
                    }
                    Sig::CasUnknown(e, n) => {
                        let fail = with_excl(e);
                        let fail_id = self.intern(fail) as u64;
                        if can_bind(e) {
                            let ok_id = self.intern(Content::Val(n)) as u64;
                            TAG_BRANCH | (ok_id << 2) | (fail_id << (2 + ID_BITS))
                        } else {
                            TAG_TO | (fail_id << 2)
                        }
                    }
                    Sig::Add(d) => self.to(Content::Sym { off: off.wrapping_add(d), excl }),
                }
            }
        }
    }

    /// The concrete initial value certified by a path of contents
    /// `path[0] -> path[1] -> ...` taken by signatures `sigs_on_path`.
    ///
    /// If `⊥` is ever bound, that binding is the answer; otherwise any value
    /// outside the accumulated exclusions works, and the smallest is returned.
    pub(crate) fn witness_initial(&self, path: &[u32], sigs_on_path: &[u32]) -> Option<u64> {
        let first = self.content(*path.first()?);
        if !matches!(first, Content::Sym { .. }) {
            return None;
        }
        let mut last_excl: &[u64] = &[];
        for (w, &s) in path.windows(2).zip(sigs_on_path) {
            let (before, after) = (self.content(w[0]), self.content(w[1]));
            let Content::Sym { off, excl } = before else { break };
            last_excl = excl;
            if let Content::Val(_) = after {
                let bound = match self.sigs[s as usize] {
                    Sig::Read(v) | Sig::CasOk(v, _) | Sig::CasUnknown(v, _) => Some(v.wrapping_sub(*off)),
                    _ => None, // overwritten without ever being observed
                };
                return Some(bound.unwrap_or_else(|| crate::prep::smallest_absent(excl)));
            }
        }
        if let Some(Content::Sym { excl, .. }) = path.last().map(|&c| self.content(c)) {
            last_excl = excl;
        }
        Some(crate::prep::smallest_absent(last_excl))
    }
}
