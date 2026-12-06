//! Per-key preprocessing: interval repair, normalization of every operation
//! into a small set of register transitions, value abstraction, and removal of
//! operations that provably cannot affect the verdict.
//!
//! Every rewrite here is justified in AUDIT.md (section "Normalisation"); the
//! short version is kept next to each rule.

use std::collections::HashMap;

use crate::model::{repaired_interval, Op, Operation, PENDING};

/// A register value after abstraction. Values that no operation ever compares
/// against are indistinguishable from one another and collapse into `Other`
/// (a bisimulation quotient). The quotient is disabled on keys that use
/// arithmetic, where `Other + d` could become an observed value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Val {
    V(u64),
    Other,
}

/// Normalized register transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Sig {
    /// content := v
    Write(Val),
    /// requires content == v; pure
    Read(u64),
    /// requires content == e; content := n (CAS ok, swap/fetch-add with a
    /// known result)
    CasOk(u64, Val),
    /// requires content != e; pure
    CasFail(u64),
    /// if content == e then content := n
    CasUnknown(u64, Val),
    /// content := content + d (fetch-add whose result is unknown)
    Add(u64),
}

impl Sig {
    /// Value the operation requires the register to hold (equality observers).
    pub(crate) fn required(self) -> Option<u64> {
        match self {
            Sig::Read(v) | Sig::CasOk(v, _) => Some(v),
            _ => None,
        }
    }

    /// Reads the content (anything but a blind write).
    pub(crate) fn observes(self) -> bool {
        !matches!(self, Sig::Write(_))
    }

    /// Unconditionally content-preserving: candidates for eager placement.
    pub(crate) fn is_pure(self) -> bool {
        matches!(self, Sig::Read(_) | Sig::CasFail(_))
    }

    /// Value installed whatever the content was (definite writers).
    pub(crate) fn definite_post(self) -> Option<Val> {
        match self {
            Sig::Write(n) | Sig::CasOk(_, n) => Some(n),
            _ => None,
        }
    }
}

/// Raw normalization, before abstraction.
#[derive(Debug, Clone, Copy)]
enum Raw {
    Drop,
    Write(u64),
    Read(u64),
    CasOk(u64, u64),
    CasFail(u64),
    CasUnknown(u64, u64),
    Add(u64),
}

fn normalize(op: &Op) -> Raw {
    match *op {
        // An indeterminate read never changes the register and is always
        // enabled; its real-time edges are implied transitively by the
        // interval order, so it can be reinserted into any witness.
        Op::Read { observed: None } => Raw::Drop,
        Op::Read { observed: Some(v) } => Raw::Read(v),
        Op::Write { value } => Raw::Write(value),
        Op::Cas { expected, new, outcome: Some(true) } if new == expected => Raw::Read(expected),
        Op::Cas { expected, new, outcome: Some(true) } => Raw::CasOk(expected, new),
        Op::Cas { expected, outcome: Some(false), .. } => Raw::CasFail(expected),
        // cas(e -> e) with an unknown outcome is the identity on every content.
        Op::Cas { expected, new, outcome: None } if new == expected => Raw::Drop,
        Op::Cas { expected, new, outcome: None } => Raw::CasUnknown(expected, new),
        Op::Swap { new, observed: None } => Raw::Write(new),
        Op::Swap { new, observed: Some(o) } if o == new => Raw::Read(o),
        Op::Swap { new, observed: Some(o) } => Raw::CasOk(o, new),
        // A fetch-add whose result is known installs a constant.
        Op::FetchAdd { delta: 0, observed: Some(o) } => Raw::Read(o),
        Op::FetchAdd { delta, observed: Some(o) } => Raw::CasOk(o, o.wrapping_add(delta)),
        Op::FetchAdd { delta: 0, observed: None } => Raw::Drop,
        Op::FetchAdd { delta, observed: None } => Raw::Add(delta),
    }
}

/// The initial content of one register, as the engine sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Init {
    Known(u64),
    Unknown,
}

/// One operation that takes part in the search.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SOp {
    pub gidx: usize,
    pub start: u64,
    pub end: u64,
    pub sig: u32,
    /// A pending writer (write, CAS with unknown outcome, fetch-add with
    /// unknown result) whose response never came: it may take effect late or
    /// never, so the search only places it right before an operation that
    /// observes its effect (AUDIT.md, proposition P).
    pub optional: bool,
}

/// Everything the engines need to decide one key.
#[derive(Debug, Clone)]
pub(crate) struct KeyProblem {
    /// Operations taking part in the search, sorted by (start, end, input index).
    pub ops: Vec<SOp>,
    /// Distinct signatures; `ops[i].sig` indexes this table.
    pub sigs: Vec<Sig>,
    /// Input indices of operations that never affect the verdict.
    pub dropped: Vec<usize>,
    /// Input indices of pending writes of never-compared values: placed after
    /// every other operation of the key in a witness.
    pub elided: Vec<usize>,
    /// True when the key has an `Add` operation (no value abstraction).
    pub arithmetic: bool,
    pub init: Init,
    /// The initial content after abstraction (only for `Init::Known`).
    pub init_val: Val,
    /// Sorted, deduplicated values that some operation compares against.
    pub compared: Vec<u64>,
}

impl KeyProblem {
    /// Builds the problem for the operations `idxs` of `ops` (all on one key).
    pub(crate) fn build(ops: &[Operation], idxs: &[usize], init: Init, skew: u64) -> KeyProblem {
        let mut raws: Vec<(usize, u64, u64, Raw)> = Vec::with_capacity(idxs.len());
        let mut dropped = Vec::new();
        for &g in idxs {
            let op = &ops[g];
            let raw = normalize(&op.op);
            if let Raw::Drop = raw {
                dropped.push(g);
                continue;
            }
            let (s, e) = repaired_interval(op, skew);
            raws.push((g, s, e, raw));
        }

        let mut compared: Vec<u64> = raws
            .iter()
            .filter_map(|r| match r.3 {
                Raw::Read(v) | Raw::CasOk(v, _) | Raw::CasFail(v) | Raw::CasUnknown(v, _) => Some(v),
                _ => None,
            })
            .collect();
        compared.sort_unstable();
        compared.dedup();

        let arithmetic = raws.iter().any(|r| matches!(r.3, Raw::Add(_)));
        let abstract_val = |v: u64| -> Val {
            if arithmetic || compared.binary_search(&v).is_ok() {
                Val::V(v)
            } else {
                Val::Other
            }
        };

        // Pending writes of a never-compared value can be moved after every
        // other operation (they have no real-time successor), and there they
        // change nothing that is observed, provided no operation observes a
        // disequality or does arithmetic.
        let elidable = !arithmetic && !raws.iter().any(|r| matches!(r.3, Raw::CasFail(_) | Raw::CasUnknown(..)));

        let mut sig_ids: HashMap<Sig, u32> = HashMap::new();
        let mut sigs: Vec<Sig> = Vec::new();
        let mut elided = Vec::new();
        let mut sops: Vec<SOp> = Vec::with_capacity(raws.len());
        for (g, s, e, raw) in raws {
            let pending = e == PENDING;
            let (sig, optional) = match raw {
                Raw::Drop => unreachable!("dropped above"),
                Raw::Write(v) => (Sig::Write(abstract_val(v)), pending),
                Raw::Read(v) => (Sig::Read(v), false),
                Raw::CasOk(x, n) => (Sig::CasOk(x, abstract_val(n)), false),
                Raw::CasFail(x) => (Sig::CasFail(x), false),
                // A pending CAS that does not fire is a no-op, the same as
                // never happening: only its firing needs to be explored.
                Raw::CasUnknown(x, n) if pending => (Sig::CasOk(x, abstract_val(n)), true),
                Raw::CasUnknown(x, n) => (Sig::CasUnknown(x, abstract_val(n)), false),
                Raw::Add(d) => (Sig::Add(d), pending),
            };
            if elidable && e == PENDING && sig == Sig::Write(Val::Other) {
                elided.push(g);
                continue;
            }
            let id = *sig_ids.entry(sig).or_insert_with(|| {
                sigs.push(sig);
                (sigs.len() - 1) as u32
            });
            sops.push(SOp { gidx: g, start: s, end: e, sig: id, optional });
        }
        sops.sort_by_key(|o| (o.start, o.end, o.gidx));
        elided.sort_unstable();

        let init_val = match init {
            Init::Known(c) => abstract_val(c),
            Init::Unknown => Val::Other,
        };

        KeyProblem { ops: sops, sigs, dropped, elided, arithmetic, init, init_val, compared }
    }

    pub(crate) fn sig(&self, i: usize) -> Sig {
        self.sigs[self.ops[i].sig as usize]
    }

    /// A concrete value that differs from every compared value.
    pub(crate) fn fresh_value(&self) -> u64 {
        smallest_absent(&self.compared)
    }
}

/// Smallest `u64` not in the sorted slice `taken`.
pub(crate) fn smallest_absent(taken: &[u64]) -> u64 {
    let mut candidate = 0u64;
    for &t in taken {
        if t == candidate {
            candidate += 1;
        } else if t > candidate {
            break;
        }
    }
    candidate
}
