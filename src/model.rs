//! The history model: operations on independent single-value registers.

use std::collections::BTreeMap;
use std::fmt;

/// Response time of an operation whose response never arrived (the client
/// crashed, timed out, or the log was cut). Such an operation may take effect
/// at any point after its invocation, or never: both are captured by an
/// interval that is open on the right, because "never" is indistinguishable
/// from "after everything else".
pub const PENDING: u64 = u64::MAX;

/// Key assumed for events that do not name one.
pub const DEFAULT_KEY: &str = "__default__";

/// What an operation did to its register, including what the client observed.
///
/// Every `Option` is an observation that may be missing: `None` means the
/// client never learned the outcome, and the checker then constrains nothing
/// about it. Values are `u64`; signed counters use two's complement and all
/// arithmetic wraps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Op {
    /// Observe the register. `observed: None` is an indeterminate read.
    Read {
        /// Value returned, if a response was received.
        observed: Option<u64>,
    },
    /// Install `value`.
    Write {
        /// Value written.
        value: u64,
    },
    /// Compare-and-set: if the register holds `expected`, install `new`.
    Cas {
        /// Value the register must hold for the swap to happen.
        expected: u64,
        /// Value installed on success.
        new: u64,
        /// `Some(true)`: swapped. `Some(false)`: the register did not hold
        /// `expected` (an observation, not a failure to execute).
        /// `None`: outcome unknown.
        outcome: Option<bool>,
    },
    /// Get-and-set: install `new`, return the previous value.
    Swap {
        /// Value installed.
        new: u64,
        /// Previous value, if the response was received.
        observed: Option<u64>,
    },
    /// Fetch-and-add: add `delta` (wrapping), return the previous value.
    FetchAdd {
        /// Amount added (two's complement for decrements).
        delta: u64,
        /// Previous value, if the response was received.
        observed: Option<u64>,
    },
}

/// The kind of an [`Op`], without its arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OpType {
    /// [`Op::Read`].
    Read,
    /// [`Op::Write`].
    Write,
    /// [`Op::Cas`].
    Cas,
    /// [`Op::Swap`].
    Swap,
    /// [`Op::FetchAdd`].
    FetchAdd,
}

impl Op {
    /// The kind of this operation.
    pub fn op_type(&self) -> OpType {
        match self {
            Op::Read { .. } => OpType::Read,
            Op::Write { .. } => OpType::Write,
            Op::Cas { .. } => OpType::Cas,
            Op::Swap { .. } => OpType::Swap,
            Op::FetchAdd { .. } => OpType::FetchAdd,
        }
    }

    /// Applies the operation to a concrete register content.
    ///
    /// Returns the new content, or `None` when the recorded observation is
    /// impossible from `content`. This is the reference semantics: the search
    /// engine works on an abstraction of it, and [`crate::validate_linearization`]
    /// replays witnesses with exactly this function.
    pub fn apply(&self, content: u64) -> Option<u64> {
        match *self {
            Op::Read { observed: None } => Some(content),
            Op::Read { observed: Some(v) } => (content == v).then_some(content),
            Op::Write { value } => Some(value),
            Op::Cas { expected, new, outcome: Some(true) } => (content == expected).then_some(new),
            Op::Cas { expected, outcome: Some(false), .. } => (content != expected).then_some(content),
            Op::Cas { expected, new, outcome: None } => Some(if content == expected { new } else { content }),
            Op::Swap { new, observed } => match observed {
                Some(o) if o != content => None,
                _ => Some(new),
            },
            Op::FetchAdd { delta, observed } => match observed {
                Some(o) if o != content => None,
                _ => Some(content.wrapping_add(delta)),
            },
        }
    }
}

/// One client operation, observed over the closed interval `[start, end]`.
///
/// `start` and `end` come from a clock shared by all clients (or from clocks
/// whose skew is bounded, see [`crate::Config::clock_skew`]). `end ==
/// PENDING` marks an operation whose response was never received.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Operation {
    /// Client that issued the operation (reporting only).
    pub client_id: usize,
    /// Register the operation touched.
    pub key: String,
    /// What the operation did and observed.
    pub op: Op,
    /// Invocation time.
    pub start: u64,
    /// Response time, or [`PENDING`].
    pub end: u64,
}

impl Operation {
    /// An operation from its parts.
    pub fn new(client_id: usize, key: impl Into<String>, op: Op, start: u64, end: u64) -> Self {
        Self { client_id, key: key.into(), op, start, end }
    }

    /// A read that returned `val`.
    pub fn read(client_id: usize, key: impl Into<String>, val: u64, start: u64, end: u64) -> Self {
        Self::new(client_id, key, Op::Read { observed: Some(val) }, start, end)
    }

    /// A read whose result was never observed.
    pub fn read_unknown(client_id: usize, key: impl Into<String>, start: u64, end: u64) -> Self {
        Self::new(client_id, key, Op::Read { observed: None }, start, end)
    }

    /// A write of `val`.
    pub fn write(client_id: usize, key: impl Into<String>, val: u64, start: u64, end: u64) -> Self {
        Self::new(client_id, key, Op::Write { value: val }, start, end)
    }

    /// A compare-and-set whose outcome was observed.
    pub fn cas(
        client_id: usize,
        key: impl Into<String>,
        expected: u64,
        new: u64,
        succeeded: bool,
        start: u64,
        end: u64,
    ) -> Self {
        Self::new(client_id, key, Op::Cas { expected, new, outcome: Some(succeeded) }, start, end)
    }

    /// A compare-and-set whose outcome is unknown.
    pub fn cas_unknown(
        client_id: usize,
        key: impl Into<String>,
        expected: u64,
        new: u64,
        start: u64,
        end: u64,
    ) -> Self {
        Self::new(client_id, key, Op::Cas { expected, new, outcome: None }, start, end)
    }

    /// A get-and-set of `new` that returned `observed` (if known).
    pub fn swap(
        client_id: usize,
        key: impl Into<String>,
        new: u64,
        observed: Option<u64>,
        start: u64,
        end: u64,
    ) -> Self {
        Self::new(client_id, key, Op::Swap { new, observed }, start, end)
    }

    /// A fetch-and-add of `delta` that returned `observed` (if known).
    pub fn fetch_add(
        client_id: usize,
        key: impl Into<String>,
        delta: u64,
        observed: Option<u64>,
        start: u64,
        end: u64,
    ) -> Self {
        Self::new(client_id, key, Op::FetchAdd { delta, observed }, start, end)
    }

    /// The same operation, marked as never having responded.
    pub fn pending(mut self) -> Self {
        self.end = PENDING;
        self
    }

    /// True when the response was never received.
    pub fn is_pending(&self) -> bool {
        self.end == PENDING
    }

    /// The kind of operation.
    pub fn op_type(&self) -> OpType {
        self.op.op_type()
    }

    /// True for reads.
    pub fn is_read(&self) -> bool {
        matches!(self.op, Op::Read { .. })
    }

    /// True for plain writes.
    pub fn is_write(&self) -> bool {
        matches!(self.op, Op::Write { .. })
    }

    /// True when this operation is known to have completed before `other`
    /// started (strict: intervals that touch are concurrent).
    pub fn precedes(&self, other: &Operation) -> bool {
        self.end < other.start
    }
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn obs(o: Option<u64>) -> String {
            o.map_or_else(|| "?".to_string(), |v| v.to_string())
        }
        match *self {
            Op::Read { observed } => write!(f, "read -> {}", obs(observed)),
            Op::Write { value } => write!(f, "write({value})"),
            Op::Cas { expected, new, outcome } => {
                let o = match outcome {
                    Some(true) => "ok",
                    Some(false) => "mismatch",
                    None => "?",
                };
                write!(f, "cas({expected} -> {new}) -> {o}")
            }
            Op::Swap { new, observed } => write!(f, "swap({new}) -> {}", obs(observed)),
            Op::FetchAdd { delta, observed } => write!(f, "fetch_add({}) -> {}", delta as i64, obs(observed)),
        }
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let end = if self.is_pending() { "pending".to_string() } else { self.end.to_string() };
        write!(f, "client {} {}: {} [{}, {}]", self.client_id, self.key, self.op, self.start, end)
    }
}

/// Groups operations by key, preserving their indices in the input slice.
///
/// Operations on distinct keys commute, so each group can be verified on its
/// own (locality, Herlihy & Wing 1990).
pub fn partition_by_key(ops: &[Operation]) -> BTreeMap<String, Vec<usize>> {
    let mut by_key: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, op) in ops.iter().enumerate() {
        by_key.entry(op.key.clone()).or_default().push(i);
    }
    by_key
}

/// The interval the checker actually reasons about: the hull of the recorded
/// endpoints, widened by the clock skew bound on both sides.
///
/// Taking the hull of a reversed interval and widening are the only repairs
/// that never invent a violation: they weaken the real-time order, never
/// strengthen it. A pending end stays pending.
pub(crate) fn repaired_interval(op: &Operation, skew: u64) -> (u64, u64) {
    let (lo, hi) = if op.end == PENDING {
        (op.start, PENDING)
    } else if op.end < op.start {
        (op.end, op.start)
    } else {
        (op.start, op.end)
    };
    let lo = lo.saturating_sub(skew);
    let hi = if hi == PENDING { PENDING } else { hi.saturating_add(skew) };
    (lo, hi)
}
