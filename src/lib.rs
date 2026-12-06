//! Linearizability checking for key/value histories.
//!
//! The model is one register per key, with five kinds of operation: read,
//! write, compare-and-set, get-and-set and fetch-and-add. Every
//! [`Operation`] carries the client that issued it, the key, what it did and
//! observed, and the interval `[start, end]` during which the client waited
//! (`end == PENDING` when the response never came).
//!
//! A history is *linearizable* (Herlihy & Wing, 1990) when its operations can
//! be totally ordered so that (1) the order is a legal sequential execution
//! of the registers, and (2) it respects real time: if `a.end < b.start`, `a`
//! comes first. Deciding this is NP-complete in general.
//!
//! # How the decision is made
//!
//! Keys are independent (locality), so each key is decided on its own,
//! possibly on several threads. For one key:
//!
//! 1. **Normalization** maps every operation to a register transition,
//!    drops operations that cannot matter (indeterminate reads, identity
//!    CAS), collapses never-compared values into one abstract value, and
//!    marks pending writers as optional.
//! 2. **Unique-source zones**: when every observed value has a single
//!    possible source, the Gibbons & Korach procedure decides the key in
//!    O(n log n), with a witness.
//! 3. **Static refutations** in O(n log n): reads in a changer-free gap must
//!    agree (lemma G), and unique-source blocks may not form a 2-cycle
//!    (lemma Z').
//! 4. **Exact search** otherwise: Wing & Gong's search with Lowe's
//!    memoization, an O(1) real-time frontier, constant-size state keys,
//!    symmetry reduction over a minimum chain cover, eager placement of pure
//!    observations, observation-driven placement of pending writers, source
//!    and monotone-counter prunes, and earliest-deadline move ordering. No
//!    allocation happens per explored node once the search is warm.
//!
//! Proofs for every rule are in `AUDIT.md`.
//!
//! # Example
//!
//! ```
//! use kvlin::{check_linearizability, find_linearization, validate_linearization, Config, Operation};
//!
//! let history = vec![
//!     Operation::write(0, "x", 7, 0, 1),
//!     Operation::cas(1, "x", 7, 8, true, 2, 5),
//!     Operation::read(2, "x", 8, 6, 7),
//! ];
//! assert!(check_linearizability(&history).is_linearizable());
//!
//! // A witness, checkable independently of the engine.
//! let cfg = Config::default();
//! let lin = find_linearization(&history, &cfg).unwrap();
//! assert!(validate_linearization(&history, &lin, &cfg).is_ok());
//!
//! // The read starts after the write completed, so it cannot observe 3.
//! let stale = vec![
//!     Operation::write(0, "x", 7, 0, 1),
//!     Operation::read(1, "x", 3, 2, 3),
//! ];
//! assert_eq!(check_linearizability(&stale).conflict(), Some(&[0usize, 1][..]));
//! ```
//!
//! # Conventions
//!
//! * **Real time is strict.** `a` precedes `b` iff `a.end < b.start`;
//!   touching intervals are concurrent.
//! * **Pending operations** (`end == PENDING`) may take effect at any point
//!   after their invocation, or never.
//! * **Missing observations** (`None`) constrain nothing.
//! * **Reversed intervals** are replaced by their hull, and intervals are
//!   widened by [`Config::clock_skew`]: both only weaken real time, so they
//!   never invent a violation.
//! * **The initial value** is unrecorded by default ([`InitialState::Unknown`]):
//!   a history is accepted iff *some* initial value explains it.
//! * **Verdicts are three-valued.** [`Linearizability::Inconclusive`] is never
//!   a pass. A violation proven on one key is reported even if another key ran
//!   out of budget.
//! * **Counterexamples** are indices into the checked slice. They are
//!   *source-closed*: a read is never kept without every operation that could
//!   have produced what it returned (or the overwrite that rules them out), so
//!   a core never blames a read for a write the minimizer deleted. Cores are
//!   certified 1-minimal or subset-minimal among source-closed sets (see
//!   [`Minimality`]); on registers
//!   with reads, writes and successful RMWs only, every superset of a core is
//!   also refuted (lemma C).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod bits;
mod check;
mod doc;
mod domain;
mod history;
pub mod job;
mod memo;
mod minimize;
mod model;
mod precheck;
mod prep;
mod search;
mod sha256;
pub mod sim;
#[cfg(feature = "trace")]
#[doc(hidden)]
pub mod trace;
mod value;
mod window;
mod zones;

pub use check::{
    check_linearizability, check_linearizability_with, check_report, check_report_with_witness, find_linearization,
    validate_linearization,
    Config, Counterexample, Engine, Inconclusive, InitialState, KeyReport, KeyStats, KeyVerdict, Linearizability,
    Linearization, LocalCore, LocalMinimality, Minimality, Minimize, Reason, Report, WitnessError, MAX_BUDGET,
};
pub use history::{
    parse_events, parse_history, parse_history_as, Anomaly, FailedCas, NegativeTimes, NullRead, Origin, ParseError, ParseOptions,
    ParsedHistory, ReversedIntervals,
};
pub use model::{partition_by_key, Op, OpType, Operation, DEFAULT_KEY, PENDING};
pub use search::SearchStats;
pub use value::{parse_document, InputFormat, SyntaxError, Value};
