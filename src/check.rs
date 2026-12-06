//! Configuration, verdicts, and the per-key pipeline.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::minimize;
use crate::model::{partition_by_key, repaired_interval, Operation};
use crate::precheck;
use crate::prep::{Init, KeyProblem};
use crate::search::{self, Exhausted, Limits, Outcome, SearchStats};
use crate::window;
use crate::zones::{self, ZoneOutcome};

// ===========================================================================
// Configuration
// ===========================================================================

/// Longest wall-clock budget honored as such (100 years of 365 days).
/// `Instant` cannot represent arbitrary future times: a longer timeout is
/// capped at this, so that it is never silently turned into "no limit".
pub const MAX_BUDGET: Duration = Duration::from_secs(100 * 365 * 24 * 3600);

/// The deadline `budget` after `from`, capped at [`MAX_BUDGET`].
pub(crate) fn deadline_after(from: Instant, budget: Duration) -> Option<Instant> {
    from.checked_add(budget.min(MAX_BUDGET))
}

/// What a register held before the first operation in the history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitialState {
    /// The register started at this value.
    Known(u64),
    /// The register started at some fixed but unrecorded value. A history is
    /// accepted iff *some* initial value explains it.
    Unknown,
}

/// How hard to work on a counterexample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Minimize {
    /// Report every operation of the refuted key.
    Off,
    /// Shrink to a 1-minimal (irreducible) conflict.
    OneMinimal,
    /// Shrink to a 1-minimal conflict, then, if it has at most `max_ops`
    /// operations, to a subset-minimal one of minimum size within it.
    SubsetMinimal {
        /// Largest 1-minimal core that is searched exhaustively.
        max_ops: usize,
    },
}

/// Verification knobs.
#[derive(Debug, Clone)]
pub struct Config {
    /// Initial content of every register without an entry in `initial_values`.
    pub initial: InitialState,
    /// Known initial contents, per key.
    pub initial_values: BTreeMap<String, u64>,
    /// Wall-clock budget for the verification of all keys. `None`: no limit.
    /// A budget too long for the platform clock to represent is capped at
    /// [`MAX_BUDGET`] rather than dropped.
    pub timeout: Option<Duration>,
    /// Deterministic budget: transitions explored per key search. `None`: no
    /// limit. Unlike `timeout`, the outcome does not depend on the machine.
    pub max_nodes: Option<u64>,
    /// Memory budget for the state table of one key search, in bytes.
    pub max_memory_bytes: usize,
    /// Bound on the clock disagreement between any two clients. Every
    /// interval is widened by this much on both sides, which is exactly what
    /// keeps the real-time order sound under skew.
    pub clock_skew: u64,
    /// Counterexample minimization.
    pub minimize: Minimize,
    /// Wall-clock budget for minimization, counted after verification
    /// (capped like `timeout`).
    pub minimize_timeout: Option<Duration>,
    /// Try the polynomial unique-source procedure before searching.
    pub fast_path: bool,
    /// Try the O(n log n) static refutations before searching.
    pub static_checks: bool,
    /// Worker threads; keys are verified in parallel.
    pub threads: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            initial: InitialState::Unknown,
            initial_values: BTreeMap::new(),
            timeout: Some(Duration::from_secs(5)),
            max_nodes: None,
            max_memory_bytes: 1 << 30,
            clock_skew: 0,
            minimize: Minimize::SubsetMinimal { max_ops: 12 },
            minimize_timeout: Some(Duration::from_secs(5)),
            fast_path: true,
            static_checks: true,
            threads: 1,
        }
    }
}

impl Config {
    /// Every register starts at `value`.
    pub fn with_initial_value(mut self, value: u64) -> Self {
        self.initial = InitialState::Known(value);
        self
    }

    /// Initial values are unrecorded (the default).
    pub fn with_unknown_initial_value(mut self) -> Self {
        self.initial = InitialState::Unknown;
        self
    }

    /// Register `key` starts at `value`.
    pub fn with_initial_value_for(mut self, key: impl Into<String>, value: u64) -> Self {
        self.initial_values.insert(key.into(), value);
        self
    }

    /// Wall-clock budget for verification.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// No wall-clock budget.
    pub fn without_timeout(mut self) -> Self {
        self.timeout = None;
        self
    }

    /// Deterministic budget: transitions explored per key search.
    pub fn with_max_nodes(mut self, nodes: u64) -> Self {
        self.max_nodes = Some(nodes);
        self
    }

    /// Memory budget for one key search.
    pub fn with_max_memory(mut self, bytes: usize) -> Self {
        self.max_memory_bytes = bytes;
        self
    }

    /// Bound on clock disagreement between clients.
    pub fn with_clock_skew(mut self, skew: u64) -> Self {
        self.clock_skew = skew;
        self
    }

    /// Counterexample minimization level.
    pub fn with_minimize(mut self, m: Minimize) -> Self {
        self.minimize = m;
        self
    }

    /// Report the whole refuted key instead of a minimized conflict.
    pub fn without_conflict_minimization(mut self) -> Self {
        self.minimize = Minimize::Off;
        self
    }

    /// Always use the general search.
    pub fn without_fast_path(mut self) -> Self {
        self.fast_path = false;
        self
    }

    /// Never use the static refutations (gap agreement, unique-source blocks).
    pub fn without_static_checks(mut self) -> Self {
        self.static_checks = false;
        self
    }

    /// Verify keys on `threads` worker threads.
    pub fn with_threads(mut self, threads: usize) -> Self {
        self.threads = threads.max(1);
        self
    }

    pub(crate) fn init_for(&self, key: &str) -> Init {
        match self.initial_values.get(key) {
            Some(&v) => Init::Known(v),
            None => match self.initial {
                InitialState::Known(v) => Init::Known(v),
                InitialState::Unknown => Init::Unknown,
            },
        }
    }
}

// ===========================================================================
// Verdicts
// ===========================================================================

/// Why a key could not be decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The wall-clock budget ran out.
    Timeout,
    /// The node budget ran out.
    NodeBudget,
    /// The state table hit the memory budget.
    MemoryBudget,
    /// A state does not fit the widest supported key (more than ~16k
    /// operations concurrently undecided).
    StateTooLarge,
}

impl From<Exhausted> for Reason {
    fn from(e: Exhausted) -> Self {
        match e {
            Exhausted::Time => Reason::Timeout,
            Exhausted::Nodes => Reason::NodeBudget,
            Exhausted::Memory => Reason::MemoryBudget,
            Exhausted::StateTooLarge => Reason::StateTooLarge,
        }
    }
}

/// How small a counterexample is guaranteed to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Minimality {
    /// Not certified small (minimization was off or ran out of budget).
    Unminimized,
    /// Among source-closed sets: removing any single operation, then every
    /// observation left without a possible source, makes the set
    /// linearizable. (Removing one operation alone may leave a read without
    /// its writer, which is not linearizable for that reason only.)
    OneMinimal,
    /// Among source-closed sets: every proper source-closed subset is
    /// linearizable, and no smaller source-closed conflict exists inside the
    /// 1-minimal core. Never a globally minimal cardinality.
    SubsetMinimal,
}

/// A non-linearizable set of operations on one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counterexample {
    /// The refuted key.
    pub key: String,
    /// Indices into the verified slice, ascending. Non-linearizable by itself.
    /// Source-closed: every operation that could have produced a value an
    /// observation of the set returned is in the set (or ruled out by an
    /// overwrite of the set).
    pub ops: Vec<usize>,
    /// What was proven about its size, among source-closed sets.
    pub minimality: Minimality,
    /// When a local refutation decided the key: the refuted window, a
    /// different and often smaller certificate (see [`LocalCore`]).
    pub local: Option<LocalCore>,
}

/// How small a [`LocalCore`] is guaranteed to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LocalMinimality {
    /// The window as the search refuted it (reduction was off, or ran out of
    /// budget).
    AsFound,
    /// Taking any single operation out of the window (relaxing it like the
    /// other operations of the key) makes the relaxation linearizable. Every
    /// claim is backed by an exact decision. Says nothing of other windows.
    OneMinimal,
}

/// A refuted window (AUDIT.md, sections 4.16 and 4.18, theorem F): a few
/// operations of the key that cannot be linearized together **whatever the
/// rest of the history did**, which proves that the key is not linearizable.
///
/// Precisely: no order of the operations `ops` together with any subset of
/// the operations `relaxed` is a legal execution of the register that
/// respects real time, where
///
/// * the operations of `ops` keep their intervals (widened by the clock
///   skew), outcomes and observed values, and real time orders them among
///   themselves and before every operation of `relaxed` invoked after they
///   responded;
/// * `relaxed` holds every writer, compare-and-set that succeeded or may
///   have, and fetch-add of the key invoked before the last response of the
///   window and, unless the window holds the key's first operation (the
///   earliest invoked, then the earliest to respond, among those kvlin
///   neither drops nor elides), responding (or pending) after its first
///   invocation. Each may take
///   effect at most once, at any time after its invocation, or never; a
///   compare-and-set among them installs its value only if the register
///   holds the expected one;
/// * every other operation of the key is left out: reads and failed
///   compare-and-sets outside the window, operations wholly before or after
///   it, and those kvlin proves irrelevant ([`KeyStats::dropped`],
///   [`KeyStats::elided`]);
/// * the register starts with `initial` when it is `Some`, and with any
///   content at all when it is `None`.
///
/// Unlike [`Counterexample::ops`], the window is not source-closed: a read in
/// it may have had its writer in `relaxed`, or before the window. That writer
/// was given every chance to explain the read, and could not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalCore {
    /// The window: indices into the verified slice, ascending.
    pub ops: Vec<usize>,
    /// The relaxed operations: indices into the verified slice, ascending.
    pub relaxed: Vec<usize>,
    /// The register content when the window begins: the key's initial value
    /// when the window holds the key's first operation and that value is
    /// known, otherwise `None` (any content).
    pub initial: Option<u64>,
    /// What was proven about its size.
    pub minimality: LocalMinimality,
}

/// A key the budget did not allow to decide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inconclusive {
    /// The first undecided key.
    pub key: String,
    /// The exhausted resource.
    pub reason: Reason,
}

/// The outcome of a verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Linearizability {
    /// Some sequential execution explains the history.
    Linearizable,
    /// No sequential execution explains the history. A violation proven on
    /// one key is reported even if other keys were left undecided.
    Invalid(Counterexample),
    /// No violation was found, but some key was left undecided. Never a pass.
    Inconclusive(Inconclusive),
}

impl Linearizability {
    /// True only for [`Linearizability::Linearizable`].
    pub fn is_linearizable(&self) -> bool {
        matches!(self, Linearizability::Linearizable)
    }

    /// True for [`Linearizability::Inconclusive`].
    pub fn is_inconclusive(&self) -> bool {
        matches!(self, Linearizability::Inconclusive(_))
    }

    /// The conflicting operations, when the history was refuted.
    pub fn conflict(&self) -> Option<&[usize]> {
        match self {
            Linearizability::Invalid(c) => Some(&c.ops),
            _ => None,
        }
    }
}

impl fmt::Display for Linearizability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Linearizability::Linearizable => f.write_str("linearizable"),
            Linearizability::Inconclusive(i) => {
                write!(f, "inconclusive (key {:?}: {:?}; history not verified)", i.key, i.reason)
            }
            Linearizability::Invalid(c) => {
                write!(f, "not linearizable (key {:?}, {:?} conflict: operations ", c.key, c.minimality)?;
                for (i, idx) in c.ops.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{idx}")?;
                }
                f.write_str(")")
            }
        }
    }
}

/// A total order of all operations that explains the history, with the
/// initial content of every register it relies on. Check it independently
/// with [`validate_linearization`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Linearization {
    /// Indices into the verified slice, in linearization order.
    pub order: Vec<usize>,
    /// Initial content of each key, as used by the witness.
    pub initial_values: BTreeMap<String, u64>,
}

/// Which procedure decided a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    /// Nothing to decide (every operation was dropped or elided).
    Trivial,
    /// The polynomial unique-source procedure.
    Zones,
    /// A static O(n log n) refutation (gap agreement, unique-source blocks).
    Static,
    /// The exact search.
    Search,
}

/// Per-key outcome in a [`Report`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyVerdict {
    /// Linearizable.
    Linearizable,
    /// Refuted.
    Invalid,
    /// Undecided.
    Inconclusive(Reason),
}

/// What it took to decide one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyStats {
    /// Operations on the key.
    pub operations: usize,
    /// Operations that took part in the decision.
    pub searched: usize,
    /// Operations that provably cannot matter (indeterminate reads, identity CAS).
    pub dropped: usize,
    /// Pending writes of never-observed values, deferred to the end.
    pub elided: usize,
    /// Procedure that decided the key.
    pub engine: Engine,
    /// Search effort (zero unless `engine == Search`).
    pub search: SearchStats,
    /// Wall-clock time spent on the key.
    pub elapsed: Duration,
}

/// One key of a [`Report`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyReport {
    /// The key.
    pub key: String,
    /// Its outcome.
    pub verdict: KeyVerdict,
    /// Effort.
    pub stats: KeyStats,
}

/// A verdict with per-key detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The overall verdict.
    pub verdict: Linearizability,
    /// One entry per key, in key order.
    pub keys: Vec<KeyReport>,
}

// ===========================================================================
// Per-key pipeline
// ===========================================================================

pub(crate) enum KeyOutcome {
    /// Global indices of the searched operations, in order.
    Linearizable {
        order: Vec<usize>,
        initial: Option<u64>,
    },
    /// With, when it is known, a small subset of input indices that is
    /// non-linearizable on its own.
    Refuted {
        evidence: Option<Evidence>,
    },
    Inconclusive(Exhausted),
}

/// A small refuted set of input indices, and what is known of its supersets.
#[derive(Debug, Clone)]
pub(crate) enum Evidence {
    /// Refuted by a polynomial procedure (lemmas G, Z, Z').
    Refuted(Vec<usize>),
    /// A refuted window (theorem F): every set of operations of the key that
    /// contains it is refuted too.
    Monotone(Vec<usize>),
}

pub(crate) struct KeyResult {
    pub outcome: KeyOutcome,
    pub stats: KeyStats,
    pub problem: KeyProblem,
}

/// Decides the operations `idxs` (one key, ascending input indices).
pub(crate) fn decide_key(ops: &[Operation], idxs: &[usize], init: Init, cfg: &Config, limits: &Limits) -> KeyResult {
    let started = Instant::now();
    let expired = || limits.deadline.is_some_and(|d| Instant::now() >= d);
    // Past the deadline, the key is not even prepared (DEF-11): every phase
    // of the decision is covered by the budget, not only the search.
    let timed_out = |problem: KeyProblem| {
        let stats = KeyStats {
            operations: idxs.len(),
            searched: problem.ops.len(),
            dropped: problem.dropped.len(),
            elided: problem.elided.len(),
            engine: Engine::Trivial,
            search: SearchStats::default(),
            elapsed: started.elapsed(),
        };
        KeyResult { outcome: KeyOutcome::Inconclusive(Exhausted::Time), stats, problem }
    };
    if expired() {
        return timed_out(KeyProblem::build(ops, &[], init, cfg.clock_skew));
    }
    let problem = KeyProblem::build(ops, idxs, init, cfg.clock_skew);
    if expired() && !problem.ops.is_empty() {
        return timed_out(problem);
    }
    let mut stats = KeyStats {
        operations: idxs.len(),
        searched: problem.ops.len(),
        dropped: problem.dropped.len(),
        elided: problem.elided.len(),
        engine: Engine::Trivial,
        search: SearchStats::default(),
        elapsed: Duration::ZERO,
    };
    let global = |order: Vec<u32>| order.into_iter().map(|i| problem.ops[i as usize].gidx).collect::<Vec<_>>();

    let outcome = if problem.ops.is_empty() {
        let initial = match init {
            Init::Known(_) => None,
            Init::Unknown => Some(problem.fresh_value()),
        };
        KeyOutcome::Linearizable { order: Vec::new(), initial }
    } else {
        let zone = if cfg.fast_path { zones::decide(&problem) } else { ZoneOutcome::Undecided };
        match zone {
            ZoneOutcome::Linearizable { order, initial } => {
                stats.engine = Engine::Zones;
                KeyOutcome::Linearizable { order: global(order), initial }
            }
            ZoneOutcome::Refuted(ev) => {
                stats.engine = Engine::Zones;
                KeyOutcome::Refuted {
                    evidence: Some(Evidence::Refuted(ev.into_iter().map(|i| problem.ops[i].gidx).collect())),
                }
            }
            ZoneOutcome::Undecided if expired() => KeyOutcome::Inconclusive(Exhausted::Time),
            ZoneOutcome::Undecided if cfg.static_checks => match precheck::refutes(&problem) {
                Some(ev) => {
                    stats.engine = Engine::Static;
                    KeyOutcome::Refuted {
                        evidence: Some(Evidence::Refuted(ev.into_iter().map(|i| problem.ops[i].gidx).collect())),
                    }
                }
                None => {
                    stats.engine = Engine::Search;
                    let (out, s) = search::decide(&problem, limits);
                    stats.search = s;
                    match out {
                        Outcome::Found { order, initial } => KeyOutcome::Linearizable { order: global(order), initial },
                        Outcome::Refuted(core) => KeyOutcome::Refuted { evidence: core.map(Evidence::Monotone) },
                        Outcome::Exhausted(e) => KeyOutcome::Inconclusive(e),
                    }
                }
            },
            ZoneOutcome::Undecided => {
                stats.engine = Engine::Search;
                let (out, s) = search::decide(&problem, limits);
                stats.search = s;
                match out {
                    Outcome::Found { order, initial } => KeyOutcome::Linearizable { order: global(order), initial },
                    Outcome::Refuted(core) => KeyOutcome::Refuted { evidence: core.map(Evidence::Monotone) },
                    Outcome::Exhausted(e) => KeyOutcome::Inconclusive(e),
                }
            }
        }
    };
    stats.elapsed = started.elapsed();
    KeyResult { outcome, stats, problem }
}

struct Analysis {
    keys: Vec<(String, Vec<usize>)>,
    results: Vec<KeyResult>,
}

fn analyze(ops: &[Operation], cfg: &Config) -> Analysis {
    let started = Instant::now();
    let deadline = cfg.timeout.and_then(|t| deadline_after(started, t));
    let limits = Limits { deadline, max_nodes: cfg.max_nodes.unwrap_or(u64::MAX), max_memory: cfg.max_memory_bytes };
    let keys: Vec<(String, Vec<usize>)> = partition_by_key(ops).into_iter().collect();
    let run = |i: usize| {
        let (key, idxs) = &keys[i];
        decide_key(ops, idxs, cfg.init_for(key), cfg, &limits)
    };

    let results: Vec<KeyResult> = if cfg.threads <= 1 || keys.len() <= 1 {
        (0..keys.len()).map(run).collect()
    } else {
        // Largest keys first, so one big key does not end up last.
        let mut queue: Vec<usize> = (0..keys.len()).collect();
        queue.sort_by_key(|&i| std::cmp::Reverse(keys[i].1.len()));
        let next = AtomicUsize::new(0);
        let slots: Vec<Mutex<Option<KeyResult>>> = (0..keys.len()).map(|_| Mutex::new(None)).collect();
        std::thread::scope(|scope| {
            for _ in 0..cfg.threads.min(keys.len()) {
                scope.spawn(|| loop {
                    let q = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&i) = queue.get(q) else { break };
                    let r = run(i);
                    *slots[i].lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
                });
            }
        });
        slots
            .into_iter()
            .map(|m| m.into_inner().unwrap_or_else(|e| e.into_inner()).expect("every key was decided"))
            .collect()
    };
    Analysis { keys, results }
}

fn verdict_of(ops: &[Operation], cfg: &Config, a: &Analysis) -> Linearizability {
    if let Some(i) = a.results.iter().position(|r| matches!(r.outcome, KeyOutcome::Refuted { .. })) {
        let key = a.keys[i].0.clone();
        let mut core: Vec<usize> = a.results[i].problem.ops.iter().map(|o| o.gidx).collect();
        core.sort_unstable();
        let KeyOutcome::Refuted { evidence } = &a.results[i].outcome else { unreachable!() };
        let deadline = cfg.minimize_timeout.and_then(|t| deadline_after(Instant::now(), t));
        let local = match evidence {
            Some(Evidence::Monotone(window)) => Some(local_core(&a.results[i].problem, window, cfg, deadline)),
            _ => None,
        };
        // A reduced window is still a monotone core: a better start.
        let evidence = match &local {
            Some(l) => Some(Evidence::Monotone(l.ops.clone())),
            None => evidence.clone(),
        };
        let (ops_core, minimality) = minimize::minimize(ops, core, evidence, cfg.init_for(&key), cfg, deadline);
        return Linearizability::Invalid(Counterexample { key, ops: ops_core, minimality, local });
    }
    if let Some(i) = a.results.iter().position(|r| matches!(r.outcome, KeyOutcome::Inconclusive(_))) {
        let KeyOutcome::Inconclusive(e) = a.results[i].outcome else { unreachable!() };
        return Linearizability::Inconclusive(Inconclusive { key: a.keys[i].0.clone(), reason: e.into() });
    }
    Linearizability::Linearizable
}

/// The refuted window `window` (input indices) of `p`, reduced, unless
/// minimization is off, to a window from which no single operation can be
/// relaxed (each removal decided exactly; refutability is not monotone in the
/// window, so a removal may enable another, and the pass starts over).
pub(crate) fn local_core(p: &KeyProblem, window: &[usize], cfg: &Config, deadline: Option<Instant>) -> LocalCore {
    let local_of: HashMap<usize, usize> = p.ops.iter().enumerate().map(|(i, o)| (o.gidx, i)).collect();
    let mut win: Vec<usize> = window.iter().map(|g| local_of[g]).collect();
    win.sort_unstable();
    let mut minimality = LocalMinimality::AsFound;
    if !matches!(cfg.minimize, Minimize::Off) {
        let limits = Limits { deadline, max_nodes: cfg.max_nodes.unwrap_or(u64::MAX), max_memory: cfg.max_memory_bytes };
        let mut cache: HashMap<Vec<usize>, Option<bool>> = HashMap::new();
        let mut proven = true;
        let mut i = 0;
        while i < win.len() {
            // Past the deadline, each trial would still build a relaxation:
            // stop, uncertified (the window found is still a proof).
            if deadline.is_some_and(|d| Instant::now() >= d) {
                proven = false;
                break;
            }
            let mut trial = win.clone();
            trial.remove(i);
            let d = *cache.entry(trial.clone()).or_insert_with(|| search::window_refuted(p, &trial, &limits));
            match d {
                Some(true) => {
                    win = trial;
                    i = 0;
                    proven = true;
                }
                Some(false) => i += 1,
                None => {
                    proven = false;
                    i += 1;
                }
            }
        }
        if proven {
            minimality = LocalMinimality::OneMinimal;
        }
    }
    let (relaxed, core) = window::relax(p, &win, 0..p.ops.len()).expect("a refuted window is not empty");
    let mut relaxed: Vec<usize> = relaxed.ops.iter().map(|o| o.gidx).filter(|g| core.binary_search(g).is_err()).collect();
    relaxed.sort_unstable();
    let initial = match p.init {
        Init::Known(v) if win.first() == Some(&0) => Some(v),
        _ => None,
    };
    LocalCore { ops: core, relaxed, initial, minimality }
}

// ===========================================================================
// Entry points
// ===========================================================================

/// Verifies a history with the default [`Config`].
pub fn check_linearizability(ops: &[Operation]) -> Linearizability {
    check_linearizability_with(ops, &Config::default())
}

/// Verifies a history, deciding each key independently.
///
/// A violation on any key is reported even when other keys were left
/// undecided; among violations, the first key in sorted order is reported.
pub fn check_linearizability_with(ops: &[Operation], cfg: &Config) -> Linearizability {
    let a = analyze(ops, cfg);
    verdict_of(ops, cfg, &a)
}

/// Verifies a history and reports per-key outcomes and effort.
pub fn check_report(ops: &[Operation], cfg: &Config) -> Report {
    let a = analyze(ops, cfg);
    let verdict = verdict_of(ops, cfg, &a);
    Report { verdict, keys: key_reports(&a) }
}

fn key_reports(a: &Analysis) -> Vec<KeyReport> {
    a.keys
        .iter()
        .zip(&a.results)
        .map(|((key, _), r)| KeyReport {
            key: key.clone(),
            verdict: match r.outcome {
                KeyOutcome::Linearizable { .. } => KeyVerdict::Linearizable,
                KeyOutcome::Refuted { .. } => KeyVerdict::Invalid,
                KeyOutcome::Inconclusive(e) => KeyVerdict::Inconclusive(e.into()),
            },
            stats: r.stats,
        })
        .collect()
}

/// Verifies a history like [`check_report`] and, when it is linearizable,
/// returns the linearization found by **this same analysis** (no second run,
/// so no second budget): what a report should print as its witness. Check it
/// with [`validate_linearization`].
pub fn check_report_with_witness(ops: &[Operation], cfg: &Config) -> (Report, Option<Linearization>) {
    let a = analyze(ops, cfg);
    let verdict = verdict_of(ops, cfg, &a);
    let witness = if verdict.is_linearizable() { linearization_of(ops, cfg, &a) } else { None };
    (Report { verdict, keys: key_reports(&a) }, witness)
}

/// Returns one linearization of the whole history, or `None` when the
/// history is not linearizable or some key could not be decided.
///
/// The per-key orders are merged through linearization points (AUDIT.md,
/// theorem L): every operation `o` gets the point `p(o)` = the largest start
/// among `o` and the operations before it on its key, and the global order
/// sorts by `(p, key, position)`. This respects real time across keys, which
/// a plain concatenation of per-key orders does not.
pub fn find_linearization(ops: &[Operation], cfg: &Config) -> Option<Linearization> {
    linearization_of(ops, cfg, &analyze(ops, cfg))
}

fn linearization_of(ops: &[Operation], cfg: &Config, a: &Analysis) -> Option<Linearization> {
    let skew = cfg.clock_skew;
    let mut entries: Vec<(u64, usize, usize, usize)> = Vec::with_capacity(ops.len());
    let mut initial_values = BTreeMap::new();
    let mut group = 0usize;
    for ((key, _), r) in a.keys.iter().zip(&a.results) {
        let KeyOutcome::Linearizable { order, initial } = &r.outcome else { return None };
        let value = match cfg.init_for(key) {
            Init::Known(v) => v,
            Init::Unknown => initial.unwrap_or(0),
        };
        initial_values.insert(key.clone(), value);
        let mut point = 0u64;
        for (pos, &g) in order.iter().chain(&r.problem.elided).enumerate() {
            point = point.max(repaired_interval(&ops[g], skew).0);
            entries.push((point, group, pos, g));
        }
        group += 1;
        for &g in &r.problem.dropped {
            entries.push((repaired_interval(&ops[g], skew).0, group, 0, g));
            group += 1;
        }
    }
    entries.sort_unstable();
    Some(Linearization { order: entries.into_iter().map(|e| e.3).collect(), initial_values })
}

/// Why a claimed linearization is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessError {
    /// `order` is not a permutation of the operation indices.
    NotAPermutation,
    /// `later` is ordered after `earlier` although it responded before
    /// `earlier` was invoked.
    RealTime {
        /// Operation placed first.
        earlier: usize,
        /// Operation placed second, which really happened first.
        later: usize,
    },
    /// The operation is impossible from the register content at its position.
    Illegal {
        /// Offending operation.
        op: usize,
        /// Register content just before it.
        content: u64,
    },
    /// The witness does not say where an unrecorded register started.
    MissingInitial(String),
}

impl fmt::Display for WitnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WitnessError::NotAPermutation => f.write_str("the order is not a permutation of the history"),
            WitnessError::RealTime { earlier, later } => {
                write!(f, "operation {later} responded before operation {earlier} started but is ordered after it")
            }
            WitnessError::Illegal { op, content } => {
                write!(f, "operation {op} is impossible when the register holds {content}")
            }
            WitnessError::MissingInitial(k) => write!(f, "no initial value for key {k:?}"),
        }
    }
}

impl std::error::Error for WitnessError {}

/// Independently checks a linearization against the reference semantics
/// ([`crate::Op::apply`]) and the real-time order, in O(n log n).
///
/// Real time is judged on the intervals the checker reasons about: reversed
/// intervals are replaced by their hull and every interval is widened by
/// `cfg.clock_skew`. Initial values come from `cfg` when known, from the
/// witness otherwise.
pub fn validate_linearization(ops: &[Operation], lin: &Linearization, cfg: &Config) -> Result<(), WitnessError> {
    if lin.order.len() != ops.len() {
        return Err(WitnessError::NotAPermutation);
    }
    let mut seen = vec![false; ops.len()];
    for &i in &lin.order {
        if i >= ops.len() || std::mem::replace(&mut seen[i], true) {
            return Err(WitnessError::NotAPermutation);
        }
    }
    // Real time: no operation may respond before an earlier-placed one starts.
    let mut latest: Option<(u64, usize)> = None;
    for &i in &lin.order {
        let (s, e) = repaired_interval(&ops[i], cfg.clock_skew);
        if let Some((ls, li)) = latest {
            if e < ls {
                return Err(WitnessError::RealTime { earlier: li, later: i });
            }
        }
        if latest.map_or(true, |(ls, _)| s > ls) {
            latest = Some((s, i));
        }
    }
    // Register semantics.
    let mut content: BTreeMap<&str, u64> = BTreeMap::new();
    for &i in &lin.order {
        let key = ops[i].key.as_str();
        let c = match content.get(key) {
            Some(&c) => c,
            None => match cfg.init_for(key) {
                Init::Known(v) => v,
                Init::Unknown => {
                    *lin.initial_values.get(key).ok_or_else(|| WitnessError::MissingInitial(key.to_string()))?
                }
            },
        };
        let next = ops[i].op.apply(c).ok_or(WitnessError::Illegal { op: i, content: c })?;
        content.insert(key, next);
    }
    Ok(())
}
