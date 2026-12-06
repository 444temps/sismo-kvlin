//! Deterministic workload simulator and mutation engine, for testing checkers.
//!
//! [`simulate`] runs a seeded discrete-event simulation of sequential clients
//! talking to an atomic key/value store. Every operation takes effect at a
//! point inside its interval (or, for a lost response, at a point after its
//! invocation, or never), so the produced history is linearizable by
//! construction and [`SimHistory::truth`] is a valid linearization.
//! [`mutate`] then perturbs a history in ways that usually break
//! linearizability. Same seed, same history, on every platform.
//!
//! A configuration is never normalized into another experiment: empty
//! ranges, impossible probabilities and workloads whose clocks could reach
//! [`PENDING`] are refused ([`SimConfig::validate`]).

use std::collections::HashMap;
use std::fmt;

use crate::check::Linearization;
use crate::model::{Op, Operation, PENDING};

/// xoshiro256** seeded through SplitMix64. Deterministic and portable.
#[derive(Debug, Clone)]
pub struct Rng {
    s: [u64; 4],
}

impl Rng {
    /// A generator for `seed`.
    pub fn new(seed: u64) -> Self {
        let mut x = seed;
        let mut next = || {
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        Rng { s: [next(), next(), next(), next()] }
    }

    /// Next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        let result = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    /// Uniform in `[0, n)` (unbiased; `n > 0`).
    pub fn below(&mut self, n: u64) -> u64 {
        assert!(n > 0, "empty range");
        let zone = u64::MAX - (u64::MAX % n);
        loop {
            let x = self.next_u64();
            if x < zone {
                return x % n;
            }
        }
    }

    /// True with probability `num / den`.
    pub fn chance(&mut self, num: u32, den: u32) -> bool {
        den > 0 && self.below(den as u64) < num as u64
    }
}

/// Relative weights of operation kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mix {
    /// Reads.
    pub read: u32,
    /// Writes.
    pub write: u32,
    /// Compare-and-sets.
    pub cas: u32,
    /// Get-and-sets.
    pub swap: u32,
    /// Fetch-and-adds.
    pub fetch_add: u32,
}

impl Mix {
    /// Reads and writes only.
    pub fn read_write() -> Self {
        Mix { read: 1, write: 1, cas: 0, swap: 0, fetch_add: 0 }
    }

    /// Every kind.
    pub fn all() -> Self {
        Mix { read: 4, write: 3, cas: 2, swap: 1, fetch_add: 1 }
    }

    /// The weights in draw order, widened so that their sum cannot overflow.
    fn weights(&self) -> [u64; 5] {
        [self.read, self.write, self.cas, self.swap, self.fetch_add].map(u64::from)
    }
}

/// Largest number of client slots [`SimConfig::validate`] accepts.
pub const MAX_CLIENTS: usize = 1 << 20;
/// Largest number of operations [`SimConfig::validate`] accepts. Memory is
/// linear in it (a few hundred bytes per operation): this bound only refuses
/// sizes that cannot be meant, it does not promise they fit in memory.
pub const MAX_OPS: usize = 1 << 27;

/// Workload shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimConfig {
    /// Concurrent client slots, in `[1, MAX_CLIENTS]`.
    pub clients: usize,
    /// Number of registers, at least 1.
    pub keys: usize,
    /// Total operations, at most [`MAX_OPS`].
    pub ops: usize,
    /// Values are drawn from `[0, values)` (unless `unique_writes`; CAS
    /// expectations always may be), so at least 1.
    pub values: u64,
    /// Every installed value is fresh (exercises the polynomial path).
    pub unique_writes: bool,
    /// Operation mix; the weights may not all be zero.
    pub mix: Mix,
    /// Latency is uniform in `[1, max_latency]`, so at least 1.
    pub max_latency: u64,
    /// Pause between operations of one client, uniform in `[1, max_think]`
    /// (and first invocation in `[0, max_think]`), so at least 1.
    pub max_think: u64,
    /// Probability `(num, den)` that a response is lost (pending operation,
    /// which then takes effect with probability 1/2); `num <= den`, `den > 0`.
    pub lost_response: (u32, u32),
    /// Probability that a completed operation's result is not recorded;
    /// `num <= den`, `den > 0`.
    pub unrecorded: (u32, u32),
    /// Each client clock is offset by up to `2 * clock_skew`; check with
    /// `Config::clock_skew = clock_skew`.
    pub clock_skew: u64,
    /// Initial content of every register.
    pub initial: u64,
}

impl Default for SimConfig {
    fn default() -> Self {
        SimConfig {
            clients: 4,
            keys: 1,
            ops: 100,
            values: 5,
            unique_writes: false,
            mix: Mix::read_write(),
            max_latency: 10,
            max_think: 5,
            lost_response: (0, 1),
            unrecorded: (0, 1),
            clock_skew: 0,
            initial: 0,
        }
    }
}

/// Why a [`SimConfig`] was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimConfigError {
    /// The offending field (or fields).
    pub field: &'static str,
    /// What is wrong with it.
    pub message: String,
}

impl fmt::Display for SimConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid simulator configuration: `{}` {}", self.field, self.message)
    }
}

impl std::error::Error for SimConfigError {}

impl SimConfig {
    /// Checks that the configuration is the experiment it describes, without
    /// normalizing anything: every field lies in the range its documentation
    /// gives, and no clock of the run can reach [`PENDING`]. The clock bound
    /// is the worst case, computed before anything is drawn, so a refused
    /// configuration is refused for every seed.
    pub fn validate(&self) -> Result<(), SimConfigError> {
        let refuse = |field: &'static str, message: String| Err(SimConfigError { field, message });
        if self.clients == 0 || self.clients > MAX_CLIENTS {
            return refuse("clients", format!("must be in [1, {MAX_CLIENTS}], got {}", self.clients));
        }
        if self.keys == 0 {
            return refuse("keys", "must be at least 1".into());
        }
        if self.ops > MAX_OPS {
            return refuse("ops", format!("must be at most {MAX_OPS}, got {}", self.ops));
        }
        if self.values == 0 {
            return refuse("values", "must be at least 1 (values are drawn in [0, values))".into());
        }
        if self.mix.weights().iter().sum::<u64>() == 0 {
            return refuse("mix", "has every weight at zero: no kind of operation can be drawn".into());
        }
        if self.max_latency == 0 {
            return refuse("max_latency", "must be at least 1 (latency is drawn in [1, max_latency])".into());
        }
        if self.max_think == 0 {
            return refuse("max_think", "must be at least 1 (pauses are drawn in [1, max_think])".into());
        }
        for (field, (num, den)) in [("lost_response", self.lost_response), ("unrecorded", self.unrecorded)] {
            if den == 0 || num > den {
                return refuse(field, format!("({num}, {den}) is not a probability: need den > 0 and num <= den"));
            }
        }
        // Worst case of `try_simulate`: a slot first invokes by `max_think`;
        // each of its operations then moves its clock by at most
        // `max_latency + max_think`; a lost operation takes effect at most
        // `4 * max_latency` after its invocation; clocks are offset by at most
        // `2 * clock_skew`. Every intermediate sum is at most this bound.
        let (think, latency, skew) = (self.max_think as u128, self.max_latency as u128, self.clock_skew as u128);
        let per_slot = self.ops.div_ceil(self.clients) as u128;
        let horizon = think + per_slot * (latency + think) + 4 * latency + 2 * skew + 1;
        if horizon >= PENDING as u128 {
            return refuse(
                "max_latency, max_think, clock_skew, ops",
                format!("allow timestamps up to {horizon}, which reaches the pending marker {PENDING}"),
            );
        }
        if self.unique_writes && self.initial as u128 + 1_000_000 + self.ops as u128 > u64::MAX as u128 {
            return refuse("initial", "leaves no room for fresh values: initial + 1_000_000 + ops must fit in u64".into());
        }
        Ok(())
    }
}

/// A simulated history and the order in which operations really took effect.
#[derive(Debug, Clone)]
pub struct SimHistory {
    /// The recorded operations.
    pub ops: Vec<Operation>,
    /// Operations that took effect, in effect order.
    pub truth: Vec<usize>,
    /// Initial content of every register.
    pub initial: u64,
}

impl SimHistory {
    /// The true execution as a [`Linearization`]: effective operations in
    /// effect order, then the pending operations that never took effect.
    pub fn witness(&self) -> Linearization {
        let mut order = self.truth.clone();
        let mut seen = vec![false; self.ops.len()];
        for &i in &order {
            seen[i] = true;
        }
        order.extend((0..self.ops.len()).filter(|&i| !seen[i]));
        let initial_values = self.ops.iter().map(|o| (o.key.clone(), self.initial)).collect();
        Linearization { order, initial_values }
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Read,
    Write(u64),
    Cas(u64, u64),
    Swap(u64),
    FetchAdd(u64),
}

/// Runs the simulation for `seed`.
///
/// # Panics
///
/// If [`SimConfig::validate`] refuses `cfg`; [`try_simulate`] returns the
/// error instead.
pub fn simulate(seed: u64, cfg: &SimConfig) -> SimHistory {
    try_simulate(seed, cfg).unwrap_or_else(|e| panic!("{e}"))
}

/// Runs the simulation for `seed`, or says why `cfg` was refused. A valid
/// configuration gives exactly the history [`simulate`] gives.
pub fn try_simulate(seed: u64, cfg: &SimConfig) -> Result<SimHistory, SimConfigError> {
    cfg.validate()?;
    let mut rng = Rng::new(seed);
    let (clients, keys, values) = (cfg.clients, cfg.keys, cfg.values);
    let offsets: Vec<u64> = (0..clients).map(|_| rng.below(2 * cfg.clock_skew + 1)).collect();
    let mut clock: Vec<u64> = (0..clients).map(|_| rng.below(cfg.max_think + 1)).collect();
    let mut incarnation: Vec<usize> = (0..clients).collect();
    let mut next_incarnation = clients;
    let mut fresh = cfg.initial.wrapping_add(1_000_000);
    let weights = cfg.mix.weights();
    let total: u64 = weights.iter().sum();

    struct Desc {
        client: usize,
        slot: usize,
        key: usize,
        kind: Kind,
        start: u64,
        end: u64,
        point: u64,
        lost: bool,
        effective: bool,
    }
    let mut descs: Vec<Desc> = Vec::with_capacity(cfg.ops);
    let value = |rng: &mut Rng, fresh: &mut u64| {
        if cfg.unique_writes {
            *fresh += 1;
            *fresh
        } else {
            rng.below(values)
        }
    };
    for i in 0..cfg.ops {
        let slot = i % clients;
        let start = clock[slot];
        let lat = 1 + rng.below(cfg.max_latency);
        let end = start + lat;
        let lost = rng.chance(cfg.lost_response.0, cfg.lost_response.1);
        let effective = !lost || rng.chance(1, 2);
        // A lost operation may take effect long after the client gave up.
        let point = if lost { start + rng.below(4 * lat + 1) } else { start + rng.below(lat + 1) };
        let mut pick = rng.below(total);
        let mut kind_ix = 0;
        while pick >= weights[kind_ix] {
            pick -= weights[kind_ix];
            kind_ix += 1;
        }
        let kind = match kind_ix {
            0 => Kind::Read,
            1 => Kind::Write(value(&mut rng, &mut fresh)),
            2 => {
                let e = if cfg.unique_writes && fresh > cfg.initial + 1_000_000 && rng.chance(1, 2) {
                    fresh - rng.below(3)
                } else {
                    rng.below(values)
                };
                Kind::Cas(e, value(&mut rng, &mut fresh))
            }
            3 => Kind::Swap(value(&mut rng, &mut fresh)),
            _ => Kind::FetchAdd(1 + rng.below(3)),
        };
        descs.push(Desc {
            client: incarnation[slot],
            slot,
            key: rng.below(keys as u64) as usize,
            kind,
            start,
            end,
            point,
            lost,
            effective,
        });
        if lost {
            incarnation[slot] = next_incarnation;
            next_incarnation += 1;
        }
        clock[slot] = end + 1 + rng.below(cfg.max_think);
    }

    // Apply effective operations in effect order.
    let mut effect: Vec<usize> = (0..descs.len()).filter(|&i| descs[i].effective).collect();
    effect.sort_by_key(|&i| (descs[i].point, i));
    let mut state: HashMap<usize, u64> = HashMap::new();
    let mut results: Vec<Op> = descs
        .iter()
        .map(|d| match d.kind {
            Kind::Read => Op::Read { observed: None },
            Kind::Write(v) => Op::Write { value: v },
            Kind::Cas(e, n) => Op::Cas { expected: e, new: n, outcome: None },
            Kind::Swap(n) => Op::Swap { new: n, observed: None },
            Kind::FetchAdd(d) => Op::FetchAdd { delta: d, observed: None },
        })
        .collect();
    for &i in &effect {
        let d = &descs[i];
        let cur = state.entry(d.key).or_insert(cfg.initial);
        results[i] = match d.kind {
            Kind::Read => Op::Read { observed: Some(*cur) },
            Kind::Write(v) => {
                *cur = v;
                Op::Write { value: v }
            }
            Kind::Cas(e, n) => {
                let ok = *cur == e;
                if ok {
                    *cur = n;
                }
                Op::Cas { expected: e, new: n, outcome: Some(ok) }
            }
            Kind::Swap(n) => {
                let old = *cur;
                *cur = n;
                Op::Swap { new: n, observed: Some(old) }
            }
            Kind::FetchAdd(dl) => {
                let old = *cur;
                *cur = old.wrapping_add(dl);
                Op::FetchAdd { delta: dl, observed: Some(old) }
            }
        };
    }

    let ops: Vec<Operation> = descs
        .iter()
        .zip(results)
        .map(|(d, mut op)| {
            if d.lost || rng.chance(cfg.unrecorded.0, cfg.unrecorded.1) {
                forget_observation(&mut op);
            }
            let off = offsets[d.slot];
            Operation {
                client_id: d.client,
                key: format!("k{}", d.key),
                op,
                start: d.start + off,
                end: if d.lost { PENDING } else { d.end + off },
            }
        })
        .collect();
    Ok(SimHistory { ops, truth: effect, initial: cfg.initial })
}

fn forget_observation(op: &mut Op) {
    match op {
        Op::Read { observed } | Op::Swap { observed, .. } | Op::FetchAdd { observed, .. } => *observed = None,
        Op::Cas { outcome, .. } => *outcome = None,
        Op::Write { .. } => {}
    }
}

/// A copy of `ops` with one random perturbation: a changed observation, a
/// flipped CAS outcome, a changed written value, or a moved interval. The
/// result is usually, not always, non-linearizable.
pub fn mutate(ops: &[Operation], rng: &mut Rng) -> Vec<Operation> {
    let mut out = ops.to_vec();
    if out.is_empty() {
        return out;
    }
    let mut seen: Vec<u64> = ops
        .iter()
        .flat_map(|o| match o.op {
            Op::Read { observed } => observed.into_iter().collect::<Vec<_>>(),
            Op::Write { value } => vec![value],
            Op::Cas { expected, new, .. } => vec![expected, new],
            Op::Swap { new, observed } => std::iter::once(new).chain(observed).collect(),
            Op::FetchAdd { observed, .. } => observed.into_iter().collect(),
        })
        .collect();
    seen.sort_unstable();
    seen.dedup();
    let other = |rng: &mut Rng, v: u64| -> u64 {
        let pool: Vec<u64> = seen.iter().copied().filter(|&x| x != v).collect();
        if pool.is_empty() || rng.chance(1, 4) {
            v.wrapping_add(1 + rng.below(3))
        } else {
            pool[rng.below(pool.len() as u64) as usize]
        }
    };
    for _ in 0..8 {
        let i = rng.below(out.len() as u64) as usize;
        let o = &mut out[i];
        let changed = match &mut o.op {
            Op::Read { observed: Some(v) }
            | Op::Swap { observed: Some(v), .. }
            | Op::FetchAdd { observed: Some(v), .. } => {
                *v = other(rng, *v);
                true
            }
            Op::Cas { outcome: Some(b), .. } => {
                *b = !*b;
                true
            }
            Op::Write { value } if rng.chance(1, 2) => {
                *value = other(rng, *value);
                true
            }
            _ if o.end != PENDING && o.end > o.start => {
                // Shrink the interval to its end: the operation now looks
                // like it happened later and faster.
                o.start = o.end - rng.below(1 + (o.end - o.start) / 2);
                true
            }
            _ => false,
        };
        if changed {
            return out;
        }
    }
    out
}
