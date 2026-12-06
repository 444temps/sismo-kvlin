//! Refutation campaign on the full mix (AUDIT.md, sections 9.3 and 9.4).
//!
//! `cargo run --release --example refute [family] [seeds] [ops]`
//!
//! Every family starts from the full-mix workload of section 9.3 (16
//! clients, read/write/CAS/swap/fetch-add, one response in four lost) and
//! plants a violation that is impossible **by construction**, whatever the
//! rest of the history does, so the expected verdict is known:
//!
//! * `tail`: after the last response, `write(F)` then two concurrent
//!   successful `cas(F -> F+1)`, `cas(F -> F+2)` (`F` fresh, unreachable by
//!   the small increments of the workload);
//! * `mid`: the same pattern in the middle of the history, concurrent with
//!   every client;
//! * `stale`: in the middle, `write(F)`, then `write(G)`, then a read of `F`
//!   (`F`, `G` fresh, each operation responding before the next starts);
//! * `lin`: the `tail` pattern with the second CAS failing: linearizable.
//!
//! The family `mutate` applies one random mutation (`sim::mutate`) to an
//! operation of the last fifth of the history: the truth is unknown, the
//! campaign only counts decided seeds (every refutation is a proof).
use kvlin::sim::{mutate, simulate, Mix, Rng, SimConfig};
use kvlin::*;
use std::time::{Duration, Instant};

const F: u64 = 1 << 40;
const G: u64 = (1 << 40) + 1000;

fn workload(seed: u64, ops: usize) -> Vec<Operation> {
    let sc = SimConfig {
        clients: 16,
        ops,
        values: 4,
        mix: Mix::all(),
        lost_response: (1, 4),
        max_latency: 50,
        ..Default::default()
    };
    simulate(seed, &sc).ops
}

/// A wide, contended workload: 64 clients, long latencies, lost responses.
fn workload_wide(seed: u64, ops: usize) -> Vec<Operation> {
    let sc = SimConfig {
        clients: 64,
        ops,
        values: 4,
        mix: Mix::all(),
        lost_response: (1, 4),
        max_latency: 100,
        max_think: 2,
        ..Default::default()
    };
    simulate(seed, &sc).ops
}

fn last_time(ops: &[Operation]) -> u64 {
    ops.iter().map(|o| if o.is_pending() { o.start } else { o.end }).max().unwrap_or(0)
}

/// The history of `family` for `seed`, and whether it is linearizable (when
/// known by construction).
pub fn build(family: &str, seed: u64, n: usize) -> (Vec<Operation>, Option<bool>) {
    let mut ops = workload(seed, n);
    let key = "k0";
    match family {
        "tail" | "lin" => {
            let t = last_time(&ops);
            ops.push(Operation::write(900, key, F, t + 10, t + 11));
            ops.push(Operation::cas(901, key, F, F + 1, true, t + 20, t + 30));
            let second_wins = family == "tail";
            ops.push(Operation::cas(902, key, F, F + 2, second_wins, t + 20, t + 30));
            (ops, Some(!second_wins))
        }
        "mid" => {
            let t = last_time(&ops) / 2;
            ops.push(Operation::write(900, key, F, t, t + 1));
            ops.push(Operation::cas(901, key, F, F + 1, true, t + 2, t + 9));
            ops.push(Operation::cas(902, key, F, F + 2, true, t + 3, t + 8));
            (ops, Some(false))
        }
        "stale" => {
            let t = last_time(&ops) / 2;
            ops.push(Operation::write(900, key, F, t, t + 1));
            ops.push(Operation::write(901, key, G, t + 2, t + 3));
            ops.push(Operation::read(902, key, F, t + 4, t + 5));
            (ops, Some(false))
        }
        "wide" | "wide2" => {
            // The `mid` pattern spread over many concurrent operations: the
            // write of F responds, then a stretch of the workload, then the
            // two concurrent successful CAS. Only a window holding all three
            // refutes, and its relaxation is expensive (AUDIT.md 4.19).
            let mut ops = workload_wide(seed, n);
            let t = last_time(&ops) / 2;
            let d = if family == "wide" { 30 } else { 60 };
            ops.push(Operation::write(900, key, F, t, t + 1));
            ops.push(Operation::cas(901, key, F, F + 1, true, t + d, t + d + 10));
            ops.push(Operation::cas(902, key, F, F + 2, true, t + d + 1, t + d + 9));
            (ops, Some(false))
        }
        "mutate" => {
            let mut rng = Rng::new(seed ^ 0x5eed);
            let cut = ops.len() * 4 / 5;
            let tail: Vec<Operation> = ops[cut..].to_vec();
            let m = mutate(&tail, &mut rng);
            ops.truncate(cut);
            ops.extend(m);
            (ops, None)
        }
        other => panic!("unknown family {other}"),
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let family = a.get(1).map_or("tail", String::as_str).to_string();
    let seeds: u64 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(60);
    let n: usize = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(5000);
    let minimize = a.get(4).is_some_and(|s| s == "minimize");
    // `timeout=N`: wall-clock budget in seconds (default 5).
    let timeout: Option<u64> = a.iter().find_map(|s| s.strip_prefix("timeout=")?.parse().ok());
    let mut times: Vec<Duration> = Vec::new();
    let (mut lin, mut invalid, mut inconclusive, mut wrong) = (0, 0, 0, 0);
    let mut cores: Vec<usize> = Vec::new();
    for seed in 0..seeds {
        let (ops, truth) = build(&family, seed, n);
        let mut cfg = Config::default().with_initial_value(0);
        if !minimize {
            cfg = cfg.with_minimize(Minimize::Off);
        }
        if let Some(t) = timeout {
            cfg = cfg.with_timeout(Duration::from_secs(t));
        }
        let t = Instant::now();
        let r = check_report(&ops, &cfg);
        let el = t.elapsed();
        times.push(el);
        let k = &r.keys[0];
        let got = match &r.verdict {
            Linearizability::Linearizable => {
                lin += 1;
                Some(true)
            }
            Linearizability::Invalid(cx) => {
                invalid += 1;
                cores.push(cx.ops.len());
                Some(false)
            }
            Linearizability::Inconclusive(_) => {
                inconclusive += 1;
                None
            }
        };
        if let (Some(g), Some(t)) = (got, truth) {
            if g != t {
                wrong += 1;
            }
        }
        println!(
            "{family} seed {seed:2}: {:56} {:>9.1?} nodes {:>10} states {:>9} mem {:>5}MB",
            format!("{}", r.verdict).chars().take(56).collect::<String>(),
            el,
            k.stats.search.nodes,
            k.stats.search.states,
            k.stats.search.memo_bytes >> 20
        );
    }
    times.sort();
    cores.sort();
    let median = times.get(times.len() / 2).copied().unwrap_or_default();
    let worst = times.last().copied().unwrap_or_default();
    println!(
        "SUMMARY {family} n={n}: linearizable {lin} invalid {invalid} inconclusive {inconclusive} wrong {wrong} \
         median {median:.1?} worst {worst:.1?} cores {:?}..{:?}",
        cores.first(),
        cores.last()
    );
}
