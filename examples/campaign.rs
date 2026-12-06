//! The refutation and minimization campaign of AUDIT.md, section 9.3.
//!
//! `cargo run --release --example campaign [load] [seeds]`
//!
//! For every load, `seeds` simulated histories (seed 0, 1, ...) receive 1 to
//! 3 random mutations (`sim::mutate`) and are checked with the default
//! configuration (5 s, 1 GB, subset-minimal cores up to 12 operations) and
//! a known initial value. Times include minimization. One line per load:
//! decided seeds, verdicts, median and worst time, largest state table,
//! core sizes and certificates.
use std::time::{Duration, Instant};

use kvlin::sim::{mutate, simulate, Mix, Rng, SimConfig};
use kvlin::*;

fn loads() -> Vec<(&'static str, SimConfig)> {
    let d = SimConfig::default;
    vec![
        ("register 8 clients, 2k", SimConfig { clients: 8, ops: 2000, ..d() }),
        (
            "64 clients, latency 300, 3k",
            SimConfig { clients: 64, ops: 3000, values: 3, max_latency: 300, max_think: 1, ..d() },
        ),
        (
            "lost responses 1/3, 3k",
            SimConfig {
                clients: 32,
                ops: 3000,
                values: 2,
                max_latency: 100,
                max_think: 2,
                lost_response: (1, 3),
                ..d()
            },
        ),
        ("unique values, 5k", SimConfig { clients: 32, ops: 5000, unique_writes: true, max_latency: 40, ..d() }),
        (
            "fetch-add counter, 2k",
            SimConfig {
                clients: 32,
                ops: 2000,
                mix: Mix { read: 1, write: 0, cas: 0, swap: 0, fetch_add: 3 },
                unrecorded: (1, 2),
                max_latency: 40,
                ..d()
            },
        ),
        (
            "CAS-heavy, 3k",
            SimConfig {
                clients: 32,
                ops: 3000,
                values: 3,
                mix: Mix { read: 2, write: 1, cas: 4, swap: 0, fetch_add: 0 },
                unrecorded: (1, 3),
                max_latency: 40,
                ..d()
            },
        ),
        (
            "full mix + 1/4 lost, 5k",
            SimConfig {
                clients: 16,
                ops: 5000,
                values: 4,
                mix: Mix::all(),
                lost_response: (1, 4),
                max_latency: 50,
                ..d()
            },
        ),
    ]
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let which = a.get(1).map_or("all", String::as_str).to_string();
    let seeds: u64 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(60);
    let verbose = a.get(3).is_some_and(|s| s == "-v");
    for (name, sc) in loads() {
        if which != "all" && !name.starts_with(which.as_str()) {
            continue;
        }
        let (mut lin, mut invalid, mut inconclusive) = (0, 0, 0);
        let mut times: Vec<Duration> = Vec::new();
        let mut cores: Vec<usize> = Vec::new();
        let mut certificates = std::collections::BTreeMap::new();
        let mut memo = 0u64;
        for seed in 0..seeds {
            let mut ops = simulate(seed, &sc).ops;
            let mut rng = Rng::new(seed);
            for _ in 0..(1 + seed % 3) {
                ops = mutate(&ops, &mut rng);
            }
            let cfg = Config::default().with_initial_value(0);
            let t = Instant::now();
            let r = check_report(&ops, &cfg);
            let el = t.elapsed();
            times.push(el);
            memo = memo.max(r.keys.iter().map(|k| k.stats.search.memo_bytes).max().unwrap_or(0));
            match &r.verdict {
                Linearizability::Linearizable => lin += 1,
                Linearizability::Invalid(cx) => {
                    invalid += 1;
                    cores.push(cx.ops.len());
                    *certificates.entry(format!("{:?}", cx.minimality)).or_insert(0) += 1;
                }
                Linearizability::Inconclusive(_) => inconclusive += 1,
            }
            if verbose {
                println!(
                    "  seed {seed:2}: {:60} {el:>9.1?}",
                    format!("{}", r.verdict).chars().take(60).collect::<String>()
                );
            }
        }
        times.sort();
        cores.sort();
        let ms = |d: Duration| d.as_secs_f64() * 1e3;
        println!(
            "| {name} | {}/{seeds} | {invalid} | {lin} | {inconclusive} | {:.1} ms | {:.1} ms | {} MB | {} | {:?} |",
            lin + invalid,
            ms(times[times.len() / 2]),
            ms(*times.last().unwrap()),
            memo >> 20,
            match (cores.first(), cores.last()) {
                (Some(a), Some(b)) => format!("{a} to {b}"),
                _ => "-".to_string(),
            },
            certificates
        );
    }
}
