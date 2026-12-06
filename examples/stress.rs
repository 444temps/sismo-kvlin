//! Stress probe: harder workloads, with per-key search statistics.
use kvlin::sim::{mutate, simulate, Mix, Rng, SimConfig};
use kvlin::*;
use std::time::{Duration, Instant};

fn main() {
    let cfgs: Vec<(&str, SimConfig)> = vec![
        (
            "32cl v2 lat100 lost1/3 3k",
            SimConfig {
                clients: 32,
                ops: 3000,
                values: 2,
                max_latency: 100,
                max_think: 2,
                lost_response: (1, 3),
                ..Default::default()
            },
        ),
        (
            "64cl v3 lat300 5k",
            SimConfig { clients: 64, ops: 5000, values: 3, max_latency: 300, max_think: 1, ..Default::default() },
        ),
        (
            "16cl all lost1/4 10k",
            SimConfig {
                clients: 16,
                ops: 10000,
                values: 4,
                mix: Mix::all(),
                lost_response: (1, 4),
                max_latency: 50,
                ..Default::default()
            },
        ),
        (
            "8cl rw lost1/2 4k",
            SimConfig { clients: 8, ops: 4000, values: 5, lost_response: (1, 2), ..Default::default() },
        ),
        (
            "128cl v5 lat50 20k",
            SimConfig { clients: 128, ops: 20000, values: 5, max_latency: 50, max_think: 1, ..Default::default() },
        ),
        (
            "32cl fetchadd only 2k",
            SimConfig {
                clients: 32,
                ops: 2000,
                mix: Mix { read: 1, write: 0, cas: 0, swap: 0, fetch_add: 3 },
                unrecorded: (1, 2),
                max_latency: 40,
                ..Default::default()
            },
        ),
        (
            "32cl cas heavy 5k",
            SimConfig {
                clients: 32,
                ops: 5000,
                values: 3,
                mix: Mix { read: 2, write: 1, cas: 4, swap: 0, fetch_add: 0 },
                unrecorded: (1, 3),
                max_latency: 40,
                ..Default::default()
            },
        ),
    ];
    for (name, sc) in cfgs {
        for seed in 0..3u64 {
            let sim = simulate(seed, &sc);
            let mut rng = Rng::new(seed);
            for (label, ops) in [("orig", sim.ops.clone()), ("mut", mutate(&sim.ops, &mut rng))] {
                let cfg = Config::default().with_timeout(Duration::from_secs(10)).with_initial_value(0);
                let t = Instant::now();
                let r = check_report(&ops, &cfg);
                let k = &r.keys[0];
                println!(
                    "{name:28} seed {seed} {label:4}: {:40} {:>9.1?}  engine {:?} nodes {} states {} window {} long {}",
                    format!("{}", r.verdict).chars().take(40).collect::<String>(),
                    t.elapsed(),
                    k.stats.engine,
                    k.stats.search.nodes,
                    k.stats.search.states,
                    k.stats.search.window,
                    k.stats.search.long_ops
                );
            }
        }
    }
}
