use kvlin::sim::{mutate, simulate, Mix, Rng, SimConfig};
use kvlin::*;
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let which = args.get(1).map(|s| s.as_str()).unwrap_or("all");
    let seeds: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(60);
    let loads: Vec<(&str, SimConfig)> = vec![
        ("all-lost", SimConfig { clients: 16, ops: 5000, values: 4, mix: Mix::all(), lost_response: (1, 4), max_latency: 50, ..Default::default() }),
        ("fetchadd", SimConfig { clients: 32, ops: 2000, mix: Mix { read: 1, write: 0, cas: 0, swap: 0, fetch_add: 3 }, unrecorded: (1, 2), max_latency: 40, ..Default::default() }),
        ("cas", SimConfig { clients: 32, ops: 3000, values: 3, mix: Mix { read: 2, write: 1, cas: 4, swap: 0, fetch_add: 0 }, unrecorded: (1, 3), max_latency: 40, ..Default::default() }),
    ];
    for (name, sc) in loads {
        if which != "all" && which != name { continue; }
        for seed in 0..seeds {
            let sim = simulate(seed, &sc);
            let mut rng = Rng::new(seed);
            let mut ops = sim.ops.clone();
            for _ in 0..(1 + seed % 3) { ops = mutate(&ops, &mut rng); }
            let cfg = Config::default().with_timeout(Duration::from_secs(20)).with_initial_value(0).with_minimize(Minimize::Off);
            let t = Instant::now();
            let r = check_report(&ops, &cfg);
            let k = &r.keys[0];
            let el = t.elapsed();
            println!("{name} seed {seed:2}: {:50} {:>9.1?} nodes {:>10} states {:>10} mem {:>6}MB",
                format!("{}", r.verdict).chars().take(50).collect::<String>(), el,
                k.stats.search.nodes, k.stats.search.states, k.stats.search.memo_bytes >> 20);
        }
    }
}
