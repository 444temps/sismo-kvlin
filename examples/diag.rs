use kvlin::sim::{mutate, simulate, Mix, Rng, SimConfig};
use kvlin::*;
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let seed: u64 = args[1].parse().unwrap();
    let mem: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1 << 30);
    let ops_n: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(5000);
    let sc = SimConfig { clients: 16, ops: ops_n, values: 4, mix: Mix::all(), lost_response: (1, 4), max_latency: 50, ..Default::default() };
    let sim = simulate(seed, &sc);
    let mut rng = Rng::new(seed);
    let mut ops = sim.ops.clone();
    for _ in 0..(1 + seed % 3) { ops = mutate(&ops, &mut rng); }
    let pend = ops.iter().filter(|o| o.is_pending()).count();
    let mut kinds = std::collections::BTreeMap::new();
    for o in &ops { *kinds.entry(format!("{:?}{}", o.op_type(), if o.is_pending() {"P"} else {""})).or_insert(0) += 1; }
    println!("ops {} pending {} kinds {:?}", ops.len(), pend, kinds);
    let cfg = Config::default().with_timeout(Duration::from_secs(120)).with_initial_value(0).with_minimize(Minimize::Off).with_max_memory(mem);
    let t = Instant::now();
    let r = check_report(&ops, &cfg);
    let k = &r.keys[0];
    println!("{} {:?} {:?}", r.verdict, t.elapsed(), k.stats);
}
