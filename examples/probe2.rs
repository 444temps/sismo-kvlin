use kvlin::sim::{mutate, simulate, Mix, Rng, SimConfig};
use kvlin::*;
use std::time::{Duration, Instant};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let ops_n: usize = a[1].parse().unwrap();
    let lost_num: u32 = a[2].parse().unwrap();
    let lost_den: u32 = a[3].parse().unwrap();
    let seeds: u64 = a[4].parse().unwrap();
    let refute: bool = a.get(5).is_some_and(|s| s == "refute");
    let sc = SimConfig { clients: 16, ops: ops_n, values: 4, mix: Mix::all(), lost_response: (lost_num, lost_den), max_latency: 50, ..Default::default() };
    let (mut inc, mut lin, mut inv) = (0, 0, 0);
    let mut worst = Duration::ZERO;
    for seed in 0..seeds {
        let sim = simulate(seed, &sc);
        let mut rng = Rng::new(seed);
        let mut ops = sim.ops.clone();
        if refute {
            // mutate until a cheap check refutes, up to 50 tries; otherwise skip
            let mut found = false;
            for _ in 0..50 {
                let m = mutate(&sim.ops, &mut rng);
                let c = Config::default().with_initial_value(0).with_minimize(Minimize::Off).with_max_nodes(2_000_000).without_timeout();
                if matches!(check_linearizability_with(&m, &c), Linearizability::Invalid(_)) { ops = m; found = true; break; }
            }
            if !found { continue; }
        } else {
            for _ in 0..(1 + seed % 3) { ops = mutate(&ops, &mut rng); }
        }
        let cfg = Config::default().with_initial_value(0).with_minimize(Minimize::Off);
        let t = Instant::now();
        let r = check_report(&ops, &cfg);
        let el = t.elapsed();
        worst = worst.max(el);
        let k = &r.keys[0];
        match r.verdict { Linearizability::Linearizable => lin += 1, Linearizability::Invalid(_) => inv += 1, _ => { inc += 1; } }
        if el > Duration::from_millis(200) || r.verdict.is_inconclusive() {
            eprintln!("seed {seed}: {} {:?} nodes {} states {}", format!("{}", r.verdict).chars().take(40).collect::<String>(), el, k.stats.search.nodes, k.stats.search.states);
        }
    }
    println!("ops {ops_n} lost {lost_num}/{lost_den}: lin {lin} invalid {inv} inconclusive {inc} worst {worst:?}");
}
