//! Replays one history with the search instrumented (feature `trace`) and
//! prints the events as JSON lines, then a summary line.
//!
//!     cargo run --release --features trace --example trace_case -- FILE TIMEOUT_MS [MIN_PLANTED_CLIENT]
//!
//! The watched operations are those whose client is at least
//! `MIN_PLANTED_CLIENT` (default 10 000 000, the planted operations of the
//! benchmark corpus) and below 1 000 000 000 (the clients that the Knossos
//! conversion gives to pending operations). Initial value 0, one thread, no
//! minimization: the configuration of the benchmark adapter, minus threads.

use std::time::{Duration, Instant};

use kvlin::{check_report, parse_history, Config, Minimize, ParseOptions};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let file = args.get(1).expect("usage: trace_case FILE TIMEOUT_MS [MIN_PLANTED_CLIENT]");
    let timeout_ms: u64 = args.get(2).map_or(60_000, |t| t.parse().expect("TIMEOUT_MS"));
    let min_client: usize = args.get(3).map_or(10_000_000, |t| t.parse().expect("MIN_PLANTED_CLIENT"));
    let text = std::fs::read_to_string(file).expect("read");
    let parsed = parse_history(&text, &ParseOptions::default()).expect("parse");
    let watched: Vec<usize> = parsed
        .ops
        .iter()
        .enumerate()
        .filter(|(_, o)| o.client_id >= min_client && o.client_id < 1_000_000_000)
        .map(|(i, _)| i)
        .collect();
    for &g in &watched {
        let o = &parsed.ops[g];
        println!(
            r#"{{"ev":"planted","gidx":{g},"client":{},"key":"{}","op":"{:?}","start":{},"end":{}}}"#,
            o.client_id, o.key, o.op, o.start, o.end
        );
    }
    kvlin::trace::watch(&watched);
    let mut cfg = Config::default()
        .with_initial_value(parsed.value_id(0))
        .with_timeout(Duration::from_millis(timeout_ms))
        .with_threads(1)
        .with_max_memory(6 << 30);
    cfg.minimize = Minimize::Off;
    let t0 = Instant::now();
    let report = check_report(&parsed.ops, &cfg);
    let ms = t0.elapsed().as_secs_f64() * 1e3;
    for e in kvlin::trace::take() {
        println!("{e}");
    }
    let verdict = match &report.verdict {
        kvlin::Linearizability::Linearizable => "linearizable".to_string(),
        kvlin::Linearizability::Invalid(c) => format!("invalid({} ops)", c.ops.len()),
        kvlin::Linearizability::Inconclusive(i) => format!("inconclusive({:?})", i.reason),
    };
    println!(r#"{{"ev":"summary","file":"{}","verdict":"{verdict}","ms":{ms:.1},"ops":{}}}"#, file.replace('\\', "/"), parsed.ops.len());
}
