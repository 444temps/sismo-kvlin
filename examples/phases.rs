//! Cost of each phase of a verification, measured separately: reading the
//! file, the syntax (document), the history (events to operations), the
//! decision, then the minimization of a counterexample. Diagnostic tool, not a
//! benchmark: run it on an idle machine and repeat.
//!
//! `cargo run --release --example phases -- FILE [REPEATS] [--initial N]`

use std::time::{Duration, Instant};

use kvlin::{check_report, parse_document, parse_history, Config, Minimize, ParseOptions};

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let path = args.first().expect("usage: phases FILE [REPEATS] [--initial N]");
    let repeats: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(5);
    let read_only = args.iter().any(|a| a == "--read-only");
    let initial: Option<u64> = args.iter().position(|a| a == "--initial").and_then(|i| args.get(i + 1)?.parse().ok());
    let (mut read, mut doc, mut hist, mut decide, mut minimize) = (vec![], vec![], vec![], vec![], vec![]);
    let mut summary = String::new();
    for _ in 0..repeats {
        let t = Instant::now();
        let text = std::fs::read_to_string(path).expect("readable UTF-8 file");
        read.push(t.elapsed());
        let t = Instant::now();
        let docs = parse_document(&text, 128).expect("syntax");
        doc.push(t.elapsed());
        drop(docs);
        let t = Instant::now();
        let h = parse_history(&text, &ParseOptions::lenient()).expect("history");
        hist.push(t.elapsed());
        if read_only {
            summary = format!("{} bytes, {} events, {} operations", text.len(), h.events, h.ops.len());
            continue;
        }
        let mut cfg = Config::default().without_timeout().with_minimize(Minimize::Off);
        if let Some(v) = initial {
            cfg = cfg.with_initial_value(h.value_id(v));
        }
        let t = Instant::now();
        let r = check_report(&h.ops, &cfg);
        decide.push(t.elapsed());
        if !r.verdict.is_linearizable() && !r.verdict.is_inconclusive() {
            let cfg = Config { minimize: Config::default().minimize, ..cfg };
            let t = Instant::now();
            let full = check_report(&h.ops, &cfg);
            minimize.push(t.elapsed().saturating_sub(*decide.last().unwrap()));
            drop(full);
        }
        summary =
            format!("{} bytes, {} events, {} operations, verdict: {}", text.len(), h.events, h.ops.len(), r.verdict);
    }
    let per_op = |d: Duration, n: usize| d.as_nanos() as f64 / n.max(1) as f64;
    let n_ops: usize = summary.split(", ").nth(2).and_then(|s| s.split(' ').next()?.parse().ok()).unwrap_or(1);
    println!("{summary}");
    println!("medians over {repeats} runs:");
    for (name, v) in [
        ("read file", read),
        ("syntax (document)", doc),
        ("history (syntax + events)", hist),
        ("decision", decide),
        ("minimization", minimize),
    ] {
        if v.is_empty() {
            continue;
        }
        let m = median(v);
        println!("  {name:<26} {m:>12.3?}  {:>9.0} ns/operation", per_op(m, n_ops));
    }
}
