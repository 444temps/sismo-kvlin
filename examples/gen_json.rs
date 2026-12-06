//! Writes a simulated history as JSON records, in the layout of the
//! integration guide: `cargo run --release --example gen_json -- OPS FILE
//! [--pending] [--keys K]`. For measuring the reader (`examples/phases.rs`
//! of kvlin 1.2.0), not a test.

use std::fmt::Write as _;

use kvlin::sim::{simulate, Mix, SimConfig};
use kvlin::{Op, PENDING};

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let ops: usize = a.first().and_then(|s| s.parse().ok()).expect("usage: gen_json OPS FILE [--pending] [--keys K]");
    let path = a.get(1).expect("usage: gen_json OPS FILE [--pending] [--keys K]");
    let pending = a.iter().any(|s| s == "--pending");
    let keys: usize = a.iter().position(|s| s == "--keys").and_then(|i| a.get(i + 1)?.parse().ok()).unwrap_or(1);
    let sc = SimConfig {
        clients: 16,
        ops,
        values: 4,
        keys,
        mix: Mix::all(),
        lost_response: if pending { (1, 4) } else { (0, 1) },
        max_latency: 50,
        ..Default::default()
    };
    let h = simulate(0x5eed, &sc).ops;
    let mut out = String::with_capacity(h.len() * 120);
    out.push_str("[\n");
    for (i, o) in h.iter().enumerate() {
        let (f, value, extra) = match o.op {
            Op::Read { observed } => ("read", observed.map_or("null".to_string(), |v| v.to_string()), String::new()),
            Op::Write { value } => ("write", value.to_string(), String::new()),
            Op::Cas { expected, new, outcome } => (
                "cas",
                format!("[{expected}, {new}]"),
                match outcome {
                    Some(b) => format!(", \"success\": {b}"),
                    None => String::new(),
                },
            ),
            Op::Swap { new, observed } => (
                "swap",
                new.to_string(),
                observed.map_or(String::new(), |v| format!(", \"result\": {v}")),
            ),
            Op::FetchAdd { delta, observed } => (
                "fetch-add",
                delta.to_string(),
                observed.map_or(String::new(), |v| format!(", \"result\": {v}")),
            ),
        };
        let end = if o.end == PENDING { String::new() } else { format!(", \"end\": {}", o.end) };
        let _ = writeln!(
            out,
            "  {{\"id\": \"req-{i}\", \"process\": \"client-{}\", \"f\": \"{f}\", \"key\": \"{}\", \"value\": {value}{extra}, \"start\": {}{end}}}{}",
            o.client_id,
            o.key,
            o.start,
            if i + 1 < h.len() { "," } else { "" }
        );
    }
    out.push_str("]\n");
    std::fs::write(path, out).expect("write");
    eprintln!("{} operations written to {path}", h.len());
}
