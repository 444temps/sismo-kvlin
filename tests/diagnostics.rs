//! Diagnostics of a violation the exact search cannot reach (AUDIT.md,
//! section 4.18): a stale read planted far from the write it contradicts,
//! after a contended stretch. The source prune stops the search about
//! `LOOKAHEAD` operations before the read; the local refutation must find it
//! anyway, and the report must name it with the log's own identifiers and
//! values.
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::Duration;

use kvlin::sim::{simulate, Mix, SimConfig};
use kvlin::*;

/// Fresh values, never produced by the simulator.
const F: u64 = 1 << 40;
const G: u64 = (1 << 40) + 7;

/// The F8 family of the benchmark corpus: F, then G, then back to the
/// initial 0, before everything else; a read of F after everything.
/// Returns the history and the index of the planted read.
fn far_stale(seed: u64) -> (Vec<Operation>, usize) {
    let c = SimConfig {
        clients: 16,
        ops: 1000,
        values: 4,
        mix: Mix { read: 4, write: 3, cas: 2, swap: 0, fetch_add: 0 },
        lost_response: (1, 4),
        max_latency: 50,
        ..SimConfig::default()
    };
    let mut ops = simulate(seed, &c).ops;
    for o in &mut ops {
        o.start += 10;
        if o.end != PENDING {
            o.end += 10;
        }
    }
    let horizon = ops.iter().map(|o| if o.end == PENDING { o.start } else { o.end }).max().unwrap();
    let t = horizon + 4 * c.max_latency + 10;
    ops.push(Operation::write(10_000_000, "k0", F, 0, 1));
    ops.push(Operation::write(10_000_001, "k0", G, 2, 3));
    ops.push(Operation::write(10_000_002, "k0", 0, 4, 5));
    ops.push(Operation::read(10_000_003, "k0", F, t, t + 1));
    let read = ops.len() - 1;
    (ops, read)
}

fn cfg() -> Config {
    Config::default().with_initial_value(0).with_timeout(Duration::from_secs(60))
}

#[test]
fn a_far_stale_read_is_refuted_with_a_small_local_core() {
    for seed in [1, 2] {
        let (ops, read) = far_stale(seed);
        let Linearizability::Invalid(cx) = check_linearizability_with(&ops, &cfg()) else {
            panic!("seed {seed}: not refuted")
        };
        let local = cx.local.as_ref().unwrap_or_else(|| panic!("seed {seed}: no local core"));
        // The read and the overwrite that separates it from every write of F.
        assert_eq!(local.ops.len(), 2, "seed {seed}: {local:?}");
        assert!(local.ops.contains(&read), "seed {seed}: {local:?}");
        assert_eq!(local.minimality, LocalMinimality::OneMinimal);
        assert_eq!(local.initial, None, "the window does not start the history");
        let sep = &ops[*local.ops.iter().find(|&&i| i != read).unwrap()];
        assert!(sep.end < ops[read].start && matches!(sep.op, Op::Write { value } | Op::Cas { new: value, .. } if value != F));
        // The source-closed conflict is the same pair: the overwrite rules out
        // the write of F.
        assert_eq!(cx.ops, local.ops, "seed {seed}");
        assert_eq!(cx.minimality, Minimality::SubsetMinimal);
    }
}

/// The history as JSON records, with the log's ids, and F written as a
/// string: every value is then interned, and `--initial 0` must still mean 0.
fn as_json(ops: &[Operation]) -> String {
    let value = |v: u64| if v == F { "\"F-stale\"".to_string() } else { v.to_string() };
    let mut s = String::from("[\n");
    for (i, o) in ops.iter().enumerate() {
        let pending = o.end == PENDING;
        let (ty, val, status) = match o.op {
            Op::Read { observed } => ("read", observed.map_or("null".into(), value), "ok"),
            Op::Write { value: v } => ("write", value(v), "ok"),
            Op::Cas { expected, new, outcome } => (
                "cas",
                format!("[{}, {}]", value(expected), value(new)),
                match outcome {
                    Some(true) => "ok",
                    Some(false) => "fail",
                    None => "info",
                },
            ),
            _ => unreachable!("no swap or fetch-add in this mix"),
        };
        let status = if pending { "info" } else { status };
        let end = if status == "info" { String::new() } else { format!(", \"end\": {}", o.end) };
        s.push_str(&format!(
            "  {{\"id\": {}, \"process\": {}, \"key\": \"{}\", \"type\": \"{ty}\", \"value\": {val}, \"start\": {}{end}, \"status\": \"{status}\"}}{}\n",
            7000 + i,
            o.client_id,
            o.key,
            o.start,
            if i + 1 < ops.len() { "," } else { "" }
        ));
    }
    s.push_str("]\n");
    s
}

#[test]
fn cli_names_the_local_core_with_log_ids_and_values() {
    let (ops, read) = far_stale(1);
    let text = as_json(&ops);
    let h = parse_history(&text, &ParseOptions::lenient()).unwrap();
    assert!(h.value_names.is_some(), "a string value interns every value");
    let mut child = Command::new(env!("CARGO_BIN_EXE_kvlin"))
        .args(["--initial", "0", "--timeout-ms", "60000", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains("local core: 2 operations"), "{stdout}");
    assert!(stdout.contains("1-minimal among windows: relaxing any one of them makes it explainable"), "{stdout}");
    // The planted read, by its log id and with the value as the log wrote it.
    let read_line = stdout.lines().find(|l| l.contains("read -> \"F-stale\"")).unwrap_or_else(|| panic!("{stdout}"));
    let read_id = 7000 + read;
    assert!(read_line.contains(&format!("(id {read_id},")), "{read_line}");
    // Context: the write of F, which the overwrite ruled out.
    assert!(stdout.contains("context: latest writers of \"F-stale\" (of 1)"), "{stdout}");
    assert!(stdout.contains("write(\"F-stale\") [0, 1]"), "{stdout}");
}

#[test]
fn origins_name_records_and_invocations() {
    let records = r#"[{"id": "a1", "process": 0, "type": "write", "key": "x", "value": 1, "start": 0, "end": 1, "status": "ok"},
                      {"id": 9, "process": 1, "type": "cas", "key": "x", "value": [5, 6], "start": 2, "end": 3, "status": "fail"},
                      {"process": 1, "type": "read", "key": "x", "value": 1, "start": 4, "end": 5, "status": "ok"}]"#;
    let h = parse_history(records, &ParseOptions::lenient()).unwrap();
    // The failed CAS is dropped: the read is the second operation.
    assert_eq!(h.ops.len(), 2);
    assert_eq!(h.origins, vec![
            Origin { event: 0, id: Some("a1".into()), process: Some("0".into()) },
            Origin { event: 2, id: None, process: Some("1".into()) }
        ]);
    let events = r#"[{"process": 0, "type": "invoke", "f": "write", "value": 1, "time": 0, "index": 0},
                     {"process": 1, "type": "invoke", "f": "read", "time": 1, "index": 1},
                     {"process": 0, "type": "ok", "f": "write", "value": 1, "time": 2, "index": 2},
                     {"process": 1, "type": "ok", "f": "read", "value": 1, "time": 3, "index": 3}]"#;
    let h = parse_history(events, &ParseOptions::lenient()).unwrap();
    assert_eq!(h.ops.len(), 2);
    let invoked: Vec<(usize, Option<String>)> = h.origins.iter().map(|o| (o.event, o.id.clone())).collect();
    assert_eq!(invoked, vec![(0, Some("0".into())), (1, Some("1".into()))]);
}
