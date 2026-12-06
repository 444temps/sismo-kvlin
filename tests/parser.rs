//! History readers: JSON, JSON Lines and EDN; completed records and Jepsen
//! split events; anomalies in lenient and strict mode.
use kvlin::*;

fn lenient(text: &str) -> ParsedHistory {
    parse_history(text, &ParseOptions::lenient()).unwrap_or_else(|e| panic!("{e}"))
}

// -- completed records (the original format) --------------------------------

#[test]
fn records_with_start_and_end() {
    let json = r#"[
        {"client": 0, "type": "write", "key": "x", "val": 1, "start": 0, "end": 1},
        {"client": 1, "type": "read",  "key": "x", "val": 1, "start": 2, "end": 3}
    ]"#;
    let ops = parse_events(json).unwrap();
    assert_eq!(ops, vec![Operation::write(0, "x", 1, 0, 1), Operation::read(1, "x", 1, 2, 3)]);
    assert!(check_linearizability(&ops).is_linearizable());
}

#[test]
fn records_with_invoke_and_ok_in_a_wrapper() {
    let json = r#"{"history": [
        {"client_id": 7, "op": "put",   "key": "x", "value": 9, "invoke": 10, "ok": 11},
        {"process": 8,   "type": "get", "key": "x", "value": 9, "invoke": 12, "ok": 13},
        {"process": 9,   "type": "get", "key": "x", "value": 8, "invoke": 12, "ok": 13}
    ]}"#;
    let ops = parse_events(json).unwrap();
    assert_eq!(ops[0], Operation::write(7, "x", 9, 10, 11));
    assert_eq!(ops[1], Operation::read(8, "x", 9, 12, 13));
    // Nothing is written after the first read, yet two reads disagree.
    assert!(matches!(check_linearizability(&ops), Linearizability::Invalid(_)));
}

#[test]
fn default_key_instantaneous_time_and_missing_read_value() {
    let json = r#"[
        {"client": 1, "type": "write", "val": 3, "time": 0},
        {"client": 2, "type": "read",  "val": 3, "time": 1},
        {"client": 3, "type": "read",  "invoke": 2, "ok": 4}
    ]"#;
    let ops = parse_events(json).unwrap();
    assert_eq!(ops[0].key, DEFAULT_KEY);
    assert_eq!((ops[0].start, ops[0].end), (0, 0));
    assert_eq!(ops[2].op, Op::Read { observed: None });
    assert!(check_linearizability(&ops).is_linearizable());
}

#[test]
fn records_report_what_is_wrong() {
    let bad_type = r#"[{"client": 0, "type": "delete", "key": "x", "start": 0, "end": 1}]"#;
    assert!(matches!(parse_events(bad_type), Err(ParseError::UnknownOpType { index: 0, .. })));
    let no_value = r#"[{"client": 0, "type": "write", "key": "x", "start": 0, "end": 1}]"#;
    assert!(matches!(parse_events(no_value), Err(ParseError::WriteWithoutValue { index: 0 })));
    let reversed = r#"[{"client": 0, "type": "read", "key": "x", "val": 1, "start": 5, "end": 2}]"#;
    assert!(matches!(parse_events(reversed), Err(ParseError::ReversedInterval { index: 0, .. })));
    let no_time = r#"[{"client": 0, "type": "read", "key": "x", "val": 1}]"#;
    assert!(matches!(parse_events(no_time), Err(ParseError::MissingTimestamp { field: "start", .. })));
    let no_end = r#"[{"client": 0, "type": "read", "key": "x", "val": 1, "start": 3}]"#;
    assert!(matches!(parse_events(no_end), Err(ParseError::MissingTimestamp { field: "end", .. })));
    let negative = r#"[{"client": 0, "type": "read", "key": "x", "val": 1, "start": -3, "end": 2}]"#;
    assert!(matches!(parse_events(negative), Err(ParseError::NegativeTime { index: 0 })));
    let fractional = r#"[{"client": 0, "type": "read", "key": "x", "val": 1, "start": 1.5, "end": 2}]"#;
    assert!(matches!(parse_events(fractional), Err(ParseError::Event { index: 0, .. })));
    let conflict = r#"[{"client": 0, "type": "read", "key": "x", "val": 1, "value": 2, "start": 0, "end": 2}]"#;
    assert!(matches!(parse_events(conflict), Err(ParseError::ConflictingFields { index: 0, .. })));
    assert!(matches!(parse_events(r#"{"events": 3}"#), Err(ParseError::NotAnEventList)));
    assert!(matches!(parse_events("{oops"), Err(ParseError::Syntax(_))));
}

#[test]
fn lenient_mode_repairs_soundly_and_reports() {
    let json = r#"[
        {"client": 0, "type": "write", "key": "x", "val": 1, "start": 3, "end": 4},
        {"client": 1, "type": "read",  "key": "x", "val": 0, "start": 5, "end": 1},
        {"client": 2, "type": "write", "key": "x", "val": 2, "start": -10},
        {"client": 3, "type": "read",  "key": "x", "val": 2, "start": 20, "end": 21}
    ]"#;
    let h = lenient(json);
    assert!(h.anomalies.contains(&Anomaly::ReversedInterval { event: 1, start: 5, end: 1 }));
    assert!(h.anomalies.contains(&Anomaly::MissingResponse { event: 2 }));
    assert!(h.anomalies.contains(&Anomaly::NegativeTimesShifted { offset: 10 }));
    assert_eq!((h.ops[1].start, h.ops[1].end), (11, 15), "hull, shifted");
    assert!(h.ops[2].is_pending());
    assert_eq!(h.pending, 1);
    let cfg = Config::default().with_initial_value(0);
    assert!(check_linearizability_with(&h.ops, &cfg).is_linearizable());
}

#[test]
fn records_with_status_and_rmw_operations() {
    let json = r#"[
        {"process": 0, "f": "cas", "key": "x", "value": [0, 5], "start": 0, "end": 1, "type": "ok"},
        {"process": 1, "f": "cas", "key": "x", "expected": 0, "new": 6, "start": 2, "end": 3, "success": false},
        {"process": 2, "f": "cas", "key": "x", "value": [5, 7], "start": 4, "end": 5, "type": "fail"},
        {"process": 3, "f": "swap", "key": "x", "new": 8, "observed": 5, "start": 6, "end": 7},
        {"process": 4, "f": "fetch-add", "key": "x", "delta": -2, "result": 8, "start": 8, "end": 9},
        {"process": 5, "f": "write", "key": "x", "value": 1, "start": 10, "status": "timeout"},
        {"process": 6, "f": "read", "key": "x", "value": 6, "start": 12, "end": 13}
    ]"#;
    let h = lenient(json);
    assert_eq!(h.failed, 1, "the failed CAS did not happen");
    assert_eq!(h.ops[0].op, Op::Cas { expected: 0, new: 5, outcome: Some(true) });
    assert_eq!(h.ops[1].op, Op::Cas { expected: 0, new: 6, outcome: Some(false) });
    assert_eq!(h.ops[2].op, Op::Swap { new: 8, observed: Some(5) });
    assert_eq!(h.ops[3].op, Op::FetchAdd { delta: (-2i64) as u64, observed: Some(8) });
    assert!(h.ops[4].is_pending());
    let cfg = Config::default().with_initial_value(0);
    assert!(check_linearizability_with(&h.ops, &cfg).is_linearizable());
}

#[test]
fn ok_is_a_time_or_a_success_flag() {
    let json = r#"[
        {"process": 0, "f": "cas", "key": "x", "value": [0, 1], "invoke": 0, "ok": 4},
        {"process": 1, "f": "cas", "key": "x", "value": [0, 2], "start": 5, "end": 6, "ok": false}
    ]"#;
    let h = lenient(json);
    assert_eq!(h.ops[0].end, 4);
    assert_eq!(h.ops[0].op, Op::Cas { expected: 0, new: 1, outcome: None });
    assert_eq!(h.ops[1].op, Op::Cas { expected: 0, new: 2, outcome: Some(false) });
}

#[test]
fn non_integer_values_are_interned() {
    let json = r#"[
        {"process": 0, "f": "write", "key": "x", "value": "alpha", "start": 0, "end": 1},
        {"process": 1, "f": "read", "key": "x", "value": "alpha", "start": 2, "end": 3},
        {"process": 2, "f": "write", "key": "x", "value": 7, "start": 4, "end": 5},
        {"process": 3, "f": "read", "key": "x", "value": 7, "start": 6, "end": 7}
    ]"#;
    let h = lenient(json);
    let names = h.value_names.as_ref().expect("interned");
    // Strings keep their quotes, so the string "7" and the integer 7 differ.
    assert_eq!(names, &vec!["\"alpha\"".to_string(), "7".to_string()]);
    assert_eq!(h.ops[1].op, Op::Read { observed: Some(0) });
    assert!(check_linearizability(&h.ops).is_linearizable());
    let arith = r#"[
        {"process": 0, "f": "write", "key": "x", "value": "a", "start": 0, "end": 1},
        {"process": 1, "f": "add", "key": "x", "value": 1, "start": 2, "end": 3}
    ]"#;
    assert!(matches!(parse_history(arith, &ParseOptions::lenient()), Err(ParseError::NonIntegerArithmetic { .. })));
}

// -- Jepsen split events --------------------------------------------------

const JEPSEN_EDN: &str = r#"
{:type :invoke, :f :write, :value 1, :process 0, :time 0, :index 0}
{:type :invoke, :f :read, :value nil, :process 1, :time 1, :index 1}
{:type :info, :f :start-partition, :value nil, :process :nemesis, :time 2}
{:type :ok, :f :write, :value 1, :process 0, :time 3, :index 2}
{:type :ok, :f :read, :value 1, :process 1, :time 4, :index 3}
{:type :invoke, :f :cas, :value [1 2], :process 0, :time 5}
{:type :invoke, :f :cas, :value [1 3], :process 1, :time 6}
{:type :fail, :f :cas, :value [1 3], :process 1, :time 7}
{:type :info, :f :cas, :value [1 2], :process 0, :time 8}
{:type :invoke, :f :read, :value nil, :process 5, :time 9}
{:type :ok, :f :read, :value 2, :process 5, :time 10}
{:type :invoke, :f :write, :value 9, :process 6, :time 11}
"#;

#[test]
fn jepsen_edn_split_events() {
    let h = lenient(JEPSEN_EDN);
    assert_eq!(h.ops.len(), 5, "{:#?}", h.ops);
    assert_eq!(h.failed, 1);
    assert_eq!(h.pending, 2, "the CAS with an info completion, and the unmatched write");
    assert!(h.anomalies.iter().any(|a| matches!(a, Anomaly::Ignored { event: 2, .. })));
    assert_eq!(h.ops[2].op, Op::Cas { expected: 1, new: 2, outcome: None });
    assert!(h.ops[2].is_pending());
    assert_eq!((h.ops[3].start, h.ops[3].end), (9, 10));
    let cfg = Config::default();
    let lin = find_linearization(&h.ops, &cfg).expect("the pending CAS explains the read of 2");
    validate_linearization(&h.ops, &lin, &cfg).unwrap();
}

#[test]
fn jepsen_json_lines_with_independent_keys() {
    let jsonl = r#"{"type":"invoke","f":"write","value":["a",1],"process":0,"time":0}
{"type":"invoke","f":"write","value":["b",2],"process":1,"time":0}
{"type":"ok","f":"write","value":["a",1],"process":0,"time":2}
{"type":"ok","f":"write","value":["b",2],"process":1,"time":2}
{"type":"invoke","f":"read","value":["a",null],"process":0,"time":3}
{"type":"ok","f":"read","value":["a",1],"process":0,"time":4}
"#;
    let opts = ParseOptions { independent_tuples: true, ..ParseOptions::lenient() };
    let h = parse_history(jsonl, &opts).unwrap();
    let keys: Vec<&str> = h.ops.iter().map(|o| o.key.as_str()).collect();
    assert_eq!(keys, ["a", "b", "a"]);
    assert_eq!(h.ops[2].op, Op::Read { observed: Some(1) });
}

#[test]
fn split_event_anomalies() {
    let edn = r#"
        {:type :invoke, :f :write, :value 1, :process 0, :time 0}
        {:type :invoke, :f :write, :value 2, :process 0, :time 1}
        {:type :ok, :f :write, :value 2, :process 0, :time 2}
        {:type :ok, :f :read, :value 1, :process 3, :time 3}
        {:type :invoke, :f :frobnicate, :value 1, :process 4, :time 4}
        {:type :ok, :f :frobnicate, :value 1, :process 4, :time 5}
    "#;
    let h = lenient(edn);
    assert!(h.anomalies.iter().any(|a| matches!(a, Anomaly::DuplicateInvoke { event: 1, .. })));
    assert!(h.anomalies.iter().any(|a| matches!(a, Anomaly::OrphanCompletion { event: 3, .. })));
    assert!(h.anomalies.iter().any(|a| matches!(a, Anomaly::UnknownFunction { event: 4, .. })));
    // Since 1.2.0 the orphan completion is kept, invoked at an unknown time
    // (DEF-33): dropping it could take away the source of a read. Up to
    // 1.2.0-dev.2 this test expected 2 operations.
    assert_eq!(h.ops.len(), 3);
    assert!(h.ops[0].is_pending(), "the first, superseded invocation");
    let orphan = h.ops.iter().find(|o| o.op == Op::Read { observed: Some(1) }).expect("the orphan read is kept");
    assert_eq!((orphan.start, orphan.end), (0, 3), "invoked at the earliest time of the log");
    // The unknown operation may have written the register: its key cannot
    // be verified (DEF-32).
    assert_eq!(h.unsupported_keys, vec![DEFAULT_KEY.to_string()]);
    assert!(matches!(parse_history(edn, &ParseOptions::strict()), Err(ParseError::DuplicateInvoke { index: 1 })));
}

#[test]
fn null_reads_follow_the_policy() {
    let edn = r#"
        {:type :invoke, :f :read, :process 0, :time 0}
        {:type :ok, :f :read, :value nil, :process 0, :time 1}
    "#;
    assert_eq!(lenient(edn).ops[0].op, Op::Read { observed: None });
    let opts = ParseOptions { null_read: NullRead::Value(0), ..ParseOptions::lenient() };
    assert_eq!(parse_history(edn, &opts).unwrap().ops[0].op, Op::Read { observed: Some(0) });
}

#[test]
fn garbage_never_panics() {
    // A few thousand mangled documents: every outcome must be Ok or Err.
    let seeds = [JEPSEN_EDN, r#"[{"client": 0, "type": "write", "key": "x", "val": 1, "start": 0, "end": 1}]"#];
    let mut rng = kvlin::sim::Rng::new(7);
    for base in seeds {
        let bytes = base.as_bytes();
        for _ in 0..3000 {
            let mut b = bytes.to_vec();
            for _ in 0..1 + rng.below(4) {
                let i = rng.below(b.len() as u64) as usize;
                match rng.below(3) {
                    0 => b[i] = b"{}[]():,\"\\ #-0123456789enf:"[rng.below(27) as usize],
                    1 => {
                        b.remove(i);
                    }
                    _ => b.insert(i, b"{[\"0-"[rng.below(5) as usize]),
                }
            }
            if let Ok(text) = String::from_utf8(b) {
                let _ = parse_history(&text, &ParseOptions::lenient());
                let _ = parse_history(&text, &ParseOptions::strict());
            }
        }
    }
}
