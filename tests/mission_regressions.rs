//! Regressions for the defects found by the SISMO MAX mission audit
//! (2026-10-10; `mission-sismo-max/REGISTRE_DEFAUTS.md`). Each P0 case was
//! first reproduced on 1.2.0-dev.2 (`mission-sismo-max/preuves/sondes/`).

use std::process::Command;
use std::time::{Duration, Instant};

use kvlin::job::{self, JobConfig, JobStatus};
use kvlin::*;

fn job_of(text: &str, initial: Option<Value>) -> job::JobResult {
    job::run(text, &JobConfig { initial, ..JobConfig::default() })
}

fn int(i: i128) -> Option<Value> {
    Some(Value::Int(i))
}

fn cli(args: &[&str], input: &str) -> (i32, String, String) {
    let dir = std::env::temp_dir().join(format!("kvlin-mission-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path =
        dir.join(format!("h{}.json", input.len() ^ args.len() << 20 ^ input.bytes().map(usize::from).sum::<usize>()));
    std::fs::write(&path, input).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_kvlin")).args(args).arg(&path).output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into(),
        String::from_utf8_lossy(&out.stderr).into(),
    )
}

/// The fields of the JSON envelope, read back with kvlin's own reader.
fn envelope(stdout: &str) -> Value {
    let mut docs = parse_document(stdout, 64).expect("the envelope is valid JSON");
    assert_eq!(docs.len(), 1, "exactly one JSON value on stdout");
    docs.remove(0)
}

fn field<'a>(v: &'a Value, path: &[&str]) -> &'a Value {
    let mut cur = v;
    for p in path {
        cur = match cur {
            Value::Object(fields) => &fields.iter().find(|(k, _)| k == p).unwrap_or_else(|| panic!("no field {p}")).1,
            _ => panic!("{p}: not an object"),
        };
    }
    cur
}

// -- DEF-30: integer literals x and x - 2^64 ----------------------------------

const COLLISION_CAS: &str = r#"[{"id":"w","process":1,"f":"write","key":"x","value":18446744073709551615,"start":0,"end":1},
 {"id":"c","process":2,"f":"cas","key":"x","value":[-1,5],"success":false,"start":2,"end":3}]"#;
const COLLISION_READ: &str = r#"[{"id":"w","process":1,"f":"write","key":"x","value":-1,"start":0,"end":1},
 {"id":"r","process":2,"f":"read","key":"x","value":18446744073709551615,"start":2,"end":3}]"#;

#[test]
fn def30_distinct_integer_literals_are_distinct_values() {
    // The register held 2^64 - 1, not -1: the failed CAS is consistent.
    let r = job_of(COLLISION_CAS, int(0));
    assert_eq!(r.status, JobStatus::Accepted, "{:?}", r.report);
    // A read of 2^64 - 1 after a write of -1 has no source.
    let r = job_of(COLLISION_READ, int(0));
    assert_eq!(r.status, JobStatus::Violation);
    let h = r.history.unwrap();
    assert!(h.value_names.is_some(), "mixed representations are interned exactly");
    assert_eq!(h.value_text(h.ops[0].op_value()), "-1");
}

#[test]
fn def30_arithmetic_on_mixed_representations_is_refused() {
    let text = r#"[{"process":1,"f":"write","key":"x","value":-1,"start":0,"end":1},
      {"process":2,"f":"fetch-add","key":"x","delta":1,"observed":18446744073709551615,"start":2,"end":3}]"#;
    match parse_history(text, &ParseOptions::lenient()) {
        Err(ParseError::Event { message, .. }) => assert!(message.contains("-1 and 18446744073709551615"), "{message}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn def30_signed_values_are_shown_as_written() {
    let text = r#"[{"process":1,"f":"write","key":"x","value":-5,"start":0,"end":1},
      {"process":2,"f":"read","key":"x","value":-4,"start":2,"end":3}]"#;
    let h = parse_history(text, &ParseOptions::lenient()).unwrap();
    assert!(h.signed_values && h.value_names.is_none(), "no mix: two's complement, as before");
    assert_eq!(h.ops[0].op, Op::Write { value: (-5i64) as u64 });
    assert_eq!(h.value_text((-4i64) as u64), "-4");
    let (code, out, _) = cli(&["--initial", "-5"], text);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("read -> -4"), "{out}");
}

trait OpValue {
    fn op_value(&self) -> u64;
}
impl OpValue for Operation {
    fn op_value(&self) -> u64 {
        match self.op {
            Op::Write { value } => value,
            _ => panic!("not a write"),
        }
    }
}

#[test]
fn def30_the_initial_value_follows_the_same_rule() {
    // The log writes 2^64 - 1; an initial value of -1 is another value.
    let text = r#"[{"process":1,"f":"read","key":"x","value":18446744073709551615,"start":0,"end":1}]"#;
    assert_eq!(cli(&["--initial", "-1"], text).0, 1);
    assert_eq!(cli(&["--initial", "18446744073709551615"], text).0, 0);
    // An initial value the integer log never mentions, without arithmetic:
    // any absent value behaves the same.
    let text = r#"[{"process":1,"f":"write","key":"x","value":1,"start":0,"end":1},
      {"process":2,"f":"read","key":"x","value":1,"start":2,"end":3}]"#;
    assert_eq!(cli(&["--initial", "nothing"], text).0, 0);
    let stale = r#"[{"process":2,"f":"read","key":"x","value":0,"start":2,"end":3}]"#;
    assert_eq!(cli(&["--initial", "nothing"], stale).0, 1);
}

// -- DEF-10b: decimal literals beyond double precision ------------------------

#[test]
fn def10b_inexact_float_literals_are_refused_where_they_matter() {
    let text = r#"[{"process":1,"f":"write","key":"x","value":0.1,"start":0,"end":1},
      {"process":2,"f":"read","key":"x","value":0.10000000000000001,"start":2,"end":3}]"#;
    for opts in [ParseOptions::lenient(), ParseOptions::strict()] {
        match parse_history(text, &opts) {
            Err(ParseError::Event { index: 0 | 1, message }) => {
                assert!(message.contains("0.10000000000000001"), "{message}")
            }
            other => panic!("{other:?}"),
        }
    }
    // Exact literals are untouched, and an inexact literal in a field kvlin
    // does not use does not matter.
    let ok = r#"[{"process":1,"f":"write","key":"x","value":0.1,"start":0,"end":1,"latency":1.00000000000000000001},
      {"process":2,"f":"read","key":"x","value":0.1,"start":2,"end":3},
      {"process":3,"f":"write","key":"y","value":1.5e3,"start":0,"end":1}]"#;
    let h = parse_history(ok, &ParseOptions::strict()).unwrap();
    assert_eq!(h.ops.len(), 3);
    assert!(check_linearizability(&h.ops).is_linearizable());
}

// -- DEF-32, DEF-33, DEF-34: ingestion in lenient mode -------------------------

#[test]
fn def32_an_unknown_operation_makes_its_key_unverified_not_violated() {
    let text = r#"[{"process":1,"type":"invoke","f":"upsert","key":"x","value":5,"time":0},
      {"process":1,"type":"ok","f":"upsert","key":"x","value":5,"time":1},
      {"process":2,"type":"invoke","f":"read","key":"x","value":null,"time":2},
      {"process":2,"type":"ok","f":"read","key":"x","value":5,"time":3}]"#;
    let r = job_of(text, int(0));
    assert_eq!(r.status, JobStatus::Unsupported, "was a violation in 1.2.0-dev.2");
    assert_eq!(r.history.as_ref().unwrap().unsupported_keys, vec!["x".to_string()]);
    assert!(r.report.is_none(), "nothing is decided");
    let (code, out, _) = cli(&["--initial", "0", "--format", "json"], text);
    assert_eq!(code, 3);
    let e = envelope(&out);
    assert_eq!(field(&e, &["status"]), &Value::Str("unsupported".into()));
    // Strict mode refuses the event instead.
    assert!(matches!(parse_history(text, &ParseOptions::strict()), Err(ParseError::UnknownOpType { .. })));
}

#[test]
fn def32_other_keys_are_still_decided() {
    // Key x has an unknown operation; key y has a stale read.
    let text = r#"[{"process":1,"type":"invoke","f":"upsert","key":"x","value":5,"time":0},
      {"process":1,"type":"ok","f":"upsert","key":"x","value":5,"time":1},
      {"process":2,"type":"invoke","f":"write","key":"y","value":1,"time":0},
      {"process":2,"type":"ok","f":"write","key":"y","value":1,"time":1},
      {"process":3,"type":"invoke","f":"write","key":"y","value":2,"time":2},
      {"process":3,"type":"ok","f":"write","key":"y","value":2,"time":3},
      {"process":4,"type":"invoke","f":"read","key":"y","value":null,"time":4},
      {"process":4,"type":"ok","f":"read","key":"y","value":1,"time":5}]"#;
    let r = job_of(text, None);
    assert_eq!(r.status, JobStatus::Violation, "a violation elsewhere is still a violation");
    let Some(Report { verdict: Linearizability::Invalid(c), .. }) = &r.report else { panic!() };
    assert_eq!(c.key, "y");
    let h = r.history.as_ref().unwrap();
    assert!(c.ops.iter().all(|&i| h.ops[i].key == "y"), "indices refer to the parsed history");
    // Without the stale read, y is fine but x is not verified: not a pass.
    let clean: String = text.replace(r#""value":1,"time":5"#, r#""value":2,"time":5"#);
    assert_eq!(job_of(&clean, None).status, JobStatus::Unsupported);
}

#[test]
fn def33_an_orphan_completion_is_kept_not_dropped() {
    let text = r#"[{"process":1,"type":"ok","f":"write","key":"x","value":5,"time":1},
      {"process":2,"type":"invoke","f":"read","key":"x","value":null,"time":2},
      {"process":2,"type":"ok","f":"read","key":"x","value":5,"time":3}]"#;
    let r = job_of(text, int(0));
    assert_eq!(r.status, JobStatus::Accepted, "was a violation in 1.2.0-dev.2");
    assert!(r.assumptions_weakened(), "the invocation time is unknown: said so");
    // Strict mode still refuses it.
    assert!(matches!(parse_history(text, &ParseOptions::strict()), Err(ParseError::OrphanCompletion { .. })));
    // An orphan `fail` did not happen; an orphan swap lacks its new value.
    let text = r#"[{"process":1,"type":"fail","f":"write","key":"x","value":5,"time":1},
      {"process":3,"type":"ok","f":"swap","key":"z","value":7,"time":1},
      {"process":2,"type":"invoke","f":"read","key":"x","value":null,"time":2},
      {"process":2,"type":"ok","f":"read","key":"x","value":0,"time":3}]"#;
    let h = parse_history(text, &ParseOptions::lenient()).unwrap();
    assert_eq!(h.failed, 1);
    assert_eq!(h.unsupported_keys, vec!["z".to_string()]);
}

#[test]
fn def34_nothing_to_verify_is_not_a_pass() {
    let (code, _, err) = cli(&[], "[]");
    assert_eq!(code, 3, "an empty log was `linearizable` in 1.2.0-dev.2");
    assert!(err.contains("no operation to verify"), "{err}");
    let (code, _, _) = cli(&["--allow-empty"], "[]");
    assert_eq!(code, 0);
    // A log whose only operation failed (certainly without effect) is
    // understood: trivially linearizable, not empty (bench case V-00145).
    let failed = r#"[{"id": 0, "process": 0, "key": "k1", "type": "cas", "value": [0, 1], "start": 6, "status": "fail", "end": 9}]"#;
    assert_eq!(cli(&[], failed).0, 0);
    // A log whose operation field is named `operation` (the Graviton client
    // log of the repository) is understood.
    let text = r#"[{"client_id":1,"type":"invoke","operation":"write","key":"x","value":5,"time":0},
      {"client_id":1,"type":"ok","operation":"write","key":"x","value":5,"time":1}]"#;
    let r = job_of(text, None);
    assert_eq!(r.status, JobStatus::Accepted);
    assert_eq!(r.history.unwrap().ops.len(), 1);
    // A log of operations kvlin does not model at all.
    let text = r#"[{"process":1,"type":"invoke","f":"append","key":"x","value":5,"time":0},
      {"process":1,"type":"ok","f":"append","key":"x","value":5,"time":1}]"#;
    assert_eq!(job_of(text, None).status, JobStatus::Unsupported);
}

// -- DEF-35, DEF-36: what the report claims -------------------------------------

#[test]
fn def35_minimality_is_stated_among_source_closed_sets() {
    let text = r#"[{"id":"w","process":1,"f":"write","key":"x","value":1,"start":0,"end":10},
      {"id":"r1","process":2,"f":"read","key":"x","value":1,"start":2,"end":3},
      {"id":"r0","process":3,"f":"read","key":"x","value":0,"start":4,"end":5}]"#;
    let (code, out, _) = cli(&["--initial", "0"], text);
    assert_eq!(code, 1);
    assert!(out.contains("subset-minimal among source-closed sets"), "{out}");
    assert!(!out.contains("every proper subset is linearizable"), "the claim of 1.2.0-dev.2 was too strong: {out}");
    // ... and indeed {r1, r0}, a proper subset that is not source-closed,
    // is not linearizable.
    let sub = r#"[{"process":2,"f":"read","key":"x","value":1,"start":2,"end":3},
      {"process":3,"f":"read","key":"x","value":0,"start":4,"end":5}]"#;
    assert_eq!(cli(&["--initial", "0"], sub).0, 1);
}

#[test]
fn def36_an_acceptance_after_weakening_repairs_says_so() {
    let text = r#"[{"process":1,"f":"write","key":"x","value":1,"start":5,"end":2}]"#;
    let (code, out, _) = cli(&[], text);
    assert_eq!(code, 0);
    assert!(out.contains("under weakened assumptions"), "{out}");
    let (_, out, _) = cli(&["--format", "json"], text);
    assert_eq!(field(&envelope(&out), &["assumptions", "weakened"]), &Value::Bool(true));
}

// -- DEF-21, DEF-20, DEF-37, DEF-38, DEF-39, DEF-15: the command line -----------

#[test]
fn def21_the_json_envelope_covers_every_outcome() {
    let ok = r#"[{"process":1,"f":"write","key":"x","value":1,"start":0,"end":1}]"#;
    let bad = r#"[{"process":1,"f":"write","key":"x","value":1,"start":0,"end":1},
      {"process":2,"f":"read","key":"x","value":2,"start":2,"end":3}]"#;
    let cases: [(&[&str], &str, &str, i32); 5] = [
        (&[], ok, "accepted", 0),
        (&["--initial", "0"], bad, "violation", 1),
        (&["--max-nodes", "1", "--no-minimize"], &contended(), "inconclusive", 2),
        (&[], "[{\"process\": 1, ", "invalid_input", 3),
        (&[], r#"[{"process":1,"f":"xchg2","key":"x","value":1,"start":0,"end":1}]"#, "unsupported", 3),
    ];
    for (args, input, status, exit) in cases {
        let mut a = vec!["--format", "json"];
        a.extend_from_slice(args);
        let (code, out, _) = cli(&a, input);
        assert_eq!(code, exit, "{status}: {out}");
        let e = envelope(&out);
        assert_eq!(field(&e, &["schema"]), &Value::Str("sismo.verdict.v1".into()));
        assert_eq!(field(&e, &["status"]), &Value::Str(status.into()));
        assert_eq!(field(&e, &["exit_code"]), &Value::Int(exit as i128));
        match field(&e, &["input", "sha256"]) {
            Value::Str(s) => assert_eq!(s.len(), 64),
            other => panic!("{other:?}"),
        }
    }
    // Bad arguments too.
    let (code, out, _) = cli(&["--format", "json", "--bogus"], ok);
    assert_eq!(code, 3);
    assert_eq!(field(&envelope(&out), &["status"]), &Value::Str("invalid_input".into()));
}

/// A linearizable key whose search needs more than one node (values have
/// several writers, so the polynomial procedures do not apply).
fn contended() -> String {
    let mut ops = Vec::new();
    for c in 0..6 {
        ops.push(format!(r#"{{"process":{c},"f":"write","key":"x","value":{},"start":0,"end":10}}"#, c % 2));
        ops.push(format!(r#"{{"process":{},"f":"read","key":"x","value":{},"start":0,"end":10}}"#, c + 10, c % 2));
    }
    format!("[{}]", ops.join(","))
}

#[test]
fn def20_the_witness_comes_from_the_same_analysis_and_is_validated() {
    let text = contended();
    let r = job::run(&text, &JobConfig { witness: true, ..JobConfig::default() });
    assert_eq!(r.status, JobStatus::Accepted);
    let w = r.witness.as_ref().expect("a validated witness");
    let h = r.history.as_ref().unwrap();
    validate_linearization(&h.ops, w, &Config::default()).unwrap();
    let (code, out, _) = cli(&["--witness"], &text);
    assert_eq!(code, 0);
    assert!(out.contains("witness (validated):"), "{out}");
    assert!(out.lines().filter(|l| l.contains("(event ")).count() >= 12, "every line names its origin: {out}");
}

#[test]
fn def37_help_and_version_succeed() {
    let out = Command::new(env!("CARGO_BIN_EXE_kvlin")).arg("--help").output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let out = Command::new(env!("CARGO_BIN_EXE_kvlin")).arg("--version").output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("kvlin "));
}

#[test]
fn def38_initial_values_are_literals_of_the_log() {
    let strings = r#"[{"process":1,"f":"read","key":"x","value":"empty","start":0,"end":1}]"#;
    assert_eq!(cli(&["--initial", "empty"], strings).0, 0);
    assert_eq!(cli(&["--initial", "full"], strings).0, 1);
    let signed = r#"[{"process":1,"f":"read","key":"x","value":-1,"start":0,"end":1}]"#;
    assert_eq!(cli(&["--initial", "-1"], signed).0, 0);
    assert_eq!(cli(&["--initial", "1"], signed).0, 1);
    // A literal the integer log never mentions is a value absent from it...
    assert_eq!(cli(&["--initial", "zero"], signed).0, 1);
    // ... and cannot take part in arithmetic: refused.
    let counter = r#"[{"process":1,"f":"fetch-add","key":"x","delta":1,"start":0,"end":1}]"#;
    assert_eq!(cli(&["--initial", "zero"], counter).0, 3);
}

#[test]
fn def39_processes_are_named_as_written() {
    let text = r#"[{"process":"alice","type":"invoke","f":"write","key":"x","value":1,"time":0},
      {"process":"alice","type":"ok","f":"write","key":"x","value":1,"time":1},
      {"process":"bob","type":"invoke","f":"read","key":"x","value":null,"time":2},
      {"process":"bob","type":"ok","f":"read","key":"x","value":2,"time":3}]"#;
    let (code, out, _) = cli(&["--initial", "0"], text);
    assert_eq!(code, 1);
    assert!(out.contains("process bob"), "{out}");
    assert!(!out.contains("18446744073709551"), "no internal client number: {out}");
}

#[test]
fn def15_the_syntax_can_be_imposed() {
    let edn_like = "[1 2]";
    assert_eq!(cli(&["--input-format", "json"], edn_like).0, 3);
    let edn = "{:type :invoke, :f :write, :value 1, :process 0, :time 0}\n{:type :ok, :f :write, :value 1, :process 0, :time 1}";
    assert_eq!(cli(&["--input-format", "edn"], edn).0, 0);
    assert_eq!(cli(&["--input-format", "json"], edn).0, 3);
}

// -- DEF-12: the minimization budget ------------------------------------------

#[test]
fn def12_an_expired_minimization_budget_reports_the_violation_unminimized() {
    // A violation hidden in a long key: minimization would take many decisions.
    let mut ops = Vec::new();
    for i in 0..2000u64 {
        ops.push(Operation::write(i as usize, "x", i, 10 * i, 10 * i + 1));
        ops.push(Operation::read(i as usize, "x", i, 10 * i + 2, 10 * i + 3));
    }
    ops.push(Operation::read(9999, "x", 3, 20_005, 20_006));
    let cfg = Config::default().with_initial_value(0);
    let quick = Config { minimize_timeout: Some(Duration::ZERO), ..cfg.clone() };
    let s = Instant::now();
    let Linearizability::Invalid(c) = check_linearizability_with(&ops, &quick) else { panic!("refuted") };
    let took = s.elapsed();
    assert_eq!(c.minimality, Minimality::Unminimized);
    println!("minimize_timeout 0: {took:?}, conflict of {} operations", c.ops.len());
    let Linearizability::Invalid(full) = check_linearizability_with(&ops, &cfg) else { panic!("refuted") };
    assert!(full.minimality >= Minimality::OneMinimal && full.ops.len() < c.ops.len());
}

// -- Gaps found by the mutation campaign (mutants M19, M20, M21) -------------

#[test]
fn mutation_gap_an_info_completion_observes_nothing() {
    // Jepsen `info`: the outcome is unknown, even if the event carries a value.
    let text = r#"[{"process":1,"type":"invoke","f":"read","key":"x","value":null,"time":0},
      {"process":1,"type":"info","f":"read","key":"x","value":5,"time":1},
      {"process":2,"type":"invoke","f":"swap","key":"x","value":7,"time":2},
      {"process":2,"type":"info","f":"swap","key":"x","value":9,"time":3},
      {"process":3,"type":"invoke","f":"fetch-add","key":"y","value":1,"time":2},
      {"process":3,"type":"info","f":"fetch-add","key":"y","value":4,"time":3}]"#;
    let h = parse_history(text, &ParseOptions::lenient()).unwrap();
    assert_eq!(h.ops.len(), 3);
    assert!(h.ops.iter().all(|o| o.is_pending()));
    assert_eq!(h.ops[0].op, Op::Read { observed: None });
    assert!(matches!(h.ops[1].op, Op::Swap { observed: None, .. }));
    assert!(matches!(h.ops[2].op, Op::FetchAdd { observed: None, .. }));
}

#[test]
fn mutation_gap_a_failed_operation_did_not_happen() {
    // `fail` = certainly not applied: the write is dropped, so the read of 0
    // is consistent with the initial value.
    let text = r#"[{"process":1,"type":"invoke","f":"write","key":"x","value":3,"time":0},
      {"process":1,"type":"fail","f":"write","key":"x","value":3,"time":1},
      {"process":2,"type":"invoke","f":"read","key":"x","value":null,"time":2},
      {"process":2,"type":"ok","f":"read","key":"x","value":0,"time":3}]"#;
    let h = parse_history(text, &ParseOptions::lenient()).unwrap();
    assert_eq!((h.ops.len(), h.failed), (1, 1));
    assert_eq!(cli(&["--initial", "0"], text).0, 0);
}

#[test]
fn mutation_gap_the_witness_validator_checks_real_time() {
    let ops = vec![Operation::write(0, "x", 1, 0, 1), Operation::write(1, "x", 2, 5, 6)];
    let cfg = Config::default().with_initial_value(0);
    let backwards = Linearization { order: vec![1, 0], initial_values: Default::default() };
    assert_eq!(
        validate_linearization(&ops, &backwards, &cfg),
        Err(WitnessError::RealTime { earlier: 1, later: 0 })
    );
    let forwards = Linearization { order: vec![0, 1], initial_values: Default::default() };
    assert_eq!(validate_linearization(&ops, &forwards, &cfg), Ok(()));
    // And the register semantics.
    let reads = vec![Operation::write(0, "x", 1, 0, 1), Operation::read(1, "x", 2, 5, 6)];
    let w = Linearization { order: vec![0, 1], initial_values: Default::default() };
    assert_eq!(validate_linearization(&reads, &w, &cfg), Err(WitnessError::Illegal { op: 1, content: 1 }));
}
