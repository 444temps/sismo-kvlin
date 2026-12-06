//! P0 regressions (SISMO stabilization, first delivery): malformed input must
//! yield a positioned error, never a panic; an invalid simulator
//! configuration must be refused explicitly, never run as another experiment.
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

use kvlin::sim::{simulate, try_simulate, Mix, SimConfig, MAX_CLIENTS, MAX_OPS};
use kvlin::*;

fn syntax(text: &str) -> SyntaxError {
    match parse_document(text, 64) {
        Err(e) => e,
        Ok(v) => panic!("{text:?} parsed as {v:?}"),
    }
}

// -- STAB-02: invalid escapes before multi-byte characters ------------------

#[test]
fn json_invalid_escape_before_a_two_byte_character() {
    // Invalid JSON, valid UTF-8: the exact case of the mission brief.
    let e = syntax("\"\\é\"");
    assert_eq!(e.format, "JSON");
    assert_eq!((e.line, e.column), (1, 3), "{e}");
    assert!(e.message.contains("escape"), "{e}");
}

#[test]
fn byte_offsets_and_character_columns_are_distinct() {
    let e = syntax("\"\\é\"");
    assert_eq!((e.column, e.byte_offset()), (3, 2));
    assert_eq!(e.message, "invalid escape `\\é`");
    let e = syntax("[\"😀中\", \"\\x\"]");
    assert_eq!((e.column, e.byte_offset()), (10, 14), "{e}");
}

#[test]
fn edn_invalid_escape_before_a_two_byte_character() {
    // Not JSON (a missing comma), so the EDN reader gets further and reports.
    let e = syntax("[\"a\" \"\\é\"]");
    assert_eq!(e.format, "EDN");
    assert_eq!((e.line, e.column), (1, 8), "{e}");
    let e = syntax("{:k \"\\é\"}");
    assert_eq!(e.format, "EDN");
    assert_eq!((e.line, e.column), (1, 7), "{e}");
}

#[test]
fn invalid_escapes_before_other_multi_byte_characters() {
    // Three bytes (CJK), four bytes (outside the BMP), a lone combining mark.
    for (text, column) in [("\"\\中\"", 3), ("\"\\😀\"", 3), ("\"\\\u{301}\"", 3), ("\"e\u{301}\\q\"", 5)] {
        let e = syntax(text);
        assert_eq!((e.line, e.column), (1, column), "{text:?}: {e}");
    }
    for text in ["[\"a\" \"\\中\"]", "[\"a\" \"\\😀\"]", "[\"a\" \"\\\u{301}\"]"] {
        let e = syntax(text);
        assert_eq!(e.format, "EDN", "{text:?}: {e}");
    }
}

#[test]
fn truncated_strings_and_unicode_escapes_are_errors() {
    for text in [
        "\"\\",
        "\"é\\",
        "\"é",
        "\"\\u",
        "\"\\u12",
        "\"\\u12é\"",
        "\"\\u1é\"",
        "\"\\ud83d\\é\"",
        "\"\\ud83d\\u12\"",
        "\"\\ud83d\\uDé\"",
        "[\"a\" \"\\u1é\"]",
        "[\"a\" \"é\\",
    ] {
        let e = syntax(text);
        assert_eq!(e.line, 1, "{text:?}: {e}");
    }
}

#[test]
fn positions_count_characters_on_the_right_line() {
    // `tru` starts on line 2 after a two-byte character.
    let e = syntax("{\n  \"é\": tru\n}");
    assert_eq!((e.line, e.column), (2, 8), "{e}");
    let e = syntax("[\"😀\",\n\"\\é\"]");
    assert_eq!((e.line, e.column), (2, 3), "{e}");
}

#[test]
fn history_readers_report_the_syntax_error() {
    let text = "[{\"client\": 0, \"type\": \"write\", \"key\": \"\\é\", \"val\": 1, \"start\": 0, \"end\": 1}]";
    assert!(matches!(parse_events(text), Err(ParseError::Syntax(_))));
    assert!(matches!(parse_history(text, &ParseOptions::lenient()), Err(ParseError::Syntax(_))));
    let edn = "{:type :invoke, :f :write, :value \"\\é\", :process 0, :time 1}";
    assert!(matches!(parse_history(edn, &ParseOptions::lenient()), Err(ParseError::Syntax(_))));
}

#[test]
fn valid_multi_byte_content_still_parses() {
    let v = parse_document("{\"clé\": \"😀\\u00e9\\n\", \"e\u{301}\": [1, -2]}", 8).unwrap();
    assert_eq!(v.len(), 1);
    let v = parse_document("{:clé \"😀\\u00e9\"} [\\é]", 8).unwrap();
    assert_eq!(v.len(), 2);
}

#[test]
fn multi_byte_garbage_never_panics() {
    // `parser::garbage_never_panics` mutates bytes of ASCII documents with an
    // ASCII alphabet: it can never put a multi-byte character after a
    // backslash. This one mutates characters, so every document stays valid
    // UTF-8, with an alphabet that mixes syntax and multi-byte characters.
    let seeds = [
        r#"[{"client": 0, "type": "write", "key": "clé", "val": "😀", "start": 0, "end": 1}]"#,
        r#"{:type :invoke, :f :write, :value "中é", :process 0, :time 1} {:type :ok, :f :write, :value "中é", :process 0, :time 2}"#,
    ];
    let alphabet = ['\\', '"', '{', '}', '[', ']', ':', ',', ' ', '\n', 'u', '0', 'é', '中', '😀', '\u{301}', '\u{0}', '\u{7f}'];
    let mut rng = kvlin::sim::Rng::new(11);
    for base in seeds {
        for _ in 0..4000 {
            let mut c: Vec<char> = base.chars().collect();
            for _ in 0..1 + rng.below(4) {
                let i = rng.below(c.len() as u64) as usize;
                let a = alphabet[rng.below(alphabet.len() as u64) as usize];
                match rng.below(3) {
                    0 => c[i] = a,
                    1 => {
                        c.remove(i);
                    }
                    _ => c.insert(i, a),
                }
            }
            let text: String = c.into_iter().collect();
            if let Err(e) = parse_document(&text, 64) {
                assert!(text.is_char_boundary(e.byte_offset()), "{text:?}: {e}");
            }
            let _ = parse_history(&text, &ParseOptions::lenient());
            let _ = parse_history(&text, &ParseOptions::strict());
        }
    }
}

// -- DEF-10: integers in floating-point notation ------------------------------

#[test]
fn rounded_float_literals_never_decide_the_verdict() {
    // 2^53 + 1, written once as an integer and once as a float: the float
    // reads as 2^53, and the correct history used to be "not linearizable".
    for read in ["9007199254740993.0", "9.007199254740993e15", "1.00000000000000001e17"] {
        let write = if read.ends_with("e17") { "100000000000000001" } else { "9007199254740993" };
        let text = format!(
            r#"[{{"client": 0, "type": "write", "key": "x", "val": {write}, "start": 0, "end": 1}},
                {{"client": 1, "type": "read",  "key": "x", "val": {read}, "start": 2, "end": 3}}]"#
        );
        for opts in [ParseOptions::strict(), ParseOptions::lenient()] {
            match parse_history(&text, &opts) {
                Err(ParseError::Event { index: 1, message }) => assert!(message.contains("2^53"), "{message}"),
                other => panic!("{read}: {other:?}"),
            }
        }
    }
    // Deltas and timestamps too.
    let delta = r#"[{"client": 0, "type": "fetch-add", "key": "x", "delta": 1e16, "start": 0, "end": 1}]"#;
    assert!(matches!(parse_events(delta), Err(ParseError::Event { index: 0, .. })));
    let time = r#"[{"client": 0, "type": "write", "key": "x", "val": 1, "start": 1e18, "end": 1e18}]"#;
    assert!(matches!(parse_events(time), Err(ParseError::Event { index: 0, .. })));
}

#[test]
fn exact_float_literals_still_read_as_integers() {
    let text = r#"[{"client": 0, "type": "write", "key": "x", "val": 1.0, "start": 0, "end": 1e3},
                   {"client": 1, "type": "read",  "key": "x", "val": 1, "start": 1001.0, "end": 1002},
                   {"client": 2, "type": "fetch-add", "key": "y", "delta": 2.0, "start": 0, "end": 1},
                   {"client": 3, "type": "write", "key": "z", "val": 9007199254740991.0, "start": 0, "end": 1}]"#;
    let ops = parse_events(text).unwrap();
    assert_eq!(ops[0], Operation::write(0, "x", 1, 0, 1000));
    assert_eq!(ops[1], Operation::read(1, "x", 1, 1001, 1002));
    assert_eq!(ops[3], Operation::write(3, "z", (1 << 53) - 1, 0, 1));
    assert!(check_linearizability(&ops).is_linearizable());
    // A non-integral value stays an opaque value, distinct from integers.
    let h = parse_history(
        r#"[{"client": 0, "type": "write", "key": "x", "val": 1.5, "start": 0, "end": 1},
            {"client": 1, "type": "read",  "key": "x", "val": 1.5, "start": 2, "end": 3}]"#,
        &ParseOptions::strict(),
    )
    .unwrap();
    assert_eq!(h.value_names, Some(vec!["1.5".to_string()]));
}

// -- DEF-09: duplicate keys ---------------------------------------------------

#[test]
fn duplicate_keys_that_disagree_are_refused() {
    let dup = |fields: &str| format!(r#"[{{"client": 0, {fields}, "start": 0, "end": 1}}]"#);
    for fields in [
        r#""type": "read", "key": "x", "val": 1, "val": 2"#,
        r#""type": "write", "key": "x", "key": "y", "val": 1"#,
        r#""type": "write", "key": "x", "val": 1, "client": 1"#,
        r#""type": "cas", "key": "x", "value": [1, 2], "ok": true, "ok": false"#,
    ] {
        for opts in [ParseOptions::strict(), ParseOptions::lenient()] {
            let got = parse_history(&dup(fields), &opts);
            assert!(matches!(got, Err(ParseError::ConflictingFields { index: 0, .. })), "{fields}: {got:?}");
        }
    }
    // Repeating a key with the same value is harmless.
    let same = dup(r#""type": "write", "key": "x", "val": 1, "val": 1"#);
    assert_eq!(parse_events(&same).unwrap(), vec![Operation::write(0, "x", 1, 0, 1)]);
    // EDN maps too.
    let edn = "{:type :invoke, :f :write, :value 1, :value 2, :process 0, :time 1}";
    assert!(matches!(parse_history(edn, &ParseOptions::lenient()), Err(ParseError::ConflictingFields { .. })));
}

// -- DEF-19: trace content printed by the CLI ---------------------------------

#[test]
fn cli_escapes_control_characters_from_the_trace() {
    let text = r#"[{"client": 0, "type": "write", "key": "a\u001b[31mred", "val": 1, "start": 0, "end": 1},
                   {"client": 1, "type": "read",  "key": "a\u001b[31mred", "val": 2, "start": 2, "end": 3}]"#;
    let (code, out, _) = cli(text, &[]);
    assert_eq!(code, 1);
    assert!(!out.contains('\u{1b}'), "{out:?}");
    assert!(out.contains("a\\u{1b}[31mred"), "{out}");
}

// -- STAB-02: negative-time shift at the edge of i128 -----------------------

#[test]
fn shifting_extreme_negative_times_is_refused_not_wrapped() {
    // Shifting by -i128::MIN does not fit; it used to wrap and silently keep
    // the timestamps modulo 2^64.
    let text = r#"[
        {"client": 0, "type": "write", "key": "x", "val": 1, "start": -170141183460469231731687303715884105728, "end": 0},
        {"client": 1, "type": "read",  "key": "x", "val": 1, "start": 5, "end": 6}
    ]"#;
    let got = parse_history(text, &ParseOptions::lenient());
    assert!(got.is_err(), "{got:?}");
}

// -- STAB-03: simulator configuration ---------------------------------------

fn zero_mix() -> Mix {
    Mix { read: 0, write: 0, cas: 0, swap: 0, fetch_add: 0 }
}

#[test]
#[should_panic(expected = "invalid simulator configuration")]
fn simulating_with_all_weights_zero_is_a_configuration_error() {
    simulate(1, &SimConfig { mix: zero_mix(), ..SimConfig::default() });
}

#[test]
#[should_panic(expected = "invalid simulator configuration")]
fn simulating_with_an_unbounded_think_time_is_a_configuration_error() {
    simulate(1, &SimConfig { max_think: u64::MAX, ..SimConfig::default() });
}

#[test]
#[should_panic(expected = "invalid simulator configuration")]
fn simulating_with_a_zero_probability_denominator_is_a_configuration_error() {
    simulate(1, &SimConfig { lost_response: (1, 0), ..SimConfig::default() });
}

#[test]
fn every_invalid_field_is_named() {
    let d = SimConfig::default;
    let cases: Vec<(SimConfig, &str)> = vec![
        (SimConfig { clients: 0, ..d() }, "clients"),
        (SimConfig { clients: MAX_CLIENTS + 1, ..d() }, "clients"),
        (SimConfig { keys: 0, ..d() }, "keys"),
        (SimConfig { ops: MAX_OPS + 1, ..d() }, "ops"),
        (SimConfig { values: 0, ..d() }, "values"),
        (SimConfig { mix: zero_mix(), ..d() }, "mix"),
        (SimConfig { max_latency: 0, ..d() }, "max_latency"),
        (SimConfig { max_think: 0, ..d() }, "max_think"),
        (SimConfig { lost_response: (0, 0), ..d() }, "lost_response"),
        (SimConfig { lost_response: (3, 2), ..d() }, "lost_response"),
        (SimConfig { unrecorded: (1, 0), ..d() }, "unrecorded"),
        (SimConfig { max_think: u64::MAX, ..d() }, "max_think, clock_skew"),
        (SimConfig { max_latency: u64::MAX / 4, ..d() }, "max_latency"),
        (SimConfig { clock_skew: 1 << 63, ..d() }, "clock_skew"),
        (SimConfig { ops: 1 << 20, clients: 1, max_latency: 1 << 44, ..d() }, "ops"),
        (SimConfig { unique_writes: true, initial: u64::MAX - 1_000_000, ..d() }, "initial"),
    ];
    for (cfg, field) in cases {
        let e = cfg.validate().unwrap_err();
        assert!(e.field.contains(field), "{field}: {e}");
        assert!(e.to_string().starts_with("invalid simulator configuration"), "{e}");
        assert_eq!(try_simulate(7, &cfg).unwrap_err(), e);
    }
}

#[test]
fn configurations_at_the_limits_run() {
    let d = SimConfig::default;
    // Zero operations, a mix with one kind, certain loss, the largest clock
    // offset that keeps every timestamp below PENDING.
    for cfg in [
        SimConfig { ops: 0, ..d() },
        SimConfig { mix: Mix { read: 0, write: 0, cas: 0, swap: 0, fetch_add: u32::MAX }, ..d() },
        SimConfig { mix: Mix { read: u32::MAX, write: u32::MAX, cas: u32::MAX, swap: 0, fetch_add: 0 }, ..d() },
        SimConfig { lost_response: (1, 1), unrecorded: (1, 1), ..d() },
        SimConfig { clients: 1, ops: 10, max_latency: 1, max_think: 1, clock_skew: (u64::MAX - 64) / 2, ..d() },
        SimConfig { unique_writes: true, initial: u64::MAX - 1_000_000 - 100, ..d() },
    ] {
        cfg.validate().unwrap_or_else(|e| panic!("{cfg:?}: {e}"));
        let sim = try_simulate(3, &cfg).unwrap();
        assert_eq!(sim.ops.len(), cfg.ops);
        assert!(sim.ops.iter().all(|o| o.start < PENDING), "{cfg:?}");
        // Without lost responses, no completed operation may look pending
        // (a response time offset onto u64::MAX would).
        if cfg.lost_response.0 == 0 {
            assert!(sim.ops.iter().all(|o| o.end != PENDING), "{cfg:?}");
        }
    }
}

fn fnv(s: &str, mut h: u64) -> u64 {
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h
}

#[test]
fn validation_leaves_valid_simulations_unchanged() {
    // Fingerprint of 100 histories, computed with the unmodified kvlin 1.1.0
    // (journaux/11-empreinte-simulateur.log): validation changed no draw.
    let d = SimConfig::default;
    let cfgs = [
        d(),
        SimConfig {
            clients: 7,
            keys: 3,
            ops: 500,
            values: 4,
            mix: Mix::all(),
            lost_response: (1, 4),
            unrecorded: (1, 3),
            clock_skew: 5,
            max_latency: 30,
            ..d()
        },
        SimConfig {
            clients: 9,
            ops: 400,
            unique_writes: true,
            mix: Mix { read: 2, write: 1, cas: 3, swap: 1, fetch_add: 0 },
            lost_response: (1, 6),
            initial: 42,
            ..d()
        },
        SimConfig { clients: 3, ops: 200, mix: Mix { read: 1, write: 0, cas: 0, swap: 0, fetch_add: 2 }, max_think: 1, ..d() },
    ];
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for c in &cfgs {
        for seed in 0..25 {
            let s = simulate(seed, c);
            h = fnv(&format!("{:?}{:?}", s.ops, s.truth), h);
        }
    }
    assert_eq!(h, 0xe93e_d0bf_d278_873d);
}

#[test]
fn valid_configurations_give_the_same_history_through_both_entry_points() {
    let cfg = SimConfig { clients: 5, ops: 300, mix: Mix::all(), lost_response: (1, 5), clock_skew: 3, ..SimConfig::default() };
    for seed in 0..20 {
        let a = simulate(seed, &cfg);
        let b = try_simulate(seed, &cfg).unwrap();
        assert_eq!(a.ops, b.ops);
        assert_eq!(a.truth, b.truth);
    }
}

// -- STAB-04: budgets too long to represent ---------------------------------

#[test]
fn an_unrepresentable_timeout_is_capped_not_an_error() {
    let ops = vec![Operation::write(0, "x", 1, 0, 1), Operation::read(1, "x", 1, 2, 3)];
    for t in [Duration::MAX, MAX_BUDGET, MAX_BUDGET + Duration::from_secs(1)] {
        let cfg = Config { timeout: Some(t), minimize_timeout: Some(t), ..Config::default() };
        assert!(check_linearizability_with(&ops, &cfg).is_linearizable());
    }
    let stale = vec![Operation::write(0, "x", 1, 0, 1), Operation::read(1, "x", 2, 2, 3)];
    let cfg = Config { timeout: Some(Duration::MAX), minimize_timeout: Some(Duration::MAX), ..Config::default() };
    assert_eq!(check_linearizability_with(&stale, &cfg).conflict(), Some(&[0usize, 1][..]));
}

// -- CLI: exit statuses -------------------------------------------------------

fn cli(input: &str, args: &[&str]) -> (i32, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_kvlin"))
        .args(args)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the kvlin binary runs");
    child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn cli_reports_the_utf8_case_as_unreadable_input() {
    let (code, _, err) = cli("\"\\é\"", &[]);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("JSON syntax error at line 1, column 3: invalid escape `\\é`"), "{err}");
    assert!(!err.contains("panicked"), "{err}");
}

#[test]
fn cli_exit_statuses_are_unchanged() {
    let ok = r#"[{"client": 0, "type": "write", "key": "x", "val": 1, "start": 0, "end": 1},
                 {"client": 1, "type": "read",  "key": "x", "val": 1, "start": 2, "end": 3}]"#;
    let stale = r#"[{"client": 0, "type": "write", "key": "x", "val": 1, "start": 0, "end": 1},
                    {"client": 1, "type": "read",  "key": "x", "val": 2, "start": 2, "end": 3}]"#;
    assert_eq!(cli(ok, &["--quiet"]).0, 0);
    assert_eq!(cli(stale, &["--quiet"]).0, 1);
    assert_eq!(cli("[1, 2", &["--quiet"]).0, 3);
    assert_eq!(cli(ok, &["--no-such-flag"]).0, 3);
}

// -- DEF-25: `--initial` with interned values ---------------------------------

const INTERNED: &str = r#"[{"client": 1, "type": "write", "key": "y", "val": "s", "start": 0, "end": 1},
                           {"client": 0, "type": "read",  "key": "x", "val": 0,   "start": 2, "end": 3}]"#;
const INTERNED_REORDERED: &str = r#"[{"client": 0, "type": "read",  "key": "x", "val": 0,   "start": 2, "end": 3},
                                     {"client": 1, "type": "write", "key": "y", "val": "s", "start": 0, "end": 1}]"#;

#[test]
fn an_initial_value_means_the_value_whatever_the_interning_order() {
    // One string value interns every value, in order of appearance: an
    // initial 0 used to mean "the first value interned", so the verdict
    // depended on the order of the lines.
    for text in [INTERNED, INTERNED_REORDERED] {
        let h = parse_history(text, &ParseOptions::lenient()).unwrap();
        assert!(h.value_names.is_some());
        let cfg = Config::default().with_initial_value(h.value_id(0));
        assert!(check_linearizability_with(&h.ops, &cfg).is_linearizable(), "{text}");
        // A value the history never mentions is distinct from all of them.
        let cfg = Config::default().with_initial_value(h.value_id(7));
        assert!(matches!(check_linearizability_with(&h.ops, &cfg), Linearizability::Invalid(_)), "{text}");
        assert_eq!(h.value_text(h.value_id(0)), "0");
    }
    // Integer histories are not interned: ids are the values themselves.
    let h = parse_history(r#"[{"client": 0, "type": "read", "key": "x", "val": 5, "start": 0, "end": 1}]"#, &ParseOptions::lenient())
        .unwrap();
    assert_eq!((h.value_id(5), h.value_text(5)), (5, "5".to_string()));
}

#[test]
fn cli_initial_value_and_diagnostics_use_the_log_values() {
    assert_eq!(cli(INTERNED, &["--initial", "0", "--quiet"]).0, 0);
    assert_eq!(cli(INTERNED_REORDERED, &["--initial", "0", "--quiet"]).0, 0);
    let stale = r#"[{"client": 1, "type": "write", "key": "y", "val": "s", "start": 0, "end": 1},
                    {"client": 0, "type": "read",  "key": "x", "val": 7,   "start": 2, "end": 3}]"#;
    let (code, out, _) = cli(stale, &["--initial", "0"]);
    assert_eq!(code, 1, "{out}");
    // The conflict shows the value the log recorded, not an interned id.
    assert!(out.contains("read -> 7"), "{out}");
}
