//! A verification job end to end: read a log, decide it, and describe the
//! result, as text for people and as the `sismo.verdict.v1` JSON envelope for
//! programs (`docs/format-sortie-json.md`). The command line is a thin layer
//! over [`run`], [`to_text`] and [`to_json`].
//!
//! A job has one of six outcomes ([`JobStatus`]), each with its exit status:
//! accepted (0), violation (1), inconclusive (2), invalid input (3),
//! unsupported (3), internal error (4). The rules that matter:
//!
//! * a budget that ran out is never an acceptance;
//! * a violation proven on one key is reported even when other keys were
//!   undecided or could not be verified (keys are independent);
//! * keys touched by an event of unknown meaning
//!   ([`ParsedHistory::unsupported_keys`]) are left out, never decided; a job
//!   with such keys and no violation is `unsupported`, not accepted;
//! * a log with no operation to verify is invalid input, not an acceptance;
//! * an acceptance that relies on repairs which weaken the constraints (see
//!   [`anomaly_effect`]) says so.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

use crate::check::{
    check_report_with_witness, validate_linearization, Config, Engine, InitialState, KeyVerdict, Linearizability,
    Linearization, LocalMinimality, Minimality, Minimize, Report,
};
use crate::history::{parse_history_as, Anomaly, FailedCas, NullRead, ParseError, ParseOptions, ParsedHistory};
use crate::model::{Op, Operation};
use crate::value::{InputFormat, Value};

/// Schema identifier of the JSON envelope.
pub const SCHEMA: &str = "sismo.verdict.v1";

/// What a job is asked to do. The default reads leniently
/// ([`ParseOptions::lenient`]) and decides with [`Config::default`].
#[derive(Debug, Clone, Default)]
pub struct JobConfig {
    /// How to read the log.
    pub parse: ParseOptions,
    /// How to decide it. `check.initial` is ignored when `initial` is given.
    pub check: Config,
    /// Impose the document syntax (`None`: JSON, then EDN).
    pub input_format: Option<InputFormat>,
    /// Initial content of every register, as a literal of the log (an
    /// integer, a string...), translated with [`ParsedHistory::value_id_of`].
    pub initial: Option<Value>,
    /// Return a witness when the history is linearizable.
    pub witness: bool,
    /// Accept a log with no operation to verify (otherwise: invalid input).
    pub allow_empty: bool,
}

/// The outcome of a job, with its exit status.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobStatus {
    /// Every key was verified and is linearizable.
    Accepted,
    /// Some key is proven not linearizable.
    Violation,
    /// No violation was found, but the budget did not allow to decide some
    /// key. Never an acceptance.
    Inconclusive,
    /// The log could not be read, had nothing to verify, or the arguments
    /// were invalid.
    InvalidInput,
    /// The log uses operations the model does not cover (some keys could not
    /// be verified, or the whole log), and no violation was found elsewhere.
    Unsupported,
    /// A defect of kvlin: never a verdict on the history.
    InternalError,
}

impl JobStatus {
    /// Exit status of the command line.
    pub fn exit_code(self) -> u8 {
        match self {
            JobStatus::Accepted => 0,
            JobStatus::Violation => 1,
            JobStatus::Inconclusive => 2,
            JobStatus::InvalidInput | JobStatus::Unsupported => 3,
            JobStatus::InternalError => 4,
        }
    }

    /// Name in the JSON envelope.
    pub fn as_str(self) -> &'static str {
        match self {
            JobStatus::Accepted => "accepted",
            JobStatus::Violation => "violation",
            JobStatus::Inconclusive => "inconclusive",
            JobStatus::InvalidInput => "invalid_input",
            JobStatus::Unsupported => "unsupported",
            JobStatus::InternalError => "internal_error",
        }
    }
}

/// What a job found. Indices (counterexample, local core, witness) refer to
/// `history.ops`, whatever was left out.
#[derive(Debug, Clone)]
pub struct JobResult {
    /// The outcome.
    pub status: JobStatus,
    /// The parsed log, unless it could not be read.
    pub history: Option<ParsedHistory>,
    /// The decision over the verified keys.
    pub report: Option<Report>,
    /// A witness for the whole history (only when accepted and asked for),
    /// validated by [`validate_linearization`] before being returned.
    pub witness: Option<Linearization>,
    /// Why no witness is returned although one was asked for.
    pub witness_note: Option<String>,
    /// Operations left out because their key cannot be verified.
    pub excluded_ops: usize,
    /// The initial value the decision used, as `history.ops` represents it.
    pub initial: Option<u64>,
    /// Why the job could not decide anything.
    pub error: Option<JobError>,
    /// Time spent reading the log.
    pub parse_time: Duration,
    /// Time spent deciding (verification, minimization, witness).
    pub check_time: Duration,
}

/// An input or argument error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobError {
    /// Stable name: `syntax`, `event`, `unsupported_operation`,
    /// `non_integer_arithmetic`, `empty`, `initial_value`, `arguments`,
    /// `io`, `internal`.
    pub kind: &'static str,
    /// Human-readable message.
    pub message: String,
}

impl JobResult {
    fn failed(status: JobStatus, kind: &'static str, message: String) -> JobResult {
        JobResult {
            status,
            history: None,
            report: None,
            witness: None,
            witness_note: None,
            excluded_ops: 0,
            initial: None,
            error: Some(JobError { kind, message }),
            parse_time: Duration::ZERO,
            check_time: Duration::ZERO,
        }
    }

    /// A result for an error that happened before the job ran (arguments,
    /// unreadable file).
    pub fn input_error(kind: &'static str, message: String) -> JobResult {
        JobResult::failed(JobStatus::InvalidInput, kind, message)
    }

    /// A result for a defect of kvlin.
    pub fn internal_error(message: String) -> JobResult {
        JobResult::failed(JobStatus::InternalError, "internal", message)
    }

    /// Did some repair of the log weaken the constraints (see
    /// [`anomaly_effect`])?
    pub fn assumptions_weakened(&self) -> bool {
        self.history.as_ref().is_some_and(|h| h.anomalies.iter().any(|a| anomaly_effect(a) == "weakens"))
    }
}

/// What a repaired irregularity does to the verdict:
///
/// * `weakens`: constraints were removed (a reversed interval replaced by its
///   hull, an operation without response made pending, an invocation time
///   unknown): no violation is invented, but one may be hidden;
/// * `neutral`: no effect on what is checked (times shifted, nemesis events);
/// * `key_unsupported`: the event's key is not verified at all;
/// * `ignored`: something that cannot be an operation was skipped.
pub fn anomaly_effect(a: &Anomaly) -> &'static str {
    match a {
        Anomaly::ReversedInterval { .. }
        | Anomaly::DuplicateInvoke { .. }
        | Anomaly::OrphanCompletion { .. }
        | Anomaly::MissingResponse { .. } => "weakens",
        Anomaly::UnknownFunction { .. } => "key_unsupported",
        Anomaly::OverlappingClientOps { .. } | Anomaly::NegativeTimesShifted { .. } => "neutral",
        Anomaly::Ignored { reason, .. } if reason == "nemesis event" => "neutral",
        Anomaly::MissingProcess { .. } | Anomaly::Ignored { .. } => "ignored",
    }
}

fn parse_error_kind(e: &ParseError) -> (JobStatus, &'static str) {
    match e {
        ParseError::Syntax(_) | ParseError::NotAnEventList => (JobStatus::InvalidInput, "syntax"),
        ParseError::UnknownOpType { .. } => (JobStatus::Unsupported, "unsupported_operation"),
        ParseError::NonIntegerArithmetic { .. } => (JobStatus::Unsupported, "non_integer_arithmetic"),
        _ => (JobStatus::InvalidInput, "event"),
    }
}

/// Runs a job on the text of a log.
pub fn run(text: &str, cfg: &JobConfig) -> JobResult {
    let t0 = Instant::now();
    let history = match parse_history_as(text, &cfg.parse, cfg.input_format) {
        Ok(h) => h,
        Err(e) => {
            let (status, kind) = parse_error_kind(&e);
            let mut r = JobResult::failed(status, kind, e.to_string());
            r.parse_time = t0.elapsed();
            return r;
        }
    };
    let parse_time = t0.elapsed();
    let mut check = cfg.check.clone();
    let mut initial = None;
    if let Some(lit) = &cfg.initial {
        match history.value_id_of(lit) {
            Some(v) => {
                check.initial = InitialState::Known(v);
                initial = Some(v);
            }
            None => {
                let mut r = JobResult::failed(
                    JobStatus::InvalidInput,
                    "initial_value",
                    format!("initial value {} cannot be a register value of this log", lit.canonical()),
                );
                r.history = Some(history);
                r.parse_time = parse_time;
                return r;
            }
        }
    } else if let InitialState::Known(v) = check.initial {
        initial = Some(v);
    }

    // Keys that cannot be verified are left out; the others keep their
    // indices through `kept`.
    let unsupported = &history.unsupported_keys;
    let kept: Vec<usize> =
        (0..history.ops.len()).filter(|&i| unsupported.binary_search(&history.ops[i].key).is_err()).collect();
    let excluded_ops = history.ops.len() - kept.len();
    let mut result = JobResult {
        status: JobStatus::Accepted,
        history: None,
        report: None,
        witness: None,
        witness_note: None,
        excluded_ops,
        initial,
        error: None,
        parse_time,
        check_time: Duration::ZERO,
    };
    // Nothing to verify: no operation was understood (an empty log, or only
    // events of unknown meaning). A log whose operations all failed (`fail`:
    // certainly without effect) is understood, and trivially linearizable.
    if kept.is_empty() && !cfg.allow_empty && (history.failed == 0 || !unsupported.is_empty()) {
        result.status = if unsupported.is_empty() { JobStatus::InvalidInput } else { JobStatus::Unsupported };
        let what = if unsupported.is_empty() {
            format!("no operation to verify ({} events read)", history.events)
        } else {
            format!(
                "no key can be verified: every key is touched by an operation kvlin does not model ({})",
                unsupported.join(", ")
            )
        };
        result.error = Some(JobError {
            kind: if unsupported.is_empty() { "empty" } else { "unsupported_operation" },
            message: what,
        });
        result.history = Some(history);
        return result;
    }

    let t1 = Instant::now();
    let sub: Vec<Operation>;
    let ops: &[Operation] = if excluded_ops == 0 {
        &history.ops
    } else {
        sub = kept.iter().map(|&i| history.ops[i].clone()).collect();
        &sub
    };
    let (mut report, witness) = check_report_with_witness(ops, &check);
    if excluded_ops > 0 {
        remap(&mut report, &kept);
    }
    result.status = match &report.verdict {
        Linearizability::Invalid(_) => JobStatus::Violation,
        _ if !unsupported.is_empty() => JobStatus::Unsupported,
        Linearizability::Inconclusive(_) => JobStatus::Inconclusive,
        Linearizability::Linearizable => JobStatus::Accepted,
    };
    if cfg.witness {
        match (&result.status, witness) {
            (JobStatus::Accepted, Some(w)) => match validate_linearization(&history.ops, &w, &check) {
                Ok(()) => result.witness = Some(w),
                Err(e) => {
                    // The engine produced a witness its own validator
                    // rejects: a defect of kvlin, never a verdict.
                    result.status = JobStatus::InternalError;
                    result.error = Some(JobError { kind: "internal", message: format!("witness rejected: {e}") });
                }
            },
            (JobStatus::Accepted, None) => result.witness_note = Some("no witness was produced".into()),
            _ => result.witness_note = Some("a witness exists only for an accepted history".into()),
        }
    }
    result.check_time = t1.elapsed();
    result.report = Some(report);
    result.history = Some(history);
    result
}

/// Rewrites the indices of a report computed on `ops[kept]` into indices of
/// `ops`.
fn remap(report: &mut Report, kept: &[usize]) {
    if let Linearizability::Invalid(c) = &mut report.verdict {
        c.ops.iter_mut().for_each(|i| *i = kept[*i]);
        if let Some(l) = &mut c.local {
            l.ops.iter_mut().for_each(|i| *i = kept[*i]);
            l.relaxed.iter_mut().for_each(|i| *i = kept[*i]);
        }
    }
}

// ===========================================================================
// Describing operations
// ===========================================================================

/// An operation as text, with register values as the log wrote them and the
/// control characters a log may carry (terminal escapes) escaped.
pub fn op_text(op: &Operation, history: &ParsedHistory) -> String {
    let v = |x: u64| history.value_text(x);
    let obs = |o: Option<u64>| o.map_or_else(|| "?".to_string(), v);
    let what = match op.op {
        Op::Read { observed } => format!("read -> {}", obs(observed)),
        Op::Write { value } => format!("write({})", v(value)),
        Op::Cas { expected, new, outcome } => {
            let o = match outcome {
                Some(true) => "ok",
                Some(false) => "mismatch",
                None => "?",
            };
            format!("cas({} -> {}) -> {o}", v(expected), v(new))
        }
        Op::Swap { new, observed } => format!("swap({}) -> {}", v(new), obs(observed)),
        Op::FetchAdd { delta, observed } => format!("fetch_add({}) -> {}", delta as i64, obs(observed)),
    };
    let end = if op.is_pending() { "pending".to_string() } else { op.end.to_string() };
    escape_controls(&format!("{}: {} [{}, {}]", op.key, what, op.start, end))
}

fn escape_controls(text: &str) -> String {
    if !text.chars().any(char::is_control) {
        return text.to_string();
    }
    text.chars().map(|c| if c.is_control() { c.escape_debug().to_string() } else { c.to_string() }).collect()
}

/// Where operation `i` came from: the record's own identifier when it has
/// one, otherwise its position in the event list; and the process.
pub fn origin_text(i: usize, history: &ParsedHistory) -> String {
    let Some(o) = history.origins.get(i) else { return String::new() };
    let at = match &o.id {
        Some(id) => format!("id {}", escape_controls(id)),
        None => format!("event {}", o.event),
    };
    match &o.process {
        Some(p) => format!("{at}, process {}", escape_controls(p)),
        None => at,
    }
}

/// `index (origin): operation`.
pub fn op_line(i: usize, history: &ParsedHistory) -> String {
    format!("{i} ({}): {}", origin_text(i, history), op_text(&history.ops[i], history))
}

/// What a conflict of this minimality proves, in full.
pub fn minimality_statement(m: Minimality) -> &'static str {
    match m {
        Minimality::Unminimized => {
            "not linearizable on its own; size not certified (minimization off or out of budget)"
        }
        Minimality::OneMinimal => {
            "not linearizable on its own; 1-minimal among source-closed sets: removing any one operation, \
             then every observation left without a possible source, makes it linearizable"
        }
        Minimality::SubsetMinimal => {
            "not linearizable on its own; subset-minimal among source-closed sets: every proper source-closed \
             subset is linearizable (a subset that keeps an observation without its sources may not be), and \
             no smaller source-closed conflict exists inside it"
        }
    }
}

fn local_statement(m: LocalMinimality) -> &'static str {
    match m {
        LocalMinimality::AsFound => "as found (size not certified)",
        LocalMinimality::OneMinimal => "1-minimal among windows: relaxing any one of them makes it explainable",
    }
}

fn engine_name(e: Engine) -> &'static str {
    match e {
        Engine::Trivial => "trivial",
        Engine::Zones => "unique-source zones",
        Engine::Static => "static refutation",
        Engine::Search => "search",
    }
}

/// The kind of proof behind the violation reported for `key`.
fn proof_kind(report: &Report) -> &'static str {
    let Linearizability::Invalid(c) = &report.verdict else { return "none" };
    if c.local.is_some() {
        return "local_refutation";
    }
    match report.keys.iter().find(|k| k.key == c.key).map(|k| k.stats.engine) {
        Some(Engine::Zones) => "unique_source_zones",
        Some(Engine::Static) => "static_refutation",
        _ => "exhaustive_search",
    }
}

// ===========================================================================
// Text
// ===========================================================================

/// The report for people (what the command line prints by default).
pub fn to_text(r: &JobResult, quiet: bool) -> String {
    let mut out = String::new();
    // Errors without a decision are the caller's to print (on stderr).
    let Some(h) = &r.history else { return out };
    if !quiet {
        let _ = writeln!(
            out,
            "read {} events: {} operations ({} pending, {} failed and dropped)",
            h.events,
            h.ops.len(),
            h.pending,
            h.failed
        );
        for a in &h.anomalies {
            let _ = writeln!(out, "  anomaly ({}): {}", anomaly_effect(a), escape_controls(&format!("{a:?}")));
        }
        for k in &h.unsupported_keys {
            let _ = writeln!(
                out,
                "  key {:?}: NOT VERIFIED (an event of unknown meaning touches it; its {} operations are left out)",
                k,
                h.ops.iter().filter(|o| &o.key == k).count()
            );
        }
        if let Some(rep) = &r.report {
            for k in &rep.keys {
                let verdict = match k.verdict {
                    KeyVerdict::Linearizable => "linearizable".to_string(),
                    KeyVerdict::Invalid => "NOT linearizable".to_string(),
                    KeyVerdict::Inconclusive(reason) => format!("inconclusive ({reason:?})"),
                };
                let _ = writeln!(
                    out,
                    "  key {:?}: {verdict} [{}; {} ops, {} searched, {} nodes, {} states, {:?}]",
                    k.key,
                    engine_name(k.stats.engine),
                    k.stats.operations,
                    k.stats.searched,
                    k.stats.search.nodes,
                    k.stats.search.states,
                    k.stats.elapsed
                );
            }
        }
    }
    let elapsed = r.parse_time + r.check_time;
    match (r.status, &r.report) {
        (JobStatus::Accepted, Some(_)) if r.assumptions_weakened() => {
            let _ = writeln!(
                out,
                "linearizable, under weakened assumptions: repairs of the log removed constraints (anomalies marked \
                 `weakens` above), which cannot invent a violation but may hide one ({elapsed:?})"
            );
        }
        (JobStatus::Unsupported, Some(rep)) => {
            let _ = writeln!(
                out,
                "NOT VERIFIED: {} key(s) touched by operations kvlin does not model ({}); the {} other key(s): {} ({elapsed:?})",
                h.unsupported_keys.len(),
                h.unsupported_keys.join(", "),
                rep.keys.len(),
                rep.verdict
            );
        }
        (_, Some(rep)) => {
            let _ = writeln!(out, "{} ({elapsed:?})", rep.verdict);
        }
        (_, None) => {}
    }
    if let (JobStatus::InternalError, Some(e)) = (r.status, &r.error) {
        let _ =
            writeln!(out, "kvlin: internal error: {}; this is a bug in kvlin, not a verdict on the history", e.message);
    }
    if let Some(w) = &r.witness {
        let _ = writeln!(out, "witness (validated):");
        for (k, v) in &w.initial_values {
            let _ = writeln!(out, "  initial {k:?} = {}", h.value_text(*v));
        }
        for &i in &w.order {
            let _ = writeln!(out, "  {}", op_line(i, h));
        }
    } else if let Some(note) = &r.witness_note {
        let _ = writeln!(out, "witness: {note}");
    }
    if let (Some(Report { verdict: Linearizability::Invalid(cx), .. }), false) = (&r.report, quiet) {
        let _ = writeln!(
            out,
            "conflict: {} operations, source-closed (every possible writer of a value read is included, or ruled out \
             by an included overwrite); {}",
            cx.ops.len(),
            minimality_statement(cx.minimality)
        );
        for &i in &cx.ops {
            let _ = writeln!(out, "  {}", op_line(i, h));
        }
        if let Some(lc) = &cx.local {
            let initial = match lc.initial {
                Some(v) => format!("from the initial value {}", h.value_text(v)),
                None => "from any register content".to_string(),
            };
            let _ = writeln!(
                out,
                "local core: {} operations that no execution explains, {initial}, even letting the {} other writers \
                 that could interleave take effect at any time after their invocation or not at all; {}",
                lc.ops.len(),
                lc.relaxed.len(),
                local_statement(lc.minimality)
            );
            for &i in &lc.ops {
                let _ = writeln!(out, "  {}", op_line(i, h));
            }
        }
        match &cx.local {
            Some(l) => context(&mut out, &l.ops, h),
            None if cx.ops.len() <= 16 => context(&mut out, &cx.ops, h),
            None => {}
        }
    }
    out
}

/// Context for the reader, not part of any proof: for each value observed by
/// an operation in `shown`, the latest writers of that value on the key that
/// were invoked before the observation responded and are not shown already.
fn context(out: &mut String, shown: &[usize], history: &ParsedHistory) {
    let ops = &history.ops;
    let mut seen: Vec<(String, u64)> = Vec::new();
    for &r in shown {
        let o = &ops[r];
        let want = match o.op {
            Op::Read { observed: Some(v) } | Op::Swap { observed: Some(v), .. } => v,
            Op::Cas { expected, outcome: Some(true), .. } => expected,
            _ => continue,
        };
        if seen.contains(&(o.key.clone(), want)) {
            continue;
        }
        seen.push((o.key.clone(), want));
        let mut writers: Vec<usize> = (0..ops.len())
            .filter(|&w| {
                let x = &ops[w];
                x.key == o.key
                    && x.start <= o.end
                    && !shown.contains(&w)
                    && match x.op {
                        Op::Write { value } => value == want,
                        Op::Cas { new, outcome, .. } => new == want && outcome != Some(false),
                        Op::Swap { new, .. } => new == want,
                        _ => false,
                    }
            })
            .collect();
        writers.sort_by_key(|&w| std::cmp::Reverse((ops[w].start, w)));
        let total = writers.len();
        writers.truncate(3);
        let v = history.value_text(want);
        if total == 0 {
            let _ = writeln!(out, "context: no other operation writes {v} on this key before it is observed");
        } else {
            let _ = writeln!(out, "context: latest writers of {v} (of {total}), not needed for the proof:");
            for w in writers {
                let _ = writeln!(out, "  {}", op_line(w, history));
            }
        }
    }
}

// ===========================================================================
// JSON
// ===========================================================================

/// What the envelope says about the input file.
#[derive(Debug, Clone, Default)]
pub struct InputInfo {
    /// Path as given (`-` for standard input).
    pub path: String,
    /// Size in bytes.
    pub bytes: usize,
    /// SHA-256 of the bytes read.
    pub sha256: String,
    /// The command line that reproduces this result.
    pub reproduce: String,
}

impl InputInfo {
    /// Describes `data`, read from `path`.
    pub fn of(path: &str, data: &[u8], reproduce: String) -> InputInfo {
        InputInfo { path: path.to_string(), bytes: data.len(), sha256: crate::sha256::sha256_hex(data), reproduce }
    }
}

/// A JSON string literal.
pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn opt_num(v: Option<u64>) -> String {
    v.map_or_else(|| "null".to_string(), |x| x.to_string())
}

fn ms(d: Duration) -> String {
    format!("{:.3}", d.as_secs_f64() * 1000.0)
}

fn op_json(i: usize, h: &ParsedHistory) -> String {
    let o = &h.ops[i];
    let origin = h.origins.get(i);
    let kind = match o.op {
        Op::Read { .. } => "read",
        Op::Write { .. } => "write",
        Op::Cas { .. } => "cas",
        Op::Swap { .. } => "swap",
        Op::FetchAdd { .. } => "fetch_add",
    };
    format!(
        "{{\"index\":{i},\"event\":{},\"id\":{},\"process\":{},\"key\":{},\"kind\":\"{kind}\",\"start\":{},\"end\":{},\"text\":{}}}",
        origin.map_or_else(|| "null".to_string(), |o| o.event.to_string()),
        origin.and_then(|o| o.id.as_deref()).map_or_else(|| "null".to_string(), json_str),
        origin.and_then(|o| o.process.as_deref()).map_or_else(|| "null".to_string(), json_str),
        json_str(&o.key),
        o.start,
        if o.is_pending() { "null".to_string() } else { o.end.to_string() },
        json_str(&op_text(o, h))
    )
}

fn list_json(items: impl IntoIterator<Item = String>) -> String {
    format!("[{}]", items.into_iter().collect::<Vec<_>>().join(","))
}

/// The `sismo.verdict.v1` envelope (one JSON object, no trailing newline).
pub fn to_json(r: &JobResult, cfg: &JobConfig, input: &InputInfo) -> String {
    let mut f: Vec<(String, String)> = Vec::new();
    let mut put = |k: &str, v: String| f.push((k.to_string(), v));
    put("schema", json_str(SCHEMA));
    put("tool", format!("{{\"name\":\"kvlin\",\"version\":{}}}", json_str(env!("CARGO_PKG_VERSION"))));
    put("status", json_str(r.status.as_str()));
    put("exit_code", r.status.exit_code().to_string());
    put("summary", json_str(&summary(r)));

    // Input.
    let h = r.history.as_ref();
    let keys_total = h.map(|h| h.ops.iter().map(|o| o.key.as_str()).collect::<std::collections::BTreeSet<_>>().len());
    put(
        "input",
        format!(
            "{{\"path\":{},\"bytes\":{},\"sha256\":{},\"input_format\":{},\"events\":{},\"operations\":{},\"pending\":{},\
             \"failed_dropped\":{},\"keys\":{},\"unsupported_keys\":{},\"excluded_operations\":{},\"value_interning\":{},\
             \"signed_values\":{}}}",
            json_str(&input.path),
            input.bytes,
            json_str(&input.sha256),
            json_str(match cfg.input_format {
                None => "auto",
                Some(InputFormat::Json) => "json",
                Some(InputFormat::Edn) => "edn",
            }),
            opt_num(h.map(|h| h.events as u64)),
            opt_num(h.map(|h| h.ops.len() as u64)),
            opt_num(h.map(|h| h.pending as u64)),
            opt_num(h.map(|h| h.failed as u64)),
            opt_num(keys_total.map(|k| k as u64)),
            h.map_or_else(|| "[]".to_string(), |h| list_json(h.unsupported_keys.iter().map(|k| json_str(k)))),
            r.excluded_ops,
            h.is_some_and(|h| h.value_names.is_some()),
            h.is_some_and(|h| h.signed_values)
        ),
    );

    // Model and assumptions.
    put(
        "model",
        "{\"name\":\"kv-register\",\"version\":\"1\",\"property\":\"linearizability\",\"decomposition\":\
         \"per key (locality of linearizability; no multi-key invariant or transaction is checked)\",\"operations\":\
         [\"read\",\"write\",\"cas\",\"swap\",\"fetch_add\"],\"arithmetic\":\"modulo 2^64 (two's complement)\"}"
            .to_string(),
    );
    let initial = match (r.initial, h) {
        (Some(v), Some(h)) => format!("{{\"kind\":\"known\",\"value\":{}}}", json_str(&h.value_text(v))),
        (Some(v), None) => format!("{{\"kind\":\"known\",\"value\":{}}}", json_str(&v.to_string())),
        (None, _) => {
            "{\"kind\":\"unknown\",\"meaning\":\"accepted iff some initial value explains the history\"}".to_string()
        }
    };
    put(
        "assumptions",
        format!(
            "{{\"initial\":{initial},\"clock_skew\":{},\"real_time\":{},\"pending\":{},\"null_read\":{},\
             \"failed_completions\":{},\"failed_cas\":{},\"strict\":{},\"weakened\":{}}}",
            cfg.check.clock_skew,
            json_str("a precedes b iff a.end + skew < b.start - skew (touching intervals are concurrent)"),
            json_str(
                "an operation without response and without observation may take effect at any time after its \
                 invocation, or never; one with an observation must take effect"
            ),
            json_str(&match cfg.parse.null_read {
                NullRead::Indeterminate => "indeterminate (a null read constrains nothing)".to_string(),
                NullRead::Value(v) => format!("value {v}"),
            }),
            json_str("a `fail` completion is an operation that did not take effect (dropped)"),
            json_str(match cfg.parse.failed_cas {
                FailedCas::Drop => "drop",
                FailedCas::Observation => "observation (the register did not hold the expected value)",
            }),
            cfg.parse.strict,
            r.assumptions_weakened()
        ),
    );
    let c = &cfg.check;
    put(
        "budget",
        format!(
            "{{\"timeout_ms\":{},\"minimize_timeout_ms\":{},\"max_nodes\":{},\"max_nodes_semantics\":{},\
             \"max_memory_bytes\":{},\"memory_semantics\":{},\"threads\":{},\"minimize\":{}}}",
            opt_num(c.timeout.map(|d| d.as_millis() as u64)),
            opt_num(c.minimize_timeout.map(|d| d.as_millis() as u64)),
            opt_num(c.max_nodes),
            json_str("per key search: at most max_nodes - 1 transitions"),
            c.max_memory_bytes,
            json_str("state table of one key search, not the process"),
            c.threads,
            json_str(match c.minimize {
                Minimize::Off => "off",
                Minimize::OneMinimal => "one_minimal",
                Minimize::SubsetMinimal { .. } => "subset_minimal",
            })
        ),
    );

    // Anomalies.
    let anomalies = h.map_or_else(
        || "[]".to_string(),
        |h| {
            list_json(h.anomalies.iter().map(|a| {
                let name = format!("{a:?}");
                let kind = name.split([' ', '{', '(']).next().unwrap_or("").to_string();
                format!(
                    "{{\"kind\":{},\"effect\":{},\"detail\":{}}}",
                    json_str(&kind),
                    json_str(anomaly_effect(a)),
                    json_str(&name)
                )
            }))
        },
    );
    put("anomalies", anomalies);

    // Keys.
    if let (Some(rep), Some(h)) = (&r.report, h) {
        let mut keys: Vec<(String, String)> = rep
            .keys
            .iter()
            .map(|k| {
                let (verdict, reason) = match k.verdict {
                    KeyVerdict::Linearizable => ("linearizable", "null".to_string()),
                    KeyVerdict::Invalid => ("violation", "null".to_string()),
                    KeyVerdict::Inconclusive(reason) => ("inconclusive", json_str(&format!("{reason:?}"))),
                };
                (
                    k.key.clone(),
                    format!(
                        "{{\"key\":{},\"verdict\":\"{verdict}\",\"reason\":{reason},\"engine\":{},\"operations\":{},\
                         \"searched\":{},\"dropped\":{},\"elided\":{},\"nodes\":{},\"window_nodes\":{},\"states\":{},\"memo_bytes\":{},\
                         \"elapsed_ms\":{}}}",
                        json_str(&k.key),
                        json_str(engine_name(k.stats.engine)),
                        k.stats.operations,
                        k.stats.searched,
                        k.stats.dropped,
                        k.stats.elided,
                        k.stats.search.nodes,
                        k.stats.search.window_nodes,
                        k.stats.search.states,
                        k.stats.search.memo_bytes,
                        ms(k.stats.elapsed)
                    ),
                )
            })
            .collect();
        for k in &h.unsupported_keys {
            let n = h.ops.iter().filter(|o| &o.key == k).count();
            keys.push((
                k.clone(),
                format!(
                    "{{\"key\":{},\"verdict\":\"unsupported\",\"reason\":{},\"engine\":null,\"operations\":{n}}}",
                    json_str(k),
                    json_str("an event of unknown meaning touches this key; it is not verified")
                ),
            ));
        }
        keys.sort_by(|a, b| a.0.cmp(&b.0));
        put("keys", list_json(keys.into_iter().map(|k| k.1)));
    } else {
        put("keys", "[]".to_string());
    }

    // Violation.
    match (&r.report, h) {
        (Some(rep @ Report { verdict: Linearizability::Invalid(cx), .. }), Some(h)) => {
            let local = match &cx.local {
                Some(l) => format!(
                    "{{\"ops\":{},\"relaxed\":{},\"initial\":{},\"minimality\":\"{}\",\"statement\":{}}}",
                    list_json(l.ops.iter().map(|&i| op_json(i, h))),
                    list_json(l.relaxed.iter().map(|i| i.to_string())),
                    l.initial.map_or_else(|| "null".to_string(), |v| json_str(&h.value_text(v))),
                    match l.minimality {
                        LocalMinimality::AsFound => "as_found",
                        LocalMinimality::OneMinimal => "one_minimal",
                    },
                    json_str(&format!(
                        "no execution of these operations, together with any subset of the relaxed writers (each \
                         taking effect at most once, at any time after its invocation, or never), {}, respects the \
                         register semantics and real time: the key is not linearizable; {}",
                        match l.initial {
                            Some(_) => "from the stated initial value",
                            None => "from any initial content",
                        },
                        local_statement(l.minimality)
                    ))
                ),
                None => "null".to_string(),
            };
            put(
                "violation",
                format!(
                    "{{\"key\":{},\"proof\":\"{}\",\"conflict\":{{\"ops\":{},\"family\":\"source-closed\",\
                     \"minimality\":\"{}\",\"statement\":{}}},\"local_core\":{local}}}",
                    json_str(&cx.key),
                    proof_kind(rep),
                    list_json(cx.ops.iter().map(|&i| op_json(i, h))),
                    match cx.minimality {
                        Minimality::Unminimized => "unminimized",
                        Minimality::OneMinimal => "one_minimal",
                        Minimality::SubsetMinimal => "subset_minimal",
                    },
                    json_str(minimality_statement(cx.minimality))
                ),
            );
        }
        _ => put("violation", "null".to_string()),
    }

    // Witness.
    let witness = match (&r.witness, h) {
        (Some(w), Some(h)) => format!(
            "{{\"requested\":true,\"validated\":true,\"initial_values\":{{{}}},\"order\":{}}}",
            w.initial_values
                .iter()
                .map(|(k, v)| format!("{}:{}", json_str(k), json_str(&h.value_text(*v))))
                .collect::<Vec<_>>()
                .join(","),
            list_json(w.order.iter().map(|&i| op_json(i, h)))
        ),
        _ if cfg.witness => format!(
            "{{\"requested\":true,\"validated\":false,\"note\":{}}}",
            json_str(r.witness_note.as_deref().unwrap_or("no witness"))
        ),
        _ => "{\"requested\":false}".to_string(),
    };
    put("witness", witness);

    put(
        "error",
        match &r.error {
            Some(e) => format!("{{\"kind\":{},\"message\":{}}}", json_str(e.kind), json_str(&e.message)),
            None => "null".to_string(),
        },
    );
    let mut limits = vec![
        json_str(
            "the verdict is about this log and the kv-register model only: it does not certify the system that \
             produced the log",
        ),
        json_str("keys are verified independently; transactions and invariants across keys are not checked"),
    ];
    if let Some(h) = h {
        if !h.unsupported_keys.is_empty() {
            limits.push(json_str(&format!(
                "{} key(s) not verified: an event of unknown meaning touches them",
                h.unsupported_keys.len()
            )));
        }
    }
    if r.assumptions_weakened() {
        limits.push(json_str("repairs of the log removed constraints: a violation may be hidden"));
    }
    put("limits", format!("[{}]", limits.join(",")));
    put(
        "timing_ms",
        format!(
            "{{\"parse\":{},\"check\":{},\"total\":{}}}",
            ms(r.parse_time),
            ms(r.check_time),
            ms(r.parse_time + r.check_time)
        ),
    );
    put("reproduce", json_str(&input.reproduce));
    let body: Vec<String> = f.into_iter().map(|(k, v)| format!("{}:{v}", json_str(&k))).collect();
    format!("{{{}}}", body.join(","))
}

fn summary(r: &JobResult) -> String {
    let h = r.history.as_ref();
    match r.status {
        JobStatus::Accepted if r.assumptions_weakened() => {
            "linearizable under weakened assumptions (repairs of the log removed constraints)".to_string()
        }
        JobStatus::Accepted => "linearizable".to_string(),
        JobStatus::Violation => match &r.report {
            Some(Report { verdict: Linearizability::Invalid(c), .. }) => {
                format!("not linearizable: key {:?}, conflict of {} operations", c.key, c.ops.len())
            }
            _ => "not linearizable".to_string(),
        },
        JobStatus::Inconclusive => match &r.report {
            Some(Report { verdict: Linearizability::Inconclusive(i), .. }) => {
                format!("inconclusive: key {:?} not decided ({:?}); not a pass", i.key, i.reason)
            }
            _ => "inconclusive; not a pass".to_string(),
        },
        JobStatus::Unsupported => match h {
            Some(h) if !h.unsupported_keys.is_empty() => format!(
                "not verified: {} key(s) touched by operations kvlin does not model; no violation found in the others",
                h.unsupported_keys.len()
            ),
            _ => r.error.as_ref().map_or_else(|| "unsupported".to_string(), |e| e.message.clone()),
        },
        JobStatus::InvalidInput | JobStatus::InternalError => {
            r.error.as_ref().map_or_else(String::new, |e| e.message.clone())
        }
    }
}

/// Per key verdicts of a report, by key (for callers that compare runs).
pub fn key_verdicts(r: &JobResult) -> BTreeMap<String, &'static str> {
    let mut out = BTreeMap::new();
    if let Some(rep) = &r.report {
        for k in &rep.keys {
            out.insert(
                k.key.clone(),
                match k.verdict {
                    KeyVerdict::Linearizable => "linearizable",
                    KeyVerdict::Invalid => "violation",
                    KeyVerdict::Inconclusive(_) => "inconclusive",
                },
            );
        }
    }
    if let Some(h) = &r.history {
        for k in &h.unsupported_keys {
            out.insert(k.clone(), "unsupported");
        }
    }
    out
}
