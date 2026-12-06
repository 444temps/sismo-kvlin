//! Reading histories from real logs.
//!
//! Two layouts are understood, in JSON, JSON Lines or EDN:
//!
//! * **completed records**: one event per operation, with an invocation and
//!   a response time (`start`/`end`, `invoke`/`ok`, or a single `time`);
//! * **split events** (Jepsen): an `invoke` event, then an `ok`, `fail` or
//!   `info` completion from the same process. Unmatched invocations become
//!   pending operations, `fail` completions are dropped (the operation did not
//!   happen), `info` completions become pending operations with unknown
//!   outcome.
//!
//! Real logs are messy. In lenient mode (the default) every irregularity is
//! repaired in the direction that cannot invent a violation and reported as
//! an [`Anomaly`]; in strict mode it is an error.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use crate::model::{Op, Operation, DEFAULT_KEY, PENDING};
use crate::doc::{Doc, Node, View};
use crate::value::{InputFormat, SyntaxError, Value};

/// What to do with a response time that precedes its invocation time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReversedIntervals {
    /// Refuse the history.
    Reject,
    /// Use the hull of the two timestamps (sound: weakens real time).
    Hull,
}

/// What to do with negative timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegativeTimes {
    /// Refuse the history.
    Reject,
    /// Shift every timestamp so the smallest is zero (order-preserving).
    Shift,
}

/// What a read that returned `null` / `nil` observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NullRead {
    /// Nothing: treat it as an indeterminate read (always sound).
    Indeterminate,
    /// This value (for instance the register's initial value).
    Value(u64),
}

/// What a `fail` completion of a compare-and-set means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailedCas {
    /// The operation did not happen: drop it (Jepsen's convention; sound).
    Drop,
    /// The register did not hold the expected value (stronger, and only
    /// correct if the store never fails a CAS for another reason).
    Observation,
}

/// Parser knobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseOptions {
    /// Turn every anomaly into an error.
    pub strict: bool,
    /// Reversed intervals.
    pub reversed_intervals: ReversedIntervals,
    /// Negative timestamps.
    pub negative_times: NegativeTimes,
    /// Reads that returned null.
    pub null_read: NullRead,
    /// Jepsen `independent` histories: values are `[key, value]` tuples.
    pub independent_tuples: bool,
    /// Failed compare-and-set completions.
    pub failed_cas: FailedCas,
    /// Maximum nesting depth of the document.
    pub max_depth: usize,
}

impl ParseOptions {
    /// Every anomaly is an error.
    pub fn strict() -> Self {
        ParseOptions {
            strict: true,
            reversed_intervals: ReversedIntervals::Reject,
            negative_times: NegativeTimes::Reject,
            ..Self::lenient()
        }
    }

    /// Anomalies are repaired soundly and reported.
    pub fn lenient() -> Self {
        ParseOptions {
            strict: false,
            reversed_intervals: ReversedIntervals::Hull,
            negative_times: NegativeTimes::Shift,
            null_read: NullRead::Indeterminate,
            independent_tuples: false,
            failed_cas: FailedCas::Drop,
            max_depth: 128,
        }
    }
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self::lenient()
    }
}

/// An irregularity found and repaired in lenient mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Anomaly {
    /// Response before invocation; the hull of the two times was used.
    ReversedInterval {
        /// Event position.
        event: usize,
        /// Recorded invocation time.
        start: u64,
        /// Recorded response time.
        end: u64,
    },
    /// A process invoked twice without completing; the first invocation was
    /// treated as pending.
    DuplicateInvoke {
        /// Event position of the second invocation.
        event: usize,
        /// Process name.
        process: String,
    },
    /// A completion without a matching invocation was ignored.
    OrphanCompletion {
        /// Event position.
        event: usize,
        /// Process name.
        process: String,
    },
    /// An operation name that is neither a read nor a write nor an RMW; the
    /// event was ignored.
    UnknownFunction {
        /// Event position.
        event: usize,
        /// The name found.
        name: String,
    },
    /// A record without a response time was treated as pending.
    MissingResponse {
        /// Event position.
        event: usize,
    },
    /// Two operations of one client overlap: the client was not sequential,
    /// or the log is corrupt. Both were kept.
    OverlappingClientOps {
        /// Client.
        client: usize,
        /// Index of the earlier operation in the output.
        first: usize,
        /// Index of the later operation in the output.
        second: usize,
    },
    /// Every timestamp was shifted by this amount to remove negative times.
    NegativeTimesShifted {
        /// The shift.
        offset: u64,
    },
    /// A split event without a process was ignored.
    MissingProcess {
        /// Event position.
        event: usize,
    },
    /// An event that is not a client operation (nemesis, log line) was ignored.
    Ignored {
        /// Event position.
        event: usize,
        /// Why.
        reason: String,
    },
}

/// Why a history could not be read.
#[derive(Debug, Clone, PartialEq)]
pub enum ParseError {
    /// The document is neither JSON nor EDN.
    Syntax(SyntaxError),
    /// The document holds no list of events.
    NotAnEventList,
    /// One event has the wrong shape.
    Event {
        /// Event position.
        index: usize,
        /// What is wrong.
        message: String,
    },
    /// The event has no invocation or no response time.
    MissingTimestamp {
        /// Event position.
        index: usize,
        /// `"start"` or `"end"`.
        field: &'static str,
    },
    /// The operation name is not understood.
    UnknownOpType {
        /// Event position.
        index: usize,
        /// The name found.
        got: String,
    },
    /// A write (or the written part of an RMW) without a value.
    WriteWithoutValue {
        /// Event position.
        index: usize,
    },
    /// The response time precedes the invocation time.
    ReversedInterval {
        /// Event position.
        index: usize,
        /// Invocation time.
        start: u64,
        /// Response time.
        end: u64,
    },
    /// A timestamp is negative.
    NegativeTime {
        /// Event position.
        index: usize,
    },
    /// Two aliases of one field disagree.
    ConflictingFields {
        /// Event position.
        index: usize,
        /// First field name.
        first: String,
        /// Second field name.
        second: String,
    },
    /// A process invoked twice without completing (strict mode).
    DuplicateInvoke {
        /// Event position.
        index: usize,
    },
    /// A completion without invocation (strict mode).
    OrphanCompletion {
        /// Event position.
        index: usize,
    },
    /// Two operations of one client overlap (strict mode).
    OverlappingClientOps {
        /// Client.
        client: usize,
        /// Earlier operation.
        first: usize,
        /// Later operation.
        second: usize,
    },
    /// Fetch-add on a register whose values are not integers.
    NonIntegerArithmetic {
        /// Event position.
        index: usize,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Syntax(e) => write!(f, "{e}"),
            ParseError::NotAnEventList => {
                f.write_str("expected a list of events (an array, a stream, or an object with a `history` array)")
            }
            ParseError::Event { index, message } => write!(f, "event {index}: {message}"),
            ParseError::MissingTimestamp { index, field } => write!(f, "event {index}: missing `{field}` timestamp"),
            ParseError::UnknownOpType { index, got } => write!(f, "event {index}: unknown operation type {got:?}"),
            ParseError::WriteWithoutValue { index } => write!(f, "event {index}: a write needs a value"),
            ParseError::ReversedInterval { index, start, end } => {
                write!(f, "event {index}: end ({end}) precedes start ({start})")
            }
            ParseError::NegativeTime { index } => write!(f, "event {index}: negative timestamp"),
            ParseError::ConflictingFields { index, first, second } => {
                write!(f, "event {index}: fields `{first}` and `{second}` disagree")
            }
            ParseError::DuplicateInvoke { index } => {
                write!(f, "event {index}: the process already has an operation in flight")
            }
            ParseError::OrphanCompletion { index } => write!(f, "event {index}: completion without invocation"),
            ParseError::OverlappingClientOps { client, first, second } => {
                write!(f, "client {client}: operations {first} and {second} overlap")
            }
            ParseError::NonIntegerArithmetic { index } => {
                write!(f, "event {index}: fetch-add on a register with non-integer values")
            }
        }
    }
}

impl std::error::Error for ParseError {}

impl From<SyntaxError> for ParseError {
    fn from(e: SyntaxError) -> Self {
        ParseError::Syntax(e)
    }
}

/// A parsed history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHistory {
    /// The operations. Completed records keep their event order. Split events
    /// (`invoke`/`ok`/`fail`/`info`) are listed when they complete, then the
    /// invocations that never completed (by process name); [`Self::origins`]
    /// gives the invoking event of each.
    pub ops: Vec<Operation>,
    /// Irregularities that were repaired.
    pub anomalies: Vec<Anomaly>,
    /// When some register values were not integers, every value was interned
    /// and `value_names[id]` is the canonical text of value `id`. Initial
    /// values given to [`crate::Config`] are then ids too: translate them with
    /// [`ParsedHistory::value_id`].
    pub value_names: Option<Vec<String>>,
    /// Events read.
    pub events: usize,
    /// Operations without a response.
    pub pending: usize,
    /// Operations dropped because they definitely did not happen.
    pub failed: usize,
    /// Where each operation came from: `origins[i]` for `ops[i]`.
    pub origins: Vec<Origin>,
    /// Keys touched by an event whose meaning could not be established (an
    /// operation name kvlin does not model, a split event without a status
    /// or without a process). Such an event may have written the register, so
    /// dropping it could invent a violation, and keeping it is impossible:
    /// these keys **cannot be verified** and must be reported as such. The
    /// other keys are unaffected (keys are independent). Sorted, no repeats.
    /// Strict mode refuses such events instead.
    pub unsupported_keys: Vec<String>,
    /// Integer register values were written with negative literals (two's
    /// complement): [`Self::value_text`] shows values from 2^63 on as negative
    /// numbers, as the log wrote them.
    pub signed_values: bool,
}

/// Where an operation came from in the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// Position of its record, or of the event that invoked it, in the event
    /// list (from 0; the numbering of [`ParseError`] and [`Anomaly`]). For a
    /// completion without invocation, the completion event.
    pub event: usize,
    /// That event's own identifier, as written, when it has one (field
    /// `id`, `index`, `op_id` or `opId`).
    pub id: Option<String>,
    /// The process (client) as the log names it, when it names one.
    pub process: Option<String>,
}

impl ParsedHistory {
    /// How `ops` represents the integer register value `value`: the value
    /// itself when every value is an integer; otherwise its interned id, or an
    /// id past every interned one when the history never mentions it (a value
    /// distinct from all the others). An initial value passed to
    /// [`crate::Config`] must go through this, or `0` would mean "the first
    /// value interned", whatever it is.
    pub fn value_id(&self, value: u64) -> u64 {
        match &self.value_names {
            None => value,
            Some(names) => {
                let text = value.to_string();
                names.iter().position(|n| *n == text).unwrap_or(names.len()) as u64
            }
        }
    }

    /// How `ops` represents the register value written as the literal `v`
    /// (an integer, possibly negative, a string, a number...), like
    /// [`Self::value_id`] but for any literal: what `--initial` uses. `None`
    /// when `v` cannot be a register value of this history (a non-integer
    /// literal while every value is an integer, or an integer beyond 64 bits).
    pub fn value_id_of(&self, v: &Value) -> Option<u64> {
        match &self.value_names {
            None => match v {
                Value::Int(i) => {
                    let u = int_u64(&RawVal::Int(*i))?;
                    // The other spelling of a 64-bit word the log writes
                    // (-1 for a log that writes 18446744073709551615, or the
                    // reverse) is a different value (DEF-30).
                    let other_spelling = if *i < 0 { !self.signed_values } else { u >= 1 << 63 && self.signed_values };
                    if other_spelling && self.ops.iter().any(|o| op_values(&o.op).contains(&u)) {
                        if self.ops.iter().any(|o| matches!(o.op, Op::FetchAdd { .. })) {
                            return None;
                        }
                        let mut used: Vec<u64> = self.ops.iter().flat_map(|o| op_values(&o.op)).collect();
                        used.sort_unstable();
                        used.dedup();
                        return Some(crate::prep::smallest_absent(&used));
                    }
                    Some(u)
                }
                Value::Float(f) if exact_int(*f).is_some() => exact_int(*f).and_then(|i| int_u64(&RawVal::Int(i))),
                // A value the log never writes (every value of the log is an
                // integer): any integer the log does not mention behaves the
                // same, unless arithmetic could reach a mentioned one.
                _ if self.ops.iter().any(|o| matches!(o.op, Op::FetchAdd { .. })) => None,
                _ => {
                    let mut used: Vec<u64> = self.ops.iter().flat_map(|o| op_values(&o.op)).collect();
                    used.sort_unstable();
                    used.dedup();
                    Some(crate::prep::smallest_absent(&used))
                }
            },
            Some(names) => {
                let one = Doc::from_values("", vec![v.clone()], Vec::new(), alias_tag);
                let text = raw_val(&one, one.values[0], 0, &HashMap::new()).ok()?.canonical();
                Some(names.iter().position(|n| *n == text).unwrap_or(names.len()) as u64)
            }
        }
    }

    /// The text of the register value `v` as `ops` represents it, as the log
    /// wrote it.
    pub fn value_text(&self, v: u64) -> String {
        match &self.value_names {
            None if self.signed_values => (v as i64).to_string(),
            None => v.to_string(),
            Some(names) => names.get(v as usize).cloned().unwrap_or_else(|| format!("<value {v}>")),
        }
    }
}

/// Parses a history in strict mode, returning only the operations.
///
/// ```
/// use kvlin::parse_events;
///
/// let ops = parse_events(r#"[
///     {"client": 1, "type": "write", "key": "x", "val": 5, "start": 0, "end": 1},
///     {"client": 2, "op": "read", "key": "x", "value": 5, "invoke": 2, "ok": 3}
/// ]"#).unwrap();
/// assert_eq!(ops.len(), 2);
/// ```
pub fn parse_events(text: &str) -> Result<Vec<Operation>, ParseError> {
    parse_history(text, &ParseOptions::strict()).map(|h| h.ops)
}

/// Parses a history (JSON, JSON Lines or EDN; completed records or split
/// events).
pub fn parse_history(text: &str, opts: &ParseOptions) -> Result<ParsedHistory, ParseError> {
    parse_history_as(text, opts, None)
}

/// [`parse_history`] with the document syntax imposed (`Some`): no fallback
/// from one syntax to the other, so a malformed JSON file is reported as such
/// instead of being read as EDN.
pub fn parse_history_as(
    text: &str,
    opts: &ParseOptions,
    format: Option<InputFormat>,
) -> Result<ParsedHistory, ParseError> {
    let doc = Doc::parse(text, opts.max_depth, format, alias_tag)?;
    let inexact: HashMap<u64, String> = doc.inexact.iter().rev().cloned().collect();
    let events: Vec<Node> = match doc.values.len() {
        0 => Vec::new(),
        1 => {
            let top = doc.values[0];
            match doc.view(top) {
                View::Array(items) => items.to_vec(),
                View::Object(_) => {
                    let wrapped = ["history", "events", "ops", "operations"]
                        .iter()
                        .find_map(|f| doc.get(top, f).and_then(|w| doc.as_array(w)).map(<[Node]>::to_vec));
                    match wrapped {
                        Some(items) => items,
                        None if looks_like_event(&doc, top) => vec![top],
                        None => return Err(ParseError::NotAnEventList),
                    }
                }
                _ => return Err(ParseError::NotAnEventList),
            }
        }
        _ => doc.values.clone(),
    };
    Builder::new(opts, &inexact, &doc).run(&events)
}

fn looks_like_event(doc: &Doc, v: Node) -> bool {
    ["type", "f", "op", "kind", "time", "start", "invoke"].iter().any(|k| doc.get(v, k).is_some())
}

// ---------------------------------------------------------------------------
// Field access
// ---------------------------------------------------------------------------

/// A field name the readers know, with its tag: the position of the name in
/// [`ALIAS_NAMES`], computed at compile time. An event's fields are tagged
/// once (one string match per field, [`alias_tag`]), so that every later
/// lookup compares integers instead of names (DEF-41: the conversion of
/// events into operations spent most of its time comparing field names
/// against alias lists).
#[derive(Debug, Clone, Copy)]
struct Alias {
    name: &'static str,
    tag: u8,
}

impl Alias {
    const fn new(name: &'static str) -> Alias {
        Alias { name, tag: const_tag(name) }
    }
}

/// Every name an alias list may hold, each once. Order is the tag.
const ALIAS_NAMES: [&str; 63] = [
    "process", "client", "client_id", "clientId", "thread", "proc", "f", "fn", "function", "op", "op_type",
    "operation", "kind", "action", "status", "outcome", "key", "k", "register", "value", "val", "v", "result",
    "start", "invoke", "begin", "invoked", "invoke_time", "start_time", "end", "response", "returned", "complete",
    "completed", "end_time", "time", "ts", "timestamp", "at", "expected", "expect", "old", "from", "compare", "new",
    "new_value", "to", "success", "swapped", "succeeded", "applied", "observed", "previous", "prev", "delta",
    "amount", "by", "type", "ok", "id", "index", "op_id", "opId",
];

/// A name no alias list holds.
const NO_TAG: u8 = u8::MAX;

const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// The tag of a name of [`ALIAS_NAMES`], at compile time.
const fn const_tag(name: &str) -> u8 {
    let mut i = 0;
    while i < ALIAS_NAMES.len() {
        if bytes_eq(ALIAS_NAMES[i].as_bytes(), name.as_bytes()) {
            return i as u8;
        }
        i += 1;
    }
    panic!("a field name missing from ALIAS_NAMES")
}

/// The tag of any field name, at run time: one match, which the compiler
/// turns into a dispatch on the length and a few byte comparisons.
fn alias_tag(name: &str) -> u8 {
    match name {
        "process" => 0,
        "client" => 1,
        "client_id" => 2,
        "clientId" => 3,
        "thread" => 4,
        "proc" => 5,
        "f" => 6,
        "fn" => 7,
        "function" => 8,
        "op" => 9,
        "op_type" => 10,
        "operation" => 11,
        "kind" => 12,
        "action" => 13,
        "status" => 14,
        "outcome" => 15,
        "key" => 16,
        "k" => 17,
        "register" => 18,
        "value" => 19,
        "val" => 20,
        "v" => 21,
        "result" => 22,
        "start" => 23,
        "invoke" => 24,
        "begin" => 25,
        "invoked" => 26,
        "invoke_time" => 27,
        "start_time" => 28,
        "end" => 29,
        "response" => 30,
        "returned" => 31,
        "complete" => 32,
        "completed" => 33,
        "end_time" => 34,
        "time" => 35,
        "ts" => 36,
        "timestamp" => 37,
        "at" => 38,
        "expected" => 39,
        "expect" => 40,
        "old" => 41,
        "from" => 42,
        "compare" => 43,
        "new" => 44,
        "new_value" => 45,
        "to" => 46,
        "success" => 47,
        "swapped" => 48,
        "succeeded" => 49,
        "applied" => 50,
        "observed" => 51,
        "previous" => 52,
        "prev" => 53,
        "delta" => 54,
        "amount" => 55,
        "by" => 56,
        "type" => 57,
        "ok" => 58,
        "id" => 59,
        "index" => 60,
        "op_id" => 61,
        "opId" => 62,
        _ => NO_TAG,
    }
}

/// The identifier of an operation in its log, as the diagnostics report it.
const ID: &[Alias] = &[Alias::new("id"), Alias::new("index"), Alias::new("op_id"), Alias::new("opId")];

const PROCESS: &[Alias] = &[
    Alias::new("process"),
    Alias::new("client"),
    Alias::new("client_id"),
    Alias::new("clientId"),
    Alias::new("thread"),
    Alias::new("proc"),
];
const FUNCTION: &[Alias] = &[
    Alias::new("f"),
    Alias::new("fn"),
    Alias::new("function"),
    Alias::new("op"),
    Alias::new("op_type"),
    Alias::new("operation"),
    Alias::new("kind"),
    Alias::new("action"),
];
const STATUS: &[Alias] = &[Alias::new("status"), Alias::new("outcome")];
const KEY: &[Alias] = &[Alias::new("key"), Alias::new("k"), Alias::new("register")];
const VALUE_READ: &[Alias] = &[Alias::new("value"), Alias::new("val"), Alias::new("v"), Alias::new("result")];
const VALUE: &[Alias] = &[Alias::new("value"), Alias::new("val"), Alias::new("v")];
const START: &[Alias] = &[
    Alias::new("start"),
    Alias::new("invoke"),
    Alias::new("begin"),
    Alias::new("invoked"),
    Alias::new("invoke_time"),
    Alias::new("start_time"),
];
const END: &[Alias] = &[
    Alias::new("end"),
    Alias::new("response"),
    Alias::new("returned"),
    Alias::new("complete"),
    Alias::new("completed"),
    Alias::new("end_time"),
];
const TIME: &[Alias] = &[Alias::new("time"), Alias::new("ts"), Alias::new("timestamp"), Alias::new("at")];
const EXPECTED: &[Alias] =
    &[Alias::new("expected"), Alias::new("expect"), Alias::new("old"), Alias::new("from"), Alias::new("compare")];
const NEW: &[Alias] = &[Alias::new("new"), Alias::new("new_value"), Alias::new("to")];
const SUCCESS: &[Alias] =
    &[Alias::new("success"), Alias::new("swapped"), Alias::new("succeeded"), Alias::new("applied")];
const OBSERVED: &[Alias] =
    &[Alias::new("observed"), Alias::new("previous"), Alias::new("prev"), Alias::new("old"), Alias::new("result")];
const DELTA: &[Alias] = &[Alias::new("delta"), Alias::new("amount"), Alias::new("by")];
/// `type` alone: a status in the `invoke`/`ok` notation, else an operation.
const TYPE_FIELD: &[Alias] = &[Alias::new("type")];
/// `ok` alone: a response time when a number, a success flag when a boolean.
const OK_FIELD: &[Alias] = &[Alias::new("ok")];
/// `new` alone: the value of a write written as `new`.
const NEW_FIELD: &[Alias] = &[Alias::new("new")];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Invoke,
    Ok,
    Fail,
    Info,
}

fn status_word(s: &str) -> Option<Status> {
    match normalize_name(s).as_ref() {
        "invoke" | "invocation" | "call" => Some(Status::Invoke),
        "ok" | "success" | "completed" | "done" => Some(Status::Ok),
        "fail" | "failed" | "failure" => Some(Status::Fail),
        "info" | "timeout" | "timed-out" | "crash" | "crashed" | "unknown" | "indeterminate" | "error" => {
            Some(Status::Info)
        }
        _ => None,
    }
}

/// An operation name as written, and what it means if it is understood.
type NamedFunc<'a> = (Cow<'a, str>, Option<Func>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Func {
    Read,
    Write,
    Cas,
    Swap,
    /// fetch-and-add: the completion value is the previous content.
    FetchAdd,
    /// counter add: the completion value echoes the delta.
    Add,
}

fn function_word(s: &str) -> Option<Func> {
    match normalize_name(s).as_ref() {
        "read" | "r" | "get" | "load" => Some(Func::Read),
        "write" | "w" | "put" | "set" | "store" => Some(Func::Write),
        "cas" | "compare-and-set" | "compare-and-swap" | "compareandset" | "compareandswap" | "cmpxchg" => {
            Some(Func::Cas)
        }
        "swap" | "get-and-set" | "getandset" | "exchange" | "xchg" => Some(Func::Swap),
        "fetch-add" | "fetchadd" | "fetch-and-add" | "faa" | "get-and-add" | "getandadd" => Some(Func::FetchAdd),
        "add" | "incr" | "increment" | "inc" => Some(Func::Add),
        _ => None,
    }
}

fn normalize_name(s: &str) -> std::borrow::Cow<'_, str> {
    // Most logs already write names in this form: no allocation then.
    if s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
        return std::borrow::Cow::Borrowed(s);
    }
    std::borrow::Cow::Owned(s.trim().to_ascii_lowercase().replace(['_', ' '], "-"))
}

/// A register value before interning.
#[derive(Debug, Clone, PartialEq)]
enum RawVal {
    Int(i128),
    Other(String),
}

impl RawVal {
    fn canonical(&self) -> String {
        match self {
            RawVal::Int(i) => i.to_string(),
            RawVal::Other(s) => s.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum RawOp {
    Read(Option<RawVal>),
    Write(RawVal),
    Cas(RawVal, RawVal, Option<bool>),
    Swap(RawVal, Option<RawVal>),
    FetchAdd(i128, Option<RawVal>),
}

#[derive(Debug, Clone)]
struct Draft {
    event: usize,
    client: usize,
    explicit_client: bool,
    key: String,
    op: RawOp,
    start: i128,
    /// `None`: pending.
    end: Option<i128>,
    /// A completion without invocation: the invocation time is unknown, and
    /// `start` is replaced by the earliest time of the log (weakest).
    orphan: bool,
    /// The process as the log names it.
    process: Option<String>,
}

struct Ev<'a> {
    index: usize,
    v: Node,
    doc: &'a Doc<'a>,
    /// Floating-point literals a double does not hold exactly (see
    /// [`crate::value::decimal_exact`]), by their double.
    inexact: &'a HashMap<u64, String>,
}

impl<'a> Ev<'a> {
    fn new(index: usize, v: Node, doc: &'a Doc<'a>, inexact: &'a HashMap<u64, String>) -> Ev<'a> {
        Ev { index, v, doc, inexact }
    }

    /// The value of the first present alias; error if two aliases, or two
    /// occurrences of one field (a duplicate key), disagree.
    fn field(&self, names: &[Alias]) -> Result<Option<(&'static str, Node)>, ParseError> {
        let mut found: Option<(&'static str, Node)> = None;
        let mut seen = |n: &'static str, v: Node| -> Result<(), ParseError> {
            match found {
                None => found = Some((n, v)),
                Some((first, fv)) if !self.doc.eq(fv, v) => {
                    return Err(ParseError::ConflictingFields {
                        index: self.index,
                        first: first.to_string(),
                        second: n.to_string(),
                    })
                }
                Some(_) => {}
            }
            Ok(())
        };
        let fields = self.doc.fields_of(self.v);
        for a in names {
            for f in fields {
                if f.tag == a.tag {
                    seen(a.name, f.value)?;
                }
            }
        }
        Ok(found)
    }

    fn get(&self, names: &[Alias]) -> Result<Option<Node>, ParseError> {
        Ok(self.field(names)?.map(|(_, v)| v))
    }

    /// The first occurrence of the first present alias, duplicates not
    /// checked: what the origins of a diagnostic report.
    fn first(&self, names: &[Alias]) -> Option<Node> {
        let fields = self.doc.fields_of(self.v);
        names.iter().find_map(|a| fields.iter().find(|f| f.tag == a.tag).map(|f| f.value))
    }

    fn err(&self, message: impl Into<String>) -> ParseError {
        ParseError::Event { index: self.index, message: message.into() }
    }

    fn time(&self, v: Node) -> Result<i128, ParseError> {
        check_float(self.doc, v, self.index, "timestamp", self.inexact)?;
        match self.doc.view(v) {
            View::Int(i) => Ok(i),
            View::Float(f) if f.fract() == 0.0 => exact_int(f).ok_or_else(|| inexact(self.index, "timestamp", f)),
            View::Float(_) => Err(self.err("timestamps must be integers")),
            _ => Err(self.err("timestamps must be numbers")),
        }
    }

    fn opt_time(&self, names: &[Alias]) -> Result<Option<i128>, ParseError> {
        match self.get(names)? {
            None => Ok(None),
            Some(v) if self.doc.is_null(v) => Ok(None),
            Some(v) => self.time(v).map(Some),
        }
    }
}

/// 2^53: below it, a double with no fractional part is exactly the integer
/// its literal denotes (`1.0`, `1e3`). From it on, the reader has rounded the
/// literal to the nearest double (`9007199254740993.0` reads as
/// `9007199254740992`), so the recorded integer is unknown.
const EXACT_FLOAT: f64 = 9_007_199_254_740_992.0;

/// The integer an integral double denotes, when that is certain.
fn exact_int(f: f64) -> Option<i128> {
    (f.fract() == 0.0 && f.abs() < EXACT_FLOAT).then_some(f as i128)
}

/// An integral number in floating-point notation beyond [`EXACT_FLOAT`]:
/// refused, because any integer chosen for it could invent or hide a
/// violation.
fn inexact(index: usize, what: &str, f: f64) -> ParseError {
    ParseError::Event {
        index,
        message: format!(
            "{what} {f:?} is written in floating-point notation beyond 2^53, where it may not be the integer \
             that was recorded; write it as an integer"
        ),
    }
}

/// Refuses a floating-point literal that a double does not hold exactly
/// (`0.10000000000000001` reads as the same double as `0.1`): any value chosen
/// for it could invent or hide a violation (DEF-10b).
fn check_float(doc: &Doc, v: Node, index: usize, what: &str, inexact_lits: &HashMap<u64, String>) -> Result<(), ParseError> {
    if let View::Float(f) = doc.view(v) {
        let f = &f;
        // Integral literals from 2^53 on have their own, more precise refusal
        // (DEF-10), below.
        if f.fract() == 0.0 && f.abs() >= EXACT_FLOAT {
            return Ok(());
        }
        if let Some(lit) = inexact_lits.get(&f.to_bits()) {
            return Err(ParseError::Event {
                index,
                message: format!(
                    "{what} written {lit} (or another literal of the same double) has more significant digits than a 64-bit floating-point number holds, so two different numbers of the log could be read as one; write it as a string or an integer"
                ),
            });
        }
    }
    Ok(())
}

fn raw_val(doc: &Doc, v: Node, index: usize, inexact_lits: &HashMap<u64, String>) -> Result<RawVal, ParseError> {
    check_float(doc, v, index, "register value", inexact_lits)?;
    match doc.view(v) {
        View::Int(i) => Ok(RawVal::Int(i)),
        View::Float(f) if f.fract() == 0.0 => exact_int(f).map(RawVal::Int).ok_or_else(|| inexact(index, "register value", f)),
        _ => Ok(RawVal::Other(doc.canonical(v))),
    }
}

/// A fetch-add delta.
fn delta_of(doc: &Doc, v: Option<Node>, index: usize, inexact_lits: &HashMap<u64, String>) -> Result<i128, ParseError> {
    if let Some(x) = v {
        check_float(doc, x, index, "delta", inexact_lits)?;
    }
    match v.map(|x| doc.view(x)) {
        Some(View::Int(d)) => Ok(d),
        Some(View::Float(f)) if f.fract() == 0.0 => exact_int(f).ok_or_else(|| inexact(index, "delta", f)),
        _ => Err(ParseError::WriteWithoutValue { index }),
    }
}


fn process_name(doc: &Doc, v: Node) -> String {
    match doc.str_of(v) {
        Some(s) => s.to_string(),
        None => doc.canonical(v),
    }
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

struct Builder<'o> {
    opts: &'o ParseOptions,
    inexact: &'o HashMap<u64, String>,
    doc: &'o Doc<'o>,
    drafts: Vec<Draft>,
    anomalies: Vec<Anomaly>,
    failed: usize,
    clients: HashMap<String, usize>,
    next_named_client: usize,
    /// Keys touched by an event of unknown meaning (see
    /// [`ParsedHistory::unsupported_keys`]).
    unsupported: BTreeSet<String>,
}

struct Invocation {
    event: usize,
    func: Option<Func>,
    client: usize,
    key: Option<String>,
    value: Option<Node>,
    extra_new: Option<Node>,
    extra_expected: Option<Node>,
    start: i128,
    /// The process as written.
    process: Option<String>,
    /// Built from a completion without invocation.
    orphan: bool,
}

impl<'o> Builder<'o> {
    fn new(opts: &'o ParseOptions, inexact: &'o HashMap<u64, String>, doc: &'o Doc<'o>) -> Self {
        Builder {
            opts,
            inexact,
            doc,
            drafts: Vec::new(),
            anomalies: Vec::new(),
            failed: 0,
            clients: HashMap::new(),
            next_named_client: usize::MAX,
            unsupported: BTreeSet::new(),
        }
    }

    /// The key an event of unknown meaning touches cannot be verified.
    fn unsupported_key(&mut self, key: Option<String>) {
        self.unsupported.insert(key.unwrap_or_else(|| DEFAULT_KEY.to_string()));
    }

    fn anomaly(&mut self, a: Anomaly, err: ParseError) -> Result<(), ParseError> {
        if self.opts.strict {
            Err(err)
        } else {
            self.anomalies.push(a);
            Ok(())
        }
    }

    fn client_id(&mut self, v: Node) -> usize {
        match self.doc.view(v) {
            View::Int(i) if i >= 0 && i < (usize::MAX / 2) as i128 => i as usize,
            _ => {
                // A known name is found without building a string.
                if let Some(s) = self.doc.str_of(v) {
                    if let Some(&id) = self.clients.get(s) {
                        return id;
                    }
                }
                let name = process_name(self.doc, v);
                if let Some(&id) = self.clients.get(&name) {
                    return id;
                }
                let id = self.next_named_client;
                self.next_named_client -= 1;
                self.clients.insert(name, id);
                id
            }
        }
    }

    /// Is this event an invocation? What [`Self::status_and_function`] says,
    /// without building the operation name (the first pass over every event
    /// of a log only needs this).
    fn is_invocation(&self, ev: &Ev<'_>) -> bool {
        let word = |v: Result<Option<Node>, ParseError>| match v {
            Ok(Some(n)) => Ok(self.doc.str_of(n).and_then(status_word)),
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        };
        let (Ok(status), Ok(ty), Ok(_)) = (word(ev.get(STATUS)), word(ev.get(TYPE_FIELD)), ev.get(FUNCTION)) else {
            return false;
        };
        status.or(ty) == Some(Status::Invoke)
    }

    fn status_and_function<'a>(&self, ev: &Ev<'a>) -> Result<(Option<Status>, Option<NamedFunc<'a>>), ParseError> {
        let doc = ev.doc;
        let ty = ev.get(TYPE_FIELD)?.and_then(|v| doc.str_of(v));
        let mut status = ev.get(STATUS)?.and_then(|v| doc.str_of(v)).and_then(status_word);
        let mut func_name: Option<Cow<'a, str>> = match ev.get(FUNCTION)? {
            Some(n) => Some(match doc.str_of(n) {
                Some(s) => Cow::Borrowed(s),
                None => Cow::Owned(doc.canonical(n)),
            }),
            None => None,
        };
        if let Some(t) = ty {
            match status_word(t) {
                Some(s) if status.is_none() => status = Some(s),
                Some(_) => {}
                None if func_name.is_none() => func_name = Some(Cow::Borrowed(t)),
                None => {}
            }
        }
        Ok((
            status,
            func_name.map(|n| {
                let f = function_word(&n);
                (n, f)
            }),
        ))
    }

    fn key_and_value<'a>(
        &self,
        ev: &Ev<'a>,
        value_names: &[Alias],
    ) -> Result<(Option<String>, Option<Node>), ParseError> {
        let doc = ev.doc;
        let key = match ev.get(KEY)? {
            None => None,
            Some(n) if doc.is_null(n) => None,
            Some(n) => Some(process_name(doc, n)),
        };
        let value = ev.get(value_names)?;
        if self.opts.independent_tuples {
            if let Some(View::Array(t)) = value.map(|v| doc.view(v)) {
                if t.len() == 2 {
                    let k = process_name(doc, t[0]);
                    return Ok((Some(k), Some(t[1])));
                }
            }
        }
        Ok((key, value))
    }

    fn run(mut self, events: &[Node]) -> Result<ParsedHistory, ParseError> {
        // Every event is tagged once (`Ev::new`), for the three passes.
        let evs: Vec<Ev<'_>> = events.iter().enumerate().map(|(i, &v)| Ev::new(i, v, self.doc, self.inexact)).collect();
        let split = evs.iter().any(|ev| self.is_invocation(ev));
        if split {
            self.run_split(&evs)?;
        } else {
            self.run_records(&evs)?;
        }
        self.finish(&evs)
    }

    // -- completed records ---------------------------------------------

    fn run_records(&mut self, evs: &[Ev<'_>]) -> Result<(), ParseError> {
        for ev in evs {
            let (index, v) = (ev.index, ev.v);
            if !self.doc.is_object(v) {
                self.anomaly(
                    Anomaly::Ignored { event: index, reason: "not an object".into() },
                    ev.err("an event must be an object"),
                )?;
                continue;
            }
            let (status, func) = self.status_and_function(ev)?;
            let Some((name, func)) = func else {
                return Err(ParseError::UnknownOpType { index, got: "<missing>".into() });
            };
            let Some(func) = func else {
                return Err(ParseError::UnknownOpType { index, got: name.into_owned() });
            };
            if status == Some(Status::Fail) {
                self.failed += 1;
                continue;
            }
            // The process as written is read again from the record when the
            // origins are built (`record_process`): no string per record here.
            let (client, explicit_client, process) = match ev.get(PROCESS)? {
                Some(p) => (self.client_id(p), true, None),
                None => (0, false, None),
            };
            let (key, value) = self.key_and_value(ev, if func == Func::Read { VALUE_READ } else { VALUE })?;
            let time = ev.opt_time(TIME)?;
            let start = ev.opt_time(START)?.or(time).ok_or(ParseError::MissingTimestamp { index, field: "start" })?;
            let end_field = ev.opt_time(END)?;
            // `ok` is a response time when it is a number (`invoke`/`ok`
            // notation) and a success flag when it is a boolean.
            let ok_time = match ev.get(OK_FIELD)? {
                Some(t) if matches!(self.doc.view(t), View::Int(_) | View::Float(_)) => Some(ev.time(t)?),
                _ => None,
            };
            if let (Some(a), Some(b)) = (end_field, ok_time) {
                if a != b {
                    return Err(ParseError::ConflictingFields { index, first: "end".into(), second: "ok".into() });
                }
            }
            let mut end = end_field.or(ok_time).or(time);
            let indeterminate = status == Some(Status::Info);
            if indeterminate {
                end = None;
            } else if end.is_none() {
                self.anomaly(
                    Anomaly::MissingResponse { event: index },
                    ParseError::MissingTimestamp { index, field: "end" },
                )?;
            }
            let op = self.record_op(ev, func, status, value, indeterminate)?;
            let Some(op) = op else { continue };
            self.push_draft(index, client, explicit_client, key, op, start, end, false, process)?;
        }
        Ok(())
    }

    fn success_flag(&self, ev: &Ev<'_>) -> Result<Option<bool>, ParseError> {
        let flag = |n: Option<Node>| match n.map(|n| self.doc.view(n)) {
            Some(View::Bool(b)) => Some(b),
            _ => None,
        };
        let named = flag(ev.get(SUCCESS)?);
        let ok = flag(ev.get(OK_FIELD)?);
        match (named, ok) {
            (Some(a), Some(b)) if a != b => {
                Err(ParseError::ConflictingFields { index: ev.index, first: "success".into(), second: "ok".into() })
            }
            (a, b) => Ok(a.or(b)),
        }
    }

    fn record_op(
        &mut self,
        ev: &Ev<'_>,
        func: Func,
        status: Option<Status>,
        value: Option<Node>,
        indeterminate: bool,
    ) -> Result<Option<RawOp>, ParseError> {
        let index = ev.index;
        let doc = self.doc;
        let op = match func {
            Func::Read => {
                let observed = if indeterminate { None } else { self.observed_value(value, index)? };
                RawOp::Read(observed)
            }
            Func::Write => {
                let v = match value.or(ev.get(NEW_FIELD)?) {
                    Some(v) if !doc.is_null(v) => v,
                    _ => return Err(ParseError::WriteWithoutValue { index }),
                };
                RawOp::Write(raw_val(doc, v, index, self.inexact)?)
            }
            Func::Cas => {
                let (e, n) = match value.map(|v| doc.view(v)) {
                    Some(View::Array(pair)) if pair.len() == 2 => (Some(pair[0]), Some(pair[1])),
                    _ => (ev.get(EXPECTED)?, ev.get(NEW)?),
                };
                let (Some(e), Some(n)) = (e, n) else { return Err(ParseError::WriteWithoutValue { index }) };
                let outcome = if indeterminate {
                    None
                } else {
                    match (self.success_flag(ev)?, status) {
                        (Some(b), _) => Some(b),
                        (None, Some(Status::Ok)) => Some(true),
                        _ => None,
                    }
                };
                if outcome == Some(false) && self.opts.failed_cas == FailedCas::Drop && status == Some(Status::Fail) {
                    self.failed += 1;
                    return Ok(None);
                }
                RawOp::Cas(raw_val(doc, e, index, self.inexact)?, raw_val(doc, n, index, self.inexact)?, outcome)
            }
            Func::Swap => {
                let new = ev.get(NEW)?.or(value);
                let Some(new) = new.filter(|&v| !doc.is_null(v)) else {
                    return Err(ParseError::WriteWithoutValue { index });
                };
                let observed = if indeterminate { None } else { self.observed_value(ev.get(OBSERVED)?, index)? };
                RawOp::Swap(raw_val(doc, new, index, self.inexact)?, observed)
            }
            Func::FetchAdd | Func::Add => {
                let delta = ev.get(DELTA)?.or(if func == Func::Add { value } else { None });
                let delta = delta_of(doc, delta.or(value), index, self.inexact)?;
                let observed = if indeterminate { None } else { self.observed_value(ev.get(OBSERVED)?, index)? };
                RawOp::FetchAdd(delta, observed)
            }
        };
        Ok(Some(op))
    }

    #[allow(clippy::too_many_arguments)]
    fn push_draft(
        &mut self,
        event: usize,
        client: usize,
        explicit_client: bool,
        key: Option<String>,
        op: RawOp,
        start: i128,
        end: Option<i128>,
        orphan: bool,
        process: Option<String>,
    ) -> Result<(), ParseError> {
        let (start, end) = match end {
            Some(e) if e < start => {
                let a = Anomaly::ReversedInterval { event, start: clamp_u64(start), end: clamp_u64(e) };
                let err = ParseError::ReversedInterval { index: event, start: clamp_u64(start), end: clamp_u64(e) };
                match self.opts.reversed_intervals {
                    ReversedIntervals::Reject => return Err(err),
                    ReversedIntervals::Hull if self.opts.strict => return Err(err),
                    ReversedIntervals::Hull => {
                        self.anomalies.push(a);
                        (e, Some(start))
                    }
                }
            }
            other => (start, other),
        };
        self.drafts.push(Draft {
            event,
            client,
            explicit_client,
            key: key.unwrap_or_else(|| DEFAULT_KEY.to_string()),
            op,
            start,
            end,
            orphan,
            process,
        });
        Ok(())
    }

    // -- split events (Jepsen) -------------------------------------------

    fn run_split(&mut self, evs: &[Ev<'_>]) -> Result<(), ParseError> {
        let mut open: BTreeMap<String, Invocation> = BTreeMap::new();
        for ev in evs {
            let (index, v) = (ev.index, ev.v);
            if !self.doc.is_object(v) {
                self.anomaly(
                    Anomaly::Ignored { event: index, reason: "not an object".into() },
                    ev.err("an event must be an object"),
                )?;
                continue;
            }
            let (status, func) = self.status_and_function(ev)?;
            let Some(pv) = ev.get(PROCESS)? else {
                self.anomaly(Anomaly::MissingProcess { event: index }, ev.err("split events need a process"))?;
                // Unpaired, its effect is unknown: if it names an operation,
                // its key cannot be verified (dropping it could invent a
                // violation).
                if func.is_some() {
                    let (key, _) = self.key_and_value(ev, VALUE_READ)?;
                    self.unsupported_key(key);
                }
                continue;
            };
            let pname = process_name(self.doc, pv);
            if self.doc.str_of(pv).is_some() && pname == "nemesis" {
                self.anomalies.push(Anomaly::Ignored { event: index, reason: "nemesis event".into() });
                continue;
            }
            let client = self.client_id(pv);
            let time = ev.opt_time(TIME)?.or(ev.opt_time(START)?).or(ev.opt_time(END)?);
            let Some(time) = time else {
                return Err(ParseError::MissingTimestamp { index, field: "start" });
            };
            let read_like = matches!(func, Some((_, Some(Func::Read))));
            let (key, value) =
                self.key_and_value(ev, if read_like || status != Some(Status::Invoke) { VALUE_READ } else { VALUE })?;
            match status {
                Some(Status::Invoke) => {
                    if let Some(prev) = open.remove(&pname) {
                        self.anomaly(
                            Anomaly::DuplicateInvoke { event: index, process: pname.clone() },
                            ParseError::DuplicateInvoke { index },
                        )?;
                        self.close(prev, None, Status::Info, None)?;
                    }
                    let func_kind = self.function_or_unsupported(index, &func, &key)?;
                    open.insert(
                        pname.clone(),
                        Invocation {
                            event: index,
                            func: func_kind,
                            client,
                            key,
                            value,
                            extra_new: ev.get(NEW)?,
                            extra_expected: ev.get(EXPECTED)?,
                            start: time,
                            process: Some(pname),
                            orphan: false,
                        },
                    );
                }
                Some(st @ (Status::Ok | Status::Fail | Status::Info)) => {
                    let inv = match open.remove(&pname) {
                        Some(inv) => inv,
                        None => {
                            // A completion without invocation (a log cut
                            // after the invocation): the operation happened,
                            // or may have, at an unknown time before `time`.
                            // Dropping it could take away the source of a
                            // read; it is kept with the earliest start.
                            self.anomaly(
                                Anomaly::OrphanCompletion { event: index, process: pname.clone() },
                                ParseError::OrphanCompletion { index },
                            )?;
                            let func_kind = self.function_or_unsupported(index, &func, &key)?;
                            Invocation {
                                event: index,
                                func: func_kind,
                                client,
                                key: key.clone(),
                                value: None,
                                extra_new: ev.get(NEW)?,
                                extra_expected: ev.get(EXPECTED)?,
                                start: time,
                                process: Some(pname),
                                orphan: true,
                            }
                        }
                    };
                    let completion = Completion {
                        value,
                        observed: ev.get(OBSERVED)?,
                        key,
                        success: self.success_flag(ev)?,
                    };
                    let end = if st == Status::Info { None } else { Some(time) };
                    self.close(inv, end, st, Some(completion))?;
                }
                None => {
                    self.anomaly(
                        Anomaly::Ignored { event: index, reason: "event without a status".into() },
                        ev.err("split events need a type of invoke, ok, fail or info"),
                    )?;
                    // Neither invocation nor completion: if it names an
                    // operation, its effect is unknown.
                    if func.is_some() {
                        self.unsupported_key(key);
                    }
                }
            }
        }
        // Invocations that never completed are pending.
        let leftovers: Vec<Invocation> = open.into_values().collect();
        for inv in leftovers {
            self.close(inv, None, Status::Info, None)?;
        }
        Ok(())
    }

    fn close(
        &mut self,
        inv: Invocation,
        end: Option<i128>,
        status: Status,
        done: Option<Completion>,
    ) -> Result<(), ParseError> {
        let key = inv.key.clone().or_else(|| done.as_ref().and_then(|c| c.key.clone()));
        let Some(func) = inv.func else {
            // Unknown operation: its key cannot be verified.
            self.unsupported_key(key);
            return Ok(());
        };
        if status == Status::Fail && !(func == Func::Cas && self.opts.failed_cas == FailedCas::Observation) {
            self.failed += 1;
            return Ok(());
        }
        let index = inv.event;
        let (orphan, process, client, start) = (inv.orphan, inv.process.clone(), inv.client, inv.start);
        match self.close_op(&inv, func, status, done, end) {
            Ok(op) => self.push_draft(index, client, !orphan, key, op, start, end, orphan, process),
            // A completion without invocation may lack the arguments only the
            // invocation carried (a swap's new value, a delta): its effect is
            // then unknown.
            Err(ParseError::WriteWithoutValue { .. }) if orphan => {
                self.unsupported_key(key);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// The operation an invocation and its completion describe.
    fn close_op(
        &mut self,
        inv: &Invocation,
        func: Func,
        status: Status,
        done: Option<Completion>,
        _end: Option<i128>,
    ) -> Result<RawOp, ParseError> {
        let index = inv.event;
        let known = status == Status::Ok || status == Status::Fail;
        let doc = self.doc;
        let completion_value = done.as_ref().and_then(|c| c.value);
        let op = match func {
            Func::Read => RawOp::Read(if known { self.observed_value(completion_value, index)? } else { None }),
            Func::Write => {
                let v = inv.value.or(completion_value).or(inv.extra_new);
                match v {
                    Some(v) if !doc.is_null(v) => RawOp::Write(raw_val(doc, v, index, self.inexact)?),
                    _ => return Err(ParseError::WriteWithoutValue { index }),
                }
            }
            Func::Cas => {
                let pair = inv.value.or(completion_value);
                let (e, n) = match pair.map(|p| doc.view(p)) {
                    Some(View::Array(p)) if p.len() == 2 => (Some(p[0]), Some(p[1])),
                    _ => (inv.extra_expected, inv.extra_new),
                };
                let (Some(e), Some(n)) = (e, n) else { return Err(ParseError::WriteWithoutValue { index }) };
                let outcome = match status {
                    Status::Ok => Some(done.as_ref().and_then(|c| c.success).unwrap_or(true)),
                    Status::Fail => Some(false),
                    _ => None,
                };
                RawOp::Cas(raw_val(doc, e, index, self.inexact)?, raw_val(doc, n, index, self.inexact)?, outcome)
            }
            Func::Swap => {
                let new = inv.extra_new.or(inv.value);
                let Some(new) = new.filter(|&v| !doc.is_null(v)) else {
                    return Err(ParseError::WriteWithoutValue { index });
                };
                let observed = if known {
                    let explicit = done.as_ref().and_then(|c| c.observed);
                    self.observed_value(explicit.or(completion_value), index)?
                } else {
                    None
                };
                RawOp::Swap(raw_val(doc, new, index, self.inexact)?, observed)
            }
            Func::FetchAdd | Func::Add => {
                let delta = delta_of(doc, inv.value, index, self.inexact)?;
                let observed = if known {
                    let explicit = done.as_ref().and_then(|c| c.observed);
                    // A counter `add` echoes its delta; only fetch-add returns
                    // the previous value in `value`.
                    let fallback = if func == Func::FetchAdd { completion_value } else { None };
                    self.observed_value(explicit.or(fallback), index)?
                } else {
                    None
                };
                RawOp::FetchAdd(delta, observed)
            }
        };
        Ok(op)
    }

    /// The function an event names; an unknown or missing one is an anomaly
    /// (an error in strict mode) and makes the event's key unverifiable.
    fn function_or_unsupported(
        &mut self,
        index: usize,
        func: &Option<NamedFunc<'_>>,
        key: &Option<String>,
    ) -> Result<Option<Func>, ParseError> {
        let name = match func {
            Some((_, Some(f))) => return Ok(Some(*f)),
            Some((name, None)) => name.to_string(),
            None => "<missing>".to_string(),
        };
        self.anomaly(
            Anomaly::UnknownFunction { event: index, name: name.clone() },
            ParseError::UnknownOpType { index, got: name },
        )?;
        self.unsupported_key(key.clone());
        Ok(None)
    }

    fn observed_value(&self, v: Option<Node>, index: usize) -> Result<Option<RawVal>, ParseError> {
        Ok(match v {
            None => None,
            Some(v) if self.doc.is_null(v) => match self.opts.null_read {
                NullRead::Indeterminate => None,
                NullRead::Value(x) => Some(RawVal::Int(x as i128)),
            },
            Some(v) => Some(raw_val(self.doc, v, index, self.inexact)?),
        })
    }

    // -- finishing -------------------------------------------------------

    fn finish(mut self, evs: &[Ev<'_>]) -> Result<ParsedHistory, ParseError> {
        // A completion without invocation was invoked at an unknown time
        // before its response: give it the earliest time of the log, which
        // only removes real-time constraints (no operation responds earlier).
        let earliest = self
            .drafts
            .iter()
            .filter(|d| !d.orphan)
            .map(|d| d.start)
            .chain(self.drafts.iter().filter_map(|d| d.end))
            .min();
        if let Some(t0) = earliest {
            for d in self.drafts.iter_mut().filter(|d| d.orphan) {
                d.start = t0.min(d.end.unwrap_or(d.start));
            }
        }
        // Negative timestamps: subtract the smallest one from every timestamp.
        let min_time = self.drafts.iter().map(|d| d.start).chain(self.drafts.iter().filter_map(|d| d.end)).min();
        let mut base: i128 = 0;
        if let Some(m) = min_time.filter(|&m| m < 0) {
            match self.opts.negative_times {
                NegativeTimes::Shift if !self.opts.strict => {
                    base = m;
                    let offset = m.checked_neg().map_or(u64::MAX, clamp_u64);
                    self.anomalies.push(Anomaly::NegativeTimesShifted { offset });
                }
                _ => {
                    let d = self.drafts.iter().find(|d| d.start < 0 || d.end.is_some_and(|e| e < 0));
                    return Err(ParseError::NegativeTime { index: d.map_or(0, |d| d.event) });
                }
            }
        }

        // Register values: integers map to u64 (two's complement); anything
        // else switches to interning every value in order of appearance.
        // Two's complement is a bijection only while the log writes values
        // from 2^63 on in one way: a negative literal and a literal >= 2^63
        // could be the same 64-bit word or two different numbers. Distinct
        // literals are then distinct values (interned, exact), and arithmetic,
        // which needs one representation, is refused (DEF-30).
        let (mut negative, mut high, mut all_u64) = (None, None, true);
        for d in &self.drafts {
            for_each_raw_val(&d.op, |v| {
                match v {
                    RawVal::Int(i) if *i < 0 && negative.is_none() => negative = Some(v.clone()),
                    RawVal::Int(i) if *i >= 1i128 << 63 && high.is_none() => high = Some(v.clone()),
                    _ => {}
                }
                all_u64 &= int_u64(v).is_some();
            });
        }
        let mixed = negative.is_some() && high.is_some();
        let ints_only = !mixed && all_u64;
        let mut names: Vec<String> = Vec::new();
        let mut ids: HashMap<String, u64> = HashMap::new();
        if !ints_only {
            if let Some(d) = self.drafts.iter().find(|d| matches!(d.op, RawOp::FetchAdd(..))) {
                if let (true, Some(n), Some(h)) = (mixed, &negative, &high) {
                    return Err(ParseError::Event {
                        index: d.event,
                        message: format!(
                            "register values mix negative integers and integers from 2^63 on ({} and {}): as \
                             64-bit words they may denote the same number, and fetch-add needs a single \
                             representation; write every value one way",
                            n.canonical(),
                            h.canonical()
                        ),
                    });
                }
                return Err(ParseError::NonIntegerArithmetic { index: d.event });
            }
        }
        let signed_values = ints_only && negative.is_some();
        let mut map = |v: &RawVal| -> u64 {
            if ints_only {
                int_u64(v).expect("checked")
            } else {
                let c = v.canonical();
                *ids.entry(c.clone()).or_insert_with(|| {
                    names.push(c);
                    (names.len() - 1) as u64
                })
            }
        };

        let mut ops = Vec::with_capacity(self.drafts.len());
        let mut pending = 0;
        for d in self.drafts.iter_mut() {
            // Checked: a shift by up to 2^127 must not wrap around.
            let shifted = |t: i128| t.checked_sub(base).filter(|&t| t < PENDING as i128);
            let too_large = || ParseError::Event { index: d.event, message: "timestamp too large".into() };
            let start = shifted(d.start).ok_or_else(too_large)?;
            let end = match d.end {
                Some(e) => Some(shifted(e).ok_or_else(too_large)?),
                None => None,
            };
            let op = match &d.op {
                RawOp::Read(o) => Op::Read { observed: o.as_ref().map(&mut map) },
                RawOp::Write(v) => Op::Write { value: map(v) },
                RawOp::Cas(e, n, outcome) => Op::Cas { expected: map(e), new: map(n), outcome: *outcome },
                RawOp::Swap(n, o) => Op::Swap { new: map(n), observed: o.as_ref().map(&mut map) },
                RawOp::FetchAdd(delta, o) => {
                    Op::FetchAdd { delta: wrap_i128(*delta), observed: o.as_ref().map(&mut map) }
                }
            };
            if end.is_none() {
                pending += 1;
            }
            ops.push(Operation {
                client_id: d.client,
                key: std::mem::take(&mut d.key),
                op,
                start: start as u64,
                end: end.map_or(PENDING, |e| e as u64),
            });
        }

        // Sequential clients: an operation may not start before the previous
        // one of the same client responded.
        let mut by_client: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (i, d) in self.drafts.iter().enumerate() {
            if d.explicit_client {
                by_client.entry(d.client).or_default().push(i);
            }
        }
        for (client, mut list) in by_client {
            list.sort_by_key(|&i| (ops[i].start, i));
            for w in list.windows(2) {
                let (a, b) = (&ops[w[0]], &ops[w[1]]);
                if b.start < a.end {
                    self.anomaly(
                        Anomaly::OverlappingClientOps { client, first: w[0], second: w[1] },
                        ParseError::OverlappingClientOps { client, first: w[0], second: w[1] },
                    )?;
                }
            }
        }

        let origins = self
            .drafts
            .iter()
            .map(|d| {
                let ev = &evs[d.event];
                Origin {
                    event: d.event,
                    id: ev.first(ID).map(|v| process_name(self.doc, v)),
                    // A completed record names its process here, not in its draft.
                    process: d.process.clone().or_else(|| ev.first(PROCESS).map(|p| process_name(self.doc, p))),
                }
            })
            .collect();
        Ok(ParsedHistory {
            ops,
            anomalies: self.anomalies,
            value_names: (!ints_only).then_some(names),
            events: evs.len(),
            pending,
            failed: self.failed,
            origins,
            unsupported_keys: self.unsupported.into_iter().collect(),
            signed_values,
        })
    }
}

struct Completion {
    value: Option<Node>,
    observed: Option<Node>,
    key: Option<String>,
    success: Option<bool>,
}

/// The register values an operation mentions.
fn op_values(op: &Op) -> Vec<u64> {
    match *op {
        Op::Read { observed } => observed.into_iter().collect(),
        Op::Write { value } => vec![value],
        Op::Cas { expected, new, .. } => vec![expected, new],
        Op::Swap { new, observed } => std::iter::once(new).chain(observed).collect(),
        Op::FetchAdd { observed, .. } => observed.into_iter().collect(),
    }
}

/// Calls `f` on every register value an operation mentions (no allocation).
fn for_each_raw_val<'a>(op: &'a RawOp, mut f: impl FnMut(&'a RawVal)) {
    match op {
        RawOp::Read(o) => o.iter().for_each(f),
        RawOp::Write(v) => f(v),
        RawOp::Cas(e, n, _) => {
            f(e);
            f(n)
        }
        RawOp::Swap(n, o) => {
            f(n);
            o.iter().for_each(f)
        }
        RawOp::FetchAdd(_, o) => o.iter().for_each(f),
    }
}

fn int_u64(v: &RawVal) -> Option<u64> {
    match v {
        RawVal::Int(i) if *i >= 0 && *i <= u64::MAX as i128 => Some(*i as u64),
        RawVal::Int(i) if *i < 0 && *i >= i64::MIN as i128 => Some(*i as i64 as u64),
        _ => None,
    }
}

fn wrap_i128(d: i128) -> u64 {
    d as u64
}

fn clamp_u64(x: i128) -> u64 {
    x.clamp(0, u64::MAX as i128) as u64
}

#[cfg(test)]
mod tag_tests {
    use super::*;

    /// The compile-time tags, the run-time match and the alias lists agree.
    #[test]
    fn alias_tags_are_consistent() {
        for (i, name) in ALIAS_NAMES.iter().enumerate() {
            assert_eq!(alias_tag(name), i as u8, "{name}");
            assert_eq!(const_tag(name), i as u8, "{name}");
        }
        assert_eq!(alias_tag("unknown_field"), NO_TAG);
        for list in [PROCESS, FUNCTION, STATUS, KEY, VALUE_READ, VALUE, START, END, TIME, EXPECTED, NEW, SUCCESS, OBSERVED, DELTA, TYPE_FIELD, OK_FIELD, NEW_FIELD, ID] {
            for a in list {
                assert_eq!(alias_tag(a.name), a.tag, "{}", a.name);
            }
        }
    }

    /// Lookups on the arena document: the first present alias wins, a
    /// conflicting duplicate is an error, `first` ignores conflicts.
    #[test]
    fn lookups_follow_the_alias_order() {
        let text = r#"{"process": "p1", "f": "cas", "key": "x", "value": [1, 2], "start": 10, "end": 20, "ok": true, "id": "req-1", "val": [1, 3], "extra": null}"#;
        let doc = Doc::parse(text, 128, Some(InputFormat::Json), alias_tag).unwrap();
        let inexact = HashMap::new();
        let ev = Ev::new(0, doc.values[0], &doc, &inexact);
        assert!(matches!(ev.get(VALUE), Err(ParseError::ConflictingFields { .. })));
        assert_eq!(doc.canonical(ev.first(VALUE).unwrap()), "[1,2]");
        assert_eq!(doc.str_of(ev.get(KEY).unwrap().unwrap()), Some("x"));
        assert_eq!(doc.str_of(ev.get(PROCESS).unwrap().unwrap()), Some("p1"));
        assert_eq!(doc.str_of(ev.first(ID).unwrap()), Some("req-1"));
        assert_eq!(ev.get(TIME).unwrap(), None);
        assert_eq!(ev.opt_time(START).unwrap(), Some(10));
        assert!(matches!(doc.view(ev.get(OK_FIELD).unwrap().unwrap()), View::Bool(true)));
        assert_eq!(doc.fields_of(doc.values[0]).last().map(|f| f.tag), Some(NO_TAG));
    }
}
