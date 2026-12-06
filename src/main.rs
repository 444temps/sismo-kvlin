//! `kvlin`: check a history file from the command line.
//!
//! Exit status: 0 linearizable, 1 not linearizable, 2 inconclusive,
//! 3 unreadable, insufficient or unsupported input, or bad arguments,
//! 4 internal error (a bug in kvlin, never a verdict on the history).
//! `--format json` prints one `sismo.verdict.v1` object on stdout and nothing
//! else (docs/format-sortie-json.md).

use std::io::Read;
use std::process::ExitCode;
use std::time::Duration;

use kvlin::job::{self, InputInfo, JobConfig, JobResult, JobStatus};
use kvlin::{parse_document, InputFormat, Minimize, ParseOptions, Value};

const USAGE: &str = "usage: kvlin [options] <history.json|history.jsonl|history.edn|->

Reads a history (JSON array, JSON Lines, or Jepsen EDN; completed records or
invoke/ok/fail/info events) and decides whether it is linearizable, key by key
(registers with read, write, cas, swap, fetch-add).

options:
  --format text|json      output for people (default) or one sismo.verdict.v1 JSON object
  --initial <literal>     every register starts at this value (an integer, possibly negative,
                          or any literal of the log; default: unrecorded, i.e. any value)
  --skew <n>              bound on each client clock's deviation: intervals widened by n on both sides
  --timeout-ms <n>        wall-clock budget for verification (default 5000; 0 = none)
  --minimize-timeout-ms <n>  budget for shrinking a counterexample (default 5000; 0 = none)
  --max-nodes <n>         deterministic budget per key search (at most n-1 transitions)
  --threads <n>           verify keys in parallel
  --strict                reject irregular logs instead of repairing them
  --independent           values are [key, value] tuples (Jepsen independent)
  --input-format auto|json|jsonl|edn   impose the syntax (default auto: JSON, then EDN)
  --allow-empty           accept a log with no operation to verify (default: exit 3)
  --no-minimize           report the whole refuted key
  --witness               print a validated linearization when one exists
  --quiet                 print only the verdict line
  --version, --help

exit status: 0 linearizable, 1 not linearizable, 2 inconclusive (never a pass),
3 unreadable, empty or unsupported input, or bad arguments, 4 internal error
";

struct Args {
    path: String,
    job: JobConfig,
    json: bool,
    quiet: bool,
}

enum Exit {
    Help,
    Version,
    Error(String),
}

fn num(it: &mut dyn Iterator<Item = String>, flag: &str) -> Result<u64, Exit> {
    let v = it.next().ok_or_else(|| Exit::Error(format!("{flag} needs a value")))?;
    v.parse::<u64>().map_err(|e| Exit::Error(format!("{flag} {v}: {e}")))
}

/// `--initial`: a JSON number or string literal, or else a bare string.
fn literal(text: &str) -> Value {
    match parse_document(text, 4) {
        Ok(mut v) if v.len() == 1 && matches!(v[0], Value::Int(_) | Value::Float(_) | Value::Str(_)) => v.remove(0),
        _ => Value::Str(text.to_string()),
    }
}

fn parse_args(args: &[String]) -> Result<Args, Exit> {
    let mut job = JobConfig::default();
    let mut path = None;
    let mut json = false;
    let mut quiet = false;
    let mut it = args.iter().cloned();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => return Err(Exit::Help),
            "-V" | "--version" => return Err(Exit::Version),
            "--format" => match it.next().as_deref() {
                Some("text") => json = false,
                Some("json") => json = true,
                other => return Err(Exit::Error(format!("--format: expected text or json, got {other:?}"))),
            },
            "--input-format" => {
                job.input_format = match it.next().as_deref() {
                    Some("auto") => None,
                    Some("json" | "jsonl") => Some(InputFormat::Json),
                    Some("edn") => Some(InputFormat::Edn),
                    other => {
                        return Err(Exit::Error(format!(
                            "--input-format: expected auto, json, jsonl or edn, got {other:?}"
                        )))
                    }
                }
            }
            "--initial" => {
                let v = it.next().ok_or_else(|| Exit::Error("--initial needs a value".into()))?;
                job.initial = Some(literal(&v));
            }
            "--timeout-ms" => {
                let ms = num(&mut it, &a)?;
                job.check.timeout = (ms > 0).then(|| Duration::from_millis(ms));
            }
            "--minimize-timeout-ms" => {
                let ms = num(&mut it, &a)?;
                job.check.minimize_timeout = (ms > 0).then(|| Duration::from_millis(ms));
            }
            "--max-nodes" => job.check = job.check.clone().with_max_nodes(num(&mut it, &a)?),
            "--skew" => job.check = job.check.clone().with_clock_skew(num(&mut it, &a)?),
            "--threads" => job.check = job.check.clone().with_threads(num(&mut it, &a)? as usize),
            "--strict" => {
                let independent = job.parse.independent_tuples;
                job.parse = ParseOptions::strict();
                job.parse.independent_tuples = independent;
            }
            "--independent" => job.parse.independent_tuples = true,
            "--allow-empty" => job.allow_empty = true,
            "--no-minimize" => job.check = job.check.clone().with_minimize(Minimize::Off),
            "--witness" => job.witness = true,
            "--quiet" => quiet = true,
            _ if a.starts_with('-') && a != "-" => return Err(Exit::Error(format!("unknown option {a}"))),
            _ if path.is_none() => path = Some(a),
            _ => return Err(Exit::Error("only one input file".into())),
        }
    }
    let path = path.ok_or_else(|| Exit::Error("missing input file".into()))?;
    Ok(Args { path, job, json, quiet })
}

/// The command line that reproduces a run (for the report).
fn reproduce(args: &[String]) -> String {
    let quote = |a: &String| {
        if a.is_empty() || a.chars().any(|c| c.is_whitespace() || "\"'$`\\".contains(c)) {
            format!("\"{}\"", a.replace('"', "\\\""))
        } else {
            a.clone()
        }
    };
    std::iter::once("kvlin".to_string()).chain(args.iter().map(quote)).collect::<Vec<_>>().join(" ")
}

fn emit(r: &JobResult, args: Option<&Args>, info: &InputInfo, json: bool) -> ExitCode {
    if json {
        let default = JobConfig::default();
        let cfg = args.map_or(&default, |a| &a.job);
        println!("{}", job::to_json(r, cfg, info));
    } else {
        print!("{}", job::to_text(r, args.is_some_and(|a| a.quiet)));
        if r.report.is_none() {
            if let Some(e) = &r.error {
                eprintln!("kvlin: {}", e.message);
            }
        }
    }
    ExitCode::from(r.status.exit_code())
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    // Known before the arguments are validated, so that even an argument
    // error is reported in the format asked for.
    let wants_json = argv.windows(2).any(|w| w[0] == "--format" && w[1] == "json");
    let args = match parse_args(&argv) {
        Ok(a) => a,
        Err(Exit::Help) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(Exit::Version) => {
            println!("kvlin {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(Exit::Error(msg)) => {
            if wants_json {
                let r = JobResult::input_error("arguments", msg);
                return emit(&r, None, &InputInfo { reproduce: reproduce(&argv), ..InputInfo::default() }, true);
            }
            eprintln!("kvlin: {msg}");
            eprint!("{USAGE}");
            return ExitCode::from(3);
        }
    };
    let mut data = Vec::new();
    let read = if args.path == "-" {
        std::io::stdin().read_to_end(&mut data).map(|_| ())
    } else {
        std::fs::read(&args.path).map(|d| data = d)
    };
    let info = InputInfo::of(&args.path, &data, reproduce(&argv));
    if let Err(e) = read {
        let r = JobResult::input_error("io", format!("{}: {e}", args.path));
        return emit(&r, Some(&args), &info, args.json);
    }
    let Ok(text) = std::str::from_utf8(&data) else {
        let r = JobResult::input_error("io", format!("{}: not UTF-8 text", args.path));
        return emit(&r, Some(&args), &info, args.json);
    };
    // A panic is a defect of kvlin, not a property of the history: it gets
    // an outcome of its own (the panic hook has already printed the message).
    let result = std::panic::catch_unwind(|| job::run(text, &args.job)).unwrap_or_else(|_| {
        JobResult::internal_error("kvlin panicked; this is a bug in kvlin, not a verdict on the history".into())
    });
    if result.status == JobStatus::InternalError && !args.json {
        eprintln!("kvlin: internal error: this is a bug in kvlin, not a verdict on the history");
    }
    emit(&result, Some(&args), &info, args.json)
}
