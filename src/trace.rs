//! Diagnostic events of the search (cargo feature `trace`, off by default;
//! never part of a release build). They explain an inconclusive search: the
//! node milestones it paused at, how deep it got, which observations the
//! source prune blamed, and every local refutation attempt with its outcome.
//!
//! Events are JSON lines, collected in one process-wide buffer (keys may be
//! decided on worker threads). Operations are named by their input index.

use std::sync::Mutex;

static EVENTS: Mutex<Vec<String>> = Mutex::new(Vec::new());
static WATCH: Mutex<Vec<usize>> = Mutex::new(Vec::new());

pub(crate) fn emit(line: String) {
    EVENTS.lock().unwrap_or_else(|e| e.into_inner()).push(line);
}

/// Takes the events recorded so far.
pub fn take() -> Vec<String> {
    std::mem::take(&mut *EVENTS.lock().unwrap_or_else(|e| e.into_inner()))
}

/// Input indices to follow: the events say where they sit in the search
/// order and whether each window holds them.
pub fn watch(gidx: &[usize]) {
    *WATCH.lock().unwrap_or_else(|e| e.into_inner()) = gidx.to_vec();
}

pub(crate) fn watched() -> Vec<usize> {
    WATCH.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// `[a,b,c]`, or `{"len":n,"first":a,"last":z}` past eight entries.
pub(crate) fn list(v: &[usize]) -> String {
    if v.len() <= 8 {
        format!("[{}]", v.iter().map(usize::to_string).collect::<Vec<_>>().join(","))
    } else {
        format!(r#"{{"len":{},"first":{},"last":{}}}"#, v.len(), v[0], v[v.len() - 1])
    }
}
