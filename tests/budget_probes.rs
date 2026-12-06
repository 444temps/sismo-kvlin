//! Current budget semantics, pinned (docs/budget-contract.md, section 3).
//! These tests document the 1.1 behavior, boundary cases included; changing
//! it needs a versioned budget contract, not a silent edit.
use std::time::{Duration, Instant};

use kvlin::sim::{simulate, Mix, SimConfig};
use kvlin::*;

fn three_writes() -> Vec<Operation> {
    vec![
        Operation::write(0, "x", 1, 0, 10),
        Operation::write(1, "x", 2, 0, 10),
        Operation::write(2, "x", 3, 0, 10),
        Operation::read(3, "x", 2, 11, 12),
        Operation::read(4, "x", 2, 13, 14),
    ]
}

fn search_only() -> Config {
    Config::default().without_fast_path().without_static_checks().without_timeout().with_initial_value(0)
}

#[test]
fn max_nodes_allows_one_transition_less_than_its_value() {
    let h = three_writes();
    let r = check_report(&h, &search_only());
    assert!(r.verdict.is_linearizable());
    let needed = r.keys[0].stats.search.nodes;
    assert_eq!(needed, 7);
    for m in 0..=needed {
        let r = check_report(&h, &search_only().with_max_nodes(m));
        assert_eq!(r.keys[0].verdict, KeyVerdict::Inconclusive(Reason::NodeBudget), "max_nodes = {m}");
        assert_eq!(r.keys[0].stats.search.nodes, m.max(1), "the refused transition is counted");
    }
    assert!(check_report(&h, &search_only().with_max_nodes(needed + 1)).verdict.is_linearizable());
}

#[test]
fn keys_decided_without_a_transition_ignore_the_node_budget() {
    let stale = vec![Operation::write(0, "x", 1, 0, 1), Operation::read(1, "x", 2, 2, 3)];
    let r = check_report(&stale, &search_only().with_max_nodes(0));
    assert!(matches!(r.verdict, Linearizability::Invalid(_)));
    assert_eq!(r.keys[0].stats.search.nodes, 0);
    let r = check_report(&stale, &Config::default().with_max_nodes(0));
    assert_eq!(r.keys[0].stats.engine, Engine::Zones);
}

#[test]
fn the_node_budget_also_bounds_each_minimization_decision() {
    // With 0 or 1 node, the decisions of the minimizer that need a transition
    // are inconclusive: the violation stands, uncertified. (A read of a value
    // nobody writes is a core on its own, decided without a transition since
    // the closure of AUDIT.md 5.2 stopped requiring an overwrite that rules
    // out nothing: here the overwrite rules out the earlier write of 2.)
    let stale = vec![
        Operation::write(0, "x", 2, 0, 1),
        Operation::write(1, "x", 1, 2, 3),
        Operation::read(2, "x", 2, 4, 5),
    ];
    for (m, want) in [(0, Minimality::Unminimized), (1, Minimality::Unminimized), (2, Minimality::SubsetMinimal)] {
        let Linearizability::Invalid(c) = check_linearizability_with(&stale, &search_only().with_max_nodes(m)) else {
            panic!("refuted at the root")
        };
        assert_eq!(c.minimality, want, "max_nodes = {m}");
    }
}

// Budget contract v1 (kvlin 1.2.0, DEF-11): the deadline covers every phase
// of the decision of a key, not only the search. Up to 1.2.0-dev.2 a zero
// timeout still let the polynomial procedures decide, and every key was
// prepared after the deadline (`a_zero_timeout_still_lets_polynomial_
// procedures_decide`, `the_timeout_does_not_bound_preparation`).
#[test]
fn a_zero_timeout_decides_nothing() {
    let stale = vec![Operation::write(0, "x", 1, 0, 1), Operation::read(1, "x", 2, 2, 3)];
    let r = check_report(&stale, &Config::default().with_timeout(Duration::ZERO));
    assert!(r.verdict.is_inconclusive());
    assert_eq!(r.keys[0].verdict, KeyVerdict::Inconclusive(Reason::Timeout));
    assert_eq!(r.keys[0].stats.searched, 0, "the key is not even prepared");
    // Without a deadline, the same key is refuted by a polynomial procedure.
    let r = check_report(&stale, &Config::default().without_timeout());
    assert!(matches!(r.verdict, Linearizability::Invalid(_)));
    assert_eq!(r.keys[0].stats.engine, Engine::Zones);
    let r = check_report(&three_writes(), &search_only().with_timeout(Duration::ZERO));
    assert!(r.verdict.is_inconclusive());
}

#[test]
fn an_expired_deadline_stops_preparing_keys() {
    // Past the deadline no key is prepared: every key is inconclusive and
    // none was normalized.
    let ops = simulate(1, &SimConfig { clients: 20, keys: 100, ops: 50_000, ..SimConfig::default() }).ops;
    let s = Instant::now();
    let r = check_report(&ops, &Config::default().with_timeout(Duration::ZERO));
    let took = s.elapsed();
    assert!(r.verdict.is_inconclusive());
    assert!(r.keys.iter().all(|k| matches!(k.verdict, KeyVerdict::Inconclusive(Reason::Timeout))));
    assert!(r.keys.iter().all(|k| k.stats.searched == 0));
    // Not a timing assertion: printed for the record.
    println!("100 keys, 50k ops, timeout 0: {took:?}");
}

#[test]
fn a_zero_memory_budget_does_not_cover_the_initial_table() {
    let r = check_report(&three_writes(), &search_only().with_max_memory(0));
    assert!(r.verdict.is_linearizable());
    // A search that must grow its table is refused.
    let ops = simulate(
        10,
        &SimConfig { clients: 16, ops: 5000, values: 4, mix: Mix::all(), lost_response: (1, 4), max_latency: 50, ..SimConfig::default() },
    )
    .ops;
    let cfg = Config::default().with_initial_value(0).without_timeout().with_max_memory(0);
    let r = check_report(&ops, &cfg);
    println!("full mix, max_memory 0: {} ({:?})", r.verdict, r.keys[0].stats.search);
    assert_eq!(r.keys[0].verdict, KeyVerdict::Inconclusive(Reason::MemoryBudget));
}
