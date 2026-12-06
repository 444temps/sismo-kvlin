//! The example of README.md, kept compiling.
use kvlin::{check_linearizability_with, find_linearization, validate_linearization, Config, Operation};

#[test]
fn readme_example() {
    let history = vec![
        Operation::write(0, "x", 1, 0, 10).pending(), // réponse jamais reçue
        Operation::cas(1, "x", 1, 2, true, 5, 12),
        Operation::read(2, "x", 2, 13, 14),
    ];
    let cfg = Config::default().with_initial_value(0).with_clock_skew(1);
    assert!(check_linearizability_with(&history, &cfg).is_linearizable());
    let lin = find_linearization(&history, &cfg).unwrap();
    validate_linearization(&history, &lin, &cfg).unwrap();
}
