# SISMO kvlin

kvlin is a dependency-free Rust tool for checking whether concurrent histories
of key/value registers can be explained by a sequential execution that respects
real-time ordering. It supports reads, writes, compare-and-set, swap and
fetch-and-add, and can report a conflict or witness where applicable.

## Build and run

```sh
cargo build --release --locked
cargo test --release --locked
cargo run --release --locked -- --help
cargo run --release --locked -- --initial 0 --format json history.json
```

See the [integration guide](docs/guide-integration.md) and
[JSON verdict format](docs/format-sortie-json.md). The checker distinguishes
accepted histories, proven violations, inconclusive runs, invalid or unsupported
inputs, and internal errors. A timeout is not acceptance. Results apply to the
supplied log and model, not to the underlying system in general. Register checks
do not establish cross-key transaction isolation or other multi-key invariants.

## Benchmark evidence

On the October 2026 C3 synthetic register benchmark, kvlin 1.2.0 resolved
82 of 82 histories within budget, versus 41 for Porcupine and 42 for Knossos.
kvlin established all 26 injected violations; the other tools did not conclude
on those 26 histories. This is a result on that benchmark, not a general
performance or accuracy ranking. Porcupine had higher throughput on small,
easy histories in the same comparison. The raw internal benchmark corpus is
not included in this repository.

## Scope and license

This standalone snapshot contains the kvlin 1.2.1 core, CLI, regression tests
and selected examples/documents. It does not contain the full SISMO product,
the internal benchmark, or its historical comparison implementation.

Licensed under either the [MIT license](LICENSE-MIT) or
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
