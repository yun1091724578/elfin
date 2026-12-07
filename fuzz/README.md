# Elfin Cargo-Fuzz Harness

Standalone `libFuzzer` fuzzing package isolated from the root workspace (`[workspace]` in `fuzz/Cargo.toml`) so nightly fuzzing dependencies never mutate the pinned root `Cargo.lock`.

## Targets

- `sse_parser`: `elfin_provider::sse::SseParser` arbitrary chunking + `finish()`.
- `partial_json`: `elfin_provider::partial_json::{parse_partial_json, maybe_parse_partial_json, parse_final_tool_args}`.
- `jsonl_session`: `elfin_session::{encode_session_filename, JsonlSessionStore::repair, JsonlSessionStore::load}` against arbitrary JSONL bytes.
- `remote_wire`: `elfin_tools::remote::wire::{read_bounded_line, HostToWorker, WorkerToHost}`.

## Running Locally (Linux / macOS with Rust nightly)

```bash
cargo install cargo-fuzz
cargo +nightly fuzz run --fuzz-dir fuzz sse_parser
cargo +nightly fuzz run --fuzz-dir fuzz partial_json
cargo +nightly fuzz run --fuzz-dir fuzz jsonl_session
cargo +nightly fuzz run --fuzz-dir fuzz remote_wire
```

For deterministic offline property tests on Windows/stable CI, see `crates/*/tests/fuzz_*.rs`.
