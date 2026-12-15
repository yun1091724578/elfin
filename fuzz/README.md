# Elfin Cargo-Fuzz Harness

Standalone `libFuzzer` fuzzing package isolated from the root workspace (`[workspace]` in `fuzz/Cargo.toml`) so nightly fuzzing dependencies never mutate the pinned root `Cargo.lock`.

## Targets

- `sse_parser`: `elfin_provider::sse::SseParser` arbitrary chunking + `finish()`.
- `partial_json`: `elfin_provider::partial_json::{parse_partial_json, maybe_parse_partial_json, parse_final_tool_args}`.
- `jsonl_session`: `elfin_session::{encode_session_filename, JsonlSessionStore::repair, JsonlSessionStore::load}` against arbitrary JSONL bytes.
- `remote_wire`: `elfin_tools::remote::wire::{read_bounded_line, HostToWorker, WorkerToHost}`.
- `path_policy`: `elfin_ir::{normalize_lexical_path, SensitivePathPolicy, wildcard_match, path_glob_match, escape_xml_tags, canonical_json_string}`.
- `permission_shell`: `elfin_permission::rules::{check_hard_deny, is_safe_readonly_shell_command, split_shell_subcommands, extract_shell_redirect_targets}` (verifies Hard-Deny / safe-read-only disjointness).
- `mcp_wire`: `elfin_tools::mcp::wire::{read_jsonrpc_response, parse_mcp_call_tool_result, validate_mcp_tool_name, cap_mcp_tool_description, validate_mcp_image}`.
- `sandbox_policy`: `elfin_sandbox::{normalize_allow_domain, parse_allow_preset, parse_credential_spec, parse_loopback_listen_addr, redact_secret_variants}`.

## Running Locally (Linux / macOS with Rust nightly)

```bash
cargo install cargo-fuzz
cargo +nightly fuzz run --fuzz-dir fuzz sse_parser
cargo +nightly fuzz run --fuzz-dir fuzz partial_json
cargo +nightly fuzz run --fuzz-dir fuzz jsonl_session
cargo +nightly fuzz run --fuzz-dir fuzz remote_wire
cargo +nightly fuzz run --fuzz-dir fuzz path_policy
cargo +nightly fuzz run --fuzz-dir fuzz permission_shell
cargo +nightly fuzz run --fuzz-dir fuzz mcp_wire
cargo +nightly fuzz run --fuzz-dir fuzz sandbox_policy
```

For deterministic offline property & crash-injection tests on Windows/stable CI, see `crates/*/tests/fuzz_*.rs` and the exhaustive WAL/batch fault-injection suites in `crates/sandbox`.
