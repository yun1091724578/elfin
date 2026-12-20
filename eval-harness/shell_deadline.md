# Locate Shell timeout overruns

Set `ELFIN_SHELL_TIMING=1` on the process hosting the tools service. Capture stderr separately from JSONL. Each completed shell handler emits one `elfin.shell_io` record with run ID, call ID and monotonic offsets in microseconds. IDs can repeat across processes. A dropped future may leave no record. A handler can include several internal commands. Split at each deadline marker and never combine clocks across processes.

| Difference | What it measures |
|---|---|
| spawn_worker minus spawn_queued | Submission to blocking worker entry |
| spawned minus spawn_worker | Path checks, staging and launch |
| timeout_observed minus deadline | Late observation, including time spent awaiting other work or host suspension |
| cleanup_worker minus cleanup_queued | Cleanup scheduling delay |
| terminate_returned minus cleanup_worker | Time spent in the managed termination call |
| outputs_read minus terminate_returned | Output reads after forced termination |
| files_released minus outputs_read | Temporary file object destruction |
| handler_done minus files_released | Final delivery to the handler boundary, including any verification work |

The deadline is a target timestamp. Its position in the record does not mean time advanced before spawn. Normal exits have no timeout or forced termination stamp. Returned termination and file destructor calls do not attest that every descendant or file disappeared.

Run `cargo test --locked -p elfin-tools --lib shell::timing` for deterministic timeline inputs, task isolation and a live child timeout. For a large late observation compare host power events and independent process stalls over the same wall-clock interval. Only attribute a delay to process cleanup when the corresponding interval supports that claim. Keep existing cancellation, output and process ownership semantics.
