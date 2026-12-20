# Measure Shell dispatch overhead

Use a local debug CLI with the loopback SSE fixture below. The fixture runs a fixed Git version check, a Python print, or a Python sleep in a disposable workspace. It requests the full-access profile used in the benchmark and keeps Auto approval active. Use a trusted local CLI, Python and Git. The server only supplies scripted test responses. It needs no model credentials.

```powershell
python -B eval-harness/shell_latency.py $cli --scenario empty --delay-ms 940
python -B eval-harness/shell_latency.py $cli --scenario short --delay-ms 0
python -B eval-harness/shell_latency.py $cli --scenario short --delay-ms 200
python -B eval-harness/shell_latency.py $cli --scenario short --delay-ms 940
python -B eval-harness/shell_latency.py $cli --scenario timeout
```

Stdout columns are scenario, tool call ID, shell duration in ms and outer gap in ms. The gap is the tool event interval minus the shell duration. Set aside the first of 31 samples. The timeout scenario runs one invocation per process to preserve the repeated-failure guard. Group those samples by process as IDs reset. The fixture checks the number of classifier calls. Changing the delay affects only the classifier reply. Short probes vary the requested timeout by 1 ms between calls to avoid cache hits.

Set `ELFIN_SHELL_TIMING=1` to emit local stderr records prefixed with `elfin.shell`. Keep stderr separate from event JSONL. The records contain run and tool call IDs, stage and elapsed microseconds. Treat IDs as potentially sensitive. No commands, arguments, tool output or permission tokens are included. Each service invocation emits its own record in order, including any escalation retry. Dropping a stage ends its timer even on early return. A timing record does not imply success.

* Queue measures task submission to first poll. Publish measures enqueueing the final event on the normal path.
* Authorization includes policy and the permission RPC. Permission, permission_classifier and permission_cached are alternative nested labels. Do not add a permission duration to authorization.
* Service includes the shell's internal elapsed time, middleware, checks and transport. Post covers output handling after dispatch.
* Event timestamps and monotonic stages have different precision. The elapsed values overlap. Do not sum concurrent calls as wall time.

On one Windows debug build, medians after warmup were 4 ms for the read-only control and 10, 210 and 950 ms for the three short-command cases. Authorization alone took 946.47 ms in the 940 ms injection. This measures sensitivity to a known delay. Historical traces without permission timing cannot establish the classifier latency of individual calls.
