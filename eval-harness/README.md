# elfin-cli 指标能力实测 harness

[Git 工具能力消融实验](git-tool-ablation.md)记录了两项真实仓库任务的实验设计、补丁验收和提交结果。

## 验证与交付耗时

### 评测机暂停与时钟异常

运行 `python -B eval-harness/run_eval.py --only metrics,perf --require-stable-timing`。每次 CLI 子进程启动前开启独立心跳，结束后释放。Windows 默认仅在该窗口请求系统保持运行，使用 [SetThreadExecutionState](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setthreadexecutionstate) 的系统标志，不请求常亮屏幕，不修改电源计划。设置 `ELFIN_EVAL_KEEP_AWAKE=0` 可关闭请求，心跳仍运行。其他平台只做监测。主动睡眠、合盖或平台限制仍可能暂停进程。

每 250ms 对比单调时钟和系统时钟。采样间隔或两个时钟增量的差值达到 2 秒，或请求、释放、监测未成功时，`timing_eligible` 为假。每个用例的 `timing_windows` 保留所有子进程窗口，任一异常都应排除整个用例的性能比较。正常长命令或模型等待期间心跳可以继续。异常也可能来自调度拥塞或时钟调整，不能单凭此信号断定待机。

所有成绩、超时与失败照常保存，不自动补跑或延长预算。严格模式下先保留原有失败退出码 1，功能检查通过但缺少可靠计时时返回 2。默认模式只提示异常。`first_gap_epoch_ms` 保存第一次异常采样两端的系统时间，可用于查证电源事件。

外部评测可用 `python -B eval-harness/guard_eval.py --report batch-clock.json --require-stable-timing -- python -B path/to/runner.py` 包住整批任务。每次使用新的报告路径，已有报告不会被覆盖。包装器不会记录命令参数，子进程非零退出优先，报告中 `child_exit` 保留原始结果。整批监测只能定位到批次。如需逐题标记，在单题子进程运行区间使用 `with TimingWindow() as window`，退出后读取 `window.report()`。

旧轨迹可以关联同台机器相同时段的 Windows 系统事件。示例中的起止时间应覆盖整批运行，前后留出余量。PowerShell 示例：

```powershell
$filter = @{LogName='System'; ProviderName='Microsoft-Windows-Kernel-Power'; Id=506,507,42,107; StartTime=$start; EndTime=$end}
$events = @(Get-WinEvent -FilterHashtable $filter | Select-Object Id,@{n='ts_ms';e={([DateTimeOffset]$_.TimeCreated).ToUnixTimeMilliseconds()}})
ConvertTo-Json -InputObject $events | Set-Content -Encoding utf8 power.json
python -B eval-harness/review_power.py power.json path/to/runs
```

脚本按 `runs/<case>/elfin.stdout.jsonl` 读取，每个文件限单次运行。输出包含终态、最长事件间隔、相邻事件间隔与电源窗口的最大交集。电源事件覆盖只代表时间重叠，不能从时长里直接扣除，也不要据此删除失败样本。旧运行没有心跳，缺少重叠记录无法证明计时可靠。

[限时任务对照实验](verification-delivery.md)记录了三批运行的验收、交付和资源开销。

在仓库根目录运行 `python -B eval-harness/trace_timing.py <events.jsonl> [其他轨迹文件]`。每个文件应包含单次运行。输出为每次运行一行 JSON，不输出工具参数或文件内容。

- `terminal_observed` 表示读到终态。缺少终态的轨迹可能被截断，不能推断最终交付。
- `last_edit_ms` 是最后一次成功的文件编辑工具返回时间。`first_test_report_ms` 是首次编辑后第一次出现退出码为零且含测试汇总的前台 shell 结果的时间。`last_test_report_after_last_edit_ms` 只保留末次编辑后最近的一次此类结果。均相对于运行起点，空值表示未观测到。
- `test_signals` 也包含失败和未发现测试的信号。排除已标记的独立基线和超时结果。`repeated_checks` 只计相邻成功编辑之间参数完全相同的后续检查。`repeated_check_ms` 和 `poll_ms` 是调用起止间隔的累加，并行调用可能重叠。
- 脚本无法识别任意 shell 写入、后台测试覆盖或断言是否匹配需求。结合外部验收、分支、HEAD 与工作区状态判断交付，不能用该数据自动跳过检查。

## 真实 CLI 离线回归

从仓库根目录构建 `elfin-cli` 后，将当前构建的可执行文件路径传给 `python -B eval-harness/probe_cli.py <elfin 可执行文件>`。测试只需要 Python 标准库。请保留断言，避免使用 `python -O`。

脚本在临时目录启动回环 SSE 服务，驱动真实 CLI、权限服务、文件工具、子进程和会话存储。检查实际发送给模型的消息和工具清单、持久化内容、文件变化与退出状态。命令用例使用本机 Python、Git 和系统命令，临时仓库内的提交只用于对照。部分用例显式选择 bypass 来测试进程执行，另有独立用例检查默认审批。任一断言失败会以非零状态退出。

此回归不能测量模型自主解决问题的成功率。做模型对照时使用相同初态和独立工作区，预先指定可观察终态，保留成功、失败、未知和用户中止，单独记录返工、成本和耗时。历史 `first_verify_turn` 只是写入尝试后的首次 Shell 返回，现改名为 `first_shell_after_write_attempt_turn`，旧报告仍可反序列化。`split=all` 的任务产物按 `<split>/<task_id>` 分开存放。

### 工作区证据与 Windows 实测

将配套的 `elfin.exe` 和 `elfin-tools-worker.exe` 放在同一目录。在 Windows 的 PowerShell 中把 $exe 设为前者的完整路径。以下脚本在两种工具模式下执行，均使用本机回环服务。

~~~powershell
python -B eval-harness/probe_evidence.py $exe
python -B eval-harness/probe_delivery.py $exe
python -B eval-harness/probe_runtime.py $exe
~~~

前两项在专用临时项目关闭系统沙箱，分别核对作用范围、修改后的证据失效和真实 Git 终态。第三项启用 AppContainer，测试解释器启动、项目导入、单元测试、拒绝访问和退出清理。检查安装目录权限时独占测试环境。支持的 Python 运行时副本只包括启动和基础测试所需的标准库子集。请另测依赖第三方包的项目。

工具结果中的 `check` 表示本次观测。`reported` 仅表示直接执行成功且有完整的测试摘要，`partial` 表示其他检查仍在运行或未解决。修改测试文件的提醒依赖路径线索，不能证明原契约已经通过。正常退出、观测到测试和交付必须分开查看。CLI 的 `--commit-base` 指定观测起点，不自动提交。Windows 受限模式仅支持常规 Git 目录、分离的 HEAD 或可读取的本地分支独立引用文件。遇到额外拒绝规则或不支持的布局，Git 状态可能未知。普通文件工具仍不能读取仓库元数据。

## 验证证据和存量补丁复验

从 Elfin 根目录运行下列命令。把 `RUN` 换成保存旧报告的目录名。参数指向包含各任务子目录的根目录。单个 split 读取 `<task_id>/agent.patch`，all 读取 `<split>/<task_id>/agent.patch`。

```powershell
python -B eval-harness/test_swe_junit.py
.\cargo.cmd run --locked -p elfin-eval -- --swe-replay eval-out/RUN/elfin --swe-split heldout --concurrency 2 --json
```

复验没有模型请求，不需要模型凭据。它会执行候选代码和任务测试。仅使用可信补丁、仓库和依赖。首次建立缓存可能需要联网。复验和运行其他 agent、写原始产物互斥。用 `--swe-tasks` 可以选择任务。对耗时敏感的复验建议独占主机并使用相同并发。

- Python 的 agent、验收工作区分别复制依赖环境。验收先应用候选补丁，恢复测试和受保护路径，再离线安装项目并应用测试。生产模块可以以 `_test.py` 结尾，`setup.cfg` 中的插件入口也能生效。
- 两组 pytest 的结果按任务清单中的节点 ID 归类。重复节点取最差结果，跳过不算通过。缺少必需新增用例、完全没有回归覆盖、收集失败、报告与退出码冲突或验收超时都标成未知。每组验收最多 360 秒，独立于 agent 的运行期限。只有本地选定的路径实际运行，不能代替官方完整镜像。
- `verification` 区分 `native_sample`、`unknown`、`not_run`。`f2p_expected`、`p2p_expected` 是清单数量，`*_total` 是实际观察数量。未知任务留在总分母，回归未知不计为观察到的回归，也不能获得全组无回归结论。原有按文件分组的分数需要使用同一版本复验后再比较。
- `resolved` 表示报告中 `patch_source` 所指补丁通过所选范围的验收。`run_status` 记录 agent 运行终态。新运行的 `attribution.delivery` 在提取补丁前观察分支、HEAD、相对基线是否变化、工作区是否干净。仅有存量补丁无法恢复这些事实。是否要求提交由用户决定。
- `attribution.exit_zero_with_failure_summary` 记录成功退出且输出含失败摘要的次数。该信号来自可见输出，可能包含基线或多段命令。它不改变进程退出状态，也不证明具体测试的成败。

- 在线评测可选择 `--swe-require-commit` 或 `--swe-require-new-branch`。后者还要求分支与初始分支不同。验收只提取初始提交到捕获 HEAD 的差异，检查祖先关系。`tasks_completed_resolved` 统计正常结束且通过的任务。要求提交时，`tasks_delivered` 还要求提交变更、分支条件和工作树干净。此时 `--min-resolved` 按交付率把关。补丁重放无法证明历史交付。
- Python 的 `--swe-full-manifest` 要求清单覆盖完整。缺失节点或收集异常会留下未知结果。对比报告时先核对 `inputs`、任务输入和两组实际节点的指纹。旧报告缺少字段、样本变化或评估不完整时，先固定环境复跑。不要把补跑和首轮超时混成一次执行。

## Elfin / Pi 对照评测

在 Pi 源码目录运行 `npm ci --ignore-scripts` 和 `npm run build`。然后从 Elfin 仓库运行：

```powershell
.\eval-harness\compare-pi.ps1 -PiCli 'E:\code\githubProject\pi\packages\coding-agent\dist\bundle\cli.js' -Tasks 'cattrs-partial-structuring-recovery'
```

需要 Git、Node.js、Rust、uv、DeepSWE 任务目录（`-BenchRoot` 或 `ELFIN_DEEPSWE_DIR`）和有效的 `DEEPSEEK_API_KEY`。Windows 下 Pi 使用 Git Bash，可用 `ELFIN_SWE_PI_BASH` 指定其绝对路径。去掉 `-Tasks` 跑全套开发题，使用 `-Split heldout` 跑留出题。评测让两个 agent 在各自工作区内运行工具，只对可信的任务仓库运行。

两边使用同一模型 ID、任务版本、轮数、工具调用和时间上限，并由同一 DeepSWE 验收函数检查补丁。提示和工具保留各 harness 的实现，Windows 上 Elfin 用 cmd，Pi 用 Bash。Pi 的工具额度由扩展约束进入执行的调用，调用事件数包括部分被拒绝的尝试。报告和按题补丁、事件流保存在 `eval-out/pi-compare-*/`。模拟上游可通过 `-BaseUrl http://127.0.0.1:<port>/v1` 注入，模拟模式使用占位凭据。

可复现的端到端评测：用脚本化 OpenAI 兼容 SSE 服务端驱动真实 `elfin.exe`，把 CLI 上报的
TTFT / 总耗时 / tok/s / token 计数与服务端真值逐项比对。

## 运行

```powershell
# 自动探测 ELFIN_BIN / CARGO_TARGET_DIR / target/debug/elfin（Windows 下回退 CORIN_CACHE_BASE）
python eval-harness/run_eval.py --only cli,ui,provider,metrics,tools,session,resilience,perf

# 指定其他二进制（例如 release 构建）
$env:ELFIN_BIN = "target\release\elfin.exe"
python eval-harness/run_eval.py --only cli,ui,provider,metrics,tools,session,resilience,perf

# 只跑某些维度：cli / ui / provider / metrics / tools / session / resilience / perf
python eval-harness\run_eval.py --only metrics,tools

# 在线真实 DeepSeek 复测（8 用例：指标精度、工具、审批、会话记忆、prompt cache、认证失败）
$env:DEEPSEEK_API_KEY = "sk-..."
python eval-harness\run_eval.py --only live
```

在线模式要求 `DEEPSEEK_API_KEY`，可选 `ELFIN_LIVE_MODEL`（默认 `deepseek-flash`）和
`DEEPSEEK_BASE_URL`（默认 `https://api.deepseek.com/v1`）。`elfin` 通过
`live_proxy.py` 访问上游，代理注入凭证并记录上游 usage/时间线作为真值；凭证不会写入
日志或结果文件。`eval-out/` 为 `.gitignore` 忽略的按需生成本地输出目录，`--only live` 会单独覆盖 `eval-out/results.json`，如需对比请先自行备份离线结果。

退出码 0 表示全部用例通过；结果写入 `eval-out/results.json`，每个用例的
`stdout.txt` / `stderr.txt` / `requests.jsonl` / `scenario.json` / `result.json`
保存在 `eval-out/cases/<case-id>/`。

## 文件

- `mock_provider.py`：可编程 SSE mock。`POST /v1/chat/completions` 逐步消费 scenario，
  记录 `t_request` / `t_first_text` / `t_done` 与完整请求体；支持 4xx/5xx、带内错误、
  逐帧延迟与 hang。未知 wire 路径（`/v1/responses`、`/v1/messages`）回 404 并记录。
- `live_proxy.py`：DeepSeek 记录型反向代理。转发 `POST /v1/chat/completions` 到上游，
  流式回传给 `elfin`，同时记录请求体、上游 `usage`、`t_request/t_first_text/t_done`。
- `run_eval.py`：用例编排与断言。每个 case 独立启动 mock 或 live proxy、独立临时工作区，互不干扰。
- `smoke.py`：最小连通性冒烟（排查 mock/二进制问题时使用）。

## scenario 结构

```json
{
  "steps": [
    {
      "name": "text",
      "first_delay_ms": 50,
      "chunk_delay_ms": 30,
      "thinking": ["思考片段"],
      "content": ["delta1", "delta2"],
      "tool_calls": [{"id": "call_1", "name": "read_file", "arguments": "{\"path\":\"a.txt\"}"}],
      "usage": {"prompt_tokens": 1000, "completion_tokens": 45,
                "cached_tokens": 200, "prompt_cache_hit_tokens": 300},
      "finish_reason": "stop"
    }
  ]
}
```

服务端按请求顺序消费 step；step 耗尽时返回兜底文本，避免误挂起。`kind` 可设为
`text` / `tool_calls` / `error_sse` / `hang`；`status` 非 200 时返回 JSON 错误。

## 判定口径

- 断言不只看"有输出"，而是对比：in/out/cache 精确值、turns、tps 与 out÷total 的算术
  一致性、TTFT/总耗时与服务端时间线的差值上限、NDJSON `v/seq/ts_ms/终态` 不变量、
  工具结果是否真正回传给第二轮请求、文件是否被修改/保持、退出码与 stderr。
- 所有断言清单见 `eval-out/results.json` 的 `checks` 字段。

### 要求提交的任务

仅对明确要求提交的干净工作区任务，在 `--swe-eval` 上加 `--swe-require-commit`。运行器以该任务的起始版本启用测试后的 Git 状态反馈。报告保留 `tasks_resolved` 的补丁验收口径，另列 `tasks_delivered`，要求补丁通过、当前在分支上、HEAD 已变化且工作区干净。若任务要求特定分支或提交内容，仍应复查分支名和实际差异。历史补丁、Pi 与外部 agent 不支持此选项。

若明确要求新分支，使用 `--swe-require-new-branch`，它包含提交要求，还会对照运行前的本地分支列表。切换到另一个已有分支不算新建。两种要求都可用于 `--swe-meta-rsi`，会传给基线与候选的开发集和留出集。任务集合或交付要求不一致、交付数下降、验收未知时拒绝晋级。未指定时沿用补丁评分。机器输出读取失败、超出捕获上限、暂存失败或补丁并非有效 UTF-8 时，验收记为未知。

### 行为对照实验

用 `--swe-strategy eval-harness/behavior.json` 增加一段实验指导，要求依据公开接口和现有调用方推导预期，逐项改变条件，检查需要保留的行为及后续操作。对照组省略这个参数即可。两组使用同一个构建、相同模型和相同预算，分别记录功能、回归、交付和超时。只有明确要求提交的任务才启用 `--swe-require-commit`。策略不会替模型执行命令。
## Isolated native benchmark attempts

Use one fresh output path per task and attempt. Run from this directory with
a trusted local fixture, its full pinned commit and the candidate CLI.

```sh
python offline_attempt.py --source "$FIXTURE" --base "$BASE" --out "$FRESH_OUTPUT" \
  --instruction "$TASK" --elfin "$CLI" --base-url "$PROVIDER_URL" \
  --model "$MODEL" --api-key-env MODEL_API_KEY
```

This sends the task to the configured host provider and can incur charges.
The tool process runs in the workspace OS sandbox. The CLI checks the effective
profile and eagerly opens the OS boundary before running the agent. A deferred
preflight can report isolation even if ACL setup later fails. Reject such traces
even when the model reports completion. A proxy log alone cannot
certify isolation. No network presets, MCP, extra roots or web tools are allowed.
The runner checks the actual start event, run identity, terminal and Auto audit
before exporting a patch. Grade only attempts with `eligible=true`, and use
latencies only with `timing_eligible=true`. Retain failures and budget exhaustion
in the denominator. A nonzero child exit takes precedence over timing exit 2.

The input checkout is source-only. No ignored dependency caches, previous answers,
other refs or submodule contents are imported. Git links remain uninitialized.
Windows tracks symlink contents as inert text. Unix symlinks are rejected.
Do not compare dependency availability to a preinstalled workspace without
reporting the difference. Keep the native grader separate from the agent.
Existing archived scripts with full host access are historical runs only.

## Windows 交互终端回归

安装测试依赖 `pywinpty` 和 `pyte` 后，运行 `python -B -X utf8 eval-harness/probe_terminal.py <elfin.exe 路径>`。探针在临时工作区中启动真实 ConPTY 进程，使用回环服务模拟模型。48、80、120 列覆盖中英文首屏、方向键选择、补全、Esc 收起、中文多行粘贴、换行、回车提交、等待反馈、文件读取和统计信息。还会核对真实编辑、变更预览、撤销草稿不发请求、会话搜索、空结果、Tab 预览、恢复和跨会话隔离。探针不会加载个人配置或请求线上服务。

如果探针在创建临时会话目录时报告 Windows 错误 5，可在当前 PowerShell 进程中将 `TEMP` 和 `TMP` 指向当前用户可写的独立测试目录，再运行同一条命令。请勿修改系统临时目录的权限或关闭沙箱。
