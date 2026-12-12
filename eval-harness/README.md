# elfin-cli 指标能力实测 harness

## 真实 CLI 离线回归

从仓库根目录构建 `elfin-cli` 后，将当前构建的可执行文件路径传给 `python -B eval-harness/probe_cli.py <elfin 可执行文件>`。测试只需要 Python 标准库。请保留断言，避免使用 `python -O`。

脚本在临时目录启动回环 SSE 服务，驱动真实 CLI、权限服务、文件工具、子进程和会话存储。检查实际发送给模型的消息和工具清单、持久化内容、文件变化与退出状态。命令执行用例只运行脚本中定义的本机 Python 和 echo。部分用例显式选择 bypass 来测试进程执行，另有独立用例检查默认审批。任一断言失败会以非零状态退出。

此回归不能测量模型自主解决问题的成功率。做模型对照时使用相同初态和独立工作区，预先指定可观察终态，保留成功、失败、未知和用户中止，单独记录返工、成本和耗时。历史 `first_verify_turn` 只是写入尝试后的首次 Shell 返回，现改名为 `first_shell_after_write_attempt_turn`，旧报告仍可反序列化。`split=all` 的任务产物按 `<split>/<task_id>` 分开存放。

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
