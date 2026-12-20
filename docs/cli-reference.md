# Elfin CLI、权限与会话参考

## 1. 访问档位与审批模式

### 选择访问档位

启动时使用 `elfin --workspace . --access <档位>`，交互时输入 `/permissions` 打开选择器，或直接输入 `/permissions <档位>`。每个档位同时设置文件范围、Shell、OS 沙箱和默认审批模式。

| `--access` 或 `/permissions` 参数 | 文件和命令范围 | OS 沙箱 | 默认审批 |
|---|---|---|---|
| `read-only` | 只读，禁止文件修改和 Shell | 开启 | `auto` |
| `standard`（默认） | 工作区及已授权目录，允许 Shell | 开启 | `auto` |
| `full` | 允许访问当前系统账户可用的宿主路径、工具链和网络 | 关闭 | `auto` |
| `full-bypass` | 与 `full` 相同 | 关闭 | `bypass` |

`--full-access` 是 `--access full` 的别名，界面显示为 `full-access`。需要使用工作区外的工具链并保留审批时，选择 `full`。`full-bypass` 还会跳过常规审批，仅在明确接受风险时使用。所有档位都保留硬拒绝规则。

`--no-shell` 仍会禁用 Shell。显式指定档位时，与它冲突的 `--read-only`、沙箱或审批参数会导致启动失败。`--no-tools` 不能与 `--access` 一起使用。

### 切换、保存与检查

| 交互命令 | 作用 |
|---|---|
| `/permissions read-only`、`/permissions standard`、`/permissions full`、`/permissions full-bypass` | 切换当前访问档位，成功后显示生效状态 |
| `/permissions save` | 按工作区规范路径保存当前档位和额外读写目录，更新项目的会话基线 |
| `/permissions rules` | 查看审批模式、活动规则和审计日志状态 |
| `/permissions clear` | 清除当前会话的审批规则，保留已保存的项目设置 |

例如，临时使用宿主工具链可输入 `/permissions full`，用完输入 `/permissions standard`。要让后续会话记住当前档位，再执行 `/permissions save`。项目设置写入 `~/.elfin/settings.json` 或 `--settings` 指定的文件。显式启动参数优先。未受信任的项目若保存了完全访问档位或额外可写目录，启动时会忽略这份项目授权。

收紧访问或切换会话前，先结束仍在运行的后台进程。如果已启动的隔离 Worker 或 MCP 服务需要更换沙箱边界，请用目标档位重新启动 Elfin。切换失败时会尝试回滚，若无法确认状态已恢复，后续执行会被阻止。

### 选择审批方式

启动时可以独立选择审批触发条件和审核人。省略以下三个开关时，沿用原有模式。只指定其中一个时，其余选项默认为按需人工审批、没有额外拒绝类别。

| 参数 | 效果 |
| --- | --- |
| `--ask-for-approval on-request` | 灰区请求逐次确认。Auto 风险模型的明确拒绝仍然生效 |
| `--ask-for-approval never` | 需要审批时直接拒绝，既不询问也不请求模型审核 |
| `--approvals-reviewer user` | 人工审批。无终端、EOF 或 JSON 模式下无法同意 |
| `--approvals-reviewer auto_review` | 仅适用于 Auto 和按需审批。风险通过后用本轮模型核对用户请求，不能确定就拒绝 |
| `--deny-approval sandbox,rule,mcp,network,tool` | 逗号分隔或重复指定，拒绝相应审批请求。网络类别包括标为开放世界的 Shell |

显式审批设置与 bypass 冲突。审核人和拒绝类别仅在本次启动有效。审批时 `y` 同意一次，`p` 只在展示具体会话规则时可用，`n` 拒绝当前动作，`c` 或 Ctrl+C 取消当前运行。沙箱重试另行审批。参见[安全边界、兼容性和验证数据](approval-alignment.md)。

### 单独调整审批模式

`--permission-mode`、`/permissions auto`、`/permissions accept-edits`、`/permissions bypass` 和 `Shift+Tab` 调整人工审批策略。选用 `bypass` 本身不会关闭 OS 沙箱。审批由 [permission@1 插件](adr/0005-permission-plugin.md) 管理。

- **`auto`** 自动放行只读工具、工作区内文件编辑与已验证的只读命令。灰区命令和后台进程交给风险分类器判断，高风险或分类异常时转人工审批。
- **`accept-edits`** 自动放行工作区内文件编辑与只读工具，其他写入、删除和命令需要审批。
- **`bypass`** 跳过常规人工审批，保留针对敏感路径和高危命令的硬拒绝规则。

嵌入式宿主的 `EnginePluginConfig` 仍默认使用 `ApprovalMode::FailClosedWrites`，`ToolsPluginConfig` 默认禁用 Shell。交互式 CLI 的标准档位默认启用工作区工具和 Shell。

## 2. 会话与工程规则边界

CLI 将会话放在 `<session-dir>/workspaces/<工作区标识>` 下。标识取自规范化的工作区路径，指向同一目录的路径别名共用历史，独立 worktree 各自保存；无工作区聊天使用单独的 `chat` 目录。`--session-dir` 与 `--session-id` 相同也不会自动跨项目恢复。

- **会话管理**：`/new` 开始新任务并保留原会话，`/resume <id>` 回到已有会话，`/switch <id>` 可指定新 ID，`/delete <id>` 删除指定会话。成功切换会清空待附加的本地命令输出、可复制回复与折叠区。
- **恢复排序（`--continue`）**：内存存储按写入序号选择，JSONL 按修改时间选择（同时间取字典序最大 ID）；读取历史不刷新排序，修复残缺尾部保留原修改时间。
- **删除与资源清理**：会话 ID 可复用，新建和分叉分配独立实例标识。删除或 LRU 淘汰时，Engine 在维护锁内先清理会话授权和工具资源再删除存储；清理失败时保留会话供重试，已撤销的授权和已终止的后台进程不会恢复。
- **旧版会话导入**：运行 `elfin --workspace . --session-dir <原目录> --import-legacy-session default --session-id migrated`。仅保留非合成用户文本与正常结束的助手文本（自动剥离旧格式嵌入的根规则块），目标 ID 已有数据时拒绝覆盖。
- **工程规则发现**：默认按 `AGENTS.override.md`、`AGENTS.md`、`CLAUDE.md` 优先级加载（`--system` 覆盖提示并关闭自动规则）。根规则最多 32 KiB，子目录每份 8 KiB。`read_file` 返回适用的子目录规则；首次直接编辑遇到新规则时先返回规则并暂停整次写操作，直至新规则完整进入模型输入并确认后才接受后续写请求。规则不会授予工具权限，Shell 内部访问路径不在文件工具的规则发现范围内。

## 3. 执行、观察与验证辅助

- **本地快捷命令**：交互模式下 `!` 与 `!!` 沿用当前用户环境与权限，复用受管进程超时、取消、进程树清理和输出上限；`!` 将结果附到下一次提问，`!!` 仅本地显示。
- **直接参数执行（`argv`）**：`shell` 的 `command` 默认是 Shell 命令行；提供 `argv` 时，`command` 为单个可执行文件，`argv` 为原样参数数组（不要重复可执行文件名）。`tail_bytes` 只限制返回的每个输出流尾部，原始磁盘保护上限不变。`exit_scope: process` 描述主进程终态，`exit_scope: shell` 只说明外层 Shell 退出状态。

```json
{"command":"python","argv":["-"],"stdin":"print(1 + 1)\n","tail_bytes":4096}
```

- **搜索测试与调用方**：`search_files` 支持 `max_per_file` 与 `context_lines` 限制单文件命中数；使用 `search_files({"test_symbols":["connect","close"],"glob":"*.py"})`（1–8 个区分大小写标识符，与 `query` 互斥）可在常见测试路径中优先定位覆盖多个目标符号的测试文件（默认最多 8 个，上限 32 个）。
- **测试信号与证据过期**：`shell` 输出含常见测试摘要时返回可选诊断字段 `test_signal` 与 `check` 观测状态（输出截断或复合命令可能使判断不完整）；同一次运行中后续首次成功文件编辑会标记既有测试结果过期（不追踪 Shell 内部写入或外部进程修改）。
- **提交与对照观察（`--commit-base` / Git 字段）**：
  - 启动参数 `--commit-base <起始提交完整哈希>` 仅在明确要求提交的任务中用于观察可写工作区 Git 状态，不会自动提交、阻止结束或改变审批权限。
  - 在 Git 仓库根目录使用直接执行时可额外指定互斥字段（均需完整起始提交哈希及过滤后的进程环境，禁止 Git 环境覆盖）：
    - `baseline_commit`：在独立临时克隆中检出指定提交再运行，用于对比改动前行为（不含未提交改动、不递归子模块，克隆计入超时）；
    - `compare_commit`：先在指定提交副本执行、再在真实工作区执行（**命令会运行两次**，仅用于无副作用检查，共享超时额度），并在 `metadata.comparison.verdict` 输出结构化 `ContractVerdict`（`discriminating_pass` / `contract_preserved` / `regression` / `both_failed` / `inconclusive`），后续文件编辑自动使当前修订版本的基线判定过期；
    - `delivery_base`：在当前目录执行后读取分支、HEAD 是否变化及工作区是否干净，不执行暂存/提交/回滚。
- **长任务进度**　交互界面每秒在同一行刷新当前工具、等待时长和最近收到的输出量。并行时显示最早仍在执行的工具和其他调用数。后台进程的状态来自上次确认，空轮询不会重置上次收到输出的时间。审批和追加输入期间暂停刷新。普通 CLI 在工具等待 3 秒后通过 stderr 提示进度，后续提示至少相隔 15 秒。等待模型首个响应超过 5 秒也会提示。`--json` 不插入进度行。
- **后台进程等待**　`proc_poll` 开启 `wait_for_exit: true` 时默认等待 30 秒，上限 60 秒。中间输出不会提前结束等待，进程退出时保留头尾摘要。两种轮询模式都会为读取输出和返回结果预留时间，最多预留 1.5 秒。若提前返回 `running`，用原 `proc_id` 继续轮询即可。返回 `exited` 时查看退出码。
- **收尾预算**　配置墙钟上限后，引擎根据近期工具耗时提前发出 `final` 收尾提示。剩余时间仅够一次回复时，引擎注入 `finalize` 提示和 `tool_choice: none`，让模型给出结束摘要。

## 4. 脚本模式与预算约束

- **脚本退出码**：无头 `-p` 模式下，截断、内容过滤、拒答、暂停或存在未应用指令均返回非零退出码并停止后续 `-p`；`--json` 保留完整引擎事件流。退出码为零只表示运行正常结束，任务交付仍需独立验收。
- **费用上限（`--max-cost-usd`）**：按单次运行的估算费用在下一轮模型调用前门控；单次调用可能超出余额，已准入且计量完整的本轮工具仍可执行，无法保证账单绝对上限。
- **多文件补丁**：`apply_patch` 在写入前校验整组路径，按文件发布，失败时逆序尝试恢复；遇到外部修改会保留现场并报告，不提供跨文件事务隔离或崩溃恢复。
