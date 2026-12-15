# Elfin CLI、权限与会话参考

## 1. 权限模式（`permission@1`）

权限治理统一由独立 Tier-1 插件 **`permission@1`**（`elfin-permission`）负责，并由宿主 `MethodAllowList`（L1）+ `PermissionCallInterceptor`（L2）双层兜底（详见 [ADR 0005](adr/0005-permission-plugin.md)）：

- **`auto`（默认）**：自动放行只读工具、工作区内文件编辑与已验证的只读命令；灰区命令/后台进程由 L1 模型风险分类器实时判别，高风险或分类器异常时 fail-closed 退回人工审批；
- **`accept-edits`**：自动放行工作区内文件编辑与只读工具，其余写/删除/命令操作均弹人工审批；
- **`bypass`（`--permission-mode bypass` / `--dangerously-skip-permissions`）**：跳过人工审批，但始终保留针对直接文件路径与显式命令模式的词法硬底线（防系统销毁、下载直管解释器与敏感凭据路径），并继续受默认工作区 OS 沙箱内核边界约束（除非显式传入 `--no-sandbox`）。

底层 `EnginePluginConfig` 仍默认 `ApprovalMode::FailClosedWrites`、`ToolsPluginConfig` 默认 `enable_shell: false`；交互式 `elfin` CLI 默认开启工作区工具与 `shell`，并可在运行期按 `Shift+Tab`、`/permissions` 或审批弹窗快捷项（`e`/`b`）实时切换模式。配置可通过 `~/.elfin/settings.json`（`--settings <path>`）或 `/settings` 持久化。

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
- **后台进程等待与收尾预算**：`proc_poll` 支持 `wait_for_exit: true`（默认 30s、上限 60s）阻塞等待后台测试/构建退出并在退出时保留头尾摘要，避免被进度输出提前唤醒或回退到 `shell` sleep；当配置墙钟上限且观测到慢工具耗时后，引擎按近期实测耗时提前发出 `final` 收尾提示，并在剩余墙钟仅够单次最终回复时注入 `finalize` 提示与 `tool_choice: none` 保障正常结束摘要。

## 4. 脚本模式与预算约束

- **脚本退出码**：无头 `-p` 模式下，截断、内容过滤、拒答、暂停或存在未应用指令均返回非零退出码并停止后续 `-p`；`--json` 保留完整引擎事件流。退出码为零只表示运行正常结束，任务交付仍需独立验收。
- **费用上限（`--max-cost-usd`）**：按单次运行的估算费用在下一轮模型调用前门控；单次调用可能超出余额，已准入且计量完整的本轮工具仍可执行，无法保证账单绝对上限。
- **多文件补丁**：`apply_patch` 在写入前校验整组路径，按文件发布，失败时逆序尝试恢复；遇到外部修改会保留现场并报告，不提供跨文件事务隔离或崩溃恢复。
