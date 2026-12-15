<p align="center">
  <img src="docs/assets/elfin-logo-banner.jpg" alt="Elfin" width="640" />
</p>

# Elfin

基于 Corin 的模块化 AI Agent 运行时。Corin 1.4.0 由 Cargo 从 crates.io 获取，构建方式见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 默认工作区 OS 沙箱与离线快照子模式

启用工作区工具时，Elfin **默认开启原地工作区 OS 沙箱（`--sandbox-mode workspace`）**，由内核边界隔离 `shell`、`proc_start`、T3 工具子进程（`--isolate-tools`）及 MCP 子进程（Windows 使用 AppContainer + Job Object，Linux 使用 Bubblewrap，macOS 使用 Seatbelt）：

- **默认收敛**：仅当前工作区与会话私有临时目录可写，默认禁用网络访问、屏蔽工作区内敏感凭据路径（如 `.env`、私钥与云凭据，保留 `.env.example` 等安全模板），并施加默认 6 GiB 内存 / 128 进程上限（可用 `--sandbox-memory-mb <MB>`、`--sandbox-max-procs <N>` 调整）。
- **诚实可观测**：启动横幅与 `/settings show` 始终展示真实内核执行状态、代理策略计数与降级缺口（`SandboxStatusReport::summary_badge()`）；使用 `--sandbox-allow-network` 放开网络时将诚实标注为 `partial: network_unrestricted`。无头 `-p` 模式下沙箱处于 `partial` 或 `unconfined` 时向 stderr 输出单行 `[elfin] warning: sandbox=<badge>`，`--json` 模式在 `run_started` 事件中携带 `sandbox_status` 与可选 `sandbox_proxy_summary`。
- **受控出站代理与零信任凭据代理**：在默认工作区沙箱中可按需启用宿主回环出站白名单代理与零信任凭据注入，子进程仅获占位令牌（`elfin_broker_*`），真实密钥永不进入子进程环境或 CLI 配置：
  - `--sandbox-allow-domain <domain>`（可重复，如 `crates.io` 或 `*.npmjs.org`）与 `--sandbox-allow-preset <rust|node|python|github>`（可重复）配置 HTTPS 出站域名白名单；
  - `--sandbox-credential <spec>`（可重复，支持预设简写 `<preset>@<ENV_VAR>` 如 `github@GITHUB_TOKEN`、`npm@NPM_TOKEN`、`rust@CARGO_REGISTRY_TOKEN`，或显式 `<id>=<https://origin>@<ENV_VAR>[:<header>[:<scheme>]]`）从宿主环境变量读取真实密钥并注入到目标安全 HTTPS 源站；
  - Windows 非提权环境首次启用代理可先以管理员身份运行 `elfin --sandbox-enable-loopback [dir]` 注册工作区 AppContainer 回环豁免（以保持 `full` 内核执行）；或显式传入 `--sandbox-allow-advisory-proxy` 在无回环豁免时以建议代理模式运行（横幅与 `/settings show` 诚实报告为 `partial` 及缺口）。
  - 上述代理参数与 `--sandbox <dir>`、`--sandbox-allow-network`、`--no-sandbox` / `--sandbox-mode off` / `--no-tools` 互斥（fail-closed 拒绝）。
- **Fail-Closed 与显式退出**：宿主不支持 OS 沙箱时直接失败并说明原因，不会静默退化；如需显式关闭 OS 沙箱，必须传入 `--no-sandbox` 或 `--sandbox-mode off`（`--no-tools` 纯对话模式默认关闭）。
- **MCP Schema Pin 维护**：运行 `elfin --mcp-repin <server>` 可清除持久化 pin 文件中指定 MCP server 的工具摘要记录，供下次连接重新固定。

### 离线快照沙箱（`--sandbox <dir>` 子模式）

`--isolate-tools` 保留原有独立进程故障隔离。显式传入 `--sandbox <dir>` 进入不可变的离线快照子模式：工具、Shell 子进程与 MCP 使用同一专用隔离副本，不可与 `--no-sandbox`、`--sandbox-mode` 或 `--sandbox-allow-network` 组合。宿主负责调用模型、处理提示和会话，仍可访问网络。权限审批继续生效。严格模式禁用宿主快速 Shell、额外读取目录和 MCP 自定义工作目录或环境。MCP 仅支持已放在 `bin` 中的可信原生程序，配置只写文件名。

### 从创建沙箱到第二次修改

下面在 Elfin 仓库根目录运行。沙箱与原项目应当互不包含，`$box` 要指向可信本地磁盘上的新目录。管理命令和工具执行共用一把独占锁。退出正在使用该目录的会话后，再执行管理命令。

```powershell
.\cargo.cmd build --locked -p elfin-tools -p elfin-cli --bins
$cli = Join-Path ((.\cargo.cmd metadata --locked --no-deps --format-version 1 | ConvertFrom-Json).target_directory) 'debug/elfin.exe'
$box = '..\isolated-project'
& $cli --sandbox-create $box . README.md CONTRIBUTING.md
& $cli --sandbox $box
```

完成修改并退出后，查看原项目是否存在冲突。预览默认覆盖所有已登记且发生变化的文件。也可在目录后追加相对文件名，只选其中一部分。

```powershell
$state = & $cli --sandbox-status $box | ConvertFrom-Json
$state.files | Format-Table
$plan = & $cli --sandbox-plan $box | ConvertFrom-Json
$plan.files | ConvertTo-Json -Depth 8
```

如果 `detail_omitted` 为真，请用 `--sandbox-diff DIR FILE` 查看该文件。预览的文本区段保留换行，二进制文件只给出摘要和长度，请独立核对内容。检查后单独运行合入命令。

```powershell
& $cli --sandbox-apply $box $plan.token
```

**合入后先验证原项目，再决定保留还是撤销。** 两条命令只选其一。

- 验证通过后执行 `& $cli --sandbox-accept $box $plan.token`。该批次将失去回滚入口，已批准的内容成为新基线。后续再用 `& $cli --sandbox $box` 开始下一次修改。工作区里尚未批准或合入后继续修改的内容会保留。
- 验证失败时执行 `& $cli --sandbox-rollback $box $plan.token`。只恢复原项目的登记文件，沙箱内修改继续保留，方便修正。

### 中断和冲突处理

丢失令牌时运行 `$state = & $cli --sandbox-status $box | ConvertFrom-Json`，查看 `$state.batch.phase`、`$state.batch.actions` 和 `$state.batch.token`。状态检查只读取安装文件和审查记录，不启动工具。worker 的 `verified` 只表示文件摘要匹配。

| 阶段 | 可以执行的操作 |
|---|---|
| `planned` | 重新审查，或核对后应用当前批次。新的预览会替换旧预览 |
| `applying` / `reverting` | 先排除冲突或文件占用，再用同一令牌运行 `--sandbox-rollback` |
| `applied` | 验证后选择 `--sandbox-accept` 或 `--sandbox-rollback` |
| `accepting` | 继续执行 `--sandbox-accept`，重复恢复不会二次推进版本 |

- 只导入显式列出的 1 至 256 个文件。使用 `/` 分隔相对路径。每个文件最大 8 MiB，基线合计最大 64 MiB。父目录须在原项目中存在。预先登记尚不存在的文件名即可审查新增文件。未登记的生成物不会自动合入。路径过滤不能识别文件内容中的秘密。
- 每个沙箱只保留一个批次。原始基线和日志位于宿主侧 `review-v1`，旧内容块可能继续占用磁盘。批量预览按文件名排序，内联详情预算为 512 KiB。令牌用于校验版本和内容。批准权限来自宿主用户。
- 写入前重新核对全部选定文件。应用时逐文件记录写入意图和完成进度，失败时只反向恢复已完成的部分。中断后只清理批次内名称与内容摘要均能验证的暂存文件。无法验证的文件需要先单独检查。若项目内容既不等于基线也不等于批准值，先备份并处理独立编辑，避免覆盖。共享用户主目录的 Elfin 实例按规范化项目根目录加锁。外部编辑器、不同项目根或不同用户不受该锁约束，操作时应暂停其他写入。
- 中断后检查 `--sandbox-status` 的 `files[].publication`。`published` 表示本批次已完成写入，`unowned` 表示未归本批次所有。如果 `uncertain` 文件和原始基线不同，请先备份并核对来源，确认能恢复到原始基线后再重试回滚。旧版中断日志缺少逐文件进度，需人工核对，不能根据摘要自动恢复。
- 多文件修改可能短暂呈现中间状态。回滚恢复文件内容，无法保证还原权限、时间戳、备用数据流或清理所有崩溃残留。断电、磁盘故障和单个新文件写入中断可能需要人工恢复。
- 兼容原来的 `--init-sandbox`、`--sandbox-import`、`--sandbox-diff DIR [FILE]` 和 `--sandbox-apply/--sandbox-rollback DIR FILE TOKEN`。单文件审批沿用原有回执，可从状态中的 `rollback_token` 找回令牌。已有单文件审批的路径不能重复纳入批次。持续迭代单个文件时也可用 `--sandbox-plan DIR FILE`。
- `--sandbox-create` 会先检查目录关系和导入清单，通过后再创建目录、安装工具和写入快照。如果状态为 `incomplete`，请保留原目录待检查，另建沙箱导入。不要直接修改宿主日志。

### 宿主代取单个文件

`elfin --sandbox-fetch DIR HTTPS_URL SHA256 FILE` 只在用户显式运行时执行，工具没有调用该入口的宿主权限。请通过独立可信渠道取得 SHA-256。只接受 HTTPS 443 域名和公网 IPv4 解析结果，固定解析地址，禁用自动代理与重定向，拒绝用户信息、查询及片段。最长 30 秒、最大 8 MiB，摘要校验通过后只创建新文件。在沙箱根目录的 `fetch.jsonl` 记录请求与结果，地址以摘要记录。无后台监听、凭据转发或任意工具出站访问。

### 部署与信任边界

- Windows 需要支持持久 ACL 的本地固定磁盘，使用 AppContainer 与 Job Object。每个 T3 或 MCP 树最多 32 个进程、1 GiB 作业内存。系统授予应用包的资源仍可能可见。宿主崩溃后，仅在独占租约和路径、身份记录匹配时尝试恢复配置。旧版本残留或记录不匹配时可能需要新建目录。
- Linux 需要可信的 `/usr/bin/bwrap`、非特权用户命名空间和支持 `--disable-userns` 的 Bubblewrap。使用独立网络与进程命名空间、只读系统程序和库目录、只读安装目录、可写工作区及临时目录。当前没有 Linux cgroup 配额，显式 Windows Job 限制会被拒绝。Linux 运行时使用 `cargo build --locked -p elfin-tools -p elfin-cli --bins` 后执行 `target/debug/elfin`。
- 仅覆盖可信宿主、本地单用户和专用目录。信任父目录、安装目录、宿主元数据和原项目所在主机。同一目录的工具共享文件，没有磁盘配额、会话间隔离或多租户保证。不同主机或命名空间不可共享同一目录。

## Quickstart

权限治理统一由独立 Tier-1 插件 **`permission@1`**（`elfin-permission`）负责，提供三种模式并由宿主 `MethodAllowList`（L1）+ `PermissionCallInterceptor`（L2）双层兜底：

- **`auto`（默认）**：自动放行只读工具、工作区内文件编辑与已验证的只读命令；灰区命令/后台进程由 L1 模型风险分类器实时判别，高风险或分类器异常时 fail-closed 退回人工审批；
- **`accept-edits`**：自动放行工作区内文件编辑与只读工具，其余写/删除/命令操作均弹人工审批；
- **`bypass`（`--permission-mode bypass` / `--dangerously-skip-permissions`）**：跳过人工审批，仍保留针对直接文件路径与显式命令模式的词法硬底线（防系统销毁、下载直管解释器与敏感凭据路径），并继续受默认工作区 OS 沙箱内核边界约束（除非显式传入 `--no-sandbox`）；若需进一步与宿主原项目解耦审阅合入，可使用 `--sandbox <dir>`（离线快照子模式）。

底层 `EnginePluginConfig` 仍默认 `ApprovalMode::FailClosedWrites`、`ToolsPluginConfig` 默认 `enable_shell: false`；交互式 `elfin` CLI 默认开启工作区工具与 `shell`，并可在运行期按 `Shift+Tab`、`/permissions` 或审批弹窗快捷项（`e`/`b`）实时切换模式。通过独立二进制 `elfin`（`elfin-cli` / `cli@1`）运行（TTY 自动启用 ANSI TUI，管道/脚本自动切换纯文本 CLI 或 `--json` NDJSON）：

```powershell
$env:DEEPSEEK_API_KEY = "sk-..."

# 1. 默认挂载当前目录工具（PermissionMode::Auto，Shift+Tab 或 /permissions 随时切换模式）
.\elfin
# 或通过 cargo 运行：.\cargo.cmd run --locked --offline -p elfin-cli

# 2. 纯对话模式（不挂载工作区工具）
.\cargo.cmd run --locked --offline -p elfin-cli -- --no-tools

# 3. 挂载指定工作区 + accept-edits 模式 + T3 进程隔离（需先构建 elfin-tools-worker）
.\cargo.cmd build --locked --offline -p elfin-tools --bin elfin-tools-worker
.\cargo.cmd run --locked --offline -p elfin-cli -- `
  --workspace . --permission-mode accept-edits --isolate-tools

# 4. 无头脚本模式（NDJSON 事件流）
.\cargo.cmd run --locked --offline -p elfin-cli -- --json -p "总结当前仓库结构"
```

> 如需关闭 `shell` 工具、持久化会话、切换 OpenAI/Anthropic/OpenRouter/Moonshot 预设、指定模型、权限模式或只读巡检，可加 `--no-shell`、`--session-dir <dir>`、`--provider <deepseek|openai|anthropic|openrouter|moonshot>`、`--model <alias>`、`--permission-mode <auto|accept-edits|bypass>`、`--read-only`，或运行 `cargo run --locked -p elfin-cli -- --help`。可通过 `~/.elfin/settings.json`（`--settings <path>`）或在交互式 CLI 中随时执行 `/settings` 持久化配置 `base_url`、`api_key` 与 `model`。

## 会话与任务边界

CLI 将会话放在 `<session-dir>/workspaces/<工作区标识>` 下。标识取自规范化的工作区路径，指向同一目录的路径别名共用历史，独立 worktree 各自保存。无工作区聊天使用单独的 `chat` 目录。`--session-dir` 和 `--session-id` 相同也不会自动跨项目恢复。

- 继续追问可直接输入。`/new` 开始新任务并保留原会话，`/resume <id>` 回到已有会话，`/switch <id>` 也可指定新 ID。成功切换会清空待附加的本地命令输出、可复制的回复和折叠区。`/delete <id>` 会删除指定会话。
- `--continue` 在交互和脚本入口都恢复当前工作区最近保存的会话。内存存储按写入序号选择，JSONL 按日志修改时间选择，同一时间取字典序最大的 ID。外部程序改写时间戳可能改变结果。读取历史不会刷新排序，修复残缺尾部会保留原修改时间。
- 会话 ID 可以复用。新建和分叉会分配独立的实例标识。首次加载缺少标识的旧 JSONL 时，存储在独占锁下更新文件头，保留消息、尾部和原修改时间。删除时，Engine 在维护锁内先清理会话授权和工具资源，再删除存储。清理失败时保留会话供重试，已撤销的授权和已终止的后台进程不会恢复。切换会话不触发删除。内存会话选择 LRU 淘汰时，也须先完成相同的资源清理。
- 旧版平铺 JSONL 保留在原处。确认希望带入旧对话后，可运行 `elfin --workspace . --session-dir <原目录> --import-legacy-session default --session-id migrated`。导入仅保留非合成用户消息的文本和正常结束的助手消息文本，目标 ID 已有数据时拒绝覆盖。历史文本本身可能含路径、命令或敏感内容。
- 默认每次运行使用当前工具清单和工程规则。`--system` 仅覆盖本次 CLI 进程的提示，并关闭自动工程规则。文件规则优先级为 `AGENTS.override.md`、`AGENTS.md`、`CLAUDE.md`。根规则最多读取 32 KiB，子目录每份 8 KiB。`read_file` 返回适用的子目录规则，首次直接编辑遇到新规则时先返回规则并暂停整次写操作。同一模型响应内的所有调用共用发起该请求时的上下文。新规则需完整出现在后续模型输入里，工具才会接受后续写请求。大段规则按版本分块，完整进入模型输入的页面才会被确认。输出预算较小时可以继续请求剩余页面。被拦下的写操作不会自动重放。规则不会授予工具权限，任意 Shell 命令内部访问的路径不在文件工具的规则发现范围内。

### 执行与观察

用户输入的 `!` 与 `!!` 沿用当前用户的环境与权限，复用受管进程的超时、取消、进程树清理和输出上限。`!` 会将结果附到下一次提问，`!!` 仅在本地显示。

SWE 报告记录 `approval_mode`。内置评测使用 `allow_all`，不能据此推断真实审批成本。`test_command_requests` 只统计疑似测试命令的请求，读取旧报告时兼容 `shell_pytest_runs`。`shell_calls_started`、`shell_calls_finished` 记录引擎事件，`shell_exits`、`shell_timeouts` 来自进程结果。验收仍由独立工作区的测试决定。

`shell` 的 `command` 默认仍是 Shell 命令行。提供 `argv` 时，`command` 是单个可执行文件，`argv` 是原样参数数组。两种方式共享工作目录、标准输入、超时、取消和输出上限。直接执行需要单次审批，显式 `bypass` 仍受硬拒绝与拒绝规则约束。`tail_bytes` 只限制返回的每个输出流尾部，原始磁盘保护上限不变。

对于明确要求提交的任务，可以用 `--commit-base <起始提交的完整哈希>` 启动 Elfin。在该进程的可写工作区里，前台 Shell 成功退出且输出含已运行测试的摘要时，Elfin 自动读取 Git 状态。独立基线、超时、失败摘要和未收集测试不会触发这个检查。同一次运行内相同 Git 状态的交付建议会去重，内置编辑会使先前的验证过期。测试摘要可能来自复合命令或旧日志，不能证明覆盖充分。已有用户改动须逐项核对。此选项不会自动提交、阻止结束或改变审批权限。未提供时不自动读取 Git 状态。

在 Git 仓库根目录使用直接执行时，可额外指定下列字段之一。两者都需要完整的起始提交哈希，例如工作开始时记录的 `git rev-parse HEAD` 输出。普通命令不会自动触发 Git 检查。

- `baseline_commit` 在独立临时克隆中检出指定提交，再执行命令，适合对比改动前的行为。需要启用写工具。使用相对路径，核对实际加载的包路径。副本不含用户未提交改动，不递归初始化子模块。克隆和检出计入本次超时，大仓库需预留时间和磁盘。临时副本仅分隔工作目录，绝对路径、外部依赖和服务仍可能共享。
- `compare_commit` 用同一份 `command`、`argv`、`stdin` 和相对工作目录先在指定提交的副本执行，再在真实工作区执行。**命令会运行两次**，只用于可重复且没有外部副作用的检查。两次执行共享一个超时额度。基线检出、启动失败或超时时停止，基线程序正常退出但返回非零退出码仍可对照。当前工作区的退出码和测试信号独立保留。结果中的 `comparison` 包含两侧退出码和显示文本比较结果，以及可识别的两侧测试摘要。比较遇到截断或缺少退出码时标为未知。输出相同不能证明行为正确，建议只输出稳定的公开结果并核对导入路径。
- `delivery_base` 在当前目录执行命令后读取 Git 状态，返回分支、HEAD 是否改变和工作区是否干净。它不会暂存、提交或回滚文件。状态不可得时保留原命令结果并标记未知。存在用户原有改动时需要按文件核对范围。HEAD 变化本身不能证明已提交预期内容。
- 这三个字段互斥，需要过滤后的进程环境，禁止 Git 环境覆盖。不要把可执行文件重复放进 `argv`。

```json
{"command":"python","argv":["-"],"stdin":"print(1 + 1)\n","tail_bytes":4096}
```

`exit_scope: process` 描述主进程终态，`exit_scope: shell` 只说明 Shell 自身退出状态。管道各阶段的结果可能不同。工具返回、进程成功和用户要求达成需要分开判断。

## 核心模块

- **`elfin-ir`**：零异步运行时、零 HTTP、零 Corin 依赖的轻量核心契约 crate（仅依赖 `serde` / `serde_json` / `thiserror` / `zeroize` / `base64`，提供 `AgentEventEnvelope`、`RunRequest`、`RunResult`、`ToolSpec`、`ToolResultDetails`、`PermissionMode`、`WireModelSummary`、`ErrorPayload` 映射、`CanonicalJson`、XML 消毒与凭据脱敏原语）。
- **`elfin-contracts`**：Tier-0 跨服务强类型契约 crate，以 `#[corin::service(envelope = "object")]` 声明 `approval@1`、`permission@1`、`context@1`、`session@1`、`provider@1`、`tools@1` 与 `engine@1` 的服务 trait 与强类型 `<Trait>Client`，使各服务实现完全解耦。CLI 与 eval 的 Engine 生产路径统一经由 `EngineContractClient` 调用，保留鉴权、拦截、追踪与协作取消。
- **`permission@1`（`elfin-permission`）**：Tier-1 权限治理插件，统一承载 `Auto` / `AcceptEdits` / `BypassPermissions` 三模式策略核、硬拒绝底线、L1 模型语义风险分类器、单次决策令牌、会话规则存储与可选 JSONL 审计日志，并配合宿主 L1 `MethodAllowList` 与 L2 `PermissionCallInterceptor` 强制执行。
- **`context@1`（`elfin-context`）**：Tier-1 上下文管理插件，提供 KV-Cache 友好 `CompactionCheckpoint` 投影、带迟滞批推进的确定性 `microCompact` 折叠、可回溯 Artifact 外部化、头尾结构化摘要（经 `provider@1::complete`）、有界溢出升级与多语种 token 估算（`prepare` / `on_overflow` / `estimate`），并支持 `Config` 热更新。
- **`provider@1`**：支持 OpenAI Completions / Responses、Anthropic Messages、SSE 流式与工具调用、结构化重试、固定温度推理模型兼容、凭据脱敏、离线 Tape 回放与 `Fiber::update` 零重启热更新。
- **`tools@1`**：统一 `ToolRegistry` / `TypedTool` 工具定义层、工作区路径约束与内置工具（`read_file`、`read_image`、`list_dir`、`search_files`、`write_file`、`edit_file`、`apply_patch`、`delete_file`、`shell`、`proc_start` / `proc_poll` / `proc_kill`、`read_artifact`）；基于 `corin-process` 的 T3 子进程隔离（`RemoteToolsPlugin` + `elfin-tools-worker`）；Stdio MCP Client 与 `CompositeToolsPlugin`；工具流式输出与强类型结果元数据。
- **`session@1`**：JSONL 增量追加 + OS 排他文件锁 + 乐观锁 CAS + 旁路 Artifact 存储 + `list`/`fork`/`delete`/`repair` 与崩溃孤儿工具调用自动修复。
- **`engine@1`**：模块化主循环、`optional_inject` 消费 `context@1`（未挂载时退化为 `PassThroughContextPolicy`，支持 `require_context_service` 强约束）、`permission@1` / `approval@1` 治理接入与同块增量无损合并事件信封。
- **`elfin-host`**：Tier-3 共享宿主编排层，统一 `elfin-cli` 与 `elfin-eval` 的 7 层运行时装配（`mount_host_stack`）、L1 RBAC、`resolve_proxy_policy`、启动错误清理与受管 `JsonlBatchWriter`。
- **`cli@1`（`elfin-cli`）**：独立 `elfin` 入口插件（基于 `crossterm` 实现跨平台 raw-mode 终端输入），支持 TTY 自适应 ANSI TUI、纯文本 CLI、无头 `--json` NDJSON 流、强类型工具结果展示与无状态交互式审批。
- **`elfin-eval`**：黄金评测集、T3 高并发压测与 soak、一阶 RSI 闭环、二阶性能/KV 优化与零 Docker DeepSWE Meta-RSI 闭环。

详细架构决策见 [`docs/adr/0002-agent-loop-evolution.md`](docs/adr/0002-agent-loop-evolution.md)、[`docs/adr/0003-tools-process-isolation.md`](docs/adr/0003-tools-process-isolation.md)、[`docs/adr/0004-context-plugin-extraction.md`](docs/adr/0004-context-plugin-extraction.md)、[`docs/adr/0005-permission-plugin.md`](docs/adr/0005-permission-plugin.md) 与 [`docs/adr/0006-sandbox-architecture.md`](docs/adr/0006-sandbox-architecture.md)。

## 验证和交付

离线沙箱的工作区事务、下载、审查与执行边界由 [elfin-sandbox](crates/sandbox/src/lib.rs) 管理。CLI 解析参数并注入启动器，工具层只依赖启动器接口。只有 elfin-sandbox 直接依赖 corin-sandbox。升级 Linux 后端前先停止仍使用旧版租约的进程。

Shell 元数据的 `truncated` 表明输出流发生裁剪或未完整读取。交付检查只消费完整的 Git 标准输出，遇到截断或诊断输出时返回未知状态。

使用 `search_files` 的 `max_per_file` 与 `context_lines` 可在一次搜索中限制每个文件的命中数，保留其他文件里的调用示例。省略单文件限制保留普通搜索语义。

使用 `search_files({"test_symbols":["connect","close"],"glob":"*.py"})` 可以按已有接口或调用方名称查找相关测试。传入 1 至 8 个区分大小写的标识符，与 query 互斥。工具在常见测试路径中优先返回使用不同标识符较多的文件，每个文件给出一行示例，默认最多 8 个文件，上限 32 个。词法匹配可能包含字符串和导入，也可能遗漏别名或源文件内的测试。先检查断言再选择验证命令，未命中时可用普通搜索追踪调用方。

`shell` 返回进程或外层 shell 的退出状态。可见输出出现常见测试摘要时，工具会给出可选的 `test_signal`。它仅作诊断，输出截断、特殊格式和多阶段命令都可能使判断不完整。同一次运行中，后续首次成功的文件编辑会标明旧测试结果早于本次修改。该机制不追踪 shell 内部写入、外部进程修改或跨进程重启。只在用户要求时检查提交交付。

[原补丁复验与指标解释](eval-harness/README.md#验证证据和存量补丁复验)

## 本地实测快照（DeepSWE 20 题 Python Heldout）

以下数据均来自仓库内实测报告（`deepseek-v4.1-flash`，零 Docker 隔离环境，每题独立干净验证工作区；原始汇总保留在 `eval-out/`，可用下方 `elfin-eval --swe-eval` 命令自行复现）：

| 运行配置 | 报告路径 | Resolved | Mean F2P | Mean P2P | 中位轮次 | 自然结束 | 总耗时 | Cache Read |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Elfin（40 轮上限） | `eval-out/pi-compare-20261211-055718-376-11840/elfin.json` | **11/20 (55.0%)** | 87.9% | 95.0% | 40.0 | 0/20 | 43.6m | 38.4M |
| Pi（40 轮上限） | `eval-out/pi-compare-20261211-055718-376-11840/pi.json` | **5/20 (25.0%)** | 61.1% | 85.0% | 40.0 | 3/20 | 66.3m | 35.0M |
| Elfin（不限轮次，900s/题） | `eval-out/elfin-pi-unbounded-dsv41-20tasks/elfin.json` | **11/20 (55.0%)** | 85.1% | 95.0% | 104.5 | 13/20 | 91.4m | 220.0M |

**当前实测归因结论（公开基线，非宣传口径）**：
- 在不限轮次的 20 题中，**未触发压缩的 8 题解决率为 6/8（75.0%，0 题超时）**，而**触发压缩后的 12 题解决率降至 5/12（41.7%，7/12 触发 900s 超时，其中 4 题已通过全部 F2P/P2P 仍继续空转）**。
- 9 题失败中有 6 题在自测通过后自然结束（其中 4 题 F2P 达 77/78、93/94、76/78、16/18），显示主要瓶颈为**压缩后状态保活、长程验证收敛与独立反例验收**，而非代码编辑精度（`edit_file`/`apply_patch` 报错率分别仅 5.2% / 1.6%）。
- 外部对比支持 `--swe-external-agent <icode|dsh|codex>` 与 `--swe-pi-cli`，评测报告自动记录仓库 `elfin_git_commit`、预算上限与压缩分层归因，确保跨版本与跨 Agent 同口径可复现。

## 契约锚点

- **强类型契约与方法矩阵**：`approval@1`、`context@1`、`session@1`、`provider@1`、`tools@1` 与 `engine@1` 全部由 `elfin-contracts` 的 `#[corin::service(envelope = "object")]` 定义并默认通过强类型 `<Trait>Client` 调用；`provider@1` 的 `list_models` / `complete` 为值方法（流面退化为单元素流），`stream` 为流专用方法（`#[stream]`）；`tools@1` 提供 `release_session` / `list` / `execute` 与流专用 `execute_stream`（`#[stream]`），在 T1、T3、MCP 与 Composite 实现间统一；`engine@1` 的 `run` 为值方法，`run_stream` 为流专用方法。
- **凭证安全**：JSON 面仅接受已注册模型别名，拒绝内联模型；对外摘要、`Debug`、错误消息与 Tape 均脱敏密钥与 URL 凭据；默认禁用 HTTP 自动重定向。
- **归因优先级**：仅两级——**宿主 Corin 作用域 (`current_correlation_id()`) → `options.correlation_id`**，不读取 `caller_meta`。
- **错误契约（`corin` ADR 0013 / ADR 0015）**：服务在值面与流面（通过 `StreamSink::fail_error_payload` / `fail_after_drain_payload`）统一返回结构化 `corin::core::ErrorPayload`，并在 T1/T3 `TraceSink` 中保留精确错误码与 `variant_sha256`。Engine 的 DTO 解码与未知方法诊断交由宏标准适配器处理，不再由手写分派特判为 `engine.bad_request`。
- **声明式能力、超时与协作取消**：`EnginePlugin` 静态声明 `optional_inject`；主循环通过 `CallOptions::with_cancel` 与 `CallOptions::with_timeout` 跨 T1/T3 传播运行取消与单工具截止时间；阻塞 I/O 统一经 `corin::core::run_blocking_io` 卸载。
- **受管并发**：异步任务全部经 `Ctx::spawn_scoped` 绑定到所属 fiber 生命周期，生产源码裸 `spawn` 受 `xtask arch` 白名单守卫。
- **流式终态**：Provider 流以唯一 `Done` 或 `Error`（含 `partial`）领域事件结算；`Error` 后还必须以结构化传输 `Err` 关闭，不得将错误事件后的 EOF 当作成功。Engine 的 `RunFailed` / `RunCancelled` 仍是领域终态，传输错误单独通过流 `Err` 传播。
- **同步原语纪律与锁序审计（`corin` ADR 0016）**：所有 T1 插件与宿主生产代码统一使用 `corin::core::sync::{Mutex, RwLock, Condvar}`（毒化不传播，调试构建与 `--release --features corin/lock-audit` 自动检测跨锁类反转与同锁类无序嵌套）；测试跨任务握手禁止边沿触发的 `notify_waiters()`，统一采用电平触发 `Latch`；两条规则均由 `xtask arch` 硬门禁守护。
- **OS 沙箱与 T3 进程隔离边界**。启用工作区工具时默认开启原地工作区 OS 沙箱（`--sandbox-mode workspace`，可通过 `--no-sandbox` / `--sandbox-mode off` 显式关闭）；Windows 端通过跨进程 OS 锁租约在最后会话退出时自动还原 NTFS ACL，崩溃残留可通过 `elfin sandbox cleanup [dir]` 幂等清理；维护与离线快照命令统一收口在 `elfin sandbox <subcommand>`（兼容既有 `--sandbox-*` 参数）；`RemoteToolsPlugin`（`--isolate-tools`）额外提供独立进程故障域与凭据隔离。

## 构建与门禁

跨平台标准命令（CI、Linux、macOS 及标准 Windows 环境均直接使用 `cargo`）：

```sh
cargo fmt --all -- --check
cargo run --locked -p xtask -- arch
cargo run --locked -p xtask -- doc
cargo run --locked -p xtask -- test
cargo clippy --workspace --all-targets --locked -- -D warnings
# 或一键运行完整本地门禁（fmt + arch + doc + test + clippy）：
cargo run --locked -p xtask -- ci
cargo build --release --locked -p elfin-cli --bin elfin
cargo build --release --locked -p elfin-tools --bin elfin-tools-worker
```

> **Windows GNU + 中文工作区路径可选包装**：如在 Windows GNU 工具链且仓库位于非 ASCII 路径下，可用 `.\cargo.cmd ...` 替代 `cargo ...`（默认将 `CARGO_TARGET_DIR` / `CARGO_HOME` 指向纯 ASCII 缓存目录，支持通过 `CORIN_CACHE_BASE` 覆盖；预热缓存后可追加 `--offline`）。勿对 `Cargo.lock` 执行无过滤 `cargo update` 以免引入 `windows-sys >= 0.61`（见 `CONTRIBUTING.md` 中的解除条件说明）。

常用离线与在线评测命令（`elfin-eval`）：

```powershell
# 离线黄金评测 + 调度基准 + KV-Cache 长程基准
.\cargo.cmd run --locked --offline -p elfin-eval -- --bench-iters 5
.\cargo.cmd run --locked --offline -p elfin-eval -- --head-bench

# 在线 DeepSWE 评测与二阶 Meta-RSI（需 DEEPSEEK_API_KEY 或 OPENAI_API_KEY）
.\cargo.cmd run --locked --offline -p elfin-eval -- --swe-eval --swe-split dev --concurrency 3
.\cargo.cmd run --locked --offline -p elfin-eval -- --swe-meta-rsi
```

## Windows 候选包与升级

在源码目录使用 `elfin.cmd` 时，启动器会先用锁定依赖增量构建 release 版 CLI 与工具进程。构建失败就停止。日常使用可直接解压发布包，把 `elfin.exe` 和 `elfin-tools-worker.exe` 放在同一目录，执行 `elfin.exe --version` 检查版本。升级时解压到新目录，再切换启动路径。保留旧目录可供回退。沿用原工作区与会话目录，先备份会话再用 `--resume` 验证。该选项会发起一次模型调用，后续每个 `-p` 还会分别发起请求。

在干净的 Windows 源码目录生成本地候选包，输出目录须在仓库外。

```powershell
python -B -X utf8 eval-harness/package_release.py ../packages --cargo .\cargo.cmd
```

脚本使用同一次构建产生的两个程序，记录 Git 提交及文件 SHA-256。解压后校验内容，运行本地模拟服务、两种工具模式、会话迁移路径、审阅与批次中断探针。传入 `--mcp-fixture` 可同时运行沙箱探针，Windows CI 会构建该夹具。清单用于核对文件一致性，不提供签名认证。

## 脚本与预算

脚本模式下，截断、内容过滤、拒答、暂停或尚有未应用指令会返回非零退出码，停止后续 `-p`。JSON 保留原始引擎事件与结束原因。退出码为零只表示正常结束，任务交付仍需独立验收。交互中未应用的文本会显示给用户，需自行决定是否重发。

`--max-cost-usd` 按单次运行的估算费用控制下一次模型调用。需要已知输入输出价格和可用用量。单次调用可超出余额，已准入且计量完整的本轮工具仍可执行。该参数无法保证实际账单上限。缺少输入总量时缓存命中率显示 `n/a`。

多文件补丁在写入前校验整组路径。写入按文件发布，失败时逆序尝试恢复，遇到检测出的外部修改会保留现场并报告。使用者应检查未恢复路径。此过程不提供跨文件隔离或崩溃恢复。
