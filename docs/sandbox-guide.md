# Elfin OS 沙箱与离线快照指南

本文档涵盖 Elfin 的两套沙箱边界：**原地工作区 OS 沙箱**（`--sandbox-mode workspace`）与显式启用的**离线快照审阅子模式**（`--sandbox <dir>`）。底层设计决策见 [ADR 0006](adr/0006-sandbox-architecture.md)。

普通交互启动默认使用 `full-bypass`，没有 OS 沙箱且跳过常规审批。需要隔离时请使用 `elfin --access standard`。脚本、管道和 JSON 默认保留工作区沙箱。

## 1. 原地工作区 OS 沙箱（`--sandbox-mode workspace`）

启用工作区沙箱时，Elfin 由内核边界隔离 `shell`、`proc_start`、T3 工具子进程（`--isolate-tools`）及 MCP 子进程（Windows 使用 AppContainer + Job Object，Linux 使用 Bubblewrap，macOS 使用 Seatbelt）：

- **默认收敛**：仅当前工作区与会话私有临时目录可写，默认禁用网络访问、屏蔽工作区内敏感凭据路径（如 `.env`、私钥与云凭据，保留 `.env.example` 等安全模板），并施加默认 6 GiB 内存 / 128 进程上限（可用 `--sandbox-memory-mb <MB>`、`--sandbox-max-procs <N>` 调整）。
- **诚实可观测**：启动横幅与 `/settings show` 始终展示真实内核执行状态、代理策略计数与降级缺口（`SandboxStatusReport::summary_badge()`）；使用 `--sandbox-allow-network` 放开网络时将诚实标注为 `partial: network_unrestricted`。无头 `-p` 模式下沙箱处于 `partial` 或 `unconfined` 时向 stderr 输出单行 `[elfin] warning: sandbox=<badge>`，`--json` 模式在 `run_started` 事件中携带 `sandbox_status` 与可选 `sandbox_proxy_summary`。
- **受控出站代理与零信任凭据代理**：在工作区沙箱中可按需启用宿主回环出站白名单代理与零信任凭据注入，子进程仅获占位令牌（`elfin_broker_*`），真实密钥永不进入子进程环境或 CLI 配置：
  - `--sandbox-allow-domain <domain>`（可重复，如 `crates.io` 或 `*.npmjs.org`）与 `--sandbox-allow-preset <rust|node|python|github>`（可重复）配置 HTTPS 出站域名白名单；
  - `--sandbox-credential <spec>`（可重复，支持预设简写 `<preset>@<ENV_VAR>` 如 `github@GITHUB_TOKEN`、`npm@NPM_TOKEN`、`rust@CARGO_REGISTRY_TOKEN`，或显式 `<id>=<https://origin>@<ENV_VAR>[:<header>[:<scheme>]]`）从宿主环境变量读取真实密钥并注入到目标安全 HTTPS 源站；
  - Windows 非提权环境首次启用代理可先以管理员身份运行 `elfin sandbox enable-loopback [dir]`（兼容 `--sandbox-enable-loopback [dir]`）注册工作区 AppContainer 回环豁免以保持 `full` 内核执行；或显式传入 `--sandbox-allow-advisory-proxy` 在无回环豁免时以建议代理模式运行（横幅与 `/settings show` 诚实报告为 `partial` 及缺口）。
  - 上述代理参数与 `--sandbox <dir>`、`--sandbox-allow-network`、`--no-sandbox` / `--sandbox-mode off` / `--no-tools` 互斥（fail-closed 拒绝）。
- **Fail-Closed 与显式退出**：宿主不支持 OS 沙箱时直接失败并说明原因，不会静默退化；如需显式关闭 OS 沙箱，可以传入 `--no-sandbox` 或 `--sandbox-mode off`（`--no-tools` 纯对话模式默认关闭）。
- **Windows ACL 租约与清理**：Windows 端通过跨进程 OS 锁租约在最后会话退出时自动还原 NTFS ACL；崩溃残留可通过 `elfin sandbox cleanup [dir]` 幂等清理。
- **MCP Schema Pin 维护**：运行 `elfin --mcp-repin <server>` 可清除持久化 pin 文件中指定 MCP server 的工具摘要记录，供下次连接重新固定。

### Windows 工具链验证

下列命令用于验证模型调用的 `shell` 工具。交互终端中的 `!`、`!!` 使用当前用户的宿主环境，不能用于判定模型的沙箱权限。

- Rust 使用独立工具链快照。可用不含外部依赖的小项目运行 `cargo check --offline`，确认 Cargo 能启动编译器。快照不提供宿主的 Cargo 凭据和包缓存。
- Node.js 运行入口文件若在盘符根目录报 `EPERM: lstat`，可在确认入口是工作区内普通文件后使用 `node --preserve-symlinks-main probe.js`。该参数会保留入口路径，模块依赖仍受原有边界限制。
- `git --version` 只能验证可执行文件。工作区的 `.git` 目录保持只读，`.git/config` 和 `.git/hooks` 受保护拒绝访问，`git status`、新建分支或提交等写操作在标准沙箱内会被拒绝；沙箱内仅允许通过受控只读视图（`shell` 工具的 `baseline_commit` / `delivery_base`）做基线对比与交付前检查，新建分支和提交由宿主侧审查后完成。生产沙箱下的补丁评分与要求新分支的交付验收应分别记录。

## 2. 离线快照沙箱（`--sandbox <dir>` 子模式）

`--isolate-tools` 保留原有独立进程故障隔离。显式传入 `--sandbox <dir>` 进入不可变的离线快照子模式：工具、Shell 子进程与 MCP 使用同一专用隔离副本，不可与 `--no-sandbox`、`--sandbox-mode` 或 `--sandbox-allow-network` 组合。宿主负责调用模型、处理提示和会话，仍可访问网络；权限审批继续生效。严格模式禁用宿主快速 Shell、额外读取目录和 MCP 自定义工作目录或环境。MCP 仅支持已放在 `bin` 中的可信原生程序，配置只写文件名。

维护与离线快照命令统一收口在 `elfin sandbox <subcommand>`（同时兼容既有 `--sandbox-*` 参数）。

### 从创建沙箱到第二次修改

下面在 Elfin 仓库根目录运行。沙箱与原项目应当互不包含，`$box` 要指向可信本地磁盘上的新目录。管理命令和工具执行共用一把独占锁，退出正在使用该目录的会话后再执行管理命令。

```powershell
.\cargo.cmd build --locked -p elfin-tools -p elfin-cli --bins
$cli = Join-Path ((.\cargo.cmd metadata --locked --no-deps --format-version 1 | ConvertFrom-Json).target_directory) 'debug/elfin.exe'
$box = '..\isolated-project'
& $cli --sandbox-create $box . README.md CONTRIBUTING.md
& $cli --sandbox $box
```

完成修改并退出后，查看原项目是否存在冲突。预览默认覆盖所有已登记且发生变化的文件，也可在目录后追加相对文件名只选一部分：

```powershell
$state = & $cli --sandbox-status $box | ConvertFrom-Json
$state.files | Format-Table
$plan = & $cli --sandbox-plan $box | ConvertFrom-Json
$plan.files | ConvertTo-Json -Depth 8
```

如果 `detail_omitted` 为真，请用 `--sandbox-diff DIR FILE` 查看该文件。预览的文本区段保留换行，二进制文件只给出摘要和长度，请独立核对内容。检查后单独运行合入命令：

```powershell
& $cli --sandbox-apply $box $plan.token
```

**合入后先验证原项目，再决定保留还是撤销**（两条命令只选其一）：

- 验证通过后执行 `& $cli --sandbox-accept $box $plan.token`。该批次将失去回滚入口，已批准的内容成为新基线，后续再用 `& $cli --sandbox $box` 开始下一次修改；工作区里尚未批准或合入后继续修改的内容会保留。
- 验证失败时执行 `& $cli --sandbox-rollback $box $plan.token`。只恢复原项目的登记文件，沙箱内修改继续保留，方便修正。

### 中断和冲突处理

丢失令牌时运行 `$state = & $cli --sandbox-status $box | ConvertFrom-Json`，查看 `$state.batch.phase`、`$state.batch.actions` 和 `$state.batch.token`。状态检查只读取安装文件和审查记录，不启动工具；worker 的 `verified` 只表示文件摘要匹配。

| 阶段 | 可以执行的操作 |
|---|---|
| `planned` | 重新审查，或核对后应用当前批次。新的预览会替换旧预览 |
| `applying` / `reverting` | 先排除冲突或文件占用，再用同一令牌运行 `--sandbox-rollback` |
| `applied` | 验证后选择 `--sandbox-accept` 或 `--sandbox-rollback` |
| `accepting` | 继续执行 `--sandbox-accept`，重复恢复不会二次推进版本 |

**操作约束与边界**：

- 只导入显式列出的 1 至 256 个文件，使用 `/` 分隔相对路径；单文件最大 8 MiB，基线合计最大 64 MiB；父目录须在原项目中存在，预先登记尚不存在的文件名即可审查新增文件；未登记的生成物不会自动合入；路径过滤不能识别文件内容中的秘密。
- 每个沙箱只保留一个批次。原始基线和日志位于宿主侧 `review-v1`，旧内容块可能继续占用磁盘。批量预览按文件名排序，内联详情预算为 512 KiB。令牌用于校验版本和内容，批准权限来自宿主用户。
- 写入前重新核对全部选定文件；应用时逐文件记录写入意图和完成进度，失败时只反向恢复已完成的部分。中断后只清理批次内名称与内容摘要均能验证的暂存文件；若项目内容既不等于基线也不等于批准值，先备份并处理独立编辑。共享用户主目录的 Elfin 实例按规范化项目根目录加锁；外部编辑器、不同项目根或不同用户不受该锁约束，操作时应暂停其他写入。
- 中断后检查 `--sandbox-status` 的 `files[].publication`：`published` 表示本批次已完成写入，`unowned` 表示未归本批次所有；若 `uncertain` 文件与原始基线不同，请先备份并核对来源，确认能恢复到原始基线后再重试回滚。旧版中断日志缺少逐文件进度，需人工核对。
- 多文件修改可能短暂呈现中间状态。回滚恢复文件内容，无法保证还原权限、时间戳、备用数据流或清理所有崩溃残留。断电、磁盘故障和单个新文件写入中断可能需要人工恢复。
- 兼容原有 `--init-sandbox`、`--sandbox-import`、`--sandbox-diff DIR [FILE]` 和 `--sandbox-apply/--sandbox-rollback DIR FILE TOKEN`（单文件审批回执可从 `rollback_token` 找回，已有单文件审批的路径不能重复纳入批次）。
- `--sandbox-create` 先校验目录关系和导入清单再写入快照；如状态为 `incomplete`，请保留原目录待检查并另建沙箱，不要手工编辑宿主日志。

### 宿主代取单个文件

`elfin --sandbox-fetch DIR HTTPS_URL SHA256 FILE` 仅在用户显式运行时执行，工具无权调用该入口。请通过独立可信渠道取得 SHA-256。只接受 HTTPS 443 域名和公网 IPv4 解析结果，固定解析地址，禁用自动代理与重定向，拒绝用户信息、查询及片段；最长 30 秒、最大 8 MiB，摘要校验通过后只创建新文件，并在 `fetch.jsonl` 记录请求摘要。

## 3. 平台前置条件与信任边界

- **Windows**：需要支持持久 ACL 的本地固定磁盘，使用 AppContainer 与 Job Object（每个 T3 或 MCP 树最多 32 个进程、1 GiB 作业内存）。系统授予应用包的资源仍可能可见。未提供输入时，Elfin 通过已关闭写端的管道向子进程传递 EOF。外部程序若自行打开 `NUL`，仍受当前系统的设备权限限制。Elfin 不修改设备 ACL，也不会自动切换到沙箱外执行。宿主崩溃后，仅在独占租约和路径、身份记录匹配时尝试恢复配置。
- **Linux**：需要可信的 `/usr/bin/bwrap`、非特权用户命名空间和支持 `--disable-userns` 的 Bubblewrap。使用独立网络与进程命名空间、只读系统程序/库/安装目录、可写工作区及临时目录。当前没有 Linux cgroup 配额，显式 Windows Job 限制会被拒绝；升级 Linux 后端前先停止仍使用旧版租约的进程。
- **信任范围**：仅覆盖可信宿主、本地单用户和专用目录；信任父目录、安装目录、宿主元数据和原项目所在主机。同一目录的工具共享文件，不提供磁盘配额、会话间隔离或多租户保证；不同主机或命名空间不可共享同一目录。
