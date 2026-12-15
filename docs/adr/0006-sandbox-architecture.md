# ADR 0006：统一 OS 沙箱信任边界、跨进程 Windows ACL 租约与零信任出站代理

- **状态**：Accepted
- **日期**：2026-12-14
- **关联**：`tools@1` 契约、`elfin-sandbox`、`elfin-host`、`elfin-cli`、ADR 0003、ADR 0005、Corin `ProcessLauncher`
- **影响范围**：`crates/sandbox`、`crates/tools`、`crates/host`、`crates/cli`、`crates/agent-ir`、`xtask`
- **一句话**：将工具执行层的 OS 内核隔离收敛为 `elfin-sandbox` 单一边界实现（默认原地工作区 OS 沙箱 + 可选回环出站/凭据代理 + 显式离线快照子模式），并在 Windows AppContainer 路径引入跨进程 OS 锁租约与清单台账，确保正常退出自动无痕还原 NTFS ACL、崩溃后可通过 `elfin sandbox cleanup` 幂等清理。

---

## 1. 背景与动机

1. `elfin-tools` 默认只提供工作区 `cwd` 校验、环境变量白名单与进程树清理，不是内核级安全边界；模型或测试命令一旦运行任意子进程，仍可能读取工作区外文件（如 `~/.ssh`、`~/.aws`）、工作区内敏感文件（`.env*`、`.git/` 钩子/配置）或静默外泄数据到公网。
2. `elfin-tools` 与 `elfin-engine` 不应直接依赖底层 OS 沙箱实现（`corin-sandbox`、Win32 FFI、`bwrap`、`sandbox-exec`），否则会导致平台耦合扩散、破坏 Crate DAG 分层与 `unsafe` 审计面收敛。
3. Windows AppContainer 依赖持久化 NTFS DACL 授予工作区读写权并拦截 `.git`/`.env*` 继承；早期实现在退出时未还原 ACL，且缺少 CLI 清理入口，导致宿主机仓库长期遗留 `SE_DACL_PROTECTED` 与孤立 AppContainer SID ACE。
4. 沙箱维护命令早期以十余个顶层 `--sandbox-*` 扁平参数铺在 `elfin --help` 中，心智负担高，需要收口到统一的 `elfin sandbox <subcommand>` 入口同时保持旧参数向后兼容。

---

## 2. 核心决策

### 2.1 单一宿主注入边界（`elfin-host` -> `elfin-sandbox` -> `elfin-tools`）
- 全仓仅 `elfin-sandbox` 直接依赖 `corin-sandbox`，且仅 `crates/sandbox/src/inplace/{windows.rs, windows_acl.rs}` 允许经审计的 Win32 FFI `unsafe`（由 `xtask arch` 的 `UNSAFE_ALLOW_SITES` 与 `sandbox_backend_is_injected_by_the_host_only` 强制守卫）。
- `elfin-tools` 只消费 Tier-0/接口层 `ShellExecutionBoundary`（`ShellSandboxLauncher`）与 `SandboxStatusReport`，不知道底层是 Linux `bwrap`、macOS Seatbelt、Windows AppContainer 还是离线快照。
- 每次启动诚实上报结构化 `SandboxStatusReport`（`Full` / `Partial` / `Unconfined` 及具体 `gaps`），在 TUI 状态栏、无头 `stderr` 告警与 `--json` `run_started` 事件中一致呈现，拒绝“静默降级”。

### 2.2 默认原地工作区 OS 沙箱（`--sandbox-mode workspace`）
- **Linux (`linux-bwrap`)**：`bubblewrap` mount/user/pid/net 命名空间，工作区按需可写挂载；`.git` 以 `--ro-bind` 只读挂载保护 Git 元数据与钩子，`.env*` 等敏感文件/目录以只读空哨兵覆盖；默认 `--unshare-net` 断网，经 `--internal-proxy-bridge` UDS 桥接宿主回环代理。
- **macOS (`macos-seatbelt`)**：`sandbox-exec` 最小权限 SBPL（`(deny default)`、禁止 `file-link`/`file-clone` 规避、拒绝敏感路径读写与默认断网）。
- **Windows (`windows-appcontainer`)**：按规范化工作区路径派生的确定性 AppContainer SID + Job Object 内存/进程上限；默认无网络 Capability（`CapabilityCount = 0`）；可选通过 `elfin sandbox enable-loopback [dir]` 注册 WFP 回环豁免以配合回环出站代理保持 `Full` 级别隔离。若未提权且显式传入 `--sandbox-allow-advisory-proxy`，为连通宿主回环代理须授予 AppContainer `WinCapabilityInternetClientSid` 与 `WinCapabilityPrivateNetworkClientServerSid` 完整网络能力，子进程可通过 `curl --noproxy '*'` 或直连 socket 绕过代理，因此系统诚实降级为 `Partial` 并上报 `windows_loopback_exemption_unavailable` 与 `network_proxy_advisory_only` 缺口。

### 2.3 跨进程 Windows NTFS ACL 租约与自动清理（`acl_lease.rs`）
- 每次打开 `WindowsInPlaceBackend` 时，在 `~/.elfin/sandbox-acls/` 下以 `<workspace-sha256>.coord.lock` 串行化配置与 ACL 变更，并创建独立会话租约文件 `<workspace-sha256>.lease.<pid>.<seq>.lock` 持有操作系统独占文件锁（进程崩溃或 `TerminateProcess` 时由内核自动释放）。所有 NTFS DACL 变更遵循 **WAL（Write-Ahead Log）顺序**：在调用 `SetNamedSecurityInfoW` 之前，先将目标路径及 Elfin 是否为其首次添加 `SE_DACL_PROTECTED` 的 `added_dacl_protection` 标志原子合并写入 `<workspace-sha256>.manifest.json`。
- **差异化防护策略**：工作区根目录授予可继承 Modify（显式排除 `FILE_DELETE_CHILD` / `WRITE_DAC` / `WRITE_OWNER`）；`.git` 目录/工作树文件采用受保护的**只读 RX carve-out**（保留 `git status`/`diff` 可读同时阻断写入与钩子篡改）；`.env*` 与其他扫描到的敏感路径采用受保护的显式 **DENY ACE**（完全阻断读取与写入）。
- **并发多会话安全与无痕还原**：多个 Elfin 实例共享同一工作区时，先退出的实例释放自身锁后检测到仍有活跃会话锁，绝不提前撤销 ACL；最后一个活跃实例 `Drop` 时在 `coord.lock` 下按**安全顺序**拆除：先撤销工作区/工具链目录的非保护 ALLOW ACE，再按**父目录先于子路径**顺序（例如先 `.git` 后 `.git/config`）撤销受保护 carve-out 的 AppContainer ACE；对 `added_dacl_protection == true` 的路径同步清理 Elfin 当初转显式的重复宿主 ACE 并恢复 `UNPROTECTED_DACL_SECURITY_INFORMATION`（同时保留用户自定义显式 ACE 及用户原有的受保护 DACL）。若个别路径因句柄占用拆除失败，仅保留失败条目回写清单，绝不静默丢弃账本。
- **显式故障恢复入口**：提供 `elfin sandbox cleanup [dir]`（别名 `--sandbox-cleanup [dir]`），通过 `corin::core::run_blocking_io` 调用 `cleanup_workspace_acls`；若检测到仍有活跃租约锁则返回 `ResourceBusy` 拒绝误删，空闲时幂等重放 WAL 清单并执行兜底扫描清理残留 ACL。

### 2.4 回环出站白名单代理与零信任凭据代理（`crates/sandbox/src/proxy/`）
- 启用 `--sandbox-allow-domain` / `--sandbox-allow-preset` / `--sandbox-credential` 时，宿主在本地回环启动 HTTP/CONNECT 代理并校验目标主机与解析 IP（防 DNS Rebinding / SSRF，拒绝私网与元数据地址）。
- 真实密钥仅存在于宿主进程 `SecretString` 中，子进程仅获得 128-bit 随机占位符与 `ELFIN_BROKER_*` 环境变量；代理在 TLS 边界按精确 Origin 替换请求头，并对响应体执行多编码（原始/URL/Base64）脱敏，防止凭据经反射接口回流给模型或子进程。

### 2.5 离线快照事务沙箱与统一 CLI 子命令
- 离线快照模式（`--sandbox <dir>` / `elfin sandbox init|create|status|plan|diff|apply|accept|rollback|import|fetch`）作为显式高隔离审查子模式独立于默认原地沙箱存在，配置组合保持不可变与 fail-closed。
- CLI 新增统一分组入口 `elfin sandbox <subcommand>` 及聚焦帮助 `elfin sandbox --help`，所有既有 `--sandbox-*` 顶层标志保持 100% 向后兼容。

---

## 3. 架构后果与约束

- **正面**：默认零配置获得内核级文件/敏感路径/网络隔离；Windows 正常退出零 ACL 残留、崩溃后一键恢复；凭据不进沙箱环境；平台 FFI 严格收敛在 2 个受审计文件内。
- **权衡**：Windows 强回环代理仍需一次性管理员权限执行 `elfin sandbox enable-loopback`；`elfin-sandbox` 复用 workspace 统一的 `base64`、`elfin-fs`、`elfin-ir`、`elfin-tools`、`corin-sandbox`、`corin-process` 与 `corin::core::sync` 原语，禁止重复手写编解码或直接引入 `std::sync` 毒化锁。
