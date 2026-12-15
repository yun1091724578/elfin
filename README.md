<p align="center">
  <img src="docs/assets/elfin-logo-banner.jpg" alt="Elfin" width="640" />
</p>

# Elfin

基于 **Corin 1.4.0**（由 Cargo 从 crates.io 获取）的模块化、安全优先 AI Agent 运行时与终端 CLI。

- **默认内核级工作区沙箱**：开启工具时默认启用原地 OS 沙箱（Windows AppContainer + Job Object / Linux Bubblewrap / macOS Seatbelt），仅工作区与会话私有临时目录可写、默认断网、屏蔽 `.env`/私钥等敏感路径，并支持受控出站域名白名单与零信任凭据代理。
- **三模式权限治理 + 宿主双层强执**：独立 Tier-1 `permission@1`（`auto` / `accept-edits` / `bypass`）+ L1 `MethodAllowList` + L2 `PermissionCallInterceptor` 防重放单次令牌，保留不可绕过的硬拒绝底线。
- **KV-Cache 友好的长程上下文管理**：独立 Tier-1 `context@1` 插件提供 `CompactionCheckpoint` 投影、确定性 `microCompact` 折叠、Artifact 外部化与头尾结构化摘要。
- **零重型依赖树 & 强工程门禁**：最小化依赖（`Cargo.lock` ~47 KB）、全仓生产零 `unwrap`/`expect`、`#![forbid(unsafe_code)]`（仅 3 处审计 OS FFI 白名单文件）、900+ 自动化测试与三平台 CI。

---

## Quickstart

前置条件：Rust `1.98.1`（见 `rust-toolchain.toml`；构建细节与 Windows 中文路径包装见 [CONTRIBUTING.md](CONTRIBUTING.md)）。

```powershell
# 1. 设置 API Key（支持 deepseek / openai / anthropic / openrouter / moonshot）
$env:DEEPSEEK_API_KEY = "sk-..."

# 2. 启动交互式终端（默认挂载当前目录工具、PermissionMode::Auto、默认开启工作区 OS 沙箱）
.\elfin
# 或直接通过 cargo 运行：
cargo run --locked -p elfin-cli

# 3. 纯对话模式（不挂载工具，关闭沙箱）
cargo run --locked -p elfin-cli -- --no-tools

# 4. 指定工作区 + accept-edits 模式 + T3 工具子进程隔离
cargo build --locked -p elfin-tools --bin elfin-tools-worker
cargo run --locked -p elfin-cli -- --workspace . --permission-mode accept-edits --isolate-tools

# 5. 无头脚本模式（NDJSON 事件流）
cargo run --locked -p elfin-cli -- --json -p "总结当前仓库结构"
```

> 运行期可按 `Shift+Tab`、`/permissions` 实时切换权限模式，用 `/settings` 持久化 `base_url` / `api_key` / `model` 至 `~/.elfin/settings.json`。常用参数：`--provider`、`--model`、`--session-dir`、`--read-only`、`--no-shell`、`--no-sandbox`、`--sandbox-allow-preset <rust|node|python|github>`，完整列表见 `elfin --help`。

---

## 本地实测快照（DeepSWE 20 题 Python Heldout）

零 Docker 隔离验证环境、`deepseek-v4.1-flash`；脱敏快照提交在 [`docs/benchmarks/`](docs/benchmarks/README.md) 可直接核验。**当前端到端能力提升标记为 `UNVERIFIED`**（20 题样本偏小、P2P 抽样覆盖 `716/44,649 = 1.60%`、`approval_mode=allow_all`、`prod_stack=None`；12-12 与 12-15 原报有 15/20 题验收分母变化，唯一同口径比较为下表统一判题器重放）：

| 同口径重放 / 原始运行 | 可核验快照 | Patch Resolved | 近似完整交付 | Mean F2P | P2P 覆盖 | 说明 |
|---|---|---:|---:|---:|---:|---|
| 12-12 基线补丁（统一判题器重放） | [replay-old.json](docs/benchmarks/2026-12-15-deepswe20-replay-old.json) | 12/20 (60.0%) | — | 98.76% | 1.61% (720/44,649) | 同尺子对照组 |
| 12-15 v2 补丁（统一判题器重放） | [replay-v2.json](docs/benchmarks/2026-12-15-deepswe20-replay-v2.json) | 14/20 (70.0%) | — | 98.74% | 1.60% (716/44,649) | 胜/负 `4/2`，`p=0.6875`（持平） |
| Elfin v2 原报（不限轮次 900s） | [hardening-v2.json](docs/benchmarks/2026-12-15-deepswe20-elfin-hardening-v2.json) | 12/20 (60.0%) | **9/20** | 98.58% | 1.60% (716/44,649) | 自然结束 18/20，超时 2（已解仍超时 2） |

- **已定位的三大工程瓶颈**：① 自测精度不足（末次编辑后绿灯 17/20，重放仅 12/17 通过，8/8 失败任务仍宣称完成）；② 端到端交付漏斗（自然结束+通过+Git 近似条件仅 9/20）；③ P2P 全量覆盖与跨版本固定尺子门禁；详见 [`docs/benchmarks/README.md`](docs/benchmarks/README.md)。

---

## 文档导航

| 主题 | 文档 |
|---|---|
| OS 沙箱、受控出站/凭据代理、离线快照审阅与冲突恢复 | [docs/sandbox-guide.md](docs/sandbox-guide.md) |
| CLI 权限模式、会话边界、工程规则、`argv`/Git 观察与预算 | [docs/cli-reference.md](docs/cli-reference.md) |
| Crate 分层（Tier-0..3）、ADR 索引与 Corin 契约锚点 | [docs/architecture.md](docs/architecture.md) |
| 构建、一键门禁（`xtask ci`）、评测命令与 Windows 发布包 | [docs/release.md](docs/release.md) |
| 贡献规范、独立构建与本地回归探针 | [CONTRIBUTING.md](CONTRIBUTING.md) |
| DeepSWE 脱敏基准快照与归因分析 | [docs/benchmarks/README.md](docs/benchmarks/README.md) |
| 离线实测 harness 与原补丁复验说明 | [eval-harness/README.md](eval-harness/README.md) |
| 安全边界与漏洞披露 | [SECURITY.md](SECURITY.md) |
