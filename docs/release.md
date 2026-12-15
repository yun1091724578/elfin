# 构建、门禁与 Windows 发布包指南

## 1. 构建与本地门禁

跨平台标准命令（CI、Linux、macOS 及标准 Windows 环境均直接使用 `cargo`）：

```sh
cargo fmt --all -- --check
cargo run --locked -p xtask -- arch
cargo run --locked -p xtask -- doc
cargo run --locked -p xtask -- test
cargo clippy --workspace --all-targets --locked -- -D warnings
# 或一键运行全部五项本地门禁：
cargo run --locked -p xtask -- ci

# 构建发布二进制
cargo build --release --locked -p elfin-cli --bin elfin
cargo build --release --locked -p elfin-tools --bin elfin-tools-worker
```

> **Windows GNU + 非 ASCII 路径可选包装**：在 Windows GNU 工具链且仓库位于中文路径下时，可用 `.\cargo.cmd ...` 替代 `cargo ...`（默认将缓存指向纯 ASCII 目录，可用 `CORIN_CACHE_BASE` 覆盖；预热缓存后可追加 `--offline`）。勿对 `Cargo.lock` 执行无过滤 `cargo update` 以免引入 `windows-sys >= 0.61`（解除条件见 [CONTRIBUTING.md](../CONTRIBUTING.md)）。

## 2. 离线与在线评测命令（`elfin-eval`）

```powershell
# 离线黄金评测 + 调度基准 + KV-Cache 长程基准
.\cargo.cmd run --locked --offline -p elfin-eval -- --bench-iters 5
.\cargo.cmd run --locked --offline -p elfin-eval -- --head-bench

# 在线 DeepSWE 评测（需 DEEPSEEK_API_KEY 或 OPENAI_API_KEY）
.\cargo.cmd run --locked --offline -p elfin-eval -- --swe-eval --swe-split dev --swe-full-manifest --swe-require-new-branch --swe-repeat 3 --concurrency 3
.\cargo.cmd run --locked --offline -p elfin-eval -- --swe-compare <base-report.json> <cand-report.json>
.\cargo.cmd run --locked --offline -p elfin-eval -- --swe-meta-rsi
```

外部对照支持 `--swe-external-agent <icode|dsh|codex>` 与 `--swe-pi-cli`。完整评测指标定义、原补丁复验与实测探针见 [`eval-harness/README.md`](../eval-harness/README.md)；历史可核验快照见 [`docs/benchmarks/README.md`](benchmarks/README.md)。

## 3. Windows 候选包与升级

在源码目录使用 `elfin.cmd` 时，启动器默认使用锁定依赖（本地缓存预热后自动追加 `--offline`）增量构建 `dev` 版 CLI 并实时输出构建进度，仅在传入 `--isolate-tools` / `--sandbox-root`（或设置 `ELFIN_BUILD_WORKER=1`）时顺带构建工具子进程；如需 release 构建可设置 `ELFIN_BUILD_PROFILE=release`，已构建完成时可设置 `ELFIN_NO_BUILD=1` 跳过 Cargo 直接启动。日常使用可直接解压发布包，将 `elfin.exe` 与 `elfin-tools-worker.exe` 放在同一目录，运行 `elfin.exe --version` 验证版本。

升级时解压到新目录再切换启动路径，保留旧目录以便回退。沿用原工作区与会话目录时，请先备份会话再用 `--resume` 验证（注意该选项会发起模型调用，后续每个 `-p` 也会分别发起请求）。

在干净的 Windows 源码目录生成本地候选包（输出目录须在仓库外）：

```powershell
python -B -X utf8 eval-harness/package_release.py ../packages --cargo .\cargo.cmd
```

脚本使用同一次构建产生的两个二进制，记录 Git 提交及文件 SHA-256；解压校验后自动运行离线模拟服务、两种工具模式、会话迁移、审阅与批次中断探针。传入 `--mcp-fixture` 可同时运行沙箱探针（Windows CI 会自动构建该夹具）。清单用于核对文件一致性，不提供代码签名认证。
