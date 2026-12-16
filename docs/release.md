# 构建、门禁与 Windows 发布包指南

## 1. 构建与本地门禁

Linux、macOS 和 Windows MSVC 可直接运行以下命令。Windows GNU 请先完成下方的首次准备，并将命令中的 `cargo` 换成 `.\cargo.cmd`。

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

### Windows GNU 的首次准备

只有 Rust GNU 工具链、没有独立 MinGW 汇编器时，先安装与工具链配套的 LLVM 工具。以下命令在 Elfin 仓库根目录执行。

```powershell
rustup component add llvm-tools --toolchain 1.98.1-x86_64-pc-windows-gnu
.\cargo.cmd fetch --locked
.\cargo.cmd build --release --locked -p elfin-cli -p elfin-tools --bins
```

`.\cargo.cmd` 使用 Rust 发行版中的 LLVM 工具生成 Windows 导入库，兼容中文工作区路径。用 `CORIN_CACHE_BASE` 可指定缓存根目录。锁文件更新后请重新运行 `.\cargo.cmd fetch --locked`，再使用默认离线启动器。依赖升级请遵循[定向更新约定](../CONTRIBUTING.md)。

### 发版核对

- 核对 `git status --short --untracked-files=all`。新模块、契约、测试及文档都要纳入待发布的提交。仓库根目录的 `.scratch/` 仅存放临时文件。
- 在同一提交上检查 Linux、Windows 和 macOS 的测试结果、Windows GNU 双程序链接、静态检查以及 `cargo deny --all-features check`。本地五项门禁不包含跨平台验证和依赖公告检查。
- Windows 打包任务还运行 `python -B -X utf8 -m unittest discover -s eval-harness -p "test_*.py"`。需要提前跑模糊测试时，可手动触发单独的 `fuzz` 工作流。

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

外部对照支持 `--swe-external-agent <icode|dsh|codex>` 与 `--swe-pi-cli`。源码仓库的 `eval-harness/README.md` 说明评测指标、原补丁复验与实测探针，`docs/benchmarks/README.md` 收录历史快照。

## 3. Windows 候选包与升级

在源码目录使用 `elfin.cmd` 时，启动器默认使用锁定依赖（本地缓存预热后自动追加 `--offline`）增量构建 `fast`（`inherits = "dev", opt-level = 2`，兼顾本地快速增量编译与接近 release 的运行性能）版 CLI 并实时输出构建进度，仅在传入 `--isolate-tools` / `--sandbox-root`（或设置 `ELFIN_BUILD_WORKER=1`）时顺带构建工具子进程；如需切换构建配置可设置 `ELFIN_BUILD_PROFILE=dev|fast|release`，已构建完成时可设置 `ELFIN_NO_BUILD=1` 跳过 Cargo 直接启动。日常使用可直接解压发布包，将 `elfin.exe` 与 `elfin-tools-worker.exe` 放在同一目录，运行 `elfin.exe --version` 验证版本。

升级时解压到新目录再切换启动路径，保留旧目录以便回退。沿用原工作区与会话目录时，请先备份会话再用 `--resume` 验证（注意该选项会发起模型调用，后续每个 `-p` 也会分别发起请求）。

在干净的 Windows 源码目录生成本地候选包（输出目录须在仓库外）：

```powershell
rustc eval-harness/sandbox_mcp_fixture.rs -o "$env:TEMP/elfin-mcp-fixture.exe"
python -B -X utf8 eval-harness/package_release.py ../packages --cargo .\cargo.cmd --mcp-fixture "$env:TEMP/elfin-mcp-fixture.exe"
```

脚本在构建前和探针通过后分别检查 Git 工作树和提交。压缩包包含两个可执行文件、许可证、README 及其引用的使用和架构文档、变更记录和 `manifest.json`。脚本解压并校验 SHA-256，随后执行离线模拟服务、两种工具模式、会话迁移、审阅与批次中断探针。传入 `--mcp-fixture` 时还会验证沙箱和 MCP。清单用于核对文件一致性，不提供代码签名认证。

在 GitHub Actions 中打开对应提交的 `ci` 运行记录，从 Artifacts 下载 `elfin-<版本>-windows-<提交前12位>.zip`。只有 `windows-package` 的打包与探针成功后才上传该文件。工作流不创建 Git 标签或 GitHub Release。
