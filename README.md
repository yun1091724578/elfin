<p align="center">
  <img src="docs/assets/elfin-logo-banner.jpg" alt="Elfin" width="640" />
</p>

# Elfin

Elfin 是一个基于 **Corin 1.5.0** 构建的 AI Agent 运行时与终端 CLI。它把大模型接入本地工作区：读写文件、执行命令、搜索网页、经 MCP 连接外部工具，并在长会话中持续保持上下文。**直接在终端启动默认使用 full-bypass，可操作当前账户能访问的宿主文件和网络，跳过常规审批。** 在不熟悉的项目中请使用 `elfin --access standard`。

## 特性

- **本地工作区 Agent** 提供文件读写、检索、`argv` 命令执行与 Git 观察，在 standard 档将写入限制在工作区和授权目录。
- **工作区 OS 沙箱**：standard 档启用原地沙箱（Windows AppContainer + Job Object / Linux Bubblewrap / macOS Seatbelt），仅工作区与会话临时目录可写、默认断网，敏感路径（`.env`、私钥等）默认屏蔽，支持出站域名白名单与凭据代理。
- **访问控制** 支持 `read-only`、`standard`、`full` 和 `full-bypass` 四档访问范围，支持按项目保存。审批模式可单独调整。
- **长程上下文**：面向 KV-Cache 的上下文压缩与折叠、大输出外部化为 Artifact、头尾结构化摘要，支持长时间会话不丢主线。
- **多模型供应商**：兼容 OpenAI、Anthropic 以及 DeepSeek、OpenRouter、Moonshot 等兼容端点，支持流式输出、工具调用与离线回放。
- **联网能力**：内置 `web_search` 与 `web_fetch`，带 SSRF 防护、缓存与 HTML→Markdown 转换。
- **工具隔离与扩展**：工具可运行在独立子进程中，并可通过 MCP 挂载外部工具。
- **会话管理**：JSONL 追加存储、断点续聊、会话分叉与修复。
- **三种使用形态**：终端交互 TUI、纯文本 CLI、无头 `--json` NDJSON 事件流，方便脚本与自动化接入。

## 快速开始

从源码运行需要 Rust `1.98.1`。使用 Windows GNU 工具链时，请先按[首次准备步骤](docs/release.md)安装 LLVM 工具并预取依赖。下方示例中的 `cargo` 命令请改用 `.\cargo.cmd`。

```powershell
# 1. 设置 API Key（支持 deepseek / openai / anthropic / openrouter / moonshot）
$env:DEEPSEEK_API_KEY = "sk-..."

# 2. 启动交互式终端（默认 full-bypass，无 OS 沙箱，跳过常规审批）
.\elfin
# 或直接通过 cargo 运行：
cargo run --locked -p elfin-cli

# 3. 纯对话模式（不挂载工具、关闭沙箱）
cargo run --locked -p elfin-cli -- --no-tools

# 4. 指定工作区 + accept-edits 模式 + 工具子进程隔离
cargo build --locked -p elfin-tools --bin elfin-tools-worker
cargo run --locked -p elfin-cli -- --workspace . --permission-mode accept-edits --isolate-tools

# 5. 无头脚本模式（NDJSON 事件流）
cargo run --locked -p elfin-cli -- --json -p "总结当前仓库结构"
```

## 使用说明

在项目目录启动 `elfin`，直接描述任务，例如“根据 @README.md 说明如何运行测试”。首次连接可输入 `/settings setup`。向导中按 Enter 保留当前值，按 Ctrl+C 取消。输入密钥会保存到 `settings.json`，也可以输入 `${DEEPSEEK_API_KEY}` 让配置只保存环境变量引用。

| 想做什么 | 操作 |
| --- | --- |
| 找命令或文件 | 输入 `/` 或 `@`，用 ↑↓ 选择、Tab 补全、Esc 收起 |
| 换行或提交 | Ctrl+N 换行，Enter 提交 |
| 中断执行或补充要求 | Esc 停止，Ctrl+S 输入补充要求 |
| 查看工具参数和推理详情 | Ctrl+O 或 `/expand` |
| 查看会话 ID、完整目录和上轮耗时 | `/stats` |
| 查看上次任务的文件修改 | `/diff` 列出操作，`/diff 2` 展开第 2 项 |
| 准备撤销 | `/undo` 生成请求草稿，确认后按 Enter，按 Ctrl+C 清空 |
| 搜索、预览并恢复会话 | `/resume` 后输入首条消息的关键词或 ID，Tab 预览，Enter 恢复 |
| 开始新会话 | `/new` |
| 找到其他命令 | `/help` 快速入门，`/help all` 查看完整列表 |

长任务会持续显示总耗时、活动阶段和可用快捷键。连续读取和搜索合并展示，按 Ctrl+O 可看各步骤。`/diff` 记录当前交互界面中最近一次任务的文件工具预览，不含 Shell 或外部修改。`/undo` 需要模型再次核对，可能产生费用，发送后仍执行原有权限规则。详见[任务和变更查看](docs/cli-reference.md#任务和变更查看)。

交互界面的常用提示跟随终端语言。在 PowerShell 中可运行 `$env:ELFIN_LANG = "zh"` 或 `$env:ELFIN_LANG = "en"` 后重新启动。此设置不改变模型、审批策略或 `--json` 事件。

脚本、管道和 JSON 默认使用 `--access standard`。交互启动优先沿用已保存的有效项目档位。只读检查可用 `--access read-only`。需要访问宿主工具链并保留审批时可用 `--access full`，选择 `full-bypass` 还会跳过常规审批。

在交互终端输入 `/permissions` 选择档位，输入 `/permissions save` 保存当前项目选择。`Shift+Tab` 用于切换审批模式。模型与供应商设置可通过 `/settings` 保存到 `~/.elfin/settings.json`。

常用参数：`--provider`、`--model`、`--session-dir`、`--read-only`、`--no-shell`、`--no-sandbox`、`--sandbox-allow-preset <rust|node|python|github>`。完整列表见 `elfin --help` 与 [docs/cli-reference.md](docs/cli-reference.md)。

## 文档

| 主题 | 文档 |
|---|---|
| OS 沙箱、受控出站与凭据代理 | [docs/sandbox-guide.md](docs/sandbox-guide.md) |
| 人工审批、自动审核、无人值守与安全边界 | [审批策略和 Codex 对照](docs/approval-alignment.md) |
| CLI 权限模式、会话边界与参数参考 | [docs/cli-reference.md](docs/cli-reference.md) |
| 分层架构、Crate 说明与 ADR 索引 | [docs/architecture.md](docs/architecture.md) |
| 构建、门禁与发布 | [docs/release.md](docs/release.md) |
| 变更记录与升级提示 | [CHANGELOG.md](CHANGELOG.md) |
| 贡献规范与本地回归探针 | [CONTRIBUTING.md](CONTRIBUTING.md) |
| 安全边界与漏洞披露 | [SECURITY.md](SECURITY.md) |

## 许可证

Elfin 与 [Corin](https://github.com/yun1091724578/corin/blob/main/LICENSE) 采用相同的 **MIT + NO CLAUDE License（MITNC-1.0）**。完整条款见 [LICENSE](LICENSE)，SPDX 标识为 `LicenseRef-MITNC-1.0`。

该许可允许大多数用户使用、修改和分发代码。第 2 条排除了 Anthropic、其关联方及代表它们行事的人员和系统。再分发时须保留版权与许可声明，并遵守第 2 条。由于存在主体限制，本项目属于源码可得（source-available），不符合 [OSI 的开源定义](https://opensource.org/osd)。
