# ADR 0007：独立 Tier-1 Web 搜索与抓取插件（`web@1`）

- **状态**：已采纳（2026-12-15）
- **关联文档**：Corin ADR 0015《心智模型与对外契约收敛》、[Elfin ADR 0004](0004-context-plugin-extraction.md)、[Elfin ADR 0005](0005-permission-plugin.md)、[Elfin ADR 0006](0006-sandbox-architecture.md)

## 背景与目标

Elfin 需要在不破坏 `elfin-tools` 零 HTTP 依赖、不破坏 T3 `elfin-tools-worker` 断网 OS 沙箱、且不引入任何新外部 crate 膨胀 `Cargo.lock` 的前提下，为 Agent 提供安全可控的 `web_search` 与 `web_fetch` 能力。

## 核心架构决策

1. **独立 Tier-1 Crate 与强类型 Corin 契约 `web@1`**：
   - 在 Tier-0 `elfin-ir` 定义纯数据 DTO 与 `ToolResultDetails::WebSearch` / `WebFetch`，在 Tier-0 `elfin-contracts` 以 `#[corin::service(name = "web", version = 1, envelope = "object")]` 声明 `WebContract`（`capabilities`、`search`、`fetch`、`release_session`），所有方法统一返回结构化 `ErrorPayload`，保持 T1/T3 对等演进接缝。
   - 一期交付 Tier-1 进程内插件 `elfin-web`（`WebPlugin`），由 Corin Fiber 托管资源并在 `ctx.effect` 按 LIFO 清理缓存与预算状态。纯数值旋钮（`search.num_results`/`timeout_seconds`、`fetch.max_tokens`/`timeout_seconds`）支持 `volatile_paths` 零重启热更新；涉及安全策略、出站代理、凭据或模式的变更触发 Corin `Fiber::update` 完整重载并清空缓存。
2. **经由 `CompositeToolsPlugin` + `WebContractClient` 桥接至 `tools@1`**：
   - `elfin-tools` 通过 `optional_inject("web@1")` 与 `WebToolsDelegate` 经强类型 `WebContractClient::new(&ctx)` 暴露 `web_search` 与 `web_fetch`（零 `local_direct` 旁路、零 `elfin-web` 编译依赖）。
   - L1 `MethodAllowList` 仅授权 `elfin-composite-tools -> web@1`（全部 4 方法）与 `elfin-cli -> web@1::capabilities`；`elfin-web` 为零出站 RPC 叶子节点。
   - `web@1` 领域失败返回 `web.*` 结构化 `ErrorPayload`（在 `TraceSink` 中完整留痕），由 `WebToolsDelegate` 转为模型可恢复的 `ToolExecutionOutput::err_text`，协作取消与传输故障原样向上传播。
3. **收紧 `permission@1` 对 `open_world` 工具的治理**：
   - `web_search` / `web_fetch` 标记 `read_only = true, parallel_safe = true, annotations = { open_world: true, idempotent: true, source: "web" }`。
   - 收紧 `permission@1` Step 3 为 `input.read_only && !input.annotations.open_world`：`AcceptEdits` 走人工审批并生成域名级（`web_fetch`）或工具级（`web_search`）最小权限会话规则建议；`Auto` 经 L1 风险分类器防密钥外泄审查（fail-closed 升级确认）；`--read-only` 下仍可在权限约束下联网调研。
4. **搜索与抓取能力范围及零新增依赖实现**：
   - `web_search` 支持匿名免 Key（`exa_mcp`、`keenable`）、官方 API Key（`tavily`、`brave`、`exa`）及无 preset 的通用声明式 `custom_http`（强制 `custom_endpoints` 显式授权绑定 URL 与允许读取的环境变量名）与 `fallback_chain`；不实现易碎 HTML 搜索引擎抓取（Bing/DDG）及 `searxng`/`serpapi` preset；`auto` 零配置时默认按 `["exa", "keenable"]` 顺序降级（Exa 匿名限流或不可用时自动切换至 `keenable`）。
   - `web_fetch` 采用按 `session_id` 隔离的 64 条 / 16 MiB / 15 分钟 LRU + 取消安全 single-flight 缓存、手动最多 2 跳同站重定向与跨站显式回报、零新增依赖的纯 Rust 线性时间 HTML→Markdown 转换与有界 RFC 1951/1952 gzip 解压。
   - 出站层（Tier-1 `elfin-web`）默认 `no_proxy` 且严格封锁全部非公网 IP，支持显式 `proxy_url` + `proxy_dns`（`local`|`remote`）、`allow_fake_ip_dns` 与企业 `ca_cert_path`，直连与本地 DNS 代理均经 `elfin_ir::net::is_public_ip` 全量校验并固定数值目标 IP，同时保留原始 `Host` 与 TLS SNI；桌面端 Tier-4 `elfin-cli` 在用户未显式配置 `proxy_url` 且未设置 `egress.system_proxy: false` 时，启动期自动检测环境/Windows 系统代理（`proxy_dns: remote`）或启用 `allow_fake_ip_dns` 兼容纯 TUN fake-IP 代理（字面量 `198.18.0.0/15` URL 与全部回环/内网/IMDS 网段仍无条件拦截），做到用户零配置开箱即用。
5. **宿主默认与 CLI 降级边界**：
   - `HostStackConfig.web_config` 默认 `None`，保证 `elfin-eval` 与嵌入式宿主工具目录零回归。
   - `elfin-cli` 启用工具时默认开启 `web@1`（支持 `--no-web`/`--no-tools`、`~/.elfin/settings.json` 与 `/web` 实时查看/切换），并在启动预检捕获配置或凭据缺失错误，输出警告后降级跳过 `web@1` 挂载，保持 `WebPlugin` 与 `mount_host_stack` 本身严格 fail-closed。
