# Elfin 权限审批与 Codex 的对照

本文适用于 Corin 1.5 上的 Elfin CLI，基线为 `bd855c1`。需要由人决定灰区动作时，建议在标准工作区沙箱中运行以下命令。

```sh
elfin --workspace . --access standard --ask-for-approval on-request --approvals-reviewer user
```

普通工具审批中，`y` 只同意当前调用，`p` 接受屏幕上明确展示的会话范围，`n` 拒绝本次并让模型继续，`c` 或 Ctrl+C 取消当前运行。需要改变访问档位时使用独立的 `/permissions`。JSON 输出、非交互标准输入、EOF、未识别按键和未提供的选项都不能代表同意。

## 差距和实现取舍

| 维度 | Codex 公开行为 | 原 Elfin | 本次实现和边界 |
| --- | --- | --- | --- |
| 触发条件 | [审批和沙箱可分开配置](https://developers.openai.com/codex/agent-approvals-security) | 权限模式兼管快路径、分类和询问 | 保留访问档位和 OS 沙箱，单独配置按需、禁止询问和分类拒绝。显式设置与 bypass 互斥 |
| 审核人 | [用户或自动审核](https://developers.openai.com/codex/auto-review) | Auto 的低风险判定可直接放行 | 人工模式的低风险结论仍需确认。自动模式分别核对操作风险与用户授权，任何一项未通过即拒绝 |
| 规则 | [冲突时选更严格的规则](https://developers.openai.com/codex/rules) | 只读等快路径可先于 Ask | 硬拒绝、显式拒绝、显式询问依次优先，然后才考虑模式和允许规则。显式 Ask 禁止自动同意和会话复用 |
| 交互 | [命令和文件审批可区分同意、会话同意、拒绝与取消](https://developers.openai.com/codex/app-server) | 提示内可以切换模式，拒绝和停止运行容易混淆 | 按运行、轮次、工具调用展示上下文，串行读取确认，取消沿引擎运行令牌传播。模式切换从宿主审批提示中移除 |
| 网络 | [目的地址可按协议、主机、端口区分](https://developers.openai.com/codex/app-server) | Web 会话建议仅按域名 | `web_fetch` 新建议使用规范化 HTTP(S) 源，绑定来源、协议、主机和有效端口。跨源重定向不自动跟随，含 www 变化。静态域名规则保持原语义 |
| 沙箱重试 | [自动审核的适用范围由实现与策略决定](https://developers.openai.com/codex/auto-review) | 宿主决定临时放宽和重试 | Elfin 只允许人工确认沙箱升级。显式自动审核和 never 均拒绝此类重试。首次授权不能代替重试授权 |
| 可追溯性 | [审批请求可与本轮动作关联](https://developers.openai.com/codex/app-server) | 审计摘要难以区分一次工具调用的两次审批 | 增加运行、轮次、工具调用标识和 initial / sandbox_retry，显式配置另记策略与审核人。保留规则编号，决策令牌与用户请求不写入审批审计 |

**适用范围**覆盖本地 CLI 与已有 Corin 服务契约。Elfin 使用自己的规则和模型服务。当前没有 Codex App Server 的交互协议、托管组织策略、独立托管审核模型、Starlark 规则解释器或任意 `request_permissions` 权限子集协商。Web 会话规则也不控制任意进程的网络出口。需要这些能力的宿主应保持拒绝，分别接入可信的宿主授权、网络代理或协议适配器后再开放。

## 运行配置

```sh
# 无人值守，保留确定性规则和沙箱，拒绝所有需要审批的请求
elfin --workspace . --ask-for-approval never --json -p "检查项目结构"

# 自动审核，禁止沙箱升级和 MCP 审批
elfin --workspace . --permission-mode auto --approvals-reviewer auto_review --deny-approval sandbox,mcp

# 指定人工确认，禁止开放世界审批
elfin --workspace . --ask-for-approval on-request --deny-approval network
```

- 不指定新参数时保留原有模式选择。默认 Auto 依然可以采用风险分类结果和缓存。通用收紧措施仍生效，包括 Ask 优先、过期决定丢弃、会话范围校验和跨源重定向限制。
- 任意一个新参数启用显式路由，缺省值为 `on-request`、`user`、空拒绝列表。显式路由不使用分类放行缓存。生效配置在加载项目设置之后复核，拒绝与 bypass 冲突的启动和运行时切换。不能把 `auto_review` 与 `never` 或非 Auto 模式组合。
- `never` 允许原本已有确定性权限的动作，例如符合既有规则的工作区读写。只读要求请使用 `--access read-only`。需要禁止 Shell 时使用 `--no-shell`。审批参数不会配置网络隔离、开启工具或解除 OS 沙箱。
- `--deny-approval` 只过滤已经进入审核的请求。可选值为 `sandbox`（重试）、`rule`（显式 Ask）、`mcp`（MCP 来源）、`network`（网络阻断、Web 和 open_world，包括内置 Shell）和 `tool`（所有首次审核）。可重复传入，按并集合并。已有硬拒绝、确定性许可和预设规则各自保留效力。

## Corin 边界与执行顺序

1. 宿主装配原有插件、服务方法白名单和拦截器。引擎从冻结工具目录取得来源与风险标记，按调用向 `permission@1` 请求决定。新功能没有引入跨插件共享授权表、全局单例或第二套令牌。
2. `permission@1` 在短锁外完成文件系统核验。硬拒绝和显式规则先执行。存在冲突的只读和破坏性标记、破坏性 MCP 调用不能靠只读提示放行。原有防循环策略保留。允许规则、低风险直接参数探针、工作区编辑和受限搜索仍由现有策略内核处理。
3. 灰区根据审批策略路由。在 Auto 下，人工路由保留风险分类器的否决权。无人确认时拒绝。自动路由先要求风险分类器返回完整的 `{"verdict":"safe"}`，再向本轮模型单独请求授权核对，只接受 `{"authorized":true}`。两次 `provider@1::complete` 均禁用工具，沿用父调用取消链并共享默认 15 秒审核预算。超时、异常、拒答、截断、歧义或需要人确认均不放行。
4. 仅显式自动路由启用引擎的 `provide_review_intent`。核对输入只取本次顶层请求中的单段文本，不使用工具输出、项目指令、会话摘要或模型自述充当授权。空输入、恢复运行、子运行、多段或多模态输入、超过 4096 字节、命中内置脱敏器以及已接收中途指令后的旧意图均不可用于自动授权。用户文本交给本轮模型，单独设置的风险分类模型只看到动作。该判定仍属于模型推断，敏感工作优先选择人工审核。
5. `approval@1` 负责交互，终端只处理显示副本，递归遮蔽常见敏感字段并过滤控制字符。请勿把凭据写进命令。回包只能选择当次提供的能力。策略变化、清空会话、取消或超范围回包都不能产生新的权限令牌。会话规则绑定工具和已知来源，命令仅建议少量明确前缀，路径仅建议精确目标，Web 仅建议精确源。前缀授权会覆盖后续匹配参数，请按实际需要选择。
6. 宿主 `AccessController` 负责沙箱能力。被拦截后 `y` 表示一次脱离沙箱重试，`w` 仅在显示明确目录时授予该目录在本会话中的访问权。可能产生副作用的操作需再次确认整次重放。已发生的外部副作用无法通过取消撤销。隔离工具进程不支持一次脱离沙箱重试。L2 继续验证单次、绑定会话与参数的决定令牌，保留原硬拒绝和无令牌检查。

### 嵌入与迁移

`PermissionPluginConfig.approval` 接受以下可选配置。嵌入式自动审核另需在引擎启动时设置 `provide_review_intent: true`，并保证顶层请求来自真实用户。旧请求未提供意图时无法触发自动授权。

```json
{"mode":"auto","approval":{"policy":"on-request","reviewer":"user","deny":["sandbox"]}}
```

已有服务键和方法保持不变。旧 JSON 可省略可选字段。Rust 调用方使用结构体字面量时，需要补充 `PermissionCheckRequest.review_intent`、`PermissionPluginConfig.approval`、`EnginePluginConfig.provide_review_intent` 或 `CliArgs.approval_routing`，按需使用 `None`、`false` 或默认配置。原嵌入式终端构造器保留旧快捷键兼容性。宿主 CLI 使用受限提示。

需要回退审核路由时，在新进程省略这三个审批开关。可用 `/permissions rules` 查看规则、`/permissions clear` 清理当前会话规则。访问目录授权由宿主会话独立管理。回退整个版本时应重新构建基线，保留已有 OS 沙箱和项目安全设置。

## 验收与证据

六次真实开发任务运行覆盖 go-git、testem、wasmi 的对照组和候选组。共 304 次 Shell 调用，其中一次参数 JSON 无效，未进入权限判定。按工具调用 ID 关联模型参数、开始与结束事件，将 303 次首次判断与 62 次沙箱重试拆开，并按运行核对原始审计计数。每行都是独立的策略回放，拒绝首次动作后仍单独检查历史重试请求。

| 365 个历史审批输入 | 首次通过 | 首次硬拒绝 | 其他首次拒绝 | 沙箱重试通过 | 审核模型调用 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 基线及新默认模式 | 277 | 13 | 13 | 0 / 62 | 290 |
| never | 0 | 13 | 290 | 0 / 62 | 0 |
| 人工，无交互确认 | 0 | 13 | 290 | 0 / 62 | 290 |
| 自动，缺少原始可信输入 | 0 | 13 | 290 | 0 / 62 | 290 |
| 自动，补入模拟授权且核对均同意 | 277 | 13 | 13 | 0 / 62 | 567 |

上表保留历史回放版本的结果。后续自动审核在风险分类前检查可信意图。缺失、空白、超出 4096 字节或需脱敏的意图直接返回 `approval.auto_review.unavailable`，不调用模型。合格请求仍独立进行风险分类与授权核对，共用原时间预算。两次核对使用同一份动作描述，不复用许可或决定。线上请求量取决于实际工具轨迹，不能用历史表的差额推算节省量。

回放只挂载审批和受控模型服务，不执行历史命令。根据历史工具结果还原风险标签，原始分类器回复无法完整恢复。模拟授权用于验证放行上限。自动审核在这一组输入上最多多出 277 次模型调用，不承诺节省延迟或成本。数据只证明这组回放没有扩大放行范围，无法推断线上模型误批率。

另取 19 份正式评测轨迹交叉验证。684 条 Shell 审批在新旧版均为 679 条通过、5 条拒绝，逐项判定一致。离线只回放 Shell 评审，没有工具执行和其他调用引起的缓存失效，其中 18 条复用了缓存，原始审计均为直接判定。两个样本合计 1049 个审批输入，默认路由的通过 / 拒绝结果一致，模拟授权也没有增加放行。运行次数和任务题数分开统计，部分任务曾多次运行。

独立进程测试使用旧版和候选 CLI、真实宿主与沙箱、回环模型服务及临时工作区。15 个新旧版进程场景覆盖工具返回、审核调用次数、JSON 无交互拒绝、管道输入、交互中切换 bypass 和审计关联。普通宿主和隔离工具进程另各通过 5 项访问切换检查。故意延迟 16 秒才返回同意时，15 秒共享预算先到期，审核记录为 `approval.auto_review.timeout`，工具没有产生执行输出。

在仓库根目录执行以下检查。Windows 使用 `.\cargo.cmd`。进程探针仅使用本机回环服务、临时工作区和固定的无害 Shell 命令，可追加 `--baseline <旧版可执行文件>` 进行对照。

```sh
cargo run --locked -p xtask -- ci
cargo build --locked -p elfin-cli --bin elfin
python -B eval-harness/probe_approvals.py target/debug/elfin
```

源码中的回归入口包括 `crates/permission/tests/approval_routing.rs`、`crates/cli/tests/access_and_escalation_e2e.rs` 和 `eval-harness/probe_approvals.py`。
