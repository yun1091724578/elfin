# DeepSWE 20-Task Verifiable Benchmark Snapshots

原始 `eval-out/` 目录包含大体积轨迹与本机路径，因此保持在 `.gitignore` 中。本目录保存经 [`eval-harness/export_benchmark_snapshot.py`](../../eval-harness/export_benchmark_snapshot.py) 脱敏导出的确定性聚合快照（按 `task_id` 排序，移除宿主机绝对路径），确保 `README.md` 中引用的所有数字均可直接从 Git 历史核对与 diff。

> [!IMPORTANT]
> **当前评测状态：端到端能力提升 `UNVERIFIED`**。以下历史 20 题数据均在 `full_manifest=false`（P2P 抽样 `716/44,649 = 1.60%`）、`require_new_branch=false`、`approval_mode=allow_all`、`prod_stack=None` 下采集，且 2026-12-12 与 2026-12-15 两份原报存在 **15/20 题验收尺子变化**，不可直接对比原报分数；唯一同口径比较见下方“统一判题器重放”表。

## 1. 统一判题器重放（唯一可比口径，判题器提交 `331a7474d2ca`）

| 补丁来源 | 可核验重放快照 | Patch Resolved | Mean F2P | Mean P2P | F2P 采样 / 全量 | P2P 采样 / 全量 | 对比结论 |
|---|---|---:|---:|---:|---:|---:|---|
| 2026-12-12 基线补丁重放 | [2026-12-15-deepswe20-replay-old.json](2026-12-15-deepswe20-replay-old.json) | 12/20 (60.0%) | 98.76% | 98.19% | 1,273 / 1,273 (100%) | 720 / 44,649 (1.61%) | 基线对照组 |
| 2026-12-15 加固 v2 补丁重放 | [2026-12-15-deepswe20-replay-v2.json](2026-12-15-deepswe20-replay-v2.json) | 14/20 (70.0%) | 98.74% | 98.12% | 1,273 / 1,273 (100%) | 716 / 44,649 (1.60%) | 胜/负 `4/2`，双侧符号检验 `p=0.6875`（**持平，未证实端到端提升**） |

## 2. 原始运行快照（`deepseek-v4.1-flash`，零 Docker 隔离，跨版原报不可直接比分数）

| 运行配置 | 快照文件 | Patch Resolved | 自然结束+通过 | 近似完整交付 | Mean F2P（原报） | P2P 覆盖 | 中位轮次 | 自然结束 | 超时（已解仍超时） | 总耗时 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Elfin（40 轮上限，12-11） | [2026-12-11-deepswe20-elfin-40t.json](2026-12-11-deepswe20-elfin-40t.json) | 11/20 (55.0%) | 0/20 | — | 87.9% | 未记录 | 40.0 | 0/20 | 0 (0) | 43.6m |
| Pi（40 轮上限，12-11） | [2026-12-11-deepswe20-pi-40t.json](2026-12-11-deepswe20-pi-40t.json) | 5/20 (25.0%) | 0/20 | — | 61.1% | 未记录 | 40.0 | 3/20 | 2 (1) | 66.3m |
| Elfin（不限轮次 900s，12-12 原报） | [2026-12-12-deepswe20-elfin-unbounded.json](2026-12-12-deepswe20-elfin-unbounded.json) | 11/20 (55.0%) | 7/20 | — | 85.1% | 未记录 | 104.5 | 13/20 | 7 (4) | 91.4m |
| Elfin（不限轮次 900s，12-15 v2 原报） | [2026-12-15-deepswe20-elfin-hardening-v2.json](2026-12-15-deepswe20-elfin-hardening-v2.json) | 12/20 (60.0%) | 10/20 | **9/20** | 98.6% | **1.60%** (716/44,649) | 113.5 | 18/20 | 2 (2) | 68.2m |

## 3. 核验口径与根因说明

1. **为什么 12-12 原报（85.1%）与 12-15 v2 原报（98.6%）不能直接比较**：独立核对显示两版报告之间有 **15/20 题测试节点分母变化**（12 题 F2P 变化、14 题 P2P 变化）；用同一判题器重放两批补丁后，Mean F2P 为 **98.76% → 98.74%**（持平），Resolved 为 12/20 → 14/20（新增 4、退步 2，`p = 0.6875`），在完成全量 P2P、重复运行与全新留出集配对实验前，**端到端能力提升保持 `UNVERIFIED`**。
2. **P2P 抽样覆盖率极低**：20 题原始 `tests/config.json` 共计 **44,649** 条 P2P 节点，v2 原报在默认 `full_manifest=false` 下仅抽样执行 **716 条（1.60%）**（其中 `mashumaro` 仅 `24 / 30,014`）；抽样通过不能替代全量回归验收。
3. **端到端交付漏斗（v2）**：20/20 原题 `instruction.md` 均要求在新建分支上提交全部改动，v2 实际各层交付口径为：自然结束 **18/20** → 补丁验收通过 **12/20** → 自然结束且通过 **10/20** → 满足 Git 近似条件（非 `main` 分支 + `HEAD` 变化 + 工作区干净）**18/20** → **自然结束 + 通过 + Git 近似条件合计仅 9/20**（排除 Mobly 脏树与 SQLFmt 停留在 `main` 且脏树）。
4. **自测精度与误报完成（v2 第一瓶颈）**：按 `eval-harness/trace_timing.py` 统计，**17/20** 题在末次编辑后获得绿色测试信号，但其中仅 **10/17（58.8%）** 通过 v2 原报验收（统一重放 **12/17 = 70.6%**）；且 **8/8（100%）** 失败任务的最终回复均包含 `committed/complete/done/verified` 类完成宣称（如 `textual-kitty-key-phases` 实际 20/23、`vulture` 修改原测试期望掩盖契约回归）。
5. **运行时长与剩余 2 题超时归因**：v2 自然结束由 13/20 升至 18/20、900s 超时由 7 题降至 2 题、总耗时由 91.4m 降至 68.2m，但仍存在两类确定性收尾缺陷：
   - `textual-richlog-follow-state`（F2P 20/20、P2P 6/6）：约 786s 已完成干净提交，但对后台全仓测试调用 `proc_poll` 时因进度点输出立即提前返回，3 次后触碰 doom-loop 拦截，转而执行 `sleep` 等待并轮询直至 900s 墙钟截断且无最终答复；
   - `sqlfmt-create-table-ddl-formatting`（F2P 32/32、P2P 50/50）：后期继续排查输出上限直至 900s 上限，未能在剩余墙钟前收尾提交与回复。
6. **评测前提披露**：历史批次均运行于 `approval_mode=allow_all`、`require_new_branch=false`、`prod_stack=None`；新评测须通过 `provenance::comparable()` 硬门禁检查 `inputs` 一致性，并区分基准模式与 `--prod-stack` 生产栈结果。

## 导出新快照

```sh
python -B -X utf8 eval-harness/export_benchmark_snapshot.py \
  eval-out/<run-dir>/elfin.json \
  docs/benchmarks/<YYYY-MM-DD>-<label>.json \
  --label "<description>" \
  --source-run "<run-dir>/elfin.json"
```
