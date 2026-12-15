# DeepSWE 20-Task Verifiable Benchmark Snapshots

原始 `eval-out/` 目录包含大体积轨迹与本机路径，因此保持在 `.gitignore` 中。本目录保存经 [`eval-harness/export_benchmark_snapshot.py`](../../eval-harness/export_benchmark_snapshot.py) 脱敏导出的确定性聚合快照（按 `task_id` 排序，移除宿主机绝对路径），确保 `README.md` 中引用的所有数字均可直接从 Git 历史核对与 diff。

## 公开快照总览（`deepseek-v4.1-flash`，零 Docker 隔离验证）

| 运行配置 | 快照文件 | Resolved | Mean F2P | Mean P2P | 中位轮次 | 自然结束 | 超时（已解仍超时） | 总耗时 | Cache Read |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Elfin（40 轮上限，2026-12-11） | [2026-12-11-deepswe20-elfin-40t.json](2026-12-11-deepswe20-elfin-40t.json) | **11/20 (55.0%)** | 87.9% | 95.0% | 40.0 | 0/20 | 0 (0) | 43.6m | 38.4M |
| Pi（40 轮上限，2026-12-11） | [2026-12-11-deepswe20-pi-40t.json](2026-12-11-deepswe20-pi-40t.json) | **5/20 (25.0%)** | 61.1% | 85.0% | 40.0 | 3/20 | 2 (1) | 66.3m | 35.0M |
| Elfin（不限轮次，900s/题，2026-12-12 基线） | [2026-12-12-deepswe20-elfin-unbounded.json](2026-12-12-deepswe20-elfin-unbounded.json) | **11/20 (55.0%)** | 85.1% | 95.0% | 104.5 | 13/20 | 7 (4) | 91.4m | 220.0M |
| Elfin（不限轮次，900s/题，2026-12-15 压缩/收敛加固 v2） | [2026-12-15-deepswe20-elfin-hardening-v2.json](2026-12-15-deepswe20-elfin-hardening-v2.json) | **12/20 (60.0%)** | **98.6%** | **98.1%** | 113.5 | **18/20** | **2 (2)** | **68.2m** | 189.9M |

## 2026-12-12 基线 → 2026-12-15 加固 v2 归因与诚实说明

1. **压缩队列显著改善**：触发压缩的 12 题解决率由 **5/12 (41.7%)** 升至 **8/12 (66.7%)**；900s 超时题数由 **7 题** 降至 **2 题**；自然结束率由 13/20 升至 18/20；Mean F2P 由 85.1% 升至 98.6%；总耗时由 91.4m 降至 68.2m。
2. **剩余 2 题“已解仍超时”根因**：
   - `textual-richlog-follow-state`（F2P 20/20、P2P 6/6）：在第 158 轮已完成正确提交，但此前用 `proc_start` 启动了全仓 `pytest`，随后反复 `proc_poll` 等待全仓测试直至触达 900s 墙钟上限。
   - `sqlfmt-create-table-ddl-formatting`（F2P 32/32、P2P 50/50）：核心实现完成后在编写额外测试时触发 16 MiB Shell 磁盘输出保护上限并继续排查直至 900s 上限。
3. **未压缩队列波动（6/8 → 4/8）与小样本警示**：
   - 20 题队列单题即占 5%，随机方差偏高，**不适合作为宣传口径**；
   - `vulture-persistent-analysis-cache`（F2P 24/24、P2P 13/14，旧版仅 7/7）与 `bandit-structured-nosec-directives`（F2P 69/69、P2P 17/18，旧版仅 9/9）在 v2 中受更严格 P2P 验收节点清单约束而暴露 1 项回归；
   - `mnamer-daemon-watch-lifecycle`（50/51）与 `textual-kitty-key-phases`（20/23）均正常结束并仅差 1–3 个边界用例，后续优化重点仍是**独立反例验收、精准测试范围收敛与扩大评测样本规模**。
4. **同口径可比性**：自 `provenance.rs` 合入后，新生成的报告自动记录 `inputs`（`verifier_id`、`strategy_id`、`environment_id`、`binary_sha256` 与逐题输入指纹），对比两份报告前请确认 `inputs` 一致，且内置评测使用 `approval_mode: allow_all`，不能据此推断交互式人工审批成本。

## 导出新快照

```sh
python -B -X utf8 eval-harness/export_benchmark_snapshot.py \
  eval-out/<run-dir>/elfin.json \
  docs/benchmarks/<YYYY-MM-DD>-<label>.json \
  --label "<description>" \
  --source-run "<run-dir>/elfin.json"
```
