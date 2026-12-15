import unittest

from export_benchmark_snapshot import build_snapshot, scrub_text


class BenchmarkSnapshotExportTests(unittest.TestCase):
    def test_scrub_text_removes_windows_and_posix_host_paths(self):
        raw = r"failed at E:\code\secret\repo\foo.py and /home/alice/work/bar.py"
        cleaned = scrub_text(raw)
        self.assertNotIn(r"E:\code", cleaned)
        self.assertNotIn("/home/alice", cleaned)
        self.assertEqual(cleaned.count("<host-path>"), 2)

    def test_build_snapshot_sorts_tasks_and_derives_compaction_attribution(self):
        raw = {
            "agent": "elfin",
            "model": "deepseek-v4.1-flash",
            "split": "heldout",
            "mean_f2p_pass_rate": 0.75,
            "mean_p2p_pass_rate": 1.0,
            "p2p_zero_regression": True,
            "total_input_tokens": 1000,
            "total_output_tokens": 200,
            "total_cache_read_tokens": 800,
            "llm_cache_hit_rate": 0.8,
            "total_elapsed_ms": 12000,
            "tasks": [
                {
                    "task_id": "zeta-task",
                    "split": "heldout",
                    "language": "python",
                    "resolved": False,
                    "f2p_passed": 1,
                    "f2p_total": 2,
                    "p2p_passed": 3,
                    "p2p_total": 3,
                    "p2p_regressed": False,
                    "agent_turns": 20,
                    "agent_tool_calls": 25,
                    "elapsed_ms": 9000,
                    "run_status": "budget_exceeded:wall_time",
                    "error": r"timeout in C:\Users\dev\ws",
                    "attribution": {"compaction_count": 2, "shell_timeouts": 1},
                },
                {
                    "task_id": "alpha-task",
                    "split": "heldout",
                    "language": "python",
                    "resolved": True,
                    "f2p_passed": 4,
                    "f2p_total": 4,
                    "p2p_passed": 5,
                    "p2p_total": 5,
                    "p2p_regressed": False,
                    "agent_turns": 10,
                    "agent_tool_calls": 11,
                    "elapsed_ms": 3000,
                    "run_status": "completed",
                    "attribution": {"compaction_count": 0, "shell_timeouts": 0},
                },
            ],
        }
        snap = build_snapshot(raw, label="test-run", source_id="demo/elfin.json")
        self.assertEqual([t["task_id"] for t in snap["tasks"]], ["alpha-task", "zeta-task"])
        self.assertNotIn(r"C:\Users\dev", snap["tasks"][1]["error"])
        attr = snap["summary"]["attribution_summary"]
        self.assertEqual(attr["zero_compaction_total"], 1)
        self.assertEqual(attr["zero_compaction_resolved"], 1)
        self.assertEqual(attr["compacted_total"], 1)
        self.assertEqual(attr["compacted_resolved"], 0)
        self.assertEqual(attr["wall_time_timeout_tasks"], 1)

    def test_build_snapshot_derives_coverage_and_delivery_funnel(self):
        raw = {
            "agent": "elfin",
            "model": "deepseek-v4.1-flash",
            "split": "all",
            "mean_f2p_pass_rate": 0.9,
            "mean_p2p_pass_rate": 1.0,
            "p2p_zero_regression": True,
            "prod_stack": None,
            "governance": {
                "prod_stack_enabled": False,
                "full_manifest": False,
                "self_test_precision": 0.5,
                "false_done_rate": 1.0,
                "discriminating_checks_passed": 2,
                "contract_regressions_observed": 0,
            },
            "tasks": [
                {
                    "task_id": "t-delivered",
                    "resolved": True,
                    "f2p_passed": 10,
                    "f2p_total": 10,
                    "f2p_expected": 10,
                    "p2p_passed": 5,
                    "p2p_total": 5,
                    "p2p_expected": 500,
                    "run_status": "completed",
                    "attribution": {
                        "delivery": {
                            "branch": "feat/fix-1",
                            "head_changed": True,
                            "clean": True,
                        }
                    },
                },
                {
                    "task_id": "t-main-dirty",
                    "resolved": True,
                    "f2p_passed": 8,
                    "f2p_total": 8,
                    "f2p_expected": 8,
                    "p2p_passed": 10,
                    "p2p_total": 10,
                    "p2p_expected": 500,
                    "run_status": "completed",
                    "attribution": {
                        "delivery": {
                            "branch": "main",
                            "head_changed": True,
                            "clean": False,
                        }
                    },
                },
                {
                    "task_id": "t-timeout-resolved",
                    "resolved": True,
                    "f2p_passed": 4,
                    "f2p_total": 4,
                    "f2p_expected": 4,
                    "p2p_passed": 5,
                    "p2p_total": 5,
                    "p2p_expected": 1000,
                    "run_status": "budget_exceeded:wall_time",
                    "attribution": {
                        "delivery": {
                            "branch": "feat/fix-3",
                            "head_changed": True,
                            "clean": True,
                        }
                    },
                },
            ],
        }
        snap = build_snapshot(raw, label="funnel-test", source_id="demo/funnel.json")
        summary = snap["summary"]
        self.assertEqual(summary["f2p_sampled_total"], 22)
        self.assertEqual(summary["f2p_expected_total"], 22)
        self.assertEqual(summary["f2p_coverage_rate"], 1.0)
        self.assertEqual(summary["p2p_sampled_total"], 20)
        self.assertEqual(summary["p2p_expected_total"], 2000)
        self.assertEqual(summary["p2p_coverage_rate"], 0.01)
        self.assertEqual(summary["tasks_completed_resolved"], 2)
        self.assertEqual(summary["tasks_delivered_approx"], 1)
        self.assertEqual(summary["self_test_precision"], 0.5)
        self.assertEqual(summary["false_done_rate"], 1.0)
        self.assertEqual(summary["discriminating_checks_passed"], 2)
        self.assertEqual(summary["prod_stack_enabled"], False)
        self.assertEqual(snap["tasks"][0]["delivery"]["branch"], "feat/fix-1")


if __name__ == "__main__":
    unittest.main()
