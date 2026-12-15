"""Offline fixtures for the same classifier embedded in elfin-eval."""
import runpy
import tempfile
import unittest
from pathlib import Path

classify = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "crates/eval/src/swe_bench/junit.py")
)["classify"]


class NativeVerifier(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.manifest = dict(
            base_commit="abc",
            f2p_node_ids=["suite.behavior"],
            p2p_node_ids=["suite.compat", "suite.unsampled"],
        )
        self.report("new", '<testcase classname="suite" name="behavior"/>')
        self.report("base", '<testcase classname="suite" name="compat"/>')

    def report(self, group, cases, exit_code=0):
        (self.root / f"{group}.xml").write_text(
            f"<testsuite>{cases}</testsuite>", encoding="utf8"
        )
        (self.root / f"{group}.exit").write_text(str(exit_code), encoding="ascii")

    def grade(self):
        return classify(self.manifest, self.root, "abc")

    def test_regression_in_feature_file_and_duplicate_worst_wins(self):
        self.report(
            "new",
            '<testcase classname="suite" name="behavior"/>'
            '<testcase classname="suite" name="compat"><failure message="bad"/></testcase>',
            1,
        )
        new, base = self.grade()
        self.assertEqual((1, 1), (new["passed"], new["total"]))
        self.assertEqual((0, 1, 2), (base["passed"], base["total"], base["expected"]))
        self.assertEqual(["suite.compat: bad"], base["failures"])

    def test_same_size_different_samples_are_not_equivalent(self):
        first = self.grade()[1]
        self.report("base", '<testcase classname="suite" name="unsampled"/>')
        replacement = self.grade()[1]
        self.assertEqual(first["total"], replacement["total"])
        self.assertNotEqual(first["selection"], replacement["selection"])
        self.report("base", '<testcase classname="suite" name="compat"><skipped/></testcase>')
        self.assertEqual(self.grade()[1]["selection"], first["selection"])

    def test_skip_does_not_pass(self):
        self.report("new", '<testcase classname="suite" name="behavior"><skipped/></testcase>')
        self.assertEqual(1, self.grade()[0]["failed"])

    def test_incomplete_and_mismatched_samples_are_unknown(self):
        for group in ("new", "base"):
            self.report(group, "")
            with self.assertRaisesRegex(ValueError, "incomplete sample"):
                self.grade()
            self.report(group, '<testcase classname="suite" name="behavior"/>')
        with self.assertRaisesRegex(ValueError, "revision"):
            classify(self.manifest, self.root, "other")

    def test_failed_exit_and_green_xml_cannot_pass(self):
        self.report("new", '<testcase classname="suite" name="behavior"/>', 1)
        with self.assertRaisesRegex(ValueError, "disagree"):
            self.grade()


if __name__ == "__main__":
    unittest.main()
