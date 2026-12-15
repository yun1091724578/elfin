import inspect
import os
import sys
import unittest
from pathlib import Path

HARNESS = Path(__file__).resolve().parent
if str(HARNESS) not in sys.path:
    sys.path.insert(0, str(HARNESS))

import eval_cases_cli
import eval_cases_live
import eval_cases_tools
import eval_runner
import run_eval


class RunEvalModularRegistryTests(unittest.TestCase):
    def test_all_expected_groups_and_cases_registered_without_duplicates(self):
        expected_groups = [
            "cli",
            "ui",
            "provider",
            "metrics",
            "tools",
            "session",
            "resilience",
            "perf",
            "live",
        ]
        self.assertEqual(list(run_eval.CASES.keys()), expected_groups)
        seen = set()
        for group, fns in run_eval.CASES.items():
            self.assertTrue(fns, f"group {group} must be non-empty")
            for fn in fns:
                self.assertTrue(callable(fn), f"{fn!r} in {group} is not callable")
                self.assertNotIn(fn, seen, f"duplicate case function {fn.__name__}")
                seen.add(fn)
        self.assertGreaterEqual(len(seen), 40)

    def test_case_modules_have_no_unresolved_global_references(self):
        # Static AST verification ensuring extracted case modules resolve every global name.
        import ast
        import builtins

        for mod in (eval_runner, eval_cases_cli, eval_cases_tools, eval_cases_live, run_eval):
            path = Path(inspect.getsourcefile(mod))
            tree = ast.parse(path.read_text(encoding="utf-8"))
            mod_globals = set(dir(mod)) | set(dir(builtins))
            for node in tree.body:
                if isinstance(node, ast.FunctionDef):
                    locals_ = {a.arg for a in node.args.args + node.args.kwonlyargs}
                    if node.args.vararg:
                        locals_.add(node.args.vararg.arg)
                    if node.args.kwarg:
                        locals_.add(node.args.kwarg.arg)
                    for child in ast.walk(node):
                        if isinstance(child, (ast.FunctionDef, ast.ClassDef)):
                            locals_.add(child.name)
                        elif isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                            locals_.add(child.id)
                        elif isinstance(child, ast.ExceptHandler) and child.name:
                            locals_.add(child.name)
                        elif isinstance(child, ast.alias):
                            locals_.add(child.asname or child.name.split(".")[0])
                        elif isinstance(child, ast.comprehension):
                            for tgt in ast.walk(child.target):
                                if isinstance(tgt, ast.Name):
                                    locals_.add(tgt.id)
                    for child in ast.walk(node):
                        if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load):
                            if child.id not in locals_ and child.id not in mod_globals:
                                self.fail(
                                    f"unresolved global `{child.id}` in {path.name}::{node.name}"
                                )

    def test_run_eval_entrypoint_stays_thin(self):
        lines = (HARNESS / "run_eval.py").read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(len(lines), 150)


if __name__ == "__main__":
    unittest.main()
