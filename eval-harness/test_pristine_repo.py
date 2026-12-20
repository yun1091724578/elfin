from pathlib import Path
import tempfile
import unittest

from pristine_repo import git, patch, prepare


class PristineTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.src, self.dst = root / "fixture", root / "new repo"
        self.src.mkdir()
        git(self.src, "init", "-q")
        for value in ("previous", "pinned", "later"):
            (self.src / "file").write_text(value)
            git(self.src, "add", "file")
            git(self.src, "-c", "user.name=test", "-c", "user.email=test@example.invalid",
                "commit", "-qm", value)
            if value == "pinned":
                self.base = git(self.src, "rev-parse", "HEAD").decode().strip()
                git(self.src, "tag", "stale")

    def test_no_leftovers_and_no_shared_storage(self):
        (self.src / "file").write_text("old answer")
        git(self.src, "add", "file")
        dangling = git(self.src, "rev-parse", ":file").strip()
        git(self.src, "reset", "-q")
        (self.src / "untracked").write_text("artifact")
        before = git(self.src, "status", "--porcelain")
        prepare(self.src, self.base, self.dst)
        self.assertEqual((self.dst / "file").read_text(), "pinned")
        self.assertFalse(git(self.dst, "tag"))
        self.assertNotIn(dangling, git(self.dst, "cat-file", "--batch-all-objects",
                                       "--batch-check=%(objectname)"))
        (self.dst / "added").write_text("new answer")
        self.assertIn(b"new answer", patch(self.dst, self.base))
        self.assertEqual(before, git(self.src, "status", "--porcelain"))
        self.assertEqual((self.src / "file").read_text(), "old answer")

    def test_reject_alias_reuse_and_nested_destination(self):
        with self.assertRaises(ValueError):
            prepare(self.src, "HEAD", self.dst)
        with self.assertRaises(ValueError):
            prepare(self.src, self.base, self.src / "nested")
        self.dst.mkdir()
        with self.assertRaises(FileExistsError):
            prepare(self.src, self.base, self.dst)
