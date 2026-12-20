"""Exercise the release boundary with a temporary checkout and stand-in executables."""

import hashlib
import json
from pathlib import Path
import posixpath
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import package_release as release


class ReleasePackageTests(unittest.TestCase):
    def test_hidden_untracked_source_still_blocks_packaging(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "--local", "status.showUntrackedFiles", "no"],
                           cwd=root, check=True)
            (root / "untracked.rs").write_text("fn main() {}")
            with patch.object(release, "ROOT", root):
                with self.assertRaisesRegex(SystemExit, "clean checkout"):
                    release.source_revision()

    def test_only_verified_zip_from_unchanged_revision_reaches_output(self):
        revision = "ab" * 20
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "packages"
            programs = {name: root / name for name in release.PROGRAMS}
            for name, path in programs.items():
                path.write_bytes(name.encode())
            fixture = root / "fixture.exe"
            argv = ["package_release.py", str(output), "--mcp-fixture", str(fixture)]

            def probe(installed, mcp):
                self.assertEqual(mcp, fixture)
                self.assertEqual(list(output.glob("*.zip")), [])
                self.assertTrue((installed / "elfin-tools-worker.exe").is_file())

            with (
                patch.object(sys, "argv", argv),
                patch("builtins.print") as published,
                patch.object(release, "build", side_effect=lambda _: programs.copy()),
                patch.object(release.subprocess, "check_output", return_value="elfin 0.1.0"),
                patch.object(release, "smoke", side_effect=probe) as smoke,
                patch.object(release, "source_revision",
                             side_effect=[revision, "cd" * 20, revision, revision]),
            ):
                with self.assertRaisesRegex(SystemExit, "Checkout changed"):
                    release.main()
                self.assertEqual(list(output.glob("*.zip")), [])
                release.main()
                self.assertEqual(smoke.call_count, 2)
                published.assert_called_once()
            package, = output.glob("elfin-*-windows-*.zip")
            self.assertEqual(package.name, f"elfin-0.1.0-windows-{revision[:12]}.zip")
            with ZipFile(package) as archive:
                manifest = json.loads(archive.read("manifest.json"))
                self.assertEqual(manifest["commit"], revision)
                self.assertEqual(set(archive.namelist()), {*manifest["sha256"], "manifest.json"})
                self.assertTrue({*release.PROGRAMS, "README.md", "CHANGELOG.md",
                                 "docs/cli-reference.md", "docs/approval-alignment.md", "docs/release.md"} <= set(archive.namelist()))
                self.assertEqual({n for n in archive.namelist() if n.startswith("LICENSE")}, {"LICENSE"})
                self.assertEqual(archive.read("LICENSE"), (release.ROOT / "LICENSE").read_bytes())
                for name, digest in manifest["sha256"].items():
                    data = archive.read(name)
                    self.assertEqual(digest, hashlib.sha256(data).hexdigest(), name)
                    if not name.endswith(".md"):
                        continue
                    for link in re.findall(r'(?:\]\(|<img\s+src=")([^)"#\s]+)', data.decode("utf-8")):
                        if ":" not in link:
                            target = posixpath.normpath(posixpath.join(posixpath.dirname(name), link))
                            self.assertIn(target, manifest["sha256"], f"{name} links to {link}")
