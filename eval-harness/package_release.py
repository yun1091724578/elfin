"""Build and test a Windows Elfin pair from a clean checkout before publishing locally."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
PROGRAMS = {"elfin.exe", "elfin-tools-worker.exe"}
PACKAGE_FILES = (
    "LICENSE-MIT", "LICENSE-APACHE", "README.md", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md",
    "docs/assets/elfin-logo-banner.jpg", "docs/cli-reference.md", "docs/approval-alignment.md", "docs/release.md",
    "docs/sandbox-guide.md", "docs/architecture.md",
    "docs/adr/0002-agent-loop-evolution.md", "docs/adr/0003-tools-process-isolation.md",
    "docs/adr/0004-context-plugin-extraction.md", "docs/adr/0005-permission-plugin.md",
    "docs/adr/0006-sandbox-architecture.md", "docs/adr/0007-web-plugin.md",
)


def source_revision():
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()

    # A developer's status.showUntrackedFiles setting must not hide missing source files.
    if git("status", "--porcelain", "--untracked-files=normal"):
        raise SystemExit("Release packaging requires a clean checkout")
    return git("rev-parse", "HEAD")


def build(cargo):
    result = subprocess.run(
        [cargo, "build", "--release", "--locked", "-p", "elfin-cli", "-p", "elfin-tools",
         "--bins", "--message-format=json-render-diagnostics"],
        cwd=ROOT, stdout=subprocess.PIPE, check=True,
    )
    files = {}
    for line in result.stdout.splitlines():
        artifact = json.loads(line)
        if artifact.get("reason") == "compiler-artifact" and artifact.get("executable"):
            path = Path(artifact["executable"])
            if path.name in PROGRAMS:
                files[path.name] = path
    if files.keys() != PROGRAMS:
        raise SystemExit(f"Missing Windows executables: {PROGRAMS - files.keys()}")
    return files


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def smoke(directory, fixture):
    exe = directory / "elfin.exe"
    env = os.environ.copy()
    # Reproducible discovery. The probes need only the host test interpreter,
    # Git and Windows tools, never every developer tool on the build machine.
    if os.name == "nt":
        git = shutil.which("git")
        if not git:
            raise SystemExit("Windows package validation requires Git")
        win = Path(os.environ["SystemRoot"])
        env["PATH"] = os.pathsep.join(map(str, [Path(sys.executable).parent, Path(git).parent,
                                                win / "System32", win / "System32/WindowsPowerShell/v1.0", win]))
    for script, args in [("probe_failures", []), ("probe_evidence", []),
                         ("probe_delivery", []), ("probe_runtime", []), ("probe_cli", []),
                         ("probe_cli", ["--isolate-tools"]), ("probe_review", []),
                         ("probe_batch", ["--interrupt"])]:
        subprocess.run([sys.executable, "-B", "-X", "utf8", ROOT / "eval-harness" / (script + ".py"),
                        exe, *args], cwd=directory, env=env, check=True)
    if fixture:
        subprocess.run([sys.executable, "-B", "-X", "utf8", ROOT / "eval-harness/probe_sandbox.py",
                        exe, "--mcp-fixture", fixture.resolve()], cwd=directory, env=env, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="output directory outside the checkout")
    parser.add_argument("--cargo", default="cargo")
    parser.add_argument("--mcp-fixture", type=Path)
    args = parser.parse_args()
    revision = source_revision()
    files = build(args.cargo)
    version = subprocess.check_output([files["elfin.exe"], "--version"], text=True).strip().split()[-1]
    for name in PACKAGE_FILES:
        files[name] = ROOT / name
    manifest = {"version": version, "commit": revision,
                "sha256": {name: sha(path) for name, path in files.items()}}
    output = args.output.resolve()
    if output.is_relative_to(ROOT):
        parser.error("select a directory outside the checkout")
    output.mkdir(parents=True, exist_ok=True)
    archive = output / f"elfin-{version}-windows-{revision[:12]}.zip"
    with TemporaryDirectory(dir=output) as staging, TemporaryDirectory() as install:
        candidate = Path(staging) / archive.name
        with ZipFile(candidate, "w", ZIP_DEFLATED) as z:
            for name, path in files.items():
                z.write(path, name)
            z.writestr("manifest.json", json.dumps(manifest, indent=2))
        with ZipFile(candidate) as z:
            z.extractall(install)
        for name, digest in manifest["sha256"].items():
            if sha(Path(install) / name) != digest:
                raise SystemExit(f"Checksum mismatch for {name}")
        smoke(Path(install), args.mcp_fixture)
        if revision != source_revision():
            raise SystemExit("Checkout changed during packaging")
        os.replace(candidate, archive)
    print(archive, sha(archive))


if __name__ == "__main__":
    main()
