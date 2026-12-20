"""Prepare a single-use native benchmark checkout from a trusted local fixture."""
import os
from pathlib import Path
import re
import subprocess


def git(repo, *args):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_ALLOW_PROTOCOL="file", GIT_TERMINAL_PROMPT="0")
    return subprocess.run(
        ["git", "-c", "core.hooksPath=" + os.devnull, "-C", str(repo), *args],
        env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, check=True,
    ).stdout


def prepare(source, base, target):
    """Never reset, clean or copy the source worktree. A failed target is quarantined."""
    if not re.fullmatch("[0-9a-f]{40}", base):
        raise ValueError("require a pinned full SHA-1")
    source = Path(source).resolve(strict=True)
    target = Path(target).resolve()
    if target.is_relative_to(source):
        raise ValueError("attempt must be outside the fixture")
    if git(source, "cat-file", "-t", base).strip() != b"commit":
        raise ValueError("expected a commit")
    target.mkdir(parents=True, exist_ok=False)
    git(target, "init", "--quiet", "--template=", "--initial-branch=main")
    git(target, "fetch", "--quiet", "--no-write-fetch-head", "--no-tags",
        "--no-recurse-submodules", "--depth=1", str(source), base)
    entries = git(target, "ls-tree", "-r", "-z", base).split(b"\0")
    # No submodule initialization. Materialize links as inert text on Windows.
    modes = (b"100644 ", b"100755 ", b"160000 ")
    if os.name == "nt":
        modes += (b"120000 ",)
    if any(not row.startswith(modes) for row in entries if row):
        raise ValueError("unsupported entry in benchmark fixture")
    git(target, "-c", "core.symlinks=false", "checkout", "--quiet", "--detach", base)
    objects = set(git(target, "cat-file", "--batch-all-objects",
                      "--batch-check=%(objectname)").splitlines())
    expected = set(git(target, "rev-list", "--objects", "--no-object-names", "HEAD").splitlines())
    if (git(target, "rev-list", "HEAD").splitlines() != [base.encode()]
            or objects != expected or git(target, "remote")
            or git(target, "status", "--porcelain", "--ignored")
            or (target / ".git/objects/info/alternates").exists()
            or git(target, "fsck", "--no-reflogs", "--unreachable")):
        raise ValueError("non-pristine checkout")
    return {"base": base, "objects": len(objects), "commits": 1}


def patch(repo, base):
    """Use a disposable checkout only. Do not reset a shared fixture."""
    git(repo, "add", "-A")
    return git(repo, "diff", "--cached", "--binary", "--no-ext-diff", base)
