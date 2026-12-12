"""Exercise the real host commands without a model. Optional HTTPS test pins a public fixture."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


def check(exe, base, online):
    root = base / "sandbox 中文"
    project = base / "project"
    (project / "src").mkdir(parents=True)
    work = root / "work"
    name = "src/file.txt"
    original = b"one\r\ntwo\r\nthree\n"
    changed = b"one\r\nTWO\r\nthree\n"
    (project / name).write_bytes(original)
    (project / ".env").write_bytes(b"secret")
    (project / "remove").write_bytes(b"remove me")

    def command(action, *args, reject=False):
        flag = "--init-sandbox" if action == "init" else "--sandbox-" + action
        env = dict(os.environ, HOME=str(base), USERPROFILE=str(base))
        p = subprocess.run([exe, flag, root, *args], cwd=base, env=env, capture_output=True, timeout=50)
        assert bool(p.returncode) == reject, (action, p.returncode, p.stderr[-800:])
        if not reject and action != "init":
            return json.loads(p.stdout)

    command("init")
    command("import", project, "../bad", reject=True)
    command("import", project, ".env", reject=True)
    command("import", project, name, name, reject=True)
    command("import", project, name, "remove", "new")
    assert (work / name).read_bytes() == original and not (work / ".env").exists()
    assert command("diff") == []
    (work / name).write_bytes(changed)
    (work / "remove").unlink()
    (work / "new").write_bytes(b"new\xff")
    (work / "unknown").write_bytes(b"untracked")
    delta = command("diff")
    assert {item["path"] for item in delta} == {name, "remove", "new"}
    item = command("diff", name)
    assert item["change"] == {"line": 2, "removed": "two\r\n", "added": "TWO\r\n"}
    token = item["token"]
    command("apply", "unknown", token, reject=True)
    command("apply", "new", token, reject=True)
    (work / name).write_bytes(b"stale")
    command("apply", name, token, reject=True)
    (work / name).write_bytes(changed)
    (project / name).write_bytes(b"independent edit")
    command("apply", name, token, reject=True)
    assert (project / name).read_bytes() == b"independent edit"
    (project / name).write_bytes(original)
    command("apply", name, token)
    assert (project / name).read_bytes() == changed
    assert not (project / "new").exists() and (project / "remove").exists()
    (project / name).write_bytes(b"another edit")
    command("rollback", name, token, reject=True)
    assert (project / name).read_bytes() == b"another edit"
    (project / name).write_bytes(changed)
    # Rollback trusts the host receipt, never the current contents of the work tree.
    (work / name).unlink()
    os.link(project / ".env", work / name)
    command("rollback", name, token)
    (work / name).unlink()
    (work / name).write_bytes(changed)
    assert (project / name).read_bytes() == original
    for path in ["new", "remove"]:
        proof = command("diff", path)["token"]
        command("apply", path, proof)
        assert (project / path).exists() == (path == "new")
        command("rollback", path, proof)
    assert (project / "remove").read_bytes() == b"remove me"
    assert not (project / "new").exists()
    print("snapshot, scoped diff, stale review, conflicts, add/modify/delete and rollback passed", flush=True)

    (work / name).unlink()
    os.link(project / ".env", work / name)
    command("diff", name, reject=True)
    (work / name).unlink()
    if os.name != "nt":
        (work / name).symlink_to(project / ".env")
        command("diff", name, reject=True)
        (work / name).unlink()
    if os.name == "nt":
        # Redirect an intermediate directory to a different tree.
        (work / "src").rmdir()
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                        "New-Item -ItemType Junction -Path src -Target (Resolve-Path -LiteralPath ../../project/src).Path -ErrorAction Stop | Out-Null"],
                       cwd=work, check=True)
        assert (work / name).read_bytes() == original
        command("diff", name, reject=True)
        (work / "src").rmdir()
        assert (project / name).read_bytes() == original
    assert (project / ".env").read_bytes() == b"secret"
    print("path, intermediate junction or symlink, hard-link and credential exclusions passed", flush=True)

    expected = "b2b22abd6aaf96a8db1cc685c5cf74b74567bed910c637c1ba0ecd6f70ab7bd6"
    url = "https://snapshot.debian.org/file/82085ea384b81428785072b4983269a03d11d858"
    command("fetch", "https://127.0.0.1/", expected, "out", reject=True)
    command("fetch", "https://example.org/?secret=hidden", expected, "out", reject=True)
    command("fetch", url, expected, "../outside", reject=True)
    command("fetch", url, expected, "unknown", reject=True)
    log = (root / "fetch.jsonl").read_text(encoding="utf-8")
    assert len(log.splitlines()) == 4 and "hidden" not in log
    assert not (work / "out").exists()
    print("offline fetch rejections and audit passed", flush=True)
    if online:
        command("fetch", url, "0" * 64, "out", reject=True)
        assert not (work / "out").exists()
        command("fetch", url, expected, "out")
        assert hashlib.sha256((work / "out").read_bytes()).hexdigest() == expected
        print("HTTPS download and SHA-256 verification passed")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("exe", type=Path)
    parser.add_argument("--online", action="store_true")
    options = parser.parse_args()
    with TemporaryDirectory(prefix="elfin-review-") as tmp:
        check(options.exe.resolve(strict=True), Path(tmp), options.online)
