"""Black-box tests for administrative commands. Never touch a real user project."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


@contextmanager
def exclusive_lock(path):
    with path.open("r+b") as handle:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def check(exe, base):
    root = base / "one"
    other = base / "two"
    source = base / "project"
    source.mkdir()
    work = root / "work"
    env = dict(os.environ, HOME=str(base), USERPROFILE=str(base))

    def cli(action, *args, box=root, fail=False):
        result = subprocess.run([exe, "--sandbox-" + action, box, *args],
                                cwd=base, env=env, capture_output=True, timeout=40)
        assert bool(result.returncode) == fail, (action, result.returncode, result.stderr[-800:])
        if fail:
            return result.stderr
        return json.loads(result.stdout)

    a, b, c = "a.txt", "b.txt", "new.txt"
    (source / a).write_bytes(b"old")
    (source / b).write_bytes(b"delete")
    for box in [root, other]:
        cli("create", source, a, b, c, box=box)
        assert cli("status", box=box)["worker"] == "verified"
    (work / a).write_bytes(b"edited")
    (work / b).unlink()
    (work / c).write_bytes(b"added")
    (work / "untracked").write_bytes(b"skip")
    plan = cli("plan")
    token = plan["token"]
    assert [i["path"] for i in plan["files"]] == [a, b, c]
    assert cli("status")["batch"]["phase"] == "planned"
    cli("apply", "0" * 64, fail=True)
    (work / c).write_bytes(b"late")
    cli("apply", token, fail=True)
    assert (source / a).read_bytes() == b"old" and (source / b).exists()
    (work / c).write_bytes(b"added")
    (source / c).write_bytes(b"conflict")
    cli("apply", token, fail=True)
    assert (source / a).read_bytes() == b"old" and (source / b).exists()
    (source / c).unlink()
    print("all files preflighted, stale plan and external conflict rejected", flush=True)

    (other / "work" / a).write_bytes(b"different")
    competitor = cli("plan", a, box=other)["token"]
    locks = list((base / ".elfin" / "locks").glob("publish-*.lock"))
    assert len(locks) == 1, locks
    with exclusive_lock(locks[0]):
        for box, proof in [(root, token), (other, competitor)]:
            assert b"publication lock" in cli("apply", proof, box=box, fail=True)
    print("two roots coordinate through a single project lock", flush=True)

    if os.name == "nt":
        # Readers still work, but deleting this file fails after the first write.
        with (source / b).open("rb"):
            err = cli("apply", token, fail=True)
            assert b"baseline restored" in err, err
        assert (source / a).read_bytes() == b"old" and cli("status")["batch"] is None
        assert not (source / c).exists()
        assert token == cli("plan")["token"]
        print("mid-batch sharing violation compensated", flush=True)

    assert cli("apply", token)["applied"] == 3
    assert (source / a).read_bytes() == b"edited" and not (source / b).exists()
    assert not (source / "untracked").exists()
    cli("apply", competitor, box=other, fail=True)
    cli("plan", a, fail=True)
    cli("apply", a, plan["files"][0]["token"], fail=True)
    (source / a).write_bytes(b"concurrent")
    cli("rollback", token, fail=True)
    cli("accept", token, fail=True)
    assert (source / c).exists() and not (source / b).exists()
    (source / a).write_bytes(b"edited")
    (work / c).unlink()
    os.link(source / a, work / c)
    # The link deliberately aliases a project file, so refuse to write that file.
    cli("rollback", token, fail=True)
    (work / c).unlink()
    (work / c).mkdir()
    assert cli("rollback", token)["restored"] == 3
    assert (source / a).read_bytes() == b"old" and (source / b).read_bytes() == b"delete"
    (work / c).rmdir()
    (work / c).write_bytes(b"added")
    print("group rollback independent of work tree, host edits protected", flush=True)

    proof = cli("plan", a)["token"]
    assert cli("apply", proof)["applied"] == 1
    assert (source / b).exists() and not (source / c).exists()
    (work / a).write_bytes(b"next")
    assert cli("accept", proof)["revision"] == 1
    cli("rollback", proof, fail=True)
    assert cli("diff", a)["change"]["removed"] == "edited"
    new = cli("plan")["token"]
    cli("apply", proof, fail=True)
    cli("apply", new)
    assert cli("accept", new)["revision"] == 2
    assert cli("diff") == []
    assert (source / a).read_bytes() == b"next" and (source / c).read_bytes() == b"added"
    print("selective apply, baseline advancement and second revision passed", flush=True)


def interrupted(exe, base):
    """Kill only our dedicated CLI child, after observing a real project replacement."""
    home = base / "crash-home"
    project = base / "crash-project"
    box = base / "crash-box"
    home.mkdir()
    project.mkdir()
    names = [f"item-{i:03}.txt" for i in range(128)]
    for name in names:
        (project / name).write_bytes(b"before")
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home))

    def call(action, *args):
        return json.loads(subprocess.check_output(
            [exe, "--sandbox-" + action, box, *args], cwd=base, env=env, timeout=60))

    call("create", project, *names)
    for name in names:
        (box / "work" / name).write_bytes(b"after")
    unrelated=project/".elfin-stage-not-owned"
    unrelated.write_bytes(b"user data")
    token = call("plan")["token"]
    import time
    with subprocess.Popen([exe, "--sandbox-apply", box, token], cwd=base, env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        until = time.monotonic() + 45
        try:
            while child.poll() is None and time.monotonic() < until:
                if (project / names[0]).stat().st_size == len(b"after"):
                    break
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=10)
    count = sum((project / n).read_bytes() == b"after" for n in names)
    assert 0 < count < len(names), f"missed interruption window ({count})"
    status = call("status")
    assert status["batch"]["phase"] == "applying"
    assert status["batch"]["token"] == token
    # This fixture is the only writer. Confirm that a crash between replacement
    # and journal advancement requires an explicit ownership check.
    for item in status["files"]:
        if item.get("publication") == "uncertain" and item["project"] != "baseline":
            blocked = subprocess.run([exe, "--sandbox-rollback", box, token], cwd=base,
                                     env=env, capture_output=True, timeout=60)
            assert blocked.returncode and b"uncertain publication" in blocked.stderr
            path = project / item["path"]
            assert path.read_bytes() == b"after"
            path.write_bytes(b"before")
    call("rollback", status["batch"]["token"])
    assert all((project / n).read_bytes() == b"before" for n in names)
    assert call("status")["batch"] is None
    print(f"forced stop after {count} replacements, all {len(names)} tracked files restored", flush=True)
    assert list(project.glob(".elfin-stage-*")) == [unrelated]
    assert unrelated.read_bytes() == b"user data"
    print("no owned stage remains, unrelated file preserved", flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("exe", type=Path)
    parser.add_argument("--interrupt", action="store_true", help="also exercise a real forced exit")
    opts = parser.parse_args()
    with TemporaryDirectory(prefix="elfin-batch-") as tmp:
        check(opts.exe.resolve(strict=True), Path(tmp))
        if opts.interrupt:
            interrupted(opts.exe.resolve(strict=True), Path(tmp))
