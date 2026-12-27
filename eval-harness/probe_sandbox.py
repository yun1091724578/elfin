"""Exercise the real Windows CLI, local model stub, T3 worker and an offline MCP child."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import threading
from tempfile import TemporaryDirectory
from http.server import HTTPServer

from probe_cli import Stub


def check(exe, base, server, fixture):
    root = base / "isolated project"
    env = {k: v for k, v in os.environ.items()
           if k.upper() in {"PATH", "PATHEXT", "WINDIR", "SYSTEMROOT", "TEMP", "TMP", "COMSPEC"}}
    env.update(HOME=str(base), USERPROFILE=str(base), NO_PROXY="127.0.0.1,localhost",
               ELFIN_TEST_HOST_SECRET="must-not-inherit")

    def run(*args, reject=False):
        p = subprocess.run(
            [exe, *args], cwd=base, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=90
        )
        if bool(p.returncode) != reject:
            raise RuntimeError((p.returncode, p.stderr.decode(errors="replace")[-900:],
                                p.stdout.decode(errors="replace")[-900:]))
        return p

    run("--init-sandbox", root)
    run("--init-sandbox", root, reject=True)
    run("--sandbox", root, "--workspace", base, reject=True)
    project = base / "source"
    project.mkdir()
    run("--sandbox-import", root, project, "proof.txt")
    work = root / "work"
    settings = base / "settings.json"
    cmd = ["--sandbox", root, "--settings", settings, "--provider", "openai",
           "--api", "openai-completions", "--model", "probe", "--api-key", "local-probe",
           "--base-url", f"http://127.0.0.1:{server.server_port}/v1", "--json",
           "--permission-mode", "bypass", "-p", "local sandbox fixture"]
    server.watch = None
    server.requests = []
    # A failed redirection to NUL is not evidence of a denied file read.
    # Check the same redirection on readable input and require both output files.
    assert (root / "identity").stat().st_size > 0
    server.steps = [("write_file", {"path": "proof.txt", "content": "inside"}),
                    ("shell", {"command": "type proof.txt >inside-check.txt && "
                                          "(type ..\\identity >outside-check.txt || echo inherited>child.txt)"})]
    server.read_count = len(server.steps)
    result = run(*cmd)
    assert len(server.requests) == 3, result.stdout[-900:]
    assert (work / "proof.txt").read_text() == "inside", result.stdout[-900:]
    assert (work / "inside-check.txt").read_bytes() == b"inside"
    assert (work / "outside-check.txt").read_bytes() == b""
    assert (work / "child.txt").exists(), (result.stdout[-1500:],server.requests[-1]["messages"][-1])
    assert (work / "child.txt").read_text().strip() == "inherited", result.stdout[-900:]
    assert not (project / "proof.txt").exists()
    token = json.loads(run("--sandbox-diff", root, "proof.txt").stdout)["token"]
    run("--sandbox-apply", root, "proof.txt", token)
    assert (project / "proof.txt").read_text() == "inside"
    run("--sandbox-rollback", root, "proof.txt", token)
    assert not (project / "proof.txt").exists()
    print("T3 workspace, shell and reviewed publication passed", flush=True)

    server.requests = []
    settings.write_text(json.dumps({"mcp_servers": [{"name": "probe", "command": "fixture.exe",
                                                     "inherit_all_env": True}]}))
    run(*cmd, reject=True)
    assert not server.requests
    if fixture:
        import shutil
        shutil.copyfile(fixture, root / "bin" / "fixture.exe")
        settings.write_text(json.dumps({"mcp_servers": [{"name": "probe", "command": "fixture.exe"}]}))
        server.steps = [("probe__check", {})]
        server.read_count = 1
        result = run(*cmd)
        assert len(server.requests) == 2, result.stdout[-900:]
        assert (work / "mcp.txt").exists() and (work / "mcp.txt").read_text() == "ok", result.stdout[-900:]
        print("MCP workspace and composition passed", flush=True)

    settings.write_text("{}")
    server.requests = []
    worker = root / "bin" / "elfin-tools-worker.exe"
    # The PE image still exists and would run if hash verification were skipped.
    with worker.open("ab") as stream:
        stream.write(b"changed after installation")
    changed = run(*cmd, reject=True)
    assert not server.requests
    assert b"SHA-256 mismatch" in changed.stderr + changed.stdout, (changed.stderr[-800:], changed.stdout[-800:])
    print("worker SHA-256 rejection passed", flush=True)
    worker.rename(root / "bin" / "missing.exe")
    run(*cmd, reject=True)
    assert not server.requests
    print("fail-closed checks passed")


if __name__ == "__main__":
    if not __debug__ or os.name != "nt":
        raise SystemExit("Run on Windows with assertions enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("exe", type=Path)
    parser.add_argument("--mcp-fixture", type=Path)
    options = parser.parse_args()
    with TemporaryDirectory(prefix="elfin-sandbox-") as tmp, HTTPServer(("127.0.0.1", 0), Stub) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            check(options.exe.resolve(strict=True), Path(tmp), server, options.mcp_fixture)
        finally:
            server.shutdown()
            thread.join()
