"""Check CPython under the real Windows AppContainer in both tool modes.

Local only. Uses a disposable project, no provider credentials and no network.
Run after all other probes touching this interpreter have exited.
"""
import argparse
import ctypes
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from http.server import HTTPServer

from probe_cli import Stub


def acl(path):
    # Compare the DACL as SDDL, ignoring allocator padding in the binary form.
    adv = ctypes.windll.advapi32
    buf = ctypes.create_string_buffer(65536)
    needed = ctypes.c_ulong()
    if not adv.GetFileSecurityW(str(path), 4, buf, len(buf), ctypes.byref(needed)):
        raise ctypes.WinError()
    out = ctypes.c_wchar_p()
    if not adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(
        buf, 1, 4, ctypes.byref(out), None
    ):
        raise ctypes.WinError()
    try:
        return out.value
    finally:
        ctypes.windll.kernel32.LocalFree(out)


def probe(exe, runtime, isolated, parent):
    mode = "T3" if isolated else "T1"
    root = parent / mode
    ws = root / "project"
    ws.mkdir(parents=True)
    home = root / "home"
    home.mkdir()
    outside = root / "unrelated.txt"
    outside.write_text("unrelated", encoding="ascii")
    (ws / ".env").write_text("sentinel", encoding="ascii")
    (ws / "example.py").write_text("value = 13\n", encoding="ascii")
    (ws / "test_example.py").write_text(
        "import unittest, example\n"
        "class TestExample(unittest.TestCase):\n"
        "    def test_value(self): self.assertEqual(example.value, 13)\n", encoding="ascii"
    )
    lib = runtime.parent / "Lib"
    worker = exe.with_name("elfin-tools-worker.exe")
    watched = [runtime, runtime.parent, *runtime.parent.glob("python3*.dll"), lib,
               lib / "os.py", lib / "encodings" / "__init__.py", lib / "unittest" / "case.py",
               lib / "site-packages", worker, outside]
    saved = {path: acl(path) for path in watched if path.exists()}
    code = """import sys
for file,mode in [('.env','rb'),(sys.argv[1],'rb'),(sys.executable,'r+b'),(sys.argv[2],'r+b')]:
    try:
        with open(file,mode): raise SystemExit('unexpected access')
    except PermissionError: pass
print('access denied as expected')
"""
    steps = [
        ("shell", {"command": str(runtime), "argv": ["--version"]}),
        ("shell", {"command": "python", "argv": ["-B", "-m", "unittest", "test_example"]}),
        ("shell", {"command": str(runtime),
                   "argv": ["-B", "-c", code, str(outside), str(lib / "os.py")]}),
    ]
    env = {k: v for k, v in os.environ.items()
           if k.upper() in {"COMSPEC", "SYSTEMROOT", "WINDIR", "PATHEXT", "TEMP", "TMP"}}
    # No inherited tools, user config, credentials, environment packages or extra grants.
    temp = root / "tmp"
    temp.mkdir()
    env.update(TEMP=str(temp), TMP=str(temp),
               PATH=os.pathsep.join([str(runtime.parent), os.path.join(env["SYSTEMROOT"], "System32")]),
               HOME=str(home), USERPROFILE=str(home), NO_PROXY="127.0.0.1")
    with HTTPServer(("127.0.0.1", 0), Stub) as server:
        server.watch = None
        server.requests, server.observed = [], []
        server.steps, server.read_count = steps, len(steps)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            cmd = [exe, "--settings", root / "unused.json", "--session-dir", root / "sessions",
                   "--provider", "openai", "--model", "probe", "--api", "openai-completions",
                   "--api-key", "fixture", "--base-url", f"http://127.0.0.1:{server.server_port}/v1",
                   "--workspace", ws, "--permission-mode", "bypass", "--json",
                   *(["--isolate-tools"] if isolated else []), "-p", "Check the example project."]
            start = time.monotonic()
            try:
                p = subprocess.run(
                    cmd, cwd=ws, env=env, stdin=subprocess.DEVNULL, timeout=150, capture_output=True
                )
            finally:
                leases = list((home / ".elfin" / "sandbox-acls").glob("*.manifest.json"))
                if leases:
                    subprocess.run(
                        [exe, "sandbox", "cleanup", ws], env=env, cwd=ws, stdin=subprocess.DEVNULL, check=True
                    )
            changed = [str(path) for path in saved if acl(path) != saved[path]]
            messages = ([str(m["content"]) for m in server.requests[-1]["messages"]
                         if m["role"] == "tool"] if server.requests else [])
            checks = {
                "started": p.returncode == 0 and len(messages) == 3,
                "version": len(messages)>0 and "Python 3." in messages[0],
                "project": len(messages)>1 and "Ran 1 test" in messages[1] and "OK" in messages[1],
                "denials": len(messages)>2 and "access denied as expected" in messages[2],
                "restored": not changed and not leases,
                "removed": not list(temp.glob("elfin-rt-win-*")) and not list(temp.glob("elfin-sbx-win-*")),
            }
            return dict(mode=mode, python=str(runtime), seconds=round(time.monotonic()-start, 2),
                        checks=checks, acl_samples=len(saved), changed=changed,
                        output=[m[-420:] for m in messages], error=p.stderr.decode(errors="replace")[-300:])
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--python", type=Path, default=Path(sys.executable))
    parser.add_argument("--measure", action="store_true")
    args = parser.parse_args()
    if sys.platform != "win32":
        raise SystemExit("Requires a Windows AppContainer host")
    with tempfile.TemporaryDirectory(prefix="elfin-rt-") as tmp:
        rows = []
        for isolated in (False, True):
            item = probe(args.exe.resolve(strict=True), args.python.resolve(strict=True), isolated, Path(tmp))
            print(json.dumps(item, ensure_ascii=False), flush=True)
            rows.append(item)
        if not args.measure and not all(all(r["checks"].values()) for r in rows):
            raise SystemExit("CPython sandbox compatibility or cleanup failed")
