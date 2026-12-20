"""Real Windows ConPTY smoke test. Requires pywinpty and pyte, no account or remote model."""

import argparse
import json
import os
from pathlib import Path
import tempfile
import threading
import time
from http.server import HTTPServer

from probe_cli import Stub


class DelayedReply(Stub):
    def send_sse(self, chunks):
        if len(self.server.requests) == 1:
            self.server.ready.wait(15)
        super().send_sse(chunks)


def probe(exe, width, language, root, server):
    from winpty import PtyProcess
    import pyte

    ws = root / "workspace"
    ws.mkdir()
    (ws / "README.md").write_text("Hello", encoding="utf8")
    trust = root / "trust.json"
    trust.write_text(json.dumps({"version": 1, "trusted_paths": [str(ws)]}), encoding="utf8")
    env = {k: v for k, v in os.environ.items() if k.upper() in
           {"PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "COMSPEC"}}
    env.update(HOME=str(root), USERPROFILE=str(root), ELFIN_LANG=language,
               ELFIN_TRUST_PATH=str(trust), NO_PROXY="127.0.0.1")
    args = [str(exe), "--settings", str(root / "settings.json"), "--no-web", "--no-session",
            "--api-key", "local-probe", "--provider", "openai", "--api", "openai-completions",
            "--model", "mock-chat", "--base-url", f"http://127.0.0.1:{server.server_port}/v1"]
    server.ready = threading.Event()
    server.requests, server.watch = [], None
    server.steps, server.read_count = [("read_file", {"path": "README.md"})], 1
    screen = pyte.Screen(width, 24)
    stream = pyte.Stream(screen)
    lock = threading.Lock()
    p = PtyProcess.spawn(args, cwd=str(ws), env=env, dimensions=(24, width))

    def drain():
        while True:
            try:
                part = p.read(8192)
            except EOFError:
                break
            if not part:
                break
            with lock:
                stream.feed(part)

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()

    def until(*terms, absent=(), prompt=False):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            with lock:
                text = "\n".join(screen.display)
            if all(t in text for t in terms) and not any(t in text for t in absent):
                if not prompt or any(line.strip()=="›" for line in text.splitlines()):
                    return text
            time.sleep(0.04)
        raise AssertionError((terms, absent, text))

    try:
        zh = language == "zh"
        home = until("Elfin", "mock-chat", "standard", "auto", "/命令" if zh else "/ cmds")
        assert "s-20" not in home
        p.write("/")
        until("/settings setup", "/resume", "Tab", absent=("/delete",))
        p.write("\x1b[B")
        until("› /settings setup")
        p.write("\t")
        until("› /settings setup", absent=("/resume",))
        p.write("\x03")
        until("›", absent=("/settings setup",))
        p.write("/")
        until("/resume")
        p.write("\x1b")
        until("› /", absent=("/resume",))
        p.write("\x03")
        until("›", absent=("› /",))
        p.write("第一行\r第二行")
        until("· 第二行")
        p.write("\x0e")
        time.sleep(0.1)
        p.write("第三行")
        until("· 第三行")
        assert not server.requests
        p.write("\x03")
        until("›", absent=("第一行",))
        p.write("/help")
        until("› /help")
        time.sleep(0.12)
        p.write("\r")
        until("/help all", "Ctrl+N")
        p.write("阅读 @REA")
        until("› README.md")
        p.write("\t")
        until("› 阅读 @README.md")
        time.sleep(0.12)
        p.write("\r")
        until("等待模型回复" if zh else "waiting for model", "Esc")
        server.ready.set()
        until("Elfin › ok", "1 tool call" if not zh else "次工具调用", absent=("ttft=",), prompt=width != 120)
        assert len(server.requests) == 2
        p.write("/stats")
        until("› /stats")
        time.sleep(0.12)
        p.write("\r")
        until("ttft=", "cache_hit=")
        p.write("/permissions")
        until("› /permissions")
        time.sleep(0.12)
        p.write("\r")
        until("● standard", "full-bypass", "跳过常规审批" if zh else "No sandbox or normal review")
        p.write("\x1b")
        until("standard · auto", absent=("full-bypass",), prompt=True)
        print("PASS", language, width, "columns", flush=True)
    finally:
        server.ready.set()
        if p.isalive():
            p.terminate(force=True)
        reader.join(timeout=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    binary = parser.parse_args().exe.resolve(strict=True)
    with HTTPServer(("127.0.0.1", 0), DelayedReply) as local:
        threading.Thread(target=local.serve_forever, daemon=True).start()
        try:
            for cols, lang in [(48, "zh"), (80, "en"), (120, "zh")]:
                with tempfile.TemporaryDirectory(prefix="ef-terminal-") as directory:
                    probe(binary, cols, lang, Path(directory).resolve(), local)
        finally:
            local.shutdown()
