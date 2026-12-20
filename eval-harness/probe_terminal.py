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


def flat(value):
    """Drop layout whitespace so phrases wrapped at 48 columns still match."""
    return "".join(value.split())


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
    args = [str(exe), "--settings", str(root / "settings.json"), "--no-web",
            "--session-dir", str(root / "sessions"),
            "--api-key", "local-probe", "--provider", "openai", "--api", "openai-completions",
            "--model", "mock-chat", "--base-url", f"http://127.0.0.1:{server.server_port}/v1"]
    server.ready = threading.Event()
    server.requests, server.watch = [], None
    # Request 1 reads the file, request 2 answers ok, request 3 edits it, request 4 answers ok.
    server.steps = [
        ("read_file", {"path": "README.md"}),
        [],
        ("edit_file", {"path": "README.md",
                       "edits": [{"old_text": "Hello", "new_text": "Hello Elfin"}]}),
    ]
    server.read_count = len(server.steps)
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

    def screen_text():
        with lock:
            return "\n".join(screen.display)

    def until(*terms, absent=(), prompt=False, squash=False):
        shape = flat if squash else (lambda value: value)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            raw = screen_text()
            # Ignore the persistent startup shortcuts when checking the completion menu.
            text = shape("\n".join(line for line in raw.splitlines() if "/help  /resume" not in line))
            if all(shape(t) in text for t in terms) and not any(shape(t) in text for t in absent):
                if not prompt or any(line.strip()=="›" for line in raw.splitlines()):
                    return raw
            time.sleep(0.04)
        raise AssertionError((terms, absent, raw))

    def edited(target):
        """Poll the real file until the edit lands, so a stalled run fails on state."""
        content, deadline = None, time.monotonic() + 15
        while time.monotonic() < deadline:
            try:
                content = (ws / "README.md").read_text(encoding="utf8")
            except OSError:
                content = None
            if content == target:
                return content
            time.sleep(0.05)
        raise AssertionError((target, content, screen_text()))

    try:
        zh = language == "zh"
        home = until("Elfin", "mock-chat", "full-bypass", "bypass-permissions", "/命令" if zh else "/ cmds")
        assert "s-20" in home and "Tokens" in home and "⣰⣚⣛" in home, home
        if width >= 112:
            assert "/permissions" in home and "Shift+Tab" in home, home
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
        p.write("/permissions auto")
        until("› /permissions auto")
        time.sleep(0.12)
        p.write("\r")
        until("full-access · auto", prompt=True)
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
        until("● full-access", "full-bypass", "跳过常规审批" if zh else "No sandbox or normal review")
        p.write("\x1b")
        until("full-access · auto", absent=("● full-access",), prompt=True)
        p.write("/permissions standard")
        until("› /permissions standard")
        time.sleep(0.12)
        p.write("\r")
        until("standard · auto", prompt=True)
        # The stub now edits README.md, then answers ok.
        ask = "把 Hello 改成 Hello Elfin" if zh else "make Hello say Hello Elfin"
        p.write(ask)
        until("› " + ask)
        time.sleep(0.12)
        p.write("\r")
        assert edited("Hello Elfin") == "Hello Elfin"
        until("Elfin › ok", "/diff", "次工具调用" if zh else "1 tool call",
              absent=("等待模型回复" if zh else "waiting for model",), prompt=width != 120)
        assert len(server.requests) == 4, len(server.requests)
        p.write("/diff")
        until("› /diff")
        time.sleep(0.12)
        p.write("\r")
        until("工具预览" if zh else "tool previews", "README.md", "+Hello Elfin", squash=True)
        p.write("/undo")
        until("› /undo")
        time.sleep(0.12)
        p.write("\r")
        undo = "只撤销" if zh else "Undo only"
        draft = until(undo, squash=True)
        # The undo text is a draft behind the prompt, not a submitted turn.
        assert "›" + flat(undo) in flat(draft), draft
        assert len(server.requests) == 4, len(server.requests)
        p.write("\x03")
        until("›", absent=(undo,), squash=True, prompt=True)
        time.sleep(0.25)
        assert (ws / "README.md").read_text(encoding="utf8") == "Hello Elfin"
        assert len(server.requests) == 4, len(server.requests)
        # The picker searches the session index. Preview and empty results are read-only.
        def command(name):
            p.write(name)
            until("› " + name)
            time.sleep(.12)
            p.write("\r")

        command("/new")
        until("已新建会话" if zh else "new session", prompt=True)
        p.write("Second task")
        until("› Second task")
        time.sleep(.12)
        p.write("\r")
        until("Elfin › ok", "/stats", prompt=True)
        command("/resume")
        until("Tab", "Ctrl+U", "Second task")
        p.write("zz_no_results")
        until("没有匹配项" if zh else "No matches")
        p.write("\r")
        time.sleep(.12)
        until("Ctrl+U", "zz_no_results")
        p.write("\x15")
        until("Second task")
        p.write("README")
        until("1 / 1", absent=("Second task",))
        p.write("\t")
        until("近期对话" if zh else "recent context", "Hello Elfin", squash=True)
        p.write("\r")
        until("已恢复会话" if zh else "resumed session", "Hello Elfin", squash=True, prompt=True)
        command("/diff")
        until("没有已确认" if zh else "No confirmed", absent=("+Hello Elfin",))
        assert len(server.requests) == 5, len(server.requests)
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
