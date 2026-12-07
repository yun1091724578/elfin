#!/usr/bin/env python3
"""Recording reverse proxy for the real DeepSeek API.

`elfin` is pointed at this proxy (`--base-url http://127.0.0.1:<port>/v1`); the
proxy injects `Authorization: Bearer $DEEPSEEK_API_KEY` and forwards the request
to `$DEEPSEEK_BASE_URL` (default https://api.deepseek.com/v1), streaming the SSE
response back while recording, for every request:

  t_request / t_first_byte / t_first_text / t_done  (wall-clock seconds)
  status, request body, parsed upstream `usage`, response text

The key is read from the environment only and is never written to the log.
"""

import argparse
import http.client
import json
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

BASE_URL = os.environ.get("DEEPSEEK_BASE_URL", "https://api.deepseek.com/v1").rstrip("/")
PARSED = urlparse(BASE_URL)
UPSTREAM_HOST = PARSED.hostname or "api.deepseek.com"
UPSTREAM_PORT = PARSED.port or (443 if PARSED.scheme == "https" else 80)
UPSTREAM_PATH = PARSED.path.rstrip("/")
API_KEY = os.environ.get("DEEPSEEK_API_KEY", "")


class LogWriter:
    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()

    def write(self, record):
        with self._lock:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
                f.flush()


SSE_DELIM_RE = re.compile(rb"\r?\n\r?\n")


def open_upstream_connection(timeout):
    if PARSED.scheme == "http":
        return http.client.HTTPConnection(UPSTREAM_HOST, UPSTREAM_PORT, timeout=timeout)
    if PARSED.scheme == "https":
        return http.client.HTTPSConnection(UPSTREAM_HOST, UPSTREAM_PORT, timeout=timeout)
    raise ValueError(f"unsupported DEEPSEEK_BASE_URL scheme: {PARSED.scheme!r}")


def apply_usage_snapshot(record, obj):
    usage = obj.get("usage")
    if isinstance(usage, dict) and usage:
        record["usage"] = usage


def feed_sse(record, buf):
    """Parse complete SSE frames from `buf`; returns the unconsumed tail."""
    while True:
        match = SSE_DELIM_RE.search(buf)
        if not match:
            break
        frame = buf[:match.start()]
        buf = buf[match.end():]
        for line in frame.splitlines():
            line = line.strip()
            if not line.startswith(b"data:"):
                continue
            payload = line[5:].strip()
            if payload == b"[DONE]":
                continue
            try:
                obj = json.loads(payload)
            except Exception:
                continue
            apply_usage_snapshot(record, obj)
            for choice in obj.get("choices") or []:
                delta = choice.get("delta") or {}
                content = delta.get("content")
                reasoning = delta.get("reasoning_content") or delta.get("reasoning")
                if content or reasoning:
                    if record.get("t_first_text") is None:
                        record["t_first_text"] = time.time()
                if content:
                    record.setdefault("_text", []).append(content)
                if reasoning:
                    record.setdefault("_reasoning", []).append(reasoning)
    return buf


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "elfin-live-proxy/1.0"

    def log_message(self, fmt, *args):
        pass

    def _error(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()

    def do_GET(self):
        path = urlparse(self.path).path
        if path not in ("/v1/models", "/models"):
            self._error(404, {"error": {"message": "not found"}})
            return
        if not API_KEY:
            self._error(500, {"error": {"message": "DEEPSEEK_API_KEY is not set"}})
            return
        conn = None
        try:
            conn = open_upstream_connection(60)
            conn.request("GET", UPSTREAM_PATH + "/models",
                         headers={"Authorization": "Bearer " + API_KEY})
            resp = conn.getresponse()
            body = resp.read()
            self.send_response(resp.status)
            self.send_header("Content-Type", resp.getheader("Content-Type", "application/json"))
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
        except Exception as exc:  # pragma: no cover - network failure path
            self._error(502, {"error": {"message": f"upstream models failed: {exc}"}})
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def do_POST(self):
        path = urlparse(self.path).path
        if path not in ("/v1/chat/completions", "/chat/completions"):
            self._error(404, {"error": {"message": f"unsupported wire path {path}"}})
            return
        if not API_KEY:
            self._error(500, {"error": {"message": "DEEPSEEK_API_KEY is not set"}})
            return

        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw or b"{}")
        except Exception:
            body = {"_raw": raw.decode("utf-8", "replace")}

        record = {
            "t_request": time.time(),
            "path": self.path,
            "body": body,
            "stream": bool(body.get("stream")),
            "t_first_text": None,
            "_text": [],
            "_reasoning": [],
        }

        try:
            conn = open_upstream_connection(300)
            conn.request(
                "POST",
                UPSTREAM_PATH + "/chat/completions",
                body=raw,
                headers={
                    "Authorization": "Bearer " + API_KEY,
                    "Content-Type": "application/json",
                    "Accept": "text/event-stream",
                    "Accept-Encoding": "identity",
                    "User-Agent": "elfin-live-proxy/1.0",
                },
            )
            resp = conn.getresponse()
        except Exception as exc:
            record.update(t_done=time.time(), status=502, error=str(exc))
            self.server.log.write(self._finalize(record))
            self._error(502, {"error": {"message": f"upstream call failed: {exc}"}})
            return

        record["status"] = resp.status
        if resp.status != 200:
            data = resp.read()
            record["t_done"] = time.time()
            record["upstream_body"] = data.decode("utf-8", "replace")[:4000]
            self.server.log.write(self._finalize(record))
            self.send_response(resp.status)
            self.send_header("Content-Type", resp.getheader("Content-Type", "application/json"))
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                self.wfile.write(data)
                self.wfile.flush()
            except Exception:
                pass
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()

        buf = b""
        record["t_first_byte"] = None
        try:
            while True:
                chunk = resp.read1(1024)
                if not chunk:
                    break
                if record["t_first_byte"] is None:
                    record["t_first_byte"] = time.time()
                self.wfile.write(chunk)
                self.wfile.flush()
                buf += chunk
                buf = feed_sse(record, buf)
            if buf.strip():
                feed_sse(record, buf + b"\n\n")
            record["t_done"] = time.time()
        except (BrokenPipeError, ConnectionResetError):
            record["t_done"] = time.time()
            record["client_disconnected"] = True
        finally:
            self.server.log.write(self._finalize(record))
            try:
                conn.close()
            except Exception:
                pass

    @staticmethod
    def _finalize(record):
        text = "".join(record.pop("_text", []))
        reasoning = "".join(record.pop("_reasoning", []))
        record["response_text"] = text
        record["reasoning_text"] = reasoning
        record["reasoning_tokens"] = (
            (record.get("usage") or {}).get("completion_tokens_details", {}) or {}
        ).get("reasoning_tokens", 0)
        if record.get("t_first_text") is not None:
            record["first_text_ms"] = round(
                (record["t_first_text"] - record["t_request"]) * 1000, 1)
        if record.get("t_done") is not None:
            record["upstream_ms"] = round((record["t_done"] - record["t_request"]) * 1000, 1)
        return record


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--port", type=int, default=0)
    args = ap.parse_args()

    if not API_KEY:
        print("ERROR DEEPSEEK_API_KEY is not set", file=sys.stderr, flush=True)
        return 2

    httpd = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    httpd.daemon_threads = True
    httpd.log = LogWriter(args.log)
    open(args.log, "w", encoding="utf-8").close()
    print("PORT %d" % httpd.server_address[1], flush=True)
    try:
        httpd.serve_forever(poll_interval=0.05)
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
