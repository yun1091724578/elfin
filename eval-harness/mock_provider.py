#!/usr/bin/env python3
"""Scriptable OpenAI-compatible streaming mock provider for empirical elfin-cli evaluation.

Protocol:
  POST /v1/chat/completions  (also /chat/completions)
  GET  /v1/models

Scenario file: JSON object {"defaults": {...}, "steps": [step, ...]} or a bare list.
Each request consumes the next step (thread-safe, FIFO). When exhausted a generic
text response is served so a test never hangs by accident.

Step schema (all fields optional):
  name:            str   label recorded in the log
  kind:            "text" (default) | "tool_calls" | "error_sse" | "hang"
  thinking:        [str] reasoning_content deltas
  content:         [str] content deltas
  tool_calls:      [{"id","name","arguments"(str|obj),"split":int}]
  first_delay_ms:  int   sleep before the first SSE frame (TTFT control)
  chunk_delay_ms:  int   sleep before every subsequent delta frame
  usage:           {"prompt_tokens","completion_tokens","cached_tokens","total_tokens"}
  finish_reason:   str   default "stop" ("tool_calls" for tool_calls kind)
  status:          int   non-200 => JSON error response
  error:           {"type","message"}  in-band SSE error when status == 200
  hang_ms:         int   only for kind=hang, sleep before headers

The server writes one JSON line per request to --log with the full request body
and nanosecond timeline marks, which the harness uses as ground truth.
"""

import argparse
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

DEFAULT_STEP = {
    "kind": "text",
    "finish_reason": "stop",
}


class Scenario:
    def __init__(self, path):
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list):
            self.steps = data
            self.defaults = {}
        else:
            self.steps = data.get("steps", [])
            self.defaults = data.get("defaults", {})
        self._lock = threading.Lock()
        self._index = 0

    def next_step(self):
        with self._lock:
            idx = self._index
            self._index += 1
        if idx < len(self.steps):
            merged = dict(DEFAULT_STEP)
            merged.update(self.defaults)
            merged.update(self.steps[idx])
            return merged
        merged = dict(DEFAULT_STEP)
        merged.update(self.defaults)
        merged["name"] = "exhausted"
        merged["content"] = ["(mock scenario exhausted)"]
        merged["usage"] = {"prompt_tokens": 1, "completion_tokens": 4, "cached_tokens": 0}
        return merged


class LogWriter:
    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()

    def write(self, record):
        with self._lock:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
                f.flush()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "elfin-mock/1.0"

    # quiet stderr logs
    def log_message(self, fmt, *args):
        pass

    def _send_json(self, status, payload):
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
        if path in ("/v1/models", "/models"):
            self._send_json(200, {
                "object": "list",
                "data": [{"id": "mock-chat", "object": "model", "owned_by": "mock"}],
            })
        else:
            self._send_json(404, {"error": {"message": "not found"}})

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw or b"{}")
        except Exception:
            body = {"_raw": raw.decode("utf-8", "replace")}

        if path not in ("/v1/chat/completions", "/chat/completions"):
            self.server.log.write({
                "t_request": time.time(), "t_done": time.time(), "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body, "step_name": "unsupported-wire", "status": 404,
                "tool_names": [],
            })
            self._send_json(404, {"error": {"message": f"unsupported wire path {path}"}})
            return

        step = self.server.scenario.next_step()
        t_req = time.time()
        record = {
            "t_request": t_req,
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": body,
            "step_name": step.get("name", ""),
            "step_index": self.server.request_index,
            "stream": bool(body.get("stream")),
        }
        self.server.request_index += 1

        status = int(step.get("status", 200))
        if status != 200:
            err = step.get("error") or {"type": "server_error", "message": "mock error"}
            record["t_done"] = time.time()
            record["status"] = status
            self.server.log.write(record)
            self._send_json(status, {"error": err})
            return

        kind = step.get("kind", "text")
        hang_ms = int(step.get("hang_ms", 0))
        if kind == "hang" and hang_ms > 0:
            time.sleep(hang_ms / 1000.0)

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()

        rid = "chatcmpl-mock-%d" % self.server.request_index
        created = int(time.time())
        model = body.get("model", "mock-chat")

        def frame(obj):
            data = "data: " + json.dumps(obj, ensure_ascii=False) + "\n\n"
            self.wfile.write(data.encode("utf-8"))
            self.wfile.flush()

        def delta(payload, finish=None):
            frame({
                "id": rid,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [{"index": 0, "delta": payload, "finish_reason": finish}],
            })

        first_delay = step.get("first_delay_ms")
        chunk_delay = int(step.get("chunk_delay_ms", 0))
        first = True
        t_first = None

        def maybe_sleep(is_first):
            nonlocal first
            delay = first_delay if (is_first and first_delay is not None) else chunk_delay
            if delay and delay > 0:
                time.sleep(delay / 1000.0)
            first = False

        if kind == "error_sse":
            maybe_sleep(True)
            t_first = time.time()
            frame({"error": step.get("error") or {"message": "upstream exploded", "type": "server_error"}})
            frame_raw = "data: [DONE]\n\n"
            self.wfile.write(frame_raw.encode("utf-8"))
            self.wfile.flush()
            record.update({"t_first_chunk": t_first, "t_done": time.time(), "status": 200, "error_sse": True})
            self.server.log.write(record)
            return

        # Role preamble is realistic and exercised by the decoder.
        maybe_sleep(True)
        t_first = time.time()
        delta({"role": "assistant"})

        t_first_text = None
        for piece in step.get("thinking", []) or []:
            maybe_sleep(False)
            if t_first_text is None:
                t_first_text = time.time()
            delta({"reasoning_content": piece})

        for piece in step.get("content", []) or []:
            maybe_sleep(False)
            if t_first_text is None:
                t_first_text = time.time()
            delta({"content": piece})

        tool_calls = step.get("tool_calls") or []
        for i, tc in enumerate(tool_calls):
            args = tc.get("arguments", "{}")
            if not isinstance(args, str):
                args = json.dumps(args, ensure_ascii=False)
            split = max(1, int(tc.get("split", 1)))
            size = max(1, (len(args) + split - 1) // split)
            parts = [args[k:k + size] for k in range(0, len(args), size)] or [args]
            first_part = True
            for part in parts:
                maybe_sleep(False)
                tc_delta = {
                    "index": i,
                    "type": "function",
                    "function": {"arguments": part},
                }
                if first_part:
                    tc_delta["id"] = tc.get("id", "call_%d" % i)
                    tc_delta["function"]["name"] = tc["name"]
                delta({"tool_calls": [tc_delta]})
                first_part = False

        finish_reason = step.get("finish_reason") or ("tool_calls" if tool_calls else "stop")
        maybe_sleep(False)
        delta({}, finish=finish_reason)

        usage = step.get("usage")
        if usage:
            u = {
                "prompt_tokens": int(usage.get("prompt_tokens", 0)),
                "completion_tokens": int(usage.get("completion_tokens", 0)),
                "total_tokens": int(
                    usage.get(
                        "total_tokens",
                        int(usage.get("prompt_tokens", 0)) + int(usage.get("completion_tokens", 0)),
                    )
                ),
            }
            cached = int(usage.get("cached_tokens", 0))
            if cached:
                u["prompt_tokens_details"] = {"cached_tokens": cached}
            if "prompt_cache_hit_tokens" in usage:
                u["prompt_cache_hit_tokens"] = int(usage["prompt_cache_hit_tokens"])
                u.pop("prompt_tokens_details", None)
            frame({
                "id": rid,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [],
                "usage": u,
            })

        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()

        record.update({
            "t_first_chunk": t_first,
            "t_first_text": t_first_text,
            "t_done": time.time(),
            "status": 200,
            "finish_reason": finish_reason,
            "usage_sent": usage or {},
            "n_messages": len(body.get("messages", []) or []),
            "tool_names": [t.get("function", {}).get("name") for t in (body.get("tools") or [])],
        })
        self.server.log.write(record)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--port", type=int, default=0)
    args = ap.parse_args()

    httpd = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    httpd.daemon_threads = True
    httpd.scenario = Scenario(args.scenario)
    httpd.log = LogWriter(args.log)
    httpd.request_index = 0
    # Make sure a stale log cannot be mistaken for this run's traffic.
    open(args.log, "w", encoding="utf-8").close()

    port = httpd.server_address[1]
    print("PORT %d" % port, flush=True)
    try:
        httpd.serve_forever(poll_interval=0.05)
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    sys.exit(main())
