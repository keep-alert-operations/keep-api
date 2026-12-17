"""A local fake model endpoint for assistant tests (REV-79).

It speaks the OpenAI chat-completions API (``POST …/chat/completions``) and the
Anthropic messages API (``POST …/v1/messages``) and answers from a script: each
entry is one reply, used in order whichever API asks.

- ``text("…")``: a plain answer.
- ``tools(("search_alerts", {...}), ...)``: tool calls.
- ``refuse(503)``: an HTTP error.
- ``slow(seconds, reply)``: wait, then answer with ``reply``.
- ``malformed()``: a 200 answer that is not the API's shape.

The call that names a chat runs beside the answer, so it never takes from the script:
``naming`` is its reply. Requests received are kept in ``requests`` as ``(path, headers,
json)``, and the ones that name a chat in ``named``.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
from uuid import uuid4


def text(value):
    return {"text": value}


def tools(*calls, text=""):
    return {"text": text, "tools": [{"name": name, "arguments": args} for name, args in calls]}


def refuse(status=503):
    return {"status": status}


def slow(seconds, reply=None):
    return {"delay": seconds, **(reply or text("late"))}


def held(gate, reply=None):
    """A reply sent only once ``gate`` (a ``threading.Event``) is set: no timer to race."""
    return {"hold": gate, **(reply or text("late"))}


def malformed():
    return {"malformed": True}


def _openai(reply, model):
    calls = [
        {
            "id": "call_" + uuid4().hex[:12],
            "type": "function",
            "function": {"name": call["name"], "arguments": json.dumps(call["arguments"])},
        }
        for call in reply.get("tools", ())
    ]
    message = {"role": "assistant", "content": reply.get("text") or None}
    if calls:
        message["tool_calls"] = calls
    return {
        "id": "chatcmpl-" + uuid4().hex[:12],
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "finish_reason": "tool_calls" if calls else "stop",
                "message": message,
                "logprobs": None,
            }
        ],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    }


def _anthropic(reply, model):
    content = [{"type": "text", "text": reply["text"]}] if reply.get("text") else []
    content += [
        {
            "type": "tool_use",
            "id": "toolu_" + uuid4().hex[:12],
            "name": call["name"],
            "input": call["arguments"],
        }
        for call in reply.get("tools", ())
    ]
    return {
        "id": "msg_" + uuid4().hex[:12],
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": "tool_use" if reply.get("tools") else "end_turn",
        "stop_sequence": None,
        "usage": {"input_tokens": 1, "output_tokens": 1},
    }


class FakeModel:
    """Start with ``with FakeModel(script) as fake:``; ``fake.url`` is its base address."""

    def __init__(self, script=(), naming=None):
        self.script, self.naming = list(script), naming or text("")
        self.requests, self.named = [], []
        self.lock = threading.Lock()
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("content-length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
                with fake.lock:
                    if '"name_chat"' in json.dumps(body.get("tools")):
                        fake.named.append(body)
                        reply = fake.naming
                    else:
                        fake.requests.append((self.path, dict(self.headers), body))
                        reply = fake.script.pop(0) if fake.script else text("Done.")
                if reply.get("delay"):
                    time.sleep(reply["delay"])
                if reply.get("hold") is not None:
                    reply["hold"].wait(30)
                if reply.get("status"):
                    self._send(reply["status"], {"error": {"message": "refused"}})
                elif reply.get("malformed"):
                    self._send(200, {"unexpected": True})
                elif self.path.endswith("/chat/completions"):
                    self._send(200, _openai(reply, body.get("model")))
                elif self.path.endswith("/messages"):
                    self._send(200, _anthropic(reply, body.get("model")))
                else:
                    self._send(404, {"error": "unknown path"})

            def _send(self, status, payload):
                data = json.dumps(payload).encode()
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:
                    pass  # the client gave up waiting

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()

    def bodies(self):
        return [body for _, _, body in self.requests]
