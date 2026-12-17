"""Tests for ``openshield chat``: SSE parsing, rendering, errors, and the REPL.

The client talks to a real local HTTP server that streams chunked responses the
way Gunicorn does, so incremental delivery is exercised for real.
"""

from __future__ import annotations

import io
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from openshield import chat_cli
from openshield.chat_cli import ChatClient, ChatError, Renderer, Session, check_url, parse_sse, sanitize

FIXTURE = (
    Path(__file__).resolve().parent.parent / "docs" / "superpowers" / "specs" / "fixtures" / "chat_stream_sample.txt"
)
CONVERSATION_ID = "7d3f2a64-1b0e-4c58-9a21-5f6c0e8b1a11"


# --------------------------------------------------------------------------- #
# Fake API server                                                              #
# --------------------------------------------------------------------------- #


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _json(self, status, payload, headers=None):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _chunk(self, data: bytes):
        self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        self.wfile.flush()

    def do_GET(self):
        state = self.server.state
        state["auth"].append(self.headers.get("Authorization"))
        if self.path == "/api/agent/config":
            return self._json(200, state["config"])
        if self.path == "/api/agent/conversations":
            return self._json(200, state["conversations"])
        if self.path.startswith("/api/agent/conversations/"):
            return self._json(200, state["conversation"])
        self._json(404, {"error": "nope"})

    def do_POST(self):
        state = self.server.state
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        state["requests"].append({"body": body, "auth": self.headers.get("Authorization"), "path": self.path})
        if state["chat_status"] != 200:
            return self._json(state["chat_status"], {"error": "denied by test"}, state.get("chat_headers"))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        frames = [f for f in state["stream"].split("\n\n") if f.strip()]
        split = state.get("pause_after")
        for i, frame in enumerate(frames):
            self._chunk((frame + "\n\n").encode("utf-8"))
            if split is not None and i + 1 == split:
                state["release"].wait(5)
        self.wfile.write(b"0\r\n\r\n")


@pytest.fixture
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.state = {
        "auth": [],
        "requests": [],
        "chat_status": 200,
        "chat_headers": None,
        "stream": FIXTURE.read_text(encoding="utf-8"),
        "config": {"configured": True, "provider": "anthropic", "model": "claude-sonnet-5-5", "clouds": ["azure"]},
        "conversations": [
            {"id": CONVERSATION_ID, "title": "worst exposure", "updated_at": "2026-12-17T10:00:00+00:00"}
        ],
        "conversation": {
            "id": CONVERSATION_ID,
            "title": "worst exposure",
            "messages": [
                {"role": "user", "content": "what is my worst exposure?"},
                {"role": "assistant", "content": "A public storage account."},
            ],
        },
        "release": threading.Event(),
        "pause_after": None,
    }
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    srv.url = f"http://127.0.0.1:{srv.server_address[1]}"
    yield srv
    srv.state["release"].set()
    srv.shutdown()
    srv.server_close()


def _renderer():
    return Renderer(out=io.StringIO(), err=io.StringIO())


def _session(server, subscription=None, read_line=None):
    client = ChatClient(server.url, "test-token", subscription)
    renderer = _renderer()
    return Session(client, renderer, read_line or (lambda prompt: "/exit")), renderer


# --------------------------------------------------------------------------- #
# Pure helpers                                                                 #
# --------------------------------------------------------------------------- #


def test_parse_sse_handles_comments_bytes_and_bad_json():
    lines = [
        b": keepalive",
        b"event: text",
        b'data: {"delta": "caf\xc3\xa9"}',
        b"",
        "event: broken",
        "data: {not json",
        "",
        "event: done",
        'data: {"a":',
        "data: 1}",
        "",
    ]
    assert list(parse_sse(lines)) == [("text", {"delta": "caf\u00e9"}), ("broken", None), ("done", {"a": 1})]


def test_parse_sse_ignores_incomplete_trailing_frame():
    assert list(parse_sse(["event: text", 'data: {"delta": "x"}'])) == []


def test_sanitize_removes_escape_sequences_and_bidi_but_keeps_text_layout():
    dirty = "ok\x1b[2J\x1b]0;pwned\x07 line\nnext\ttab \u202ehidden"
    clean = sanitize(dirty)
    assert "\x1b" not in clean and "\x07" not in clean and "\u202e" not in clean
    assert clean.startswith("ok[2J") and "\nnext\ttab" in clean


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:5000",
        "http://127.0.0.1:8000/",
        "https://openshield-api.onrender.com",
        "https://x.example/api/",
    ],
)
def test_check_url_accepts_safe_urls(url):
    assert check_url(url).startswith(("http://", "https://"))
    assert not check_url(url).endswith("/")


def test_check_url_refuses_plain_http_to_remote_hosts(monkeypatch):
    monkeypatch.delenv("OPENSHIELD_ALLOW_INSECURE", raising=False)
    with pytest.raises(ChatError, match="plain http"):
        check_url("http://api.example.com")
    monkeypatch.setenv("OPENSHIELD_ALLOW_INSECURE", "1")
    assert check_url("http://api.example.com") == "http://api.example.com"


@pytest.mark.parametrize("url", ["ftp://x", "not a url", "http://", "javascript:alert(1)"])
def test_check_url_rejects_garbage(url):
    with pytest.raises(ChatError):
        check_url(url)


# --------------------------------------------------------------------------- #
# Streaming against a real HTTP server                                         #
# --------------------------------------------------------------------------- #


def test_turn_renders_text_tool_steps_and_footer_and_tracks_conversation(server):
    session, r = _session(server, subscription="11111111-1111-1111-1111-111111111111")
    session.turn("what is my worst exposure?")
    out = r.out.getvalue()
    assert "Let me check your open findings." in out
    assert "* get_findings(severity=CRITICAL)" in out
    assert "+ 3 critical findings (142 ms)" in out
    assert "The worst is a public storage account that leads to your production VM." in out
    assert "[HIGH confidence | tools: get_findings, get_attack_paths | 1840 in / 96 out tokens]" in out
    assert session.conversation_id == CONVERSATION_ID

    req = server.state["requests"][0]
    assert req["auth"] == "Bearer test-token"
    assert req["body"] == {
        "message": "what is my worst exposure?",
        "account": {"cloud": "azure", "id": "11111111-1111-1111-1111-111111111111"},
    }


def test_second_turn_continues_the_same_conversation(server):
    session, _ = _session(server)
    session.turn("one")
    session.turn("two")
    assert server.state["requests"][1]["body"]["conversation_id"] == CONVERSATION_ID
    assert "account" not in server.state["requests"][0]["body"]


def test_text_arrives_before_the_server_has_finished(server):
    """Proves streaming is incremental, not buffered until the end."""
    server.state["pause_after"] = 2  # conversation + first text delta, then wait
    client = ChatClient(server.url, "t")
    stream = client.send("hi", None)
    first = next(stream)
    second = next(stream)
    assert first[0] == "conversation" and second == ("text", {"delta": "Let me check your open findings. "})
    server.state["release"].set()
    rest = [name for name, _ in stream]
    assert rest[-1] == "done"


def test_terminal_escape_sequences_in_model_output_never_reach_the_screen(server):
    server.state["stream"] = (
        'event: conversation\ndata: {"conversation_id": "' + CONVERSATION_ID + '", "title": null}\n\n'
        'event: text\ndata: {"delta": "hello \\u001b[2J\\u001b]0;owned\\u0007 world"}\n\n'
        'event: tool_start\ndata: {"id": "1", "name": "get\\u001b[31m_findings", "args": {"k": "\\u001b[2Jv"}}\n\n'
        'event: error\ndata: {"code": "x\\u001b[0m", "message": "bad \\u001b[41m news"}\n\n'
    )
    session, r = _session(server)
    session.turn("hi")
    out = r.out.getvalue()
    assert "\x1b" not in out and "\x07" not in out
    assert "hello [2J]0;owned world" in out


def test_non_ascii_text_survives_the_wire(server):
    server.state["stream"] = (
        'event: conversation\ndata: {"conversation_id": "' + CONVERSATION_ID + '", "title": null}\n\n'
        'event: text\ndata: {"delta": "caf\u00e9 \u2014 \u2713"}\n\n'
    )
    session, r = _session(server)
    session.turn("hi")
    assert "caf\u00e9 \u2014 \u2713" in r.out.getvalue()


@pytest.mark.parametrize(
    "status,headers,expected",
    [
        (401, None, "Authentication failed"),
        (403, None, "Not allowed: denied by test"),
        (429, {"Retry-After": "7"}, "retry after 7s"),
        (503, None, "no AI provider configured"),
        (500, None, "Server error (HTTP 500)"),
    ],
)
def test_http_errors_become_one_clean_message(server, status, headers, expected):
    server.state["chat_status"] = status
    server.state["chat_headers"] = headers
    session, r = _session(server)
    session.turn("hi")
    assert expected in r.out.getvalue()
    assert "Traceback" not in r.out.getvalue()


def test_ctrl_c_during_a_reply_stops_it_but_keeps_the_session():
    closed = []

    class Client:
        def send(self, message, conversation_id):
            def gen():
                try:
                    yield "text", {"delta": "partial "}
                    raise KeyboardInterrupt
                finally:
                    closed.append(True)

            return gen()

    r = _renderer()
    session = Session(Client(), r)
    session.turn("hi")
    assert "partial" in r.out.getvalue() and "(stopped)" in r.out.getvalue()
    assert closed == [True]


# --------------------------------------------------------------------------- #
# REPL and commands                                                            #
# --------------------------------------------------------------------------- #


def _scripted(lines):
    it = iter(lines)

    def read(prompt):
        item = next(it)
        if isinstance(item, BaseException):
            raise item
        return item

    return read


def test_repl_handles_help_message_unknown_command_and_exit(server):
    session, r = _session(server, read_line=_scripted(["", "/help", "/nope", "hello", "/exit"]))
    assert session.repl() == 0
    out = r.out.getvalue()
    assert "/resume <n|id>" in out and "Unknown command /nope" in out and "Let me check" in out
    assert len(server.state["requests"]) == 1


def test_repl_exits_on_ctrl_d_and_survives_ctrl_c(server):
    session, r = _session(server, read_line=_scripted([KeyboardInterrupt(), EOFError()]))
    assert session.repl() == 0
    assert "Ctrl+D" in r.out.getvalue()


def test_history_resume_by_number_and_new(server):
    session, r = _session(server)
    session.command("/history")
    assert "1. worst exposure" in r.out.getvalue()
    session.command("/resume 1")
    assert session.conversation_id == CONVERSATION_ID
    assert "Resumed: worst exposure" in r.out.getvalue() and "A public storage account." in r.out.getvalue()
    session.command("/new")
    assert session.conversation_id is None


def test_resume_with_nothing_to_resume_is_a_hint_not_a_crash(server):
    server.state["conversations"] = []
    session, r = _session(server)
    session.command("/resume 3")
    assert "Nothing to resume" in r.out.getvalue() and session.conversation_id is None


def test_config_command(server):
    session, r = _session(server)
    session.command("/config")
    assert "model=claude-sonnet-5-5" in r.out.getvalue()


# --------------------------------------------------------------------------- #
# Entry point                                                                  #
# --------------------------------------------------------------------------- #


def _args(**overrides):
    base = dict(message=None, url=None, subscription=None, resume=None, token=None)
    base.update(overrides)
    return SimpleNamespace(**base)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in ("OPENSHIELD_TOKEN", "OPENSHIELD_API_URL", "AZURE_SUBSCRIPTION_ID", "OPENSHIELD_ALLOW_INSECURE"):
        monkeypatch.delenv(name, raising=False)


def test_run_requires_a_token(capsys):
    assert chat_cli.run(_args()) == 2
    assert "OPENSHIELD_TOKEN" in capsys.readouterr().err


def test_run_reports_an_unreachable_server_cleanly(capsys):
    assert chat_cli.run(_args(token="t", url="http://127.0.0.1:9")) == 2
    err = capsys.readouterr().err
    assert "Cannot reach the OpenShield API" in err and "Traceback" not in err


def test_run_reports_unconfigured_server(server, capsys):
    server.state["config"] = {"configured": False}
    assert chat_cli.run(_args(token="t", url=server.url)) == 2
    assert "not configured" in capsys.readouterr().err


def test_run_one_shot_message_prints_the_answer_and_exits_zero(server, capsys):
    assert chat_cli.run(_args(token="t", url=server.url, message="hi")) == 0
    out = capsys.readouterr().out
    assert "Connected to" in out and "leads to your production VM" in out


def test_run_reads_token_url_and_subscription_from_the_environment(server, monkeypatch, capsys):
    monkeypatch.setenv("OPENSHIELD_TOKEN", "env-token")
    monkeypatch.setenv("OPENSHIELD_API_URL", server.url)
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", "22222222-2222-2222-2222-222222222222")
    assert chat_cli.run(_args(message="hi")) == 0
    req = server.state["requests"][0]
    assert req["auth"] == "Bearer env-token"
    assert req["body"]["account"]["id"] == "22222222-2222-2222-2222-222222222222"


def test_run_refuses_to_send_the_token_over_plain_http_to_a_remote_host(capsys):
    assert chat_cli.run(_args(token="secret-token", url="http://api.example.com")) == 2
    captured = capsys.readouterr()
    assert "plain http" in captured.err and "secret-token" not in captured.err + captured.out


def test_run_resume_latest(server, capsys):
    assert chat_cli.run(_args(token="t", url=server.url, resume="latest", message="and now?")) == 0
    assert "Resumed: worst exposure" in capsys.readouterr().out
    assert server.state["requests"][0]["body"]["conversation_id"] == CONVERSATION_ID


def test_main_routes_the_chat_subcommand(monkeypatch, capsys):
    from openshield import cli

    monkeypatch.delenv("OPENSHIELD_TOKEN", raising=False)
    assert cli.main(["chat"]) == 2
    assert "OPENSHIELD_TOKEN" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        cli.main(["chat", "--help"])
    assert exc.value.code == 0
