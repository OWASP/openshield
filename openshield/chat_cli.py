"""Interactive terminal chat for the OpenShield agent API (``openshield chat``).

A thin client over ``POST /api/agent/chat`` (Server-Sent Events). It needs only
``requests`` (plus ``azure-identity``, already a dependency, for ``--login``).
See docs/superpowers/specs/2026-12-17-agent-chat-api-contract.md for the wire format.

Security notes:
- Everything printed that came from the server or the model is stripped of
  control characters first. Scan data (resource names, tags) is attacker
  influenced, and raw terminal escape sequences in it could rewrite the screen.
- The bearer token is sent only to the URL you configure, and a plain ``http://``
  URL to a non-local host is refused unless OPENSHIELD_ALLOW_INSECURE=1.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Any, Callable, Iterator
from urllib.parse import urlsplit

import requests

DEFAULT_URL = "http://localhost:5000"
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f‪-‮⁦-⁩]")
_UUID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")

HELP = """Commands:
  /new              start a new conversation
  /history          list your recent conversations
  /resume <n|id>    continue conversation number n from /history (or by id)
  /config           show which model the server uses
  /help             show this help
  /exit             quit (Ctrl+D also works)
Ctrl+C while a reply is streaming stops it."""


class ChatError(Exception):
    """A failure to show the user as one clean line."""


# --------------------------------------------------------------------------- #
# Pure helpers                                                                 #
# --------------------------------------------------------------------------- #


def sanitize(text: Any) -> str:
    """Drop terminal control characters (including ESC) but keep newlines and tabs."""
    return _CONTROL.sub("", str(text) if text is not None else "")


def parse_sse(lines) -> Iterator[tuple[str, Any]]:
    """Yield ``(event, data)`` from raw SSE lines (bytes or str). Comments are skipped."""
    event = None
    data: list[str] = []
    for raw in lines:
        line = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
        line = line.rstrip("\r")
        if line == "":
            if event and data:
                try:
                    parsed = json.loads("\n".join(data))
                except ValueError:
                    parsed = None
                yield event, parsed
            event, data = None, []
        elif line.startswith(":"):
            continue
        elif line.startswith("event:"):
            event = line[6:].strip()
        elif line.startswith("data:"):
            data.append(line[5:].lstrip(" "))


def check_url(url: str) -> str:
    """Return a normalised base URL, refusing to send a token over plain HTTP to a remote host."""
    parts = urlsplit(url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ChatError(f"Invalid API URL: {sanitize(url)!r} (expected http:// or https://)")
    if (
        parts.scheme == "http"
        and parts.hostname not in _LOOPBACK
        and os.environ.get("OPENSHIELD_ALLOW_INSECURE") != "1"
    ):
        raise ChatError(
            "Refusing to send your token over plain http:// to a remote host. Use https://, "
            "or set OPENSHIELD_ALLOW_INSECURE=1 if you understand the risk."
        )
    return f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}"


def _use_color(stream) -> bool:
    if os.environ.get("NO_COLOR") or not getattr(stream, "isatty", lambda: False)():
        return False
    if os.name == "nt":
        return bool(os.environ.get("WT_SESSION") or os.environ.get("TERM_PROGRAM") or os.environ.get("ANSICON"))
    return os.environ.get("TERM", "") != "dumb"


def _can_encode(stream, chars: str) -> bool:
    try:
        chars.encode(getattr(stream, "encoding", None) or "ascii")
        return True
    except (UnicodeEncodeError, LookupError):
        return False


# --------------------------------------------------------------------------- #
# API client                                                                   #
# --------------------------------------------------------------------------- #


def _count(value) -> int:
    """Token counts come from the server: print only real integers."""
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


class ChatClient:
    def __init__(
        self,
        url: str,
        token: str | Callable[[], str],
        subscription: str | None = None,
        session: requests.Session | None = None,
    ):
        self.url = url
        self.subscription = subscription
        self.http = session or requests.Session()
        # A callable is asked for a fresh token on every request, so a long session
        # keeps working after the identity provider's token lifetime passes.
        self._token = token if callable(token) else (lambda: token)

    def _auth(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._token()}"}

    # -- plain JSON endpoints ------------------------------------------------
    def _json(self, method: str, path: str, **kwargs):
        try:
            resp = self.http.request(method, f"{self.url}{path}", timeout=(10, 30), headers=self._auth(), **kwargs)
        except requests.exceptions.RequestException as exc:
            raise ChatError(f"Cannot reach the OpenShield API at {self.url} ({type(exc).__name__}).") from exc
        self._raise_for_status(resp)
        if not resp.content:
            return None
        try:
            return resp.json()
        except ValueError as exc:
            raise ChatError(f"{self.url} did not return JSON. Is this the OpenShield API URL?") from exc

    @staticmethod
    def _raise_for_status(resp: requests.Response) -> None:
        if resp.status_code < 400:
            return
        try:
            detail = sanitize(resp.json().get("error", ""))
        except (ValueError, AttributeError):
            detail = ""
        messages = {
            401: "Authentication failed. Check OPENSHIELD_TOKEN.",
            403: "Not allowed" + (f": {detail}" if detail else "."),
            404: "Not found.",
            429: "Rate limited. Wait a moment and try again"
            + (
                f" (retry after {sanitize(resp.headers.get('Retry-After'))}s)."
                if resp.headers.get("Retry-After")
                else "."
            ),
            503: "The server has no AI provider configured" + (f" ({detail})." if detail else "."),
        }
        raise ChatError(
            messages.get(resp.status_code)
            or f"Server error (HTTP {resp.status_code}){': ' + detail if detail else ''}."
        )

    def config(self) -> dict:
        return self._json("GET", "/api/agent/config")

    def conversations(self) -> list[dict]:
        return self._json("GET", "/api/agent/conversations") or []

    def conversation(self, conversation_id: str) -> dict:
        return self._json("GET", f"/api/agent/conversations/{conversation_id}")

    # -- streaming -----------------------------------------------------------
    def send(self, message: str, conversation_id: str | None) -> Iterator[tuple[str, Any]]:
        body: dict[str, Any] = {"message": message}
        if conversation_id:
            body["conversation_id"] = conversation_id
        if self.subscription:
            body["account"] = {"cloud": "azure", "id": self.subscription}
        try:
            resp = self.http.post(
                f"{self.url}/api/agent/chat",
                json=body,
                stream=True,
                timeout=(10, 300),
                headers={"Accept": "text/event-stream", **self._auth()},
            )
        except requests.exceptions.RequestException as exc:
            raise ChatError(f"Cannot reach the OpenShield API at {self.url} ({type(exc).__name__}).") from exc
        try:
            self._raise_for_status(resp)
            yield from parse_sse(resp.iter_lines())
        except requests.exceptions.RequestException as exc:
            raise ChatError(f"The connection dropped mid-reply ({type(exc).__name__}).") from exc
        finally:
            resp.close()


# --------------------------------------------------------------------------- #
# Sign-in (OIDC device code)                                                   #
# --------------------------------------------------------------------------- #


def device_code_token_provider(client_id: str, tenant: str, scope: str) -> Callable[[], str]:
    """Return a callable that yields a valid access token via Entra device-code sign-in.

    The token and refresh state live in memory only and are never written to disk, so you
    sign in once per session. azure-identity refreshes silently while the session runs.
    """
    from azure.identity import DeviceCodeCredential  # noqa: PLC0415

    def prompt(verification_uri, user_code, expires_on):
        print(
            f"To sign in, open {sanitize(verification_uri)} and enter the code {sanitize(user_code)}.",
            file=sys.stderr,
        )

    credential = DeviceCodeCredential(client_id=client_id, tenant_id=tenant, prompt_callback=prompt)

    def provider() -> str:
        try:
            return credential.get_token(scope).token
        except Exception as exc:  # azure-identity error text can include tenant details
            raise ChatError(f"Sign-in failed ({type(exc).__name__}). Run again to retry.") from exc

    return provider


def resolve_token(args: argparse.Namespace) -> str | Callable[[], str] | None:
    """Static token first (``--token`` or ``OPENSHIELD_TOKEN``), then device-code sign-in."""
    static = args.token or os.environ.get("OPENSHIELD_TOKEN")
    if static:
        return static
    client_id = os.environ.get("OPENSHIELD_OIDC_CLIENT_ID", "").strip()
    if not (getattr(args, "login", False) or client_id):
        return None
    if not client_id:
        raise ChatError("Set OPENSHIELD_OIDC_CLIENT_ID (the Entra app registration for OpenShield) to use --login.")
    tenant = os.environ.get("OPENSHIELD_OIDC_TENANT", "organizations").strip() or "organizations"
    scope = os.environ.get("OPENSHIELD_OIDC_SCOPE", "").strip() or f"api://{client_id}/.default"
    return device_code_token_provider(client_id, tenant, scope)


# --------------------------------------------------------------------------- #
# Rendering                                                                    #
# --------------------------------------------------------------------------- #


class Renderer:
    def __init__(self, out=None, err=None):
        self.out = out or sys.stdout
        self.err = err or sys.stderr
        color = _use_color(self.out)
        self._dim, self._red, self._green, self._bold, self._reset = (
            ("\x1b[2m", "\x1b[31m", "\x1b[32m", "\x1b[1m", "\x1b[0m") if color else ("", "", "", "", "")
        )
        fancy = _can_encode(self.out, "●✓✗")
        self.dot, self.ok, self.bad = ("●", "✓", "✗") if fancy else ("*", "+", "x")
        self._at_line_start = True

    def _write(self, text: str) -> None:
        if not text:
            return
        self.out.write(text)
        self.out.flush()
        self._at_line_start = text.endswith("\n")

    def _newline(self) -> None:
        if not self._at_line_start:
            self._write("\n")

    def text(self, delta: str) -> None:
        self._write(sanitize(delta))

    def tool_start(self, data: dict) -> None:
        self._newline()
        args = data.get("args") or {}
        shown = ", ".join(f"{sanitize(k)}={sanitize(v)}" for k, v in args.items())
        self._write(f"{self._dim}  {self.dot} {sanitize(data.get('name'))}({shown}){self._reset}\n")

    def tool_result(self, data: dict) -> None:
        mark, color = (self.ok, self._green) if data.get("ok") else (self.bad, self._red)
        ms = data.get("duration_ms")
        timing = f" ({ms} ms)" if isinstance(ms, int) else ""
        summary = sanitize(data.get("summary"))
        self._write(f"{self._dim}    {color}{mark}{self._reset}{self._dim} {summary}{timing}{self._reset}\n")

    def error(self, data: dict) -> None:
        self._newline()
        self._write(f"{self._red}Error ({sanitize(data.get('code'))}): {sanitize(data.get('message'))}{self._reset}\n")

    def done(self, data: dict) -> None:
        self._newline()
        usage = data.get("usage") or {}
        tools = ", ".join(sanitize(t) for t in data.get("tools_used") or []) or "none"
        self._write(
            f"{self._dim}[{sanitize(data.get('confidence', ''))} confidence | tools: {tools} | "
            f"{_count(usage.get('input_tokens'))} in / {_count(usage.get('output_tokens'))} out tokens]{self._reset}\n"
        )

    def info(self, message: str) -> None:
        self._newline()
        self._write(f"{self._dim}{sanitize(message)}{self._reset}\n")

    def warn(self, message: str) -> None:
        print(f"{self._red}{sanitize(message)}{self._reset}", file=self.err)

    def heading(self, message: str) -> None:
        self._write(f"{self._bold}{sanitize(message)}{self._reset}\n")


# --------------------------------------------------------------------------- #
# Session                                                                      #
# --------------------------------------------------------------------------- #


class Session:
    def __init__(self, client: ChatClient, renderer: Renderer, read_line: Callable[[str], str] = input):
        self.client = client
        self.r = renderer
        self.read_line = read_line
        self.conversation_id: str | None = None
        self._listing: list[dict] = []

    def turn(self, message: str) -> None:
        """Send one message and render the streamed reply. Ctrl+C stops the reply only."""
        stream = self.client.send(message, self.conversation_id)
        got_terminal = False
        try:
            for event, data in stream:
                if event in ("error", "done"):
                    got_terminal = True
                if not isinstance(data, dict):
                    if event == "error":
                        self.r.error({"code": "client", "message": "The server reported an error."})
                    continue
                if event == "conversation":
                    self.conversation_id = data.get("conversation_id") or self.conversation_id
                elif event == "text":
                    self.r.text(data.get("delta", ""))
                elif event == "tool_start":
                    self.r.tool_start(data)
                elif event == "tool_result":
                    self.r.tool_result(data)
                elif event == "error":
                    self.r.error(data)
                elif event == "done":
                    self.r.done(data)
            if not got_terminal:
                self.r.error({"code": "client", "message": "The reply ended unexpectedly. Try again."})
        except KeyboardInterrupt:
            stream.close()
            self.r.info("(stopped)")
        except ChatError as exc:
            self.r.error({"code": "client", "message": str(exc)})

    def command(self, line: str) -> bool:
        """Handle a slash command. Returns False when the user wants to quit."""
        name, _, arg = line.partition(" ")
        arg = arg.strip()
        if name in ("/exit", "/quit"):
            return False
        if name == "/help":
            self.r.info(HELP)
        elif name == "/new":
            self.conversation_id = None
            self.r.info("Started a new conversation.")
        elif name == "/config":
            cfg = self.client.config()
            self.r.info(
                f"provider={cfg.get('provider')} model={cfg.get('model')} clouds={','.join(cfg.get('clouds', []))}"
            )
        elif name == "/history":
            self._listing = self.client.conversations()
            if not self._listing:
                self.r.info("No conversations yet.")
            for i, c in enumerate(self._listing, 1):
                self.r.info(
                    f"{i:>2}. {sanitize(c.get('title') or '(untitled)')}  [{sanitize(c.get('updated_at', ''))[:16]}]"
                )
        elif name == "/resume":
            self.resume(arg)
        else:
            self.r.info(f"Unknown command {sanitize(name)}. Type /help.")
        return True

    def resume(self, ref: str) -> None:
        ref = ref.strip()
        if not _UUID_RE.match(ref):
            if not self._listing:
                self._listing = self.client.conversations()
            if not ref and self._listing:
                ref = self._listing[0]["id"]
            elif ref.isdigit() and 1 <= int(ref) <= len(self._listing):
                ref = self._listing[int(ref) - 1]["id"]
            else:
                self.r.info("Nothing to resume. Use /history, then /resume <number>.")
                return
        convo = self.client.conversation(ref)
        self.conversation_id = convo["id"]
        self.r.heading(f"Resumed: {sanitize(convo.get('title') or '(untitled)')}")
        for message in (convo.get("messages") or [])[-4:]:
            who = "you" if message.get("role") == "user" else "openshield"
            body = sanitize(message.get("content", ""))
            self.r.info(f"{who}: {body[:300]}{'...' if len(body) > 300 else ''}")

    def repl(self) -> int:
        self.r.heading("OpenShield chat. Type /help for commands, /exit to quit.")
        while True:
            try:
                line = self.read_line("\nyou> ").strip()
            except EOFError:
                self.r.info("")
                return 0
            except KeyboardInterrupt:
                self.r.info("(press Ctrl+D or type /exit to quit)")
                continue
            if not line:
                continue
            try:
                if line.startswith("/"):
                    if not self.command(line):
                        return 0
                else:
                    print()
                    self.turn(line)
            except ChatError as exc:
                self.r.error({"code": "client", "message": str(exc)})


# --------------------------------------------------------------------------- #
# Entry point                                                                  #
# --------------------------------------------------------------------------- #


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("message", nargs="?", help="Ask one question and exit (omit for an interactive session)")
    parser.add_argument(
        "--url", default=None, help=f"OpenShield API URL (defaults to OPENSHIELD_API_URL, then {DEFAULT_URL})"
    )
    parser.add_argument(
        "--subscription",
        "-s",
        default=None,
        help="Azure subscription UUID (defaults to AZURE_SUBSCRIPTION_ID, then the server's default)",
    )
    parser.add_argument(
        "--resume",
        nargs="?",
        const="latest",
        default=None,
        metavar="ID",
        help="Continue the latest (or given) conversation",
    )
    parser.add_argument(
        "--login", action="store_true", help="Sign in with Microsoft Entra (device code) instead of using a token"
    )
    parser.add_argument(
        "--token",
        default=None,
        help="Bearer token. Prefer the OPENSHIELD_TOKEN environment variable: arguments show up in process lists",
    )


def run(args: argparse.Namespace, read_line: Callable[[str], str] = input) -> int:
    renderer = Renderer()
    try:
        token = resolve_token(args)
        if not token:
            renderer.warn("OpenShield chat: set OPENSHIELD_TOKEN to your API token, or sign in with --login.")
            return 2
        url = check_url(args.url or os.environ.get("OPENSHIELD_API_URL") or DEFAULT_URL)
        client = ChatClient(url, token, args.subscription or os.environ.get("AZURE_SUBSCRIPTION_ID"))
        cfg = client.config()
        if not cfg.get("configured"):
            renderer.warn("The server is reachable but chat is not configured (no AI provider set).")
            return 2
        session = Session(client, renderer, read_line)
        renderer.info(f"Connected to {url} | model: {cfg.get('model')} | provider: {cfg.get('provider')}")
        if args.resume:
            session.resume("" if args.resume == "latest" else args.resume)
        if args.message:
            session.turn(args.message)
            return 0
        try:
            import readline  # noqa: F401, PLC0415  (line editing and history where available)
        except ImportError:
            pass
        return session.repl()
    except ChatError as exc:
        renderer.warn(f"OpenShield chat: {exc}")
        return 2
