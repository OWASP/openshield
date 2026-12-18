"""AI provider abstraction layer.

Two call styles are supported:

- ``get_completion`` — a single prompt in, a single string out. Backends:
  Anthropic, Groq, Gemini. Used by the legacy non-tool AI routes.
- ``get_tool_completion`` — native tool-use (function calling), used by the
  CSPM agent loop. Backends: Azure OpenAI (default, in-tenant), OpenAI and
  Anthropic (bring-your-own key). Returns a normalized dict that is exactly
  one of ``{"type": "text", ...}`` or ``{"type": "tool_use", ...}``.
"""

import json
import logging
import time

import requests

from api.observability import LLM_PROVIDER_LATENCY_SECONDS

logger = logging.getLogger(__name__)

PROVIDERS = ("anthropic", "groq", "gemini")

# Providers that expose native tool-use. Azure OpenAI is the in-tenant default;
# openai and anthropic let an operator bring their own GPT / Claude key.
TOOL_PROVIDERS = ("azure_openai", "openai", "anthropic")

DEFAULT_MODELS = {
    "anthropic": "claude-3-5-haiku-20241022",
    "groq": "llama-3.1-8b-instant",
    "gemini": "gemini-1.5-flash",
    "openai": "gpt-4o-mini",
}


class ProviderRateLimited(RuntimeError):
    """The provider answered HTTP 429. Callers should back off, not retry at once."""


def get_completion(provider: str, api_key: str, prompt: str, model: str = None) -> str:
    provider = provider.lower().strip()
    if provider not in PROVIDERS:
        raise ValueError(f"Unsupported provider '{provider}'. Choose from: {', '.join(PROVIDERS)}")
    if not api_key or not api_key.strip():
        raise ValueError("api_key is required and cannot be empty")

    resolved_model = model or DEFAULT_MODELS[provider]

    with LLM_PROVIDER_LATENCY_SECONDS.labels(provider=provider).time():
        if provider == "anthropic":
            return _anthropic(api_key, prompt, resolved_model)
        if provider == "groq":
            return _groq(api_key, prompt, resolved_model)
        return _gemini(api_key, prompt, resolved_model)


def _anthropic(api_key: str, prompt: str, model: str) -> str:
    try:
        resp = requests.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": model,
                "max_tokens": 1024,
                "messages": [{"role": "user", "content": prompt}],
            },
            timeout=30,
        )
        if resp.status_code == 401:
            raise ValueError("Invalid Anthropic API key")
        if resp.status_code == 429:
            raise ProviderRateLimited("Anthropic rate limit reached, try again later")
        resp.raise_for_status()
        return resp.json()["content"][0]["text"]
    except (ValueError, RuntimeError):
        raise
    except requests.exceptions.RequestException as exc:
        logger.error("Anthropic request failed: %s", exc)
        raise RuntimeError(f"Anthropic request failed: {exc}") from exc


def _groq(api_key: str, prompt: str, model: str) -> str:
    try:
        resp = requests.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {api_key}",
                "content-type": "application/json",
            },
            json={
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": 1024,
            },
            timeout=30,
        )
        if resp.status_code == 401:
            raise ValueError("Invalid Groq API key")
        if resp.status_code == 429:
            raise ProviderRateLimited("Groq rate limit reached, try again later")
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"]
    except (ValueError, RuntimeError):
        raise
    except requests.exceptions.RequestException as exc:
        logger.error("Groq request failed: %s", exc)
        raise RuntimeError(f"Groq request failed: {exc}") from exc


def _gemini(api_key: str, prompt: str, model: str) -> str:
    try:
        resp = requests.post(
            f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
            headers={"x-goog-api-key": api_key, "content-type": "application/json"},
            json={"contents": [{"parts": [{"text": prompt}]}]},
            timeout=30,
        )
        if resp.status_code == 400 and "API_KEY_INVALID" in resp.text:
            raise ValueError("Invalid Gemini API key")
        if resp.status_code == 429:
            raise ProviderRateLimited("Gemini rate limit reached, try again later")
        resp.raise_for_status()
        return resp.json()["candidates"][0]["content"]["parts"][0]["text"]
    except (ValueError, RuntimeError):
        raise
    except requests.exceptions.RequestException as exc:
        logger.error("Gemini request failed: %s", exc)
        raise RuntimeError(f"Gemini request failed: {exc}") from exc


# ---------------------------------------------------------------------------
# Native tool-use (function calling) for the CSPM agent loop
# ---------------------------------------------------------------------------


def get_tool_completion(
    provider: str,
    api_key: str,
    system: str,
    messages: list,
    tools: list,
    model: str = None,
    *,
    azure_endpoint: str = None,
    azure_deployment: str = None,
    api_version: str = "2024-10-21",
    timeout: float = 30,
) -> dict:
    """Run one native tool-use turn and return a normalized result.

    Returns exactly one of:
        {"type": "text", "text": str}
        {"type": "tool_use", "id": str, "name": str, "args": dict}

    ``messages`` is a list of {"role": "user"|"assistant"|"tool", "content": str}.
    ``tools`` is a list of OpenAI-style function specs
    {"type": "function", "function": {"name", "description", "parameters"}}.
    """
    provider = provider.lower().strip()
    if provider not in TOOL_PROVIDERS:
        raise ValueError(f"Unsupported tool-use provider '{provider}'. Choose from: {', '.join(TOOL_PROVIDERS)}")
    # azure_openai supports Managed Identity (empty api_key); all other providers require a key.
    if provider != "azure_openai" and (not api_key or not api_key.strip()):
        raise ValueError("api_key is required and cannot be empty")

    with LLM_PROVIDER_LATENCY_SECONDS.labels(provider=provider).time():
        if provider == "azure_openai":
            return _azure_openai_tools(
                api_key, system, messages, tools, azure_endpoint, azure_deployment, api_version, timeout
            )
        if provider == "openai":
            return _openai_tools(api_key, system, messages, tools, model or DEFAULT_MODELS["openai"], timeout)
        return _anthropic_tools(api_key, system, messages, tools, model or DEFAULT_MODELS["anthropic"], timeout)


def _normalize_openai_message(message: dict) -> dict:
    """Normalize an OpenAI/Azure chat-completions message into our shape."""
    tool_calls = message.get("tool_calls") or []
    if tool_calls:
        call = tool_calls[0]
        fn = call.get("function", {})
        try:
            args = json.loads(fn.get("arguments") or "{}")
        except (ValueError, TypeError):
            args = {}
        if not isinstance(args, dict):
            args = {}
        return {"type": "tool_use", "id": call.get("id", ""), "name": fn.get("name", ""), "args": args}
    return {"type": "text", "text": message.get("content") or ""}


def _openai_style_payload(system: str, messages: list, tools: list) -> dict:
    payload = {"messages": [{"role": "system", "content": system}, *messages], "max_tokens": 1024}
    if tools:
        payload["tools"] = tools
    return payload


def _azure_openai_tools(api_key, system, messages, tools, endpoint, deployment, api_version, timeout):
    if not endpoint or not deployment:
        raise ValueError("azure_openai requires azure_endpoint and azure_deployment")
    url = f"{endpoint.rstrip('/')}/openai/deployments/{deployment}/chat/completions?api-version={api_version}"
    if api_key and api_key.strip():
        auth_headers = {"api-key": api_key}
    else:
        # No API key: use Managed Identity via DefaultAzureCredential.
        from azure.identity import DefaultAzureCredential  # noqa: PLC0415

        token = DefaultAzureCredential().get_token("https://cognitiveservices.azure.com/.default").token
        auth_headers = {"Authorization": f"Bearer {token}"}
    try:
        resp = requests.post(
            url,
            headers={**auth_headers, "content-type": "application/json"},
            json=_openai_style_payload(system, messages, tools),
            timeout=timeout,
        )
        if resp.status_code == 401:
            raise ValueError("Invalid Azure OpenAI api-key")
        if resp.status_code == 429:
            raise ProviderRateLimited("Azure OpenAI rate limit reached, try again later")
        resp.raise_for_status()
        return _normalize_openai_message(resp.json()["choices"][0]["message"])
    except (ValueError, RuntimeError):
        raise
    except requests.exceptions.RequestException as exc:
        logger.error("Azure OpenAI request failed: %s", exc)
        raise RuntimeError(f"Azure OpenAI request failed: {exc}") from exc


def _openai_tools(api_key, system, messages, tools, model, timeout):
    payload = _openai_style_payload(system, messages, tools)
    payload["model"] = model
    try:
        resp = requests.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "content-type": "application/json"},
            json=payload,
            timeout=timeout,
        )
        if resp.status_code == 401:
            raise ValueError("Invalid OpenAI API key")
        if resp.status_code == 429:
            raise ProviderRateLimited("OpenAI rate limit reached, try again later")
        resp.raise_for_status()
        return _normalize_openai_message(resp.json()["choices"][0]["message"])
    except (ValueError, RuntimeError):
        raise
    except requests.exceptions.RequestException as exc:
        logger.error("OpenAI request failed: %s", exc)
        raise RuntimeError(f"OpenAI request failed: {exc}") from exc


def _anthropic_tools(api_key, system, messages, tools, model, timeout):
    anthropic_tools = [
        {
            "name": t["function"]["name"],
            "description": t["function"].get("description", ""),
            "input_schema": t["function"].get("parameters", {}) or {"type": "object", "properties": {}},
        }
        for t in tools
    ]
    body = {
        "model": model,
        "max_tokens": 1024,
        "system": system,
        "messages": [{"role": m["role"], "content": m["content"]} for m in messages],
    }
    if anthropic_tools:
        body["tools"] = anthropic_tools
    try:
        resp = requests.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json=body,
            timeout=timeout,
        )
        if resp.status_code == 401:
            raise ValueError("Invalid Anthropic API key")
        if resp.status_code == 429:
            raise ProviderRateLimited("Anthropic rate limit reached, try again later")
        resp.raise_for_status()
        blocks = resp.json().get("content", [])
        for block in blocks:
            if block.get("type") == "tool_use":
                args = block.get("input", {})
                return {
                    "type": "tool_use",
                    "id": block.get("id", ""),
                    "name": block.get("name", ""),
                    "args": args if isinstance(args, dict) else {},
                }
        text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
        return {"type": "text", "text": text}
    except (ValueError, RuntimeError):
        raise
    except requests.exceptions.RequestException as exc:
        logger.error("Anthropic request failed: %s", exc)
        raise RuntimeError(f"Anthropic request failed: {exc}") from exc


# ---------------------------------------------------------------------------
# Streaming chat (native multi-turn tool use). Used by api/agent/chat.py.
# ---------------------------------------------------------------------------

ANTHROPIC_CHAT_DEFAULT_MODEL = "claude-sonnet-5-5"
_ANTHROPIC_MESSAGES_URL = "https://api.anthropic.com/v1/messages"


def to_anthropic_tools(tools: list) -> list:
    """Convert OpenAI-style function specs into Anthropic tool definitions."""
    return [
        {
            "name": t["function"]["name"],
            "description": t["function"].get("description", ""),
            "input_schema": t["function"].get("parameters", {}) or {"type": "object", "properties": {}},
        }
        for t in tools
    ]


def parse_anthropic_stream(lines):
    """Turn raw Anthropic SSE lines into normalized events.

    Yields dicts of exactly these shapes:
      {"type": "text", "delta": str}
      {"type": "tool_use", "id": str, "name": str, "args": dict}
      {"type": "ping"}
      {"type": "stop", "stop_reason": str | None, "usage": {"input_tokens": int, "output_tokens": int}}

    Raises RuntimeError on an upstream ``error`` event. Pure function over an
    iterable of lines so it can be tested without a network.
    """
    blocks: dict[int, dict] = {}
    saw_stop = False
    bad_lines = 0
    input_tokens = 0
    output_tokens = 0
    stop_reason = None
    event_name = None

    for raw in lines:
        if raw is None:
            continue
        line = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
        line = line.strip()
        if not line:
            continue
        if line.startswith("event:"):
            event_name = line[6:].strip()
            continue
        if not line.startswith("data:"):
            continue
        try:
            data = json.loads(line[5:].strip())
        except ValueError:
            bad_lines += 1
            continue
        if not isinstance(data, dict):
            continue
        kind = data.get("type") or event_name

        if kind == "message_start":
            usage = (data.get("message") or {}).get("usage") or {}
            input_tokens = int(usage.get("input_tokens", 0) or 0)
            output_tokens = int(usage.get("output_tokens", 0) or 0)
        elif kind == "content_block_start":
            block = data.get("content_block") or {}
            if block.get("type") == "tool_use":
                blocks[data.get("index", 0)] = {
                    "id": block.get("id", ""),
                    "name": block.get("name", ""),
                    "json": "",
                }
        elif kind == "content_block_delta":
            delta = data.get("delta") or {}
            if delta.get("type") == "text_delta":
                text = delta.get("text", "")
                if text:
                    yield {"type": "text", "delta": text}
            elif delta.get("type") == "input_json_delta":
                block = blocks.get(data.get("index", 0))
                if block is not None:
                    block["json"] += delta.get("partial_json", "")
        elif kind == "content_block_stop":
            block = blocks.pop(data.get("index", 0), None)
            if block is not None:
                args_error = False
                try:
                    args = json.loads(block["json"]) if block["json"].strip() else {}
                except ValueError:
                    logger.warning(
                        "Model sent undecodable arguments for tool %r (%d chars)",
                        block["name"],
                        len(block["json"]),
                    )
                    args = {}
                    args_error = True
                if not isinstance(args, dict):
                    args, args_error = {}, True
                yield {
                    "type": "tool_use",
                    "id": block["id"],
                    "name": block["name"],
                    "args": args,
                    "args_error": args_error,
                }
        elif kind == "message_delta":
            stop_reason = (data.get("delta") or {}).get("stop_reason") or stop_reason
            usage = data.get("usage") or {}
            output_tokens = int(usage.get("output_tokens", output_tokens) or output_tokens)
        elif kind == "ping":
            yield {"type": "ping"}
        elif kind == "error":
            err = (data.get("error") or {}).get("type", "unknown")
            raise RuntimeError(f"Anthropic stream error: {err}")
        elif kind == "message_stop":
            saw_stop = True
            break

    if bad_lines:
        logger.warning("Anthropic stream had %d undecodable data lines", bad_lines)
    if not saw_stop:
        # A clean TCP close without message_stop is a cut-off, not a finished reply.
        raise RuntimeError("Anthropic stream ended before message_stop")

    yield {
        "type": "stop",
        "stop_reason": stop_reason,
        "usage": {"input_tokens": input_tokens, "output_tokens": output_tokens},
    }


def stream_anthropic_messages(
    api_key: str,
    system: str,
    messages: list,
    tools: list,
    model: str | None = None,
    max_tokens: int = 2048,
    timeout: tuple = (10, 60),
    *,
    deadline: float | None = None,
):
    """Stream one Anthropic Messages turn as normalized events.

    ``messages`` use Anthropic's native block format, so assistant ``tool_use``
    and user ``tool_result`` blocks round-trip correctly across iterations.
    Closing the generator closes the HTTP connection (this is how a client
    "stop" aborts the model call).
    """
    if not api_key or not api_key.strip():
        raise ValueError("Anthropic API key is required")
    body = {
        "model": model or ANTHROPIC_CHAT_DEFAULT_MODEL,
        "max_tokens": max_tokens,
        "system": system,
        "messages": messages,
        "stream": True,
    }
    anthropic_tools = to_anthropic_tools(tools)
    if anthropic_tools:
        body["tools"] = anthropic_tools
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Anthropic stream deadline elapsed")
        timeout = tuple(min(seconds, remaining) for seconds in timeout)
    try:
        resp = requests.post(
            _ANTHROPIC_MESSAGES_URL,
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json=body,
            stream=True,
            timeout=timeout,
        )
    except requests.exceptions.RequestException as exc:
        logger.error("Anthropic stream request failed: %s", exc)
        raise RuntimeError("Anthropic request failed") from exc
    try:
        if resp.status_code == 401:
            raise ValueError("Invalid Anthropic API key")
        if resp.status_code == 429:
            raise ProviderRateLimited("Anthropic rate limit reached, try again later")
        if resp.status_code >= 400:
            logger.error("Anthropic stream returned HTTP %s", resp.status_code)
            raise RuntimeError(f"Anthropic request failed (HTTP {resp.status_code})")
        # Raw bytes, decoded as UTF-8 by the parser. Do not use decode_unicode=True:
        # requests assumes ISO-8859-1 for text/event-stream with no charset, which
        # garbles every non-ASCII character in the model's reply.
        lines = resp.iter_lines()

        def bounded_lines():
            for line in lines:
                if deadline is not None and time.monotonic() >= deadline:
                    raise TimeoutError("Anthropic stream deadline elapsed")
                yield line

        yield from parse_anthropic_stream(bounded_lines())
    except requests.exceptions.RequestException as exc:
        logger.error("Anthropic stream interrupted: %s", exc)
        raise RuntimeError("Anthropic stream interrupted") from exc
    finally:
        resp.close()
