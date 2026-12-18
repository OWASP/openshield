"""Live Claude smoke tests for the streaming provider.

Opt in with ANTHROPIC_API_KEY set and RUN_LIVE_AI_TESTS=1. Costs a fraction of
a cent per run. Never runs in CI.
"""

import os

import pytest

from api.services import ai_provider

pytestmark = pytest.mark.skipif(
    not (os.environ.get("ANTHROPIC_API_KEY") and os.environ.get("RUN_LIVE_AI_TESTS") == "1"),
    reason="set ANTHROPIC_API_KEY and RUN_LIVE_AI_TESTS=1 to run live Claude tests",
)

_MODEL = os.environ.get("AI_MODEL") or ai_provider.ANTHROPIC_CHAT_DEFAULT_MODEL


def test_live_streaming_text_and_usage():
    events = list(
        ai_provider.stream_anthropic_messages(
            os.environ["ANTHROPIC_API_KEY"],
            "Reply with exactly one word.",
            [{"role": "user", "content": "Say pong."}],
            [],
            _MODEL,
            max_tokens=32,
        )
    )
    text = "".join(e["delta"] for e in events if e["type"] == "text")
    assert "pong" in text.lower()
    stop = events[-1]
    assert stop["type"] == "stop" and stop["usage"]["input_tokens"] > 0 and stop["usage"]["output_tokens"] > 0


def test_live_tool_use_round_trip_through_the_chat_loop():
    from api.agent.chat import AnthropicBackend, ChatRun

    calls = []

    def dispatch(name, args):
        calls.append(name)
        return {"score": 42}

    run = ChatRun(
        AnthropicBackend(os.environ["ANTHROPIC_API_KEY"], _MODEL),
        dispatch,
        [],
        "What is my overall security score? Use your tools.",
    )
    events = list(run.events())
    assert events[-1]["event"] == "done", events[-1]
    assert "get_score" in calls
    assert "42" in run.text
