"""Tests for api.services.ai_provider (SEC-003: Gemini key must not leak via URL)."""

from unittest.mock import MagicMock, patch

import pytest

from api.services import ai_provider


def _openai_chat_response(text: str) -> MagicMock:
    resp = MagicMock()
    resp.status_code = 200
    resp.json.return_value = {"choices": [{"message": {"content": text}}]}
    return resp


def test_openai_and_xai_are_supported_providers():
    assert "openai" in ai_provider.PROVIDERS
    assert "xai" in ai_provider.PROVIDERS
    assert ai_provider.DEFAULT_MODELS["openai"]
    assert ai_provider.DEFAULT_MODELS["xai"]


@patch("api.services.ai_provider.requests.post")
def test_openai_posts_to_openai_endpoint_with_bearer_auth(mock_post):
    mock_post.return_value = _openai_chat_response("openai answer")

    result = ai_provider.get_completion("openai", "sk-openai-secret", "prompt")

    assert result == "openai answer"
    args, kwargs = mock_post.call_args
    url = args[0] if args else kwargs.get("url", "")
    assert url == "https://api.openai.com/v1/chat/completions"
    assert kwargs["headers"]["Authorization"] == "Bearer sk-openai-secret"
    assert "sk-openai-secret" not in url


@patch("api.services.ai_provider.requests.post")
def test_xai_posts_to_xai_endpoint_with_bearer_auth(mock_post):
    mock_post.return_value = _openai_chat_response("grok answer")

    result = ai_provider.get_completion("xai", "xai-secret", "prompt")

    assert result == "grok answer"
    args, kwargs = mock_post.call_args
    url = args[0] if args else kwargs.get("url", "")
    assert url == "https://api.x.ai/v1/chat/completions"
    assert kwargs["headers"]["Authorization"] == "Bearer xai-secret"


@patch("api.services.ai_provider.requests.post")
def test_openai_invalid_key_raises_value_error(mock_post):
    resp = MagicMock()
    resp.status_code = 401
    mock_post.return_value = resp

    with pytest.raises(ValueError):
        ai_provider.get_completion("openai", "bad-key", "prompt")


@patch("api.services.ai_provider.requests.post")
def test_xai_rate_limit_raises_runtime_error(mock_post):
    resp = MagicMock()
    resp.status_code = 429
    mock_post.return_value = resp

    with pytest.raises(RuntimeError):
        ai_provider.get_completion("xai", "xai-secret", "prompt")


@patch("api.services.ai_provider.requests.post")
def test_gemini_api_key_sent_via_header_not_query_param(mock_post):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"candidates": [{"content": {"parts": [{"text": "ok"}]}}]}
    mock_post.return_value = mock_resp

    result = ai_provider.get_completion("gemini", "top-secret-key", "prompt")

    assert result == "ok"
    args, kwargs = mock_post.call_args
    url = args[0] if args else kwargs.get("url", "")
    assert "top-secret-key" not in url
    assert "params" not in kwargs or "key" not in (kwargs.get("params") or {})
    assert kwargs["headers"]["x-goog-api-key"] == "top-secret-key"


@pytest.mark.parametrize(
    "provider,url,limit_key,other_key",
    [
        ("openai", "https://api.openai.com/v1/chat/completions", "max_completion_tokens", "max_tokens"),
        ("xai", "https://api.x.ai/v1/chat/completions", "max_tokens", "max_completion_tokens"),
        ("groq", "https://api.groq.com/openai/v1/chat/completions", "max_tokens", "max_completion_tokens"),
    ],
)
@patch("api.services.ai_provider.requests.post")
def test_each_openai_compatible_provider_uses_its_endpoint_and_token_limit_key(
    mock_post, provider, url, limit_key, other_key
):
    mock_post.return_value = _openai_chat_response("ok")
    ai_provider.get_completion(provider, "key", "prompt")
    args, kwargs = mock_post.call_args
    assert (args[0] if args else kwargs["url"]) == url
    assert kwargs["json"][limit_key] == 1024
    assert other_key not in kwargs["json"]


def test_every_listed_provider_has_a_backend_and_a_default_model():
    # A provider added to PROVIDERS without a backend would be a KeyError (HTTP 500).
    assert set(ai_provider.PROVIDERS) == {"anthropic", "gemini"} | set(ai_provider._OPENAI_COMPATIBLE)
    assert set(ai_provider.PROVIDERS) <= set(ai_provider.DEFAULT_MODELS)
