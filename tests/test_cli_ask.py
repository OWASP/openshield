"""Tests for the `openshield ask` CLI command."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_GOOD_RESPONSE = {
    "answer": "You have 3 critical findings.",
    "tools_used": ["get_findings", "explain_finding"],
    "iterations": 2,
    "confidence": "HIGH",
}


def _mock_response(status_code: int, json_body: dict) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = json_body
    resp.text = str(json_body)
    return resp


def _run_cli(*args: str, env: dict | None = None) -> tuple[int, str, str]:
    """Run the CLI with the given argv and return (exit_code, stdout, stderr)."""
    import io
    from openshield.cli import main

    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()

    with patch("sys.stdout", stdout_buf), patch("sys.stderr", stderr_buf):
        exit_code = main(list(args))

    return exit_code, stdout_buf.getvalue(), stderr_buf.getvalue()


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestAskCommand:
    """Tests for `openshield ask`."""

    def test_successful_response_prints_answer_and_metadata(self):
        """A 200 response prints the answer then a metadata line."""
        mock_resp = _mock_response(200, _GOOD_RESPONSE)

        with (
            patch("requests.post", return_value=mock_resp) as mock_post,
            patch.dict("os.environ", {"OPENSHIELD_TOKEN": "test-token"}, clear=False),
        ):
            exit_code, stdout, stderr = _run_cli(
                "ask",
                "What are my critical findings?",
                "--subscription",
                "00000000-0000-0000-0000-000000000001",
            )

        assert exit_code == 0
        assert "You have 3 critical findings." in stdout
        assert "[tools used:" in stdout
        assert "get_findings" in stdout
        assert "confidence: HIGH" in stdout
        assert "iterations: 2" in stdout
        # No live HTTP call — mock was used
        mock_post.assert_called_once()
        call_kwargs = mock_post.call_args
        assert "/api/agent/query" in call_kwargs[0][0]
        body = call_kwargs[1]["json"]
        assert body["question"] == "What are my critical findings?"
        assert body["subscription_id"] == "00000000-0000-0000-0000-000000000001"

    def test_api_error_prints_error_and_exits_1(self):
        """A 4xx response prints the error field and exits with code 1."""
        mock_resp = _mock_response(403, {"error": "Subscription not authorized"})

        with (
            patch("requests.post", return_value=mock_resp),
            patch.dict("os.environ", {"OPENSHIELD_TOKEN": "test-token"}, clear=False),
        ):
            exit_code, stdout, stderr = _run_cli(
                "ask",
                "What are my critical findings?",
                "--subscription",
                "00000000-0000-0000-0000-000000000001",
            )

        assert exit_code == 1
        assert "Subscription not authorized" in stderr

    def test_missing_subscription_exits_before_http_call(self):
        """When subscription is absent (no arg, no env var), exit 1 without HTTP."""
        # Ensure AZURE_SUBSCRIPTION_ID is not set
        with patch("requests.post") as mock_post, patch.dict("os.environ", {}, clear=True):
            # Also clear OPENSHIELD_TOKEN to isolate; provide token via arg
            exit_code, stdout, stderr = _run_cli(
                "ask",
                "What are my critical findings?",
                "--token",
                "test-token",
            )

        assert exit_code == 1
        assert "subscription" in stderr.lower()
        mock_post.assert_not_called()

    def test_missing_token_exits_before_http_call(self):
        """When token is absent (no arg, no env var), exit 1 without HTTP."""
        with patch("requests.post") as mock_post, patch.dict("os.environ", {}, clear=True):
            exit_code, stdout, stderr = _run_cli(
                "ask",
                "What are my critical findings?",
                "--subscription",
                "00000000-0000-0000-0000-000000000001",
            )

        assert exit_code == 1
        assert "token" in stderr.lower()
        mock_post.assert_not_called()

    def test_connection_error_exits_1_with_friendly_message(self):
        """A connection error prints a friendly message and exits with code 1."""
        import requests as req_lib

        with (
            patch("requests.post", side_effect=req_lib.ConnectionError("refused")),
            patch.dict("os.environ", {"OPENSHIELD_TOKEN": "test-token"}, clear=False),
        ):
            exit_code, stdout, stderr = _run_cli(
                "ask",
                "What are my critical findings?",
                "--subscription",
                "00000000-0000-0000-0000-000000000001",
            )

        assert exit_code == 1
        assert "connect" in stderr.lower()

    def test_framework_flag_included_in_request_body(self):
        """When --framework is supplied, it is sent in the request body."""
        mock_resp = _mock_response(200, {**_GOOD_RESPONSE})

        with (
            patch("requests.post", return_value=mock_resp) as mock_post,
            patch.dict("os.environ", {"OPENSHIELD_TOKEN": "test-token"}, clear=False),
        ):
            exit_code, stdout, stderr = _run_cli(
                "ask",
                "What is my MCSB compliance score?",
                "--subscription",
                "00000000-0000-0000-0000-000000000001",
                "--framework",
                "mcsb",
            )

        assert exit_code == 0
        body = mock_post.call_args[1]["json"]
        assert body.get("framework") == "mcsb"


_SUB = "00000000-0000-0000-0000-000000000001"


def _ask(*extra: str, env: dict | None = None, response=None, raises=None):
    mock_resp = response or _mock_response(200, _GOOD_RESPONSE)
    patched = patch("requests.post", side_effect=raises) if raises else patch("requests.post", return_value=mock_resp)
    environ = {"OPENSHIELD_TOKEN": "test-token", **(env or {})}
    with patched as mock_post, patch.dict("os.environ", environ, clear=True):
        result = _run_cli("ask", "q?", "--subscription", _SUB, *extra)
    return (*result, mock_post)


class TestAskHardening:
    def test_remote_plain_http_is_refused_without_sending_the_token(self):
        code, _, err, mock_post = _ask("--url", "http://openshield.example.com")
        assert code == 1 and "plain http" in err
        mock_post.assert_not_called()

    def test_plain_http_to_a_remote_host_can_be_allowed_explicitly(self):
        code, *_ = _ask("--url", "http://10.0.0.5:5000", env={"OPENSHIELD_ALLOW_INSECURE": "1"})
        assert code == 0

    def test_loopback_http_and_https_are_allowed_and_trailing_slash_is_trimmed(self):
        for url in ("http://localhost:5000/", "http://127.0.0.1:5000", "https://openshield.example.com/"):
            code, _, _, mock_post = _ask("--url", url)
            assert code == 0
            assert "//api" not in mock_post.call_args[0][0].split("://", 1)[1]

    def test_non_http_scheme_is_rejected(self):
        code, _, err, mock_post = _ask("--url", "file:///etc/passwd")
        assert code == 1 and "http(s)" in err
        mock_post.assert_not_called()

    def test_non_uuid_subscription_is_rejected_locally(self):
        with patch("requests.post") as mock_post, patch.dict("os.environ", {"OPENSHIELD_TOKEN": "t"}, clear=True):
            code, _, err = _run_cli("ask", "q?", "--subscription", "not-a-uuid")
        assert code == 1 and "UUID" in err
        mock_post.assert_not_called()

    def test_non_json_200_is_a_clean_error_not_a_traceback(self):
        resp = MagicMock(status_code=200, text="<html>portal</html>")
        resp.json.side_effect = ValueError("no json")
        code, _, err, _ = _ask(response=resp)
        assert code == 1 and "unexpected response" in err

    def test_non_dict_json_200_is_a_clean_error(self):
        code, _, err, _ = _ask(response=_mock_response(200, ["not", "a", "dict"]))
        assert code == 1 and "unexpected response" in err

    def test_terminal_escape_sequences_in_the_answer_never_reach_the_screen(self):
        evil = dict(_GOOD_RESPONSE, answer="ok\x1b]0;pwned\x07\x1b[31mred‮", tools_used=["a\x1bb"])
        code, out, _, _ = _ask(response=_mock_response(200, evil))
        assert code == 0
        assert "\x1b" not in out and "\x07" not in out and "‮" not in out
        assert "ok" in out and "red" in out

    def test_error_text_is_sanitised_and_truncated(self):
        resp = _mock_response(502, {"error": "\x1b[2J" + "x" * 5000})
        code, _, err, _ = _ask(response=resp)
        assert code == 1 and "\x1b" not in err and len(err) < 700

    def test_connection_error_does_not_echo_exception_details(self):
        import requests

        code, _, err, _ = _ask(raises=requests.exceptions.ConnectionError("https://u:secret@host"))
        assert code == 1 and "secret" not in err
