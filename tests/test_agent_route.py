"""Integration tests for POST /api/agent/query."""

from unittest.mock import MagicMock, patch

from api.services.model_pool import NoModel


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_GOOD_RESULT = {
    "answer": "You have 3 critical findings.",
    "tools_used": ["get_findings"],
    "iterations": 2,
    "confidence": "HIGH",
}


def _mock_db():
    db = MagicMock()
    db.conn = MagicMock()
    return db


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestAgentQueryRoute:
    """Tests for POST /api/agent/query."""

    def _post(self, client, auth_headers, body, env=None):
        env = env or {}
        defaults = {
            "AI_API_KEY": "test-key",
            "AZURE_OPENAI_ENDPOINT": "https://test.openai.azure.com",
            "AZURE_OPENAI_DEPLOYMENT": "test-deployment",
        }
        with patch.dict("os.environ", {**defaults, **env}):
            return client.post("/api/agent/query", json=body, headers=auth_headers)

    # 1. Valid request returns 200 with all expected fields
    def test_valid_request_returns_200(self, client, auth_headers):
        with (
            patch("api.routes.agent.ask", return_value=_GOOD_RESULT),
            patch("api.routes.agent._get_db", return_value=_mock_db()),
        ):
            resp = self._post(
                client,
                auth_headers,
                {"question": "What are my critical findings?", "subscription_id": "sub-001"},
            )
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["answer"] == _GOOD_RESULT["answer"]
        assert data["tools_used"] == _GOOD_RESULT["tools_used"]
        assert data["iterations"] == _GOOD_RESULT["iterations"]
        assert data["confidence"] == _GOOD_RESULT["confidence"]

    # 1b. framework from the body is appended to the question as a hint
    def test_framework_is_appended_as_hint(self, client, auth_headers):
        captured = {}

        def _capture(_store, _db, question, **kwargs):
            captured.update(kwargs, question=question)
            return _GOOD_RESULT

        with (
            patch("api.routes.agent.ask", side_effect=_capture),
            patch("api.routes.agent._get_db", return_value=_mock_db()),
        ):
            resp = self._post(
                client,
                auth_headers,
                {"question": "Am I compliant?", "subscription_id": "sub-001", "framework": "mcsb"},
            )
        assert resp.status_code == 200
        assert "Am I compliant?" in captured["question"]
        assert "mcsb" in captured["question"]
        assert captured["agent_id"] == "main", "without a name, the rules of the main agent apply"

    # 2. Missing question field returns 400
    def test_missing_question_returns_400(self, client, auth_headers):
        with patch.dict("os.environ", {"AI_API_KEY": "test-key"}):
            resp = client.post("/api/agent/query", json={"framework": "mcsb"}, headers=auth_headers)
        assert resp.status_code == 400
        assert resp.get_json()["error"] == "question is required"

    # 3. Empty string question returns 400
    def test_empty_question_returns_400(self, client, auth_headers):
        with patch.dict("os.environ", {"AI_API_KEY": "test-key"}):
            resp = client.post("/api/agent/query", json={"question": "   "}, headers=auth_headers)
        assert resp.status_code == 400
        assert resp.get_json()["error"] == "question is required"

    # 4. Missing AI_API_KEY returns 503 when using a provider that requires a key
    def test_missing_api_key_returns_503(self, client, auth_headers):
        with (
            patch("api.routes.agent.ask", side_effect=NoModel()),
            patch("api.routes.agent._get_db", return_value=_mock_db()),
            patch.dict("os.environ", {"AI_PROVIDER": "openai", "AI_API_KEY": ""}),
        ):
            resp = client.post(
                "/api/agent/query",
                json={"question": "What are my findings?", "subscription_id": "sub-001"},
                headers=auth_headers,
            )
        assert resp.status_code == 503
        assert resp.get_json()["error"] == "AI provider not configured"

    # 5. run_agent raises unexpected exception -> 500
    def test_run_agent_exception_returns_500(self, client, auth_headers):
        with (
            patch("api.routes.agent.ask", side_effect=RuntimeError("boom")),
            patch("api.routes.agent._get_db", return_value=_mock_db()),
            patch.dict(
                "os.environ",
                {
                    "AI_API_KEY": "test-key",
                    "AZURE_OPENAI_ENDPOINT": "https://test.openai.azure.com",
                    "AZURE_OPENAI_DEPLOYMENT": "test-deployment",
                },
            ),
        ):
            resp = client.post(
                "/api/agent/query",
                json={"question": "What are my findings?", "subscription_id": "sub-001"},
                headers=auth_headers,
            )
        assert resp.status_code == 500
        assert resp.get_json()["error"] == "internal server error"

    # 6. Rate limit: 21st request returns 429
    def test_rate_limit_blocks_excess_requests(self, client, auth_headers):
        """21st request within the window must return 429."""
        with (
            patch("api.routes.agent.ask", return_value=_GOOD_RESULT),
            patch("api.routes.agent._get_db", return_value=_mock_db()),
            patch.dict(
                "os.environ",
                {
                    "AI_API_KEY": "test-key",
                    "AZURE_OPENAI_ENDPOINT": "https://test.openai.azure.com",
                    "AZURE_OPENAI_DEPLOYMENT": "test-deployment",
                    "DATABASE_URL": "postgresql://test",
                },
            ),
        ):
            # Patch _check_and_record directly: first 20 return True, then False
            call_count = {"n": 0}

            def fake_check_and_record(key, max_requests, window_seconds):
                call_count["n"] += 1
                return call_count["n"] <= max_requests

            with patch("api.rate_limit._check_and_record", side_effect=fake_check_and_record):
                # Make app non-testing so rate limiter runs
                client.application.config["TESTING"] = False
                try:
                    for _ in range(20):
                        r = client.post(
                            "/api/agent/query",
                            json={"question": "test", "subscription_id": "sub-001"},
                            headers=auth_headers,
                        )
                        assert r.status_code == 200
                    r21 = client.post(
                        "/api/agent/query",
                        json={"question": "test", "subscription_id": "sub-001"},
                        headers=auth_headers,
                    )
                    assert r21.status_code == 429
                finally:
                    client.application.config["TESTING"] = True

    # 7. tenant_id comes from JWT (g.user), not from request body
    def test_tenant_from_jwt_not_body(self, app_no_tenant_inject):
        """Agent route must reject when tenant is empty (shared_secret mode returns tenant=None)."""
        import time
        import jwt

        # Read the secret from the app's config so this test uses the same value
        # that the fixture injected. Importing from tests.conftest would trigger a
        # second module load and produce a different _TEST_JWT_SECRET.
        test_secret = app_no_tenant_inject.config["JWT_SECRET"]

        # Build a token (shared_secret mode always resolves tenant=None in auth.py)
        payload = {
            "sub": "test-user",
            "role": "admin",
            "iat": int(time.time()),
            "exp": int(time.time()) + 3600,
        }
        token = jwt.encode(payload, test_secret, algorithm="HS256")
        no_tenant_headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

        client = app_no_tenant_inject.test_client()
        with patch.dict(
            "os.environ",
            {
                "AI_API_KEY": "test-key",
                "AZURE_OPENAI_ENDPOINT": "https://test.openai.azure.com",
                "AZURE_OPENAI_DEPLOYMENT": "test-deployment",
            },
        ):
            resp = client.post(
                "/api/agent/query",
                json={
                    "question": "What are my findings?",
                    "subscription_id": "sub-001",
                    "tenant_id": "attacker-tenant",
                },
                headers=no_tenant_headers,
            )
        assert resp.status_code == 403
        assert "tenant" in resp.get_json()["error"]


def test_api_confidence_reflects_missing_scan_evidence(client, auth_headers):
    """Exercise the actual route and agent runtime with a synthetic tool/model."""
    from api.services.workspace_schema import BUILT_IN, DEFAULT_SETTINGS

    store = MagicMock()
    store.items.return_value = {
        collection: [{**row, "id": key} for key, row in entries.items()] for collection, entries in BUILT_IN.items()
    }
    store.items.return_value.update({key: [] for key in ("skills", "profiles", "policies", "exclusions", "servers")})
    store.settings.return_value = DEFAULT_SETTINGS.copy()
    db = _mock_db()
    db.get_latest_completed_scan.return_value = None
    with (
        patch("api.routes.agent._get_db", return_value=db),
        patch("api.routes.agent.WorkspaceStore", return_value=store),
        patch("api.agent.tools.get_findings", return_value={"status": "no_completed_scan"}),
        patch(
            "api.services.ai_provider.get_tool_completion",
            side_effect=[
                {"type": "tool_use", "name": "get_findings", "id": "call-1", "args": {}},
                {"type": "text", "text": "No completed scan is available."},
            ],
        ),
        patch.dict(
            "os.environ",
            {
                "AI_PROVIDER": "azure_openai",
                "AI_API_KEY": "test-key",
                "AZURE_OPENAI_ENDPOINT": "https://test.openai.azure.com",
                "AZURE_OPENAI_DEPLOYMENT": "test-deployment",
            },
        ),
    ):
        response = client.post(
            "/api/agent/query",
            json={"question": "What are the findings?", "subscription_id": "00000000-0000-0000-0000-000000000001"},
            headers=auth_headers,
        )
    assert response.status_code == 200
    assert response.get_json()["tools_used"] == ["get_findings"]
    assert response.get_json()["confidence"] == "LOW"
