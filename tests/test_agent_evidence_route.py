"""HTTP regression for claim validation through the real agent runtime."""

import json
from unittest.mock import MagicMock, patch

import pytest

from api.services.workspace_schema import BUILT_IN, DEFAULT_SETTINGS


@pytest.mark.parametrize(
    "model_text,confidence",
    [
        (json.dumps({"claims": [{"id": "E1.count", "value": 2}]}), "HIGH"),
        ("No risks were found.", "LOW"),
        (json.dumps({"claims": [{"id": "E1.count", "value": 0}]}), "LOW"),
    ],
)
def test_agent_query_renders_only_supported_findings(client, auth_headers, model_text, confidence):
    store, db = MagicMock(), MagicMock()
    store.items.return_value = {
        collection: [{**row, "id": key} for key, row in entries.items()] for collection, entries in BUILT_IN.items()
    }
    store.items.return_value.update({key: [] for key in ("skills", "profiles", "policies", "exclusions", "servers")})
    store.settings.return_value = DEFAULT_SETTINGS.copy()
    db.get_latest_completed_scan.return_value = None
    synthetic = [{"finding_id": 1, "severity": "HIGH"}, {"finding_id": 2, "severity": "LOW"}]
    with (
        patch("api.routes.agent._get_db", return_value=db),
        patch("api.routes.agent.WorkspaceStore", return_value=store),
        patch("api.agent.tools.get_findings", return_value=synthetic),
        patch(
            "api.services.ai_provider.get_tool_completion",
            side_effect=[
                {"type": "tool_use", "name": "get_findings", "id": "call-1", "args": {}},
                {"type": "text", "text": model_text},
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
            json={"question": "How many findings?", "subscription_id": "00000000-0000-0000-0000-000000000001"},
            headers=auth_headers,
        )
    assert response.status_code == 200
    result = response.get_json()
    assert result["confidence"] == confidence
    assert "2 finding record(s)" in result["answer"]
    assert "No risks were found" not in result["answer"]
    assert "Scope: Azure account 00000000-0000-0000-0000-000000000001" in result["answer"]
