"""The single-address install: console, API and sign-in tokens together."""

from pathlib import Path
import secrets

import pytest
import yaml

from api import token as token_command
from api.app import create_app

ROOT = Path(__file__).resolve().parents[1]
SIGNING_KEY = secrets.token_hex(32)


@pytest.fixture()
def client(tmp_path, monkeypatch):
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text("<title>OpenShield</title>")
    (tmp_path / "favicon.svg").write_text("<svg/>")
    (tmp_path / "assets" / "app-1.js").write_text("1")
    monkeypatch.setenv("OPENSHIELD_UI_DIR", str(tmp_path))
    monkeypatch.setenv("OPENSHIELD_AUTH_MODE", "shared_secret")
    monkeypatch.setenv("JWT_SECRET", SIGNING_KEY)
    for name in ("JWT_ISSUER", "JWT_AUDIENCE"):
        monkeypatch.delenv(name, raising=False)
    return create_app().test_client()


@pytest.mark.parametrize("path", ["/", "/dashboard", "/function/tasks/detail?run=1", "/preview/dashboard"])
def test_console_routes_open_the_console(client, path):
    response = client.get(path)
    assert response.status_code == 200 and b"OpenShield" in response.data
    assert response.headers["Cache-Control"] == "no-cache"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]


def test_assets_are_cached_and_a_missing_one_is_not_html(client):
    assert "immutable" in client.get("/assets/app-1.js").headers["Cache-Control"]
    assert client.get("/assets/old.js").status_code == 404
    assert client.get("/favicon.svg").data == b"<svg/>"


@pytest.mark.parametrize("path", ["/api", "/api/findings", "/api/unknown", "/assets/../../secret"])
def test_serving_the_console_does_not_open_the_api_or_the_disk(client, path):
    response = client.get(path)
    assert response.status_code in (401, 404) and b"<title>" not in response.data


def test_a_path_that_climbs_into_the_api_gets_the_console_not_data(client):
    assert b"<title>OpenShield</title>" in client.get("/x/../api/findings").data


def test_probes_still_work_and_writes_still_need_a_token(client):
    assert client.get("/health").get_json() == {"status": "ok"}
    assert client.post("/dashboard").status_code == 401


def test_a_missing_build_stops_startup(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENSHIELD_UI_DIR", str(tmp_path / "none"))
    with pytest.raises(RuntimeError, match="built console"):
        create_app()


def test_an_issued_token_names_the_deployment_tenant_so_chat_accepts_it(client, monkeypatch, capsys):
    monkeypatch.setenv("AZURE_TENANT_ID", "Tenant-1")
    monkeypatch.delenv("OPENSHIELD_TENANT_ID", raising=False)
    monkeypatch.setenv("AI_PROVIDER", "openai")
    monkeypatch.setenv("AI_API_KEY", "unused")
    monkeypatch.delenv("AZURE_SUBSCRIPTION_ID", raising=False)
    token_command.main(["--name", "Ada", "--role", "viewer"])
    headers = {"Authorization": f"Bearer {capsys.readouterr().out.strip()}"}
    response = client.post("/api/agent/query", json={"question": "Any open findings?"}, headers=headers)
    assert (response.status_code, response.get_json()["error"]) == (400, "subscription_id is required")


def test_the_token_command_signs_in_with_the_chosen_role(client, capsys):
    assert token_command.main(["--name", "Ada", "--role", "viewer", "--account", "contabo:c-1"]) == 0
    headers = {"Authorization": f"Bearer {capsys.readouterr().out.strip()}"}
    assert client.post("/api/scans/trigger", json={}, headers=headers).status_code == 403
    assert client.get("/api/unknown", headers=headers).status_code == 404


@pytest.mark.parametrize(
    "args, env",
    [
        (["--name", "Ada", "--role", "owner"], {}),
        (["--name", " ", "--role", "admin"], {}),
        (["--name", "Ada", "--role", "admin", "--hours", "0"], {}),
        (["--name", "Ada", "--role", "admin", "--hours", "1000"], {}),
        (["--name", "Ada", "--role", "admin", "--account", "aws:1"], {}),
        (["--name", "Ada", "--role", "admin"], {"JWT_SECRET": "short"}),
        (["--name", "Ada", "--role", "admin"], {"OPENSHIELD_AUTH_MODE": "oidc"}),
    ],
)
def test_the_token_command_refuses_unsafe_requests(client, monkeypatch, args, env):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(SystemExit) as stopped:
        token_command.main(args)
    assert stopped.value.code == 2


def test_the_production_install_has_no_default_secrets_or_public_database():
    compose = yaml.safe_load((ROOT / "deploy" / "compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]
    assert set(services) == {"db", "api", "worker", "proxy"}
    assert [name for name, service in services.items() if "ports" in service] == ["proxy"]
    assert services["db"]["environment"]["POSTGRES_PASSWORD"].startswith("${POSTGRES_PASSWORD:?")
    assert services["api"]["environment"]["OPENSHIELD_ENV"] == "production"
    # An install without Azure still needs a label, or finding history fails.
    assert services["worker"]["environment"]["OPENSHIELD_TENANT_ID"].endswith(":-local}}")
    assert services["worker"]["environment"]["DATABASE_URL"] == services["api"]["environment"]["DATABASE_URL"]
    example = (ROOT / "deploy" / "env.example").read_text(encoding="utf-8")
    assert "AZURE_CLIENT_SECRET=\n" in example
