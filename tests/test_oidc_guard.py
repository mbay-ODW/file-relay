"""Token-Bindung: nur Tokens der erlaubten OIDC-Clients kommen an /mcp durch."""

import dataclasses

import httpx
import pytest
from starlette.testclient import TestClient

from file_relay.app import create_app
from file_relay.config import Config
from file_relay.oidc_guard import (
    allowed_client_ids,
    check_introspection,
    looks_like_non_access_token,
)

OWN = frozenset({"own-mcp"})
STATIC_KEY = "static-key-for-tests"


def test_default_is_own_client_only():
    assert allowed_client_ids("own-mcp") == OWN
    assert allowed_client_ids("own-mcp", " ") == OWN


def test_explicit_list_replaces_default():
    assert allowed_client_ids("own-mcp", "a, b,,") == frozenset({"a", "b"})


@pytest.mark.parametrize(
    "data",
    [
        {"active": True, "client_id": "other-app"},  # foreign client
        {"active": True},  # field missing
        {"active": True, "client_id": ""},
        {"active": True, "client_id": ["own-mcp"]},  # wrong type
        {"active": False, "client_id": "own-mcp"},
        {"active": "true", "client_id": "own-mcp"},  # not a real boolean
        {"active": True, "client_id": "own-mcp", "token_use": "refresh_token"},
        ["active"],
        None,
    ],
)
def test_denied(data):
    ok, _ = check_introspection(data, OWN)
    assert ok is False


def test_own_client_accepted():
    assert check_introspection({"active": True, "client_id": "own-mcp"}, OWN) == (True, "ok")
    ok, _ = check_introspection(
        {"active": True, "client_id": "own-mcp", "token_use": "access_token"}, OWN
    )
    assert ok is True


def test_empty_allow_list_denies():
    ok, _ = check_introspection({"active": True, "client_id": "own-mcp"}, frozenset())
    assert ok is False


def test_refresh_token_prefix():
    assert looks_like_non_access_token("authelia_rt_abc")
    assert not looks_like_non_access_token("authelia_at_abc")


# --- wiring: the HTTP gate really uses the check -------------------------------


@pytest.fixture
def cfg(monkeypatch, tmp_path):
    monkeypatch.setenv("RELAY_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("MCP_API_KEY", STATIC_KEY)
    monkeypatch.setenv("OIDC_INTROSPECTION_URL", "https://issuer.example/introspect")
    monkeypatch.setenv("OIDC_CLIENT_ID", "own-mcp")
    monkeypatch.setenv("OIDC_CLIENT_SECRET", "s3cret")
    monkeypatch.delenv("OIDC_ALLOWED_CLIENT_IDS", raising=False)
    return Config.from_env()


def _fake_issuer(monkeypatch, responses, seen):
    async def post(self, url, data=None, auth=None, timeout=None, **kw):
        seen.append(dict(data))
        status, body = responses[data["token"]]
        return httpx.Response(status, json=body, request=httpx.Request("POST", url))

    monkeypatch.setattr(httpx.AsyncClient, "post", post)


RESPONSES = {
    "tok-own": (200, {"active": True, "client_id": "own-mcp"}),
    "tok-foreign": (200, {"active": True, "client_id": "photo-app"}),
    "tok-nofield": (200, {"active": True}),
    "tok-inactive": (200, {"active": False}),
    "tok-error": (500, {"active": True, "client_id": "own-mcp"}),
}

INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-03-26",
        "capabilities": {},
        "clientInfo": {"name": "t", "version": "1"},
    },
}
HEADERS = {"Accept": "application/json, text/event-stream"}


def _call(client, token, path="/mcp"):
    return client.post(path, json=INIT, headers={**HEADERS, "Authorization": f"Bearer {token}"})


@pytest.mark.parametrize("path", ["/mcp", "/sse"])
def test_http_gate(cfg, monkeypatch, path):
    seen: list[dict] = []
    _fake_issuer(monkeypatch, RESPONSES, seen)
    with TestClient(create_app(cfg)) as client:
        assert _call(client, "tok-own", path).status_code == 200
        assert _call(client, STATIC_KEY, path).status_code == 200
        for bad in ("tok-foreign", "tok-nofield", "tok-inactive", "tok-error"):
            assert _call(client, bad, path).status_code == 401, bad
        # refresh tokens never reach the issuer
        before = len(seen)
        assert _call(client, "authelia_rt_xyz", path).status_code == 401
        assert len(seen) == before
        assert client.post(path, json=INIT, headers=HEADERS).status_code == 401
    assert all(d.get("token_type_hint") == "access_token" for d in seen)


def test_empty_static_key_uses_oidc_only(cfg, monkeypatch):
    _fake_issuer(monkeypatch, {**RESPONSES, "": (200, {"active": False})}, [])
    with TestClient(create_app(dataclasses.replace(cfg, mcp_api_key=""))) as client:
        assert client.post("/mcp", json=INIT, headers=HEADERS).status_code == 401
        empty = {**HEADERS, "Authorization": "Bearer "}
        assert client.post("/mcp", json=INIT, headers=empty).status_code == 401
        assert _call(client, "tok-own").status_code == 200
        assert _call(client, "tok-foreign").status_code == 401


def test_env_list_replaces_default(cfg, monkeypatch):
    monkeypatch.setenv("OIDC_ALLOWED_CLIENT_IDS", "photo-app")
    _fake_issuer(monkeypatch, RESPONSES, [])
    with TestClient(create_app(Config.from_env())) as client:
        assert _call(client, "tok-foreign").status_code == 200
        assert _call(client, "tok-own").status_code == 401


@pytest.mark.parametrize(
    "missing", ["oidc_introspection_url", "oidc_client_id", "oidc_client_secret"]
)
def test_refuses_to_start_without_auth(cfg, missing):
    with pytest.raises(RuntimeError):
        create_app(dataclasses.replace(cfg, mcp_api_key="", **{missing: ""}))
