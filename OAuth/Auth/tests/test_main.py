import pytest
from app import main as main_mod
from app.db import get_connection
from app.security import decrypt
from fastapi.testclient import TestClient

HEADERS = {"X-User-Id": "1", "X-Session-Id": "session-abc"}


@pytest.fixture
def client():
    with TestClient(main_mod.app) as test_client:
        yield test_client


def test_start_requires_local_session(client):
    assert client.get("/oauth/google/start").status_code == 401


def test_unsupported_provider_returns_404(client):
    assert client.get("/oauth/unknown/start", headers=HEADERS).status_code == 404


def test_full_oauth_pkce_flow_encrypts_tokens(client, monkeypatch):
    def fake_exchange(code, code_verifier):
        assert code == "auth-code-123"
        assert len(code_verifier) >= 43
        return {
            "access_token": "raw-provider-access",
            "refresh_token": "raw-provider-refresh",
            "expires_in": 3600,
            "scope": "openid email",
        }

    monkeypatch.setattr(main_mod, "exchange_code_for_tokens", fake_exchange)

    start = client.get("/oauth/google/start", headers=HEADERS)
    assert start.status_code == 200
    state = start.json()["state"]
    assert "code_challenge_method=S256" in start.json()["authorization_url"]

    cb = client.get(
        "/oauth/google/callback",
        params={"code": "auth-code-123", "state": state},
        headers=HEADERS,
    )
    assert cb.status_code == 200
    assert cb.json()["connected"] is True
    assert "raw-provider-access" not in cb.text

    row = get_connection(1, "google")
    assert row["access_token_enc"] != "raw-provider-access"
    assert decrypt(row["access_token_enc"]) == "raw-provider-access"
    assert decrypt(row["refresh_token_enc"]) == "raw-provider-refresh"

    replay = client.get(
        "/oauth/google/callback",
        params={"code": "auth-code-123", "state": state},
        headers=HEADERS,
    )
    assert replay.status_code == 400

    assert (
        client.get("/oauth/google/status", headers=HEADERS).json()["connected"] is True
    )
    assert client.delete("/oauth/google/disconnect", headers=HEADERS).status_code == 200
    assert (
        client.get("/oauth/google/status", headers=HEADERS).json()["connected"] is False
    )


def test_callback_rejects_wrong_session_binding(client):
    state = client.get("/oauth/google/start", headers=HEADERS).json()["state"]
    other_headers = {"X-User-Id": "1", "X-Session-Id": "different-session"}
    res = client.get(
        "/oauth/google/callback",
        params={"code": "auth-code-123", "state": state},
        headers=other_headers,
    )
    assert res.status_code == 400
