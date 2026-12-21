import pytest
from app import main as main_mod
from app.db import get_connection, get_oidc_identity
from app.security import decrypt
from fastapi.testclient import TestClient

HEADERS = {"X-User-Id": "1", "X-Session-Id": "session-abc"}
OTHER_USER_HEADERS = {"X-User-Id": "2", "X-Session-Id": "session-xyz"}


@pytest.fixture
def client():
    with TestClient(main_mod.app) as test_client:
        yield test_client


def mock_oidc_provider(monkeypatch, subject="google-sub-1"):
    def fake_exchange(code, code_verifier):
        assert code == "auth-code-123"
        assert len(code_verifier) >= 43
        return {
            "access_token": "raw-provider-access",
            "refresh_token": "raw-provider-refresh",
            "id_token": "fake-id-token",
            "expires_in": 3600,
            "scope": "openid email",
        }

    def fake_verify(id_token, expected_nonce_hash, issuer, client_id, jwks_url=None):
        assert id_token == "fake-id-token"
        assert len(expected_nonce_hash) == 64
        return {
            "iss": issuer,
            "sub": subject,
            "email": "alice@example.com",
            "email_verified": True,
        }

    monkeypatch.setattr(main_mod, "exchange_code_for_tokens", fake_exchange)
    monkeypatch.setattr(main_mod, "verify_id_token", fake_verify)


def test_start_requires_local_session(client):
    assert client.get("/oauth/google/start").status_code == 401


def test_unsupported_provider_returns_404(client):
    assert client.get("/oauth/unknown/start", headers=HEADERS).status_code == 404


def test_full_oauth_oidc_flow_encrypts_tokens_and_links_identity(client, monkeypatch):
    mock_oidc_provider(monkeypatch)

    start = client.get("/oauth/google/start", headers=HEADERS)
    assert start.status_code == 200
    data = start.json()
    state = data["state"]
    assert "code_challenge_method=S256" in data["authorization_url"]
    assert "nonce=" in data["authorization_url"]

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

    identity = get_oidc_identity("https://accounts.google.com", "google-sub-1")
    assert identity is not None
    assert identity["user_id"] == 1

    # Replay same state fails
    replay = client.get(
        "/oauth/google/callback",
        params={"code": "auth-code-123", "state": state},
        headers=HEADERS,
    )
    assert replay.status_code == 400

    # Another user cannot link the same (issuer, subject)
    start_other = client.get("/oauth/google/start", headers=OTHER_USER_HEADERS)
    hijack = client.get(
        "/oauth/google/callback",
        params={"code": "auth-code-123", "state": start_other.json()["state"]},
        headers=OTHER_USER_HEADERS,
    )
    assert hijack.status_code == 409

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
