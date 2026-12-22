import pytest
from app.auth.security import (
    csrf_for,
    digest,
    email_address,
    generate_pkce,
    generate_token,
    hash_password,
    validate_password,
    validate_token,
    verify_csrf,
    verify_password,
)
from app.config import get_cookie_name, validate_settings
from app.main import app
from fastapi.testclient import TestClient

from tests.conftest import make_dummy_pool

SETTINGS = {
    "database_url": "postgresql://unused",
    "origin": "http://localhost:8000",
    "environment": "development",
    "smtp_host": "mailpit",
    "smtp_port": 1025,
    "smtp_mode": "plain",
    "smtp_user": "",
    "smtp_password": "",
    "mail_from": "notes@example.test",
}
HEADERS = {"Origin": SETTINGS["origin"], "Content-Type": "application/json"}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr("app.main.db.make_pool", make_dummy_pool)
    with TestClient(app, base_url=SETTINGS["origin"]) as test_client:
        yield test_client


def test_hash_and_verify():
    encoded = hash_password("correct horse battery staple")
    assert encoded.startswith("$argon2id$")
    assert verify_password("correct horse battery staple", encoded)
    assert not verify_password("wrong password", encoded)
    assert encoded != hash_password("correct horse battery staple")


def test_token_and_csrf():
    token = generate_token()
    assert validate_token(token)
    assert not validate_token("fake")
    assert len(digest(token)) == 64
    assert token != digest(token)
    assert digest(token) != csrf_for(token)
    assert verify_csrf(token, csrf_for(token))
    assert not verify_csrf(generate_token(), csrf_for(token))
    assert not verify_csrf(token, None)


def test_input_policy():
    assert email_address("  User@Example.COM ") == "user@example.com"
    for email in ["not-an-email", "a..b@example.com", "a@-example.com"]:
        with pytest.raises(ValueError):
            email_address(email)
    with pytest.raises(ValueError):
        validate_password("1234567")
    assert validate_password("12345678") == "12345678"
    assert (
        validate_password("correct horse battery staple")
        == "correct horse battery staple"
    )


def test_production_fails_closed():
    with pytest.raises(ValueError):
        validate_settings({**SETTINGS, "environment": "production"})

    production = {
        **SETTINGS,
        "environment": "production",
        "origin": "https://notes.example.com",
        "smtp_mode": "starttls",
        "smtp_user": "app",
        "smtp_password": "secret",
        "mail_from": "app@example.com",
    }
    validate_settings(production)
    assert get_cookie_name(production) == "__Host-session"

    with pytest.raises(ValueError):
        validate_settings({**production, "smtp_mode": "plain"})


def test_home_and_security_headers(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "SecureNotes" in response.text
    assert "no-store" in response.headers["cache-control"]
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert client.get("/app.js").status_code == 200
    assert client.get("/style.css").status_code == 200


def test_missing_or_wrong_origin(client):
    for headers in [
        {"Content-Type": "application/json"},
        {**HEADERS, "Origin": "https://evil.example"},
    ]:
        result = client.post("/api/auth/login", json={}, headers=headers)
        assert result.status_code == 403


def test_non_json(client):
    result = client.post(
        "/api/auth/login",
        data={"email": "a@example.com"},
        headers={"Origin": SETTINGS["origin"]},
    )
    assert result.status_code == 415


def test_oversized_body(client):
    result = client.post(
        "/api/auth/login",
        content=b"x" * 32769,
        headers=HEADERS,
    )
    assert result.status_code == 413


def test_untrusted_host(client):
    res = client.get("/", headers={"Host": "evil.example"})
    assert res.status_code == 400


def test_validation_does_not_echo_secrets(client):
    value = "DO-NOT-ECHO-THIS-PASSWORD"
    result = client.post(
        "/api/auth/login",
        json={"email": "bad", "password": value},
        headers=HEADERS,
    )
    assert result.status_code == 422
    assert value not in result.text


def test_production_hsts(client, monkeypatch):
    monkeypatch.setitem(app.state.settings, "environment", "production")
    assert "max-age=" in client.get("/").headers["strict-transport-security"]


def test_generate_pkce():
    verifier, challenge = generate_pkce()
    assert 43 <= len(verifier) <= 128
    assert "=" not in challenge
    assert verifier != challenge


def test_oauth_providers_default_disabled(client, monkeypatch):
    monkeypatch.setitem(app.state.settings, "google_client_id", "")
    monkeypatch.setitem(app.state.settings, "google_client_secret", "")
    monkeypatch.setitem(app.state.settings, "github_client_id", "")
    monkeypatch.setitem(app.state.settings, "github_client_secret", "")
    res = client.get("/api/auth/oauth/providers")
    assert res.status_code == 200
    assert res.json() == {"google": False, "github": False}


def test_oauth_providers_enabled(client, monkeypatch):
    monkeypatch.setitem(app.state.settings, "google_client_id", "g-id")
    monkeypatch.setitem(app.state.settings, "google_client_secret", "g-secret")
    monkeypatch.setitem(app.state.settings, "github_client_id", "")
    monkeypatch.setitem(app.state.settings, "github_client_secret", "")
    res = client.get("/api/auth/oauth/providers")
    assert res.status_code == 200
    assert res.json() == {"google": True, "github": False}


def test_oauth_callback_rejects_missing_state(client):
    res = client.get(
        "/api/auth/oauth/google/callback",
        params={"code": "abc", "state": "bad"},
        follow_redirects=False,
    )
    assert res.status_code == 303
    assert "oauth_error=" in res.headers["location"]


def test_verify_password_handles_malformed_hash():
    assert not verify_password("correct horse battery staple", "not-a-valid-hash")


def test_verify_csrf_handles_non_ascii():
    token = generate_token()
    assert not verify_csrf(token, "non-ascii-\u00e9-value")


def test_oauth_start_unsupported_and_unconfigured(client, monkeypatch):
    monkeypatch.setitem(app.state.settings, "google_client_id", "")
    monkeypatch.setitem(app.state.settings, "google_client_secret", "")
    assert client.get("/api/auth/oauth/unknown/start").status_code == 404
    assert client.get("/api/auth/oauth/google/start").status_code == 503


def test_oauth_callback_handles_provider_cancel(client):
    res = client.get(
        "/api/auth/oauth/google/callback",
        params={"error": "access_denied"},
        follow_redirects=False,
    )
    assert res.status_code == 303
    assert "oauth_error=" in res.headers["location"]


def test_jwt_create_and_decode():
    from app.auth.jwt.tokens import create_access_token, decode_access_token

    settings = {**SETTINGS, "jwt_secret": "test-secret-key-at-least-32-bytes!!"}
    token = create_access_token(settings, 42, "session-123")
    claims = decode_access_token(settings, token)
    assert claims is not None
    assert claims["sub"] == "42"
    assert claims["sid"] == "session-123"
    assert claims["token_type"] == "access"

    wrong_secret = {**SETTINGS, "jwt_secret": "different-secret-key-32-bytes!!!!"}
    assert decode_access_token(wrong_secret, token) is None
    assert decode_access_token(settings, "not-a-jwt") is None


def test_jwt_login_unconfigured_returns_503(client, monkeypatch):
    monkeypatch.setitem(app.state.settings, "jwt_secret", "")
    res = client.post(
        "/api/auth/jwt/login",
        json={"email": "user@example.com", "password": "password123"},
    )
    assert res.status_code == 503
