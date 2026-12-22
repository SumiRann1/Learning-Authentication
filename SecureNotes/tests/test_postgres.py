import os
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import pytest
from app.auth.security import digest
from app.config import get_cookie_name, load_settings
from app.db import transaction
from app.main import app
from fastapi.testclient import TestClient

PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "my different secure passphrase"

pytestmark = pytest.mark.skipif(
    os.getenv("RUN_DB_TESTS") != "1",
    reason="Set RUN_DB_TESTS=1 inside Compose",
)


def auth_post(client, headers, path, data, csrf=None):
    req_headers = dict(headers)
    if csrf:
        req_headers["X-CSRF-Token"] = csrf
    return client.post(f"/api/auth/{path}", json=data, headers=req_headers)


def register_user(client, headers, mail, email):
    sent = auth_post(client, headers, "register", {"email": email})
    assert sent.status_code == 202, sent.text

    token = mail[(email, "verify")]
    result = auth_post(
        client,
        headers,
        "verify",
        {"token": token, "password": PASSWORD},
    )
    assert result.status_code == 200, result.text

    replay = auth_post(
        client,
        headers,
        "verify",
        {"token": token, "password": PASSWORD},
    )
    assert replay.status_code == 400


def login_user(client, headers, email, password=PASSWORD):
    result = auth_post(
        client,
        headers,
        "login",
        {"email": email, "password": password},
    )
    assert result.status_code == 200, result.text
    assert "HttpOnly" in result.headers["set-cookie"]
    assert "SameSite=lax" in result.headers["set-cookie"]
    return result.json()["csrf"]


@pytest.fixture
def env(monkeypatch):
    settings = load_settings()
    cookie_name = get_cookie_name(settings)
    mail = {}
    emails = [f"test-{uuid4().hex}@example.test" for _ in range(3)]
    headers = {
        "Origin": settings["origin"],
        "Content-Type": "application/json",
    }

    def capture(_settings, email, purpose, token):
        mail[(email, purpose)] = token

    monkeypatch.setattr("app.auth.cookie.routes.send_link", capture)

    ip = f"198.18.{os.urandom(1)[0]}.{os.urandom(1)[0]}"
    with TestClient(app, base_url=settings["origin"], client=(ip, 50000)) as client_a:
        client_b = TestClient(
            app, base_url=settings["origin"], client=(ip, 50001)
        )
        try:
            yield {
                "app": app,
                "cookie_name": cookie_name,
                "mail": mail,
                "emails": emails,
                "headers": headers,
                "client_a": client_a,
                "client_b": client_b,
            }
        finally:
            with transaction(app.state.pool) as conn:
                conn.execute(
                    "DELETE FROM account_tokens WHERE email = ANY(%s)",
                    (emails,),
                )
                conn.execute(
                    "DELETE FROM users WHERE email = ANY(%s)",
                    (emails,),
                )


def test_end_to_end_security(env):
    app = env["app"]
    cookie_name = env["cookie_name"]
    mail = env["mail"]
    headers = env["headers"]
    client_a = env["client_a"]
    client_b = env["client_b"]
    alice, bob, unknown = env["emails"]

    assert client_a.get("/health").status_code == 200
    assert client_a.get("/api/notes").status_code == 401

    register_user(client_a, headers, mail, alice)
    register_user(client_b, headers, mail, bob)

    known_result = auth_post(client_a, headers, "register", {"email": alice})
    unknown_result = auth_post(client_a, headers, "register", {"email": unknown})
    assert known_result.json() == unknown_result.json()

    bad = auth_post(
        client_a,
        headers,
        "login",
        {"email": alice, "password": "wrong"},
    )
    missing = auth_post(
        client_a,
        headers,
        "login",
        {"email": unknown, "password": "wrong"},
    )
    assert (bad.status_code, bad.json()) == (missing.status_code, missing.json())

    csrf_a = login_user(client_a, headers, alice)
    csrf_b = login_user(client_b, headers, bob)
    assert client_a.get("/api/auth/me").json()["email"] == alice

    assert (
        client_a.post(
            "/api/notes",
            json={"title": "test"},
            headers=headers,
        ).status_code
        == 403
    )
    assert (
        client_a.post(
            "/api/notes",
            json={"title": "test"},
            headers={**headers, "X-CSRF-Token": csrf_b},
        ).status_code
        == 403
    )

    created = client_a.post(
        "/api/notes",
        json={"title": "<script>test</script>", "body": "private"},
        headers={**headers, "X-CSRF-Token": csrf_a},
    )
    assert created.status_code == 201, created.text
    note_id = created.json()["id"]
    assert len(client_a.get("/api/notes").json()) == 1
    assert client_b.get("/api/notes").json() == []

    deleted = client_b.request(
        "DELETE",
        f"/api/notes/{note_id}",
        json={},
        headers={**headers, "X-CSRF-Token": csrf_b},
    )
    assert deleted.status_code == 404

    old_cookie = client_a.cookies.get(cookie_name)
    csrf_a = login_user(client_a, headers, alice)
    assert old_cookie != client_a.cookies.get(cookie_name)

    with transaction(app.state.pool) as conn:
        assert (
            conn.execute(
                "SELECT 1 FROM sessions WHERE token_hash = %s",
                (digest(old_cookie),),
            ).fetchone()
            is None
        )
        conn.execute(
            """
            UPDATE sessions
            SET last_seen = now() - interval '31 minutes'
            WHERE token_hash = %s
            """,
            (digest(client_b.cookies.get(cookie_name)),),
        )
    assert client_b.get("/api/auth/me").status_code == 401

    csrf_other = login_user(client_b, headers, alice)
    old_b_cookie = client_b.cookies.get(cookie_name)
    reset = auth_post(client_a, headers, "forgot", {"email": alice})
    nonexistent = auth_post(client_a, headers, "forgot", {"email": unknown})
    assert reset.json() == nonexistent.json()

    reset_token = mail[(alice, "reset")]
    res = auth_post(
        client_a,
        headers,
        "reset",
        {"token": reset_token, "password": NEW_PASSWORD},
    )
    assert res.status_code == 200
    assert client_a.get("/api/auth/me").status_code == 401
    assert client_b.get("/api/auth/me").status_code == 401
    assert auth_post(client_b, headers, "logout", {}, csrf_other).status_code == 401
    assert (
        auth_post(
            client_a,
            headers,
            "reset",
            {"token": reset_token, "password": PASSWORD},
        ).status_code
        == 400
    )
    assert (
        auth_post(
            client_a,
            headers,
            "login",
            {"email": alice, "password": PASSWORD},
        ).status_code
        == 401
    )

    csrf_a = login_user(client_a, headers, alice, NEW_PASSWORD)
    csrf_b = login_user(client_b, headers, alice, NEW_PASSWORD)
    assert old_b_cookie != client_b.cookies.get(cookie_name)

    changed = auth_post(
        client_a,
        headers,
        "change-password",
        {"current_password": NEW_PASSWORD, "new_password": PASSWORD},
        csrf_a,
    )
    assert changed.status_code == 200, changed.text
    assert client_b.get("/api/auth/me").status_code == 401

    csrf_a = login_user(client_a, headers, alice)
    assert auth_post(client_a, headers, "logout", {}, csrf_a).status_code == 200
    assert client_a.get("/api/auth/me").status_code == 401


def test_rate_limit_and_expired_link(env):
    app = env["app"]
    mail = env["mail"]
    headers = env["headers"]
    client_a = env["client_a"]
    email = env["emails"][0]

    for _ in range(4):
        res = auth_post(client_a, headers, "register", {"email": email})
        assert res.status_code == 202

    blocked = auth_post(client_a, headers, "register", {"email": email})
    assert blocked.status_code == 429
    assert "retry-after" in blocked.headers

    token = mail[(email, "verify")]
    with transaction(app.state.pool) as conn:
        conn.execute(
            """
            UPDATE account_tokens
            SET expires_at = now() - interval '1 second'
            WHERE email = %s
            """,
            (email,),
        )

    res = auth_post(
        client_a,
        headers,
        "verify",
        {"token": token, "password": PASSWORD},
    )
    assert res.status_code == 400


def test_oauth_google_flow_creates_user_and_prevents_replay(env, monkeypatch):
    monkeypatch.setitem(env["app"].state.settings, "google_client_id", "test-google-id")
    monkeypatch.setitem(
        env["app"].state.settings, "google_client_secret", "test-google-secret"
    )

    client = env["client_a"]
    headers = env["headers"]
    cookie_name = env["cookie_name"]
    email = env["emails"][2]
    provider_user_id = f"google-{uuid4().hex}"

    def fake_exchange(_settings, provider, code, code_verifier):
        assert provider == "google"
        assert code == "auth-code-123"
        assert len(code_verifier) >= 43
        return "provider-access-token"

    def fake_profile(provider, access_token):
        assert provider == "google"
        assert access_token == "provider-access-token"
        return {
            "provider_user_id": provider_user_id,
            "email": email,
            "email_verified": True,
        }

    monkeypatch.setattr(
        "app.auth.oauth.routes.exchange_code_for_token", fake_exchange
    )
    monkeypatch.setattr("app.auth.oauth.routes.fetch_provider_profile", fake_profile)

    start = client.get("/api/auth/oauth/google/start", follow_redirects=False)
    assert start.status_code == 302
    query = parse_qs(urlsplit(start.headers["location"]).query)
    assert query["code_challenge_method"] == ["S256"]
    state = query["state"][0]

    # Valid callback creates OAuth-only user and signs in.
    cb = client.get(
        "/api/auth/oauth/google/callback",
        params={"code": "auth-code-123", "state": state},
        follow_redirects=False,
    )
    assert cb.status_code == 303
    assert cb.headers["location"] == "/"
    assert client.cookies.get(cookie_name)

    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["email"] == email
    csrf = me.json()["csrf"]

    # OAuth-only account cannot log in with a password or change password.
    pw_login = auth_post(
        client,
        headers,
        "login",
        {"email": email, "password": PASSWORD},
    )
    assert pw_login.status_code == 401

    pw_change = auth_post(
        client,
        headers,
        "change-password",
        {"current_password": PASSWORD, "new_password": NEW_PASSWORD},
        csrf,
    )
    assert pw_change.status_code == 403

    # Replaying the same OAuth state fails.
    replay = client.get(
        "/api/auth/oauth/google/callback",
        params={"code": "auth-code-123", "state": state},
        follow_redirects=False,
    )
    assert replay.status_code == 303
    assert "oauth_error=" in replay.headers["location"]

    # Wrong state fails cleanly and redirects with oauth_error.
    start2 = client.get("/api/auth/oauth/google/start", follow_redirects=False)
    assert start2.status_code == 302
    bad_cb = client.get(
        "/api/auth/oauth/google/callback",
        params={"code": "auth-code-123", "state": "a" * 43},
        follow_redirects=False,
    )
    assert bad_cb.status_code == 303
    assert "oauth_error=" in bad_cb.headers["location"]


def test_jwt_login_refresh_reuse_detection_and_notes(env, monkeypatch):
    monkeypatch.setitem(
        env["app"].state.settings,
        "jwt_secret",
        "test-jwt-secret-key-at-least-32-bytes!",
    )
    client = env["client_a"]
    headers = env["headers"]
    mail = env["mail"]
    email = env["emails"][1]

    register_user(client, headers, mail, email)

    # JWT login works without Origin header (API / CLI / mobile client).
    login_res = client.post(
        "/api/auth/jwt/login",
        json={"email": email, "password": PASSWORD},
    )
    assert login_res.status_code == 200, login_res.text
    tokens = login_res.json()
    access = tokens["access_token"]
    refresh = tokens["refresh_token"]
    bearer = {"Authorization": f"Bearer {access}"}

    me = client.get("/api/auth/jwt/me", headers=bearer)
    assert me.status_code == 200
    assert me.json()["email"] == email

    # Notes API accepts Bearer token without CSRF or Origin header.
    created = client.post(
        "/api/notes",
        json={"title": "jwt note", "body": "created via bearer"},
        headers=bearer,
    )
    assert created.status_code == 201, created.text
    note_id = created.json()["id"]
    assert any(n["id"] == note_id for n in client.get("/api/notes", headers=bearer).json())

    # Rotate refresh token.
    refreshed = client.post(
        "/api/auth/jwt/refresh",
        json={"refresh_token": refresh},
    )
    assert refreshed.status_code == 200, refreshed.text
    new_access = refreshed.json()["access_token"]
    new_refresh = refreshed.json()["refresh_token"]
    assert new_refresh != refresh

    # Reusing the old refresh token revokes the entire session family.
    reused = client.post(
        "/api/auth/jwt/refresh",
        json={"refresh_token": refresh},
    )
    assert reused.status_code == 401
    assert (
        client.get(
            "/api/auth/jwt/me",
            headers={"Authorization": f"Bearer {new_access}"},
        ).status_code
        == 401
    )

    # Fresh JWT login + logout immediately revokes the access token.
    login2 = client.post(
        "/api/auth/jwt/login",
        json={"email": email, "password": PASSWORD},
    )
    assert login2.status_code == 200
    bearer2 = {"Authorization": f"Bearer {login2.json()['access_token']}"}
    assert (
        client.post("/api/auth/jwt/logout", json={}, headers=bearer2).status_code == 200
    )
    assert client.get("/api/auth/jwt/me", headers=bearer2).status_code == 401
