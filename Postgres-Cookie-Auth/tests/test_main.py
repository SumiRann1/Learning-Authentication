import psycopg
import pytest
from app.db import DATABASE_URL, add_seed_data
from app.main import app
from app.security import hash_token
from fastapi.testclient import TestClient


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def signup_and_login(client, username="alice", password="AlicePass123!"):
    reg = client.post("/signup", json={"username": username, "password": password})
    assert reg.status_code == 201

    res = client.post("/login", json={"username": username, "password": password})
    assert res.status_code == 200
    return res.json()["csrf_token"]


def test_root_endpoint(client):
    res = client.get("/")

    assert res.status_code == 200
    assert res.json() == {"msg": "hello world"}


def test_signup_duplicate_and_validation(client):
    payload = {"username": "  alice  ", "password": "AlicePass123!"}
    res = client.post("/signup", json=payload)
    assert res.status_code == 201
    data = res.json()
    assert isinstance(data["id"], int)
    assert data["username"] == "alice"
    assert data["role"] == "User"

    dup = client.post(
        "/signup", json={"username": "alice", "password": "AlicePass123!"}
    )
    assert dup.status_code == 409

    bad = client.post("/signup", json={"username": "ab", "password": "ab"})
    assert bad.status_code == 422


def test_me_requires_cookie(client):
    assert client.get("/me").status_code == 401


def test_login_sets_cookie_and_stores_hashed_tokens(client):
    csrf_token = signup_and_login(client)
    raw_cookie = client.cookies.get("session")
    assert raw_cookie is not None

    with psycopg.connect(DATABASE_URL) as conn:
        row = conn.execute(
            "SELECT token_hash, csrf_hash FROM browser_sessions"
        ).fetchone()

    assert row is not None
    assert row[0] == hash_token(raw_cookie)
    assert row[0] != raw_cookie
    assert row[1] == hash_token(csrf_token)


def test_me_and_dashboard_for_user_and_admin(client):
    signup_and_login(client)

    me_res = client.get("/me")
    assert me_res.status_code == 200
    me_data = me_res.json()
    assert isinstance(me_data["id"], int)
    assert me_data["username"] == "alice"
    assert me_data["role"] == "User"

    dash_res = client.get("/dashboard")
    assert dash_res.status_code == 200
    assert dash_res.json()["msg"] == "Welcome to your dashboard, alice"

    client.cookies.clear()
    add_seed_data()
    client.post("/login", json={"username": "mike", "password": "12345"})
    admin_dash = client.get("/dashboard")
    assert admin_dash.status_code == 200
    assert admin_dash.json()["msg"] == "Welcome to admin dashboard, mike"


def test_logout_requires_trusted_origin_and_csrf(client):
    csrf_token = signup_and_login(client)

    missing_origin = client.post("/logout", headers={"X-CSRF-Token": csrf_token})
    assert missing_origin.status_code == 403

    bad_csrf = client.post(
        "/logout",
        headers={"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": "wrong"},
    )
    assert bad_csrf.status_code == 403


def test_logout_revokes_session(client):
    csrf_token = signup_and_login(client)

    res = client.post(
        "/logout",
        headers={"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": csrf_token},
    )
    assert res.status_code == 200
    assert res.json() == {"msg": "Logged out"}
    assert client.get("/me").status_code == 401


def test_delete_requires_csrf_and_removes_user(client):
    csrf_token = signup_and_login(client)

    assert client.delete("/delete").status_code == 403

    res = client.delete(
        "/delete",
        headers={"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": csrf_token},
    )
    assert res.status_code == 200
    assert res.json() == {"msg": "User deleted"}
    assert client.get("/me").status_code == 401


def test_expired_session_rejected(client):
    signup_and_login(client)

    with psycopg.connect(DATABASE_URL) as conn:
        conn.execute(
            """
            UPDATE browser_sessions
            SET created_at = CURRENT_TIMESTAMP - INTERVAL '10 minutes',
                expires_at = CURRENT_TIMESTAMP - INTERVAL '1 second'
            """
        )
        conn.commit()

    assert client.get("/me").status_code == 401
