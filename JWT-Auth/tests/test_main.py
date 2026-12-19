import pytest
from app.db import add_seed_data
from app.main import app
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
    return res.json()


def test_root_and_missing_bearer(client):
    assert client.get("/").status_code == 200
    res = client.get("/me")
    assert res.status_code == 401
    assert res.headers["www-authenticate"] == "Bearer"


def test_signup_duplicate_and_validation(client):
    assert (
        client.post(
            "/signup", json={"username": "alice", "password": "AlicePass123!"}
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/signup", json={"username": "alice", "password": "AlicePass123!"}
        ).status_code
        == 409
    )
    assert (
        client.post("/signup", json={"username": "ab", "password": "ab"}).status_code
        == 422
    )


def test_login_me_and_dashboard(client):
    tokens = signup_and_login(client)
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}

    me = client.get("/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["username"] == "alice"

    dash = client.get("/dashboard", headers=headers)
    assert dash.status_code == 200
    assert dash.json()["msg"] == "Welcome to your dashboard, alice"

    add_seed_data()
    admin_tokens = client.post(
        "/login", json={"username": "mike", "password": "12345"}
    ).json()
    admin_dash = client.get(
        "/dashboard",
        headers={"Authorization": f"Bearer {admin_tokens['access_token']}"},
    )
    assert admin_dash.status_code == 200
    assert admin_dash.json()["msg"] == "Welcome to admin dashboard, mike"


def test_refresh_rotation_and_replay_detection(client):
    tokens = signup_and_login(client)
    r1 = tokens["refresh_token"]

    rot = client.post("/refresh", json={"refresh_token": r1})
    assert rot.status_code == 200
    new_access = rot.json()["access_token"]
    r2 = rot.json()["refresh_token"]
    assert r2 != r1

    assert client.post("/refresh", json={"refresh_token": r1}).status_code == 401
    assert (
        client.get("/me", headers={"Authorization": f"Bearer {new_access}"}).status_code
        == 401
    )
    assert client.post("/refresh", json={"refresh_token": r2}).status_code == 401


def test_logout_revokes_access_token_immediately(client):
    tokens = signup_and_login(client)
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}

    assert client.post("/logout", headers=headers).status_code == 200
    assert client.get("/me", headers=headers).status_code == 401
    assert (
        client.post(
            "/refresh", json={"refresh_token": tokens["refresh_token"]}
        ).status_code
        == 401
    )


def test_delete_user_revokes_access(client):
    tokens = signup_and_login(client)
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}

    assert client.delete("/delete", headers=headers).status_code == 200
    assert client.get("/me", headers=headers).status_code == 401
