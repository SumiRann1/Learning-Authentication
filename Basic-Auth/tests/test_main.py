import pytest
from app.db import add_seed_data
from app.main import app
from fastapi.testclient import TestClient


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_root_endpoint(client):
    res = client.get("/")

    assert res.status_code == 200
    assert res.json() == {"msg": "hello world"}


def test_signup_creates_user_and_trims_username(client):
    res = client.post(
        "/signup",
        json={"username": "  alice  ", "password": "AlicePass123!"},
    )

    assert res.status_code == 201
    assert res.json() == {"id": 1, "username": "alice", "role": "User"}


def test_signup_duplicate_returns_409(client):
    payload = {"username": "alice", "password": "AlicePass123!"}
    assert client.post("/signup", json=payload).status_code == 201

    res = client.post("/signup", json=payload)
    assert res.status_code == 409


@pytest.mark.parametrize(
    "payload",
    [
        {"username": "abc", "password": "validpass"},
        {"username": "   a   ", "password": "validpass"},
        {"username": "alice", "password": "abc"},
        {"username": "alice", "password": "   x  "},
    ],
)
def test_signup_invalid_input_returns_422(client, payload):
    res = client.post("/signup", json=payload)

    assert res.status_code == 422


def test_me_requires_credentials(client):
    res = client.get("/me")

    assert res.status_code == 401
    assert res.headers["www-authenticate"] == 'Basic realm="basic_auth_v1"'


def test_me_and_login_reject_wrong_credentials(client):
    client.post("/signup", json={"username": "alice", "password": "AlicePass123!"})

    wrong_pass = client.get("/me", auth=("alice", "wrongpass"))
    assert wrong_pass.status_code == 401
    assert wrong_pass.headers["www-authenticate"] == 'Basic realm="basic_auth_v1"'

    unknown_user = client.post("/login", auth=("nobody", "AlicePass123!"))
    assert unknown_user.status_code == 401
    assert unknown_user.headers["www-authenticate"] == 'Basic realm="basic_auth_v1"'


def test_login_and_me_return_user_without_password(client):
    client.post("/signup", json={"username": "alice", "password": "AlicePass123!"})

    login_res = client.post("/login", auth=("alice", "AlicePass123!"))
    assert login_res.status_code == 200
    assert login_res.json() == {"id": 1, "username": "alice", "role": "User"}

    me_res = client.get("/me", auth=("alice", "AlicePass123!"))
    assert me_res.status_code == 200
    assert me_res.json() == {"id": 1, "username": "alice", "role": "User"}
    assert "password" not in me_res.json()


def test_dashboard_greeting_for_user_and_admin(client):
    client.post("/signup", json={"username": "alice", "password": "AlicePass123!"})
    user_res = client.get("/dashboard", auth=("alice", "AlicePass123!"))
    assert user_res.status_code == 200
    assert user_res.json()["msg"] == "Welcome to your dashboard, alice"

    add_seed_data()
    admin_res = client.get("/dashboard", auth=("mike", "12345"))
    assert admin_res.status_code == 200
    assert admin_res.json()["msg"] == "Welcome to admin dashboard, mike"


def test_delete_removes_user_and_revokes_access(client):
    client.post("/signup", json={"username": "alice", "password": "AlicePass123!"})

    del_res = client.delete("/delete", auth=("alice", "AlicePass123!"))
    assert del_res.status_code == 200
    assert del_res.json() == {"msg": "User deleted"}

    assert client.get("/me", auth=("alice", "AlicePass123!")).status_code == 401
