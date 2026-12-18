from app.db import (
    add_seed_data,
    create_session,
    create_user,
    delete_user,
    get_session,
    get_user,
    revoke_session,
)
from app.security import hash_token, verify_password


def test_create_and_get_user():
    created = create_user("alice", "AlicePass123!")

    assert created is not None
    assert created["username"] == "alice"
    assert created["role"] == "User"

    fetched = get_user("alice")
    assert fetched is not None
    assert fetched["password"] != "AlicePass123!"
    assert verify_password("AlicePass123!", fetched["password"]) is True


def test_create_duplicate_user_returns_none():
    assert create_user("alice", "AlicePass123!") is not None
    assert create_user("alice", "AlicePass123!") is None


def test_add_seed_data_is_idempotent():
    add_seed_data()
    add_seed_data()

    mike = get_user("mike")
    assert mike is not None
    assert mike["role"] == "Admin"
    assert verify_password("12345", mike["password"]) is True


def test_session_lifecycle():
    user = create_user("alice", "AlicePass123!")
    session_token, csrf_token = create_session(user["id"], 900)

    session = get_session(session_token)
    assert session is not None
    assert session["username"] == "alice"
    assert session["token_hash"] == hash_token(session_token)
    assert session["csrf_hash"] == hash_token(csrf_token)

    revoke_session(session["token_hash"])
    assert get_session(session_token) is None


def test_delete_user_cascades_sessions():
    user = create_user("bob", "BobPass123!")
    session_token, _ = create_session(user["id"], 900)

    assert delete_user("bob") is True
    assert get_user("bob") is None
    assert get_session(session_token) is None
