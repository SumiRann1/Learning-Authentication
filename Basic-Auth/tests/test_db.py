from app.db import add_seed_data, create_user, delete_user, get_conn, get_user
from app.security import verify_password


def test_init_db_creates_users_table():
    with get_conn() as conn:
        row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='users'"
        ).fetchone()

    assert row is not None


def test_create_and_get_user():
    created = create_user("alice", "AlicePass123!")

    assert created is not None
    assert created["username"] == "alice"
    assert created["role"] == "User"
    assert created["password"] != "AlicePass123!"
    assert verify_password("AlicePass123!", created["password"]) is True

    fetched = get_user("alice")
    assert fetched is not None
    assert fetched["id"] == created["id"]


def test_get_user_returns_none_when_missing():
    assert get_user("nonexistent") is None


def test_add_seed_data_is_idempotent():
    add_seed_data()
    add_seed_data()

    mike = get_user("mike")
    assert mike is not None
    assert mike["role"] == "Admin"
    assert verify_password("12345", mike["password"]) is True


def test_delete_user_removes_record():
    create_user("bob", "BobPass123!")
    assert get_user("bob") is not None

    assert delete_user("bob") is True
    assert get_user("bob") is None
