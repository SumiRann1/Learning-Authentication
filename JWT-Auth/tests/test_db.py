from app.db import (
    add_seed_data,
    create_session_with_refresh,
    create_user,
    delete_user,
    get_active_session_user,
    get_user,
    revoke_session,
    rotate_refresh_token,
)
from app.security import verify_password


def test_create_duplicate_and_get_user():
    user = create_user("alice", "AlicePass123!")
    assert user is not None
    assert user["role"] == "User"
    assert create_user("alice", "AlicePass123!") is None

    fetched = get_user("alice")
    assert fetched is not None
    assert verify_password("AlicePass123!", fetched["password"]) is True


def test_add_seed_data_is_idempotent():
    add_seed_data()
    add_seed_data()
    mike = get_user("mike")
    assert mike is not None
    assert mike["role"] == "Admin"


def test_refresh_rotation_and_replay_revokes_family():
    user = create_user("alice", "AlicePass123!")
    sid, r1 = create_session_with_refresh(user["id"], 3600)
    assert get_active_session_user(sid, user["id"]) is not None

    rotated = rotate_refresh_token(r1)
    assert rotated is not None
    uid, rot_sid, r2 = rotated
    assert uid == user["id"]
    assert rot_sid == sid
    assert r2 != r1

    assert rotate_refresh_token(r1) is None
    assert get_active_session_user(sid, user["id"]) is None
    assert rotate_refresh_token(r2) is None


def test_revoke_and_delete_user():
    user = create_user("bob", "BobPass123!")
    sid, _ = create_session_with_refresh(user["id"], 3600)
    revoke_session(sid)
    assert get_active_session_user(sid, user["id"]) is None

    assert delete_user("bob") is True
    assert get_user("bob") is None
