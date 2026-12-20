from datetime import UTC, datetime, timedelta

from app.db import (
    consume_transaction,
    create_transaction,
    delete_connection,
    get_connection,
    upsert_connection,
)
from app.security import encrypt, hash_value


def test_transaction_is_single_use_and_bound():
    state_hash = hash_value("state-1")
    binding = hash_value("session-1")
    create_transaction(state_hash, 1, binding, encrypt("verifier-1"), 600)

    assert consume_transaction(state_hash, 2, binding) is None
    assert consume_transaction(state_hash, 1, hash_value("other")) is None

    tx = consume_transaction(state_hash, 1, binding)
    assert tx is not None

    assert consume_transaction(state_hash, 1, binding) is None


def test_expired_transaction_rejected():
    state_hash = hash_value("state-exp")
    binding = hash_value("session-1")
    create_transaction(state_hash, 1, binding, encrypt("verifier-1"), -1)
    assert consume_transaction(state_hash, 1, binding) is None


def test_upsert_preserves_existing_refresh_token():
    expires = datetime.now(UTC) + timedelta(hours=1)
    upsert_connection(1, "google", "enc-a1", "enc-r1", expires, "openid")
    upsert_connection(1, "google", "enc-a2", None, expires, "openid email")

    conn = get_connection(1, "google")
    assert conn["access_token_enc"] == "enc-a2"
    assert conn["refresh_token_enc"] == "enc-r1"
    assert conn["scope"] == "openid email"

    delete_connection(1, "google")
    assert get_connection(1, "google") is None
