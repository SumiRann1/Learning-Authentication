from datetime import UTC, datetime, timedelta

from app.db import (
    consume_transaction,
    create_transaction,
    delete_connection,
    delete_oidc_identity,
    get_connection,
    get_oidc_identity,
    upsert_connection,
    upsert_oidc_identity,
)
from app.security import encrypt, hash_value


def test_transaction_is_single_use_and_bound():
    state_hash = hash_value("state-1")
    binding = hash_value("session-1")
    nonce_hash = hash_value("nonce-1")
    create_transaction(state_hash, 1, binding, encrypt("verifier-1"), nonce_hash, 600)

    assert consume_transaction(state_hash, 2, binding) is None
    assert consume_transaction(state_hash, 1, hash_value("other")) is None

    tx = consume_transaction(state_hash, 1, binding)
    assert tx is not None
    assert tx["nonce_hash"] == nonce_hash

    assert consume_transaction(state_hash, 1, binding) is None


def test_expired_transaction_rejected():
    state_hash = hash_value("state-exp")
    binding = hash_value("session-1")
    create_transaction(
        state_hash, 1, binding, encrypt("verifier-1"), hash_value("nonce-exp"), -1
    )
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


def test_oidc_identity_blocks_cross_user_hijack():
    first = upsert_oidc_identity(
        "https://accounts.google.com", "sub-1", 1, "a@example.com", True
    )
    assert first is not None
    assert first["user_id"] == 1

    # Same user updates email cleanly
    updated = upsert_oidc_identity(
        "https://accounts.google.com", "sub-1", 1, "new@example.com", True
    )
    assert updated is not None
    assert updated["email"] == "new@example.com"

    # Different user cannot hijack the same (issuer, subject)
    hijack = upsert_oidc_identity(
        "https://accounts.google.com", "sub-1", 2, "evil@example.com", True
    )
    assert hijack is None

    row = get_oidc_identity("https://accounts.google.com", "sub-1")
    assert row["user_id"] == 1

    delete_oidc_identity(1, "https://accounts.google.com")
    assert get_oidc_identity("https://accounts.google.com", "sub-1") is None
