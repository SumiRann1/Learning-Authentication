from app.security import DUMMY_HASH, hash_password, verify_password


def test_hash_password_uses_argon2_and_hides_plaintext():
    hashed = hash_password("Secret123!")

    assert hashed.startswith("$argon2")
    assert "Secret123!" not in hashed


def test_verify_password_matches_and_rejects_wrong_password():
    hashed = hash_password("Secret123!")

    assert verify_password("Secret123!", hashed) is True
    assert verify_password("WrongPass!", hashed) is False


def test_dummy_hash_rejects_arbitrary_password():
    assert DUMMY_HASH.startswith("$argon2")
    assert verify_password("any-password", DUMMY_HASH) is False
