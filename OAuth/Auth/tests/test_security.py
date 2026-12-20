import base64
import hashlib

from app.security import decrypt, encrypt, generate_pkce, generate_state, hash_value


def test_encrypt_decrypt_round_trip():
    secret = "provider-access-token-123"
    ciphertext = encrypt(secret)
    assert ciphertext != secret
    assert decrypt(ciphertext) == secret


def test_hash_value_returns_sha256_hex():
    digest = hash_value("state-value")
    assert len(digest) == 64
    assert digest != "state-value"


def test_generate_state_is_unique():
    assert generate_state() != generate_state()


def test_generate_pkce_matches_rfc7636_s256():
    verifier, challenge = generate_pkce()
    assert 43 <= len(verifier) <= 128
    expected = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .decode("ascii")
        .rstrip("=")
    )
    assert challenge == expected
    assert "=" not in challenge
