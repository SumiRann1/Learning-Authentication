import base64
import hashlib
import time

import jwt
import pytest
from app.security import (
    decrypt,
    encrypt,
    generate_nonce,
    generate_pkce,
    generate_state,
    hash_value,
    verify_id_token,
)
from cryptography.hazmat.primitives.asymmetric import rsa


@pytest.fixture(scope="module")
def rsa_keys():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


def make_id_token(private_key, nonce, overrides=None):
    now = int(time.time())
    claims = {
        "iss": "https://accounts.google.com",
        "sub": "google-user-123",
        "aud": "demo-client-id",
        "iat": now,
        "exp": now + 300,
        "nonce": nonce,
        "email": "alice@example.com",
        "email_verified": True,
    }
    if overrides:
        claims.update(overrides)
    return jwt.encode(claims, private_key, algorithm="RS256")


def test_encrypt_decrypt_round_trip():
    secret = "provider-access-token-123"
    ciphertext = encrypt(secret)
    assert ciphertext != secret
    assert decrypt(ciphertext) == secret


def test_decrypt_tampered_ciphertext_returns_none():
    assert decrypt("not-a-valid-fernet-token") is None


def test_hash_value_returns_sha256_hex():
    digest = hash_value("state-value")
    assert len(digest) == 64
    assert digest != "state-value"


def test_generate_state_and_nonce_are_unique():
    assert generate_state() != generate_state()
    assert generate_nonce() != generate_nonce()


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


def test_verify_id_token_accepts_valid_rs256_token(rsa_keys):
    private_key, public_key = rsa_keys
    nonce = generate_nonce()
    token = make_id_token(private_key, nonce)

    claims = verify_id_token(
        id_token=token,
        expected_nonce_hash=hash_value(nonce),
        issuer="https://accounts.google.com",
        client_id="demo-client-id",
        signing_key=public_key,
    )
    assert claims is not None
    assert claims["sub"] == "google-user-123"


@pytest.mark.parametrize(
    "override",
    [
        {"iss": "https://evil.example.com"},
        {"aud": "other-client"},
        {"exp": int(time.time()) - 10},
        {"nonce": "wrong-nonce"},
    ],
)
def test_verify_id_token_rejects_invalid_claims(rsa_keys, override):
    private_key, public_key = rsa_keys
    nonce = generate_nonce()
    token = make_id_token(private_key, nonce, overrides=override)

    claims = verify_id_token(
        id_token=token,
        expected_nonce_hash=hash_value(nonce),
        issuer="https://accounts.google.com",
        client_id="demo-client-id",
        signing_key=public_key,
    )
    assert claims is None
