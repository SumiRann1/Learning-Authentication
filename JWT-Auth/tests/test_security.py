import time
from uuid import uuid4

import jwt
import pytest
from app.security import (
    DUMMY_HASH,
    JWT_ALGORITHM,
    JWT_AUDIENCE,
    JWT_ISSUER,
    JWT_SECRET,
    create_access_token,
    decode_access_token,
    generate_token,
    hash_password,
    hash_token,
    verify_password,
)


def test_password_hashing_and_dummy_hash():
    hashed = hash_password("Secret123!")
    assert hashed != "Secret123!"
    assert verify_password("Secret123!", hashed) is True
    assert verify_password("WrongPass!", hashed) is False
    assert verify_password("any-password", DUMMY_HASH) is False


def test_token_generation_and_hashing():
    raw = generate_token()
    digest = hash_token(raw)
    assert digest != raw
    assert len(digest) == 64


def test_create_and_decode_access_token():
    sid = uuid4()
    token = create_access_token(user_id=42, session_id=sid)
    claims = decode_access_token(token)
    assert claims is not None
    assert claims["sub"] == "42"
    assert claims["sid"] == str(sid)
    assert claims["token_type"] == "access"


def test_tampered_token_rejected():
    token = create_access_token(user_id=1, session_id=uuid4())
    parts = token.split(".")
    bad_sig = "A" if parts[2][0] != "A" else "B"
    tampered = f"{parts[0]}.{parts[1]}.{bad_sig}{parts[2][1:]}"
    assert decode_access_token(tampered) is None


@pytest.mark.parametrize(
    "override",
    [
        {"aud": "wrong-api"},
        {"iss": "wrong-issuer"},
        {"exp": int(time.time()) - 10},
        {"token_type": "refresh"},
    ],
)
def test_invalid_claims_rejected(override):
    now = int(time.time())
    claims = {
        "sub": "1",
        "sid": str(uuid4()),
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": now,
        "exp": now + 60,
        "token_type": "access",
    }
    claims.update(override)
    bad_token = jwt.encode(claims, JWT_SECRET, algorithm=JWT_ALGORITHM)
    assert decode_access_token(bad_token) is None
