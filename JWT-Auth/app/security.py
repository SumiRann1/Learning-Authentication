import os
import secrets
import time
from hashlib import sha256

import jwt
from pwdlib import PasswordHash

pwd_hasher = PasswordHash.recommended()
DUMMY_HASH = pwd_hasher.hash("dummy")

ACCESS_TOKEN_EXPIRE_SECONDS = 60
REFRESH_TOKEN_EXPIRE_SECONDS = 60 * 60 * 24 * 7

JWT_SECRET = os.environ["JWT_SECRET"]
JWT_ALGORITHM = "HS256"
JWT_ISSUER = "jwt-auth-demo"
JWT_AUDIENCE = "jwt-auth-api"


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_hasher.verify(plain_password, hashed_password)


def hash_password(password: str) -> str:
    return pwd_hasher.hash(password)


def generate_token():
    return secrets.token_urlsafe(16)


def hash_token(token: str) -> str:
    return sha256(token.encode()).hexdigest()


def create_access_token(user_id, session_id):
    now = int(time.time())
    payload = {
        "sub": str(user_id),
        "sid": str(session_id),
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": now,
        "exp": now + ACCESS_TOKEN_EXPIRE_SECONDS,
        "token_type": "access",
        "jti": secrets.token_hex(16),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_access_token(token):
    try:
        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM],
            issuer=JWT_ISSUER,
            audience=JWT_AUDIENCE,
            options={
                "require": ["sub", "sid", "iss", "aud", "iat", "exp", "token_type"]
            },
        )
    except jwt.InvalidTokenError:
        return None

    if payload["token_type"] != "access":
        return None

    return payload
