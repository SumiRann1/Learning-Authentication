import secrets
import time

import jwt

from app.http_exceptions import http_503

ACCESS_TOKEN_EXPIRE_SECONDS = 60 * 5
REFRESH_TOKEN_EXPIRE_SECONDS = 60 * 60 * 24 * 7

JWT_ALGORITHM = "HS256"
JWT_ISSUER = "securenotes"
JWT_AUDIENCE = "securenotes-api"


def get_jwt_secret(settings):
    secret = settings.get("jwt_secret", "")
    if not secret:
        http_503("JWT auth is not configured")
    return secret


def create_access_token(settings, user_id, session_id):
    secret = get_jwt_secret(settings)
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
    return jwt.encode(payload, secret, algorithm=JWT_ALGORITHM)


def decode_access_token(settings, token):
    secret = get_jwt_secret(settings)
    try:
        payload = jwt.decode(
            token,
            secret,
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
