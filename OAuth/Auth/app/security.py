import base64
import hashlib
import os
import secrets

import jwt
from cryptography.fernet import Fernet, InvalidToken
from jwt import PyJWKClient

## OAUTH

OAUTH_ENCRYPTION_KEY = os.environ["OAUTH_ENCRYPTION_KEY"]
fernet = Fernet(OAUTH_ENCRYPTION_KEY.encode("ascii"))


def encrypt(value):
    return fernet.encrypt(value.encode("utf-8")).decode("ascii")


def decrypt(token):
    try:
        return fernet.decrypt(token.encode("ascii")).decode("utf-8")
    except InvalidToken:
        return None


def hash_value(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_state():
    return secrets.token_urlsafe(32)


def generate_pkce():
    verifier = secrets.token_urlsafe(32)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


## OIDC


def generate_nonce():
    return secrets.token_urlsafe(32)


def verify_id_token(
    id_token, expected_nonce_hash, issuer, client_id, jwks_url=None, signing_key=None
):
    try:
        if signing_key is None:
            if not jwks_url:
                return None
            jwks_client = PyJWKClient(jwks_url)
            signing_key = jwks_client.get_signing_key_from_jwt(id_token).key

        claims = jwt.decode(
            id_token,
            signing_key,
            algorithms=["RS256"],
            issuer=issuer,
            audience=client_id,
            options={"require": ["iss", "sub", "aud", "exp", "iat", "nonce"]},
        )
    except jwt.PyJWTError:
        return None

    nonce_hash = hash_value(claims["nonce"])
    if not secrets.compare_digest(nonce_hash, expected_nonce_hash):
        return None

    return claims
