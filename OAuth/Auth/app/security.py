import base64
import hashlib
import os
import secrets

from cryptography.fernet import Fernet

OAUTH_ENCRYPTION_KEY = os.environ["OAUTH_ENCRYPTION_KEY"]
fernet = Fernet(OAUTH_ENCRYPTION_KEY.encode("ascii"))


def encrypt(value):
    return fernet.encrypt(value.encode("utf-8")).decode("ascii")


def decrypt(token):
    return fernet.decrypt(token.encode("ascii")).decode("utf-8")


def hash_value(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_state():
    return secrets.token_urlsafe(32)


def generate_pkce():
    verifier = secrets.token_urlsafe(32)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge
