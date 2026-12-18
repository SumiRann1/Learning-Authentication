import secrets
from hashlib import sha256

from pwdlib import PasswordHash

hasher = PasswordHash.recommended()
DUMMY_HASH = hasher.hash(secrets.token_urlsafe(32))


def hash_password(password):
    return hasher.hash(password)


def verify_password(password, stored_hash):
    return hasher.verify(password, stored_hash)


def generate_token():
    return secrets.token_urlsafe(32)


def hash_token(token):
    return sha256(token.encode()).hexdigest()


def verify_csrf_token(raw_token, stored_hash):
    if not raw_token:
        return False
    return secrets.compare_digest(hash_token(raw_token), stored_hash)
