import base64
import re
import secrets
from hashlib import sha256

from pwdlib import PasswordHash
from pwdlib.exceptions import UnknownHashError

hasher = PasswordHash.recommended()

TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
EMAIL_PATTERN = re.compile(
    r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+\Z"
)


def email_address(value: str) -> str:
    email = value.strip().lower()
    if len(email) > 254 or not EMAIL_PATTERN.fullmatch(email):
        raise ValueError("Enter a valid email address")

    local, domain = email.split("@")
    if (
        len(local) > 64
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
    ):
        raise ValueError("Invalid email address")

    if any(
        len(label) > 63 or label.startswith("-") or label.endswith("-")
        for label in domain.split(".")
    ):
        raise ValueError("Invalid email domain")

    return email


def hash_password(password: str) -> str:
    return hasher.hash(password)


def verify_password(password: str, encoded: str) -> bool:
    try:
        return hasher.verify(password, encoded)
    except UnknownHashError:
        return False


def generate_token() -> str:
    return secrets.token_urlsafe(32)


def generate_pkce():
    verifier = secrets.token_urlsafe(32)
    digest_bytes = sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest_bytes).decode("ascii").rstrip("=")
    return verifier, challenge


def validate_token(token: str | None) -> bool:
    return isinstance(token, str) and TOKEN_PATTERN.fullmatch(token) is not None


def digest(token: str) -> str:
    return sha256(token.encode()).hexdigest()


def csrf_for(session_token: str) -> str:
    return digest("securenotes:csrf:v1:" + session_token)


def verify_csrf(session_token: str, provided: str | None) -> bool:
    if not provided:
        return False
    return secrets.compare_digest(
        csrf_for(session_token).encode("utf-8"),
        provided.encode("utf-8"),
    )


def validate_password(value: str) -> str:
    if not 8 <= len(value) <= 128 or len(value.encode("utf-8")) > 512:
        raise ValueError("Use a password of 8–128 characters")
    return value
