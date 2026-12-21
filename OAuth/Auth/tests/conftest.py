import os
import sys
from pathlib import Path

import psycopg
import pytest
from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault(
    "DATABASE_URL",
    "postgresql://auth_app:local_auth_password@127.0.0.1:5433/auth_lab_oauth_test",
)
os.environ.setdefault("OAUTH_ENCRYPTION_KEY", Fernet.generate_key().decode("ascii"))
os.environ.setdefault("OAUTH_CLIENT_ID", "demo-client-id")
os.environ.setdefault("OAUTH_CLIENT_SECRET", "demo-client-secret")
os.environ.setdefault(
    "OAUTH_REDIRECT_URI",
    "http://127.0.0.1:8000/oauth/google/callback",
)
os.environ.setdefault(
    "PROVIDER_AUTH_URL", "https://accounts.google.com/o/oauth2/v2/auth"
)
os.environ.setdefault("PROVIDER_TOKEN_URL", "https://oauth2.googleapis.com/token")
os.environ.setdefault("OIDC_ISSUER", "https://accounts.google.com")
os.environ.setdefault("OIDC_JWKS_URL", "https://www.googleapis.com/oauth2/v3/certs")


@pytest.fixture(autouse=True)
def clean_db():
    from app import db

    assert "test" in db.DATABASE_URL, "Tests must target a test database"
    with psycopg.connect(db.DATABASE_URL) as conn:
        conn.execute("DELETE FROM oauth_transactions")
        conn.execute("DELETE FROM oauth_connections")
        conn.execute("DELETE FROM oidc_identities")
        conn.commit()
