import os
import sys
from pathlib import Path

import psycopg
import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault(
    "DATABASE_URL",
    "postgresql://auth_app:local_auth_password@127.0.0.1:5433/auth_lab_jwt_test",
)
os.environ.setdefault("JWT_SECRET", "a" * 64)


@pytest.fixture(autouse=True)
def clean_db():
    from app import db

    assert "test" in db.DATABASE_URL, "Tests must target a test database"
    with psycopg.connect(db.DATABASE_URL) as conn:
        conn.execute("DELETE FROM refresh_tokens")
        conn.execute("DELETE FROM sessions")
        conn.execute("DELETE FROM users")
        conn.commit()
