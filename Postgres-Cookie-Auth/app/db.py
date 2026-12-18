import os
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
from app.security import generate_token, hash_password, hash_token
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool, PoolClosed

BASE_DIR = Path(__file__).parent.parent
SCHEMA_PATH = BASE_DIR / "sql" / "schema.sql"

DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql://auth_app:local_auth_password@127.0.0.1:5433/auth_lab",
)


def make_pool():
    return ConnectionPool(
        DATABASE_URL,
        open=False,
        kwargs={"row_factory": dict_row},
    )


pool = make_pool()


def open_pool():
    global pool
    if pool.closed:
        try:
            pool.open()
        except PoolClosed:
            pool = make_pool()
            pool.open()


def close_pool():
    pool.close()


@contextmanager
def get_conn():
    open_pool()
    with pool.connection() as conn:
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise


def init_db():
    schema = SCHEMA_PATH.read_text()
    with get_conn() as conn:
        conn.execute(schema)


def add_seed_data():
    with get_conn() as conn:
        exists = conn.execute(
            "SELECT 1 FROM users WHERE username = %s",
            ("mike",),
        ).fetchone()
        if exists is None:
            conn.execute(
                "INSERT INTO users (username, password, role) VALUES (%s, %s, %s)",
                ("mike", hash_password("12345"), "Admin"),
            )


def get_user(username):
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM users WHERE username = %s",
            (username,),
        ).fetchone()


def create_user(username, password):
    hashed_password = hash_password(password)
    try:
        with get_conn() as conn:
            return conn.execute(
                """
                INSERT INTO users (username, password, role)
                VALUES (%s, %s, 'User')
                RETURNING id, username, role, created_at
                """,
                (username, hashed_password),
            ).fetchone()
    except psycopg.errors.UniqueViolation:
        return None


def delete_user(username):
    with get_conn() as conn:
        conn.execute(
            "DELETE FROM users WHERE username = %s",
            (username,),
        )
    return True


def create_session(user_id, ttl_seconds):
    session_token = generate_token()
    csrf_token = generate_token()
    expires_at = datetime.now(UTC) + timedelta(seconds=ttl_seconds)

    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO browser_sessions (token_hash, user_id, csrf_hash, expires_at)
            VALUES (%s, %s, %s, %s)
            """,
            (
                hash_token(session_token),
                user_id,
                hash_token(csrf_token),
                expires_at,
            ),
        )
    return session_token, csrf_token


def get_session(session_token):
    token_hash = hash_token(session_token)
    with get_conn() as conn:
        row = conn.execute(
            """
            SELECT s.token_hash,
                   s.csrf_hash,
                   s.expires_at,
                   u.id,
                   u.username,
                   u.role
            FROM browser_sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = %s
              AND s.revoked_at IS NULL
              AND s.expires_at > CURRENT_TIMESTAMP
            """,
            (token_hash,),
        ).fetchone()
        if row is None:
            return None
        conn.execute(
            "UPDATE browser_sessions SET last_seen_at = CURRENT_TIMESTAMP WHERE token_hash = %s",
            (token_hash,),
        )
    return row


def revoke_session(token_hash):
    with get_conn() as conn:
        conn.execute(
            "UPDATE browser_sessions SET revoked_at = CURRENT_TIMESTAMP WHERE token_hash = %s",
            (token_hash,),
        )
