import os
import uuid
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
    "postgresql://auth_app:local_auth_password@127.0.0.1:5433/auth_lab_jwt",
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


def create_session_with_refresh(user_id, refresh_ttl):
    session_id = uuid.uuid4()
    refresh_token = generate_token()
    expires_at = datetime.now(UTC) + timedelta(seconds=refresh_ttl)

    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO sessions (id, user_id, expires_at)
            VALUES (%s, %s, %s)
            """,
            (session_id, user_id, expires_at),
        )
        conn.execute(
            """
            INSERT INTO refresh_tokens (token_hash, session_id)
            VALUES (%s, %s)
            """,
            (hash_token(refresh_token), session_id),
        )
    return session_id, refresh_token


def get_active_session_user(session_id, user_id):
    with get_conn() as conn:
        return conn.execute(
            """
            SELECT u.id, u.username, u.role, s.id AS session_id
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.id = %s
              AND s.user_id = %s
              AND s.revoked_at IS NULL
              AND s.expires_at > CURRENT_TIMESTAMP
            """,
            (session_id, user_id),
        ).fetchone()


def rotate_refresh_token(raw_refresh_token):
    token_hash = hash_token(raw_refresh_token)
    with get_conn() as conn:
        row = conn.execute(
            """
            UPDATE refresh_tokens rt
            SET used = TRUE
            FROM sessions s
            WHERE rt.token_hash = %s
              AND rt.session_id = s.id
              AND rt.used = FALSE
              AND s.revoked_at IS NULL
              AND s.expires_at > CURRENT_TIMESTAMP
            RETURNING rt.session_id, s.user_id
            """,
            (token_hash,),
        ).fetchone()

        if row is None:
            existing = conn.execute(
                "SELECT session_id, used FROM refresh_tokens WHERE token_hash = %s",
                (token_hash,),
            ).fetchone()
            if existing and existing["used"]:
                conn.execute(
                    "UPDATE sessions SET revoked_at = CURRENT_TIMESTAMP WHERE id = %s",
                    (existing["session_id"],),
                )
            return None

        new_refresh_token = generate_token()
        conn.execute(
            """
            INSERT INTO refresh_tokens (token_hash, session_id)
            VALUES (%s, %s)
            """,
            (hash_token(new_refresh_token), row["session_id"]),
        )
        return row["user_id"], row["session_id"], new_refresh_token


def revoke_session(session_id):
    with get_conn() as conn:
        conn.execute(
            "UPDATE sessions SET revoked_at = CURRENT_TIMESTAMP WHERE id = %s",
            (session_id,),
        )
