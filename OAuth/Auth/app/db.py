import os
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool, PoolClosed

BASE_DIR = Path(__file__).parent.parent.parent
SCHEMA_FILE = BASE_DIR / "sql" / "schema.sql"

DATABASE_URL = os.environ["DATABASE_URL"]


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
    schema = SCHEMA_FILE.read_text()
    with get_conn() as conn:
        conn.execute(schema)


def create_transaction(state_hash, user_id, session_binding, verifier_enc, ttl):
    expires_at = datetime.now(UTC) + timedelta(seconds=ttl)
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO oauth_transactions
                (state_hash, user_id, session_binding, verifier_enc, expires_at)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (state_hash, user_id, session_binding, verifier_enc, expires_at),
        )


def consume_transaction(state_hash, user_id, session_binding):
    with get_conn() as conn:
        return conn.execute(
            """
            DELETE FROM oauth_transactions
            WHERE state_hash = %s
              AND user_id = %s
              AND session_binding = %s
              AND expires_at > CURRENT_TIMESTAMP
            RETURNING verifier_enc
            """,
            (state_hash, user_id, session_binding),
        ).fetchone()


def upsert_connection(
    user_id, provider, access_token_enc, refresh_token_enc, expires_at, scope
):
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO oauth_connections
                (user_id, provider, access_token_enc, refresh_token_enc, expires_at, scope)
            VALUES (%s, %s, %s, %s, %s, %s)
            ON CONFLICT (user_id, provider) DO UPDATE SET
                access_token_enc = EXCLUDED.access_token_enc,
                refresh_token_enc = COALESCE(
                    EXCLUDED.refresh_token_enc,
                    oauth_connections.refresh_token_enc
                ),
                expires_at = EXCLUDED.expires_at,
                scope = EXCLUDED.scope
            """,
            (user_id, provider, access_token_enc, refresh_token_enc, expires_at, scope),
        )


def get_connection(user_id, provider):
    with get_conn() as conn:
        return conn.execute(
            """
            SELECT user_id, provider, access_token_enc, refresh_token_enc, expires_at, scope
            FROM oauth_connections
            WHERE user_id = %s AND provider = %s
            """,
            (user_id, provider),
        ).fetchone()


def delete_connection(user_id, provider):
    with get_conn() as conn:
        conn.execute(
            "DELETE FROM oauth_connections WHERE user_id = %s AND provider = %s",
            (user_id, provider),
        )
    return True


def cleanup_expired_transactions():
    with get_conn() as conn:
        conn.execute(
            "DELETE FROM oauth_transactions WHERE expires_at <= CURRENT_TIMESTAMP"
        )
