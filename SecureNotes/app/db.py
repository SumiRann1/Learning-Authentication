from contextlib import contextmanager


def make_pool(database_url):
    # Imported lazily so security and HTTP tests can run without PostgreSQL.
    from psycopg.rows import dict_row
    from psycopg_pool import ConnectionPool

    pool = ConnectionPool(
        database_url,
        min_size=1,
        max_size=8,
        timeout=5,
        open=False,
        kwargs={
            "row_factory": dict_row,
            "connect_timeout": 5,
            "options": "-c statement_timeout=5000 -c lock_timeout=4000",
        },
    )
    pool.open(wait=True, timeout=10)
    return pool


@contextmanager
def transaction(pool):
    with pool.connection() as conn:
        yield conn


def ping_db(conn):
    return conn.execute("SELECT 1").fetchone()


def list_notes(conn, user_id):
    return conn.execute(
        """
        SELECT id, title, body, created_at
        FROM notes
        WHERE user_id = %s
        ORDER BY id DESC
        LIMIT 100
        """,
        (user_id,),
    ).fetchall()


def count_notes(conn, user_id):
    row = conn.execute(
        """
        SELECT count(*) AS total
        FROM notes
        WHERE user_id = %s
        """,
        (user_id,),
    ).fetchone()
    return row["total"]


def create_note(conn, user_id, title, body):
    return conn.execute(
        """
        INSERT INTO notes (user_id, title, body)
        VALUES (%s, %s, %s)
        RETURNING id, title, body, created_at
        """,
        (user_id, title, body),
    ).fetchone()


def delete_note(conn, note_id, user_id):
    return conn.execute(
        """
        DELETE FROM notes
        WHERE id = %s
          AND user_id = %s
        RETURNING id
        """,
        (note_id, user_id),
    ).fetchone()


def cleanup_expired_records(conn):
    conn.execute(
        """
        DELETE FROM sessions
        WHERE expires_at <= now()
           OR last_seen <= now() - interval '30 minutes'
        """
    )
    conn.execute("DELETE FROM account_tokens WHERE expires_at <= now()")
    conn.execute("DELETE FROM rate_limits WHERE expires_at <= now()")
    conn.execute("DELETE FROM oauth_transactions WHERE expires_at <= now()")
    conn.execute(
        """
        DELETE FROM jwt_sessions
        WHERE expires_at <= now()
           OR revoked_at IS NOT NULL
        """
    )
