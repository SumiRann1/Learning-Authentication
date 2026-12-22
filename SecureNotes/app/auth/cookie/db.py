def increment_rate_limit(conn, bucket, expires_at):
    row = conn.execute(
        """
        INSERT INTO rate_limits (bucket, hits, expires_at)
        VALUES (%s, 1, to_timestamp(%s))
        ON CONFLICT (bucket) DO UPDATE
            SET hits = LEAST(rate_limits.hits + 1, 1000000)
        RETURNING hits
        """,
        (bucket, expires_at),
    ).fetchone()
    return row["hits"]


def lock_email(conn, email):
    conn.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
        (email,),
    )


def get_user_id_by_email(conn, email, for_update=False):
    query = "SELECT id FROM users WHERE email = %s"
    if for_update:
        query += " FOR UPDATE"
    return conn.execute(query, (email,)).fetchone()


def get_user_for_login(conn, email):
    return conn.execute(
        """
        SELECT id, email, password_hash
        FROM users
        WHERE email = %s
        FOR UPDATE
        """,
        (email,),
    ).fetchone()


def get_user_for_update_by_id(conn, user_id):
    return conn.execute(
        """
        SELECT id, email, password_hash
        FROM users
        WHERE id = %s
        FOR UPDATE
        """,
        (user_id,),
    ).fetchone()


def get_user_for_update_by_email(conn, email):
    return conn.execute(
        """
        SELECT id, email
        FROM users
        WHERE email = %s
        FOR UPDATE
        """,
        (email,),
    ).fetchone()


def create_user(conn, email, encoded_password):
    return conn.execute(
        """
        INSERT INTO users (email, password_hash)
        VALUES (%s, %s)
        ON CONFLICT (email) DO NOTHING
        RETURNING id, email
        """,
        (email, encoded_password),
    ).fetchone()


def update_user_password(conn, user_id, encoded_password):
    conn.execute(
        """
        UPDATE users
        SET password_hash = %s
        WHERE id = %s
        """,
        (encoded_password, user_id),
    )


def create_account_token(conn, token_hash, email, purpose, minutes):
    conn.execute(
        """
        INSERT INTO account_tokens (token_hash, email, purpose, expires_at)
        VALUES (%s, %s, %s, now() + make_interval(mins => %s))
        """,
        (token_hash, email, purpose, minutes),
    )


def get_valid_account_token(conn, token_hash, purpose):
    return conn.execute(
        """
        SELECT email
        FROM account_tokens
        WHERE token_hash = %s
          AND purpose = %s
          AND expires_at > now()
        """,
        (token_hash, purpose),
    ).fetchone()


def consume_account_token(conn, token_hash, purpose):
    return conn.execute(
        """
        DELETE FROM account_tokens
        WHERE token_hash = %s
          AND purpose = %s
          AND expires_at > now()
        RETURNING email
        """,
        (token_hash, purpose),
    ).fetchone()


def delete_verify_tokens(conn, email):
    conn.execute(
        """
        DELETE FROM account_tokens
        WHERE email = %s
          AND purpose = 'verify'
        """,
        (email,),
    )


def get_session_owner(conn, token_hash):
    return conn.execute(
        """
        SELECT user_id
        FROM sessions
        WHERE token_hash = %s
        """,
        (token_hash,),
    ).fetchone()


def touch_session(conn, token_hash, user_id):
    return conn.execute(
        """
        UPDATE sessions
        SET last_seen = now()
        WHERE token_hash = %s
          AND user_id = %s
          AND expires_at > now()
          AND last_seen > now() - interval '30 minutes'
        RETURNING token_hash
        """,
        (token_hash, user_id),
    ).fetchone()


def create_session(conn, token_hash, user_id):
    conn.execute(
        """
        INSERT INTO sessions (token_hash, user_id, expires_at)
        VALUES (%s, %s, now() + interval '8 hours')
        """,
        (token_hash, user_id),
    )


def delete_session(conn, token_hash, user_id=None):
    if user_id is None:
        conn.execute(
            "DELETE FROM sessions WHERE token_hash = %s",
            (token_hash,),
        )
    else:
        conn.execute(
            """
            DELETE FROM sessions
            WHERE token_hash = %s
              AND user_id = %s
            """,
            (token_hash, user_id),
        )


def revoke_user_sessions(conn, user):
    conn.execute(
        "DELETE FROM sessions WHERE user_id = %s",
        (user["id"],),
    )
    conn.execute(
        """
        DELETE FROM account_tokens
        WHERE email = %s
          AND purpose = 'reset'
        """,
        (user["email"],),
    )
