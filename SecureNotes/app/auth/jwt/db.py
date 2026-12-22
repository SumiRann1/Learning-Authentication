import uuid
from datetime import UTC, datetime, timedelta

from app.auth.security import digest, generate_token


def create_jwt_session_with_refresh(conn, user_id, refresh_ttl):
    session_id = uuid.uuid4()
    refresh_token = generate_token()
    expires_at = datetime.now(UTC) + timedelta(seconds=refresh_ttl)

    conn.execute(
        """
        INSERT INTO jwt_sessions (id, user_id, expires_at)
        VALUES (%s, %s, %s)
        """,
        (session_id, user_id, expires_at),
    )
    conn.execute(
        """
        INSERT INTO refresh_tokens (token_hash, session_id)
        VALUES (%s, %s)
        """,
        (digest(refresh_token), session_id),
    )
    return session_id, refresh_token


def get_active_jwt_session_user(conn, session_id, user_id):
    return conn.execute(
        """
        SELECT u.id, u.email, s.id AS session_id
        FROM jwt_sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.id = %s
          AND s.user_id = %s
          AND s.revoked_at IS NULL
          AND s.expires_at > now()
        """,
        (session_id, user_id),
    ).fetchone()


def rotate_refresh_token(conn, raw_refresh_token):
    token_hash = digest(raw_refresh_token)
    row = conn.execute(
        """
        UPDATE refresh_tokens rt
        SET used = TRUE
        FROM jwt_sessions s
        WHERE rt.token_hash = %s
          AND rt.session_id = s.id
          AND rt.used = FALSE
          AND s.revoked_at IS NULL
          AND s.expires_at > now()
        RETURNING rt.session_id, s.user_id
        """,
        (token_hash,),
    ).fetchone()

    if row is None:
        # Refresh token reuse detected: revoke the whole session family.
        existing = conn.execute(
            """
            SELECT session_id, used
            FROM refresh_tokens
            WHERE token_hash = %s
            """,
            (token_hash,),
        ).fetchone()
        if existing and existing["used"]:
            conn.execute(
                """
                UPDATE jwt_sessions
                SET revoked_at = now()
                WHERE id = %s
                """,
                (existing["session_id"],),
            )
        return None

    new_refresh_token = generate_token()
    conn.execute(
        """
        INSERT INTO refresh_tokens (token_hash, session_id)
        VALUES (%s, %s)
        """,
        (digest(new_refresh_token), row["session_id"]),
    )
    return row["user_id"], row["session_id"], new_refresh_token


def revoke_jwt_session(conn, session_id):
    conn.execute(
        """
        UPDATE jwt_sessions
        SET revoked_at = now()
        WHERE id = %s
        """,
        (session_id,),
    )


def revoke_all_jwt_sessions(conn, user_id):
    conn.execute(
        """
        UPDATE jwt_sessions
        SET revoked_at = now()
        WHERE user_id = %s
          AND revoked_at IS NULL
        """,
        (user_id,),
    )
