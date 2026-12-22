def create_oauth_transaction(conn, state_hash, provider, binding_hash, code_verifier):
    conn.execute(
        """
        INSERT INTO oauth_transactions
            (state_hash, provider, binding_hash, code_verifier, expires_at)
        VALUES (%s, %s, %s, %s, now() + interval '5 minutes')
        """,
        (state_hash, provider, binding_hash, code_verifier),
    )


def consume_oauth_transaction(conn, state_hash, provider, binding_hash):
    return conn.execute(
        """
        DELETE FROM oauth_transactions
        WHERE state_hash = %s
          AND provider = %s
          AND binding_hash = %s
          AND expires_at > now()
        RETURNING code_verifier
        """,
        (state_hash, provider, binding_hash),
    ).fetchone()


def get_oauth_account(conn, provider, provider_user_id):
    return conn.execute(
        """
        SELECT user_id, email
        FROM oauth_accounts
        WHERE provider = %s
          AND provider_user_id = %s
        """,
        (provider, provider_user_id),
    ).fetchone()


def create_oauth_account(conn, provider, provider_user_id, user_id, email):
    conn.execute(
        """
        INSERT INTO oauth_accounts (provider, provider_user_id, user_id, email)
        VALUES (%s, %s, %s, %s)
        ON CONFLICT (provider, provider_user_id) DO NOTHING
        """,
        (provider, provider_user_id, user_id, email),
    )


def create_oauth_user(conn, email):
    return conn.execute(
        """
        INSERT INTO users (email, password_hash)
        VALUES (%s, NULL)
        ON CONFLICT (email) DO NOTHING
        RETURNING id, email
        """,
        (email,),
    ).fetchone()
