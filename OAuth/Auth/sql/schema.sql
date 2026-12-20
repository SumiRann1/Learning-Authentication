CREATE TABLE IF NOT EXISTS oauth_transactions (
    state_hash TEXT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    session_binding TEXT NOT NULL,
    verifier_enc TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_connections (
    user_id BIGINT NOT NULL,
    provider TEXT NOT NULL,
    access_token_enc TEXT NOT NULL,
    refresh_token_enc TEXT,
    expires_at TIMESTAMPTZ NOT NULL,
    scope TEXT NOT NULL,

    PRIMARY KEY (user_id, provider)
);

CREATE INDEX IF NOT EXISTS idx_oauth_expiry
ON oauth_transactions(expires_at);

GRANT SELECT, INSERT, UPDATE, DELETE
ON oauth_transactions, oauth_connections
TO auth_app;