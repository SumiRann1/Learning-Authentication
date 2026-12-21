CREATE TABLE IF NOT EXISTS oauth_transactions (
    state_hash TEXT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    session_binding TEXT NOT NULL,
    verifier_enc TEXT NOT NULL,
    nonce_hash TEXT NOT NULL,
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

CREATE TABLE IF NOT EXISTS oidc_identities (
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    user_id BIGINT NOT NULL,
    email TEXT,
    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (issuer, subject)
);

CREATE INDEX IF NOT EXISTS idx_oidc_user
ON oidc_identities(user_id);

CREATE INDEX IF NOT EXISTS idx_oauth_expiry
ON oauth_transactions(expires_at);

GRANT SELECT, INSERT, UPDATE, DELETE
ON oauth_transactions, oauth_connections, oidc_identities
TO auth_app;