# OAuth 2.0 + OpenID Connect (OIDC) — Architecture, Schema & Guide

Production-style **OAuth 2.0 Authorization Code + PKCE** paired with **OpenID Connect (OIDC)** identity verification, built with **FastAPI**, **PostgreSQL** (`psycopg[binary,pool]`), **PyJWT** (`RS256` + JWKS), **Fernet** encryption (`cryptography`), and **httpx**.

> [!NOTE]
> - **OAuth 2.0** delegates *access* (`access_token` / `refresh_token` encrypted at rest in `oauth_connections`).
> - **OIDC** verifies *identity* (`id_token` signed with `RS256`, bound by `nonce`, mapped by `(issuer, subject)` in `oidc_identities` — never by email alone).

---

## 1. End-to-End OAuth 2.0 + OIDC Flow Diagram

```text
+-----------------------+       +-------------------------+       +--------------------+
|   Client / Browser    |       |    FastAPI (app/main)   |       |  OAuth/OIDC IdP    |
+-----------------------+       +-------------------------+       +--------------------+
           |                                 |                              |
           | 1. GET /oauth/google/start      |                              |
           |    (X-User-Id, X-Session-Id)    |                              |
           |-------------------------------->|                              |
           |                                 | - Generate `state`, `nonce`, |
           |                                 |   PKCE (`verifier`,          |
           |                                 |   `challenge`)               |
           |                                 | - Hash `state`, `nonce`,     |
           |                                 |   `session_id` (SHA-256)     |
           |                                 | - Encrypt `verifier` (Fernet)|
           |                                 | - INSERT oauth_transactions  |
           | 2. {authorization_url,          |                              |
           |     state, nonce}               |                              |
           |<--------------------------------|                              |
           |                                                                |
           | 3. Open authorization_url (user logs in & approves)            |
           |--------------------------------------------------------------->|
           | 4. Redirect back with ?code=...&state=...                      |
           |<---------------------------------------------------------------|
           |                                 |                              |
           | 5. GET /oauth/google/callback   |                              |
           |    ?code=...&state=...          |                              |
           |    (X-User-Id, X-Session-Id)    |                              |
           |-------------------------------->|                              |
           |                                 | - Atomic DELETE FROM         |
           |                                 |   oauth_transactions         |
           |                                 |   (state + user + session    |
           |                                 |    + not expired)            |
           |                                 |   RETURNING verifier_enc,    |
           |                                 |             nonce_hash       |
           |                                 | - Decrypt `verifier_enc`     |
           |                                 |                              |
           |                                 | 6. POST PROVIDER_TOKEN_URL   |
           |                                 |    (code + verifier + secret)|
           |                                 |----------------------------->|
           |                                 | 7. {access_token, id_token,  |
           |                                 |     refresh_token, scope}    |
           |                                 |<-----------------------------|
           |                                 | - Verify `id_token` (RS256,  |
           |                                 |   JWKS, iss, aud, exp, nonce)|
           |                                 | - UPSERT oidc_identities     |
           |                                 |   (iss, sub) -> 409 if owned |
           |                                 |   by another user            |
           |                                 | - Encrypt tokens (Fernet)    |
           |                                 | - UPSERT oauth_connections   |
           | 8. {connected: true, scope,     |                              |
           |     expires_at}                 |                              |
           |<--------------------------------|                              |
```

---

## 2. Database Tables (`sql/schema.sql`)

### Table: `oauth_transactions` (Short-lived in-flight flows)
| Column | Type | Constraints | Purpose |
|---|---|---|---|
| `state_hash` | `TEXT` | `PRIMARY KEY` | SHA-256 hash of `state` (blocks callback CSRF) |
| `user_id` | `BIGINT` | `NOT NULL` | Local user who started the flow |
| `session_binding` | `TEXT` | `NOT NULL` | SHA-256 hash of caller's session ID (prevents account-swap) |
| `verifier_enc` | `TEXT` | `NOT NULL` | Fernet-encrypted PKCE `code_verifier` |
| `nonce_hash` | `TEXT` | `NOT NULL` | SHA-256 hash of OIDC `nonce` (blocks ID-token replay) |
| `expires_at` | `TIMESTAMPTZ` | `NOT NULL` | Short TTL (`+300s`); indexed by `idx_oauth_expiry` |

### Table: `oauth_connections` (Persistent encrypted provider tokens)
| Column | Type | Constraints | Purpose |
|---|---|---|---|
| `user_id` | `BIGINT` | `NOT NULL`, `PRIMARY KEY (user_id, provider)` | Owner user |
| `provider` | `TEXT` | `NOT NULL`, `PRIMARY KEY (user_id, provider)` | Provider name (e.g. `google`) |
| `access_token_enc` | `TEXT` | `NOT NULL` | Fernet-encrypted provider access token |
| `refresh_token_enc` | `TEXT` | Nullable | Fernet-encrypted refresh token (preserved via `COALESCE`) |
| `expires_at` | `TIMESTAMPTZ` | `NOT NULL` | Provider access token expiry |
| `scope` | `TEXT` | `NOT NULL` | Granted scopes string |

### Table: `oidc_identities` (Stable external identity mapping)
| Column | Type | Constraints | Purpose |
|---|---|---|---|
| `issuer` | `TEXT` | `NOT NULL`, `PRIMARY KEY (issuer, subject)` | Exact provider `iss` claim |
| `subject` | `TEXT` | `NOT NULL`, `PRIMARY KEY (issuer, subject)` | Stable provider `sub` claim |
| `user_id` | `BIGINT` | `NOT NULL` | Local user linked to this identity (indexed by `idx_oidc_user`) |
| `email` | `TEXT` | Nullable | Informational only — never used as identity key |
| `email_verified` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` | Provider's `email_verified` flag |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT CURRENT_TIMESTAMP` | Link timestamp |

---

## 3. API Endpoints & Protection Summary

| Method & Path | Headers | Query Params | Responses |
|---|---|---|---|
| `GET /` | None | None | `200` `{"msg": "hello world"}` |
| `GET /oauth/{provider}/start` | `X-User-Id`, `X-Session-Id` | None | `200` `{authorization_url, state, nonce}`, `401`, `404` |
| `GET /oauth/{provider}/callback` | `X-User-Id`, `X-Session-Id` | `code`, `state` | `200` `{connected: true, provider, scope, expires_at}`, `400`, `401`, `404`, `409`, `502` |
| `GET /oauth/{provider}/status` | `X-User-Id`, `X-Session-Id` | None | `200` `{connected, provider, ...}`, `401`, `404` |
| `DELETE /oauth/{provider}/disconnect` | `X-User-Id`, `X-Session-Id` | None | `200` `{connected: false, provider}`, `401`, `404` |

*(In a full app, replace the demo `X-User-Id` / `X-Session-Id` headers in `get_current_session()` with your Cookie Session or JWT `get_current_user` dependency.)*

---

## 4. Required Environment Variables

| Variable | Example / Purpose |
|---|---|
| `DATABASE_URL` | `postgresql://auth_app:local_auth_password@127.0.0.1:5433/auth_lab_oauth` |
| `OAUTH_ENCRYPTION_KEY` | Fernet key from `Fernet.generate_key().decode()` |
| `OAUTH_CLIENT_ID` | Provider client ID (also verified as `id_token` `aud`) |
| `OAUTH_CLIENT_SECRET` | Provider client secret |
| `OAUTH_REDIRECT_URI` | `http://127.0.0.1:8000/oauth/google/callback` |
| `PROVIDER_AUTH_URL` | `https://accounts.google.com/o/oauth2/v2/auth` |
| `PROVIDER_TOKEN_URL` | `https://oauth2.googleapis.com/token` |
| `OIDC_ISSUER` | `https://accounts.google.com` |
| `OIDC_JWKS_URL` | `https://www.googleapis.com/oauth2/v3/certs` |

---

## 5. Security Properties
- **PKCE (`S256`):** `secrets.token_urlsafe(32)` (43 chars per RFC 7636) prevents intercepted authorization codes from being redeemed.
- **Single-use `state`:** `consume_transaction()` atomically deletes the transaction matching `(state_hash, user_id, session_binding)` and `expires_at > CURRENT_TIMESTAMP`.
- **`id_token` verification:** Fixed `algorithms=["RS256"]` allowlist via `PyJWKClient`, verifying `iss`, `sub`, `aud`, `exp`, `iat`, and constant-time `nonce_hash` comparison (`secrets.compare_digest`).
- **No cross-user account hijacking:** `upsert_oidc_identity()` guards `ON CONFLICT (issuer, subject) DO UPDATE ... WHERE oidc_identities.user_id = EXCLUDED.user_id`, returning `None` -> `409 Conflict` if another user already owns that identity.
- **Encrypted at rest:** `verifier_enc`, `access_token_enc`, and `refresh_token_enc` use `Fernet` (AES-128-CBC + HMAC-SHA256); `decrypt()` catches `InvalidToken` cleanly.

---

## 6. Project Structure

```text
OAuth/Auth/
├── app/
│   ├── db.py              # ConnectionPool, transactions, connections & OIDC identities
│   ├── httpException.py   # HTTP error helpers (401, 404, 409, 500, 502, 503, 504)
│   ├── main.py            # FastAPI routes, lifespan & OAuth/OIDC flow
│   └── security.py        # Fernet, SHA-256, state, PKCE, nonce & RS256 ID token verify
├── sql/
│   └── schema.sql         # oauth_transactions, oauth_connections & oidc_identities
├── tests/
│   ├── conftest.py
│   ├── test_db.py
│   ├── test_main.py
│   └── test_security.py
├── CLI_TESTING.md
└── README.md
```

---

## 7. Quick Setup & Test Commands

```bash
# 1. Apply schema to both databases
docker exec -i auth-lab-postgres psql -U postgres -d auth_lab_oauth -v ON_ERROR_STOP=1 < OAuth/Auth/sql/schema.sql
docker exec -i auth-lab-postgres psql -U postgres -d auth_lab_oauth_test -v ON_ERROR_STOP=1 < OAuth/Auth/sql/schema.sql

# 2. Lint, format check, and run tests (from repo root)
.venv/bin/ruff check --ignore=B008 OAuth/Auth && .venv/bin/ruff format --check OAuth/Auth
.venv/bin/pytest -v OAuth/Auth
```

For step-by-step `curl` and `psql` commands, see [CLI_TESTING.md](CLI_TESTING.md).
