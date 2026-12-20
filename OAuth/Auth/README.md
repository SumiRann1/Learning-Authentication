# OAuth 2.0 (Authorization Code + PKCE) — Architecture, Schema & Guide

Production-style **OAuth 2.0 Authorization Code + PKCE** flow built with **FastAPI**, **PostgreSQL** (`psycopg[binary,pool]`), **Fernet** authenticated encryption (`cryptography`), and **httpx**—matching the `Basic-Auth`, `Postgres-Cookie-Auth`, and `JWT-Auth` structure.

> [!NOTE]
> Unlike Basic, Cookie, or JWT auth (which identify your user), this flow **connects an already logged-in user** to an external provider (e.g. Google) and stores the provider's tokens encrypted at rest.

---

## 1. End-to-End Flow Diagram

```text
+-----------------------+       +-------------------------+       +--------------------+
|   Client / Browser    |       |    FastAPI (app/main)   |       |  OAuth Provider    |
+-----------------------+       +-------------------------+       +--------------------+
           |                                 |                              |
           | 1. GET /oauth/google/start      |                              |
           |    (X-User-Id, X-Session-Id)    |                              |
           |-------------------------------->|                              |
           |                                 | - Generate `state` + PKCE    |
           |                                 |   (`verifier`, `challenge`)  |
           |                                 | - Hash `state` & session     |
           |                                 | - Encrypt `verifier` (Fernet)|
           |                                 | - INSERT oauth_transactions  |
           | 2. {authorization_url, state}   |                              |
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
           |                                 |   RETURNING verifier_enc     |
           |                                 | - Decrypt `verifier_enc`     |
           |                                 |                              |
           |                                 | 6. POST PROVIDER_TOKEN_URL   |
           |                                 |    (code + verifier + secret)|
           |                                 |----------------------------->|
           |                                 | 7. {access_token,            |
           |                                 |     refresh_token, scope}    |
           |                                 |<-----------------------------|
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

---

## 3. API Endpoints & Protection Summary

| Method & Path | Headers | Query Params | Responses |
|---|---|---|---|
| `GET /` | None | None | `200` `{"msg": "hello world"}` |
| `GET /oauth/{provider}/start` | `X-User-Id`, `X-Session-Id` | None | `200` `{authorization_url, state}`, `401`, `404` |
| `GET /oauth/{provider}/callback` | `X-User-Id`, `X-Session-Id` | `code`, `state` | `200` `{connected: true, provider, scope, expires_at}`, `400`, `401`, `404`, `502` |
| `GET /oauth/{provider}/status` | `X-User-Id`, `X-Session-Id` | None | `200` `{connected, provider, ...}`, `401`, `404` |
| `DELETE /oauth/{provider}/disconnect` | `X-User-Id`, `X-Session-Id` | None | `200` `{connected: false, provider}`, `401`, `404` |

*(In a full app, replace the demo `X-User-Id` / `X-Session-Id` headers in `get_current_session()` with your Cookie Session or JWT `get_current_user` dependency.)*

---

## 4. Required Environment Variables

| Variable | Example / Purpose |
|---|---|
| `DATABASE_URL` | `postgresql://auth_app:local_auth_password@127.0.0.1:5433/auth_lab_oauth` |
| `OAUTH_ENCRYPTION_KEY` | Fernet key from `Fernet.generate_key().decode()` |
| `OAUTH_CLIENT_ID` | Provider client ID |
| `OAUTH_CLIENT_SECRET` | Provider client secret |
| `OAUTH_REDIRECT_URI` | `http://127.0.0.1:8000/oauth/google/callback` |
| `PROVIDER_AUTH_URL` | `https://accounts.google.com/o/oauth2/v2/auth` |
| `PROVIDER_TOKEN_URL` | `https://oauth2.googleapis.com/token` |

---

## 5. Security Properties
- **PKCE (`S256`):** `secrets.token_urlsafe(32)` (43 chars per RFC 7636) prevents intercepted authorization codes from being redeemed.
- **Single-use `state`:** `consume_transaction()` uses an atomic `DELETE ... WHERE state_hash = %s AND user_id = %s AND session_binding = %s AND expires_at > CURRENT_TIMESTAMP RETURNING verifier_enc`.
- **Encrypted at rest:** `verifier_enc`, `access_token_enc`, and `refresh_token_enc` are encrypted with `Fernet` (AES-128-CBC + HMAC-SHA256) and never returned in API responses.
- **Preserved refresh tokens:** `upsert_connection()` uses `COALESCE(EXCLUDED.refresh_token_enc, oauth_connections.refresh_token_enc)` so re-authorizing doesn't wipe out an existing refresh token.

---

## 6. Project Structure

```text
OAuth/Auth/
├── app/
│   ├── db.py              # ConnectionPool, transactions & connections CRUD
│   ├── httpException.py   # HTTP error helpers (401, 404, 500, 502, 503, 504)
│   ├── main.py            # FastAPI routes, lifespan & OAuth flow
│   └── security.py        # Fernet encrypt/decrypt, SHA-256 hash, state & PKCE
├── sql/
│   └── schema.sql         # oauth_transactions & oauth_connections + auth_app grants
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
