# JWT Auth — Architecture, Schema & Step-by-Step Guide

Hybrid **JWT + Refresh Token Rotation** authentication built with **FastAPI**, **PyJWT** (`HS256`), **PostgreSQL** (`psycopg[binary,pool]`), and **Argon2** password hashing (`pwdlib`)—matching the `Basic-Auth` and `Postgres-Cookie-Auth` structure.

> [!NOTE]
> Standard signed JWTs (**JWS**) are Base64URL-encoded, **not encrypted**. Never store passwords, secrets, or sensitive personal data in JWT claims.

---

## 1. End-to-End Request & `Depends()` Flow Diagram

```text
+---------------------------------------------------------------------------------+
|                                   HTTP CLIENT                                   |
+---------------------------------------------------------------------------------+
     |                  |                        |                     |
POST /signup       POST /login             POST /refresh         GET /me, /dashboard
{username,         {username,              {refresh_token}       POST /logout
 password}          password}                                    DELETE /delete
                                                                 (Authorization:
                                                                  Bearer <jwt>)
     |                  |                        |                     |
     v                  v                        v                     v
+---------------------------------------------------------------------------------+
|                              FASTAPI (app/main.py)                              |
|                                                                                 |
| 1. UserCreate    1. UserCreate           1. rotate_refresh_    1. HTTPBearer    |
| 2. create_user   2. verify_password         token(raw)            decode_access |
|    |-- dup->409     (+ DUMMY_HASH)          |-- atomic CAS:       _token(jwt)   |
|    +-- ok ->201     |-- bad -> 401          |   used=FALSE->TRUE  |-- bad ->401 |
|                     +-- ok ->               |   active session    +-- claims    |
|                       create_session_       |-- 1 row:         2. get_active_   |
|                       with_refresh()        |   issue new pair    session_user  |
|                       create_access_        +-- 0 rows:           (sid + sub)   |
|                       token()                   if used=TRUE:     |-- revoked   |
|                       return access+            REVOKE FAMILY     |   -> 401    |
|                       refresh tokens            commit & -> 401   +-- ok ->     |
|                                                                     run route   |
+---------------------------------------------------------------------------------+
     |                  |                        |                     |
     v                  v                        v                     v
+---------------------------------------------------------------------------------+
|                         DATABASE LAYER (app/db.py + Pool)                       |
|                                                                                 |
| INSERT users     SELECT users            UPDATE refresh_tokens SELECT sessions  |
| RETURNING ...    INSERT sessions         (CAS used=FALSE)      JOIN users       |
|                  INSERT refresh_tokens   INSERT new token OR   UPDATE revoked_at|
|                  (SHA-256 token_hash)    UPDATE sessions       or DELETE user   |
+---------------------------------------------------------------------------------+
                                        |
                                        v
+---------------------------------------------------------------------------------+
|                     POSTGRESQL (auth_lab_jwt / auth_lab_jwt_test)               |
|                                                                                 |
|   [ users ] <--- 1:N (CASCADE) --- [ sessions ] <--- 1:N (CASCADE) --- [ refresh_tokens ]
+---------------------------------------------------------------------------------+
```

---

## 2. Database Tables (`sql/schema.sql`)

### Table: `users`
| Column | Type | Constraints / Default | Purpose |
|---|---|---|---|
| `id` | `BIGINT` | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | Auto-increment user ID |
| `username` | `TEXT` | `NOT NULL UNIQUE` | Unique login identifier |
| `password` | `TEXT` | `NOT NULL` | Argon2 password hash (`$argon2...`) |
| `role` | `TEXT` | `NOT NULL DEFAULT 'User' CHECK (role IN ('User', 'Admin'))` | Role for authorization |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT CURRENT_TIMESTAMP` | Account creation timestamp |

### Table: `sessions` (Session Family)
| Column | Type | Constraints / Default | Purpose |
|---|---|---|---|
| `id` | `UUID` | `PRIMARY KEY` | Session family ID (matches JWT `sid` claim) |
| `user_id` | `BIGINT` | `NOT NULL REFERENCES users(id) ON DELETE CASCADE` | Owner user |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT CURRENT_TIMESTAMP` | Family creation time |
| `expires_at` | `TIMESTAMPTZ` | `NOT NULL`, `CHECK (expires_at > created_at)` | Absolute session expiry (7 days default) |
| `revoked_at` | `TIMESTAMPTZ` | Nullable (`NULL` = active) | Instant kill-switch for logout or replay attack |

### Table: `refresh_tokens` (Single-Use Rotating Tokens)
| Column | Type | Constraints / Default | Purpose |
|---|---|---|---|
| `token_hash` | `TEXT` | `PRIMARY KEY`, `CHECK (length(token_hash) = 64)` | SHA-256 hex digest of the raw refresh token |
| `session_id` | `UUID` | `NOT NULL REFERENCES sessions(id) ON DELETE CASCADE` | Parent session family |
| `used` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` | Flipped atomically on `/refresh` to detect replays |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT CURRENT_TIMESTAMP` | Token issuance timestamp |

### Indexes & Privileges
| Object | Definition | Why |
|---|---|---|
| `idx_sessions_user` | `ON sessions(user_id)` | Fast lookup/cleanup of all sessions for a user |
| `idx_sessions_expiry` | `ON sessions(expires_at)` | Fast expired-session cleanup |
| `idx_refresh_session` | `ON refresh_tokens(session_id)` | Fast lookup of refresh tokens per session family |
| `auth_app` grants | `SELECT, INSERT, UPDATE, DELETE` on all 3 tables + sequences | Least-privilege runtime role |

---

## 3. Access JWT Claims (`app/security.py`)

| Claim | Value | Why it is validated |
|---|---|---|
| `sub` | `str(user_id)` | Identifies the authenticated principal (string per RFC 7519) |
| `sid` | `str(session_id)` | Links the JWT to a revocable Postgres session family |
| `iss` | `"jwt-auth-demo"` | Rejects tokens from other issuers/environments |
| `aud` | `"jwt-auth-api"` | Prevents cross-service token replay |
| `iat` | Issued-at UNIX timestamp | Issuance timing |
| `exp` | `iat + 60` (`ACCESS_TOKEN_EXPIRE_SECONDS`) | Short-lived access window |
| `token_type` | `"access"` | Prevents non-access tokens from being accepted |
| `jti` | Random 32-char hex | Unique token identifier for logs/tracing |

Verification enforces a fixed server-side algorithm allowlist (`algorithms=["HS256"]`) and `options={"require": ["sub", "sid", "iss", "aud", "iat", "exp", "token_type"]}`.

---

## 4. API Endpoints & Protection Summary

| Method & Path | Dependency | Required Input / Headers | Responses |
|---|---|---|---|
| `GET /` | None | Public | `200` `{"msg": "hello world"}` |
| `POST /signup` | None | JSON `{username, password}` (`UserCreate`) | `201` user JSON, `409` duplicate, `422` invalid |
| `POST /login` | None | JSON `{username, password}` (`UserCreate`) | `200` `{access_token, refresh_token, token_type, expires_in, user}`, `401` |
| `POST /refresh` | None | JSON `{refresh_token}` (`RefreshRequest`) | `200` new `{access_token, refresh_token, ...}`, `401` (revokes family on replay) |
| `GET /me` | `get_current_user` | `Authorization: Bearer <access_token>` | `200` `{id, username, role}`, `401` |
| `GET /dashboard` | `get_current_user` | `Authorization: Bearer <access_token>` | `200` user or admin greeting, `401` |
| `POST /logout` | `get_current_user` | `Authorization: Bearer <access_token>` | `200` revokes session family (kills access JWT & refresh tokens) |
| `DELETE /delete` | `get_current_user` | `Authorization: Bearer <access_token>` | `200` deletes user & cascades sessions/tokens |

---

## 5. Step-by-Step Implementation Breakdown

1. **`sql/schema.sql`**: Defines `users`, `sessions`, and `refresh_tokens` with `CHECK` constraints, `ON DELETE CASCADE`, indexes, and `auth_app` grants.
2. **`app/security.py`**: Manages Argon2 hashing (`PasswordHash.recommended()`), `DUMMY_HASH`, `generate_token()`, `hash_token()` (SHA-256), `create_access_token()`, and `decode_access_token()`.
3. **`app/db.py`**: Manages `ConnectionPool` (`make_pool` / `open_pool` / `close_pool` / `get_conn`), user CRUD (`UniqueViolation` handled in `create_user`), `create_session_with_refresh()`, `get_active_session_user()`, `rotate_refresh_token()` (atomic CAS + family revocation on replay), and `revoke_session()`.
4. **`app/main.py`**: Wires FastAPI `lifespan`, `HTTPBearer`, `get_current_user()`, `UserCreate`, `RefreshRequest`, and all routes.

---

## 6. Project Structure

```text
JWT-Auth/
├── app/
│   ├── db.py          # ConnectionPool, user CRUD, sessions & atomic refresh rotation
│   ├── main.py        # FastAPI routes, lifespan & HTTPBearer dependency
│   └── security.py    # Argon2 hasher, DUMMY_HASH, SHA-256 helpers, JWT encode/decode
├── sql/
│   └── schema.sql     # users, sessions & refresh_tokens tables + auth_app grants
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
# 1. Apply schema (if not already applied)
docker exec -i auth-lab-postgres psql -U postgres -d auth_lab_jwt -v ON_ERROR_STOP=1 < JWT-Auth/sql/schema.sql
docker exec -i auth-lab-postgres psql -U postgres -d auth_lab_jwt_test -v ON_ERROR_STOP=1 < JWT-Auth/sql/schema.sql

# 2. Lint, format check, and run tests (from repo root)
.venv/bin/ruff check --ignore=B008 JWT-Auth && .venv/bin/ruff format --check JWT-Auth
.venv/bin/pytest -v JWT-Auth
```

For full `curl` + `psql` walkthrough commands, see [CLI_TESTING.md](CLI_TESTING.md).
