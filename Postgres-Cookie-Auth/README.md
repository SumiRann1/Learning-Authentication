# Postgres Cookie Auth — Architecture, Schema & Step-by-Step Guide

Stateful **cookie-based authentication** backed by **PostgreSQL** (`psycopg[binary,pool]`), **Argon2** password hashing (`pwdlib`), and **Origin + CSRF token** protection—matching the `Basic-Auth` project structure.

---

## 1. End-to-End Request & `Depends()` Flow Diagram

```text
+------------------------------------------------------------------------------+
|                                 HTTP CLIENT                                  |
+------------------------------------------------------------------------------+
       |                    |                         |                   |
  POST /signup         POST /login               GET /me             POST /logout
  {username,           {username,                GET /dashboard      DELETE /delete
   password}            password}                (Cookie: session)   (Cookie + Origin
       |                    |                         |               + X-CSRF-Token)
       v                    v                         v                   v
+------------------------------------------------------------------------------+
|                           FASTAPI (app/main.py)                              |
|                                                                              |
|  1. UserCreate       1. UserCreate             1. get_current_session()      |
|     (Pydantic)          (Pydantic)                (Cookie: session)          |
|  2. create_user()    2. get_user()                |-- missing/expired        |
|     |-- dup -> 409      verify_password()         |   /revoked ----> 401     |
|     +-- ok  -> 201      (+ DUMMY_HASH)            +-- valid -> current_user  |
|                         |-- bad -> 401                 |                     |
|                         +-- ok  -> create_session()    |---> GET /me, /dash  |
|                                    Set-Cookie:         |     200 JSON        |
|                                    session=raw         |                     |
|                                    (HttpOnly, Lax)     +---> require_csrf()  |
|                                    JSON: {csrf_token}        |-- bad Origin  |
|                                                              |   or CSRF->403|
|                                                              +-- ok:         |
|                                                                revoke_session|
|                                                                or delete_user|
|                                                                + clear cookie|
+------------------------------------------------------------------------------+
       |                    |                         |                   |
       v                    v                         v                   v
+------------------------------------------------------------------------------+
|                     DATABASE LAYER (app/db.py + ConnectionPool)              |
|                                                                              |
|  INSERT users        SELECT users               SELECT browser_sessions      |
|  RETURNING ...       INSERT browser_sessions    JOIN users                   |
|                      (token_hash, csrf_hash)    UPDATE last_seen_at          |
|                                                 UPDATE revoked_at / DELETE   |
+------------------------------------------------------------------------------+
                                       |
                                       v
+------------------------------------------------------------------------------+
|                        POSTGRESQL (auth_lab / auth_lab_test)                 |
|                                                                              |
|   [ users ] <--- 1 : N (ON DELETE CASCADE) --- [ browser_sessions ]          |
+------------------------------------------------------------------------------+
```

---

## 2. Database Tables (`sql/schema.sql`)

### Table: `users`
| Column | Type | Constraints / Default | Purpose |
|---|---|---|---|
| `id` | `BIGINT` | `GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | Auto-increment user ID |
| `username` | `TEXT` | `NOT NULL UNIQUE` | Unique login identifier |
| `password` | `TEXT` | `NOT NULL` | Argon2 password hash (`$argon2...`, never plaintext) |
| `role` | `TEXT` | `NOT NULL DEFAULT 'User' CHECK (role IN ('User', 'Admin'))` | Role for authorization |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT CURRENT_TIMESTAMP` | Account creation timestamp (UTC) |

### Table: `browser_sessions`
| Column | Type | Constraints / Default | Purpose |
|---|---|---|---|
| `token_hash` | `TEXT` | `PRIMARY KEY`, `CHECK (length(token_hash) = 64)` | SHA-256 hex digest of the raw `session` cookie |
| `user_id` | `BIGINT` | `NOT NULL REFERENCES users(id) ON DELETE CASCADE` | Owner user; deleting user deletes all their sessions |
| `csrf_hash` | `TEXT` | `NOT NULL`, `CHECK (length(csrf_hash) = 64)` | SHA-256 hex digest of the session-bound CSRF token |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT CURRENT_TIMESTAMP` | Session creation time |
| `last_seen_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT CURRENT_TIMESTAMP` | Updated on each valid authenticated request |
| `expires_at` | `TIMESTAMPTZ` | `NOT NULL`, `CHECK (expires_at > created_at)` | Absolute expiry timestamp (`+900s` default) |
| `revoked_at` | `TIMESTAMPTZ` | Nullable (`NULL` = active) | Set on logout for immediate revocation + audit trail |

### Indexes & Privileges
| Object | Definition | Why |
|---|---|---|
| `idx_sessions_user` | `ON browser_sessions(user_id)` | Fast lookup/cleanup of all sessions for a user |
| `idx_sessions_expiry` | `ON browser_sessions(expires_at)` | Fast expired-session cleanup queries |
| `auth_app` grants | `SELECT, INSERT, UPDATE, DELETE` on both tables + sequence usage | Least-privilege runtime role (cannot `DROP` or `ALTER` tables) |

---

## 3. API Endpoints & Protection Summary

| Method & Path | Dependency | Required Credentials / Headers | Responses |
|---|---|---|---|
| `GET /` | None | Public | `200` `{"msg": "hello world"}` |
| `POST /signup` | None | JSON `{username, password}` (`UserCreate`) | `201` user JSON, `409` duplicate, `422` invalid |
| `POST /login` | None | JSON `{username, password}` (`UserCreate`) | `200` sets `session` cookie + returns `csrf_token`, `401` invalid |
| `GET /me` | `get_current_session` | `Cookie: session=<token>` | `200` `{id, username, role}`, `401` invalid/expired/revoked |
| `GET /dashboard` | `get_current_session` | `Cookie: session=<token>` | `200` user or admin greeting, `401` |
| `POST /logout` | `require_csrf` | `Cookie: session`, `Origin`, `X-CSRF-Token` | `200` revokes session & clears cookie, `401`, `403` |
| `DELETE /delete` | `require_csrf` | `Cookie: session`, `Origin`, `X-CSRF-Token` | `200` deletes user (cascades sessions) & clears cookie, `401`, `403` |

---

## 4. Step-by-Step Implementation Breakdown

### Step 1: Schema & Least-Privilege Role (`sql/schema.sql`)
- Creates `users` and `browser_sessions` with `CHECK` constraints (`length = 64` for SHA-256 hex hashes, `expires_at > created_at`) and `ON DELETE CASCADE`.
- Run once by the `postgres` admin user; the FastAPI app connects as the restricted `auth_app` user.

### Step 2: Hashing & Token Helpers (`app/security.py`)
- **Passwords:** `hash_password()` and `verify_password()` use `PasswordHash.recommended()` (Argon2). `DUMMY_HASH` ensures unknown usernames still pay verification time.
- **Session & CSRF tokens:** `generate_token()` uses `secrets.token_urlsafe(32)`; `hash_token()` creates 64-char SHA-256 digests so raw tokens are never stored in Postgres.
- **CSRF comparison:** `verify_csrf_token()` uses `secrets.compare_digest()` for constant-time comparison.

### Step 3: Pooled Database Layer (`app/db.py`)
- Configures `ConnectionPool(DATABASE_URL, open=False, kwargs={"row_factory": dict_row})`.
- `get_conn()` opens the pool lazily if closed, yields a pooled connection, commits on success, and rolls back on exception.
- `create_user()` uses `INSERT ... RETURNING ...` and catches `psycopg.errors.UniqueViolation` to avoid signup race conditions.
- `create_session()`, `get_session()`, and `revoke_session()` manage stateful sessions in `browser_sessions`.

### Step 4: FastAPI Routes & Cookie/CSRF Dependencies (`app/main.py`)
- `lifespan()` opens `pool` on startup and closes it cleanly on shutdown.
- `POST /login` sets `HttpOnly`, `SameSite=lax`, `Path=/` (and `Secure=True` when `LOCAL_HTTP=0`) on the `session` cookie and returns `csrf_token` in JSON.
- `get_current_session()` reads `session=Cookie(default=None)` and calls `get_session()`.
- `require_csrf()` chains `get_current_session()`, checks `Origin` against `TRUSTED_ORIGINS`, and validates `X-CSRF-Token` before allowing state-changing requests (`/logout`, `/delete`).

---

## 5. Project Structure

```text
Postgres-Cookie-Auth/
├── app/
│   ├── db.py          # ConnectionPool, get_conn, user & session queries
│   ├── main.py        # FastAPI routes, lifespan, cookie + CSRF dependencies
│   └── security.py    # Argon2 hasher, DUMMY_HASH, SHA-256 token & CSRF helpers
├── sql/
│   └── schema.sql     # users & browser_sessions tables + auth_app grants
├── tests/
│   ├── conftest.py
│   ├── test_db.py
│   ├── test_main.py
│   └── test_security.py
├── requirements.txt
└── README.md
```

---

## 6. Local Setup, Test & `curl` Walkthrough

### 1. Install `psycopg[binary,pool]` in your root `.venv`
```bash
uv pip install -r Postgres-Cookie-Auth/requirements.txt
```

### 2. Start Postgres and apply `sql/schema.sql`
```bash
docker start auth-lab-postgres
docker exec -i auth-lab-postgres psql -U postgres -d auth_lab -v ON_ERROR_STOP=1 < Postgres-Cookie-Auth/sql/schema.sql
docker exec -i auth-lab-postgres psql -U postgres -d auth_lab_test -v ON_ERROR_STOP=1 < Postgres-Cookie-Auth/sql/schema.sql
```

### 3. Run Ruff and tests
```bash
.venv/bin/ruff check --ignore=B008 Postgres-Cookie-Auth && .venv/bin/ruff format --check Postgres-Cookie-Auth
.venv/bin/pytest -v Postgres-Cookie-Auth
```

### 4. Run the server and test with `curl`
```bash
cd Postgres-Cookie-Auth
LOCAL_HTTP=1 ../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

In another terminal:
```bash
# 1. Sign up
curl -i -X POST http://127.0.0.1:8000/signup \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"AlicePass123!"}'

# 2. Log in (saves HttpOnly session cookie to cookies.txt, prints csrf_token)
curl -i -c cookies.txt -X POST http://127.0.0.1:8000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"AlicePass123!"}'

# 3. Access protected routes using the cookie
curl -i -b cookies.txt http://127.0.0.1:8000/me
curl -i -b cookies.txt http://127.0.0.1:8000/dashboard

# 4. Log out (replace <CSRF_TOKEN> from step 2)
curl -i -b cookies.txt -c cookies.txt -X POST http://127.0.0.1:8000/logout \
  -H "Origin: http://127.0.0.1:8000" \
  -H "X-CSRF-Token: <CSRF_TOKEN>"

# 5. Confirm revoked session is rejected (401)
curl -i -b cookies.txt http://127.0.0.1:8000/me
```
