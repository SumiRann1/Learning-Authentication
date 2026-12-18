# Basic Auth — Architecture, Schema & Step-by-Step Guide

Stateless **HTTP Basic Authentication** (RFC 7617) built with **FastAPI**, **SQLite** (`sqlite3`), and **Argon2** password hashing (`pwdlib`), using `HTTPBasic` and Pydantic request validation.

> [!WARNING]
> HTTP Basic sends `Authorization: Basic <base64(username:password)>` on every protected request. Base64 is reversible encoding, not encryption—always use **HTTPS (TLS)** outside local `127.0.0.1` testing.

---

## 1. End-to-End Request & `Depends()` Flow Diagram

```text
+------------------------------------------------------------------------------+
|                                 HTTP CLIENT                                  |
+------------------------------------------------------------------------------+
       |                       |                               |
    GET /                POST /signup              GET /me, POST /login,
  (public)               {username,                GET /dashboard, DELETE /delete
                          password}                (Authorization: Basic base64)
       |                       |                               |
       v                       v                               v
+------------------------------------------------------------------------------+
|                           FASTAPI (app/main.py)                              |
|                                                                              |
|  root() -> 200        1. UserCreate (Pydantic)  1. http_basic (HTTPBasic)    |
|  {"msg":              2. get_user(username)        |-- missing/bad -> 401    |
|   "hello world"}         |-- exists -> 409         +-- ok -> credentials     |
|                       3. create_user()          2. get_current_user()        |
|                          -> 201 {id,               |-- get_user(username)    |
|                             username, role}        |-- verify_password()     |
|                                                    |   (+ DUMMY_HASH)        |
|                                                    |-- invalid -> 401        |
|                                                    |   + WWW-Authenticate    |
|                                                    +-- valid -> current_user |
|                                                          |                   |
|                                                          |--> /me, /login    |
|                                                          |    200 user JSON  |
|                                                          |--> /dashboard     |
|                                                          |    200 greeting   |
|                                                          +--> /delete        |
|                                                               delete_user()  |
|                                                               200 deleted    |
+------------------------------------------------------------------------------+
       |                       |                               |
       |                       v                               v
       |                +----------------------------------------------+
       |                |       DATABASE LAYER (app/db.py)             |
       |                |                                              |
       |                |  @contextmanager get_conn()                  |
       |                |  (commit / rollback / close in finally)      |
       |                +----------------------------------------------+
       |                                       |
       v                                       v
                                  [ SQLite: auth.db ]
                                  (  users table    )
```

---

## 2. Database Table (`users` in `auth.db`)

Initialized by `init_db()` in [app/db.py](file:///home/sumirann/Documents/Winter%202k26/Authentication/Basic-Auth/app/db.py):

| Column | Type | Constraints / Default | Purpose |
|---|---|---|---|
| `id` | `INTEGER` | `PRIMARY KEY AUTOINCREMENT` | Auto-increment user ID |
| `username` | `TEXT` | `NOT NULL UNIQUE` | Unique login identifier |
| `password` | `TEXT` | `NOT NULL` | Argon2 password hash (`$argon2...`, never plaintext) |
| `role` | `TEXT` | `NOT NULL DEFAULT "User"` | Role used for greeting (`"User"` or `"Admin"`) |
| `created_at` | `DATETIME` | `DEFAULT CURRENT_TIMESTAMP` | Account creation timestamp |

---

## 3. API Endpoints & Protection Summary

| Method & Path | Dependency | Required Input / Headers | Responses |
|---|---|---|---|
| `GET /` | None | Public | `200` `{"msg": "hello world"}` |
| `POST /signup` | None | JSON `{username, password}` (`UserCreate`) | `201` `{id, username, role}`, `409` duplicate, `422` invalid |
| `POST /login` | `get_current_user` | `Authorization: Basic ...` | `200` `{id, username, role}`, `401` + `WWW-Authenticate` |
| `GET /me` | `get_current_user` | `Authorization: Basic ...` | `200` `{id, username, role}`, `401` + `WWW-Authenticate` |
| `GET /dashboard` | `get_current_user` | `Authorization: Basic ...` | `200` user or admin greeting, `401` + `WWW-Authenticate` |
| `DELETE /delete` | `get_current_user` | `Authorization: Basic ...` | `200` `{"msg": "User deleted"}`, `401` + `WWW-Authenticate` |

---

## 4. Step-by-Step Implementation Breakdown

### Step 1: Argon2 Hashing & Timing Safety (`app/security.py`)
- Uses `PasswordHash.recommended()` (`pwdlib[argon2]`) for `hash_password()` and `verify_password()`.
- Precomputes `DUMMY_HASH = hasher.hash(secrets.token_urlsafe(32))` so unknown usernames still take password-verification time.

### Step 2: SQLite Connection & User CRUD (`app/db.py`)
- `@contextmanager def get_conn()` opens `auth.db` with `sqlite3.Row`, commits on success, rolls back on exception, and always closes in `finally`.
- `init_db()` creates the `users` table if it does not exist.
- `add_seed_data()` idempotently inserts demo admin `"mike"` (`role="Admin"`).
- `get_user()`, `create_user()`, and `delete_user()` handle user persistence.

### Step 3: FastAPI App, Validation & Routes (`app/main.py`)
- `lifespan()` runs `init_db()` once on startup.
- `http_basic = HTTPBasic(realm="basic_auth_v1")` extracts and Base64-decodes `Authorization: Basic ...`.
- `get_current_user()` looks up the user, runs `verify_password(credentials.password, user["password"] if user else DUMMY_HASH)`, and raises `401` with `WWW-Authenticate: Basic realm="basic_auth_v1"` on failure.
- `UserCreate` validates `username` and `password` (at least 4 non-whitespace characters, trimming `username`).
- All routes use `def` (not `async def`) so blocking `sqlite3` and Argon2 calls run safely in FastAPI's threadpool.

---

## 5. Project Structure

```text
Basic-Auth/
├── app/
│   ├── db.py          # SQLite connection manager, init_db, seed & user CRUD
│   ├── main.py        # FastAPI routes, lifespan, HTTPBasic & UserCreate
│   └── security.py    # Argon2 hasher, DUMMY_HASH, hash/verify helpers
├── tests/
│   ├── conftest.py    # Adds Basic-Auth to sys.path & isolates SQLite per test
│   ├── test_db.py
│   ├── test_main.py
│   └── test_security.py
└── README.md
```

---

## 6. Local Setup, Test & `curl` Walkthrough

### 1. Run Ruff and tests (from repo root)
```bash
.venv/bin/ruff check --ignore=B008 Basic-Auth && .venv/bin/ruff format --check Basic-Auth
.venv/bin/pytest -v Basic-Auth
```

### 2. Run the server locally
```bash
cd Basic-Auth
../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 3. Test with `curl` (in another terminal)
```bash
# 1. Public route
curl -i http://127.0.0.1:8000/

# 2. Sign up a new user
curl -i -X POST http://127.0.0.1:8000/signup \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"AlicePass123!"}'

# 3. Unauthenticated request (returns 401 + WWW-Authenticate challenge)
curl -i http://127.0.0.1:8000/me

# 4. Authenticated profile & dashboard
curl -i -u alice:AlicePass123! http://127.0.0.1:8000/me
curl -i -u alice:AlicePass123! http://127.0.0.1:8000/dashboard

# 5. Delete user and confirm access is revoked (401)
curl -i -X DELETE -u alice:AlicePass123! http://127.0.0.1:8000/delete
curl -i -u alice:AlicePass123! http://127.0.0.1:8000/me
```
