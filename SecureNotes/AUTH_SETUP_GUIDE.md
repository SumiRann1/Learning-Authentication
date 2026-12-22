# Authentication Setup Guide (FastAPI + PostgreSQL)

A step-by-step guide to reusing `app/auth/` (cookie sessions, CSRF, email verify/reset, rate limits, Google/GitHub OAuth 2.0 + PKCE, and JWT + rotating refresh tokens) in any FastAPI + PostgreSQL project.

---

## 1. Dependencies

`requirements.txt`:

```txt
fastapi>=0.115,<1
uvicorn>=0.34,<1
psycopg[binary,pool]>=3.2,<4
pwdlib[argon2]
pydantic>=2.10,<3
httpx>=0.28,<1
PyJWT>=2.9,<3
```

`requirements-dev.txt`:

```txt
-r requirements.txt
httpx>=0.28,<1
pytest>=8,<9
```

---

## 2. Files to copy

```text
app/
├── config.py
├── db.py                    # make_pool(), transaction(), cleanup_expired_records()
├── http_exceptions.py       # http_400 .. http_503 helpers
├── cleanup.py               # Cron/CLI script for pruning expired records
└── auth/
    ├── __init__.py
    ├── security.py          # Shared crypto & email/password validation
    ├── state.py             # Shared Pydantic schemas
    ├── cookie/              # 1. Cookie session auth (db.py, mail.py, routes.py)
    ├── oauth/               # 2. Google/GitHub OAuth PKCE (db.py, providers.py, routes.py)
    └── jwt/                 # 3. JWT + rotating refresh tokens (db.py, routes.py, state.py, tokens.py)
```

### App-specific strings to update
1. **`app/auth/cookie/mail.py`**: Replace `"SecureNotes"` in email subjects/body with your app name.
2. **`app/auth/security.py`**: Replace `"securenotes:csrf:v1:"` in `csrf_for()`.
3. **`app/auth/jwt/tokens.py`**: Replace `JWT_ISSUER` (`"securenotes"`) and `JWT_AUDIENCE` (`"securenotes-api"`).
4. **`app/db.py`**: Replace the `notes` SQL helpers with your own app's tables.

---

## 3. Database schema

Run `db/001_schema.sql` as your DB owner role to create:
- `users` (nullable `password_hash` for OAuth-only accounts)
- `sessions`, `account_tokens`, `rate_limits` (cookie auth)
- `oauth_transactions`, `oauth_accounts` (OAuth 2.0 + PKCE)
- `jwt_sessions`, `refresh_tokens` (JWT auth)

Run `db/002_runtime.sh` to create a least-privilege runtime DB role with only `SELECT, INSERT, UPDATE, DELETE`.

---

## 4. Environment variables

Copy `.env.example` to `.env` (keep `.env` in `.gitignore`, never commit secrets):

- **Core**: `APP_ENV`, `APP_ORIGIN`, `POSTGRES_*`, `RUNTIME_DB_PASSWORD`, `DATABASE_URL`
- **SMTP**: `SMTP_HOST`, `SMTP_PORT`, `SMTP_MODE`, `SMTP_USER`, `SMTP_PASSWORD`, `MAIL_FROM`
- **Optional OAuth**: `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`
- **Optional JWT**: `JWT_SECRET` (generate with `python3 -c "import secrets; print(secrets.token_urlsafe(32))"`)

In `production`, `validate_settings()` refuses to boot without public `https://` origin, authenticated TLS SMTP, and a non-`.test` `MAIL_FROM`.

---

## 5. Wire into `app/main.py`

```python
from contextlib import asynccontextmanager

from app import db
from app.auth.cookie.routes import get_session_user
from app.auth.cookie.routes import router as auth_router
from app.auth.jwt.routes import get_bearer_token, get_jwt_user
from app.auth.jwt.routes import router as jwt_router
from app.auth.oauth.routes import router as oauth_router
from app.auth.security import generate_token, hash_password
from app.config import get_origin_host, load_settings
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

settings = load_settings()


@asynccontextmanager
async def lifespan(app):
    app.state.pool = db.make_pool(app.state.settings["database_url"])
    app.state.dummy_hash = hash_password(generate_token())
    try:
        yield
    finally:
        app.state.pool.close()


app = FastAPI(
    title="MyApp", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None
)
app.state.settings = settings
app.add_middleware(TrustedHostMiddleware, allowed_hosts=[get_origin_host(settings)])
app.add_middleware(
    browser_security_middleware, settings=settings
)  # copy from SecureNotes app/main.py
app.include_router(auth_router)
app.include_router(oauth_router)
app.include_router(jwt_router)


def get_current_user(conn, request: Request, write=False):
    if get_bearer_token(request):
        return get_jwt_user(conn, request)
    user, _ = get_session_user(conn, request, write=write)
    return user
```

---

## 6. Endpoints

### Cookie auth (`/api/auth`)
| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/auth/register` | Sends single-use verify link (`202`) |
| `POST` | `/api/auth/verify` | Sets password, creates user |
| `POST` | `/api/auth/login` | Rotates session cookie, returns `email` + `csrf` |
| `GET` | `/api/auth/me` | Returns current `email` + `csrf` |
| `POST` | `/api/auth/logout` | Deletes session, clears cookie (CSRF) |
| `POST` | `/api/auth/forgot` | Sends single-use reset link (`202`) |
| `POST` | `/api/auth/reset` | Updates password, revokes cookie + JWT sessions |
| `POST` | `/api/auth/change-password` | Updates password, revokes cookie + JWT sessions (CSRF) |

### OAuth (`/api/auth/oauth`)
| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/auth/oauth/providers` | Returns `{"google": bool, "github": bool}` |
| `GET` | `/api/auth/oauth/{provider}/start` | Starts PKCE + `state` flow bound to `oauth_bind` cookie |
| `GET` | `/api/auth/oauth/{provider}/callback` | Exchanges code, verifies email, links/creates user, sets session cookie |

### JWT (`/api/auth/jwt`)
| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/auth/jwt/login` | Issues 5-min access JWT + 7-day refresh token |
| `POST` | `/api/auth/jwt/refresh` | Rotates refresh token (reuse revokes session family) |
| `GET` | `/api/auth/jwt/me` | Returns user for `Authorization: Bearer` token |
| `POST` | `/api/auth/jwt/logout` | Revokes JWT session immediately |

---

## 7. Running tests

```bash
docker compose exec app pytest -v
docker compose exec -e RUN_DB_TESTS=1 app pytest tests/test_postgres.py -v
```
