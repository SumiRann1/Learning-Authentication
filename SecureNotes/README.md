# SecureNotes

A FastAPI + PostgreSQL notes app demonstrating **three authentication methods** cleanly separated in one codebase:

1. **Cookie sessions** (`app/auth/cookie/`) — email/password, email verification & password reset links, CSRF protection, idle & absolute expiry.
2. **OAuth 2.0 + PKCE (`S256`)** (`app/auth/oauth/`) — Sign in with Google and GitHub.
3. **JWT + rotating refresh tokens** (`app/auth/jwt/`) — HS256 access tokens + hashed refresh tokens with reuse detection for mobile/CLI/API clients.

## Quickstart

```bash
cp .env.example .env          # fill in SMTP, OAuth, and JWT_SECRET as needed
docker compose up --build -d
docker compose ps
curl http://localhost:8000/health
```

Open **http://localhost:8000** (use `localhost` consistently). Local Mailpit inbox (when using default SMTP settings): **http://localhost:8025**.

```bash
docker compose exec app pytest -v
docker compose exec -e RUN_DB_TESTS=1 app pytest tests/test_postgres.py -v
docker compose exec app python -m app.cleanup
docker compose down                 # retains your data
```

## Guides

- [AUTH_SETUP_GUIDE.md](./AUTH_SETUP_GUIDE.md) — step-by-step setup for reusing `app/auth/` in any FastAPI + PostgreSQL project
- [AUTH_IMPLEMENTATION_WALKTHROUGH.md](./AUTH_IMPLEMENTATION_WALKTHROUGH.md) — how the auth system (cookie + OAuth PKCE + JWT) is built from scratch
- [SecureNotes_CLI_and_Web_Testing.md](./SecureNotes_CLI_and_Web_Testing.md) — manual CLI/browser testing walkthrough
- [SecureNotes_Code_Explained.md](./SecureNotes_Code_Explained.md) — original pre-refactor walkthrough

## Project structure

```text
app/
├── auth/
│   ├── security.py      # Shared Argon2id (pwdlib), tokens, PKCE, digest, CSRF, validation
│   ├── state.py         # Shared Pydantic schemas (Input, EmailInput, LoginInput, ...)
│   ├── cookie/          # Cookie sessions (db.py, mail.py, routes.py)
│   ├── oauth/           # Google/GitHub OAuth 2.0 + PKCE (db.py, providers.py, routes.py)
│   └── jwt/             # JWT + rotating refresh tokens (db.py, routes.py, state.py, tokens.py)
├── web/                 # Static frontend (index.html, app.js, style.css)
├── cleanup.py           # Prunes expired sessions, tokens, rate limits, OAuth/JWT records
├── config.py            # Env loader & fail-closed production validation
├── db.py                # Connection pool (make_pool), transaction(), notes SQL, cleanup
├── http_exceptions.py   # http_400 .. http_503 helpers
├── main.py              # FastAPI app, security middleware, unified get_current_user(), notes routes
└── state.py             # NoteInput schema
```
