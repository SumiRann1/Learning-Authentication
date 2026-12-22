# Authentication Implementation Walkthrough (From Scratch)

How `SecureNotes`'s authentication system is built from scratch in dependency order across all three methods:
1. **Cookie sessions** (`app/auth/cookie/`)
2. **OAuth 2.0 + PKCE** (`app/auth/oauth/`)
3. **JWT + rotating refresh tokens** (`app/auth/jwt/`)

---

## Step 1: Database schema (`db/001_schema.sql` & `db/002_runtime.sh`)

- `users`: unique lowercase `email`, nullable `password_hash` (for OAuth-only users).
- `sessions`: SHA-256 `token_hash`, `user_id`, `expires_at` (8 h), `last_seen` (30 min idle timeout).
- `account_tokens`: single-use hashed email links (`verify` / `reset`).
- `rate_limits`: fixed-window counters shared across workers.
- `oauth_transactions` & `oauth_accounts`: short-lived PKCE/state records and linked provider accounts.
- `jwt_sessions` & `refresh_tokens`: revocable JWT session IDs + hashed refresh tokens with `used` flag for reuse detection.
- `db/002_runtime.sh`: least-privilege `notes_runtime` role with only `SELECT, INSERT, UPDATE, DELETE`.

## Step 2: Fail-closed config (`app/config.py`)

`load_settings()` reads env vars into a plain dict; `validate_settings()` blocks startup in `production` unless HTTPS origin, TLS SMTP with credentials, and a non-`.test` `MAIL_FROM` are set. Helpers (`is_production`, `get_origin_host`, `get_cookie_name`, `get_oauth_providers`) derive runtime values in one place.

## Step 3: Shared DB & HTTP helpers (`app/db.py` & `app/http_exceptions.py`)

- `make_pool()` lazily imports `psycopg_pool` with `dict_row` and statement/lock timeouts.
- `transaction()` yields one DB connection per request (commits on normal exit, rolls back on exception).
- `cleanup_expired_records()` prunes expired `sessions`, `account_tokens`, `rate_limits`, `oauth_transactions`, and expired/revoked `jwt_sessions`.
- `http_exceptions.py` provides `http_400` .. `http_503`.

## Step 4: Shared security primitives (`app/auth/security.py`)

Built in order:
1. `email_address()` — strips, lowercases, and validates ASCII email/domain rules.
2. `hash_password()` — Argon2id via `pwdlib.PasswordHash.recommended()`.
3. `verify_password()` — verifies in constant time; catches `UnknownHashError` → `False`.
4. `generate_token()` — 32 random bytes (`secrets.token_urlsafe(32)`, 43 chars).
5. `generate_pkce()` — random `verifier` + `S256` base64url `challenge`.
6. `validate_token()` — regex format check (`[A-Za-z0-9_-]{43}`) before hitting DB.
7. `digest()` — SHA-256 hex digest for storing high-entropy tokens safely.
8. `csrf_for()` — domain-separated one-way digest of the session token.
9. `verify_csrf()` — constant-time UTF-8 `secrets.compare_digest()`.
10. `validate_password()` — `8–128` chars, max `512` UTF-8 bytes.

## Step 5: Shared Pydantic schemas (`app/auth/state.py`)

Base `Input` sets `extra="forbid"` and `hide_input_in_errors=True` (never echoes secrets in `422` errors). Defines `EmailInput`, `LoginInput`, `TokenPassword`, and `ChangePassword`.

## Step 6: Cookie session auth (`app/auth/cookie/`)

- **`mail.py`**: Sends `#verify=<token>` / `#reset=<token>` in URL fragments (never sent to server access logs) via `plain`, `starttls`, or `ssl`.
- **`db.py`**: Parameterized SQL helpers (`increment_rate_limit`, `lock_email` advisory lock, `users`, `account_tokens`, `sessions`).
- **`routes.py`**:
  - `check_rate_limit()` runs in its own committed transaction so `429` rejections still increment counters.
  - `get_session_user(conn, request, write=False)` locks user row *then* touches session (consistent lock order) and verifies `X-CSRF-Token` on writes.
  - `issue_account_token()` & `complete_account_token()` handle register/verify/forgot/reset with anti-enumeration generic responses and atomic `DELETE ... RETURNING`.
  - `login()` checks `dummy_hash` on unknown/OAuth-only accounts, rotates old cookies, and returns `email` + `csrf`.
  - `reset()` & `change_password()` revoke both cookie `sessions` and `jwt_sessions`.

## Step 7: OAuth 2.0 + PKCE (`app/auth/oauth/`)

- **`db.py`**: `create_oauth_transaction`, `consume_oauth_transaction`, `get_oauth_account`, `create_oauth_account`, `create_oauth_user`.
- **`providers.py`**: Google & GitHub endpoints, `build_auth_url()` (`S256`), `exchange_code_for_token()`, `fetch_provider_profile()` (requires verified email).
- **`routes.py`**:
  - `GET /providers` reports which providers are configured.
  - `GET /{provider}/start` validates provider/config *before* rate limiting, saves 5-min PKCE + `state` transaction bound to `HttpOnly` `oauth_bind` cookie (`path="/api/auth/oauth"`).
  - `GET /{provider}/callback` consumes state+binding atomically, verifies email, links/creates user under `lock_email`, rotates session cookie, clears `oauth_bind`, redirects to `/`.

## Step 8: JWT + rotating refresh tokens (`app/auth/jwt/`)

- **`tokens.py`**: HS256 `create_access_token()` (5 min TTL with `sub`, `sid`, `iss`, `aud`, `iat`, `exp`, `token_type`, `jti`) and `decode_access_token()`.
- **`db.py`**: `create_jwt_session_with_refresh()`, `get_active_jwt_session_user()`, `rotate_refresh_token()` (replaying a `used=TRUE` token revokes the whole `jwt_session`), `revoke_jwt_session()`, `revoke_all_jwt_sessions()`.
- **`state.py`**: `RefreshInput` (43-char token).
- **`routes.py`**: `/login`, `/refresh` (raises `401` *outside* `with db.transaction(...)` so reuse-detection revocation commits), `/me`, `/logout`.

## Step 9: App wiring & middleware (`app/main.py`)

Module-level `app = FastAPI(...)` (no `create_app()` factory):
- `TrustedHostMiddleware` + `browser_security_middleware` (security headers, 32 KB body cap, `Content-Type: application/json`, strict `Origin` check bypassed only for `Authorization: Bearer` and `/api/auth/jwt/*`).
- Unified `get_current_user()` checks `Bearer` JWT first, else falls back to cookie session + CSRF.
- Mounts `auth_router`, `oauth_router`, and `jwt_router`.

## Step 10: Tests (`tests/`)

`pytest` suite with **25 tests** (21 unit/HTTP in `test_security.py`, 4 real Postgres integration tests in `test_postgres.py` covering cookie auth, rate limits, Google OAuth PKCE flow, and JWT refresh rotation + reuse detection).
