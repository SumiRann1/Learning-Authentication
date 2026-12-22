# SecureNotes — understand every important line

> **Note:** This original walkthrough reflects the pre-refactor layout (before `app/auth/`, `app/auth/oauth/`, `pwdlib`, `state.py`, `pytest`, and module-level `app`). For the current implementation and reuse instructions, see [AUTH_IMPLEMENTATION_WALKTHROUGH.md](./AUTH_IMPLEMENTATION_WALKTHROUGH.md) and [AUTH_SETUP_GUIDE.md](./AUTH_SETUP_GUIDE.md).

**Phase 6 pre-capstone · beginner-friendly source walkthrough**

Read this with the extracted project open in your editor. The line ranges refer to the exact
version in the ZIP. On Linux, use `nl -ba app/main.py | sed -n '97,122p'` to view numbered lines.
You do not need to memorize cryptography, Docker or the entire frontend. Understand the purpose
of each component and be able to follow the data.

## 1. What are we actually building?

SecureNotes lets a verified user sign in, save private notes, list their notes and delete them.
The business logic is intentionally tiny. The authentication subsystem is the interesting part.

| Word | In this project |
|---|---|
| Authentication | Who are you? Match a valid session to a verified database user. |
| Authorization | Are you allowed to perform this action? Check the note belongs to you. |
| Password hash | A slow salted one-way representation of your password. |
| Session | A database record with user ID, token digest and expiration times. |
| Cookie | Browser's protected container for a random session token. |
| CSRF token | A separate value derived from the session secret, required on writes. |
| Account token | One-use random secret in a setup/reset email. |
| Rate limit | Counter restricting repeated requests within a time window. |

The app does not use JWT. There is no access/refresh token pair, OAuth, Redis, React, ORM or
separate microservice. All authentication state lives in PostgreSQL. None of those additional
technologies is automatically needed for secure authentication.

## 2. Architecture

```mermaid
flowchart LR
    B["Browser or curl"] -->|"HTTP local / HTTPS production"| A["FastAPI middleware"]
    A --> R["Route + input model"]
    R --> S["Security functions"]
    R --> D["Psycopg connection pool"]
    D --> P[("PostgreSQL")]
    R --> E["SMTP email"]
    E --> I["Inbox / Mailpit locally"]
```

```text
SecureNotes/
├── app/
│   ├── __init__.py       Python package marker
│   ├── config.py         Settings and production safeguards
│   ├── db.py             Database pool and transaction wrapper
│   ├── security.py       Passwords, tokens, CSRF, input policy
│   ├── models.py         Pydantic request schemas
│   ├── mail.py           Setup/reset email delivery
│   ├── main.py           FastAPI app, auth and note routes
│   ├── cleanup.py        Remove expired database records
│   └── web/
│       ├── index.html    Browser page
│       ├── app.js        Sends JSON requests; renders results
│       └── style.css     Visual layout only
├── db/
│   ├── 001_schema.sql    Database schema
│   └── 002_runtime.sh    Restricted database login
├── tests/
│   ├── test_security.py  No-database security tests
│   └── test_postgres.py  Real DB integration tests
├── Dockerfile            Build the Python app image
├── compose.yaml          Run app + Postgres + local mail inbox
├── requirements*.txt     Python dependencies
└── README.md             Running and deployment checklist
```

The two Markdown guides are also included in the ZIP. Use the Testing Workbook to actually
run each stage. The structure deliberately avoids unnecessary repositories and service layers
for a small project; a bigger capstone should separate these responsibilities gradually.

## 3. Schema first: db/001_schema.sql

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : has
    USERS ||--o{ NOTES : owns
    USERS {
        bigint id PK
        text email UK
        text password_hash
    }
    SESSIONS {
        text token_hash PK
        bigint user_id FK
        timestamptz expires_at
        timestamptz last_seen
    }
    NOTES {
        bigint id PK
        bigint user_id FK
        text title
        text body
    }
    ACCOUNT_TOKENS {
        text token_hash PK
        text email
        text purpose
        timestamptz expires_at
    }
    RATE_LIMITS {
        text bucket PK
        int hits
        timestamptz expires_at
    }
```

Account tokens have no foreign key to users because a registration setup link exists **before**
a user row exists. Rate counters are independent.

| Lines | Meaning |
|---|---|
| 1–2 | Documentation and BEGIN: make the migration atomic. |
| 3–8 | Identity primary key, unique lowercase email, password hash, creation timestamp. No plaintext password field. |
| 9–16 | Session digest is primary key. Foreign key identifies the owner; cascade deletes sessions if user is deleted. Store absolute expiry and last active time. Index by user and expiry for revocation and cleanup. |
| 17–24 | Account-token table. Purpose CHECK only allows verify or reset. Separate email+purpose and expiry indexes make revocation/cleanup efficient. |
| 25–30 | One counter per rate bucket, positive hit count and expiration. |
| 31–38 | Private notes. Foreign key identifies owner. Title/body lengths bounded. Index supports recent notes per user. |
| 39 | COMMIT: finish schema transaction. |

Example (illustrative, not real secrets):

```text
users
  id=7 | email=alice@example.test | password_hash=$argon2id$...

sessions
  token_hash=64 hex characters | user_id=7 | expires_at=... | last_seen=...

notes
  id=12 | user_id=7 | title="Revision" | body="Study RBAC"
```

The browser holds a raw random token; PostgreSQL stores only its digest. A database dump
therefore does not directly expose reusable session or email-link tokens. Database compromise
still exposes sensitive user and note data and can allow other attacks.

### db/002_runtime.sh

The startup script runs once on a fresh PostgreSQL Docker volume. It uses psql's quoted
variable substitution for the password, creates notes_runtime, revokes public CREATE on the
public schema, then grants only connection, schema usage, CRUD, and sequence access. The app
does not need to alter tables. This demonstrates least privilege from Phase 4 and Phase 8.
The local password is not a production credential.

## 4. Configuration and database connections

### app/config.py (68 lines)

| Lines | What the code means |
|---|---|
| 1–7 | Import os for environment variables, dataclass to organize configuration, urlsplit for URL parsing. |
| 8–17 | Frozen Settings dataclass: configuration cannot be accidentally mutated. Stores DB URL, origin, environment and SMTP settings. |
| 19–34 | load() reads env variables and defaults for the local lab; converts SMTP port to integer; calls validate before returning. |
| 36–38 | production property returns True only when APP_ENV=production. |
| 40–42 | host extracts the hostname from the expected origin. Used by TrustedHostMiddleware. |
| 44–46 | Cookie is __Host-session in HTTPS production; dev_session for local HTTP. Prefix tells supporting browsers to require Secure, Path=/ and no Domain. |
| 48–58 | Rejects bad environment, missing DB URL, malformed origin or unknown SMTP mode. Exact origin includes scheme + host + optional port. |
| 59–68 | Production requires HTTPS, authenticated TLS SMTP and real sender. Development only permits loopback origins. |

This is **fail closed**: a configuration mistake should prevent startup, not accidentally
disable protection. Real secrets must be supplied by a secret manager. The code cannot itself
guarantee your reverse proxy, DNS, database TLS or secret manager are configured correctly.

### app/db.py (23 lines)

| Lines | Meaning |
|---|---|
| 1–3 | Import contextmanager; creates a reusable with-block helper. |
| 5–9 | Import Psycopg dictionary row factory and its connection pool. Rows become dict-like objects, so row["email"] works. |
| 10–16 | Create a pool (1–8 connections), finite timeouts, bounded SQL/lock deadlines; then open and wait for readiness. |
| 19–23 | transaction() borrows a connection. Normal exit commits; exception rolls back; connection returns to pool. |

```python
with transaction(request.app.state.pool) as conn:
    row = conn.execute("SELECT id FROM users WHERE email=%s", (email,)).fetchone()
```

The first argument is SQL; the second argument is a tuple of values. Psycopg binds values
instead of concatenating them into the query. The comma in (email,) makes it a one-item tuple.
Never replace parameter binding with an f-string containing untrusted values. Pooling reuses
connections rather than establishing a new TCP/database connection for every request.

## 5. Security primitives: app/security.py (67 lines)

| Lines | What and why |
|---|---|
| 1–12 | Imports hashlib for SHA-256, hmac for constant-time comparison, regex, secure randomness and library Argon2id. Patterns restrict token/email syntax. |
| 14–25 | email_address() trims and lowercases ASCII email, checks length/local/domain rules. This limited normalization is an explicit product choice. A syntax check does not prove mailbox ownership. |
| 28–32 | password_hash(): generate random 16-byte salt, use Argon2id with 19 MiB memory, 2 iterations, 1 lane and 32-byte result. Return standard PHC encoded hash containing parameters + salt + digest. |
| 35–40 | password_ok(): use library-supplied PHC verification. Return false for incorrect password or malformed encoding. No decryption is involved. |
| 43–44 | new_token(): secrets.token_urlsafe(32) produces 256 random bits represented by 43 URL-safe characters. |
| 47–48 | token_valid(): reject unexpected formats before DB work. This is format validation, NOT authentication. |
| 51–52 | digest(): SHA-256 yields 64 hex characters. Appropriate for high-entropy random tokens, not human-selected passwords. |
| 55–57 | csrf_for(): compute a domain-separated one-way derivative of the raw session token. Exposure of CSRF value does not disclose session token. |
| 60–61 | csrf_ok(): use hmac.compare_digest on bytes to compare expected and supplied CSRF secret. |
| 64–67 | password_policy(): require 15–128 characters, cap encoded length. Do not force arbitrary composition rules. Production should also reject compromised passwords. |

**Argon2id and SHA-256 are not interchangeable.** Passwords can be guessed, so use deliberately
expensive password hashing with a random salt. Session tokens are sufficiently random so
a fast digest is appropriate. Neither is reversible encryption. Don't invent a crypto algorithm.

## 6. Request models: app/models.py (45 lines)

| Lines | Explanation |
|---|---|
| 1–4 | Import Pydantic validators, Field and the security policy helpers. |
| 6–7 | Input is a base model; forbid unknown input fields, avoid echoing input in model error details. The HTTP error handler adds another safeguard. |
| 10–16 | EmailInput: maximum 254 characters, normalize via custom validator. |
| 19–20 | LoginInput inherits email and accepts a bounded password. Do not apply new-password policy at login, or prior passwords could no longer be verified. |
| 23–30 | TokenPassword: setup/reset request includes 43-character token and new password; validate policy. |
| 33–40 | ChangePassword: current password to prove identity again, new password with policy. |
| 43–45 | NoteInput: title 1–120 chars, body up to 4000 chars, default empty. No user_id input. |

FastAPI parses JSON into these models before a route executes. Unknown fields (such as someone
trying to choose another note owner) are rejected. Pydantic validation is not authorization;
authorization happens against verified identity in the database query.

## 7. app/main.py — the central file (353 lines)

Read it by sections, not in one sitting.

### 7.1 Imports and browser middleware (lines 1–71)

| Lines | Explanation |
|---|---|
| 1–21 | Imports, logger, absolute web directory path, generic message for registration/recovery. |
| 23–27 | BrowserSecurity middleware stores next ASGI app and configuration. Middleware runs before route handlers. |
| 29–31 | Non-HTTP scopes (e.g. startup lifespan) pass through untouched. |
| 33–45 | Wrap response sending. Add no-store, nosniff, anti-framing, referrer policy and CSP. Add HSTS in production. |
| 47–48 | Utility returns a small JSON rejection with security headers. |
| 50–56 | For any non-safe HTTP method require exactly configured Origin and application/json. This includes login/register/reset. |
| 57–65 | Read body chunks with a 32 KiB limit; fail 413 for oversize, exit if client disconnects. Add upstream limits in real deployment. |
| 67–71 | Replay buffered request to FastAPI; normal safe requests simply pass through. |

Why two CSRF defenses? Browsers attach cookies automatically, including when a malicious page
tries to cause a state-changing request. Exact Origin and JSON requirements prevent ordinary
cross-site form writes. Authenticated writes additionally require X-CSRF-Token. SameSite=Lax
is a defense in depth, not a replacement. No CORS middleware permits untrusted origins.
Direct curl requests can choose their own Origin header; a session secret is still needed.
CSRF is about a victim's browser, not blocking someone from typing arbitrary HTTP requests.

### 7.2 Rate limits (74–94)

| Lines | Explanation |
|---|---|
| 74–79 | Receive action, optional identity and quotas. Round current time down to a 15-minute window; get client IP from ASGI connection info. |
| 80–82 | Derive IP/account bucket keys separated by action and time. Hash identities to avoid keeping plain email/IP in this table (not true anonymity). |
| 83–92 | INSERT starts counter at 1. ON CONFLICT atomically increases existing count. Multiple processes share PostgreSQL counters. Commit before rejecting so failures cannot undo the count. |
| 93–94 | Raise HTTP 429 and Retry-After if any quota exceeded. |

Defaults: login IP 30 / email 8; setup and forgot IP 20 / email 4; verify/reset completion and
change-password IP 15, all per 15-minute fixed window. Fixed windows can allow bursts at a boundary;
account-level throttling can be weaponized against a victim email. Real systems need layered,
adaptive protection and monitoring. Never trust forwarded addresses from unknown senders.

### 7.3 Session validation (97–132)

```mermaid
sequenceDiagram
    participant B as Browser
    participant F as FastAPI
    participant P as PostgreSQL
    B->>F: GET /api/notes + session cookie
    F->>F: SHA-256 cookie token
    F->>P: Find session owner
    F->>P: Lock user row
    F->>P: Check absolute + idle expiry, touch last_seen
    alt Valid session
        F->>P: SELECT notes WHERE user_id = verified id
        P-->>F: Only user's notes
        F-->>B: 200 JSON
    else Missing, expired or revoked
        F-->>B: 401
    end
```

| Lines | Explanation |
|---|---|
| 97–102 | session_user() extracts raw cookie by environment-specific name; rejects absent/malformed token with 401. |
| 103–106 | Hash cookie, look up candidate session's user ID. Cookie presence alone proves nothing. |
| 107–112 | Lock user row in same transaction. Recheck user exists. Consistent lock ordering serializes session changes, password resets and note writes per user. |
| 113–119 | UPDATE only when session has not expired (8 hours absolute and 30 minutes idle). Refresh last_seen. No row means 401. |
| 120–122 | If write=True, require matching X-CSRF-Token. Return user + raw token to route code. |
| 125–127 | revoke_all() deletes all sessions and outstanding recovery tokens for account. |
| 130–132 | clear_cookie() sends an expired cookie with matching parameters. Server record revocation is the decisive step. |

Real concurrency consideration: user-level row locks simplify security invariants but serialize
a user's requests. Pool and lock timeouts are bounded; load-test and optimize later.
Revocation is effective for future requests, not retroactively for data already returned.

### 7.4 FastAPI factory and infrastructure routes (135–179)

| Lines | Explanation |
|---|---|
| 135–139 | create_app() builds a new app from settings; inject pool factory for tests. |
| 141–147 | Lifespan opens DB pool, creates one dummy password hash and closes pool on shutdown. Dummy hash makes unknown-email login do comparable expensive work. |
| 149–154 | Create FastAPI instance; disable docs/OpenAPI UI, since minimal app does not need external scripts. Configure trusted host and browser middleware. |
| 156–158 | Validation errors return fixed message, not secret-filled request details. |
| 160–170 | Serve three static files from fixed paths. No arbitrary path parameter. |
| 172–179 | Health endpoint checks DB connectivity, returns 503 if unavailable. Useful for deployment probes. |

### 7.5 Registration and forgot-password request (181–211)

```mermaid
sequenceDiagram
    participant U as User
    participant A as App
    participant D as DB
    participant M as Mail inbox
    U->>A: POST /auth/register (email)
    A->>D: Rate limit + check eligible
    A->>D: Store digest of setup token (30 min)
    A-->>U: Generic 202 response
    A->>M: Send link with raw token in fragment
    U->>A: POST /auth/verify (token + chosen password)
    A->>D: Consume valid setup token + insert user
    A-->>U: Password saved, sign in
```

All auth paths in the real API begin with /api/auth; shortened in diagram for readability.

| Lines | Explanation |
|---|---|
| 181–184 | Common issue() helper applies rate limit and creates random token, opens transaction. |
| 185–190 | Setup link: advisory transaction lock keyed by email, check existing user, eligible only if not active; 30-minute expiry. |
| 191–195 | Recovery: lock matching existing user; eligible if user exists; 15-minute expiry. |
| 196–201 | Store only token hash, normalized email, purpose, expiry; commit before sending. |
| 201–203 | Queue email in FastAPI background task after response; generic response whether eligible or not. Simple task is not durable. |
| 205–211 | POST register and forgot call the same helper with distinct purpose. Status 202 accepted, not promise of delivery. |

Why choose password at setup-link completion rather than registration request? Someone who knows
your email should not be able to create an account with a password THEY chose and get you
to activate it by accidentally clicking a link. Only someone with inbox access can set the password.

### 7.6 Complete a setup or reset link (213–264)

| Lines | Explanation |
|---|---|
| 213–219 | Rate limit and check token format; digest token and hash new password before holding DB locks. |
| 220–229 | Find unexpired token with the correct purpose, get email, take setup advisory lock or lock existing user. |
| 230–238 | For reset, verify user exists. Delete token atomically with expiry and purpose checks; RETURNING tells us whether token was really consumed. |
| 239–248 | If setup, create user with hash; unique constraint prevents duplicate emails; delete remaining setup tokens for that email. |
| 249–254 | Otherwise update password hash, revoke all sessions and recovery tokens, commit. Log event + user ID only. |
| 256–264 | Verify and reset endpoints select purpose. Reset does not grant a new session or silently clear another account's browser cookie. |

These operations happen in one transaction: successful completion changes password and consumes
token together. Concurrent replay cannot both succeed. If a DB exception occurs, rollback
prevents half-completed state. One-time link is sent in the URL fragment so browsers do not send
it to the server as part of an HTTP GET URL; the frontend explicitly submits it in JSON.

### 7.7 Login (267–289)

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as API
    participant D as PostgreSQL
    B->>A: email + password, JSON
    A->>D: Commit rate counters
    A->>D: Find + lock user
    A->>A: Argon2id verify
    alt Correct
        A->>A: Generate random token
        A->>D: Remove prior same-account cookie session, insert digest
        A-->>B: Set-Cookie + JSON email, CSRF
    else Wrong or unknown
        A-->>B: Same generic 401
    end
```

| Lines | Explanation |
|---|---|
| 267–270 | Route receives validated model, Request, Response. Apply account/IP limits. Generate fresh random token. |
| 271–278 | Lock matching user row, choose stored hash or dummy hash, perform library password verification. Wrong or unknown → same 401; no email enumeration in response. |
| 279–282 | If existing session cookie matches same account, delete old session. Rotation mitigates session fixation. |
| 283–286 | Store digest + user ID + absolute expiry, then put raw token in cookie (not JSON). |
| 287–289 | Secure in production, HttpOnly, SameSite=Lax; log event and return email and CSRF only. |

The session is **opaque**: random characters have no embedded user info. Backend DB row is the
source of truth. Unlike a self-contained JWT, it is immediately revocable with DELETE.
Cookies are shared within the browser's matching scope; different devices have different sessions.

### 7.8 /me, logout and password change (292–318)

| Lines | Explanation |
|---|---|
| 292–295 | GET /me authenticates and returns email + CSRF so a page refresh can restore dashboard. |
| 298–304 | Logout authenticates including CSRF, deletes exact session, clears cookie. Other sessions stay valid. |
| 307–310 | Password change is rate-limited, authenticated and CSRF-protected. |
| 311–315 | Require current password again, hash new password, update DB and revoke all sessions + reset tokens in same transaction. |
| 316–318 | Clear cookie and instruct user to sign in again. |

### 7.9 Authorization (321–353)

| Lines | Explanation |
|---|---|
| 321–327 | List notes: authenticate, filter WHERE user_id equals server-derived user ID; max 100. |
| 330–339 | Create: validate CSRF, check quota inside user lock, insert note with authenticated user's ID; return database-generated ID/time. |
| 342–351 | Delete: ensure ID fits bigint, authenticate with CSRF, DELETE only WHERE id AND user_id match. Return 404 for missing/foreign note. |
| 353 | Return configured app to Uvicorn factory loader. |

Wrong approach: check only note ID, or trust requested user_id. Anyone can guess numeric IDs.
Correct approach: derive identity from authenticated session and constrain every operation by
ownership. This is object-level authorization (IDOR/BOLA defense). No special role hierarchy
is required because all users have the same permission over their own records.

## 8. Email and maintenance

### app/mail.py (32 lines)

| Lines | Meaning |
|---|---|
| 1–8 | Import library SMTP + TLS tools; use application audit logger. |
| 10–17 | Choose subject, construct fixed-origin email link, create plaintext message. Email token in fragment, not URL query. |
| 18–24 | Create default verified TLS context, use SMTP_SSL or plain SMTP connection with deadline. Plain only local. |
| 25–29 | Optional STARTTLS before SMTP login, send message. |
| 30–32 | Log generic delivery failure without message body or recipient/token. |

Mailpit is a dummy SMTP server with web inbox, so classroom tests never send mail to real users.
Production needs durable mail retries/outbox and sender-domain controls.

### app/cleanup.py (19 lines)

Lines 6–7: create pool with runtime settings. Lines 8–12: remove expired or idle sessions,
expired email tokens and rate counters. Lines 13–15: close pool even on failure.
Lines 18–19: run main() only when executed as a module. Schedule the cleanup; expired data
does not grant access even if cleanup hasn't happened because checks also happen in routes.

## 9. Frontend: HTML, CSS and JavaScript

There is no framework. HTML provides forms, CSS styles them, JS sends requests.
The HTML forms use method=post so an accidental non-JS form submission does not turn a
password into a GET query string. Normal form submissions are handled in JavaScript.

### app/web/index.html
- The head loads local stylesheet and JS with defer, compatible with strict CSP.
- Account section contains email, password, action button, and login/register/forgot mode controls.
- Hidden dashboard contains note form, saved notes and account security/password-change form.
- The status paragraph uses an accessible status role and aria-live, and noscript explains the UI requirement.

### app/web/app.js (183 lines)

| Lines | Explanation |
|---|---|
| 1–6 | Strict JS; helper to find DOM elements, in-memory CSRF and email token. Never store auth secrets in localStorage. |
| 8–11 | Render status as plain text, not HTML. |
| 13–29 | Central api() helper sends fetch request to same origin, automatically includes same-origin cookies, adds JSON and CSRF header on writes, parses JSON and raises meaningful errors. Browser supplies Origin. |
| 31–63 | showAuth() hides dashboard, clears password/note forms and notes, selects title/help/button label, enables only relevant input fields. Abandon unused email link on navigation. |
| 65–71 | dashboard() stores CSRF in memory and loads current user's notes. |
| 73–101 | loadNotes() fetches notes and builds DOM elements. Use textContent to prevent stored note content from executing as HTML. Delete invokes authenticated API, then refreshes. |
| 103–109 | If API returns 401 while dashboard visible, clear CSRF and return to sign-in. Show error safely. |
| 111–113 | Attach handlers for account mode buttons. |
| 115–135 | Intercept form, disable submit during request, gather enabled fields, include token only for verify/reset, invoke matching endpoint. Login opens dashboard; other flows return to login. |
| 137–145 | Submit note JSON and refresh list. |
| 147–157 | Submit current/new password, reset password form, clear local UI state and require new login. |
| 159–167 | Logout request with cookie + CSRF, then clear local state. |
| 169–183 | On load, parse setup/reset fragment, immediately remove it from history URL, choose correct form; otherwise call /me to restore session. |

The browser cookie is HttpOnly, which means JavaScript cannot retrieve it using document.cookie.
Fetch sends it automatically with matching requests. CSRF is intentionally readable by JS.
An XSS vulnerability could still perform authenticated requests, so safe DOM rendering and CSP matter.

### app/web/style.css
Defines typography, background, cards, flexible layouts, visible focus indicators, accessible colors,
form styles and mobile layout. It performs no authentication. Hiding a dashboard with CSS or JS
is not a security boundary: the server must enforce access even when curl calls APIs directly.

## 10. Docker files and dependencies

| File / lines | Explanation |
|---|---|
| Dockerfile 1–9 | Python slim base, working directory, runtime deps, unprivileged user; Uvicorn loads app factory. Access logs and forwarded header trust disabled by default. |
| Dockerfile 11–15 | Test image stage includes tests and httpx. |
| Dockerfile 17–18 | Default runtime image excludes test dependencies and runs unprivileged. |
| compose.yaml 1–17 | Local DB, demo-only passwords, persistent volume, migration folder read-only, health check. |
| compose.yaml 18–21 | Local Mailpit inbox exposed to loopback, SMTP internally reachable on Compose network. |
| compose.yaml 22–40 | App built with test target for learning, environment variables, localhost mapping, startup depends on DB and Mailpit. |
| compose.yaml 41–42 | Named volume keeps data across normal down/up. |
| requirements.txt | Runtime FastAPI, Uvicorn, Psycopg/pool, cryptography and Pydantic. |
| requirements-dev.txt | Adds HTTP test client only. Dependencies are compatibility ranges; lock/scan for production. |
| .gitignore, .dockerignore | Avoid committing secrets, caches and cookie dumps; reduce build context. |

Production image must be deployed behind configured HTTPS proxy; Compose is local only.
For personal learning, Docker is optional conceptually, but using it makes setup repeatable.

## 11. Tests: how to read them

The tests use Python's standard unittest runner and FastAPI TestClient.
A test method named test_* is automatically discovered. assertEqual checks expected vs actual.
setUp creates a fresh client; tearDown/addCleanup close resources even after a failed assertion.

- test_security.py: real Argon2id verification and random salts; token/CSRF properties; input and
  config validation; real ASGI request middleware using a dummy pool that never performs SQL.
  Check origin, media type, oversized body, host, response headers, and secret-free validation.
- test_postgres.py: connects to an isolated demo PostgreSQL, mocks email delivery to capture
  one-time tokens locally; creates unique test accounts; uses two TestClients as separate browser
  sessions; tests rotation, expiry, private note ownership, replay, reset/change and logout.
  Test teardown deletes test accounts (FK cascading deletes notes/sessions).
- These tests are NOT a complete pentest. They cover representative security invariants. Real SMTP
  should be tested with Mailpit manually. Production HTTPS, proxy, concurrency and load require additional tests.

Creation workspace: 11 no-DB tests passed; 2 PostgreSQL tests included but unrun (no PostgreSQL/Docker
or install access). Run the guide's integration commands on your own machine.

## 12. Follow a complete request, step by step

Imagine Alice signs in.

1. Browser sends JSON email + password, with Origin.
2. BrowserSecurity accepts origin, content type, body size.
3. LoginInput validates and normalizes email.
4. Login increments rate counters using a separately committed transaction.
5. Find user, lock row, verify supplied passphrase against PHC hash.
6. Generate random token; delete prior session for same cookie/account; store token digest.
7. Set-Cookie gives browser raw session token; response JSON includes derived CSRF.
8. Browser creates a note: automatically sends cookie, manually sends CSRF header.
9. Backend digests cookie, finds session, checks idle and absolute expiration, validates CSRF.
10. Backend inserts note with user_id from session, not client input.
11. When Alice logs out, DB deletes session; even retained old cookie fails.
12. When Alice resets password, DB revokes all sessions and reset tokens atomically.

If you can explain these 12 steps correctly, you understand the central architecture.

## 13. Interview drill

| Question | Answer in your own words |
|---|---|
| Why hash passwords instead of encrypting them? | Verification needs only a one-way hash; no system needs to recover plaintext. Argon2id slows guessing. |
| Why SHA-256 for tokens but not passwords? | Tokens are uniformly random 256-bit secrets, passwords are often predictable. |
| Session vs JWT? | Opaque session requires server-side lookup, easily revoked. Signed JWT embeds claims; revocation needs extra design. |
| Why HttpOnly and Secure? | HttpOnly prevents normal JS cookie reads; Secure restricts transmission to secure connections. Neither prevents all XSS. |
| Why CSRF if we already use HttpOnly? | Browser still attaches cookie; HttpOnly does not prevent forged requests. |
| Why check ownership in DELETE? | Authentication only identifies caller; query must enforce per-object authorization. |
| Why generic forgot/login messages? | Reduce account enumeration through visible response differences; timing and email side channels still need care. |
| Why use a transaction when resetting? | Token consumption, hash change and session revocation must be atomic. |
| What is a connection pool? | Reuse bounded DB connections; avoids opening a new connection per request. |
| Why do rate counters use separate transaction? | Failed login transaction must not roll back the counter that records the attempt. |
| Is the app stateless? | FastAPI workers can be interchangeable, but authentication state is in PostgreSQL. |
| Why no JWT/OAuth for a small app? | One mechanism covers the requirement; extra systems add complexity. |
| What would you improve for enterprise use? | MFA/passkeys or managed identity, durable mail outbox, adaptive abuse controls, audit/monitoring, backups, dependency lock/scan and security review. |

## 14. Recommended study order (three short sessions)

- Session 1: run the app, study DB schema, config, security.py and models.py. Explain hash vs token.
- Session 2: trace register → verify → login → me. Read main.py sections 7.1–7.7 and test cookie/CSRF.
- Session 3: trace logout, forgot/reset, change password and note ownership. Run tests and attempt the
  negative cases from the testing guide. Explain which protections are app code vs deployment configuration.

After that, implement the capstone yourself. Do not start by copying this project verbatim.
Start with the schema and a single login flow, test it, then add account lifecycle and authorization.

References: OWASP Password Storage, Session Management, Forgot Password and CSRF Prevention cheat
sheets at https://cheatsheetseries.owasp.org/; Psycopg 3 documentation at https://www.psycopg.org/psycopg3/docs/.
