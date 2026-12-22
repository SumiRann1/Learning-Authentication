# SecureNotes — CLI and browser testing workbook

**Phase 6 practical lab · FastAPI + PostgreSQL · Arch Linux**

This is a disposable local learning environment. Test only your own app, never an actual third-party service.
The notes feature is intentionally basic: create, list and delete private notes.

## 1. Start the lab

Extract the ZIP and open a terminal in the project's root (where compose.yaml lives).

```bash
sudo pacman -S docker docker-compose  # only if not already installed
sudo systemctl enable --now docker
docker compose up --build -d
docker compose ps
curl -i http://localhost:8000/health
```

If your user cannot access Docker, prefix Docker commands with sudo. Docker access is root-equivalent;
do not casually grant it to untrusted users. Expect HTTP 200 and {"status":"ok"}. If the app fails,
inspect `docker compose logs app db mailpit`. The first build needs internet access.
Use **localhost**, not 127.0.0.1, in URLs: exact Origin and Host are validated.
Mailpit runs on http://localhost:8025. It captures mail locally; it does not send real email.

## 2. Browser walkthrough

1. Visit http://localhost:8000.
2. Select **Create account**, submit alice@example.test. The screen gives a generic confirmation.
3. Visit the Mailpit inbox; open the newest setup email and click its link (or copy the whole link).
4. The app displays **Choose a password**. Use a disposable passphrase of at least 15 characters,
   e.g. `correct horse battery staple`. The app sets the password only after email proof.
5. Sign in with the email and password. Save one note. Refresh: you remain signed in, and your note persists.
6. Open DevTools → Network → the login response → inspect Set-Cookie. In development it contains
   HttpOnly, SameSite=Lax, Path=/, Max-Age=28800. The Secure flag is intentionally absent on local HTTP.
   In production over HTTPS it must contain Secure and use the __Host-session cookie name.
7. DevTools → Network → a note POST. Inspect Origin, Content-Type, X-CSRF-Token and cookie.
   The UI gets CSRF from login or /api/auth/me. It never reads the HttpOnly cookie.
8. Open an incognito window; create bob@example.test through the same Mailpit flow.
   Bob must not see Alice's notes. A note is selected by the current user, not by an email in the request.
9. In Alice's account, open Account security and change password. Both this browser and every other
   Alice session become invalid. Bob remains signed in.
10. Sign in as Alice again, sign out, then refresh. No private notes should be shown.
11. Select Forgot password, enter Alice's email, open the reset link in Mailpit and set a new passphrase.
    Reusing the same link must fail. Old password must fail. New password must work.
12. Test display safety: save a title such as `<img src=x onerror=alert(1)>`. It should appear literally;
    nothing executes. The JS uses textContent. This is a local output-escaping check, not a full XSS audit.

## 3. CLI walkthrough with curl

These commands are written for Bash/Zsh, matching your Arch setup. We use disposable passwords;
do not paste real passwords in shell history. You need curl and Python 3 for JSON extraction.
Run commands sequentially. Cookie jars contain live credentials, so keep them private.

```bash
umask 077
JAR=$(mktemp -d)
export BASE=http://localhost:8000
export ORIGIN=http://localhost:8000
export ALICE=cli-alice@example.test
export BOB=cli-bob@example.test
export PASS='correct horse battery staple'
export NEWPASS='another long practice passphrase'
post() {
  curl -sS -i -X POST "$BASE$1" \
    -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
    --data "$2"
}
```

Use fresh emails if repeating the tutorial with the same database (e.g. cli-alice2@example.test).
Do not run the browser and CLI steps with identical test accounts unless you mean to test shared sessions.

### 3.1 Register

```bash
post /api/auth/register "{\"email\":\"$ALICE\"}"
```

Expected: HTTP 202. Open Mailpit, pick ALICE's setup email. Copy only the 43-character string after
`#verify=` in its link. Store it in a variable rather than directly in shell history:

```bash
printf 'Paste setup token: '; read -r TOKEN
post /api/auth/verify "{\"token\":\"$TOKEN\",\"password\":\"$PASS\"}"
post /api/auth/verify "{\"token\":\"$TOKEN\",\"password\":\"$PASS\"}"
unset TOKEN
```

First call: 200. Second: 400 (one-use). The setup link expires after 30 minutes.
Do not copy the entire URL into TOKEN. Open the email link in a browser only if you want to use the browser flow.

### 3.2 Login and obtain a CSRF token

```bash
curl -sS -i -c "$JAR/alice.cookies" -X POST "$BASE/api/auth/login" \
  -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
  --data "{\"email\":\"$ALICE\",\"password\":\"$PASS\"}"

curl -sS -b "$JAR/alice.cookies" "$BASE/api/auth/me"
CSRF=$(curl -fsS -b "$JAR/alice.cookies" "$BASE/api/auth/me" | \
  python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf"])')
```

Expect 200 and your email; CSRF is retained in the shell variable. Curl does not automatically send
Origin as a browser does, so we explicitly provide it for every mutating API request.
Without the cookie:

```bash
curl -i "$BASE/api/auth/me"  # 401
```

### 3.3 Create and list notes

```bash
NOTE=$(curl -fsS -b "$JAR/alice.cookies" -X POST "$BASE/api/notes" \
  -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" --data '{"title":"First note","body":"My private data"}')
printf '%s\n' "$NOTE"
NOTE_ID=$(printf '%s' "$NOTE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
curl -sS -b "$JAR/alice.cookies" "$BASE/api/notes"
```

Expected 201 on create, notes list includes this note. The server determines owner from the session.

### 3.4 Negative tests: CSRF, Origin, invalid input

```bash
# Cookie and Origin, but no CSRF -> 403
curl -i -b "$JAR/alice.cookies" -X POST "$BASE/api/notes" \
  -H "Origin: $ORIGIN" -H 'Content-Type: application/json' --data '{"title":"blocked"}'

# Wrong Origin even with correct CSRF -> 403
curl -i -b "$JAR/alice.cookies" -X POST "$BASE/api/notes" \
  -H 'Origin: https://untrusted.example' -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" --data '{"title":"blocked"}'

# Wrong Content-Type -> 415
curl -i -X POST "$BASE/api/auth/login" -H "Origin: $ORIGIN" --data 'email=alice'

# Invalid JSON fields -> 422 (submitted secrets are not reflected).
post /api/auth/login '{"email":"not-an-email","password":"test-only"}'

# Supply a fake owner -> 422 because extra fields are forbidden.
curl -i -b "$JAR/alice.cookies" -X POST "$BASE/api/notes" \
  -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" --data '{"title":"blocked","user_id":42}'
```

### 3.5 Object-level authorization (IDOR/BOLA)

```bash
post /api/auth/register "{\"email\":\"$BOB\"}"
printf 'Paste Bob setup token: '; read -r TOKEN
post /api/auth/verify "{\"token\":\"$TOKEN\",\"password\":\"$PASS\"}"
unset TOKEN
curl -fsS -c "$JAR/bob.cookies" -X POST "$BASE/api/auth/login" \
  -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
  --data "{\"email\":\"$BOB\",\"password\":\"$PASS\"}"
BOB_CSRF=$(curl -fsS -b "$JAR/bob.cookies" "$BASE/api/auth/me" | \
  python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf"])')
curl -sS -b "$JAR/bob.cookies" "$BASE/api/notes"  # []
curl -i -b "$JAR/bob.cookies" -X DELETE "$BASE/api/notes/$NOTE_ID" \
  -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $BOB_CSRF" --data '{}'
```

Expected 404: Bob cannot delete Alice's note, and the response does not reveal whether it exists.
Alice can delete it through the same API with Alice's cookie and CSRF.

### 3.6 Password reset and test session revocation

```bash
# Create a second Alice session.
curl -fsS -c "$JAR/alice2.cookies" -X POST "$BASE/api/auth/login" \
  -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
  --data "{\"email\":\"$ALICE\",\"password\":\"$PASS\"}"
post /api/auth/forgot "{\"email\":\"$ALICE\"}"
post /api/auth/forgot '{"email":"no-such-account@example.test"}'
```

Both forgot requests: 202 generic response. In Mailpit, copy Alice's token after #reset=.

```bash
printf 'Paste reset token: '; read -r TOKEN
post /api/auth/reset "{\"token\":\"$TOKEN\",\"password\":\"$NEWPASS\"}"
post /api/auth/reset "{\"token\":\"$TOKEN\",\"password\":\"$NEWPASS\"}"
unset TOKEN
curl -i -b "$JAR/alice.cookies" "$BASE/api/auth/me"
curl -i -b "$JAR/alice2.cookies" "$BASE/api/auth/me"
post /api/auth/login "{\"email\":\"$ALICE\",\"password\":\"$PASS\"}"
```

Expected: 200 for first reset, 400 for replay, 401 for both old sessions and old password.
Bob's session still works. Reset links expire in 15 minutes.

```bash
curl -fsS -c "$JAR/alice.cookies" -X POST "$BASE/api/auth/login" \
  -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
  --data "{\"email\":\"$ALICE\",\"password\":\"$NEWPASS\"}"
CSRF=$(curl -fsS -b "$JAR/alice.cookies" "$BASE/api/auth/me" | \
  python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf"])')
curl -i -b "$JAR/alice.cookies" -c "$JAR/alice.cookies" -X POST "$BASE/api/auth/change-password" \
  -H "Origin: $ORIGIN" -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" \
  --data "{\"current_password\":\"$NEWPASS\",\"new_password\":\"$PASS\"}"
curl -i -b "$JAR/alice.cookies" "$BASE/api/auth/me"  # 401
```

### 3.7 Logout and replay

```bash
curl -i -b "$JAR/bob.cookies" -c "$JAR/bob.cookies" -X POST "$BASE/api/auth/logout" \
  -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $BOB_CSRF" --data '{}'
curl -i -b "$JAR/bob.cookies" "$BASE/api/auth/me"  # 401
```

Logout deletes the server record and sends a cookie expiration header. The automated integration
test additionally checks session rotation; the server never needs to trust a cookie just because it exists.

### 3.8 Rate limiting

Use a fresh unique test-only email. Make five registration requests; the fifth in a fresh 15-minute
window is rejected with 429 and Retry-After (per account limit is four). If the time window rolls over
during the test, repeat in a fresh window. Limit applies regardless of account existence.
Do not flood the service.

```bash
RATE_EMAIL="rate-$(date +%s)@example.test"
for i in 1 2 3 4 5; do
  curl -sS -o /dev/null -w '%{http_code}\n' -X POST "$BASE/api/auth/register" \
    -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
    --data "{\"email\":\"$RATE_EMAIL\"}"
done
```

Expected: 202 202 202 202 429. Local IP limit may also apply.
If login returns 429 after repeated tests, wait until Retry-After expires.

### 3.9 Inspect PostgreSQL without exposing secrets

```bash
docker compose exec db psql -U notes_owner -d securenotes
```

Inside psql:

```sql
\dt
\d sessions
SELECT id, email, left(password_hash, 10) AS algorithm FROM users;
SELECT user_id, length(token_hash) AS digest_length, expires_at, last_seen FROM sessions;
SELECT purpose, count(*) FROM account_tokens GROUP BY purpose;
SELECT user_id, count(*) FROM notes GROUP BY user_id;
SELECT rolname, rolsuper, rolcreaterole FROM pg_roles WHERE rolname='notes_runtime';
\q
```

Password hashes start with $argon2id$. Session digests are 64 hexadecimal characters, not the browser's 43-character token.
The notes runtime role should not be a superuser. Avoid copying actual hashes/tokens to chats or logs.

## 4. Automated tests

```bash
# No-database security checks (19 tests; 3 integration tests skipped).
docker compose exec app pytest -v

# Real PostgreSQL tests (isolated demo database, creates and cleans test users).
docker compose exec -e RUN_DB_TESTS=1 app pytest tests/test_postgres.py -v
```

These exercise actual SQL transactions, one-time token replay/expiry, login rotation, idle expiry,
email response equivalence, ownership, CSRF failures, reset/change-password revocation, rate limits.
The test suite mocks the email delivery function; manual Mailpit flow tests the actual local SMTP transport.
Never point the integration suite at production. Creation workspace passed the 11 no-DB tests; Docker/Postgres
were unavailable, so the two DB tests have not been executed there. Run them yourself before deployment.

## 5. Endpoint cheat sheet

| Method | Path | Request body | Auth / success |
|---|---|---|---|
| GET | /health | none | public / 200 |
| POST | /api/auth/register | email | origin / 202 |
| POST | /api/auth/verify | token, password | origin / 200 |
| POST | /api/auth/login | email, password | origin / 200 + cookie |
| GET | /api/auth/me | none | cookie / 200 + CSRF |
| POST | /api/auth/forgot | email | origin / 202 |
| POST | /api/auth/reset | token, password | origin / 200 |
| POST | /api/auth/change-password | current_password, new_password | cookie + CSRF / 200 |
| POST | /api/auth/logout | {} | cookie + CSRF / 200 |
| GET | /api/notes | none | cookie / 200 |
| POST | /api/notes | title, body | cookie + CSRF / 201 |
| DELETE | /api/notes/{id} | {} | cookie + CSRF / 200 |

All writes require the exact Origin and application/json. Code 400 invalid link, 401 missing/invalid auth,
403 forbidden CSRF/origin or incorrect current password, 404 missing or foreign note, 409 note limit,
413 oversized body, 415 wrong media type, 422 invalid JSON/model, 429 rate limit, 503 database unhealthy.

## 6. Cleanup

```bash
rm -f "$JAR/alice.cookies" "$JAR/alice2.cookies" "$JAR/bob.cookies"
rmdir "$JAR"
unset PASS NEWPASS CSRF BOB_CSRF NOTE NOTE_ID
docker compose exec app python -m app.cleanup
docker compose down
# OPTIONAL destructive reset: permanently deletes local DB data.
# docker compose down -v
```

## 7. Production validation (do not skip)

Read the README checklist. On a disposable HTTPS staging environment, confirm the production cookie
has Secure, HttpOnly, SameSite=Lax, Path=/ and __Host- prefix; HTTP is redirected by the proxy; real TLS mail
works; proxy trusts only known upstreams; DB role cannot create/drop tables; dependencies are locked and scanned;
backup/restore and rate limiting work across workers. Do not deploy the local Compose credentials publicly.
