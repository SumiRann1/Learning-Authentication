# Postgres Cookie Auth — CLI Testing Guide

Step-by-step commands to test [Postgres-Cookie-Auth](README.md) from the terminal using `uvicorn`, `curl`, and `psql`.

---

## Prerequisites

Ensure the Postgres container is running and `sql/schema.sql` has been applied to `auth_lab`:

```bash
docker start auth-lab-postgres
docker exec auth-lab-postgres pg_isready -U postgres
docker exec -i auth-lab-postgres psql -U postgres -d auth_lab -v ON_ERROR_STOP=1 < Postgres-Cookie-Auth/sql/schema.sql
```

---

## Terminal 1 — Start the FastAPI Server

```bash
cd "/home/sumirann/Documents/Winter 2k26/Authentication/Postgres-Cookie-Auth"
LOCAL_HTTP=1 ../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

---

## Terminal 2 — Test Endpoints with `curl` & Inspect Postgres

### 1. Public check & unauthenticated request (`401`)
```bash
curl -i http://127.0.0.1:8000/
curl -i http://127.0.0.1:8000/me
```

### 2. Sign up (`201`, duplicate `409`, invalid `422`)
```bash
curl -i -X POST http://127.0.0.1:8000/signup \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"AlicePass123!"}'

# Duplicate username -> 409 Conflict
curl -i -X POST http://127.0.0.1:8000/signup \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"AlicePass123!"}'

# Short input -> 422 Unprocessable Entity
curl -i -X POST http://127.0.0.1:8000/signup \
  -H "Content-Type: application/json" \
  -d '{"username":"ab","password":"ab"}'
```

### 3. Log in (`200`, saves `session` cookie to `/tmp/cookies.txt`)
```bash
curl -i -c /tmp/cookies.txt -X POST http://127.0.0.1:8000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"AlicePass123!"}'

# Inspect the saved cookie file (notice HttpOnly flag)
cat /tmp/cookies.txt
```
Copy the `csrf_token` value from the JSON response for Steps 6 and 7.

### 4. Call protected routes using the cookie (`200`)
```bash
curl -i -b /tmp/cookies.txt http://127.0.0.1:8000/me
curl -i -b /tmp/cookies.txt http://127.0.0.1:8000/dashboard
```

### 5. Inspect tables in PostgreSQL (`auth_lab`)
Notice `password` is Argon2-hashed and `token_hash` / `csrf_hash` are 64-char SHA-256 digests:
```bash
docker exec -it auth-lab-postgres psql -U postgres -d auth_lab \
  -c "SELECT id, username, left(password, 25) AS pw_prefix, role, created_at FROM users;"

docker exec -it auth-lab-postgres psql -U postgres -d auth_lab \
  -c "SELECT left(token_hash, 12) AS tok, user_id, last_seen_at, expires_at, revoked_at FROM browser_sessions;"
```

### 6. Test CSRF check (`403`) & logout (`200`)
Replace `<CSRF_TOKEN>` with the token from Step 3:
```bash
# Missing Origin / X-CSRF-Token -> 403 Forbidden
curl -i -b /tmp/cookies.txt -X POST http://127.0.0.1:8000/logout

# Valid Origin + X-CSRF-Token -> 200 Logged out
curl -i -b /tmp/cookies.txt -c /tmp/cookies.txt -X POST http://127.0.0.1:8000/logout \
  -H "Origin: http://127.0.0.1:8000" \
  -H "X-CSRF-Token: <CSRF_TOKEN>"

# Re-using revoked session -> 401 Unauthorized
curl -i -b /tmp/cookies.txt http://127.0.0.1:8000/me
```

Confirm `revoked_at` is set in Postgres:
```bash
docker exec -it auth-lab-postgres psql -U postgres -d auth_lab \
  -c "SELECT left(token_hash, 12) AS tok, revoked_at FROM browser_sessions;"
```

### 7. Log back in & delete user (`DELETE /delete`)
```bash
curl -s -c /tmp/cookies.txt -X POST http://127.0.0.1:8000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"AlicePass123!"}'

# Replace <NEW_CSRF_TOKEN> with the csrf_token from above
curl -i -b /tmp/cookies.txt -c /tmp/cookies.txt -X DELETE http://127.0.0.1:8000/delete \
  -H "Origin: http://127.0.0.1:8000" \
  -H "X-CSRF-Token: <NEW_CSRF_TOKEN>"
```

Confirm both `users` and `browser_sessions` were cleaned up (`ON DELETE CASCADE`):
```bash
docker exec -it auth-lab-postgres psql -U postgres -d auth_lab \
  -c "SELECT * FROM users; SELECT * FROM browser_sessions;"
rm -f /tmp/cookies.txt
```

---

## Automated Tests (from repo root)

```bash
cd "/home/sumirann/Documents/Winter 2k26/Authentication"
.venv/bin/pytest -v Postgres-Cookie-Auth
```
