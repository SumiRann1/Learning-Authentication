# JWT Auth — CLI Testing Guide

Step-by-step commands to test [JWT-Auth](README.md) from the terminal using `uvicorn`, `curl`, and `psql`—including refresh-token rotation and replay detection.

---

## Prerequisites

Ensure `auth-lab-postgres` is running and `sql/schema.sql` is applied to `auth_lab_jwt`:

```bash
docker start auth-lab-postgres
docker exec -i auth-lab-postgres psql -U postgres -d auth_lab_jwt -v ON_ERROR_STOP=1 < JWT-Auth/sql/schema.sql
```

---

## Terminal 1 — Start the FastAPI Server

Generate a fresh 256-bit `JWT_SECRET` (or use the one saved in your `.env`) and start `uvicorn`:

```bash
cd "/home/sumirann/Documents/Winter 2k26/Authentication/JWT-Auth"
export JWT_SECRET=$(../.venv/bin/python -c "import secrets; print(secrets.token_hex(32))")
../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

---

## Terminal 2 — Test Endpoints with `curl` & Inspect Postgres

### 1. Public check & unauthenticated request (`401`)
```bash
curl -i http://127.0.0.1:8000/
curl -i http://127.0.0.1:8000/me
```

### 2. Sign up (`201`, duplicate `409`)
```bash
curl -i -X POST http://127.0.0.1:8000/signup \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"AlicePass123!"}'

# Duplicate -> 409 Conflict
curl -i -X POST http://127.0.0.1:8000/signup \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"AlicePass123!"}'
```

### 3. Log in (`200`, returns `access_token` + `refresh_token`)
```bash
curl -i -X POST http://127.0.0.1:8000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"AlicePass123!"}'
```
Copy `access_token` as `<ACCESS>` and `refresh_token` as `<REFRESH_1>`.

### 4. Call protected routes using Bearer JWT (`200`)
```bash
curl -i http://127.0.0.1:8000/me -H "Authorization: Bearer <ACCESS>"
curl -i http://127.0.0.1:8000/dashboard -H "Authorization: Bearer <ACCESS>"
```

### 5. Inspect tables in Postgres (`auth_lab_jwt`)
```bash
docker exec -it auth-lab-postgres psql -U postgres -d auth_lab_jwt \
  -c "SELECT id, username, role FROM users;"

docker exec -it auth-lab-postgres psql -U postgres -d auth_lab_jwt \
  -c "SELECT id, user_id, expires_at, revoked_at FROM sessions;"

docker exec -it auth-lab-postgres psql -U postgres -d auth_lab_jwt \
  -c "SELECT left(token_hash, 12) AS tok, session_id, used FROM refresh_tokens;"
```

### 6. Rotate refresh token (`200`) & trigger replay detection (`401`)
```bash
# Valid rotation -> returns new access_token (<ACCESS_2>) and refresh_token (<REFRESH_2>)
curl -i -X POST http://127.0.0.1:8000/refresh \
  -H "Content-Type: application/json" \
  -d '{"refresh_token":"<REFRESH_1>"}'

# Replay consumed <REFRESH_1> -> 401 AND revokes entire session family!
curl -i -X POST http://127.0.0.1:8000/refresh \
  -H "Content-Type: application/json" \
  -d '{"refresh_token":"<REFRESH_1>"}'

# Confirm both <ACCESS_2> and <REFRESH_2> are now dead (401)
curl -i http://127.0.0.1:8000/me -H "Authorization: Bearer <ACCESS_2>"
curl -i -X POST http://127.0.0.1:8000/refresh \
  -H "Content-Type: application/json" \
  -d '{"refresh_token":"<REFRESH_2>"}'
```

Verify `revoked_at` is set on the session and `used = t` on the rotated token:
```bash
docker exec -it auth-lab-postgres psql -U postgres -d auth_lab_jwt \
  -c "SELECT id, revoked_at FROM sessions;" \
  -c "SELECT left(token_hash, 12) AS tok, used FROM refresh_tokens;"
```

### 7. Log in again, test `/logout`, then `/delete`
```bash
curl -s -X POST http://127.0.0.1:8000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"AlicePass123!"}'

# Logout -> immediately revokes session & kills access JWT
curl -i -X POST http://127.0.0.1:8000/logout -H "Authorization: Bearer <NEW_ACCESS>"
curl -i http://127.0.0.1:8000/me -H "Authorization: Bearer <NEW_ACCESS>"

# Log in again and delete user (cascades sessions & refresh_tokens)
curl -s -X POST http://127.0.0.1:8000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"AlicePass123!"}'

curl -i -X DELETE http://127.0.0.1:8000/delete -H "Authorization: Bearer <DELETE_ACCESS>"
```

---

## Automated Tests (from repo root)

```bash
cd "/home/sumirann/Documents/Winter 2k26/Authentication"
.venv/bin/pytest -v JWT-Auth
```
