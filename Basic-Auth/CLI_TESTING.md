# Basic Auth — CLI Testing Guide

Step-by-step commands to test [Basic-Auth](README.md) from the terminal using `uvicorn`, `curl`, and Python/SQLite.

---

## Terminal 1 — Start the FastAPI Server

```bash
cd "/home/sumirann/Documents/Winter 2k26/Authentication/Basic-Auth"
../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

---

## Terminal 2 — Test Endpoints with `curl` & Inspect SQLite

### 1. Public check & unauthenticated request (`401` + `WWW-Authenticate`)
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

### 3. Test wrong credentials (`401`) & valid Basic Auth (`200`)
```bash
# Wrong password -> 401 + WWW-Authenticate header
curl -i -u alice:wrongpass http://127.0.0.1:8000/me

# Valid login, profile, and dashboard -> 200 OK
curl -i -X POST -u alice:AlicePass123! http://127.0.0.1:8000/login
curl -i -u alice:AlicePass123! http://127.0.0.1:8000/me
curl -i -u alice:AlicePass123! http://127.0.0.1:8000/dashboard
```

### 4. Inspect `auth.db` (SQLite)
Notice `password` is stored as an Argon2 hash:
```bash
cd "/home/sumirann/Documents/Winter 2k26/Authentication/Basic-Auth"
../.venv/bin/python -c "
import sqlite3
conn = sqlite3.connect('auth.db')
for row in conn.execute('SELECT id, username, substr(password, 1, 25), role, created_at FROM users'):
    print(row)
"
```

### 5. Delete user (`DELETE /delete`) & verify revocation (`401`)
```bash
curl -i -X DELETE -u alice:AlicePass123! http://127.0.0.1:8000/delete

# Subsequent request with deleted user -> 401 Unauthorized
curl -i -u alice:AlicePass123! http://127.0.0.1:8000/me
```

Confirm the row was removed from `auth.db`:
```bash
../.venv/bin/python -c "
import sqlite3
conn = sqlite3.connect('auth.db')
print(conn.execute('SELECT id, username, role FROM users').fetchall())
"
```

---

## Automated Tests (from repo root)

```bash
cd "/home/sumirann/Documents/Winter 2k26/Authentication"
.venv/bin/pytest -v Basic-Auth
```
