# OAuth 2.0 + OIDC — CLI Testing Guide

Step-by-step commands to test [OAuth/Auth](README.md) from the terminal using `uvicorn`, `curl`, and `psql`.

---

## Prerequisites

Ensure `auth-lab-postgres` is running and `sql/schema.sql` has been applied to `auth_lab_oauth`:

```bash
docker start auth-lab-postgres
docker exec -i auth-lab-postgres psql -U postgres -d auth_lab_oauth -v ON_ERROR_STOP=1 < OAuth/Auth/sql/schema.sql
docker exec -it auth-lab-postgres psql -U postgres -d auth_lab_oauth -c "\dt"
```

You should see `oauth_transactions`, `oauth_connections`, and `oidc_identities`.

---

## Terminal 1 — Start the FastAPI Server

Load your env vars from `OAuth/Auth/.env` and start `uvicorn`:

```bash
cd "/home/sumirann/Documents/Winter 2k26/Authentication/OAuth/Auth"

set -a
source .env
set +a

../../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Required variables: `DATABASE_URL`, `OAUTH_ENCRYPTION_KEY`, `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`, `OAUTH_REDIRECT_URI`, `PROVIDER_AUTH_URL`, `PROVIDER_TOKEN_URL`, `OIDC_ISSUER`, `OIDC_JWKS_URL`.

---

## Terminal 2 — Test Endpoints with `curl` & Inspect Postgres

### 1. Public check & missing session headers (`401`)
```bash
curl -i http://127.0.0.1:8000/
curl -i http://127.0.0.1:8000/oauth/google/start
```

### 2. Unsupported provider (`404`)
```bash
curl -i http://127.0.0.1:8000/oauth/unknown/start \
  -H "X-User-Id: 1" \
  -H "X-Session-Id: session-abc"
```

### 3. Check initial status (`connected: false`)
```bash
curl -i http://127.0.0.1:8000/oauth/google/status \
  -H "X-User-Id: 1" \
  -H "X-Session-Id: session-abc"
```

### 4. Start an OAuth + OIDC flow (`200`)
```bash
curl -i http://127.0.0.1:8000/oauth/google/start \
  -H "X-User-Id: 1" \
  -H "X-Session-Id: session-abc"
```
Copy `state` as `<STATE>` and notice `authorization_url` includes:
- `code_challenge=...`
- `code_challenge_method=S256`
- `state=...`
- `nonce=...`

### 5. Inspect `oauth_transactions` in Postgres
Notice `state_hash`, `session_binding`, and `nonce_hash` are 64-char SHA-256 digests, and `verifier_enc` is Fernet-encrypted (`gAAAA...`):
```bash
docker exec -it auth-lab-postgres psql -U postgres -d auth_lab_oauth \
  -c "SELECT left(state_hash, 12) AS st, left(nonce_hash, 12) AS nc, user_id, left(verifier_enc, 16) AS ver_enc, expires_at FROM oauth_transactions;"
```

### 6. Test wrong session binding (`400`) & callback consumption
```bash
# Different X-Session-Id cannot consume the transaction -> 400
curl -i "http://127.0.0.1:8000/oauth/google/callback?code=demo-code&state=<STATE>" \
  -H "X-User-Id: 1" \
  -H "X-Session-Id: wrong-session"

# Real session consumes the transaction (502 with dummy provider creds, 200 with real Google creds)
curl -i "http://127.0.0.1:8000/oauth/google/callback?code=demo-code&state=<STATE>" \
  -H "X-User-Id: 1" \
  -H "X-Session-Id: session-abc"

# Replaying the exact same state -> 400 (transaction was atomically deleted!)
curl -i "http://127.0.0.1:8000/oauth/google/callback?code=demo-code&state=<STATE>" \
  -H "X-User-Id: 1" \
  -H "X-Session-Id: session-abc"
```

Confirm the transaction row is gone:
```bash
docker exec -it auth-lab-postgres psql -U postgres -d auth_lab_oauth \
  -c "SELECT * FROM oauth_transactions;"
```

### 7. Inspect `oauth_connections` & `oidc_identities`, then disconnect
After a real Google callback:
```bash
docker exec -it auth-lab-postgres psql -U postgres -d auth_lab_oauth \
  -c "SELECT user_id, provider, left(access_token_enc, 16) AS access_enc, scope, expires_at FROM oauth_connections;"

docker exec -it auth-lab-postgres psql -U postgres -d auth_lab_oauth \
  -c "SELECT issuer, subject, user_id, email, email_verified FROM oidc_identities;"

curl -i -X DELETE http://127.0.0.1:8000/oauth/google/disconnect \
  -H "X-User-Id: 1" \
  -H "X-Session-Id: session-abc"
```

---

## Automated Tests (from repo root)

Runs the **entire** OAuth + OIDC (`RS256` `id_token`, `nonce`, replay, and `409` account-hijack) suite offline:

```bash
cd "/home/sumirann/Documents/Winter 2k26/Authentication"
.venv/bin/pytest -v OAuth/Auth
```
