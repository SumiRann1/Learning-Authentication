# OAuth 2.0 PKCE — Simple Guide

PKCE (pronounced **"pixy"**) keeps a login **safe** when an app redirects you to log in and gets a temporary **login code** back.

---

## The Problem (in 1 sentence)
If an attacker steals that temporary login code during the redirect, they could trade it for your access token.

## The Solution (the Locked Box analogy)
1. Before login, your app creates a **secret word** (`code_verifier`).
2. It scrambles that secret word into a **locked fingerprint** (`code_challenge`) and sends **only the fingerprint** when opening the login page.
3. Later, when your app trades the login code for a token, it proves it's the real app by showing the **original secret word**.
4. An attacker who stole the login code does **not** have the secret word — so the server rejects them.

---

## Simple Flow Diagram

```text
Your App                                Login Server
   |                                         |
   |  1. Make secret:  verifier              |
   |  2. Hash it:      challenge             |
   |                                         |
   |  3. Send challenge (public)             |
   | --------------------------------------> |  (saves challenge)
   |                                         |
   |  4. Get temporary login code back       |
   | <-------------------------------------- |
   |                                         |
   |  5. Send code + original verifier       |
   | --------------------------------------> |  (hashes verifier;
   |                                         |   matches saved challenge?)
   |                                         |    YES -> give access token
   |  6. Receive access token                |    NO  -> reject!
   | <-------------------------------------- |
```

---

## What `main.py` Does

In [main.py](main.py), `generate_pkce()` does 3 lines of work:

1. **`verifier`** — makes a random secret string (`secrets.token_urlsafe(16)`).
2. **`digest`** — hashes that secret with SHA-256 so it can't be reversed.
3. **`challenge`** — converts the hash into a URL-safe string (removes `=` padding).

> **Tip:** Real OAuth providers (like Google/GitHub) require `verifier` to be at least **43 characters** long. Change `16` to `32` (`secrets.token_urlsafe(32)`) if you use this with a real provider.

---

## Run It

```bash
python3 OAuth/PKCE/main.py
```

You'll see two lines printed:
- `Code Verifier` — keep this **secret** inside your app.
- `Code Challenge` — safe to **send** in the login URL.
