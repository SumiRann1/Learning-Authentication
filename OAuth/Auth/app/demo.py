import html
import os
import secrets
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

import httpx
from app.db import (
    close_pool,
    consume_transaction,
    create_transaction,
    delete_connection,
    delete_oidc_identity,
    get_connection,
    get_user_oidc_identity,
    open_pool,
    upsert_connection,
    upsert_oidc_identity,
)
from app.httpException import http_401, http_404, http_409, http_502
from app.security import (
    decrypt,
    encrypt,
    generate_nonce,
    generate_pkce,
    generate_state,
    hash_value,
    verify_id_token,
)
from fastapi import Cookie, Depends, FastAPI, HTTPException, status
from fastapi.responses import HTMLResponse, RedirectResponse

OAUTH_TRANSACTION_TTL = 300
ALLOWED_PROVIDERS = {"google"}
DEMO_COOKIE_NAME = "demo_session"
DEMO_USER_ID = 1

OAUTH_CLIENT_ID = os.environ["OAUTH_CLIENT_ID"]
OAUTH_CLIENT_SECRET = os.environ["OAUTH_CLIENT_SECRET"]
OAUTH_REDIRECT_URI = os.environ["OAUTH_REDIRECT_URI"]

PROVIDER_AUTH_URL = os.environ["PROVIDER_AUTH_URL"]
PROVIDER_TOKEN_URL = os.environ["PROVIDER_TOKEN_URL"]
PROVIDER_USERINFO_URL = os.environ.get(
    "PROVIDER_USERINFO_URL",
    "https://openidconnect.googleapis.com/v1/userinfo",
)

OIDC_ISSUER = os.environ["OIDC_ISSUER"]
OIDC_JWKS_URL = os.environ["OIDC_JWKS_URL"]


@asynccontextmanager
async def lifespan(app):
    open_pool()
    try:
        yield
    finally:
        close_pool()


app = FastAPI(title="OAuth + OIDC Browser Demo", version="0.1.0", lifespan=lifespan)


def validate_provider(provider: str):
    if provider not in ALLOWED_PROVIDERS:
        http_404("Unsupported OAuth provider")


def require_demo_cookie(demo_session=Cookie(default=None)):
    if not demo_session:
        http_401("Missing demo session cookie — start at /demo")
    return demo_session


@app.get("/")
def root():
    return RedirectResponse(url="/demo", status_code=status.HTTP_302_FOUND)


@app.get("/demo", response_class=HTMLResponse)
def demo_page(demo_session=Cookie(default=None)):
    conn = get_connection(DEMO_USER_ID, "google") if demo_session else None
    identity = (
        get_user_oidc_identity(DEMO_USER_ID, OIDC_ISSUER) if demo_session else None
    )

    if conn and identity:
        email = html.escape(str(identity["email"] or ""))
        issuer = html.escape(str(identity["issuer"]))
        subject = html.escape(str(identity["subject"]))
        scope = html.escape(str(conn["scope"]))
        expires = html.escape(conn["expires_at"].isoformat())
        body = f"""
        <h2>Connected with Google</h2>
        <ul>
          <li><b>Email:</b> {email} (verified: {identity["email_verified"]})</li>
          <li><b>Issuer (iss):</b> {issuer}</li>
          <li><b>Subject (sub):</b> {subject}</li>
          <li><b>Scopes:</b> {scope}</li>
          <li><b>Token expires:</b> {expires}</li>
        </ul>
        <p>
          <a href="/me">View /me JSON</a> |
          <a href="/oauth/google/status">View /status JSON</a> |
          <a href="/oauth/google/userinfo">Fetch Live Google /userinfo</a>
        </p>
        <form method="post" action="/demo/logout">
          <button type="submit">Disconnect &amp; Reset</button>
        </form>
        """
    else:
        body = """
        <h2>Not connected yet</h2>
        <p>Click below to run the real OAuth 2.0 + PKCE + OIDC flow with Google.</p>
        <p><a href="/oauth/google/login"><button>Sign in with Google</button></a></p>
        """

    return f"""
    <!doctype html>
    <html>
      <head><title>OAuth + OIDC Demo</title></head>
      <body style="font-family: system-ui; max-width: 680px; margin: 40px auto; line-height: 1.6;">
        <h1>OAuth 2.0 + OIDC Browser Demo</h1>
        {body}
      </body>
    </html>
    """


@app.get("/oauth/{provider}/login")
def oauth_login(provider: str, demo_session=Cookie(default=None)):
    validate_provider(provider)

    session_token = demo_session or secrets.token_urlsafe(32)
    state = generate_state()
    verifier, challenge = generate_pkce()
    nonce = generate_nonce()

    create_transaction(
        state_hash=hash_value(state),
        user_id=DEMO_USER_ID,
        session_binding=hash_value(session_token),
        verifier_enc=encrypt(verifier),
        nonce_hash=hash_value(nonce),
        ttl=OAUTH_TRANSACTION_TTL,
    )

    params = urlencode(
        {
            "response_type": "code",
            "client_id": OAUTH_CLIENT_ID,
            "redirect_uri": OAUTH_REDIRECT_URI,
            "scope": "openid email profile",
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "nonce": nonce,
        }
    )
    res = RedirectResponse(
        url=f"{PROVIDER_AUTH_URL}?{params}",
        status_code=status.HTTP_302_FOUND,
    )
    res.set_cookie(
        key=DEMO_COOKIE_NAME,
        value=session_token,
        max_age=3600,
        httponly=True,
        samesite="lax",
        path="/",
    )
    return res


@app.get("/oauth/{provider}/callback")
def oauth_callback(
    provider: str,
    code: str,
    state: str,
    demo_session=Depends(require_demo_cookie),
):
    validate_provider(provider)

    tx = consume_transaction(
        state_hash=hash_value(state),
        user_id=DEMO_USER_ID,
        session_binding=hash_value(demo_session),
    )
    if tx is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid, expired, or replayed OAuth state",
        )

    code_verifier = decrypt(tx["verifier_enc"])
    if code_verifier is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Failed to decrypt PKCE verifier",
        )

    token_res = httpx.post(
        PROVIDER_TOKEN_URL,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": code_verifier,
            "redirect_uri": OAUTH_REDIRECT_URI,
            "client_id": OAUTH_CLIENT_ID,
            "client_secret": OAUTH_CLIENT_SECRET,
        },
        timeout=10.0,
    )
    if token_res.status_code != 200:
        http_502("Provider token exchange failed")
    tokens = token_res.json()

    id_token = tokens.get("id_token")
    if not id_token:
        http_502("Provider did not return an id_token")

    claims = verify_id_token(
        id_token=id_token,
        expected_nonce_hash=tx["nonce_hash"],
        issuer=OIDC_ISSUER,
        client_id=OAUTH_CLIENT_ID,
        jwks_url=OIDC_JWKS_URL,
    )
    if claims is None:
        http_401("Invalid ID token")

    identity = upsert_oidc_identity(
        issuer=claims["iss"],
        subject=claims["sub"],
        user_id=DEMO_USER_ID,
        email=claims.get("email"),
        email_verified=bool(claims.get("email_verified", False)),
    )
    if identity is None:
        http_409("This external identity is already linked to another account")

    expires_at = datetime.now(UTC) + timedelta(
        seconds=int(tokens.get("expires_in", 3600))
    )
    upsert_connection(
        user_id=DEMO_USER_ID,
        provider=provider,
        access_token_enc=encrypt(tokens["access_token"]),
        refresh_token_enc=encrypt(tokens["refresh_token"])
        if tokens.get("refresh_token")
        else None,
        expires_at=expires_at,
        scope=tokens.get("scope", ""),
    )

    return RedirectResponse(url="/demo", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/oauth/{provider}/status")
def oauth_status(provider: str, demo_session=Depends(require_demo_cookie)):
    validate_provider(provider)
    conn = get_connection(DEMO_USER_ID, provider)
    if conn is None:
        return {"connected": False, "provider": provider}
    return {
        "connected": True,
        "provider": conn["provider"],
        "scope": conn["scope"],
        "expires_at": conn["expires_at"].isoformat(),
    }


@app.get("/oauth/{provider}/userinfo")
def oauth_userinfo(provider: str, demo_session=Depends(require_demo_cookie)):
    validate_provider(provider)
    conn = get_connection(DEMO_USER_ID, provider)
    if conn is None:
        http_404("Provider is not connected")

    access_token = decrypt(conn["access_token_enc"])
    if access_token is None:
        http_401("Stored access token could not be decrypted")

    response = httpx.get(
        PROVIDER_USERINFO_URL,
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=10.0,
    )
    if response.status_code != 200:
        http_502("Failed to fetch provider userinfo")

    return response.json()


@app.get("/me")
def me(demo_session=Depends(require_demo_cookie)):
    identity = get_user_oidc_identity(DEMO_USER_ID, OIDC_ISSUER)
    if identity is None:
        return {"user_id": DEMO_USER_ID, "linked_identity": None}
    return {
        "user_id": DEMO_USER_ID,
        "linked_identity": {
            "issuer": identity["issuer"],
            "subject": identity["subject"],
            "email": identity["email"],
            "email_verified": identity["email_verified"],
            "created_at": identity["created_at"].isoformat(),
        },
    }


@app.post("/demo/logout")
def demo_logout():
    delete_connection(DEMO_USER_ID, "google")
    delete_oidc_identity(DEMO_USER_ID, OIDC_ISSUER)
    res = RedirectResponse(url="/demo", status_code=status.HTTP_303_SEE_OTHER)
    res.delete_cookie(key=DEMO_COOKIE_NAME, path="/", httponly=True, samesite="lax")
    return res
