import os
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

import httpx
from app.db import (
    close_pool,
    consume_transaction,
    create_transaction,
    delete_connection,
    get_connection,
    open_pool,
    upsert_connection,
)
from app.httpException import http_401, http_404, http_502
from app.security import decrypt, encrypt, generate_pkce, generate_state, hash_value
from fastapi import Depends, FastAPI, Header, HTTPException, status

OAUTH_TRANSACTION_TTL = 300
ALLOWED_PROVIDERS = {"google"}

OAUTH_CLIENT_ID = os.environ["OAUTH_CLIENT_ID"]
OAUTH_CLIENT_SECRET = os.environ["OAUTH_CLIENT_SECRET"]
OAUTH_REDIRECT_URI = os.environ["OAUTH_REDIRECT_URI"]

PROVIDER_AUTH_URL = os.environ["PROVIDER_AUTH_URL"]
PROVIDER_TOKEN_URL = os.environ["PROVIDER_TOKEN_URL"]


@asynccontextmanager
async def lifespan(app):
    open_pool()
    try:
        yield
    finally:
        close_pool()


app = FastAPI(title="OAUTH Authentication", lifespan=lifespan)


def validate_provider(provider: str):
    if provider not in ALLOWED_PROVIDERS:
        http_404("Unsupported OAuth provider")


def get_current_session(
    x_user_id=Header(default=None), x_session_id=Header(default=None)
):
    if not x_user_id or not x_session_id:
        http_401("Missing local session headers")
    try:
        user_id = int(x_user_id)
    except ValueError:
        http_401("Invalid user id")

    return {
        "user_id": user_id,
        "session_binding": hash_value(x_session_id),
    }


def exchange_code_for_tokens(code, code_verifier):
    response = httpx.post(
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
    if response.status_code != 200:
        http_502("Provider token exchange failed")
    return response.json()


@app.get("/")
def root():
    return {"msg": "hello world"}


@app.get("/oauth/{provider}/start")
def oauth_start(provider: str, session=Depends(get_current_session)):
    validate_provider(provider)

    state = generate_state()
    verifier, challenge = generate_pkce()

    create_transaction(
        state_hash=hash_value(state),
        user_id=session["user_id"],
        session_binding=session["session_binding"],
        verifier_enc=encrypt(verifier),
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
        }
    )
    return {
        "authorization_url": f"{PROVIDER_AUTH_URL}?{params}",
        "state": state,
    }


@app.get("/oauth/{provider}/callback")
def oauth_callback(
    provider: str,
    code: str,
    state: str,
    session=Depends(get_current_session),
):
    validate_provider(provider)

    tx = consume_transaction(
        state_hash=hash_value(state),
        user_id=session["user_id"],
        session_binding=session["session_binding"],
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

    tokens = exchange_code_for_tokens(code, code_verifier)
    access_token = tokens["access_token"]
    refresh_token = tokens.get("refresh_token")
    expires_in = int(tokens.get("expires_in", 3600))
    scope = tokens.get("scope", "")

    expires_at = datetime.now(UTC) + timedelta(seconds=expires_in)
    upsert_connection(
        user_id=session["user_id"],
        provider=provider,
        access_token_enc=encrypt(access_token),
        refresh_token_enc=encrypt(refresh_token) if refresh_token else None,
        expires_at=expires_at,
        scope=scope,
    )

    return {
        "connected": True,
        "provider": provider,
        "scope": scope,
        "expires_at": expires_at.isoformat(),
    }


@app.get("/oauth/{provider}/status")
def oauth_status(provider: str, session=Depends(get_current_session)):
    validate_provider(provider)
    conn = get_connection(session["user_id"], provider)
    if conn is None:
        return {"connected": False, "provider": provider}
    return {
        "connected": True,
        "provider": conn["provider"],
        "scope": conn["scope"],
        "expires_at": conn["expires_at"].isoformat(),
    }


@app.delete("/oauth/{provider}/disconnect")
def oauth_disconnect(provider: str, session=Depends(get_current_session)):
    validate_provider(provider)
    delete_connection(session["user_id"], provider)
    return {"connected": False, "provider": provider}
