import logging

from fastapi import APIRouter, HTTPException, Request, status

from app import db
from app.auth.cookie.db import get_user_for_login
from app.auth.cookie.routes import check_rate_limit
from app.auth.jwt.db import (
    create_jwt_session_with_refresh,
    get_active_jwt_session_user,
    revoke_jwt_session,
    rotate_refresh_token,
)
from app.auth.jwt.state import RefreshInput
from app.auth.jwt.tokens import (
    ACCESS_TOKEN_EXPIRE_SECONDS,
    REFRESH_TOKEN_EXPIRE_SECONDS,
    create_access_token,
    decode_access_token,
    get_jwt_secret,
)
from app.auth.security import validate_token, verify_password
from app.auth.state import LoginInput

log = logging.getLogger("uvicorn.error.securenotes")
router = APIRouter(prefix="/api/auth/jwt")


def unauthorized_bearer(detail="Invalid or missing token"):
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_bearer_token(request: Request):
    auth_header = request.headers.get("authorization", "")
    scheme, _, token = auth_header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        return None
    return token.strip()


def get_jwt_user(conn, request: Request):
    token = get_bearer_token(request)
    if not token:
        unauthorized_bearer()

    claims = decode_access_token(request.app.state.settings, token)
    if claims is None:
        unauthorized_bearer()

    user = get_active_jwt_session_user(conn, claims["sid"], int(claims["sub"]))
    if user is None:
        unauthorized_bearer("Session revoked or expired")

    return user


@router.post("/login")
def jwt_login(data: LoginInput, request: Request):
    settings = request.app.state.settings
    get_jwt_secret(settings)
    check_rate_limit(request, "jwt-login", data.email, ip_max=30, account_max=8)

    with db.transaction(request.app.state.pool) as conn:
        user = get_user_for_login(conn, data.email)
        stored_hash = (
            user["password_hash"]
            if user and user["password_hash"]
            else request.app.state.dummy_hash
        )
        matched = verify_password(data.password, stored_hash)

        if not user or not user["password_hash"] or not matched:
            log.info("jwt_login_failed")
            unauthorized_bearer("Invalid email or password")

        session_id, refresh_token = create_jwt_session_with_refresh(
            conn,
            user["id"],
            REFRESH_TOKEN_EXPIRE_SECONDS,
        )

    access_token = create_access_token(settings, user["id"], session_id)
    log.info("jwt_login_success user_id=%s", user["id"])
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRE_SECONDS,
        "user": {
            "id": user["id"],
            "email": user["email"],
        },
    }


@router.post("/refresh")
def jwt_refresh(data: RefreshInput, request: Request):
    settings = request.app.state.settings
    get_jwt_secret(settings)
    check_rate_limit(request, "jwt-refresh", ip_max=30)

    if not validate_token(data.refresh_token):
        unauthorized_bearer("Invalid or reused refresh token")

    with db.transaction(request.app.state.pool) as conn:
        rotated = rotate_refresh_token(conn, data.refresh_token)
    if rotated is None:
        unauthorized_bearer("Invalid or reused refresh token")

    user_id, session_id, new_refresh_token = rotated
    access_token = create_access_token(settings, user_id, session_id)
    return {
        "access_token": access_token,
        "refresh_token": new_refresh_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRE_SECONDS,
    }


@router.get("/me")
def jwt_me(request: Request):
    with db.transaction(request.app.state.pool) as conn:
        user = get_jwt_user(conn, request)
    return {
        "id": user["id"],
        "email": user["email"],
    }


@router.post("/logout")
def jwt_logout(request: Request):
    with db.transaction(request.app.state.pool) as conn:
        user = get_jwt_user(conn, request)
        revoke_jwt_session(conn, user["session_id"])
    log.info("jwt_logout user_id=%s", user["id"])
    return {"message": "Signed out"}
