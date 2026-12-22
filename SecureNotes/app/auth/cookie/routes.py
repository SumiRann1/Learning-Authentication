import logging
import time

from fastapi import APIRouter, BackgroundTasks, Request, Response

from app.auth.cookie.db import (
    consume_account_token,
    create_account_token,
    create_session,
    create_user,
    delete_session,
    delete_verify_tokens,
    get_session_owner,
    get_user_for_login,
    get_user_for_update_by_email,
    get_user_for_update_by_id,
    get_user_id_by_email,
    get_valid_account_token,
    increment_rate_limit,
    lock_email,
    revoke_user_sessions,
    touch_session,
    update_user_password,
)
from app.auth.cookie.mail import send_link
from app.auth.jwt.db import revoke_all_jwt_sessions
from app.auth.security import (
    csrf_for,
    digest,
    generate_token,
    hash_password,
    validate_token,
    verify_csrf,
    verify_password,
)
from app.auth.state import ChangePassword, EmailInput, LoginInput, TokenPassword
from app.config import get_cookie_name, is_production
from app.db import transaction
from app.http_exceptions import http_400, http_401, http_403, http_429

log = logging.getLogger("uvicorn.error.securenotes")
router = APIRouter(prefix="/api/auth")
GENERIC_EMAIL_RESPONSE = {"message": "If eligible, you will receive an email shortly."}


def check_rate_limit(
    request, action, identity="", ip_max=30, account_max=8, window=900
):
    now = int(time.time())
    start = now - now % window
    ip = request.client.host if request.client else "unknown"

    keys = [(f"{action}:ip:{digest(ip)}:{start}", ip_max)]
    if identity:
        keys.append((f"{action}:account:{digest(identity)}:{start}", account_max))

    blocked = False
    with transaction(request.app.state.pool) as conn:
        for bucket, maximum in keys:
            hits = increment_rate_limit(conn, bucket, start + window)
            blocked |= hits > maximum

    if blocked:
        http_429(
            "Too many requests. Try again later.",
            retry_after=start + window - now,
        )


def get_session_user(conn, request, write=False):
    cookie_name = get_cookie_name(request.app.state.settings)
    raw_token = request.cookies.get(cookie_name)
    if not validate_token(raw_token):
        http_401("Sign in required")

    token_hash = digest(raw_token)
    owner = get_session_owner(conn, token_hash)
    if not owner:
        http_401("Sign in required")

    # Lock order matches login/reset/change: user first, then session.
    user = get_user_for_update_by_id(conn, owner["user_id"])
    if not user:
        http_401("Sign in required")

    session = touch_session(conn, token_hash, user["id"])
    if not session:
        http_401("Session expired or revoked")

    if write and not verify_csrf(raw_token, request.headers.get("x-csrf-token")):
        http_403("Invalid CSRF token")

    return user, raw_token


def set_session_cookie(response, settings, raw_token):
    response.set_cookie(
        get_cookie_name(settings),
        raw_token,
        max_age=8 * 60 * 60,
        path="/",
        secure=is_production(settings),
        httponly=True,
        samesite="lax",
    )


def clear_session_cookie(response, settings):
    response.delete_cookie(
        get_cookie_name(settings),
        path="/",
        secure=is_production(settings),
        httponly=True,
        samesite="lax",
    )


def issue_account_token(request, data, background, purpose):
    settings = request.app.state.settings
    check_rate_limit(request, purpose, data.email, ip_max=20, account_max=4)
    raw_token = generate_token()

    with transaction(request.app.state.pool) as conn:
        if purpose == "verify":
            lock_email(conn, data.email)
            existing = get_user_id_by_email(conn, data.email)
            eligible = not existing
            minutes = 30
        else:
            existing = get_user_id_by_email(conn, data.email, for_update=True)
            eligible = bool(existing)
            minutes = 15

        if eligible:
            create_account_token(conn, digest(raw_token), data.email, purpose, minutes)

    if eligible:
        background.add_task(send_link, settings, data.email, purpose, raw_token)

    return GENERIC_EMAIL_RESPONSE


def complete_account_token(request, data, purpose):
    check_rate_limit(request, f"{purpose}-complete", ip_max=15)
    if not validate_token(data.token):
        http_400("Invalid or expired link")

    token_hash = digest(data.token)
    # Hash before acquiring row locks so expensive work does not hold them.
    encoded_password = hash_password(data.password)

    with transaction(request.app.state.pool) as conn:
        candidate = get_valid_account_token(conn, token_hash, purpose)
        if not candidate:
            http_400("Invalid or expired link")

        email = candidate["email"]
        if purpose == "verify":
            lock_email(conn, email)
        else:
            user = get_user_for_update_by_email(conn, email)
            if not user:
                http_400("Invalid or expired link")

        consumed = consume_account_token(conn, token_hash, purpose)
        if not consumed:
            http_400("Invalid or expired link")

        if purpose == "verify":
            user = create_user(conn, email, encoded_password)
            if not user:
                http_400("Invalid or expired link")
            delete_verify_tokens(conn, email)
        else:
            update_user_password(conn, user["id"], encoded_password)
            revoke_user_sessions(conn, user)
            revoke_all_jwt_sessions(conn, user["id"])

    log.info("account_%s user_id=%s", purpose, user["id"])
    return {"message": "Password saved. Sign in now."}


@router.post("/register", status_code=202)
def register(data: EmailInput, request: Request, background: BackgroundTasks):
    return issue_account_token(request, data, background, "verify")


@router.post("/forgot", status_code=202)
def forgot(data: EmailInput, request: Request, background: BackgroundTasks):
    return issue_account_token(request, data, background, "reset")


@router.post("/verify")
def verify(data: TokenPassword, request: Request):
    return complete_account_token(request, data, "verify")


@router.post("/reset")
def reset(data: TokenPassword, request: Request):
    return complete_account_token(request, data, "reset")


@router.post("/login")
def login(data: LoginInput, request: Request, response: Response):
    settings = request.app.state.settings
    check_rate_limit(request, "login", data.email, ip_max=30, account_max=8)
    raw_token = generate_token()
    cookie_name = get_cookie_name(settings)

    with transaction(request.app.state.pool) as conn:
        user = get_user_for_login(conn, data.email)
        stored_hash = (
            user["password_hash"]
            if user and user["password_hash"]
            else request.app.state.dummy_hash
        )
        matched = verify_password(data.password, stored_hash)

        if not user or not user["password_hash"] or not matched:
            log.info("login_failed")
            http_401("Invalid email or password")

        old_token = request.cookies.get(cookie_name)
        if validate_token(old_token):
            delete_session(conn, digest(old_token), user_id=user["id"])

        create_session(conn, digest(raw_token), user["id"])

    set_session_cookie(response, settings, raw_token)
    log.info("login_success user_id=%s", user["id"])
    return {"email": user["email"], "csrf": csrf_for(raw_token)}


@router.get("/me")
def me(request: Request):
    with transaction(request.app.state.pool) as conn:
        user, raw_token = get_session_user(conn, request)
    return {"email": user["email"], "csrf": csrf_for(raw_token)}


@router.post("/logout")
def logout(request: Request, response: Response):
    settings = request.app.state.settings
    with transaction(request.app.state.pool) as conn:
        user, raw_token = get_session_user(conn, request, write=True)
        delete_session(conn, digest(raw_token))

    clear_session_cookie(response, settings)
    log.info("logout user_id=%s", user["id"])
    return {"message": "Signed out"}


@router.post("/change-password")
def change_password(data: ChangePassword, request: Request, response: Response):
    settings = request.app.state.settings
    check_rate_limit(request, "change-password", ip_max=15)
    with transaction(request.app.state.pool) as conn:
        user, _ = get_session_user(conn, request, write=True)
        if not user["password_hash"]:
            http_403("This account signs in with Google or GitHub")
        if not verify_password(data.current_password, user["password_hash"]):
            http_403("Current password is incorrect")
        update_user_password(conn, user["id"], hash_password(data.new_password))
        revoke_user_sessions(conn, user)
        revoke_all_jwt_sessions(conn, user["id"])

    clear_session_cookie(response, settings)
    log.info("password_changed user_id=%s", user["id"])
    return {"message": "Password changed. Sign in again."}
