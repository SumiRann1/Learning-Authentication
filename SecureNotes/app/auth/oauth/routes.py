import logging
from urllib.parse import urlencode

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from app.auth.cookie.db import (
    create_session,
    delete_session,
    get_user_for_update_by_email,
    lock_email,
)
from app.auth.cookie.routes import check_rate_limit, set_session_cookie
from app.auth.oauth.db import (
    consume_oauth_transaction,
    create_oauth_account,
    create_oauth_transaction,
    create_oauth_user,
    get_oauth_account,
)
from app.auth.oauth.providers import (
    build_auth_url,
    exchange_code_for_token,
    fetch_provider_profile,
)
from app.auth.security import (
    digest,
    email_address,
    generate_pkce,
    generate_token,
    validate_token,
)
from app.config import get_cookie_name, get_oauth_providers, is_production
from app.db import transaction

log = logging.getLogger("uvicorn.error.securenotes")
router = APIRouter(prefix="/api/auth/oauth")
OAUTH_BIND_COOKIE = "oauth_bind"


def oauth_error_redirect(message):
    query = urlencode({"oauth_error": message})
    response = RedirectResponse(url=f"/#{query}", status_code=303)
    response.delete_cookie(OAUTH_BIND_COOKIE, path="/api/auth/oauth")
    return response


@router.get("/providers")
def oauth_providers(request: Request):
    return get_oauth_providers(request.app.state.settings)


@router.get("/{provider}/start")
def oauth_start(provider: str, request: Request):
    settings = request.app.state.settings
    state = generate_token()
    binding = generate_token()
    verifier, challenge = generate_pkce()
    auth_url = build_auth_url(settings, provider, state, challenge)

    check_rate_limit(request, "oauth-start", ip_max=30)

    with transaction(request.app.state.pool) as conn:
        create_oauth_transaction(
            conn,
            digest(state),
            provider,
            digest(binding),
            verifier,
        )

    response = RedirectResponse(url=auth_url, status_code=302)
    response.set_cookie(
        OAUTH_BIND_COOKIE,
        binding,
        max_age=300,
        path="/api/auth/oauth",
        secure=is_production(settings),
        httponly=True,
        samesite="lax",
    )
    return response


@router.get("/{provider}/callback")
def oauth_callback(
    provider: str,
    request: Request,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
):
    settings = request.app.state.settings
    if error:
        return oauth_error_redirect(f"{provider.title()} sign-in was cancelled.")

    binding = request.cookies.get(OAUTH_BIND_COOKIE)
    if not code or not validate_token(state) or not validate_token(binding):
        return oauth_error_redirect("Invalid or expired sign-in request.")

    with transaction(request.app.state.pool) as conn:
        tx = consume_oauth_transaction(
            conn,
            digest(state),
            provider,
            digest(binding),
        )
    if not tx:
        return oauth_error_redirect("Invalid, expired, or replayed sign-in request.")

    access_token = exchange_code_for_token(
        settings,
        provider,
        code,
        tx["code_verifier"],
    )
    profile = fetch_provider_profile(provider, access_token)
    if not profile["email_verified"]:
        return oauth_error_redirect(f"Your {provider.title()} email is not verified.")

    try:
        email = email_address(profile["email"])
    except ValueError:
        return oauth_error_redirect("Provider did not return a valid email address.")

    raw_session_token = generate_token()
    cookie_name = get_cookie_name(settings)

    with transaction(request.app.state.pool) as conn:
        lock_email(conn, email)
        linked = get_oauth_account(conn, provider, profile["provider_user_id"])
        if linked:
            user_id = linked["user_id"]
        else:
            existing = get_user_for_update_by_email(conn, email)
            if existing:
                user_id = existing["id"]
            else:
                created = create_oauth_user(conn, email)
                if not created:
                    existing = get_user_for_update_by_email(conn, email)
                    user_id = existing["id"]
                else:
                    user_id = created["id"]
            create_oauth_account(
                conn,
                provider,
                profile["provider_user_id"],
                user_id,
                email,
            )

        old_token = request.cookies.get(cookie_name)
        if validate_token(old_token):
            delete_session(conn, digest(old_token), user_id=user_id)

        create_session(conn, digest(raw_session_token), user_id)

    response = RedirectResponse(url="/", status_code=303)
    set_session_cookie(response, settings, raw_session_token)
    response.delete_cookie(
        OAUTH_BIND_COOKIE,
        path="/api/auth/oauth",
        secure=is_production(settings),
        httponly=True,
        samesite="lax",
    )
    log.info("oauth_login_success provider=%s user_id=%s", provider, user_id)
    return response
