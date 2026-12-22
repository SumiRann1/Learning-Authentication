from urllib.parse import urlencode

import httpx

from app.http_exceptions import http_400, http_404, http_502, http_503

PROVIDERS = {
    "google": {
        "auth_url": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_url": "https://oauth2.googleapis.com/token",
        "userinfo_url": "https://openidconnect.googleapis.com/v1/userinfo",
        "scope": "openid email profile",
    },
    "github": {
        "auth_url": "https://github.com/login/oauth/authorize",
        "token_url": "https://github.com/login/oauth/access_token",
        "userinfo_url": "https://api.github.com/user",
        "emails_url": "https://api.github.com/user/emails",
        "scope": "read:user user:email",
    },
}


def get_provider_credentials(settings, provider):
    if provider not in PROVIDERS:
        http_404("Unsupported OAuth provider")

    client_id = settings.get(f"{provider}_client_id", "")
    client_secret = settings.get(f"{provider}_client_secret", "")
    if not client_id or not client_secret:
        http_503(f"{provider.title()} sign-in is not configured")

    redirect_uri = f"{settings['origin']}/api/auth/oauth/{provider}/callback"
    return client_id, client_secret, redirect_uri


def build_auth_url(settings, provider, state, challenge):
    client_id, _secret, redirect_uri = get_provider_credentials(settings, provider)
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": PROVIDERS[provider]["scope"],
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    return f"{PROVIDERS[provider]['auth_url']}?{urlencode(params)}"


def exchange_code_for_token(settings, provider, code, code_verifier):
    client_id, client_secret, redirect_uri = get_provider_credentials(
        settings, provider
    )
    try:
        response = httpx.post(
            PROVIDERS[provider]["token_url"],
            data={
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": code_verifier,
                "redirect_uri": redirect_uri,
                "client_id": client_id,
                "client_secret": client_secret,
            },
            headers={"Accept": "application/json"},
            timeout=10.0,
        )
    except httpx.HTTPError:
        http_502("Provider token exchange failed")

    if response.status_code != 200:
        http_502("Provider token exchange failed")

    access_token = response.json().get("access_token")
    if not access_token:
        http_502("Provider did not return an access token")

    return access_token


def fetch_provider_profile(provider, access_token):
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/json",
    }
    try:
        user_res = httpx.get(
            PROVIDERS[provider]["userinfo_url"],
            headers=headers,
            timeout=10.0,
        )
        if user_res.status_code != 200:
            http_502("Failed to fetch user profile")
        user_data = user_res.json()

        if provider == "google":
            return {
                "provider_user_id": str(user_data["sub"]),
                "email": user_data.get("email", ""),
                "email_verified": bool(user_data.get("email_verified")),
            }

        emails_res = httpx.get(
            PROVIDERS["github"]["emails_url"],
            headers=headers,
            timeout=10.0,
        )
        if emails_res.status_code != 200:
            http_502("Failed to fetch GitHub email")

        primary_verified = next(
            (
                item["email"]
                for item in emails_res.json()
                if item.get("primary") and item.get("verified")
            ),
            "",
        )
        return {
            "provider_user_id": str(user_data["id"]),
            "email": primary_verified,
            "email_verified": bool(primary_verified),
        }
    except (KeyError, ValueError, httpx.HTTPError):
        http_400("Could not read verified email from provider")
