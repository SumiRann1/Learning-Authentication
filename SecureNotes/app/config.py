import os
from urllib.parse import urlsplit


def load_settings():
    env = os.environ
    settings = {
        "database_url": env.get("DATABASE_URL", ""),
        "origin": env.get("APP_ORIGIN", "http://localhost:8000"),
        "environment": env.get("APP_ENV", "development"),
        "smtp_host": env.get("SMTP_HOST", "mailpit"),
        "smtp_port": int(env.get("SMTP_PORT", "1025")),
        "smtp_mode": env.get("SMTP_MODE", "plain"),
        "smtp_user": env.get("SMTP_USER", ""),
        "smtp_password": env.get("SMTP_PASSWORD", ""),
        "mail_from": env.get("MAIL_FROM", "notes@example.test"),
        "google_client_id": env.get("GOOGLE_CLIENT_ID", ""),
        "google_client_secret": env.get("GOOGLE_CLIENT_SECRET", ""),
        "github_client_id": env.get("GITHUB_CLIENT_ID", ""),
        "github_client_secret": env.get("GITHUB_CLIENT_SECRET", ""),
        "jwt_secret": env.get("JWT_SECRET", ""),
    }
    validate_settings(settings)
    return settings


def is_production(settings):
    return settings["environment"] == "production"


def get_origin_host(settings):
    return urlsplit(settings["origin"]).hostname


def get_cookie_name(settings):
    return "__Host-session" if is_production(settings) else "dev_session"


def get_oauth_providers(settings):
    return {
        "google": bool(
            settings.get("google_client_id") and settings.get("google_client_secret")
        ),
        "github": bool(
            settings.get("github_client_id") and settings.get("github_client_secret")
        ),
    }


def validate_settings(settings):
    origin = urlsplit(settings["origin"])

    if settings["environment"] not in {"development", "production"}:
        raise ValueError("APP_ENV must be development or production")

    if not settings["database_url"]:
        raise ValueError("DATABASE_URL is required")

    if (
        origin.scheme not in {"http", "https"}
        or not origin.hostname
        or origin.username
        or origin.password
        or origin.path
        or origin.query
        or origin.fragment
    ):
        raise ValueError("APP_ORIGIN must be an exact origin without a trailing slash")

    if settings["smtp_mode"] not in {"plain", "starttls", "ssl"}:
        raise ValueError("Invalid SMTP_MODE")

    if is_production(settings):
        if origin.scheme != "https" or origin.hostname in {
            "localhost",
            "127.0.0.1",
            "::1",
        }:
            raise ValueError("Production requires a public HTTPS origin")
        if (
            settings["smtp_mode"] == "plain"
            or not settings["smtp_user"]
            or not settings["smtp_password"]
        ):
            raise ValueError("Production requires authenticated TLS SMTP")
        if settings["mail_from"].endswith(".test"):
            raise ValueError("Set a verified production MAIL_FROM")
    elif origin.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Development is limited to loopback origins")
