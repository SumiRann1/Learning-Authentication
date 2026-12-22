from contextlib import asynccontextmanager
from pathlib import Path

import psycopg
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from psycopg_pool import PoolTimeout
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app import db
from app.auth.cookie.routes import get_session_user
from app.auth.cookie.routes import router as auth_router
from app.auth.jwt.routes import get_bearer_token, get_jwt_user
from app.auth.jwt.routes import router as jwt_router
from app.auth.oauth.routes import router as oauth_router
from app.auth.security import generate_token, hash_password
from app.config import get_origin_host, is_production, load_settings
from app.http_exceptions import http_404, http_409, http_503
from app.state import NoteInput

WEB_DIR = Path(__file__).parent / "web"

CSP_HEADER = (
    b"default-src 'none'; script-src 'self'; style-src 'self'; "
    b"connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)

settings = load_settings()


def browser_security_middleware(app, settings):
    async def middleware(scope, receive, send):
        if scope["type"] != "http":
            return await app(scope, receive, send)

        async def secured_send(message):
            if message["type"] == "http.response.start":
                headers = message.setdefault("headers", [])
                headers.extend(
                    [
                        (b"cache-control", b"no-store"),
                        (b"x-content-type-options", b"nosniff"),
                        (b"x-frame-options", b"DENY"),
                        (b"referrer-policy", b"no-referrer"),
                        (b"content-security-policy", CSP_HEADER),
                    ]
                )
                if is_production(settings):
                    headers.append((b"strict-transport-security", b"max-age=31536000"))
            await send(message)

        async def reject(status_code, detail):
            response = JSONResponse({"detail": detail}, status_code=status_code)
            await response(scope, receive, secured_send)

        if scope["method"] not in {"GET", "HEAD", "OPTIONS"}:
            headers = dict(scope["headers"])
            path = scope.get("path", "")
            has_bearer = (
                headers.get(b"authorization", b"").lower().startswith(b"bearer ")
            )
            is_jwt_auth = path.startswith("/api/auth/jwt/")
            if (
                not has_bearer
                and not is_jwt_auth
                and headers.get(b"origin") != settings["origin"].encode()
            ):
                return await reject(403, "Origin not allowed")

            content_type = (
                headers.get(b"content-type", b"").split(b";")[0].strip().lower()
            )
            if content_type != b"application/json":
                return await reject(415, "Use application/json")

            body = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                body.extend(message.get("body", b""))
                if len(body) > 32768:
                    return await reject(413, "Request too large")
                if not message.get("more_body", False):
                    break

            async def replay():
                return {
                    "type": "http.request",
                    "body": bytes(body),
                    "more_body": False,
                }

            return await app(scope, replay, secured_send)

        return await app(scope, receive, secured_send)

    return middleware


@asynccontextmanager
async def lifespan(app):
    app.state.pool = db.make_pool(app.state.settings["database_url"])
    app.state.dummy_hash = hash_password(generate_token())
    try:
        yield
    finally:
        app.state.pool.close()


app = FastAPI(title="SecureNotes", lifespan=lifespan)
app.state.settings = settings
app.add_middleware(TrustedHostMiddleware, allowed_hosts=[get_origin_host(settings)])
app.add_middleware(browser_security_middleware, settings=settings)
app.include_router(auth_router)
app.include_router(oauth_router)
app.include_router(jwt_router)


def get_current_user(conn, request: Request, write=False):
    if get_bearer_token(request):
        return get_jwt_user(conn, request)
    user, _ = get_session_user(conn, request, write=write)
    return user


@app.exception_handler(RequestValidationError)
async def invalid_input(_request, _exc):
    return JSONResponse(
        {"detail": "Invalid request fields or password policy"},
        status_code=422,
    )


@app.get("/")
def home():
    return FileResponse(WEB_DIR / "index.html", media_type="text/html")


@app.get("/app.js")
def javascript():
    return FileResponse(WEB_DIR / "app.js", media_type="application/javascript")


@app.get("/style.css")
def stylesheet():
    return FileResponse(WEB_DIR / "style.css", media_type="text/css")


@app.get("/health")
def health(request: Request):
    try:
        with db.transaction(request.app.state.pool) as conn:
            db.ping_db(conn)
    except (psycopg.Error, PoolTimeout):
        http_503("Database unavailable")
    return {"status": "ok"}


@app.get("/api/notes")
def list_notes(request: Request):
    with db.transaction(request.app.state.pool) as conn:
        user = get_current_user(conn, request)
        return db.list_notes(conn, user["id"])


@app.post("/api/notes", status_code=201)
def create_note(data: NoteInput, request: Request):
    with db.transaction(request.app.state.pool) as conn:
        user = get_current_user(conn, request, write=True)
        if db.count_notes(conn, user["id"]) >= 100:
            http_409("Maximum 100 notes")
        return db.create_note(conn, user["id"], data.title, data.body)


@app.delete("/api/notes/{note_id}")
def delete_note(note_id: int, request: Request):
    if not 1 <= note_id <= 9223372036854775807:
        http_404("Note not found")

    with db.transaction(request.app.state.pool) as conn:
        user = get_current_user(conn, request, write=True)
        deleted = db.delete_note(conn, note_id, user["id"])
        if not deleted:
            http_404("Note not found")

    return {"message": "Deleted"}
