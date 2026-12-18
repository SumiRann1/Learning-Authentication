import os
from contextlib import asynccontextmanager

from app.db import (
    close_pool,
    create_session,
    create_user,
    delete_user,
    get_session,
    get_user,
    open_pool,
    revoke_session,
)
from app.security import DUMMY_HASH, verify_csrf_token, verify_password
from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, field_validator

SESSION_TTL = 900
COOKIE_NAME = "session"
COOKIE_SECURE = os.environ.get("LOCAL_HTTP", "1") != "1"
TRUSTED_ORIGINS = {
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "http://testserver",
}


@asynccontextmanager
async def lifespan(app):
    open_pool()
    yield
    close_pool()


app = FastAPI(title="Postgres-Cookie-Auth-Demo", version="0.1.0", lifespan=lifespan)


def clear_session_cookie(res):
    res.delete_cookie(
        key=COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=COOKIE_SECURE,
    )
    return res


def get_current_session(session=Cookie(default=None)):
    current = get_session(session) if session else None
    if not current:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing session",
        )
    return current


def require_csrf(
    current_user=Depends(get_current_session),
    origin=Header(default=None),
    x_csrf_token=Header(default=None),
):
    if origin not in TRUSTED_ORIGINS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Untrusted origin",
        )
    if not verify_csrf_token(x_csrf_token, current_user["csrf_hash"]):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token",
        )
    return current_user


@app.get("/")
def root():
    return {"msg": "hello world"}


@app.get("/me")
def me(current_user=Depends(get_current_session)):
    return {
        "id": current_user["id"],
        "username": current_user["username"],
        "role": current_user["role"],
    }


class UserCreate(BaseModel):
    username: str
    password: str

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        v = v.strip()
        if len(v) < 4:
            raise ValueError(
                "Username must be at least 4 non-whitespace characters long"
            )
        return v

    @field_validator("password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        if len(v.strip()) < 4:
            raise ValueError(
                "Password must be at least 4 non-whitespace characters long"
            )
        return v


@app.post("/login")
def login(payload: UserCreate):
    user = get_user(payload.username)
    stored_hash = user["password"] if user else DUMMY_HASH
    valid = verify_password(payload.password, stored_hash)
    if not user or not valid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    session_token, csrf_token = create_session(user["id"], SESSION_TTL)
    res = JSONResponse(
        {
            "id": user["id"],
            "username": user["username"],
            "role": user["role"],
            "csrf_token": csrf_token,
            "expires_in": SESSION_TTL,
        }
    )
    res.set_cookie(
        key=COOKIE_NAME,
        value=session_token,
        max_age=SESSION_TTL,
        httponly=True,
        samesite="lax",
        secure=COOKIE_SECURE,
        path="/",
    )
    return res


@app.post("/signup", status_code=status.HTTP_201_CREATED)
def signup(payload: UserCreate):
    user = create_user(payload.username, payload.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User already exists",
        )
    return {"id": user["id"], "username": user["username"], "role": user["role"]}


@app.post("/logout")
def logout(current_user=Depends(require_csrf)):
    revoke_session(current_user["token_hash"])
    return clear_session_cookie(JSONResponse({"msg": "Logged out"}))


@app.delete("/delete")
def delete(current_user=Depends(require_csrf)):
    delete_user(current_user["username"])
    return clear_session_cookie(JSONResponse({"msg": "User deleted"}))


@app.get("/dashboard")
def dashboard(current_user=Depends(get_current_session)):
    safe_user = {
        "id": current_user["id"],
        "username": current_user["username"],
        "role": current_user["role"],
    }
    if current_user["role"] == "Admin":
        return {
            "msg": f"Welcome to admin dashboard, {current_user['username']}",
            "user": safe_user,
        }
    return {
        "msg": f"Welcome to your dashboard, {current_user['username']}",
        "user": safe_user,
    }
