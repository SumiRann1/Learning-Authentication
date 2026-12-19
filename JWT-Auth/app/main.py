from contextlib import asynccontextmanager

from app.db import (
    close_pool,
    create_session_with_refresh,
    create_user,
    delete_user,
    get_active_session_user,
    get_user,
    open_pool,
    revoke_session,
    rotate_refresh_token,
)
from app.security import (
    ACCESS_TOKEN_EXPIRE_SECONDS,
    DUMMY_HASH,
    REFRESH_TOKEN_EXPIRE_SECONDS,
    create_access_token,
    decode_access_token,
    verify_password,
)
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPBearer
from pydantic import BaseModel, field_validator


@asynccontextmanager
async def lifespan(app: FastAPI):
    open_pool()
    try:
        yield
    finally:
        close_pool()


app = FastAPI(title="JWT-Based Authentication", lifespan=lifespan)
bearer = HTTPBearer()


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


class RefreshRequest(BaseModel):
    refresh_token: str


def unauthorized(detail="Invalid or missing token"):
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(credentials=Depends(bearer)):
    if credentials is None:
        raise unauthorized()

    claims = decode_access_token(credentials.credentials)
    if claims is None:
        raise unauthorized()

    user = get_active_session_user(claims["sid"], int(claims["sub"]))
    if user is None:
        raise unauthorized("Session revoked or expired")

    return user


@app.get("/")
def root():
    return {"msg": "hello world"}


@app.get("/me")
def me(current_user=Depends(get_current_user)):
    return {
        "id": current_user["id"],
        "username": current_user["username"],
        "role": current_user["role"],
    }


@app.post("/signup", status_code=status.HTTP_201_CREATED)
def signup(payload: UserCreate):
    user = create_user(payload.username, payload.password)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Username already taken"
        )
    return {"id": user["id"], "username": user["username"], "role": user["role"]}


@app.post("/login")
def login(payload: UserCreate):
    user = get_user(payload.username)
    stored_hash = user["password"] if user else DUMMY_HASH
    valid = verify_password(payload.password, stored_hash)

    if not user or not valid:
        raise unauthorized("Invalid credentials")

    session_id, refresh_token = create_session_with_refresh(
        user["id"], REFRESH_TOKEN_EXPIRE_SECONDS
    )
    access_token = create_access_token(user["id"], session_id)

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRE_SECONDS,
        "user": {
            "id": user["id"],
            "username": user["username"],
            "role": user["role"],
        },
    }


@app.post("/refresh")
def refresh(payload: RefreshRequest):
    rotated = rotate_refresh_token(payload.refresh_token)
    if rotated is None:
        raise unauthorized("Invalid or reused refresh token")

    user_id, session_id, new_refresh_token = rotated
    access_token = create_access_token(user_id, session_id)

    return {
        "access_token": access_token,
        "refresh_token": new_refresh_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRE_SECONDS,
    }


@app.post("/logout")
def logout(current_user=Depends(get_current_user)):
    revoke_session(current_user["session_id"])
    return {"msg": "Logged out"}


@app.delete("/delete")
def delete(current_user=Depends(get_current_user)):
    delete_user(current_user["username"])
    return {"msg": "User deleted"}


@app.get("/dashboard")
def dashboard(current_user=Depends(get_current_user)):
    if current_user["role"] == "Admin":
        return {
            "msg": f"Welcome to admin dashboard, {current_user['username']}",
            "user": {
                "id": current_user["id"],
                "username": current_user["username"],
                "role": current_user["role"],
            },
        }
    return {
        "msg": f"Welcome to your dashboard, {current_user['username']}",
        "user": {
            "id": current_user["id"],
            "username": current_user["username"],
            "role": current_user["role"],
        },
    }
