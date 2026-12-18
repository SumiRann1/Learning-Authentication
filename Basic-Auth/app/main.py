from contextlib import asynccontextmanager

from app.db import create_user, delete_user, get_user, init_db
from app.security import DUMMY_HASH, verify_password
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, field_validator


@asynccontextmanager
async def lifespan(app):
    init_db()
    yield


app = FastAPI(title="Basic-Auth-Demo", version="0.1.0", lifespan=lifespan)
http_basic = HTTPBasic(realm="basic_auth_v1")


def get_current_user(credentials: HTTPBasicCredentials = Depends(http_basic)):
    user = get_user(credentials.username)
    stored_hash = user["password"] if user else DUMMY_HASH
    valid = verify_password(credentials.password, stored_hash)
    if not user or not valid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": 'Basic realm="basic_auth_v1"'},
        )
    return {"id": user["id"], "username": user["username"], "role": user["role"]}


@app.get("/")
def root():
    return {"msg": "hello world"}


@app.get("/me")
def me(current_user=Depends(get_current_user)):
    return current_user


@app.post("/login")
def login(current_user=Depends(get_current_user)):
    return current_user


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


@app.post("/signup", status_code=status.HTTP_201_CREATED)
def signup(payload: UserCreate):
    if get_user(payload.username):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="User already exists"
        )
    user = create_user(payload.username, payload.password)
    return {"id": user["id"], "username": user["username"], "role": user["role"]}


@app.delete("/delete")
def delete(current_user=Depends(get_current_user)):
    delete_user(current_user["username"])
    return {"msg": "User deleted"}


@app.get("/dashboard")
def dashboard(current_user=Depends(get_current_user)):
    if current_user["role"] == "Admin":
        return {
            "msg": f"Welcome to admin dashboard, {current_user['username']}",
            "user": current_user,
        }
    return {
        "msg": f"Welcome to your dashboard, {current_user['username']}",
        "user": current_user,
    }
