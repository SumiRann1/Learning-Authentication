import sqlite3
from contextlib import contextmanager
from pathlib import Path

from app.security import hash_password

BASE_DIR = Path(__file__).parent.parent
DB_PATH = BASE_DIR / "auth.db"


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with get_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT "User",
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)


def add_seed_data():
    with get_conn() as conn:
        exists = conn.execute(
            "SELECT 1 FROM users WHERE username = ?",
            ("mike",),
        ).fetchone()
        if exists is None:
            conn.execute(
                "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                ("mike", hash_password("12345"), "Admin"),
            )


def get_user(username):
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,),
        ).fetchone()


def create_user(username, password):
    hashed_password = hash_password(password)
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            (username, hashed_password, "User"),
        )
    return get_user(username)


def delete_user(username):
    with get_conn() as conn:
        conn.execute(
            "DELETE FROM users WHERE username = ?",
            (username,),
        )
    return True
