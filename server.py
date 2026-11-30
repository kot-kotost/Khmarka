"""
Хмарка — сервер месенджера.

Повідомлення зберігаються тільки в зашифрованому вигляді.
"""

import base64
import hashlib
import re
import secrets
import sqlite3
import threading
import time
import uuid

 import bcrypt

from fastapi import (
    Depends, FastAPI, Header, HTTPException, Request,
    WebSocket, WebSocketDisconnect
)
 from pydantic import BaseModel, Field


# --------------------------------------------------
# Налаштування

DB_PATH = "khmarka.db"

 USERNAME_RE = re.compile(r"^[a-z0-9_]{3,20}$")
 MAX_BODY = 64 * 1024

 
# --------------------------------------------------
# База даних

db = sqlite3.connect(DB_PATH, check_same_thread=False)
db.row_factory = sqlite3.Row

db_lock = threading.Lock()

db.executescript(
    """
CREATE TABLE IF NOT EXISTS users(
    username TEXT PRIMARY KEY,
    pw_hash BLOB NOT NULL,
    public_key TEXT NOT NULL,
    key_backup TEXT,
    created REAL NOT NULL,
    email TEXT,
    verified INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS tokens(
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    created REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS messages(
    id TEXT PRIMARY KEY,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    body TEXT NOT NULL,
    ts REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS verification_tokens(
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    expires REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_msg_rcpt
ON messages(recipient, ts);
"""
)

# Міграція старої бази
columns = {
    row["name"]
    for row in db.execute("PRAGMA table_info(users)").fetchall()
}

if "email" not in columns:
    db.execute("ALTER TABLE users ADD COLUMN email TEXT")

if "verified" not in columns:
    # Старі акаунти залишаються доступними.
    db.execute(
        "ALTER TABLE users ADD COLUMN verified INTEGER NOT NULL DEFAULT 1"
    )

db.execute("""
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email
ON users(email)
WHERE email IS NOT NULL
""")

db.commit()


def run(sql, args=(), fetch=None):
    with db_lock:
        cur = db.execute(sql, args)
        db.commit()

        if fetch == "one":
            return cur.fetchone()

        if fetch == "all":
            return cur.fetchall()

        return None


# --------------------------------------------------
# Допоміжні функції

def prep_password(password: str) -> bytes:
    digest = hashlib.sha256(password.encode("utf-8")).digest()
    return base64.b64encode(digest)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_token(username: str) -> str:
    token = secrets.token_urlsafe(32)

    run(
        """
        INSERT INTO tokens(token_hash, username, created)
        VALUES(?,?,?)
        """,
        (hash_token(token), username, time.time())
    )

    return token


 def user_from_token(token: str | None):
    if not token:
        return None

    row = run(
        "SELECT username FROM tokens WHERE token_hash=?",
        (hash_token(token),),
        fetch="one"
    )

    return row["username"] if row else None


def current_user(
    authorization: str = Header(default="")
):
    token = authorization.removeprefix("Bearer ").strip()

    user = user_from_token(token)

    if not user:
        raise HTTPException(
            401,
            "Невірний або застарілий токен"
        )

    return user


# --------------------------------------------------
# Захист від підбору пароля

_fails = {}


def check_rate(ip: str):
    now = time.time()

    recent = [
        t for t in _fails.get(ip, [])
        if now - t < 300
    ]

    _fails[ip] = recent

    if len(recent) >= 10:
        raise HTTPException(
            429,
            "Забагато спроб. Зачекай кілька хвилин."
        )


def register_fail(ip: str):
    _fails.setdefault(ip, []).append(time.time())


# --------------------------------------------------
# Моделі

class RegisterIn(BaseModel):
    username: str = Field(min_length=3, max_length=20)
     password: str = Field(min_length=8, max_length=128)
    public_key: str = Field(min_length=20, max_length=200)
    key_backup: str | None = Field(default=None, max_length=4000)


class LoginIn(BaseModel):
    username: str
    password: str


 # --------------------------------------------------
# FastAPI

app = FastAPI(title="Хмарка")


@app.get("/")
def root():
    return {
        "name": "Хмарка",
        "status": "ok"
    }


 # --------------------------------------------------
# Реєстрація

@app.post("/register")
def register(data: RegisterIn, request: Request):

    username = data.username.lower()
     if not USERNAME_RE.match(username):
        raise HTTPException(
            400,
            "Нік: 3-20 символів, лише a-z, 0-9 та _"
        )

     if run(
        "SELECT 1 FROM users WHERE username=?",
        (username,),
        fetch="one"
    ):
        raise HTTPException(
            409,
            "Цей нік уже зайнятий"
        )

     pw_hash = bcrypt.hashpw(
        prep_password(data.password),
        bcrypt.gensalt()
    )

    run(
        """
        INSERT INTO users(
            username,
            pw_hash,
            public_key,
            key_backup,
            created
        )
        VALUES(?,?,?,?,?)
        """,
        (
            username,
            pw_hash,
            data.public_key,
            data.key_backup,
            time.time()
        )
    )

    return {
        "username": username,
        "message": "Акаунт успішно створено"
    }


# --------------------------------------------------
# Вхід

@app.post("/login")
def login(data: LoginIn, request: Request):

    ip = request.client.host if request.client else "?"

    check_rate(ip)

    username = data.username.lower()

    row = run(
        "SELECT * FROM users WHERE username=?",
        (username,),
        fetch="one"
    )

    fake = b"$2b$12$" + b"." * 53

    ok = bcrypt.checkpw(
        prep_password(data.password),
        row["pw_hash"] if row else fake
    )

    if not row or not ok:
        register_fail(ip)

        raise HTTPException(
            401,
            "Невірний нік або пароль"
        )

     return {
        "username": username,
        "token": new_token(username),
        "public_key": row["public_key"],
        "key_backup": row["key_backup"]
    }


# --------------------------------------------------
# Вихід

@app.post("/logout")
def logout(
    authorization: str = Header(default=""),
    user: str = Depends(current_user)
):
    token = authorization.removeprefix("Bearer ").strip()

    run(
        "DELETE FROM tokens WHERE token_hash=?",
        (hash_token(token),)
    )

    return {"ok": True}


# --------------------------------------------------
# Отримання публічного ключа

@app.get("/users/{username}")
def get_user(
    username: str,
    user: str = Depends(current_user)
):
    row = run(
        """
        SELECT username, public_key
        FROM users
        WHERE username=?
        """,
        (username.lower(),),
        fetch="one"
    )

    if not row:
        raise HTTPException(
            404,
            "Користувача не знайдено"
        )

    return {
        "username": row["username"],
        "public_key": row["public_key"]
    }


# --------------------------------------------------
# WebSocket

online: dict[str, set[WebSocket]] = {}


async def push(username: str, payload: dict):

    for ws in list(online.get(username, set())):

        try:
            await ws.send_json(payload)

        except Exception:
            online.get(username, set()).discard(ws)


def msg_payload(row):

    return {
        "type": "message",
        "id": row["id"],
        "from": row["sender"],
        "body": row["body"],
        "ts": row["ts"]
    }


@app.websocket("/ws")
async def ws_endpoint(
    ws: WebSocket,
    token: str = ""
):

    user = user_from_token(token)

    if not user:
        await ws.close(code=4401)
        return

    await ws.accept()

    online.setdefault(user, set()).add(ws)

    pending = run(
        """
        SELECT * FROM messages
        WHERE recipient=?
        ORDER BY ts
        """,
        (user,),
        fetch="all"
    )

    for row in pending:
        await ws.send_json(msg_payload(row))

    try:

        while True:

            data = await ws.receive_json()

            kind = data.get("type")

            if kind == "ping":

                await ws.send_json({
                    "type": "pong"
                })

            elif kind == "send":

                to = str(data.get("to", "")).lower()

                body = data.get("body", "")

                mid = str(
                    data.get("id") or uuid.uuid4()
                )

                if (
                    not isinstance(body, str)
                    or not body
                    or len(body) > MAX_BODY
                ):
                    await ws.send_json({
                        "type": "error",
                        "id": mid,
                        "error": "bad_body"
                    })
                    continue

                if not run(
                    "SELECT 1 FROM users WHERE username=?",
                    (to,),
                    fetch="one"
                ):
                    await ws.send_json({
                        "type": "error",
                        "id": mid,
                        "error": "no_user"
                    })
                    continue

                ts = time.time()

                run(
                    """
                    INSERT OR IGNORE INTO messages(
                        id, sender, recipient, body, ts
                    )
                    VALUES(?,?,?,?,?)
                    """,
                    (mid, user, to, body, ts)
                )

                await ws.send_json({
                    "type": "sent",
                    "id": mid,
                    "ts": ts
                })

                await push(
                    to,
                    {
                        "type": "message",
                        "id": mid,
                        "from": user,
                        "body": body,
                        "ts": ts
                    }
                )

            elif kind == "ack":

                mid = data.get("id")

                row = run(
                    """
                    SELECT sender FROM messages
                    WHERE id=? AND recipient=?
                    """,
                    (mid, user),
                    fetch="one"
                )

                if row:

                    run(
                        "DELETE FROM messages WHERE id=?",
                        (mid,)
                    )

                    await push(
                        row["sender"],
                        {
                            "type": "delivered",
                            "id": mid,
                            "to": user
                        }
                    )

            elif kind in ("typing", "read"):

                to = str(data.get("to", "")).lower()

                await push(
                    to,
                    {
                        "type": kind,
                        "from": user,
                        "id": data.get("id")
                    }
                )

    except WebSocketDisconnect:
        pass

    except Exception:
        pass

    finally:
        online.get(user, set()).discard(ws)


# --------------------------------------------------
# Адмінка

from admin import setup_admin  # noqa: E402

setup_admin(app, run, online, DB_PATH)