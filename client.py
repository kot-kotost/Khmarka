"""
Хмарка: клієнт месенджера (PySide6).

* Наскрізне шифрування: приватний ключ ніколи не залишає ПК (лежить у Windows
  Credential Manager). На сервер іде лише шифртекст і публічний ключ.
* Зашифрований паролем бекап ключа лежить на сервері (для входу з іншого ПК).
* Один раз увійшов, і далі без входу: токен сесії зберігається локально.
* Закриття вікна згортає в трей, повідомлення приходять у фоні (Windows-сповіщення).
* Історія чатів зберігається локально в %APPDATA%\\Khmarka.

Запуск:  python client.py
"""
import asyncio
import base64
import json
import os
import re
import sqlite3
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request
import uuid
from datetime import datetime
from pathlib import Path

import keyring
from nacl import pwhash, secret, utils
from nacl.public import Box, PrivateKey, PublicKey
from PySide6.QtCore import QEvent, QLockFile, QObject, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QColor, QDesktopServices, QFontMetrics, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (QApplication, QFrame, QHBoxLayout, QLabel,
                               QLineEdit, QListWidget, QListWidgetItem, QMenu,
                               QMessageBox, QPushButton, QScrollArea,
                               QStackedWidget, QSystemTrayIcon, QToolButton,
                               QVBoxLayout, QWidget)
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidStatus

try:
    import winreg
except ImportError:  # не Windows
    winreg = None

try:  # явно вказуємо бекенд, щоб працювало і в зібраному .exe
    from keyring.backends.Windows import WinVaultKeyring
    keyring.set_keyring(WinVaultKeyring())
except Exception:
    pass

APP_NAME = "Khmarka"
APP_VERSION = "1.0.0"
DEFAULT_SERVER = "http://127.0.0.1:8000"
DATA_DIR = Path(os.environ.get("APPDATA", str(Path.home()))) / APP_NAME


def _excepthook(t, v, tb):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with open(DATA_DIR / "error.log", "a", encoding="utf-8") as f:
        f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + "".join(traceback.format_exception(t, v, tb)) + "\n")


sys.excepthook = _excepthook


# ============================================================ шифрування
def b64e(b) -> str:
    return base64.b64encode(bytes(b)).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


def _kdf(password: str, salt: bytes) -> bytes:
    return pwhash.argon2id.kdf(
        secret.SecretBox.KEY_SIZE, password.encode("utf-8"), salt,
        opslimit=pwhash.argon2id.OPSLIMIT_INTERACTIVE,
        memlimit=pwhash.argon2id.MEMLIMIT_INTERACTIVE)


def make_backup(priv: bytes, password: str) -> str:
    salt = utils.random(pwhash.argon2id.SALTBYTES)
    return b64e(salt + bytes(secret.SecretBox(_kdf(password, salt)).encrypt(priv)))


def open_backup(backup: str, password: str) -> bytes:
    raw = b64d(backup)
    n = pwhash.argon2id.SALTBYTES
    return secret.SecretBox(_kdf(password, raw[:n])).decrypt(raw[n:])


def account_id(server: str, username: str) -> str:
    import hashlib
    normalized = server.strip().rstrip("/").lower()
    return hashlib.sha256(f"{normalized}|{username.strip().lower()}".encode()).hexdigest()


def get_private_key(server: str, username: str):
    """Отримує ключ акаунта; переносить старий ключ username-only у новий запис."""
    aid = account_id(server, username)
    value = keyring.get_password(APP_NAME, aid)
    if not value:
        value = keyring.get_password(APP_NAME, username)
        if value:
            keyring.set_password(APP_NAME, aid, value)
    return value


def resolve_key(server: str, username: str, password: str, data: dict) -> str:
    """Знаходить приватний ключ конкретного акаунта або відновлює його з бекапу."""
    cands = []
    local = keyring.get_password(APP_NAME, account_id(server, username))
    if not local:  # сумісність зі старими версіями
        local = keyring.get_password(APP_NAME, username)
    if local:
        cands.append(b64d(local))
    if data.get("key_backup"):
        try:
            cands.append(open_backup(data["key_backup"], password))
        except Exception:
            pass
    for c in cands:
        if b64e(PrivateKey(c).public_key) == data["public_key"]:
            return b64e(c)
    raise ApiError(0, "На цьому ПК немає ключа шифрування, а бекап відкрити не вдалося")


# ============================================================ мережа (HTTP)
class ApiError(Exception):
    def __init__(self, code: int, msg: str):
        super().__init__(msg)
        self.code = code
        self.msg = msg


def http(method, base, path, data=None, token=None):
    req = urllib.request.Request(base.rstrip("/") + path, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    body = json.dumps(data).encode() if data is not None else None
    try:
        with urllib.request.urlopen(req, body, timeout=15) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read().decode()).get("detail")
        except Exception:
            detail = None
        if not isinstance(detail, str):
            detail = "Некоректні дані (нік 3-20 символів, пароль від 8)"
        raise ApiError(e.code, detail)
    except Exception:
        raise ApiError(0, "Немає зв'язку з сервером")


class Bridge(QObject):
    """Виконує функцію у фоні й повертає результат у головний потік."""
    done = Signal(object, object, object)

    def __init__(self):
        super().__init__()
        self.done.connect(self._on_done)

    @Slot(object, object, object)
    def _on_done(self, cb, res, err):
        cb(res, err)


bridge = Bridge()


def run_bg(fn, cb):
    def work():
        try:
            res, err = fn(), None
        except Exception as e:  # noqa: BLE001
            res, err = None, e
        bridge.done.emit(cb, res, err)

    threading.Thread(target=work, daemon=True).start()


def err_text(e) -> str:
    return getattr(e, "msg", None) or str(e)


# ============================================================ WebSocket
class WsEvents(QObject):
    status = Signal(bool)
    message = Signal(dict)
    auth_failed = Signal()


class WsClient:
    def __init__(self, events: WsEvents):
        self.events = events
        self.loop = None
        self.task = None
        self.ws = None
        self.connected = False

    def start(self, base: str, token: str):
        url = base.rstrip("/").replace("https://", "wss://").replace("http://", "ws://")
        self.url = f"{url}/ws?token={token}"
        threading.Thread(target=self._thread_main, daemon=True).start()

    def _thread_main(self):
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        self.task = self.loop.create_task(self._run())
        try:
            self.loop.run_until_complete(self.task)
        except asyncio.CancelledError:
            pass
        finally:
            self.loop.close()

    async def _run(self):
        backoff = 1
        while True:
            try:
                async with connect(self.url, ping_interval=25, ping_timeout=20,
                                   max_size=2 ** 20, open_timeout=10) as ws:
                    self.ws, self.connected, backoff = ws, True, 1
                    self.events.status.emit(True)
                    async for raw in ws:
                        try:
                            self.events.message.emit(json.loads(raw))
                        except ValueError:
                            pass
            except asyncio.CancelledError:
                raise
            except InvalidStatus as e:
                if e.response.status_code in (401, 403):
                    self.events.auth_failed.emit()
                    return
            except ConnectionClosed as e:
                if getattr(getattr(e, "rcvd", None), "code", None) == 4401:
                    self.events.auth_failed.emit()
                    return
            except Exception:
                pass
            finally:
                was, self.ws, self.connected = self.connected, None, False
                if was:
                    self.events.status.emit(False)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30)

    def send(self, obj) -> bool:
        ws, loop = self.ws, self.loop
        if not (ws and loop and self.connected):
            return False
        asyncio.run_coroutine_threadsafe(ws.send(json.dumps(obj)), loop)
        return True

    def stop(self):
        if self.loop and self.task and not self.loop.is_closed():
            self.loop.call_soon_threadsafe(self.task.cancel)


# ============================================================ локальні дані
SESSION_FILE = DATA_DIR / "session.json"
ACCOUNTS_FILE = DATA_DIR / "accounts.json"
SESSION_SERVICE = APP_NAME + "_sessions"


def remember_account(session: dict):
    """Зберігає токен у Windows Credential Manager, а метадані — локально."""
    aid = account_id(session["server"], session["username"])
    keyring.set_password(SESSION_SERVICE, aid, session["token"])
    try:
        accounts = json.loads(ACCOUNTS_FILE.read_text(encoding="utf-8"))
    except Exception:
        accounts = []
    accounts = [a for a in accounts if a.get("id") != aid]
    accounts.append({"id": aid, "server": session["server"], "username": session["username"]})
    ACCOUNTS_FILE.write_text(json.dumps(accounts, ensure_ascii=False, indent=2), encoding="utf-8")
    save_session({"server": session["server"], "username": session["username"], "account_id": aid})


def saved_accounts():
    try:
        entries = json.loads(ACCOUNTS_FILE.read_text(encoding="utf-8"))
    except Exception:
        entries = []
    result = []
    for a in entries:
        token = keyring.get_password(SESSION_SERVICE, a.get("id", ""))
        if token:
            result.append({**a, "token": token})
    return result


RANK = {"pending": 0, "failed": 0, "sent": 1, "delivered": 2, "read": 3}


def load_session():
    try:
        return json.loads(SESSION_FILE.read_text(encoding="utf-8"))
    except Exception:
        return None


def save_session(data: dict):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    SESSION_FILE.write_text(json.dumps(data), encoding="utf-8")


class History:
    def __init__(self, username: str):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(DATA_DIR / f"history_{account_id('local', username)[:20]}.db")
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS contacts(username TEXT PRIMARY KEY, public_key TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS messages(
                id TEXT PRIMARY KEY, peer TEXT NOT NULL, dir TEXT NOT NULL,
                text TEXT NOT NULL, ts REAL NOT NULL, status TEXT NOT NULL DEFAULT '',
                seen INTEGER NOT NULL DEFAULT 1);
            CREATE INDEX IF NOT EXISTS idx_peer ON messages(peer, ts);
        """)

    def add_contact(self, name, key):
        self.db.execute("INSERT OR REPLACE INTO contacts VALUES(?,?)", (name, key))
        self.db.commit()

    def key_of(self, name):
        r = self.db.execute("SELECT public_key FROM contacts WHERE username=?", (name,)).fetchone()
        return r["public_key"] if r else None

    def add_message(self, mid, peer, direction, text, ts, status, seen) -> bool:
        cur = self.db.execute("INSERT OR IGNORE INTO messages VALUES(?,?,?,?,?,?,?)",
                              (mid, peer, direction, text, ts, status, seen))
        self.db.commit()
        return cur.rowcount > 0

    def set_status(self, mid, status) -> bool:
        r = self.db.execute("SELECT status FROM messages WHERE id=? AND dir='out'", (mid,)).fetchone()
        if not r or RANK.get(status, 0) <= RANK.get(r["status"], 0) and status != "failed":
            return False
        self.db.execute("UPDATE messages SET status=? WHERE id=?", (status, mid))
        self.db.commit()
        return True

    def messages(self, peer, limit=300):
        rows = self.db.execute("SELECT * FROM messages WHERE peer=? ORDER BY ts DESC LIMIT ?",
                               (peer, limit)).fetchall()
        return rows[::-1]

    def chats(self):
        return self.db.execute("""
            SELECT c.username AS peer,
              (SELECT text FROM messages m WHERE m.peer=c.username ORDER BY ts DESC LIMIT 1) AS last_text,
              (SELECT dir  FROM messages m WHERE m.peer=c.username ORDER BY ts DESC LIMIT 1) AS last_dir,
              (SELECT MAX(ts) FROM messages m WHERE m.peer=c.username) AS last_ts,
              (SELECT COUNT(*) FROM messages m WHERE m.peer=c.username AND dir='in' AND seen=0) AS unread
            FROM contacts c ORDER BY COALESCE(last_ts, 0) DESC, c.username""").fetchall()

    def mark_seen(self, peer):
        self.db.execute("UPDATE messages SET seen=1 WHERE peer=? AND dir='in' AND seen=0", (peer,))
        self.db.commit()

    def pending(self):
        return self.db.execute("SELECT * FROM messages WHERE dir='out' AND status='pending' ORDER BY ts").fetchall()

    def last_incoming_id(self, peer):
        r = self.db.execute("SELECT id FROM messages WHERE peer=? AND dir='in' ORDER BY ts DESC LIMIT 1",
                            (peer,)).fetchone()
        return r["id"] if r else None

    def mark_read_upto(self, peer, mid) -> list:
        r = self.db.execute("SELECT ts FROM messages WHERE id=? AND peer=? AND dir='out'", (mid, peer)).fetchone()
        if not r:
            return []
        ids = [x["id"] for x in self.db.execute(
            "SELECT id FROM messages WHERE peer=? AND dir='out' AND ts<=? AND status!='read'", (peer, r["ts"]))]
        self.db.execute("UPDATE messages SET status='read' WHERE peer=? AND dir='out' AND ts<=?", (peer, r["ts"]))
        self.db.commit()
        return ids


# ============================================================ автозапуск
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def launch_command() -> str:
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --background'
    return f'"{sys.executable}" "{os.path.abspath(__file__)}" --background'


def autostart_enabled() -> bool:
    if not winreg:
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            winreg.QueryValueEx(k, APP_NAME)
            return True
    except OSError:
        return False


def set_autostart(on: bool):
    if not winreg:
        return
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        if on:
            winreg.SetValueEx(k, APP_NAME, 0, winreg.REG_SZ, launch_command())
        else:
            try:
                winreg.DeleteValue(k, APP_NAME)
            except FileNotFoundError:
                pass


# ============================================================ оформлення
STYLE = """
QWidget { background:#313338; color:#dbdee1; font-family:'Segoe UI'; font-size:10pt; }
QLabel { background:transparent; }
QWidget#side { background:#2b2d31; }
QWidget#sidehead { background:#232428; }
QWidget#chatitem { background:transparent; }
QLineEdit { background:#1e1f22; border:none; border-radius:6px; padding:9px 11px; color:#dbdee1; }
QPushButton { background:#5865f2; border:none; border-radius:6px; padding:9px 16px; color:white; font-weight:600; }
QPushButton:hover { background:#4752c4; }
QPushButton:disabled { background:#3c4270; color:#9aa0c9; }
QPushButton#link { background:transparent; color:#00a8fc; font-weight:400; }
QListWidget { background:#2b2d31; border:none; outline:0; }
QListWidget::item:selected { background:#404249; }
QListWidget::item:hover { background:#35373c; }
QFrame#out { background:#005c4b; border-radius:12px; }
QFrame#in { background:#404249; border-radius:12px; }
QLabel#meta { color:#a8b3b0; font-size:8pt; }
QScrollArea { border:none; }
QScrollBar:vertical { background:transparent; width:10px; }
QScrollBar::handle:vertical { background:#1a1b1e; border-radius:5px; min-height:30px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height:0; }
QToolButton { background:transparent; border:none; color:#b5bac1; font-size:16pt; padding:0 6px; }
QToolButton::menu-indicator { image:none; }
QMenu { background:#111214; color:#dbdee1; padding:4px; border:1px solid #2b2d31; }
QMenu::item { padding:7px 22px; border-radius:4px; }
QMenu::item:selected { background:#5865f2; }
"""
AVATAR_COLORS = ["#5865f2", "#3ba55d", "#faa61a", "#eb459e", "#ed4245", "#00a8fc", "#9b59b6"]
TICKS = {"pending": "🕓", "sent": "✓", "delivered": "✓✓", "failed": "❗",
         "read": '<span style="color:#53bdeb">✓✓</span>'}


def make_icon(size=128) -> QIcon:
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("#5865F2"))
    p.drawEllipse(0, 0, size, size)
    p.setBrush(QColor("white"))
    s = size / 128
    for x, y, w, h in ((30, 52, 40, 40), (52, 36, 46, 46), (70, 54, 34, 38)):
        p.drawEllipse(int(x * s), int(y * s), int(w * s), int(h * s))
    p.drawRoundedRect(int(38 * s), int(66 * s), int(58 * s), int(28 * s), 14.0, 14.0)
    p.end()
    return QIcon(pm)


def avatar(name: str, size=40) -> QLabel:
    lab = QLabel((name[:1] or "?").upper())
    color = AVATAR_COLORS[sum(map(ord, name)) % len(AVATAR_COLORS)]
    lab.setFixedSize(size, size)
    lab.setAlignment(Qt.AlignmentFlag.AlignCenter)
    lab.setStyleSheet(f"background:{color}; color:white; font-weight:700; border-radius:{size // 2}px;")
    return lab


def fmt_time(ts: float, short=True) -> str:
    d = datetime.fromtimestamp(ts)
    if short and d.date() != datetime.now().date():
        return d.strftime("%d.%m")
    return d.strftime("%H:%M")


def soften(t: str) -> str:
    return re.sub(r"(\S{30})", "\\1\u200b", t)  # дозволяє переносити дуже довгі слова


# ============================================================ віджети чату
class Bubble(QFrame):
    def __init__(self, text, ts, out, status):
        super().__init__()
        self.out, self.ts = out, ts
        self.setObjectName("out" if out else "in")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(11, 7, 11, 5)
        lay.setSpacing(2)
        txt = QLabel(soften(text))
        txt.setTextFormat(Qt.TextFormat.PlainText)
        txt.setWordWrap(True)
        txt.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        w = txt.fontMetrics().boundingRect(0, 0, 460, 100000, int(Qt.TextFlag.TextWordWrap), txt.text()).width()
        txt.setFixedWidth(min(460, max(w + 8, 30)))
        self.meta = QLabel()
        self.meta.setObjectName("meta")
        self.meta.setTextFormat(Qt.TextFormat.RichText)
        self.meta.setAlignment(Qt.AlignmentFlag.AlignRight)
        lay.addWidget(txt)
        lay.addWidget(self.meta)
        self.set_status(status)

    def set_status(self, status):
        tick = f" {TICKS.get(status, '')}" if self.out else ""
        self.meta.setText(f"{fmt_time(self.ts, short=False)}{tick}")


class ChatItem(QWidget):
    def __init__(self, peer, preview, ts, unread):
        super().__init__()
        self.setObjectName("chatitem")
        self.setFixedHeight(62)
        row = QHBoxLayout(self)
        row.setContentsMargins(10, 6, 10, 6)
        row.addWidget(avatar(peer, 42))
        col = QVBoxLayout()
        col.setSpacing(1)
        name = QLabel(peer)
        name.setStyleSheet("font-weight:600; font-size:10.5pt;")
        prev = QLabel(QFontMetrics(self.font()).elidedText(preview, Qt.TextElideMode.ElideRight, 170))
        prev.setStyleSheet("color:#949ba4;")
        col.addWidget(name)
        col.addWidget(prev)
        row.addLayout(col, 1)
        right = QVBoxLayout()
        right.setSpacing(3)
        t = QLabel(fmt_time(ts) if ts else "")
        t.setStyleSheet("color:#949ba4; font-size:8pt;")
        t.setAlignment(Qt.AlignmentFlag.AlignRight)
        right.addWidget(t)
        if unread:
            badge = QLabel(str(unread) if unread < 100 else "99+")
            badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
            badge.setFixedHeight(18)
            badge.setMinimumWidth(18)
            badge.setStyleSheet("background:#5865f2; color:white; border-radius:9px; font-size:8pt; "
                                "font-weight:700; padding:0 5px;")
            right.addWidget(badge, 0, Qt.AlignmentFlag.AlignRight)
        else:
            right.addStretch()
        row.addLayout(right)


# ============================================================ вікно входу
class AuthWindow(QWidget):
    done = Signal(dict)
    closed = Signal()

    def __init__(self, icon, server, username="", notice=""):
        super().__init__()
        self._ok = False
        self.mode = "login"
        self.setWindowTitle("Хмарка")
        self.setWindowIcon(icon)
        self.setFixedSize(400, 620)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(40, 30, 40, 30)
        lay.setSpacing(10)
        logo = QLabel()
        logo.setPixmap(icon.pixmap(72, 72))
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title = QLabel("Хмарка")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet("font-size:22pt; font-weight:700;")
        self.sub = QLabel("З поверненням!")
        self.sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.sub.setStyleSheet("color:#949ba4;")
        self.server = QLineEdit(server)
        self.server.setPlaceholderText("Адреса сервера")
        self.user = QLineEdit(username)
        self.user.setPlaceholderText("Нік")
        self.email = QLineEdit()
        self.email.setPlaceholderText("Електронна пошта")
        self.email.hide()
        self.dev_url = ""
        self.pw = QLineEdit()
        self.pw.setPlaceholderText("Пароль")
        self.pw.setEchoMode(QLineEdit.EchoMode.Password)
        self.pw2 = QLineEdit()
        self.pw2.setPlaceholderText("Повтори пароль")
        self.pw2.setEchoMode(QLineEdit.EchoMode.Password)
        self.pw2.hide()
        self.err = QLabel(notice)
        self.err.setWordWrap(True)
        self.err.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.err.setStyleSheet("color:#f38688;")
        self.btn = QPushButton("Увійти")
        self.open_btn = QPushButton("Відкрити посилання підтвердження (тестовий режим)")
        self.open_btn.setObjectName("link")
        self.open_btn.hide()
        self.resend_btn = QPushButton("Надіслати лист ще раз")
        self.resend_btn.setObjectName("link")
        self.resend_btn.hide()
        self.switch = QPushButton("Немає акаунта? Зареєструватись")
        self.switch.setObjectName("link")
        for w in (logo, title, self.sub, self.server, self.user, self.email, self.pw, self.pw2, self.err):
            lay.addWidget(w)
        lay.addWidget(self.btn)
        lay.addWidget(self.open_btn)
        lay.addWidget(self.resend_btn)
        lay.addWidget(self.switch)
        lay.addStretch()
        self.btn.clicked.connect(self.submit)
        self.switch.clicked.connect(self.toggle)
        self.open_btn.clicked.connect(self.open_link)
        self.resend_btn.clicked.connect(self.resend)
        for f in (self.server, self.user, self.email, self.pw, self.pw2):
            f.returnPressed.connect(self.submit)

    def toggle(self):
        reg = self.mode == "login"
        self.mode = "register" if reg else "login"
        self.pw2.setVisible(reg)
        self.email.setVisible(reg)
        self.open_btn.hide()
        self.resend_btn.hide()
        self.sub.setText("Створи акаунт" if reg else "З поверненням!")
        self.btn.setText("Зареєструватись" if reg else "Увійти")
        self.switch.setText("Вже є акаунт? Увійти" if reg else "Немає акаунта? Зареєструватись")
        self.err.setText("")

    def submit(self):
        server = self.server_url()
        u, p = self.user.text().strip().lower(), self.pw.text()
        em = self.email.text().strip().lower()
        self.err.setStyleSheet("color:#f38688;")
        if not u or not p:
            self.err.setText("Введи нік і пароль")
            return
        if self.mode == "register":
            if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", em):
                self.err.setText("Введи правильну електронну пошту")
                return
            if len(p) < 8:
                self.err.setText("Пароль має бути від 8 символів")
                return
            if p != self.pw2.text():
                self.err.setText("Паролі не збігаються")
                return
        self.btn.setEnabled(False)
        self.err.setStyleSheet("color:#949ba4;")
        self.err.setText("Зачекай…")
        mode = self.mode

        def work():
            if mode == "register":
                priv = PrivateKey.generate()
                data = http("POST", server, "/register", {
                    "username": u, "email": em, "password": p, "public_key": b64e(priv.public_key),
                    "key_backup": make_backup(bytes(priv), p)})
                return {"registered": True, "server": server, "username": data["username"], "email": data.get("email", em),
                        "dev_url": data.get("dev_verification_url", ""), "priv": b64e(priv)}
            data = http("POST", server, "/login", {"username": u, "password": p})
            return {"server": server, "username": data["username"], "token": data["token"],
                    "priv": resolve_key(server, data["username"], p, data)}

        run_bg(work, self.finish)

    def finish(self, res, err):
        self.btn.setEnabled(True)
        self.err.setStyleSheet("color:#f38688;")
        if err:
            self.err.setText(err_text(err))
            if getattr(err, "code", 0) == 403:  # пошта ще не підтверджена
                self.resend_btn.show()
            return
        if res.get("registered"):
            try:  # акаунт уже створено, ключ зберігаємо одразу
                keyring.set_password(APP_NAME, account_id(self.server_url(), res["username"]), res.pop("priv"))
            except Exception as e:  # noqa: BLE001
                self.err.setText(f"Не вдалося зберегти ключ у Windows: {e}")
                return
            self.toggle()  # повертаємось на екран входу
            self.dev_url = res.get("dev_url", "")
            self.open_btn.setVisible(bool(self.dev_url))
            self.resend_btn.show()
            self.err.setStyleSheet("color:#23a55a;")
            self.err.setText(f"Лист надіслано на {res['email']}. Відкрий посилання з листа, потім увійди.")
            return
        try:
            keyring.set_password(APP_NAME, account_id(res["server"], res["username"]), res.pop("priv"))
        except Exception as e:  # noqa: BLE001
            self.err.setText(f"Не вдалося зберегти ключ у Windows: {e}")
            return
        self._ok = True
        self.done.emit(res)

    def server_url(self) -> str:
        server = self.server.text().strip() or DEFAULT_SERVER
        return server if "://" in server else "http://" + server

    def open_link(self):
        if self.dev_url:
            QDesktopServices.openUrl(QUrl(self.dev_url))

    def resend(self):
        server, u, p = self.server_url(), self.user.text().strip().lower(), self.pw.text()
        if not u or not p:
            self.err.setStyleSheet("color:#f38688;")
            self.err.setText("Введи нік і пароль, щоб надіслати лист ще раз")
            return

        def done(res, err):
            if err:
                self.err.setStyleSheet("color:#f38688;")
                self.err.setText(err_text(err))
                return
            self.dev_url = res.get("dev_verification_url", "")
            self.open_btn.setVisible(bool(self.dev_url))
            self.err.setStyleSheet("color:#23a55a;")
            self.err.setText("Лист надіслано ще раз. Перевір пошту (і папку «Спам»).")

        run_bg(lambda: http("POST", server, "/verify/resend", {"username": u, "password": p}), done)

    def closeEvent(self, e):
        if not self._ok:
            self.closed.emit()
        super().closeEvent(e)


# ============================================================ головне вікно
class MainWindow(QWidget):
    def __init__(self, ctrl, session):
        super().__init__()
        self.ctrl, self.s, self.me = ctrl, session, session["username"]
        self.priv = PrivateKey(b64d(get_private_key(session["server"], self.me)))
        self.hist = History(account_id(session["server"], self.me))
        self.peer = None
        self.bubbles = {}
        self.typing_sent = 0.0
        self.hinted = False
        self.setWindowTitle("Хмарка")
        self.setWindowIcon(ctrl.icon)
        self.resize(1040, 680)
        self.setMinimumSize(760, 480)
        self.build_ui()
        self.events = WsEvents()
        self.events.status.connect(self.on_status)
        self.events.message.connect(self.on_event)
        self.events.auth_failed.connect(self.on_auth_failed)
        self.ws = WsClient(self.events)
        self.ws.start(self.s["server"], self.s["token"])
        self.refresh_chats()

    # ---------- інтерфейс
    def build_ui(self):
        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        side = QWidget()
        side.setObjectName("side")
        side.setFixedWidth(310)
        sl = QVBoxLayout(side)
        sl.setContentsMargins(0, 0, 0, 0)
        sl.setSpacing(0)
        head = QWidget()
        head.setObjectName("sidehead")
        hl = QHBoxLayout(head)
        hl.setContentsMargins(12, 10, 8, 10)
        hl.addWidget(avatar(self.me, 38))
        col = QVBoxLayout()
        col.setSpacing(0)
        nm = QLabel(self.me)
        nm.setStyleSheet("font-weight:700;")
        self.conn = QLabel("○ підключення…")
        self.conn.setStyleSheet("color:#949ba4; font-size:8pt;")
        col.addWidget(nm)
        col.addWidget(self.conn)
        hl.addLayout(col, 1)
        menu_btn = QToolButton()
        menu_btn.setText("⋮")
        menu_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        menu = QMenu(self)
        self.act_auto = menu.addAction("Запускати разом з Windows")
        self.act_auto.setCheckable(True)
        self.act_auto.setChecked(autostart_enabled())
        self.act_auto.toggled.connect(self.toggle_autostart)
        menu.addSeparator()
        account_menu = menu.addMenu("Перемкнути акаунт")
        for saved in saved_accounts():
            label = f'{saved["username"]} — {saved["server"]}'
            action = account_menu.addAction(label)
            action.triggered.connect(lambda checked=False, item=saved: self.ctrl.switch_account(item))
        account_menu.addSeparator()
        account_menu.addAction("Додати / увійти в інший акаунт").triggered.connect(
            lambda: self.ctrl.open_auth(prefill={"server": self.s["server"], "username": ""}))
        menu.addAction("Вийти з акаунта").triggered.connect(lambda: self.ctrl.logout())
        menu.addAction("Закрити Хмарку повністю").triggered.connect(self.ctrl.quit)
        menu_btn.setMenu(menu)
        hl.addWidget(menu_btn)
        sl.addWidget(head)
        self.add_input = QLineEdit()
        self.add_input.setPlaceholderText("Додати чат: введи нік і Enter")
        self.add_input.returnPressed.connect(self.add_chat)
        wrap = QWidget()
        wrap.setObjectName("side")
        wl = QVBoxLayout(wrap)
        wl.setContentsMargins(10, 10, 10, 6)
        wl.addWidget(self.add_input)
        sl.addWidget(wrap)
        self.chat_list = QListWidget()
        self.chat_list.itemClicked.connect(lambda it: self.open_chat(it.data(Qt.ItemDataRole.UserRole)))
        sl.addWidget(self.chat_list, 1)
        root.addWidget(side)

        self.stack = QStackedWidget()
        empty = QLabel("Обери чат ліворуч\nабо додай друга за ніком")
        empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        empty.setStyleSheet("color:#949ba4; font-size:12pt;")
        self.stack.addWidget(empty)
        page = QWidget()
        pl = QVBoxLayout(page)
        pl.setContentsMargins(0, 0, 0, 0)
        pl.setSpacing(0)
        top = QWidget()
        top.setObjectName("topbar")
        top.setStyleSheet("QWidget#topbar { background:#313338; border-bottom:1px solid #26272b; }")
        tl = QHBoxLayout(top)
        tl.setContentsMargins(16, 10, 16, 10)
        tcol = QVBoxLayout()
        tcol.setSpacing(0)
        self.head_name = QLabel("")
        self.head_name.setStyleSheet("font-weight:700; font-size:11pt;")
        self.head_sub = QLabel("")
        self.head_sub.setStyleSheet("color:#23a55a; font-size:8.5pt;")
        tcol.addWidget(self.head_name)
        tcol.addWidget(self.head_sub)
        tl.addLayout(tcol)
        pl.addWidget(top)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.msgs = QWidget()
        self.msg_lay = QVBoxLayout(self.msgs)
        self.msg_lay.setContentsMargins(0, 8, 0, 8)
        self.msg_lay.setSpacing(2)
        self.msg_lay.addStretch(1)
        self.scroll.setWidget(self.msgs)
        pl.addWidget(self.scroll, 1)
        bar = QWidget()
        bl = QHBoxLayout(bar)
        bl.setContentsMargins(14, 10, 14, 14)
        self.input = QLineEdit()
        self.input.setPlaceholderText("Повідомлення…")
        self.input.returnPressed.connect(self.send_message)
        self.input.textEdited.connect(self.on_typing)
        send = QPushButton("Надіслати")
        send.clicked.connect(self.send_message)
        bl.addWidget(self.input, 1)
        bl.addWidget(send)
        pl.addWidget(bar)
        self.stack.addWidget(page)
        root.addWidget(self.stack, 1)

    def toggle_autostart(self, on):
        try:
            set_autostart(on)
        except Exception as e:  # noqa: BLE001
            QMessageBox.warning(self, "Хмарка", f"Не вдалося змінити автозапуск: {e}")

    # ---------- список чатів
    def refresh_chats(self):
        self.chat_list.blockSignals(True)
        self.chat_list.clear()
        sel = None
        for c in self.hist.chats():
            text = c["last_text"] or "Напиши перше повідомлення"
            if c["last_dir"] == "out":
                text = "Ви: " + text
            it = QListWidgetItem()
            it.setData(Qt.ItemDataRole.UserRole, c["peer"])
            w = ChatItem(c["peer"], text.replace("\n", " "), c["last_ts"], c["unread"])
            it.setSizeHint(w.sizeHint())
            self.chat_list.addItem(it)
            self.chat_list.setItemWidget(it, w)
            if c["peer"] == self.peer:
                sel = it
        if sel:
            self.chat_list.setCurrentItem(sel)
        self.chat_list.blockSignals(False)

    def add_chat(self):
        name = self.add_input.text().strip().lower().lstrip("@")
        if not name:
            return
        self.add_input.clear()
        if name == self.me:
            QMessageBox.information(self, "Хмарка", "Це ти :)")
            return
        if self.hist.key_of(name):
            self.open_chat(name)
            return

        def done(res, err):
            if err:
                if getattr(err, "code", 0) == 401:
                    self.ctrl.logout("Сесія закінчилась, увійди знову")
                else:
                    QMessageBox.warning(self, "Хмарка", f"Не вдалося додати: {err_text(err)}")
                return
            self.hist.add_contact(res["username"], res["public_key"])
            self.open_chat(res["username"])

        run_bg(lambda: http("GET", self.s["server"], f"/users/{name}", token=self.s["token"]), done)

    # ---------- відкриття чату й бульбашки
    def clear_messages(self):
        while self.msg_lay.count() > 1:
            w = self.msg_lay.takeAt(1).widget()
            if w:
                w.deleteLater()
        self.bubbles.clear()

    def add_bubble(self, mid, text, ts, out, status):
        b = Bubble(text, ts, out, status)
        self.bubbles[mid] = b
        row = QWidget()
        h = QHBoxLayout(row)
        h.setContentsMargins(14, 1, 14, 1)
        if out:
            h.addStretch()
            h.addWidget(b)
        else:
            h.addWidget(b)
            h.addStretch()
        self.msg_lay.addWidget(row)
        QTimer.singleShot(40, self.scroll_bottom)

    def scroll_bottom(self):
        bar = self.scroll.verticalScrollBar()
        bar.setValue(bar.maximum())

    def open_chat(self, peer):
        self.peer = peer
        self.hist.mark_seen(peer)
        self.head_name.setText(peer)
        self.head_sub.setText("")
        self.stack.setCurrentIndex(1)
        self.clear_messages()
        for r in self.hist.messages(peer):
            self.add_bubble(r["id"], r["text"], r["ts"], r["dir"] == "out", r["status"])
        last = self.hist.last_incoming_id(peer)
        if last:
            self.ws.send({"type": "read", "to": peer, "id": last})
        self.refresh_chats()
        self.input.setFocus()

    def event(self, e):
        if e.type() == QEvent.Type.WindowActivate and self.peer:
            self.hist.mark_seen(self.peer)
            last = self.hist.last_incoming_id(self.peer)
            if last:
                self.ws.send({"type": "read", "to": self.peer, "id": last})
            self.refresh_chats()
        return super().event(e)

    # ---------- відправка
    def on_typing(self, _):
        if self.peer and time.time() - self.typing_sent > 3:
            self.typing_sent = time.time()
            self.ws.send({"type": "typing", "to": self.peer})

    def send_message(self):
        text = self.input.text().strip()
        if not text or not self.peer:
            return
        self.input.clear()
        mid, ts = uuid.uuid4().hex, time.time()
        self.hist.add_message(mid, self.peer, "out", text, ts, "pending", 1)
        self.add_bubble(mid, text, ts, True, "pending")
        self.refresh_chats()
        self.transmit(mid, self.peer, text)

    def transmit(self, mid, peer, text):
        key = self.hist.key_of(peer)
        if not key or not self.ws.connected:
            return
        body = b64e(Box(self.priv, PublicKey(b64d(key))).encrypt(text.encode("utf-8")))
        self.ws.send({"type": "send", "id": mid, "to": peer, "body": body})

    # ---------- події з сервера
    def on_auth_failed(self):
        self.ctrl.logout("Сесія закінчилась, увійди знову")

    def on_status(self, online):
        self.conn.setText("● онлайн" if online else "○ підключення…")
        self.conn.setStyleSheet(f"color:{'#23a55a' if online else '#949ba4'}; font-size:8pt;")
        if online:
            for r in self.hist.pending():
                self.transmit(r["id"], r["peer"], r["text"])

    def update_status(self, mid, status):
        if self.hist.set_status(mid, status) and mid in self.bubbles:
            self.bubbles[mid].set_status(status)

    def on_event(self, m):
        kind = m.get("type")
        if kind == "message":
            self.on_incoming(m)
        elif kind == "sent":
            self.update_status(m["id"], "sent")
        elif kind == "delivered":
            self.update_status(m["id"], "delivered")
        elif kind == "error":
            self.update_status(m.get("id"), "failed")
        elif kind == "read":
            for mid in self.hist.mark_read_upto(m["from"], m["id"]):
                if mid in self.bubbles:
                    self.bubbles[mid].set_status("read")
        elif kind == "typing" and m.get("from") == self.peer:
            self.head_sub.setText("друкує…")
            QTimer.singleShot(3000, lambda: self.head_sub.setText(""))

    def on_incoming(self, m):
        sender = m["from"]
        key = self.hist.key_of(sender)
        if key:
            self.process_incoming(m, key)
            return

        def done(res, err):
            if err:
                return  # без ack сервер перешле повідомлення після перепідключення
            self.hist.add_contact(res["username"], res["public_key"])
            self.process_incoming(m, res["public_key"])

        run_bg(lambda: http("GET", self.s["server"], f"/users/{sender}", token=self.s["token"]), done)

    def process_incoming(self, m, key):
        sender, mid = m["from"], m["id"]
        try:
            text = Box(self.priv, PublicKey(b64d(key))).decrypt(b64d(m["body"])).decode("utf-8")
        except Exception:
            text = "🔒 Не вдалося розшифрувати повідомлення"
        viewing = self.peer == sender and self.isVisible() and self.isActiveWindow()
        new = self.hist.add_message(mid, sender, "in", text, m["ts"], "", 1 if viewing else 0)
        self.ws.send({"type": "ack", "id": mid})
        if not new:
            return
        if self.peer == sender:
            self.add_bubble(mid, text, m["ts"], False, "")
            self.head_sub.setText("")
        if viewing:
            self.ws.send({"type": "read", "to": sender, "id": mid})
        else:
            self.ctrl.notify(sender, text, sender)
        self.refresh_chats()

    # ---------- закриття
    def shutdown(self):
        self.ws.stop()

    def closeEvent(self, e):
        e.ignore()
        self.hide()
        if not self.hinted:
            self.hinted = True
            self.ctrl.tray.showMessage("Хмарка", "Працюю у фоні. Іконка біля годинника.", self.ctrl.icon, 4000)


# ============================================================ керування застосунком
class Controller(QObject):
    def __init__(self, background: bool):
        super().__init__()
        self.background = background
        self.icon = make_icon()
        self.main = None
        self.auth = None
        self.last_peer = None
        self.tray = QSystemTrayIcon(self.icon, self)
        self.tray.setToolTip("Хмарка")
        self.menu = QMenu()
        self.menu.addAction("Відкрити Хмарку").triggered.connect(self.show_main)
        self.menu.addAction("Закрити повністю").triggered.connect(self.quit)
        self.tray.setContextMenu(self.menu)
        self.tray.activated.connect(self.on_tray)
        self.tray.messageClicked.connect(self.on_msg_clicked)
        self.tray.show()

    def start(self):
        s = load_session()
        if s and s.get("server") and s.get("username"):
            aid = account_id(s["server"], s["username"])
            token = keyring.get_password(SESSION_SERVICE, aid) or s.get("token")
            if token:
                s["token"] = token
                self.open_main(s, show=not self.background)
                return
        accounts = saved_accounts()
        if accounts:
            self.remember_and_open(accounts[0], show=not self.background)
        else:
            self.open_auth(prefill=s)

    def open_auth(self, notice="", prefill=None):
        prefill = prefill or load_session() or {}
        self.auth = AuthWindow(self.icon, prefill.get("server", DEFAULT_SERVER), prefill.get("username", ""), notice)
        self.auth.done.connect(self.on_authed)
        self.auth.closed.connect(self.quit)
        self.auth.show()

    def on_authed(self, data):
        remember_account(data)
        if self.auth:
            self.auth.close()
            self.auth = None
        if self.main:
            self.switch_account(data)
        else:
            self.open_main(data, show=True)

    def remember_and_open(self, session, show=True):
        remember_account(session)
        session = dict(session)
        self.main = None
        self.open_main(session, show)

    def switch_account(self, session):
        if self.main:
            self.main.shutdown()
            self.main.hide()
            self.main.deleteLater()
            self.main = None
        remember_account(session)
        self.open_main(dict(session), show=True)

    def open_main(self, session, show=True):
        self.main = MainWindow(self, session)
        if show:
            self.main.show()

    def show_main(self):
        w = self.main or self.auth
        if w:
            w.show()
            w.setWindowState(w.windowState() & ~Qt.WindowState.WindowMinimized)
            w.raise_()
            w.activateWindow()

    def on_tray(self, reason):
        if reason == QSystemTrayIcon.ActivationReason.Trigger:
            self.show_main()

    def notify(self, title, text, peer):
        self.last_peer = peer
        self.tray.showMessage(title, text[:140], self.icon, 6000)

    def on_msg_clicked(self):
        self.show_main()
        if self.main and self.last_peer:
            self.main.open_chat(self.last_peer)

    def logout(self, notice=""):
        s = load_session() or {}
        token, server = s.get("token"), s.get("server")
        if self.main:
            self.main.shutdown()
            self.main.hide()
            self.main.deleteLater()
            self.main = None
        if token and server:
            def bye():
                try:
                    http("POST", server, "/logout", token=token)
                except Exception:
                    pass
            threading.Thread(target=bye, daemon=True).start()
            s["token"] = ""
            save_session(s)
        if not self.auth:
            self.open_auth(notice, prefill=s)

    def quit(self):
        if self.main:
            self.main.shutdown()
        self.tray.hide()
        QApplication.quit()


def main():
    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    app.setStyleSheet(STYLE)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    lock = QLockFile(str(DATA_DIR / "khmarka.lock"))
    if not lock.tryLock(100):
        QMessageBox.information(None, "Хмарка", "Хмарка вже запущена. Шукай іконку біля годинника.")
        return
    ctrl = Controller(background="--background" in sys.argv)
    ctrl.start()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
