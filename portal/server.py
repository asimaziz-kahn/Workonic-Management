#!/usr/bin/env python3
"""Workonic dashboard server. Serves the pages and the same /api.php the dashboard already calls."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime
from http.cookies import SimpleCookie
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from zoneinfo import ZoneInfo

import config

ROOT = Path(__file__).resolve().parent
COLS = ["customers", "orders", "claims", "feedback", "expenses", "bank", "vendor", "finance", "logins", "signins"]
OWNER_ONLY = ["expenses", "bank", "vendor", "finance"]
CSR_ONLY = ["feedback"]
ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,80}$")
USER_RE = re.compile(r"^[a-z0-9._-]{3,30}$")
BLOCKED_SUFFIXES = (".py", ".php", ".sqlite", ".md", ".htaccess")
MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".webp": "image/webp",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
}


class ApiError(Exception):
    def __init__(self, code: str, http: int, extra: dict | None = None):
        super().__init__(code)
        self.code = code
        self.http = http
        self.extra = extra or {}


def dumps(data) -> str:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"))


def now_local() -> datetime:
    return datetime.now(ZoneInfo(config.TIMEZONE))


def connect() -> sqlite3.Connection:
    config.DB_FILE.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(config.DB_FILE, timeout=5)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA busy_timeout=5000")
    db.execute(
        "CREATE TABLE IF NOT EXISTS docs (col TEXT NOT NULL, id TEXT NOT NULL, data TEXT, rev INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (col, id))"
    )
    db.execute("CREATE INDEX IF NOT EXISTS docs_rev ON docs(rev)")
    db.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS fails (ip TEXT PRIMARY KEY, n INTEGER NOT NULL, until INTEGER NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, u TEXT, h TEXT)")
    db.commit()
    return db


def next_rev(db: sqlite3.Connection) -> int:
    db.execute("INSERT INTO meta (k, v) VALUES ('rev', 0) ON CONFLICT(k) DO NOTHING")
    db.execute("UPDATE meta SET v = v + 1 WHERE k = 'rev'")
    return int(db.execute("SELECT v FROM meta WHERE k = 'rev'").fetchone()[0])


def get_doc(db: sqlite3.Connection, col: str, doc_id: str):
    row = db.execute(
        "SELECT data FROM docs WHERE col = ? AND id = ? AND deleted = 0", (col, doc_id)
    ).fetchone()
    if row is None or row["data"] is None:
        return None
    return json.loads(row["data"])


def put_doc(db: sqlite3.Connection, col: str, doc_id: str, data) -> None:
    rev = next_rev(db)
    db.execute(
        "INSERT INTO docs (col, id, data, rev, deleted) VALUES (?, ?, ?, ?, ?) ON CONFLICT(col, id) DO UPDATE SET data = excluded.data, rev = excluded.rev, deleted = excluded.deleted",
        (col, doc_id, None if data is None else dumps(data), rev, 0 if data is not None else 1),
    )


def pbkdf(password: str, salt: str) -> str:
    # PHP hash_pbkdf2(..., 64) returns 64 hex characters, which is 32 bytes.
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 150000, dklen=32).hex()


def ok_id(value: str) -> bool:
    return bool(ID_RE.match(value)) and not re.fullmatch(r"\.+", value)


def owner_count(db: sqlite3.Connection) -> int:
    n = 0
    for row in db.execute("SELECT data FROM docs WHERE col = 'logins' AND deleted = 0"):
        data = json.loads(row["data"]) if row["data"] else {}
        if (data.get("role") or "") == "owner" and data.get("active", True) is not False:
            n += 1
    return n


def public_login(data: dict) -> dict:
    out = dict(data)
    out.pop("hash", None)
    out.pop("salt", None)
    return out


def ensure_owner_login(db: sqlite3.Connection) -> None:
    n = int(db.execute("SELECT COUNT(*) FROM docs WHERE col = 'logins' AND deleted = 0").fetchone()[0])
    if n > 0:
        return
    salt = secrets.token_hex(16)
    put_doc(
        db,
        "logins",
        "admin",
        {
            "name": "Admin",
            "role": "owner",
            "salt": salt,
            "hash": pbkdf("admin123", salt),
            "active": True,
            "at": int(time.time() * 1000),
        },
    )
    db.commit()


def can_read(me: dict, col: str) -> bool:
    if me["role"] == "owner":
        return True
    if col in OWNER_ONLY or col == "signins":
        return False
    if col in CSR_ONLY and me["role"] != "csr":
        return False
    return True


class Handler(BaseHTTPRequestHandler):
    server_version = "Workonic"

    def log_message(self, fmt: str, *args) -> None:
        print("[%s] %s" % (self.log_date_time_string(), fmt % args))

    def do_GET(self) -> None:
        self.handle_request()

    def do_POST(self) -> None:
        self.handle_request()

    def do_HEAD(self) -> None:
        self.handle_request(head=True)

    def handle_request(self, head: bool = False) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/api.php":
            self.handle_api(parsed, head=head)
            return
        self.serve_static(path, head=head)

    def security_headers(self) -> None:
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")

    def https(self) -> bool:
        forwarded = (self.headers.get("X-Forwarded-Proto") or "").lower()
        return forwarded == "https"

    def client_ip(self) -> str:
        return self.client_address[0] if self.client_address else "?"

    def read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length > 20_000_000:
            raise ApiError("too-large", 413)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode() or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def cookie_session(self) -> str | None:
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        jar = SimpleCookie()
        jar.load(raw)
        morsel = jar.get("wk_sess")
        return morsel.value if morsel else None

    def send_json(self, data, http: int = 200, extra_headers: list[tuple[str, str]] | None = None, head: bool = False) -> None:
        body = dumps(data).encode()
        self.send_response(http)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.security_headers()
        if extra_headers:
            for key, value in extra_headers:
                self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def set_session_cookie(self, session_id: str | None) -> str:
        secure = "; Secure" if self.https() else ""
        if session_id is None:
            return f"wk_sess=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}"
        return f"wk_sess={session_id}; Path=/; HttpOnly; SameSite=Strict{secure}"

    def load_session(self, db: sqlite3.Connection) -> dict:
        sid = self.cookie_session()
        if not sid:
            return {}
        row = db.execute("SELECT u, h FROM sessions WHERE id = ?", (sid,)).fetchone()
        if not row:
            return {}
        return {"id": sid, "u": row["u"], "h": row["h"]}

    def me(self, db: sqlite3.Connection, session: dict):
        user = session.get("u")
        if not user:
            return None
        login = get_doc(db, "logins", user)
        if not login or login.get("active", True) is False or (login.get("hash") or "") != (session.get("h") or ""):
            if session.get("id"):
                db.execute("DELETE FROM sessions WHERE id = ?", (session["id"],))
                db.commit()
            return None
        role = login.get("role") or "csr"
        if role not in ("owner", "csr", "rider"):
            role = "csr"
        return {"id": user, "name": login.get("name") or user, "role": role}

    def handle_api(self, parsed, head: bool = False) -> None:
        query = parse_qs(parsed.query)
        action = (query.get("a") or [""])[0]
        backup_get = action == "backup" and self.command == "GET"
        if self.headers.get("X-Workonic") != "1" and not backup_get:
            self.send_json({"error": "bad-request"}, 400, head=head)
            return
        db = None
        try:
            db = connect()
        except sqlite3.Error:
            self.send_json({"error": "db-open"}, 500, head=head)
            return
        try:
            ensure_owner_login(db)
            session = self.load_session(db)
            headers: list[tuple[str, str]] = []
            result, http = self.dispatch(db, session, action, query, headers)
            self.send_json(result, http, headers, head=head)
        except ApiError as err:
            try:
                db.rollback()
            except sqlite3.Error:
                pass
            payload = {"error": err.code, **err.extra}
            self.send_json(payload, err.http, head=head)
        except Exception:
            try:
                db.rollback()
            except sqlite3.Error:
                pass
            self.send_json({"error": "server"}, 500, head=head)
        finally:
            db.close()

    def dispatch(self, db, session, action, query, headers):
        if action == "state":
            has_logins = int(db.execute("SELECT COUNT(*) FROM docs WHERE col = 'logins' AND deleted = 0").fetchone()[0]) > 0
            return {"me": self.me(db, session), "setup": not has_logins}, 200

        if action == "login":
            if self.command != "POST":
                raise ApiError("bad-request", 405)
            ip = self.client_ip()
            fail_row = db.execute("SELECT n, until FROM fails WHERE ip = ?", (ip,)).fetchone()
            if fail_row and int(fail_row["until"]) > int(time.time()):
                raise ApiError("wait", 429, {"wait": int(fail_row["until"]) - int(time.time())})
            body = self.read_json()
            username = str(body.get("u") or "").strip().lower()
            password = str(body.get("pw") or "")

            def bad():
                n = int(fail_row["n"]) + 1 if fail_row else 1
                until = int(time.time()) + 60 if n >= 5 else 0
                if n >= 5:
                    n = 0
                db.execute(
                    "INSERT INTO fails (ip, n, until) VALUES (?, ?, ?) ON CONFLICT(ip) DO UPDATE SET n = excluded.n, until = excluded.until",
                    (ip, n, until),
                )
                db.commit()
                time.sleep(0.4)
                raise ApiError("wrong", 401)

            login = get_doc(db, "logins", username)
            expected = str((login or {}).get("hash") or "")
            salt = str((login or {}).get("salt") or "")
            got = pbkdf(password, salt) if salt else ""
            if (
                not login
                or login.get("active", True) is False
                or len(expected) != len(got)
                or not hmac.compare_digest(expected, got)
            ):
                bad()
            db.execute("DELETE FROM fails WHERE ip = ?", (ip,))
            if session.get("id"):
                db.execute("DELETE FROM sessions WHERE id = ?", (session["id"],))
            sid = secrets.token_hex(24)
            db.execute("INSERT INTO sessions (id, u, h) VALUES (?, ?, ?)", (sid, username, login["hash"]))
            db.commit()
            headers.append(("Set-Cookie", self.set_session_cookie(sid)))
            session = {"id": sid, "u": username, "h": login["hash"]}
            return {"me": self.me(db, session)}, 200

        if action == "logout":
            if session.get("id"):
                db.execute("DELETE FROM sessions WHERE id = ?", (session["id"],))
                db.commit()
            headers.append(("Set-Cookie", self.set_session_cookie(None)))
            return {"ok": True}, 200

        me = self.me(db, session)
        if not me:
            raise ApiError("signed-out", 401)

        if action == "sync":
            since = max(0, int((query.get("rev") or ["0"])[0] or 0))
            wanted = [
                col
                for col in str((query.get("cols") or [""])[0]).split(",")
                if col in COLS and can_read(me, col)
            ]
            docs = []
            if wanted:
                marks = ",".join("?" for _ in wanted)
                rows = db.execute(
                    f"SELECT col, id, data, rev, deleted FROM docs WHERE rev > ? AND col IN ({marks}) ORDER BY rev LIMIT 5000",
                    [since, *wanted],
                )
                for row in rows:
                    data = None if row["deleted"] else (json.loads(row["data"]) if row["data"] else None)
                    if row["col"] == "logins" and data:
                        data = public_login(data)
                    docs.append({"c": row["col"], "i": row["id"], "d": data, "r": int(row["rev"])})
            rev_row = db.execute("SELECT v FROM meta WHERE k = 'rev'").fetchone()
            rev = int(rev_row[0]) if rev_row else 0
            more = len(docs) == 5000
            if more:
                rev = docs[-1]["r"]
            return {"me": me, "rev": rev, "docs": docs, "more": more}, 200

        if action in ("set", "del"):
            if self.command != "POST":
                raise ApiError("bad-request", 405)
            body = self.read_json()
            col = str(body.get("c") or "")
            doc_id = str(body.get("i") or "")
            if col not in COLS or not ok_id(doc_id):
                raise ApiError("bad-path", 400)
            owner = me["role"] == "owner"
            if (col in OWNER_ONLY or col == "logins") and not owner:
                raise ApiError("permission-denied", 403)
            if col in CSR_ONLY and me["role"] not in ("owner", "csr"):
                raise ApiError("permission-denied", 403)
            if col == "signins" and not owner and doc_id != me["id"]:
                raise ApiError("permission-denied", 403)
            db.execute("BEGIN")
            if action == "del":
                if col == "logins" and doc_id == me["id"]:
                    raise ApiError("cannot-delete-self", 400)
                put_doc(db, col, doc_id, None)
            else:
                data = body.get("d")
                if not isinstance(data, dict):
                    raise ApiError("bad-data", 400)
                if len(dumps(data)) > 900000:
                    raise ApiError("too-large", 413)
                if col == "logins":
                    if not USER_RE.match(doc_id):
                        raise ApiError("bad-username", 400)
                    old = get_doc(db, "logins", doc_id)
                    password = data.get("pw")
                    if password:
                        if len(str(password)) < 6:
                            raise ApiError("short-password", 400)
                        data["salt"] = secrets.token_hex(16)
                        data["hash"] = pbkdf(str(password), data["salt"])
                    elif old:
                        data["salt"] = old.get("salt") or ""
                        data["hash"] = old.get("hash") or ""
                    else:
                        raise ApiError("password-needed", 400)
                    data.pop("pw", None)
                    if (data.get("role") or "csr") not in ("owner", "csr", "rider"):
                        data["role"] = "csr"
                    put_doc(db, col, doc_id, data)
                    if owner_count(db) < 1:
                        raise ApiError("keep-one-owner", 400)
                    if doc_id == me["id"] and password:
                        db.execute("UPDATE sessions SET h = ? WHERE id = ?", (data["hash"], session["id"]))
                    db.commit()
                    return {"ok": True}, 200
                put_doc(db, col, doc_id, data)
            db.commit()
            return {"ok": True}, 200

        if action == "backup":
            if me["role"] != "owner":
                raise ApiError("permission-denied", 403)
            all_docs: dict = {}
            for row in db.execute("SELECT col, id, data FROM docs WHERE deleted = 0 ORDER BY col, id"):
                all_docs.setdefault(row["col"], {})[row["id"]] = json.loads(row["data"]) if row["data"] else None
            stamp = now_local()
            headers.append(("Content-Disposition", f'attachment; filename="workonic-backup-{stamp:%Y-%m-%d}.json"'))
            return {"version": 1, "exported": stamp.isoformat(timespec="seconds"), "data": all_docs}, 200

        if action == "restore":
            if me["role"] != "owner":
                raise ApiError("permission-denied", 403)
            if self.command != "POST":
                raise ApiError("bad-request", 405)
            body = self.read_json()
            data = body.get("data")
            if not isinstance(data, dict):
                raise ApiError("bad-data", 400)
            count = 0
            db.execute("BEGIN")
            for col, docs in data.items():
                if col not in COLS or not isinstance(docs, dict):
                    continue
                for doc_id, item in docs.items():
                    if not ok_id(str(doc_id)) or not isinstance(item, dict):
                        continue
                    if col == "logins":
                        if not item.get("hash") or not item.get("salt"):
                            continue
                        if str(doc_id) == me["id"]:
                            continue
                    put_doc(db, col, str(doc_id), item)
                    count += 1
            if owner_count(db) < 1:
                raise ApiError("keep-one-owner", 400)
            db.commit()
            return {"ok": True, "count": count}, 200

        raise ApiError("unknown", 404)

    def serve_static(self, path: str, head: bool = False) -> None:
        if path in ("", "/"):
            path = "/index.html"
        rel = path.lstrip("/")
        target = (ROOT / rel).resolve()
        blocked = (
            not str(target).startswith(str(ROOT))
            or rel.startswith("data/")
            or rel == "data"
            or target.suffix.lower() in BLOCKED_SUFFIXES
            or target.name.startswith(".")
        )
        if blocked or not target.is_file():
            body = b"Not found"
            self.send_response(404)
            self.security_headers()
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head:
                self.wfile.write(body)
            return
        data = target.read_bytes()
        content_type = MIME_TYPES.get(target.suffix.lower(), "application/octet-stream")
        self.send_response(200)
        self.security_headers()
        self.send_header("Content-Type", content_type)
        if target.name == "index.html":
            self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if not head:
            self.wfile.write(data)


def main() -> None:
    host = os.environ.get("WORKONIC_HOST", config.HOST)
    port = int(os.environ.get("WORKONIC_PORT", config.PORT))
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"Workonic dashboard: http://{host}:{port}/")
    httpd.serve_forever()


if __name__ == "__main__":
    main()
