#!/usr/bin/env python3
"""Workonic dashboard server. Serves the pages and the same /api.php the dashboard already calls."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime
from http.cookies import SimpleCookie
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse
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

        if action == "wa-status":
            return wa_public(wa_load(), me["role"] == "owner"), 200

        if action == "wa-config":
            if me["role"] != "owner":
                raise ApiError("permission-denied", 403)
            if self.command != "POST":
                raise ApiError("bad-request", 405)
            return wa_public(wa_save(self.read_json()), True), 200

        if action == "wa-send":
            if self.command != "POST":
                raise ApiError("bad-request", 405)
            if me["role"] not in ("owner", "csr", "rider"):
                raise ApiError("permission-denied", 403)
            return wa_send_invoice(wa_load(), self.read_json()), 200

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


WA_FILE = ROOT / "data" / "whatsapp.json"


def wa_digits(phone: str) -> str:
    digits = re.sub(r"\D", "", phone or "")
    if digits.startswith("0092"):
        digits = digits[2:]
    if digits.startswith("0"):
        digits = "92" + digits[1:]
    if len(digits) == 10 and digits.startswith("3"):
        digits = "92" + digits
    return digits if len(digits) >= 11 else ""


def wa_load() -> dict:
    saved = {}
    if WA_FILE.is_file():
        try:
            raw = json.loads(WA_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                saved = raw
        except (OSError, json.JSONDecodeError):
            saved = {}
    token = os.environ.get("WHATSAPP_TOKEN") or str(saved.get("token") or getattr(config, "WHATSAPP_TOKEN", "") or "")
    phone_id = os.environ.get("WHATSAPP_PHONE_NUMBER_ID") or str(saved.get("phoneNumberId") or getattr(config, "WHATSAPP_PHONE_NUMBER_ID", "") or "")
    waba_id = os.environ.get("WHATSAPP_WABA_ID") or str(saved.get("wabaId") or getattr(config, "WHATSAPP_WABA_ID", "") or "")
    from_number = os.environ.get("WHATSAPP_FROM") or str(saved.get("fromNumber") or getattr(config, "WHATSAPP_FROM", "") or "923111103035")
    template = os.environ.get("WHATSAPP_TEMPLATE") or str(saved.get("template") or getattr(config, "WHATSAPP_TEMPLATE", "") or "")
    language = os.environ.get("WHATSAPP_TEMPLATE_LANG") or str(saved.get("language") or getattr(config, "WHATSAPP_TEMPLATE_LANG", "") or "en")
    version = os.environ.get("WHATSAPP_API_VERSION") or str(saved.get("version") or getattr(config, "WHATSAPP_API_VERSION", "") or "v21.0")
    body_vars = saved.get("bodyVars")
    if body_vars is None:
        body_vars = True
    return {
        "token": token.strip(),
        "phoneNumberId": phone_id.strip(),
        "wabaId": waba_id.strip(),
        "fromNumber": wa_digits(from_number) or "923111103035",
        "displayNumber": str(saved.get("displayNumber") or "").strip(),
        "template": template.strip(),
        "language": (language or "en").strip() or "en",
        "version": (version or "v21.0").strip() or "v21.0",
        "bodyVars": bool(body_vars),
    }


def wa_public(cfg: dict, owner: bool) -> dict:
    ready = bool(cfg.get("token") and cfg.get("phoneNumberId"))
    out = {
        "ready": ready,
        "tokenSet": bool(cfg.get("token")),
        "templateSet": bool(cfg.get("template")),
        "fromNumber": cfg.get("fromNumber") or "923111103035",
        "fromDisplay": "+923 111 10 3035",
    }
    if owner:
        out.update({
            "phoneNumberId": cfg.get("phoneNumberId") or "",
            "wabaId": cfg.get("wabaId") or "",
            "displayNumber": cfg.get("displayNumber") or "",
            "template": cfg.get("template") or "",
            "language": cfg.get("language") or "en",
            "bodyVars": bool(cfg.get("bodyVars", True)),
        })
    return out


def wa_save(body: dict) -> dict:
    current = {}
    if WA_FILE.is_file():
        try:
            raw = json.loads(WA_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                current = raw
        except (OSError, json.JSONDecodeError):
            current = {}
    token = str(body.get("token") or "").strip()
    phone_id = str(body.get("phoneNumberId") or "").strip()
    waba_id = re.sub(r"\D", "", str(body.get("wabaId") or current.get("wabaId") or ""))
    template = str(body.get("template") or "").strip()
    language = str(body.get("language") or "en").strip() or "en"
    from_number = wa_digits(str(getattr(config, "WHATSAPP_FROM", "") or "923111103035")) or "923111103035"
    if token:
        current["token"] = token
    if not current.get("token"):
        raise ApiError("wa-incomplete", 400, {"message": "Paste the WhatsApp Cloud API access token."})
    resolved = wa_resolve(current["token"], str(current.get("version") or getattr(config, "WHATSAPP_API_VERSION", "") or "v21.0"), phone_id, waba_id, from_number)
    current["phoneNumberId"] = resolved["phoneNumberId"]
    current["displayNumber"] = resolved.get("displayNumber") or "+923 111 10 3035"
    current["wabaId"] = resolved.get("wabaId") or waba_id
    current["fromNumber"] = from_number
    if not template:
        auto_name, auto_lang, auto_vars = wa_find_template(current["token"], current.get("wabaId") or "", str(current.get("version") or "v21.0"))
        if auto_name:
            template = auto_name
            language = auto_lang or language
            current["bodyVars"] = auto_vars
        else:
            current["bodyVars"] = bool(body.get("bodyVars", True))
    else:
        current["bodyVars"] = bool(body.get("bodyVars", True))
    current["template"] = template
    current["language"] = language
    WA_FILE.parent.mkdir(parents=True, exist_ok=True)
    WA_FILE.write_text(json.dumps(current, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(WA_FILE, 0o600)
    except OSError:
        pass
    return wa_load()


def wa_ssl() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if ctx.get_ca_certs():
        return ctx
    for path in (
        os.environ.get("SSL_CERT_FILE") or "",
        "/etc/ssl/cert.pem",
        "/private/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
    ):
        if path and os.path.isfile(path):
            try:
                ctx.load_verify_locations(path)
            except ssl.SSLError:
                continue
            if ctx.get_ca_certs():
                return ctx
    return ctx


def graph_call(method: str, url: str, token: str, data: bytes | None = None, content_type: str | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + token)
    if content_type:
        req.add_header("Content-Type", content_type)
    try:
        with urllib.request.urlopen(req, timeout=45, context=wa_ssl()) as resp:
            raw = resp.read().decode() or "{}"
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError:
                payload = {"raw": raw[:300]}
            return resp.status, payload if isinstance(payload, dict) else {"raw": raw[:300]}
    except urllib.error.HTTPError as err:
        raw = err.read().decode() if err.fp else ""
        try:
            payload = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            payload = {"error": {"message": raw[:300]}}
        return err.code, payload if isinstance(payload, dict) else {"error": {"message": raw[:300]}}
    except urllib.error.URLError as err:
        raise ApiError("wa-offline", 502, {"message": "Could not reach WhatsApp. Check the server internet and try again."})


def graph_get(token: str, path: str, version: str = "v21.0") -> tuple[int, dict]:
    url = path if path.startswith("https://") else f"https://graph.facebook.com/{version}/{path.lstrip('/')}"
    return graph_call("GET", url, token)


def wa_same_number(value: str, wanted: str) -> bool:
    left = wa_digits(value) or re.sub(r"\D", "", value or "")
    right = wa_digits(wanted) or re.sub(r"\D", "", wanted or "")
    return bool(left and right and (left == right or left.endswith(right) or right.endswith(left)))


def wa_waba_ids(token: str, version: str, extra: str = "") -> list[str]:
    found: list[str] = []
    if extra:
        found.append(re.sub(r"\D", "", extra))
    status, payload = graph_get(token, "debug_token?input_token=" + quote(token), version)
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    for scope in data.get("granular_scopes") or []:
        if not isinstance(scope, dict):
            continue
        if scope.get("scope") in ("whatsapp_business_management", "whatsapp_business_messaging"):
            for item in scope.get("target_ids") or []:
                found.append(str(item))
    status, me = graph_get(token, "me?fields=id,businesses{id,owned_whatsapp_business_accounts{id},client_whatsapp_business_accounts{id}}", version)
    businesses = ((me.get("businesses") or {}).get("data") if isinstance(me.get("businesses"), dict) else None) or []
    for biz in businesses:
        if not isinstance(biz, dict):
            continue
        for key in ("owned_whatsapp_business_accounts", "client_whatsapp_business_accounts"):
            block = biz.get(key) if isinstance(biz.get(key), dict) else {}
            for item in block.get("data") or []:
                if isinstance(item, dict) and item.get("id"):
                    found.append(str(item["id"]))
    out = []
    for item in found:
        if item and item not in out:
            out.append(item)
    return out


def wa_list_numbers(token: str, waba_id: str, version: str) -> list[dict]:
    status, payload = graph_get(token, f"{waba_id}/phone_numbers?fields=id,display_phone_number,verified_name,code_verification_status", version)
    rows = payload.get("data") if isinstance(payload.get("data"), list) else []
    return [row for row in rows if isinstance(row, dict)]


def wa_find_template(token: str, waba_id: str, version: str) -> tuple[str, str, bool]:
    if not waba_id:
        return "", "", True
    status, payload = graph_get(token, f"{waba_id}/message_templates?fields=name,status,language,components&limit=100", version)
    rows = payload.get("data") if isinstance(payload.get("data"), list) else []
    chosen = None
    for row in rows:
        if not isinstance(row, dict) or str(row.get("status") or "").upper() != "APPROVED":
            continue
        comps = row.get("components") if isinstance(row.get("components"), list) else []
        header = next((c for c in comps if isinstance(c, dict) and str(c.get("type") or "").upper() == "HEADER"), None)
        if not header or str(header.get("format") or "").upper() != "DOCUMENT":
            continue
        name = str(row.get("name") or "")
        if "invoice" in name.lower() or chosen is None:
            chosen = row
            if "invoice" in name.lower():
                break
    if not chosen:
        return "", "", True
    body = next((c for c in (chosen.get("components") or []) if isinstance(c, dict) and str(c.get("type") or "").upper() == "BODY"), None)
    text = str((body or {}).get("text") or "")
    body_vars = "{{" in text
    language = str(chosen.get("language") or "en")
    return str(chosen.get("name") or ""), language, body_vars


def wa_resolve(token: str, version: str, phone_id: str, waba_id: str, from_number: str) -> dict:
    status, me = graph_get(token, "me?fields=id", version)
    if status >= 400:
        code, message = graph_error(me)
        raise ApiError(code if code != "wa-send" else "wa-token", 400, {"message": message if code != "wa-send" else "The WhatsApp access token was rejected. Super admin should paste a new token."})
    wanted = wa_digits(from_number) or "923111103035"
    phone_id = (phone_id or "").strip()
    display_guess = wa_digits(phone_id)
    if display_guess and wa_same_number(display_guess, wanted):
        phone_id = ""
    if phone_id and not phone_id.isdigit():
        phone_id = re.sub(r"\D", "", phone_id)
    if phone_id:
        status, payload = graph_get(token, f"{phone_id}?fields=id,display_phone_number,verified_name", version)
        if status < 400 and payload.get("id"):
            display = str(payload.get("display_phone_number") or "")
            if display and not wa_same_number(display, wanted):
                raise ApiError("wa-from", 400, {"message": f"That Phone Number ID is {display}, not +923 111 10 3035. Invoices must send from +923 111 10 3035."})
            return {"phoneNumberId": str(payload.get("id")), "displayNumber": display or "+923 111 10 3035", "wabaId": waba_id}
        code, message = graph_error(payload)
        if code == "wa-token":
            raise ApiError(code, 400, {"message": message})
    numbers: list[tuple[str, dict]] = []
    for account in wa_waba_ids(token, version, waba_id):
        for row in wa_list_numbers(token, account, version):
            numbers.append((account, row))
    for account, row in numbers:
        display = str(row.get("display_phone_number") or "")
        if wa_same_number(display, wanted) and row.get("id"):
            return {"phoneNumberId": str(row["id"]), "displayNumber": display, "wabaId": account}
    if numbers:
        shown = ", ".join(str(row.get("display_phone_number") or row.get("id")) for _, row in numbers[:6])
        raise ApiError("wa-from", 400, {"message": f"This WhatsApp account does not have +923 111 10 3035. Numbers found: {shown}."})
    raise ApiError("wa-from", 400, {"message": "Could not find WhatsApp number +923 111 10 3035 on this Meta account. Paste the access token from the Cloud API app that owns that number, and if asked also paste the WhatsApp Business Account ID."})


def graph_error(payload: dict) -> tuple[str, str]:
    err = payload.get("error") if isinstance(payload.get("error"), dict) else {}
    code = str(err.get("code") or "")
    message = str(err.get("message") or payload.get("message") or "WhatsApp rejected the send.")
    if code in ("131047", "131026") or "24 hour" in message.lower() or "re-engagement" in message.lower():
        return "wa-window", "WhatsApp only allows a free-form invoice if the customer messaged this business number in the last 24 hours. Add an approved invoice template in WhatsApp settings, then send again."
    if code in ("190", "102") or "access token" in message.lower():
        return "wa-token", "The WhatsApp access token was rejected. Super admin should paste a new token."
    return "wa-send", message[:240]


def wa_upload_pdf(cfg: dict, pdf: bytes, filename: str) -> str:
    boundary = "----Workonic" + secrets.token_hex(12)
    parts = []
    def field(name: str, value: str) -> None:
        parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n".encode())
    field("messaging_product", "whatsapp")
    field("type", "application/pdf")
    parts.append(
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: application/pdf\r\n\r\n".encode()
        + pdf
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode())
    url = f"https://graph.facebook.com/{cfg['version']}/{cfg['phoneNumberId']}/media"
    status, payload = graph_call("POST", url, cfg["token"], b"".join(parts), f"multipart/form-data; boundary={boundary}")
    media_id = str(payload.get("id") or "")
    if status >= 400 or not media_id:
        code, message = graph_error(payload)
        raise ApiError(code, 502, {"message": message})
    return media_id


def wa_post_message(cfg: dict, payload: dict) -> dict:
    url = f"https://graph.facebook.com/{cfg['version']}/{cfg['phoneNumberId']}/messages"
    status, result = graph_call("POST", url, cfg["token"], json.dumps(payload).encode(), "application/json")
    if status >= 400:
        code, message = graph_error(result)
        raise ApiError(code, 502, {"message": message})
    return result


def wa_send_invoice(cfg: dict, body: dict) -> dict:
    if not cfg.get("token"):
        raise ApiError("wa-not-configured", 400, {"message": "WhatsApp Cloud API is not set up yet. Super admin must paste the access token on Logins and staff so invoices can send from +923 111 10 3035."})
    if not cfg.get("phoneNumberId") or not wa_same_number(cfg.get("displayNumber") or cfg.get("fromNumber") or "", cfg.get("fromNumber") or "923111103035"):
        resolved = wa_resolve(cfg["token"], cfg.get("version") or "v21.0", cfg.get("phoneNumberId") or "", cfg.get("wabaId") or "", cfg.get("fromNumber") or "923111103035")
        cfg = {**cfg, **resolved}
    to = wa_digits(str(body.get("to") or ""))
    if not to:
        raise ApiError("wa-phone", 400, {"message": "This customer does not have a valid WhatsApp number."})
    filename = re.sub(r"[^A-Za-z0-9._-]+", "-", str(body.get("filename") or "Workonic-invoice.pdf"))[:80] or "Workonic-invoice.pdf"
    if not filename.lower().endswith(".pdf"):
        filename += ".pdf"
    try:
        pdf = base64.b64decode(str(body.get("pdf") or ""), validate=False)
    except (ValueError, TypeError):
        raise ApiError("bad-data", 400)
    if not pdf.startswith(b"%PDF") or len(pdf) > 8_000_000:
        raise ApiError("bad-data", 400, {"message": "The invoice PDF could not be read."})
    caption = str(body.get("caption") or "Your Workonic Services invoice is attached.")[:900]
    media_id = wa_upload_pdf(cfg, pdf, filename)
    template = cfg.get("template") or ""
    if not template:
        auto_name, auto_lang, auto_vars = wa_find_template(cfg["token"], cfg.get("wabaId") or "", cfg.get("version") or "v21.0")
        if auto_name:
            template = auto_name
            cfg = {**cfg, "language": auto_lang or cfg.get("language") or "en", "bodyVars": auto_vars}
    if template:
        result = wa_post_message(cfg, {
            "messaging_product": "whatsapp",
            "to": to,
            "type": "template",
            "template": {
                "name": template,
                "language": {"code": cfg.get("language") or "en"},
                "components": (
                    [{"type": "header", "parameters": [{"type": "document", "document": {"id": media_id, "filename": filename}}]}]
                    + ([{"type": "body", "parameters": [
                        {"type": "text", "text": str(body.get("name") or "Customer")[:60]},
                        {"type": "text", "text": str(body.get("invoiceNo") or "")[:40]},
                        {"type": "text", "text": str(body.get("orderNo") or "")[:40]},
                        {"type": "text", "text": str(body.get("total") or "")[:40]},
                    ]}] if cfg.get("bodyVars", True) else [])
                ),
            },
        })
    else:
        try:
            result = wa_post_message(cfg, {
                "messaging_product": "whatsapp",
                "to": to,
                "type": "document",
                "document": {"id": media_id, "filename": filename, "caption": caption},
            })
        except ApiError as err:
            if err.code == "wa-window":
                raise ApiError("wa-window", 502, {"message": err.extra.get("message")})
            raise
    messages = result.get("messages") if isinstance(result.get("messages"), list) else []
    message_id = str((messages[0] or {}).get("id") or "") if messages else ""
    print(f"WhatsApp invoice sent from {cfg.get('displayNumber') or '+923 111 10 3035'} to {to} id={message_id}")
    return {"ok": True, "to": to, "from": cfg.get("displayNumber") or "+923 111 10 3035", "id": message_id, "template": bool(template)}


def main() -> None:
    host = os.environ.get("WORKONIC_HOST", config.HOST)
    port = int(os.environ.get("WORKONIC_PORT", config.PORT))
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"Workonic dashboard: http://{host}:{port}/")
    httpd.serve_forever()


if __name__ == "__main__":
    main()
