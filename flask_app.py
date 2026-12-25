"""منيو المطعم - Flask (نسخة Render)
كلمة سر الإدارة تُقرأ من متغيّر البيئة ADMIN_PASSWORD (10 أحرف على الأقل).
تنبيه: في خطة Render المجانية يُمسح مجلد data كلما نام الموقع أو أُعيد تشغيله.
"""
import fcntl
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import time
import uuid
from datetime import timedelta
from urllib.parse import urlparse

from flask import Flask, Response, abort, jsonify, redirect, request, send_from_directory, session

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data")
IMG = os.path.join(DATA, "img")
MENU_FILE = os.path.join(DATA, "menu.json")
os.makedirs(IMG, exist_ok=True)
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
ON_RENDER = bool(os.environ.get("RENDER"))


def secret_key():
    if ADMIN_PASSWORD:
        return hashlib.sha256(b"menu-session:" + ADMIN_PASSWORD.encode()).hexdigest()
    path = os.path.join(DATA, "secret.key")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    with open(path) as f:
        return f.read()


app = Flask(__name__, static_folder=None)
app.config.update(
    SECRET_KEY=secret_key(),
    SESSION_COOKIE_NAME="menu_admin",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Strict",
    PERMANENT_SESSION_LIFETIME=timedelta(days=14),
    MAX_CONTENT_LENGTH=4 * 1024 * 1024,
)
tries = {}  # محاولات الدخول الفاشلة لكل عنوان


def read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def fail(code, status):
    return jsonify(error=code), status


def make_record(password):
    salt, rounds = hashlib.sha256(b"menu-salt:" + password.encode()).digest()[:16], 300000
    return {"salt": salt.hex(), "rounds": rounds, "hash": hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds).hex()}


RECORD = make_record(ADMIN_PASSWORD) if len(ADMIN_PASSWORD) >= 10 else None


def password_record():
    return RECORD


def is_admin():
    saved = password_record()
    return bool(saved) and hmac.compare_digest(str(session.get("k", "")), saved["hash"][:24])


# ---------- التحقق من بيانات المنيو ----------
ID = re.compile(r"[\w-]{1,40}", re.ASCII)
COLOR = re.compile(r"#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})")


def is_id(v):
    return isinstance(v, str) and bool(ID.fullmatch(v))


def is_color(v):
    return isinstance(v, str) and bool(COLOR.fullmatch(v))


def is_price(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0


def has_name(o):
    return isinstance(o["name"], dict) and isinstance(o["name"].get("ar"), str) and bool(o["name"]["ar"].strip())


def valid_item(i):
    if not (is_id(i["id"]) and has_name(i) and (not i.get("img") or is_id(i["img"]))):
        return False
    if i.get("sizes"):
        return all(len(z) == 2 and is_price(z[1]) for z in i["sizes"])
    return is_price(i.get("price"))


def valid(d):
    try:
        return (
            has_name(d["shop"])
            and re.fullmatch(r"[0-9]{0,15}", d["shop"].get("whatsapp") or "") is not None
            and isinstance(d["menu"], list)
            and all(
                is_id(c["id"]) and has_name(c) and is_color(c["g"]) and is_color(c["k"])
                and all(is_color(x) for x in c["c"])
                and isinstance(c["n"], int) and 2 < c["n"] < 40
                and isinstance(c["items"], list) and all(valid_item(i) for i in c["items"])
                for c in d["menu"]
            )
        )
    except (KeyError, TypeError, AttributeError):
        return False


# ---------- الحماية العامة ----------
@app.before_request
def guard():
    if request.headers.get("X-Forwarded-Proto") == "http" and request.method == "GET":
        return redirect(request.url.replace("http://", "https://", 1), 301)
    if request.method == "POST" and urlparse(request.headers.get("Origin", "")).netloc != request.host:
        return fail("origin", 403)


@app.after_request
def headers(r):
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers.setdefault("Cache-Control", "no-store")
    return r


@app.errorhandler(413)
def too_large(_):
    return fail("large", 413)


# ---------- الصفحات ----------
@app.get("/")
@app.get("/adminlogin")
@app.get("/adminlogin/")
def page():
    with open(os.path.join(BASE, "menu.html"), encoding="utf-8") as f:
        html = f.read()
    d = read_json(MENU_FILE)
    if d:
        text = json.dumps(d, ensure_ascii=False).replace("<", "\\u003c")
        title = re.sub(r"[&<>]", lambda m: "&#%d;" % ord(m[0]), "منيو " + d["shop"]["name"]["ar"])
        html = re.sub(r'(<script type="application/json" id="data">).*?(</script>)', lambda m: m[1] + text + m[2], html, count=1, flags=re.S)
        html = re.sub(r"<title>.*?</title>", lambda m: "<title>" + title + "</title>", html, count=1, flags=re.S)
    r = Response(html, mimetype="text/html")
    r.headers["Cache-Control"] = "no-cache"
    if request.path != "/":
        r.headers["X-Robots-Tag"] = "noindex"
    return r


@app.get("/img/<name>")
def image(name):
    if not is_id(name):
        abort(404)
    r = send_from_directory(IMG, name + ".jpg", mimetype="image/jpeg", max_age=31536000)
    r.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    return r


# ---------- الإدارة ----------
@app.get("/api/me")
def me():
    if not password_record():
        return fail("setup", 503)
    return jsonify(ok=is_admin(), temporary=ON_RENDER)


@app.post("/api/login")
def login():
    saved = password_record()
    if not saved:
        return fail("setup", 503)
    ip, now = request.headers.get("CF-Connecting-IP") or request.remote_addr, time.time()
    count, until = tries.get(ip, (0, 0))
    if until < now:
        count = 0
    if count >= 8:
        return fail("wait", 429)
    body = request.get_json(silent=True)
    password = body.get("password") if isinstance(body, dict) else None
    ok = isinstance(password, str) and len(password) <= 200 and hmac.compare_digest(
        hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(saved["salt"]), saved["rounds"]).hex(), saved["hash"])
    if not ok:
        if len(tries) > 5000:
            tries.clear()
        tries[ip] = (count + 1, now + 15 * 60)
        return fail("password", 401)
    tries.pop(ip, None)
    session.clear()
    session.permanent = True
    session["k"] = saved["hash"][:24]
    return jsonify(ok=True)


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@app.post("/api/data")
def save():
    if not is_admin():
        return fail("auth", 401)
    body = request.get_json(silent=True)
    d = body.get("data") if isinstance(body, dict) else None
    if not valid(d):
        return fail("invalid", 400)
    with open(os.path.join(DATA, "lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        current = read_json(MENU_FILE)
        if current and current["rev"] > (body.get("base") or 0):
            return fail("conflict", 409)
        d["rev"] = int(time.time() * 1000)
        if current:  # نسخة احتياطية من آخر منيو
            with open(MENU_FILE + ".bak", "w", encoding="utf-8") as f:
                json.dump(current, f, ensure_ascii=False)
        with open(MENU_FILE + ".tmp", "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False)
        os.replace(MENU_FILE + ".tmp", MENU_FILE)
    return jsonify(ok=True, rev=d["rev"])


@app.post("/api/img")
def upload():
    if not is_admin():
        return fail("auth", 401)
    b = request.get_data()
    if b[:3] != b"\xff\xd8\xff":
        return fail("invalid", 400)
    name = str(uuid.uuid4())
    with open(os.path.join(IMG, name + ".jpg"), "wb") as f:
        f.write(b)
    return jsonify(id=name)


if __name__ == "__main__":
    app.run(port=5000)  # للتجربة على جهازك: http://localhost:5000
