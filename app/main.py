import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import httpx

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

APP_NAME = os.getenv("APP_NAME", "TehNyaiImelda")
APP_ENV = os.getenv("APP_ENV", "production")
SESSION_SECRET = os.getenv("SESSION_SECRET", "dev-secret-change-me")
SUPERADMIN_USERNAME = os.getenv("SUPERADMIN_USERNAME", "admin")
SUPERADMIN_PASSWORD = os.getenv("SUPERADMIN_PASSWORD", "ChangeMe123!")
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")
OLLAMA_DEFAULT_MODEL = os.getenv("OLLAMA_DEFAULT_MODEL", "qwen2.5:7b")

DB_PATH = BASE_DIR / "data" / "tehnyaimelda.sqlite3"
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

app = FastAPI(title=APP_NAME)
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "app" / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "app" / "templates"))


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    if "$" not in stored_hash:
        return False
    salt, expected = stored_hash.split("$", 1)
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return hmac.compare_digest(actual, expected)


def sign_session(user_id: int, username: str, role: str) -> str:
    payload = json.dumps({"uid": user_id, "u": username, "r": role}, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(SESSION_SECRET.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return f"{payload.hex()}.{sig}"


def verify_session(token: str | None) -> dict | None:
    if not token or "." not in token:
        return None
    hex_payload, sig = token.split(".", 1)
    try:
        payload = bytes.fromhex(hex_payload)
        expected_sig = hmac.new(SESSION_SECRET.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        data = json.loads(payload.decode("utf-8"))
        if "uid" not in data or "u" not in data or "r" not in data:
            return None
        return data
    except Exception:
        return None


def init_db() -> None:
    conn = get_db()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS project_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                project_name TEXT NOT NULL,
                api_key TEXT UNIQUE NOT NULL,
                model_name TEXT NOT NULL,
                notes TEXT DEFAULT '',
                is_active INTEGER NOT NULL DEFAULT 1,
                request_count INTEGER NOT NULL DEFAULT 0,
                last_used_at TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id)
            );
            """
        )
        existing = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
        if existing and existing["cnt"] == 0:
            conn.execute(
                "INSERT INTO users (username, password_hash, role, is_active, created_at) VALUES (?, ?, 'superadmin', 1, ?)",
                (SUPERADMIN_USERNAME, hash_password(SUPERADMIN_PASSWORD), now_iso()),
            )
        conn.commit()
    finally:
        conn.close()


init_db()


def get_current_user(request: Request) -> dict | None:
    raw_cookie = request.cookies.get("tny_session")
    session_data = verify_session(raw_cookie)
    if not session_data:
        return None
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT id, username, role, is_active FROM users WHERE id = ? AND is_active = 1",
            (session_data["uid"],),
        ).fetchone()
        if not row:
            return None
        return {"id": row["id"], "username": row["username"], "role": row["role"]}
    finally:
        conn.close()


@app.get("/health")
def health():
    return {"status": "ok", "app": APP_NAME}


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    if get_current_user(request):
        return RedirectResponse(url="/", status_code=302)
    return templates.TemplateResponse("login.html", {"request": request, "app_name": APP_NAME})


@app.post("/api/auth/login")
async def api_login(request: Request):
    body = await request.json()
    username = (body.get("username") or "").strip()
    password = body.get("password") or ""
    if not username or not password:
        return JSONResponse({"ok": False, "error": "Username dan password wajib diisi."}, status_code=400)

    conn = get_db()
    try:
        user = conn.execute(
            "SELECT id, username, password_hash, role, is_active FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    finally:
        conn.close()

    if not user or not user["is_active"] or not verify_password(password, user["password_hash"]):
        return JSONResponse({"ok": False, "error": "Kredensial tidak valid atau akun nonaktif."}, status_code=401)

    token = sign_session(user["id"], user["username"], user["role"])
    resp = JSONResponse({"ok": True, "username": user["username"], "role": user["role"]})
    resp.set_cookie(
        key="tny_session",
        value=token,
        httponly=True,
        samesite="lax",
        secure=(APP_ENV == "production"),
        max_age=60 * 60 * 24 * 7,
        path="/",
    )
    return resp


@app.post("/api/auth/logout")
def api_logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie("tny_session", path="/")
    return resp


@app.get("/", response_class=HTMLResponse)
def dashboard_page(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    return templates.TemplateResponse(
        "dashboard.html",
        {"request": request, "user": user, "default_model": OLLAMA_DEFAULT_MODEL},
    )


@app.get("/api/models")
async def api_models(request: Request):
    if not get_current_user(request):
        return JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get(f"{OLLAMA_BASE_URL}/api/tags")
            r.raise_for_status()
            data = r.json()
            names = [m.get("name") for m in data.get("models", []) if m.get("name")]
            if OLLAMA_DEFAULT_MODEL not in names:
                names.insert(0, OLLAMA_DEFAULT_MODEL)
            return {"ok": True, "models": names}
    except Exception:
        return {"ok": True, "models": [OLLAMA_DEFAULT_MODEL]}


@app.post("/api/consult")
async def api_consult(request: Request):
    if not get_current_user(request):
        return JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
    body = await request.json()
    model = (body.get("model") or OLLAMA_DEFAULT_MODEL).strip()
    system_prompt = (body.get("system_prompt") or "").strip()
    prompt = (body.get("prompt") or "").strip()
    if not prompt:
        return JSONResponse({"ok": False, "error": "Pesan konsultasi tidak boleh kosong."}, status_code=400)

    messages = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    messages.append({"role": "user", "content": prompt})

    try:
        async with httpx.AsyncClient(timeout=120.0) as client:
            r = await client.post(
                f"{OLLAMA_BASE_URL}/api/chat",
                json={"model": model, "messages": messages, "stream": False},
            )
            r.raise_for_status()
            data = r.json()
            reply = (data.get("message") or {}).get("content", "")
            return {"ok": True, "model": model, "reply": reply}
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"Gagal terhubung ke Ollama: {exc}"}, status_code=502)


@app.get("/api/keys")
def api_list_keys(request: Request):
    user = get_current_user(request)
    if not user:
        return JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
    conn = get_db()
    try:
        if user["role"] == "superadmin":
            rows = conn.execute(
                "SELECT id, project_name, api_key, model_name, notes, is_active, request_count, last_used_at, created_at "
                "FROM project_keys ORDER BY id DESC"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, project_name, api_key, model_name, notes, is_active, request_count, last_used_at, created_at "
                "FROM project_keys WHERE user_id = ? ORDER BY id DESC",
                (user["id"],),
            ).fetchall()
        return {"ok": True, "keys": [dict(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/keys")
async def api_create_key(request: Request):
    user = get_current_user(request)
    if not user:
        return JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
    body = await request.json()
    project_name = (body.get("project_name") or "").strip()
    model_name = (body.get("model_name") or OLLAMA_DEFAULT_MODEL).strip()
    notes = (body.get("notes") or "").strip()
    if not project_name:
        return JSONResponse({"ok": False, "error": "Nama proyek wajib diisi."}, status_code=400)

    api_key = f"tny_{secrets.token_urlsafe(24)}"
    created_at = now_iso()
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO project_keys (user_id, project_name, api_key, model_name, notes, is_active, created_at) "
            "VALUES (?, ?, ?, ?, ?, 1, ?)",
            (user["id"], project_name, api_key, model_name, notes, created_at),
        )
        conn.commit()
    finally:
        conn.close()

    return {"ok": True, "project_name": project_name, "api_key": api_key, "model_name": model_name}


@app.get("/api/users")
def api_list_users(request: Request):
    user = get_current_user(request)
    if not user:
        return JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
    if user["role"] != "superadmin":
        return JSONResponse({"ok": False, "error": "Hanya superadmin yang diizinkan."}, status_code=403)
    conn = get_db()
    try:
        rows = conn.execute("SELECT id, username, role, is_active, created_at FROM users ORDER BY id ASC").fetchall()
        return {"ok": True, "users": [dict(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/users")
async def api_create_user(request: Request):
    user = get_current_user(request)
    if not user:
        return JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
    if user["role"] != "superadmin":
        return JSONResponse({"ok": False, "error": "Hanya superadmin yang boleh membuat akun baru."}, status_code=403)

    body = await request.json()
    username = (body.get("username") or "").strip()
    password = body.get("password") or ""
    role = body.get("role") if body.get("role") in ("user", "superadmin") else "user"

    if len(username) < 3 or len(password) < 6:
        return JSONResponse(
            {"ok": False, "error": "Username minimal 3 karakter dan password minimal 6 karakter."},
            status_code=400,
        )

    conn = get_db()
    try:
        exists = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if exists:
            return JSONResponse({"ok": False, "error": "Username sudah digunakan."}, status_code=409)
        conn.execute(
            "INSERT INTO users (username, password_hash, role, is_active, created_at) VALUES (?, ?, ?, 1, ?)",
            (username, hash_password(password), role, now_iso()),
        )
        conn.commit()
    finally:
        conn.close()

    return {"ok": True, "username": username, "role": role}