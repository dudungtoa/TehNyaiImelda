import asyncio
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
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
GEMINI_API_KEY_ENV = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_DEFAULT_MODEL = os.getenv("GEMINI_DEFAULT_MODEL", "gemini-3.5-flash-lite").strip()

DB_PATH = BASE_DIR / "data" / "tehnyaimelda.sqlite3"
UPLOAD_DIR = BASE_DIR / "data" / "uploads"
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title=APP_NAME)
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "app" / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "app" / "templates"))


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def cleanup_old_uploads(max_age_seconds: int = 86400) -> int:
    now_ts = time.time()
    deleted = 0
    if not UPLOAD_DIR.exists():
        return 0
    for item in UPLOAD_DIR.iterdir():
        if item.is_file():
            try:
                if (now_ts - item.stat().st_mtime) >= max_age_seconds:
                    item.unlink(missing_ok=True)
                    deleted += 1
            except Exception:
                pass
    return deleted


async def periodic_upload_cleanup() -> None:
    while True:
        cleanup_old_uploads(86400)
        await asyncio.sleep(3600)


@app.on_event("startup")
async def on_startup() -> None:
    cleanup_old_uploads(86400)
    asyncio.create_task(periodic_upload_cleanup())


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


def get_setting(conn: sqlite3.Connection, key: str, default: str = "") -> str:
    row = conn.execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        (key, value, now_iso()),
    )


def get_ai_config() -> dict:
    conn = get_db()
    try:
        return {
            "routing_mode": get_setting(conn, "routing_mode", "auto"),
            "gemini_api_key": get_setting(conn, "gemini_api_key", GEMINI_API_KEY_ENV).strip(),
            "gemini_model": get_setting(conn, "gemini_model", GEMINI_DEFAULT_MODEL).strip() or GEMINI_DEFAULT_MODEL,
            "ollama_model": get_setting(conn, "ollama_model", OLLAMA_DEFAULT_MODEL).strip() or OLLAMA_DEFAULT_MODEL,
        }
    finally:
        conn.close()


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

            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS chat_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                model_selected TEXT NOT NULL DEFAULT 'auto',
                system_prompt TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id)
            );

            CREATE TABLE IF NOT EXISTS chat_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER NOT NULL,
                role TEXT NOT NULL,
                content TEXT NOT NULL,
                model_label TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                FOREIGN KEY (session_id) REFERENCES chat_sessions (id) ON DELETE CASCADE
            );
            """
        )
        existing = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
        if existing and existing["cnt"] == 0:
            conn.execute(
                "INSERT INTO users (username, password_hash, role, is_active, created_at) VALUES (?, ?, 'superadmin', 1, ?)",
                (SUPERADMIN_USERNAME, hash_password(SUPERADMIN_PASSWORD), now_iso()),
            )
        if not get_setting(conn, "routing_mode"):
            set_setting(conn, "routing_mode", "auto")
        if not get_setting(conn, "gemini_model"):
            set_setting(conn, "gemini_model", GEMINI_DEFAULT_MODEL)
        if not get_setting(conn, "ollama_model"):
            set_setting(conn, "ollama_model", OLLAMA_DEFAULT_MODEL)
        if GEMINI_API_KEY_ENV and not get_setting(conn, "gemini_api_key"):
            set_setting(conn, "gemini_api_key", GEMINI_API_KEY_ENV)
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


def parse_model_list(raw_models: str | list | None) -> list[str]:
    if not raw_models:
        return []
    if isinstance(raw_models, list):
        return [str(m).strip() for m in raw_models if str(m).strip()]
    text = str(raw_models).strip()
    if not text or text in ("auto", "default"):
        return []
    if text.startswith("["):
        try:
            arr = json.loads(text)
            if isinstance(arr, list):
                return [str(m).strip() for m in arr if str(m).strip()]
        except Exception:
            pass
    return [part.strip() for part in text.split(",") if part.strip()]


def save_temp_image(image_data_url: str) -> tuple[str, str]:
    if "," not in image_data_url or not image_data_url.startswith("data:image/"):
        raise ValueError("Format gambar tidak valid.")
    header, b64_data = image_data_url.split(",", 1)
    mime_type = header.removeprefix("data:").split(";")[0].strip().lower()
    ext_map = {
        "image/jpeg": ".jpg",
        "image/jpg": ".jpg",
        "image/png": ".png",
        "image/webp": ".webp",
        "image/gif": ".gif",
    }
    ext = ext_map.get(mime_type, ".png")
    raw_bytes = base64.b64decode(b64_data)
    if len(raw_bytes) > 8 * 1024 * 1024:
        raise ValueError("Ukuran gambar maksimal 8 MB.")
    fname = f"{int(time.time())}_{secrets.token_hex(8)}{ext}"
    (UPLOAD_DIR / fname).write_bytes(raw_bytes)
    return mime_type, b64_data


async def call_gemini(api_key: str, model: str, messages: list[dict], image_payload: tuple[str, str] | None = None) -> str:
    if not api_key:
        raise RuntimeError("Token Google AI Studio belum diisi.")

    system_parts = []
    contents = []
    for idx, msg in enumerate(messages):
        role = msg.get("role", "user")
        content = (msg.get("content") or "").strip()
        if role == "system":
            if content:
                system_parts.append(content)
            continue
        gemini_role = "model" if role == "assistant" else "user"
        parts = []
        if content:
            parts.append({"text": content})
        if image_payload and idx == len(messages) - 1 and gemini_role == "user":
            mime_type, b64_data = image_payload
            parts.append({"inlineData": {"mimeType": mime_type, "data": b64_data}})
        if parts:
            contents.append({"role": gemini_role, "parts": parts})

    if not contents:
        contents.append({"role": "user", "parts": [{"text": "Halo"}]})

    payload: dict = {"contents": contents}
    if system_parts:
        payload["systemInstruction"] = {"parts": [{"text": "\n\n".join(system_parts)}]}

    clean_model = model.removeprefix("gemini:").removeprefix("models/")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{clean_model}:generateContent"

    async with httpx.AsyncClient(timeout=httpx.Timeout(connect=15.0, read=90.0, write=30.0, pool=15.0)) as client:
        r = await client.post(url, params={"key": api_key}, json=payload)
        if r.status_code != 200:
            err_detail = r.text[:300]
            try:
                err_json = r.json()
                err_detail = (err_json.get("error") or {}).get("message", err_detail)
            except Exception:
                pass
            raise RuntimeError(f"HTTP {r.status_code}: {err_detail}")
        data = r.json()
        candidates = data.get("candidates") or []
        if not candidates:
            raise RuntimeError("Respons Gemini kosong.")
        parts = ((candidates[0].get("content") or {}).get("parts")) or []
        reply = "".join(p.get("text", "") for p in parts).strip()
        if not reply:
            raise RuntimeError("Teks jawaban Gemini kosong.")
        return reply


async def call_ollama(model: str, messages: list[dict], image_payload: tuple[str, str] | None = None) -> str:
    clean_model = model.removeprefix("ollama:")
    ollama_msgs = []
    for idx, m in enumerate(messages):
        item = {"role": m.get("role", "user"), "content": m.get("content") or ""}
        if image_payload and idx == len(messages) - 1 and item["role"] == "user":
            item["images"] = [image_payload[1]]
        ollama_msgs.append(item)

    timeout = httpx.Timeout(connect=10.0, read=300.0, write=30.0, pool=10.0)
    async with httpx.AsyncClient(timeout=timeout) as client:
        r = await client.post(
            f"{OLLAMA_BASE_URL}/api/chat",
            json={"model": clean_model, "messages": ollama_msgs, "stream": False},
        )
        r.raise_for_status()
        data = r.json()
        return ((data.get("message") or {}).get("content") or "").strip()


async def run_model_chain(
    model_chain: list[str],
    messages: list[dict],
    image_payload: tuple[str, str] | None = None,
) -> dict:
    cfg = get_ai_config()
    errors = []
    for index, target in enumerate(model_chain):
        try:
            if target.startswith("gemini:"):
                reply = await call_gemini(cfg["gemini_api_key"], target, messages, image_payload=image_payload)
                provider = "google_ai_studio"
            else:
                ollama_target = target if target.startswith("ollama:") else f"ollama:{target}"
                reply = await call_ollama(ollama_target, messages, image_payload=image_payload)
                target = ollama_target
                provider = "ollama_vps"
            return {
                "reply": reply,
                "provider": provider,
                "model": target,
                "fallback": index > 0,
                "fallback_reason": " | ".join(errors) if index > 0 else None,
            }
        except Exception as exc:
            errors.append(f"{target} -> {type(exc).__name__}: {exc}")

    raise RuntimeError("Semua model gagal merespons: " + " ; ".join(errors))


async def generate_hybrid_reply(
    messages: list[dict],
    requested_model: str | list | None = None,
    mode_override: str | None = None,
    image_payload: tuple[str, str] | None = None,
) -> dict:
    cfg = get_ai_config()
    chain = parse_model_list(requested_model)
    if chain:
        return await run_model_chain(chain, messages, image_payload=image_payload)

    mode = (mode_override or cfg["routing_mode"] or "auto").strip().lower()
    gemini_target = f"gemini:{cfg['gemini_model']}"
    ollama_target = f"ollama:{cfg['ollama_model']}"

    if mode == "gemini":
        return await run_model_chain([gemini_target], messages, image_payload=image_payload)
    if mode == "ollama":
        return await run_model_chain([ollama_target], messages, image_payload=image_payload)
    return await run_model_chain([gemini_target, ollama_target], messages, image_payload=image_payload)


@app.get("/health")
def health():
    return {"status": "ok", "app": APP_NAME}


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    if get_current_user(request):
        return RedirectResponse(url="/", status_code=302)
    return templates.TemplateResponse(request, "login.html", {"app_name": APP_NAME})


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
    cfg = get_ai_config()
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {"user": user, "default_model": cfg["ollama_model"], "ai_config": cfg},
    )


@app.get("/api/settings/ai")
def api_get_ai_settings(request: Request):
    user = get_current_user(request)
    if not user:
        return JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
    cfg = get_ai_config()
    raw_key = cfg["gemini_api_key"]
    masked = f"{raw_key[:6]}...{raw_key[-4:]}" if len(raw_key) > 12 else ("Sudah diatur" if raw_key else "")
    return {
        "ok": True,
        "routing_mode": cfg["routing_mode"],
        "gemini_model": cfg["gemini_model"],
        "ollama_model": cfg["ollama_model"],
        "has_gemini_key": bool(raw_key),
        "gemini_key_masked": masked,
    }


@app.post("/api/settings/ai")
async def api_save_ai_settings(request: Request):
    user = get_current_user(request)
    if not user or user["role"] != "superadmin":
        return JSONResponse({"ok": False, "error": "Hanya superadmin yang dapat mengubah pengaturan AI."}, status_code=403)
    body = await request.json()
    routing_mode = (body.get("routing_mode") or "auto").strip().lower()
    if routing_mode not in ("auto", "gemini", "ollama"):
        routing_mode = "auto"
    gemini_model = (body.get("gemini_model") or GEMINI_DEFAULT_MODEL).strip()
    ollama_model = (body.get("ollama_model") or OLLAMA_DEFAULT_MODEL).strip()
    gemini_api_key = body.get("gemini_api_key")

    conn = get_db()
    try:
        set_setting(conn, "routing_mode", routing_mode)
        if gemini_model:
            set_setting(conn, "gemini_model", gemini_model)
        if ollama_model:
            set_setting(conn, "ollama_model", ollama_model)
        if gemini_api_key is not None and gemini_api_key.strip() != "__KEEP__":
            set_setting(conn, "gemini_api_key", gemini_api_key.strip())
        conn.commit()
    finally:
        conn.close()

    return {"ok": True, "routing_mode": routing_mode, "gemini_model": gemini_model, "ollama_model": ollama_model}


@app.get("/api/models")
async def api_models(request: Request):
    if not get_current_user(request):
        return JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
    cfg = get_ai_config()
    ollama_names = []
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get(f"{OLLAMA_BASE_URL}/api/tags")
            r.raise_for_status()
            data = r.json()
            ollama_names = [m.get("name") for m in data.get("models", []) if m.get("name")]
    except Exception:
        pass
    if cfg["ollama_model"] not in ollama_names:
        ollama_names.insert(0, cfg["ollama_model"])

    selectable = [
        f"gemini:{cfg['gemini_model']}",
        "gemini:gemini-3.5-flash-lite",
        "gemini:gemini-3.8-flash",
    ] + [f"ollama:{m}" for m in ollama_names]
    unique_selectable = list(dict.fromkeys(selectable))

    chat_models = ["auto"] + unique_selectable
    return {
        "ok": True,
        "models": chat_models,
        "selectable_models": unique_selectable,
        "routing_mode": cfg["routing_mode"],
    }


@app.get("/api/sessions")
def api_list_sessions(request: Request):
    user = get_current_user(request)
    if not user:
        return JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT id, title, model_selected, updated_at FROM chat_sessions "
            "WHERE user_id = ? ORDER BY updated_at DESC, id DESC LIMIT 40",
            (user["id"],),
        ).fetchall()
        return {"ok": True, "sessions": [dict(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/sessions")
async def api_create_session(request: Request):
    user = get_current_user(request)
    if not user:
        return JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
    body = await request.json() if request.headers.get("content-type", "").startswith("application/json") else {}
    title = (body.get("title") or "Konsultasi Baru").strip()[:80]
    model_selected = (body.get("model_selected") or "auto").strip()
    system_prompt = (body.get("system_prompt") or "").strip()
    ts = now_iso()
    conn = get_db()
    try:
        cur = conn.execute(
            "INSERT INTO chat_sessions (user_id, title, model_selected, system_prompt, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (user["id"], title, model_selected, system_prompt, ts, ts),
        )
        conn.commit()
        return {"ok": True, "session": {"id": cur.lastrowid, "title": title, "model_selected": model_selected, "updated_at": ts}}
    finally:
        conn.close()


@app.get("/api/sessions/{session_id}")
def api_get_session(request: Request, session_id: int):
    user = get_current_user(request)
    if not user:
        return JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
    conn = get_db()
    try:
        sess = conn.execute(
            "SELECT id, title, model_selected, system_prompt, updated_at FROM chat_sessions WHERE id = ? AND user_id = ?",
            (session_id, user["id"]),
        ).fetchone()
        if not sess:
            return JSONResponse({"ok": False, "error": "Sesi tidak ditemukan."}, status_code=404)
        msgs = conn.execute(
            "SELECT id, role, content, model_label, created_at FROM chat_messages WHERE session_id = ? ORDER BY id ASC",
            (session_id,),
        ).fetchall()
        return {"ok": True, "session": dict(sess), "messages": [dict(m) for m in msgs]}
    finally:
        conn.close()


@app.delete("/api/sessions/{session_id}")
def api_delete_session(request: Request, session_id: int):
    user = get_current_user(request)
    if not user:
        return JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
    conn = get_db()
    try:
        cur = conn.execute("DELETE FROM chat_sessions WHERE id = ? AND user_id = ?", (session_id, user["id"]))
        conn.execute("DELETE FROM chat_messages WHERE session_id = ?", (session_id,))
        conn.commit()
        if cur.rowcount == 0:
            return JSONResponse({"ok": False, "error": "Sesi tidak ditemukan."}, status_code=404)
        return {"ok": True}
    finally:
        conn.close()


@app.post("/api/consult")
async def api_consult(request: Request):
    user = get_current_user(request)
    if not user:
        return JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
    body = await request.json()
    selected_model = (body.get("model") or "").strip()
    mode_override = (body.get("mode") or "").strip() or None
    if selected_model == "auto":
        mode_override = "auto"
        selected_model = ""
    system_prompt = (body.get("system_prompt") or "").strip()
    prompt = (body.get("prompt") or "").strip()
    image_data_url = (body.get("image") or "").strip()
    session_id = body.get("session_id")

    if not prompt and not image_data_url:
        return JSONResponse({"ok": False, "error": "Tulis pertanyaan atau unggah gambar terlebih dahulu."}, status_code=400)

    image_payload = None
    if image_data_url:
        try:
            image_payload = save_temp_image(image_data_url)
        except Exception as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    user_display_text = prompt or "(Mengirim gambar untuk dianalisis)"
    api_prompt = prompt or "Tolong jelaskan dan analisis gambar ini secara detail."

    conn = get_db()
    try:
        if session_id:
            sess = conn.execute("SELECT id FROM chat_sessions WHERE id = ? AND user_id = ?", (session_id, user["id"])).fetchone()
            if not sess:
                session_id = None
        if not session_id:
            ts = now_iso()
            title = user_display_text[:50]
            cur = conn.execute(
                "INSERT INTO chat_sessions (user_id, title, model_selected, system_prompt, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (user["id"], title, selected_model or "auto", system_prompt, ts, ts),
            )
            session_id = cur.lastrowid

        db_hist = conn.execute(
            "SELECT role, content FROM chat_messages WHERE session_id = ? ORDER BY id DESC LIMIT 8",
            (session_id,),
        ).fetchall()
        history_rows = list(reversed([dict(r) for r in db_hist]))

        conn.execute(
            "INSERT INTO chat_messages (session_id, role, content, model_label, created_at) VALUES (?, 'user', ?, '', ?)",
            (session_id, user_display_text, now_iso()),
        )
        conn.commit()
    finally:
        conn.close()

    messages = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    for item in history_rows:
        if item.get("role") in ("user", "assistant") and item.get("content"):
            messages.append({"role": item["role"], "content": item["content"]})
    messages.append({"role": "user", "content": api_prompt})

    try:
        result = await generate_hybrid_reply(
            messages,
            requested_model=selected_model,
            mode_override=mode_override,
            image_payload=image_payload,
        )
        label = result["model"]
        if result.get("fallback"):
            label = f"{label} (fallback otomatis)"
        reply_text = result["reply"] or "(Kosong)"

        conn = get_db()
        try:
            ts = now_iso()
            conn.execute(
                "INSERT INTO chat_messages (session_id, role, content, model_label, created_at) VALUES (?, 'assistant', ?, ?, ?)",
                (session_id, reply_text, label, ts),
            )
            conn.execute(
                "UPDATE chat_sessions SET model_selected = ?, system_prompt = ?, updated_at = ? WHERE id = ?",
                (selected_model or "auto", system_prompt, ts, session_id),
            )
            conn.commit()
        finally:
            conn.close()

        return {
            "ok": True,
            "session_id": session_id,
            "model": label,
            "provider": result["provider"],
            "reply": reply_text,
        }
    except Exception as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=502)


@app.post("/v1/chat/completions")
async def openai_compatible_chat(request: Request):
    auth_header = request.headers.get("Authorization", "")
    token = auth_header.removeprefix("Bearer ").strip() if auth_header.startswith("Bearer ") else ""
    if not token:
        return JSONResponse({"error": {"message": "Missing Bearer API key"}}, status_code=401)

    conn = get_db()
    try:
        key_row = conn.execute(
            "SELECT id, model_name, is_active FROM project_keys WHERE api_key = ?",
            (token,),
        ).fetchone()
        if not key_row or not key_row["is_active"]:
            return JSONResponse({"error": {"message": "Invalid or inactive API key"}}, status_code=401)
        conn.execute(
            "UPDATE project_keys SET request_count = request_count + 1, last_used_at = ? WHERE id = ?",
            (now_iso(), key_row["id"]),
        )
        conn.commit()
    finally:
        conn.close()

    body = await request.json()
    messages = body.get("messages") or []
    key_models = parse_model_list(key_row["model_name"])
    req_model = key_models if key_models else (body.get("model") or "").strip()

    try:
        result = await generate_hybrid_reply(messages, requested_model=req_model)
        return {
            "id": f"chatcmpl-{secrets.token_hex(12)}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": result["model"],
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": result["reply"]},
                    "finish_reason": "stop",
                }
            ],
        }
    except Exception as exc:
        return JSONResponse({"error": {"message": str(exc)}}, status_code=502)


@app.get("/v1/models")
async def openai_compatible_models(request: Request):
    cfg = get_ai_config()
    return {
        "object": "list",
        "data": [
            {"id": "auto", "object": "model", "owned_by": APP_NAME},
            {"id": f"gemini:{cfg['gemini_model']}", "object": "model", "owned_by": "google_ai_studio"},
            {"id": f"ollama:{cfg['ollama_model']}", "object": "model", "owned_by": "ollama_vps"},
        ],
    }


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
    selected_models = parse_model_list(body.get("models") or body.get("model_name"))
    notes = (body.get("notes") or "").strip()
    if not project_name:
        return JSONResponse({"ok": False, "error": "Nama proyek wajib diisi."}, status_code=400)
    if not selected_models:
        return JSONResponse({"ok": False, "error": "Pilih minimal 1 model AI untuk API Key ini."}, status_code=400)

    model_stored = ",".join(selected_models)
    api_key = f"tny_{secrets.token_urlsafe(24)}"
    created_at = now_iso()
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO project_keys (user_id, project_name, api_key, model_name, notes, is_active, created_at) "
            "VALUES (?, ?, ?, ?, ?, 1, ?)",
            (user["id"], project_name, api_key, model_stored, notes, created_at),
        )
        conn.commit()
    finally:
        conn.close()

    return {"ok": True, "project_name": project_name, "api_key": api_key, "model_name": model_stored}


@app.patch("/api/keys/{key_id}/toggle")
def api_toggle_key(request: Request, key_id: int):
    user = get_current_user(request)
    if not user:
        return JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
    conn = get_db()
    try:
        row = conn.execute("SELECT id, user_id, is_active FROM project_keys WHERE id = ?", (key_id,)).fetchone()
        if not row:
            return JSONResponse({"ok": False, "error": "API Key tidak ditemukan."}, status_code=404)
        if user["role"] != "superadmin" and row["user_id"] != user["id"]:
            return JSONResponse({"ok": False, "error": "Akses ditolak."}, status_code=403)
        new_status = 0 if row["is_active"] else 1
        conn.execute("UPDATE project_keys SET is_active = ? WHERE id = ?", (new_status, key_id))
        conn.commit()
        return {"ok": True, "id": key_id, "is_active": new_status}
    finally:
        conn.close()


@app.delete("/api/keys/{key_id}")
def api_delete_key(request: Request, key_id: int):
    user = get_current_user(request)
    if not user:
        return JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
    conn = get_db()
    try:
        row = conn.execute("SELECT id, user_id FROM project_keys WHERE id = ?", (key_id,)).fetchone()
        if not row:
            return JSONResponse({"ok": False, "error": "API Key tidak ditemukan."}, status_code=404)
        if user["role"] != "superadmin" and row["user_id"] != user["id"]:
            return JSONResponse({"ok": False, "error": "Akses ditolak."}, status_code=403)
        conn.execute("DELETE FROM project_keys WHERE id = ?", (key_id,))
        conn.commit()
        return {"ok": True}
    finally:
        conn.close()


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