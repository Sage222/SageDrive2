import json, os, time, math, secrets, bcrypt
from pathlib import Path
from functools import wraps
from flask import request, jsonify

DATA_DIR = Path(os.environ.get("DATA_DIR", "/app/data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
USERS_FILE = DATA_DIR / "users.json"
SESSIONS: dict = {}
SESSION_TTL = int(os.environ.get("SESSION_TTL_HOURS", "24")) * 3600
DOWNLOAD_TICKETS: dict = {}
DOWNLOAD_TICKET_TTL = 6 * 3600  # 6 hours so mobile OS download managers can Range-resume large files

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 15 * 60  # 15 minutes (900 seconds)
_UNKNOWN_LOCKOUTS: dict = {}

def _load_users():
    return json.loads(USERS_FILE.read_text()) if USERS_FILE.exists() else {}

def _save_users(u):
    USERS_FILE.write_text(json.dumps(u, indent=2))

def bootstrap_admin():
    if not _load_users():
        u = os.environ.get("ADMIN_USER", "admin")
        p = os.environ.get("ADMIN_PASS", "changeme")
        h = bcrypt.hashpw(p.encode(), bcrypt.gensalt()).decode()
        _save_users({u: {"hash": h, "role": "admin"}})

def login_with_status(username, password):
    """
    Authenticates a user with anti-hammering protection:
    5 incorrect login attempts locks the account for 15 minutes (900s).
    Returns (token, error_msg, http_status, meta_dict).
    """
    uname = (username or "").strip()
    now = time.time()
    users = _load_users()
    user = users.get(uname)

    record = user if user is not None else _UNKNOWN_LOCKOUTS.setdefault(uname or "_anon_", {"failed_attempts": 0, "locked_until": 0})
    locked_until = float(record.get("locked_until", 0) or 0)

    if locked_until > now:
        rem = int(math.ceil(locked_until - now))
        mins = max(1, int(math.ceil(rem / 60)))
        msg = f"Account locked due to {MAX_FAILED_ATTEMPTS} failed login attempts. Try again in {mins} minute{'s' if mins != 1 else ''} ({rem}s)."
        return None, msg, 429, {"locked": True, "retry_after": rem, "attempts_remaining": 0}

    if locked_until > 0 and locked_until <= now:
        record["locked_until"] = 0
        record["failed_attempts"] = 0
        if user is not None:
            _save_users(users)

    if user and bcrypt.checkpw((password or "").encode(), user["hash"].encode()):
        if user.get("failed_attempts") or user.get("locked_until"):
            user["failed_attempts"] = 0
            user["locked_until"] = 0
            _save_users(users)
        token = secrets.token_hex(32)
        SESSIONS[token] = {"username": uname, "role": user["role"], "admin_enabled": False, "expires": now + SESSION_TTL}
        return token, None, 200, {"locked": False, "attempts_remaining": MAX_FAILED_ATTEMPTS}

    fails = int(record.get("failed_attempts", 0) or 0) + 1
    record["failed_attempts"] = fails

    if fails >= MAX_FAILED_ATTEMPTS:
        record["locked_until"] = now + LOCKOUT_SECONDS
        if user is not None:
            _save_users(users)
        msg = f"Account locked for 15 minutes due to {MAX_FAILED_ATTEMPTS} incorrect login attempts."
        return None, msg, 429, {"locked": True, "retry_after": LOCKOUT_SECONDS, "attempts_remaining": 0}

    if user is not None:
        _save_users(users)
    rem_tries = MAX_FAILED_ATTEMPTS - fails
    msg = f"Invalid credentials ({rem_tries} attempt{'s' if rem_tries != 1 else ''} remaining before 15m lockout)"
    return None, msg, 401, {"locked": False, "attempts_remaining": rem_tries}

def login(username, password):
    token, _, _, _ = login_with_status(username, password)
    return token

def logout(token):
    SESSIONS.pop(token, None)
    stale = [k for k, v in list(DOWNLOAD_TICKETS.items()) if v.get("session_token") == token]
    for k in stale:
        DOWNLOAD_TICKETS.pop(k, None)

def get_session(token):
    s = SESSIONS.get(token)
    if s and s["expires"] > time.time():
        return s
    SESSIONS.pop(token, None)
    return None

def create_download_ticket(session_token):
    s = get_session(session_token)
    if not s:
        return None
    now = time.time()
    expired = [k for k, v in list(DOWNLOAD_TICKETS.items()) if v.get("expires", 0) <= now or v.get("session_token") not in SESSIONS]
    for k in expired:
        DOWNLOAD_TICKETS.pop(k, None)
    ticket = secrets.token_urlsafe(32)
    DOWNLOAD_TICKETS[ticket] = {
        "session_token": session_token,
        "expires": min(s["expires"], now + DOWNLOAD_TICKET_TTL),
    }
    return ticket

def resolve_download_ticket(ticket):
    if not ticket:
        return ""
    rec = DOWNLOAD_TICKETS.get(ticket)
    if not rec:
        return ""
    if rec.get("expires", 0) <= time.time():
        DOWNLOAD_TICKETS.pop(ticket, None)
        return ""
    st = rec.get("session_token", "")
    if not get_session(st):
        DOWNLOAD_TICKETS.pop(ticket, None)
        return ""
    return st

VALID_THEMES = {"obsidian", "midnight", "amethyst", "emerald", "ember"}
DEFAULT_THEME = "obsidian"
ADMIN_PIN = os.environ.get("ADMIN_PIN", "0022")

def is_admin_enabled(token):
    s = get_session(token)
    return bool(s and s.get("admin_enabled", False))

def set_admin_mode(token, enabled, pin=""):
    s = get_session(token)
    if not s:
        raise PermissionError("Unauthorised")
    if enabled:
        if str(pin or "").strip() != ADMIN_PIN:
            raise ValueError("Invalid Administrator PIN")
        s["admin_enabled"] = True
    else:
        s["admin_enabled"] = False
    return bool(s["admin_enabled"])

def get_user_theme(username):
    users = _load_users()
    user = users.get((username or "").strip()) or {}
    theme = str(user.get("theme") or DEFAULT_THEME).strip().lower()
    if theme == "dark":
        theme = DEFAULT_THEME
    return theme if theme in VALID_THEMES else DEFAULT_THEME

def set_user_theme(username, theme):
    uname = (username or "").strip()
    clean_theme = str(theme or DEFAULT_THEME).strip().lower()
    if clean_theme not in VALID_THEMES:
        raise ValueError(f"Invalid theme '{theme}'. Choose from: {', '.join(sorted(VALID_THEMES))}")
    users = _load_users()
    if uname not in users:
        raise ValueError("User not found")
    users[uname]["theme"] = clean_theme
    _save_users(users)
    for sess in SESSIONS.values():
        if sess.get("username") == uname:
            sess["theme"] = clean_theme
    return clean_theme

def _extract_request_token():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    if not token:
        token = request.args.get("token", "").strip()
    if not token:
        token = request.cookies.get("sd_token", "")
    if not token and request.method == "GET" and "/download" in (request.path or ""):
        dl_ticket = request.args.get("dl_ticket", "").strip()
        if dl_ticket:
            token = resolve_download_ticket(dl_ticket)
    return token

def require_auth(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        token = _extract_request_token()
        if not get_session(token):
            return jsonify({"error": "Unauthorised"}), 401
        return f(*args, **kwargs)
    return wrapper

def require_admin(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        token = _extract_request_token()
        s = get_session(token)
        if not s:
            return jsonify({"error": "Unauthorised"}), 401
        if not s.get("admin_enabled", False):
            return jsonify({"error": "Read-Only Mode is active. Enable Administrator Functions in Settings (PIN required)."}), 403
        return f(*args, **kwargs)
    return wrapper


