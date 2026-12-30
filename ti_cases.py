"""TEAM INTEL Case Investigation vault (by AKAZATEC).

Separate password-protected case dashboard storage.
Password is stored only as a PBKDF2 hash; case data lives in data/case_vault.json.
"""
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import urllib.request
import urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(HERE, "data")
VAULT_FILE = os.path.join(DATA_DIR, "case_vault.json")
COOKIE = "ti_case"
TTL = 12 * 3600
_lock = threading.Lock()
_attempts = {}


SB_URL = os.environ.get("TI_SUPABASE_URL", "").strip().rstrip("/")
SB_KEY = os.environ.get("TI_SUPABASE_KEY", "").strip()
DB_URL = os.environ.get("TI_DATABASE_URL", "").strip()
if DB_URL.startswith("postgres://"):
    DB_URL = "postgresql://" + DB_URL[len("postgres://"):]


def _db(sql, params=(), fetch=False):
    import psycopg2
    conn = psycopg2.connect(DB_URL, connect_timeout=15)
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                return cur.fetchone() if fetch else None
    finally:
        conn.close()


def _sb(method, path, body=None):
    req = urllib.request.Request(
        SB_URL + "/rest/v1/" + path,
        data=json.dumps(body).encode() if body is not None else None,
        method=method,
        headers=dict({"apikey": SB_KEY,
                 "Content-Type": "application/json",
                 "Prefer": "resolution=merge-duplicates,return=minimal"},
                 **({} if SB_KEY.startswith("sb_") else {"Authorization": "Bearer " + SB_KEY})))
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read()
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Supabase {e.code}: {e.read().decode(errors='replace')[:180]}")


def persistent():
    return bool(DB_URL) or bool(SB_URL and SB_KEY)


def _load():
    if DB_URL:
        try:
            row = _db("select data from ti_case_vault where id=1", fetch=True)
            return row[0] if row else {"auth": None, "cases": []}
        except Exception:
            pass
    if persistent():
        try:
            rows = _sb("GET", "ti_case_vault?id=eq.1&select=data")
            if rows:
                return rows[0]["data"]
            return {"auth": None, "cases": []}
        except Exception:
            pass
    try:
        with open(VAULT_FILE) as f:
            d = json.load(f)
            if isinstance(d, dict):
                return d
    except Exception:
        pass
    return {"auth": None, "cases": []}


def _save(d):
    if DB_URL:
        _db("insert into ti_case_vault(id,data) values(1,%s::jsonb) on conflict(id) do update set data=excluded.data", (json.dumps(d),))
        return
    if persistent():
        _sb("POST", "ti_case_vault", {"id": 1, "data": d})
        return
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = VAULT_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(d, f)
    os.replace(tmp, VAULT_FILE)


def _hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000).hex()


def password_set():
    return bool(_load().get("auth"))


def setup(password):
    if len(password or "") < 6:
        return False, "Password kam se kam 6 character ka rakho"
    with _lock:
        d = _load()
        if d.get("auth"):
            return False, "Case password pehle se set hai"
        salt = secrets.token_hex(16)
        d["auth"] = {"salt": salt, "hash": _hash(password, salt)}
        _save(d)
    return True, ""


def verify(password):
    auth = _load().get("auth")
    if not auth:
        return False
    return hmac.compare_digest(_hash(password or "", auth["salt"]), auth["hash"])


def change(current, new):
    if not verify(current):
        return False, "Current password galat hai"
    if len(new or "") < 6:
        return False, "Naya password kam se kam 6 character ka rakho"
    with _lock:
        d = _load()
        salt = secrets.token_hex(16)
        d["auth"] = {"salt": salt, "hash": _hash(new, salt)}
        _save(d)
    return True, ""


def _secret():
    auth = _load().get("auth") or {}
    return (auth.get("hash") or "no-case-password").encode()


def make_token():
    exp = str(int(time.time()) + TTL)
    sig = hmac.new(_secret(), exp.encode(), hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def valid_token(token):
    try:
        exp, sig = (token or "").split(".", 1)
        if int(exp) < time.time():
            return False
        want = hmac.new(_secret(), exp.encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, want)
    except Exception:
        return False


def rate_limited(ip):
    now = time.time()
    hits = [t for t in _attempts.get(ip, []) if now - t < 900]
    _attempts[ip] = hits
    return len(hits) >= 10


def record_failure(ip):
    _attempts.setdefault(ip, []).append(time.time())


def clear_failures(ip):
    _attempts.pop(ip, None)


def get_cases():
    return _load().get("cases", [])


def save_cases(cases):
    if not isinstance(cases, list) or len(cases) > 500:
        return False
    with _lock:
        d = _load()
        d["cases"] = cases
        _save(d)
    return True

# --- case images ---
import base64
import re as _re
IMG_DIR = os.path.join(DATA_DIR, "case_images")
_IMG_RE = _re.compile(r"^[a-f0-9]{24}\.(jpg|png|webp|gif)$")


def save_image(data_url):
    m = _re.match(r"data:image/(jpeg|jpg|png|webp|gif);base64,([A-Za-z0-9+/=]+)$", data_url or "")
    if not m:
        return None
    raw = base64.b64decode(m.group(2))
    if len(raw) > 4_000_000:
        return None
    ext = {"jpeg": "jpg"}.get(m.group(1), m.group(1))
    name = secrets.token_hex(12) + "." + ext
    if DB_URL:
        _db("insert into ti_case_images(name,data) values(%s,%s) on conflict(name) do update set data=excluded.data", (name, base64.b64encode(raw).decode()))
        return name
    if persistent():
        _sb("POST", "ti_case_images", {"name": name, "data": base64.b64encode(raw).decode()})
        return name
    os.makedirs(IMG_DIR, exist_ok=True)
    with open(os.path.join(IMG_DIR, name), "wb") as f:
        f.write(raw)
    return name


def image_path(name):
    if not _IMG_RE.match(name or ""):
        return None
    p = os.path.join(IMG_DIR, name)
    return p if os.path.exists(p) else None


def image_bytes(name):
    if not _IMG_RE.match(name or ""):
        return None
    if DB_URL:
        try:
            row = _db("select data from ti_case_images where name=%s", (name,), fetch=True)
            return base64.b64decode(row[0]) if row else None
        except Exception:
            return None
    if persistent():
        try:
            rows = _sb("GET", f"ti_case_images?name=eq.{name}&select=data")
            return base64.b64decode(rows[0]["data"]) if rows else None
        except Exception:
            return None
    p = image_path(name)
    if p:
        with open(p, "rb") as f:
            return f.read()
    return None


def delete_image(name):
    if DB_URL and _IMG_RE.match(name or ""):
        try:
            _db("delete from ti_case_images where name=%s", (name,))
        except Exception:
            pass
        return
    if persistent() and _IMG_RE.match(name or ""):
        try:
            _sb("DELETE", f"ti_case_images?name=eq.{name}")
        except Exception:
            pass
        return
    p = image_path(name)
    if p:
        os.remove(p)
