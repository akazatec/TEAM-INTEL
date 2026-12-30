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

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(HERE, "data")
VAULT_FILE = os.path.join(DATA_DIR, "case_vault.json")
COOKIE = "ti_case"
TTL = 12 * 3600
_lock = threading.Lock()
_attempts = {}


def _load():
    try:
        with open(VAULT_FILE) as f:
            d = json.load(f)
            if isinstance(d, dict):
                return d
    except Exception:
        pass
    return {"auth": None, "cases": []}


def _save(d):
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
    os.makedirs(IMG_DIR, exist_ok=True)
    with open(os.path.join(IMG_DIR, name), "wb") as f:
        f.write(raw)
    return name


def image_path(name):
    if not _IMG_RE.match(name or ""):
        return None
    p = os.path.join(IMG_DIR, name)
    return p if os.path.exists(p) else None


def delete_image(name):
    p = image_path(name)
    if p:
        os.remove(p)
