"""TEAM INTEL server (by AKAZATEC).

Based on OSINT Terminal by Rojan Sapkota (MIT License). Serves the dashboard and a thin JSON API over the
tool registry in osint.py.

Routes:
  GET /healthz                   -> public {"ok": true} (Render health check)
  GET|POST /login, GET /logout   -> password login (only when TEAM_INTEL_PASSWORD is set)
  GET /                          -> dashboard (index.html)
  GET /api/tools                 -> registry metadata {tool: {label, accepts, desc}}
  GET /api/run/<tool>?q=...      -> run one tool, return its JSON result
  GET /api/history               -> last 50 queries
  GET /api/stats                 -> tool usage stats
  GET /api/favorites             -> list/add/remove favourites
  GET|POST /api/batch            -> run multiple queries (POST preferred, parallel)
  GET /api/export                -> export history as JSON or CSV
  GET /api/cases                 -> list saved cases
  POST /api/cases/<name>         -> append entry to a case
  GET /api/cases/<name>          -> get full case
  DELETE /api/cases/<name>       -> delete a case
  GET /api/health[?force=1]      -> tool health smoke-test (5-min cache)
"""
import gzip
import hashlib
import hmac
import html
import json
import os
import re
import sys
import threading
import time
import csv
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from io import StringIO
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from collections import defaultdict

import osint
import ti_extra
import ti_cases

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.environ.get("PORT", "8080"))
CASES_DIR = os.path.join(HERE, "cases")
CACHE_DIR = os.path.join(HERE, "data", "cache")
CACHE_TTL = int(os.environ.get("CACHE_TTL", "3600"))  # seconds, default 1 hour

# --- Password auth (TEAM INTEL by AKAZATEC) ---
# Set TEAM_INTEL_PASSWORD to require login. When it is unset/empty, auth is
# disabled for local use only — always set it for any public deployment.
# TEAM_INTEL_SECRET (optional) signs session cookies; when unset, the signing
# key is derived from the password, so changing the password logs everyone out.
AUTH_PASSWORD = os.environ.get("TEAM_INTEL_PASSWORD", "")
AUTH_SECRET = os.environ.get("TEAM_INTEL_SECRET", "")
SESSION_COOKIE = "ti_session"
SESSION_TTL = 7 * 24 * 3600  # 7 days
_login_attempts = defaultdict(list)  # ip -> [failure timestamps]
_login_lock = threading.Lock()
_LOGIN_MAX_FAILURES = 10
_LOGIN_WINDOW = 15 * 60  # 15 minutes


def _auth_enabled():
    return bool(AUTH_PASSWORD)


def _signing_key():
    material = AUTH_SECRET or ("team-intel-session:" + AUTH_PASSWORD)
    return hashlib.sha256(material.encode()).digest()


def _make_session_token():
    exp = int(time.time()) + SESSION_TTL
    sig = hmac.new(_signing_key(), str(exp).encode(), hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def _valid_session_token(token):
    try:
        exp_s, sig = token.split(".", 1)
        exp = int(exp_s)
    except (ValueError, AttributeError):
        return False
    if exp < int(time.time()):
        return False
    expected = hmac.new(_signing_key(), exp_s.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


def _login_page(error=""):
    err = f'<p class="err">{html.escape(error)}</p>' if error else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TEAM INTEL — Login</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:radial-gradient(800px 500px at 85% -10%,rgba(255,46,77,.28),transparent 60%),radial-gradient(700px 500px at -10% 110%,rgba(70,120,255,.22),transparent 60%),#030507;color:#e8edf3;font-family:ui-monospace,Menlo,Consolas,monospace;padding:20px}}
.card{{width:100%;max-width:400px;background:linear-gradient(150deg,rgba(255,255,255,.13),rgba(255,255,255,.04));backdrop-filter:blur(24px) saturate(160%);-webkit-backdrop-filter:blur(24px) saturate(160%);border:1px solid rgba(255,255,255,.28);border-top:3px solid #ff2e4d;border-radius:24px;padding:36px 30px;box-shadow:0 30px 80px rgba(0,0,0,.65),inset 0 1px 0 rgba(255,255,255,.25)}}
.eagle{{font-size:44px;text-align:center}}
h1{{text-align:center;letter-spacing:4px;margin:8px 0 2px;font-size:26px}}
.sub{{text-align:center;color:#93a2b2;font-size:12px;letter-spacing:2px;margin-bottom:24px}}
label{{display:block;font-size:12px;letter-spacing:2px;color:#c8d2df;margin-bottom:8px}}
.row{{display:flex;gap:8px}}
input{{flex:1;background:rgba(3,6,10,.55);border:1px solid rgba(255,255,255,.25);border-radius:14px;color:#fff;padding:12px;font:inherit;min-width:0}}
input:focus{{outline:2px solid #d7263d;border-color:transparent}}
.toggle{{background:#151c24;color:#c8d2df;border:1px solid #2b343f;border-radius:8px;padding:0 14px;cursor:pointer;font:inherit}}
button.login{{width:100%;margin-top:18px;background:#e8edf3;color:#050709;border:0;border-radius:999px;padding:14px;font:inherit;font-weight:700;letter-spacing:3px;cursor:pointer}}
button.login:hover{{background:#fff}}
.err{{background:rgba(215,38,61,.12);border:1px solid #d7263d;color:#ffb3bc;border-radius:8px;padding:10px 12px;font-size:13px}}
.foot{{text-align:center;color:#687586;font-size:11px;margin-top:20px;line-height:1.6}}
</style></head><body>
<form class="card" method="post" action="/login">
<div class="eagle" aria-hidden="true">🦅</div>
<h1>TEAM INTEL</h1>
<div class="sub">BY AKAZATEC · AUTHORIZED ACCESS ONLY</div>
{err}
<label for="password">PASSWORD</label>
<div class="row">
<input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
<button class="toggle" type="button" id="toggle" aria-label="Show password">Show</button>
</div>
<button class="login" type="submit">LOGIN</button>
<div class="foot">Authorized security research, education and defensive investigation only.<br>Based on OSINT Terminal by Rojan Sapkota (MIT License)</div>
</form>
<script>
const p=document.getElementById('password'),t=document.getElementById('toggle');
t.addEventListener('click',()=>{{const show=p.type==='password';p.type=show?'text':'password';t.textContent=show?'Hide':'Show';p.focus();}});
</script>
</body></html>""".encode("utf-8")


def _catalog():
    cat = osint.catalog()
    cat.update(ti_extra.catalog())
    return cat


def _run_tool(tool, query):
    if tool in ti_extra.EXTRA_TOOLS:
        return ti_extra.run(tool, query)
    return osint.run(tool, query)

# Memoized /api/tools payload (catalog never changes while server runs)
_tools_gz: bytes | None = None
_tools_plain: bytes | None = None

def _tools_payload():
    global _tools_gz, _tools_plain
    if _tools_plain is None:
        _tools_plain = json.dumps(_catalog(), default=str).encode()
        _tools_gz = gzip.compress(_tools_plain, compresslevel=6)
    return _tools_plain, _tools_gz

# Indicator (IOC) blocklists — used by /api/threat to check a single IP/URL/hash.
_ioc_lock = threading.Lock()
_ioc_cache = {"ts": 0, "ipbl": set(), "domainbl": set(), "hashbl": set()}
_IOC_TTL = 600  # 10 minutes


# NetAPI threat lists (keyless, CC BY 4.0, https://netapi.com/compromised-ips/ and
# https://netapi.com/compromised-urls/). They replace the abuse.ch Feodo IP list (empty since
# 2026-03) and the URLhaus text export (410 Gone since 2026-10-21).
_NETAPI_IPS = "https://netapi.com/api2/netapi-compromised-ips.txt"
_NETAPI_IPS_CSV = "https://netapi.com/api2/?method=compromised&dataset_type=ip&format=csv"
_NETAPI_DOMAINS = "https://netapi.com/api2/netapi-compromised-domains.txt"
_FEED_UA = {"User-Agent": "TEAM-INTEL/1.0 (AKAZATEC)"}


def _fetch_lines(req, url, timeout=20):
    """Non-comment lines of a list, or None when the download failed (the caller keeps its last copy)."""
    try:
        r = req.get(url, timeout=timeout, headers=_FEED_UA)
        if r.status_code != 200:
            return None
        return [l.strip() for l in r.text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    except Exception:
        return None


def _load_ioc_feeds():
    with _ioc_lock:
        if time.time() - _ioc_cache["ts"] < _IOC_TTL:
            return
        import requests as _req
        lines = _fetch_lines(_req, _NETAPI_IPS)
        ipbl = {l.split()[0] for l in lines} if lines else _ioc_cache["ipbl"]
        lines = _fetch_lines(_req, _NETAPI_DOMAINS)
        domainbl = {l.lower().rstrip(".") for l in lines} if lines else _ioc_cache["domainbl"]
        hashbl = set()
        try:
            r = _req.get("https://bazaar.abuse.ch/export/txt/sha256/recent/",
                         timeout=10, headers={"User-Agent": "TEAM-INTEL/1.0 (AKAZATEC)"})
            for line in r.text.splitlines():
                line = line.strip()
                if line and not line.startswith("#") and len(line) == 64:
                    hashbl.add(line.lower())
        except Exception:
            pass
        _ioc_cache.update({"ts": time.time(), "ipbl": ipbl, "domainbl": domainbl, "hashbl": hashbl})


def _query_host(q):
    """Host name of a query that is a URL or a bare host name, else ''."""
    q = q.strip()
    host = urlparse(q if "://" in q else "http://" + q).hostname or ""
    host = host.lower().rstrip(".")
    return host if "." in host and not re.fullmatch(r"[0-9.]+|[0-9a-f:]+", host) else ""


def _listed_domain(host, domains):
    """The listed domain that matches host itself or one of its parent domains, else None."""
    labels = host.split(".")
    for i in range(len(labels) - 1):
        cand = ".".join(labels[i:])
        if cand in domains:
            return cand
    return None


# Result cache helpers
def _cache_key(tool, q):
    return hashlib.md5(f"{tool}|{q}".encode()).hexdigest()


def _cache_get(tool, q):
    os.makedirs(CACHE_DIR, exist_ok=True)
    p = os.path.join(CACHE_DIR, _cache_key(tool, q) + ".json")
    if not os.path.exists(p):
        return None
    try:
        with open(p) as f:
            entry = json.load(f)
        if time.time() - entry["ts"] > CACHE_TTL:
            os.remove(p)
            return None
        return entry["result"]
    except Exception:
        return None


def _cache_set(tool, q, result):
    os.makedirs(CACHE_DIR, exist_ok=True)
    p = os.path.join(CACHE_DIR, _cache_key(tool, q) + ".json")
    try:
        with open(p, "w") as f:
            json.dump({"ts": time.time(), "tool": tool, "query": q, "result": result}, f)
    except Exception:
        pass

# Global state: search history + stats (persisted to disk)
DATA_DIR = os.path.join(HERE, "data")
HISTORY_FILE = os.path.join(DATA_DIR, "history.json")
STATS_FILE = os.path.join(DATA_DIR, "stats.json")
FAVS_FILE = os.path.join(DATA_DIR, "favorites.json")

_history = []  # {query, tool, time, result_keys}
_stats = defaultdict(lambda: {"count": 0, "total_ms": 0})  # tool -> {count, total_ms}
_favorites = set()  # tool names
_persist_lock = threading.Lock()

def _load_persist():
    """Load history, stats, and favorites from disk on startup."""
    global _history, _stats, _favorites
    os.makedirs(DATA_DIR, exist_ok=True)
    try:
        if os.path.exists(HISTORY_FILE):
            with open(HISTORY_FILE) as f:
                _history = json.load(f)[-500:]  # keep the last 500 entries, not the whole log
    except Exception:
        pass
    try:
        if os.path.exists(STATS_FILE):
            with open(STATS_FILE) as f:
                _stats.update(json.load(f))
    except Exception:
        pass
    try:
        if os.path.exists(FAVS_FILE):
            with open(FAVS_FILE) as f:
                _favorites.update(json.load(f))
    except Exception:
        pass


def _save_history():
    """Persist history to disk."""
    with _persist_lock:
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            with open(HISTORY_FILE, "w") as f:
                json.dump(_history[-500:], f)
        except Exception:
            pass


def _save_stats():
    """Persist stats to disk."""
    with _persist_lock:
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            with open(STATS_FILE, "w") as f:
                json.dump(dict(_stats), f)
        except Exception:
            pass


def _save_favs():
    """Persist favorites to disk."""
    with _persist_lock:
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            with open(FAVS_FILE, "w") as f:
                json.dump(list(_favorites), f)
        except Exception:
            pass

# Health cache
_health_cache = {"ts": 0, "data": {}}
_HEALTH_TTL = 300  # 5 minutes

# C2 map feed — Feodo C2 IPs geo-resolved for the globe, refreshed every 30 min.
# Kept separate from the IOC blocklists above; both once shared a name and clobbered
# each other's cache shape.
_c2_cache = {"ts": 0, "data": []}
_C2_TTL = 1800

def _load_c2_feed():
    """Globe points: the most recent of the IPs that attacked NetAPI's honeypot sensors in the last 48 hours."""
    global _c2_cache
    if time.time() - _c2_cache["ts"] < _C2_TTL:
        return _c2_cache["data"]
    try:
        req = urllib.request.Request(_NETAPI_IPS_CSV, headers={"User-Agent": "team-intel/1.0"})
        with urllib.request.urlopen(req, timeout=20) as r:
            rows = list(csv.DictReader(StringIO(r.read().decode("utf-8", "replace"))))
        rows = [e for e in rows if e.get("ip") and ":" not in e["ip"]]
        # ISO 8601 UTC strings sort by time; ip-api batch takes at most 100 addresses per call
        online = sorted(rows, key=lambda e: e.get("last_seen", ""), reverse=True)[:100]
        ips = [e["ip"] for e in online]
        geo_map = {}
        try:
            gdata = json.loads(urllib.request.urlopen(
                urllib.request.Request("http://ip-api.com/batch?fields=query,lat,lon,country,isp",
                    data=json.dumps(ips).encode(),
                    headers={"Content-Type": "application/json", "User-Agent": "team-intel/1.0"},
                    method="POST"), timeout=8).read())
            geo_map = {g["query"]: g for g in gdata if g.get("lat")}
        except Exception:
            pass
        points = []
        for e in online:
            ip = e["ip"]
            g = geo_map.get(ip, {})
            if not g.get("lat"):
                continue
            points.append({"ip": ip, "lat": g["lat"], "lng": g["lon"],
                           "country": g.get("country", e.get("country") or "?"),
                           "malware": e.get("top_threat") or "attack",
                           "port": None, "last_seen": e.get("last_seen")})
        if not points:
            return _c2_cache["data"]
        _c2_cache = {"ts": time.time(), "data": points}
        return points
    except Exception:
        return _c2_cache["data"]

# Health fixtures — known-good inputs per type
_FIXTURES = {
    "domain": "cloudflare.com",
    "ip": "8.8.8.8",
    "email": "test@example.com",
    "username": "torvalds",
    "asn": "AS13335",
    "url": "https://cloudflare.com",
    "coords": "51.5,-0.1",
    "cve": "CVE-2021-44228",
    "hash": "d41d8cd98f00b204e9800998ecf8427e",
    "package": "requests",
    "orgname": "Cloudflare",
}


def _safe_case_name(name):
    """Strip path traversal chars from case name."""
    return re.sub(r'[^a-zA-Z0-9_\- ]', '_', name)[:80]


def _case_path(name):
    os.makedirs(CASES_DIR, exist_ok=True)
    return os.path.join(CASES_DIR, _safe_case_name(name) + ".json")


def _run_health_check(force=False):
    global _health_cache
    if not force and time.time() - _health_cache["ts"] < _HEALTH_TTL:
        return _health_cache["data"]

    catalog = _catalog()
    results = {}

    def check(tool, meta):
        fixture_type = next((t for t in meta.get("accepts", []) if t in _FIXTURES), None)
        if not fixture_type:
            return tool, {"ok": None, "ms": None, "note": "no fixture"}
        q = _FIXTURES[fixture_type]
        t0 = time.time()
        try:
            res = _run_tool(tool, q)
            ms = int((time.time() - t0) * 1000)
            ok = "error" not in res and "note" not in res  # note = key missing
            return tool, {"ok": ok, "ms": ms, "error": res.get("error") or res.get("note")}
        except Exception as e:
            ms = int((time.time() - t0) * 1000)
            return tool, {"ok": False, "ms": ms, "error": str(e)}

    with ThreadPoolExecutor(max_workers=16) as ex:
        futs = {ex.submit(check, tool, meta): tool for tool, meta in catalog.items()}
        for fut in as_completed(futs):
            tool, result = fut.result()
            results[tool] = result

    _health_cache = {"ts": time.time(), "data": results}
    return results


class Handler(BaseHTTPRequestHandler):
    # HTTP/1.1 keep-alive: required behind Render's proxy, where HTTP/1.0
    # responses to POST requests can hang. Every response sets Content-Length.
    protocol_version = "HTTP/1.1"

    def _accepts_gz(self):
        return "gzip" in self.headers.get("Accept-Encoding", "")

    def _json(self, obj, code=200):
        plain = json.dumps(obj, default=str).encode("utf-8")
        if self._accepts_gz() and len(plain) > 512:
            body = gzip.compress(plain, compresslevel=6)
            enc = "gzip"
        else:
            body, enc = plain, None
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if enc:
            self.send_header("Content-Encoding", enc)
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length) if length else b""

    # --- auth helpers ---
    def _client_ip(self):
        forwarded = self.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return self.client_address[0] if self.client_address else "unknown"

    def _is_https(self):
        return self.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower() == "https"

    def _cookie_value(self, name):
        for part in self.headers.get("Cookie", "").split(";"):
            key, _, value = part.strip().partition("=")
            if key == name:
                return value
        return ""

    def _is_authed(self):
        if not _auth_enabled():
            return True
        return _valid_session_token(self._cookie_value(SESSION_COOKIE))

    def _session_cookie_header(self, value, max_age):
        parts = [f"{SESSION_COOKIE}={value}", "Path=/", f"Max-Age={max_age}",
                 "HttpOnly", "SameSite=Lax"]
        if self._is_https():
            parts.append("Secure")
        return "; ".join(parts)

    def _redirect(self, location, extra_headers=None):
        self.send_response(303)
        self.send_header("Location", location)
        for key, value in (extra_headers or []):
            self.send_header(key, value)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send_login(self, error="", code=200):
        body = _login_page(error)
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _require_auth(self, path):
        """Return True when the request may continue; otherwise respond and return False."""
        if self._is_authed():
            return True
        if path.startswith("/api/"):
            self._json({"error": "unauthorized", "login": "/login"}, 401)
        else:
            self._redirect("/login")
        return False

    def _handle_login_post(self):
        if not _auth_enabled():
            self._redirect("/")
            return
        ip = self._client_ip()
        now = time.time()
        with _login_lock:
            attempts = [t for t in _login_attempts[ip] if now - t < _LOGIN_WINDOW]
            _login_attempts[ip] = attempts
            locked = len(attempts) >= _LOGIN_MAX_FAILURES
        if locked:
            self._send_login("Too many failed attempts. Try again in 15 minutes.", 429)
            return
        form = parse_qs(self._read_body().decode("utf-8", "replace"))
        supplied = form.get("password", [""])[0]
        if hmac.compare_digest(supplied, AUTH_PASSWORD):
            with _login_lock:
                _login_attempts.pop(ip, None)
            cookie = self._session_cookie_header(_make_session_token(), SESSION_TTL)
            self._redirect("/?welcome=1", [("Set-Cookie", cookie)])
            return
        with _login_lock:
            _login_attempts[ip].append(now)
        time.sleep(0.5)  # slow down password guessing
        self._send_login("Wrong password. Try again.", 401)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/healthz":
            self._json({"ok": True})
            return

        if path == "/login":
            if self._is_authed():
                self._redirect("/")
            else:
                self._send_login()
            return

        if path == "/logout":
            cookie = self._session_cookie_header("", 0)
            self._redirect("/login", [("Set-Cookie", cookie)])
            return

        if not self._require_auth(path):
            return

        if path in ("/", "/index.html"):
            try:
                with open(os.path.join(HERE, "index.html"), "rb") as f:
                    raw = f.read()
            except OSError:
                self.send_error(500, "index.html missing")
                return
            etag = f'"{hashlib.md5(raw).hexdigest()}"'
            if self.headers.get("If-None-Match") == etag:
                self.send_response(304)
                self.end_headers()
                return
            body = gzip.compress(raw, compresslevel=6) if self._accepts_gz() else raw
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("ETag", etag)
            self.send_header("Content-Length", str(len(body)))
            if body is not raw:
                self.send_header("Content-Encoding", "gzip")
            self.end_headers()
            self.wfile.write(body)
            return

        if path in ("/ti-glass.css", "/ti-glass.js"):
            fname = path.lstrip("/")
            try:
                with open(os.path.join(HERE, fname), "rb") as f:
                    raw = f.read()
            except OSError:
                self.send_error(404, "not found")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/css; charset=utf-8" if fname.endswith(".css") else "application/javascript; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        if path in ("/cases", "/cases.html"):
            try:
                with open(os.path.join(HERE, "cases.html"), "rb") as f:
                    raw = f.read()
            except OSError:
                self.send_error(500, "cases.html missing")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        if path == "/api/casevault/data":
            if not ti_cases.valid_token(self._cookie_value(ti_cases.COOKIE)):
                self._json({"error": "case password required"}, 401)
                return
            self._json({"cases": ti_cases.get_cases()})
            return

        if path.startswith("/api/casevault/image/"):
            if not ti_cases.valid_token(self._cookie_value(ti_cases.COOKIE)):
                self._json({"error": "case password required"}, 401); return
            name = path.rsplit("/", 1)[-1]
            raw = ti_cases.image_bytes(name)
            if not raw:
                self.send_error(404); return
            ext = name.rsplit(".", 1)[-1]
            self.send_response(200)
            self.send_header("Content-Type", "image/jpeg" if ext == "jpg" else f"image/{ext}")
            self.send_header("Cache-Control", "private, max-age=3600")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers(); self.wfile.write(raw)
            return

        if path == "/api/geocode":
            place = qs.get("q", [""])[0].strip()
            hit = ti_extra.geocode_place(place)
            self._json(hit or {"error": "place not found", "query": place},
                       200 if hit else 404)
            return

        if path == "/api/locate-ip":
            hit = ti_extra.locate_ip(qs.get("ip", [""])[0])
            self._json(hit or {"error": "ip location not found"},
                       200 if hit else 404)
            return

        if path == "/api/tools":
            plain, gz = _tools_payload()
            body = gz if self._accepts_gz() else plain
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "public, max-age=3600")
            self.send_header("Content-Length", str(len(body)))
            if body is gz:
                self.send_header("Content-Encoding", "gzip")
            self.end_headers()
            self.wfile.write(body)
            return

        if path.startswith("/api/run/"):
            tool = path[len("/api/run/"):]
            q = qs.get("q", [""])[0].strip()
            if not q:
                self._json({"error": "missing ?q="}, 400)
                return
            cached = _cache_get(tool, q)
            if cached is not None:
                cached["__cached"] = True
                self._json(cached)
                return
            t0 = time.time()
            result = _run_tool(tool, q)
            ms = int((time.time() - t0) * 1000)
            _stats[tool]["count"] += 1
            _stats[tool]["total_ms"] += ms
            _history.append({"tool": tool, "query": q[:100], "time": time.time(), "ms": ms})
            del _history[:-100]
            _save_history(); _save_stats()  # persist
            result["__ms"] = ms
            _cache_set(tool, q, result)
            self._json(result)
            return

        if path == "/api/history":
            self._json({"history": _history[-50:]})
            return

        if path == "/api/stats":
            stats = {
                tool: {
                    "count": data["count"],
                    "avg_ms": data["total_ms"] // max(1, data["count"]),
                    "total_ms": data["total_ms"]
                }
                for tool, data in _stats.items()
            }
            sorted_stats = sorted(stats.items(), key=lambda x: x[1]["count"], reverse=True)
            self._json({"stats": {k: v for k, v in sorted_stats[:20]}})
            return

        if path == "/api/favorites":
            action = qs.get("action", [""])[0]
            tool = qs.get("tool", [""])[0]
            if action == "add" and tool:
                _favorites.add(tool)
            elif action == "remove" and tool:
                _favorites.discard(tool)
            if action:
                _save_favs()  # persist on change
            self._json({"favorites": list(_favorites)})
            return

        if path == "/api/batch":
            queries_param = qs.get("queries", [""])[0]
            if not queries_param:
                self._json({"error": "missing ?queries=json_array"}, 400)
                return
            try:
                queries = json.loads(queries_param)
                results = self._run_batch(queries)
                self._json({"results": results})
            except json.JSONDecodeError:
                self._json({"error": "invalid JSON"}, 400)
            return

        if path == "/api/export":
            fmt = qs.get("format", ["json"])[0]
            if fmt == "csv":
                out = StringIO()
                w = csv.writer(out)
                w.writerow(["Tool", "Query", "Time", "Duration (ms)"])
                for h in _history[-100:]:
                    w.writerow([h["tool"], h["query"], h["time"], h["ms"]])
                body = out.getvalue().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/csv")
                self.send_header("Content-Disposition", 'attachment; filename="osint-history.csv"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self._json({"history": _history[-100:]})
            return

        # --- cases ---
        if path == "/api/cases":
            os.makedirs(CASES_DIR, exist_ok=True)
            cases = []
            for f in os.listdir(CASES_DIR):
                if not f.endswith(".json"):
                    continue
                fp = os.path.join(CASES_DIR, f)
                try:
                    with open(fp) as fh:
                        d = json.load(fh)
                    cases.append({
                        "name": d.get("name", f[:-5]),
                        "query_count": len(d.get("entries", [])),
                        "last_saved": d["entries"][-1]["saved_at"] if d.get("entries") else None,
                    })
                except Exception:
                    pass
            self._json({"cases": cases})
            return

        if path.startswith("/api/cases/"):
            name = path[len("/api/cases/"):]
            fp = _case_path(name)
            if not os.path.exists(fp):
                self._json({"error": "case not found"}, 404)
                return
            with open(fp) as fh:
                self._json(json.load(fh))
            return

        # --- threat intel ---
        if path == "/api/threat":
            q = qs.get("q", [""])[0].strip()
            if not q:
                self._json({"error": "missing ?q="}, 400)
                return
            _load_ioc_feeds()
            hits = []
            if q in _ioc_cache["ipbl"]:
                hits.append({"feed": "NetAPI honeypot attackers (last 48 h)", "type": "ip", "severity": "high"})
            host = _query_host(q)
            listed = _listed_domain(host, _ioc_cache["domainbl"]) if host else None
            if listed:
                hits.append({"feed": "NetAPI malware and phishing domains", "type": "domain",
                             "severity": "high", "matched": listed})
            if q.lower() in _ioc_cache["hashbl"]:
                hits.append({"feed": "MalwareBazaar SHA256", "type": "hash", "severity": "high"})
            self._json({"query": q, "hits": hits,
                        "feeds_loaded": bool(_ioc_cache["ts"]),
                        "checked_at": _ioc_cache["ts"]})
            return

        # --- result cache ---
        if path == "/api/cache/stats":
            os.makedirs(CACHE_DIR, exist_ok=True)
            files = [f for f in os.listdir(CACHE_DIR) if f.endswith(".json")]
            total_size = sum(os.path.getsize(os.path.join(CACHE_DIR, f)) for f in files)
            self._json({"entries": len(files), "size_kb": total_size // 1024, "ttl_s": CACHE_TTL})
            return

        if path == "/api/cache/clear":
            os.makedirs(CACHE_DIR, exist_ok=True)
            cleared = 0
            for f in os.listdir(CACHE_DIR):
                if f.endswith(".json"):
                    try:
                        os.remove(os.path.join(CACHE_DIR, f))
                        cleared += 1
                    except Exception:
                        pass
            self._json({"ok": True, "cleared": cleared})
            return

        # --- threat feed (proxied to avoid browser CORS) ---
        if path == "/api/threat-feed":
            points = _load_c2_feed()
            self._json({"count": len(points), "points": points})
            return

        # --- health ---
        if path == "/api/health":
            force = qs.get("force", [""])[0] == "1"
            data = _run_health_check(force=force)
            total = len(data)
            healthy = sum(1 for v in data.values() if v.get("ok") is True)
            self._json({"checked_at": _health_cache["ts"], "healthy": healthy,
                        "total": total, "results": data})
            return

        self.send_error(404)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/login":
            self._handle_login_post()
            return

        if not self._require_auth(path):
            return

        if path.startswith("/api/casevault/"):
            try:
                body = json.loads(self._read_body() or b"{}")
            except Exception:
                body = {}
            action = path.rsplit("/", 1)[-1]
            ip = self._client_ip()
            unlocked = ti_cases.valid_token(self._cookie_value(ti_cases.COOKIE))
            if action == "status":
                self._json({"password_set": ti_cases.password_set(), "unlocked": unlocked, "persistent": ti_cases.persistent()})
                return
            if action == "lock":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Set-Cookie", f"{ti_cases.COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
                body_b = b'{"ok": true}'
                self.send_header("Content-Length", str(len(body_b)))
                self.end_headers(); self.wfile.write(body_b)
                return
            if action in ("setup", "unlock"):
                if ti_cases.rate_limited(ip):
                    self._json({"error": "Bahut galat try ho gaye. 15 minute baad try karo."}, 429); return
                if action == "setup":
                    try:
                        ok, err = ti_cases.setup(body.get("password", ""))
                    except Exception as e:
                        self._json({"error": "Database save fail: " + str(e)[:200]}, 500); return
                else:
                    ok = ti_cases.verify(body.get("password", ""))
                    err = "Case password galat hai"
                if not ok:
                    ti_cases.record_failure(ip); time.sleep(0.5)
                    self._json({"error": err}, 401); return
                ti_cases.clear_failures(ip)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                cookie = f"{ti_cases.COOKIE}={ti_cases.make_token()}; Path=/; Max-Age={ti_cases.TTL}; HttpOnly; SameSite=Lax"
                if self._is_https(): cookie += "; Secure"
                self.send_header("Set-Cookie", cookie)
                body_b = b'{"ok": true}'
                self.send_header("Content-Length", str(len(body_b)))
                self.end_headers(); self.wfile.write(body_b)
                return
            if not unlocked:
                self._json({"error": "case password required"}, 401); return
            if action == "change":
                ok, err = ti_cases.change(body.get("current", ""), body.get("new", ""))
                self._json({"ok": ok} if ok else {"error": err}, 200 if ok else 400); return
            if action == "upload-image":
                name = ti_cases.save_image(body.get("data_url", ""))
                self._json({"ok": True, "image": name} if name else {"error": "image sahi nahi hai ya 4MB se badi hai"}, 200 if name else 400); return
            if action == "delete-image":
                ti_cases.delete_image(body.get("image", ""))
                self._json({"ok": True}); return
            if action == "data":
                ok = ti_cases.save_cases(body.get("cases", []))
                self._json({"ok": ok} if ok else {"error": "invalid cases"}, 200 if ok else 400); return
            self._json({"error": "unknown action"}, 404); return

        if path == "/api/batch":
            try:
                body = json.loads(self._read_body())
                queries = body.get("queries", [])
                results = self._run_batch(queries)
                self._json({"results": results})
            except (json.JSONDecodeError, Exception) as e:
                self._json({"error": str(e)}, 400)
            return

        if path.startswith("/api/cases/"):
            name = path[len("/api/cases/"):]
            fp = _case_path(name)
            try:
                entry = json.loads(self._read_body())
                entry["saved_at"] = int(time.time())
                if os.path.exists(fp):
                    with open(fp) as fh:
                        case = json.load(fh)
                else:
                    case = {"name": name, "entries": []}
                case["entries"].append(entry)
                with open(fp, "w") as fh:
                    json.dump(case, fh)
                self._json({"ok": True, "count": len(case["entries"])})
            except Exception as e:
                self._json({"error": str(e)}, 400)
            return

        self.send_error(404)

    def do_DELETE(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if not self._require_auth(path):
            return

        if path == "/api/history":
            global _history
            _history = []
            _save_history()  # persist empty state
            self._json({"ok": True})
            return

        if path.startswith("/api/cases/"):
            name = path[len("/api/cases/"):]
            fp = _case_path(name)
            if os.path.exists(fp):
                os.remove(fp)
                self._json({"ok": True})
            else:
                self._json({"error": "case not found"}, 404)
            return

        self.send_error(404)

    def _run_batch(self, queries):
        results = []

        def _one(item):
            if "tool" not in item or "query" not in item:
                return None
            t0 = time.time()
            res = _run_tool(item["tool"], item["query"])
            ms = int((time.time() - t0) * 1000)
            _stats[item["tool"]]["count"] += 1
            _stats[item["tool"]]["total_ms"] += ms
            return {"tool": item["tool"], "query": item["query"], "result": res, "ms": ms}

        with ThreadPoolExecutor(max_workers=32) as ex:
            futs = [ex.submit(_one, item) for item in queries]
            for fut in as_completed(futs):
                r = fut.result()
                if r:
                    results.append(r)
        _save_stats()  # persist after batch
        return results

    def log_message(self, *args):  # silence default request logging; print(args) to debug
        pass


def main():
    if "--selftest" in sys.argv:
        cat = _catalog()
        assert len(cat) >= 10, f"expected 10+ tools, got {len(cat)}"
        assert osint.run("nope", "x") == {"error": "unknown tool: nope"}
        print(f"SELFTEST OK ({len(cat)} tools registered)")
        return
    os.makedirs(CASES_DIR, exist_ok=True)
    _load_persist()
    auth_state = "password login ON" if _auth_enabled() else "password login OFF (local use only)"
    print(f"TEAM INTEL by AKAZATEC on http://localhost:{PORT}  ({len(_catalog())} tools, {auth_state})", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
