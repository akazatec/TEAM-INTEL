"""TEAM INTEL tool functions, part 2 of 6.

TEAM INTEL by AKAZATEC. Based on OSINT Terminal by Rojan Sapkota
(MIT License; see LICENSE). Split into modules so each file stays
small and readable; tool order and behaviour are unchanged.
"""

from .common import *  # noqa: F401,F403
from .tools_01 import *  # noqa: F401,F403

def tool_domainage(q):
    r = _get(f"https://rdap.org/domain/{_host(q)}", allow_redirects=True)
    if r.status_code != 200:
        return {"domain": q, "error": f"RDAP {r.status_code}"}
    events = {e.get("eventAction"): e.get("eventDate")
              for e in r.json().get("events", [])}
    reg = events.get("registration")
    age_days = None
    if reg:
        try:
            d = datetime.datetime.fromisoformat(reg.replace("Z", "+00:00"))
            now = datetime.datetime.now(datetime.timezone.utc)
            age_days = (now - d).days
        except Exception:
            pass
    return {"domain": _host(q), "registered": reg, "expires": events.get("expiration"),
            "age_days": age_days,
            "age_years": round(age_days / 365.25, 2) if age_days is not None else None,
            "young_domain": age_days is not None and age_days < 90,
            "note": "Domains registered < 90 days ago are a common phishing signal."}


# 78. Luhn check — validate any number's Luhn checksum (offline)
def tool_luhn(q):
    digits = [int(c) for c in re.sub(r"\D", "", q)]
    if not digits:
        return {"input": q, "error": "no digits"}
    chk = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        chk += d
    return {"input": q, "digits": len(digits), "luhn_valid": chk % 10 == 0,
            "note": "Luhn validates card/IMEI checksums — not that the number is issued."}


# ---------------------------------------------------------------------------
# Extended batch 5: package registries, more crypto/git/social, offline utils.
# All keyless.
# ---------------------------------------------------------------------------

# 79. PyPI — package metadata, latest version, project links (keyless)
def tool_pypi(q):
    r = _get(f"https://pypi.org/pypi/{q}/json")
    if r.status_code != 200:
        return {"package": q, "found": False}
    info = r.json().get("info", {})
    urls = info.get("project_urls") or {}
    return {"package": info.get("name"), "found": True,
            "version": info.get("version"), "summary": info.get("summary"),
            "author": info.get("author") or info.get("author_email"),
            "license": info.get("license"), "home_page": info.get("home_page"),
            "requires_python": info.get("requires_python"),
            "project_urls": urls, "pypi": f"https://pypi.org/project/{q}/"}


# 80. crates.io — Rust crate stats (keyless; UA required, already set)
def tool_crates(q):
    r = _get(f"https://crates.io/api/v1/crates/{q}")
    if r.status_code != 200:
        return {"crate": q, "found": False}
    c = r.json().get("crate", {})
    return {"crate": c.get("name"), "found": True,
            "max_version": c.get("max_stable_version") or c.get("max_version"),
            "downloads": c.get("downloads"),
            "recent_downloads": c.get("recent_downloads"),
            "description": c.get("description"), "repository": c.get("repository"),
            "homepage": c.get("homepage"), "created": c.get("created_at"),
            "url": f"https://crates.io/crates/{q}"}


# 81. RubyGems — gem stats (keyless)
def tool_rubygems(q):
    r = _get(f"https://rubygems.org/api/v1/gems/{q}.json")
    if r.status_code != 200:
        return {"gem": q, "found": False}
    d = r.json()
    return {"gem": d.get("name"), "found": True, "version": d.get("version"),
            "downloads": d.get("downloads"), "info": d.get("info"),
            "authors": d.get("authors"), "homepage": d.get("homepage_uri"),
            "source": d.get("source_code_uri"),
            "url": f"https://rubygems.org/gems/{q}"}


# 82. Packagist — PHP/Composer package stats (keyless)
def tool_packagist(q):
    if "/" not in q:
        return {"package": q, "error": "expected vendor/package"}
    r = _get(f"https://packagist.org/packages/{q}.json")
    if r.status_code != 200:
        return {"package": q, "found": False}
    p = r.json().get("package", {})
    return {"package": p.get("name"), "found": True,
            "description": p.get("description"),
            "downloads": (p.get("downloads") or {}).get("total"),
            "stars": p.get("github_stars"), "repository": p.get("repository"),
            "language": p.get("language"), "url": f"https://packagist.org/packages/{q}"}


# 83. Mempool.space — Bitcoin address stats (keyless Esplora)
def tool_btcaddr(q):
    addr = q.strip()
    if not re.match(r"^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}$", addr):
        return {"address": addr, "error": "not a Bitcoin address"}
    r = _get(f"https://blockchain.info/rawaddr/{addr}", params={"limit": 0})
    if r.status_code != 200:
        return {"address": addr, "error": f"blockchain.info {r.status_code}"}
    d = r.json()
    bal = d.get("final_balance", 0)
    return {"address": addr,
            "balance_sat": bal,
            "balance_btc": round(bal / 1e8, 8),
            "received_btc": round(d.get("total_received", 0) / 1e8, 8),
            "tx_count": d.get("n_tx"),
            "explorer": f"https://mempool.space/address/{addr}"}


# 84. GitHub repo — stars, language, license, activity (keyless, 60/hr)
def tool_ghrepo(q):
    slug = q.replace("https://github.com/", "").strip("/")
    if slug.count("/") < 1:
        return {"repo": q, "error": "expected owner/repo"}
    owner, name = slug.split("/")[:2]
    r = _get(f"https://api.github.com/repos/{owner}/{name}")
    if r.status_code != 200:
        return {"repo": slug, "error": f"GitHub {r.status_code}"}
    d = r.json()
    langs = {}
    try:
        langs = _get(d["languages_url"]).json()
    except Exception:
        pass
    return {"repo": d.get("full_name"), "description": d.get("description"),
            "stars": d.get("stargazers_count"), "forks": d.get("forks_count"),
            "open_issues": d.get("open_issues_count"),
            "language": d.get("language"), "languages": list(langs.keys()),
            "license": (d.get("license") or {}).get("spdx_id"),
            "created": d.get("created_at"), "pushed": d.get("pushed_at"),
            "archived": d.get("archived"), "topics": d.get("topics", []),
            "homepage": d.get("homepage"), "url": d.get("html_url")}


# 85. GitHub gists — public gists for a user (keyless, 60/hr)
def tool_ghgists(q):
    r = _get(f"https://api.github.com/users/{q}/gists", params={"per_page": 30})
    if r.status_code != 200:
        return {"username": q, "error": f"GitHub {r.status_code}"}
    gists = [{"id": g.get("id"), "description": g.get("description"),
              "files": list((g.get("files") or {}).keys()),
              "created": g.get("created_at"), "url": g.get("html_url")}
             for g in r.json()]
    return {"username": q, "gist_count": len(gists), "gists": gists}


# 86. GitHub org — public org profile + member count (keyless)
def tool_ghorg(q):
    r = _get(f"https://api.github.com/orgs/{q}")
    if r.status_code != 200:
        return {"org": q, "error": f"GitHub {r.status_code} (or not an org)"}
    d = r.json()
    return {"org": d.get("login"), "name": d.get("name"),
            "description": d.get("description"), "blog": d.get("blog"),
            "location": d.get("location"), "email": d.get("email"),
            "public_repos": d.get("public_repos"), "followers": d.get("followers"),
            "created": d.get("created_at"), "twitter": d.get("twitter_username"),
            "url": d.get("html_url")}


# 87. Mastodon — resolve @user@instance via WebFinger + public profile (keyless)
def tool_mastodon(q):
    h = q.lstrip("@")
    if "@" not in h:
        return {"input": q, "error": "expected user@instance"}
    user, _, instance = h.partition("@")
    try:
        wf = _get(f"https://{instance}/.well-known/webfinger",
                  params={"resource": f"acct:{user}@{instance}"}).json()
    except Exception as e:
        return {"account": h, "error": f"webfinger failed: {e}"}
    actor = next((l["href"] for l in wf.get("links", [])
                  if l.get("rel") == "self"), None)
    out = {"account": h, "webfinger_ok": True, "actor_url": actor}
    if actor:
        try:
            a = _get(actor, headers={"Accept": "application/activity+json"}).json()
            out.update({"name": a.get("name"), "summary": a.get("summary"),
                        "followers_url": a.get("followers"),
                        "url": a.get("url")})
        except Exception:
            pass
    return out


# 88. NPM package — version, deps, maintainers (keyless; complements npm-author)
def tool_npmpkg(q):
    r = _get(f"https://registry.npmjs.org/{urllib.parse.quote(q, safe='@/')}")
    if r.status_code != 200:
        return {"package": q, "found": False}
    d = r.json()
    latest = (d.get("dist-tags") or {}).get("latest")
    v = (d.get("versions") or {}).get(latest, {})
    return {"package": d.get("name"), "found": True, "latest": latest,
            "description": d.get("description"),
            "license": v.get("license"),
            "maintainers": [m.get("name") for m in d.get("maintainers", [])],
            "dependencies": list((v.get("dependencies") or {}).keys()),
            "homepage": d.get("homepage"),
            "repository": (d.get("repository") or {}).get("url"),
            "url": f"https://www.npmjs.com/package/{q}"}


# 89. Geohash — encode lat,lon -> geohash + neighbours (offline)
_GH32 = "0123456789bcdefghjkmnpqrstuvwxyz"


def tool_geohash(q):
    c = _coords(q)
    if not c:
        return {"input": q, "error": "expected 'lat,lon'"}
    lat, lon = c
    lat_r, lon_r = [-90.0, 90.0], [-180.0, 180.0]
    gh, bit, ch, even = [], 0, 0, True
    while len(gh) < 11:
        rng = lon_r if even else lat_r
        mid = sum(rng) / 2
        val = lon if even else lat
        if val > mid:
            ch |= 1 << (4 - bit)
            rng[0] = mid
        else:
            rng[1] = mid
        even = not even
        if bit < 4:
            bit += 1
        else:
            gh.append(_GH32[ch])
            bit, ch = 0, 0
    return {"lat": lat, "lon": lon, "geohash": "".join(gh),
            "geohash_6": "".join(gh)[:6],
            "note": "Geohash precision ~1m at length 9, ~1.2km at length 6."}


# 90. IPv6 expand/compress — full + canonical form (offline, stdlib)
def tool_ipv6(q):
    try:
        ip = ipaddress.ip_address(q.strip())
    except Exception as e:
        return {"input": q, "error": str(e)}
    if ip.version != 6:
        return {"input": q, "error": "not an IPv6 address"}
    return {"input": q, "compressed": ip.compressed,
            "exploded": ip.exploded, "reverse_ptr": ip.reverse_pointer,
            "is_private": ip.is_private, "is_global": ip.is_global,
            "is_multicast": ip.is_multicast,
            "ipv4_mapped": str(ip.ipv4_mapped) if ip.ipv4_mapped else None}


# 91. Text transforms — rot13 / base32 / morse / reverse (offline)
_MORSE = {"A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.",
          "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
          "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
          "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
          "Y": "-.--", "Z": "--..", "0": "-----", "1": ".----", "2": "..---",
          "3": "...--", "4": "....-", "5": ".....", "6": "-....", "7": "--...",
          "8": "---..", "9": "----."}


def tool_transform(q):
    rot13 = q.encode().decode() .translate(str.maketrans(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"))
    out = {"input": q, "reversed": q[::-1], "rot13": rot13,
           "upper": q.upper(), "lower": q.lower(),
           "base32": base64.b32encode(q.encode()).decode(),
           "morse": " ".join(_MORSE.get(c, "?") for c in q.upper() if c != " ")}
    # decode base32 if input looks like one
    if re.fullmatch(r"[A-Z2-7]+=*", q.upper()) and len(q) % 8 == 0:
        try:
            out["base32_decoded"] = base64.b32decode(q.upper()).decode()
        except Exception:
            pass
    return out


# 92. Brazilian CPF/CNPJ — checksum validation (offline)
def _cpf_valid(c):
    if len(c) != 11 or len(set(c)) == 1:
        return False
    for n in (9, 10):
        s = sum(int(c[i]) * ((n + 1) - i) for i in range(n))
        dv = (s * 10) % 11 % 10
        if dv != int(c[n]):
            return False
    return True


def _cnpj_valid(c):
    if len(c) != 14 or len(set(c)) == 1:
        return False
    for n, w in ((12, [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]),
                 (13, [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2])):
        s = sum(int(c[i]) * w[i] for i in range(n))
        dv = 11 - (s % 11)
        dv = 0 if dv >= 10 else dv
        if dv != int(c[n]):
            return False
    return True


def tool_cpfcnpj(q):
    d = re.sub(r"\D", "", q)
    if len(d) == 11:
        return {"input": q, "type": "CPF", "digits": d, "valid": _cpf_valid(d),
                "note": "Checksum only — does not confirm the document is issued/active."}
    if len(d) == 14:
        return {"input": q, "type": "CNPJ", "digits": d, "valid": _cnpj_valid(d),
                "note": "Checksum only — does not confirm the company exists."}
    return {"input": q, "error": "CPF needs 11 digits, CNPJ 14"}


# 93. Ethereum address — balance + tx count via blockchair (keyless)
def tool_ethaddr(q):
    if not re.match(r"^0x[0-9a-fA-F]{40}$", q):
        return {"address": q, "error": "not an Ethereum address"}
    try:
        data = _get(f"https://api.blockchair.com/ethereum/dashboards/address/{q.lower()}").json()
        d = ((data.get("data") or {}).get(q.lower()) or {}).get("address") or {}
    except Exception as e:
        return {"address": q, "error": str(e)}
    bal = d.get("balance")
    return {"address": q, "balance_wei": bal,
            "balance_eth": round(int(bal) / 1e18, 8) if bal else None,
            "received_eth": round(int(d.get("received", 0)) / 1e18, 8) if d.get("received") else None,
            "tx_count": d.get("transaction_count"),
            "is_contract": d.get("type") == "contract",
            "explorer": f"https://blockchair.com/ethereum/address/{q.lower()}"}


# 94. Color — parse hex/rgb -> rgb/hsl + nearest name (offline)
_NAMED = {"black": (0, 0, 0), "white": (255, 255, 255), "red": (255, 0, 0),
          "green": (0, 128, 0), "blue": (0, 0, 255), "yellow": (255, 255, 0),
          "cyan": (0, 255, 255), "magenta": (255, 0, 255), "gray": (128, 128, 128),
          "orange": (255, 165, 0), "purple": (128, 0, 128), "pink": (255, 192, 203),
          "brown": (165, 42, 42), "navy": (0, 0, 128), "teal": (0, 128, 128)}


def tool_color(q):
    s = q.strip().lstrip("#")
    m = re.match(r"^rgb\((\d+),\s*(\d+),\s*(\d+)\)$", q.strip(), re.I)
    if m:
        rgb = tuple(int(m.group(i)) for i in (1, 2, 3))
    elif re.fullmatch(r"[0-9a-fA-F]{6}", s):
        rgb = tuple(int(s[i:i + 2], 16) for i in (0, 2, 4))
    elif re.fullmatch(r"[0-9a-fA-F]{3}", s):
        rgb = tuple(int(c * 2, 16) for c in s)
    else:
        return {"input": q, "error": "expected #hex or rgb(r,g,b)"}
    r, g, b = [x / 255 for x in rgb]
    mx, mn = max(r, g, b), min(r, g, b)
    l = (mx + mn) / 2
    if mx == mn:
        h = sat = 0
    else:
        d = mx - mn
        sat = d / (2 - mx - mn) if l > 0.5 else d / (mx + mn)
        h = ({r: (g - b) / d, g: (b - r) / d + 2, b: (r - g) / d + 4}[mx]) * 60 % 360
    nearest = min(_NAMED, key=lambda n: sum((a - c) ** 2 for a, c in zip(_NAMED[n], rgb)))
    return {"input": q, "hex": "#%02x%02x%02x" % rgb, "rgb": list(rgb),
            "hsl": [round(h), round(sat * 100), round(l * 100)],
            "nearest_name": nearest,
            "luminance": round(0.299 * rgb[0] + 0.587 * rgb[1] + 0.114 * rgb[2], 1)}


# ---------------------------------------------------------------------------
# Registry: name -> {fn, label, accepts (indicator types), desc}
# ---------------------------------------------------------------------------

# ── extension pack 1 ──────────────────────────────────────────────────────────────


# ===========================================================================
# DNS / MAIL
# ===========================================================================
def tool_doh(q):
    """Raw DNS-over-HTTPS for record types the main DNS tool skips."""
    host = _host(q)
    types = ["HTTPS", "SVCB", "TLSA", "DNSKEY", "DS", "NAPTR", "SRV", "PTR", "CERT"]
    out = {}
    for t in types:
        try:
            r = _get("https://dns.google/resolve", params={"name": host, "type": t})
            ans = [a.get("data") for a in r.json().get("Answer", []) if a.get("data")]
            if ans:
                out[t] = ans
        except Exception:
            pass
    return {"domain": host, "uncommon_records": out or "none found"}


def tool_tlsa(q):
    """DANE/TLSA records for the host's HTTPS port."""
    host = _host(q)
    name = f"_443._tcp.{host}"
    r = _get("https://dns.google/resolve", params={"name": name, "type": "TLSA"})
    ans = [a.get("data") for a in r.json().get("Answer", []) if a.get("data")]
    return {"name": name, "dane_enabled": bool(ans), "tlsa": ans or "none"}


_VERIFY_VENDORS = {
    "google-site-verification": "Google / Search Console",
    "MS=": "Microsoft 365 / Azure",
    "facebook-domain-verification": "Meta / Facebook",
    "apple-domain-verification": "Apple",
    "stripe-verification": "Stripe",
    "atlassian-domain-verification": "Atlassian",
    "docusign": "DocuSign",
    "adobe-idp-site-verification": "Adobe",
    "shopify": "Shopify", "zoom": "Zoom", "dropbox-domain-verification": "Dropbox",
    "have-i-been-pwned-verification": "HaveIBeenPwned", "logmein-verification": "LogMeIn",
    "miro-verification": "Miro", "notion": "Notion", "webex": "Cisco Webex",
    "yandex-verification": "Yandex", "globalsign-domain-verification": "GlobalSign",
}


def tool_dnsverify(q):
    """Surface third-party verification/ownership tokens from TXT records —
    a quick map of which SaaS a domain is enrolled in."""
    host = _host(q)
    r = _get("https://dns.google/resolve", params={"name": host, "type": "TXT"})
    txts = [a.get("data", "").strip('"') for a in r.json().get("Answer", [])]
    found = {}
    for t in txts:
        for token, vendor in _VERIFY_VENDORS.items():
            if token.lower() in t.lower():
                found.setdefault(vendor, []).append(t[:120])
    return {"domain": host, "txt_count": len(txts), "services": found or "none recognized"}


_SUBS = ["www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2", "smtp",
         "secure", "vpn", "api", "dev", "staging", "test", "portal", "admin", "m",
         "shop", "ftp", "cpanel", "git", "gitlab", "jira", "cloud", "app", "docs",
         "status", "cdn", "assets", "img", "static", "beta", "demo", "internal"]


def tool_subbrute(q):
    """Resolve a built-in common-subdomain list — complements CT-log discovery
    by catching hosts that never got a public certificate."""
    host = _host(q)
    live = {}
    def chk(s):
        name = f"{s}.{host}"
        try:
            r = _get("https://dns.google/resolve", params={"name": name, "type": "A"}, timeout=5)
            ips = [a["data"] for a in r.json().get("Answer", []) if a.get("type") == 1]
            return (name, ips) if ips else None
        except Exception:
            return None
    with cf.ThreadPoolExecutor(max_workers=12) as ex:
        for res in ex.map(chk, _SUBS):
            if res:
                live[res[0]] = res[1]
    return {"domain": host, "checked": len(_SUBS), "resolved": len(live), "hosts": live}


def tool_hstspreload(q):
    """Is the domain on the browser HSTS preload list (hstspreload.org)."""
    host = _host(q)
    r = _get("https://hstspreload.org/api/v2/status", params={"domain": host})
    d = r.json()
    return {"domain": host, "status": d.get("status"),
            "preloaded": d.get("status") == "preloaded", "raw": d}


# ===========================================================================
# WEB / HOST  (per-target)
# ===========================================================================
def tool_wpscan(q):
    """WordPress fingerprint: version + author enumeration via the public REST
    API and readme (per-target)."""
    base = _base(q)
    out = {"target": base, "is_wordpress": False}
    try:
        r = _get(base + "/wp-json/", timeout=6)
        if r.status_code == 200 and "application/json" in r.headers.get("content-type", ""):
            out["is_wordpress"] = True
            j = r.json()
            out["name"] = j.get("name")
            out["description"] = j.get("description")
    except Exception:
        pass
    try:
        r = _get(base + "/wp-json/wp/v2/users", timeout=6)
        if r.status_code == 200:
            out["users"] = [{"id": u.get("id"), "name": u.get("name"),
                             "slug": u.get("slug")} for u in r.json()][:30]
    except Exception:
        pass
    try:
        r = _get(base + "/readme.html", timeout=6)
        m = re.search(r"Version\s+([0-9.]+)", r.text)
        if m:
            out["version"] = m.group(1)
            out["is_wordpress"] = True
    except Exception:
        pass
    if not out["is_wordpress"]:
        out["note"] = "no WordPress signals"
    return out


_WELLKNOWN = ["security.txt", "change-password", "openid-configuration",
              "apple-app-site-association", "assetlinks.json", "host-meta",
              "nodeinfo", "dnt-policy.txt", "gpc.json", "ai.txt",
              "matrix/server", "webfinger", "carbon.txt"]


def tool_wellknown(q):
    """Enumerate /.well-known/* resources that exist on the host."""
    base = _base(q)
    found = {}
    def chk(path):
        try:
            r = _get(f"{base}/.well-known/{path}", timeout=5, allow_redirects=True)
            if r.status_code == 200 and r.content:
                return (path, len(r.content))
        except Exception:
            pass
        return None
    with cf.ThreadPoolExecutor(max_workers=10) as ex:
        for res in ex.map(chk, _WELLKNOWN):
            if res:
                found[res[0]] = f"{res[1]} bytes"
    return {"target": base, "present": found or "none of the probed paths"}


def tool_graphql(q):
    """Detect a GraphQL endpoint and whether introspection is open (per-target)."""
    base = _base(q)
    for path in ["/graphql", "/api/graphql", "/v1/graphql", "/query"]:
        url = base + path
        try:
            r = _post(url, json={"query": "{__schema{queryType{name}}}"}, timeout=6)
            if r.status_code < 500 and "application/json" in r.headers.get("content-type", ""):
                j = r.json()
                introspect = bool(j.get("data", {}).get("__schema"))
                return {"endpoint": url, "graphql": True,
                        "introspection_open": introspect,
                        "note": "introspection EXPOSED" if introspect else "introspection blocked/limited"}
        except Exception:
            continue
    return {"target": base, "graphql": False, "note": "no GraphQL endpoint at common paths"}


_SWAGGER_PATHS = ["/swagger.json", "/openapi.json", "/v2/api-docs", "/v3/api-docs",
                  "/api-docs", "/swagger/v1/swagger.json", "/api/swagger.json",
                  "/swagger-ui.html", "/api/openapi.json"]


def tool_swagger(q):
    """Find exposed OpenAPI / Swagger API documentation (per-target)."""
    base = _base(q)
    hits = []
    for p in _SWAGGER_PATHS:
        try:
            r = _get(base + p, timeout=5)
            if r.status_code == 200 and ("swagger" in r.text[:400].lower()
                                          or "openapi" in r.text[:400].lower()
                                          or "swagger-ui" in r.text.lower()):
                hits.append(base + p)
        except Exception:
            continue
    return {"target": base, "found": hits or "none", "count": len(hits)}


def tool_s3buckets(q):
    """Probe S3/GCS/Azure buckets named after the domain (per-target recon for
    your own assets)."""
    host = _host(q)
    name = host.split(".")[0]
    cands = {
        f"https://{name}.s3.amazonaws.com": "AWS S3",
        f"https://{host}.s3.amazonaws.com": "AWS S3 (fqdn)",
        f"https://storage.googleapis.com/{name}": "Google Cloud Storage",
        f"https://{name}.blob.core.windows.net": "Azure Blob",
    }
    out = {}
    for url, kind in cands.items():
        try:
            r = _get(url, timeout=5)
            state = "open/listable" if (r.status_code == 200 and "<ListBucketResult" in r.text) \
                else "exists (access denied)" if r.status_code in (403,) \
                else "exists" if r.status_code in (200, 401) else None
            if state:
                out[url] = {"provider": kind, "state": state}
        except Exception:
            continue
    return {"domain": host, "candidates_checked": len(cands), "buckets": out or "none found"}


def tool_httpmethods(q):
    """Allowed HTTP methods (OPTIONS) + risky-method probe (TRACE/PUT/DELETE)."""
    base = _base(q)
    out = {"target": base}
    try:
        r = requests.options(base + "/", headers=UA, timeout=6)
        out["allow_header"] = r.headers.get("Allow") or r.headers.get("allow") or "(not advertised)"
        out["status"] = r.status_code
    except Exception as e:
        return {"error": str(e), "target": base}
    try:
        t = requests.request("TRACE", base + "/", headers=UA, timeout=6)
        out["trace_enabled"] = t.status_code == 200 and "TRACE" in t.text.upper()
    except Exception:
        out["trace_enabled"] = False
    return out


def tool_dirlisting(q):
    """Check root and common directories for open directory listing (per-target)."""
    base = _base(q)
    paths = ["/", "/images/", "/img/", "/uploads/", "/files/", "/backup/",
             "/static/", "/assets/", "/.git/", "/data/"]
    listable = []
    for p in paths:
        try:
            r = _get(base + p, timeout=5)
            if r.status_code == 200 and re.search(r"<title>Index of |Directory listing for ", r.text):
                listable.append(p)
        except Exception:
            continue
    return {"target": base, "open_listings": listable or "none", "checked": len(paths)}


def tool_adstxt(q):
    """Parse ads.txt / app-ads.txt — exposes a site's ad-tech relationships."""
    base = _base(q)
    out = {"target": base}
    for fname in ("ads.txt", "app-ads.txt"):
        try:
            r = _get(base + "/" + fname, timeout=6)
            if r.status_code == 200 and "," in r.text:
                lines = [l for l in r.text.splitlines() if l.strip() and not l.startswith("#")]
                sellers = sorted({l.split(",")[0].strip().lower() for l in lines if "," in l})
                out[fname] = {"records": len(lines), "ad_systems": sellers[:50]}
        except Exception:
            continue
    if len(out) == 1:
        out["note"] = "no ads.txt / app-ads.txt"
    return out


def tool_feeds(q):
    """Discover RSS/Atom feeds advertised on the page or at common paths."""
    base = _base(q)
    feeds = set()
    try:
        r = _get(base, timeout=6)
        for m in re.finditer(r'<link[^>]+type=["\']application/(?:rss|atom)\+xml["\'][^>]*>', r.text, re.I):
            href = re.search(r'href=["\']([^"\']+)["\']', m.group(0))
            if href:
                feeds.add(urllib.parse.urljoin(base, href.group(1)))
    except Exception:
        pass
    for p in ("/feed", "/rss", "/rss.xml", "/atom.xml", "/feed.xml", "/index.xml"):
        try:
            r = _get(base + p, timeout=4)
            if r.status_code == 200 and ("<rss" in r.text[:300] or "<feed" in r.text[:300]):
                feeds.add(base + p)
        except Exception:
            continue
    return {"target": base, "feeds": sorted(feeds) or "none found"}


def tool_manifest(q):
    """Fetch the PWA web app manifest (name, icons, theme, scope)."""
    base = _base(q)
    url = None
    try:
        r = _get(base, timeout=6)
        m = re.search(r'<link[^>]+rel=["\']manifest["\'][^>]*>', r.text, re.I)
        if m:
            href = re.search(r'href=["\']([^"\']+)["\']', m.group(0))
            if href:
                url = urllib.parse.urljoin(base, href.group(1))
    except Exception:
        pass
    url = url or base + "/manifest.json"
    try:
        r = _get(url, timeout=6)
        if r.status_code == 200:
            j = r.json()
            return {"manifest_url": url, "name": j.get("name"), "short_name": j.get("short_name"),
                    "theme_color": j.get("theme_color"), "display": j.get("display"),
                    "start_url": j.get("start_url"), "icons": len(j.get("icons", []))}
    except Exception:
        pass
    return {"target": base, "manifest": "none found"}


def tool_wpplugin(q):
    """WordPress.org plugin metadata + version/install stats by slug."""
    slug = q.strip().split("/")[-1]
    r = _get(f"https://api.wordpress.org/plugins/info/1.0/{slug}.json", timeout=8)
    if r.status_code != 200:
        return {"error": "plugin not found", "slug": slug}
    d = r.json()
    if d.get("error"):
        return {"error": d["error"], "slug": slug}
    return {"slug": d.get("slug"), "name": d.get("name"), "version": d.get("version"),
            "author": re.sub("<[^>]+>", "", str(d.get("author", ""))),
            "active_installs": d.get("active_installs"), "rating": d.get("rating"),
            "last_updated": d.get("last_updated"), "requires": d.get("requires"),
            "tested": d.get("tested"), "download_link": d.get("download_link")}


# ===========================================================================
# NETWORK / IP / ASN
# ===========================================================================
def tool_abusecontact(q):
    """Authoritative abuse contact for an IP/prefix (RIPEstat finder)."""
    r = _get("https://stat.ripe.net/data/abuse-contact-finder/data.json", params={"resource": q})
    d = r.json().get("data", {})
    return {"resource": q, "abuse_contacts": d.get("abuse_contacts", []),
            "authorities": d.get("authorities", [])}


def tool_asrank(q):
    """CAIDA AS Rank — an ASN's global influence ranking + customer cone."""
    asn = re.sub(r"(?i)^as", "", q.strip())
    r = _get(f"https://api.asrank.caida.org/v2/restful/asns/{asn}", timeout=8)
    d = (r.json() or {}).get("data", {}).get("asn")
    if not d:
        return {"error": "ASN not found in AS Rank", "asn": asn}
    return {"asn": d.get("asn"), "rank": d.get("rank"), "org": (d.get("organization") or {}).get("orgName"),
            "country": (d.get("country") or {}).get("iso"),
            "cone_asns": (d.get("cone") or {}).get("numberAsns"),
            "cone_prefixes": (d.get("cone") or {}).get("numberPrefixes"),
            "degree": d.get("asnDegree")}


def tool_peeringdb(q):
    """PeeringDB record for an ASN — IX presence, traffic, policy."""
    asn = re.sub(r"(?i)^as", "", q.strip())
    r = _get(f"https://www.peeringdb.com/api/net?asn={asn}", timeout=8)
    data = r.json().get("data", [])
    if not data:
        return {"error": "not in PeeringDB", "asn": asn}
    n = data[0]
    return {"asn": n.get("asn"), "name": n.get("name"), "aka": n.get("aka"),
            "type": n.get("info_type"), "traffic": n.get("info_traffic"),
            "scope": n.get("info_scope"), "policy": n.get("policy_general"),
            "website": n.get("website"), "ix_count": n.get("ix_count"),
            "fac_count": n.get("fac_count")}


def tool_rpki(q):
    """RPKI route-origin (ROA) overview for the prefix covering an IP/prefix."""
    r = _get("https://stat.ripe.net/data/prefix-overview/data.json", params={"resource": q})
    d = r.json().get("data", {})
    asns = [a.get("asn") for a in d.get("asns", [])]
    roa = _get("https://stat.ripe.net/data/rpki-validation/data.json",
               params={"resource": asns[0], "prefix": d.get("resource")}) if asns and d.get("resource") else None
    out = {"resource": q, "prefix": d.get("resource"), "announced": d.get("announced"),
           "origin_asns": asns, "holder": d.get("block", {}).get("desc")}
    if roa is not None:
        try:
            v = roa.json().get("data", {})
            out["rpki_status"] = v.get("status")
            out["roas"] = [{"asn": x.get("asn"), "prefix": x.get("prefix"),
                            "max_length": x.get("max_length")} for x in v.get("validating_roas", [])]
        except Exception:
            pass
    return out


# ===========================================================================
# CRYPTO / CHAIN
# ===========================================================================
def tool_ens(q):
    """Resolve an ENS name <-> Ethereum address (ensideas public resolver)."""
    name = q.strip()
    r = _get(f"https://api.ensideas.com/ens/resolve/{name}", timeout=8)
    if r.status_code != 200:
        return {"error": f"resolve failed ({r.status_code})", "query": name}
    d = r.json()
    return {"query": name, "address": d.get("address"), "name": d.get("name"),
            "avatar": d.get("avatar"), "display": d.get("displayName")}


def tool_ethcontract(q):
    """Is an Ethereum address a contract, and is its source verified (Sourcify)."""
    addr = q.strip()
    if not re.match(r"^0x[0-9a-fA-F]{40}$", addr):
        return {"error": "not an Ethereum address", "query": addr}
    out = {"address": addr}
    try:
        r = _get("https://sourcify.dev/server/check-all-by-addresses",
                 params={"addresses": addr, "chainIds": "1"}, timeout=8)
        j = r.json()
        if j and isinstance(j, list) and j[0].get("status") != "false":
            out["verified_source"] = j[0].get("status")
            out["chains"] = j[0].get("chainIds")
        else:
            out["verified_source"] = "not verified on Sourcify"
    except Exception as e:
        out["verified_source"] = f"lookup error: {e}"
    return out


# ===========================================================================
# CODE / PACKAGE ECOSYSTEMS
# ===========================================================================
_ECO = {"pypi": "PyPI", "npm": "npm", "go": "Go", "maven": "Maven",
        "cargo": "crates.io", "rubygems": "RubyGems", "nuget": "NuGet"}


def tool_osv(q):
    """Known vulnerabilities for a package via OSV.dev. Input 'ecosystem:name'
    (e.g. 'pypi:requests') or a bare name (defaults to PyPI)."""
    if ":" in q:
        eco, name = q.split(":", 1)
    else:
        eco, name = "pypi", q
    eco = eco.strip().lower()
    eco_name = {"pypi": "PyPI", "npm": "npm", "go": "Go", "maven": "Maven",
                "cargo": "crates.io", "rubygems": "RubyGems", "nuget": "NuGet"}.get(eco, "PyPI")
    r = _post("https://api.osv.dev/v1/query",
              json={"package": {"name": name.strip(), "ecosystem": eco_name}}, timeout=10)
    vulns = r.json().get("vulns", [])
    return {"package": name.strip(), "ecosystem": eco_name, "vuln_count": len(vulns),
            "vulns": [{"id": v.get("id"), "summary": v.get("summary"),
                       "aliases": v.get("aliases", [])[:4]} for v in vulns[:25]]}


def tool_depsdev(q):
    """deps.dev (Google Open Source Insights): versions + dependency count."""
    if ":" in q:
        eco, name = q.split(":", 1)
    else:
        eco, name = "pypi", q
    sysmap = {"pypi": "PYPI", "npm": "NPM", "go": "GO", "maven": "MAVEN",
              "cargo": "CARGO", "nuget": "NUGET"}
    system = sysmap.get(eco.strip().lower(), "PYPI")
    nm = urllib.parse.quote(name.strip(), safe="")
    r = _get(f"https://api.deps.dev/v3alpha/systems/{system}/packages/{nm}", timeout=8)
    if r.status_code != 200:
        return {"error": "package not found", "system": system, "name": name.strip()}
    d = r.json()
    versions = d.get("versions", [])
    default = next((v["versionKey"]["version"] for v in versions if v.get("isDefault")), None)
    return {"system": system, "name": name.strip(), "version_count": len(versions),
            "default_version": default,
            "latest": versions[-1]["versionKey"]["version"] if versions else None}


def tool_gomod(q):
    """Go module info from the module proxy (latest version + timestamp)."""
    mod = q.strip().lower()
    r = _get(f"https://proxy.golang.org/{urllib.parse.quote(mod, safe='/')}/@latest", timeout=8)
    if r.status_code != 200:
        return {"error": "module not found on proxy", "module": mod}
    d = r.json()
    return {"module": mod, "version": d.get("Version"), "time": d.get("Time")}


def tool_nuget(q):
    """NuGet (.NET) package search."""
    r = _get("https://azuresearch-usnc.nuget.org/query", params={"q": q.strip(), "take": 1}, timeout=8)
    data = r.json().get("data", [])
    if not data:
        return {"error": "no NuGet package", "query": q}
    p = data[0]
    return {"id": p.get("id"), "version": p.get("version"), "description": p.get("description"),
            "authors": p.get("authors"), "total_downloads": p.get("totalDownloads"),
            "project_url": p.get("projectUrl"), "tags": p.get("tags", [])[:10]}


def tool_maven(q):
    """Maven Central artifact search. Input 'artifact' or 'group:artifact'."""
    if ":" in q:
        g, a = q.split(":", 1)
        query = f'g:{g.strip()} AND a:{a.strip()}'
    else:
        query = f'a:{q.strip()}'
    r = _get("https://search.maven.org/solrsearch/select",
             params={"q": query, "rows": 1, "wt": "json"}, timeout=8)
    docs = r.json().get("response", {}).get("docs", [])
    if not docs:
        return {"error": "no Maven artifact", "query": q}
    d = docs[0]
    return {"group": d.get("g"), "artifact": d.get("a"), "latest": d.get("latestVersion"),
            "versions": d.get("versionCount"), "packaging": d.get("p")}


def tool_hexpm(q):
    """Hex.pm (Elixir/Erlang) package stats."""
    r = _get(f"https://hex.pm/api/packages/{q.strip()}", timeout=8)
    if r.status_code != 200:
        return {"error": "package not found", "name": q}
    d = r.json()
    return {"name": d.get("name"), "downloads": d.get("downloads"),
            "latest": (d.get("latest_stable_version") or d.get("latest_version")),
            "html_url": d.get("html_url"),
            "meta": {"description": (d.get("meta") or {}).get("description"),
                     "licenses": (d.get("meta") or {}).get("licenses")}}


def tool_cdnjs(q):
    """cdnjs hosted-library metadata (a JS lib's version + asset list)."""
    name = q.strip().split("/")[-1]
    # Try exact name first, then search (names are case-sensitive on cdnjs)
    r = _get(f"https://api.cdnjs.com/libraries/{name}",
             params={"fields": "name,version,description,homepage,license,assets"}, timeout=8)
    if r.status_code != 200 or not r.json().get("name"):
        sr = _get("https://api.cdnjs.com/libraries", params={"search": name, "fields": "name,version"}, timeout=8)
        results = sr.json().get("results", [])
        if not results:
            return {"error": "library not on cdnjs", "name": name}
        best = results[0]
        r = _get(f"https://api.cdnjs.com/libraries/{best['name']}",
                 params={"fields": "name,version,description,homepage,license,assets"}, timeout=8)
    d = r.json()
    return {"name": d.get("name"), "version": d.get("version"), "description": d.get("description"),
            "homepage": d.get("homepage"), "license": d.get("license"),
            "versions_hosted": len(d.get("assets", []))}


def tool_npmdl(q):
    """npm download counts (last day/week/month) for a package."""
    name = q.strip()
    out = {"package": name}
    for period in ("last-day", "last-week", "last-month"):
        try:
            r = _get(f"https://api.npmjs.org/downloads/point/{period}/{urllib.parse.quote(name, safe='/@')}", timeout=6)
            out[period.replace("last-", "")] = r.json().get("downloads")
        except Exception:
            out[period] = None
    if not any(v for k, v in out.items() if k != "package"):
        return {"error": "no download data (package may not exist)", "package": name}
    return out


def tool_brew(q):
    """Homebrew formula metadata (version, deps, install analytics)."""
    name = q.strip().lower()
    r = _get(f"https://formulae.brew.sh/api/formula/{name}.json", timeout=8)
    if r.status_code != 200:
        # try cask
        r = _get(f"https://formulae.brew.sh/api/cask/{name}.json", timeout=8)
        if r.status_code != 200:
            return {"error": "no Homebrew formula/cask", "name": name}
        d = r.json()
        return {"cask": d.get("token"), "name": d.get("name"), "version": d.get("version"),
                "homepage": d.get("homepage"), "desc": d.get("desc")}
    d = r.json()
    return {"formula": d.get("name"), "version": (d.get("versions") or {}).get("stable"),
            "desc": d.get("desc"), "homepage": d.get("homepage"),
            "license": d.get("license"), "dependencies": d.get("dependencies", []),
            "installs_90d": (d.get("analytics", {}).get("install", {}).get("90d", {}) or {})}


def tool_pypistats(q):
    """PyPI recent download counts for a package (pypistats.org)."""
    name = q.strip()
    r = _get(f"https://pypistats.org/api/packages/{name.lower()}/recent", timeout=8)
    if r.status_code != 200:
        return {"error": "no stats (package may not exist)", "package": name}
    d = r.json().get("data", {})
    return {"package": name, "last_day": d.get("last_day"),
            "last_week": d.get("last_week"), "last_month": d.get("last_month")}


# ===========================================================================
# SOCIAL / PEOPLE
# ===========================================================================
def tool_devto(q):
    """dev.to (Forem) public user profile."""
    r = _get(f"https://dev.to/api/users/by_username?url={urllib.parse.quote(q.strip())}", timeout=8)
    if r.status_code != 200:
        return {"found": False, "username": q}
    d = r.json()
    return {"found": True, "username": d.get("username"), "name": d.get("name"),
            "summary": d.get("summary"), "twitter": d.get("twitter_username"),
            "github": d.get("github_username"), "joined": d.get("joined_at"),
            "location": d.get("location")}


def tool_medium(q):
    """Medium author feed — recent post titles (via public RSS)."""
    user = q.strip().lstrip("@")
    r = _get(f"https://medium.com/feed/@{user}", timeout=8)
    if r.status_code != 200 or "<rss" not in r.text[:200]:
        return {"found": False, "username": user}
    titles = re.findall(r"<title><!\[CDATA\[(.*?)\]\]></title>", r.text)
    return {"found": True, "username": user, "profile": f"https://medium.com/@{user}",
            "recent_posts": titles[1:11] if len(titles) > 1 else []}


def tool_orcid(q):
    """ORCID researcher record (name, employment, works count)."""
    oid = q.strip()
    r = _get(f"https://pub.orcid.org/v3.0/{oid}/person", headers={"Accept": "application/json"}, timeout=8)
    if r.status_code != 200:
        return {"error": "ORCID not found", "orcid": oid}
    d = r.json()
    nm = d.get("name") or {}
    return {"orcid": oid,
            "name": " ".join(filter(None, [(nm.get("given-names") or {}).get("value"),
                                            (nm.get("family-name") or {}).get("value")])),
            "url": f"https://orcid.org/{oid}",
            "keywords": [k.get("content") for k in (d.get("keywords") or {}).get("keyword", [])][:8]}


def tool_codeberg(q):
    """Codeberg / Gitea public user profile."""
    r = _get(f"https://codeberg.org/api/v1/users/{q.strip()}", timeout=8)
    if r.status_code != 200:
        return {"found": False, "username": q}
    d = r.json()
    return {"found": True, "username": d.get("login"), "name": d.get("full_name"),
            "id": d.get("id"), "created": d.get("created"), "repos": d.get("public_repos"),
            "followers": d.get("followers"), "location": d.get("location"),
            "website": d.get("website"), "profile": d.get("html_url")}


def tool_wikidata(q):
    """Wikidata entity search — IDs + descriptions for a name/term."""
    r = _get("https://www.wikidata.org/w/api.php",
             params={"action": "wbsearchentities", "search": q.strip(),
                     "language": "en", "format": "json", "limit": 7}, timeout=8)
    hits = r.json().get("search", [])
    return {"query": q, "results": [{"id": h.get("id"), "label": h.get("label"),
                                     "description": h.get("description"),
                                     "url": "https:" + h.get("url", "")} for h in hits]}


def tool_musicbrainz(q):
    """MusicBrainz artist search (name, type, country, MBID)."""
    r = _get("https://musicbrainz.org/ws/2/artist",
             params={"query": q.strip(), "fmt": "json", "limit": 5}, timeout=8)
    arts = r.json().get("artists", [])
    return {"query": q, "artists": [{"name": a.get("name"), "type": a.get("type"),
                                     "country": a.get("country"), "mbid": a.get("id"),
                                     "score": a.get("score"),
                                     "disambiguation": a.get("disambiguation")} for a in arts]}


def tool_stackoverflow(q):
    """Stack Overflow / Stack Exchange user search by display name."""
    r = _get("https://api.stackexchange.com/2.3/users",
             params={"inname": q.strip(), "site": "stackoverflow", "pagesize": 5,
                     "order": "desc", "sort": "reputation"}, timeout=8)
    items = r.json().get("items", [])
    return {"query": q, "users": [{"name": u.get("display_name"), "id": u.get("user_id"),
                                   "reputation": u.get("reputation"), "location": u.get("location"),
                                   "link": u.get("link")} for u in items]}


def tool_hashnode(q):
    """Hashnode blogger profile (followers, posts) via public GraphQL."""
    user = q.strip().lstrip("@")
    r = _post("https://gql.hashnode.com/",
              json={"query": "query($u:String!){user(username:$u){name username followersCount "
                             "publicationsCount tagline socialMediaLinks{github twitter website}}}",
                    "variables": {"u": user}}, timeout=8)
    try:
        u = (r.json().get("data") or {}).get("user")
    except Exception:
        return {"found": False, "username": user, "error": "invalid response"}
    if not u:
        return {"found": False, "username": user}
    return {"found": True, "username": u.get("username"), "name": u.get("name"),
            "tagline": u.get("tagline"), "followers": u.get("followersCount"),
            "publications": u.get("publicationsCount"), "links": u.get("socialMediaLinks")}


def tool_gravatarfull(q):
    """Full public Gravatar profile JSON for an email (names, accounts, urls)."""
    h = hashlib.md5(q.strip().lower().encode()).hexdigest()
    r = _get(f"https://gravatar.com/{h}.json", timeout=8)
    if r.status_code != 200:
        return {"found": False, "email": q, "gravatar_hash": h}
    entry = (r.json().get("entry") or [{}])[0]
    return {"found": True, "email": q, "gravatar_hash": h,
            "display_name": entry.get("displayName"),
            "name": entry.get("name"), "location": entry.get("currentLocation"),
            "about": entry.get("aboutMe"),
            "accounts": [{"shortname": a.get("shortname"), "url": a.get("url")}
                         for a in entry.get("accounts", [])],
            "urls": entry.get("urls", [])}


def tool_osmuser(q):
    """OpenStreetMap contributor — recent changeset activity by display name."""
    r = _get("https://api.openstreetmap.org/api/0.6/changesets.json",
             params={"display_name": q.strip(), "limit": 1}, timeout=8)
    if r.status_code != 200:
        return {"found": False, "username": q, "note": "no such OSM user or no edits"}
    cs = r.json().get("changesets", [])
    if not cs:
        return {"found": False, "username": q}
    c = cs[0]
    return {"found": True, "username": c.get("user"), "uid": c.get("uid"),
            "last_edit": c.get("created_at"), "last_changeset": c.get("id"),
            "comment": (c.get("tags") or {}).get("comment"),
            "profile": f"https://www.openstreetmap.org/user/{urllib.parse.quote(q.strip())}"}


# ===========================================================================
# THREAT INTEL
# ===========================================================================
def tool_feodo(q):
    """abuse.ch Feodo Tracker — is the IP a known botnet C2 (Emotet/Dridex/...)."""
    r = _get("https://feodotracker.abuse.ch/downloads/ipblocklist.json", timeout=10)
    ip = q.strip()
    for e in r.json():
        if e.get("ip_address") == ip:
            return {"ip": ip, "listed": True, "malware": e.get("malware"),
                    "c2_status": e.get("status"), "first_seen": e.get("first_seen"),
                    "last_online": e.get("last_online"), "port": e.get("port")}
    return {"ip": ip, "listed": False, "note": "not on Feodo C2 blocklist"}


def tool_openphish(q):
    """Check a host/URL against the public OpenPhish community feed."""
    host = _host(q)
    r = _get("https://openphish.com/feed.txt", timeout=10)
    matches = [u for u in r.text.splitlines() if host and host in u]
    return {"target": host, "listed": bool(matches), "match_count": len(matches),
            "sample": matches[:10]}


def tool_kev(q):
    """CISA Known Exploited Vulnerabilities — is a CVE actively exploited."""
    cve = q.strip().upper()
    r = _get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", timeout=12)
    for v in r.json().get("vulnerabilities", []):
        if v.get("cveID", "").upper() == cve:
            return {"cve": cve, "in_kev": True, "name": v.get("vulnerabilityName"),
                    "vendor": v.get("vendorProject"), "product": v.get("product"),
                    "date_added": v.get("dateAdded"), "due_date": v.get("dueDate"),
                    "ransomware": v.get("knownRansomwareCampaignUse"),
                    "action": v.get("requiredAction")}
    return {"cve": cve, "in_kev": False, "note": "not on the CISA KEV catalog"}


def tool_circlhash(q):
    """CIRCL hashlookup — is a file hash a known (NSRL/clean or flagged) file."""
    h = q.strip().lower()
    algo = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(h))
    if not algo:
        return {"error": "need an MD5/SHA1/SHA256 hash", "hash": h}
    r = _get(f"https://hashlookup.circl.lu/lookup/{algo}/{h}",
             headers={"Accept": "application/json"}, timeout=8)
    if r.status_code == 404:
        return {"hash": h, "algo": algo, "known": False, "note": "not in hashlookup"}
    if r.status_code != 200:
        return {"error": f"lookup failed ({r.status_code})", "hash": h}
    d = r.json()
    return {"hash": h, "algo": algo, "known": True, "filename": d.get("FileName"),
            "source": d.get("source"), "product": d.get("ProductCode"),
            "known_malicious": d.get("hashlookup:trust", 100) < 50,
            "trust": d.get("hashlookup:trust")}



# ===========================================================================
# GEO / UTILITY
# ===========================================================================

_WMO = {0: "clear", 1: "mainly clear", 2: "partly cloudy", 3: "overcast",
        45: "fog", 48: "rime fog", 51: "light drizzle", 61: "light rain",
        63: "rain", 65: "heavy rain", 71: "light snow", 73: "snow", 75: "heavy snow",
        80: "rain showers", 81: "rain showers", 82: "violent showers",
        95: "thunderstorm", 96: "thunderstorm w/ hail", 99: "severe thunderstorm"}


def tool_weather(q):
    """Current weather at a coordinate (Open-Meteo, no key)."""
    c = _coords(q)
    if not c:
        return {"error": "need 'lat,lon'", "query": q}
    lat, lon = c
    r = _get("https://api.open-meteo.com/v1/forecast",
             params={"latitude": lat, "longitude": lon, "current_weather": "true"}, timeout=8)
    cw = r.json().get("current_weather", {})
    return {"lat": lat, "lon": lon, "temperature_c": cw.get("temperature"),
            "windspeed_kmh": cw.get("windspeed"), "wind_dir_deg": cw.get("winddirection"),
            "conditions": _WMO.get(cw.get("weathercode"), cw.get("weathercode")),
            "observed": cw.get("time")}


def tool_elevation(q):
    """Ground elevation at a coordinate in metres (Open-Meteo, no key)."""
    c = _coords(q)
    if not c:
        return {"error": "need 'lat,lon'", "query": q}
    lat, lon = c
    r = _get("https://api.open-meteo.com/v1/elevation",
             params={"latitude": lat, "longitude": lon}, timeout=8)
    elev = r.json().get("elevation", [None])
    return {"lat": lat, "lon": lon, "elevation_m": elev[0] if elev else None}


# ===========================================================================
# REGISTRY  (merged into osint.TOOLS)
# ===========================================================================

# ── extension pack 2 ──────────────────────────────────────────────────────────────
def tool_vin(q):
    """Decode a 17-char vehicle VIN via NHTSA vPIC (keyless, US gov)."""
    vin = q.strip().upper()
    if not re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", vin):
        return {"error": "not a valid 17-character VIN"}
    try:
        r = _get(f"https://vpic.nhtsa.dot.gov/api/vehicles/decodevin/{vin}?format=json")
        rows = r.json().get("Results", [])
        out = {x["Variable"]: x["Value"] for x in rows
               if x.get("Value") not in (None, "", "Not Applicable")}
        keep = ["Make", "Model", "Model Year", "Manufacturer Name", "Plant Country",
                "Plant City", "Plant State", "Vehicle Type", "Body Class",
                "Engine Number of Cylinders", "Displacement (L)", "Fuel Type - Primary",
                "Series", "Trim", "Doors", "Drive Type", "Transmission Style", "GVWR"]
        summary = {k: out[k] for k in keep if k in out}
        return {"vin": vin, "summary": summary, "decoded_fields": len(out),
                "note": "Decoded by NHTSA vPIC; missing fields = no NHTSA data."}
    except Exception as e:
        return {"error": str(e)}


def tool_lei(q):
    """Look up a Legal Entity Identifier (LEI) via GLEIF (keyless)."""
    lei = q.strip().upper()
    if not re.fullmatch(r"[A-Z0-9]{20}", lei):
        return {"error": "not a valid 20-character LEI"}
    try:
        r = _get(f"https://api.gleif.org/api/v1/lei-records/{lei}")
        a = r.json().get("data", {}).get("attributes", {})
        ent = a.get("entity", {})
        reg = a.get("registration", {})
        addr = ent.get("legalAddress", {})
        return {
            "lei": lei,
            "name": ent.get("legalName", {}).get("name"),
            "status": ent.get("status"),
            "jurisdiction": ent.get("jurisdiction"),
            "legal_form": ent.get("legalForm", {}).get("id"),
            "country": addr.get("country"),
            "city": addr.get("city"),
            "address": ", ".join(filter(None, addr.get("addressLines", []) or [])),
            "registration_status": reg.get("status"),
            "last_update": reg.get("lastUpdateDate"),
            "managing_lou": reg.get("managingLou"),
        }
    except Exception as e:
        return {"error": str(e)}


def tool_orgname(q):
    """Free-text company name -> candidate LEIs via GLEIF fuzzy search."""
    name = q.strip()
    if len(name) < 3:
        return {"error": "give a company name of 3+ chars"}
    try:
        r = _get("https://api.gleif.org/api/v1/lei-records",
                 params={"filter[entity.legalName]": name, "page[size]": 8})
        hits = []
        for d in r.json().get("data", []):
            a = d.get("attributes", {})
            ent = a.get("entity", {})
            hits.append({
                "lei": a.get("lei"),
                "name": ent.get("legalName", {}).get("name"),
                "country": ent.get("legalAddress", {}).get("country"),
                "status": ent.get("status"),
            })
        return {"query": name, "matches": len(hits), "results": hits,
                "note": "Use the lei value with the 'lei' tool for full detail."}
    except Exception as e:
        return {"error": str(e)}


# ===========================================================================
# VULN INTEL  (new types: cpe, port; extends cve)
# ===========================================================================
def tool_cpe(q):
    """CPE 2.3 string -> recent CVEs affecting it (NVD, keyless)."""
    cpe = q.strip()
    if not cpe.startswith("cpe:2.3:"):
        return {"error": "give a cpe:2.3:... string"}
    try:
        r = _get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                 params={"cpeName": cpe, "resultsPerPage": 15})
        j = r.json()
        cves = []
        for v in j.get("vulnerabilities", []):
            c = v.get("cve", {})
            desc = next((d["value"] for d in c.get("descriptions", [])
                         if d.get("lang") == "en"), "")
            metrics = c.get("metrics", {})
            score = None
            for mk in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(mk):
                    score = metrics[mk][0]["cvssData"].get("baseScore")
                    break
            cves.append({"id": c.get("id"), "cvss": score, "summary": desc[:160]})
        cves.sort(key=lambda x: x["cvss"] or 0, reverse=True)
        return {"cpe": cpe, "total": j.get("totalResults"),
                "shown": len(cves), "cves": cves}
    except Exception as e:
        return {"error": str(e)}


def tool_epss(q):
    """EPSS exploit-probability score for a CVE (FIRST.org, keyless)."""
    cve = q.strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{3,}", cve):
        return {"error": "give a CVE id like CVE-2021-44228"}
    try:
        r = _get("https://api.first.org/data/v1/epss", params={"cve": cve})
        data = r.json().get("data", [])
        if not data:
            return {"cve": cve, "epss": None, "note": "no EPSS score (CVE may be too new)"}
        d = data[0]
        epss = float(d["epss"])
        return {"cve": cve, "epss": epss, "percentile": float(d["percentile"]),
                "date": d.get("date"),
                "reading": f"~{epss*100:.1f}% chance of exploitation in next 30 days"}
    except Exception as e:
        return {"error": str(e)}


def tool_cvedetail(q):
    """Full CVE record (description, CVSS, refs) via CIRCL (keyless)."""
    cve = q.strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{3,}", cve):
        return {"error": "give a CVE id like CVE-2021-44228"}
    try:
        r = _get(f"https://cve.circl.lu/api/cve/{cve}")
        j = r.json()
        if not j or "cveMetadata" not in j:
            return {"cve": cve, "error": "not found"}
        cna = j.get("containers", {}).get("cna", {})
        desc = next((d["value"] for d in cna.get("descriptions", [])
                     if d.get("lang", "").startswith("en")), "")
        refs = [r.get("url") for r in cna.get("references", [])][:10]
        metrics = cna.get("metrics", [])
        cvss = None
        for m in metrics:
            for k, v in m.items():
                if k.startswith("cvss") and isinstance(v, dict):
                    cvss = v.get("baseScore") or cvss
        return {"cve": cve, "state": j["cveMetadata"].get("state"),
                "published": j["cveMetadata"].get("datePublished"),
                "cvss": cvss, "description": desc[:400], "references": refs}
    except Exception as e:
        return {"error": str(e)}


# common-port reference (no source needed — static knowledge)
_PORT_DB = {
    21: ("FTP", "Cleartext file transfer; creds sniffable."),
    22: ("SSH", "Remote shell; check for old OpenSSH / weak auth."),
    23: ("Telnet", "Cleartext remote shell — should never be exposed."),
    25: ("SMTP", "Mail; open relay / user enumeration risk."),
    53: ("DNS", "Open resolver = DDoS amplification risk."),
    80: ("HTTP", "Cleartext web."),
    110: ("POP3", "Cleartext mail retrieval."),
    143: ("IMAP", "Cleartext mail."),
    443: ("HTTPS", "TLS web."),
    445: ("SMB", "Windows file sharing — major lateral-movement target."),
    993: ("IMAPS", "TLS IMAP."),
    995: ("POP3S", "TLS POP3."),
    1433: ("MSSQL", "Database — should not face the internet."),
    1521: ("Oracle DB", "Database — should not face the internet."),
    3306: ("MySQL", "Database — should not face the internet."),
    3389: ("RDP", "Remote Desktop — top ransomware entry vector."),
    5432: ("PostgreSQL", "Database — should not face the internet."),
    5900: ("VNC", "Remote desktop; often unauthenticated."),
    6379: ("Redis", "Frequently unauthenticated — RCE risk."),
    8080: ("HTTP-alt", "Proxies / app servers / admin panels."),
    9200: ("Elasticsearch", "Often unauthenticated data exposure."),
    11211: ("Memcached", "UDP amplification + data exposure."),
    27017: ("MongoDB", "Historically unauthenticated data leaks."),
    554: ("RTSP", "IP-camera streams."),
    3700: ("ONVIF", "IP-camera control."),
}


def tool_port(q):
    """Bare port number -> service + exposure notes (offline reference)."""
    s = q.strip()
    if not s.isdigit() or not (0 < int(s) <= 65535):
        return {"error": "give a port number 1-65535"}
    p = int(s)
    if p in _PORT_DB:
        name, risk = _PORT_DB[p]
        return {"port": p, "service": name, "exposure_note": risk, "well_known": p < 1024}
    return {"port": p, "service": "unknown / ephemeral",
            "exposure_note": "Not a common well-known port.",
            "well_known": p < 1024}


# ===========================================================================
# NETWORK  (extends ip / asn / domain)
# ===========================================================================
def tool_ssh(q):
    """Grab an SSH server banner from a host (per-target probe)."""
    host = _host(q)
    port = 22
    if ":" in q.split("//")[-1]:
        tail = q.split("//")[-1]
        if tail.count(":") == 1 and tail.split(":")[1].split("/")[0].isdigit():
            port = int(tail.split(":")[1].split("/")[0])
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as s:
            s.settimeout(TIMEOUT)
            banner = s.recv(256).decode("latin-1", "replace").strip()
        soft = banner.split(" ")[0] if banner else ""
        return {"host": host, "port": port, "banner": banner,
                "software": soft.replace("SSH-2.0-", "").replace("SSH-1.99-", ""),
                "note": "Per-target probe. Compare software version against known CVEs."}
    except Exception as e:
        return {"error": f"{host}:{port} — {e}"}


def tool_hostsearch(q):
    """Forward-DNS host enumeration for a domain (hackertarget, keyless)."""
    host = _host(q)
    try:
        r = _get("https://api.hackertarget.com/hostsearch/", params={"q": host})
        txt = r.text.strip()
        if "error" in txt.lower() or "API count" in txt:
            return {"domain": host, "error": txt[:120]}
        rows = [ln.split(",") for ln in txt.splitlines() if "," in ln]
        return {"domain": host, "count": len(rows),
                "hosts": [{"name": n, "ip": ip} for n, ip in rows][:100]}
    except Exception as e:
        return {"error": str(e)}


def tool_peeringnet(q):
    """PeeringDB network record for an ASN (keyless): peering policy, traffic."""
    s = q.strip().lower().replace("as", "")
    if not s.isdigit():
        return {"error": "give an ASN like AS15169"}
    try:
        r = _get("https://www.peeringdb.com/api/net", params={"asn": s})
        data = r.json().get("data", [])
        if not data:
            return {"asn": "AS" + s, "error": "not in PeeringDB"}
        d = data[0]
        return {"asn": "AS" + s, "name": d.get("name"), "aka": d.get("aka"),
                "website": d.get("website"), "type": d.get("info_type"),
                "traffic": d.get("info_traffic"), "scope": d.get("info_scope"),
                "ix_count": d.get("ix_count"), "fac_count": d.get("fac_count"),
                "policy": d.get("policy_general"), "notes": (d.get("notes") or "")[:200]}
    except Exception as e:
        return {"error": str(e)}


# ===========================================================================
# GEO  (extends coords)
# ===========================================================================
def tool_nearbywiki(q):
    """Coordinates -> nearby Wikipedia places (geosearch, keyless)."""
    m = re.match(r"^\s*(-?\d{1,3}(?:\.\d+)?)\s*[,; ]\s*(-?\d{1,3}(?:\.\d+)?)\s*$", q)
    if not m:
        return {"error": "give coordinates like 48.8584,2.2945"}
    lat, lon = m.group(1), m.group(2)
    try:
        r = _get("https://en.wikipedia.org/w/api.php", params={
            "action": "query", "list": "geosearch",
            "gscoord": f"{lat}|{lon}", "gsradius": 5000, "gslimit": 15,
            "format": "json"})
        places = r.json().get("query", {}).get("geosearch", [])
        return {"lat": float(lat), "lon": float(lon), "found": len(places),
                "places": [{"title": p["title"], "lat": p["lat"], "lon": p["lon"],
                            "dist_m": p["dist"],
                            "url": "https://en.wikipedia.org/?curid=" + str(p["pageid"])}
                           for p in places]}
    except Exception as e:
        return {"error": str(e)}


# ===========================================================================
# REGISTRY  (merged into osint.TOOLS)
# ===========================================================================

# ── extension pack 3 ──────────────────────────────────────────────────────────────
def tool_doi(q):
    """Resolve a DOI to publication metadata via Crossref (keyless)."""
    doi = re.sub(r"^https?://(dx\.)?doi\.org/", "", q.strip(), flags=re.I)
    if not doi.startswith("10."):
        return {"error": "give a DOI like 10.1038/nature12373"}
    try:
        m = _get(f"https://api.crossref.org/works/{urllib.parse.quote(doi)}").json().get("message", {})
        auth = [f"{a.get('given','')} {a.get('family','')}".strip()
                for a in m.get("author", [])][:20]
        return {"doi": doi, "title": (m.get("title") or [None])[0],
                "type": m.get("type"), "publisher": m.get("publisher"),
                "container": (m.get("container-title") or [None])[0],
                "published": (m.get("published", {}).get("date-parts") or [[None]])[0],
                "authors": auth, "references": m.get("reference-count"),
                "cited_by": m.get("is-referenced-by-count"), "url": m.get("URL")}
    except Exception as e:
        return {"error": str(e)}


def tool_crossrefauthor(q):
    """Search Crossref for works by author/keyword (keyless)."""
    s = q.strip()
    try:
        r = _get("https://api.crossref.org/works",
                 params={"query.author": s, "rows": 8, "select": "title,DOI,published,container-title"})
        items = r.json().get("message", {}).get("items", [])
        return {"query": s, "count": len(items),
                "works": [{"title": (i.get("title") or [None])[0], "doi": i.get("DOI"),
                           "year": (i.get("published", {}).get("date-parts") or [[None]])[0][0]}
                          for i in items]}
    except Exception as e:
        return {"error": str(e)}


def tool_orcidworks(q):
    """List an ORCID researcher's recent works (keyless public API)."""
    oid = q.strip().upper().replace("HTTPS://ORCID.ORG/", "")
    if not re.fullmatch(r"\d{4}-\d{4}-\d{4}-\d{3}[\dX]", oid):
        return {"error": "give an ORCID like 0000-0002-1825-0097"}
    try:
        r = _get(f"https://pub.orcid.org/v3.0/{oid}/works",
                 headers={"Accept": "application/json"})
        groups = r.json().get("group", [])
        titles = []
        for g in groups[:20]:
            s = g.get("work-summary", [{}])[0]
            t = s.get("title", {}).get("title", {}).get("value")
            yr = s.get("publication-date", {}).get("year", {})
            titles.append({"title": t, "year": yr.get("value") if yr else None,
                           "type": s.get("type")})
        return {"orcid": oid, "work_count": len(groups), "recent_works": titles}
    except Exception as e:
        return {"error": str(e)}


def tool_isbnmeta(q):
    """ISBN -> book metadata (title/authors/subjects) via OpenLibrary (keyless)."""
    isbn = re.sub(r"[- ]", "", q.strip())
    if not re.fullmatch(r"\d{9}[\dxX]|\d{13}", isbn):
        return {"error": "give a 10- or 13-digit ISBN"}
    try:
        r = _get("https://openlibrary.org/api/books",
                 params={"bibkeys": f"ISBN:{isbn}", "format": "json", "jscmd": "data"})
        d = r.json().get(f"ISBN:{isbn}")
        if not d:
            return {"isbn": isbn, "found": False, "note": "not in OpenLibrary"}
        return {"isbn": isbn, "title": d.get("title"),
                "authors": [a.get("name") for a in d.get("authors", [])],
                "publishers": [p.get("name") for p in d.get("publishers", [])],
                "published": d.get("publish_date"),
                "pages": d.get("number_of_pages"),
                "subjects": [s.get("name") for s in d.get("subjects", [])][:12],
                "url": d.get("url")}
    except Exception as e:
        return {"error": str(e)}


def tool_sopostuser(q):
    """StackOverflow user profile + reputation by numeric id (keyless)."""
    uid = q.strip()
    if not uid.isdigit():
        return {"error": "give a numeric StackOverflow user id"}
    try:
        r = _get(f"https://api.stackexchange.com/2.3/users/{uid}",
                 params={"site": "stackoverflow"})
        items = r.json().get("items", [])
        if not items:
            return {"user_id": uid, "found": False}
        u = items[0]
        return {"user_id": uid, "name": u.get("display_name"),
                "reputation": u.get("reputation"), "badges": u.get("badge_counts"),
                "location": u.get("location"), "created": u.get("creation_date"),
                "link": u.get("link")}
    except Exception as e:
        return {"error": str(e)}


# ===========================================================================
# THREAT / BREACH  (keyless public lists)
# ===========================================================================
def tool_breachsearch(q):
    """Search the public HIBP breach catalog by name/domain (keyless list).

    Note: this is the PUBLIC breach metadata list — NOT account lookup
    (that needs a key). Tells you what a breach was, not who was in it."""
    s = q.strip().lower()
    try:
        r = _get("https://haveibeenpwned.com/api/v3/breaches")
        hits = [b for b in r.json()
                if s in b.get("Name", "").lower() or s in b.get("Domain", "").lower()
                or s in b.get("Title", "").lower()]
        return {"query": s, "matches": len(hits),
                "breaches": [{"name": b["Name"], "domain": b.get("Domain"),
                              "date": b.get("BreachDate"), "accounts": b.get("PwnCount"),
                              "data": b.get("DataClasses")} for b in hits[:15]]}
    except Exception as e:
        return {"error": str(e)}


def tool_feodoips(q):
    """Is this IP on the abuse.ch Feodo C2 blocklist (keyless)."""
    ip = _host(q)
    try:
        r = _get("https://feodotracker.abuse.ch/downloads/ipblocklist.json")
        hits = [e for e in r.json() if e.get("ip_address") == ip]
        return {"ip": ip, "listed": bool(hits),
                "entries": [{"port": h.get("port"), "malware": h.get("malware"),
                             "first_seen": h.get("first_seen"), "status": h.get("status")}
                            for h in hits]}
    except Exception as e:
        return {"error": str(e)}



__all__ = [name for name in dir() if not name.startswith("__")]
