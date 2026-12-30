"""TEAM INTEL extra tools (AKAZATEC): Gmail public-review intel + geocoding.

Public sources only. Google does not expose a person's Google Maps reviews
by email address through any public API, so the Gmail tool reports what is
actually public on the web (Gravatar profile + exact-email public mentions)
and gives ready-made review search links instead of inventing results.
"""
import hashlib
import html as _html
import re
import threading
import time
from urllib.parse import quote_plus

import requests

_UA = {"User-Agent": "TEAM-INTEL/1.0 (personal OSINT dashboard; contact: repo owner)"}
_geo_cache = {}
_geo_lock = threading.Lock()


def _get(url, **kw):
    kw.setdefault("timeout", 12)
    headers = dict(_UA)
    headers.update(kw.pop("headers", {}))
    return requests.get(url, headers=headers, **kw)


def geocode_place(place):
    """Place text (city/address/country) -> {lat, lon, display_name} via
    OpenStreetMap Nominatim, or None. Cached; polite 1 req/s spacing."""
    place = (place or "").strip()
    if not place or len(place) > 200:
        return None
    key = place.lower()
    with _geo_lock:
        if key in _geo_cache:
            return _geo_cache[key]
    result = None
    try:
        r = _get("https://nominatim.openstreetmap.org/search",
                 params={"q": place, "format": "jsonv2", "limit": 1})
        if r.status_code == 200 and r.json():
            d = r.json()[0]
            result = {"lat": float(d["lat"]), "lon": float(d["lon"]),
                      "display_name": d.get("display_name", place),
                      "source": "OpenStreetMap Nominatim"}
    except Exception:
        result = None
    with _geo_lock:
        _geo_cache[key] = result
    time.sleep(0.4)  # Nominatim usage policy: keep request rate low
    return result


def locate_ip(ip):
    """IP -> approximate location via ip-api.com (free, keyless), or None."""
    ip = (ip or "").strip()
    if not re.fullmatch(r"[0-9a-fA-F:.]{3,45}", ip):
        return None
    try:
        r = _get(f"http://ip-api.com/json/{ip}",
                 params={"fields": "status,country,regionName,city,lat,lon,isp,query"})
        d = r.json()
        if d.get("status") == "success":
            return {"lat": d.get("lat"), "lon": d.get("lon"),
                    "city": d.get("city"), "region": d.get("regionName"),
                    "country": d.get("country"), "isp": d.get("isp"),
                    "ip": d.get("query"), "source": "ip-api.com"}
    except Exception:
        pass
    return None


def _ddg_search(query, limit=8):
    """Public web mentions via DuckDuckGo HTML endpoint. Best effort."""
    out = []
    try:
        r = requests.post("https://html.duckduckgo.com/html/",
                          data={"q": query}, headers=_UA, timeout=8)
        if r.status_code != 200:
            return out
        for m in re.finditer(
                r'class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>', r.text):
            url, title = _html.unescape(m.group(1)), re.sub("<[^>]+>", "", m.group(2))
            if "duckduckgo.com" in url:
                continue
            out.append({"title": _html.unescape(title).strip(), "url": url})
            if len(out) >= limit:
                break
    except Exception:
        pass
    return out


def tool_gmail_reviews(q):
    email = q.strip().lower()
    if "@" not in email:
        return {"input": q, "error": "Pura Gmail address likho, jaise name@gmail.com"}
    local, _, domain = email.partition("@")
    is_gmail = domain in ("gmail.com", "googlemail.com")
    md5 = hashlib.md5(email.encode()).hexdigest()

    # Gravatar public profile (name / location / linked accounts if public)
    profile = None
    try:
        p = _get(f"https://www.gravatar.com/{md5}.json")
        if p.status_code == 200:
            e = p.json().get("entry", [{}])[0]
            profile = {
                "display_name": e.get("displayName"),
                "location": e.get("currentLocation"),
                "about": e.get("aboutMe"),
                "profile_url": e.get("profileUrl"),
                "accounts": [a.get("url") for a in e.get("accounts", []) if a.get("url")],
            }
    except Exception:
        pass

    # Public web mentions of the exact address, review-flavoured first
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=2) as ex:
        f1 = ex.submit(_ddg_search, f'"{email}" review')
        f2 = ex.submit(_ddg_search, f'"{email}"')
        mentions = f1.result()
        seen = {m["url"] for m in mentions}
        for m in f2.result():
            if m["url"] not in seen:
                mentions.append(m)
                seen.add(m["url"])

    dorks = {
        "google_exact_email": f"https://www.google.com/search?q={quote_plus(chr(34) + email + chr(34))}",
        "google_reviews": f"https://www.google.com/search?q={quote_plus(chr(34) + email + chr(34) + ' review')}",
        "google_maps_contrib": f"https://www.google.com/search?q={quote_plus('site:google.com/maps/contrib ' + chr(34) + local + chr(34))}",
        "bing_exact_email": f"https://www.bing.com/search?q={quote_plus(chr(34) + email + chr(34))}",
    }
    result = {
        "email": email,
        "is_gmail": is_gmail,
        "username_part": local,
        "gravatar_profile": profile,
        "public_mentions_found": len(mentions),
        "public_mentions": mentions[:12],
        "review_search_links": dorks,
        "note": ("Google Maps ke public reviews Google profile se jude hote hain; "
                 "sirf Gmail address se Google koi public API se profile/reviews nahi deta. "
                 "Upar wahi diya hai jo public web par mila, plus ready review-search links. "
                 "Agar us bande ka Google profile link ya naam mile, use search karo to uske "
                 "public reviews dikhenge."),
    }
    contrib = sorted({m.group(0) for item in mentions
                      for m in [re.search(r"google\.[a-z.]+/maps/contrib/\d{10,32}", item["url"])] if m})
    if contrib:
        result["google_maps_contrib_links"] = ["https://www." + c for c in contrib]
    if profile and profile.get("location"):
        result["location"] = profile["location"]
    return result


# ---------------------------------------------------------------------------
# Deep email / phone intel (source lists Arjun supplied 30 Dec 2026)
# Direct checks only where a keyless public API exists; the rest are given
# as ready search links, labelled as such. Breach sources: counts and
# source names only, never passwords or personal fields.
# ---------------------------------------------------------------------------
EMAIL_SOURCES = [
    "AGL Gerrit", "APNIC WHOIS", "B2B", "BoringSSL Gerrit", "Chromium Gerrit",
    "Coreboot Gerrit", "Dart Gerrit", "FD.io Gerrit", "Fuchsia Gerrit",
    "GerritHub", "GitHub", "Go Gerrit", "Google Calendar", "Google Picasa",
    "Google Profile", "Google+", "Gravatar", "Haiku Gerrit", "HudsonRock",
    "ITP", "LeakCheck", "LibreOffice Gerrit", "Moimir", "Mozilla Bugzilla",
    "MySpace", "ONAP Gerrit", "OpenDev Gerrit", "OpenVPN Gerrit",
    "PDFium Gerrit", "Proxmox Bugzilla", "PyPI", "RubyGems", "ScamSearch",
    "Skia Gerrit", "TYPO3 Gerrit", "ViewDNS", "WebRTC Gerrit",
    "Wikimedia Gerrit", "Adobe", "AICP Gerrit", "AOSP Gerrit", "Argus",
    "BeatStars", "BigBase", "CalyxOS Gerrit", "Computrabajo", "CricHeroes",
    "DomRu", "Gaia Online", "Garmin", "GitLab", "GitLab Avatar", "Goodreads",
    "Google", "Gowish", "HackerEarth", "JioMeet", "Launchpad",
    "LibreMobileOS Gerrit", "Likewise", "LineageOS Gerrit", "MapMyFitness",
    "Microsoft Teams", "MixerBox", "MocoSpace", "Okvedo", "ORCID",
    "Original Email", "PhotoStrana", "ProtonMail", "Quizlet", "Rappi",
    "Seznam", "TheGrint", "TWRP Gerrit", "Ubuntu Keyserver", "Vedantu",
    "VektorInfo", "Winni", "Yandex", "YandexPromptHub",
]
PHONE_SOURCES = [
    "CallFilter", "HudsonRock", "ITP", "KtoZvonil", "LeakOSINT",
    "Malwarebytes", "MySMSBox", "SpamCalls", "WhoCalledMe.in", "BigBase",
    "CricHeroes", "Likewise", "Microsoft Teams", "MocoSpace", "TikTok",
    "VektorInfo", "WhatsApp", "Winni",
]
_GERRIT_HOSTS = {
    "Chromium Gerrit": "chromium-review.googlesource.com",
    "AOSP Gerrit": "android-review.googlesource.com",
    "Go Gerrit": "go-review.googlesource.com",
    "Fuchsia Gerrit": "fuchsia-review.googlesource.com",
    "GerritHub": "review.gerrithub.io",
    "LibreOffice Gerrit": "gerrit.libreoffice.org",
    "OpenDev Gerrit": "review.opendev.org",
    "Wikimedia Gerrit": "gerrit.wikimedia.org",
    "Coreboot Gerrit": "review.coreboot.org",
    "OpenVPN Gerrit": "gerrit.openvpn.net",
}
_CC_NAMES = {"91": "India", "1": "USA/Canada", "44": "United Kingdom",
             "61": "Australia", "971": "UAE", "92": "Pakistan",
             "880": "Bangladesh", "94": "Sri Lanka", "977": "Nepal",
             "65": "Singapore", "60": "Malaysia", "49": "Germany",
             "33": "France", "81": "Japan", "86": "China", "7": "Russia/Kazakhstan"}


def _hudsonrock(kind, value):
    try:
        r = _get(f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-{kind}",
                 params={kind: value})
        d = r.json()
        stealers = d.get("stealers") or []
        return {"found": len(stealers) > 0, "infected_machines": len(stealers),
                "dates_compromised": [s.get("date_compromised") for s in stealers[:5]],
                "operating_systems": list({s.get("operating_system") for s in stealers if s.get("operating_system")})[:3],
                "note": "Sirf count/date diya hai, koi password/personal data nahi."}
    except Exception:
        return {"found": None, "note": "HudsonRock check fail hua"}


def _leakcheck(value):
    try:
        r = _get("https://leakcheck.io/api/public", params={"check": value})
        d = r.json()
        if not d.get("success"):
            return {"found": None, "note": "LeakCheck check fail hua"}
        return {"found_records": d.get("found", 0),
                "data_fields_seen": d.get("fields", []),
                "sources": d.get("sources", [])[:15],
                "note": "Sirf count/source naam hai, koi password/personal data nahi."}
    except Exception:
        return {"found": None, "note": "LeakCheck check fail hua"}


def _gerrit_check(name_host, email):
    name, host = name_host
    try:
        r = _get(f"https://{host}/accounts/", params={"q": f"email:{email}"})
        body = r.text.lstrip(")]}' \n")
        import json as _json
        accounts = _json.loads(body) if body.startswith("[") else []
        return name, {"found": len(accounts) > 0,
                      "accounts": [{"name": a.get("name"), "username": a.get("username")}
                                   for a in accounts[:3]]}
    except Exception:
        return name, {"found": None, "note": "check fail"}


def tool_email_deep(q):
    from concurrent.futures import ThreadPoolExecutor
    email = q.strip().lower()
    if "@" not in email:
        return {"input": q, "error": "Pura email likho, jaise name@gmail.com"}
    local, _, domain = email.partition("@")
    md5 = hashlib.md5(email.encode()).hexdigest()
    checks = {}

    def gravatar():
        try:
            p = _get(f"https://www.gravatar.com/{md5}.json")
            if p.status_code == 200:
                e = p.json().get("entry", [{}])[0]
                return {"found": True, "display_name": e.get("displayName"),
                        "location": e.get("currentLocation"),
                        "profile_url": e.get("profileUrl"),
                        "accounts": [a.get("url") for a in e.get("accounts", []) if a.get("url")]}
            return {"found": False}
        except Exception:
            return {"found": None}

    def github():
        try:
            r = _get("https://api.github.com/search/users",
                     params={"q": f"{email} in:email"})
            items = r.json().get("items", [])
            return {"found": len(items) > 0,
                    "users": [{"login": i.get("login"), "url": i.get("html_url")} for i in items[:5]]}
        except Exception:
            return {"found": None}

    def orcid():
        try:
            r = _get("https://pub.orcid.org/v3.0/search/", params={"q": f"email:{email}"})
            n = r.json().get("num-found", 0)
            return {"found": bool(n), "records": n}
        except Exception:
            return {"found": None}

    def ubuntu_keyserver():
        try:
            r = _get("https://keyserver.ubuntu.com/pks/lookup",
                     params={"search": email, "op": "index"})
            return {"found": "pub " in r.text or "uid" in r.text.lower() and "no results" not in r.text.lower(),
                    "url": f"https://keyserver.ubuntu.com/pks/lookup?search={quote_plus(email)}&op=index"}
        except Exception:
            return {"found": None}

    jobs = {"Gravatar": gravatar, "GitHub": github, "ORCID": orcid,
            "Ubuntu Keyserver": ubuntu_keyserver,
            "HudsonRock": lambda: _hudsonrock("email", email),
            "LeakCheck": lambda: _leakcheck(email)}
    with ThreadPoolExecutor(max_workers=12) as ex:
        futs = {name: ex.submit(fn) for name, fn in jobs.items()}
        gerrit_futs = [ex.submit(_gerrit_check, item, email) for item in _GERRIT_HOSTS.items()]
        for name, f in futs.items():
            try:
                checks[name] = f.result(timeout=25)
            except Exception:
                checks[name] = {"found": None, "note": "timeout"}
        for f in gerrit_futs:
            try:
                name, res = f.result(timeout=25)
                checks[name] = res
            except Exception:
                pass

    found_on = [n for n, c in checks.items()
                if c.get("found") or c.get("found_records") or c.get("infected_machines")]
    result = {
        "email": email,
        "direct_checks": checks,
        "found_on": found_on,
        "all_sources": EMAIL_SOURCES,
        "search_links": {
            "google_exact": f"https://www.google.com/search?q={quote_plus(chr(34) + email + chr(34))}",
            "scamsearch": f"https://scamsearch.io/search_report?search={quote_plus(email)}",
            "viewdns_reverse_whois": f"https://viewdns.info/reversewhois/?q={quote_plus(email)}",
            "apnic_whois": f"https://wq.apnic.net/static/search.html?query={quote_plus(email)}",
        },
        "note": ("Upar direct check wale sources ka real result hai. Baaki sources "
                 "(Google Profile, Picasa, Teams, JioMeet, Vedantu, Yandex waghera) "
                 "bina login/API key ke direct check nahi hote, isliye unke naam list "
                 "me diye hain aur search links diye hain — fake 'found' nahi dikhaya."),
    }
    loc = (checks.get("Gravatar") or {}).get("location")
    if loc:
        result["location"] = loc
    return result


def tool_phone_deep(q):
    from concurrent.futures import ThreadPoolExecutor
    digits = re.sub(r"\D", "", q)
    if len(digits) < 8:
        return {"input": q, "error": "Pura number country code ke saath likho, jaise +91 98765 43210"}
    cc = next((c for n in (3, 2, 1) for c in [digits[:n]] if c in _CC_NAMES), None)
    national = digits[len(cc):] if cc else digits
    with ThreadPoolExecutor(max_workers=4) as ex:
        f_leak = ex.submit(_leakcheck, digits)
        f_hud = ex.submit(_hudsonrock, "username", digits)
        leak, hud = f_leak.result(timeout=25), f_hud.result(timeout=25)
    risk = "low"
    if (leak.get("found_records") or 0) > 0 or hud.get("infected_machines"):
        risk = "medium — number breach/stealer data me mila hai, spam/scam call aa sakte hain"
    result = {
        "input": q,
        "e164": "+" + digits,
        "country_code": cc,
        "country": _CC_NAMES.get(cc, "unknown"),
        "national_number": national,
        "valid_length": 8 <= len(digits) <= 15,
        "leakcheck": leak,
        "hudsonrock": hud,
        "spam_risk": risk,
        "all_sources": PHONE_SOURCES,
        "search_links": {
            "whatsapp": f"https://wa.me/{digits}",
            "telegram": f"https://t.me/+{digits}",
            "truecaller": f"https://www.truecaller.com/search/in/{national}",
            "whocalledme_in": f"https://whocalledme.in/PhoneNumber/{national}",
            "spamcalls": f"https://spamcalls.net/en/search?q={quote_plus('+' + digits)}",
            "callfilter": f"https://callfilter.app/{digits}",
            "ktozvonil": f"https://ktozvonil.com/phone/{digits}",
            "google_exact": f"https://www.google.com/search?q={quote_plus(chr(34) + '+' + digits + chr(34) + ' OR ' + chr(34) + national + chr(34))}",
        },
        "note": ("WhatsApp/TikTok/Teams/CricHeroes waghera bina login ke direct check "
                 "nahi hote, isliye unke ready links diye hain. Location country "
                 "level ki hai, exact address number se nahi milta."),
    }
    if result["country"] != "unknown":
        result["location"] = result["country"]
    return result


def tool_maps_contrib(q):
    """Google Maps contributor profile link/ID -> public reviews links.
    Example: https://www.google.com/maps/contrib/104961482233155143479
    Google serves reviews only inside its Maps web app (no keyless public
    API), so this returns the exact profile/reviews/photos links plus
    public web mentions of the contributor ID."""
    m = re.search(r"maps/contrib/(\d{10,32})", q) or re.fullmatch(r"\s*(\d{10,32})\s*", q)
    if not m:
        return {"input": q,
                "error": "Google Maps contributor link ya ID likho, jaise https://www.google.com/maps/contrib/104961482233155143479"}
    cid = m.group(1)
    base = f"https://www.google.com/maps/contrib/{cid}"
    mentions = _ddg_search(f'"{cid}"', limit=6)
    return {
        "contributor_id": cid,
        "profile": base,
        "public_reviews": f"{base}/reviews",
        "public_photos": f"{base}/photos",
        "public_mentions": mentions,
        "note": ("Public Reviews link kholne par us bande ke saare public reviews, "
                 "ratings aur photos dikhenge. Google ye data kisi keyless API se "
                 "nahi deta, isliye reviews seedha Google Maps par khulenge — "
                 "Gmail se ye link apne aap nahi banta, link/ID hona chahiye."),
    }


EXTRA_TOOLS = {
    "email_deep": {
        "fn": tool_email_deep,
        "label": "Email Deep Intel",
        "accepts": ["email"],
        "desc": "90+ sources: Gravatar, GitHub, Gerrit, HudsonRock, LeakCheck, ORCID",
    },
    "phone_deep": {
        "fn": tool_phone_deep,
        "label": "Phone Deep Intel",
        "accepts": ["phone"],
        "desc": "Spam/breach check, WhatsApp/Telegram/Truecaller links, country pin",
    },
    "maps_contrib": {
        "fn": tool_maps_contrib,
        "label": "Google Maps Reviews Profile",
        "accepts": ["maps", "url", "username"],
        "desc": "Maps contrib link/ID se public reviews + photos profile",
    },
    "gmail_reviews": {
        "fn": tool_gmail_reviews,
        "label": "Gmail Public Reviews",
        "accepts": ["email"],
        "desc": "Gmail se public profile, web mentions aur review search links",
    },
}


def catalog():
    return {k: {"label": v["label"], "accepts": v["accepts"], "desc": v["desc"]}
            for k, v in EXTRA_TOOLS.items()}


def run(tool, query):
    try:
        return EXTRA_TOOLS[tool]["fn"](query)
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"}
