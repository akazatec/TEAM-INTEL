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
    if profile and profile.get("location"):
        result["location"] = profile["location"]
    return result


EXTRA_TOOLS = {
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
