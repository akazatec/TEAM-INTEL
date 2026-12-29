"""TEAM INTEL tool functions, part 5 of 6.

TEAM INTEL by AKAZATEC. Based on OSINT Terminal by Rojan Sapkota
(MIT License; see LICENSE). Split into modules so each file stays
small and readable; tool order and behaviour are unchanged.
"""

from .common import *  # noqa: F401,F403
from .tools_01 import *  # noqa: F401,F403
from .tools_02 import *  # noqa: F401,F403
from .tools_03 import *  # noqa: F401,F403
from .tools_04 import *  # noqa: F401,F403

def tool_jsonfmt(q):
    """Validate + pretty-print JSON and report structure stats (offline)."""
    try:
        obj = _json.loads(q)
    except Exception as e:
        return {"input": q[:80], "valid": False, "error": str(e)}
    keys = set()
    depth = [0]

    def walk(o, d):
        depth[0] = max(depth[0], d)
        if isinstance(o, dict):
            keys.update(o.keys())
            for v in o.values():
                walk(v, d + 1)
        elif isinstance(o, list):
            for v in o:
                walk(v, d + 1)
    walk(obj, 1)
    return {"valid": True, "type": type(obj).__name__,
            "max_depth": depth[0], "unique_keys": len(keys),
            "pretty": _json.dumps(obj, indent=2)[:4000]}


def tool_passentropy(q):
    """Estimate password entropy and offline crack time (offline)."""
    s = q
    pool = 0
    if re.search(r"[a-z]", s):
        pool += 26
    if re.search(r"[A-Z]", s):
        pool += 26
    if re.search(r"\d", s):
        pool += 10
    if re.search(r"[^A-Za-z0-9]", s):
        pool += 33
    bits = len(s) * math.log2(pool) if pool else 0
    guesses = 2 ** bits / 2
    secs = guesses / 1e11  # 100B guesses/sec offline
    return {"length": len(s), "charset_size": pool,
            "entropy_bits": round(bits, 1),
            "strength": ("very weak" if bits < 28 else "weak" if bits < 36
                         else "reasonable" if bits < 60 else "strong"
                         if bits < 128 else "very strong"),
            "offline_crack_time_s": round(secs, 1),
            "note": "Assumes random chars; real passwords are weaker (patterns)."}


# ===========================================================================
# MORE KEYLESS LIVE  +  OFFLINE CONVERTERS
# ===========================================================================
def tool_cryptoprice(q):
    """Live crypto price + 24h change (CoinGecko, keyless)."""
    sym = re.sub(r"[^a-z0-9 -]", "", q.strip().lower()).replace(" ", "-")
    ids = {"btc": "bitcoin", "eth": "ethereum", "xrp": "ripple",
           "ltc": "litecoin", "doge": "dogecoin", "sol": "solana",
           "ada": "cardano", "bnb": "binancecoin"}
    cid = ids.get(sym, sym)
    r = _get("https://api.coingecko.com/api/v3/simple/price",
             params={"ids": cid, "vs_currencies": "usd,eur",
                     "include_24hr_change": "true", "include_market_cap": "true"})
    d = r.json().get(cid)
    if not d:
        return {"input": q, "error": f"coin '{cid}' not found (try full id e.g. bitcoin)"}
    return {"coin": cid, "usd": d.get("usd"), "eur": d.get("eur"),
            "change_24h_pct": round(d.get("usd_24h_change", 0), 2),
            "market_cap_usd": d.get("usd_market_cap")}


def tool_agify(q):
    """Predict a person's age from their first name (agify.io, keyless)."""
    name = re.sub(r"[^a-zA-Z]", "", q.split()[0] if q.split() else q)
    r = _get("https://api.agify.io", params={"name": name})
    d = r.json()
    return {"name": d.get("name"), "predicted_age": d.get("age"),
            "sample_count": d.get("count")}


def tool_genderize(q):
    """Predict gender from a first name (genderize.io, keyless)."""
    name = re.sub(r"[^a-zA-Z]", "", q.split()[0] if q.split() else q)
    r = _get("https://api.genderize.io", params={"name": name})
    d = r.json()
    return {"name": d.get("name"), "gender": d.get("gender"),
            "probability": d.get("probability"), "sample_count": d.get("count")}


def tool_nationalize(q):
    """Predict likely nationality from a name (nationalize.io, keyless)."""
    name = re.sub(r"[^a-zA-Z]", "", q.split()[0] if q.split() else q)
    r = _get("https://api.nationalize.io", params={"name": name})
    d = r.json()
    return {"name": d.get("name"),
            "countries": [{"country": c["country_id"],
                           "probability": round(c["probability"], 3)}
                          for c in d.get("country", [])[:5]]}


def tool_randomuser(q):
    """Generate a synthetic identity (randomuser.me, keyless) — sockpuppet ref."""
    r = _get("https://randomuser.me/api/")
    u = r.json()["results"][0]
    return {"name": f"{u['name']['first']} {u['name']['last']}",
            "gender": u["gender"], "email": u["email"],
            "username": u["login"]["username"], "phone": u["phone"],
            "location": f"{u['location']['city']}, {u['location']['country']}",
            "dob": u["dob"]["date"][:10], "picture": u["picture"]["large"],
            "note": "Synthetic; for research/sockpuppet hygiene only."}


def tool_holidays(q):
    """Public holidays for a country this year (nager.at, keyless). 'US' / 'GB'."""
    cc = re.sub(r"[^A-Za-z]", "", q.strip())[:2].upper() or "US"
    r = _get(f"https://date.nager.at/api/v3/PublicHolidays/2026/{cc}")
    if r.status_code != 200:
        return {"country": cc, "error": f"HTTP {r.status_code} (use ISO code like US, GB, DE)"}
    return {"country": cc, "year": 2026,
            "holidays": [{"date": h["date"], "name": h["name"],
                          "local": h["localName"]} for h in r.json()]}


def tool_binarytext(q):
    """Text <-> 8-bit binary (offline, auto-direction)."""
    s = q.strip()
    if re.fullmatch(r"[01\s]+", s) and "0" in s + "1":
        bits = re.sub(r"\s", "", s)
        chars = [chr(int(bits[i:i + 8], 2)) for i in range(0, len(bits) - len(bits) % 8, 8)]
        return {"input": q, "mode": "binary->text", "text": "".join(chars)}
    return {"input": q, "mode": "text->binary",
            "binary": " ".join(format(ord(c), "08b") for c in s)}


def tool_rot47(q):
    """ROT47 over printable ASCII (offline, self-inverse)."""
    out = "".join(chr(33 + (ord(c) - 33 + 47) % 94) if 33 <= ord(c) <= 126 else c
                  for c in q)
    return {"input": q, "rot47": out}


def tool_ascii85(q):
    """Ascii85 encode / decode (offline, auto-detects)."""
    try:
        dec = base64.a85decode(q.encode()).decode("utf-8")
        if dec.isprintable():
            return {"input": q, "mode": "decode", "text": dec}
    except Exception:
        pass
    return {"input": q, "mode": "encode",
            "ascii85": base64.a85encode(q.encode()).decode()}


def tool_emoji(q):
    """Emoji <-> Unicode name / codepoint (offline, unicodedata)."""
    s = q.strip()
    if all(c.isascii() and (c.isalpha() or c in " -_") for c in s):
        try:
            ch = unicodedata.lookup(s.upper().replace("_", " ").replace("-", " "))
            return {"input": q, "mode": "name->char", "char": ch,
                    "codepoint": f"U+{ord(ch):04X}"}
        except KeyError:
            return {"input": q, "error": "no Unicode char with that name"}
    out = [{"char": c, "name": unicodedata.name(c, "?"),
            "codepoint": f"U+{ord(c):04X}"} for c in s if not c.isspace()]
    return {"input": q, "mode": "char->name", "chars": out}


def tool_slug(q):
    """Slugify text into a URL-safe slug (offline)."""
    s = unicodedata.normalize("NFKD", q).encode("ascii", "ignore").decode()
    slug = re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")
    return {"input": q, "slug": slug,
            "snake": slug.replace("-", "_"), "length": len(slug)}


def tool_wordcount(q):
    """Text statistics: words, chars, lines, reading time (offline)."""
    words = q.split()
    return {"characters": len(q), "characters_no_spaces": len(re.sub(r"\s", "", q)),
            "words": len(words), "lines": q.count("\n") + 1,
            "sentences": len(re.findall(r"[.!?]+", q)) or None,
            "avg_word_len": round(sum(len(w) for w in words) / len(words), 1) if words else 0,
            "reading_time_s": round(len(words) / 200 * 60)}


def tool_ipint(q):
    """IPv4 <-> integer <-> hex conversion (offline)."""
    s = q.strip()
    try:
        if "." in s:
            ip = ipaddress.IPv4Address(s)
            n = int(ip)
        else:
            n = int(s, 16) if s.lower().startswith("0x") else int(s)
            ip = ipaddress.IPv4Address(n)
        return {"input": q, "dotted": str(ip), "integer": n,
                "hex": f"0x{n:08x}", "binary": format(n, "032b")}
    except Exception as e:
        return {"input": q, "error": str(e)}


def tool_tempconv(q):
    """Temperature convert across °C/°F/K (offline). e.g. '100C' or '212F'."""
    m = re.match(r"^\s*(-?\d+(?:\.\d+)?)\s*([cCfFkK])\s*$", q.strip())
    if not m:
        return {"input": q, "error": "give e.g. 100C, 72F, 300K"}
    v, unit = float(m.group(1)), m.group(2).upper()
    c = v if unit == "C" else (v - 32) * 5 / 9 if unit == "F" else v - 273.15
    return {"input": q, "celsius": round(c, 2),
            "fahrenheit": round(c * 9 / 5 + 32, 2), "kelvin": round(c + 273.15, 2)}

# ── extension pack 7 ──────────────────────────────────────────────────────────────


def _page(q):
    url = q if q.lower().startswith(("http://", "https://")) else "https://" + q
    return _get(url, headers={"User-Agent": "Mozilla/5.0 (compatible; OSINT/1.0)"}), url


# ===========================================================================
# WORLD EVENTS  (live, keyless) — several emit lat/lon for the globe
# ===========================================================================
def tool_disasters(q):
    """Active natural disasters worldwide (GDACS: quakes/cyclones/floods/etc)."""
    r = _get("https://www.gdacs.org/gdacsapi/api/events/geteventlist/MAP")
    feats = r.json().get("features", [])
    out = []
    for f in feats[:25]:
        p = f.get("properties", {})
        c = (f.get("geometry") or {}).get("coordinates") or []
        lon, lat = (c[0], c[1]) if len(c) >= 2 else (None, None)
        url = p.get("url")
        out.append({"type": p.get("eventtype"), "name": p.get("name") or p.get("htmldescription"),
                    "alert": p.get("alertlevel"), "country": p.get("country"),
                    "lat": lat, "lon": lon, "date": p.get("fromdate"),
                    "url": url.get("report") if isinstance(url, dict) else url})
    return {"source": "GDACS", "count": len(out), "events": out}


def tool_spaceweather(q):
    """Geomagnetic activity now: planetary Kp index + storm level (NOAA SWPC)."""
    r = _get("https://services.swpc.noaa.gov/products/noaa-planetary-k-index.json")
    rows = r.json()
    last = rows[-1]
    # endpoint serves either list-of-dicts or legacy [time, kp, ...] rows
    if isinstance(last, dict):
        kp = float(last.get("Kp", last.get("kp_index", 0)))
        last = [last.get("time_tag"), kp]
    else:
        kp = float(last[1])
    g = ("G5 extreme" if kp >= 9 else "G4 severe" if kp >= 8 else "G3 strong"
         if kp >= 7 else "G2 moderate" if kp >= 6 else "G1 minor" if kp >= 5
         else "none (quiet/unsettled)")
    return {"time_utc": last[0], "kp_index": kp, "geomagnetic_storm": g,
            "aurora_visible": "likely at high latitudes" if kp >= 5 else "unlikely",
            "note": "Kp 0-9; ≥5 = geomagnetic storm."}


def tool_weatheralerts(q):
    """Active US weather alerts near coords (NWS api.weather.gov, US only)."""
    ll = _coords(q)
    if not ll:
        return {"input": q, "error": "give US coordinates 'lat,lon'"}
    r = _get("https://api.weather.gov/alerts/active",
             params={"point": f"{ll[0]},{ll[1]}"})
    if r.status_code != 200:
        return {"lat": ll[0], "lon": ll[1], "error": f"NWS HTTP {r.status_code} (US-only service)"}
    feats = r.json().get("features", [])
    out = [{"event": f["properties"].get("event"),
            "severity": f["properties"].get("severity"),
            "urgency": f["properties"].get("urgency"),
            "headline": f["properties"].get("headline"),
            "expires": f["properties"].get("expires")} for f in feats[:15]]
    return {"lat": ll[0], "lon": ll[1], "count": len(out),
            "alerts": out or "no active alerts at this point"}


def _md(q):
    """Pull MM/DD from query, else today (UTC)."""
    m = re.search(r"(\d{1,2})[/-](\d{1,2})", q)
    if m:
        return int(m.group(1)), int(m.group(2))
    t = datetime.datetime.utcnow()
    return t.month, t.day


def tool_onthisday(q):
    """Historical events on a date (Wikipedia 'On this day'; MM/DD or today)."""
    mm, dd = _md(q)
    r = _get(f"https://en.wikipedia.org/api/rest_v1/feed/onthisday/events/{mm:02d}/{dd:02d}")
    ev = r.json().get("events", [])
    out = [{"year": e.get("year"), "text": e.get("text")} for e in ev[:15]]
    return {"date": f"{mm:02d}/{dd:02d}", "count": len(out), "events": out}


def tool_trendingwiki(q):
    """Most-read English Wikipedia articles today (or YYYY/MM/DD in query)."""
    m = re.search(r"(\d{4})[/-](\d{1,2})[/-](\d{1,2})", q)
    if m:
        y, mo, d = m.groups()
    else:
        t = datetime.datetime.utcnow() - datetime.timedelta(days=1)
        y, mo, d = t.year, t.month, t.day
    r = _get(f"https://en.wikipedia.org/api/rest_v1/feed/featured/{int(y)}/{int(mo):02d}/{int(d):02d}")
    arts = (r.json().get("mostread") or {}).get("articles", [])
    out = [{"title": a.get("normalizedtitle"), "views": a.get("views"),
            "url": (a.get("content_urls") or {}).get("desktop", {}).get("page")}
           for a in arts[:15]]
    return {"date": f"{y}/{int(mo):02d}/{int(d):02d}", "articles": out}


# ===========================================================================
# CRYPTO CHAIN STATS  (live, keyless)
# ===========================================================================
def tool_btcfees(q):
    """Recommended Bitcoin transaction fees in sat/vB (mempool.space)."""
    r = _get("https://mempool.space/api/v1/fees/recommended")
    d = r.json()
    return {"unit": "sat/vB", "fastest": d.get("fastestFee"),
            "half_hour": d.get("halfHourFee"), "hour": d.get("hourFee"),
            "economy": d.get("economyFee"), "minimum": d.get("minimumFee")}


def tool_blockheight(q):
    """Current block height of Bitcoin and Ethereum (live)."""
    out = {}
    try:
        out["bitcoin"] = int(_get("https://mempool.space/api/blocks/tip/height").text)
    except Exception as e:
        out["bitcoin"] = f"error: {e}"
    try:
        out["ethereum"] = _get("https://api.blockcypher.com/v1/eth/main").json().get("height")
    except Exception as e:
        out["ethereum"] = f"error: {e}"
    return out


def tool_cryptomarket(q):
    """Global crypto market: total cap, BTC dominance, 24h volume (CoinGecko)."""
    r = _get("https://api.coingecko.com/api/v3/global")
    d = r.json().get("data", {})
    return {"active_coins": d.get("active_cryptocurrencies"),
            "markets": d.get("markets"),
            "total_market_cap_usd": round(d.get("total_market_cap", {}).get("usd", 0)),
            "total_volume_usd": round(d.get("total_volume", {}).get("usd", 0)),
            "btc_dominance_pct": round(d.get("market_cap_percentage", {}).get("btc", 0), 2),
            "eth_dominance_pct": round(d.get("market_cap_percentage", {}).get("eth", 0), 2),
            "market_cap_change_24h_pct": round(d.get("market_cap_change_percentage_24h_usd", 0), 2)}


def tool_coininfo(q):
    """Coin metadata: categories, algorithm, genesis date, homepage (CoinGecko)."""
    ids = {"btc": "bitcoin", "eth": "ethereum", "xrp": "ripple", "ltc": "litecoin",
           "doge": "dogecoin", "sol": "solana", "ada": "cardano", "bnb": "binancecoin"}
    cid = ids.get(q.strip().lower(), re.sub(r"[^a-z0-9-]", "", q.strip().lower()))
    r = _get(f"https://api.coingecko.com/api/v3/coins/{cid}",
             params={"localization": "false", "tickers": "false",
                     "market_data": "false", "community_data": "false",
                     "developer_data": "false"})
    if r.status_code != 200:
        return {"input": q, "error": f"coin '{cid}' not found"}
    d = r.json()
    return {"id": d.get("id"), "symbol": d.get("symbol"), "name": d.get("name"),
            "categories": [c for c in d.get("categories", []) if c][:6],
            "hashing_algorithm": d.get("hashing_algorithm"),
            "genesis_date": d.get("genesis_date"),
            "homepage": next((u for u in d.get("links", {}).get("homepage", []) if u), None),
            "market_cap_rank": d.get("market_cap_rank")}


# ===========================================================================
# PAGE RECON  (live) — accepts domain/url
# ===========================================================================
def tool_jslibs(q):
    """Enumerate <script> sources & guess JS libraries + versions on a page."""
    r, url = _page(q)
    srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', r.text, re.I)
    libs = {}
    for s in srcs:
        m = re.search(r'/([a-zA-Z][\w.-]*?)[-@/](\d+\.\d+(?:\.\d+)?)', s)
        if m:
            libs[m.group(1).lower()] = m.group(2)
    return {"url": url, "script_count": len(srcs),
            "external_scripts": [s for s in srcs if s.startswith("http")][:25],
            "detected_libraries": libs}


def tool_htmlcomments(q):
    """Extract HTML comments from a page — often leak TODOs, paths, software."""
    r, url = _page(q)
    cms = re.findall(r"<!--(.*?)-->", r.text, re.S)
    cms = [c.strip()[:200] for c in cms if c.strip() and "[if" not in c.lower()]
    return {"url": url, "count": len(cms), "comments": cms[:25]}


def tool_formaudit(q):
    """Enumerate HTML forms & inputs (login/upload/search) — attack surface."""
    r, url = _page(q)
    forms = re.findall(r"<form[^>]*>(.*?)</form>", r.text, re.S | re.I)
    out = []
    for f in forms[:10]:
        action = re.search(r'action=["\']([^"\']*)["\']', f, re.I)
        method = re.search(r'method=["\']([^"\']*)["\']', f, re.I)
        inputs = re.findall(r'<input[^>]*name=["\']([^"\']+)["\']', f, re.I)
        types = re.findall(r'<input[^>]*type=["\']([^"\']+)["\']', f, re.I)
        out.append({"action": action.group(1) if action else None,
                    "method": (method.group(1) if method else "GET").upper(),
                    "inputs": inputs, "has_password": "password" in types,
                    "has_file": "file" in types})
    return {"url": url, "form_count": len(forms), "forms": out}


def tool_metatags(q):
    """OpenGraph / Twitter-card / generator meta tags from a page."""
    r, url = _page(q)
    tags = {}
    for m in re.finditer(r'<meta[^>]+(?:property|name)=["\']([^"\']+)["\'][^>]+content=["\']([^"\']*)["\']', r.text, re.I):
        k = m.group(1).lower()
        if k.startswith(("og:", "twitter:")) or k in ("generator", "description", "author", "keywords"):
            tags[k] = m.group(2)[:200]
    title = re.search(r"<title[^>]*>(.*?)</title>", r.text, re.S | re.I)
    return {"url": url, "title": title.group(1).strip()[:200] if title else None,
            "meta": tags}


def tool_telegram_channel(q):
    """Public Telegram channel preview: title, subscribers, description."""
    name = re.sub(r"^@|^https?://t\.me/(s/)?", "", q.strip())
    r = _get(f"https://t.me/s/{name}", headers={"User-Agent": "Mozilla/5.0"})
    if "tgme_page" not in r.text and "tgme_channel" not in r.text:
        return {"channel": name, "found": False}
    def g(pat):
        m = re.search(pat, r.text, re.S)
        return re.sub(r"<[^>]+>", "", m.group(1)).strip() if m else None
    return {"channel": name, "found": True,
            "title": g(r'tgme_channel_info_header_title[^>]*>.*?<span[^>]*>(.*?)</span'),
            "subscribers": g(r'tgme_channel_info_counter[^>]*>\s*<span class="counter_value"[^>]*>(.*?)</span'),
            "description": g(r'tgme_channel_info_description[^>]*>(.*?)</div'),
            "url": f"https://t.me/{name}"}


def tool_linktree(q):
    """Extract destination links from a Linktree (linktr.ee) profile."""
    name = re.sub(r"^@|^https?://linktr\.ee/", "", q.strip())
    r = _get(f"https://linktr.ee/{name}", headers={"User-Agent": "Mozilla/5.0"})
    if r.status_code != 200:
        return {"profile": name, "found": False}
    links = sorted(set(re.findall(r'"url":"(https?://[^"]+)"', r.text)))
    links = [urllib.parse.unquote(x.encode().decode("unicode_escape"))
             for x in links if "linktr.ee" not in x and "linktree" not in x]
    return {"profile": name, "found": True, "link_count": len(links),
            "links": links[:30], "url": f"https://linktr.ee/{name}"}


# ===========================================================================
# OFFLINE VALIDATORS / CONVERTERS
# ===========================================================================
def _luhn_ok(d):
    s, alt = 0, False
    for ch in reversed(d):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        s += n
        alt = not alt
    return s % 10 == 0


def tool_imei(q):
    """Validate an IMEI (Luhn) and split TAC / serial / check digit (offline)."""
    d = re.sub(r"\D", "", q)
    if len(d) not in (15, 16):
        return {"input": q, "error": "IMEI is 15 digits (or 16 with software ver)"}
    imei14 = d[:14]
    return {"input": q, "imei": d, "valid_luhn": _luhn_ok(d[:15]),
            "tac": d[:8], "fac_or_serial": d[8:14], "check_digit": d[14],
            "lookup": f"https://www.imei.info/?imei={d[:15]}",
            "note": "TAC (first 8) identifies the model; serial is device-unique."}


def tool_creditcard(q):
    """Identify card brand from number pattern + Luhn validity (offline)."""
    d = re.sub(r"\D", "", q)
    brand = ("Visa" if re.match(r"^4\d{12}(\d{3})?(\d{3})?$", d) else
             "Mastercard" if re.match(r"^(5[1-5]\d{14}|2(2[2-9]|[3-6]\d|7[01])\d{12}|2720\d{12})$", d) else
             "Amex" if re.match(r"^3[47]\d{13}$", d) else
             "Discover" if re.match(r"^6(011|5\d{2}|4[4-9]\d)\d{12}$", d) else
             "Diners" if re.match(r"^3(0[0-5]|[68]\d)\d{11}$", d) else
             "JCB" if re.match(r"^35\d{14}$", d) else "unknown")
    return {"input": q, "digits": len(d), "brand": brand,
            "valid_luhn": _luhn_ok(d) if d else False, "iin_bin": d[:6] or None,
            "note": "Pattern + Luhn only; does not mean the card exists/is active."}


def tool_ean(q):
    """EAN-13 / UPC-A / EAN-8 check digit + GS1 country prefix (offline)."""
    d = re.sub(r"\D", "", q)
    if len(d) not in (8, 12, 13, 14):
        return {"input": q, "error": "give an 8/12/13/14-digit barcode"}
    body, check = d[:-1], int(d[-1])
    tot = sum(int(x) * (3 if (len(body) - i) % 2 else 1) for i, x in enumerate(body))
    calc = (10 - tot % 10) % 10
    ean13 = d.zfill(13) if len(d) in (8, 12, 13) else d
    pfx = int(ean13[:3])
    region = ("USA/Canada" if pfx <= 139 else "France" if 300 <= pfx <= 379
              else "Germany" if 400 <= pfx <= 440 else "Japan" if 450 <= pfx <= 459 or 490 <= pfx <= 499
              else "UK" if 500 <= pfx <= 509 else "China" if 690 <= pfx <= 699
              else "Books (ISBN)" if pfx in (978, 979) else "Internal/coupon" if pfx >= 200 and pfx <= 299
              else "other/see GS1 prefix list")
    return {"input": q, "length": len(d), "check_digit_ok": calc == check,
            "expected_check": calc, "gs1_prefix": ean13[:3], "origin": region}


def tool_punycode(q):
    """IDN domain ↔ Punycode (xn--) conversion — homograph/phishing checks."""
    s = q.strip()
    try:
        if "xn--" in s.lower():
            dec = s.encode("ascii").decode("idna")
            return {"input": q, "mode": "puny->unicode", "unicode": dec, "ascii": s}
        enc = s.encode("idna").decode("ascii")
        return {"input": q, "mode": "unicode->puny", "ascii": enc, "unicode": s,
                "is_idn": enc != s}
    except Exception as e:
        return {"input": q, "error": f"not a valid domain label: {e}"}


_CONFUSABLE = {"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y",
               "х": "x", "ѕ": "s", "і": "i", "ј": "j", "ԁ": "d", "ɡ": "g",
               "ո": "n", "ⅼ": "l", "Ι": "I", "Ο": "O", "А": "A", "Е": "E",
               "Р": "P", "С": "C", "Т": "T", "Н": "H", "В": "B", "М": "M",
               "０": "0", "１": "1", "ⅰ": "i"}


def tool_homoglyph(q):
    """Detect confusable / mixed-script characters (spoofed domains, names)."""
    s = q.strip()
    scripts, subs, suspicious = set(), {}, []
    for ch in s:
        if ch.isascii() or not ch.isalpha():
            continue
        try:
            scripts.add(unicodedata.name(ch).split()[0])
        except ValueError:
            pass
        if ch in _CONFUSABLE:
            subs[ch] = _CONFUSABLE[ch]
            suspicious.append(ch)
    ascii_form = "".join(_CONFUSABLE.get(c, c) for c in s)
    return {"input": q, "is_pure_ascii": s.isascii(),
            "non_ascii_scripts": sorted(scripts) or None,
            "mixed_script": len(scripts) > 0 and any(c.isascii() and c.isalpha() for c in s),
            "confusables": subs or None,
            "ascii_skeleton": ascii_form if ascii_form != s else None,
            "verdict": "SUSPICIOUS — looks like a spoof" if suspicious else "clean"}


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def tool_base58(q):
    """Base58 (Bitcoin alphabet) encode / decode of text (offline, auto)."""
    s = q.strip()
    if s and all(c in _B58 for c in s) and not s.isdigit():
        n = 0
        for c in s:
            n = n * 58 + _B58.index(c)
        try:
            txt = n.to_bytes((n.bit_length() + 7) // 8, "big").decode("utf-8")
            return {"input": q, "mode": "decode", "text": txt}
        except Exception:
            pass
    b = q.encode()
    n = int.from_bytes(b, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    out = _B58[0] * (len(b) - len(b.lstrip(b"\x00"))) + out
    return {"input": q, "mode": "encode", "base58": out or _B58[0]}


_VAT = {"AT": r"U\d{8}", "BE": r"0\d{9}", "DE": r"\d{9}", "DK": r"\d{8}",
        "ES": r"[A-Z0-9]\d{7}[A-Z0-9]", "FI": r"\d{8}", "FR": r"[A-Z0-9]{2}\d{9}",
        "GB": r"\d{9}(\d{3})?", "IE": r"\d[A-Z0-9]\d{5}[A-Z]{1,2}", "IT": r"\d{11}",
        "NL": r"\d{9}B\d{2}", "PL": r"\d{10}", "PT": r"\d{9}", "SE": r"\d{12}"}


def tool_vatid(q):
    """Validate an EU VAT number's country format (offline structural check)."""
    s = re.sub(r"[\s.-]", "", q.strip().upper())
    cc, num = s[:2], s[2:]
    if cc not in _VAT:
        return {"input": q, "error": f"no offline format for country '{cc}'",
                "supported": sorted(_VAT)}
    ok = bool(re.fullmatch(_VAT[cc], num))
    return {"input": q, "country": cc, "number": num, "format_valid": ok,
            "vies_check": "https://ec.europa.eu/taxation_customs/vies/",
            "note": "Structural check only; use VIES for real validity."}


def tool_swiftbic(q):
    """Parse a SWIFT/BIC code: bank, country, location, branch (offline)."""
    s = re.sub(r"\s", "", q.strip().upper())
    if not re.fullmatch(r"[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}([A-Z0-9]{3})?", s):
        return {"input": q, "error": "not a valid 8 or 11-char BIC"}
    return {"input": q, "bic": s, "bank_code": s[:4], "country": s[4:6],
            "location_code": s[6:8], "branch": s[8:] or "primary (XXX)",
            "test_or_live": "test" if s[7] == "0" else "live/passive"}


# ---- UTM / MGRS (WGS84) ----
def _to_utm(lat, lon):
    a, f = 6378137.0, 1 / 298.257223563
    e2 = f * (2 - f)
    zone = int((lon + 180) / 6) + 1
    lon0 = math.radians((zone - 1) * 6 - 180 + 3)
    la, lo = math.radians(lat), math.radians(lon)
    N = a / math.sqrt(1 - e2 * math.sin(la) ** 2)
    C = e2 / (1 - e2) * math.cos(la) ** 2
    A = math.cos(la) * (lo - lon0)
    M = a * ((1 - e2 / 4 - 3 * e2**2 / 64 - 5 * e2**3 / 256) * la
             - (3 * e2 / 8 + 3 * e2**2 / 32 + 45 * e2**3 / 1024) * math.sin(2 * la)
             + (15 * e2**2 / 256 + 45 * e2**3 / 1024) * math.sin(4 * la)
             - (35 * e2**3 / 3072) * math.sin(6 * la))
    k0 = 0.9996
    T = math.tan(la) ** 2
    east = k0 * N * (A + (1 - T + C) * A**3 / 6
                     + (5 - 18 * T + T**2 + 72 * C - 58 * e2 / (1 - e2)) * A**5 / 120) + 500000
    north = k0 * (M + N * math.tan(la) * (A**2 / 2 + (5 - T + 9 * C + 4 * C**2) * A**4 / 24
                  + (61 - 58 * T + T**2 + 600 * C - 330 * e2 / (1 - e2)) * A**6 / 720))
    if lat < 0:
        north += 10000000
    bands = "CDEFGHJKLMNPQRSTUVWXX"
    band = bands[int((lat + 80) / 8)] if -80 <= lat <= 84 else "Z"
    return zone, band, east, north


def tool_utm(q):
    """Convert lat/lon to UTM coordinates (WGS84, offline)."""
    ll = _coords(q)
    if not ll:
        return {"input": q, "error": "give coordinates 'lat,lon'"}
    z, b, e, n = _to_utm(*ll)
    return {"lat": ll[0], "lon": ll[1], "zone": z, "band": b,
            "easting": round(e), "northing": round(n),
            "utm": f"{z}{b} {round(e)} {round(n)}",
            "hemisphere": "N" if ll[0] >= 0 else "S"}


def tool_mgrs(q):
    """Convert lat/lon to MGRS military grid reference (WGS84, offline)."""
    ll = _coords(q)
    if not ll:
        return {"input": q, "error": "give coordinates 'lat,lon'"}
    z, b, e, n = _to_utm(*ll)
    col_sets = "ABCDEFGH", "JKLMNPQR", "STUVWXYZ"
    cols = col_sets[(z - 1) % 3]
    col = cols[int(e // 100000) - 1]
    rows = "ABCDEFGHJKLMNPQRSTUV"
    row_off = 0 if z % 2 else 5
    row = rows[(int(n // 100000) + row_off) % 20]
    e5, n5 = int(e % 100000), int(n % 100000)
    return {"lat": ll[0], "lon": ll[1],
            "mgrs": f"{z}{b}{col}{row}{e5:05d}{n5:05d}",
            "grid_zone": f"{z}{b}", "square": f"{col}{row}"}


def tool_bearing(q):
    """Initial compass bearing from point A to B: 'lat1,lon1 lat2,lon2'."""
    pts = re.findall(r"-?\d+(?:\.\d+)?", q)
    if len(pts) < 4:
        return {"input": q, "error": "give two pairs: lat1,lon1 lat2,lon2"}
    la1, lo1, la2, lo2 = (math.radians(float(x)) for x in pts[:4])
    dlon = lo2 - lo1
    y = math.sin(dlon) * math.cos(la2)
    x = math.cos(la1) * math.sin(la2) - math.sin(la1) * math.cos(la2) * math.cos(dlon)
    brg = (math.degrees(math.atan2(y, x)) + 360) % 360
    dirs = ["N", "NNE", "NE", "ENE", "E", "ESE", "SE", "SSE", "S", "SSW",
            "SW", "WSW", "W", "WNW", "NW", "NNW"]
    return {"from": [float(pts[0]), float(pts[1])], "to": [float(pts[2]), float(pts[3])],
            "bearing_deg": round(brg, 1), "compass": dirs[round(brg / 22.5) % 16]}


# ---- text utilities / ciphers ----
def tool_passgen(q):
    """Generate strong random passwords (offline, uses secrets). Length in query."""
    m = re.search(r"\d+", q)
    n = min(max(int(m.group()) if m else 20, 8), 128)
    alpha = string.ascii_letters + string.digits + "!@#$%^&*-_=+?"
    pws = ["".join(secrets.choice(alpha) for _ in range(n)) for _ in range(5)]
    words = "correct horse battery staple anchor velvet cobalt ember".split()
    passphrase = "-".join(secrets.choice(words) for _ in range(4)) + str(secrets.randbelow(100))
    return {"length": n, "passwords": pws, "passphrase_example": passphrase}


def tool_casify(q):
    """Convert text between snake / camel / Pascal / kebab / CONSTANT cases."""
    words = re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+", q) or [q]
    words = [w.lower() for w in words]
    cap = [w.capitalize() for w in words]
    return {"input": q, "snake_case": "_".join(words),
            "kebab_case": "-".join(words), "camelCase": words[0] + "".join(cap[1:]),
            "PascalCase": "".join(cap), "CONSTANT_CASE": "_".join(words).upper(),
            "Title Case": " ".join(cap)}


def tool_leet(q):
    """Leetspeak transform of text (offline)."""
    table = str.maketrans("aeiostbglAEIOSTBGL", "431057816143105781")
    return {"input": q, "leet": q.translate(table)}


def tool_atbash(q):
    """Atbash cipher (A↔Z mirror substitution, offline, self-inverse)."""
    def m(c):
        if "a" <= c <= "z":
            return chr(219 - ord(c))
        if "A" <= c <= "Z":
            return chr(155 - ord(c))
        return c
    return {"input": q, "atbash": "".join(m(c) for c in q)}


def tool_railfence(q):
    """Rail-fence cipher encode over 3 rails (offline)."""
    s = q.replace(" ", "")
    rails = ["", "", ""]
    r, step = 0, 1
    for ch in s:
        rails[r] += ch
        if r == 0:
            step = 1
        elif r == 2:
            step = -1
        r += step
    return {"input": q, "rails": 3, "railfence": "".join(rails)}

# ── extension pack 8 ──────────────────────────────────────────────────────────────
def tool_rdap(q):
    """RDAP registration record for a domain (IANA bootstrap, no key)."""
    host = _host(q)
    r = _get(f"https://rdap.org/domain/{host}")
    if r.status_code == 404:
        return {"domain": host, "registered": False, "note": "No RDAP record (unregistered or unsupported TLD)"}
    r.raise_for_status()
    d = r.json()
    events = {e.get("eventAction"): e.get("eventDate") for e in d.get("events", [])}
    ns = [n.get("ldhName", "").lower() for n in d.get("nameservers", [])]
    return {
        "domain": host,
        "handle": d.get("handle"),
        "status": d.get("status"),
        "registered": events.get("registration"),
        "expires": events.get("expiration"),
        "last_changed": events.get("last changed"),
        "nameservers": ns,
    }


def tool_hnuser(q):
    """Hacker News user profile + karma (Firebase API, no key)."""
    u = q.strip().lstrip("@")
    r = _get(f"https://hacker-news.firebaseio.com/v0/user/{u}.json")
    r.raise_for_status()
    d = r.json()
    if not d:
        return {"user": u, "found": False}
    return {
        "user": u, "found": True,
        "karma": d.get("karma"),
        "created": d.get("created"),
        "about": d.get("about"),
        "submitted_count": len(d.get("submitted", [])),
        "profile": f"https://news.ycombinator.com/user?id={u}",
    }


def tool_ghevents(q):
    """Recent public GitHub events for a user (60/hr unauthenticated)."""
    u = q.strip().lstrip("@")
    r = _get(f"https://api.github.com/users/{u}/events/public?per_page=10",
             headers={"Accept": "application/vnd.github+json"})
    if r.status_code == 404:
        return {"user": u, "found": False}
    r.raise_for_status()
    evs = [{"type": e.get("type"), "repo": e.get("repo", {}).get("name"), "at": e.get("created_at")}
           for e in r.json()]
    return {"user": u, "found": True, "recent_events": evs}


def tool_cratestats(q):
    """crates.io crate metadata + download stats (no key)."""
    name = q.strip()
    r = _get(f"https://crates.io/api/v1/crates/{name}")
    if r.status_code == 404:
        return {"crate": name, "found": False}
    r.raise_for_status()
    c = r.json().get("crate", {})
    return {
        "crate": name, "found": True,
        "downloads": c.get("downloads"),
        "recent_downloads": c.get("recent_downloads"),
        "max_version": c.get("max_stable_version") or c.get("newest_version"),
        "repository": c.get("repository"),
        "description": c.get("description"),
    }


def tool_airquality(q):
    """Air quality (PM2.5/PM10/AQI proxy) at coords via Open-Meteo (no key)."""
    m = re.match(r"^\s*(-?\d+(?:\.\d+)?)\s*[,; ]\s*(-?\d+(?:\.\d+)?)\s*$", q)
    if not m:
        return {"error": "expected 'lat,lon'"}
    lat, lon = m.group(1), m.group(2)
    r = _get("https://air-quality-api.open-meteo.com/v1/air-quality",
             params={"latitude": lat, "longitude": lon,
                     "current": "pm10,pm2_5,carbon_monoxide,ozone,nitrogen_dioxide,european_aqi"})
    r.raise_for_status()
    cur = r.json().get("current", {})
    return {"lat": float(lat), "lon": float(lon), "current": cur}


# --- offline validators / converters ---

def tool_isin(q):
    """Validate an ISIN (ISO 6166) via Luhn-over-base36 check digit (offline)."""
    s = re.sub(r"[\s-]", "", q.strip().upper())
    if not re.fullmatch(r"[A-Z]{2}[A-Z0-9]{9}[0-9]", s):
        return {"isin": s, "valid": False, "reason": "format must be CC + 9 alnum + 1 digit"}
    digits = "".join(str(int(ch, 36)) if ch.isalpha() else ch for ch in s[:-1])
    total, dbl = 0, True  # rightmost body digit is doubled
    for ch in reversed(digits):
        d = int(ch)
        if dbl:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        dbl = not dbl
    check = (10 - total % 10) % 10
    ok = check == int(s[-1])
    return {"isin": s, "valid": ok, "country": s[:2], "check_digit": s[-1], "expected": check}


def tool_barcode(q):
    """Validate EAN-13 / UPC-A check digit (offline)."""
    s = re.sub(r"[\s-]", "", q.strip())
    if not s.isdigit() or len(s) not in (12, 13):
        return {"barcode": s, "valid": False, "reason": "expected 12 (UPC-A) or 13 (EAN-13) digits"}
    body, check = s[:-1], int(s[-1])
    # EAN-13: odd positions x1, even x3 from the LEFT of the 12-digit body
    total = sum(int(d) * (1 if i % 2 else 3) for i, d in enumerate(reversed(body)))
    expected = (10 - total % 10) % 10
    return {"barcode": s, "type": "EAN-13" if len(s) == 13 else "UPC-A",
            "valid": expected == check, "check_digit": check, "expected": expected}


# Minimal local OUI prefix table — common vendors only. This is a small seed
# map; swap in the full IEEE OUI CSV if exhaustive vendor coverage is needed.
_OUI = {
    "000000": "Xerox", "001A11": "Google", "F0D5BF": "Google",
    "001C42": "Parallels", "0050C2": "IEEE-RA", "B827EB": "Raspberry Pi",
    "DCA632": "Raspberry Pi", "001A79": "Cisco", "0023AB": "Cisco",
    "AC DE 48".replace(" ", ""): "Apple", "F0DBF8": "Apple", "3C0754": "Apple",
    "001517": "Intel", "00A0C9": "Intel", "ECB1D7": "Hewlett Packard",
    "525400": "QEMU/KVM", "080027": "VirtualBox", "000C29": "VMware",
}


def tool_macvendor(q):
    """Resolve a MAC address vendor from a local OUI prefix table (offline)."""
    raw = re.sub(r"[^0-9A-Fa-f]", "", q.strip()).upper()
    if len(raw) < 6:
        return {"mac": q.strip(), "valid": False, "reason": "need at least 6 hex digits"}
    oui = raw[:6]
    locally_administered = bool(int(raw[1], 16) & 0x2)
    multicast = bool(int(raw[1], 16) & 0x1)
    return {
        "mac": q.strip(), "oui": oui,
        "vendor": _OUI.get(oui, "unknown (not in local table)"),
        "locally_administered": locally_administered,
        "multicast": multicast,
    }


def tool_vigenere(q):
    """Vigenere cipher: 'KEY:text' encrypts, 'KEY:text:d' decrypts (offline)."""
    parts = q.split(":")
    if len(parts) < 2:
        return {"error": "format 'KEY:text' (append ':d' to decrypt)"}
    key = re.sub(r"[^A-Za-z]", "", parts[0]).upper()
    if not key:
        return {"error": "key must contain letters"}
    decrypt = len(parts) >= 3 and parts[2].strip().lower().startswith("d")
    text = parts[1]
    out, ki = [], 0
    for ch in text:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            shift = ord(key[ki % len(key)]) - ord("A")
            if decrypt:
                shift = -shift
            out.append(chr((ord(ch) - base + shift) % 26 + base))
            ki += 1
        else:
            out.append(ch)
    return {"key": key, "mode": "decrypt" if decrypt else "encrypt", "result": "".join(out)}


def _base36(s):
    """Encode int / decode base36 string, autodetecting direction (offline)."""
    s = s.strip()
    if re.fullmatch(r"-?\d+", s):  # integer -> base36
        n = int(s)
        sign = "-" if n < 0 else ""
        n = abs(n)
        if n == 0:
            return {"input": s, "direction": "int->base36", "base36": "0"}
        alphabet = string.digits + string.ascii_lowercase
        out = ""
        while n:
            n, r = divmod(n, 36)
            out = alphabet[r] + out
        return {"input": s, "direction": "int->base36", "base36": sign + out}
    if re.fullmatch(r"[0-9a-zA-Z]+", s):  # base36 -> int
        return {"input": s, "direction": "base36->int", "int": int(s, 36)}
    return {"error": "expected an integer or a base36 string ([0-9a-z])"}


def tool_base36(q):
    return _base36(q)

# ── extension pack 9 ──────────────────────────────────────────────────────────────
def tool_wikipedia(q):
    """Wikipedia REST summary (extract, type, coords, thumbnail) for a title."""
    title = q.strip().replace(" ", "_")
    r = _get(f"https://en.wikipedia.org/api/rest_v1/page/summary/{quote(title, safe='')}")
    if r.status_code == 404:
        return {"title": q.strip(), "found": False}
    r.raise_for_status()
    d = r.json()
    return {
        "title": d.get("title"), "found": True,
        "type": d.get("type"),
        "description": d.get("description"),
        "extract": d.get("extract"),
        "coordinates": d.get("coordinates"),
        "url": d.get("content_urls", {}).get("desktop", {}).get("page"),
    }


def tool_dockerhub(q):
    """Docker Hub repository info (pulls, stars, last update). 'user/repo' or 'repo' (library)."""
    name = q.strip().lstrip("/")
    if "/" not in name:
        name = "library/" + name
    r = _get(f"https://hub.docker.com/v2/repositories/{name}")
    if r.status_code == 404:
        return {"repo": name, "found": False}
    r.raise_for_status()
    d = r.json()
    return {
        "repo": name, "found": True,
        "pull_count": d.get("pull_count"),
        "star_count": d.get("star_count"),
        "last_updated": d.get("last_updated"),
        "description": d.get("description"),
        "is_official": d.get("namespace") == "library",
    }


def tool_goproxy(q):
    """Latest version of a Go module via the public module proxy (no key)."""
    mod = q.strip().lower()  # proxy requires lowercased module path
    r = _get(f"https://proxy.golang.org/{quote(mod, safe='/')}/@latest")
    if r.status_code == 404 or r.status_code == 410:
        return {"module": mod, "found": False}
    r.raise_for_status()
    d = r.json()
    return {"module": mod, "found": True, "version": d.get("Version"), "time": d.get("Time")}


def tool_npmdownloads(q):
    """npm download counts (last week + last month) for a package (no key)."""
    pkg = q.strip()
    out = {"package": pkg}
    for period in ("last-week", "last-month"):
        r = _get(f"https://api.npmjs.org/downloads/point/{period}/{quote(pkg, safe='@/')}")
        if r.status_code == 404:
            return {"package": pkg, "found": False}
        r.raise_for_status()
        out[period.replace("-", "_")] = r.json().get("downloads")
    out["found"] = True
    return out


def tool_wikidata(q):
    """Search Wikidata for an entity by label (returns top matches, no key)."""
    r = _get("https://www.wikidata.org/w/api.php",
             params={"action": "wbsearchentities", "search": q.strip(),
                     "language": "en", "format": "json", "limit": 5})
    r.raise_for_status()
    hits = [{"id": e.get("id"), "label": e.get("label"), "description": e.get("description"),
             "url": "https://www.wikidata.org/wiki/" + e.get("id", "")}
            for e in r.json().get("search", [])]
    return {"query": q.strip(), "matches": hits}


# --- offline converters / calculators ---

def tool_cidr(q):
    """CIDR/subnet calculator: network, mask, host range, count (offline, stdlib)."""
    try:
        net = ipaddress.ip_network(q.strip(), strict=False)
    except ValueError as e:
        return {"input": q.strip(), "error": str(e)}
    hosts = list(net.hosts())
    return {
        "input": q.strip(),
        "network": str(net.network_address),
        "prefix": net.prefixlen,
        "netmask": str(net.netmask),
        "broadcast": str(net.broadcast_address) if net.version == 4 else None,
        "num_addresses": net.num_addresses,
        "first_host": str(hosts[0]) if hosts else None,
        "last_host": str(hosts[-1]) if hosts else None,
        "version": net.version,
        "is_private": net.is_private,
    }


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def tool_base58(q):
    """Bitcoin base58 codec: 'hex:<hex>' encodes, 'b58:<str>' decodes (offline)."""
    s = q.strip()
    m = re.match(r"^(hex|b58):(.+)$", s, re.I)
    if not m:
        return {"error": "format 'hex:<hexbytes>' to encode or 'b58:<string>' to decode"}
    mode, val = m.group(1).lower(), m.group(2).strip()
    if mode == "hex":
        try:
            raw = bytes.fromhex(val)
        except ValueError as e:
            return {"error": f"bad hex: {e}"}
        pad = len(val) - len(val.lstrip("0"))  # leading 00 bytes -> '1'
        n = int.from_bytes(raw, "big") if raw else 0
        out = ""
        while n:
            n, r = divmod(n, 58)
            out = _B58[r] + out
        return {"input": val, "direction": "hex->base58", "base58": "1" * (pad // 2) + out}
    # b58 -> hex
    n = 0
    for ch in val:
        if ch not in _B58:
            return {"error": f"invalid base58 char {ch!r}"}
        n = n * 58 + _B58.index(ch)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(val) - len(val.lstrip("1"))
    return {"input": val, "direction": "base58->hex", "hex": ("00" * pad + body.hex())}


_MORSE = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.",
    "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
    "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
    "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
    "Y": "-.--", "Z": "--..", "0": "-----", "1": ".----", "2": "..---",
    "3": "...--", "4": "....-", "5": ".....", "6": "-....", "7": "--...",
    "8": "---..", "9": "----.", ".": ".-.-.-", ",": "--..--", "?": "..--..",
    "/": "-..-.", "-": "-....-", "@": ".--.-.",
}
_MORSE_REV = {v: k for k, v in _MORSE.items()}


def tool_morse(q):
    """Morse code: decodes if input is dots/dashes, else encodes text (offline)."""
    s = q.strip()
    if s and set(s) <= set(".-/ "):  # decode: tokens space-sep, '/' = word gap
        words = s.split("/")
        decoded = " ".join("".join(_MORSE_REV.get(t, "?") for t in w.split()) for w in words)
        return {"input": s, "direction": "morse->text", "result": decoded.strip()}
    code = " ".join("/" if ch == " " else _MORSE.get(ch, "") for ch in s.upper()).strip()
    code = re.sub(r" +", " ", code)
    return {"input": s, "direction": "text->morse", "result": code}


_ROMAN = [(1000, "M"), (900, "CM"), (500, "D"), (400, "CD"), (100, "C"),
          (90, "XC"), (50, "L"), (40, "XL"), (10, "X"), (9, "IX"),
          (5, "V"), (4, "IV"), (1, "I")]


def tool_roman(q):
    """Roman numeral converter: int<->roman, autodetecting direction (offline)."""
    s = q.strip().upper()
    if re.fullmatch(r"\d+", s):
        n = int(s)
        if not 1 <= n <= 3999:
            return {"error": "integer must be 1..3999"}
        out, rem = "", n
        for val, sym in _ROMAN:
            cnt, rem = divmod(rem, val)
            out += sym * cnt
        return {"input": s, "direction": "int->roman", "roman": out}
    if re.fullmatch(r"[MDCLXVI]+", s):
        total, prev = 0, 0
        vals = {"I": 1, "V": 5, "X": 10, "L": 50, "C": 100, "D": 500, "M": 1000}
        for ch in reversed(s):
            v = vals[ch]
            total += -v if v < prev else v
            prev = v
        # round-trip check rejects malformed numerals like "IIII"/"VX"
        ok = tool_roman(str(total)).get("roman") == s
        return {"input": s, "direction": "roman->int", "int": total, "well_formed": ok}
    return {"error": "expected an integer (1..3999) or a roman numeral [MDCLXVI]"}


def tool_checksum(q):
    """CRC32 + Adler32 checksums of the input text (UTF-8, offline via zlib)."""
    data = q.encode("utf-8")
    return {
        "length_bytes": len(data),
        "crc32": format(zlib.crc32(data) & 0xFFFFFFFF, "08x"),
        "adler32": format(zlib.adler32(data) & 0xFFFFFFFF, "08x"),
    }

# ── extension pack 10 ──────────────────────────────────────────────────────────────
def tool_sha256lookup(q):
    """SHA-256 reverse lookup via online DB."""
    h = q.strip().lower()
    if len(h) != 64 or not re.match(r'^[0-9a-f]+$', h):
        return {"error": "need 64-char SHA-256 hex"}
    try:
        r = _get("https://www.everyhash.com/api/v1/hash", params={"type": "sha256", "str": h})
        if r.status_code == 200:
            d = r.json()
            if d.get("found"):
                return {"hash": h, "found": True, "plaintext": d.get("plaintext")}
        return {"hash": h, "found": False}
    except Exception as e:
        return {"note": "lookup service unavailable", "error": str(e)}

def tool_crc32(q):
    """Compute CRC-32 checksum of input string."""
    try:
        data = q.encode()
        crc = 0xffffffff
        for byte in data:
            crc ^= byte
            for _ in range(8):
                crc = (crc >> 1) ^ 0xedb88320 if crc & 1 else crc >> 1
        crc ^= 0xffffffff
        return {"input": q[:60], "crc32": hex(crc & 0xffffffff)[2:].zfill(8),
                "crc32_decimal": crc & 0xffffffff}
    except Exception as e:
        return {"error": str(e)}

def tool_rot13(q):
    """ROT-13 encode/decode (reversible cipher)."""
    result = ""
    for c in q:
        if 'a' <= c <= 'z':
            result += chr((ord(c) - ord('a') + 13) % 26 + ord('a'))
        elif 'A' <= c <= 'Z':
            result += chr((ord(c) - ord('A') + 13) % 26 + ord('A'))
        else:
            result += c
    return {"input": q[:80], "rot13": result[:80]}

# ── THREAT ───────────────────────────────────────────────
def tool_spamhauslookup(q):
    """Spamhaus IP/domain reputation lookup (Z, PBL, SBL, etc)."""
    ip = _host(q).strip()
    try:
        parts = ip.split(".")
        if len(parts) == 4:
            reversed_ip = ".".join(reversed(parts))
            for zone in ["zen.spamhaus.org", "pbl.spamhaus.org", "sbl.spamhaus.org"]:
                try:
                    result = socket.gethostbyname(reversed_ip + "." + zone)
                    code = result.split(".")[-1]
                    return {"ip": ip, "listed": True, "zone": zone, "code": code,
                            "note": "Return code indicates listing reason"}
                except socket.gaierror:
                    pass
            return {"ip": ip, "listed": False}
    except Exception as e:
        return {"error": str(e)}
    return {"error": "invalid IP"}

def tool_isexitnode(q):
    """Check if IP is Tor exit node (dan.me.uk/torlist mirror)."""
    ip = q.strip()
    try:
        r = _get("https://check.torproject.org/torbulkexitlist")
        exits = set(r.text.strip().splitlines())
        return {"ip": ip, "is_tor_exit": ip in exits, "total_exits": len(exits)}
    except Exception as e:
        return {"error": str(e)}

def tool_asnlookup(q):
    """ASN details: organization, country, prefixes via RIPEstat."""
    asn = q.strip().upper().replace("AS", "")
    try:
        r = _get(f"https://stat.ripe.net/data/asn-neighbours/data.json",
                 params={"resource": "AS" + asn, "format": "json"})
        d = r.json().get("data", {})
        return {"asn": "AS" + asn, "data": d}
    except Exception:
        pass
    try:
        r = _get(f"https://api.bgpview.io/asn/{asn}")
        d = r.json().get("data", {})
        return {"asn": "AS" + asn, "name": d.get("name"),
                "country": d.get("country_code"), "prefixes_v4": d.get("prefixes_ipv4_count"),
                "prefixes_v6": d.get("prefixes_ipv6_count")}
    except Exception as e:
        return {"error": str(e)}

# ── NETWORK / UTILITY ────────────────────────────────────
def tool_hostname(q):
    """Reverse DNS lookup: IP → hostname."""
    ip = q.strip()
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return {"ip": ip, "hostname": host}
    except socket.herror:
        return {"ip": ip, "hostname": None, "note": "no reverse DNS record"}
    except Exception as e:
        return {"error": str(e)}

def tool_portquick(q):
    """Quick port check: is a port open on target? (timeout: 2s)."""
    parts = q.strip().split(":")
    if len(parts) != 2:
        return {"error": "format: host:port (e.g., 8.8.8.8:53)"}
    host, port = parts[0], parts[1]
    try:
        port = int(port)
        if port < 1 or port > 65535:
            return {"error": "port must be 1-65535"}
    except ValueError:
        return {"error": "port must be a number"}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        result = s.connect_ex((host, port))
        s.close()
        return {"host": host, "port": port, "open": result == 0}
    except Exception as e:
        return {"error": str(e)}

def tool_dnsquery(q):
    """DNS query A record for domain via DNS-over-HTTPS (Google)."""
    domain = _host(q)
    try:
        r = _get("https://dns.google/resolve", params={"name": domain, "type": "A"})
        d = r.json()
        ips = [a.get("data") for a in d.get("Answer", [])]
        return {"domain": domain, "ips": ips, "authoritative": d.get("RA", False)}
    except Exception as e:
        return {"error": str(e)}

# ── MISC VALIDATORS ──────────────────────────────────────
def tool_creditcardtest(q):
    """Test if a number passes Luhn check (credit card validator)."""
    s = re.sub(r'\D', '', q.strip())
    if not s or len(s) < 13:
        return {"error": "need at least 13 digits"}
    total = 0
    for i, d in enumerate(reversed(s)):
        n = int(d)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    valid = total % 10 == 0
    brand_map = {
        "4": "Visa", "5": "MasterCard", "34": "AmEx", "37": "AmEx",
        "6011": "Discover", "65": "Discover", "35": "JCB"
    }
    brand = "Unknown"
    for prefix, name in sorted(brand_map.items(), key=lambda x: -len(x[0])):
        if s.startswith(prefix):
            brand = name
            break
    return {"number": "****" + s[-4:], "valid_luhn": valid, "length": len(s),
            "brand_guess": brand, "note": "Test numbers only — never submit real cards"}

def tool_htmlencode(q):
    """HTML entity encode/decode."""
    s = q.strip()
    encoded = html.escape(s)
    try:
        decoded = html.unescape(s)
    except:
        decoded = s
    return {"input": s[:60], "html_encoded": encoded[:120],
            "html_decoded": decoded[:120]}

def tool_urlparse(q):
    """Parse URL into components: scheme, host, path, query, fragment."""
    url = q.strip()
    try:
        parsed = urllib.parse.urlparse(url)
        return {
            "url": url,
            "scheme": parsed.scheme,
            "netloc": parsed.netloc,
            "host": _host(url),
            "port": parsed.port,
            "path": parsed.path,
            "query": parsed.query,
            "fragment": parsed.fragment,
            "params": dict(urllib.parse.parse_qsl(parsed.query))
        }
    except Exception as e:
        return {"error": str(e)}

# ── extension pack 11 ──────────────────────────────────────────────────────────────
def tool_disposablecheck(q):
    """Check if email domain is a disposable/temporary service."""
    email = q.strip().lower()
    if "@" not in email:
        return {"error": "need an email address"}
    domain = email.split("@")[1]
    # Common disposable domains
    disposable_list = {
        "tempmail.com", "temp-mail.org", "10minutemail.com", "mailinator.com",
        "throwaway.email", "yopmail.com", "trashmail.com", "fakeinbox.com",
        "sharklasers.com", "tempmail.ninja", "maildrop.cc", "temp-mail.ru",
        "mail.tm", "temp-mail.io", "protonmailrmez3lotccipshtkleegetolb73fuirgj7r4o4vfu7ozyd.onion",
        "grr.la", "tempmailaddress.com", "mintemail.com", "privateemail.com",
    }
    is_disposable = domain in disposable_list or re.search(r'(temp|trash|throw|fake|mail\d+)', domain)
    return {"email": email, "domain": domain, "is_disposable": is_disposable,
            "note": "heuristic check; not comprehensive"}

def tool_emailformat(q):
    """Validate email format (RFC 5322 basic, not exhaustive)."""
    email = q.strip()
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    valid = bool(re.match(pattern, email))
    return {"email": email, "format_valid": valid, "note": "basic RFC 5322 pattern"}

# ── ENCODING / DECODING ───────────────────────────────────
def tool_quoted_printable(q):
    """Quoted-printable encode/decode (RFC 2045)."""
    s = q.strip()
    # try to detect if already encoded
    if '=' in s and re.search(r'=[0-9A-F]{2}', s):
        decoded = quopri.decodestring(s.encode()).decode('utf-8', errors='replace')
        return {"input": s[:60], "operation": "decode", "output": decoded[:120]}
    encoded = quopri.encodestring(s.encode()).decode()
    return {"input": s[:60], "operation": "encode", "output": encoded[:120]}

def tool_base32(q):
    """Base32 encode/decode (RFC 4648)."""
    s = q.strip()
    # try decode if looks like base32
    if re.match(r'^[A-Z2-7=]+$', s) and len(s) >= 8:
        try:
            decoded = base64.b32decode(s).decode('utf-8', errors='replace')
            return {"input": s[:60], "operation": "decode", "output": decoded[:120]}
        except Exception:
            pass
    try:
        encoded = base64.b32encode(s.encode()).decode()
        return {"input": s[:60], "operation": "encode", "output": encoded[:120]}
    except Exception as e:
        return {"error": str(e)}

def tool_uuencode(q):
    """UUencode (Unix-to-Unix encoding)."""
    s = q.strip()
    try:
        # uuencode format: line starts with length byte, then encoded data
        encoded = binascii.b2a_uu(s.encode()).decode()
        return {"input": s[:60], "operation": "encode", "output": encoded.strip()[:120]}
    except Exception as e:
        return {"error": str(e)}

# ── VALIDATION ────────────────────────────────────────────
def tool_semver(q):
    """Semantic versioning (X.Y.Z) parser and validator."""
    version = q.strip()
    pattern = r'^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$'
    match = re.match(pattern, version)
    if not match:
        return {"version": version, "valid": False}
    major, minor, patch = match.groups()[:3]
    prerelease = match.group(4) if match.group(4) else None
    metadata = match.group(5) if match.group(5) else None
    return {"version": version, "valid": True,
            "major": int(major), "minor": int(minor), "patch": int(patch),
            "prerelease": prerelease, "metadata": metadata}

def tool_macvalid(q):
    """MAC address validator (accepts :, -, or no separators)."""
    mac = q.strip().upper()
    # normalize
    mac_colon = re.sub(r'[-:]', ':', mac)
    mac_dash = re.sub(r'[:]', '-', mac)
    mac_plain = re.sub(r'[:-]', '', mac)
    # validate
    pattern_colon = r'^([0-9A-F]{2}:){5}([0-9A-F]{2})$'
    valid = bool(re.match(pattern_colon, mac_colon))
    if valid:
        oui = mac_plain[:6].upper()
        return {"input": q, "valid": True,
                "mac_colon": mac_colon,
                "mac_dash": mac_dash,
                "mac_plain": mac_plain,
                "oui": oui}
    return {"input": q, "valid": False}

def tool_uuid_validate(q):
    """UUID v1-v5 validator."""
    uid = q.strip().lower()
    pattern = r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    if not re.match(pattern, uid):
        return {"uuid": uid, "valid": False}
    version = int(uid[14])
    variants = {"8": "RFC 4122", "9": "RFC 4122", "a": "RFC 4122", "b": "RFC 4122"}
    variant = variants.get(uid[19], "unknown")
    return {"uuid": uid, "valid": True, "version": version, "variant": variant}

# ── MISC ──────────────────────────────────────────────────
def tool_datauri(q):
    """Parse or create data URI (base64-encoded embedded data)."""
    s = q.strip()
    if s.startswith("data:"):
        # parse
        match = re.match(r'^data:([^;]+)?(?:;base64)?,(.*)', s)
        if not match:
            return {"error": "invalid data URI"}
        mime, data = match.groups()
        return {"input": s[:60]+"…", "mime": mime or "text/plain",
                "data_length": len(data), "is_base64": ";base64" in s}
    # create: treat as text, base64-encode
    b64 = base64.b64encode(s.encode()).decode()
    return {"input": s[:40]+"…" if len(s)>40 else s,
            "data_uri": f"data:text/plain;base64,{b64[:60]}…"}

def tool_stringmetrics(q):
    """Analyze string: length, entropy, character types, uniqueness."""
    s = q
    length = len(s)
    unique = len(set(s))
    uniqueness_pct = round(100*unique/length, 1) if length else 0
    lower = sum(1 for c in s if c.islower())
    upper = sum(1 for c in s if c.isupper())
    digits = sum(1 for c in s if c.isdigit())
    spaces = sum(1 for c in s if c.isspace())
    special = length - lower - upper - digits - spaces
    # shannon entropy
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    entropy = 0
    for count in freq.values():
        p = count / length
        entropy -= p * __import__('math').log2(p)
    return {
        "length": length, "unique_chars": unique, "uniqueness_pct": uniqueness_pct,
        "lowercase": lower, "uppercase": upper, "digits": digits,
        "spaces": spaces, "special": special,
        "shannon_entropy": round(entropy, 2),
        "entropy_bits": round(entropy * length, 1),
    }

def tool_whois_check(q):
    """Check if domain has WHOIS records via WHO API (free tier)."""
    domain = q.strip().lower()
    try:
        r = _get(f"https://who.is/whois/{domain}")
        # Free tier won't give detailed WHOIS; just check status
        if r.status_code == 200 and "WHOIS" in r.text:
            return {"domain": domain, "has_whois": True, "status": "registered"}
        return {"domain": domain, "has_whois": False, "note": "no WHOIS data found or unregistered"}
    except Exception as e:
        return {"error": str(e)}


# ── osint_leak ─────────────────────────────────────────────────────────────

import hashlib as _hashlib
import urllib.parse as _ulp

def tool_hibp(q):
    """Check if a password appeared in known breaches via HIBP k-anonymity (no key)."""
    pw = q.strip()
    h = _hashlib.sha1(pw.encode()).hexdigest().upper()
    prefix, suffix = h[:5], h[5:]
    try:
        r = _get(f"https://api.pwnedpasswords.com/range/{prefix}", headers={"Add-Padding": "true"})
        for line in r.text.splitlines():
            if ":" in line:
                s, count = line.split(":", 1)
                if s.strip() == suffix:
                    return {"password": pw, "pwned": True, "breach_count": int(count.strip())}
        return {"password": pw, "pwned": False, "breach_count": 0}
    except Exception as e:
        return {"error": str(e)}

def tool_hibp_email(q):
    """Check email breach exposure via XposedOrNot (HIBP-compatible, no key)."""
    email = q.strip().lower()
    try:
        r = _get(f"https://api.xposedornot.com/v1/check-email/{email}")
        data = r.json() if r.status_code == 200 else {}
        breaches = data.get("breaches", [])
        flat = [b for sub in breaches for b in (sub if isinstance(sub, list) else [sub])] if breaches else []
        return {"email": email, "found": bool(flat), "breach_count": len(flat), "breaches": flat[:20]}
    except Exception as e:
        return {"email": email, "error": str(e)}

def tool_leakcheck(q):
    """Search leakcheck.io public endpoint for email/username breach exposure (no key)."""
    target = q.strip()
    try:
        r = _get(f"https://leakcheck.io/api/public?check={target}")
        data = r.json() if r.status_code == 200 else {}
        return {"target": target, "found": data.get("found", False), "sources": data.get("sources", [])}
    except Exception as e:
        return {"target": target, "error": str(e)}

def tool_hudsonrock(q):
    """Check HudsonRock Cavalier for stealer-log exposure of email/domain (free API)."""
    target = q.strip().lower()
    try:
        if "@" in target:
            url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={target}"
        else:
            url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={target}"
        r = _get(url)
        data = r.json() if r.status_code == 200 else {}
        stealers = data.get("stealers", [])
        return {"target": target, "compromised": bool(stealers), "stealer_count": len(stealers),
                "computers": data.get("total", 0), "sample": stealers[:5]}
    except Exception as e:
        return {"target": target, "error": str(e)}

def tool_paste_email(q):
    """Find email in public pastes via Wayback CDX + manual search links (psbdmp.ws is defunct)."""
    target = q.strip()
    enc = _ulp.quote(target)
    # Try Wayback CDX for pastebin snapshots mentioning the target
    pastes = []
    try:
        r = _get(f"https://web.archive.org/cdx/search/cdx?url=pastebin.com/*&output=json&limit=5&fl=timestamp,original&filter=original:.*{_ulp.quote(target, safe='')}.*")
        rows = r.json() if r.text.strip().startswith("[") else []
        pastes = [{"url": f"https://web.archive.org/web/{row[0]}/{row[1]}", "timestamp": row[0]} for row in rows[1:]]
    except Exception:
        pass
    return {"target": target, "wayback_hits": len(pastes), "pastes": pastes,
            "search_links": {
                "pastebin": f"https://pastebin.com/search?q={enc}",
                "pastebay": f"https://pastebay.net/search?query={enc}",
                "ghostbin": f"https://ghostbin.com/search?q={enc}"}}

def tool_paste_domain(q):
    """Find domain in public pastes via Wayback CDX + manual search links."""
    target = q.strip().lower().lstrip("www.")
    enc = _ulp.quote(target)
    pastes = []
    try:
        r = _get(f"https://web.archive.org/cdx/search/cdx?url=pastebin.com/*&output=json&limit=5&fl=timestamp,original&filter=original:.*{_ulp.quote(target, safe='')}.*")
        rows = r.json() if r.text.strip().startswith("[") else []
        pastes = [{"url": f"https://web.archive.org/web/{row[0]}/{row[1]}", "timestamp": row[0]} for row in rows[1:]]
    except Exception:
        pass
    return {"target": target, "wayback_hits": len(pastes), "pastes": pastes,
            "search_links": {
                "pastebin": f"https://pastebin.com/search?q={enc}",
                "pastebay": f"https://pastebay.net/search?query={enc}"}}

def tool_gh_dorking(q):
    """GitHub code search for target string (domain/email) in public repos."""
    target = q.strip()
    try:
        encoded = _ulp.quote(f'"{target}"')
        r = _get(f"https://api.github.com/search/code?q={encoded}&per_page=10",
                 headers={"Accept": "application/vnd.github+json", "User-Agent": "osint-tool/1.0"})
        data = r.json() if r.status_code == 200 else {}
        items = data.get("items", [])
        return {"target": target, "total_hits": data.get("total_count", 0),
                "repos": [{"repo": i.get("repository", {}).get("full_name"),
                           "file": i.get("path"), "url": i.get("html_url")} for i in items[:10]]}
    except Exception as e:
        return {"target": target, "error": str(e)}

def tool_gh_secret_scan(q):
    """Scan GitHub user's public repos for leaked secrets/passwords (no key, 60/hr limit)."""
    target = q.strip()
    results = []
    try:
        for pat in ["password", "api_key", "secret"]:
            encoded = _ulp.quote(f"user:{target} {pat} in:file")
            r = _get(f"https://api.github.com/search/code?q={encoded}&per_page=5",
                     headers={"Accept": "application/vnd.github+json", "User-Agent": "osint-tool/1.0"})
            if r.status_code == 200:
                for item in r.json().get("items", [])[:3]:
                    results.append({"pattern": pat,
                                    "repo": item.get("repository", {}).get("full_name"),
                                    "file": item.get("path"), "url": item.get("html_url")})
    except Exception as e:
        return {"username": target, "error": str(e)}
    return {"username": target, "potential_leaks": len(results), "findings": results}

def tool_intelx_email(q):
    """XposedOrNot — breach exposure check for email (no key, real breach names + paste hits)."""
    email = q.strip().lower()
    try:
        r = _get(f"https://api.xposedornot.com/v1/check-email/{_ulp.quote(email)}",
                 headers={"User-Agent": "osint-tool/1.0"})
        breaches = r.json().get("breaches", [[]])[0] if r.status_code == 200 else []
    except Exception:
        breaches = []
    details = {}
    paste_count = 0
    try:
        r2 = _get(f"https://api.xposedornot.com/v1/breach-analytics?email={_ulp.quote(email)}",
                  headers={"User-Agent": "osint-tool/1.0"})
        if r2.status_code == 200:
            d = r2.json()
            bm = d.get("BreachMetrics", {})
            details = {
                "risk": bm.get("risk", []),
                "exposed_data_types": bm.get("xposed_data", []),
                "breach_years": bm.get("yearwise_details", []),
            }
            pm = d.get("PasteMetrics", {})
            paste_count = pm.get("cnt_pastes", 0) if isinstance(pm, dict) else 0
    except Exception:
        pass
    return {"email": email, "breach_count": len(breaches), "breaches": breaches,
            "paste_hits": paste_count, **details}

def tool_dehashed_domain(q):
    """DeHashed public page scrape for domain breach exposure (HTML, no key)."""
    target = q.strip().lower().lstrip("www.")
    try:
        r = _get(f"https://dehashed.com/search?query={target}",
                 headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"})
        m = re.search(r'([\d,]+)\s+results', r.text, re.I)
        count = m.group(1).replace(",", "") if m else "unknown"
        sources = re.findall(r'class="source"[^>]*>([^<]+)<', r.text)
        return {"domain": target, "result_count": count, "sources": list(set(sources))[:15]}
    except Exception as e:
        return {"domain": target, "error": str(e)}

def tool_emailrep(q):
    """emailrep.io reputation check: malicious/spam/breach flags (no key, 10/day free)."""
    email = q.strip().lower()
    try:
        r = _get(f"https://emailrep.io/{email}", headers={"User-Agent": "osint-tool/1.0"})
        data = r.json() if r.status_code == 200 else {}
        return {"email": email, "reputation": data.get("reputation"),
                "suspicious": data.get("suspicious"), "references": data.get("references"),
                "details": data.get("details", {})}
    except Exception as e:
        return {"email": email, "error": str(e)}

def tool_breachdirectory(q):
    """Search ProxyNova COMB dataset for credential exposure (free, no key)."""
    target = q.strip()
    try:
        r2 = _get(f"https://api.proxynova.com/comb?query={_ulp.quote(target)}",
                  headers={"User-Agent": "osint-tool/1.0"})
        data = r2.json() if r2.status_code == 200 else {}
        lines = data.get("lines", [])
        return {"target": target, "hits": data.get("count", len(lines)), "samples": lines[:10]}
    except Exception as e:
        return {"target": target, "error": str(e)}


__all__ = [name for name in dir() if not name.startswith("__")]
