"""TEAM INTEL tool functions, part 3 of 6.

TEAM INTEL by AKAZATEC. Based on OSINT Terminal by Rojan Sapkota
(MIT License; see LICENSE). Split into modules so each file stays
small and readable; tool order and behaviour are unchanged.
"""

from .common import *  # noqa: F401,F403
from .tools_01 import *  # noqa: F401,F403
from .tools_02 import *  # noqa: F401,F403

def tool_urlscansearch(q):
    """Search urlscan.io's public scan archive for a domain (keyless)."""
    host = _host(q)
    try:
        r = _get("https://urlscan.io/api/v1/search/",
                 params={"q": f"domain:{host}", "size": 10})
        res = r.json().get("results", [])
        return {"domain": host, "total": r.json().get("total"),
                "scans": [{"url": x.get("page", {}).get("url"),
                           "ip": x.get("page", {}).get("ip"),
                           "server": x.get("page", {}).get("server"),
                           "time": x.get("task", {}).get("time")} for x in res]}
    except Exception as e:
        return {"error": str(e)}


def tool_commoncrawl(q):
    """Has a URL/domain been seen in Common Crawl's index (keyless)."""
    host = _host(q)
    try:
        r = _get("https://index.commoncrawl.org/CC-MAIN-2024-10-index",
                 params={"url": f"{host}/*", "output": "json", "limit": 10})
        lines = [l for l in r.text.strip().splitlines() if l]
        recs = [_j.loads(l) for l in lines]
        return {"domain": host, "captures": len(recs),
                "sample": [{"url": x.get("url"), "status": x.get("status"),
                            "mime": x.get("mime"), "timestamp": x.get("timestamp")}
                           for x in recs[:8]]}
    except Exception as e:
        return {"error": str(e)}


# ===========================================================================
# IP / GEO  (extends ip, coords, domain)
# ===========================================================================
def tool_ipfull(q):
    """Rich IP geo+network record via ip-api.com (keyless, mobile/proxy flags)."""
    ip = _host(q)
    try:
        r = _get(f"http://ip-api.com/json/{ip}", params={"fields": "66846719"})
        d = r.json()
        if d.get("status") != "success":
            return {"ip": ip, "error": d.get("message", "lookup failed")}
        return {"ip": ip, "country": d.get("country"), "region": d.get("regionName"),
                "city": d.get("city"), "zip": d.get("zip"),
                "lat": d.get("lat"), "lon": d.get("lon"), "isp": d.get("isp"),
                "org": d.get("org"), "as": d.get("as"), "asname": d.get("asname"),
                "reverse": d.get("reverse"), "mobile": d.get("mobile"),
                "proxy": d.get("proxy"), "hosting": d.get("hosting"),
                "timezone": d.get("timezone")}
    except Exception as e:
        return {"error": str(e)}


def tool_geocode(q):
    """Place name -> coordinates + bounding box via OSM Nominatim (keyless)."""
    s = q.strip()
    try:
        r = _get("https://nominatim.openstreetmap.org/search",
                 params={"q": s, "format": "json", "limit": 5, "addressdetails": 1})
        res = r.json()
        return {"query": s, "results": [{"name": x.get("display_name"),
                "lat": float(x["lat"]), "lon": float(x["lon"]),
                "type": x.get("type"), "class": x.get("class")} for x in res]}
    except Exception as e:
        return {"error": str(e)}


def tool_revgeocode(q):
    """Coordinates -> nearest address via OSM Nominatim reverse (keyless)."""
    m = re.match(r"^\s*(-?\d+(?:\.\d+)?)\s*[,; ]\s*(-?\d+(?:\.\d+)?)\s*$", q)
    if not m:
        return {"error": "give coordinates like 48.8584,2.2945"}
    try:
        r = _get("https://nominatim.openstreetmap.org/reverse",
                 params={"lat": m.group(1), "lon": m.group(2),
                         "format": "json", "addressdetails": 1})
        d = r.json()
        return {"lat": float(m.group(1)), "lon": float(m.group(2)),
                "display_name": d.get("display_name"),
                "address": d.get("address", {}), "osm_type": d.get("osm_type")}
    except Exception as e:
        return {"error": str(e)}


def tool_macvendorlookup(q):
    """MAC/OUI -> hardware vendor via macvendors.com (keyless)."""
    mac = q.strip()
    if not re.match(r"^([0-9a-f]{2}[:-]){2}[0-9a-f]{2}", mac, re.I):
        return {"error": "give a MAC or OUI like 00:1A:2B"}
    try:
        r = _get(f"https://api.macvendors.com/{urllib.parse.quote(mac)}")
        if r.status_code == 404:
            return {"mac": mac, "vendor": None, "note": "OUI not registered"}
        return {"mac": mac, "vendor": r.text.strip()}
    except Exception as e:
        return {"error": str(e)}


def tool_dnsmx(q):
    """MX records via Google Public DNS-over-HTTPS (keyless, censorship-resistant)."""
    host = _host(q)
    try:
        r = _get("https://dns.google/resolve", params={"name": host, "type": "MX"})
        ans = r.json().get("Answer", [])
        return {"domain": host, "mx": [a["data"] for a in ans if a.get("type") == 15],
                "status": r.json().get("Status")}
    except Exception as e:
        return {"error": str(e)}


# ===========================================================================
# REFERENCE / UTILITY  (mostly type-agnostic; accept username so they always show)
# ===========================================================================
def tool_fxrate(q):
    """Currency code -> live exchange rates via open.er-api.com (keyless)."""
    code = q.strip().upper()
    if not re.fullmatch(r"[A-Z]{3}", code):
        return {"error": "give a 3-letter currency code like USD"}
    try:
        d = _get(f"https://open.er-api.com/v6/latest/{code}").json()
        if d.get("result") != "success":
            return {"code": code, "error": "unknown currency code"}
        rates = d.get("rates", {})
        common = {k: rates[k] for k in ("USD", "EUR", "GBP", "JPY", "CNY", "INR", "BTC")
                  if k in rates}
        return {"base": code, "updated": d.get("time_last_update_utc"),
                "common_rates": common, "total_currencies": len(rates)}
    except Exception as e:
        return {"error": str(e)}


def tool_country(q):
    """Country code/name -> profile via World Bank (keyless)."""
    s = q.strip()
    try:
        r = _get(f"https://api.worldbank.org/v2/country/{urllib.parse.quote(s)}",
                 params={"format": "json"})
        j = r.json()
        if not isinstance(j, list) or len(j) < 2 or not j[1]:
            return {"query": s, "error": "country not found (try ISO code like US)"}
        c = j[1][0]
        return {"name": c.get("name"), "iso2": c.get("iso2Code"),
                "region": c.get("region", {}).get("value"),
                "income": c.get("incomeLevel", {}).get("value"),
                "capital": c.get("capitalCity"),
                "lat": c.get("latitude"), "lon": c.get("longitude")}
    except Exception as e:
        return {"error": str(e)}


def tool_wikidatasearch(q):
    """Free-text -> Wikidata entities (keyless)."""
    s = q.strip()
    try:
        r = _get("https://www.wikidata.org/w/api.php",
                 params={"action": "wbsearchentities", "search": s, "language": "en",
                         "format": "json", "limit": 8})
        return {"query": s, "entities": [{"id": e.get("id"), "label": e.get("label"),
                "description": e.get("description")} for e in r.json().get("search", [])]}
    except Exception as e:
        return {"error": str(e)}


def tool_spdxlicense(q):
    """SPDX license id -> name + OSI status (keyless reference)."""
    lid = q.strip()
    try:
        d = _get("https://raw.githubusercontent.com/spdx/license-list-data/main/json/licenses.json").json()
        for lic in d.get("licenses", []):
            if lic.get("licenseId", "").lower() == lid.lower():
                return {"id": lic["licenseId"], "name": lic.get("name"),
                        "osi_approved": lic.get("isOsiApproved"),
                        "deprecated": lic.get("isDeprecatedLicenseId"),
                        "url": lic.get("reference")}
        return {"query": lid, "found": False,
                "note": "no exact SPDX id match (try e.g. MIT, Apache-2.0)"}
    except Exception as e:
        return {"error": str(e)}


def tool_gitignore(q):
    """Language -> GitHub's recommended .gitignore template (keyless)."""
    lang = q.strip()
    try:
        r = _get(f"https://api.github.com/gitignore/templates/{urllib.parse.quote(lang)}")
        if r.status_code == 404:
            tl = _get("https://api.github.com/gitignore/templates").json()
            sample = tl[:30] if isinstance(tl, list) else []
            return {"query": lang, "found": False, "available_sample": sample}
        if r.status_code == 403:
            return {"query": lang, "error": "GitHub rate limit; try later"}
        d = r.json()
        return {"name": d.get("name"), "source": d.get("source")}
    except Exception as e:
        return {"error": str(e)}


def tool_ghcommits(q):
    """Recent commits for a GitHub owner/repo (keyless, unauth rate-limited)."""
    repo = q.strip().replace("https://github.com/", "").strip("/")
    if repo.count("/") != 1:
        return {"error": "give owner/repo like torvalds/linux"}
    try:
        r = _get(f"https://api.github.com/repos/{repo}/commits", params={"per_page": 10})
        if r.status_code == 404:
            return {"repo": repo, "error": "repo not found"}
        if r.status_code == 403:
            return {"repo": repo, "error": "GitHub unauth rate limit hit; try later"}
        return {"repo": repo, "commits": [{"sha": c["sha"][:10],
                "author": (c.get("commit", {}).get("author", {}) or {}).get("name"),
                "date": (c.get("commit", {}).get("author", {}) or {}).get("date"),
                "message": (c.get("commit", {}).get("message", "") or "").splitlines()[0][:100]}
                for c in r.json()[:10]]}
    except Exception as e:
        return {"error": str(e)}


def tool_ghpubkeys(q):
    """A GitHub user's public SSH keys (keyless; .keys endpoint)."""
    user = q.strip().lstrip("@")
    try:
        r = _get(f"https://github.com/{urllib.parse.quote(user)}.keys")
        keys = [k for k in r.text.strip().splitlines() if k]
        return {"username": user, "key_count": len(keys),
                "key_types": sorted({k.split()[0] for k in keys if k.split()}),
                "note": "Public SSH keys GitHub serves for this user."}
    except Exception as e:
        return {"error": str(e)}


def tool_ghkeysgpg(q):
    """A GitHub user's public GPG keys (keyless; .gpg endpoint)."""
    user = q.strip().lstrip("@")
    try:
        r = _get(f"https://github.com/{urllib.parse.quote(user)}.gpg")
        body = r.text.strip()
        has = body.startswith("-----BEGIN PGP")
        return {"username": user, "has_gpg_key": has,
                "length": len(body) if has else 0}
    except Exception as e:
        return {"error": str(e)}


def tool_npmdownloads(q):
    """npm package weekly download count (keyless registry stats)."""
    pkg = q.strip()
    try:
        r = _get(f"https://api.npmjs.org/downloads/point/last-week/{urllib.parse.quote(pkg, safe='@/')}")
        d = r.json()
        if d.get("error"):
            return {"package": pkg, "error": d["error"]}
        return {"package": pkg, "downloads_last_week": d.get("downloads"),
                "period": f"{d.get('start')} → {d.get('end')}"}
    except Exception as e:
        return {"error": str(e)}


def tool_pypiproject(q):
    """PyPI project metadata: latest version, license, links (keyless)."""
    pkg = q.strip()
    try:
        r = _get(f"https://pypi.org/pypi/{urllib.parse.quote(pkg)}/json")
        if r.status_code == 404:
            return {"package": pkg, "found": False}
        info = r.json().get("info", {})
        return {"package": pkg, "version": info.get("version"),
                "summary": info.get("summary"), "license": info.get("license"),
                "author": info.get("author"), "home_page": info.get("home_page"),
                "requires_python": info.get("requires_python"),
                "yanked": any(f.get("yanked") for f in r.json().get("urls", []))}
    except Exception as e:
        return {"error": str(e)}


def tool_dockerhub(q):
    """Docker Hub image metadata: pulls, stars, last push (keyless)."""
    img = q.strip()
    repo = img if "/" in img else f"library/{img}"
    try:
        r = _get(f"https://hub.docker.com/v2/repositories/{repo}")
        if r.status_code == 404:
            return {"image": img, "found": False}
        d = r.json()
        return {"image": repo, "pulls": d.get("pull_count"), "stars": d.get("star_count"),
                "last_updated": d.get("last_updated"),
                "description": (d.get("description") or "")[:160]}
    except Exception as e:
        return {"error": str(e)}


def tool_httpstatus(q):
    """Explain an HTTP status code (offline reference)."""
    s = q.strip()
    codes = {
        "100": "Continue", "101": "Switching Protocols",
        "200": "OK", "201": "Created", "204": "No Content", "206": "Partial Content",
        "301": "Moved Permanently", "302": "Found", "304": "Not Modified",
        "307": "Temporary Redirect", "308": "Permanent Redirect",
        "400": "Bad Request", "401": "Unauthorized", "403": "Forbidden",
        "404": "Not Found", "405": "Method Not Allowed", "408": "Request Timeout",
        "418": "I'm a teapot", "429": "Too Many Requests",
        "500": "Internal Server Error", "502": "Bad Gateway",
        "503": "Service Unavailable", "504": "Gateway Timeout",
    }
    if s not in codes:
        return {"code": s, "error": "unknown / non-standard HTTP status"}
    cls = {"1": "Informational", "2": "Success", "3": "Redirection",
           "4": "Client Error", "5": "Server Error"}.get(s[0], "?")
    return {"code": int(s), "meaning": codes[s], "class": cls}


def tool_useragent(q):
    """Parse a User-Agent string into OS / browser / device (offline heuristic)."""
    ua = q.strip()
    osys = next((o for k, o in [("Windows NT 10", "Windows 10/11"), ("Windows", "Windows"),
                ("Mac OS X", "macOS"), ("iPhone", "iOS"), ("iPad", "iPadOS"),
                ("Android", "Android"), ("Linux", "Linux")] if k in ua), "unknown")
    br = next((b for k, b in [("Edg/", "Edge"), ("OPR/", "Opera"), ("Chrome/", "Chrome"),
              ("Firefox/", "Firefox"), ("Safari/", "Safari"), ("curl/", "curl"),
              ("bot", "Bot/crawler")] if k.lower() in ua.lower()), "unknown")
    mobile = any(k in ua for k in ("Mobile", "Android", "iPhone"))
    return {"user_agent": ua, "os": osys, "browser": br,
            "device": "mobile" if mobile else "desktop"}


def tool_asnprefixes(q):
    """All announced prefixes for an ASN via RIPEstat (keyless)."""
    s = q.strip().lower().replace("as", "")
    if not s.isdigit():
        return {"error": "give an ASN like AS15169"}
    try:
        r = _get("https://stat.ripe.net/data/announced-prefixes/data.json",
                 params={"resource": f"AS{s}"})
        prefixes = r.json().get("data", {}).get("prefixes", [])
        v4 = [p["prefix"] for p in prefixes if ":" not in p["prefix"]]
        v6 = [p["prefix"] for p in prefixes if ":" in p["prefix"]]
        return {"asn": "AS" + s, "prefix_count": len(prefixes),
                "ipv4_count": len(v4), "ipv6_count": len(v6),
                "ipv4_sample": v4[:30], "ipv6_sample": v6[:15]}
    except Exception as e:
        return {"error": str(e)}


def tool_ripewhois(q):
    """RIPEstat whois/network-info for an IP or prefix (keyless)."""
    s = _host(q)
    try:
        r = _get("https://stat.ripe.net/data/network-info/data.json",
                 params={"resource": s})
        d = r.json().get("data", {})
        return {"resource": s, "prefix": d.get("prefix"), "asns": d.get("asns"),
                "note": "RIPEstat network-info: covering prefix + origin ASN(s)."}
    except Exception as e:
        return {"error": str(e)}


def tool_rdapip(q):
    """RDAP record for an IP via the IANA bootstrap (keyless, authoritative)."""
    ip = _host(q)
    try:
        r = _get(f"https://rdap.org/ip/{ip}")
        d = r.json()
        ev = {e.get("eventAction"): e.get("eventDate") for e in d.get("events", [])}
        return {"ip": ip, "handle": d.get("handle"), "name": d.get("name"),
                "type": d.get("type"), "country": d.get("country"),
                "start": d.get("startAddress"), "end": d.get("endAddress"),
                "registered": ev.get("registration"),
                "last_changed": ev.get("last changed")}
    except Exception as e:
        return {"error": str(e)}


def tool_isotime(q):
    """Convert/parse a timestamp or 'now' to multiple formats (offline)."""
    s = q.strip().lower()
    try:
        if s.isdigit():
            ts = int(s)
            if ts > 1e12:
                ts /= 1000
            dt = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)
        else:
            dt = datetime.datetime.fromisoformat(q.strip().replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
        return {"input": q.strip(), "iso8601": dt.isoformat(),
                "unix": int(dt.timestamp()), "utc": dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
                "weekday": dt.strftime("%A"), "day_of_year": dt.timetuple().tm_yday}
    except Exception as e:
        return {"error": f"could not parse '{q.strip()}': {e}"}


# ===========================================================================
# REGISTRY  (merged into osint.TOOLS)
# ===========================================================================

# ── extension pack 4 ──────────────────────────────────────────────────────────────
def tool_nvdcve(q):
    """Full NVD record for a CVE: CVSS, CWE, references (keyless)."""
    cve = q.strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
        return {"error": "give a CVE id like CVE-2021-44228"}
    try:
        r = _get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": cve})
        vt = r.json().get("vulnerabilities", [])
        if not vt:
            return {"cve": cve, "found": False}
        c = vt[0]["cve"]
        desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), None)
        metrics = c.get("metrics", {})
        cvss = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                d = metrics[key][0]["cvssData"]
                cvss = {"version": d.get("version"), "score": d.get("baseScore"),
                        "severity": d.get("baseSeverity") or metrics[key][0].get("baseSeverity"),
                        "vector": d.get("vectorString")}
                break
        return {"cve": cve, "description": desc, "published": c.get("published"),
                "cvss": cvss,
                "cwe": [d["value"] for w in c.get("weaknesses", []) for d in w.get("description", [])],
                "references": [r_["url"] for r_ in c.get("references", [])][:8]}
    except Exception as e:
        return {"error": str(e)}


def tool_ghadvisory(q):
    """GitHub Security Advisories for a package ecosystem (keyless)."""
    eco = q.strip().lower() or "pip"
    valid = {"pip", "npm", "rubygems", "maven", "composer", "go", "rust", "nuget", "actions", "pub"}
    if eco not in valid:
        return {"error": f"give an ecosystem: {', '.join(sorted(valid))}"}
    try:
        r = _get("https://api.github.com/advisories",
                 params={"ecosystem": eco, "per_page": 10})
        if r.status_code == 403:
            return {"ecosystem": eco, "error": "GitHub unauth rate limit; try later"}
        return {"ecosystem": eco, "advisories": [{"ghsa": a.get("ghsa_id"),
                "cve": a.get("cve_id"), "severity": a.get("severity"),
                "summary": a.get("summary"), "published": a.get("published_at")}
                for a in r.json()[:10]]}
    except Exception as e:
        return {"error": str(e)}


def tool_otxdomain(q):
    """AlienVault OTX threat reputation for a domain (keyless)."""
    host = _host(q)
    try:
        r = _get(f"https://otx.alienvault.com/api/v1/indicators/domain/{host}/general")
        d = r.json()
        pulses = d.get("pulse_info", {})
        return {"domain": host, "pulse_count": pulses.get("count", 0),
                "in_threat_feeds": pulses.get("count", 0) > 0,
                "pulses": [p.get("name") for p in pulses.get("pulses", [])][:8],
                "validation": [v.get("name") for v in d.get("validation", [])]}
    except Exception as e:
        return {"error": str(e)}


def tool_otxip(q):
    """AlienVault OTX threat reputation for an IP (keyless)."""
    ip = _host(q)
    try:
        r = _get(f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general")
        d = r.json()
        pulses = d.get("pulse_info", {})
        return {"ip": ip, "pulse_count": pulses.get("count", 0),
                "in_threat_feeds": pulses.get("count", 0) > 0,
                "country": d.get("country_name"), "asn": d.get("asn"),
                "pulses": [p.get("name") for p in pulses.get("pulses", [])][:8]}
    except Exception as e:
        return {"error": str(e)}


# ===========================================================================
# DOMAIN / NETWORK
# ===========================================================================
def tool_hosthunt(q):
    """HackerTarget host/subdomain search — forward DNS map (keyless, rate-limited)."""
    host = _host(q)
    try:
        r = _get("https://api.hackertarget.com/hostsearch/", params={"q": host})
        txt = r.text.strip()
        if "API count exceeded" in txt or "error" in txt.lower():
            return {"domain": host, "error": "HackerTarget daily quota hit; try later"}
        rows = [l.split(",") for l in txt.splitlines() if "," in l]
        return {"domain": host, "count": len(rows),
                "hosts": [{"host": r_[0], "ip": r_[1]} for r_ in rows[:50]]}
    except Exception as e:
        return {"error": str(e)}


def tool_ghlanguages(q):
    """Language byte-breakdown for a GitHub owner/repo (keyless)."""
    repo = q.strip().replace("https://github.com/", "").strip("/")
    if repo.count("/") != 1:
        return {"error": "give owner/repo like torvalds/linux"}
    try:
        r = _get(f"https://api.github.com/repos/{repo}/languages")
        if r.status_code == 404:
            return {"repo": repo, "found": False}
        d = r.json()
        total = sum(d.values()) or 1
        return {"repo": repo, "languages": {k: f"{v/total*100:.1f}%"
                for k, v in sorted(d.items(), key=lambda x: -x[1])}}
    except Exception as e:
        return {"error": str(e)}


def tool_githubsearch(q):
    """Search GitHub repositories by keyword (keyless, rate-limited)."""
    s = q.strip()
    try:
        r = _get("https://api.github.com/search/repositories",
                 params={"q": s, "per_page": 8, "sort": "stars"})
        if r.status_code == 403:
            return {"query": s, "error": "GitHub search rate limit; try later"}
        return {"query": s, "total": r.json().get("total_count"),
                "repos": [{"full_name": i["full_name"], "stars": i["stargazers_count"],
                "lang": i.get("language"), "desc": (i.get("description") or "")[:100]}
                for i in r.json().get("items", [])]}
    except Exception as e:
        return {"error": str(e)}


def tool_githubgists(q):
    """A GitHub user's public gists (keyless)."""
    user = q.strip().lstrip("@")
    try:
        r = _get(f"https://api.github.com/users/{urllib.parse.quote(user)}/gists",
                 params={"per_page": 10})
        if r.status_code == 404:
            return {"username": user, "found": False}
        if r.status_code == 403:
            return {"username": user, "error": "GitHub rate limit; try later"}
        gists = r.json()
        if not isinstance(gists, list):
            return {"username": user, "error": "unexpected response"}
        return {"username": user, "gist_count": len(gists),
                "gists": [{"desc": (g.get("description") or "")[:80],
                "files": list(g.get("files", {}).keys()), "created": g.get("created_at")}
                for g in gists[:10]]}
    except Exception as e:
        return {"error": str(e)}


def tool_golangpkg(q):
    """Latest version of a Go module via proxy.golang.org (keyless)."""
    mod = q.strip()
    try:
        r = _get(f"https://proxy.golang.org/{urllib.parse.quote(mod, safe='/.')}/@latest")
        if r.status_code != 200:
            return {"module": mod, "found": False, "status": r.status_code}
        d = r.json()
        return {"module": mod, "version": d.get("version"), "time": d.get("Time"),
                "origin": d.get("Origin", {}).get("URL")}
    except Exception as e:
        return {"error": str(e)}


def tool_rubygemrev(q):
    """Reverse dependencies of a RubyGem — who depends on it (keyless)."""
    gem = q.strip()
    try:
        r = _get(f"https://rubygems.org/api/v1/gems/{urllib.parse.quote(gem)}/reverse_dependencies.json")
        if r.status_code == 404:
            return {"gem": gem, "found": False}
        deps = r.json()
        return {"gem": gem, "reverse_dependency_count": len(deps),
                "sample": deps[:40]}
    except Exception as e:
        return {"error": str(e)}


def tool_cratedownloads(q):
    """Download history + totals for a Rust crate (keyless)."""
    crate = q.strip()
    try:
        r = _get(f"https://crates.io/api/v1/crates/{urllib.parse.quote(crate)}")
        if r.status_code == 404:
            return {"crate": crate, "found": False}
        c = r.json().get("crate", {})
        return {"crate": crate, "total_downloads": c.get("downloads"),
                "recent_downloads": c.get("recent_downloads"),
                "max_version": c.get("max_stable_version") or c.get("max_version"),
                "updated": c.get("updated_at")}
    except Exception as e:
        return {"error": str(e)}


# ===========================================================================
# SCHOLARLY (extends doi)
# ===========================================================================
def tool_openalexwork(q):
    """OpenAlex scholarly work by DOI/OpenAlex-id: citations, concepts (keyless)."""
    s = q.strip()
    if s.lower().startswith("10."):
        s = f"doi:{s}"
    try:
        r = _get(f"https://api.openalex.org/works/{urllib.parse.quote(s, safe=':/')}")
        if r.status_code == 404:
            return {"query": q.strip(), "found": False}
        d = r.json()
        return {"id": d.get("id"), "title": d.get("title"),
                "year": d.get("publication_year"), "doi": d.get("doi"),
                "cited_by": d.get("cited_by_count"), "type": d.get("type"),
                "open_access": d.get("open_access", {}).get("is_oa"),
                "concepts": [c.get("display_name") for c in d.get("concepts", [])][:8]}
    except Exception as e:
        return {"error": str(e)}


def tool_openalexauthor(q):
    """Search OpenAlex for an author: works count, h-index, institutions (keyless)."""
    s = q.strip()
    try:
        r = _get("https://api.openalex.org/authors", params={"search": s, "per_page": 5})
        res = r.json().get("results", [])
        return {"query": s, "authors": [{"name": a.get("display_name"),
                "works": a.get("works_count"), "cited_by": a.get("cited_by_count"),
                "h_index": a.get("summary_stats", {}).get("h_index"),
                "institution": (a.get("last_known_institutions") or [{}])[0].get("display_name")}
                for a in res]}
    except Exception as e:
        return {"error": str(e)}


def tool_semanticscholar(q):
    """Semantic Scholar paper lookup by DOI: TLDR, citations, influence (keyless)."""
    doi = re.sub(r"^https?://(dx\.)?doi\.org/", "", q.strip(), flags=re.I)
    try:
        r = _get(f"https://api.semanticscholar.org/graph/v1/paper/DOI:{urllib.parse.quote(doi)}",
                 params={"fields": "title,year,citationCount,influentialCitationCount,authors,tldr"})
        if r.status_code != 200:
            return {"doi": doi, "found": False, "status": r.status_code}
        d = r.json()
        return {"doi": doi, "title": d.get("title"), "year": d.get("year"),
                "citations": d.get("citationCount"),
                "influential_citations": d.get("influentialCitationCount"),
                "authors": [a.get("name") for a in d.get("authors", [])][:15],
                "tldr": (d.get("tldr") or {}).get("text")}
    except Exception as e:
        return {"error": str(e)}


def tool_datacite(q):
    """Search DataCite for research datasets/DOIs by keyword (keyless)."""
    s = q.strip()
    try:
        r = _get("https://api.datacite.org/dois", params={"query": s, "page[size]": 8})
        data = r.json().get("data", [])
        return {"query": s, "results": [{"doi": x.get("id"),
                "title": (x.get("attributes", {}).get("titles") or [{}])[0].get("title"),
                "year": x.get("attributes", {}).get("publicationYear"),
                "type": x.get("attributes", {}).get("resourceTypeGeneral")}
                for x in data]}
    except Exception as e:
        return {"error": str(e)}


# ===========================================================================
# REFERENCE / KNOWLEDGE
# ===========================================================================
def tool_restcountry(q):
    """Country detail by name or ISO code via World Bank (keyless).

    restcountries.com v3.1 was deprecated 2026-06-30; World Bank's
    /country endpoint is the live keyless replacement. Capital/region/income
    only — no currencies/languages/borders from this source."""
    s = q.strip()
    try:
        r = _get(f"https://api.worldbank.org/v2/country/{urllib.parse.quote(s)}",
                 params={"format": "json"})
        j = r.json()
        if not isinstance(j, list) or len(j) < 2 or not j[1]:
            # fall back to name search across the full list
            allc = _get("https://api.worldbank.org/v2/country",
                        params={"format": "json", "per_page": 400}).json()[1]
            match = [c for c in allc if s.lower() in (c.get("name") or "").lower()]
            if not match:
                return {"query": s, "found": False, "note": "try an ISO code like FR or a country name"}
            j = [None, match[:1]]
        c = j[1][0]
        return {"name": c.get("name"), "iso2": c.get("iso2Code"),
                "iso3": c.get("id"), "capital": c.get("capitalCity"),
                "region": c.get("region", {}).get("value"),
                "income": c.get("incomeLevel", {}).get("value"),
                "lending": c.get("lendingType", {}).get("value"),
                "lat": c.get("latitude"), "lon": c.get("longitude")}
    except Exception as e:
        return {"error": str(e)}


def tool_wikisummary(q):
    """Wikipedia page summary/extract for a topic (keyless REST API)."""
    title = q.strip().replace(" ", "_")
    try:
        r = _get(f"https://en.wikipedia.org/api/rest_v1/page/summary/{urllib.parse.quote(title)}")
        if r.status_code == 404:
            return {"query": q.strip(), "found": False}
        d = r.json()
        return {"title": d.get("title"), "description": d.get("description"),
                "extract": d.get("extract"), "type": d.get("type"),
                "url": d.get("content_urls", {}).get("desktop", {}).get("page"),
                "coordinates": d.get("coordinates")}
    except Exception as e:
        return {"error": str(e)}


def tool_archiveorg(q):
    """Internet Archive item metadata by identifier (keyless)."""
    ident = q.strip().rstrip("/").split("/")[-1]
    try:
        r = _get(f"https://archive.org/metadata/{urllib.parse.quote(ident)}")
        d = r.json()
        if not d.get("metadata"):
            return {"identifier": ident, "found": False}
        m = d["metadata"]
        return {"identifier": ident, "title": m.get("title"),
                "creator": m.get("creator"), "date": m.get("date"),
                "mediatype": m.get("mediatype"), "collection": m.get("collection"),
                "file_count": len(d.get("files", [])),
                "downloads": m.get("downloads")}
    except Exception as e:
        return {"error": str(e)}


def tool_hnsearch(q):
    """Search Hacker News stories/comments via Algolia (keyless)."""
    s = q.strip()
    try:
        r = _get("https://hn.algolia.com/api/v1/search", params={"query": s, "hitsPerPage": 8})
        return {"query": s, "hits": [{"title": h.get("title") or h.get("story_title"),
                "author": h.get("author"), "points": h.get("points"),
                "comments": h.get("num_comments"),
                "url": h.get("url") or f"https://news.ycombinator.com/item?id={h.get('objectID')}"}
                for h in r.json().get("hits", [])]}
    except Exception as e:
        return {"error": str(e)}


def tool_hnuser(q):
    """Hacker News user profile: karma, age, about (keyless)."""
    user = q.strip().lstrip("@")
    try:
        r = _get(f"https://hn.algolia.com/api/v1/users/{urllib.parse.quote(user)}")
        if r.status_code == 404:
            return {"username": user, "found": False}
        d = r.json()
        return {"username": d.get("username"), "karma": d.get("karma"),
                "created": d.get("created_at"),
                "about": re.sub("<[^>]+>", "", d.get("about") or "")[:200]}
    except Exception as e:
        return {"error": str(e)}


def tool_wikipv(q):
    """Wikipedia page metadata: length, last-edit, watchers-ish (keyless)."""
    title = q.strip()
    try:
        r = _get("https://en.wikipedia.org/w/api.php",
                 params={"action": "query", "titles": title, "prop": "info|revisions",
                         "inprop": "url", "format": "json", "rvprop": "timestamp|user"})
        pages = r.json().get("query", {}).get("pages", {})
        p = next(iter(pages.values()))
        if "missing" in p:
            return {"query": title, "found": False}
        rev = (p.get("revisions") or [{}])[0]
        return {"title": p.get("title"), "length_bytes": p.get("length"),
                "last_edit": rev.get("timestamp"), "last_editor": rev.get("user"),
                "url": p.get("fullurl"), "pageid": p.get("pageid")}
    except Exception as e:
        return {"error": str(e)}


def tool_musicbrainzartist(q):
    """Search MusicBrainz for an artist: type, country, lifespan (keyless)."""
    s = q.strip()
    try:
        r = _get("https://musicbrainz.org/ws/2/artist",
                 params={"query": s, "fmt": "json", "limit": 5})
        return {"query": s, "artists": [{"name": a.get("name"), "type": a.get("type"),
                "country": a.get("country"), "score": a.get("score"),
                "begin": a.get("life-span", {}).get("begin"),
                "disambiguation": a.get("disambiguation")}
                for a in r.json().get("artists", [])]}
    except Exception as e:
        return {"error": str(e)}


def tool_openfoodfacts(q):
    """Product barcode (EAN/UPC) -> Open Food Facts product data (keyless)."""
    code = re.sub(r"\D", "", q.strip())
    if not (8 <= len(code) <= 14):
        return {"error": "give a product barcode (8-14 digits)"}
    try:
        r = _get(f"https://world.openfoodfacts.org/api/v2/product/{code}.json")
        d = r.json()
        if d.get("status") != 1:
            return {"barcode": code, "found": False}
        p = d.get("product", {})
        return {"barcode": code, "name": p.get("product_name"),
                "brands": p.get("brands"), "categories": p.get("categories"),
                "countries": p.get("countries"), "nutriscore": p.get("nutriscore_grade"),
                "ingredients": (p.get("ingredients_text") or "")[:200]}
    except Exception as e:
        return {"error": str(e)}


# ===========================================================================
# OFFLINE / UTILITY
# ===========================================================================
def tool_cidrinfo(q):
    """Expand a CIDR: network, broadcast, host count, range (offline stdlib)."""
    try:
        net = ipaddress.ip_network(q.strip(), strict=False)
        return {"cidr": str(net), "version": net.version,
                "network": str(net.network_address),
                "broadcast": str(net.broadcast_address) if net.version == 4 else None,
                "netmask": str(net.netmask), "prefixlen": net.prefixlen,
                "num_addresses": net.num_addresses,
                "first_host": str(next(net.hosts(), net.network_address)),
                "is_private": net.is_private, "is_global": net.is_global}
    except Exception as e:
        return {"error": f"invalid CIDR: {e}"}


def tool_passwordcheck(q):
    """Has this password appeared in breaches? k-anonymity HIBP range (keyless, safe)."""
    pw = q.strip()
    if not pw:
        return {"error": "give a password to check (sent as k-anonymous SHA1 prefix only)"}
    sha1 = hashlib.sha1(pw.encode()).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        r = _get(f"https://api.pwnedpasswords.com/range/{prefix}")
        count = 0
        for line in r.text.splitlines():
            h, c = line.split(":")
            if h == suffix:
                count = int(c)
                break
        return {"breached": count > 0, "times_seen": count,
                "note": "Only the 5-char SHA1 prefix left your machine (k-anonymity)."}
    except Exception as e:
        return {"error": str(e)}


def tool_base64(q):
    """Decode/encode base64 with auto-detect (offline)."""
    s = q.strip()
    if re.fullmatch(r"[A-Za-z0-9+/=\s]+", s) and len(s.replace("=", "")) % 4 != 1:
        try:
            dec = base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "replace")
            if dec.isprintable() or "\n" in dec:
                return {"mode": "decode", "input": s[:60], "output": dec[:500]}
        except Exception:
            pass
    return {"mode": "encode", "input": s[:60],
            "output": base64.b64encode(s.encode()).decode()}


def tool_hashtext(q):
    """Compute md5/sha1/sha256/sha512 of input text (offline)."""
    b = q.encode()
    return {"input_len": len(q),
            "md5": hashlib.md5(b).hexdigest(),
            "sha1": hashlib.sha1(b).hexdigest(),
            "sha256": hashlib.sha256(b).hexdigest(),
            "sha512": hashlib.sha512(b).hexdigest()}


def tool_qrcode(q):
    """Generate a QR code URL for any text (keyless image service)."""
    s = q.strip()
    if not s:
        return {"error": "give text/URL to encode"}
    enc = urllib.parse.quote(s)
    return {"text": s,
            "qr_png": f"https://api.qrserver.com/v1/create-qr-code/?size=300x300&data={enc}",
            "note": "Open qr_png to view/scan the code."}


def tool_dnsptrrange(q):
    """Resolve PTR for every host in a small CIDR (offline DNS, /24 max)."""
    try:
        net = ipaddress.ip_network(q.strip(), strict=False)
    except Exception as e:
        return {"error": f"invalid CIDR: {e}"}
    if net.version != 4 or net.prefixlen < 24:
        return {"error": "give an IPv4 CIDR of /24 or smaller (e.g. 8.8.8.0/29)"}
    out = {}
    for ip in list(net.hosts())[:64]:  # cap at 64 hosts; raise if you need larger ranges
        try:
            out[str(ip)] = socket.gethostbyaddr(str(ip))[0]
        except Exception:
            pass
    return {"cidr": str(net), "resolved": out, "resolved_count": len(out)}


def tool_jwtdecode(q):
    """Decode a JWT header+payload without verifying (offline)."""
    parts = q.strip().split(".")
    if len(parts) < 2:
        return {"error": "give a JWT (header.payload.signature)"}
    def dec(seg):
        return _j.loads(b64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    try:
        hdr, pl = dec(parts[0]), dec(parts[1])
        for k in ("exp", "iat", "nbf"):
            if isinstance(pl.get(k), (int, float)):
                pl[k] = f"{pl[k]} ({datetime.datetime.fromtimestamp(pl[k], datetime.timezone.utc):%Y-%m-%d %H:%M UTC})"
        return {"header": hdr, "payload": pl, "alg": hdr.get("alg"),
                "note": "Signature NOT verified — decode only."}
    except Exception as e:
        return {"error": f"could not decode JWT: {e}"}


# ===========================================================================
# REGISTRY  (merged into osint.TOOLS)
# ===========================================================================

# ── extension pack 5 ──────────────────────────────────────────────────────────────
def _fetch_page(url):
    try:
        return requests.get(url, timeout=TIMEOUT, headers=UA, allow_redirects=True)
    except Exception as e:
        return None


# ===========================================================================
# SOCIAL PLATFORMS
# ===========================================================================

_REDDIT_UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
              "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"}


def tool_reddit_user(q):
    """Reddit user profile: karma, age, gold status."""
    q = re.sub(r'^u/', '', q.strip())
    r = _get(f"https://www.reddit.com/user/{q}/about.json",
             headers=_REDDIT_UA)
    if r.status_code == 404:
        return {"username": q, "found": False}
    if r.status_code != 200:
        return {"username": q, "error": f"status {r.status_code}"}
    d = r.json().get("data", {})
    return {
        "username": d.get("name"),
        "found": True,
        "link_karma": d.get("link_karma"),
        "comment_karma": d.get("comment_karma"),
        "total_karma": d.get("total_karma"),
        "is_gold": d.get("is_gold"),
        "verified": d.get("verified"),
        "created_utc": d.get("created_utc"),
        "nsfw": d.get("over_18"),
        "url": f"https://www.reddit.com/u/{q}",
    }


def tool_reddit_sub(q):
    """Reddit subreddit info: subscribers, active users, description."""
    q = re.sub(r'^r/', '', q.strip())
    r = _get(f"https://www.reddit.com/r/{q}/about.json",
             headers=_REDDIT_UA)
    if r.status_code == 404:
        return {"subreddit": q, "found": False}
    if r.status_code != 200:
        return {"subreddit": q, "error": f"status {r.status_code}"}
    d = r.json().get("data", {})
    return {
        "name": d.get("display_name"),
        "found": True,
        "title": d.get("title"),
        "subscribers": d.get("subscribers"),
        "active_users": d.get("active_user_count"),
        "nsfw": d.get("over18"),
        "type": d.get("subreddit_type"),
        "description": (d.get("public_description") or "")[:300],
        "created_utc": d.get("created_utc"),
        "url": f"https://www.reddit.com/r/{q}",
    }


def tool_huggingface(q):
    """HuggingFace user profile or model card."""
    q = q.strip()
    # Try as user first
    r = _get(f"https://huggingface.co/api/users/{q}")
    if r.status_code == 200:
        d = r.json()
        return {
            "handle": d.get("name"),
            "fullname": d.get("fullname"),
            "type": "user",
            "models": d.get("numModels"),
            "datasets": d.get("numDatasets"),
            "spaces": d.get("numSpaces"),
            "followers": d.get("numFollowers"),
            "avatar": d.get("avatarUrl"),
            "url": f"https://huggingface.co/{q}",
        }
    # Try as model (owner/model format)
    if "/" in q:
        r2 = _get(f"https://huggingface.co/api/models/{q}")
        if r2.status_code == 200:
            d = r2.json()
            return {
                "model_id": d.get("modelId") or d.get("id"),
                "type": "model",
                "downloads": d.get("downloads"),
                "likes": d.get("likes"),
                "pipeline": d.get("pipeline_tag"),
                "tags": (d.get("tags") or [])[:10],
                "url": f"https://huggingface.co/{q}",
            }
    return {"query": q, "found": False}


def tool_steam_user(q):
    """Steam community profile via public XML endpoint."""
    q = q.strip()
    # Handle numeric 64-bit steamID
    if q.isdigit() and len(q) > 10:
        url = f"https://steamcommunity.com/profiles/{q}/?xml=1"
    else:
        url = f"https://steamcommunity.com/id/{q}/?xml=1"
    r = _get(url)
    try:
        root = ET.fromstring(r.text)
    except Exception:
        return {"error": "invalid XML or profile not found"}
    err = root.findtext("error")
    if err:
        return {"query": q, "found": False, "error": err}
    return {
        "steamid64": root.findtext("steamID64"),
        "name": root.findtext("steamID"),
        "online_state": root.findtext("onlineState"),
        "visibility": root.findtext("visibilityState"),
        "headline": root.findtext("headline"),
        "location": root.findtext("location"),
        "member_since": root.findtext("memberSince"),
        "avatar": root.findtext("avatarIcon"),
        "found": True,
        "url": url.replace("/?xml=1", ""),
    }


def tool_codeforces(q):
    """Codeforces competitive programmer: rating, rank, country."""
    r = _get(f"https://codeforces.com/api/user.info?handles={q.strip()}")
    d = r.json()
    if d.get("status") != "OK":
        return {"handle": q, "found": False, "error": d.get("comment")}
    u = d["result"][0]
    return {
        "handle": u.get("handle"),
        "found": True,
        "rating": u.get("rating"),
        "max_rating": u.get("maxRating"),
        "rank": u.get("rank"),
        "max_rank": u.get("maxRank"),
        "country": u.get("country"),
        "city": u.get("city"),
        "organization": u.get("organization"),
        "contribution": u.get("contribution"),
        "url": f"https://codeforces.com/profile/{q}",
    }


def tool_leetcode_user(q):
    """LeetCode user stats: solved problems, ranking."""
    payload = {
        "query": """query($username: String!) {
          matchedUser(username: $username) {
            username
            submitStats { acSubmissionNum { difficulty count submissions } }
            profile { ranking reputation }
            badges { name }
          }
        }""",
        "variables": {"username": q.strip()},
    }
    try:
        r = requests.post(
            "https://leetcode.com/graphql",
            json=payload,
            headers={**UA, "Content-Type": "application/json",
                     "Referer": "https://leetcode.com"},
            timeout=TIMEOUT,
        )
        mu = r.json().get("data", {}).get("matchedUser")
    except Exception as e:
        return {"username": q, "error": str(e)}
    if not mu:
        return {"username": q, "found": False}
    stats = {s["difficulty"]: {"solved": s["count"], "submissions": s["submissions"]}
             for s in mu.get("submitStats", {}).get("acSubmissionNum", [])}
    p = mu.get("profile", {})
    return {
        "username": mu.get("username"),
        "found": True,
        "ranking": p.get("ranking"),
        "reputation": p.get("reputation"),
        "solved": stats,
        "badges": [b["name"] for b in (mu.get("badges") or [])[:5]],
        "url": f"https://leetcode.com/{q}/",
    }


def tool_npmorg(q):
    """npm organization: list of published packages."""
    q = q.lstrip("@").strip()
    r = _get(f"https://registry.npmjs.org/-/org/{q}/package",
             headers={**UA, "Accept": "application/json"})
    if r.status_code == 200:
        pkgs = list(r.json().keys())
    else:
        # fallback: scope search
        r2 = _get("https://registry.npmjs.org/-/v1/search",
                  params={"text": f"scope:{q}", "size": 20})
        pkgs = [o.get("package", {}).get("name", "") for o in
                r2.json().get("objects", [])] if r2.status_code == 200 else []
    return {
        "org": q,
        "package_count": len(pkgs),
        "packages": pkgs[:30],
        "url": f"https://www.npmjs.com/org/{q}",
    }


def tool_emailrep(q):
    """emailrep.io: reputation, breach, blacklist, profile links for an email."""
    r = _get(f"https://emailrep.io/{q.strip()}")
    if r.status_code == 401:
        return {"email": q, "error": "rate limited by emailrep.io (try later)"}
    if r.status_code != 200:
        return {"email": q, "error": f"status {r.status_code}"}
    d = r.json()
    det = d.get("details", {})
    return {
        "email": q,
        "reputation": d.get("reputation"),
        "suspicious": d.get("suspicious"),
        "references": d.get("references"),
        "blacklisted": det.get("blacklisted"),
        "malicious_activity": det.get("malicious_activity"),
        "credentials_leaked": det.get("credentials_leaked"),
        "data_breach": det.get("data_breach"),
        "free_provider": det.get("free_provider"),
        "disposable": det.get("disposable"),
        "first_seen": det.get("first_seen"),
        "last_seen": det.get("last_seen"),
        "profiles": det.get("profiles", [])[:10],
    }


# ===========================================================================
# ACADEMIC / RESEARCH
# ===========================================================================

def tool_arxiv(q):
    """arXiv paper search by title/author/keyword (public Atom API)."""
    ATOM = "http://www.w3.org/2005/Atom"
    r = _get("http://export.arxiv.org/api/query",
             params={"search_query": q.strip(), "max_results": 5, "sortBy": "relevance"})
    try:
        root = ET.fromstring(r.text)
    except Exception as e:
        return {"error": str(e)}
    total_el = root.find("{http://a9.com/-/spec/opensearch/1.1/}totalResults")
    total = total_el.text if total_el is not None else "?"
    results = []
    for entry in root.findall(f"{{{ATOM}}}entry")[:5]:
        authors = [a.findtext(f"{{{ATOM}}}name") or ""
                   for a in entry.findall(f"{{{ATOM}}}author")]
        results.append({
            "title": (entry.findtext(f"{{{ATOM}}}title") or "").strip(),
            "authors": authors[:5],
            "id": entry.findtext(f"{{{ATOM}}}id"),
            "published": entry.findtext(f"{{{ATOM}}}published"),
            "summary": (entry.findtext(f"{{{ATOM}}}summary") or "").strip()[:250],
        })
    return {"query": q, "total": total, "results": results}


def tool_pubmed(q):
    """PubMed biomedical search (NCBI eUtils, no key)."""
    search = _get("https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esearch.fcgi",
                  params={"db": "pubmed", "term": q, "retmax": 5, "retmode": "json"})
    es = search.json().get("esearchresult", {})
    ids = es.get("idlist", [])
    total = es.get("count", "0")
    if not ids:
        return {"query": q, "total": total, "results": []}
    summ = _get("https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esummary.fcgi",
                params={"db": "pubmed", "id": ",".join(ids), "retmode": "json"})
    result_data = summ.json().get("result", {})
    papers = []
    for pmid in ids:
        d = result_data.get(pmid, {})
        papers.append({
            "pmid": pmid,
            "title": d.get("title"),
            "authors": [a.get("name") for a in d.get("authors", [])[:5]],
            "journal": d.get("fulljournalname"),
            "year": (d.get("pubdate") or "")[:4],
            "url": f"https://pubmed.ncbi.nlm.nih.gov/{pmid}/",
        })
    return {"query": q, "total": total, "results": papers}


def tool_zenodo(q):
    """Zenodo open research records search (no key)."""
    r = _get("https://zenodo.org/api/records",
             params={"q": q, "size": 5, "status": "published", "sort": "mostrecent"})
    if r.status_code != 200:
        return {"query": q, "error": f"status {r.status_code}"}
    hits = r.json().get("hits", {})
    records = []
    for h in hits.get("hits", [])[:5]:
        meta = h.get("metadata", {})
        records.append({
            "title": meta.get("title"),
            "doi": meta.get("doi"),
            "year": (meta.get("publication_date") or "")[:4],
            "type": meta.get("resource_type", {}).get("title"),
            "authors": [c.get("name") for c in meta.get("creators", [])[:5]],
            "url": (h.get("links") or {}).get("html"),
        })
    total = hits.get("total")
    total = total.get("value", 0) if isinstance(total, dict) else (total or 0)
    return {"query": q, "total": total, "results": records}


def tool_dblp(q):
    """DBLP CS publication search (no key)."""
    r = _get("https://dblp.org/search/publ/api",
             params={"q": q, "format": "json", "h": 5})
    if r.status_code != 200:
        return {"query": q, "error": f"status {r.status_code}"}
    hits = r.json().get("result", {}).get("hits", {})
    total = hits.get("@total", 0)
    papers = []
    for h in (hits.get("hit") or [])[:5]:
        info = h.get("info", {})
        authors = info.get("authors", {}).get("author", [])
        if isinstance(authors, dict):
            authors = [authors]
        papers.append({
            "title": info.get("title"),
            "year": info.get("year"),
            "venue": info.get("venue"),
            "authors": [a.get("text") for a in authors[:5]],
            "url": info.get("url"),
        })
    return {"query": q, "total": total, "results": papers}


def tool_unpaywall(q):
    """Unpaywall: is a DOI open-access? Where to get it free?"""
    doi = re.sub(r'^https?://(dx\.)?doi\.org/', '', q.strip())
    r = _get(f"https://api.unpaywall.org/v2/{doi}",
             params={"email": "researcher@university.edu"})
    if r.status_code != 200:
        return {"doi": doi, "error": f"status {r.status_code}"}
    d = r.json()
    best = d.get("best_oa_location") or {}
    return {
        "doi": doi,
        "title": d.get("title"),
        "year": d.get("year"),
        "journal": d.get("journal_name"),
        "publisher": d.get("publisher"),
        "is_oa": d.get("is_oa"),
        "oa_status": d.get("oa_status"),
        "oa_url": best.get("url_for_pdf") or best.get("url"),
        "version": best.get("version"),
    }


# ===========================================================================
# ADDITIONAL CRYPTO CHAINS
# ===========================================================================

def tool_ltcaddr(q):
    """Litecoin address balance & tx count (BlockCypher, no key)."""
    q = q.strip()
    r = _get(f"https://api.blockcypher.com/v1/ltc/main/addrs/{q}/balance")
    if r.status_code != 200:
        return {"address": q, "error": f"status {r.status_code}"}
    d = r.json()
    if "error" in d:
        return {"address": q, "error": d["error"]}
    return {
        "address": q,
        "coin": "LTC",
        "balance_ltc": d.get("final_balance", 0) / 1e8,
        "total_received_ltc": d.get("total_received", 0) / 1e8,
        "tx_count": d.get("n_tx"),
        "unconfirmed": d.get("unconfirmed_n_tx"),
        "url": f"https://live.blockcypher.com/ltc/address/{q}/",
    }


def tool_dogeaddr(q):
    """Dogecoin address balance & tx count (BlockCypher, no key)."""
    q = q.strip()
    r = _get(f"https://api.blockcypher.com/v1/doge/main/addrs/{q}/balance")
    if r.status_code != 200:
        return {"address": q, "error": f"status {r.status_code}"}
    d = r.json()
    if "error" in d:
        return {"address": q, "error": d["error"]}
    return {
        "address": q,
        "coin": "DOGE",
        "balance_doge": d.get("final_balance", 0) / 1e8,
        "total_received_doge": d.get("total_received", 0) / 1e8,
        "tx_count": d.get("n_tx"),
        "url": f"https://live.blockcypher.com/doge/address/{q}/",
    }


_NANO_ALPHABET = "13456789abcdefghijkmnopqrstuwxyz"
_NANO_RE = re.compile(r"^(nano|xrb)_[13][13456789abcdefghijkmnopqrstuwxyz]{59}$")


def _nano_valid(addr):
    """Checksum test for a Nano address: the last 8 characters are the
    5-byte blake2b digest of the public key, byte-reversed."""
    if not _NANO_RE.match(addr):
        return False
    body = addr.split("_", 1)[1]
    n = 0
    for c in body[:52]:
        n = (n << 5) | _NANO_ALPHABET.index(c)
    pub = (n & ((1 << 256) - 1)).to_bytes(32, "big")  # 52*5 = 260 bits, 4 padding
    c = 0
    for ch in body[52:]:
        c = (c << 5) | _NANO_ALPHABET.index(ch)
    want = hashlib.blake2b(pub, digest_size=5).digest()[::-1]
    return c.to_bytes(5, "big") == want


def _raw_to_xno(raw):
    """Exact XNO amount as a decimal string (1 XNO = 10^30 raw). A float
    keeps only about 16 significant digits, while a raw amount has up to 39."""
    whole, frac = divmod(int(raw), 10 ** 30)
    frac = str(frac).rjust(30, "0").rstrip("0")
    return f"{whole}.{frac}" if frac else str(whole)


def tool_xnoaddr(q):
    """Nano (XNO) account balance, block count and representative (public node RPC, no key)."""
    q = q.strip().lower()
    if not _nano_valid(q):
        return {"address": q, "error": "not a valid Nano address (bad format or checksum)"}
    try:
        r = _post("https://node.somenano.com/proxy",
                  json={"action": "account_info", "account": q,
                        "representative": "true", "receivable": "true"})
        d = r.json()
    except Exception as e:
        return {"address": q, "error": str(e)}
    url = f"https://nanexplorer.com/nano/accounts/{q}"
    if "error" in d:
        # an address nobody has sent to yet is valid but has no chain
        if d["error"] == "Account not found":
            return {"address": q, "coin": "XNO", "found": False, "url": url}
        return {"address": q, "error": d["error"]}
    return {
        "address": q,
        "coin": "XNO",
        "found": True,
        "balance_xno": _raw_to_xno(d.get("balance", 0)),
        "receivable_xno": _raw_to_xno(d.get("receivable", d.get("pending", 0)) or 0),
        "block_count": int(d.get("block_count", 0)),
        "representative": d.get("representative"),
        "open_block": d.get("open_block"),
        "last_modified": d.get("modified_timestamp"),
        "url": url,
    }


def tool_xrpaddr(q):
    """XRP Ledger account info (public xrplcluster.com RPC)."""
    q = q.strip()
    try:
        r = requests.post(
            "https://xrplcluster.com/",
            json={"method": "account_info",
                  "params": [{"account": q, "strict": True,
                               "ledger_index": "validated"}]},
            headers={**UA, "Content-Type": "application/json"},
            timeout=TIMEOUT,
        )
        result = r.json().get("result", {})
    except Exception as e:
        return {"address": q, "error": str(e)}
    if result.get("status") == "error":
        return {"address": q, "found": False, "error": result.get("error_message")}
    acct = result.get("account_data", {})
    return {
        "address": q,
        "found": True,
        "balance_xrp": int(acct.get("Balance", 0)) / 1_000_000,
        "sequence": acct.get("Sequence"),
        "owner_count": acct.get("OwnerCount"),
        "flags": acct.get("Flags"),
        "url": f"https://xrpscan.com/account/{q}",
    }


def tool_soladdr(q):
    """Solana account balance (public mainnet-beta RPC)."""
    q = q.strip()
    BASE_URL = "https://api.mainnet-beta.solana.com"
    try:
        r1 = requests.post(BASE_URL,
                           json={"jsonrpc": "2.0", "id": 1,
                                 "method": "getBalance", "params": [q]},
                           headers={**UA, "Content-Type": "application/json"},
                           timeout=TIMEOUT)
        lamports = r1.json().get("result", {}).get("value")
        if lamports is None:
            return {"address": q, "error": "not found or invalid address"}
        r2 = requests.post(BASE_URL,
                           json={"jsonrpc": "2.0", "id": 2,
                                 "method": "getAccountInfo",
                                 "params": [q, {"encoding": "jsonParsed"}]},
                           headers={**UA, "Content-Type": "application/json"},
                           timeout=TIMEOUT)
        acct = (r2.json().get("result", {}).get("value") or {})
    except Exception as e:
        return {"address": q, "error": str(e)}
    return {
        "address": q,
        "found": True,
        "balance_sol": lamports / 1e9,
        "executable": acct.get("executable"),
        "owner_program": acct.get("owner"),
        "url": f"https://solscan.io/account/{q}",
    }


# ===========================================================================
# BUSINESS / REGULATORY
# ===========================================================================

def tool_opencorp(q):
    """OpenCorporates: search company registrations worldwide."""
    r = _get("https://api.opencorporates.com/v0.4/companies/search",
             params={"q": q.strip(), "format": "json"})
    if r.status_code != 200:
        return {"query": q, "error": f"status {r.status_code}"}
    data = r.json().get("results", {})
    companies = []
    for item in data.get("companies", [])[:8]:
        c = item.get("company", {})
        companies.append({
            "name": c.get("name"),
            "jurisdiction": c.get("jurisdiction_code"),
            "number": c.get("company_number"),
            "type": c.get("company_type"),
            "status": c.get("current_status"),
            "incorporated": c.get("incorporation_date"),
            "url": c.get("opencorporates_url"),
        })
    return {
        "query": q,
        "total": data.get("total_count", 0),
        "results": companies,
    }


def tool_gleif_name(q):
    """GLEIF fuzzy legal-entity name search → LEI codes."""
    r = _get("https://api.gleif.org/api/v1/fuzzycompletions",
             params={"field": "entity.legalName", "q": q.strip()})
    if r.status_code != 200:
        return {"query": q, "error": f"status {r.status_code}"}
    items = r.json().get("data", [])[:10]
    return {
        "query": q,
        "suggestions": [{"name": i.get("value"), "lei": i.get("lei")} for i in items],
        "count": len(items),
    }


def tool_fccid(q):
    """FCC equipment authorization database lookup by FCC ID."""
    fccid = q.strip().upper()
    r = _get("https://opendata.fcc.gov/resource/c2yw-an79.json",
             params={"$where": f"fcc_id='{fccid}'", "$limit": 5})
    if r.status_code != 200:
        return {"fcc_id": fccid, "error": f"status {r.status_code}"}
    data = r.json()
    if not data:
        return {"fcc_id": fccid, "found": False}
    records = []
    for d in data[:5]:
        records.append({
            "grantee": d.get("grantee_name"),
            "applicant": d.get("applicant_name"),
            "product_code": d.get("equipment_product_code"),
            "description": d.get("equipment_description"),
            "grant_date": d.get("grant_date"),
            "url": f"https://fccid.io/{fccid}",
        })
    return {"fcc_id": fccid, "found": True, "results": records}


# ===========================================================================
# EMAIL / SMTP
# ===========================================================================

def tool_smtpbanner(q):
    """SMTP banner grab on ports 25, 587, 465 — reveal MTA software."""
    host = _host(q)
    results = {}
    for port in [25, 587, 465]:
        try:
            sock = socket.create_connection((host, port), timeout=5)
            banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
            sock.sendall(b"EHLO osint.probe\r\n")
            ehlo = sock.recv(4096).decode("utf-8", errors="replace").strip()
            sock.sendall(b"QUIT\r\n")
            sock.close()
            caps = [line.lstrip("250-").lstrip("250 ").strip()
                    for line in ehlo.splitlines() if line.startswith("250")]
            results[str(port)] = {"open": True, "banner": banner[:200],
                                  "capabilities": caps}
        except OSError as e:
            results[str(port)] = {"open": False, "error": str(e)}
    return {"host": host, "ports": results}


def tool_disposable(q):
    """Check if an email domain is a known disposable/throwaway provider."""
    if "@" in q:
        domain = q.split("@")[-1].lower().strip()
    else:
        domain = _host(q).lower()
    r = _get(f"https://open.kickbox.com/v1/disposable/{domain}")
    if r.status_code != 200:
        return {"domain": domain, "error": f"status {r.status_code}"}
    d = r.json()
    return {
        "domain": domain,
        "disposable": d.get("disposable"),
        "note": "Disposable domains are used for throwaway / burner accounts",
    }


# ===========================================================================
# DNS / CERTIFICATES
# ===========================================================================

def tool_zonetransfer(q):
    """Attempt DNS zone transfer (AXFR) against all authoritative NS."""
    host = _host(q).lower()
    ns_resp = _get("https://dns.google/resolve", params={"name": host, "type": "NS"})
    ns_list = [a["data"].rstrip(".") for a in ns_resp.json().get("Answer", [])
               if a.get("type") == 2]
    if not ns_list:
        return {"domain": host, "error": "no NS records found"}

    def _axfr_query(domain):
        # Build minimal DNS AXFR query (TCP, with 2-byte length prefix)
        qname = b""
        for label in domain.split("."):
            qname += bytes([len(label)]) + label.encode()
        qname += b"\x00"
        msg = (b"\xab\xcd\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
               + qname + b"\x00\xfc\x00\x01")  # QTYPE=AXFR(252)
        return struct.pack("!H", len(msg)) + msg

    results = []
    for ns in ns_list[:3]:
        try:
            ns_ip = socket.gethostbyname(ns)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((ns_ip, 53))
            sock.sendall(_axfr_query(host))
            raw = sock.recv(8192)
            sock.close()
            dns_msg = raw[2:]  # strip TCP length prefix
            rcode = dns_msg[3] & 0x0F if len(dns_msg) >= 4 else -1
            # RCODE=0 with substantial data = transfer permitted
            allowed = rcode == 0 and len(dns_msg) > 100
            results.append({"ns": ns, "ip": ns_ip, "rcode": rcode,
                             "vulnerable": allowed, "response_bytes": len(dns_msg)})
        except Exception as e:
            results.append({"ns": ns, "error": str(e)})

    return {
        "domain": host,
        "nameservers": ns_list,
        "results": results,
        "vulnerable": any(r.get("vulnerable") for r in results),
        "note": "vulnerable=true means AXFR was not refused — zone data may be exposed",
    }


def tool_ctlogsearch(q):
    """Search crt.sh CT logs by organization name (finds issued certs)."""
    # crt.sh returns blank 200s at random; retry until the JSON parses.
    certs, last = None, None
    for i in range(4):
        r = _get("https://crt.sh/", params={"O": q.strip(), "output": "json"}, timeout=30)
        if r.status_code == 200 and r.text.strip():
            try:
                certs = r.json() or []
                break
            except Exception as e:
                last = str(e)
        else:
            last = f"status {r.status_code}"
        time.sleep(1.5 * (i + 1))
    if certs is None:
        return {"org": q, "error": f"crt.sh failed: {last}"}
    domains = sorted({c.get("common_name", "") for c in certs
                      if c.get("common_name") and "*" not in c.get("common_name", "")})[:20]
    wildcard = sorted({c.get("common_name", "") for c in certs
                       if "*" in c.get("common_name", "")})[:10]
    issuers = list({c.get("issuer_ca_id") for c in certs if c.get("issuer_ca_id")})[:5]
    return {
        "org": q,
        "total_certs": len(certs),
        "unique_domains": domains,
        "wildcard_certs": wildcard,
        "issuer_ids": issuers,
        "search_url": f"https://crt.sh/?O={urllib.parse.quote(q)}",
    }


def tool_webfinger(q):
    """WebFinger (.well-known/webfinger) resource discovery."""
    q = q.strip()
    if "@" in q and not q.startswith("acct:"):
        resource = f"acct:{q}"
        domain = q.split("@")[-1]
    elif q.startswith("http"):
        parsed = urllib.parse.urlparse(q)
        resource = q
        domain = parsed.netloc
    else:
        return {"error": "provide user@domain or a URL for WebFinger lookup"}
    r = _get(f"https://{domain}/.well-known/webfinger",
             params={"resource": resource})
    if r.status_code == 200:
        d = r.json()
        return {
            "subject": d.get("subject"),
            "aliases": d.get("aliases", []),
            "links": d.get("links", []),
        }
    return {"query": q, "status": r.status_code, "error": "WebFinger not supported here"}


def tool_srvlookup(q):
    """Lookup common SRV records for a domain (SIP, XMPP, mail, CalDAV…)."""
    host = _host(q)
    SERVICES = {
        "_sip._tcp": "SIP/TCP", "_sip._udp": "SIP/UDP",
        "_xmpp-client._tcp": "XMPP client", "_xmpp-server._tcp": "XMPP server",
        "_imaps._tcp": "IMAP SSL", "_pop3s._tcp": "POP3 SSL",
        "_submission._tcp": "SMTP submission",
        "_caldavs._tcp": "CalDAV SSL", "_carddavs._tcp": "CardDAV SSL",
        "_https._tcp": "HTTPS SRV", "_smtp._tcp": "SMTP",
        "_autodiscover._tcp": "Autodiscover",
    }
    found = {}
    for svc, label in SERVICES.items():
        r = _get("https://dns.google/resolve",
                 params={"name": f"{svc}.{host}", "type": "SRV"})
        answers = r.json().get("Answer", [])
        if answers:
            found[label] = [a.get("data") for a in answers]
    return {"domain": host, "services": found, "found": bool(found)}


def tool_nstrace(q):
    """Trace NS delegation chain: TLD → registrar NS → authoritative NS."""
    host = _host(q).lower()
    parts = host.split(".")

    def get_ns(name):
        r = _get("https://dns.google/resolve", params={"name": name, "type": "NS"})
        return [a["data"].rstrip(".") for a in r.json().get("Answer", [])
                if a.get("type") == 2]

    trace = []
    # Walk from TLD up to full host
    segments = []
    if len(parts) >= 1:
        segments.append(parts[-1])              # TLD
    if len(parts) >= 2:
        segments.append(".".join(parts[-2:]))   # 2LD
    if len(parts) >= 3:
        segments.append(host)                   # FQDN

    for seg in segments:
        ns = get_ns(seg)
        if ns:
            trace.append({"zone": seg, "nameservers": ns[:4]})

    # Check SOA to confirm authority
    soa_r = _get("https://dns.google/resolve", params={"name": host, "type": "SOA"})
    soa = [a.get("data") for a in soa_r.json().get("Answer", []) if a.get("type") == 6]

    return {"domain": host, "delegation_chain": trace, "soa": soa[:1]}


def tool_rdap_domain(q):
    """RDAP domain lookup via rdap.org bootstrap (richer than WHOIS)."""
    host = _host(q).lower()
    r = _get(f"https://rdap.org/domain/{host}")
    if r.status_code != 200:
        return {"domain": host, "error": f"status {r.status_code}"}
    d = r.json()
    ns = [n.get("ldhName") for n in d.get("nameservers", [])]
    events = {e.get("eventAction"): e.get("eventDate") for e in d.get("events", [])}
    return {
        "domain": host,
        "handle": d.get("handle"),
        "status": d.get("status", []),
        "nameservers": ns,
        "registered": events.get("registration"),
        "expiry": events.get("expiration"),
        "last_changed": events.get("last changed"),
        "entity_count": len(d.get("entities", [])),
    }


# ===========================================================================
# WEB SECURITY HEADERS
# ===========================================================================


__all__ = [name for name in dir() if not name.startswith("__")]
