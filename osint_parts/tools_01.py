"""TEAM INTEL tool functions, part 1 of 6.

TEAM INTEL by AKAZATEC. Based on OSINT Terminal by Rojan Sapkota
(MIT License; see LICENSE). Split into modules so each file stays
small and readable; tool order and behaviour are unchanged.
"""

from .common import *  # noqa: F401,F403



# ---------------------------------------------------------------------------
# 1. DNS records (Google DNS-over-HTTPS)
# ---------------------------------------------------------------------------
DNS_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"]


def tool_dns(q):
    records = {}
    for t in DNS_TYPES:
        try:
            r = _get("https://dns.google/resolve", params={"name": q, "type": t})
            ans = r.json().get("Answer", [])
            records[t] = [a.get("data") for a in ans if a.get("data")]
        except Exception as e:
            records[t] = [f"error: {e}"]
    total = sum(len(v) for v in records.values())
    return {"domain": q, "record_count": total, "records": records}


# ---------------------------------------------------------------------------
# 2. WHOIS / RDAP (rdap.org)
# ---------------------------------------------------------------------------
def _vcard_name(entity):
    try:
        for item in entity["vcardArray"][1]:
            if item[0] == "fn":
                return item[3]
    except Exception:
        pass
    return None


def tool_whois(q):
    r = _get(f"https://rdap.org/domain/{q}", allow_redirects=True)
    if r.status_code != 200:
        return {"error": f"RDAP lookup failed ({r.status_code})", "domain": q}
    d = r.json()
    events = {e.get("eventAction"): e.get("eventDate") for e in d.get("events", [])}
    entities = []
    for e in d.get("entities", []):
        entities.append({"roles": e.get("roles", []), "name": _vcard_name(e),
                         "handle": e.get("handle")})
    nameservers = [ns.get("ldhName") for ns in d.get("nameservers", [])]
    secure = d.get("secureDNS", {})
    return {
        "domain": d.get("ldhName", q),
        "handle": d.get("handle"),
        "status": d.get("status", []),
        "registered": events.get("registration"),
        "expires": events.get("expiration"),
        "last_changed": events.get("last changed"),
        "nameservers": nameservers,
        "dnssec": secure.get("delegationSigned"),
        "entities": entities,
    }


# ---------------------------------------------------------------------------
# 3. IP geolocation + ASN (ip-api.com)
# ---------------------------------------------------------------------------
def tool_ipgeo(q):
    fields = ("status,message,continent,country,countryCode,region,regionName,"
              "city,zip,lat,lon,timezone,currency,isp,org,as,asname,reverse,"
              "mobile,proxy,hosting,query")
    r = _get(f"http://ip-api.com/json/{q}", params={"fields": fields})
    d = r.json()
    if d.get("status") != "success":
        return {"error": d.get("message", "lookup failed"), "ip": q}
    return d


# ---------------------------------------------------------------------------
# 4. Reverse DNS / PTR
# ---------------------------------------------------------------------------
def tool_reversedns(q):
    try:
        host, aliases, _ = socket.gethostbyaddr(q)
        return {"ip": q, "ptr": host, "aliases": aliases}
    except Exception as e:
        return {"ip": q, "ptr": None, "aliases": [], "note": str(e)}


# ---------------------------------------------------------------------------
# 5. TLS / SSL certificate (live handshake)
# ---------------------------------------------------------------------------
def _name_tuple(seq):
    out = {}
    for rdn in seq or []:
        for k, v in rdn:
            out[k] = v
    return out


def tool_tls(q):
    host = q.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                cipher = ss.cipher()
                version = ss.version()
    except Exception as e:
        return {"host": host, "error": f"TLS handshake failed: {e}"}
    sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
    return {
        "host": host,
        "tls_version": version,
        "cipher": cipher[0] if cipher else None,
        "subject": _name_tuple(cert.get("subject")),
        "issuer": _name_tuple(cert.get("issuer")),
        "valid_from": cert.get("notBefore"),
        "valid_until": cert.get("notAfter"),
        "serial": cert.get("serialNumber"),
        "san_count": len(sans),
        "subject_alt_names": sans,
    }


# ---------------------------------------------------------------------------
# 6. Subdomain enumeration (crt.sh certificate transparency)
# ---------------------------------------------------------------------------
def tool_subdomains(q):
    try:
        rows = _crtsh({"q": q})
    except Exception as e:
        return {"domain": q, "error": f"crt.sh failed: {e}"}
    names = set()
    for row in rows:
        for n in str(row.get("name_value", "")).split("\n"):
            n = n.strip().lower()
            if n and "*" not in n:
                names.add(n)
    names = sorted(names)
    return {"domain": q, "count": len(names), "subdomains": names}


# ---------------------------------------------------------------------------
# 7. HTTP headers + security-header analysis
# ---------------------------------------------------------------------------
SEC_HEADERS = ["Strict-Transport-Security", "Content-Security-Policy",
               "X-Frame-Options", "X-Content-Type-Options",
               "Referrer-Policy", "Permissions-Policy"]


def tool_headers(q):
    url = q if q.startswith("http") else "https://" + q
    try:
        r = _get(url, allow_redirects=True)
    except Exception as e:
        return {"url": url, "error": str(e)}
    sec = {h: (h in r.headers) for h in SEC_HEADERS}
    score = sum(sec.values())
    return {
        "url": url,
        "final_url": r.url,
        "status": r.status_code,
        "redirected": len(r.history) > 0,
        "server": r.headers.get("Server"),
        "powered_by": r.headers.get("X-Powered-By"),
        "content_type": r.headers.get("Content-Type"),
        "security_score": f"{score}/{len(SEC_HEADERS)}",
        "security_headers": sec,
        "headers": dict(r.headers),
    }


# ---------------------------------------------------------------------------
# 8. Username hunter (presence across public sites)
# ---------------------------------------------------------------------------
# (label, url_template, method)
SITES = [
    ("GitHub", "https://api.github.com/users/{}", "status"),
    ("GitLab", "https://gitlab.com/api/v4/users?username={}", "json_array"),
    ("Reddit", "https://www.reddit.com/user/{}/about.json", "status"),
    ("Dev.to", "https://dev.to/api/users/by_username?url={}", "status"),
    ("HackerNews", "https://hacker-news.firebaseio.com/v0/user/{}.json", "json_notnull"),
    ("PyPI", "https://pypi.org/user/{}/", "status"),
    ("npm", "https://www.npmjs.com/~{}", "status"),
    ("DockerHub", "https://hub.docker.com/v2/users/{}/", "status"),
    ("Keybase", "https://keybase.io/_/api/1.0/user/lookup.json?usernames={}", "keybase"),
    ("Replit", "https://replit.com/@{}", "status"),
    ("Mastodon", "https://mastodon.social/@{}", "status"),
    ("Telegram", "https://t.me/{}", "telegram"),
    ("WordPress", "https://{}.wordpress.com/", "status"),
    ("Pinterest", "https://www.pinterest.com/{}/", "status"),
    ("About.me", "https://about.me/{}", "status"),
    ("Gravatar", "https://gravatar.com/{}", "status"),
]


def _check_site(label, tmpl, method, user):
    url = tmpl.format(user)
    try:
        r = _get(url, timeout=6, allow_redirects=True)
    except Exception:
        return label, {"found": None, "url": url}
    found = None
    if method == "status":
        found = r.status_code == 200
    elif method == "json_array":
        try:
            found = len(r.json()) > 0
        except Exception:
            found = False
    elif method == "json_notnull":
        found = r.text.strip() not in ("null", "")
    elif method == "keybase":
        try:
            them = r.json().get("them", [])
            found = bool(them) and them[0] is not None
        except Exception:
            found = False
    elif method == "telegram":
        found = r.status_code == 200 and "tgme_page_title" in r.text
    return label, {"found": found, "url": url}


def tool_username(q):
    results = {}
    with cf.ThreadPoolExecutor(max_workers=12) as ex:
        futs = [ex.submit(_check_site, *site, q) for site in SITES]
        for f in cf.as_completed(futs):
            label, res = f.result()
            results[label] = res
    found = sorted(k for k, v in results.items() if v["found"])
    return {
        "username": q,
        "sites_checked": len(SITES),
        "found_count": len(found),
        "found_on": found,
        "results": dict(sorted(results.items())),
    }


# ---------------------------------------------------------------------------
# 9. Email intel (gravatar, MX, disposable detection)
# ---------------------------------------------------------------------------
DISPOSABLE = {
    "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com",
    "throwaway.email", "trashmail.com", "yopmail.com", "getnada.com",
    "temp-mail.org", "fakeinbox.com", "maildrop.cc", "sharklasers.com",
}


def tool_email(q):
    q = q.strip().lower()
    local, _, domain = q.partition("@")
    md5 = hashlib.md5(q.encode()).hexdigest()
    # gravatar
    has_grav = False
    profile = None
    try:
        g = _get(f"https://www.gravatar.com/avatar/{md5}?d=404")
        has_grav = g.status_code == 200
        if has_grav:
            p = _get(f"https://www.gravatar.com/{md5}.json")
            if p.status_code == 200:
                profile = p.json().get("entry", [{}])[0]
    except Exception:
        pass
    # MX
    mx = []
    try:
        r = _get("https://dns.google/resolve", params={"name": domain, "type": "MX"})
        mx = [a["data"] for a in r.json().get("Answer", []) if a.get("data")]
    except Exception:
        pass
    return {
        "email": q,
        "domain": domain,
        "valid_format": bool(local) and "." in domain,
        "md5": md5,
        "deliverable_domain": len(mx) > 0,
        "mx_records": mx,
        "disposable": domain in DISPOSABLE,
        "gravatar": has_grav,
        "gravatar_profile": profile,
    }


# ---------------------------------------------------------------------------
# 10. GitHub recon (public API)
# ---------------------------------------------------------------------------
def tool_github(q):
    r = _get(f"https://api.github.com/users/{q}")
    if r.status_code == 404:
        return {"username": q, "error": "user not found"}
    if r.status_code != 200:
        return {"username": q, "error": f"GitHub API {r.status_code} (rate limit?)"}
    d = r.json()
    repos = []
    langs = {}
    try:
        rr = _get(d["repos_url"], params={"per_page": 100, "sort": "updated"})
        for repo in rr.json():
            repos.append({"name": repo["name"], "stars": repo["stargazers_count"],
                          "lang": repo.get("language"), "forks": repo["forks_count"]})
            if repo.get("language"):
                langs[repo["language"]] = langs.get(repo["language"], 0) + 1
    except Exception:
        pass
    repos.sort(key=lambda x: x["stars"], reverse=True)
    return {
        "username": d.get("login"),
        "name": d.get("name"),
        "bio": d.get("bio"),
        "company": d.get("company"),
        "location": d.get("location"),
        "blog": d.get("blog"),
        "email": d.get("email"),
        "twitter": d.get("twitter_username"),
        "public_repos": d.get("public_repos"),
        "followers": d.get("followers"),
        "following": d.get("following"),
        "created_at": d.get("created_at"),
        "languages": dict(sorted(langs.items(), key=lambda x: -x[1])),
        "top_repos": repos[:10],
    }


# ---------------------------------------------------------------------------
# 11. Wayback Machine history (archive.org)
# ---------------------------------------------------------------------------
def tool_wayback(q):
    url = q if q.startswith("http") else "http://" + q
    out = {"url": url}
    try:
        r = _get("http://archive.org/wayback/available", params={"url": url})
        snap = r.json().get("archived_snapshots", {}).get("closest", {})
        out["latest_snapshot"] = snap.get("url")
        out["snapshot_time"] = snap.get("timestamp")
        out["available"] = snap.get("available", False)
    except Exception as e:
        out["error"] = str(e)
    try:
        cdx = _get("http://web.archive.org/cdx/search/cdx",
                   params={"url": url, "output": "json", "limit": 5000,
                           "fl": "timestamp", "collapse": "timestamp:8"}, timeout=20)
        rows = cdx.json()
        stamps = [r[0] for r in rows[1:]] if len(rows) > 1 else []
        out["total_snapshots"] = len(stamps)
        out["first_seen"] = stamps[0] if stamps else None
        out["last_seen"] = stamps[-1] if stamps else None
    except Exception:
        out["total_snapshots"] = out.get("total_snapshots", 0)
    return out


# ===========================================================================
# Extended tools (20 more). All operate on a USER-SUPPLIED indicator — no
# mass discovery. Free/no-key sources where possible; a few are rate-limited.
# ===========================================================================

def _resolve(host):
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None


def _probe(ip, port, timeout=1.5):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except Exception:
        return False


def _txt(name):
    try:
        r = _get("https://dns.google/resolve", params={"name": name, "type": "TXT"})
        return [a["data"].strip('"') for a in r.json().get("Answer", []) if a.get("data")]
    except Exception:
        return []


COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP-alt", 8443: "HTTPS-alt", 9200: "Elasticsearch",
    27017: "MongoDB", 11211: "Memcached",
}
CAMERA_PORTS = {
    554: "RTSP", 8554: "RTSP-alt", 37777: "Dahua", 37778: "Dahua-UDP",
    34567: "DVR/XMeye", 8000: "Hikvision-SDK", 88: "Hikvision-HTTP",
    8081: "Cam-HTTP", 7001: "Dahua-web", 9000: "Cam-alt",
}


# 12. Shodan InternetDB (no key) — public exposure for a single IP
def tool_internetdb(q):
    ip = q if re.match(r"^\d+\.\d+\.\d+\.\d+$", q) else _resolve(q)
    if not ip:
        return {"target": q, "error": "could not resolve"}
    r = _get(f"https://internetdb.shodan.io/{ip}")
    if r.status_code == 404:
        return {"ip": ip, "note": "no public exposure data in Shodan InternetDB"}
    if r.status_code != 200:
        return {"ip": ip, "error": f"InternetDB {r.status_code}"}
    d = r.json()
    return {"ip": ip, "ports": d.get("ports", []), "hostnames": d.get("hostnames", []),
            "tags": d.get("tags", []), "cpes": d.get("cpes", []),
            "vulns": d.get("vulns", []), "vuln_count": len(d.get("vulns", []))}


# 13. Port scan (TCP connect, common + camera ports) on a target
def tool_portscan(q):
    ip = q if re.match(r"^\d+\.\d+\.\d+\.\d+$", q) else _resolve(q)
    if not ip:
        return {"target": q, "error": "could not resolve"}
    ports = {**COMMON_PORTS, **CAMERA_PORTS}
    open_ports = {}
    with cf.ThreadPoolExecutor(max_workers=40) as ex:
        futs = {ex.submit(_probe, ip, p): p for p in ports}
        for f in cf.as_completed(futs):
            p = futs[f]
            if f.result():
                open_ports[p] = ports[p]
    return {"target": q, "ip": ip, "ports_scanned": len(ports),
            "open_count": len(open_ports),
            "open_ports": {str(k): open_ports[k] for k in sorted(open_ports)},
            "note": "Connect-scan. Only scan hosts you are authorized to test."}


# 14. Camera / IoT exposure assessment for a target
CAM_PATHS = ["/onvif/device_service", "/axis-cgi/jpg/image.cgi",
             "/cgi-bin/snapshot.cgi", "/videostream.cgi", "/view/view.shtml",
             "/mjpg/video.mjpg", "/doc/page/login.asp", "/web/index.html"]


def tool_camera(q):
    ip = q if re.match(r"^\d+\.\d+\.\d+\.\d+$", q) else _resolve(q)
    if not ip:
        return {"target": q, "error": "could not resolve"}
    open_cam = {}
    with cf.ThreadPoolExecutor(max_workers=15) as ex:
        futs = {ex.submit(_probe, ip, p, 2.0): p for p in CAMERA_PORTS}
        for f in cf.as_completed(futs):
            p = futs[f]
            if f.result():
                open_cam[p] = CAMERA_PORTS[p]
    endpoints = {}
    for path in CAM_PATHS:
        for bp in (80, 8080):
            try:
                r = _get(f"http://{ip}:{bp}{path}", timeout=3, allow_redirects=False)
                if r.status_code < 500:
                    endpoints[path] = r.status_code
                    break
            except Exception:
                pass
    indicators = len(open_cam) + len(endpoints)
    return {"target": q, "ip": ip,
            "camera_ports_open": {str(k): v for k, v in sorted(open_cam.items())},
            "camera_http_endpoints": endpoints,
            "likely_camera_device": indicators >= 2,
            "note": "Per-target exposure check for authorized assessment only."}


# 15. IP WHOIS (RDAP) — network owner / abuse contact
def tool_ipwhois(q):
    r = _get(f"https://rdap.org/ip/{q}", allow_redirects=True)
    if r.status_code != 200:
        return {"ip": q, "error": f"RDAP {r.status_code}"}
    d = r.json()
    abuse = None
    for e in d.get("entities", []):
        if "abuse" in e.get("roles", []):
            abuse = _vcard_name(e) or e.get("handle")
    return {"ip": q, "name": d.get("name"), "handle": d.get("handle"),
            "country": d.get("country"), "type": d.get("type"),
            "range": f'{d.get("startAddress")} - {d.get("endAddress")}',
            "abuse_contact": abuse, "status": d.get("status", [])}


# 16. ASN / BGP info (bgpview.io) — accepts ASN or IP
def tool_asn(q):
    # RIPEstat (free, no key). bgpview.io shut down (NXDOMAIN) 2026.
    if re.match(r"^(AS)?\d+$", q, re.I):
        asn = q.upper().replace("AS", "")
        d = _get("https://stat.ripe.net/data/as-overview/data.json",
                 params={"resource": f"AS{asn}"}).json().get("data", {})
        pre = _get("https://stat.ripe.net/data/announced-prefixes/data.json",
                   params={"resource": f"AS{asn}"}).json().get("data", {})
        prefixes = [p.get("prefix") for p in pre.get("prefixes", [])]
        return {"asn": f"AS{asn}", "name": d.get("holder"),
                "announced": d.get("announced"),
                "rir": (d.get("block") or {}).get("desc"),
                "prefix_count": len(prefixes), "prefixes": prefixes[:100]}
    d = _get("https://stat.ripe.net/data/network-info/data.json",
             params={"resource": q}).json().get("data", {})
    return {"ip": q, "prefix": d.get("prefix"),
            "asns": [f"AS{a}" for a in d.get("asns", [])]}


# 17. Reverse IP — other domains on the same host (hackertarget)
def tool_reverseip(q):
    ip = q if re.match(r"^\d+\.\d+\.\d+\.\d+$", q) else _resolve(q)
    r = _get("https://api.hackertarget.com/reverseiplookup/", params={"q": ip or q})
    txt = r.text.strip()
    if "error" in txt.lower() or "exceeded" in txt.lower():
        return {"target": q, "error": txt}
    domains = [l for l in txt.splitlines() if l]
    return {"target": q, "ip": ip, "count": len(domains), "domains": domains[:200]}


# 18. DNS blocklist (DNSBL) check for an IP
DNSBLS = ["zen.spamhaus.org", "b.barracudacentral.org", "bl.spamcop.net",
          "dnsbl.sorbs.net"]


def tool_dnsbl(q):
    if not re.match(r"^\d+\.\d+\.\d+\.\d+$", q):
        return {"ip": q, "error": "IPv4 only"}
    rev = ".".join(reversed(q.split(".")))
    listed = {}
    for bl in DNSBLS:
        try:
            r = _get("https://dns.google/resolve",
                     params={"name": f"{rev}.{bl}", "type": "A"})
            listed[bl] = bool(r.json().get("Answer"))
        except Exception:
            listed[bl] = None
    return {"ip": q, "listed_count": sum(1 for v in listed.values() if v),
            "blocklists": listed}


# 19. Tor exit-node check
_TOR_CACHE = {"ips": set(), "ts": 0}
_TOR_TTL = 3600  # refresh hourly


def tool_tor(q):
    if time.time() - _TOR_CACHE["ts"] > _TOR_TTL:
        try:
            r = _get("https://check.torproject.org/torbulkexitlist", timeout=15)
            _TOR_CACHE["ips"] = set(r.text.split())
            _TOR_CACHE["ts"] = time.time()
        except Exception as e:
            if not _TOR_CACHE["ips"]:
                return {"ip": q, "error": f"could not fetch Tor list: {e}"}
    return {"ip": q, "is_tor_exit": q in _TOR_CACHE["ips"],
            "tor_exits_known": len(_TOR_CACHE["ips"])}


# 20. Cloud provider detection (derived from ASN/org)
CLOUD_MAP = [("amazon", "AWS"), ("aws", "AWS"), ("google", "Google Cloud"),
             ("microsoft", "Azure"), ("azure", "Azure"),
             ("cloudflare", "Cloudflare"), ("digitalocean", "DigitalOcean"),
             ("oracle", "Oracle Cloud"), ("akamai", "Akamai"), ("ovh", "OVH"),
             ("hetzner", "Hetzner"), ("linode", "Linode"), ("fastly", "Fastly"),
             ("alibaba", "Alibaba Cloud")]


def tool_cloud(q):
    r = _get(f"http://ip-api.com/json/{q}",
             params={"fields": "status,message,org,isp,as,asname,hosting,query"})
    d = r.json()
    if d.get("status") != "success":
        return {"ip": q, "error": d.get("message", "lookup failed")}
    blob = " ".join(str(d.get(k, "")) for k in ("org", "isp", "as", "asname")).lower()
    provider = next((name for kw, name in CLOUD_MAP if kw in blob), None)
    return {"ip": d.get("query"), "cloud_provider": provider,
            "is_hosting": d.get("hosting"), "org": d.get("org"),
            "asn": d.get("as"), "asname": d.get("asname")}


# 21. Email security posture (SPF / DMARC / DKIM)
def tool_emailsec(q):
    spf = [t for t in _txt(q) if "v=spf1" in t]
    dmarc = [t for t in _txt(f"_dmarc.{q}") if "v=DMARC1" in t]
    dkim = [sel for sel in ("default", "google", "selector1", "k1", "mail")
            if _txt(f"{sel}._domainkey.{q}")]
    dpol = None
    if dmarc:
        m = re.search(r"p=(\w+)", dmarc[0])
        dpol = m.group(1) if m else None
    posture = ("strong" if (spf and dpol in ("quarantine", "reject"))
               else "partial" if (spf or dmarc) else "weak")
    return {"domain": q, "spf": spf[0] if spf else None, "spf_present": bool(spf),
            "dmarc": dmarc[0] if dmarc else None, "dmarc_policy": dpol,
            "dkim_selectors_found": dkim, "posture": posture}


# 22. robots.txt + sitemaps
def tool_robots(q):
    url = (q if q.startswith("http") else "https://" + q).rstrip("/") + "/robots.txt"
    try:
        r = _get(url)
    except Exception as e:
        return {"url": url, "error": str(e)}
    if r.status_code != 200:
        return {"url": url, "status": r.status_code, "note": "no robots.txt"}
    dis = [l.split(":", 1)[1].strip() for l in r.text.splitlines()
           if l.lower().startswith("disallow:") and ":" in l]
    sm = [l.split(":", 1)[1].strip() for l in r.text.splitlines()
          if l.lower().startswith("sitemap:")]
    return {"url": url, "disallow_count": len(dis), "disallowed": dis[:50],
            "sitemaps": sm}


# 23. Technology fingerprint
def tool_tech(q):
    url = q if q.startswith("http") else "https://" + q
    try:
        r = _get(url, allow_redirects=True)
    except Exception as e:
        return {"url": url, "error": str(e)}
    h = r.headers
    body = r.text[:200000].lower()
    cookies = h.get("Set-Cookie", "").lower()
    tech = set()
    for hdr in ("Server", "X-Powered-By", "X-Generator", "X-AspNet-Version"):
        if h.get(hdr):
            tech.add(f"{hdr}: {h[hdr]}")
    sigs = {"wp-content": "WordPress", "/sites/default": "Drupal",
            "cdn.shopify": "Shopify", "wix.com": "Wix",
            "squarespace": "Squarespace", "laravel_session": "Laravel",
            "csrftoken": "Django", "phpsessid": "PHP", "jsessionid": "Java",
            "asp.net": "ASP.NET", "next/static": "Next.js", "/_nuxt/": "Nuxt.js",
            "ng-version": "Angular", "gatsby": "Gatsby", "__cf": "Cloudflare"}
    for sig, name in sigs.items():
        if sig in body or sig in cookies:
            tech.add(name)
    m = re.search(r'<meta name="generator" content="([^"]+)"', r.text, re.I)
    if m:
        tech.add("generator: " + m.group(1))
    return {"url": url, "status": r.status_code, "technologies": sorted(tech)}


# 24. Favicon hash (pivoting)
def tool_favicon(q):
    base = q if q.startswith("http") else "https://" + q
    url = base.rstrip("/") + "/favicon.ico"
    try:
        r = _get(url)
    except Exception as e:
        return {"url": url, "error": str(e)}
    if r.status_code != 200:
        return {"url": url, "status": r.status_code, "note": "no favicon"}
    data = r.content
    return {"url": url, "bytes": len(data), "md5": hashlib.md5(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
            "content_type": r.headers.get("Content-Type")}


# 25. Redirect tracer
def tool_redirects(q):
    url = q if q.startswith("http") else "http://" + q
    try:
        r = _get(url, allow_redirects=True)
    except Exception as e:
        return {"url": url, "error": str(e)}
    chain = [{"status": h.status_code, "url": h.url,
              "location": h.headers.get("Location")} for h in r.history]
    chain.append({"status": r.status_code, "url": r.url})
    return {"start": url, "hops": len(r.history), "final_url": r.url,
            "final_status": r.status_code, "chain": chain}


# 27. Certificate-transparency history (crt.sh issuer timeline)
def tool_certhistory(q):
    try:
        rows = _crtsh({"q": q})
    except Exception as e:
        return {"domain": q, "error": f"crt.sh failed: {e}"}
    issuers = {}
    for row in rows:
        iss = row.get("issuer_name", "")
        issuers[iss] = issuers.get(iss, 0) + 1
    stamps = sorted(r.get("not_before", "") for r in rows if r.get("not_before"))
    top = dict(sorted(issuers.items(), key=lambda x: -x[1])[:10])
    return {"domain": q, "total_certs": len(rows), "unique_issuers": len(issuers),
            "issuers": top, "earliest": stamps[0] if stamps else None,
            "latest": stamps[-1] if stamps else None}


# 28. Social profile link expander (no network)
SOCIAL = {
    "GitHub": "https://github.com/{}", "Twitter/X": "https://x.com/{}",
    "Instagram": "https://instagram.com/{}", "Reddit": "https://reddit.com/user/{}",
    "TikTok": "https://tiktok.com/@{}", "YouTube": "https://youtube.com/@{}",
    "LinkedIn": "https://linkedin.com/in/{}", "Facebook": "https://facebook.com/{}",
    "Twitch": "https://twitch.tv/{}", "Pinterest": "https://pinterest.com/{}",
    "Medium": "https://medium.com/@{}", "Telegram": "https://t.me/{}",
    "Keybase": "https://keybase.io/{}", "GitLab": "https://gitlab.com/{}",
    "HackerNews": "https://news.ycombinator.com/user?id={}",
    "Steam": "https://steamcommunity.com/id/{}",
    "SoundCloud": "https://soundcloud.com/{}", "Patreon": "https://patreon.com/{}",
    "Mastodon": "https://mastodon.social/@{}", "Spotify": "https://open.spotify.com/user/{}",
}


def tool_social(q):
    return {"username": q, "platform_count": len(SOCIAL),
            "profiles": {k: v.format(q) for k, v in SOCIAL.items()}}


# 29. MAC address vendor lookup
def tool_mac(q):
    try:
        r = _get(f"https://api.macvendors.com/{q}")
    except Exception as e:
        return {"mac": q, "error": str(e)}
    if r.status_code != 200:
        return {"mac": q, "vendor": None, "note": "not found"}
    return {"mac": q, "vendor": r.text.strip(), "oui": q[:8].upper()}


# 30. Crypto address intel (BTC / ETH via blockchair)
def tool_crypto(q):
    if re.match(r"^0x[0-9a-fA-F]{40}$", q):
        chain = "ethereum"
    elif re.match(r"^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}$", q):
        chain = "bitcoin"
    else:
        return {"address": q, "error": "unrecognized BTC/ETH address"}
    try:
        # `or {}` because blockchair returns {"data": {addr: null}} for
        # never-seen addresses, so .get(q, {}) returns None rather than the default.
        data = _get(f"https://api.blockchair.com/{chain}/dashboards/address/{q}").json()
        d = ((data.get("data") or {}).get(q) or {}).get("address") or {}
    except Exception as e:
        return {"address": q, "chain": chain, "error": str(e)}
    return {"address": q, "chain": chain, "balance": d.get("balance"),
            "received": d.get("received"), "spent": d.get("spent"),
            "tx_count": d.get("transaction_count"),
            "first_seen": d.get("first_seen_receiving"),
            "last_seen": d.get("last_seen_spending")}


# 31. OSINT search-dork link builder (no scraping — builds manual search URLs)
def tool_dorks(q):
    e = requests.utils.quote(q)
    return {"query": q,
            "note": "Manual OSINT search links — opens searches, does not scrape.",
            "dorks": {
                "Google exact": f"https://www.google.com/search?q=%22{e}%22",
                "Google filetypes": f"https://www.google.com/search?q=%22{e}%22+(filetype:pdf+OR+filetype:xlsx+OR+filetype:docx)",
                "Google pastes": f"https://www.google.com/search?q=%22{e}%22+(site:pastebin.com+OR+site:ghostbin.com)",
                "Google social": f"https://www.google.com/search?q=%22{e}%22+(site:linkedin.com+OR+site:twitter.com)",
                "Google docs": f"https://www.google.com/search?q=%22{e}%22+(site:docs.google.com+OR+site:drive.google.com)",
                "Bing": f"https://www.bing.com/search?q=%22{e}%22",
                "DuckDuckGo": f"https://duckduckgo.com/?q=%22{e}%22",
                "GitHub code": f"https://github.com/search?q=%22{e}%22&type=code",
            }}


# ---------------------------------------------------------------------------
# Extended batch 2: threat intel / web-security / identity / offline utilities
# ---------------------------------------------------------------------------

# 32. urlscan.io — past scans, verdicts, infra for a domain/URL (free, no key)
def tool_urlscan(q):
    host = _host(q)
    r = _get("https://urlscan.io/api/v1/search/",
             params={"q": f"page.domain:{host}", "size": 10})
    if r.status_code != 200:
        return {"target": host, "error": f"urlscan {r.status_code}: {r.text[:200]}"}
    res = r.json()
    out = []
    for it in res.get("results", []):
        pg, tk = it.get("page", {}), it.get("task", {})
        out.append({"url": tk.get("url") or pg.get("url"), "time": tk.get("time"),
                    "ip": pg.get("ip"), "country": pg.get("country"),
                    "server": pg.get("server"), "asn": pg.get("asnname"),
                    "result": it.get("result")})
    return {"target": host, "total": res.get("total", len(out)), "scans": out}


# 33. GreyNoise Community — is this IP an internet scanner / benign / malicious
def tool_greynoise(q):
    r = _get(f"https://api.greynoise.io/v3/community/{q}")
    try:
        d = r.json()
    except Exception:
        return {"ip": q, "error": f"greynoise {r.status_code}"}
    return {"ip": q, "noise": d.get("noise"), "riot": d.get("riot"),
            "classification": d.get("classification"), "name": d.get("name"),
            "last_seen": d.get("last_seen"), "message": d.get("message"),
            "link": d.get("link")}


# 34. Typosquat generator — look-alike domains + which currently resolve (live)
_HOMO = {"o": "0", "l": "1", "i": "1", "e": "3", "a": "4", "s": "5"}
_EXTRA_TLDS = ["com", "net", "org", "co", "io", "info", "xyz", "online", "app"]


def _typo_variants(domain):
    name, _, tld = domain.partition(".")
    rest = tld or "com"
    v = set()
    for i in range(len(name)):                       # omission
        v.add(name[:i] + name[i + 1:] + "." + rest)
    for i in range(len(name) - 1):                   # adjacent swap
        v.add(name[:i] + name[i + 1] + name[i] + name[i + 2:] + "." + rest)
    for i, c in enumerate(name):                     # homoglyph
        if c in _HOMO:
            v.add(name[:i] + _HOMO[c] + name[i + 1:] + "." + rest)
    for i in range(len(name) + 1):                   # double-char insertion
        if 0 < i <= len(name):
            v.add(name[:i] + name[i - 1] + name[i:] + "." + rest)
    for t in _EXTRA_TLDS:                             # TLD swap
        if t != rest:
            v.add(name + "." + t)
    v.discard(domain)
    return sorted(v)


def tool_typosquat(q):
    domain = _host(q).lower()
    cands = _typo_variants(domain)[:50]              # cap DoH fan-out

    def resolves(d):
        try:
            a = _get("https://dns.google/resolve",
                     params={"name": d, "type": "A"}).json().get("Answer", [])
            ips = [x["data"] for x in a if x.get("type") == 1]
            return (d, ips[0]) if ips else None
        except Exception:
            return None

    live = []
    with cf.ThreadPoolExecutor(max_workers=12) as ex:
        for hit in ex.map(resolves, cands):
            if hit:
                live.append({"domain": hit[0], "ip": hit[1]})
    return {"domain": domain, "candidates_checked": len(cands),
            "registered_count": len(live), "registered": live,
            "note": "Registered look-alikes that resolve. Verify before acting."}


# 35. security.txt — disclosure policy contact (RFC 9116)
def tool_securitytxt(q):
    host = _host(q)
    for path in ("/.well-known/security.txt", "/security.txt"):
        try:
            r = _get(f"https://{host}{path}", timeout=6)
            if r.status_code == 200 and "html" not in r.headers.get(
                    "content-type", "").lower():
                fields = {}
                for line in r.text.splitlines():
                    if ":" in line and not line.startswith("#"):
                        k, _, val = line.partition(":")
                        fields.setdefault(k.strip(), []).append(val.strip())
                return {"domain": host, "found": True, "path": path, "fields": fields}
        except Exception:
            continue
    return {"domain": host, "found": False}


# 36. Keybase — cryptographic identity + linked social proofs
def tool_keybase(q):
    d = _get("https://keybase.io/_/api/1.0/user/lookup.json",
             params={"usernames": q,
                     "fields": "basics,profile,proofs_summary,cryptocurrency_addresses"}).json()
    them = d.get("them") or []
    if not them or not them[0]:
        return {"username": q, "found": False}
    u = them[0]
    proofs = [{"type": p.get("proof_type"), "name": p.get("nametag"),
               "url": p.get("service_url")}
              for p in (u.get("proofs_summary", {}) or {}).get("all", [])]
    prof = u.get("profile", {}) or {}
    crypto = u.get("cryptocurrency_addresses", {}) or {}
    return {"username": q, "found": True,
            "full_name": prof.get("full_name"), "location": prof.get("location"),
            "bio": prof.get("bio"), "proofs": proofs,
            "btc": (crypto.get("bitcoin") or [{}])[0].get("address")
                   if crypto.get("bitcoin") else None}


# 37. Phone number — E.164 country/region from calling-code table (offline)
_CC = {  # calling code -> region (most common; not exhaustive)
    "1": "US/Canada", "7": "Russia/Kazakhstan", "20": "Egypt", "27": "South Africa",
    "30": "Greece", "31": "Netherlands", "32": "Belgium", "33": "France",
    "34": "Spain", "36": "Hungary", "39": "Italy", "40": "Romania", "41": "Switzerland",
    "44": "United Kingdom", "45": "Denmark", "46": "Sweden", "47": "Norway",
    "48": "Poland", "49": "Germany", "51": "Peru", "52": "Mexico", "53": "Cuba",
    "54": "Argentina", "55": "Brazil", "56": "Chile", "57": "Colombia", "58": "Venezuela",
    "60": "Malaysia", "61": "Australia", "62": "Indonesia", "63": "Philippines",
    "64": "New Zealand", "65": "Singapore", "66": "Thailand", "81": "Japan",
    "82": "South Korea", "84": "Vietnam", "86": "China", "90": "Turkey", "91": "India",
    "92": "Pakistan", "93": "Afghanistan", "94": "Sri Lanka", "95": "Myanmar",
    "98": "Iran", "212": "Morocco", "213": "Algeria", "234": "Nigeria", "251": "Ethiopia",
    "254": "Kenya", "255": "Tanzania", "256": "Uganda", "351": "Portugal",
    "352": "Luxembourg", "353": "Ireland", "354": "Iceland", "358": "Finland",
    "359": "Bulgaria", "370": "Lithuania", "371": "Latvia", "372": "Estonia",
    "380": "Ukraine", "381": "Serbia", "385": "Croatia", "420": "Czechia",
    "421": "Slovakia", "852": "Hong Kong", "880": "Bangladesh", "886": "Taiwan",
    "961": "Lebanon", "962": "Jordan", "963": "Syria", "964": "Iraq", "965": "Kuwait",
    "966": "Saudi Arabia", "971": "UAE", "972": "Israel", "974": "Qatar", "977": "Nepal",
}


def tool_phone(q):
    digits = re.sub(r"[^\d]", "", q)
    if not digits:
        return {"input": q, "error": "no digits"}
    cc = next((c for n in (3, 2, 1) for c in [digits[:n]] if c in _CC), None)
    return {"input": q, "e164": "+" + digits, "country_code": cc,
            "region": _CC.get(cc, "unknown"),
            "national_number": digits[len(cc):] if cc else digits,
            "length": len(digits),
            "valid_length": 8 <= len(digits) <= 15,
            "note": "Country-level only (offline prefix table); no carrier/line-type."}


# 38. Decode — auto base64 / hex / URL-decode + defang/refang (offline)
def _printable(b):
    try:
        s = b.decode("utf-8")
    except Exception:
        return None
    return s if s and all(31 < ord(c) or c in "\t\n\r" for c in s) else None


def tool_decode(q):
    out = {}
    try:
        pad = q + "=" * (-len(q) % 4)
        s = _printable(base64.b64decode(pad, validate=False))
        if s and s != q:
            out["base64"] = s
    except Exception:
        pass
    try:
        if re.fullmatch(r"[0-9a-fA-F]+", q) and len(q) % 2 == 0:
            s = _printable(binascii.unhexlify(q))
            if s:
                out["hex"] = s
    except Exception:
        pass
    url_dec = urllib.parse.unquote(q)
    if url_dec != q:
        out["url"] = url_dec
    refanged = q.replace("[.]", ".").replace("(.)", ".").replace("hxxp", "http")
    if refanged != q:
        out["refanged"] = refanged
    return {"input": q, "decoded": out or {"_": "no recognizable encoding"}}


# 39. JWT decoder — header + claims, no signature verification (offline)
def tool_jwt(q):
    parts = q.split(".")
    if len(parts) != 3:
        return {"error": "not a 3-part JWT"}

    def seg(s):
        return _json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
    try:
        header, payload = seg(parts[0]), seg(parts[1])
    except Exception as e:
        return {"error": f"decode failed: {e}"}
    return {"header": header, "payload": payload, "alg": header.get("alg"),
            "issuer": payload.get("iss"), "subject": payload.get("sub"),
            "expires": payload.get("exp"), "issued_at": payload.get("iat"),
            "note": "Decoded only — signature NOT verified."}


# 40. Hash identifier — guess algorithm from length/charset (offline)
def tool_hashid(q):
    h = q.strip()
    cands = []
    if re.fullmatch(r"\$2[aby]\$.+", h):
        cands = ["bcrypt"]
    elif re.fullmatch(r"\$argon2(id|i|d)\$.+", h):
        cands = ["Argon2"]
    elif re.fullmatch(r"[0-9a-fA-F]+", h):
        cands = {32: ["MD5", "NTLM", "MD4", "LM"], 40: ["SHA-1", "RIPEMD-160"],
                 56: ["SHA-224"], 64: ["SHA-256", "SHA3-256", "BLAKE2s"],
                 96: ["SHA-384"], 128: ["SHA-512", "SHA3-512", "BLAKE2b"]}.get(len(h), [])
    return {"input": h, "length": len(h),
            "possible": cands or ["unknown — not a recognized hash format"]}


# 41. CIDR / IP math — network, broadcast, range, host count (offline, stdlib)
def tool_cidr(q):
    try:
        net = ipaddress.ip_network(q, strict=False)
    except Exception as e:
        return {"input": q, "error": str(e)}
    hosts = list(net.hosts())
    return {"input": q, "network": str(net.network_address),
            "netmask": str(net.netmask), "prefixlen": net.prefixlen,
            "broadcast": str(getattr(net, "broadcast_address", "")),
            "total_addresses": net.num_addresses, "usable_hosts": len(hosts),
            "first_host": str(hosts[0]) if hosts else None,
            "last_host": str(hosts[-1]) if hosts else None,
            "version": net.version, "is_private": net.is_private,
            "is_global": net.is_global}


# 42. Exposed-file probe — .git/.env/backups on a host (authorized targets only)
_EXPOSED = ["/.git/HEAD", "/.git/config", "/.env", "/.svn/entries", "/.DS_Store",
            "/.htaccess", "/config.php.bak", "/backup.zip", "/.well-known/",
            "/server-status", "/wp-config.php.bak", "/.aws/credentials"]


def tool_gitexposed(q):
    host = _host(q)
    base = q if q.startswith("http") else "https://" + host
    base = base.rstrip("/")
    sigs = {"/.git/HEAD": "ref:", "/.git/config": "[core]", "/.env": "=",
            "/.svn/entries": "", "/wp-config.php.bak": "DB_", "/.aws/credentials": "aws_"}

    def probe(path):
        try:
            r = _get(base + path, timeout=5, allow_redirects=False)
            body = r.text[:512]
            if r.status_code == 200 and "<html" not in body.lower():
                sig = sigs.get(path)
                if sig and sig not in body:
                    return None
                return {"path": path, "status": 200, "bytes": len(r.content),
                        "preview": body[:120]}
        except Exception:
            return None
        return None

    found = []
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        for hit in ex.map(probe, _EXPOSED):
            if hit:
                found.append(hit)
    return {"target": host, "exposed_count": len(found), "exposed": found,
            "note": "Per-target check. Only probe hosts you are authorized to test."}


# 43. CORS misconfiguration — does the host reflect an arbitrary Origin
def tool_cors(q):
    url = q if q.startswith("http") else "https://" + _host(q)
    evil = "https://evil.example.com"
    try:
        r = _get(url, headers={"Origin": evil}, timeout=6)
    except Exception as e:
        return {"target": _host(q), "error": str(e)}
    acao = r.headers.get("Access-Control-Allow-Origin")
    acac = r.headers.get("Access-Control-Allow-Credentials")
    risk = "none"
    if acao == "*":
        risk = "wildcard (no credentials allowed)"
    elif acao == evil:
        risk = "REFLECTS arbitrary origin" + (
            " + allows credentials — HIGH" if acac == "true" else "")
    return {"target": _host(q), "allow_origin": acao,
            "allow_credentials": acac, "reflects_origin": acao == evil, "risk": risk}


# 44. Cookie security — Set-Cookie flag audit (Secure/HttpOnly/SameSite)
def tool_cookies(q):
    url = q if q.startswith("http") else "https://" + _host(q)
    try:
        r = _get(url, timeout=6)
    except Exception as e:
        return {"target": _host(q), "error": str(e)}
    raw = r.headers.get("Set-Cookie", "")
    cookies = []
    for c in r.cookies:
        attrs = (c._rest or {})
        cookies.append({"name": c.name, "secure": bool(c.secure),
                        "httponly": "HttpOnly" in attrs or "httponly" in attrs,
                        "samesite": next((attrs[k] for k in attrs
                                          if k.lower() == "samesite"), None)})
    return {"target": _host(q), "cookie_count": len(cookies), "cookies": cookies,
            "raw_present": bool(raw)}


# 45. DNSSEC — is the zone signed (DoH AD flag + DNSKEY presence)
def tool_dnssec(q):
    host = _host(q)
    a = _get("https://dns.google/resolve",
             params={"name": host, "type": "A", "do": "true"}).json()
    keys = _get("https://dns.google/resolve",
                params={"name": host, "type": "DNSKEY"}).json().get("Answer", [])
    ds = _get("https://dns.google/resolve",
              params={"name": host, "type": "DS"}).json().get("Answer", [])
    return {"domain": host, "authenticated_data": bool(a.get("AD")),
            "dnskey_count": len(keys), "ds_count": len(ds),
            "signed": bool(a.get("AD")) and bool(keys),
            "note": "AD=true means the resolver validated DNSSEC for this zone."}


# 46. PGP key lookup — is a public key published for this email (keys.openpgp.org)
def tool_pgp(q):
    enc = urllib.parse.quote(q)
    r = _get(f"https://keys.openpgp.org/vks/v1/by-email/{enc}", timeout=8)
    if r.status_code == 200 and "BEGIN PGP" in r.text:
        return {"email": q, "key_published": True, "bytes": len(r.text),
                "keyserver": "keys.openpgp.org",
                "url": f"https://keys.openpgp.org/search?q={enc}"}
    return {"email": q, "key_published": False, "keyserver": "keys.openpgp.org"}


# 47. Hacker News — profile + activity (Firebase API)
def tool_hackernews(q):
    d = _get(f"https://hacker-news.firebaseio.com/v0/user/{q}.json").json()
    if not d:
        return {"username": q, "found": False}
    return {"username": q, "found": True, "karma": d.get("karma"),
            "created": d.get("created"), "about": d.get("about"),
            "submission_count": len(d.get("submitted", [])),
            "url": f"https://news.ycombinator.com/user?id={q}"}


# 48. GitLab — public user profile
def tool_gitlab(q):
    arr = _get("https://gitlab.com/api/v4/users", params={"username": q}).json()
    if not arr:
        return {"username": q, "found": False}
    u = arr[0]
    return {"username": q, "found": True, "id": u.get("id"), "name": u.get("name"),
            "bio": u.get("bio"), "location": u.get("location"),
            "created": u.get("created_at"), "state": u.get("state"),
            "url": u.get("web_url")}


# ---------------------------------------------------------------------------
# Extended batch 3: dns/web-recon / vuln / packages / offline utilities
# ---------------------------------------------------------------------------

# 49. DNS propagation — compare A records across public resolvers
_RESOLVERS = {
    "Google": ("https://dns.google/resolve", {}),
    "Cloudflare": ("https://cloudflare-dns.com/dns-query", {"accept": "application/dns-json"}),
    "Quad9": ("https://dns.quad9.net/dns-query", {"accept": "application/dns-json"}),
}


def tool_dnsprop(q):
    host = _host(q)
    out = {}
    for name, (url, hdr) in _RESOLVERS.items():
        try:
            a = _get(url, params={"name": host, "type": "A"}, headers=hdr,
                     timeout=6).json().get("Answer", [])
            out[name] = sorted(x["data"] for x in a if x.get("type") == 1)
        except Exception as e:
            out[name] = [f"error: {e}"]
    allips = {ip for v in out.values() for ip in v if not ip.startswith("error")}
    consistent = len({tuple(v) for v in out.values()}) == 1
    return {"domain": host, "consistent": consistent,
            "distinct_ips": sorted(allips), "by_resolver": out}


# 50. Subdomain-takeover fingerprint check (dangling CNAME -> unclaimed service)
_TAKEOVER = {
    "GitHub Pages": "There isn't a GitHub Pages site here",
    "AWS S3": "NoSuchBucket",
    "Heroku": "No such app",
    "Shopify": "Sorry, this shop is currently unavailable",
    "Fastly": "Fastly error: unknown domain",
    "Pantheon": "The gods are wise, but do not know of the site",
    "Tumblr": "Whatever you were looking for doesn't currently exist",
    "Surge.sh": "project not found",
    "Bitbucket": "Repository not found",
    "Ghost": "Domain error",
    "Unbounce": "The requested URL was not found on this server",
    "Webflow": "The page you are looking for doesn't exist or has been moved",
}


def tool_takeover(q):
    host = _host(q)
    cname = None
    try:
        a = _get("https://dns.google/resolve",
                 params={"name": host, "type": "CNAME"}).json().get("Answer", [])
        cname = next((x["data"].rstrip(".") for x in a if x.get("type") == 5), None)
    except Exception:
        pass
    body = ""
    for scheme in ("https://", "http://"):
        try:
            body = _get(scheme + host, timeout=7).text[:4000]
            break
        except Exception:
            continue
    hits = [svc for svc, sig in _TAKEOVER.items() if sig.lower() in body.lower()]
    return {"host": host, "cname": cname,
            "vulnerable": bool(hits), "matched_service": hits,
            "note": "Fingerprint match on a dangling CNAME suggests possible takeover. Verify manually."}


# 51. Sitemap — fetch sitemap.xml (and any listed in robots.txt), list URLs
def tool_sitemap(q):
    host = _host(q)
    base = q if q.startswith("http") else "https://" + host
    base = base.rstrip("/")
    maps = [base + "/sitemap.xml"]
    try:
        rob = _get(base + "/robots.txt", timeout=6).text
        maps += re.findall(r"(?i)sitemap:\s*(\S+)", rob)
    except Exception:
        pass
    urls, seen = [], set()
    for m in dict.fromkeys(maps):
        try:
            xml = _get(m, timeout=8).text
            for u in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", xml):
                if u not in seen:
                    seen.add(u)
                    urls.append(u)
        except Exception:
            continue
    return {"domain": host, "sitemaps_checked": len(maps),
            "url_count": len(urls), "urls": urls[:300]}


# 52. WAF / CDN detection from response headers, cookies, and server banner
_WAF = {
    "Cloudflare": [("server", "cloudflare"), ("cookie", "__cf"), ("header", "cf-ray")],
    "Akamai": [("server", "akamaighost"), ("header", "x-akamai")],
    "AWS CloudFront": [("server", "cloudfront"), ("header", "x-amz-cf-id")],
    "Sucuri": [("server", "sucuri"), ("header", "x-sucuri-id")],
    "Imperva/Incapsula": [("cookie", "incap_ses"), ("cookie", "visid_incap"), ("header", "x-iinfo")],
    "Fastly": [("server", "fastly"), ("header", "x-fastly")],
    "F5 BIG-IP": [("cookie", "bigipserver")],
    "Barracuda": [("cookie", "barra_counter")],
    "Wordfence": [("header", "x-wordfence")],
    "Vercel": [("server", "vercel"), ("header", "x-vercel-id")],
}


def tool_waf(q):
    url = q if q.startswith("http") else "https://" + _host(q)
    try:
        r = _get(url, timeout=7)
    except Exception as e:
        return {"target": _host(q), "error": str(e)}
    server = r.headers.get("Server", "")
    hkeys = " ".join(r.headers.keys()).lower()
    ckeys = " ".join(c.name for c in r.cookies).lower()
    detected = []
    for waf, sigs in _WAF.items():
        for where, sig in sigs:
            hay = {"server": server.lower(), "header": hkeys, "cookie": ckeys}[where]
            if sig in hay:
                detected.append(waf)
                break
    return {"target": _host(q), "server": server,
            "waf_cdn": sorted(set(detected)) or ["none detected"]}


# 53. CVE lookup — CIRCL vulnerability-lookup (free, no key)
def tool_cve(q):
    cid = q.upper()
    r = _get(f"https://cve.circl.lu/api/cve/{cid}", timeout=10)
    if r.status_code != 200 or not r.text.strip():
        return {"cve": cid, "error": f"not found ({r.status_code})"}
    d = r.json()
    cna = (d.get("containers", {}).get("cna", {}) if "containers" in d else d)
    desc = next((x.get("value") for x in cna.get("descriptions", []) if x.get("value")),
                d.get("summary"))
    metrics = cna.get("metrics", [])
    cvss = None
    for m in metrics:
        for k, v in m.items():
            if isinstance(v, dict) and v.get("baseScore"):
                cvss = {"score": v.get("baseScore"), "severity": v.get("baseSeverity"),
                        "vector": v.get("vectorString")}
    meta = d.get("cveMetadata", {})
    return {"cve": cid, "state": meta.get("state"),
            "published": meta.get("datePublished") or d.get("Published"),
            "cvss": cvss, "description": (desc or "")[:600]}


# 54. npm — packages published by an author + headline stats
def tool_npm(q):
    r = _get("https://registry.npmjs.org/-/v1/search",
             params={"text": f"author:{q}", "size": 20}).json()
    pkgs = [{"name": o["package"]["name"], "version": o["package"].get("version"),
             "description": o["package"].get("description"),
             "weekly_downloads": (o.get("downloads") or {}).get("weekly"),
             "link": o["package"].get("links", {}).get("npm")}
            for o in r.get("objects", [])]
    return {"author": q, "package_count": r.get("total", len(pkgs)),
            "packages": pkgs}


# 55. ASN peers — upstream/downstream neighbours (RIPEstat)
def tool_peers(q):
    if re.match(r"^(AS)?\d+$", q, re.I):
        asn = q.upper().replace("AS", "")
    else:
        ni = _get("https://stat.ripe.net/data/network-info/data.json",
                  params={"resource": q}).json().get("data", {})
        asns = ni.get("asns") or []
        if not asns:
            return {"input": q, "error": "no ASN found for this IP"}
        asn = asns[0]
    d = _get("https://stat.ripe.net/data/asn-neighbours/data.json",
             params={"resource": f"AS{asn}"}).json().get("data", {})
    nb = d.get("neighbours", [])
    left = sorted(f"AS{n['asn']}" for n in nb if n.get("type") == "left")
    right = sorted(f"AS{n['asn']}" for n in nb if n.get("type") == "right")
    return {"asn": f"AS{asn}", "neighbour_count": len(nb),
            "upstreams": left, "downstreams": right}


# 56. URL parser — decompose a URL + decode query params (offline)
def tool_urlparse(q):
    u = urllib.parse.urlsplit(q if "//" in q else "//" + q)
    params = {k: v if len(v) > 1 else v[0]
              for k, v in urllib.parse.parse_qs(u.query).items()}
    return {"scheme": u.scheme or None, "host": u.hostname, "port": u.port,
            "path": u.path or "/", "query_params": params or {},
            "fragment": u.fragment or None,
            "username": u.username, "password": u.password}


# 57. Epoch — Unix timestamp <-> UTC datetime (offline)
def tool_epoch(q):
    digits = re.sub(r"\D", "", q)
    if not digits:
        return {"input": q, "error": "give a Unix timestamp (seconds or milliseconds)"}
    n = int(digits)
    secs = n / 1000 if n > 1e12 else n          # ms vs s
    try:
        dt = datetime.datetime.utcfromtimestamp(secs)
    except Exception as e:
        return {"input": q, "error": str(e)}
    return {"input": q, "unix_seconds": int(secs),
            "utc": dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "iso8601": dt.isoformat() + "Z", "weekday": dt.strftime("%A")}


# 58. TLS version scan — which SSL/TLS protocols a host accepts
def tool_tlsscan(q):
    host = _host(q)
    versions = {"TLSv1.0": ssl.TLSVersion.TLSv1, "TLSv1.1": ssl.TLSVersion.TLSv1_1,
                "TLSv1.2": ssl.TLSVersion.TLSv1_2, "TLSv1.3": ssl.TLSVersion.TLSv1_3}
    result = {}
    for name, ver in versions.items():
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = ver
            ctx.maximum_version = ver
        except ValueError:
            result[name] = "unavailable (disabled in local OpenSSL)"
            continue
        try:
            with socket.create_connection((host, 443), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    result[name] = "supported"
        except Exception:
            result[name] = "rejected"
    weak = [v for v in ("TLSv1.0", "TLSv1.1") if result.get(v) == "supported"]
    return {"host": host, "protocols": result,
            "weak_protocols_enabled": weak or None}


# ---------------------------------------------------------------------------
# Extended batch 4: new indicator types (coords/iban/bin/uuid/isbn/txhash)
# + more keyless tools on existing types. No API keys anywhere.
# ---------------------------------------------------------------------------

# 59. Reverse geocode — lat,lon -> address (OSM Nominatim, keyless)
def _coords(q):
    m = re.match(r"^\s*(-?\d+(?:\.\d+)?)\s*[,; ]\s*(-?\d+(?:\.\d+)?)\s*$", q)
    if not m:
        return None
    lat, lon = float(m.group(1)), float(m.group(2))
    if abs(lat) > 90 or abs(lon) > 180:
        return None
    return lat, lon


def tool_revgeo(q):
    c = _coords(q)
    if not c:
        return {"input": q, "error": "expected 'lat,lon'"}
    lat, lon = c
    r = _get("https://nominatim.openstreetmap.org/reverse",
             params={"lat": lat, "lon": lon, "format": "jsonv2"},
             headers={"Accept-Language": "en"})
    if r.status_code != 200:
        return {"lat": lat, "lon": lon, "error": f"Nominatim {r.status_code}"}
    d = r.json()
    return {"lat": lat, "lon": lon, "display_name": d.get("display_name"),
            "type": d.get("type"), "category": d.get("category"),
            "address": d.get("address", {}),
            "osm": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}"}


# 60. Sun times for a coordinate (sunrise-sunset.org, keyless, UTC)
def tool_suntimes(q):
    c = _coords(q)
    if not c:
        return {"input": q, "error": "expected 'lat,lon'"}
    lat, lon = c
    d = _get("https://api.sunrise-sunset.org/json",
             params={"lat": lat, "lng": lon, "formatted": 0}).json().get("results", {})
    return {"lat": lat, "lon": lon, "sunrise_utc": d.get("sunrise"),
            "sunset_utc": d.get("sunset"), "solar_noon_utc": d.get("solar_noon"),
            "day_length_s": d.get("day_length"),
            "civil_twilight_begin": d.get("civil_twilight_begin"),
            "civil_twilight_end": d.get("civil_twilight_end")}


# 61. IBAN — offline structural validation + country/bank code (ISO 13616)
_IBAN_LEN = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22,
    "BH": 22, "BR": 29, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "EE": 20,
    "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GR": 27, "HR": 21,
    "HU": 28, "IE": 22, "IL": 23, "IS": 26, "IT": 27, "KW": 30, "KZ": 20, "LB": 28,
    "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MD": 24, "ME": 22, "MK": 19,
    "MT": 31, "MU": 30, "NL": 18, "NO": 15, "PL": 28, "PT": 25, "QA": 29, "RO": 24,
    "RS": 22, "SA": 24, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "TN": 24, "TR": 26,
    "UA": 29, "VA": 22, "XK": 20,
}


def tool_iban(q):
    iban = re.sub(r"\s+", "", q).upper()
    if not re.match(r"^[A-Z]{2}\d{2}[A-Z0-9]+$", iban):
        return {"input": q, "valid": False, "error": "not IBAN-shaped"}
    cc = iban[:2]
    expected = _IBAN_LEN.get(cc)
    # mod-97: move first 4 chars to end, letters -> numbers (A=10..Z=35), %97 == 1
    rearranged = iban[4:] + iban[:4]
    digits = "".join(str(int(ch, 36)) if ch.isalpha() else ch for ch in rearranged)
    mod_ok = int(digits) % 97 == 1
    return {"input": q, "iban": iban, "country": cc,
            "bban": iban[4:], "length": len(iban),
            "length_ok": expected is None or len(iban) == expected,
            "checksum_ok": mod_ok,
            "valid": mod_ok and (expected is None or len(iban) == expected),
            "note": "Structural/checksum validation only — does not confirm the account exists."}


# 62. Card BIN/IIN — issuer, scheme, country (binlist.io, keyless)
def tool_bin(q):
    bin6 = re.sub(r"\D", "", q)[:8]
    if len(bin6) < 6:
        return {"input": q, "error": "need at least 6 digits"}
    r = _get(f"https://lookup.binlist.net/{bin6}", headers={"Accept-Version": "3"})
    if r.status_code != 200:
        return {"bin": bin6, "error": f"binlist {r.status_code} (rate-limited?)"}
    d = r.json()
    return {"bin": bin6, "scheme": d.get("scheme"), "type": d.get("type"),
            "brand": d.get("brand"), "prepaid": d.get("prepaid"),
            "bank": (d.get("bank") or {}).get("name"),
            "country": (d.get("country") or {}).get("name"),
            "country_emoji": (d.get("country") or {}).get("emoji"),
            "note": "BIN identifies the issuer, not the cardholder."}


# 63. UUID — version, variant, and embedded timestamp/node for v1 (offline)
def tool_uuid(q):
    u = q.strip().lower()
    if not re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", u):
        return {"input": q, "error": "not a canonical UUID"}
    hexs = u.replace("-", "")
    version = int(hexs[12], 16)
    var_bits = int(hexs[16], 16)
    variant = ("RFC 4122" if var_bits >> 2 == 0b10 else
               "NCS (legacy)" if var_bits >> 3 == 0 else
               "Microsoft" if var_bits >> 1 == 0b110 else "reserved")
    out = {"input": q, "version": version, "variant": variant}
    if version == 1:
        # 60-bit timestamp = 100ns intervals since 1582-10-15
        ts = int(hexs[13:16] + hexs[8:12] + hexs[0:8], 16)
        secs = ts / 1e7 - 12219292800
        try:
            out["timestamp_utc"] = datetime.datetime.utcfromtimestamp(secs).isoformat() + "Z"
        except Exception:
            pass
        out["node_mac"] = ":".join(hexs[20:][i:i + 2] for i in range(0, 12, 2))
    return out


# 64. ISBN — book metadata via OpenLibrary (keyless) + offline checksum
def _isbn_valid(s):
    s = s.replace("-", "").replace(" ", "").upper()
    if len(s) == 10:
        if not re.match(r"^\d{9}[\dX]$", s):
            return False
        tot = sum((10 - i) * (10 if c == "X" else int(c)) for i, c in enumerate(s))
        return tot % 11 == 0
    if len(s) == 13 and s.isdigit():
        return sum((1 if i % 2 == 0 else 3) * int(c) for i, c in enumerate(s)) % 10 == 0
    return False


def tool_isbn(q):
    isbn = q.replace("-", "").replace(" ", "").upper()
    valid = _isbn_valid(isbn)
    r = _get(f"https://openlibrary.org/isbn/{isbn}.json")
    if r.status_code != 200:
        return {"isbn": isbn, "checksum_valid": valid, "found": False}
    d = r.json()
    authors = []
    for a in d.get("authors", []):
        try:
            an = _get(f"https://openlibrary.org{a['key']}.json").json()
            authors.append(an.get("name"))
        except Exception:
            pass
    return {"isbn": isbn, "checksum_valid": valid, "found": True,
            "title": d.get("title"), "subtitle": d.get("subtitle"),
            "authors": authors, "publishers": d.get("publishers"),
            "publish_date": d.get("publish_date"), "pages": d.get("number_of_pages"),
            "openlibrary": f"https://openlibrary.org/isbn/{isbn}"}


# 65. Crypto transaction — BTC/ETH tx detail via blockchair (keyless)
def tool_txhash(q):
    h = q.strip().lower()
    if re.match(r"^(0x)?[0-9a-f]{64}$", h):
        chain = "ethereum" if h.startswith("0x") else "bitcoin"
    else:
        return {"hash": q, "error": "not a 64-hex tx hash"}
    try:
        data = _get(f"https://api.blockchair.com/{chain}/dashboards/transaction/{h}").json()
        tx = ((data.get("data") or {}).get(h) or {}).get("transaction") or {}
    except Exception as e:
        return {"hash": q, "chain": chain, "error": str(e)}
    if not tx:
        return {"hash": q, "chain": chain, "found": False}
    return {"hash": h, "chain": chain, "found": True,
            "block": tx.get("block_id"), "time": tx.get("time"),
            "value": tx.get("output_total") or tx.get("value"),
            "fee": tx.get("fee"), "size": tx.get("size"),
            "explorer": f"https://blockchair.com/{chain}/transaction/{h}"}


# 66. Bluesky / AT Protocol — public profile (keyless public API)
def tool_bluesky(q):
    handle = q.lstrip("@")
    if "." not in handle:
        handle += ".bsky.social"
    r = _get("https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile",
             params={"actor": handle})
    if r.status_code != 200:
        return {"handle": handle, "found": False}
    d = r.json()
    return {"handle": d.get("handle"), "found": True, "did": d.get("did"),
            "display_name": d.get("displayName"), "description": d.get("description"),
            "followers": d.get("followersCount"), "following": d.get("followsCount"),
            "posts": d.get("postsCount"), "created": d.get("createdAt"),
            "url": f"https://bsky.app/profile/{d.get('handle')}"}


# 67. Chess.com — public player profile + stats (keyless public API)
def tool_chesscom(q):
    u = q.lstrip("@").lower()
    p = _get(f"https://api.chess.com/pub/player/{u}")
    if p.status_code != 200:
        return {"username": u, "found": False}
    d = p.json()
    stats = {}
    try:
        s = _get(f"https://api.chess.com/pub/player/{u}/stats").json()
        for mode in ("chess_rapid", "chess_blitz", "chess_bullet"):
            if mode in s:
                stats[mode.replace("chess_", "")] = (s[mode].get("last") or {}).get("rating")
    except Exception:
        pass
    return {"username": d.get("username"), "found": True, "name": d.get("name"),
            "country": (d.get("country") or "").split("/")[-1],
            "followers": d.get("followers"), "joined": d.get("joined"),
            "status": d.get("status"), "ratings": stats, "url": d.get("url")}


# 68. Wikipedia — does a page exist + summary (keyless REST API)
def tool_wikipedia(q):
    title = q.replace(" ", "_")
    r = _get(f"https://en.wikipedia.org/api/rest_v1/page/summary/{urllib.parse.quote(title)}")
    if r.status_code != 200:
        return {"query": q, "found": False}
    d = r.json()
    if d.get("type") == "disambiguation":
        return {"query": q, "found": True, "disambiguation": True,
                "url": d.get("content_urls", {}).get("desktop", {}).get("page")}
    return {"query": q, "found": d.get("type") == "standard",
            "title": d.get("title"), "description": d.get("description"),
            "extract": d.get("extract"),
            "url": d.get("content_urls", {}).get("desktop", {}).get("page")}


# 69. HTTP ping — reachability + response timing for a host/url (live)
def tool_httping(q):
    url = q if q.startswith("http") else "https://" + _host(q)
    try:
        import time
        t0 = time.perf_counter()
        r = _get(url, allow_redirects=True)
        ms = (time.perf_counter() - t0) * 1000
    except Exception as e:
        return {"url": url, "reachable": False, "error": str(e)}
    return {"url": url, "reachable": True, "status": r.status_code,
            "response_ms": round(ms, 1), "final_url": r.url,
            "redirects": len(r.history),
            "content_length": r.headers.get("Content-Length"),
            "content_type": r.headers.get("Content-Type")}


# 70. Link extractor — pull all links from a page (live, capped)
def tool_links(q):
    url = q if q.startswith("http") else "https://" + _host(q)
    try:
        r = _get(url, allow_redirects=True)
    except Exception as e:
        return {"url": url, "error": str(e)}
    hrefs = re.findall(r'href=["\']([^"\']+)["\']', r.text)
    base = urllib.parse.urlparse(r.url)
    abs_links, ext = set(), set()
    for h in hrefs:
        if h.startswith(("mailto:", "tel:", "javascript:", "#")):
            continue
        full = urllib.parse.urljoin(r.url, h)
        abs_links.add(full)
        host = urllib.parse.urlparse(full).hostname or ""
        if host and host != base.hostname:
            ext.add(host)
    emails = sorted(set(re.findall(r'[\w.+-]+@[\w-]+\.[\w.-]+', r.text)))
    return {"url": r.url, "total_links": len(abs_links),
            "external_domains": sorted(ext)[:50],
            "emails_found": emails[:30], "links": sorted(abs_links)[:150]}


# 71. Password / passphrase strength — offline entropy estimate
def tool_pwstrength(q):
    pools = [(r"[a-z]", 26), (r"[A-Z]", 26), (r"\d", 10),
             (r"[^a-zA-Z0-9]", 33)]
    pool = sum(size for pat, size in pools if re.search(pat, q))
    import math
    bits = round(len(q) * math.log2(pool), 1) if pool else 0
    rating = ("very weak" if bits < 28 else "weak" if bits < 36 else
              "reasonable" if bits < 60 else "strong" if bits < 128 else "very strong")
    common = q.lower() in {"password", "123456", "qwerty", "letmein", "admin",
                           "welcome", "monkey", "111111", "iloveyou"}
    return {"length": len(q), "charset_size": pool, "entropy_bits": bits,
            "rating": "common password — trivial" if common else rating,
            "is_common": common,
            "note": "Offline estimate from length×charset; not checked against breach lists."}


# 72. Shannon entropy — flag high-entropy strings (keys/secrets) (offline)
def tool_entropy(q):
    import math
    from collections import Counter
    n = len(q)
    if not n:
        return {"input": q, "error": "empty"}
    counts = Counter(q)
    ent = -sum((c / n) * math.log2(c / n) for c in counts.values())
    return {"input": q[:64] + ("…" if n > 64 else ""), "length": n,
            "shannon_bits_per_char": round(ent, 3),
            "total_bits": round(ent * n, 1), "distinct_chars": len(counts),
            "likely_secret": ent > 3.5 and n >= 16,
            "note": "High per-char entropy on a long string often indicates a key/token."}


# 73. Lobste.rs — user profile (keyless public JSON)
def tool_lobsters(q):
    u = q.lstrip("@")
    r = _get(f"https://lobste.rs/u/{u}.json")
    if r.status_code != 200:
        return {"username": u, "found": False}
    d = r.json()
    return {"username": d.get("username"), "found": True,
            "created": d.get("created_at"), "karma": d.get("karma"),
            "about": d.get("about"), "github": d.get("github_username"),
            "is_admin": d.get("is_admin"),
            "url": f"https://lobste.rs/u/{u}"}


# 74. CAA records — who is authorized to issue certs for a domain (DoH)
def tool_caa(q):
    host = _host(q)
    a = _get("https://dns.google/resolve",
             params={"name": host, "type": "CAA"}).json().get("Answer", [])
    issuers = [x["data"] for x in a if x.get("type") == 257]
    return {"domain": host, "caa_count": len(issuers), "records": issuers,
            "restricted": bool(issuers),
            "note": "No CAA record means any CA may issue for this domain."}


# 75. MTA-STS + TLS-RPT — inbound mail TLS enforcement policy (DoH + fetch)
def tool_mtasts(q):
    host = _host(q)
    sts_txt = _txt(f"_mta-sts.{host}")
    tlsrpt = _txt(f"_smtp._tls.{host}")
    policy = None
    try:
        r = _get(f"https://mta-sts.{host}/.well-known/mta-sts.txt", timeout=6)
        if r.status_code == 200 and "STSv1" in r.text:
            policy = {}
            for line in r.text.splitlines():
                if ":" in line:
                    k, _, v = line.partition(":")
                    policy[k.strip()] = v.strip()
    except Exception:
        pass
    return {"domain": host, "mta_sts_dns": sts_txt or None,
            "tls_rpt": tlsrpt or None, "policy": policy,
            "mode": (policy or {}).get("mode"),
            "enforced": (policy or {}).get("mode") == "enforce"}


# 76. BIMI — brand-indicator (logo) DNS record for a domain (DoH)
def tool_bimi(q):
    host = _host(q)
    rec = _txt(f"default._bimi.{host}")
    bimi = next((t for t in rec if "v=BIMI1" in t), None)
    logo = vmc = None
    if bimi:
        lm = re.search(r"l=([^;]+)", bimi)
        am = re.search(r"a=([^;]+)", bimi)
        logo = lm.group(1).strip() if lm else None
        vmc = am.group(1).strip() if am else None
    return {"domain": host, "bimi_present": bool(bimi), "record": bimi,
            "logo_url": logo, "vmc_certificate": vmc or None}


# 77. Domain age — days since registration (RDAP, derived)

__all__ = [name for name in dir() if not name.startswith("__")]
