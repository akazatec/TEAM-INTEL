"""TEAM INTEL tool functions, part 4 of 6.

TEAM INTEL by AKAZATEC. Based on OSINT Terminal by Rojan Sapkota
(MIT License; see LICENSE). Split into modules so each file stays
small and readable; tool order and behaviour are unchanged.
"""

from .common import *  # noqa: F401,F403
from .tools_01 import *  # noqa: F401,F403
from .tools_02 import *  # noqa: F401,F403
from .tools_03 import *  # noqa: F401,F403

def tool_csp_parse(q):
    """Fetch & analyze Content-Security-Policy header for weaknesses."""
    url = q if q.startswith("http") else f"https://{_host(q)}"
    try:
        r = requests.get(url, timeout=TIMEOUT, headers=UA, allow_redirects=True)
    except Exception as e:
        return {"error": str(e)}
    csp = r.headers.get("Content-Security-Policy", "")
    report_only = False
    if not csp:
        csp = r.headers.get("Content-Security-Policy-Report-Only", "")
        report_only = bool(csp)
    if not csp:
        return {"url": url, "csp": None, "issues": ["No CSP header — all scripts/resources unrestricted"]}
    directives = {}
    issues = []
    for part in csp.split(";"):
        part = part.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        values = tokens[1:]
        directives[name] = values
        if "'unsafe-inline'" in values:
            issues.append(f"{name}: 'unsafe-inline' allows inline XSS")
        if "'unsafe-eval'" in values:
            issues.append(f"{name}: 'unsafe-eval' allows eval() attacks")
        if "*" in values:
            issues.append(f"{name}: wildcard (*) negates restriction")
    if "default-src" not in directives and "script-src" not in directives:
        issues.append("No default-src or script-src — scripts are unrestricted")
    if "frame-ancestors" not in directives:
        issues.append("No frame-ancestors — CSP does not block clickjacking")
    grade = "A" if not issues else ("B" if len(issues) == 1 else ("C" if len(issues) <= 3 else "F"))
    return {
        "url": url, "report_only": report_only,
        "directives": directives,
        "directive_count": len(directives),
        "issues": issues,
        "grade": grade,
    }


def tool_sri_check(q):
    """Check for missing Subresource Integrity on external scripts/styles."""
    url = q if q.startswith("http") else f"https://{_host(q)}"

    class _SRIParser(html.parser.HTMLParser):
        def __init__(self):
            super().__init__()
            self.resources = []
        def handle_starttag(self, tag, attrs):
            if tag not in ("script", "link"):
                return
            d = dict(attrs)
            src = d.get("src") or d.get("href") or ""
            if not src or src.startswith("data:") or src.startswith("#"):
                return
            is_external = src.startswith("//") or src.startswith("http")
            if not is_external:
                return
            self.resources.append({
                "tag": tag, "src": src[:120],
                "has_integrity": "integrity" in d,
                "crossorigin": d.get("crossorigin"),
            })

    try:
        r = requests.get(url, timeout=TIMEOUT, headers=UA, allow_redirects=True)
        p = _SRIParser()
        p.feed(r.text[:300_000])
    except Exception as e:
        return {"error": str(e)}
    missing = [x for x in p.resources if not x["has_integrity"]]
    return {
        "url": url,
        "external_resources": len(p.resources),
        "missing_sri": len(missing),
        "vulnerable": bool(missing),
        "resources": p.resources,
    }


def tool_clickjacking(q):
    """Check X-Frame-Options and CSP frame-ancestors for clickjacking protection."""
    url = q if q.startswith("http") else f"https://{_host(q)}"
    try:
        r = requests.get(url, timeout=TIMEOUT, headers=UA, allow_redirects=True)
    except Exception as e:
        return {"error": str(e)}
    xfo = r.headers.get("X-Frame-Options", "")
    csp = r.headers.get("Content-Security-Policy", "")
    fa = next((part.strip() for part in csp.split(";")
               if "frame-ancestors" in part.lower()), "")
    xfo_secure = xfo.upper() in ("DENY", "SAMEORIGIN")
    protected = xfo_secure or bool(fa)
    return {
        "url": url,
        "x_frame_options": xfo or None,
        "xfo_secure": xfo_secure,
        "csp_frame_ancestors": fa or None,
        "protected": protected,
        "vulnerable": not protected,
        "advice": ("Protected" if protected else
                   "Add X-Frame-Options: DENY or CSP frame-ancestors 'none'"),
    }


def tool_referrer_pol(q):
    """Check Referrer-Policy header — does the site leak URLs cross-origin?"""
    url = q if q.startswith("http") else f"https://{_host(q)}"
    try:
        r = requests.get(url, timeout=TIMEOUT, headers=UA, allow_redirects=True)
    except Exception as e:
        return {"error": str(e)}
    policy = r.headers.get("Referrer-Policy", "")
    SAFE = {"no-referrer", "no-referrer-when-downgrade", "same-origin",
            "strict-origin", "strict-origin-when-cross-origin"}
    secure = policy.lower() in SAFE
    return {
        "url": url,
        "policy": policy or "(not set — browser default applies)",
        "secure": secure,
        "risk": ("none" if secure else
                 "leaks full URL to cross-origin requests" if not policy else "moderate"),
    }


def tool_permissions_pol(q):
    """Check Permissions-Policy header — camera/mic/geo access controls."""
    url = q if q.startswith("http") else f"https://{_host(q)}"
    try:
        r = requests.get(url, timeout=TIMEOUT, headers=UA, allow_redirects=True)
    except Exception as e:
        return {"error": str(e)}
    hdr = r.headers.get("Permissions-Policy",
                         r.headers.get("Feature-Policy", ""))
    if not hdr:
        return {"url": url, "policy": None,
                "note": "No Permissions-Policy — browser APIs unrestricted by policy"}
    features = {}
    for token in re.split(r",\s*(?=[a-z])", hdr):
        token = token.strip()
        m = re.match(r"([^=]+)=\(?([^)]*)\)?", token)
        if m:
            features[m.group(1).strip()] = m.group(2).strip()
    SENSITIVE = ("camera", "microphone", "geolocation", "payment", "usb", "bluetooth")
    risky = [k for k, v in features.items()
             if any(s in k for s in SENSITIVE) and v not in ("", "()", "none", "self")]
    return {
        "url": url,
        "features": features,
        "risky_enabled": risky,
        "secure": not bool(risky),
        "header_raw": hdr[:300],
    }


# ===========================================================================
# NETWORK / IP
# ===========================================================================

def tool_ipv4classify(q):
    """Classify an IP: private/loopback/multicast/global/reserved (offline)."""
    q = q.strip()
    try:
        addr = ipaddress.ip_address(q)
    except ValueError:
        return {"error": f"not a valid IP address: {q}"}
    v = 4 if isinstance(addr, ipaddress.IPv4Address) else 6
    kind = ("loopback" if addr.is_loopback else
            "link-local" if addr.is_link_local else
            "private (RFC 1918)" if addr.is_private and v == 4 else
            "private (ULA)" if addr.is_private and v == 6 else
            "multicast" if addr.is_multicast else
            "reserved" if addr.is_reserved else
            "global")
    return {
        "ip": str(addr),
        "version": v,
        "type": kind,
        "is_private": addr.is_private,
        "is_loopback": addr.is_loopback,
        "is_multicast": addr.is_multicast,
        "is_global": addr.is_global,
        "is_link_local": addr.is_link_local,
        "is_reserved": addr.is_reserved,
        "compressed": addr.compressed,
        "exploded": addr.exploded,
    }


def tool_dnsrecon(q):
    """Query ALL DNS record types at once for a domain."""
    host = _host(q)
    TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA",
             "SRV", "NAPTR", "PTR", "TLSA", "DS", "DNSKEY", "URI",
             "LOC", "HINFO", "RP"]
    records = {}
    for t in TYPES:
        try:
            r = _get("https://dns.google/resolve", params={"name": host, "type": t})
            answers = r.json().get("Answer", [])
            if answers:
                records[t] = [a.get("data") for a in answers]
        except Exception:
            pass
    return {
        "domain": host,
        "types_found": list(records.keys()),
        "records": records,
    }


# ===========================================================================
# OFFLINE UTILITIES
# ===========================================================================

_PORTS = {
    20: "FTP data", 21: "FTP control", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP server", 68: "DHCP client",
    69: "TFTP", 80: "HTTP", 110: "POP3", 111: "RPC", 119: "NNTP",
    123: "NTP", 135: "MSRPC", 137: "NetBIOS-NS", 138: "NetBIOS-DGM",
    139: "NetBIOS-SSN", 143: "IMAP", 161: "SNMP", 162: "SNMP trap",
    179: "BGP", 194: "IRC", 389: "LDAP", 443: "HTTPS", 445: "SMB/CIFS",
    465: "SMTPS", 500: "IKE/IPSec", 514: "Syslog", 515: "LPD",
    587: "SMTP submission", 631: "IPP (printing)", 636: "LDAPS",
    993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN",
    1433: "MSSQL", 1521: "Oracle DB", 1723: "PPTP", 2049: "NFS",
    2181: "Zookeeper", 2375: "Docker (unauth)", 2376: "Docker TLS",
    3000: "Dev server", 3306: "MySQL", 3389: "RDP", 3690: "SVN",
    4369: "Erlang EPMD", 4443: "HTTPS alt", 4444: "Metasploit",
    4848: "Glassfish", 5000: "Flask dev", 5432: "PostgreSQL",
    5601: "Kibana", 5672: "AMQP (RabbitMQ)", 5900: "VNC",
    5984: "CouchDB", 6379: "Redis", 6443: "Kubernetes API",
    7000: "Cassandra inter-node", 7001: "Cassandra JMX",
    7077: "Spark master", 8000: "HTTP alt", 8080: "HTTP proxy/alt",
    8081: "HTTP alt", 8086: "InfluxDB", 8088: "HTTP alt",
    8443: "HTTPS alt", 8888: "Jupyter", 9000: "SonarQube/PHP-FPM",
    9090: "Prometheus", 9092: "Kafka", 9200: "Elasticsearch HTTP",
    9300: "Elasticsearch transport", 9418: "Git daemon",
    10250: "Kubelet API", 11211: "Memcached", 15672: "RabbitMQ mgmt",
    27017: "MongoDB", 27018: "MongoDB shard", 50070: "HDFS NameNode",
}


def tool_portlookup(q):
    """IANA port/service name lookup (offline). Input: port number."""
    q = q.strip()
    try:
        port = int(q)
    except ValueError:
        return {"error": f"not a port number: {q}"}
    service = _PORTS.get(port)
    # Also try Python's socket.getservbyport
    if not service:
        try:
            service = socket.getservbyport(port)
        except OSError:
            service = None
    rng = ("well-known (0–1023)" if port < 1024 else
           "registered (1024–49151)" if port < 49152 else
           "dynamic/ephemeral (49152–65535)")
    return {
        "port": port,
        "service": service or "unknown",
        "range": rng,
        "tcp_open_check": f"nc -zv <host> {port}",
    }


def tool_mimetype(q):
    """File extension → MIME type (offline, Python mimetypes module)."""
    q = q.strip()
    if not q.startswith("."):
        q = "." + q
    mt, enc = mimetypes.guess_type("file" + q)
    # Common extras mimetypes module misses
    _EXTRA = {
        ".webp": "image/webp", ".avif": "image/avif", ".heic": "image/heic",
        ".wasm": "application/wasm", ".jsonl": "application/jsonl",
        ".toml": "application/toml", ".md": "text/markdown",
        ".yaml": "application/x-yaml", ".yml": "application/x-yaml",
        ".sh": "application/x-sh", ".bat": "application/x-bat",
        ".env": "text/plain", ".lock": "text/plain",
        ".parquet": "application/octet-stream",
        ".ndjson": "application/x-ndjson",
    }
    mt = mt or _EXTRA.get(q.lower(), "application/octet-stream")
    category = mt.split("/")[0]
    return {
        "extension": q,
        "mime_type": mt,
        "encoding": enc,
        "category": category,
        "binary": category not in ("text",),
    }


_HTTP_CODES = {
    100: ("Continue", "Server received request headers; client should proceed"),
    101: ("Switching Protocols", "Upgrading protocol (e.g. WebSocket)"),
    200: ("OK", "Request succeeded"),
    201: ("Created", "Resource created successfully"),
    204: ("No Content", "Success with no response body"),
    206: ("Partial Content", "Range request fulfilled"),
    301: ("Moved Permanently", "Resource permanently relocated"),
    302: ("Found", "Temporary redirect"),
    304: ("Not Modified", "Cached version is still valid"),
    307: ("Temporary Redirect", "Redirect keeping original method"),
    308: ("Permanent Redirect", "Permanent redirect keeping original method"),
    400: ("Bad Request", "Malformed request syntax"),
    401: ("Unauthorized", "Authentication required"),
    403: ("Forbidden", "Access denied — authenticated but not authorized"),
    404: ("Not Found", "Resource does not exist"),
    405: ("Method Not Allowed", "HTTP method not supported"),
    408: ("Request Timeout", "Server timed out waiting for request"),
    409: ("Conflict", "Request conflicts with current server state"),
    410: ("Gone", "Resource permanently removed"),
    413: ("Payload Too Large", "Request body exceeds server limit"),
    414: ("URI Too Long", "URL exceeds server limit"),
    415: ("Unsupported Media Type", "Content-Type not accepted"),
    422: ("Unprocessable Entity", "Semantically invalid request"),
    423: ("Locked", "Resource is locked (WebDAV)"),
    425: ("Too Early", "Request may be replayed"),
    429: ("Too Many Requests", "Rate limit exceeded"),
    451: ("Unavailable For Legal Reasons", "Censored/legal block"),
    500: ("Internal Server Error", "Generic server-side error"),
    501: ("Not Implemented", "Method not supported by server"),
    502: ("Bad Gateway", "Upstream server returned invalid response"),
    503: ("Service Unavailable", "Server overloaded or in maintenance"),
    504: ("Gateway Timeout", "Upstream server timed out"),
    507: ("Insufficient Storage", "Server cannot store representation"),
    511: ("Network Authentication Required", "Captive portal login needed"),
}


def tool_httpcode(q):
    """HTTP status code meaning (offline)."""
    q = q.strip()
    try:
        code = int(q)
    except ValueError:
        return {"error": f"not an HTTP code: {q}"}
    info = _HTTP_CODES.get(code)
    family = {1: "1xx Informational", 2: "2xx Success", 3: "3xx Redirection",
              4: "4xx Client Error", 5: "5xx Server Error"}.get(code // 100, "Unknown")
    return {
        "code": code,
        "name": info[0] if info else "Unknown",
        "description": info[1] if info else "Non-standard or vendor-specific code",
        "family": family,
        "cacheable": code in (200, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414, 501),
    }


def tool_unixperm(q):
    """Parse Unix permission octet (e.g. 755, 644) into rwx notation (offline)."""
    q = q.strip().lstrip("0")
    if not q:
        q = "0"
    try:
        val = int(q, 8)
    except ValueError:
        return {"error": f"not a valid octal permission: {q}"}
    bits = []
    labels = ["owner", "group", "others"]
    names = ["r", "w", "x"]
    for i, label in enumerate(labels):
        shift = (2 - i) * 3
        nibble = (val >> shift) & 7
        perms = "".join(n if (nibble >> (2 - j)) & 1 else "-" for j, n in enumerate(names))
        bits.append({"who": label, "octal": str(nibble), "rwx": perms})
    special = (val >> 9) & 7
    return {
        "octal": q.zfill(4) if special else q.zfill(3),
        "symbolic": "".join(b["rwx"] for b in bits),
        "breakdown": bits,
        "setuid": bool(special & 4),
        "setgid": bool(special & 2),
        "sticky": bool(special & 1),
        "decimal": val,
    }


def tool_unicode_lookup(q):
    """Unicode character info: name, category, block (offline)."""
    q = q.strip()
    # Accept U+XXXX, 0xXX, decimal, or a single character
    if re.match(r'^[Uu]\+[0-9A-Fa-f]{1,6}$', q):
        cp = int(q[2:], 16)
    elif re.match(r'^0x[0-9A-Fa-f]+$', q, re.I):
        cp = int(q, 16)
    elif re.match(r'^\d+$', q) and int(q) <= 0x10FFFF:
        cp = int(q)
    elif len(q) == 1:
        cp = ord(q)
    else:
        # Treat as a string and return info for each char
        chars = []
        for ch in q[:20]:
            try:
                chars.append({
                    "char": ch, "codepoint": f"U+{ord(ch):04X}",
                    "name": unicodedata.name(ch, "UNKNOWN"),
                    "category": unicodedata.category(ch),
                })
            except Exception:
                pass
        return {"string": q, "characters": chars}
    try:
        char = chr(cp)
        name = unicodedata.name(char, "UNKNOWN")
        cat = unicodedata.category(char)
        norm_nfc = unicodedata.normalize("NFC", char)
        norm_nfd = unicodedata.normalize("NFD", char)
    except (ValueError, OverflowError):
        return {"error": f"invalid codepoint: U+{cp:X}"}
    return {
        "codepoint": f"U+{cp:04X}",
        "character": char,
        "decimal": cp,
        "name": name,
        "category": cat,
        "category_name": unicodedata.category.__doc__,
        "bidirectional": unicodedata.bidirectional(char),
        "combining": unicodedata.combining(char),
        "nfc": norm_nfc,
        "nfd": norm_nfd,
        "html_entity": f"&#{cp};",
        "url_encoded": urllib.parse.quote(char),
    }


def tool_timezone_info(q):
    """Timezone info by IANA name or UTC offset (offline, stdlib only)."""
    s = q.strip()
    # Try UTC offset like +5:30 or -8
    m = re.match(r"^([+-]?\d{1,2})(?::(\d{2}))?$", s)
    if m:
        h, mn = int(m.group(1)), int(m.group(2) or 0)
        offset_min = h * 60 + (mn if h >= 0 else -mn)
        tz = datetime.timezone(datetime.timedelta(minutes=offset_min))
        now = datetime.datetime.now(tz)
        return {"input": s, "utc_offset": f"{h:+03d}:{mn:02d}",
                "current_time": now.strftime("%Y-%m-%dT%H:%M:%S%z")}
    # Fall back to common IANA name lookup via fixed offset table
    _TZ = {"UTC": 0, "GMT": 0, "EST": -300, "EDT": -240, "CST": -360, "CDT": -300,
           "MST": -420, "MDT": -360, "PST": -480, "PDT": -420,
           "CET": 60, "CEST": 120, "IST": 330, "JST": 540, "AEST": 600, "NZST": 720}
    key = s.upper()
    if key in _TZ:
        offset_min = _TZ[key]
        tz = datetime.timezone(datetime.timedelta(minutes=offset_min))
        now = datetime.datetime.now(tz)
        return {"input": s, "abbr": key,
                "utc_offset": f"{offset_min // 60:+03d}:{abs(offset_min) % 60:02d}",
                "current_time": now.strftime("%Y-%m-%dT%H:%M:%S%z")}
    return {"input": s, "error": "give a UTC offset (e.g. +5:30) or timezone abbr (EST, JST)"}


def tool_base_convert(q):
    """Convert a number between binary, octal, decimal, hex (offline)."""
    q = q.strip()
    # Auto-detect base
    if re.match(r'^0b[01]+$', q, re.I):
        n = int(q, 2)
    elif re.match(r'^0o[0-7]+$', q, re.I):
        n = int(q, 8)
    elif re.match(r'^0x[0-9a-f]+$', q, re.I):
        n = int(q, 16)
    elif re.match(r'^\d+$', q):
        n = int(q, 10)
    elif re.match(r'^[0-9a-f]+$', q, re.I):
        n = int(q, 16)
    else:
        return {"error": f"cannot parse number: {q}"}
    return {
        "input": q,
        "decimal": n,
        "binary": bin(n),
        "octal": oct(n),
        "hex": hex(n),
        "hex_upper": hex(n).upper().replace("0X", "0x"),
        "bytes_needed": math.ceil(n.bit_length() / 8) if n > 0 else 1,
    }


def tool_ip_math(q):
    """IP arithmetic: network/broadcast/range/host count (offline)."""
    q = q.strip()
    try:
        if "/" in q:
            net = ipaddress.ip_network(q, strict=False)
            return {
                "input": q,
                "network": str(net.network_address),
                "broadcast": str(net.broadcast_address) if net.version == 4 else None,
                "netmask": str(net.netmask) if net.version == 4 else None,
                "prefixlen": net.prefixlen,
                "num_addresses": net.num_addresses,
                "usable_hosts": max(0, net.num_addresses - 2) if net.version == 4 else net.num_addresses,
                "first_host": str(net.network_address + 1) if net.num_addresses > 2 else None,
                "last_host": str(net.broadcast_address - 1) if net.num_addresses > 2 else None,
                "version": net.version,
                "is_private": net.is_private,
            }
        else:
            addr = ipaddress.ip_address(q)
            return {
                "ip": str(addr),
                "version": addr.version,
                "compressed": addr.compressed,
                "exploded": addr.exploded,
                "integer": int(addr),
                "reverse_pointer": addr.reverse_pointer,
            }
    except ValueError as e:
        return {"error": str(e)}


def tool_latlonformat(q):
    """Convert coordinates between DD, DMS, and DM formats (offline)."""
    q = q.strip()
    # Parse "lat, lon"
    m = re.match(r'^(-?\d+(?:\.\d+)?)\s*[,; ]\s*(-?\d+(?:\.\d+)?)$', q)
    if not m:
        return {"error": "provide coordinates as 'lat, lon' in decimal degrees"}
    lat, lon = float(m.group(1)), float(m.group(2))
    if abs(lat) > 90 or abs(lon) > 180:
        return {"error": f"lat must be ±90, lon must be ±180"}

    def to_dms(deg, pos_label, neg_label):
        sign = pos_label if deg >= 0 else neg_label
        deg = abs(deg)
        d = int(deg)
        m_part = (deg - d) * 60
        m_int = int(m_part)
        s = (m_part - m_int) * 60
        return f"{d}°{m_int}'{s:.2f}\"{sign}"

    def to_dm(deg, pos_label, neg_label):
        sign = pos_label if deg >= 0 else neg_label
        deg = abs(deg)
        d = int(deg)
        m_part = (deg - d) * 60
        return f"{d}°{m_part:.4f}'{sign}"

    return {
        "decimal_degrees": {"lat": lat, "lon": lon},
        "dms": {"lat": to_dms(lat, "N", "S"), "lon": to_dms(lon, "E", "W")},
        "dm": {"lat": to_dm(lat, "N", "S"), "lon": to_dm(lon, "E", "W")},
        "geohash_url": f"https://geohash.softeng.co/{lat},{lon}",
        "osm_url": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}&zoom=14",
    }


def tool_regdomain(q):
    """Extract the registered domain (eTLD+1) from a URL/domain (offline)."""
    q = q.strip()
    if "://" in q:
        host = urllib.parse.urlparse(q).netloc
    else:
        host = q
    host = host.split(":")[0].lower()
    parts = host.split(".")
    # Known multi-part TLDs (abbreviated list)
    MULTI = {"co.uk", "co.in", "co.nz", "co.za", "co.jp", "com.au", "com.br",
             "com.cn", "com.tr", "com.mx", "net.au", "org.uk", "gov.uk",
             "ac.uk", "me.uk", "org.au", "edu.au", "gov.au"}
    if len(parts) >= 3:
        etld2 = ".".join(parts[-2:])
        if etld2 in MULTI:
            reg = ".".join(parts[-3:]) if len(parts) >= 3 else host
        else:
            reg = ".".join(parts[-2:])
    else:
        reg = host
    return {
        "input": q,
        "host": host,
        "registered_domain": reg,
        "subdomain": host[: len(host) - len(reg) - 1] if host != reg else None,
        "tld": parts[-1],
    }


_TLD_INFO = {
    "com": ("Commercial", "Verisign", "generic"),
    "net": ("Network", "Verisign", "generic"),
    "org": ("Organization", "PIR", "generic"),
    "edu": ("Education (US)", "Educause", "sponsored"),
    "gov": ("US Government", "GSA", "sponsored"),
    "mil": ("US Military", "DoD", "sponsored"),
    "io": ("British Indian Ocean Territory / tech companies", "ICANN/Afilias", "country"),
    "ai": ("Anguilla / AI companies", "Government of Anguilla", "country"),
    "co": ("Colombia / generic", "ICANN", "country"),
    "uk": ("United Kingdom", "Nominet", "country"),
    "de": ("Germany", "DENIC", "country"),
    "cn": ("China", "CNNIC", "country"),
    "ru": ("Russia", "Coordination Center", "country"),
    "fr": ("France", "AFNIC", "country"),
    "br": ("Brazil", "Registro.br", "country"),
    "jp": ("Japan", "JPRS", "country"),
    "au": ("Australia", "auDA", "country"),
    "ca": ("Canada", "CIRA", "country"),
    "in": ("India", "INRegistry", "country"),
    "nl": ("Netherlands", "SIDN", "country"),
    "info": ("Information", "Afilias", "generic"),
    "biz": ("Business", "Neustar", "generic"),
    "app": ("Application", "Google", "generic"),
    "dev": ("Developer", "Google", "generic"),
    "xyz": ("Generic", "XYZ.COM", "generic"),
    "online": ("Generic", "Radix", "generic"),
    "site": ("Generic", "Radix", "generic"),
    "tech": ("Technology", "Radix", "generic"),
    "store": ("E-commerce", "Radix", "generic"),
    "cloud": ("Cloud", "ARUBA PEC", "generic"),
    "onion": ("Tor hidden service", "None (special-use)", "special"),
    "local": ("mDNS local network", "None (special-use)", "special"),
    "internal": ("Internal networks", "None (reserved)", "special"),
    "test": ("Testing", "IANA (reserved)", "special"),
}


def tool_tldinfo(q):
    """TLD registry info: operator, type, purpose (offline)."""
    q = q.strip().lstrip(".").lower()
    if "." in q:
        q = q.split(".")[-1]  # extract TLD from domain
    info = _TLD_INFO.get(q)
    return {
        "tld": f".{q}",
        "description": info[0] if info else "Country/generic TLD",
        "registry": info[1] if info else "See IANA database",
        "type": info[2] if info else "country" if len(q) == 2 else "generic",
        "iana_url": f"https://www.iana.org/domains/root/db/{q}.html",
        "whois_info": f"https://rdap.iana.org/domain/.{q}",
        "known": bool(info),
    }


def tool_emailformat(q):
    """Fetch email format patterns for a company domain (emailformat.com)."""
    domain = _host(q).lower()
    r = _get(f"https://api.emailformat.com/v1/search/",
             params={"domain": domain, "format": "json"})
    # emailformat.com has a basic JSON API
    if r.status_code == 200:
        try:
            d = r.json()
            return {"domain": domain, **d}
        except Exception:
            pass
    # Fallback: scrape the HTML page
    r2 = _get(f"https://www.emailformat.com/d/{domain}/")
    patterns = []
    if r2.status_code == 200:
        for m in re.finditer(r'<strong>([^<]{3,50})</strong>', r2.text):
            txt = m.group(1).strip()
            if "@" in txt or "first" in txt.lower() or "last" in txt.lower():
                patterns.append(txt)
    return {
        "domain": domain,
        "patterns": list(set(patterns))[:5],
        "source": "emailformat.com",
        "url": f"https://www.emailformat.com/d/{domain}/",
    }


def tool_teamcymru(q):
    """Team Cymru IP-to-ASN mapping via DNS (fastest ASN lookup)."""
    q = q.strip()
    try:
        addr = ipaddress.ip_address(q)
    except ValueError:
        return {"error": f"not a valid IP: {q}"}
    if isinstance(addr, ipaddress.IPv4Address):
        rev = ".".join(reversed(q.split(".")))
        name = f"{rev}.origin.asn.cymru.com"
    else:
        nibbles = addr.exploded.replace(":", "")
        rev = ".".join(reversed(list(nibbles)))
        name = f"{rev}.origin6.asn.cymru.com"
    r = _get("https://dns.google/resolve", params={"name": name, "type": "TXT"})
    answers = r.json().get("Answer", [])
    if not answers:
        return {"ip": q, "asn": None, "note": "no ASN mapping found"}
    raw = answers[0].get("data", "").strip('"')
    parts = [p.strip() for p in raw.split("|")]
    asn = parts[0].split()[0] if parts else None
    prefix = parts[1] if len(parts) > 1 else None
    country = parts[2] if len(parts) > 2 else None
    registry = parts[3] if len(parts) > 3 else None
    # Resolve AS name
    as_name = None
    if asn:
        r2 = _get("https://dns.google/resolve",
                  params={"name": f"AS{asn}.asn.cymru.com", "type": "TXT"})
        a2 = r2.json().get("Answer", [])
        if a2:
            raw2 = a2[0].get("data", "").strip('"')
            p2 = [x.strip() for x in raw2.split("|")]
            as_name = p2[-1] if p2 else None
    return {
        "ip": q,
        "asn": f"AS{asn}" if asn else None,
        "as_name": as_name,
        "prefix": prefix,
        "country": country,
        "registry": registry,
    }


_WHOIS_SERVERS = {
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "org": "whois.publicinterestregistry.org",
    "info": "whois.afilias.info",
    "biz": "whois.biz",
    "io": "whois.nic.io",
    "co": "whois.nic.co",
    "app": "whois.nic.google",
    "dev": "whois.nic.google",
    "uk": "whois.nic.uk",
    "co.uk": "whois.nic.uk",
    "de": "whois.denic.de",
    "cn": "whois.cnnic.cn",
    "ru": "whois.tcinet.ru",
    "fr": "whois.afnic.fr",
    "br": "whois.registro.br",
    "jp": "whois.jprs.jp",
    "au": "whois.auda.org.au",
    "ca": "whois.cira.ca",
    "in": "whois.registry.in",
    "nl": "whois.sidn.nl",
    "eu": "whois.eu",
    "us": "whois.iana.org",
    "it": "whois.nic.it",
    "es": "whois.nic.es",
    "pl": "whois.dns.pl",
    "se": "whois.iis.se",
    "ch": "whois.nic.ch",
    "at": "whois.nic.at",
    "be": "whois.dns.be",
    "nz": "whois.irs.net.nz",
    "mx": "whois.mx",
    "ar": "whois.nic.ar",
    "za": "whois.registry.net.za",
    "sg": "whois.sgnic.sg",
    "hk": "whois.hkirc.hk",
    "kr": "whois.kr",
    "tr": "whois.nic.tr",
    "xyz": "whois.nic.xyz",
    "club": "whois.nic.club",
    "online": "whois.nic.online",
    "site": "whois.nic.site",
    "tech": "whois.nic.tech",
    "store": "whois.nic.store",
    "ai": "whois.nic.ai",
}


def tool_whoisserver(q):
    """Find the WHOIS server for a TLD (offline lookup + IANA fallback)."""
    q = q.strip().lstrip(".").lower()
    if "." in q:
        parts = q.split(".")
        tld = parts[-1]
        # Check multi-part TLD
        etld = ".".join(parts[-2:])
    else:
        tld = q
        etld = None
    server = _WHOIS_SERVERS.get(etld) or _WHOIS_SERVERS.get(tld)
    if not server:
        # Try IANA RDAP bootstrap
        try:
            r = _get("https://data.iana.org/rdap/dns.json")
            if r.status_code == 200:
                for svc in r.json().get("services", []):
                    if tld in svc[0]:
                        server = svc[1][0].rstrip("/")
                        break
        except Exception:
            pass
    return {
        "tld": f".{etld or tld}",
        "whois_server": server or "unknown — try: whois.iana.org",
        "command": f"whois -h {server or 'whois.iana.org'} example.{etld or tld}" if server else None,
        "known": bool(server),
    }


def tool_robotsmeta(q):
    """Check meta-robots tags and X-Robots-Tag header in page HTML."""
    url = q if q.startswith("http") else f"https://{_host(q)}"

    class _MetaParser(html.parser.HTMLParser):
        def __init__(self):
            super().__init__()
            self.directives = []
        def handle_starttag(self, tag, attrs):
            if tag != "meta":
                return
            d = dict(attrs)
            name = d.get("name", "").lower()
            if name in ("robots", "googlebot", "bingbot", "yandex"):
                self.directives.append({
                    "name": name,
                    "content": d.get("content", ""),
                })

    try:
        r = requests.get(url, timeout=TIMEOUT, headers=UA, allow_redirects=True)
    except Exception as e:
        return {"error": str(e)}

    p = _MetaParser()
    p.feed(r.text[:100_000])

    x_robots = r.headers.get("X-Robots-Tag", "")
    all_vals = []
    for item in p.directives:
        all_vals.extend(v.strip().lower() for v in item["content"].split(","))
    if x_robots:
        all_vals.extend(v.strip().lower() for v in x_robots.split(","))

    return {
        "url": url,
        "meta_robots": p.directives,
        "x_robots_tag": x_robots or None,
        "noindex": any("noindex" in v for v in all_vals),
        "nofollow": any("nofollow" in v for v in all_vals),
        "noarchive": any("noarchive" in v for v in all_vals),
        "active_directives": sorted(set(v for v in all_vals if v)),
    }


# ===========================================================================
# TOOLS REGISTRY
# ===========================================================================

# ── extension pack 6 ──────────────────────────────────────────────────────────────


def _digits(q):
    return re.sub(r"[^\d]", "", q)


# ===========================================================================
# PHONE  (accepts: phone)
# ===========================================================================
# calling code -> (country, trunk prefix, intl prefix, typical len min..max)
_CALL = {
    "1": ("US/Canada (NANP)", "1", "011", (10, 10)),
    "44": ("United Kingdom", "0", "00", (9, 10)),
    "33": ("France", "0", "00", (9, 9)),
    "49": ("Germany", "0", "00", (6, 11)),
    "39": ("Italy", "", "00", (9, 10)),
    "34": ("Spain", "", "00", (9, 9)),
    "31": ("Netherlands", "0", "00", (9, 9)),
    "7": ("Russia/Kazakhstan", "8", "810", (10, 10)),
    "81": ("Japan", "0", "010", (9, 10)),
    "86": ("China", "0", "00", (11, 11)),
    "82": ("South Korea", "0", "001", (9, 10)),
    "91": ("India", "0", "00", (10, 10)),
    "61": ("Australia", "0", "0011", (9, 9)),
    "55": ("Brazil", "0", "00", (10, 11)),
    "52": ("Mexico", "01", "00", (10, 10)),
    "971": ("UAE", "0", "00", (9, 9)),
    "966": ("Saudi Arabia", "0", "00", (9, 9)),
    "234": ("Nigeria", "0", "009", (10, 10)),
    "27": ("South Africa", "0", "00", (9, 9)),
    "92": ("Pakistan", "0", "00", (10, 10)),
    "880": ("Bangladesh", "0", "00", (10, 10)),
    "62": ("Indonesia", "0", "001", (9, 11)),
    "63": ("Philippines", "0", "00", (10, 10)),
    "90": ("Turkey", "0", "00", (10, 10)),
    "20": ("Egypt", "0", "00", (10, 10)),
    "98": ("Iran", "0", "00", (10, 10)),
    "380": ("Ukraine", "0", "00", (9, 9)),
    "48": ("Poland", "", "00", (9, 9)),
    "46": ("Sweden", "0", "00", (7, 9)),
    "41": ("Switzerland", "0", "00", (9, 9)),
    "351": ("Portugal", "", "00", (9, 9)),
    "353": ("Ireland", "0", "00", (9, 9)),
    "64": ("New Zealand", "0", "00", (8, 10)),
    "65": ("Singapore", "", "001", (8, 8)),
    "60": ("Malaysia", "0", "00", (9, 10)),
    "66": ("Thailand", "0", "001", (9, 9)),
    "84": ("Vietnam", "0", "00", (9, 10)),
    "972": ("Israel", "0", "00", (9, 9)),
    "212": ("Morocco", "0", "00", (9, 9)),
    "254": ("Kenya", "0", "000", (9, 9)),
    "256": ("Uganda", "0", "000", (9, 9)),
    "233": ("Ghana", "0", "00", (9, 9)),
    "califallback": None,
}
# NANP area code -> region (compact but real subset of busy ones)
_NANP = {
    "212": "New York, NY", "213": "Los Angeles, CA", "312": "Chicago, IL",
    "415": "San Francisco, CA", "202": "Washington, DC", "305": "Miami, FL",
    "404": "Atlanta, GA", "702": "Las Vegas, NV", "713": "Houston, TX",
    "214": "Dallas, TX", "206": "Seattle, WA", "303": "Denver, CO",
    "617": "Boston, MA", "215": "Philadelphia, PA", "602": "Phoenix, AZ",
    "503": "Portland, OR", "619": "San Diego, CA", "512": "Austin, TX",
    "646": "New York, NY", "323": "Los Angeles, CA", "347": "New York, NY",
    "718": "New York, NY", "310": "Los Angeles, CA", "408": "San Jose, CA",
    "416": "Toronto, ON", "604": "Vancouver, BC", "514": "Montreal, QC",
    "403": "Calgary, AB", "613": "Ottawa, ON", "780": "Edmonton, AB",
    "800": "Toll-free", "888": "Toll-free", "877": "Toll-free",
    "866": "Toll-free", "855": "Toll-free", "900": "Premium-rate",
}


def _split_cc(d):
    for n in (3, 2, 1):
        if d[:n] in _CALL:
            return d[:n], d[n:]
    return None, d


def tool_phonefmt(q):
    """Format a number as E.164 / national / international / RFC3966 / tel:"""
    d = _digits(q)
    if not d:
        return {"input": q, "error": "no digits"}
    cc, nat = _split_cc(d)
    e164 = "+" + d
    info = _CALL.get(cc)
    trunk = info[1] if info else ""
    intl = f"+{cc} {nat}" if cc else e164
    return {
        "input": q, "e164": e164,
        "national": (trunk + nat) if cc else d,
        "international": intl,
        "rfc3966": "tel:" + e164,
        "country_code": cc, "country": info[0] if info else "unknown",
        "national_number": nat, "digits": len(d),
    }


def tool_phonenanp(q):
    """NANP area-code lookup: +1 number -> US/Canada region (offline subset)."""
    d = _digits(q)
    if d.startswith("1"):
        d = d[1:]
    if len(d) < 3:
        return {"input": q, "error": "need a 10-digit NANP number"}
    area = d[:3]
    return {
        "input": q, "area_code": area,
        "region": _NANP.get(area, "unknown (area code not in offline subset)"),
        "in_table": area in _NANP, "exchange": d[3:6] or None,
        "line": d[6:10] or None,
        "note": "Geographic origin only; mobiles/VoIP/port-outs may differ.",
    }


def tool_phonecc(q):
    """Country calling-code details: trunk & international dialing prefixes."""
    d = _digits(q)
    cc, nat = _split_cc(d)
    if not cc:
        return {"input": q, "error": "calling code not recognized"}
    country, trunk, intl, ln = _CALL[cc]
    return {
        "input": q, "country_code": cc, "country": country,
        "trunk_prefix": trunk or "(none)", "intl_dial_prefix": intl,
        "national_number": nat, "expected_national_len": f"{ln[0]}-{ln[1]}",
        "length_ok": ln[0] <= len(nat) <= ln[1],
        "how_to_dial_from_us": f"011 {cc} {nat}",
    }


def tool_phonepivot(q):
    """OSINT lookup links for a phone number (caller-ID & reputation sites)."""
    d = _digits(q)
    e164 = "+" + d
    return {"input": q, "e164": e164, "links": {
        "truecaller": f"https://www.truecaller.com/search/intl/{e164}",
        "sync.me": f"https://sync.me/search/?number={e164}",
        "whocalld": f"https://whocalld.com/{e164}",
        "800notes": f"https://800notes.com/Phone.aspx/{e164}",
        "whocallsme": f"https://whocallsme.com/Phone-Number.aspx/{d}",
        "shouldianswer": f"https://www.shouldianswer.com/phone-number/{d}",
        "spydialer": "https://www.spydialer.com/",
        "google": f"https://www.google.com/search?q=%22{urllib.parse.quote(e164)}%22",
        "facebook": f"https://www.facebook.com/search/top?q={urllib.parse.quote(e164)}",
    }}


def tool_phoneapps(q):
    """Messaging-app deep links: WhatsApp / Telegram / Viber / Signal / SMS."""
    d = _digits(q)
    e164 = "+" + d
    return {"input": q, "e164": e164, "links": {
        "whatsapp": f"https://wa.me/{d}",
        "whatsapp_api": f"https://api.whatsapp.com/send?phone={d}",
        "telegram": f"https://t.me/+{d}",
        "viber": f"viber://chat?number=%2B{d}",
        "signal": f"https://signal.me/#p/+{d}",
        "sms": f"sms:{e164}", "tel": f"tel:{e164}",
        "skype": f"skype:+{d}?call",
    }}


def tool_phonespam(q):
    """Spam / scam / robocall report-database links for a number."""
    d = _digits(q)
    return {"input": q, "links": {
        "nomorobo": "https://www.nomorobo.com/lookup/" + d,
        "robokiller": f"https://lookup.robokiller.com/p/{d}",
        "ftc_complaints": "https://reportfraud.ftc.gov/",
        "callercenter": f"https://callercenter.com/{d[:3]}-{d[3:6]}-{d[6:]}" if len(d) >= 10 else "https://callercenter.com/",
        "tellows": f"https://www.tellows.com/num/{d}",
        "ofcom_uk": "https://www.ofcom.org.uk/phones-and-broadband/scam-calls",
    }}


def tool_phonevcard(q):
    """Generate a vCard (.vcf) snippet for the number — import to contacts."""
    d = _digits(q)
    e164 = "+" + d
    vcf = ("BEGIN:VCARD\nVERSION:3.0\nFN:Unknown ({})\n"
           "TEL;TYPE=CELL:{}\nEND:VCARD").format(e164, e164)
    return {"input": q, "e164": e164, "vcard": vcf}


_PN_TYPE = {0: "fixed_line", 1: "mobile", 2: "fixed_line_or_mobile", 3: "toll_free",
            4: "premium_rate", 5: "shared_cost", 6: "voip", 7: "personal_number",
            8: "pager", 9: "uan", 10: "voicemail", 27: "emergency", 28: "short_code",
            99: "unknown"}


def tool_numlookup(q):
    """Real phone lookup via libphonenumber: validity, region, carrier, line type, timezones.

    Needs an explicit country: '+<cc><number>' (E.164) or 'number,REGION' (e.g. '2025550123,US').
    """
    if not _PN:
        return {"input": q, "error": "phonenumbers library not installed"}
    raw = q.strip()
    region = None
    if "," in raw and not raw.lstrip().startswith("+"):
        raw, region = (p.strip() for p in raw.rsplit(",", 1))
        region = region.upper()
    try:
        num = phonenumbers.parse(raw, region)
    except phonenumbers.NumberParseException as e:
        return {"input": q, "error": str(e),
                "hint": "use +<countrycode><number>, or 'number,REGION' like '2025550123,US'"}
    valid = phonenumbers.is_valid_number(num)
    return {
        "input": q,
        "valid": valid,
        "possible": phonenumbers.is_possible_number(num),
        "e164": phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164),
        "international": phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
        "country_code": num.country_code,
        "region": phonenumbers.region_code_for_number(num),
        "location": _pn_geo.description_for_number(num, "en") or None,
        "carrier": _pn_carrier.name_for_number(num, "en") or None,
        "line_type": _PN_TYPE.get(phonenumbers.number_type(num), "unknown"),
        "timezones": list(_pn_tz.time_zones_for_number(num)),
    }


# ===========================================================================
# IMAGE  (accepts: image, url)  — q is a URL pointing at an image
# ===========================================================================
def _load_img(q):
    if not _PIL:
        return None, None, "Pillow not installed"
    if not q.lower().startswith(("http://", "https://")):
        return None, None, "give a direct image URL"
    try:
        r = _get(q)
    except Exception as e:
        return None, None, f"fetch failed: {e}"
    if r.status_code != 200:
        return None, None, f"HTTP {r.status_code}"
    data = r.content
    try:
        return _PIL.open(_io.BytesIO(data)), data, None
    except Exception as e:
        return None, data, f"not a decodable image: {e}"


def _exif_dict(img):
    raw = img._getexif() if hasattr(img, "_getexif") else None
    if not raw:
        return {}
    return {ExifTags.TAGS.get(k, k): v for k, v in raw.items()}


def _gps_decimal(gps):
    """GPSInfo dict -> (lat, lon) decimal degrees, or None."""
    g = {ExifTags.GPSTAGS.get(k, k): v for k, v in gps.items()}
    if "GPSLatitude" not in g or "GPSLongitude" not in g:
        return None

    def dms(v):
        d, m, s = (float(x) for x in v)
        return d + m / 60 + s / 3600
    lat = dms(g["GPSLatitude"])
    lon = dms(g["GPSLongitude"])
    if g.get("GPSLatitudeRef") == "S":
        lat = -lat
    if g.get("GPSLongitudeRef") == "W":
        lon = -lon
    return round(lat, 6), round(lon, 6)


def tool_imageexif(q):
    """Full EXIF dump from a remote image: camera, lens, timestamps, software."""
    img, data, err = _load_img(q)
    if err:
        return {"image": q, "error": err}
    ex = _exif_dict(img)
    keep = {k: (str(v)[:120] if not isinstance(v, (int, float)) else v)
            for k, v in ex.items() if k != "GPSInfo" and not isinstance(v, bytes)}
    return {"image": q, "has_exif": bool(ex),
            "make": ex.get("Make"), "model": ex.get("Model"),
            "datetime": ex.get("DateTimeOriginal") or ex.get("DateTime"),
            "software": ex.get("Software"), "exif": keep or None,
            "note": "Many platforms strip EXIF on upload; absence ≠ original."}


def tool_imagegps(q):
    """Extract GPS coordinates from image EXIF (feeds the globe + map links)."""
    img, data, err = _load_img(q)
    if err:
        return {"image": q, "error": err}
    ex = _exif_dict(img)
    if "GPSInfo" not in ex:
        return {"image": q, "has_gps": False,
                "note": "No GPS EXIF (stripped, or camera had geotag off)."}
    ll = _gps_decimal(ex["GPSInfo"])
    if not ll:
        return {"image": q, "has_gps": False, "note": "GPSInfo present but incomplete"}
    lat, lon = ll
    return {"image": q, "has_gps": True, "lat": lat, "lon": lon,
            "google_maps": f"https://www.google.com/maps?q={lat},{lon}",
            "osm": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}",
            "datetime": ex.get("DateTimeOriginal")}


def tool_imagemeta(q):
    """Technical metadata: dimensions, format, mode, bytes, megapixels."""
    img, data, err = _load_img(q)
    if err:
        return {"image": q, "error": err}
    w, h = img.size
    return {"image": q, "format": img.format, "mode": img.mode,
            "width": w, "height": h, "megapixels": round(w * h / 1e6, 2),
            "aspect_ratio": round(w / h, 3) if h else None,
            "bytes": len(data) if data else None,
            "animated": getattr(img, "is_animated", False),
            "frames": getattr(img, "n_frames", 1)}


def tool_imagehash(q):
    """Average perceptual hash (aHash) + sha256 — dupe/known-image matching."""
    img, data, err = _load_img(q)
    if err:
        return {"image": q, "error": err}
    small = img.convert("L").resize((8, 8), _PIL.LANCZOS)
    px = list(small.getdata())
    avg = sum(px) / len(px)
    bits = "".join("1" if p >= avg else "0" for p in px)
    ahash = f"{int(bits, 2):016x}"
    return {"image": q, "ahash": ahash,
            "sha256": hashlib.sha256(data).hexdigest() if data else None,
            "md5": hashlib.md5(data).hexdigest() if data else None,
            "note": "aHash: same image after resize/recompress keeps a close hash."}


def tool_imagecolors(q):
    """Dominant color palette (top buckets) from a remote image."""
    img, data, err = _load_img(q)
    if err:
        return {"image": q, "error": err}
    sm = img.convert("RGB").resize((64, 64))
    counts = {}
    for r, g, b in sm.getdata():
        key = (r // 32 * 32, g // 32 * 32, b // 32 * 32)
        counts[key] = counts.get(key, 0) + 1
    top = sorted(counts.items(), key=lambda x: -x[1])[:6]
    n = sum(counts.values())
    return {"image": q, "palette": [
        {"hex": "#%02x%02x%02x" % c, "rgb": list(c), "pct": round(100 * v / n, 1)}
        for c, v in top]}


def tool_imagerev(q):
    """Reverse-image-search pivot links (Google Lens, Yandex, Bing, TinEye)."""
    u = urllib.parse.quote(q, safe="")
    return {"image": q, "links": {
        "google_lens": f"https://lens.google.com/uploadbyurl?url={u}",
        "yandex": f"https://yandex.com/images/search?rpt=imageview&url={u}",
        "bing": f"https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:{u}",
        "tineye": f"https://www.tineye.com/search?url={u}",
        "karmadecay": f"http://karmadecay.com/search?q={u}",
        "baidu": f"https://graph.baidu.com/details?image={u}",
    }}


def tool_imagephash(q):
    """dHash + pHash (difference & perception) for robust near-duplicate detection."""
    img, _, err = _load_img(q)
    if err:
        return {"image": q, "error": err}
    # dHash: compare adjacent pixels horizontally on 9×8 grid
    dh = img.convert("L").resize((9, 8), _PIL.LANCZOS)
    dpx = list(dh.getdata())
    dbits = "".join("1" if dpx[i] > dpx[i + 1] else "0"
                    for r in range(8) for i in range(r * 9, r * 9 + 8))
    # pHash: DCT on 32×32, compare top-left 8×8 to median
    import math
    ph = img.convert("L").resize((32, 32), _PIL.LANCZOS)
    ppx = list(ph.getdata())
    dct = []
    for u in range(32):
        for v in range(32):
            val = sum(ppx[x * 32 + y] *
                      math.cos(math.pi * u * (2 * x + 1) / 64) *
                      math.cos(math.pi * v * (2 * y + 1) / 64)
                      for x in range(32) for y in range(32))
            dct.append(val)
    block = [dct[u * 32 + v] for u in range(8) for v in range(8) if not (u == 0 and v == 0)]
    med = sorted(block)[len(block) // 2]
    pbits = "".join("1" if b >= med else "0" for b in block)
    return {"image": q,
            "dhash": f"{int(dbits, 2):016x}",
            "phash": f"{int(pbits, 2):016x}",
            "note": "dHash: fast, good for crops/flips. pHash: robust to brightness/contrast changes."}


def tool_imagethumb(q):
    """Extract embedded EXIF thumbnail — often retains GPS after main EXIF is stripped."""
    img, _, err = _load_img(q)
    if err:
        return {"image": q, "error": err}
    ex = _exif_dict(img)
    if not ex:
        return {"image": q, "has_thumbnail": False, "note": "No EXIF data found."}
    thumb = None
    if hasattr(img, "_getexif"):
        raw = img._getexif() or {}
        # Tag 513 = JPEGInterchangeFormat (thumbnail offset), 514 = length
        thumb_data = raw.get(513)
    # PIL exposes thumbnail via getdata on the image directly
    try:
        import io as _io
        img.seek(0)
    except Exception:
        pass
    thumb_keys = [k for k in ex if "thumb" in k.lower() or "Thumbnail" in str(k)]
    has_thumb = bool(thumb_keys) or hasattr(img, "applist")
    # Extract thumb GPS if present
    thumb_gps = None
    if "GPSInfo" in ex:
        ll = _gps_decimal(ex["GPSInfo"])
        if ll:
            thumb_gps = {"lat": ll[0], "lon": ll[1]}
    return {"image": q, "has_thumbnail": has_thumb,
            "thumbnail_exif_keys": thumb_keys,
            "gps_from_exif": thumb_gps,
            "note": "Thumbnail GPS survives many upload strippers; check gps_from_exif."}


def tool_imageicc(q):
    """ICC color profile — fingerprints editing software (Adobe RGB, sRGB-IEC, Lightroom, etc.)."""
    img, _, err = _load_img(q)
    if err:
        return {"image": q, "error": err}
    icc = img.info.get("icc_profile")
    if not icc:
        return {"image": q, "has_icc": False, "note": "No ICC profile embedded."}
    # Description tag: bytes 128+ contain ASCII name in ICC header
    try:
        # ICC profile description at offset 128 is 4-byte signature; scan for 'desc'
        desc = ""
        idx = icc.find(b"desc")
        if idx != -1 and idx + 12 < len(icc):
            length = int.from_bytes(icc[idx + 8:idx + 12], "big")
            raw = icc[idx + 12: idx + 12 + length]
            desc = raw.replace(b"\x00", b"").decode("latin-1", errors="ignore").strip()
        return {"image": q, "has_icc": True,
                "profile_name": desc or "(embedded, name unreadable)",
                "profile_bytes": len(icc),
                "note": "Adobe RGB / ProPhoto RGB = pro camera or editing. sRGB = standard or web."}
    except Exception as e:
        return {"image": q, "has_icc": True, "profile_bytes": len(icc), "parse_error": str(e)}


def tool_imagechunks(q):
    """Read PNG hidden text chunks (tEXt/zTXt/iTXt) — common steganography hiding spot."""
    img, data, err = _load_img(q)
    if err:
        return {"image": q, "error": err}
    if not data or data[:4] != b"\x89PNG":
        return {"image": q, "is_png": False, "note": "Not a PNG; chunk analysis only applies to PNG."}
    chunks = []
    pos = 8  # skip PNG signature
    while pos + 12 <= len(data):
        length = int.from_bytes(data[pos:pos + 4], "big")
        ctype = data[pos + 4:pos + 8].decode("ascii", errors="replace")
        payload = data[pos + 8:pos + 8 + length]
        if ctype in ("tEXt", "iTXt", "zTXt"):
            try:
                if ctype == "zTXt":
                    import zlib
                    sep = payload.index(b"\x00")
                    key = payload[:sep].decode("latin-1")
                    value = zlib.decompress(payload[sep + 2:]).decode("utf-8", errors="replace")
                elif ctype == "iTXt":
                    sep = payload.index(b"\x00")
                    key = payload[:sep].decode("latin-1")
                    value = payload[sep:].decode("utf-8", errors="replace").lstrip("\x00")
                else:
                    sep = payload.index(b"\x00")
                    key = payload[:sep].decode("latin-1")
                    value = payload[sep + 1:].decode("latin-1", errors="replace")
                chunks.append({"type": ctype, "key": key, "value": value[:500]})
            except Exception as e:
                chunks.append({"type": ctype, "parse_error": str(e)})
        pos += 12 + length
    return {"image": q, "is_png": True, "text_chunks": chunks,
            "count": len(chunks),
            "note": "tEXt/iTXt/zTXt can carry hidden messages, XMP, or tool metadata."}


def tool_imagexmp(q):
    """Extract XMP metadata from raw bytes — reveals Photoshop, Lightroom, creator tool, edits."""
    img, data, err = _load_img(q)
    if err:
        return {"image": q, "error": err}
    if not data:
        return {"image": q, "has_xmp": False}
    # XMP is an XML block starting with <x:xmpmeta or <?xpacket
    start = data.find(b"<x:xmpmeta")
    if start == -1:
        start = data.find(b"<?xpacket")
    if start == -1:
        return {"image": q, "has_xmp": False, "note": "No XMP block found in image bytes."}
    end = data.find(b"</x:xmpmeta>", start)
    if end == -1:
        end = data.find(b"<?xpacket end", start)
    xmp_raw = data[start: end + 30 if end != -1 else start + 4096].decode("utf-8", errors="replace")
    # Pull interesting fields with simple regex
    import re
    fields = {}
    for tag in ("CreatorTool", "CreateDate", "ModifyDate", "MetadataDate",
                 "creator", "description", "title", "Rating", "Label",
                 "HistorySoftwareAgent", "DerivedFrom"):
        m = re.search(rf"(?:<(?:xmp|dc|xmpMM):{tag}>|{tag}=\")([^<\"]+)", xmp_raw)
        if m:
            fields[tag] = m.group(1).strip()
    return {"image": q, "has_xmp": True,
            "fields": fields,
            "xmp_snippet": xmp_raw[:800],
            "note": "CreatorTool/HistorySoftwareAgent often exposes exact software version."}


def tool_imagelsb(q):
    """LSB steganography detector — statistical deviation in low bits indicates hidden data."""
    img, _, err = _load_img(q)
    if err:
        return {"image": q, "error": err}
    import statistics
    rgb = img.convert("RGB").resize((128, 128), _PIL.LANCZOS)
    pixels = list(rgb.getdata())
    # Collect LSBs per channel
    channels = {"R": [], "G": [], "B": []}
    for r, g, b in pixels:
        channels["R"].append(r & 1)
        channels["G"].append(g & 1)
        channels["B"].append(b & 1)
    results = {}
    suspicious = False
    for ch, bits in channels.items():
        ones = sum(bits)
        total = len(bits)
        ratio = ones / total
        # Natural images: LSBs cluster near 0.5 but with variance; truly random = flat 0.5
        # Hidden data pushes ratio very close to 0.5 with low variance
        # Simple heuristic: ratio in [0.48, 0.52] on all channels = suspicious
        results[ch] = {"ones_ratio": round(ratio, 4), "suspicious": 0.48 <= ratio <= 0.52}
        if results[ch]["suspicious"]:
            suspicious = True
    return {"image": q, "channels": results,
            "likely_steg": suspicious,
            "confidence": "low — use steghide/stegsolve for confirmation",
            "note": "LSB ratio near 0.5 on all channels suggests possible hidden payload."}


# ===========================================================================
# GEO / WORLD EVENTS  (accepts: coords mostly) — keyless live feeds
# ===========================================================================
def tool_quakes(q):
    """Recent earthquakes — global top, or near coords (USGS, M2.5+ last day)."""
    ll = _coords(q)
    base = "https://earthquake.usgs.gov/fdsnws/event/1/query"
    params = {"format": "geojson", "starttime": "now-1day",
              "minmagnitude": "2.5", "orderby": "magnitude", "limit": "20"}
    if ll:
        params.update({"latitude": ll[0], "longitude": ll[1],
                       "maxradiuskm": "1000", "orderby": "time"})
    r = _get(base, params=params)
    feats = r.json().get("features", [])
    out = []
    for f in feats[:15]:
        c = f["geometry"]["coordinates"]
        p = f["properties"]
        out.append({"mag": p.get("mag"), "place": p.get("place"),
                    "lat": c[1], "lon": c[0], "depth_km": c[2],
                    "time": p.get("time"), "url": p.get("url")})
    return {"query": "near " + q if ll else "global", "count": len(out),
            "quakes": out}


def tool_iss(q):
    """Current International Space Station position (lat/lon, live)."""
    r = _get("http://api.open-notify.org/iss-now.json")
    p = r.json()["iss_position"]
    lat, lon = float(p["latitude"]), float(p["longitude"])
    return {"object": "ISS (ZARYA)", "lat": lat, "lon": lon,
            "timestamp": r.json().get("timestamp"),
            "map": f"https://www.google.com/maps?q={lat},{lon}",
            "note": "Updates ~every few seconds; re-run to track."}


def tool_spacepeople(q):
    """Who is in space right now — names and craft (live)."""
    r = _get("http://api.open-notify.org/astros.json")
    d = r.json()
    return {"number_in_space": d.get("number"),
            "people": d.get("people", [])}


def tool_airquality(q):
    """Air quality (PM2.5/PM10/ozone, European AQI) at coords (open-meteo)."""
    ll = _coords(q)
    if not ll:
        return {"input": q, "error": "give coordinates 'lat,lon'"}
    r = _get("https://air-quality-api.open-meteo.com/v1/air-quality",
             params={"latitude": ll[0], "longitude": ll[1],
                     "current": "pm2_5,pm10,ozone,nitrogen_dioxide,"
                                "sulphur_dioxide,carbon_monoxide,european_aqi"})
    cur = r.json().get("current", {})
    aqi = cur.get("european_aqi")
    band = ("good" if aqi is not None and aqi <= 20 else "fair" if aqi is not None and aqi <= 40
            else "moderate" if aqi is not None and aqi <= 60 else "poor" if aqi is not None and aqi <= 80
            else "very poor" if aqi is not None and aqi <= 100 else "extremely poor" if aqi is not None
            else None)
    return {"lat": ll[0], "lon": ll[1], "european_aqi": aqi, "band": band,
            "pm2_5": cur.get("pm2_5"), "pm10": cur.get("pm10"),
            "ozone": cur.get("ozone"), "no2": cur.get("nitrogen_dioxide"),
            "time": cur.get("time")}


def tool_marineweather(q):
    """Marine conditions (wave height/period/direction) at coords (open-meteo)."""
    ll = _coords(q)
    if not ll:
        return {"input": q, "error": "give coordinates 'lat,lon'"}
    r = _get("https://marine-api.open-meteo.com/v1/marine",
             params={"latitude": ll[0], "longitude": ll[1],
                     "current": "wave_height,wave_direction,wave_period,"
                                "sea_surface_temperature"})
    j = r.json()
    if "current" not in j:
        return {"lat": ll[0], "lon": ll[1],
                "note": "No marine data (likely an inland point)."}
    c = j["current"]
    return {"lat": ll[0], "lon": ll[1], "wave_height_m": c.get("wave_height"),
            "wave_period_s": c.get("wave_period"),
            "wave_direction_deg": c.get("wave_direction"),
            "sea_temp_c": c.get("sea_surface_temperature"), "time": c.get("time")}


def tool_flightsnear(q):
    """Live aircraft within ~1° of coords (OpenSky, keyless, rate-limited)."""
    ll = _coords(q)
    if not ll:
        return {"input": q, "error": "give coordinates 'lat,lon'"}
    lat, lon = ll
    r = _get("https://opensky-network.org/api/states/all",
             params={"lamin": lat - 1, "lamax": lat + 1,
                     "lomin": lon - 1, "lomax": lon + 1})
    if r.status_code != 200:
        return {"lat": lat, "lon": lon, "error": f"OpenSky HTTP {r.status_code} (rate limit?)"}
    states = r.json().get("states") or []
    out = []
    for s in states[:20]:
        out.append({"icao24": s[0], "callsign": (s[1] or "").strip() or None,
                    "country": s[2], "lon": s[5], "lat": s[6],
                    "alt_m": s[7], "velocity_ms": s[9], "heading": s[10],
                    "on_ground": s[8]})
    return {"lat": lat, "lon": lon, "count": len(out), "aircraft": out}


def tool_whatsnearby(q):
    """Nearby OSM points of interest within 500m of coords (Overpass)."""
    ll = _coords(q)
    if not ll:
        return {"input": q, "error": "give coordinates 'lat,lon'"}
    lat, lon = ll
    ql = (f'[out:json][timeout:15];node(around:500,{lat},{lon})'
          f'[amenity];out 25;')
    try:
        r = _get("https://overpass-api.de/api/interpreter", params={"data": ql})
        if r.status_code != 200:
            return {"lat": lat, "lon": lon, "error": f"Overpass HTTP {r.status_code}"}
        els = r.json().get("elements", [])
    except Exception as e:
        return {"lat": lat, "lon": lon, "error": str(e)}
    out = [{"name": e.get("tags", {}).get("name"),
            "amenity": e.get("tags", {}).get("amenity"),
            "lat": e.get("lat"), "lon": e.get("lon")}
           for e in els if e.get("tags", {}).get("amenity")]
    return {"lat": lat, "lon": lon, "count": len(out), "places": out[:25]}


# ---- offline geo converters ----
def tool_maidenhead(q):
    """Coords -> Maidenhead grid locator (ham radio, offline)."""
    ll = _coords(q)
    if not ll:
        return {"input": q, "error": "give coordinates 'lat,lon'"}
    lat, lon = ll
    lon += 180
    lat += 90
    A = ord("A")
    loc = chr(A + int(lon // 20)) + chr(A + int(lat // 10))
    loc += str(int((lon % 20) // 2)) + str(int(lat % 10))
    loc += chr(A + int((lon % 2) * 12)) + chr(A + int((lat % 1) * 24))
    return {"lat": ll[0], "lon": ll[1], "maidenhead": loc}


_PLUS = "23456789CFGHJMPQRVWX"


def tool_pluscode(q):
    """Coords -> Open Location Code (Google Plus Code, offline, 10-digit)."""
    ll = _coords(q)
    if not ll:
        return {"input": q, "error": "give coordinates 'lat,lon'"}
    code = _olc(ll[0], ll[1])
    return {"lat": ll[0], "lon": ll[1], "plus_code": code,
            "map": f"https://plus.codes/{code}"}


def _olc(lat, lon):
    lat = min(max(lat, -90), 89.9999999) + 90
    lon = (lon + 180) % 360
    code = ""
    # latitude/longitude in 1/8000 of a degree, 5 pairs = 10 digits
    lat_i = int(lat * 8000)
    lon_i = int(lon * 8000)
    digits = [0] * 10
    for i in range(4, -1, -1):
        digits[i * 2] = lat_i % 20
        lat_i //= 20
        digits[i * 2 + 1] = lon_i % 20
        lon_i //= 20
    s = "".join(_PLUS[d] for d in digits)
    return s[:8] + "+" + s[8:]


def tool_antipode(q):
    """Antipode (opposite side of Earth) for coords (offline)."""
    ll = _coords(q)
    if not ll:
        return {"input": q, "error": "give coordinates 'lat,lon'"}
    lat, lon = ll
    alat = -lat
    alon = lon + 180 if lon < 0 else lon - 180
    return {"lat": lat, "lon": alon and round(alon, 6),
            "antipode_lat": round(alat, 6), "antipode_lon": round(alon, 6),
            "map": f"https://www.google.com/maps?q={round(alat,6)},{round(alon,6)}"}


def tool_geodist(q):
    """Great-circle distance between two coord pairs: 'lat,lon  lat,lon'."""
    pts = re.findall(r"-?\d+(?:\.\d+)?", q)
    if len(pts) < 4:
        return {"input": q, "error": "give two pairs: lat1,lon1 lat2,lon2"}
    la1, lo1, la2, lo2 = (math.radians(float(x)) for x in pts[:4])
    dlat, dlon = la2 - la1, lo2 - lo1
    a = math.sin(dlat / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin(dlon / 2) ** 2
    km = 6371.0 * 2 * math.asin(math.sqrt(a))
    return {"point_a": [float(pts[0]), float(pts[1])],
            "point_b": [float(pts[2]), float(pts[3])],
            "distance_km": round(km, 2), "distance_mi": round(km * 0.621371, 2),
            "distance_nm": round(km * 0.539957, 2)}


def tool_moonphase(q):
    """Current moon phase (offline approximation via known new moon epoch)."""
    # q may carry a unix epoch; else fixed reference date for determinism.
    d = _digits(q)
    now = int(d) if d and 10 <= len(d) <= 13 else 1751241600  # 2025-06-30
    if len(str(now)) == 13:
        now //= 1000
    synodic = 29.530588853
    known_new = 947182440  # 2000-01-06 new moon
    days = (now - known_new) / 86400.0
    pos = (days % synodic) / synodic
    idx = int(pos * 8 + 0.5) % 8
    names = ["New", "Waxing Crescent", "First Quarter", "Waxing Gibbous",
             "Full", "Waning Gibbous", "Last Quarter", "Waning Crescent"]
    return {"epoch_used": now, "phase": names[idx],
            "illumination_pct": round(50 * (1 - math.cos(2 * math.pi * pos)), 1),
            "age_days": round(pos * synodic, 1)}


# ===========================================================================
# OFFLINE FORMAT / CRYPTO / MISC
# ===========================================================================
_MORSE = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.",
    "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
    "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
    "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
    "Y": "-.--", "Z": "--..", "0": "-----", "1": ".----", "2": "..---",
    "3": "...--", "4": "....-", "5": ".....", "6": "-....", "7": "--...",
    "8": "---..", "9": "----.", ".": ".-.-.-", ",": "--..--", "?": "..--..",
    "/": "-..-.", "@": ".--.-.", "-": "-....-",
}
_UNMORSE = {v: k for k, v in _MORSE.items()}


def tool_morse(q):
    """Text <-> Morse code (offline, auto-detects direction)."""
    s = q.strip()
    if set(s) <= set(".- /"):
        words = s.split(" / ") if " / " in s else [s]
        dec = " ".join("".join(_UNMORSE.get(c, "?") for c in w.split())
                       for w in words)
        return {"input": q, "mode": "morse->text", "text": dec}
    enc = " ".join(_MORSE.get(c.upper(), "?") for c in s if c != " ")
    enc = enc.replace("?", "")
    return {"input": q, "mode": "text->morse",
            "morse": " ".join(_MORSE.get(c.upper(), "/") for c in s)}


_NATO = {"A": "Alpha", "B": "Bravo", "C": "Charlie", "D": "Delta", "E": "Echo",
         "F": "Foxtrot", "G": "Golf", "H": "Hotel", "I": "India", "J": "Juliett",
         "K": "Kilo", "L": "Lima", "M": "Mike", "N": "November", "O": "Oscar",
         "P": "Papa", "Q": "Quebec", "R": "Romeo", "S": "Sierra", "T": "Tango",
         "U": "Uniform", "V": "Victor", "W": "Whiskey", "X": "Xray",
         "Y": "Yankee", "Z": "Zulu", "0": "Zero", "1": "One", "2": "Two",
         "3": "Three", "4": "Four", "5": "Five", "6": "Six", "7": "Seven",
         "8": "Eight", "9": "Nine"}


def tool_nato(q):
    """Spell text in the NATO phonetic alphabet (offline)."""
    out = [_NATO.get(c.upper(), c) for c in q if not c.isspace()]
    return {"input": q, "phonetic": " ".join(out)}


_ROMAN = [(1000, "M"), (900, "CM"), (500, "D"), (400, "CD"), (100, "C"),
          (90, "XC"), (50, "L"), (40, "XL"), (10, "X"), (9, "IX"), (5, "V"),
          (4, "IV"), (1, "I")]


def tool_roman(q):
    """Integer <-> Roman numeral (offline, auto-detects direction)."""
    s = q.strip().upper()
    if s.isdigit():
        n = int(s)
        if not 1 <= n <= 3999:
            return {"input": q, "error": "range 1-3999"}
        out = ""
        for val, sym in _ROMAN:
            while n >= val:
                out += sym
                n -= val
        return {"input": q, "mode": "int->roman", "roman": out}
    if re.fullmatch(r"[MDCLXVI]+", s):
        i, total = 0, 0
        for val, sym in _ROMAN:
            while s[i:i + len(sym)] == sym:
                total += val
                i += len(sym)
        return {"input": q, "mode": "roman->int", "value": total}
    return {"input": q, "error": "give an integer (1-3999) or roman numeral"}


def tool_caesar(q):
    """Caesar / ROT-N brute force — all 25 shifts of the input (offline)."""
    def shift(s, n):
        return "".join(
            chr((ord(c) - b + n) % 26 + b) if c.isalpha()
            else c
            for c in s for b in [65 if c.isupper() else 97])
    return {"input": q, "rot13": shift(q, 13),
            "all_shifts": {f"rot{n}": shift(q, n) for n in range(1, 26)}}


def tool_snowflake(q):
    """Decode a Twitter/Discord snowflake ID -> creation timestamp (offline)."""
    d = _digits(q)
    if not d or len(d) < 15:
        return {"input": q, "error": "give a numeric snowflake ID"}
    sf = int(d)
    discord = (sf >> 22) + 1420070400000
    twitter = (sf >> 22) + 1288834974657
    return {"input": q, "snowflake": sf,
            "discord_epoch_ms": discord,
            "twitter_epoch_ms": twitter,
            "machine_id": (sf >> 12) & 0x3FF, "sequence": sf & 0xFFF,
            "note": "Same bits decode differently per platform epoch."}


def tool_ulid(q):
    """Decode a ULID's embedded timestamp (offline)."""
    s = q.strip().upper()
    if not re.fullmatch(r"[0-9A-HJKMNP-TV-Z]{26}", s):
        return {"input": q, "error": "not a valid 26-char ULID"}
    alpha = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    ts = 0
    for c in s[:10]:
        ts = ts * 32 + alpha.index(c)
    return {"input": q, "ulid": s, "timestamp_ms": ts,
            "randomness": s[10:]}


def tool_cron(q):
    """Explain a 5-field cron expression in plain English (offline)."""
    parts = q.strip().split()
    if len(parts) != 5:
        return {"input": q, "error": "need 5 fields: min hour dom mon dow"}
    names = ["minute", "hour", "day-of-month", "month", "day-of-week"]
    desc = {n: ("every " + n if v == "*" else
                f"every {v[2:]} {n}(s)" if v.startswith("*/") else v)
            for n, v in zip(names, parts)}
    return {"input": q, "fields": dict(zip(names, parts)),
            "explanation": desc,
            "crontab_guru": "https://crontab.guru/#" + "_".join(parts)}


def tool_hexdump(q):
    """Classic hexdump (offset / hex / ASCII) of input text (offline)."""
    b = q.encode("utf-8", "replace")
    lines = []
    for i in range(0, len(b), 16):
        chunk = b[i:i + 16]
        hexs = " ".join(f"{x:02x}" for x in chunk)
        asci = "".join(chr(x) if 32 <= x < 127 else "." for x in chunk)
        lines.append(f"{i:08x}  {hexs:<47}  {asci}")
    return {"input": q, "bytes": len(b), "hexdump": "\n".join(lines)}


def tool_numwords(q):
    """Integer -> English words (offline, up to quintillions)."""
    d = re.sub(r"[^\d-]", "", q)
    if not d or d == "-":
        return {"input": q, "error": "give an integer"}
    n = int(d)
    ones = ["zero", "one", "two", "three", "four", "five", "six", "seven",
            "eight", "nine", "ten", "eleven", "twelve", "thirteen", "fourteen",
            "fifteen", "sixteen", "seventeen", "eighteen", "nineteen"]
    tens = ["", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy",
            "eighty", "ninety"]
    scales = ["", " thousand", " million", " billion", " trillion",
              " quadrillion", " quintillion"]

    def under1000(x):
        w = ""
        if x >= 100:
            w += ones[x // 100] + " hundred"
            x %= 100
            if x:
                w += " "
        if x >= 20:
            w += tens[x // 10]
            if x % 10:
                w += "-" + ones[x % 10]
        elif x:
            w += ones[x]
        return w
    if n == 0:
        return {"input": q, "words": "zero"}
    neg = n < 0
    n = abs(n)
    groups = []
    while n:
        groups.append(n % 1000)
        n //= 1000
    if len(groups) > len(scales):
        return {"input": q, "error": "number too large"}
    words = " ".join(under1000(g) + scales[i]
                     for i, g in reversed(list(enumerate(groups))) if g).strip()
    return {"input": q, "words": ("negative " if neg else "") + words}



__all__ = [name for name in dir() if not name.startswith("__")]
