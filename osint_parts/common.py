"""Shared imports, HTTP session and helpers for TEAM INTEL tools.

TEAM INTEL by AKAZATEC. Based on OSINT Terminal by Rojan Sapkota
(MIT License; see LICENSE). Split into modules so each file stays
small and readable; tool order and behaviour are unchanged.
"""

import base64
import base64 as b64
import binascii
import concurrent.futures as cf
import datetime
import hashlib
import html
import html.parser
import ipaddress
import json as _json
import json as _j
import math
import mimetypes
import quopri
import re
import socket
import string
import struct
import time
import ssl
import unicodedata
import urllib.parse
import xml.etree.ElementTree as ET
import zlib

import requests
from requests.adapters import HTTPAdapter

try:
    import urllib3
    from urllib3.util.ssl_ import create_urllib3_context

    class _TLSAdapter(HTTPAdapter):
        """Lower the SSL security level to work around SSLEOFError on Cloudflare
        and other renegotiating hosts (notably with Windows OpenSSL builds)."""
        def init_poolmanager(self, *a, **kw):
            ctx = create_urllib3_context()
            ctx.options |= ssl.OP_NO_SSLv2 | ssl.OP_NO_SSLv3
            try:
                ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
            except ssl.SSLError:
                pass
            kw["ssl_context"] = ctx
            super().init_poolmanager(*a, **kw)

    _SESSION = requests.Session()
    _SESSION.mount("https://", _TLSAdapter())
    _SESSION.mount("http://", _TLSAdapter())
except Exception:
    _SESSION = requests.Session()

import secrets
from urllib.parse import quote

try:
    import phonenumbers
    import phonenumbers.geocoder as _pn_geo
    import phonenumbers.carrier as _pn_carrier
    import phonenumbers.timezone as _pn_tz
    _PN = phonenumbers
except ImportError:
    _PN = None

try:
    from PIL import Image as _PILImage
    import io as _io
    _PIL = _PILImage
except ImportError:
    _PIL = None

UA = {"User-Agent": "Mozilla/5.0 (compatible; OSINT-Terminal/1.0; research)"}
TIMEOUT = 8


def _get(url, **kw):
    kw.setdefault("timeout", TIMEOUT)
    h = dict(UA)
    h.update(kw.pop("headers", {}))
    return _SESSION.get(url, headers=h, **kw)


def _post(url, **kw):
    kw.setdefault("timeout", TIMEOUT)
    h = dict(UA)
    h.update(kw.pop("headers", {}))
    return _SESSION.post(url, headers=h, **kw)


def _host(q):
    """Normalize a domain/url indicator down to a bare hostname."""
    q = q.strip()
    if "://" in q:
        q = urllib.parse.urlparse(q).netloc
    return q.split("/")[0].split("@")[-1].split(":")[0]


def _base(q):
    """https base URL for a domain/url indicator."""
    q = q.strip()
    if q.startswith("http://") or q.startswith("https://"):
        p = urllib.parse.urlparse(q)
        return f"{p.scheme}://{p.netloc}"
    return "https://" + _host(q)


def _crtsh(params, retries=4):
    """Fetch crt.sh JSON, retrying its intermittent empty/HTML 200 bodies.

    crt.sh intermittently returns a blank body or an HTML error page with
    HTTP 200, so r.json() throws. Retry a few times with linear backoff before
    giving up; the endpoint itself is simply flaky.
    """
    last = None
    for i in range(retries):
        try:
            r = _get("https://crt.sh/", params={**params, "output": "json"}, timeout=25)
            if r.status_code == 200 and r.text.strip():
                return r.json()  # may still raise if body isn't JSON -> retry
            last = f"HTTP {r.status_code}, {len(r.text)} bytes"
        except Exception as e:
            last = f"{type(e).__name__}: {e}"
        time.sleep(1.5 * (i + 1))
    raise RuntimeError(f"crt.sh unreachable after {retries} tries ({last})")

__all__ = [name for name in dir() if not name.startswith("__")]
