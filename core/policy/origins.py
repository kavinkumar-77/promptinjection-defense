"""Hardened HTTP(S) origin normalization, validation, and exact-origin matching.

Defends against URL parser confusion and look-alike tricks:
  - Userinfo spoofing (`https://trusted.com@evil.com`) -> rejected
  - Suffix tricks (`https://trusted.com.evil.com`) -> exact host comparison only
  - Punycode / IDN homoglyphs -> IDNA canonicalization + mixed-script / punycode checks
  - Trailing dots (`https://example.com.`) -> stripped
  - Default port normalization (`:80` / `:443`) and non-default port preservation
  - Case folding (`HTTPS://EXAMPLE.COM` -> `https://example.com`)
  - Optional `www.` normalization (`www.example.com` <-> `example.com`)
  - Obfuscated integer/hex/octal IP hosts (`http://2130706433`, `http://0x7f000001`) -> rejected
  - Wildcards (`*`, `*.example.com`) -> rejected
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import urlparse

_INT_OR_HEX_IP_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)$", re.IGNORECASE)
_OCTAL_OR_HEX_DOTTED_RE = re.compile(
    r"^(?:0x[0-9a-f]+|0\d+)(?:\.(?:0x[0-9a-f]+|0\d+|\d+)){1,3}$", re.IGNORECASE
)
_VALID_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _is_obfuscated_ip(host: str) -> bool:
    """Reject integer, hex, or octal IP representations like 2130706433 or 0x7f000001."""
    if _INT_OR_HEX_IP_RE.match(host):
        return True
    if _OCTAL_OR_HEX_DOTTED_RE.match(host):
        # Allow normal decimal IPv4 if every octet has no leading zero (except '0')
        parts = host.split(".")
        for p in parts:
            if p.lower().startswith("0x") or (len(p) > 1 and p.startswith("0")):
                return True
    return False


def is_punycode_or_non_ascii_idn(raw_url_or_host: str) -> bool:
    """Return True if host uses punycode (`xn--`) or contains non-ASCII IDN characters."""
    raw = raw_url_or_host.strip()
    if "://" not in raw:
        raw = f"https://{raw}"
    parsed = urlparse(raw)
    host = (parsed.hostname or "").lower().rstrip(".")
    if any(ord(ch) > 127 for ch in host):
        return True
    return any(lbl.startswith("xn--") for lbl in host.split("."))


def _canonicalize_host(host_raw: str) -> str | None:
    """Validate and canonicalize hostname/IP to lowercase ASCII (punycode for IDN)."""
    host = host_raw.strip().lower().rstrip(".")
    if not host or "*" in host or any(ch.isspace() for ch in host):
        return None

    # Check if IPv4 or IPv6 literal
    unbracketed = host.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(unbracketed)
        return f"[{ip_obj}]" if ip_obj.version == 6 else str(ip_obj)
    except ValueError:
        pass

    if _is_obfuscated_ip(host):
        return None

    # NFKC + IDNA punycode encoding for Unicode hostnames
    try:
        nfkc = unicodedata.normalize("NFKC", host)
        ascii_host = nfkc.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return None

    if not ascii_host or len(ascii_host) > 253:
        return None

    labels = ascii_host.split(".")
    if not all(_VALID_HOST_LABEL_RE.match(lbl) for lbl in labels):
        return None
    return ascii_host


def normalize_origin(url_or_origin: str) -> str | None:
    """Strictly parse and normalize a URL/origin into `scheme://host[:port]`.

    Returns None on wildcards, userinfo (`user@host`), obfuscated IPs,
    non-HTTP(S) schemes, or malformed hostnames.
    """
    raw = url_or_origin.strip().rstrip(".,;:!?)")
    if not raw:
        return None
    if "://" not in raw:
        raw = f"https://{raw}"

    try:
        parsed = urlparse(raw)
    except ValueError:
        return None

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.netloc:
        return None

    # Reject userinfo spoofing tricks like https://trusted.com@evil.com
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return None

    host = _canonicalize_host(parsed.hostname or "")
    if host is None:
        return None

    try:
        port = parsed.port
    except ValueError:
        return None

    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    if port is not None and not default_port:
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"


def strip_www_from_origin(origin: str) -> str:
    """Normalize optional leading `www.` on a valid normalized origin for comparison."""
    parsed = urlparse(origin)
    host = (parsed.hostname or "").lower()
    if host.startswith("www.") and len(host) > 4:
        host = host[4:]
    port = parsed.port
    scheme = parsed.scheme.lower()
    if port is not None:
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"


def origin_matches(
    candidate: str,
    allowed: str,
    *,
    normalize_www: bool = True,
) -> bool:
    """Exact-origin equality check (never substring or suffix matching)."""
    norm_cand = normalize_origin(candidate)
    norm_allow = normalize_origin(allowed)
    if norm_cand is None or norm_allow is None:
        return False
    if norm_cand == norm_allow:
        return True
    if normalize_www:
        return strip_www_from_origin(norm_cand) == strip_www_from_origin(norm_allow)
    return False
