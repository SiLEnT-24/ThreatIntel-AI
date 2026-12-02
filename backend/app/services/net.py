"""Dependency-free network helpers: IP classification, domain helpers, safe URL validation."""
import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlparse

SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu", "nic"}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def classify_ip(value: str) -> str:
    """public | private | loopback | link_local | multicast | reserved | invalid"""
    try:
        ip = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return "invalid"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_private:
        return "private"
    if ip.is_reserved or ip.is_unspecified or not ip.is_global:
        return "reserved"
    return "public"


def is_public_ip(value: str) -> bool:
    return classify_ip(value) == "public"


def registered_domain(host: str) -> str:
    host = (host or "").lower().strip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def host_of(url: str) -> str:
    try:
        return (urlparse(url if "://" in url else "http://" + url).hostname or "").lower()
    except ValueError:
        return ""


def validate_url(url: str) -> str:
    """Validate a URL that will only be *submitted to reputation services* (never fetched by us)."""
    url = (url or "").strip()
    if not url or len(url) > 2048 or any(c.isspace() for c in url):
        raise ValueError("Invalid URL")
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("Only http(s) URLs are accepted")
    h = p.hostname
    if h == "localhost" or h.endswith(".local") or h.endswith(".internal"):
        raise ValueError("Internal hostnames are not allowed")
    if classify_ip(h) not in ("invalid", "public"):
        raise ValueError("Private or reserved IP targets are not allowed")
    return url


def validate_domain(value: str) -> str:
    v = (value or "").strip().lower().rstrip(".")
    if not v or len(v) > 253 or "/" in v or " " in v or "." not in v:
        raise ValueError("Invalid domain")
    if any(not l or len(l) > 63 for l in v.split(".")):
        raise ValueError("Invalid domain")
    if classify_ip(v) != "invalid":
        raise ValueError("Expected a domain, not an IP address")
    return v


def validate_hash(value: str) -> str:
    v = (value or "").strip().lower()
    if len(v) not in (32, 40, 64) or any(c not in "0123456789abcdef" for c in v):
        raise ValueError("Expected an MD5, SHA-1 or SHA-256 hash")
    return v
