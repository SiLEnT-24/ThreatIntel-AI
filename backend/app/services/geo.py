"""IP geolocation: local MaxMind GeoLite2 database first (offline), IP-API as fallback. Approximate only; private/reserved addresses are never looked up."""
import time
import httpx
from ..config import settings
from .net import classify_ip, now_iso

_cache: dict = {}
NOTE = "Approximate location derived from IP registration data. It does not identify the physical location or identity of an attacker."


_reader = None


def _geolite2(ip: str, base: dict):
    """Offline lookup in GeoLite2-City (.mmdb) if GEOLITE2_DB_PATH is set and `geoip2` is installed."""
    global _reader
    if not settings.geolite2_path:
        return None
    try:
        if _reader is None:
            import geoip2.database
            _reader = geoip2.database.Reader(settings.geolite2_path)
        r = _reader.city(ip)
        return {**base, "source": "GeoLite2", "status": "ok", "country": r.country.name, "country_code": r.country.iso_code, "region": r.subdivisions.most_specific.name,
                "city": r.city.name, "lat": r.location.latitude, "lon": r.location.longitude, "isp": None, "org": None, "asn": None}
    except Exception:  # address not in DB / library or file missing -> fall back to IP-API
        return None


async def geolocate(ip: str) -> dict:
    kind = classify_ip(ip)
    base = {"ip": ip, "classification": kind, "source": "ip-api.com", "approximate": True, "note": NOTE, "checked_at": now_iso()}
    if kind == "invalid":
        return {**base, "status": "invalid", "message": "Not a valid IP address."}
    if kind != "public":
        return {**base, "status": "not_applicable", "message": f"{kind.replace('_', ' ').title()} address: geolocation not attempted."}
    local = _geolite2(ip, base)
    if local:
        return local
    hit = _cache.get(ip)
    if hit and hit[0] > time.time():
        return hit[1]
    try:
        async with httpx.AsyncClient(timeout=settings.http_timeout) as c:
            r = await c.get(f"http://ip-api.com/json/{ip}", params={"fields": "status,message,country,countryCode,regionName,city,lat,lon,isp,org,as,query"})
        if r.status_code == 429:
            return {**base, "status": "rate_limited", "message": "IP-API rate limit reached."}
        d = r.json()
        if d.get("status") != "success":
            return {**base, "status": "error", "message": d.get("message", "Lookup failed")}
        out = {**base, "status": "ok", "country": d.get("country"), "country_code": d.get("countryCode"), "region": d.get("regionName"),
               "city": d.get("city"), "lat": d.get("lat"), "lon": d.get("lon"), "isp": d.get("isp"), "org": d.get("org"), "asn": d.get("as")}
        _cache[ip] = (time.time() + 24 * 3600, out)
        return out
    except httpx.TimeoutException:
        return {**base, "status": "timeout", "message": "IP-API did not respond in time."}
    except Exception as e:
        return {**base, "status": "error", "message": f"Lookup failed ({type(e).__name__})."}
