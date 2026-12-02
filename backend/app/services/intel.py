"""Threat-intelligence client: VirusTotal, AbuseIPDB, Google Safe Browsing.
Caching, in-flight de-duplication, per-source rate windows, timeouts. Never fabricates results:
if a source is unavailable the result says so (status != "ok")."""
import asyncio, base64, time
from collections import deque
import httpx
from ..config import settings
from .net import now_iso

TTL = 6 * 3600


def result(itype, value, source, status, reputation="unknown", details=None, message=""):
    return {"type": itype, "value": value, "source": source, "status": status, "reputation": reputation,
            "details": details or {}, "message": message, "checked_at": now_iso()}


class Window:
    def __init__(self, n, per=60):
        self.n, self.per, self.t = n, per, deque()

    def allow(self):
        now = time.monotonic()
        while self.t and now - self.t[0] > self.per:
            self.t.popleft()
        if len(self.t) >= self.n:
            return False
        self.t.append(now)
        return True


class IntelClient:
    def __init__(self):
        self.cache, self.inflight = {}, {}
        self.windows = {"VirusTotal": Window(settings.vt_rpm), "AbuseIPDB": Window(30), "Google Safe Browsing": Window(60)}
        self.sem = asyncio.Semaphore(4)

    def sources_for(self, itype):
        return {"url": ["VirusTotal", "Google Safe Browsing"], "domain": ["VirusTotal"], "ip": ["AbuseIPDB"], "hash": ["VirusTotal"]}.get(itype, [])

    def configured(self):
        return {"VirusTotal": bool(settings.vt_key), "AbuseIPDB": bool(settings.abuse_key), "Google Safe Browsing": bool(settings.gsb_key)}

    async def check(self, itype, value):
        out = await asyncio.gather(*[self._one(itype, value, s) for s in self.sources_for(itype)])
        return list(out)

    async def check_many(self, items):
        seen, tasks = set(), []
        for t, v in items:
            if (t, v) not in seen:
                seen.add((t, v))
                tasks.append(self.check(t, v))
        res = await asyncio.gather(*tasks)
        return [r for group in res for r in group]

    async def _one(self, itype, value, source):
        key = (source, itype, value)
        hit = self.cache.get(key)
        if hit and hit[0] > time.time():
            r = dict(hit[1]); r["details"] = {**r["details"], "cached": True}
            return r
        if key in self.inflight:
            return await self.inflight[key]
        fut = asyncio.ensure_future(self._fetch(itype, value, source))
        self.inflight[key] = fut
        try:
            r = await fut
        finally:
            self.inflight.pop(key, None)
        if r["status"] in ("ok", "not_found"):
            self.cache[key] = (time.time() + TTL, r)
        return r

    async def _fetch(self, itype, value, source):
        if not self.configured()[source]:
            return result(itype, value, source, "not_configured", message=f"{source} API key not configured; check not performed.")
        if not self.windows[source].allow():
            return result(itype, value, source, "rate_limited", message="Local rate-limit guard reached; try again shortly.")
        try:
            async with self.sem:
                async with httpx.AsyncClient(timeout=settings.http_timeout) as c:
                    if source == "VirusTotal":
                        return await self._vt(c, itype, value)
                    if source == "AbuseIPDB":
                        return await self._abuse(c, value)
                    return await self._gsb(c, value)
        except httpx.TimeoutException:
            return result(itype, value, source, "timeout", message=f"{source} did not respond in time.")
        except Exception as e:  # network / parse errors are reported, never hidden
            return result(itype, value, source, "error", message=f"{source} request failed ({type(e).__name__}).")

    async def _vt(self, c, itype, value):
        base = "https://www.virustotal.com/api/v3/"
        path = {"url": "urls/" + base64.urlsafe_b64encode(value.encode()).decode().strip("="), "domain": f"domains/{value}", "hash": f"files/{value}"}[itype]
        r = await c.get(base + path, headers={"x-apikey": settings.vt_key})
        if r.status_code == 404:
            return result(itype, value, "VirusTotal", "not_found", message="Not previously seen by VirusTotal (no verdict).")
        if r.status_code == 429:
            return result(itype, value, "VirusTotal", "rate_limited", message="VirusTotal quota exceeded.")
        if r.status_code != 200:
            return result(itype, value, "VirusTotal", "error", message=f"VirusTotal returned HTTP {r.status_code}.")
        a = r.json()["data"]["attributes"]
        st = a.get("last_analysis_stats", {})
        mal, sus, harm = st.get("malicious", 0), st.get("suspicious", 0), st.get("harmless", 0)
        rep = "malicious" if mal >= 3 else "suspicious" if mal >= 1 or sus >= 2 else "clean" if harm > 0 else "unknown"
        names = [k for k, v in (a.get("last_analysis_results") or {}).items() if v.get("category") == "malicious"][:8]
        return result(itype, value, "VirusTotal", "ok", rep, {"stats": st, "flagging_engines": names, "summary": f"{mal} malicious / {sus} suspicious of {sum(st.values())} engines",
                                                                 "last_analysis_date": a.get("last_analysis_date")})

    async def _abuse(self, c, ip):
        r = await c.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90}, headers={"Key": settings.abuse_key, "Accept": "application/json"})
        if r.status_code == 429:
            return result("ip", ip, "AbuseIPDB", "rate_limited", message="AbuseIPDB quota exceeded.")
        if r.status_code != 200:
            return result("ip", ip, "AbuseIPDB", "error", message=f"AbuseIPDB returned HTTP {r.status_code}.")
        d = r.json()["data"]; sc = d.get("abuseConfidenceScore", 0)
        rep = "malicious" if sc >= 75 else "suspicious" if sc >= 25 else "clean" if d.get("totalReports", 0) == 0 else "unknown"
        return result("ip", ip, "AbuseIPDB", "ok", rep, {"abuse_confidence": sc, "total_reports": d.get("totalReports"), "country": d.get("countryCode"),
                                                          "isp": d.get("isp"), "usage_type": d.get("usageType"), "last_reported": d.get("lastReportedAt"),
                                                          "summary": f"abuse confidence {sc}% from {d.get('totalReports', 0)} reports"})

    async def _gsb(self, c, url):
        body = {"client": {"clientId": "threatintel-ai", "clientVersion": "1.0"}, "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"], "threatEntries": [{"url": url}]}}
        r = await c.post("https://safebrowsing.googleapis.com/v4/threatMatches:find", params={"key": settings.gsb_key}, json=body)
        if r.status_code == 429:
            return result("url", url, "Google Safe Browsing", "rate_limited", message="Safe Browsing quota exceeded.")
        if r.status_code != 200:
            return result("url", url, "Google Safe Browsing", "error", message=f"Safe Browsing returned HTTP {r.status_code}.")
        m = r.json().get("matches", [])
        if m:
            types = sorted({x["threatType"] for x in m})
            return result("url", url, "Google Safe Browsing", "ok", "malicious", {"threat_types": types, "summary": ", ".join(types)})
        return result("url", url, "Google Safe Browsing", "ok", "clean", {"summary": "No matches in Safe Browsing lists (not a guarantee of safety)"})


intel = IntelClient()
