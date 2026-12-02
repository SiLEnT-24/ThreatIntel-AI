"""Header forensics: delivery path, SPF/DKIM/DMARC, anomalies and timeline. Pure functions."""
import re
from datetime import timezone
from email.utils import parsedate_to_datetime
from .net import classify_ip, now_iso
from .email_parser import IPV4_RE

BRACKET_V6 = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F:]{3,})\]")
RES = {"pass": "PASS", "fail": "FAIL", "softfail": "FAIL", "permerror": "FAIL", "hardfail": "FAIL",
       "neutral": "NONE", "none": "NONE", "temperror": "UNKNOWN", "policy": "UNKNOWN", "bestguesspass": "PASS"}


def _dt(value: str):
    try:
        d = parsedate_to_datetime(value.strip())
        return d.astimezone(timezone.utc) if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def parse_received(line: str) -> dict:
    flat = re.sub(r"\s+", " ", line)
    ts_raw = flat.rsplit(";", 1)[1].strip() if ";" in flat else ""
    dt = _dt(ts_raw) if ts_raw else None
    ips = []
    for ip in IPV4_RE.findall(flat) + BRACKET_V6.findall(flat):
        if classify_ip(ip) != "invalid" and ip not in ips:
            ips.append(ip)
    frm = re.search(r"\bfrom\s+(\S+)", flat, re.I)
    by = re.search(r"\bby\s+(\S+)", flat, re.I)
    proto = re.search(r"\bwith\s+(\S+)", flat, re.I)
    return {"from": frm.group(1) if frm else None, "by": by.group(1) if by else None,
            "protocol": proto.group(1) if proto else None,
            "ips": [{"ip": i, "kind": classify_ip(i)} for i in ips],
            "timestamp": dt.isoformat() if dt else None, "raw": flat[:400]}


def parse_authentication(parsed: dict) -> dict:
    hdr = {}
    for k, v in parsed["headers"]:
        hdr.setdefault(k.lower(), []).append(v)
    auth_text = " ".join(hdr.get("authentication-results", []) + hdr.get("arc-authentication-results", []))
    out = {"spf": {"result": "UNKNOWN", "detail": "No SPF result present in provided headers"},
           "dkim": {"result": "UNKNOWN", "detail": "No DKIM result present in provided headers"},
           "dmarc": {"result": "UNKNOWN", "detail": "No DMARC result present in provided headers"}}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}\s*=\s*(\w+)", auth_text, re.I)
        if m:
            raw = m.group(1).lower()
            out[mech] = {"result": RES.get(raw, "UNKNOWN"), "detail": f"Authentication-Results reported {mech}={raw}"}
    if out["spf"]["result"] == "UNKNOWN" and hdr.get("received-spf"):
        raw = hdr["received-spf"][0].split()[0].lower()
        out["spf"] = {"result": RES.get(raw, "UNKNOWN"), "detail": f"Received-SPF reported {raw}"}
    sig = hdr.get("dkim-signature", [])
    out["dkim_signature_present"] = bool(sig)
    d = re.search(r"\bd=([^;\s]+)", sig[0]) if sig else None
    out["dkim_domain"] = d.group(1).lower() if d else None
    if out["dkim"]["result"] == "UNKNOWN" and sig:
        out["dkim"]["detail"] = "DKIM-Signature present but no verification result in headers (signature not cryptographically verified here)"
    out["note"] = ("Results are as recorded by the receiving mail server; this platform does not re-run SPF/DKIM/DMARC checks.")
    return out


def analyze_headers(parsed: dict) -> dict:
    hops_raw = [parse_received(r) for r in parsed["received"]]
    hops = list(reversed(hops_raw))  # chronological: origin first
    for i, h in enumerate(hops, 1):
        h["hop"] = i
    auth = parse_authentication(parsed)
    anomalies = []

    def add(code, sev, msg):
        anomalies.append({"code": code, "severity": sev, "message": msg})

    s, r, rp = parsed["sender"], parsed["reply_to"], parsed["return_path"]
    if not parsed["has_headers"]:
        add("no_headers", "info", "No headers supplied; sender and routing checks were not possible.")
    else:
        if r["domain"] and s["domain"] and r["domain"] != s["domain"]:
            add("reply_to_mismatch", "high", f"Reply-To domain ({r['domain']}) differs from From domain ({s['domain']}); replies would go elsewhere.")
        if rp["domain"] and s["domain"] and rp["domain"] != s["domain"]:
            add("return_path_mismatch", "medium", f"Return-Path domain ({rp['domain']}) differs from From domain ({s['domain']}).")
        mid = parsed["message_id"].strip("<> ")
        if not mid:
            add("missing_message_id", "low", "Message-ID header missing.")
        elif "@" in mid and s["domain"] and mid.split("@")[-1].lower() != s["domain"] and not mid.split("@")[-1].lower().endswith("." + s["domain"]):
            add("message_id_domain", "low", f"Message-ID domain ({mid.split('@')[-1]}) differs from sender domain.")
        if not parsed["date"]:
            add("missing_date", "low", "Date header missing.")
        if not hops:
            add("no_received", "medium", "No Received headers; delivery path cannot be reconstructed (may be stripped or forged).")
        name = s["name"]
        if "@" in name and name.lower().strip() != s["address"]:
            add("display_name_spoof", "high", f"Display name contains a different e-mail address ({name}).")
    for mech in ("spf", "dkim", "dmarc"):
        if auth[mech]["result"] == "FAIL":
            add(f"{mech}_fail", "high", f"{mech.upper()} authentication failed.")
    if auth["dkim_domain"] and s["domain"] and not (auth["dkim_domain"] == s["domain"] or s["domain"].endswith("." + auth["dkim_domain"]) or auth["dkim_domain"].endswith("." + s["domain"])):
        add("dkim_misaligned", "medium", f"DKIM signing domain ({auth['dkim_domain']}) is not aligned with From domain ({s['domain']}).")

    times = [(h, _dt(h["timestamp"])) for h in hops if h["timestamp"]]
    times = [(h, d) for h, d in times if d]
    for (h1, d1), (h2, d2) in zip(times, times[1:]):
        gap = (d2 - d1).total_seconds()
        if gap < -60:
            add("timestamp_order", "medium", f"Hop {h2['hop']} is timestamped {abs(int(gap))}s before hop {h1['hop']}; clocks skewed or headers forged.")
        elif gap > 6 * 3600:
            add("relay_delay", "low", f"Unusual relay delay of {gap/3600:.1f}h between hop {h1['hop']} and {h2['hop']}.")
    hdr_date = _dt(parsed["date"]) if parsed["date"] else None
    if hdr_date and times:
        delta = (times[0][1] - hdr_date).total_seconds()
        if abs(delta) > 24 * 3600:
            add("date_mismatch", "medium", f"Date header differs from first relay timestamp by {abs(delta)/3600:.1f}h.")

    origin = []
    for h in hops:
        for i in h["ips"]:
            if i["kind"] == "public" and i["ip"] not in origin:
                origin.append(i["ip"])
    for k, v in parsed["headers"]:
        if k.lower() in ("x-originating-ip", "x-sender-ip", "x-forwarded-for"):
            for ip in IPV4_RE.findall(v):
                if classify_ip(ip) == "public" and ip not in origin:
                    origin.append(ip)

    timeline = []
    if hdr_date:
        timeline.append({"time": hdr_date.isoformat(), "label": "Date header (claimed send time)", "source": "email"})
    for h in hops:
        if h["timestamp"]:
            timeline.append({"time": h["timestamp"], "label": f"Hop {h['hop']}: received by {h['by'] or 'unknown'}" + (f" from {h['from']}" if h["from"] else ""), "source": "email"})
    timeline.sort(key=lambda e: e["time"])
    timeline.append({"time": now_iso(), "label": "Investigation started", "source": "investigation"})
    return {"hops": hops, "authentication": auth, "anomalies": anomalies, "origin_ips": origin, "timeline": timeline}
