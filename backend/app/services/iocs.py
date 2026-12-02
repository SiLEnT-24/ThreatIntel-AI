import re
from .net import host_of, registered_domain, classify_ip, is_public_ip

HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")


def extract_iocs(parsed: dict, forensics: dict) -> list[dict]:
    seen, out = set(), []

    def add(t, v, ctx=""):
        v = v.strip()
        if v and (t, v) not in seen:
            seen.add((t, v))
            out.append({"type": t, "value": v, "context": ctx})

    for u in parsed["urls"]:
        add("url", u, "found in body/links")
        h = host_of(u)
        if h and classify_ip(h) == "invalid":
            add("domain", registered_domain(h), "from URL")
        elif is_public_ip(h):
            add("ip", h, "IP literal in URL")
    for who in ("sender", "reply_to", "return_path"):
        a = parsed[who]
        if a["address"]:
            add("email", a["address"], who.replace("_", "-"))
        if a["domain"]:
            add("domain", registered_domain(a["domain"]), f"{who} domain")
    for ip in forensics["origin_ips"]:
        add("ip", ip, "mail routing header")
    for att in parsed["attachments"]:
        add("hash", att["sha256"], f"attachment {att['filename']}")
    for h in HASH_RE.findall(parsed["body"]):
        add("hash", h.lower(), "found in body")
    return out
