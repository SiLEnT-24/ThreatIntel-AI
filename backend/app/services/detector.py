"""Explainable rule-based detection. Every point of risk is traceable to a finding with evidence."""
import re
from urllib.parse import urlparse
from .net import host_of, registered_domain, classify_ip

URGENCY = ["urgent", "immediately", "within 24 hours", "act now", "final notice", "account suspended", "account will be",
           "verify your account", "limited time", "last warning", "action required", "expires today", "suspended", "locked"]
CRED = ["password", "verify your identity", "confirm your account", "log in", "login", "sign in", "credentials", "otp",
        "security code", "update your payment", "billing information", "bank account", "card number", "pin"]
FIN = ["wire transfer", "invoice", "payment", "gift card", "bitcoin", "crypto", "refund", "overdue", "remittance",
       "transfer funds", "bank details", "outstanding balance"]
BRANDS = {"paypal": "paypal.com", "microsoft": "microsoft.com", "office365": "microsoft.com", "google": "google.com",
          "amazon": "amazon.com", "apple": "apple.com", "netflix": "netflix.com", "sbi": "sbi.co.in", "hdfc": "hdfcbank.com",
          "icici": "icicibank.com", "paytm": "paytm.com", "facebook": "facebook.com", "linkedin": "linkedin.com",
          "dhl": "dhl.com", "fedex": "fedex.com", "aicte": "aicte-india.org", "income tax": "incometax.gov.in"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly", "shorturl.at"}
BAD_TLDS = {"zip", "mov", "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "work", "support", "loan", "country"}
LEET = str.maketrans("01345", "oleas")
DANGEROUS_EXT = {"exe", "scr", "js", "vbs", "bat", "cmd", "ps1", "jar", "msi", "lnk", "hta", "iso", "docm", "xlsm", "pptm", "com"}

CATEGORY_LABEL = {"credential": "Credential Harvesting", "impersonation": "Brand/Domain Impersonation", "spoofing": "Email Spoofing",
                  "malware": "Malware Delivery", "url": "Malicious/Suspicious URL", "bec": "Business Email Compromise", "language": "Phishing (Social Engineering)"}


def _lev(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _hits(text: str, words: list[str]) -> list[str]:
    return [w for w in words if re.search(r"(?<!\w)" + re.escape(w) + r"(?!\w)", text)]


def run_rules(parsed: dict, forensics: dict) -> list[dict]:
    F = []

    def add(id_, title, cat, sev, weight, evidence):
        F.append({"id": id_, "title": title, "category": cat, "severity": sev, "weight": weight, "evidence": evidence[:6]})

    text = f"{parsed['subject']} {parsed['body']}".lower()
    sdom = parsed["sender"]["domain"]

    u = _hits(text, URGENCY)
    if u:
        add("urgency", "Urgent / pressuring language", "language", "medium", min(8 + 4 * (len(u) - 1), 20), [f'phrase: "{x}"' for x in u])
    c = _hits(text, CRED)
    if len(c) >= 2:
        add("credential_request", "Requests credentials or sensitive data", "credential", "high", min(10 + 3 * len(c), 22), [f'keyword: "{x}"' for x in c])
    f = _hits(text, FIN)
    if len(f) >= 2:
        add("financial_request", "Financial / payment request language", "bec", "medium", min(6 + 3 * len(f), 15), [f'keyword: "{x}"' for x in f])

    # impersonation
    name_blob = f"{parsed['sender']['name']} {parsed['subject']}".lower()
    for brand, official in BRANDS.items():
        if brand not in name_blob and brand not in sdom:
            continue
        if sdom and sdom != official and not sdom.endswith("." + official):
            base, obase = registered_domain(sdom).split(".")[0], official.split(".")[0]
            if brand in sdom.replace("-", "").translate(LEET) or (0 < _lev(base, obase) <= 2):
                add("lookalike_domain", f"Sender domain imitates {brand.title()}", "impersonation", "high", 25, [f"sender domain {sdom} vs official {official}"])
            elif brand in parsed["sender"]["name"].lower():
                add("display_name_brand", f"Display name claims {brand.title()} but domain does not match", "impersonation", "high", 20, [f"From: {parsed['from']}"])
            break

    for a in forensics["anomalies"]:
        w = {"reply_to_mismatch": 15, "return_path_mismatch": 6, "display_name_spoof": 15, "spf_fail": 15, "dkim_fail": 10,
             "dmarc_fail": 15, "dkim_misaligned": 6, "timestamp_order": 5, "date_mismatch": 4, "no_received": 3}.get(a["code"])
        if w:
            cat = "spoofing" if a["code"] in ("reply_to_mismatch", "return_path_mismatch", "display_name_spoof", "spf_fail", "dkim_fail", "dmarc_fail", "dkim_misaligned") else "spoofing"
            add(a["code"], a["message"].split(";")[0].rstrip("."), cat, a["severity"] if a["severity"] != "info" else "low", w, [a["message"]])

    # URLs
    anchors = {a["href"]: a["text"] for a in parsed["anchors"]}
    for url in parsed["urls"][:25]:
        h = host_of(url)
        if not h:
            continue
        reasons, w = [], 0
        if classify_ip(h) != "invalid":
            reasons.append("IP address used instead of a domain"); w = max(w, 15)
        if h in SHORTENERS:
            reasons.append("URL shortener hides destination"); w = max(w, 8)
        if "xn--" in h:
            reasons.append("Punycode (possible homograph attack)"); w = max(w, 15)
        if h.rsplit(".", 1)[-1] in BAD_TLDS:
            reasons.append(f"Frequently abused TLD .{h.rsplit('.', 1)[-1]}"); w = max(w, 8)
        if h.count(".") >= 4:
            reasons.append("Excessive subdomains"); w = max(w, 8)
        if "@" in urlparse(url).netloc:
            reasons.append("Credentials/@ trick in URL"); w = max(w, 15)
        for brand, official in BRANDS.items():
            if " " not in brand and brand in h and h != official and not h.endswith("." + official):
                reasons.append(f"Contains '{brand}' but is not {official}"); w = max(w, 20)
        t = anchors.get(url, "")
        m = re.search(r"(?:https?://)?([a-z0-9.-]+\.[a-z]{2,})", t.lower())
        if m and registered_domain(m.group(1)) != registered_domain(h):
            reasons.append(f"Link text shows {m.group(1)} but points to {h}"); w = max(w, 22)
        if reasons:
            add("suspicious_url", "Suspicious URL", "url", "high" if w >= 15 else "medium", w, [f"{url[:120]} → " + "; ".join(reasons)])

    for att in parsed["attachments"]:
        ext_bad = att["extension"] in DANGEROUS_EXT
        if ext_bad:
            add("dangerous_attachment", "High-risk attachment type", "malware", "high", 25, [f"{att['filename']} (.{att['extension']})"])
        if "double_extension" in att["flags"] or "executable_disguised" in att["flags"]:
            add("disguised_attachment", "Attachment disguised as another file type", "malware", "high", 22, [f"{att['filename']} flags={att['flags']}"])
        elif "content_extension_mismatch" in att["flags"] or "declared_mime_mismatch" in att["flags"]:
            add("attachment_mismatch", "Attachment MIME/extension mismatch", "malware", "medium", 12, [f"{att['filename']}: declared {att['declared_mime']}, detected {att['detected_mime'] or 'n/a'}"])

    # merge duplicate suspicious_url findings into one (cap) so one bad mailing doesn't explode the score
    merged, url_f = [], [x for x in F if x["id"] == "suspicious_url"]
    for x in F:
        if x["id"] != "suspicious_url":
            merged.append(x)
    if url_f:
        merged.append({**url_f[0], "weight": min(sum(x["weight"] for x in url_f), 30), "evidence": [e for x in url_f for e in x["evidence"]][:6]})
    return merged


def severity_for(score: int) -> str:
    return "CRITICAL" if score >= 85 else "HIGH" if score >= 65 else "MEDIUM" if score >= 35 else "LOW" if score >= 15 else "INFO"


def finalize(parsed: dict, forensics: dict, findings: list[dict], intel: list[dict]) -> dict:
    """Combine rule findings with verified threat-intel results into the final verdict."""
    rule_score = min(100, sum(f["weight"] for f in findings))
    adj, intel_findings = 0, []
    confirmed = False
    for r in intel:
        if r["status"] != "ok":
            continue
        d = r.get("details", {})
        if r["reputation"] == "malicious":
            w = 40 if r["source"] == "Google Safe Browsing" else 25
            if r["source"] == "AbuseIPDB":
                w = 15
            adj += w
            confirmed = confirmed or r["source"] in ("Google Safe Browsing", "VirusTotal")
            intel_findings.append({"id": "intel_malicious", "title": f"{r['source']} flags {r['type']} as malicious", "category": "url" if r["type"] in ("url", "domain") else "malware",
                                   "severity": "high", "weight": w, "evidence": [f"{r['value']}: {d.get('summary', 'malicious')}"]})
        elif r["reputation"] == "suspicious":
            adj += 8
            intel_findings.append({"id": "intel_suspicious", "title": f"{r['source']} reports {r['type']} as suspicious", "category": "url", "severity": "medium",
                                   "weight": 8, "evidence": [f"{r['value']}: {d.get('summary', 'suspicious')}"]})
    adj = min(adj, 60)
    score = min(100, rule_score + adj)
    all_f = sorted(findings + intel_findings, key=lambda f: -f["weight"])

    auth = forensics["authentication"]
    any_pass = any(auth[m]["result"] == "PASS" for m in ("spf", "dkim", "dmarc"))
    any_fail = any(auth[m]["result"] == "FAIL" for m in ("spf", "dkim", "dmarc"))
    if confirmed or score >= 70:
        cls, note = "MALICIOUS", "Risk score is high and/or a threat-intelligence source confirmed a malicious indicator."
    elif score >= 35:
        cls, note = "SUSPICIOUS", "Multiple suspicious indicators were found, but not enough verified evidence to call it malicious."
    elif any_pass and not any_fail and score < 20:
        cls, note = "SAFE", "No significant indicators and at least one authentication mechanism passed. This is not a guarantee of safety."
    else:
        cls, note = "INCONCLUSIVE", "No strong threat indicators, but evidence is insufficient to call this email safe (e.g. missing headers or authentication results). Absence of evidence is not proof of safety."

    groups = {"phishing": ("credential", "impersonation", "url", "language"), "spoofing": ("spoofing",), "malware": ("malware",), "bec": ("bec",)}
    gw = {g: sum(f["weight"] for f in all_f if f["category"] in cs) for g, cs in groups.items()}
    top = max(gw, key=gw.get) if any(gw.values()) else None
    if cls not in ("SUSPICIOUS", "MALICIOUS") or not top:
        category = "None detected"
    elif top == "phishing":
        has_cred = any(f["category"] == "credential" for f in all_f)
        category = "Phishing / Credential Harvesting" if has_cred else "Phishing"
    else:
        category = {"spoofing": "Email Spoofing", "malware": "Malware Delivery", "bec": "Business Email Compromise"}[top]

    recs = []
    if cls in ("MALICIOUS", "SUSPICIOUS"):
        recs += ["Do not click links or open attachments in this email.", "Report the message to your security team and quarantine it for all recipients.",
                 "Block the sender domain and any flagged URLs/IPs at the mail gateway and proxy."]
        if any(f["category"] in ("credential", "impersonation") for f in all_f):
            recs.append("If anyone entered credentials, reset passwords immediately and enable multi-factor authentication.")
        if any(f["category"] == "malware" for f in all_f):
            recs.append("Do not open the attachment; if opened, isolate the device and run an endpoint scan.")
        if any(f["category"] == "spoofing" for f in all_f):
            recs.append("Review SPF/DKIM/DMARC enforcement (p=quarantine or p=reject) for your own domains.")
    elif cls == "INCONCLUSIVE":
        recs += ["Obtain the original .eml with full headers for a complete analysis.", "Treat unexpected requests cautiously and verify the sender through a separate channel."]
    else:
        recs += ["No action required; continue normal vigilance."]

    reasons = [f"{f['title']} (+{f['weight']})" for f in all_f[:8]] or ["No detection rules triggered."]
    return {"findings": all_f, "rule_score": rule_score, "intel_adjustment": adj, "risk_score": score, "classification": cls,
            "classification_note": note, "severity": severity_for(score), "category": category, "reasons": reasons, "recommendations": recs}
