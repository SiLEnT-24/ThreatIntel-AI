"""Gemini-backed investigation assistant. AI text is always labelled and kept separate from verified findings."""
import httpx
from ..config import settings

SYSTEM = ("You are a cybersecurity investigation assistant inside ThreatIntel AI. Explain the provided findings in clear language. "
          "STRICT RULES: use ONLY the JSON findings supplied; never invent evidence, IPs, domains, scores or verification results; "
          "if a check was unavailable or not configured, say it was not performed; do not claim an email is safe when evidence is missing; "
          "geolocation is approximate and never identifies an attacker. Structure: short verdict, key evidence, what is uncertain, recommended actions.")
DISCLAIMER = "AI-generated explanation. Verified technical findings are shown separately and take precedence."


def build_context(inv: dict, indicators: list[dict]) -> dict:
    d, e, f = inv["detection"], inv["email"], inv["forensics"]
    return {"investigation_id": inv["investigation_id"], "classification": d["classification"], "risk_score": d["risk_score"], "severity": d["severity"],
            "category": d["category"], "classification_note": d["classification_note"],
            "findings": [{"title": x["title"], "weight": x["weight"], "evidence": x["evidence"]} for x in d["findings"]],
            "email": {"from": e["from"], "reply_to": e["reply_to"]["address"], "subject": e["subject"], "url_count": len(e["urls"]),
                      "attachments": [{"name": a["filename"], "flags": a["flags"], "sha256": a["sha256"]} for a in e["attachments"]]},
            "authentication": {k: f["authentication"][k]["result"] for k in ("spf", "dkim", "dmarc")},
            "header_anomalies": [a["message"] for a in f["anomalies"]],
            "threat_intel": [{"type": i["type"], "value": i["value"][:100], "source": i["source"], "status": i["status"], "reputation": i["reputation"],
                              "summary": i.get("details", {}).get("summary")} for i in indicators if i.get("source")],
            "geo": [{"ip": g["ip"], "status": g["status"], "country": g.get("country"), "isp": g.get("isp")} for g in inv.get("geo", [])]}


def rule_based_answer(ctx: dict, question: str) -> str:
    lines = [f"Verdict: {ctx['classification']} (risk {ctx['risk_score']}/100, severity {ctx['severity']}). {ctx['classification_note']}"]
    if ctx["findings"]:
        lines.append("Key evidence:")
        lines += [f"- {f['title']} (+{f['weight']}): {'; '.join(f['evidence'][:2])}" for f in ctx["findings"][:6]]
    a = ctx["authentication"]
    lines.append(f"Authentication as recorded in headers: SPF {a['spf']}, DKIM {a['dkim']}, DMARC {a['dmarc']}. UNKNOWN means the result was not present, not that it passed.")
    unavailable = sorted({i["source"] for i in ctx["threat_intel"] if i["status"] != "ok"})
    if unavailable:
        lines.append("Not performed / unavailable: " + ", ".join(unavailable) + ".")
    return "\n".join(lines)


async def investigate(ctx: dict, question: str) -> dict:
    q = question.strip() or "Write a concise investigation summary for a security analyst."
    if not settings.gemini_key:
        return {"source": "rule-based", "answer": rule_based_answer(ctx, q), "disclaimer": "Gemini is not configured; this is a deterministic explanation built from the verified findings."}
    prompt = f"{SYSTEM}\n\nVERIFIED FINDINGS (JSON):\n{ctx}\n\nANALYST QUESTION: {q}"
    try:
        async with httpx.AsyncClient(timeout=25) as c:
            r = await c.post(f"https://generativelanguage.googleapis.com/v1beta/models/{settings.gemini_model}:generateContent",
                             headers={"x-goog-api-key": settings.gemini_key}, json={"contents": [{"parts": [{"text": prompt}]}], "generationConfig": {"temperature": 0.2, "maxOutputTokens": 900}})
        if r.status_code == 200:
            text = r.json()["candidates"][0]["content"]["parts"][0]["text"]
            return {"source": "gemini", "model": settings.gemini_model, "answer": text, "disclaimer": DISCLAIMER}
        reason = f"Gemini returned HTTP {r.status_code}"
    except Exception as e:
        reason = f"Gemini request failed ({type(e).__name__})"
    return {"source": "rule-based", "answer": rule_based_answer(ctx, q), "disclaimer": f"{reason}; showing a deterministic explanation from verified findings instead."}
