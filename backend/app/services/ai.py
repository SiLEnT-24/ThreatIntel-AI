"""OpenRouter-backed investigation assistant. AI text is always labelled and kept separate from verified findings."""
import re
import httpx
from ..config import settings

SYSTEM = (
    "You are a cybersecurity investigation assistant. Explain the results for someone without a technical background. "
    "Start with the main takeaway, use short sentences and everyday words, and explain acronyms or technical terms the first time you use them. "
    "Keep the answer concise. Use these plain-text sections: 'What this means', 'What we found', and 'What to do next'. "
    "Do not use asterisks for emphasis or bullets. Use normal sentences and hyphens for lists. "
    "Use ONLY the supplied JSON findings as evidence; never invent evidence, IPs, domains, scores, or verification results. "
    "Say when a check was not performed. Never call an email safe when evidence is missing. "
    "Geolocation is approximate and never identifies an attacker. Clearly separate observed findings from general advice."
)
DISCLAIMER = "AI-generated explanation. Verified technical findings are shown separately and take precedence."
GENERAL_SYSTEM = (
    "You are a helpful cybersecurity and threat-intelligence assistant. Answer for someone without a technical background. "
    "Start with a direct answer, use short sentences and everyday words, and explain technical terms with a brief definition or example. "
    "Keep the answer concise and use plain-text sections or hyphen bullets when helpful. Never use asterisks or Markdown emphasis. "
    "Avoid unexplained acronyms. "
    "Do not claim to have analyzed a specific email, case, or threat indicator unless that information is provided. "
    "Be clear about uncertainty and do not present unverified or time-sensitive claims as facts. "
    "Provide defensive, authorized cybersecurity guidance; do not help compromise real systems or evade detection."
)


class OpenRouterError(Exception):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


def _plain_text(answer: str) -> str:
    answer = re.sub(r"\*\*([^*\n]+)\*\*", r"\1", answer)
    answer = re.sub(r"(?<!\*)\*([^*\n]+)\*(?!\*)", r"\1", answer)
    return re.sub(r"(?m)^\s*\*\s+", "- ", answer).strip()


async def _openrouter(messages: list[dict]) -> str:
    if not settings.openrouter_key:
        raise OpenRouterError(503, "OpenRouter is not configured. Set OPENROUTER_API_KEY on the backend.")
    try:
        async with httpx.AsyncClient(timeout=12) as client:
            response = await client.post(
                "https://openrouter.ai/api/v1/chat/completions",
                headers={"Authorization": f"Bearer {settings.openrouter_key}"},
                json={
                    "model": settings.openrouter_model,
                    "messages": messages,
                    "temperature": 0.2,
                    "max_tokens": 900,
                },
            )
    except httpx.RequestError as error:
        raise OpenRouterError(502, f"OpenRouter request failed ({type(error).__name__}).") from error

    if response.status_code != 200:
        raise OpenRouterError(502, f"OpenRouter returned HTTP {response.status_code}.")
    try:
        answer = response.json()["choices"][0]["message"]["content"]
    except (ValueError, KeyError, IndexError, TypeError) as error:
        raise OpenRouterError(502, "OpenRouter returned an invalid response.") from error
    if not isinstance(answer, str) or not answer.strip():
        raise OpenRouterError(502, "OpenRouter returned an empty response.")
    return _plain_text(answer)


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
    if not settings.openrouter_key:
        return {"source": "rule-based", "answer": rule_based_answer(ctx, q), "disclaimer": "OpenRouter is not configured; this is a deterministic explanation built from the verified findings."}
    try:
        text = await _openrouter([
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": f"VERIFIED FINDINGS (JSON):\n{ctx}\n\nANALYST QUESTION: {q}"},
        ])
        return {"source": "openrouter", "model": settings.openrouter_model, "answer": text, "disclaimer": DISCLAIMER}
    except OpenRouterError as error:
        reason = str(error)
    return {"source": "rule-based", "answer": rule_based_answer(ctx, q), "disclaimer": f"{reason}; showing a deterministic explanation from verified findings instead."}


async def answer_general(question: str) -> dict:
    text = await _openrouter([
        {"role": "system", "content": GENERAL_SYSTEM},
        {"role": "user", "content": question},
    ])
    return {
        "source": "openrouter",
        "model": settings.openrouter_model,
        "answer": text,
        "disclaimer": "General AI guidance; it is not a verified investigation finding.",
    }
