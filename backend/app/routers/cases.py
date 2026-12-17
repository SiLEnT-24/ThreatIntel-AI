import uuid
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from ..db import get_db
from ..schemas import StatusIn, NoteIn, VerifyIn, AIIn, AIChatIn
from ..security import current_user, scope, audit, rate_limit
from ..services import evidence as ev, ai, report
from ..services.pipeline import append_event
from ..services.net import now_iso

router = APIRouter(tags=["cases"])
LIST_FIELDS = {"_id": 0, "investigation_id": 1, "created_at": 1, "status": 1, "source": 1, "email.subject": 1, "email.from": 1, "detection.classification": 1,
               "detection.risk_score": 1, "detection.severity": 1, "detection.category": 1, "analyst.name": 1, "ioc_counts": 1}


async def get_inv(inv_id: str, user: dict) -> dict:
    inv = await get_db().investigations.find_one({"investigation_id": inv_id, "deleted": {"$ne": True}, **scope(user)}, {"_id": 0})
    if not inv:
        raise HTTPException(404, "Investigation not found")
    return inv


async def get_indicators(inv_id: str) -> list[dict]:
    return await get_db().indicators.find({"investigation_id": inv_id}, {"_id": 0}).to_list(500)


async def get_events(inv_id: str) -> list[dict]:
    return await get_db().evidence.find({"investigation_id": inv_id}, {"_id": 0}).sort("seq", 1).to_list(500)


@router.get("/api/investigations")
async def list_investigations(q: str | None = None, severity: str | None = None, status: str | None = None, classification: str | None = None,
                              date_from: str | None = None, date_to: str | None = None, page: int = Query(1, ge=1), limit: int = Query(20, ge=1, le=100), user=Depends(current_user)):
    f: dict = {"deleted": {"$ne": True}, **scope(user)}
    if q:
        import re
        rx = {"$regex": re.escape(q.strip()[:80]), "$options": "i"}
        f["$or"] = [{"investigation_id": rx}, {"email.subject": rx}, {"email.from": rx}]
    if severity: f["detection.severity"] = severity.upper()
    if status: f["status"] = status
    if classification: f["detection.classification"] = classification.upper()
    if date_from or date_to:
        f["created_at"] = {**({"$gte": date_from} if date_from else {}), **({"$lte": date_to + "T23:59:59.999999+00:00" if len(date_to) == 10 else date_to} if date_to else {})}
    db = get_db()
    total = await db.investigations.count_documents(f)
    items = await db.investigations.find(f, LIST_FIELDS).sort("created_at", -1).skip((page - 1) * limit).limit(limit).to_list(limit)
    return {"items": items, "total": total, "page": page, "limit": limit}


@router.get("/api/investigations/{inv_id}")
async def investigation_detail(inv_id: str, user=Depends(current_user)):
    inv = await get_inv(inv_id, user)
    inv["indicators"] = await get_indicators(inv_id)
    return inv


@router.patch("/api/investigations/{inv_id}/status")
async def set_status(inv_id: str, body: StatusIn, user=Depends(current_user)):
    inv = await get_inv(inv_id, user)
    await get_db().investigations.update_one({"investigation_id": inv_id}, {"$set": {"status": body.status}})
    await append_event(get_db(), inv_id, "STATUS_CHANGED", ev.sha256_obj({"from": inv["status"], "to": body.status}), {"from": inv["status"], "to": body.status}, user["email"])
    await audit(user["id"], "status_changed", inv_id, body.status)
    return {"status": body.status}


@router.post("/api/investigations/{inv_id}/notes", status_code=201)
async def add_note(inv_id: str, body: NoteIn, user=Depends(current_user)):
    await get_inv(inv_id, user)
    note = {"id": uuid.uuid4().hex[:10], "author": user["name"], "text": body.text.strip(), "timestamp": now_iso()}
    await get_db().investigations.update_one({"investigation_id": inv_id}, {"$push": {"notes": note}})
    await append_event(get_db(), inv_id, "NOTE_ADDED", ev.sha256_obj(note), {"note_id": note["id"]}, user["email"])
    await audit(user["id"], "note_added", inv_id)
    return note


@router.delete("/api/investigations/{inv_id}")
async def delete_investigation(inv_id: str, user=Depends(current_user)):
    inv = await get_inv(inv_id, user)
    if user["role"] != "admin" and inv["user_id"] != user["id"]:
        raise HTTPException(403, "Only the owner or an administrator can delete an investigation")
    # soft delete: the append-only evidence ledger is preserved for forensic integrity
    await get_db().investigations.update_one({"investigation_id": inv_id}, {"$set": {"deleted": True}})
    await append_event(get_db(), inv_id, "INVESTIGATION_ARCHIVED", ev.sha256_obj({"archived": inv_id}), {}, user["email"])
    await audit(user["id"], "investigation_deleted", inv_id)
    return {"deleted": True}


# ---------- evidence ----------
@router.get("/api/evidence/{inv_id}")
async def evidence(inv_id: str, user=Depends(current_user)):
    inv = await get_inv(inv_id, user)
    events = await get_events(inv_id)
    return {"investigation_id": inv_id, "evidence": inv["evidence"], "events": events, "chain": ev.verify_chain(events)}


@router.get("/api/evidence/{inv_id}/original")
async def original(inv_id: str, user=Depends(current_user)):
    await get_inv(inv_id, user)
    f = await get_db().evidence_files.find_one({"investigation_id": inv_id})
    if not f:
        raise HTTPException(404, "Original evidence not found")
    await audit(user["id"], "evidence_downloaded", inv_id)
    return Response(bytes(f["data"]), media_type="application/octet-stream", headers={"Content-Disposition": f'attachment; filename="{inv_id}.eml.evidence"', "X-Content-Type-Options": "nosniff"})


@router.post("/api/evidence/verify", dependencies=[Depends(rate_limit(30))])
async def verify(body: VerifyIn, user=Depends(current_user)):
    inv = await get_inv(body.investigation_id, user)
    events = await get_events(inv["investigation_id"])
    checks = []
    chain = ev.verify_chain(events)
    checks.append({"name": "Hash chain integrity", "passed": chain["valid"], "detail": f"{chain['events_checked']} events" + ("" if chain["valid"] else f"; broken at event #{chain['broken_at_seq']}")})
    f = await get_db().evidence_files.find_one({"investigation_id": inv["investigation_id"]})
    first = next((e for e in events if e["event_type"] == "EVIDENCE_COLLECTED"), None)
    actual = ev.sha256_bytes(bytes(f["data"])) if f else None
    checks.append({"name": "Original email matches recorded SHA-256", "passed": bool(actual and first and actual == first["sha256"] == inv["evidence"]["sha256"]), "detail": f"recomputed {actual}"})
    an = next((e for e in events if e["event_type"] == "ANALYSIS_COMPLETED"), None)
    cur = ev.sha256_obj({"detection": inv["detection"], "forensics_auth": inv["forensics"]["authentication"]})
    checks.append({"name": "Stored analysis unchanged since ledger entry", "passed": bool(an and an["sha256"] == cur), "detail": f"recomputed {cur[:24]}…"})
    if body.sha256:
        checks.append({"name": "Provided SHA-256 matches evidence", "passed": body.sha256.lower().strip() == inv["evidence"]["sha256"], "detail": "compared with user-supplied hash"})
    ok = all(c["passed"] for c in checks)
    await append_event(get_db(), inv["investigation_id"], "EVIDENCE_VERIFIED", ev.sha256_obj(checks), {"verified": ok}, user["email"])
    await get_db().investigations.update_one({"investigation_id": inv["investigation_id"]}, {"$set": {"evidence.verification": {"status": "VERIFIED" if ok else "TAMPERING_DETECTED", "checked_at": now_iso(), "by": user["email"]}}})
    await audit(user["id"], "evidence_verified", inv["investigation_id"], "ok" if ok else "FAILED")
    return {"verified": ok, "status": "VERIFIED" if ok else "TAMPERING_DETECTED", "checks": checks, "checked_at": now_iso()}


# ---------- AI ----------
@router.post("/api/ai/investigate", dependencies=[Depends(rate_limit(15))])
async def ai_investigate(body: AIIn, user=Depends(current_user)):
    inv = await get_inv(body.investigation_id, user)
    inds = await get_indicators(inv["investigation_id"])
    out = await ai.investigate(ai.build_context(inv, inds), body.question)
    out["generated_at"] = now_iso()
    if not body.question.strip():  # an empty question == "generate the investigation summary" and is saved for the report
        await get_db().investigations.update_one({"investigation_id": inv["investigation_id"]}, {"$set": {"ai_summary": out}})
        await append_event(get_db(), inv["investigation_id"], "AI_SUMMARY_GENERATED", ev.sha256_obj(out["answer"]), {"source": out["source"]}, user["email"])
    await audit(user["id"], "ai_investigate", inv["investigation_id"], out["source"])
    return out


@router.post("/api/ai/chat", dependencies=[Depends(rate_limit(15))])
async def ai_chat(body: AIChatIn, user=Depends(current_user)):
    try:
        out = await ai.answer_general(body.question)
    except ai.OpenRouterError as error:
        raise HTTPException(error.status_code, str(error)) from error
    out["generated_at"] = now_iso()
    await audit(user["id"], "ai_chat", detail=out["source"])
    return out


# ---------- reports ----------
@router.get("/api/reports/{inv_id}/pdf")
async def pdf(inv_id: str, user=Depends(current_user)):
    inv = await get_inv(inv_id, user)
    events = await get_events(inv_id)
    data = report.build_pdf(inv, await get_indicators(inv_id), events, ev.verify_chain(events))
    await append_event(get_db(), inv_id, "REPORT_GENERATED", ev.sha256_bytes(data), {"bytes": len(data)}, user["email"])
    await audit(user["id"], "report_generated", inv_id)
    return Response(data, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="ThreatIntel-{inv_id}.pdf"'})


# ---------- geo overview (all IPs across visible cases) ----------
@router.get("/api/geo/overview")
async def geo_overview(user=Depends(current_user)):
    cur = get_db().investigations.find({"deleted": {"$ne": True}, **scope(user)}, {"_id": 0, "investigation_id": 1, "created_at": 1, "geo": 1, "detection.classification": 1}).sort("created_at", -1).limit(100)
    pts = []
    async for i in cur:
        for g in i.get("geo", []):
            pts.append({**g, "investigation_id": i["investigation_id"], "analysis_at": i.get("created_at"), "classification_verdict": i["detection"]["classification"]})
    reps = {}
    async for ind in get_db().indicators.find({"type": "ip", "source": {"$ne": None}}, {"_id": 0, "value": 1, "reputation": 1, "details": 1, "status": 1}):
        if ind["status"] == "ok":
            reps[ind["value"]] = {"reputation": ind["reputation"], "summary": ind["details"].get("summary")}
    for p in pts:
        p["reputation"] = reps.get(p["ip"])
    return {"points": pts}
