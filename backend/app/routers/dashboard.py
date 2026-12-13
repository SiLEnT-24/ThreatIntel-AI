from collections import Counter
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, Query
from ..config import settings
from ..db import get_db
from ..schemas import RoleIn
from ..security import current_user, require_roles, scope
from ..services.intel import intel
from ..services.net import now_iso

router = APIRouter(tags=["dashboard", "admin"])


@router.get("/api/dashboard/stats")
async def stats(user=Depends(current_user)):
    db, sc = get_db(), scope(user)
    base = {"deleted": {"$ne": True}, **sc}
    invs = await db.investigations.find(base, {"_id": 0, "investigation_id": 1, "created_at": 1, "status": 1, "email.subject": 1, "email.from": 1, "detection.classification": 1,
                                               "detection.risk_score": 1, "detection.severity": 1, "detection.category": 1}).sort("created_at", -1).to_list(5000)
    ids = [i["investigation_id"] for i in invs]
    cls = Counter(i["detection"]["classification"] for i in invs)
    sev = Counter(i["detection"]["severity"] for i in invs)
    ind = await db.indicators.find({"investigation_id": {"$in": ids}, "source": {"$ne": None}, "status": "ok"}, {"_id": 0}).sort("checked_at", -1).to_list(2000) if ids else []
    bad = [x for x in ind if x["reputation"] in ("malicious", "suspicious")]
    today = datetime.now(timezone.utc).date()
    days = {(today - timedelta(days=n)).isoformat(): 0 for n in range(13, -1, -1)}
    for i in invs:
        d = i["created_at"][:10]
        if d in days:
            days[d] += 1
    return {
        "totals": {"analysed": len(invs), "safe": cls["SAFE"], "suspicious": cls["SUSPICIOUS"], "malicious": cls["MALICIOUS"], "inconclusive": cls["INCONCLUSIVE"],
                   "high_risk": sum(1 for i in invs if i["detection"]["risk_score"] >= 65),
                   "suspicious_ips": len({x["value"] for x in bad if x["type"] == "ip"}), "malicious_urls": len({x["value"] for x in bad if x["type"] == "url" and x["reputation"] == "malicious"}),
                   "investigations": len(invs)},
        "distribution": [{"name": k, "value": cls[k]} for k in ("SAFE", "SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE")],
        "severity": [{"name": k, "value": sev[k]} for k in ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")],
        "timeline": [{"date": d, "investigations": n} for d, n in days.items()],
        "recent_alerts": [i for i in invs if i["detection"]["classification"] in ("MALICIOUS", "SUSPICIOUS")][:6],
        "recent_investigations": invs[:8],
        "latest_intel": bad[:8],
        "data_note": "All figures are computed from stored investigation records.",
    }


# ---------- admin ----------
admin = require_roles("admin")


@router.get("/api/admin/users")
async def users(user=Depends(admin)):
    rows = await get_db().users.find({}, {"_id": 0, "password_hash": 0}).sort("created_at", 1).to_list(1000)
    counts = Counter()
    async for i in get_db().investigations.find({}, {"user_id": 1, "_id": 0}):
        counts[i["user_id"]] += 1
    return [{**r, "investigations": counts[r["id"]]} for r in rows]


@router.patch("/api/admin/users/{uid}")
async def update_user(uid: str, body: RoleIn, user=Depends(admin)):
    if uid == user["id"]:
        raise HTTPException(400, "You cannot change your own role or status")
    upd = {k: v for k, v in body.model_dump().items() if v is not None}
    res = await get_db().users.update_one({"id": uid}, {"$set": upd})
    if not res.matched_count:
        raise HTTPException(404, "User not found")
    from ..security import audit
    await audit(user["id"], "admin_user_update", detail=f"{uid}: {upd}")
    return {"updated": True}


@router.get("/api/admin/audit-logs")
async def audit_logs(action: str | None = None, limit: int = Query(200, le=500), user=Depends(admin)):
    f = {"action": action} if action else {}
    logs = await get_db().audit_logs.find(f, {"_id": 0}).sort("timestamp", -1).limit(limit).to_list(limit)
    names = {u["id"]: u["email"] async for u in get_db().users.find({}, {"id": 1, "email": 1, "_id": 0})}
    return [{**l, "user_email": names.get(l["user_id"])} for l in logs]


@router.get("/api/admin/health")
async def health(user=Depends(admin)):
    db, ok = get_db(), True
    try:
        await db.command("ping") if not settings.use_mock_db else None
    except Exception:
        ok = False
    return {"time": now_iso(), "database": {"connected": ok, "mock": settings.use_mock_db},
            "integrations": {**{k: ("configured" if v else "not configured") for k, v in intel.configured().items()}, "OpenRouter": "configured" if settings.openrouter_key else "not configured", "IP-API": "no key required"},
            "counts": {c: await db[c].count_documents({}) for c in ("users", "investigations", "indicators", "evidence", "audit_logs")},
            "security": {"jwt_secret_from_env": not settings.jwt_secret_generated, "cors_origins": settings.origins, "max_upload_mb": settings.max_upload_bytes // (1024 * 1024)}}
