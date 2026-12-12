"""End-to-end investigation: parse -> forensics -> rules -> IOC lookups -> geolocation -> verdict -> evidence ledger."""
import asyncio, uuid
from datetime import datetime, timezone
from . import email_parser as ep, forensics as fo, detector as de, iocs as io_, evidence as ev, ml
from .intel import intel
from .geo import geolocate
from . import chain_anchor
from .net import now_iso

LIMITS = {"url": 8, "domain": 8, "ip": 5, "hash": 5}


def new_id() -> str:
    return f"INV-{datetime.now(timezone.utc):%Y%m%d}-{uuid.uuid4().hex[:6].upper()}"


async def investigate(db, user: dict, raw: bytes, parsed: dict, source: str, lookups: bool = True, filename: str | None = None) -> dict:
    inv_id, started = new_id(), now_iso()
    fx = fo.analyze_headers(parsed)
    findings = de.run_rules(parsed, fx)
    ml_pred = ml.predict(parsed["subject"], parsed["body"]) if parsed["body"] else {"rf": {"status": "skipped"}, "distilbert": {"status": "skipped"}, "ml_score": None}
    findings += ml.ml_findings(ml_pred)
    indicators = io_.extract_iocs(parsed, fx)

    # pick lookups under per-type limits (protect free-tier quotas)
    picked, counts, skipped = [], {}, []
    for i in indicators:
        if i["type"] not in LIMITS:
            continue
        counts[i["type"]] = counts.get(i["type"], 0) + 1
        (picked if counts[i["type"]] <= LIMITS[i["type"]] else skipped).append(i)
    intel_results = await intel.check_many([(i["type"], i["value"]) for i in picked]) if lookups else []
    lookup_done = now_iso()
    for i in skipped:
        intel_results.append({"type": i["type"], "value": i["value"], "source": "—", "status": "skipped", "reputation": "unknown", "details": {}, "message": "Skipped: per-investigation lookup limit.", "checked_at": lookup_done})

    public_ips = [i["value"] for i in indicators if i["type"] == "ip"][:8]
    geo = list(await asyncio.gather(*[geolocate(ip) for ip in public_ips])) if lookups else []
    for h in fx["hops"]:  # also record private/reserved hop IPs (never geolocated)
        for ip in h["ips"]:
            if ip["kind"] != "public" and not any(g["ip"] == ip["ip"] for g in geo):
                geo.append(await geolocate(ip["ip"]))

    for r in intel_results:
        if r["status"] == "ok":
            fx["timeline"].append({"time": r["checked_at"], "label": f"{r['source']} lookup: {r['type']} {r['value'][:40]}", "source": "intel"})
    fx["timeline"].sort(key=lambda t: t["time"])
    detection = de.finalize(parsed, fx, findings, intel_results)

    investigation = {
        "investigation_id": inv_id, "user_id": user["id"], "analyst": {"id": user["id"], "name": user["name"], "email": user["email"]},
        "status": "New", "source": source, "created_at": started, "deleted": False, "notes": [], "ai_summary": None,
        "email": {"from": parsed["from"], "sender": parsed["sender"], "reply_to": parsed["reply_to"], "return_path": parsed["return_path"], "to": parsed["to"],
                  "subject": parsed["subject"], "date": parsed["date"], "message_id": parsed["message_id"], "body_excerpt": parsed["body"][:4000],
                  "urls": parsed["urls"], "attachments": parsed["attachments"], "anchors": parsed["anchors"][:20], "headers": parsed["headers"][:80], "had_headers": parsed["has_headers"]},
        "forensics": fx, "detection": detection, "ml": ml_pred, "geo": geo,
        "ioc_counts": {t: sum(1 for i in indicators if i["type"] == t) for t in ("ip", "domain", "url", "hash", "email")},
        "evidence": {"sha256": ev.sha256_bytes(raw), "size": len(raw), "filename": (filename or "pasted-content")[:120]},
    }
    await db.investigations.insert_one(dict(investigation))
    await db.evidence_files.insert_one({"investigation_id": inv_id, "data": raw})

    ind_docs = []
    for i in indicators:
        base = {"investigation_id": inv_id, "user_id": user["id"], "indicator_id": uuid.uuid4().hex, "type": i["type"], "value": i["value"], "context": i["context"]}
        rs = [r for r in intel_results if r["type"] == i["type"] and r["value"] == i["value"]]
        if rs:
            ind_docs += [{**base, "indicator_id": uuid.uuid4().hex, "source": r["source"], "status": r["status"], "reputation": r["reputation"], "details": r["details"], "message": r["message"], "checked_at": r["checked_at"]} for r in rs]
        else:
            ind_docs.append({**base, "source": None, "status": "not_applicable", "reputation": "unknown", "details": {}, "message": "No lookup service applies to this indicator type.", "checked_at": None})
    if ind_docs:
        await db.indicators.insert_many([dict(d) for d in ind_docs])

    # append-only ledger
    chain = [("EVIDENCE_COLLECTED", investigation["evidence"]["sha256"], {"size": len(raw), "filename": investigation["evidence"]["filename"]}),
             ("ANALYSIS_COMPLETED", ev.sha256_obj({"detection": detection, "forensics_auth": fx["authentication"]}), {"classification": detection["classification"], "risk_score": detection["risk_score"]}),
             ("INTEL_LOOKUPS_COMPLETED", ev.sha256_obj(sorted([(r["source"], r["value"], r["status"], r["reputation"]) for r in intel_results])), {"lookups": len(intel_results)})]
    prev = ev.GENESIS
    for n, (t, sha, meta) in enumerate(chain, 1):
        e = ev.make_event(inv_id, n, t, sha, meta, user["email"], prev)
        await db.evidence.insert_one(dict(e)); prev = e["event_hash"]
    last_hash = prev
    anchor = await chain_anchor.anchor(inv_id, last_hash)
    if anchor["status"] == "anchored":
        await append_event(db, inv_id, "BLOCKCHAIN_ANCHORED", last_hash, {"tx": anchor["tx_hash"], "network": anchor["network"]}, user["email"])
    investigation["evidence"]["anchor"] = anchor
    await db.investigations.update_one({"investigation_id": inv_id}, {"$set": {"evidence.anchor": anchor}})
    investigation["indicators"] = ind_docs
    return investigation


async def append_event(db, inv_id: str, etype: str, sha: str, meta: dict, actor: str):
    last = await db.evidence.find({"investigation_id": inv_id}).sort("seq", -1).limit(1).to_list(1)
    e = ev.make_event(inv_id, (last[0]["seq"] + 1) if last else 1, etype, sha, meta, actor, last[0]["event_hash"] if last else ev.GENESIS)
    await db.evidence.insert_one(dict(e))
    return e
