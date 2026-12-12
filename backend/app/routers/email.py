import os, mailbox, tempfile
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Query
from ..config import settings
from ..db import get_db
from ..schemas import AnalyzeIn, HeaderIn
from ..security import current_user, rate_limit, audit
from ..services import email_parser as ep
from ..services.pipeline import investigate

router = APIRouter(prefix="/api/email", tags=["email"], dependencies=[Depends(rate_limit(20))])
SAMPLES = os.path.join(os.path.dirname(__file__), "..", "..", "sample_data")


async def _run(user, raw, parsed, source, lookups, filename=None):
    if not parsed["has_headers"] and not parsed["has_body"]:
        raise HTTPException(422, "Could not read any email content. Provide a valid .eml, headers or message text.")
    inv = await investigate(get_db(), user, raw, parsed, source, lookups, filename)
    await audit(user["id"], f"analyze_{source}", inv["investigation_id"])
    return inv


@router.post("/upload")
async def upload(file: UploadFile = File(...), lookups: bool = Query(True), user=Depends(current_user)):
    name = (file.filename or "").lower()
    if not name.endswith((".eml", ".txt", ".mbox")):
        raise HTTPException(415, "Only .eml, .mbox (or .txt headers) files are accepted")
    raw = await file.read(settings.max_upload_bytes + 1)  # content is parsed in memory, never executed or written to disk
    if len(raw) > settings.max_upload_bytes:
        raise HTTPException(413, f"File exceeds {settings.max_upload_bytes // (1024 * 1024)} MB limit")
    if not raw.strip():
        raise HTTPException(422, "File is empty")
    if name.endswith(".mbox"):
        return await _run_mbox(user, raw, lookups, file.filename)
    return await _run(user, raw, ep.parse_email(raw), "upload", lookups, file.filename)


def split_mbox(raw: bytes, limit: int) -> list[bytes]:
    """Split an mbox mailbox into individual RFC-822 messages (parsed in a temp file that is removed immediately; nothing is executed)."""
    with tempfile.NamedTemporaryFile(suffix=".mbox", delete=False) as t:
        t.write(raw)
        path = t.name
    try:
        box = mailbox.mbox(path)
        out = [m.as_bytes() for _, m in zip(range(limit), box)]
        box.close()
        return out
    finally:
        os.unlink(path)


async def _run_mbox(user, raw, lookups, filename):
    msgs = split_mbox(raw, settings.max_mbox_messages)
    if not msgs:
        raise HTTPException(422, "No messages found in the mailbox file")
    results = []
    for i, m in enumerate(msgs, 1):
        p = ep.parse_email(m)
        if p["has_headers"] or p["has_body"]:
            results.append(await _run(user, m, p, "mailbox", lookups, f"{filename}#{i}"))
    if not results:
        raise HTTPException(422, "Could not read any email content from the mailbox file")
    first = dict(results[0])
    first["mailbox"] = {"messages_analysed": len(results), "investigation_ids": [r["investigation_id"] for r in results],
                        "note": f"Each message became its own investigation (max {settings.max_mbox_messages} per upload); the first is shown."}
    return first


@router.post("/analyze")
async def analyze(body: AnalyzeIn, lookups: bool = Query(True), user=Depends(current_user)):
    raw = body.content.encode("utf-8", "replace")
    return await _run(user, raw, ep.parse_any(body.content), "paste", lookups)


@router.post("/header-analysis")
async def header_analysis(body: HeaderIn, lookups: bool = Query(True), user=Depends(current_user)):
    raw = (body.headers.strip() + "\n\n").encode("utf-8", "replace")
    parsed = ep.parse_email(raw)
    if not parsed["has_headers"]:
        raise HTTPException(422, "No valid email headers found")
    return await _run(user, raw, parsed, "headers", lookups)


def _samples():
    return sorted(f for f in os.listdir(SAMPLES) if f.endswith(".eml"))


@router.get("/samples")
async def samples(user=Depends(current_user)):
    return [{"name": n, "label": n[3:-4].replace("_", " ").title()} for n in _samples()]


@router.post("/samples/{name}")
async def run_sample(name: str, lookups: bool = Query(True), user=Depends(current_user)):
    if name not in _samples():  # whitelist => no path traversal
        raise HTTPException(404, "Sample not found")
    raw = open(os.path.join(SAMPLES, name), "rb").read()
    return await _run(user, raw, ep.parse_email(raw), "demo", lookups, name)
