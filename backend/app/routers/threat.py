import re
import httpx
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File
from ..config import settings
from ..schemas import ValueIn
from ..security import current_user, rate_limit, audit
from ..services import net, email_parser as ep, detector
from ..services.intel import intel
from ..services.geo import geolocate

router = APIRouter(tags=["threat-intelligence"], dependencies=[Depends(rate_limit(30))])


def _bad(e):
    return HTTPException(422, str(e))


@router.post("/api/threat/url-check")
async def url_check(body: ValueIn, user=Depends(current_user)):
    try:
        url = net.validate_url(body.value)
    except ValueError as e:
        raise _bad(e)
    await audit(user["id"], "url_check", detail=url[:100])
    return {"indicator": url, "type": "url", "results": await intel.check("url", url)}


@router.post("/api/threat/domain-check")
async def domain_check(body: ValueIn, user=Depends(current_user)):
    try:
        d = net.validate_domain(body.value)
    except ValueError as e:
        raise _bad(e)
    await audit(user["id"], "domain_check", detail=d)
    return {"indicator": d, "type": "domain", "results": await intel.check("domain", d)}


@router.post("/api/threat/ip-check")
async def ip_check(body: ValueIn, user=Depends(current_user)):
    ip = body.value.strip()
    kind = net.classify_ip(ip)
    if kind == "invalid":
        raise _bad("Invalid IP address")
    await audit(user["id"], "ip_check", detail=ip)
    if kind != "public":
        return {"indicator": ip, "type": "ip", "classification": kind, "results": [], "geo": await geolocate(ip),
                "message": f"{kind.replace('_', ' ').title()} address: external reputation and geolocation lookups are not performed."}
    results = await intel.check("ip", ip)
    return {"indicator": ip, "type": "ip", "classification": kind, "results": results, "geo": await geolocate(ip)}


@router.post("/api/threat/hash-check")
async def hash_check(body: ValueIn, user=Depends(current_user)):
    try:
        h = net.validate_hash(body.value)
    except ValueError as e:
        raise _bad(e)
    await audit(user["id"], "hash_check", detail=h)
    return {"indicator": h, "type": "hash", "results": await intel.check("hash", h)}


@router.get("/api/threat/nft-contract-metadata")
async def nft_contract_metadata(contract_address: str, user=Depends(current_user)):
    address = contract_address.strip()
    if not re.fullmatch(r"0x[a-fA-F0-9]{40}", address):
        raise HTTPException(422, "Invalid Ethereum contract address")
    if not settings.alchemy_key:
        raise HTTPException(503, "NFT contract lookup is not configured. Set ALCHEMY_API_KEY on the backend.")

    url = f"https://eth-mainnet.g.alchemy.com/nft/v3/{settings.alchemy_key}/getContractMetadata"
    try:
        async with httpx.AsyncClient(timeout=settings.http_timeout) as client:
            response = await client.get(url, params={"contractAddress": address})
    except httpx.TimeoutException:
        raise HTTPException(504, "Alchemy NFT metadata lookup timed out.")
    except httpx.RequestError:
        raise HTTPException(502, "Could not reach the Alchemy NFT API.")

    if response.status_code == 404:
        raise HTTPException(404, "Alchemy returned no NFT contract metadata.")
    if response.status_code == 429:
        raise HTTPException(503, "Alchemy rate limit reached. Try again shortly.")
    if response.status_code != 200:
        raise HTTPException(502, f"Alchemy returned HTTP {response.status_code}.")

    try:
        metadata = response.json()
    except ValueError:
        raise HTTPException(502, "Alchemy returned invalid JSON.")
    if not isinstance(metadata, dict) or not metadata.get("address"):
        raise HTTPException(502, "Alchemy returned an unexpected metadata response.")

    await audit(user["id"], "nft_contract_metadata_lookup", detail=address)
    return metadata


@router.post("/api/attachment/analyze")
async def attachment_analyze(file: UploadFile = File(...), user=Depends(current_user)):
    """The file is read into memory, hashed and discarded: never executed, never stored, never uploaded to third parties.
    Only its SHA-256 is looked up on VirusTotal."""
    data = await file.read(settings.max_upload_bytes + 1)
    if len(data) > settings.max_upload_bytes:
        raise HTTPException(413, f"File exceeds {settings.max_upload_bytes // (1024 * 1024)} MB limit")
    a = ep.analyze_attachment(file.filename or "unnamed", file.content_type or "", data)
    a["high_risk_extension"] = a["extension"] in detector.DANGEROUS_EXT
    results = await intel.check("hash", a["sha256"])
    await audit(user["id"], "attachment_analyzed", detail=a["sha256"])
    return {"analysis": a, "results": results, "note": "File content was not stored or uploaded; only its SHA-256 hash was checked."}


@router.get("/api/geolocation/{ip}")
async def geo(ip: str, user=Depends(current_user)):
    if net.classify_ip(ip) == "invalid":
        raise _bad("Invalid IP address")
    return await geolocate(ip)
