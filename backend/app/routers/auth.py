import uuid
from fastapi import APIRouter, Depends, HTTPException
from ..db import get_db
from ..schemas import RegisterIn, LoginIn, ProfileUpdate
from ..security import hash_password, verify_password, create_token, current_user, rate_limit, audit
from ..services.net import now_iso

router = APIRouter(prefix="/api/auth", tags=["auth"])


def public(u: dict) -> dict:
    return {k: u[k] for k in ("id", "name", "email", "role", "created_at") if k in u} | {"is_active": u.get("is_active", True)}


@router.post("/register", status_code=201, dependencies=[Depends(rate_limit(10))])
async def register(body: RegisterIn):
    db = get_db()
    email = body.email.lower()
    if await db.users.find_one({"email": email}):
        raise HTTPException(409, "An account with this email already exists")
    first = await db.users.count_documents({}) == 0  # first registered user becomes the administrator
    user = {"id": uuid.uuid4().hex, "name": body.name.strip(), "email": email, "password_hash": hash_password(body.password),
            "role": "admin" if first else "user", "is_active": True, "created_at": now_iso()}
    await db.users.insert_one(dict(user))
    await audit(user["id"], "register")
    return {"token": create_token(user), "user": public(user)}


@router.post("/login", dependencies=[Depends(rate_limit(10))])
async def login(body: LoginIn):
    db = get_db()
    user = await db.users.find_one({"email": body.email.lower()}, {"_id": 0})
    if not user or not user.get("is_active", True) or not verify_password(body.password, user["password_hash"]):
        await audit(user["id"] if user else None, "login_failed", detail=body.email[:80])
        raise HTTPException(401, "Invalid email or password")
    await audit(user["id"], "login")
    return {"token": create_token(user), "user": public(user)}


@router.get("/profile")
async def profile(user=Depends(current_user)):
    return public(user)


@router.patch("/profile")
async def update_profile(body: ProfileUpdate, user=Depends(current_user)):
    upd = {}
    if body.name:
        upd["name"] = body.name.strip()
    if body.new_password:
        if not body.current_password or not verify_password(body.current_password, user["password_hash"]):
            raise HTTPException(400, "Current password is incorrect")
        upd["password_hash"] = hash_password(body.new_password)
    if upd:
        await get_db().users.update_one({"id": user["id"]}, {"$set": upd})
        await audit(user["id"], "profile_updated")
    return public({**user, **{k: v for k, v in upd.items() if k != "password_hash"}})
