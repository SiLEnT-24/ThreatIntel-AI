import time, uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
import bcrypt, jwt
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from .config import settings
from .db import get_db
from .services.net import now_iso

bearer = HTTPBearer(auto_error=False)
ROLES = ("admin", "analyst", "user")


def hash_password(p: str) -> str:
    return bcrypt.hashpw(p.encode()[:72], bcrypt.gensalt(12)).decode()


def verify_password(p: str, h: str) -> bool:
    try:
        return bcrypt.checkpw(p.encode()[:72], h.encode())
    except ValueError:
        return False


def create_token(user: dict) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": user["id"], "role": user["role"], "iat": now}, settings.jwt_secret, algorithm="HS256")


async def current_user(cred: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
    if not cred:
        raise HTTPException(401, "Authentication required")
    try:
        payload = jwt.decode(cred.credentials, settings.jwt_secret, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "Session expired. Please log in again.")
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid token")
    user = await get_db().users.find_one({"id": payload["sub"]}, {"_id": 0})
    if not user or not user.get("is_active", True):
        raise HTTPException(401, "Account unavailable")
    return user


def require_roles(*roles):
    async def dep(user: dict = Depends(current_user)):
        if user["role"] not in roles:
            raise HTTPException(403, "Insufficient permissions")
        return user
    return dep


def scope(user: dict) -> dict:
    """Admins and analysts see all cases; standard users only their own."""
    return {} if user["role"] in ("admin", "analyst") else {"user_id": user["id"]}


_hits = defaultdict(deque)


def rate_limit(n: int, per: int = 60):
    async def dep(request: Request):
        key = (request.client.host if request.client else "?", request.url.path)
        q, now = _hits[key], time.monotonic()
        while q and now - q[0] > per:
            q.popleft()
        if len(q) >= n:
            raise HTTPException(429, "Too many requests. Please slow down.")
        q.append(now)
    return dep


async def audit(user_id: str | None, action: str, investigation_id: str | None = None, detail: str | None = None):
    await get_db().audit_logs.insert_one({"id": uuid.uuid4().hex, "user_id": user_id, "action": action, "investigation_id": investigation_id, "detail": (detail or "")[:300], "timestamp": now_iso()})
