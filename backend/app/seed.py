"""Create demo accounts and analyse the bundled safe sample emails.  Run:  python -m app.seed"""
import asyncio, os, secrets, uuid
from .db import get_db, init_db
from .security import hash_password
from .services import email_parser as ep
from .services.pipeline import investigate
from .services.net import now_iso
from .routers.email import SAMPLES, _samples


async def main():
    await init_db(); db = get_db()
    pw = os.getenv("DEMO_PASSWORD") or ("Demo" + secrets.token_hex(4) + "9")
    users = {}
    for role, email in (("admin", "admin@threatintel.demo"), ("analyst", "analyst@threatintel.demo"), ("user", "user@threatintel.demo")):
        u = await db.users.find_one({"email": email}, {"_id": 0})
        if not u:
            u = {"id": uuid.uuid4().hex, "name": role.title() + " Demo", "email": email, "password_hash": hash_password(pw), "role": role, "is_active": True, "created_at": now_iso()}
            await db.users.insert_one(dict(u)); print(f"created {email} ({role})")
        users[role] = u
    if await db.investigations.count_documents({"user_id": users["analyst"]["id"]}) == 0:
        for n in _samples():
            raw = open(os.path.join(SAMPLES, n), "rb").read()
            inv = await investigate(db, users["analyst"], raw, ep.parse_email(raw), "demo", True, n)
            print("analysed", n, "->", inv["detection"]["classification"], inv["detection"]["risk_score"])
    print(f"\nDemo password (only shown for newly created accounts): {pw}")

if __name__ == "__main__":
    asyncio.run(main())
