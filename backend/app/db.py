import logging
from .config import settings

log = logging.getLogger("threatintel")
_db = None


def get_db():
    global _db
    if _db is None:
        if settings.use_mock_db:
            from mongomock_motor import AsyncMongoMockClient
            client = AsyncMongoMockClient()
        else:
            from motor.motor_asyncio import AsyncIOMotorClient
            client = AsyncIOMotorClient(settings.mongo_uri, serverSelectionTimeoutMS=5000)
        _db = client[settings.db_name]
    return _db


async def init_db():
    db = get_db()
    await db.users.create_index("email", unique=True)
    await db.users.create_index("id", unique=True)
    await db.investigations.create_index("investigation_id", unique=True)
    await db.investigations.create_index([("user_id", 1), ("created_at", -1)])
    await db.investigations.create_index("detection.classification")
    await db.indicators.create_index("investigation_id")
    await db.indicators.create_index([("type", 1), ("value", 1)])
    await db.evidence.create_index([("investigation_id", 1), ("seq", 1)], unique=True)
    await db.evidence_files.create_index("investigation_id", unique=True)
    await db.audit_logs.create_index([("timestamp", -1)])
    if not settings.use_mock_db:  # server-side validation as a second line of defence
        try:
            await db.command({"collMod": "users", "validator": {"$jsonSchema": {"bsonType": "object", "required": ["id", "email", "password_hash", "role", "created_at"],
                              "properties": {"role": {"enum": ["admin", "analyst", "user"]}}}}})
        except Exception:
            try:
                await db.create_collection("users", validator={"$jsonSchema": {"bsonType": "object", "required": ["id", "email", "password_hash", "role", "created_at"],
                                           "properties": {"role": {"enum": ["admin", "analyst", "user"]}}}})
            except Exception as e:
                log.warning("Could not apply Mongo validator: %s", e)
