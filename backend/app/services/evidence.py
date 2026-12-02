"""SHA-256 evidence hashing and a tamper-evident hash-chained ledger (NOT a decentralised blockchain)."""
import hashlib, json
from .net import now_iso

GENESIS = "0" * 64


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False)


def sha256_obj(obj) -> str:
    return sha256_bytes(canonical(obj).encode())


def compute_event_hash(e: dict) -> str:
    body = {k: e[k] for k in ("investigation_id", "seq", "event_type", "sha256", "metadata", "actor", "timestamp", "prev_hash")}
    return sha256_obj(body)


def make_event(investigation_id: str, seq: int, event_type: str, sha: str, metadata: dict, actor: str, prev_hash: str) -> dict:
    e = {"investigation_id": investigation_id, "seq": seq, "event_type": event_type, "sha256": sha,
         "metadata": metadata, "actor": actor, "timestamp": now_iso(), "prev_hash": prev_hash}
    e["event_hash"] = compute_event_hash(e)
    return e


def verify_chain(events: list[dict]) -> dict:
    prev, broken = GENESIS, None
    for i, e in enumerate(sorted(events, key=lambda x: x["seq"])):
        if e["seq"] != i + 1 or e["prev_hash"] != prev or compute_event_hash(e) != e["event_hash"]:
            broken = e["seq"]
            break
        prev = e["event_hash"]
    return {"valid": broken is None, "events_checked": len(events), "broken_at_seq": broken, "head": prev if broken is None else None}
