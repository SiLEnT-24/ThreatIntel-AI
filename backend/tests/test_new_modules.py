"""Tests for ML (TF-IDF + Random Forest), .mbox upload, GeoLite2 fallback and blockchain-anchor fallback."""
import os
os.environ.update(USE_MOCK_DB="true", JWT_SECRET="test-secret-test-secret-test-secret", VIRUSTOTAL_API_KEY="", ABUSEIPDB_API_KEY="", GOOGLE_SAFE_BROWSING_API_KEY="", OPENROUTER_API_KEY="", ALCHEMY_API_KEY="", CHAIN_RPC_URL="", CHAIN_CONTRACT_ADDRESS="", CHAIN_PRIVATE_KEY="")
import asyncio, pytest
from fastapi.testclient import TestClient
from app.main import app
from app.services import ml, chain_anchor

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "sample_data")


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def auth(c):
    from app.security import _hits
    _hits.clear()
    pw = {"name": "ML Admin", "email": "ml@test.io", "password": "Passw0rdTest"}
    r = c.post("/api/auth/login", json=pw | {})
    if r.status_code != 200:
        r = c.post("/api/auth/register", json=pw)
    return {"Authorization": "Bearer " + r.json()["token"]}


def test_ml_separates_phish_from_legit():
    bad = ml.predict("Urgent", "Your account is suspended. Verify your password immediately via this link")
    good = ml.predict("Notes", "Hi, attached are the meeting minutes from Thursday, thanks")
    assert bad["rf"]["status"] == "ok" and bad["ml_score"] > good["ml_score"]
    assert ml.ml_findings(bad) and not ml.ml_findings(good)


def test_anchor_not_configured():
    r = asyncio.run(chain_anchor.anchor("INV-1", "a" * 64))
    assert r["status"] == "not_configured"


def test_investigation_has_ml_and_anchor(client):
    h = auth(client)
    name = sorted(f for f in os.listdir(SAMPLES) if f.startswith("01"))[0]
    inv = client.post(f"/api/email/samples/{name}?lookups=false", headers=h).json()
    assert inv["ml"]["rf"]["status"] == "ok"
    assert inv["evidence"]["anchor"]["status"] == "not_configured"


def test_mbox_upload(client):
    h = auth(client)
    parts = []
    for f in sorted(os.listdir(SAMPLES))[:2]:
        raw = open(os.path.join(SAMPLES, f), "rb").read().decode("utf-8", "replace")
        parts.append("From sender@example.com Mon Jan  1 00:00:00 2024\n" + raw.replace("\r\n", "\n") + "\n")
    r = client.post("/api/email/upload?lookups=false", headers=h, files={"file": ("box.mbox", "".join(parts).encode(), "application/mbox")})
    assert r.status_code == 200, r.text
    assert r.json()["mailbox"]["messages_analysed"] == 2
