"""Integration tests: FastAPI + in-memory Mongo. Requires `pip install -r requirements-dev.txt`."""
import os
os.environ.update(USE_MOCK_DB="true", JWT_SECRET="test-secret-test-secret-test-secret", VIRUSTOTAL_API_KEY="", ABUSEIPDB_API_KEY="", GOOGLE_SAFE_BROWSING_API_KEY="", OPENROUTER_API_KEY="", ALCHEMY_API_KEY="", CHAIN_RPC_URL="", CHAIN_CONTRACT_ADDRESS="", CHAIN_PRIVATE_KEY="")
import jwt, pytest
from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
from app.main import app
from app.security import create_token

PW = {"name": "Test Admin", "email": "admin@test.io", "password": "Passw0rdTest"}


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def hdr(c):
    r = c.post("/api/auth/login", json={"email": PW["email"], "password": PW["password"]})
    if r.status_code != 200:
        r = c.post("/api/auth/register", json=PW)
    return {"Authorization": "Bearer " + r.json()["token"]}


def test_root_provides_api_links(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["docs"] == "/docs"
    assert response.json()["health"] == "/api/health"


def test_contact_recipient_uses_configured_admin_email(client, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "admin_email", "contact@example.com")
    response = client.get("/api/contact/recipient")
    assert response.status_code == 200
    assert response.json() == {"email": "contact@example.com"}


def test_contact_recipient_falls_back_to_registered_admin(client, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "admin_email", "")
    hdr(client)
    response = client.get("/api/contact/recipient")
    assert response.status_code == 200
    assert response.json() == {"email": PW["email"]}


def test_invalid_login(client):
    assert client.post("/api/auth/login", json={"email": "x@y.io", "password": "nope12345"}).status_code == 401


def test_requires_auth(client):
    assert client.get("/api/investigations").status_code == 401


def test_expired_token(client):
    t = jwt.encode({"sub": "x", "exp": datetime.now(timezone.utc) - timedelta(minutes=1)}, os.environ["JWT_SECRET"], algorithm="HS256")
    r = client.get("/api/auth/profile", headers={"Authorization": "Bearer " + t})
    assert r.status_code == 401 and "expired" in r.json()["detail"].lower()


def test_tokens_expire_by_default():
    token = create_token({"id": "test-user", "role": "user"})
    payload = jwt.decode(token, os.environ["JWT_SECRET"], algorithms=["HS256"])
    assert "exp" in payload


def test_full_workflow_and_tamper_detection(client):
    h = hdr(client)
    inv = client.post("/api/email/samples/01_phishing_spoofed_paypal.eml?lookups=false", headers=h).json()
    iid = inv["investigation_id"]
    assert inv["detection"]["classification"] == "MALICIOUS"
    assert client.post("/api/evidence/verify", json={"investigation_id": iid}, headers=h).json()["verified"] is True
    assert client.get(f"/api/reports/{iid}/pdf", headers=h).content[:4] == b"%PDF"
    s = client.get("/api/dashboard/stats", headers=h).json()
    assert s["totals"]["malicious"] >= 1
    # tamper with the stored analysis directly in the database -> verification must now fail
    import asyncio
    from app.db import get_db
    asyncio.run(get_db().investigations.update_one({"investigation_id": iid}, {"$set": {"detection.risk_score": 1}}))
    r = client.post("/api/evidence/verify", json={"investigation_id": iid}, headers=h).json()
    assert r["verified"] is False and r["status"] == "TAMPERING_DETECTED"


def test_upload_validation(client):
    h = hdr(client)
    assert client.post("/api/email/upload", files={"file": ("a.exe", b"MZ")}, headers=h).status_code == 415
    assert client.post("/api/email/upload", files={"file": ("a.eml", b"")}, headers=h).status_code == 422


def test_url_check_rejects_internal(client):
    assert client.post("/api/threat/url-check", json={"value": "http://127.0.0.1/x"}, headers=hdr(client)).status_code == 422


def test_unconfigured_services_are_marked_not_faked(client):
    r = client.post("/api/threat/domain-check", json={"value": "example.com"}, headers=hdr(client)).json()
    assert r["results"][0]["status"] == "not_configured" and r["results"][0]["reputation"] == "unknown"


def test_nft_contract_metadata_lookup(client, monkeypatch):
    from app.config import settings
    from app.routers import threat

    address = "0x" + "a" * 40
    metadata = {"address": address, "name": "Test Collection", "tokenType": "ERC721"}
    calls = []

    class MockResponse:
        status_code = 200

        def json(self):
            return metadata

    class MockAsyncClient:
        def __init__(self, timeout):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return None

        async def get(self, url, params):
            calls.append((url, params))
            return MockResponse()

    auth_headers = hdr(client)
    monkeypatch.setattr(settings, "alchemy_key", "")
    missing_key = client.get(f"/api/threat/nft-contract-metadata?contract_address={address}", headers=auth_headers)
    assert missing_key.status_code == 503

    monkeypatch.setattr(settings, "alchemy_key", "test-alchemy-key")
    monkeypatch.setattr(threat.httpx, "AsyncClient", MockAsyncClient)
    response = client.get(f"/api/threat/nft-contract-metadata?contract_address={address}", headers=auth_headers)

    assert response.status_code == 200
    assert response.json() == metadata
    assert calls == [
        (
            "https://eth-mainnet.g.alchemy.com/nft/v3/test-alchemy-key/getContractMetadata",
            {"contractAddress": address},
        )
    ]


def test_nft_contract_metadata_rejects_invalid_address(client):
    response = client.get(
        "/api/threat/nft-contract-metadata?contract_address=not-an-address",
        headers=hdr(client),
    )
    assert response.status_code == 422


def test_ai_assistant_returns_rule_based_answer(client, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "openrouter_key", "")
    headers = hdr(client)
    investigation = client.post(
        "/api/email/samples/01_phishing_spoofed_paypal.eml?lookups=false",
        headers=headers,
    ).json()
    response = client.post(
        "/api/ai/investigate",
        headers=headers,
        json={"investigation_id": investigation["investigation_id"], "question": "Why was this flagged?"},
    )

    assert response.status_code == 200
    assert response.json()["source"] == "rule-based"
    assert response.json()["answer"].startswith("Verdict:")


def test_ai_assistant_uses_openrouter(client, monkeypatch):
    from app.config import settings
    from app.services import ai

    calls = []

    class MockResponse:
        status_code = 200

        def json(self):
            return {"choices": [{"message": {"content": "OpenRouter analysis"}}]}

    class MockAsyncClient:
        def __init__(self, timeout):
            assert timeout == 12

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return None

        async def post(self, url, headers, json):
            calls.append((url, headers, json))
            return MockResponse()

    monkeypatch.setattr(settings, "openrouter_key", "test-openrouter-key")
    monkeypatch.setattr(settings, "openrouter_model", "test/model")
    monkeypatch.setattr(ai.httpx, "AsyncClient", MockAsyncClient)
    headers = hdr(client)
    investigation = client.post(
        "/api/email/samples/01_phishing_spoofed_paypal.eml?lookups=false",
        headers=headers,
    ).json()
    response = client.post(
        "/api/ai/investigate",
        headers=headers,
        json={"investigation_id": investigation["investigation_id"], "question": "Why was this flagged?"},
    )

    assert response.status_code == 200
    assert response.json()["source"] == "openrouter"
    assert response.json()["model"] == "test/model"
    assert response.json()["answer"] == "OpenRouter analysis"
    assert calls[0][0] == "https://openrouter.ai/api/v1/chat/completions"
    assert calls[0][1] == {"Authorization": "Bearer test-openrouter-key"}
    assert calls[0][2]["model"] == "test/model"
    assert calls[0][2]["messages"][0]["role"] == "system"
    assert "VERIFIED FINDINGS (JSON)" in calls[0][2]["messages"][1]["content"]


def test_ai_assistant_answers_general_questions(client, monkeypatch):
    from app.config import settings
    from app.security import _fails, _hits
    from app.services import ai

    _fails.clear()
    _hits.clear()
    calls = []

    class MockResponse:
        status_code = 200

        def json(self):
            return {"choices": [{"message": {"content": "**DMARC** helps prevent email spoofing.\n* It checks sender alignment."}}]}

    class MockAsyncClient:
        def __init__(self, timeout):
            assert timeout == 12

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return None

        async def post(self, url, headers, json):
            calls.append((url, headers, json))
            return MockResponse()

    monkeypatch.setattr(settings, "openrouter_key", "test-openrouter-key")
    monkeypatch.setattr(ai.httpx, "AsyncClient", MockAsyncClient)
    response = client.post(
        "/api/ai/chat",
        headers=hdr(client),
        json={"question": "What does DMARC do?"},
    )

    assert response.status_code == 200
    assert response.json()["answer"] == "DMARC helps prevent email spoofing.\n- It checks sender alignment."
    assert "*" not in response.json()["answer"]
    assert response.json()["source"] == "openrouter"
    assert calls[0][2]["messages"][0]["content"] == ai.GENERAL_SYSTEM
    assert calls[0][2]["messages"][1] == {"role": "user", "content": "What does DMARC do?"}


def test_ai_general_chat_requires_key_and_question(client, monkeypatch):
    from app.config import settings
    from app.security import _fails, _hits

    monkeypatch.setattr(settings, "openrouter_key", "")
    _fails.clear()
    _hits.clear()
    headers = hdr(client)

    missing_key = client.post("/api/ai/chat", headers=headers, json={"question": "What is phishing?"})
    blank_question = client.post("/api/ai/chat", headers=headers, json={"question": "  "})

    assert missing_key.status_code == 503
    assert "OPENROUTER_API_KEY" in missing_key.json()["detail"]
    assert blank_question.status_code == 422


def test_account_lockout_and_password_change_invalidates_token(client):
    from app.security import _fails, _hits
    _fails.clear(); _hits.clear()
    h = hdr(client)
    for _ in range(5):
        assert client.post("/api/auth/login", json={"email": PW["email"], "password": "WrongPass123"}).status_code == 401
    _hits.clear()
    assert client.post("/api/auth/login", json={"email": PW["email"], "password": PW["password"]}).status_code == 429
    _fails.clear(); _hits.clear()
    old = h
    r = client.patch("/api/auth/profile", headers=old, json={"current_password": PW["password"], "new_password": "Passw0rdTest"})
    assert r.status_code == 200 and "token" in r.json()
    import time; time.sleep(1.2)
    r2 = client.patch("/api/auth/profile", headers=old, json={"current_password": PW["password"], "new_password": "Passw0rdTest"})
    assert r2.status_code == 401
