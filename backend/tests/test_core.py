"""Unit tests for the pure analysis engine (no DB or network needed)."""
import os
import pytest
from app.services import email_parser as ep, forensics as fo, detector as de, evidence as ev, net, report
from app.services.intel import Window, result
from app.schemas import NoteIn, ProfileUpdate, RegisterIn, VerifyIn
from pydantic import ValidationError

S = os.path.join(os.path.dirname(__file__), "..", "sample_data")


def run(name_or_bytes, intel=()):
    raw = open(os.path.join(S, name_or_bytes), "rb").read() if isinstance(name_or_bytes, str) else name_or_bytes
    p = ep.parse_email(raw); fx = fo.analyze_headers(p)
    return p, fx, de.finalize(p, fx, de.run_rules(p, fx), list(intel))


def test_normal_email_is_safe():
    _, _, d = run("02_legitimate_newsletter.eml")
    assert d["classification"] == "SAFE" and d["risk_score"] < 20


def test_phishing_is_malicious_and_explainable():
    _, _, d = run("01_phishing_spoofed_paypal.eml")
    assert d["classification"] == "MALICIOUS" and d["category"].startswith("Phishing")
    assert all(f["evidence"] for f in d["findings"])


def test_spoofed_sender_detected():
    p, fx, d = run("01_phishing_spoofed_paypal.eml")
    codes = {a["code"] for a in fx["anomalies"]}
    assert {"reply_to_mismatch", "spf_fail", "dmarc_fail"} <= codes
    assert any(f["id"] == "lookalike_domain" for f in d["findings"])


def test_suspicious_url_and_anchor_mismatch():
    p, _, d = run("01_phishing_spoofed_paypal.eml")
    f = next(f for f in d["findings"] if f["id"] == "suspicious_url")
    assert "points to" in " ".join(f["evidence"])


def test_private_ip_not_public():
    assert net.classify_ip("10.0.0.5") == "private" and net.classify_ip("127.0.0.1") == "loopback" and net.classify_ip("8.8.8.8") == "public"
    _, fx, _ = run("01_phishing_spoofed_paypal.eml")
    assert "10.0.0.5" not in fx["origin_ips"]


def test_suspicious_attachment():
    p, _, d = run("03_invoice_disguised_attachment.eml")
    assert "double_extension" in p["attachments"][0]["flags"] and len(p["attachments"][0]["sha256"]) == 64
    assert d["classification"] == "MALICIOUS"


def test_malformed_email_does_not_crash():
    p, _, d = run(b"\x00\xff garbage not an email")
    assert p["malformed"] and d["classification"] == "INCONCLUSIVE"


def test_missing_headers_is_inconclusive_not_safe():
    p = ep.parse_any("Hello, please see the notes at https://example.org/a")
    fx = fo.analyze_headers(p); d = de.finalize(p, fx, de.run_rules(p, fx), [])
    assert d["classification"] == "INCONCLUSIVE"


def test_unavailable_intel_never_changes_verdict():
    base = run("02_legitimate_newsletter.eml")[2]["risk_score"]
    r = result("url", "https://x.example", "VirusTotal", "not_configured")
    assert run("02_legitimate_newsletter.eml", [r])[2]["risk_score"] == base


def test_verified_intel_raises_risk():
    r = result("url", "https://x.example", "Google Safe Browsing", "ok", "malicious", {"summary": "SOCIAL_ENGINEERING"})
    d = run("02_legitimate_newsletter.eml", [r])[2]
    assert d["classification"] == "MALICIOUS"


def test_quota_window():
    w = Window(2, 60)
    assert w.allow() and w.allow() and not w.allow()


def test_evidence_chain_detects_tampering():
    prev, events = ev.GENESIS, []
    for i, t in enumerate(["EVIDENCE_COLLECTED", "ANALYSIS_COMPLETED", "NOTE_ADDED"], 1):
        e = ev.make_event("INV-1", i, t, ev.sha256_bytes(t.encode()), {"n": i}, "a@b.c", prev); events.append(e); prev = e["event_hash"]
    assert ev.verify_chain(events)["valid"]
    events[1]["metadata"]["n"] = 999            # modify history
    res = ev.verify_chain(events)
    assert not res["valid"] and res["broken_at_seq"] == 2


def test_url_validation_blocks_ssrf_targets():
    for bad in ("http://localhost/a", "http://10.1.1.1/", "file:///etc/passwd", "ftp://x.com", "http://127.0.0.1"):
        try:
            net.validate_url(bad); assert False, bad
        except ValueError:
            pass
    assert net.validate_url("https://example.com/path")


def test_profile_and_note_validation_rejects_blank_values():
    with pytest.raises(ValidationError):
        RegisterIn(name="  ", email="user@example.com", password="Password1")
    with pytest.raises(ValidationError):
        ProfileUpdate(name="  ")
    with pytest.raises(ValidationError):
        ProfileUpdate(new_password="        ")
    with pytest.raises(ValidationError):
        NoteIn(text="   ")
    with pytest.raises(ValidationError):
        VerifyIn(investigation_id="INV-1", sha256="not-a-sha256")
    assert VerifyIn(investigation_id="INV-1", sha256=" " * 3).sha256 is None


def test_pdf_builds():
    p, fx, d = run("01_phishing_spoofed_paypal.eml")
    inv = {"investigation_id": "INV-T", "created_at": "2026-11-30T00:00:00+00:00", "status": "New", "source": "demo", "analyst": {"name": "T", "email": "t@t"},
           "email": {"from": p["from"], "reply_to": p["reply_to"], "return_path": p["return_path"], "to": p["to"], "subject": p["subject"], "date": p["date"], "message_id": p["message_id"], "attachments": p["attachments"]},
           "forensics": fx, "detection": d, "geo": [], "evidence": {"sha256": "ab" * 32, "size": 10}, "ai_summary": None}
    pdf = report.build_pdf(inv, [], [], {"valid": True, "events_checked": 0})
    assert pdf[:4] == b"%PDF" and len(pdf) > 3000
