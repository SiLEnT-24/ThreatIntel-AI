"""Forensic PDF report built only from stored investigation data (ReportLab)."""
import io
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak

NAVY, BLUE = colors.HexColor("#0b1530"), colors.HexColor("#3b82f6")
CLS = {"MALICIOUS": "#dc2626", "SUSPICIOUS": "#f59e0b", "SAFE": "#16a34a", "INCONCLUSIVE": "#64748b"}


def _p(t, st):
    return Paragraph(escape(str(t if t is not None else "—"))[:1500], st)


def build_pdf(inv: dict, indicators: list[dict], events: list[dict], chain: dict) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
                            title=f"ThreatIntel AI Report {inv['investigation_id']}", author="ThreatIntel AI")
    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=8.8, leading=12)
    small = ParagraphStyle("s", parent=body, fontSize=7.6, leading=10)
    table_heading = ParagraphStyle("table-heading", parent=small, fontName="Helvetica-Bold", textColor=colors.white)
    h1 = ParagraphStyle("h1", parent=ss["Title"], textColor=NAVY, fontSize=20, alignment=0)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=BLUE, fontSize=12.5, spaceBefore=10, spaceAfter=4)
    d, e, f = inv["detection"], inv["email"], inv["forensics"]
    S = []

    def table(rows, widths, head=True):
        t = Table(rows, colWidths=widths, repeatRows=1 if head else 0)
        st = [("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cbd5e1")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
              ("ROWBACKGROUNDS", (0, 1 if head else 0), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")])]
        if head:
            st += [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white)]
        t.setStyle(TableStyle(st)); return t

    S += [Paragraph("ThreatIntel AI — Forensic Investigation Report", h1),
          _p(f"Investigation {inv['investigation_id']}  |  Generated from stored investigation data  |  Analyst: {inv['analyst']['name']}", small), Spacer(1, 6)]
    col = CLS.get(d["classification"], "#64748b")
    S.append(table([[Paragraph(f"<font color='{col}'><b>{d['classification']}</b></font>", h2), _p(f"Risk score {d['risk_score']}/100", body), _p(f"Severity {d['severity']}", body), _p(f"Category: {d['category']}", body)]], [45 * mm, 38 * mm, 32 * mm, 61 * mm], head=False))
    S += [Spacer(1, 4), _p(d["classification_note"], body)]

    S.append(Paragraph("1. Investigation & email metadata", h2))
    S.append(table([[_p(k, small), _p(v, small)] for k, v in [
        ("Investigation ID", inv["investigation_id"]), ("Created (UTC)", inv["created_at"]), ("Status", inv["status"]), ("Source", inv["source"]),
        ("From", e["from"]), ("Reply-To", e["reply_to"]["address"] or "—"), ("Return-Path", e["return_path"]["address"] or "—"), ("To", ", ".join(e["to"]) or "—"),
        ("Subject", e["subject"]), ("Date header", e["date"]), ("Message-ID", e["message_id"])]], [35 * mm, 141 * mm], head=False))

    S.append(Paragraph("2. Detection findings (explainable)", h2))
    rows = [[_p("Finding", table_heading), _p("Weight", table_heading), _p("Severity", table_heading), _p("Evidence", table_heading)]] + [[_p(x["title"], small), _p(f"+{x['weight']}", small), _p(x["severity"], small), _p("; ".join(x["evidence"][:3]), small)] for x in d["findings"]] or [[_p("No detection rules triggered", small)] * 4]
    S.append(table(rows, [48 * mm, 14 * mm, 18 * mm, 96 * mm]))
    S.append(_p(f"Rule score {d['rule_score']} + verified threat-intel adjustment {d['intel_adjustment']} = {d['risk_score']} (capped at 100).", small))

    S.append(Paragraph("3. Header forensics & authentication", h2))
    a = f["authentication"]
    S.append(table([[_p(m.upper(), small), _p(a[m]["result"], small), _p(a[m]["detail"], small)] for m in ("spf", "dkim", "dmarc")], [20 * mm, 22 * mm, 134 * mm], head=False))
    S.append(Spacer(1, 3))
    if f["hops"]:
        S.append(table([[_p("Hop", table_heading), _p("From", table_heading), _p("By", table_heading), _p("IPs", table_heading), _p("Timestamp (UTC)", table_heading)]] + [[_p(h["hop"], small), _p(h["from"], small), _p(h["by"], small), _p(", ".join(f"{i['ip']} ({i['kind']})" for i in h["ips"]) or "—", small), _p(h["timestamp"], small)] for h in f["hops"]], [10 * mm, 42 * mm, 42 * mm, 44 * mm, 38 * mm]))
    S += [Spacer(1, 3)] + [_p(f"• [{x['severity'].upper()}] {x['message']}", small) for x in f["anomalies"]]

    S.append(Paragraph("4. Threat intelligence results", h2))
    ti = [i for i in indicators if i.get("source")]
    rows = [[_p(h, table_heading) for h in ("Type", "Indicator", "Source", "Status", "Reputation", "Detail")]] + [[_p(i["type"], small), _p(i["value"][:60], small), _p(i["source"], small), _p(i["status"], small), _p(i["reputation"], small), _p(i.get("details", {}).get("summary") or i.get("message", ""), small)] for i in ti]
    S.append(table(rows if ti else [rows[0], [_p("No lookups recorded", small)] + [_p("", small)] * 5], [14 * mm, 42 * mm, 26 * mm, 20 * mm, 20 * mm, 54 * mm]))
    S.append(_p("Statuses other than 'ok' mean the check was NOT performed or returned no verdict; no result has been assumed.", small))

    S.append(Paragraph("5. IP intelligence (approximate geolocation)", h2))
    geo = inv.get("geo", [])
    S.append(table([[_p(h, table_heading) for h in ("IP", "Class", "Country", "Region/City", "ISP/ASN")]] + [[_p(g["ip"], small), _p(g["classification"], small), _p(g.get("country") or g.get("message"), small), _p(f"{g.get('region') or ''} {g.get('city') or ''}", small), _p(f"{g.get('isp') or ''} {g.get('asn') or ''}", small)] for g in geo] if geo else [[_p("No IP addresses extracted", table_heading)]], [34 * mm, 22 * mm, 38 * mm, 42 * mm, 40 * mm]))
    S.append(_p("Geolocation is approximate and must not be treated as the physical location or identity of an attacker.", small))

    S.append(Paragraph("6. Attachments", h2))
    at = e["attachments"]
    S.append(table([[_p(h, table_heading) for h in ("File", "Size", "Detected type", "Flags", "SHA-256")]] + [[_p(x["filename"], small), _p(x["size"], small), _p(x["detected_mime"] or x["declared_mime"], small), _p(", ".join(x["flags"]) or "none", small), _p(x["sha256"], small)] for x in at] if at else [[_p("No attachments", table_heading)]], [32 * mm, 14 * mm, 32 * mm, 30 * mm, 68 * mm]))

    S.append(Paragraph("7. Evidence integrity", h2))
    S.append(_p(f"Original email SHA-256: {inv['evidence']['sha256']} ({inv['evidence']['size']} bytes). Ledger chain valid: {chain['valid']} ({chain['events_checked']} events).", body))
    S.append(table([[_p(h, table_heading) for h in ("#", "Event", "Timestamp", "Event hash")]] + [[_p(x["seq"], small), _p(x["event_type"], small), _p(x["timestamp"][:19], small), _p(x["event_hash"][:40] + "…", small)] for x in events], [8 * mm, 46 * mm, 38 * mm, 84 * mm]))
    S.append(_p("Tamper-evident hash chain (each event embeds the previous event's hash). This is not a decentralised blockchain.", small))

    S.append(Paragraph("8. AI-generated summary (separate from verified findings)", h2))
    ai = inv.get("ai_summary")
    S.append(_p(ai["answer"] if ai else "No AI summary was generated for this investigation.", body))
    if ai:
        S.append(_p(f"Source: {ai['source']}. {ai['disclaimer']}", small))

    S.append(Paragraph("9. Recommendations", h2))
    S += [_p(f"{i}. {r}", body) for i, r in enumerate(d["recommendations"], 1)]
    doc.build(S, onFirstPage=_foot, onLaterPages=_foot)
    return buf.getvalue()


def _foot(c, doc):
    c.saveState(); c.setFont("Helvetica", 7); c.setFillColor(colors.HexColor("#64748b"))
    c.drawString(16 * mm, 9 * mm, "ThreatIntel AI — confidential forensic report")
    c.drawRightString(194 * mm, 9 * mm, f"Page {doc.page}"); c.restoreState()
