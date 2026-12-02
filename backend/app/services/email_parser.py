"""Safe RFC-5322 parsing. Nothing here executes, renders or fetches content from the email."""
import hashlib, re, mimetypes
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr, getaddresses
from html import unescape
from .net import host_of

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
ANCHOR_RE = re.compile(r"<a\s[^>]*?href\s*=\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", re.I | re.S)
TAG_RE = re.compile(r"<[^>]+>")
HEADER_START = re.compile(r"^(From|Received|Subject|Date|Return-Path|Message-ID|Authentication-Results|To|MIME-Version|X-[\w-]+)\s*:", re.I | re.M)

MAGIC = {b"MZ": "application/x-msdownload", b"%PDF": "application/pdf", b"PK\x03\x04": "application/zip",
         b"\x89PNG": "image/png", b"\xff\xd8\xff": "image/jpeg", b"GIF8": "image/gif", b"\x7fELF": "application/x-elf",
         b"\xd0\xcf\x11\xe0": "application/x-ole"}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def looks_like_rfc822(text: str) -> bool:
    head = "\n".join(text.lstrip().splitlines()[:25])
    return len(HEADER_START.findall(head)) >= 2


def sniff_type(data: bytes) -> str | None:
    for sig, mime in MAGIC.items():
        if data.startswith(sig):
            return mime
    return None


def _strip_html(html: str) -> str:
    html = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", html)
    return unescape(re.sub(r"\s+", " ", TAG_RE.sub(" ", html))).strip()


def _addr(value) -> dict:
    name, addr = parseaddr(str(value or ""))
    addr = addr.lower()
    return {"name": name, "address": addr, "domain": addr.split("@")[-1] if "@" in addr else ""}


def analyze_attachment(filename: str, ctype: str, data: bytes) -> dict:
    name = filename or "unnamed"
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    guessed = mimetypes.guess_type(name)[0]
    sniffed = sniff_type(data[:16])
    flags = []
    if re.search(r"\.[a-z0-9]{2,4}\.(exe|scr|js|vbs|bat|cmd|ps1|jar|msi|lnk|hta|com)$", name.lower()):
        flags.append("double_extension")
    if sniffed == "application/x-msdownload" and ext != "exe":
        flags.append("executable_disguised")
    elif sniffed and guessed and sniffed != guessed and not (sniffed == "application/zip" and ext in ("docx", "xlsx", "pptx", "jar", "apk")):
        flags.append("content_extension_mismatch")
    if guessed and ctype and guessed != ctype and ctype != "application/octet-stream":
        flags.append("declared_mime_mismatch")
    return {"filename": name, "extension": ext, "declared_mime": ctype, "expected_mime": guessed, "detected_mime": sniffed,
            "size": len(data), "sha256": sha256(data), "flags": flags}


def parse_email(raw: bytes) -> dict:
    """Parse raw bytes (a full .eml, or headers only) into a plain dict."""
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    headers = [(k, str(v)) for k, v in msg.items()]
    sender, reply_to, return_path = _addr(msg["From"]), _addr(msg["Reply-To"]), _addr(msg["Return-Path"])
    to = [a for _, a in getaddresses([str(msg["To"] or "")]) if a]

    plain, html = "", ""
    try:
        for part in msg.walk():
            if part.is_multipart() or part.get_content_disposition() == "attachment":
                continue
            ct = part.get_content_type()
            if ct in ("text/plain", "text/html"):
                try:
                    content = part.get_content()
                except Exception:
                    content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
                if ct == "text/plain":
                    plain += content + "\n"
                else:
                    html += content + "\n"
    except Exception:
        pass
    body = plain.strip() or _strip_html(html)

    anchors = []
    for href, text in ANCHOR_RE.findall(html):
        anchors.append({"href": href.strip(), "text": _strip_html(text)[:200]})

    urls = []
    for u in URL_RE.findall(body + " " + html):
        u = u.rstrip(".,;:!?)")
        if u not in urls:
            urls.append(u)
    for a in anchors:
        if a["href"].lower().startswith(("http://", "https://")) and a["href"] not in urls:
            urls.append(a["href"])

    attachments = []
    for part in msg.walk():
        fn = part.get_filename()
        if fn or part.get_content_disposition() == "attachment":
            try:
                data = part.get_payload(decode=True) or b""
            except Exception:
                data = b""
            attachments.append(analyze_attachment(fn, part.get_content_type(), data))

    return {
        "from": str(msg["From"] or ""), "sender": sender, "reply_to": reply_to, "return_path": return_path,
        "to": to, "subject": str(msg["Subject"] or ""), "date": str(msg["Date"] or ""),
        "message_id": str(msg["Message-ID"] or ""), "headers": headers,
        "received": [str(v) for v in (msg.get_all("Received") or [])],
        "body": body, "has_html": bool(html), "anchors": anchors, "urls": urls, "attachments": attachments,
        "has_headers": bool(headers), "has_body": bool(body),
        "malformed": not headers or not (msg["From"] or msg["Subject"]),
    }


def parse_body_only(text: str) -> dict:
    """Pasted plain text without headers: parse as body so URLs/language can still be analysed."""
    raw = ("Subject: (pasted content)\n\n" + text).encode("utf-8", "replace")
    parsed = parse_email(raw)
    parsed.update(subject="", has_headers=False, headers=[], malformed=False, body_only=True)
    return parsed


def parse_any(text: str) -> dict:
    return parse_email(text.encode("utf-8", "replace")) if looks_like_rfc822(text) else parse_body_only(text)
