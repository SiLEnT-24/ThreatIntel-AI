import os, secrets, logging

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:  # pragma: no cover
    pass

log = logging.getLogger("threatintel")


def _bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


class Settings:
    app_name = "ThreatIntel AI"
    mongo_uri = os.getenv("MONGODB_URI", "mongodb://localhost:27017")
    db_name = os.getenv("MONGODB_DB", "threatintel")
    use_mock_db = _bool("USE_MOCK_DB")
    jwt_secret = os.getenv("JWT_SECRET") or secrets.token_urlsafe(48)
    jwt_secret_generated = not os.getenv("JWT_SECRET")
    origins = [o.strip() for o in os.getenv("FRONTEND_ORIGINS", "http://localhost:5173").split(",") if o.strip()]
    vt_key = os.getenv("VIRUSTOTAL_API_KEY", "")
    vt_rpm = int(os.getenv("VT_REQUESTS_PER_MINUTE", "4"))
    abuse_key = os.getenv("ABUSEIPDB_API_KEY", "")
    gsb_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")
    gemini_key = os.getenv("GEMINI_API_KEY", "")
    gemini_model = os.getenv("GEMINI_MODEL", "gemini-2.0-flash")
    max_upload_bytes = int(float(os.getenv("MAX_UPLOAD_MB", "10")) * 1024 * 1024)
    http_timeout = float(os.getenv("EXTERNAL_TIMEOUT_SECONDS", "8"))


settings = Settings()
