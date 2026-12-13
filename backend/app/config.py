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
    alchemy_key = os.getenv("ALCHEMY_API_KEY", "")
    openrouter_key = os.getenv("OPENROUTER_API_KEY", "")
    openrouter_model = os.getenv("OPENROUTER_MODEL", "openai/gpt-4o-mini")
    max_upload_bytes = int(float(os.getenv("MAX_UPLOAD_MB", "10")) * 1024 * 1024)
    use_distilbert = _bool("USE_DISTILBERT")
    distilbert_model = os.getenv("DISTILBERT_MODEL", "distilbert-base-uncased-finetuned-sst-2-english")
    geolite2_path = os.getenv("GEOLITE2_DB_PATH", "")
    chain_rpc = os.getenv("CHAIN_RPC_URL", "")
    chain_contract = os.getenv("CHAIN_CONTRACT_ADDRESS", "")
    chain_private_key = os.getenv("CHAIN_PRIVATE_KEY", "")
    max_mbox_messages = int(os.getenv("MAX_MBOX_MESSAGES", "20"))
    jwt_expire_hours = float(os.getenv("JWT_EXPIRE_HOURS", "24"))   # 0 = tokens never expire (not recommended)
    admin_email = os.getenv("ADMIN_EMAIL", "").strip().lower()      # if set, ONLY this address becomes the first admin
    max_failed_logins = int(os.getenv("MAX_FAILED_LOGINS", "5"))
    lockout_seconds = int(os.getenv("LOCKOUT_SECONDS", "900"))
    http_timeout = float(os.getenv("EXTERNAL_TIMEOUT_SECONDS", "8"))


settings = Settings()
