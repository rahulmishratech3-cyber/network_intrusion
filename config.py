"""
NIDS-Nexus Enterprise — Central Configuration Module
Loads all settings from .env file. Falls back to secure defaults.
"""

import os
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv(dotenv_path=Path(__file__).parent / ".env")
except ImportError:
    # python-dotenv not installed — read .env manually as a fallback
    _env_path = Path(__file__).parent / ".env"
    if _env_path.exists():
        for line in _env_path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, _, v = line.partition("=")
                os.environ.setdefault(k.strip(), v.strip())


# ── JWT ──────────────────────────────────────────────────────────────────────
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "nids-enterprise-fallback-secret-change-me!")
JWT_ACCESS_TOKEN_EXPIRES_HOURS = int(os.getenv("JWT_ACCESS_TOKEN_EXPIRES_HOURS", "8"))

# ── Admin Auth ────────────────────────────────────────────────────────────────
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "Admin@NIDS2024!")

# ── CORS ──────────────────────────────────────────────────────────────────────
_origins_raw = os.getenv("ALLOWED_ORIGINS", "*")
ALLOWED_ORIGINS = "*" if _origins_raw == "*" else [o.strip() for o in _origins_raw.split(",")]


# ── AbuseIPDB ─────────────────────────────────────────────────────────────────
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
ABUSEIPDB_ENABLED = os.getenv("ABUSEIPDB_ENABLED", "false").lower() == "true"

# ── Notifications ─────────────────────────────────────────────────────────────
SLACK_WEBHOOK_URL = os.getenv("SLACK_WEBHOOK_URL", "")
SLACK_ENABLED = os.getenv("SLACK_ENABLED", "false").lower() == "true"

SMTP_ENABLED = os.getenv("SMTP_ENABLED", "false").lower() == "true"
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_TO = os.getenv("SMTP_TO", "")

# ── Auto-Block Policies ───────────────────────────────────────────────────────
AUTO_BLOCK_CRITICAL = os.getenv("AUTO_BLOCK_CRITICAL", "true").lower() == "true"
AUTO_BLOCK_HIGH_THRESHOLD = int(os.getenv("AUTO_BLOCK_HIGH_THRESHOLD", "3"))
AUTO_BLOCK_HIGH_WINDOW_SECONDS = int(os.getenv("AUTO_BLOCK_HIGH_WINDOW_SECONDS", "60"))

# ── Database ──────────────────────────────────────────────────────────────────
DB_PATH = os.getenv("DB_PATH", "nids_enterprise.db")

# ── Machine Learning Tuning ───────────────────────────────────────────────────
ML_MODEL_TYPE = os.getenv("ML_MODEL_TYPE", "isolation_forest")
ML_CONTAMINATION = float(os.getenv("ML_CONTAMINATION", "0.01"))

# ── File Uploads (PCAP) ───────────────────────────────────────────────────────
UPLOAD_FOLDER = Path(__file__).parent / "uploads"
UPLOAD_FOLDER.mkdir(exist_ok=True)

# ── Rules ─────────────────────────────────────────────────────────────────────
RULES_PATH = Path(__file__).parent / "rules" / "signatures.yaml"

