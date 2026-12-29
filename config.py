"""
config.py - Loads app settings from environment variables (and optional .env file).

Tip for learners:
Keeping secrets (like SECRET_KEY and email passwords) in environment variables
prevents accidentally sharing them inside your Python code.
"""

import os
import secrets
from datetime import timedelta

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _load_dotenv_file(path):
    """Very small .env reader so we don't need an extra package."""
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8") as env_file:
        for raw_line in env_file:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            # Keep already-set OS environment variables higher priority
            os.environ.setdefault(key, value)


_load_dotenv_file(os.path.join(BASE_DIR, ".env"))


class Config:
    COLLEGE_NAME = os.environ.get("TRUST_BOX_COLLEGE_NAME", "Sunrise College of Engineering")
    SECRET_KEY = os.environ.get("TRUST_BOX_SECRET_KEY") or secrets.token_hex(32)
    DATABASE_PATH = os.environ.get(
        "TRUST_BOX_DB", os.path.join(BASE_DIR, "instance", "trust_box.db")
    )
    UPLOAD_FOLDER = os.environ.get(
        "TRUST_BOX_UPLOADS", os.path.join(BASE_DIR, "uploads")
    )

    # Session & cookie security
    SESSION_MINUTES = int(os.environ.get("TRUST_BOX_SESSION_MINUTES", "30"))
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=SESSION_MINUTES)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("TRUST_BOX_HTTPS", "0") == "1"

    # Security limits
    MAX_FAILED_LOGINS = int(os.environ.get("TRUST_BOX_MAX_FAILED_LOGINS", "5"))
    LOCKOUT_MINUTES = int(os.environ.get("TRUST_BOX_LOCKOUT_MINUTES", "15"))
    MAX_SUBMISSIONS_PER_DAY = int(os.environ.get("TRUST_BOX_MAX_SUBMISSIONS_PER_DAY", "3"))
    OTP_EXPIRY_MINUTES = int(os.environ.get("TRUST_BOX_OTP_MINUTES", "10"))
    RESET_TOKEN_HOURS = int(os.environ.get("TRUST_BOX_RESET_HOURS", "24"))
    MAX_CONTENT_LENGTH = 5 * 1024 * 1024  # 5 MB max upload size

    # Optional SMTP email settings (leave empty to print OTP/reset links in terminal)
    SMTP_HOST = os.environ.get("SMTP_HOST", "").strip()
    SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
    SMTP_USER = os.environ.get("SMTP_USER", "").strip()
    SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "").strip()
    SMTP_FROM = os.environ.get("SMTP_FROM", "noreply@sunrisecollege.edu").strip()

    # Warning flag: tells the app whether a random temporary secret key is being used
    USING_TEMP_SECRET_KEY = not bool(os.environ.get("TRUST_BOX_SECRET_KEY"))
