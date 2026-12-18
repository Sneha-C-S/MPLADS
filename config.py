import os
import secrets
from datetime import timedelta
from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))


def _get_or_create_secret_key(instance_dir: str) -> str:
    """Read SECRET_KEY from environment or persist a generated key in instance/."""
    env_key = os.environ.get("SECRET_KEY", "").strip()
    if env_key and env_key != "change-this-to-a-long-random-secret-key":
        return env_key

    os.makedirs(instance_dir, exist_ok=True)
    key_file = os.path.join(instance_dir, ".secret_key")
    if os.path.exists(key_file):
        with open(key_file, "r", encoding="utf-8") as f:
            stored = f.read().strip()
            if stored:
                return stored

    generated = secrets.token_hex(32)
    with open(key_file, "w", encoding="utf-8") as f:
        f.write(generated)
    return generated


def _parse_bool(value: str, default: bool = False) -> bool:
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


class Config:
    BASE_DIR = BASE_DIR
    INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
    DATABASE_PATH = os.environ.get(
        "DATABASE_PATH", os.path.join(INSTANCE_DIR, "mplads.db")
    )

    SECRET_KEY = _get_or_create_secret_key(INSTANCE_DIR)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _parse_bool(os.environ.get("SESSION_COOKIE_SECURE"), False)
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)

    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
    BILL_UPLOAD_FOLDER = os.path.join(UPLOAD_FOLDER, "bills")
    PHOTO_UPLOAD_FOLDER = os.path.join(UPLOAD_FOLDER, "project_photos")
    PAYMENT_UPLOAD_FOLDER = os.path.join(UPLOAD_FOLDER, "payments")

    MAX_CONTENT_LENGTH = 32 * 1024 * 1024  # 32 MB request cap for multi-document payment uploads
    MAX_BILL_SIZE_BYTES = 8 * 1024 * 1024  # 8 MB per bill file
    MAX_PHOTO_SIZE_BYTES = 5 * 1024 * 1024  # 5 MB per photo file
    MAX_PAYMENT_DOC_SIZE_BYTES = 8 * 1024 * 1024  # 8 MB per payment document

    ALLOWED_BILL_EXTENSIONS = {"pdf", "png", "jpg", "jpeg"}
    ALLOWED_PHOTO_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}
    ALLOWED_PAYMENT_DOC_EXTENSIONS = {"pdf", "png", "jpg", "jpeg"}

    # Anomaly detection thresholds
    EXPENSE_OVERAGE_THRESHOLD_PCT = float(
        os.environ.get("EXPENSE_OVERAGE_THRESHOLD_PCT", "10.0")
    )
    SIMILAR_INVOICE_TOLERANCE_PCT = float(
        os.environ.get("SIMILAR_INVOICE_TOLERANCE_PCT", "5.0")
    )
    MIN_SAMPLES_FOR_ML = int(os.environ.get("MIN_SAMPLES_FOR_ML", "10"))
    MIN_PAYMENTS_FOR_ML = int(os.environ.get("MIN_PAYMENTS_FOR_ML", "8"))

    # Notification defaults
    EMAIL_NOTIFICATIONS_ENABLED = _parse_bool(
        os.environ.get("EMAIL_NOTIFICATIONS_ENABLED"), False
    )
    SMS_NOTIFICATIONS_ENABLED = _parse_bool(
        os.environ.get("SMS_NOTIFICATIONS_ENABLED"), False
    )

    # SMTP credentials (never hardcoded)
    SMTP_HOST = os.environ.get("SMTP_HOST", "").strip()
    SMTP_PORT = int(os.environ.get("SMTP_PORT", "587") or 587)
    SMTP_USE_TLS = _parse_bool(os.environ.get("SMTP_USE_TLS"), True)
    SMTP_USERNAME = os.environ.get("SMTP_USERNAME", "").strip()
    SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
    SMTP_FROM_EMAIL = os.environ.get("SMTP_FROM_EMAIL", "").strip()

    # Twilio credentials (never hardcoded)
    TWILIO_ACCOUNT_SID = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    TWILIO_AUTH_TOKEN = os.environ.get("TWILIO_AUTH_TOKEN", "")
    TWILIO_FROM_NUMBER = os.environ.get("TWILIO_FROM_NUMBER", "").strip()

    # Project categories & statuses
    PROJECT_CATEGORIES = [
        "Road Construction",
        "Drinking Water",
        "Education",
        "Healthcare",
        "Sanitation",
        "Community Infrastructure",
        "Other",
    ]
    PROJECT_STATUSES = [
        "Pending",
        "Ongoing",
        "Completed",
        "Delayed",
        "On Hold",
    ]
    EXPENSE_CATEGORIES = [
        "Material Procurement",
        "Labor & Wages",
        "Equipment & Machinery",
        "Contractor Payment",
        "Site Preparation",
        "Consultation & Engineering",
        "Administrative & Contingency",
        "Other",
    ]
