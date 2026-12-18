import os
import sqlite3
from datetime import datetime, timezone
from flask import current_app, g


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def get_db(db_path: str | None = None) -> sqlite3.Connection:
    """Get a SQLite connection bound to the Flask request context or direct path."""
    if db_path is not None:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    if "db" not in g:
        target_path = current_app.config["DATABASE_PATH"]
        os.makedirs(os.path.dirname(target_path), exist_ok=True)
        conn = sqlite3.connect(target_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        g.db = conn
    return g.db


def close_db(e=None) -> None:
    """Close request-scoped SQLite connection."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    username TEXT NOT NULL UNIQUE,
    officer_id TEXT NOT NULL UNIQUE,
    designation TEXT NOT NULL,
    department TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    mobile_number TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('ADMINISTRATOR', 'GOVERNMENT OFFICER', 'AUDITOR')) DEFAULT 'GOVERNMENT OFFICER',
    is_active INTEGER NOT NULL DEFAULT 1,
    last_login_at TEXT,
    failed_login_count INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    reset_token TEXT,
    reset_token_expiry TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL UNIQUE,
    project_name TEXT NOT NULL,
    project_description TEXT NOT NULL,
    state TEXT NOT NULL,
    district TEXT NOT NULL,
    constituency TEXT NOT NULL,
    mp_name TEXT NOT NULL,
    parliamentary_house TEXT NOT NULL DEFAULT 'Lok Sabha',
    implementing_agency TEXT NOT NULL,
    project_category TEXT NOT NULL,
    sanctioned_amount REAL NOT NULL CHECK(sanctioned_amount >= 0),
    project_start_date TEXT NOT NULL,
    expected_completion_date TEXT NOT NULL,
    project_status TEXT NOT NULL CHECK(project_status IN ('Pending', 'Ongoing', 'Completed', 'Delayed', 'On Hold')),
    officer_in_charge TEXT NOT NULL,
    assigned_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    remarks TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS expenses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    expense_id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
    expense_date TEXT NOT NULL,
    expense_category TEXT NOT NULL,
    approved_amount REAL NOT NULL CHECK(approved_amount >= 0),
    actual_expenditure REAL NOT NULL CHECK(actual_expenditure >= 0),
    payment_amount REAL NOT NULL CHECK(payment_amount >= 0),
    payment_reference_number TEXT NOT NULL,
    description TEXT NOT NULL,
    entered_by TEXT NOT NULL,
    entered_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bills (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bill_id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
    invoice_number TEXT NOT NULL,
    vendor_name TEXT NOT NULL,
    invoice_date TEXT NOT NULL,
    invoice_amount REAL NOT NULL CHECK(invoice_amount >= 0),
    payment_reference TEXT NOT NULL,
    description TEXT NOT NULL,
    document_filename TEXT,
    document_path TEXT,
    file_hash TEXT,
    entered_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS project_progress (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
    update_date TEXT NOT NULL,
    progress_percentage REAL NOT NULL CHECK(progress_percentage >= 0 AND progress_percentage <= 100),
    current_stage TEXT NOT NULL,
    work_description TEXT NOT NULL,
    expected_completion_date TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    remarks TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS project_photos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
    photo_filename TEXT NOT NULL,
    photo_path TEXT NOT NULL,
    upload_date TEXT NOT NULL,
    description TEXT NOT NULL,
    uploaded_by TEXT NOT NULL,
    uploaded_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    location TEXT,
    file_size_bytes INTEGER,
    image_width INTEGER,
    image_height INTEGER,
    phash TEXT,
    dhash TEXT,
    sha256_hash TEXT,
    blur_score REAL,
    brightness_score REAL,
    quality_status TEXT,
    is_flagged INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_code TEXT NOT NULL UNIQUE,
    alert_category TEXT NOT NULL,
    project_id TEXT REFERENCES projects(project_id) ON DELETE CASCADE,
    related_record_type TEXT,
    related_record_id INTEGER,
    description TEXT NOT NULL,
    amount_involved REAL,
    severity TEXT NOT NULL CHECK(severity IN ('Low', 'Medium', 'High', 'Critical')),
    date_detected TEXT NOT NULL,
    recommended_action TEXT NOT NULL,
    review_status TEXT NOT NULL CHECK(review_status IN ('Pending', 'Under Review', 'Resolved', 'False Positive')) DEFAULT 'Pending',
    dedup_key TEXT UNIQUE,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    recipient_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    recipient_name TEXT NOT NULL,
    recipient_contact TEXT NOT NULL,
    channel TEXT NOT NULL CHECK(channel IN ('Email', 'SMS')),
    subject TEXT,
    message TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('Pending', 'Sent', 'Failed')) DEFAULT 'Pending',
    is_test_mode INTEGER NOT NULL DEFAULT 1,
    provider_response TEXT,
    provider_message_id TEXT,
    sent_at TEXT,
    read_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(alert_id, recipient_contact, channel)
);

CREATE TABLE IF NOT EXISTS notification_recipients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    channel TEXT NOT NULL CHECK(channel IN ('Email', 'SMS')),
    recipient_value TEXT NOT NULL,
    is_verified INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(user_id, channel)
);

CREATE TABLE IF NOT EXISTS notification_preferences (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email_enabled INTEGER NOT NULL DEFAULT 1,
    sms_enabled INTEGER NOT NULL DEFAULT 0,
    sms_categories TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(user_id)
);

CREATE TABLE IF NOT EXISTS alert_notification_map (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    notification_id INTEGER NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    UNIQUE(alert_id, notification_id)
);

CREATE TABLE IF NOT EXISTS alert_reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    reviewed_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    reviewed_by_name TEXT NOT NULL,
    previous_status TEXT NOT NULL,
    new_status TEXT NOT NULL,
    review_comments TEXT NOT NULL,
    verification_remarks TEXT,
    reviewed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    user_identifier TEXT,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT,
    details TEXT,
    ip_address TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_settings (
    setting_key TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    payment_code TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
    contractor_name TEXT NOT NULL,
    bill_number TEXT NOT NULL,
    invoice_amount REAL NOT NULL CHECK(invoice_amount >= 0),
    payment_date TEXT NOT NULL,
    transaction_id TEXT,
    invoice_filename TEXT,
    invoice_path TEXT,
    invoice_file_hash TEXT,
    bank_proof_filename TEXT,
    bank_proof_path TEXT,
    bank_proof_file_hash TEXT,
    work_order_filename TEXT,
    work_order_path TEXT,
    work_order_file_hash TEXT,
    measurement_book_filename TEXT,
    measurement_book_path TEXT,
    measurement_book_file_hash TEXT,
    ocr_invoice_number TEXT NOT NULL DEFAULT 'Unknown',
    ocr_contractor_name TEXT NOT NULL DEFAULT 'Unknown',
    ocr_invoice_amount REAL,
    ocr_invoice_amount_display TEXT NOT NULL DEFAULT 'Unknown',
    ocr_invoice_date TEXT NOT NULL DEFAULT 'Unknown',
    ocr_transaction_ref TEXT NOT NULL DEFAULT 'Unknown',
    ocr_payment_method TEXT NOT NULL DEFAULT 'Unknown',
    ocr_bank_amount REAL,
    ocr_bank_date TEXT NOT NULL DEFAULT 'Unknown',
    ocr_raw_invoice_text TEXT,
    ocr_raw_bank_text TEXT,
    ocr_confirmed_by_officer INTEGER NOT NULL DEFAULT 0,
    ocr_confirmation_notes TEXT,
    risk_score INTEGER NOT NULL DEFAULT 0,
    ai_status TEXT NOT NULL DEFAULT 'Pending Verification',
    anomaly_reasons TEXT,
    verification_checks TEXT,
    has_payment_evidence INTEGER NOT NULL DEFAULT 0,
    is_duplicate_invoice INTEGER NOT NULL DEFAULT 0,
    is_suspicious INTEGER NOT NULL DEFAULT 0,
    admin_review_status TEXT NOT NULL CHECK(admin_review_status IN ('Pending Review', 'Approved', 'Rejected', 'Additional Documents Requested', 'Under Investigation')) DEFAULT 'Pending Review',
    reviewed_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    reviewed_by_name TEXT,
    reviewed_at TEXT,
    admin_remarks TEXT,
    entered_by TEXT NOT NULL,
    entered_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS payment_reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    payment_id INTEGER NOT NULL REFERENCES payments(id) ON DELETE CASCADE,
    action TEXT NOT NULL,
    previous_status TEXT NOT NULL,
    new_status TEXT NOT NULL,
    remarks TEXT NOT NULL,
    reviewed_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    reviewed_by_name TEXT NOT NULL,
    reviewed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_projects_status ON projects(project_status);
CREATE INDEX IF NOT EXISTS idx_projects_state ON projects(state);
CREATE INDEX IF NOT EXISTS idx_expenses_project ON expenses(project_id);
CREATE INDEX IF NOT EXISTS idx_bills_project ON bills(project_id);
CREATE INDEX IF NOT EXISTS idx_bills_invoice ON bills(invoice_number);
CREATE INDEX IF NOT EXISTS idx_bills_payref ON bills(payment_reference);
CREATE INDEX IF NOT EXISTS idx_progress_project ON project_progress(project_id);
CREATE INDEX IF NOT EXISTS idx_photos_project ON project_photos(project_id);
CREATE INDEX IF NOT EXISTS idx_alerts_project ON alerts(project_id);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(review_status);
CREATE INDEX IF NOT EXISTS idx_notifications_alert ON notifications(alert_id);
CREATE INDEX IF NOT EXISTS idx_payments_project ON payments(project_id);
CREATE INDEX IF NOT EXISTS idx_payments_bill_no ON payments(bill_number);
CREATE INDEX IF NOT EXISTS idx_payments_txnid ON payments(transaction_id);
CREATE INDEX IF NOT EXISTS idx_payments_review_status ON payments(admin_review_status);
CREATE INDEX IF NOT EXISTS idx_payment_reviews_pid ON payment_reviews(payment_id);
"""


def init_db(db_path: str, defaults: dict | None = None) -> None:
    """Create database tables if they do not exist (never deletes existing data)."""
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.executescript(SCHEMA_SQL)

        user_table_sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='users'"
        ).fetchone()["sql"] or ""
        user_columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()
        }
        needs_user_migration = (
            "username" not in user_columns
            or "last_login_at" not in user_columns
            or "GOVERNMENT OFFICER" not in user_table_sql
        )
        if needs_user_migration:
            conn.execute("PRAGMA foreign_keys = OFF")
            conn.execute("DROP TABLE IF EXISTS users_new")
            conn.execute(
                """
                CREATE TABLE users_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    full_name TEXT NOT NULL,
                    username TEXT NOT NULL UNIQUE,
                    officer_id TEXT NOT NULL UNIQUE,
                    designation TEXT NOT NULL,
                    department TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE,
                    mobile_number TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('ADMINISTRATOR', 'GOVERNMENT OFFICER', 'AUDITOR')) DEFAULT 'GOVERNMENT OFFICER',
                    is_active INTEGER NOT NULL DEFAULT 1,
                    last_login_at TEXT,
                    failed_login_count INTEGER NOT NULL DEFAULT 0,
                    locked_until TEXT,
                    reset_token TEXT,
                    reset_token_expiry TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            existing_columns = {
                row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()
            }
            legacy = conn.execute("SELECT * FROM users").fetchall()
            for row in legacy:
                role_value = str(row["role"] or "").upper()
                if role_value in {"ADMIN", "ADMINISTRATOR"}:
                    normalized_role = "ADMINISTRATOR"
                elif role_value == "AUDITOR":
                    normalized_role = "AUDITOR"
                else:
                    normalized_role = "GOVERNMENT OFFICER"
                username = (
                    str(row["username"]).strip()
                    if "username" in existing_columns and row["username"]
                    else str(row["officer_id"]).strip()
                )
                conn.execute(
                    """
                    INSERT INTO users_new (
                        id, full_name, username, officer_id, designation, department,
                        email, mobile_number, password_hash, role, is_active,
                        last_login_at, failed_login_count, locked_until,
                        reset_token, reset_token_expiry, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, NULL, ?, ?, ?, ?)
                    """,
                    (
                        row["id"],
                        row["full_name"],
                        username,
                        row["officer_id"],
                        row["designation"],
                        row["department"],
                        row["email"],
                        row["mobile_number"],
                        row["password_hash"],
                        normalized_role,
                        row["is_active"],
                        row["reset_token"] if "reset_token" in existing_columns else None,
                        row["reset_token_expiry"] if "reset_token_expiry" in existing_columns else None,
                        row["created_at"],
                        row["updated_at"],
                    ),
                )
            conn.execute("DROP TABLE users")
            conn.execute("ALTER TABLE users_new RENAME TO users")
            conn.execute("PRAGMA foreign_keys = ON")

        project_columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(projects)").fetchall()
        }
        if "parliamentary_house" not in project_columns:
            conn.execute(
                "ALTER TABLE projects ADD COLUMN parliamentary_house TEXT NOT NULL DEFAULT 'Lok Sabha'"
            )

        notification_columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(notifications)").fetchall()
        }
        if "provider_message_id" not in notification_columns:
            conn.execute("ALTER TABLE notifications ADD COLUMN provider_message_id TEXT")
        if "sent_at" not in notification_columns:
            conn.execute("ALTER TABLE notifications ADD COLUMN sent_at TEXT")
        if "read_at" not in notification_columns:
            conn.execute("ALTER TABLE notifications ADD COLUMN read_at TEXT")
        notification_columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(notifications)").fetchall()
        }
        if "read_at" not in notification_columns:
            conn.execute("ALTER TABLE notifications ADD COLUMN read_at TEXT")

        now = utc_now_iso()
        default_settings = {
            "email_enabled": "1" if (defaults or {}).get("EMAIL_NOTIFICATIONS_ENABLED", True) else "0",
            "sms_enabled": "1" if (defaults or {}).get("SMS_NOTIFICATIONS_ENABLED", True) else "0",
            "sms_alert_categories": "Payment Irregularity,Duplicate Bill,Project Delay",
            "expense_overage_threshold_pct": str((defaults or {}).get("EXPENSE_OVERAGE_THRESHOLD_PCT", 10.0)),
            "similar_invoice_tolerance_pct": str((defaults or {}).get("SIMILAR_INVOICE_TOLERANCE_PCT", 5.0)),
        }
        for key, val in default_settings.items():
            conn.execute(
                """
                INSERT OR IGNORE INTO system_settings (setting_key, setting_value, updated_at)
                VALUES (?, ?, ?)
                """,
                (key, val, now),
            )
        conn.commit()
    finally:
        conn.close()
