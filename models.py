import re
import sqlite3
from datetime import datetime, timezone
from typing import Any
import pandas as pd
import bcrypt
from werkzeug.security import check_password_hash
from database import utc_now_iso


def generate_next_code(conn: sqlite3.Connection, table: str, column: str, prefix: str) -> str:
    """Generate a unique sequential code like MPLADS-2026-0001."""
    year = datetime.now(timezone.utc).strftime("%Y")
    pattern = f"{prefix}-{year}-%"
    row = conn.execute(
        f"SELECT {column} FROM {table} WHERE {column} LIKE ? ORDER BY id DESC LIMIT 1",
        (pattern,),
    ).fetchone()
    next_num = 1
    if row and row[0]:
        match = re.search(r"(\d+)$", row[0])
        if match:
            next_num = int(match.group(1)) + 1
    while True:
        candidate = f"{prefix}-{year}-{next_num:04d}"
        exists = conn.execute(
            f"SELECT 1 FROM {table} WHERE {column} = ?", (candidate,)
        ).fetchone()
        if not exists:
            return candidate
        next_num += 1


def log_audit(
    conn: sqlite3.Connection,
    action: str,
    entity_type: str,
    entity_id: str | None = None,
    details: str | None = None,
    user_id: int | None = None,
    user_identifier: str | None = None,
    ip_address: str | None = None,
) -> None:
    """Record an audit log entry."""
    conn.execute(
        """
        INSERT INTO audit_logs (
            user_id, user_identifier, action, entity_type, entity_id,
            details, ip_address, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            user_identifier,
            action,
            entity_type,
            entity_id,
            details,
            ip_address,
            utc_now_iso(),
        ),
    )


def get_setting(conn: sqlite3.Connection, key: str, default: str = "") -> str:
    row = conn.execute(
        "SELECT setting_value FROM system_settings WHERE setting_key = ?", (key,)
    ).fetchone()
    return row["setting_value"] if row else default


def set_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        """
        INSERT INTO system_settings (setting_key, setting_value, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT(setting_key) DO UPDATE SET
            setting_value = excluded.setting_value,
            updated_at = excluded.updated_at
        """,
        (key, str(value), utc_now_iso()),
    )


# -----------------
# User Operations
# -----------------
def create_user(
    conn: sqlite3.Connection,
    full_name: str,
    officer_id: str,
    designation: str,
    department: str,
    email: str,
    mobile_number: str,
    password: str,
    role: str = "GOVERNMENT OFFICER",
    is_active: int = 1,
) -> int:
    now = utc_now_iso()
    normalized_role = normalize_role(role)
    username = officer_id.strip().upper()
    cur = conn.execute(
        """
        INSERT INTO users (
            full_name, username, officer_id, designation, department, email,
            mobile_number, password_hash, role, is_active, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            full_name.strip(),
            username,
            officer_id.strip().upper(),
            designation.strip(),
            department.strip(),
            email.strip().lower(),
            mobile_number.strip(),
            bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8"),
            normalized_role,
            is_active,
            now,
            now,
        ),
    )
    return cur.lastrowid


def find_user_by_identifier(conn: sqlite3.Connection, identifier: str) -> sqlite3.Row | None:
    ident = identifier.strip()
    return conn.execute(
        """
        SELECT * FROM users
        WHERE LOWER(email) = LOWER(?)
           OR UPPER(officer_id) = UPPER(?)
           OR UPPER(username) = UPPER(?)
        """,
        (ident, ident, ident),
    ).fetchone()


def verify_user_password(user_row: sqlite3.Row, password: str) -> bool:
    if not user_row:
        return False
    password_hash = user_row["password_hash"]
    if password_hash.startswith("$2"):
        try:
            return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
        except ValueError:
            return False
    return check_password_hash(password_hash, password)


# -----------------
# Access Helpers
# -----------------
VALID_ROLES = {"ADMINISTRATOR", "GOVERNMENT OFFICER", "AUDITOR"}


def normalize_role(role: str | None) -> str:
    value = str(role or "").strip().upper()
    if value in {"ADMIN", "ADMINISTRATOR"}:
        return "ADMINISTRATOR"
    if value in {"OFFICER", "GOVERNMENT OFFICER", "GOVERNMENT_OFFICER"}:
        return "GOVERNMENT OFFICER"
    if value == "AUDITOR":
        return "AUDITOR"
    return "GOVERNMENT OFFICER"


def is_admin(user: sqlite3.Row | dict | None) -> bool:
    return bool(user and normalize_role(user["role"]) == "ADMINISTRATOR")


def can_access_project(user: sqlite3.Row | dict | None, project: sqlite3.Row | dict | None) -> bool:
    if not user or not project:
        return False
    role = normalize_role(user["role"])
    if role in {"ADMINISTRATOR", "AUDITOR"}:
        return True
    uid = user["id"]
    if project["assigned_user_id"] == uid or project["created_by_user_id"] == uid:
        return True
    officer_label = (project["officer_in_charge"] or "").strip().lower()
    if officer_label in {
        (user["officer_id"] or "").strip().lower(),
        (user["full_name"] or "").strip().lower(),
    }:
        return True
    return False


def get_accessible_projects(conn: sqlite3.Connection, user: sqlite3.Row | dict) -> list[sqlite3.Row]:
    role = normalize_role(user["role"])
    if role in {"ADMINISTRATOR", "AUDITOR"}:
        return conn.execute(
            "SELECT * FROM projects ORDER BY created_at DESC, id DESC"
        ).fetchall()
    return conn.execute(
        """
        SELECT * FROM projects
        WHERE assigned_user_id = ?
           OR created_by_user_id = ?
           OR LOWER(officer_in_charge) = LOWER(?)
           OR LOWER(officer_in_charge) = LOWER(?)
        ORDER BY created_at DESC, id DESC
        """,
        (user["id"], user["id"], user["officer_id"], user["full_name"]),
    ).fetchall()


# -----------------
# Dashboard Analytics
# -----------------
def get_dashboard_data(conn: sqlite3.Connection, user: sqlite3.Row | dict) -> dict[str, Any]:
    """Compute all dashboard KPIs, charts, recent alerts, and recent projects dynamically."""
    projects = get_accessible_projects(conn, user)
    project_ids = [p["project_id"] for p in projects]

    # Empty-state safe defaults
    kpis = {
        "total_projects": 0,
        "completed_projects": 0,
        "ongoing_projects": 0,
        "pending_projects": 0,
        "total_approved_amount": 0.0,
        "total_expenditure": 0.0,
        "suspicious_expense_alerts": 0,
        "duplicate_bill_alerts": 0,
        "delayed_projects": 0,
        "pending_notifications": 0,
    }
    charts = {
        "status_labels": [],
        "status_values": [],
        "approved_vs_actual_labels": [],
        "approved_vs_actual_approved": [],
        "approved_vs_actual_actual": [],
        "monthly_labels": [],
        "monthly_values": [],
        "state_labels": [],
        "state_values": [],
        "alert_category_labels": [],
        "alert_category_values": [],
    }
    recent_alerts: list[sqlite3.Row] = []
    recent_projects = projects[:5]

    if not project_ids:
        # Even if user has no projects, Admin sees pending notifications if any exist
        if normalize_role(user["role"]) == "ADMINISTRATOR":
            kpis["pending_notifications"] = conn.execute(
                "SELECT COUNT(*) FROM notifications WHERE status = 'Pending'"
            ).fetchone()[0]
        return {
            "kpis": kpis,
            "charts": charts,
            "recent_alerts": recent_alerts,
            "recent_projects": recent_projects,
        }

    df_proj = pd.DataFrame([dict(p) for p in projects])
    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    kpis["total_projects"] = int(len(df_proj))
    kpis["completed_projects"] = int((df_proj["project_status"] == "Completed").sum())
    kpis["ongoing_projects"] = int((df_proj["project_status"] == "Ongoing").sum())
    kpis["pending_projects"] = int((df_proj["project_status"] == "Pending").sum())
    kpis["total_approved_amount"] = float(df_proj["sanctioned_amount"].fillna(0).sum())

    # Delayed = explicit Delayed status OR overdue & not completed
    delayed_mask = (df_proj["project_status"] == "Delayed") | (
        (df_proj["project_status"] != "Completed")
        & (df_proj["expected_completion_date"] < today_str)
    )
    kpis["delayed_projects"] = int(delayed_mask.sum())

    placeholders = ",".join("?" for _ in project_ids)
    expense_rows = conn.execute(
        f"SELECT * FROM expenses WHERE project_id IN ({placeholders})", project_ids
    ).fetchall()
    df_exp = pd.DataFrame([dict(r) for r in expense_rows]) if expense_rows else pd.DataFrame()

    if not df_exp.empty:
        kpis["total_expenditure"] = float(df_exp["actual_expenditure"].fillna(0).sum())

        # Monthly expenditure chart
        df_exp["month"] = df_exp["expense_date"].astype(str).str.slice(0, 7)
        monthly = df_exp.groupby("month")["actual_expenditure"].sum().sort_index()
        charts["monthly_labels"] = monthly.index.tolist()
        charts["monthly_values"] = [round(float(v), 2) for v in monthly.values]

    # Project status chart
    status_counts = df_proj["project_status"].value_counts()
    charts["status_labels"] = status_counts.index.tolist()
    charts["status_values"] = [int(v) for v in status_counts.values]

    # Approved vs Actual expenditure by project (top 8 by sanctioned amount)
    exp_by_proj = (
        df_exp.groupby("project_id")["actual_expenditure"].sum().to_dict()
        if not df_exp.empty
        else {}
    )
    top_proj = df_proj.sort_values("sanctioned_amount", ascending=False).head(8)
    charts["approved_vs_actual_labels"] = top_proj["project_id"].tolist()
    charts["approved_vs_actual_approved"] = [
        round(float(v), 2) for v in top_proj["sanctioned_amount"].tolist()
    ]
    charts["approved_vs_actual_actual"] = [
        round(float(exp_by_proj.get(pid, 0.0)), 2)
        for pid in top_proj["project_id"].tolist()
    ]

    # State-wise project distribution
    state_counts = df_proj["state"].value_counts()
    charts["state_labels"] = state_counts.index.tolist()
    charts["state_values"] = [int(v) for v in state_counts.values]

    # Alerts for accessible projects
    alert_rows = conn.execute(
        f"""
        SELECT * FROM alerts
        WHERE project_id IN ({placeholders})
        ORDER BY created_at DESC, id DESC
        """,
        project_ids,
    ).fetchall()
    recent_alerts = alert_rows[:6]

    if alert_rows:
        df_alerts = pd.DataFrame([dict(a) for a in alert_rows])
        active_alerts = df_alerts[df_alerts["review_status"].isin(["Pending", "Under Review"])]
        kpis["suspicious_expense_alerts"] = int(
            active_alerts["alert_category"]
            .isin(["Expense Anomaly", "Payment Irregularity"])
            .sum()
        )
        kpis["duplicate_bill_alerts"] = int(
            (active_alerts["alert_category"] == "Duplicate Bill").sum()
        )
        cat_counts = df_alerts["alert_category"].value_counts()
        charts["alert_category_labels"] = cat_counts.index.tolist()
        charts["alert_category_values"] = [int(v) for v in cat_counts.values]

    # Pending notifications
    if normalize_role(user["role"]) == "ADMINISTRATOR":
        kpis["pending_notifications"] = conn.execute(
            "SELECT COUNT(*) FROM notifications WHERE status = 'Pending'"
        ).fetchone()[0]
    else:
        kpis["pending_notifications"] = conn.execute(
            f"""
            SELECT COUNT(*) FROM notifications n
            JOIN alerts a ON n.alert_id = a.id
            WHERE n.status = 'Pending'
              AND (n.recipient_user_id = ? OR a.project_id IN ({placeholders}))
            """,
            [user["id"], *project_ids],
        ).fetchone()[0]


    return {
        "kpis": kpis,
        "charts": charts,
        "recent_alerts": recent_alerts,
        "recent_projects": recent_projects,
    }
