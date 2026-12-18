"""
Notification service for MPLADS Monitoring System.

Supports SMTP email and Twilio SMS configured strictly via environment variables (.env).
Providers are attempted only when they are enabled and correctly configured.
"""

import smtplib
import sqlite3
from email.message import EmailMessage
from html import escape
from typing import Any

from config import Config
from database import utc_now_iso
from models import get_setting


def _is_truthy(val: str) -> bool:
    return str(val).strip().lower() in {"1", "true", "yes", "on"}


def get_notification_config(conn: sqlite3.Connection) -> dict[str, Any]:
    """Return runtime notification settings combined with provider readiness."""
    email_enabled = _is_truthy(get_setting(conn, "email_enabled", "1"))
    sms_enabled = _is_truthy(get_setting(conn, "sms_enabled", "1"))
    sms_categories = get_setting(
        conn,
        "sms_alert_categories",
        "Payment Irregularity,Duplicate Bill,Project Delay",
    )

    smtp_configured = bool(
        Config.SMTP_HOST
        and Config.SMTP_USERNAME
        and Config.SMTP_PASSWORD
        and (Config.SMTP_FROM_EMAIL or Config.SMTP_USERNAME)
    )
    twilio_configured = bool(
        Config.TWILIO_ACCOUNT_SID
        and Config.TWILIO_AUTH_TOKEN
        and Config.TWILIO_FROM_NUMBER
    )
    return {
        "email_enabled": email_enabled,
        "sms_enabled": sms_enabled,
        "sms_categories": [value.strip() for value in sms_categories.split(",") if value.strip()],
        "smtp_configured": smtp_configured,
        "twilio_configured": twilio_configured,
        "smtp_host": Config.SMTP_HOST or "(not configured)",
        "smtp_port": Config.SMTP_PORT,
        "smtp_from": Config.SMTP_FROM_EMAIL or Config.SMTP_USERNAME or "(not configured)",
        "twilio_from": Config.TWILIO_FROM_NUMBER or "(not configured)",
    }


def _get_alert_recipients(conn: sqlite3.Connection, alert: sqlite3.Row) -> list[sqlite3.Row]:
    """Collect assigned project officer(s) and active Admin users without duplicates."""
    recipients_by_id: dict[int, sqlite3.Row] = {}

    if alert["project_id"]:
        proj = conn.execute(
            "SELECT * FROM projects WHERE project_id = ?", (alert["project_id"],)
        ).fetchone()
        if proj:
            for uid in (proj["assigned_user_id"], proj["created_by_user_id"]):
                if uid:
                    u = conn.execute(
                        "SELECT * FROM users WHERE id = ? AND is_active = 1", (uid,)
                    ).fetchone()
                    if u:
                        recipients_by_id[u["id"]] = u

    admins = conn.execute(
        "SELECT * FROM users WHERE role = 'Admin' AND is_active = 1"
    ).fetchall()
    for admin in admins:
        recipients_by_id[admin["id"]] = admin

    return list(recipients_by_id.values())


def _send_smtp_email(
    to_email: str, subject: str, text_body: str, html_body: str
) -> tuple[str, str, str | None]:
    """Send live email via SMTP. Returns (status, provider_response, message_id)."""
    if not (
        Config.SMTP_HOST
        and Config.SMTP_USERNAME
        and Config.SMTP_PASSWORD
        and (Config.SMTP_FROM_EMAIL or Config.SMTP_USERNAME)
    ):
        return "Failed", "SMTP credentials are incomplete in .env configuration.", None

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = Config.SMTP_FROM_EMAIL or Config.SMTP_USERNAME
    msg["To"] = to_email
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    try:
        with smtplib.SMTP(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as server:
            if Config.SMTP_USE_TLS:
                server.starttls()
            server.login(Config.SMTP_USERNAME, Config.SMTP_PASSWORD)
            refused = server.send_message(msg)
        if refused:
            return "Failed", f"SMTP refused recipients: {refused}", None
        message_id = str(msg.get("Message-ID") or "") or None
        return "Pending", "SMTP server accepted the message; end-user delivery is not provider-confirmed.", message_id
    except Exception as exc:
        return "Failed", f"SMTP error: {exc}", None


def _send_twilio_sms(to_mobile: str, body: str) -> tuple[str, str, str | None]:
    """
    Send live SMS via Twilio API.
    Note: SMS delivery in India may require provider-specific sender ID and DLT compliance.
    """
    if not (
        Config.TWILIO_ACCOUNT_SID
        and Config.TWILIO_AUTH_TOKEN
        and Config.TWILIO_FROM_NUMBER
    ):
        return "Failed", "Twilio credentials are incomplete in .env configuration.", None

    try:
        from twilio.rest import Client

        client = Client(Config.TWILIO_ACCOUNT_SID, Config.TWILIO_AUTH_TOKEN)
        message = client.messages.create(
            body=body,
            from_=Config.TWILIO_FROM_NUMBER,
            to=to_mobile,
        )
        if getattr(message, "sid", None):
            provider_status = str(getattr(message, "status", "") or "").lower()
            if provider_status == "delivered":
                status = "Sent"
            elif provider_status in {"failed", "undelivered", "canceled"}:
                status = "Failed"
            else:
                status = "Pending"
            return (
                status,
                f"Twilio provider status: {provider_status or 'unknown'}.",
                message.sid,
            )
        return "Failed", "Twilio did not return a confirmation SID.", None
    except Exception as exc:
        return "Failed", f"Twilio error: {exc}", None


def _deliver_notification_row(
    conn: sqlite3.Connection, notif_id: int, cfg: dict[str, Any]
) -> str:
    """Attempt delivery through the configured provider and record the provider result."""
    row = conn.execute(
        "SELECT * FROM notifications WHERE id = ?", (notif_id,)
    ).fetchone()
    if not row:
        return "Failed"

    now = utc_now_iso()
    if row["channel"] == "Email":
        if not cfg["email_enabled"]:
            conn.execute(
                """
                UPDATE notifications
                SET status = 'Failed', is_test_mode = 0,
                    provider_response = 'Email notifications are currently disabled.'
                WHERE id = ?
                """,
                (notif_id,),
            )
            return "Failed"
        text_body = row["message"]
        html_body = _build_email_html(row)
        new_status, resp, message_id = _send_smtp_email(
            row["recipient_contact"],
            row["subject"] or "MPLADS Alert",
            text_body,
            html_body,
        )
    else:
        if not cfg["sms_enabled"]:
            conn.execute(
                """
                UPDATE notifications
                SET status = 'Failed', is_test_mode = 0,
                    provider_response = 'SMS notifications are currently disabled.'
                WHERE id = ?
                """,
                (notif_id,),
            )
            return "Failed"
        new_status, resp, message_id = _send_twilio_sms(
            row["recipient_contact"], row["message"]
        )

    conn.execute(
        """
        UPDATE notifications
        SET status = ?, is_test_mode = 0, provider_response = ?,
            provider_message_id = ?, sent_at = ?
        WHERE id = ?
        """,
        (
            new_status,
            resp,
            message_id,
            now if new_status == "Sent" else None,
            notif_id,
        ),
    )
    return new_status


def _build_email_html(notification_row: sqlite3.Row) -> str:
    """Build a professional MPLADS alert email without exposing credentials."""
    subject = escape(notification_row["subject"] or "MPLADS Alert")
    body = escape(notification_row["message"]).replace("\n", "<br>")
    return f"""\
<!doctype html>
<html>
  <body style="margin:0;background:#f4f7fb;font-family:Segoe UI,Arial,sans-serif;color:#172033;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0">
      <tr><td align="center" style="padding:24px;">
        <table role="presentation" width="680" cellspacing="0" cellpadding="0" style="max-width:680px;background:#fff;border:1px solid #d8e2ef;border-radius:8px;">
          <tr><td style="background:#0b2d5b;color:#fff;padding:18px 24px;">
            <strong>MPLADS Monitoring Application</strong><br>
            <small>AI-powered project monitoring and anomaly review</small>
          </td></tr>
          <tr><td style="padding:24px;">
            <h2 style="margin-top:0;color:#0b2d5b;">{subject}</h2>
            <div style="font-size:14px;line-height:1.65;">{body}</div>
            <p style="margin:20px 0 0;font-size:12px;color:#526277;">
              AI indicators are advisory. The alert is a suspected irregularity until reviewed by an authorized user.
            </p>
          </td></tr>
          <tr><td style="background:#f8fafc;border-top:1px solid #d8e2ef;padding:12px 24px;font-size:12px;color:#526277;">
            MPLADS Monitoring Application - not an official Lok Sabha or Rajya Sabha website.
          </td></tr>
        </table>
      </td></tr>
    </table>
  </body>
</html>"""


def dispatch_notifications_for_alert(
    conn: sqlite3.Connection, alert_id: int, base_url: str = ""
) -> list[int]:
    """Create and process Email/SMS notifications for an alert without duplicating recipients."""
    alert = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if not alert:
        return []

    cfg = get_notification_config(conn)
    if not cfg["email_enabled"] and not cfg["sms_enabled"]:
        return []

    recipients = _get_alert_recipients(conn, alert)
    if not recipients:
        return []

    project = None
    if alert["project_id"]:
        project = conn.execute(
            "SELECT * FROM projects WHERE project_id = ?", (alert["project_id"],)
        ).fetchone()

    review_link = f"{base_url.rstrip('/')}/alerts/{alert['id']}" if base_url else f"/alerts/{alert['id']}"
    created_ids: list[int] = []
    now = utc_now_iso()

    for user in recipients:
        if cfg["email_enabled"] and user["email"]:
            exists = conn.execute(
                """
                SELECT id FROM notifications
                WHERE alert_id = ? AND recipient_contact = ? AND channel = 'Email'
                """,
                (alert["id"], user["email"]),
            ).fetchone()
            if not exists:
                subject = (
                    f"[MPLADS {alert['severity']}] {alert['alert_category']} - "
                    f"Project {alert['project_id'] or 'N/A'}"
                )
                amount_text = (
                    f"INR {float(alert['amount_involved']):,.2f}"
                    if alert["amount_involved"] is not None
                    else "N/A"
                )
                body = (
                    f"Dear {user['full_name']},\n\n"
                    f"An anomaly alert has been detected in the MPLADS Monitoring System.\n\n"
                    f"Alert Code: {alert['alert_code']}\n"
                    f"Project ID: {alert['project_id'] or 'N/A'}\n"
                    f"Project Name: {project['project_name'] if project else 'N/A'}\n"
                    f"MP / Member Name: {project['mp_name'] if project else 'N/A'}\n"
                    f"Constituency: {project['constituency'] if project else 'N/A'}\n"
                    f"Implementing Agency: {project['implementing_agency'] if project else 'N/A'}\n"
                    f"Alert Category: {alert['alert_category']}\n"
                    f"Severity: {alert['severity']}\n"
                    f"Amount Involved: {amount_text}\n"
                    f"Detection Date: {alert['date_detected']}\n"
                    f"Description: {alert['description']}\n"
                    f"Recommended Action: {alert['recommended_action']}\n\n"
                    f"Review Alert: {review_link}\n"
                    f"Please log in to the MPLADS Monitoring Portal to review and update the verification status.\n"
                )
                cur = conn.execute(
                    """
                    INSERT INTO notifications (
                        alert_id, recipient_user_id, recipient_name, recipient_contact,
                        channel, subject, message, status, is_test_mode, created_at
                    ) VALUES (?, ?, ?, ?, 'Email', ?, ?, 'Pending', ?, ?)
                    """,
                    (
                        alert["id"],
                        user["id"],
                        user["full_name"],
                        user["email"],
                        subject,
                        body,
                        0,
                        now,
                    ),
                )
                _deliver_notification_row(conn, cur.lastrowid, cfg)
                created_ids.append(cur.lastrowid)

        sms_category_enabled = alert["alert_category"] in cfg["sms_categories"]
        sms_is_serious = alert["severity"] in {"High", "Critical"}
        if (
            cfg["sms_enabled"]
            and sms_category_enabled
            and sms_is_serious
            and user["mobile_number"]
        ):
            exists = conn.execute(
                """
                SELECT id FROM notifications
                WHERE alert_id = ? AND recipient_contact = ? AND channel = 'SMS'
                """,
                (alert["id"], user["mobile_number"]),
            ).fetchone()
            if not exists:
                short_desc = (alert["description"] or "")[:95]
                sms_body = (
                    f"MPLADS [{alert['severity']}] {alert['alert_category']} | "
                    f"Project {alert['project_id'] or 'N/A'}: {short_desc} "
                    f"(Ref: {alert['alert_code']})"
                )
                cur = conn.execute(
                    """
                    INSERT INTO notifications (
                        alert_id, recipient_user_id, recipient_name, recipient_contact,
                        channel, subject, message, status, is_test_mode, created_at
                    ) VALUES (?, ?, ?, ?, 'SMS', NULL, ?, 'Pending', ?, ?)
                    """,
                    (
                        alert["id"],
                        user["id"],
                        user["full_name"],
                        user["mobile_number"],
                        sms_body,
                        0,
                        now,
                    ),
                )
                _deliver_notification_row(conn, cur.lastrowid, cfg)
                created_ids.append(cur.lastrowid)

    return created_ids


def retry_notification(conn: sqlite3.Connection, notification_id: int) -> str:
    """Retry sending a Pending or Failed notification according to current settings."""
    cfg = get_notification_config(conn)
    return _deliver_notification_row(conn, notification_id, cfg)
