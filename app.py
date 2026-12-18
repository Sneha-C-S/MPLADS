import functools
import getpass
import hashlib
import json
import os
import re
import secrets
import sys
import uuid
import bcrypt
from datetime import datetime, timedelta, timezone

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.utils import secure_filename

from config import Config
from database import close_db, get_db, init_db, utc_now_iso
from detection import (
    analyze_project_photo,
    check_bill_anomalies,
    check_expense_anomalies,
    check_photo_anomalies,
    check_progress_anomalies,
    check_project_delay,
    find_related_bills,
    run_full_system_scan,
    run_ml_expense_outlier_check,
)
from models import (
    can_access_project,
    create_user,
    find_user_by_identifier,
    generate_next_code,
    get_accessible_projects,
    get_dashboard_data,
    get_setting,
    is_admin,
    log_audit,
    normalize_role,
    set_setting,
    verify_user_password,
)
from notifications import (
    _send_smtp_email,
    dispatch_notifications_for_alert,
    get_notification_config,
    retry_notification,
    _send_twilio_sms,
)
from payment_ai import get_payment_dashboard_data, verify_and_score_payment
from payment_ocr import process_payment_documents
from reports import (
    REPORT_DEFINITIONS,
    generate_csv_bytes,
    generate_pdf_bytes,
    get_report_dataset,
)

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
MOBILE_REGEX = re.compile(r"^\+?[0-9]{10,15}$")
OFFICER_ID_REGEX = re.compile(r"^[A-Za-z0-9_\-]{3,30}$")
DATE_REGEX = re.compile(r"^\d{4}-\d{2}-\d{2}$")

ALERT_CATEGORIES = [
    "Expense Anomaly",
    "Duplicate Bill",
    "Payment Irregularity",
    "Project Delay",
    "Unusual Progress",
    "Photo Verification",
]
ALERT_SEVERITIES = ["Low", "Medium", "High", "Critical"]
ALERT_STATUSES = ["Pending", "Under Review", "Resolved", "False Positive"]


def _allowed_file(filename: str, allowed_exts: set[str]) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in allowed_exts


def _parse_date(date_str: str) -> str | None:
    val = (date_str or "").strip()
    if not DATE_REGEX.match(val):
        return None
    try:
        datetime.strptime(val, "%Y-%m-%d")
        return val
    except ValueError:
        return None


def _parse_non_negative_float(val: str) -> float | None:
    try:
        num = float(str(val).strip())
        if num < 0 or num != num:  # reject negative & NaN
            return None
        return round(num, 2)
    except (TypeError, ValueError):
        return None


def _validate_password_strength(password: str) -> str | None:
    if not password or len(password) < 8:
        return "Password must be at least 8 characters long."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"[0-9]", password):
        return "Password must contain at least one letter and one number."
    return None


def _ensure_env_admin(db_path: str) -> None:
    """
    Create initial Admin from environment variables ONLY if ADMIN_PASSWORD is set
    and no Admin account exists yet. Never uses a hardcoded default password.
    """
    admin_password = os.environ.get("ADMIN_PASSWORD", "").strip()
    if not admin_password:
        return

    conn = get_db(db_path)
    try:
        existing_admin = conn.execute(
            "SELECT id FROM users WHERE role = 'ADMINISTRATOR' LIMIT 1"
        ).fetchone()
        if existing_admin:
            return

        full_name = os.environ.get("ADMIN_FULL_NAME", "System Administrator").strip() or "System Administrator"
        officer_id = os.environ.get("ADMIN_OFFICER_ID", "ADMIN-001").strip().upper() or "ADMIN-001"
        designation = os.environ.get("ADMIN_DESIGNATION", "District Nodal Officer").strip() or "District Nodal Officer"
        department = os.environ.get("ADMIN_DEPARTMENT", "MPLADS Monitoring Cell").strip() or "MPLADS Monitoring Cell"
        email = os.environ.get("ADMIN_EMAIL", "admin@mplads.local").strip().lower() or "admin@mplads.local"
        mobile = os.environ.get("ADMIN_MOBILE", "+910000000000").strip() or "+910000000000"

        dup = conn.execute(
            "SELECT id FROM users WHERE UPPER(officer_id) = UPPER(?) OR LOWER(email) = LOWER(?)",
            (officer_id, email),
        ).fetchone()
        if dup:
            return

        uid = create_user(
            conn=conn,
            full_name=full_name,
            officer_id=officer_id,
            designation=designation,
            department=department,
            email=email,
            mobile_number=mobile,
            password=admin_password,
            role="ADMINISTRATOR",
            is_active=1,
        )
        log_audit(
            conn,
            action="INIT_ADMIN_ENV",
            entity_type="user",
            entity_id=str(uid),
            details=f"Initial Admin {officer_id} created from environment configuration.",
            user_id=uid,
            user_identifier=officer_id,
        )
        conn.commit()
    finally:
        conn.close()


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    os.makedirs(app.config["INSTANCE_DIR"], exist_ok=True)
    os.makedirs(app.config["BILL_UPLOAD_FOLDER"], exist_ok=True)
    os.makedirs(app.config["PHOTO_UPLOAD_FOLDER"], exist_ok=True)
    os.makedirs(app.config["PAYMENT_UPLOAD_FOLDER"], exist_ok=True)

    init_db(app.config["DATABASE_PATH"], defaults=app.config)
    _ensure_env_admin(app.config["DATABASE_PATH"])

    app.teardown_appcontext(close_db)

    # -----------------
    # Jinja Filters
    # -----------------
    @app.template_filter("inr")
    def format_inr(value) -> str:
        try:
            num = float(value or 0)
        except (TypeError, ValueError):
            num = 0.0
        sign = "-" if num < 0 else ""
        num = abs(num)
        integer_part, dec_part = f"{num:.2f}".split(".")
        if len(integer_part) > 3:
            last3 = integer_part[-3:]
            rest = integer_part[:-3]
            groups = []
            while len(rest) > 2:
                groups.insert(0, rest[-2:])
                rest = rest[:-2]
            if rest:
                groups.insert(0, rest)
            formatted_int = ",".join(groups) + "," + last3
        else:
            formatted_int = integer_part
        return f"{sign}₹{formatted_int}.{dec_part}"

    # -----------------
    # CSRF & Session Auth
    # -----------------
    def get_csrf_token() -> str:
        token = session.get("_csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["_csrf_token"] = token
        return token

    @app.before_request
    def load_user_and_verify_csrf():
        g.user = None
        user_id = session.get("user_id")
        if user_id:
            db = get_db()
            user = db.execute(
                "SELECT * FROM users WHERE id = ? AND is_active = 1", (user_id,)
            ).fetchone()
            if user:
                g.user = user
            else:
                session.clear()

        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            if app.config.get("WTF_CSRF_ENABLED", True):
                session_token = session.get("_csrf_token")
                submitted = request.form.get("csrf_token") or request.headers.get("X-CSRFToken")
                if not session_token or not submitted or not secrets.compare_digest(str(session_token), str(submitted)):
                    abort(400, description="Invalid or missing CSRF token. Please refresh the page and try again.")

        if (
            g.get("user")
            and normalize_role(g.user["role"]) == "AUDITOR"
            and request.method in {"POST", "PUT", "PATCH", "DELETE"}
            and request.endpoint not in {"logout", "change_password", "mark_all_notifications_read"}
        ):
            abort(403, description="Auditor accounts have read-only access.")

    @app.context_processor
    def inject_globals():
        pending_alerts_count = 0
        test_mode_active = False
        unread_notifications_count = 0
        recent_notifications = []
        notif_cfg = None
        if g.get("user"):
            db = get_db()
            notif_cfg = get_notification_config(db)
            if is_admin(g.user):
                pending_alerts_count = db.execute(
                    "SELECT COUNT(*) FROM alerts WHERE review_status IN ('Pending', 'Under Review')"
                ).fetchone()[0]
                unread_notifications_count = db.execute(
                    "SELECT COUNT(*) FROM notifications WHERE read_at IS NULL"
                ).fetchone()[0]
                recent_notifications = db.execute(
                    """
                    SELECT n.*, a.alert_code, a.project_id, a.alert_category, a.severity
                    FROM notifications n
                    JOIN alerts a ON n.alert_id = a.id
                    ORDER BY n.created_at DESC, n.id DESC
                    LIMIT 5
                    """
                ).fetchall()
            else:
                projs = get_accessible_projects(db, g.user)
                pids = [p["project_id"] for p in projs]
                if pids:
                    ph = ",".join("?" for _ in pids)
                    pending_alerts_count = db.execute(
                        f"SELECT COUNT(*) FROM alerts WHERE project_id IN ({ph}) AND review_status IN ('Pending', 'Under Review')",
                        pids,
                    ).fetchone()[0]
                    unread_notifications_count = db.execute(
                        f"""
                        SELECT COUNT(*) FROM notifications n
                        JOIN alerts a ON n.alert_id = a.id
                        WHERE n.read_at IS NULL
                          AND (n.recipient_user_id = ? OR a.project_id IN ({ph}))
                        """,
                        [g.user["id"], *pids],
                    ).fetchone()[0]
                    recent_notifications = db.execute(
                        f"""
                        SELECT n.*, a.alert_code, a.project_id, a.alert_category, a.severity
                        FROM notifications n
                        JOIN alerts a ON n.alert_id = a.id
                        WHERE n.recipient_user_id = ? OR a.project_id IN ({ph})
                        ORDER BY n.created_at DESC, n.id DESC
                        LIMIT 5
                        """,
                        [g.user["id"], *pids],
                    ).fetchall()
                else:
                    unread_notifications_count = db.execute(
                        "SELECT COUNT(*) FROM notifications WHERE recipient_user_id = ? AND read_at IS NULL",
                        (g.user["id"],),
                    ).fetchone()[0]
                    recent_notifications = db.execute(
                        """
                        SELECT n.*, a.alert_code, a.project_id, a.alert_category, a.severity
                        FROM notifications n
                        JOIN alerts a ON n.alert_id = a.id
                        WHERE n.recipient_user_id = ?
                        ORDER BY n.created_at DESC, n.id DESC
                        LIMIT 5
                        """,
                        (g.user["id"],),
                    ).fetchall()

        return {
            "current_user": g.get("user"),
            "is_admin_user": is_admin(g.get("user")),
            "can_edit_records": bool(
                g.get("user")
                and normalize_role(g.user["role"]) in {"ADMINISTRATOR", "GOVERNMENT OFFICER"}
            ),
            "csrf_token": get_csrf_token,
            "pending_alerts_count": pending_alerts_count,
            "unread_notifications_count": unread_notifications_count,
            "recent_notifications": recent_notifications,
            "test_mode_active": test_mode_active,
            "notif_cfg": notif_cfg,
        }

    def login_required(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            if not g.get("user"):
                flash("Please sign in to access the MPLADS Monitoring Portal.", "warning")
                return redirect(url_for("login", next=request.path))
            return view(*args, **kwargs)

        return wrapped

    def admin_required(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            if not g.get("user"):
                flash("Please sign in to continue.", "warning")
                return redirect(url_for("login"))
            if not is_admin(g.user):
                flash("Administrator privileges are required for this action.", "danger")
                abort(403, description="Administrator privileges are required.")
            return view(*args, **kwargs)

        return wrapped

    def _notify_new_alerts(db, alert_ids: list[int]) -> None:
        base_url = request.url_root.rstrip("/") if request else ""
        for aid in alert_ids:
            dispatch_notifications_for_alert(db, aid, base_url=base_url)

    # -----------------
    # Auth Routes
    # -----------------
    @app.route("/")
    def index():
        if g.get("user"):
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.get("user"):
            return redirect(url_for("dashboard"))

        db = get_db()
        admin_exists = bool(
            db.execute("SELECT 1 FROM users WHERE role = 'ADMINISTRATOR' LIMIT 1").fetchone()
        )

        if request.method == "POST":
            identifier = (request.form.get("identifier") or "").strip()
            password = request.form.get("password") or ""

            if not identifier or not password:
                flash("Please enter both your Email / Officer ID and Password.", "danger")
                return render_template("login.html", admin_exists=admin_exists)

            user = find_user_by_identifier(db, identifier)
            if user and user["locked_until"] and user["locked_until"] > utc_now_iso():
                log_audit(db, action="LOGIN_BLOCKED", entity_type="auth", entity_id=identifier,
                          details="Login attempt rejected because account is temporarily locked.",
                          ip_address=request.remote_addr)
                db.commit()
                flash("This account is temporarily locked after repeated failed login attempts.", "danger")
                return render_template("login.html", admin_exists=admin_exists)

            if not user or not verify_user_password(user, password):
                if user:
                    failed_count = int(user["failed_login_count"] or 0) + 1
                    locked_until = (
                        (datetime.now(timezone.utc) + timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M:%S")
                        if failed_count >= 5
                        else None
                    )
                    db.execute(
                        "UPDATE users SET failed_login_count = ?, locked_until = ?, updated_at = ? WHERE id = ?",
                        (failed_count, locked_until, utc_now_iso(), user["id"]),
                    )
                log_audit(
                    db,
                    action="LOGIN_FAILED",
                    entity_type="auth",
                    entity_id=identifier,
                    details="Invalid credentials attempted.",
                    ip_address=request.remote_addr,
                )
                db.commit()
                flash("Invalid Email / Officer ID or password.", "danger")
                return render_template("login.html", admin_exists=admin_exists)

            if not user["is_active"]:
                flash("Your account is currently deactivated. Contact an Administrator.", "danger")
                return render_template("login.html", admin_exists=admin_exists)

            db.execute(
                "UPDATE users SET last_login_at = ?, failed_login_count = 0, locked_until = NULL, updated_at = ? WHERE id = ?",
                (utc_now_iso(), utc_now_iso(), user["id"]),
            )

            session.clear()
            session["user_id"] = user["id"]
            session.permanent = True
            session["_csrf_token"] = secrets.token_urlsafe(32)

            log_audit(
                db,
                action="LOGIN_SUCCESS",
                entity_type="auth",
                entity_id=user["officer_id"],
                details=f"User {user['officer_id']} ({user['role']}) logged in.",
                user_id=user["id"],
                user_identifier=user["officer_id"],
                ip_address=request.remote_addr,
            )
            db.commit()
            flash(f"Welcome back, {user['full_name']} ({user['role']}).", "success")
            next_url = request.args.get("next")
            if next_url and next_url.startswith("/") and not next_url.startswith("//"):
                return redirect(next_url)
            return redirect(url_for("dashboard"))

        return render_template("login.html", admin_exists=admin_exists)

    def _validate_account_form(form_data, db):
        """Validate account registration fields and check duplicate Officer ID / Email."""
        full_name = (form_data.get("full_name") or "").strip()
        officer_id = (form_data.get("officer_id") or "").strip().upper()
        designation = (form_data.get("designation") or "").strip()
        department = (form_data.get("department") or "").strip()
        email = (form_data.get("email") or "").strip().lower()
        mobile_number = (form_data.get("mobile_number") or "").strip()
        password = form_data.get("password") or ""
        confirm_password = form_data.get("confirm_password") or ""

        errors = []
        if len(full_name) < 2:
            errors.append("Full name is required (minimum 2 characters).")
        if not OFFICER_ID_REGEX.match(officer_id):
            errors.append("Officer ID must be 3-30 characters (letters, numbers, hyphens, or underscores).")
        if not designation:
            errors.append("Designation is required.")
        if not department:
            errors.append("Department is required.")
        if not EMAIL_REGEX.match(email):
            errors.append("Please provide a valid email address.")
        if not MOBILE_REGEX.match(mobile_number):
            errors.append("Mobile number must be 10-15 digits (optionally starting with +).")
        pw_err = _validate_password_strength(password)
        if pw_err:
            errors.append(pw_err)
        if password != confirm_password:
            errors.append("Password and Confirm Password do not match.")

        if not errors:
            dup = db.execute(
                "SELECT officer_id, email FROM users WHERE UPPER(officer_id) = UPPER(?) OR LOWER(email) = LOWER(?)",
                (officer_id, email),
            ).fetchone()
            if dup:
                if dup["officer_id"].upper() == officer_id:
                    errors.append(f"Officer ID '{officer_id}' is already registered.")
                if dup["email"].lower() == email:
                    errors.append(f"Email address '{email}' is already registered.")

        cleaned = {
            "full_name": full_name,
            "officer_id": officer_id,
            "designation": designation,
            "department": department,
            "email": email,
            "mobile_number": mobile_number,
            "password": password,
        }
        return errors, cleaned

    @app.route("/setup-admin", methods=["GET", "POST"])
    def setup_admin():
        db = get_db()
        admin_exists = bool(
            db.execute("SELECT 1 FROM users WHERE role = 'ADMINISTRATOR' LIMIT 1").fetchone()
        )
        if admin_exists:
            flash(
                "Initial Administrator setup is already complete. Sign in as an Admin to manage accounts.",
                "warning",
            )
            return redirect(url_for("dashboard") if g.get("user") else url_for("login"))

        if request.method == "POST":
            errors, cleaned = _validate_account_form(request.form, db)
            if errors:
                for err in errors:
                    flash(err, "danger")
                return render_template("setup_admin.html", form=request.form)

            # Re-verify inside write transaction so only one initial Admin can ever be created
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM users WHERE role = 'ADMINISTRATOR' LIMIT 1").fetchone():
                db.rollback()
                flash("An Administrator account already exists.", "warning")
                return redirect(url_for("login"))

            uid = create_user(
                conn=db,
                full_name=cleaned["full_name"],
                officer_id=cleaned["officer_id"],
                designation=cleaned["designation"],
                department=cleaned["department"],
                email=cleaned["email"],
                mobile_number=cleaned["mobile_number"],
                password=cleaned["password"],
                role="ADMINISTRATOR",
                is_active=1,
            )
            log_audit(
                db,
                action="INIT_ADMIN_WEB",
                entity_type="user",
                entity_id=cleaned["officer_id"],
                details=f"Initial Admin {cleaned['full_name']} ({cleaned['officer_id']}) created via first-time setup.",
                user_id=uid,
                user_identifier=cleaned["officer_id"],
                ip_address=request.remote_addr,
            )
            db.commit()
            flash(
                f"Initial Administrator account '{cleaned['officer_id']}' created successfully. Please sign in.",
                "success",
            )
            return redirect(url_for("login"))

        return render_template("setup_admin.html", form={})

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.get("user"):
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            db = get_db()
            errors, cleaned = _validate_account_form(request.form, db)
            if errors:
                for err in errors:
                    flash(err, "danger")
                return render_template("register.html", form=request.form)

            # Public registration is strictly locked to the Officer role
            uid = create_user(
                conn=db,
                full_name=cleaned["full_name"],
                officer_id=cleaned["officer_id"],
                designation=cleaned["designation"],
                department=cleaned["department"],
                email=cleaned["email"],
                mobile_number=cleaned["mobile_number"],
                password=cleaned["password"],
                role="GOVERNMENT OFFICER",
                is_active=1,
            )
            log_audit(
                db,
                action="OFFICER_REGISTERED",
                entity_type="user",
                entity_id=cleaned["officer_id"],
                details=f"Registered new Officer {cleaned['full_name']} ({cleaned['officer_id']}).",
                user_id=uid,
                user_identifier=cleaned["officer_id"],
                ip_address=request.remote_addr,
            )
            db.commit()
            flash("Registration successful. You may now log in with your Officer ID or Email.", "success")
            return redirect(url_for("login"))

        return render_template("register.html", form={})

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        db = get_db()
        log_audit(
            db,
            action="LOGOUT",
            entity_type="auth",
            entity_id=g.user["officer_id"],
            details=f"User {g.user['officer_id']} logged out.",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()
        session.clear()
        flash("You have been logged out securely.", "info")
        return redirect(url_for("login"))

    @app.route("/forgot-password", methods=["GET", "POST"])
    def forgot_password():
        if request.method == "POST":
            identifier = (request.form.get("identifier") or "").strip()
            if not identifier:
                flash("Please enter your registered Email or Officer ID.", "danger")
                return render_template("reset_password.html", mode="request")

            db = get_db()
            user = find_user_by_identifier(db, identifier)
            if user and user["is_active"]:
                raw_token = secrets.token_urlsafe(24)
                expiry = (datetime.now(timezone.utc) + timedelta(minutes=30)).strftime("%Y-%m-%d %H:%M:%S")
                db.execute(
                    "UPDATE users SET reset_token = ?, reset_token_expiry = ?, updated_at = ? WHERE id = ?",
                    (raw_token, expiry, utc_now_iso(), user["id"]),
                )
                log_audit(
                    db,
                    action="PASSWORD_RESET_REQUESTED",
                    entity_type="user",
                    entity_id=user["officer_id"],
                    details="Password reset token generated.",
                    user_id=user["id"],
                    user_identifier=user["officer_id"],
                    ip_address=request.remote_addr,
                )
                db.commit()

                cfg = get_notification_config(db)
                reset_link = url_for("reset_password_token", token=raw_token, _external=True)
                if cfg["email_enabled"] and cfg["smtp_configured"]:
                    text_body = f"Dear {user['full_name']},\n\nUse the following link within 30 minutes to reset your password:\n{reset_link}\n"
                    html_body = f"<p>Dear {user['full_name']},</p><p>Use this secure link within 30 minutes:</p><p><a href=\"{reset_link}\">Reset Password</a></p>"
                    status, _, _ = _send_smtp_email(
                        user["email"],
                        "MPLADS Monitoring System - Password Reset",
                        text_body,
                        html_body,
                    )
                    if status == "Sent":
                        flash("A password reset link has been sent to your registered email address.", "success")
                        return redirect(url_for("login"))

            flash(
                "If an active matching account exists, a password reset token has been generated. "
                "When Notification Test Mode is active, please contact your Administrator in Officer Management to obtain the one-time reset link.",
                "info",
            )
            return redirect(url_for("login"))

        return render_template("reset_password.html", mode="request")

    @app.route("/reset-password/<token>", methods=["GET", "POST"])
    def reset_password_token(token: str):
        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE reset_token = ? AND is_active = 1", (token,)
        ).fetchone()

        now_str = utc_now_iso()
        if not user or not user["reset_token_expiry"] or user["reset_token_expiry"] < now_str:
            flash("Invalid or expired password reset link.", "danger")
            return redirect(url_for("forgot_password"))

        if request.method == "POST":
            new_pw = request.form.get("password") or ""
            confirm_pw = request.form.get("confirm_password") or ""
            pw_err = _validate_password_strength(new_pw)
            if pw_err:
                flash(pw_err, "danger")
                return render_template("reset_password.html", mode="reset", token=token)
            if new_pw != confirm_pw:
                flash("Passwords do not match.", "danger")
                return render_template("reset_password.html", mode="reset", token=token)

            db.execute(
                """
                UPDATE users
                SET password_hash = ?, reset_token = NULL, reset_token_expiry = NULL, updated_at = ?
                WHERE id = ?
                """,
                (bcrypt.hashpw(new_pw.encode("utf-8"), bcrypt.gensalt()).decode("utf-8"), utc_now_iso(), user["id"]),
            )
            log_audit(
                db,
                action="PASSWORD_RESET_COMPLETED",
                entity_type="user",
                entity_id=user["officer_id"],
                details="Password reset completed via reset token.",
                user_id=user["id"],
                user_identifier=user["officer_id"],
                ip_address=request.remote_addr,
            )
            db.commit()
            flash("Your password has been updated. Please sign in.", "success")
            return redirect(url_for("login"))

        return render_template("reset_password.html", mode="reset", token=token)

    @app.route("/change-password", methods=["GET", "POST"])
    @login_required
    def change_password():
        if request.method == "POST":
            curr_pw = request.form.get("current_password") or ""
            new_pw = request.form.get("new_password") or ""
            confirm_pw = request.form.get("confirm_password") or ""

            if not verify_user_password(g.user, curr_pw):
                flash("Current password is incorrect.", "danger")
                return render_template("reset_password.html", mode="change")
            pw_err = _validate_password_strength(new_pw)
            if pw_err:
                flash(pw_err, "danger")
                return render_template("reset_password.html", mode="change")
            if new_pw != confirm_pw:
                flash("New password and confirmation do not match.", "danger")
                return render_template("reset_password.html", mode="change")

            db = get_db()
            db.execute(
                "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
                (bcrypt.hashpw(new_pw.encode("utf-8"), bcrypt.gensalt()).decode("utf-8"), utc_now_iso(), g.user["id"]),
            )
            log_audit(
                db,
                action="PASSWORD_CHANGED",
                entity_type="user",
                entity_id=g.user["officer_id"],
                details="User changed own password.",
                user_id=g.user["id"],
                user_identifier=g.user["officer_id"],
                ip_address=request.remote_addr,
            )
            db.commit()
            flash("Password updated successfully.", "success")
            return redirect(url_for("dashboard"))

        return render_template("reset_password.html", mode="change")

    # -----------------
    # Dashboard
    # -----------------
    @app.route("/dashboard")
    @login_required
    def dashboard():
        db = get_db()
        data = get_dashboard_data(db, g.user)
        notif_cfg = get_notification_config(db)
        return render_template(
            "dashboard.html",
            kpis=data["kpis"],
            charts=data["charts"],
            recent_alerts=data["recent_alerts"],
            recent_projects=data["recent_projects"],
            notif_cfg=notif_cfg,
        )

    def _parliamentary_dashboard(house: str):
        db = get_db()
        projects = [
            project
            for project in get_accessible_projects(db, g.user)
            if (project["parliamentary_house"] or "Lok Sabha") == house
        ]

        member_filter = (request.args.get("member") or "").strip().lower()
        state_filter = (request.args.get("state") or "").strip()
        constituency_filter = (request.args.get("constituency") or "").strip()
        status_filter = (request.args.get("status") or "").strip()
        agency_filter = (request.args.get("agency") or "").strip()

        filtered = []
        for project in projects:
            if member_filter and member_filter not in str(project["mp_name"]).lower():
                continue
            if state_filter and project["state"] != state_filter:
                continue
            if constituency_filter and project["constituency"] != constituency_filter:
                continue
            if status_filter and project["project_status"] != status_filter:
                continue
            if agency_filter and agency_filter.lower() not in str(project["implementing_agency"]).lower():
                continue
            filtered.append(project)

        project_ids = [project["project_id"] for project in filtered]
        expenditure_by_project = {}
        if project_ids:
            placeholders = ",".join("?" for _ in project_ids)
            for row in db.execute(
                f"SELECT project_id, COALESCE(SUM(actual_expenditure),0) AS expenditure "
                f"FROM expenses WHERE project_id IN ({placeholders}) GROUP BY project_id",
                project_ids,
            ).fetchall():
                expenditure_by_project[row["project_id"]] = float(row["expenditure"])

        summary = {
            "registered_projects": len(filtered),
            "sanctioned": sum(float(p["sanctioned_amount"]) for p in filtered),
            "expenditure": sum(expenditure_by_project.values()),
            "completed": sum(1 for p in filtered if p["project_status"] == "Completed"),
            "ongoing": sum(1 for p in filtered if p["project_status"] == "Ongoing"),
            "delayed": sum(1 for p in filtered if p["project_status"] in {"Delayed"} or (p["project_status"] != "Completed" and p["expected_completion_date"] < datetime.now(timezone.utc).strftime("%Y-%m-%d"))),
        }
        summary["remaining"] = summary["sanctioned"] - summary["expenditure"]
        return render_template(
            "parliamentary_dashboard.html",
            house=house,
            projects=filtered,
            summary=summary,
            expenditure_by_project=expenditure_by_project,
            states=sorted({p["state"] for p in projects if p["state"]}),
            constituencies=sorted({p["constituency"] for p in projects if p["constituency"]}),
            statuses=app.config["PROJECT_STATUSES"],
            agencies=sorted({p["implementing_agency"] for p in projects if p["implementing_agency"]}),
            filters={
                "member": request.args.get("member", ""),
                "state": state_filter,
                "constituency": constituency_filter,
                "status": status_filter,
                "agency": agency_filter,
            },
        )

    @app.route("/lok-sabha")
    @login_required
    def lok_sabha_dashboard():
        return _parliamentary_dashboard("Lok Sabha")

    @app.route("/rajya-sabha")
    @login_required
    def rajya_sabha_dashboard():
        return _parliamentary_dashboard("Rajya Sabha")

    # -----------------
    # Projects Module
    # -----------------
    @app.route("/projects")
    @login_required
    def projects_list():
        db = get_db()
        all_accessible = get_accessible_projects(db, g.user)

        q = (request.args.get("q") or "").strip().lower()
        status_filter = (request.args.get("status") or "").strip()
        category_filter = (request.args.get("category") or "").strip()
        state_filter = (request.args.get("state") or "").strip()

        states = sorted({p["state"] for p in all_accessible if p["state"]})
        filtered = []
        today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        for p in all_accessible:
            if status_filter and p["project_status"] != status_filter:
                continue
            if category_filter and p["project_category"] != category_filter:
                continue
            if state_filter and p["state"] != state_filter:
                continue
            if q:
                haystack = " ".join(
                    [
                        p["project_id"],
                        p["project_name"],
                        p["district"],
                        p["constituency"],
                        p["mp_name"],
                        p["implementing_agency"],
                        p["officer_in_charge"],
                    ]
                ).lower()
                if q not in haystack:
                    continue

            exp_sum = db.execute(
                "SELECT COALESCE(SUM(actual_expenditure), 0) FROM expenses WHERE project_id = ?",
                (p["project_id"],),
            ).fetchone()[0]
            prog = db.execute(
                "SELECT progress_percentage FROM project_progress WHERE project_id = ? ORDER BY update_date DESC, id DESC LIMIT 1",
                (p["project_id"],),
            ).fetchone()
            alert_cnt = db.execute(
                "SELECT COUNT(*) FROM alerts WHERE project_id = ? AND review_status IN ('Pending', 'Under Review')",
                (p["project_id"],),
            ).fetchone()[0]

            item = dict(p)
            item["total_expenditure"] = float(exp_sum)
            item["latest_progress"] = float(prog["progress_percentage"]) if prog else 0.0
            item["active_alerts"] = alert_cnt
            item["is_overdue"] = (
                p["project_status"] != "Completed"
                and p["expected_completion_date"] < today_str
            )
            filtered.append(item)

        return render_template(
            "projects.html",
            projects=filtered,
            states=states,
            categories=app.config["PROJECT_CATEGORIES"],
            statuses=app.config["PROJECT_STATUSES"],
            filters={
                "q": request.args.get("q", ""),
                "status": status_filter,
                "category": category_filter,
                "state": state_filter,
            },
        )

    @app.route("/projects/add", methods=["GET", "POST"])
    @login_required
    def add_project():
        db = get_db()
        next_project_id = generate_next_code(db, "projects", "project_id", "MPLADS")
        officers = db.execute(
            "SELECT id, full_name, officer_id, role FROM users WHERE is_active = 1 ORDER BY full_name ASC"
        ).fetchall()

        if request.method == "POST":
            project_name = (request.form.get("project_name") or "").strip()
            project_description = (request.form.get("project_description") or "").strip()
            state = (request.form.get("state") or "").strip()
            district = (request.form.get("district") or "").strip()
            constituency = (request.form.get("constituency") or "").strip()
            mp_name = (request.form.get("mp_name") or "").strip()
            parliamentary_house = (request.form.get("parliamentary_house") or "Lok Sabha").strip()
            implementing_agency = (request.form.get("implementing_agency") or "").strip()
            project_category = (request.form.get("project_category") or "").strip()
            sanctioned_amount = _parse_non_negative_float(request.form.get("sanctioned_amount", ""))
            start_date = _parse_date(request.form.get("project_start_date", ""))
            expected_date = _parse_date(request.form.get("expected_completion_date", ""))
            project_status = (request.form.get("project_status") or "").strip()
            officer_in_charge = (request.form.get("officer_in_charge") or "").strip()
            remarks = (request.form.get("remarks") or "").strip()

            assigned_user_id = g.user["id"]
            if is_admin(g.user):
                sel_uid = (request.form.get("assigned_user_id") or "").strip()
                if sel_uid.isdigit():
                    assigned_user_id = int(sel_uid)

            errors = []
            if len(project_name) < 3:
                errors.append("Project Name must be at least 3 characters.")
            if not project_description:
                errors.append("Project Description is required.")
            if not state or not district or not constituency:
                errors.append("State, District, and Constituency are required.")
            if not mp_name or not implementing_agency:
                errors.append("MP Name and Implementing Agency are required.")
            if parliamentary_house not in {"Lok Sabha", "Rajya Sabha"}:
                errors.append("Please select a valid Parliamentary House.")
            if project_category not in app.config["PROJECT_CATEGORIES"]:
                errors.append("Please select a valid Project Category.")
            if sanctioned_amount is None:
                errors.append("Sanctioned Amount must be a valid non-negative number.")
            if not start_date or not expected_date:
                errors.append("Valid Start Date and Expected Completion Date (YYYY-MM-DD) are required.")
            elif expected_date < start_date:
                errors.append("Expected Completion Date cannot be earlier than Project Start Date.")
            if project_status not in app.config["PROJECT_STATUSES"]:
                errors.append("Please select a valid Project Status.")
            if not officer_in_charge:
                errors.append("Officer in Charge is required.")

            if errors:
                for err in errors:
                    flash(err, "danger")
                return render_template(
                    "add_project.html",
                    mode="add",
                    project_id=next_project_id,
                    form=request.form,
                    categories=app.config["PROJECT_CATEGORIES"],
                    statuses=app.config["PROJECT_STATUSES"],
                    officers=officers,
                )

            project_id = generate_next_code(db, "projects", "project_id", "MPLADS")
            now = utc_now_iso()
            db.execute(
                """
                INSERT INTO projects (
                    project_id, project_name, project_description, state, district,
                    constituency, mp_name, parliamentary_house, implementing_agency, project_category,
                    sanctioned_amount, project_start_date, expected_completion_date,
                    project_status, officer_in_charge, assigned_user_id,
                    created_by_user_id, remarks, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    project_id,
                    project_name,
                    project_description,
                    state,
                    district,
                    constituency,
                    mp_name,
                    parliamentary_house,
                    implementing_agency,
                    project_category,
                    sanctioned_amount,
                    start_date,
                    expected_date,
                    project_status,
                    officer_in_charge,
                    assigned_user_id,
                    g.user["id"],
                    remarks,
                    now,
                    now,
                ),
            )
            new_alerts = check_project_delay(db, project_id)
            _notify_new_alerts(db, new_alerts)
            log_audit(
                db,
                action="PROJECT_CREATED",
                entity_type="project",
                entity_id=project_id,
                details=f"Created project '{project_name}' (Sanctioned: INR {sanctioned_amount:,.2f}).",
                user_id=g.user["id"],
                user_identifier=g.user["officer_id"],
                ip_address=request.remote_addr,
            )
            db.commit()
            flash(f"Project {project_id} saved successfully.", "success")
            if new_alerts:
                flash(f"Delay alert automatically generated for overdue project {project_id}.", "warning")
            return redirect(url_for("view_project", project_id=project_id))

        default_form = {"officer_in_charge": f"{g.user['full_name']} ({g.user['officer_id']})"}
        return render_template(
            "add_project.html",
            mode="add",
            project_id=next_project_id,
            form=default_form,
            categories=app.config["PROJECT_CATEGORIES"],
            statuses=app.config["PROJECT_STATUSES"],
            officers=officers,
        )

    @app.route("/projects/<project_id>")
    @login_required
    def view_project(project_id: str):
        db = get_db()
        project = db.execute(
            "SELECT * FROM projects WHERE project_id = ?", (project_id,)
        ).fetchone()
        if not project:
            abort(404)
        if not can_access_project(g.user, project):
            flash("You do not have permission to view this project.", "danger")
            return redirect(url_for("projects_list"))

        expenses = db.execute(
            "SELECT * FROM expenses WHERE project_id = ? ORDER BY expense_date DESC, id DESC",
            (project_id,),
        ).fetchall()
        bills = db.execute(
            "SELECT * FROM bills WHERE project_id = ? ORDER BY invoice_date DESC, id DESC",
            (project_id,),
        ).fetchall()
        progress_logs = db.execute(
            "SELECT * FROM project_progress WHERE project_id = ? ORDER BY update_date DESC, id DESC",
            (project_id,),
        ).fetchall()
        photos = db.execute(
            "SELECT * FROM project_photos WHERE project_id = ? ORDER BY upload_date DESC, id DESC",
            (project_id,),
        ).fetchall()
        alerts = db.execute(
            "SELECT * FROM alerts WHERE project_id = ? ORDER BY created_at DESC, id DESC",
            (project_id,),
        ).fetchall()

        total_expenditure = sum(float(e["actual_expenditure"]) for e in expenses)
        latest_progress = float(progress_logs[0]["progress_percentage"]) if progress_logs else 0.0

        return render_template(
            "project_detail.html",
            project=project,
            expenses=expenses,
            bills=bills,
            progress_logs=progress_logs,
            photos=photos,
            alerts=alerts,
            total_expenditure=total_expenditure,
            latest_progress=latest_progress,
        )

    @app.route("/projects/<project_id>/edit", methods=["GET", "POST"])
    @login_required
    def edit_project(project_id: str):
        db = get_db()
        project = db.execute(
            "SELECT * FROM projects WHERE project_id = ?", (project_id,)
        ).fetchone()
        if not project:
            abort(404)
        if not can_access_project(g.user, project):
            flash("You do not have permission to update this project.", "danger")
            return redirect(url_for("projects_list"))

        officers = db.execute(
            "SELECT id, full_name, officer_id, role FROM users WHERE is_active = 1 ORDER BY full_name ASC"
        ).fetchall()

        if request.method == "POST":
            project_name = (request.form.get("project_name") or "").strip()
            project_description = (request.form.get("project_description") or "").strip()
            state = (request.form.get("state") or "").strip()
            district = (request.form.get("district") or "").strip()
            constituency = (request.form.get("constituency") or "").strip()
            mp_name = (request.form.get("mp_name") or "").strip()
            parliamentary_house = (request.form.get("parliamentary_house") or "Lok Sabha").strip()
            implementing_agency = (request.form.get("implementing_agency") or "").strip()
            project_category = (request.form.get("project_category") or "").strip()
            sanctioned_amount = _parse_non_negative_float(request.form.get("sanctioned_amount", ""))
            start_date = _parse_date(request.form.get("project_start_date", ""))
            expected_date = _parse_date(request.form.get("expected_completion_date", ""))
            project_status = (request.form.get("project_status") or "").strip()
            officer_in_charge = (request.form.get("officer_in_charge") or "").strip()
            remarks = (request.form.get("remarks") or "").strip()

            assigned_user_id = project["assigned_user_id"]
            if is_admin(g.user):
                sel_uid = (request.form.get("assigned_user_id") or "").strip()
                if sel_uid.isdigit():
                    assigned_user_id = int(sel_uid)

            errors = []
            if len(project_name) < 3:
                errors.append("Project Name must be at least 3 characters.")
            if not project_description:
                errors.append("Project Description is required.")
            if not state or not district or not constituency:
                errors.append("State, District, and Constituency are required.")
            if not mp_name or not implementing_agency:
                errors.append("MP Name and Implementing Agency are required.")
            if parliamentary_house not in {"Lok Sabha", "Rajya Sabha"}:
                errors.append("Please select a valid Parliamentary House.")
            if project_category not in app.config["PROJECT_CATEGORIES"]:
                errors.append("Please select a valid Project Category.")
            if sanctioned_amount is None:
                errors.append("Sanctioned Amount must be a valid non-negative number.")
            if not start_date or not expected_date:
                errors.append("Valid Start Date and Expected Completion Date are required.")
            elif expected_date < start_date:
                errors.append("Expected Completion Date cannot be earlier than Project Start Date.")
            if project_status not in app.config["PROJECT_STATUSES"]:
                errors.append("Please select a valid Project Status.")
            if not officer_in_charge:
                errors.append("Officer in Charge is required.")

            if errors:
                for err in errors:
                    flash(err, "danger")
                return render_template(
                    "add_project.html",
                    mode="edit",
                    project_id=project_id,
                    form=request.form,
                    categories=app.config["PROJECT_CATEGORIES"],
                    statuses=app.config["PROJECT_STATUSES"],
                    officers=officers,
                )

            db.execute(
                """
                UPDATE projects SET
                    project_name = ?, project_description = ?, state = ?, district = ?,
                    constituency = ?, mp_name = ?, parliamentary_house = ?, implementing_agency = ?,
                    project_category = ?, sanctioned_amount = ?, project_start_date = ?,
                    expected_completion_date = ?, project_status = ?, officer_in_charge = ?,
                    assigned_user_id = ?, remarks = ?, updated_at = ?
                WHERE project_id = ?
                """,
                (
                    project_name,
                    project_description,
                    state,
                    district,
                    constituency,
                    mp_name,
                    parliamentary_house,
                    implementing_agency,
                    project_category,
                    sanctioned_amount,
                    start_date,
                    expected_date,
                    project_status,
                    officer_in_charge,
                    assigned_user_id,
                    remarks,
                    utc_now_iso(),
                    project_id,
                ),
            )
            new_alerts = check_project_delay(db, project_id)
            for exp in db.execute("SELECT id FROM expenses WHERE project_id = ?", (project_id,)).fetchall():
                new_alerts.extend(check_expense_anomalies(db, exp["id"]))
            _notify_new_alerts(db, new_alerts)
            log_audit(
                db,
                action="PROJECT_UPDATED",
                entity_type="project",
                entity_id=project_id,
                details=f"Updated project '{project_name}' (Status: {project_status}).",
                user_id=g.user["id"],
                user_identifier=g.user["officer_id"],
                ip_address=request.remote_addr,
            )
            db.commit()
            flash(f"Project {project_id} updated successfully.", "success")
            if new_alerts:
                flash(f"{len(new_alerts)} new alert(s) triggered after project update.", "warning")
            return redirect(url_for("view_project", project_id=project_id))

        return render_template(
            "add_project.html",
            mode="edit",
            project_id=project_id,
            form=dict(project),
            categories=app.config["PROJECT_CATEGORIES"],
            statuses=app.config["PROJECT_STATUSES"],
            officers=officers,
        )

    @app.route("/projects/<project_id>/delete", methods=["POST"])
    @login_required
    def delete_project(project_id: str):
        db = get_db()
        project = db.execute(
            "SELECT * FROM projects WHERE project_id = ?", (project_id,)
        ).fetchone()
        if not project:
            abort(404)
        if not can_access_project(g.user, project):
            flash("You do not have permission to delete this project.", "danger")
            return redirect(url_for("projects_list"))

        db.execute("DELETE FROM projects WHERE project_id = ?", (project_id,))
        log_audit(
            db,
            action="PROJECT_DELETED",
            entity_type="project",
            entity_id=project_id,
            details=f"Deleted project '{project['project_name']}'.",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()
        flash(f"Project {project_id} and its linked records were deleted.", "info")
        return redirect(url_for("projects_list"))

    # -----------------
    # Expenditure Module
    # -----------------
    @app.route("/expenses")
    @login_required
    def expenses_list():
        db = get_db()
        projects = get_accessible_projects(db, g.user)
        pids = [p["project_id"] for p in projects]
        project_filter = (request.args.get("project_id") or "").strip()
        q = (request.args.get("q") or "").strip().lower()

        expenses = []
        if pids:
            ph = ",".join("?" for _ in pids)
            rows = db.execute(
                f"""
                SELECT e.*, p.project_name, p.sanctioned_amount
                FROM expenses e
                JOIN projects p ON e.project_id = p.project_id
                WHERE e.project_id IN ({ph})
                ORDER BY e.expense_date DESC, e.id DESC
                """,
                pids,
            ).fetchall()
            for r in rows:
                if project_filter and r["project_id"] != project_filter:
                    continue
                if q:
                    hay = f"{r['expense_id']} {r['project_id']} {r['project_name']} {r['payment_reference_number']} {r['description']}".lower()
                    if q not in hay:
                        continue
                expenses.append(r)

        return render_template(
            "expenses.html",
            expenses=expenses,
            projects=projects,
            filters={"project_id": project_filter, "q": request.args.get("q", "")},
        )

    @app.route("/expenses/add", methods=["GET", "POST"])
    @login_required
    def add_expense():
        db = get_db()
        projects = get_accessible_projects(db, g.user)
        next_expense_id = generate_next_code(db, "expenses", "expense_id", "EXP")

        if request.method == "POST":
            project_id = (request.form.get("project_id") or "").strip()
            expense_date = _parse_date(request.form.get("expense_date", ""))
            expense_category = (request.form.get("expense_category") or "").strip()
            approved_amount = _parse_non_negative_float(request.form.get("approved_amount", ""))
            actual_expenditure = _parse_non_negative_float(request.form.get("actual_expenditure", ""))
            payment_amount = _parse_non_negative_float(request.form.get("payment_amount", ""))
            payment_ref = (request.form.get("payment_reference_number") or "").strip()
            description = (request.form.get("description") or "").strip()
            entered_by = (request.form.get("entered_by") or "").strip() or g.user["full_name"]

            project = db.execute(
                "SELECT * FROM projects WHERE project_id = ?", (project_id,)
            ).fetchone()

            errors = []
            if not project or not can_access_project(g.user, project):
                errors.append("Please select a valid project that you are authorised to manage.")
            if not expense_date:
                errors.append("Valid Expense Date (YYYY-MM-DD) is required.")
            if expense_category not in app.config["EXPENSE_CATEGORIES"]:
                errors.append("Please select a valid Expense Category.")
            if approved_amount is None or actual_expenditure is None or payment_amount is None:
                errors.append("Approved Amount, Actual Expenditure, and Payment Amount must be valid non-negative numbers.")
            if not payment_ref:
                errors.append("Payment Reference Number is required.")
            if not description:
                errors.append("Expense description is required.")

            if errors:
                for err in errors:
                    flash(err, "danger")
                return render_template(
                    "add_expense.html",
                    expense_id=next_expense_id,
                    projects=projects,
                    categories=app.config["EXPENSE_CATEGORIES"],
                    form=request.form,
                )

            expense_id = generate_next_code(db, "expenses", "expense_id", "EXP")
            cur = db.execute(
                """
                INSERT INTO expenses (
                    expense_id, project_id, expense_date, expense_category,
                    approved_amount, actual_expenditure, payment_amount,
                    payment_reference_number, description, entered_by,
                    entered_by_user_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    expense_id,
                    project_id,
                    expense_date,
                    expense_category,
                    approved_amount,
                    actual_expenditure,
                    payment_amount,
                    payment_ref,
                    description,
                    entered_by,
                    g.user["id"],
                    utc_now_iso(),
                ),
            )
            exp_row_id = cur.lastrowid
            new_alerts = check_expense_anomalies(db, exp_row_id)
            ml_res = run_ml_expense_outlier_check(
                db, min_samples=app.config["MIN_SAMPLES_FOR_ML"]
            )
            if ml_res.get("new_alert_ids"):
                new_alerts.extend(ml_res["new_alert_ids"])
            _notify_new_alerts(db, new_alerts)

            log_audit(
                db,
                action="EXPENSE_ADDED",
                entity_type="expense",
                entity_id=expense_id,
                details=f"Added expense {expense_id} on {project_id}: Actual INR {actual_expenditure:,.2f} (Approved INR {approved_amount:,.2f}).",
                user_id=g.user["id"],
                user_identifier=g.user["officer_id"],
                ip_address=request.remote_addr,
            )
            db.commit()
            flash(f"Expenditure {expense_id} recorded for project {project_id}.", "success")
            if new_alerts:
                flash(
                    f"AI Anomaly Check generated {len(new_alerts)} alert(s) for verification.",
                    "warning",
                )
            return redirect(url_for("expenses_list", project_id=project_id))

        default_form = {
            "project_id": request.args.get("project_id", ""),
            "expense_date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "entered_by": f"{g.user['full_name']} ({g.user['officer_id']})",
        }
        return render_template(
            "add_expense.html",
            expense_id=next_expense_id,
            projects=projects,
            categories=app.config["EXPENSE_CATEGORIES"],
            form=default_form,
        )

    @app.route("/expenses/<int:expense_row_id>/delete", methods=["POST"])
    @login_required
    def delete_expense(expense_row_id: int):
        db = get_db()
        exp = db.execute("SELECT * FROM expenses WHERE id = ?", (expense_row_id,)).fetchone()
        if not exp:
            abort(404)
        project = db.execute(
            "SELECT * FROM projects WHERE project_id = ?", (exp["project_id"],)
        ).fetchone()
        if not can_access_project(g.user, project):
            flash("Permission denied.", "danger")
            return redirect(url_for("expenses_list"))

        db.execute("DELETE FROM expenses WHERE id = ?", (expense_row_id,))
        log_audit(
            db,
            action="EXPENSE_DELETED",
            entity_type="expense",
            entity_id=exp["expense_id"],
            details=f"Deleted expense {exp['expense_id']} from {exp['project_id']}.",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()
        flash(f"Expense {exp['expense_id']} deleted.", "info")
        return redirect(url_for("expenses_list"))

    # -----------------
    # Bills & Invoices Module
    # -----------------
    @app.route("/bills")
    @login_required
    def bills_list():
        db = get_db()
        projects = get_accessible_projects(db, g.user)
        pids = [p["project_id"] for p in projects]
        project_filter = (request.args.get("project_id") or "").strip()
        q = (request.args.get("q") or "").strip().lower()

        bills = []
        if pids:
            ph = ",".join("?" for _ in pids)
            rows = db.execute(
                f"""
                SELECT b.*, p.project_name
                FROM bills b
                JOIN projects p ON b.project_id = p.project_id
                WHERE b.project_id IN ({ph})
                ORDER BY b.invoice_date DESC, b.id DESC
                """,
                pids,
            ).fetchall()

            for r in rows:
                if project_filter and r["project_id"] != project_filter:
                    continue
                if q:
                    hay = f"{r['bill_id']} {r['project_id']} {r['invoice_number']} {r['vendor_name']} {r['payment_reference']}".lower()
                    if q not in hay:
                        continue
                related = find_related_bills(db, r)
                dup_alert = db.execute(
                    """
                    SELECT id, alert_code, review_status FROM alerts
                    WHERE related_record_type = 'bill' AND related_record_id = ? AND alert_category = 'Duplicate Bill'
                    ORDER BY id DESC LIMIT 1
                    """,
                    (r["id"],),
                ).fetchone()
                item = dict(r)
                item["has_related"] = len(related) > 0
                item["related_count"] = len(related)
                item["dup_alert"] = dup_alert
                bills.append(item)

        return render_template(
            "bills.html",
            bills=bills,
            projects=projects,
            filters={"project_id": project_filter, "q": request.args.get("q", "")},
        )

    @app.route("/bills/add", methods=["GET", "POST"])
    @login_required
    def add_bill():
        db = get_db()
        projects = get_accessible_projects(db, g.user)
        next_bill_id = generate_next_code(db, "bills", "bill_id", "BILL")

        if request.method == "POST":
            project_id = (request.form.get("project_id") or "").strip()
            invoice_number = (request.form.get("invoice_number") or "").strip()
            vendor_name = (request.form.get("vendor_name") or "").strip()
            invoice_date = _parse_date(request.form.get("invoice_date", ""))
            invoice_amount = _parse_non_negative_float(request.form.get("invoice_amount", ""))
            payment_reference = (request.form.get("payment_reference") or "").strip()
            description = (request.form.get("description") or "").strip()

            project = db.execute(
                "SELECT * FROM projects WHERE project_id = ?", (project_id,)
            ).fetchone()

            errors = []
            if not project or not can_access_project(g.user, project):
                errors.append("Please select a valid project that you are authorised to manage.")
            if not invoice_number:
                errors.append("Invoice Number is required.")
            if not vendor_name:
                errors.append("Vendor Name is required.")
            if not invoice_date:
                errors.append("Valid Invoice Date (YYYY-MM-DD) is required.")
            if invoice_amount is None:
                errors.append("Invoice Amount must be a valid non-negative number.")
            if not payment_reference:
                errors.append("Payment Reference is required.")
            if not description:
                errors.append("Bill description is required.")

            doc_filename = None
            doc_rel_path = None
            file_hash = None
            uploaded_file = request.files.get("bill_document")
            if uploaded_file and uploaded_file.filename:
                if not _allowed_file(uploaded_file.filename, app.config["ALLOWED_BILL_EXTENSIONS"]):
                    errors.append("Bill document must be PDF, PNG, JPG, or JPEG.")
                else:
                    raw_bytes = uploaded_file.read()
                    if len(raw_bytes) > app.config["MAX_BILL_SIZE_BYTES"]:
                        errors.append("Bill document exceeds the 8 MB maximum size.")
                    elif len(raw_bytes) == 0:
                        errors.append("Uploaded bill document is empty.")
                    else:
                        file_hash = hashlib.sha256(raw_bytes).hexdigest()
                        safe_orig = secure_filename(uploaded_file.filename)
                        stored_name = f"{uuid.uuid4().hex[:12]}_{safe_orig}"
                        save_path = os.path.join(app.config["BILL_UPLOAD_FOLDER"], stored_name)
                        with open(save_path, "wb") as f:
                            f.write(raw_bytes)
                        doc_filename = safe_orig
                        doc_rel_path = stored_name

            if errors:
                if doc_rel_path:
                    try:
                        os.remove(os.path.join(app.config["BILL_UPLOAD_FOLDER"], doc_rel_path))
                    except OSError:
                        pass
                for err in errors:
                    flash(err, "danger")
                return render_template(
                    "add_bill.html",
                    bill_id=next_bill_id,
                    projects=projects,
                    form=request.form,
                )

            bill_id = generate_next_code(db, "bills", "bill_id", "BILL")
            cur = db.execute(
                """
                INSERT INTO bills (
                    bill_id, project_id, invoice_number, vendor_name, invoice_date,
                    invoice_amount, payment_reference, description,
                    document_filename, document_path, file_hash,
                    entered_by_user_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    bill_id,
                    project_id,
                    invoice_number,
                    vendor_name,
                    invoice_date,
                    invoice_amount,
                    payment_reference,
                    description,
                    doc_filename,
                    doc_rel_path,
                    file_hash,
                    g.user["id"],
                    utc_now_iso(),
                ),
            )
            bill_row_id = cur.lastrowid
            new_alerts = check_bill_anomalies(db, bill_row_id)
            _notify_new_alerts(db, new_alerts)

            log_audit(
                db,
                action="BILL_ADDED",
                entity_type="bill",
                entity_id=bill_id,
                details=f"Added bill {bill_id} (Invoice {invoice_number}, Vendor {vendor_name}, INR {invoice_amount:,.2f}).",
                user_id=g.user["id"],
                user_identifier=g.user["officer_id"],
                ip_address=request.remote_addr,
            )
            db.commit()
            flash(f"Bill {bill_id} saved successfully.", "success")
            if new_alerts:
                flash(
                    "Potential duplicate or irregular bill indicators were detected and flagged for officer review.",
                    "warning",
                )
            return redirect(url_for("bill_detail", bill_id=bill_id))

        default_form = {
            "project_id": request.args.get("project_id", ""),
            "invoice_date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        }
        return render_template(
            "add_bill.html",
            bill_id=next_bill_id,
            projects=projects,
            form=default_form,
        )

    @app.route("/bills/<bill_id>")
    @login_required
    def bill_detail(bill_id: str):
        db = get_db()
        bill = db.execute("SELECT * FROM bills WHERE bill_id = ?", (bill_id,)).fetchone()
        if not bill:
            abort(404)
        project = db.execute(
            "SELECT * FROM projects WHERE project_id = ?", (bill["project_id"],)
        ).fetchone()
        if not can_access_project(g.user, project):
            flash("Permission denied.", "danger")
            return redirect(url_for("bills_list"))

        related_bills = find_related_bills(db, bill)
        alerts = db.execute(
            "SELECT * FROM alerts WHERE related_record_type = 'bill' AND related_record_id = ? ORDER BY id DESC",
            (bill["id"],),
        ).fetchall()
        return render_template(
            "bill_detail.html",
            bill=bill,
            project=project,
            related_bills=related_bills,
            alerts=alerts,
        )

    @app.route("/bills/<int:bill_row_id>/delete", methods=["POST"])
    @login_required
    def delete_bill(bill_row_id: int):
        db = get_db()
        bill = db.execute("SELECT * FROM bills WHERE id = ?", (bill_row_id,)).fetchone()
        if not bill:
            abort(404)
        project = db.execute(
            "SELECT * FROM projects WHERE project_id = ?", (bill["project_id"],)
        ).fetchone()
        if not can_access_project(g.user, project):
            flash("Permission denied.", "danger")
            return redirect(url_for("bills_list"))

        if bill["document_path"]:
            fpath = os.path.join(app.config["BILL_UPLOAD_FOLDER"], bill["document_path"])
            if os.path.exists(fpath):
                try:
                    os.remove(fpath)
                except OSError:
                    pass

        db.execute("DELETE FROM bills WHERE id = ?", (bill_row_id,))
        log_audit(
            db,
            action="BILL_DELETED",
            entity_type="bill",
            entity_id=bill["bill_id"],
            details=f"Deleted bill {bill['bill_id']}.",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()
        flash(f"Bill {bill['bill_id']} deleted.", "info")
        return redirect(url_for("bills_list"))

    @app.route("/uploads/bills/<path:filename>")
    @login_required
    def serve_bill_upload(filename: str):
        db = get_db()
        bill = db.execute("SELECT * FROM bills WHERE document_path = ?", (filename,)).fetchone()
        if not bill:
            abort(404)
        project = db.execute(
            "SELECT * FROM projects WHERE project_id = ?", (bill["project_id"],)
        ).fetchone()
        if not can_access_project(g.user, project):
            abort(403)
        return send_from_directory(app.config["BILL_UPLOAD_FOLDER"], filename)

    # -----------------
    # Progress Monitoring
    # -----------------
    @app.route("/progress", methods=["GET", "POST"])
    @login_required
    def progress_monitor():
        db = get_db()
        projects = get_accessible_projects(db, g.user)
        selected_pid = (request.args.get("project_id") or request.form.get("project_id") or "").strip()
        if not selected_pid and projects:
            selected_pid = projects[0]["project_id"]

        if request.method == "POST":
            project_id = (request.form.get("project_id") or "").strip()
            update_date = _parse_date(request.form.get("update_date", ""))
            progress_pct = _parse_non_negative_float(request.form.get("progress_percentage", ""))
            current_stage = (request.form.get("current_stage") or "").strip()
            work_description = (request.form.get("work_description") or "").strip()
            expected_date = _parse_date(request.form.get("expected_completion_date", ""))
            updated_by = (request.form.get("updated_by") or "").strip() or g.user["full_name"]
            remarks = (request.form.get("remarks") or "").strip()

            project = db.execute(
                "SELECT * FROM projects WHERE project_id = ?", (project_id,)
            ).fetchone()
            errors = []
            if not project or not can_access_project(g.user, project):
                errors.append("Please select a valid accessible project.")
            if not update_date or not expected_date:
                errors.append("Valid Update Date and Expected Completion Date are required.")
            if progress_pct is None or progress_pct > 100.0:
                errors.append("Progress Percentage must be between 0 and 100.")
            if not current_stage or not work_description:
                errors.append("Current Stage and Work Description are required.")

            if errors:
                for err in errors:
                    flash(err, "danger")
            else:
                cur = db.execute(
                    """
                    INSERT INTO project_progress (
                        project_id, update_date, progress_percentage, current_stage,
                        work_description, expected_completion_date, updated_by,
                        updated_by_user_id, remarks, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        project_id,
                        update_date,
                        progress_pct,
                        current_stage,
                        work_description,
                        expected_date,
                        updated_by,
                        g.user["id"],
                        remarks,
                        utc_now_iso(),
                    ),
                )
                db.execute(
                    "UPDATE projects SET expected_completion_date = ?, updated_at = ? WHERE project_id = ?",
                    (expected_date, utc_now_iso(), project_id),
                )
                new_alerts = check_progress_anomalies(db, cur.lastrowid)
                _notify_new_alerts(db, new_alerts)
                log_audit(
                    db,
                    action="PROGRESS_UPDATED",
                    entity_type="project_progress",
                    entity_id=project_id,
                    details=f"Logged progress {progress_pct:.1f}% ({current_stage}) for {project_id}.",
                    user_id=g.user["id"],
                    user_identifier=g.user["officer_id"],
                    ip_address=request.remote_addr,
                )
                db.commit()
                flash(f"Progress update saved for {project_id} ({progress_pct:.1f}%).", "success")
                if new_alerts:
                    flash(
                        f"{len(new_alerts)} alert(s) triggered during progress & delay verification.",
                        "warning",
                    )
                return redirect(url_for("progress_monitor", project_id=project_id))

        today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        project_summaries = []
        for p in projects:
            latest = db.execute(
                "SELECT * FROM project_progress WHERE project_id = ? ORDER BY update_date DESC, id DESC LIMIT 1",
                (p["project_id"],),
            ).fetchone()
            overdue = p["project_status"] != "Completed" and p["expected_completion_date"] < today_str
            project_summaries.append(
                {
                    "project": p,
                    "latest_progress": float(latest["progress_percentage"]) if latest else 0.0,
                    "current_stage": latest["current_stage"] if latest else "Not Started",
                    "last_update": latest["update_date"] if latest else "-",
                    "is_overdue": overdue,
                }
            )

        timeline = []
        selected_project = None
        if selected_pid:
            selected_project = db.execute(
                "SELECT * FROM projects WHERE project_id = ?", (selected_pid,)
            ).fetchone()
            if selected_project and can_access_project(g.user, selected_project):
                timeline = db.execute(
                    "SELECT * FROM project_progress WHERE project_id = ? ORDER BY update_date DESC, id DESC",
                    (selected_pid,),
                ).fetchall()
            else:
                selected_project = None

        return render_template(
            "progress.html",
            projects=projects,
            project_summaries=project_summaries,
            selected_project=selected_project,
            timeline=timeline,
            today_str=today_str,
            default_updated_by=f"{g.user['full_name']} ({g.user['officer_id']})",
        )

    # -----------------
    # Project Photos & OpenCV / ImageHash Verification
    # -----------------
    @app.route("/photos", methods=["GET", "POST"])
    @login_required
    def photos_page():
        db = get_db()
        projects = get_accessible_projects(db, g.user)
        project_filter = (request.args.get("project_id") or "").strip()

        if request.method == "POST":
            project_id = (request.form.get("project_id") or "").strip()
            upload_date = _parse_date(request.form.get("upload_date", ""))
            description = (request.form.get("description") or "").strip()
            uploaded_by = (request.form.get("uploaded_by") or "").strip() or g.user["full_name"]
            location = (request.form.get("location") or "").strip()
            photo_file = request.files.get("photo")

            project = db.execute(
                "SELECT * FROM projects WHERE project_id = ?", (project_id,)
            ).fetchone()
            errors = []
            if not project or not can_access_project(g.user, project):
                errors.append("Please select a valid accessible project.")
            if not upload_date:
                errors.append("Valid Upload Date (YYYY-MM-DD) is required.")
            if not description:
                errors.append("Photo description is required.")
            if not photo_file or not photo_file.filename:
                errors.append("Please choose an image file to upload.")
            elif not _allowed_file(photo_file.filename, app.config["ALLOWED_PHOTO_EXTENSIONS"]):
                errors.append("Photo format must be PNG, JPG, JPEG, or WEBP.")

            stored_name = None
            save_path = None
            file_size = 0
            analysis = None

            if not errors and photo_file:
                raw_bytes = photo_file.read()
                file_size = len(raw_bytes)
                if file_size == 0:
                    errors.append("Uploaded image file is empty.")
                elif file_size > app.config["MAX_PHOTO_SIZE_BYTES"]:
                    errors.append("Photo exceeds the 5 MB maximum file size.")
                else:
                    safe_orig = secure_filename(photo_file.filename)
                    stored_name = f"{uuid.uuid4().hex[:12]}_{safe_orig}"
                    save_path = os.path.join(app.config["PHOTO_UPLOAD_FOLDER"], stored_name)
                    with open(save_path, "wb") as f:
                        f.write(raw_bytes)
                    try:
                        analysis = analyze_project_photo(save_path)
                    except Exception as exc:
                        errors.append(f"Invalid or corrupted image file: {exc}")

            if errors:
                if save_path and os.path.exists(save_path):
                    try:
                        os.remove(save_path)
                    except OSError:
                        pass
                for err in errors:
                    flash(err, "danger")
            else:
                cur = db.execute(
                    """
                    INSERT INTO project_photos (
                        project_id, photo_filename, photo_path, upload_date, description,
                        uploaded_by, uploaded_by_user_id, location, file_size_bytes,
                        image_width, image_height, phash, dhash, sha256_hash,
                        blur_score, brightness_score, quality_status, is_flagged, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (
                        project_id,
                        secure_filename(photo_file.filename),
                        stored_name,
                        upload_date,
                        description,
                        uploaded_by,
                        g.user["id"],
                        location,
                        file_size,
                        analysis["width"],
                        analysis["height"],
                        analysis["phash"],
                        analysis["dhash"],
                        analysis["sha256_hash"],
                        analysis["blur_score"],
                        analysis["brightness_score"],
                        analysis["quality_status"],
                        utc_now_iso(),
                    ),
                )
                new_alerts = check_photo_anomalies(db, cur.lastrowid)
                _notify_new_alerts(db, new_alerts)
                log_audit(
                    db,
                    action="PHOTO_UPLOADED",
                    entity_type="project_photo",
                    entity_id=project_id,
                    details=f"Uploaded photo {stored_name} for {project_id} (Quality: {analysis['quality_status']}).",
                    user_id=g.user["id"],
                    user_identifier=g.user["officer_id"],
                    ip_address=request.remote_addr,
                )
                db.commit()
                flash(f"Project photo uploaded for {project_id}.", "success")
                if new_alerts:
                    flash(
                        "Photo verification notice generated (duplicate/similar hash or image quality flag) for manual review.",
                        "warning",
                    )
                return redirect(url_for("photos_page", project_id=project_id))

        pids = [p["project_id"] for p in projects]
        photos = []
        if pids:
            ph = ",".join("?" for _ in pids)
            rows = db.execute(
                f"""
                SELECT ph.*, p.project_name
                FROM project_photos ph
                JOIN projects p ON ph.project_id = p.project_id
                WHERE ph.project_id IN ({ph})
                ORDER BY ph.upload_date DESC, ph.id DESC
                """,
                pids,
            ).fetchall()
            for r in rows:
                if project_filter and r["project_id"] != project_filter:
                    continue
                photos.append(r)

        return render_template(
            "photos.html",
            projects=projects,
            photos=photos,
            project_filter=project_filter,
            today_str=datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            default_uploaded_by=f"{g.user['full_name']} ({g.user['officer_id']})",
        )

    @app.route("/uploads/project_photos/<path:filename>")
    @login_required
    def serve_photo_upload(filename: str):
        db = get_db()
        photo = db.execute(
            "SELECT * FROM project_photos WHERE photo_path = ?", (filename,)
        ).fetchone()
        if not photo:
            abort(404)
        project = db.execute(
            "SELECT * FROM projects WHERE project_id = ?", (photo["project_id"],)
        ).fetchone()
        if not can_access_project(g.user, project):
            abort(403)
        return send_from_directory(app.config["PHOTO_UPLOAD_FOLDER"], filename)

    # -----------------
    # AI Anomaly Detection Center
    # -----------------
    @app.route("/ai-detection")
    @login_required
    def ai_detection():
        db = get_db()
        threshold_pct = float(get_setting(db, "expense_overage_threshold_pct", "10.0") or 10.0)
        tolerance_pct = float(get_setting(db, "similar_invoice_tolerance_pct", "5.0") or 5.0)
        min_ml = app.config["MIN_SAMPLES_FOR_ML"]
        expense_count = db.execute("SELECT COUNT(*) FROM expenses").fetchone()[0]

        projects = get_accessible_projects(db, g.user)
        pids = [p["project_id"] for p in projects]
        recent_alerts = []
        category_summary = []
        if pids:
            ph = ",".join("?" for _ in pids)
            recent_alerts = db.execute(
                f"SELECT * FROM alerts WHERE project_id IN ({ph}) ORDER BY created_at DESC, id DESC LIMIT 15",
                pids,
            ).fetchall()
            category_summary = db.execute(
                f"""
                SELECT alert_category, COUNT(*) AS total,
                       SUM(CASE WHEN review_status IN ('Pending', 'Under Review') THEN 1 ELSE 0 END) AS active
                FROM alerts
                WHERE project_id IN ({ph})
                GROUP BY alert_category
                """,
                pids,
            ).fetchall()

        return render_template(
            "ai_detection.html",
            threshold_pct=threshold_pct,
            tolerance_pct=tolerance_pct,
            min_ml=min_ml,
            expense_count=expense_count,
            recent_alerts=recent_alerts,
            category_summary=category_summary,
        )

    @app.route("/ai-detection/scan", methods=["POST"])
    @login_required
    def run_ai_scan():
        db = get_db()
        res = run_full_system_scan(db, min_samples_for_ml=app.config["MIN_SAMPLES_FOR_ML"])
        _notify_new_alerts(db, res["new_alert_ids"])
        log_audit(
            db,
            action="AI_FULL_SCAN",
            entity_type="system",
            entity_id="scan",
            details=f"Full anomaly scan completed. New alerts: {res['new_alerts_count']}.",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()
        flash(
            f"Anomaly detection scan completed. {res['new_alerts_count']} new alert(s) generated. "
            f"{res['ml_result']['message']}",
            "info" if res["new_alerts_count"] == 0 else "warning",
        )
        return redirect(url_for("ai_detection"))

    @app.route("/ai-detection/settings", methods=["POST"])
    @admin_required
    def update_detection_settings():
        db = get_db()
        overage = _parse_non_negative_float(request.form.get("expense_overage_threshold_pct", ""))
        tol = _parse_non_negative_float(request.form.get("similar_invoice_tolerance_pct", ""))
        if overage is None or tol is None:
            flash("Thresholds must be valid non-negative percentages.", "danger")
            return redirect(url_for("ai_detection"))

        set_setting(db, "expense_overage_threshold_pct", str(overage))
        set_setting(db, "similar_invoice_tolerance_pct", str(tol))
        log_audit(
            db,
            action="DETECTION_SETTINGS_UPDATED",
            entity_type="system_settings",
            entity_id="detection",
            details=f"Updated overage threshold={overage}%, invoice tolerance={tol}%.",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()
        flash("Anomaly detection thresholds updated.", "success")
        return redirect(url_for("ai_detection"))

    # -----------------
    # Alerts & Alert Review Management
    # -----------------
    @app.route("/alerts")
    @login_required
    def alerts_list():
        db = get_db()
        projects = get_accessible_projects(db, g.user)
        pids = [p["project_id"] for p in projects]

        cat_filter = (request.args.get("alert_category") or "").strip()
        proj_filter = (request.args.get("project_id") or "").strip()
        sev_filter = (request.args.get("severity") or "").strip()
        date_filter = (request.args.get("date") or "").strip()
        status_filter = (request.args.get("review_status") or "").strip()

        alerts = []
        if pids:
            ph = ",".join("?" for _ in pids)
            if is_admin(g.user):
                rows = db.execute(
                    "SELECT * FROM alerts ORDER BY created_at DESC, id DESC"
                ).fetchall()
            else:
                rows = db.execute(
                    f"SELECT * FROM alerts WHERE project_id IN ({ph}) ORDER BY created_at DESC, id DESC",
                    pids,
                ).fetchall()
        elif is_admin(g.user):
            rows = db.execute(
                "SELECT * FROM alerts ORDER BY created_at DESC, id DESC"
            ).fetchall()
        else:
            rows = []

        for r in rows:
            if cat_filter and r["alert_category"] != cat_filter:
                continue
            if proj_filter and r["project_id"] != proj_filter:
                continue
            if sev_filter and r["severity"] != sev_filter:
                continue
            if date_filter and r["date_detected"] != date_filter:
                continue
            if status_filter and r["review_status"] != status_filter:
                continue
            alerts.append(r)

        return render_template(
            "alerts.html",
            alerts=alerts,
            projects=projects,
            categories=ALERT_CATEGORIES,
            severities=ALERT_SEVERITIES,
            statuses=ALERT_STATUSES,
            filters={
                "alert_category": cat_filter,
                "project_id": proj_filter,
                "severity": sev_filter,
                "date": date_filter,
                "review_status": status_filter,
            },
        )

    @app.route("/alerts/<int:alert_id>")
    @login_required
    def alert_details(alert_id: int):
        db = get_db()
        alert = db.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not alert:
            abort(404)

        project = None
        if alert["project_id"]:
            project = db.execute(
                "SELECT * FROM projects WHERE project_id = ?", (alert["project_id"],)
            ).fetchone()
        if project and not can_access_project(g.user, project):
            flash("You do not have permission to view this alert.", "danger")
            return redirect(url_for("alerts_list"))
        if not project and not is_admin(g.user):
            flash("Permission denied.", "danger")
            return redirect(url_for("alerts_list"))

        related_record = None
        related_bills = []
        if alert["related_record_type"] == "expense" and alert["related_record_id"]:
            related_record = db.execute(
                "SELECT * FROM expenses WHERE id = ?", (alert["related_record_id"],)
            ).fetchone()
        elif alert["related_record_type"] == "bill" and alert["related_record_id"]:
            related_record = db.execute(
                "SELECT * FROM bills WHERE id = ?", (alert["related_record_id"],)
            ).fetchone()
            if related_record:
                related_bills = find_related_bills(db, related_record)
        elif alert["related_record_type"] == "photo" and alert["related_record_id"]:
            related_record = db.execute(
                "SELECT * FROM project_photos WHERE id = ?", (alert["related_record_id"],)
            ).fetchone()
        elif alert["related_record_type"] == "progress" and alert["related_record_id"]:
            related_record = db.execute(
                "SELECT * FROM project_progress WHERE id = ?", (alert["related_record_id"],)
            ).fetchone()
        elif alert["related_record_type"] == "payment" and alert["related_record_id"]:
            related_record = db.execute(
                "SELECT * FROM payments WHERE id = ?", (alert["related_record_id"],)
            ).fetchone()

        reviews = db.execute(
            "SELECT * FROM alert_reviews WHERE alert_id = ? ORDER BY id DESC",
            (alert_id,),
        ).fetchall()
        notif_rows = db.execute(
            "SELECT * FROM notifications WHERE alert_id = ? ORDER BY id DESC",
            (alert_id,),
        ).fetchall()

        return render_template(
            "alert_details.html",
            alert=alert,
            project=project,
            related_record=related_record,
            related_bills=related_bills,
            reviews=reviews,
            notifications=notif_rows,
            statuses=ALERT_STATUSES,
        )

    @app.route("/alerts/<int:alert_id>/review", methods=["POST"])
    @login_required
    def review_alert(alert_id: int):
        db = get_db()
        alert = db.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not alert:
            abort(404)

        if alert["project_id"]:
            project = db.execute(
                "SELECT * FROM projects WHERE project_id = ?", (alert["project_id"],)
            ).fetchone()
            if project and not can_access_project(g.user, project):
                flash("Permission denied.", "danger")
                return redirect(url_for("alerts_list"))

        new_status = (request.form.get("review_status") or "").strip()
        comments = (request.form.get("review_comments") or "").strip()
        remarks = (request.form.get("verification_remarks") or "").strip()

        if new_status not in ALERT_STATUSES:
            flash("Please select a valid review status.", "danger")
            return redirect(url_for("alert_details", alert_id=alert_id))
        if not comments:
            flash("Review comments are required.", "danger")
            return redirect(url_for("alert_details", alert_id=alert_id))

        prev_status = alert["review_status"]
        now = utc_now_iso()
        db.execute(
            "UPDATE alerts SET review_status = ?, updated_at = ? WHERE id = ?",
            (new_status, now, alert_id),
        )
        db.execute(
            """
            INSERT INTO alert_reviews (
                alert_id, reviewed_by_user_id, reviewed_by_name,
                previous_status, new_status, review_comments,
                verification_remarks, reviewed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                g.user["id"],
                f"{g.user['full_name']} ({g.user['officer_id']})",
                prev_status,
                new_status,
                comments,
                remarks,
                now,
            ),
        )
        log_audit(
            db,
            action="ALERT_REVIEWED",
            entity_type="alert",
            entity_id=alert["alert_code"],
            details=f"Status changed {prev_status} -> {new_status}. Comment: {comments}",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()
        flash(f"Alert {alert['alert_code']} updated to '{new_status}'.", "success")
        return redirect(url_for("alert_details", alert_id=alert_id))

    # -----------------
    # Notifications (Settings & History)
    # -----------------
    @app.route("/notifications/settings", methods=["GET", "POST"])
    @admin_required
    def notification_settings():
        db = get_db()
        if request.method == "POST":
            email_enabled = "1" if request.form.get("email_enabled") == "on" else "0"
            sms_enabled = "1" if request.form.get("sms_enabled") == "on" else "0"

            set_setting(db, "email_enabled", email_enabled)
            set_setting(db, "sms_enabled", sms_enabled)
            sms_categories = [
                value.strip()
                for value in request.form.getlist("sms_categories")
                if value.strip()
            ]
            set_setting(
                db,
                "sms_alert_categories",
                ",".join(sms_categories),
            )
            log_audit(
                db,
                action="NOTIFICATION_SETTINGS_UPDATED",
                entity_type="system_settings",
                entity_id="notifications",
                details=f"email_enabled={email_enabled}, sms_enabled={sms_enabled}, sms_categories={','.join(sms_categories)}",
                user_id=g.user["id"],
                user_identifier=g.user["officer_id"],
                ip_address=request.remote_addr,
            )
            db.commit()
            flash("Notification settings saved.", "success")
            return redirect(url_for("notification_settings"))

        cfg = get_notification_config(db)
        return render_template("notification_settings.html", cfg=cfg)

    @app.route("/notifications/history")
    @login_required
    def notification_history():
        db = get_db()
        channel_filter = (request.args.get("channel") or "").strip()
        status_filter = (request.args.get("status") or "").strip()
        date_from = (request.args.get("date_from") or "").strip()
        date_to = (request.args.get("date_to") or "").strip()
        project_filter = (request.args.get("project_id") or "").strip()
        category_filter = (request.args.get("alert_category") or "").strip()

        if is_admin(g.user):
            rows = db.execute(
                """
                SELECT n.*, a.alert_code, a.project_id, a.alert_category, a.severity,
                       p.project_name
                FROM notifications n
                JOIN alerts a ON n.alert_id = a.id
                LEFT JOIN projects p ON p.project_id = a.project_id
                ORDER BY n.created_at DESC, n.id DESC
                """
            ).fetchall()
        else:
            projs = get_accessible_projects(db, g.user)
            pids = [p["project_id"] for p in projs]
            if pids:
                ph = ",".join("?" for _ in pids)
                rows = db.execute(
                    f"""
                    SELECT n.*, a.alert_code, a.project_id, a.alert_category, a.severity,
                           p.project_name
                    FROM notifications n
                    JOIN alerts a ON n.alert_id = a.id
                    LEFT JOIN projects p ON p.project_id = a.project_id
                    WHERE n.recipient_user_id = ? OR a.project_id IN ({ph})
                    ORDER BY n.created_at DESC, n.id DESC
                    """,
                    [g.user["id"], *pids],
                ).fetchall()
            else:
                rows = db.execute(
                    """
                    SELECT n.*, a.alert_code, a.project_id, a.alert_category, a.severity,
                           p.project_name
                    FROM notifications n
                    JOIN alerts a ON n.alert_id = a.id
                    LEFT JOIN projects p ON p.project_id = a.project_id
                    WHERE n.recipient_user_id = ?
                    ORDER BY n.created_at DESC, n.id DESC
                    """,
                    (g.user["id"],),
                ).fetchall()

        filtered = []
        for r in rows:
            if channel_filter and r["channel"] != channel_filter:
                continue
            if status_filter and r["status"] != status_filter:
                continue
            if date_from and str(r["created_at"])[:10] < date_from:
                continue
            if date_to and str(r["created_at"])[:10] > date_to:
                continue
            if project_filter and r["project_id"] != project_filter:
                continue
            if category_filter and r["alert_category"] != category_filter:
                continue
            filtered.append(r)

        cfg = get_notification_config(db)
        stats = {
            "total": len(filtered),
            "emails": sum(1 for r in filtered if r["channel"] == "Email"),
            "sms": sum(1 for r in filtered if r["channel"] == "SMS"),
            "pending": sum(1 for r in filtered if r["status"] == "Pending"),
            "failed": sum(1 for r in filtered if r["status"] == "Failed"),
            "delivered": sum(1 for r in filtered if r["status"] == "Sent"),
        }
        project_ids = sorted({r["project_id"] for r in rows if r["project_id"]})
        categories = sorted({r["alert_category"] for r in rows if r["alert_category"]})
        return render_template(
            "notification_history.html",
            notifications=filtered,
            cfg=cfg,
            stats=stats,
            project_ids=project_ids,
            categories=categories,
            filters={
                "channel": channel_filter,
                "status": status_filter,
                "date_from": date_from,
                "date_to": date_to,
                "project_id": project_filter,
                "alert_category": category_filter,
            },
        )

    @app.route("/notifications/<int:notif_id>/retry", methods=["POST"])
    @login_required
    def retry_notification_route(notif_id: int):
        db = get_db()
        notif = db.execute(
            """
            SELECT n.*, a.project_id FROM notifications n
            JOIN alerts a ON n.alert_id = a.id
            WHERE n.id = ?
            """,
            (notif_id,),
        ).fetchone()
        if not notif:
            abort(404)

        if not is_admin(g.user) and notif["recipient_user_id"] != g.user["id"]:
            flash("Permission denied.", "danger")
            return redirect(url_for("notification_history"))

        new_status = retry_notification(db, notif_id)
        log_audit(
            db,
            action="NOTIFICATION_RETRY",
            entity_type="notification",
            entity_id=str(notif_id),
            details=f"Retried notification #{notif_id}; resulting status={new_status}.",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()
        flash(f"Notification #{notif_id} processed. Current status: {new_status}.", "info")
        return redirect(url_for("notification_history"))

    @app.route("/notifications/test", methods=["POST"])
    @admin_required
    def notification_test_delivery():
        cfg = get_notification_config(get_db())
        channel = (request.form.get("channel") or "").strip()

        if channel == "Email":
            recipient = (request.form.get("test_email") or "").strip()
            if not recipient or not EMAIL_REGEX.match(recipient):
                flash("Enter a valid test email recipient.", "danger")
                return redirect(url_for("notification_settings"))
            if not cfg["email_enabled"] or not cfg["smtp_configured"]:
                flash("Email test not attempted: enable Email and configure SMTP credentials in .env.", "warning")
                return redirect(url_for("notification_settings"))
            status, provider_response, _ = _send_smtp_email(
                recipient,
                "MPLADS Monitoring - Approved Test Email",
                "This is an approved test email from the MPLADS Monitoring Application.",
                "<p>This is an approved test email from the <strong>MPLADS Monitoring Application</strong>.</p>",
            )
            category = "success" if status == "Sent" else ("info" if status == "Pending" else "danger")
            flash(f"Test email provider result: {status}. {provider_response}", category)
        elif channel == "SMS":
            recipient = (request.form.get("test_mobile") or "").strip()
            if not re.match(r"^\+?[0-9]{10,15}$", recipient):
                flash("Enter a valid test mobile number in international format.", "danger")
                return redirect(url_for("notification_settings"))
            if not cfg["sms_enabled"] or not cfg["twilio_configured"]:
                flash("SMS test not attempted: enable SMS and configure Twilio credentials in .env.", "warning")
                return redirect(url_for("notification_settings"))
            status, provider_response, message_id = _send_twilio_sms(recipient, "MPLADS Monitoring approved test SMS.")
            detail = f" Message ID: {message_id}" if message_id else ""
            flash(f"Test SMS provider result: {status}. {provider_response}{detail}", "success" if status == "Sent" else ("info" if status == "Pending" else "danger"))
        else:
            flash("Choose Email or SMS for the test delivery.", "danger")

        return redirect(url_for("notification_settings"))

    @app.route("/notifications/<int:notif_id>/details")
    @login_required
    def notification_details(notif_id: int):
        db = get_db()
        notif = db.execute(
            """
            SELECT n.*, a.alert_code, a.project_id, a.alert_category, a.severity,
                   a.description, a.recommended_action, p.project_name
            FROM notifications n
            JOIN alerts a ON n.alert_id = a.id
            LEFT JOIN projects p ON p.project_id = a.project_id
            WHERE n.id = ?
            """,
            (notif_id,),
        ).fetchone()
        if not notif:
            abort(404)
        if not is_admin(g.user) and notif["recipient_user_id"] != g.user["id"]:
            flash("Permission denied.", "danger")
            return redirect(url_for("notification_history"))
        return render_template("notification_details.html", notification=notif)

    @app.route("/notifications/<int:notif_id>/read")
    @login_required
    def mark_notification_read(notif_id: int):
        db = get_db()
        notif = db.execute(
            """
            SELECT n.*, a.project_id
            FROM notifications n
            JOIN alerts a ON n.alert_id = a.id
            WHERE n.id = ?
            """,
            (notif_id,),
        ).fetchone()
        if not notif:
            abort(404)

        if not is_admin(g.user) and notif["recipient_user_id"] != g.user["id"]:
            accessible = get_accessible_projects(db, g.user)
            accessible_ids = {project["project_id"] for project in accessible}
            if notif["project_id"] not in accessible_ids:
                flash("Permission denied.", "danger")
                return redirect(url_for("notification_history"))

        db.execute(
            "UPDATE notifications SET read_at = ? WHERE id = ? AND read_at IS NULL",
            (utc_now_iso(), notif_id),
        )
        db.commit()
        return redirect(url_for("alert_details", alert_id=notif["alert_id"]))

    @app.route("/notifications/read-all", methods=["POST"])
    @login_required
    def mark_all_notifications_read():
        db = get_db()
        now = utc_now_iso()
        if is_admin(g.user):
            db.execute(
                "UPDATE notifications SET read_at = ? WHERE read_at IS NULL",
                (now,),
            )
        else:
            projs = get_accessible_projects(db, g.user)
            pids = [project["project_id"] for project in projs]
            if pids:
                ph = ",".join("?" for _ in pids)
                db.execute(
                    f"""
                    UPDATE notifications
                    SET read_at = ?
                    WHERE read_at IS NULL
                      AND (recipient_user_id = ? OR alert_id IN (
                          SELECT id FROM alerts WHERE project_id IN ({ph})
                      ))
                    """,
                    [now, g.user["id"], *pids],
                )
            else:
                db.execute(
                    "UPDATE notifications SET read_at = ? WHERE recipient_user_id = ? AND read_at IS NULL",
                    (now, g.user["id"]),
                )
        db.commit()
        flash("All available notifications marked as read.", "success")
        return redirect(url_for("notification_history"))

    # -----------------
    # Reports Module
    # -----------------
    @app.route("/reports")
    @login_required
    def reports_page():
        db = get_db()
        selected_type = (request.args.get("report_type") or "all_projects").strip()
        if selected_type not in REPORT_DEFINITIONS:
            selected_type = "all_projects"

        title, columns, rows = get_report_dataset(db, g.user, selected_type)
        return render_template(
            "reports.html",
            report_defs=REPORT_DEFINITIONS,
            selected_type=selected_type,
            report_title=title,
            columns=columns,
            rows=rows,
        )

    @app.route("/reports/download")
    @login_required
    def download_report():
        db = get_db()
        report_type = (request.args.get("report_type") or "all_projects").strip()
        fmt = (request.args.get("format") or "csv").strip().lower()
        if report_type not in REPORT_DEFINITIONS or fmt not in {"csv", "pdf"}:
            abort(400)

        title, columns, rows = get_report_dataset(db, g.user, report_type)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M")
        log_audit(
            db,
            action="REPORT_DOWNLOADED",
            entity_type="report",
            entity_id=report_type,
            details=f"Downloaded {report_type} as {fmt.upper()} ({len(rows)} rows).",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()

        if fmt == "csv":
            data = generate_csv_bytes(columns, rows)
            return Response(
                data,
                mimetype="text/csv; charset=utf-8",
                headers={
                    "Content-Disposition": f'attachment; filename="mplads_{report_type}_{stamp}.csv"'
                },
            )

        pdf_data = generate_pdf_bytes(
            title=title,
            columns=columns,
            rows=rows,
            generated_by=f"{g.user['full_name']} ({g.user['officer_id']})",
        )
        return Response(
            pdf_data,
            mimetype="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="mplads_{report_type}_{stamp}.pdf"'
            },
        )

    # -----------------
    # Officer Management (Admin Only)
    # -----------------
    @app.route("/officers")
    @admin_required
    def officer_management():
        db = get_db()
        q = (request.args.get("q") or "").strip().lower()
        role_filter = (request.args.get("role") or "").strip()
        status_filter = (request.args.get("status") or "").strip()
        users = db.execute(
            """
            SELECT u.*,
                   (SELECT COUNT(*) FROM projects p WHERE p.assigned_user_id = u.id) AS assigned_count
            FROM users u
            ORDER BY u.role ASC, u.id DESC
            """
        ).fetchall()
        filtered_users = []
        for user in users:
            if role_filter and normalize_role(user["role"]) != role_filter:
                continue
            if status_filter:
                active_needed = status_filter == "Active"
                if bool(user["is_active"]) != active_needed:
                    continue
            if q:
                haystack = " ".join([
                    str(user["id"]),
                    user["username"] or "",
                    user["officer_id"] or "",
                    user["full_name"] or "",
                    user["email"] or "",
                    user["department"] or "",
                ]).lower()
                if q not in haystack:
                    continue
            filtered_users.append(user)
        audit_logs = db.execute(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 40"
        ).fetchall()
        return render_template(
            "officer_management.html",
            users=filtered_users,
            audit_logs=audit_logs,
            filters={
                "q": request.args.get("q", ""),
                "role": role_filter,
                "status": status_filter,
            },
        )

    @app.route("/officers/create", methods=["POST"])
    @admin_required
    def create_officer_by_admin():
        full_name = (request.form.get("full_name") or "").strip()
        officer_id = (request.form.get("officer_id") or "").strip().upper()
        designation = (request.form.get("designation") or "").strip()
        department = (request.form.get("department") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        mobile_number = (request.form.get("mobile_number") or "").strip()
        role = normalize_role(request.form.get("role") or "GOVERNMENT OFFICER")
        password = request.form.get("password") or ""

        if role not in {"ADMINISTRATOR", "GOVERNMENT OFFICER", "AUDITOR"}:
            role = "GOVERNMENT OFFICER"

        errors = []
        if len(full_name) < 2:
            errors.append("Full name is required.")
        if not OFFICER_ID_REGEX.match(officer_id):
            errors.append("Officer ID must be 3-30 alphanumeric/hyphen/underscore characters.")
        if not designation or not department:
            errors.append("Designation and Department are required.")
        if not EMAIL_REGEX.match(email):
            errors.append("Valid email address is required.")
        if not MOBILE_REGEX.match(mobile_number):
            errors.append("Mobile number must be 10-15 digits.")
        pw_err = _validate_password_strength(password)
        if pw_err:
            errors.append(pw_err)

        db = get_db()
        if not errors:
            dup = db.execute(
                """
                SELECT id FROM users
                WHERE UPPER(officer_id) = UPPER(?)
                   OR UPPER(username) = UPPER(?)
                   OR LOWER(email) = LOWER(?)
                """,
                (officer_id, officer_id, email),
            ).fetchone()
            if dup:
                errors.append("Officer ID or Email already exists.")

        if errors:
            for e in errors:
                flash(e, "danger")
            return redirect(url_for("officer_management"))

        uid = create_user(
            conn=db,
            full_name=full_name,
            officer_id=officer_id,
            designation=designation,
            department=department,
            email=email,
            mobile_number=mobile_number,
            password=password,
            role=role,
            is_active=1,
        )
        log_audit(
            db,
            action="ADMIN_CREATED_USER",
            entity_type="user",
            entity_id=officer_id,
            details=f"Admin created user {officer_id} with role {role}.",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()
        flash(f"User {officer_id} ({role}) created successfully.", "success")
        return redirect(url_for("officer_management"))

    @app.route("/officers/<int:user_id>/toggle-active", methods=["POST"])
    @admin_required
    def toggle_officer_active(user_id: int):
        db = get_db()
        target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not target:
            abort(404)
        if target["id"] == g.user["id"]:
            flash("You cannot deactivate your own active Administrator account.", "warning")
            return redirect(url_for("officer_management"))
        if normalize_role(target["role"]) == "ADMINISTRATOR" and target["is_active"] and (
            db.execute(
                "SELECT COUNT(*) FROM users WHERE role='ADMINISTRATOR' AND is_active=1"
            ).fetchone()[0] <= 1
        ):
            flash("Cannot deactivate the last active Administrator account.", "danger")
            return redirect(url_for("officer_management"))

        new_state = 0 if target["is_active"] else 1
        db.execute(
            "UPDATE users SET is_active = ?, updated_at = ? WHERE id = ?",
            (new_state, utc_now_iso(), user_id),
        )
        log_audit(
            db,
            action="USER_STATUS_CHANGED",
            entity_type="user",
            entity_id=target["officer_id"],
            details=f"Set active={new_state} for {target['officer_id']}.",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()
        flash(
            f"Account {target['officer_id']} is now {'Active' if new_state else 'Inactive'}.",
            "info",
        )
        return redirect(url_for("officer_management"))

    @app.route("/officers/<int:user_id>/role", methods=["POST"])
    @admin_required
    def change_officer_role(user_id: int):
        db = get_db()
        target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not target:
            abort(404)
        new_role = normalize_role(request.form.get("role") or "")
        if new_role not in {"ADMINISTRATOR", "GOVERNMENT OFFICER", "AUDITOR"}:
            flash("Invalid role.", "danger")
            return redirect(url_for("officer_management"))
        if target["id"] == g.user["id"] and new_role != "ADMINISTRATOR":
            flash("You cannot demote your own Admin role while signed in.", "warning")
            return redirect(url_for("officer_management"))
        if normalize_role(target["role"]) == "ADMINISTRATOR" and new_role != "ADMINISTRATOR":
            admin_count = db.execute(
                "SELECT COUNT(*) FROM users WHERE role='ADMINISTRATOR' AND is_active=1"
            ).fetchone()[0]
            if admin_count <= 1:
                flash("Cannot change the role of the last active Administrator.", "danger")
                return redirect(url_for("officer_management"))

        db.execute(
            "UPDATE users SET role = ?, updated_at = ? WHERE id = ?",
            (new_role, utc_now_iso(), user_id),
        )
        log_audit(
            db,
            action="USER_ROLE_CHANGED",
            entity_type="user",
            entity_id=target["officer_id"],
            details=f"Changed role to {new_role} for {target['officer_id']}.",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()
        flash(f"Updated role for {target['officer_id']} to {new_role}.", "success")
        return redirect(url_for("officer_management"))

    @app.route("/officers/<int:user_id>/reset-token", methods=["POST"])
    @admin_required
    def admin_generate_reset_token(user_id: int):
        db = get_db()
        target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not target:
            abort(404)

        raw_token = secrets.token_urlsafe(24)
        expiry = (datetime.now(timezone.utc) + timedelta(minutes=30)).strftime("%Y-%m-%d %H:%M:%S")
        db.execute(
            "UPDATE users SET reset_token = ?, reset_token_expiry = ?, updated_at = ? WHERE id = ?",
            (raw_token, expiry, utc_now_iso(), user_id),
        )
        log_audit(
            db,
            action="ADMIN_ISSUED_RESET_TOKEN",
            entity_type="user",
            entity_id=target["officer_id"],
            details=f"Admin generated one-time password reset link for {target['officer_id']}.",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()
        reset_url = url_for("reset_password_token", token=raw_token, _external=True)
        flash(
            f"One-time password reset link for {target['officer_id']} (valid 30 mins): {reset_url}",
            "info",
        )
        return redirect(url_for("officer_management"))

    @app.route("/officers/<int:user_id>/edit", methods=["POST"])
    @admin_required
    def edit_officer_account(user_id: int):
        db = get_db()
        target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not target:
            abort(404)

        full_name = (request.form.get("full_name") or "").strip()
        username = (request.form.get("username") or target["officer_id"]).strip().upper()
        designation = (request.form.get("designation") or "").strip()
        department = (request.form.get("department") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        mobile_number = (request.form.get("mobile_number") or "").strip()

        errors = []
        if len(full_name) < 2:
            errors.append("Full name is required.")
        if not OFFICER_ID_REGEX.match(username):
            errors.append("Username must be 3-30 alphanumeric/hyphen/underscore characters.")
        if not EMAIL_REGEX.match(email):
            errors.append("Valid email address is required.")
        if not MOBILE_REGEX.match(mobile_number):
            errors.append("Mobile number must be 10-15 digits.")
        dup = db.execute(
            """
            SELECT id FROM users
            WHERE id != ? AND (UPPER(username)=UPPER(?) OR UPPER(officer_id)=UPPER(?)
                               OR LOWER(email)=LOWER(?))
            """,
            (user_id, username, username, email),
        ).fetchone()
        if dup:
            errors.append("Username or Email already exists.")
        if errors:
            for error in errors:
                flash(error, "danger")
            return redirect(url_for("officer_management"))

        db.execute(
            """
            UPDATE users SET full_name=?, username=?, officer_id=?, designation=?,
                             department=?, email=?, mobile_number=?, updated_at=?
            WHERE id=?
            """,
            (full_name, username, username, designation, department, email, mobile_number, utc_now_iso(), user_id),
        )
        log_audit(
            db,
            action="USER_DETAILS_UPDATED",
            entity_type="user",
            entity_id=username,
            details=f"Updated account details for {username}.",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()
        flash(f"Account {username} updated successfully.", "success")
        return redirect(url_for("officer_management"))

    @app.route("/officers/<int:user_id>/password", methods=["POST"])
    @admin_required
    def reset_officer_password(user_id: int):
        db = get_db()
        target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not target:
            abort(404)
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""
        pw_error = _validate_password_strength(password)
        if pw_error:
            flash(pw_error, "danger")
            return redirect(url_for("officer_management"))
        if password != confirm_password:
            flash("Password confirmation does not match.", "danger")
            return redirect(url_for("officer_management"))

        db.execute(
            """
            UPDATE users SET password_hash=?, reset_token=NULL, reset_token_expiry=NULL,
                             failed_login_count=0, locked_until=NULL, updated_at=?
            WHERE id=?
            """,
            (bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8"), utc_now_iso(), user_id),
        )
        log_audit(
            db,
            action="USER_PASSWORD_RESET",
            entity_type="user",
            entity_id=target["officer_id"],
            details=f"Administrator reset password for {target['officer_id']}.",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()
        flash(f"Password reset successfully for {target['officer_id']}.", "success")
        return redirect(url_for("officer_management"))

    @app.route("/officers/<int:user_id>/delete", methods=["POST"])
    @admin_required
    def delete_officer_account(user_id: int):
        db = get_db()
        target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not target:
            abort(404)
        if target["id"] == g.user["id"]:
            flash("You cannot delete your currently signed-in account.", "danger")
            return redirect(url_for("officer_management"))
        if normalize_role(target["role"]) == "ADMINISTRATOR":
            admin_count = db.execute(
                "SELECT COUNT(*) FROM users WHERE role='ADMINISTRATOR' AND is_active=1"
            ).fetchone()[0]
            if admin_count <= 1:
                flash("Cannot delete the last active Administrator account.", "danger")
                return redirect(url_for("officer_management"))

        db.execute("DELETE FROM users WHERE id=?", (user_id,))
        log_audit(
            db,
            action="USER_DELETED",
            entity_type="user",
            entity_id=target["officer_id"],
            details=f"Deleted account {target['officer_id']} ({target['role']}).",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()
        flash(f"Account {target['officer_id']} deleted safely.", "success")
        return redirect(url_for("officer_management"))

    # -----------------
    # AI-Powered Payment Monitoring Module
    # -----------------
    def _save_payment_doc(field_name: str, label: str, saved_paths: list[str], errors: list[str]):
        """Validate and safely store an uploaded payment document (PDF/PNG/JPG). Returns (orig_name, stored_name, sha256) or (None, None, None)."""
        f = request.files.get(field_name)
        if not f or not f.filename:
            return None, None, None
        if not _allowed_file(f.filename, app.config["ALLOWED_PAYMENT_DOC_EXTENSIONS"]):
            errors.append(f"{label} must be PDF, PNG, JPG, or JPEG.")
            return None, None, None
        raw = f.read()
        if len(raw) == 0:
            errors.append(f"{label} file is empty.")
            return None, None, None
        max_size = app.config["MAX_PAYMENT_DOC_SIZE_BYTES"]
        if len(raw) > max_size:
            errors.append(
                f"{label} exceeds the configured maximum file size of {max_size:,} bytes."
            )
            return None, None, None

        safe_orig = secure_filename(f.filename)
        if not safe_orig or not _payment_document_signature_matches(safe_orig, raw):
            errors.append(f"{label} file content does not match its PDF, PNG, or JPG extension.")
            return None, None, None
        stored_name = f"{uuid.uuid4().hex[:12]}_{safe_orig}"
        full_path = os.path.join(app.config["PAYMENT_UPLOAD_FOLDER"], stored_name)
        with open(full_path, "wb") as out_f:
            out_f.write(raw)
        saved_paths.append(full_path)
        return safe_orig, stored_name, hashlib.sha256(raw).hexdigest()

    def _payment_document_signature_matches(filename: str, raw: bytes) -> bool:
        extension = filename.rsplit(".", 1)[-1].lower()
        signatures = {
            "pdf": raw.startswith(b"%PDF-"),
            "png": raw.startswith(b"\x89PNG\r\n\x1a\n"),
            "jpg": raw.startswith(b"\xff\xd8\xff"),
            "jpeg": raw.startswith(b"\xff\xd8\xff"),
        }
        return signatures.get(extension, False)

    @app.route("/payments/dashboard")
    @login_required
    def payment_dashboard():
        db = get_db()
        data = get_payment_dashboard_data(db, g.user)
        return render_template(
            "payment_dashboard.html",
            kpis=data["kpis"],
            charts=data["charts"],
            project_wise=data["project_wise_expenditure"],
            recent_payments=data["recent_payments"],
        )

    @app.route("/payments")
    @login_required
    def payments_list():
        db = get_db()
        projects = get_accessible_projects(db, g.user)
        pids = [p["project_id"] for p in projects]

        proj_filter = (request.args.get("project_id") or "").strip()
        ai_filter = (request.args.get("ai_status") or "").strip()
        rev_filter = (request.args.get("admin_review_status") or "").strip()
        q = (request.args.get("q") or "").strip().lower()

        payments = []
        if pids:
            ph = ",".join("?" for _ in pids)
            rows = db.execute(
                f"""
                SELECT p.*, pr.project_name
                FROM payments p
                JOIN projects pr ON p.project_id = pr.project_id
                WHERE p.project_id IN ({ph})
                ORDER BY p.created_at DESC, p.id DESC
                """,
                pids,
            ).fetchall()
            for r in rows:
                if proj_filter and r["project_id"] != proj_filter:
                    continue
                if ai_filter and r["ai_status"] != ai_filter:
                    continue
                if rev_filter and r["admin_review_status"] != rev_filter:
                    continue
                if q:
                    hay = (
                        f"{r['payment_code']} {r['project_id']} {r['project_name']} "
                        f"{r['contractor_name']} {r['bill_number']} {r['transaction_id'] or ''} "
                        f"{r['ocr_transaction_ref']}"
                    ).lower()
                    if q not in hay:
                        continue
                payments.append(r)

        return render_template(
            "payments.html",
            payments=payments,
            projects=projects,
            filters={
                "project_id": proj_filter,
                "ai_status": ai_filter,
                "admin_review_status": rev_filter,
                "q": request.args.get("q", ""),
            },
        )

    @app.route("/payments/add", methods=["GET", "POST"])
    @login_required
    def add_payment():
        db = get_db()
        projects = get_accessible_projects(db, g.user)
        next_code = generate_next_code(db, "payments", "payment_code", "PAY")

        if request.method == "POST":
            project_id = (request.form.get("project_id") or "").strip()
            contractor_name = (request.form.get("contractor_name") or "").strip()
            bill_number = (request.form.get("bill_number") or "").strip()
            invoice_amount = _parse_non_negative_float(request.form.get("invoice_amount", ""))
            payment_date = _parse_date(request.form.get("payment_date", ""))
            transaction_id = (request.form.get("transaction_id") or "").strip()

            project = db.execute(
                "SELECT * FROM projects WHERE project_id = ?", (project_id,)
            ).fetchone()

            errors = []
            if not project or not can_access_project(g.user, project):
                errors.append("Please select a valid project that you are authorised to manage.")
            if len(contractor_name) < 2:
                errors.append("Contractor Name is required.")
            if not bill_number:
                errors.append("Bill Number is required.")
            if invoice_amount is None:
                errors.append("Invoice Amount must be a valid non-negative number.")
            if not payment_date:
                errors.append("Valid Payment Date (YYYY-MM-DD) is required.")

            saved_paths: list[str] = []
            inv_orig, inv_stored, inv_hash = _save_payment_doc("invoice_doc", "Invoice", saved_paths, errors)
            bank_orig, bank_stored, bank_hash = _save_payment_doc("bank_proof_doc", "Bank Transaction Proof", saved_paths, errors)
            wo_orig, wo_stored, wo_hash = _save_payment_doc("work_order_doc", "Work Order", saved_paths, errors)
            mb_orig, mb_stored, mb_hash = _save_payment_doc("measurement_book_doc", "Measurement Book", saved_paths, errors)

            if errors:
                for p in saved_paths:
                    try:
                        os.remove(p)
                    except OSError:
                        pass
                for err in errors:
                    flash(err, "danger")
                return render_template(
                    "add_payment.html",
                    payment_code=next_code,
                    projects=projects,
                    form=request.form,
                )

            upload_dir = app.config["PAYMENT_UPLOAD_FOLDER"]
            ocr_data = process_payment_documents(
                invoice_file_path=os.path.join(upload_dir, inv_stored) if inv_stored else None,
                bank_proof_path=os.path.join(upload_dir, bank_stored) if bank_stored else None,
                work_order_path=os.path.join(upload_dir, wo_stored) if wo_stored else None,
                measurement_book_path=os.path.join(upload_dir, mb_stored) if mb_stored else None,
            )

            payment_code = generate_next_code(db, "payments", "payment_code", "PAY")
            now = utc_now_iso()
            cur = db.execute(
                """
                INSERT INTO payments (
                    payment_code, project_id, contractor_name, bill_number, invoice_amount,
                    payment_date, transaction_id,
                    invoice_filename, invoice_path, invoice_file_hash,
                    bank_proof_filename, bank_proof_path, bank_proof_file_hash,
                    work_order_filename, work_order_path, work_order_file_hash,
                    measurement_book_filename, measurement_book_path, measurement_book_file_hash,
                    ocr_invoice_number, ocr_contractor_name, ocr_invoice_amount,
                    ocr_invoice_amount_display, ocr_invoice_date, ocr_transaction_ref,
                    ocr_payment_method, ocr_bank_amount, ocr_bank_date,
                    ocr_raw_invoice_text, ocr_raw_bank_text,
                    entered_by, entered_by_user_id, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payment_code,
                    project_id,
                    contractor_name,
                    bill_number,
                    invoice_amount,
                    payment_date,
                    transaction_id or None,
                    inv_orig,
                    inv_stored,
                    inv_hash,
                    bank_orig,
                    bank_stored,
                    bank_hash,
                    wo_orig,
                    wo_stored,
                    wo_hash,
                    mb_orig,
                    mb_stored,
                    mb_hash,
                    ocr_data["ocr_invoice_number"],
                    ocr_data["ocr_contractor_name"],
                    ocr_data["ocr_invoice_amount"],
                    ocr_data["ocr_invoice_amount_display"],
                    ocr_data["ocr_invoice_date"],
                    ocr_data["ocr_transaction_ref"],
                    ocr_data["ocr_payment_method"],
                    ocr_data["ocr_bank_amount"],
                    ocr_data["ocr_bank_date"],
                    ocr_data["ocr_raw_invoice_text"],
                    ocr_data["ocr_raw_bank_text"],
                    f"{g.user['full_name']} ({g.user['officer_id']})",
                    g.user["id"],
                    now,
                    now,
                ),
            )
            pay_row_id = cur.lastrowid
            ai_res = verify_and_score_payment(
                db, pay_row_id, min_samples_for_ml=app.config["MIN_PAYMENTS_FOR_ML"]
            )
            _notify_new_alerts(db, ai_res["alert_ids"])

            log_audit(
                db,
                action="PAYMENT_UPLOADED",
                entity_type="payment",
                entity_id=payment_code,
                details=(
                    f"Uploaded payment {payment_code} for {project_id} (Bill #{bill_number}, "
                    f"INR {invoice_amount:,.2f}, Risk Score: {ai_res['risk_score']}/100)."
                ),
                user_id=g.user["id"],
                user_identifier=g.user["officer_id"],
                ip_address=request.remote_addr,
            )
            db.commit()
            flash(
                f"Payment {payment_code} uploaded and processed by AI OCR & Verification "
                f"(Risk Score: {ai_res['risk_score']}/100, Status: {ai_res['ai_status']}).",
                "warning" if ai_res["risk_score"] >= 40 else "success",
            )
            return redirect(url_for("payment_detail", payment_code=payment_code))

        default_form = {
            "project_id": request.args.get("project_id", ""),
            "payment_date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        }
        return render_template(
            "add_payment.html",
            payment_code=next_code,
            projects=projects,
            form=default_form,
        )

    @app.route("/payments/admin-review")
    @admin_required
    def admin_payment_review_queue():
        db = get_db()
        status_filter = (request.args.get("admin_review_status") or "").strip()
        rows = db.execute(
            """
            SELECT p.*, pr.project_name, pr.sanctioned_amount
            FROM payments p
            JOIN projects pr ON p.project_id = pr.project_id
            ORDER BY
                CASE p.admin_review_status
                    WHEN 'Under Investigation' THEN 1
                    WHEN 'Pending Review' THEN 2
                    WHEN 'Additional Documents Requested' THEN 3
                    ELSE 4
                END,
                p.risk_score DESC,
                p.id DESC
            """
        ).fetchall()
        filtered = [
            r for r in rows if not status_filter or r["admin_review_status"] == status_filter
        ]
        return render_template(
            "payment_admin_review.html",
            payments=filtered,
            status_filter=status_filter,
        )

    @app.route("/payments/<payment_code>")
    @login_required
    def payment_detail(payment_code: str):
        db = get_db()
        payment = db.execute(
            "SELECT * FROM payments WHERE payment_code = ?", (payment_code,)
        ).fetchone()
        if not payment:
            abort(404)
        project = db.execute(
            "SELECT * FROM projects WHERE project_id = ?", (payment["project_id"],)
        ).fetchone()
        if not can_access_project(g.user, project):
            flash("You do not have permission to view this payment.", "danger")
            return redirect(url_for("payments_list"))

        try:
            reasons = json.loads(payment["anomaly_reasons"] or "[]")
        except ValueError:
            reasons = []
        try:
            checks = json.loads(payment["verification_checks"] or "{}")
        except ValueError:
            checks = {}

        reviews = db.execute(
            "SELECT * FROM payment_reviews WHERE payment_id = ? ORDER BY id DESC",
            (payment["id"],),
        ).fetchall()
        alerts = db.execute(
            "SELECT * FROM alerts WHERE related_record_type = 'payment' AND related_record_id = ? ORDER BY id DESC",
            (payment["id"],),
        ).fetchall()

        return render_template(
            "payment_verification.html",
            payment=payment,
            project=project,
            reasons=reasons,
            checks=checks,
            reviews=reviews,
            alerts=alerts,
        )

    @app.route("/payments/<payment_code>/confirm-ocr", methods=["POST"])
    @login_required
    def confirm_payment_ocr(payment_code: str):
        db = get_db()
        payment = db.execute(
            "SELECT * FROM payments WHERE payment_code = ?", (payment_code,)
        ).fetchone()
        if not payment:
            abort(404)
        project = db.execute(
            "SELECT * FROM projects WHERE project_id = ?", (payment["project_id"],)
        ).fetchone()
        if not can_access_project(g.user, project):
            flash("Permission denied.", "danger")
            return redirect(url_for("payments_list"))

        ocr_inv_no = (request.form.get("ocr_invoice_number") or "").strip() or "Unknown"
        ocr_contractor = (request.form.get("ocr_contractor_name") or "").strip() or "Unknown"
        raw_amt = (request.form.get("ocr_invoice_amount") or "").strip()
        ocr_amt = _parse_non_negative_float(raw_amt) if raw_amt and raw_amt.lower() != "unknown" else None
        ocr_amt_disp = f"INR {ocr_amt:,.2f}" if ocr_amt is not None else "Unknown"
        ocr_inv_date = (request.form.get("ocr_invoice_date") or "").strip() or "Unknown"
        if ocr_inv_date != "Unknown" and not _parse_date(ocr_inv_date):
            flash("OCR Invoice Date must be YYYY-MM-DD or 'Unknown'.", "danger")
            return redirect(url_for("payment_detail", payment_code=payment_code))

        ocr_tx_ref = (request.form.get("ocr_transaction_ref") or "").strip() or "Unknown"
        ocr_method = (request.form.get("ocr_payment_method") or "").strip() or "Unknown"
        if ocr_method not in {"NEFT", "RTGS", "IMPS", "UPI", "Cheque", "Other", "Unknown"}:
            ocr_method = "Unknown"
        notes = (request.form.get("ocr_confirmation_notes") or "").strip()

        now = utc_now_iso()
        db.execute(
            """
            UPDATE payments SET
                ocr_invoice_number = ?,
                ocr_contractor_name = ?,
                ocr_invoice_amount = ?,
                ocr_invoice_amount_display = ?,
                ocr_invoice_date = ?,
                ocr_transaction_ref = ?,
                ocr_payment_method = ?,
                ocr_confirmed_by_officer = 1,
                ocr_confirmation_notes = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                ocr_inv_no,
                ocr_contractor,
                ocr_amt,
                ocr_amt_disp,
                ocr_inv_date,
                ocr_tx_ref,
                ocr_method,
                notes,
                now,
                payment["id"],
            ),
        )
        ai_res = verify_and_score_payment(
            db, payment["id"], min_samples_for_ml=app.config["MIN_PAYMENTS_FOR_ML"]
        )
        _notify_new_alerts(db, ai_res["alert_ids"])
        db.execute(
            """
            INSERT INTO payment_reviews (
                payment_id, action, previous_status, new_status, remarks,
                reviewed_by_user_id, reviewed_by_name, reviewed_at
            ) VALUES (?, 'OCR Confirmed', ?, ?, ?, ?, ?, ?)
            """,
            (
                payment["id"],
                payment["admin_review_status"],
                payment["admin_review_status"],
                notes or "Officer confirmed AI-extracted document details.",
                g.user["id"],
                f"{g.user['full_name']} ({g.user['officer_id']})",
                now,
            ),
        )
        log_audit(
            db,
            action="PAYMENT_OCR_CONFIRMED",
            entity_type="payment",
            entity_id=payment_code,
            details=f"Officer confirmed OCR extraction for {payment_code}. New risk score: {ai_res['risk_score']}.",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()
        flash("Extracted document details confirmed and AI verification re-evaluated.", "success")
        return redirect(url_for("payment_detail", payment_code=payment_code))

    @app.route("/payments/<payment_code>/upload-docs", methods=["POST"])
    @login_required
    def upload_additional_payment_docs(payment_code: str):
        db = get_db()
        payment = db.execute(
            "SELECT * FROM payments WHERE payment_code = ?", (payment_code,)
        ).fetchone()
        if not payment:
            abort(404)
        project = db.execute(
            "SELECT * FROM projects WHERE project_id = ?", (payment["project_id"],)
        ).fetchone()
        if not can_access_project(g.user, project):
            flash("Permission denied.", "danger")
            return redirect(url_for("payments_list"))

        errors: list[str] = []
        saved_paths: list[str] = []
        inv_orig, inv_stored, inv_hash = _save_payment_doc("invoice_doc", "Invoice", saved_paths, errors)
        bank_orig, bank_stored, bank_hash = _save_payment_doc("bank_proof_doc", "Bank Transaction Proof", saved_paths, errors)
        wo_orig, wo_stored, wo_hash = _save_payment_doc("work_order_doc", "Work Order", saved_paths, errors)
        mb_orig, mb_stored, mb_hash = _save_payment_doc("measurement_book_doc", "Measurement Book", saved_paths, errors)

        if errors:
            for p in saved_paths:
                try:
                    os.remove(p)
                except OSError:
                    pass
            for err in errors:
                flash(err, "danger")
            return redirect(url_for("payment_detail", payment_code=payment_code))

        if not saved_paths:
            flash("Please select at least one supporting document to upload.", "warning")
            return redirect(url_for("payment_detail", payment_code=payment_code))

        final_inv = inv_stored or payment["invoice_path"]
        final_bank = bank_stored or payment["bank_proof_path"]
        final_wo = wo_stored or payment["work_order_path"]
        final_mb = mb_stored or payment["measurement_book_path"]

        upload_dir = app.config["PAYMENT_UPLOAD_FOLDER"]
        ocr_data = process_payment_documents(
            invoice_file_path=os.path.join(upload_dir, final_inv) if final_inv else None,
            bank_proof_path=os.path.join(upload_dir, final_bank) if final_bank else None,
            work_order_path=os.path.join(upload_dir, final_wo) if final_wo else None,
            measurement_book_path=os.path.join(upload_dir, final_mb) if final_mb else None,
        )

        now = utc_now_iso()
        db.execute(
            """
            UPDATE payments SET
                invoice_filename = COALESCE(?, invoice_filename),
                invoice_path = COALESCE(?, invoice_path),
                invoice_file_hash = COALESCE(?, invoice_file_hash),
                bank_proof_filename = COALESCE(?, bank_proof_filename),
                bank_proof_path = COALESCE(?, bank_proof_path),
                bank_proof_file_hash = COALESCE(?, bank_proof_file_hash),
                work_order_filename = COALESCE(?, work_order_filename),
                work_order_path = COALESCE(?, work_order_path),
                work_order_file_hash = COALESCE(?, work_order_file_hash),
                measurement_book_filename = COALESCE(?, measurement_book_filename),
                measurement_book_path = COALESCE(?, measurement_book_path),
                measurement_book_file_hash = COALESCE(?, measurement_book_file_hash),
                ocr_invoice_number = ?,
                ocr_contractor_name = ?,
                ocr_invoice_amount = ?,
                ocr_invoice_amount_display = ?,
                ocr_invoice_date = ?,
                ocr_transaction_ref = ?,
                ocr_payment_method = ?,
                ocr_bank_amount = ?,
                ocr_bank_date = ?,
                ocr_raw_invoice_text = ?,
                ocr_raw_bank_text = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                inv_orig, inv_stored, inv_hash,
                bank_orig, bank_stored, bank_hash,
                wo_orig, wo_stored, wo_hash,
                mb_orig, mb_stored, mb_hash,
                ocr_data["ocr_invoice_number"],
                ocr_data["ocr_contractor_name"],
                ocr_data["ocr_invoice_amount"],
                ocr_data["ocr_invoice_amount_display"],
                ocr_data["ocr_invoice_date"],
                ocr_data["ocr_transaction_ref"],
                ocr_data["ocr_payment_method"],
                ocr_data["ocr_bank_amount"],
                ocr_data["ocr_bank_date"],
                ocr_data["ocr_raw_invoice_text"],
                ocr_data["ocr_raw_bank_text"],
                now,
                payment["id"],
            ),
        )
        ai_res = verify_and_score_payment(
            db, payment["id"], min_samples_for_ml=app.config["MIN_PAYMENTS_FOR_ML"]
        )
        _notify_new_alerts(db, ai_res["alert_ids"])
        log_audit(
            db,
            action="PAYMENT_DOCS_UPLOADED",
            entity_type="payment",
            entity_id=payment_code,
            details=f"Uploaded additional payment documents for {payment_code}; risk score now {ai_res['risk_score']}/100.",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()
        flash("Supporting document(s) uploaded and re-analyzed by AI.", "success")
        return redirect(url_for("payment_detail", payment_code=payment_code))

    @app.route("/payments/<payment_code>/review", methods=["POST"])
    @admin_required
    def admin_review_payment(payment_code: str):
        db = get_db()
        payment = db.execute(
            "SELECT * FROM payments WHERE payment_code = ?", (payment_code,)
        ).fetchone()
        if not payment:
            abort(404)

        action_map = {
            "Approve Verification": ("Approved", "Verified"),
            "Reject Verification": ("Rejected", "Rejected"),
            "Request Additional Documents": ("Additional Documents Requested", "Additional Docs Requested"),
            "Mark for Investigation": ("Under Investigation", "Under Investigation"),
        }
        chosen_action = (request.form.get("review_action") or "").strip()
        remarks = (request.form.get("admin_remarks") or "").strip()

        if chosen_action not in action_map:
            flash("Invalid Admin review action.", "danger")
            return redirect(url_for("payment_detail", payment_code=payment_code))
        if not remarks:
            flash("Admin review remarks are required to maintain a complete audit log.", "danger")
            return redirect(url_for("payment_detail", payment_code=payment_code))

        new_review_status, new_ai_status = action_map[chosen_action]
        prev_status = payment["admin_review_status"]
        now = utc_now_iso()
        reviewer_label = f"{g.user['full_name']} ({g.user['officer_id']})"

        db.execute(
            """
            UPDATE payments SET
                admin_review_status = ?,
                ai_status = ?,
                reviewed_by_user_id = ?,
                reviewed_by_name = ?,
                reviewed_at = ?,
                admin_remarks = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                new_review_status,
                new_ai_status,
                g.user["id"],
                reviewer_label,
                now,
                remarks,
                now,
                payment["id"],
            ),
        )
        db.execute(
            """
            INSERT INTO payment_reviews (
                payment_id, action, previous_status, new_status, remarks,
                reviewed_by_user_id, reviewed_by_name, reviewed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                payment["id"],
                chosen_action,
                prev_status,
                new_review_status,
                remarks,
                g.user["id"],
                reviewer_label,
                now,
            ),
        )
        log_audit(
            db,
            action="ADMIN_PAYMENT_REVIEW",
            entity_type="payment",
            entity_id=payment_code,
            details=f"Admin action '{chosen_action}': {prev_status} -> {new_review_status}. Remarks: {remarks}",
            user_id=g.user["id"],
            user_identifier=g.user["officer_id"],
            ip_address=request.remote_addr,
        )
        db.commit()
        flash(f"Payment {payment_code} marked as '{new_review_status}'.", "success")
        return redirect(url_for("payment_detail", payment_code=payment_code))

    @app.route("/uploads/payments/<path:filename>")
    @login_required
    def serve_payment_upload(filename: str):
        db = get_db()
        payment = db.execute(
            """
            SELECT * FROM payments
            WHERE invoice_path = ?
               OR bank_proof_path = ?
               OR work_order_path = ?
               OR measurement_book_path = ?
            """,
            (filename, filename, filename, filename),
        ).fetchone()
        if not payment:
            abort(404)
        project = db.execute(
            "SELECT * FROM projects WHERE project_id = ?", (payment["project_id"],)
        ).fetchone()
        if not can_access_project(g.user, project):
            abort(403)
        return send_from_directory(
            app.config["PAYMENT_UPLOAD_FOLDER"],
            filename,
            as_attachment=True,
            max_age=0,
        )

    return app


def cli_init_admin() -> int:
    """Secure CLI command (`python app.py init-admin`) to create the initial Admin user."""
    init_db(Config.DATABASE_PATH, defaults={
        "EMAIL_NOTIFICATIONS_ENABLED": Config.EMAIL_NOTIFICATIONS_ENABLED,
        "SMS_NOTIFICATIONS_ENABLED": Config.SMS_NOTIFICATIONS_ENABLED,
        "EXPENSE_OVERAGE_THRESHOLD_PCT": Config.EXPENSE_OVERAGE_THRESHOLD_PCT,
        "SIMILAR_INVOICE_TOLERANCE_PCT": Config.SIMILAR_INVOICE_TOLERANCE_PCT,
    })
    conn = get_db(Config.DATABASE_PATH)
    try:
        existing = conn.execute(
            "SELECT officer_id, email FROM users WHERE role = 'ADMINISTRATOR' LIMIT 1"
        ).fetchone()
        if existing:
            print(f"An Admin user already exists ({existing['officer_id']} / {existing['email']}).")
            return 0

        full_name = os.environ.get("ADMIN_FULL_NAME", "").strip() or input("Admin Full Name [System Administrator]: ").strip() or "System Administrator"
        officer_id = (os.environ.get("ADMIN_OFFICER_ID", "").strip() or input("Admin Officer ID [ADMIN-001]: ").strip() or "ADMIN-001").upper()
        designation = os.environ.get("ADMIN_DESIGNATION", "").strip() or input("Designation [District Nodal Officer]: ").strip() or "District Nodal Officer"
        department = os.environ.get("ADMIN_DEPARTMENT", "").strip() or input("Department [MPLADS Monitoring Cell]: ").strip() or "MPLADS Monitoring Cell"
        email = (os.environ.get("ADMIN_EMAIL", "").strip() or input("Admin Email [admin@mplads.local]: ").strip() or "admin@mplads.local").lower()
        mobile = os.environ.get("ADMIN_MOBILE", "").strip() or input("Admin Mobile [+910000000000]: ").strip() or "+910000000000"

        password = os.environ.get("ADMIN_PASSWORD", "").strip()
        if not password:
            password = getpass.getpass("Enter Admin Password (min 8 chars, letter + number): ")
            confirm = getpass.getpass("Confirm Admin Password: ")
            if password != confirm:
                print("Error: Passwords do not match.")
                return 1

        err = _validate_password_strength(password)
        if err:
            print(f"Error: {err}")
            return 1

        uid = create_user(
            conn=conn,
            full_name=full_name,
            officer_id=officer_id,
            designation=designation,
            department=department,
            email=email,
            mobile_number=mobile,
            password=password,
            role="ADMINISTRATOR",
            is_active=1,
        )
        log_audit(
            conn,
            action="INIT_ADMIN_CLI",
            entity_type="user",
            entity_id=officer_id,
            details=f"Initial Admin {officer_id} created via CLI.",
            user_id=uid,
            user_identifier=officer_id,
        )
        conn.commit()
        print(f"Initial Admin account '{officer_id}' ({email}) created successfully.")
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "init-admin":
        raise SystemExit(cli_init_admin())
    application = create_app()
    debug_flag = str(os.environ.get("FLASK_DEBUG", "False")).strip().lower() in {"1", "true", "yes"}
    application.run(host="127.0.0.1", port=5000, debug=debug_flag)
