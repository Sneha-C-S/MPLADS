import io
import os
import re
import sqlite3
import sys

import numpy as np
import pytest
from PIL import Image

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app
from database import get_db
from models import create_user, get_dashboard_data


def _extract_csrf(html_bytes: bytes) -> str:
    html = html_bytes.decode("utf-8", errors="ignore")
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert m, "CSRF token not found in form HTML"
    return m.group(1)


def _make_test_png_bytes(color=(40, 110, 200), add_noise=True) -> bytes:
    arr = np.full((360, 480, 3), color, dtype=np.uint8)
    if add_noise:
        rng = np.random.default_rng(42)
        noise = rng.integers(0, 60, size=arr.shape, dtype=np.uint8)
        arr = np.clip(arr.astype(np.int16) + noise, 0, 255).astype(np.uint8)
    img = Image.fromarray(arr, mode="RGB")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


@pytest.fixture
def app_ctx(tmp_path, monkeypatch):
    db_path = str(tmp_path / "test_mplads.db")
    bill_dir = str(tmp_path / "uploads" / "bills")
    photo_dir = str(tmp_path / "uploads" / "project_photos")
    inst_dir = str(tmp_path / "instance")

    monkeypatch.setenv("ADMIN_PASSWORD", "AdminPass123")
    monkeypatch.setenv("ADMIN_OFFICER_ID", "ADMIN-001")
    monkeypatch.setenv("ADMIN_EMAIL", "admin@mplads.test")

    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": db_path,
            "INSTANCE_DIR": inst_dir,
            "BILL_UPLOAD_FOLDER": bill_dir,
            "PHOTO_UPLOAD_FOLDER": photo_dir,
            "NOTIFICATION_TEST_MODE": True,
            "EMAIL_NOTIFICATIONS_ENABLED": True,
            "SMS_NOTIFICATIONS_ENABLED": True,
        }
    )
    return app, db_path, bill_dir, photo_dir, inst_dir


def test_in_app_notification_bell_and_read_actions(app_ctx):
    app, db_path, bill_dir, photo_dir, inst_dir = app_ctx
    client = app.test_client()

    login_page = client.get("/login")
    login_response = client.post(
        "/login",
        data={
            "csrf_token": _extract_csrf(login_page.data),
            "identifier": "ADMIN-001",
            "password": "AdminPass123",
        },
        follow_redirects=True,
    )
    assert login_response.status_code == 200

    conn = get_db(db_path)
    try:
        admin_id = conn.execute(
            "SELECT id FROM users WHERE officer_id = 'ADMIN-001'"
        ).fetchone()["id"]
        cur = conn.execute(
            """
            INSERT INTO alerts (
                alert_code, alert_category, project_id, related_record_type,
                related_record_id, description, amount_involved, severity,
                date_detected, recommended_action, review_status, created_at, updated_at
            ) VALUES (?, ?, NULL, NULL, NULL, ?, NULL, ?, ?, ?, 'Pending', ?, ?)
            """,
            (
                "ALT-NOTIFY-001",
                "Expense Anomaly",
                "Test notification alert",
                "High",
                "2026-12-17",
                "Review the alert",
                "2026-12-17 00:00:00",
                "2026-12-17 00:00:00",
            ),
        )
        alert_id = cur.lastrowid
        notif_cur = conn.execute(
            """
            INSERT INTO notifications (
                alert_id, recipient_user_id, recipient_name, recipient_contact,
                channel, subject, message, status, is_test_mode, created_at
            ) VALUES (?, ?, 'System Administrator', 'admin@mplads.test',
                      'Email', 'Test notification', 'Test notification body',
                      'Pending', 1, '2026-12-17 00:00:00')
            """,
            (alert_id, admin_id),
        )
        conn.commit()
        notification_id = notif_cur.lastrowid
    finally:
        conn.close()

    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200
    assert b'id="notificationBell"' in dashboard.data
    assert b"ALT-NOTIFY-001" in dashboard.data
    assert b"Mark all read" in dashboard.data

    read_response = client.get(
        f"/notifications/{notification_id}/read",
        follow_redirects=True,
    )
    assert read_response.status_code == 200

    conn = get_db(db_path)
    try:
        assert conn.execute(
            "SELECT read_at FROM notifications WHERE id = ?", (notification_id,)
        ).fetchone()["read_at"] is not None
        conn.execute(
            "UPDATE notifications SET read_at = NULL WHERE id = ?",
            (notification_id,),
        )
        conn.commit()
    finally:
        conn.close()

    dashboard = client.get("/dashboard")
    csrf = _extract_csrf(dashboard.data)
    mark_all_response = client.post(
        "/notifications/read-all",
        data={"csrf_token": csrf},
        follow_redirects=True,
    )
    assert mark_all_response.status_code == 200

    conn = get_db(db_path)
    try:
        assert conn.execute(
            "SELECT read_at FROM notifications WHERE id = ?", (notification_id,)
        ).fetchone()["read_at"] is not None
    finally:
        conn.close()


def test_three_role_access_and_logout(app_ctx):
    app, db_path, bill_dir, photo_dir, inst_dir = app_ctx
    conn = get_db(db_path)
    try:
        create_user(
            conn,
            "Government Officer",
            "GOV-ROLE-001",
            "Engineer",
            "PWD",
            "gov-role@mplads.test",
            "+919999999981",
            "OfficerPass9",
            "GOVERNMENT OFFICER",
        )
        create_user(
            conn,
            "Read Only Auditor",
            "AUD-ROLE-001",
            "Auditor",
            "Audit",
            "auditor-role@mplads.test",
            "+919999999982",
            "AuditorPass9",
            "AUDITOR",
        )
        conn.commit()
    finally:
        conn.close()

    client = app.test_client()

    government_login = client.get("/login")
    government_response = client.post(
        "/login",
        data={
            "csrf_token": _extract_csrf(government_login.data),
            "identifier": "GOV-ROLE-001",
            "password": "OfficerPass9",
        },
        follow_redirects=True,
    )
    assert government_response.status_code == 200
    assert b"GOVERNMENT OFFICER" in government_response.data
    assert client.get("/officers").status_code == 403
    government_dashboard = client.get("/dashboard")
    csrf = _extract_csrf(government_dashboard.data)
    client.post("/logout", data={"csrf_token": csrf}, follow_redirects=True)

    auditor_login = client.get("/login")
    auditor_response = client.post(
        "/login",
        data={
            "csrf_token": _extract_csrf(auditor_login.data),
            "identifier": "AUD-ROLE-001",
            "password": "AuditorPass9",
        },
        follow_redirects=True,
    )
    assert auditor_response.status_code == 200
    assert b"AUDITOR" in auditor_response.data
    assert client.get("/officers").status_code == 403
    auditor_dashboard = client.get("/dashboard")
    csrf = _extract_csrf(auditor_dashboard.data)
    assert client.post(
        "/officers/create",
        data={"csrf_token": csrf, "full_name": "Blocked", "officer_id": "BLOCK-001",
              "designation": "X", "department": "X", "email": "blocked@mplads.test",
              "mobile_number": "+919999999983", "role": "AUDITOR", "password": "BlockedPass9"},
    ).status_code == 403

    auditor_dashboard = client.get("/dashboard")
    csrf = _extract_csrf(auditor_dashboard.data)
    assert client.post(
        "/logout",
        data={"csrf_token": csrf},
        follow_redirects=False,
    ).status_code == 302
    assert client.get("/dashboard", follow_redirects=False).status_code == 302


def test_dashboard_chart_datasets(app_ctx):
    app, db_path, bill_dir, photo_dir, inst_dir = app_ctx
    conn = get_db(db_path)
    try:
        conn.execute(
            """
            INSERT INTO projects (
                project_id, project_name, project_description, state, district,
                constituency, mp_name, implementing_agency, project_category,
                sanctioned_amount, project_start_date, expected_completion_date,
                project_status, officer_in_charge, remarks, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "MPLADS-2026-0001",
                "Chart Test Project",
                "Chart dataset test",
                "Karnataka",
                "Bengaluru",
                "Bengaluru",
                "Test MP",
                "PWD",
                "Education",
                500000.0,
                "2026-01-01",
                "2026-12-31",
                "Ongoing",
                "ADMIN-001",
                "",
                "2026-12-17 00:00:00",
                "2026-12-17 00:00:00",
            ),
        )
        conn.execute(
            """
            INSERT INTO expenses (
                expense_id, project_id, expense_date, expense_category,
                approved_amount, actual_expenditure, payment_amount,
                payment_reference_number, description, entered_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "EXP-CHART-001",
                "MPLADS-2026-0001",
                "2026-12-17",
                "Material Procurement",
                500000.0,
                200000.0,
                200000.0,
                "CHART-REF-001",
                "Chart test expense",
                "ADMIN-001",
                "2026-12-17 00:00:00",
            ),
        )
        conn.commit()

        data = get_dashboard_data(conn, {"role": "Admin", "id": 1, "officer_id": "ADMIN-001", "full_name": "Administrator"})
        assert data["charts"]["status_labels"] == ["Ongoing"]
        assert data["charts"]["status_values"] == [1]
        assert data["charts"]["approved_vs_actual_labels"] == ["MPLADS-2026-0001"]
        assert data["charts"]["approved_vs_actual_approved"] == [500000.0]
        assert data["charts"]["approved_vs_actual_actual"] == [200000.0]
        assert data["charts"]["monthly_labels"] == ["2026-12"]
        assert data["charts"]["monthly_values"] == [200000.0]
        assert data["charts"]["state_labels"] == ["Karnataka"]
        assert data["charts"]["state_values"] == [1]
    finally:
        conn.close()


def test_complete_end_to_end_mplads_system(app_ctx, monkeypatch):
    app, db_path, bill_dir, photo_dir, inst_dir = app_ctx
    client = app.test_client()

    # 18. Unauthorised access blocked
    resp = client.get("/dashboard", follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]

    # 18. CSRF protection check on POST without token
    bad_post = client.post("/login", data={"identifier": "x", "password": "y"})
    assert bad_post.status_code == 400

    # 1. Officer Registration (validation + duplicate prevention + login)
    reg_page = client.get("/register")
    assert reg_page.status_code == 200
    csrf = _extract_csrf(reg_page.data)

    reg_resp = client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "full_name": "Rajesh Kumar",
            "officer_id": "OFF-101",
            "designation": "Assistant Engineer",
            "department": "Rural Works",
            "email": "rajesh@mplads.test",
            "mobile_number": "+919876543210",
            "password": "OfficerPass1",
            "confirm_password": "OfficerPass1",
        },
        follow_redirects=True,
    )
    assert reg_resp.status_code == 200
    assert b"Registration successful" in reg_resp.data

    # Duplicate officer registration blocked
    reg_page2 = client.get("/register")
    csrf = _extract_csrf(reg_page2.data)
    dup_resp = client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "full_name": "Rajesh Duplicate",
            "officer_id": "OFF-101",
            "designation": "Engineer",
            "department": "Rural Works",
            "email": "rajesh@mplads.test",
            "mobile_number": "+919876543211",
            "password": "OfficerPass1",
            "confirm_password": "OfficerPass1",
        },
        follow_redirects=True,
    )
    assert b"already registered" in dup_resp.data

    # Verify password is hashed in SQLite (never plaintext)
    conn = sqlite3.connect(db_path)
    pw_hash = conn.execute(
        "SELECT password_hash FROM users WHERE officer_id = 'OFF-101'"
    ).fetchone()[0]
    conn.close()
    assert pw_hash != "OfficerPass1"
    assert pw_hash.startswith("$2")

    # Login as Officer using Officer ID
    login_page = client.get("/login")
    csrf = _extract_csrf(login_page.data)
    login_resp = client.post(
        "/login",
        data={"csrf_token": csrf, "identifier": "OFF-101", "password": "OfficerPass1"},
        follow_redirects=True,
    )
    assert login_resp.status_code == 200
    assert b"Welcome back, Rajesh Kumar" in login_resp.data

    # 18. Officer cannot access Admin Officer Management
    off_mgmt = client.get("/officers")
    assert off_mgmt.status_code == 403

    # Initial Dashboard must show 0 projects, 0 expenditure, 0 alerts
    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert b"Clean Initial State" in dash.data
    assert b"/static/js/chart.umd.min.js" in dash.data
    assert client.get("/static/js/chart.umd.min.js").status_code == 200

    # 3. Adding a project manually (also set expected_completion_date in past to test overdue detection)
    add_proj_page = client.get("/projects/add")
    csrf = _extract_csrf(add_proj_page.data)
    proj_resp = client.post(
        "/projects/add",
        data={
            "csrf_token": csrf,
            "project_name": "Primary School Classroom Block",
            "project_description": "Construction of 4 classrooms and drinking water facility",
            "state": "Uttar Pradesh",
            "district": "Lucknow",
            "constituency": "Lucknow",
            "mp_name": "Hon. MP Sample",
            "implementing_agency": "PWD Lucknow",
            "project_category": "Education",
            "sanctioned_amount": "1000000",
            "project_start_date": "2024-01-10",
            "expected_completion_date": "2025-01-10",
            "project_status": "Ongoing",
            "officer_in_charge": "Rajesh Kumar (OFF-101)",
            "remarks": "Phase 1 approved",
        },
        follow_redirects=True,
    )
    assert proj_resp.status_code == 200
    assert b"saved successfully" in proj_resp.data
    assert b"Delay alert automatically generated" in proj_resp.data

    # 4. Updating and viewing project records
    m_pid = re.search(r"(MPLADS-\d{4}-\d{4})", proj_resp.data.decode("utf-8"))
    assert m_pid
    project_id = m_pid.group(1)

    edit_page = client.get(f"/projects/{project_id}/edit")
    assert edit_page.status_code == 200
    csrf = _extract_csrf(edit_page.data)
    upd_resp = client.post(
        f"/projects/{project_id}/edit",
        data={
            "csrf_token": csrf,
            "project_name": "Primary School Classroom Block (Updated)",
            "project_description": "Construction of 4 classrooms and drinking water facility",
            "state": "Uttar Pradesh",
            "district": "Lucknow",
            "constituency": "Lucknow",
            "mp_name": "Hon. MP Sample",
            "implementing_agency": "PWD Lucknow",
            "project_category": "Education",
            "sanctioned_amount": "1000000",
            "project_start_date": "2024-01-10",
            "expected_completion_date": "2025-01-10",
            "project_status": "Ongoing",
            "officer_in_charge": "Rajesh Kumar (OFF-101)",
            "remarks": "Updated remarks",
        },
        follow_redirects=True,
    )
    assert b"updated successfully" in upd_resp.data

    # 5 & 6. Adding expenditure & detecting expenditure above approved amount
    add_exp_page = client.get("/expenses/add")
    csrf = _extract_csrf(add_exp_page.data)
    exp_resp = client.post(
        "/expenses/add",
        data={
            "csrf_token": csrf,
            "project_id": project_id,
            "expense_date": "2026-02-15",
            "expense_category": "Material Procurement",
            "approved_amount": "1000000",
            "actual_expenditure": "1600000",
            "payment_amount": "1600000",
            "payment_reference_number": "UTR-998877",
            "entered_by": "Rajesh Kumar",
            "description": "Cement, steel and masonry work",
        },
        follow_redirects=True,
    )
    assert exp_resp.status_code == 200
    assert b"AI Anomaly Check generated" in exp_resp.data

    # 7 & 8. Adding duplicate invoices & detecting duplicate bills
    bill_page = client.get("/bills/add")
    csrf = _extract_csrf(bill_page.data)
    sample_pdf = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF"
    b1 = client.post(
        "/bills/add",
        data={
            "csrf_token": csrf,
            "project_id": project_id,
            "invoice_number": "INV-2026-501",
            "vendor_name": "Apex Builders Pvt Ltd",
            "invoice_date": "2026-02-10",
            "invoice_amount": "450000",
            "payment_reference": "PAY-REF-501",
            "description": "Bricks and aggregate supply",
            "bill_document": (io.BytesIO(sample_pdf), "invoice1.pdf"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"saved successfully" in b1.data

    bill_page2 = client.get("/bills/add")
    csrf = _extract_csrf(bill_page2.data)
    b2 = client.post(
        "/bills/add",
        data={
            "csrf_token": csrf,
            "project_id": project_id,
            "invoice_number": "INV-2026-501",
            "vendor_name": "Apex Builders Pvt Ltd",
            "invoice_date": "2026-02-12",
            "invoice_amount": "450000",
            "payment_reference": "PAY-REF-501",
            "description": "Duplicate submission test",
            "bill_document": (io.BytesIO(sample_pdf), "invoice2.pdf"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"Potential duplicate or irregular bill indicators" in b2.data
    assert b"Potentially Duplicate / Similar Bill Records" in b2.data

    # 9. Project progress monitoring + progress regression anomaly
    prog_page = client.get("/progress")
    csrf = _extract_csrf(prog_page.data)
    client.post(
        "/progress",
        data={
            "csrf_token": csrf,
            "project_id": project_id,
            "update_date": "2026-02-01",
            "progress_percentage": "55",
            "current_stage": "Superstructure",
            "expected_completion_date": "2025-01-10",
            "updated_by": "Rajesh Kumar",
            "work_description": "Walls completed up to lintel level",
            "remarks": "On site check",
        },
        follow_redirects=True,
    )
    prog_page2 = client.get("/progress")
    csrf = _extract_csrf(prog_page2.data)
    prog_regress = client.post(
        "/progress",
        data={
            "csrf_token": csrf,
            "project_id": project_id,
            "update_date": "2026-02-20",
            "progress_percentage": "35",
            "current_stage": "Revision",
            "expected_completion_date": "2025-01-10",
            "updated_by": "Rajesh Kumar",
            "work_description": "Reported lower progress for regression test",
            "remarks": "Check needed",
        },
        follow_redirects=True,
    )
    assert b"Progress update saved" in prog_regress.data

    # 10. Uploading project photographs + duplicate image hash detection
    png_bytes = _make_test_png_bytes()
    photo_page = client.get("/photos")
    csrf = _extract_csrf(photo_page.data)
    ph1 = client.post(
        "/photos",
        data={
            "csrf_token": csrf,
            "project_id": project_id,
            "upload_date": "2026-02-21",
            "uploaded_by": "Rajesh Kumar",
            "location": "Lucknow Site A",
            "description": "Front elevation work",
            "photo": (io.BytesIO(png_bytes), "site1.png"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"Project photo uploaded" in ph1.data

    photo_page2 = client.get("/photos")
    csrf = _extract_csrf(photo_page2.data)
    ph2 = client.post(
        "/photos",
        data={
            "csrf_token": csrf,
            "project_id": project_id,
            "upload_date": "2026-02-22",
            "uploaded_by": "Rajesh Kumar",
            "location": "Lucknow Site A",
            "description": "Re-uploaded same photo",
            "photo": (io.BytesIO(png_bytes), "site2.png"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"Photo verification notice generated" in ph2.data

    # 11. Verify alerts generated across categories
    alerts_page = client.get("/alerts")
    assert alerts_page.status_code == 200
    assert b"Expense Anomaly" in alerts_page.data
    assert b"Duplicate Bill" in alerts_page.data
    assert b"Project Delay" in alerts_page.data
    assert b"Unusual Progress" in alerts_page.data
    assert b"Photo Verification" in alerts_page.data

    # 12. Updating alert status & review audit trail
    m_aid = re.search(r"/alerts/(\d+)", alerts_page.data.decode("utf-8"))
    assert m_aid
    alert_id = m_aid.group(1)

    detail_page = client.get(f"/alerts/{alert_id}")
    assert detail_page.status_code == 200
    csrf = _extract_csrf(detail_page.data)
    rev_resp = client.post(
        f"/alerts/{alert_id}/review",
        data={
            "csrf_token": csrf,
            "review_status": "Under Review",
            "review_comments": "Requested revised estimate and vouchers from PWD.",
            "verification_remarks": "Memo #PWD-44",
        },
        follow_redirects=True,
    )
    assert b"Under Review" in rev_resp.data
    assert b"Requested revised estimate" in rev_resp.data

    # 13, 14, 15. Email & SMS Test Mode + Notification History + Retry
    notif_page = client.get("/notifications/history")
    assert notif_page.status_code == 200
    assert b"Notification Records" in notif_page.data
    assert b"Email" in notif_page.data
    assert b"SMS" in notif_page.data

    m_nid = re.search(r"/notifications/(\d+)/retry", notif_page.data.decode("utf-8"))
    assert m_nid
    notif_id = m_nid.group(1)
    csrf = _extract_csrf(notif_page.data)
    retry_resp = client.post(
        f"/notifications/{notif_id}/retry",
        data={"csrf_token": csrf},
        follow_redirects=True,
    )
    assert b"Current status:" in retry_resp.data

    # 16. Report generation (CSV & PDF across all 7 report types)
    for rtype in [
        "all_projects",
        "project_status",
        "expenditure",
        "duplicate_bills",
        "suspicious_expenses",
        "delayed_projects",
        "alerts_status",
    ]:
        csv_dl = client.get(f"/reports/download?report_type={rtype}&format=csv")
        assert csv_dl.status_code == 200
        assert "text/csv" in csv_dl.mimetype
        assert len(csv_dl.data) > 10

        pdf_dl = client.get(f"/reports/download?report_type={rtype}&format=pdf")
        assert pdf_dl.status_code == 200
        assert pdf_dl.mimetype == "application/pdf"
        assert pdf_dl.data.startswith(b"%PDF")

    # Logout Officer
    dash_now = client.get("/dashboard")
    csrf = _extract_csrf(dash_now.data)
    logout_resp = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=True)
    assert b"logged out securely" in logout_resp.data

    # 2. Admin login & Officer Management & RBAC isolation
    login_page = client.get("/login")
    csrf = _extract_csrf(login_page.data)
    admin_login = client.post(
        "/login",
        data={"csrf_token": csrf, "identifier": "ADMIN-001", "password": "AdminPass123"},
        follow_redirects=True,
    )
    assert b"Welcome back" in admin_login.data
    officers_page = client.get("/officers")
    assert officers_page.status_code == 200
    assert b"OFF-101" in officers_page.data

    # 17. Database persistence after restarting Flask app instance
    restarted_app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": db_path,
            "INSTANCE_DIR": inst_dir,
            "BILL_UPLOAD_FOLDER": bill_dir,
            "PHOTO_UPLOAD_FOLDER": photo_dir,
        }
    )
    restarted_client = restarted_app.test_client()
    lp = restarted_client.get("/login")
    csrf = _extract_csrf(lp.data)
    restarted_client.post(
        "/login",
        data={"csrf_token": csrf, "identifier": "ADMIN-001", "password": "AdminPass123"},
        follow_redirects=True,
    )
    persisted_projects = restarted_client.get("/projects")
    assert project_id.encode("utf-8") in persisted_projects.data

    # 18b. Role-based isolation: second officer cannot view/edit OFF-101's project
    reg_p = restarted_client.get("/officers")
    csrf = _extract_csrf(reg_p.data)
    restarted_client.post(
        "/officers/create",
        data={
            "csrf_token": csrf,
            "full_name": "Second Officer",
            "officer_id": "OFF-102",
            "designation": "Inspector",
            "department": "Audit",
            "email": "off2@mplads.test",
            "mobile_number": "+919876543219",
            "role": "Officer",
            "password": "OfficerPass2",
        },
        follow_redirects=True,
    )
    # Admin generates password reset link for OFF-102
    conn = sqlite3.connect(db_path)
    off2_uid = conn.execute("SELECT id FROM users WHERE officer_id = 'OFF-102'").fetchone()[0]
    conn.close()
    off_p = restarted_client.get("/officers")
    csrf = _extract_csrf(off_p.data)
    rst_resp = restarted_client.post(
        f"/officers/{off2_uid}/reset-token",
        data={"csrf_token": csrf},
        follow_redirects=True,
    )
    m_tok = re.search(r"/reset-password/([A-Za-z0-9_\-]+)", rst_resp.data.decode("utf-8"))
    assert m_tok
    reset_token = m_tok.group(1)

    # Logout Admin
    csrf = _extract_csrf(rst_resp.data)
    restarted_client.post("/logout", data={"csrf_token": csrf}, follow_redirects=True)

    # Complete password reset for OFF-102 and log in
    rp = restarted_client.get(f"/reset-password/{reset_token}")
    assert rp.status_code == 200
    csrf = _extract_csrf(rp.data)
    rp_done = restarted_client.post(
        f"/reset-password/{reset_token}",
        data={
            "csrf_token": csrf,
            "password": "NewOfficerPass2",
            "confirm_password": "NewOfficerPass2",
        },
        follow_redirects=True,
    )
    assert b"Your password has been updated" in rp_done.data

    lp2 = restarted_client.get("/login")
    csrf = _extract_csrf(lp2.data)
    restarted_client.post(
        "/login",
        data={"csrf_token": csrf, "identifier": "OFF-102", "password": "NewOfficerPass2"},
        follow_redirects=True,
    )
    denied = restarted_client.get(f"/projects/{project_id}", follow_redirects=True)
    assert b"do not have permission" in denied.data

    # Verify ML outlier check runs cleanly when >= 10 expenses exist
    from database import get_db as _get_db
    from detection import run_ml_expense_outlier_check

    conn = _get_db(db_path)
    try:
        for i in range(10):
            amt = 50000.0 if i < 9 else 950000.0
            conn.execute(
                """
                INSERT INTO expenses (
                    expense_id, project_id, expense_date, expense_category,
                    approved_amount, actual_expenditure, payment_amount,
                    payment_reference_number, description, entered_by, created_at
                ) VALUES (?, ?, '2026-03-01', 'Material Procurement', ?, ?, ?, ?, 'ML sample', 'ADMIN-001', '2026-03-01 00:00:00')
                """,
                (f"EXP-ML-{i:03d}", project_id, 60000.0 if i < 9 else 100000.0, amt, amt, f"MLREF-{i}"),
            )
        ml_res = run_ml_expense_outlier_check(conn, min_samples=10)
        assert ml_res["executed"] is True
        assert len(ml_res["outliers_flagged"]) >= 1
        conn.commit()
    finally:
        conn.close()


def test_first_time_admin_setup_and_notification_access_controls(tmp_path, monkeypatch):
    """Verify /setup-admin works once when no Admin exists, preserves Officers, locks /register to Officer, and restricts notification settings to Admin."""
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)
    db_path = str(tmp_path / "setup_test.db")
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": db_path,
            "INSTANCE_DIR": str(tmp_path / "instance"),
            "BILL_UPLOAD_FOLDER": str(tmp_path / "bills"),
            "PHOTO_UPLOAD_FOLDER": str(tmp_path / "photos"),
        }
    )
    client = app.test_client()

    # 1. Public registration with forged role='Admin' must still create an Officer
    reg_page = client.get("/register")
    csrf = _extract_csrf(reg_page.data)
    client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "full_name": "Existing Officer",
            "officer_id": "OFF-900",
            "designation": "AE",
            "department": "PWD",
            "email": "off900@mplads.test",
            "mobile_number": "+919999999900",
            "password": "OfficerPass9",
            "confirm_password": "OfficerPass9",
            "role": "Admin",
        },
        follow_redirects=True,
    )
    conn = sqlite3.connect(db_path)
    role_val = conn.execute("SELECT role FROM users WHERE officer_id='OFF-900'").fetchone()[0]
    conn.close()
    assert role_val == "GOVERNMENT OFFICER"

    # 2. Login page indicates initial Admin setup is required and /setup-admin is accessible
    lp = client.get("/login")
    assert b"Complete First-Time Admin Setup" in lp.data

    setup_page = client.get("/setup-admin")
    assert setup_page.status_code == 200
    csrf = _extract_csrf(setup_page.data)
    setup_resp = client.post(
        "/setup-admin",
        data={
            "csrf_token": csrf,
            "full_name": "First Nodal Admin",
            "officer_id": "ADM-FIRST",
            "designation": "District Nodal Officer",
            "department": "MPLADS Cell",
            "email": "firstadmin@mplads.test",
            "mobile_number": "+919999999901",
            "password": "StrongAdmin9",
            "confirm_password": "StrongAdmin9",
        },
        follow_redirects=True,
    )
    assert setup_resp.status_code == 200
    assert b"created successfully" in setup_resp.data

    # 3. Existing Officer account preserved & Admin password hashed
    conn = sqlite3.connect(db_path)
    off_count = conn.execute("SELECT COUNT(*) FROM users WHERE officer_id='OFF-900'").fetchone()[0]
    adm_row = conn.execute("SELECT role, password_hash FROM users WHERE officer_id='ADM-FIRST'").fetchone()
    conn.close()
    assert off_count == 1
    assert adm_row[0] == "ADMINISTRATOR"
    assert adm_row[1] != "StrongAdmin9"

    # 4. /setup-admin is permanently locked once an Admin exists
    locked_get = client.get("/setup-admin", follow_redirects=True)
    assert b"already complete" in locked_get.data

    # 5. Officer cannot access /notifications/settings
    lp = client.get("/login")
    csrf = _extract_csrf(lp.data)
    client.post(
        "/login",
        data={"csrf_token": csrf, "identifier": "OFF-900", "password": "OfficerPass9"},
        follow_redirects=True,
    )
    off_notif = client.get("/notifications/settings")
    assert off_notif.status_code == 403

    # Logout Officer and log in as Admin -> /notifications/settings is accessible
    officer_dashboard = client.get("/dashboard")
    csrf = _extract_csrf(officer_dashboard.data)
    client.post("/logout", data={"csrf_token": csrf}, follow_redirects=True)

    lp2 = client.get("/login")
    csrf = _extract_csrf(lp2.data)
    client.post(
        "/login",
        data={"csrf_token": csrf, "identifier": "ADM-FIRST", "password": "StrongAdmin9"},
        follow_redirects=True,
    )
    adm_notif = client.get("/notifications/settings")
    assert adm_notif.status_code == 200
    assert b"Channel Controls" in adm_notif.data
