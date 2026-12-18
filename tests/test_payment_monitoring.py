import io
import os
import re
import sqlite3
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app
from models import create_user, set_setting
from notifications import Config, get_notification_config
from payment_ocr import _extract_amount, process_payment_documents
from payment_ai import verify_and_score_payment


def _csrf(html: bytes) -> str:
    match = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html)
    assert match, "CSRF token not found"
    return match.group(1).decode()


@pytest.fixture
def payment_app(tmp_path, monkeypatch):
    monkeypatch.setenv("ADMIN_PASSWORD", "AdminPass123")
    monkeypatch.setenv("ADMIN_OFFICER_ID", "PAY-ADMIN")
    monkeypatch.setenv("ADMIN_EMAIL", "pay-admin@example.test")
    db_path = str(tmp_path / "payments.db")
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": db_path,
            "INSTANCE_DIR": str(tmp_path / "instance"),
            "BILL_UPLOAD_FOLDER": str(tmp_path / "bills"),
            "PHOTO_UPLOAD_FOLDER": str(tmp_path / "photos"),
            "PAYMENT_UPLOAD_FOLDER": str(tmp_path / "payments"),
        }
    )
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    officer_id = create_user(
        conn,
        "Payment Officer",
        "PAY-OFFICER",
        "Engineer",
        "Works",
        "pay-officer@example.test",
        "+919999999999",
        "OfficerPass123",
    )
    admin_id = conn.execute(
        "SELECT id FROM users WHERE officer_id = 'PAY-ADMIN'"
    ).fetchone()["id"]
    conn.execute(
        """
        INSERT INTO projects (
            project_id, project_name, project_description, state, district,
            constituency, mp_name, implementing_agency, project_category,
            sanctioned_amount, project_start_date, expected_completion_date,
            project_status, officer_in_charge, assigned_user_id, created_by_user_id,
            remarks, created_at, updated_at
        ) VALUES (
            'MPLADS-2026-0101', 'Test project', 'Test fixture only',
            'Test state', 'Test district', 'Test constituency', 'Test MP',
            'Test agency', 'Other', 1000000, '2026-01-01', '2027-01-01',
            'Ongoing', 'Payment Officer', ?, ?, '', '2026-01-01', '2026-01-01'
        )
        """,
        (officer_id, admin_id),
    )
    conn.commit()
    conn.close()
    return app


def _login(client, identifier, password):
    page = client.get("/login")
    response = client.post(
        "/login",
        data={
            "csrf_token": _csrf(page.data),
            "identifier": identifier,
            "password": password,
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    return response


def test_payment_pages_render_and_do_not_create_sample_records(payment_app):
    client = payment_app.test_client()
    _login(client, "PAY-ADMIN", "AdminPass123")

    for path in (
        "/payments/dashboard",
        "/payments",
        "/payments/add",
        "/payments/admin-review",
    ):
        response = client.get(path)
        assert response.status_code == 200, path
        assert b"PAY-ADMIN" in response.data

    conn = sqlite3.connect(payment_app.config["DATABASE_PATH"])
    assert conn.execute("SELECT COUNT(*) FROM payments").fetchone()[0] == 0
    conn.close()


def test_payment_admin_review_route_requires_admin(payment_app):
    client = payment_app.test_client()
    _login(client, "PAY-OFFICER", "OfficerPass123")
    response = client.get("/payments/admin-review")
    assert response.status_code == 403


def test_payment_upload_validates_content_and_waits_for_admin_review(payment_app):
    client = payment_app.test_client()
    _login(client, "PAY-ADMIN", "AdminPass123")
    add_page = client.get("/payments/add")
    token = _csrf(add_page.data)

    invalid = client.post(
        "/payments/add",
        data={
            "csrf_token": token,
            "project_id": "MPLADS-2026-0101",
            "contractor_name": "Test Contractor",
            "bill_number": "TEST-BILL-001",
            "invoice_amount": "125000",
            "payment_date": "2026-12-01",
            "invoice_doc": (io.BytesIO(b"not a PDF"), "invoice.pdf"),
        },
        content_type="multipart/form-data",
    )
    assert invalid.status_code == 200
    assert b"file content does not match" in invalid.data

    max_size = payment_app.config["MAX_PAYMENT_DOC_SIZE_BYTES"]
    payment_app.config["MAX_PAYMENT_DOC_SIZE_BYTES"] = 8
    oversized_page = client.get("/payments/add")
    oversized = client.post(
        "/payments/add",
        data={
            "csrf_token": _csrf(oversized_page.data),
            "project_id": "MPLADS-2026-0101",
            "contractor_name": "Test Contractor",
            "bill_number": "TEST-BILL-001",
            "invoice_amount": "125000",
            "payment_date": "2026-12-01",
            "invoice_doc": (io.BytesIO(b"%PDF-1.4\n"), "invoice.pdf"),
        },
        content_type="multipart/form-data",
    )
    assert b"configured maximum file size of 8 bytes" in oversized.data
    payment_app.config["MAX_PAYMENT_DOC_SIZE_BYTES"] = max_size

    add_page = client.get("/payments/add")
    token = _csrf(add_page.data)
    sample_pdf = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF"
    response = client.post(
        "/payments/add",
        data={
            "csrf_token": token,
            "project_id": "MPLADS-2026-0101",
            "contractor_name": "Test Contractor",
            "bill_number": "TEST-BILL-001",
            "invoice_amount": "125000",
            "payment_date": "2026-12-01",
            "invoice_doc": (io.BytesIO(sample_pdf), "invoice.pdf"),
            "bank_proof_doc": (io.BytesIO(sample_pdf), "bank-proof.pdf"),
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )
    assert response.status_code == 302
    detail = client.get(response.headers["Location"])
    assert detail.status_code == 200
    assert b"Confirmation required" in detail.data
    assert b"Unknown" in detail.data

    conn = sqlite3.connect(payment_app.config["DATABASE_PATH"])
    conn.row_factory = sqlite3.Row
    payment = conn.execute("SELECT * FROM payments").fetchone()
    assert payment["has_payment_evidence"] == 1
    assert payment["ocr_invoice_number"] == "Unknown"
    assert payment["ocr_contractor_name"] == "Unknown"
    assert payment["admin_review_status"] == "Pending Review"
    assert payment["ai_status"] != "Verified"
    invoice_path = payment["invoice_path"]
    payment_code = payment["payment_code"]
    assert conn.execute(
        "SELECT COUNT(*) FROM notifications WHERE is_test_mode = 1"
    ).fetchone()[0] == 0
    conn.close()

    document = client.get(f"/uploads/payments/{invoice_path}")
    assert document.status_code == 200
    assert document.headers["Content-Disposition"].startswith("attachment;")

    conn = sqlite3.connect(payment_app.config["DATABASE_PATH"])
    conn.row_factory = sqlite3.Row
    create_user(
        conn,
        "Unassigned Officer",
        "PAY-OTHER",
        "Engineer",
        "Works",
        "pay-other@example.test",
        "+919999999998",
        "OtherPass123",
    )
    conn.commit()
    conn.close()
    other_client = payment_app.test_client()
    _login(other_client, "PAY-OTHER", "OtherPass123")
    assert other_client.get(f"/uploads/payments/{invoice_path}").status_code == 403

    detail = client.get(f"/payments/{payment_code}")
    review_response = client.post(
        f"/payments/{payment_code}/review",
        data={
            "csrf_token": _csrf(detail.data),
            "review_action": "Mark for Investigation",
            "admin_remarks": "Test-only review action.",
        },
        follow_redirects=True,
    )
    assert b"Under Investigation" in review_response.data

    conn = sqlite3.connect(payment_app.config["DATABASE_PATH"])
    assert conn.execute(
        "SELECT COUNT(*) FROM payment_reviews WHERE payment_id = 1"
    ).fetchone()[0] == 1
    assert conn.execute(
        "SELECT COUNT(*) FROM audit_logs WHERE entity_type = 'payment' AND action = 'ADMIN_PAYMENT_REVIEW'"
    ).fetchone()[0] == 1
    conn.close()


def test_ocr_does_not_infer_invoice_fields_from_bank_proof(monkeypatch):
    def fake_extract(path):
        return "Invoice No: BANK-INV-99\nContractor: Unverified Name\nTotal: INR 500" if path else ""

    monkeypatch.setattr("payment_ocr.extract_text_from_document", fake_extract)
    extracted = process_payment_documents(bank_proof_path="bank.pdf")
    assert extracted["ocr_invoice_number"] == "Unknown"
    assert extracted["ocr_contractor_name"] == "Unknown"
    assert extracted["ocr_invoice_amount"] is None
    work_order_data = process_payment_documents(work_order_path="work-order.pdf")
    assert work_order_data["ocr_invoice_number"] == "Unknown"
    assert work_order_data["ocr_contractor_name"] == "Unverified Name"
    assert _extract_amount("Subtotal: INR 400\nTotal: INR 500") == (500.0, "INR 500.00")
    assert _extract_amount("Total: INR 500\nTotal: INR 700") == (None, "Unknown")


def test_duplicate_transaction_reference_creates_review_alert(payment_app):
    conn = sqlite3.connect(payment_app.config["DATABASE_PATH"])
    conn.row_factory = sqlite3.Row
    fields = (
        "payment_code, project_id, contractor_name, bill_number, invoice_amount, "
        "payment_date, transaction_id, entered_by, created_at, updated_at"
    )
    values = (
        "MPLADS-2026-0101",
        "Test Contractor",
        "DUP-1",
        50000,
        "2026-12-01",
        "UTR-TEST-DUPLICATE",
        "Test officer",
        "2026-12-01",
        "2026-12-01",
    )
    first = conn.execute(
        f"INSERT INTO payments ({fields}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("PAY-TEST-1", *values),
    )
    second = conn.execute(
        f"INSERT INTO payments ({fields}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("PAY-TEST-2", *values),
    )
    result = verify_and_score_payment(conn, second.lastrowid)
    conn.commit()
    alert = conn.execute(
        """
        SELECT id FROM alerts
        WHERE related_record_type = 'payment' AND related_record_id = ?
          AND description LIKE 'Duplicate transaction reference%'
        """,
        (second.lastrowid,),
    ).fetchone()
    assert first.lastrowid != second.lastrowid
    assert alert is not None
    assert alert["id"] in result["alert_ids"]
    conn.close()


def test_notification_live_mode_requires_enabled_channel_credentials(payment_app, monkeypatch):
    for key in (
        "SMTP_HOST",
        "SMTP_USERNAME",
        "SMTP_PASSWORD",
        "SMTP_FROM_EMAIL",
        "TWILIO_ACCOUNT_SID",
        "TWILIO_AUTH_TOKEN",
        "TWILIO_FROM_NUMBER",
    ):
        monkeypatch.setattr(Config, key, "")
    conn = sqlite3.connect(payment_app.config["DATABASE_PATH"])
    conn.row_factory = sqlite3.Row
    set_setting(conn, "email_enabled", "1")
    set_setting(conn, "sms_enabled", "1")
    cfg = get_notification_config(conn)
    assert cfg["smtp_configured"] is False
    assert cfg["twilio_configured"] is False
    conn.close()
