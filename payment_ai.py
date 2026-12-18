"""
AI Payment Verification, Anomaly Detection, Risk Scoring (0-100), and Dashboard Analytics
for the MPLADS AI-Powered Payment Monitoring Module.

Never declares fraud automatically and never marks a payment Verified automatically;
all final verification decisions require an authorised Administrator review.
"""

import json
import sqlite3
from datetime import datetime
from typing import Any

import numpy as np
import pandas as pd

from database import utc_now_iso
from detection import _create_alert_if_new
from models import get_accessible_projects


def _norm(val: str | None) -> str:
    return " ".join((val or "").strip().lower().split())


def _fuzzy_name_match(a: str, b: str) -> bool:
    na = _norm(a)
    nb = _norm(b)
    if not na or not nb or na == "unknown" or nb == "unknown":
        return True
    if na in nb or nb in na:
        return True
    tokens_a = {t for t in na.replace(".", " ").split() if len(t) >= 3}
    tokens_b = {t for t in nb.replace(".", " ").split() if len(t) >= 3}
    if not tokens_a or not tokens_b:
        return True
    overlap = len(tokens_a & tokens_b) / max(1, min(len(tokens_a), len(tokens_b)))
    return overlap >= 0.5


def verify_and_score_payment(
    conn: sqlite3.Connection,
    payment_row_id: int,
    min_samples_for_ml: int = 8,
) -> dict[str, Any]:
    """
    Run rule-based payment verification + ML outlier check (when sufficient data exists).
    Updates the payment record with risk_score (0-100), ai_status, anomaly_reasons,
    and verification_checks, and creates alerts for Admin notification when triggered.
    """
    pay = conn.execute("SELECT * FROM payments WHERE id = ?", (payment_row_id,)).fetchone()
    if not pay:
        return {"alert_ids": [], "risk_score": 0, "reasons": []}

    project = conn.execute(
        "SELECT * FROM projects WHERE project_id = ?", (pay["project_id"],)
    ).fetchone()

    reasons: list[str] = []
    checks: dict[str, dict[str, str]] = {}
    risk_score = 0

    entered_amt = float(pay["invoice_amount"])
    ocr_inv_amt = pay["ocr_invoice_amount"]
    ocr_bank_amt = pay["ocr_bank_amount"]
    entered_bill = _norm(pay["bill_number"])
    ocr_bill = _norm(pay["ocr_invoice_number"])
    entered_contractor = _norm(pay["contractor_name"])
    ocr_contractor = _norm(pay["ocr_contractor_name"])
    entered_tx = _norm(pay["transaction_id"])
    ocr_tx = _norm(pay["ocr_transaction_ref"])

    has_invoice_doc = bool(pay["invoice_path"])
    has_bank_doc = bool(pay["bank_proof_path"])
    has_wo_doc = bool(pay["work_order_path"])
    has_mb_doc = bool(pay["measurement_book_path"])
    effective_tx = entered_tx or (ocr_tx if ocr_tx != "unknown" else "")
    has_payment_evidence = 1 if has_bank_doc else 0

    # 1. Amount Comparison (Entered vs OCR Invoice vs OCR Bank Proof)
    amount_mismatch = False
    if ocr_inv_amt is not None and abs(float(ocr_inv_amt) - entered_amt) > 1.0:
        amount_mismatch = True
        risk_score += 25
        reasons.append(
            f"Amount mismatch between entered invoice amount (INR {entered_amt:,.2f}) "
            f"and OCR-extracted invoice amount (INR {float(ocr_inv_amt):,.2f})."
        )
    if ocr_bank_amt is not None and abs(float(ocr_bank_amt) - entered_amt) > 1.0:
        amount_mismatch = True
        risk_score += 30
        reasons.append(
            f"Payment amount mismatch: invoice claims INR {entered_amt:,.2f}, "
            f"while bank transaction proof shows INR {float(ocr_bank_amt):,.2f}."
        )
    checks["amount_comparison"] = {
        "status": "Mismatch" if amount_mismatch else (
            "Matched" if ocr_inv_amt is not None or ocr_bank_amt is not None
            else "Unverified (OCR Unknown)"
        ),
        "detail": f"Entered INR {entered_amt:,.2f} | OCR Invoice: {pay['ocr_invoice_amount_display']} | Bank Proof: "
        + (f"INR {float(ocr_bank_amt):,.2f}" if ocr_bank_amt is not None else "Unknown"),
    }

    # 2. Date Comparison (Invoice Date vs Payment / Bank Transaction Date)
    date_issue = False
    pay_dt_str = pay["payment_date"]
    ocr_inv_dt_str = pay["ocr_invoice_date"]
    ocr_bank_dt_str = pay["ocr_bank_date"]
    try:
        pay_dt = datetime.strptime(pay_dt_str, "%Y-%m-%d").date()
        if ocr_inv_dt_str and ocr_inv_dt_str != "Unknown":
            inv_dt = datetime.strptime(ocr_inv_dt_str, "%Y-%m-%d").date()
            if pay_dt < inv_dt:
                date_issue = True
                risk_score += 15
                reasons.append(
                    f"Payment date ({pay_dt_str}) is earlier than OCR-extracted invoice date ({ocr_inv_dt_str})."
                )
        if ocr_bank_dt_str and ocr_bank_dt_str != "Unknown":
            bank_dt = datetime.strptime(ocr_bank_dt_str, "%Y-%m-%d").date()
            if abs((bank_dt - pay_dt).days) > 7:
                date_issue = True
                risk_score += 15
                reasons.append(
                    f"Date discrepancy: entered payment date ({pay_dt_str}) differs from bank proof date ({ocr_bank_dt_str})."
                )
    except ValueError:
        pass
    checks["date_comparison"] = {
        "status": "Flagged" if date_issue else "Consistent",
        "detail": f"Payment Date: {pay_dt_str} | OCR Invoice Date: {ocr_inv_dt_str} | OCR Bank Date: {ocr_bank_dt_str}",
    }

    # 3. Duplicate Invoice Check (against previous payments AND bills table)
    is_dup_invoice = 0
    dup_matches: list[str] = []
    bill_candidates = {b for b in (entered_bill, ocr_bill) if b and b != "unknown"}

    other_payments = conn.execute(
        "SELECT id, payment_code, project_id, bill_number, ocr_invoice_number, invoice_file_hash, bank_proof_file_hash, contractor_name, transaction_id, ocr_transaction_ref FROM payments WHERE id != ?",
        (pay["id"],),
    ).fetchall()
    for op in other_payments:
        op_bills = {_norm(op["bill_number"]), _norm(op["ocr_invoice_number"])} - {"", "unknown"}
        if bill_candidates & op_bills:
            is_dup_invoice = 1
            dup_matches.append(f"Payment {op['payment_code']} (Bill #{op['bill_number']})")
        elif pay["invoice_file_hash"] and op["invoice_file_hash"] == pay["invoice_file_hash"]:
            is_dup_invoice = 1
            dup_matches.append(f"Payment {op['payment_code']} (identical invoice file hash)")

    if bill_candidates:
        bill_rows = conn.execute(
            "SELECT bill_id, project_id, invoice_number FROM bills"
        ).fetchall()
        for br in bill_rows:
            if _norm(br["invoice_number"]) in bill_candidates:
                is_dup_invoice = 1
                dup_matches.append(f"Bill {br['bill_id']} (Invoice #{br['invoice_number']})")

    if is_dup_invoice:
        risk_score += 35
        reasons.append(
            f"Duplicate invoice indicator: bill/invoice matches existing record(s): {', '.join(dup_matches[:4])}."
        )
    checks["duplicate_invoice"] = {
        "status": "Duplicate Found" if is_dup_invoice else "Unique",
        "detail": ", ".join(dup_matches[:3]) if dup_matches else "No matching prior invoice numbers or file hashes",
    }

    # 4. Contractor Details Check (Entered vs OCR vs Project Record)
    contractor_issue = False
    if ocr_contractor and ocr_contractor != "unknown" and not _fuzzy_name_match(pay["contractor_name"], pay["ocr_contractor_name"]):
        contractor_issue = True
        risk_score += 20
        reasons.append(
            f"Contractor name mismatch: entered '{pay['contractor_name']}', while OCR extracted '{pay['ocr_contractor_name']}'."
        )

    # Check if project already had payments to a different contractor or mismatches agency context
    prior_contractors = {
        _norm(r["contractor_name"])
        for r in conn.execute(
            "SELECT DISTINCT contractor_name FROM payments WHERE project_id = ? AND id != ?",
            (pay["project_id"], pay["id"]),
        ).fetchall()
    }
    contractor_note = "Aligned with entry"
    if prior_contractors and entered_contractor not in prior_contractors:
        contractor_note = "New contractor for this project (verify work order authorization)"
    elif project and project["implementing_agency"]:
        contractor_note = f"Project agency: {project['implementing_agency']}"
    checks["contractor_verification"] = {
        "status": "Mismatch" if contractor_issue else "Checked",
        "detail": f"Entered: {pay['contractor_name']} | OCR: {pay['ocr_contractor_name']} ({contractor_note})",
    }

    # 5. Duplicate Transaction Reference Check (payments, bills, expenses)
    dup_tx_matches: list[str] = []
    tx_candidates = {t for t in (entered_tx, ocr_tx) if t and t != "unknown"}
    if tx_candidates:
        for op in other_payments:
            op_txs = {_norm(op["transaction_id"]), _norm(op["ocr_transaction_ref"])} - {"", "unknown"}
            if tx_candidates & op_txs:
                dup_tx_matches.append(f"Payment {op['payment_code']}")
            elif pay["bank_proof_file_hash"] and op["bank_proof_file_hash"] == pay["bank_proof_file_hash"]:
                dup_tx_matches.append(f"Payment {op['payment_code']} (identical bank proof file)")
        for br in conn.execute("SELECT bill_id, payment_reference FROM bills").fetchall():
            if _norm(br["payment_reference"]) in tx_candidates:
                dup_tx_matches.append(f"Bill {br['bill_id']}")
        for er in conn.execute("SELECT expense_id, payment_reference_number FROM expenses").fetchall():
            if _norm(er["payment_reference_number"]) in tx_candidates:
                dup_tx_matches.append(f"Expense {er['expense_id']}")

    if dup_tx_matches:
        risk_score += 35
        reasons.append(
            f"Duplicate transaction reference / bank proof detected across: {', '.join(dup_tx_matches[:4])}."
        )
    checks["transaction_reference"] = {
        "status": "Duplicate" if dup_tx_matches else ("Present" if tx_candidates else "Missing"),
        "detail": ", ".join(dup_tx_matches[:3]) if dup_tx_matches else (pay["transaction_id"] or pay["ocr_transaction_ref"]),
    }

    # 6. Approved Project Funds Check
    exceeds_funds = False
    if project:
        sanctioned = float(project["sanctioned_amount"])
        other_pay_sum = conn.execute(
            """
            SELECT COALESCE(SUM(invoice_amount), 0) AS s
            FROM payments
            WHERE project_id = ? AND admin_review_status != 'Rejected'
            """,
            (pay["project_id"],),
        ).fetchone()["s"]
        if float(other_pay_sum) > sanctioned:
            exceeds_funds = True
            over_amt = float(other_pay_sum) - sanctioned
            risk_score += 30
            reasons.append(
                f"Total claimed payments (INR {float(other_pay_sum):,.2f}) exceed approved project funds "
                f"(INR {sanctioned:,.2f}) by INR {over_amt:,.2f}."
            )
        checks["approved_funds"] = {
            "status": "Exceeded" if exceeds_funds else "Within Sanction",
            "detail": f"Cumulative payments INR {float(other_pay_sum):,.2f} / Sanctioned INR {sanctioned:,.2f}",
        }

    # 7. Missing Supporting Documents / Payment Evidence
    missing_docs: list[str] = []
    if not has_invoice_doc:
        missing_docs.append("Invoice Document")
    if not has_bank_doc:
        missing_docs.append("Bank Transaction Proof")
    if not has_wo_doc:
        missing_docs.append("Work Order")
    if not has_mb_doc:
        missing_docs.append("Measurement Book")

    if missing_docs:
        if not has_invoice_doc or not has_bank_doc:
            risk_score += 20
        else:
            risk_score += 10
        reasons.append(f"Missing supporting document(s): {', '.join(missing_docs)}.")
    if not effective_tx:
        risk_score += 10
        reasons.append("Transaction ID / UTR is missing (not entered and not detected via OCR).")

    checks["supporting_evidence"] = {
        "status": "Incomplete" if (missing_docs or not effective_tx) else "Complete",
        "detail": "Missing: " + ", ".join(missing_docs) if missing_docs else "All 4 supporting documents uploaded",
    }

    # 8. Unusual Transaction Patterns (Rule-Based + Scikit-learn when enough rows exist)
    unusual_notes: list[str] = []
    if entered_amt >= 100000 and entered_amt % 10000 == 0:
        risk_score += 10
        unusual_notes.append(f"Large exact round-figure payment (INR {entered_amt:,.2f})")

    same_day_cnt = conn.execute(
        "SELECT COUNT(*) FROM payments WHERE project_id = ? AND payment_date = ? AND id != ?",
        (pay["project_id"], pay["payment_date"], pay["id"]),
    ).fetchone()[0]
    if same_day_cnt >= 1:
        risk_score += 15
        unusual_notes.append(f"Multiple payments ({same_day_cnt + 1}) recorded on {pay['payment_date']} for {pay['project_id']}")

    all_payments = conn.execute("SELECT id, invoice_amount, has_payment_evidence FROM payments ORDER BY id ASC").fetchall()
    ml_status = f"Standby ({len(all_payments)}/{min_samples_for_ml} payments)"
    if len(all_payments) >= min_samples_for_ml:
        X = np.array(
            [[float(r["invoice_amount"]), float(r["has_payment_evidence"])] for r in all_payments],
            dtype=float,
        )
        model_used = "IsolationForest"
        try:
            from sklearn.ensemble import IsolationForest

            model = IsolationForest(contamination=0.12, random_state=42)
            preds = model.fit_predict(X)
        except (ImportError, OSError):
            from sklearn.neighbors import LocalOutlierFactor
            from sklearn.preprocessing import StandardScaler

            model_used = "LocalOutlierFactor"
            X_scaled = StandardScaler().fit_transform(X)
            n_nb = min(5, max(2, len(all_payments) - 1))
            preds = LocalOutlierFactor(n_neighbors=n_nb, contamination=0.12).fit_predict(X_scaled)

        idx = next((i for i, r in enumerate(all_payments) if r["id"] == pay["id"]), None)
        ml_status = f"Active ({model_used} on {len(all_payments)} payments)"
        if idx is not None and preds[idx] == -1:
            risk_score += 15
            unusual_notes.append(f"Statistical outlier flagged by Scikit-learn {model_used} (advisory)")

    if unusual_notes:
        reasons.extend(unusual_notes)
    checks["unusual_patterns"] = {
        "status": "Flagged" if unusual_notes else "Normal",
        "detail": "; ".join(unusual_notes) if unusual_notes else f"No unusual pattern detected | ML: {ml_status}",
    }

    risk_score = max(0, min(100, int(risk_score)))
    is_suspicious = 1 if (risk_score >= 40 or amount_mismatch or bool(dup_tx_matches) or exceeds_funds) else 0

    # Determine AI status (NEVER sets Verified automatically!)
    if pay["admin_review_status"] == "Approved":
        ai_status = "Verified"
    elif pay["admin_review_status"] == "Rejected":
        ai_status = "Rejected"
    elif pay["admin_review_status"] == "Additional Documents Requested":
        ai_status = "Additional Docs Requested"
    elif pay["admin_review_status"] == "Under Investigation":
        ai_status = "Under Investigation"
    elif is_dup_invoice:
        ai_status = "Flagged - Duplicate"
    elif is_suspicious or risk_score >= 40:
        ai_status = "Flagged - Suspicious"
    elif missing_docs or not has_payment_evidence:
        ai_status = "Needs Evidence"
    else:
        ai_status = "Pending Verification"

    conn.execute(
        """
        UPDATE payments SET
            risk_score = ?,
            ai_status = ?,
            anomaly_reasons = ?,
            verification_checks = ?,
            has_payment_evidence = ?,
            is_duplicate_invoice = ?,
            is_suspicious = ?,
            updated_at = ?
        WHERE id = ?
        """,
        (
            risk_score,
            ai_status,
            json.dumps(reasons),
            json.dumps(checks),
            has_payment_evidence,
            is_dup_invoice,
            is_suspicious,
            utc_now_iso(),
            pay["id"],
        ),
    )

    # Generate alerts for Admin notifications (Section 7)
    alert_ids: list[int] = []
    if is_dup_invoice:
        aid = _create_alert_if_new(
            conn=conn,
            alert_category="Duplicate Bill",
            project_id=pay["project_id"],
            related_record_type="payment",
            related_record_id=pay["id"],
            description=(
                f"Duplicate invoice detected on Payment {pay['payment_code']} "
                f"(Bill #{pay['bill_number']}, Contractor: {pay['contractor_name']}, INR {entered_amt:,.2f}). "
                f"Matches: {', '.join(dup_matches[:3])}."
            ),
            amount_involved=entered_amt,
            severity="High",
            recommended_action="Open Payment Review to compare invoice documents and verify whether payment is duplicated.",
            dedup_key=f"pay_dup_inv_{pay['id']}",
        )
        if aid:
            alert_ids.append(aid)

    if dup_tx_matches:
        aid = _create_alert_if_new(
            conn=conn,
            alert_category="Payment Irregularity",
            project_id=pay["project_id"],
            related_record_type="payment",
            related_record_id=pay["id"],
            description=(
                f"Duplicate transaction reference or bank proof detected on {pay['payment_code']}. "
                f"Matches: {', '.join(dup_tx_matches[:3])}."
            ),
            amount_involved=entered_amt,
            severity="High",
            recommended_action="Compare the transaction reference and bank proof with the matching payment, bill, or expense record.",
            dedup_key=f"pay_dup_tx_{pay['id']}",
        )
        if aid:
            alert_ids.append(aid)

    if amount_mismatch:
        aid = _create_alert_if_new(
            conn=conn,
            alert_category="Payment Irregularity",
            project_id=pay["project_id"],
            related_record_type="payment",
            related_record_id=pay["id"],
            description=(
                f"Payment amount mismatch on {pay['payment_code']} (Bill #{pay['bill_number']}): "
                f"Entered INR {entered_amt:,.2f} vs extracted document figures. Requires Admin review."
            ),
            amount_involved=entered_amt,
            severity="High",
            recommended_action="Compare uploaded invoice against bank transaction proof before approving.",
            dedup_key=f"pay_amt_mismatch_{pay['id']}",
        )
        if aid:
            alert_ids.append(aid)

    if risk_score >= 50:
        aid = _create_alert_if_new(
            conn=conn,
            alert_category="Payment Irregularity",
            project_id=pay["project_id"],
            related_record_type="payment",
            related_record_id=pay["id"],
            description=(
                f"High-risk payment detected ({pay['payment_code']}, Risk Score: {risk_score}/100, "
                f"Amount: INR {entered_amt:,.2f}). Reasons: {'; '.join(reasons[:3])}"
            ),
            amount_involved=entered_amt,
            severity="Critical" if risk_score >= 75 else "High",
            recommended_action="Review all uploaded payment proofs or mark transaction for investigation.",
            dedup_key=f"pay_high_risk_{pay['id']}_{risk_score // 25}",
        )
        if aid:
            alert_ids.append(aid)

    if missing_docs:
        aid = _create_alert_if_new(
            conn=conn,
            alert_category="Payment Irregularity",
            project_id=pay["project_id"],
            related_record_type="payment",
            related_record_id=pay["id"],
            description=(
                f"Supporting document(s) missing on Payment {pay['payment_code']} "
                f"(Bill #{pay['bill_number']}): {', '.join(missing_docs)}."
            ),
            amount_involved=entered_amt,
            severity="Medium" if (has_invoice_doc and has_bank_doc) else "High",
            recommended_action="Request missing supporting documents from the submitting officer.",
            dedup_key=f"pay_missing_docs_{pay['id']}_{'_'.join(sorted(missing_docs))}",
        )
        if aid:
            alert_ids.append(aid)

    return {
        "alert_ids": alert_ids,
        "risk_score": risk_score,
        "ai_status": ai_status,
        "reasons": reasons,
        "checks": checks,
    }


def get_payment_dashboard_data(
    conn: sqlite3.Connection, user: sqlite3.Row | dict
) -> dict[str, Any]:
    """Compute all Payment Dashboard KPIs and Chart.js datasets dynamically from SQLite."""
    projects = get_accessible_projects(conn, user)
    project_ids = [p["project_id"] for p in projects]

    kpis = {
        "total_payments": 0,
        "total_amount_claimed": 0.0,
        "total_supported_amount": 0.0,
        "pending_verification": 0,
        "verified_payments": 0,
        "suspicious_transactions": 0,
        "duplicate_invoices": 0,
    }
    charts = {
        "project_labels": [],
        "project_sanctioned": [],
        "project_claimed": [],
        "risk_bucket_labels": ["Low (0-24)", "Moderate (25-49)", "High (50-74)", "Critical (75-100)"],
        "risk_bucket_values": [0, 0, 0, 0],
        "status_labels": [],
        "status_values": [],
    }
    project_wise_expenditure: list[dict[str, Any]] = []
    recent_payments: list[sqlite3.Row] = []

    if not project_ids:
        return {
            "kpis": kpis,
            "charts": charts,
            "project_wise_expenditure": project_wise_expenditure,
            "recent_payments": recent_payments,
        }

    ph = ",".join("?" for _ in project_ids)
    pay_rows = conn.execute(
        f"""
        SELECT p.*, pr.project_name
        FROM payments p
        JOIN projects pr ON p.project_id = pr.project_id
        WHERE p.project_id IN ({ph})
        ORDER BY p.created_at DESC, p.id DESC
        """,
        project_ids,
    ).fetchall()
    recent_payments = pay_rows[:8]

    if pay_rows:
        df = pd.DataFrame([dict(r) for r in pay_rows])
        kpis["total_payments"] = int(len(df))
        kpis["total_amount_claimed"] = float(df["invoice_amount"].fillna(0).sum())
        kpis["total_supported_amount"] = float(
            df[df["has_payment_evidence"] == 1]["invoice_amount"].fillna(0).sum()
        )
        kpis["pending_verification"] = int(
            df["admin_review_status"]
            .isin(["Pending Review", "Additional Documents Requested", "Under Investigation"])
            .sum()
        )
        kpis["verified_payments"] = int((df["admin_review_status"] == "Approved").sum())
        kpis["suspicious_transactions"] = int((df["is_suspicious"] == 1).sum())
        kpis["duplicate_invoices"] = int((df["is_duplicate_invoice"] == 1).sum())

        # Risk buckets
        scores = df["risk_score"].fillna(0).astype(int)
        charts["risk_bucket_values"] = [
            int((scores < 25).sum()),
            int(((scores >= 25) & (scores < 50)).sum()),
            int(((scores >= 50) & (scores < 75)).sum()),
            int((scores >= 75).sum()),
        ]

        st_counts = df["ai_status"].value_counts()
        charts["status_labels"] = st_counts.index.tolist()
        charts["status_values"] = [int(v) for v in st_counts.values]

    # Project-wise expenditure breakdown across all accessible projects
    for proj in projects:
        pid = proj["project_id"]
        sub = [r for r in pay_rows if r["project_id"] == pid]
        claimed = sum(float(r["invoice_amount"]) for r in sub)
        supported = sum(float(r["invoice_amount"]) for r in sub if r["has_payment_evidence"] == 1)
        verified_amt = sum(float(r["invoice_amount"]) for r in sub if r["admin_review_status"] == "Approved")
        project_wise_expenditure.append(
            {
                "project_id": pid,
                "project_name": proj["project_name"],
                "sanctioned_amount": float(proj["sanctioned_amount"]),
                "payment_count": len(sub),
                "claimed_amount": claimed,
                "supported_amount": supported,
                "verified_amount": verified_amt,
                "flagged_count": sum(1 for r in sub if r["is_suspicious"] == 1 or r["is_duplicate_invoice"] == 1),
            }
        )

    charts["project_labels"] = [item["project_id"] for item in project_wise_expenditure[:10]]
    charts["project_sanctioned"] = [round(item["sanctioned_amount"], 2) for item in project_wise_expenditure[:10]]
    charts["project_claimed"] = [round(item["claimed_amount"], 2) for item in project_wise_expenditure[:10]]

    return {
        "kpis": kpis,
        "charts": charts,
        "project_wise_expenditure": project_wise_expenditure,
        "recent_payments": recent_payments,
    }
