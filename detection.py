import hashlib
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any

import cv2
import imagehash
import numpy as np
from PIL import Image

from database import utc_now_iso
from models import generate_next_code, get_setting


def _create_alert_if_new(
    conn: sqlite3.Connection,
    alert_category: str,
    project_id: str,
    related_record_type: str,
    related_record_id: int | None,
    description: str,
    amount_involved: float | None,
    severity: str,
    recommended_action: str,
    dedup_key: str,
) -> int | None:
    """Insert an alert unless an alert with the same dedup_key already exists. Returns alert id or None."""
    existing = conn.execute(
        "SELECT id FROM alerts WHERE dedup_key = ?", (dedup_key,)
    ).fetchone()
    if existing:
        return None

    now = utc_now_iso()
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    alert_code = generate_next_code(conn, "alerts", "alert_code", "ALT")

    cur = conn.execute(
        """
        INSERT INTO alerts (
            alert_code, alert_category, project_id, related_record_type,
            related_record_id, description, amount_involved, severity,
            date_detected, recommended_action, review_status, dedup_key,
            created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Pending', ?, ?, ?)
        """,
        (
            alert_code,
            alert_category,
            project_id,
            related_record_type,
            related_record_id,
            description,
            amount_involved,
            severity,
            today,
            recommended_action,
            dedup_key,
            now,
            now,
        ),
    )
    return cur.lastrowid


def check_expense_anomalies(
    conn: sqlite3.Connection, expense_row_id: int
) -> list[int]:
    """Run rule-based anomaly & payment irregularity checks for an expense."""
    created_alert_ids: list[int] = []
    exp = conn.execute(
        "SELECT * FROM expenses WHERE id = ?", (expense_row_id,)
    ).fetchone()
    if not exp:
        return created_alert_ids

    project = conn.execute(
        "SELECT * FROM projects WHERE project_id = ?", (exp["project_id"],)
    ).fetchone()
    if not project:
        return created_alert_ids

    threshold_pct = float(
        get_setting(conn, "expense_overage_threshold_pct", "10.0") or 10.0
    )

    approved = float(exp["approved_amount"])
    actual = float(exp["actual_expenditure"])
    payment = float(exp["payment_amount"])

    # Rule A1: Line-item actual expenditure > approved amount
    if actual > approved:
        diff = actual - approved
        pct_diff = ((diff / approved) * 100.0) if approved > 0 else 100.0
        if pct_diff >= 50.0:
            severity = "Critical"
        elif pct_diff >= threshold_pct:
            severity = "High"
        else:
            severity = "Medium"

        desc = (
            f"Expense {exp['expense_id']} exceeds approved amount: "
            f"Approved INR {approved:,.2f}, Actual INR {actual:,.2f} "
            f"(Overage: INR {diff:,.2f}, +{pct_diff:.2f}%; configured threshold: {threshold_pct:.1f}%)."
        )
        aid = _create_alert_if_new(
            conn=conn,
            alert_category="Expense Anomaly",
            project_id=exp["project_id"],
            related_record_type="expense",
            related_record_id=exp["id"],
            description=desc,
            amount_involved=round(diff, 2),
            severity=severity,
            recommended_action="Verify revised sanction order, engineering measurement book, and supporting vouchers before releasing further funds.",
            dedup_key=f"exp_over_{exp['id']}",
        )
        if aid:
            created_alert_ids.append(aid)

    # Rule A2: Cumulative project expenditure vs sanctioned amount
    total_actual_row = conn.execute(
        "SELECT COALESCE(SUM(actual_expenditure), 0) AS total_actual FROM expenses WHERE project_id = ?",
        (exp["project_id"],),
    ).fetchone()
    total_actual = float(total_actual_row["total_actual"]) if total_actual_row else 0.0
    sanctioned = float(project["sanctioned_amount"])
    if total_actual > sanctioned:
        cum_diff = total_actual - sanctioned
        cum_pct = ((cum_diff / sanctioned) * 100.0) if sanctioned > 0 else 100.0
        severity = "Critical" if cum_pct >= 25.0 else "High"
        desc = (
            f"Cumulative project expenditure (INR {total_actual:,.2f}) exceeds sanctioned project amount "
            f"(INR {sanctioned:,.2f}) by INR {cum_diff:,.2f} (+{cum_pct:.2f}%)."
        )
        aid = _create_alert_if_new(
            conn=conn,
            alert_category="Expense Anomaly",
            project_id=exp["project_id"],
            related_record_type="project",
            related_record_id=project["id"],
            description=desc,
            amount_involved=round(cum_diff, 2),
            severity=severity,
            recommended_action="Audit all project expenditure entries and check if supplementary sanction was approved.",
            dedup_key=f"proj_cum_over_{project['project_id']}_{exp['id']}",
        )
        if aid:
            created_alert_ids.append(aid)

    # Rule C1: Payment amount exceeding approved amount
    if payment > approved:
        p_diff = payment - approved
        desc = (
            f"Payment amount (INR {payment:,.2f}) on {exp['expense_id']} exceeds its approved amount "
            f"(INR {approved:,.2f}) by INR {p_diff:,.2f}."
        )
        aid = _create_alert_if_new(
            conn=conn,
            alert_category="Payment Irregularity",
            project_id=exp["project_id"],
            related_record_type="expense",
            related_record_id=exp["id"],
            description=desc,
            amount_involved=round(p_diff, 2),
            severity="High",
            recommended_action="Cross-check bank disbursement statement and payment authorization memo.",
            dedup_key=f"exp_pay_over_{exp['id']}",
        )
        if aid:
            created_alert_ids.append(aid)

    # Rule C2: Repeated payment reference number across expenses
    pay_ref = (exp["payment_reference_number"] or "").strip()
    if pay_ref:
        matches = conn.execute(
            """
            SELECT id, expense_id, project_id, payment_amount
            FROM expenses
            WHERE LOWER(TRIM(payment_reference_number)) = LOWER(?) AND id != ?
            """,
            (pay_ref, exp["id"]),
        ).fetchall()
        if matches:
            matched_ids = ", ".join(m["expense_id"] for m in matches)
            desc = (
                f"Repeated payment reference '{pay_ref}' used in {exp['expense_id']} "
                f"(INR {payment:,.2f}); previously recorded in: {matched_ids}. Requires manual verification."
            )
            aid = _create_alert_if_new(
                conn=conn,
                alert_category="Payment Irregularity",
                project_id=exp["project_id"],
                related_record_type="expense",
                related_record_id=exp["id"],
                description=desc,
                amount_involved=round(payment, 2),
                severity="High",
                recommended_action="Verify UTR / cheque / treasury voucher to confirm whether this is a split-line entry or duplicate disbursement.",
                dedup_key=f"exp_dup_payref_{exp['id']}",
            )
            if aid:
                created_alert_ids.append(aid)

    return created_alert_ids


def find_related_bills(conn: sqlite3.Connection, bill_row: sqlite3.Row) -> list[dict[str, Any]]:
    """Find any potentially duplicate or similar bills for highlighting and review."""
    tolerance_pct = float(
        get_setting(conn, "similar_invoice_tolerance_pct", "5.0") or 5.0
    )
    inv_no = (bill_row["invoice_number"] or "").strip().lower()
    vendor = (bill_row["vendor_name"] or "").strip().lower()
    pay_ref = (bill_row["payment_reference"] or "").strip().lower()
    amount = float(bill_row["invoice_amount"])
    file_hash = bill_row["file_hash"] or ""

    others = conn.execute(
        "SELECT * FROM bills WHERE id != ?", (bill_row["id"],)
    ).fetchall()

    related: list[dict[str, Any]] = []
    for other in others:
        reasons: list[str] = []
        o_inv = (other["invoice_number"] or "").strip().lower()
        o_vendor = (other["vendor_name"] or "").strip().lower()
        o_payref = (other["payment_reference"] or "").strip().lower()
        o_amt = float(other["invoice_amount"])

        if inv_no and o_inv == inv_no and vendor == o_vendor:
            reasons.append("Same vendor and invoice number")
        elif inv_no and o_inv == inv_no:
            reasons.append("Same invoice number")

        if pay_ref and o_payref == pay_ref:
            reasons.append("Same payment reference")

        if file_hash and other["file_hash"] == file_hash:
            reasons.append("Identical uploaded bill document hash")

        # Similar invoice: same vendor & amount within configured tolerance
        if vendor and o_vendor == vendor and amount > 0:
            diff_pct = abs(o_amt - amount) / amount * 100.0
            if diff_pct <= tolerance_pct and "Same vendor and invoice number" not in reasons:
                reasons.append(
                    f"Similar invoice from same vendor (amount within {tolerance_pct:.1f}%)"
                )

        if reasons:
            item = dict(other)
            item["match_reasons"] = reasons
            related.append(item)

    return related


def check_bill_anomalies(conn: sqlite3.Connection, bill_row_id: int) -> list[int]:
    """Check duplicate bills and payment irregularities for a newly added/updated bill."""
    created_alert_ids: list[int] = []
    bill = conn.execute("SELECT * FROM bills WHERE id = ?", (bill_row_id,)).fetchone()
    if not bill:
        return created_alert_ids

    project = conn.execute(
        "SELECT * FROM projects WHERE project_id = ?", (bill["project_id"],)
    ).fetchone()

    related = find_related_bills(conn, bill)
    if related:
        strong_reasons = {
            "Same vendor and invoice number",
            "Same invoice number",
            "Same payment reference",
            "Identical uploaded bill document hash",
        }
        has_strong = any(
            any(r in strong_reasons for r in item["match_reasons"]) for item in related
        )
        severity = "High" if has_strong else "Medium"
        matched_summary = "; ".join(
            f"{item['bill_id']} ({item['project_id']}, {', '.join(item['match_reasons'])})"
            for item in related[:5]
        )
        desc = (
            f"Potential duplicate/similar bill detected for {bill['bill_id']} "
            f"(Invoice #{bill['invoice_number']}, Vendor: {bill['vendor_name']}, "
            f"Amount: INR {float(bill['invoice_amount']):,.2f}). "
            f"Matching record(s): {matched_summary}. Pending officer verification."
        )
        aid = _create_alert_if_new(
            conn=conn,
            alert_category="Duplicate Bill",
            project_id=bill["project_id"],
            related_record_type="bill",
            related_record_id=bill["id"],
            description=desc,
            amount_involved=round(float(bill["invoice_amount"]), 2),
            severity=severity,
            recommended_action="Review both bill records and uploaded supporting invoices before confirming whether entry is duplicate or legitimate.",
            dedup_key=f"bill_dup_{bill['id']}",
        )
        if aid:
            created_alert_ids.append(aid)

    # Check if bill invoice amount exceeds project sanctioned amount
    if project and float(bill["invoice_amount"]) > float(project["sanctioned_amount"]):
        diff = float(bill["invoice_amount"]) - float(project["sanctioned_amount"])
        desc = (
            f"Bill {bill['bill_id']} amount (INR {float(bill['invoice_amount']):,.2f}) "
            f"exceeds total project sanctioned amount (INR {float(project['sanctioned_amount']):,.2f})."
        )
        aid = _create_alert_if_new(
            conn=conn,
            alert_category="Payment Irregularity",
            project_id=bill["project_id"],
            related_record_type="bill",
            related_record_id=bill["id"],
            description=desc,
            amount_involved=round(diff, 2),
            severity="High",
            recommended_action="Verify invoice amount against sanctioned project budget.",
            dedup_key=f"bill_over_sanction_{bill['id']}",
        )
        if aid:
            created_alert_ids.append(aid)

    return created_alert_ids


def check_project_delay(conn: sqlite3.Connection, project_id: str) -> list[int]:
    """Check if a project is overdue relative to current date and not completed."""
    created_alert_ids: list[int] = []
    project = conn.execute(
        "SELECT * FROM projects WHERE project_id = ?", (project_id,)
    ).fetchone()
    if not project or project["project_status"] == "Completed":
        return created_alert_ids

    try:
        expected_dt = datetime.strptime(
            project["expected_completion_date"], "%Y-%m-%d"
        ).date()
    except (ValueError, TypeError):
        return created_alert_ids

    today_dt = datetime.now(timezone.utc).date()
    if expected_dt < today_dt:
        days_overdue = (today_dt - expected_dt).days
        if days_overdue > 90:
            severity = "Critical"
        elif days_overdue > 30:
            severity = "High"
        else:
            severity = "Medium"

        desc = (
            f"Project {project['project_id']} ('{project['project_name']}') is overdue by "
            f"{days_overdue} day(s). Expected completion: {project['expected_completion_date']}; "
            f"current status: {project['project_status']}."
        )
        aid = _create_alert_if_new(
            conn=conn,
            alert_category="Project Delay",
            project_id=project["project_id"],
            related_record_type="project",
            related_record_id=project["id"],
            description=desc,
            amount_involved=float(project["sanctioned_amount"]),
            severity=severity,
            recommended_action="Obtain delay justification from the implementing agency and update revised completion schedule.",
            dedup_key=f"proj_delay_{project['project_id']}_{project['expected_completion_date']}",
        )
        if aid:
            created_alert_ids.append(aid)

    return created_alert_ids


def check_progress_anomalies(
    conn: sqlite3.Connection, progress_row_id: int
) -> list[int]:
    """Check progress entry for regression, sudden unrealistic jumps, or mismatch with spending."""
    created_alert_ids: list[int] = []
    curr = conn.execute(
        "SELECT * FROM project_progress WHERE id = ?", (progress_row_id,)
    ).fetchone()
    if not curr:
        return created_alert_ids

    prev = conn.execute(
        """
        SELECT * FROM project_progress
        WHERE project_id = ? AND id < ?
        ORDER BY update_date DESC, id DESC LIMIT 1
        """,
        (curr["project_id"], curr["id"]),
    ).fetchone()

    curr_pct = float(curr["progress_percentage"])
    if prev:
        prev_pct = float(prev["progress_percentage"])
        if curr_pct < prev_pct:
            desc = (
                f"Progress percentage decreased on {curr['project_id']}: "
                f"previous {prev_pct:.1f}% ({prev['update_date']}) -> current {curr_pct:.1f}% ({curr['update_date']})."
            )
            aid = _create_alert_if_new(
                conn=conn,
                alert_category="Unusual Progress",
                project_id=curr["project_id"],
                related_record_type="progress",
                related_record_id=curr["id"],
                description=desc,
                amount_involved=None,
                severity="High",
                recommended_action="Inspect site progress log and clarify why reported completion percentage decreased.",
                dedup_key=f"prog_regress_{curr['id']}",
            )
            if aid:
                created_alert_ids.append(aid)
        else:
            delta = curr_pct - prev_pct
            try:
                d1 = datetime.strptime(prev["update_date"], "%Y-%m-%d").date()
                d2 = datetime.strptime(curr["update_date"], "%Y-%m-%d").date()
                days = abs((d2 - d1).days)
            except (ValueError, TypeError):
                days = 999
            if delta >= 50.0 and days <= 3:
                desc = (
                    f"Rapid progress jump on {curr['project_id']}: +{delta:.1f}% within {days} day(s) "
                    f"({prev_pct:.1f}% -> {curr_pct:.1f}%). Flagged for verification."
                )
                aid = _create_alert_if_new(
                    conn=conn,
                    alert_category="Unusual Progress",
                    project_id=curr["project_id"],
                    related_record_type="progress",
                    related_record_id=curr["id"],
                    description=desc,
                    amount_involved=None,
                    severity="Medium",
                    recommended_action="Verify physical work completion via field inspection and timestamped site photographs.",
                    dedup_key=f"prog_jump_{curr['id']}",
                )
                if aid:
                    created_alert_ids.append(aid)

    # Check high expenditure vs low reported progress
    project = conn.execute(
        "SELECT sanctioned_amount FROM projects WHERE project_id = ?",
        (curr["project_id"],),
    ).fetchone()
    exp_row = conn.execute(
        "SELECT COALESCE(SUM(actual_expenditure), 0) AS total_exp FROM expenses WHERE project_id = ?",
        (curr["project_id"],),
    ).fetchone()
    if project and exp_row and float(project["sanctioned_amount"]) > 0:
        spend_pct = float(exp_row["total_exp"]) / float(project["sanctioned_amount"]) * 100.0
        if spend_pct >= 60.0 and curr_pct < 20.0:
            desc = (
                f"Discrepancy between spending and physical progress on {curr['project_id']}: "
                f"{spend_pct:.1f}% of sanctioned funds spent while physical progress is {curr_pct:.1f}%."
            )
            aid = _create_alert_if_new(
                conn=conn,
                alert_category="Unusual Progress",
                project_id=curr["project_id"],
                related_record_type="progress",
                related_record_id=curr["id"],
                description=desc,
                amount_involved=round(float(exp_row["total_exp"]), 2),
                severity="High",
                recommended_action="Conduct physical inspection to reconcile fund utilization against site progress.",
                dedup_key=f"prog_spend_mismatch_{curr['id']}",
            )
            if aid:
                created_alert_ids.append(aid)

    # Also check project delay whenever progress is updated
    created_alert_ids.extend(check_project_delay(conn, curr["project_id"]))
    return created_alert_ids


def analyze_project_photo(file_path: str) -> dict[str, Any]:
    """Compute SHA-256, perceptual hashes (pHash/dHash), dimensions, blur, and brightness via OpenCV/Pillow."""
    with open(file_path, "rb") as f:
        sha256_hash = hashlib.sha256(f.read()).hexdigest()

    with Image.open(file_path) as pil_img:
        rgb_img = pil_img.convert("RGB")
        width, height = rgb_img.size
        dhash_val = str(imagehash.dhash(rgb_img))
        try:
            phash_val = str(imagehash.phash(rgb_img))
        except (ImportError, OSError):
            # Fallback DCT perceptual hash using OpenCV if scipy.fftpack DLLs are restricted
            gray32 = cv2.resize(
                np.asarray(rgb_img.convert("L"), dtype=np.float32),
                (32, 32),
                interpolation=cv2.INTER_AREA,
            )
            dct_low = cv2.dct(gray32)[:8, :8]
            med = float(np.median(dct_low))
            phash_val = str(imagehash.ImageHash((dct_low > med).reshape((8, 8))))

    # OpenCV image quality checks
    cv_img = cv2.imread(file_path)
    if cv_img is None:
        raise ValueError("Unable to decode image file using OpenCV.")

    gray = cv2.cvtColor(cv_img, cv2.COLOR_BGR2GRAY)
    blur_score = float(cv2.Laplacian(gray, cv2.CV_64F).var())
    brightness_score = float(np.mean(gray))

    issues = []
    if blur_score < 40.0:
        issues.append("Blurry")
    if brightness_score < 35.0:
        issues.append("Too Dark")
    elif brightness_score > 235.0:
        issues.append("Overexposed")
    if width < 320 or height < 240:
        issues.append("Low Resolution")

    quality_status = ", ".join(issues) if issues else "Acceptable"

    return {
        "sha256_hash": sha256_hash,
        "phash": phash_val,
        "dhash": dhash_val,
        "width": width,
        "height": height,
        "blur_score": round(blur_score, 2),
        "brightness_score": round(brightness_score, 2),
        "quality_status": quality_status,
    }


def check_photo_anomalies(
    conn: sqlite3.Connection, photo_row_id: int
) -> list[int]:
    """Detect duplicate or near-duplicate photos via SHA-256 and perceptual hashing."""
    created_alert_ids: list[int] = []
    photo = conn.execute(
        "SELECT * FROM project_photos WHERE id = ?", (photo_row_id,)
    ).fetchone()
    if not photo:
        return created_alert_ids

    existing_photos = conn.execute(
        "SELECT * FROM project_photos WHERE id != ?", (photo_row_id,)
    ).fetchall()

    curr_phash = imagehash.hex_to_hash(photo["phash"]) if photo["phash"] else None
    curr_dhash = imagehash.hex_to_hash(photo["dhash"]) if photo["dhash"] else None

    matches: list[str] = []
    for other in existing_photos:
        if photo["sha256_hash"] and other["sha256_hash"] == photo["sha256_hash"]:
            matches.append(
                f"Photo #{other['id']} on {other['project_id']} (exact file hash match)"
            )
            continue

        if curr_phash and other["phash"]:
            p_dist = curr_phash - imagehash.hex_to_hash(other["phash"])
            d_dist = (
                curr_dhash - imagehash.hex_to_hash(other["dhash"])
                if (curr_dhash and other["dhash"])
                else 99
            )
            if p_dist <= 6 or d_dist <= 6:
                matches.append(
                    f"Photo #{other['id']} on {other['project_id']} (perceptual similarity pHash={p_dist}, dHash={d_dist})"
                )

    if matches:
        conn.execute(
            "UPDATE project_photos SET is_flagged = 1 WHERE id = ?", (photo_row_id,)
        )
        desc = (
            f"Duplicate or visually similar photograph uploaded for {photo['project_id']} "
            f"({photo['photo_filename']}). Matches: {'; '.join(matches[:4])}. "
            f"Note: Image similarity alone does not determine authenticity; manual verification is required."
        )
        aid = _create_alert_if_new(
            conn=conn,
            alert_category="Photo Verification",
            project_id=photo["project_id"],
            related_record_type="photo",
            related_record_id=photo["id"],
            description=desc,
            amount_involved=None,
            severity="High",
            recommended_action="Compare site photographs, EXIF/location details, and inspection notes to verify field progress.",
            dedup_key=f"photo_dup_{photo['id']}",
        )
        if aid:
            created_alert_ids.append(aid)

    elif photo["quality_status"] and photo["quality_status"] != "Acceptable":
        conn.execute(
            "UPDATE project_photos SET is_flagged = 1 WHERE id = ?", (photo_row_id,)
        )
        desc = (
            f"Uploaded site photo '{photo['photo_filename']}' for {photo['project_id']} "
            f"flagged for image quality review ({photo['quality_status']}; "
            f"blur score={photo['blur_score']}, brightness={photo['brightness_score']})."
        )
        aid = _create_alert_if_new(
            conn=conn,
            alert_category="Photo Verification",
            project_id=photo["project_id"],
            related_record_type="photo",
            related_record_id=photo["id"],
            description=desc,
            amount_involved=None,
            severity="Low",
            recommended_action="Request a clearer, well-lit site photograph during next inspection.",
            dedup_key=f"photo_qual_{photo['id']}",
        )
        if aid:
            created_alert_ids.append(aid)

    return created_alert_ids


def run_ml_expense_outlier_check(
    conn: sqlite3.Connection, min_samples: int = 10
) -> dict[str, Any]:
    """
    Run Scikit-learn IsolationForest only when sufficient expense records exist.
    Never claims an untrained model can confirm fraud; results are advisory for review.
    """
    rows = conn.execute("SELECT * FROM expenses ORDER BY id ASC").fetchall()
    total_records = len(rows)
    if total_records < min_samples:
        return {
            "executed": False,
            "total_records": total_records,
            "min_samples": min_samples,
            "outliers_flagged": [],
            "message": (
                f"Scikit-learn IsolationForest is on standby ({total_records}/{min_samples} expense records). "
                "Rule-based anomaly detection is actively protecting all entries."
            ),
        }

    features = []
    for r in rows:
        app_amt = float(r["approved_amount"])
        act_amt = float(r["actual_expenditure"])
        pay_amt = float(r["payment_amount"])
        ratio = (act_amt / app_amt) if app_amt > 0 else 1.0
        features.append([app_amt, act_amt, pay_amt, ratio])

    X = np.array(features, dtype=float)
    model_name = "IsolationForest"
    try:
        from sklearn.ensemble import IsolationForest

        model = IsolationForest(contamination=0.1, random_state=42)
        preds = model.fit_predict(X)
        scores = model.decision_function(X)
    except (ImportError, OSError):
        from sklearn.neighbors import LocalOutlierFactor
        from sklearn.preprocessing import StandardScaler

        model_name = "LocalOutlierFactor"
        X_scaled = StandardScaler().fit_transform(X)
        n_neighbors = min(5, max(2, total_records - 1))
        lof = LocalOutlierFactor(n_neighbors=n_neighbors, contamination=0.1)
        preds = lof.fit_predict(X_scaled)
        scores = lof.negative_outlier_factor_

    created_ids: list[int] = []
    outlier_codes: list[str] = []
    for idx, pred in enumerate(preds):
        if pred == -1:
            r = rows[idx]
            outlier_codes.append(r["expense_id"])
            desc = (
                f"Statistical outlier detected by {model_name} on {r['expense_id']} "
                f"(Actual INR {float(r['actual_expenditure']):,.2f} vs Approved INR {float(r['approved_amount']):,.2f}, "
                f"anomaly score={scores[idx]:.3f}). Advisory signal only — requires human review."
            )
            aid = _create_alert_if_new(
                conn=conn,
                alert_category="Expense Anomaly",
                project_id=r["project_id"],
                related_record_type="expense",
                related_record_id=r["id"],
                description=desc,
                amount_involved=round(float(r["actual_expenditure"]), 2),
                severity="Medium",
                recommended_action="Review statistical outlier expense alongside supporting invoices.",
                dedup_key=f"ml_exp_outlier_{r['id']}",
            )
            if aid:
                created_ids.append(aid)

    return {
        "executed": True,
        "total_records": total_records,
        "min_samples": min_samples,
        "outliers_flagged": outlier_codes,
        "new_alert_ids": created_ids,
        "message": (
            f"Scikit-learn {model_name} analyzed {total_records} expense records and flagged "
            f"{len(outlier_codes)} statistical outlier(s) for officer review."
        ),
    }


def run_full_system_scan(
    conn: sqlite3.Connection, min_samples_for_ml: int = 10
) -> dict[str, Any]:
    """Run all rule-based checks across projects, expenses, bills, progress, photos, and ML advisory."""
    new_alerts: list[int] = []

    for p in conn.execute("SELECT project_id FROM projects").fetchall():
        new_alerts.extend(check_project_delay(conn, p["project_id"]))

    for e in conn.execute("SELECT id FROM expenses").fetchall():
        new_alerts.extend(check_expense_anomalies(conn, e["id"]))

    for b in conn.execute("SELECT id FROM bills").fetchall():
        new_alerts.extend(check_bill_anomalies(conn, b["id"]))

    for pr in conn.execute("SELECT id FROM project_progress").fetchall():
        new_alerts.extend(check_progress_anomalies(conn, pr["id"]))

    for ph in conn.execute("SELECT id FROM project_photos").fetchall():
        new_alerts.extend(check_photo_anomalies(conn, ph["id"]))

    ml_result = run_ml_expense_outlier_check(conn, min_samples=min_samples_for_ml)
    if ml_result.get("new_alert_ids"):
        new_alerts.extend(ml_result["new_alert_ids"])

    return {
        "new_alerts_count": len(new_alerts),
        "new_alert_ids": new_alerts,
        "ml_result": ml_result,
    }
