"""
Report generation module for MPLADS Monitoring System.
Supports CSV (via Pandas) and formatted PDF (via ReportLab) exports
for all required report categories, scoped to the current user's accessible projects.
"""

import io
import sqlite3
from datetime import datetime, timezone
from typing import Any
from xml.sax.saxutils import escape as xml_escape

import pandas as pd
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from models import get_accessible_projects

REPORT_DEFINITIONS = {
    "all_projects": {
        "title": "All Projects Master Report",
        "description": "Complete register of MPLADS projects, implementing agencies, sanctioned amounts, and current statuses.",
    },
    "project_status": {
        "title": "Project Status & Progress Summary Report",
        "description": "Project status breakdown with latest reported physical progress percentage and expected completion dates.",
    },
    "expenditure": {
        "title": "Project Expenditure Report",
        "description": "Detailed expenditure transactions linked to sanctioned projects, payment references, and variance.",
    },
    "duplicate_bills": {
        "title": "Duplicate & Flagged Bills Report",
        "description": "Bills and invoices flagged under duplicate bill alerts alongside invoice numbers, vendors, and payment references.",
    },
    "suspicious_expenses": {
        "title": "Suspicious Expenses & Payment Irregularities Report",
        "description": "Expenses exceeding approved amounts or flagged for expense anomalies / payment irregularities.",
    },
    "delayed_projects": {
        "title": "Delayed & Overdue Projects Report",
        "description": "Projects marked Delayed or past their expected completion date without completion.",
    },
    "alerts_status": {
        "title": "Alerts & Resolution Status Report",
        "description": "All detected anomaly alerts with severity, category, detection date, review status, and latest review remarks.",
    },
}


def get_report_dataset(
    conn: sqlite3.Connection, user: sqlite3.Row | dict, report_type: str
) -> tuple[str, list[str], list[dict[str, Any]]]:
    """
    Build structured rows and column headers for the requested report type.
    Returns (report_title, columns, rows).
    """
    if report_type not in REPORT_DEFINITIONS:
        raise ValueError(f"Unsupported report type: {report_type}")

    title = REPORT_DEFINITIONS[report_type]["title"]
    projects = get_accessible_projects(conn, user)
    project_ids = [p["project_id"] for p in projects]

    if not project_ids:
        return title, _default_columns(report_type), []

    placeholders = ",".join("?" for _ in project_ids)
    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    if report_type == "all_projects":
        cols = [
            "Project ID",
            "Project Name",
            "Category",
            "State",
            "District",
            "Constituency",
            "MP Name",
            "Implementing Agency",
            "Sanctioned Amount (INR)",
            "Start Date",
            "Expected Completion",
            "Status",
            "Officer in Charge",
        ]
        rows = [
            {
                "Project ID": p["project_id"],
                "Project Name": p["project_name"],
                "Category": p["project_category"],
                "State": p["state"],
                "District": p["district"],
                "Constituency": p["constituency"],
                "MP Name": p["mp_name"],
                "Implementing Agency": p["implementing_agency"],
                "Sanctioned Amount (INR)": f"{float(p['sanctioned_amount']):,.2f}",
                "Start Date": p["project_start_date"],
                "Expected Completion": p["expected_completion_date"],
                "Status": p["project_status"],
                "Officer in Charge": p["officer_in_charge"],
            }
            for p in projects
        ]
        return title, cols, rows

    if report_type == "project_status":
        cols = [
            "Project ID",
            "Project Name",
            "Status",
            "Latest Progress (%)",
            "Current Stage",
            "Sanctioned Amount (INR)",
            "Total Expenditure (INR)",
            "Expected Completion",
            "Overdue?",
        ]
        rows = []
        for p in projects:
            prog = conn.execute(
                """
                SELECT progress_percentage, current_stage
                FROM project_progress
                WHERE project_id = ?
                ORDER BY update_date DESC, id DESC LIMIT 1
                """,
                (p["project_id"],),
            ).fetchone()
            exp_sum = conn.execute(
                "SELECT COALESCE(SUM(actual_expenditure), 0) AS s FROM expenses WHERE project_id = ?",
                (p["project_id"],),
            ).fetchone()["s"]
            is_overdue = (
                "Yes"
                if (p["project_status"] != "Completed" and p["expected_completion_date"] < today_str)
                else "No"
            )
            rows.append(
                {
                    "Project ID": p["project_id"],
                    "Project Name": p["project_name"],
                    "Status": p["project_status"],
                    "Latest Progress (%)": f"{float(prog['progress_percentage']):.1f}%" if prog else "0.0%",
                    "Current Stage": prog["current_stage"] if prog else "Not Updated",
                    "Sanctioned Amount (INR)": f"{float(p['sanctioned_amount']):,.2f}",
                    "Total Expenditure (INR)": f"{float(exp_sum):,.2f}",
                    "Expected Completion": p["expected_completion_date"],
                    "Overdue?": is_overdue,
                }
            )
        return title, cols, rows

    if report_type == "expenditure":
        cols = [
            "Expense ID",
            "Project ID",
            "Expense Date",
            "Category",
            "Approved (INR)",
            "Actual (INR)",
            "Payment (INR)",
            "Variance (INR)",
            "Payment Reference",
            "Entered By",
        ]
        exp_rows = conn.execute(
            f"""
            SELECT * FROM expenses
            WHERE project_id IN ({placeholders})
            ORDER BY expense_date DESC, id DESC
            """,
            project_ids,
        ).fetchall()
        rows = [
            {
                "Expense ID": e["expense_id"],
                "Project ID": e["project_id"],
                "Expense Date": e["expense_date"],
                "Category": e["expense_category"],
                "Approved (INR)": f"{float(e['approved_amount']):,.2f}",
                "Actual (INR)": f"{float(e['actual_expenditure']):,.2f}",
                "Payment (INR)": f"{float(e['payment_amount']):,.2f}",
                "Variance (INR)": f"{(float(e['actual_expenditure']) - float(e['approved_amount'])):,.2f}",
                "Payment Reference": e["payment_reference_number"],
                "Entered By": e["entered_by"],
            }
            for e in exp_rows
        ]
        return title, cols, rows

    if report_type == "duplicate_bills":
        cols = [
            "Bill ID",
            "Project ID",
            "Invoice Number",
            "Vendor Name",
            "Invoice Date",
            "Invoice Amount (INR)",
            "Payment Reference",
            "Alert Code",
            "Alert Status",
            "Alert Description",
        ]
        bill_alerts = conn.execute(
            f"""
            SELECT b.*, a.alert_code, a.review_status, a.description AS alert_desc
            FROM alerts a
            JOIN bills b ON a.related_record_type = 'bill' AND a.related_record_id = b.id
            WHERE a.alert_category = 'Duplicate Bill'
              AND a.project_id IN ({placeholders})
            ORDER BY a.created_at DESC, a.id DESC
            """,
            project_ids,
        ).fetchall()
        rows = [
            {
                "Bill ID": r["bill_id"],
                "Project ID": r["project_id"],
                "Invoice Number": r["invoice_number"],
                "Vendor Name": r["vendor_name"],
                "Invoice Date": r["invoice_date"],
                "Invoice Amount (INR)": f"{float(r['invoice_amount']):,.2f}",
                "Payment Reference": r["payment_reference"],
                "Alert Code": r["alert_code"],
                "Alert Status": r["review_status"],
                "Alert Description": r["alert_desc"],
            }
            for r in bill_alerts
        ]
        return title, cols, rows

    if report_type == "suspicious_expenses":
        cols = [
            "Alert Code",
            "Project ID",
            "Category",
            "Severity",
            "Amount Involved (INR)",
            "Date Detected",
            "Review Status",
            "Description",
        ]
        exp_alerts = conn.execute(
            f"""
            SELECT * FROM alerts
            WHERE alert_category IN ('Expense Anomaly', 'Payment Irregularity')
              AND project_id IN ({placeholders})
            ORDER BY created_at DESC, id DESC
            """,
            project_ids,
        ).fetchall()
        rows = [
            {
                "Alert Code": a["alert_code"],
                "Project ID": a["project_id"] or "N/A",
                "Category": a["alert_category"],
                "Severity": a["severity"],
                "Amount Involved (INR)": f"{float(a['amount_involved']):,.2f}" if a["amount_involved"] is not None else "-",
                "Date Detected": a["date_detected"],
                "Review Status": a["review_status"],
                "Description": a["description"],
            }
            for a in exp_alerts
        ]
        return title, cols, rows

    if report_type == "delayed_projects":
        cols = [
            "Project ID",
            "Project Name",
            "State / District",
            "Implementing Agency",
            "Status",
            "Expected Completion",
            "Days Overdue",
            "Sanctioned Amount (INR)",
            "Officer in Charge",
        ]
        rows = []
        today_dt = datetime.now(timezone.utc).date()
        for p in projects:
            is_delayed_status = p["project_status"] == "Delayed"
            days_overdue = 0
            try:
                exp_dt = datetime.strptime(p["expected_completion_date"], "%Y-%m-%d").date()
                if p["project_status"] != "Completed" and exp_dt < today_dt:
                    days_overdue = (today_dt - exp_dt).days
            except (ValueError, TypeError):
                pass
            if is_delayed_status or days_overdue > 0:
                rows.append(
                    {
                        "Project ID": p["project_id"],
                        "Project Name": p["project_name"],
                        "State / District": f"{p['state']} / {p['district']}",
                        "Implementing Agency": p["implementing_agency"],
                        "Status": p["project_status"],
                        "Expected Completion": p["expected_completion_date"],
                        "Days Overdue": str(days_overdue),
                        "Sanctioned Amount (INR)": f"{float(p['sanctioned_amount']):,.2f}",
                        "Officer in Charge": p["officer_in_charge"],
                    }
                )
        return title, cols, rows

    # alerts_status
    cols = [
        "Alert Code",
        "Project ID",
        "Category",
        "Severity",
        "Amount Involved (INR)",
        "Date Detected",
        "Review Status",
        "Latest Review Remarks",
        "Description",
    ]
    alerts = conn.execute(
        f"""
        SELECT a.*,
               (SELECT ar.review_comments FROM alert_reviews ar
                WHERE ar.alert_id = a.id ORDER BY ar.id DESC LIMIT 1) AS latest_comment
        FROM alerts a
        WHERE a.project_id IN ({placeholders})
        ORDER BY a.created_at DESC, a.id DESC
        """,
        project_ids,
    ).fetchall()
    rows = [
        {
            "Alert Code": a["alert_code"],
            "Project ID": a["project_id"] or "N/A",
            "Category": a["alert_category"],
            "Severity": a["severity"],
            "Amount Involved (INR)": f"{float(a['amount_involved']):,.2f}" if a["amount_involved"] is not None else "-",
            "Date Detected": a["date_detected"],
            "Review Status": a["review_status"],
            "Latest Review Remarks": a["latest_comment"] or "No review logged yet",
            "Description": a["description"],
        }
        for a in alerts
    ]
    return title, cols, rows


def _default_columns(report_type: str) -> list[str]:
    mapping = {
        "all_projects": ["Project ID", "Project Name", "State", "Sanctioned Amount (INR)", "Status"],
        "project_status": ["Project ID", "Project Name", "Status", "Latest Progress (%)", "Expected Completion"],
        "expenditure": ["Expense ID", "Project ID", "Expense Date", "Approved (INR)", "Actual (INR)"],
        "duplicate_bills": ["Bill ID", "Project ID", "Invoice Number", "Vendor Name", "Alert Status"],
        "suspicious_expenses": ["Alert Code", "Project ID", "Category", "Severity", "Review Status"],
        "delayed_projects": ["Project ID", "Project Name", "Status", "Expected Completion", "Days Overdue"],
        "alerts_status": ["Alert Code", "Project ID", "Category", "Severity", "Review Status"],
    }
    return mapping.get(report_type, ["Record"])


def generate_csv_bytes(columns: list[str], rows: list[dict[str, Any]]) -> bytes:
    """Serialize report rows to UTF-8 CSV bytes with BOM for clean Excel compatibility."""
    df = pd.DataFrame(rows, columns=columns) if rows else pd.DataFrame(columns=columns)
    csv_str = df.to_csv(index=False)
    return csv_str.encode("utf-8-sig")


def generate_pdf_bytes(
    title: str,
    columns: list[str],
    rows: list[dict[str, Any]],
    generated_by: str,
) -> bytes:
    """Generate a clean landscape A4 PDF report using ReportLab."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        leftMargin=12 * mm,
        rightMargin=12 * mm,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Heading1"],
        fontSize=15,
        textColor=colors.HexColor("#0B2D5B"),
        spaceAfter=4,
    )
    meta_style = ParagraphStyle(
        "ReportMeta",
        parent=styles["Normal"],
        fontSize=9,
        textColor=colors.HexColor("#475569"),
        spaceAfter=10,
    )
    header_cell_style = ParagraphStyle(
        "HeaderCell",
        parent=styles["Normal"],
        fontSize=7.5,
        leading=9.5,
        textColor=colors.white,
        fontName="Helvetica-Bold",
    )
    body_cell_style = ParagraphStyle(
        "BodyCell",
        parent=styles["Normal"],
        fontSize=7.2,
        leading=9.2,
        textColor=colors.HexColor("#0F172A"),
    )

    story = [
        Paragraph("AI-POWERED MPLADS MONITORING SYSTEM", meta_style),
        Paragraph(title, title_style),
        Paragraph(
            f"Generated on: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} | "
            f"Generated by: {xml_escape(generated_by)} | Total Records: {len(rows)}",
            meta_style,
        ),
        Spacer(1, 4),
    ]

    if not rows:
        story.append(
            Paragraph(
                "No database records matched this report category at the time of generation.",
                styles["Normal"],
            )
        )
    else:
        table_data = [[Paragraph(xml_escape(str(col)), header_cell_style) for col in columns]]
        for row in rows:
            table_data.append(
                [Paragraph(xml_escape(str(row.get(col, "") or "-")), body_cell_style) for col in columns]
            )

        usable_width = landscape(A4)[0] - (24 * mm)
        col_count = max(len(columns), 1)
        col_widths = [usable_width / col_count] * col_count

        tbl = Table(table_data, colWidths=col_widths, repeatRows=1)
        tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B2D5B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F1F5F9")]),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(tbl)

    doc.build(story)
    return buffer.getvalue()
