"""
AI Document Processing & OCR Module for MPLADS Payment Monitoring.

Extracts text from uploaded PDFs (via pypdf) and images (via OpenCV preprocessing
+ pytesseract when available, or native Windows Media OCR on Windows).
Strictly reports 'Unknown' whenever evidence is insufficient; never fabricates data.
"""

import io
import importlib
import os
import re
import subprocess
import tempfile
from datetime import datetime
from typing import Any

import cv2
import numpy as np
from PIL import Image
from pypdf import PdfReader


_WIN_OCR_PS = r"""
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics, ContentType=WindowsRuntime]
$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime]

$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]

function Await($WinRtTask, $ResultType) {
    $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
    $netTask = $asTask.Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    return $netTask.Result
}

$targetPath = $env:MPLADS_OCR_FILE
if (-not $targetPath -or -not (Test-Path $targetPath)) { exit 0 }
$bytes = [System.IO.File]::ReadAllBytes($targetPath)
$ms = New-Object System.IO.MemoryStream(,$bytes)
$ras = [System.IO.WindowsRuntimeStreamExtensions]::AsRandomAccessStream($ms)
$decoder = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($ras)) ([Windows.Graphics.Imaging.BitmapDecoder])
$bitmap = Await ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if ($null -eq $engine) {
    $lang = New-Object Windows.Globalization.Language("en-US")
    $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($lang)
}
if ($null -ne $engine) {
    $result = Await ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
    Write-Output $result.Text
}
"""


def _preprocess_image_for_ocr(image_bytes: bytes) -> bytes:
    """Upscale and enhance contrast of raster image bytes using OpenCV before OCR."""
    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return image_bytes

    h, w = img.shape[:2]
    if w < 1400:
        scale = min(2.5, 1400.0 / max(w, 1))
        img = cv2.resize(img, (int(w * scale), int(h * scale)), interpolation=cv2.INTER_CUBIC)

    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    # Light sharpening / contrast normalization without destroying thin digits
    norm = cv2.normalize(gray, None, 0, 255, cv2.NORM_MINMAX)
    ok, enc = cv2.imencode(".png", norm)
    return enc.tobytes() if ok else image_bytes


def _ocr_image_bytes(image_bytes: bytes) -> str:
    """Run OCR on raw image bytes via pytesseract (if available) or Windows Media OCR."""
    processed_bytes = _preprocess_image_for_ocr(image_bytes)

    # 1. Try pytesseract if installed and tesseract binary exists
    try:
        pytesseract = importlib.import_module("pytesseract")
        with Image.open(io.BytesIO(processed_bytes)) as pil_img:
            text = pytesseract.image_to_string(pil_img)
            if text and text.strip():
                return text.strip()
    except Exception:
        pass

    # 2. Fallback to native Windows Media OCR (Windows 10/11)
    if os.name == "nt":
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
                tf.write(processed_bytes)
                tmp_path = tf.name

            env = os.environ.copy()
            env["MPLADS_OCR_FILE"] = tmp_path
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", _WIN_OCR_PS],
                capture_output=True,
                text=True,
                env=env,
                timeout=20,
            )
            if proc.returncode == 0 and proc.stdout:
                return proc.stdout.strip()
        except Exception:
            pass
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

    return ""


def extract_text_from_document(file_path: str | None) -> str:
    """Extract readable text from PDF (including embedded images) or PNG/JPG images."""
    if not file_path or not os.path.exists(file_path):
        return ""

    ext = os.path.splitext(file_path)[1].lower()
    if ext == ".pdf":
        chunks: list[str] = []
        try:
            reader = PdfReader(file_path)
            for page in reader.pages:
                page_txt = (page.extract_text() or "").strip()
                if page_txt:
                    chunks.append(page_txt)
                # If scanned PDF has little/no embedded text, OCR embedded images
                if len(page_txt) < 20 and hasattr(page, "images"):
                    for img_obj in page.images:
                        ocr_txt = _ocr_image_bytes(img_obj.data)
                        if ocr_txt:
                            chunks.append(ocr_txt)
        except Exception:
            return ""
        return "\n".join(chunks).strip()

    if ext in {".png", ".jpg", ".jpeg"}:
        try:
            with open(file_path, "rb") as f:
                return _ocr_image_bytes(f.read())
        except Exception:
            return ""

    return ""


def _parse_amount_value(raw_num: str) -> float | None:
    cleaned = re.sub(r"[^\d.]", "", raw_num or "")
    if not cleaned or cleaned.count(".") > 1:
        return None
    try:
        val = round(float(cleaned), 2)
        return val if val >= 0 else None
    except ValueError:
        return None


def _extract_amount(text: str) -> tuple[float | None, str]:
    """Extract a clearly labeled amount; ambiguous amounts remain Unknown."""
    if not text:
        return None, "Unknown"

    labeled_patterns = [
        r"\b(?:grand\s*total|net\s*payable|total\s*amount|invoice\s*amount)\s*[:\-]?\s*(?:INR|Rs\.?|₹)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)",
        r"\b(?:amount\s*paid|paid\s*amount)\s*[:\-]?\s*(?:INR|Rs\.?|₹)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)",
        r"\b(?:total|amount)\s*[:\-]\s*(?:INR|Rs\.?|₹)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)",
    ]
    for pat in labeled_patterns:
        candidates: set[float] = set()
        for m in re.finditer(pat, text, flags=re.IGNORECASE):
            val = _parse_amount_value(m.group(1))
            if val is not None and val > 0:
                candidates.add(val)
        if candidates:
            if len(candidates) != 1:
                return None, "Unknown"
            amt = candidates.pop()
            return amt, f"INR {amt:,.2f}"

    candidates = set()
    for m in re.finditer(r"(?:INR|Rs\.?|₹)\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)", text, flags=re.IGNORECASE):
        val = _parse_amount_value(m.group(1))
        if val is not None and val > 0:
            candidates.add(val)
    if len(candidates) == 1:
        amt = candidates.pop()
        return amt, f"INR {amt:,.2f}"

    return None, "Unknown"


def _normalize_date_str(raw: str) -> str:
    raw = (raw or "").strip()
    formats = [
        "%Y-%m-%d",
        "%d-%m-%Y",
        "%d/%m/%Y",
        "%d.%m.%Y",
        "%d-%b-%Y",
        "%d %b %Y",
        "%d-%B-%Y",
        "%d %B %Y",
    ]
    for fmt in formats:
        try:
            return datetime.strptime(raw, fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return "Unknown"


def _extract_date(text: str, preferred_labels: tuple[str, ...]) -> str:
    if not text:
        return "Unknown"

    date_token = r"(\d{4}-\d{2}-\d{2}|\d{2}[-/\.]\d{2}[-/\.]\d{4}|\d{1,2}[-\s][A-Za-z]{3,9}[-\s]\d{4})"
    for label in preferred_labels:
        pat = rf"{label}\s*[:\-]?\s*{date_token}"
        m = re.search(pat, text, flags=re.IGNORECASE)
        if m:
            norm = _normalize_date_str(m.group(1))
            if norm != "Unknown":
                return norm

    # Fallback: any valid date token in the document
    m_any = re.search(date_token, text, flags=re.IGNORECASE)
    if m_any:
        return _normalize_date_str(m_any.group(1))
    return "Unknown"


def _extract_invoice_number(text: str) -> str:
    if not text:
        return "Unknown"
    patterns = [
        r"(?:invoice\s*(?:no\.?|number|#)|bill\s*(?:no\.?|number|#)|inv\s*(?:no\.?|#))\s*[:\-]?\s*([A-Za-z0-9][A-Za-z0-9\-/]{2,32})",
    ]
    for pat in patterns:
        m = re.search(pat, text, flags=re.IGNORECASE)
        if m:
            val = m.group(1).strip(".,;:")
            if val.lower() not in {"date", "amount", "total", "unknown", "na", "n/a"}:
                return val
    return "Unknown"


def _extract_contractor_name(text: str) -> str:
    if not text:
        return "Unknown"
    patterns = [
        r"(?:contractor\s*(?:name)?|vendor\s*(?:name)?|supplier\s*(?:name)?|billed\s*by|payee(?:\s*name)?|beneficiary(?:\s*name)?|m/s)\s*[:\-]?\s*([A-Za-z0-9][A-Za-z0-9 &.,'\-]{2,70})",
    ]
    for pat in patterns:
        m = re.search(pat, text, flags=re.IGNORECASE)
        if m:
            raw = m.group(1).splitlines()[0].strip(" .,:;-")
            # Stop before adjacent inline field labels if OCR merged lines
            raw = re.split(
                r"\s+(?:Amount|Invoice|Date|Bill|UTR|Payment|Transaction|Mode|Ref|INR|Rs\.?)\b",
                raw,
                maxsplit=1,
                flags=re.IGNORECASE,
            )[0].strip(" .,:;-")
            if len(raw) >= 2 and raw.lower() not in {"name", "unknown", "na", "n/a"}:
                return raw
    return "Unknown"


def _extract_transaction_ref(text: str) -> str:
    if not text:
        return "Unknown"
    patterns = [
        r"(?:utr\s*(?:no\.?|number|#)?|transaction\s*(?:id|ref(?:erence)?\s*(?:no\.?|number)?)|txn\s*(?:id|ref)|payment\s*ref(?:erence)?(?:\s*no\.?)?|rrn|cheque\s*(?:no\.?|number)|upi\s*ref)\s*[:\-]?\s*([A-Za-z0-9][A-Za-z0-9\-/]{4,40})",
    ]
    for pat in patterns:
        m = re.search(pat, text, flags=re.IGNORECASE)
        if m:
            val = m.group(1).strip(".,;:")
            if val.lower() not in {"date", "amount", "mode", "method", "unknown", "na"}:
                return val
    return "Unknown"


def _extract_payment_method(text: str) -> str:
    if not text:
        return "Unknown"
    upper = text.upper()
    if re.search(r"\bRTGS\b", upper):
        return "RTGS"
    if re.search(r"\bNEFT\b", upper):
        return "NEFT"
    if re.search(r"\bIMPS\b", upper):
        return "IMPS"
    if re.search(r"\bUPI\b|BHIM|GPAY|PHONEPE|PAYTM", upper):
        return "UPI"
    if re.search(r"\bCHEQUE\b|\bCHQ\b", upper):
        return "Cheque"
    if re.search(r"\bBANK\s*TRANSFER\b|\bCASH\b|\bDD\b|\bDEMAND\s*DRAFT\b", upper):
        return "Other"
    return "Unknown"


def process_payment_documents(
    invoice_file_path: str | None = None,
    bank_proof_path: str | None = None,
    work_order_path: str | None = None,
    measurement_book_path: str | None = None,
) -> dict[str, Any]:
    """
    Run OCR across uploaded payment documents and return structured extracted fields.
    Fields without clear textual evidence default to 'Unknown'.
    """
    inv_text = extract_text_from_document(invoice_file_path)
    bank_text = extract_text_from_document(bank_proof_path)
    wo_text = extract_text_from_document(work_order_path)
    mb_text = extract_text_from_document(measurement_book_path)

    invoice_number = _extract_invoice_number(inv_text)
    contractor_name = _extract_contractor_name(inv_text)
    if contractor_name == "Unknown":
        contractor_name = _extract_contractor_name(wo_text)
    if contractor_name == "Unknown":
        contractor_name = _extract_contractor_name(mb_text)
    inv_amount, inv_amount_disp = _extract_amount(inv_text)

    invoice_date = _extract_date(
        inv_text,
        ("invoice\\s*date", "bill\\s*date", "date"),
    )

    bank_amount, _ = _extract_amount(bank_text)
    bank_date = _extract_date(
        bank_text,
        ("transaction\\s*date", "payment\\s*date", "value\\s*date", "txn\\s*date", "date"),
    )

    tx_ref = _extract_transaction_ref(bank_text)
    payment_method = _extract_payment_method(bank_text)

    return {
        "ocr_invoice_number": invoice_number,
        "ocr_contractor_name": contractor_name,
        "ocr_invoice_amount": inv_amount,
        "ocr_invoice_amount_display": inv_amount_disp,
        "ocr_invoice_date": invoice_date,
        "ocr_transaction_ref": tx_ref,
        "ocr_payment_method": payment_method,
        "ocr_bank_amount": bank_amount,
        "ocr_bank_date": bank_date,
        "ocr_raw_invoice_text": inv_text[:4000] if inv_text else "",
        "ocr_raw_bank_text": bank_text[:4000] if bank_text else "",
    }
