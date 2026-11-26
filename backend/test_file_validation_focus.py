import io
import os
import sys
import zipfile
import sqlite3
import hashlib
from PIL import Image
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from main import app
from app.core.database import Base, get_db

# -------------------------------------------------------------
# SAFEGUARD: Isolated in-memory SQLite database
# Zero test records touch backend/phishguard.db
# -------------------------------------------------------------
TEST_DATABASE_URL = "sqlite:///:memory:"
test_engine = create_engine(
    TEST_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
Base.metadata.create_all(bind=test_engine)

def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()

app.dependency_overrides[get_db] = override_get_db
client = TestClient(app)

# Safe in-memory synthetic payload generators
def make_pdf():
    return b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Count 0 >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"

def make_docx():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
        z.writestr("_rels/.rels", '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>')
        z.writestr("word/document.xml", '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Smoke Test Document</w:t></w:r></w:p></w:body></w:document>')
    return buf.getvalue()

def make_xlsx():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
        z.writestr("_rels/.rels", '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>')
        z.writestr("xl/workbook.xml", '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>')
        z.writestr("xl/worksheets/sheet1.xml", '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><v>Smoke Test Sheet</v></c></row></sheetData></worksheet>')
    return buf.getvalue()

def make_png():
    img = Image.new("RGB", (10, 10), color=(50, 100, 150))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()

def make_jpg():
    img = Image.new("RGB", (10, 10), color=(150, 100, 50))
    buf = io.BytesIO()
    img.save(buf, format="JPEG")
    return buf.getvalue()

def make_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("sample_readme.txt", "PhishGuard AI safe archive smoke test payload.")
    return buf.getvalue()


def run_smoke_tests():
    print("=" * 68)
    print("PHISHGUARD AI - PHASE 5 FOCUSED API SMOKE TEST (OPTION A)")
    print("=" * 68)

    # Safeguard Check: Production Database Status (Read-Only)
    db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "phishguard.db")
    db_uri = f"file:{db_path.replace(os.sep, '/')}?mode=ro"
    con = sqlite3.connect(db_uri, uri=True)
    initial_prod_count = con.cursor().execute("SELECT count(*) FROM analyses").fetchone()[0]
    con.close()
    print(f"[SAFEGUARD] Production database records before testing: {initial_prod_count}")
    assert initial_prod_count == 42, f"Expected 42 production records, got {initial_prod_count}"

    results = []

    # -------------------------------------------------------------
    # PART 1: The 8 Supported Formats (Must Return HTTP 201 Created)
    # -------------------------------------------------------------
    supported_cases = [
        ("smoke_sample.txt", b"PhishGuard AI smoke test sample plain text.\nClassification: Low Risk.\n", "text/plain", "TXT"),
        ("smoke_sample.csv", b"ID,Department,Status\n1,Engineering,Active\n2,Security,Active\n", "text/csv", "CSV"),
        ("smoke_sample.pdf", make_pdf(), "application/pdf", "PDF"),
        ("smoke_sample.docx", make_docx(), "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "DOCX"),
        ("smoke_sample.xlsx", make_xlsx(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "XLSX"),
        ("smoke_sample.png", make_png(), "image/png", "PNG"),
        ("smoke_sample.jpg", make_jpg(), "image/jpeg", "JPEG"),
        ("smoke_sample.zip", make_zip(), "application/zip", "ZIP"),
    ]

    print("\n--- [PART 1] Verifying 8 Supported Formats (Expected HTTP 201) ---")
    for fname, content, ctype, expected_fmt in supported_cases:
        res = client.post(
            "/api/analyze/file",
            files={"file": (fname, content, ctype)}
        )
        passed = (res.status_code == 201)
        data = res.json() if passed else {}
        detected = data.get("metadata", {}).get("detected_format")
        risk_score = data.get("risk_score")
        verdict = data.get("verdict")
        fmt_match = (detected == expected_fmt)

        results.append({
            "category": "Supported Format",
            "file": fname,
            "format": expected_fmt,
            "status_code": res.status_code,
            "passed": passed and fmt_match,
            "summary": f"Detected: {detected} | Risk Score: {risk_score} | Verdict: '{verdict}'" if passed else res.text
        })
        print(f"[{'PASS' if passed and fmt_match else 'FAIL'}] {fname} -> HTTP {res.status_code} | {results[-1]['summary']}")
        assert res.status_code == 201, f"Failed on {fname}: {res.text}"
        assert fmt_match, f"Format mismatch on {fname}: expected {expected_fmt}, got {detected}"

    # -------------------------------------------------------------
    # PART 2: The 4 Unsupported Script Extensions (Expected HTTP 400)
    # -------------------------------------------------------------
    unsupported_cases = [
        ("smoke_script.py", b"import os\nprint('unsupported')\n", "text/x-python", ".py"),
        ("smoke_script.js", b"console.log('unsupported');\n", "application/javascript", ".js"),
        ("smoke_script.ps1", b"Write-Host 'unsupported PowerShell script'\n", "text/plain", ".ps1"),
        ("smoke_script.bat", b"@echo off\r\necho unsupported batch file\r\n", "text/plain", ".bat"),
    ]

    print("\n--- [PART 2] Verifying 4 Unsupported Script Formats (Expected HTTP 400) ---")
    for fname, content, ctype, ext in unsupported_cases:
        res = client.post(
            "/api/analyze/file",
            files={"file": (fname, content, ctype)}
        )
        passed = (res.status_code == 400) and ("unsupported" in res.text.lower())
        detail = res.json().get("detail", res.text) if res.status_code == 400 else res.text

        results.append({
            "category": "Unsupported Rejection",
            "file": fname,
            "format": ext,
            "status_code": res.status_code,
            "passed": passed,
            "summary": detail
        })
        print(f"[{'PASS' if passed else 'FAIL'}] {fname} ({ext}) -> HTTP {res.status_code} | Detail: {detail}")
        assert res.status_code == 400, f"Expected 400 for {fname}, got {res.status_code}"
        assert "unsupported" in res.text.lower(), f"Expected 'unsupported' in error message for {fname}"

    # -------------------------------------------------------------
    # PART 3: Production Database Safeguard Verification
    # -------------------------------------------------------------
    print("\n--- [PART 3] Database Record Count Verification ---")
    con_final = sqlite3.connect(db_uri, uri=True)
    final_prod_count = con_final.cursor().execute("SELECT count(*) FROM analyses").fetchone()[0]
    con_final.close()
    print(f"[SAFEGUARD] Production database records after testing: {final_prod_count}")
    assert final_prod_count == initial_prod_count, f"Production DB changed! Before: {initial_prod_count}, After: {final_prod_count}"
    print(f">>> SAFEGUARD PASSED: Production database unmodified (exactly {initial_prod_count} records preserved).")

    print("\n" + "=" * 68)
    print("SMOKE TEST SUMMARY: ALL 12 TARGETS VERIFIED SUCCESSFULLY")
    print("=" * 68)

if __name__ == "__main__":
    run_smoke_tests()
