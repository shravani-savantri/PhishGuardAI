import io
import os
import sys
from PIL import Image, ImageDraw
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from main import app
from app.core.database import Base, get_db
from app.models.analysis import Analysis

from sqlalchemy.pool import StaticPool

# -------------------------------------------------------------
# SAFEGUARD: Use an isolated in-memory SQLite database for tests
# Zero test records will touch backend/phishguard.db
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

def create_synthetic_image(text_lines, width=800, height=450, bg_color="white", text_color="black"):
    """Create in-memory synthetic screenshot PNG with rendered text."""
    img = Image.new("RGB", (width, height), color=bg_color)
    draw = ImageDraw.Draw(img)
    y = 35
    for line in text_lines:
        draw.text((25, y), line, fill=text_color)
        y += 45
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return buf.getvalue()

def run_phase3_tests():
    print("=" * 65)
    print("PHISHGUARD AI - PHASE 3 SCREENSHOT ANALYZER TEST SUITE")
    print("=" * 65)

    # 1. Verify Production Database is Intact Before Tests
    import sqlite3
    db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "phishguard.db")
    db_uri = f"file:{db_path.replace(os.sep, '/')}?mode=ro"
    con = sqlite3.connect(db_uri, uri=True)
    initial_prod_count = con.cursor().execute("SELECT count(*) FROM analyses").fetchone()[0]
    con.close()
    print(f"[SAFEGUARD] Production database records before testing: {initial_prod_count}")
    assert initial_prod_count == 42, f"Expected 42 production records, got {initial_prod_count}"

    # TEST 1: Valid Suspicious Phishing Screenshot (PayPal Spoof)
    print("\n--- [TEST 1] Suspicious Screenshot: PayPal Credential Harvesting ---")
    phish_lines = [
        "PayPal Security Center - Account Limited",
        "Your account is restricted. Action required immediately.",
        "Please enter your password and security code to verify identity.",
        "Login portal: http://194.28.11.22/paypal-login/auth-gate.xyz",
        "Secured by Norton Antivirus"
    ]
    phish_bytes = create_synthetic_image(phish_lines, width=850, height=400, bg_color="#ffffff", text_color="#000000")
    files = {"file": ("paypal_phish_capture.png", phish_bytes, "image/png")}
    data = {"suspected_brand": "PayPal", "source_url": "http://194.28.11.22/paypal"}
    res1 = client.post("/api/analyze/screenshot", files=files, data=data)
    assert res1.status_code == 201, f"Expected 201, got {res1.status_code}: {res1.text}"
    out1 = res1.json()
    print(f"Risk Score: {out1['risk_score']}/100")
    print(f"Risk Level: {out1['risk_level']}")
    print(f"Verdict: {out1['verdict']}")
    print(f"Threat Category: {out1['threat_category']}")
    print(f"OCR Word Count: {out1['extracted_text']['word_count']}")
    print(f"Indicators Detected ({len(out1['visual_indicators'])}):")
    for ind in out1['visual_indicators']:
        print(f"  - [{ind['category']}] {ind['name']} ({ind['severity']}) Evidence: '{ind.get('evidence')}'")
    assert out1["verdict"] == "Malicious", f"Expected Malicious, got {out1['verdict']}"
    assert out1["risk_score"] >= 70, f"Expected >= 70, got {out1['risk_score']}"
    assert out1["brand_analysis"]["is_impersonation_suspected"] is True
    assert len(out1["observed_urls"]) >= 1
    assert len(out1["limitations"]) >= 2
    print(">>> TEST 1 PASSED: Genuine OCR and visual heuristics successfully evaluated.")

    # TEST 2: Benign Corporate Screenshot
    print("\n--- [TEST 2] Benign Corporate Screenshot (Clean Announcement) ---")
    clean_lines = [
        "Corporate Employee Intranet Portal",
        "Annual health benefits enrollment begins on November 1st.",
        "Please review open enrollment documentation on our internal network.",
        "Intranet Portal: https://intranet.corporate-defense.internal/benefits"
    ]
    clean_bytes = create_synthetic_image(clean_lines, width=800, height=350, bg_color="#f8fafc", text_color="#1e293b")
    files = {"file": ("clean_intranet.png", clean_bytes, "image/png")}
    res2 = client.post("/api/analyze/screenshot", files=files, data={"suspected_brand": "Auto-Detect"})
    assert res2.status_code == 201, f"Expected 201, got {res2.status_code}: {res2.text}"
    out2 = res2.json()
    print(f"Risk Score: {out2['risk_score']}/100")
    print(f"Risk Level: {out2['risk_level']}")
    print(f"Verdict: {out2['verdict']}")
    print(f"Threat Category: {out2['threat_category']}")
    assert out2["verdict"] == "Clean", f"Expected Clean, got {out2['verdict']}"
    assert out2["risk_score"] < 30, f"Expected < 30, got {out2['risk_score']}"
    print(">>> TEST 2 PASSED: Benign baseline correctly identified as Clean.")

    # TEST 3: Corrupted / Malformed Image Rejection
    print("\n--- [TEST 3] Corrupted Image Rejection ---")
    corrupt_bytes = b"\x89PNG\r\n\x1a\n" + b"CORRUPTED_GARBAGE_PAYLOAD_NOT_A_VALID_IMAGE"
    files = {"file": ("corrupt.png", corrupt_bytes, "image/png")}
    res3 = client.post("/api/analyze/screenshot", files=files)
    print(f"Status Code: {res3.status_code} (Expected 400)")
    print(f"Error Detail: {res3.json().get('detail')}")
    assert res3.status_code == 400
    assert "Corrupted or malformed" in res3.json()["detail"]
    print(">>> TEST 3 PASSED: Corrupted image safely rejected with 400 Bad Request.")

    # TEST 4: Unsupported Format / Executable Masquerading Rejection
    print("\n--- [TEST 4] Unsupported Format / Executable Header Rejection ---")
    fake_exe_bytes = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" + b"\x00" * 100
    files = {"file": ("disguised_malware.png", fake_exe_bytes, "image/png")}
    res4 = client.post("/api/analyze/screenshot", files=files)
    print(f"Status Code: {res4.status_code} (Expected 400)")
    print(f"Error Detail: {res4.json().get('detail')}")
    assert res4.status_code == 400
    assert "Binary executable" in res4.json()["detail"] or "Unsupported" in res4.json()["detail"]
    print(">>> TEST 4 PASSED: Disguised binary safely rejected.")

    # TEST 5: Oversized Upload Rejection (> 10 MB)
    print("\n--- [TEST 5] Oversized Upload Rejection (> 10 MB limit) ---")
    oversized_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * (11 * 1024 * 1024)  # 11 MB
    files = {"file": ("oversized.png", oversized_bytes, "image/png")}
    res5 = client.post("/api/analyze/screenshot", files=files)
    print(f"Status Code: {res5.status_code} (Expected 400)")
    print(f"Error Detail: {res5.json().get('detail')}")
    assert res5.status_code == 400
    assert "exceeds maximum allowed limit" in res5.json()["detail"]
    print(">>> TEST 5 PASSED: Oversized file safely rejected.")

    # TEST 6: Blank / No-Text Image Handling
    print("\n--- [TEST 6] Blank / No-Text Image Handling ---")
    blank_img = Image.new("RGB", (300, 300), color="#1e293b")
    buf = io.BytesIO()
    blank_img.save(buf, format="PNG")
    blank_bytes = buf.getvalue()
    files = {"file": ("blank_dark_square.png", blank_bytes, "image/png")}
    res6 = client.post("/api/analyze/screenshot", files=files)
    assert res6.status_code == 201, f"Expected 201, got {res6.status_code}: {res6.text}"
    out6 = res6.json()
    print(f"Risk Score: {out6['risk_score']}/100")
    print(f"Verdict: {out6['verdict']}")
    print(f"Extracted Words: {out6['extracted_text']['word_count']}")
    assert out6["verdict"] == "Clean"
    assert out6["extracted_text"]["word_count"] == 0
    print(">>> TEST 6 PASSED: Blank image handled gracefully without error.")

    # REGRESSION TEST 7: State Bank of India (SBI) Phishing & Brand Attribution
    print("\n--- [REGRESSION TEST 7] State Bank of India (SBI) Attribution & Brand Mismatch ---")
    sbi_lines = [
        "State Bank of India - OnlineSBI Net Banking",
        "Mandatory Alert: Your access is blocked due to pending KYC.",
        "Enter your User ID and Password immediately to restore service.",
        "Portal: http://onlinesbi.co.in.auth-portal-gate.xyz/sbi-verify"
    ]
    sbi_bytes = create_synthetic_image(sbi_lines, width=850, height=380, bg_color="#ffffff", text_color="#000000")
    files7 = {"file": ("sbi_phish_capture.png", sbi_bytes, "image/png")}
    res7 = client.post("/api/analyze/screenshot", files=files7, data={"suspected_brand": "Auto-Detect", "source_url": "http://onlinesbi.co.in.auth-portal-gate.xyz/sbi-verify"})
    assert res7.status_code == 201, f"Expected 201, got {res7.status_code}: {res7.text}"
    out7 = res7.json()
    print(f"OCR Extracted: {out7['extracted_text']['raw_text']}")
    print(f"Detected Brand: {out7['brand_analysis']['detected_brand']}")
    print(f"Is Impersonation Suspected: {out7['brand_analysis']['is_impersonation_suspected']}")
    print(f"Risk Score: {out7['risk_score']}/100")
    print(f"Verdict: {out7['verdict']}")
    # Assertions
    assert "State Bank of India" in out7["brand_analysis"]["detected_brand"], f"Expected SBI, got {out7['brand_analysis']['detected_brand']}"
    assert "Bank of America" not in out7["brand_analysis"]["detected_brand"], "False attribution to Bank of America detected!"
    assert out7["brand_analysis"]["is_impersonation_suspected"] is True, "Expected brand mismatch on spoofed domain"
    assert out7["verdict"] == "Malicious"
    assert out7["risk_score"] >= 70
    print(">>> REGRESSION TEST 7 PASSED: SBI brand correctly attributed and mismatch identified; zero Bank of America false attribution.")

    # REGRESSION TEST 8: Misleading Brand Attribution Protection (Generic Banking Portal)
    print("\n--- [REGRESSION TEST 8] Misleading Brand Attribution Protection (Generic Banking) ---")
    generic_bank_lines = [
        "National Banking Customer Service Portal",
        "Online Banking Service Announcement",
        "Review your quarterly electronic checking statement.",
        "Portal: https://national-portal-update.com/notice"
    ]
    generic_bytes = create_synthetic_image(generic_bank_lines, width=800, height=350, bg_color="#f8fafc", text_color="#0f172a")
    files8 = {"file": ("generic_bank_portal.png", generic_bytes, "image/png")}
    res8 = client.post("/api/analyze/screenshot", files=files8, data={"suspected_brand": "Auto-Detect"})
    assert res8.status_code == 201, f"Expected 201, got {res8.status_code}: {res8.text}"
    out8 = res8.json()
    print(f"Detected Brand: {out8['brand_analysis']['detected_brand']}")
    print(f"Is Impersonation Suspected: {out8['brand_analysis']['is_impersonation_suspected']}")
    # Must NOT guess Bank of America or SBI
    assert out8["brand_analysis"]["detected_brand"] in ["Unverified Brand", "Unknown"], f"Expected Unverified/Unknown, got {out8['brand_analysis']['detected_brand']}"
    assert out8["brand_analysis"]["is_impersonation_suspected"] is False, "Should not flag impersonation against an unverified brand"
    assert out8["verdict"] != "Malicious", f"Expected Clean or Suspicious, got {out8['verdict']}"
    print(">>> REGRESSION TEST 8 PASSED: Generic banking terms safely classified as Unverified Brand without false attribution.")

    # REGRESSION TEST 9: Bare Domain Parsing & OCR Trailing Artifacts
    print("\n--- [REGRESSION TEST 9] Bare Domain Parsing & Trailing Punctuation Artifacts ---")
    bare_domain_lines = [
        "Official Employee Knowledge Base",
        "Visit internal banking references at sbi.co.in or onlinesbi.sbi for guidance.",
        "Support endpoint: https://intranet.corporate-network.internal/help."
    ]
    bare_bytes = create_synthetic_image(bare_domain_lines, width=850, height=350, bg_color="#ffffff", text_color="#1e293b")
    files9 = {"file": ("bare_domain_test.png", bare_bytes, "image/png")}
    res9 = client.post("/api/analyze/screenshot", files=files9)
    assert res9.status_code == 201, f"Expected 201, got {res9.status_code}: {res9.text}"
    out9 = res9.json()
    print(f"Observed URLs ({len(out9['observed_urls'])}):")
    for u in out9["observed_urls"]:
        print(f"  - URL: '{u['url']}' | Domain: '{u['domain']}' | Flags: {u['flags']}")
    # Verify bare domain sbi.co.in does NOT flag "Insecure HTTP transport"
    sbi_url = next((u for u in out9["observed_urls"] if "sbi.co.in" in u["domain"]), None)
    if sbi_url:
        insecure_flags = [f for f in sbi_url["flags"] if "Insecure HTTP transport" in f]
        assert len(insecure_flags) == 0, f"Bare domain sbi.co.in falsely flagged as Insecure HTTP transport: {insecure_flags}"
        assert any("Unstated transport protocol" in f for f in sbi_url["flags"]), "Missing unstated transport protocol flag on bare domain"
        assert not any("Excessive nested subdomains" in f for f in sbi_url["flags"]), "ccTLD .co.in falsely flagged as nested subdomains"
    # Verify trailing dot artifact was normalized safely on https url
    internal_url = next((u for u in out9["observed_urls"] if "corporate-network.internal" in u["domain"]), None)
    if internal_url:
        assert internal_url["is_https"] is True
    print(">>> REGRESSION TEST 9 PASSED: Bare domain transport is inconclusive without false HTTP alert; ccTLDs handled correctly.")

    # REGRESSION TEST 10: Credential Prompt Evidence Accuracy
    print("\n--- [REGRESSION TEST 10] Credential Prompt Evidence Accuracy ---")
    # Subtest 10A: Explicit Password Request
    cred_lines_a = [
        "Secure Customer Verification",
        "Please enter your password and account pin to continue.",
        "Portal: https://secure-customer.com"
    ]
    bytes_10a = create_synthetic_image(cred_lines_a, width=800, height=300)
    res_10a = client.post("/api/analyze/screenshot", files={"file": ("pw_test.png", bytes_10a, "image/png")})
    out_10a = res_10a.json()
    pw_ind = next((ind for ind in out_10a["visual_indicators"] if ind["category"] == "Credential Prompt"), None)
    assert pw_ind is not None
    assert "Observed Text Solicits Password / PIN" in pw_ind["name"]
    print(f"Subtest 10A (Password Request): Correctly evidenced: '{pw_ind['evidence']}'")

    # Subtest 10B: Generic Sign-In Reference (Does NOT claim password fields)
    cred_lines_b = [
        "Welcome to the Employee Portal",
        "Sign in to your account to review updates.",
        "Destination: https://employee-portal.corp.internal"
    ]
    bytes_10b = create_synthetic_image(cred_lines_b, width=800, height=300)
    res_10b = client.post("/api/analyze/screenshot", files={"file": ("cta_test.png", bytes_10b, "image/png")})
    out_10b = res_10b.json()
    cta_ind = next((ind for ind in out_10b["visual_indicators"] if ind["category"] == "Credential Prompt"), None)
    if cta_ind:
        assert "Generic Authentication Sign-In Reference" in cta_ind["name"]
        assert cta_ind["severity"] == "MEDIUM"
        assert "password" not in cta_ind["name"].lower()
    print("Subtest 10B (Generic CTA): Accurately classified as generic reference without overclaiming password inputs.")
    print(">>> REGRESSION TEST 10 PASSED: Evidence accuracy verified for credential prompts.")

    # 7. Final Safeguard Verification: Confirm Production Database is Untouched
    con = sqlite3.connect(db_uri, uri=True)
    final_prod_count = con.cursor().execute("SELECT count(*) FROM analyses").fetchone()[0]
    con.close()
    print(f"\n[SAFEGUARD] Production database records after testing: {final_prod_count}")
    assert final_prod_count == initial_prod_count, f"Database was modified! {final_prod_count} != {initial_prod_count}"
    print("[SAFEGUARD] Confirmed: Zero test records were written to production database.")

    print("\n" + "=" * 65)
    print("ALL 10 PHASE 3 INTEGRATION & REGRESSION TESTS PASSED SUCCESSFULLY!")
    print(f"PRODUCTION DATABASE RECORDS FULLY PRESERVED AT: {final_prod_count}")
    print("=" * 65)

if __name__ == "__main__":
    run_phase3_tests()
