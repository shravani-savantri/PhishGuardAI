import io
import os
import sys
import sqlite3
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

def run_text_phishing_tests():
    print("=" * 68)
    print("PHISHGUARD AI - TXT/CSV PHISHING DETECTION FOCUSED TEST SUITE")
    print("=" * 68)

    # Safeguard Check: Production Database Status (Read-Only)
    db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "phishguard.db")
    db_uri = f"file:{db_path.replace(os.sep, '/')}?mode=ro"
    con = sqlite3.connect(db_uri, uri=True)
    initial_prod_count = con.cursor().execute("SELECT count(*) FROM analyses").fetchone()[0]
    con.close()
    print(f"[SAFEGUARD] Production database records before testing: {initial_prod_count}")

    results = []

    test_scenarios = [
        # 1. Clean Plaintext Baseline (Zero Risk Guarantee)
        {
            "name": "Clean Plaintext Baseline",
            "file": "clean_memo.txt",
            "content": b"Security Operations Center daily report.\nAll standard checks completed without incident.\n",
            "ctype": "text/plain",
            "expected_score_max": 0,
            "expected_level": "Low",
            "expected_verdict": "No suspicious indicators detected",
        },
        # 2. Generic Isolated Urgency (Calibrated Scoring -> Moderate, NOT High)
        {
            "name": "Isolated Urgency (Calibrated)",
            "file": "notice.txt",
            "content": b"URGENT NOTICE: Immediate attention required regarding your service status. Failure to confirm within 24 hours will lead to service restriction.\n",
            "ctype": "text/plain",
            "expected_score_min": 25,
            "expected_score_max": 49,
            "expected_level": "Moderate",
            "expected_verdict": "Suspicious indicators detected",
        },
        # 3. Credential Harvesting Request
        {
            "name": "Credential Demands Only",
            "file": "auth_request.txt",
            "content": b"Please enter your password and security code to verify identity.\n",
            "ctype": "text/plain",
            "expected_score_min": 50,
            "expected_level": "High",
            "expected_indicator": "Credential Solicitation",
        },
        # 4. Multi-Factor Phishing Lure (Suspension + Credentials)
        {
            "name": "Account Suspension + Credentials",
            "file": "suspension_notice.txt",
            "content": b"URGENT: Your account has been suspended due to suspicious activity. Verify your password and one-time otp code within 24 hours.\n",
            "ctype": "text/plain",
            "expected_score_min": 52,
            "expected_level": "High",
            "expected_category": "Credential Harvesting & Authentication Theft",
        },
        # 5. Raw IP-Based Destination Link
        {
            "name": "Raw IP Link in Text",
            "file": "ip_link.txt",
            "content": b"View the pending file here: http://194.28.11.22:8080/portal/view\n",
            "ctype": "text/plain",
            "expected_score_min": 50,
            "expected_level": "High",
            "expected_indicator": "Raw IP-Based Destination Link",
        },
        # 6. Insecure HTTP Authentication Gateway Link
        {
            "name": "Insecure HTTP Login Link",
            "file": "login_link.txt",
            "content": b"Please verify your credentials at http://corporate-portal.com/login\n",
            "ctype": "text/plain",
            "expected_score_min": 50,
            "expected_level": "High",
            "expected_indicator": "Insecure HTTP Authentication Gateway Link",
        },
        # 7. Full Phishing Sample (phishing_test.txt reproduction)
        {
            "name": "Full Phishing Lure (phishing_test.txt)",
            "file": "phishing_test.txt",
            "content": b"SECURITY ALERT: Your mailbox has been suspended. Action required immediately. Please enter your password and OTP at http://194.28.11.22/login within 24 hours to restore access.\n",
            "ctype": "text/plain",
            "expected_score_min": 70,
            "expected_level": "High",
            "expected_category": "Credential Harvesting & Authentication Theft",
        },
        # 8. Clean CSV Tabular Data (Zero Risk Preserved)
        {
            "name": "Clean CSV Tabular Data",
            "file": "clean_inventory.csv",
            "content": b"Item,Qty,Location\nServer,4,Rack-A\nRouter,2,Rack-B\n",
            "ctype": "text/csv",
            "expected_score_max": 0,
            "expected_level": "Low",
        },
        # 9. CSV Formula Injection (DDE Preserved Critical Risk)
        {
            "name": "CSV Formula Injection (DDE)",
            "file": "dde_exploit.csv",
            "content": b"ID,Command\n1,=cmd|'/c calc.exe'!A0\n",
            "ctype": "text/csv",
            "expected_score_min": 75,
            "expected_level": "Critical",
        },
    ]

    for scenario in test_scenarios:
        res = client.post(
            "/api/analyze/file",
            files={"file": (scenario["file"], scenario["content"], scenario["ctype"])}
        )
        assert res.status_code == 201, f"Failed on {scenario['name']}: {res.text}"
        data = res.json()
        score = data["risk_score"]
        level = data["risk_level"]
        verdict = data["verdict"]
        cat = data["threat_category"]
        ind_names = [ind["name"] for ind in data["detected_indicators"]]

        # Assertions
        if "expected_score_max" in scenario:
            assert score <= scenario["expected_score_max"], f"{scenario['name']}: Expected score <= {scenario['expected_score_max']}, got {score}"
        if "expected_score_min" in scenario:
            assert score >= scenario["expected_score_min"], f"{scenario['name']}: Expected score >= {scenario['expected_score_min']}, got {score}"
        if "expected_level" in scenario:
            assert level == scenario["expected_level"], f"{scenario['name']}: Expected level {scenario['expected_level']}, got {level}"
        if "expected_verdict" in scenario:
            assert verdict == scenario["expected_verdict"], f"{scenario['name']}: Expected verdict {scenario['expected_verdict']}, got {verdict}"
        if "expected_category" in scenario:
            assert cat == scenario["expected_category"], f"{scenario['name']}: Expected category {scenario['expected_category']}, got {cat}"
        if "expected_indicator" in scenario:
            assert any(scenario["expected_indicator"] in name for name in ind_names), f"{scenario['name']}: Expected indicator '{scenario['expected_indicator']}', got {ind_names}"

        results.append({
            "scenario": scenario["name"],
            "file": scenario["file"],
            "score": score,
            "level": level,
            "category": cat,
            "indicators_count": len(ind_names),
            "status": "PASS",
        })
        print(f"[PASS] {scenario['name']} -> Score: {score}/100 ({level}) | Category: '{cat}' | Indicators: {len(ind_names)}")

    # Safeguard Check: Production Database Integrity Check (Read-Only)
    con_final = sqlite3.connect(db_uri, uri=True)
    final_prod_count = con_final.cursor().execute("SELECT count(*) FROM analyses").fetchone()[0]
    con_final.close()
    print(f"\n[SAFEGUARD] Production database records after testing: {final_prod_count}")
    assert final_prod_count == initial_prod_count, f"Production DB changed! Before: {initial_prod_count}, After: {final_prod_count}"
    print(f">>> SAFEGUARD PASSED: Production database unmodified (exactly {initial_prod_count} records preserved).")

    print("\n" + "=" * 68)
    print("ALL TXT/CSV PHISHING DETECTION FOCUSED TESTS PASSED")
    print("=" * 68)

if __name__ == "__main__":
    run_text_phishing_tests()
