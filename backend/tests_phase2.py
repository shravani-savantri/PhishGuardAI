import os
import sys
from fastapi.testclient import TestClient
from main import app
from app.core.database import SessionLocal
from app.models.analysis import Analysis

def run_integration_tests():
    print("=" * 60)
    print("PHISHGUARD AI - PHASE 2 BACKEND INTEGRATION TEST SUITE")
    print("=" * 60)

    # Working Directory Verification
    cwd = os.getcwd()
    print(f"[ENV] Current Working Directory: {cwd}")
    if not os.path.exists("phishguard.db.backup"):
        print("[ERROR] phishguard.db.backup NOT found in current directory!")
        sys.exit(1)
    print("[ENV] Verified: phishguard.db.backup is present.")

    client = TestClient(app)
    db = SessionLocal()
    initial_count = db.query(Analysis).count()
    print(f"[DB] Initial record count in phishguard.db: {initial_count}\n")

    # TEST 1: Health Endpoint Check
    print("--- [TEST 1] GET /api/health ---")
    res1 = client.get("/api/health")
    assert res1.status_code == 200, f"Expected 200, got {res1.status_code}: {res1.text}"
    health_data = res1.json()
    print(f"Status: {health_data.get('status')}")
    print(f"Service: {health_data.get('service')}")
    print(f"Mode: {health_data.get('mode')}")
    assert health_data.get("status") == "online"
    print(">>> TEST 1 PASSED\n")

    # TEST 2: High-Risk Phishing Email Vector
    print("--- [TEST 2] POST /api/analyze/email (Malicious Phishing Vector) ---")
    payload2 = {
        "subject": "Urgent: Microsoft 365 Password Expiration & Mandatory Verification",
        "sender": "IT-Helpdesk <alert@security-office-login.xyz>",
        "body": "Your Microsoft 365 password expires in 2 hours. Enter your password immediately at http://194.28.11.22/verify-login or https://login.microsoft.auth-gate.xyz/account",
        "full_raw_email": "From: IT-Helpdesk <alert@security-office-login.xyz>\nSubject: Urgent: Microsoft 365 Password Expiration\nAuthentication-Results: spf=fail\nReceived-SPF: fail"
    }
    res2 = client.post("/api/analyze/email", json=payload2)
    assert res2.status_code == 201, f"Expected 201, got {res2.status_code}: {res2.text}"
    data2 = res2.json()
    print(f"Risk Score: {data2['risk_score']}/100")
    print(f"Risk Level: {data2['risk_level']}")
    print(f"Verdict: {data2['verdict']}")
    print(f"Threat Category: {data2['threat_category']}")
    print(f"Confidence: {data2['confidence']}")
    print(f"Indicators Count: {len(data2['detected_indicators'])}")
    for ind in data2['detected_indicators'][:3]:
        print(f"  - [{ind.get('category')}] {ind['name']} ({ind['severity']}) Evidence: '{ind.get('evidence')}'")
    assert data2["verdict"] == "Malicious", f"Expected 'Malicious', got {data2['verdict']}"
    assert data2["risk_score"] >= 70, f"Expected >= 70, got {data2['risk_score']}"
    assert len(data2["detected_indicators"]) > 0
    print(">>> TEST 2 PASSED\n")

    # TEST 3: Clean Corporate Email
    print("--- [TEST 3] POST /api/analyze/email (Clean Corporate Sample) ---")
    payload3 = {
        "subject": "Annual Benefits Enrollment Period — Employee Guide & FAQ",
        "sender": "Corporate HR <hr-benefits@corporate-defense.internal>",
        "body": "Hello Team, this is a friendly reminder that the annual open enrollment period begins on November 1st. Please review the updated plan comparisons on our internal corporate intranet portal at https://intranet.corporate-defense.internal/benefits.",
        "attachments": ["Benefits_Summary_2026.pdf"]
    }
    res3 = client.post("/api/analyze/email", json=payload3)
    assert res3.status_code == 201, f"Expected 201, got {res3.status_code}: {res3.text}"
    data3 = res3.json()
    print(f"Risk Score: {data3['risk_score']}/100")
    print(f"Risk Level: {data3['risk_level']}")
    print(f"Verdict: {data3['verdict']}")
    print(f"Threat Category: {data3['threat_category']}")
    assert data3["verdict"] == "Clean", f"Expected 'Clean', got {data3['verdict']}"
    assert data3["risk_score"] < 30, f"Expected < 30, got {data3['risk_score']}"
    print(">>> TEST 3 PASSED\n")

    # TEST 4: False-Positive Suppression (Isolated Weak Indicator)
    print("--- [TEST 4] POST /api/analyze/email (False-Positive Suppression) ---")
    payload4 = {
        "subject": "Weekly Progress Check-in",
        "sender": "Colleague <colleague@corporate-defense.internal>",
        "body": "Hello, please confirm if 3:00 PM works for our brief status sync."
    }
    res4 = client.post("/api/analyze/email", json=payload4)
    assert res4.status_code == 201, f"Expected 201, got {res4.status_code}: {res4.text}"
    data4 = res4.json()
    print(f"Risk Score: {data4['risk_score']}/100")
    print(f"Risk Level: {data4['risk_level']}")
    print(f"Verdict: {data4['verdict']}")
    print(f"Detailed: {data4['detailed_verdict']}")
    # Under false-positive rules, isolated weak promptness cue must NOT trigger Malicious or Suspicious
    assert data4["verdict"] == "Clean", f"Expected 'Clean' under FP rules, got {data4['verdict']}"
    assert data4["risk_score"] <= 22, f"Expected <= 22, got {data4['risk_score']}"
    print(">>> TEST 4 PASSED (False-Positive Guard Verified)\n")

    # TEST 5: Attachment Analysis (.pdf.exe Weaponized Vector)
    print("--- [TEST 5] POST /api/analyze/email (Attachment Evasion & Threat Vector) ---")
    payload5 = {
        "subject": "OVERDUE: Invoice Settlement Required",
        "sender": "Billing Accounts <billing@apex-vendor-holdings.top>",
        "body": "Please find attached the invoice Remittance_88902.pdf.exe for immediate settlement.",
        "attachments": ["Remittance_88902.pdf.exe"]
    }
    res5 = client.post("/api/analyze/email", json=payload5)
    assert res5.status_code == 201, f"Expected 201, got {res5.status_code}: {res5.text}"
    data5 = res5.json()
    print(f"Risk Score: {data5['risk_score']}/100")
    print(f"Risk Level: {data5['risk_level']}")
    print(f"Verdict: {data5['verdict']}")
    print(f"Threat Category: {data5['threat_category']}")
    print(f"Attachments Evaluated: {len(data5['extracted_attachments'])}")
    for att in data5['extracted_attachments']:
        print(f"  - File: {att['filename']} | Dangerous: {att['is_dangerous']} | Level: {att['risk_level']} | Flags: {att['flags']}")
    assert len(data5["extracted_attachments"]) >= 1
    assert data5["extracted_attachments"][0]["is_dangerous"] is True
    assert "Deceptive double extension" in data5["extracted_attachments"][0]["flags"][0]
    assert data5["verdict"] in ["Malicious", "Suspicious"]
    print(">>> TEST 5 PASSED\n")

    # TEST 6: SQLite Persistence & Dashboard Stats Dynamic Update
    print("--- [TEST 6] GET /api/dashboard/stats & SQLite Persistence Verification ---")
    current_count = db.query(Analysis).count()
    expected_count = initial_count + 4
    print(f"Database Record Count: {current_count} (Expected: {expected_count})")
    assert current_count == expected_count, f"Expected {expected_count} rows, found {current_count}"

    res6 = client.get("/api/dashboard/stats")
    assert res6.status_code == 200, f"Expected 200, got {res6.status_code}: {res6.text}"
    dash_data = res6.json()
    total_stat = int(dash_data["metrics"]["total_analyses"]["numeric_value"])
    print(f"Dashboard Stats Total Analyses: {total_stat}")
    print(f"Dashboard Stats High-Risk Threats: {dash_data['metrics']['high_risk_threats']['value']}")
    print(f"Dashboard Stats Suspicious Items: {dash_data['metrics']['suspicious_items']['value']}")
    assert total_stat == expected_count, f"Dashboard metric {total_stat} != DB count {expected_count}"
    print(">>> TEST 6 PASSED\n")

    db.close()

    print("=" * 60)
    print("ALL SIX PHASE 2 BACKEND INTEGRATION TESTS PASSED SUCCESSFULLY!")
    print(f"FINAL DATABASE RECORD COUNT: {current_count}")
    print("=" * 60)

if __name__ == "__main__":
    run_integration_tests()
