import io
import os
import sys
import unittest.mock
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from main import app
from app.core.database import Base, get_db
from app.models.analysis import Analysis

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

def run_phase4_tests():
    print("=" * 65)
    print("PHISHGUARD AI - PHASE 4 WEBSITE / URL ANALYZER TEST SUITE")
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

    # TEST 15 GUARD: Strict Offline Network Request & DNS Lookup Blocker
    # If any remote outbound connection or DNS lookup is attempted, fail immediately!
    def blocked_network_call(*args, **kwargs):
        raise AssertionError("SECURITY VIOLATION: URL Analyzer attempted an outbound network connection or DNS lookup!")

    with unittest.mock.patch("socket.getaddrinfo", side_effect=blocked_network_call), \
         unittest.mock.patch("socket.create_connection", side_effect=blocked_network_call), \
         unittest.mock.patch("http.client.HTTPConnection.connect", side_effect=blocked_network_call), \
         unittest.mock.patch("http.client.HTTPSConnection.connect", side_effect=blocked_network_call):

        # TEST 1: Valid HTTPS URL
        print("\n--- [TEST 1] Valid HTTPS URL ---")
        res1 = client.post("/api/analyze/website", json={"url": "https://company-intranet.internal/dashboard"})
        assert res1.status_code == 201, f"Expected 201, got {res1.status_code}: {res1.text}"
        out1 = res1.json()
        print(f"Domain: {out1['domain_details']['domain']} | Scheme: {out1['protocol_details']['scheme']}")
        print(f"Score: {out1['risk_score']}/100 | Risk: {out1['risk_level']} | Verdict: {out1['verdict']}")
        assert out1["protocol_details"]["is_https"] is True
        assert out1["protocol_details"]["is_http"] is False
        assert out1["risk_score"] < 25
        print(">>> TEST 1 PASSED: Valid HTTPS URL handled correctly.")

        # TEST 2: Valid HTTP URL
        print("\n--- [TEST 2] Valid Plaintext HTTP URL ---")
        res2 = client.post("/api/analyze/website", json={"url": "http://insecure-news-bulletin.org/today"})
        assert res2.status_code == 201, f"Expected 201, got {res2.status_code}: {res2.text}"
        out2 = res2.json()
        print(f"Protocol: {out2['protocol_details']['transport_security']} | Score: {out2['risk_score']}")
        assert out2["protocol_details"]["is_http"] is True
        assert out2["protocol_details"]["is_https"] is False
        assert any(ind["category"] == "Protocol" for ind in out2["detected_indicators"])
        print(">>> TEST 2 PASSED: Plaintext HTTP flagged with appropriate risk.")

        # TEST 3: URL Without an Explicit Scheme (Missing Scheme)
        print("\n--- [TEST 3] URL Without Explicit Scheme (Bare Domain) ---")
        res3 = client.post("/api/analyze/website", json={"url": "portal.corporate-services.com/login"})
        assert res3.status_code == 201, f"Expected 201, got {res3.status_code}: {res3.text}"
        out3 = res3.json()
        print(f"Scheme: {out3['protocol_details']['scheme']} | Is Missing: {out3['protocol_details']['is_missing']}")
        assert out3["protocol_details"]["is_missing"] is True
        assert out3["protocol_details"]["scheme"] is None
        assert not out3["protocol_details"]["is_https"]
        print(">>> TEST 3 PASSED: Missing scheme treated as unstated without false assumptions.")

        # TEST 4: Invalid / Malformed URL
        print("\n--- [TEST 4] Invalid / Empty URL Rejection ---")
        res4 = client.post("/api/analyze/website", json={"url": "   "})
        assert res4.status_code == 422 or res4.status_code == 400
        print(">>> TEST 4 PASSED: Invalid URL safely rejected.")

        # TEST 5: IP-Address-Based URL
        print("\n--- [TEST 5] Raw IP-Based URL Destination ---")
        res5 = client.post("/api/analyze/website", json={"url": "http://194.28.11.22:8080/secure-banking/verify"})
        assert res5.status_code == 201, f"Expected 201, got {res5.status_code}: {res5.text}"
        out5 = res5.json()
        print(f"Is IP: {out5['domain_details']['is_ip']} | Score: {out5['risk_score']}/100 | Risk: {out5['risk_level']}")
        assert out5["domain_details"]["is_ip"] is True
        assert out5["risk_score"] >= 50
        assert out5["risk_level"] in ("High", "Critical")
        print(">>> TEST 5 PASSED: Raw IP destination flagged with high severity.")

        # TEST 6: Excessive Subdomains
        print("\n--- [TEST 6] Excessive Subdomain Nesting ---")
        res6 = client.post("/api/analyze/website", json={"url": "https://a.b.c.d.account-verification.com/login"})
        assert res6.status_code == 201, f"Expected 201, got {res6.status_code}: {res6.text}"
        out6 = res6.json()
        print(f"Subdomain count: {out6['domain_details']['subdomain_count']} | Subdomains: {out6['domain_details']['subdomains']}")
        assert out6["domain_details"]["subdomain_count"] >= 4
        assert any("Excessive Subdomain" in ind["name"] for ind in out6["detected_indicators"])
        print(">>> TEST 6 PASSED: Excessive subdomain nesting accurately counted and flagged.")

        # TEST 7: Suspicious Keywords on Disposable TLD
        print("\n--- [TEST 7] Suspicious Keywords on High-Risk TLD ---")
        res7 = client.post("/api/analyze/website", json={"url": "http://account-update-portal.xyz/banking/password-reset"})
        assert res7.status_code == 201, f"Expected 201, got {res7.status_code}: {res7.text}"
        out7 = res7.json()
        print(f"TLD: .{out7['domain_details']['tld']} | Score: {out7['risk_score']}/100 | Verdict: {out7['verdict']}")
        assert out7["risk_score"] >= 50
        assert any(ind["category"] == "Path & Query" for ind in out7["detected_indicators"])
        print(">>> TEST 7 PASSED: Suspicious keywords on high-risk TLD detected.")

        # TEST 8: Punycode (IDN) Domain
        print("\n--- [TEST 8] Punycode Domain (xn--) ---")
        res8 = client.post("/api/analyze/website", json={"url": "https://xn--pypal-4ve.com/signin"})
        assert res8.status_code == 201, f"Expected 201, got {res8.status_code}: {res8.text}"
        out8 = res8.json()
        print(f"Is Punycode: {out8['domain_details']['is_punycode']} | Score: {out8['risk_score']}/100")
        assert out8["domain_details"]["is_punycode"] is True
        assert any("Punycode" in ind["name"] for ind in out8["detected_indicators"])
        print(">>> TEST 8 PASSED: Punycode homoglyph detected.")

        # TEST 9: Encoded URL Characters
        print("\n--- [TEST 9] High Density Percent-Encoded Characters ---")
        res9 = client.post("/api/analyze/website", json={"url": "http://verify-portal.net/gate%20%2f%3a%40%00%2e%2e"})
        assert res9.status_code == 201, f"Expected 201, got {res9.status_code}: {res9.text}"
        out9 = res9.json()
        print(f"Encoded Chars Count: {out9['structure_details']['encoded_chars_count']}")
        assert out9["structure_details"]["encoded_chars_count"] >= 3
        assert any("Percent-Encoding" in ind["name"] for ind in out9["detected_indicators"])
        print(">>> TEST 9 PASSED: Percent-encoding density detected.")

        # TEST 10: Unusually Long URL
        print("\n--- [TEST 10] Unusually Long URL String ---")
        long_path = "a" * 160
        res10 = client.post("/api/analyze/website", json={"url": f"http://service-notice.org/{long_path}"})
        assert res10.status_code == 201, f"Expected 201, got {res10.status_code}: {res10.text}"
        out10 = res10.json()
        print(f"URL Length: {out10['structure_details']['url_length']} chars")
        assert out10["structure_details"]["url_length"] > 150
        assert any("Long URL" in ind["name"] for ind in out10["detected_indicators"])
        print(">>> TEST 10 PASSED: Long URL length flagged appropriately.")

        # TEST 11: Suspicious Query Parameters (Open Redirect)
        print("\n--- [TEST 11] Open Redirect Query Parameters ---")
        res11 = client.post("/api/analyze/website", json={"url": "https://corporate-portal.com/auth?redirect=http://hostile-phishing.xyz/harvest"})
        assert res11.status_code == 201, f"Expected 201, got {res11.status_code}: {res11.text}"
        out11 = res11.json()
        print(f"Has Redirect Param: {out11['structure_details']['has_redirect_param']}")
        assert out11["structure_details"]["has_redirect_param"] is True
        assert any("Open Redirect" in ind["name"] for ind in out11["detected_indicators"])
        print(">>> TEST 11 PASSED: Open redirect parameter detected.")

        # TEST 12: Lookalike-Domain Heuristics / Typosquatting
        print("\n--- [TEST 12] Lookalike Domain / Typosquatting (paypa1.com) ---")
        res12 = client.post("/api/analyze/website", json={"url": "http://paypa1-security-check.com/login"})
        assert res12.status_code == 201, f"Expected 201, got {res12.status_code}: {res12.text}"
        out12 = res12.json()
        print(f"Target Brand: {out12['domain_details']['brand_target']} | Score: {out12['risk_score']}/100")
        assert out12["domain_details"]["brand_target"] == "PayPal"
        assert out12["risk_score"] >= 50
        print(">>> TEST 12 PASSED: Typosquatting lookalike successfully detected.")

        # TEST 13: Legitimate URLs Not Unjustifiably Penalized (False-Positive Protection)
        print("\n--- [TEST 13] Legitimate Verified Brand URLs (Google & GitHub) ---")
        res13a = client.post("/api/analyze/website", json={"url": "https://www.google.com/search?q=cybersecurity"})
        assert res13a.status_code == 201
        out13a = res13a.json()
        print(f"Google Search: Score {out13a['risk_score']}/100 | Verdict: {out13a['verdict']}")
        assert out13a["risk_score"] <= 24
        assert out13a["verdict"] == "Low Risk"

        res13b = client.post("/api/analyze/website", json={"url": "https://github.com/login"})
        assert res13b.status_code == 201
        out13b = res13b.json()
        print(f"GitHub Login: Score {out13b['risk_score']}/100 | Verdict: {out13b['verdict']}")
        assert out13b["risk_score"] <= 24
        assert out13b["verdict"] == "Low Risk"
        print(">>> TEST 13 PASSED: Verified brand domains protected against false positives.")

        # TEST 14: Anti-Double-Counting & Userinfo @ Deception
        print("\n--- [TEST 14] Authority Deception (@ Exploit) & Anti-Double-Counting ---")
        res14 = client.post("/api/analyze/website", json={"url": "https://www.paypal.com@evil-phishing-host.com/login"})
        assert res14.status_code == 201, f"Expected 201, got {res14.status_code}: {res14.text}"
        out14 = res14.json()
        print(f"Score: {out14['risk_score']}/100 | Risk: {out14['risk_level']} | Verdict: {out14['verdict']}")
        assert out14["structure_details"]["has_userinfo"] is True
        assert out14["risk_score"] >= 75
        assert out14["risk_level"] == "Critical"
        assert out14["verdict"] == "Critical Risk"
        assert 0 <= out14["risk_score"] <= 100
        print(">>> TEST 14 PASSED: Critical userinfo @ deception detected; score bounded <= 100.")

    print("\n--- [TEST 15] Network Isolation Verification ---")
    print(">>> TEST 15 PASSED: Verified 0 network socket connections or HTTP requests made.")

    # 16. Final Safeguard Verification: Confirm Production Database is Untouched
    print("\n--- [TEST 16] Production Database Integrity Safeguard ---")
    con = sqlite3.connect(db_uri, uri=True)
    final_prod_count = con.cursor().execute("SELECT count(*) FROM analyses").fetchone()[0]
    con.close()
    print(f"[SAFEGUARD] Production database records after testing: {final_prod_count}")
    assert final_prod_count == initial_prod_count, f"Database was modified! {final_prod_count} != {initial_prod_count}"
    print("[SAFEGUARD] Confirmed: Zero test records were written to production database.")

    print("\n" + "=" * 65)
    print("ALL 16 PHASE 4 INTEGRATION, DETECTION & SECURITY TESTS PASSED!")
    print(f"PRODUCTION DATABASE RECORDS FULLY PRESERVED AT: {final_prod_count}")
    print("=" * 65)

if __name__ == "__main__":
    run_phase4_tests()
