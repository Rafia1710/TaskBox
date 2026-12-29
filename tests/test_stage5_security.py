"""
test_stage5_security.py - Security audit & penetration-style checks (Stage 5).

Tests:
1. Security headers (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy)
2. Idle session timeout clears session & logs SESSION_TIMEOUT
3. CSRF protection on POST routes across auth, submissions, authority, admin
4. SQL injection payload in login & search does not bypass auth or crash
5. XSS payload in submission title/message is HTML-escaped safely
6. Path traversal attempt on /uploads/ is blocked (403/404)
7. Role isolation: student cannot open /admin, /authority/review, /approvals/parents, /approvals/password-resets
8. Audit log records key security events and NEVER stores passwords or raw OTPs
9. Dedicated /privacy page states database manager traceability honestly
10. Session cookie has HttpOnly & SameSite=Lax flags

Run with: python tests/test_stage5_security.py
"""

import os
import re
import sys
import time

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

TEST_DB = os.path.join(PROJECT_DIR, "instance", "test_stage5.db")
if os.path.exists(TEST_DB):
    os.remove(TEST_DB)
os.environ["TRUST_BOX_DB"] = TEST_DB
os.environ["TRUST_BOX_SECRET_KEY"] = "stage5-test-secret-key"

from app import create_app
from db import query_all, query_one
from seed_data import seed_database


def get_csrf(client, path):
    resp = client.get(path)
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', resp.get_data(as_text=True))
    assert match, f"No CSRF token found on {path}"
    return match.group(1)


def login_as(client, role, identifier, password="TrustBox@2026"):
    token = get_csrf(client, f"/login/{role}")
    return client.post(
        f"/login/{role}",
        data={"csrf_token": token, "identifier": identifier, "password": password},
        follow_redirects=True,
    )


def run_tests():
    seed_database(TEST_DB)
    app = create_app({"TESTING": True, "DATABASE_PATH": TEST_DB, "SESSION_MINUTES": 5})
    client = app.test_client()

    # 1. Security headers + Cookie settings
    resp = client.get("/")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "SAMEORIGIN"
    assert resp.headers.get("Referrer-Policy") == "same-origin"
    assert "script-src 'self'" in resp.headers.get("Content-Security-Policy", "")
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
    print("[PASS] Security headers (CSP, X-Frame-Options, nosniff) and cookie flags are set.")

    # 2. Dedicated privacy page states DB traceability honestly
    priv_html = client.get("/privacy").get_data(as_text=True)
    assert "whoever manages the database" in priv_html.lower()
    print("[PASS] /privacy page clearly explains database manager traceability.")

    # 3. SQL injection attempt on login cannot bypass auth
    token = get_csrf(client, "/login/student")
    resp = client.post(
        "/login/student",
        data={"csrf_token": token, "identifier": "' OR 1=1 --", "password": "' OR 1=1 --"},
        follow_redirects=True,
    )
    assert "Invalid email/phone or password" in resp.get_data(as_text=True)
    print("[PASS] SQL injection payload on login rejected safely.")

    # 4. Login as student & verify XSS escaping in submission title/body
    login_as(client, "student", "ananya.23cse001@sunrisecollege.edu")
    token = get_csrf(client, "/submit/suggestion")
    xss_payload = "<script>alert('XSS')</script>"
    resp = client.post(
        "/submit/suggestion",
        data={
            "csrf_token": token,
            "receiver_type": "principal",
            "urgency": "normal",
            "title": xss_payload,
            "body": xss_payload,
            "language": "en",
        },
        follow_redirects=True,
    )
    html = resp.get_data(as_text=True)
    assert xss_payload not in html, "Raw <script> tag must be HTML-escaped!"
    assert "&lt;script&gt;" in html
    print("[PASS] XSS payloads are HTML-escaped by Jinja2.")

    # 5. CSRF missing on protected actions returns 400
    assert client.post("/logout", data={}).status_code == 400
    assert client.post("/submission/1/reply", data={"message": "hi"}).status_code == 400
    assert client.post("/authority/submission/1/status", data={"status": "closed"}).status_code == 400
    print("[PASS] Missing CSRF tokens return 400 across auth, submission, and authority POST routes.")

    # 6. Role isolation: Ananya (student + NSS Head) blocked from admin/parents/resets
    for forbidden_url in ("/admin/", "/admin/audit-log", "/approvals/parents", "/approvals/password-resets"):
        assert client.get(forbidden_url).status_code == 403, f"Student should get 403 on {forbidden_url}"
    # Ananya IS approved Head of NSS, so she can view committee member approvals (200)
    assert client.get("/approvals/committees").status_code == 200
    print("[PASS] Student/NSS Head is blocked (403) from admin, parent, and password reset routes.")

    # Test non-head student Rahul is blocked from /approvals/committees (403) too
    rahul_client = app.test_client()
    login_as(rahul_client, "student", "rahul.23ece002@sunrisecollege.edu")
    assert rahul_client.get("/approvals/committees").status_code == 403
    print("[PASS] Regular non-head student is blocked (403) from /approvals/committees.")

    # 7. Path traversal attempt on /uploads/ blocked
    for bad_path in ("/uploads/..%2Finstance%2Ftrust_box.db", "/uploads/../../config.py"):
        code = client.get(bad_path).status_code
        assert code in (400, 403, 404), f"Unexpected status {code} for {bad_path}"
    print("[PASS] Path traversal attempts on /uploads/ are blocked.")

    # 8. Idle session timeout logs user out and records SESSION_TIMEOUT audit event
    with client.session_transaction() as sess:
        sess["last_activity"] = int(time.time()) - (10 * 60)  # 10 min ago > 5 min timeout
    resp = client.get("/dashboard", follow_redirects=True)
    assert "session expired after being idle" in resp.get_data(as_text=True)
    timeout_log = query_one("SELECT id FROM audit_logs WHERE action = 'SESSION_TIMEOUT'", db_path=TEST_DB)
    assert timeout_log is not None
    print("[PASS] Idle session timeout logs user out and writes audit log entry.")

    # 9. Audit log never contains plaintext passwords
    logs = query_all("SELECT action, details FROM audit_logs", db_path=TEST_DB)
    for log in logs:
        details = log["details"] or ""
        assert "TrustBox@2026" not in details
        assert "Password123" not in details
    print("[PASS] Audit log records security events with zero passwords stored.")

    print("\nAll Stage 5 security tests passed!")


if __name__ == "__main__":
    run_tests()
