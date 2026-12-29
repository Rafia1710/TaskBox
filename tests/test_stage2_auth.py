"""
test_stage2_auth.py - Automated checks for Stage 2 (Registration, Login, Committees & Approvals).

Run with: python tests/test_stage2_auth.py
"""

import io
import os
import re
import sys
from contextlib import redirect_stdout

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

# Point DB to a separate Stage 2 test database BEFORE importing app modules
TEST_DB = os.path.join(PROJECT_DIR, "instance", "test_stage2.db")
if os.path.exists(TEST_DB):
    os.remove(TEST_DB)
os.environ["TRUST_BOX_DB"] = TEST_DB
os.environ["TRUST_BOX_SECRET_KEY"] = "stage2-test-secret-key"

from app import create_app
from db import execute_sql, query_one
from seed_data import seed_database


def get_csrf(client, path):
    """Fetch a GET page and extract its hidden csrf_token input value."""
    resp = client.get(path)
    html = resp.get_data(as_text=True)
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match, f"No CSRF token found on {path}"
    return match.group(1)


def extract_otp(console_text):
    match = re.search(r"verification code is:\s*(\d{6})", console_text)
    assert match, f"Could not find OTP in console output:\n{console_text}"
    return match.group(1)


def extract_reset_path(console_text):
    match = re.search(r"https?://[^/\s]+(/reset-password/[A-Za-z0-9_\-]+)", console_text)
    assert match, f"Could not find reset link in console output:\n{console_text}"
    return match.group(1)


def run_tests():
    seed_database(TEST_DB)
    app = create_app({"TESTING": True, "DATABASE_PATH": TEST_DB})
    client = app.test_client()

    # 1. Home page shows Student, Parent, Teacher
    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "Student" in body and "Parent" in body and "Teacher" in body
    assert "Speak up, safely" in body
    print("[PASS] Home page renders role selector (Student, Parent, Teacher).")

    # 2. CSRF blocks POST without token
    bad_post = client.post("/login/student", data={"identifier": "a@b.com", "password": "x"})
    assert bad_post.status_code == 400
    print("[PASS] CSRF protection blocks POST without valid token.")

    # 3. Outsider student registration blocked
    token = get_csrf(client, "/register/student")
    resp = client.post(
        "/register/student",
        data={
            "csrf_token": token,
            "full_name": "Random Outsider",
            "email": "outsider@gmail.com",
            "phone": "9999988888",
            "official_id": "99FAKE01",
            "year_of_study": "2",
            "college_code": "SCE-2026-TRUST",
            "password": "Password123",
            "confirm_password": "Password123",
        },
        follow_redirects=True,
    )
    assert "Outsiders cannot register" in resp.get_data(as_text=True)
    print("[PASS] Outsider registration blocked by college records check.")

    # 4. Expired college code rejected
    token = get_csrf(client, "/register/student")
    resp = client.post(
        "/register/student",
        data={
            "csrf_token": token,
            "full_name": "Vikram Joshi",
            "email": "vikram.new@sunrisecollege.edu",
            "phone": "9100000005",
            "official_id": "25CSE005",
            "year_of_study": "1",
            "college_code": "SCE-2025-OLD",
            "password": "Password123",
            "confirm_password": "Password123",
        },
        follow_redirects=True,
    )
    assert "Invalid or expired college code" in resp.get_data(as_text=True)
    print("[PASS] Expired college code rejected.")

    # 5. Valid student signup -> console OTP -> verify -> login by PHONE
    buf = io.StringIO()
    token = get_csrf(client, "/register/student")
    with redirect_stdout(buf):
        resp = client.post(
            "/register/student",
            data={
                "csrf_token": token,
                "full_name": "Vikram Joshi",
                "email": "vikram.new@sunrisecollege.edu",
                "phone": "9100000005",
                "official_id": "25CSE005",
                "year_of_study": "1",
                "college_code": "SCE-2026-TRUST",
                "password": "Password123",
                "confirm_password": "Password123",
            },
            follow_redirects=True,
        )
    assert "Verify Your Email" in resp.get_data(as_text=True)
    otp = extract_otp(buf.getvalue())

    token = get_csrf(client, "/verify-otp")
    resp = client.post("/verify-otp", data={"csrf_token": token, "otp_code": otp}, follow_redirects=True)
    assert "Email verified" in resp.get_data(as_text=True)

    token = get_csrf(client, "/login/student")
    resp = client.post(
        "/login/student",
        data={"csrf_token": token, "identifier": "9100000005", "password": "Password123"},
        follow_redirects=True,
    )
    assert "Welcome, Vikram Joshi" in resp.get_data(as_text=True)
    print("[PASS] Valid student signup, OTP verification, and login by phone work.")

    # 6. Student requests to join 2 committees
    ncc = query_one("SELECT id FROM committees WHERE name = 'NCC'", db_path=TEST_DB)["id"]
    nss = query_one("SELECT id FROM committees WHERE name = 'NSS'", db_path=TEST_DB)["id"]
    token = get_csrf(client, "/committees")
    client.post("/committees", data={"csrf_token": token, "committee_id": ncc, "member_role": "member"})
    token = get_csrf(client, "/committees")
    client.post("/committees", data={"csrf_token": token, "committee_id": nss, "member_role": "head"})
    cnt = query_one(
        "SELECT COUNT(*) AS c FROM committee_members WHERE user_id = (SELECT id FROM users WHERE phone = '9100000005')",
        db_path=TEST_DB,
    )["c"]
    assert cnt == 2
    print("[PASS] Student can request to join multiple committees as Member/Head.")

    # Logout Vikram
    token = get_csrf(client, "/dashboard")
    client.post("/logout", data={"csrf_token": token})

    # 7. Unapproved parent is blocked from logging in
    token = get_csrf(client, "/login/parent")
    resp = client.post(
        "/login/parent",
        data={"csrf_token": token, "identifier": "ramesh.parent@example.com", "password": "TrustBox@2026"},
        follow_redirects=True,
    )
    assert "waiting for approval" in resp.get_data(as_text=True)
    print("[PASS] Unapproved parent account cannot log in.")

    # 8. Separate Admin login works, and Admin CANNOT open password resets (403)
    token = get_csrf(client, "/admin/login")
    resp = client.post(
        "/admin/login",
        data={"csrf_token": token, "identifier": "admin@sunrisecollege.edu", "password": "TrustBox@2026"},
        follow_redirects=True,
    )
    assert "Admin Control Panel" in resp.get_data(as_text=True)
    assert client.get("/approvals/password-resets").status_code == 403
    print("[PASS] Admin logs in separately and is blocked (403) from password reset approvals.")

    token = get_csrf(client, "/admin/")
    client.post("/logout", data={"csrf_token": token})

    # 9. Principal logs in, approves parent, approves password reset, link resets password
    token = get_csrf(client, "/login/teacher")
    resp = client.post(
        "/login/teacher",
        data={"csrf_token": token, "identifier": "principal@sunrisecollege.edu", "password": "TrustBox@2026"},
        follow_redirects=True,
    )
    assert "Welcome, Dr. Kavita Rao" in resp.get_data(as_text=True)

    ramesh_id = query_one("SELECT id FROM users WHERE email = 'ramesh.parent@example.com'", db_path=TEST_DB)["id"]
    token = get_csrf(client, "/approvals/parents")
    resp = client.post(f"/approvals/parents/{ramesh_id}/approve", data={"csrf_token": token}, follow_redirects=True)
    assert "Approved parent account" in resp.get_data(as_text=True)

    reset_id = query_one("SELECT id FROM password_resets WHERE status = 'pending'", db_path=TEST_DB)["id"]
    buf = io.StringIO()
    token = get_csrf(client, "/approvals/password-resets")
    with redirect_stdout(buf):
        resp = client.post(
            f"/approvals/password-resets/{reset_id}/approve",
            data={"csrf_token": token},
            follow_redirects=True,
        )
    reset_path = extract_reset_path(buf.getvalue())
    print("[PASS] Principal approved parent account and issued password reset link.")

    token = get_csrf(client, "/dashboard")
    client.post("/logout", data={"csrf_token": token})

    # Reset Rahul's password using the one-time link
    token = get_csrf(client, reset_path)
    resp = client.post(
        reset_path,
        data={"csrf_token": token, "password": "NewPassword9", "confirm_password": "NewPassword9"},
        follow_redirects=True,
    )
    assert "password has been updated" in resp.get_data(as_text=True)

    # Login as Rahul with new password
    token = get_csrf(client, "/login/student")
    resp = client.post(
        "/login/student",
        data={"csrf_token": token, "identifier": "rahul.23ece002@sunrisecollege.edu", "password": "NewPassword9"},
        follow_redirects=True,
    )
    assert "Welcome, Rahul Verma" in resp.get_data(as_text=True)
    print("[PASS] One-time reset link updates password and works for login.")

    # 10. Expired yearly access redirects to /renew
    execute_sql("UPDATE users SET valid_until_year = 2025 WHERE email = 'rahul.23ece002@sunrisecollege.edu'", db_path=TEST_DB)
    resp = client.get("/dashboard", follow_redirects=True)
    assert "Renew Yearly Access" in resp.get_data(as_text=True)
    print("[PASS] Outdated yearly access redirects user to /renew.")

    # Renew with active code + OTP
    buf = io.StringIO()
    token = get_csrf(client, "/renew")
    with redirect_stdout(buf):
        client.post("/renew", data={"csrf_token": token, "college_code": "SCE-2026-TRUST"}, follow_redirects=True)
    otp = extract_otp(buf.getvalue())
    token = get_csrf(client, "/verify-otp")
    resp = client.post("/verify-otp", data={"csrf_token": token, "otp_code": otp}, follow_redirects=True)
    assert "Yearly renewal complete" in resp.get_data(as_text=True)
    print("[PASS] Yearly renewal with college code + OTP succeeds.")

    token = get_csrf(client, "/dashboard")
    client.post("/logout", data={"csrf_token": token})

    # 11. Lockout after 5 failed attempts
    for _ in range(5):
        token = get_csrf(client, "/login/student")
        resp = client.post(
            "/login/student",
            data={"csrf_token": token, "identifier": "ananya.23cse001@sunrisecollege.edu", "password": "WrongPassword1"},
            follow_redirects=True,
        )
    assert "temporarily locked" in resp.get_data(as_text=True)
    print("[PASS] Account temporarily locks after 5 failed login attempts.")

    print("\nAll Stage 2 tests passed!")


if __name__ == "__main__":
    run_tests()
