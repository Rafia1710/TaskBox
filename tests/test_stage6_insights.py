"""
test_stage6_insights.py - Automated checks for Stage 6 (Insights Charts, Power BI CSV & Privacy).

Run with: python tests/test_stage6_insights.py
"""

import csv
import io
import os
import re
import sys

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

TEST_DB = os.path.join(PROJECT_DIR, "instance", "test_stage6.db")
if os.path.exists(TEST_DB):
    os.remove(TEST_DB)
os.environ["TRUST_BOX_DB"] = TEST_DB
os.environ["TRUST_BOX_SECRET_KEY"] = "stage6-test-secret-key"

from app import create_app
from db import query_one
from seed_data import seed_database


def get_csrf(client, path):
    resp = client.get(path)
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', resp.get_data(as_text=True))
    assert match, f"No CSRF token found on {path}"
    return match.group(1)


def login_as(client, role, identifier, password="TrustBox@2026"):
    path = "/admin/login" if role == "admin" else f"/login/{role}"
    token = get_csrf(client, path)
    return client.post(
        path,
        data={"csrf_token": token, "identifier": identifier, "password": password},
        follow_redirects=True,
    )


def logout(client):
    token = get_csrf(client, "/privacy")
    # /privacy is public; fetch token from a logged-in page instead
    resp = client.get("/insights")
    if resp.status_code != 200:
        resp = client.get("/dashboard")
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', resp.get_data(as_text=True))
    client.post("/logout", data={"csrf_token": match.group(1)})


def run_tests():
    seed_database(TEST_DB)
    app = create_app({"TESTING": True, "DATABASE_PATH": TEST_DB})
    client = app.test_client()

    # 1. Student cannot view /insights or download CSV (403)
    login_as(client, "student", "ananya.23cse001@sunrisecollege.edu")
    assert client.get("/insights").status_code == 403
    assert client.get("/insights/export.csv").status_code == 403
    print("[PASS] Students are blocked (403) from Insights and CSV export.")

    logout(client)

    # 2. Principal can view Insights charts
    login_as(client, "teacher", "principal@sunrisecollege.edu")
    resp = client.get("/insights")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    for section in ("By Type", "By Status", "By Committee / Office", "By Urgency & Language", "Export Power BI CSV"):
        assert section in html, f"Missing chart section: {section}"
    print("[PASS] Principal Insights dashboard renders all summary cards and charts.")

    # 3. Export CSV and verify NO names, IDs, titles, or complaint text appear!
    csv_resp = client.get("/insights/export.csv")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.content_type
    csv_text = csv_resp.get_data(as_text=True)

    forbidden_values = [
        "Ananya Sharma",
        "Rahul Verma",
        "Karthikeya Naidu",
        "Sneha Patel",
        "Dr. Kavita Rao",
        "Dr. Suresh Reddy",
        "Prof. Rajesh Kumar",
        "23CSE001",
        "EMP101",
        "ananya.23cse001@sunrisecollege.edu",
        "9100000001",
        "Unfair lab internal marking",
        "Room 308",
        "Lab Test 2",
        "Inappropriate comments",
    ]
    for val in forbidden_values:
        assert val not in csv_text, f"Privacy leak in CSV export: found '{val}'"

    reader = csv.DictReader(io.StringIO(csv_text))
    rows = list(reader)
    assert len(rows) == 6
    assert "submission_id" in reader.fieldnames
    assert "me_too_count" in reader.fieldnames
    assert "rating" in reader.fieldnames
    assert "title" not in reader.fieldnames and "body" not in reader.fieldnames
    print("[PASS] Power BI CSV export contains all 6 anonymous rows and zero personal/text data.")

    # 4. CSV_EXPORT logged in audit_logs
    audit_row = query_one("SELECT id, details FROM audit_logs WHERE action = 'CSV_EXPORT'", db_path=TEST_DB)
    assert audit_row is not None
    assert "rows=6" in audit_row["details"]
    print("[PASS] CSV export is recorded in audit_logs.")

    # 5. Admin & HOD can also access Insights
    logout(client)
    login_as(client, "admin", "admin@sunrisecollege.edu")
    assert client.get("/insights").status_code == 200
    print("[PASS] Admin can open Insights dashboard.")

    # 6. README.md exists and mentions key setup steps
    readme_path = os.path.join(PROJECT_DIR, "README.md")
    assert os.path.exists(readme_path)
    with open(readme_path, "r", encoding="utf-8") as f:
        readme = f.read()
    assert "Speak up, safely" in readme and "SCE-2026-TRUST" in readme and "Power BI" in readme
    print("[PASS] Beginner-friendly README.md is present and complete.")

    print("\nAll Stage 6 tests passed!")


if __name__ == "__main__":
    run_tests()
