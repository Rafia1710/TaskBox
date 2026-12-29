"""
test_stage4_followup.py - Automated checks for Stage 4 (Authority Review & Follow-up).

Run with: python tests/test_stage4_followup.py
"""

import os
import re
import sys

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

TEST_DB = os.path.join(PROJECT_DIR, "instance", "test_stage4.db")
if os.path.exists(TEST_DB):
    os.remove(TEST_DB)
os.environ["TRUST_BOX_DB"] = TEST_DB
os.environ["TRUST_BOX_SECRET_KEY"] = "stage4-test-secret-key"

from app import create_app
from db import execute_sql, query_one
from seed_data import seed_database


def get_csrf(client, path):
    resp = client.get(path)
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', resp.get_data(as_text=True))
    assert match, f"No CSRF token found on {path}"
    return match.group(1)


def login_as(client, role, identifier, password="TrustBox@2026"):
    token = get_csrf(client, f"/login/{role}")
    client.post(
        f"/login/{role}",
        data={"csrf_token": token, "identifier": identifier, "password": password},
        follow_redirects=True,
    )


def logout(client):
    token = get_csrf(client, "/dashboard")
    client.post("/logout", data={"csrf_token": token})


def run_tests():
    seed_database(TEST_DB)
    app = create_app({"TESTING": True, "DATABASE_PATH": TEST_DB})
    client = app.test_client()

    sub1_id = query_one("SELECT id FROM submissions WHERE title = 'Unfair lab internal marking'", db_path=TEST_DB)["id"]
    sub2_id = query_one("SELECT id FROM submissions WHERE title = 'Seniors blocking hostel corridor after 10 PM'", db_path=TEST_DB)["id"]
    principal_id = query_one("SELECT id FROM users WHERE role = 'principal'", db_path=TEST_DB)["id"]
    hod_cse_id = query_one("SELECT id FROM users WHERE email = 'hod.cse@sunrisecollege.edu'", db_path=TEST_DB)["id"]
    ananya_id = query_one("SELECT id FROM users WHERE email = 'ananya.23cse001@sunrisecollege.edu'", db_path=TEST_DB)["id"]

    # 1. HOD updates status to 'action_taken' and releases complaint #1 to accused
    login_as(client, "teacher", "hod.cse@sunrisecollege.edu")
    token = get_csrf(client, f"/submission/{sub1_id}")
    resp = client.post(
        f"/authority/submission/{sub1_id}/status",
        data={"csrf_token": token, "status": "action_taken"},
        follow_redirects=True,
    )
    assert "Action Taken" in resp.get_data(as_text=True)
    assert "width: 75%" in resp.get_data(as_text=True)

    token = get_csrf(client, f"/submission/{sub1_id}")
    resp = client.post(
        f"/authority/submission/{sub1_id}/release-accused",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert "released to the accused" in resp.get_data(as_text=True)
    print("[PASS] Authority updated status (75% progress bar) and released complaint to accused.")

    # Authority Review Queue filter works
    review_html = client.get("/authority/review?status=action_taken").get_data(as_text=True)
    assert "Unfair lab internal marking" in review_html
    assert "Ananya Sharma" not in review_html
    print("[PASS] Authority Review Queue filters cleanly without exposing sender identity.")

    # 2. Accused logs in, views released complaint anonymously, and posts a reply
    logout(client)
    login_as(client, "teacher", "rajesh.cse@sunrisecollege.edu")
    acc_html = client.get(f"/submission/{sub1_id}").get_data(as_text=True)
    assert "Unfair lab internal marking" in acc_html
    assert "Ananya Sharma" not in acc_html
    token = get_csrf(client, f"/submission/{sub1_id}")
    resp = client.post(
        f"/submission/{sub1_id}/reply",
        data={"csrf_token": token, "message": "I will share the lab evaluation rubric tomorrow."},
        follow_redirects=True,
    )
    assert "I will share the lab evaluation rubric tomorrow." in resp.get_data(as_text=True)
    print("[PASS] Released complaint is visible to accused and accepts their reply anonymously.")

    # 3. Principal replies on escalated case #2 -> highlighted with reply-principal
    logout(client)
    login_as(client, "teacher", "principal@sunrisecollege.edu")
    token = get_csrf(client, f"/submission/{sub2_id}")
    resp = client.post(
        f"/submission/{sub2_id}/reply",
        data={"csrf_token": token, "message": "Principal inspection scheduled tonight."},
        follow_redirects=True,
    )
    html = resp.get_data(as_text=True)
    assert "reply-principal" in html
    assert "Principal inspection scheduled tonight." in html
    print("[PASS] Principal's reply is highlighted on the thread.")

    # 4. Automatic overdue & escalation: normal escalates, Principal-accused NEVER escalates to Principal!
    normal_overdue_id = execute_sql(
        """
        INSERT INTO submissions (
            sender_id, category, title, body, receiver_type, receiver_user_id,
            urgency, deadline_at, status, is_overdue, escalated_to_principal
        ) VALUES (?, 'complaint', 'Past deadline normal case', 'Needs escalation', 'hod', ?, 'normal', datetime('now', '-2 days'), 'submitted', 0, 0)
        """,
        (ananya_id, hod_cse_id),
        db_path=TEST_DB,
    )
    principal_accused_id = execute_sql(
        """
        INSERT INTO submissions (
            sender_id, category, title, body, receiver_type, receiver_user_id, accused_user_id,
            urgency, deadline_at, status, is_overdue, escalated_to_principal
        ) VALUES (?, 'complaint', 'Past deadline against Principal', 'Must not escalate to accused Principal', 'hod', ?, ?, 'urgent', datetime('now', '-1 day'), 'submitted', 0, 0)
        """,
        (ananya_id, hod_cse_id, principal_id),
        db_path=TEST_DB,
    )
    client.get("/inbox")
    row_normal = query_one("SELECT is_overdue, escalated_to_principal FROM submissions WHERE id = ?", (normal_overdue_id,), db_path=TEST_DB)
    row_p_acc = query_one("SELECT is_overdue, escalated_to_principal FROM submissions WHERE id = ?", (principal_accused_id,), db_path=TEST_DB)
    assert row_normal["is_overdue"] == 1 and row_normal["escalated_to_principal"] == 1
    assert row_p_acc["is_overdue"] == 1 and row_p_acc["escalated_to_principal"] == 0
    print("[PASS] Overdue complaints auto-escalate to Principal, EXCEPT when Principal is the accused.")

    # 5. Redact & publish a new college problem to the 'Me too' board
    unpub_problem_id = execute_sql(
        """
        INSERT INTO submissions (
            sender_id, category, title, body, receiver_type, receiver_user_id,
            urgency, deadline_at, status
        ) VALUES (?, 'problem', 'Broken projector in Seminar Hall', 'I am Ananya from 23CSE001 and projector died.', 'hod', ?, 'normal', datetime('now', '+5 days'), 'submitted')
        """,
        (ananya_id, hod_cse_id),
        db_path=TEST_DB,
    )
    logout(client)
    login_as(client, "teacher", "hod.cse@sunrisecollege.edu")
    token = get_csrf(client, f"/submission/{unpub_problem_id}")
    resp = client.post(
        f"/authority/submission/{unpub_problem_id}/publish-problem",
        data={
            "csrf_token": token,
            "action": "publish",
            "public_redacted_text": "The Seminar Hall projector stops displaying slides during lectures.",
            "confirm_redacted": "1",
        },
        follow_redirects=True,
    )
    assert "Published redacted problem" in resp.get_data(as_text=True)
    board_html = client.get("/problems").get_data(as_text=True)
    assert "Seminar Hall projector stops displaying slides" in board_html
    assert "23CSE001" not in board_html
    print("[PASS] Authority redacted & published problem to 'Me too' board without identifying details.")

    # 6. Close complaint #1, then sender tests 1/day reminder on open case, rating + 1-time reopen on closed case
    token = get_csrf(client, f"/submission/{sub1_id}")
    client.post(f"/authority/submission/{sub1_id}/status", data={"csrf_token": token, "status": "closed"}, follow_redirects=True)

    logout(client)
    login_as(client, "student", "ananya.23cse001@sunrisecollege.edu")

    # Reminder limit (1/day) on open normal_overdue_id
    token = get_csrf(client, f"/submission/{normal_overdue_id}")
    resp1 = client.post(f"/submission/{normal_overdue_id}/remind", data={"csrf_token": token}, follow_redirects=True)
    assert "Reminder sent" in resp1.get_data(as_text=True)
    token = get_csrf(client, f"/submission/{normal_overdue_id}")
    resp2 = client.post(f"/submission/{normal_overdue_id}/remind", data={"csrf_token": token}, follow_redirects=True)
    assert "one reminder per day" in resp2.get_data(as_text=True)
    print("[PASS] Sender can send exactly one reminder per day.")

    # Rate closed case #1
    token = get_csrf(client, f"/submission/{sub1_id}")
    resp = client.post(
        f"/submission/{sub1_id}/rate",
        data={"csrf_token": token, "rating": "4", "rating_comment": "Fair review overall."},
        follow_redirects=True,
    )
    assert "4 / 5" in resp.get_data(as_text=True)

    # Reopen once succeeds
    token = get_csrf(client, f"/submission/{sub1_id}")
    resp = client.post(
        f"/submission/{sub1_id}/reopen",
        data={"csrf_token": token, "reopen_reason": "Rubric still not posted."},
        follow_redirects=True,
    )
    assert "Case reopened" in resp.get_data(as_text=True)

    # Close again and verify SECOND reopen is blocked
    execute_sql("UPDATE submissions SET status = 'closed' WHERE id = ?", (sub1_id,), db_path=TEST_DB)
    token = get_csrf(client, f"/submission/{sub1_id}")
    resp = client.post(
        f"/submission/{sub1_id}/reopen",
        data={"csrf_token": token, "reopen_reason": "Trying second time"},
        follow_redirects=True,
    )
    assert "already been reopened once" in resp.get_data(as_text=True)
    print("[PASS] Closed case rating and one-time reopen rule work cleanly.")

    # 7. Search & filter on Sent
    sent_html = client.get("/sent?q=library&category=suggestion").get_data(as_text=True)
    assert "Keep central library open until 10 PM" in sent_html
    assert "Unfair lab internal marking" not in sent_html
    print("[PASS] Search and category/status filtering work on Sent.")

    print("\nAll Stage 4 tests passed!")


if __name__ == "__main__":
    run_tests()
