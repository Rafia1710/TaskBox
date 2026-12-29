"""
test_stage3_submissions.py - Automated checks for Stage 3 (Submissions & Privacy Rules).

Run with: python tests/test_stage3_submissions.py
"""

import io
import os
import re
import sys

from PIL import Image

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

TEST_DB = os.path.join(PROJECT_DIR, "instance", "test_stage3.db")
TEST_UPLOADS = os.path.join(PROJECT_DIR, "instance", "test_uploads_stage3")
if os.path.exists(TEST_DB):
    os.remove(TEST_DB)
os.environ["TRUST_BOX_DB"] = TEST_DB
os.environ["TRUST_BOX_UPLOADS"] = TEST_UPLOADS
os.environ["TRUST_BOX_SECRET_KEY"] = "stage3-test-secret-key"

from app import create_app
from db import query_one
from seed_data import seed_database


def get_csrf(client, path):
    resp = client.get(path)
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', resp.get_data(as_text=True))
    assert match, f"No CSRF token found on {path}"
    return match.group(1)


def login_as(client, portal_role, identifier, password="TrustBox@2026"):
    token = get_csrf(client, f"/login/{portal_role}")
    resp = client.post(
        f"/login/{portal_role}",
        data={"csrf_token": token, "identifier": identifier, "password": password},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    return resp


def logout(client):
    token = get_csrf(client, "/dashboard")
    client.post("/logout", data={"csrf_token": token})


def make_jpeg_with_exif():
    """Create a tiny JPEG carrying a fake EXIF Artist tag so we can verify stripping."""
    img = Image.new("RGB", (60, 60), color=(232, 111, 90))
    exif = img.getexif()
    exif[315] = "SecretStudentCamera"  # EXIF Artist tag
    exif[271] = "PhoneModelXYZ"        # EXIF Make tag
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif)
    buf.seek(0)
    return buf


def run_tests():
    seed_database(TEST_DB)
    app = create_app({"TESTING": True, "DATABASE_PATH": TEST_DB, "UPLOAD_FOLDER": TEST_UPLOADS})
    client = app.test_client()

    hod_cse_id = query_one("SELECT id FROM users WHERE email = 'hod.cse@sunrisecollege.edu'", db_path=TEST_DB)["id"]
    rajesh_id = query_one("SELECT id FROM users WHERE email = 'rajesh.cse@sunrisecollege.edu'", db_path=TEST_DB)["id"]
    anti_ragging_id = query_one("SELECT id FROM committees WHERE name = 'Anti-Ragging'", db_path=TEST_DB)["id"]
    icc_id = query_one("SELECT id FROM committees WHERE is_icc = 1", db_path=TEST_DB)["id"]

    # 1. Student logs in and sees full dashboard
    resp = login_as(client, "student", "ananya.23cse001@sunrisecollege.edu")
    html = resp.get_data(as_text=True)
    for label in ("Complaint", "Suggestion", "College Problem", "Sent", "Inbox"):
        assert label in html, f"Missing dashboard card: {label}"
    print("[PASS] Dashboard displays Complaint, Suggestion, College Problem, Sent, and Inbox.")

    # 2. Complaint directly to the accused is BLOCKED
    token = get_csrf(client, "/submit/complaint")
    resp = client.post(
        "/submit/complaint",
        data={
            "csrf_token": token,
            "receiver_type": "hod",
            "hod_user_id": hod_cse_id,
            "accused_user_id": hod_cse_id,
            "urgency": "normal",
            "title": "Blocked direct complaint",
            "body": "Should never go to accused HOD.",
            "language": "en",
        },
        follow_redirects=True,
    )
    assert "never be sent directly" in resp.get_data(as_text=True)
    print("[PASS] Complaint directly addressed to the accused is blocked.")

    # 3. Complaint to a committee whose Head IS the accused is BLOCKED
    token = get_csrf(client, "/submit/complaint")
    resp = client.post(
        "/submit/complaint",
        data={
            "csrf_token": token,
            "receiver_type": "committee",
            "committee_id": anti_ragging_id,
            "accused_user_id": rajesh_id,
            "urgency": "normal",
            "title": "Blocked committee head",
            "body": "Accused is head of Anti-Ragging.",
            "language": "en",
        },
        follow_redirects=True,
    )
    assert "Head of that committee" in resp.get_data(as_text=True)
    print("[PASS] Complaint routed to a committee headed by the accused is blocked.")

    # 4. Submission #1: Sexual harassment forced ONLY to ICC (even if HOD chosen!) + photo EXIF stripped
    photo_buf = make_jpeg_with_exif()
    token = get_csrf(client, "/submit/complaint")
    resp = client.post(
        "/submit/complaint",
        data={
            "csrf_token": token,
            "is_harassment": "1",
            "receiver_type": "hod",
            "hod_user_id": hod_cse_id,
            "urgency": "normal",
            "title": "ICC test harassment report",
            "body": "Testing confidential ICC routing with photo.",
            "language": "te",
            "photo": (photo_buf, "my_secret_camera_photo.jpg"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    detail_html = resp.get_data(as_text=True)
    assert "formal inquiry process may require" in detail_html
    sub_icc = query_one("SELECT * FROM submissions WHERE title = 'ICC test harassment report'", db_path=TEST_DB)
    assert sub_icc["receiver_committee_id"] == icc_id
    assert sub_icc["urgency"] == "urgent"
    assert sub_icc["photo_filename"] != "my_secret_camera_photo.jpg"
    saved_path = os.path.join(TEST_UPLOADS, sub_icc["photo_filename"])
    assert os.path.exists(saved_path)
    with Image.open(saved_path) as clean:
        assert len(clean.getexif()) == 0, "EXIF metadata must be stripped!"
    print("[PASS] Sexual harassment forced to ICC, photo saved with random name, and EXIF stripped.")

    # 5. Submission #2 & #3 -> then #4 BLOCKED by daily limit (3 submissions/day)
    token = get_csrf(client, "/submit/suggestion")
    resp = client.post(
        "/submit/suggestion",
        data={
            "csrf_token": token,
            "receiver_type": "principal",
            "urgency": "normal",
            "title": "Private library suggestion",
            "body": "Add more charging ports on 2nd floor.",
            "language": "hi",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    sub_sugg = query_one("SELECT id FROM submissions WHERE title = 'Private library suggestion'", db_path=TEST_DB)
    assert sub_sugg is not None

    token = get_csrf(client, "/submit/problem")
    client.post(
        "/submit/problem",
        data={
            "csrf_token": token,
            "receiver_type": "principal",
            "urgency": "normal",
            "title": "Unreviewed problem hidden from board",
            "body": "Raw secret detail near Room 101 by Ananya.",
            "language": "en",
        },
        follow_redirects=True,
    )

    token = get_csrf(client, "/submit/problem")
    resp = client.post(
        "/submit/problem",
        data={
            "csrf_token": token,
            "receiver_type": "principal",
            "urgency": "normal",
            "title": "Fourth submission blocked",
            "body": "Should hit daily limit.",
            "language": "en",
        },
        follow_redirects=True,
    )
    assert "daily limit of 3" in resp.get_data(as_text=True)
    print("[PASS] Daily limit blocks the 4th submission on the same day.")

    # 6. Check Me Too board hides raw body & unreviewed problems, allows one vote only
    resp = client.get("/problems")
    problems_html = resp.get_data(as_text=True)
    assert "Low drinking water pressure in Block C hostel" in problems_html
    assert "Room 308" not in problems_html, "Raw identifying details must NOT appear on Me Too board!"
    assert "Unreviewed problem hidden from board" not in problems_html
    assert "Private library suggestion" not in problems_html

    # Karthik already voted on sub4; test Rahul voting on sub4 once then duplicate blocked
    logout(client)
    login_as(client, "student", "rahul.23ece002@sunrisecollege.edu")
    sub4_id = query_one("SELECT id FROM submissions WHERE title = 'Low drinking water pressure in Block C hostel'", db_path=TEST_DB)["id"]
    token = get_csrf(client, "/problems")
    resp = client.post(f"/problems/{sub4_id}/metoo", data={"csrf_token": token}, follow_redirects=True)
    assert "vote was recorded" in resp.get_data(as_text=True)
    token = get_csrf(client, "/problems")
    resp = client.post(f"/problems/{sub4_id}/metoo", data={"csrf_token": token}, follow_redirects=True)
    assert "already added" in resp.get_data(as_text=True)

    # Unauthorized student CANNOT view someone else's suggestion OR photo
    assert client.get(f"/submission/{sub_sugg['id']}").status_code == 403
    assert client.get(f"/uploads/{sub_icc['photo_filename']}").status_code == 403
    print("[PASS] Me Too board hides raw details/unreviewed items, prevents duplicate votes, and blocks unauthorized files.")

    # 7. Check HOD CSE cannot view ICC harassment complaint, and cannot see Ananya's name on sub #1!
    logout(client)
    login_as(client, "teacher", "hod.cse@sunrisecollege.edu")
    assert client.get(f"/submission/{sub_icc['id']}").status_code == 403
    assert client.get(f"/uploads/{sub_icc['photo_filename']}").status_code == 403

    sub1_id = query_one("SELECT id FROM submissions WHERE title = 'Unfair lab internal marking'", db_path=TEST_DB)["id"]
    inbox_html = client.get("/inbox").get_data(as_text=True)
    detail_html = client.get(f"/submission/{sub1_id}").get_data(as_text=True)
    for forbidden in ("Ananya Sharma", "23CSE001", "ananya.23cse001@sunrisecollege.edu", "9100000001"):
        assert forbidden not in inbox_html, f"Sender identity leaked in inbox: {forbidden}"
        assert forbidden not in detail_html, f"Sender identity leaked in detail page: {forbidden}"
    print("[PASS] Sender identity is hidden from receiver, and HOD cannot access ICC complaint/photo.")

    # 8. Accused (Prof. Rajesh) CANNOT view complaint #1 until authority review releases it
    logout(client)
    login_as(client, "teacher", "rajesh.cse@sunrisecollege.edu")
    assert client.get(f"/submission/{sub1_id}").status_code == 403
    print("[PASS] Accused cannot view complaint before authority review.")

    # 9. ICC Head (Prof. Lakshmi) CAN view ICC harassment complaint & photo, without sender identity
    logout(client)
    login_as(client, "teacher", "lakshmi.icc@sunrisecollege.edu")
    icc_html = client.get(f"/submission/{sub_icc['id']}").get_data(as_text=True)
    assert "ICC test harassment report" in icc_html
    assert "Ananya Sharma" not in icc_html
    assert client.get(f"/uploads/{sub_icc['photo_filename']}").status_code == 200
    print("[PASS] ICC Head can access harassment report and sanitized photo anonymously.")

    print("\nAll Stage 3 tests passed!")


if __name__ == "__main__":
    run_tests()
