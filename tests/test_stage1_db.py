"""
test_stage1_db.py - Automated checks for Stage 1 (Database).

Uses a temporary test database file inside scratch/ (actually inside instance/)
so we can safely verify schema creation, constraints, seeding, and idempotency.
Run with: python tests/test_stage1_db.py
"""

import os
import sqlite3
import sys

# Allow importing db.py and seed_data.py from the parent trust_box folder
PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

from db import get_connection, list_tables, query_all, query_one
from seed_data import seed_database, verify_password

TEST_DB = os.path.join(PROJECT_DIR, "instance", "test_stage1.db")

EXPECTED_TABLES = {
    "audit_logs",
    "college_codes",
    "college_records",
    "committee_members",
    "committees",
    "me_too_votes",
    "notifications",
    "otps",
    "password_resets",
    "replies",
    "submissions",
    "users",
}


def run_tests():
    # Start fresh for this test DB if it exists from an earlier run
    if os.path.exists(TEST_DB):
        os.remove(TEST_DB)

    # 1. Seed database twice to verify it is safe to re-run (no duplicates)
    seed_database(TEST_DB)
    first_sub_count = query_one("SELECT COUNT(*) AS c FROM submissions", db_path=TEST_DB)["c"]
    seed_database(TEST_DB)
    second_sub_count = query_one("SELECT COUNT(*) AS c FROM submissions", db_path=TEST_DB)["c"]
    assert first_sub_count == second_sub_count == 6, "Re-seeding should not duplicate submissions"

    # 2. Confirm all 12 tables exist
    tables = set(list_tables(TEST_DB))
    assert tables == EXPECTED_TABLES, f"Missing/extra tables: {tables ^ EXPECTED_TABLES}"
    print("[PASS] All 12 tables created cleanly.")

    # 3. Confirm password hashes are never plain text and verify properly
    admin = query_one("SELECT password_hash FROM users WHERE role = 'admin'", db_path=TEST_DB)
    assert admin["password_hash"] != "TrustBox@2026"
    assert admin["password_hash"].startswith("pbkdf2:sha256:")
    assert verify_password("TrustBox@2026", admin["password_hash"]) is True
    assert verify_password("WrongPassword", admin["password_hash"]) is False
    print("[PASS] Passwords are stored as salted PBKDF2-SHA256 hashes.")

    # 4. Confirm Internal Complaints Committee (ICC) exists and harassment routes there
    icc = query_one("SELECT id, name FROM committees WHERE is_icc = 1", db_path=TEST_DB)
    assert icc is not None
    harassment = query_one("SELECT receiver_committee_id FROM submissions WHERE is_harassment = 1", db_path=TEST_DB)
    assert harassment["receiver_committee_id"] == icc["id"]
    print(f"[PASS] Harassment complaint routed exclusively to '{icc['name']}'.")

    # 5. Confirm DB blocks sending a complaint directly to the accused
    conn = get_connection(TEST_DB)
    try:
        try:
            conn.execute(
                """
                INSERT INTO submissions (
                    sender_id, category, title, body, receiver_type,
                    receiver_user_id, accused_user_id, deadline_at
                ) VALUES (1, 'complaint', 'Bad test', 'Self target', 'hod', 3, 3, '2027-01-01 00:00:00')
                """
            )
            raise AssertionError("DB should have rejected receiver_user_id == accused_user_id")
        except sqlite3.IntegrityError:
            print("[PASS] DB CHECK constraint blocks sending a complaint directly to the accused.")

        # 6. Confirm duplicate "Me too" vote is blocked
        existing_vote = conn.execute("SELECT submission_id, user_id FROM me_too_votes LIMIT 1").fetchone()
        try:
            conn.execute(
                "INSERT INTO me_too_votes (submission_id, user_id) VALUES (?, ?)",
                (existing_vote["submission_id"], existing_vote["user_id"]),
            )
            raise AssertionError("DB should have rejected duplicate Me Too vote")
        except sqlite3.IntegrityError:
            print("[PASS] DB UNIQUE constraint blocks duplicate 'Me too' votes.")

        # 7. Confirm invalid submission rating (> 5) is blocked
        try:
            conn.execute("UPDATE submissions SET rating = 9 WHERE id = 1")
            raise AssertionError("DB should have rejected rating > 5")
        except sqlite3.IntegrityError:
            print("[PASS] DB CHECK constraint blocks ratings outside 1-5.")

        # 8. Confirm foreign keys are enforced
        try:
            conn.execute(
                """
                INSERT INTO notifications (user_id, title, message)
                VALUES (999999, 'Invalid', 'Missing user')
                """
            )
            raise AssertionError("DB should have rejected unknown foreign key user_id")
        except sqlite3.IntegrityError:
            print("[PASS] Foreign key enforcement is active.")
    finally:
        conn.close()

    # 9. Summary counts of seeded data
    print("\nSeeded row counts:")
    for table in sorted(EXPECTED_TABLES):
        count = query_one(f"SELECT COUNT(*) AS c FROM {table}", db_path=TEST_DB)["c"]
        print(f"  - {table:20s}: {count}")

    # Clean up temporary test DB file? Keep or mention — user said ask before deleting files.
    # Actually we only created TEST_DB inside this script; let's check real DB too!
    print("\nAll Stage 1 database tests passed!")


if __name__ == "__main__":
    run_tests()
