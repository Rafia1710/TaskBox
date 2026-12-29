"""
seed_data.py - Populates Trust Box with made-up sample data for Sunrise College.

Safe to run multiple times: if data already exists, it will not duplicate rows.
NOTE: All people, roll numbers, emails, and phones below are completely made up.
"""

from datetime import datetime, timedelta
import hashlib
import hmac
import secrets

from db import get_connection, get_db_path, init_db


def hash_password(password):
    """
    Hash a password using Python's built-in PBKDF2-SHA256 with a random salt.
    Stored format: pbkdf2:sha256:600000$<salt>$<hash>
    (Same format Werkzeug uses, so Stage 2 can verify these hashes directly.)
    """
    iterations = 600000
    salt = secrets.token_hex(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
    ).hex()
    return f"pbkdf2:sha256:{iterations}${salt}${derived}"


def verify_password(password, stored_hash):
    """Check a plain password against a stored PBKDF2-SHA256 hash safely."""
    try:
        header, salt, expected_hex = stored_hash.split("$")
        iterations = int(header.split(":")[-1])
    except ValueError:
        return False

    actual_hex = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
    ).hex()
    return hmac.compare_digest(actual_hex, expected_hex)


def seed_database(db_path=None):
    """Create tables (if missing) and insert made-up sample data."""
    init_db(db_path)
    conn = get_connection(db_path)

    # Fixed made-up demo password used only for local testing accounts
    demo_pw = "TrustBox@2026"
    now = datetime.now()

    def ts(days_offset=0):
        return (now + timedelta(days=days_offset)).strftime("%Y-%m-%d %H:%M:%S")

    try:
        # --------------------------------------------------------------------
        # 1. Yearly college access codes
        # --------------------------------------------------------------------
        college_codes = [
            ("SCE-2026-TRUST", 2026, "Active code for academic year 2026-27", 1, "2027-05-31 23:59:59"),
            ("SCE-2025-OLD", 2025, "Expired code from previous year", 0, "2026-05-31 23:59:59"),
        ]
        conn.executemany(
            """
            INSERT OR IGNORE INTO college_codes
                (code, academic_year, description, is_active, expires_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            college_codes,
        )

        # --------------------------------------------------------------------
        # 2. Official college records (students and teachers)
        # Note: The last 2 records are NOT registered in `users` yet, so you
        # can test new registration in Stage 2!
        # --------------------------------------------------------------------
        records = [
            ("teacher", "EMP001", "Dr. Kavita Rao", "principal@sunrisecollege.edu", "9000000002", "Administration", None),
            ("teacher", "EMP101", "Dr. Suresh Reddy", "hod.cse@sunrisecollege.edu", "9000000003", "CSE", None),
            ("teacher", "EMP102", "Dr. Meena Iyer", "hod.ece@sunrisecollege.edu", "9000000004", "ECE", None),
            ("teacher", "EMP201", "Prof. Rajesh Kumar", "rajesh.cse@sunrisecollege.edu", "9000000005", "CSE", None),
            ("teacher", "EMP202", "Prof. Lakshmi Devi", "lakshmi.icc@sunrisecollege.edu", "9000000006", "Humanities", None),
            ("teacher", "EMP203", "Prof. Arjun Nair", "arjun.sports@sunrisecollege.edu", "9000000007", "Mechanical", None),
            ("teacher", "EMP204", "Prof. Priya Sharma", "priya.new@sunrisecollege.edu", "9000000018", "Civil", None),
            ("student", "23CSE001", "Ananya Sharma", "ananya.23cse001@sunrisecollege.edu", "9100000001", "CSE", 3),
            ("student", "23ECE002", "Rahul Verma", "rahul.23ece002@sunrisecollege.edu", "9100000002", "ECE", 3),
            ("student", "24MEC003", "Karthikeya Naidu", "karthik.24mec003@sunrisecollege.edu", "9100000003", "Mechanical", 2),
            ("student", "22CSE004", "Sneha Patel", "sneha.22cse004@sunrisecollege.edu", "9100000004", "CSE", 4),
            ("student", "25CSE005", "Vikram Joshi", "vikram.new@sunrisecollege.edu", "9100000005", "CSE", 1),
        ]
        conn.executemany(
            """
            INSERT OR IGNORE INTO college_records
                (record_type, official_id, full_name, email, phone, department, year_of_study)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            records,
        )

        # --------------------------------------------------------------------
        # 3. Committees (Internal Complaints Committee has is_icc = 1)
        # --------------------------------------------------------------------
        committees = [
            ("Anti-Ragging", "Prevents and handles ragging complaints across campus and hostels.", 0),
            ("Internal Complaints Committee", "Handles sexual harassment complaints confidentially under formal rules.", 1),
            ("Grievance", "General academic, examination, and campus grievances.", 0),
            ("Discipline", "Campus conduct, attendance, and discipline concerns.", 0),
            ("NCC", "National Cadet Corps unit issues and suggestions.", 0),
            ("NSS", "National Service Scheme volunteering and activities.", 0),
            ("Sports", "Playground, equipment, tournaments, and sports facilities.", 0),
            ("Hostel", "Hostel rooms, mess food, water, safety, and maintenance.", 0),
            ("Cultural", "Events, fests, clubs, and auditorium coordination.", 0),
        ]
        conn.executemany(
            """
            INSERT OR IGNORE INTO committees (name, description, is_icc)
            VALUES (?, ?, ?)
            """,
            committees,
        )

        # --------------------------------------------------------------------
        # 4. Sample user accounts
        # --------------------------------------------------------------------
        users_to_seed = [
            # (full_name, email, phone, role, official_id, dept, year, child_roll, verified, approved, code, valid_year)
            ("College Admin", "admin@sunrisecollege.edu", "9000000001", "admin", None, "Administration", None, None, 1, 1, "SCE-2026-TRUST", 2026),
            ("Dr. Kavita Rao", "principal@sunrisecollege.edu", "9000000002", "principal", "EMP001", "Administration", None, None, 1, 1, "SCE-2026-TRUST", 2026),
            ("Dr. Suresh Reddy", "hod.cse@sunrisecollege.edu", "9000000003", "hod", "EMP101", "CSE", None, None, 1, 1, "SCE-2026-TRUST", 2026),
            ("Dr. Meena Iyer", "hod.ece@sunrisecollege.edu", "9000000004", "hod", "EMP102", "ECE", None, None, 1, 1, "SCE-2026-TRUST", 2026),
            ("Prof. Rajesh Kumar", "rajesh.cse@sunrisecollege.edu", "9000000005", "teacher", "EMP201", "CSE", None, None, 1, 1, "SCE-2026-TRUST", 2026),
            ("Prof. Lakshmi Devi", "lakshmi.icc@sunrisecollege.edu", "9000000006", "teacher", "EMP202", "Humanities", None, None, 1, 1, "SCE-2026-TRUST", 2026),
            ("Prof. Arjun Nair", "arjun.sports@sunrisecollege.edu", "9000000007", "teacher", "EMP203", "Mechanical", None, None, 1, 1, "SCE-2026-TRUST", 2026),
            ("Ananya Sharma", "ananya.23cse001@sunrisecollege.edu", "9100000001", "student", "23CSE001", "CSE", 3, None, 1, 1, "SCE-2026-TRUST", 2026),
            ("Rahul Verma", "rahul.23ece002@sunrisecollege.edu", "9100000002", "student", "23ECE002", "ECE", 3, None, 1, 1, "SCE-2026-TRUST", 2026),
            ("Karthikeya Naidu", "karthik.24mec003@sunrisecollege.edu", "9100000003", "student", "24MEC003", "Mechanical", 2, None, 1, 1, "SCE-2026-TRUST", 2026),
            ("Sneha Patel", "sneha.22cse004@sunrisecollege.edu", "9100000004", "student", "22CSE004", "CSE", 4, None, 1, 1, "SCE-2026-TRUST", 2026),
            ("Sunita Sharma", "sunita.parent@example.com", "9200000001", "parent", None, None, None, "23CSE001", 1, 1, "SCE-2026-TRUST", 2026),
            ("Ramesh Verma", "ramesh.parent@example.com", "9200000002", "parent", None, None, None, "23ECE002", 1, 0, "SCE-2026-TRUST", 2026),
        ]
        for u in users_to_seed:
            conn.execute(
                """
                INSERT OR IGNORE INTO users (
                    full_name, email, phone, password_hash, role, official_id,
                    department, year_of_study, child_roll_number,
                    is_email_verified, is_approved, college_code_used, valid_until_year
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    u[0], u[1], u[2], hash_password(demo_pw), u[3], u[4],
                    u[5], u[6], u[7], u[8], u[9], u[10], u[11],
                ),
            )

        # Helper lookups so later inserts don't hardcode IDs
        user_id = {
            row["email"]: row["id"]
            for row in conn.execute("SELECT id, email FROM users").fetchall()
        }
        comm_id = {
            row["name"]: row["id"]
            for row in conn.execute("SELECT id, name FROM committees").fetchall()
        }

        principal_id = user_id["principal@sunrisecollege.edu"]
        hod_cse_id = user_id["hod.cse@sunrisecollege.edu"]
        hod_ece_id = user_id["hod.ece@sunrisecollege.edu"]
        rajesh_id = user_id["rajesh.cse@sunrisecollege.edu"]
        lakshmi_id = user_id["lakshmi.icc@sunrisecollege.edu"]
        arjun_id = user_id["arjun.sports@sunrisecollege.edu"]
        ananya_id = user_id["ananya.23cse001@sunrisecollege.edu"]
        rahul_id = user_id["rahul.23ece002@sunrisecollege.edu"]
        karthik_id = user_id["karthik.24mec003@sunrisecollege.edu"]
        sneha_id = user_id["sneha.22cse004@sunrisecollege.edu"]
        parent_sunita_id = user_id["sunita.parent@example.com"]
        parent_ramesh_id = user_id["ramesh.parent@example.com"]
        admin_id = user_id["admin@sunrisecollege.edu"]

        # Record who approved the approved parent account
        conn.execute(
            "UPDATE users SET approved_by = ? WHERE id = ? AND approved_by IS NULL",
            (principal_id, parent_sunita_id),
        )

        # --------------------------------------------------------------------
        # 5. Committee memberships (mix of Heads, Members, and 1 pending)
        # --------------------------------------------------------------------
        memberships = [
            (comm_id["Internal Complaints Committee"], lakshmi_id, "head", "approved", admin_id),
            (comm_id["Internal Complaints Committee"], hod_ece_id, "member", "approved", admin_id),
            (comm_id["Anti-Ragging"], rajesh_id, "head", "approved", admin_id),
            (comm_id["Anti-Ragging"], sneha_id, "member", "approved", principal_id),
            (comm_id["Grievance"], hod_cse_id, "head", "approved", admin_id),
            (comm_id["Sports"], arjun_id, "head", "approved", admin_id),
            (comm_id["Hostel"], hod_ece_id, "head", "approved", admin_id),
            (comm_id["NSS"], ananya_id, "head", "approved", principal_id),
            (comm_id["Sports"], karthik_id, "member", "approved", arjun_id),
            (comm_id["Hostel"], rahul_id, "member", "pending", None),
        ]
        conn.executemany(
            """
            INSERT OR IGNORE INTO committee_members
                (committee_id, user_id, member_role, status, approved_by)
            VALUES (?, ?, ?, ?, ?)
            """,
            memberships,
        )

        # --------------------------------------------------------------------
        # 6. Sample submissions (only inserted if submissions table is empty)
        # --------------------------------------------------------------------
        existing_subs = conn.execute("SELECT COUNT(*) AS cnt FROM submissions").fetchone()["cnt"]
        if existing_subs == 0:
            # Submission 1: Normal complaint under review (accused NOT yet allowed to view)
            cur = conn.execute(
                """
                INSERT INTO submissions (
                    sender_id, category, title, body, language,
                    receiver_type, receiver_user_id, receiver_committee_id, accused_user_id,
                    is_harassment, urgency, deadline_at, status, is_overdue,
                    escalated_to_principal, accused_can_view, created_at, updated_at
                ) VALUES (?, 'complaint', ?, ?, 'en', 'hod', ?, NULL, ?, 0, 'normal', ?, 'under_review', 0, 0, 0, ?, ?)
                """,
                (
                    ananya_id,
                    "Unfair lab internal marking",
                    "During Lab Test 2, my team received lower marks without rubric feedback compared to others who submitted similar code.",
                    hod_cse_id,
                    rajesh_id,
                    ts(5),
                    ts(-2),
                    ts(-1),
                ),
            )
            sub1_id = cur.lastrowid

            # Submission 2: Urgent OVERDUE complaint escalated to Principal
            cur = conn.execute(
                """
                INSERT INTO submissions (
                    sender_id, category, title, body, language,
                    receiver_type, receiver_committee_id,
                    is_harassment, urgency, deadline_at, status, is_overdue,
                    escalated_to_principal, escalated_at, created_at, updated_at
                ) VALUES (?, 'complaint', ?, ?, 'en', 'committee', ?, 0, 'urgent', ?, 'submitted', 1, 1, ?, ?, ?)
                """,
                (
                    karthik_id,
                    "Seniors blocking hostel corridor after 10 PM",
                    "A group of seniors stopped juniors near Block B staircase and shouted at them late at night.",
                    comm_id["Anti-Ragging"],
                    ts(-2),
                    ts(-1),
                    ts(-5),
                    ts(-1),
                ),
            )
            sub2_id = cur.lastrowid

            # Submission 3: Sexual harassment -> routed ONLY to ICC
            conn.execute(
                """
                INSERT INTO submissions (
                    sender_id, category, title, body, language,
                    receiver_type, receiver_committee_id,
                    is_harassment, urgency, deadline_at, status, created_at, updated_at
                ) VALUES (?, 'complaint', ?, ?, 'en', 'committee', ?, 1, 'urgent', ?, 'submitted', ?, ?)
                """,
                (
                    sneha_id,
                    "Inappropriate comments during evening club rehearsal",
                    "Repeated uncomfortable remarks were made during practice sessions near the seminar hall.",
                    comm_id["Internal Complaints Committee"],
                    ts(2),
                    ts(-1),
                    ts(-1),
                ),
            )

            # Submission 4: Published college problem (with redacted text for "Me too")
            cur = conn.execute(
                """
                INSERT INTO submissions (
                    sender_id, category, title, body, language,
                    receiver_type, receiver_committee_id,
                    urgency, deadline_at, status,
                    public_redacted_text, is_published_for_metoo, created_at, updated_at
                ) VALUES (?, 'problem', ?, ?, 'en', 'committee', ?, 'normal', ?, 'under_review', ?, 1, ?, ?)
                """,
                (
                    rahul_id,
                    "Low drinking water pressure in Block C hostel",
                    "On the 3rd floor near Room 308 (next to my roommate Arjun), the water cooler has barely worked for four days.",
                    comm_id["Hostel"],
                    ts(4),
                    "The drinking water cooler on the upper floor of Block C hostel has had very low water pressure for several days.",
                    ts(-3),
                    ts(-2),
                ),
            )
            sub4_id = cur.lastrowid

            # Submission 5: Private suggestion to Principal
            conn.execute(
                """
                INSERT INTO submissions (
                    sender_id, category, title, body, language,
                    receiver_type, receiver_user_id,
                    urgency, deadline_at, status, created_at, updated_at
                ) VALUES (?, 'suggestion', ?, ?, 'en', 'principal', ?, 'normal', ?, 'submitted', ?, ?)
                """,
                (
                    ananya_id,
                    "Keep central library open until 10 PM during exams",
                    "Many day scholars and hostel students would benefit from extended quiet study hours during semester exams.",
                    principal_id,
                    ts(6),
                    ts(-1),
                    ts(-1),
                ),
            )

            # Submission 6: Closed problem with a sender rating (tests rating + reopen)
            cur = conn.execute(
                """
                INSERT INTO submissions (
                    sender_id, category, title, body, language,
                    receiver_type, receiver_committee_id,
                    urgency, deadline_at, status,
                    public_redacted_text, is_published_for_metoo,
                    rating, rating_comment, closed_at, created_at, updated_at
                ) VALUES (?, 'problem', ?, ?, 'te', 'committee', ?, 'normal', ?, 'closed', ?, 1, 5, ?, ?, ?, ?)
                """,
                (
                    karthik_id,
                    "Broken lights near basketball court",
                    "The walkway lights beside the basketball court stay off after 6:30 PM making it unsafe.",
                    comm_id["Sports"],
                    ts(-3),
                    "Walkway lights beside the basketball court were not working after sunset.",
                    "Thank you! The lights were repaired within two days.",
                    ts(-2),
                    ts(-10),
                    ts(-2),
                ),
            )
            sub6_id = cur.lastrowid

            # Sample replies (anonymous sender + highlighted Principal reply)
            conn.executemany(
                """
                INSERT INTO replies (submission_id, author_user_id, author_label, is_principal, message, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (sub1_id, hod_cse_id, "receiver", 0, "We received your concern and are reviewing the lab evaluation sheets.", ts(-1)),
                    (sub2_id, principal_id, "principal", 1, "This overdue complaint has been escalated to my office. Anti-Ragging Head will inspect Block B tonight.", ts(-1)),
                    (sub4_id, hod_ece_id, "committee_head", 0, "Maintenance team has been notified to check the Block C water pump.", ts(-1)),
                ],
            )

            # Sample "Me too" votes (no duplicate user per submission)
            conn.executemany(
                "INSERT OR IGNORE INTO me_too_votes (submission_id, user_id) VALUES (?, ?)",
                [
                    (sub4_id, ananya_id),
                    (sub4_id, karthik_id),
                    (sub6_id, rahul_id),
                ],
            )

            # Sample notifications
            conn.executemany(
                """
                INSERT INTO notifications (user_id, submission_id, title, message, is_read)
                VALUES (?, ?, ?, ?, 0)
                """,
                [
                    (ananya_id, sub1_id, "New reply on your complaint", "The receiver replied to 'Unfair lab internal marking'."),
                    (karthik_id, sub2_id, "Principal escalated your complaint", "Your overdue complaint has been escalated to the Principal."),
                    (principal_id, None, "Pending parent approval", "A parent linked to roll number 23ECE002 is waiting for approval."),
                ],
            )

            # Sample pending password reset (for Principal approval in Stage 2)
            conn.execute(
                """
                INSERT INTO password_resets (user_id, reason, status, requested_at)
                VALUES (?, 'Forgot password after changing phone', 'pending', ?)
                """,
                (rahul_id, ts(-1)),
            )

            # Sample audit logs
            conn.executemany(
                """
                INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, details, ip_address)
                VALUES (?, ?, ?, ?, ?, '127.0.0.1')
                """,
                [
                    (admin_id, "SEED_DATABASE", "system", None, "Loaded initial Sunrise College sample data"),
                    (principal_id, "ESCALATE_SUBMISSION", "submission", sub2_id, "Auto-escalated overdue urgent complaint"),
                    (parent_ramesh_id, "REGISTER_PARENT", "user", parent_ramesh_id, "Parent registration awaiting approval"),
                ],
            )

        conn.commit()
    finally:
        conn.close()


if __name__ == "__main__":
    target = get_db_path()
    seed_database(target)
    print(f"Sample data loaded into: {target}")
    print("Demo password for all sample accounts: TrustBox@2026")
