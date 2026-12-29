"""
utils.py - Shared utility helpers for Trust Box.

Handles:
- Creating & verifying email OTPs (with terminal fallback when SMTP isn't configured)
- Sending password reset links (with terminal fallback)
- Checking active college codes
- Creating in-app notifications
"""

from datetime import datetime, timedelta
from email.message import EmailMessage
import re
import secrets
import smtplib

from config import Config
from db import execute_sql, query_one
from security import hash_token, verify_token


def send_email_or_console(to_email, subject, body_text):
    """
    Send an email using SMTP if configured in environment variables.
    Otherwise, print the message clearly in the terminal for local testing.
    """
    if Config.SMTP_HOST and Config.SMTP_USER and Config.SMTP_PASSWORD:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = Config.SMTP_FROM
        msg["To"] = to_email
        msg.set_content(body_text)
        try:
            with smtplib.SMTP(Config.SMTP_HOST, Config.SMTP_PORT, timeout=10) as server:
                server.starttls()
                server.login(Config.SMTP_USER, Config.SMTP_PASSWORD)
                server.send_message(msg)
            return True, "email"
        except Exception as exc:
            print(f"[EMAIL FALLBACK - SMTP FAILED: {exc}]")

    # Testing fallback when email settings are missing
    print("\n" + "=" * 60)
    print("TRUST BOX - TESTING EMAIL OUTPUT (SMTP NOT CONFIGURED)")
    print(f"To      : {to_email}")
    print(f"Subject : {subject}")
    print("-" * 60)
    print(body_text)
    print("=" * 60 + "\n")
    return True, "terminal"


def create_and_send_otp(email, purpose="register", user_id=None):
    """Generate a 6-digit OTP, store only its hash, and email/print it."""
    # Invalidate older unused OTPs for the same email & purpose
    execute_sql(
        "UPDATE otps SET is_used = 1 WHERE email = ? AND purpose = ? AND is_used = 0",
        (email.lower(), purpose),
    )

    code = f"{secrets.randbelow(1000000):06d}"
    expires_at = (datetime.now() + timedelta(minutes=Config.OTP_EXPIRY_MINUTES)).strftime(
        "%Y-%m-%d %H:%M:%S"
    )
    execute_sql(
        """
        INSERT INTO otps (user_id, email, purpose, code_hash, expires_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (user_id, email.lower(), purpose, hash_token(code), expires_at),
    )

    subject = "Trust Box - Your Verification OTP"
    body = (
        f"Hello,\n\n"
        f"Your Trust Box verification code is: {code}\n"
        f"Purpose: {purpose}\n"
        f"This code expires in {Config.OTP_EXPIRY_MINUTES} minutes.\n\n"
        f"If you did not request this code, please ignore this message."
    )
    _, channel = send_email_or_console(email, subject, body)
    return channel, code


def verify_otp_code(email, purpose, entered_code):
    """Return True if the latest valid unused OTP matches entered_code."""
    row = query_one(
        """
        SELECT id, code_hash, expires_at
        FROM otps
        WHERE email = ? AND purpose = ? AND is_used = 0
        ORDER BY id DESC
        LIMIT 1
        """,
        (email.lower(), purpose),
    )
    if not row:
        return False

    if datetime.strptime(row["expires_at"], "%Y-%m-%d %H:%M:%S") < datetime.now():
        return False

    if not verify_token(entered_code.strip(), row["code_hash"]):
        return False

    execute_sql("UPDATE otps SET is_used = 1 WHERE id = ?", (row["id"],))
    return True


def get_active_college_code(code_text):
    """Return the college_codes row if the entered code is active and unexpired."""
    if not code_text:
        return None
    return query_one(
        """
        SELECT id, code, academic_year, expires_at
        FROM college_codes
        WHERE UPPER(code) = UPPER(?)
          AND is_active = 1
          AND datetime(expires_at) > datetime('now')
        """,
        (code_text.strip(),),
    )


def get_latest_active_year():
    """Return the latest active academic year from college_codes."""
    row = query_one(
        """
        SELECT academic_year
        FROM college_codes
        WHERE is_active = 1 AND datetime(expires_at) > datetime('now')
        ORDER BY academic_year DESC
        LIMIT 1
        """
    )
    return row["academic_year"] if row else datetime.now().year


def create_notification(user_id, title, message, submission_id=None):
    """Add an in-app notification for a user."""
    execute_sql(
        """
        INSERT INTO notifications (user_id, submission_id, title, message)
        VALUES (?, ?, ?, ?)
        """,
        (user_id, submission_id, title, message),
    )


def is_valid_phone(phone):
    """Accept 10-digit phone numbers (digits only after stripping spaces/dashes)."""
    cleaned = re.sub(r"[\s\-+]", "", phone or "")
    return cleaned.isdigit() and 10 <= len(cleaned) <= 13


def clean_phone(phone):
    """Normalize phone numbers so '91000 00001' matches '9100000001'."""
    return re.sub(r"[\s\-]", "", phone or "")


def is_strong_password(password):
    """Require at least 8 characters with letters and numbers."""
    if not password or len(password) < 8:
        return False
    has_letter = any(ch.isalpha() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    return has_letter and has_digit


def refresh_overdue_and_escalations():
    """
    Check all open submissions whose deadline has passed:
    1) Mark is_overdue = 1.
    2) Escalate non-harassment cases to the Principal — NEVER if the Principal is the accused!
    Called automatically on key pages so no separate background scheduler is needed.
    """
    from db import query_all

    principal = query_one("SELECT id FROM users WHERE role = 'principal' AND is_active = 1 LIMIT 1")
    overdue_rows = query_all(
        """
        SELECT id, title, is_overdue, escalated_to_principal, is_harassment, accused_user_id
        FROM submissions
        WHERE status != 'closed'
          AND datetime(deadline_at) < datetime('now')
        """
    )

    newly_overdue = 0
    newly_escalated = 0

    for row in overdue_rows:
        if row["is_overdue"] == 0:
            execute_sql(
                "UPDATE submissions SET is_overdue = 1, updated_at = datetime('now') WHERE id = ?",
                (row["id"],),
            )
            newly_overdue += 1

        # Never escalate ICC harassment outside ICC, and NEVER escalate to the accused Principal
        if row["escalated_to_principal"] == 0 and row["is_harassment"] == 0 and principal:
            if row["accused_user_id"] == principal["id"]:
                # Safety rule: skip escalation because the Principal IS the accused
                continue
            execute_sql(
                """
                UPDATE submissions
                SET escalated_to_principal = 1,
                    escalated_at = datetime('now'),
                    updated_at = datetime('now')
                WHERE id = ?
                """,
                (row["id"],),
            )
            create_notification(
                principal["id"],
                "Overdue case escalated",
                f"Submission #{row['id']} ('{row['title']}') passed its deadline and was escalated to your office.",
                submission_id=row["id"],
            )
            newly_escalated += 1

    return newly_overdue, newly_escalated

