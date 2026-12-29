"""
routes/auth.py - Authentication routes for Trust Box (Stage 2).

Handles:
- First page (/): choose Student, Parent, or Teacher -> Register or Login
- Separate Admin login (/admin/login)
- Registration with college record & yearly code checks + Email OTP
- OTP verification & resend
- Login with email or phone (with failed-attempt lockout)
- Yearly renewal with a new college code (+ OTP check)
- Forgot password -> Principal approval -> Reset password link
- Logout
"""

from datetime import datetime, timedelta
import secrets

from flask import Blueprint, flash, redirect, render_template, request, session, url_for

from config import Config
from db import execute_sql, query_all, query_one
from security import (
    get_current_user,
    hash_password,
    hash_token,
    is_user_year_valid,
    log_audit,
    verify_password,
    verify_token,
)
from utils import (
    clean_phone,
    create_and_send_otp,
    create_notification,
    get_active_college_code,
    is_strong_password,
    is_valid_phone,
    send_email_or_console,
    verify_otp_code,
)

auth_bp = Blueprint("auth", __name__)

ALLOWED_SIGNUP_ROLES = {"student", "parent", "teacher"}
DEPARTMENTS = ["CSE", "ECE", "Mechanical", "Civil", "EEE", "Humanities", "Administration"]


@auth_bp.route("/")
def home():
    """First page: choose Student, Parent, or Teacher, then Register or Login."""
    user = get_current_user()
    if user and user["is_email_verified"] and user["is_approved"]:
        if user["role"] == "admin":
            return redirect(url_for("admin.home"))
        return redirect(url_for("submissions.dashboard"))
    return render_template("home.html")


@auth_bp.route("/register/<role>", methods=["GET", "POST"])
def register(role):
    """Register as a Student, Teacher, or Parent (no outsiders allowed)."""
    if role not in ALLOWED_SIGNUP_ROLES:
        flash("Please choose Student, Parent, or Teacher to register.", "warning")
        return redirect(url_for("auth.home"))

    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = clean_phone(request.form.get("phone", ""))
        college_code_input = request.form.get("college_code", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        official_id = request.form.get("official_id", "").strip().upper()
        year_raw = request.form.get("year_of_study", "").strip()
        department = request.form.get("department", "").strip()
        child_roll = request.form.get("child_roll_number", "").strip().upper()

        # Basic required fields
        if not all([full_name, email, phone, college_code_input, password]):
            flash("Please fill in all required fields.", "error")
            return render_template("auth/register.html", role=role, departments=DEPARTMENTS, form=request.form)

        if "@" not in email or "." not in email.split("@")[-1]:
            flash("Please enter a valid email address.", "error")
            return render_template("auth/register.html", role=role, departments=DEPARTMENTS, form=request.form)

        if not is_valid_phone(phone):
            flash("Please enter a valid 10-digit phone number.", "error")
            return render_template("auth/register.html", role=role, departments=DEPARTMENTS, form=request.form)

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("auth/register.html", role=role, departments=DEPARTMENTS, form=request.form)

        if not is_strong_password(password):
            flash("Password must be at least 8 characters and include both letters and numbers.", "error")
            return render_template("auth/register.html", role=role, departments=DEPARTMENTS, form=request.form)

        # Verify active yearly college code
        code_row = get_active_college_code(college_code_input)
        if not code_row:
            flash("Invalid or expired college code. Please ask the college office for the current code.", "error")
            return render_template("auth/register.html", role=role, departments=DEPARTMENTS, form=request.form)

        # Check duplicate email or phone
        existing_user = query_one(
            "SELECT id, email, phone FROM users WHERE LOWER(email) = ? OR phone = ?",
            (email, phone),
        )
        if existing_user:
            flash("An account with this email or phone number already exists.", "error")
            return render_template("auth/register.html", role=role, departments=DEPARTMENTS, form=request.form)

        year_of_study = None
        is_approved = 1

        # Role-specific verification against official college records (blocks outsiders!)
        if role == "student":
            if not official_id or year_raw not in {"1", "2", "3", "4"}:
                flash("Please enter your roll number and select your year (1-4).", "error")
                return render_template("auth/register.html", role=role, departments=DEPARTMENTS, form=request.form)
            year_of_study = int(year_raw)

            record = query_one(
                """
                SELECT id, department, full_name, email
                FROM college_records
                WHERE record_type = 'student'
                  AND UPPER(official_id) = ?
                  AND LOWER(email) = ?
                  AND is_active = 1
                """,
                (official_id, email),
            )
            if not record:
                log_audit("REGISTER_BLOCKED", target_type="student", details=f"Mismatch roll={official_id}")
                flash(
                    "Your roll number and email do not match official college records. Outsiders cannot register.",
                    "error",
                )
                return render_template("auth/register.html", role=role, departments=DEPARTMENTS, form=request.form)
            department = record["department"]

        elif role == "teacher":
            if not official_id or not department:
                flash("Please enter your employee ID and department.", "error")
                return render_template("auth/register.html", role=role, departments=DEPARTMENTS, form=request.form)

            record = query_one(
                """
                SELECT id, department, full_name, email
                FROM college_records
                WHERE record_type = 'teacher'
                  AND UPPER(official_id) = ?
                  AND LOWER(email) = ?
                  AND is_active = 1
                """,
                (official_id, email),
            )
            if not record:
                log_audit("REGISTER_BLOCKED", target_type="teacher", details=f"Mismatch emp_id={official_id}")
                flash(
                    "Your employee ID and email do not match official college records. Outsiders cannot register.",
                    "error",
                )
                return render_template("auth/register.html", role=role, departments=DEPARTMENTS, form=request.form)
            department = record["department"]

        elif role == "parent":
            if not child_roll:
                flash("Please enter your child's roll number.", "error")
                return render_template("auth/register.html", role=role, departments=DEPARTMENTS, form=request.form)

            child_record = query_one(
                """
                SELECT id, department
                FROM college_records
                WHERE record_type = 'student'
                  AND UPPER(official_id) = ?
                  AND is_active = 1
                """,
                (child_roll,),
            )
            if not child_record:
                log_audit("REGISTER_BLOCKED", target_type="parent", details=f"Unknown child_roll={child_roll}")
                flash("We could not find an active student with that roll number.", "error")
                return render_template("auth/register.html", role=role, departments=DEPARTMENTS, form=request.form)

            official_id = None
            department = None
            is_approved = 0  # Parents must be approved by Principal or Admin

        # Create the user row (email not verified yet)
        new_user_id = execute_sql(
            """
            INSERT INTO users (
                full_name, email, phone, password_hash, role, official_id,
                department, year_of_study, child_roll_number,
                is_email_verified, is_approved, college_code_used, valid_until_year
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
            """,
            (
                full_name,
                email,
                phone,
                hash_password(password),
                role,
                official_id,
                department,
                year_of_study,
                child_roll if role == "parent" else None,
                is_approved,
                code_row["code"],
                code_row["academic_year"],
            ),
        )

        # Send email OTP (or print in terminal if SMTP isn't configured)
        channel, _ = create_and_send_otp(email, purpose="register", user_id=new_user_id)
        log_audit("REGISTER_INITIATED", actor_user_id=new_user_id, target_type="user", target_id=new_user_id, details=f"role={role}")

        session["pending_otp_email"] = email
        session["pending_otp_purpose"] = "register"
        if channel == "terminal":
            flash("OTP generated! Email settings are missing, so check the terminal window for your 6-digit code.", "info")
        else:
            flash("We sent a 6-digit verification OTP to your email address.", "success")
        return redirect(url_for("auth.verify_otp"))

    return render_template("auth/register.html", role=role, departments=DEPARTMENTS, form={})


@auth_bp.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    """Verify email OTP after registration or before completing yearly renewal."""
    email = session.get("pending_otp_email")
    purpose = session.get("pending_otp_purpose", "register")

    if not email:
        flash("No OTP verification is pending right now.", "info")
        return redirect(url_for("auth.home"))

    if request.method == "POST":
        entered_code = request.form.get("otp_code", "").strip()
        if not verify_otp_code(email, purpose, entered_code):
            flash("Invalid or expired OTP code. Please try again or request a new one.", "error")
            return render_template("auth/verify_otp.html", email=email, purpose=purpose)

        if purpose == "register":
            user = query_one("SELECT id, role, is_approved, child_roll_number FROM users WHERE LOWER(email) = ?", (email,))
            if user:
                execute_sql("UPDATE users SET is_email_verified = 1 WHERE id = ?", (user["id"],))
                log_audit("EMAIL_VERIFIED", actor_user_id=user["id"], target_type="user", target_id=user["id"])

                if user["role"] == "parent" and not user["is_approved"]:
                    # Notify Principal and Admin so they can approve the parent
                    approvers = query_all("SELECT id FROM users WHERE role IN ('principal', 'admin') AND is_active = 1")
                    for approver in approvers:
                        create_notification(
                            approver["id"],
                            "New parent approval request",
                            f"A parent linked to roll number {user['child_roll_number']} verified their email and is waiting for approval.",
                        )
                    session.pop("pending_otp_email", None)
                    session.pop("pending_otp_purpose", None)
                    flash(
                        "Email verified! Because this is a parent account, you can log in after the Principal or Admin approves it.",
                        "success",
                    )
                    return redirect(url_for("auth.login", role="parent"))

            session.pop("pending_otp_email", None)
            session.pop("pending_otp_purpose", None)
            flash("Email verified! You can now log in to Trust Box.", "success")
            return redirect(url_for("auth.login", role=user["role"] if user else "student"))

        elif purpose == "renew":
            pending_code = session.get("renew_pending_code")
            pending_year = session.get("renew_pending_year")
            user = get_current_user()
            if user and pending_code and pending_year:
                execute_sql(
                    "UPDATE users SET college_code_used = ?, valid_until_year = ? WHERE id = ?",
                    (pending_code, pending_year, user["id"]),
                )
                log_audit(
                    "YEARLY_RENEWAL",
                    actor_user_id=user["id"],
                    target_type="user",
                    target_id=user["id"],
                    details=f"Renewed for academic year {pending_year}",
                )
            session.pop("pending_otp_email", None)
            session.pop("pending_otp_purpose", None)
            session.pop("renew_pending_code", None)
            session.pop("renew_pending_year", None)
            flash("Yearly renewal complete! Welcome back to Trust Box.", "success")
            return redirect(url_for("submissions.dashboard"))

    return render_template("auth/verify_otp.html", email=email, purpose=purpose)


@auth_bp.route("/resend-otp", methods=["POST"])
def resend_otp():
    """Generate and send a fresh OTP for the pending verification session."""
    email = session.get("pending_otp_email")
    purpose = session.get("pending_otp_purpose", "register")
    if not email:
        flash("No OTP verification is pending.", "warning")
        return redirect(url_for("auth.home"))

    user = query_one("SELECT id FROM users WHERE LOWER(email) = ?", (email,))
    channel, _ = create_and_send_otp(email, purpose=purpose, user_id=user["id"] if user else None)
    if channel == "terminal":
        flash("A new OTP was printed in the terminal window (email settings not configured).", "info")
    else:
        flash("A new OTP has been sent to your email.", "success")
    return redirect(url_for("auth.verify_otp"))


def _handle_login(portal_role):
    """Shared login logic for Student/Parent/Teacher (and HOD/Principal via Teacher) and Admin."""
    identifier = request.form.get("identifier", "").strip()
    password = request.form.get("password", "")

    if not identifier or not password:
        flash("Please enter your email/phone and password.", "error")
        return None

    # Allow logging in with either email OR phone number
    if "@" in identifier:
        user = query_one("SELECT * FROM users WHERE LOWER(email) = ?", (identifier.lower(),))
    else:
        user = query_one("SELECT * FROM users WHERE phone = ?", (clean_phone(identifier),))

    if not user:
        log_audit("LOGIN_FAILED", target_type="auth", details=f"Unknown identifier on {portal_role} portal")
        flash("Invalid email/phone or password.", "error")
        return None

    # Check if account is deactivated
    if not user["is_active"]:
        flash("This account has been deactivated. Please contact the college admin.", "error")
        return None

    # Check if temporarily locked after too many failed attempts
    if user["locked_until"]:
        locked_dt = datetime.strptime(user["locked_until"], "%Y-%m-%d %H:%M:%S")
        if locked_dt > datetime.now():
            mins_left = max(1, int((locked_dt - datetime.now()).total_seconds() // 60) + 1)
            flash(f"Too many failed login attempts. Try again in {mins_left} minute(s).", "error")
            return None

    # Enforce separate portal for admin vs college members
    if portal_role == "admin" and user["role"] != "admin":
        log_audit("LOGIN_FAILED", actor_user_id=user["id"], target_type="auth", details="Non-admin tried admin login")
        flash("This login page is for the separate Admin account only.", "error")
        return None

    if portal_role != "admin":
        allowed_for_portal = {
            "student": {"student"},
            "parent": {"parent"},
            # HOD & Principal sign in through the Teacher/Staff portal
            "teacher": {"teacher", "hod", "principal"},
        }.get(portal_role, {"student", "parent", "teacher"})
        if user["role"] not in allowed_for_portal:
            flash("Please choose your matching role on the home page to log in.", "warning")
            return None

    # Verify password hash
    if not verify_password(password, user["password_hash"]):
        attempts = (user["failed_login_attempts"] or 0) + 1
        locked_until = None
        if attempts >= Config.MAX_FAILED_LOGINS:
            locked_until = (datetime.now() + timedelta(minutes=Config.LOCKOUT_MINUTES)).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            flash(
                f"Account temporarily locked for {Config.LOCKOUT_MINUTES} minutes after {attempts} failed attempts.",
                "error",
            )
        else:
            remaining = Config.MAX_FAILED_LOGINS - attempts
            flash(f"Invalid email/phone or password. ({remaining} attempt(s) left before temporary lock.)", "error")

        execute_sql(
            "UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?",
            (attempts, locked_until, user["id"]),
        )
        log_audit("LOGIN_FAILED", actor_user_id=user["id"], target_type="user", target_id=user["id"], details=f"attempts={attempts}")
        return None

    # Password matched -> reset failure counter
    execute_sql(
        "UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = ?",
        (user["id"],),
    )

    # Check email OTP verification
    if not user["is_email_verified"]:
        create_and_send_otp(user["email"], purpose="register", user_id=user["id"])
        session["pending_otp_email"] = user["email"]
        session["pending_otp_purpose"] = "register"
        flash("Please verify your email OTP before logging in. A new code was sent/printed.", "warning")
        return redirect(url_for("auth.verify_otp"))

    # Check approval (especially for parents)
    if not user["is_approved"]:
        flash("Your account is still waiting for approval from the Principal or Admin.", "warning")
        return None

    # Start a clean session with fresh CSRF token and timeout
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["role"] = user["role"]
    session["csrf_token"] = secrets.token_hex(32)

    log_audit("LOGIN_SUCCESS", actor_user_id=user["id"], target_type="user", target_id=user["id"], details=f"role={user['role']}")

    if user["role"] == "admin":
        flash(f"Welcome back, {user['full_name']}.", "success")
        return redirect(url_for("admin.home"))

    if not is_user_year_valid(user):
        flash("Your yearly college access has expired. Please renew with the new college code.", "warning")
        return redirect(url_for("auth.renew"))

    flash(f"Welcome back, {user['full_name']}!", "success")
    return redirect(url_for("submissions.dashboard"))


@auth_bp.route("/login/<role>", methods=["GET", "POST"])
def login(role):
    """Login page for Student, Parent, or Teacher (includes HOD & Principal)."""
    if role not in ALLOWED_SIGNUP_ROLES:
        return redirect(url_for("auth.home"))

    if request.method == "POST":
        result = _handle_login(role)
        if result is not None:
            return result

    return render_template("auth/login.html", role=role)


@auth_bp.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    """Separate login page strictly for the Admin account."""
    if request.method == "POST":
        result = _handle_login("admin")
        if result is not None:
            return result

    return render_template("auth/login.html", role="admin")


@auth_bp.route("/renew", methods=["GET", "POST"])
def renew():
    """Yearly renewal using a new college code and email OTP verification."""
    user = get_current_user()
    if not user:
        flash("Please log in first to renew your account.", "warning")
        return redirect(url_for("auth.home"))

    if request.method == "POST":
        code_input = request.form.get("college_code", "").strip()
        code_row = get_active_college_code(code_input)
        if not code_row:
            flash("Invalid or expired college code. Please check with the college office.", "error")
            return render_template("auth/renew.html", user=user)

        channel, _ = create_and_send_otp(user["email"], purpose="renew", user_id=user["id"])
        session["pending_otp_email"] = user["email"]
        session["pending_otp_purpose"] = "renew"
        session["renew_pending_code"] = code_row["code"]
        session["renew_pending_year"] = code_row["academic_year"]

        if channel == "terminal":
            flash("Renewal OTP generated! Check the terminal window for your 6-digit code.", "info")
        else:
            flash("We sent a renewal OTP to your registered email.", "success")
        return redirect(url_for("auth.verify_otp"))

    return render_template("auth/renew.html", user=user)


@auth_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    """Submit a password reset request (must be approved by the Principal)."""
    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip()
        reason = request.form.get("reason", "").strip()[:300]

        if not identifier:
            flash("Please enter your registered email or phone number.", "error")
            return render_template("auth/forgot_password.html")

        if "@" in identifier:
            user = query_one("SELECT * FROM users WHERE LOWER(email) = ? AND is_active = 1", (identifier.lower(),))
        else:
            user = query_one("SELECT * FROM users WHERE phone = ? AND is_active = 1", (clean_phone(identifier),))

        if user:
            existing_pending = query_one(
                "SELECT id FROM password_resets WHERE user_id = ? AND status = 'pending'",
                (user["id"],),
            )
            if not existing_pending:
                reset_id = execute_sql(
                    "INSERT INTO password_resets (user_id, reason, status) VALUES (?, ?, 'pending')",
                    (user["id"], reason or "Forgot password"),
                )
                # Notify only the Principal (only Principal approves password resets)
                principals = query_all("SELECT id FROM users WHERE role = 'principal' AND is_active = 1")
                for p in principals:
                    create_notification(
                        p["id"],
                        "Password reset request",
                        f"{user['full_name']} ({user['role']}) requested a password reset approval.",
                    )
                log_audit("PASSWORD_RESET_REQUESTED", actor_user_id=user["id"], target_type="password_reset", target_id=reset_id)

        # Generic message so strangers can't check which emails/phones exist
        flash(
            "If an active account matches that email or phone, a reset request has been sent to the Principal for approval.",
            "success",
        )
        return redirect(url_for("auth.home"))

    return render_template("auth/forgot_password.html")


@auth_bp.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    """Set a new password using a Principal-approved single-use reset link."""
    token_hash = hash_token(token)
    reset_row = query_one(
        """
        SELECT pr.id, pr.user_id, pr.status, pr.token_expires_at, u.email, u.full_name
        FROM password_resets pr
        JOIN users u ON u.id = pr.user_id
        WHERE pr.reset_token_hash = ? AND pr.status = 'approved'
        """,
        (token_hash,),
    )

    if not reset_row:
        flash("This password reset link is invalid or has already been used.", "error")
        return redirect(url_for("auth.home"))

    if datetime.strptime(reset_row["token_expires_at"], "%Y-%m-%d %H:%M:%S") < datetime.now():
        flash("This password reset link has expired. Please request a new reset.", "error")
        return redirect(url_for("auth.forgot_password"))

    if request.method == "POST":
        new_password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if new_password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("auth/reset_password.html", token=token, name=reset_row["full_name"])

        if not is_strong_password(new_password):
            flash("Password must be at least 8 characters and include both letters and numbers.", "error")
            return render_template("auth/reset_password.html", token=token, name=reset_row["full_name"])

        execute_sql(
            "UPDATE users SET password_hash = ?, failed_login_attempts = 0, locked_until = NULL WHERE id = ?",
            (hash_password(new_password), reset_row["user_id"]),
        )
        execute_sql(
            "UPDATE password_resets SET status = 'used', used_at = datetime('now') WHERE id = ?",
            (reset_row["id"],),
        )
        log_audit("PASSWORD_RESET_COMPLETED", actor_user_id=reset_row["user_id"], target_type="password_reset", target_id=reset_row["id"])
        send_email_or_console(
            reset_row["email"],
            "Trust Box - Your password was changed",
            "Your Trust Box password was just reset successfully. If this was not you, contact the Principal immediately.",
        )
        flash("Your password has been updated. You can now log in.", "success")
        return redirect(url_for("auth.home"))

    return render_template("auth/reset_password.html", token=token, name=reset_row["full_name"])


@auth_bp.route("/logout", methods=["POST"])
def logout():
    """Log out safely (POST with CSRF token)."""
    user = get_current_user()
    if user:
        log_audit("LOGOUT", actor_user_id=user["id"], target_type="user", target_id=user["id"])
    session.clear()
    flash("You have been logged out safely.", "success")
    return redirect(url_for("auth.home"))
