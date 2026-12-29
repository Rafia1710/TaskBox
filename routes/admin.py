"""
routes/admin.py - Separate Admin management panel for Trust Box (Stage 2).

The Admin manages:
- Official college records (students & teachers)
- Yearly college access codes
- Committees
- HOD and Principal accounts
- Security audit logs

NOTE: Admin cannot approve password resets (only the Principal can!).
"""

from flask import Blueprint, flash, redirect, render_template, request, url_for

from db import execute_sql, query_all, query_one
from security import get_current_user, hash_password, log_audit, roles_required
from utils import clean_phone, get_latest_active_year, is_strong_password, is_valid_phone

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")
DEPARTMENTS = ["CSE", "ECE", "Mechanical", "Civil", "EEE", "Humanities", "Administration"]


@admin_bp.route("/")
@roles_required("admin")
def home():
    """Admin overview with counts and quick links."""
    stats = {
        "records": query_one("SELECT COUNT(*) AS c FROM college_records WHERE is_active = 1")["c"],
        "codes": query_one("SELECT COUNT(*) AS c FROM college_codes WHERE is_active = 1")["c"],
        "committees": query_one("SELECT COUNT(*) AS c FROM committees WHERE is_active = 1")["c"],
        "users": query_one("SELECT COUNT(*) AS c FROM users WHERE is_active = 1")["c"],
        "pending_parents": query_one("SELECT COUNT(*) AS c FROM users WHERE role = 'parent' AND is_approved = 0 AND is_active = 1")["c"],
        "pending_committees": query_one("SELECT COUNT(*) AS c FROM committee_members WHERE status = 'pending'")["c"],
    }
    return render_template("admin/admin_home.html", stats=stats)


@admin_bp.route("/records", methods=["GET", "POST"])
@roles_required("admin")
def college_records():
    """Add and view official student/teacher college records."""
    admin_user = get_current_user()
    if request.method == "POST":
        record_type = request.form.get("record_type", "student")
        official_id = request.form.get("official_id", "").strip().upper()
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = clean_phone(request.form.get("phone", ""))
        department = request.form.get("department", "").strip()
        year_raw = request.form.get("year_of_study", "").strip()
        year_of_study = int(year_raw) if (record_type == "student" and year_raw in {"1", "2", "3", "4"}) else None

        if record_type not in {"student", "teacher"} or not all([official_id, full_name, email, department]):
            flash("Please fill in all required record fields.", "error")
        else:
            try:
                rec_id = execute_sql(
                    """
                    INSERT INTO college_records (record_type, official_id, full_name, email, phone, department, year_of_study)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (record_type, official_id, full_name, email, phone or None, department, year_of_study),
                )
                log_audit("ADMIN_ADD_RECORD", actor_user_id=admin_user["id"], target_type="college_record", target_id=rec_id, details=official_id)
                flash(f"Added {record_type} record {official_id}.", "success")
                return redirect(url_for("admin.college_records"))
            except Exception:
                flash("A record with that ID or email already exists.", "error")

    records = query_all("SELECT * FROM college_records ORDER BY record_type, official_id")
    return render_template("admin/college_records.html", records=records, departments=DEPARTMENTS)


@admin_bp.route("/records/<int:record_id>/toggle", methods=["POST"])
@roles_required("admin")
def toggle_record(record_id):
    """Enable or disable a college record."""
    admin_user = get_current_user()
    row = query_one("SELECT id, is_active, official_id FROM college_records WHERE id = ?", (record_id,))
    if row:
        new_val = 0 if row["is_active"] else 1
        execute_sql("UPDATE college_records SET is_active = ? WHERE id = ?", (new_val, record_id))
        log_audit("ADMIN_TOGGLE_RECORD", actor_user_id=admin_user["id"], target_type="college_record", target_id=record_id, details=f"active={new_val}")
        flash(f"Updated status for {row['official_id']}.", "success")
    return redirect(url_for("admin.college_records"))


@admin_bp.route("/codes", methods=["GET", "POST"])
@roles_required("admin")
def college_codes():
    """Add and manage yearly college access codes."""
    admin_user = get_current_user()
    if request.method == "POST":
        code = request.form.get("code", "").strip().upper()
        year_raw = request.form.get("academic_year", "").strip()
        description = request.form.get("description", "").strip()
        expires_at = request.form.get("expires_at", "").strip()

        if not all([code, year_raw, expires_at]) or not year_raw.isdigit():
            flash("Please provide code, numeric academic year, and expiry date.", "error")
        else:
            if len(expires_at) == 10:
                expires_at = expires_at + " 23:59:59"
            try:
                cid = execute_sql(
                    """
                    INSERT INTO college_codes (code, academic_year, description, is_active, expires_at)
                    VALUES (?, ?, ?, 1, ?)
                    """,
                    (code, int(year_raw), description, expires_at),
                )
                log_audit("ADMIN_ADD_CODE", actor_user_id=admin_user["id"], target_type="college_code", target_id=cid, details=code)
                flash(f"Created college code {code}.", "success")
                return redirect(url_for("admin.college_codes"))
            except Exception:
                flash("That college code already exists.", "error")

    codes = query_all("SELECT * FROM college_codes ORDER BY academic_year DESC, id DESC")
    return render_template("admin/college_codes.html", codes=codes)


@admin_bp.route("/codes/<int:code_id>/toggle", methods=["POST"])
@roles_required("admin")
def toggle_code(code_id):
    """Activate or deactivate a yearly college code."""
    admin_user = get_current_user()
    row = query_one("SELECT id, is_active, code FROM college_codes WHERE id = ?", (code_id,))
    if row:
        new_val = 0 if row["is_active"] else 1
        execute_sql("UPDATE college_codes SET is_active = ? WHERE id = ?", (new_val, code_id))
        log_audit("ADMIN_TOGGLE_CODE", actor_user_id=admin_user["id"], target_type="college_code", target_id=code_id, details=f"active={new_val}")
        flash(f"Code {row['code']} is now {'active' if new_val else 'inactive'}.", "success")
    return redirect(url_for("admin.college_codes"))


@admin_bp.route("/committees", methods=["GET", "POST"])
@roles_required("admin")
def committees():
    """Add or toggle college committees."""
    admin_user = get_current_user()
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        is_icc = 1 if request.form.get("is_icc") == "1" else 0
        if not name:
            flash("Committee name is required.", "error")
        else:
            try:
                cid = execute_sql(
                    "INSERT INTO committees (name, description, is_icc, is_active) VALUES (?, ?, ?, 1)",
                    (name, description, is_icc),
                )
                log_audit("ADMIN_ADD_COMMITTEE", actor_user_id=admin_user["id"], target_type="committee", target_id=cid, details=name)
                flash(f"Added committee '{name}'.", "success")
                return redirect(url_for("admin.committees"))
            except Exception:
                flash("A committee with that name already exists.", "error")

    rows = query_all("SELECT * FROM committees ORDER BY name")
    return render_template("admin/committees.html", committees=rows)


@admin_bp.route("/committees/<int:committee_id>/toggle", methods=["POST"])
@roles_required("admin")
def toggle_committee(committee_id):
    """Enable or disable a committee."""
    admin_user = get_current_user()
    row = query_one("SELECT id, is_active, name FROM committees WHERE id = ?", (committee_id,))
    if row:
        new_val = 0 if row["is_active"] else 1
        execute_sql("UPDATE committees SET is_active = ? WHERE id = ?", (new_val, committee_id))
        log_audit("ADMIN_TOGGLE_COMMITTEE", actor_user_id=admin_user["id"], target_type="committee", target_id=committee_id, details=f"active={new_val}")
        flash(f"Committee '{row['name']}' updated.", "success")
    return redirect(url_for("admin.committees"))


@admin_bp.route("/accounts", methods=["GET", "POST"])
@roles_required("admin")
def accounts():
    """Manage HOD and Principal accounts (and view all user accounts)."""
    admin_user = get_current_user()
    if request.method == "POST":
        role = request.form.get("role", "hod")
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = clean_phone(request.form.get("phone", ""))
        official_id = request.form.get("official_id", "").strip().upper()
        department = request.form.get("department", "").strip()
        password = request.form.get("password", "")

        if role not in {"hod", "principal"}:
            flash("Admin can create HOD or Principal accounts here.", "error")
        elif not all([full_name, email, phone, official_id, department, password]):
            flash("Please fill in all fields.", "error")
        elif not is_valid_phone(phone):
            flash("Please enter a valid 10-digit phone number.", "error")
        elif not is_strong_password(password):
            flash("Password must be at least 8 characters with letters and numbers.", "error")
        else:
            try:
                uid = execute_sql(
                    """
                    INSERT INTO users (
                        full_name, email, phone, password_hash, role, official_id,
                        department, is_email_verified, is_approved, approved_by,
                        valid_until_year, is_active
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?, 1)
                    """,
                    (
                        full_name, email, phone, hash_password(password), role, official_id,
                        department, admin_user["id"], get_latest_active_year(),
                    ),
                )
                log_audit("ADMIN_CREATE_AUTHORITY", actor_user_id=admin_user["id"], target_type="user", target_id=uid, details=f"role={role}")
                flash(f"Created {role.upper()} account for {full_name}.", "success")
                return redirect(url_for("admin.accounts"))
            except Exception:
                flash("An account with that email, phone, or employee ID already exists.", "error")

    users = query_all(
        """
        SELECT id, full_name, email, phone, role, official_id, department,
               year_of_study, child_roll_number, is_email_verified, is_approved,
               valid_until_year, is_active
        FROM users
        ORDER BY
            CASE role
                WHEN 'admin' THEN 1
                WHEN 'principal' THEN 2
                WHEN 'hod' THEN 3
                WHEN 'teacher' THEN 4
                WHEN 'student' THEN 5
                ELSE 6
            END,
            full_name
        """
    )
    return render_template("admin/accounts.html", users=users, departments=DEPARTMENTS)


@admin_bp.route("/accounts/<int:user_id>/toggle", methods=["POST"])
@roles_required("admin")
def toggle_account(user_id):
    """Enable or disable a non-admin account."""
    admin_user = get_current_user()
    if user_id == admin_user["id"]:
        flash("You cannot deactivate your own admin account.", "warning")
        return redirect(url_for("admin.accounts"))

    row = query_one("SELECT id, is_active, full_name FROM users WHERE id = ?", (user_id,))
    if row:
        new_val = 0 if row["is_active"] else 1
        execute_sql("UPDATE users SET is_active = ? WHERE id = ?", (new_val, user_id))
        log_audit("ADMIN_TOGGLE_USER", actor_user_id=admin_user["id"], target_type="user", target_id=user_id, details=f"active={new_val}")
        flash(f"Updated status for {row['full_name']}.", "success")
    return redirect(url_for("admin.accounts"))


@admin_bp.route("/audit-log")
@roles_required("admin")
def audit_log():
    """View latest security and activity logs (no passwords stored here)."""
    logs = query_all(
        """
        SELECT a.id, a.action, a.target_type, a.target_id, a.details, a.ip_address, a.created_at,
               u.full_name AS actor_name, u.role AS actor_role
        FROM audit_logs a
        LEFT JOIN users u ON u.id = a.actor_user_id
        ORDER BY a.id DESC
        LIMIT 200
        """
    )
    return render_template("admin/audit_log.html", logs=logs)
