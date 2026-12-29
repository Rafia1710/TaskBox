"""
routes/committees.py - Committee memberships & approval queues (Stage 2).

Handles:
- Students & teachers joining multiple committees as Head or Member (after approval)
- Principal / Admin approving or rejecting parent accounts
- Principal / Admin / Committee Head approving or rejecting committee join requests
- ONLY the Principal approving or rejecting password reset requests
  (the Principal NEVER sees any password!)
"""

from datetime import datetime, timedelta
import secrets

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for

from config import Config
from db import execute_sql, query_all, query_one
from security import get_current_user, hash_token, log_audit, login_required, roles_required
from utils import create_notification, send_email_or_console

committees_bp = Blueprint("committees", __name__)


def _get_head_committee_ids(user_id):
    """Return IDs of committees where this user is an approved Head."""
    rows = query_all(
        """
        SELECT committee_id
        FROM committee_members
        WHERE user_id = ? AND member_role = 'head' AND status = 'approved'
        """,
        (user_id,),
    )
    return {r["committee_id"] for r in rows}


@committees_bp.route("/committees", methods=["GET", "POST"])
@login_required
def my_committees():
    """Let students and teachers view committees and request to join several."""
    user = get_current_user()
    if user["role"] not in {"student", "teacher", "hod", "principal"}:
        flash("Only students and teachers can join college committees.", "warning")
        return redirect(url_for("submissions.dashboard"))

    if request.method == "POST":
        committee_id = request.form.get("committee_id", type=int)
        member_role = request.form.get("member_role", "member")
        if member_role not in {"head", "member"}:
            member_role = "member"

        committee = query_one("SELECT id, name FROM committees WHERE id = ? AND is_active = 1", (committee_id,))
        if not committee:
            flash("Please choose a valid committee.", "error")
            return redirect(url_for("committees.my_committees"))

        existing = query_one(
            "SELECT id, status FROM committee_members WHERE committee_id = ? AND user_id = ?",
            (committee_id, user["id"]),
        )
        if existing:
            flash(f"You already have a '{existing['status']}' entry for {committee['name']}.", "info")
            return redirect(url_for("committees.my_committees"))

        req_id = execute_sql(
            """
            INSERT INTO committee_members (committee_id, user_id, member_role, status)
            VALUES (?, ?, ?, 'pending')
            """,
            (committee_id, user["id"], member_role),
        )
        log_audit(
            "COMMITTEE_JOIN_REQUEST",
            actor_user_id=user["id"],
            target_type="committee_member",
            target_id=req_id,
            details=f"{committee['name']} as {member_role}",
        )

        # Notify Principal and Admin of the join request
        approvers = query_all("SELECT id FROM users WHERE role IN ('principal', 'admin') AND is_active = 1")
        for approver in approvers:
            create_notification(
                approver["id"],
                "Committee join request",
                f"{user['full_name']} asked to join {committee['name']} as {member_role}.",
            )

        flash(f"Request sent to join {committee['name']} as {member_role.title()}. Waiting for approval.", "success")
        return redirect(url_for("committees.my_committees"))

    committees = query_all("SELECT id, name, description, is_icc FROM committees WHERE is_active = 1 ORDER BY name")
    memberships = query_all(
        """
        SELECT cm.id, cm.committee_id, cm.member_role, cm.status, cm.requested_at, c.name AS committee_name
        FROM committee_members cm
        JOIN committees c ON c.id = cm.committee_id
        WHERE cm.user_id = ?
        ORDER BY c.name
        """,
        (user["id"],),
    )
    joined_ids = {m["committee_id"] for m in memberships}
    return render_template(
        "approvals/my_committees.html",
        committees=committees,
        memberships=memberships,
        joined_ids=joined_ids,
    )


@committees_bp.route("/approvals/committees", methods=["GET"])
@login_required
def pending_committees():
    """Principal/Admin see all pending committee requests; Heads see member requests for their committees."""
    user = get_current_user()
    head_ids = _get_head_committee_ids(user["id"])

    if user["role"] in {"principal", "admin"}:
        rows = query_all(
            """
            SELECT cm.id, cm.committee_id, cm.member_role, cm.status, cm.requested_at,
                   c.name AS committee_name, u.full_name, u.role AS user_role, u.official_id, u.department
            FROM committee_members cm
            JOIN committees c ON c.id = cm.committee_id
            JOIN users u ON u.id = cm.user_id
            WHERE cm.status = 'pending'
            ORDER BY cm.requested_at ASC
            """
        )
    elif head_ids:
        placeholders = ",".join("?" for _ in head_ids)
        rows = query_all(
            f"""
            SELECT cm.id, cm.committee_id, cm.member_role, cm.status, cm.requested_at,
                   c.name AS committee_name, u.full_name, u.role AS user_role, u.official_id, u.department
            FROM committee_members cm
            JOIN committees c ON c.id = cm.committee_id
            JOIN users u ON u.id = cm.user_id
            WHERE cm.status = 'pending'
              AND cm.member_role = 'member'
              AND cm.committee_id IN ({placeholders})
            ORDER BY cm.requested_at ASC
            """,
            tuple(head_ids),
        )
    else:
        abort(403)

    return render_template("approvals/pending_committees.html", requests_list=rows)


@committees_bp.route("/approvals/committees/<int:req_id>/<decision>", methods=["POST"])
@login_required
def decide_committee(req_id, decision):
    """Approve or reject a committee join request."""
    if decision not in {"approve", "reject"}:
        abort(400)

    user = get_current_user()
    req_row = query_one(
        """
        SELECT cm.id, cm.committee_id, cm.user_id, cm.member_role, c.name AS committee_name
        FROM committee_members cm
        JOIN committees c ON c.id = cm.committee_id
        WHERE cm.id = ? AND cm.status = 'pending'
        """,
        (req_id,),
    )
    if not req_row:
        flash("That committee request was not found or already decided.", "warning")
        return redirect(url_for("committees.pending_committees"))

    head_ids = _get_head_committee_ids(user["id"])
    can_decide = user["role"] in {"principal", "admin"} or (
        req_row["committee_id"] in head_ids and req_row["member_role"] == "member"
    )
    if not can_decide:
        abort(403)

    new_status = "approved" if decision == "approve" else "rejected"
    execute_sql(
        """
        UPDATE committee_members
        SET status = ?, approved_by = ?, decided_at = datetime('now')
        WHERE id = ?
        """,
        (new_status, user["id"], req_id),
    )
    create_notification(
        req_row["user_id"],
        f"Committee request {new_status}",
        f"Your request to join {req_row['committee_name']} as {req_row['member_role']} was {new_status}.",
    )
    log_audit(
        f"COMMITTEE_{new_status.upper()}",
        actor_user_id=user["id"],
        target_type="committee_member",
        target_id=req_id,
    )
    flash(f"Committee request {new_status}.", "success")
    return redirect(url_for("committees.pending_committees"))


@committees_bp.route("/approvals/parents")
@roles_required("principal", "admin")
def pending_parents():
    """List parent accounts awaiting approval (Principal or Admin only)."""
    rows = query_all(
        """
        SELECT u.id, u.full_name, u.email, u.phone, u.child_roll_number,
               u.is_email_verified, u.created_at,
               cr.full_name AS student_name, cr.department AS student_dept, cr.year_of_study AS student_year
        FROM users u
        LEFT JOIN college_records cr
          ON cr.record_type = 'student' AND UPPER(cr.official_id) = UPPER(u.child_roll_number)
        WHERE u.role = 'parent' AND u.is_approved = 0 AND u.is_active = 1
        ORDER BY u.created_at ASC
        """
    )
    return render_template("approvals/pending_parents.html", parents=rows)


@committees_bp.route("/approvals/parents/<int:parent_id>/<decision>", methods=["POST"])
@roles_required("principal", "admin")
def decide_parent(parent_id, decision):
    """Approve or reject a parent account."""
    if decision not in {"approve", "reject"}:
        abort(400)

    user = get_current_user()
    parent = query_one("SELECT id, email, full_name FROM users WHERE id = ? AND role = 'parent' AND is_approved = 0", (parent_id,))
    if not parent:
        flash("Parent request not found or already handled.", "warning")
        return redirect(url_for("committees.pending_parents"))

    if decision == "approve":
        execute_sql(
            "UPDATE users SET is_approved = 1, approved_by = ? WHERE id = ?",
            (user["id"], parent_id),
        )
        send_email_or_console(
            parent["email"],
            "Trust Box - Parent account approved",
            f"Hello {parent['full_name']},\n\nYour Trust Box parent account has been approved. You can now log in.",
        )
        log_audit("PARENT_APPROVED", actor_user_id=user["id"], target_type="user", target_id=parent_id)
        flash(f"Approved parent account for {parent['full_name']}.", "success")
    else:
        execute_sql("UPDATE users SET is_active = 0 WHERE id = ?", (parent_id,))
        log_audit("PARENT_REJECTED", actor_user_id=user["id"], target_type="user", target_id=parent_id)
        flash(f"Rejected parent account for {parent['full_name']}.", "info")

    return redirect(url_for("committees.pending_parents"))


@committees_bp.route("/approvals/password-resets")
@roles_required("principal")
def password_resets():
    """ONLY the Principal can view and approve password reset requests."""
    rows = query_all(
        """
        SELECT pr.id, pr.reason, pr.status, pr.requested_at, pr.reviewed_at,
               u.full_name, u.email, u.role, u.official_id, u.department
        FROM password_resets pr
        JOIN users u ON u.id = pr.user_id
        ORDER BY
            CASE pr.status WHEN 'pending' THEN 0 ELSE 1 END,
            pr.requested_at DESC
        """
    )
    return render_template("approvals/password_resets.html", resets=rows)


@committees_bp.route("/approvals/password-resets/<int:reset_id>/<decision>", methods=["POST"])
@roles_required("principal")
def decide_password_reset(reset_id, decision):
    """
    ONLY the Principal approves/rejects password resets.
    The Principal NEVER sees any password — approving only emails/prints a one-time link.
    """
    if decision not in {"approve", "reject"}:
        abort(400)

    principal = get_current_user()
    req_row = query_one(
        """
        SELECT pr.id, pr.user_id, pr.status, u.email, u.full_name
        FROM password_resets pr
        JOIN users u ON u.id = pr.user_id
        WHERE pr.id = ? AND pr.status = 'pending'
        """,
        (reset_id,),
    )
    if not req_row:
        flash("Password reset request not found or already decided.", "warning")
        return redirect(url_for("committees.password_resets"))

    if decision == "approve":
        raw_token = secrets.token_urlsafe(32)
        expires_at = (datetime.now() + timedelta(hours=Config.RESET_TOKEN_HOURS)).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        execute_sql(
            """
            UPDATE password_resets
            SET status = 'approved',
                reset_token_hash = ?,
                token_expires_at = ?,
                reviewed_by = ?,
                reviewed_at = datetime('now')
            WHERE id = ?
            """,
            (hash_token(raw_token), expires_at, principal["id"], reset_id),
        )
        reset_link = url_for("auth.reset_password", token=raw_token, _external=True)
        _, channel = send_email_or_console(
            req_row["email"],
            "Trust Box - Password reset approved",
            (
                f"Hello {req_row['full_name']},\n\n"
                f"The Principal approved your password reset request.\n"
                f"Use this one-time link within {Config.RESET_TOKEN_HOURS} hours to choose a new password:\n"
                f"{reset_link}\n\n"
                f"Note: The Principal never saw your old or new password."
            ),
        )
        log_audit("PASSWORD_RESET_APPROVED", actor_user_id=principal["id"], target_type="password_reset", target_id=reset_id)
        if channel == "terminal":
            flash("Approved! Because email settings are missing, the reset link was printed in the terminal.", "success")
        else:
            flash("Approved! A one-time password reset link has been emailed to the user.", "success")
    else:
        execute_sql(
            """
            UPDATE password_resets
            SET status = 'rejected', reviewed_by = ?, reviewed_at = datetime('now')
            WHERE id = ?
            """,
            (principal["id"], reset_id),
        )
        log_audit("PASSWORD_RESET_REJECTED", actor_user_id=principal["id"], target_type="password_reset", target_id=reset_id)
        flash("Password reset request rejected.", "info")

    return redirect(url_for("committees.password_resets"))
