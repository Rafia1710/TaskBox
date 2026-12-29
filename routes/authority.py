"""
routes/authority.py - Replies, Authority Review, Escalation, Reminders, Rating & Reopen (Stage 4).

Keeps all follow-up actions cleanly separated and strictly permission-checked:
- Replies (highlights Principal messages, keeps sender anonymous)
- Status updates (submitted -> under_review -> action_taken -> closed)
- Release complaint to accused after authority review
- Redact & publish college problems for the "Me too" board
- One reminder per day by sender
- Rating (1-5) and one-time reopen on closed cases
- Authority Review Queue with search & filters
"""

import csv
from datetime import datetime, timedelta
import io

from flask import Blueprint, Response, abort, flash, redirect, render_template, request, url_for

from db import execute_sql, query_all, query_one
from routes.submissions import (
    _can_user_view_submission,
    _fetch_inbox_rows,
    _get_user_committee_roles,
)
from security import get_current_user, log_audit, login_required, roles_required
from utils import create_notification, refresh_overdue_and_escalations

authority_bp = Blueprint("authority", __name__)

VALID_STATUSES = {"submitted", "under_review", "action_taken", "closed"}


def _notify_submission_receivers(sub, title, message, exclude_user_id=None):
    """Notify the responsible authority / committee head (and Principal if escalated, never the accused)."""
    targets = set()
    if sub["receiver_user_id"]:
        targets.add(sub["receiver_user_id"])
    elif sub["receiver_committee_id"]:
        if sub["is_harassment"] == 1:
            rows = query_all(
                "SELECT user_id FROM committee_members WHERE committee_id = ? AND status = 'approved'",
                (sub["receiver_committee_id"],),
            )
        else:
            rows = query_all(
                "SELECT user_id FROM committee_members WHERE committee_id = ? AND member_role = 'head' AND status = 'approved'",
                (sub["receiver_committee_id"],),
            )
        for r in rows:
            targets.add(r["user_id"])

    if sub["escalated_to_principal"] == 1 and sub["is_harassment"] == 0:
        principal = query_one("SELECT id FROM users WHERE role = 'principal' AND is_active = 1 LIMIT 1")
        if principal and principal["id"] != sub["accused_user_id"]:
            targets.add(principal["id"])

    # Never leak to excluded user or an accused who hasn't been released the case
    if exclude_user_id:
        targets.discard(exclude_user_id)
    if sub["accused_user_id"] and sub["accused_can_view"] == 0:
        targets.discard(sub["accused_user_id"])

    for uid in targets:
        create_notification(uid, title, message, submission_id=sub["id"])


@authority_bp.route("/authority/review")
@login_required
def review_queue():
    """Queue of assigned/escalated submissions for HODs, Principal, and Committee Heads."""
    user = get_current_user()
    comm_roles = _get_user_committee_roles(user["id"])
    is_authority = user["role"] in {"hod", "principal"} or bool(comm_roles)
    if not is_authority:
        abort(403)

    refresh_overdue_and_escalations()

    # Reuse safe Inbox query (never contains sender identity!)
    items = _fetch_inbox_rows(user)
    items = [it for it in items if it["inbox_tag"] != "Accused (after review)"]

    q = request.args.get("q", "").strip().lower()
    category = request.args.get("category", "").strip()
    status = request.args.get("status", "").strip()
    urgency = request.args.get("urgency", "").strip()
    only_overdue = request.args.get("overdue", "").strip() == "1"

    filtered = []
    for it in items:
        if q and q not in it["title"].lower():
            continue
        if category and it["category"] != category:
            continue
        if status and it["status"] != status:
            continue
        if urgency and it["urgency"] != urgency:
            continue
        if only_overdue and not it["is_overdue"]:
            continue
        filtered.append(it)

    counts = {
        "total": len(items),
        "overdue": sum(1 for it in items if it["is_overdue"]),
        "escalated": sum(1 for it in items if it["escalated_to_principal"]),
        "open": sum(1 for it in items if it["status"] != "closed"),
    }
    return render_template(
        "authority/review_queue.html",
        items=filtered,
        counts=counts,
        filters={"q": q, "category": category, "status": status, "urgency": urgency, "overdue": only_overdue},
    )


@authority_bp.route("/submission/<int:sub_id>/reply", methods=["POST"])
@login_required
def add_reply(sub_id):
    """Post a reply on a submission (sender stays anonymous; Principal messages are highlighted)."""
    user = get_current_user()
    sub = query_one("SELECT * FROM submissions WHERE id = ?", (sub_id,))
    if not sub:
        abort(404)

    viewer_role = _can_user_view_submission(user, sub)
    if not viewer_role:
        abort(403)

    message = request.form.get("message", "").strip()
    if not message:
        flash("Please write a reply before sending.", "error")
        return redirect(url_for("submissions.view_submission", sub_id=sub_id))

    is_principal = 0
    if viewer_role == "sender":
        author_label = "sender"
    elif viewer_role == "accused":
        author_label = "accused"
    elif user["role"] == "principal" and viewer_role == "principal":
        author_label = "principal"
        is_principal = 1
    elif sub["receiver_committee_id"]:
        author_label = "committee_head"
    else:
        author_label = "receiver"

    execute_sql(
        """
        INSERT INTO replies (submission_id, author_user_id, author_label, is_principal, message)
        VALUES (?, ?, ?, ?, ?)
        """,
        (sub_id, user["id"], author_label, is_principal, message),
    )
    execute_sql("UPDATE submissions SET updated_at = datetime('now') WHERE id = ?", (sub_id,))

    # Notify relevant parties
    if viewer_role == "sender":
        _notify_submission_receivers(
            sub,
            "New reply from Anonymous Sender",
            f"The sender replied on submission #{sub_id}: '{sub['title']}'.",
            exclude_user_id=user["id"],
        )
    else:
        label_text = "Principal" if is_principal else author_label.replace("_", " ").title()
        create_notification(
            sub["sender_id"],
            f"New reply from {label_text}",
            f"{label_text} replied on '{sub['title']}'.",
            submission_id=sub_id,
        )
        if viewer_role == "accused":
            _notify_submission_receivers(
                sub,
                "Accused member replied",
                f"The accused member replied on complaint #{sub_id}: '{sub['title']}'.",
                exclude_user_id=user["id"],
            )

    log_audit("SUBMISSION_REPLY", actor_user_id=user["id"], target_type="submission", target_id=sub_id, details=f"as={author_label}")
    flash("Reply sent.", "success")
    return redirect(url_for("submissions.view_submission", sub_id=sub_id))


@authority_bp.route("/authority/submission/<int:sub_id>/status", methods=["POST"])
@login_required
def update_status(sub_id):
    """Update submission status: submitted -> under_review -> action_taken -> closed."""
    user = get_current_user()
    sub = query_one("SELECT * FROM submissions WHERE id = ?", (sub_id,))
    if not sub:
        abort(404)

    viewer_role = _can_user_view_submission(user, sub)
    if viewer_role not in {"receiver", "principal"}:
        abort(403)

    new_status = request.form.get("status", "").strip()
    if new_status not in VALID_STATUSES:
        flash("Invalid status selected.", "error")
        return redirect(url_for("submissions.view_submission", sub_id=sub_id))

    if new_status == "closed":
        execute_sql(
            """
            UPDATE submissions
            SET status = 'closed',
                is_overdue = 0,
                closed_at = datetime('now'),
                updated_at = datetime('now')
            WHERE id = ?
            """,
            (sub_id,),
        )
    else:
        execute_sql(
            """
            UPDATE submissions
            SET status = ?,
                closed_at = NULL,
                updated_at = datetime('now')
            WHERE id = ?
            """,
            (new_status, sub_id),
        )

    create_notification(
        sub["sender_id"],
        "Status updated",
        f"Your {sub['category']} '{sub['title']}' is now marked '{new_status.replace('_', ' ').title()}'.",
        submission_id=sub_id,
    )
    log_audit("STATUS_UPDATED", actor_user_id=user["id"], target_type="submission", target_id=sub_id, details=f"status={new_status}")
    flash(f"Status updated to '{new_status.replace('_', ' ').title()}'.", "success")
    return redirect(url_for("submissions.view_submission", sub_id=sub_id))


@authority_bp.route("/authority/submission/<int:sub_id>/release-accused", methods=["POST"])
@login_required
def release_to_accused(sub_id):
    """Release a complaint to the accused AFTER authority review so they can view & reply."""
    user = get_current_user()
    sub = query_one("SELECT * FROM submissions WHERE id = ?", (sub_id,))
    if not sub:
        abort(404)

    viewer_role = _can_user_view_submission(user, sub)
    if viewer_role not in {"receiver", "principal"}:
        abort(403)

    if not sub["accused_user_id"]:
        flash("No accused person was named on this complaint.", "warning")
        return redirect(url_for("submissions.view_submission", sub_id=sub_id))

    if sub["accused_can_view"] == 1:
        flash("This complaint was already released to the accused.", "info")
        return redirect(url_for("submissions.view_submission", sub_id=sub_id))

    # Move status out of 'submitted' into 'under_review' automatically when releasing
    next_status = "under_review" if sub["status"] == "submitted" else sub["status"]
    execute_sql(
        """
        UPDATE submissions
        SET accused_can_view = 1,
            accused_released_at = datetime('now'),
            status = ?,
            updated_at = datetime('now')
        WHERE id = ?
        """,
        (next_status, sub_id),
    )
    create_notification(
        sub["accused_user_id"],
        "Complaint shared for your response",
        f"After authority review, complaint #{sub_id} ('{sub['title']}') was shared with you. The sender remains anonymous.",
        submission_id=sub_id,
    )
    create_notification(
        sub["sender_id"],
        "Complaint released for response",
        f"After review, your complaint '{sub['title']}' was shared with the named person so they can reply.",
        submission_id=sub_id,
    )
    log_audit("RELEASED_TO_ACCUSED", actor_user_id=user["id"], target_type="submission", target_id=sub_id)
    flash("Complaint released to the accused member for reply. Sender identity remains hidden.", "success")
    return redirect(url_for("submissions.view_submission", sub_id=sub_id))


@authority_bp.route("/authority/submission/<int:sub_id>/publish-problem", methods=["POST"])
@login_required
def publish_problem(sub_id):
    """
    Publish a college problem on the 'Me too' board ONLY after an authority
    writes/approves a redacted summary with identifying details removed.
    """
    user = get_current_user()
    sub = query_one("SELECT * FROM submissions WHERE id = ?", (sub_id,))
    if not sub:
        abort(404)

    viewer_role = _can_user_view_submission(user, sub)
    if viewer_role not in {"receiver", "principal"}:
        abort(403)

    if sub["category"] != "problem":
        flash("Only college problems can be published on the 'Me too' board.", "error")
        return redirect(url_for("submissions.view_submission", sub_id=sub_id))

    action = request.form.get("action", "publish")
    if action == "unpublish":
        execute_sql(
            "UPDATE submissions SET is_published_for_metoo = 0, updated_at = datetime('now') WHERE id = ?",
            (sub_id,),
        )
        log_audit("PROBLEM_UNPUBLISHED", actor_user_id=user["id"], target_type="submission", target_id=sub_id)
        flash("Removed this problem from the public 'Me too' board.", "info")
        return redirect(url_for("submissions.view_submission", sub_id=sub_id))

    redacted_text = request.form.get("public_redacted_text", "").strip()
    confirmed = request.form.get("confirm_redacted") == "1"
    if not redacted_text or not confirmed:
        flash("Please enter the cleaned summary and confirm all identifying details were removed.", "error")
        return redirect(url_for("submissions.view_submission", sub_id=sub_id))

    execute_sql(
        """
        UPDATE submissions
        SET public_redacted_text = ?,
            is_published_for_metoo = 1,
            updated_at = datetime('now')
        WHERE id = ?
        """,
        (redacted_text, sub_id),
    )
    log_audit("PROBLEM_PUBLISHED_METOO", actor_user_id=user["id"], target_type="submission", target_id=sub_id)
    flash("Published redacted problem to the 'Me too' board!", "success")
    return redirect(url_for("submissions.view_submission", sub_id=sub_id))


@authority_bp.route("/submission/<int:sub_id>/remind", methods=["POST"])
@login_required
def send_reminder(sub_id):
    """Allow the sender to send at most ONE reminder per day on an open submission."""
    user = get_current_user()
    sub = query_one("SELECT * FROM submissions WHERE id = ?", (sub_id,))
    if not sub:
        abort(404)

    if sub["sender_id"] != user["id"]:
        abort(403)

    if sub["status"] == "closed":
        flash("This case is already closed.", "info")
        return redirect(url_for("submissions.view_submission", sub_id=sub_id))

    if sub["last_reminder_at"]:
        last_dt = datetime.strptime(sub["last_reminder_at"], "%Y-%m-%d %H:%M:%S")
        next_allowed = last_dt + timedelta(hours=24)
        if next_allowed > datetime.now():
            flash("You can send only one reminder per day. Please try again tomorrow.", "warning")
            return redirect(url_for("submissions.view_submission", sub_id=sub_id))

    execute_sql(
        "UPDATE submissions SET last_reminder_at = datetime('now'), updated_at = datetime('now') WHERE id = ?",
        (sub_id,),
    )
    _notify_submission_receivers(
        sub,
        "Reminder on pending submission",
        f"The anonymous sender sent a daily reminder for '{sub['title']}' (due {sub['deadline_at'][:10]}).",
        exclude_user_id=user["id"],
    )
    log_audit("REMINDER_SENT", actor_user_id=user["id"], target_type="submission", target_id=sub_id)
    flash("Reminder sent to the receiver.", "success")
    return redirect(url_for("submissions.view_submission", sub_id=sub_id))


@authority_bp.route("/submission/<int:sub_id>/rate", methods=["POST"])
@login_required
def rate_submission(sub_id):
    """Let the sender rate a closed case (1 to 5 + optional comment)."""
    user = get_current_user()
    sub = query_one("SELECT * FROM submissions WHERE id = ?", (sub_id,))
    if not sub:
        abort(404)

    if sub["sender_id"] != user["id"]:
        abort(403)

    if sub["status"] != "closed":
        flash("You can rate a case only after it is closed.", "warning")
        return redirect(url_for("submissions.view_submission", sub_id=sub_id))

    rating = request.form.get("rating", type=int)
    comment = request.form.get("rating_comment", "").strip()[:400]
    if rating not in {1, 2, 3, 4, 5}:
        flash("Please choose a rating between 1 and 5.", "error")
        return redirect(url_for("submissions.view_submission", sub_id=sub_id))

    execute_sql(
        """
        UPDATE submissions
        SET rating = ?, rating_comment = ?, updated_at = datetime('now')
        WHERE id = ?
        """,
        (rating, comment or None, sub_id),
    )
    log_audit("SUBMISSION_RATED", actor_user_id=user["id"], target_type="submission", target_id=sub_id, details=f"rating={rating}")
    flash("Thank you! Your feedback rating was saved.", "success")
    return redirect(url_for("submissions.view_submission", sub_id=sub_id))


@authority_bp.route("/submission/<int:sub_id>/reopen", methods=["POST"])
@login_required
def reopen_submission(sub_id):
    """Allow the sender to reopen a closed case ONCE."""
    user = get_current_user()
    sub = query_one("SELECT * FROM submissions WHERE id = ?", (sub_id,))
    if not sub:
        abort(404)

    if sub["sender_id"] != user["id"]:
        abort(403)

    if sub["status"] != "closed":
        flash("Only closed cases can be reopened.", "warning")
        return redirect(url_for("submissions.view_submission", sub_id=sub_id))

    if sub["reopen_count"] >= 1:
        flash("This case has already been reopened once and cannot be reopened again.", "error")
        return redirect(url_for("submissions.view_submission", sub_id=sub_id))

    reason = request.form.get("reopen_reason", "").strip()
    days_allowed = 3 if sub["urgency"] == "urgent" else 7
    new_deadline = (datetime.now() + timedelta(days=days_allowed)).strftime("%Y-%m-%d %H:%M:%S")

    execute_sql(
        """
        UPDATE submissions
        SET status = 'under_review',
            reopen_count = 1,
            reopened_at = datetime('now'),
            closed_at = NULL,
            is_overdue = 0,
            deadline_at = ?,
            updated_at = datetime('now')
        WHERE id = ?
        """,
        (new_deadline, sub_id),
    )
    if reason:
        execute_sql(
            """
            INSERT INTO replies (submission_id, author_user_id, author_label, is_principal, message)
            VALUES (?, ?, 'sender', 0, ?)
            """,
            (sub_id, user["id"], f"[Reopened case] {reason}"),
        )
    _notify_submission_receivers(
        sub,
        "Closed case reopened",
        f"The anonymous sender reopened '{sub['title']}' (new deadline {new_deadline[:10]}).",
        exclude_user_id=user["id"],
    )
    log_audit("SUBMISSION_REOPENED", actor_user_id=user["id"], target_type="submission", target_id=sub_id)
    flash("Case reopened and moved back to 'Under review'.", "success")
    return redirect(url_for("submissions.view_submission", sub_id=sub_id))


def _csv_safe(value):
    """Prevent spreadsheet formula injection if a string starts with =, +, -, or @."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _build_bar_items(rows, label_map=None):
    """Convert [{label, count}] rows into percentage-width chart items for HTML/CSS bars."""
    max_val = max((r["cnt"] for r in rows), default=1) or 1
    result = []
    for r in rows:
        raw_label = r["label"] or "Unknown"
        label = label_map.get(raw_label, raw_label.replace("_", " ").title()) if label_map else raw_label
        result.append({
            "label": label,
            "count": r["cnt"],
            "pct": round((r["cnt"] / max_val) * 100),
        })
    return result


@authority_bp.route("/insights")
@roles_required("principal", "hod", "admin")
def insights():
    """Aggregate insights charts (NO names, NO complaint text — safe summary view)."""
    refresh_overdue_and_escalations()

    totals = query_one(
        """
        SELECT COUNT(*) AS total,
               SUM(CASE WHEN status != 'closed' THEN 1 ELSE 0 END) AS open_cases,
               SUM(CASE WHEN status = 'closed' THEN 1 ELSE 0 END) AS closed_cases,
               SUM(CASE WHEN is_overdue = 1 AND status != 'closed' THEN 1 ELSE 0 END) AS overdue_cases,
               SUM(CASE WHEN escalated_to_principal = 1 THEN 1 ELSE 0 END) AS escalated_cases,
               ROUND(AVG(rating), 2) AS avg_rating
        FROM submissions
        """
    )
    total_metoo = query_one("SELECT COUNT(*) AS c FROM me_too_votes")["c"]

    by_category = _build_bar_items(
        query_all("SELECT category AS label, COUNT(*) AS cnt FROM submissions GROUP BY category ORDER BY cnt DESC")
    )
    by_status = _build_bar_items(
        query_all("SELECT status AS label, COUNT(*) AS cnt FROM submissions GROUP BY status ORDER BY cnt DESC")
    )
    by_urgency = _build_bar_items(
        query_all("SELECT urgency AS label, COUNT(*) AS cnt FROM submissions GROUP BY urgency ORDER BY cnt DESC")
    )
    by_language = _build_bar_items(
        query_all("SELECT language AS label, COUNT(*) AS cnt FROM submissions GROUP BY language ORDER BY cnt DESC"),
        label_map={"en": "English", "te": "Telugu", "hi": "Hindi"},
    )
    by_office = _build_bar_items(
        query_all(
            """
            SELECT CASE
                       WHEN s.receiver_committee_id IS NOT NULL THEN c.name || ' Committee'
                       WHEN s.receiver_type = 'principal' THEN 'Principal Office'
                       WHEN s.receiver_type = 'hod' THEN COALESCE(u.department, 'Dept') || ' HOD'
                       ELSE 'Other'
                   END AS label,
                   COUNT(*) AS cnt
            FROM submissions s
            LEFT JOIN committees c ON c.id = s.receiver_committee_id
            LEFT JOIN users u ON u.id = s.receiver_user_id
            GROUP BY label
            ORDER BY cnt DESC
            """
        )
    )

    return render_template(
        "authority/insights.html",
        totals=totals,
        total_metoo=total_metoo,
        by_category=by_category,
        by_status=by_status,
        by_urgency=by_urgency,
        by_language=by_language,
        by_office=by_office,
    )


@authority_bp.route("/insights/export.csv")
@roles_required("principal", "hod", "admin")
def export_insights_csv():
    """
    Privacy-safe CSV export for Power BI.
    NEVER includes names, emails, phones, roll/employee IDs, titles, complaint text, or replies.
    """
    user = get_current_user()
    rows = query_all(
        """
        SELECT s.id AS submission_id,
               s.category,
               s.urgency,
               s.language,
               s.receiver_type,
               CASE
                   WHEN s.receiver_committee_id IS NOT NULL THEN c.name
                   WHEN s.receiver_type = 'principal' THEN 'Principal Office'
                   WHEN s.receiver_type = 'hod' THEN 'HOD Office'
                   ELSE 'Other'
               END AS committee_or_office,
               COALESCE(u.department, 'N/A') AS department,
               s.is_harassment,
               s.status,
               s.is_overdue,
               s.escalated_to_principal,
               s.reopen_count,
               COALESCE(s.rating, '') AS rating,
               (SELECT COUNT(*) FROM me_too_votes mv WHERE mv.submission_id = s.id) AS me_too_count,
               substr(s.created_at, 1, 10) AS created_date,
               substr(s.deadline_at, 1, 10) AS deadline_date,
               COALESCE(substr(s.closed_at, 1, 10), '') AS closed_date
        FROM submissions s
        LEFT JOIN committees c ON c.id = s.receiver_committee_id
        LEFT JOIN users u ON u.id = s.receiver_user_id
        ORDER BY s.id ASC
        """
    )

    output = io.StringIO()
    writer = csv.writer(output)
    headers = [
        "submission_id",
        "category",
        "urgency",
        "language",
        "receiver_type",
        "committee_or_office",
        "department",
        "is_harassment",
        "status",
        "is_overdue",
        "escalated_to_principal",
        "reopen_count",
        "rating",
        "me_too_count",
        "created_date",
        "deadline_date",
        "closed_date",
    ]
    writer.writerow(headers)
    for r in rows:
        writer.writerow([_csv_safe(r[col]) for col in headers])

    log_audit("CSV_EXPORT", actor_user_id=user["id"], target_type="insights", details=f"rows={len(rows)}")
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=trust_box_insights.csv"},
    )

