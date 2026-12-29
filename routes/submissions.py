"""
routes/submissions.py - Dashboard, Submissions, Sent, Inbox, Me Too & Uploads (Stage 3).

Key privacy & routing rules enforced here:
- Sender's name, email, phone, and ID are NEVER passed to receiver/accused templates.
- A complaint NEVER goes directly to the person it is about (or a committee they head).
- Sexual harassment complaints go ONLY to the Internal Complaints Committee (ICC).
- Suggestions stay strictly private to the selected receiver.
- College problems appear on the "Me too" board ONLY after an authority redacts & publishes them.
- Optional photos have hidden metadata stripped (Pillow) and are served only after permission checks.
- Daily limit: max 3 submissions per user per day.
"""

from datetime import datetime, timedelta
import os

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    send_from_directory,
    url_for,
)

from config import Config
from db import execute_sql, query_all, query_one
from security import get_current_user, log_audit, login_required, save_sanitized_photo
from utils import create_notification, refresh_overdue_and_escalations

submissions_bp = Blueprint("submissions", __name__)

VALID_CATEGORIES = {"complaint", "suggestion", "problem"}
VALID_LANGUAGES = {"en", "te", "hi"}
STATUS_STEPS = ["submitted", "under_review", "action_taken", "closed"]


def _get_user_committee_roles(user_id):
    """Return approved committee memberships mapped as {committee_id: member_role}."""
    rows = query_all(
        """
        SELECT committee_id, member_role
        FROM committee_members
        WHERE user_id = ? AND status = 'approved'
        """,
        (user_id,),
    )
    return {r["committee_id"]: r["member_role"] for r in rows}


def _get_icc_committee():
    """Return the active Internal Complaints Committee row (or None)."""
    return query_one("SELECT id, name FROM committees WHERE is_icc = 1 AND is_active = 1 LIMIT 1")


def _can_user_view_submission(user, sub):
    """
    Central permission check for reading a submission (and its attached photo).
    Returns a viewer role label: 'sender', 'receiver', 'principal', 'accused', or None.
    """
    if not user or not sub:
        return None

    # 1. Original sender can always view their own submission
    if sub["sender_id"] == user["id"]:
        return "sender"

    # 2. If this user IS the accused, they can view ONLY after authority review releases it
    if sub["accused_user_id"] and sub["accused_user_id"] == user["id"]:
        if sub["accused_can_view"] == 1:
            return "accused"
        return None

    # 3. Direct receiver (HOD or Principal)
    if sub["receiver_user_id"] and sub["receiver_user_id"] == user["id"]:
        return "principal" if user["role"] == "principal" else "receiver"

    # 4. Committee receiver
    if sub["receiver_committee_id"]:
        roles = _get_user_committee_roles(user["id"])
        member_role = roles.get(sub["receiver_committee_id"])
        if sub["is_harassment"] == 1:
            # Sexual harassment goes ONLY to approved ICC members/heads
            if member_role in {"head", "member"}:
                return "receiver"
            return None
        # Non-harassment committee submissions: visible to approved Head (and Principal if escalated)
        if member_role == "head":
            return "receiver"

    # 5. Principal sees escalated non-harassment complaints (never if Principal is the accused!)
    if (
        user["role"] == "principal"
        and sub["escalated_to_principal"] == 1
        and sub["is_harassment"] == 0
    ):
        return "principal"

    return None


def _get_receiver_display_name(sub):
    """Build a friendly label for who received a submission."""
    if sub["receiver_committee_name"]:
        return f"{sub['receiver_committee_name']} Committee"
    if sub["receiver_user_name"]:
        role_label = "Principal" if sub["receiver_user_role"] == "principal" else "HOD"
        return f"{sub['receiver_user_name']} ({role_label})"
    return "College Authority"


def _progress_percent(status):
    """Convert status into progress bar percentage."""
    return {
        "submitted": 25,
        "under_review": 50,
        "action_taken": 75,
        "closed": 100,
    }.get(status, 25)


@submissions_bp.route("/dashboard")
@login_required
def dashboard():
    """Colorful member dashboard: Complaint, Suggestion, College problem, Sent, Inbox."""
    user = get_current_user()
    if user["role"] == "admin":
        return redirect(url_for("admin.home"))

    refresh_overdue_and_escalations()

    sent_count = query_one("SELECT COUNT(*) AS c FROM submissions WHERE sender_id = ?", (user["id"],))["c"]
    today_count = query_one(
        "SELECT COUNT(*) AS c FROM submissions WHERE sender_id = ? AND date(created_at) = date('now')",
        (user["id"],),
    )["c"]
    problems_count = query_one(
        "SELECT COUNT(*) AS c FROM submissions WHERE category = 'problem' AND is_published_for_metoo = 1"
    )["c"]

    # Compute inbox count cleanly using the same visibility rules
    inbox_items = _fetch_inbox_rows(user)
    inbox_count = len(inbox_items)

    pending_resets = 0
    pending_parents = 0
    pending_comm = 0
    if user["role"] == "principal":
        pending_resets = query_one("SELECT COUNT(*) AS c FROM password_resets WHERE status = 'pending'")["c"]
        pending_parents = query_one(
            "SELECT COUNT(*) AS c FROM users WHERE role = 'parent' AND is_approved = 0 AND is_active = 1"
        )["c"]
        pending_comm = query_one("SELECT COUNT(*) AS c FROM committee_members WHERE status = 'pending'")["c"]

    my_committees = query_all(
        """
        SELECT c.name, cm.member_role, cm.status
        FROM committee_members cm
        JOIN committees c ON c.id = cm.committee_id
        WHERE cm.user_id = ?
        ORDER BY c.name
        """,
        (user["id"],),
    )

    return render_template(
        "dashboard/dashboard.html",
        sent_count=sent_count,
        inbox_count=inbox_count,
        today_count=today_count,
        daily_limit=Config.MAX_SUBMISSIONS_PER_DAY,
        problems_count=problems_count,
        pending_resets=pending_resets,
        pending_parents=pending_parents,
        pending_comm=pending_comm,
        my_committees=my_committees,
    )


@submissions_bp.route("/submit/<category>", methods=["GET", "POST"])
@login_required
def new_submission(category):
    """Create a new complaint, suggestion, or college problem."""
    if category not in VALID_CATEGORIES:
        abort(404)

    user = get_current_user()
    if user["role"] == "admin":
        flash("Admin manages college settings and does not submit complaints.", "warning")
        return redirect(url_for("admin.home"))

    # Load options for receiver and accused dropdowns
    hods = query_all("SELECT id, full_name, department FROM users WHERE role = 'hod' AND is_active = 1 ORDER BY department, full_name")
    principal = query_one("SELECT id, full_name FROM users WHERE role = 'principal' AND is_active = 1 LIMIT 1")
    committees = query_all("SELECT id, name, is_icc FROM committees WHERE is_active = 1 ORDER BY name")
    # People who can be named as accused in a complaint (exclude self)
    college_people = query_all(
        """
        SELECT id, full_name, role, department, official_id
        FROM users
        WHERE is_active = 1 AND role IN ('student', 'teacher', 'hod', 'principal') AND id != ?
        ORDER BY role, full_name
        """,
        (user["id"],),
    )

    # Check daily limit (3 submissions per day)
    today_count = query_one(
        "SELECT COUNT(*) AS c FROM submissions WHERE sender_id = ? AND date(created_at) = date('now')",
        (user["id"],),
    )["c"]

    if request.method == "POST":
        if today_count >= Config.MAX_SUBMISSIONS_PER_DAY:
            flash(
                f"You have reached the daily limit of {Config.MAX_SUBMISSIONS_PER_DAY} submissions today. Please try again tomorrow.",
                "error",
            )
            return render_template(
                "dashboard/new_submission.html",
                category=category, hods=hods, principal=principal,
                committees=committees, college_people=college_people,
                today_count=today_count, daily_limit=Config.MAX_SUBMISSIONS_PER_DAY,
            )

        title = request.form.get("title", "").strip()
        body = request.form.get("body", "").strip()
        language = request.form.get("language", "en")
        urgency = request.form.get("urgency", "normal")
        is_harassment = 1 if (category == "complaint" and request.form.get("is_harassment") == "1") else 0
        accused_user_id = request.form.get("accused_user_id", type=int) if category == "complaint" else None

        receiver_type = request.form.get("receiver_type", "hod")
        receiver_user_id = None
        receiver_committee_id = None

        if language not in VALID_LANGUAGES:
            language = "en"
        if urgency not in {"normal", "urgent"}:
            urgency = "normal"

        if not title or not body:
            flash("Please enter a short title and your message.", "error")
            return render_template(
                "dashboard/new_submission.html",
                category=category, hods=hods, principal=principal,
                committees=committees, college_people=college_people,
                today_count=today_count, daily_limit=Config.MAX_SUBMISSIONS_PER_DAY,
            )

        # Force sexual harassment complaints ONLY to the Internal Complaints Committee
        if is_harassment == 1:
            icc = _get_icc_committee()
            if not icc:
                flash("Internal Complaints Committee is not configured yet. Please contact the Admin.", "error")
                return redirect(url_for("submissions.dashboard"))
            receiver_type = "committee"
            receiver_committee_id = icc["id"]
            receiver_user_id = None
            urgency = "urgent"
        else:
            if receiver_type == "hod":
                receiver_user_id = request.form.get("hod_user_id", type=int)
                valid_hod = query_one("SELECT id FROM users WHERE id = ? AND role = 'hod' AND is_active = 1", (receiver_user_id,))
                if not valid_hod:
                    flash("Please choose a valid HOD.", "error")
                    return redirect(url_for("submissions.new_submission", category=category))
            elif receiver_type == "principal":
                if not principal:
                    flash("Principal account is not available right now.", "error")
                    return redirect(url_for("submissions.new_submission", category=category))
                receiver_user_id = principal["id"]
            elif receiver_type == "committee":
                receiver_committee_id = request.form.get("committee_id", type=int)
                valid_comm = query_one("SELECT id, name FROM committees WHERE id = ? AND is_active = 1", (receiver_committee_id,))
                if not valid_comm:
                    flash("Please choose a valid committee.", "error")
                    return redirect(url_for("submissions.new_submission", category=category))
            else:
                flash("Please select a valid receiver.", "error")
                return redirect(url_for("submissions.new_submission", category=category))

        # Safety check: complaint NEVER goes directly to the person it is about
        if category == "complaint" and accused_user_id:
            if accused_user_id == user["id"]:
                flash("You cannot name yourself as the accused person.", "error")
                return redirect(url_for("submissions.new_submission", category=category))

            if receiver_user_id and receiver_user_id == accused_user_id:
                flash("A complaint can never be sent directly to the person it is about. Please choose a different receiver.", "error")
                return redirect(url_for("submissions.new_submission", category=category))

            if receiver_committee_id:
                is_accused_head = query_one(
                    """
                    SELECT 1 AS ok
                    FROM committee_members
                    WHERE committee_id = ? AND user_id = ? AND member_role = 'head' AND status = 'approved'
                    """,
                    (receiver_committee_id, accused_user_id),
                )
                if is_accused_head and not is_harassment:
                    flash(
                        "The person you named is Head of that committee. Please choose the Principal or another committee so it never goes to the accused.",
                        "error",
                    )
                    return redirect(url_for("submissions.new_submission", category=category))

        # Optional photo upload with random filename & EXIF stripping
        photo_filename = None
        uploaded_file = request.files.get("photo")
        if uploaded_file and uploaded_file.filename:
            try:
                photo_filename = save_sanitized_photo(uploaded_file, current_app.config["UPLOAD_FOLDER"])
            except ValueError as err:
                flash(str(err), "error")
                return redirect(url_for("submissions.new_submission", category=category))

        # Set deadlines: 3 days urgent, 7 days normal
        days_allowed = 3 if urgency == "urgent" else 7
        deadline_at = (datetime.now() + timedelta(days=days_allowed)).strftime("%Y-%m-%d %H:%M:%S")

        sub_id = execute_sql(
            """
            INSERT INTO submissions (
                sender_id, category, title, body, language,
                receiver_type, receiver_user_id, receiver_committee_id, accused_user_id,
                is_harassment, urgency, deadline_at, status, photo_filename
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'submitted', ?)
            """,
            (
                user["id"],
                category,
                title,
                body,
                language,
                receiver_type,
                receiver_user_id,
                receiver_committee_id,
                accused_user_id,
                is_harassment,
                urgency,
                deadline_at,
                photo_filename,
            ),
        )

        # Notify receiver(s) WITHOUT revealing the sender's name or ID!
        if receiver_user_id:
            create_notification(
                receiver_user_id,
                f"New anonymous {category}",
                f"A new {urgency} {category} was sent to your Trust Box inbox: '{title}'.",
                submission_id=sub_id,
            )
        elif receiver_committee_id:
            if is_harassment == 1:
                recipients = query_all(
                    """
                    SELECT user_id FROM committee_members
                    WHERE committee_id = ? AND status = 'approved'
                    """,
                    (receiver_committee_id,),
                )
            else:
                recipients = query_all(
                    """
                    SELECT user_id FROM committee_members
                    WHERE committee_id = ? AND member_role = 'head' AND status = 'approved'
                    """,
                    (receiver_committee_id,),
                )
            for r in recipients:
                if r["user_id"] != accused_user_id:
                    create_notification(
                        r["user_id"],
                        f"New anonymous {category}",
                        f"A new {urgency} {category} arrived in your committee inbox: '{title}'.",
                        submission_id=sub_id,
                    )

        log_audit(
            "SUBMISSION_CREATED",
            actor_user_id=user["id"],
            target_type="submission",
            target_id=sub_id,
            details=f"category={category}, harassment={is_harassment}, urgency={urgency}",
        )
        flash(f"Your {category} was submitted safely. Your name is hidden from the receiver.", "success")
        return redirect(url_for("submissions.view_submission", sub_id=sub_id))

    return render_template(
        "dashboard/new_submission.html",
        category=category,
        hods=hods,
        principal=principal,
        committees=committees,
        college_people=college_people,
        today_count=today_count,
        daily_limit=Config.MAX_SUBMISSIONS_PER_DAY,
    )


def _apply_filters(items):
    """Filter a list of submission dicts using URL query params (search, category, status, urgency, overdue)."""
    q = request.args.get("q", "").strip().lower()
    category = request.args.get("category", "").strip()
    status = request.args.get("status", "").strip()
    urgency = request.args.get("urgency", "").strip()
    only_overdue = request.args.get("overdue", "").strip() == "1"

    filtered = []
    for it in items:
        if q and q not in (it.get("title", "").lower() + " " + it.get("body", "").lower()):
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

    return filtered, {
        "q": q,
        "category": category,
        "status": status,
        "urgency": urgency,
        "overdue": only_overdue,
    }


@submissions_bp.route("/sent")
@login_required
def sent():
    """List submissions sent by the logged-in user (with search & filters)."""
    user = get_current_user()
    refresh_overdue_and_escalations()
    rows = query_all(
        """
        SELECT s.id, s.category, s.title, s.body, s.urgency, s.status, s.deadline_at,
               s.is_overdue, s.is_harassment, s.escalated_to_principal, s.created_at,
               u.full_name AS receiver_user_name, u.role AS receiver_user_role,
               c.name AS receiver_committee_name
        FROM submissions s
        LEFT JOIN users u ON u.id = s.receiver_user_id
        LEFT JOIN committees c ON c.id = s.receiver_committee_id
        WHERE s.sender_id = ?
        ORDER BY s.created_at DESC
        """,
        (user["id"],),
    )
    items = [dict(r) | {"receiver_label": _get_receiver_display_name(r), "progress": _progress_percent(r["status"])} for r in rows]
    filtered, filters = _apply_filters(items)
    return render_template("dashboard/sent.html", items=filtered, total_count=len(items), filters=filters)


def _fetch_inbox_rows(user):
    """
    Fetch submissions this user is allowed to see in their Inbox.
    IMPORTANT: Never selects sender_id, sender name, email, phone, or roll number!
    """
    comm_roles = _get_user_committee_roles(user["id"])
    head_ids = [cid for cid, r in comm_roles.items() if r == "head"]
    all_comm_ids = list(comm_roles.keys())

    # Base safe SELECT without ANY sender identity column
    base_sql = """
        SELECT s.id, s.category, s.title, s.body, s.urgency, s.status, s.deadline_at,
               s.is_overdue, s.is_harassment, s.escalated_to_principal,
               s.accused_user_id, s.accused_can_view, s.created_at,
               s.receiver_user_id, s.receiver_committee_id,
               u.full_name AS receiver_user_name, u.role AS receiver_user_role,
               c.name AS receiver_committee_name
        FROM submissions s
        LEFT JOIN users u ON u.id = s.receiver_user_id
        LEFT JOIN committees c ON c.id = s.receiver_committee_id
        ORDER BY s.created_at DESC
    """
    all_rows = query_all(base_sql)
    inbox = []
    for row in all_rows:
        item = dict(row)
        # Skip if this user is the sender (their own items live in Sent)
        owner_check = query_one("SELECT sender_id FROM submissions WHERE id = ?", (row["id"],))
        if owner_check and owner_check["sender_id"] == user["id"]:
            continue

        inbox_tag = None
        if row["accused_user_id"] == user["id"]:
            if row["accused_can_view"] == 1:
                inbox_tag = "Accused (after review)"
        elif row["receiver_user_id"] == user["id"]:
            inbox_tag = "Direct receiver"
        elif row["receiver_committee_id"]:
            if row["is_harassment"] == 1 and row["receiver_committee_id"] in all_comm_ids:
                inbox_tag = "ICC confidential"
            elif row["is_harassment"] == 0 and row["receiver_committee_id"] in head_ids:
                inbox_tag = "Committee Head"
        if (
            not inbox_tag
            and user["role"] == "principal"
            and row["escalated_to_principal"] == 1
            and row["is_harassment"] == 0
            and row["accused_user_id"] != user["id"]
        ):
            inbox_tag = "Escalated to Principal"

        if inbox_tag:
            item["inbox_tag"] = inbox_tag
            item["receiver_label"] = _get_receiver_display_name(row)
            item["progress"] = _progress_percent(row["status"])
            inbox.append(item)

    return inbox


@submissions_bp.route("/inbox")
@login_required
def inbox():
    """Show submissions received by this authority/committee head/accused (with search & filters)."""
    user = get_current_user()
    refresh_overdue_and_escalations()
    items = _fetch_inbox_rows(user)
    filtered, filters = _apply_filters(items)
    return render_template("dashboard/inbox.html", items=filtered, total_count=len(items), filters=filters)


@submissions_bp.route("/submission/<int:sub_id>")
@login_required
def view_submission(sub_id):
    """View one submission with strict permission checks and sender anonymity."""
    user = get_current_user()
    refresh_overdue_and_escalations()
    raw = query_one(
        """
        SELECT s.id, s.sender_id, s.category, s.title, s.body, s.language,
               s.receiver_type, s.receiver_user_id, s.receiver_committee_id,
               s.accused_user_id, s.is_harassment, s.urgency, s.deadline_at,
               s.status, s.is_overdue, s.escalated_to_principal, s.escalated_at,
               s.accused_can_view, s.accused_released_at, s.public_redacted_text,
               s.is_published_for_metoo, s.photo_filename, s.last_reminder_at,
               s.reopen_count, s.rating, s.rating_comment, s.closed_at,
               s.created_at, s.updated_at,
               u.full_name AS receiver_user_name, u.role AS receiver_user_role,
               c.name AS receiver_committee_name,
               acc.full_name AS accused_name, acc.role AS accused_role,
               (SELECT COUNT(*) FROM me_too_votes mv WHERE mv.submission_id = s.id) AS me_too_count
        FROM submissions s
        LEFT JOIN users u ON u.id = s.receiver_user_id
        LEFT JOIN committees c ON c.id = s.receiver_committee_id
        LEFT JOIN users acc ON acc.id = s.accused_user_id
        WHERE s.id = ?
        """,
        (sub_id,),
    )
    if not raw:
        abort(404)

    viewer_role = _can_user_view_submission(user, raw)
    if not viewer_role:
        log_audit("ACCESS_DENIED", actor_user_id=user["id"], target_type="submission", target_id=sub_id)
        abort(403)

    # IMPORTANT: Strip sender_id before passing data to template so it can NEVER be rendered!
    sub = dict(raw)
    sub.pop("sender_id", None)
    sub["receiver_label"] = _get_receiver_display_name(raw)
    sub["progress"] = _progress_percent(raw["status"])

    # Compute whether sender can send their 1-per-day reminder right now
    can_remind = False
    if viewer_role == "sender" and sub["status"] != "closed":
        if not sub["last_reminder_at"]:
            can_remind = True
        else:
            last_dt = datetime.strptime(sub["last_reminder_at"], "%Y-%m-%d %H:%M:%S")
            can_remind = (last_dt + timedelta(hours=24)) <= datetime.now()

    # Replies query deliberately avoids selecting sender's name/ID
    replies = query_all(
        """
        SELECT id, author_label, is_principal, message, created_at
        FROM replies
        WHERE submission_id = ?
        ORDER BY created_at ASC, id ASC
        """,
        (sub_id,),
    )

    return render_template(
        "dashboard/view_submission.html",
        sub=sub,
        viewer_role=viewer_role,
        replies=replies,
        status_steps=STATUS_STEPS,
        can_remind=can_remind,
    )


@submissions_bp.route("/uploads/<filename>")
@login_required
def serve_upload(filename):
    """Serve an uploaded photo ONLY to users allowed to view the linked submission."""
    # Prevent directory traversal tricks like ../../secret.db
    safe_name = os.path.basename(filename)
    if safe_name != filename:
        abort(403)

    user = get_current_user()
    sub = query_one("SELECT * FROM submissions WHERE photo_filename = ?", (safe_name,))
    if not sub:
        abort(404)

    viewer_role = _can_user_view_submission(user, sub)
    if not viewer_role:
        log_audit("FILE_ACCESS_DENIED", actor_user_id=user["id"], target_type="file", target_id=sub["id"], details=safe_name)
        abort(403)

    log_audit("FILE_VIEW", actor_user_id=user["id"], target_type="file", target_id=sub["id"], details=safe_name)
    return send_from_directory(current_app.config["UPLOAD_FOLDER"], safe_name)


@submissions_bp.route("/problems")
@login_required
def college_problems():
    """
    "Me too" board for college problems.
    Shows ONLY redacted problems published by an authority (identifying details removed).
    """
    user = get_current_user()
    rows = query_all(
        """
        SELECT s.id, s.title, s.public_redacted_text, s.status, s.urgency, s.created_at,
               c.name AS receiver_committee_name,
               u.full_name AS receiver_user_name, u.role AS receiver_user_role,
               (SELECT COUNT(*) FROM me_too_votes mv WHERE mv.submission_id = s.id) AS me_too_count,
               EXISTS (
                   SELECT 1 FROM me_too_votes mv2
                   WHERE mv2.submission_id = s.id AND mv2.user_id = ?
               ) AS user_voted
        FROM submissions s
        LEFT JOIN committees c ON c.id = s.receiver_committee_id
        LEFT JOIN users u ON u.id = s.receiver_user_id
        WHERE s.category = 'problem'
          AND s.is_published_for_metoo = 1
          AND s.public_redacted_text IS NOT NULL
        ORDER BY me_too_count DESC, s.created_at DESC
        """,
        (user["id"],),
    )
    items = [dict(r) | {"receiver_label": _get_receiver_display_name(r)} for r in rows]
    return render_template("dashboard/college_problems.html", items=items)


@submissions_bp.route("/problems/<int:sub_id>/metoo", methods=["POST"])
@login_required
def toggle_metoo(sub_id):
    """Add a single 'Me too' vote on a published, redacted college problem."""
    user = get_current_user()
    sub = query_one(
        """
        SELECT id FROM submissions
        WHERE id = ? AND category = 'problem' AND is_published_for_metoo = 1
        """,
        (sub_id,),
    )
    if not sub:
        flash("That college problem is not published for 'Me too' voting.", "warning")
        return redirect(url_for("submissions.college_problems"))

    existing = query_one(
        "SELECT id FROM me_too_votes WHERE submission_id = ? AND user_id = ?",
        (sub_id, user["id"]),
    )
    if existing:
        flash("You have already added your 'Me too' vote for this problem.", "info")
    else:
        execute_sql(
            "INSERT INTO me_too_votes (submission_id, user_id) VALUES (?, ?)",
            (sub_id, user["id"]),
        )
        flash("Your anonymous 'Me too' vote was recorded.", "success")
    return redirect(url_for("submissions.college_problems"))


@submissions_bp.route("/notifications")
@login_required
def notifications():
    """Show user's in-app notifications and mark unread ones as read."""
    user = get_current_user()
    rows = query_all(
        """
        SELECT id, submission_id, title, message, is_read, created_at
        FROM notifications
        WHERE user_id = ?
        ORDER BY id DESC
        LIMIT 100
        """,
        (user["id"],),
    )
    execute_sql("UPDATE notifications SET is_read = 1 WHERE user_id = ? AND is_read = 0", (user["id"],))
    return render_template("dashboard/notifications.html", items=rows)
