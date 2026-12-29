"""
app.py - Main Flask application for Trust Box ("Speak up, safely").

Stage 2 includes:
- Role selection, registration, email OTP, login, yearly renewal, password reset
- Committee joining & approvals (including Principal-only password resets)
- Separate Admin panel
- A simple /dashboard placeholder (Stage 3 expands this into full submissions!)
"""

import os
import time

from flask import Flask, abort, flash, redirect, render_template, request, session, url_for

from config import Config
from db import init_db, query_one
from routes.admin import admin_bp
from routes.auth import auth_bp
from routes.authority import authority_bp
from routes.committees import committees_bp
from routes.submissions import submissions_bp
from security import get_csrf_token, get_current_user, log_audit, validate_csrf


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_object(Config)

    if test_config:
        app.config.update(test_config)
        if "DATABASE_PATH" in test_config:
            os.environ["TRUST_BOX_DB"] = test_config["DATABASE_PATH"]

    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    init_db(os.environ.get("TRUST_BOX_DB", app.config["DATABASE_PATH"]))

    # Register route blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(committees_bp)
    app.register_blueprint(submissions_bp)
    app.register_blueprint(authority_bp)
    app.register_blueprint(admin_bp)

    # Enforce idle session timeout and CSRF check before every request
    @app.before_request
    def enforce_security_checks():
        # 1. Idle session timeout check (works even if a cookie is replayed)
        if session.get("user_id"):
            now_ts = int(time.time())
            max_idle_sec = int(app.config.get("SESSION_MINUTES", 30)) * 60
            last_seen = session.get("last_activity")
            if last_seen is not None and (now_ts - int(last_seen)) > max_idle_sec:
                uid = session.get("user_id")
                session.clear()
                log_audit("SESSION_TIMEOUT", actor_user_id=uid, target_type="user", target_id=uid)
                flash("Your session expired after being idle. Please log in again.", "warning")
                return redirect(url_for("auth.home"))
            session["last_activity"] = now_ts

        # 2. CSRF protection on every state-changing request
        if request.method in {"POST", "PUT", "DELETE"}:
            if app.config.get("TESTING") and app.config.get("SKIP_CSRF_IN_TEST"):
                return
            if not validate_csrf():
                abort(400, description="Security token (CSRF) missing or invalid. Please refresh and try again.")

    # Add strict security headers to every response
    @app.after_request
    def set_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'self'",
        )
        return response

    # Dedicated plain-language privacy page
    @app.route("/privacy")
    def privacy_notice():
        return render_template("privacy.html")

    # Make common values available in every HTML template
    @app.context_processor
    def inject_globals():
        user = get_current_user()
        unread_count = 0
        is_committee_head = False
        if user:
            unread_count = query_one(
                "SELECT COUNT(*) AS c FROM notifications WHERE user_id = ? AND is_read = 0",
                (user["id"],),
            )["c"]
            is_committee_head = bool(
                query_one(
                    "SELECT 1 AS ok FROM committee_members WHERE user_id = ? AND member_role = 'head' AND status = 'approved' LIMIT 1",
                    (user["id"],),
                )
            )
        return {
            "current_user": user,
            "csrf_token": get_csrf_token,
            "college_name": app.config["COLLEGE_NAME"],
            "unread_count": unread_count,
            "is_committee_head": is_committee_head,
        }

    # Clear, friendly error pages
    @app.errorhandler(400)
    def bad_request(err):
        return render_template("error.html", code=400, title="Bad Request", message=str(err.description)), 400

    @app.errorhandler(403)
    def forbidden(_err):
        return render_template("error.html", code=403, title="Access Denied", message="You do not have permission to open this page."), 403

    @app.errorhandler(404)
    def not_found(_err):
        return render_template("error.html", code=404, title="Page Not Found", message="The page you asked for does not exist."), 404

    @app.errorhandler(413)
    def file_too_large(_err):
        flash("That file is too large. Please keep uploads under 5 MB.", "error")
        return redirect(request.referrer or url_for("auth.home"))

    return app


if __name__ == "__main__":
    app = create_app()
    if app.config.get("USING_TEMP_SECRET_KEY"):
        print("[SECURITY NOTE] TRUST_BOX_SECRET_KEY is not set; using a temporary key for this run.")
    debug_mode = os.environ.get("TRUST_BOX_DEBUG", "1") == "1"
    app.run(debug=debug_mode)
