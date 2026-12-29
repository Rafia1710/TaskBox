"""
security.py - Core security helpers for Trust Box.

Includes:
- Password hashing & verification (PBKDF2-SHA256, safe constant-time compare)
- CSRF token creation & validation
- Audit logging (never stores passwords or raw OTP codes)
- Login/role access decorators for Flask routes
"""

from functools import wraps
import hashlib
import hmac
import secrets

from flask import abort, flash, redirect, request, session, url_for

from db import execute_sql, query_one


def hash_password(password):
    """Hash a plain-text password with a random salt using PBKDF2-SHA256."""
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
    """Verify a password against its stored hash safely."""
    if not password or not stored_hash:
        return False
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


def hash_token(raw_value):
    """Hash short-lived secrets (OTPs or password reset tokens) with SHA-256."""
    return hashlib.sha256(raw_value.encode("utf-8")).hexdigest()


def verify_token(raw_value, stored_hash):
    """Safely compare a submitted OTP/reset token with its SHA-256 hash."""
    if not raw_value or not stored_hash:
        return False
    return hmac.compare_digest(hash_token(raw_value), stored_hash)


def get_csrf_token():
    """Return the user's session CSRF token, creating one if needed."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


def validate_csrf():
    """Verify the CSRF token submitted with a POST/PUT/DELETE form."""
    session_token = session.get("csrf_token")
    form_token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    if not session_token or not form_token:
        return False
    return hmac.compare_digest(session_token, form_token)


def log_audit(action, actor_user_id=None, target_type=None, target_id=None, details=None):
    """Save an important security event in audit_logs (never pass passwords!)."""
    ip_address = request.remote_addr if request else None
    execute_sql(
        """
        INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, details, ip_address)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (actor_user_id, action, target_type, target_id, details, ip_address),
    )


def get_current_user():
    """Load the currently logged-in user row from SQLite (or None)."""
    user_id = session.get("user_id")
    if not user_id:
        return None
    return query_one(
        """
        SELECT id, full_name, email, phone, role, official_id, department,
               year_of_study, child_roll_number, is_email_verified, is_approved,
               college_code_used, valid_until_year, is_active
        FROM users
        WHERE id = ? AND is_active = 1
        """,
        (user_id,),
    )


def is_user_year_valid(user):
    """Return True if the user's account is valid for the current active college year."""
    if not user:
        return False
    # Admin account does not expire with yearly student/staff renewal codes
    if user["role"] == "admin":
        return True
    active_code = query_one(
        """
        SELECT academic_year
        FROM college_codes
        WHERE is_active = 1 AND datetime(expires_at) > datetime('now')
        ORDER BY academic_year DESC
        LIMIT 1
        """
    )
    if not active_code:
        return True
    return (user["valid_until_year"] or 0) >= active_code["academic_year"]


def login_required(view_func):
    """Block visitors who are not logged in (or need yearly renewal)."""
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        user = get_current_user()
        if not user:
            session.clear()
            flash("Please log in to continue.", "warning")
            return redirect(url_for("auth.home"))
        if not user["is_email_verified"]:
            flash("Please verify your email OTP first.", "warning")
            return redirect(url_for("auth.verify_otp"))
        if not user["is_approved"]:
            session.clear()
            flash("Your account is still waiting for college approval.", "warning")
            return redirect(url_for("auth.home"))
        if not is_user_year_valid(user) and request.endpoint != "auth.renew":
            flash("Your yearly college access has expired. Please renew with the new college code.", "warning")
            return redirect(url_for("auth.renew"))
        return view_func(*args, **kwargs)
    return wrapped


def roles_required(*allowed_roles):
    """Allow only users whose role is in allowed_roles (returns 403 otherwise)."""
    def decorator(view_func):
        @wraps(view_func)
        @login_required
        def wrapped(*args, **kwargs):
            user = get_current_user()
            if user["role"] not in allowed_roles:
                log_audit(
                    "ACCESS_DENIED",
                    actor_user_id=user["id"],
                    target_type="route",
                    details=f"Tried to access {request.path} as role '{user['role']}'",
                )
                abort(403)
            return view_func(*args, **kwargs)
        return wrapped
    return decorator


ALLOWED_IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}


def save_sanitized_photo(file_storage, upload_folder):
    """
    Validate an uploaded image, strip hidden EXIF metadata (location, device, date)
    by copying pixel data into a clean Pillow Image, and save with a random UUID name.
    Returns the random filename or raises ValueError with a friendly message.
    """
    import os
    import uuid
    from PIL import Image, ImageOps

    if not file_storage or not file_storage.filename:
        return None

    original_name = file_storage.filename
    if "." not in original_name:
        raise ValueError("Please upload a valid image file (PNG, JPG, JPEG, or WEBP).")
    ext = original_name.rsplit(".", 1)[1].lower()
    if ext not in ALLOWED_IMAGE_EXTENSIONS:
        raise ValueError("Only PNG, JPG, JPEG, and WEBP photos are allowed.")

    os.makedirs(upload_folder, exist_ok=True)
    save_ext = "jpg" if ext == "jpeg" else ext
    random_name = f"{uuid.uuid4().hex}.{save_ext}"
    save_path = os.path.join(upload_folder, random_name)

    try:
        img = Image.open(file_storage.stream)
        # Keep photo upright using orientation tag, then drop ALL metadata/EXIF
        img = ImageOps.exif_transpose(img)
        if save_ext == "jpg" and img.mode in ("RGBA", "P"):
            img = img.convert("RGB")
        clean_img = Image.new(img.mode, img.size)
        clean_img.putdata(list(img.getdata()))

        pil_format = {"jpg": "JPEG", "png": "PNG", "webp": "WEBP"}[save_ext]
        clean_img.save(save_path, format=pil_format, quality=85)
    except Exception:
        raise ValueError("The uploaded file could not be read as a valid photo.")

    return random_name

