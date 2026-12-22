"""Authentication, 2FA, email confirmation, and user profile routes."""

import time

from flask import Blueprint, current_app, flash, g, redirect, render_template, request, session, url_for

import security

auth_bp = Blueprint("auth", __name__)


def _create_unconfirmed_user(conn, email: str, password: str, full_name: str) -> str:
    """Insert a new unconfirmed customer account and single-use email token."""
    raw_token = security.generate_token()
    expires_at = int(time.time()) + security.EMAIL_TOKEN_SECONDS
    pw_hash = security.hash_password(password)
    conn.execute("BEGIN IMMEDIATE")
    try:
        cur = conn.execute(
            """
            INSERT INTO users (email, password_hash, full_name, role, credit, is_confirmed, is_active)
            VALUES (?, ?, ?, 'user', 0, 0, 1)
            """,
            (email, pw_hash, full_name),
        )
        user_id = cur.lastrowid
        conn.execute(
            "INSERT INTO email_tokens (user_id, token_hash, expires_at, used) VALUES (?, ?, ?, 0)",
            (user_id, security.sha256_hex(raw_token), expires_at),
        )
        security.log_audit(conn, user_id, "user_registered", f"user:{user_id}")
        conn.execute("COMMIT")
        return raw_token
    except Exception:
        conn.execute("ROLLBACK")
        raise


def _verify_login_credentials(conn, raw_email: str, password: str):
    """Validate login credentials safely with timing protection and lockout checks."""
    email, email_err = security.validate_email(raw_email)
    if email_err or not password or len(password) > security.MAX_PASSWORD_LEN:
        security.verify_password(None, password[:128] if password else "dummy")
        return None, "Invalid email or password.", 401

    user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    user = security.clear_expired_lock(conn, user) if user is not None else None
    if user is None or user["is_active"] != 1 or security.is_account_locked(user):
        security.verify_password(None, password)
        target = f"user:{user['id']}" if user else "unknown_email"
        security.log_audit(conn, user["id"] if user else None, "login_failed", target)
        return None, "Invalid email or password.", 401

    if not security.verify_password(user["password_hash"], password):
        locked_now = security.record_failed_password(conn, user["id"])
        security.log_audit(conn, user["id"], "login_failed", f"user:{user['id']}")
        if locked_now:
            security.log_audit(conn, user["id"], "account_locked", f"user:{user['id']}")
        return None, "Invalid email or password.", 401

    if user["is_confirmed"] != 1:
        security.log_audit(conn, user["id"], "login_unconfirmed", f"user:{user['id']}")
        return None, "Please confirm your email address before signing in.", 403
    return user, None, 200


def _issue_2fa_otp(conn, user_id: int) -> str:
    """Store a fresh Argon2id-hashed 6-digit OTP without resetting otp_attempts."""
    otp_code = security.generate_otp_code()
    otp_hash = security.hash_password(otp_code)
    otp_expires = int(time.time()) + security.OTP_VALID_SECONDS
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            "UPDATE users SET failed_logins = 0, otp_hash = ?, otp_expires = ? WHERE id = ?",
            (otp_hash, otp_expires, user_id),
        )
        conn.execute("COMMIT")
        return otp_code
    except Exception:
        conn.execute("ROLLBACK")
        raise


def _handle_otp_failure(conn, user_id: int) -> bool:
    """Audit failed 2FA attempt and lock account after 5 failures. Returns True if locked."""
    security.log_audit(conn, user_id, "login_2fa_failed", f"user:{user_id}")
    updated = conn.execute("SELECT otp_attempts FROM users WHERE id = ?", (user_id,)).fetchone()
    if updated and updated["otp_attempts"] >= security.MAX_OTP_ATTEMPTS:
        security.lock_user_for_otp(conn, user_id)
        security.log_audit(conn, user_id, "account_locked", f"user:{user_id}")
        return True
    return False


def _complete_2fa_login(conn, user_id: int) -> None:
    """Clear OTP fields after valid verification and record login audit."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            "UPDATE users SET otp_hash = NULL, otp_expires = NULL, otp_attempts = 0, failed_logins = 0 WHERE id = ?",
            (user_id,),
        )
        security.log_audit(conn, user_id, "login_success", f"user:{user_id}")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise


def _render_profile(profile_form=None, profile_errors=None, pw_errors=None, status_code: int = 200):
    """Render the signed-in user's profile without exposing any user ID in URLs or forms."""
    coupon = None
    if g.user["role"] == "user":
        coupon = security.get_db().execute(
            "SELECT code FROM coupons WHERE owner_user_id = ? AND code LIKE 'NEWS-%' ORDER BY id DESC LIMIT 1",
            (g.user["id"],),
        ).fetchone()
    return (
        render_template(
            "profile.html",
            profile_form=profile_form or {},
            profile_errors=profile_errors or {},
            pw_errors=pw_errors or {},
            newsletter_coupon=coupon,
        ),
        status_code,
    )


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Register a new customer account with generic confirmation feedback."""
    if request.method == "GET":
        return render_template("register.html", form_data={}, errors={})

    # Read only expected fields; ignore any injected role or credit fields.
    raw_name = request.form.get("full_name", "")
    raw_email = request.form.get("email", "")
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")
    form_data = {"full_name": raw_name.strip(), "email": raw_email.strip()}
    errors = {}

    full_name, err = security.validate_text(raw_name, "Full name", max_len=100, min_len=2)
    if err:
        errors["full_name"] = err
    email, err = security.validate_email(raw_email)
    if err:
        errors["email"] = err
    pw_err = security.validate_password(password)
    if pw_err:
        errors["password"] = pw_err
    elif password != confirm_password:
        errors["confirm_password"] = "Passwords do not match."
    if errors:
        return render_template("register.html", form_data=form_data, errors=errors), 400

    conn = security.get_db()
    if conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone() is None:
        raw_token = _create_unconfirmed_user(conn, email, password, full_name)
        confirm_link = security.build_external_url(url_for("auth.confirm_email", token=raw_token))
        security.send_email(
            email,
            "Confirm your SecureShop account",
            f"Welcome to SecureShop, {full_name}.\nConfirm your email (valid 30 minutes):\n{confirm_link}",
        )

    # Blocks account enumeration: show identical message whether email existed or not.
    flash("If your email is eligible, check your inbox for a confirmation link.", "success")
    return redirect(url_for("auth.login"))


@auth_bp.route("/confirm-email/<token>", methods=["GET"])
def confirm_email(token: str):
    """Consume a single-use SHA-256 email confirmation token."""
    if not token or len(token) > 128:
        flash("Confirmation link is invalid or has expired.", "danger")
        return redirect(url_for("auth.login"))

    conn = security.get_db()
    now = int(time.time())
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute(
            "SELECT id, user_id, expires_at, used FROM email_tokens WHERE token_hash = ?",
            (security.sha256_hex(token),),
        ).fetchone()
        if row is None or row["used"] != 0 or row["expires_at"] <= now:
            conn.execute("ROLLBACK")
            flash("Confirmation link is invalid or has expired.", "danger")
            return redirect(url_for("auth.login"))

        cur = conn.execute("UPDATE email_tokens SET used = 1 WHERE id = ? AND used = 0", (row["id"],))
        if cur.rowcount != 1:
            conn.execute("ROLLBACK")
            flash("Confirmation link is invalid or has expired.", "danger")
            return redirect(url_for("auth.login"))

        conn.execute("UPDATE users SET is_confirmed = 1 WHERE id = ?", (row["user_id"],))
        security.log_audit(conn, row["user_id"], "email_confirmed", f"user:{row['user_id']}")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise

    flash("Your email has been confirmed. You can now sign in.", "success")
    return redirect(url_for("auth.login"))


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Verify credentials, enforce lockout, rotate session, and send 2FA OTP."""
    if request.method == "GET":
        return render_template("login.html", form_data={}, errors={})

    raw_email = request.form.get("email", "")
    password = request.form.get("password", "")
    form_data = {"email": raw_email.strip()}
    conn = security.get_db()
    user, err_msg, status = _verify_login_credentials(conn, raw_email, password)
    if user is None:
        flash(err_msg, "warning" if status == 403 else "danger")
        return render_template("login.html", form_data=form_data, errors={}), status

    otp_code = _issue_2fa_otp(conn, user["id"])
    # Rotate session after password verification, storing only pending_user_id (+ cart).
    session.rotate()
    session["pending_user_id"] = user["id"]
    security.send_email(user["email"], "Your SecureShop 2FA Code", f"Enter this 6-digit code within 5 minutes:\n{otp_code}")
    hint = "A 6-digit verification code has been sent."
    if current_app.config.get("DEV_MODE"):
        hint = "A 6-digit verification code has been sent (check the server terminal)."
    flash(hint, "info")
    return redirect(url_for("auth.verify_2fa"))


@auth_bp.route("/2fa", methods=["GET", "POST"])
def verify_2fa():
    """Validate single-use 6-digit OTP bound to server-side pending_user_id."""
    if request.method == "GET":
        return render_template("two_factor.html", errors={})

    otp_code, err = security.validate_otp_format(request.form.get("otp_code", ""))
    if err:
        return render_template("two_factor.html", errors={"otp_code": err}), 400

    conn = security.get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (session.get("pending_user_id"),)).fetchone()
    user = security.clear_expired_lock(conn, user) if user is not None else None
    if user is None or user["is_active"] != 1 or user["is_confirmed"] != 1 or security.is_account_locked(user):
        session.clear()
        flash("Verification unavailable. Please sign in again.", "danger")
        return redirect(url_for("auth.login"))

    if not security.consume_otp_attempt(conn, user["id"]):
        security.lock_user_for_otp(conn, user["id"])
        security.log_audit(conn, user["id"], "account_locked", f"user:{user['id']}")
        session.clear()
        flash("Too many invalid verification codes. Account locked for 15 minutes.", "danger")
        return redirect(url_for("auth.login"))

    valid_otp = user["otp_hash"] and user["otp_expires"] and user["otp_expires"] >= int(time.time()) and security.verify_password(user["otp_hash"], otp_code)
    if not valid_otp:
        if _handle_otp_failure(conn, user["id"]):
            session.clear()
            flash("Too many invalid verification codes. Account locked for 15 minutes.", "danger")
            return redirect(url_for("auth.login"))
        return render_template("two_factor.html", errors={"otp_code": "Invalid or expired verification code."}), 401

    _complete_2fa_login(conn, user["id"])
    session.rotate()
    session["user_id"] = user["id"]
    if user["role"] != "user":
        session.pop("cart", None)
    flash(f"Welcome back, {user['full_name']}.", "success")
    return redirect(security.landing_url_for_role(user["role"]))


@auth_bp.route("/logout", methods=["POST"])
def logout():
    """Delete server-side session row and clear the session cookie."""
    if g.user is not None:
        security.log_audit(security.get_db(), g.user["id"], "logout", f"user:{g.user['id']}")
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/profile", methods=["GET", "POST"])
def profile():
    """View or update personal details while keeping email read-only."""
    if request.method == "GET":
        return _render_profile()

    # Ignore email, role, credit, or user_id fields if injected.
    profile_form = {
        "full_name": request.form.get("full_name", "").strip(),
        "address": request.form.get("address", "").strip(),
        "phone": request.form.get("phone", "").strip(),
    }
    errors = {}
    full_name, err = security.validate_text(profile_form["full_name"], "Full name", max_len=100, min_len=2)
    if err:
        errors["full_name"] = err
    address, err = security.validate_text(profile_form["address"], "Shipping address", max_len=255, min_len=0)
    if err:
        errors["address"] = err
    phone, err = security.validate_phone(profile_form["phone"], required=False)
    if err:
        errors["phone"] = err
    if errors:
        return _render_profile(profile_form=profile_form, profile_errors=errors, status_code=400)

    conn = security.get_db()
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            "UPDATE users SET full_name = ?, address = ?, phone = ? WHERE id = ?",
            (full_name, address, phone, g.user["id"]),
        )
        security.log_audit(conn, g.user["id"], "profile_updated", f"user:{g.user['id']}")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    flash("Profile updated.", "success")
    return redirect(url_for("auth.profile"))


@auth_bp.route("/profile/password", methods=["POST"])
def change_password():
    """Verify current password, update hash, terminate other sessions, and rotate current session."""
    current_pw = request.form.get("current_password", "")
    new_pw = request.form.get("new_password", "")
    confirm_pw = request.form.get("confirm_password", "")
    errors = {}

    if not current_pw or not security.verify_password(g.user["password_hash"], current_pw):
        errors["current_password"] = "Current password is incorrect."
    pw_err = security.validate_password(new_pw)
    if pw_err:
        errors["new_password"] = pw_err
    elif new_pw != confirm_pw:
        errors["confirm_password"] = "New passwords do not match."
    if errors:
        return _render_profile(pw_errors=errors, status_code=400)

    new_hash = security.hash_password(new_pw)
    conn = security.get_db()
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, g.user["id"]))
        security.delete_all_user_sessions(conn, g.user["id"])
        security.log_audit(conn, g.user["id"], "password_changed", f"user:{g.user['id']}")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise

    session.rotate()
    session["user_id"] = g.user["id"]
    flash("Password changed. All other sessions have been signed out.", "success")
    return redirect(url_for("auth.profile"))
