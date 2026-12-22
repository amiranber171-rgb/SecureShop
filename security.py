"""Security controls: sessions, central access guard, CSRF, Argon2id, OTP, lockout, validators, headers, and audit."""

import hashlib
import hmac
import json
import os
import re
import secrets
import time
from decimal import Decimal, InvalidOperation

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import abort, current_app, flash, g, redirect, request, session, url_for
from flask.sessions import SessionInterface, SessionMixin
from werkzeug.datastructures import CallbackDict

import database

# Constants for timeouts, lockouts, and field validation limits.
SESSION_IDLE_SECONDS = 1800  # 30-minute idle timeout
SESSION_ABSOLUTE_SECONDS = 28800  # 8-hour absolute session lifetime
SESSION_COOKIE_NAME = "secureshop_session"

MAX_FAILED_LOGINS = 5
MAX_OTP_ATTEMPTS = 5
LOCKOUT_SECONDS = 15 * 60  # 15 minutes
OTP_VALID_SECONDS = 5 * 60  # 5 minutes
EMAIL_TOKEN_SECONDS = 30 * 60  # 30 minutes

MIN_PASSWORD_LEN = 10
MAX_PASSWORD_LEN = 128
MAX_EMAIL_LEN = 254
MAX_LOCAL_EMAIL_LEN = 64
MAX_QTY = 99

# Argon2id password hasher (default algorithm in argon2-cffi).
PASSWORD_HASHER = PasswordHasher()
# Dummy hash verified on unknown emails to reduce timing side-channels.
DUMMY_PASSWORD_HASH = PASSWORD_HASHER.hash("Dummy#Timing#Protection#2026")

# Linear-time patterns for email parts (avoids nested quantifier ReDoS).
LOCAL_EMAIL_RE = re.compile(r"^[a-z0-9._%+-]+$")
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9-]+$")
PHONE_RE = re.compile(r"^[0-9+\-\s()]{5,30}$")

# Role-based permission table used by the deny-by-default central guard.
ROLE_PERMISSIONS = {
    "user": {"cart", "checkout", "profile", "orders", "newsletter", "coupons"},
    "catalog_admin": {"manage_products", "manage_coupons", "profile"},
    "user_admin": {"manage_users", "profile"},
}

# Explicit authorization rule for every Flask endpoint. Missing endpoints return 403.
ROUTE_RULES = {
    # Auth & profile blueprint
    "auth.register": "guest_only",
    "auth.confirm_email": "public",
    "auth.login": "guest_only",
    "auth.verify_2fa": "pending_2fa",
    "auth.logout": "public",
    "auth.profile": "profile",
    "auth.change_password": "profile",
    # Storefront, cart, coupons, checkout, and orders blueprint
    "shop.catalogue": "public",
    "shop.product_detail": "public",
    "shop.cart_view": "cart",
    "shop.cart_add": "cart",
    "shop.cart_update": "cart",
    "shop.cart_remove": "cart",
    "shop.apply_coupon": "coupons",
    "shop.remove_coupon": "coupons",
    "shop.newsletter_subscribe": "newsletter",
    "shop.checkout": "checkout",
    "shop.order_confirmation": "checkout",
    "shop.orders_list": "orders",
    "shop.order_detail": "orders",
    # Admin blueprint
    "admin.admin_users": "manage_users",
    "admin.admin_user_role": "manage_users",
    "admin.admin_user_credit": "manage_users",
    "admin.admin_user_toggle": "manage_users",
    "admin.admin_products": "manage_products",
    "admin.admin_product_new": "manage_products",
    "admin.admin_product_edit": "manage_products",
    "admin.admin_product_deactivate": "manage_products",
    "admin.admin_coupons": "manage_coupons",
    "admin.admin_coupon_new": "manage_coupons",
    "admin.admin_coupon_edit": "manage_coupons",
    "admin.admin_coupon_deactivate": "manage_coupons",
}

PRODUCT_IMAGE_DIR = os.path.join(database.BASE_DIR, "static", "img", "products")


def get_db():
    """Return a per-request SQLite connection cached on flask.g."""
    if "db" not in g:
        g.db = database.get_connection(current_app.config["DATABASE"])
    return g.db


def sha256_hex(raw_value: str) -> str:
    """Return lowercase SHA-256 hex digest so raw secrets are never stored in DB."""
    return hashlib.sha256(raw_value.encode("utf-8")).hexdigest()


def hash_password(password: str) -> str:
    """Hash a password or OTP using Argon2id."""
    return PASSWORD_HASHER.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    """Verify a secret against an Argon2id hash, running a dummy check if missing."""
    # Blocks timing attacks: unknown accounts still pay Argon2id verification cost.
    target_hash = password_hash if password_hash else DUMMY_PASSWORD_HASH
    try:
        matched = PASSWORD_HASHER.verify(target_hash, password)
        return bool(password_hash and matched)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def _delete_session_row(db_path: str, raw_sid: str) -> None:
    """Delete one server-side session row identified by its hashed session ID."""
    conn = database.get_connection(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM sessions WHERE id_hash = ?", (sha256_hex(raw_sid),))
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def delete_all_user_sessions(conn, user_id: int) -> None:
    """Invalidate every active session belonging to a user (used on deactivation/password change)."""
    # Blocks session persistence after account deactivation or password reset.
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))


class DbSession(CallbackDict, SessionMixin):
    """Server-backed session dictionary with explicit ID rotation."""

    def __init__(self, initial=None, sid: str | None = None, created_at: int | None = None, db_path: str = ""):
        def on_update(_self):
            _self.modified = True

        super().__init__(initial or {}, on_update)
        self.sid = sid
        self.created_at = created_at
        self.db_path = db_path
        self.modified = False

    def rotate(self) -> None:
        """Delete the old session row, issue a new random ID, and keep only the cart."""
        # Blocks session fixation: forces a new session ID on password login and 2FA success.
        saved_cart = self.get("cart")
        if self.sid and self.db_path:
            _delete_session_row(self.db_path, self.sid)
        self.clear()
        if isinstance(saved_cart, dict) and saved_cart:
            self["cart"] = dict(saved_cart)
        self.sid = secrets.token_urlsafe(32)
        self.created_at = int(time.time())
        self.modified = True


class DbSessionInterface(SessionInterface):
    """Stores session state in SQLite while keeping only a random token in the cookie."""

    def open_session(self, app, request):
        """Load session from SQLite by hashed cookie token, rejecting unknown or expired IDs."""
        db_path = app.config["DATABASE"]
        raw_sid = request.cookies.get(SESSION_COOKIE_NAME)
        if not raw_sid or len(raw_sid) > 128:
            return DbSession(db_path=db_path)

        conn = database.get_connection(db_path)
        try:
            row = conn.execute(
                "SELECT data, created_at, expires_at FROM sessions WHERE id_hash = ?",
                (sha256_hex(raw_sid),),
            ).fetchone()
            if row is None:
                # Blocks session fixation: unknown client-supplied IDs are never accepted.
                return DbSession(db_path=db_path)

            now = int(time.time())
            if now >= row["expires_at"] or now >= row["created_at"] + SESSION_ABSOLUTE_SECONDS:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM sessions WHERE id_hash = ?", (sha256_hex(raw_sid),))
                conn.execute("COMMIT")
                return DbSession(db_path=db_path)

            data = json.loads(row["data"])
            if not isinstance(data, dict):
                return DbSession(db_path=db_path)
            return DbSession(initial=data, sid=raw_sid, created_at=row["created_at"], db_path=db_path)
        except Exception:
            return DbSession(db_path=db_path)
        finally:
            conn.close()

    def _clear_cookie(self, response, cookie_secure: bool) -> None:
        """Delete the session cookie using matching path and security attributes."""
        response.delete_cookie(
            SESSION_COOKIE_NAME,
            path="/",
            httponly=True,
            samesite="Lax",
            secure=cookie_secure,
        )

    def save_session(self, app, sess, response):
        """Persist non-empty sessions to SQLite and emit hardened cookie flags."""
        db_path = app.config["DATABASE"]
        cookie_secure = bool(app.config.get("COOKIE_SECURE", False))

        # Do not store empty sessions in the database; remove stale cookie/row if cleared.
        if not sess:
            if sess.sid:
                _delete_session_row(db_path, sess.sid)
                self._clear_cookie(response, cookie_secure)
            return

        now = int(time.time())
        if not sess.sid:
            sess.sid = secrets.token_urlsafe(32)
            sess.created_at = now

        created_at = sess.created_at or now
        absolute_deadline = created_at + SESSION_ABSOLUTE_SECONDS
        if now >= absolute_deadline:
            _delete_session_row(db_path, sess.sid)
            self._clear_cookie(response, cookie_secure)
            return

        expires_at = min(now + SESSION_IDLE_SECONDS, absolute_deadline)
        self._upsert_session_row(db_path, sess, created_at, expires_at)
        cookie_max_age = min(SESSION_IDLE_SECONDS, max(1, absolute_deadline - now))
        response.set_cookie(
            SESSION_COOKIE_NAME,
            sess.sid,
            max_age=cookie_max_age,
            httponly=True,
            samesite="Lax",
            path="/",
            secure=cookie_secure,
        )

    def _upsert_session_row(self, db_path: str, sess: DbSession, created_at: int, expires_at: int) -> None:
        """Write or refresh the server-side session row inside an explicit transaction."""
        conn = database.get_connection(db_path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO sessions (id_hash, user_id, data, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(id_hash) DO UPDATE SET
                    user_id = excluded.user_id,
                    data = excluded.data,
                    expires_at = excluded.expires_at
                """,
                (sha256_hex(sess.sid), sess.get("user_id"), json.dumps(dict(sess)), created_at, expires_at),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


def get_csrf_token() -> str:
    """Return the per-session CSRF token, creating one lazily when rendering forms."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def verify_csrf_token() -> None:
    """Validate CSRF token on state-changing requests using constant-time comparison."""
    # Blocks CSRF: rejects POST requests lacking a matching server-session token.
    expected = session.get("csrf_token")
    submitted = request.form.get("csrf_token", "")
    if not expected or not submitted or not hmac.compare_digest(str(expected), str(submitted)):
        abort(400)


def landing_url_for_role(role: str) -> str:
    """Return the default landing route for each user role after 2FA."""
    if role == "catalog_admin":
        return url_for("admin.admin_products")
    if role == "user_admin":
        return url_for("admin.admin_users")
    return url_for("shop.catalogue")


def may_modify_user(actor, target) -> bool:
    """Enforce separation of duties: user_admin cannot alter their own role, credit, or status."""
    if actor is None or target is None:
        return False
    return (
        actor["role"] == "user_admin"
        and actor["is_active"] == 1
        and actor["id"] != target["id"]
    )


def load_current_user(conn) -> None:
    """Reload the active user from DB on every request so role/status changes take effect immediately."""
    g.user = None
    user_id = session.get("user_id")
    if not isinstance(user_id, int):
        return

    user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    now = int(time.time())
    if (
        user is None
        or user["is_active"] != 1
        or user["is_confirmed"] != 1
        or is_account_locked(user, now)
    ):
        session.clear()
        g.user = None
        return
    g.user = user


def enforce_access_guard(get_db_fn):
    """Central deny-by-default before_request guard checking auth, permissions, and CSRF."""
    conn = get_db_fn()
    load_current_user(conn)

    # Unknown URLs fall through to Flask's 404 handler; static assets stay public.
    if request.endpoint is None or request.endpoint == "static":
        return None

    rule = ROUTE_RULES.get(request.endpoint)
    if rule is None:
        # Blocks accidental exposure: unlisted endpoints fail closed with 403.
        abort(403)

    if rule == "guest_only":
        if g.user is not None:
            return redirect(landing_url_for_role(g.user["role"]))
    elif rule == "pending_2fa":
        if g.user is not None:
            return redirect(landing_url_for_role(g.user["role"]))
        if not session.get("pending_user_id"):
            abort(403)
    elif rule == "cart":
        if g.user is not None and "cart" not in ROLE_PERMISSIONS.get(g.user["role"], set()):
            abort(403)
    elif rule != "public":
        if g.user is None:
            if request.method == "GET":
                flash("Please sign in to continue.", "warning")
                return redirect(url_for("auth.login"))
            abort(403)
        if rule not in ROLE_PERMISSIONS.get(g.user["role"], set()):
            # Blocks vertical and cross-admin privilege escalation.
            abort(403)

    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        verify_csrf_token()
    return None


def is_account_locked(user, now: int | None = None) -> bool:
    """Return True if the user currently has an unexpired lockout timestamp."""
    current = int(time.time()) if now is None else now
    locked_until = user["locked_until"]
    return locked_until is not None and locked_until > current


def clear_expired_lock(conn, user) -> object:
    """Reset lockout counters only when an active lockout timestamp has expired."""
    now = int(time.time())
    if user["locked_until"] is not None and user["locked_until"] <= now:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                "UPDATE users SET locked_until = NULL, failed_logins = 0, otp_attempts = 0 WHERE id = ?",
                (user["id"],),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        return conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
    return user


def record_failed_password(conn, user_id: int) -> bool:
    """Increment failed login attempts and lock account for 15 minutes on the 5th failure."""
    now = int(time.time())
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            "UPDATE users SET failed_logins = failed_logins + 1 WHERE id = ?",
            (user_id,),
        )
        row = conn.execute("SELECT failed_logins FROM users WHERE id = ?", (user_id,)).fetchone()
        locked_now = False
        if row and row["failed_logins"] >= MAX_FAILED_LOGINS:
            conn.execute(
                "UPDATE users SET locked_until = ? WHERE id = ?",
                (now + LOCKOUT_SECONDS, user_id),
            )
            locked_now = True
        conn.execute("COMMIT")
        return locked_now
    except Exception:
        conn.execute("ROLLBACK")
        raise


def generate_otp_code() -> str:
    """Generate a cryptographically random 6-digit OTP code."""
    return f"{secrets.randbelow(1_000_000):06d}"


def generate_token() -> str:
    """Generate a high-entropy random URL-safe token."""
    return secrets.token_urlsafe(32)


def consume_otp_attempt(conn, user_id: int) -> bool:
    """Atomically increment OTP attempt count before checking code; blocks brute force."""
    # Blocks OTP brute force & race conditions: atomic guard caps attempts at 5.
    conn.execute("BEGIN IMMEDIATE")
    try:
        cur = conn.execute(
            "UPDATE users SET otp_attempts = otp_attempts + 1 WHERE id = ? AND otp_attempts < ?",
            (user_id, MAX_OTP_ATTEMPTS),
        )
        conn.execute("COMMIT")
        return cur.rowcount == 1
    except Exception:
        conn.execute("ROLLBACK")
        raise


def lock_user_for_otp(conn, user_id: int) -> None:
    """Lock the user account for 15 minutes after exhausting OTP attempts."""
    now = int(time.time())
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            "UPDATE users SET locked_until = ?, otp_hash = NULL, otp_expires = NULL WHERE id = ?",
            (now + LOCKOUT_SECONDS, user_id),
        )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise


def validate_email(raw_email: str) -> tuple[str | None, str | None]:
    """Validate and normalize email, rejecting >254 raw chars before any processing."""
    if not isinstance(raw_email, str) or len(raw_email) > MAX_EMAIL_LEN:
        return None, "Email address must be 254 characters or fewer."

    email = raw_email.strip().lower()
    if not email or len(email) > MAX_EMAIL_LEN or email.count("@") != 1:
        return None, "Please enter a valid email address."

    local, domain = email.split("@")
    if not (1 <= len(local) <= MAX_LOCAL_EMAIL_LEN) or not (3 <= len(domain) <= 253):
        return None, "Please enter a valid email address."

    if local.startswith(".") or local.endswith(".") or ".." in local or not LOCAL_EMAIL_RE.match(local):
        return None, "Please enter a valid email address."

    labels = domain.split(".")
    if len(labels) < 2 or len(labels[-1]) < 2:
        return None, "Please enter a valid email address."
    if any(not label or not DOMAIN_LABEL_RE.match(label) or label.startswith("-") or label.endswith("-") for label in labels):
        return None, "Please enter a valid email address."

    return email, None


def validate_password(password: str) -> str | None:
    """Enforce password length bounds (10 to 128 characters)."""
    if not isinstance(password, str) or not (MIN_PASSWORD_LEN <= len(password) <= MAX_PASSWORD_LEN):
        return f"Password must be between {MIN_PASSWORD_LEN} and {MAX_PASSWORD_LEN} characters."
    if not password.strip():
        return "Password cannot be blank."
    return None


def validate_quantity(raw_qty: str, stock: int) -> tuple[int | None, str | None]:
    """Accept only ASCII digits 1..99 not exceeding available product stock."""
    if not isinstance(raw_qty, str) or not raw_qty or not (raw_qty.isascii() and raw_qty.isdigit()):
        return None, "Quantity must be a whole number between 1 and 99."
    qty = int(raw_qty)
    if qty < 1 or qty > MAX_QTY:
        return None, "Quantity must be between 1 and 99."
    if qty > stock:
        return None, f"Only {stock} units available in stock."
    return qty, None


def validate_text(raw: str, label: str, max_len: int, min_len: int = 1) -> tuple[str | None, str | None]:
    """Validate required/optional text field lengths without silent truncation."""
    if not isinstance(raw, str):
        return None, f"{label} is required."
    cleaned = raw.strip()
    if len(cleaned) < min_len:
        return None, f"{label} must be at least {min_len} characters."
    if len(cleaned) > max_len:
        return None, f"{label} must be {max_len} characters or fewer."
    return cleaned, None


def validate_phone(raw: str, required: bool = False) -> tuple[str | None, str | None]:
    """Validate optional or required phone string."""
    if not isinstance(raw, str):
        return None, "Invalid phone number."
    cleaned = raw.strip()
    if not cleaned:
        if required:
            return None, "Phone number is required."
        return "", None
    if len(cleaned) > 30 or not PHONE_RE.match(cleaned):
        return None, "Phone number must be 5 to 30 valid characters (digits, +, -, spaces)."
    return cleaned, None


def validate_otp_format(raw_otp: str) -> tuple[str | None, str | None]:
    """Validate 6-digit ASCII OTP input."""
    if not isinstance(raw_otp, str):
        return None, "Enter the 6-digit verification code."
    cleaned = raw_otp.strip()
    if len(cleaned) != 6 or not (cleaned.isascii() and cleaned.isdigit()):
        return None, "Enter the 6-digit verification code."
    return cleaned, None


def parse_money_to_piasters(raw_amount: str, max_egp: Decimal | None = None) -> tuple[int | None, str | None]:
    """Parse an EGP decimal string safely into integer piasters using Decimal."""
    if not isinstance(raw_amount, str):
        return None, "Enter a valid amount."
    cleaned = raw_amount.strip()
    if not cleaned:
        return None, "Amount is required."
    try:
        amount = Decimal(cleaned)
    except InvalidOperation:
        return None, "Enter a valid numeric amount."

    if not amount.is_finite() or amount <= Decimal("0"):
        return None, "Amount must be greater than zero."
    if max_egp is not None and amount > max_egp:
        return None, f"Amount cannot exceed {max_egp} EGP."

    exponent = amount.as_tuple().exponent
    if isinstance(exponent, int) and exponent < -2:
        return None, "Amount can have at most 2 decimal places."

    piasters = int(amount * 100)
    if piasters <= 0:
        return None, "Amount must be at least 0.01 EGP."
    return piasters, None


def format_egp(piasters: int) -> str:
    """Format integer piasters as an EGP string with 2 decimals without using float."""
    value = int(piasters)
    sign = "-" if value < 0 else ""
    egp, rem = divmod(abs(value), 100)
    return f"{sign}{egp}.{rem:02d} EGP"


def build_external_url(path: str) -> str:
    """Build an absolute link from configured BASE_URL, never trusting the Host header."""
    # Blocks host header poisoning in password/email confirmation links.
    base_url = str(current_app.config.get("BASE_URL", "http://127.0.0.1:5000")).rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    return f"{base_url}{clean_path}"


def send_email(recipient: str, subject: str, body: str) -> None:
    """Simulate email delivery by printing to the server terminal only."""
    print(f"\n--- SIMULATED EMAIL ---\nTo: {recipient}\nSubject: {subject}\n{body}\n-----------------------")


def log_audit(conn, actor_id: int | None, action: str, target: str, ip: str | None = None) -> None:
    """Insert an append-only security audit record (never log secrets, passwords, codes, or tokens)."""
    client_ip = ip if ip is not None else (request.remote_addr or "unknown")
    now = int(time.time())
    in_tx = conn.in_transaction
    if not in_tx:
        conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            "INSERT INTO audit_log (actor_id, action, target, ip, created_at) VALUES (?, ?, ?, ?, ?)",
            (actor_id, action, target[:200], client_ip[:64], now),
        )
        if not in_tx:
            conn.execute("COMMIT")
    except Exception:
        if not in_tx:
            conn.execute("ROLLBACK")
        raise


def apply_security_headers(response):
    """Attach mandatory CSP, anti-sniffing, referrer, and cache-control headers."""
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; object-src 'none'; base-uri 'self'; "
        "form-action 'self'; frame-ancestors 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    if g.get("user") is not None or session.get("pending_user_id") is not None:
        # Blocks back-button or shared-cache exposure of signed-in pages.
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
    return response


def list_allowed_product_images() -> list[str]:
    """Return sorted SVG filenames currently present in static/img/products/."""
    if not os.path.isdir(PRODUCT_IMAGE_DIR):
        return []
    files = [
        name for name in os.listdir(PRODUCT_IMAGE_DIR)
        if name.endswith(".svg") and os.path.isfile(os.path.join(PRODUCT_IMAGE_DIR, name))
    ]
    return sorted(files)


def validate_product_image(raw_image: str) -> tuple[str | None, str | None]:
    """Allow only empty string (category fallback) or an existing SVG in static/img/products/."""
    # Blocks path traversal and arbitrary file references in product records.
    if not isinstance(raw_image, str):
        return None, "Select a valid product illustration."
    cleaned = raw_image.strip()
    if cleaned == "":
        return "", None
    if cleaned not in list_allowed_product_images():
        return None, "Selected product illustration is not allowed."
    return cleaned, None


def configure_cookie_secure_from_env() -> bool:
    """Read COOKIE_SECURE env var (defaults off for local HTTP development)."""
    return os.environ.get("COOKIE_SECURE", "").strip().lower() in ("1", "true", "yes")
