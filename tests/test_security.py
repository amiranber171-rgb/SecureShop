"""Security control and attack regression tests for SecureShop."""

import re
from decimal import Decimal

import app as shop_app
import database
import security


def extract_csrf(html: str) -> str:
    """Extract the hidden CSRF token value from rendered HTML."""
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match, "Expected csrf_token hidden input in HTML"
    return match.group(1)


def setup_app(tmp_path, monkeypatch, extra_config=None):
    """Create an isolated app and test client with captured emails."""
    sent_emails = []

    def fake_send_email(recipient, subject, body):
        sent_emails.append({"to": recipient, "subject": subject, "body": body})

    monkeypatch.setattr(security, "send_email", fake_send_email)
    db_path = str(tmp_path / "sec_test.db")
    cfg = {"DATABASE": db_path, "BASE_URL": "http://127.0.0.1:5000"}
    if extra_config:
        cfg.update(extra_config)
    flask_app = shop_app.create_app(cfg)
    return flask_app, flask_app.test_client(), sent_emails, db_path


def test_passwords_stored_as_argon2id(tmp_path):
    """Seeded and newly hashed passwords use Argon2id, never plaintext or fast hashes."""
    db_path = str(tmp_path / "sec_argon.db")
    database.ensure_database(db_path)
    conn = database.get_connection(db_path)
    try:
        rows = conn.execute("SELECT email, password_hash FROM users").fetchall()
        assert len(rows) == 4
        for row in rows:
            assert row["password_hash"].startswith("$argon2id$")
    finally:
        conn.close()

    custom_hash = security.hash_password("StrongPass#2026")
    assert custom_hash.startswith("$argon2id$")
    assert security.verify_password(custom_hash, "StrongPass#2026")
    assert not security.verify_password(custom_hash, "WrongPass#2026")
    assert not security.verify_password(None, "Anything#2026")


def test_long_email_over_254_rejected():
    """Emails longer than 254 characters or with local part > 64 are rejected before processing."""
    too_long = ("a" * 246) + "@test.com"
    assert len(too_long) == 255
    normalized, err = security.validate_email(too_long)
    assert normalized is None
    assert err is not None

    long_local = ("a" * 65) + "@example.com"
    normalized2, err2 = security.validate_email(long_local)
    assert normalized2 is None
    assert err2 is not None

    padded_too_long = " " + ("a" * 245) + "@test.com"
    assert len(padded_too_long) == 255
    normalized3, err3 = security.validate_email(padded_too_long)
    assert normalized3 is None
    assert err3 is not None


def test_bad_quantities_rejected():
    """Non-digit, zero, negative, float, scientific, and over-stock quantities are rejected."""
    for bad in ["-1", "0", "1.5", "1e3", "abc", "", "100", "9", "\u0662"]:
        qty, err = security.validate_quantity(bad, stock=8)
        assert qty is None, f"Expected rejection for {bad!r}"
        assert err is not None

    qty, err = security.validate_quantity("3", stock=8)
    assert qty == 3
    assert err is None


def test_money_decimal_parsing_and_may_modify_user():
    """Money parses via Decimal into integer piasters and separation of duties blocks self-edits."""
    piasters, err = security.parse_money_to_piasters("125.50", max_egp=Decimal("10000"))
    assert piasters == 12550
    assert err is None
    assert security.format_egp(piasters) == "125.50 EGP"

    assert security.parse_money_to_piasters("-10")[0] is None
    assert security.parse_money_to_piasters("0")[0] is None
    assert security.parse_money_to_piasters("10.123")[0] is None
    assert security.parse_money_to_piasters("10000.01", max_egp=Decimal("10000"))[0] is None

    admin = {"id": 4, "role": "user_admin", "is_active": 1}
    other = {"id": 1, "role": "user", "is_active": 1}
    assert not security.may_modify_user(admin, admin)
    assert security.may_modify_user(admin, other)


def test_session_cookie_flags_rotation_and_logout_invalidation(tmp_path, monkeypatch):
    """Cookie has hardened flags, rotates on login and 2FA, and old cookie is rejected after logout."""
    _app, client, sent_emails, _db = setup_app(tmp_path, monkeypatch, {"COOKIE_SECURE": True})

    login_page = client.get("/login")
    sid_before = client.get_cookie(security.SESSION_COOKIE_NAME).value
    set_cookie_hdr = "; ".join(login_page.headers.getlist("Set-Cookie"))
    assert "HttpOnly" in set_cookie_hdr
    assert "SameSite=Lax" in set_cookie_hdr
    assert "Max-Age=1800" in set_cookie_hdr
    assert "Secure" in set_cookie_hdr

    csrf1 = extract_csrf(login_page.get_data(as_text=True))
    client.post("/login", data={"csrf_token": csrf1, "email": "user@secureshop.test", "password": "User#Pass2026"})
    sid_pending = client.get_cookie(security.SESSION_COOKIE_NAME).value
    assert sid_pending != sid_before

    otp = re.search(r"\b(\d{6})\b", sent_emails[-1]["body"]).group(1)
    twofa_page = client.get("/2fa")
    csrf2 = extract_csrf(twofa_page.get_data(as_text=True))
    client.post("/2fa", data={"csrf_token": csrf2, "otp_code": otp})
    sid_authed = client.get_cookie(security.SESSION_COOKIE_NAME).value
    assert sid_authed != sid_pending

    home = client.get("/")
    assert "Alice Mansour" in home.get_data(as_text=True)
    csrf_out = extract_csrf(home.get_data(as_text=True))
    client.post("/logout", data={"csrf_token": csrf_out})

    # Replaying the pre-logout session cookie must no longer authenticate the user.
    client.set_cookie(security.SESSION_COOKIE_NAME, sid_authed)
    after_replay = client.get("/")
    assert "Alice Mansour" not in after_replay.get_data(as_text=True)


def test_2fa_forged_user_id_and_otp_lockout_survives_relogin(tmp_path, monkeypatch):
    """Forged user_id during 2FA is ignored, and OTP failure counter persists across re-logins."""
    _app, client, sent_emails, db_path = setup_app(tmp_path, monkeypatch)

    # Start login as bob@secureshop.test (user id 2) while supplying forged user_id=1 on 2FA.
    login_page = client.get("/login")
    csrf1 = extract_csrf(login_page.get_data(as_text=True))
    client.post("/login", data={"csrf_token": csrf1, "email": "bob@secureshop.test", "password": "Bob#Pass2026"})

    # Fail 3 times on /2fa while also sending forged user_id=1.
    for _ in range(3):
        twofa_page = client.get("/2fa")
        csrf2 = extract_csrf(twofa_page.get_data(as_text=True))
        bad_resp = client.post(
            "/2fa",
            data={"csrf_token": csrf2, "user_id": "1", "otp_code": "000000"},
        )
        assert bad_resp.status_code == 401

    # Re-login as bob must NOT reset otp_attempts (still 3 used, only 2 left).
    login_page2 = client.get("/login")
    csrf_relog = extract_csrf(login_page2.get_data(as_text=True))
    client.post("/login", data={"csrf_token": csrf_relog, "email": "bob@secureshop.test", "password": "Bob#Pass2026"})

    conn = database.get_connection(db_path)
    try:
        bob_row = conn.execute("SELECT otp_attempts FROM users WHERE email = ?", ("bob@secureshop.test",)).fetchone()
        assert bob_row["otp_attempts"] == 3
    finally:
        conn.close()

    # 4th failure.
    twofa_page4 = client.get("/2fa")
    csrf4 = extract_csrf(twofa_page4.get_data(as_text=True))
    resp4 = client.post("/2fa", data={"csrf_token": csrf4, "otp_code": "000000"})
    assert resp4.status_code == 401

    # 5th failure locks account and drops pending session.
    twofa_page5 = client.get("/2fa")
    csrf5 = extract_csrf(twofa_page5.get_data(as_text=True))
    resp5 = client.post("/2fa", data={"csrf_token": csrf5, "otp_code": "000000"}, follow_redirects=False)
    assert resp5.status_code == 302
    assert "/login" in resp5.headers["Location"]

    # Subsequent /2fa access is denied (pending session dropped) and login is locked.
    assert client.get("/2fa").status_code == 403
    locked_login = client.get("/login")
    csrf_locked = extract_csrf(locked_login.get_data(as_text=True))
    locked_resp = client.post(
        "/login",
        data={"csrf_token": csrf_locked, "email": "bob@secureshop.test", "password": "Bob#Pass2026"},
    )
    assert locked_resp.status_code == 401
    assert "invalid email or password" in locked_resp.get_data(as_text=True).lower()


def test_post_without_csrf_and_unlisted_route_and_extra_fields(tmp_path, monkeypatch):
    """POST without CSRF returns 400, unlisted endpoint returns 403, extra role/credit ignored."""
    flask_app, client, _emails, db_path = setup_app(tmp_path, monkeypatch)

    # Register an unlisted route before first request; guard must fail closed with 403.
    @flask_app.route("/_unlisted_debug")
    def _unlisted_debug():
        return "should never expose"

    assert client.get("/_unlisted_debug").status_code == 403

    # POST without CSRF rejected.
    bad_csrf = client.post("/login", data={"email": "user@secureshop.test", "password": "User#Pass2026"})
    assert bad_csrf.status_code == 400

    # Extra role/credit mass-assignment fields on /register are ignored.
    reg_page = client.get("/register")
    csrf = extract_csrf(reg_page.get_data(as_text=True))
    client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "full_name": "Mass Assign Tester",
            "email": "mass@example.com",
            "password": "Mass#Password2026",
            "confirm_password": "Mass#Password2026",
            "role": "user_admin",
            "credit": "9999999",
        },
    )
    conn = database.get_connection(db_path)
    try:
        user = conn.execute("SELECT role, credit FROM users WHERE email = ?", ("mass@example.com",)).fetchone()
        assert user["role"] == "user"
        assert user["credit"] == 0
    finally:
        conn.close()


def test_http_bad_quantities_and_price_tampering_and_sqli_search(tmp_path, monkeypatch):
    """HTTP cart rejects bad quantities, ignores tampered prices, and blocks SQLi in search/sort."""
    _app, client, _emails, _db = setup_app(tmp_path, monkeypatch)

    detail = client.get("/product/1")
    csrf = extract_csrf(detail.get_data(as_text=True))

    for bad_qty in ["-1", "0", "1.5", "1e3", "abc", ""]:
        resp = client.post("/cart/add", data={"csrf_token": csrf, "product_id": "1", "quantity": bad_qty})
        assert resp.status_code == 400

    # Price tampering fields sent on cart/add are completely ignored; DB price (1850.00 EGP) applies.
    tampered = client.post(
        "/cart/add",
        data={"csrf_token": csrf, "product_id": "1", "quantity": "1", "price": "1", "total": "1"},
        follow_redirects=True,
    )
    assert tampered.status_code == 200
    assert "1850.00 EGP" in tampered.get_data(as_text=True)

    # SQL injection strings in search, category, and sort never error or leak data.
    sqli_resp = client.get("/?q=' OR 1=1 --&category=' UNION SELECT 1--&sort=price;DROP TABLE users")
    assert sqli_resp.status_code == 200
    assert "No matching products found" in sqli_resp.get_data(as_text=True)


def _login_user(client, sent_emails, email, password):
    """Helper to sign in via real login and 2FA forms."""
    login_page = client.get("/login")
    csrf1 = extract_csrf(login_page.get_data(as_text=True))
    client.post("/login", data={"csrf_token": csrf1, "email": email, "password": password})
    otp = re.search(r"\b(\d{6})\b", sent_emails[-1]["body"]).group(1)
    twofa = client.get("/2fa")
    csrf2 = extract_csrf(twofa.get_data(as_text=True))
    client.post("/2fa", data={"csrf_token": csrf2, "otp_code": otp})


def test_coupon_stacking_reuse_other_owner_and_total_floor(tmp_path, monkeypatch):
    """Same/alternating coupons blocked, coupon reuse blocked, personal coupon isolated, total >= 0."""
    _app, client, sent_emails, db_path = setup_app(tmp_path, monkeypatch)

    # Create a personal coupon owned by Bob (user id 2) and test Alice cannot use it.
    conn = database.get_connection(db_path)
    try:
        conn.execute(
            "INSERT INTO coupons (code, type, value, owner_user_id, is_active) VALUES ('NEWS-BOBONLY', 'percent', 10, 2, 1)"
        )
        conn.execute(
            "INSERT INTO coupons (code, type, value, owner_user_id, is_active) VALUES ('MEGA1000', 'fixed', 100000, NULL, 1)"
        )
    finally:
        conn.close()

    _login_user(client, sent_emails, "user@secureshop.test", "User#Pass2026")

    # Add Adjustable Laptop Stand (380.00 EGP).
    detail = client.get("/product/7")
    csrf = extract_csrf(detail.get_data(as_text=True))
    cart = client.post("/cart/add", data={"csrf_token": csrf, "product_id": "7", "quantity": "1"}, follow_redirects=True)
    csrf_c = extract_csrf(cart.get_data(as_text=True))

    # Bob's private coupon rejected.
    bob_try = client.post("/coupons/apply", data={"csrf_token": csrf_c, "coupon_code": "NEWS-BOBONLY", "source": "cart"})
    assert bob_try.status_code == 400

    # Apply SAVE10, then try SAVE10 again (same code), then WELCOME50, then SAVE10 again (alternating).
    c1 = client.post("/coupons/apply", data={"csrf_token": csrf_c, "coupon_code": "SAVE10", "source": "cart"}, follow_redirects=True)
    assert c1.status_code == 200
    csrf_c1 = extract_csrf(c1.get_data(as_text=True))
    same_again = client.post("/coupons/apply", data={"csrf_token": csrf_c1, "coupon_code": "SAVE10", "source": "cart"})
    assert same_again.status_code == 400

    c2 = client.post("/coupons/apply", data={"csrf_token": csrf_c1, "coupon_code": "WELCOME50", "source": "cart"}, follow_redirects=True)
    assert c2.status_code == 200
    csrf_c2 = extract_csrf(c2.get_data(as_text=True))
    alternating = client.post("/coupons/apply", data={"csrf_token": csrf_c2, "coupon_code": "SAVE10", "source": "cart"})
    assert alternating.status_code == 400

    # Replace WELCOME50 with MEGA1000 (1000 EGP off 380 EGP item) -> total capped at 0.00 EGP, never negative.
    rem = client.post(
        "/coupons/remove",
        data={"csrf_token": csrf_c2, "coupon_id": "2", "source": "cart"},
        follow_redirects=True,
    )
    csrf_rem = extract_csrf(rem.get_data(as_text=True))
    c3 = client.post("/coupons/apply", data={"csrf_token": csrf_rem, "coupon_code": "MEGA1000", "source": "cart"}, follow_redirects=True)
    assert "0.00 EGP" in c3.get_data(as_text=True)

    # Complete checkout, then confirm SAVE10 cannot be reused on a subsequent order.
    chk = client.get("/checkout")
    chk_html = chk.get_data(as_text=True)
    csrf_chk = extract_csrf(chk_html)
    chk_tok = re.search(r'name="checkout_token"\s+value="([^"]+)"', chk_html).group(1)
    client.post("/checkout", data={"csrf_token": csrf_chk, "checkout_token": chk_tok})

    detail2 = client.get("/product/7")
    csrf_d2 = extract_csrf(detail2.get_data(as_text=True))
    cart2 = client.post("/cart/add", data={"csrf_token": csrf_d2, "product_id": "7", "quantity": "1"}, follow_redirects=True)
    csrf_cart2 = extract_csrf(cart2.get_data(as_text=True))
    reuse = client.post("/coupons/apply", data={"csrf_token": csrf_cart2, "coupon_code": "SAVE10", "source": "cart"})
    assert reuse.status_code == 400
    assert "already used" in reuse.get_data(as_text=True).lower()


def test_checkout_confirmation_without_paying_insufficient_credit_double_submit_and_rollback(tmp_path, monkeypatch):
    """Order confirmation requires paid CONFIRMED order; insufficient credit, double-submit, and mid-checkout error roll back."""
    import services as shop_services

    _app, client, sent_emails, db_path = setup_app(tmp_path, monkeypatch)
    _login_user(client, sent_emails, "bob@secureshop.test", "Bob#Pass2026")

    # Bob cannot view /order-confirmation without paying (redirects to cart).
    unpaid = client.get("/order-confirmation", follow_redirects=False)
    assert unpaid.status_code == 302
    assert "/cart" in unpaid.headers["Location"]

    # Bob has 1000 EGP. Studio Wireless Headphones cost 1850 EGP -> insufficient credit.
    d1 = client.get("/product/1")
    csrf_d1 = extract_csrf(d1.get_data(as_text=True))
    client.post("/cart/add", data={"csrf_token": csrf_d1, "product_id": "1", "quantity": "1"})
    chk_fail_page = client.get("/checkout")
    chk_fail_html = chk_fail_page.get_data(as_text=True)
    csrf_fail = extract_csrf(chk_fail_html)
    tok_fail = re.search(r'name="checkout_token"\s+value="([^"]+)"', chk_fail_html).group(1)
    fail_resp = client.post("/checkout", data={"csrf_token": csrf_fail, "checkout_token": tok_fail})
    assert fail_resp.status_code == 400
    assert "insufficient store credit" in fail_resp.get_data(as_text=True).lower()

    conn = database.get_connection(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) AS c FROM orders").fetchone()["c"] == 0
        assert conn.execute("SELECT credit FROM users WHERE email = ?", ("bob@secureshop.test",)).fetchone()["credit"] == 100000
        assert conn.execute("SELECT stock FROM products WHERE id = 1").fetchone()["stock"] == 14
    finally:
        conn.close()

    # Clear cart, add Adjustable Laptop Stand (380 EGP), and force error mid-checkout -> full rollback.
    cart_pg = client.get("/cart")
    csrf_rem = extract_csrf(cart_pg.get_data(as_text=True))
    client.post("/cart/remove", data={"csrf_token": csrf_rem, "product_id": "1"})

    d7 = client.get("/product/7")
    csrf_d7 = extract_csrf(d7.get_data(as_text=True))
    client.post("/cart/add", data={"csrf_token": csrf_d7, "product_id": "7", "quantity": "1"})

    real_transition = shop_services.transition

    def failing_transition(conn_arg, order_id, old_status, new_status):
        if old_status == "PAID" and new_status == "CONFIRMED":
            raise RuntimeError("Simulated mid-checkout failure")
        return real_transition(conn_arg, order_id, old_status, new_status)

    monkeypatch.setattr(shop_services, "transition", failing_transition)
    chk_mid = client.get("/checkout").get_data(as_text=True)
    csrf_mid = extract_csrf(chk_mid)
    tok_mid = re.search(r'name="checkout_token"\s+value="([^"]+)"', chk_mid).group(1)
    err_resp = client.post("/checkout", data={"csrf_token": csrf_mid, "checkout_token": tok_mid})
    assert err_resp.status_code == 500

    conn = database.get_connection(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) AS c FROM orders").fetchone()["c"] == 0
        assert conn.execute("SELECT credit FROM users WHERE email = ?", ("bob@secureshop.test",)).fetchone()["credit"] == 100000
        assert conn.execute("SELECT stock FROM products WHERE id = 7").fetchone()["stock"] == 30
    finally:
        conn.close()

    # Restore real transition and test double submit blocks duplicate order.
    monkeypatch.setattr(shop_services, "transition", real_transition)
    chk_ok = client.get("/checkout").get_data(as_text=True)
    csrf_ok = extract_csrf(chk_ok)
    tok_ok = re.search(r'name="checkout_token"\s+value="([^"]+)"', chk_ok).group(1)

    first = client.post("/checkout", data={"csrf_token": csrf_ok, "checkout_token": tok_ok})
    assert first.status_code == 302
    assert "/order-confirmation" in first.headers["Location"]

    second = client.post("/checkout", data={"csrf_token": csrf_ok, "checkout_token": tok_ok})
    assert second.status_code == 400

    conn = database.get_connection(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) AS c FROM orders").fetchone()["c"] == 1
        assert conn.execute("SELECT credit FROM users WHERE email = ?", ("bob@secureshop.test",)).fetchone()["credit"] == 62000
        assert conn.execute("SELECT stock FROM products WHERE id = 7").fetchone()["stock"] == 29
    finally:
        conn.close()


def test_idor_on_orders_and_cross_role_authorization(tmp_path, monkeypatch):
    """IDOR on orders returns 404; customer and cross-admin access to forbidden routes returns 403."""
    flask_app, alice, sent_emails, _db = setup_app(tmp_path, monkeypatch)
    bob = flask_app.test_client()
    cat_admin = flask_app.test_client()
    usr_admin = flask_app.test_client()

    # Alice places an order (order id 1).
    _login_user(alice, sent_emails, "user@secureshop.test", "User#Pass2026")
    d7 = alice.get("/product/7")
    alice.post("/cart/add", data={"csrf_token": extract_csrf(d7.get_data(as_text=True)), "product_id": "7", "quantity": "1"})
    chk_html = alice.get("/checkout").get_data(as_text=True)
    tok = re.search(r'name="checkout_token"\s+value="([^"]+)"', chk_html).group(1)
    alice.post("/checkout", data={"csrf_token": extract_csrf(chk_html), "checkout_token": tok})

    # Bob tries to view Alice's order -> must get 404 (not 200 or 403).
    _login_user(bob, sent_emails, "bob@secureshop.test", "Bob#Pass2026")
    assert bob.get("/orders/1").status_code == 404
    assert "Adjustable Laptop Stand" not in bob.get("/orders").get_data(as_text=True)

    # Customer (Bob) cannot access any admin routes (GET or POST).
    bob_csrf = extract_csrf(bob.get("/profile").get_data(as_text=True))
    for admin_get in ("/admin/users", "/admin/products", "/admin/products/new", "/admin/coupons", "/admin/coupons/new"):
        assert bob.get(admin_get).status_code == 403
    for admin_post in ("/admin/users/1/credit", "/admin/users/1/role", "/admin/products/new", "/admin/coupons/new"):
        assert bob.post(admin_post, data={"csrf_token": bob_csrf}).status_code == 403

    # catalog_admin cannot access user_admin routes, cart, checkout, or orders.
    _login_user(cat_admin, sent_emails, "catalog@secureshop.test", "Catalog#Pass2026")
    cat_csrf = extract_csrf(cat_admin.get("/admin/products").get_data(as_text=True))
    assert cat_admin.get("/admin/users").status_code == 403
    assert cat_admin.post("/admin/users/1/credit", data={"csrf_token": cat_csrf, "amount": "10"}).status_code == 403
    assert cat_admin.get("/cart").status_code == 403
    assert cat_admin.post("/cart/add", data={"csrf_token": cat_csrf, "product_id": "1", "quantity": "1"}).status_code == 403
    assert cat_admin.get("/checkout").status_code == 403
    assert cat_admin.get("/orders").status_code == 403

    # user_admin cannot access catalog_admin routes, cart, checkout, or orders; nor edit self.
    _login_user(usr_admin, sent_emails, "useradmin@secureshop.test", "UserAdmin#Pass2026")
    usr_csrf = extract_csrf(usr_admin.get("/admin/users").get_data(as_text=True))
    assert usr_admin.get("/admin/products").status_code == 403
    assert usr_admin.post("/admin/products/new", data={"csrf_token": usr_csrf}).status_code == 403
    assert usr_admin.get("/admin/coupons").status_code == 403
    assert usr_admin.get("/cart").status_code == 403
    assert usr_admin.get("/checkout").status_code == 403

    # Separation of duties: user_admin (id=4) cannot modify own role, credit, or active status.
    assert usr_admin.post("/admin/users/4/role", data={"csrf_token": usr_csrf, "role": "user"}).status_code == 403
    assert usr_admin.post("/admin/users/4/credit", data={"csrf_token": usr_csrf, "amount": "500"}).status_code == 403
    assert usr_admin.get("/admin/users/4/toggle").status_code == 403
    assert usr_admin.post("/admin/users/4/toggle", data={"csrf_token": usr_csrf}).status_code == 403


def test_stored_xss_escaped_headers_password_lockout_and_audit_sanitization(tmp_path, monkeypatch):
    """Stored XSS is Jinja-escaped, CSP/headers enforced, 5 failed passwords lock, audit omits secrets."""
    flask_app, admin_client, sent_emails, db_path = setup_app(tmp_path, monkeypatch)
    guest_client = flask_app.test_client()

    # Stored XSS payload in product name & description is escaped in catalogue and detail views.
    _login_user(admin_client, sent_emails, "catalog@secureshop.test", "Catalog#Pass2026")
    new_pg = admin_client.get("/admin/products/new")
    csrf_np = extract_csrf(new_pg.get_data(as_text=True))
    xss_payload = '<script>alert("xss")</script>'
    admin_client.post(
        "/admin/products/new",
        data={
            "csrf_token": csrf_np,
            "name": f"Test Gear {xss_payload}",
            "category": "Audio",
            "description": f"Clean gear <img src=x onerror=alert(1)> {xss_payload}",
            "price": "100.00",
            "stock": "5",
        },
    )

    cat_resp = guest_client.get("/")
    cat_html = cat_resp.get_data(as_text=True)
    assert xss_payload not in cat_html
    assert "&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;" in cat_html
    assert "<img src=x onerror=alert(1)>" not in cat_html

    # Security headers and no-store cache control on signed-in pages.
    assert cat_resp.headers["X-Content-Type-Options"] == "nosniff"
    assert cat_resp.headers["Referrer-Policy"] == "same-origin"
    assert "default-src 'self'" in cat_resp.headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in cat_resp.headers["Content-Security-Policy"]

    authed_resp = admin_client.get("/profile")
    assert authed_resp.headers["Cache-Control"] == "no-store"

    # Oversized payload (> 64 KB) returns friendly 413 page.
    huge_payload = {"csrf_token": extract_csrf(authed_resp.get_data(as_text=True)), "full_name": "A" * 70000}
    resp_413 = admin_client.post("/profile", data=huge_payload)
    assert resp_413.status_code == 413

    # 5 failed password attempts lock the account for 15 minutes with uniform error message.
    for _ in range(5):
        lp = guest_client.get("/login")
        csrf_l = extract_csrf(lp.get_data(as_text=True))
        bad = guest_client.post(
            "/login",
            data={"csrf_token": csrf_l, "email": "user@secureshop.test", "password": "Wrong#Password99"},
        )
        assert bad.status_code == 401
        assert "invalid email or password" in bad.get_data(as_text=True).lower()

    # Even with the right password, locked account returns the exact same message.
    lp_ok = guest_client.get("/login")
    locked_try = guest_client.post(
        "/login",
        data={
            "csrf_token": extract_csrf(lp_ok.get_data(as_text=True)),
            "email": "user@secureshop.test",
            "password": "User#Pass2026",
        },
    )
    assert locked_try.status_code == 401
    assert "invalid email or password" in locked_try.get_data(as_text=True).lower()

    # Audit log never stores passwords or tokens.
    conn = database.get_connection(db_path)
    try:
        rows = conn.execute("SELECT action, target FROM audit_log").fetchall()
        joined = " ".join(f"{r['action']} {r['target']}" for r in rows)
        assert "Wrong#Password99" not in joined
        assert "User#Pass2026" not in joined
        assert "Catalog#Pass2026" not in joined
    finally:
        conn.close()


def test_session_timeouts_empty_sessions_and_host_header_protection(tmp_path, monkeypatch):
    """Empty sessions create no DB rows; idle and absolute timeouts expire; Host header ignored."""
    _app, client, sent_emails, db_path = setup_app(tmp_path, monkeypatch)

    # 404 and static visits with empty session must NOT insert rows into sessions table.
    assert client.get("/missing-page").status_code == 404
    assert client.get("/static/style.css").status_code == 200
    conn = database.get_connection(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) AS c FROM sessions").fetchone()["c"] == 0
    finally:
        conn.close()

    # Spoofed Host header during registration does not poison confirmation link.
    reg_page = client.get("/register", base_url="http://evil.attacker.example")
    csrf = extract_csrf(reg_page.get_data(as_text=True))
    reg_resp = client.post(
        "/register",
        base_url="http://evil.attacker.example",
        data={
            "csrf_token": csrf,
            "full_name": "Host Test",
            "email": "hosttest@example.com",
            "password": "Host#Password2026",
            "confirm_password": "Host#Password2026",
        },
    )
    assert reg_resp.status_code == 302
    assert "http://127.0.0.1:5000/confirm-email/" in sent_emails[-1]["body"]
    assert "evil.attacker.example" not in sent_emails[-1]["body"]

    # Sign in as Alice and verify 30-minute idle timeout expires session on server.
    _login_user(client, sent_emails, "user@secureshop.test", "User#Pass2026")
    assert client.get("/profile").status_code == 200
    conn = database.get_connection(db_path)
    try:
        conn.execute("UPDATE sessions SET expires_at = 1")
    finally:
        conn.close()
    assert client.get("/profile", follow_redirects=False).status_code == 302

    # Sign in again and verify 8-hour absolute timeout expires session even if expires_at is future.
    _login_user(client, sent_emails, "user@secureshop.test", "User#Pass2026")
    assert client.get("/profile").status_code == 200
    conn = database.get_connection(db_path)
    try:
        conn.execute("UPDATE sessions SET created_at = 1, expires_at = 9999999999")
    finally:
        conn.close()
    assert client.get("/profile", follow_redirects=False).status_code == 302


def test_product_image_allowlist_guest_admin_redirect_and_dev_mode_2fa_hint(tmp_path, monkeypatch):
    """Product image allowlist blocks traversal, guests redirect from admin GETs, DEV_MODE gates 2FA hint."""
    flask_app, client, sent_emails, _db = setup_app(tmp_path, monkeypatch, {"DEV_MODE": False})

    # Guest GET on admin routes redirects to /login; guest POST is rejected with 403.
    for path in ("/admin/users", "/admin/products", "/admin/coupons"):
        resp = client.get(path, follow_redirects=False)
        assert resp.status_code == 302
        assert "/login" in resp.headers["Location"]
    assert client.post("/admin/users/1/credit").status_code == 403

    # In production mode (DEV_MODE=False), /2fa must not mention the server terminal.
    lp = client.get("/login")
    client.post(
        "/login",
        data={
            "csrf_token": extract_csrf(lp.get_data(as_text=True)),
            "email": "catalog@secureshop.test",
            "password": "Catalog#Pass2026",
        },
    )
    twofa_raw = client.get("/2fa").get_data(as_text=True)
    assert "terminal" not in twofa_raw.lower()

    # Complete catalog_admin 2FA and attempt path traversal in product image selection.
    otp = re.search(r"\b(\d{6})\b", sent_emails[-1]["body"]).group(1)
    client.post("/2fa", data={"csrf_token": extract_csrf(twofa_raw), "otp_code": otp})

    new_pg = client.get("/admin/products/new")
    bad_img = client.post(
        "/admin/products/new",
        data={
            "csrf_token": extract_csrf(new_pg.get_data(as_text=True)),
            "name": "Traversal Test Product",
            "category": "Audio",
            "description": "Valid description for allowlist test.",
            "price": "120.00",
            "stock": "5",
            "image": "../../app.py",
        },
    )
    assert bad_img.status_code == 400
    assert "not allowed" in bad_img.get_data(as_text=True).lower()
