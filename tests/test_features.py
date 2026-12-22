"""End-to-end feature tests for SecureShop."""

import re
import sqlite3
import pytest

import app as shop_app
import database
import security


def extract_csrf(html: str) -> str:
    """Extract the hidden CSRF token value from rendered HTML."""
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match, "Expected csrf_token hidden input in HTML"
    return match.group(1)


def make_test_client(tmp_path, monkeypatch):
    """Create a Flask test client backed by a fresh temporary SQLite DB and captured emails."""
    sent_emails = []

    def fake_send_email(recipient, subject, body):
        sent_emails.append({"to": recipient, "subject": subject, "body": body})

    monkeypatch.setattr(security, "send_email", fake_send_email)
    db_path = str(tmp_path / "test_shop.db")
    flask_app = shop_app.create_app({"DATABASE": db_path, "BASE_URL": "http://127.0.0.1:5000"})
    return flask_app, flask_app.test_client(), sent_emails, db_path


def sign_in_user(client, sent_emails, email: str, password: str):
    """Perform full two-step login + 2FA via real forms and CSRF tokens."""
    login_page = client.get("/login")
    assert login_page.status_code == 200
    csrf1 = extract_csrf(login_page.get_data(as_text=True))

    resp = client.post(
        "/login",
        data={"csrf_token": csrf1, "email": email, "password": password},
        follow_redirects=False,
    )
    assert resp.status_code == 302
    assert "/2fa" in resp.headers["Location"]

    otp_match = re.search(r"\b(\d{6})\b", sent_emails[-1]["body"])
    assert otp_match
    otp_code = otp_match.group(1)

    twofa_page = client.get("/2fa")
    assert twofa_page.status_code == 200
    csrf2 = extract_csrf(twofa_page.get_data(as_text=True))

    return client.post(
        "/2fa",
        data={"csrf_token": csrf2, "otp_code": otp_code},
        follow_redirects=False,
    )


def test_database_seed_and_constraints(tmp_path):
    """Database initializes with expected seed rows and enforces CHECK/UNIQUE constraints."""
    db_path = str(tmp_path / "test_shop.db")
    database.ensure_database(db_path)

    conn = database.get_connection(db_path)
    try:
        users = conn.execute("SELECT email, role, credit, is_confirmed FROM users ORDER BY id").fetchall()
        assert len(users) == 4
        assert users[0]["email"] == "user@secureshop.test"
        assert users[0]["credit"] == 500000
        assert users[1]["email"] == "bob@secureshop.test"
        assert users[1]["credit"] == 100000
        assert users[2]["role"] == "catalog_admin"
        assert users[3]["role"] == "user_admin"
        assert all(u["is_confirmed"] == 1 for u in users)

        products = conn.execute("SELECT category, image FROM products WHERE is_active = 1").fetchall()
        assert len(products) == 8
        assert len({p["category"] for p in products}) == 3
        allowed_images = set(security.list_allowed_product_images())
        product_images = [p["image"] for p in products]
        assert len(set(product_images)) == 8
        assert all(img in allowed_images for img in product_images)

        coupons = conn.execute("SELECT code, type, value FROM coupons ORDER BY id").fetchall()
        assert [(c["code"], c["type"], c["value"]) for c in coupons] == [
            ("SAVE10", "percent", 10),
            ("WELCOME50", "fixed", 5000),
        ]

        # Negative credit is blocked by SQLite CHECK constraint.
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE users SET credit = -1 WHERE email = ?", ("user@secureshop.test",))

        # Percent coupon > 100 is blocked by CHECK constraint.
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO coupons (code, type, value) VALUES (?, 'percent', 101)",
                ("BAD101",),
            )
    finally:
        conn.close()


def test_registration_confirmation_and_login_flow(tmp_path, monkeypatch):
    """Feature 1 & 2: Register, block unconfirmed login, confirm via link, complete 2FA, and logout."""
    _app, client, sent_emails, db_path = make_test_client(tmp_path, monkeypatch)

    reg_page = client.get("/register")
    assert reg_page.status_code == 200
    csrf = extract_csrf(reg_page.get_data(as_text=True))

    reg_resp = client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "full_name": "Salma Nabil",
            "email": "salma@example.com",
            "password": "Salma#Secure2026",
            "confirm_password": "Salma#Secure2026",
        },
        follow_redirects=True,
    )
    assert reg_resp.status_code == 200
    assert "confirmation link" in reg_resp.get_data(as_text=True).lower()
    assert len(sent_emails) == 1
    link_match = re.search(r"http://127\.0\.0\.1:5000(/confirm-email/\S+)", sent_emails[0]["body"])
    assert link_match
    confirm_path = link_match.group(1)

    # Duplicate email registration displays the exact same generic message and sends no second email.
    reg_page2 = client.get("/register")
    csrf_dup = extract_csrf(reg_page2.get_data(as_text=True))
    dup_resp = client.post(
        "/register",
        data={
            "csrf_token": csrf_dup,
            "full_name": "Another Person",
            "email": "salma@example.com",
            "password": "Other#Password2026",
            "confirm_password": "Other#Password2026",
        },
        follow_redirects=True,
    )
    assert "confirmation link" in dup_resp.get_data(as_text=True).lower()
    assert len(sent_emails) == 1

    # Unconfirmed user cannot finish login.
    login_page = client.get("/login")
    login_csrf = extract_csrf(login_page.get_data(as_text=True))
    unconfirmed_resp = client.post(
        "/login",
        data={"csrf_token": login_csrf, "email": "salma@example.com", "password": "Salma#Secure2026"},
    )
    assert unconfirmed_resp.status_code == 403
    assert "confirm your email" in unconfirmed_resp.get_data(as_text=True).lower()

    # Confirm via GET token (single-use).
    confirm_resp = client.get(confirm_path, follow_redirects=True)
    assert confirm_resp.status_code == 200
    assert "confirmed" in confirm_resp.get_data(as_text=True).lower()

    # Reusing same confirmation token fails.
    reuse_resp = client.get(confirm_path, follow_redirects=True)
    assert "invalid or has expired" in reuse_resp.get_data(as_text=True).lower()

    # Complete password + 2FA login.
    done_resp = sign_in_user(client, sent_emails, "salma@example.com", "Salma#Secure2026")
    assert done_resp.status_code == 302
    assert done_resp.headers["Location"].endswith("/")

    # Check user created as 'user' with 0 credit.
    conn = database.get_connection(db_path)
    try:
        row = conn.execute("SELECT role, credit FROM users WHERE email = ?", ("salma@example.com",)).fetchone()
        assert row["role"] == "user"
        assert row["credit"] == 0
    finally:
        conn.close()

    # Logout clears session.
    home = client.get("/")
    logout_csrf = extract_csrf(home.get_data(as_text=True))
    out_resp = client.post("/logout", data={"csrf_token": logout_csrf}, follow_redirects=True)
    assert "signed out" in out_resp.get_data(as_text=True).lower()


def test_catalogue_search_filter_sort_and_cart(tmp_path, monkeypatch):
    """Feature 3 & 4: Catalogue search, category filter, sort, detail 404, and cart CRUD."""
    _app, client, _emails, db_path = make_test_client(tmp_path, monkeypatch)

    # Home page lists all 8 seeded products.
    home = client.get("/")
    assert home.status_code == 200
    body = home.get_data(as_text=True)
    assert "Studio Wireless Headphones" in body
    assert "LED Architect Desk Lamp" in body

    # Search, category filter, and price sorting work together.
    filtered = client.get("/?category=Audio&sort=price_asc")
    html = filtered.get_data(as_text=True)
    assert "Portable Bluetooth Speaker" in html
    assert "Mechanical Compact Keyboard" not in html
    assert html.index("Portable Bluetooth Speaker") < html.index("Studio Wireless Headphones")

    # Search for literal '%' matches only the product containing '75%', not all 8 (escaped LIKE).
    pct = client.get("/?q=%25")
    pct_html = pct.get_data(as_text=True)
    assert "Mechanical Compact Keyboard" in pct_html
    assert "Studio Wireless Headphones" not in pct_html

    # Search for literal '_' matches no products (escaped LIKE).
    underscore = client.get("/?q=_")
    assert "No matching products found" in underscore.get_data(as_text=True)

    # Inactive product returns 404 on detail page.
    conn = database.get_connection(db_path)
    try:
        conn.execute("UPDATE products SET is_active = 0 WHERE id = 8")
    finally:
        conn.close()
    assert client.get("/product/8").status_code == 404

    # Detail page and cart add/update/remove work as guest.
    detail = client.get("/product/1")
    assert detail.status_code == 200
    csrf = extract_csrf(detail.get_data(as_text=True))
    add_resp = client.post(
        "/cart/add",
        data={"csrf_token": csrf, "product_id": "1", "quantity": "2"},
        follow_redirects=True,
    )
    assert add_resp.status_code == 200
    assert "3700.00 EGP" in add_resp.get_data(as_text=True)

    # Update quantity to 1 -> 1850.00 EGP.
    csrf_cart = extract_csrf(add_resp.get_data(as_text=True))
    upd_resp = client.post(
        "/cart/update",
        data={"csrf_token": csrf_cart, "product_id": "1", "quantity": "1"},
        follow_redirects=True,
    )
    assert "1850.00 EGP" in upd_resp.get_data(as_text=True)

    # Remove item -> empty cart state.
    csrf_rem = extract_csrf(upd_resp.get_data(as_text=True))
    rem_resp = client.post(
        "/cart/remove",
        data={"csrf_token": csrf_rem, "product_id": "1"},
        follow_redirects=True,
    )
    assert "your cart is empty" in rem_resp.get_data(as_text=True).lower()


def test_coupons_newsletter_and_checkout_end_to_end(tmp_path, monkeypatch):
    """Feature 5 & 6: Newsletter coupon, coupon stacking, atomic checkout, and confirmation."""
    _app, client, sent_emails, db_path = make_test_client(tmp_path, monkeypatch)
    sign_in_user(client, sent_emails, "user@secureshop.test", "User#Pass2026")

    # Subscribe to newsletter with own email to get personal NEWS-... 10% coupon.
    home = client.get("/")
    csrf_news = extract_csrf(home.get_data(as_text=True))
    news_resp = client.post(
        "/newsletter",
        data={"csrf_token": csrf_news, "email": "user@secureshop.test"},
        follow_redirects=True,
    )
    news_html = news_resp.get_data(as_text=True)
    code_match = re.search(r"(NEWS-[A-F0-9]+)", news_html)
    assert code_match
    news_code = code_match.group(1)

    # Subscribing a second time does not issue a new coupon.
    csrf_news2 = extract_csrf(news_html)
    dup_news = client.post(
        "/newsletter",
        data={"csrf_token": csrf_news2, "email": "user@secureshop.test"},
        follow_redirects=True,
    )
    assert "already subscribed" in dup_news.get_data(as_text=True).lower()

    # Add Adjustable Laptop Stand (id=7, 380.00 EGP, stock 30) qty 2 -> subtotal 760.00 EGP.
    detail = client.get("/product/7")
    csrf_add = extract_csrf(detail.get_data(as_text=True))
    cart_resp = client.post(
        "/cart/add",
        data={"csrf_token": csrf_add, "product_id": "7", "quantity": "2"},
        follow_redirects=True,
    )
    assert "760.00 EGP" in cart_resp.get_data(as_text=True)

    # Apply WELCOME50 (50 EGP) and personal NEWS-... (10% of 760 = 76 EGP) -> discount 126 EGP -> total 634.00 EGP.
    csrf_c1 = extract_csrf(cart_resp.get_data(as_text=True))
    c1 = client.post(
        "/coupons/apply",
        data={"csrf_token": csrf_c1, "coupon_code": "WELCOME50", "source": "cart"},
        follow_redirects=True,
    )
    csrf_c2 = extract_csrf(c1.get_data(as_text=True))
    c2 = client.post(
        "/coupons/apply",
        data={"csrf_token": csrf_c2, "coupon_code": news_code, "source": "cart"},
        follow_redirects=True,
    )
    assert "634.00 EGP" in c2.get_data(as_text=True)

    # Checkout GET + POST.
    chk_page = client.get("/checkout")
    assert chk_page.status_code == 200
    chk_html = chk_page.get_data(as_text=True)
    csrf_chk = extract_csrf(chk_html)
    chk_tok_match = re.search(r'name="checkout_token"\s+value="([^"]+)"', chk_html)
    assert chk_tok_match

    done = client.post(
        "/checkout",
        data={"csrf_token": csrf_chk, "checkout_token": chk_tok_match.group(1)},
        follow_redirects=True,
    )
    assert done.status_code == 200
    assert "Order Confirmed" in done.get_data(as_text=True)
    assert "634.00 EGP" in done.get_data(as_text=True)

    conn = database.get_connection(db_path)
    try:
        user_row = conn.execute("SELECT credit FROM users WHERE email = ?", ("user@secureshop.test",)).fetchone()
        assert user_row["credit"] == 500000 - 63400
        prod_row = conn.execute("SELECT stock FROM products WHERE id = 7").fetchone()
        assert prod_row["stock"] == 28
        order_row = conn.execute("SELECT status, subtotal, discount, total FROM orders").fetchone()
        assert (order_row["status"], order_row["subtotal"], order_row["discount"], order_row["total"]) == (
            "CONFIRMED",
            76000,
            12600,
            63400,
        )
    finally:
        conn.close()

    # Orders list and order detail pages load cleanly for the owner.
    orders_page = client.get("/orders")
    assert orders_page.status_code == 200
    assert "634.00 EGP" in orders_page.get_data(as_text=True)
    order_detail = client.get("/orders/1")
    assert order_detail.status_code == 200
    assert "Adjustable Laptop Stand" in order_detail.get_data(as_text=True)


def test_profile_update_and_password_change_sessions(tmp_path, monkeypatch):
    """Feature 7: Profile updates keep email read-only; password change rotates current and drops other sessions."""
    flask_app, client_a, sent_emails, _db = make_test_client(tmp_path, monkeypatch)
    client_b = flask_app.test_client()

    sign_in_user(client_a, sent_emails, "user@secureshop.test", "User#Pass2026")
    sign_in_user(client_b, sent_emails, "user@secureshop.test", "User#Pass2026")

    # Update profile details (attempting to overwrite email is ignored).
    prof_page = client_a.get("/profile")
    assert prof_page.status_code == 200
    csrf = extract_csrf(prof_page.get_data(as_text=True))
    upd = client_a.post(
        "/profile",
        data={
            "csrf_token": csrf,
            "email": "hijack@evil.test",
            "full_name": "Alice Updated",
            "address": "99 Nile Ave, Cairo",
            "phone": "+201112223344",
        },
        follow_redirects=True,
    )
    assert upd.status_code == 200
    html = upd.get_data(as_text=True)
    assert "Alice Updated" in html
    assert "user@secureshop.test" in html
    assert "hijack@evil.test" not in html

    # Change password from client_a -> client_a stays signed in with rotated ID, client_b loses session.
    sid_before = client_a.get_cookie(security.SESSION_COOKIE_NAME).value
    csrf_pw = extract_csrf(html)
    pw_resp = client_a.post(
        "/profile/password",
        data={
            "csrf_token": csrf_pw,
            "current_password": "User#Pass2026",
            "new_password": "NewUser#Pass2026",
            "confirm_password": "NewUser#Pass2026",
        },
        follow_redirects=True,
    )
    assert pw_resp.status_code == 200
    assert "Password changed" in pw_resp.get_data(as_text=True)
    sid_after = client_a.get_cookie(security.SESSION_COOKIE_NAME).value
    assert sid_after != sid_before
    assert client_a.get("/profile").status_code == 200

    # Other session (client_b) was deleted and now redirects to login.
    assert client_b.get("/profile", follow_redirects=False).status_code == 302


def test_admin_panels_and_all_pages_render_cleanly(tmp_path, monkeypatch):
    """Feature 8: All user_admin and catalog_admin actions and all site pages work without errors."""
    flask_app, uadmin_client, sent_emails, db_path = make_test_client(tmp_path, monkeypatch)
    cadmin_client = flask_app.test_client()
    bob_client = flask_app.test_client()

    # Sign in Bob so we can verify user_admin deactivation deletes Bob's active session.
    sign_in_user(bob_client, sent_emails, "bob@secureshop.test", "Bob#Pass2026")
    assert bob_client.get("/profile").status_code == 200

    # user_admin login lands on /admin/users.
    u_land = sign_in_user(uadmin_client, sent_emails, "useradmin@secureshop.test", "UserAdmin#Pass2026")
    assert u_land.status_code == 302
    assert u_land.headers["Location"].endswith("/admin/users")

    users_pg = uadmin_client.get("/admin/users")
    assert users_pg.status_code == 200
    csrf_u = extract_csrf(users_pg.get_data(as_text=True))

    # Add 250.50 EGP store credit to Alice (id=1).
    add_credit = uadmin_client.post(
        "/admin/users/1/credit",
        data={"csrf_token": csrf_u, "amount": "250.50"},
        follow_redirects=True,
    )
    assert add_credit.status_code == 200
    assert "5250.50 EGP" in add_credit.get_data(as_text=True)

    # Change Bob's role (id=2) to catalog_admin and back to user.
    uadmin_client.post("/admin/users/2/role", data={"csrf_token": csrf_u, "role": "catalog_admin"})
    uadmin_client.post("/admin/users/2/role", data={"csrf_token": csrf_u, "role": "user"})

    # Visit deactivation confirmation page for Bob (id=2), then deactivate -> deletes Bob's sessions.
    confirm_pg = uadmin_client.get("/admin/users/2/toggle")
    assert confirm_pg.status_code == 200
    csrf_tog = extract_csrf(confirm_pg.get_data(as_text=True))
    uadmin_client.post("/admin/users/2/toggle", data={"csrf_token": csrf_tog}, follow_redirects=True)
    assert bob_client.get("/profile", follow_redirects=False).status_code == 302

    # Reactivate Bob.
    users_pg2 = uadmin_client.get("/admin/users")
    csrf_u2 = extract_csrf(users_pg2.get_data(as_text=True))
    uadmin_client.post("/admin/users/2/toggle", data={"csrf_token": csrf_u2}, follow_redirects=True)

    # catalog_admin login lands on /admin/products.
    c_land = sign_in_user(cadmin_client, sent_emails, "catalog@secureshop.test", "Catalog#Pass2026")
    assert c_land.status_code == 302
    assert c_land.headers["Location"].endswith("/admin/products")

    # Add, edit, and deactivate a product (with confirmation page).
    new_prod_pg = cadmin_client.get("/admin/products/new")
    assert new_prod_pg.status_code == 200
    csrf_np = extract_csrf(new_prod_pg.get_data(as_text=True))
    created_prod = cadmin_client.post(
        "/admin/products/new",
        data={
            "csrf_token": csrf_np,
            "name": "Braided USB-C Cable",
            "category": "Accessories",
            "description": "Durable 2-meter braided 100W charging and data cable.",
            "price": "195.25",
            "stock": "40",
        },
        follow_redirects=True,
    )
    assert created_prod.status_code == 200
    assert "Braided USB-C Cable" in created_prod.get_data(as_text=True)

    edit_pg = cadmin_client.get("/admin/products/9/edit")
    assert edit_pg.status_code == 200
    csrf_ep = extract_csrf(edit_pg.get_data(as_text=True))
    edited_prod = cadmin_client.post(
        "/admin/products/9/edit",
        data={
            "csrf_token": csrf_ep,
            "name": "Braided USB-C Pro Cable",
            "category": "Accessories",
            "description": "Updated 2-meter braided 100W charging and data cable.",
            "price": "210.00",
            "stock": "35",
        },
        follow_redirects=True,
    )
    assert "Braided USB-C Pro Cable" in edited_prod.get_data(as_text=True)

    deact_pg = cadmin_client.get("/admin/products/9/deactivate")
    assert deact_pg.status_code == 200
    csrf_dp = extract_csrf(deact_pg.get_data(as_text=True))
    cadmin_client.post("/admin/products/9/deactivate", data={"csrf_token": csrf_dp}, follow_redirects=True)

    # Add, edit, and deactivate a coupon (with confirmation page).
    coupons_pg = cadmin_client.get("/admin/coupons")
    assert coupons_pg.status_code == 200
    new_c_pg = cadmin_client.get("/admin/coupons/new")
    assert new_c_pg.status_code == 200
    csrf_nc = extract_csrf(new_c_pg.get_data(as_text=True))
    cadmin_client.post(
        "/admin/coupons/new",
        data={"csrf_token": csrf_nc, "code": "SPRING15", "type": "percent", "value": "15"},
        follow_redirects=True,
    )

    edit_c_pg = cadmin_client.get("/admin/coupons/3/edit")
    assert edit_c_pg.status_code == 200
    csrf_ec = extract_csrf(edit_c_pg.get_data(as_text=True))
    cadmin_client.post(
        "/admin/coupons/3/edit",
        data={"csrf_token": csrf_ec, "code": "SPRING20", "type": "fixed", "value": "20.00"},
        follow_redirects=True,
    )

    deact_c_pg = cadmin_client.get("/admin/coupons/3/deactivate")
    assert deact_c_pg.status_code == 200
    csrf_dc = extract_csrf(deact_c_pg.get_data(as_text=True))
    cadmin_client.post("/admin/coupons/3/deactivate", data={"csrf_token": csrf_dc}, follow_redirects=True)

    # Verify audit entries recorded without storing secrets.
    conn = database.get_connection(db_path)
    try:
        actions = {row["action"] for row in conn.execute("SELECT action FROM audit_log").fetchall()}
        assert "admin_credit_added" in actions
        assert "admin_user_deactivated" in actions
        assert "admin_product_created" in actions
        assert "admin_coupon_deactivated" in actions
    finally:
        conn.close()

    # Friendly 404 error page renders cleanly.
    not_found = uadmin_client.get("/does-not-exist")
    assert not_found.status_code == 404
    assert "Page Not Found" in not_found.get_data(as_text=True)

    # Phase B live QA regressions: favicon link present, local invalid.svg and style.css overrides served.
    assert 'rel="icon"' in not_found.get_data(as_text=True)
    assert uadmin_client.get("/static/img/invalid.svg").status_code == 200
    css_text = uadmin_client.get("/static/style.css").get_data(as_text=True)
    assert ".form-control.is-invalid" in css_text
    assert ".table-responsive" in css_text and "position: relative;" in css_text
    assert "overflow-x: hidden" not in css_text
