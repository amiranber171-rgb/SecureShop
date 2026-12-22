"""Storefront catalogue, cart, coupons, newsletter, checkout, and customer order routes."""

import hmac
import secrets
import sqlite3

from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for

import security
import services

shop_bp = Blueprint("shop", __name__)


def _render_cart_page(status_code: int = 200):
    """Load live cart items and totals from DB and render the cart template."""
    conn = security.get_db()
    raw_cart = session.get("cart")
    items, subtotal, warnings = services.load_cart_details(conn, raw_cart)
    for warning in warnings:
        flash(warning, "warning")

    if isinstance(raw_cart, dict):
        valid_map = {str(item["product"]["id"]): item["quantity"] for item in items}
        if valid_map != raw_cart:
            if valid_map:
                session["cart"] = valid_map
            else:
                session.pop("cart", None)

    if g.user is not None:
        applied_ids = session.get("applied_coupons", [])
        valid_coupons, discount, total = services.calculate_totals(conn, g.user["id"], subtotal, applied_ids)
    else:
        valid_coupons, discount, total = [], 0, subtotal

    return (
        render_template(
            "cart.html",
            items=items,
            subtotal=subtotal,
            discount=discount,
            total=total,
            valid_coupons=valid_coupons,
        ),
        status_code,
    )


def _render_checkout_page(status_code: int = 200):
    """Compute checkout totals from DB, ensure a fresh checkout token, and render checkout."""
    conn = security.get_db()
    items, subtotal, warnings = services.load_cart_details(conn, session.get("cart"))
    if not items:
        flash("Your cart is empty.", "warning")
        return redirect(url_for("shop.cart_view"))
    if any(item["product"]["stock"] < item["quantity"] for item in items):
        for warning in warnings:
            flash(warning, "danger")
        return redirect(url_for("shop.cart_view"))

    applied_ids = session.get("applied_coupons", [])
    valid_coupons, discount, total = services.calculate_totals(conn, g.user["id"], subtotal, applied_ids)
    checkout_token = session.get("checkout_token") or security.generate_token()
    session["checkout_token"] = checkout_token

    return (
        render_template(
            "checkout.html",
            items=items,
            subtotal=subtotal,
            discount=discount,
            total=total,
            valid_coupons=valid_coupons,
            checkout_token=checkout_token,
            balance_after=g.user["credit"] - total,
        ),
        status_code,
    )


def _render_checkout_or_cart_error(message: str):
    """Flash checkout error and render checkout (if cart non-empty) or cart with 400."""
    flash(message, "danger")
    if session.get("cart"):
        session["checkout_token"] = security.generate_token()
        return _render_checkout_page(400)
    return _render_cart_page(400)


@shop_bp.route("/", methods=["GET"])
def catalogue():
    """List active products with search, category filter, and fixed-allowlist sorting."""
    raw_q = request.args.get("q", "")
    raw_category = request.args.get("category", "").strip()
    raw_sort = request.args.get("sort", "featured").strip()

    search = ""
    if raw_q:
        cleaned_q, err = security.validate_text(raw_q, "Search query", max_len=100, min_len=1)
        if err:
            flash(err, "warning")
        else:
            search = cleaned_q

    sort = raw_sort if raw_sort in services.SORT_QUERIES else "featured"
    conn = security.get_db()
    categories = services.list_active_categories(conn)
    selected_category = raw_category if raw_category in categories else ""
    products = services.search_products(conn, search=search, category=selected_category, sort=sort)
    return render_template(
        "catalogue.html",
        products=products,
        categories=categories,
        search=search,
        selected_category=selected_category,
        sort=sort,
    )


@shop_bp.route("/product/<int:product_id>", methods=["GET"])
def product_detail(product_id: int):
    """Show details and related products for an active item; inactive products return 404."""
    conn = security.get_db()
    product = conn.execute(
        "SELECT * FROM products WHERE id = ? AND is_active = 1",
        (product_id,),
    ).fetchone()
    if product is None:
        abort(404)
    related = services.get_related_products(conn, product["id"], product["category"], limit=3)
    return render_template("product_detail.html", product=product, related_products=related)


@shop_bp.route("/cart", methods=["GET"])
def cart_view():
    """Display cart contents using authoritative prices from the database."""
    return _render_cart_page(200)


@shop_bp.route("/cart/add", methods=["POST"])
def cart_add():
    """Validate product and quantity and store only {product_id: quantity} in session."""
    raw_pid = request.form.get("product_id", "")
    raw_qty = request.form.get("quantity", "")
    if not (raw_pid.isascii() and raw_pid.isdigit()):
        abort(400)

    product_id = int(raw_pid)
    conn = security.get_db()
    product = conn.execute("SELECT * FROM products WHERE id = ? AND is_active = 1", (product_id,)).fetchone()
    if product is None:
        abort(404)

    related = services.get_related_products(conn, product["id"], product["category"], limit=3)
    qty, err = security.validate_quantity(raw_qty, product["stock"])
    if err:
        flash(err, "danger")
        return render_template("product_detail.html", product=product, related_products=related), 400

    cart = dict(session.get("cart") or {})
    key = str(product_id)
    existing_qty = cart.get(key, 0) if isinstance(cart.get(key), int) else 0
    new_qty = existing_qty + qty
    if new_qty > security.MAX_QTY or new_qty > product["stock"]:
        flash(f"Cannot hold more than {min(security.MAX_QTY, product['stock'])} units of {product['name']}.", "danger")
        return render_template("product_detail.html", product=product, related_products=related), 400

    cart[key] = new_qty
    session["cart"] = cart
    flash(f"Added {qty} x {product['name']} to your cart.", "success")
    return redirect(url_for("shop.cart_view"))


@shop_bp.route("/cart/update", methods=["POST"])
def cart_update():
    """Update item quantity in session cart after validating stock and ASCII digits."""
    raw_pid = request.form.get("product_id", "")
    raw_qty = request.form.get("quantity", "")
    if not (raw_pid.isascii() and raw_pid.isdigit()):
        abort(400)

    product_id = int(raw_pid)
    product = security.get_db().execute("SELECT * FROM products WHERE id = ? AND is_active = 1", (product_id,)).fetchone()
    if product is None:
        abort(404)

    qty, err = security.validate_quantity(raw_qty, product["stock"])
    if err:
        flash(err, "danger")
        return _render_cart_page(400)

    cart = dict(session.get("cart") or {})
    cart[str(product_id)] = qty
    session["cart"] = cart
    flash(f"Updated {product['name']} quantity to {qty}.", "success")
    return redirect(url_for("shop.cart_view"))


@shop_bp.route("/cart/remove", methods=["POST"])
def cart_remove():
    """Remove a product from the session cart."""
    raw_pid = request.form.get("product_id", "")
    if not (raw_pid.isascii() and raw_pid.isdigit()):
        abort(400)
    cart = dict(session.get("cart") or {})
    cart.pop(str(int(raw_pid)), None)
    if cart:
        session["cart"] = cart
    else:
        session.pop("cart", None)
    flash("Item removed from cart.", "info")
    return redirect(url_for("shop.cart_view"))


@shop_bp.route("/coupons/apply", methods=["POST"])
def apply_coupon():
    """Validate and store up to 2 unique coupon IDs in the session."""
    raw_code = request.form.get("coupon_code", "")
    source = request.form.get("source", "cart")
    applied_ids = list(session.get("applied_coupons") or [])

    coupon, err = services.validate_coupon_code(security.get_db(), raw_code, g.user["id"], applied_ids)
    if err:
        flash(err, "danger")
        return _render_checkout_page(400) if source == "checkout" else _render_cart_page(400)

    applied_ids.append(coupon["id"])
    session["applied_coupons"] = list(dict.fromkeys(applied_ids))
    flash(f"Coupon {coupon['code']} applied.", "success")
    target = "shop.checkout" if source == "checkout" else "shop.cart_view"
    return redirect(url_for(target))


@shop_bp.route("/coupons/remove", methods=["POST"])
def remove_coupon():
    """Remove an applied coupon ID from the current session."""
    raw_cid = request.form.get("coupon_id", "")
    source = request.form.get("source", "cart")
    if raw_cid.isascii() and raw_cid.isdigit():
        cid = int(raw_cid)
        applied = [item for item in (session.get("applied_coupons") or []) if item != cid]
        if applied:
            session["applied_coupons"] = applied
        else:
            session.pop("applied_coupons", None)
    flash("Coupon removed.", "info")
    target = "shop.checkout" if source == "checkout" else "shop.cart_view"
    return redirect(url_for(target))


@shop_bp.route("/newsletter", methods=["POST"])
def newsletter_subscribe():
    """Subscribe a signed-in user once with their account email and issue a personal 10% coupon."""
    raw_email = request.form.get("email", "")
    email, err = security.validate_email(raw_email)
    if err or email != g.user["email"].lower():
        flash("Please enter your signed-in account email address.", "danger")
        return redirect(url_for("shop.catalogue"))

    conn = security.get_db()
    conn.execute("BEGIN IMMEDIATE")
    try:
        exists = conn.execute("SELECT 1 FROM newsletter WHERE user_id = ?", (g.user["id"],)).fetchone()
        if exists is not None:
            conn.execute("ROLLBACK")
            flash("You are already subscribed to the newsletter.", "info")
            return redirect(url_for("shop.catalogue"))

        code = f"NEWS-{secrets.token_hex(4).upper()}"
        conn.execute("INSERT INTO newsletter (user_id) VALUES (?)", (g.user["id"],))
        conn.execute(
            "INSERT INTO coupons (code, type, value, owner_user_id, is_active) VALUES (?, 'percent', 10, ?, 1)",
            (code, g.user["id"]),
        )
        security.log_audit(conn, g.user["id"], "newsletter_subscribed", f"user:{g.user['id']}")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise

    flash(f"Subscribed! Your personal 10% coupon code is {code}.", "success")
    return redirect(url_for("shop.catalogue"))


@shop_bp.route("/checkout", methods=["GET", "POST"])
def checkout():
    """Display authoritative order totals and atomically commit payment and stock changes."""
    if request.method == "GET":
        session["checkout_token"] = security.generate_token()
        return _render_checkout_page(200)

    submitted_token = request.form.get("checkout_token", "")
    expected_token = session.pop("checkout_token", None)
    if not expected_token or not submitted_token or not hmac.compare_digest(str(expected_token), str(submitted_token)):
        return _render_checkout_or_cart_error("This checkout session expired or was already submitted.")

    try:
        order_id = services.place_order(
            conn=security.get_db(),
            user_id=g.user["id"],
            cart_dict=session.get("cart") or {},
            applied_ids=session.get("applied_coupons") or [],
            checkout_token=expected_token,
            ip=request.remote_addr or "unknown",
        )
    except (services.CheckoutError, sqlite3.IntegrityError) as exc:
        msg = "This order was already submitted." if isinstance(exc, sqlite3.IntegrityError) else str(exc)
        return _render_checkout_or_cart_error(msg)

    session.pop("cart", None)
    session.pop("applied_coupons", None)
    session["last_order_id"] = order_id
    return redirect(url_for("shop.order_confirmation"))


@shop_bp.route("/order-confirmation", methods=["GET"])
def order_confirmation():
    """Render confirmation only for the session's confirmed order belonging to the current user."""
    last_order_id = session.get("last_order_id")
    if not isinstance(last_order_id, int):
        return redirect(url_for("shop.cart_view"))

    conn = security.get_db()
    order = conn.execute(
        "SELECT * FROM orders WHERE id = ? AND user_id = ? AND status = 'CONFIRMED'",
        (last_order_id, g.user["id"]),
    ).fetchone()
    if order is None:
        return redirect(url_for("shop.cart_view"))

    order_items = conn.execute(
        "SELECT * FROM order_items WHERE order_id = ? ORDER BY id ASC",
        (order["id"],),
    ).fetchall()
    return render_template("order_confirmation.html", order=order, order_items=order_items)


@shop_bp.route("/orders", methods=["GET"])
def orders_list():
    """List only the signed-in customer's orders."""
    # Blocks IDOR: strictly filter orders by g.user['id'].
    orders = security.get_db().execute(
        "SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC, id DESC",
        (g.user["id"],),
    ).fetchall()
    return render_template("orders.html", orders=orders)


@shop_bp.route("/orders/<int:order_id>", methods=["GET"])
def order_detail(order_id: int):
    """Show a single order only if owned by the signed-in user; otherwise 404."""
    conn = security.get_db()
    # Blocks IDOR: query requires both order_id and owner user_id, returning 404 on mismatch.
    order = conn.execute(
        "SELECT * FROM orders WHERE id = ? AND user_id = ?",
        (order_id, g.user["id"]),
    ).fetchone()
    if order is None:
        abort(404)
    items = conn.execute(
        "SELECT * FROM order_items WHERE order_id = ? ORDER BY id ASC",
        (order["id"],),
    ).fetchall()
    return render_template("order_detail.html", order=order, items=items)
