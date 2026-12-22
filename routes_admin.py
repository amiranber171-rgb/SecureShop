"""Admin panel routes for user_admin and catalog_admin roles."""

from decimal import Decimal
import re

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

import security
import services

admin_bp = Blueprint("admin", __name__)


def _read_product_form(form) -> dict:
    """Extract only allowlisted product fields from a submitted form."""
    return {
        "name": form.get("name", ""),
        "category": form.get("category", ""),
        "description": form.get("description", ""),
        "price": form.get("price", ""),
        "stock": form.get("stock", ""),
        "image": form.get("image", ""),
    }


def _parse_product_form(form_data: dict) -> tuple[dict | None, dict]:
    """Validate product create/edit fields using Decimal for money and image allowlist."""
    errors = {}
    name, err = security.validate_text(form_data.get("name", ""), "Product name", max_len=120, min_len=2)
    if err:
        errors["name"] = err
    category, err = security.validate_text(form_data.get("category", ""), "Category", max_len=50, min_len=2)
    if err:
        errors["category"] = err
    description, err = security.validate_text(form_data.get("description", ""), "Description", max_len=1000, min_len=5)
    if err:
        errors["description"] = err
    price_piasters, err = security.parse_money_to_piasters(form_data.get("price", ""), max_egp=Decimal("1000000"))
    if err:
        errors["price"] = err
    image_name, err = security.validate_product_image(form_data.get("image", ""))
    if err:
        errors["image"] = err

    raw_stock = form_data.get("stock", "").strip()
    stock = None
    if not raw_stock or not (raw_stock.isascii() and raw_stock.isdigit()) or int(raw_stock) > 99999:
        errors["stock"] = "Stock must be a whole number from 0 to 99999."
    else:
        stock = int(raw_stock)

    if errors:
        return None, errors
    return {"name": name, "category": category, "description": description, "price": price_piasters, "stock": stock, "image": image_name}, {}


def _read_coupon_form(form) -> dict:
    """Extract only allowlisted coupon fields from a submitted form."""
    return {
        "code": form.get("code", ""),
        "type": form.get("type", ""),
        "value": form.get("value", ""),
    }


def _parse_coupon_form(form_data: dict) -> tuple[dict | None, dict]:
    """Validate coupon create/edit fields."""
    errors = {}
    raw_code = form_data.get("code", "").strip().upper()
    if not raw_code or not (3 <= len(raw_code) <= 32) or not re.match(r"^[A-Z0-9_-]+$", raw_code):
        errors["code"] = "Coupon code must be 3 to 32 alphanumeric, hyphen, or underscore characters."

    coupon_type = form_data.get("type", "").strip()
    if coupon_type not in ("percent", "fixed"):
        errors["type"] = "Select either percent or fixed."

    raw_value = form_data.get("value", "").strip()
    parsed_value = None
    if coupon_type == "percent":
        if not raw_value or not (raw_value.isascii() and raw_value.isdigit()) or not (1 <= int(raw_value) <= 100):
            errors["value"] = "Percent discount must be a whole number between 1 and 100."
        else:
            parsed_value = int(raw_value)
    elif coupon_type == "fixed":
        parsed_value, err = security.parse_money_to_piasters(raw_value, max_egp=Decimal("100000"))
        if err:
            errors["value"] = err

    if errors:
        return None, errors
    return {"code": raw_code, "type": coupon_type, "value": parsed_value}, {}


def _render_admin_users(status_code: int = 200):
    """Query users and store-wide overview metrics for the user_admin console."""
    conn = security.get_db()
    users = conn.execute(
        "SELECT id, email, full_name, role, credit, is_active, is_confirmed FROM users ORDER BY id ASC"
    ).fetchall()
    stats = services.get_admin_overview_stats(conn)
    return render_template("admin/users.html", users=users, stats=stats), status_code


@admin_bp.route("/admin/users", methods=["GET"])
def admin_users():
    """List all user accounts for user_admin."""
    return _render_admin_users(200)


@admin_bp.route("/admin/users/<int:user_id>/role", methods=["POST"])
def admin_user_role(user_id: int):
    """Change another user's role while enforcing separation of duties."""
    conn = security.get_db()
    target = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        abort(404)
    if not security.may_modify_user(g.user, target):
        abort(403)

    new_role = request.form.get("role", "").strip()
    if new_role not in ("user", "catalog_admin", "user_admin"):
        flash("Invalid role selected.", "danger")
        return _render_admin_users(400)

    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, target["id"]))
        security.log_audit(conn, g.user["id"], "admin_role_changed", f"user:{target['id']}:{new_role}")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    flash(f"Updated role for {target['email']} to {new_role}.", "success")
    return redirect(url_for("admin.admin_users"))


@admin_bp.route("/admin/users/<int:user_id>/credit", methods=["POST"])
def admin_user_credit(user_id: int):
    """Add positive store credit (up to 10000 EGP) to another user account."""
    conn = security.get_db()
    target = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        abort(404)
    if not security.may_modify_user(g.user, target):
        abort(403)

    piasters, err = security.parse_money_to_piasters(request.form.get("amount", ""), max_egp=Decimal("10000"))
    if err:
        flash(err, "danger")
        return _render_admin_users(400)

    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("UPDATE users SET credit = credit + ? WHERE id = ?", (piasters, target["id"]))
        security.log_audit(conn, g.user["id"], "admin_credit_added", f"user:{target['id']}+{piasters}p")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    flash(f"Added {security.format_egp(piasters)} to {target['email']}.", "success")
    return redirect(url_for("admin.admin_users"))


@admin_bp.route("/admin/users/<int:user_id>/toggle", methods=["GET", "POST"])
def admin_user_toggle(user_id: int):
    """Confirm and toggle another user's active status, deleting sessions on deactivation."""
    conn = security.get_db()
    target = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        abort(404)
    if not security.may_modify_user(g.user, target):
        abort(403)

    if request.method == "GET":
        return render_template(
            "admin/confirm_deactivate.html",
            title=f"Deactivate {target['email']}?",
            description="Deactivating this account immediately signs out all of their active sessions.",
            post_url=url_for("admin.admin_user_toggle", user_id=target["id"]),
            cancel_url=url_for("admin.admin_users"),
            confirm_label="Confirm deactivation" if target["is_active"] == 1 else "Confirm activation",
        )

    new_active = 0 if target["is_active"] == 1 else 1
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_active, target["id"]))
        if new_active == 0:
            security.delete_all_user_sessions(conn, target["id"])
        action = "admin_user_deactivated" if new_active == 0 else "admin_user_activated"
        security.log_audit(conn, g.user["id"], action, f"user:{target['id']}")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    label = "deactivated" if new_active == 0 else "activated"
    flash(f"Account {target['email']} has been {label}.", "success")
    return redirect(url_for("admin.admin_users"))


@admin_bp.route("/admin/products", methods=["GET"])
def admin_products():
    """List all products and store overview counters for catalog_admin."""
    conn = security.get_db()
    products = conn.execute("SELECT * FROM products ORDER BY id DESC").fetchall()
    stats = services.get_admin_overview_stats(conn)
    return render_template("admin/products.html", products=products, stats=stats)


@admin_bp.route("/admin/products/new", methods=["GET", "POST"])
def admin_product_new():
    """Create a new active catalogue product with allowlisted illustration."""
    allowed_images = security.list_allowed_product_images()
    if request.method == "GET":
        return render_template("admin/product_form.html", heading="Add New Product", submit_label="Create product", action_url=url_for("admin.admin_product_new"), form_data={}, errors={}, allowed_images=allowed_images)

    form_data = _read_product_form(request.form)
    parsed, errors = _parse_product_form(form_data)
    if errors:
        return render_template("admin/product_form.html", heading="Add New Product", submit_label="Create product", action_url=url_for("admin.admin_product_new"), form_data=form_data, errors=errors, allowed_images=allowed_images), 400

    conn = security.get_db()
    conn.execute("BEGIN IMMEDIATE")
    try:
        cur = conn.execute(
            "INSERT INTO products (name, description, category, price, stock, image, is_active) VALUES (?, ?, ?, ?, ?, ?, 1)",
            (parsed["name"], parsed["description"], parsed["category"], parsed["price"], parsed["stock"], parsed["image"]),
        )
        security.log_audit(conn, g.user["id"], "admin_product_created", f"product:{cur.lastrowid}")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    flash(f"Created product '{parsed['name']}'.", "success")
    return redirect(url_for("admin.admin_products"))


@admin_bp.route("/admin/products/<int:product_id>/edit", methods=["GET", "POST"])
def admin_product_edit(product_id: int):
    """Edit an existing product's details, price, stock, or illustration."""
    conn = security.get_db()
    product = conn.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if product is None:
        abort(404)

    allowed_images = security.list_allowed_product_images()
    action_url = url_for("admin.admin_product_edit", product_id=product_id)
    if request.method == "GET":
        whole, rem = divmod(product["price"], 100)
        initial = {
            "name": product["name"], "category": product["category"], "description": product["description"],
            "price": f"{whole}.{rem:02d}", "stock": str(product["stock"]), "image": product["image"],
        }
        return render_template("admin/product_form.html", heading=f"Edit {product['name']}", submit_label="Save changes", action_url=action_url, form_data=initial, errors={}, allowed_images=allowed_images)

    form_data = _read_product_form(request.form)
    parsed, errors = _parse_product_form(form_data)
    if errors:
        return render_template("admin/product_form.html", heading=f"Edit {product['name']}", submit_label="Save changes", action_url=action_url, form_data=form_data, errors=errors, allowed_images=allowed_images), 400

    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            "UPDATE products SET name = ?, description = ?, category = ?, price = ?, stock = ?, image = ? WHERE id = ?",
            (parsed["name"], parsed["description"], parsed["category"], parsed["price"], parsed["stock"], parsed["image"], product_id),
        )
        security.log_audit(conn, g.user["id"], "admin_product_updated", f"product:{product_id}")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    flash(f"Updated product '{parsed['name']}'.", "success")
    return redirect(url_for("admin.admin_products"))


@admin_bp.route("/admin/products/<int:product_id>/deactivate", methods=["GET", "POST"])
def admin_product_deactivate(product_id: int):
    """Show confirmation page and soft-deactivate a product to preserve order history."""
    conn = security.get_db()
    product = conn.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if product is None:
        abort(404)

    if request.method == "GET":
        return render_template(
            "admin/confirm_deactivate.html",
            title=f"Deactivate {product['name']}?",
            description="Deactivated products are hidden from the storefront while preserving past order records.",
            post_url=url_for("admin.admin_product_deactivate", product_id=product_id),
            cancel_url=url_for("admin.admin_products"),
            confirm_label="Deactivate product",
        )

    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("UPDATE products SET is_active = 0 WHERE id = ?", (product_id,))
        security.log_audit(conn, g.user["id"], "admin_product_deactivated", f"product:{product_id}")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    flash(f"Deactivated product '{product['name']}'.", "success")
    return redirect(url_for("admin.admin_products"))


@admin_bp.route("/admin/coupons", methods=["GET"])
def admin_coupons():
    """List all coupons for catalog_admin."""
    conn = security.get_db()
    coupons = conn.execute("SELECT * FROM coupons ORDER BY id DESC").fetchall()
    stats = services.get_admin_overview_stats(conn)
    return render_template("admin/coupons.html", coupons=coupons, stats=stats)


@admin_bp.route("/admin/coupons/new", methods=["GET", "POST"])
def admin_coupon_new():
    """Create a new public coupon."""
    if request.method == "GET":
        return render_template("admin/coupon_form.html", heading="Add New Coupon", submit_label="Create coupon", action_url=url_for("admin.admin_coupon_new"), form_data={"type": "percent"}, errors={})

    form_data = _read_coupon_form(request.form)
    parsed, errors = _parse_coupon_form(form_data)
    conn = security.get_db()
    if not errors and conn.execute("SELECT 1 FROM coupons WHERE code = ?", (parsed["code"],)).fetchone():
        errors["code"] = "A coupon with this code already exists."
    if errors:
        return render_template("admin/coupon_form.html", heading="Add New Coupon", submit_label="Create coupon", action_url=url_for("admin.admin_coupon_new"), form_data=form_data, errors=errors), 400

    conn.execute("BEGIN IMMEDIATE")
    try:
        cur = conn.execute(
            "INSERT INTO coupons (code, type, value, owner_user_id, is_active) VALUES (?, ?, ?, NULL, 1)",
            (parsed["code"], parsed["type"], parsed["value"]),
        )
        security.log_audit(conn, g.user["id"], "admin_coupon_created", f"coupon:{cur.lastrowid}")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    flash(f"Created coupon '{parsed['code']}'.", "success")
    return redirect(url_for("admin.admin_coupons"))


@admin_bp.route("/admin/coupons/<int:coupon_id>/edit", methods=["GET", "POST"])
def admin_coupon_edit(coupon_id: int):
    """Edit an existing coupon's code, type, or value."""
    conn = security.get_db()
    coupon = conn.execute("SELECT * FROM coupons WHERE id = ?", (coupon_id,)).fetchone()
    if coupon is None:
        abort(404)

    action_url = url_for("admin.admin_coupon_edit", coupon_id=coupon_id)
    if request.method == "GET":
        whole, rem = divmod(coupon["value"], 100)
        val_str = f"{whole}.{rem:02d}" if coupon["type"] == "fixed" else str(coupon["value"])
        return render_template("admin/coupon_form.html", heading=f"Edit Coupon {coupon['code']}", submit_label="Save changes", action_url=action_url, form_data={"code": coupon["code"], "type": coupon["type"], "value": val_str}, errors={})

    form_data = _read_coupon_form(request.form)
    parsed, errors = _parse_coupon_form(form_data)
    if not errors and conn.execute("SELECT 1 FROM coupons WHERE code = ? AND id != ?", (parsed["code"], coupon_id)).fetchone():
        errors["code"] = "Another coupon already uses this code."
    if errors:
        return render_template("admin/coupon_form.html", heading=f"Edit Coupon {coupon['code']}", submit_label="Save changes", action_url=action_url, form_data=form_data, errors=errors), 400

    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("UPDATE coupons SET code = ?, type = ?, value = ? WHERE id = ?", (parsed["code"], parsed["type"], parsed["value"], coupon_id))
        security.log_audit(conn, g.user["id"], "admin_coupon_updated", f"coupon:{coupon_id}")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    flash(f"Updated coupon '{parsed['code']}'.", "success")
    return redirect(url_for("admin.admin_coupons"))


@admin_bp.route("/admin/coupons/<int:coupon_id>/deactivate", methods=["GET", "POST"])
def admin_coupon_deactivate(coupon_id: int):
    """Show confirmation page and soft-deactivate a coupon."""
    conn = security.get_db()
    coupon = conn.execute("SELECT * FROM coupons WHERE id = ?", (coupon_id,)).fetchone()
    if coupon is None:
        abort(404)

    if request.method == "GET":
        return render_template(
            "admin/confirm_deactivate.html",
            title=f"Deactivate coupon {coupon['code']}?",
            description="Deactivated coupons can no longer be applied to orders while preserving redemption records.",
            post_url=url_for("admin.admin_coupon_deactivate", coupon_id=coupon_id),
            cancel_url=url_for("admin.admin_coupons"),
            confirm_label="Deactivate coupon",
        )

    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("UPDATE coupons SET is_active = 0 WHERE id = ?", (coupon_id,))
        security.log_audit(conn, g.user["id"], "admin_coupon_deactivated", f"coupon:{coupon_id}")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    flash(f"Deactivated coupon '{coupon['code']}'.", "success")
    return redirect(url_for("admin.admin_coupons"))
