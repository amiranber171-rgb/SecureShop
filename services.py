"""Business logic: catalogue queries, cart valuation, coupons, order transitions, and atomic checkout."""

import time

import security


class CheckoutError(Exception):
    """Raised when checkout validation or transactional state checks fail."""


# Fixed allowlist mapping sort options to complete static SQL queries (no string interpolation).
SORT_QUERIES = {
    "featured": (
        "SELECT * FROM products "
        "WHERE is_active = 1 "
        "AND (? = '' OR category = ?) "
        "AND (? = '' OR name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\') "
        "ORDER BY id ASC"
    ),
    "price_asc": (
        "SELECT * FROM products "
        "WHERE is_active = 1 "
        "AND (? = '' OR category = ?) "
        "AND (? = '' OR name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\') "
        "ORDER BY price ASC, id ASC"
    ),
    "price_desc": (
        "SELECT * FROM products "
        "WHERE is_active = 1 "
        "AND (? = '' OR category = ?) "
        "AND (? = '' OR name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\') "
        "ORDER BY price DESC, id ASC"
    ),
    "name_asc": (
        "SELECT * FROM products "
        "WHERE is_active = 1 "
        "AND (? = '' OR category = ?) "
        "AND (? = '' OR name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\') "
        "ORDER BY name ASC, id ASC"
    ),
}


def escape_like(term: str) -> str:
    """Escape SQL LIKE wildcards so %, _, and \\ search literally."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def list_active_categories(conn) -> list[str]:
    """Return sorted distinct categories for active products."""
    rows = conn.execute(
        "SELECT DISTINCT category FROM products WHERE is_active = 1 ORDER BY category ASC"
    ).fetchall()
    return [row["category"] for row in rows]


def search_products(conn, search: str = "", category: str = "", sort: str = "featured") -> list:
    """List active products using a fixed SQL sort allowlist and escaped LIKE search."""
    sql = SORT_QUERIES.get(sort, SORT_QUERIES["featured"])
    pattern = f"%{escape_like(search)}%" if search else ""
    return conn.execute(sql, (category, category, search, pattern, pattern)).fetchall()


def get_related_products(conn, product_id: int, category: str, limit: int = 3) -> list:
    """Return up to `limit` other active products from the same category."""
    return conn.execute(
        "SELECT * FROM products WHERE is_active = 1 AND category = ? AND id != ? ORDER BY id ASC LIMIT ?",
        (category, product_id, limit),
    ).fetchall()


def get_admin_overview_stats(conn) -> dict:
    """Return store-wide summary counters for the admin console stat cards."""
    users_count = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
    products_count = conn.execute("SELECT COUNT(*) AS c FROM products WHERE is_active = 1").fetchone()["c"]
    orders_count = conn.execute("SELECT COUNT(*) AS c FROM orders").fetchone()["c"]
    coupons_count = conn.execute("SELECT COUNT(*) AS c FROM coupons WHERE is_active = 1").fetchone()["c"]
    return {
        "users": users_count,
        "products": products_count,
        "orders": orders_count,
        "coupons": coupons_count,
    }


def load_cart_details(conn, raw_cart: dict | None) -> tuple[list[dict], int, list[str]]:
    """Build cart line items and subtotal exclusively from live DB product prices."""
    if not isinstance(raw_cart, dict):
        return [], 0, []

    items = []
    subtotal = 0
    warnings = []
    for raw_id, qty in raw_cart.items():
        if not str(raw_id).isdigit() or not isinstance(qty, int) or qty < 1 or qty > security.MAX_QTY:
            continue
        product = conn.execute(
            "SELECT * FROM products WHERE id = ? AND is_active = 1",
            (int(raw_id),),
        ).fetchone()
        if product is None:
            warnings.append("An unavailable product was removed from your cart.")
            continue
        if product["stock"] < qty:
            warnings.append(f"Only {product['stock']} units left for {product['name']}.")
        line_total = product["price"] * qty
        subtotal += line_total
        items.append({"product": product, "quantity": qty, "line_total": line_total})

    return items, subtotal, warnings


def validate_coupon_code(conn, raw_code: str, user_id: int, applied_ids: list[int]):
    """Validate coupon code ownership, active status, uniqueness in session, and prior redemption."""
    code = raw_code.strip().upper()
    if not code or len(code) > 32:
        return None, "Enter a valid coupon code."

    coupon = conn.execute(
        "SELECT * FROM coupons WHERE code = ? COLLATE NOCASE",
        (code,),
    ).fetchone()
    if coupon is None or coupon["is_active"] != 1:
        return None, "Coupon code is invalid or inactive."

    if coupon["owner_user_id"] is not None and coupon["owner_user_id"] != user_id:
        # Blocks redeeming another user's private newsletter coupon.
        return None, "This coupon is not valid for your account."

    existing_set = set(applied_ids)
    if coupon["id"] in existing_set:
        # Blocks duplicate and alternating coupon stacking (A -> B -> A).
        return None, "This coupon is already applied to your order."

    if len(existing_set) >= 2:
        return None, "You can apply at most 2 coupons per order."

    redeemed = conn.execute(
        "SELECT 1 FROM coupon_redemptions WHERE user_id = ? AND coupon_id = ?",
        (user_id, coupon["id"]),
    ).fetchone()
    if redeemed is not None:
        return None, "You have already used this coupon on a previous order."

    return coupon, None


def _is_coupon_usable(conn, coupon, user_id: int) -> bool:
    """Return True if an active coupon matches ownership and has not been redeemed by user."""
    if coupon is None or coupon["is_active"] != 1:
        return False
    if coupon["owner_user_id"] is not None and coupon["owner_user_id"] != user_id:
        return False
    redeemed = conn.execute(
        "SELECT 1 FROM coupon_redemptions WHERE user_id = ? AND coupon_id = ?",
        (user_id, coupon["id"]),
    ).fetchone()
    return redeemed is None


def calculate_totals(conn, user_id: int, subtotal: int, applied_ids: list[int]) -> tuple[list, int, int]:
    """Re-validate applied coupons against DB and compute floored discount and non-negative total."""
    if subtotal <= 0 or not applied_ids:
        return [], 0, max(0, subtotal)

    # Deduplicate while preserving insertion order and enforcing max 2 coupons per order.
    unique_ids = list(dict.fromkeys(cid for cid in applied_ids if isinstance(cid, int)))[:2]
    valid_coupons = []
    total_discount = 0
    for cid in unique_ids:
        coupon = conn.execute("SELECT * FROM coupons WHERE id = ?", (cid,)).fetchone()
        if not _is_coupon_usable(conn, coupon, user_id):
            continue
        valid_coupons.append(coupon)
        if coupon["type"] == "percent":
            # Percent discounts apply to original subtotal and round down to integer piasters.
            total_discount += (subtotal * coupon["value"]) // 100
        else:
            total_discount += coupon["value"]

    discount = min(total_discount, subtotal)
    return valid_coupons, discount, subtotal - discount


def transition(conn, order_id: int, old_status: str, new_status: str) -> None:
    """Enforce the strict order state machine: PENDING -> PAID -> CONFIRMED only."""
    if (old_status, new_status) not in {("PENDING", "PAID"), ("PAID", "CONFIRMED")}:
        raise ValueError(f"Forbidden order state transition: {old_status} -> {new_status}")

    cur = conn.execute(
        "UPDATE orders SET status = ? WHERE id = ? AND status = ?",
        (new_status, order_id, old_status),
    )
    if cur.rowcount != 1:
        raise CheckoutError("Order status transition failed.")


def _load_checkout_items(conn, cart_dict: dict) -> tuple[list[dict], int]:
    """Reload active products and compute subtotal inside the checkout transaction."""
    if not isinstance(cart_dict, dict) or not cart_dict:
        raise CheckoutError("Your cart is empty.")

    lines = []
    subtotal = 0
    for raw_id, qty in cart_dict.items():
        if not str(raw_id).isdigit() or not isinstance(qty, int) or not (1 <= qty <= security.MAX_QTY):
            raise CheckoutError("Invalid cart quantity.")
        product = conn.execute(
            "SELECT * FROM products WHERE id = ? AND is_active = 1",
            (int(raw_id),),
        ).fetchone()
        if product is None:
            raise CheckoutError("One of the products in your cart is no longer available.")
        if product["stock"] < qty:
            raise CheckoutError(f"Insufficient stock for {product['name']}.")
        subtotal += product["price"] * qty
        lines.append({"product": product, "quantity": qty})

    return lines, subtotal


def _record_order_items_and_redemptions(conn, order_id: int, user_id: int, lines: list[dict], valid_coupons: list) -> None:
    """Decrement product stock atomically and insert order line items and coupon redemptions."""
    for line in lines:
        prod = line["product"]
        qty = line["quantity"]
        stock_cur = conn.execute(
            "UPDATE products SET stock = stock - ? WHERE id = ? AND is_active = 1 AND stock >= ?",
            (qty, prod["id"], qty),
        )
        if stock_cur.rowcount != 1:
            raise CheckoutError(f"Insufficient stock for {prod['name']}.")
        conn.execute(
            """
            INSERT INTO order_items (order_id, product_id, name, unit_price, quantity)
            VALUES (?, ?, ?, ?, ?)
            """,
            (order_id, prod["id"], prod["name"], prod["price"], qty),
        )

    for coupon in valid_coupons:
        conn.execute(
            "INSERT INTO coupon_redemptions (user_id, coupon_id, order_id) VALUES (?, ?, ?)",
            (user_id, coupon["id"], order_id),
        )


def place_order(conn, user_id: int, cart_dict: dict, applied_ids: list[int], checkout_token: str, ip: str) -> int:
    """Execute full order creation, credit deduction, stock reduction, and confirmation atomically."""
    if not checkout_token:
        raise CheckoutError("Missing checkout confirmation token.")

    now = int(time.time())
    conn.execute("BEGIN IMMEDIATE")
    try:
        lines, subtotal = _load_checkout_items(conn, cart_dict)
        valid_coupons, discount, total = calculate_totals(conn, user_id, subtotal, applied_ids)

        if len(valid_coupons) != len({cid for cid in applied_ids if isinstance(cid, int)}):
            raise CheckoutError("One or more applied coupons are no longer valid.")

        cur = conn.execute(
            """
            INSERT INTO orders (user_id, status, subtotal, discount, total, checkout_token, created_at)
            VALUES (?, 'PENDING', ?, ?, ?, ?, ?)
            """,
            (user_id, subtotal, discount, total, checkout_token, now),
        )
        order_id = cur.lastrowid

        # Atomic credit deduction prevents negative balances and race conditions.
        credit_cur = conn.execute(
            "UPDATE users SET credit = credit - ? WHERE id = ? AND is_active = 1 AND credit >= ?",
            (total, user_id, total),
        )
        if credit_cur.rowcount != 1:
            raise CheckoutError("Insufficient store credit to complete this purchase.")

        transition(conn, order_id, "PENDING", "PAID")
        _record_order_items_and_redemptions(conn, order_id, user_id, lines, valid_coupons)
        transition(conn, order_id, "PAID", "CONFIRMED")
        security.log_audit(conn, user_id, "order_placed", f"order:{order_id}", ip=ip)
        conn.execute("COMMIT")
        return order_id
    except Exception:
        conn.execute("ROLLBACK")
        raise
