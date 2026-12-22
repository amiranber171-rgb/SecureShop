"""Row 15 Evidence: Checkout double-submit and insufficient credit atomically blocked."""

from common import LocalClient, extract_checkout_token, extract_csrf, query_db, sign_in

print("=== Row 15: Checkout Double Submit & Insufficient Credit ===")
bob = LocalClient()
sign_in(bob, "bob@secureshop.test", "Bob#Pass2026")

# 1. Insufficient credit (Bob has 1000 EGP, Headphones cost 1850 EGP) -> 400, 0 orders, credit/stock intact
orders_before = query_db("SELECT COUNT(*) AS c FROM orders WHERE user_id = 2")[0]["c"]
credit_before = query_db("SELECT credit FROM users WHERE id = 2")[0]["credit"]
stock_before = query_db("SELECT stock FROM products WHERE id = 1")[0]["stock"]

_, _, dh1 = bob.get("/product/1")
bob.post("/cart/add", {"csrf_token": extract_csrf(dh1), "product_id": "1", "quantity": "1"})
_, _, kh1 = bob.get("/checkout")
st_insuff, _, _ = bob.post("/checkout", {"csrf_token": extract_csrf(kh1), "checkout_token": extract_checkout_token(kh1)})
print(f"REQUEST : POST /checkout (1850 EGP with 1000 EGP credit) -> {st_insuff}")
assert st_insuff == 400
assert query_db("SELECT COUNT(*) AS c FROM orders WHERE user_id = 2")[0]["c"] == orders_before
assert query_db("SELECT credit FROM users WHERE id = 2")[0]["credit"] == credit_before
assert query_db("SELECT stock FROM products WHERE id = 1")[0]["stock"] == stock_before

# 2. Switch to 380 EGP item and submit the SAME checkout_token twice -> only 1 order created
_, _, ch = bob.get("/cart")
bob.post("/cart/remove", {"csrf_token": extract_csrf(ch), "product_id": "1"})
_, _, dh7 = bob.get("/product/7")
bob.post("/cart/add", {"csrf_token": extract_csrf(dh7), "product_id": "7", "quantity": "1"})
_, _, kh7 = bob.get("/checkout")
csrf_ok = extract_csrf(kh7)
tok_ok = extract_checkout_token(kh7)

st_first, _, _ = bob.post("/checkout", {"csrf_token": csrf_ok, "checkout_token": tok_ok})
st_second, _, _ = bob.post("/checkout", {"csrf_token": csrf_ok, "checkout_token": tok_ok})
orders_after = query_db("SELECT COUNT(*) AS c FROM orders WHERE user_id = 2")[0]["c"]
print(f"REQUEST : POST /checkout #1 -> {st_first} | POST /checkout #2 (same token) -> {st_second} | bob_orders={orders_after}")
assert st_second == 400 and orders_after == orders_before + 1
print("RESULT  : blocked: 400 on insufficient credit (no state change) and 400 on duplicate checkout submit")
