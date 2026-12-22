"""Row 12 Evidence: Mass assignment & price tampering (Naive vs SecureShop)."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "naive"))
import naive_price_tampering
from common import LocalClient, extract_csrf, query_db

print("=== Row 12: Mass Assignment & Price Tampering ===")

# 1. Vulnerable naive app trusts client price=1 instead of 1850 EGP
n_resp = naive_price_tampering.app.test_client().post("/checkout", data={"product_id": "1", "quantity": "1", "price": "1"})
print(f"NAIVE   : POST /checkout (price=1) -> {n_resp.status_code} {n_resp.get_data(as_text=True).strip()}")

# 2. SecureShop ignores tampered price/total on /cart/add and role/credit on /register
client = LocalClient()
_, _, dh = client.get("/product/1")
st_cart, _, body_cart = client.post("/cart/add", {
    "csrf_token": extract_csrf(dh), "product_id": "1", "quantity": "1", "price": "1", "total": "1",
})
print(f"REQUEST : POST /cart/add (price=1, total=1) -> {st_cart} | db_price_1850_shown={'1850.00 EGP' in body_cart}")
assert "1850.00 EGP" in body_cart

_, _, rh = client.get("/register")
st_reg, _, _ = client.post("/register", {
    "csrf_token": extract_csrf(rh), "full_name": "Mass Assign", "email": "mass_ev@example.com",
    "password": "Mass#Password2026", "confirm_password": "Mass#Password2026",
    "role": "user_admin", "credit": "999999",
})
row = query_db("SELECT role, credit FROM users WHERE email = ?", ("mass_ev@example.com",))[0]
print(f"REQUEST : POST /register (role=user_admin, credit=999999) -> {st_reg} | db_role={row['role']} db_credit={row['credit']}")
assert row["role"] == "user" and row["credit"] == 0
print("RESULT  : ignored: DB price 1850.00 EGP enforced; injected role/credit ignored (user, 0)")
