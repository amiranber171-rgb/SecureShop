"""Row 13 Evidence: Negative quantity, email truncation, path traversal, >64KB payload (Naive vs SecureShop)."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "naive"))
import naive_email_truncation
import naive_negative_quantity
from common import LocalClient, extract_csrf, sign_in

print("=== Row 13: Input Validation & DoS Bounds ===")

# 1. Vulnerable naive apps: negative quantity increases credit; long email truncates & collides
n_qty = naive_negative_quantity.app.test_client().post("/checkout", data={"quantity": "-5"})
print(f"NAIVE   : POST /checkout (quantity=-5) -> {n_qty.status_code} {n_qty.get_data(as_text=True).strip()}")
long_collide = "admin@secureshop.test" + (" " * 240) + "@x.com"
n_email = naive_email_truncation.app.test_client().post("/register", data={"email": long_collide})
print(f"NAIVE   : POST /register (267-char email) -> {n_email.status_code} {n_email.get_data(as_text=True).strip()}")

# 2. SecureShop rejects negative/bad quantities, 255+ char email, path-traversal image, and >64KB body
client = LocalClient()
_, _, dh = client.get("/product/1")
csrf_d = extract_csrf(dh)
st_neg, _, _ = client.post("/cart/add", {"csrf_token": csrf_d, "product_id": "1", "quantity": "-5"})
st_flt, _, _ = client.post("/cart/add", {"csrf_token": csrf_d, "product_id": "1", "quantity": "1.5"})
print(f"REQUEST : POST /cart/add quantity=-5 -> {st_neg} | quantity=1.5 -> {st_flt}")
assert st_neg == 400 and st_flt == 400

_, _, rh = client.get("/register")
long_255 = ("a" * 246) + "@test.com"
st_email, _, _ = client.post("/register", {
    "csrf_token": extract_csrf(rh), "full_name": "Long Email", "email": long_255,
    "password": "Long#Password2026", "confirm_password": "Long#Password2026",
})
print(f"REQUEST : POST /register (255-char email) -> {st_email}")
assert st_email == 400

admin = LocalClient()
sign_in(admin, "catalog@secureshop.test", "Catalog#Pass2026")
_, _, ph = admin.get("/admin/products/new")
st_img, _, _ = admin.post("/admin/products/new", {
    "csrf_token": extract_csrf(ph), "name": "Bad Img", "category": "Audio",
    "description": "Path traversal attempt", "price": "50.00", "stock": "5", "image": "../../app.py",
})
st_413, _, _ = admin.post("/profile", {"csrf_token": extract_csrf(ph), "full_name": "X" * 70000})
print(f"REQUEST : POST /admin/products/new image=../../app.py -> {st_img}")
print(f"REQUEST : POST /profile 70KB payload -> {st_413}")
assert st_img == 400 and st_413 == 413
print("RESULT  : rejected: 400 on bad quantity/255-char email/image traversal; 413 on >64KB body")
