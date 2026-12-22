"""Row 14 Evidence: Coupon alternation, duplicate stacking, and reuse blocked (Naive vs SecureShop)."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "naive"))
import naive_coupon_alternation
from common import LocalClient, extract_checkout_token, extract_csrf, sign_in

print("=== Row 14: Coupon Stacking, Alternation & Replay ===")

# 1. Vulnerable naive app allows SAVE10 -> WELCOME50 -> SAVE10 alternation stacking
naive_c = naive_coupon_alternation.app.test_client()
naive_c.post("/apply-coupon", data={"coupon_code": "SAVE10"})
naive_c.post("/apply-coupon", data={"coupon_code": "WELCOME50"})
n_alt = naive_c.post("/apply-coupon", data={"coupon_code": "SAVE10"})
print(f"NAIVE   : POST /apply-coupon A->B->A -> {n_alt.status_code} {n_alt.get_data(as_text=True).strip()}")

# 2. SecureShop blocks duplicate (A->A), alternating (A->B->A), and post-order reuse
client = LocalClient()
sign_in(client, "user@secureshop.test", "User#Pass2026")
_, _, dh = client.get("/product/7")
client.post("/cart/add", {"csrf_token": extract_csrf(dh), "product_id": "7", "quantity": "1"})
_, _, ch = client.get("/cart")
csrf = extract_csrf(ch)

s1, _, b1 = client.post("/coupons/apply", {"csrf_token": csrf, "coupon_code": "SAVE10", "source": "cart"})
s_dup, _, _ = client.post("/coupons/apply", {"csrf_token": extract_csrf(b1), "coupon_code": "SAVE10", "source": "cart"})
s2, _, b2 = client.post("/coupons/apply", {"csrf_token": extract_csrf(b1), "coupon_code": "WELCOME50", "source": "cart"})
s_alt, _, _ = client.post("/coupons/apply", {"csrf_token": extract_csrf(b2), "coupon_code": "SAVE10", "source": "cart"})
print(f"REQUEST : SAVE10 -> {s1} | SAVE10 duplicate -> {s_dup} | WELCOME50 -> {s2} | SAVE10 alternating -> {s_alt}")
assert s_dup == 400 and s_alt == 400

# Checkout and verify SAVE10 cannot be reused on a second order
_, _, kh = client.get("/checkout")
client.post("/checkout", {"csrf_token": extract_csrf(kh), "checkout_token": extract_checkout_token(kh)})
_, _, dh2 = client.get("/product/7")
client.post("/cart/add", {"csrf_token": extract_csrf(dh2), "product_id": "7", "quantity": "1"})
_, _, ch2 = client.get("/cart")
s_reuse, _, _ = client.post("/coupons/apply", {"csrf_token": extract_csrf(ch2), "coupon_code": "SAVE10", "source": "cart"})
print(f"REQUEST : POST /coupons/apply SAVE10 after redemption -> {s_reuse}")
assert s_reuse == 400
print("RESULT  : rejected: 400 on duplicate, alternating (A->B->A), and post-order coupon reuse")
