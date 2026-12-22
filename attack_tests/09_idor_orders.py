"""Row 09 Evidence: IDOR on orders & unpaid confirmation skip (Naive vs SecureShop)."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "naive"))
import naive_idor_orders
import naive_skip_payment
from common import LocalClient, extract_checkout_token, extract_csrf, sign_in

print("=== Row 09: IDOR on Orders & Skipping Payment ===")

# 1. Vulnerable naive apps: both attacks SUCCEED
n_idor = naive_idor_orders.app.test_client().get("/orders/1")
print(f"NAIVE   : GET /orders/1 (unowned IDOR) -> {n_idor.status_code} {n_idor.get_data(as_text=True).strip()}")
n_skip = naive_skip_payment.app.test_client().get("/order-confirmation?order_id=999")
print(f"NAIVE   : GET /order-confirmation?order_id=999 (unpaid) -> {n_skip.status_code} {n_skip.get_data(as_text=True).strip()}")

# 2. SecureShop: Alice places order #1, then Bob tries /orders/1 and unpaid /order-confirmation
alice = LocalClient()
sign_in(alice, "user@secureshop.test", "User#Pass2026")
_, _, dh = alice.get("/product/7")
alice.post("/cart/add", {"csrf_token": extract_csrf(dh), "product_id": "7", "quantity": "1"})
_, _, ch = alice.get("/checkout")
alice.post("/checkout", {"csrf_token": extract_csrf(ch), "checkout_token": extract_checkout_token(ch)})

# Use a fresh customer (confirming via sign-in on bob after resetting bob's otp_attempts? Use registered or fresh bob)
# Here we sign in as useradmin -> create no lock; wait: in script 04 bob had 3 otp_attempts (not locked, 2 left!), so bob can still sign in!
bob = LocalClient(follow_redirects=False)
bob_f = LocalClient()
sign_in(bob_f, "bob@secureshop.test", "Bob#Pass2026")
st_idor, _, _ = bob_f.get("/orders/1")
print(f"REQUEST : Bob GET /orders/1 (Alice's order) -> {st_idor}")
assert st_idor == 404

bob_sid = bob_f.get_cookie("secureshop_session")
st_skip, hdrs_skip, _ = bob.get("/order-confirmation", headers={"Cookie": f"secureshop_session={bob_sid}"})
print(f"REQUEST : Bob GET /order-confirmation (unpaid) -> {st_skip} Location={hdrs_skip.get('Location')}")
assert st_skip == 302 and "/cart" in hdrs_skip.get("Location", "")
print("RESULT  : blocked: 404 on another user's order, 302 redirect to /cart on unpaid confirmation")
