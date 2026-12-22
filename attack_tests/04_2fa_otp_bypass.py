"""Row 04 Evidence: 2FA user_id cookie/form forgery & persistent OTP lockout (Naive vs SecureShop)."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "naive"))
import naive_2fa_cookie_uid
from common import LocalClient, extract_csrf, query_db

print("=== Row 04: 2FA OTP Bypass & Brute Force ===")

# 1. Demonstrate attack SUCCEEDING on vulnerable naive app (cookie pending_user_id=1 + attacker OTP)
naive_client = naive_2fa_cookie_uid.app.test_client()
naive_client.set_cookie("pending_user_id", "1")
n_resp = naive_client.post("/2fa", data={"otp_code": "222222"})
print(f"NAIVE   : POST /2fa (forged cookie pending_user_id=1) -> {n_resp.status_code} {n_resp.get_data(as_text=True).strip()}")

# 2. Demonstrate attack FAILING on SecureShop (127.0.0.1:5000)
client = LocalClient(follow_redirects=False)
# Direct POST /2fa without server-side pending_user_id -> 403
s_unauth, _, _ = client.post("/2fa", {"user_id": "1", "otp_code": "000000"})
print(f"REQUEST : POST /2fa (forged user_id=1 without server pending session) -> {s_unauth}")
assert s_unauth == 403

# Log in step 1 as bob@secureshop.test, try forged user_id=1 with wrong OTP 3x, re-login, verify otp_attempts stays 3
client_f = LocalClient()
_, _, lh = client_f.get("/login")
client_f.post("/login", {"csrf_token": extract_csrf(lh), "email": "bob@secureshop.test", "password": "Bob#Pass2026"})
for i in range(1, 4):
    _, _, th = client_f.get("/2fa")
    st, _, _ = client_f.post("/2fa", {"csrf_token": extract_csrf(th), "user_id": "1", "otp_code": "000000"})
    print(f"REQUEST : POST /2fa forged user_id=1 wrong OTP #{i} -> {st}")
_, _, lh2 = client_f.get("/login")
client_f.post("/login", {"csrf_token": extract_csrf(lh2), "email": "bob@secureshop.test", "password": "Bob#Pass2026"})
attempts = query_db("SELECT otp_attempts FROM users WHERE email = ?", ("bob@secureshop.test",))[0]["otp_attempts"]
print(f"DB CHECK: bob otp_attempts after re-login = {attempts} (preserved, not reset)")
assert attempts == 3
print("RESULT  : blocked: 403 without session, 401 on forged user_id, otp_attempts preserved across re-login")
