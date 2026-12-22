"""Row 06 Evidence: CSRF protection rejects POST without valid token."""

from common import LocalClient, sign_in

print("=== Row 06: Cross-Site Request Forgery (CSRF) ===")
client = LocalClient()
sign_in(client, "user@secureshop.test", "User#Pass2026")

# Attempt state-changing POSTs without csrf_token
st1, _, _ = client.post("/profile", {"full_name": "CSRF Forged Name"})
print(f"REQUEST : POST /profile (missing csrf_token) -> {st1}")
st2, _, _ = client.post("/cart/add", {"csrf_token": "forged-invalid-token", "product_id": "1", "quantity": "1"})
print(f"REQUEST : POST /cart/add (forged csrf_token) -> {st2}")
assert st1 == 400 and st2 == 400
print("RESULT  : rejected: 400 Bad Request on missing or forged CSRF token")
