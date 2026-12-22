"""Row 08 Evidence: Separation of duties blocks user_admin self-modification."""

from common import LocalClient, extract_csrf, sign_in

print("=== Row 08: Separation of Duties ===")
client = LocalClient()
sign_in(client, "useradmin@secureshop.test", "UserAdmin#Pass2026")
_, _, html = client.get("/admin/users")
csrf = extract_csrf(html)

s_role, _, _ = client.post("/admin/users/4/role", {"csrf_token": csrf, "role": "user"})
s_cred, _, _ = client.post("/admin/users/4/credit", {"csrf_token": csrf, "amount": "500"})
s_tog, _, _ = client.post("/admin/users/4/toggle", {"csrf_token": csrf})
print(f"REQUEST : POST /admin/users/4/role (self) -> {s_role}")
print(f"REQUEST : POST /admin/users/4/credit (self) -> {s_cred}")
print(f"REQUEST : POST /admin/users/4/toggle (self) -> {s_tog}")
assert s_role == 403 and s_cred == 403 and s_tog == 403
print("RESULT  : blocked: 403 on self role, credit, and deactivation")
