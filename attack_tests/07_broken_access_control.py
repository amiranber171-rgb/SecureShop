"""Row 07 Evidence: Broken access control (vertical, cross-admin, admin cart, guest redirect)."""

from common import LocalClient, extract_csrf, sign_in

print("=== Row 07: Broken Access Control ===")
# Guest GET /admin/users redirects to /login; guest POST -> 403
guest = LocalClient(follow_redirects=False)
sg, hg, _ = guest.get("/admin/users")
sg_post, _, _ = guest.post("/admin/users/1/credit", {"amount": "100"})
print(f"REQUEST : Guest GET /admin/users -> {sg} Location={hg.get('Location')}")
print(f"REQUEST : Guest POST /admin/users/1/credit -> {sg_post}")
assert sg == 302 and sg_post == 403

# Customer on admin routes -> 403
user_client = LocalClient()
sign_in(user_client, "user@secureshop.test", "User#Pass2026")
su_get, _, _ = user_client.get("/admin/users")
_, _, ph = user_client.get("/profile")
su_post, _, _ = user_client.post("/admin/products/new", {"csrf_token": extract_csrf(ph), "name": "Hacked"})
print(f"REQUEST : Customer GET /admin/users -> {su_get}")
print(f"REQUEST : Customer POST /admin/products/new -> {su_post}")
assert su_get == 403 and su_post == 403

# catalog_admin on user_admin and cart routes -> 403
cat_client = LocalClient()
sign_in(cat_client, "catalog@secureshop.test", "Catalog#Pass2026")
sc_users, _, _ = cat_client.get("/admin/users")
sc_cart, _, _ = cat_client.get("/cart")
print(f"REQUEST : catalog_admin GET /admin/users -> {sc_users}")
print(f"REQUEST : catalog_admin GET /cart -> {sc_cart}")
assert sc_users == 403 and sc_cart == 403

# user_admin on catalog_admin and checkout routes -> 403
usr_client = LocalClient()
sign_in(usr_client, "useradmin@secureshop.test", "UserAdmin#Pass2026")
sa_prod, _, _ = usr_client.get("/admin/products")
sa_chk, _, _ = usr_client.get("/checkout")
print(f"REQUEST : user_admin GET /admin/products -> {sa_prod}")
print(f"REQUEST : user_admin GET /checkout -> {sa_chk}")
assert sa_prod == 403 and sa_chk == 403
print("RESULT  : blocked: 403 for all unauthorized role/cross-admin/cart routes (302 for guest GET)")
