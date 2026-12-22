"""Row 11 Evidence: Stored XSS escaped by Jinja2 and strict CSP headers enforced."""

from common import LocalClient, extract_csrf, sign_in

print("=== Row 11: Cross-Site Scripting (XSS) & CSP ===")
admin = LocalClient()
sign_in(admin, "catalog@secureshop.test", "Catalog#Pass2026")
_, _, nh = admin.get("/admin/products/new")
payload = '<script>alert("xss")</script>'
st_add, _, _ = admin.post("/admin/products/new", {
    "csrf_token": extract_csrf(nh),
    "name": f"Probe {payload}",
    "category": "Audio",
    "description": f"Testing XSS escape {payload}",
    "price": "150.00",
    "stock": "3",
    "image": "studio-headphones.svg",
})
print(f"REQUEST : POST /admin/products/new (stored XSS payload) -> {st_add}")

guest = LocalClient()
st_home, hdrs, body = guest.get("/")
raw_present = payload in body
escaped_present = "&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;" in body
csp = hdrs.get("Content-Security-Policy", "")
nosniff = hdrs.get("X-Content-Type-Options", "")
print(f"REQUEST : GET / -> {st_home} | raw_script_present={raw_present} | escaped_present={escaped_present}")
print(f"HEADERS : CSP={csp!r} | X-Content-Type-Options={nosniff!r}")
assert not raw_present and escaped_present and "default-src 'self'" in csp and nosniff == "nosniff"
print("RESULT  : escaped: raw <script> absent, HTML-escaped output, strict CSP & nosniff present")
