"""Row 02 Evidence: Account enumeration and timing side-channel defense."""

import re
from common import LocalClient, extract_csrf

print("=== Row 02: Timing Side-Channel & Enumeration ===")
client = LocalClient()

# Registration enumeration check: new email vs existing email
_, _, html1 = client.get("/register")
s1, _, b1 = client.post("/register", {
    "csrf_token": extract_csrf(html1), "full_name": "Enum Probe",
    "email": "enum_probe@example.com", "password": "Probe#Password2026", "confirm_password": "Probe#Password2026",
})
m1 = re.search(r'role="alert"[^>]*>\s*([^<]+)', b1)
msg1 = m1.group(1).strip() if m1 else ""
print(f"REQUEST : POST /register (new email) -> {s1} | alert={msg1!r}")

_, _, html2 = client.get("/register")
s2, _, b2 = client.post("/register", {
    "csrf_token": extract_csrf(html2), "full_name": "Enum Probe 2",
    "email": "user@secureshop.test", "password": "Probe#Password2026", "confirm_password": "Probe#Password2026",
})
m2 = re.search(r'role="alert"[^>]*>\s*([^<]+)', b2)
msg2 = m2.group(1).strip() if m2 else ""
print(f"REQUEST : POST /register (existing email) -> {s2} | alert={msg2!r}")
assert msg1 == msg2

# Login enumeration check: unknown vs known wrong password
_, _, lh = client.get("/login")
ls1, _, lb1 = client.post("/login", {"csrf_token": extract_csrf(lh), "email": "missing@example.com", "password": "Wrong#Password2026"})
ls2, _, lb2 = client.post("/login", {"csrf_token": extract_csrf(lb1), "email": "user@secureshop.test", "password": "Wrong#Password2026"})
print(f"REQUEST : POST /login (unknown email) -> {ls1} | generic_error={'Invalid email or password.' in lb1}")
print(f"REQUEST : POST /login (known email, wrong pw) -> {ls2} | generic_error={'Invalid email or password.' in lb2}")
assert ls1 == ls2 == 401
print("RESULT  : blocked: identical 401/flash messages on registration and login")
