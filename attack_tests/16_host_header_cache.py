"""Row 16 Evidence: Host header ignored in email links and Cache-Control: no-store on signed-in pages."""

import os
import re
import time
from common import LocalClient, SERVER_LOG_PATH, extract_csrf, sign_in

print("=== Row 16: Host Header Poisoning & Cache Leakage ===")
client = LocalClient()
_, _, rh = client.get("/register", headers={"Host": "evil.attacker.example"})
st_reg, _, _ = client.post(
    "/register",
    data={
        "csrf_token": extract_csrf(rh),
        "full_name": "Host Probe",
        "email": "host_ev@example.com",
        "password": "Host#Password2026",
        "confirm_password": "Host#Password2026",
    },
    headers={"Host": "evil.attacker.example"},
)
time.sleep(0.2)
log_text = open(SERVER_LOG_PATH, encoding="utf-8", errors="replace").read()
block = log_text.split("To: host_ev@example.com")[-1][:400]
link_match = re.search(r"(https?://\S+/confirm-email/\S+)", block)
link = link_match.group(1) if link_match else ""
print(f"REQUEST : POST /register (Host: evil.attacker.example) -> {st_reg} | generated_link={link}")
assert link.startswith("http://127.0.0.1:5000/confirm-email/") and "evil.attacker.example" not in link

# Signed-in pages must emit Cache-Control: no-store
authed = LocalClient()
sign_in(authed, "user@secureshop.test", "User#Pass2026")
st_prof, hdrs_prof, _ = authed.get("/profile")
cc = hdrs_prof.get("Cache-Control", "")
print(f"REQUEST : Authenticated GET /profile -> {st_prof} | Cache-Control={cc!r}")
assert st_prof == 200 and "no-store" in cc
print("RESULT  : protected: BASE_URL enforced (Host ignored); Cache-Control: no-store on signed-in pages")
