"""Row 05 Evidence: Session cookie flags, SID rotation on login/2FA, and post-logout replay rejection."""

import os
from common import LocalClient, SERVER_LOG_PATH, extract_csrf, read_latest_otp_for

print("=== Row 05: Session Hijacking & Fixation ===")
client = LocalClient()
st, hdrs, html = client.get("/login")
sid_pre = client.get_cookie("secureshop_session")
set_cookie = hdrs.get("Set-Cookie", "")
print(f"REQUEST : GET /login -> {st} | Set-Cookie={set_cookie}")
assert "HttpOnly" in set_cookie and "SameSite=Lax" in set_cookie and "Max-Age=1800" in set_cookie

# Step 1 login rotates SID
offset = os.path.getsize(SERVER_LOG_PATH) if SERVER_LOG_PATH and os.path.exists(SERVER_LOG_PATH) else 0
client.post("/login", {"csrf_token": extract_csrf(html), "email": "user@secureshop.test", "password": "User#Pass2026"})
sid_pending = client.get_cookie("secureshop_session")
print(f"ROTATE 1: pre-login SID != pending SID -> {sid_pre != sid_pending}")
assert sid_pending != sid_pre

# Step 2 2FA rotates SID again
otp = read_latest_otp_for("user@secureshop.test", min_offset=offset)
_, _, th = client.get("/2fa")
client.post("/2fa", {"csrf_token": extract_csrf(th), "otp_code": otp})
sid_authed = client.get_cookie("secureshop_session")
print(f"ROTATE 2: pending SID != authed SID -> {sid_pending != sid_authed}")
assert sid_authed != sid_pending

# Logout deletes server session; replaying old SID cannot access /profile
_, _, ph = client.get("/profile")
client.post("/logout", {"csrf_token": extract_csrf(ph)})

replay_client = LocalClient(follow_redirects=False)
st_replay, hdrs_replay, _ = replay_client.get("/profile", headers={"Cookie": f"secureshop_session={sid_authed}"})
print(f"REQUEST : GET /profile (replaying logged-out SID) -> {st_replay} Location={hdrs_replay.get('Location')}")
assert st_replay == 302 and "/login" in hdrs_replay.get("Location", "")
print("RESULT  : blocked: HttpOnly/SameSite/Max-Age set, SID rotated twice, old SID redirected (302) after logout")
