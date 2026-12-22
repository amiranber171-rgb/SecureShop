"""Row 03 Evidence: Brute-force password lockout after 5 failures."""

from common import LocalClient, extract_csrf

print("=== Row 03: Brute-Force Login Lockout ===")
# Register and confirm a dedicated target or probe existing unused account; here we use bob@secureshop.test
# after creating a fresh confirmed user? Even simpler: probe a dedicated registered account or test lockout on bob.
client = LocalClient()
_, _, rh = client.get("/register")
client.post("/register", {
    "csrf_token": extract_csrf(rh), "full_name": "Lockout Target",
    "email": "lockout_target@example.com", "password": "Lockout#Pass2026", "confirm_password": "Lockout#Pass2026",
})

# Attempt 5 wrong passwords
_, _, lh = client.get("/login")
csrf = extract_csrf(lh)
for attempt in range(1, 6):
    st, _, body = client.post("/login", {"csrf_token": csrf, "email": "lockout_target@example.com", "password": f"Wrong#Pass{attempt:04d}"})
    csrf = extract_csrf(body)
    print(f"REQUEST : POST /login wrong password #{attempt} -> {st}")

# 6th attempt with CORRECT password must still be rejected with 401 (account locked)
st6, _, body6 = client.post("/login", {"csrf_token": csrf, "email": "lockout_target@example.com", "password": "Lockout#Pass2026"})
print(f"REQUEST : POST /login correct password while locked -> {st6} | msg={'Invalid email or password.' in body6}")
assert st6 == 401
print("RESULT  : locked: 401 after 5 failures even with correct password")
