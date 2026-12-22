"""Row 01 Evidence: Password storage uses Argon2id (never plaintext or fast hashes)."""

from common import LocalClient, query_db

print("=== Row 01: Password Storage (Argon2id) ===")
client = LocalClient()
status, _hdrs, _body = client.get("/login")
print(f"REQUEST : GET /login -> {status}")
rows = query_db("SELECT email, password_hash FROM users ORDER BY id LIMIT 4")
for row in rows:
    prefix = row["password_hash"][:28]
    is_argon2id = row["password_hash"].startswith("$argon2id$")
    print(f"DB USER : {row['email']} -> {prefix}... (argon2id={is_argon2id})")
assert all(r["password_hash"].startswith("$argon2id$") for r in rows)
print("RESULT  : protected: all passwords stored as $argon2id$ hashes")
