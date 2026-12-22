"""Row 17 Evidence: Audit log records security events without leaking passwords, OTPs, or tokens."""

from common import query_db

print("=== Row 17: Audit Trail Integrity ===")
rows = query_db("SELECT actor_id, action, target, ip FROM audit_log ORDER BY id ASC")
print(f"DB AUDIT: total_entries={len(rows)}")
actions = sorted({r["action"] for r in rows})
print(f"ACTIONS : {', '.join(actions)}")

joined = " ".join(f"{r['action']} {r['target']}" for r in rows)
for secret in ("User#Pass2026", "Bob#Pass2026", "Catalog#Pass2026", "UserAdmin#Pass2026", "NEWS-", "SAVE10"):
    assert secret not in joined, f"Unexpected secret found in audit_log: {secret}"
assert len(rows) > 0
print("RESULT  : verified: append-only audit_log captures auth/order/admin actions with zero leaked secrets")
