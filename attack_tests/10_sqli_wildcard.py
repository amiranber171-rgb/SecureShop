"""Row 10 Evidence: SQL injection and LIKE wildcard abuse blocked by parameterized queries & allowlist."""

import urllib.parse
from common import LocalClient

print("=== Row 10: SQL Injection & Wildcard Abuse ===")
client = LocalClient()

q_sqli = urllib.parse.quote("' OR 1=1 --")
sort_sqli = urllib.parse.quote("price; DROP TABLE users")
st1, _, b1 = client.get(f"/?q={q_sqli}&sort={sort_sqli}")
print(f"REQUEST : GET /?q=' OR 1=1 --&sort=price; DROP TABLE users -> {st1} | empty_state={'No matching products found' in b1}")
assert st1 == 200 and "No matching products found" in b1

st2, _, b2 = client.get("/?q=_")
print(f"REQUEST : GET /?q=_ (escaped LIKE wildcard) -> {st2} | empty_state={'No matching products found' in b2}")
assert st2 == 200 and "No matching products found" in b2

st3, _, b3 = client.get("/?q=%25")
matches_only_75pct = ("Mechanical Compact Keyboard" in b3) and ("Studio Wireless Headphones" not in b3)
print(f"REQUEST : GET /?q=%25 (literal percent search) -> {st3} | matches_only_75pct_item={matches_only_75pct}")
assert st3 == 200 and matches_only_75pct
print("RESULT  : blocked: 200 safe empty/literal results, zero SQL errors or wildcard dump")
