# SecureShop — Attack Evidence & Verification Report (Phase 2)

| Field | Value |
|---|---|
| **Project** | SecureShop — Hardened Mini E-Commerce Web Application |
| **Course** | CET431 — Software Security (Phase 2 Deliverable) |
| **Author / Presenter** | Amir Karem (Individual Submission & Presentation) |
| **Target Under Test** | Local SecureShop Instance (`http://127.0.0.1:5000`, Flask + SQLite) |
| **Verification Date** | 2026-12-22 |
| **Test Stack** | Python `pytest` (`venv`), 17 `urllib` Attack Scripts, 7 Standalone Naive Demos, Live Playwright Chromium |

---

## Executive Summary

This report compiles reproducible, empirical evidence proving that every security control specified in SecureShop's Security Traceability Matrix (`SECURITY_MATRIX.md`) blocks its corresponding attack in practice. Verification was conducted strictly against the local `127.0.0.1:5000` deployment across four independent layers:

1. **Automated Unit, Feature & Abuse Suite (`pytest -v`)**: **20 / 20 tests passed in 17.95s** using an isolated temporary SQLite database, real CSRF tokens (CSRF never disabled), and patched `send_email` capture.
2. **Live Black-Box / Grey-Box Attack Scripts (`attack_tests/01_*.py` .. `17_*.py`)**: **17 / 17 attack scripts** executed cleanly against the running server (`http://127.0.0.1:5000`), refreshing all 17 evidence logs (`evidence/01_*.txt` .. `17_*.txt`). Every simulated attack was blocked, rejected, or safely escaped.
3. **Vulnerable Baseline vs. Hardened App (`attack_tests/naive/naive_*.py`)**: **7 / 7 standalone intentionally vulnerable Flask demos** (isolated, never imported into SecureShop) confirmed that each classic vulnerability succeeds without SecureShop's defense and fails cleanly on SecureShop.
4. **Live End-to-End Browser QA (Playwright Chromium)**: **8 / 8 core user, admin, security, and responsive flows passed** against the live server across desktop (`1366x768`) and mobile (`360x800`) viewports with **0 JavaScript errors**, **0 CSP violations**, **0 asset 404s**, **0px horizontal overflow**, and **0 Python tracebacks**.

---

## 1. Automated Test Suite Results (`pytest -v`)

### 1.1 Execution Command & Environment
- **Command**: `.\venv\Scripts\python.exe -m pytest -v`
- **Test Harness**: Flask `test_client()` initialized via `create_app(config=...)` with a fresh temporary SQLite database per test, full `DbSessionInterface`, full `ROUTE_RULES` deny-by-default guard, and live CSRF verification enabled.
- **Outcome**: **`20 passed in 17.95s`** (0 failed, 0 skipped, 0 warnings).

### 1.2 Complete Test Inventory

#### Functional End-to-End Suite (`tests/test_features.py` — 6/6 PASSED)
| # | Test Function | Verified Behavior | Status |
|---|---|---|---|
| 1 | `test_database_seed_and_constraints` | Seeded 4 users, 8 products, 2 coupons, DB `CHECK`/`UNIQUE`/`FOREIGN KEY` constraints | PASSED |
| 2 | `test_registration_confirmation_and_login_flow` | Registration, generic duplicate message, SHA-256 single-use email token, 2FA OTP login, POST logout | PASSED |
| 3 | `test_catalogue_search_filter_sort_and_cart` | Product list/detail, category filter, escaped search, allowlisted sorts, cart add/update/remove | PASSED |
| 4 | `test_coupons_newsletter_and_checkout_end_to_end` | Newsletter `NEWS-...` coupon, checkout token, atomic store-credit payment, order confirmation & history | PASSED |
| 5 | `test_profile_update_and_password_change_sessions` | Profile updates, read-only email, password change rotating current session & invalidating other sessions | PASSED |
| 6 | `test_admin_panels_and_all_pages_render_cleanly` | `user_admin` and `catalog_admin` CRUD/deactivation flows, favicon, CSS overflow/CSP regression checks | PASSED |

#### Security Abuse & Hardening Suite (`tests/test_security.py` — 14/14 PASSED)
| # | Test Function | Attack / Control Verified | Status |
|---|---|---|---|
| 7 | `test_passwords_stored_as_argon2id` | All user passwords stored as `$argon2id$` hashes, never plaintext/MD5/SHA-256 | PASSED |
| 8 | `test_long_email_over_254_rejected` | Emails >254 chars (or >64-char local part) rejected before normalization/truncation | PASSED |
| 9 | `test_bad_quantities_rejected` | Rejects `0`, `-1`, `1.5`, `1e3`, `abc`, empty, `>99`, and `>stock` | PASSED |
| 10 | `test_money_decimal_parsing_and_may_modify_user` | `Decimal` piaster conversion (rejects 3 decimals/negatives) + `may_modify_user()` separation of duties | PASSED |
| 11 | `test_session_cookie_flags_rotation_and_logout_invalidation` | `HttpOnly`, `SameSite=Lax`, `Max-Age=1800`, rotation on password + 2FA, old cookie rejected post-logout | PASSED |
| 12 | `test_2fa_forged_user_id_and_otp_lockout_survives_relogin` | Forged `user_id` ignored on `/2fa`; 5 wrong OTPs lock account for 15 min; `otp_attempts` survives re-login | PASSED |
| 13 | `test_post_without_csrf_and_unlisted_route_and_extra_fields` | Missing/invalid CSRF -> `400`; unlisted endpoint -> `403`; injected `role`/`credit` ignored | PASSED |
| 14 | `test_http_bad_quantities_and_price_tampering_and_sqli_search` | Tampered client price/total ignored; SQLi search strings & invalid sort safely neutralized | PASSED |
| 15 | `test_coupon_stacking_reuse_other_owner_and_total_floor` | Blocks `A->A`, `A->B->A`, post-order reuse, using another user's `NEWS-` code, and negative totals | PASSED |
| 16 | `test_checkout_confirmation_without_paying_insufficient_credit_double_submit_and_rollback` | Blocks unpaid `/order-confirmation`, insufficient credit, duplicate `checkout_token`, and rolls back mid-checkout errors | PASSED |
| 17 | `test_idor_on_orders_and_cross_role_authorization` | Cross-user `/orders/<id>` -> `404`; customer on `/admin/*` -> `403`; cross-admin & admin cart -> `403`; self-edit -> `403` | PASSED |
| 18 | `test_stored_xss_escaped_headers_password_lockout_and_audit_sanitization` | Stored XSS escaped; strict CSP/nosniff/no-store headers; 5-strike password lockout; zero secrets in `audit_log` | PASSED |
| 19 | `test_session_timeouts_empty_sessions_and_host_header_protection` | 30m idle & 8h absolute timeout; empty sessions not persisted; poisoned `Host` header ignored via `BASE_URL` | PASSED |
| 20 | `test_product_image_allowlist_guest_admin_redirect_and_dev_mode_2fa_hint` | Blocks path traversal in `products.image`; guest `/admin/*` redirected to `/login`; 2FA terminal hint gated to dev mode | PASSED |

---

## 2. Live Attack Script Evidence (`attack_tests/01` .. `17`)

All 17 scripts in `attack_tests/` were executed sequentially against a freshly seeded live server (`python database.py --reset`, `python app.py` on `http://127.0.0.1:5000`) with `SECURESHOP_LOG` pointed to the server terminal log so scripts could parse real confirmation links and 2FA OTPs without bypassing authentication. Below are the verbatim captured outputs from `evidence/01_*.txt` .. `evidence/17_*.txt`.

### Row 01 — Password Storage (Argon2id)
- **Script / Evidence**: `attack_tests/01_password_storage.py` -> `evidence/01_password_storage.txt`
- **Defense**: `security.hash_password` / `security.verify_password` (`argon2.PasswordHasher`, Argon2id `v=19, m=65536, t=3`).
```text
=== Row 01: Password Storage (Argon2id) ===
REQUEST : GET /login -> 200
DB USER : user@secureshop.test -> $argon2id$v=19$m=65536,t=3,p... (argon2id=True)
DB USER : bob@secureshop.test -> $argon2id$v=19$m=65536,t=3,p... (argon2id=True)
DB USER : catalog@secureshop.test -> $argon2id$v=19$m=65536,t=3,p... (argon2id=True)
DB USER : useradmin@secureshop.test -> $argon2id$v=19$m=65536,t=3,p... (argon2id=True)
RESULT  : protected: all passwords stored as $argon2id$ hashes
```

### Row 02 — Timing Side-Channel & Account Enumeration
- **Script / Evidence**: `attack_tests/02_timing_enumeration.py` -> `evidence/02_timing_enumeration.txt`
- **Defense**: Identical registration notice regardless of email existence; `DUMMY_PASSWORD_HASH` verified for missing/locked accounts in `routes_auth._verify_login_credentials`.
```text
=== Row 02: Timing Side-Channel & Enumeration ===
REQUEST : POST /register (new email) -> 200 | alert='If your email is eligible, check your inbox for a confirmation link.'
REQUEST : POST /register (existing email) -> 200 | alert='If your email is eligible, check your inbox for a confirmation link.'
REQUEST : POST /login (unknown email) -> 401 | generic_error=True
REQUEST : POST /login (known email, wrong pw) -> 401 | generic_error=True
RESULT  : blocked: identical 401/flash messages on registration and login
```

### Row 03 — Brute-Force Login Lockout
- **Script / Evidence**: `attack_tests/03_brute_force_login.py` -> `evidence/03_brute_force_login.txt`
- **Defense**: `security.record_failed_password` locks the account for 15 minutes after 5 consecutive failures; subsequent attempts with the valid password return `401` with the same generic message.
```text
=== Row 03: Brute-Force Login Lockout ===
REQUEST : POST /login wrong password #1 -> 401
REQUEST : POST /login wrong password #2 -> 401
REQUEST : POST /login wrong password #3 -> 401
REQUEST : POST /login wrong password #4 -> 401
REQUEST : POST /login wrong password #5 -> 401
REQUEST : POST /login correct password while locked -> 401 | msg=True
RESULT  : locked: 401 after 5 failures even with correct password
```

### Row 04 — 2FA OTP Bypass & Brute Force
- **Script / Evidence**: `attack_tests/04_2fa_otp_bypass.py` -> `evidence/04_2fa_otp_bypass.txt`
- **Defense**: Server-side `session['pending_user_id']` (ignores any client `user_id`), atomic `UPDATE users SET otp_attempts = otp_attempts + 1 WHERE id = ? AND otp_attempts < 5`, counter never reset by re-login.
```text
=== Row 04: 2FA OTP Bypass & Brute Force ===
NAIVE   : POST /2fa (forged cookie pending_user_id=1) -> 200 {"authenticated_as_user_id":"1","bypass":true}
REQUEST : POST /2fa (forged user_id=1 without server pending session) -> 403
REQUEST : POST /2fa forged user_id=1 wrong OTP #1 -> 401
REQUEST : POST /2fa forged user_id=1 wrong OTP #2 -> 401
REQUEST : POST /2fa forged user_id=1 wrong OTP #3 -> 401
DB CHECK: bob otp_attempts after re-login = 3 (preserved, not reset)
RESULT  : blocked: 403 without session, 401 on forged user_id, otp_attempts preserved across re-login
```

### Row 05 — Session Hijacking & Session Fixation
- **Script / Evidence**: `attack_tests/05_session_hijacking_fixation.py` -> `evidence/05_session_hijacking_fixation.txt`
- **Defense**: `DbSessionInterface` issues 32-byte `secrets.token_urlsafe(32)` cookies (`HttpOnly; SameSite=Lax; Max-Age=1800`), stores SHA-256 hash in SQLite `sessions`, rotates session ID on password success and again on 2FA success, and deletes the DB row on POST `/logout`.
```text
=== Row 05: Session Hijacking & Fixation ===
REQUEST : GET /login -> 200 | Set-Cookie=secureshop_session=KZJG_o-bOFe2CMvuDZgdIJE5lyGyIqsJUDojN2TQZH0; Expires=Tue, 22 Dec 2026 16:12:23 GMT; Max-Age=1800; HttpOnly; Path=/; SameSite=Lax
ROTATE 1: pre-login SID != pending SID -> True
ROTATE 2: pending SID != authed SID -> True
REQUEST : GET /profile (replaying logged-out SID) -> 302 Location=/login
RESULT  : blocked: HttpOnly/SameSite/Max-Age set, SID rotated twice, old SID redirected (302) after logout
```

### Row 06 — Cross-Site Request Forgery (CSRF)
- **Script / Evidence**: `attack_tests/06_csrf.py` -> `evidence/06_csrf.txt`
- **Defense**: Per-session CSRF secret verified on every `POST` in `security.enforce_access_guard` via `hmac.compare_digest`.
```text
=== Row 06: Cross-Site Request Forgery (CSRF) ===
REQUEST : POST /profile (missing csrf_token) -> 400
REQUEST : POST /cart/add (forged csrf_token) -> 400
RESULT  : rejected: 400 Bad Request on missing or forged CSRF token
```

### Row 07 — Broken Access Control (Vertical & Horizontal Role Isolation)
- **Script / Evidence**: `attack_tests/07_broken_access_control.py` -> `evidence/07_broken_access_control.txt`
- **Defense**: Deny-by-default `ROUTE_RULES` and `ROLE_PERMISSIONS` enforced in `before_request`, reloading `role` and `is_active` from SQLite on every request.
```text
=== Row 07: Broken Access Control ===
REQUEST : Guest GET /admin/users -> 302 Location=/login
REQUEST : Guest POST /admin/users/1/credit -> 403
REQUEST : Customer GET /admin/users -> 403
REQUEST : Customer POST /admin/products/new -> 403
REQUEST : catalog_admin GET /admin/users -> 403
REQUEST : catalog_admin GET /cart -> 403
REQUEST : user_admin GET /admin/products -> 403
REQUEST : user_admin GET /checkout -> 403
RESULT  : blocked: 403 for all unauthorized role/cross-admin/cart routes (302 for guest GET)
```

### Row 08 — Separation of Duties (`user_admin` Self-Modification)
- **Script / Evidence**: `attack_tests/08_separation_of_duties.py` -> `evidence/08_separation_of_duties.txt`
- **Defense**: `security.may_modify_user(actor, target)` refuses any role change, credit grant, or status toggle where `actor['id'] == target['id']`.
```text
=== Row 08: Separation of Duties ===
REQUEST : POST /admin/users/4/role (self) -> 403
REQUEST : POST /admin/users/4/credit (self) -> 403
REQUEST : POST /admin/users/4/toggle (self) -> 403
RESULT  : blocked: 403 on self role, credit, and deactivation
```

### Row 09 — IDOR on Orders & Skipping Payment Confirmation
- **Script / Evidence**: `attack_tests/09_idor_orders.py` -> `evidence/09_idor_orders.txt`
- **Defense**: `routes_shop.order_detail` filters `WHERE id = ? AND user_id = ?`; `routes_shop.order_confirmation` reads only `session['last_order_id']`, verifies ownership and `status = 'CONFIRMED'`, otherwise redirects to `/cart`.
```text
=== Row 09: IDOR on Orders & Skipping Payment ===
NAIVE   : GET /orders/1 (unowned IDOR) -> 200 {"id":1,"owner_email":"user@secureshop.test","owner_id":1,"total_egp":634.0}
NAIVE   : GET /order-confirmation?order_id=999 (unpaid) -> 200 {"message":"Order confirmed without payment!","order_id":"999","status":"CONFIRMED"}
REQUEST : Bob GET /orders/1 (Alice's order) -> 404
REQUEST : Bob GET /order-confirmation (unpaid) -> 302 Location=/cart
RESULT  : blocked: 404 on another user's order, 302 redirect to /cart on unpaid confirmation
```

### Row 10 — SQL Injection & `LIKE` Wildcard Abuse
- **Script / Evidence**: `attack_tests/10_sqli_wildcard.py` -> `evidence/10_sqli_wildcard.txt`
- **Defense**: Parameterized `?` queries everywhere, static `SORT_QUERIES` allowlist, and `services.escape_like` with `LIKE ? ESCAPE '\'`.
```text
=== Row 10: SQL Injection & Wildcard Abuse ===
REQUEST : GET /?q=' OR 1=1 --&sort=price; DROP TABLE users -> 200 | empty_state=True
REQUEST : GET /?q=_ (escaped LIKE wildcard) -> 200 | empty_state=True
REQUEST : GET /?q=%25 (literal percent search) -> 200 | matches_only_75pct_item=True
RESULT  : blocked: 200 safe empty/literal results, zero SQL errors or wildcard dump
```

### Row 11 — Cross-Site Scripting (XSS) & Content Security Policy
- **Script / Evidence**: `attack_tests/11_xss_csp.py` -> `evidence/11_xss_csp.txt`
- **Defense**: Jinja2 auto-escaping (zero `|safe` usage) plus strict CSP (`default-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`) and `X-Content-Type-Options: nosniff`.
```text
=== Row 11: Cross-Site Scripting (XSS) & CSP ===
REQUEST : POST /admin/products/new (stored XSS payload) -> 200
REQUEST : GET / -> 200 | raw_script_present=False | escaped_present=True
HEADERS : CSP="default-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'" | X-Content-Type-Options='nosniff'
RESULT  : escaped: raw <script> absent, HTML-escaped output, strict CSP & nosniff present
```

### Row 12 — Mass Assignment & Price Tampering
- **Script / Evidence**: `attack_tests/12_mass_assignment_price_tampering.py` -> `evidence/12_mass_assignment_price_tampering.txt`
- **Defense**: Routes read only explicit allowlisted form fields; cart stores only `{product_id: quantity}` and checkout computes all unit prices and totals exclusively from SQLite.
```text
=== Row 12: Mass Assignment & Price Tampering ===
NAIVE   : POST /checkout (price=1) -> 200 {"charged_egp":1.0,"product_id":"1","status":"CONFIRMED"}
REQUEST : POST /cart/add (price=1, total=1) -> 200 | db_price_1850_shown=True
REQUEST : POST /register (role=user_admin, credit=999999) -> 200 | db_role=user db_credit=0
RESULT  : ignored: DB price 1850.00 EGP enforced; injected role/credit ignored (user, 0)
```

### Row 13 — Input Validation & DoS Bounds
- **Script / Evidence**: `attack_tests/13_input_validation_dos.py` -> `evidence/13_input_validation_dos.txt`
- **Defense**: Strict email length cap (`<=254` raw, `<=64` local), ASCII-digit quantity `1..99`, product image filename allowlist (`validate_product_image`), and `MAX_CONTENT_LENGTH = 64 * 1024`.
```text
=== Row 13: Input Validation & DoS Bounds ===
NAIVE   : POST /checkout (quantity=-5) -> 200 {"new_credit":2900,"quantity":-5,"status":"CONFIRMED","total":-1900}
NAIVE   : POST /register (267-char email) -> 201 {"collided_with_admin":true,"raw_len":267,"stored_email":"admin@secureshop.test"}
REQUEST : POST /cart/add quantity=-5 -> 400 | quantity=1.5 -> 400
REQUEST : POST /register (255-char email) -> 400
REQUEST : POST /admin/products/new image=../../app.py -> 400
REQUEST : POST /profile 70KB payload -> 413
RESULT  : rejected: 400 on bad quantity/255-char email/image traversal; 413 on >64KB body
```

### Row 14 — Coupon Stacking, Alternation & Replay
- **Script / Evidence**: `attack_tests/14_coupon_stacking_replay.py` -> `evidence/14_coupon_stacking_replay.txt`
- **Defense**: Deduplicated coupon ID set (max 2 per order), `coupon_redemptions` `UNIQUE(user_id, coupon_id)`, per-user ownership checks for `NEWS-...`, and `discount = min(sum, subtotal)`.
```text
=== Row 14: Coupon Stacking, Alternation & Replay ===
NAIVE   : POST /apply-coupon A->B->A -> 200 {"applied":["SAVE10","WELCOME50","SAVE10"],"total_discount":250}
REQUEST : SAVE10 -> 200 | SAVE10 duplicate -> 400 | WELCOME50 -> 200 | SAVE10 alternating -> 400
REQUEST : POST /coupons/apply SAVE10 after redemption -> 400
RESULT  : rejected: 400 on duplicate, alternating (A->B->A), and post-order coupon reuse
```

### Row 15 — Checkout Double Submit & Insufficient Credit
- **Script / Evidence**: `attack_tests/15_checkout_double_submit_race.py` -> `evidence/15_checkout_double_submit_race.txt`
- **Defense**: Single `BEGIN IMMEDIATE` transaction in `services.place_order`, `UNIQUE` `checkout_token`, atomic `WHERE credit >= ?` and `WHERE stock >= ?`, strict `PENDING -> PAID -> CONFIRMED` state machine, full rollback on any failure.
```text
=== Row 15: Checkout Double Submit & Insufficient Credit ===
REQUEST : POST /checkout (1850 EGP with 1000 EGP credit) -> 400
REQUEST : POST /checkout #1 -> 200 | POST /checkout #2 (same token) -> 400 | bob_orders=1
RESULT  : blocked: 400 on insufficient credit (no state change) and 400 on duplicate checkout submit
```

### Row 16 — Host Header Poisoning & Browser Cache Leakage
- **Script / Evidence**: `attack_tests/16_host_header_cache.py` -> `evidence/16_host_header_cache.txt`
- **Defense**: `security.build_external_url` always constructs links from `BASE_URL` (ignoring `Host` header); `security.apply_security_headers` sets `Cache-Control: no-store` on all authenticated responses.
```text
=== Row 16: Host Header Poisoning & Cache Leakage ===
REQUEST : POST /register (Host: evil.attacker.example) -> 200 | generated_link=http://127.0.0.1:5000/confirm-email/ECdJSX1BI_vHqxWs5vfPlvRez6M4l36fmjE8sh4i2B0
REQUEST : Authenticated GET /profile -> 200 | Cache-Control='no-store'
RESULT  : protected: BASE_URL enforced (Host ignored); Cache-Control: no-store on signed-in pages
```

### Row 17 — Audit Trail Integrity
- **Script / Evidence**: `attack_tests/17_audit_trail_integrity.py` -> `evidence/17_audit_trail_integrity.txt`
- **Defense**: Append-only `audit_log` written by `security.log_audit` capturing `actor_id`, `action`, sanitized `target`, `ip`, and `created_at` with zero passwords, OTP codes, or session/email tokens.
```text
=== Row 17: Audit Trail Integrity ===
DB AUDIT: total_entries=34
ACTIONS : account_locked, admin_product_created, login_2fa_failed, login_failed, login_success, logout, order_placed, user_registered
RESULT  : verified: append-only audit_log captures auth/order/admin actions with zero leaked secrets
```

---

## 3. Naive Vulnerable Demos vs. SecureShop Comparisons (All 7 Demos)

To prove each vulnerability is real and exploitable without proper server-side controls, 7 minimal standalone Flask apps (<60 lines each, clearly labeled `VULNERABLE`, isolated under `attack_tests/naive/`, and never imported by `app.py`) were executed via Flask's `test_client()` and contrasted directly with SecureShop's behavior.

| # | Vulnerability & Naive Demo File | Attack Payload | Naive App Outcome (Vulnerable) | SecureShop Outcome (Hardened) | Why SecureShop Blocks It |
|---|---|---|---|---|---|
| 1 | **Price Tampering** (`attack_tests/naive/naive_price_tampering.py`) | `POST /checkout` with `price=1` for an 1850 EGP item | **`200 OK`**: `{"charged_egp":1.0,"product_id":"1","status":"CONFIRMED"}` | **`200 OK` (tamper ignored)**: cart & checkout display & charge **`1850.00 EGP`** (`evidence/12_*.txt`) | Cart stores only `{product_id: qty}`; `services._load_checkout_items` reads authoritative `products.price` from SQLite. |
| 2 | **Negative Quantity** (`attack_tests/naive/naive_negative_quantity.py`) | `POST /checkout` with `quantity=-5` | **`200 OK`**: `{"new_credit":2900,"quantity":-5,"status":"CONFIRMED","total":-1900}` (credits attacker's wallet!) | **`400 Bad Request`** on `quantity=-5` and `quantity=1.5`; cart unchanged (`evidence/13_*.txt`) | `security.validate_quantity` enforces strict ASCII digits `1..99` and `<= stock`; DB `CHECK(quantity > 0)` enforces floor. |
| 3 | **Coupon Alternation (`A->B->A`)** (`attack_tests/naive/naive_coupon_alternation.py`) | Apply `SAVE10` -> `WELCOME50` -> `SAVE10` | **`200 OK`**: `{"applied":["SAVE10","WELCOME50","SAVE10"],"total_discount":250}` | **`400 Bad Request`** on duplicate & alternating `SAVE10` (`evidence/14_*.txt`) | Coupons stored as a deduplicated set (max 2); `coupon_redemptions` enforces `UNIQUE(user_id, coupon_id)` on commit. |
| 4 | **Email Truncation Collision** (`attack_tests/naive/naive_email_truncation.py`) | `POST /register` with 267-char email (`admin@secureshop.test` + spaces + `@evil.test`) | **`201 Created`**: `{"collided_with_admin":true,"raw_len":267,"stored_email":"admin@secureshop.test"}` | **`400 Bad Request`** on 255-char email (`evidence/13_*.txt`) | `security.validate_email` rejects raw input `>254` chars (or local part `>64`) *before* any trimming or normalization; never truncates. |
| 5 | **Skipping Payment Confirmation** (`attack_tests/naive/naive_skip_payment.py`) | `GET /order-confirmation?order_id=999` without paying | **`200 OK`**: `{"message":"Order confirmed without payment!","order_id":"999","status":"CONFIRMED"}` | **`302 Found` -> `/cart`** (`evidence/09_*.txt`) | `routes_shop.order_confirmation` accepts no query params; requires `session['last_order_id']`, matching `user_id`, and `status = 'CONFIRMED'`. |
| 6 | **2FA Forged User ID in Cookie** (`attack_tests/naive/naive_2fa_cookie_uid.py`) | `POST /2fa` with forged `pending_user_id=1` cookie/field | **`200 OK`**: `{"authenticated_as_user_id":"1","bypass":true}` | **`403 Forbidden`** without server pending session; **`401 Unauthorized`** with forged `user_id` (`evidence/04_*.txt`) | `pending_user_id` lives exclusively inside the server-side SQLite session; client-supplied `user_id` fields are never read. |
| 7 | **IDOR on Customer Orders** (`attack_tests/naive/naive_idor_orders.py`) | Bob sends `GET /orders/1` (Alice's order) | **`200 OK`**: `{"id":1,"owner_email":"user@secureshop.test","owner_id":1,"total_egp":634.0}` | **`404 Not Found`** (`evidence/09_*.txt`) | `routes_shop.order_detail` executes `SELECT ... FROM orders WHERE id = ? AND user_id = ?`, hiding unowned orders as 404. |

---

## 4. Live Browser End-to-End QA Results (Step 2 — Playwright Chromium)

Following the automated suite, SecureShop was reset (`python database.py --reset`), started on `http://127.0.0.1:5000`, and exercised end-to-end in real Chromium via Playwright across all 8 required Phase 2 workflows.

| # | Browser Flow | Verified Actions & Observations | Result |
|---|---|---|---|
| 1 | **Authentication & 2FA** | Registered fresh user `amir_qa@example.com`, read confirmation link from server stdout, confirmed email, completed Step-1 login, confirmed wrong OTP (`000000`) failed with `401` (`"Invalid or expired verification code."`), entered valid OTP (`495176`) from stdout, logged in as `Amir QA`, submitted POST `/logout`, and replayed the logged-out cookie in a separate browser context -> redirected `/profile` to `/login`. | **PASS** |
| 2 | **Catalogue, Search, Filter & Sort** | Verified all 8 seeded products rendered; filtered `Audio` (3 items), `Accessories` (3 items), `Workspace` (2 items); searched `"Headphones"` (1 match), `' OR 1=1 --` (0 matches), `<script>alert(1)</script>` (0 matches, 0 JS dialogs), `_` (0 matches); verified all 4 sort modes (`featured`, `price_asc`, `price_desc`, `name_asc`); opened `/product/1` (`200`); verified `/product/9999` (`404`) and deactivated `/product/9` (`404`). | **PASS** |
| 3 | **Shopping Cart & Input Validation** | Added Adjustable Laptop Stand qty 2 (`760.00 EGP`); submitted invalid quantities `0`, `-1`, `100`, and `abc` -> all rejected with `400` and cart stayed at `2`; updated qty to `1` (`380.00 EGP`); removed item (`Your cart is empty`); re-added qty `2` as guest and confirmed cart persisted across Alice's login (`user@secureshop.test`). | **PASS** |
| 4 | **Coupons & Newsletter** | Subscribed Alice to newsletter -> issued personal `NEWS-34D93BE8` (10% off); applied at `/checkout`; verified duplicate `NEWS-34D93BE8` blocked (`400`); applied `WELCOME50` (50 EGP off); verified alternating `NEWS-34D93BE8` blocked (`400`); verified final discounted total `634.00 EGP`. | **PASS** |
| 5 | **Checkout, Orders & IDOR Check** | Completed checkout with store credit -> verified `/order-confirmation` (`634.00 EGP`), `/orders` (1 order), `/orders/1` (`Adjustable Laptop Stand`); logged in as Bob (`bob@secureshop.test`, OTP `697029`) and requested `/orders/1` -> `404` (IDOR blocked). | **PASS** |
| 6 | **User Account (Profile & Password)** | Confirmed email input `#field-email` has `readonly` attribute; updated full name (`Amir Karem QA`), address (`10 Smart Village, Giza`), and phone (`+201009998877`); changed password (`AmirQa#Pass2026` -> `AmirQa#NewPass2026`) and verified `secureshop_session` cookie rotated (`sidBeforePw !== sidAfterPw`). | **PASS** |
| 7 | **Admin Panel & RBAC Isolation** | Verified normal customer Alice got `403` on `/admin/users`, `/admin/products`, `/admin/coupons`. Logged in as `user_admin` (OTP `410512`): verified invalid credit `-5` & `10001` rejected (`400`), valid `+50.00` raised Bob to `1050.00 EGP`, role change & restore worked, self-edit (`role`/`credit`/`toggle`) returned `403`, `/cart` & `/admin/products` returned `403`. Logged in as `catalog_admin` (OTP `672934`): verified image traversal (`../../app.py`) rejected (`400`), created/edited/deactivated product `Acoustic Desk Mat` (deactivated `/product/9` -> `404`), created/edited/deactivated coupon `WINTER15`, and verified `/admin/users` & `/cart` returned `403`. | **PASS** |
| 8 | **Responsive & Browser Health** | Inspected `/`, `/product/1`, `/cart`, `/login`, `/register`, `/orders`, `/orders/1`, `/profile`, `/admin/users`, `/admin/products`, and `/admin/coupons` at **`1366x768`** and **`360x800`**: **`0px`** horizontal overflow across every page, **`0`** broken images, **`0`** JS console errors, **`0`** CSP violations, **`0`** asset/favicon 404s, and **`0`** server tracebacks/500s. | **PASS** |

---

## 5. Reproducibility Commands (Windows PowerShell)

To reproduce all evidence cleanly on a local machine (never targeting any non-localhost host):

```powershell
# 1. Reset seeded SQLite database
.\venv\Scripts\python.exe database.py --reset

# 2. Run automated feature & security test suite (no server required)
.\venv\Scripts\python.exe -m pytest -v

# 3. Start local server in Terminal 1 (stdout prints confirmation links & 2FA OTPs)
.\venv\Scripts\python.exe app.py *>&1 | Tee-Object -FilePath server_live.log

# 4. Run all 17 live attack scripts in Terminal 2
$env:SECURESHOP_LOG = "$PWD\server_live.log"
Get-ChildItem attack_tests\*.py | Sort-Object Name | ForEach-Object {
    .\venv\Scripts\python.exe $_.FullName
}
```

### Artifact Index
- **Automated Tests**: `tests/test_features.py`, `tests/test_security.py`
- **Live Attack Scripts**: `attack_tests/01_password_storage.py` .. `attack_tests/17_audit_trail_integrity.py`
- **Captured Outputs**: `evidence/01_password_storage.txt` .. `evidence/17_audit_trail_integrity.txt`
- **Isolated Vulnerable Baselines**: `attack_tests/naive/naive_*.py` (7 standalone apps)
- **Visual QA Captures**: `qa_screenshots/360x800/`, `qa_screenshots/768x1024/`, `qa_screenshots/1366x768/` (45 PNGs)
