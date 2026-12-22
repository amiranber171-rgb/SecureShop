# SecureShop — Security Design Report

| Field | Value |
|---|---|
| **Project** | SecureShop (Hardened E-Commerce Web Application) |
| **Course** | CET431 — Software Security (Phase 2 Submission & Presentation) |
| **Author / Presenter** | Amir Karem (Individual Submission & Presentation) |
| **Repository Root** | `D:\Software security\SecureShop` |
| **Target Stack** | Python 3.11.9, Flask 3.1.3, SQLite (`sqlite3`), Jinja2 3.1.6, argon2-cffi 25.1.0, local Bootstrap 5.3.3 |
| **Verification Date** | December 22, 2026 |

---

## 1. Executive Summary & Design Philosophy

SecureShop is a compact, defensive-by-design e-commerce web application engineered for CET431 Software Security. Rather than layering security onto a conventional web store after the fact, every subsystem—routing, session persistence, authentication, database transactions, input parsing, HTML rendering, and administrative workflows—is structured around four core engineering principles:

1. **Fail-Closed Defaults**: Every registered Flask endpoint must appear explicitly in `security.ROUTE_RULES`. Any endpoint omitted from the central policy dictionary is automatically rejected with HTTP `403 Forbidden` before its handler executes.
2. **Server-Side Authority**: Sensitive state (user identity, role, active status, product prices, stock levels, applied coupons, checkout tokens, and 2FA pending user IDs) lives exclusively on the server in SQLite. Client cookies carry only an opaque 32-byte random session identifier, and client forms are never trusted for prices, totals, roles, or credit.
3. **Transactional Atomicity**: Financial and inventory operations execute inside explicit `BEGIN IMMEDIATE` SQLite transactions with conditional `WHERE` guards (`credit >= ?`, `stock >= ?`, `otp_attempts < 5`, `status = ?`), guaranteeing all-or-nothing integrity and eliminating race-condition overspending or partial commits.
4. **Auditability & Oral Explainability**: The codebase uses zero ORMs, zero third-party auth/form plugins, and zero metaprogramming. All routes are partitioned cleanly into three Flask Blueprints (`routes_auth.py`, `routes_shop.py`, `routes_admin.py`) backed by `security.py`, `services.py`, and `database.py`, with every function (outside the `create_app` container) kept to 40 lines or fewer and documented with docstrings and attack-named comments.

---

## 2. System Architecture

### 2.1 High-Level Request Lifecycle & Trust Boundaries

Every HTTP request enters Flask through `app.py`, traverses the central security gate in `security.py`, executes inside its assigned Blueprint and business-logic service, persists changes in SQLite (`instance/secureshop.db`), and exits through strict response header hardening.

```mermaid
flowchart TD
    Browser["Browser / HTTP Client\n(Untrusted Input & Cookies)"]

    subgraph TB1["Trust Boundary 1: HTTP Edge"]
        App["app.py\nApplication Factory & Error Handlers\n(MAX_CONTENT_LENGTH = 64 KB, DEBUG = False)"]
        Sess["security.DbSessionInterface\nOpaque 32-byte Cookie -> SHA-256 Lookup\n(30m Idle / 8h Absolute Timeout)"]
        Guard["security.enforce_access_guard (before_request)\n1. Reload user from DB (role/active/lockout)\n2. Check ROUTE_RULES (Deny-by-Default -> 403)\n3. Verify CSRF Token (hmac.compare_digest -> 400)"]
    end

    subgraph TB2["Trust Boundary 2: Role-Segmented Blueprints"]
        AuthBP["routes_auth.py\nRegister, Confirm, Login, 2FA,\nLogout, Profile, Change Password"]
        ShopBP["routes_shop.py\nCatalogue, Product Detail, Cart,\nCoupons, Newsletter, Checkout, Orders"]
        AdminBP["routes_admin.py\nuser_admin (Users/Roles/Credit)\ncatalog_admin (Products/Coupons)"]
    end

    subgraph TB3["Trust Boundary 3: Domain Services & Persistence"]
        Services["services.py\nAllowlisted Sort Queries, Cart Valuation,\nCoupon Rules, Atomic Checkout, State Machine"]
        DB["database.py -> SQLite (instance/secureshop.db)\nisolation_level=None, PRAGMA foreign_keys=ON,\nCHECK / UNIQUE / FK Constraints, Audit Log"]
    end

    subgraph TB4["Trust Boundary 4: Out-of-Band & Response Hardening"]
        Email["security.send_email()\nSimulated Terminal Delivery\n(BASE_URL Links & 6-digit OTPs)"]
        Headers["security.apply_security_headers (after_request)\nStrict CSP, nosniff, Referrer-Policy,\nCache-Control: no-store (Signed-In)"]
    end

    Browser -->|HTTP Request| App
    App --> Sess --> Guard
    Guard --> AuthBP
    Guard --> ShopBP
    Guard --> AdminBP
    AuthBP --> DB
    AuthBP --> Email
    ShopBP --> Services --> DB
    AdminBP --> Services
    AdminBP --> DB
    AuthBP --> Headers
    ShopBP --> Headers
    AdminBP --> Headers
    Headers -->|Auto-Escaped HTML + Hardened Cookie| Browser
```

### 2.2 Atomic Checkout & Order State Machine

Checkout (`routes_shop.py:checkout` -> `services.py:place_order`) enforces a single `BEGIN IMMEDIATE` SQLite transaction and strict forward-only transitions via `services.py:transition`. Any validation error, insufficient credit/stock check (`rowcount != 1`), duplicate `checkout_token` (`IntegrityError`), or runtime exception triggers a full `ROLLBACK`.

```mermaid
stateDiagram-v2
    [*] --> CheckoutGET: GET /checkout\nGenerate random checkout_token in session
    CheckoutGET --> TxBegin: POST /checkout\nVerify CSRF + single-use checkout_token
    TxBegin --> PENDING: BEGIN IMMEDIATE\nReload active products & re-validate coupons\nINSERT orders (status='PENDING', UNIQUE checkout_token)
    PENDING --> PAID: UPDATE users SET credit = credit - ?\nWHERE id = ? AND is_active = 1 AND credit >= ?\ntransition(order_id, 'PENDING', 'PAID')
    PAID --> CONFIRMED: UPDATE products SET stock = stock - ?\nWHERE id = ? AND is_active = 1 AND stock >= ?\nINSERT order_items & coupon_redemptions\ntransition(order_id, 'PAID', 'CONFIRMED')
    CONFIRMED --> [*]: log_audit() + COMMIT\nClear cart/coupons, set session['last_order_id']\nRedirect -> GET /order-confirmation
    PENDING --> Rollback: Insufficient credit / Error
    PAID --> Rollback: Insufficient stock / Redemption conflict / Error
    Rollback --> [*]: ROLLBACK (zero credit, stock, or order mutation)
```

### 2.3 Module & Blueprint Responsibility Map

| File | Responsibility | Key Functions / Classes |
|---|---|---|
| `app.py` | Concise application factory (`create_app`), DB teardown rollback, Jinja global registration, Blueprint wiring, styled error pages (`400`, `403`, `404`, `413`, `500`) | `create_app`, `product_image_path`, `format_timestamp`, `_register_error_handlers` |
| `routes_auth.py` | Customer registration, SHA-256 email confirmation, login step 1, 2FA verification step 2, logout, profile updates, password rotation | `register`, `confirm_email`, `login`, `verify_2fa`, `logout`, `profile`, `change_password` |
| `routes_shop.py` | Storefront browsing, search/filter/sort, product detail, session cart CRUD, coupon apply/remove, newsletter signup, atomic checkout, order confirmation & history | `catalogue`, `product_detail`, `cart_view`, `cart_add`, `cart_update`, `cart_remove`, `apply_coupon`, `remove_coupon`, `newsletter_subscribe`, `checkout`, `order_confirmation`, `orders_list`, `order_detail` |
| `routes_admin.py` | Role-separated administration for `user_admin` (users, roles, store credit, activation/deactivation) and `catalog_admin` (products, allowlisted illustrations, coupons) | `admin_users`, `admin_user_role`, `admin_user_credit`, `admin_user_toggle`, `admin_products`, `admin_product_new`, `admin_product_edit`, `admin_product_deactivate`, `admin_coupons`, `admin_coupon_new`, `admin_coupon_edit`, `admin_coupon_deactivate` |
| `security.py` | Server-side SQLite sessions, deny-by-default central guard, CSRF, Argon2id hashing, timing dummy check, lockout & atomic OTP counting, validators, headers, append-only audit log | `DbSession`, `DbSessionInterface`, `ROUTE_RULES`, `ROLE_PERMISSIONS`, `enforce_access_guard`, `verify_csrf_token`, `may_modify_user`, `hash_password`, `verify_password`, `consume_otp_attempt`, `validate_email`, `validate_quantity`, `parse_money_to_piasters`, `validate_product_image`, `apply_security_headers`, `log_audit` |
| `services.py` | Allowlisted SQL sort queries, LIKE wildcard escaping, authoritative cart pricing, coupon validation & deduplication, order state machine, atomic checkout transaction | `SORT_QUERIES`, `escape_like`, `search_products`, `load_cart_details`, `validate_coupon_code`, `calculate_totals`, `transition`, `place_order`, `get_admin_overview_stats` |
| `database.py` | SQLite connection configuration (`isolation_level=None`, `PRAGMA foreign_keys=ON`, 10s busy timeout), 10-table schema with CHECK/UNIQUE/FK constraints, demo seed & CLI `--reset` | `get_connection`, `init_schema`, `seed_data`, `ensure_database`, `reset_database` |

---

## 3. Database Security & Schema Integrity

SQLite is accessed exclusively through the Python standard library `sqlite3` module with parameterized `?` placeholders—zero string formatting (`f"..."`, `%`, `.format`, or `+`) is used to construct SQL statements anywhere in the codebase.

### 3.1 Connection Hardening (`database.py:get_connection`)
- `isolation_level=None`: Disables implicit Python autocommit transactions so every write path uses explicit `BEGIN IMMEDIATE`, `COMMIT`, and `ROLLBACK`.
- `row_factory=sqlite3.Row`: Enables column-name access without positional index bugs.
- `PRAGMA foreign_keys = ON`: Enforces referential integrity at the database engine layer.
- `PRAGMA busy_timeout = 10000`: Waits up to 10 seconds under concurrent write contention instead of failing immediately.

### 3.2 Schema Invariants & Money Representation
All monetary values are stored strictly as **INTEGER piasters** (`1 EGP = 100 piasters`) and formatted with integer division (`divmod(abs(value), 100)` in `security.format_egp`), eliminating binary floating-point rounding drift. Administrative EGP inputs are parsed via `decimal.Decimal` in `security.parse_money_to_piasters` (rejecting non-finite values, `<= 0`, more than 2 decimal places, or values above per-action ceilings).

| Table | Key Security Constraints & Invariants |
|---|---|
| `users` | `email TEXT NOT NULL UNIQUE COLLATE NOCASE`; `role CHECK (role IN ('user','catalog_admin','user_admin'))`; `credit INTEGER CHECK (credit >= 0)`; `is_confirmed`, `is_active` in `(0, 1)`; `failed_logins >= 0`; `otp_attempts >= 0`; `password_hash` and `otp_hash` store Argon2id digests only |
| `email_tokens` | `user_id REFERENCES users(id)`; `token_hash UNIQUE` (SHA-256 hex only, never raw token); `expires_at`; `used IN (0, 1)` |
| `sessions` | `id_hash PRIMARY KEY` (SHA-256 hex of cookie token); `user_id REFERENCES users(id)`; JSON `data`; `created_at` & `expires_at` enforced server-side |
| `products` | `price INTEGER CHECK (price > 0)`; `stock INTEGER CHECK (stock >= 0)`; `image TEXT` (validated against `static/img/products/*.svg` allowlist); `is_active IN (0, 1)` (soft delete preserves order history) |
| `coupons` | `code UNIQUE COLLATE NOCASE`; `type IN ('percent','fixed')`; `CHECK (value > 0 AND (type != 'percent' OR value <= 100))`; optional `owner_user_id REFERENCES users(id)` for personal newsletter coupons; `is_active IN (0, 1)` |
| `orders` | `user_id REFERENCES users(id)`; `status CHECK (status IN ('PENDING','PAID','CONFIRMED'))`; `subtotal >= 0`, `discount >= 0`, `total >= 0`; `checkout_token TEXT NOT NULL UNIQUE` |
| `order_items` | `order_id REFERENCES orders(id)`; `product_id REFERENCES products(id)`; snapshots `name` and `unit_price > 0` at purchase time; `quantity > 0` |
| `coupon_redemptions` | `UNIQUE (user_id, coupon_id)` prevents a user from ever redeeming the same coupon twice across orders; inserted only inside the atomic checkout transaction |
| `newsletter` | `user_id UNIQUE REFERENCES users(id)` enforces one subscription & one personal `NEWS-...` coupon per customer |
| `audit_log` | Insert-only (`actor_id`, `action`, `target`, `ip`, `created_at`); never stores passwords, raw tokens, OTPs, or coupon secrets |

---

## 4. Comprehensive Threat Model

### 4.1 Critical Assets
1. **User Credentials & 2FA Secrets**: Passwords, Argon2id hashes, 6-digit OTPs, and email confirmation tokens.
2. **Session State**: Server-side session rows (`sessions`) and the `secureshop_session` cookie token.
3. **Store Credit & Financial Integrity**: Customer `users.credit` balances, product prices (`products.price`), coupon discounts, and order totals (`orders.total`).
4. **Inventory Stock**: Authoritative `products.stock` quantities.
5. **Order & Profile Privacy**: Personal order history (`orders`, `order_items`) and customer profile PII (`full_name`, `address`, `phone`, `email`).
6. **Administrative Authority**: Role separation between `user_admin` and `catalog_admin`, plus separation of duties preventing self-elevation or self-crediting.
7. **Audit Log Integrity**: Append-only record of authentication, order, and administrative events (`audit_log`).

### 4.2 Attack Surface & Entry Points

| Surface Category | Entry Points | Untrusted Inputs |
|---|---|---|
| **Authentication & Account** | `GET/POST /register`, `GET /confirm-email/<token>`, `GET/POST /login`, `GET/POST /2fa`, `POST /logout`, `GET/POST /profile`, `POST /profile/password` | Email, password, full name, address, phone, OTP code, token path parameter, `Host` header, injected extra form fields (`role`, `credit`, `user_id`) |
| **Storefront & Cart** | `GET /`, `GET /product/<id>`, `GET /cart`, `POST /cart/add`, `POST /cart/update`, `POST /cart/remove` | Search `q`, `category`, `sort`, `product_id`, `quantity`, injected `price`/`total` |
| **Promotions & Checkout** | `POST /coupons/apply`, `POST /coupons/remove`, `POST /newsletter`, `GET/POST /checkout`, `GET /order-confirmation`, `GET /orders`, `GET /orders/<id>` | `coupon_code`, `coupon_id`, `source`, `email`, `checkout_token`, `order_id` URL parameter, double form submissions |
| **Admin Consoles** | `GET /admin/users`, `POST /admin/users/<id>/role`, `POST /admin/users/<id>/credit`, `GET/POST /admin/users/<id>/toggle`, `GET /admin/products`, `GET/POST /admin/products/new`, `GET/POST /admin/products/<id>/edit`, `GET/POST /admin/products/<id>/deactivate`, `GET /admin/coupons`, `GET/POST /admin/coupons/new`, `GET/POST /admin/coupons/<id>/edit`, `GET/POST /admin/coupons/<id>/deactivate` | Target `user_id`, `role`, `amount`, product fields (`name`, `category`, `description`, `price`, `stock`, `image`), coupon fields (`code`, `type`, `value`) |
| **HTTP Infrastructure** | Cookies (`secureshop_session`), request body size, headers (`Host`, `Cookie`), static routes `/static/*` | Forged/expired session IDs, oversized payloads (>64 KB), missing/forged CSRF tokens |

### 4.3 Threat Actors
- **T1 — Unauthenticated External Attacker**: Probes registration/login for valid emails, brute-forces passwords or 2FA OTPs, attempts SQLi/XSS on public catalogue routes, attempts unauthenticated access to `/admin/*` or `/2fa`, or poisons `Host` headers.
- **T2 — Malicious Registered Customer**: Attempts price tampering, negative/float quantities, coupon stacking (`A -> A`, `A -> B -> A`), coupon replay, redeeming another user's `NEWS-...` coupon, double-submitting checkout, skipping payment to `/order-confirmation`, IDOR on `/orders/<id>`, mass assignment (`role=user_admin`, `credit=999999`), or privilege escalation to `/admin/*`.
- **T3 — Compromised or Malicious Admin**: `catalog_admin` attempting to modify users/credit or shop with cart; `user_admin` attempting to tamper with catalog/coupons, self-grant credit, or self-change role/active status (separation-of-duties violation); or `catalog_admin` attempting path traversal via product `image` names or stored XSS in product descriptions.
- **T4 — Cross-Site / Shared-Browser Attacker**: Launches CSRF from a third-party origin, exploits XSS to steal session cookies, fixes pre-login session IDs, or presses the browser Back button after victim sign-out to read cached account pages.

### 4.4 Trust Boundaries
- **TB1 (Browser <-> Flask Edge)**: All client data (URLs, query params, forms, cookies, headers) crosses TB1 untrusted and is validated before touching application logic.
- **TB2 (Guest <-> Pending 2FA <-> Authenticated Customer)**: Enforced strictly via server-side `sessions` rows (`pending_user_id` vs `user_id`) with mandatory session ID rotation at each privilege transition.
- **TB3 (Customer <-> `catalog_admin` <-> `user_admin`)**: Enforced by `ROLE_PERMISSIONS` + `ROUTE_RULES` in `security.enforce_access_guard`, reloading `role` and `is_active` directly from SQLite on every request.
- **TB4 (Application Logic <-> SQLite Database)**: Enforced by parameterized queries, explicit `BEGIN IMMEDIATE` transactions, and database-level `CHECK`/`UNIQUE`/`FOREIGN KEY` constraints.
- **TB5 (Application <-> Out-of-Band Email/Terminal)**: Confirmation tokens and OTPs are delivered strictly out-of-band (`security.send_email`), hashed before persistence, and never echoed in HTTP responses.

### 4.5 STRIDE Threat Analysis

| STRIDE Category | Specific Threat Scenario | Affected Asset / Boundary | Implemented Countermeasure & Code Location |
|---|---|---|---|
| **S — Spoofing** | Account takeover via brute-forced passwords, forged 2FA `user_id`, session fixation, or post-logout cookie replay | Credentials, Sessions (TB1, TB2) | Argon2id (`security.hash_password`), dummy hash timing defense (`security.verify_password`), 5-attempt 15m password & persistent OTP lockout (`security.record_failed_password`, `consume_otp_attempt`), server-only `pending_user_id` (`routes_auth.verify_2fa`), opaque SHA-256 server sessions with `DbSession.rotate()` on login/2FA/password change & row deletion on logout (`security.DbSessionInterface`) |
| **T — Tampering** | Price tampering, negative/float quantities, alternating coupon stacking, mass assignment (`role`/`credit`), CSRF state changes, SQLi, or path traversal in product image | Credit, Stock, Orders, DB (TB1, TB4) | Cart stores `{product_id: qty}` only (`routes_shop.cart_add`); DB price recomputation (`services.load_cart_details`, `place_order`); ASCII-digit `1..99` qty check (`security.validate_quantity`); max-2 deduplicated coupon set + `coupon_redemptions` UNIQUE (`services.validate_coupon_code`, `calculate_totals`); explicit field allowlisting; CSRF `hmac.compare_digest` on all POSTs (`security.verify_csrf_token`); `?` SQL + static `SORT_QUERIES`; image allowlist (`security.validate_product_image`) |
| **R — Repudiation** | Actor denies placing an order, failing logins, or making administrative role/credit/product changes | Audit Trail (TB3, TB4) | Append-only `audit_log` capturing `actor_id`, `action`, sanitized `target`, client `ip`, and UTC timestamp for registration, confirmation, login success/failure, lockout, logout, orders, profile/password changes, and every admin mutation (`security.log_audit`); soft deactivation preserves order history |
| **I — Information Disclosure** | Account enumeration via register/login messages, IDOR on another user's `/orders/<id>`, back-button cache leakage, stack traces on error, or `Host` header link poisoning | PII, Orders, Sessions (TB1, TB2, TB5) | Uniform generic messages on register/login (`routes_auth.register`, `_verify_login_credentials`); owner-filtered order queries returning `404` on mismatch (`routes_shop.order_detail`, `orders_list`); `Cache-Control: no-store` on signed-in pages (`security.apply_security_headers`); `DEBUG=False` with friendly error templates (`app._register_error_handlers`); `BASE_URL`-only confirmation links (`security.build_external_url`) |
| **D — Denial of Service** | Oversized HTTP POST payloads, regex backtracking (ReDoS) on huge emails, SQL wildcard `%` scraping, or mid-checkout partial failure corrupting stock/credit | Availability, Stock, Credit (TB1, TB4) | `MAX_CONTENT_LENGTH = 64 * 1024` returning `413` (`app.create_app`); raw `len > 254` & local `> 64` rejection before linear-time email regex (`security.validate_email`); escaped `LIKE ? ESCAPE '\'` (`services.escape_like`); atomic `BEGIN IMMEDIATE` + full `ROLLBACK` on checkout errors (`services.place_order`) |
| **E — Elevation of Privilege** | Customer accessing `/admin/*`, cross-admin crossing panels, admin using cart/checkout, `user_admin` editing own role/credit/status, or unlisted route accidentally exposed | Admin Authority, Credit (TB2, TB3) | Deny-by-default `ROUTE_RULES` (`403` if unlisted) + `ROLE_PERMISSIONS` checked on every request against live DB user row (`security.enforce_access_guard`, `load_current_user`); separation of duties `security.may_modify_user` blocking all self-modifications in `routes_admin.py` |

---

## 5. Deep-Dive on Core Security Controls

### 5.1 Server-Side Sessions (`security.py:DbSessionInterface`)
Flask's built-in `SecureCookieSessionInterface` signs session payloads in a client-readable cookie, which cannot be revoked server-side on logout, password change, or admin deactivation. SecureShop replaces it completely with `DbSessionInterface`:
- **Token generation & storage**: Cookies hold only `secrets.token_urlsafe(32)`. SQLite `sessions.id_hash` stores `SHA-256(token)`, so even a read-only database compromise cannot yield usable session cookies.
- **No empty session rows**: Anonymous browsing without cart/CSRF mutations inserts zero rows into `sessions`.
- **Hardened cookie flags**: `HttpOnly=True`, `SameSite='Lax'`, `Path=/`, `Max-Age=1800` (capped by remaining absolute lifetime), and `Secure` toggled via `COOKIE_SECURE` env var.
- **Dual timeouts**: Server enforces both a 30-minute sliding idle timeout (`expires_at`) and an 8-hour absolute lifetime (`created_at + 28800`).
- **Rotation & revocation**: `session.rotate()` deletes the old DB row, mints a new token, and carries over only the shopping cart (stripped for admin roles upon 2FA completion). `delete_all_user_sessions()` immediately terminates every active session of a user on password change or account deactivation.

### 5.2 Central Deny-by-Default Access Guard (`security.py:enforce_access_guard`)
A single `@app.before_request` hook calls `security.enforce_access_guard(security.get_db)`:
1. Calls `load_current_user(conn)` to fetch the user row from SQLite on **every** request. If the account was deactivated, unconfirmed, or locked since login, the session is cleared immediately.
2. Allows Flask `static` assets and lets unmatched URLs (`request.endpoint is None`) fall through to the custom `404` handler.
3. Looks up `request.endpoint` in `ROUTE_RULES`. **Missing endpoints fail closed with `403`.**
4. Enforces `guest_only`, `pending_2fa`, `cart`, `public`, or role permission rules (`user`, `catalog_admin`, `user_admin`). Guests requesting protected `GET` pages redirect cleanly to `/login`; unauthorized `POST` or wrong-role requests abort with `403`.
5. For every unsafe HTTP method (`POST`, `PUT`, `PATCH`, `DELETE`), calls `verify_csrf_token()` using `hmac.compare_digest` (`400` on mismatch).

### 5.3 Authentication, 2FA & Persistent Lockout (`routes_auth.py`, `security.py`)
- Passwords must be 10–128 characters and are hashed with `argon2.PasswordHasher()` (`$argon2id$v=19$m=65536,t=3,p=4`).
- Unknown emails, locked accounts, and deactivated accounts execute `verify_password(None, password)`, running Argon2id against `DUMMY_PASSWORD_HASH` and returning the identical `"Invalid email or password."` (`401`) message.
- On step-1 password success, `failed_logins` resets to `0`, a fresh 6-digit `secrets.randbelow(1_000_000)` OTP is hashed with Argon2id (valid 5 minutes), `session.rotate()` runs, and **only** `session['pending_user_id']` is set (never `user_id`). Crucially, `otp_attempts` is **not** reset on re-login.
- Before verifying an OTP in `verify_2fa()`, `consume_otp_attempt()` executes `UPDATE users SET otp_attempts = otp_attempts + 1 WHERE id = ? AND otp_attempts < 5` atomically. On the 5th failed OTP, `lock_user_for_otp()` locks the account for 15 minutes and drops the pending session.

### 5.4 Output Encoding, Strict CSP & Local Assets
- Jinja2 auto-escaping remains enabled globally with **zero** `|safe` filters and **zero** `render_template_string` calls.
- `apply_security_headers` sets:
  - `Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: same-origin`
  - `Cache-Control: no-store` and `Pragma: no-cache` whenever `g.user` or `pending_user_id` is present.
- All CSS (`static/vendor/bootstrap.min.css`, `static/style.css`), JS (`static/vendor/bootstrap.bundle.min.js`, `static/app.js`), and SVGs (`static/img/`, `static/img/products/`) are hosted locally. Bootstrap's built-in `data:image/svg+xml` icons (`.navbar-toggler-icon`, `.form-select`, `.btn-close`, `.form-control.is-invalid`, `.form-select.is-invalid`) are overridden with local SVG files so strict `default-src 'self'` produces zero browser CSP errors.

---

## 6. Security Coverage Matrix

All 17 threat categories are traced end-to-end from code location to automated `pytest` regression tests and live localhost attack evidence logs:

| # | Topic | Defense Summary | Primary Code Location | Automated Test (`tests/`) | Verified Evidence (`evidence/`) |
|---|---|---|---|---|---|
| 01 | Password storage | Argon2id (`PasswordHasher`) for passwords & OTPs | `security.py:hash_password`, `database.py:seed_data` | `test_passwords_stored_as_argon2id` | `evidence/01_password_storage.txt` — all `$argon2id$` |
| 02 | Timing side-channel & enumeration | `DUMMY_PASSWORD_HASH` check; uniform register/login feedback | `routes_auth.py:register`, `_verify_login_credentials`; `security.py:verify_password` | `test_registration_confirmation_and_login_flow` | `evidence/02_timing_enumeration.txt` — identical 401/flash |
| 03 | Brute-force login | 15-min lockout after 5 failed passwords | `security.py:record_failed_password`, `is_account_locked` | `test_stored_xss_escaped_headers_password_lockout_and_audit_sanitization` | `evidence/03_brute_force_login.txt` — 401 while locked |
| 04 | 2FA OTP bypass & brute force | Server-only `pending_user_id`; atomic `otp_attempts < 5`; survives re-login | `routes_auth.py:_issue_2fa_otp`, `verify_2fa`; `security.py:consume_otp_attempt` | `test_2fa_forged_user_id_and_otp_lockout_survives_relogin` | `evidence/04_2fa_otp_bypass.txt` — 403/401, counter preserved (naive: 200) |
| 05 | Session hijacking & fixation | SHA-256 DB sessions, hardened flags, `rotate()` x2 + logout delete | `security.py:DbSessionInterface`, `DbSession.rotate`; `routes_auth.py:logout` | `test_session_cookie_flags_rotation_and_logout_invalidation` | `evidence/05_session_hijacking_fixation.txt` — rotated x2, old SID 302 |
| 06 | Cross-Site Request Forgery | Per-session `csrf_token` + `hmac.compare_digest` in `before_request` | `security.py:get_csrf_token`, `verify_csrf_token`, `enforce_access_guard` | `test_post_without_csrf_and_unlisted_route_and_extra_fields` | `evidence/06_csrf.txt` — 400 on missing/forged CSRF |
| 07 | Broken access control | Deny-by-default `ROUTE_RULES`, live DB role reload, admin cart block | `security.py:ROUTE_RULES`, `ROLE_PERMISSIONS`, `enforce_access_guard` | `test_idor_on_orders_and_cross_role_authorization` | `evidence/07_broken_access_control.txt` — 403 all unauthorized (302 guest GET) |
| 08 | Separation of duties | `may_modify_user(actor, target)` blocks self role/credit/toggle | `security.py:may_modify_user`; `routes_admin.py:admin_user_*` | `test_idor_on_orders_and_cross_role_authorization` | `evidence/08_separation_of_duties.txt` — 403 on all self-edits |
| 09 | IDOR on orders & payment skip | Owner-filtered `/orders/<id>` (`404`); `/order-confirmation` checks `CONFIRMED` | `routes_shop.py:orders_list`, `order_detail`, `order_confirmation` | `test_idor_on_orders_and_cross_role_authorization`, `test_checkout_confirmation_...` | `evidence/09_idor_orders.txt` — 404 IDOR, 302 unpaid (naive: 200) |
| 10 | SQL Injection & wildcard abuse | Parameterized `?` SQL, static `SORT_QUERIES`, `escape_like` | `services.py:SORT_QUERIES`, `escape_like`, `search_products` | `test_http_bad_quantities_and_price_tampering_and_sqli_search` | `evidence/10_sqli_wildcard.txt` — 200 safe empty/literal results |
| 11 | Cross-Site Scripting & CSP | Jinja2 auto-escaping, zero `|safe`, strict CSP, `nosniff` | `security.py:apply_security_headers`; `templates/` | `test_stored_xss_escaped_headers_password_lockout_and_audit_sanitization` | `evidence/11_xss_csp.txt` — escaped output, strict CSP |
| 12 | Mass assignment & price tampering | Allowlisted form fields; cart stores qty only; DB checkout prices | `routes_auth.py:register`, `profile`; `routes_shop.py:cart_add`; `services.py` | `test_post_without_csrf_and_unlisted_route_and_extra_fields` | `evidence/12_mass_assignment_price_tampering.txt` — DB price & `user`/0 enforced (naive: 200) |
| 13 | Input validation & DoS bounds | Reject >254 email, ASCII `1..99` qty, `Decimal` money, image allowlist, 64 KB cap | `security.py:validate_email`, `validate_quantity`, `validate_product_image`; `app.py` | `test_long_email_over_254_rejected`, `test_bad_quantities_rejected`, `test_product_image_allowlist_...` | `evidence/13_input_validation_dos.txt` — 400 invalid inputs, 413 >64 KB (naive: 200/201) |
| 14 | Coupon stacking & replay | Max 2 deduplicated set, owner check, `UNIQUE(user_id, coupon_id)`, total `>= 0` | `services.py:validate_coupon_code`, `calculate_totals`; `database.py` | `test_coupon_stacking_reuse_other_owner_and_total_floor` | `evidence/14_coupon_stacking_replay.txt` — 400 duplicate/alternating/reuse (naive: 200) |
| 15 | Checkout race & double submit | `BEGIN IMMEDIATE`, `UNIQUE checkout_token`, atomic credit/stock, `transition()` | `services.py:place_order`, `transition`; `routes_shop.py:checkout` | `test_checkout_confirmation_without_paying_insufficient_credit_double_submit_and_rollback` | `evidence/15_checkout_double_submit_race.txt` — 400 insufficient credit & double submit |
| 16 | Host poisoning & cache leakage | Links built from `BASE_URL`; `Cache-Control: no-store` on signed-in pages | `security.py:build_external_url`, `apply_security_headers` | `test_session_timeouts_empty_sessions_and_host_header_protection` | `evidence/16_host_header_cache.txt` — `BASE_URL` enforced, `no-store` present |
| 17 | Audit trail integrity | Append-only `audit_log`; zero passwords, tokens, or OTPs logged | `security.py:log_audit` | `test_stored_xss_escaped_headers_password_lockout_and_audit_sanitization` | `evidence/17_audit_trail_integrity.txt` — 34 entries, zero secrets |

---

## 7. Known Limitations, Trade-Offs & Production Hardening Path

1. **Local HTTP Default (`COOKIE_SECURE=False`)**: By default `COOKIE_SECURE` is off so cookies work on `http://127.0.0.1:5000` during local evaluation. **Production mitigation**: Terminate TLS at a reverse proxy (Nginx/Caddy), set `COOKIE_SECURE=1`, set `BASE_URL=https://...`, and add `Strict-Transport-Security`.
2. **Per-Account Lockout vs. Per-IP Rate Limiting**: Failed password/OTP attempts lock the target account for 15 minutes after 5 tries without an IP-level rate limiter. An attacker who knows a victim's email can intentionally lock the victim out (availability trade-off). **Production mitigation**: Add reverse-proxy / Redis sliding-window per-IP and per-account rate limiting with exponential backoff.
3. **Simulated Email Delivery**: `security.send_email()` prints confirmation links and 6-digit OTPs to the server stdout terminal (with UI terminal hints gated behind `DEV_MODE=True` / `SECURESHOP_ENV=development`). **Production mitigation**: Integrate an authenticated transactional SMTP/API provider over TLS and deploy with `SECURESHOP_ENV=production`.
4. **Single-File SQLite Concurrency**: `BEGIN IMMEDIATE` serializes writers cleanly for a single-node demo, but high-concurrency multi-worker deployments would hit lock contention. **Production mitigation**: Migrate to PostgreSQL with row-level `SELECT ... FOR UPDATE` locking and a WSGI server (Gunicorn/Waitress).
5. **No Self-Service Password Reset / File Uploads**: Intentionally omitted from Phase 1/2 scope to minimize attack surface (product images use an explicit static SVG allowlist instead of user uploads).
