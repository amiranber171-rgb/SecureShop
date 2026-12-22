# SecureShop (CET431 Software Security — Phase 1)

SecureShop is a small, defensive-by-design e-commerce web application built with Python, Flask, raw SQLite (`sqlite3`), Jinja2, Bootstrap 5, and `argon2-cffi`. Routes are split cleanly across three Blueprints (`routes_auth.py`, `routes_shop.py`, `routes_admin.py`) with short, readable functions so every line can be audited and explained clearly.

## Architecture Overview

1. **Application Factory (`app.py`)**: Configures SQLite sessions, registers Blueprints, exposes pure Jinja helpers (`format_egp`, `product_image_path`, `csrf_token`), and attaches transactional rollback error handlers (`400`, `403`, `404`, `413`, `500`).
2. **Request Gate (`security.py`)**: Every HTTP request passes through `enforce_access_guard` (`before_request`). It reloads the signed-in user from SQLite, checks `ROUTE_RULES` (deny-by-default: unlisted endpoints return `403`), enforces role permissions (`user`, `catalog_admin`, `user_admin`), and verifies per-session CSRF tokens on all `POST` requests with `hmac.compare_digest`.
3. **Server-Side Sessions (`security.py`)**: Flask's signed cookie session is replaced by `DbSessionInterface`. Only a random `secrets.token_urlsafe(32)` ID sits in the cookie (`HttpOnly`, `SameSite=Lax`, `Max-Age=1800`, optional `Secure` via `COOKIE_SECURE`). Its SHA-256 digest and JSON state live in SQLite `sessions`, enforcing a 30-minute idle timeout, an 8-hour absolute limit, and session ID rotation on password login, 2FA completion, and password change.
4. **Authentication & Profile (`routes_auth.py`, `security.py`)**: Passwords and 6-digit OTPs are hashed with Argon2id. Unknown/locked/disabled accounts run a dummy Argon2id check and return a uniform error message. Five failed passwords or five failed OTP codes lock the account for 15 minutes (`otp_attempts` persists across re-logins until a valid code or expired lock). The 2FA terminal hint is displayed only when `DEV_MODE=True` (`SECURESHOP_ENV=development`).
5. **Transactional Commerce (`routes_shop.py`, `services.py`, `database.py`)**: Money is stored strictly as integer piasters (`Decimal` input parsing). Carts store only `{product_id: quantity}` in the server session. Checkout executes inside a single `BEGIN IMMEDIATE` transaction with atomic credit/stock guards (`AND credit >= ?`, `AND stock >= ?`), single-use `checkout_token` uniqueness, and a strict `PENDING -> PAID -> CONFIRMED` state machine (`transition`).
6. **Admin Consoles (`routes_admin.py`)**: Strict separation between `user_admin` and `catalog_admin`, separation of duties (`may_modify_user` blocks self-edits), allowlisted local SVG product illustrations in `static/img/products/`, and dedicated confirmation pages before deactivation.
7. **Hardened Responses (`security.py`, `templates/`, `static/`)**: Auto-escaping Jinja2 templates with zero `|safe` or inline scripts/styles, external `static/app.js` for progressive UI enhancements, local Bootstrap 5 and unique product SVGs under strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, and `Cache-Control: no-store` on signed-in pages.

## File Map

```text
SecureShop/
  app.py                # Application factory (create_app), Blueprint wiring, template globals, error handlers
  routes_auth.py        # Auth Blueprint: register, confirm_email, login, 2FA, logout, profile, change_password
  routes_shop.py        # Shop Blueprint: catalogue, product_detail, cart, coupons, newsletter, checkout, orders
  routes_admin.py       # Admin Blueprint: user_admin (roles, credit, toggle) & catalog_admin (products, coupons)
  security.py           # DbSessionInterface, ROUTE_RULES guard, CSRF, Argon2id, OTP, lockout, validators, headers, audit
  services.py           # Allowlisted catalogue search, cart pricing, coupon validation, checkout transaction
  database.py           # SQLite schema with CHECK/UNIQUE/FK constraints, connection helper, demo seed & CLI
  templates/            # base.html, _macros.html, storefront/auth/profile templates, admin/, errors/
  static/               # style.css, app.js, img/ (UI SVGs + products/*.svg), vendor/ (local Bootstrap 5)
  tests/                # test_features.py (end-to-end flows), test_security.py (attack regressions)
  attack_tests/         # Localhost attack verification scripts & standalone vulnerable naive comparisons
  evidence/             # Saved request/response transcripts referenced by SECURITY_MATRIX.md
  qa_screenshots/       # Responsive browser QA captures (360x800, 768x1024, 1366x768)
  requirements.txt      # Pinned runtime dependencies
  requirements-dev.txt  # Pinned runtime + test dependencies
  SECURITY_MATRIX.md    # Threat-to-control traceability matrix with evidence links
  QA_REPORT.md          # Palette, design decisions, live browser QA checklist, and fixes log
  README.md             # Architecture, setup, accounts, testing, and limitations
```

## Setup & Running Locally

### Windows (PowerShell)

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
python database.py --reset
python app.py
```

### Linux / macOS (bash/zsh)

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements-dev.txt
python database.py --reset
python app.py
```

Open **http://127.0.0.1:5000** in your browser.

> **Where confirmation links and 2FA codes appear:** Email delivery is simulated by `security.send_email()`. Check the **server terminal output** where `python app.py` is running for account confirmation URLs (`http://127.0.0.1:5000/confirm-email/...`) and 6-digit 2FA verification codes. Set `SECURESHOP_ENV=production` to hide development terminal hints in the UI.

## Demo Accounts (Local Use Only)

All four seeded accounts are pre-confirmed. Reset anytime with `python database.py --reset`.

| Role | Email | Password | Initial Credit |
|---|---|---|---|
| `user` | `user@secureshop.test` | `User#Pass2026` | `5000.00 EGP` |
| `user` | `bob@secureshop.test` | `Bob#Pass2026` | `1000.00 EGP` |
| `catalog_admin` | `catalog@secureshop.test` | `Catalog#Pass2026` | `0.00 EGP` |
| `user_admin` | `useradmin@secureshop.test` | `UserAdmin#Pass2026` | `0.00 EGP` |

Seeded public coupons: `SAVE10` (10% off) and `WELCOME50` (50.00 EGP off).

## Running Tests

Tests run against isolated temporary SQLite databases using Flask's test client with real CSRF tokens and monkeypatched `security.send_email`:

```powershell
pytest -v
```

## Known Limitations

- **Local HTTP transport**: `COOKIE_SECURE` defaults to `False` so cookies work on `http://127.0.0.1:5000`. In any HTTPS deployment, set `COOKIE_SECURE=1` and `BASE_URL=https://your-domain`.
- **No per-IP rate limiting**: Failed attempts are throttled per account via 15-minute lockouts rather than per source IP, because a single-process student app has no distributed reverse-proxy rate limiter.
- **Simulated email delivery**: Confirmation links and 2FA codes print to stdout in the server terminal rather than connecting to an external SMTP server.
- **Lockout availability trade-off**: Because failed password attempts lock the target account after 5 tries, an attacker knowing a victim's email can repeatedly submit wrong passwords to lock the victim out for 15 minutes at a time.

## Libraries Used

- [Flask 3.1.3](https://flask.palletsprojects.com/) — Web framework, Blueprints, and Jinja2 templating
- [argon2-cffi 25.1.0](https://argon2-cffi.readthedocs.io/) — Argon2id password and OTP hashing
- [Bootstrap 5.3.3](https://getbootstrap.com/) — Local UI framework in `static/vendor/`
- [pytest 9.2.0](https://docs.pytest.org/) — Development test runner (`requirements-dev.txt`)
- [Python `sqlite3`](https://docs.python.org/3/library/sqlite3.html) — Standard library database driver
