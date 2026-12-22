# SecureShop QA Report

## 1. Design System & Palette Decisions

### Deliberate Palette (WCAG AA >= 4.5:1)
| Token | Hex | Role | Contrast Notes |
|---|---|---|---|
| `--ss-canvas` | `#F7F6F2` | Warm alabaster page canvas | Soft neutral canvas, low glare |
| `--ss-surface` | `#FFFFFF` | Elevated card & sticky navbar surface | Crisp contrast over `#F7F6F2` |
| `--ss-surface-alt` | `#EFECE6` | Product image tiles, secondary panels, spec boxes | Calm stone separation |
| `--ss-border` | `#DDD7CD` | Hairline borders | Subtle warm dividers |
| `--ss-brand` | `#1B3A4B` | Primary brand (deep coastal slate-navy) | White on `#1B3A4B`: ~11.9:1 |
| `--ss-brand-dark` | `#122834` | Brand hover / pressed | White on `#122834`: ~15.4:1 |
| `--ss-accent` | `#A84E1F` | Warm terracotta retail CTA | White on `#A84E1F`: ~5.66:1 (WCAG AA) |
| `--ss-accent-dark` | `#8C3F17` | Accent hover / pressed | White on `#8C3F17`: ~7.2:1 |
| `--ss-text` | `#1A1D20` | Primary body & heading ink | On `#FFFFFF`: ~16.8:1; on `#F7F6F2`: ~15.6:1 |
| `--ss-text-muted` | `#525B63` | Secondary text & metadata | On `#FFFFFF`: ~6.8:1; on `#F7F6F2`: ~6.3:1 |
| `--ss-on-dark-muted` | `#D4E1E8` | Muted text on dark hero & auth brand panels | On `#1B3A4B`: ~8.8:1 |
| `--ss-success-bg` / `--ss-success-text` | `#E6F4EC` / `#14532D` | Confirmed / In stock / Active badges | ~8.2:1 |
| `--ss-warning-bg` / `--ss-warning-text` | `#FEF3D6` / `#7C3F00` | Low stock (`<= 5`) / Warning badges | ~7.1:1 |
| `--ss-danger-bg` / `--ss-danger-text` | `#FDE8E8` / `#8B1D1D` | Errors / Inactive / Deactivation warnings | ~7.6:1 |
| `--ss-info-bg` / `--ss-info-text` | `#E6F0F8` / `#164263` | Paid status & informational badges | ~8.5:1 |

### Key Architecture & Visual Changes
- **8 unique original product SVGs** in `static/img/products/` (`studio-headphones.svg`, `usb-microphone.svg`, `bluetooth-speaker.svg`, `mechanical-keyboard.svg`, `vertical-mouse.svg`, `usbc-hub.svg`, `laptop-stand.svg`, `desk-lamp.svg`) wired through a new `products.image` DB column with server-side filename allowlisting (`security.validate_product_image`).
- **Blueprint refactor**: split routes into `routes_auth.py`, `routes_shop.py`, and `routes_admin.py`, keeping `app.py` as a concise application factory (108 lines) and updating `security.ROUTE_RULES` to blueprint-qualified endpoints while keeping deny-by-default (`403` on unlisted routes).
- **External progressive JS (`static/app.js`)**: show/hide password toggle, quantity steppers, live password rules checklist, and auto-dismissing non-error flash alerts with zero inline `<script>`, zero inline handlers, and zero `eval`.
- **No `overflow-x: hidden` patch**: removed from `style.css`; responsive layout verified with DOM `scrollWidth <= clientWidth` across `360x800`, `768x1024`, and `1366x768`.

---

## 2. Live Browser QA Flow Results (Real Chromium via Playwright against `http://127.0.0.1:5000`)

| Area | Checked Flow | Result | Observed Note |
|---|---|---|---|
| Accounts | Register new user, read confirmation link from server terminal, confirm, sign in with 2FA, sign out | PASS | Confirmed `qa_alice@example.com` via terminal link, signed in with 6-digit OTP `767873`, verified dropdown user menu & sign-out |
| Accounts | Registration with existing email shows identical generic message | PASS | Both new and duplicate email showed exact flash: `"If your email is eligible, check your inbox for a confirmation link."` |
| Accounts | Wrong password identical for unknown & known email; 5 failures lock account | PASS | Both returned `401` + `"Invalid email or password."`; 6th login with correct password stayed locked (`401`) |
| Accounts | Wrong 2FA code 5 times locks account; re-login does not reset counter | PASS | `qa_otp@example.com`: 3 wrong OTPs -> re-login -> 4th wrong (`401`) -> 5th wrong locked & dropped session to `/login` |
| Accounts | Browser Back button after sign-out does not show cached protected page | PASS | Signed out from `/profile` then called `page.goBack()`: redirected to `/login`, 0 profile headings shown (`Cache-Control: no-store`) |
| Shopping | Search (`%`, `_`, quotes, 105 chars, `' OR 1=1 --`), category chips, all 4 sorts, invalid sort, empty state | PASS | `%` matched only the `75%` keyboard, `_`/quotes/SQLi returned friendly empty state, 105 chars warned, all 4 sorts ordered accurately |
| Shopping | Cart add, quantity stepper, update, remove; bad quantities (`0`, `-1`, `1.5`, `1e3`, `abc`, empty, `100`, `50` > stock 30) | PASS | All 8 invalid quantities rejected (`400`) with danger alert and cart quantity unchanged at `2`; valid update & remove worked |
| Shopping | Cart survives customer sign-in; cleared/blocked for admin role | PASS | Guest cart (`760.00 EGP`) persisted into Alice's session; `catalog_admin` login cleared cart and `/cart` returned `403` |
| Shopping | Apply `SAVE10`, duplicate `SAVE10`, `WELCOME50`, alternating `SAVE10`; total never below 0 | PASS | Duplicate & alternating `SAVE10` rejected (`400`); `SAVE10` + `WELCOME50` gave `634.00 EGP`; total floor verified in `pytest` & evidence |
| Shopping | Newsletter signup gives personal `NEWS-...` coupon usable only by owner | PASS | Alice received `NEWS-9EF72E18` and applied it; Bob attempting `NEWS-9EF72E18` received `"This coupon is not valid for your account."` |
| Shopping | Checkout with sufficient credit, insufficient credit (no change), double-click Pay (1 order), unpaid `/order-confirmation` | PASS | Double-clicked Pay button -> 1 order (`#1`), credit `5000 -> 4366 EGP`, stock `30 -> 28`; Bob (`1000 < 1850 EGP`) rejected `400`; unpaid `/order-confirmation` redirected to `/cart` |
| Shopping | Order history and order detail reflect exact amounts & timeline | PASS | `/orders` listed `#1` (`634.00 EGP`, `Confirmed`), `/orders/1` showed 3-step timeline and `Adjustable Laptop Stand x 2` |
| Access Control | User B opens User A's `/orders/1` (404); user opens `/admin/*` (403); guest opens `/admin/*` (redirect `/login`) | PASS | Bob on `/orders/1` -> `404`; Alice on `/admin/users`, `/admin/products`, `/admin/coupons` -> `403`; Guest -> redirected to `/login` |
| Access Control | Cross-admin isolation & `user_admin` self-modification blocked | PASS | `catalog_admin` on `/admin/users`, `/cart`, `/checkout`, `/orders` -> `403`; `user_admin` on `/admin/products`, `/admin/coupons`, `/cart`, `/checkout`, and self role/credit/toggle -> `403` |
| Access Control | DevTools DOM edit injecting `role=user_admin` & `credit=999999` on `/profile` | PASS | Ignored: Alice credit stayed `4366.00 EGP` and `/admin/users` stayed `403` |
| Access Control | DevTools DOM edit removing `csrf_token` and submitting `/profile` | PASS | Rejected with `400` and styled `Bad Request` error page |
| Access Control | Made-up URL `/nonexistent-qa-page` | PASS | Styled `404 Page Not Found` page with shield SVG and zero stack trace |
| Admin (`user_admin`) | List users, change role, deactivate (kills Bob's live session in 2nd context), reactivate, add credit (+ invalid `0`, `-5`, `10001`, `abc`) | PASS | Invalid credits all returned `400`; `+100.00` updated Bob to `1100.00 EGP`; deactivation confirmation page killed Bob's active session in separate browser context immediately |
| Admin (`catalog_admin`) | Create, edit, deactivate product & coupon + invalid values (`-10`, `12.345`, percent `150`) | PASS | Invalid prices (`-10`, `12.345`) and percent `150` returned `400`; full create/edit/confirm-deactivate succeeded for both product and coupon |
| Injection & Output | `<script>alert(1)</script>` and `" onmouseover="alert(1)` in profile, product name, description, search | PASS | Displayed literally as escaped text with `0` JS dialogs triggered |
| Injection & Output | `' OR 1=1 --` search and invalid sort parameter `DROP TABLE users` | PASS | Returned safe empty state / fallback sort `200`, zero 500 errors or tracebacks |
| Console & Server Logs | Check console & server log across all pages after fixes | PASS | Zero Python tracebacks, zero 500s, zero asset 404s, zero JS errors, and zero CSP violations after fixing Bug #1 and Bug #7 |

---

## 3. Bugs Found & Fixed During Live Browser QA

1. **Missing favicon causing `404` console error on every page**
   - *Root cause*: `templates/base.html` had no `<link rel="icon">`, causing Chromium to request `/favicon.ico` (`404`).
   - *Fix*: Added `<link rel="icon" type="image/svg+xml" href="{{ url_for('static', filename='img/logo.svg') }}">` in `templates/base.html` and added regression assertion in `tests/test_features.py`.
2. **Low contrast on dark hero/auth muted copy (`text-white-50`)**
   - *Root cause*: Bootstrap `.text-white-50` over `#1B3A4B` dropped slightly under WCAG AA (~4.1:1).
   - *Fix*: Added `.ss-on-dark-muted { color: #d4e1e8; }` (~8.8:1 contrast) in `static/style.css` and updated `catalogue.html`, `login.html`, `register.html`, and `two_factor.html`.
3. **Mobile navbar toggle button 1px below 40px tap target (`55x39px`)**
   - *Root cause*: Default Bootstrap `.navbar-toggler` rendered at `39px` height at `360x800` and `768x1024`.
   - *Fix*: Added `.navbar-toggler { min-width: 44px; min-height: 44px; }` in `static/style.css`; re-verified `0` tap targets under 40px.
4. **Active navbar Sign-In button showed default Bootstrap bright blue (`#0D6EFD`)**
   - *Root cause*: `static/style.css` did not override `.btn-outline-primary.active` or `--bs-primary`.
   - *Fix*: Mapped `--bs-primary`, `--bs-link-color`, and `.btn-outline-primary.active` to `--ss-brand` (`#1B3A4B`) in `static/style.css`.
5. **Step labels (`Step 1`, `Step 2`) wrapped awkwardly onto two lines in login brand panel**
   - *Root cause*: `.ss-auth-benefit strong` lacked `white-space: nowrap; flex-shrink: 0;`.
   - *Fix*: Added fixed `min-width: 3.1rem; white-space: nowrap; flex-shrink: 0;` in `static/style.css`.
6. **272px horizontal page overflow on `/admin/users` at `360x800`**
   - *Root cause*: `<label class="visually-hidden">` inside wide scrollable table cells uses `position: absolute !important`. Without `position: relative` on `.table-responsive`, the labels anchored to `<html>` at `x ≈ 600px`, stretching `documentElement.scrollWidth` by `272px`.
   - *Fix*: Added `.table-responsive { position: relative; }` and `.ss-num { white-space: nowrap; }` in `static/style.css`; re-verified `overflow: 0` on `/admin/users` at `360x800`, `768x1024`, and `1366x768`, and added regression check in `tests/test_features.py`.
7. **CSP violation on Bootstrap `.is-invalid` form fields**
   - *Root cause*: Bootstrap 5 renders a `data:image/svg+xml` red exclamation icon on `.form-control.is-invalid` and `.form-select.is-invalid`, which strict `Content-Security-Policy: default-src 'self'` blocked on `/2fa` and `/admin/products/new`.
   - *Fix*: Created local `static/img/invalid.svg`, overrode `.form-control.is-invalid, .form-select.is-invalid` in `static/style.css`, re-verified `0` CSP violations on invalid form submission in live Chromium, and added regression check in `tests/test_features.py`.

---

## 4. Screenshot Index

45 full-page screenshots captured across **360x800**, **768x1024**, and **1366x768**:

| Page | 360x800 | 768x1024 | 1366x768 |
|---|---|---|---|
| Home / Catalogue | `qa_screenshots/360x800/home.png` | `qa_screenshots/768x1024/home.png` | `qa_screenshots/1366x768/home.png` |
| Product Detail | `qa_screenshots/360x800/product_detail.png` | `qa_screenshots/768x1024/product_detail.png` | `qa_screenshots/1366x768/product_detail.png` |
| Register | `qa_screenshots/360x800/register.png` | `qa_screenshots/768x1024/register.png` | `qa_screenshots/1366x768/register.png` |
| Login | `qa_screenshots/360x800/login.png` | `qa_screenshots/768x1024/login.png` | `qa_screenshots/1366x768/login.png` |
| 2FA Verification | `qa_screenshots/360x800/two_factor.png` | `qa_screenshots/768x1024/two_factor.png` | `qa_screenshots/1366x768/two_factor.png` |
| Cart | `qa_screenshots/360x800/cart.png` | `qa_screenshots/768x1024/cart.png` | `qa_screenshots/1366x768/cart.png` |
| Checkout | `qa_screenshots/360x800/checkout.png` | `qa_screenshots/768x1024/checkout.png` | `qa_screenshots/1366x768/checkout.png` |
| Order Confirmation | `qa_screenshots/360x800/order_confirmation.png` | `qa_screenshots/768x1024/order_confirmation.png` | `qa_screenshots/1366x768/order_confirmation.png` |
| Orders List | `qa_screenshots/360x800/orders.png` | `qa_screenshots/768x1024/orders.png` | `qa_screenshots/1366x768/orders.png` |
| Order Detail | `qa_screenshots/360x800/order_detail.png` | `qa_screenshots/768x1024/order_detail.png` | `qa_screenshots/1366x768/order_detail.png` |
| Profile & Security | `qa_screenshots/360x800/profile.png` | `qa_screenshots/768x1024/profile.png` | `qa_screenshots/1366x768/profile.png` |
| Admin Users | `qa_screenshots/360x800/admin_users.png` | `qa_screenshots/768x1024/admin_users.png` | `qa_screenshots/1366x768/admin_users.png` |
| Admin Products | `qa_screenshots/360x800/admin_products.png` | `qa_screenshots/768x1024/admin_products.png` | `qa_screenshots/1366x768/admin_products.png` |
| Admin Coupons | `qa_screenshots/360x800/admin_coupons.png` | `qa_screenshots/768x1024/admin_coupons.png` | `qa_screenshots/1366x768/admin_coupons.png` |
| 404 Error Page | `qa_screenshots/360x800/error_404.png` | `qa_screenshots/768x1024/error_404.png` | `qa_screenshots/1366x768/error_404.png` |

---

## 5. Honest Notes & Environment Observations

- **Windows 110% DPI Playwright screenshot scaling**: On this Windows machine (`window.devicePixelRatio = 1.1`), Playwright's Chromium screenshot compositor trims ~10% on the right edge of full-page PNGs after viewport resizing even though DOM measurements confirmed `document.documentElement.scrollWidth === document.documentElement.clientWidth` (0px horizontal overflow) and element bounding boxes (e.g. `Register` ending 63px inside `window.innerWidth`) had generous margin on every page.
- **No-JavaScript graceful degradation**: All forms, links, quantity inputs, and server validations are pure HTML5/POST forms and tested via `pytest` (which runs without JavaScript); progressive helpers in `static/app.js` (password show/hide, stepper buttons, live checklist, auto-dismiss flash) were verified live in Chromium.
- **Standalone naive vulnerable demos**: The 7 naive demo files under `attack_tests/naive/` are strictly isolated, never imported by `app.py`, and were verified via Flask's `test_client()` inside `attack_tests/` alongside live `urllib` requests to SecureShop at `127.0.0.1:5000`.
