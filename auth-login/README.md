# Auth Login — Re-Usable Programs

A reusable, modular login program any web app can drop in, with three
finalised login modes:

- **Gmail users — "Login with Gmail + OTP"** (manual one-time code to the
  Gmail mailbox, accurately labelled, *not* Google OAuth), or **"Sign in
  with Google"** (real Google OIDC) as a separate provider mode. Same Gmail
  ID + OTP returns the **same backend user ID** every login, no duplicate.
  Gmail/OIDC accounts have **no password provision at all**: no set, change
  or forgot-password UI, and the backend rejects those operations (403).
- **Individual non-Gmail email users** — create account with email +
  passcode, one-time OTP email verification, passcode login, forgot /
  change passcode with OTP.
- **Admin / staff** — separate discoverable entry (default `/admin`),
  passcode login by POST only, role-gated.

Zero provider cost for Gmail, Zoho, Outlook, Yahoo and any company domain.

- **Zero dependencies** — Python 3.11+ standard library only.
- **One module, config per app** — same code in every app; only `AuthConfig`
  and environment variables change.
- **No secrets in code** — config holds env-var *names* only; values live in
  your host environment / secret manager.

## How login works (the flow)

1. **Gmail login:** enter name + Gmail address → 6-digit code emailed to
   that Gmail → verify → signed in. Re-login with the same Gmail
   (case/space-insensitive) + a fresh code returns the **same user ID**;
   no duplicate account, password hash stays `NULL`/untouched, and there is
   **no set/change/forgot-password provision** in UI or API. Passcode login
   for a Gmail-OTP account is locked (403).
2. **Google OIDC login** (optional, separate mode): "Sign in with Google",
   authorization-code + PKCE. Same no-local-password rule.
3. **Individual account:** register non-Gmail email + passcode → one-time
   OTP verifies the mailbox (verification alone does not log you in) →
   passcode login. **Forgot** → reset link or OTP → new passcode, sessions
   revoked. **Change** while signed in (current passcode required).
4. **Admin login:** entry page `/admin` (configurable), identifier +
   passcode by POST only, hashed passcode, lockout, `admin` role required.
5. **Forgot your Gmail password?** The module only links to Google's official
   recovery page. It never asks for, stores, or automates a Gmail password.
6. **Logout** deletes the server session; the host clears client hash/state.
   Account/history data is persistent server-side, never "this session only".

| User's email | Login mode | Password provision | Forgot/change | Cost |
|---|---|---|---|---|
| Gmail | Gmail + OTP, or Google OIDC | **None — no set/change/forgot** | — | Free |
| Zoho | Email + passcode, OTP verification | ✅ | link or OTP | Free |
| Outlook / Hotmail / Live | Email + passcode, OTP verification | ✅ | link or OTP | Free |
| Yahoo / Ymail | Email + passcode, OTP verification | ✅ | link or OTP | Free |
| Any company domain | Email + passcode, OTP verification | ✅ | link or OTP | Free |
| Admin / staff | `/admin` identifier + passcode | ✅ | forgot link/OTP + change | Free |

Why free: verification/forgot codes are sent from a mailbox **you already
own** (SMTP or Zoho Mail API); the user simply reads the code in their own
inbox. No OTP/SMS/email service signup is needed. Sending volume is bounded
by your mailbox provider's own limits.

## Prerequisites

- Python **3.11+** (3.12 tested).
- An **HTTPS** domain for production (`http://localhost` is allowed for dev).
- A **mailbox you own** to send verification/reset mail (Zoho, Gmail,
  Outlook, Yahoo, or your company SMTP), *or* your own `mailer` function.
- For Google login only: a Google Cloud project + OAuth 2.0 client (free,
  setup below). Skip it if you only want email + password.
- A place to store data: built-in **SQLite** store, in-memory store (tests /
  demos), or implement the small `Store` protocol for Postgres/MySQL/etc.

## Installation

No packages to install. Either vendor the folder or install it editable:

```bash
# Option A — vendor (copy into your project)
cp -r auth-login/auth_module your-project/

# Option B — editable install from a clone of this repo
cd auth-login
pip install -e .
```

## Quick start (5 lines)

```python
from auth_module import AuthConfig, AuthService, SqliteStore, make_wsgi_app
from auth_module.transport import http_post, http_get
from auth_module.mailers import smtp_mailer, SMTP_PRESETS

cfg = AuthConfig(
    app_id="myapp",
    base_url="https://example.com",                      # your canonical URL
    google_client_id="<GOOGLE_CLIENT_ID>",               # optional (Google login)
    google_client_secret_env="MYAPP_GOOGLE_CLIENT_SECRET",  # env var NAME only
    google_redirect_uri="https://example.com/auth/google/callback",
    allowed_redirect_paths=("/", "/dashboard"),
    user_id_prefix="USR",          # USR-<random suffix>, never sequential
    admin_entry_path="/admin",     # discoverable admin entry
)
mailer = smtp_mailer(**SMTP_PRESETS["zoho"], username="support@example.com",
                     password_env="MYAPP_SMTP_PASSWORD",  # env var NAME only
                     from_addr="support@example.com")
svc = AuthService(cfg, store=SqliteStore("auth.db"), mailer=mailer,
                  http_post=http_post, http_get=http_get)
app = make_wsgi_app(svc)   # WSGI app serving /auth/* and /admin at root; or call svc.* directly
```

Run it standalone for a smoke test (dev only, plain HTTP on localhost):

```bash
python3 - <<'EOF'
from wsgiref.simple_server import make_server
from auth_module import AuthConfig, AuthService, MemoryStore, make_wsgi_app
cfg = AuthConfig(app_id="myapp", base_url="http://localhost:8000",
                 cookie_secure=False, user_id_prefix="USR")
svc = AuthService(cfg, store=MemoryStore(),
                  mailer=lambda e, s, b: print("MAIL", e, s, b))
make_server("127.0.0.1", 8000, make_wsgi_app(svc)).serve_forever()
EOF
# then: curl localhost:8000/auth/ui-spec ; curl localhost:8000/admin
```

In production, mount `app` behind your framework / reverse proxy with HTTPS,
or call `AuthService` methods (`request_gmail_otp`, `verify_gmail_otp`,
`register`, `verify_email_otp`, `login`, `admin_login`, `forgot_password`,
`verify_reset_otp`, `reset_password`, `change_password`, `google_start`,
`google_callback`, `public_user`, `account_actions`, `require_role`,
`session_user`, `logout`) from your own
Flask/FastAPI/Django routes. Generic per-app configs: `examples/apps.py`.

## Environment variables

Copy `.env.example` to `.env` (never commit `.env`) and set real values in
your host environment / secret manager:

| Variable | Needed for | What it is |
|---|---|---|
| `MYAPP_GOOGLE_CLIENT_SECRET` | Google login | OAuth client secret from Google Cloud Console |
| `MYAPP_SMTP_PASSWORD` | Sending mail via SMTP | Mailbox password / app password |
| `MYAPP_ZOHO_TOKEN` | Sending mail via Zoho API | Zoho Mail API OAuth token (instead of SMTP) |
| `AUTH_OTP_PEPPER` | OTP hashing | Long random secret; **required in production / multi-instance** |

Rename the prefix per app (`MYAPP_…` → `YOURAPP_…`) and pass the *name* in
config (`google_client_secret_env=`, `password_env=`, `token_env=`).

## Google OAuth setup (Gmail login)

1. Go to [Google Cloud Console](https://console.cloud.google.com/) → create
   or select a project (free).
2. **APIs & Services → OAuth consent screen**: choose External (or Internal
   for Workspace-only), fill app name/support email, add scopes
   `openid`, `email`, `profile`. Publish when ready (test users work while
   in Testing mode).
3. **APIs & Services → Credentials → Create credentials → OAuth client ID →
   Web application**.
4. **Authorized redirect URI** — add exactly:
   `https://example.com/auth/google/callback`
   (your real domain; must match `google_redirect_uri` character-for-character).
   For local dev also add `http://localhost:8000/auth/google/callback` if used.
5. Copy the **Client ID** into `google_client_id`. Put the **Client secret**
   only in your environment variable — never in code or git.
6. One OAuth client per app/environment is recommended.

Security built in: authorization-code flow + PKCE (S256), single-use
`state` + `nonce`, ID-token signature verified against Google JWKS with
pinned RS256, `iss`/`aud`/`exp`/`iat` checked, identity is `iss+sub`
(never email), unverified-email and silent merge with an existing password
account are blocked (user links Google from settings after password login).

## Sending mail: Zoho / Outlook / Yahoo / Gmail SMTP

Presets in `auth_module/mailers.py` (`SMTP_PRESETS`), all port 587 + STARTTLS:

| Sender mailbox | Host | Notes |
|---|---|---|
| Zoho | `smtp.zoho.in` (use `smtp.zoho.com` / `.eu` per your Zoho region) | Enable SMTP access in Zoho Mail settings; use an **app password** if 2FA is on. Or use `zoho_api_mailer` with the Zoho Mail API. |
| Gmail | `smtp.gmail.com` | Requires 2-Step Verification + an **app password** (Google Account → Security → App passwords). Normal account password will not work. |
| Outlook / Microsoft 365 | `smtp.office365.com` | App password if MFA is on; SMTP AUTH must be enabled for the mailbox. |
| Yahoo | `smtp.mail.yahoo.com` | Generate an **app password** in Yahoo Account Security. |
| Company / other | your provider's host | Pass `host=`/`port=` directly to `smtp_mailer`. |

Deliverability checklist: send from your real domain, and set up **SPF,
DKIM and DMARC** DNS records for it, or verification codes will land in spam.
Test registration with a Gmail, a Zoho/Outlook/Yahoo and a company address
before launch.

You may also inject any `mailer(email, subject, body)` callable — e.g. your
existing transactional-email function — instead of the built-in mailers.

## API

OpenAPI 3.1 spec is served at `GET /auth/openapi.json`.

| Method & path | Purpose |
|---|---|
| `POST /auth/register` | Email + password; sends one-time verification OTP, **no session** |
| `POST /auth/verify-email/request` | Resend verification OTP (enumeration-safe, max 3/hour/email) |
| `POST /auth/verify-email/verify` | Verify email once with OTP; then password login |
| `POST /auth/gmail/request` | Login with Gmail + OTP: request code (manual OTP, **not** Google OAuth) |
| `POST /auth/gmail/verify` | Verify Gmail OTP → session + user contract; same Gmail = same user ID |
| `POST /auth/login` | Individual email + passcode (Gmail/OIDC accounts: 403, passcode login locked) |
| `GET /admin` | Admin entry / login UI spec (path configurable) |
| `POST /auth/admin/login` | Admin identifier + passcode, POST only, role + lockout |
| `GET /auth/ui-spec` | Login UI spec: labels, POST forms, field types/autocomplete |
| `POST /auth/set-password` | Alias of change-password; Gmail/OIDC accounts get 403 |
| `POST /auth/logout` | Real logout — server session deleted (CSRF header required) |
| `GET /auth/me` | User contract + `account_actions` + CSRF token |
| `GET /auth/google/start?next=/path` | Start Google login (allowlisted `next` only) |
| `GET /auth/google/callback` | Google OAuth redirect target |
| `GET /auth/google-recovery` | Link to official Google account recovery |
| `POST /auth/forgot` | Forgot password: reset link by email (enumeration-safe) |
| `POST /auth/forgot/otp/request` | Forgot password: OTP to password-account mailbox (rate-limited; Gmail/OIDC get none) |
| `POST /auth/forgot/otp/verify` | Verify reset OTP → single-use reset token |
| `POST /auth/reset` | Set new password with single-use token; revokes all sessions |
| `POST /auth/change-password` | Change password, password accounts only (Gmail/OIDC 403); revokes other sessions |
| `POST /auth/otp/request` · `/auth/otp/verify` | Legacy generic email-OTP login — **disabled by default (403)**; Gmail + OTP above is the supported OTP login |

Authenticated cookie POSTs (logout, change/set-password) require header
`X-CSRF-Token` (value from `GET /auth/me`).

**User contract** (login responses + `GET /auth/me`): `id`, `email`,
`display_name`, `role`, `login_method`
(`gmail_otp` | `google_oidc` | `password`), `email_verified`,
`passcode_required`, `password_change_allowed`, `same_gmail_login`.
Render account UI from `account_actions` — it never contains a password
action for Gmail/OIDC accounts. The OTP sender/backend mailbox is never
exposed in any UI or API response.

## Configuration reference (`AuthConfig`)

| Field | Default | Meaning |
|---|---|---|
| `app_id` | required | Short app identifier (used in mail subjects/audit) |
| `base_url` | required | Canonical `https://` URL (localhost allowed for dev); reset links are built from this, never from the request Host header |
| `google_client_id` / `google_client_secret_env` / `google_redirect_uri` | `""` | Google login (all three together) |
| `allowed_redirect_paths` | `("/",)` | Allowlist for post-login `next` paths (open-redirect defence) |
| `allowed_email_domains` | `()` = any | Restrict registration/login to these domains (staff apps) |
| `session_ttl` | 7 days | Session lifetime (seconds) |
| `otp_ttl` / `otp_max_attempts` | 600s / 5 | Verification & reset OTP lifetime / attempts |
| `reset_ttl` | 1800s | Reset-link lifetime |
| `login_max_failures` / `login_lockout` | 8 / 900s | Login lockout |
| `cookie_name` / `cookie_secure` | `"session"` / `True` | Session cookie (`HttpOnly; Secure; SameSite=Lax`) |
| `min_password_len` / `max_password_len` | 10 / 128 | Passcode policy (individual/admin) |
| `gmail_otp_enabled` | `True` | Gmail + OTP login mode |
| `gmail_domains` | gmail.com, googlemail.com | Domains treated as Gmail |
| `allow_gmail_password_registration` | `False` | Legacy only: allow password accounts on Gmail addresses |
| `password_login_enabled` | `True` | Individual email + passcode mode |
| `google_oidc_enabled` | `True` | Google OIDC mode (needs client config) |
| `admin_login_enabled` / `admin_entry_path` | `True` / `/admin` | Admin entry + login |
| `user_id_prefix` | `""` | e.g. `"USR"` → `USR-<random>`; existing IDs never rewritten |
| `default_role` / `admin_role` | `user` / `admin` | RBAC roles (`require_role` hook) |
| `require_email_verification` | `True` | One-time OTP verification before passcode login |
| `otp_login_enabled` | `False` | Legacy generic email-OTP login; leave off |
| `otp_pepper_env` | `AUTH_OTP_PEPPER` | Env var NAME holding the OTP HMAC pepper |

## Setting-change trace (standing rule)

Changing any setting must trace data + action flow and update every layer:
**config → service enforcement → HTTP API → UI spec → OpenAPI → README →
examples → tests**. Mode toggles are the worked example:
`gmail_otp_enabled` / `password_login_enabled` / `google_oidc_enabled` /
`admin_login_enabled` each (a) block the service method with 403,
(b) remove the form from `login_ui_spec`, (c) remove the paths from the
published OpenAPI, and (d) are covered by `SettingsTrace` tests.
`admin_entry_path`, `user_id_prefix`, `cookie_name`/`session_ttl`,
`otp_pepper_env` and role names propagate the same way. A setting that
only hides UI is a defect.

## Security design

- Passwords hashed with **scrypt** (stdlib; documented swap point for
  Argon2id in `crypto.py` if your host app provides it).
- OTPs stored as **HMAC-SHA256 with a server pepper** (set
  `AUTH_OTP_PEPPER` via `otp_pepper_env` in production/multi-instance),
  single-use, short-lived; attempt + rate limits (3/hour/mailbox per flow, Gmail
  aliases canonicalised to one mailbox). Reset/session tokens are
  high-entropy and stored SHA-256-hashed.
- Forgot/reset responses are enumeration-safe; wrong-password vs
  unknown-email login is generic with dummy-hash timing. By design, a
  Gmail-OTP account attempting passcode login gets explicit 403 guidance
  ("sign in with Gmail + OTP") and duplicate registration gets 409.
- Sessions opaque + hashed at rest, fresh ID issued at each login, deleted
  at logout, revoked on password reset/change; CSRF double-submit on
  authenticated cookie POSTs.
- Login lockout, open-redirect allowlist, audit events with no secrets.
- Credentials by **POST body only**: any password/passcode/OTP in a URL
  query is rejected (400) and never echoed or logged (sole exemption:
  Google OIDC callback `code`+`state`, by protocol design).
- Gmail/OIDC no-password rule is enforced in the **backend** (403 on
  set/change/reset/aliases, passcode login locked), not just hidden in UI.
- UI spec (`login_ui_spec`) ships correct field `type`/`autocomplete`
  (`password`/`current-password`, `new-password`, `one-time-code` +
  numeric inputmode) and distinct field names per form, so saved-login
  fill cannot overwrite another form's identifier.
- New user IDs are random/non-sequential (optional prefix); existing IDs
  are preserved on migration. Silent account merge/conversion between
  login modes is blocked (409).
- Existing pre-verification user records (no `email_verified` field) are
  treated as verified for migration; new registrations start unverified.
  Password reset via mailbox link/OTP also marks the email verified.

**Concurrency scope:** counters, lockout and single-use tokens are atomic
within one process (locks + slow-store safe). Multi-instance deployments
must provide store-level atomicity (CAS/transactions in your `Store`) or a
single writer; `AUTH_OTP_PEPPER` alone does not make counters atomic
across processes. The emailed reset link points at
`{base_url}/auth/reset?token=…` — the **host app serves that page** and
POSTs the token + new password to `POST /auth/reset`.

**Host-app duties:** serve over HTTPS; add per-IP rate limits at your
reverse proxy; back up / scale the store (implement `Store` for Postgres at
scale); keep env secrets out of git; set SPF/DKIM/DMARC. MFA/passkeys are
not included — Google accounts bring their own 2-Step Verification.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

54 tests: happy paths plus adversarial cases — Gmail same-ID re-login with
no duplicate and hash `NULL`, no password provision in UI/API (403),
passcode-login lock, Gmail password-registration rejection, Gmail OTP
expiry/attempts/rate-limit, individual forgot/change, admin role/lockout,
UI-spec labels/field semantics, credential-in-URL rejection,
unverified-login block,
OTP-login disabled, verification one-time/expiry/resend, enumeration,
lockout, reset/OTP reuse + expiry + attempts + rate-limit, bad
`aud`/`nonce`/`iss`/`exp`, unverified-email merge, state replay, open
redirect, CSRF, cookie flags, session revocation, no-secrets audit, SQLite
persistence, real RSA-2048 RS256 sign/verify, and provider detection +
end-to-end flows for Gmail/Zoho/Outlook/Yahoo/company domains.

## Project layout

```
auth-login/
├── auth_module/        # the reusable module (config, service, crypto, ui,
│                       #   store, http_app, openapi, providers, mailers, transport)
├── examples/apps.py    # generic per-app config examples
├── tests/              # unittest suite (no external test dependencies)
├── .env.example        # environment variable names (copy, never commit real .env)
├── pyproject.toml      # optional editable install metadata
├── LICENSE             # MIT
└── README.md
```

## License

MIT — see [LICENSE](LICENSE). Free to use, copy, modify and distribute,
including commercially, with the copyright notice retained.

> **Google-primary hosts:** set `gmail_otp_enabled=False` — guest UI shows only "Continue with Google" (no OTP button) plus direct email+passcode login; create/forgot use a "verification code" label only.

## Login best practices (2 Jan 2027 sync)

HttpOnly cookie sessions only for browser flows (no token in JSON or
JS storage), SameSite=Lax + Origin check + CSRF double-submit on
cookie mutations, session rotation on login (presented session
killed), dummy-hash timing for unknown/Google-only accounts, local
breached/common password denylist (leet/keyboard/repeat/identity
terms; HIBP k-anonymity hook OFF by default, no external call),
device session list + revoke one/others (`GET /auth/sessions`),
audit events + alert hook (lockout, password reset, admin login,
MFA disable), TOTP MFA enroll/verify/disable with re-authentication,
secret encrypted at rest when `AUTH_TOTP_SECRET_KEY` is set,
hashed single-use recovery codes, enforcement at login/admin login
only when enrollment is active. Passkey/WebAuthn is flag-gated off
(`passkey_enabled=False`) pending device UAT.

## Final module (verified working, 2 Jan 2027)

- Email is the visible User ID (case-insensitive); internal ID is admin-audit only, never guest-facing.
- Unique email and unique WhatsApp/mobile across individual, Google-claim and admin-created accounts; duplicate mobile returns 409 with clear guidance; admin override needs reason + audit row.
- Google OIDC primary, no OTP button; Google/Gmail users have no set/change/forgot passcode provision in UI or backend.
- Individual users: create with verification code (Send again/resend invalidates old code, cooldown + hourly cap), login, change passcode in My Account, forgot passcode; change/forgot reject same/recent (last 5) without burning the code.
- Tenant/guest passcodes: no common/denylist/identity restriction (`guest_password_screening_enabled=False`); min 8, max 128, confirm-match and reuse rules kept. Admin/owner/staff remain fully screened.
- HttpOnly cookie sessions, CSRF, session/device list + revoke, audit/alerts, TOTP MFA, passkey flag-off pending device UAT.
