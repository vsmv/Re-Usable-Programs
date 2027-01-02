"""Generic per-app config examples. Secrets: env var NAMES only; values in host env / secret manager."""
from auth_module import AuthConfig

# Consumer web app: Gmail + OTP (no password provision) and/or Google OIDC
# for Gmail users; individual non-Gmail email + passcode; admin at /admin.
WEB_APP = AuthConfig(
    app_id="myapp",
    base_url="https://example.com",
    google_client_id="<GOOGLE_CLIENT_ID>",   # optional: Sign in with Google
    google_client_secret_env="MYAPP_GOOGLE_CLIENT_SECRET",
    google_redirect_uri="https://example.com/auth/google/callback",
    allowed_redirect_paths=("/", "/dashboard"),
    user_id_prefix="USR",                    # USR-<random>, never sequential
    admin_entry_path="/admin",
    gmail_otp_enabled=True,                  # Gmail + OTP, no password provision
    password_login_enabled=True,             # individual non-Gmail passcode
    google_oidc_enabled=True,                # Sign in with Google (separate mode)
    admin_login_enabled=True,
    # otp_pepper_env="AUTH_OTP_PEPPER",      # set this env secret in production
)

# Internal/staff app: restrict to your company email domain(s), shorter sessions
STAFF_APP = AuthConfig(
    app_id="staff-app",
    base_url="https://staff.example.com",
    allowed_email_domains=("example.com",),
    allowed_redirect_paths=("/", "/app"),
    session_ttl=8 * 3600,
)

# --- Zero-cost mailer examples (verification/forgot OTP: Gmail/Zoho/Outlook/Yahoo/any) ---
# No provider signup or fee: the code/link is sent by a mailbox you already own.
# from auth_module.mailers import smtp_mailer, zoho_api_mailer, SMTP_PRESETS
#
# Zoho mailbox via SMTP:
# mailer = smtp_mailer(**SMTP_PRESETS["zoho"], username="support@example.com",
#                      password_env="MYAPP_SMTP_PASSWORD",  # env NAME only
#                      from_addr="support@example.com")
#
# Zoho Mail API instead of SMTP:
# mailer = zoho_api_mailer(account_id="<ZOHO_ACCOUNT_ID>",
#                      from_addr="support@example.com",
#                      token_env="MYAPP_ZOHO_TOKEN", http_post=my_http_post)
#
# Outlook / Yahoo / Gmail mailboxes: SMTP_PRESETS["outlook" | "yahoo" | "gmail"]
# with an app password where the provider requires one (see README).
#
# Flow reminder: Gmail users log in with Gmail + OTP (same Gmail = same user
# ID, no password to set/change/forgot) or Google OIDC. Individual non-Gmail
# users register with a passcode, verify email once by OTP, then passcode
# login with forgot/change. Admin/staff use /admin + passcode.
