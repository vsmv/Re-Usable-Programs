"""Host-UI contract: form specs any frontend can render verbatim.

Rules baked in:
- Manual Gmail flow is labelled "Login with Gmail + OTP" — it is NOT Google
  OAuth. Real Google sign-in is the separate OIDC mode ("Sign in with Google").
- Gmail-OTP / Google-OIDC accounts have NO set/change-password provision:
  account_actions() omits it and the backend rejects it (403) regardless.
- Credentials travel by POST body only, never in a URL.
- Distinct field names per form + correct type/autocomplete, so browser
  saved-login fill cannot overwrite another form's identifier field.
- The OTP sender / backend mailbox is never exposed to the UI.
"""
from __future__ import annotations


def _field(name, label, type="text", autocomplete="off", **kw):
    return {"name": name, "label": label, "type": type,
            "autocomplete": autocomplete, **kw}


def login_ui_spec(cfg) -> dict:
    forms = []
    if cfg.gmail_otp_enabled:
        forms.append({
            "id": "gmail_otp", "label": "Login with Gmail + OTP",
            "method": "POST", "request_path": "/auth/gmail/request",
            "verify_path": "/auth/gmail/verify",
            "note": "Same Gmail ID + OTP every login. No password to set or change.",
            "fields": [
                _field("gmail_name", "Full name", autocomplete="name"),
                _field("gmail_email", "Gmail address", type="email",
                       autocomplete="email"),
                _field("gmail_otp_code", "One-time code", autocomplete="one-time-code",
                       inputmode="numeric", pattern="[0-9]{6}"),
            ]})
    if cfg.password_login_enabled:
        forms.append({
            "id": "password_login", "label": "Login with email + password",
            "method": "POST", "path": "/auth/login",
            "fields": [
                _field("login_email", "Email", type="email", autocomplete="username"),
                _field("login_password", "Password", type="password",
                       autocomplete="current-password"),
            ]})
        forms.append({
            "id": "register", "label": "Create account",
            "method": "POST", "path": "/auth/register",
            "fields": [
                _field("register_name", "Full name", autocomplete="name"),
                _field("register_email", "Email", type="email", autocomplete="email"),
                _field("register_password", "Create password", type="password",
                       autocomplete="new-password"),
                _field("register_otp_code", "Email verification code",
                       autocomplete="one-time-code", inputmode="numeric",
                       pattern="[0-9]{6}"),
            ]})
        forms.append({
            "id": "forgot_password", "label": "Forgot password",
            "method": "POST", "path": "/auth/forgot/otp/request",
            "note": "Password accounts only; Gmail/Google accounts have no password to reset.",
            "fields": [
                _field("forgot_email", "Email", type="email", autocomplete="email"),
                _field("forgot_otp_code", "Reset code", autocomplete="one-time-code",
                       inputmode="numeric", pattern="[0-9]{6}"),
                _field("forgot_new_password", "New password", type="password",
                       autocomplete="new-password"),
            ]})
    if cfg.admin_login_enabled:
        forms.append({
            "id": "admin_login", "label": "Admin login",
            "method": "POST", "path": "/auth/admin/login",
            "entry_path": cfg.admin_entry_path,
            "fields": [
                _field("admin_identifier", "Admin ID", autocomplete="username"),
                _field("admin_password", "Admin password", type="password",
                       autocomplete="current-password"),
            ]})
    return {
        "admin_entry_path": cfg.admin_entry_path if cfg.admin_login_enabled else None,
        "google_oidc": ({"label": "Sign in with Google", "start_path": "/auth/google/start"}
                        if cfg.google_oidc_enabled and cfg.google_client_id else None),
        "forms": forms,
        "logout": {"method": "POST", "path": "/auth/logout",
                   "clear_client_state": True,
                   "note": "Server session is deleted; host clears hash/local state."},
    }


def account_actions(public_user: dict) -> list:
    """Actions a host may render for this account. Password provision exists
    ONLY for password-method accounts (individual/admin/staff)."""
    actions = ["view_account", "logout"]
    if public_user.get("password_change_allowed"):
        actions.insert(1, "change_password")
    return actions
