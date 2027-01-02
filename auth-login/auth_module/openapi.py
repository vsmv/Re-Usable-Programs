from __future__ import annotations
def _p(props): return {"type":"object","properties":{k:{"type":"string"} for k in props},"required":list(props)}
def _op(summary,props=None):
    o={"summary":summary,"responses":{"200":{"description":"ok"},"400":{"description":"error"},"401":{"description":"unauthorized"},"429":{"description":"rate limited"}}}
    if props: o["requestBody"]={"required":True,"content":{"application/json":{"schema":_p(props)}}}
    return o
def openapi_spec(cfg):
    paths={
      "/auth/register":{"post":_op("Register email+password; sends one-time email verification OTP, no session",["email","password"])},
      "/auth/verify-email/request":{"post":_op("Resend one-time email verification OTP (enumeration-safe)",["email"])},
      "/auth/verify-email/verify":{"post":_op("Verify email once with OTP; then password login (OTP does not log in)",["email","code"])},
      "/auth/login":{"post":_op("Individual email+password login (Gmail/OIDC accounts: 403, passcode login locked)",["email","password"])},
      "/auth/gmail/request":{"post":_op("Login with Gmail + OTP: request code (manual OTP, NOT Google OAuth); optional name",["email"])},
      "/auth/gmail/verify":{"post":_op("Verify Gmail OTP: same Gmail returns same user ID; login_method=gmail_otp, passcode_required=false, password_change_allowed=false",["email","code"])},
      "/auth/admin/login":{"post":_op("Admin login by POST only (entry page: admin_entry_path, default /admin)",["identifier","password"])},
      cfg.admin_entry_path:{"get":_op("Admin entry / login UI spec (host renders forms)")},
      "/auth/ui-spec":{"get":_op("Login UI spec: labels, POST forms, field types/autocomplete")},
      "/auth/set-password":{"post":_op("Alias of change-password; Gmail/OIDC accounts 403 (no password provision)",["current","new"])},
      "/auth/logout":{"post":_op("Logout (CSRF header X-CSRF-Token)")},
      "/auth/me":{"get":_op("Current user contract (login_method, passcode_required, password_change_allowed, same_gmail_login, role) + account_actions + CSRF")},
      "/auth/google/start":{"get":_op("Start Google OIDC (PKCE+state+nonce), ?next=/path")},
      "/auth/google/callback":{"get":_op("Google OIDC callback")},
      "/auth/google-recovery":{"get":_op("Official Google recovery link only")},
      "/auth/otp/request":{"post":_op("OTP login DISABLED by default (403 unless otp_login_enabled)",["email"])},
      "/auth/otp/verify":{"post":_op("OTP login DISABLED by default (403 unless otp_login_enabled)",["email","code"])},
      "/auth/forgot":{"post":_op("Forgot password, password accounts only (enumeration-safe; Gmail/OIDC get no mail)",["email"])},
      "/auth/forgot/otp/request":{"post":_op("Forgot password: OTP to password-account mailbox, rate-limited, enumeration-safe",["email"])},
      "/auth/forgot/otp/verify":{"post":_op("Verify reset OTP -> single-use reset_token",["email","code"])},
      "/auth/reset":{"post":_op("Reset with single-use hashed token; revokes sessions",["token","password"])},
      "/auth/change-password":{"post":_op("Change password (password accounts only; Gmail/OIDC 403); revokes other sessions",["current","new"])},
    }
    # Setting trace: a disabled mode disappears from the published API too.
    if not cfg.gmail_otp_enabled:
        paths.pop("/auth/gmail/request"); paths.pop("/auth/gmail/verify")
    if not cfg.password_login_enabled:
        for k in ["/auth/register","/auth/verify-email/request","/auth/verify-email/verify",
                  "/auth/login","/auth/set-password","/auth/forgot","/auth/forgot/otp/request",
                  "/auth/forgot/otp/verify","/auth/reset","/auth/change-password"]:
            paths.pop(k,None)
    if not cfg.admin_login_enabled:
        paths.pop("/auth/admin/login",None); paths.pop(cfg.admin_entry_path,None)
    if not cfg.google_oidc_enabled or not cfg.google_client_id:
        paths.pop("/auth/google/start",None); paths.pop("/auth/google/callback",None)
    if not cfg.otp_login_enabled:
        paths.pop("/auth/otp/request",None); paths.pop("/auth/otp/verify",None)
    return {"openapi":"3.1.0","info":{"title":f"{cfg.app_id} Auth","version":"1.1.0"},"paths":paths}
