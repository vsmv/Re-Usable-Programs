from __future__ import annotations
def _p(props): return {"type":"object","properties":{k:{"type":"string"} for k in props},"required":list(props)}
def _op(summary,props=None):
    o={"summary":summary,"responses":{"200":{"description":"ok"},"400":{"description":"error"},"401":{"description":"unauthorized"},"429":{"description":"rate limited"}}}
    if props: o["requestBody"]={"required":True,"content":{"application/json":{"schema":_p(props)}}}
    return o
def openapi_spec(cfg):
    return {"openapi":"3.1.0","info":{"title":f"{cfg.app_id} Auth","version":"1.0.0"},
    "paths":{
      "/auth/register":{"post":_op("Register email+password; sends one-time email verification OTP, no session",["email","password"])},
      "/auth/verify-email/request":{"post":_op("Resend one-time email verification OTP (enumeration-safe)",["email"])},
      "/auth/verify-email/verify":{"post":_op("Verify email once with OTP; then password login (OTP does not log in)",["email","code"])},
      "/auth/login":{"post":_op("Login email+password, verified email required (enumeration-safe)",["email","password"])},
      "/auth/logout":{"post":_op("Logout (CSRF header X-CSRF-Token)")},
      "/auth/me":{"get":_op("Current user + CSRF token")},
      "/auth/google/start":{"get":_op("Start Google OIDC (PKCE+state+nonce), ?next=/path")},
      "/auth/google/callback":{"get":_op("Google OIDC callback")},
      "/auth/google-recovery":{"get":_op("Official Google recovery link only")},
      "/auth/otp/request":{"post":_op("OTP login DISABLED by default (403 unless otp_login_enabled)",["email"])},
      "/auth/otp/verify":{"post":_op("OTP login DISABLED by default (403 unless otp_login_enabled)",["email","code"])},
      "/auth/forgot":{"post":_op("Forgot app password (enumeration-safe)",["email"])},
      "/auth/forgot/otp/request":{"post":_op("Forgot password: OTP to any email mailbox, rate-limited, enumeration-safe",["email"])},
      "/auth/forgot/otp/verify":{"post":_op("Verify reset OTP -> single-use reset_token",["email","code"])},
      "/auth/reset":{"post":_op("Reset with single-use hashed token; revokes sessions",["token","password"])},
      "/auth/change-password":{"post":_op("Change password with current-password re-auth; revokes other sessions",["current","new"])},
    }}
