from __future__ import annotations
from dataclasses import dataclass, field
from urllib.parse import urlparse
import os

GOOGLE_ISSUER="https://accounts.google.com"
GOOGLE_AUTH="https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN="https://oauth2.googleapis.com/token"
GOOGLE_JWKS="https://www.googleapis.com/oauth2/v3/certs"
# Official recovery only. This module never automates a Gmail password reset.
GOOGLE_RECOVERY_URL="https://accounts.google.com/signin/recovery"

@dataclass(frozen=True)
class AuthConfig:
    app_id:str
    base_url:str                      # canonical, from config never Host header
    google_client_id:str=""
    google_client_secret_env:str=""    # env var NAME only, never the secret
    google_redirect_uri:str=""
    allowed_redirect_paths:tuple[str,...]=("/",)
    allowed_email_domains:tuple[str,...]=()   # empty = any
    session_ttl:int=7*24*3600
    otp_ttl:int=600
    otp_max_attempts:int=5
    reset_ttl:int=1800
    login_max_failures:int=8
    login_lockout:int=900
    cookie_name:str="session"
    cookie_secure:bool=True
    min_password_len:int=10
    max_password_len:int=128
    # Finalised login modes (all configurable per app):
    password_login_enabled:bool=True        # individual non-Gmail email + passcode
    gmail_otp_enabled:bool=True             # set False when Google OIDC primary: no OTP button
    gmail_domains:tuple[str,...]=("gmail.com","googlemail.com")
    allow_gmail_password_registration:bool=False  # Gmail addresses use Gmail+OTP/OIDC
    google_oidc_enabled:bool=True           # separate provider mode, same no-local-password rule
    admin_login_enabled:bool=True
    admin_entry_path:str="/admin"           # discoverable admin entry (POST login API below)
    user_id_prefix:str=""                   # e.g. "USR" -> USR-<random>, never sequential
    default_role:str="user"
    admin_role:str="admin"
    otp_login_enabled:bool=False       # legacy generic email-OTP login; Gmail+OTP is separate above
    otp_pepper_env:str="AUTH_OTP_PEPPER"  # env NAME; set in prod/multi-instance (OTP HMAC pepper)
    require_email_verification:bool=True  # one-time OTP verifies email at registration
    hibp_k_anonymity_enabled:bool=False  # external call, OFF default
    totp_secret_key_env:str="AUTH_TOTP_SECRET_KEY"  # env NAME; encrypts TOTP secret at rest
    passkey_enabled:bool=False  # WebAuthn flag, off until device UAT
    denied_password_terms:tuple[str,...]=()  # business/identity terms
    guest_password_screening_enabled:bool=True  # False: tenant/guest no common/denylist/identity restriction (min/max kept); admin always screened
    trusted_proxies:tuple[str,...]=()  # X-Forwarded-For honoured only from these peers (IP/CIDR)
    def __post_init__(self):
        if not self.app_id or not self.base_url.startswith(("https://","http://localhost","http://127.0.0.1")):
            raise ValueError("app_id and https base_url (or localhost dev) required")
        if self.google_client_id and not self.google_redirect_uri:
            raise ValueError("google_redirect_uri required with google_client_id")
        if (not self.admin_entry_path.startswith("/") or self.admin_entry_path.startswith("//")
                or any(c in self.admin_entry_path for c in "?#") or self.admin_entry_path.startswith("/auth/")):
            raise ValueError("admin_entry_path must be a clean absolute path outside /auth/")
        if self.default_role==self.admin_role:
            raise ValueError("default_role must differ from admin_role")
        host=urlparse(self.base_url).hostname or ""
        if not host or (self.base_url.startswith("http://") and host not in ("localhost","127.0.0.1")):
            raise ValueError("base_url must be https with a host (or http localhost dev)")
    @property
    def google_client_secret(self)->str:
        return os.environ.get(self.google_client_secret_env,"") if self.google_client_secret_env else ""
    def safe_redirect(self,path:str|None)->str:
        """Relative allowlisted paths only; kills open-redirect ?next=https://evil."""
        if not self.allowed_redirect_paths: return "/"
        if not path: return self.allowed_redirect_paths[0]
        p=urlparse(path)
        if p.scheme or p.netloc or not path.startswith("/") or path.startswith("//") or any(ord(c)<32 or c=="\\" for c in path):
            return self.allowed_redirect_paths[0]
        return path if any(path==a or (a!="/" and path.startswith(a.rstrip("/")+"/")) for a in self.allowed_redirect_paths) else self.allowed_redirect_paths[0]
    def email_allowed(self,email:str)->bool:
        if not self.allowed_email_domains: return True
        domain=email.strip().lower().rsplit("@",1)[-1]
        allowed={d.strip().lower() for d in self.allowed_email_domains}
        if domain in self.gmail_domains and allowed & set(self.gmail_domains): return True
        return domain in allowed

    def is_gmail(self,email:str)->bool:
        # Gmail identity is a fact of the mailbox, not a toggle: standard
        # Gmail domains always count, plus any configured extras.
        if "@" not in email: return False
        domain=email.strip().lower().rsplit("@",1)[-1]
        configured={d.strip().lower() for d in self.gmail_domains}
        return domain in configured or domain in ("gmail.com","googlemail.com")
