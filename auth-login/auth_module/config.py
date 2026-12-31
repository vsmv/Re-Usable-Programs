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
    otp_login_enabled:bool=False       # Design rule: OTP is NOT a regular login
    require_email_verification:bool=True  # one-time OTP verifies email at registration
    def __post_init__(self):
        if not self.app_id or not self.base_url.startswith(("https://","http://localhost","http://127.0.0.1")):
            raise ValueError("app_id and https base_url (or localhost dev) required")
        if self.google_client_id and not self.google_redirect_uri:
            raise ValueError("google_redirect_uri required with google_client_id")
    @property
    def google_client_secret(self)->str:
        return os.environ.get(self.google_client_secret_env,"") if self.google_client_secret_env else ""
    def safe_redirect(self,path:str|None)->str:
        """Relative allowlisted paths only; kills open-redirect ?next=https://evil."""
        if not path: return self.allowed_redirect_paths[0]
        p=urlparse(path)
        if p.scheme or p.netloc or not path.startswith("/") or path.startswith("//"):
            return self.allowed_redirect_paths[0]
        return path if any(path==a or (a!="/" and path.startswith(a.rstrip("/")+"/")) for a in self.allowed_redirect_paths) else self.allowed_redirect_paths[0]
    def email_allowed(self,email:str)->bool:
        return not self.allowed_email_domains or email.rsplit("@",1)[-1] in self.allowed_email_domains
