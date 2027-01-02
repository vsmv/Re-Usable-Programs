from __future__ import annotations
import hashlib,hmac,json,os,re,secrets,threading,time,uuid
from typing import Callable
from urllib.parse import urlencode
from .config import AuthConfig,GOOGLE_AUTH,GOOGLE_ISSUER,GOOGLE_JWKS,GOOGLE_RECOVERY_URL,GOOGLE_TOKEN
from .crypto import DUMMY_HASH,b64u_dec,hash_password,new_token,pkce_pair,token_hash,verify_password,verify_rs256
from .store import MemoryStore,Store
from .ui import account_actions as _account_actions

class AuthError(Exception):
    def __init__(self,msg:str,status:int=400): super().__init__(msg); self.status=status
GENERIC="If an account exists for that email, instructions have been sent."
BAD_CRED="Invalid email or password."
NO_PASSWORD_PROVISION="This account does not use a local password. There is no password to set or change."

_GMAIL_DOMAINS=("gmail.com","googlemail.com")
_EMAIL_RE=re.compile(r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
def valid_email(email:str)->bool:
    e=email.strip().lower()
    if not _EMAIL_RE.match(e) or e.count("@")!=1: return False
    local,domain=e.rsplit("@",1)
    if local.startswith(".") or local.endswith(".") or ".." in local: return False
    if len(local)>64 or len(e)>254: return False
    if any(not lab or lab.startswith("-") or lab.endswith("-") for lab in domain.split(".")): return False
    if domain in _GMAIL_DOMAINS and not local.split("+",1)[0].replace(".",""): return False
    return True
def norm(email:str)->str:
    """Canonical identity email. Gmail aliases are ONE mailbox: dots and
    +tags in the local part and googlemail.com all canonicalise to the same
    gmail.com address, so same mailbox = same user ID and one rate limit."""
    e=email.strip().lower()
    if "@" in e:
        local,domain=e.rsplit("@",1)
        if domain in _GMAIL_DOMAINS:
            local=local.split("+",1)[0].replace(".","")
            return f"{local}@gmail.com"
    return e

class AuthService:
    """Reusable auth pearl. mailer(email,subject,body)->None injected by host app.
    http_post(url,data)->dict / http_get(url)->dict injected for Google (mockable, no hard deps)."""
    def __init__(self,cfg:AuthConfig,store:Store|None=None,mailer:Callable|None=None,
                 http_post:Callable|None=None,http_get:Callable|None=None,clock:Callable[[],float]=time.time):
        self.cfg=cfg; self.store=store or MemoryStore(); self.mailer=mailer or (lambda *a:None)
        self.http_post=http_post; self.http_get=http_get; self.clock=clock; self.audit:list[dict]=[]
        # OTPs are 6 digits (low entropy): store HMAC with a server pepper,
        # never a bare hash. Set cfg.otp_pepper_env in prod/multi-instance;
        # otherwise a per-process pepper (codes die on restart, 10-min TTL).
        self._otp_pepper=(os.environ.get(cfg.otp_pepper_env,"") or secrets.token_hex(32)).encode()
        self._create_lock=threading.RLock()  # atomic email uniqueness in-process
        self._auth_lock=threading.RLock()  # atomic lockout/OTP attempt counters
    def _otp_hash(self,email:str,code:str)->str:
        return hmac.new(self._otp_pepper,f"{norm(email)}:{code.strip()}".encode(),hashlib.sha256).hexdigest()
    def _log(self,event:str,user_id:str=""):
        self.audit.append({"event":event,"user_id":user_id,"app":self.cfg.app_id,"at":self.clock()})  # never secrets/tokens
    # ---- users / sessions ----
    def _user_by_email(self,email):
        r=self.store.get("email_index",norm(email))
        if r: return self.store.get("users",r["id"])
        # Legacy records indexed before Gmail canonicalisation: alias-aware
        # scan so same mailbox resolves to the existing ID (never duplicate),
        # then heal the canonical index.
        for u in self.store.all("users"):
            if norm(u.get("email",""))==norm(email):
                self.store.put("email_index",norm(email),{"id":u["id"]})
                return u
        return None
    def _new_user_id(self)->str:
        # Non-sequential/non-predictable. Existing IDs are never rewritten.
        if self.cfg.user_id_prefix:
            return f"{self.cfg.user_id_prefix}-{secrets.token_hex(8).upper()}"
        return uuid.uuid4().hex
    def _create_user(self,email,password_hash=None,email_verified=False,
                     login_method="password",role=None,display_name=""):
        email=norm(email)
        if not valid_email(email) or not self.cfg.email_allowed(email): raise AuthError("Email not allowed for this app.",403)
        with self._create_lock:
            if self._user_by_email(email): raise AuthError(GENERIC,409)
            uid=self._new_user_id()
            while self.store.get("users",uid): uid=self._new_user_id()
            u={"id":uid,"email":email,"password_hash":password_hash or None,
               "created":self.clock(),"email_verified":bool(email_verified),
               "login_method":login_method,"role":role or self.cfg.default_role,
               "display_name":display_name or ""}
            self.store.put("users",u["id"],u); self.store.put("email_index",email,{"id":u["id"]}); return u
    @staticmethod
    def _method(u:dict)->str:
        if u.get("login_method"): return u["login_method"]
        if u.get("password_hash"): return "password"
        return "gmail_otp" if norm(u.get("email","")).endswith("@gmail.com") else "google_oidc"
    def public_user(self,u:dict)->dict:
        """API contract every host renders from. Gmail/OIDC: no password provision."""
        method=self._method(u)
        allowed=method=="password" and bool(u.get("password_hash")) and ((self.cfg.password_login_enabled and u.get("role")!=self.cfg.admin_role) or (u.get("role")==self.cfg.admin_role and self.cfg.admin_login_enabled)) and not (u.get("role")==self.cfg.admin_role and not self.cfg.admin_login_enabled)
        return {"id":u["id"],"email":u["email"],"display_name":u.get("display_name",""),
                "role":u.get("role",self.cfg.default_role),"login_method":method,
                "email_verified":bool(u.get("email_verified",True)),
                "passcode_required":method=="password",
                "password_change_allowed":allowed,
                "same_gmail_login":method=="gmail_otp"}
    def account_actions(self,u:dict)->list: return _account_actions(self.public_user(u))
    def _check_password(self,password:str):
        if len(password)<self.cfg.min_password_len: raise AuthError(f"Password must be at least {self.cfg.min_password_len} characters.")
        if len(password)>self.cfg.max_password_len: raise AuthError("Password is too long.")
    def require_role(self,raw_session:str,role:str)->dict:
        u=self.session_user(raw_session)
        if not u: raise AuthError("Sign in again.",401)
        if u.get("role",self.cfg.default_role)!=role: raise AuthError("Not allowed for this role.",403)
        return u
    def _session(self,user_id:str)->str:
        raw=new_token(); self.store.put("sessions",token_hash(raw),
            {"user_id":user_id,"exp":self.clock()+self.cfg.session_ttl,"csrf":new_token(16)})
        return raw
    def session_user(self,raw:str|None)->dict|None:
        if not raw: return None
        s=self.store.get("sessions",token_hash(raw))
        if not s or s["exp"]<self.clock(): return None
        u=self.store.get("users",s["user_id"])
        if not u: return None
        # Setting trace: disabling a mode revokes its live sessions too.
        if u.get("role")==self.cfg.admin_role and not self.cfg.admin_login_enabled: return None
        method=self._method(u)
        if method=="gmail_otp" and not self.cfg.gmail_otp_enabled: return None
        if method=="google_oidc" and not self.cfg.google_oidc_enabled: return None
        if method=="password" and not self.cfg.password_login_enabled and u.get("role")!=self.cfg.admin_role: return None
        if method=="email_otp" and not self.cfg.otp_login_enabled: return None
        return u
    def csrf_for(self,raw:str)->str:
        s=self.store.get("sessions",token_hash(raw)); return s["csrf"] if s else ""
    def logout(self,raw:str|None):
        if raw: self.store.delete("sessions",token_hash(raw))
    def revoke_all_sessions(self,user_id:str,keep_raw:str|None=None):
        keep=token_hash(keep_raw) if keep_raw else None
        idx=self.store.get("user_sessions",user_id) or {"hashes":[]}
        hashes=set(idx["hashes"])
        if hasattr(self.store,"keys"):  # legacy sessions missing from index
            for h in self.store.keys("sessions"):
                s=self.store.get("sessions",h)
                if s and s.get("user_id")==user_id: hashes.add(h)
        for h in hashes:
            if h!=keep: self.store.delete("sessions",h)
        self.store.put("user_sessions",user_id,{"hashes":[keep] if keep else []})
    def _issue(self,user_id:str)->str:
        raw=self._session(user_id); idx=self.store.get("user_sessions",user_id) or {"hashes":[]}
        idx["hashes"].append(token_hash(raw)); self.store.put("user_sessions",user_id,idx); return raw
    # ---- email + password ----
    def register(self,email:str,password:str,display_name:str="")->str:
        """Create password account UNVERIFIED and send one-time email OTP.
        Returns generic message, NO session: verify email once, then login with password."""
        if not self.cfg.password_login_enabled: raise AuthError("Password registration is disabled for this app.",403)
        self._check_password(password)
        if (self.cfg.is_gmail(email) or self.cfg.is_gmail(norm(email))) and not self.cfg.allow_gmail_password_registration:
            raise AuthError("Gmail accounts sign in with Gmail + OTP. No password is set for Gmail login.",400)
        if self._user_by_email(email): raise AuthError(GENERIC,409)  # no enumeration detail
        verified=not self.cfg.require_email_verification
        u=self._create_user(email,hash_password(password),email_verified=verified,login_method="password",display_name=display_name.strip()); self._log("register",u["id"])
        if not verified: self._send_verification_otp(u)
        return "Account created. Enter the one-time code sent to your email to verify it, then sign in with your password."
    def _send_verification_otp(self,u:dict):
        code=f"{secrets.randbelow(1000000):06d}"
        self.store.put("verify_otps",u["email"],{"hash":self._otp_hash(u["email"],code),"exp":self.clock()+self.cfg.otp_ttl,"attempts":0})
        self.mailer(u["email"],f"Verify your {self.cfg.app_id} email",
                    f"Email verification code: {code} (valid {self.cfg.otp_ttl//60} min, one-time). Then sign in with your password.")
        self._log("email_verification_requested",u["id"])
    def request_email_verification(self,email:str):
        with self._auth_lock: return self._request_email_verification(email)
    def _request_email_verification(self,email:str)->str:
        """Resend one-time verification OTP. Enumeration-safe, max 3/hour/email."""
        email=norm(email); now=self.clock()
        rl=self.store.get("verify_otp_rate",email) or {"n":0,"window":now}
        if now-rl["window"]>3600: rl={"n":0,"window":now}
        rl["n"]+=1; self.store.put("verify_otp_rate",email,rl)
        u=self._user_by_email(email)
        if u and not u.get("email_verified",True) and rl["n"]<=3: self._send_verification_otp(u)
        return GENERIC
    def verify_email_otp(self,email:str,code:str):
        with self._auth_lock: return self._verify_email_otp(email,code)
    def _verify_email_otp(self,email:str,code:str)->bool:
        """One-time registration verification only. Does NOT log in; password login follows."""
        email=norm(email); rec=self.store.get("verify_otps",email)
        if not rec or rec["exp"]<self.clock(): raise AuthError("Invalid or expired code.",401)
        rec["attempts"]+=1
        if rec["attempts"]>self.cfg.otp_max_attempts:
            self.store.delete("verify_otps",email); raise AuthError("Invalid or expired code.",429)
        self.store.put("verify_otps",email,rec)
        import hmac
        if not hmac.compare_digest(rec["hash"],self._otp_hash(email,code)): raise AuthError("Invalid or expired code.",401)
        self.store.delete("verify_otps",email)  # one-time
        u=self._user_by_email(email)
        if not u: raise AuthError("Invalid or expired code.",401)
        u["email_verified"]=True; self.store.put("users",u["id"],u)
        self._log("email_verified",u["id"]); return True
    def login(self,email:str,password:str)->str:
        with self._auth_lock: return self._login(email,password)
    def _login(self,email:str,password:str)->str:
        if not self.cfg.password_login_enabled: raise AuthError("Password login is disabled for this app.",403)
        email=norm(email); now=self.clock()
        if not self.cfg.email_allowed(email): raise AuthError(BAD_CRED,401)
        u=self._user_by_email(email)
        if u and u.get("role")==self.cfg.admin_role and not self.cfg.admin_login_enabled:
            raise AuthError("Admin login is disabled for this app.",403)
        key=f"login:{u['id']}" if u else f"login:{email}"  # per-account, shared admin/regular
        fail=self.store.get("login_fail",key) or {"n":0,"until":0}
        if fail["until"]>now: raise AuthError(BAD_CRED,429)
        if u and self._method(u) in ("gmail_otp","google_oidc","email_otp"):
            raise AuthError(NO_PASSWORD_PROVISION,403)  # passcode login locked
        ok=verify_password(u["password_hash"] if u and u["password_hash"] else DUMMY_HASH,password)
        if not u or not u["password_hash"] or not ok:
            fail["n"]+=1
            if fail["n"]>=self.cfg.login_max_failures: fail={"n":0,"until":now+self.cfg.login_lockout}
            self.store.put("login_fail",key,fail); self._log("login_fail"); raise AuthError(BAD_CRED,401)
        if self.cfg.require_email_verification and not u.get("email_verified",True):
            raise AuthError("Verify your email with the one-time code sent at registration, then sign in with your password.",403)
        self.store.delete("login_fail",key); self._log("login",u["id"]); return self._issue(u["id"])
    def change_password(self,raw_session:str,current:str,new:str)->None:
        with self._auth_lock: return self._change_password(raw_session,current,new)
    def _change_password(self,raw_session:str,current:str,new:str)->None:
        u=self.session_user(raw_session)
        if not u: raise AuthError("Sign in again.",401)
        if self._method(u)!="password":
            raise AuthError(NO_PASSWORD_PROVISION,403)  # Gmail/OIDC: no provision, any alias
        if u.get("role")==self.cfg.admin_role and not self.cfg.admin_login_enabled:
            raise AuthError("Admin login is disabled for this app.",403)
        if not self.cfg.password_login_enabled and u.get("role")!=self.cfg.admin_role:
            raise AuthError("Password login is disabled for this app.",403)
        if not u["password_hash"] or not verify_password(u["password_hash"],current):
            raise AuthError(BAD_CRED,401)  # recent re-auth: stolen session alone cannot lock owner out
        self._check_password(new)
        u["password_hash"]=hash_password(new); self.store.put("users",u["id"],u)
        self.revoke_all_sessions(u["id"],keep_raw=raw_session); self._log("password_change",u["id"])
    def set_password(self,raw_session:str,new:str,current:str="")->None:
        """Ops alias for change_password; same Gmail/OIDC 403, never a side door."""
        return self.change_password(raw_session,current,new)
    # ---- forgot / reset (app password only; Gmail = official recovery link) ----
    def forgot_password(self,email:str):
        with self._auth_lock: return self._forgot_password(email)
    def _forgot_password(self,email:str)->str:
        email=norm(email); now=self.clock()
        rl=self.store.get("forgot_rate",email) or {"n":0,"window":now}
        if now-rl["window"]>3600: rl={"n":0,"window":now}
        rl["n"]+=1; self.store.put("forgot_rate",email,rl)
        u=self._user_by_email(email)
        if u and u["password_hash"] and self._method(u)=="password" and ((self.cfg.password_login_enabled and u.get("role")!=self.cfg.admin_role) or (u.get("role")==self.cfg.admin_role and self.cfg.admin_login_enabled)) and rl["n"]<=3:
            raw=new_token()
            self.store.put("reset_tokens",token_hash(raw),{"user_id":u["id"],"exp":self.clock()+self.cfg.reset_ttl,"used":False})
            link=f"{self.cfg.base_url.rstrip('/')}/auth/reset?token={raw}"  # config base, never Host header
            self.mailer(u["email"],f"Reset your {self.cfg.app_id} password",f"Reset link (valid {self.cfg.reset_ttl//60} min, single use): {link}")
            self._log("reset_requested",u["id"])
        return GENERIC  # identical for unknown / Google-only accounts
    def reset_password(self,raw_token:str,new:str):
        with self._auth_lock: return self._reset_password(raw_token,new)
    def _reset_password(self,raw_token:str,new:str)->None:
        rec=self.store.get("reset_tokens",token_hash(raw_token))
        if not rec or rec["used"] or rec["exp"]<self.clock(): raise AuthError("Reset link is invalid or expired.",400)
        self._check_password(new)
        rec["used"]=True; self.store.put("reset_tokens",token_hash(raw_token),rec)  # burn before use
        u=self.store.get("users",rec["user_id"])
        if self._method(u)!="password": raise AuthError(NO_PASSWORD_PROVISION,403)
        if u.get("role")==self.cfg.admin_role and not self.cfg.admin_login_enabled:
            raise AuthError("Admin login is disabled for this app.",403)
        if not self.cfg.password_login_enabled and u.get("role")!=self.cfg.admin_role:
            raise AuthError("Password login is disabled for this app.",403)
        u["password_hash"]=hash_password(new); u["email_verified"]=True; self.store.put("users",u["id"],u)
        self.revoke_all_sessions(u["id"]); self._log("password_reset",u["id"])
    # ---- forgot password via email OTP (ANY email provider: OTP goes to the mailbox) ----
    def request_reset_otp(self,email:str):
        with self._auth_lock: return self._request_reset_otp(email)
    def _request_reset_otp(self,email:str)->str:
        email=norm(email); now=self.clock()
        rl=self.store.get("reset_otp_rate",email) or {"n":0,"window":now}
        if now-rl["window"]>3600: rl={"n":0,"window":now}
        rl["n"]+=1; self.store.put("reset_otp_rate",email,rl)
        u=self._user_by_email(email)
        if u and u["password_hash"] and self._method(u)=="password" and ((self.cfg.password_login_enabled and u.get("role")!=self.cfg.admin_role) or (u.get("role")==self.cfg.admin_role and self.cfg.admin_login_enabled)) and rl["n"]<=3:  # max 3 reset OTPs/hour/email
            code=f"{secrets.randbelow(1000000):06d}"
            self.store.put("reset_otps",email,{"hash":self._otp_hash(email,code),"exp":now+self.cfg.otp_ttl,"attempts":0})
            self.mailer(email,f"Reset your {self.cfg.app_id} password",
                        f"Password reset code: {code} (valid {self.cfg.otp_ttl//60} min). If you did not request this, ignore.")
            self._log("reset_otp_requested",u["id"])
        return GENERIC  # identical for unknown/Google-only/rate-limited: no enumeration
    def verify_reset_otp(self,email:str,code:str):
        with self._auth_lock: return self._verify_reset_otp(email,code)
    def _verify_reset_otp(self,email:str,code:str)->str:
        """Returns a short-lived single-use reset grant token for reset_password()."""
        email=norm(email); rec=self.store.get("reset_otps",email)
        if not rec or rec["exp"]<self.clock(): raise AuthError("Invalid or expired code.",401)
        rec["attempts"]+=1
        if rec["attempts"]>self.cfg.otp_max_attempts:
            self.store.delete("reset_otps",email); raise AuthError("Invalid or expired code.",429)
        self.store.put("reset_otps",email,rec)
        import hmac
        if not hmac.compare_digest(rec["hash"],self._otp_hash(email,code)): raise AuthError("Invalid or expired code.",401)
        self.store.delete("reset_otps",email)  # OTP single-use
        u=self._user_by_email(email)
        if not u or self._method(u)!="password": raise AuthError("Invalid or expired code.",401)
        if u.get("role")==self.cfg.admin_role and not self.cfg.admin_login_enabled:
            raise AuthError("Invalid or expired code.",401)
        if not self.cfg.password_login_enabled and u.get("role")!=self.cfg.admin_role:
            raise AuthError("Invalid or expired code.",401)
        raw=new_token()
        self.store.put("reset_tokens",token_hash(raw),{"user_id":u["id"],"exp":self.clock()+600,"used":False})
        self._log("reset_otp_verified",u["id"]); return raw
    @staticmethod
    def google_recovery_url()->str: return GOOGLE_RECOVERY_URL
    # ---- email OTP login: DISABLED by default (Design rule) ----
    # OTP is one-time email verification at registration + forgot-password only.
    # Regular login is password (or Google OIDC). Legacy OTP-login only if a host
    # explicitly sets otp_login_enabled=True.
    def request_otp(self,email:str):
        with self._auth_lock: return self._request_otp(email)
    def _request_otp(self,email:str)->str:
        if not self.cfg.otp_login_enabled: raise AuthError("OTP login is disabled. Verify email once at registration, then sign in with your password.",403)
        if not valid_email(email): raise AuthError("Enter a valid email address.",400)
        email=norm(email)
        if self.cfg.is_gmail(email) and not self.cfg.gmail_otp_enabled:
            raise AuthError("Gmail + OTP login is disabled for this app.",403)
        now=self.clock()
        rl=self.store.get("legacy_otp_rate",email) or {"n":0,"window":now}
        if now-rl["window"]>3600: rl={"n":0,"window":now}
        rl["n"]+=1; self.store.put("legacy_otp_rate",email,rl)
        u=self._user_by_email(email)
        if rl["n"]<=3 and (u or self.cfg.email_allowed(email)):
            code=f"{secrets.randbelow(1000000):06d}"
            self.store.put("otps",email,{"hash":self._otp_hash(email,code),"exp":self.clock()+self.cfg.otp_ttl,"attempts":0})
            self.mailer(email,f"Your {self.cfg.app_id} sign-in code",f"Code: {code} (valid {self.cfg.otp_ttl//60} min)")
        return GENERIC
    def verify_otp(self,email:str,code:str):
        with self._auth_lock: return self._verify_otp(email,code)
    def _verify_otp(self,email:str,code:str)->str:
        if not self.cfg.otp_login_enabled: raise AuthError("OTP login is disabled. Verify email once at registration, then sign in with your password.",403)
        if self.cfg.is_gmail(email) and not self.cfg.gmail_otp_enabled:
            raise AuthError("Gmail + OTP login is disabled for this app.",403)
        email=norm(email); rec=self.store.get("otps",email)
        if not rec or rec["exp"]<self.clock(): raise AuthError("Invalid or expired code.",401)
        rec["attempts"]+=1
        if rec["attempts"]>self.cfg.otp_max_attempts:
            self.store.delete("otps",email); raise AuthError("Invalid or expired code.",429)
        self.store.put("otps",email,rec)
        import hmac
        if not hmac.compare_digest(rec["hash"],self._otp_hash(email,code)): raise AuthError("Invalid or expired code.",401)
        self.store.delete("otps",email)  # single use
        existing=self._user_by_email(email)
        if existing and self._method(existing) in ("password","google_oidc"):
            raise AuthError("Sign in with your password.",403)  # never downgrade passcode/OIDC accounts
        u=existing or self._create_user(email,email_verified=True,login_method="gmail_otp" if self.cfg.is_gmail(email) else "email_otp")
        self._log("otp_login",u["id"]); return self._issue(u["id"])
    # ---- Gmail + OTP login (manual OTP flow; NOT Google OAuth) ----
    # Same Gmail ID (case/space-insensitive) + OTP returns the same
    # backend-authoritative user ID. No password is ever set/changed/forgotten.
    def request_gmail_otp(self,email:str,display_name:str=""):
        with self._auth_lock: return self._request_gmail_otp(email,display_name)
    def _request_gmail_otp(self,email:str,display_name:str="")->str:
        if not self.cfg.gmail_otp_enabled: raise AuthError("Gmail + OTP login is disabled for this app.",403)
        if not valid_email(email): raise AuthError("Enter a valid Gmail address.",400)
        email=norm(email)
        if not self.cfg.is_gmail(email):
            raise AuthError("Gmail + OTP login needs a Gmail address. Other email: create an account with a password.",400)
        if not self.cfg.email_allowed(email): raise AuthError("Email not allowed for this app.",403)
        now=self.clock()
        rl=self.store.get("gmail_otp_rate",email) or {"n":0,"window":now}
        if now-rl["window"]>3600: rl={"n":0,"window":now}
        rl["n"]+=1; self.store.put("gmail_otp_rate",email,rl)
        existing=self._user_by_email(email)
        if rl["n"]<=3 and not (existing and self._method(existing)!="gmail_otp"):  # no code that can never succeed
            code=f"{secrets.randbelow(1000000):06d}"
            self.store.put("gmail_otps",email,{"hash":self._otp_hash(email,code),
                "exp":now+self.cfg.otp_ttl,"attempts":0,"name":(display_name or "").strip()})
            self.mailer(email,f"Your {self.cfg.app_id} sign-in code",
                        f"Sign-in code: {code} (valid {self.cfg.otp_ttl//60} min, one-time).")
            self._log("gmail_otp_requested")
        return GENERIC
    def verify_gmail_otp(self,email:str,code:str):
        with self._auth_lock: return self._verify_gmail_otp(email,code)
    def _verify_gmail_otp(self,email:str,code:str)->str:
        if not self.cfg.gmail_otp_enabled: raise AuthError("Gmail + OTP login is disabled for this app.",403)
        email=norm(email); rec=self.store.get("gmail_otps",email)
        if not rec or rec["exp"]<self.clock(): raise AuthError("Invalid or expired code.",401)
        rec["attempts"]+=1
        if rec["attempts"]>self.cfg.otp_max_attempts:
            self.store.delete("gmail_otps",email); raise AuthError("Invalid or expired code.",429)
        self.store.put("gmail_otps",email,rec)
        import hmac
        if not hmac.compare_digest(rec["hash"],self._otp_hash(email,code)): raise AuthError("Invalid or expired code.",401)
        self.store.delete("gmail_otps",email)  # single use
        u=self._user_by_email(email)
        if u and self._method(u)!="gmail_otp":
            raise AuthError("An account already exists for this email. Sign in the original way.",409)  # no silent merge/conversion; hash untouched
        if not u:
            u=self._create_user(email,password_hash=None,email_verified=True,
                                login_method="gmail_otp",display_name=rec.get("name",""))
            self._log("gmail_register",u["id"])
        elif rec.get("name") and not u.get("display_name"):
            u["display_name"]=rec["name"]; self.store.put("users",u["id"],u)
        self._log("gmail_otp_login",u["id"]); return self._issue(u["id"])
    # ---- admin / staff (separate entry, passcode retained) ----
    def create_admin(self,identifier:str,email:str,password:str)->dict:
        with self._create_lock: return self._create_admin(identifier,email,password)
    def _create_admin(self,identifier:str,email:str,password:str)->dict:
        """Host bootstrap only (never a public route). Identifier e.g. 'admin'."""
        if not self.cfg.admin_login_enabled: raise AuthError("Admin login is disabled for this app.",403)
        self._check_password(password)
        if (self.cfg.is_gmail(email) or self.cfg.is_gmail(norm(email))) and not self.cfg.allow_gmail_password_registration:
            raise AuthError("Admin passcode accounts use a non-Gmail email; Gmail has no password provision.",400)
        ident=identifier.strip().lower()
        if self.store.get("admin_index",ident) or self._user_by_email(email):
            raise AuthError("Admin already exists.",409)
        u=self._create_user(email,hash_password(password),email_verified=True,
                            login_method="password",role=self.cfg.admin_role)
        self.store.put("admin_index",ident,{"id":u["id"]}); self._log("admin_created",u["id"])
        return u
    def admin_login(self,identifier:str,password:str)->str:
        with self._auth_lock: return self._admin_login(identifier,password)
    def _admin_login(self,identifier:str,password:str)->str:
        if not self.cfg.admin_login_enabled: raise AuthError("Admin login is disabled for this app.",403)
        ident=identifier.strip().lower(); now=self.clock()
        r=self.store.get("admin_index",ident)
        u=self.store.get("users",r["id"]) if r else self._user_by_email(ident)
        key=f"login:{u['id']}" if u else f"login:{ident}"  # same counter as regular login
        fail=self.store.get("login_fail",key) or {"n":0,"until":0}
        if fail["until"]>now: raise AuthError(BAD_CRED,429)
        ok=verify_password(u["password_hash"] if u and u.get("password_hash") else DUMMY_HASH,password)
        if not u or u.get("role")!=self.cfg.admin_role or not ok:
            fail["n"]+=1
            if fail["n"]>=self.cfg.login_max_failures: fail={"n":0,"until":now+self.cfg.login_lockout}
            self.store.put("login_fail",key,fail); self._log("admin_login_fail")
            raise AuthError(BAD_CRED,401)
        self.store.delete("login_fail",key); self._log("admin_login",u["id"])
        return self._issue(u["id"])
    # ---- Google OIDC (authorization code + PKCE) ----
    def google_start(self,next_path:str="/")->str:
        if not self.cfg.google_oidc_enabled: raise AuthError("Google login is disabled for this app.",403)
        if not self.cfg.google_client_id: raise AuthError("Google login not configured.",501)
        verifier,challenge=pkce_pair(); state=new_token(16); nonce=new_token(16)
        self.store.put("oidc_state",state,{"verifier":verifier,"nonce":nonce,
            "next":self.cfg.safe_redirect(next_path),"exp":self.clock()+600})
        q=urlencode({"client_id":self.cfg.google_client_id,"redirect_uri":self.cfg.google_redirect_uri,
            "response_type":"code","scope":"openid email profile","state":state,"nonce":nonce,
            "code_challenge":challenge,"code_challenge_method":"S256","prompt":"select_account"})
        return f"{GOOGLE_AUTH}?{q}"
    def google_callback(self,code:str,state:str):
        with self._auth_lock: return self._google_callback(code,state)
    def _google_callback(self,code:str,state:str)->tuple[str,str]:
        if not self.cfg.google_oidc_enabled: raise AuthError("Google login is disabled for this app.",403)
        rec=self.store.get("oidc_state",state)
        if not rec or rec["exp"]<self.clock(): raise AuthError("Login session expired. Try again.",400)
        self.store.delete("oidc_state",state)  # state single-use
        if not self.http_post or not self.http_get: raise AuthError("Google transport not wired by host app.",501)
        tok=self.http_post(GOOGLE_TOKEN,{"code":code,"client_id":self.cfg.google_client_id,
            "client_secret":self.cfg.google_client_secret,"redirect_uri":self.cfg.google_redirect_uri,
            "grant_type":"authorization_code","code_verifier":rec["verifier"]})
        claims=self.verify_id_token(tok.get("id_token","") if isinstance(tok,dict) else "",rec["nonce"])
        return self._login_oidc(claims),rec["next"]
    def verify_id_token(self,id_token:str,expected_nonce:str)->dict:
        try: h_b,p_b,s_b=id_token.split("."); header=json.loads(b64u_dec(h_b)); claims=json.loads(b64u_dec(p_b))
        except Exception: raise AuthError("Invalid identity token.",401)
        if not isinstance(header,dict) or not isinstance(claims,dict): raise AuthError("Invalid identity token.",401)
        if header.get("alg")!="RS256": raise AuthError("Invalid identity token.",401)  # pinned, never from token
        jwks=self.http_get(GOOGLE_JWKS)
        key=next((k for k in jwks.get("keys",[]) if k.get("kid")==header.get("kid")),None)
        if not key: raise AuthError("Invalid identity token.",401)
        n=int.from_bytes(b64u_dec(key["n"]),"big"); e=int.from_bytes(b64u_dec(key["e"]),"big")
        if not verify_rs256(f"{h_b}.{p_b}".encode(),b64u_dec(s_b),n,e): raise AuthError("Invalid identity token.",401)
        now=self.clock()
        if claims.get("iss") not in (GOOGLE_ISSUER,"accounts.google.com"): raise AuthError("Invalid identity token.",401)
        if claims.get("aud")!=self.cfg.google_client_id: raise AuthError("Invalid identity token.",401)
        if not claims.get("sub") or claims.get("exp",0)<now or claims.get("iat",0)>now+300: raise AuthError("Invalid identity token.",401)
        import hmac
        if not hmac.compare_digest(str(claims.get("nonce","")),expected_nonce): raise AuthError("Invalid identity token.",401)
        return claims
    def _login_oidc(self,claims:dict)->str:
        ident=f"{claims['iss']}|{claims['sub']}"  # identity = iss+sub, never email
        r=self.store.get("identities",ident)
        if r: self._log("google_login",r["id"]); return self._issue(r["id"])
        email=norm(claims.get("email",""))
        if not email or claims.get("email_verified") is not True: raise AuthError("Verify your email with Google, then try again.",403)
        if self._user_by_email(email):
            raise AuthError("An account already exists for this email. Sign in the original way, then connect Google in settings.",409)
        u=self._create_user(email,email_verified=True,login_method="google_oidc",display_name=claims.get("name","")); self.store.put("identities",ident,{"id":u["id"]})
        self._log("google_register",u["id"]); return self._issue(u["id"])
    def link_google(self,raw_session:str,claims:dict)->None:
        if not self.cfg.google_oidc_enabled: raise AuthError("Google login is disabled for this app.",403)
        if not isinstance(claims,dict) or not claims.get("iss") or not claims.get("sub"):
            raise AuthError("Invalid identity token.",401)
        u=self.session_user(raw_session)
        if not u: raise AuthError("Sign in again.",401)
        if claims.get("email_verified") is not True or norm(claims.get("email",""))!=norm(u["email"]):
            raise AuthError("Google email must be verified and match this account.",403)
        ident=f"{claims['iss']}|{claims['sub']}"
        existing=self.store.get("identities",ident)
        if existing and existing["id"]!=u["id"]:
            raise AuthError("This Google account is already linked to another user.",409)
        self.store.put("identities",ident,{"id":u["id"]}); self._log("google_linked",u["id"])
