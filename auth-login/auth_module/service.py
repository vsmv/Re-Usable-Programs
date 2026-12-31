from __future__ import annotations
import json,secrets,time,uuid
from typing import Callable
from urllib.parse import urlencode
from .config import AuthConfig,GOOGLE_AUTH,GOOGLE_ISSUER,GOOGLE_JWKS,GOOGLE_RECOVERY_URL,GOOGLE_TOKEN
from .crypto import DUMMY_HASH,b64u_dec,hash_password,new_token,pkce_pair,token_hash,verify_password,verify_rs256
from .store import MemoryStore,Store

class AuthError(Exception):
    def __init__(self,msg:str,status:int=400): super().__init__(msg); self.status=status
GENERIC="If an account exists for that email, instructions have been sent."
BAD_CRED="Invalid email or password."

def norm(email:str)->str: return email.strip().lower()

class AuthService:
    """Reusable auth pearl. mailer(email,subject,body)->None injected by host app.
    http_post(url,data)->dict / http_get(url)->dict injected for Google (mockable, no hard deps)."""
    def __init__(self,cfg:AuthConfig,store:Store|None=None,mailer:Callable|None=None,
                 http_post:Callable|None=None,http_get:Callable|None=None,clock:Callable[[],float]=time.time):
        self.cfg=cfg; self.store=store or MemoryStore(); self.mailer=mailer or (lambda *a:None)
        self.http_post=http_post; self.http_get=http_get; self.clock=clock; self.audit:list[dict]=[]
    def _log(self,event:str,user_id:str=""):
        self.audit.append({"event":event,"user_id":user_id,"app":self.cfg.app_id,"at":self.clock()})  # never secrets/tokens
    # ---- users / sessions ----
    def _user_by_email(self,email): 
        r=self.store.get("email_index",norm(email)); return self.store.get("users",r["id"]) if r else None
    def _create_user(self,email,password_hash="",email_verified=False):
        email=norm(email)
        if "@" not in email or not self.cfg.email_allowed(email): raise AuthError("Email not allowed for this app.",403)
        u={"id":uuid.uuid4().hex,"email":email,"password_hash":password_hash,"created":self.clock(),"email_verified":bool(email_verified)}
        self.store.put("users",u["id"],u); self.store.put("email_index",email,{"id":u["id"]}); return u
    def _session(self,user_id:str)->str:
        raw=new_token(); self.store.put("sessions",token_hash(raw),
            {"user_id":user_id,"exp":self.clock()+self.cfg.session_ttl,"csrf":new_token(16)})
        return raw
    def session_user(self,raw:str|None)->dict|None:
        if not raw: return None
        s=self.store.get("sessions",token_hash(raw))
        if not s or s["exp"]<self.clock(): return None
        return self.store.get("users",s["user_id"])
    def csrf_for(self,raw:str)->str:
        s=self.store.get("sessions",token_hash(raw)); return s["csrf"] if s else ""
    def logout(self,raw:str|None):
        if raw: self.store.delete("sessions",token_hash(raw))
    def revoke_all_sessions(self,user_id:str,keep_raw:str|None=None):
        keep=token_hash(keep_raw) if keep_raw else None
        idx=self.store.get("user_sessions",user_id) or {"hashes":[]}
        for h in idx["hashes"]:
            if h!=keep: self.store.delete("sessions",h)
        self.store.put("user_sessions",user_id,{"hashes":[keep] if keep else []})
    def _issue(self,user_id:str)->str:
        raw=self._session(user_id); idx=self.store.get("user_sessions",user_id) or {"hashes":[]}
        idx["hashes"].append(token_hash(raw)); self.store.put("user_sessions",user_id,idx); return raw
    # ---- email + password ----
    def register(self,email:str,password:str)->str:
        """Create password account UNVERIFIED and send one-time email OTP.
        Returns generic message, NO session: verify email once, then login with password."""
        if len(password)<self.cfg.min_password_len: raise AuthError(f"Password must be at least {self.cfg.min_password_len} characters.")
        if self._user_by_email(email): raise AuthError(GENERIC,409)  # no enumeration detail
        verified=not self.cfg.require_email_verification
        u=self._create_user(email,hash_password(password),email_verified=verified); self._log("register",u["id"])
        if not verified: self._send_verification_otp(u)
        return "Account created. Enter the one-time code sent to your email to verify it, then sign in with your password."
    def _send_verification_otp(self,u:dict):
        code=f"{secrets.randbelow(1000000):06d}"
        self.store.put("verify_otps",u["email"],{"hash":token_hash(code),"exp":self.clock()+self.cfg.otp_ttl,"attempts":0})
        self.mailer(u["email"],f"Verify your {self.cfg.app_id} email",
                    f"Email verification code: {code} (valid {self.cfg.otp_ttl//60} min, one-time). Then sign in with your password.")
        self._log("email_verification_requested",u["id"])
    def request_email_verification(self,email:str)->str:
        """Resend one-time verification OTP. Enumeration-safe, max 3/hour/email."""
        email=norm(email); now=self.clock()
        rl=self.store.get("verify_otp_rate",email) or {"n":0,"window":now}
        if now-rl["window"]>3600: rl={"n":0,"window":now}
        rl["n"]+=1; self.store.put("verify_otp_rate",email,rl)
        u=self._user_by_email(email)
        if u and not u.get("email_verified",True) and rl["n"]<=3: self._send_verification_otp(u)
        return GENERIC
    def verify_email_otp(self,email:str,code:str)->bool:
        """One-time registration verification only. Does NOT log in; password login follows."""
        email=norm(email); rec=self.store.get("verify_otps",email)
        if not rec or rec["exp"]<self.clock(): raise AuthError("Invalid or expired code.",401)
        rec["attempts"]+=1
        if rec["attempts"]>self.cfg.otp_max_attempts:
            self.store.delete("verify_otps",email); raise AuthError("Invalid or expired code.",429)
        self.store.put("verify_otps",email,rec)
        import hmac
        if not hmac.compare_digest(rec["hash"],token_hash(code.strip())): raise AuthError("Invalid or expired code.",401)
        self.store.delete("verify_otps",email)  # one-time
        u=self._user_by_email(email)
        if not u: raise AuthError("Invalid or expired code.",401)
        u["email_verified"]=True; self.store.put("users",u["id"],u)
        self._log("email_verified",u["id"]); return True
    def login(self,email:str,password:str)->str:
        email=norm(email); now=self.clock()
        fail=self.store.get("login_fail",email) or {"n":0,"until":0}
        if fail["until"]>now: raise AuthError(BAD_CRED,429)
        u=self._user_by_email(email)
        ok=verify_password(u["password_hash"] if u and u["password_hash"] else DUMMY_HASH,password)
        if not u or not u["password_hash"] or not ok:
            fail["n"]+=1
            if fail["n"]>=self.cfg.login_max_failures: fail={"n":0,"until":now+self.cfg.login_lockout}
            self.store.put("login_fail",email,fail); self._log("login_fail"); raise AuthError(BAD_CRED,401)
        if self.cfg.require_email_verification and not u.get("email_verified",True):
            raise AuthError("Verify your email with the one-time code sent at registration, then sign in with your password.",403)
        self.store.delete("login_fail",email); self._log("login",u["id"]); return self._issue(u["id"])
    def change_password(self,raw_session:str,current:str,new:str)->None:
        u=self.session_user(raw_session)
        if not u: raise AuthError("Sign in again.",401)
        if not u["password_hash"] or not verify_password(u["password_hash"],current):
            raise AuthError(BAD_CRED,401)  # recent re-auth: stolen session alone cannot lock owner out
        if len(new)<self.cfg.min_password_len: raise AuthError(f"Password must be at least {self.cfg.min_password_len} characters.")
        u["password_hash"]=hash_password(new); self.store.put("users",u["id"],u)
        self.revoke_all_sessions(u["id"],keep_raw=raw_session); self._log("password_change",u["id"])
    # ---- forgot / reset (app password only; Gmail = official recovery link) ----
    def forgot_password(self,email:str)->str:
        u=self._user_by_email(email)
        if u and u["password_hash"]:
            raw=new_token()
            self.store.put("reset_tokens",token_hash(raw),{"user_id":u["id"],"exp":self.clock()+self.cfg.reset_ttl,"used":False})
            link=f"{self.cfg.base_url.rstrip('/')}/auth/reset?token={raw}"  # config base, never Host header
            self.mailer(u["email"],f"Reset your {self.cfg.app_id} password",f"Reset link (valid {self.cfg.reset_ttl//60} min, single use): {link}")
            self._log("reset_requested",u["id"])
        return GENERIC  # identical for unknown / Google-only accounts
    def reset_password(self,raw_token:str,new:str)->None:
        rec=self.store.get("reset_tokens",token_hash(raw_token))
        if not rec or rec["used"] or rec["exp"]<self.clock(): raise AuthError("Reset link is invalid or expired.",400)
        if len(new)<self.cfg.min_password_len: raise AuthError(f"Password must be at least {self.cfg.min_password_len} characters.")
        rec["used"]=True; self.store.put("reset_tokens",token_hash(raw_token),rec)  # burn before use
        u=self.store.get("users",rec["user_id"]); u["password_hash"]=hash_password(new); u["email_verified"]=True; self.store.put("users",u["id"],u)
        self.revoke_all_sessions(u["id"]); self._log("password_reset",u["id"])
    # ---- forgot password via email OTP (ANY email provider: OTP goes to the mailbox) ----
    def request_reset_otp(self,email:str)->str:
        email=norm(email); now=self.clock()
        rl=self.store.get("reset_otp_rate",email) or {"n":0,"window":now}
        if now-rl["window"]>3600: rl={"n":0,"window":now}
        rl["n"]+=1; self.store.put("reset_otp_rate",email,rl)
        u=self._user_by_email(email)
        if u and u["password_hash"] and rl["n"]<=3:  # max 3 reset OTPs/hour/email
            code=f"{secrets.randbelow(1000000):06d}"
            self.store.put("reset_otps",email,{"hash":token_hash(code),"exp":now+self.cfg.otp_ttl,"attempts":0})
            self.mailer(email,f"Reset your {self.cfg.app_id} password",
                        f"Password reset code: {code} (valid {self.cfg.otp_ttl//60} min). If you did not request this, ignore.")
            self._log("reset_otp_requested",u["id"])
        return GENERIC  # identical for unknown/Google-only/rate-limited: no enumeration
    def verify_reset_otp(self,email:str,code:str)->str:
        """Returns a short-lived single-use reset grant token for reset_password()."""
        email=norm(email); rec=self.store.get("reset_otps",email)
        if not rec or rec["exp"]<self.clock(): raise AuthError("Invalid or expired code.",401)
        rec["attempts"]+=1
        if rec["attempts"]>self.cfg.otp_max_attempts:
            self.store.delete("reset_otps",email); raise AuthError("Invalid or expired code.",429)
        self.store.put("reset_otps",email,rec)
        import hmac
        if not hmac.compare_digest(rec["hash"],token_hash(code.strip())): raise AuthError("Invalid or expired code.",401)
        self.store.delete("reset_otps",email)  # OTP single-use
        u=self._user_by_email(email)
        if not u: raise AuthError("Invalid or expired code.",401)
        raw=new_token()
        self.store.put("reset_tokens",token_hash(raw),{"user_id":u["id"],"exp":self.clock()+600,"used":False})
        self._log("reset_otp_verified",u["id"]); return raw
    @staticmethod
    def google_recovery_url()->str: return GOOGLE_RECOVERY_URL
    # ---- email OTP login: DISABLED by default (Design rule) ----
    # OTP is one-time email verification at registration + forgot-password only.
    # Regular login is password (or Google OIDC). Legacy OTP-login only if a host
    # explicitly sets otp_login_enabled=True.
    def request_otp(self,email:str)->str:
        if not self.cfg.otp_login_enabled: raise AuthError("OTP login is disabled. Verify email once at registration, then sign in with your password.",403)
        email=norm(email); u=self._user_by_email(email)
        if u or self.cfg.email_allowed(email):
            code=f"{secrets.randbelow(1000000):06d}"
            self.store.put("otps",email,{"hash":token_hash(code),"exp":self.clock()+self.cfg.otp_ttl,"attempts":0})
            self.mailer(email,f"Your {self.cfg.app_id} sign-in code",f"Code: {code} (valid {self.cfg.otp_ttl//60} min)")
        return GENERIC
    def verify_otp(self,email:str,code:str)->str:
        if not self.cfg.otp_login_enabled: raise AuthError("OTP login is disabled. Verify email once at registration, then sign in with your password.",403)
        email=norm(email); rec=self.store.get("otps",email)
        if not rec or rec["exp"]<self.clock(): raise AuthError("Invalid or expired code.",401)
        rec["attempts"]+=1
        if rec["attempts"]>self.cfg.otp_max_attempts:
            self.store.delete("otps",email); raise AuthError("Invalid or expired code.",429)
        self.store.put("otps",email,rec)
        import hmac
        if not hmac.compare_digest(rec["hash"],token_hash(code.strip())): raise AuthError("Invalid or expired code.",401)
        self.store.delete("otps",email)  # single use
        u=self._user_by_email(email) or self._create_user(email,email_verified=True)
        self._log("otp_login",u["id"]); return self._issue(u["id"])
    # ---- Google OIDC (authorization code + PKCE) ----
    def google_start(self,next_path:str="/")->str:
        if not self.cfg.google_client_id: raise AuthError("Google login not configured.",501)
        verifier,challenge=pkce_pair(); state=new_token(16); nonce=new_token(16)
        self.store.put("oidc_state",state,{"verifier":verifier,"nonce":nonce,
            "next":self.cfg.safe_redirect(next_path),"exp":self.clock()+600})
        q=urlencode({"client_id":self.cfg.google_client_id,"redirect_uri":self.cfg.google_redirect_uri,
            "response_type":"code","scope":"openid email profile","state":state,"nonce":nonce,
            "code_challenge":challenge,"code_challenge_method":"S256","prompt":"select_account"})
        return f"{GOOGLE_AUTH}?{q}"
    def google_callback(self,code:str,state:str)->tuple[str,str]:
        rec=self.store.get("oidc_state",state)
        if not rec or rec["exp"]<self.clock(): raise AuthError("Login session expired. Try again.",400)
        self.store.delete("oidc_state",state)  # state single-use
        if not self.http_post or not self.http_get: raise AuthError("Google transport not wired by host app.",501)
        tok=self.http_post(GOOGLE_TOKEN,{"code":code,"client_id":self.cfg.google_client_id,
            "client_secret":self.cfg.google_client_secret,"redirect_uri":self.cfg.google_redirect_uri,
            "grant_type":"authorization_code","code_verifier":rec["verifier"]})
        claims=self.verify_id_token(tok.get("id_token",""),rec["nonce"])
        return self._login_oidc(claims),rec["next"]
    def verify_id_token(self,id_token:str,expected_nonce:str)->dict:
        try: h_b,p_b,s_b=id_token.split("."); header=json.loads(b64u_dec(h_b)); claims=json.loads(b64u_dec(p_b))
        except Exception: raise AuthError("Invalid identity token.",401)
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
        if not email or not claims.get("email_verified"): raise AuthError("Verify your email with Google, then try again.",403)
        if self._user_by_email(email):
            raise AuthError("An account already exists for this email. Sign in the original way, then connect Google in settings.",409)
        u=self._create_user(email,email_verified=True); self.store.put("identities",ident,{"id":u["id"]})
        self._log("google_register",u["id"]); return self._issue(u["id"])
    def link_google(self,raw_session:str,claims:dict)->None:
        u=self.session_user(raw_session)
        if not u: raise AuthError("Sign in again.",401)
        self.store.put("identities",f"{claims['iss']}|{claims['sub']}",{"id":u["id"]}); self._log("google_linked",u["id"])
