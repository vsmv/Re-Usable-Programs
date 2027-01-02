import json,os,re,subprocess,sys,tempfile,unittest
sys.path.insert(0,os.path.join(os.path.dirname(__file__),".."))
from auth_module import AuthConfig,AuthService,AuthError,MemoryStore,SqliteStore,make_wsgi_app,openapi_spec
from auth_module.crypto import b64u

class Clock:
    def __init__(self): self.t=1_800_000_000.0
    def __call__(self): return self.t

def make(**kw):
    mail=[]; clock=Clock()
    cfg=AuthConfig(app_id="myapp",base_url="https://example.com",
        google_client_id="cid.apps.googleusercontent.com",
        google_redirect_uri="https://example.com/auth/google/callback",
        allowed_redirect_paths=("/","/dashboard"),**kw)
    svc=AuthService(cfg,mailer=lambda e,s,b:mail.append((e,s,b)),clock=clock)
    return svc,mail,clock

def reg(svc,mail,email,pw="correct-horse-1"):
    """Register + one-time email OTP verification, then password login -> session."""
    svc.register(email,pw)
    code=re.search(r"code: (\d{6})",mail[-1][2]).group(1)
    assert svc.verify_email_otp(email,code) is True
    return svc.login(email,pw)

class PasswordFlow(unittest.TestCase):
    def setUp(self): self.svc,self.mail,self.clock=make()
    def test_register_login_logout(self):
        s=reg(self.svc,self.mail,"Guest@Example.com")
        self.assertEqual(self.svc.session_user(s)["email"],"guest@example.com")
        s2=self.svc.login("guest@example.com","correct-horse-1"); self.assertNotEqual(s,s2)
        self.svc.logout(s2); self.assertIsNone(self.svc.session_user(s2))
    def test_enumeration_safe_login(self):
        reg(self.svc,self.mail,"a@b.com")
        for email,pw in [("a@b.com","wrong-password"),("nobody@b.com","correct-horse-1")]:
            with self.assertRaises(AuthError) as c: self.svc.login(email,pw)
            self.assertEqual(str(c.exception),"Invalid email or password.")
    def test_login_lockout(self):
        reg(self.svc,self.mail,"a@b.com")
        for _ in range(8):
            with self.assertRaises(AuthError): self.svc.login("a@b.com","wrong-password")
        with self.assertRaises(AuthError) as c: self.svc.login("a@b.com","correct-horse-1")
        self.assertEqual(c.exception.status,429)
    def test_short_password_and_duplicate(self):
        with self.assertRaises(AuthError): self.svc.register("a@b.com","short")
        self.svc.register("a@b.com","correct-horse-1")
        with self.assertRaises(AuthError): self.svc.register("a@b.com","correct-horse-2")
    def test_change_password_revokes_others_keeps_current(self):
        s1=reg(self.svc,self.mail,"a@b.com"); s2=self.svc.login("a@b.com","correct-horse-1")
        with self.assertRaises(AuthError): self.svc.change_password(s1,"wrong-current","brand-new-pass-99")
        self.svc.change_password(s1,"correct-horse-1","brand-new-pass-99")
        self.assertIsNotNone(self.svc.session_user(s1)); self.assertIsNone(self.svc.session_user(s2))
        self.svc.login("a@b.com","brand-new-pass-99")

class ForgotFlow(unittest.TestCase):
    def setUp(self): self.svc,self.mail,self.clock=make(); self.sess=reg(self.svc,self.mail,"a@b.com"); self.mail.clear()
    def test_forgot_enumeration_and_single_use_and_revoke(self):
        m1=self.svc.forgot_password("a@b.com"); m2=self.svc.forgot_password("ghost@b.com")
        self.assertEqual(m1,m2); self.assertEqual(len(self.mail),1)
        tok=re.search(r"token=([\w\-]+)",self.mail[0][2]).group(1)
        self.assertIn("example.com/auth/reset",self.mail[0][2])
        self.svc.reset_password(tok,"brand-new-pass-1")
        self.assertIsNone(self.svc.session_user(self.sess))  # sessions revoked
        with self.assertRaises(AuthError): self.svc.reset_password(tok,"another-pass-123")  # reuse
        self.svc.login("a@b.com","brand-new-pass-1")
    def test_reset_expired(self):
        self.svc.forgot_password("a@b.com"); tok=re.search(r"token=([\w\-]+)",self.mail[0][2]).group(1)
        self.clock.t+=1801
        with self.assertRaises(AuthError): self.svc.reset_password(tok,"brand-new-pass-1")
    def test_forgot_otp_any_email_provider(self):
        for email in ["a@b.com"]:  # any provider: OTP to mailbox
            msg=self.svc.request_reset_otp(email)
            self.assertEqual(msg,self.svc.request_reset_otp("ghost@other-provider.in"))
            code=re.search(r"code: (\d{6})",self.mail[-1][2]).group(1)
            with self.assertRaises(AuthError): self.svc.verify_reset_otp(email,"000000" if code!="000000" else "111111")
            grant=self.svc.verify_reset_otp(email,code)
            with self.assertRaises(AuthError): self.svc.verify_reset_otp(email,code)  # OTP single-use
            self.svc.reset_password(grant,"reset-via-otp-123")
            self.assertIsNone(self.svc.session_user(self.sess))
            self.svc.login(email,"reset-via-otp-123")
    def test_reset_otp_attempts_expiry_ratelimit(self):
        self.svc.request_reset_otp("a@b.com"); code=re.search(r"code: (\d{6})",self.mail[-1][2]).group(1)
        bad="000000" if code!="000000" else "111111"
        for _ in range(6):
            with self.assertRaises(AuthError): self.svc.verify_reset_otp("a@b.com",bad)
        with self.assertRaises(AuthError): self.svc.verify_reset_otp("a@b.com",code)  # burned
        for _ in range(5): self.svc.request_reset_otp("a@b.com")
        sent=[m for m in self.mail if "reset code" in m[2].lower()]
        self.assertLessEqual(len(sent),3)  # rate limit 3/hour (incl first)
        self.clock.t+=3601; self.svc.request_reset_otp("a@b.com")
        code2=re.search(r"code: (\d{6})",self.mail[-1][2]).group(1); self.clock.t+=601
        with self.assertRaises(AuthError): self.svc.verify_reset_otp("a@b.com",code2)  # expired

class OtpVerificationOnly(unittest.TestCase):
    def test_otp_is_one_time_verification_not_login(self):
        svc,mail,clock=make()
        msg=svc.register("new@x.in","correct-horse-1")
        self.assertIn("one-time code",msg)
        # unverified: correct password blocked 403, wrong password generic 401
        with self.assertRaises(AuthError) as c: svc.login("new@x.in","correct-horse-1")
        self.assertEqual(c.exception.status,403)
        with self.assertRaises(AuthError) as c: svc.login("new@x.in","wrong-password")
        self.assertEqual(str(c.exception),"Invalid email or password.")
        # OTP login disabled by default
        for fn in (lambda:svc.request_otp("new@x.in"),lambda:svc.verify_otp("new@x.in","123456")):
            with self.assertRaises(AuthError) as c: fn()
            self.assertEqual(c.exception.status,403)
        code=re.search(r"code: (\d{6})",mail[-1][2]).group(1)
        bad="000000" if code!="000000" else "111111"
        with self.assertRaises(AuthError): svc.verify_email_otp("new@x.in",bad)
        self.assertTrue(svc.verify_email_otp("new@x.in",code))
        with self.assertRaises(AuthError): svc.verify_email_otp("new@x.in",code)  # one-time
        s=svc.login("new@x.in","correct-horse-1")  # rest: password login
        self.assertIsNotNone(svc.session_user(s))
    def test_verification_resend_enumeration_expiry_attempts(self):
        svc,mail,clock=make(); svc.register("a@b.com","correct-horse-1"); mail.clear()
        self.assertEqual(svc.request_email_verification("a@b.com"),
                         svc.request_email_verification("ghost@b.com"))
        self.assertEqual(len(mail),1)
        code=re.search(r"code: (\d{6})",mail[-1][2]).group(1); clock.t+=601
        with self.assertRaises(AuthError): svc.verify_email_otp("a@b.com",code)  # expired
    def test_otp_login_only_if_explicitly_enabled(self):
        svc,mail,clock=make(otp_login_enabled=True)
        svc.request_otp("new@x.in"); code=re.search(r"Code: (\d{6})",mail[-1][2]).group(1)
        self.assertIsNotNone(svc.session_user(svc.verify_otp("new@x.in",code)))
        with self.assertRaises(AuthError): svc.verify_otp("new@x.in",code)

class RedirectAndConfig(unittest.TestCase):
    def test_open_redirect_blocked(self):
        svc,_,_=make()
        for evil in ["https://evil.example","//evil.example","/admin","javascript:alert(1)"]:
            self.assertEqual(svc.cfg.safe_redirect(evil),"/")
        self.assertEqual(svc.cfg.safe_redirect("/dashboard"),"/dashboard")
    def test_google_recovery_official_only(self):
        self.assertEqual(AuthService.google_recovery_url(),"https://accounts.google.com/signin/recovery")
    def test_openapi_paths(self):
        spec=openapi_spec(make()[0].cfg)
        for p in ["/auth/login","/auth/google/start","/auth/verify-email/verify","/auth/forgot/otp/request","/auth/reset","/auth/change-password"]:
            self.assertIn(p,spec["paths"])

# --- Google OIDC with a real RSA key (openssl-generated test key, RS256) ---
def rsa_keypair():
    d=tempfile.mkdtemp(); key=os.path.join(d,"k.pem")
    subprocess.run(["openssl","genrsa","-out",key,"2048"],capture_output=True,check=True)
    out=subprocess.run(["openssl","rsa","-in",key,"-modulus","-noout"],capture_output=True,text=True).stdout
    n=int(out.strip().split("=",1)[1],16)
    return key,n,65537
def sign_rs256(key,header,claims):
    inp=f"{b64u(json.dumps(header).encode())}.{b64u(json.dumps(claims).encode())}"
    sig=subprocess.run(["openssl","dgst","-sha256","-sign",key],input=inp.encode(),capture_output=True,check=True).stdout
    return f"{inp}.{b64u(sig)}"

class GoogleOidc(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.key,cls.n,cls.e=rsa_keypair()
    def svc_with(self,claims_mut=None):
        # allow_gmail_password_registration: legacy pre-existing password account
        svc,mail,clock=make(allow_gmail_password_registration=True)
        url=svc.google_start("/dashboard")
        self.assertIn("code_challenge_method=S256",url); self.assertIn("nonce=",url); self.assertIn("state=",url)
        state=re.search(r"state=([\w\-]+)",url).group(1); nonce=re.search(r"nonce=([\w\-]+)",url).group(1)
        claims={"iss":"https://accounts.google.com","aud":"cid.apps.googleusercontent.com","sub":"google-sub-1",
                "email":"guest@gmail.com","email_verified":True,"exp":clock.t+3600,"iat":clock.t,"nonce":nonce}
        if claims_mut: claims.update(claims_mut)
        idtok=sign_rs256(self.key,{"alg":"RS256","kid":"k1"},claims)
        svc.http_post=lambda u,d: (self.assertIn("code_verifier",d),{"id_token":idtok})[1]
        svc.http_get=lambda u:{"keys":[{"kid":"k1","n":b64u(self.n.to_bytes(256,"big")),"e":b64u(self.e.to_bytes(3,"big"))}]}
        return svc,state
    def test_google_login_iss_sub_and_state_single_use(self):
        svc,state=self.svc_with(); sess,nxt=svc.google_callback("code1",state)
        self.assertEqual(nxt,"/dashboard"); self.assertEqual(svc.session_user(sess)["email"],"guest@gmail.com")
        with self.assertRaises(AuthError): svc.google_callback("code1",state)  # state replay
    def test_bad_aud_nonce_iss_exp_rejected(self):
        for mut in [{"aud":"other-app"},{"nonce":"forged"},{"iss":"https://evil.example"},{"exp":1}]:
            svc,state=self.svc_with(mut)
            with self.assertRaises(AuthError): svc.google_callback("c",state)
    def test_unverified_email_and_silent_merge_blocked(self):
        svc,state=self.svc_with({"email_verified":False})
        with self.assertRaises(AuthError): svc.google_callback("c",state)
        svc,state=self.svc_with(); svc.register("guest@gmail.com","correct-horse-1")
        with self.assertRaises(AuthError) as c: svc.google_callback("c",state)
        self.assertEqual(c.exception.status,409)  # no silent email merge

class HttpAndStore(unittest.TestCase):
    def call(self,app,method,path,body=None,cookie="",csrf=""):
        import io
        env={"REQUEST_METHOD":method,"PATH_INFO":path.split("?")[0],"QUERY_STRING":path.split("?",1)[1] if "?" in path else "",
             "CONTENT_LENGTH":str(len(json.dumps(body or {}))),"wsgi.input":io.BytesIO(json.dumps(body or {}).encode()),
             "HTTP_COOKIE":cookie,"HTTP_X_CSRF_TOKEN":csrf}
        out={}
        def sr(status,headers): out["status"]=int(status.split()[0]); out["headers"]=dict(headers)
        out["body"]=json.loads(b"".join(app(env,sr)) or b"{}"); return out
    def test_http_flow_csrf_cookie_flags(self):
        svc,mail,clock=make(); app=make_wsgi_app(svc)
        r=self.call(app,"POST","/auth/register",{"email":"a@b.com","password":"correct-horse-1"})
        self.assertEqual(r["status"],201); self.assertNotIn("Set-Cookie",r["headers"])  # OTP verify first, no session
        self.assertEqual(self.call(app,"POST","/auth/login",{"email":"a@b.com","password":"correct-horse-1"})["status"],403)
        self.assertEqual(self.call(app,"POST","/auth/otp/request",{"email":"a@b.com"})["status"],403)  # OTP login disabled
        code=re.search(r"code: (\d{6})",mail[-1][2]).group(1)
        r=self.call(app,"POST","/auth/verify-email/verify",{"email":"a@b.com","code":code})
        self.assertEqual(r["status"],200); self.assertNotIn("Set-Cookie",r["headers"])  # verification != login
        r=self.call(app,"POST","/auth/login",{"email":"a@b.com","password":"correct-horse-1"})
        self.assertEqual(r["status"],200); self.assertIn("HttpOnly",r["headers"]["Set-Cookie"]); self.assertIn("Secure",r["headers"]["Set-Cookie"])
        cookie=r["headers"]["Set-Cookie"].split(";")[0]; csrf=r["body"]["csrf"]
        self.assertEqual(self.call(app,"GET","/auth/me",cookie=cookie)["body"]["user"]["email"],"a@b.com")
        self.assertEqual(self.call(app,"POST","/auth/logout",{},cookie=cookie)["status"],403)  # CSRF missing
        self.assertEqual(self.call(app,"POST","/auth/logout",{},cookie=cookie,csrf=csrf)["status"],200)
        self.assertIsNone(self.call(app,"GET","/auth/me",cookie=cookie)["body"]["user"])
        self.assertEqual(self.call(app,"GET","/auth/openapi.json")["body"]["openapi"],"3.1.0")
        self.assertIn("accounts.google.com/signin/recovery",self.call(app,"GET","/auth/google-recovery")["body"]["url"])
    def test_sqlite_store_persists(self):
        with tempfile.TemporaryDirectory() as d:
            cfg=make()[0].cfg; mail=[]
            svc=AuthService(cfg,store=SqliteStore(os.path.join(d,"auth.db")),mailer=lambda e,s,b:mail.append((e,s,b)))
            reg(svc,mail,"a@b.com")
            svc2=AuthService(cfg,store=SqliteStore(os.path.join(d,"auth.db")))
            self.assertIsNotNone(svc2.session_user(svc2.login("a@b.com","correct-horse-1")))
    def test_no_secrets_in_audit(self):
        svc,mail,clock=make(); svc.register("a@b.com","correct-horse-1"); svc.forgot_password("a@b.com")
        blob=json.dumps(svc.audit); self.assertNotIn("correct-horse",blob); self.assertNotIn("token=",blob)

if __name__=="__main__": unittest.main()
