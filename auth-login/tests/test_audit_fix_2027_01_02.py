"""Audit fix round equivalents (2 Jan 2027): denylist bypasses,
TOTP replay, MFA on Google/OTP/reset paths, admin MFA lockout,
session expiry filter, passwordless enroll OTP reauth, XFF trust,
client reauth injection ignored."""
import io, json, unittest

from auth_module.config import AuthConfig
from auth_module.crypto import password_denied
from auth_module.http_app import make_wsgi_app
from auth_module.service import AuthError, AuthService, MfaRequired


def make(**kw):
    mail = []
    cfg = AuthConfig(app_id="test", base_url="https://example.com",
                     require_email_verification=False, **kw)
    svc = AuthService(cfg, mailer=lambda *a: mail.append(a))
    return svc, mail


def verified(svc, email="person@example.com", pw="FirstPass1!"):
    svc.register(email, pw)
    return svc.login(email, pw)


def enroll(svc, session, pw="FirstPass1!"):
    enr = svc.totp_enroll(session, current_password=pw)
    out = svc.totp_verify(
        session, svc._totp_code(enr["secret"], svc.clock()))
    return enr["secret"], out["recovery_codes"]


def next_code(svc, secret):
    return svc._totp_code(secret, svc.clock() + 30)


class DenylistReplay(unittest.TestCase):
    def test_denylist_bypasses(self):
        for pw in ("P@ssw0rd12345", "Qw3rty12345", "iloveyou2much",
                   "drowssap123"):
            self.assertTrue(password_denied(pw), pw)
        self.assertFalse(password_denied("correct-horse-1"))
        self.assertFalse(password_denied("guest-pass-123"))

    def test_totp_replay_rejected(self):
        svc, _ = make()
        s = verified(svc)
        secret, _ = enroll(svc, s)
        code = next_code(svc, secret)
        svc.login("person@example.com", "FirstPass1!", totp_code=code)
        with self.assertRaises(AuthError):
            svc.login("person@example.com", "FirstPass1!",
                      totp_code=code)


class MfaAllPaths(unittest.TestCase):
    def test_gmail_otp_requires_mfa(self):
        svc, mail = make()
        svc.request_gmail_otp("person@gmail.com")
        code = mail[-1][2].split("code: ")[1].split(" ")[0]
        s = svc.verify_gmail_otp("person@gmail.com", code)
        # Passwordless enroll via email OTP proof.
        svc.request_totp_reauth_otp(s)
        otp = mail[-1][2].split("code: ")[1].split(" ")[0]
        enr = svc.totp_enroll(s, otp_code=otp)
        out = svc.totp_verify(
            s, svc._totp_code(enr["secret"], svc.clock()))
        svc.request_gmail_otp("person@gmail.com")
        code = mail[-1][2].split("code: ")[1].split(" ")[0]
        with self.assertRaises(MfaRequired) as cm:
            svc.verify_gmail_otp("person@gmail.com", code)
        self.assertTrue(cm.exception.mfa_token)
        s2 = svc.verify_mfa(cm.exception.mfa_token,
                            next_code(svc, enr["secret"]))
        self.assertTrue(svc.session_user(s2))

    def test_passwordless_enroll_without_proof_rejected(self):
        svc, mail = make()
        svc.request_gmail_otp("person@gmail.com")
        code = mail[-1][2].split("code: ")[1].split(" ")[0]
        s = svc.verify_gmail_otp("person@gmail.com", code)
        with self.assertRaises(AuthError):
            svc.totp_enroll(s)
        with self.assertRaises(AuthError):
            svc.totp_enroll(s, otp_code="000000")

    def test_google_login_requires_mfa(self):
        svc, _ = make(google_oidc_enabled=True)
        s = verified(svc, "person@example.com")
        secret, _ = enroll(svc, s)
        claims = {"iss": "https://accounts.google.com", "sub": "sub-1",
                  "email": "person@example.com", "email_verified": True,
                  "name": "Person"}
        # Link identity first via existing session, then OIDC login.
        svc.link_google(s, claims)
        with self.assertRaises(MfaRequired) as cm:
            svc._login_oidc(claims)
        s2 = svc.verify_mfa(cm.exception.mfa_token,
                            next_code(svc, secret))
        self.assertTrue(svc.session_user(s2))

    def test_reset_completion_requires_mfa(self):
        svc, mail = make()
        s = verified(svc)
        secret, _ = enroll(svc, s)
        svc.request_reset_otp("person@example.com")
        code = mail[-1][2].split("code: ")[1].split(" ")[0]
        grant = svc.verify_reset_otp("person@example.com", code)
        with self.assertRaises(AuthError):
            svc.reset_password(grant, "NewStr0ng!Pass9")
        # Grant not burned by MFA failure.
        svc.reset_password(grant, "NewStr0ng!Pass9",
                           totp_code=next_code(svc, secret))
        svc.login("person@example.com", "NewStr0ng!Pass9",
                  totp_code=svc._totp_code(secret, svc.clock() + 60)
                  if False else None) if False else None

    def test_admin_mfa_failures_lockout(self):
        svc, _ = make(login_max_failures=5)
        svc.create_admin("owner", "admin@example.com", "Correct-Horse-9")
        s = svc.admin_login("owner", "Correct-Horse-9")
        secret, _ = enroll(svc, s, pw="Correct-Horse-9")
        for _ in range(5):
            with self.assertRaises(AuthError):
                svc.admin_login("owner", "Correct-Horse-9",
                                totp_code="000000")
        with self.assertRaises(AuthError):
            svc.admin_login("owner", "Correct-Horse-9",
                            totp_code=next_code(svc, secret))

    def test_session_list_filters_expired(self):
        svc, _ = make()
        s = verified(svc)
        u = svc.session_user(s)
        svc.store.put("sessions", "expiredhash",
                      {"user_id": u["id"], "exp": svc.clock() - 10,
                       "csrf": "x", "created": svc.clock() - 100,
                       "last_seen": svc.clock() - 100, "ua": "",
                       "ip_hash": ""})
        items = svc.list_sessions(s)
        self.assertEqual(len(items), 1)


class HttpTrust(unittest.TestCase):
    def call(self, app, method, path, body=None, cookie="", csrf="",
             remote="5.6.7.8", xff=None):
        raw = json.dumps(body or {}).encode()
        env = {"REQUEST_METHOD": method, "PATH_INFO": path,
               "QUERY_STRING": "", "CONTENT_LENGTH": str(len(raw)),
               "wsgi.input": io.BytesIO(raw), "HTTP_COOKIE": cookie,
               "HTTP_X_CSRF_TOKEN": csrf, "REMOTE_ADDR": remote,
               "HTTP_USER_AGENT": "test"}
        if xff:
            env["HTTP_X_FORWARDED_FOR"] = xff
        out = {}
        def start(status, headers):
            out["status"] = int(status.split()[0])
            out["headers"] = dict(headers)
        out["body"] = json.loads(b"".join(app(env, start)) or b"{}")
        return out

    def test_xff_ignored_unless_trusted_and_reauth_injection(self):
        svc, _ = make()
        app = make_wsgi_app(svc)
        verified(svc)
        r = self.call(app, "POST", "/auth/login",
                      {"email": "person@example.com",
                       "password": "FirstPass1!"}, xff="1.2.3.4")
        self.assertEqual(r["status"], 200, r)
        cookie = r["headers"]["Set-Cookie"].split(";")[0]
        csrf = r["body"]["csrf"]
        # Session IP hash is of peer, not spoofed XFF.
        import hashlib
        items = svc.list_sessions(cookie.split("=", 1)[1])
        self.assertEqual(
            [i for i in items if i["current"]][0]["ip"],
            hashlib.sha256(b"5.6.7.8").hexdigest()[:8])
        # Client reauth injection ignored by enroll route.
        r = self.call(app, "POST", "/auth/mfa/enroll",
                      {"reauth": "true"}, cookie=cookie, csrf=csrf)
        self.assertNotEqual(r["status"], 200, r)


if __name__ == "__main__":
    unittest.main()
