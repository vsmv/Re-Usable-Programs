"""Re-audit F2/F5 + minors pearl equivalents (2 Jan 2027), red-first.
F1/F3/F4 have no pearl surface (no idempotency store, no staff
invite, OTP purposes already separate no-session stores)."""
import hashlib, io, json, unittest

from auth_module.config import AuthConfig
from auth_module.crypto import password_denied
from auth_module.http_app import make_wsgi_app
from auth_module.service import AuthError, AuthService, MfaRequired


def make(**kw):
    mail = []
    cfg = AuthConfig(app_id="test", base_url="https://example.com",
                     require_email_verification=False, **kw)
    return AuthService(cfg, mailer=lambda *a: mail.append(a)), mail


def enroll(svc, session, pw="FirstPass1!"):
    enr = svc.totp_enroll(session, current_password=pw)
    out = svc.totp_verify(session,
                          svc._totp_code(enr["secret"], svc.clock()))
    return enr["secret"], out["recovery_codes"]


class F2TotpDisable(unittest.TestCase):
    def test_password_alone_cannot_disable(self):
        svc, _ = make()
        svc.register("person@example.com", "FirstPass1!")
        s = svc.login("person@example.com", "FirstPass1!")
        secret, recovery = enroll(svc, s)
        with self.assertRaises(AuthError):
            svc.totp_disable(s, current_password="FirstPass1!")
        u = svc.session_user(s)
        self.assertTrue(svc.totp_active(u["id"]))
        out = svc.totp_disable(s, code=recovery[0])
        self.assertEqual(out["status"], "disabled")


class Minors(unittest.TestCase):
    def test_mfa_verify_rechecks_totp_active(self):
        svc, _ = make()
        svc.register("person@example.com", "FirstPass1!")
        s = svc.login("person@example.com", "FirstPass1!")
        secret, recovery = enroll(svc, s)
        u = svc.session_user(s)
        with self.assertRaises(MfaRequired) as cm:
            svc._mfa_or_issue(u)
        svc.totp_disable(s, code=recovery[0])
        with self.assertRaises(AuthError):
            svc.verify_mfa(cm.exception.mfa_token,
                           svc._totp_code(secret, svc.clock() + 30))

    def test_denylist_trustno1_variants(self):
        for pw in ("Trustno1", "trustno1", "Trustno1!", "trustno123",
                   "TRUSTNO1", "trustnoone", "TrustNoOne1", "trus7no1"):
            self.assertTrue(password_denied(pw), pw)
        self.assertFalse(password_denied("correct-horse-9x"))


class F5Xff(unittest.TestCase):
    def call(self, app, remote, xff=None):
        body = json.dumps({"email": "person@example.com",
                           "password": "FirstPass1!"}).encode()
        env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/auth/login",
               "wsgi.input": io.BytesIO(body),
               "CONTENT_LENGTH": str(len(body)),
               "REMOTE_ADDR": remote, "HTTP_USER_AGENT": "test"}
        if xff:
            env["HTTP_X_FORWARDED_FOR"] = xff
        out = {}
        def start(status, headers):
            out["status"] = int(status.split()[0])
            out["headers"] = dict(headers)
        out["body"] = json.loads(b"".join(app(env, start)) or b"{}")
        return out

    def session_ip(self, svc):
        return [svc.store.get("sessions", h).get("ip_hash")
                for h in svc.store.keys("sessions")]

    def ip_hash(self, ip):
        return hashlib.sha256(ip.encode()).hexdigest()[:16]

    def test_rightmost_untrusted(self):
        svc, _ = make(trusted_proxies=("10.0.0.0/8",))
        svc.register("person@example.com", "FirstPass1!")
        app = make_wsgi_app(svc)
        r = self.call(app, "10.0.0.3",
                      xff="1.1.1.1, 2.2.2.2, 10.0.0.1, 10.0.0.2")
        self.assertEqual(r["status"], 200, r)
        self.assertIn(self.ip_hash("2.2.2.2"), self.session_ip(svc))
        self.assertNotIn(self.ip_hash("1.1.1.1"), self.session_ip(svc))

    def test_untrusted_peer_ignores_xff(self):
        svc, _ = make(trusted_proxies=("10.0.0.1",))
        svc.register("person@example.com", "FirstPass1!")
        app = make_wsgi_app(svc)
        r = self.call(app, "5.6.7.8", xff="1.2.3.4")
        self.assertEqual(r["status"], 200, r)
        self.assertIn(self.ip_hash("5.6.7.8"), self.session_ip(svc))


class DeltaTotpDisableNoOwnerException(unittest.TestCase):
    """Delta audit: TOTP disable code/recovery only, admin included.
    (Staff-login cap / idempotency purge have no pearl surface.)"""
    def test_admin_password_alone_cannot_disable(self):
        svc, _ = make(admin_login_enabled=True)
        svc.register("boss@example.com", "FirstPass1!")
        s = svc.login("boss@example.com", "FirstPass1!")
        u = svc.session_user(s)
        u["role"] = svc.cfg.admin_role
        svc.store.put("users", u["id"], u)
        secret, recovery = enroll(svc, s)
        with self.assertRaises(AuthError):
            svc.totp_disable(s, current_password="FirstPass1!")
        self.assertTrue(svc.totp_active(u["id"]))
        out = svc.totp_disable(s, code=recovery[0])
        self.assertEqual(out["status"], "disabled")


if __name__ == "__main__":
    unittest.main()
