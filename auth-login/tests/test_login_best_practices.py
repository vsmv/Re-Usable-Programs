"""Login best practices sync (2 Jan 2027): cookie+CSRF (existing),
denylist, dummy hash, session list/revoke, audit/alert hooks,
TOTP enrollment/enforcement/recovery, rotation."""
import io, json, os, re, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from auth_module import AuthConfig, AuthService, AuthError, make_wsgi_app
from auth_module.crypto import password_denied, hibp_breached


def make(**kw):
    mail = []
    cfg = AuthConfig(app_id="myapp", base_url="https://example.com", **kw)
    svc = AuthService(cfg, mailer=lambda e, s, b: mail.append((e, s, b)))
    return svc, mail


def verified_user(svc, mail, email="person@example.com",
                  pw="correct-horse-1"):
    svc.register(email, pw)
    code = re.search(r"code: (\d{6})", mail[-1][2]).group(1)
    svc.verify_email_otp(email, code)
    return svc.login(email, pw, ua="Mozilla/5.0", ip="203.0.113.9")


class DenylistDummy(unittest.TestCase):
    def test_denylist_variants(self):
        for pw in ("password123", "P@ssw0rd!", "Qwerty123!",
                   "asdfghjkl1", "aaaaaaaaaa", "welcome@123"):
            self.assertTrue(password_denied(pw), pw)
        self.assertFalse(password_denied("correct-horse-1"))
        self.assertFalse(hibp_breached("x", fetcher=lambda p: "ABC"))

    def test_register_denied(self):
        svc, mail = make()
        with self.assertRaises(AuthError):
            svc.register("person@example.com", "P@ssw0rd!99")


class SessionsAuditMfa(unittest.TestCase):
    def test_session_list_revoke_others_rotation(self):
        svc, mail = make()
        s1 = verified_user(svc, mail)
        s2 = svc.login("person@example.com", "correct-horse-1",
                       ua="OtherDevice", presented_raw=s1)
        self.assertIsNone(svc.session_user(s1))  # rotated/killed
        s3 = svc.login("person@example.com", "correct-horse-1")
        items = svc.list_sessions(s3)
        self.assertEqual(len(items), 2)
        self.assertEqual(len([i for i in items if i["current"]]), 1)
        self.assertTrue(all("created" in i and "ip" in i
                            for i in items))
        out = svc.revoke_other_sessions(s3)
        self.assertEqual(out["revoked"], 1)
        self.assertIsNone(svc.session_user(s2))
        self.assertIsNotNone(svc.session_user(s3))

    def test_totp_enroll_enforce_recovery_disable(self):
        os.environ["AUTH_TOTP_SECRET_KEY"] = "test-key-123"
        try:
            svc, mail = make()
            s = verified_user(svc, mail)
            with self.assertRaises(AuthError):
                svc.totp_enroll(s)  # re-auth required
            enr = svc.totp_enroll(s, current_password="correct-horse-1")
            stored = svc.store.get(
                "totp", svc.session_user(s)["id"])["secret"]
            self.assertTrue(stored.startswith("enc:v1:"))
            code = svc._totp_code(enr["secret"], svc.clock())
            out = svc.totp_verify(s, code)
            recovery = out["recovery_codes"][0]
            recovery2 = out["recovery_codes"][1]
            with self.assertRaises(AuthError):
                svc.login("person@example.com", "correct-horse-1")
            # next counter: activation consumed current (replay)
            code = svc._totp_code(enr["secret"], svc.clock() + 30)
            self.assertTrue(svc.login("person@example.com",
                                      "correct-horse-1",
                                      totp_code=code))
            self.assertTrue(svc.login("person@example.com",
                                      "correct-horse-1",
                                      totp_code=recovery))
            with self.assertRaises(AuthError):
                svc.login("person@example.com", "correct-horse-1",
                          totp_code=recovery)  # single-use
            events = [a["event"] for a in svc.audit]
            self.assertIn("mfa_enroll", events)
            # F2 re-audit: passcode alone cannot disable; a
            # recovery code can.
            with self.assertRaises(AuthError):
                svc.totp_disable(s, current_password="correct-horse-1")
            self.assertEqual(
                svc.totp_disable(s, code=recovery2)["status"],
                "disabled")
        finally:
            os.environ.pop("AUTH_TOTP_SECRET_KEY", None)

    def test_admin_login_alert_and_lockout_audit(self):
        svc, mail = make()
        svc.create_admin("admin", "admin@example.com",
                         "owner-strong-1234")
        svc.admin_login("admin", "owner-strong-1234")
        self.assertIn("admin_login",
                      [a["event"] for a in svc.alerts])
        for _ in range(8):
            with self.assertRaises(AuthError):
                svc.login("ghost@example.com", "wrong-password-1")
        self.assertIn("login_lockout",
                      [a["event"] for a in svc.audit])


class HttpCookieCsrf(unittest.TestCase):
    def call(self, app, method, path, body=None, cookie="", csrf="",
             origin=""):
        raw = json.dumps(body or {}).encode()
        env = {"REQUEST_METHOD": method, "PATH_INFO": path,
               "CONTENT_LENGTH": str(len(raw)),
               "wsgi.input": io.BytesIO(raw), "QUERY_STRING": "",
               "HTTP_COOKIE": cookie, "HTTP_X_CSRF_TOKEN": csrf,
               "HTTP_ORIGIN": origin, "HTTP_USER_AGENT": "Mozilla/5.0",
               "REMOTE_ADDR": "203.0.113.9"}
        out = {}
        def start(status, headers):
            out["status"] = int(status.split()[0])
            out["headers"] = dict(headers)
        out["body"] = json.loads(b"".join(app(env, start)) or b"{}")
        return out

    def test_cookie_no_token_csrf_sessions(self):
        svc, mail = make()
        verified_user(svc, mail)
        app = make_wsgi_app(svc)
        r = self.call(app, "POST", "/auth/login",
                      {"email": "person@example.com",
                       "password": "correct-horse-1"},
                      origin="https://example.com")
        self.assertEqual(r["status"], 200, r)
        self.assertNotIn("session_token", json.dumps(r["body"]))
        cookie = r["headers"]["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        raw = cookie.split(";")[0]
        csrf = r["body"]["csrf"]
        # Mutation without CSRF rejected; with CSRF accepted.
        r2 = self.call(app, "POST", "/auth/sessions/revoke-others",
                       {}, cookie=raw, origin="https://example.com")
        self.assertEqual(r2["status"], 403, r2)
        r2 = self.call(app, "POST", "/auth/sessions/revoke-others",
                       {}, cookie=raw, csrf=csrf,
                       origin="https://example.com")
        self.assertEqual(r2["status"], 200, r2)
        r3 = self.call(app, "GET", "/auth/sessions", cookie=raw)
        self.assertEqual(r3["status"], 200, r3)
        self.assertTrue(r3["body"]["items"])


if __name__ == "__main__":
    unittest.main()
